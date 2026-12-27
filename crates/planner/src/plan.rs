//! The planning algorithm: turns a UTXO set into a privacy-preserving `MigrationPlan`.
//!
//! The privacy invariants enforced here (spec §4.1, privacy-model.md):
//! 1. **No new common-input link** — coins on one address move together, coins on different
//!    addresses never do (ADR 0001). One tx spends one address group
//!    ([`crate::address_group`]): the shared address already links those coins, so spending
//!    them together shows nothing new. A group too big for one standard tx leaves in several,
//!    next to each other in the order. One address is one script of one wallet row, so a tx
//!    never crosses accounts or script types (R10). The spec's "rare, marked 2-input
//!    exception" is NOT implemented (remediation plan §3 / privacy H-5) and
//!    `is_two_input_exception` is never set.
//! 2. **Amount decorrelation** — split into 1–4 non-round, non-repeated outputs; no output
//!    equals an input minus an obvious fee. The count is one weighted draw (mostly 2) that
//!    ignores the amount and the dial (D106). Given up on request by
//!    [`OutputShape::Whole`] (decision #13): one output per tx, everything else unchanged.
//! 3. **Timing decorrelation** — Poisson-distributed (exponential-draw) intervals scaled by
//!    the dial, no clock alignment. Spec's "biased to local active hours" is NOT implemented
//!    (see implementation-notes D19).
//!    The order is one full shuffle, unless the caller asks for
//!    [`SendOrder::KeyVisibleFirst`]: then it is two, one after the other.
//! 4. **Fresh address per output** — never reused.
//! 5. **Fee variation** — fee rate sampled within a band; the jitter is drawn inside the
//!    floor and the cap rather than clamped onto them, and a coin capped at its fee share
//!    pays a random amount just under it (D106) — no shared rate or fee constant.
//!    Amounts and the fee share are those of the group's total.
//! 6. **Change re-queue** — handled by the engine (M5), not the planner; the planner spends
//!    each group *entirely* (to new-seed outputs + fee), so there is no old-seed change.

use rand::seq::SliceRandom;
use rand::Rng;

use crate::address_group::AddressGroup;
use crate::error::{Error, Result};
use crate::types::{
    Dial, FeeContext, InputUtxo, MigrationPlan, OutputShape, PlanOutcome, PlannedOutput,
    PlannedTx, ScheduleSpread, ScriptType, SendOrder, SendSpread, SkipReason, SkippedCoins,
};

/// Dust threshold (sats): never create an output below this. ~ the P2WPKH dust limit.
const DUST_SATS: u64 = 546;

/// Max outputs per transaction (amount decorrelation).
const MAX_OUTPUTS: usize = 4;

/// "Round" amount granularity (0.001 BTC). No planned output may sit on a multiple of this —
/// round amounts are a chain-analysis fingerprint. The de-round nudge and the plan-wide
/// enforcement pass share this rule.
const ROUND_SATS: u64 = 100_000;

/// Fixed vbytes of a transaction shell: version, locktime, varint counts, segwit
/// marker/flag allowance.
const TX_OVERHEAD_VB: u64 = 11;

/// The largest transaction nodes relay, vbytes: 400 000 weight units
/// (`MAX_STANDARD_TX_WEIGHT` in Bitcoin Core).
const MAX_STANDARD_TX_VB: u64 = 100_000;

/// What the inputs of one transaction may add at most, vbytes: the standard size, less the
/// shell, the two extra bytes an input count above 252 takes, and as many outputs of the
/// largest common form as a transaction ever gets.
pub(crate) const LARGEST_INPUTS_VB: u64 = MAX_STANDARD_TX_VB - TX_OVERHEAD_VB - 2 - MAX_OUTPUTS as u64 * 43;

/// Approximate vbytes one input of this script type adds. Conservative (slightly high) so
/// fees are never under-estimated.
pub(crate) fn input_vbytes(input: ScriptType) -> u64 {
    match input {
        ScriptType::Pkh => 148,
        ScriptType::ShWpkh => 91,
        ScriptType::Wpkh => 68,
        ScriptType::Tr => 58,
        ScriptType::WshMulti { k, n } => wsh_multi_input_vbytes(k, n),
    }
}

/// Byte size of a P2WSH input's non-witness part: outpoint (36), empty scriptSig length
/// (1), sequence (4).
const WSH_INPUT_BASE_BYTES: u64 = 41;

/// Largest standard ECDSA signature in a witness, with its push: 1 length byte + up to 71
/// DER bytes (low-S is a relay rule) + 1 sighash byte. Every signature is sized at the
/// maximum so a multisig spend never underpays (decision #20 / D118).
const WSH_SIG_BYTES: u64 = 73;

/// vbytes of one `wsh(sortedmulti(k, …n keys))` input (D118). Witness: the item count (1),
/// the empty dummy CHECKMULTISIG pops (1), `k` signatures at [`WSH_SIG_BYTES`], then the
/// witness script with its length prefix — `OP_k`, `n` × (push + 33-byte compressed key),
/// `OP_n`, `OP_CHECKMULTISIG` = 34·n + 3 bytes. Weight = 4 × base + witness; vbytes round
/// up. 2-of-3 → 105 vB (68 for P2WPKH). `n` beyond 15 (non-standard for sortedmulti) and a
/// `k` above `n` are sized as given: the import refuses them, the planner stays total.
fn wsh_multi_input_vbytes(k: u8, n: u8) -> u64 {
    let script = 34 * u64::from(n) + 3;
    let script_len_prefix = if script < 0xfd { 1 } else { 3 };
    let witness = 1 + 1 + u64::from(k) * WSH_SIG_BYTES + script_len_prefix + script;
    (WSH_INPUT_BASE_BYTES * 4 + witness).div_ceil(4)
}

/// Approximate vbytes of a tx whose inputs add `input_vb`, paying the given destination
/// addresses.
fn estimate_vbytes(input_vb: u64, outputs: &[String]) -> u64 {
    let out_vb: u64 = outputs.iter().map(|a| output_vbytes(a)).sum();
    TX_OVERHEAD_VB + input_vb + out_vb
}

/// D65 fee-share rule: `fee_sats` would take more than
/// [`FeeContext::MAX_COIN_FEE_PERCENT`] of the coin or address group worth `amount_sats`.
/// Exactly at the limit is allowed.
pub(crate) fn exceeds_coin_fee_limit(amount_sats: u64, fee_sats: u64) -> bool {
    fee_sats.saturating_mul(100) > amount_sats.saturating_mul(FeeContext::MAX_COIN_FEE_PERCENT)
}

/// The most a coin or address group worth `amount_sats` may pay in fees under the per-coin rule.
fn max_coin_fee(amount_sats: u64) -> u64 {
    amount_sats.saturating_mul(FeeContext::MAX_COIN_FEE_PERCENT) / 100
}

/// Output weight by destination address form. A P2TR/P2WSH output is 43 vB vs P2WPKH's 31 —
/// sizing every output as P2WPKH under-estimated fees ~20% on taproot destinations, dragging
/// the effective rate below the intended band. Unknown forms get the largest common size.
fn output_vbytes(addr: &str) -> u64 {
    let a = addr.trim().to_ascii_lowercase();
    if a.starts_with("bc1") || a.starts_with("tb1") || a.starts_with("bcrt1") {
        // bech32(m): P2WPKH is 42 chars on bc/tb (44 on bcrt) → 31 vB. A 32-byte witness
        // program — P2WSH (a multisig destination, decision #16) under bech32 `…1q…`, or
        // P2TR under bech32m `…1p…` — is 62/64 chars → 43 vB. Both are 8 + 1 + 34 bytes.
        return if a.len() <= 45 { 31 } else { 43 };
    }
    match a.chars().next() {
        Some('1') | Some('m') | Some('n') => 34, // base58 P2PKH
        Some('3') | Some('2') => 32,             // base58 P2SH
        _ => 43,                                 // unknown: assume the largest common size
    }
}

/// The source of fresh destination addresses. Implemented by the wallet service; the planner
/// only draws from it. Keeping it a trait keeps the planner pure and trivially testable.
pub trait AddressSource {
    /// Draw the next fresh new-seed address, or `None` if exhausted.
    fn next_address(&mut self) -> Option<String>;
}

/// An address source backed by a Vec (tests, and the engine which pre-derives a batch).
pub struct VecAddressSource {
    addrs: std::collections::VecDeque<String>,
}

impl VecAddressSource {
    /// Wrap a vector of addresses (consumed in order).
    pub fn new(addrs: Vec<String>) -> Self {
        Self {
            addrs: addrs.into(),
        }
    }

    /// How many addresses remain undrawn. Callers that over-provision (the plan route) use
    /// this to compute how many the planner actually consumed — only those may be recorded
    /// as handed out, or the destination wallet accumulates large derivation-index gaps
    /// that break recovery under standard gap limits.
    pub fn remaining(&self) -> usize {
        self.addrs.len()
    }
}

impl AddressSource for VecAddressSource {
    fn next_address(&mut self) -> Option<String> {
        self.addrs.pop_front()
    }
}

/// The planner. Stateless; all variability comes from the RNG passed to [`plan`].
pub struct Planner;

impl Planner {
    /// Generate a migration plan.
    ///
    /// - `utxos`: the old wallet's current UTXO set. Coins with the same address leave in one
    ///   tx, all others apart (ADR 0001).
    /// - `addresses`: fresh new-seed destination addresses (drawn as needed).
    /// - `dial`: the pace — timing only since D106 (1 = shortest schedule, 10 = longest).
    /// - `fee`: fee-market context. The market rate is clamped to
    ///   [`FeeContext::MAX_SAT_PER_VB`] (fee-band cap) — callers cannot plan above it.
    /// - `rng`: randomness (OS rng in production; seeded in tests).
    ///
    /// The fee-band ceiling here is the ABSOLUTE one. A caller whose market rate comes
    /// from an untrusted or bounded source (a live Electrum estimate, a manual range)
    /// must use [`Self::plan_with_band_cap`] so the *band* — not just its center — stays
    /// under that source's ceiling.
    pub fn plan<R: Rng>(
        utxos: &[InputUtxo],
        addresses: &mut dyn AddressSource,
        dial: Dial,
        fee: &FeeContext,
        rng: &mut R,
    ) -> Result<MigrationPlan> {
        Self::plan_with_band_cap(utxos, addresses, dial, fee, FeeContext::MAX_SAT_PER_VB, rng)
    }

    /// [`Self::plan`] with an explicit ceiling on every planned fee BAND.
    ///
    /// `band_cap_sat_per_vb` is the effective ceiling for this plan: the automatic ceiling
    /// ([`FeeContext::MAX_AUTO_SAT_PER_VB`]) when the market rate is a live estimate, or
    /// the top of the user's manual range. Clamping only the jitter *center* to a ceiling
    /// still let the +25% jitter and the ×1.1 band top plan up to 1.375× it (a "500 sat/vB
    /// cap" that really paid up to 687.5 — post-remediation review, fee-band LOW), so the
    /// band is clamped to this cap after jitter as well: jitter varies fees below the cap,
    /// never above. The cap is itself bounded by [`FeeContext::MAX_SAT_PER_VB`] and
    /// floored at 1 sat/vB; a non-finite cap falls to the absolute ceiling.
    pub fn plan_with_band_cap<R: Rng>(
        utxos: &[InputUtxo],
        addresses: &mut dyn AddressSource,
        dial: Dial,
        fee: &FeeContext,
        band_cap_sat_per_vb: f64,
        rng: &mut R,
    ) -> Result<MigrationPlan> {
        Self::plan_shaped(utxos, addresses, dial, fee, band_cap_sat_per_vb, OutputShape::Split, rng)
    }

    /// [`Self::plan_with_band_cap`] with an explicit [`OutputShape`] (decision #13):
    /// `Whole` gives every tx exactly ONE output — a coin, or the coins of one address, move
    /// whole, minus the fee, to one fresh address. The dial then only shapes timing; the
    /// plan-wide non-round / non-repeated pass still runs (a nudge of at most 997 sats into
    /// the fee, so two equal coins never produce two equal outputs), and every other rule is
    /// unchanged.
    pub fn plan_shaped<R: Rng>(
        utxos: &[InputUtxo],
        addresses: &mut dyn AddressSource,
        dial: Dial,
        fee: &FeeContext,
        band_cap_sat_per_vb: f64,
        shape: OutputShape,
        rng: &mut R,
    ) -> Result<MigrationPlan> {
        Self::plan_shaped_min(utxos, addresses, dial, fee, band_cap_sat_per_vb, shape, DUST_SATS, rng)
    }

    /// [`Self::plan_shaped`] with a SMALLEST OUTPUT (D109): no split output is smaller than
    /// `min_output_sats` — a coin is split into at most `amount / min_output_sats` outputs,
    /// so a coin under twice the minimum moves whole, and every part of a split coin gets the
    /// minimum plus a random share of the rest. A whole coin below the minimum is moved as it
    /// is (it cannot be made bigger). At or below the dust limit (546 sats) there is no extra
    /// floor and the plan is exactly what [`Self::plan_shaped`] always produced. Tiny outputs
    /// cost nearly as much to spend as large ones, which pushes a user to combine coins later
    /// — the co-spend that undoes a migration — so a floor protects privacy as well as fees.
    /// For the coins of one address, "coin" reads as their total.
    ///
    /// Nothing is skipped here: a coin not worth moving fails the plan, also one that is only
    /// not worth adding to the others on its address.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_shaped_min<R: Rng>(
        utxos: &[InputUtxo],
        addresses: &mut dyn AddressSource,
        dial: Dial,
        fee: &FeeContext,
        band_cap_sat_per_vb: f64,
        shape: OutputShape,
        min_output_sats: u64,
        rng: &mut R,
    ) -> Result<MigrationPlan> {
        if utxos.is_empty() {
            return Err(Error::EmptyUtxoSet);
        }
        let market = clamp_market(fee.market_sat_per_vb, sanitize_band_cap(band_cap_sat_per_vb));
        let (groups, left_behind) = AddressGroup::form(utxos, market);
        if let Some(coin) = left_behind.first() {
            let u = utxos.iter().find(|u| u.outpoint == coin.outpoint).expect("a coin of the set");
            return Err(Error::UneconomicalUtxo {
                outpoint: coin.outpoint.clone(),
                amount_sats: coin.amount_sats,
                fee_sats: (input_vbytes(u.script_type) as f64 * market).ceil() as u64,
            });
        }
        Self::plan_groups(&groups, addresses, dial, fee, band_cap_sat_per_vb, shape, min_output_sats, SendOrder::Shuffled, rng)
    }

    /// The plan that moves each of `groups` in one tx, or in one per part when it is too big
    /// for one ([`AddressGroup::parts`]). A tx not worth making is an error that names its
    /// group or part by [`AddressGroup::name`] and carries its total.
    #[allow(clippy::too_many_arguments)]
    fn plan_groups<R: Rng>(
        groups: &[AddressGroup],
        addresses: &mut dyn AddressSource,
        dial: Dial,
        fee: &FeeContext,
        band_cap_sat_per_vb: f64,
        shape: OutputShape,
        min_output_sats: u64,
        send_order: SendOrder,
        rng: &mut R,
    ) -> Result<MigrationPlan> {
        let band_cap = sanitize_band_cap(band_cap_sat_per_vb);
        let floor = min_output_sats.max(DUST_SATS);

        // The groups come in a stable order (largest first), so the plan is stable for a given
        // set and RNG seed. SHUFFLE before assigning windows: windows are handed out in
        // iteration order, so without the shuffle the largest coin always broadcast first —
        // an ordering an observer can read off the public amounts and use to cluster the
        // sequence (audit 2026-08-24 F6, "largest-first ordering is a clustering aid").
        let mut order = groups.to_vec();
        order.shuffle(rng);
        if send_order == SendOrder::KeyVisibleFirst {
            // A stable sort of the shuffled groups: each part keeps its own random order, and
            // nothing more is drawn from `rng`.
            order.sort_by_key(|g| !g.key_exposure().goes_first());
        }
        // Only now, whatever the order was: the parts of a large group stay neighbours.
        let order: Vec<AddressGroup> = order.iter().flat_map(AddressGroup::parts).collect();

        let mut txs = Vec::new();
        let mut total_input = 0u64;
        let mut clock = fee.now_unix;

        for (i, group) in order.iter().enumerate() {
            let amount_sats = group.amount_sats();
            // Fee band: vary ±25% around market so fee policy isn't a fingerprint — never
            // above the caller's effective ceiling.
            let (mut lo, mut hi) = fee_band(fee.market_sat_per_vb, band_cap, rng);
            let mut fee_rate = (lo + hi) / 2.0;

            // Decide output count (1..=MAX_OUTPUTS): one draw that ignores the amount and
            // the dial (D106) — or exactly one when the caller asked for whole coins
            // (decision #13).
            let n_wanted = match shape {
                // D109: never more outputs than the coin can give at the smallest output.
                OutputShape::Split if floor > DUST_SATS => {
                    choose_output_count(rng).min(((amount_sats / floor) as usize).max(1))
                }
                OutputShape::Split => choose_output_count(rng),
                OutputShape::Whole => 1,
            };

            // Draw the destination addresses FIRST: the fee estimate depends on the real
            // output sizes (P2TR is 43 vB vs P2WPKH's 31), so it must see the actual
            // address forms, not assume P2WPKH. The first address sizes the outputs (one
            // descriptor, one form); the split is shrunk BEFORE the rest are drawn so a
            // small coin at a high dial pays for fewer outputs instead of being given up
            // (D65) — and no address is drawn for an output that is never emitted.
            let first = addresses.next_address().ok_or(Error::InsufficientAddresses {
                needed: n_wanted,
                drawn: 0, // for THIS tx; the source itself is at zero
            })?;
            let per_output_vb = output_vbytes(&first);
            let vb_for = |n: usize| TX_OVERHEAD_VB + group.input_vbytes() + n as u64 * per_output_vb;
            let fee_for = |n: usize, rate: f64| (vb_for(n) as f64 * rate).ceil() as u64;

            // D65 per-coin rule, decided at the un-jittered market center with the cheapest
            // shape (one output), so the verdict is a function of the coin and the rate
            // alone: the preview and the real plan agree on what is skipped, and a retry
            // after a skip never drops a coin an earlier attempt kept (a verdict on the
            // jittered draw cascaded — 20 borderline coins could all be lost to re-rolls).
            let cheapest = fee_for(1, clamp_market(fee.market_sat_per_vb, band_cap));
            if exceeds_coin_fee_limit(amount_sats, cheapest) {
                return Err(Error::UneconomicalUtxo {
                    outpoint: group.name().to_string(),
                    amount_sats,
                    fee_sats: cheapest,
                });
            }
            // The jittered rate then shapes the tx: shrink the split while it overshoots
            // the coin's share; for the last output the rate itself is capped below —
            // jitter varies a coin's fee below its share, never above it (the same posture
            // as the band ceiling).
            // D109: the smallest output applies to what is left AFTER the fee — the cap on
            // `n_wanted` saw the whole coin, so a coin just above k × floor would otherwise
            // draw an address and pay a fee for an output `split_amount_min` then drops.
            let below_floor = |n: usize, rate: f64| {
                floor > DUST_SATS && amount_sats.saturating_sub(fee_for(n, rate)) / floor < n as u64
            };
            let mut n_outputs = n_wanted;
            while n_outputs > 1
                && (exceeds_coin_fee_limit(amount_sats, fee_for(n_outputs, fee_rate))
                    || below_floor(n_outputs, fee_rate))
            {
                n_outputs -= 1;
            }
            let mut addrs: Vec<String> = Vec::with_capacity(n_outputs);
            addrs.push(first);
            while addrs.len() < n_outputs {
                let addr = addresses.next_address().ok_or(Error::InsufficientAddresses {
                    needed: n_outputs,
                    drawn: addrs.len(),
                })?;
                addrs.push(addr);
            }

            // Estimate fee for this tx shape; spend the group entirely (no old-seed change).
            let vb = estimate_vbytes(group.input_vbytes(), &addrs);
            let mut fee_sats = (vb as f64 * fee_rate).ceil() as u64;
            if exceeds_coin_fee_limit(amount_sats, fee_sats) {
                // A jitter draw above the share (or a rarer output form than the first
                // address suggested): pay just under the share — a random 1–997 sats
                // below it, never below a market-level rate (D106; it used to be exactly
                // the share, a visible ⌊input/5⌋). The center already fits (`cheapest` ≤
                // share ⇒ share / vb ≥ the market rate for one output).
                fee_sats = capped_coin_fee(amount_sats, vb, clamp_market(fee.market_sat_per_vb, band_cap), rng);
                fee_rate = fee_sats as f64 / vb as f64;
                hi = hi.min(fee_rate);
                lo = lo.min(hi);
            }
            let spendable = amount_sats.checked_sub(fee_sats).ok_or(Error::DustUtxo {
                outpoint: group.name().to_string(),
                amount_sats,
            })?;
            if spendable < DUST_SATS {
                return Err(Error::DustUtxo {
                    outpoint: group.name().to_string(),
                    amount_sats,
                });
            }

            // Split `spendable` into n_outputs decorrelated amounts. `fold_dust` may merge
            // sub-dust parts, so pair amounts with the drawn addresses by index (an address
            // drawn for a folded part is simply skipped — never reused later).
            let amounts = split_amount_min(spendable, n_outputs, floor, rng)?;
            let outputs: Vec<PlannedOutput> = amounts
                .into_iter()
                .zip(addrs)
                .map(|(amt, addr)| PlannedOutput {
                    amount_sats: amt,
                    to_address: addr,
                })
                .collect();

            // Schedule: advance the clock by a Poisson-ish interval scaled by the dial, then
            // give this tx a window [not_before, not_after] — the one step
            // [`schedule_spread`] repeats to say how long plans at this pace usually run, and
            // [`pace_slots`] repeats when a running plan's pace is changed (D126).
            let (not_before, not_after) = next_slot(dial, &mut clock, rng);

            txs.push(PlannedTx {
                seq: i,
                inputs: group.coins().iter().map(|c| c.outpoint.clone()).collect(),
                is_two_input_exception: false,
                outputs,
                not_before,
                not_after,
                fee_band_sat_per_vb: (lo, hi),
                key_exposure: Some(group.key_exposure()),
            });

            total_input += amount_sats;
        }

        // Plan-wide: no output amount may be a round multiple or repeat another output
        // anywhere in the plan. The per-tx pass inside `split_amount` cannot see sibling
        // txs, skips n=1 entirely, and runs before the rebalance/fold steps that can
        // reintroduce offenders. Each tx's nudges are capped at the fee headroom the
        // per-coin rule leaves it (D65), so "keeps at least 80%" survives the pass.
        let input_amount: std::collections::HashMap<&String, u64> =
            order.iter().flat_map(AddressGroup::coins).map(|u| (&u.outpoint, u.amount_sats)).collect();
        let fee_headroom: Vec<u64> = txs
            .iter()
            .map(|t| {
                let in_sum: u64 = t.inputs.iter().map(|i| input_amount[i]).sum();
                let out_sum: u64 = t.outputs.iter().map(|o| o.amount_sats).sum();
                max_coin_fee(in_sum).saturating_sub(in_sum - out_sum)
            })
            .collect();
        enforce_nonround_unique_amounts(&mut txs, &fee_headroom, floor, rng);

        // Nudges move value from outputs into fees (the engine derives fee as
        // input − Σoutputs), so the fee total must come from the final amounts.
        let total_fee: u64 = txs
            .iter()
            .map(|t| {
                let in_sum: u64 = t.inputs.iter().map(|i| input_amount[i]).sum();
                let out_sum: u64 = t.outputs.iter().map(|o| o.amount_sats).sum();
                in_sum - out_sum
            })
            .sum();

        let completion = txs.iter().map(|t| t.not_after).max().unwrap_or(fee.now_unix);
        let tx_count = txs.len();
        let (score, mut notes) = privacy_score(&txs, dial, total_input, shape);
        let first = order.iter().filter(|g| g.key_exposure().goes_first()).count();
        if send_order == SendOrder::KeyVisibleFirst && first > 0 && first < order.len() {
            notes.push_str(" Key-visible coins leave first by request: the order can hint that these sends belong together.");
        }

        Ok(MigrationPlan {
            txs,
            tx_count,
            total_input_sats: total_input,
            total_fee_sats: total_fee,
            completion_unix: completion,
            privacy_score: score,
            privacy_notes: notes,
        })
    }

    /// [`Self::plan_with_band_cap`] over the coins that are worth moving (D65): a coin the
    /// planner refuses as [`Error::DustUtxo`] (the fee would swallow it) or
    /// [`Error::UneconomicalUtxo`] (it would keep less than 80% of itself even as a single
    /// output) is dropped and the planner re-runs — each attempt on a FRESH address source
    /// over `addresses`, so a failed attempt's draws are never counted as consumed. Bounded:
    /// every retry removes one coin, or all the coins of one address (of one part, when they
    /// are too many for one tx), which are judged by their total. A coin not worth the input it adds to the others on its address is
    /// dropped before that and the others go without it. A single small coin (anyone can send
    /// 600 sats to a public old address) therefore never blocks the whole plan; when every
    /// coin is uneconomical the result is [`Error::NothingEconomical`] with the totals. The skipped
    /// coins come back with the plan so no caller can lose them silently.
    ///
    /// Before any of that, every coin with `confirmations == 0` is set aside as
    /// [`SkipReason::Unconfirmed`] (D68, `decisions.md` #11): an unconfirmed deposit can
    /// vanish before it mines, and a plan built on it would fail at build/broadcast with the
    /// coin claimed until a reset — a griefing surface on a public old address. Such a coin
    /// is reported like any skipped coin and enters the next plan once mined. A set with no
    /// confirmed coin at all is [`Error::NothingConfirmed`], never an empty plan.
    pub fn plan_skipping_uneconomical<R: Rng>(
        utxos: &[InputUtxo],
        addresses: &[String],
        dial: Dial,
        fee: &FeeContext,
        band_cap_sat_per_vb: f64,
        rng: &mut R,
    ) -> Result<PlanOutcome> {
        Self::plan_skipping_uneconomical_shaped(utxos, addresses, dial, fee, band_cap_sat_per_vb, OutputShape::Split, rng)
    }

    /// [`Self::plan_skipping_uneconomical`] with an explicit [`OutputShape`] (decision #13).
    /// The skip verdicts are shape-independent by construction: the per-coin rule is judged
    /// on the one-output shape whatever the caller asked for.
    pub fn plan_skipping_uneconomical_shaped<R: Rng>(
        utxos: &[InputUtxo],
        addresses: &[String],
        dial: Dial,
        fee: &FeeContext,
        band_cap_sat_per_vb: f64,
        shape: OutputShape,
        rng: &mut R,
    ) -> Result<PlanOutcome> {
        Self::plan_skipping_uneconomical_shaped_min(utxos, addresses, dial, fee, band_cap_sat_per_vb, shape, DUST_SATS, rng)
    }

    /// [`Self::plan_skipping_uneconomical_shaped`] with a smallest output (D109, see
    /// [`Self::plan_shaped_min`]). The skip verdicts do not depend on it: they are judged on
    /// the one-output shape.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_skipping_uneconomical_shaped_min<R: Rng>(
        utxos: &[InputUtxo],
        addresses: &[String],
        dial: Dial,
        fee: &FeeContext,
        band_cap_sat_per_vb: f64,
        shape: OutputShape,
        min_output_sats: u64,
        rng: &mut R,
    ) -> Result<PlanOutcome> {
        Self::plan_skipping_uneconomical_ordered(
            utxos, addresses, dial, fee, band_cap_sat_per_vb, shape, min_output_sats, SendOrder::Shuffled, rng)
    }

    /// [`Self::plan_skipping_uneconomical_shaped_min`] with an explicit [`SendOrder`]. It
    /// decides only which send gets which place: for the same random seed the same draws are
    /// made, and a plan whose sends all belong to one part is the shuffled plan.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_skipping_uneconomical_ordered<R: Rng>(
        utxos: &[InputUtxo],
        addresses: &[String],
        dial: Dial,
        fee: &FeeContext,
        band_cap_sat_per_vb: f64,
        shape: OutputShape,
        min_output_sats: u64,
        order: SendOrder,
        rng: &mut R,
    ) -> Result<PlanOutcome> {
        let mut skipped = SkippedCoins::default();
        let mut remaining: Vec<InputUtxo> = Vec::with_capacity(utxos.len());
        for u in utxos {
            if u.confirmations == 0 {
                skipped.push(u.outpoint.clone(), u.amount_sats, SkipReason::Unconfirmed);
            } else {
                remaining.push(u.clone());
            }
        }
        if remaining.is_empty() && !skipped.is_empty() {
            return Err(Error::NothingConfirmed { coins: skipped.count(), sats: skipped.sats() });
        }
        let unconfirmed_coins = skipped.count();
        if remaining.is_empty() {
            return Err(Error::EmptyUtxoSet);
        }
        let market = clamp_market(fee.market_sat_per_vb, sanitize_band_cap(band_cap_sat_per_vb));
        let (mut groups, left_behind) = AddressGroup::form(&remaining, market);
        skipped.coins.extend(left_behind);
        loop {
            if groups.is_empty() {
                let uneconomical = skipped.with_reason(SkipReason::Uneconomical);
                return Err(Error::NothingEconomical {
                    coins: uneconomical.count(),
                    sats: uneconomical.sats(),
                    market_sat_per_vb: fee.market_sat_per_vb,
                    unconfirmed_coins,
                });
            }
            let mut source = VecAddressSource::new(addresses.to_vec());
            match Self::plan_groups(&groups, &mut source, dial, fee, band_cap_sat_per_vb, shape, min_output_sats, order, rng) {
                Ok(plan) => {
                    return Ok(PlanOutcome {
                        plan,
                        addresses_consumed: addresses.len() - source.remaining(),
                        skipped,
                    })
                }
                Err(Error::DustUtxo { outpoint, .. }) | Err(Error::UneconomicalUtxo { outpoint, .. }) => {
                    let refused = groups.iter_mut().find_map(|g| g.take_part(&outpoint)).expect("the refused group or part is one of these");
                    groups.retain(|g| !g.is_empty());
                    for c in refused {
                        skipped.push(c.outpoint, c.amount_sats, SkipReason::Uneconomical);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// The effective band ceiling a caller asked for, made safe: finite, at least the minimum
/// relay rate (0.1 sat/vB since D107 — a manual range of 0.2–0.5 must not be raised past its
/// own top), and never above the absolute [`FeeContext::MAX_SAT_PER_VB`] (a caller cannot
/// raise the planner's own ceiling by passing a bigger cap; a NaN/∞ cap falls to the
/// absolute one; a zero or negative cap is garbage, not a cheap range, and stays at
/// 1 sat/vB as before D107).
fn sanitize_band_cap(cap: f64) -> f64 {
    if !cap.is_finite() {
        FeeContext::MAX_SAT_PER_VB
    } else if cap <= 0.0 {
        FeeContext::LOW_MARKET_SAT_PER_VB
    } else {
        cap.clamp(FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB, FeeContext::MAX_SAT_PER_VB)
    }
}

/// The market rate as the planner takes it: at least the minimum relay rate (0.1 sat/vB,
/// D107), at most `cap`. A market that is not a number at all — non-finite, zero or
/// negative — is garbage, not a cheap market, and stays at 1 sat/vB (relays everywhere),
/// as before D107. The un-jittered center every fee band is drawn around, and the rate the
/// D65 per-coin verdict is decided at.
fn clamp_market(market: f64, cap: f64) -> f64 {
    if market.is_finite() && market > 0.0 {
        market.clamp(FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB, cap)
    } else {
        FeeContext::LOW_MARKET_SAT_PER_VB.min(cap)
    }
}

/// The lowest rate a plan at this (clamped) market may pay (D107): the market itself below
/// [`FeeContext::LOW_MARKET_SAT_PER_VB`] — a low estimate sits at or near the node's own
/// relay and mempool minimum, so the jitter only goes up from it — and that 1 sat/vB at or
/// above it, where the ±25 % jitter runs both ways as before. Never under the minimum relay.
fn rate_floor(market: f64) -> f64 {
    // `market` comes from `clamp_market`: finite and ≥ the minimum relay, so clamp is safe.
    market.clamp(FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB, FeeContext::LOW_MARKET_SAT_PER_VB)
}

/// Fee band ±25% around market, floored at 1 sat/vB and capped at `cap` — the caller's
/// effective ceiling, already sanitized to `[1, FeeContext::MAX_SAT_PER_VB]` (audit N10;
/// post-remediation fee-band LOW).
///
/// The cap binds both BEFORE the jitter (a hostile 20 000 sat/vB Electrum estimate must not
/// become the jitter center) and AFTER it: the ceiling is a safety invariant, so jitter may
/// vary fees below it but never above — capping only the input would still let the +25%
/// jitter and the ×1.1 band top emit up to 1.375× the cap. A non-finite market falls to
/// the 1 sat/vB floor (fail-cheap, matching the old `max(1.0)` behavior on NaN).
///
/// D106: the jitter is DRAWN inside the part of ±25% that keeps the center within
/// `[1, cap]`, never drawn wide and clamped. Clamping sent every draw past an edge to the
/// edge itself: at a market of 1 sat/vB or less, half the plan landed on center 1.0 → band
/// 1.0–1.1 → a paid 1.05 sat/vB, and at a market at the cap half landed on 0.95 × cap — one
/// shared rate no wallet produces (research 2026-10-08 §3.1). Away from both edges the
/// range is the full ±25%, so the draw is unchanged there (same RNG value, same band).
/// Exactly one RNG draw either way.
fn fee_band<R: Rng>(market: f64, cap: f64, rng: &mut R) -> (f64, f64) {
    let market = clamp_market(market, cap);
    // D107: the floor is the market itself below 1 sat/vB, 1 sat/vB at or above it.
    let floor = rate_floor(market);
    // floor ≤ market ≤ cap, so jitter_lo ≤ 0 ≤ jitter_hi: the range is never empty.
    let jitter_lo = (-0.25f64).max(floor / market - 1.0);
    let jitter_hi = 0.25f64.min(cap / market - 1.0);
    let jitter = rng.gen_range(jitter_lo..=jitter_hi);
    // The clamp only absorbs float rounding at the edges now; it no longer piles draws.
    let center = (market * (1.0 + jitter)).clamp(floor, cap);
    let lo = (center * 0.9).max(floor);
    let hi = (center * 1.1).min(cap);
    (lo, hi.max(lo))
}

/// D106: the fee a coin pays when its jittered rate would take more than its per-coin
/// share ([`max_coin_fee`]). It used to be exactly the share — `⌊input / 5⌋`, a visible
/// constant on every capped transaction (privacy audit M, "exact-20% pin"). It is now the
/// share minus a random 1–997 sats, never below `vb × max(rate_floor(market), 0.9 × market)`
/// — the bottom of an un-jittered band at the market rate (the market itself below 1 sat/vB,
/// D107) — so a capped coin still pays a market-level rate.
/// That floor is within the share on the one-output shape this path normally runs on: the
/// D65 verdict already guaranteed `⌈vb × market⌉ ≤ share` there. When the share sits at or
/// below the floor (no room, or a larger shape than the verdict judged) the fee stays at
/// the share — the old behaviour, never more.
fn capped_coin_fee<R: Rng>(amount_sats: u64, vb: u64, market: f64, rng: &mut R) -> u64 {
    let share = max_coin_fee(amount_sats);
    let floor_rate = (0.9 * market).max(rate_floor(market));
    let floor_fee = (vb as f64 * floor_rate).ceil() as u64;
    let room = share.saturating_sub(floor_fee).min(997);
    if room == 0 {
        return share;
    }
    share - rng.gen_range(1..=room)
}

/// Relative weights of a split coin getting 1, 2, 3 or 4 outputs (D106). Two dominates
/// because one input paying two outputs reads as the ordinary "payment + change" spend;
/// one output reads as a self-transfer and four is rare in ordinary traffic, so both stay
/// minorities. The draw ignores the coin's amount and the dial on purpose: the old rule
/// (`1 + [>0.05 BTC] + [>0.5 BTC] + round(dial/5) + {0,1}`) gave every coin above 0.5 BTC
/// exactly four outputs at the default dial — a staircase an observer reads off the public
/// input amounts — and coupled the output count to the timing dial, so estimating the gap
/// rate predicted the count (privacy audit H-8; research 2026-10-08 §3.2).
const OUTPUT_COUNT_WEIGHTS: [u32; MAX_OUTPUTS] = [10, 60, 22, 8];

/// Draw how many outputs to split a coin into: one draw from [`OUTPUT_COUNT_WEIGHTS`],
/// independent of the coin and the dial (D106). The D65 shrink in [`Planner::plan`] may
/// still lower it for a coin whose fee share cannot pay for that many outputs, and
/// `fold_dust` may merge a sub-dust part — a real plan can only ever have fewer.
fn choose_output_count<R: Rng>(rng: &mut R) -> usize {
    let total: u32 = OUTPUT_COUNT_WEIGHTS.iter().sum();
    let mut x = rng.gen_range(0..total);
    for (i, w) in OUTPUT_COUNT_WEIGHTS.iter().enumerate() {
        if x < *w {
            return i + 1;
        }
        x -= w;
    }
    MAX_OUTPUTS
}

/// The `(min, max)` number of outputs [`Planner::plan`] can give a coin, before the D65
/// shrink and dust folding (both only ever lower it). Since D106 the count is one draw that
/// ignores the amount and the dial, so this is `(1, MAX_OUTPUTS)` for every coin; the
/// parameters stay for the API's shape. The plan preview (D55) reports it.
pub fn output_count_range(_amount_sats: u64, _dial: Dial) -> (usize, usize) {
    (1, MAX_OUTPUTS)
}

/// D109: the `(min, max)` outputs a coin can get under a smallest output — at most
/// `amount / min_output_sats` (at least one), and exactly one for whole coins.
pub fn output_count_range_min(amount_sats: u64, shape: OutputShape, min_output_sats: u64) -> (usize, usize) {
    match shape {
        OutputShape::Whole => (1, 1),
        OutputShape::Split if min_output_sats > DUST_SATS => {
            (1, MAX_OUTPUTS.min(((amount_sats / min_output_sats) as usize).max(1)))
        }
        OutputShape::Split => (1, MAX_OUTPUTS),
    }
}

/// [`output_count_range`] under an explicit [`OutputShape`]: whole coins are always
/// exactly one output, whatever the amount or dial.
pub fn output_count_range_shaped(amount_sats: u64, dial: Dial, shape: OutputShape) -> (usize, usize) {
    match shape {
        OutputShape::Split => output_count_range(amount_sats, dial),
        OutputShape::Whole => (1, 1),
    }
}

/// Approximate vbytes one output to `addr` adds to a transaction — public for the plan
/// preview's "each extra output costs ≈ N sats at this fee rate" guidance.
pub fn estimate_output_vbytes(addr: &str) -> u64 {
    output_vbytes(addr)
}

/// Split `total` into `n` non-round, non-repeated, dust-free amounts.
///
/// Uses random cut points, then nudges amounts off round numbers and ensures uniqueness and
/// the dust floor. The last output absorbs any remainder so the sum is exact.
fn split_amount<R: Rng>(total: u64, n: usize, rng: &mut R) -> Result<Vec<u64>> {
    if n == 1 {
        return Ok(vec![total]);
    }
    // Random cut points in (0, total), sorted, yield n parts.
    let mut cuts: Vec<u64> = (0..n - 1).map(|_| rng.gen_range(1..total)).collect();
    cuts.sort_unstable();
    cuts.dedup();

    // Build parts from cuts.
    let mut parts = Vec::with_capacity(n);
    let mut prev = 0u64;
    for &c in &cuts {
        parts.push(c - prev);
        prev = c;
    }
    parts.push(total - prev);

    // If dedup collapsed parts, top up from the largest until we have n.
    while parts.len() < n {
        parts.push(0);
    }

    // Nudge off round numbers, enforce dust, and rebalance so the sum stays exact.
    de_round_and_rebalance(&mut parts, total, rng);

    // Final dust check: any part below dust is folded into the largest part.
    fold_dust(&mut parts);

    Ok(parts)
}

/// D109: [`split_amount`] with a smallest part. At or below the dust limit it IS
/// [`split_amount`] (same draws, same parts). Above it, the count is capped at what the
/// total can give (`total / floor`, at least one), every part starts at `floor` and the rest
/// is cut at random cut points (the same uniform split [`split_amount`] uses, over the
/// spare), the parts are moved off round values like any split, and a part the rebalance
/// pushed under the floor is folded into the largest — so every part of a multi-part split
/// is at least `floor`, and the sum is exact.
fn split_amount_min<R: Rng>(total: u64, n: usize, floor: u64, rng: &mut R) -> Result<Vec<u64>> {
    if floor <= DUST_SATS {
        return split_amount(total, n, rng);
    }
    let n = n.min(((total / floor) as usize).max(1));
    if n <= 1 {
        return Ok(vec![total]);
    }
    let spare = total - floor * n as u64;
    let mut cuts: Vec<u64> = (0..n - 1).map(|_| rng.gen_range(0..=spare)).collect();
    cuts.sort_unstable();
    let mut parts = Vec::with_capacity(n);
    let mut prev = 0u64;
    for &c in &cuts {
        parts.push(floor + (c - prev));
        prev = c;
    }
    parts.push(floor + (spare - prev));
    de_round_and_rebalance_floor(&mut parts, total, floor, rng);
    fold_below(&mut parts, floor);
    Ok(parts)
}

/// Move each part off a "round" boundary ([`ROUND_SATS`] multiples) and break exact repeats,
/// while keeping the total exact. Best-effort and per-call only: the rebalance below and
/// `fold_dust` after it can reintroduce offenders, and this pass cannot see other txs —
/// [`enforce_nonround_unique_amounts`] provides the plan-wide guarantee.
fn de_round_and_rebalance<R: Rng>(parts: &mut [u64], total: u64, rng: &mut R) {
    de_round_and_rebalance_floor(parts, total, DUST_SATS, rng)
}

/// [`de_round_and_rebalance`] that never nudges a part DOWN below `floor` (D109; the dust
/// limit for an ordinary split — then identical to the original).
fn de_round_and_rebalance_floor<R: Rng>(parts: &mut [u64], total: u64, floor: u64, rng: &mut R) {
    let mut seen = std::collections::HashSet::new();
    for p in parts.iter_mut() {
        // Nudge off round multiples and off values we've already used.
        let mut guard = 0;
        while (*p % ROUND_SATS == 0 || seen.contains(p)) && guard < 32 {
            let delta = rng.gen_range(1..=9_999u64);
            // Randomly add or subtract, keeping the value positive.
            if rng.gen_bool(0.5) && *p > delta + floor {
                *p -= delta;
            } else {
                *p += delta;
            }
            guard += 1;
        }
        seen.insert(*p);
    }
    // Rebalance so the sum equals `total` EXACTLY. The old form subtracted any excess from
    // the last part with saturating_sub — when the last part was smaller than the excess it
    // silently left the sum above `total`, producing outputs that exceed input − fee (an
    // unbuildable transaction). Deficits go to the largest part; excess drains from the
    // largest parts (never below 1 sat — `fold_dust` absorbs anything tiny afterwards).
    let sum: u64 = parts.iter().sum();
    if sum < total {
        if let Some(max) = parts.iter_mut().max() {
            *max += total - sum;
        }
    } else if sum > total {
        let mut excess = sum - total;
        while excess > 0 {
            let Some(max) = parts.iter_mut().max() else { break };
            let take = excess.min(max.saturating_sub(1));
            if take == 0 {
                break; // every part is 1 sat — unreachable for real (≥ dust) totals
            }
            *max -= take;
            excess -= take;
        }
    }
}

/// Fold any sub-dust part into the largest part, preserving the total.
fn fold_dust(parts: &mut Vec<u64>) {
    fold_below(parts, DUST_SATS)
}

/// Fold any part below `floor` into the largest part, preserving the total (D109: the
/// smallest output; [`fold_dust`] is this at the dust limit).
fn fold_below(parts: &mut Vec<u64>, floor: u64) {
    if parts.len() <= 1 {
        return;
    }
    // Remove sub-floor parts (except keep at least one), adding their value to the max part.
    let mut dust_sum = 0u64;
    let mut kept = Vec::with_capacity(parts.len());
    for &p in parts.iter() {
        if p < floor {
            dust_sum += p;
        } else {
            kept.push(p);
        }
    }
    if kept.is_empty() {
        // Everything was dust; keep the original total in one part.
        kept.push(parts.iter().sum());
        dust_sum = 0;
    }
    if dust_sum > 0 {
        if let Some(max) = kept.iter_mut().max() {
            *max += dust_sum;
        }
    }
    *parts = kept;
}

/// Plan-wide amount enforcement: no output amount anywhere in the plan may be a round
/// multiple ([`ROUND_SATS`]) or repeat another output's amount. Runs after every per-tx
/// mutation, so it is the invariant's single point of truth — `split_amount`'s de-round is
/// per-call best effort (its `seen` set is local, the n=1 path skips it, and the
/// rebalance/`fold_dust` steps after it can recreate offenders, e.g. parts [10000, 9000]
/// with excess 1000 drain to [9000, 9000]).
///
/// An offending amount is nudged by subtracting a small random delta: the delta goes to the
/// fee (the engine derives fee as input − Σoutputs), so the per-tx sum stays exact by
/// construction, and the delta is capped at the output's dust headroom so the floor holds
/// — and at the tx's remaining `fee_headroom` (D65: the sats its coin may still lose
/// before the per-coin fee share is breached; a caller with no such bound passes
/// `u64::MAX`). An output that cannot be nudged down moves instead by a transfer from its
/// tx's largest sibling (Σoutputs — and hence the fee — unchanged); a 1-output tx at the
/// floor stays as-is (tiny UTXO, residual risk accepted). A same-amount pair is a privacy
/// smell, never an invalid transaction, so the bounded loop accepts any residue at the cap
/// rather than fail the plan.
fn enforce_nonround_unique_amounts<R: Rng>(txs: &mut [PlannedTx], fee_headroom: &[u64], floor: u64, rng: &mut R) {
    // D109: an output at or above the smallest output is never nudged under it; one already
    // below it (a whole coin smaller than the minimum) keeps the dust floor.
    let floor_of = |amt: u64| if amt >= floor { floor } else { DUST_SATS };
    const MAX_PASSES: usize = 32;
    let mut fee_headroom: Vec<u64> = fee_headroom.to_vec();
    debug_assert_eq!(fee_headroom.len(), txs.len(), "one fee headroom per tx");
    for _ in 0..MAX_PASSES {
        let mut seen = std::collections::HashSet::new();
        let mut clean = true;
        let mut changed = false;
        for (t, tx) in txs.iter_mut().enumerate() {
            for i in 0..tx.outputs.len() {
                let amt = tx.outputs[i].amount_sats;
                if amt % ROUND_SATS == 0 || seen.contains(&amt) {
                    clean = false;
                    let headroom = amt.saturating_sub(floor_of(amt)).min(fee_headroom[t]);
                    if headroom >= 1 {
                        let delta = rng.gen_range(1..=headroom.min(997));
                        tx.outputs[i].amount_sats -= delta;
                        fee_headroom[t] -= delta;
                        changed = true;
                    } else if let Some(j) = largest_sibling(&tx.outputs, i) {
                        let sib_headroom = tx.outputs[j].amount_sats.saturating_sub(floor_of(tx.outputs[j].amount_sats));
                        if sib_headroom >= 1 {
                            let delta = rng.gen_range(1..=sib_headroom.min(997));
                            tx.outputs[j].amount_sats -= delta;
                            tx.outputs[i].amount_sats += delta;
                            changed = true;
                        }
                        // Sibling at the floor too (all-dust tx): leave it.
                    }
                }
                seen.insert(tx.outputs[i].amount_sats);
            }
        }
        // Clean pass: done. Dirty pass with no change: every offender is unfixable without
        // breaching dust — further passes cannot help, accept the residue.
        if clean || !changed {
            break;
        }
    }
}

/// Index of the largest output excluding `skip`, or `None` for a 1-output tx.
fn largest_sibling(outputs: &[PlannedOutput], skip: usize) -> Option<usize> {
    outputs
        .iter()
        .enumerate()
        .filter(|(j, _)| *j != skip)
        .max_by_key(|(_, o)| o.amount_sats)
        .map(|(j, _)| j)
}

/// Poisson-ish inter-transaction interval (seconds), scaled by the dial.
///
/// Higher dial → longer mean gap (more timing cover). Biased away from exact round numbers.
/// We approximate a Poisson process via an exponential draw: -ln(U) * mean.
fn inter_tx_interval<R: Rng>(dial: Dial, rng: &mut R) -> u64 {
    let mean = gap_mean_secs(dial);
    let u: f64 = rng.gen_range(0.0001..1.0);
    let gap = (-u.ln() * mean) as u64;
    // Avoid exact clock boundaries by adding a small non-round offset.
    gap + rng.gen_range(17..=997)
}

/// The MEAN inter-transaction gap at a dial: ~30 min at dial 1 rising exponentially to
/// ~3 days at dial 10 (each step right multiplies it by 144^(1/9) ≈ 1.74).
fn gap_mean_secs(dial: Dial) -> f64 {
    let min_gap = 30 * 60; // 30 min
    let max_gap = 3 * 24 * 3600; // 3 days
    let t = (dial.value() - 1) as f64 / (Dial::MAX - 1) as f64; // 0..1
    min_gap as f64 * ((max_gap as f64 / min_gap as f64).powf(t))
}

/// The expected (mean) gap between consecutive transactions at `dial`, in seconds — what
/// the exponential draws in [`Planner::plan`] average to. Public for the plan preview: a
/// single seeded sample of a Poisson schedule says little; the mean is what the dial sets.
pub fn expected_gap_secs(dial: Dial) -> u64 {
    gap_mean_secs(dial).round() as u64
}

/// One transaction's place in the schedule: the clock advances by a Poisson-ish gap, then
/// the window [not_before, not_after] is drawn. The planner calls this once per
/// transaction (gap first, window second — the draw order seeded plans depend on), and
/// [`schedule_spread`] and [`pace_slots`] repeat it, so neither the range the dial screen
/// shows nor a re-paced plan (D126) can drift from the schedule a real plan gets.
fn next_slot<R: Rng>(dial: Dial, clock: &mut u64, rng: &mut R) -> (u64, u64) {
    *clock += inter_tx_interval(dial, rng);
    let window = schedule_window(dial, rng);
    (*clock, *clock + window)
}

/// How long a plan of `n_txs` transactions at `dial` usually runs, as offsets from Start
/// in seconds: the 10th, 50th and 90th percentile of `draws` simulated schedules.
///
/// One plan's schedule is a random draw (exponential gaps — one gap can be ~9× the mean),
/// so a single sample, like the dial screen's old fixed-seed dry run, can sit far from what
/// a real plan gets: 2× either way at a handful of coins (Leo saw ≈14 days on the dial,
/// then ~28 after Create, 2026-11-25). The range is what the dial actually sets; eight
/// plans in ten land inside `[p10, p90]`. Timing only: the amount draws a real plan makes
/// in between do not change the schedule's distribution.
pub(crate) fn schedule_spread<R: Rng>(n_txs: usize, dial: Dial, draws: usize, rng: &mut R) -> ScheduleSpread {
    if n_txs == 0 || draws == 0 {
        return ScheduleSpread::default();
    }
    let mut first = Vec::with_capacity(draws);
    let mut completion = Vec::with_capacity(draws);
    for _ in 0..draws {
        let mut clock = 0u64;
        let mut end = 0u64;
        for i in 0..n_txs {
            let (nb, na) = next_slot(dial, &mut clock, rng);
            if i == 0 {
                first.push(nb);
            }
            end = end.max(na); // the plan's completion is its latest window close
        }
        completion.push(end);
    }
    ScheduleSpread { first_window: percentiles(&mut first), completion: percentiles(&mut completion) }
}

/// A fresh schedule for `n_txs` transactions at `dial`, as `(not_before, not_after)`
/// offsets in seconds from the moment it is laid, earliest first (D126: changing the pace
/// of a started plan). The same draws [`Planner::plan`] makes, from a clock at zero — so
/// the first window opens one random gap after the change, like Start's first window, and
/// a re-paced plan is indistinguishable in timing from one created at that pace.
pub(crate) fn pace_slots<R: Rng>(n_txs: usize, dial: Dial, rng: &mut R) -> Vec<(u64, u64)> {
    let mut clock = 0u64;
    (0..n_txs).map(|_| next_slot(dial, &mut clock, rng)).collect()
}

/// When the sends of a [`pace_slots`] schedule usually go out, as offsets from the change in
/// seconds: the 10th, 50th and 90th percentile, over `draws` simulated schedules, of the
/// first window's opening and the last window's opening. A send leaves when its window
/// opens (the scheduler's next beat), so the openings — not the closes — are what the
/// screen promises. Eight schedules in ten land inside `[p10, p90]`.
pub(crate) fn send_spread<R: Rng>(n_txs: usize, dial: Dial, draws: usize, rng: &mut R) -> SendSpread {
    if n_txs == 0 || draws == 0 {
        return SendSpread::default();
    }
    let mut first = Vec::with_capacity(draws);
    let mut last = Vec::with_capacity(draws);
    for _ in 0..draws {
        let slots = pace_slots(n_txs, dial, rng);
        first.push(slots.first().map(|s| s.0).unwrap_or(0));
        last.push(slots.iter().map(|s| s.0).max().unwrap_or(0));
    }
    SendSpread { first_send: percentiles(&mut first), last_send: percentiles(&mut last) }
}

/// p10, p50, p90 (nearest rank) of a non-empty sample.
pub(crate) fn percentiles(v: &mut [u64]) -> [u64; 3] {
    v.sort_unstable();
    let at = |q: f64| v[((v.len() - 1) as f64 * q).round() as usize];
    [at(0.1), at(0.5), at(0.9)]
}

/// The broadcast window length (seconds) for a tx — how long the engine has to get it out.
fn schedule_window<R: Rng>(dial: Dial, rng: &mut R) -> u64 {
    // Window shrinks as the dial RISES: a high dial already spreads txs with long inter-tx
    // gaps, so each tx can be pinned to a tight slot; at a low dial the gaps are short and
    // the wide window supplies the timing jitter instead.
    let base = 3600 * (12 - dial.value() as u64).max(2); // dial 1 → ~11h, dial 10 → ~2h
    base + rng.gen_range(0..1800)
}

/// Compute a privacy score (0..1) and explanatory notes. Under [`OutputShape::Whole`] the
/// split factor is zero by construction and the notes say plainly what was given up.
fn privacy_score(txs: &[PlannedTx], dial: Dial, total_input: u64, shape: OutputShape) -> (f64, String) {
    let n = txs.len();
    // Heuristic: more txs, more outputs, and a higher dial → higher score.
    let avg_outputs = txs.iter().map(|t| t.outputs.len()).sum::<usize>() as f64 / n.max(1) as f64;
    let split_factor = (avg_outputs - 1.0) / (MAX_OUTPUTS as f64 - 1.0); // 0..1
    let dial_factor = dial.value() as f64 / 10.0;
    let count_factor = (n as f64 / 20.0).min(1.0); // more txs (up to ~20) helps

    let score = (0.4 * dial_factor + 0.35 * split_factor + 0.25 * count_factor).clamp(0.0, 1.0);

    let notes = match shape {
        OutputShape::Split => format!(
            "Plan: {n} txs over the schedule, avg {avg_outputs:.1} outputs/tx, dial {}/10. \
             Defeats casual linkage, timing & amount correlation, and address-reuse clustering. \
             Does NOT defeat a well-resourced chain-analysis adversary (use CoinJoin/CoinSwap for \
             that threat model). Total moved: {} sats.",
            dial.value(),
            total_input
        ),
        OutputShape::Whole => format!(
            "Plan: {n} txs over the schedule, WHOLE COINS — one output per transaction \
             (a coin, or the coins of one address together, moves to one fresh address, minus \
             the fee), dial {}/10. Amounts are NOT decorrelated by choice: an observer can pair \
             old coins with new ones by amount. Timing cover, fresh addresses and the rule that \
             coins on different addresses never share a transaction still apply. Does NOT \
             defeat a well-resourced chain-analysis adversary. Total moved: {} sats.",
            dial.value(),
            total_input
        ),
    };
    (score, notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn planned_tx(seq: usize, amounts: Vec<u64>) -> PlannedTx {
        PlannedTx {
            seq,
            inputs: vec![format!("{seq:064x}:0")],
            is_two_input_exception: false,
            outputs: amounts
                .into_iter()
                .enumerate()
                .map(|(i, amount_sats)| PlannedOutput {
                    amount_sats,
                    to_address: format!("bc1qtest{seq}x{i}"),
                })
                .collect(),
            not_before: 0,
            not_after: 1,
            fee_band_sat_per_vb: (1.0, 2.0),
            key_exposure: None,
        }
    }

    impl PlannedTx {
        /// Fee this tx pays given its single input's value (input − Σoutputs).
        fn fee_sats_hint(&self, input_sats: u64) -> u64 {
            input_sats - self.outputs.iter().map(|o| o.amount_sats).sum::<u64>()
        }
    }

    fn assert_amounts_clean(txs: &[PlannedTx]) {
        let mut seen = std::collections::HashSet::new();
        for tx in txs {
            for o in &tx.outputs {
                assert!(o.amount_sats >= DUST_SATS, "sub-dust output: {}", o.amount_sats);
                assert_ne!(o.amount_sats % ROUND_SATS, 0, "round amount: {}", o.amount_sats);
                assert!(seen.insert(o.amount_sats), "repeated amount: {}", o.amount_sats);
            }
        }
    }

    /// The excess drain in `de_round_and_rebalance` runs after its uniqueness pass and can
    /// collapse distinct parts into an exact pair ([10000, 9000] with excess 1000 →
    /// [9000, 9000]); the plan-wide pass must break such pairs afterwards.
    #[test]
    fn excess_drain_collision_is_broken_plan_wide() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(3);
        let mut parts = vec![10_000u64, 9_000];
        de_round_and_rebalance(&mut parts, 18_000, &mut rng);
        assert_eq!(parts, vec![9_000, 9_000], "the drain reproduces the collision");

        let mut txs = vec![planned_tx(0, parts)];
        let unbounded = vec![u64::MAX; txs.len()];
        enforce_nonround_unique_amounts(&mut txs, &unbounded, DUST_SATS, &mut rng);
        assert_amounts_clean(&txs);
        let out_sum: u64 = txs[0].outputs.iter().map(|o| o.amount_sats).sum();
        assert!(out_sum <= 18_000, "nudge deltas only ever shrink Σoutputs (fee absorbs them)");
    }

    /// Round multiples and cross-tx duplicates — including on 1-output txs, which
    /// `split_amount` never de-rounds — are all cleared, and Σoutputs never grows (the fee
    /// stays positive by construction).
    #[test]
    fn plan_wide_pass_breaks_round_and_cross_tx_duplicates() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(11);
        let mut txs = vec![
            planned_tx(0, vec![300_000, 123_457]), // round first output
            planned_tx(1, vec![123_457]),          // n=1 cross-tx duplicate
            planned_tx(2, vec![100_000]),          // n=1 round
        ];
        let before: Vec<u64> = txs
            .iter()
            .map(|t| t.outputs.iter().map(|o| o.amount_sats).sum())
            .collect();
        let unbounded = vec![u64::MAX; txs.len()];
        enforce_nonround_unique_amounts(&mut txs, &unbounded, DUST_SATS, &mut rng);
        assert_amounts_clean(&txs);
        for (tx, b) in txs.iter().zip(before) {
            let s: u64 = tx.outputs.iter().map(|o| o.amount_sats).sum();
            assert!(s <= b, "Σoutputs must not grow (tx {}): {s} > {b}", tx.seq);
        }
    }

    /// An output already at the dust floor cannot be nudged down; it must move by a transfer
    /// from its tx's largest sibling, leaving Σoutputs — and hence the fee — unchanged.
    #[test]
    fn dust_floor_duplicate_transfers_from_largest_sibling() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(21);
        let mut txs = vec![
            planned_tx(0, vec![546, 50_001]),
            planned_tx(1, vec![546, 70_003]), // plan-wide duplicate of tx0's floor output
        ];
        let before: Vec<u64> = txs
            .iter()
            .map(|t| t.outputs.iter().map(|o| o.amount_sats).sum())
            .collect();
        let unbounded = vec![u64::MAX; txs.len()];
        enforce_nonround_unique_amounts(&mut txs, &unbounded, DUST_SATS, &mut rng);
        assert_amounts_clean(&txs);
        for (tx, b) in txs.iter().zip(before) {
            let s: u64 = tx.outputs.iter().map(|o| o.amount_sats).sum();
            assert_eq!(s, b, "a transfer preserves Σoutputs exactly (tx {})", tx.seq);
        }
        assert!(txs[1].outputs[0].amount_sats > DUST_SATS, "the floor output moved up");
    }

    /// A 1-output tx sitting exactly at the dust floor is unfixable without breaching dust:
    /// the pass must leave it untouched and terminate (accepted residual risk).
    #[test]
    fn dust_floor_singleton_duplicate_is_accepted() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(31);
        let mut txs = vec![planned_tx(0, vec![546]), planned_tx(1, vec![546])];
        let unbounded = vec![u64::MAX; txs.len()];
        enforce_nonround_unique_amounts(&mut txs, &unbounded, DUST_SATS, &mut rng);
        assert_eq!(txs[0].outputs[0].amount_sats, 546);
        assert_eq!(txs[1].outputs[0].amount_sats, 546);
    }

    /// Identical UTXOs at dial 1 force many 1-output txs whose pre-pass amounts are
    /// input − ceil(vb·rate) — values in a band a few hundred sats wide, the worst case for
    /// cross-tx collisions. The whole plan must still carry unique, non-round amounts, and
    /// `total_fee_sats` must equal the fees the engine will derive from the final amounts.
    #[test]
    fn identical_utxo_fleet_yields_unique_nonround_outputs() {
        for seed in 0..50u64 {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            let utxos: Vec<InputUtxo> = (0..24)
                .map(|i| InputUtxo {
                    address: None,
                    outpoint: format!("{i:064x}:0"),
                    amount_sats: 60_000,
                    script_type: ScriptType::Wpkh,
                    confirmations: 6,
                    key_exposure: Default::default(),
                })
                .collect();
            let mut src = VecAddressSource::new(
                (0..24 * 6).map(|i| format!("bc1qnewaddr{i:04}")).collect(),
            );
            let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
            let plan =
                Planner::plan(&utxos, &mut src, Dial::new(1).unwrap(), &fee, &mut rng).unwrap();
            assert_amounts_clean(&plan.txs);
            let derived_fee: u64 = plan
                .txs
                .iter()
                .map(|t| 60_000 - t.outputs.iter().map(|o| o.amount_sats).sum::<u64>())
                .sum();
            assert_eq!(plan.total_fee_sats, derived_fee, "seed {seed}");
            for tx in &plan.txs {
                let out_sum: u64 = tx.outputs.iter().map(|o| o.amount_sats).sum();
                assert!(out_sum < 60_000, "positive fee (seed {seed})");
            }
        }
    }

    /// The rebalance must keep the sum EXACT even when the last part is smaller than the
    /// excess the nudges added (the old saturating_sub silently left the sum high, which
    /// materialized as outputs > input − fee: an unbuildable transaction).
    #[test]
    fn rebalance_keeps_sum_exact_even_with_tiny_last_part() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(7);
        for seed in 0..500u64 {
            let mut rng2 = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            // Round first part (forces a nudge) + tiny last part (can't absorb an excess).
            let total = 100_000 + 50 + (seed % 7);
            let mut parts = vec![100_000u64, 50 + (seed % 7)];
            de_round_and_rebalance(&mut parts, total, &mut rng2);
            assert_eq!(parts.iter().sum::<u64>(), total, "seed {seed}: {parts:?}");
        }
        // Also across fully random splits.
        for _ in 0..500 {
            let total = rng.gen_range(2_000u64..10_000_000);
            let n = rng.gen_range(2usize..=4);
            let parts = split_amount(total, n, &mut rng).unwrap();
            assert_eq!(parts.iter().sum::<u64>(), total, "split must sum exactly: {parts:?}");
            assert!(parts.iter().all(|&p| p >= DUST_SATS), "no sub-dust part: {parts:?}");
        }
    }

    /// Output weight follows the destination address form (P2TR ≠ P2WPKH), so taproot
    /// destinations no longer under-pay ~20%.
    #[test]
    fn output_vbytes_by_address_form() {
        assert_eq!(output_vbytes("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), 31); // P2WPKH
        assert_eq!(
            output_vbytes("bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297"),
            43 // P2TR
        );
        assert_eq!(output_vbytes("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"), 31);
        // P2WSH (BIP173 example addresses): a multisig destination is sized like P2TR.
        assert_eq!(output_vbytes("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3"), 43);
        assert_eq!(output_vbytes("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7"), 43);
        assert_eq!(output_vbytes("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"), 34); // P2PKH
        assert_eq!(output_vbytes("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"), 32); // P2SH
        assert_eq!(output_vbytes("weird-form"), 43); // unknown → conservative
    }

    /// The planner draws exactly as many addresses as it emits outputs (plus the rare
    /// fold_dust skip) — callers use `VecAddressSource::remaining()` to record only the
    /// consumed handout, so unused indices never burn a derivation-gap in the destination
    /// wallet (recovery under a standard gap limit must find every migrated coin).
    #[test]
    fn consumed_addresses_match_outputs() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(42);
        for _ in 0..100 {
            let n = rng.gen_range(1usize..8);
            let utxos: Vec<InputUtxo> = (0..n)
                .map(|i| InputUtxo {
                    address: None,
                    outpoint: format!("{:064x}:{}", i, i),
                    amount_sats: rng.gen_range(50_000u64..100_000_000),
                    script_type: ScriptType::Wpkh,
                    confirmations: 6,
                    key_exposure: Default::default(),
                })
                .collect();
            let provisioned = n * 6 + 8;
            let mut src = VecAddressSource::new(
                (0..provisioned).map(|i| format!("bc1qnewaddr{i:04}")).collect(),
            );
            let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
            let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
            let plan = Planner::plan(&utxos, &mut src, dial, &fee, &mut rng).unwrap();
            let consumed = provisioned - src.remaining();
            let emitted: usize = plan.txs.iter().map(|t| t.outputs.len()).sum();
            assert!(consumed >= emitted, "consumed {consumed} >= emitted {emitted}");
            assert!(
                consumed <= emitted + plan.txs.len() * (MAX_OUTPUTS - 1),
                "only fold_dust may skip addresses: consumed {consumed}, emitted {emitted}"
            );
        }
    }

    /// N10: the fee-band cap must survive the jitter. With the market at (or far above) the
    /// ceiling, the old code's +25% jitter and ×1.1 band top could emit up to 1375 sat/vB —
    /// every draw must now stay within [1, MAX]. A sane market keeps its full ±25% jitter
    /// undistorted, and pathological inputs fall to the 1 sat/vB floor, never the ceiling.
    #[test]
    fn fee_band_cap_survives_jitter() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(9);
        let max = FeeContext::MAX_SAT_PER_VB;
        for market in [FeeContext::MAX_SAT_PER_VB, 1_500.0, 20_000.0] {
            for _ in 0..200 {
                let (lo, hi) = fee_band(market, max, &mut rng);
                assert!(hi <= FeeContext::MAX_SAT_PER_VB, "market {market}: hi {hi} above cap");
                assert!(lo >= 1.0 && lo <= hi, "market {market}: malformed band ({lo}, {hi})");
            }
        }
        // Sane market: center ∈ [3.75, 6.25] for market 5 → lo ≥ 3.375, hi ≤ 6.875. The cap
        // must not shrink normal fee variation (fee policy as a fingerprint).
        for _ in 0..200 {
            let (lo, hi) = fee_band(5.0, max, &mut rng);
            assert!(lo >= 3.375 && hi <= 6.875, "sane market distorted: ({lo}, {hi})");
        }
        // NaN/∞/non-positive → the floor (≤ 1.25 × 1.1 = 1.375 at the band top).
        for market in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -5.0, 0.0] {
            let (lo, hi) = fee_band(market, max, &mut rng);
            assert!(lo >= 1.0 && hi <= 1.375 + 1e-9, "market {market}: ({lo}, {hi})");
        }
    }

    /// Post-remediation fee-band LOW: the automatic ceiling used to bound only the jitter
    /// CENTER, so a market clamped to 500 still planned bands up to 500 × 1.25 × 1.1 =
    /// 687.5 sat/vB. With the caller's cap applied after jitter, no band top may exceed the
    /// cap — for the automatic ceiling, for a manual range's top, and for any cap in
    /// between — while a market well below the cap keeps its full ±25% jitter.
    #[test]
    fn fee_band_never_exceeds_the_callers_cap_after_jitter() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(11);
        let auto = FeeContext::MAX_AUTO_SAT_PER_VB;
        for cap in [auto, 20.0, 1.0, 750.0] {
            for market in [cap, cap * 0.9, cap * 3.0, 20_000.0] {
                for _ in 0..300 {
                    let (lo, hi) = fee_band(market, cap, &mut rng);
                    assert!(hi <= cap + 1e-9, "cap {cap} market {market}: hi {hi} above the cap");
                    // D107: never below the floor — the market itself under 1 sat/vB.
                    let floor = rate_floor(clamp_market(market, cap));
                    assert!(lo >= floor - 1e-12 && lo <= hi, "cap {cap} market {market}: malformed ({lo}, {hi}) under floor {floor}");
                }
            }
        }
        // Far below the cap the cap is invisible: identical draws with and without it.
        let mut a = rand_chacha::ChaCha8Rng::seed_from_u64(12);
        let mut b = rand_chacha::ChaCha8Rng::seed_from_u64(12);
        for _ in 0..200 {
            assert_eq!(fee_band(5.0, auto, &mut a), fee_band(5.0, FeeContext::MAX_SAT_PER_VB, &mut b));
        }
        // A caller cannot raise the planner's own ceiling, and a garbage cap is not a hole.
        for cap in [5_000.0, f64::INFINITY, f64::NAN, -1.0, 0.0] {
            let s = sanitize_band_cap(cap);
            assert!((1.0..=FeeContext::MAX_SAT_PER_VB).contains(&s), "cap {cap} sanitized to {s}");
            let (_, hi) = fee_band(20_000.0, s, &mut rng);
            assert!(hi <= FeeContext::MAX_SAT_PER_VB, "cap {cap}: hi {hi}");
        }
    }

    /// The route's exact call after clamping a hostile live estimate: market AND cap at the
    /// automatic ceiling. Every planned band tops out at the ceiling — the documented
    /// "capped at 500 sat/vB" is now the band's bound, not the center's.
    #[test]
    fn hostile_estimate_plans_no_band_above_the_automatic_ceiling() {
        let auto = FeeContext::MAX_AUTO_SAT_PER_VB;
        let utxos: Vec<InputUtxo> = (0..20)
            .map(|i| InputUtxo {
                address: None,
                outpoint: format!("{:064x}:0", i + 1),
                amount_sats: 100_000_000 + i as u64 * 7_777,
                script_type: ScriptType::Wpkh,
                confirmations: 10,
                key_exposure: Default::default(),
            })
            .collect();
        for seed in 0..20u64 {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            let mut src = VecAddressSource::new((0..200).map(|i| format!("bcrt1q{i}")).collect());
            let fee = FeeContext { market_sat_per_vb: auto, now_unix: 1_700_000_000 };
            let plan = Planner::plan_with_band_cap(&utxos, &mut src, Dial::new(3).unwrap(), &fee, auto, &mut rng)
                .unwrap();
            let worst = plan.txs.iter().map(|t| t.fee_band_sat_per_vb.1).fold(0.0f64, f64::max);
            assert!(worst <= auto, "seed {seed}: band up to {worst:.1} above the automatic ceiling {auto}");
            for tx in &plan.txs {
                let (lo, hi) = tx.fee_band_sat_per_vb;
                assert!(lo >= 1.0 && lo <= hi, "seed {seed}: malformed band ({lo}, {hi})");
            }
        }
    }

    /// N10 end to end: a hostile Electrum estimate (20 000 sat/vB from a malicious public
    /// onion would burn ~8% of every 0.5 BTC UTXO) must not plan fees above the ceiling.
    /// Because the clamp binds before the jitter draw, a capped-out market plans
    /// IDENTICALLY to one exactly at the ceiling (same RNG sequence) — asserted exactly —
    /// and no tx's band may top out above the cap.
    #[test]
    fn hostile_fee_estimate_is_capped_at_the_ceiling() {
        let utxos: Vec<InputUtxo> = (0..8)
            .map(|i| InputUtxo {
                address: None,
                outpoint: format!("{i:064x}:0"),
                amount_sats: 50_000_000, // 0.5 BTC — clears dust even at the capped rate
                script_type: ScriptType::Wpkh,
                confirmations: 6,
                key_exposure: Default::default(),
            })
            .collect();
        for seed in 0..20u64 {
            let plan_at = |market: f64| {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                let mut src = VecAddressSource::new(
                    (0..8 * 6 + 8).map(|i| format!("bc1qnewaddr{i:04}")).collect(),
                );
                let fee = FeeContext { market_sat_per_vb: market, now_unix: 1_700_000_000 };
                Planner::plan(&utxos, &mut src, Dial::new(5).unwrap(), &fee, &mut rng).unwrap()
            };
            let hostile = plan_at(20_000.0);
            let capped = plan_at(FeeContext::MAX_SAT_PER_VB);
            assert_eq!(hostile, capped, "seed {seed}: the clamp must neutralize the hostile rate");
            for tx in &hostile.txs {
                let (lo, hi) = tx.fee_band_sat_per_vb;
                assert!(hi <= FeeContext::MAX_SAT_PER_VB, "seed {seed}: band hi {hi} above cap");
                assert!(lo >= 1.0 && lo <= hi, "seed {seed}: malformed band ({lo}, {hi})");
            }
            // Damage bound: at the cap the whole plan burns well under 1% of the balance —
            // vs ~8% had the 20 000 sat/vB rate been believed.
            assert!(
                hostile.total_fee_sats < hostile.total_input_sats / 100,
                "seed {seed}: fee {} of input {}",
                hostile.total_fee_sats,
                hostile.total_input_sats
            );
        }
    }

    fn wpkh_coin(tag: u64, amount_sats: u64) -> InputUtxo {
        InputUtxo {
            address: None,
            outpoint: format!("{tag:064x}:0"),
            amount_sats,
            script_type: ScriptType::Wpkh,
            confirmations: 6,
            key_exposure: Default::default(),
        }
    }

    fn addr_list(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("bc1qnewaddr{i:04}")).collect()
    }

    /// D65 per-coin rule: a coin that would keep less than 80% of itself even as a single
    /// output at the un-jittered market rate is refused with the numbers (amount, fee), not
    /// planned. A 2 000-sat P2WPKH coin at 5 sat/vB: one output is 110 vB = 550 sats, 27.5%
    /// — the same verdict and the same number on every seed (the verdict never sees the
    /// jitter), which is what lets the preview and the real plan agree.
    #[test]
    fn uneconomical_coin_is_refused_with_the_numbers() {
        let utxos = vec![wpkh_coin(1, 2_000)];
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
        for seed in 0..50u64 {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            let mut src = VecAddressSource::new(addr_list(16));
            let err = Planner::plan(&utxos, &mut src, Dial::new(3).unwrap(), &fee, &mut rng).unwrap_err();
            assert_eq!(
                err,
                Error::UneconomicalUtxo { outpoint: utxos[0].outpoint.clone(), amount_sats: 2_000, fee_sats: 550 },
                "seed {seed}"
            );
            let text = err.to_string();
            assert!(text.contains("2000 sats") && text.contains("550 sats") && text.contains("(27%)") && text.contains("uneconomical") && text.contains("20%"), "{text}");
        }
        // The verdict is on the center: a coin the center fits is planned on EVERY seed even
        // when the +25% jitter would overshoot — the draw is capped just under the share
        // instead. 2 800 sats: share 560 ≥ 550 at center; a one-output draw above the share
        // pays 560 minus a random 1–65 sats (D106: never below 110 vB × 4.5 = 495, and no
        // longer exactly the share). A capped tx is recognisable by its band: the top is cut
        // down to the rate actually paid.
        let border = vec![wpkh_coin(2, 2_800)];
        let mut capped = 0;
        let mut capped_fees = std::collections::HashSet::new();
        for seed in 0..50u64 {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            let mut src = VecAddressSource::new(addr_list(16));
            let plan = Planner::plan(&border, &mut src, Dial::new(1).unwrap(), &fee, &mut rng)
                .unwrap_or_else(|e| panic!("seed {seed}: {e}"));
            let f = plan.total_fee_sats;
            assert!(f <= 560, "seed {seed}: fee {f} above the share");
            assert!(f >= 413, "seed {seed}: fee {f} below the jitter floor");
            let tx = &plan.txs[0];
            let addrs: Vec<String> = tx.outputs.iter().map(|o| o.to_address.clone()).collect();
            let vb = estimate_vbytes(input_vbytes(ScriptType::Wpkh), &addrs);
            let (lo, hi) = tx.fee_band_sat_per_vb;
            assert!(lo >= 1.0 && lo <= hi, "seed {seed}: malformed band ({lo}, {hi})");
            if (hi - f as f64 / vb as f64).abs() < 1e-9 {
                capped += 1;
                assert_eq!(tx.outputs.len(), 1, "seed {seed}: the cap fires only once the split is down to one output");
                assert!((495..560).contains(&f), "seed {seed}: capped fee {f} not just under the 560 share");
                capped_fees.insert(f);
            }
        }
        assert!(capped > 5 && capped < 45, "the cap must fire on some draws, not all ({capped} of 50)");
        assert!(capped_fees.len() * 2 > capped, "capped fees vary — no ⌊input/5⌋ constant ({capped_fees:?} over {capped} capped)");
        // Exactly at the limit is allowed; one sat more is not.
        assert!(!exceeds_coin_fee_limit(550, 110));
        assert!(exceeds_coin_fee_limit(550, 111));
        assert_eq!(max_coin_fee(550), 110);
    }

    /// D65: a small coin is planned with FEWER outputs rather than skipped — the split
    /// shrinks until the coin keeps 80%, and only a coin that cannot even afford one output
    /// is given up. 4 000 sats at 5 sat/vB: 2–4 outputs cost 529–1 269 sats (141–203 vB),
    /// over the 800-sat share on many draws, while one output costs 413–688.
    ///
    /// The shrink is measured against the draw itself (D106): the count no longer depends
    /// on the amount, so a 0.5 BTC coin planned on the SAME seed consumes the RNG
    /// identically up to the count draw and shows what was drawn, unshrunk.
    #[test]
    fn small_coin_gets_fewer_outputs_before_being_given_up() {
        let utxos = vec![wpkh_coin(1, 4_000)];
        let big = vec![wpkh_coin(1, 50_000_000)];
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
        let mut shrunk = 0;
        for seed in 0..50u64 {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            let provisioned = 16;
            let mut src = VecAddressSource::new(addr_list(provisioned));
            let plan = Planner::plan(&utxos, &mut src, Dial::new(10).unwrap(), &fee, &mut rng)
                .unwrap_or_else(|e| panic!("seed {seed}: a coin that can afford one output is never skipped: {e}"));
            let tx = &plan.txs[0];
            assert!(tx.fee_sats_hint(4_000) * 100 <= 4_000 * FeeContext::MAX_COIN_FEE_PERCENT, "seed {seed}: {tx:?}");
            let (_, hi) = output_count_range(4_000, Dial::new(10).unwrap());
            assert!(tx.outputs.len() <= hi, "seed {seed}: more outputs than the range");
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            let drawn = Planner::plan(&big, &mut VecAddressSource::new(addr_list(provisioned)), Dial::new(10).unwrap(), &fee, &mut rng)
                .unwrap()
                .txs[0]
                .outputs
                .len();
            assert!(tx.outputs.len() <= drawn, "seed {seed}: {} outputs for a draw of {drawn}", tx.outputs.len());
            if tx.outputs.len() < drawn {
                shrunk += 1;
            }
            // No address was drawn for an output the shrink removed (only `fold_dust` may
            // still leave a drawn address unused — the bound `consumed_addresses_match_outputs`
            // pins).
            let consumed = provisioned - src.remaining();
            assert!(consumed >= tx.outputs.len() && consumed < tx.outputs.len() + MAX_OUTPUTS, "seed {seed}: consumed {consumed} for {} outputs", tx.outputs.len());
        }
        assert!(shrunk > 10, "the shrink must actually happen ({shrunk} of 50 seeds)");
    }

    /// D65 invariant, end to end through the skip loop: no planned tx burns more than the
    /// per-coin share — not even after the plan-wide de-round/unique nudges, which are
    /// capped at each coin's fee headroom. A fleet of identical 3 000-sat coins at dial 1
    /// is the worst case: 1-output txs whose amounts collide (nudges fire) and jitter draws
    /// up to 688 sats against a 600-sat share (capped, never skipped: the center fits at
    /// 550). Twelve 2 500-sat coins (share 500 < 550) are skipped — exactly those, on
    /// every seed, with their sats.
    ///
    /// D106: a capped tx pays a random 1–105 sats under the share (never below 110 vB ×
    /// 4.5 = 495), so the cap is recognised by its band — the top cut down to the rate paid
    /// before the nudges, which only ever add to the fee — not by a fee equal to the share.
    /// A nudge may still spend that headroom and land one on the share; most must not.
    #[test]
    fn every_planned_tx_keeps_the_coin_fee_share_after_nudges() {
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
        let mut utxos: Vec<InputUtxo> = (0..20).map(|i| wpkh_coin(i, 3_000)).collect();
        utxos.extend((100..112).map(|i| wpkh_coin(i, 2_500)));
        let addrs = addr_list(32 * 6 + 8);
        let mut at_share = 0;
        let mut capped = 0;
        let mut capped_fees = std::collections::HashSet::new();
        for seed in 0..40u64 {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            let out = Planner::plan_skipping_uneconomical(&utxos, &addrs, Dial::new(1).unwrap(), &fee, FeeContext::MAX_SAT_PER_VB, &mut rng)
                .unwrap_or_else(|e| panic!("seed {seed}: {e}"));
            assert_eq!(out.plan.tx_count, 20, "seed {seed}: every 3 000-sat coin is planned");
            assert_eq!(out.skipped.count(), 12, "seed {seed}: exactly the 2 500-sat coins are skipped");
            assert_eq!(out.skipped.sats(), 12 * 2_500, "seed {seed}");
            assert!(out.skipped.coins.iter().all(|c| c.amount_sats == 2_500 && c.reason == SkipReason::Uneconomical), "seed {seed}: {:?}", out.skipped);
            for t in out.plan.txs.iter() {
                let fee_sats = t.fee_sats_hint(3_000);
                let addrs: Vec<String> = t.outputs.iter().map(|o| o.to_address.clone()).collect();
                let vb = estimate_vbytes(input_vbytes(ScriptType::Wpkh), &addrs) as f64;
                if t.outputs.len() == 1 && t.fee_band_sat_per_vb.1 * vb >= 495.0 - 1e-6 && t.fee_band_sat_per_vb.1 * vb <= fee_sats as f64 + 1e-6 {
                    capped += 1;
                    capped_fees.insert(fee_sats);
                    if fee_sats == 600 {
                        at_share += 1;
                    }
                }
            }
            // Only the successful attempt's draws count (a failed attempt's never do), and
            // among those only `fold_dust` may leave a drawn address unused.
            let emitted: usize = out.plan.txs.iter().map(|t| t.outputs.len()).sum();
            assert!(out.addresses_consumed >= emitted && out.addresses_consumed <= emitted + out.plan.tx_count * (MAX_OUTPUTS - 1),
                "seed {seed}: consumed {} for {emitted} outputs", out.addresses_consumed);
            for tx in &out.plan.txs {
                let fee_sats = tx.fee_sats_hint(3_000);
                assert!(fee_sats * 100 <= 3_000 * FeeContext::MAX_COIN_FEE_PERCENT, "seed {seed}: tx {} burns {fee_sats} of 3000", tx.seq);
                assert!(fee_sats >= 413, "seed {seed}: tx {} fee {fee_sats} below the jitter floor", tx.seq);
            }
        }
        assert!(capped > 40, "the cap must fire on the high draws ({capped} capped txs)");
        assert!(at_share * 4 < capped, "a capped fee lands on the exact share only via a nudge ({at_share} of {capped})");
        assert!(capped_fees.len() > 20, "capped fees vary — no ⌊input/5⌋ constant ({} distinct)", capped_fees.len());
    }

    /// D65 reporting: the skip loop returns every dropped coin with its value (count and
    /// sats never lie), keeps the plannable ones, and when nothing is plannable answers
    /// `NothingEconomical` with the totals and the rate.
    #[test]
    fn skip_loop_reports_skipped_coins_and_refuses_an_all_uneconomical_set() {
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
        let big = wpkh_coin(1, 500_000);
        let small = wpkh_coin(2, 2_000); // uneconomical (> 20% at every draw)
        let dust = wpkh_coin(3, 600); // the fee swallows it outright
        let addrs = addr_list(3 * 6 + 8);
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(5);
        let out = Planner::plan_skipping_uneconomical(
            &[big.clone(), small.clone(), dust.clone()], &addrs, Dial::new(2).unwrap(), &fee, FeeContext::MAX_SAT_PER_VB, &mut rng,
        ).unwrap();
        assert_eq!(out.plan.tx_count, 1);
        assert_eq!(out.plan.txs[0].inputs, vec![big.outpoint.clone()]);
        assert_eq!(out.plan.total_input_sats, 500_000);
        assert_eq!(out.skipped.count(), 2);
        assert_eq!(out.skipped.sats(), 2_600);
        let mut ops = out.skipped.outpoints();
        ops.sort();
        let mut want = vec![small.outpoint.clone(), dust.outpoint.clone()];
        want.sort();
        assert_eq!(ops, want);
        assert!(out.plan.privacy_notes.contains("Total moved: 500000 sats"), "{}", out.plan.privacy_notes);

        let err = Planner::plan_skipping_uneconomical(
            &[small, dust], &addrs, Dial::new(2).unwrap(), &fee, FeeContext::MAX_SAT_PER_VB, &mut rng,
        ).unwrap_err();
        assert_eq!(err, Error::NothingEconomical { coins: 2, sats: 2_600, market_sat_per_vb: 5.0, unconfirmed_coins: 0 });
        let text = err.to_string();
        assert!(text.contains("none of the 2 coin(s) (2600 sats) can be moved at 5.00 sat/vB"), "{text}");
        assert!(!text.contains("unconfirmed"), "no unconfirmed clause when none were set aside: {text}");
    }

    /// D68 (`decisions.md` #11): a coin with zero confirmations is set aside before the
    /// planner runs — reported with its reason, never planned, never claimed — and comes
    /// back as plannable the moment it has one confirmation; the uneconomical rule still
    /// applies to the rest; an all-unconfirmed set is `NothingConfirmed`, and an
    /// all-uneconomical confirmed set names the unconfirmed coins it did not consider.
    #[test]
    fn unconfirmed_coins_are_set_aside_with_their_reason_and_never_planned() {
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
        let big = wpkh_coin(1, 500_000);
        let mut fresh = wpkh_coin(2, 300_000); // a healthy coin, but 0-conf
        fresh.confirmations = 0;
        let small = wpkh_coin(3, 2_000); // uneconomical (> 20% at every draw)
        let addrs = addr_list(3 * 6 + 8);
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(9);
        let out = Planner::plan_skipping_uneconomical(
            &[big.clone(), fresh.clone(), small.clone()], &addrs, Dial::new(2).unwrap(), &fee, FeeContext::MAX_SAT_PER_VB, &mut rng,
        ).unwrap();
        assert_eq!(out.plan.tx_count, 1);
        assert_eq!(out.plan.txs[0].inputs, vec![big.outpoint.clone()]);
        assert_eq!(out.skipped.count(), 2);
        assert_eq!(out.skipped.sats(), 302_000);
        let unconfirmed = out.skipped.with_reason(SkipReason::Unconfirmed);
        assert_eq!(unconfirmed.outpoints(), vec![fresh.outpoint.clone()]);
        assert_eq!(unconfirmed.sats(), 300_000);
        let uneconomical = out.skipped.with_reason(SkipReason::Uneconomical);
        assert_eq!(uneconomical.outpoints(), vec![small.outpoint.clone()]);
        assert_eq!(out.skipped.coins[0].reason, SkipReason::Unconfirmed, "unconfirmed coins are set aside first");

        // One confirmation later the same coin is planned like any other.
        let mut mined = fresh.clone();
        mined.confirmations = 1;
        let out = Planner::plan_skipping_uneconomical(
            &[big.clone(), mined.clone()], &addrs, Dial::new(2).unwrap(), &fee, FeeContext::MAX_SAT_PER_VB, &mut rng,
        ).unwrap();
        assert_eq!(out.plan.tx_count, 2);
        assert!(out.skipped.is_empty());

        // Nothing confirmed: a refusal that says so, not an empty plan.
        let err = Planner::plan_skipping_uneconomical(
            &[fresh.clone()], &addrs, Dial::new(2).unwrap(), &fee, FeeContext::MAX_SAT_PER_VB, &mut rng,
        ).unwrap_err();
        assert_eq!(err, Error::NothingConfirmed { coins: 1, sats: 300_000 });
        assert!(err.to_string().contains("is confirmed yet"), "{err}");

        // Confirmed coins all uneconomical + an unconfirmed one: the refusal names both.
        let err = Planner::plan_skipping_uneconomical(
            &[small.clone(), fresh], &addrs, Dial::new(2).unwrap(), &fee, FeeContext::MAX_SAT_PER_VB, &mut rng,
        ).unwrap_err();
        assert_eq!(err, Error::NothingEconomical { coins: 1, sats: 2_000, market_sat_per_vb: 5.0, unconfirmed_coins: 1 });
        assert!(err.to_string().contains("1 further coin(s) are unconfirmed"), "{err}");

        // An empty set is still the planner's own error, not a zero-conf refusal.
        assert_eq!(
            Planner::plan_skipping_uneconomical(&[], &addrs, Dial::new(2).unwrap(), &fee, FeeContext::MAX_SAT_PER_VB, &mut rng).unwrap_err(),
            Error::EmptyUtxoSet
        );
    }

    /// D65 plan-level guard arithmetic: exactly 10% passes, one sat more trips it; an empty
    /// plan is 0%.
    #[test]
    fn plan_fee_guard_arithmetic() {
        let mut plan = MigrationPlan {
            txs: Vec::new(),
            tx_count: 0,
            total_input_sats: 0,
            total_fee_sats: 0,
            completion_unix: 0,
            privacy_score: 0.0,
            privacy_notes: String::new(),
        };
        assert_eq!(plan.fee_percent(), 0.0);
        assert!(!plan.fee_exceeds_plan_limit());
        plan.total_input_sats = 45_914;
        plan.total_fee_sats = 38_881; // the signet plan-2 draft (D64 addendum 5)
        assert!(plan.fee_exceeds_plan_limit());
        assert!((plan.fee_percent() - 84.68).abs() < 0.01, "{}", plan.fee_percent());
        plan.total_input_sats = 10_000;
        plan.total_fee_sats = 1_000;
        assert!(!plan.fee_exceeds_plan_limit(), "exactly at the limit passes");
        plan.total_fee_sats = 1_001;
        assert!(plan.fee_exceeds_plan_limit());
    }

    /// The automatic (untrusted-estimate) ceiling the server clamps live estimates to must
    /// sit at or below the absolute one the planner enforces — the relation the two-tier
    /// defense depends on. Checked at compile time so a drift can't even build.
    const _AUTO_CEILING_BELOW_ABSOLUTE: () = {
        assert!(FeeContext::MAX_AUTO_SAT_PER_VB <= FeeContext::MAX_SAT_PER_VB);
        assert!(FeeContext::MAX_AUTO_SAT_PER_VB >= 1.0);
        assert!(FeeContext::MAX_SAT_PER_VB.is_finite());
    };

    /// Decision #13: `OutputShape::Whole` gives every coin exactly one output at every dial —
    /// a large coin that Split would fan out into several — with the fee band, the per-coin
    /// rule, fresh addresses and the exact-sum identity unchanged; the plan-wide pass still
    /// keeps two equal coins from producing two equal outputs; the notes say what was given
    /// up; the preview range is (1, 1); the skip verdicts do not depend on the shape.
    #[test]
    fn whole_shape_moves_each_coin_to_exactly_one_output() {
        let utxos = vec![
            InputUtxo { address: None, outpoint: "a:0".into(), amount_sats: 80_000_000, script_type: ScriptType::Wpkh, confirmations: 6, key_exposure: Default::default() },
            InputUtxo { address: None, outpoint: "b:0".into(), amount_sats: 80_000_000, script_type: ScriptType::Wpkh, confirmations: 6, key_exposure: Default::default() },
            InputUtxo { address: None, outpoint: "c:1".into(), amount_sats: 700_000, script_type: ScriptType::Tr, confirmations: 6, key_exposure: Default::default() },
            InputUtxo { address: None, outpoint: "d:0".into(), amount_sats: 600, script_type: ScriptType::Wpkh, confirmations: 6, key_exposure: Default::default() }, // uneconomical
        ];
        let addrs: Vec<String> = (0..40).map(|i| format!("bc1qwhole{i:04}")).collect();
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
        let dial = Dial::new(10).unwrap();
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(13);

        let split = Planner::plan_skipping_uneconomical_shaped(&utxos, &addrs, dial, &fee, 500.0, OutputShape::Split, &mut rng).unwrap();
        assert!(split.plan.txs.iter().any(|t| t.outputs.len() > 1), "control: dial 10 splits a 0.8 BTC coin");

        let whole = Planner::plan_skipping_uneconomical_shaped(&utxos, &addrs, dial, &fee, 500.0, OutputShape::Whole, &mut rng).unwrap();
        assert_eq!(whole.plan.tx_count, 3);
        assert_eq!(whole.skipped.outpoints(), vec!["d:0".to_string()], "the skip verdict is shape-independent");
        assert_eq!(whole.addresses_consumed, 3, "one fresh address per coin, none drawn for outputs never emitted");
        let amount_of = |op: &str| utxos.iter().find(|u| u.outpoint == op).unwrap().amount_sats;
        let mut seen = std::collections::HashSet::new();
        let mut addrs_seen = std::collections::HashSet::new();
        for tx in &whole.plan.txs {
            assert_eq!(tx.inputs.len(), 1);
            assert_eq!(tx.outputs.len(), 1, "whole: exactly one output per coin");
            let coin = amount_of(&tx.inputs[0]);
            let out = tx.outputs[0].amount_sats;
            let fee_paid = coin - out;
            assert!(fee_paid > 0 && fee_paid <= max_coin_fee(coin), "fee {fee_paid} within the per-coin share of {coin}");
            assert_ne!(out % ROUND_SATS, 0, "never a round amount");
            assert!(seen.insert(out), "two equal coins never produce two equal outputs");
            assert!(addrs_seen.insert(tx.outputs[0].to_address.clone()), "fresh address per output");
        }
        assert!(whole.plan.privacy_notes.contains("WHOLE COINS") && whole.plan.privacy_notes.contains("NOT decorrelated"), "{}", whole.plan.privacy_notes);
        assert!(whole.plan.privacy_score < split.plan.privacy_score, "giving up the split lowers the score");
        assert_eq!(output_count_range_shaped(80_000_000, dial, OutputShape::Whole), (1, 1));
        assert_ne!(output_count_range_shaped(80_000_000, dial, OutputShape::Split), (1, 1));
    }

    /// The paid rate of a band, as the planner pays it (the midpoint, `plan.rs` fee loop).
    fn paid(band: (f64, f64)) -> f64 {
        (band.0 + band.1) / 2.0
    }

    /// D106 (research 2026-10-08 §3.1): at a market of 1 sat/vB or less, clamping the
    /// jitter centre to the floor put every non-positive draw — half the plan — on band
    /// 1.0–1.1, a paid 1.05 sat/vB. The jitter is now drawn inside the floor, so no rate is
    /// shared by a visible share of the plan. Markets just above 1 sat/vB (up to 1.33, where
    /// −25% reached it) had the same pile. Since D107 the floor below 1 sat/vB is the market
    /// itself, so "a shared rate" is measured relative to the market: 0.1 %-wide buckets.
    #[test]
    fn no_fee_rate_atom_at_the_floor() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xA70);
        for market in [0.1, 0.2, 0.5, 1.0, 1.1, 1.3] {
            let draws: Vec<f64> = (0..4_000).map(|_| paid(fee_band(market, FeeContext::MAX_SAT_PER_VB, &mut rng))).collect();
            let floor = market.min(1.0);
            let at_atom = draws.iter().filter(|r| (*r / floor - 1.05).abs() < 1e-3).count();
            assert!(at_atom * 50 < draws.len(), "market {market}: {at_atom} of {} draws within 0.1 % of 1.05 × the floor", draws.len());
            // No other rate is shared either: 0.1 %-of-market buckets, none above 2 %.
            let mut buckets = std::collections::HashMap::new();
            for r in &draws {
                *buckets.entry((r / market * 1000.0).round() as i64).or_insert(0usize) += 1;
            }
            let worst = buckets.values().max().copied().unwrap_or(0);
            assert!(worst * 50 < draws.len(), "market {market}: one 0.1 %-wide rate holds {worst} of {} draws", draws.len());
            for r in &draws {
                assert!(*r >= floor, "market {market}: paid {r} below the floor {floor}");
            }
        }
        // The old formula on the same seeds, for the record of what was fixed: half on 1.05.
        let mut old_rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xA70);
        let old_atom = (0..4_000)
            .filter(|_| {
                let j: f64 = old_rng.gen_range(-0.25..=0.25);
                let c = (1.0f64 * (1.0 + j)).clamp(1.0, FeeContext::MAX_SAT_PER_VB);
                let band = ((c * 0.9).max(1.0), c * 1.1);
                (paid(band) - 1.05).abs() < 1e-3
            })
            .count();
        assert!(old_atom > 1_800, "control: the clamped formula piles about half on 1.05 ({old_atom} of 4000)");
    }

    /// D106, the other edge: with the market at the caller's cap, clamping piled half the
    /// draws on centre = cap → band 0.9–1.0 × cap → paid 0.95 × cap. Drawn inside the cap,
    /// the paid rate spreads below it, and never above it.
    #[test]
    fn no_fee_rate_atom_at_the_cap() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0xCA7);
        for cap in [20.0, FeeContext::MAX_AUTO_SAT_PER_VB] {
            for market in [cap, cap * 3.0] {
                let draws: Vec<f64> = (0..4_000).map(|_| paid(fee_band(market, cap, &mut rng))).collect();
                let at_atom = draws.iter().filter(|r| (*r / cap - 0.95).abs() < 1e-3).count();
                assert!(at_atom * 50 < draws.len(), "cap {cap} market {market}: {at_atom} draws at 0.95 × cap");
                assert!(draws.iter().all(|r| *r <= cap + 1e-9), "cap {cap} market {market}: a paid rate above the cap");
            }
        }
    }

    /// D107 (decision #17): a sub-1 sat/vB market is honoured, not floored at 1 sat/vB.
    /// The paid rate runs from just above the estimate to +25 %, never below it (a low
    /// estimate sits at the node's own relay and mempool minimum); the band never goes under
    /// the 0.1 sat/vB minimum relay; garbage — NaN, ∞, zero, negative — still plans at
    /// 1 sat/vB (relays everywhere), as before.
    #[test]
    fn sub_one_sat_markets_are_honoured_from_the_estimate_up() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x107);
        let cap = FeeContext::MAX_AUTO_SAT_PER_VB;
        for market in [0.1, 0.15, 0.382, 0.5, 0.75, 0.99] {
            let mut lowest = f64::MAX;
            let mut highest = 0.0f64;
            for _ in 0..2_000 {
                let band = fee_band(market, cap, &mut rng);
                let r = paid(band);
                assert!(band.0 >= market - 1e-12, "market {market}: band {band:?} reaches below the estimate");
                assert!(r >= market && r <= market * 1.25 + 1e-12, "market {market}: paid {r}");
                lowest = lowest.min(r);
                highest = highest.max(r);
            }
            assert!(highest < 1.0 || market * 1.25 >= 1.0, "market {market}: no longer floored at 1 sat/vB (max {highest})");
            assert!(highest - lowest > market * 0.15, "market {market}: the rate still varies ({lowest}..{highest})");
        }
        // Below the minimum relay a market is lifted to it, never planned under it.
        for market in [0.01, 0.05, 0.0999] {
            let band = fee_band(market, cap, &mut rng);
            assert!(band.0 >= FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB, "market {market}: {band:?}");
        }
        // Garbage is not a cheap market: it stays at the 1 sat/vB fail-safe.
        for market in [f64::NAN, f64::INFINITY, 0.0, -3.0] {
            let band = fee_band(market, cap, &mut rng);
            assert!(band.0 >= 1.0 && band.1 <= 1.375 + 1e-9, "market {market}: {band:?}");
        }
        // A manual range below 1 sat/vB keeps its own top: the cap is no longer raised to 1.
        assert_eq!(sanitize_band_cap(0.5), 0.5);
        assert_eq!(sanitize_band_cap(0.01), FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB);
        for _ in 0..500 {
            let band = fee_band(0.35, sanitize_band_cap(0.5), &mut rng);
            assert!(band.1 <= 0.5 + 1e-12 && band.0 >= 0.35 - 1e-12, "{band:?}");
        }
        // A capped coin at a sub-1 market pays at least the market rate.
        for _ in 0..500 {
            let f = capped_coin_fee(400, 110, 0.4, &mut rng);
            assert!((44..=80).contains(&f), "fee {f}");
        }
    }

    /// D106 must not move any plan whose market sits away from both edges: there the
    /// truncated range IS the full ±25%, so the same RNG value gives the same band as the
    /// pre-D106 formula, bit for bit.
    #[test]
    fn fee_band_is_unchanged_away_from_the_edges() {
        let mut new_rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x5A3E);
        let mut old_rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x5A3E);
        for market in [1.34, 2.0, 5.0, 12.5, 80.0, 399.0] {
            let cap = FeeContext::MAX_AUTO_SAT_PER_VB;
            for _ in 0..500 {
                let new = fee_band(market, cap, &mut new_rng);
                let j: f64 = old_rng.gen_range(-0.25..=0.25);
                let c = (market * (1.0 + j)).clamp(1.0, cap);
                let lo = (c * 0.9).max(1.0);
                let hi = (c * 1.1).min(cap);
                assert_eq!(new, (lo, hi.max(lo)), "market {market}: the band moved");
            }
        }
    }

    /// D106: a coin capped at its fee share pays the share minus a random 1–997 sats,
    /// never below `vb × max(1, 0.9 × market)`; with no room it pays the share, as before;
    /// and the result is never above the share.
    #[test]
    fn capped_coin_fee_is_just_under_the_share() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x20);
        // 3 000 sats, 110 vB, market 5: share 600, floor 495 → 495..=599.
        let fees: Vec<u64> = (0..2_000).map(|_| capped_coin_fee(3_000, 110, 5.0, &mut rng)).collect();
        assert!(fees.iter().all(|f| (495..600).contains(f)), "{:?}", fees.iter().filter(|f| !(495..600).contains(*f)).collect::<Vec<_>>());
        let distinct: std::collections::HashSet<_> = fees.iter().collect();
        assert!(distinct.len() > 90, "the fee is spread over the room ({} distinct)", distinct.len());
        // A big share: the subtraction is bounded at 997 sats.
        let big: Vec<u64> = (0..2_000).map(|_| capped_coin_fee(1_000_000, 110, 5.0, &mut rng)).collect();
        assert!(big.iter().all(|f| (199_003..200_000).contains(f)), "bounded below the 200 000 share by 997");
        // Market at the floor: the floor rate is 1 sat/vB, not 0.9.
        assert!((0..500).all(|_| capped_coin_fee(800, 110, 1.0, &mut rng) >= 110));
        // No room (share == floor fee) or a shape whose floor is above the share: the share.
        assert_eq!(capped_coin_fee(2_475, 110, 5.0, &mut rng), 495);
        assert_eq!(capped_coin_fee(2_000, 141, 5.0, &mut rng), 400);
    }

    /// D106 (privacy audit H-8, research 2026-10-08 §3.2): the output count is one draw that
    /// ignores the coin and the dial. The same seed gives a 0.05 BTC coin at dial 1 and a
    /// 3 BTC coin at dial 10 the SAME count — the RNG is consumed identically up to the
    /// draw — so neither the amount nor the dial can be read off a transaction's outputs.
    #[test]
    fn output_count_ignores_amount_and_dial() {
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
        let mut counts = [0usize; MAX_OUTPUTS + 1];
        for seed in 0..400u64 {
            let count = |amount: u64, dial: u8| {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                let plan = Planner::plan(&[wpkh_coin(1, amount)], &mut VecAddressSource::new(addr_list(8)), Dial::new(dial).unwrap(), &fee, &mut rng).unwrap();
                plan.txs[0].outputs.len()
            };
            let small_fast = count(5_000_000, 1);
            assert_eq!(small_fast, count(300_000_000, 10), "seed {seed}: the count followed the amount or the dial");
            assert_eq!(small_fast, count(60_000_000, 5), "seed {seed}");
            counts[small_fast] += 1;
        }
        // The pre-D106 staircase gave every coin above 0.5 BTC at dial 5 exactly 4 outputs;
        // now 4 is the rare case and 2 the common one, for big coins as for small.
        assert!(counts[4] < 400 / 5, "4 outputs is a minority: {counts:?}");
        assert!(counts[2] > 400 / 2, "2 outputs is the common shape: {counts:?}");
        assert!(counts[1] > 0 && counts[3] > 0, "every count occurs: {counts:?}");
    }

    /// The draw's frequencies follow [`OUTPUT_COUNT_WEIGHTS`] (10/60/22/8 %).
    #[test]
    fn output_count_draw_follows_the_weights() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x0C);
        let n = 20_000;
        let mut counts = [0usize; MAX_OUTPUTS + 1];
        for _ in 0..n {
            let c = choose_output_count(&mut rng);
            assert!((1..=MAX_OUTPUTS).contains(&c));
            counts[c] += 1;
        }
        let total: u32 = OUTPUT_COUNT_WEIGHTS.iter().sum();
        for (i, w) in OUTPUT_COUNT_WEIGHTS.iter().enumerate() {
            let want = *w as f64 / total as f64;
            let got = counts[i + 1] as f64 / n as f64;
            assert!((got - want).abs() < 0.015, "{} outputs: {got:.3} vs {want:.3} ({counts:?})", i + 1);
        }
        assert_eq!(output_count_range(1_000, Dial::new(1).unwrap()), (1, MAX_OUTPUTS));
        assert_eq!(output_count_range(500_000_000, Dial::new(10).unwrap()), (1, MAX_OUTPUTS));
    }

    /// D109 (decision #18): with a smallest output of 0.0005 BTC, a coin under 0.001 BTC moves
    /// whole; every output of a split coin is at least 0.0005 BTC; a coin never gets more
    /// outputs than it can give at that size; big coins still draw 1–4 at random; and the
    /// plan-wide rules hold (non-round, never repeated, sums exact, the fee share kept).
    #[test]
    fn smallest_output_moves_small_coins_whole_and_keeps_split_outputs_above_it() {
        let min = 50_000u64;
        let amounts = [30_000u64, 70_000, 99_999, 100_500, 120_000, 150_000, 2_000_000, 80_000_000];
        let utxos: Vec<InputUtxo> = amounts.iter().enumerate().map(|(i, a)| wpkh_coin(i as u64 + 1, *a)).collect();
        let fee = FeeContext { market_sat_per_vb: 2.0, now_unix: 1_700_000_000 };
        let mut big_counts = std::collections::BTreeSet::new();
        for seed in 0..60u64 {
            let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
            let out = Planner::plan_skipping_uneconomical_shaped_min(&utxos, &addr_list(8 * 6 + 8), Dial::new(5).unwrap(), &fee,
                FeeContext::MAX_SAT_PER_VB, OutputShape::Split, min, &mut rng).unwrap();
            assert_eq!(out.plan.tx_count, amounts.len(), "seed {seed}: every coin planned");
            let mut seen = std::collections::HashSet::new();
            for tx in &out.plan.txs {
                let coin = utxos.iter().find(|u| u.outpoint == tx.inputs[0]).unwrap().amount_sats;
                let n = tx.outputs.len();
                assert!(n <= ((coin / min) as usize).max(1), "seed {seed}: {n} outputs for {coin}");
                if coin < 2 * min {
                    assert_eq!(n, 1, "seed {seed}: {coin} sats moves whole");
                }
                if n > 1 {
                    assert!(tx.outputs.iter().all(|o| o.amount_sats >= min), "seed {seed}: {coin} split under the minimum: {:?}", tx.outputs);
                }
                let sum: u64 = tx.outputs.iter().map(|o| o.amount_sats).sum();
                assert!(sum < coin && (coin - sum) * 100 <= coin * FeeContext::MAX_COIN_FEE_PERCENT, "seed {seed}: fee share");
                for o in &tx.outputs {
                    assert_ne!(o.amount_sats % ROUND_SATS, 0, "seed {seed}: round output");
                    assert!(seen.insert(o.amount_sats), "seed {seed}: repeated output");
                }
                if coin == 80_000_000 {
                    big_counts.insert(n);
                }
            }
        }
        assert!(big_counts.len() >= 3, "a big coin still draws its count at random: {big_counts:?}");
    }

    /// D109: a coin just above k × the smallest output, where the fee leaves room for fewer
    /// than k outputs, gets the outputs the fee leaves room for — no address is drawn and
    /// no fee is paid for an output the split then drops (review 2026-10-30, PR #2).
    #[test]
    fn the_smallest_output_counts_what_is_left_after_the_fee() {
        let min = 50_000u64;
        let fee = FeeContext { market_sat_per_vb: 2.0, now_unix: 1_700_000_000 };
        for amount in [100_000u64, 100_100, 100_250, 150_050, 150_300, 200_200] {
            for seed in 0..80u64 {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                let mut src = VecAddressSource::new(addr_list(8));
                let plan = Planner::plan_shaped_min(&[wpkh_coin(1, amount)], &mut src, Dial::new(5).unwrap(), &fee,
                    FeeContext::MAX_SAT_PER_VB, OutputShape::Split, min, &mut rng).unwrap();
                let tx = &plan.txs[0];
                assert_eq!(8 - src.remaining(), tx.outputs.len(), "{amount} seed {seed}: an address drawn for no output");
                let paid = amount - tx.outputs.iter().map(|o| o.amount_sats).sum::<u64>();
                let vb = estimate_vbytes(input_vbytes(ScriptType::Wpkh), &tx.outputs.iter().map(|o| o.to_address.clone()).collect::<Vec<_>>());
                let (_, hi) = tx.fee_band_sat_per_vb;
                assert!(paid as f64 / vb as f64 <= hi + 1.0 / vb as f64, "{amount} seed {seed}: paid {paid} for {vb} vB, above the band {hi}");
            }
        }
    }

    /// D109: at or below the dust limit there is no extra floor — the plan is EXACTLY what
    /// `plan_shaped` produces on the same draws (and any minimum under dust means dust).
    #[test]
    fn a_dust_minimum_is_exactly_the_old_plan() {
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
        for seed in 0..30u64 {
            let mut mk = rand_chacha::ChaCha8Rng::seed_from_u64(1_000 + seed);
            let utxos: Vec<InputUtxo> = (0..6).map(|i| wpkh_coin(i + 1, mk.gen_range(3_000..300_000_000))).collect();
            for shape in [OutputShape::Split, OutputShape::Whole] {
                let plan = |min: Option<u64>| {
                    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                    let mut src = VecAddressSource::new(addr_list(64));
                    match min {
                        None => Planner::plan_shaped(&utxos, &mut src, Dial::new(4).unwrap(), &fee, FeeContext::MAX_SAT_PER_VB, shape, &mut rng),
                        Some(m) => Planner::plan_shaped_min(&utxos, &mut src, Dial::new(4).unwrap(), &fee, FeeContext::MAX_SAT_PER_VB, shape, m, &mut rng),
                    }
                };
                let old = plan(None);
                for m in [0u64, 100, DUST_SATS] {
                    assert_eq!(plan(Some(m)), old, "seed {seed} shape {shape:?} min {m}");
                }
            }
        }
    }

    /// D109: the preview's per-coin range under a smallest output.
    #[test]
    fn output_count_range_follows_the_smallest_output() {
        assert_eq!(output_count_range_min(99_999, OutputShape::Split, 50_000), (1, 1));
        assert_eq!(output_count_range_min(100_000, OutputShape::Split, 50_000), (1, 2));
        assert_eq!(output_count_range_min(170_000, OutputShape::Split, 50_000), (1, 3));
        assert_eq!(output_count_range_min(80_000_000, OutputShape::Split, 50_000), (1, MAX_OUTPUTS));
        assert_eq!(output_count_range_min(80_000_000, OutputShape::Whole, 50_000), (1, 1));
        assert_eq!(output_count_range_min(1_000, OutputShape::Split, DUST_SATS), (1, MAX_OUTPUTS), "no floor at dust");
        // The split itself never leaves a part under the floor, even when the fee leaves less
        // than the drawn count can carry.
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(77);
        for total in [100_000u64, 149_999, 150_000, 1_000_000, 250_123] {
            for n in 1..=MAX_OUTPUTS {
                let parts = split_amount_min(total, n, 50_000, &mut rng).unwrap();
                assert_eq!(parts.iter().sum::<u64>(), total);
                assert!(parts.len() == 1 || parts.iter().all(|p| *p >= 50_000), "{total} into {n}: {parts:?}");
                assert!(parts.len() <= ((total / 50_000) as usize).max(1));
            }
        }
    }

    fn wsh_coin(tag: u64, amount_sats: u64, k: u8, n: u8) -> InputUtxo {
        InputUtxo {
            address: None,
            outpoint: format!("{tag:064x}:1"),
            amount_sats,
            script_type: ScriptType::WshMulti { k, n },
            confirmations: 6,
            key_exposure: Default::default(),
        }
    }

    /// D118: a `wsh(sortedmulti(k, …n))` input sized with every signature at 73 bytes —
    /// 2-of-3 is the design's 105 vB, and the single-sig sizes are unchanged.
    #[test]
    fn multisig_input_sizes() {
        assert_eq!(input_vbytes(ScriptType::WshMulti { k: 2, n: 3 }), 105);
        // 1-of-1: witness 1 + 1 + 73 + 1 + 37 = 113; (164 + 113) / 4 = 69.25 → 70.
        assert_eq!(input_vbytes(ScriptType::WshMulti { k: 1, n: 1 }), 70);
        // 3-of-5: witness 1 + 1 + 219 + 1 + 173 = 395; (164 + 395) / 4 = 139.75 → 140.
        assert_eq!(input_vbytes(ScriptType::WshMulti { k: 3, n: 5 }), 140);
        // 15-of-15: the 513-byte script takes a 3-byte length prefix;
        // witness 1 + 1 + 1095 + 3 + 513 = 1613; (164 + 1613) / 4 = 444.25 → 445.
        assert_eq!(input_vbytes(ScriptType::WshMulti { k: 15, n: 15 }), 445);
        // Each extra signature or key only adds weight.
        for n in 1..=15u8 {
            for k in 1..=n {
                let vb = input_vbytes(ScriptType::WshMulti { k, n });
                assert!(vb > input_vbytes(ScriptType::Wpkh), "{k}-of-{n}: {vb} vB");
                if k < n {
                    assert!(input_vbytes(ScriptType::WshMulti { k: k + 1, n }) > vb);
                }
                if n < 15 {
                    assert!(input_vbytes(ScriptType::WshMulti { k, n: n + 1 }) > vb);
                }
            }
        }
        assert_eq!(input_vbytes(ScriptType::Pkh), 148);
        assert_eq!(input_vbytes(ScriptType::ShWpkh), 91);
        assert_eq!(input_vbytes(ScriptType::Wpkh), 68);
        assert_eq!(input_vbytes(ScriptType::Tr), 58);
    }

    /// D118 (decision #20, a mixed plan): each transaction is sized by ITS OWN coin — a
    /// multisig tx pays its band on a 105 vB input, a single-sig tx on a 68 vB one. Sized
    /// as P2WPKH, a one-output 2-of-3 tx would pay ≈ 0.83 × its band's floor (mid/lo ≈ 1.11
    /// against 147/110 vB ≈ 1.34), which the lower bound catches.
    #[test]
    fn a_mixed_plan_sizes_each_tx_by_its_own_input() {
        let utxos = vec![
            wpkh_coin(1, 3_123_457),
            wsh_coin(2, 3_234_561, 2, 3),
            wpkh_coin(3, 4_345_671),
            wsh_coin(4, 5_456_781, 3, 5),
            InputUtxo { address: None, outpoint: format!("{:064x}:0", 5), amount_sats: 6_567_891, script_type: ScriptType::Tr, confirmations: 6, key_exposure: Default::default() },
        ];
        let fee = FeeContext { market_sat_per_vb: 12.0, now_unix: 1_700_000_000 };
        for seed in 0..60u64 {
            for shape in [OutputShape::Split, OutputShape::Whole] {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                let mut src = VecAddressSource::new(addr_list(4 * utxos.len()));
                let plan = Planner::plan_shaped_min(&utxos, &mut src, Dial::new(5).unwrap(), &fee,
                    FeeContext::MAX_SAT_PER_VB, shape, FeeContext::DEFAULT_MIN_OUTPUT_SATS, &mut rng).unwrap();
                assert_eq!(plan.tx_count, utxos.len());
                for tx in &plan.txs {
                    let coin = utxos.iter().find(|u| u.outpoint == tx.inputs[0]).unwrap();
                    let addrs: Vec<String> = tx.outputs.iter().map(|o| o.to_address.clone()).collect();
                    let vb = estimate_vbytes(input_vbytes(coin.script_type), &addrs);
                    let paid = tx.fee_sats_hint(coin.amount_sats);
                    let (lo, hi) = tx.fee_band_sat_per_vb;
                    // Never below the band at the coin's own size; nudges (≤ 997 sats each)
                    // only ever add to the fee.
                    let planned = (vb as f64 * (lo + hi) / 2.0).ceil() as u64;
                    assert!(paid >= planned, "seed {seed} {shape:?} {:?}: paid {paid} for {vb} vB, planned {planned}", coin.script_type);
                    assert!(paid as f64 >= lo * vb as f64, "seed {seed} {shape:?} {:?}: under the band", coin.script_type);
                    if shape == OutputShape::Whole {
                        assert!(paid <= planned + 997, "seed {seed}: paid {paid}, planned {planned}");
                    }
                }
            }
        }
    }

    /// D118 with D65: the per-coin fee share sees the multisig input. At 10 sat/vB a
    /// 6 000-sat coin keeps over 80% as P2WPKH (one output: 110 vB = 1 100 sats) but not as
    /// a 2-of-3 (147 vB = 1 470 sats > 1 200) — skipped as uneconomical, with that fee.
    #[test]
    fn the_coin_fee_share_counts_the_multisig_input() {
        let fee = FeeContext { market_sat_per_vb: 10.0, now_unix: 1_700_000_000 };
        let utxos = vec![wpkh_coin(1, 6_000), wsh_coin(2, 6_000, 2, 3), wpkh_coin(3, 2_000_000)];
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(9);
        let out = Planner::plan_skipping_uneconomical_shaped_min(&utxos, &addr_list(16), Dial::new(5).unwrap(), &fee,
            FeeContext::MAX_SAT_PER_VB, OutputShape::Split, DUST_SATS, &mut rng).unwrap();
        assert_eq!(out.plan.tx_count, 2);
        assert_eq!(out.skipped.outpoints(), vec![utxos[1].outpoint.clone()]);
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(9);
        let mut src = VecAddressSource::new(addr_list(4));
        match Planner::plan(&utxos[1..2], &mut src, Dial::new(5).unwrap(), &fee, &mut rng) {
            Err(Error::UneconomicalUtxo { fee_sats, .. }) => assert_eq!(fee_sats, 1_470),
            other => panic!("expected uneconomical, got {other:?}"),
        }
    }

    /// D118 with D109: the smallest output is checked against what is left after the
    /// multisig input's fee. A 102 000-sat coin at 10 sat/vB can give two 50 000-sat outputs
    /// as P2WPKH (≤ 141 vB × 13.75 ≈ 1 939 sats of fee) but never as a 15-of-15 (≥ 518 vB ×
    /// 6.75 ≈ 3 497), so the multisig coin always moves whole.
    #[test]
    fn the_smallest_output_counts_the_multisig_input() {
        let fee = FeeContext { market_sat_per_vb: 10.0, now_unix: 1_700_000_000 };
        let min = FeeContext::DEFAULT_MIN_OUTPUT_SATS;
        let mut wpkh_split = false;
        for seed in 0..80u64 {
            for (coin, multisig) in [(wpkh_coin(1, 102_000), false), (wsh_coin(2, 102_000, 15, 15), true)] {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                let mut src = VecAddressSource::new(addr_list(8));
                let plan = Planner::plan_shaped_min(&[coin], &mut src, Dial::new(5).unwrap(), &fee,
                    FeeContext::MAX_SAT_PER_VB, OutputShape::Split, min, &mut rng).unwrap();
                let tx = &plan.txs[0];
                assert_eq!(8 - src.remaining(), tx.outputs.len(), "seed {seed}: an address drawn for no output");
                if multisig {
                    assert_eq!(tx.outputs.len(), 1, "seed {seed}: the 15-of-15 coin moves whole");
                } else if tx.outputs.len() == 2 {
                    wpkh_split = true;
                    assert!(tx.outputs.iter().all(|o| o.amount_sats >= min));
                }
            }
        }
        assert!(wpkh_split, "the same coin as P2WPKH still splits on some draws");
    }
}
