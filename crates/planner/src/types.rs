//! Core types for the migration planner.
//!
//! The planner is a **pure function** (spec §4.1): it takes a UTXO set, a destination address
//! source, a privacy/cost/speed dial, fee context, and an RNG, and produces a
//! [`MigrationPlan`]. It never touches the network, the Trezor, or the database.

use serde::{Deserialize, Serialize};

/// A single UTXO in the old wallet, as the planner consumes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputUtxo {
    /// `"<txid>:<vout>"`.
    pub outpoint: String,
    /// The source address the coin sits on. Coins with the same address form one address
    /// group and leave in one send (ADR 0001). `None`: not known, so the coin is planned
    /// alone and never combined with another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Value in satoshis.
    pub amount_sats: u64,
    /// Script type of the output (affects tx weight → fee).
    pub script_type: ScriptType,
    /// Confirmations as of planning time.
    pub confirmations: u32,
    /// Whether the public key of its address can be read on the chain.
    #[serde(default)]
    pub key_exposure: KeyExposure,
}

/// Key exposure (GLOSSARY.md): whether a public key can already be read on the chain, as far as
/// the read server shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyExposure {
    /// The address was spent from before, or is Taproot.
    Visible,
    /// No spend from the address was found.
    Hidden,
    /// The check did not finish.
    #[default]
    NotKnown,
}

impl KeyExposure {
    /// The form the vault and the API hold: `visible`, `hidden` or `not_known`.
    pub fn as_str(self) -> &'static str {
        match self {
            KeyExposure::Visible => "visible",
            KeyExposure::Hidden => "hidden",
            KeyExposure::NotKnown => "not_known",
        }
    }

    /// The exposure [`Self::as_str`] wrote; `None` for anything else.
    pub fn from_record(text: &str) -> Option<Self> {
        [KeyExposure::Visible, KeyExposure::Hidden, KeyExposure::NotKnown].into_iter().find(|e| e.as_str() == text)
    }

    /// A send with this exposure belongs in the first part of [`SendOrder::KeyVisibleFirst`]:
    /// doubt counts as visible.
    pub fn goes_first(self) -> bool {
        self != KeyExposure::Hidden
    }
}

/// The order a plan's sends leave in (key-exposure decisions 13 and 14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SendOrder {
    /// One full shuffle.
    #[default]
    Shuffled,
    /// The sends that hold a Key visible or Not known coin first, shuffled among themselves,
    /// then the rest, shuffled. The order is then a hint that the first ones belong together.
    KeyVisibleFirst,
}

impl SendOrder {
    /// The order the switch "Send key-visible coins first" asks for.
    pub fn from_switch(key_visible_first: bool) -> Self {
        if key_visible_first { SendOrder::KeyVisibleFirst } else { SendOrder::Shuffled }
    }

    /// How the switch stands.
    pub fn is_key_visible_first(self) -> bool {
        self == SendOrder::KeyVisibleFirst
    }
}

/// Script types relevant to fee/weight estimation (mirrors wallet::ScriptType, re-declared to
/// keep the planner free of a wallet dependency — it's pure). One deliberate difference
/// (D118): the wallet's unit `Wsh` names a policy, while the planner's `WshMulti` carries the
/// threshold and key count, because the input's weight depends on both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScriptType {
    /// Legacy P2PKH.
    Pkh,
    /// Nested SegWit P2SH-P2WPKH.
    ShWpkh,
    /// Native SegWit P2WPKH.
    Wpkh,
    /// Taproot P2TR.
    Tr,
    /// Native SegWit P2WSH **multisig**, `wsh(sortedmulti(k, …))` with `n` keys — a source
    /// coin of a multisig wallet (decision #20 / D118; signed outside the tool, in the
    /// user's coordinator). Its input is far heavier than a single-sig one (2-of-3 ≈ 105 vB
    /// vs 68), so it carries `k` and `n` for the fee estimate. Serialized as
    /// `{"wsh-multi":{"k":2,"n":3}}`; the unit variants keep their plain string form.
    WshMulti {
        /// Signatures required (the threshold).
        k: u8,
        /// Keys in the script.
        n: u8,
    },
}

/// The pace dial (1 = shortest schedule, least timing cover; 10 = longest schedule, most
/// timing cover). Since D106 it sets timing only — output counts and fees ignore it.
/// Validated to be in `1..=10`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Dial(u8);

impl Dial {
    /// The minimum dial value.
    pub const MIN: u8 = 1;
    /// The maximum dial value.
    pub const MAX: u8 = 10;

    /// Construct a dial, erroring if out of range.
    pub fn new(v: u8) -> Result<Self, crate::error::Error> {
        if (Self::MIN..=Self::MAX).contains(&v) {
            Ok(Self(v))
        } else {
            Err(crate::error::Error::DialOutOfRange(v))
        }
    }

    /// The raw value (1..=10).
    pub fn value(self) -> u8 {
        self.0
    }
}

/// How each transaction's value is laid out across destination outputs (decision #13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum OutputShape {
    /// Privacy rule 2 — split into 1–4 non-round, non-repeated outputs. The default.
    #[default]
    Split,
    /// One output per transaction: a coin, or the coins of one address together, moves whole
    /// (minus the fee) to ONE fresh address. Amount decorrelation is given up by choice;
    /// every other rule (coins on different addresses apart, fresh address, timing cover, fee
    /// band, fee share) still holds.
    Whole,
}

impl OutputShape {
    /// The wire/label form: `"split"` or `"whole"`.
    pub fn as_str(self) -> &'static str {
        match self {
            OutputShape::Split => "split",
            OutputShape::Whole => "whole",
        }
    }
}

/// Fee-market context the planner needs (from the chain service).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FeeContext {
    /// Current estimated fee rate (sat/vB) for a "normal" confirmation target.
    pub market_sat_per_vb: f64,
    /// Unix timestamp (seconds) at planning time — the anchor for the schedule.
    pub now_unix: u64,
}

impl FeeContext {
    /// Hard ceiling (sat/vB) on any fee rate the planner will plan at — an unbounded rate
    /// would burn the whole balance as fees. This is the same bound the server enforces on a
    /// manual fee range; both read this one constant so the two cannot drift apart, and the
    /// planner's fee band clamps to it both before and after jitter, so no caller value —
    /// including a malicious Electrum estimate (audit N10) — can plan above it.
    pub const MAX_SAT_PER_VB: f64 = 1000.0;

    /// Ceiling (sat/vB) for a fee center taken from an UNTRUSTED automatic source (the live
    /// Electrum estimate). Deliberately far below [`Self::MAX_SAT_PER_VB`]: 1000 is a
    /// plausible *manual* override in an extreme market, but an automatic path silently
    /// paying it is a different risk posture — this bounds what a hostile server can make
    /// the tool overpay. 500 covers every sustained 6-block-target fee market observed to
    /// date; above it the user must state the rate explicitly (the server surfaces the
    /// clamp as `fee_source: "live-clamped"`).
    ///
    /// This bounds the whole planned fee BAND, not just its jitter center: the server
    /// passes it as the band cap of `Planner::plan_with_band_cap`, which clamps every band
    /// after jitter (post-remediation review: a center-only clamp planned up to 687.5).
    pub const MAX_AUTO_SAT_PER_VB: f64 = 500.0;

    /// Below this market rate a plan never pays LESS than the market (D107, decision #17).
    /// Until D107 every market under 1 sat/vB was planned at a 1 sat/vB floor (D97) — safe,
    /// but a sub-1 market paid 1.05–1.25 sat/vB, above every ordinary wallet around it. Now
    /// such a market is honoured: its fee jitter runs from the estimate up to +25 %, never
    /// below it, because a low estimate sits at (or near) the node's own minimum relay and
    /// mempool floor, so a draw under it could be refused. At or above this rate the jitter
    /// is the full ±25 % (floored here), exactly as before.
    pub const LOW_MARKET_SAT_PER_VB: f64 = 1.0;

    /// The lowest fee rate any plan pays, and the lowest live estimate taken as a market:
    /// Bitcoin Core's default minimum relay fee since v30 (D107). Below it an "estimate" is
    /// noise — a sentinel, a broken server, a parse artefact — handled as no estimate.
    /// Compared with a small tolerance: servers report the 0.1 floor as
    /// 0.09999999999999999 sat/vB.
    pub const LOWEST_BELIEVABLE_SAT_PER_VB: f64 = 0.1;

    /// Float slack when comparing a reported rate with [`Self::LOWEST_BELIEVABLE_SAT_PER_VB`].
    pub const RATE_EPSILON_SAT_PER_VB: f64 = 1e-6;

    /// D109 (decision #18): the smallest output a split coin gets unless the user sets
    /// another — 0.0005 BTC, so a coin under 0.001 BTC moves whole.
    pub const DEFAULT_MIN_OUTPUT_SATS: u64 = 50_000;
    /// D109: the range a user may set the smallest output to — from the 546-sat dust limit
    /// (no extra floor) to 0.1 BTC.
    pub const MIN_OUTPUT_SATS_RANGE: (u64, u64) = (546, 10_000_000);

    /// Per-coin economics (D65): a coin whose planned fee would take MORE than this share
    /// of its value is not moved. The old rule only refused a coin the fee would swallow
    /// outright (fee ≥ value − dust), so at a spiked or inflated rate a coin could be
    /// planned to pay 85% of itself in fees. A coin that keeps less than 80% of itself is
    /// not worth moving in a privacy migration: the planner first shrinks the split (fewer
    /// outputs cost less) and only then gives the coin up — `Planner::plan_skipping_uneconomical`
    /// reports it instead of failing the plan. The coins of one address are judged by their
    /// total, once each has been found worth the input it adds (key-exposure decision 8). The rule is a bound on what any ONE
    /// transaction may burn; the plan-level guard below is the fatal one.
    pub const MAX_COIN_FEE_PERCENT: u64 = 20;

    /// Plan-level fee guard (D65): a plan whose total fee exceeds this share of the amount
    /// it moves is refused by the server unless the user set the fee range by hand (then it
    /// is planned with a warning). Bounds the harm of a fee spike or a lying Electrum
    /// server (audit N10) that stays under [`Self::MAX_AUTO_SAT_PER_VB`]: on signet a
    /// 234.85 sat/vB estimate planned 43% and then 85% of the amount as fees, unnoticed.
    pub const MAX_PLAN_FEE_PERCENT: u64 = 10;
}

/// One planned output: an amount destined for a fresh new-seed address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedOutput {
    /// Amount in satoshis.
    pub amount_sats: u64,
    /// The destination address (a fresh new-seed address).
    pub to_address: String,
}

/// One planned transaction: which old UTXO(s) it spends, its outputs, its schedule window,
/// and its fee band.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlannedTx {
    /// Ordering within the plan (0-based).
    pub seq: usize,
    /// Old-wallet outpoints this tx spends: one coin, or every coin the plan moves from one
    /// source address, largest first (an address group, ADR 0001). Coins on different
    /// addresses are never here together, so the migration adds no old-side link the address
    /// did not show already, and D66 warns users against re-creating such links afterwards.
    /// A group never crosses wallet rows (R10): one address belongs to one of them.
    pub inputs: Vec<String>,
    /// Always `false`, also for a tx that spends several coins of one address: the field
    /// survives for schema compatibility and is never set by the planner.
    pub is_two_input_exception: bool,
    /// Outputs (1–4), each to a fresh new-seed address.
    pub outputs: Vec<PlannedOutput>,
    /// Earliest broadcast time (unix ts).
    pub not_before: u64,
    /// Latest broadcast time (unix ts) — the end of the schedule window.
    pub not_after: u64,
    /// Fee rate band (sat/vB) the plan shows for this tx. The paid rate is fixed at plan
    /// time as the band's **midpoint** (`plan.rs`: `fee_rate = (lo + hi) / 2`) — the engine
    /// does not sample within it when building (the spec's wording; corrected per the privacy
    /// audit's H-7 note). The band is the ±10 % envelope around a per-tx centre that is
    /// itself jittered ±25 % around the market rate at planning.
    pub fee_band_sat_per_vb: (f64, f64),
    /// The key exposure of the address this tx spends from, when the plan was made. It is not
    /// part of the serialized plan: the vault keeps it in a column of its own, which outlives
    /// the coin rows. `None` only for a tx read back from its serialized form.
    #[serde(skip)]
    pub key_exposure: Option<KeyExposure>,
}

/// When the sends of a fresh schedule usually go out ([`crate::draw::usual_send_range`], D126):
/// `[p10, p50, p90]` offsets in seconds from the moment the schedule is laid — eight
/// schedules in ten land inside `[p10, p90]`, the middle one is the typical value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendSpread {
    /// When the first send goes out (its window opens).
    pub first_send: [u64; 3],
    /// When the last send goes out (the latest window opening).
    pub last_send: [u64; 3],
}

/// How long plans of one size at one pace usually run ([`crate::draw::usual_range`]):
/// `[p10, p50, p90]` offsets from Start in seconds — eight plans in ten land inside
/// `[p10, p90]`, the middle one is the typical value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleSpread {
    /// When the first transaction's window opens.
    pub first_window: [u64; 3],
    /// When the last window closes — the plan is done sending.
    pub completion: [u64; 3],
}

/// The whole migration plan, plus its aggregate stats and privacy score.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MigrationPlan {
    /// The planned transactions, in order.
    pub txs: Vec<PlannedTx>,
    /// Total number of transactions.
    pub tx_count: usize,
    /// Total value being migrated (sum of inputs), sats.
    pub total_input_sats: u64,
    /// Total estimated fees across all txs, sats.
    pub total_fee_sats: u64,
    /// Expected completion time (latest `not_after`), unix ts.
    pub completion_unix: u64,
    /// Privacy score in `0.0..=1.0`, with `privacy_notes` explaining it.
    pub privacy_score: f64,
    /// Human-readable explanation of what the plan does/doesn't defend against.
    pub privacy_notes: String,
}

impl MigrationPlan {
    /// Total fees as a percentage of the amount moved (0 for an empty plan).
    pub fn fee_percent(&self) -> f64 {
        if self.total_input_sats == 0 {
            0.0
        } else {
            self.total_fee_sats as f64 * 100.0 / self.total_input_sats as f64
        }
    }

    /// D65 plan-level guard: the total fee exceeds [`FeeContext::MAX_PLAN_FEE_PERCENT`] of
    /// the amount moved. Integer arithmetic — exactly at the limit is allowed.
    pub fn fee_exceeds_plan_limit(&self) -> bool {
        self.total_fee_sats.saturating_mul(100)
            > self
                .total_input_sats
                .saturating_mul(FeeContext::MAX_PLAN_FEE_PERCENT)
    }
}

/// Why a planning pass left a coin behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkipReason {
    /// Too small to keep [`FeeContext::MAX_COIN_FEE_PERCENT`] of itself at this rate even
    /// as a single output (D65): a dust grief, or a small coin at a high rate.
    Uneconomical,
    /// Not yet in a block (D68): anyone can 0-conf-fund a public old address, and a deposit
    /// that never mines would leave the planned tx failing at build/broadcast and the coin
    /// claimed until a reset. Plannable once mined — every sync refreshes the count.
    Unconfirmed,
}

impl SkipReason {
    /// The short reason a user sees next to the coin.
    pub fn label(self) -> &'static str {
        match self {
            SkipReason::Uneconomical => "uneconomical at this fee rate",
            SkipReason::Unconfirmed => "unconfirmed — plannable once mined",
        }
    }
}

/// One coin a planning pass left behind, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedCoin {
    /// `"<txid>:<vout>"`.
    pub outpoint: String,
    /// Its value, sats.
    pub amount_sats: u64,
    /// Why it was dropped.
    pub reason: SkipReason,
}

/// Coins a planning pass left behind (D65 uneconomical, D68 unconfirmed), in the order they
/// were dropped: the unconfirmed ones first (filtered before the planner runs), then the
/// uneconomical ones as the skip loop found them. Never silent — callers report count, sats
/// and reason.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedCoins {
    /// The dropped coins.
    pub coins: Vec<SkippedCoin>,
}

impl SkippedCoins {
    /// How many coins were skipped.
    pub fn count(&self) -> usize {
        self.coins.len()
    }
    /// Their total value, sats.
    pub fn sats(&self) -> u64 {
        self.coins.iter().map(|c| c.amount_sats).sum()
    }
    /// Their outpoints, in drop order.
    pub fn outpoints(&self) -> Vec<String> {
        self.coins.iter().map(|c| c.outpoint.clone()).collect()
    }
    /// Nothing was skipped.
    pub fn is_empty(&self) -> bool {
        self.coins.is_empty()
    }
    /// The coins dropped for `reason`, as their own summary (same drop order).
    pub fn with_reason(&self, reason: SkipReason) -> SkippedCoins {
        SkippedCoins { coins: self.coins.iter().filter(|c| c.reason == reason).cloned().collect() }
    }
    pub(crate) fn push(&mut self, outpoint: String, amount_sats: u64, reason: SkipReason) {
        self.coins.push(SkippedCoin { outpoint, amount_sats, reason });
    }
}

/// What [`crate::Planner::plan_skipping_uneconomical`] produced: the plan over the coins
/// that could be moved, how many destination addresses it consumed (the caller records
/// exactly that many as handed out), and the coins it skipped.
#[derive(Debug, Clone, PartialEq)]
pub struct PlanOutcome {
    /// The plan over the economical coins.
    pub plan: MigrationPlan,
    /// Destination addresses the plan consumed from the front of the caller's list.
    pub addresses_consumed: usize,
    /// Coins dropped as uneconomical at this fee rate.
    pub skipped: SkippedCoins,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// D118: adding `WshMulti` leaves every existing variant's wire form as it was, and the
    /// new one round-trips with its k and n.
    #[test]
    fn script_type_serialization_is_unchanged_and_wsh_multi_round_trips() {
        for (st, wire) in [
            (ScriptType::Pkh, r#""pkh""#),
            (ScriptType::ShWpkh, r#""sh-wpkh""#),
            (ScriptType::Wpkh, r#""wpkh""#),
            (ScriptType::Tr, r#""tr""#),
        ] {
            assert_eq!(serde_json::to_string(&st).unwrap(), wire);
            assert_eq!(serde_json::from_str::<ScriptType>(wire).unwrap(), st);
        }
        let multi = ScriptType::WshMulti { k: 2, n: 3 };
        let wire = serde_json::to_string(&multi).unwrap();
        assert_eq!(wire, r#"{"wsh-multi":{"k":2,"n":3}}"#);
        assert_eq!(serde_json::from_str::<ScriptType>(&wire).unwrap(), multi);
    }

    /// Strings written before D118 still read: an `InputUtxo` as it serialized then, and a
    /// `planned_txs.spec` row (a `PlannedTx`, which names no script type) as the engine
    /// stores it.
    #[test]
    fn pre_d118_strings_still_deserialize() {
        let utxo: InputUtxo = serde_json::from_str(
            r#"{"outpoint":"aa:0","amount_sats":100000,"script_type":"sh-wpkh","confirmations":3}"#,
        )
        .unwrap();
        assert_eq!(utxo.script_type, ScriptType::ShWpkh);
        let spec = r#"{"seq":0,"inputs":["aa:0"],"is_two_input_exception":false,"outputs":[{"amount_sats":98765,"to_address":"bcrt1qexample"}],"not_before":1700000000,"not_after":1700003600,"fee_band_sat_per_vb":[1.8,2.2]}"#;
        let ptx: PlannedTx = serde_json::from_str(spec).unwrap();
        assert_eq!(ptx.outputs[0].amount_sats, 98_765);
        assert_eq!(serde_json::to_string(&ptx).unwrap(), spec);
    }
}
