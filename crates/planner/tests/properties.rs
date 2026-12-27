//! Property tests for the planner — the M4 verification gate.
//!
//! Runs the planner over many randomized UTXO sets and asserts the privacy invariants hold
//! for *every* generated plan. Uses a seeded RNG so failures are reproducible.

use planner::{
    Dial, FeeContext, InputUtxo, Planner, ScriptType, VecAddressSource,
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

const DUST: u64 = 546;

/// Build a random UTXO set of `n` outputs.
fn random_utxos<R: Rng>(rng: &mut R, n: usize) -> Vec<InputUtxo> {
    (0..n)
        .map(|_| {
            let script = match rng.gen_range(0..4) {
                0 => ScriptType::Pkh,
                1 => ScriptType::ShWpkh,
                2 => ScriptType::Wpkh,
                _ => ScriptType::Tr,
            };
            InputUtxo {
                address: None,
                outpoint: format!("{:064x}:{}", rng.gen::<u64>(), rng.gen_range(0..4)),
                // 10k sats .. 2 BTC, always above dust+fee headroom.
                amount_sats: rng.gen_range(10_000..200_000_000),
                script_type: script,
                confirmations: rng.gen_range(1..500),
                key_exposure: Default::default(),
            }
        })
        .collect()
}

/// Enough fresh addresses for any plan (unique).
fn addr_source(n: usize) -> VecAddressSource {
    VecAddressSource::new((0..n).map(|i| format!("bc1qnewaddr{i:04}")).collect())
}

fn fee_ctx(now: u64) -> FeeContext {
    FeeContext {
        market_sat_per_vb: 5.0,
        now_unix: now,
    }
}

/// D65: over random small-to-mid coins at random fee rates, the skip loop never plans a tx
/// that burns more than the per-coin share, never loses a coin silently (planned + skipped
/// = all), and the consumed-address count is exactly what the plan emits.
#[test]
fn invariant_no_tx_burns_more_than_the_coin_fee_share() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xD65_FEE);
    let share = FeeContext::MAX_COIN_FEE_PERCENT;
    let mut skipped_total = 0usize;
    for _ in 0..300 {
        let n = rng.gen_range(1..10);
        let mut utxos = random_utxos(&mut rng, n);
        for u in utxos.iter_mut() {
            u.amount_sats = rng.gen_range(500..60_000); // small coins: the rule's territory
        }
        let market = rng.gen_range(1.0..60.0);
        let fee = FeeContext { market_sat_per_vb: market, now_unix: 1_700_000_000 };
        let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
        let addrs: Vec<String> = (0..n * 6 + 8).map(|i| format!("bc1qnewaddr{i:04}")).collect();
        let outcome = Planner::plan_skipping_uneconomical(&utxos, &addrs, dial, &fee, FeeContext::MAX_SAT_PER_VB, &mut rng);
        let input_amount: std::collections::HashMap<&String, u64> =
            utxos.iter().map(|u| (&u.outpoint, u.amount_sats)).collect();
        match outcome {
            Ok(out) => {
                skipped_total += out.skipped.count();
                assert_eq!(out.plan.tx_count + out.skipped.count(), n, "planned + skipped = all coins");
                let skipped_sats: u64 = out.skipped.coins.iter().map(|c| c.amount_sats).sum();
                assert_eq!(out.skipped.sats(), skipped_sats);
                let emitted: usize = out.plan.txs.iter().map(|t| t.outputs.len()).sum();
                assert!(out.addresses_consumed >= emitted && out.addresses_consumed <= emitted + out.plan.tx_count * 3,
                    "consumed {} for {emitted} outputs (only fold_dust may leave a drawn address unused)", out.addresses_consumed);
                for tx in &out.plan.txs {
                    let in_sum: u64 = tx.inputs.iter().map(|i| input_amount[i]).sum();
                    let out_sum: u64 = tx.outputs.iter().map(|o| o.amount_sats).sum();
                    let fee_sats = in_sum - out_sum;
                    assert!(fee_sats * 100 <= in_sum * share, "tx burns {fee_sats} of {in_sum} at {market:.1} sat/vB");
                }
            }
            Err(planner::Error::NothingEconomical { coins, sats, .. }) => {
                assert_eq!(coins, n);
                assert_eq!(sats, utxos.iter().map(|u| u.amount_sats).sum::<u64>());
                skipped_total += n;
            }
            Err(e) => panic!("unexpected planner error: {e}"),
        }
    }
    assert!(skipped_total > 0, "the rule must bite somewhere in 300 random sets");
}

#[test]
fn invariant_no_common_input_cospend() {
        let mut rng = ChaCha8Rng::seed_from_u64(0xC05EE1);
    for _ in 0..200 {
        let n = rng.gen_range(1..12);
        let utxos = random_utxos(&mut rng, n);
        let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
        let plan = Planner::plan(&utxos, &mut addr_source(n * 6), dial, &fee_ctx(1_700_000_000), &mut rng)
            .expect("plan");
        for tx in &plan.txs {
            assert!(
                tx.inputs.len() <= 2,
                "never more than 2 inputs (co-spend heuristic): {:?}",
                tx.inputs
            );
            if tx.inputs.len() == 2 {
                assert!(tx.is_two_input_exception, "2-input must be a marked exception");
            }
        }
    }
}

/// R10 / decision #14: among coins that share no address, every planned transaction has
/// EXACTLY one input — the property the per-account import relies on ("coins of different
/// accounts never share a transaction"), because an address belongs to one account. The
/// co-spend test above tolerates the spec's marked 2-input exception; this one pins that it
/// is never taken, at every dial and every shape. Coins that do share an address:
/// `address_groups.rs` (ADR 0001).
#[test]
fn invariant_exactly_one_input_per_tx_so_accounts_never_share_one() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xACC0_0141);
    for shape in [planner::OutputShape::Split, planner::OutputShape::Whole] {
        for _ in 0..200 {
            let n = rng.gen_range(1..12);
            let utxos = random_utxos(&mut rng, n);
            let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
            let plan = Planner::plan_shaped(&utxos, &mut addr_source(n * 6), dial, &fee_ctx(1_700_000_000), FeeContext::MAX_AUTO_SAT_PER_VB, shape, &mut rng)
                .expect("plan");
            assert_eq!(plan.txs.len(), utxos.len(), "one tx per coin");
            for tx in &plan.txs {
                assert_eq!(tx.inputs.len(), 1, "exactly one input: {:?}", tx.inputs);
                assert!(!tx.is_two_input_exception, "the 2-input exception is never taken");
            }
        }
    }
}

#[test]
fn invariant_each_utxo_spent_exactly_once() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xBEEF01);
    for _ in 0..200 {
        let n = rng.gen_range(1..12);
        let utxos = random_utxos(&mut rng, n);
        let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
        let plan = Planner::plan(&utxos, &mut addr_source(n * 6), dial, &fee_ctx(1_700_000_000), &mut rng)
            .expect("plan");
        let mut spent: Vec<&String> = plan.txs.iter().flat_map(|t| t.inputs.iter()).collect();
        spent.sort();
        spent.dedup();
        assert_eq!(spent.len(), plan.txs.iter().map(|t| t.inputs.len()).sum::<usize>(),
            "no outpoint spent twice (double-spend guard)");
        assert_eq!(spent.len(), utxos.len(), "every input UTXO is migrated");
    }
}

#[test]
fn invariant_no_round_or_repeated_amounts() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xA4007A);
    const ROUND: u64 = 100_000; // 0.001 BTC
    for case in 0..500u64 {
        // Alternate random sets with identical-amount fleets at a low dial: the fleets force
        // many 1-output txs whose amounts sit in a band a few hundred sats wide — the worst
        // case for cross-tx collisions, which per-tx de-rounding alone cannot prevent.
        let (utxos, dial) = if case % 2 == 0 {
            let n = rng.gen_range(1..12);
            (random_utxos(&mut rng, n), Dial::new(rng.gen_range(1..=10)).unwrap())
        } else {
            let n = rng.gen_range(2..16);
            let amount = rng.gen_range(50_000u64..1_000_000);
            let utxos = (0..n)
                .map(|i| InputUtxo {
                    address: None,
                    outpoint: format!("{:064x}:0", case * 100 + i as u64),
                    amount_sats: amount,
                    script_type: ScriptType::Wpkh,
                    confirmations: 6,
                    key_exposure: Default::default(),
                })
                .collect();
            (utxos, Dial::new(rng.gen_range(1..=3)).unwrap())
        };
        let n = utxos.len();
        let plan = Planner::plan(&utxos, &mut addr_source(n * 6), dial, &fee_ctx(1_700_000_000), &mut rng)
            .expect("plan");
        let input_amount: std::collections::HashMap<&String, u64> =
            utxos.iter().map(|u| (&u.outpoint, u.amount_sats)).collect();
        let mut amounts = std::collections::HashSet::new();
        let mut derived_fee_total = 0u64;
        for tx in &plan.txs {
            let in_sum: u64 = tx.inputs.iter().map(|i| input_amount[i]).sum();
            let out_sum: u64 = tx.outputs.iter().map(|o| o.amount_sats).sum();
            // The nudge pass moves value only from outputs to fee, so the fee stays positive
            // and the exact-sum identity (fee = input − Σoutputs) holds by construction.
            assert!(out_sum < in_sum, "positive fee after the plan-wide nudge pass");
            derived_fee_total += in_sum - out_sum;
            for out in &tx.outputs {
                assert!(out.amount_sats >= DUST, "no sub-dust output: {}", out.amount_sats);
                assert_ne!(out.amount_sats % ROUND, 0, "no round amount: {}", out.amount_sats);
                assert!(amounts.insert(out.amount_sats), "no repeated amount: {}", out.amount_sats);
            }
        }
        assert_eq!(plan.total_fee_sats, derived_fee_total, "fee total reflects final amounts");
    }
}

#[test]
fn invariant_fresh_address_per_output() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xADD8A);
    for _ in 0..200 {
        let n = rng.gen_range(1..12);
        let utxos = random_utxos(&mut rng, n);
        let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
        let plan = Planner::plan(&utxos, &mut addr_source(n * 6), dial, &fee_ctx(1_700_000_000), &mut rng)
            .expect("plan");
        let mut addrs = std::collections::HashSet::new();
        for tx in &plan.txs {
            for out in &tx.outputs {
                assert!(addrs.insert(&out.to_address), "address reused: {}", out.to_address);
            }
        }
    }
}

#[test]
fn invariant_outputs_sum_to_input_minus_fee() {
    let mut rng = ChaCha8Rng::seed_from_u64(0x5050);
    for _ in 0..200 {
        let n = rng.gen_range(1..12);
        let utxos = random_utxos(&mut rng, n);
        let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
        let plan = Planner::plan(&utxos, &mut addr_source(n * 6), dial, &fee_ctx(1_700_000_000), &mut rng)
            .expect("plan");
        // Map outpoint -> input amount.
        let input_amount: std::collections::HashMap<&String, u64> =
            utxos.iter().map(|u| (&u.outpoint, u.amount_sats)).collect();
        for tx in &plan.txs {
            let in_sum: u64 = tx.inputs.iter().map(|i| input_amount[i]).sum();
            let out_sum: u64 = tx.outputs.iter().map(|o| o.amount_sats).sum();
            let fee = in_sum - out_sum;
            // Fee must be positive and sane (< 10% of input for these sizes at 5 sat/vB).
            assert!(fee > 0, "positive fee");
            assert!(fee < in_sum / 10 + 1000, "fee sane: {fee} on input {in_sum}");
            // No output equals the input minus an obvious fee (amount decorrelation).
            for out in &tx.outputs {
                assert_ne!(out.amount_sats, in_sum, "output must not equal whole input");
            }
        }
    }
}

#[test]
fn invariant_timing_within_schedule_and_ordered() {
    let mut rng = ChaCha8Rng::seed_from_u64(0x71E1);
    let now = 1_700_000_000u64;
    for _ in 0..200 {
        let n = rng.gen_range(1..12);
        let utxos = random_utxos(&mut rng, n);
        let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
        let plan = Planner::plan(&utxos, &mut addr_source(n * 6), dial, &fee_ctx(now), &mut rng)
            .expect("plan");
        let mut prev_not_before = now;
        for tx in &plan.txs {
            assert!(tx.not_before > now, "scheduled in the future");
            assert!(tx.not_after > tx.not_before, "window is open");
            assert!(tx.not_before >= prev_not_before, "schedule is non-decreasing");
            prev_not_before = tx.not_before;
        }
        assert_eq!(plan.completion_unix, plan.txs.iter().map(|t| t.not_after).max().unwrap());
    }
}

#[test]
fn invariant_fee_band_straddles_market_and_positive() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xFEE5);
    for _ in 0..200 {
        let n = rng.gen_range(1..12);
        let utxos = random_utxos(&mut rng, n);
        let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
        let plan = Planner::plan(&utxos, &mut addr_source(n * 6), dial, &fee_ctx(1_700_000_000), &mut rng)
            .expect("plan");
        for tx in &plan.txs {
            let (lo, hi) = tx.fee_band_sat_per_vb;
            assert!(lo >= 1.0 && hi > lo, "valid fee band ({lo},{hi})");
            // Band should be within a sane multiple of market (5.0) — not a fixed constant.
            assert!(lo < 20.0 && hi < 25.0, "fee band sane vs market");
        }
    }
}

/// Post-remediation fee-band LOW: whatever ceiling the caller states (the automatic
/// ceiling for a live estimate, a manual range's top), no planned band may exceed it —
/// for any market rate, including a hostile one far above the cap — and the band below
/// the cap stays a real ±25% band, never a single rate.
#[test]
fn invariant_fee_band_never_exceeds_the_callers_cap() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xCA9);
    for _ in 0..200 {
        let n = rng.gen_range(1..10);
        let utxos = random_utxos(&mut rng, n);
        let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
        let cap = [FeeContext::MAX_AUTO_SAT_PER_VB, 30.0, 7.5, 1.0, 999.0][rng.gen_range(0..5)];
        let market = [cap, cap * 0.5, cap * 4.0, 20_000.0, 5.0][rng.gen_range(0..5)];
        let fee = FeeContext { market_sat_per_vb: market, now_unix: 1_700_000_000 };
        let plan = Planner::plan_with_band_cap(&utxos, &mut addr_source(n * 6), dial, &fee, cap, &mut rng)
            .expect("plan");
        for tx in &plan.txs {
            let (lo, hi) = tx.fee_band_sat_per_vb;
            assert!(hi <= cap + 1e-9, "cap {cap} market {market}: band top {hi} above the cap");
            // D107: the floor is the market itself below 1 sat/vB, 1 sat/vB above it.
            let floor = market.clamp(FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB, cap).min(1.0);
            assert!(lo >= floor - 1e-12 && lo <= hi, "cap {cap} market {market}: malformed band ({lo},{hi}) under {floor}");
        }
    }
    // The cap is only a ceiling: a market far below it plans identically with or without it.
    let mut a = ChaCha8Rng::seed_from_u64(0xCA9A);
    let mut b = ChaCha8Rng::seed_from_u64(0xCA9A);
    let utxos = random_utxos(&mut a, 6);
    let _ = random_utxos(&mut b, 6);
    let capped = Planner::plan_with_band_cap(
        &utxos, &mut addr_source(64), Dial::new(5).unwrap(), &fee_ctx(1_700_000_000),
        FeeContext::MAX_AUTO_SAT_PER_VB, &mut a).unwrap();
    let plain = Planner::plan(&utxos, &mut addr_source(64), Dial::new(5).unwrap(), &fee_ctx(1_700_000_000), &mut b).unwrap();
    assert_eq!(capped, plain, "a cap above the market must not change the plan");
}

#[test]
fn higher_dial_means_longer_schedule() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xD1A1);
    let utxos = random_utxos(&mut rng, 8);
    let fast = Planner::plan(&utxos, &mut addr_source(64), Dial::new(1).unwrap(), &fee_ctx(1_700_000_000), &mut rng).unwrap();
    let slow = Planner::plan(&utxos, &mut addr_source(64), Dial::new(10).unwrap(), &fee_ctx(1_700_000_000), &mut rng).unwrap();
    assert!(
        slow.completion_unix > fast.completion_unix,
        "dial 10 should complete later than dial 1 ({} vs {})",
        slow.completion_unix, fast.completion_unix
    );
}

/// Both plans start from the SAME RNG state, so only the dial differs. Since D106 the
/// output count ignores the dial; two plans drawn from different states would differ in
/// their split by chance, and the score compares the split as well as the dial.
#[test]
fn privacy_score_in_range_and_higher_for_higher_dial() {
    let mut rng = ChaCha8Rng::seed_from_u64(0x5C0E);
    let utxos = random_utxos(&mut rng, 10);
    let mut same = rng.clone();
    let low = Planner::plan(&utxos, &mut addr_source(64), Dial::new(1).unwrap(), &fee_ctx(1_700_000_000), &mut rng).unwrap();
    let high = Planner::plan(&utxos, &mut addr_source(64), Dial::new(10).unwrap(), &fee_ctx(1_700_000_000), &mut same).unwrap();
    for s in [low.privacy_score, high.privacy_score] {
        assert!((0.0..=1.0).contains(&s), "score in [0,1]: {s}");
    }
    assert!(high.privacy_score > low.privacy_score, "higher dial => higher score");
    let shape = |p: &planner::MigrationPlan| p.txs.iter().map(|t| t.outputs.len()).collect::<Vec<_>>();
    assert_eq!(shape(&low), shape(&high), "D106: the dial does not change the output counts");
    assert_eq!(low.total_fee_sats, high.total_fee_sats, "D106: nor the fees");
}

#[test]
fn empty_utxo_set_errors() {
    let mut rng = ChaCha8Rng::seed_from_u64(1);
    let res = Planner::plan(&[], &mut addr_source(8), Dial::new(5).unwrap(), &fee_ctx(0), &mut rng);
    assert!(matches!(res, Err(planner::Error::EmptyUtxoSet)));
}

#[test]
fn dial_out_of_range_rejected() {
    assert!(Dial::new(0).is_err());
    assert!(Dial::new(11).is_err());
    assert!(Dial::new(1).is_ok() && Dial::new(10).is_ok());
}

/// Audit 2026-08-24 F6: windows used to be assigned in largest-first order, so the biggest coin
/// always broadcast first — an ordering readable straight off the public amounts. The planner
/// now shuffles before assigning windows: across many seeds the first-scheduled tx must NOT
/// always be the largest input, and the shuffle must stay deterministic per seed (a plan is
/// reproducible for a given UTXO set + seed).
#[test]
fn broadcast_order_is_not_largest_first() {
    let mut rng = ChaCha8Rng::seed_from_u64(0x0DE8);
    let utxos = random_utxos(&mut rng, 6);
    let largest = utxos
        .iter()
        .max_by_key(|u| u.amount_sats)
        .map(|u| u.outpoint.clone())
        .unwrap();

    let mut largest_first = 0;
    let seeds = 40u64;
    for seed in 0..seeds {
        let mut r = ChaCha8Rng::seed_from_u64(seed);
        let mut addrs = addr_source(64);
        let plan = Planner::plan(&utxos, &mut addrs, Dial::new(5).unwrap(), &fee_ctx(1_700_000_000), &mut r)
            .unwrap();
        let first = plan.txs.iter().min_by_key(|t| t.not_before).unwrap();
        if first.inputs[0] == largest {
            largest_first += 1;
        }
        // Determinism: same seed → same order.
        let mut r2 = ChaCha8Rng::seed_from_u64(seed);
        let mut addrs2 = addr_source(64);
        let plan2 = Planner::plan(&utxos, &mut addrs2, Dial::new(5).unwrap(), &fee_ctx(1_700_000_000), &mut r2)
            .unwrap();
        let order = |p: &planner::MigrationPlan| p.txs.iter().map(|t| t.inputs[0].clone()).collect::<Vec<_>>();
        assert_eq!(order(&plan), order(&plan2), "plan order must be reproducible per seed");
    }
    // With 6 inputs a uniform shuffle puts the largest first ~1/6 of the time; largest-first
    // ordering would score 40/40.
    assert!(
        largest_first < seeds as usize / 2,
        "largest input was scheduled first in {largest_first}/{seeds} seeds — order is still amount-driven"
    );
}

/// Decision #13: under `OutputShape::Whole`, over random coin sets and dials, every planned
/// tx has exactly one input and one output, every coin is spent exactly once, no address
/// repeats, the fee stays within the per-coin share, amounts stay non-round and unique, and
/// the shape never changes which coins are skipped.
#[test]
fn whole_shape_gives_one_output_per_coin_and_keeps_every_other_invariant() {
    use planner::OutputShape;
    let mut rng = ChaCha8Rng::seed_from_u64(0x13_0113);
    const ROUND: u64 = 100_000;
    for _ in 0..300 {
        let n = rng.gen_range(1..12);
        let mut utxos = random_utxos(&mut rng, n);
        if rng.gen_bool(0.3) {
            for u in utxos.iter_mut() {
                u.amount_sats = rng.gen_range(500..60_000); // the skip rule's territory
            }
        }
        let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
        let fee = FeeContext { market_sat_per_vb: rng.gen_range(1.0..80.0), now_unix: 1_700_000_000 };
        let addrs: Vec<String> = (0..n * 6).map(|i| format!("bc1qwhole{i:04}")).collect();
        let whole = Planner::plan_skipping_uneconomical_shaped(&utxos, &addrs, dial, &fee, 500.0, OutputShape::Whole, &mut rng);
        let split = Planner::plan_skipping_uneconomical_shaped(&utxos, &addrs, dial, &fee, 500.0, OutputShape::Split, &mut rng);
        let (whole, split) = match (whole, split) {
            (Ok(w), Ok(s)) => (w, s),
            (Err(_), Err(_)) => continue, // nothing plannable either way (all skipped)
            (w, s) => panic!("the shape changed plannability: whole={:?} split={:?}", w.is_ok(), s.is_ok()),
        };
        let (mut ws, mut ss) = (whole.skipped.outpoints(), split.skipped.outpoints());
        ws.sort();
        ss.sort();
        assert_eq!(ws, ss, "skip verdicts are shape-independent (order follows the shuffle)");
        let amount_of: std::collections::HashMap<&String, u64> = utxos.iter().map(|u| (&u.outpoint, u.amount_sats)).collect();
        let mut spent = std::collections::HashSet::new();
        let mut amounts = std::collections::HashSet::new();
        let mut addresses = std::collections::HashSet::new();
        for tx in &whole.plan.txs {
            assert_eq!(tx.inputs.len(), 1, "one coin per tx");
            assert_eq!(tx.outputs.len(), 1, "whole: one output per coin");
            assert!(spent.insert(tx.inputs[0].clone()), "each coin spent once");
            let coin = amount_of[&tx.inputs[0]];
            let out = tx.outputs[0].amount_sats;
            assert!(out >= DUST && out < coin, "positive fee, no sub-dust output");
            assert!((coin - out) * 100 <= coin * FeeContext::MAX_COIN_FEE_PERCENT, "fee within the per-coin share");
            assert_ne!(out % ROUND, 0, "no round amount");
            assert!(amounts.insert(out), "no repeated amount");
            assert!(addresses.insert(tx.outputs[0].to_address.clone()), "fresh address per output");
        }
        assert_eq!(whole.plan.tx_count + whole.skipped.count(), utxos.len(), "planned + skipped = all");
        assert_eq!(whole.addresses_consumed, whole.plan.tx_count, "exactly one address per planned coin");
    }
}

/// D109: over random coin sets, dials and smallest outputs, every split output is at least
/// the minimum (a one-output transaction may be a whole coin below it), no coin gets more
/// outputs than `amount / min`, sums are exact, and no output is round or repeated.
#[test]
fn invariant_no_split_output_under_the_smallest_output() {
    let mut rng = ChaCha8Rng::seed_from_u64(0x109);
    for _ in 0..200 {
        let n = rng.gen_range(1..12);
        let utxos = random_utxos(&mut rng, n);
        let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
        let min = [10_000u64, 50_000, 250_000, 1_000_000][rng.gen_range(0..4)];
        let plan = Planner::plan_shaped_min(&utxos, &mut addr_source(n * 6), dial, &fee_ctx(1_700_000_000),
            FeeContext::MAX_AUTO_SAT_PER_VB, planner::OutputShape::Split, min, &mut rng).expect("plan");
        let mut seen = std::collections::HashSet::new();
        for tx in &plan.txs {
            let coin = utxos.iter().find(|u| u.outpoint == tx.inputs[0]).unwrap().amount_sats;
            assert!(tx.outputs.len() <= ((coin / min) as usize).max(1), "min {min}: {} outputs for {coin}", tx.outputs.len());
            if tx.outputs.len() > 1 {
                assert!(tx.outputs.iter().all(|o| o.amount_sats >= min), "min {min}: {:?}", tx.outputs);
            }
            let out_sum: u64 = tx.outputs.iter().map(|o| o.amount_sats).sum();
            assert!(out_sum < coin, "fee positive");
            for o in &tx.outputs {
                assert_ne!(o.amount_sats % 100_000, 0, "round output");
                assert!(seen.insert(o.amount_sats), "repeated output");
            }
        }
    }
}

/// D118 (decision #20): plans that mix single-sig and multisig coins — any k-of-n up to
/// 15-of-15, at random rates and both shapes — keep every per-tx invariant: one input,
/// planned + skipped = all coins, sums exact (fee = input − Σoutputs, never zero), the coin
/// fee share, no output under the smallest output or dust, no round or repeated amount.
#[test]
fn invariant_mixed_single_and_multisig_sources() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xD118);
    let share = FeeContext::MAX_COIN_FEE_PERCENT;
    let mut multisig_planned = 0usize;
    let mut multisig_skipped = 0usize;
    for _ in 0..300 {
        let n = rng.gen_range(1..10);
        let mut utxos = random_utxos(&mut rng, n);
        for u in utxos.iter_mut() {
            if rng.gen_bool(0.5) {
                let keys = rng.gen_range(1..=15u8);
                u.script_type = ScriptType::WshMulti { k: rng.gen_range(1..=keys), n: keys };
            }
            u.amount_sats = rng.gen_range(2_000..5_000_000);
        }
        let market = rng.gen_range(1.0..60.0);
        let fee = FeeContext { market_sat_per_vb: market, now_unix: 1_700_000_000 };
        let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
        let shape = if rng.gen_bool(0.5) { planner::OutputShape::Split } else { planner::OutputShape::Whole };
        let min = [DUST, FeeContext::DEFAULT_MIN_OUTPUT_SATS][rng.gen_range(0..2)];
        let addrs: Vec<String> = (0..n * 6 + 8).map(|i| format!("bc1qnewaddr{i:04}")).collect();
        let outcome = Planner::plan_skipping_uneconomical_shaped_min(
            &utxos, &addrs, dial, &fee, FeeContext::MAX_SAT_PER_VB, shape, min, &mut rng);
        let coin: std::collections::HashMap<&String, &InputUtxo> = utxos.iter().map(|u| (&u.outpoint, u)).collect();
        let is_multi = |o: &String| matches!(coin[o].script_type, ScriptType::WshMulti { .. });
        match outcome {
            Ok(out) => {
                assert_eq!(out.plan.tx_count + out.skipped.count(), n, "planned + skipped = all coins");
                multisig_skipped += out.skipped.coins.iter().filter(|c| is_multi(&c.outpoint)).count();
                let mut seen = std::collections::HashSet::new();
                for tx in &out.plan.txs {
                    assert_eq!(tx.inputs.len(), 1, "one coin per tx");
                    let in_sum = coin[&tx.inputs[0]].amount_sats;
                    if is_multi(&tx.inputs[0]) {
                        multisig_planned += 1;
                    }
                    let out_sum: u64 = tx.outputs.iter().map(|o| o.amount_sats).sum();
                    assert!(out_sum < in_sum, "a fee is paid");
                    assert!((in_sum - out_sum) * 100 <= in_sum * share, "tx burns {} of {in_sum}", in_sum - out_sum);
                    if shape == planner::OutputShape::Whole {
                        assert_eq!(tx.outputs.len(), 1);
                    }
                    for o in &tx.outputs {
                        assert!(o.amount_sats >= DUST, "dust output {}", o.amount_sats);
                        if tx.outputs.len() > 1 {
                            assert!(o.amount_sats >= min, "split output {} under {min}", o.amount_sats);
                        }
                        assert_ne!(o.amount_sats % 100_000, 0, "round output {}", o.amount_sats);
                        assert!(seen.insert(o.amount_sats), "repeated output {}", o.amount_sats);
                    }
                }
            }
            Err(planner::Error::NothingEconomical { coins, .. }) => {
                assert_eq!(coins, n);
                multisig_skipped += utxos.iter().filter(|u| is_multi(&u.outpoint)).count();
            }
            Err(e) => panic!("unexpected planner error: {e}"),
        }
    }
    assert!(multisig_planned > 100, "multisig coins are planned ({multisig_planned})");
    assert!(multisig_skipped > 0, "and the fee share bites on heavy multisig inputs somewhere");
}
