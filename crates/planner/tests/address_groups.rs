//! Coins on one address move together, coins on different addresses never do (ADR 0001).

use std::collections::{HashMap, HashSet};

use planner::{Dial, Error, FeeContext, InputUtxo, MigrationPlan, OutputShape, PlanOutcome, Planner, ScriptType, SkipReason, VecAddressSource};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

const NOW: u64 = 1_700_000_000;

/// A confirmed P2WPKH coin on source address `address`.
fn coin(tag: u64, address: &str, amount_sats: u64) -> InputUtxo {
    InputUtxo {
        outpoint: format!("{tag:064x}:0"),
        address: Some(address.into()),
        amount_sats,
        script_type: ScriptType::Wpkh,
        confirmations: 6,
        key_exposure: Default::default(),
    }
}

fn fresh(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("bc1qnewaddr{i:04}")).collect()
}

fn plan_at(rate: f64, utxos: &[InputUtxo], shape: OutputShape, min_output: u64, seed: u64) -> Result<PlanOutcome, Error> {
    let fee = FeeContext { market_sat_per_vb: rate, now_unix: NOW };
    Planner::plan_skipping_uneconomical_shaped_min(
        utxos, &fresh(utxos.len() * 6 + 8), Dial::new(5).unwrap(), &fee, FeeContext::MAX_SAT_PER_VB,
        shape, min_output, &mut ChaCha8Rng::seed_from_u64(seed))
}

/// The coins of each send, sorted, by their tag.
fn sends(plan: &MigrationPlan) -> Vec<Vec<u64>> {
    let mut all: Vec<Vec<u64>> = plan.txs.iter().map(|t| {
        let mut tags: Vec<u64> = t.inputs.iter().map(|o| u64::from_str_radix(o.split(':').next().unwrap(), 16).unwrap()).collect();
        tags.sort_unstable();
        tags
    }).collect();
    all.sort();
    all
}

fn left_behind(out: &PlanOutcome) -> Vec<(u64, SkipReason)> {
    let mut all: Vec<(u64, SkipReason)> = out.skipped.coins.iter()
        .map(|c| (u64::from_str_radix(c.outpoint.split(':').next().unwrap(), 16).unwrap(), c.reason)).collect();
    all.sort_by_key(|c| c.0);
    all
}

#[test]
fn the_coins_of_one_address_leave_in_one_send() {
    let utxos = [
        coin(1, "shared", 1_000_000), coin(2, "alone", 5_000_000), coin(3, "shared", 2_000_000),
        coin(4, "pair", 700_000), coin(5, "shared", 3_000_000), coin(6, "pair", 800_000),
    ];
    let out = plan_at(5.0, &utxos, OutputShape::Split, 546, 1).unwrap();
    assert_eq!(sends(&out.plan), vec![vec![1, 3, 5], vec![2], vec![4, 6]]);
    assert_eq!(out.plan.tx_count, 3);
    assert_eq!(out.plan.total_input_sats, 12_500_000);
    assert!(out.skipped.is_empty());
}

/// Two coins whose address is not known may sit anywhere: neither is ever combined.
#[test]
fn coins_whose_address_is_not_known_are_never_combined() {
    let mut utxos = [coin(1, "", 1_000_000), coin(2, "", 2_000_000)];
    for u in &mut utxos {
        u.address = None;
    }
    let out = plan_at(5.0, &utxos, OutputShape::Split, 546, 1).unwrap();
    assert_eq!(sends(&out.plan), vec![vec![1], vec![2]]);
}

/// At 10 sat/vB a P2WPKH input costs 680 sats, a fifth of 3 400: a coin of 3 400 sats joins
/// the coin on its address, one of 3 399 stays behind, and the rest go without it.
#[test]
fn a_coin_joins_its_group_only_if_its_own_input_is_worth_its_fee() {
    let utxos = [coin(1, "shared", 1_000_000), coin(2, "shared", 3_400), coin(3, "shared", 3_399)];
    let out = plan_at(10.0, &utxos, OutputShape::Split, 546, 1).unwrap();
    assert_eq!(sends(&out.plan), vec![vec![1, 2]]);
    assert_eq!(left_behind(&out), vec![(3, SkipReason::Uneconomical)]);
}

/// At 10 sat/vB a coin of 4 000 sats costs 1 100 sats to move alone, more than its fifth.
/// Four of them on one address cost 3 140 together, within a fifth of 16 000: they go. Three
/// cost 2 460 of 12 000: all three stay.
#[test]
fn a_group_is_judged_as_a_whole() {
    let four: Vec<InputUtxo> = (1..=4).map(|i| coin(i, "shared", 4_000)).collect();
    let out = plan_at(10.0, &four, OutputShape::Split, 546, 1).unwrap();
    assert_eq!(sends(&out.plan), vec![vec![1, 2, 3, 4]]);
    let paid = out.plan.total_fee_sats;
    assert!((2_900..=3_200).contains(&paid), "a market-level fee within a fifth of the total: {paid}");

    let three_and_one = [coin(1, "shared", 4_000), coin(2, "shared", 4_000), coin(3, "shared", 4_000), coin(9, "other", 1_000_000)];
    let out = plan_at(10.0, &three_and_one, OutputShape::Split, 546, 1).unwrap();
    assert_eq!(sends(&out.plan), vec![vec![9]]);
    assert_eq!(left_behind(&out), vec![(1, SkipReason::Uneconomical), (2, SkipReason::Uneconomical), (3, SkipReason::Uneconomical)]);

    let err = plan_at(10.0, &three_and_one[..3], OutputShape::Split, 546, 1).unwrap_err();
    assert_eq!(err, Error::NothingEconomical { coins: 3, sats: 12_000, market_sat_per_vb: 10.0, unconfirmed_coins: 0 });
}

#[test]
fn an_unconfirmed_coin_stays_and_the_rest_of_its_address_goes() {
    let mut utxos = [coin(1, "shared", 1_000_000), coin(2, "shared", 2_000_000), coin(3, "shared", 3_000_000)];
    utxos[1].confirmations = 0;
    let out = plan_at(5.0, &utxos, OutputShape::Split, 546, 1).unwrap();
    assert_eq!(sends(&out.plan), vec![vec![1, 3]]);
    assert_eq!(left_behind(&out), vec![(2, SkipReason::Unconfirmed)]);
}

/// Three P2WPKH inputs and one P2WPKH output are 11 + 3 × 68 + 31 = 246 vB.
#[test]
fn a_group_pays_for_every_input_it_spends() {
    let utxos = [coin(1, "shared", 1_000_000), coin(2, "shared", 2_000_000), coin(3, "shared", 3_000_000)];
    for seed in 0..50 {
        let out = plan_at(20.0, &utxos, OutputShape::Whole, 546, seed).unwrap();
        assert_eq!(out.plan.txs[0].outputs.len(), 1, "a whole group is one new coin");
        let (lo, hi) = out.plan.txs[0].fee_band_sat_per_vb;
        let rate = out.plan.total_fee_sats as f64 / 246.0;
        assert!(rate >= (lo + hi) / 2.0 && rate <= hi, "seed {seed}: {rate} outside ({lo}, {hi})");
    }
}

/// Coins of 40 000 sats move whole under a smallest output of 50 000. Three of them on one
/// address are 120 000 sats, enough for two outputs.
#[test]
fn the_smallest_output_counts_the_groups_total() {
    let utxos: Vec<InputUtxo> = (1..=3).map(|i| coin(i, "shared", 40_000)).collect();
    let mut counts = HashSet::new();
    for seed in 0..60 {
        let out = plan_at(1.0, &utxos, OutputShape::Split, 50_000, seed).unwrap();
        let outputs = &out.plan.txs[0].outputs;
        assert!(outputs.len() == 1 || outputs.iter().all(|o| o.amount_sats >= 50_000), "{outputs:?}");
        counts.insert(outputs.len());
    }
    assert_eq!(counts, HashSet::from([1, 2]));
}

/// A group takes its place in the order like any other send.
#[test]
fn a_group_can_leave_first_or_last() {
    let mut utxos: Vec<InputUtxo> = (1..=4).map(|i| coin(i, &format!("own{i}"), 1_000_000 * i)).collect();
    utxos.extend([coin(8, "shared", 9_000_000), coin(9, "shared", 9_000_000)]);
    let places: HashSet<usize> = (0..100)
        .map(|seed| plan_at(5.0, &utxos, OutputShape::Split, 546, seed).unwrap().plan.txs.iter().position(|t| t.inputs.len() == 2).unwrap())
        .collect();
    assert_eq!(places, HashSet::from([0, 1, 2, 3, 4]));
}

/// The planner that skips nothing refuses a group that is not worth moving.
#[test]
fn a_group_not_worth_moving_is_refused_when_nothing_may_be_skipped() {
    let fee = FeeContext { market_sat_per_vb: 10.0, now_unix: NOW };
    for utxos in [
        vec![coin(1, "shared", 4_000), coin(2, "shared", 4_000)],
        vec![coin(1, "shared", 1_000_000), coin(2, "shared", 600)],
    ] {
        let got = Planner::plan(&utxos, &mut VecAddressSource::new(fresh(20)), Dial::new(5).unwrap(), &fee, &mut ChaCha8Rng::seed_from_u64(1));
        assert!(matches!(got, Err(Error::UneconomicalUtxo { .. })), "{got:?}");
    }
}

/// A transaction above 100 000 vB is not relayed. 1 467 P2WPKH coins and four outputs still
/// fit (13 + 1 467 x 68 + 4 x 43 = 99 941 vB); 1 468 do not, and leave in two sends that are
/// neighbours in the order and hold every coin.
#[test]
fn a_group_is_split_only_when_its_transaction_would_be_too_big_to_relay() {
    let others = || (1..=5).map(|i| coin(90_000 + i, &format!("own{i}"), 1_000_000 * i));
    let mut fits: Vec<InputUtxo> = (1..=1_467).map(|i| coin(i, "shared", 100_000 + i)).collect();
    fits.extend(others());
    let out = plan_at(2.0, &fits, OutputShape::Split, 546, 1).unwrap();
    assert_eq!(out.plan.tx_count, 6, "1 467 coins fit in one send");

    let mut too_big: Vec<InputUtxo> = (1..=1_468).map(|i| coin(i, "shared", 100_000 + i)).collect();
    too_big.extend(others());
    let mut first_places = HashSet::new();
    for seed in 0..40 {
        let out = plan_at(2.0, &too_big, OutputShape::Split, 546, seed).unwrap();
        assert_eq!(out.plan.tx_count, 7, "seed {seed}");
        assert!(out.skipped.is_empty(), "seed {seed}");
        let parts: Vec<usize> = (0..7).filter(|&i| out.plan.txs[i].inputs.len() > 1).collect();
        assert_eq!(parts.len(), 2, "seed {seed}");
        assert_eq!(parts[1], parts[0] + 1, "seed {seed}: the parts are neighbours");
        let mut held: Vec<u64> = sends(&out.plan).into_iter().filter(|s| s.len() > 1).flatten().collect();
        held.sort_unstable();
        assert_eq!(held, (1..=1_468).collect::<Vec<u64>>(), "seed {seed}: the parts hold every coin, once");
        first_places.insert(parts[0]);
    }
    assert_eq!(first_places, (0..6).collect(), "the parts can stand anywhere in the order");
}

/// At 10 sat/vB a send of 734 P2WPKH coins to one output costs 499 560 sats, a fifth of
/// 2 497 800. 734 coins of 3 400 sats are 2 495 600: 2 200 short. One coin of 6 400 instead
/// lifts one of the two parts above it, and only that part goes.
#[test]
fn a_part_not_worth_moving_stays_and_the_other_goes() {
    let mut utxos: Vec<InputUtxo> = (2..=1_468).map(|i| coin(i, "shared", 3_400)).collect();
    utxos.push(coin(1, "shared", 6_400));
    let out = plan_at(10.0, &utxos, OutputShape::Split, 546, 1).unwrap();
    assert_eq!(out.plan.tx_count, 1);
    assert_eq!(out.plan.txs[0].inputs.len(), 734);
    assert!(sends(&out.plan)[0].contains(&1));
    let stayed = left_behind(&out);
    assert_eq!(stayed.len(), 734);
    assert!(stayed.iter().all(|c| c.1 == SkipReason::Uneconomical));
}

/// Which stored plans the page asks to redraw: those with more sends on one address than its
/// coins need.
#[test]
fn a_plan_that_sends_an_address_apart_without_need_is_told_from_a_split_for_size() {
    let shared = |r: std::ops::RangeInclusive<u64>| r.map(|i| coin(i, "shared", 100_000)).collect::<Vec<_>>();
    let alone = vec![coin(9_999, "alone", 100_000)];
    assert!(planner::sends_an_address_apart(&[shared(1..=1), alone.clone(), shared(2..=2)]));
    assert!(!planner::sends_an_address_apart(&[shared(1..=2), alone.clone()]));
    assert!(!planner::sends_an_address_apart(&[shared(1..=734), shared(735..=1_468), alone.clone()]));
    assert!(planner::sends_an_address_apart(&[shared(1..=734), shared(735..=1_467), shared(1_468..=1_468)]));
    // Two coins whose address is not known may sit anywhere.
    let unknown = |tag| vec![InputUtxo { address: None, ..coin(tag, "", 100_000) }];
    assert!(!planner::sends_an_address_apart(&[unknown(1), unknown(2)]));
}

/// vbytes one input of these script types adds.
const INPUT_VB: [(ScriptType, u64); 5] = [
    (ScriptType::Pkh, 148), (ScriptType::ShWpkh, 91), (ScriptType::Wpkh, 68), (ScriptType::Tr, 58),
    (ScriptType::WshMulti { k: 2, n: 3 }, 105),
];

#[test]
fn invariants_over_random_coins_on_shared_addresses() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xADD_6509);
    let (mut groups, mut joined_small, mut stayed_small, mut whole_group_stayed) = (0, 0, 0, 0);
    for case in 0..1_500 {
        let n = rng.gen_range(1..18);
        let addresses = rng.gen_range(1..=n);
        let forms: Vec<usize> = (0..addresses).map(|_| rng.gen_range(0..INPUT_VB.len())).collect();
        let top = [6_000, 60_000, 50_000_000][rng.gen_range(0..3)];
        let utxos: Vec<InputUtxo> = (0..n).map(|i| {
            let a = rng.gen_range(0..addresses);
            InputUtxo {
                outpoint: format!("{:064x}:{i}", rng.gen::<u64>()),
                address: (!rng.gen_bool(0.05)).then(|| format!("bc1qold{a}")),
                amount_sats: rng.gen_range(500..top),
                script_type: INPUT_VB[forms[a]].0,
                confirmations: if rng.gen_bool(0.1) { 0 } else { 6 },
                key_exposure: Default::default(),
            }
        }).collect();
        let rate = rng.gen_range(0.2..40.0);
        let fee = FeeContext { market_sat_per_vb: rate, now_unix: NOW };
        let shape = if rng.gen_bool(0.3) { OutputShape::Whole } else { OutputShape::Split };
        let min = [546, 50_000][rng.gen_range(0..2)];
        let out = match Planner::plan_skipping_uneconomical_shaped_min(
            &utxos, &fresh(n * 6 + 8), Dial::new(rng.gen_range(1..=10)).unwrap(), &fee, FeeContext::MAX_AUTO_SAT_PER_VB, shape, min, &mut rng) {
            Ok(out) => out,
            Err(Error::NothingEconomical { .. } | Error::NothingConfirmed { .. }) => continue,
            Err(e) => panic!("case {case}: {e}"),
        };
        let by_outpoint: HashMap<&str, &InputUtxo> = utxos.iter().map(|u| (u.outpoint.as_str(), u)).collect();
        let vb = |u: &InputUtxo| INPUT_VB.iter().find(|(s, _)| *s == u.script_type).unwrap().1;
        let own_input_fits = |u: &InputUtxo| (vb(u) as f64 * rate).ceil() as u64 * 5 <= u.amount_sats;

        // Every coin is in exactly one place.
        let mut placed: Vec<&str> = out.plan.txs.iter().flat_map(|t| t.inputs.iter().map(String::as_str))
            .chain(out.skipped.coins.iter().map(|c| c.outpoint.as_str())).collect();
        placed.sort_unstable();
        let mut all: Vec<&str> = by_outpoint.keys().copied().collect();
        all.sort_unstable();
        assert_eq!(placed, all, "case {case}");

        let (mut left_from, mut amounts, mut paid_to, mut fees, mut moved) = (HashSet::new(), HashSet::new(), HashSet::new(), 0, 0);
        for tx in &out.plan.txs {
            let coins: Vec<&InputUtxo> = tx.inputs.iter().map(|o| by_outpoint[o.as_str()]).collect();
            // One address, one send.
            match &coins[0].address {
                Some(a) => {
                    assert!(coins.iter().all(|c| c.address.as_ref() == Some(a)), "case {case}: two addresses in one send");
                    assert!(left_from.insert(a.clone()), "case {case}: {a} is spent from twice");
                }
                None => assert_eq!(coins.len(), 1, "case {case}: an unknown address was combined"),
            }
            assert!(coins.iter().all(|c| c.confirmations > 0), "case {case}");
            if coins.len() > 1 {
                groups += 1;
                assert!(coins.iter().all(|c| own_input_fits(c)), "case {case}: a coin joined that is not worth its input");
                joined_small += coins.iter().filter(|c| c.amount_sats < 3_000).count();
            }
            // Money.
            let (input, output) = (coins.iter().map(|c| c.amount_sats).sum::<u64>(), tx.outputs.iter().map(|o| o.amount_sats).sum::<u64>());
            assert!(output < input, "case {case}: no fee");
            assert!((input - output) * 100 <= input * 20, "case {case}: {} of {input} burnt", input - output);
            fees += input - output;
            moved += input;
            assert!(!tx.is_two_input_exception);
            assert!((1..=4).contains(&tx.outputs.len()) && (shape == OutputShape::Split || tx.outputs.len() == 1), "case {case}");
            for o in &tx.outputs {
                assert!(o.amount_sats >= if tx.outputs.len() > 1 { min } else { 546 }, "case {case}: {}", o.amount_sats);
                assert!(paid_to.insert(o.to_address.clone()), "case {case}: address reused");
                assert!(amounts.insert(o.amount_sats) && o.amount_sats % 100_000 != 0, "case {case}: {} repeats or is round", o.amount_sats);
            }
        }
        assert_eq!((out.plan.total_fee_sats, out.plan.total_input_sats, out.plan.tx_count), (fees, moved, out.plan.txs.len()), "case {case}");

        // What stayed behind stayed for its reason.
        for c in &out.skipped.coins {
            let u = by_outpoint[c.outpoint.as_str()];
            assert_eq!(c.reason == SkipReason::Unconfirmed, u.confirmations == 0, "case {case}");
            if c.reason == SkipReason::Uneconomical {
                if u.address.as_ref().is_some_and(|a| left_from.contains(a)) {
                    assert!(!own_input_fits(u), "case {case}: a coin worth its input was left on an address the plan spends from");
                    stayed_small += 1;
                } else if own_input_fits(u) {
                    whole_group_stayed += 1;
                }
            }
        }
    }
    assert!(groups > 500 && joined_small > 50 && stayed_small > 50 && whole_group_stayed > 50,
        "the random sets reach every rule: {groups} {joined_small} {stayed_small} {whole_group_stayed}");
}
