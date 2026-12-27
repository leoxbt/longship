//! The switch "Send key-visible coins first" (key-exposure decisions 13 to 15).

use planner::draw::{usual_last_key_visible, usual_send_range};
use planner::{Dial, Error, FeeContext, InputUtxo, KeyExposure, OutputShape, PlanOutcome, Planner, ScriptType, SendOrder};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use KeyExposure::{Hidden, NotKnown, Visible};

/// A confirmed coin of 1 000 000 sats and a bit, on source address `address`.
fn coin(tag: u64, address: &str, key_exposure: KeyExposure) -> InputUtxo {
    InputUtxo {
        outpoint: format!("{tag:x}:0"),
        address: Some(address.into()),
        amount_sats: 1_000_000 + tag * 7_919,
        script_type: ScriptType::Wpkh,
        confirmations: 6,
        key_exposure,
    }
}

fn plan(utxos: &[InputUtxo], order: SendOrder, seed: u64) -> Result<PlanOutcome, Error> {
    let addresses: Vec<String> = (0..utxos.len() * 6 + 8).map(|i| format!("bc1qnewaddr{i:04}")).collect();
    let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
    Planner::plan_skipping_uneconomical_ordered(
        utxos, &addresses, Dial::new(5).unwrap(), &fee, FeeContext::MAX_SAT_PER_VB,
        OutputShape::Split, 546, order, &mut ChaCha8Rng::seed_from_u64(seed))
}

/// The coins of each send, in the order the sends leave.
fn in_time_order(out: &PlanOutcome) -> Vec<Vec<String>> {
    let mut txs: Vec<_> = out.plan.txs.iter().collect();
    txs.sort_by_key(|t| t.not_before);
    txs.iter().map(|t| t.inputs.clone()).collect()
}

fn six() -> [InputUtxo; 6] {
    [
        coin(1, "a", Visible), coin(2, "b", Hidden), coin(3, "c", NotKnown),
        coin(4, "d", Hidden), coin(5, "e", Visible), coin(6, "f", Hidden),
    ]
}

#[test]
fn key_visible_and_not_known_coins_leave_before_every_other_and_each_part_is_shuffled() {
    let (mut first_parts, mut second_parts) = (std::collections::HashSet::new(), std::collections::HashSet::new());
    for seed in 0..200 {
        let sends: Vec<String> = in_time_order(&plan(&six(), SendOrder::KeyVisibleFirst, seed).unwrap()).concat();
        let (first, second) = sends.split_at(3);
        let sorted = |part: &[String]| { let mut p = part.to_vec(); p.sort(); p };
        assert_eq!(sorted(first), ["1:0", "3:0", "5:0"], "seed {seed}");
        assert_eq!(sorted(second), ["2:0", "4:0", "6:0"], "seed {seed}");
        first_parts.insert(first.to_vec());
        second_parts.insert(second.to_vec());
    }
    // Three coins have six orders: 200 plans show them all, in both parts.
    assert_eq!((first_parts.len(), second_parts.len()), (6, 6));
}

#[test]
fn switched_off_the_exposure_changes_nothing() {
    for seed in 0..100 {
        let hidden = six().map(|c| InputUtxo { key_exposure: Hidden, ..c });
        let off = plan(&six(), SendOrder::Shuffled, seed).unwrap();
        let blind = plan(&hidden, SendOrder::Shuffled, seed).unwrap();
        assert_eq!(in_time_order(&off), in_time_order(&blind), "seed {seed}");
        assert_eq!((off.plan.total_fee_sats, off.plan.completion_unix), (blind.plan.total_fee_sats, blind.plan.completion_unix));
    }
}

/// All the coins in one part, whichever: the switch has nothing to order.
#[test]
fn with_one_kind_of_coin_the_switch_changes_nothing() {
    for exposure in [Visible, Hidden, NotKnown] {
        for seed in 0..50 {
            let coins = six().map(|c| InputUtxo { key_exposure: exposure, ..c });
            assert_eq!(plan(&coins, SendOrder::KeyVisibleFirst, seed).unwrap().plan,
                plan(&coins, SendOrder::Shuffled, seed).unwrap().plan, "{exposure:?}, seed {seed}");
        }
    }
}

/// The key belongs to the address: one coin that shows it speaks for the coins beside it, and
/// one that is not known leaves the send not known. Recorded in either order.
#[test]
fn every_send_records_the_exposure_of_its_address() {
    let utxos = [
        coin(1, "seen", NotKnown), coin(2, "seen", Visible), coin(3, "seen", Hidden),
        coin(4, "doubt", Hidden), coin(5, "doubt", NotKnown),
        coin(6, "quiet", Hidden), coin(7, "quiet", Hidden),
    ];
    for order in [SendOrder::Shuffled, SendOrder::KeyVisibleFirst] {
        let out = plan(&utxos, order, 3).unwrap();
        let mut of: Vec<(usize, KeyExposure)> = out.plan.txs.iter().map(|t| (t.inputs.len(), t.key_exposure.unwrap())).collect();
        of.sort_by_key(|x| (x.0, x.1.as_str()));
        assert_eq!(of, [(2, Hidden), (2, NotKnown), (3, Visible)], "{order:?}");
    }
}

/// A coin that stays behind has no say in a send it is not part of.
#[test]
fn a_coin_left_behind_does_not_move_its_address_forward() {
    let utxos = [
        InputUtxo { amount_sats: 600, ..coin(1, "a", NotKnown) }, coin(2, "a", Hidden),
        InputUtxo { confirmations: 0, ..coin(3, "b", Visible) }, coin(4, "b", Hidden),
    ];
    let out = plan(&utxos, SendOrder::KeyVisibleFirst, 1).unwrap();
    assert_eq!(out.plan.txs.iter().map(|t| t.key_exposure).collect::<Vec<_>>(), [Some(Hidden), Some(Hidden)]);
}

#[test]
fn the_order_holds_over_random_coins() {
    let mut rng = ChaCha8Rng::seed_from_u64(0x0707);
    let mut mixed = 0;
    for case in 0..600 {
        let n = rng.gen_range(1..20);
        let addresses = rng.gen_range(1..=n);
        let utxos: Vec<InputUtxo> = (0..n).map(|i| {
            let e = [Visible, Hidden, NotKnown][rng.gen_range(0..3)];
            InputUtxo { amount_sats: rng.gen_range(500..3_000_000), ..coin(i, &format!("a{}", rng.gen_range(0..addresses)), e) }
        }).collect();
        let (on, off) = match (plan(&utxos, SendOrder::KeyVisibleFirst, case), plan(&utxos, SendOrder::Shuffled, case)) {
            (Ok(on), Ok(off)) => (on, off),
            (Err(Error::NothingEconomical { .. }), Err(Error::NothingEconomical { .. })) => continue,
            other => panic!("case {case}: {other:?}"),
        };
        let hidden: std::collections::HashSet<&str> = utxos.iter().filter(|c| c.key_exposure == Hidden).map(|c| c.outpoint.as_str()).collect();
        let sends = in_time_order(&on);
        let all_hidden: Vec<bool> = sends.iter().map(|s| s.iter().all(|o| hidden.contains(o.as_str()))).collect();
        assert!(all_hidden.windows(2).all(|w| w[0] <= w[1]), "case {case}: {all_hidden:?}");
        mixed += usize::from(all_hidden.first() != all_hidden.last());
        // The same coins move and stay, at the same times.
        let set = |o: &PlanOutcome| { let mut s = in_time_order(o); s.sort(); s };
        assert_eq!(set(&on), set(&off), "case {case}");
        assert_eq!(on.skipped.count(), off.skipped.count(), "case {case}");
    }
    assert!(mixed > 200, "{mixed}");
}

#[test]
fn the_privacy_notes_name_the_cost_only_when_the_order_shows_two_parts() {
    let cost = "Key-visible coins leave first by request: the order can hint that these sends belong together.";
    assert!(plan(&six(), SendOrder::KeyVisibleFirst, 1).unwrap().plan.privacy_notes.contains(cost));
    assert!(!plan(&six(), SendOrder::Shuffled, 1).unwrap().plan.privacy_notes.contains(cost));
    assert!(!plan(&[coin(1, "a", Visible)], SendOrder::KeyVisibleFirst, 1).unwrap().plan.privacy_notes.contains(cost));
}

/// 1 500 P2WPKH inputs of 68 vbytes pass the 100 000 vbytes one transaction may have, so the
/// address leaves in two sends. With the switch on they leave next to each other in the first
/// part, and both record their address's exposure, though only one coin of it shows the key.
#[test]
fn the_parts_of_a_split_group_stay_neighbours_with_the_switch_on() {
    let mut places = std::collections::HashSet::new();
    for seed in 0..12 {
        let mut utxos: Vec<InputUtxo> = (100..1_600).map(|i| coin(i, "large", if i == 1_000 { Visible } else { Hidden })).collect();
        utxos.extend(six());
        let out = plan(&utxos, SendOrder::KeyVisibleFirst, seed).unwrap();
        let mut txs: Vec<_> = out.plan.txs.iter().collect();
        txs.sort_by_key(|t| t.not_before);
        let large: Vec<usize> = (0..txs.len()).filter(|i| txs[*i].inputs.len() > 1).collect();
        assert_eq!((txs.len(), large.len(), large[1] - large[0]), (8, 2, 1), "seed {seed}: {large:?}");
        assert_eq!(large.iter().map(|i| txs[*i].inputs.len()).sum::<usize>(), 1_500);
        assert!(large.iter().all(|i| txs[*i].key_exposure == Some(Visible)), "seed {seed}");
        // Coins 1, 3 and 5 and the two parts, then the three hidden ones.
        assert_eq!(txs.iter().map(|t| t.key_exposure == Some(Hidden)).collect::<Vec<_>>(),
            [false, false, false, false, false, true, true, true], "seed {seed}");
        places.insert(large[0]);
    }
    assert!(places.len() > 1, "the large address has no fixed place: {places:?}");
}

// ---------- key-exposure 09: when the last key-visible coin usually leaves ----------

/// The answer for `visible`, `not_known` and `hidden` sends at pace `d`.
fn last_leaves(visible: usize, not_known: usize, hidden: usize, order: SendOrder, d: u8) -> Option<u64> {
    let mut sends = vec![Some(Hidden); hidden];
    sends.extend(vec![Some(Visible); visible]);
    sends.extend(vec![Some(NotKnown); not_known]);
    usual_last_key_visible(&sends, order, Dial::new(d).unwrap())
}

/// The middle one of 1000 real plans of the six coins: when their last Key visible coin left.
fn real_median(order: SendOrder) -> f64 {
    let mut real: Vec<u64> = (0..1000).map(|seed| {
        let out = plan(&six(), order, seed).unwrap();
        out.plan.txs.iter().filter(|t| t.key_exposure == Some(Visible)).map(|t| t.not_before - 1_700_000_000).max().unwrap()
    }).collect();
    real.sort_unstable();
    real[500] as f64
}

#[test]
fn the_last_key_visible_coin_leaves_when_real_plans_send_it() {
    for order in [SendOrder::Shuffled, SendOrder::KeyVisibleFirst] {
        let (said, real) = (last_leaves(2, 1, 3, order, 5).unwrap() as f64, real_median(order));
        assert!((said / real - 1.0).abs() <= 0.12, "{order:?}: said {said}, real plans {real}");
    }
}

#[test]
fn the_last_key_visible_coin_leaves_on_the_usual_ranges_own_schedules() {
    let d = |d| Dial::new(d).unwrap();
    for order in [SendOrder::Shuffled, SendOrder::KeyVisibleFirst] {
        // With every send key-visible it is the plan's last send: the same number, not a near one.
        assert_eq!(last_leaves(7, 0, 0, order, 4), Some(usual_send_range(7, d(4)).last_send[1]));
        assert_eq!(last_leaves(2, 1, 3, order, 5), last_leaves(2, 1, 3, order, 5), "it stays put");
        let paces: Vec<u64> = (1..=10).map(|p| last_leaves(2, 1, 3, order, p).unwrap()).collect();
        assert!(paces.windows(2).all(|p| p[0] < p[1]), "a slower pace, a later answer: {paces:?}");
    }
    // The switch brings it forward; more hidden coins then no longer push it back.
    let first = |hidden| last_leaves(2, 1, hidden, SendOrder::KeyVisibleFirst, 5).unwrap();
    assert!(first(20) * 3 < last_leaves(2, 1, 20, SendOrder::Shuffled, 5).unwrap());
    assert!((first(20) as f64 / first(3) as f64 - 1.0).abs() < 0.15, "{} {}", first(20), first(3));
}

#[test]
fn a_plan_without_key_visible_coins_has_no_last_one() {
    for order in [SendOrder::Shuffled, SendOrder::KeyVisibleFirst] {
        assert_eq!(last_leaves(0, 0, 4, order, 5), None);
        assert_eq!(last_leaves(0, 2, 4, order, 5), None, "Not known is not Key visible");
        assert_eq!(last_leaves(0, 0, 0, order, 5), None);
        assert_eq!(usual_last_key_visible(&[None, None], order, Dial::new(5).unwrap()), None, "a plan with no record");
    }
}
