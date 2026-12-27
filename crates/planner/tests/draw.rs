//! The schedule draw module (deepen-core 04): one home for how schedules are drawn.
//! **Usual ranges** run on one fixed seed, so the same plan at the same pace always shows
//! the same range; a **Draw** is one real random schedule, absolute send windows in the
//! order they are applied to the waiting sends.

use planner::draw::{usual_last_key_visible, usual_range, usual_send_range, Draw, Place, Position, RescheduleGeometry};
use planner::{expected_gap_secs, Dial, FeeContext, InputUtxo, KeyExposure, MigrationPlan, Planner, ScriptType, SendOrder, SendSpread, VecAddressSource};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

const NOW: u64 = 1_700_000_000;

fn dial(d: u8) -> Dial {
    Dial::new(d).unwrap()
}

/// One real plan of `n` coins at `dial`, drawn on `seed`.
fn real_plan(n: usize, dial: Dial, seed: u64) -> MigrationPlan {
    let utxos: Vec<InputUtxo> = (0..n)
        .map(|i| InputUtxo { address: None, outpoint: format!("{:064x}:0", i + 1), amount_sats: 1_000_000 + i as u64 * 37_013, script_type: ScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() })
        .collect();
    let mut addrs = VecAddressSource::new((0..n * 8).map(|i| format!("bc1qdst{i:040}")).collect());
    let fee = FeeContext { market_sat_per_vb: 2.0, now_unix: NOW };
    let plan = Planner::plan(&utxos, &mut addrs, dial, &fee, &mut ChaCha8Rng::seed_from_u64(seed)).unwrap();
    assert_eq!(plan.tx_count, n, "every coin planned");
    plan
}

/// Eight in ten of `real` land inside `[lo, hi]` and their median sits on `mid`.
fn assert_calibrated(what: &str, [lo, mid, hi]: [u64; 3], mut real: Vec<u64>) {
    let inside = real.iter().filter(|&&t| t >= lo && t <= hi).count() as f64 / real.len() as f64;
    real.sort_unstable();
    let median = real[real.len() / 2] as f64;
    let what = format!("{what}: range {lo}..{hi}, typical {mid}, real median {median}, {:.0}% inside", inside * 100.0);
    eprintln!("{what}");
    assert!((0.70..=0.90).contains(&inside), "{what}");
    assert!((median / mid as f64 - 1.0).abs() <= 0.12, "{what}");
}

/// The dial screen and Review show exactly the ranges they showed before this module
/// existed (literals captured from the old route helper on the same seed and draw count).
#[test]
fn the_usual_range_on_the_dial_and_review_is_unchanged() {
    for (n, d, first, completion) in [
        (1usize, 3u8, [1082, 4281, 13274], [34386, 37579, 46603]),
        (5, 6, [3310, 20188, 71098], [93562, 159212, 259870]),
        (12, 10, [35492, 199018, 652925], [2171603, 3104759, 4351005]),
        (250, 4, [1736, 6997, 23605], [2324345, 2508054, 2714245]),
        (1000, 2, [894, 2428, 7706], [3542264, 3663146, 3793587]),
    ] {
        let s = usual_range(n, dial(d));
        assert_eq!((s.first_window, s.completion), (first, completion), "{n} sends at pace {d}");
    }
}

/// A real pace draw on a seeded generator is reproducible, and its windows are exactly the
/// ones the pace change wrote before this module (captured from the old route on the same
/// generator): absolute, one per waiting send, in the shuffled order they are applied.
#[test]
fn a_pace_draw_with_a_seeded_generator_is_reproducible_and_unchanged() {
    let draw = Draw::pace_with(4, dial(5), NOW, &mut rand::rngs::StdRng::seed_from_u64(7));
    assert_eq!(draw.windows(), &[
        (1700096647, 1700122072), (1700067865, 1700094777), (1700102594, 1700127831), (1700057561, 1700083017),
    ]);
    assert_eq!(Draw::pace_with(4, dial(5), NOW, &mut rand::rngs::StdRng::seed_from_u64(7)), draw);
    assert_eq!(draw.len(), 4);
    assert_eq!(draw.first_opens_at(), Some(1700057561));
    assert_eq!(draw.last_opens_at(), Some(1700102594));
    assert_eq!(draw.last_closes_at(), Some(1700127831));
    let empty = Draw::pace(0, dial(5), NOW);
    assert!(empty.is_empty());
    assert_eq!((empty.first_opens_at(), empty.last_opens_at(), empty.last_closes_at()), (None, None, None));
}

/// Every window of a pace draw opens at least 17 s after the change (one gap out, never at
/// the click) and has a length — at every pace, over many draws.
#[test]
fn every_pace_draw_window_opens_one_gap_after_the_change() {
    let mut rng = ChaCha8Rng::seed_from_u64(11);
    for d in 1..=10 {
        for _ in 0..500 {
            let draw = Draw::pace_with(6, dial(d), NOW, &mut rng);
            assert_eq!(draw.len(), 6);
            for &(nb, na) in draw.windows() {
                assert!(nb >= NOW as i64 + 17, "pace {d}: {draw:?}");
                assert!(na > nb, "pace {d}: {draw:?}");
            }
        }
    }
}

/// D127: a draw says where it lands against the usual range for its size and pace: its
/// last opening, counted from when it was drawn, against the range's last send. Four sends
/// at pace 5 usually send their last one 30104..113884 s after the change.
#[test]
fn a_draw_lands_early_usual_or_late_against_the_usual_range() {
    let usual = usual_send_range(4, dial(5));
    assert_eq!(usual.last_send, [30104, 63802, 113884]);
    for (seed, last_send_secs, want) in [
        (17u64, 21645u64, Position::Early),
        (7, 102594, Position::Usual),
        (22, 128553, Position::Late),
    ] {
        let draw = Draw::pace_with(4, dial(5), NOW, &mut rand::rngs::StdRng::seed_from_u64(seed));
        assert_eq!(draw.last_opens_at(), Some((NOW + last_send_secs) as i64), "seed {seed}");
        assert_eq!(draw.position(NOW, &usual), want, "seed {seed}");
    }
}

/// D125's boundary rule: only strictly before p10 is early and strictly after p90 late; a
/// last opening exactly on either end is usual. Seed 7's last send opens 102594 s out.
#[test]
fn a_last_opening_on_either_end_of_the_usual_range_is_usual() {
    let draw = Draw::pace_with(4, dial(5), NOW, &mut rand::rngs::StdRng::seed_from_u64(7));
    let range = |p10, p90| SendSpread { first_send: [0, 0, 0], last_send: [p10, 60_000, p90] };
    assert_eq!(draw.position(NOW, &range(102594, 150_000)), Position::Usual, "on p10");
    assert_eq!(draw.position(NOW, &range(102595, 150_000)), Position::Early, "one second before p10");
    assert_eq!(draw.position(NOW, &range(30_000, 102594)), Position::Usual, "on p90");
    assert_eq!(draw.position(NOW, &range(30_000, 102593)), Position::Late, "one second after p90");
    // Counted from when it was drawn, not from the epoch.
    assert_eq!(draw.position(NOW + 1, &range(102594, 150_000)), Position::Early);
}

/// Real draws come from the OS generator: two draws of the same plan and pace differ.
#[test]
fn real_draws_are_random() {
    assert_ne!(Draw::pace(8, dial(6), NOW), Draw::pace(8, dial(6), NOW));
}

const RESCHEDULE: RescheduleGeometry = RescheduleGeometry { start_secs: 600, mean_gap_secs: 1800, window_secs: 900 };

/// The re-schedule draw keeps its geometry: the windows the old route helper drew and the
/// shuffled assignment it made, on the same seeded generator (captured literals).
#[test]
fn the_re_schedule_draw_is_unchanged() {
    let draw = Draw::reschedule_with(5, NOW as i64, RESCHEDULE, &mut rand::rngs::StdRng::seed_from_u64(7));
    assert_eq!(draw.windows(), &[
        (1700006905, 1700007805), (1700010442, 1700011342), (1700015985, 1700016885),
        (1700000600, 1700001500), (1700012839, 1700013739),
    ]);
    assert_eq!(draw.first_opens_at(), Some(1700000600));
    assert_eq!(draw.last_closes_at(), Some(1700016885));
}

/// Audit F6: re-schedule gaps are exponential draws around the mean (never the fixed
/// `i × spacing` cadence), windows keep their length, and the first opens exactly at the
/// start offset.
#[test]
fn re_schedule_windows_are_poisson_not_a_fixed_cadence() {
    let now = NOW as i64;
    let sorted = |d: Draw| { let mut w = d.into_windows(); w.sort_unstable(); w };
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let w = sorted(Draw::reschedule_with(8, now, RESCHEDULE, &mut rng));
    assert_eq!(w.len(), 8);
    assert_eq!(w[0].0, now + 600, "first opens exactly at start (the documented contract)");
    let gaps: Vec<i64> = w.windows(2).map(|p| p[1].0 - p[0].0).collect();
    assert!(gaps.iter().all(|g| *g >= 1), "strictly increasing: {gaps:?}");
    assert!(gaps.iter().any(|g| *g != gaps[0]), "gaps differ: {gaps:?}");
    assert!(!gaps.iter().all(|g| *g == 1800), "not the mean every time: {gaps:?}");
    assert!(w.iter().all(|(nb, na)| na - nb == 900), "window length honored");
    // Another seed → a different geometry (the schedule is not a function of n alone).
    let mut rng2 = rand::rngs::StdRng::seed_from_u64(8);
    assert_ne!(w, sorted(Draw::reschedule_with(8, now, RESCHEDULE, &mut rng2)));
    // A tiny mean (regtest: 1 s) keeps the offset proportionate — no 60 s tail on a 1 s gap.
    let tiny = RescheduleGeometry { start_secs: 1, mean_gap_secs: 1, window_secs: 60 };
    let w3 = sorted(Draw::reschedule_with(4, now, tiny, &mut rng2));
    assert!(w3.windows(2).all(|p| (1..=10).contains(&(p[1].0 - p[0].0))), "{w3:?}");
}

/// The range the dial screen advertises ("≈ 14 days, usually 10–19") is what real plans get:
/// eight real plans in ten land inside it and the typical value sits at their median — at
/// 1, 5, 8 and 120 coins, low and high paces (Leo, 2026-11-25: the old single-sample dry run
/// said ≈14 days, the plan he created ran ~28).
#[test]
fn eight_real_plans_in_ten_land_inside_the_usual_range() {
    for (n, d, plans) in [(1usize, 3u8, 1000u64), (1, 10, 1000), (5, 8, 1000), (8, 8, 1000), (8, 10, 1000), (120, 6, 200)] {
        let real = (0..plans).map(|k| real_plan(n, dial(d), 1_000 + k).completion_unix - NOW).collect();
        assert_calibrated(&format!("{n} coin(s) at pace {d}"), usual_range(n, dial(d)).completion, real);
    }
}

/// The Change pace card's range of when the sends go out is what a re-paced schedule gets,
/// and a re-paced schedule is indistinguishable in timing from a real plan at that pace:
/// eight real plans in ten send their last send inside it.
#[test]
fn eight_real_plans_in_ten_send_their_last_send_inside_the_pace_cards_range() {
    for (n, d, plans) in [(1usize, 3u8, 800u64), (9, 6, 800), (9, 8, 800), (25, 4, 300)] {
        let s = usual_send_range(n, dial(d));
        let real = (0..plans).map(|k| real_plan(n, dial(d), 5_000 + k).txs.iter().map(|t| t.not_before - NOW).max().unwrap()).collect();
        assert_calibrated(&format!("{n} send(s) at pace {d}"), s.last_send, real);
        let [f0, f1, f2] = s.first_send;
        assert!(f0 <= f1 && f1 <= f2 && f2 <= s.last_send[2], "{s:?}");
    }
}

/// The same plan at the same pace always shows the same usual range (one fixed seed: the
/// screen does not flicker); the ranges are ordered, grow with the pace, and are empty
/// without sends.
#[test]
fn the_same_plan_and_pace_give_the_same_usual_range() {
    assert_eq!(usual_range(7, dial(8)), usual_range(7, dial(8)));
    assert_eq!(usual_send_range(9, dial(6)), usual_send_range(9, dial(6)));
    assert_eq!(usual_range(0, dial(5)), Default::default());
    assert_eq!(usual_send_range(0, dial(5)), Default::default());
    let (mut prev_run, mut prev_last) = (0, 0);
    for d in 1..=10 {
        let s = usual_range(12, dial(d));
        let [a, b, c] = s.completion;
        assert!(a <= b && b <= c && a > 0, "pace {d}: {s:?}");
        let [f0, f1, f2] = s.first_window;
        assert!(f0 <= f1 && f1 <= f2 && f2 <= c, "pace {d}: {s:?}");
        assert!(b > prev_run, "the typical length grows with the pace: {d} {s:?}");
        prev_run = b;
        let p = usual_send_range(9, dial(d));
        let [a, b, c] = p.last_send;
        assert!(a <= b && b <= c && a > 0, "pace {d}: {p:?}");
        assert!(b > prev_last, "the typical last send grows with the pace: {d} {p:?}");
        prev_last = b;
    }
}

/// A pace draw's gaps average what the dial sets (plus the planner's 17..997 s non-round
/// offset, ~507 s on average): a re-paced plan runs at the pace it was changed to.
#[test]
fn a_pace_draws_gaps_average_what_the_dial_sets() {
    for d in [1u8, 4, 6, 8, 10] {
        let mut rng = ChaCha8Rng::seed_from_u64(d as u64);
        let (mut sum, mut count) = (0f64, 0f64);
        for _ in 0..4000 {
            let mut opens: Vec<i64> = Draw::pace_with(9, dial(d), NOW, &mut rng).windows().iter().map(|w| w.0).collect();
            opens.sort_unstable();
            let mut prev = NOW as i64;
            for nb in opens {
                sum += (nb - prev) as f64;
                count += 1.0;
                prev = nb;
            }
        }
        let mean = sum / count;
        let want = expected_gap_secs(dial(d)) as f64;
        assert!((mean / (want + 507.0) - 1.0).abs() < 0.04, "pace {d}: mean gap {mean:.0}s, dial says {want}s");
    }
}

// ---------- key-exposure 08: the order a new schedule keeps ----------

const FREE: Place = Place { goes_first: false, part_of: None };
const FIRST: Place = Place { goes_first: true, part_of: None };

/// Both kinds of draw for `n` waiting sends on one seed.
fn both_draws(n: usize, seed: u64) -> [Draw; 2] {
    let rng = || rand::rngs::StdRng::seed_from_u64(seed);
    [Draw::pace_with(n, dial(5), NOW, &mut rng()), Draw::reschedule_with(n, NOW as i64, RESCHEDULE, &mut rng())]
}

/// The sends (by place in the list) in the order `draw` sends them.
fn leaving(draw: &Draw) -> Vec<usize> {
    let mut sends: Vec<usize> = (0..draw.len()).collect();
    sends.sort_by_key(|&i| draw.windows()[i]);
    sends
}

fn sorted_windows(draw: &Draw) -> Vec<(i64, i64)> {
    let mut w = draw.windows().to_vec();
    w.sort_unstable();
    w
}

/// Spec decision 16: the sends that go first get the earliest windows, and both parts are
/// shuffled: over 200 draws every send leads its part. The windows themselves are the drawn
/// ones, so the usual range and the verdict cannot change.
#[test]
fn sends_that_go_first_get_the_earliest_windows_and_each_part_is_shuffled() {
    let places = [FREE, FIRST, FREE, FIRST, FREE];
    for kind in 0..2 {
        let (mut leads_first, mut leads_rest) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
        for seed in 0..200 {
            let drawn = both_draws(5, seed)[kind].clone();
            let draw = drawn.clone().in_order(&places);
            let order = leaving(&draw);
            let mut first = order[..2].to_vec();
            first.sort_unstable();
            assert_eq!(first, [1, 3], "kind {kind}, seed {seed}: {order:?}");
            assert_eq!(sorted_windows(&draw), sorted_windows(&drawn), "kind {kind}, seed {seed}");
            leads_first.insert(order[0]);
            leads_rest.insert(order[2]);
        }
        assert_eq!(leads_first.into_iter().collect::<Vec<_>>(), [1, 3], "kind {kind}");
        assert_eq!(leads_rest.into_iter().collect::<Vec<_>>(), [0, 2, 4], "kind {kind}");
    }
}

/// With nothing to keep, or the same for every send, the schedule is the drawn one, bit for bit.
#[test]
fn without_an_order_to_keep_the_schedule_is_the_drawn_one() {
    for seed in 0..100 {
        for draw in both_draws(6, seed) {
            for places in [[FREE; 6], [FIRST; 6], [Place { goes_first: false, part_of: Some(0) }; 6]] {
                assert_eq!(draw.clone().in_order(&places), draw, "seed {seed}: {places:?}");
            }
        }
    }
    assert!(Draw::pace(0, dial(5), NOW).in_order(&[]).is_empty());
}

/// Spec decision 9: the parts of a group split for its size leave next to each other, with the
/// switch on or off, in no fixed place and in no fixed order among themselves.
#[test]
fn the_parts_of_a_split_group_stay_neighbours() {
    let part = |goes_first, n| Place { goes_first, part_of: Some(n) };
    // Sends 0, 3 and 5 are one group, 1 and 4 another.
    for (switch_on, places) in [
        (false, [part(false, 0), part(false, 1), FREE, part(false, 0), part(false, 1), part(false, 0), FREE]),
        (true, [part(true, 0), part(false, 1), FIRST, part(true, 0), part(false, 1), part(true, 0), FREE]),
    ] {
        for kind in 0..2 {
            let (mut starts, mut firsts) = (std::collections::BTreeMap::new(), std::collections::BTreeSet::new());
            for seed in 0..400 {
                let order = leaving(&both_draws(7, seed)[kind].clone().in_order(&places));
                for group in [vec![0, 3, 5], vec![1, 4]] {
                    let at = order.iter().position(|s| group.contains(s)).unwrap();
                    let mut there = order[at..at + group.len()].to_vec();
                    if group.len() == 3 {
                        *starts.entry(at).or_insert(0) += 1;
                        firsts.insert(there[0]);
                    }
                    there.sort_unstable();
                    assert_eq!(there, group, "switch {switch_on}, kind {kind}, seed {seed}: {order:?}");
                }
                if switch_on {
                    let mut first = order[..4].to_vec();
                    first.sort_unstable();
                    assert_eq!(first, [0, 2, 3, 5], "kind {kind}, seed {seed}: {order:?}");
                }
            }
            assert_eq!(firsts.into_iter().collect::<Vec<_>>(), [0, 3, 5], "switch {switch_on}, kind {kind}");
            if !switch_on {
                // A group stands in the shuffle once, so it leads one schedule in four, as in a
                // new plan, and is not drawn towards the front for having three sends.
                assert!((70..=130).contains(&starts[&0]), "kind {kind}: {starts:?}");
            }
        }
    }
}

/// The estimate's "Last key-visible coin leaves in about …" (D168) holds for a schedule of the
/// Change pace card too: over 400 draws the middle one has its last Key visible send open then.
#[test]
fn the_last_key_visible_send_of_a_pace_draw_opens_when_the_estimate_says() {
    use KeyExposure::{Hidden, NotKnown, Visible};
    let sends = [Hidden, Visible, Hidden, NotKnown, Hidden, Visible, Hidden, Hidden];
    let mut said = Vec::new();
    for order in [SendOrder::Shuffled, SendOrder::KeyVisibleFirst] {
        let places = sends.map(|e| Place { goes_first: order.is_key_visible_first() && e.goes_first(), part_of: None });
        let mut last: Vec<i64> = (0..400).map(|seed| {
            let draw = Draw::pace_with(8, dial(6), NOW, &mut ChaCha8Rng::seed_from_u64(seed)).in_order(&places);
            draw.windows()[1].0.max(draw.windows()[5].0) - NOW as i64
        }).collect();
        last.sort_unstable();
        let line = usual_last_key_visible(&sends.map(Some), order, dial(6)).unwrap();
        assert!((last[200] as f64 / line as f64 - 1.0).abs() <= 0.12, "{order:?}: {} against {line}", last[200]);
        said.push(line);
    }
    assert!(said[1] * 3 < said[0] * 2, "sooner with the switch on: {said:?}");
}
