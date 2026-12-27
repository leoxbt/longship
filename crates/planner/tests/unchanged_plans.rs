//! A plan in which no two coins share an address comes out bit for bit as it did before
//! coins were planned by address group (key-exposure decision 10, ADR 0001).
//!
//! `fixtures/plans-before-address-groups.txt` holds one line per case, written by the
//! planner of commit `b2797e2`, the last one that planned single coins. It is not
//! regenerated to make this test pass: a changed line means a changed plan.

use planner::{Dial, Error, FeeContext, InputUtxo, OutputShape, PlanOutcome, Planner, ScriptType};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

const CASES: u64 = 400;
const BEFORE: &str = include_str!("fixtures/plans-before-address-groups.txt");

fn coins(rng: &mut ChaCha8Rng) -> Vec<InputUtxo> {
    let n = rng.gen_range(1..14);
    let small = rng.gen_bool(0.4); // the territory of the fee-share rule
    (0..n)
        .map(|i| {
            let script_type = match rng.gen_range(0..5) {
                0 => ScriptType::Pkh,
                1 => ScriptType::ShWpkh,
                2 => ScriptType::Wpkh,
                3 => ScriptType::Tr,
                _ => ScriptType::WshMulti { k: 2, n: 3 },
            };
            InputUtxo {
                // No two alike; one coin in three does not say where it sits.
                address: (i % 3 != 0).then(|| format!("bc1qold{i}")),
                outpoint: format!("{:064x}:{}", rng.gen::<u64>(), i),
                amount_sats: if small { rng.gen_range(500..60_000) } else { rng.gen_range(10_000..200_000_000) },
                script_type,
                confirmations: if rng.gen_bool(0.1) { 0 } else { rng.gen_range(1..500) },
                key_exposure: Default::default(),
            }
        })
        .collect()
}

/// Everything the planner answers for one seed, but for the words of the whole-coin note.
fn answer(seed: u64) -> String {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let utxos = coins(&mut rng);
    let dial = Dial::new(rng.gen_range(1..=10)).unwrap();
    let shape = if rng.gen_bool(0.3) { OutputShape::Whole } else { OutputShape::Split };
    let min_output = [546, FeeContext::DEFAULT_MIN_OUTPUT_SATS, 1_000_000][rng.gen_range(0..3)];
    let fee = FeeContext { market_sat_per_vb: rng.gen_range(0.1..60.0), now_unix: 1_700_000_000 };
    let addresses: Vec<String> = (0..utxos.len() * 6 + 8).map(|i| format!("bc1qnewaddr{i:04}")).collect();
    let outcome: Result<PlanOutcome, Error> = Planner::plan_skipping_uneconomical_shaped_min(
        &utxos, &addresses, dial, &fee, FeeContext::MAX_AUTO_SAT_PER_VB, shape, min_output, &mut rng);
    match outcome {
        Ok(mut out) => {
            if shape == OutputShape::Whole {
                out.plan.privacy_notes.clear();
            }
            format!("{} {} {} {}",
                serde_json::to_string(&out.plan).unwrap(),
                out.addresses_consumed,
                serde_json::to_string(&out.skipped).unwrap(),
                rng.gen::<u64>()) // the same number of draws was made
        }
        Err(e) => format!("{e:?}"),
    }
}

/// FNV-1a, 64 bit: a digest that no library update can change.
fn digest(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
}

#[test]
fn a_plan_with_no_shared_address_is_the_plan_it_always_was() {
    let before: Vec<&str> = BEFORE.lines().collect();
    assert_eq!(before.len(), CASES as usize);
    for seed in 0..CASES {
        let now = answer(seed);
        assert_eq!(format!("{seed} {:016x}", digest(&now)), before[seed as usize], "seed {seed} plans differently: {now}");
    }
}
