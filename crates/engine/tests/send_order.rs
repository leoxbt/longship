//! The order a new schedule keeps (key-exposure 08, spec decisions 9 and 16): with the switch
//! "Send key-visible coins first" on, the waiting sends that hold such coins keep the earliest
//! windows, and the parts of an address group split for its size stay neighbours. Seen through
//! the re-schedule action, which the Change pace card shares its order with
//! (`Engine::waiting_order`).

use engine::{Engine, TxState};
use planner::draw::{Draw, RescheduleGeometry};
use planner::{Dial, FeeContext, InputUtxo, KeyExposure, ScriptType, VecAddressSource};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use store::Store;

use KeyExposure::{Hidden, NotKnown, Visible};

const NOW: u64 = 1_700_000_000;
const GEOMETRY: RescheduleGeometry = RescheduleGeometry { start_secs: 60, mean_gap_secs: 120, window_secs: 300 };

struct Plan {
    store: Store,
    id: i64,
    _dir: tempfile::TempDir,
}

/// A started plan with one signed send for each `(address, exposure)`; send `i` spends coin
/// `op{i}`. The planner gets no address, so coins given one address here are apart, as the parts
/// of a group too large for one transaction are (and as an older version left any two).
///
/// By SQL: no engine interface imports a wallet or its coins, and the switch is stored by the
/// server.
fn started_plan(coins: &[(&str, KeyExposure)], switch_on: bool) -> Plan {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    store.conn().execute(
        "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')", []).unwrap();
    let mut utxos = Vec::new();
    for (i, (address, key_exposure)) in coins.iter().enumerate() {
        let outpoint = format!("op{i}:0");
        store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES (?1, 1, ?2, 'wpkh', 150000, 10)", [&outpoint, *address]).unwrap();
        utxos.push(InputUtxo { address: None, outpoint, amount_sats: 150_000, script_type: ScriptType::Wpkh, confirmations: 10, key_exposure: *key_exposure });
    }
    let engine = Engine::new(&store);
    let mut addrs = VecAddressSource::new((0..coins.len() * 8).map(|i| format!("bc1qdst{i}")).collect());
    let id = engine::generate_and_commit(&engine, &utxos, &mut addrs, Dial::new(5).unwrap(),
        &FeeContext { market_sat_per_vb: 5.0, now_unix: NOW }, &mut ChaCha8Rng::seed_from_u64(7)).unwrap();
    store.conn().execute("UPDATE plans SET key_visible_first = ?1", [switch_on]).unwrap();
    for tx in engine.txs_in_state(id, TxState::Queued).unwrap() {
        engine.begin_build(tx).unwrap();
        engine.record_psbt_built(tx, "cA").unwrap();
        let identity = engine.tx_identity(tx).unwrap();
        engine.record_signed(tx, "beef", &format!("t{tx}"), &identity, NOW).unwrap();
    }
    engine.start_plan_anchored(id, NOW, NOW).unwrap();
    Plan { store, id, _dir: dir }
}

impl Plan {
    /// The coins of the waiting sends, by number, in the order they leave. The coin of a send
    /// is read by SQL: the engine has no reader for it.
    fn leaving(&self) -> Vec<usize> {
        Engine::new(&self.store).waiting_sends(self.id).unwrap().iter().map(|r| {
            let coin: String = self.store.conn().query_row(
                "SELECT json_extract(spec, '$.inputs[0]') FROM planned_txs WHERE id = ?1", [r.id], |x| x.get(0)).unwrap();
            coin.trim_start_matches("op").trim_end_matches(":0").parse().unwrap()
        }).collect()
    }

    fn reschedule(&self, seed: u64) {
        let n = self.leaving().len();
        let out = Engine::new(&self.store).reschedule_waiting_sends(self.id, |n| drawn(n, seed)).unwrap();
        assert_eq!(out.shifted, n);
    }
}

fn drawn(n: usize, seed: u64) -> Draw {
    Draw::reschedule_with(n, NOW as i64, GEOMETRY, &mut ChaCha8Rng::seed_from_u64(seed))
}

const FIVE: [(&str, KeyExposure); 5] = [("a", Hidden), ("b", Visible), ("c", Hidden), ("d", NotKnown), ("e", Hidden)];

#[test]
fn with_the_switch_on_a_new_schedule_keeps_key_visible_and_not_known_coins_first() {
    let plan = started_plan(&FIVE, true);
    let mut leaders = std::collections::BTreeSet::new();
    for seed in 0..40 {
        plan.reschedule(seed);
        let order = plan.leaving();
        leaders.insert(order[0]);
        let mut first = order[..2].to_vec();
        first.sort_unstable();
        assert_eq!(first, [1, 3], "seed {seed}: {order:?}");
    }
    assert_eq!(leaders.into_iter().collect::<Vec<_>>(), [1, 3], "shuffled inside the part");
}

/// The order the plain draw gives five sends on the seeds 0, 1, 2 …, each from the order the
/// draw before it left. Read once from the drawn windows alone, without the engine's ordering.
const DRAWN: [[usize; 5]; 20] = [
    [3, 4, 1, 0, 2], [1, 4, 2, 0, 3], [4, 3, 0, 2, 1], [4, 0, 1, 2, 3],
    [2, 0, 4, 1, 3], [0, 2, 3, 1, 4], [2, 3, 1, 4, 0], [4, 2, 3, 0, 1],
    [0, 4, 1, 2, 3], [3, 0, 2, 4, 1], [0, 2, 3, 4, 1], [0, 3, 2, 1, 4],
    [3, 2, 1, 0, 4], [2, 4, 3, 0, 1], [3, 2, 4, 1, 0], [4, 3, 1, 2, 0],
    [2, 1, 4, 3, 0], [1, 2, 0, 3, 4], [1, 2, 0, 3, 4], [1, 2, 3, 0, 4],
];

/// Switched off, or made before a send said what it holds, a plan is scheduled as before,
/// also when an older version left two coins of one address in sends of their own.
#[test]
fn with_the_switch_off_or_in_an_older_plan_the_schedule_is_the_drawn_one() {
    let off = started_plan(&FIVE, false);
    let older = started_plan(&[("a", Visible), ("b", Hidden), ("a", Visible), ("c", Hidden), ("d", Hidden)], false);
    // By SQL: no code writes a send without this record any more.
    older.store.conn().execute("UPDATE planned_txs SET key_exposure = NULL", []).unwrap();
    for plan in [off, older] {
        for (seed, want) in DRAWN.into_iter().enumerate() {
            plan.reschedule(seed as u64);
            assert_eq!(plan.leaving(), want, "seed {seed}");
        }
    }
}

#[test]
fn the_parts_of_a_split_group_stay_neighbours_with_the_switch_on_or_off() {
    for switch_on in [false, true] {
        let plan = started_plan(&[("big", Hidden), ("b", Visible), ("c", Hidden), ("big", Hidden), ("d", Hidden), ("big", Hidden)], switch_on);
        let check = |parts: &[usize]| for seed in 0..40 {
            plan.reschedule(seed);
            let order = plan.leaving();
            let at = order.iter().position(|c| parts.contains(c)).unwrap();
            let mut there = order[at..at + parts.len()].to_vec();
            there.sort_unstable();
            assert_eq!(there, parts, "switch {switch_on}, seed {seed}: {order:?}");
            assert!(!switch_on || order[0] == 1, "seed {seed}: {order:?}");
        };
        check(&[0, 3, 5]);
        // One part went out: the two still waiting stay together.
        let engine = Engine::new(&plan.store);
        let gone = engine.waiting_sends(plan.id).unwrap()[plan.leaving().iter().position(|&c| c == 3).unwrap()].id;
        engine.record_broadcast(gone, "t").unwrap();
        check(&[0, 5]);
    }
}
