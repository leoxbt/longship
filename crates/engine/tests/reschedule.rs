//! Re-schedule is safe (deepen-core 08, D129): the re-schedule action lays fresh windows
//! on the waiting sends through the one send-window write. It never moves a send going out
//! right now or a stopped send, and a plan that changed under it refuses with nothing moved.
//!
//! Every case runs on a real started plan of four signed sends (pace 10).

use engine::{Engine, Error, Signer, SignedTx, TxState, WindowMove, WindowRow};
use planner::draw::{Draw, RescheduleGeometry};
use planner::{Dial, FeeContext, InputUtxo, ScriptType, VecAddressSource};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use store::Store;

struct StubSigner;
impl Signer for StubSigner {
    fn sign(&mut self, planned_tx_id: i64, _psbt: &str) -> engine::Result<SignedTx> {
        Ok(SignedTx { planned_tx_id, txid: format!("stubtxid{planned_tx_id}"), raw_hex: format!("beef{planned_tx_id:02}") })
    }
}

const NOW: u64 = 1_700_000_000;
const GEOMETRY: RescheduleGeometry = RescheduleGeometry { start_secs: 60, mean_gap_secs: 120, window_secs: 300 };

/// Fixture by SQL: no engine interface imports a wallet or its coins (the server's sync
/// does).
fn seed_coins(store: &Store, outpoints: &[String]) {
    store.conn().execute(
        "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')", []).unwrap();
    for op in outpoints {
        store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES (?1, 1, 'addr', 'wpkh', 150000, 10)", [op]).unwrap();
    }
}

/// A started plan of four signed sends and its four waiting sends, earliest window first.
fn started_plan() -> (tempfile::TempDir, Store, i64, Vec<WindowRow>) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    let outpoints: Vec<String> = (0..4).map(|i| format!("op{i}:0")).collect();
    seed_coins(&store, &outpoints);
    let engine = Engine::new(&store);
    let utxos: Vec<InputUtxo> = outpoints.iter()
        .map(|o| InputUtxo { address: None, outpoint: o.clone(), amount_sats: 150_000, script_type: ScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() })
        .collect();
    let mut addrs = VecAddressSource::new((0..32).map(|i| format!("bc1qdst{i}")).collect());
    let mut rng = ChaCha8Rng::seed_from_u64(7);
    let plan_id = engine::generate_and_commit(&engine, &utxos, &mut addrs, Dial::new(10).unwrap(),
        &FeeContext { market_sat_per_vb: 5.0, now_unix: NOW }, &mut rng).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    for (i, &id) in ids.iter().enumerate() {
        engine.begin_build(id).unwrap();
        engine.record_psbt_built(id, &format!("psbt{i}")).unwrap();
    }
    engine.sign_ready_batch(plan_id, &mut StubSigner, NOW).unwrap();
    engine.start_plan_anchored(plan_id, NOW, NOW).unwrap();
    let rows = engine.waiting_sends(plan_id).unwrap();
    assert_eq!(rows.len(), 4);
    (dir, store, plan_id, rows)
}

/// Every send's window of the plan, by id (waiting or not). Read by SQL: the module's
/// reader leaves out exactly the sends these tests prove stayed put (going out, stopped).
fn windows(store: &Store, plan_id: i64) -> Vec<(i64, i64, i64)> {
    let mut stmt = store.conn()
        .prepare("SELECT id, not_before, not_after FROM planned_txs WHERE plan_id = ?1 ORDER BY id").unwrap();
    stmt.query_map([plan_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
        .collect::<Result<_, _>>().unwrap()
}

fn seeded_draw(n: usize) -> Draw {
    Draw::reschedule_with(n, NOW as i64, GEOMETRY, &mut ChaCha8Rng::seed_from_u64(42))
}

#[test]
fn re_schedule_skips_a_send_going_out_right_now_and_a_stopped_send() {
    let (_dir, store, plan_id, rows) = started_plan();
    let engine = Engine::new(&store);
    let (going_out, stopped) = (&rows[1], &rows[3]);
    assert!(engine.acquire_broadcast_lease(going_out.id, &going_out.identity, "vault", &format!("stubtxid{}", going_out.id)).unwrap());
    assert!(engine.stop_for_address_used(stopped.id, &stopped.identity, &format!("stubtxid{}", stopped.id), &["bc1qdst0".into()], NOW).unwrap());
    let before = windows(&store, plan_id);

    let mut asked_for = None;
    let out = engine.reschedule_waiting_sends(plan_id, |n| { asked_for = Some(n); seeded_draw(n) }).unwrap();

    assert_eq!(asked_for, Some(2), "the draw is for the two waiting sends only");
    assert_eq!(out.shifted, 2);
    let draw = seeded_draw(2);
    assert_eq!((out.first_opens_at, out.last_closes_at), (draw.first_opens_at(), draw.last_closes_at()));
    let after = windows(&store, plan_id);
    for (b, a) in before.iter().zip(&after) {
        if a.0 == going_out.id || a.0 == stopped.id {
            assert_eq!(a, b, "send {} kept its window", a.0);
        }
    }
    // Window i goes to the i-th waiting send (earliest first): rows 0 and 2.
    for (row, &(nb, na)) in [&rows[0], &rows[2]].into_iter().zip(draw.windows()) {
        let got = after.iter().find(|w| w.0 == row.id).unwrap();
        assert_eq!((got.1, got.2), (nb, na), "send {} got its drawn window", row.id);
        assert!(nb >= NOW as i64 + 60 && na == nb + 300);
    }
    assert_eq!(engine.txs_in_state(plan_id, TxState::Signed).unwrap().len(), 4, "states untouched");
}

#[test]
fn a_plan_that_changed_under_the_re_schedule_refuses_with_nothing_moved() {
    let (_dir, store, plan_id, rows) = started_plan();
    let engine = Engine::new(&store);
    // A send moves between the read and the write (inside the draw, a second window write).
    let res = engine.reschedule_waiting_sends(plan_id, |n| {
        assert_eq!(engine.move_windows(plan_id, &[WindowMove::shift(&rows[2], 1)]).unwrap(), 1);
        seeded_draw(n)
    });
    match res {
        Err(Error::WindowsChanged { plan_id: p, changed }) => assert_eq!((p, changed), (plan_id, 1)),
        other => panic!("expected a refusal, got {other:?}"),
    }
    // Rolled back: every send has the window it had, apart from the one that moved meanwhile.
    let mut expected = rows.clone();
    (expected[2].not_before, expected[2].not_after) = (rows[2].not_before + 1, rows[2].not_after + 1);
    let by_id = |mut v: Vec<WindowRow>| { v.sort_by_key(|r| r.id); v };
    assert_eq!(by_id(engine.waiting_sends(plan_id).unwrap()), by_id(expected), "rolled back: nothing moved");
}

#[test]
fn nothing_waiting_moves_nothing() {
    let (_dir, store, plan_id, rows) = started_plan();
    let engine = Engine::new(&store);
    for r in &rows {
        assert!(engine.acquire_broadcast_lease(r.id, &r.identity, "vault", &format!("stubtxid{}", r.id)).unwrap());
    }
    let before = windows(&store, plan_id);
    let out = engine.reschedule_waiting_sends(plan_id, |_| panic!("no draw for zero sends")).unwrap();
    assert_eq!((out.shifted, out.first_opens_at, out.last_closes_at), (0, None, None));
    assert_eq!(windows(&store, plan_id), before);
}
