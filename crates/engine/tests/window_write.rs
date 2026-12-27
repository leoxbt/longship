//! Waiting sends: the one send-window write (deepen-core 07). Every way a send window moves
//! (Start, the catch-up, a pace change, Send anyway) is a set of moves for one plan, each
//! compare-and-swapped on the row as it was read; the write is all-or-nothing, and it never
//! moves a send going out right now or a stopped send.
//!
//! Every case runs on a real started plan of four signed sends (pace 10: windows hours long,
//! days apart) read back through the module.

use engine::{Engine, Error, Signer, SignedTx, TxState, WindowMove, WindowRow};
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
    engine.sign_ready_batch(plan_id, &mut StubSigner, 1_700_000_000).unwrap();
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

/// Every waiting send one hour later.
fn one_hour_later(rows: &[WindowRow]) -> Vec<WindowMove> {
    rows.iter().map(|r| WindowMove::shift(r, 3600)).collect()
}

#[test]
fn every_waiting_send_moves_to_its_new_window() {
    let (_dir, store, plan_id, rows) = started_plan();
    let engine = Engine::new(&store);
    let moves: Vec<WindowMove> = rows.iter().enumerate()
        .map(|(i, r)| WindowMove::to(r, NOW as i64 + 1_000 * (i as i64 + 1), NOW as i64 + 1_000 * (i as i64 + 1) + 500))
        .collect();
    assert_eq!(engine.move_windows(plan_id, &moves).unwrap(), 4);
    let after: Vec<(i64, i64)> = engine.waiting_sends(plan_id).unwrap().iter().map(|r| (r.not_before, r.not_after)).collect();
    let n = NOW as i64;
    assert_eq!(after, vec![(n + 1000, n + 1500), (n + 2000, n + 2500), (n + 3000, n + 3500), (n + 4000, n + 4500)]);
}

#[test]
fn a_send_that_changed_since_it_was_read_makes_the_whole_write_refuse_and_roll_back() {
    let (_dir, store, plan_id, rows) = started_plan();
    let engine = Engine::new(&store);
    // Changed bounds and a rotated identity nonce: both are a concurrent change.
    let mut stale = rows.clone();
    stale[2].not_before += 1;
    stale[3].identity = "stale-nonce".into();
    match engine.move_windows(plan_id, &one_hour_later(&stale)) {
        Err(Error::WindowsChanged { plan_id: p, changed }) => assert_eq!((p, changed), (plan_id, 2)),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(engine.waiting_sends(plan_id).unwrap(), rows, "rolled back: nothing moved");
    // A row of another plan is a changed row too.
    match engine.move_windows(plan_id + 1, &one_hour_later(&rows)) {
        Err(Error::WindowsChanged { changed, .. }) => assert_eq!(changed, 4),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(engine.waiting_sends(plan_id).unwrap(), rows);
}

#[test]
fn the_write_rolls_back_inside_a_callers_transaction_without_ending_it() {
    let (_dir, store, plan_id, rows) = started_plan();
    let engine = Engine::new(&store);
    let tx = store.conn().unchecked_transaction().unwrap();
    let mut stale = rows.clone();
    stale[0].identity = "stale-nonce".into();
    assert!(matches!(engine.move_windows(plan_id, &one_hour_later(&stale)), Err(Error::WindowsChanged { .. })));
    assert_eq!(engine.move_windows(plan_id, &one_hour_later(&rows[..1])).unwrap(), 1);
    drop(tx); // the caller decides: rollback
    assert_eq!(engine.waiting_sends(plan_id).unwrap(), rows, "the caller's rollback undid the write");
}

#[test]
fn a_send_going_out_right_now_is_never_moved() {
    let (_dir, store, plan_id, rows) = started_plan();
    let engine = Engine::new(&store);
    let before = windows(&store, plan_id);
    let id = rows[1].id;
    assert!(engine.acquire_broadcast_lease(id, &rows[1].identity, "vault", &format!("stubtxid{id}")).unwrap());
    match engine.move_windows(plan_id, &one_hour_later(&rows)) {
        Err(Error::WindowsChanged { changed, .. }) => assert_eq!(changed, 1),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(windows(&store, plan_id), before, "nothing moved");
}

#[test]
fn a_stopped_send_is_never_moved() {
    let (_dir, store, plan_id, rows) = started_plan();
    let engine = Engine::new(&store);
    let before = windows(&store, plan_id);
    let id = rows[0].id;
    assert!(engine.stop_for_address_used(id, &rows[0].identity, &format!("stubtxid{id}"), &["bc1qdst0".into()], NOW).unwrap());
    match engine.move_windows(plan_id, &one_hour_later(&rows)) {
        Err(Error::WindowsChanged { changed, .. }) => assert_eq!(changed, 1),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(windows(&store, plan_id), before, "nothing moved");
}
