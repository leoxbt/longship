//! D128: a retried send gets a fresh send window, one gap drawn at the plan's current pace
//! from the moment it is back in line: at once for a retry the network already saw, when
//! signing finishes for one that is rebuilt and signed again. The other waiting sends keep
//! their windows; on an un-started plan no window moves.

use engine::{Engine, TxState, WindowRow};
use planner::{Dial, FeeContext, InputUtxo, ScriptType, VecAddressSource};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use store::Store;

const NOW: u64 = 1_700_000_000;
/// When the retry happens: long after Start, every planned window long gone.
const LATER: u64 = NOW + 30 * 86_400;

/// At pace 9 a send window is 3–3.5 h long; at pace 2 (the pace the plans here are made
/// with) it is 10–10.5 h — so a window's length tells which pace it was drawn at.
const PACE_9_WINDOW: std::ops::Range<i64> = 10_800..12_600;

/// A fresh vault holding `n` coins. Fixture by SQL: no engine interface imports a wallet or
/// its coins (the server's sync does).
fn test_store(n: usize) -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    store.conn().execute(
        "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')", []).unwrap();
    for i in 0..n {
        store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES (?1, 1, 'addr', 'wpkh', 150000, 10)", [format!("op{i}:0")]).unwrap();
    }
    (dir, store)
}

/// A plan of `n` sends made at pace 2, every send built and signed; started at `NOW` when
/// `start` is set.
fn signed_plan(engine: &Engine, n: usize, start: bool) -> (i64, Vec<i64>) {
    let utxos: Vec<InputUtxo> = (0..n)
        .map(|i| InputUtxo { address: None, outpoint: format!("op{i}:0"), amount_sats: 150_000, script_type: ScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() })
        .collect();
    let mut addrs = VecAddressSource::new((0..n * 8).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(engine, &utxos, &mut addrs, Dial::new(2).unwrap(),
        &FeeContext { market_sat_per_vb: 5.0, now_unix: NOW }, &mut ChaCha8Rng::seed_from_u64(9)).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    for &id in &ids {
        build_and_sign(engine, id, NOW);
    }
    if start {
        engine.start_plan_anchored(plan_id, NOW, NOW).unwrap();
    }
    (plan_id, ids)
}

fn build_and_sign(engine: &Engine, id: i64, now: u64) {
    engine.begin_build(id).unwrap();
    engine.record_psbt_built(id, "cA").unwrap();
    let ident = engine.tx_identity(id).unwrap();
    engine.record_signed(id, "beef", &format!("t{id}"), &ident, now).unwrap();
}

/// Change the pace to 9 (the change records itself), as `POST /plan/pace` does.
fn change_pace_to_9(engine: &Engine, plan_id: i64) {
    let sends = engine.waiting_send_ids(plan_id).unwrap();
    let windows = planner::draw::Draw::pace(sends.len(), Dial::new(9).unwrap(), NOW).into_windows();
    engine.repace_plan(plan_id, NOW, 9, &engine::DrawForSends { sends, windows },
        |out| format!("moved={} paused=false", out.moved)).unwrap();
}

/// A send whose bytes were handed to a server, then struck out: `failed`, exposed.
fn fail_after_exposure(engine: &Engine, store: &Store, id: i64) {
    let ident = engine.tx_identity(id).unwrap();
    let vault = store.vault_uuid().unwrap();
    assert!(engine.acquire_broadcast_lease(id, &ident, &vault, &format!("t{id}")).unwrap());
    assert!(engine.mark_exposed(id, &ident, NOW + 100).unwrap());
    assert!(engine.release_broadcast_lease(id).unwrap());
    for _ in 0..3 {
        engine.record_broadcast_failure(id).unwrap();
    }
    assert!(engine.mark_failed(id).unwrap());
}

/// A send that failed before its bytes left this machine: `failed`, never exposed.
fn fail_unexposed(engine: &Engine, id: i64) {
    assert!(engine.mark_failed(id).unwrap());
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Failed);
}

fn window_of(engine: &Engine, plan_id: i64, id: i64) -> WindowRow {
    engine.waiting_sends(plan_id).unwrap().into_iter().find(|r| r.id == id).expect("a waiting send")
}

fn others(engine: &Engine, plan_id: i64, id: i64) -> Vec<WindowRow> {
    let mut rows: Vec<WindowRow> = engine.waiting_sends(plan_id).unwrap().into_iter().filter(|r| r.id != id).collect();
    rows.sort_by_key(|r| r.id);
    rows
}

#[test]
fn a_retry_the_network_already_saw_gets_a_fresh_window_from_now_at_the_current_pace() {
    let (_dir, store) = test_store(4);
    let engine = Engine::new(&store);
    let (plan_id, ids) = signed_plan(&engine, 4, true);
    change_pace_to_9(&engine, plan_id);
    let retried = ids[1];
    fail_after_exposure(&engine, &store, retried);
    let before = others(&engine, plan_id, retried);

    assert_eq!(engine.retry(retried, LATER).unwrap(), TxState::Signed);

    let w = window_of(&engine, plan_id, retried);
    assert!(w.not_before >= LATER as i64 + 17, "one gap from the retry, at least 17 s: {w:?}");
    assert!(PACE_9_WINDOW.contains(&(w.not_after - w.not_before)), "drawn at the current pace (9), not 2: {w:?}");
    assert_eq!(others(&engine, plan_id, retried), before, "the other waiting sends keep their windows");
}

#[test]
fn a_retry_that_is_signed_again_gets_its_fresh_window_when_signing_finishes() {
    let (_dir, store) = test_store(4);
    let engine = Engine::new(&store);
    let (plan_id, ids) = signed_plan(&engine, 4, true);
    change_pace_to_9(&engine, plan_id);
    let retried = ids[2];
    fail_unexposed(&engine, retried);
    let before = others(&engine, plan_id, retried);

    assert_eq!(engine.retry(retried, LATER).unwrap(), TxState::Queued, "never sent: rebuilt and signed again");
    assert!(engine.waiting_sends(plan_id).unwrap().iter().all(|r| r.id != retried), "not back in line yet");

    // Away from the device for an hour: the window counts from when signing finishes.
    let signed_at = LATER + 3_600;
    build_and_sign(&engine, retried, signed_at);

    let w = window_of(&engine, plan_id, retried);
    assert!(w.not_before >= signed_at as i64 + 17, "one gap from the signature, not from the retry: {w:?}");
    assert!(PACE_9_WINDOW.contains(&(w.not_after - w.not_before)), "drawn at the current pace (9): {w:?}");
    assert_eq!(others(&engine, plan_id, retried), before, "the other waiting sends keep their windows");
}

#[test]
fn a_retry_on_a_plan_that_has_not_started_moves_no_window() {
    let (_dir, store) = test_store(3);
    let engine = Engine::new(&store);
    let (plan_id, ids) = signed_plan(&engine, 3, false);
    let laid = engine.waiting_sends(plan_id).unwrap();
    let (exposed, unexposed) = (ids[0], ids[1]);

    fail_after_exposure(&engine, &store, exposed);
    assert_eq!(engine.retry(exposed, LATER).unwrap(), TxState::Signed);
    fail_unexposed(&engine, unexposed);
    assert_eq!(engine.retry(unexposed, LATER).unwrap(), TxState::Queued);
    build_and_sign(&engine, unexposed, LATER + 60);

    let mut after = engine.waiting_sends(plan_id).unwrap();
    let mut laid = laid;
    after.sort_by_key(|r| r.id);
    laid.sort_by_key(|r| r.id);
    let windows = |rows: &[WindowRow]| rows.iter().map(|r| (r.id, r.not_before, r.not_after)).collect::<Vec<_>>();
    assert_eq!(windows(&after), windows(&laid), "Start lays the schedule; a retry before it moves nothing");
}

/// The bug D128 removes: a retried send came back with its old, long-passed window, so the
/// plan looked behind and the catch-up moved every waiting send later. Now the retry leaves
/// the plan on schedule.
#[test]
fn one_retry_no_longer_puts_the_plan_behind() {
    let (_dir, store) = test_store(4);
    let engine = Engine::new(&store);
    let (plan_id, ids) = signed_plan(&engine, 4, true);
    let retried = ids[0];
    // The retried send's window opened and closed early on; the rest are days ahead.
    let moves: Vec<engine::WindowMove> = engine.waiting_sends(plan_id).unwrap().iter().map(|r| {
        let nb = if r.id == retried { NOW as i64 + 10 } else { NOW as i64 + 5 * 86_400 + r.id };
        engine::WindowMove::to(r, nb, nb + 3_600)
    }).collect();
    engine.move_windows(plan_id, &moves).unwrap();
    fail_after_exposure(&engine, &store, retried);
    let before = others(&engine, plan_id, retried);

    let retry_at = NOW + 86_400;
    engine.retry(retried, retry_at).unwrap();

    assert_eq!(engine.behind(plan_id, retry_at, 90).unwrap(), None, "one retry does not put the plan behind");
    assert_eq!(others(&engine, plan_id, retried), before, "so no catch-up moves the other sends");
}
