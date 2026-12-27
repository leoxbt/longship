//! D126: a plan's current **pace** — its latest pace change, else the pace it was made with —
//! read from one place in the engine. The record lives in the activity log (`plan.repaced`,
//! today's format, no schema change) and names the plan by its id AND its creation time, so
//! a plan that reuses a reset plan's id inherits none of its changes.

use engine::{CurrentPace, DrawForSends, Engine, Error, PaceRefusal, RepaceOutcome, TxState, Verdict};
use planner::{Dial, FeeContext, InputUtxo, ScriptType, VecAddressSource};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use store::Store;

const NOW: u64 = 1_700_000_000;

/// A fresh vault holding three coins. Fixture by SQL: no engine interface imports a wallet
/// or its coins (the server's sync does).
fn test_store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    store.conn().execute(
        "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')", []).unwrap();
    for i in 0..3 {
        store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES (?1, 1, 'addr', 'wpkh', 150000, 10)", [format!("op{i}:0")]).unwrap();
    }
    (dir, store)
}

/// A plan made at pace 2 on the store's three coins, every send signed, then started.
fn started_plan(engine: &Engine) -> i64 {
    let utxos: Vec<InputUtxo> = (0..3)
        .map(|i| InputUtxo { address: None, outpoint: format!("op{i}:0"), amount_sats: 150_000, script_type: ScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() })
        .collect();
    let mut addrs = VecAddressSource::new((0..24).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(engine, &utxos, &mut addrs, Dial::new(2).unwrap(),
        &FeeContext { market_sat_per_vb: 5.0, now_unix: NOW }, &mut ChaCha8Rng::seed_from_u64(5)).unwrap();
    for id in engine.txs_in_state(plan_id, TxState::Queued).unwrap() {
        engine.begin_build(id).unwrap();
        engine.record_psbt_built(id, "cA").unwrap();
        let ident = engine.tx_identity(id).unwrap();
        engine.record_signed(id, "beef", &format!("t{id}"), &ident, 1_700_000_000).unwrap();
    }
    engine.start_plan_anchored(plan_id, NOW, NOW).unwrap();
    plan_id
}

/// The caller's account of a change, as `POST /plan/pace` words it (shortened).
fn account(out: &RepaceOutcome) -> String {
    format!("moved={} paused=false", out.moved)
}

/// One window a minute from now for every send waiting now.
fn one_minute_out(engine: &Engine, plan_id: i64) -> DrawForSends {
    let sends = engine.waiting_send_ids(plan_id).unwrap();
    let windows = vec![(NOW as i64 + 60, NOW as i64 + 120); sends.len()];
    DrawForSends { sends, windows }
}

/// Change the pace (the change records itself), as `POST /plan/pace` does.
fn change_pace(engine: &Engine, plan_id: i64, to: u8) {
    engine.repace_plan(plan_id, NOW, to, &one_minute_out(engine, plan_id), account).unwrap();
}

#[test]
fn a_plan_that_never_changed_runs_at_the_pace_it_was_made_with() {
    let (_dir, store) = test_store();
    let engine = Engine::new(&store);
    let plan_id = started_plan(&engine);
    assert_eq!(engine.current_pace(plan_id).unwrap(), CurrentPace { original: 2, current: 2, changed_at: None });
    assert!(matches!(engine.current_pace(999), Err(Error::PlanNotFound(999))));
}

#[test]
fn the_latest_change_is_the_current_pace() {
    let (_dir, store) = test_store();
    let engine = Engine::new(&store);
    let plan_id = started_plan(&engine);
    change_pace(&engine, plan_id, 5);
    assert_eq!(engine.current_pace(plan_id).unwrap().current, 5);
    change_pace(&engine, plan_id, 7);
    let pace = engine.current_pace(plan_id).unwrap();
    assert_eq!((pace.original, pace.current), (2, 7));
    assert!(pace.changed_at.is_some());

    // The plan gate and the change itself answer at the current pace, not the original.
    let gate = engine.plan_gate(plan_id).unwrap();
    assert_eq!(gate.change_pace_to(2), Verdict::Allowed);
    assert_eq!(gate.change_pace_to(7), Verdict::Refused(PaceRefusal::SamePace { pace: 7 }));
    let err = engine.repace_plan(plan_id, NOW, 7, &one_minute_out(&engine, plan_id), account).unwrap_err();
    assert!(matches!(err, Error::PaceRefused { reason: PaceRefusal::SamePace { pace: 7 }, .. }), "{err:?}");
}

/// The record is the only record of the current pace: it lands with the windows or not at
/// all. A send that stops waiting between the read and the write (here: it fails inside the
/// caller's account, which runs between them in the change's transaction) makes the change
/// fail after its record was written — and neither the windows nor the pace on record
/// changed (the failure, written in the same transaction, rolls back with them).
#[test]
fn a_pace_change_that_fails_leaves_neither_the_windows_nor_the_record() {
    let (_dir, store) = test_store();
    let engine = Engine::new(&store);
    let plan_id = started_plan(&engine);
    let before = engine.waiting_sends(plan_id).unwrap();
    let failing = before[0].id;

    let err = engine
        .repace_plan(plan_id, NOW, 5, &one_minute_out(&engine, plan_id), |out| {
            assert!(engine.mark_failed(failing).unwrap());
            account(out)
        })
        .unwrap_err();
    assert!(matches!(err, Error::PaceNotChangeable { .. }), "{err:?}");
    assert_eq!(err.to_string(), format!("the pace of plan {plan_id} cannot be changed: \
        a send changed while the pace was being changed — nothing was moved; try again"));
    assert_eq!(engine.current_pace(plan_id).unwrap(), CurrentPace { original: 2, current: 2, changed_at: None }, "no record");
    assert_eq!(engine.waiting_sends(plan_id).unwrap(), before, "no window moved");
}

/// The pace record's raw text, by SQL: the engine reads only the pace a record names, and a
/// record `0.1.0:33` wrote can only be seeded.
mod pace_log {
    use store::Store;

    pub fn plan_created_at(store: &Store, plan_id: i64) -> i64 {
        store.conn().query_row("SELECT created_at FROM plans WHERE id = ?1", [plan_id], |r| r.get(0)).unwrap()
    }

    pub fn write(store: &Store, detail: &str) {
        store.conn().execute("INSERT INTO events (kind, detail) VALUES ('plan.repaced', ?1)", [detail]).unwrap();
    }

    pub fn latest(store: &Store) -> String {
        store.conn().query_row(
            "SELECT detail FROM events WHERE kind = 'plan.repaced' ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap()
    }
}

/// The record's format is today's: a pace change written by `0.1.0:33` reads, and the engine
/// writes exactly that text (so going back to `:33` keeps reading it too).
#[test]
fn a_pace_record_is_read_and_written_in_todays_format() {
    let (_dir, store) = test_store();
    let engine = Engine::new(&store);
    let plan_id = started_plan(&engine);
    let created = pace_log::plan_created_at(&store, plan_id);
    pace_log::write(&store, &format!("plan_id={plan_id} plan_created={created} from_dial=2 to_dial=4 moved=3 first_window=1700000060 (in 1m) last_send=1700000060 (in 1m) last_window_closes=1700000120 paused=false"));
    assert_eq!(engine.current_pace(plan_id).unwrap().current, 4, "a :33 record reads");

    change_pace(&engine, plan_id, 6);
    assert_eq!(pace_log::latest(&store), format!("plan_id={plan_id} plan_created={created} from_dial=4 to_dial=6 moved=3 paused=false"));
}

/// `plans.id` has no AUTOINCREMENT: a plan reset and made again can take the same id. Its
/// creation time differs, so the old plan's pace changes do not attach to it.
#[test]
fn a_plan_that_reuses_a_reset_plans_id_ignores_the_old_changes() {
    let (_dir, store) = test_store();
    let engine = Engine::new(&store);
    let old = started_plan(&engine);
    change_pace(&engine, old, 5);
    assert_eq!(engine.current_pace(old).unwrap().current, 5);

    // The reset (`POST /plan/reset`): the plan and its rows go, its coins are free again.
    let tx = store.conn().unchecked_transaction().unwrap();
    engine.discard_plan_within_transaction(old, &[]).unwrap();
    tx.commit().unwrap();
    // A plan's creation time is in whole seconds: make the successor in the next one.
    let created_second = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let t = created_second();
    while created_second() == t {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let successor = started_plan(&engine);
    assert_eq!(successor, old, "the successor reuses the id");
    assert_eq!(engine.current_pace(successor).unwrap(), CurrentPace { original: 2, current: 2, changed_at: None });
    assert_eq!(engine.plan_gate(successor).unwrap().change_pace_to(5), Verdict::Allowed,
        "pace 5 is a change for the successor, not its current pace");
}

/// D127: the pace change applies the schedule it is given: window `i` lands on the `i`-th
/// given send, whatever the order of the windows.
#[test]
fn a_pace_change_puts_the_given_windows_on_the_given_sends() {
    let (_dir, store) = test_store();
    let engine = Engine::new(&store);
    let plan_id = started_plan(&engine);
    let sends = engine.waiting_send_ids(plan_id).unwrap();
    assert_eq!(sends.len(), 3);
    let windows = vec![(1_700_003_000, 1_700_003_600), (1_700_001_000, 1_700_001_600), (1_700_002_000, 1_700_002_600)];

    let out = engine.repace_plan(plan_id, NOW, 5, &DrawForSends { sends: sends.clone(), windows }, account).unwrap();
    assert_eq!((out.moved, out.first_opens_at, out.last_opens_at, out.last_closes_at),
        (3, 1_700_001_000, 1_700_003_000, 1_700_003_600));

    let landed: Vec<(i64, i64, i64)> = engine.waiting_sends(plan_id).unwrap().iter()
        .map(|r| (r.id, r.not_before, r.not_after)).collect();
    assert_eq!(landed, vec![
        (sends[1], 1_700_001_000, 1_700_001_600),
        (sends[2], 1_700_002_000, 1_700_002_600),
        (sends[0], 1_700_003_000, 1_700_003_600),
    ]);
    assert_eq!(engine.current_pace(plan_id).unwrap().current, 5);
}

/// D127: a schedule drawn for other sends than the ones waiting now (one missing, one extra,
/// or the same sends in another order) is refused, and nothing is written: no window and no
/// pace record.
#[test]
fn a_pace_change_for_sends_that_are_not_waiting_writes_nothing() {
    let (_dir, store) = test_store();
    let engine = Engine::new(&store);
    let plan_id = started_plan(&engine);
    let before = engine.waiting_sends(plan_id).unwrap();
    let s: Vec<i64> = before.iter().map(|r| r.id).collect();
    let windows = |n: usize| -> Vec<(i64, i64)> { (0..n as i64).map(|i| (1_700_001_000 + i, 1_700_002_000 + i)).collect() };

    for sends in [vec![s[0], s[1]], vec![s[0], s[1], s[2], 999], vec![s[2], s[1], s[0]], vec![s[0], s[1], 999]] {
        let n = sends.len();
        let err = engine.repace_plan(plan_id, NOW, 5, &DrawForSends { sends: sends.clone(), windows: windows(n) }, account)
            .unwrap_err();
        assert!(matches!(err, Error::WaitingSendsChanged { .. }), "{sends:?}: {err:?}");
        assert_eq!(err.to_string(), "the waiting sends changed since this schedule was drawn — nothing was moved");
        assert_eq!(engine.waiting_sends(plan_id).unwrap(), before, "{sends:?}: no window moved");
        assert_eq!(engine.current_pace(plan_id).unwrap(), CurrentPace { original: 2, current: 2, changed_at: None },
            "{sends:?}: no pace record");
    }
}
