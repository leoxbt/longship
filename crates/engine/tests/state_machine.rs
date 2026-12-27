//! M5 verification gate: drive the per-UTXO state machine end-to-end against the store,
//! with a stubbed signer and broadcast. Asserts transitions, the double-spend guard, the
//! schedule window, pause/resume, and retry.

use engine::{DrawForSends, Engine, Error, PaceRefusal, Signer, SignedTx, StartRefusal, TxState, Verdict};
use planner::{Dial, FeeContext, InputUtxo, ScriptType, VecAddressSource};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use store::Store;

/// A stub signer that "signs" instantly (stands in for the Trezor in M6).
struct StubSigner;
impl Signer for StubSigner {
    fn sign(&mut self, planned_tx_id: i64, _psbt: &str) -> engine::Result<SignedTx> {
        Ok(SignedTx {
            planned_tx_id,
            txid: format!("stubtxid{planned_tx_id}"),
            raw_hex: "deadbeef".into(),
        })
    }
}

fn test_store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let s = Store::open(&db, "pw").unwrap();
    (dir, s)
}

/// Seed the store with an old wallet + some UTXOs.
fn seed_utxos(store: &Store, outpoints: &[(&str, u64)]) {
    store.conn().execute(
        "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')",
        [],
    ).unwrap();
    for (op, amt) in outpoints {
        store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES (?1, 1, 'addr', 'wpkh', ?2, 10)",
            rusqlite::params![op, amt],
        ).unwrap();
    }
}

fn make_utxo(outpoint: &str, amt: u64) -> InputUtxo {
    InputUtxo {
        address: None,
        outpoint: outpoint.into(),
        amount_sats: amt,
        script_type: ScriptType::Wpkh,
        confirmations: 10,
        key_exposure: Default::default(),
    }
}

fn fee_ctx(now: u64) -> FeeContext {
    FeeContext { market_sat_per_vb: 5.0, now_unix: now }
}

/// One beat's sends through the path production runs: every due send (window open, plan
/// started, not leased, not stopped; signed by [`StubSigner`]) is leased, stamped exposed, handed to `send`, and
/// recorded under its lease. Returns the txids recorded, earliest window first.
fn send_due(engine: &Engine, store: &Store, plan_id: i64, now: u64, send: impl Fn(&str)) -> Vec<String> {
    let vault = store.vault_uuid().unwrap();
    let mut out = Vec::new();
    for (id, raw) in engine.due_broadcasts(plan_id, now).unwrap() {
        let ident = engine.tx_identity(id).unwrap();
        let txid = format!("stubtxid{id}"); // the txid StubSigner signed it with
        assert!(engine.acquire_broadcast_lease(id, &ident, &vault, &txid).unwrap());
        assert!(engine.mark_exposed(id, &ident, now).unwrap());
        send(&raw);
        assert!(engine.record_broadcast_leased(id, &txid, &ident, &vault).unwrap());
        out.push(txid);
    }
    out
}

#[test]
fn full_state_machine_happy_path() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000), ("bb:0", 200_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(7);
    let now = 1_700_000_000u64;

    let utxos = vec![make_utxo("aa:0", 100_000), make_utxo("bb:0", 200_000)];
    let mut addrs = VecAddressSource::new((0..16).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(3).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();

    let queued = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    assert_eq!(queued.len(), 2, "both txs queued");

    // Drive each tx through the machine. Builds are gated on approval, not the window —
    // no window mutation needed (Fix A: windows gate broadcasts only).
    for id in queued {
        engine.begin_build(id).expect("queued tx starts building");
        engine.record_psbt_built(id, "cHNidA").unwrap();
        assert_eq!(engine.tx_state(id).unwrap(), TxState::AwaitingSignature);
    }

    // Batch-sign all ready.
    let mut signer = StubSigner;
    let signed = engine.sign_ready_batch(plan_id, &mut signer, 1_700_000_000).unwrap();
    assert_eq!(signed, 2, "both signed");

    // Broadcast within the window. Compress each window to [now, now+3600] explicitly
    // (legitimate re-schedule) — no implicit force-opening anywhere.
    for id in engine.txs_in_state(plan_id, TxState::Signed).unwrap() {
        store.conn().execute("UPDATE planned_txs SET not_before=?1, not_after=?2 WHERE id=?3",
            rusqlite::params![now as i64, (now + 3600) as i64, id]).unwrap();
    }
    engine.start_plan_anchored(plan_id, now, now).unwrap(); // D55
    let ids = engine.txs_in_state(plan_id, TxState::Signed).unwrap();
    let sent = send_due(&engine, &store, plan_id, now + 10, |raw| assert_eq!(raw, "deadbeef"));
    let mut expected: Vec<String> = ids.iter().map(|id| format!("stubtxid{id}")).collect();
    let mut got = sent.clone();
    expected.sort();
    got.sort();
    assert_eq!(got, expected, "both sends go out with the txid of their signed bytes");
    for id in ids {
        assert_eq!(engine.tx_state(id).unwrap(), TxState::Broadcasting);
        assert!(engine.exposure(id).unwrap().is_some(), "stamped exposed before the send");
        engine.mark_confirmed(id).unwrap();
        assert_eq!(engine.tx_state(id).unwrap(), TxState::Confirmed);
    }

    let (confirmed, total) = engine.progress(plan_id).unwrap();
    assert_eq!((confirmed, total), (2, 2), "all confirmed");
}

#[test]
fn double_spend_guard_blocks_reclaiming_an_outpoint() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(8);
    let now = 1_700_000_000u64;

    let utxos = vec![make_utxo("aa:0", 100_000)];
    let mut addrs = VecAddressSource::new((0..8).map(|i| format!("bc1qdst{i}")).collect());
    engine::generate_and_commit(&engine, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng).unwrap();

    // A second plan over the SAME outpoint must be rejected by the guard.
    let mut addrs2 = VecAddressSource::new((0..8).map(|i| format!("bc1qdstx{i}")).collect());
    let res = engine::generate_and_commit(&engine, &utxos, &mut addrs2, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng);
    assert!(matches!(res, Err(Error::DoubleSpend(ref op)) if op == "aa:0"), "guard fired: {res:?}");
}

#[test]
fn illegal_transitions_are_rejected() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(9);
    let now = 1_700_000_000u64;
    let utxos = vec![make_utxo("aa:0", 100_000)];
    let mut addrs = VecAddressSource::new((0..8).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(&engine, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng).unwrap();
    let id = engine.txs_in_state(plan_id, TxState::Queued).unwrap()[0];

    // Cannot broadcast from queued.
    let r = engine.transition(id, TxState::Broadcasting);
    assert!(matches!(r, Err(Error::IllegalTransition { .. })), "{r:?}");
    // Cannot confirm from queued.
    assert!(engine.transition(id, TxState::Confirmed).is_err());
}

#[test]
fn broadcast_respects_schedule_window() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(10);
    let now = 1_700_000_000u64;
    let utxos = vec![make_utxo("aa:0", 100_000)];
    let mut addrs = VecAddressSource::new((0..8).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(&engine, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng).unwrap();
    let id = engine.txs_in_state(plan_id, TxState::Queued).unwrap()[0];

    // Window is [now+1000, now+2000].
    store.conn().execute("UPDATE planned_txs SET not_before=?1, not_after=?2 WHERE id=?3",
        rusqlite::params![(now + 1000) as i64, (now + 2000) as i64, id]).unwrap();
    engine.transition(id, TxState::Building).unwrap();
    engine.record_psbt_built(id, "cA").unwrap();
    let mut signer = StubSigner;
    engine.sign_ready_batch(plan_id, &mut signer, 1_700_000_000).unwrap();

    engine.start_plan_anchored(plan_id, now, now).unwrap(); // D55
    // Too early: before not_before.
    assert!(send_due(&engine, &store, plan_id, now + 500, |_| {}).is_empty(), "too early");
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Signed);
    // In window.
    assert_eq!(send_due(&engine, &store, plan_id, now + 1500, |_| {}).len(), 1, "in window");
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Broadcasting);
}

#[test]
fn pause_blocks_build_and_broadcast() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000)]);
    let mut engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(11);
    let now = 1_700_000_000u64;
    let utxos = vec![make_utxo("aa:0", 100_000)];
    let mut addrs = VecAddressSource::new((0..8).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(&engine, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng).unwrap();
    let id = engine.txs_in_state(plan_id, TxState::Queued).unwrap()[0];
    store.conn().execute("UPDATE planned_txs SET not_before=?1, not_after=?2 WHERE id=?3",
        rusqlite::params![now as i64, (now + 3600) as i64, id]).unwrap();

    engine.pause();
    assert!(matches!(engine.begin_build(id), Err(Error::Paused)));
    engine.resume();
    engine.begin_build(id).expect("resumed build proceeds");
}

#[test]
fn build_does_not_require_open_window() {
    // Fix A: builds are gated on plan approval, not the broadcast window. A freshly
    // committed plan has future windows; every queued tx must still build immediately.
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000), ("bb:0", 200_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(20);
    let now = 1_700_000_000u64;
    let utxos = vec![make_utxo("aa:0", 100_000), make_utxo("bb:0", 200_000)];
    let mut addrs = VecAddressSource::new((0..16).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(5).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();

    // Windows must genuinely be in the future (no test force-opening anywhere).
    let (nb, _): (i64, i64) = store.conn().query_row(
        "SELECT MIN(not_before), MAX(not_after) FROM planned_txs WHERE plan_id=?1",
        [plan_id], |r| Ok((r.get(0)?, r.get(1)?)),
    ).unwrap();
    assert!(nb as u64 > now, "planner schedules future windows (nb={nb})");

    for id in engine.txs_in_state(plan_id, TxState::Queued).unwrap() {
        engine.begin_build(id).expect("builds before window opens");
    }
}

#[test]
fn a_beat_sends_only_in_window_txs_no_burst() {
    // Fix A regression test: after batch-signing, a tick must broadcast ONLY txs whose
    // windows are open — never the whole batch at once (the pre-fix build flow zeroed
    // not_before, collapsing the stagger into one burst from one circuit).
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000), ("bb:0", 200_000), ("cc:0", 300_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(21);
    let now = 1_700_000_000u64;
    let utxos = vec![
        make_utxo("aa:0", 100_000),
        make_utxo("bb:0", 200_000),
        make_utxo("cc:0", 300_000),
    ];
    let mut addrs = VecAddressSource::new((0..24).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(5).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();

    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    assert_eq!(ids.len(), 3);
    // Staggered, non-overlapping windows: [now+100,200] [now+300,400] [now+500,600].
    for (i, &id) in ids.iter().enumerate() {
        engine.begin_build(id).unwrap();
        engine.record_psbt_built(id, &format!("psbt{i}")).unwrap();
    }
    let mut signer = StubSigner;
    engine.sign_ready_batch(plan_id, &mut signer, 1_700_000_000).unwrap();
    // D55: the schedule is live only after Start (anchored at the plan's own clock here,
    // so the windows set below are exactly what the beat sees).
    engine.start_plan_anchored(plan_id, now, now).unwrap();
    for (i, &id) in ids.iter().enumerate() {
        let (nb, na) = (now + 100 + 200 * i as u64, now + 200 + 200 * i as u64);
        store.conn().execute("UPDATE planned_txs SET not_before=?1, not_after=?2 WHERE id=?3",
            rusqlite::params![nb as i64, na as i64, id]).unwrap();
    }

    // Before any window: nothing goes out, everything stays signed.
    let out = send_due(&engine, &store, plan_id, now + 50, |_| {});
    assert!(out.is_empty(), "no burst before windows open");
    assert_eq!(engine.txs_in_state(plan_id, TxState::Signed).unwrap().len(), 3);
    // Inside window 1 only: exactly one tx leaves.
    let out = send_due(&engine, &store, plan_id, now + 150, |_| {});
    assert_eq!(out.len(), 1, "only the in-window tx broadcasts");
    assert_eq!(engine.txs_in_state(plan_id, TxState::Signed).unwrap().len(), 2);
    // Inside window 3: tx 3 leaves; tx 2's window is closed — still held.
    let out = send_due(&engine, &store, plan_id, now + 550, |_| {});
    assert_eq!(out.len(), 1, "expired-window tx is NOT force-sent");
    assert_eq!(engine.txs_in_state(plan_id, TxState::Signed).unwrap().len(), 1);
    assert_eq!(engine.expired_signed(plan_id, now + 10_000).unwrap().len(), 1,
        "the missed-window tx is flagged expired, not silently dropped");
}

/// Exit paths from stuck states: retry covers `failed` ONLY (resetting the strike counter
/// — a retry is a fresh start) and refuses everything else. `conflicted` is explicitly NOT
/// retryable (audit N5): the tx was broadcast and can still confirm, so re-queuing would
/// rebuild over a live network-exposed tx and open reset's erase-the-winner hole. A
/// conflicted tx that wins its race is promoted to `confirmed` by txid instead.
#[test]
fn retry_resets_strikes_and_refuses_conflicted() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000), ("bb:0", 200_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(40);
    let now = 1_700_000_000u64;
    let utxos = vec![make_utxo("aa:0", 100_000), make_utxo("bb:0", 200_000)];
    let mut addrs = VecAddressSource::new((0..16).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    let (failed_id, conflicted_id) = (ids[0], ids[1]);

    // failed → queued, with strikes wiped.
    for id in &ids {
        engine.begin_build(*id).unwrap();
        engine.record_psbt_built(*id, "cA").unwrap();
    }
    let mut signer = StubSigner;
    engine.sign_ready_batch(plan_id, &mut signer, 1_700_000_000).unwrap();
    engine.record_broadcast_failure(failed_id).unwrap();
    engine.record_broadcast_failure(failed_id).unwrap();
    assert!(engine.mark_failed(failed_id).unwrap());
    engine.retry(failed_id, 1_700_000_000).unwrap();
    assert_eq!(engine.tx_state(failed_id).unwrap(), TxState::Queued);
    let strikes: i64 = store.conn().query_row(
        "SELECT broadcast_failures FROM planned_txs WHERE id=?1", [failed_id], |r| r.get(0),
    ).unwrap();
    assert_eq!(strikes, 0, "retry wipes the strike counter");

    // conflicted is NOT retryable: the tx is on the network and can still win (N5).
    engine.record_broadcast(conflicted_id, "cafef00d").unwrap();
    engine.mark_conflicted(conflicted_id).unwrap();
    assert!(matches!(engine.retry(conflicted_id, 1_700_000_000), Err(Error::IllegalTransition { .. })),
        "a conflicted (network-exposed) tx must never be re-queued");
    assert_eq!(engine.tx_state(conflicted_id).unwrap(), TxState::Conflicted,
        "the refused retry left the row untouched");

    // ... and when OUR txid confirms after all (competitor evicted), the txid-matched
    // confirm pass promotes it: conflicted → confirmed is the winning exit.
    engine.mark_confirmed(conflicted_id).unwrap();
    assert_eq!(engine.tx_state(conflicted_id).unwrap(), TxState::Confirmed);

    // retry from a non-stuck state is refused (queued is not an exit-worthy state).
    assert!(matches!(engine.retry(failed_id, 1_700_000_000), Err(Error::IllegalTransition { .. })),
        "failed_id is already queued from the earlier retry");
}

#[test]
fn recover_stuck_building_frees_orphans() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000), ("bb:0", 200_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(41);
    let now = 1_700_000_000u64;
    let utxos = vec![make_utxo("aa:0", 100_000), make_utxo("bb:0", 200_000)];
    let mut addrs = VecAddressSource::new((0..16).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    // One tx crash-orphaned mid-build; the other progressed to awaiting_signature.
    engine.begin_build(ids[0]).unwrap();
    engine.begin_build(ids[1]).unwrap();
    engine.record_psbt_built(ids[1], "cA").unwrap();

    let recovered = engine.recover_stuck_building().unwrap();
    assert_eq!(recovered, vec![ids[0]], "only the orphaned building row is recovered");
    assert_eq!(engine.tx_state(ids[0]).unwrap(), TxState::Queued);
    assert_eq!(engine.tx_state(ids[1]).unwrap(), TxState::AwaitingSignature, "untouched");
    // Idempotent: nothing left to recover.
    assert!(engine.recover_stuck_building().unwrap().is_empty());
}

/// The CAS guards: a concurrent successful broadcast can never be flipped to failed —
/// strikes and mark_failed only apply while the tx is still `signed`.
#[test]
fn strike_and_mark_failed_drop_after_losing_the_race() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(42);
    let now = 1_700_000_000u64;
    let utxos = vec![make_utxo("aa:0", 100_000)];
    let mut addrs = VecAddressSource::new((0..8).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();
    let id = engine.txs_in_state(plan_id, TxState::Queued).unwrap()[0];
    engine.begin_build(id).unwrap();
    engine.record_psbt_built(id, "cA").unwrap();
    let mut signer = StubSigner;
    engine.sign_ready_batch(plan_id, &mut signer, 1_700_000_000).unwrap();

    // Two strikes while signed, then a racing success records the broadcast.
    assert_eq!(engine.record_broadcast_failure(id).unwrap(), 1);
    assert_eq!(engine.record_broadcast_failure(id).unwrap(), 2);
    engine.record_broadcast(id, "beef").unwrap();
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Broadcasting);

    // A late strike and a late mark_failed both lose the race and change nothing.
    assert_eq!(engine.record_broadcast_failure(id).unwrap(), 0, "late strike dropped");
    assert!(!engine.mark_failed(id).unwrap(), "late mark_failed dropped");
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Broadcasting, "broadcast never flipped to failed");
    let strikes: i64 = store.conn().query_row(
        "SELECT broadcast_failures FROM planned_txs WHERE id=?1", [id], |r| r.get(0),
    ).unwrap();
    assert_eq!(strikes, 0, "the successful broadcast's reset stands");
}

/// Audit N7: `begin_build` must DENY (as an error carrying the actual state, not a
/// droppable boolean) for every non-`queued` state — building a `signed` tx would
/// destroy its recorded signature, and building a `broadcasting` one would demote a
/// mempool-live tx to `queued`, where the confirm pass never sees it.
#[test]
fn begin_build_denies_every_non_queued_state_and_preserves_it() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000), ("bb:0", 200_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(50);
    let now = 1_700_000_000u64;
    let utxos = vec![make_utxo("aa:0", 100_000), make_utxo("bb:0", 200_000)];
    let mut addrs = VecAddressSource::new((0..16).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    let (signed_id, broadcasting_id) = (ids[0], ids[1]);

    // Drive one tx to `signed` (with a recorded signature) and one to `broadcasting`.
    for id in &ids {
        engine.begin_build(*id).unwrap();
        engine.record_psbt_built(*id, "cA").unwrap();
    }
    let mut signer = StubSigner;
    engine.sign_ready_batch(plan_id, &mut signer, 1_700_000_000).unwrap();
    engine.record_broadcast(broadcasting_id, "livetxid").unwrap();

    // A rebuild attempt on either is an IllegalTransition naming the actual state…
    for (id, st) in [(signed_id, "signed"), (broadcasting_id, "broadcasting")] {
        let r = engine.begin_build(id);
        assert!(
            matches!(r, Err(Error::IllegalTransition { ref from, ref to, .. })
                if from == st && to == "building"),
            "deny for {st} carries the state: {r:?}"
        );
    }
    // …and the rows are untouched: the signature and the live broadcast both survive.
    assert_eq!(engine.tx_state(signed_id).unwrap(), TxState::Signed);
    let sig_rows: i64 = store.conn().query_row(
        "SELECT count(*) FROM psbts WHERE planned_tx_id=?1 AND kind='signed'",
        [signed_id], |r| r.get(0)).unwrap();
    assert_eq!(sig_rows, 1, "recorded signature survives the refused rebuild");
    assert_eq!(engine.tx_state(broadcasting_id).unwrap(), TxState::Broadcasting);

    // A missing id is still a not-found, never a silent no.
    assert!(matches!(engine.begin_build(999_999), Err(Error::TxNotFound(999_999))));
}

/// Audit N7: `abort_build` (the build-failure exit) reverts building → queued in one CAS
/// and refuses to touch a tx in any other state — the demotion path that previously ran
/// failed → queued from `signed`/`broadcasting` no longer exists.
#[test]
fn abort_build_only_reverts_a_building_tx() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000), ("bb:0", 200_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(51);
    let now = 1_700_000_000u64;
    let utxos = vec![make_utxo("aa:0", 100_000), make_utxo("bb:0", 200_000)];
    let mut addrs = VecAddressSource::new((0..16).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    let (building_id, signed_id) = (ids[0], ids[1]);

    engine.begin_build(building_id).unwrap();
    assert!(engine.abort_build(building_id).unwrap(), "in-flight build reverts");
    assert_eq!(engine.tx_state(building_id).unwrap(), TxState::Queued);

    // Non-building states: abort is a no-op `false`, state stays put.
    engine.begin_build(signed_id).unwrap();
    engine.record_psbt_built(signed_id, "cA").unwrap();
    let mut signer = StubSigner;
    engine.sign_ready_batch(plan_id, &mut signer, 1_700_000_000).unwrap();
    assert!(!engine.abort_build(signed_id).unwrap(), "signed tx is not abortable");
    assert_eq!(engine.tx_state(signed_id).unwrap(), TxState::Signed);
    engine.record_broadcast(signed_id, "livetxid").unwrap();
    assert!(!engine.abort_build(signed_id).unwrap(), "broadcasting tx is not abortable");
    assert_eq!(engine.tx_state(signed_id).unwrap(), TxState::Broadcasting);
}

/// `due_broadcasts` orders by window start (earliest due first) — the scheduler's
/// one-per-beat catch-up sends the head of the list, so this order IS the send order.
#[test]
fn due_broadcasts_orders_earliest_window_first() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000), ("bb:0", 200_000), ("cc:0", 300_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(43);
    let now = 1_700_000_000u64;
    let utxos = vec![
        make_utxo("aa:0", 100_000),
        make_utxo("bb:0", 200_000),
        make_utxo("cc:0", 300_000),
    ];
    let mut addrs = VecAddressSource::new((0..24).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(5).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    for (i, &id) in ids.iter().enumerate() {
        engine.begin_build(id).unwrap();
        engine.record_psbt_built(id, &format!("psbt{i}")).unwrap();
    }
    let mut signer = StubSigner;
    engine.sign_ready_batch(plan_id, &mut signer, 1_700_000_000).unwrap();
    engine.start_plan_anchored(plan_id, now, now).unwrap(); // D55
    // Overlapping open windows whose starts REVERSE seq order: due order must follow the
    // window starts, not the ids.
    for (i, &id) in ids.iter().enumerate() {
        let nb = now as i64 - 100 * (i as i64 + 1); // later seq → earlier start
        store.conn().execute("UPDATE planned_txs SET not_before=?1, not_after=?2 WHERE id=?3",
            rusqlite::params![nb, (now + 3600) as i64, id]).unwrap();
    }
    let due = engine.due_broadcasts(plan_id, now).unwrap();
    let order: Vec<i64> = due.iter().map(|(id, _)| *id).collect();
    let mut expected = ids.clone();
    expected.reverse();
    assert_eq!(order, expected, "earliest window first");
}

/// P2.2/P2.3: the split broadcast API. A signed tx whose window is open is read out with
/// its raw hex (lock-free network phase), a successful result records broadcasting+txid
/// and resets strikes; repeated failures count up so the caller can isolate a poison tx.
#[test]
fn split_broadcast_api_records_results_and_strikes() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000), ("bb:0", 200_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(30);
    let now = 1_700_000_000u64;
    let utxos = vec![make_utxo("aa:0", 100_000), make_utxo("bb:0", 200_000)];
    let mut addrs = VecAddressSource::new((0..16).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    for (i, &id) in ids.iter().enumerate() {
        engine.begin_build(id).unwrap();
        engine.record_psbt_built(id, &format!("rawhex{i}")).unwrap();
    }
    let mut signer = StubSigner;
    engine.sign_ready_batch(plan_id, &mut signer, 1_700_000_000).unwrap();
    engine.start_plan_anchored(plan_id, now, now).unwrap(); // D55
    // Open one window (the other stays future — due_broadcasts must exclude it).
    let (open_id, future_id) = (ids[0], ids[1]);
    store.conn().execute("UPDATE planned_txs SET not_before=?1, not_after=?2 WHERE id=?3",
        rusqlite::params![now as i64, (now + 600) as i64, open_id]).unwrap();

    // Due list: exactly the in-window tx, with its raw hex.
    let due = engine.due_broadcasts(plan_id, now + 10).unwrap();
    assert_eq!(due.len(), 1, "only the in-window tx is due: {due:?}");
    assert_eq!(due[0].0, open_id);
    assert_eq!(due[0].1, "deadbeef", "raw signed hex travels out for the lock-free phase");

    // Fail it three times (strike limit used by the server's isolated pass is 3).
    assert_eq!(engine.record_broadcast_failure(open_id).unwrap(), 1);
    assert_eq!(engine.record_broadcast_failure(open_id).unwrap(), 2);
    // A success resets the counter and moves it to broadcasting with the txid stored.
    engine.record_broadcast(open_id, "f00d").unwrap();
    assert_eq!(engine.tx_state(open_id).unwrap(), TxState::Broadcasting);
    let (txid, strikes): (String, i64) = store.conn().query_row(
        "SELECT txid, broadcast_failures FROM planned_txs WHERE id=?1", [open_id],
        |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(txid, "f00d");
    assert_eq!(strikes, 0, "success resets the strike counter");

    // Strikes persist across reads; after the limit the server marks failed (signed→failed
    // is legal). Simulate: 3 fresh failures on the still-signed tx.
    assert_eq!(engine.record_broadcast_failure(future_id).unwrap(), 1);
    store.conn().execute("UPDATE planned_txs SET not_before=?1, not_after=?2 WHERE id=?3",
        rusqlite::params![now as i64, (now + 600) as i64, future_id]).unwrap();
    let due = engine.due_broadcasts(plan_id, now + 20).unwrap();
    assert_eq!(due.len(), 1, "broadcasting tx is no longer due");
    assert_eq!(due[0].0, future_id);
    engine.record_broadcast_failure(future_id).unwrap();
    engine.record_broadcast_failure(future_id).unwrap();
    assert!(engine.mark_failed(future_id).unwrap(), "still signed — marking succeeds");
    assert_eq!(engine.tx_state(future_id).unwrap(), TxState::Failed);
}

// ---------- audit N3 / F2 / F3: identity, atomic records, durable leases ----------

/// Rig: one plan with `n` queued txs; returns (plan_id, ids).
fn plan_with_queued(store: &Store, n: usize, seed: u64) -> (i64, Vec<i64>) {
    let outpoints: Vec<String> = (0..n).map(|i| format!("op{i}:0")).collect();
    let seeded: Vec<(&str, u64)> = outpoints.iter().map(|o| (o.as_str(), 100_000 + 50_000)).collect();
    seed_utxos(store, &seeded);
    let engine = Engine::new(store);
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let now = 1_700_000_000u64;
    let utxos: Vec<InputUtxo> = outpoints.iter().map(|o| make_utxo(o, 150_000)).collect();
    let mut addrs = VecAddressSource::new((0..(n * 8)).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    assert_eq!(ids.len(), n);
    (plan_id, ids)
}

fn count(store: &Store, sql: &str, id: i64) -> i64 {
    store.conn().query_row(sql, [id], |r| r.get(0)).unwrap()
}

/// N3, the reported scenario: a device session captures (id, psbt) for an
/// awaiting-signature tx, the plan is reset and regenerated while the device blocks, and
/// the stale signed result comes back. Post-fix: (a) AUTOINCREMENT means the successor's
/// rows never take the freed id, so the write finds no row; (b) even a row FORCED onto the
/// same id (explicit-id insert — the pre-v8 hostile case) refuses the write, because the
/// CAS is on the identity nonce, not the state. No orphaned blob either way.
#[test]
fn stale_sign_write_is_refused_after_reset_even_on_a_reused_id() {
    let (_dir, store) = test_store();
    let (plan_id, ids) = plan_with_queued(&store, 1, 60);
    let engine = Engine::new(&store);
    let id = ids[0];
    engine.begin_build(id).unwrap();
    engine.record_psbt_built(id, "cHNidA-old").unwrap();
    // The device session captures what it will verify against — and the identity.
    let captured_identity = engine.tx_identity(id).unwrap();

    // Meanwhile: /plan/reset + a new plan. Simulate the row deletion and the successor.
    store.conn().execute("DELETE FROM psbts WHERE planned_tx_id = ?1", [id]).unwrap();
    store.conn().execute("DELETE FROM planned_txs WHERE id = ?1", [id]).unwrap();
    store.conn().execute(
        "INSERT INTO planned_txs (plan_id, seq, spec, state) VALUES (?1, 0, '{}', 'awaiting_signature')",
        [plan_id],
    ).unwrap();
    let successor = store.conn().last_insert_rowid();
    assert_ne!(successor, id, "AUTOINCREMENT: the freed id is never reused (v8)");

    // (a) The stale write finds no row.
    let r = engine.record_signed(id, "deadbeef", "stale-txid", &captured_identity, 1_700_000_000);
    assert!(matches!(r, Err(Error::TxNotFound(_))), "{r:?}");
    assert_eq!(engine.tx_state(successor).unwrap(), TxState::AwaitingSignature, "successor untouched");
    assert_eq!(count(&store, "SELECT count(*) FROM psbts WHERE planned_tx_id = ?1", id), 0,
        "no orphaned signed blob on the dead id");

    // (b) Hostile: force a different transaction onto the SAME id (what pre-v8 rowid reuse
    // did on every reset). Its identity nonce differs, so the stale write still refuses.
    store.conn().execute(
        "INSERT INTO planned_txs (id, plan_id, seq, spec, state) VALUES (?1, ?2, 1, '{\"other\":1}', 'awaiting_signature')",
        rusqlite::params![id, plan_id],
    ).unwrap();
    let r = engine.record_signed(id, "deadbeef", "stale-txid", &captured_identity, 1_700_000_000);
    assert!(matches!(r, Err(Error::IllegalTransition { .. })), "{r:?}");
    assert_eq!(engine.tx_state(id).unwrap(), TxState::AwaitingSignature, "the reused-id row is untouched");
    let (txid, blobs): (Option<String>, i64) = store.conn().query_row(
        "SELECT txid, (SELECT count(*) FROM psbts WHERE planned_tx_id = ?1) FROM planned_txs WHERE id = ?1",
        [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(txid, None, "no txid smuggled onto the other transaction");
    assert_eq!(blobs, 0, "the refused transition rolled the blob insert back (§7 note 37)");
    // The row's OWN signer still works with the row's OWN identity.
    let fresh = engine.tx_identity(id).unwrap();
    engine.record_signed(id, "cafe", "real-txid", &fresh, 1_700_000_000).unwrap();
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Signed);
}

/// N3, same-row-different-content: AUTOINCREMENT alone cannot catch this one. The tx is
/// rejected on the device (awaiting → queued), rebuilt with a NEW unsigned PSBT, and the
/// first device session's stale result arrives. `record_psbt_built` rotates the identity,
/// so the stale write fails its CAS; the current build signs with the current nonce.
#[test]
fn stale_sign_write_is_refused_after_a_same_row_rebuild() {
    let (_dir, store) = test_store();
    let (_plan_id, ids) = plan_with_queued(&store, 1, 61);
    let engine = Engine::new(&store);
    let id = ids[0];
    engine.begin_build(id).unwrap();
    engine.record_psbt_built(id, "psbt-v1").unwrap();
    let v1 = engine.tx_identity(id).unwrap();

    // On-device reject → queued → rebuild with different content.
    engine.transition(id, TxState::Queued).unwrap();
    engine.begin_build(id).unwrap();
    engine.record_psbt_built(id, "psbt-v2").unwrap();
    let v2 = engine.tx_identity(id).unwrap();
    assert_ne!(v1, v2, "a new unsigned PSBT rotates the identity");

    // The v1 device session's result: refused, nothing written.
    let r = engine.record_signed(id, "sig-for-v1", "txid-v1", &v1, 1_700_000_000);
    assert!(matches!(r, Err(Error::IllegalTransition { .. })), "{r:?}");
    assert_eq!(engine.tx_state(id).unwrap(), TxState::AwaitingSignature);
    assert_eq!(count(&store, "SELECT count(*) FROM psbts WHERE planned_tx_id = ?1 AND kind='signed'", id), 0,
        "no orphaned signed blob — the broadcaster would otherwise send the v1 witness");
    // `transition_identified` has the same binding.
    assert!(engine.transition_identified(id, TxState::Signed, &v1).is_err());

    // The v2 session succeeds and persists the txid at sign time (F3).
    engine.record_signed(id, "sig-for-v2", "txid-v2", &v2, 1_700_000_000).unwrap();
    let (state, txid): (String, Option<String>) = store.conn().query_row(
        "SELECT state, txid FROM planned_txs WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((state.as_str(), txid.as_deref()), ("signed", Some("txid-v2")));
    let newest: String = store.conn().query_row(
        "SELECT psbt_base64 FROM psbts WHERE planned_tx_id = ?1 AND kind='signed' ORDER BY id DESC LIMIT 1",
        [id], |r| r.get(0)).unwrap();
    assert_eq!(newest, "sig-for-v2", "the newest signed blob is the current build's");
}

/// N3 on the build path (§7 notes 8/11): the network scan runs lock-free; by the time the
/// PSBT is ready the row may have been reset and (hostile, pre-v8 shape) replaced on the
/// same id. `record_psbt_built_identified` refuses (no orphaned unsigned blob — the one
/// `submit_signed` would otherwise verify against), and `abort_build_identified` refuses
/// to revert a build that is not this caller's.
#[test]
fn stale_build_write_and_abort_are_identity_bound() {
    let (_dir, store) = test_store();
    let (plan_id, ids) = plan_with_queued(&store, 1, 62);
    let engine = Engine::new(&store);
    let id = ids[0];
    engine.begin_build(id).unwrap();
    let mine = engine.tx_identity(id).unwrap();

    // Reset + hostile same-id replacement, itself mid-build by another builder.
    store.conn().execute("DELETE FROM planned_txs WHERE id = ?1", [id]).unwrap();
    store.conn().execute(
        "INSERT INTO planned_txs (id, plan_id, seq, spec, state) VALUES (?1, ?2, 0, '{\"other\":1}', 'building')",
        rusqlite::params![id, plan_id],
    ).unwrap();
    let theirs = engine.tx_identity(id).unwrap();
    assert_ne!(mine, theirs);

    let r = engine.record_psbt_built_identified(id, "stale-psbt", &mine);
    assert!(matches!(r, Err(Error::IllegalTransition { .. })), "{r:?}");
    assert_eq!(count(&store, "SELECT count(*) FROM psbts WHERE planned_tx_id = ?1", id), 0,
        "no orphaned unsigned blob on the other builder's row");
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Building, "their build is still in flight");
    // My failure path must not revert THEIR build either.
    assert!(!engine.abort_build_identified(id, &mine).unwrap());
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Building);
    // Their own writes work.
    assert!(engine.abort_build_identified(id, &theirs).unwrap());
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Queued);
}

/// Decision #20 (D118): a multisig tx's combined partial PSBT is kept as a new `unsigned`
/// row — state, identity and `updated_at` unchanged, so the signatures held stay valid
/// for the transaction that was built and the next merge or download reads it — and only
/// while the row is `awaiting_signature` under the caller's identity: a stale or
/// out-of-state write leaves no blob behind.
#[test]
fn a_partial_multisig_psbt_is_kept_only_on_its_own_awaiting_row() {
    let (_dir, store) = test_store();
    let (_plan_id, ids) = plan_with_queued(&store, 1, 64);
    let engine = Engine::new(&store);
    let id = ids[0];
    let ident_q = engine.tx_identity(id).unwrap();
    let r = engine.record_partial_signatures(id, "partial-q", &ident_q);
    assert!(matches!(r, Err(Error::IllegalTransition { .. })), "queued: {r:?}");
    engine.begin_build(id).unwrap();
    engine.record_psbt_built(id, "built").unwrap();
    let ident = engine.tx_identity(id).unwrap();
    store.conn().execute("UPDATE planned_txs SET updated_at = 1 WHERE id = ?1", [id]).unwrap();

    let r = engine.record_partial_signatures(id, "stale", "not-this-build");
    assert!(matches!(r, Err(Error::IllegalTransition { .. })), "{r:?}");
    engine.record_partial_signatures(id, "partial-1", &ident).unwrap();
    assert_eq!(engine.tx_state(id).unwrap(), TxState::AwaitingSignature);
    assert_eq!(engine.tx_identity(id).unwrap(), ident, "identity not rotated");
    let updated: i64 = store.conn().query_row("SELECT updated_at FROM planned_txs WHERE id = ?1", [id], |r| r.get(0)).unwrap();
    assert_eq!(updated, 1, "a signature is not a state change");
    let newest: String = store.conn().query_row(
        "SELECT psbt_base64 FROM psbts WHERE planned_tx_id = ?1 AND kind='unsigned' ORDER BY id DESC LIMIT 1",
        [id], |r| r.get(0)).unwrap();
    assert_eq!(newest, "partial-1");
    assert_eq!(count(&store, "SELECT count(*) FROM psbts WHERE planned_tx_id = ?1", id), 2, "built + partial, no stale blob");

    engine.record_signed(id, "deadbeef", "txid-ms", &ident, 1_700_000_000).unwrap();
    let r = engine.record_partial_signatures(id, "late", &ident);
    assert!(matches!(r, Err(Error::IllegalTransition { .. })), "signed: {r:?}");
    assert_eq!(count(&store, "SELECT count(*) FROM psbts WHERE planned_tx_id = ?1 AND kind='unsigned'", id), 2);
}

/// F3: `record_broadcast` is one statement — state, txid, and strike reset land together
/// or not at all — and a refused record changes nothing. Together with sign-time txid
/// persistence, a `broadcasting` row with a NULL txid cannot be produced through the API.
#[test]
fn record_broadcast_is_atomic_and_broadcasting_always_carries_a_txid() {
    let (_dir, store) = test_store();
    let (_plan_id, ids) = plan_with_queued(&store, 1, 63);
    let engine = Engine::new(&store);
    let id = ids[0];
    engine.begin_build(id).unwrap();
    engine.record_psbt_built(id, "cA").unwrap();
    // Refused from awaiting_signature: nothing written (no txid, no state change).
    let r = engine.record_broadcast(id, "too-early");
    assert!(matches!(r, Err(Error::IllegalTransition { .. })), "{r:?}");
    let txid: Option<String> = store.conn().query_row(
        "SELECT txid FROM planned_txs WHERE id = ?1", [id], |r| r.get(0)).unwrap();
    assert_eq!(txid, None);
    assert_eq!(engine.tx_state(id).unwrap(), TxState::AwaitingSignature);

    // Sign persists the txid (F3); broadcast carries it into `broadcasting` atomically.
    let ident = engine.tx_identity(id).unwrap();
    engine.record_signed(id, "beef", "sign-time-txid", &ident, 1_700_000_000).unwrap();
    engine.record_broadcast_failure(id).unwrap();
    engine.record_broadcast(id, "sign-time-txid").unwrap();
    let (state, txid, strikes): (String, Option<String>, i64) = store.conn().query_row(
        "SELECT state, txid, broadcast_failures FROM planned_txs WHERE id = ?1", [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    assert_eq!((state.as_str(), txid.as_deref(), strikes), ("broadcasting", Some("sign-time-txid"), 0));
    let null_broadcasting: i64 = store.conn().query_row(
        "SELECT count(*) FROM planned_txs WHERE state='broadcasting' AND txid IS NULL", [], |r| r.get(0)).unwrap();
    assert_eq!(null_broadcasting, 0);
    // A missing row is still not-found, never a silent no.
    assert!(matches!(engine.record_broadcast(999_999, "x"), Err(Error::TxNotFound(999_999))));
}

/// F2: the durable lease lifecycle. Acquiring persists txid + lease atomically and doubles
/// as the in-flight gate (a second pass cannot acquire; the leased tx is not due); the
/// post-I/O record commits only under a matching lease AND the same vault UUID — a wrong
/// vault writes NOTHING; release returns the tx to the due set; stale detection is by age.
#[test]
fn broadcast_lease_gates_sends_and_binds_the_record_to_the_vault() {
    let (_dir, store) = test_store();
    let (plan_id, ids) = plan_with_queued(&store, 1, 64);
    let engine = Engine::new(&store);
    let id = ids[0];
    engine.begin_build(id).unwrap();
    engine.record_psbt_built(id, "cA").unwrap();
    let ident = engine.tx_identity(id).unwrap();
    engine.record_signed(id, "beef", "t1", &ident, 1_700_000_000).unwrap();
    let now = 1_700_000_000u64;
    engine.start_plan_anchored(plan_id, now, now).unwrap(); // D55
    store.conn().execute("UPDATE planned_txs SET not_before=?1, not_after=?2 WHERE id=?3",
        rusqlite::params![now as i64, (now + 600) as i64, id]).unwrap();
    let vault = store.vault_uuid().unwrap();

    assert_eq!(engine.due_broadcasts(plan_id, now + 1).unwrap().len(), 1, "due before leasing");
    assert!(engine.acquire_broadcast_lease(id, &ident, &vault, "t1").unwrap());
    assert!(!engine.acquire_broadcast_lease(id, &ident, &vault, "t1").unwrap(),
        "a second pass (manual tick vs beat) cannot take the same tx");
    assert!(engine.due_broadcasts(plan_id, now + 1).unwrap().is_empty(), "leased = not due");
    assert_eq!(engine.live_lease_count(plan_id).unwrap(), 1);
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Signed, "state is still signed: the lease IS the in-flight record");
    // A stale identity cannot lease (row moved on / different build).
    assert!(!engine.acquire_broadcast_lease(id, "not-the-identity", &vault, "t1").unwrap());

    // Wrong vault: NOTHING is written, lease stays.
    assert!(!engine.record_broadcast_leased(id, "t1", &ident, "some-other-vault").unwrap());
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Signed);
    assert_eq!(engine.live_lease_count(plan_id).unwrap(), 1);
    // Wrong identity / txid: same.
    assert!(!engine.record_broadcast_leased(id, "t1", "other-ident", &vault).unwrap());
    assert!(!engine.record_broadcast_leased(id, "t9", &ident, &vault).unwrap());
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Signed);

    // Definitive failure path: release → due again → re-lease.
    assert!(engine.release_broadcast_lease(id).unwrap());
    assert_eq!(engine.due_broadcasts(plan_id, now + 1).unwrap().len(), 1);
    assert!(engine.acquire_broadcast_lease(id, &ident, &vault, "t1").unwrap());

    // Stale detection is by age.
    assert!(engine.stale_broadcast_leases(600).unwrap().is_empty(), "fresh lease is in flight, not stale");
    store.conn().execute(
        "UPDATE broadcast_leases SET created_at = strftime('%s','now') - 700 WHERE planned_tx_id = ?1", [id]).unwrap();
    let stale = engine.stale_broadcast_leases(600).unwrap();
    assert_eq!(stale.len(), 1);
    assert_eq!((stale[0].planned_tx_id, stale[0].txid.as_str(), stale[0].identity.as_str()), (id, "t1", ident.as_str()));
    assert_eq!(stale[0].vault_uuid, vault);

    // The right vault + lease: recorded and consumed in one transaction.
    assert!(engine.record_broadcast_leased(id, "t1", &ident, &vault).unwrap());
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Broadcasting);
    assert_eq!(engine.live_lease_count(plan_id).unwrap(), 0, "lease consumed with the record");
    assert!(!engine.record_broadcast_leased(id, "t1", &ident, &vault).unwrap(), "no double record");
}

/// Post-remediation M1/M2 + audit F06: the exposure marker is a durable, state-independent
/// fact — NOT stamped by the lease (a pass that never reached the network must not gate a
/// reset forever), stamped by `mark_exposed` right before the send (identity-CASed) and by
/// every record path, kept through strikes, `failed`, and a retry; `exposed_unsettled`
/// lists every exposed row outside the state-watched set — whatever its state — for the
/// confirm pass to keep watching; the retry of an exposed failure re-sends the SAME bytes
/// (`failed → signed`) instead of re-queuing a rebuild; and an exposed row can be promoted
/// from any pre-broadcast state by a block observation, but never without the marker.
#[test]
fn exposure_marker_is_stamped_before_send_and_survives_strikes_and_retry() {
    let (_dir, store) = test_store();
    let (plan_id, ids) = plan_with_queued(&store, 2, 77);
    let engine = Engine::new(&store);
    let (a, b) = (ids[0], ids[1]);
    for id in [a, b] {
        engine.begin_build(id).unwrap();
        engine.record_psbt_built(id, "cA").unwrap();
        let ident = engine.tx_identity(id).unwrap();
        engine.record_signed(id, "beef", &format!("t{id}"), &ident, 1_700_000_000).unwrap();
    }
    let vault = store.vault_uuid().unwrap();
    let ident_a = engine.tx_identity(a).unwrap();
    assert_eq!(engine.exposure(a).unwrap(), None, "signed, never sent");

    // A lease alone is not exposure.
    assert!(engine.acquire_broadcast_lease(a, &ident_a, &vault, &format!("t{a}")).unwrap());
    assert_eq!(engine.exposure(a).unwrap(), None);
    // The pre-send stamp: identity-bound, first time only.
    assert!(!engine.mark_exposed(a, "not-the-identity", 1_700_000_000).unwrap());
    assert_eq!(engine.exposure(a).unwrap(), None);
    assert!(engine.mark_exposed(a, &ident_a, 1_700_000_000).unwrap());
    assert_eq!(engine.exposure(a).unwrap(), Some(1_700_000_000));
    assert!(engine.mark_exposed(a, &ident_a, 1_700_000_999).unwrap(), "idempotent");
    assert_eq!(engine.exposure(a).unwrap(), Some(1_700_000_000), "first hand-over time is kept");

    // Definitive failures: release + strikes → failed. The marker survives; the row is
    // now an exposed failed row the confirm pass watches.
    assert!(engine.release_broadcast_lease(a).unwrap());
    for n in 1..=3 {
        assert_eq!(engine.record_broadcast_failure(a).unwrap(), n);
    }
    assert!(engine.mark_failed(a).unwrap());
    assert_eq!(engine.tx_state(a).unwrap(), TxState::Failed);
    assert_eq!(engine.exposure(a).unwrap(), Some(1_700_000_000));
    assert_eq!(engine.exposed_unsettled(plan_id).unwrap(), vec![(a, TxState::Failed)]);
    assert!(!engine.mark_exposed(a, &ident_a, 5).unwrap(), "only a signed row can be stamped pre-send");

    // Retry of an EXPOSED failure (F06): back to `signed` — the bytes the network already
    // saw are re-sent; nothing is rebuilt, the strike counter is cleared, the marker, the
    // txid and the signed blob all survive, and the row stays on the exposure watch.
    assert_eq!(engine.retry(a, 1_700_000_000).unwrap(), TxState::Signed);
    assert_eq!(engine.tx_state(a).unwrap(), TxState::Signed);
    assert_eq!(engine.exposure(a).unwrap(), Some(1_700_000_000));
    assert_eq!(engine.exposed_unsettled(plan_id).unwrap(), vec![(a, TxState::Signed)], "still watched by marker");
    let (strikes, txid, blobs): (i64, Option<String>, i64) = store.conn().query_row(
        "SELECT broadcast_failures, txid,
                (SELECT count(*) FROM psbts WHERE planned_tx_id = ?1 AND kind = 'signed')
         FROM planned_txs WHERE id = ?1",
        [a], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    assert_eq!((strikes, txid.as_deref(), blobs), (0, Some(format!("t{a}").as_str()), 1));
    assert!(engine.begin_build(a).is_err(), "signed: a rebuild is refused — the recorded signature stands");
    assert!(engine.retry(a, 1_700_000_000).is_err(), "signed is not retryable");

    // Retry of a NEVER-SENT failure (a build/sign error): back to `queued` for a rebuild.
    let c = {
        store.conn().execute(
            "INSERT INTO planned_txs (plan_id, seq, spec, state, not_before, not_after)
             VALUES (?1, 50, '{\"inputs\":[\"op9:0\"],\"outputs\":[]}', 'failed', 0, 0)",
            [plan_id],
        ).unwrap();
        store.conn().last_insert_rowid()
    };
    assert_eq!(engine.exposure(c).unwrap(), None);
    assert_eq!(engine.retry(c, 1_700_000_000).unwrap(), TxState::Queued);
    assert_eq!(engine.tx_state(c).unwrap(), TxState::Queued);

    // The record paths stamp a never-stamped row (crash-recovery / legacy shapes).
    assert_eq!(engine.exposure(b).unwrap(), None);
    engine.record_broadcast(b, &format!("t{b}")).unwrap();
    assert!(engine.exposure(b).unwrap().is_some(), "record_broadcast stamps");
    // A struck-but-relayed row is promoted straight from failed by a block observation.
    store.conn().execute("UPDATE planned_txs SET state='failed', exposed_at=1 WHERE id=?1", [b]).unwrap();
    assert_eq!(engine.exposed_unsettled(plan_id).unwrap(), vec![(a, TxState::Signed), (b, TxState::Failed)]);
    assert_eq!(engine.record_confirmation(b, 100, "h100", 1, 6).unwrap(), TxState::Confirming);
    store.conn().execute("UPDATE planned_txs SET state='failed' WHERE id=?1", [b]).unwrap();
    assert_eq!(engine.record_confirmation(b, 100, "h100", 6, 6).unwrap(), TxState::Confirmed);
    // ... and from the state a pre-F06 retry left it in — `queued` — by the same row-level
    // edge, the marker still on it afterwards.
    store.conn().execute("UPDATE planned_txs SET state='queued' WHERE id=?1", [b]).unwrap();
    assert_eq!(engine.exposed_unsettled(plan_id).unwrap(), vec![(a, TxState::Signed), (b, TxState::Queued)]);
    assert_eq!(engine.record_confirmation(b, 100, "h100", 6, 6).unwrap(), TxState::Confirmed);
    assert_eq!(engine.exposure(b).unwrap(), Some(1));
    // But never without the marker: a block cannot hold bytes nobody was given (Fix D).
    store.conn().execute("UPDATE planned_txs SET state='queued', exposed_at=NULL WHERE id=?1", [b]).unwrap();
    assert!(matches!(engine.record_confirmation(b, 100, "h100", 6, 6), Err(Error::IllegalTransition { .. })));
    assert_eq!(engine.tx_state(b).unwrap(), TxState::Queued);
    assert!(engine.exposed_unsettled(plan_id).unwrap().iter().all(|(id, _)| *id != b));
    // And a pre-broadcast row never enters the exposed set by a plain state transition.
    assert!(engine.transition(b, TxState::Broadcasting).is_err(), "queued → broadcasting still illegal");
    assert!(engine.transition(b, TxState::Confirmed).is_err(), "queued → confirmed is not a state edge");
}

/// Audit F4: `record_confirmation` moves a broadcasting tx to `confirming` below the
/// required depth and to `confirmed` at depth, persisting the observation each time;
/// `record_reorg` returns a confirming tx to `broadcasting` with the observation cleared
/// and refuses every other state; a confirmed row is terminal and left alone; and a
/// conflicted winner is promoted through the same path.
#[test]
fn record_confirmation_gates_on_depth_and_record_reorg_resets() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000), ("bb:0", 200_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(11);
    let now = 1_700_000_000u64;
    let utxos = vec![make_utxo("aa:0", 100_000), make_utxo("bb:0", 200_000)];
    let mut addrs = VecAddressSource::new((0..16).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    let (a, b) = (ids[0], ids[1]);
    for id in [a, b] {
        engine.begin_build(id).unwrap();
        engine.record_psbt_built(id, "cA").unwrap();
        let ident = engine.tx_identity(id).unwrap();
        engine.record_signed(id, "beef", &format!("t{id}"), &ident, 1_700_000_000).unwrap();
        engine.record_broadcast(id, &format!("t{id}")).unwrap();
    }

    // Below depth: confirming, observation persisted; not terminal, still exposed.
    assert_eq!(engine.record_confirmation(a, 100, "h100", 1, 6).unwrap(), TxState::Confirming);
    assert_eq!(engine.tx_state(a).unwrap(), TxState::Confirming);
    assert_eq!(engine.confirmation_observation(a).unwrap(), Some((100, "h100".into(), 1)));
    assert_eq!(engine.confirming(plan_id).unwrap(), vec![a]);
    assert_eq!(engine.progress(plan_id).unwrap(), (0, 2), "confirming does not count as confirmed");
    // Depth grows: same state, fresh observation.
    assert_eq!(engine.record_confirmation(a, 100, "h100", 5, 6).unwrap(), TxState::Confirming);
    assert_eq!(engine.confirmation_observation(a).unwrap(), Some((100, "h100".into(), 5)));
    // At depth: confirmed (terminal). A later observation changes nothing.
    assert_eq!(engine.record_confirmation(a, 100, "h100", 6, 6).unwrap(), TxState::Confirmed);
    assert_eq!(engine.progress(plan_id).unwrap(), (1, 2));
    assert_eq!(engine.record_confirmation(a, 100, "h100", 7, 6).unwrap(), TxState::Confirmed);
    assert!(matches!(engine.record_reorg(a), Err(Error::IllegalTransition { .. })), "confirmed is terminal");

    // Depth 1 on first sight: straight to confirmed from broadcasting.
    assert_eq!(engine.record_confirmation(b, 101, "h101", 1, 1).unwrap(), TxState::Confirmed);

    // Reorg: a confirming tx goes back to broadcasting, observation cleared; any other
    // state is refused.
    let c = {
        store.conn().execute(
            "INSERT INTO planned_txs (plan_id, seq, spec, state, txid) VALUES (?1, 9, '{}', 'broadcasting', 'tc')",
            [plan_id]).unwrap();
        store.conn().last_insert_rowid()
    };
    assert!(matches!(engine.record_reorg(c), Err(Error::IllegalTransition { .. })), "broadcasting → broadcasting is not a reorg");
    assert_eq!(engine.record_confirmation(c, 102, "h102", 2, 6).unwrap(), TxState::Confirming);
    engine.record_reorg(c).unwrap();
    assert_eq!(engine.tx_state(c).unwrap(), TxState::Broadcasting);
    assert_eq!(engine.confirmation_observation(c).unwrap(), None);
    // Re-mined: depth starts over.
    assert_eq!(engine.record_confirmation(c, 103, "h103", 1, 6).unwrap(), TxState::Confirming);
    assert_eq!(engine.confirmation_observation(c).unwrap(), Some((103, "h103".into(), 1)));
    // Reorg + foreign spend: conflicted, and a conflicted winner is promoted through the
    // same depth-gated path.
    engine.mark_conflicted(c).unwrap();
    assert_eq!(engine.tx_state(c).unwrap(), TxState::Conflicted);
    assert_eq!(engine.record_confirmation(c, 104, "h104", 1, 6).unwrap(), TxState::Confirming);
    assert_eq!(engine.record_confirmation(c, 104, "h104", 6, 6).unwrap(), TxState::Confirmed);
    // Pre-broadcast states can never be "confirmed" by an observation.
    let q = {
        store.conn().execute(
            "INSERT INTO planned_txs (plan_id, seq, spec, state) VALUES (?1, 10, '{}', 'signed')",
            [plan_id]).unwrap();
        store.conn().last_insert_rowid()
    };
    assert!(matches!(engine.record_confirmation(q, 1, "h", 9, 1), Err(Error::IllegalTransition { .. })));
    assert_eq!(engine.tx_state(q).unwrap(), TxState::Signed);
}

/// Audit F4 / §7 note 33: a paused engine refuses every confirmation write — manual
/// confirm, depth observation, reorg, conflict flag — and leaves the row untouched.
#[test]
fn paused_engine_refuses_confirmation_writes() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000)]);
    store.conn().execute(
        "INSERT INTO plans (dial, privacy_score, notes, status) VALUES (5, 0.5, '', 'approved')", []).unwrap();
    store.conn().execute(
        "INSERT INTO planned_txs (plan_id, seq, spec, state, txid) VALUES (1, 0, '{}', 'broadcasting', 't')", []).unwrap();
    let id = store.conn().last_insert_rowid();
    let paused = Engine::with_paused(&store, true);
    assert!(matches!(paused.mark_confirmed(id), Err(Error::Paused)));
    assert!(matches!(paused.record_confirmation(id, 1, "h", 9, 1), Err(Error::Paused)));
    assert!(matches!(paused.mark_conflicted(id), Err(Error::Paused)));
    assert!(matches!(paused.record_reorg(id), Err(Error::Paused)));
    assert_eq!(paused.tx_state(id).unwrap(), TxState::Broadcasting);
    assert_eq!(paused.confirmation_observation(id).unwrap(), None);
    // Resumed: the observation lands.
    let live = Engine::with_paused(&store, false);
    assert_eq!(live.record_confirmation(id, 1, "h", 9, 1).unwrap(), TxState::Confirmed);
}

/// D55 (explicit Start): a freshly committed plan is NOT started — nothing of it is ever
/// due, expired, or broadcast, whatever the clock says; once every tx is signed, Start moves every window by `now − anchor` (gaps and order exact, each row
/// CASed on identity), stamps `started_at`, and the same windows become due; a second
/// Start is a clear `PlanAlreadyStarted`, never a second shift. A legacy plan the v11
/// migration backfilled (`started_at` set) is due exactly as before the change.
#[test]
fn unstarted_plan_is_never_due_and_start_reanchors_preserving_gaps() {
    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000), ("bb:0", 200_000), ("cc:0", 300_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(55);
    let now = 1_700_000_000u64;
    let utxos = vec![make_utxo("aa:0", 100_000), make_utxo("bb:0", 200_000), make_utxo("cc:0", 300_000)];
    let mut addrs = VecAddressSource::new((0..24).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(4).unwrap(), &fee_ctx(now), &mut rng,
    ).unwrap();
    assert_eq!(engine.plan_started_at(plan_id).unwrap(), None, "a new plan waits for Start");
    assert!(!engine.plan_started(plan_id).unwrap());
    assert!(matches!(engine.plan_started_at(999), Err(Error::PlanNotFound(999))));

    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    // Sign two of three; put every window in the PAST so the gate — not the clock — is
    // what keeps them off the wire.
    for &id in &ids[..2] {
        engine.begin_build(id).unwrap();
        engine.record_psbt_built(id, "cA").unwrap();
        let ident = engine.tx_identity(id).unwrap();
        engine.record_signed(id, "beef", &format!("t{id}"), &ident, 1_700_000_000).unwrap();
    }
    let before: Vec<(i64, i64)> = ids.iter().map(|id| store.conn().query_row(
        "SELECT not_before, not_after FROM planned_txs WHERE id=?1", [id],
        |r| Ok((r.get(0)?, r.get(1)?))).unwrap()).collect();
    let far = before.iter().map(|w| w.1).max().unwrap() as u64 + 10_000;
    assert!(engine.due_broadcasts(plan_id, far).unwrap().is_empty(), "un-started: never due");
    assert!(engine.expired_signed(plan_id, far).unwrap().is_empty(), "un-started: never expired");
    assert_eq!(engine.txs_in_state(plan_id, TxState::Signed).unwrap().len(), 2, "still held");
    // Sign the last one (Start's refusals: `the_plan_gate_answers_whether_the_plan_may_start`).
    let last = ids[2];
    engine.begin_build(last).unwrap();
    engine.record_psbt_built(last, "cA").unwrap();
    let ident_last = engine.tx_identity(last).unwrap();
    engine.record_signed(last, "beef", "tlast", &ident_last, 1_700_000_000).unwrap();
    let unchanged: Vec<(i64, i64)> = ids.iter().map(|id| store.conn().query_row(
        "SELECT not_before, not_after FROM planned_txs WHERE id=?1", [id],
        |r| Ok((r.get(0)?, r.get(1)?))).unwrap()).collect();
    assert_eq!(unchanged, before, "held windows never move before Start");

    // Start: every window moves by exactly now − anchor; gaps, lengths and order intact.
    let start_at = now + 86_400 * 3; // signed three days after planning
    let out = engine.start_plan_anchored(plan_id, start_at, now).unwrap();
    assert_eq!((out.plan_id, out.started_at, out.shifted, out.delta_secs), (plan_id, start_at, 3, 86_400 * 3));
    let after: Vec<(i64, i64)> = ids.iter().map(|id| store.conn().query_row(
        "SELECT not_before, not_after FROM planned_txs WHERE id=?1", [id],
        |r| Ok((r.get(0)?, r.get(1)?))).unwrap()).collect();
    for (b, a) in before.iter().zip(&after) {
        assert_eq!((a.0 - b.0, a.1 - b.1), (86_400 * 3, 86_400 * 3), "shifted by the same delta");
    }
    assert_eq!(out.first_opens_at, after.iter().map(|w| w.0).min().unwrap());
    assert_eq!(out.last_closes_at, after.iter().map(|w| w.1).max().unwrap());
    assert!(out.first_opens_at > start_at as i64, "the first window opens at Start + the planner's own first gap");
    assert_eq!(engine.plan_started_at(plan_id).unwrap(), Some(start_at));
    // Due now follows the re-anchored windows (nothing before the first opens; the first
    // at its open).
    assert!(engine.due_broadcasts(plan_id, out.first_opens_at as u64 - 1).unwrap().is_empty());
    let due = engine.due_broadcasts(plan_id, out.first_opens_at as u64).unwrap();
    assert_eq!(due.len(), 1, "exactly the earliest window: {due:?}");
    // A second Start is refused, and shifts nothing.
    assert!(matches!(engine.start_plan_anchored(plan_id, start_at + 999, now),
        Err(Error::PlanAlreadyStarted { started_at, .. }) if started_at == start_at));
    let again: Vec<(i64, i64)> = ids.iter().map(|id| store.conn().query_row(
        "SELECT not_before, not_after FROM planned_txs WHERE id=?1", [id],
        |r| Ok((r.get(0)?, r.get(1)?))).unwrap()).collect();
    assert_eq!(again, after);

    // A legacy (backfilled) plan: `started_at` set by the migration, windows untouched — due
    // exactly as before D55.
    store.conn().execute(
        "INSERT INTO plans (dial, privacy_score, notes, status, started_at, created_at) VALUES (5, 0.5, '', 'approved', 1700000000, 1700000000)", []).unwrap();
    let legacy = store.conn().last_insert_rowid();
    store.conn().execute(
        "INSERT INTO planned_txs (plan_id, seq, spec, state, not_before, not_after) VALUES (?1, 0, '{}', 'signed', ?2, ?3)",
        rusqlite::params![legacy, now as i64, (now + 600) as i64]).unwrap();
    let lid = store.conn().last_insert_rowid();
    store.conn().execute("INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', 'beef')", [lid]).unwrap();
    assert!(engine.plan_started(legacy).unwrap());
    assert_eq!(engine.due_broadcasts(legacy, now + 10).unwrap().len(), 1, "a backfilled plan keeps broadcasting");
    assert!(matches!(engine.start_plan_anchored(legacy, now, now), Err(Error::PlanAlreadyStarted { .. })));
}

/// D56: recording a built PSBT persists the row's input total and fee from the PSBT's own
/// input values (witness_utxo) minus its outputs — the numbers the signing device shows —
/// so no reader needs the `utxos` rows the confirm pass prunes. A rebuild re-derives them
/// from the new blob; an unparseable blob leaves them NULL ("unknown"), never 0.
#[test]
fn record_psbt_built_persists_amounts_from_the_psbt_and_nulls_them_for_an_unparseable_blob() {
    use bdk_wallet::bitcoin::psbt::Psbt;
    use bdk_wallet::bitcoin::{absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
    fn psbt_with(inputs: &[u64], outputs: &[u64]) -> String {
        let spk = ScriptBuf::from_bytes({ let mut v = vec![0x00, 0x14]; v.extend_from_slice(&[0xcd; 20]); v });
        let unsigned = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: inputs.iter().enumerate().map(|(i, _)| TxIn {
                previous_output: OutPoint { txid: bdk_wallet::bitcoin::hashes::Hash::from_byte_array([i as u8 + 1; 32]), vout: 0 },
                script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness: Witness::default(),
            }).collect(),
            output: outputs.iter().map(|v| TxOut { value: Amount::from_sat(*v), script_pubkey: spk.clone() }).collect(),
        };
        let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
        for (i, v) in inputs.iter().enumerate() {
            psbt.inputs[i].witness_utxo = Some(TxOut { value: Amount::from_sat(*v), script_pubkey: spk.clone() });
        }
        psbt.to_string()
    }
    let amounts = |store: &Store, id: i64| -> (Option<i64>, Option<i64>) {
        store.conn().query_row("SELECT input_sats, fee_sats FROM planned_txs WHERE id=?1", [id],
            |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
    };

    let (_dir, store) = test_store();
    seed_utxos(&store, &[("aa:0", 100_000), ("bb:0", 200_000)]);
    let engine = Engine::new(&store);
    let mut rng = ChaCha8Rng::seed_from_u64(11);
    let utxos = vec![make_utxo("aa:0", 100_000), make_utxo("bb:0", 200_000)];
    let mut addrs = VecAddressSource::new((0..16).map(|i| format!("bc1qdst{i}")).collect());
    let plan_id = engine::generate_and_commit(
        &engine, &utxos, &mut addrs, Dial::new(3).unwrap(), &fee_ctx(1_700_000_000), &mut rng,
    ).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    assert_eq!(amounts(&store, ids[0]), (None, None), "unknown until built");

    // A real PSBT: 100 000 in, 60 000 + 39 000 out → fee 1 000.
    engine.begin_build(ids[0]).unwrap();
    engine.record_psbt_built(ids[0], &psbt_with(&[100_000], &[60_000, 39_000])).unwrap();
    assert_eq!(amounts(&store, ids[0]), (Some(100_000), Some(1_000)));
    // The persisted numbers agree with the blob reader, and neither touched a utxo row.
    let a = store.tx_psbt_amounts(ids[0]).unwrap();
    assert_eq!((a.input_sats, a.fee_sats, a.inputs[0].amount_sats), (100_000, 1_000, 100_000));
    store.conn().execute("DELETE FROM utxos", []).unwrap();
    assert_eq!(amounts(&store, ids[0]), (Some(100_000), Some(1_000)), "independent of utxo rows");

    // A rebuild (queued again → built with a different fee) re-derives from the NEW blob.
    store.conn().execute("UPDATE planned_txs SET state='queued' WHERE id=?1", [ids[0]]).unwrap();
    engine.begin_build(ids[0]).unwrap();
    engine.record_psbt_built(ids[0], &psbt_with(&[100_000], &[60_000, 38_500])).unwrap();
    assert_eq!(amounts(&store, ids[0]), (Some(100_000), Some(1_500)));

    // A blob that is not a PSBT: unknown, not 0 — and the previous numbers are not kept
    // (they described a blob that is no longer the newest).
    engine.begin_build(ids[1]).unwrap();
    engine.record_psbt_built(ids[1], "cHNidA").unwrap();
    assert_eq!(amounts(&store, ids[1]), (None, None));
    store.conn().execute("UPDATE planned_txs SET state='queued' WHERE id=?1", [ids[0]]).unwrap();
    engine.begin_build(ids[0]).unwrap();
    engine.record_psbt_built(ids[0], "rawhex").unwrap();
    assert_eq!(amounts(&store, ids[0]), (None, None));
}

/// Every column of every row of `table`, as text — a before/after snapshot.
fn snapshot(store: &Store, table: &str) -> Vec<Vec<(String, String)>> {
    let mut stmt = store.conn().prepare(&format!("SELECT * FROM {table} ORDER BY id")).unwrap();
    let names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let n = names.len();
    stmt.query_map([], |r| {
        (0..n).map(|i| {
            let v: rusqlite::types::Value = r.get(i)?;
            Ok((names[i].clone(), format!("{v:?}")))
        }).collect::<rusqlite::Result<Vec<_>>>()
    }).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
}

/// Sign every queued send of a plan and press Start on the plan's own clock.
fn sign_and_start(engine: &Engine, plan_id: i64, ids: &[i64], now: u64) {
    for &id in ids {
        engine.begin_build(id).unwrap();
        engine.record_psbt_built(id, "cA").unwrap();
        let ident = engine.tx_identity(id).unwrap();
        engine.record_signed(id, "beef", &format!("t{id}"), &ident, 1_700_000_000).unwrap();
    }
    engine.start_plan_anchored(plan_id, now, now).unwrap();
}

/// The plan gate's change-pace answer (D126): every refusal in the order Apply checks them,
/// with the words the card and the 409 show, and the allowed case.
#[test]
fn the_plan_gate_answers_whether_the_pace_may_change() {
    let (_dir, store) = test_store();
    let (plan_id, ids) = plan_with_queued(&store, 3, 128);
    let engine = Engine::new(&store);
    let now = 1_700_000_000u64;
    let refusal = |v: Verdict<PaceRefusal>| match v {
        Verdict::Refused(r) => (r.clone(), r.to_string()),
        Verdict::Allowed => panic!("expected a refusal"),
    };

    assert!(matches!(engine.plan_gate(999), Err(Error::PlanNotFound(999))));

    // Not started: the windows are placeholders Start anchors.
    assert_eq!(refusal(engine.plan_gate(plan_id).unwrap().change_pace()), (PaceRefusal::NotStarted,
        "the migration has not been started — the pace is set on the Pace step until Start".to_string()));

    // Started with three sends waiting: any other pace is allowed, the same pace is not.
    sign_and_start(&engine, plan_id, &ids, now);
    let gate = engine.plan_gate(plan_id).unwrap();
    assert_eq!(gate.plan_id, plan_id);
    assert_eq!(gate.change_pace(), Verdict::Allowed);
    assert_eq!(gate.change_pace_to(5), Verdict::Allowed);
    assert_eq!(refusal(gate.change_pace_to(2)), (PaceRefusal::SamePace { pace: 2 },
        "the plan already runs at pace 2 — choose a different pace (the same pace is never redrawn)".to_string()));

    // A send going out right now.
    let vault = store.vault_uuid().unwrap();
    let lease = |id: i64| {
        let ident = engine.tx_identity(id).unwrap();
        assert!(engine.acquire_broadcast_lease(id, &ident, &vault, &format!("t{id}")).unwrap());
    };
    lease(ids[0]);
    assert_eq!(refusal(engine.plan_gate(plan_id).unwrap().change_pace()), (PaceRefusal::SendGoingOut,
        "a send is going out right now — try again in a minute, once it has settled".to_string()));
    assert_eq!(engine.plan_gate(plan_id).unwrap().change_pace_to(2), Verdict::Refused(PaceRefusal::SamePace { pace: 2 }),
        "the same pace is answered first");

    // Two sent, the last one going out: a send in flight is named before "nothing waiting".
    assert!(engine.release_broadcast_lease(ids[0]).unwrap());
    engine.record_broadcast(ids[0], &format!("t{}", ids[0])).unwrap();
    engine.record_broadcast(ids[1], &format!("t{}", ids[1])).unwrap();
    lease(ids[2]);
    assert_eq!(engine.plan_gate(plan_id).unwrap().change_pace(), Verdict::Refused(PaceRefusal::SendGoingOut));

    // All three sent: nothing waiting.
    assert!(engine.release_broadcast_lease(ids[2]).unwrap());
    engine.record_broadcast(ids[2], &format!("t{}", ids[2])).unwrap();
    assert_eq!(refusal(engine.plan_gate(plan_id).unwrap().change_pace()), (PaceRefusal::NothingWaiting,
        "no signed send is waiting — nothing to move".to_string()));

    // Finished (the scheduler or /plan/complete marks it): named before anything else
    // but the same pace.
    set_plan_status(&store, plan_id, "completed");
    assert_eq!(refusal(engine.plan_gate(plan_id).unwrap().change_pace()), (PaceRefusal::Finished,
        "the plan is completed".to_string()));
}

/// Fixture by SQL: a plan's status. Completion is the server's (it needs the chain), and
/// the gate tests flip it back to read the next refusal.
fn set_plan_status(store: &Store, plan_id: i64, status: &str) {
    store.conn().execute("UPDATE plans SET status = ?1 WHERE id = ?2", rusqlite::params![status, plan_id]).unwrap();
}

/// The plan gate's start answer (D55/D56): every refusal in the order Start checks them —
/// started, completed, anything unsigned (named by state), no transactions, a send going
/// out — with the words the 409 shows, and the allowed case. A refused Start writes nothing.
#[test]
fn the_plan_gate_answers_whether_the_plan_may_start() {
    let (_dir, store) = test_store();
    let (plan_id, ids) = plan_with_queued(&store, 3, 55);
    let engine = Engine::new(&store);
    let now = 1_700_000_000u64;
    // The gate's answer, and the words Start's refusal carries (Start runs the same gate).
    let refused = |plan: i64| {
        let reason = match engine.plan_gate(plan).unwrap().start() {
            Verdict::Refused(r) => r,
            Verdict::Allowed => panic!("expected a refusal"),
        };
        let untouched = (snapshot(&store, "planned_txs"), snapshot(&store, "plans"));
        let err = engine.start_plan_anchored(plan, now + 5, now).unwrap_err().to_string();
        assert_eq!((snapshot(&store, "planned_txs"), snapshot(&store, "plans")), untouched, "a refused Start wrote nothing");
        (reason, err)
    };
    let states = |v: &[(&str, i64)]| v.iter().map(|(s, n)| (s.to_string(), *n)).collect::<Vec<_>>();
    let sign = |id: i64| {
        engine.begin_build(id).unwrap();
        engine.record_psbt_built(id, "cA").unwrap();
        let ident = engine.tx_identity(id).unwrap();
        engine.record_signed(id, "beef", &format!("t{id}"), &ident, 1_700_000_000).unwrap();
    };

    // Nothing signed: every unsigned row counted, named by state.
    assert_eq!(refused(plan_id), (StartRefusal::Unsigned { states: states(&[("queued", 3)]) }, format!(
        "plan {plan_id} cannot be started: 3 transaction(s) still need a signature (3 queued) — sign every transaction, then start")));
    // One signed, one awaiting its signature, one queued.
    sign(ids[0]);
    engine.begin_build(ids[1]).unwrap();
    engine.record_psbt_built(ids[1], "cA").unwrap();
    assert_eq!(refused(plan_id), (StartRefusal::Unsigned { states: states(&[("awaiting_signature", 1), ("queued", 1)]) }, format!(
        "plan {plan_id} cannot be started: 2 transaction(s) still need a signature (1 awaiting_signature, 1 queued) — sign every transaction, then start")));

    // All signed, but a send is going out (a live broadcast lease).
    let ident = engine.tx_identity(ids[1]).unwrap();
    engine.record_signed(ids[1], "beef", "t1", &ident, 1_700_000_000).unwrap();
    sign(ids[2]);
    let vault = store.vault_uuid().unwrap();
    let ident = engine.tx_identity(ids[2]).unwrap();
    assert!(engine.acquire_broadcast_lease(ids[2], &ident, &vault, "t2").unwrap());
    assert_eq!(refused(plan_id), (StartRefusal::SendGoingOut { leases: 1 }, format!(
        "plan {plan_id} cannot be started: 1 broadcast lease(s) are live — a send is in flight; wait for the scheduler to settle")));
    assert!(engine.release_broadcast_lease(ids[2]).unwrap());

    // Completed before it was started: named before the unsigned and the lease.
    set_plan_status(&store, plan_id, "completed");
    assert_eq!(refused(plan_id), (StartRefusal::Finished, format!("plan {plan_id} cannot be started: the plan is completed")));
    set_plan_status(&store, plan_id, "approved");

    // Allowed: Start runs.
    let gate = engine.plan_gate(plan_id).unwrap();
    assert_eq!((gate.plan_id, gate.start()), (plan_id, Verdict::Allowed));
    engine.start_plan_anchored(plan_id, now + 5, now).unwrap();

    // Started: named first, with the original Start time.
    set_plan_status(&store, plan_id, "completed");
    assert_eq!(refused(plan_id), (StartRefusal::AlreadyStarted { started_at: now + 5 },
        format!("plan {plan_id} was already started at {}", now + 5)));

    // A plan with no transactions.
    let empty = engine.commit_plan(&planner::MigrationPlan { txs: vec![], tx_count: 0, total_input_sats: 0, total_fee_sats: 0,
        completion_unix: now, privacy_score: 0.5, privacy_notes: String::new() }, Dial::new(2).unwrap(), None, &[], None).unwrap();
    assert_eq!(refused(empty), (StartRefusal::NoTransactions, format!("plan {empty} cannot be started: the plan has no transactions")));

    assert!(matches!(engine.start_plan_anchored(999, now, now), Err(Error::PlanNotFound(999))));
}

/// A pace change runs the plan gate first: its refusal is the gate's reason, with the words
/// the 409 shows, and nothing is written.
#[test]
fn a_pace_change_is_refused_with_the_plan_gates_reason() {
    let (_dir, store) = test_store();
    let (plan_id, ids) = plan_with_queued(&store, 2, 129);
    let engine = Engine::new(&store);
    let now = 1_700_000_000u64;
    let draw = || {
        let sends = engine.waiting_send_ids(plan_id).unwrap();
        DrawForSends { windows: vec![(now as i64 + 10, now as i64 + 20); sends.len()], sends }
    };
    let untouched = snapshot(&store, "planned_txs");
    let err = engine.repace_plan(plan_id, now, 5, &draw(), |_| String::new()).unwrap_err();
    assert!(matches!(err, Error::PaceRefused { reason: PaceRefusal::NotStarted, .. }), "{err:?}");
    assert_eq!(err.to_string(), format!(
        "the pace of plan {plan_id} cannot be changed: the migration has not been started — the pace is set on the Pace step until Start"));
    assert_eq!(snapshot(&store, "planned_txs"), untouched);

    // The same pace reads as it always has: no "cannot be changed" prefix.
    sign_and_start(&engine, plan_id, &ids, now);
    let untouched = snapshot(&store, "planned_txs");
    let err = engine.repace_plan(plan_id, now, 2, &draw(), |_| String::new()).unwrap_err();
    assert_eq!(err.to_string(),
        "the plan already runs at pace 2 — choose a different pace (the same pace is never redrawn)");
    assert_eq!(snapshot(&store, "planned_txs"), untouched);
}

/// D126: changing the pace moves ONLY the windows of the signed sends still waiting —
/// every other column of those rows, every other row, the signed bytes and the plan stay
/// byte for byte the same — and a failed write leaves nothing behind.
#[test]
fn a_pace_change_moves_only_the_windows_of_waiting_signed_sends() {
    let (_dir, store) = test_store();
    let (plan_id, ids) = plan_with_queued(&store, 5, 126);
    let engine = Engine::new(&store);
    let now = 1_700_000_000u64;
    let draw_future = |n: usize| -> Vec<(i64, i64)> {
        (0..n).map(|i| ((now + 1_000 + 5_000 * i as u64) as i64, (now + 4_000 + 5_000 * i as u64) as i64)).collect()
    };

    // Sign all five, Start; then one goes out and one fails: three signed sends wait.
    sign_and_start(&engine, plan_id, &ids, now);
    engine.record_broadcast(ids[0], &format!("t{}", ids[0])).unwrap();
    assert!(engine.mark_failed(ids[1]).unwrap());
    let waiting = engine.waiting_send_ids(plan_id).unwrap();
    assert_eq!(waiting.len(), 3);

    let txs_before = snapshot(&store, "planned_txs");
    let psbts_before = snapshot(&store, "psbts");
    let plans_before = snapshot(&store, "plans");
    let given = |windows: Vec<(i64, i64)>| DrawForSends { sends: waiting.clone(), windows };
    let repace = |schedule: DrawForSends| engine.repace_plan(plan_id, now, 5, &schedule, |_| String::new());

    // A schedule of the wrong size, or a window that is not in the future: refused, nothing moved.
    assert!(matches!(repace(given(draw_future(2))), Err(Error::PaceNotChangeable { .. })));
    assert!(matches!(repace(given({ let mut w = draw_future(3); w[2].0 = now as i64; w })),
        Err(Error::PaceNotChangeable { .. })));
    assert!(matches!(repace(given({ let mut w = draw_future(3); w[0].1 = w[0].0; w })),
        Err(Error::PaceNotChangeable { .. })));
    assert_eq!(snapshot(&store, "planned_txs"), txs_before);

    // The real change. Where each window lands is `current_pace.rs`'s test; here: nothing
    // but the windows of the waiting sends moved.
    let out = repace(given(draw_future(3))).unwrap();
    assert_eq!(out.moved, 3);
    assert_eq!(out.first_opens_at, (now + 1_000) as i64);
    assert_eq!(out.last_opens_at, (now + 11_000) as i64);
    assert_eq!(out.last_closes_at, (now + 14_000) as i64);
    let txs_after = snapshot(&store, "planned_txs");
    for (before, after) in txs_before.iter().zip(&txs_after) {
        let id: i64 = before.iter().find(|(k, _)| k == "id").unwrap().1.trim_start_matches("Integer(").trim_end_matches(')').parse().unwrap();
        for ((k, b), (_, a)) in before.iter().zip(after) {
            let may_move = waiting.contains(&id) && matches!(k.as_str(), "not_before" | "not_after" | "updated_at");
            if !may_move {
                assert_eq!(b, a, "row {id} column {k} must not change");
            }
        }
    }
    assert_eq!(snapshot(&store, "psbts"), psbts_before, "the signed bytes are untouched");
    assert_eq!(snapshot(&store, "plans"), plans_before, "the plan row (its dial on record) is untouched");
    assert_eq!(engine.txs_in_state(plan_id, TxState::Signed).unwrap().len(), 3, "states untouched");

    // The new schedule is what the scheduler reads: nothing due before the first new window,
    // the first one due once it opens.
    assert!(engine.due_broadcasts(plan_id, now + 999).unwrap().is_empty());
    assert_eq!(engine.due_broadcasts(plan_id, now + 1_001).unwrap().len(), 1);
}
