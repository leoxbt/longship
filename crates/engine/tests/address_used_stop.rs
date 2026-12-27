//! D124: a send stopped because a new address it pays was already used. The stop binds to
//! the row's id, identity and txid (not due, not re-anchored, not expired: `waiting_sends.rs`);
//! Send anyway releases it with a fresh window (no whole-plan re-anchor); Don't send fails
//! it, never exposed.

use engine::{Engine, SendAnyway, Signer, SignedTx, TxState};
use planner::{Dial, FeeContext, InputUtxo, ScriptType, VecAddressSource};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use store::Store;

struct StubSigner;
impl Signer for StubSigner {
    fn sign(&mut self, planned_tx_id: i64, _psbt: &str) -> engine::Result<SignedTx> {
        Ok(SignedTx { planned_tx_id, txid: format!("stubtxid{planned_tx_id}"), raw_hex: "deadbeef".into() })
    }
}

const NOW: u64 = 1_700_000_000;

/// A started plan of `n` signed rows, every window open now.
fn started_plan(n: usize) -> (tempfile::TempDir, Store, i64, Vec<i64>) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    store.conn().execute(
        "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')", []).unwrap();
    let outpoints: Vec<String> = (0..n).map(|i| format!("op{i}:0")).collect();
    for op in &outpoints {
        store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES (?1, 1, 'addr', 'wpkh', 150000, 10)", [op]).unwrap();
    }
    let engine = Engine::new(&store);
    let utxos: Vec<InputUtxo> = outpoints.iter()
        .map(|o| InputUtxo { address: None, outpoint: o.clone(), amount_sats: 150_000, script_type: ScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() })
        .collect();
    let mut addrs = VecAddressSource::new((0..(n * 8)).map(|i| format!("bc1qdst{i}")).collect());
    let mut rng = ChaCha8Rng::seed_from_u64(7);
    let plan_id = engine::generate_and_commit(&engine, &utxos, &mut addrs, Dial::new(2).unwrap(),
        &FeeContext { market_sat_per_vb: 5.0, now_unix: NOW }, &mut rng).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    for (i, &id) in ids.iter().enumerate() {
        engine.begin_build(id).unwrap();
        engine.record_psbt_built(id, &format!("psbt{i}")).unwrap();
    }
    engine.sign_ready_batch(plan_id, &mut StubSigner, 1_700_000_000).unwrap();
    engine.start_plan_anchored(plan_id, NOW, NOW).unwrap();
    for (i, &id) in ids.iter().enumerate() {
        store.conn().execute("UPDATE planned_txs SET not_before=?1, not_after=?2 WHERE id=?3",
            rusqlite::params![NOW as i64 - 10 * (ids.len() - i) as i64, NOW as i64 + 3600, id]).unwrap();
    }
    (dir, store, plan_id, ids)
}

fn identity(store: &Store, id: i64) -> String {
    Engine::new(store).tx_identity(id).unwrap()
}

/// What a stop records. (That a stopped row is not due, not waiting and never late is in
/// the waiting-sends rules, `tests/waiting_sends.rs`.)
#[test]
fn a_stop_records_its_row_the_used_addresses_and_when() {
    let (_d, store, _plan_id, ids) = started_plan(3);
    let engine = Engine::new(&store);
    let first = ids[0];
    let addrs = vec!["bc1qreused".to_string()];
    assert!(engine.stop_for_address_used(first, &identity(&store, first), &format!("stubtxid{first}"), &addrs, NOW).unwrap());
    let stops = engine.address_used_stops().unwrap();
    assert_eq!(stops.len(), 1);
    assert_eq!((stops[0].id, stops[0].addresses.clone(), stops[0].found_at), (first, addrs, NOW));
}

#[test]
fn a_stop_binds_only_its_own_row_identity_and_txid() {
    let (_d, store, plan_id, ids) = started_plan(2);
    let engine = Engine::new(&store);
    let id = ids[0];
    // Wrong identity or wrong txid: nothing is written.
    assert!(!engine.stop_for_address_used(id, "not-its-identity", &format!("stubtxid{id}"), &[], NOW).unwrap());
    assert!(!engine.stop_for_address_used(id, &identity(&store, id), "another-txid", &[], NOW).unwrap());
    // A row a server refused once (its bytes left, then it went back to `signed` for a
    // re-send) is checked and stopped like any other; a leased one (a send in flight) never.
    store.conn().execute("UPDATE planned_txs SET exposed_at=?1 WHERE id=?2", rusqlite::params![NOW as i64, ids[1]]).unwrap();
    store.conn().execute("INSERT INTO broadcast_leases (planned_tx_id, identity, vault_uuid, txid, created_at) VALUES (?1, ?2, 'v', ?3, ?4)",
        rusqlite::params![ids[1], identity(&store, ids[1]), format!("stubtxid{}", ids[1]), NOW as i64]).unwrap();
    assert!(!engine.stop_for_address_used(ids[1], &identity(&store, ids[1]), &format!("stubtxid{}", ids[1]), &[], NOW).unwrap(), "leased: never");
    store.conn().execute("DELETE FROM broadcast_leases", []).unwrap();
    assert!(engine.stop_for_address_used(ids[1], &identity(&store, ids[1]), &format!("stubtxid{}", ids[1]), &[], NOW).unwrap(), "refused once, re-sent: checked too");
    store.conn().execute("DELETE FROM settings WHERE key LIKE 'send_stop.%'", []).unwrap();
    // Written, then the row is rebuilt under a new txid: the record binds nothing any more.
    assert!(engine.stop_for_address_used(id, &identity(&store, id), &format!("stubtxid{id}"), &[], NOW).unwrap());
    assert_eq!(engine.address_used_stopped_ids().unwrap().len(), 1);
    store.conn().execute("UPDATE planned_txs SET txid='rebuilt' WHERE id=?1", [id]).unwrap();
    assert!(engine.address_used_stops().unwrap().is_empty());
    assert!(engine.due_broadcasts(plan_id, NOW).unwrap().iter().any(|(i, _)| *i == id), "a rebuilt row is due again (and checked again)");
}

#[test]
fn send_anyway_gives_a_fresh_window_and_moves_nothing_else() {
    let (_d, store, plan_id, ids) = started_plan(3);
    let engine = Engine::new(&store);
    let id = ids[0];
    let ident = identity(&store, id);
    let txid = format!("stubtxid{id}");
    assert!(engine.stop_for_address_used(id, &ident, &txid, &["bc1qreused".into()], NOW).unwrap());
    // Held for a day: its window lapsed long ago.
    let later = NOW + 86_400;
    let others_before: Vec<(i64, i64)> = ids[1..].iter().map(|&i| store.conn().query_row(
        "SELECT not_before, not_after FROM planned_txs WHERE id=?1", [i], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()).collect();
    let (nb, na): (i64, i64) = store.conn().query_row(
        "SELECT not_before, not_after FROM planned_txs WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    let out = engine.send_anyway(id, later).unwrap().expect("a binding stop");
    assert_eq!(out, SendAnyway::WindowMoved { not_before: later as i64, not_after: na + (later as i64 - nb) });
    assert!(engine.send_anyway_chosen(id, &ident, &txid).unwrap());
    assert!(!engine.send_anyway_chosen(id, &ident, "other").unwrap(), "bound to the txid");
    assert!(engine.address_used_stops().unwrap().is_empty());
    let others_after: Vec<(i64, i64)> = ids[1..].iter().map(|&i| store.conn().query_row(
        "SELECT not_before, not_after FROM planned_txs WHERE id=?1", [i], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()).collect();
    assert_eq!(others_before, others_after, "no other window moved");
    assert!(engine.due_broadcasts(plan_id, later).unwrap().iter().any(|(i, _)| *i == id), "due at once");
    assert!(engine.send_anyway(id, later).unwrap().is_none(), "nothing left to release");
    let _ = plan_id;
}

#[test]
fn dont_send_fails_the_row_never_exposed() {
    let (_d, store, _plan_id, ids) = started_plan(2);
    let engine = Engine::new(&store);
    let id = ids[1];
    assert!(!engine.dont_send(id).unwrap(), "only a stopped row");
    assert!(engine.stop_for_address_used(id, &identity(&store, id), &format!("stubtxid{id}"), &[], NOW).unwrap());
    assert!(engine.dont_send(id).unwrap());
    assert_eq!(engine.tx_state(id).unwrap(), TxState::Failed);
    let exposed: Option<i64> = store.conn().query_row("SELECT exposed_at FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
    assert!(exposed.is_none());
    assert!(engine.address_used_stops().unwrap().is_empty());
    assert_eq!(engine.tx_state(ids[0]).unwrap(), TxState::Signed, "the other row is untouched");
}
