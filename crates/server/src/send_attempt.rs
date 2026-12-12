//! The send attempt: one try at handing a signed transaction to the network, ending in one
//! result — sent, already there, node not ready yet, refused, or unknown.
//!
//! Every send site goes through [`send_attempt`]: the due send, the interrupted send (a
//! stale lease) and the re-send of an evicted transaction. Behind it sit, in this order, the
//! pace gate and exposure marker ([`mark_before_send`], M1/M4), the handed-to note (D112),
//! the hand-over itself and — after a refusal — the "already on the network" check and the
//! node-warming-up hold (D122/D123). The sites keep only their own bookkeeping: leases,
//! strikes, re-send counts and every line of the activity log. Nothing here writes an event.

use std::sync::Arc;

use bdk_wallet::bitcoin::Transaction;
use engine::Engine;

use crate::broadcast_port::BroadcastPort;
use crate::scheduler::{node_not_ready, SendRoute, NODE_NOT_READY_HOLD_SECS};
use crate::state::AppState;

/// The world a send belongs to: the vault and lifecycle generation its pass started in,
/// and the pass's clock.
pub(crate) struct SendContext<'a> {
    pub state: &'a Arc<AppState>,
    pub vault_uuid: &'a str,
    pub generation: u64,
    pub now: u64,
}

/// What a send attempt does when the server refuses the transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AfterRefusal {
    /// Ask whether the network holds it anyway (a refusal of a transaction it already has
    /// is not a failure), and hold a refusal from the node that only says it is not ready
    /// yet (D122/D123). The due send and the interrupted send.
    CheckAndHold,
    /// Take the refusal as it is. The re-send of an evicted transaction: it has just looked
    /// at the mempool itself, and its refusals count toward the stuck report (D116).
    TakeAsRefused,
}

/// The result of one send attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SendResult {
    /// The server took the transaction.
    Sent,
    /// The server refused it, but the network already holds it: as good as sent.
    AlreadyKnown,
    /// The node behind the server is not ready yet and refused it (the error text). Held:
    /// no strike, due again — on the node route only, for at most
    /// [`NODE_NOT_READY_HOLD_SECS`] per spell of refusals. Any other answer to a leased
    /// send ends the spell (D134).
    NotReady(String),
    /// The server refused it and the network does not hold it (the error text).
    Refused(String),
    /// The send errored and the server could not be asked whether it holds the
    /// transaction: the outcome is unknown.
    Unknown { send_error: String, check_error: String },
}

/// One send attempt of `tx` over `conn`, a connection to `route`'s server. `lease` is the
/// row the send is bound to (`(id, identity)`: its exposure marker is stamped before the
/// bytes leave, and the warm-up hold counts against it); `None` for a re-send of a
/// transaction already out. `Ok(None)` = the pace gate said no (paused, the vault or its
/// lifecycle moved on, or the row moved on): nothing was handed over and no clock moved.
pub(crate) fn send_attempt(
    cx: &SendContext<'_>,
    route: &SendRoute,
    conn: &dyn BroadcastPort,
    tx: &Transaction,
    lease: Option<(i64, &str)>,
    after: AfterRefusal,
) -> Result<Option<SendResult>, String> {
    if !mark_before_send(cx.state, cx.vault_uuid, cx.generation, cx.now, lease)? {
        return Ok(None);
    }
    note_handed_to(cx.state, route);
    let result = hand_over(cx, route, conn, tx, lease, after);
    // D134: a warm-up spell lasts only while every answer is "not ready". Any other answer
    // ends it, so the next warm-up — however much later — starts its own 12 hours.
    if let Some((id, _)) = lease {
        if !matches!(result, SendResult::NotReady(_)) {
            cx.state.clear_node_not_ready(id);
        }
    }
    Ok(Some(result))
}

/// The hand-over and, after a refusal, the second look and the warm-up hold.
fn hand_over(
    cx: &SendContext<'_>,
    route: &SendRoute,
    conn: &dyn BroadcastPort,
    tx: &Transaction,
    lease: Option<(i64, &str)>,
    after: AfterRefusal,
) -> SendResult {
    let e = match conn.broadcast(tx) {
        Ok(_) => return SendResult::Sent,
        Err(e) => e.to_string(),
    };
    if after == AfterRefusal::TakeAsRefused {
        return SendResult::Refused(e);
    }
    // Already known on the server (e.g. a re-send after a crash between send and
    // state-write)? Verify by presence, not error-text matching (§7 note 58).
    match conn.known(tx) {
        Ok(true) => SendResult::AlreadyKnown,
        // D122: the node behind the server is not ready yet. Only on the NODE route (a pool
        // server's refusal has shown the transaction to one more public server, so there it
        // strikes as before), and bounded by time per transaction.
        Ok(false) if route.pool.is_none() && node_not_ready(&e)
            && lease.is_some_and(|(id, _)| cx.state.note_node_not_ready(id, cx.now) <= NODE_NOT_READY_HOLD_SECS) => {
            SendResult::NotReady(e)
        }
        Ok(false) => SendResult::Refused(e),
        // The existence check itself failed: the tx may already be out there (§7 note 26).
        Err(check) => SendResult::Unknown { send_error: e, check_error: check.to_string() },
    }
}

/// The write every send makes RIGHT BEFORE handing bytes to the network, under a short lock
/// bound to the vault the pass started in: the row's durable exposure marker (M1 —
/// `exposed_at`, CASed on identity + `signed`; a `broadcasting` re-send already carries it)
/// and the pace clock (M4 — process-wide and persisted per vault). `Ok(false)` = the vault
/// changed or the row moved on: the caller must NOT send. Nothing here touches the network.
fn mark_before_send(
    state: &Arc<AppState>,
    vault_uuid: &str,
    generation: u64,
    now: u64,
    row: Option<(i64, &str)>,
) -> Result<bool, String> {
    let store = state.store_guard().map_err(|e| e.message)?;
    if store.vault_uuid().map_err(|e| e.to_string())? != vault_uuid {
        tracing::error!("send aborted: the open vault changed before the network phase");
        return Ok(false);
    }
    // The generation covers what the UUID does not: a lock-and-reopen of the SAME vault,
    // or a transport/settings change — the connection in hand is from before it (F02).
    if state.generation() != generation {
        tracing::error!("send aborted: the vault lifecycle moved on before the network phase");
        return Ok(false);
    }
    // The LIVE pause flag, under the store lock, at the admission boundary: a Pause the
    // user was told succeeded is honoured even when it landed during this pass's slow
    // phases (F04). Normal, stale-lease and re-broadcast sends all pass through here.
    if state.is_paused() {
        tracing::warn!("send aborted: engine paused before the network phase");
        return Ok(false);
    }
    if let Some((id, identity)) = row {
        let engine = Engine::new(&store);
        if !engine.mark_exposed(id, identity, now).map_err(|e| e.to_string())? {
            tracing::warn!(tx = id, "send aborted: the row moved on before the network phase (lease no longer binds)");
            return Ok(false);
        }
    }
    let _ = store.set_setting(crate::state::setting_keys::LAST_BROADCAST_AT, &now.to_string());
    state.record_broadcast_attempt(now);
    Ok(true)
}

/// A transaction is about to be handed to this route's server: for a pool send, that makes
/// it the previous send's server for the next order (D112).
fn note_handed_to(state: &AppState, route: &SendRoute) {
    if route.pool.is_some() {
        state.record_broadcast_server(&route.url);
    }
}

#[cfg(test)]
mod tests {
    use super::{send_attempt, AfterRefusal, SendContext, SendResult};
    use crate::pretend_network::{PretendNetwork, MIN_FEE_NOT_MET};
    use crate::scheduler::{SendRoute, NODE_NOT_READY_HOLD_SECS};
    use bdk_wallet::bitcoin::Transaction;
    use engine::Engine;
    use std::sync::Arc;

    const NODE: &str = "tcp://127.0.0.1:50001";
    const POOL: &str = "tcp://127.0.0.1:50002";
    const NOW: u64 = 1_900_000_000;

    struct Rig {
        _dir: tempfile::TempDir,
        state: Arc<crate::state::AppState>,
        net: PretendNetwork,
        vault: String,
        /// The leased row: (id, identity).
        row: (i64, String),
        tx: Transaction,
    }

    impl Rig {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let state = Arc::new(crate::state::AppState::new(
                store::Store::open(&dir.path().join("s.db"), "pw").unwrap(),
                crate::state::Network::Signet, "tok".into(),
                crate::state::ChainSettings { electrum_url: Some(NODE.into()), tor_enabled: Some(false), ..Default::default() },
            ));
            let net = PretendNetwork::new();
            state.use_pretend_network(net.clone());
            let tx = tiny_tx();
            let (vault, row) = {
                let s = state.store_guard().unwrap();
                // One signed send of a started plan (setup only).
                s.conn().execute("INSERT INTO plans (dial, privacy_score, notes, status, started_at) VALUES (5, 0.5, '', 'approved', 1)", []).unwrap();
                s.conn().execute(
                    "INSERT INTO planned_txs (plan_id, seq, spec, state, not_before, not_after) VALUES (1, 0, '{}', 'signed', 1, 9999999999)",
                    []).unwrap();
                let id = s.conn().last_insert_rowid();
                let e = Engine::new(&s);
                let identity = e.tx_identity(id).unwrap();
                let vault = s.vault_uuid().unwrap();
                assert!(e.acquire_broadcast_lease(id, &identity, &vault, &tx.compute_txid().to_string()).unwrap());
                (vault, (id, identity))
            };
            Rig { _dir: dir, state, net, vault, row, tx }
        }

        fn attempt(&self, url: &str, pool: bool, lease: bool, after: AfterRefusal) -> Option<SendResult> {
            self.attempt_at(NOW, url, pool, lease, after)
        }

        fn attempt_at(&self, now: u64, url: &str, pool: bool, lease: bool, after: AfterRefusal) -> Option<SendResult> {
            let cx = SendContext { state: &self.state, vault_uuid: &self.vault, generation: self.state.generation(), now };
            let route = SendRoute { url: url.into(), server: chain::server_label(url), pool: pool.then_some(2), ..Default::default() };
            let conn = self.net.dial(url).unwrap();
            let lease = lease.then_some((self.row.0, self.row.1.as_str()));
            send_attempt(&cx, &route, &conn, &self.tx, lease, after).unwrap()
        }

        fn due_send(&self) -> Option<SendResult> {
            self.due_send_at(NOW)
        }

        fn due_send_at(&self, now: u64) -> Option<SendResult> {
            self.attempt_at(now, NODE, false, true, AfterRefusal::CheckAndHold)
        }

        /// The node is warming up and refuses the due send at `now`: is it held?
        fn warm_up_holds_at(&self, now: u64) -> bool {
            self.net.warming_up(true);
            matches!(self.due_send_at(now), Some(SendResult::NotReady(_)))
        }

        fn txid(&self) -> String {
            self.tx.compute_txid().to_string()
        }

        /// Does the row carry the exposure marker (its bytes may be out there)?
        fn exposed(&self) -> bool {
            let s = self.state.store_guard().unwrap();
            Engine::new(&s).exposed_unsettled(1).unwrap().iter().any(|(id, _)| *id == self.row.0)
        }
    }

    fn tiny_tx() -> Transaction {
        use bdk_wallet::bitcoin::{absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness, WPubkeyHash};
        use bdk_wallet::bitcoin::hashes::Hash;
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(bdk_wallet::bitcoin::Txid::from_byte_array([7; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::default(),
            }],
            output: vec![TxOut { value: Amount::from_sat(90_000), script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([7; 20])) }],
        }
    }

    #[test]
    fn a_send_the_server_takes_is_sent_exposed_and_ticks_the_pace_clock() {
        let rig = Rig::new();
        assert_eq!(rig.due_send(), Some(SendResult::Sent));
        assert_eq!(rig.net.sent(), vec![rig.txid()]);
        assert!(rig.exposed(), "the exposure marker lands before the bytes leave");
        assert_eq!(rig.state.last_broadcast_at(), Some(NOW));
    }

    #[test]
    fn a_refusal_of_a_transaction_the_network_already_holds_is_already_known() {
        let rig = Rig::new();
        rig.net.refuse_but_take(true);
        assert_eq!(rig.due_send(), Some(SendResult::AlreadyKnown));
        assert!(rig.net.holds(&rig.txid()));
        // Someone else already put it in the mempool, and this server refuses it.
        let rig = Rig::new();
        rig.net.hold(&rig.txid());
        rig.net.refuse(Some("txn-already-known"));
        assert_eq!(rig.due_send(), Some(SendResult::AlreadyKnown));
    }

    #[test]
    fn a_refusal_the_network_confirms_is_refused_with_the_server_text() {
        let rig = Rig::new();
        rig.net.refuse_next(MIN_FEE_NOT_MET);
        match rig.due_send() {
            Some(SendResult::Refused(e)) => assert!(e.contains(MIN_FEE_NOT_MET), "{e}"),
            other => panic!("{other:?}"),
        }
        assert!(rig.net.sent().is_empty());
        assert!(rig.exposed(), "the bytes were handed over: the marker stays");
        assert_eq!(rig.state.last_broadcast_at(), Some(NOW), "a refused attempt still ticks the pace clock");
    }

    #[test]
    fn a_refusal_the_server_cannot_be_asked_about_is_unknown() {
        let rig = Rig::new();
        rig.net.refuse(Some(MIN_FEE_NOT_MET));
        rig.net.lookups_fail(true);
        match rig.due_send() {
            Some(SendResult::Unknown { send_error, check_error }) => {
                assert!(send_error.contains(MIN_FEE_NOT_MET), "{send_error}");
                assert!(check_error.contains("hung up"), "{check_error}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// The re-send of an evicted transaction already looked at the mempool: its refusal is
    /// taken as it is — no second look, no hold, even from a warming node.
    #[test]
    fn the_re_send_option_takes_a_refusal_as_it_is() {
        let rig = Rig::new();
        rig.net.refuse(Some(MIN_FEE_NOT_MET));
        rig.net.lookups_fail(true);
        assert!(matches!(rig.attempt(NODE, false, false, AfterRefusal::TakeAsRefused), Some(SendResult::Refused(_))));
        rig.net.warming_up(true);
        assert!(matches!(rig.attempt(NODE, false, false, AfterRefusal::TakeAsRefused), Some(SendResult::Refused(_))));
        assert!(!rig.exposed(), "no lease: no row is marked");
        assert_eq!(rig.state.node_not_ready_count(rig.row.0), 0, "no hold counted");
    }

    /// D122/D123: a warming node's refusal is held (no strike) on the node route, for up to
    /// 12 hours from the first refusal of the spell; a pool server's refusal is not.
    #[test]
    fn a_warming_node_holds_the_send_for_twelve_hours_and_a_pool_server_does_not() {
        let rig = Rig::new();
        rig.net.warming_up(true);
        assert!(matches!(rig.due_send(), Some(SendResult::NotReady(e)) if e.contains("Loading block index")));
        assert!(matches!(rig.attempt(POOL, true, true, AfterRefusal::CheckAndHold), Some(SendResult::Refused(_))));
        // Bounded by time, not by a count: 11 h 50 min into a spell of 72 refusals, still held.
        rig.state.clear_node_not_ready(rig.row.0);
        rig.state.note_node_not_ready(rig.row.0, NOW - NODE_NOT_READY_HOLD_SECS + 600);
        for _ in 0..70 {
            rig.state.note_node_not_ready(rig.row.0, NOW);
        }
        assert!(matches!(rig.due_send(), Some(SendResult::NotReady(_))));
        // The spell began more than 12 hours ago: the next refusal is refused, not held.
        rig.state.clear_node_not_ready(rig.row.0);
        rig.state.note_node_not_ready(rig.row.0, NOW - NODE_NOT_READY_HOLD_SECS - 1);
        assert!(matches!(rig.due_send(), Some(SendResult::Refused(_))));
    }

    /// D134: a warm-up spell ends with the first answer that is not "not ready". A fee
    /// refusal (struck once) closes it; a warm-up five days later is a new spell and held.
    #[test]
    fn a_warm_up_after_another_refusal_is_a_new_spell_and_held() {
        const DAY: u64 = 86_400;
        let rig = Rig::new();
        assert!(rig.warm_up_holds_at(NOW));
        rig.net.warming_up(false);
        rig.net.refuse_next(MIN_FEE_NOT_MET);
        assert!(matches!(rig.due_send_at(NOW + 600), Some(SendResult::Refused(e)) if e.contains(MIN_FEE_NOT_MET)));
        assert!(rig.warm_up_holds_at(NOW + 5 * DAY), "a new warm-up costs only a delay");
        assert_eq!(rig.state.node_not_ready_count(rig.row.0), 1, "counted from the new spell's first refusal");
    }

    /// One unbroken warm-up longer than the limit is still refused, as before (D123).
    #[test]
    fn one_warm_up_longer_than_the_limit_is_refused() {
        let rig = Rig::new();
        assert!(rig.warm_up_holds_at(NOW));
        assert!(rig.warm_up_holds_at(NOW + 12 * 3600));
        assert!(matches!(rig.due_send_at(NOW + 12 * 3600 + 1), Some(SendResult::Refused(e)) if e.contains("Loading block index")));
    }

    /// Every answer other than "not ready" ends the spell: sent, already on the network,
    /// refused (a pool server's warm-up refusal too) and unknown. Each one is followed,
    /// five days on, by a warm-up that is held.
    #[test]
    fn every_other_answer_ends_the_warm_up_spell() {
        const LATER: u64 = 5 * 86_400;
        type End = fn(&Rig, u64) -> Option<SendResult>;
        let ends: [(&str, End); 5] = [
            ("sent", |rig, now| { rig.net.refuse(None); let r = rig.due_send_at(now); rig.net.evict_all(); r }),
            ("already known", |rig, now| { rig.net.refuse(None); rig.net.refuse_but_take(true); let r = rig.due_send_at(now);
                rig.net.refuse_but_take(false); rig.net.evict_all(); r }),
            ("refused", |rig, now| { rig.net.refuse(Some(MIN_FEE_NOT_MET)); rig.due_send_at(now) }),
            ("refused by a warming pool server", |rig, now| rig.attempt_at(now, POOL, true, true, AfterRefusal::CheckAndHold)),
            ("unknown", |rig, now| { rig.net.refuse(Some(MIN_FEE_NOT_MET)); rig.net.lookups_fail(true); let r = rig.due_send_at(now);
                rig.net.lookups_fail(false); r }),
        ];
        for (what, end) in ends {
            let rig = Rig::new();
            assert!(rig.warm_up_holds_at(NOW), "{what}");
            let answer = end(&rig, NOW + 600);
            assert!(!matches!(answer, None | Some(SendResult::NotReady(_))), "{what}: {answer:?}");
            assert!(rig.warm_up_holds_at(NOW + LATER), "{what}: the next warm-up is a new spell");
        }
    }

    /// D112: a pool send makes its server the previous send's server for the next order.
    #[test]
    fn a_pool_send_is_noted_as_handed_to_its_server() {
        let rig = Rig::new();
        assert_eq!(rig.attempt(POOL, true, true, AfterRefusal::CheckAndHold), Some(SendResult::Sent));
        assert_eq!(rig.state.last_broadcast_server().as_deref(), Some(POOL));
    }

    /// The pace gate: a paused engine, a lease that no longer binds the row, another vault or
    /// a lifecycle that moved on hands nothing over and moves no clock.
    #[test]
    fn the_pace_gate_holds_a_paused_send_a_row_that_moved_on_and_a_changed_vault() {
        let rig = Rig::new();
        rig.state.set_paused(true);
        assert_eq!(rig.due_send(), None);
        rig.state.set_paused(false);
        let cx = SendContext { state: &rig.state, vault_uuid: &rig.vault, generation: rig.state.generation(), now: NOW };
        let route = SendRoute { url: NODE.into(), server: chain::server_label(NODE), ..Default::default() };
        let conn = rig.net.dial(NODE).unwrap();
        let moved_on = send_attempt(&cx, &route, &conn, &rig.tx, Some((rig.row.0, "another-identity")), AfterRefusal::CheckAndHold).unwrap();
        assert_eq!(moved_on, None);
        let other_vault = SendContext { vault_uuid: "another-vault", ..cx };
        assert_eq!(send_attempt(&other_vault, &route, &conn, &rig.tx, None, AfterRefusal::CheckAndHold).unwrap(), None);
        let lifecycle_moved_on = SendContext { generation: cx.generation + 1, ..other_vault };
        let lifecycle_moved_on = SendContext { vault_uuid: &rig.vault, ..lifecycle_moved_on };
        assert_eq!(send_attempt(&lifecycle_moved_on, &route, &conn, &rig.tx, None, AfterRefusal::CheckAndHold).unwrap(), None);
        assert!(rig.net.sent().is_empty() && !rig.exposed());
        assert_eq!(rig.state.last_broadcast_at(), None);
    }
}
