//! D124 (decision #23) — the last check before a planned transaction is sent from the queue:
//! has any address it pays already got a transaction from outside this vault's plans?
//!
//! The plan only ever draws addresses with no history (audit N2), but a signed transaction
//! can wait days for its window. Meanwhile the destination wallet's own software (Sparrow,
//! Trezor Suite) can hand out one of those still-empty addresses as a receive address, and a
//! payment to it would turn this send into address reuse — linking this coin to that payment
//! on-chain. So right before the scheduler would lease the next transaction, it asks the read
//! connection (the user's own node on StartOS) for the history of every address the
//! transaction pays. A history entry that is this transaction itself, any transaction this
//! vault planned, or a competing version of this transaction (it spends one of the same
//! inputs) is ours; anything else is reuse, and the transaction is **stopped** — the engine's
//! [`engine::Engine::stop_for_address_used`]: nothing sent, no failed attempt, the other
//! transactions keep their schedule, and the user decides (Send anyway / Don't send).
//!
//! **Only the user's own node is asked** — the read connection when it is `Local` (the
//! StartOS same-box electrs, `--electrum-local`, whose host is proven private-range) or
//! regtest. After planning, a public server never hears a destination address again
//! (privacy C-1 fix (b)); asking one right before the send would tell it which addresses are
//! about to be paid. With someone else's server as the read connection the check is skipped
//! — the plan's addresses were checked when it was made — and Activity says so once per plan.
//!
//! Checked: every send from the queue — a transaction's first send, and a re-send after a
//! server refused it or after a retry (its bytes went out once, but if they never reached a
//! mempool the re-send is what would pay the reused address) — and (D132) a send a crash
//! interrupted, whose stale lease the pass resolves: if the network does not know it, a reuse
//! found here stops it instead of the send (the pass writes that stop once the network has
//! answered; one the network has is recorded as sent). Not checked: a send in flight (leased,
//! not stale), a transaction that left the mempool and is re-broadcast (it was on the network
//! already; a separate path), and one the user chose to Send anyway. History that is the
//! transaction itself is always ours.
//!
//! If the check cannot run — the read connection does not answer, or its node is still
//! catching up after a restart and cannot vouch for recent payments — nothing is sent that
//! beat (no lease, no strike), one line goes into the trail when it starts and one when it
//! ends, and the next beat asks again.
//!
//! It runs before the Tor identity rotation and the broadcast connection (scheduler step 0a,
//! ahead of 0b–0e) and before any lease. That keeps D60 intact — the check's connection goes
//! only to the user's own node, directly, never through Tor, so the broadcast connection is
//! still the first Tor connection after the rotation — and a pass it holds or stops rotates
//! nothing and dials no broadcast server.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bdk_wallet::bitcoin::{Address, OutPoint, ScriptBuf, Transaction};
use engine::Engine;

use crate::scheduler::{human_duration, redact_for_log};
use crate::state::AppState;

/// What the check decided for this pass.
#[derive(Debug)]
pub(crate) enum Verdict {
    /// `sends`: the `(planned_tx_id, txid)` pairs this pass may lease or, for an interrupted
    /// send, send under its lease. Everything due and not in the set waits for a later pass
    /// (it was stopped, or not reached within the pass's limit); an interrupted send not in it
    /// is not sent. `interrupted_reused`: the interrupted sends that would reuse an address, with
    /// those addresses — not stopped yet (they are leased): the pass stops each one the
    /// network turns out not to know ([`record_stop`]).
    Cleared {
        sends: HashSet<(i64, String)>,
        interrupted_reused: HashMap<(i64, String), Vec<String>>,
    },
    /// Nothing may be sent this pass; the text says why (the pass's circuit note).
    Hold(String),
    /// The check could not run (the read node does not answer, or is still catching up):
    /// nothing may be sent this pass, as for [`Verdict::Hold`]. D132: the pass still asks the
    /// network about its interrupted sends, because one the network has is recorded as sent
    /// whatever the read node says.
    Unavailable(String),
}

struct Candidate {
    id: i64,
    /// A send a crash interrupted (a stale lease), not a due row: it does not count against
    /// the pass's limit, and its stop is left to the pass.
    interrupted: bool,
    identity: String,
    txid: String,
    /// Each output's script and its address (the script's hex when it has none).
    outputs: Vec<(ScriptBuf, String)>,
    inputs: HashSet<OutPoint>,
}

/// The `(planned_tx_id, txid)` pairs this pass may send, the due ones counted against the
/// pass's limit. An interrupted send never counts: it is always checked (D132).
struct ClearedSends {
    set: HashSet<(i64, String)>,
    due: usize,
    want: usize,
}

impl ClearedSends {
    fn new(limit: Option<usize>) -> Self {
        ClearedSends { set: HashSet::new(), due: 0, want: limit.unwrap_or(usize::MAX) }
    }

    /// Is there room for one more? Always for an interrupted send.
    fn has_room(&self, interrupted: bool) -> bool {
        interrupted || self.due < self.want
    }

    fn clear(&mut self, id: i64, txid: String, interrupted: bool) {
        if !interrupted {
            self.due += 1;
        }
        self.set.insert((id, txid));
    }
}

/// A row's identity nonce and its signed transaction.
type Signed = (String, Transaction);

enum Entry {
    /// Cleared without asking: the user chose Send anyway (or bytes the pass will strike).
    /// The flag: an interrupted send.
    Free(i64, String, bool),
    Check(Candidate),
}

/// Whether the check runs for the current read connection, and why — the same rule the
/// scheduler applies, for the status the page shows (`/engine/status`, `address_check`).
pub(crate) fn mode(state: &AppState) -> (bool, &'static str) {
    match state.chain_backend() {
        Ok(chain::ChainBackend::Local { .. }) => (true, "asks this box's own node before each send"),
        Ok(chain::ChainBackend::Regtest { .. }) => (true, "asks the regtest node before each send"),
        Ok(_) => (false, "off: the read connection is not your own node, and a public server is never told which addresses are about to be paid"),
        Err(_) => (false, "off: the read connection is not usable as configured"),
    }
}

/// Check the transactions this pass could lease, in due order, until `limit` are cleared
/// (`None` = all). Call with no store lock held; it takes short locks itself.
pub(crate) fn check_before_send(
    state: &Arc<AppState>,
    plan_id: i64,
    now: u64,
    limit: Option<usize>,
    origin_uuid: &str,
    generation: u64,
) -> Result<Verdict, String> {
    let network = state.network();
    // 1. Under a short lock: the due rows, decoded, and every txid this vault planned.
    let (entries, own) = {
        let store = state.store_guard().map_err(|e| e.message)?;
        if store.vault_uuid().map_err(|e| e.to_string())? != origin_uuid {
            return Ok(Verdict::Hold("the open vault changed — nothing sent".into()));
        }
        let paused = state.is_paused();
        let engine = Engine::with_paused(&store, paused);
        let due = engine.due_broadcasts(plan_id, now).map_err(|e| e.to_string())?;
        // D132: the sends a crash interrupted, which the pass resolves first (skipped while
        // paused, as the pass skips them). A lease whose row's bytes no longer match it is
        // never sent, so there is nothing to check.
        let interrupted: Vec<(i64, String, Transaction)> = if paused {
            Vec::new()
        } else {
            engine.interrupted_sends(crate::scheduler::STALE_LEASE_SECS, now).map_err(|e| e.to_string())?
                .into_iter()
                .filter_map(|lease| crate::scheduler::signed_tx_of(&store, lease.planned_tx_id)
                    .filter(|tx| tx.compute_txid().to_string() == lease.txid)
                    .map(|tx| (lease.planned_tx_id, lease.identity, tx)))
                .collect()
        };
        let own: HashSet<String> = {
            let mut stmt = store.conn().prepare("SELECT txid FROM planned_txs WHERE txid IS NOT NULL").map_err(|e| e.to_string())?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
            rows.filter_map(|r| r.ok()).collect()
        };
        let mut entries = Vec::with_capacity(interrupted.len() + due.len());
        // Interrupted sends first: they are always checked, whatever the limit. Then the due
        // rows, in due order.
        let mut decoded: Vec<(i64, bool, Option<Signed>)> = interrupted.into_iter()
            .map(|(id, identity, tx)| (id, true, Some((identity, tx))))
            .collect();
        for (id, raw) in due {
            let tx = hex::decode(&raw).ok().and_then(|b| bdk_wallet::bitcoin::consensus::encode::deserialize::<Transaction>(&b).ok());
            match tx {
                Some(tx) => {
                    let Ok(identity) = engine.tx_identity(id) else { continue };
                    decoded.push((id, false, Some((identity, tx))));
                }
                None => decoded.push((id, false, None)),
            }
        }
        for (id, interrupted, it) in decoded {
            // Undecodable bytes are left to the pass, which strikes them as before (it decodes
            // before it looks at this verdict).
            let Some((identity, tx)) = it else {
                entries.push(Entry::Free(id, String::new(), false));
                continue;
            };
            let txid = tx.compute_txid().to_string();
            if engine.send_anyway_chosen(id, &identity, &txid).map_err(|e| e.to_string())? {
                entries.push(Entry::Free(id, txid, interrupted));
                continue;
            }
            let outputs = tx.output.iter().map(|o| {
                let shown = Address::from_script(&o.script_pubkey, network)
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| o.script_pubkey.to_hex_string());
                (o.script_pubkey.clone(), shown)
            }).collect();
            let inputs = tx.input.iter().map(|i| i.previous_output).collect();
            entries.push(Entry::Check(Candidate { id, interrupted, identity, txid, outputs, inputs }));
        }
        (entries, own)
    };

    // Only the user's own node is asked (see the module note); otherwise everything passes
    // unchecked and the trail says so once per plan.
    if !mode(state).0 {
        note_skipped_once(state, plan_id, origin_uuid);
        let mut cleared = ClearedSends::new(limit);
        for entry in entries {
            let (id, txid, interrupted) = match entry {
                Entry::Free(id, txid, interrupted) => (id, txid, interrupted),
                Entry::Check(c) => (c.id, c.txid, c.interrupted),
            };
            if cleared.has_room(interrupted) {
                cleared.clear(id, txid, interrupted);
            }
        }
        return Ok(Verdict::Cleared { sends: cleared.set, interrupted_reused: HashMap::new() });
    }

    // 2. The network phase, no lock: ask the read connection, lazily (a pass whose next
    //    transaction needs no check opens nothing).
    let mut cleared = ClearedSends::new(limit);
    let mut stopped: Vec<(Candidate, Vec<String>)> = Vec::new();
    let mut interrupted_reused: HashMap<(i64, String), Vec<String>> = HashMap::new();
    let mut svc: Option<chain::ChainService> = None;
    let mut fetched: HashMap<String, Option<Transaction>> = HashMap::new();
    for entry in entries {
        let cand = match entry {
            Entry::Free(id, txid, interrupted) => {
                if cleared.has_room(interrupted) {
                    cleared.clear(id, txid, interrupted);
                }
                continue;
            }
            Entry::Check(c) => c,
        };
        if !cleared.has_room(cand.interrupted) {
            continue;
        }
        if svc.is_none() {
            match open_read_connection(state, now) {
                Ok(s) => svc = Some(s),
                Err(why) => return Ok(unavailable(state, origin_uuid, now, &why)),
            }
        }
        let s = svc.as_ref().expect("opened above");
        let mut reused = Vec::new();
        for (script, shown) in &cand.outputs {
            let history = match s.script_history(script) {
                Ok(h) => h,
                Err(e) => return Ok(unavailable(state, origin_uuid, now, &format!("the history of an address it pays: {e}"))),
            };
            let mut foreign = false;
            for (htxid, _height) in history {
                if htxid == cand.txid || own.contains(&htxid) {
                    continue;
                }
                // A competing version of this very transaction (it spends one of the same
                // inputs) is ours, not a payment from outside.
                if !fetched.contains_key(&htxid) {
                    match s.fetch_transaction(&htxid) {
                        Ok(t) => { fetched.insert(htxid.clone(), t); }
                        Err(e) => return Ok(unavailable(state, origin_uuid, now, &format!("a transaction in an address's history: {e}"))),
                    }
                }
                let sibling = fetched.get(&htxid).and_then(|t| t.as_ref())
                    .is_some_and(|t| t.input.iter().any(|i| cand.inputs.contains(&i.previous_output)));
                if !sibling {
                    // Listed but not attributable to us (or not even fetchable): a payment
                    // from outside — stopping is the side that can be undone.
                    foreign = true;
                    break;
                }
            }
            if foreign {
                reused.push(shown.clone());
            }
        }
        if reused.is_empty() {
            cleared.clear(cand.id, cand.txid, cand.interrupted);
        } else if cand.interrupted {
            interrupted_reused.insert((cand.id, cand.txid), reused);
        } else {
            stopped.push((cand, reused));
        }
    }

    // 3. Under a short lock, only into the vault and lifecycle the pass began in: write the
    //    stops (each CASed on the row) and close an unavailable spell.
    let store = state.store_guard().map_err(|e| e.message)?;
    if state.generation() != generation || store.vault_uuid().map_err(|e| e.to_string())? != origin_uuid {
        return Ok(Verdict::Hold("the open vault or network changed during connection setup (the address check before the send) — nothing sent".into()));
    }
    if svc.is_some() {
        if let Some(since) = state.clear_address_check_unavailable() {
            crate::scheduler::log_event(&store, "chain.address_check_restored", &format!(
                "the check before each send that its new addresses were never used answers again after {} — sending resumes",
                human_duration(now.saturating_sub(since))));
        }
    }
    for (cand, addresses) in stopped {
        record_stop(state, &store, cand.id, &cand.identity, &cand.txid, &addresses, now);
    }
    Ok(Verdict::Cleared { sends: cleared.set, interrupted_reused })
}

/// Stop one send whose new addresses were already used (the engine's CAS on the row: only
/// an unleased `signed` row with this identity and txid), with its trail line. The stop ends
/// the send's warm-up spell (D134: an answer other than "not ready"). Call under the store
/// lock.
pub(crate) fn record_stop(state: &AppState, store: &store::Store, id: i64, identity: &str, txid: &str, addresses: &[String], now: u64) {
    match Engine::new(store).stop_for_address_used(id, identity, txid, addresses, now) {
        Ok(true) => {
            state.clear_node_not_ready(id);
            tracing::warn!(tx = id, reused = addresses.len(), "send stopped: a new address it pays already has a transaction from outside this plan");
            crate::scheduler::log_event(store, "tx.send_stopped_address_used", &format!(
                "id={} — {} of the new addresses this transaction pays already had a transaction from outside \
                 this plan. Sending it would reuse them and link this coin to that payment on-chain, so it was \
                 stopped before it left: nothing was sent, it is not a failed attempt, and the other transactions \
                 keep their schedule. Open the vault to choose: Send anyway, or Don't send (the coin stays in the \
                 old wallet)",
                id, addresses.len()));
        }
        Ok(false) => tracing::info!(tx = id, "address check: the row changed meanwhile — not stopped"),
        Err(e) => tracing::warn!(tx = id, error = %redact_for_log(&e.to_string()), "address check: the stop could not be written"),
    }
}

/// The read connection, and its node's word that it is at the live tip: a node still
/// catching up after a restart cannot vouch for a payment made while it was down. A tip that
/// cannot be read does not hold by itself (as D122's own tip check): the history questions
/// that follow are what must answer, and any failure there holds.
fn open_read_connection(state: &Arc<AppState>, now: u64) -> Result<chain::ChainService, String> {
    let backend = state.chain_backend().map_err(|e| e.message)?;
    let svc = chain::ChainService::new(backend, state.network()).map_err(|e| e.to_string())?;
    // Regtest has no "catching up" (blocks are mined on demand): nothing to ask.
    if chain::stale_tip_limit_secs(state.network()).is_some() {
        if let Ok((_height, tip_time)) = svc.tip() {
            if let Some(age) = chain::tip_is_stale(state.network(), tip_time, now) {
                return Err(format!("its node is still catching up (newest block {} old)", human_duration(age)));
            }
        }
    }
    Ok(svc)
}

/// The read connection is someone else's server: one trail line per plan saying the check
/// before each send is skipped, and why.
fn note_skipped_once(state: &Arc<AppState>, plan_id: i64, origin_uuid: &str) {
    let Ok(store) = state.store_guard() else { return };
    if store.vault_uuid().ok().as_deref() != Some(origin_uuid) {
        return;
    }
    let started: i64 = store.conn()
        .query_row("SELECT COALESCE(started_at, 0) FROM plans WHERE id = ?1", [plan_id], |r| r.get(0))
        .unwrap_or(0);
    let already: i64 = store.conn().query_row(
        "SELECT count(*) FROM events WHERE kind = 'chain.address_check_skipped' AND created_at >= ?1",
        [started], |r| r.get(0)).unwrap_or(1);
    if already == 0 {
        crate::scheduler::log_event(&store, "chain.address_check_skipped",
            "the check before each send that its new addresses were never used asks only your own node, and the read \
             connection is not one (not this machine's own node): asking that server would tell it which addresses \
             are about to be paid. Sends go out without it; the plan's addresses were checked when it was made. Do \
             not hand out receive addresses from the new wallet until the plan completes");
    }
}

/// Nothing may be sent this pass: the check could not run. One trail line per spell.
fn unavailable(state: &Arc<AppState>, origin_uuid: &str, now: u64, why: &str) -> Verdict {
    let why = redact_for_log(why);
    tracing::warn!(%why, "address check before a send could not run — nothing sent this beat");
    if state.note_address_check_unavailable(now) {
        if let Ok(store) = state.store_guard() {
            if store.vault_uuid().ok().as_deref() == Some(origin_uuid) {
                crate::scheduler::log_event(&store, "chain.address_check_unavailable", &format!(
                    "the check before each send that its new addresses were never used could not run ({why}). \
                     Nothing is sent until it can: no failed attempt is counted, the next beat asks again, and \
                     windows that lapse meanwhile are re-anchored with their spacing kept"));
            }
        }
    }
    Verdict::Unavailable(format!("the address check before the send could not run ({why}) — nothing sent; the next beat asks again"))
}

#[cfg(test)]
mod tests {
    use crate::state::{setting_keys, AppState, ChainSettings, Network};

    fn state_with(network: Network, cs: ChainSettings) -> (tempfile::TempDir, AppState) {
        let dir = tempfile::tempdir().unwrap();
        let store = store::Store::open(&dir.path().join("m.db"), "pw").unwrap();
        (dir, AppState::new(store, network, "tok".into(), cs))
    }

    /// The flags the StartOS package passes for the box's own electrs (`--electrum
    /// tcp://<bridge> --electrum-local --tor-socks5 …`, no `--tor`) give a `Local` read
    /// connection on mainnet, so the check runs — also after a vault's Connect step saved
    /// that node (it stores the local flag with the URL). A custom server over Tor, or a
    /// vault that saved a URL without the local flag, turns it off.
    #[test]
    fn the_startos_local_node_turns_the_check_on_and_anything_else_off() {
        let local = ChainSettings {
            electrum_url: Some("tcp://10.0.3.1:50001".into()), tor_enabled: Some(false), electrum_local: true,
            tor_socks5: Some("10.0.3.2:9050".into()), ..Default::default()
        };
        let (_d, st) = state_with(Network::Bitcoin, local.clone());
        assert!(matches!(st.chain_backend(), Ok(chain::ChainBackend::Local { .. })));
        assert!(super::mode(&st).0, "{}", super::mode(&st).1);
        // The vault's own saved choice of that node (what Connect writes) keeps it on.
        {
            let s = st.store_guard().unwrap();
            s.set_setting(setting_keys::ELECTRUM_URL, "tcp://10.0.3.1:50001").unwrap();
            s.set_setting(setting_keys::ELECTRUM_LOCAL, "true").unwrap();
            s.set_setting(setting_keys::TOR_ENABLED, "false").unwrap();
        }
        st.load_chain_settings();
        assert!(super::mode(&st).0, "{}", super::mode(&st).1);
        // A saved URL without the local flag is not local: off.
        {
            let s = st.store_guard().unwrap();
            s.conn().execute("DELETE FROM settings WHERE key = ?1", [setting_keys::ELECTRUM_LOCAL]).unwrap();
        }
        st.load_chain_settings();
        assert!(!super::mode(&st).0);
        // A custom server over Tor: off, and the reason says why.
        let (_d2, tor) = state_with(Network::Bitcoin, ChainSettings {
            electrum_url: Some("tcp://abcdefghijklmnop.onion:50001".into()), tor_enabled: Some(true), ..Default::default()
        });
        let (on, why) = super::mode(&tor);
        assert!(!on && why.contains("not your own node"), "{why}");
        // Regtest (the dev and test network): on.
        let (_d3, rt) = state_with(Network::Regtest, ChainSettings { electrum_url: Some("tcp://127.0.0.1:1".into()), ..Default::default() });
        assert!(super::mode(&rt).0);
    }
}
