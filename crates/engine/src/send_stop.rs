//! D124 (decision #23) — a send stopped because a new address it pays was already used.
//!
//! Right before a planned transaction is sent from the queue — its first send, or a re-send
//! after a server refused it or after a retry — the scheduler asks the user's own node
//! whether any address it pays already has a transaction from outside this vault's plans. If
//! one has, sending would reuse that address and link this coin to that payment on-chain, so
//! the transaction is **stopped**: it stays `signed`, nothing is sent, nothing counts as a
//! failed attempt, and it waits for the user — *Send anyway*, or *Don't send* (the row fails;
//! the plan can then be archived as a partial outcome with the coin left in the old wallet —
//! with the usual acknowledgment when its bytes had already been handed to a server once).
//!
//! No schema change (`0.1.0:32` promises no vault upgrade, and D123's boot resume would run
//! one unattended): the stop and the Send-anyway choice live in `settings`, each bound to the
//! row's id, identity nonce and txid. A record that no longer matches its row (rebuilt,
//! reset, sent, failed) binds nothing.
//!
//! A stopped row is not due ([`Engine::due_broadcasts`]), not in the window set the catch-up
//! re-anchors ([`Engine::waiting_sends`]) and not counted as expired
//! ([`Engine::expired_signed`]). Otherwise it would sit at the head of the queue and block the
//! rest (one send per pass), re-anchor the whole remaining schedule each time its window
//! lapsed, and show a false "missed window".

use std::collections::HashSet;

use crate::engine::Engine;
use crate::waiting_sends::{WindowMove, WindowRow};
use crate::error::Result;

/// `settings` key prefix of a stop: `send_stop.address_used.<planned_tx_id>`.
pub const ADDRESS_USED_STOP_PREFIX: &str = "send_stop.address_used.";
/// `settings` key prefix of a Send-anyway choice: `send_anyway.address_used.<planned_tx_id>`.
pub const SEND_ANYWAY_PREFIX: &str = "send_anyway.address_used.";
/// `settings` key prefix of a Don't-send choice: `send_given_up.address_used.<planned_tx_id>`
/// — the page then says why the row failed, and that Retry would stop it again.
pub const GIVEN_UP_PREFIX: &str = "send_given_up.address_used.";

/// One stopped send, as recorded when the check found the reuse.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AddressUsedStop {
    /// The planned transaction.
    #[serde(skip)]
    pub id: i64,
    /// Its identity nonce when it was stopped (D39).
    pub identity: String,
    /// Its txid when it was stopped.
    pub txid: String,
    /// The addresses it pays that already had a transaction from outside the plan.
    pub addresses: Vec<String>,
    /// When the check found it (unix).
    pub found_at: u64,
}

/// What Send anyway did to the row's window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendAnyway {
    /// The window had already opened: it was moved to open now, its length kept, so the next
    /// beat sends it without the schedule's catch-up moving every other transaction.
    WindowMoved { not_before: i64, not_after: i64 },
    /// The window opens later; it is kept.
    WindowKept { not_before: i64 },
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Choice {
    identity: String,
    txid: String,
    at: u64,
}

impl<'a> Engine<'a> {
    /// Every stop that still binds: its row is `signed`, with the same identity and txid.
    /// Ordered by planned tx id.
    pub fn address_used_stops(&self) -> Result<Vec<AddressUsedStop>> {
        let conn = self.store().conn();
        let mut stmt = conn.prepare("SELECT key, value FROM settings WHERE key LIKE ?1")?;
        let rows = stmt
            .query_map([format!("{ADDRESS_USED_STOP_PREFIX}%")], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut out = Vec::new();
        for (key, value) in rows {
            let Some(id) = key.strip_prefix(ADDRESS_USED_STOP_PREFIX).and_then(|s| s.parse::<i64>().ok()) else {
                continue;
            };
            let Ok(mut stop) = serde_json::from_str::<AddressUsedStop>(&value) else {
                continue;
            };
            stop.id = id;
            if self.row_binds(id, &stop.identity, &stop.txid)? {
                out.push(stop);
            }
        }
        out.sort_by_key(|s| s.id);
        Ok(out)
    }

    /// The ids of the rows a binding stop holds back.
    pub fn address_used_stopped_ids(&self) -> Result<HashSet<i64>> {
        Ok(self.address_used_stops()?.into_iter().map(|s| s.id).collect())
    }

    /// The binding stop on one row, if any.
    pub fn address_used_stop(&self, planned_tx_id: i64) -> Result<Option<AddressUsedStop>> {
        Ok(self.address_used_stops()?.into_iter().find(|s| s.id == planned_tx_id))
    }

    /// Stop a row: written only while it is still `signed` under `identity` with `txid` and not
    /// leased (a send in flight or being resolved is never stopped). A legacy row with no stored txid takes `txid` first (the caller
    /// computed it from the row's own signed bytes), so the stop can bind to it instead of the
    /// row stalling unstopped and unsent. `Ok(true)` when the stop was written.
    pub fn stop_for_address_used(
        &self,
        planned_tx_id: i64,
        identity: &str,
        txid: &str,
        addresses: &[String],
        now_unix: u64,
    ) -> Result<bool> {
        let value = serde_json::to_string(&AddressUsedStop {
            id: planned_tx_id,
            identity: identity.to_string(),
            txid: txid.to_string(),
            addresses: addresses.to_vec(),
            found_at: now_unix,
        })
        .map_err(|e| crate::error::Error::Invariant(format!("stop record: {e}")))?;
        self.store().conn().execute(
            "UPDATE planned_txs SET txid = ?2 WHERE id = ?1 AND txid IS NULL AND state = 'signed' AND identity = ?3",
            rusqlite::params![planned_tx_id, txid, identity],
        )?;
        let n = self.store().conn().execute(
            "INSERT INTO settings (key, value)
             SELECT ?1, ?2 WHERE EXISTS (
                 SELECT 1 FROM planned_txs
                 WHERE id = ?3 AND state = 'signed' AND identity = ?4 AND txid = ?5
                   AND id NOT IN (SELECT planned_tx_id FROM broadcast_leases))
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = strftime('%s','now')",
            rusqlite::params![format!("{ADDRESS_USED_STOP_PREFIX}{planned_tx_id}"), value, planned_tx_id, identity, txid],
        )?;
        Ok(n == 1)
    }

    /// Whether the user chose Send anyway for exactly this row, identity and txid — the check
    /// is then skipped for it.
    pub fn send_anyway_chosen(&self, planned_tx_id: i64, identity: &str, txid: &str) -> Result<bool> {
        let Some(v) = self.store().get_setting(&format!("{SEND_ANYWAY_PREFIX}{planned_tx_id}"))? else {
            return Ok(false);
        };
        Ok(serde_json::from_str::<Choice>(&v).is_ok_and(|c| c.identity == identity && c.txid == txid))
    }

    /// Send anyway: only for a row a binding stop holds. Removes the stop, records the choice
    /// (bound to the row's identity and txid) and, when the row's window has already opened,
    /// moves it to open at `now_unix` with its length kept — so the release does not make the
    /// schedule's catch-up re-anchor every other transaction. One transaction. `Ok(None)`
    /// when no binding stop holds the row.
    pub fn send_anyway(&self, planned_tx_id: i64, now_unix: u64) -> Result<Option<SendAnyway>> {
        let Some(stop) = self.address_used_stop(planned_tx_id)? else {
            return Ok(None);
        };
        let conn = self.store().conn();
        let (plan_id, nb, na): (i64, i64, i64) = conn.query_row(
            "SELECT plan_id, not_before, not_after FROM planned_txs WHERE id = ?1",
            [planned_tx_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let tx = conn.unchecked_transaction()?;
        let choice = serde_json::to_string(&Choice { identity: stop.identity.clone(), txid: stop.txid.clone(), at: now_unix })
            .map_err(|e| crate::error::Error::Invariant(format!("choice record: {e}")))?;
        self.store().set_setting(&format!("{SEND_ANYWAY_PREFIX}{planned_tx_id}"), &choice)?;
        conn.execute("DELETE FROM settings WHERE key = ?1", [format!("{ADDRESS_USED_STOP_PREFIX}{planned_tx_id}")])?;
        let now = now_unix as i64;
        let outcome = if nb < now {
            let delta = now - nb;
            let row = WindowRow { id: planned_tx_id, identity: stop.identity.clone(), not_before: nb, not_after: na };
            // The stop was removed above, in this transaction: the row is a waiting send again.
            match self.move_windows(plan_id, &[WindowMove::shift(&row, delta)]) {
                Ok(_) => {}
                Err(crate::error::Error::WindowsChanged { .. }) => {
                    return Err(crate::error::Error::Invariant(format!(
                        "send anyway: tx {planned_tx_id} changed while its window was moved")));
                }
                Err(e) => return Err(e),
            }
            SendAnyway::WindowMoved { not_before: nb + delta, not_after: na + delta }
        } else {
            SendAnyway::WindowKept { not_before: nb }
        };
        tx.commit()?;
        Ok(Some(outcome))
    }

    /// Don't send: only for a row a binding stop holds. The row fails and the stop is removed;
    /// `/plan/complete` then releases its coin and keeps its addresses burned (asking for the
    /// usual acknowledgment when its bytes had been handed to a server before). One
    /// transaction. `Ok(false)` when no binding stop holds the row or it changed.
    pub fn dont_send(&self, planned_tx_id: i64) -> Result<bool> {
        let Some(stop) = self.address_used_stop(planned_tx_id)? else {
            return Ok(false);
        };
        let conn = self.store().conn();
        let tx = conn.unchecked_transaction()?;
        let n = conn.execute(
            "UPDATE planned_txs SET state = 'failed', updated_at = strftime('%s','now')
             WHERE id = ?1 AND state = 'signed' AND identity = ?2 AND txid = ?3
               AND id NOT IN (SELECT planned_tx_id FROM broadcast_leases)",
            rusqlite::params![planned_tx_id, stop.identity, stop.txid],
        )?;
        if n != 1 {
            return Ok(false);
        }
        conn.execute("DELETE FROM settings WHERE key = ?1", [format!("{ADDRESS_USED_STOP_PREFIX}{planned_tx_id}")])?;
        let choice = serde_json::to_string(&Choice { identity: stop.identity.clone(), txid: stop.txid.clone(), at: 0 })
            .map_err(|e| crate::error::Error::Invariant(format!("choice record: {e}")))?;
        self.store().set_setting(&format!("{GIVEN_UP_PREFIX}{planned_tx_id}"), &choice)?;
        tx.commit()?;
        Ok(true)
    }

    /// The rows given up with Don't send that are still `failed` with the same identity and
    /// txid (a retry that rebuilt or re-queued them binds nothing).
    pub fn address_used_given_up_ids(&self) -> Result<HashSet<i64>> {
        let conn = self.store().conn();
        let mut stmt = conn.prepare("SELECT key, value FROM settings WHERE key LIKE ?1")?;
        let rows = stmt
            .query_map([format!("{GIVEN_UP_PREFIX}%")], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut out = HashSet::new();
        for (key, value) in rows {
            let Some(id) = key.strip_prefix(GIVEN_UP_PREFIX).and_then(|s| s.parse::<i64>().ok()) else { continue };
            let Ok(c) = serde_json::from_str::<Choice>(&value) else { continue };
            let n: i64 = conn.query_row(
                "SELECT count(*) FROM planned_txs WHERE id = ?1 AND state = 'failed' AND identity = ?2 AND txid = ?3",
                rusqlite::params![id, c.identity, c.txid], |r| r.get(0))?;
            if n == 1 {
                out.insert(id);
            }
        }
        Ok(out)
    }

    fn row_binds(&self, planned_tx_id: i64, identity: &str, txid: &str) -> Result<bool> {
        let n: i64 = self.store().conn().query_row(
            "SELECT count(*) FROM planned_txs
             WHERE id = ?1 AND state = 'signed' AND identity = ?2 AND txid = ?3",
            rusqlite::params![planned_tx_id, identity, txid],
            |r| r.get(0),
        )?;
        Ok(n == 1)
    }
}
