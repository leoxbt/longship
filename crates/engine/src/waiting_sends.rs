//! Waiting sends (deepen-core 06): which sends are waiting, due now, late, and whether a
//! plan is behind.
//!
//! A **waiting send** is a `signed` send that is not going out right now (it holds no
//! broadcast lease: an in-flight send, or a crash the recovery pass owns, audit F2) and was
//! not stopped (a new address it pays was already used, D124). That one exclusion rule and
//! the one in-window test ([`window_is_open`], [`window_has_lapsed`]) live here; the
//! scheduler asks this module instead of filtering by itself.
//!
//! One reader keeps its older, wider rule on purpose, because narrowing it would change
//! what the user sees (Leo kept it, ticket 06): [`Engine::expired_signed`] (late) still
//! counts a send going out right now whose window lapsed: that is exactly the send the
//! catch-up cannot move, and the missed-window count and the `scheduler.expired_signed`
//! event exist to surface it. The beat's due filter, [`Engine::waiting_with_open_window`],
//! is strict (D131).
//!
//! Every move of a send window belongs here too (ticket 07): Start, the catch-up, a pace
//! change, Send anyway, re-schedule (D129) and the gap kept after a late send (D133) all
//! write through one savepoint-guarded write ([`Engine::move_windows`]). Only the gap kept
//! after a late send may also move an interrupted send (a lease left by a crash), so it is
//! not sent sooner than the planned gap after the late one.

use std::collections::{HashMap, HashSet};

use planner::draw::Place;
use planner::KeyExposure;
use rusqlite::OptionalExtension;

use crate::engine::{BroadcastLease, Engine};
use crate::error::{Error, Result};

/// A `signed` row's window as read before a move — the CAS key [`Engine::move_windows`]
/// binds on (identity nonce + the exact bounds), so a row that changed under the caller
/// is never overwritten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowRow {
    /// The planned tx.
    pub id: i64,
    /// Its identity nonce (D39).
    pub identity: String,
    /// Window open (unix).
    pub not_before: i64,
    /// Window close (unix).
    pub not_after: i64,
}

/// A plan that has fallen behind its schedule (audit F6): what the catch-up moves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Behind {
    /// Every waiting send, earliest window first — the rows the catch-up shifts by one delta.
    pub rows: Vec<WindowRow>,
    /// Waiting sends whose window opened more than the grace ago, unsent.
    pub overdue: usize,
    /// Waiting sends whose window fully lapsed.
    pub expired: usize,
}

/// What [`Engine::keep_gap_after_send`] did after a late send (D133).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GapKept {
    /// How many waiting sends moved later.
    pub shifted: usize,
    /// How late the send went out (seconds after its window opened) — every waiting send
    /// moved later by exactly this.
    pub late_secs: i64,
}

/// Is a send window open at `now`? Both bounds count: open from `not_before` through
/// `not_after`.
pub(crate) fn window_is_open(not_before: i64, not_after: i64, now: u64) -> bool {
    now >= not_before as u64 && now <= not_after as u64
}

/// Has a send window fully passed at `now`?
pub(crate) fn window_has_lapsed(not_after: i64, now: u64) -> bool {
    not_after < now as i64
}

/// A waiting send and what a new schedule keeps of the order around it (key-exposure
/// decision 16, [`planner::draw::Draw::in_order`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingSend {
    /// The planned tx.
    pub id: i64,
    pub place: Place,
}

impl WaitingSend {
    /// Whether a new schedule for `waiting` sends some of them before the rest: the switch is
    /// on and both kinds are still waiting. With one kind left it is one shuffle.
    pub fn has_two_parts(waiting: &[WaitingSend]) -> bool {
        waiting.iter().any(|s| s.place.goes_first) && waiting.iter().any(|s| !s.place.goes_first)
    }
}

impl<'a> Engine<'a> {
    /// The waiting sends of a plan with their current windows and identity nonces, earliest
    /// window first (then plan order) — the CAS keys for a window shift. A send going out
    /// right now is never part of a shift, and neither is a stopped one (D124): its lapsed
    /// window would otherwise re-anchor the whole remaining schedule again and again.
    /// Read on an un-started plan too (Start shifts exactly these).
    pub fn waiting_sends(&self, plan_id: i64) -> Result<Vec<WindowRow>> {
        let mut stmt = self.store().conn().prepare(
            "SELECT p.id, p.identity, p.not_before, p.not_after FROM planned_txs p
             WHERE p.plan_id = ?1 AND p.state = 'signed'
               AND p.id NOT IN (SELECT planned_tx_id FROM broadcast_leases)
             ORDER BY p.not_before, p.seq",
        )?;
        let rows = stmt
            .query_map([plan_id], |r| {
                Ok(WindowRow {
                    id: r.get(0)?,
                    identity: r.get(1)?,
                    not_before: r.get(2)?,
                    not_after: r.get(3)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let stopped = self.address_used_stopped_ids()?;
        Ok(rows.into_iter().filter(|r| !stopped.contains(&r.id)).collect())
    }

    /// Is one of the plan's `signed` sends going out right now (it holds a broadcast lease)?
    fn has_send_going_out(&self, plan_id: i64) -> Result<bool> {
        Ok(self.store().conn().query_row(
            "SELECT EXISTS (SELECT 1 FROM planned_txs p JOIN broadcast_leases l ON l.planned_tx_id = p.id
             WHERE p.plan_id = ?1 AND p.state = 'signed')",
            [plan_id],
            |r| r.get::<_, bool>(0),
        )?)
    }

    /// [`Self::waiting_sends`], in the same order, each with its place: what a pace change's
    /// schedule is drawn for (D127).
    ///
    /// A send goes first when the plan was made with the switch "Send key-visible coins first"
    /// and its record says it holds a Key visible or Not known coin. Waiting sends on one
    /// address are parts of a group split for its size: since the planner plans whole
    /// addresses (ADR 0001) nothing else leaves two. A plan from before has no record on its
    /// sends, can hold two sends on one address for no such reason, and keeps nothing.
    pub fn waiting_order(&self, plan_id: i64) -> Result<Vec<WaitingSend>> {
        let conn = self.store().conn();
        let switch_on: bool =
            conn.query_row("SELECT key_visible_first FROM plans WHERE id = ?1", [plan_id], |r| r.get(0))?;
        let mut stmt = conn.prepare(
            "SELECT p.key_exposure, u.address FROM planned_txs p
             LEFT JOIN utxos u ON u.outpoint = json_extract(CASE WHEN json_valid(p.spec) THEN p.spec END, '$.inputs[0]')
             WHERE p.id = ?1",
        )?;
        let mut addresses: HashMap<String, usize> = HashMap::new();
        self.waiting_sends(plan_id)?
            .iter()
            .map(|row| {
                let (exposure, address): (Option<String>, Option<String>) =
                    stmt.query_row([row.id], |r| Ok((r.get(0)?, r.get(1)?)))?;
                let place = match exposure.as_deref().and_then(KeyExposure::from_record) {
                    None => Place::default(),
                    Some(exposure) => Place {
                        goes_first: switch_on && exposure.goes_first(),
                        part_of: address.map(|a| {
                            let next = addresses.len();
                            *addresses.entry(a).or_insert(next)
                        }),
                    },
                };
                Ok(WaitingSend { id: row.id, place })
            })
            .collect()
    }

    /// The ids of [`Self::waiting_sends`], in the same order ([`crate::DrawForSends`]).
    pub fn waiting_send_ids(&self, plan_id: i64) -> Result<Vec<i64>> {
        Ok(self.waiting_sends(plan_id)?.iter().map(|r| r.id).collect())
    }

    /// SPLIT API (server paths): the waiting sends whose window is open right now, as
    /// `(planned_tx_id, raw_hex)` pairs, **earliest window first** (by `not_before`) — the
    /// scheduler's one-per-beat catch-up sends the head of this list, so due order must be
    /// the list order. Pure read — the caller drops any store lock, does the network I/O
    /// lock-free (per-tx, isolated), then reports each result via
    /// [`Self::record_broadcast`] / [`Self::record_broadcast_failure`].
    ///
    /// Paused: nothing is due. D55: an un-started plan (`plans.started_at IS NULL`) has NO
    /// due transactions — its windows are placeholders until the user presses Start,
    /// whatever the clock says. A send going out right now is never handed out as due again
    /// (audit F2), and a stopped one waits for the user, so it cannot block the sends behind
    /// it (one send per pass, D124).
    pub fn due_broadcasts(&self, plan_id: i64, now_unix: u64) -> Result<Vec<(i64, String)>> {
        if self.is_paused() || !self.plan_started(plan_id)? {
            return Ok(vec![]);
        }
        let mut due: Vec<(i64, i64, String)> = Vec::new();
        for row in self.waiting_sends(plan_id)? {
            let id = row.id;
            let blob = self.store().conn().query_row(
                "SELECT psbt_base64 FROM psbts WHERE planned_tx_id = ?1 AND kind='signed' ORDER BY id DESC LIMIT 1",
                [id],
                |r| r.get::<_, Option<String>>(0),
            ).optional();
            // A signed row we can't load would otherwise sit silently until it surfaces as
            // expired — name it loudly here.
            match blob {
                Ok(Some(Some(raw))) => {
                    if window_is_open(row.not_before, row.not_after, now_unix) {
                        due.push((row.not_before, id, raw));
                    }
                }
                Ok(_) => tracing::warn!(
                    planned_tx_id = id,
                    "due-broadcast skipped: tx is 'signed' but has no signed PSBT blob — it will never broadcast; investigate"
                ),
                Err(e) => tracing::warn!(
                    planned_tx_id = id,
                    error = %e,
                    "due-broadcast skipped: row unreadable — it will never broadcast; investigate"
                ),
            }
        }
        due.sort_by_key(|&(nb, id, _)| (nb, id));
        Ok(due.into_iter().map(|(_, id, raw)| (id, raw)).collect())
    }

    /// Late: signed sends whose window fully passed but were never sent (missed/expired).
    /// These are candidates for re-scheduling or manual attention. Empty for an un-started
    /// plan (D55): its windows are placeholders, so "lapsed" is not a thing yet. A stopped
    /// send waits for the user, not for a window — never late (D124).
    ///
    /// Wider than the waiting set on purpose: a send going out right now (a lease still
    /// resolving) whose window lapsed IS counted — the catch-up cannot move it, and this is
    /// how a stalled migration shows instead of looking idle.
    pub fn expired_signed(&self, plan_id: i64, now_unix: u64) -> Result<Vec<i64>> {
        if !self.plan_started(plan_id)? {
            return Ok(vec![]);
        }
        let mut stmt = self.store().conn().prepare(
            "SELECT id, not_after FROM planned_txs WHERE plan_id = ?1 AND state = 'signed'",
        )?;
        let rows = stmt
            .query_map([plan_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?
            .collect::<std::result::Result<Vec<(i64, i64)>, _>>()?;
        let stopped = self.address_used_stopped_ids()?;
        Ok(rows
            .into_iter()
            .filter(|&(id, na)| window_has_lapsed(na, now_unix) && !stopped.contains(&id))
            .map(|(id, _)| id)
            .collect())
    }

    /// The waiting sends whose window is open at `now` — the beat's cheap "is there anything
    /// to run the send pass for" switch (the pass itself hands out [`Self::due_broadcasts`]).
    /// A send going out right now and a stopped send never count (D131): a pass run for them
    /// alone touches nothing, yet would count as the beat having reached the network.
    /// Empty for an un-started plan (D55).
    pub fn waiting_with_open_window(&self, plan_id: i64, now_unix: u64) -> Result<Vec<i64>> {
        if !self.plan_started(plan_id)? {
            return Ok(vec![]);
        }
        Ok(self
            .waiting_sends(plan_id)?
            .into_iter()
            .filter(|r| window_is_open(r.not_before, r.not_after, now_unix))
            .map(|r| r.id)
            .collect())
    }

    /// Has a started plan fallen behind its schedule? Behind = two or more waiting sends
    /// whose window opened more than `grace_secs` ago (a window that opened within the grace
    /// is merely due — the beat sends it), or at least one whose window fully lapsed. Either
    /// way nothing could be sent when the windows opened, and draining them at beat cadence
    /// would burst. `None` for an un-started plan (D55: Start anchors the schedule) and for a
    /// healthy one. Sends going out right now and stopped sends never count.
    ///
    /// D133: also `None` while one of the plan's sends is going out right now (a broadcast
    /// lease, an interrupted send included): the catch-up waits for it, because once it goes
    /// out [`Self::keep_gap_after_send`] moves the waiting sends from the moment it actually
    /// went out. Moving them first would anchor on the wrong send and lose the planned gap.
    pub fn behind(&self, plan_id: i64, now_unix: u64, grace_secs: u64) -> Result<Option<Behind>> {
        if !self.plan_started(plan_id)? || self.has_send_going_out(plan_id)? {
            return Ok(None);
        }
        let rows = self.waiting_sends(plan_id)?;
        let missed_before = now_unix as i64 - grace_secs as i64;
        let overdue = rows.iter().filter(|r| r.not_before <= missed_before).count();
        let expired = rows.iter().filter(|r| window_has_lapsed(r.not_after, now_unix)).count();
        if !(overdue >= 2 || expired >= 1) {
            return Ok(None);
        }
        Ok(Some(Behind { rows, overdue, expired }))
    }

    /// The sends a crash interrupted that a send pass resolves at `now`: broadcast leases
    /// older than `stale_secs`, earliest send window first. D133: an interrupted send that is
    /// still `signed` is left out until its send window opens — a late send before it moved
    /// that window (see [`Self::keep_gap_after_send`]), and it must not go out sooner than
    /// the planned gap after that one. A lease whose row moved on (not `signed`) is always
    /// in: the pass drops it.
    pub fn interrupted_sends(&self, stale_secs: u64, now_unix: u64) -> Result<Vec<BroadcastLease>> {
        let mut stmt = self.store().conn().prepare(
            "SELECT l.planned_tx_id, l.identity, l.vault_uuid, l.txid, l.created_at
             FROM broadcast_leases l LEFT JOIN planned_txs p ON p.id = l.planned_tx_id
             WHERE l.created_at < strftime('%s','now') - ?1
               AND NOT (p.state IS 'signed' AND p.not_before > ?2)
             ORDER BY p.not_before, l.created_at",
        )?;
        let rows = stmt
            .query_map(rusqlite::params![stale_secs as i64, now_unix as i64], |r| {
                Ok(BroadcastLease {
                    planned_tx_id: r.get(0)?,
                    identity: r.get(1)?,
                    vault_uuid: r.get(2)?,
                    txid: r.get(3)?,
                    created_at: r.get(4)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// The plan's interrupted sends that are still `signed` and not stopped, whatever their
    /// window: the leased rows [`Self::keep_gap_after_send`] moves with the waiting sends.
    fn interrupted_rows(&self, plan_id: i64, stale_secs: u64) -> Result<Vec<WindowRow>> {
        let mut stmt = self.store().conn().prepare(
            "SELECT p.id, p.identity, p.not_before, p.not_after FROM planned_txs p
             JOIN broadcast_leases l ON l.planned_tx_id = p.id
             WHERE p.plan_id = ?1 AND p.state = 'signed' AND l.created_at < strftime('%s','now') - ?2
             ORDER BY p.not_before, p.seq",
        )?;
        let rows = stmt
            .query_map(rusqlite::params![plan_id, stale_secs as i64], |r| {
                Ok(WindowRow { id: r.get(0)?, identity: r.get(1)?, not_before: r.get(2)?, not_after: r.get(3)? })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let stopped = self.address_used_stopped_ids()?;
        Ok(rows.into_iter().filter(|r| !stopped.contains(&r.id)).collect())
    }

    /// D133: after send `sent_id` went out at `sent_at`, keep the planned gap behind it. A
    /// send that went out more than `grace_secs` after its send window opened is late (an
    /// interrupted send sent after a restart, a window still open at boot, a hold that
    /// ended): every waiting send of the plan moves later by exactly that lateness, so the
    /// next one opens no sooner than the planned gap after the moment the late one went out,
    /// and the gaps between the rest are kept. No window is drawn again. The plan's other
    /// interrupted sends (a lease older than `stale_secs`, still `signed`) move with them: one
    /// is sent only once its window opens ([`Self::interrupted_sends`]), so a second
    /// interrupted send keeps the gap too and its own lateness moves nothing again. `None` when
    /// the send was on time (within the grace), nothing is waiting or the plan was never
    /// started (D55); [`Error::WindowsChanged`] when a send changed under the move (nothing
    /// written). A send going out right now (a fresh lease) and a stopped send keep their
    /// windows, as for every move.
    pub fn keep_gap_after_send(
        &self,
        plan_id: i64,
        sent_id: i64,
        sent_at: u64,
        grace_secs: u64,
        stale_secs: u64,
    ) -> Result<Option<GapKept>> {
        if !self.plan_started(plan_id)? {
            return Ok(None);
        }
        let opened: Option<i64> = self
            .store()
            .conn()
            .query_row(
                "SELECT not_before FROM planned_txs WHERE id = ?1 AND plan_id = ?2",
                rusqlite::params![sent_id, plan_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(opened) = opened else { return Ok(None) };
        let late_secs = sent_at as i64 - opened;
        if late_secs <= grace_secs as i64 {
            return Ok(None);
        }
        let interrupted = self.interrupted_rows(plan_id, stale_secs)?;
        let rows: Vec<WindowRow> = self.waiting_sends(plan_id)?.into_iter().chain(interrupted.iter().cloned()).collect();
        if rows.is_empty() {
            return Ok(None);
        }
        let moves: Vec<WindowMove> = rows.iter().map(|r| WindowMove::shift(r, late_secs)).collect();
        let interrupted: HashSet<i64> = interrupted.iter().map(|r| r.id).collect();
        let shifted = self.write_all_or_nothing(plan_id, &moves, &interrupted)?;
        Ok(Some(GapKept { shifted, late_secs }))
    }
}

/// One send window move: the send as it was read (the compare-and-swap key) and the window
/// it moves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowMove {
    /// The send as read.
    pub from: WindowRow,
    /// New window open (unix).
    pub not_before: i64,
    /// New window close (unix).
    pub not_after: i64,
}

/// What a re-schedule did (D129).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rescheduled {
    /// How many waiting sends got a fresh window (0: none was waiting, nothing written).
    pub shifted: usize,
    /// When the earliest new window opens.
    pub first_opens_at: Option<i64>,
    /// When the latest new window closes.
    pub last_closes_at: Option<i64>,
    /// Whether key-visible coins were kept first ([`WaitingSend::has_two_parts`]).
    pub key_visible_first: bool,
}

impl WindowMove {
    /// Move `row` to the window `not_before..=not_after`.
    pub fn to(row: &WindowRow, not_before: i64, not_after: i64) -> Self {
        WindowMove { from: row.clone(), not_before, not_after }
    }

    /// Move `row`'s window by `delta_secs` (negative = earlier), its length kept.
    pub fn shift(row: &WindowRow, delta_secs: i64) -> Self {
        Self::to(row, row.not_before + delta_secs, row.not_after + delta_secs)
    }
}

impl<'a> Engine<'a> {
    /// The one send-window write: apply every move of `moves` to plan `plan_id`, or none.
    ///
    /// Each move is compare-and-swapped on the send as it was read — its plan, identity nonce
    /// (D39), the `signed` state and the exact bounds — and is refused for a send going out
    /// right now (a broadcast lease) or a stopped send (D124); only
    /// [`Self::keep_gap_after_send`] moves an interrupted send. If any move misses, every move
    /// rolls back and the answer is [`Error::WindowsChanged`] naming how many missed; the
    /// caller words the refusal. Only `not_before`, `not_after` and `updated_at` change.
    ///
    /// Runs in its own savepoint, so it is all-or-nothing on its own and also inside a
    /// caller's transaction (Start sets `started_at` in the same one; the caller's commit or
    /// rollback then decides). Returns how many windows moved (`moves.len()`).
    pub fn move_windows(&self, plan_id: i64, moves: &[WindowMove]) -> Result<usize> {
        self.write_all_or_nothing(plan_id, moves, &HashSet::new())
    }

    /// [`Self::move_windows`], except that the rows in `interrupted` must hold a broadcast
    /// lease instead of none (D133: only [`Self::keep_gap_after_send`] moves an interrupted
    /// send, and only one it read as such under the same lock).
    fn write_all_or_nothing(&self, plan_id: i64, moves: &[WindowMove], interrupted: &HashSet<i64>) -> Result<usize> {
        let conn = self.store().conn();
        conn.execute_batch("SAVEPOINT window_write")?;
        let written = self.write_moves(plan_id, moves, interrupted);
        match written {
            Ok(moved) if moved == moves.len() => {
                conn.execute_batch("RELEASE window_write")?;
                Ok(moved)
            }
            other => {
                conn.execute_batch("ROLLBACK TO window_write; RELEASE window_write")?;
                let moved = other?;
                Err(Error::WindowsChanged { plan_id, changed: moves.len() - moved })
            }
        }
    }

    fn write_moves(&self, plan_id: i64, moves: &[WindowMove], interrupted: &HashSet<i64>) -> Result<usize> {
        let stopped = self.address_used_stopped_ids()?;
        let mut moved = 0usize;
        for m in moves.iter().filter(|m| !stopped.contains(&m.from.id)) {
            let leased = if interrupted.contains(&m.from.id) { "IN" } else { "NOT IN" };
            moved += self.store().conn().execute(
                &format!("UPDATE planned_txs
                 SET not_before = ?1, not_after = ?2, updated_at = strftime('%s','now')
                 WHERE id = ?3 AND plan_id = ?4 AND identity = ?5 AND state = 'signed'
                   AND not_before = ?6 AND not_after = ?7
                   AND id {leased} (SELECT planned_tx_id FROM broadcast_leases)"),
                rusqlite::params![
                    m.not_before, m.not_after, m.from.id, plan_id, m.from.identity, m.from.not_before, m.from.not_after
                ],
            )?;
        }
        Ok(moved)
    }

    /// Re-schedule (`POST /plan/reschedule`, D129): lay the windows of `draw(n)` on the `n`
    /// waiting sends of `plan_id`, window `i` on the `i`-th (earliest first; the draw itself
    /// shuffles, and the order the plan keeps is kept, [`Self::waiting_order`]), through
    /// [`Self::move_windows`]. A send going out right now and a stopped
    /// send keep their windows. If a send changed between the read and the write, nothing
    /// moves and the answer is [`Error::WindowsChanged`]. With no waiting send, nothing is
    /// drawn or written (`shifted == 0`). States and failure counters are untouched.
    pub fn reschedule_waiting_sends(
        &self,
        plan_id: i64,
        draw: impl FnOnce(usize) -> planner::draw::Draw,
    ) -> Result<Rescheduled> {
        let rows = self.waiting_sends(plan_id)?;
        if rows.is_empty() {
            return Ok(Rescheduled { shifted: 0, first_opens_at: None, last_closes_at: None, key_visible_first: false });
        }
        let waiting = self.waiting_order(plan_id)?;
        let draw = draw(rows.len());
        if draw.len() != rows.len() {
            return Err(Error::Invariant(format!(
                "re-schedule drew {} windows for {} waiting sends — nothing was moved",
                draw.len(),
                rows.len()
            )));
        }
        let draw = draw.in_order(&waiting.iter().map(|s| s.place).collect::<Vec<_>>());
        let moves: Vec<WindowMove> =
            rows.iter().zip(draw.windows()).map(|(r, &(nb, na))| WindowMove::to(r, nb, na)).collect();
        let shifted = self.move_windows(plan_id, &moves)?;
        Ok(Rescheduled { shifted, first_opens_at: draw.first_opens_at(), last_closes_at: draw.last_closes_at(), key_visible_first: WaitingSend::has_two_parts(&waiting) })
    }
}
