//! The migration engine: drives planned transactions through the state machine.
//!
//! Responsibilities (spec §4.2):
//! - On schedule, build each PlannedTx's PSBT (wallet), marking inputs spent-in-plan
//!   (double-spend guard).
//! - Move to `awaiting_signature` and hand the PSBT to a [`Signer`] (the Trezor, M6; stubbed
//!   in tests).
//! - Hold signed txs and broadcast each at its scheduled time (chain).
//! - Track confirmation; on confirm, fold any change and trigger plan regeneration.
//! - Pause/resume (kill switch), batch-prep, and the double-spend guard.
//!
//! The engine persists every transition in the store so a crash/restart resumes cleanly.

use planner::{AddressSource, MigrationPlan, Planner};
use rusqlite::OptionalExtension;
use store::Store;

use crate::error::{Error, Result};
use crate::pace::DrawForSends;
use crate::plan_gate::{PaceRefusal, PlanGate, StartRefusal, Verdict};
use crate::state::TxState;
use crate::waiting_sends::WindowMove;

/// How many unused addresses in a row wallet software usually accepts before it stops
/// looking for coins (BIP-44's address gap limit; Sparrow's default). A plan whose highest
/// destination address index is below it needs no setting changed (D153).
pub const STANDARD_GAP_LIMIT: i64 = 20;

/// A durable broadcast lease row (audit F2): the record, written BEFORE the network send in
/// the same transaction that persists the txid, that one specific transaction (id +
/// identity) of one specific vault (uuid) is in flight. See
/// [`Engine::acquire_broadcast_lease`].
#[derive(Debug, Clone)]
pub struct BroadcastLease {
    /// The planned tx the lease binds.
    pub planned_tx_id: i64,
    /// The tx row's identity nonce at lease time.
    pub identity: String,
    /// The vault the lease belongs to.
    pub vault_uuid: String,
    /// The locally computed txid of the raw tx being sent.
    pub txid: String,
    /// Unix time the lease was written.
    pub created_at: i64,
}

/// What a pace change did (D126).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepaceOutcome {
    /// The plan.
    pub plan_id: i64,
    /// Sends whose windows moved (= every signed send that was waiting).
    pub moved: usize,
    /// Unix time the earliest new window opens.
    pub first_opens_at: i64,
    /// Unix time the latest new window opens — when the last send goes out.
    pub last_opens_at: i64,
    /// Unix time the latest new window closes.
    pub last_closes_at: i64,
    /// The pace the plan ran at before the change.
    pub from_pace: u8,
    /// The pace it runs at now.
    pub to_pace: u8,
}

/// What Start did (D55).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartOutcome {
    /// The plan.
    pub plan_id: i64,
    /// Unix time recorded as the start.
    pub started_at: u64,
    /// Rows whose windows moved (= every tx of the plan).
    pub shifted: usize,
    /// Seconds every window moved (now − the plan's schedule anchor).
    pub delta_secs: i64,
    /// Unix time the earliest window now opens.
    pub first_opens_at: i64,
    /// Unix time the latest window now closes.
    pub last_closes_at: i64,
}

fn fresh_identity() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A fully-signed transaction ready to broadcast (raw tx bytes + txid).
pub struct SignedTx {
    /// The planned tx this corresponds to.
    pub planned_tx_id: i64,
    /// The signed transaction's txid.
    pub txid: String,
    /// The raw signed transaction (hex), for broadcast.
    pub raw_hex: String,
}

/// The signing interface. Implemented by the Trezor service (M6) in production; stubbed in
/// tests. The engine builds a PSBT, then calls `sign` — which may block on user confirmation.
pub trait Signer {
    /// Sign the PSBT for `planned_tx_id`, returning the signed transaction.
    /// `psbt_base64` is the unsigned PSBT the engine built.
    fn sign(&mut self, planned_tx_id: i64, psbt_base64: &str) -> Result<SignedTx>;
}

/// The engine. Owns the store handle; uses wallet+chain via generics injected per call so the
/// engine itself stays agnostic of live backends (testable against regtest or stubs).
pub struct Engine<'a> {
    store: &'a Store,
    paused: bool,
}

impl<'a> Engine<'a> {
    /// Create an engine over `store`.
    pub fn new(store: &'a Store) -> Self {
        Self {
            store,
            paused: false,
        }
    }

    /// The store this engine drives (crate-internal: the D124 stop records live beside it).
    pub(crate) fn store(&self) -> &'a Store {
        self.store
    }

    /// Create an engine whose initial pause state comes from a shared flag (e.g. the server's
    /// global kill switch). Route handlers + the scheduler use this so pause is consistent.
    pub fn with_paused(store: &'a Store, paused: bool) -> Self {
        Self { store, paused }
    }

    /// Pause the engine (kill switch): no new builds or broadcasts until resumed.
    pub fn pause(&mut self) {
        self.paused = true;
        tracing::warn!("engine paused");
    }

    /// Resume after a pause.
    pub fn resume(&mut self) {
        self.paused = false;
        tracing::info!("engine resumed");
    }

    /// Is the engine paused?
    pub fn is_paused(&self) -> bool {
        self.paused
    }

    // --- plan persistence -------------------------------------------------

    /// Persist a freshly generated plan and its planned txs (state `queued`) to the store,
    /// returning the new plan id. Marks every input outpoint spent-in-plan (double-spend
    /// guard). When a destination-wallet handout is supplied, every handed-out address is
    /// recorded (with its derivation index) in the SAME transaction — future plans derive
    /// after the high-water mark, so addresses are never reused across plans (Fix C).
    /// `notes` (what making the plan had to say) are kept with it, in that transaction too.
    pub fn commit_plan(
        &self,
        plan: &MigrationPlan,
        dial: planner::Dial,
        new_wallet_id: Option<i64>,
        handed_out: &[(String, i64)],
        notes: Option<&store::PlanNotes>,
    ) -> Result<i64> {
        let tx = self.store.conn().unchecked_transaction()?;
        let plan_id = self.insert_plan(plan, dial, new_wallet_id, handed_out, notes)?;
        tx.commit()?;
        tracing::info!(plan_id, txs = plan.tx_count, addresses = handed_out.len(), "committed plan");
        Ok(plan_id)
    }

    /// The writes of [`Self::commit_plan`], inside the caller's transaction (Redraw runs
    /// them in the same transaction that discards the old plan).
    pub(crate) fn insert_plan(
        &self,
        plan: &MigrationPlan,
        dial: planner::Dial,
        new_wallet_id: Option<i64>,
        handed_out: &[(String, i64)],
        notes: Option<&store::PlanNotes>,
    ) -> Result<i64> {
        let tx = self.store.conn();
        tx.execute(
            "INSERT INTO plans (dial, privacy_score, notes, status) VALUES (?1, ?2, ?3, 'approved')",
            rusqlite::params![dial.value(), plan.privacy_score, plan.privacy_notes],
        )?;
        let plan_id = tx.last_insert_rowid();
        if let Some(notes) = notes {
            self.store.save_plan_notes(plan_id, notes)?;
        }

        for ptx in &plan.txs {
            let spec = serde_json::to_string(ptx)
                .map_err(|e| Error::Store(store::Error::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))))?;
            tx.execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, not_before, not_after, key_exposure)
                 VALUES (?1, ?2, ?3, 'queued', ?4, ?5, ?6)",
                rusqlite::params![plan_id, ptx.seq as i64, spec, ptx.not_before as i64, ptx.not_after as i64,
                    ptx.key_exposure.map(planner::KeyExposure::as_str)],
            )?;
            // Double-spend guard: claim each input outpoint.
            for outpoint in &ptx.inputs {
                let changed = tx.execute(
                    "UPDATE utxos SET spent_in_plan = 1 WHERE outpoint = ?1 AND spent_in_plan = 0",
                    [outpoint],
                )?;
                if changed == 0 {
                    return Err(Error::DoubleSpend(outpoint.clone()));
                }
            }
        }

        // Record the address handout atomically with the plan (Fix C). `derivation` stores
        // the external-branch path fragment; `derivation_index` is the resumable cursor.
        if let Some(wallet_id) = new_wallet_id {
            for (addr, idx) in handed_out {
                tx.execute(
                    "INSERT INTO addresses (wallet_id, address, derivation, derivation_index, used)
                     VALUES (?1, ?2, ?3, ?4, 1)",
                    rusqlite::params![wallet_id, addr, format!("external/{idx}"), idx],
                )?;
            }
        }
        Ok(plan_id)
    }

    // --- state machine ----------------------------------------------------

    /// Read a planned tx's current state.
    pub fn tx_state(&self, planned_tx_id: i64) -> Result<TxState> {
        let s: String = self.store.conn().query_row(
            "SELECT state FROM planned_txs WHERE id = ?1",
            [planned_tx_id],
            |r| r.get(0),
        ).map_err(|_| Error::TxNotFound(planned_tx_id))?;
        TxState::from_db(&s).ok_or_else(|| Error::TxNotFound(planned_tx_id))
    }

    /// Read a planned tx's identity nonce (audit N3). The nonce is assigned at row insert
    /// and ROTATED whenever a new unsigned PSBT is recorded, so it names one logical build
    /// of one logical transaction. Every write that happens after a lock release (device
    /// session, Tor broadcast) must CAS on the nonce it read BEFORE the release — a bare
    /// row id proves nothing once locks were dropped (and pre-v8, ids were even reused).
    pub fn tx_identity(&self, planned_tx_id: i64) -> Result<String> {
        self.store.conn().query_row(
            "SELECT identity FROM planned_txs WHERE id = ?1",
            [planned_tx_id],
            |r| r.get(0),
        ).map_err(|_| Error::TxNotFound(planned_tx_id))
    }

    /// Transition a planned tx to `next`, validating the move and persisting it.
    ///
    /// This form CASes on STATE only — correct for callers that hold the store lock from
    /// read to write (the mutex serializes them). Any write made after a lock release
    /// (device session, network I/O) must go through [`Self::transition_identified`] or one
    /// of the identified record helpers instead: state alone cannot tell "the same row"
    /// from "a different transaction that happens to be in the same state" (audit N3).
    pub fn transition(&self, planned_tx_id: i64, next: TxState) -> Result<()> {
        self.transition_cas(planned_tx_id, next, None)
    }

    /// [`Self::transition`] with an identity CAS (audit N3): the write lands only when the
    /// row still carries `expected_identity` — the nonce the caller read BEFORE releasing
    /// its locks. A row that was reset/rebuilt in the meantime (new nonce, even on a reused
    /// id) refuses the stale write with `IllegalTransition` instead of silently rebinding
    /// it to a different transaction.
    pub fn transition_identified(
        &self,
        planned_tx_id: i64,
        next: TxState,
        expected_identity: &str,
    ) -> Result<()> {
        self.transition_cas(planned_tx_id, next, Some(expected_identity))
    }

    fn transition_cas(
        &self,
        planned_tx_id: i64,
        next: TxState,
        expected_identity: Option<&str>,
    ) -> Result<()> {
        let current = self.tx_state(planned_tx_id)?;
        if !current.can_transition_to(next) {
            return Err(Error::IllegalTransition {
                tx_id: planned_tx_id,
                from: current.db_str().to_string(),
                to: next.db_str().to_string(),
            });
        }
        // Compare-and-swap: a second writer on the same vault file (e.g. shift_windows
        // while the server runs) can't interleave between our read and write to force an
        // illegal state — if the row changed underneath us, 0 rows match and we report
        // IllegalTransition instead of silently overwriting. With an identity, the CAS
        // additionally pins WHICH logical transaction the write may land on.
        let changed = match expected_identity {
            None => self.store.conn().execute(
                "UPDATE planned_txs SET state = ?1, updated_at = strftime('%s','now')
                 WHERE id = ?2 AND state = ?3",
                rusqlite::params![next.db_str(), planned_tx_id, current.db_str()],
            )?,
            Some(ident) => self.store.conn().execute(
                "UPDATE planned_txs SET state = ?1, updated_at = strftime('%s','now')
                 WHERE id = ?2 AND state = ?3 AND identity = ?4",
                rusqlite::params![next.db_str(), planned_tx_id, current.db_str(), ident],
            )?,
        };
        if changed == 0 {
            return Err(Error::IllegalTransition {
                tx_id: planned_tx_id,
                from: current.db_str().to_string(),
                to: next.db_str().to_string(),
            });
        }
        tracing::debug!(planned_tx_id, from = current.db_str(), to = next.db_str(), "transition");
        Ok(())
    }

    /// List planned tx ids in a given state for a plan.
    pub fn txs_in_state(&self, plan_id: i64, state: TxState) -> Result<Vec<i64>> {
        let mut stmt = self.store.conn().prepare(
            "SELECT id FROM planned_txs WHERE plan_id = ?1 AND state = ?2 ORDER BY seq",
        )?;
        let rows = stmt
            .query_map(rusqlite::params![plan_id, state.db_str()], |r| r.get(0))?
            .collect::<std::result::Result<Vec<i64>, _>>()?;
        Ok(rows)
    }

    /// Advance a `queued` tx to `building` (the PSBT build happens in the wallet layer).
    /// Builds are LOCAL and carry no timing signal, so they are gated only on the plan
    /// being committed (the tx exists as `queued`; there is no separate approval gate —
    /// signing on the device is the human gate) — NOT on the broadcast window. The window
    /// (`not_before`/`not_after`) gates broadcasts only. Never mutate the window to make a
    /// tx buildable; that collapses the staggered-broadcast privacy mechanism.
    ///
    /// A deny is an ERROR, not a boolean (audit N7): the pre-fix `Ok(false)` was discarded
    /// by the route, which then built txs in any state — silently destroying a recorded
    /// signature (`signed`) or demoting a mempool-live tx (`broadcasting`) to `queued`,
    /// where the confirm pass never sees it. `Queued → Building` is the only legal edge
    /// into `building`, so [`Self::transition`] enforces the "must be queued" predicate
    /// and its [`Error::IllegalTransition`] carries the tx's actual state for the caller's
    /// 409. Its internal CAS also closes the read-then-write race two concurrent builders
    /// would otherwise have.
    pub fn begin_build(&self, planned_tx_id: i64) -> Result<()> {
        if self.paused {
            return Err(Error::Paused);
        }
        self.transition(planned_tx_id, TxState::Building)
    }

    /// Abort an in-flight build: CAS `building` → `queued` for one tx in a single SQL
    /// statement (no read-then-write window; same write `recover_stuck_building` does per
    /// row). Returns `Ok(true)` when reverted, `Ok(false)` when the tx is no longer
    /// `building` — the caller must then leave the state alone. This is the ONLY correct
    /// failure exit for a build (audit N7): the pre-fix route demoted via
    /// `transition(Failed)` + `transition(Queued)`, edges also legal from `signed` and
    /// `broadcasting`, so a build error against a live tx rolled it back to `queued`.
    pub fn abort_build(&self, planned_tx_id: i64) -> Result<bool> {
        let changed = self.store.conn().execute(
            "UPDATE planned_txs SET state = 'queued', updated_at = strftime('%s','now')
             WHERE id = ?1 AND state = 'building'",
            [planned_tx_id],
        )?;
        Ok(changed == 1)
    }

    /// [`Self::abort_build`] with an identity CAS: the revert lands only on the exact build
    /// this caller started (audit N3). The build path releases every lock across its
    /// network phase, so by failure time the row may belong to a different build (crash
    /// recovery re-queued it and another builder claimed it) — a state-only CAS would then
    /// revert someone else's in-flight build.
    pub fn abort_build_identified(&self, planned_tx_id: i64, expected_identity: &str) -> Result<bool> {
        let changed = self.store.conn().execute(
            "UPDATE planned_txs SET state = 'queued', updated_at = strftime('%s','now')
             WHERE id = ?1 AND state = 'building' AND identity = ?2",
            rusqlite::params![planned_tx_id, expected_identity],
        )?;
        Ok(changed == 1)
    }

    /// Record a built PSBT and move `building` → `awaiting_signature` (lock-held callers:
    /// the identity is read and CASed inside one mutex-serialized call). The deferred build
    /// path uses [`Self::record_psbt_built_identified`] with the identity it captured
    /// before releasing its locks.
    pub fn record_psbt_built(&self, planned_tx_id: i64, psbt_base64: &str) -> Result<()> {
        let ident = self.tx_identity(planned_tx_id)?;
        self.record_psbt_built_identified(planned_tx_id, psbt_base64, &ident)
    }

    /// Record a built PSBT and move `building` → `awaiting_signature`, atomically, bound to
    /// `expected_identity` (audit N3 + §7 note 37): blob insert and state transition are one
    /// transaction, so an identity/state mismatch leaves NO orphaned unsigned blob behind —
    /// pre-fix, the stale blob became the newest row every later reader trusted. On success
    /// the row's identity is ROTATED: a new unsigned PSBT is new content, and any write
    /// still holding the old nonce (a stale device session for the previous build) must
    /// fail its CAS from now on.
    pub fn record_psbt_built_identified(
        &self,
        planned_tx_id: i64,
        psbt_base64: &str,
        expected_identity: &str,
    ) -> Result<()> {
        let conn = self.store.conn();
        // D56: the input total and fee are persisted on the row from the PSBT itself
        // (witness_utxo / non_witness_utxo values minus outputs — what the signing device
        // shows), so no later reader depends on the `utxos` rows the confirm pass prunes.
        // Re-set on every rebuild; NULL ("unknown") when the blob does not parse.
        let (input_sats, fee_sats) = match store::psbt_amounts(psbt_base64) {
            Some(a) => (Some(a.input_sats as i64), Some(a.fee_sats as i64)),
            None => (None, None),
        };
        let tx = conn.unchecked_transaction()?;
        // CAS first, blob second: a refused transition never even attempts the insert
        // (and a row that vanished surfaces as TxNotFound, not as a foreign-key error).
        let changed = tx.execute(
            "UPDATE planned_txs SET state = 'awaiting_signature', identity = ?2,
                    input_sats = ?4, fee_sats = ?5, updated_at = strftime('%s','now')
             WHERE id = ?1 AND state = 'building' AND identity = ?3",
            rusqlite::params![planned_tx_id, fresh_identity(), expected_identity, input_sats, fee_sats],
        )?;
        if changed == 0 {
            drop(tx); // rollback
            let from = self.tx_state(planned_tx_id)?;
            return Err(Error::IllegalTransition {
                tx_id: planned_tx_id,
                from: from.db_str().to_string(),
                to: TxState::AwaitingSignature.db_str().to_string(),
            });
        }
        tx.execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'unsigned', ?2)",
            rusqlite::params![planned_tx_id, psbt_base64],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Record a signed result for an `awaiting_signature` tx — blob, locally computed txid,
    /// and the `signed` transition in ONE transaction (audit F3 / §7 notes 20+37: the
    /// pre-fix paths wrote blob, txid, and state as separate statements, and both sign
    /// routes inserted the blob BEFORE the transition, so a refused transition left an
    /// orphaned signed blob as the newest row the broadcaster would send). The CAS binds
    /// the write to `expected_identity`: a device session returns minutes later, and the
    /// row it read may since have been reset or rebuilt (audit N3).
    ///
    /// Persisting the txid at sign time is load-bearing (audit F3): every later phase —
    /// broadcast leases, confirm-by-txid, crash recovery — keys on it, and a `broadcasting`
    /// row with a NULL txid was skipped by the confirm pass forever.
    ///
    /// D128: on a started plan a send is only ever signed again after a retry (Start needs
    /// every send signed), so it is back in line when signing finishes: it gets a fresh send
    /// window from `now_unix`, in the same transaction ([`Self::give_fresh_window`]).
    pub fn record_signed(
        &self,
        planned_tx_id: i64,
        raw_hex: &str,
        txid: &str,
        expected_identity: &str,
        now_unix: u64,
    ) -> Result<()> {
        let conn = self.store.conn();
        let tx = conn.unchecked_transaction()?;
        // CAS first, blob second (see record_psbt_built_identified): a refused transition
        // leaves no orphaned signed blob, and a vanished row is TxNotFound.
        let changed = tx.execute(
            "UPDATE planned_txs SET state = 'signed', txid = ?2, updated_at = strftime('%s','now')
             WHERE id = ?1 AND state = 'awaiting_signature' AND identity = ?3",
            rusqlite::params![planned_tx_id, txid, expected_identity],
        )?;
        if changed == 0 {
            drop(tx); // rollback
            let from = self.tx_state(planned_tx_id)?;
            return Err(Error::IllegalTransition {
                tx_id: planned_tx_id,
                from: from.db_str().to_string(),
                to: TxState::Signed.db_str().to_string(),
            });
        }
        tx.execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', ?2)",
            rusqlite::params![planned_tx_id, raw_hex],
        )?;
        self.give_fresh_window(planned_tx_id, now_unix)?;
        tx.commit()?;
        Ok(())
    }

    /// Keep a multisig tx's combined, still-partial PSBT (decision #20 / D118): a new
    /// `unsigned` row holding the SAME unsigned transaction with the signatures gathered so
    /// far, which every reader of "the tx's PSBT" (the download for the next cosigner, the
    /// next merge) then takes as the newest. Written only while the row is
    /// `awaiting_signature` under `expected_identity`, in one statement pair (CAS first,
    /// blob second — see [`Self::record_psbt_built_identified`]). The state does not change
    /// and the identity is NOT rotated: the transaction is the one that was built, and the
    /// signatures already held stay valid for it.
    pub fn record_partial_signatures(
        &self,
        planned_tx_id: i64,
        psbt_base64: &str,
        expected_identity: &str,
    ) -> Result<()> {
        let conn = self.store.conn();
        let tx = conn.unchecked_transaction()?;
        // A no-op write as the CAS: `updated_at` is the row's last state/window change,
        // which a signature is not.
        let changed = tx.execute(
            "UPDATE planned_txs SET identity = identity
             WHERE id = ?1 AND state = 'awaiting_signature' AND identity = ?2",
            rusqlite::params![planned_tx_id, expected_identity],
        )?;
        if changed == 0 {
            drop(tx); // rollback
            let from = self.tx_state(planned_tx_id)?;
            return Err(Error::IllegalTransition {
                tx_id: planned_tx_id,
                from: from.db_str().to_string(),
                to: TxState::AwaitingSignature.db_str().to_string(),
            });
        }
        tx.execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'unsigned', ?2)",
            rusqlite::params![planned_tx_id, psbt_base64],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Sign all txs currently `awaiting_signature` for a plan (batch-signing), using `signer`.
    /// Returns the number signed. On-device reject moves a tx back to `queued` (not an error).
    /// `now_unix` is when each signature is recorded ([`Self::record_signed`]).
    pub fn sign_ready_batch(&self, plan_id: i64, signer: &mut dyn Signer, now_unix: u64) -> Result<usize> {
        if self.paused {
            return Err(Error::Paused);
        }
        let ids = self.txs_in_state(plan_id, TxState::AwaitingSignature)?;
        let mut signed = 0;
        for id in ids {
            let psbt: String = self.store.conn().query_row(
                "SELECT psbt_base64 FROM psbts WHERE planned_tx_id = ?1 AND kind = 'unsigned' ORDER BY id DESC LIMIT 1",
                [id],
                |r| r.get(0),
            )?;
            let ident = self.tx_identity(id)?;
            let stx = signer.sign(id, &psbt)?;
            // Blob + txid + transition in one transaction, bound to the identity read with
            // the PSBT (the signer may block on user confirmation for minutes).
            self.record_signed(id, &stx.raw_hex, &stx.txid, &ident, now_unix)?;
            signed += 1;
        }
        Ok(signed)
    }

    /// Mark a `broadcasting`, `confirming`, or `conflicted` tx confirmed WITHOUT a depth
    /// observation — the regtest-only manual route. The conflicted edge exists for the
    /// race OUR tx wins after all (the competing mempool spend was evicted); the caller
    /// must have matched OUR stored txid against a block, never inferred success from the
    /// input set (Fix D). The scheduler's depth-aware path is [`Self::record_confirmation`].
    ///
    /// Gated on the pause flag (audit F4 / §7 note 33): the UI promises "confirmations are
    /// frozen" while paused, and a confirmation is a fund-critical state change — a paused
    /// engine records none, from any caller.
    pub fn mark_confirmed(&self, planned_tx_id: i64) -> Result<()> {
        if self.paused {
            return Err(Error::Paused);
        }
        self.transition(planned_tx_id, TxState::Confirmed)
    }

    /// Record one beat's observation that OUR txid sits in block `height` (`block_hash`)
    /// with `confirmations` blocks on top (tip - height + 1), against the network's
    /// required `depth` (audit F4). Below depth the tx becomes — or stays — `confirming`;
    /// at depth it becomes `confirmed`. Legal from `broadcasting` and `conflicted` (the
    /// txid-matched promotion), from `confirming` (depth growing), and — the row-level
    /// edge — from ANY pre-broadcast state when the row carries the `exposed_at` marker
    /// (post-remediation M1 / audit F06: a server-claimed failure of a tx it relayed, in
    /// whatever workflow state the strike-out, a retry or a rebuild left the row). A
    /// pre-broadcast row WITHOUT the marker is refused with [`Error::IllegalTransition`]:
    /// nobody has its bytes, so a block cannot hold them (Fix D).
    /// Returns the state the row is in afterwards. An already-`confirmed` row is left
    /// alone. Paused → [`Error::Paused`], nothing written. The caller is responsible for
    /// having tied `block_hash` to a header it verified — this records, it does not judge.
    pub fn record_confirmation(
        &self,
        planned_tx_id: i64,
        height: u32,
        block_hash: &str,
        confirmations: u32,
        depth: u32,
    ) -> Result<TxState> {
        if self.paused {
            return Err(Error::Paused);
        }
        let target = if confirmations >= depth.max(1) {
            TxState::Confirmed
        } else {
            TxState::Confirming
        };
        let current = self.tx_state(planned_tx_id)?;
        if current == TxState::Confirmed {
            return Ok(TxState::Confirmed);
        }
        if current != target {
            if current.is_network_exposed() {
                self.transition(planned_tx_id, target)?;
            } else {
                self.promote_exposed_row(planned_tx_id, current, target)?;
            }
        }
        self.store.conn().execute(
            "UPDATE planned_txs SET confirmed_height = ?2, confirmed_block_hash = ?3,
                    confirmations = ?4, exposed_at = COALESCE(exposed_at, strftime('%s','now')),
                    updated_at = strftime('%s','now')
             WHERE id = ?1",
            rusqlite::params![planned_tx_id, height as i64, block_hash, confirmations as i64],
        )?;
        Ok(target)
    }

    /// The row-level promotion edge (post-remediation M1 / audit F06): move a row in a
    /// pre-broadcast state (`current`, read by the caller) into `target`
    /// (`confirming`/`confirmed`) — legal ONLY because the row's signed bytes were handed
    /// to a server (`exposed_at`) under a txid the caller has just matched against a
    /// verified block. One CAS statement on state + marker + txid, so a never-sent row
    /// (no marker) or a row that moved on under us is refused as an
    /// [`Error::IllegalTransition`] rather than silently confirmed. Not a state edge of
    /// [`TxState::can_transition_to`] on purpose: `queued → confirmed` must stay illegal
    /// for the pure machine (Fix D), and this helper is its single, marker-checking taker.
    fn promote_exposed_row(&self, planned_tx_id: i64, current: TxState, target: TxState) -> Result<()> {
        debug_assert!(!current.is_network_exposed());
        debug_assert!(matches!(target, TxState::Confirming | TxState::Confirmed));
        let changed = self.store.conn().execute(
            "UPDATE planned_txs SET state = ?1, updated_at = strftime('%s','now')
             WHERE id = ?2 AND state = ?3 AND exposed_at IS NOT NULL AND txid IS NOT NULL",
            rusqlite::params![target.db_str(), planned_tx_id, current.db_str()],
        )?;
        if changed == 0 {
            return Err(Error::IllegalTransition {
                tx_id: planned_tx_id,
                from: current.db_str().to_string(),
                to: target.db_str().to_string(),
            });
        }
        tracing::info!(
            planned_tx_id,
            from = current.db_str(),
            to = target.db_str(),
            "exposed row promoted by a block observation (its signed bytes had left this machine)"
        );
        Ok(())
    }

    /// A `confirming` tx's block dropped out of the chain (reorg) and no input of ours is
    /// spent elsewhere: back to `broadcasting`, observation cleared (audit F4; the design
    /// promised "reorg → re-queued" — the signed tx is still valid, so the watched
    /// broadcasting state, where the scheduler re-sends the SAME hex if it left the
    /// mempool, honors that intent without re-signing over a live tx). Any other state is
    /// an [`Error::IllegalTransition`]. Paused → [`Error::Paused`].
    pub fn record_reorg(&self, planned_tx_id: i64) -> Result<()> {
        if self.paused {
            return Err(Error::Paused);
        }
        self.transition(planned_tx_id, TxState::Broadcasting)?;
        self.store.conn().execute(
            "UPDATE planned_txs SET confirmed_height = NULL, confirmed_block_hash = NULL,
                    confirmations = 0, updated_at = strftime('%s','now')
             WHERE id = ?1",
            [planned_tx_id],
        )?;
        Ok(())
    }

    /// The last confirmation observation for a tx: `(height, block hash, confirmations)`,
    /// `None` when it has not been seen in a block.
    pub fn confirmation_observation(
        &self,
        planned_tx_id: i64,
    ) -> Result<Option<(u32, String, u32)>> {
        let row: (Option<i64>, Option<String>, i64) = self.store.conn().query_row(
            "SELECT confirmed_height, confirmed_block_hash, confirmations FROM planned_txs WHERE id = ?1",
            [planned_tx_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).map_err(|_| Error::TxNotFound(planned_tx_id))?;
        Ok(match row {
            (Some(h), Some(hash), c) => Some((h as u32, hash, c as u32)),
            _ => None,
        })
    }

    /// Mark a broadcasting — or confirming, after a reorg — tx CONFLICTED: a planned input
    /// was spent by a different transaction, so ours can never confirm unless that
    /// competitor is evicted. Distinct from confirmed — surfaced loudly. Paused →
    /// [`Error::Paused`] (the conflict is re-detected on the next unpaused beat).
    pub fn mark_conflicted(&self, planned_tx_id: i64) -> Result<()> {
        if self.paused {
            return Err(Error::Paused);
        }
        self.transition(planned_tx_id, TxState::Conflicted)
    }

    /// Mark a `signed` tx failed after repeated broadcast strikes. CAS on `state='signed'`
    /// so a concurrent successful broadcast (which moved the tx to `broadcasting`) can never
    /// be flipped to failed. Returns `Ok(true)` when marked, `Ok(false)` when the race was
    /// lost — the caller drops the failure silently. Other active states go through
    /// [`Self::transition`] explicitly; this helper exists for the broadcast-strike path.
    pub fn mark_failed(&self, planned_tx_id: i64) -> Result<bool> {
        let changed = self.store.conn().execute(
            "UPDATE planned_txs SET state = 'failed', updated_at = strftime('%s','now')
             WHERE id = ?1 AND state = 'signed'",
            [planned_tx_id],
        )?;
        Ok(changed == 1)
    }

    /// Retry a `failed` tx, with its broadcast-strike counter cleared (a retry is a fresh
    /// start, not strike 4). Returns the state the row is in afterwards:
    ///
    /// - a failure whose signed bytes NEVER left this machine (a build or sign error — no
    ///   `exposed_at`) goes back to `queued` for a rebuild;
    /// - a failure whose signed bytes WERE handed to a server (`exposed_at` set, txid and
    ///   signed blob on the row — the broadcast strike-out) goes back to `signed` (audit
    ///   F06): the SAME bytes are re-sent at the next window, exactly as an evicted
    ///   `broadcasting` tx is re-sent (audit F3). A rebuild would re-sign over a
    ///   transaction the server may hold — and may yet relay or mine — and the rebuilt
    ///   form would overwrite the row's txid, the only key the confirm pass watches the
    ///   original under. Either way the row stays under the confirm pass's exposure watch
    ///   ([`Self::exposed_unsettled`]) and under the reset gate.
    ///
    /// Any other state is an illegal-transition error — retry exists to exit stuck states,
    /// nothing else. `conflicted` is deliberately NOT retryable (audit N5): a conflicted tx
    /// was broadcast and can still confirm; re-queuing it would rebuild/re-sign over a live
    /// network-exposed tx and let a subsequent reset erase it. Conflicts resolve by waiting
    /// (the scheduler promotes OUR txid if it wins) or by the acknowledged plan-reset
    /// release once the competing spend has confirmed.
    ///
    /// The row's `exposed_at` marker is never cleared by a retry.
    ///
    /// D128: a retried send gets a fresh send window the moment it is back in line — one
    /// gap at the plan's current pace from then ([`Self::give_fresh_window`]). A re-sent
    /// failure is back in line now (`now_unix`), in the same transaction as the retry; a
    /// re-queued one when it is signed again ([`Self::record_signed`]). Its old window has
    /// usually passed, and kept, it would make the catch-up move every waiting send later.
    pub fn retry(&self, planned_tx_id: i64, now_unix: u64) -> Result<TxState> {
        let current = self.tx_state(planned_tx_id)?;
        if !matches!(current, TxState::Failed) {
            return Err(Error::IllegalTransition {
                tx_id: planned_tx_id,
                from: current.db_str().to_string(),
                to: TxState::Queued.db_str().to_string(),
            });
        }
        // The row-level `failed → signed` edge: CAS on state + marker + txid + a signed
        // blob, in one statement — a row that matches re-enters the broadcast queue with
        // the bytes the network already saw.
        let conn = self.store.conn();
        let tx = conn.unchecked_transaction()?;
        let resent = tx.execute(
            "UPDATE planned_txs SET state = 'signed', broadcast_failures = 0,
                    updated_at = strftime('%s','now')
             WHERE id = ?1 AND state = 'failed' AND exposed_at IS NOT NULL AND txid IS NOT NULL
               AND EXISTS (SELECT 1 FROM psbts WHERE planned_tx_id = ?1 AND kind = 'signed')",
            [planned_tx_id],
        )?;
        if resent == 1 {
            self.give_fresh_window(planned_tx_id, now_unix)?;
            tx.commit()?;
            tracing::info!(planned_tx_id, "retry of an exposed failure: back to signed — the same bytes are re-sent, nothing is rebuilt");
            return Ok(TxState::Signed);
        }
        // Never exposed: back to `queued` for a rebuild, its strikes cleared — in the same
        // transaction, so a row is never re-queued with its old strikes.
        self.transition(planned_tx_id, TxState::Queued)?;
        tx.execute("UPDATE planned_txs SET broadcast_failures = 0 WHERE id = ?1", [planned_tx_id])?;
        tx.commit()?;
        Ok(TxState::Queued)
    }

    /// D128: give a send that is back in line after a retry a fresh send window — one gap
    /// drawn at the plan's current pace ([`Self::current_pace`]) from `now_unix` — through
    /// the one window write; the other waiting sends keep theirs. On an un-started plan
    /// nothing moves (Start lays the schedule), nor for a stopped send (it waits for the
    /// user; Send anyway gives it its window). Runs inside the caller's transaction: a
    /// refused write fails the caller, which rolls back with it.
    fn give_fresh_window(&self, planned_tx_id: i64, now_unix: u64) -> Result<()> {
        let plan_id: i64 = self.store.conn().query_row(
            "SELECT plan_id FROM planned_txs WHERE id = ?1", [planned_tx_id], |r| r.get(0))?;
        if !self.plan_started(plan_id)? {
            return Ok(());
        }
        let Some(row) = self.waiting_sends(plan_id)?.into_iter().find(|r| r.id == planned_tx_id) else {
            return Ok(());
        };
        let pace = planner::Dial::new(self.current_pace(plan_id)?.current)?;
        let &(not_before, not_after) = planner::draw::Draw::pace(1, pace, now_unix)
            .windows()
            .first()
            .ok_or_else(|| Error::Invariant("a draw of one send drew no window".into()))?;
        match self.move_windows(plan_id, &[WindowMove::to(&row, not_before, not_after)]) {
            Ok(_) => {}
            Err(Error::WindowsChanged { .. }) => {
                return Err(Error::Invariant(format!(
                    "retry: tx {planned_tx_id} changed while its fresh window was written")));
            }
            Err(e) => return Err(e),
        }
        tracing::info!(planned_tx_id, plan_id, pace = pace.value(),
            "retried send back in line (D128): a fresh window one gap at the current pace from now");
        Ok(())
    }

    /// Recover crash-orphaned `building` rows: a crash between `begin_build` and
    /// `record_psbt_built` leaves a tx stuck in `building` with no in-process revert to run.
    /// CAS-transitions every such row back to `queued` (safe — a build never broadcasts) and
    /// returns the recovered ids. A row that changed state under us (0 rows matched) is
    /// skipped: whoever changed it won the race.
    pub fn recover_stuck_building(&self) -> Result<Vec<i64>> {
        let mut stmt = self
            .store
            .conn()
            .prepare("SELECT id FROM planned_txs WHERE state = 'building' ORDER BY id")?;
        let ids = stmt
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<Vec<i64>, _>>()?;
        let mut recovered = Vec::new();
        for id in ids {
            let changed = self.store.conn().execute(
                "UPDATE planned_txs SET state = 'queued', updated_at = strftime('%s','now')
                 WHERE id = ?1 AND state = 'building'",
                [id],
            )?;
            if changed == 1 {
                tracing::info!(planned_tx_id = id, "recovered stuck building tx back to queued");
                recovered.push(id);
            }
        }
        Ok(recovered)
    }

    /// Progress summary for a plan: (confirmed, total).
    pub fn progress(&self, plan_id: i64) -> Result<(usize, usize)> {
        let total: i64 = self.store.conn().query_row(
            "SELECT count(*) FROM planned_txs WHERE plan_id = ?1",
            [plan_id],
            |r| r.get(0),
        )?;
        let confirmed: i64 = self.store.conn().query_row(
            "SELECT count(*) FROM planned_txs WHERE plan_id = ?1 AND state = 'confirmed'",
            [plan_id],
            |r| r.get(0),
        )?;
        Ok((confirmed as usize, total as usize))
    }

    /// The gap limit the destination wallet's software needs to be sure to find every coin
    /// of `plan_id`, whatever order its sends confirm in (D153): the highest destination
    /// address index the plan pays, plus one. `None` when the usual limit
    /// ([`STANDARD_GAP_LIMIT`]) already covers it, when the plan pays nothing, and when the
    /// index of an address it pays is not known.
    ///
    /// Why the highest index and not a count: a wallet scanning with gap limit `g` always
    /// looks at its first `g` addresses, so `highest + 1` finds every address of the plan
    /// with none of the others used yet. It can be more than a wallet needs (a second plan
    /// paying 100 to 111 over a first that is all paid would be found at 20), but the vault
    /// cannot tell which lower addresses hold coins at the moment the wallet is opened.
    ///
    /// The index is the one recorded with the handout (`addresses.derivation_index`, on
    /// the receive chain: a plan pays no change address). A row written before that
    /// column existed reads index 0; such a row, and an address with no row, is "not
    /// known", because a number that is too low is the one unsafe answer.
    pub fn destination_gap_limit(&self, plan_id: i64) -> Result<Option<i64>> {
        let conn = self.store.conn();
        let mut stmt = conn.prepare("SELECT spec FROM planned_txs WHERE plan_id = ?1")?;
        let specs: Vec<String> = stmt.query_map([plan_id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        let mut highest: Option<i64> = None;
        for spec in &specs {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(spec) else { return Ok(None) };
            for output in v["outputs"].as_array().map(Vec::as_slice).unwrap_or_default() {
                let Some(address) = output["to_address"].as_str() else { return Ok(None) };
                let row: Option<(String, i64)> = conn
                    .query_row("SELECT derivation, derivation_index FROM addresses WHERE address = ?1", [address], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .optional()?;
                match row {
                    Some((derivation, index)) if derivation == format!("external/{index}") => {
                        highest = Some(highest.map_or(index, |h| h.max(index)));
                    }
                    _ => return Ok(None),
                }
            }
        }
        Ok(highest.map(|h| h + 1).filter(|needed| *needed > STANDARD_GAP_LIMIT))
    }

    // --- explicit Start (D55) --------------------------------------------

    /// Whether the plan's schedule is live: `plans.started_at` is set. A missing plan
    /// answers `false` (nothing of it can be due).
    pub fn plan_started(&self, plan_id: i64) -> Result<bool> {
        match self.plan_started_at(plan_id) {
            Ok(v) => Ok(v.is_some()),
            Err(Error::PlanNotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// `plans.started_at` — the unix time Start was pressed (or the creation time, for a
    /// plan backfilled by the v11 migration); `None` while the plan waits for Start.
    /// `PlanNotFound` when the plan row does not exist.
    pub fn plan_started_at(&self, plan_id: i64) -> Result<Option<u64>> {
        let row: Option<Option<i64>> = self
            .store
            .conn()
            .query_row("SELECT started_at FROM plans WHERE id = ?1", [plan_id], |r| r.get(0))
            .optional()?;
        match row {
            Some(v) => Ok(v.map(|t| t.max(0) as u64)),
            None => Err(Error::PlanNotFound(plan_id)),
        }
    }

    /// Press Start on a plan (D55): the schedule's clock starts NOW. Every window moves
    /// forward by `now - anchor` where the anchor is the plan's creation time — the moment
    /// the planner's clock started — so the first window opens at Start + the offset the
    /// planner drew for it, and every gap the user reviewed is preserved exactly. Sets
    /// `started_at` in the same transaction.
    ///
    /// The plan gate runs first ([`Self::plan_gate`], [`PlanGate::start`]): refused (nothing
    /// written) when the plan is already started, completed, has any row not in `signed`
    /// ("N transaction(s) still need a signature"), has no rows, or has a live broadcast
    /// lease. Also refused when any row fails its identity/bounds CAS (the read and the write happen
    /// under the caller's store lock, so a miss means the plan changed under a stale read).
    pub fn start_plan(&self, plan_id: i64, now_unix: u64) -> Result<StartOutcome> {
        let created_at: i64 = self
            .store
            .conn()
            .query_row("SELECT created_at FROM plans WHERE id = ?1", [plan_id], |r| r.get(0))
            .optional()?
            .ok_or(Error::PlanNotFound(plan_id))?;
        self.start_plan_anchored(plan_id, now_unix, created_at.max(0) as u64)
    }

    /// [`Self::start_plan`] with an explicit schedule anchor (the unix time the windows were
    /// laid against). Production uses the plan's creation time; tests that plan on a
    /// synthetic clock pass that clock.
    pub fn start_plan_anchored(&self, plan_id: i64, now_unix: u64, anchor_unix: u64) -> Result<StartOutcome> {
        if let Verdict::Refused(reason) = self.plan_gate(plan_id)?.start() {
            return Err(reason.into_error(plan_id));
        }
        let refuse = |reason: String| Error::PlanNotStartable { plan_id, reason };
        let total: i64 = self.store.conn().query_row(
            "SELECT count(*) FROM planned_txs WHERE plan_id = ?1", [plan_id], |r| r.get(0))?;
        let rows = self.waiting_sends(plan_id)?;
        if rows.len() as i64 != total {
            return Err(refuse("the plan changed while it was being started — retry".into()));
        }
        let delta = now_unix as i64 - anchor_unix as i64;
        let tx = self.store.conn().unchecked_transaction()?;
        let moves: Vec<WindowMove> = rows.iter().map(|r| WindowMove::shift(r, delta)).collect();
        let shifted = match self.move_windows(plan_id, &moves) {
            Ok(n) => n,
            Err(Error::WindowsChanged { changed, .. }) => {
                drop(tx); // rollback: a row changed under a stale read
                return Err(refuse(format!(
                    "{changed} transaction(s) changed while the plan was being started — retry"
                )));
            }
            Err(e) => return Err(e),
        };
        let changed = tx.execute(
            "UPDATE plans SET started_at = ?1 WHERE id = ?2 AND started_at IS NULL",
            rusqlite::params![now_unix as i64, plan_id],
        )?;
        if changed == 0 {
            drop(tx);
            return Err(Error::PlanAlreadyStarted { plan_id, started_at: now_unix });
        }
        tx.commit()?;
        let first_opens_at = rows.iter().map(|r| r.not_before + delta).min().unwrap_or(now_unix as i64);
        let last_closes_at = rows.iter().map(|r| r.not_after + delta).max().unwrap_or(now_unix as i64);
        tracing::info!(plan_id, shifted, delta_secs = delta, "plan started (D55): schedule anchored to now");
        Ok(StartOutcome { plan_id, started_at: now_unix, shifted, delta_secs: delta, first_opens_at, last_closes_at })
    }

    // --- changing the pace of a started plan (D126) ---------------------------

    /// The plan gate of `plan_id`: whether it may start, change pace or be redrawn right
    /// now, and if not, why. Writes nothing. The preview formats
    /// this answer and the action runs it first, so the two never disagree. A missing plan
    /// is [`Error::PlanNotFound`].
    ///
    /// Change pace is refused, in this order: a completed plan; a plan not started (its
    /// windows are placeholders Start anchors); a live broadcast lease — a send going out
    /// right now keeps its old window, and if that send then failed, its lapsed window would
    /// make the scheduler's catch-up push the whole new schedule later, so the change waits
    /// the minute for the lease to settle and every waiting send always moves together; no
    /// signed send waiting. Redraw: see [`Self::redraw_plan`].
    pub fn plan_gate(&self, plan_id: i64) -> Result<PlanGate> {
        let (status, started_at): (String, Option<i64>) = self
            .store
            .conn()
            .query_row("SELECT status, started_at FROM plans WHERE id = ?1", [plan_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
            .ok_or(Error::PlanNotFound(plan_id))?;
        let start = self.start_verdict(plan_id, &status, started_at)?;
        let change_pace = if status == "completed" {
            Verdict::Refused(PaceRefusal::Finished)
        } else if started_at.is_none() {
            Verdict::Refused(PaceRefusal::NotStarted)
        } else if self.live_lease_count(plan_id)? > 0 {
            Verdict::Refused(PaceRefusal::SendGoingOut)
        } else if self.waiting_sends(plan_id)?.is_empty() {
            Verdict::Refused(PaceRefusal::NothingWaiting)
        } else {
            Verdict::Allowed
        };
        let redraw = self.redraw_verdict(plan_id, &status, started_at)?;
        let current_pace = self.current_pace(plan_id)?.current;
        Ok(PlanGate { plan_id, current_pace, change_pace, start, redraw })
    }

    /// The plan gate's start answer (D55): refused, in this order, when the plan was started
    /// already, is completed, has any transaction not `signed` (counted and named by state),
    /// has no transactions, or has a live broadcast lease (a send going out).
    fn start_verdict(&self, plan_id: i64, status: &str, started_at: Option<i64>) -> Result<Verdict<StartRefusal>> {
        if let Some(t) = started_at {
            return Ok(Verdict::Refused(StartRefusal::AlreadyStarted { started_at: t.max(0) as u64 }));
        }
        if status == "completed" {
            return Ok(Verdict::Refused(StartRefusal::Finished));
        }
        let mut stmt = self.store.conn().prepare(
            "SELECT state, count(*) FROM planned_txs WHERE plan_id = ?1 AND state != 'signed' GROUP BY state ORDER BY state",
        )?;
        let states: Vec<(String, i64)> = stmt
            .query_map([plan_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        if !states.is_empty() {
            return Ok(Verdict::Refused(StartRefusal::Unsigned { states }));
        }
        let total: i64 = self.store.conn().query_row(
            "SELECT count(*) FROM planned_txs WHERE plan_id = ?1", [plan_id], |r| r.get(0))?;
        if total == 0 {
            return Ok(Verdict::Refused(StartRefusal::NoTransactions));
        }
        let leases = self.live_lease_count(plan_id)?;
        if leases > 0 {
            return Ok(Verdict::Refused(StartRefusal::SendGoingOut { leases }));
        }
        Ok(Verdict::Allowed)
    }

    /// Change the pace of a started plan from its current pace ([`Self::current_pace`]) to
    /// `to_pace` (D126), applying the given `schedule` (D127): window `i` goes to the
    /// waiting send `schedule.sends[i]`. The plan gate runs first ([`Self::plan_gate`],
    /// [`PlanGate::change_pace_to`]); its refusal is [`Error::PaceRefused`] with nothing
    /// written. Then, inside the change's transaction, the waiting sends are read
    /// ([`Self::waiting_sends`]); when they are not exactly `schedule.sends` in that order
    /// the change is refused ([`Error::WaitingSendsChanged`]) with nothing written.
    ///
    /// Only the windows move: each row is CASed on its identity nonce, the `signed` state
    /// and the bounds it was read with, and the UPDATE touches `not_before`, `not_after` and
    /// `updated_at` — never the signed bytes, the amounts, the fee, the addresses or the
    /// state. A schedule with a different number of windows and sends, or with a window
    /// that does not open in the future and close after it opens, is refused
    /// ([`Error::PaceNotChangeable`]) before anything is written.
    ///
    /// The change records itself: the `plan.repaced` event — the only record of the current
    /// pace ([`Self::current_pace`]) — is written in the SAME transaction as the windows,
    /// followed by `account(&outcome)`, the caller's account of the change
    /// (`moved=… … paused=…`). A single CAS miss rolls back the windows and the record
    /// together ([`Error::PaceNotChangeable`]).
    pub fn repace_plan(
        &self,
        plan_id: i64,
        now_unix: u64,
        to_pace: u8,
        schedule: &DrawForSends,
        account: impl FnOnce(&RepaceOutcome) -> String,
    ) -> Result<RepaceOutcome> {
        let gate = self.plan_gate(plan_id)?;
        if let Verdict::Refused(reason) = gate.change_pace_to(to_pace) {
            return Err(Error::PaceRefused { plan_id, reason });
        }
        let from_pace = gate.current_pace;
        let DrawForSends { sends, windows } = schedule;
        if windows.len() != sends.len() {
            return Err(Error::PaceNotChangeable {
                plan_id,
                reason: format!("internal: {} windows drawn for {} sends — nothing was moved", windows.len(), sends.len()),
            });
        }
        // The read, the record and the windows in one transaction; returning early drops
        // (rolls back) it.
        let tx = self.store.conn().unchecked_transaction()?;
        let rows = self.waiting_sends(plan_id)?;
        if !rows.iter().map(|r| r.id).eq(sends.iter().copied()) {
            return Err(Error::WaitingSendsChanged { plan_id });
        }
        let now = now_unix as i64;
        if let Some((nb, na)) = windows.iter().find(|(nb, na)| *nb <= now || *na <= *nb) {
            return Err(Error::PaceNotChangeable {
                plan_id,
                reason: format!("internal: drawn window {nb}..{na} is not in the future — nothing was moved"),
            });
        }
        let moves: Vec<WindowMove> = rows.iter().zip(windows).map(|(r, &(nb, na))| WindowMove::to(r, nb, na)).collect();
        let outcome = RepaceOutcome {
            plan_id,
            moved: moves.len(),
            first_opens_at: windows.iter().map(|w| w.0).min().unwrap_or(now),
            last_opens_at: windows.iter().map(|w| w.0).max().unwrap_or(now),
            last_closes_at: windows.iter().map(|w| w.1).max().unwrap_or(now),
            from_pace,
            to_pace,
        };
        self.record_pace_change(&outcome, &account(&outcome))?;
        match self.move_windows(plan_id, &moves) {
            Ok(_) => {}
            Err(Error::WindowsChanged { .. }) => {
                return Err(Error::PaceNotChangeable {
                    plan_id,
                    reason: "a send changed while the pace was being changed — nothing was moved; try again".into(),
                });
            }
            Err(e) => return Err(e),
        }
        tx.commit()?;
        tracing::info!(plan_id, moved = outcome.moved, "pace changed (D126): fresh windows on every waiting send");
        Ok(outcome)
    }

    /// Record a successful broadcast: `signed → broadcasting` + txid + strike reset in ONE
    /// statement (audit F3 — state and txid used to be two autocommit statements, so a
    /// crash between them minted a `broadcasting` row with a NULL txid that the confirm
    /// pass skipped forever; single-statement = atomic by construction). A crash BEFORE
    /// this leaves the tx `signed` (plus its durable lease), and re-broadcast is
    /// network-idempotent.
    pub fn record_broadcast(&self, planned_tx_id: i64, txid: &str) -> Result<()> {
        let changed = self.store.conn().execute(
            "UPDATE planned_txs SET state = 'broadcasting', txid = ?1, broadcast_failures = 0,
                    exposed_at = COALESCE(exposed_at, strftime('%s','now')),
                    updated_at = strftime('%s','now')
             WHERE id = ?2 AND state = 'signed'",
            rusqlite::params![txid, planned_tx_id],
        )?;
        if changed == 0 {
            let from = self.tx_state(planned_tx_id)?; // TxNotFound if the row is gone
            return Err(Error::IllegalTransition {
                tx_id: planned_tx_id,
                from: from.db_str().to_string(),
                to: TxState::Broadcasting.db_str().to_string(),
            });
        }
        Ok(())
    }

    // --- durable broadcast leases (audit F2) ------------------------------

    /// Acquire the durable broadcast lease for a `signed` tx, in one transaction with the
    /// txid persist: after this commits, the vault holds a durable record — lease row plus
    /// txid on the planned tx — that this exact transaction (id + identity) is about to be
    /// handed to the network by THIS vault (uuid). Returns `Ok(false)` (nothing written)
    /// when the row moved on (identity/state CAS failed) or another pass already holds the
    /// lease — the lease's PRIMARY KEY doubles as the in-flight gate, so a manual tick and
    /// a scheduler beat can never both send the same tx.
    ///
    /// The lease is what makes the F2 races closable: `/plan/reset` refuses while any lease
    /// is live (the tx may already be on the wire even though its state still says
    /// `signed`), the post-I/O write commits only under a still-valid lease, and a crash
    /// leaves the lease for the next beat to resolve via `transaction_known` (M2). The lease
    /// does NOT stamp `exposed_at` — [`Self::mark_exposed`] does, right before the send.
    pub fn acquire_broadcast_lease(
        &self,
        planned_tx_id: i64,
        expected_identity: &str,
        vault_uuid: &str,
        txid: &str,
    ) -> Result<bool> {
        let conn = self.store.conn();
        let tx = conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE planned_txs SET txid = ?2, updated_at = strftime('%s','now')
             WHERE id = ?1 AND state = 'signed' AND identity = ?3",
            rusqlite::params![planned_tx_id, txid, expected_identity],
        )?;
        if changed == 0 {
            return Ok(false); // implicit rollback on drop
        }
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO broadcast_leases (planned_tx_id, identity, vault_uuid, txid)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![planned_tx_id, expected_identity, vault_uuid, txid],
        )?;
        if inserted == 0 {
            return Ok(false); // another pass holds the lease — not ours to send
        }
        tx.commit()?;
        Ok(true)
    }

    /// Commit a broadcast result under a still-valid lease: verifies the lease row matches
    /// (id, identity, vault uuid, txid), records the broadcast atomically, and consumes the
    /// lease — all in one transaction. `Ok(false)` = the lease no longer binds (vault
    /// switched, row rebuilt, lease resolved by recovery): NOTHING is written, and the
    /// caller must drop the result on the floor rather than land it by bare id (audit F2).
    pub fn record_broadcast_leased(
        &self,
        planned_tx_id: i64,
        txid: &str,
        expected_identity: &str,
        vault_uuid: &str,
    ) -> Result<bool> {
        let conn = self.store.conn();
        let tx = conn.unchecked_transaction()?;
        let lease_ok: i64 = tx.query_row(
            "SELECT count(*) FROM broadcast_leases
             WHERE planned_tx_id = ?1 AND identity = ?2 AND vault_uuid = ?3 AND txid = ?4",
            rusqlite::params![planned_tx_id, expected_identity, vault_uuid, txid],
            |r| r.get(0),
        )?;
        if lease_ok == 0 {
            return Ok(false);
        }
        let changed = tx.execute(
            "UPDATE planned_txs SET state = 'broadcasting', txid = ?2, broadcast_failures = 0,
                    exposed_at = COALESCE(exposed_at, strftime('%s','now')),
                    updated_at = strftime('%s','now')
             WHERE id = ?1 AND state = 'signed' AND identity = ?3",
            rusqlite::params![planned_tx_id, txid, expected_identity],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM broadcast_leases WHERE planned_tx_id = ?1",
            [planned_tx_id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    // --- network exposure marker (post-remediation M1/M2) ------------------

    /// Stamp the durable "this row's signed bytes are about to leave this machine" marker
    /// (`exposed_at`, first hand-over time; never overwritten) on a leased `signed` row,
    /// CASed on identity. Called by the broadcast paths under a short lock RIGHT BEFORE the
    /// network send — later than the lease (a lease taken by a pass that never reached
    /// the network must not gate a reset forever) and earlier than any answer (a server
    /// that accepts the hex while claiming failure must find the marker already there).
    /// `Ok(false)` = the row moved on (not `signed`, or a different build): the caller
    /// must NOT send.
    pub fn mark_exposed(&self, planned_tx_id: i64, expected_identity: &str, at: u64) -> Result<bool> {
        let changed = self.store.conn().execute(
            "UPDATE planned_txs SET exposed_at = COALESCE(exposed_at, ?2)
             WHERE id = ?1 AND state = 'signed' AND identity = ?3",
            rusqlite::params![planned_tx_id, at as i64, expected_identity],
        )?;
        Ok(changed == 1)
    }

    /// Was this row's signed form ever handed to a server? `Some(unix_time)` of the first
    /// hand-over, whatever the row's state is now (a `failed` row struck by a lying server
    /// keeps it; so does a retried one). Route gates combine this with
    /// [`TxState::is_network_exposed`]: a row is erasable only when BOTH say no.
    pub fn exposure(&self, planned_tx_id: i64) -> Result<Option<u64>> {
        let at: Option<i64> = self.store.conn().query_row(
            "SELECT exposed_at FROM planned_txs WHERE id = ?1",
            [planned_tx_id],
            |r| r.get(0),
        ).map_err(|_| Error::TxNotFound(planned_tx_id))?;
        Ok(at.map(|a| a as u64))
    }

    /// Rows of a plan whose signed bytes were handed to a server (`exposed_at`, txid known)
    /// but whose STATE is not network-exposed — `signed` between strikes, `failed` after
    /// the strike-out, or `queued`/`building`/`awaiting_signature` after a pre-F06 retry
    /// — with the state each was read in, ordered by seq. The state-watched sets
    /// (broadcasting/confirming/conflicted) are listed by their own queries; this one
    /// closes the gap (post-remediation M1 / audit F06): a server that claimed failure may
    /// have relayed the bytes, so the confirm pass keeps watching for OUR txid in a
    /// verified block whatever the workflow did to the row since. Queried by the MARKER,
    /// never by an enumeration of states, so the next workflow edge cannot drop a watched
    /// row (the F06 hole was exactly `retry` moving a watched `failed` row to `queued`).
    pub fn exposed_unsettled(&self, plan_id: i64) -> Result<Vec<(i64, TxState)>> {
        let unexposed: Vec<String> = TxState::ALL
            .iter()
            .filter(|s| !s.is_network_exposed())
            .map(|s| format!("'{}'", s.db_str()))
            .collect();
        let sql = format!(
            "SELECT id, state FROM planned_txs
             WHERE plan_id = ?1 AND exposed_at IS NOT NULL AND txid IS NOT NULL
               AND state IN ({})
             ORDER BY seq",
            unexposed.join(", ")
        );
        let mut stmt = self.store.conn().prepare(&sql)?;
        let rows = stmt
            .query_map([plan_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<Vec<(i64, String)>, _>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|(id, s)| TxState::from_db(&s).map(|st| (id, st)))
            .collect())
    }

    /// Release a broadcast lease without recording a broadcast (definitive send failure, or
    /// stale-lease recovery proving the tx never reached the network). The tx stays
    /// `signed` and becomes due again.
    pub fn release_broadcast_lease(&self, planned_tx_id: i64) -> Result<bool> {
        let changed = self.store.conn().execute(
            "DELETE FROM broadcast_leases WHERE planned_tx_id = ?1",
            [planned_tx_id],
        )?;
        Ok(changed == 1)
    }

    /// Leases older than `older_than_secs` — a crash (or an interrupted pass) left them
    /// unresolved. The scheduler resolves each against the network: the tx either went out
    /// (record the broadcast) or it did not (release the lease); an unknown answer leaves
    /// the lease for the next beat (never a strike — audit §7 note 26 semantics).
    pub fn stale_broadcast_leases(&self, older_than_secs: u64) -> Result<Vec<BroadcastLease>> {
        let mut stmt = self.store.conn().prepare(
            "SELECT planned_tx_id, identity, vault_uuid, txid, created_at FROM broadcast_leases
             WHERE created_at < strftime('%s','now') - ?1 ORDER BY created_at",
        )?;
        let rows = stmt
            .query_map([older_than_secs as i64], |r| {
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

    /// How many live leases reference this plan's txs. The reset/complete gates refuse
    /// while any exist: a leased tx may already be on the wire even though its state still
    /// says `signed` (audit F2 — the pre-fix reset window was exactly this in-flight gap).
    pub fn live_lease_count(&self, plan_id: i64) -> Result<usize> {
        let n: i64 = self.store.conn().query_row(
            "SELECT count(*) FROM broadcast_leases WHERE planned_tx_id IN
                 (SELECT id FROM planned_txs WHERE plan_id = ?1)",
            [plan_id],
            |r| r.get(0),
        )?;
        Ok(n as usize)
    }

    /// Record a failed broadcast attempt; returns the NEW consecutive-failure count. The
    /// caller marks the tx `failed` after `strike_limit` strikes (isolation: one poison tx
    /// must not stall the queue forever). Any successful broadcast resets the counter.
    ///
    /// CAS on `state='signed'`: a strike against a tx that concurrently moved on (e.g. a
    /// racing successful broadcast recorded `broadcasting`) is dropped silently — returns
    /// `Ok(0)` without touching the row, so the caller never reaches the strike limit on a
    /// tx that actually went out.
    pub fn record_broadcast_failure(&self, planned_tx_id: i64) -> Result<u32> {
        let changed = self.store.conn().execute(
            "UPDATE planned_txs SET broadcast_failures = broadcast_failures + 1
             WHERE id = ?1 AND state = 'signed'",
            [planned_tx_id],
        )?;
        if changed == 0 {
            return Ok(0);
        }
        let n: i64 = self.store.conn().query_row(
            "SELECT broadcast_failures FROM planned_txs WHERE id = ?1",
            [planned_tx_id], |r| r.get(0),
        )?;
        Ok(n as u32)
    }

    /// Txs flagged conflicted: a planned input was seen spent by a DIFFERENT transaction.
    /// The race is still live while that spender is unconfirmed — the scheduler keeps
    /// watching these and promotes ours to `confirmed` if it wins; once the competitor
    /// confirms, the acknowledged plan-reset release is the exit (audit N5).
    pub fn conflicted(&self, plan_id: i64) -> Result<Vec<i64>> {
        let mut stmt = self.store.conn().prepare(
            "SELECT id FROM planned_txs WHERE plan_id = ?1 AND state = 'conflicted'",
        )?;
        let rows = stmt
            .query_map(rusqlite::params![plan_id], |r| r.get(0))?
            .collect::<std::result::Result<Vec<i64>, _>>()?;
        Ok(rows)
    }

    /// Txs seen in a block but still below the required confirmation depth (audit F4).
    /// The scheduler re-checks these every beat: depth growing → `confirmed`; block gone
    /// (reorg) → back to `broadcasting`, or `conflicted` if an input was spent elsewhere.
    pub fn confirming(&self, plan_id: i64) -> Result<Vec<i64>> {
        self.txs_in_state(plan_id, TxState::Confirming)
    }
}

// Re-export for convenience.
pub use planner::Dial;

/// Helper: generate a plan via the planner and immediately commit it, returning the plan id.
pub fn generate_and_commit<R: rand::Rng>(
    engine: &Engine,
    utxos: &[planner::InputUtxo],
    addresses: &mut dyn AddressSource,
    dial: planner::Dial,
    fee: &planner::FeeContext,
    rng: &mut R,
) -> Result<i64> {
    let plan = Planner::plan(utxos, addresses, dial, fee, rng)?;
    engine.commit_plan(&plan, dial, None, &[], None)
}
