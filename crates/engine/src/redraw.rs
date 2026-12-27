//! Redraw (D125, D130): a new plan from the saved plan's coins, pace, output shape,
//! smallest output and order, in place of the current one, before Start — all or nothing.
//!
//! The work outside the store (the destination address pool and its freshness check, the
//! fee estimate) cannot run under the store lock, so a Redraw is two engine calls:
//! [`Engine::redraw_basis`] reads what the new plan is made from (the plan gate first), and
//! [`Engine::redraw_plan`] runs the gate again, checks the plan is still the one that was
//! read, calls the caller's make step and then discards the old plan and writes the new one
//! in ONE database transaction. Any failure — the gate, a changed plan, the make step, a
//! write — leaves the current plan, its coins and its destination addresses as they were.
//!
//! The discard is the one reset rule ([`Engine::discard_plan_within_transaction`]): the
//! plan's coins are released and its destination addresses reclaimed (every index above the
//! highest one a surviving plan pays, minus every archived address), so the new plan pays
//! the same indices again and the destination wallet's scan sees no gap.

use std::collections::{HashMap, HashSet};

use planner::{MigrationPlan, OutputShape, SendOrder};
use rusqlite::OptionalExtension;

use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::plan_gate::{RedrawRefusal, Verdict};
use crate::state::TxState;

/// The prune-exempt archive events (`tx.conflict_released`, `tx.exposed_archived`): each
/// carries the `outputs` of a transaction that left the vault's control, so their addresses
/// are never reclaimed.
pub const ARCHIVE_EVENT_KINDS: [&str; 2] = ["tx.conflict_released", "tx.exposed_archived"];

/// What a Redraw makes the new plan from: the saved plan, read through the plan gate.
#[derive(Debug, Clone, PartialEq)]
pub struct RedrawBasis {
    /// The plan to replace.
    pub plan_id: i64,
    /// When it was made (plan ids are reused after a discard; this tells two apart).
    pub created_at: i64,
    /// Its pace.
    pub pace: planner::Dial,
    /// Its output shape (decision #13).
    pub shape: OutputShape,
    /// Its smallest output (D109); `None` = the default.
    pub min_output_sats: Option<u64>,
    /// The order its sends leave in: key-visible coins first, or one full shuffle.
    pub order: SendOrder,
    /// The coins it spends, in plan order.
    pub coins: Vec<String>,
    /// Each planned tx's id and identity nonce: a row rebuilt or replaced since the read
    /// means the plan changed.
    identities: Vec<(i64, String)>,
}

/// The destination addresses a new plan pays, drawn above a cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handout {
    /// The destination wallet row.
    pub wallet_id: i64,
    /// The cursor the addresses were drawn above ([`Engine::address_cursor_after_discard`]).
    pub drawn_above: i64,
    /// The addresses the plan consumed, with their derivation indices.
    pub addresses: Vec<(String, i64)>,
}

/// A new plan made by a Redraw's make step.
#[derive(Debug, Clone)]
pub struct NewPlan {
    /// The plan.
    pub plan: MigrationPlan,
    /// The destination addresses it pays (`None` records none).
    pub handout: Option<Handout>,
    /// What making it had to say, kept with the plan (`None` keeps none).
    pub notes: Option<store::PlanNotes>,
}

/// One transaction released with proof that it is dead (reset's acknowledged release): the
/// inputs a competitor spent are deleted, not un-claimed, and its outputs' addresses stay
/// burned.
#[derive(Debug, Clone)]
pub struct ReleasedTx {
    /// The planned tx.
    pub id: i64,
    /// The addresses its outputs pay.
    pub outputs: Vec<String>,
    /// The inputs of it that no confirmed competing transaction is proven to spend: one spent
    /// coin is enough to kill a send with several. They are un-claimed like a live tx's;
    /// every input not named here is deleted.
    pub unspent_inputs: Vec<String>,
}

/// What discarding a plan released.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Discarded {
    /// Coins un-claimed or (for released transactions) deleted.
    pub inputs_released: usize,
    /// Of those, the coin rows that were deleted: the caller tells whoever orders the
    /// writes of the coin list (the server's `CoinList`) that rows left it outside a scan.
    pub inputs_deleted: usize,
    /// Destination address rows reclaimed (their indices are drawn again).
    pub addresses_reclaimed: usize,
    /// Destination address rows kept because a released or archived transaction pays them.
    pub addresses_kept: usize,
}

/// What a Redraw did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redrawn {
    /// The new plan.
    pub plan_id: i64,
    /// What discarding the old plan released.
    pub discarded: Discarded,
}

/// One destination address row and what a discard does with it.
struct AddressFate {
    id: i64,
    wallet_id: i64,
    index: i64,
    fate: Fate,
}

#[derive(PartialEq)]
enum Fate {
    /// A surviving plan's handout: not the discard's to touch.
    Survives,
    /// Paid by a released or archived transaction: the index stays burned.
    Kept,
    /// Reclaimed: the index is drawn again.
    Reclaimed,
}

/// The `inputs` of a planned transaction's `spec` JSON (empty when it has none), or why the
/// spec does not read. Each caller decides what an unreadable spec means.
fn spec_inputs(spec: &str) -> serde_json::Result<Vec<serde_json::Value>> {
    let v: serde_json::Value = serde_json::from_str(spec)?;
    Ok(v["inputs"].as_array().cloned().unwrap_or_default())
}

impl Engine<'_> {
    /// The redraw answer of the plan gate, in order: finished, started, made with a manual
    /// fee range, no coins.
    pub(crate) fn redraw_verdict(
        &self,
        plan_id: i64,
        status: &str,
        started_at: Option<i64>,
    ) -> Result<Verdict<RedrawRefusal>> {
        Ok(if status == "completed" {
            Verdict::Refused(RedrawRefusal::Finished)
        } else if started_at.is_some() {
            Verdict::Refused(RedrawRefusal::Started)
        } else if self.plan_fee_source(plan_id)?.as_deref() == Some("override") {
            Verdict::Refused(RedrawRefusal::ManualFeeRange)
        } else if !self.plan_has_coins(plan_id)? {
            Verdict::Refused(RedrawRefusal::NoCoins)
        } else {
            Verdict::Allowed
        })
    }

    /// The fee source a plan was made with (`live`, `live-clamped`, `fallback`, `override`
    /// = a manual range), from its `plan.generated` event: plans made before v17 have it
    /// nowhere else.
    /// A discarded plan's id can be handed out again, so the newest event wins.
    fn plan_fee_source(&self, plan_id: i64) -> Result<Option<String>> {
        let detail: Option<String> = self
            .store()
            .conn()
            .query_row(
                // An exact prefix compare: `LIKE` would read the `_` in `plan_id` as a wildcard.
                "SELECT detail FROM events WHERE kind = 'plan.generated' AND substr(detail, 1, length(?1)) = ?1
                 ORDER BY id DESC LIMIT 1",
                [format!("plan_id={plan_id} ")],
                |r| r.get(0),
            )
            .optional()?;
        Ok(detail.and_then(|d| d.split_whitespace().find_map(|w| w.strip_prefix("fee_source=")).map(str::to_string)))
    }

    /// Does the plan spend any coin? Stops at the first one (the plan gate is read on every
    /// status poll). An unreadable row is skipped here — the gate never fails on it, and
    /// [`Self::redraw_basis`] refuses it when it reads the coins.
    fn plan_has_coins(&self, plan_id: i64) -> Result<bool> {
        let mut stmt = self.store().conn().prepare("SELECT spec FROM planned_txs WHERE plan_id = ?1 ORDER BY seq")?;
        let mut rows = stmt.query([plan_id])?;
        while let Some(row) = rows.next()? {
            let spec: String = row.get(0)?;
            if spec_inputs(&spec).is_ok_and(|ins| !ins.is_empty()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The coins a plan spends, in plan order.
    fn plan_coins(&self, plan_id: i64) -> Result<Vec<String>> {
        let mut stmt = self.store().conn().prepare("SELECT spec FROM planned_txs WHERE plan_id = ?1 ORDER BY seq")?;
        let specs: Vec<String> = stmt.query_map([plan_id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        let mut coins = Vec::new();
        for spec in &specs {
            let ins = spec_inputs(spec)
                .map_err(|e| Error::Invariant(format!("a planned transaction is unreadable: {e}")))?;
            for i in &ins {
                coins.push(i.as_str().ok_or_else(|| Error::Invariant("a planned input is not an outpoint".into()))?.to_string());
            }
        }
        Ok(coins)
    }

    /// What a Redraw of `plan_id` makes the new plan from. The plan gate runs first: its
    /// refusal is [`Error::RedrawRefused`]. Writes nothing.
    pub fn redraw_basis(&self, plan_id: i64) -> Result<RedrawBasis> {
        if let Verdict::Refused(reason) = self.plan_gate(plan_id)?.redraw() {
            return Err(Error::RedrawRefused { plan_id, reason });
        }
        let (created_at, dial, shape, min_output, visible_first): (i64, u8, String, Option<i64>, bool) = self.store().conn().query_row(
            "SELECT created_at, dial, output_shape, min_output_sats, key_visible_first FROM plans WHERE id = ?1",
            [plan_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        let identities = {
            let mut stmt = self.store().conn().prepare("SELECT id, identity FROM planned_txs WHERE plan_id = ?1 ORDER BY id")?;
            let rows = stmt.query_map([plan_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
            rows
        };
        Ok(RedrawBasis {
            plan_id,
            created_at,
            pace: planner::Dial::new(dial)?,
            shape: if shape == "whole" { OutputShape::Whole } else { OutputShape::Split },
            min_output_sats: min_output.map(|m| m.max(0) as u64),
            order: SendOrder::from_switch(visible_first),
            coins: self.plan_coins(plan_id)?,
            identities,
        })
    }

    /// The destination wallet's address cursor (its highest recorded derivation index, -1
    /// for none) as it will be once `plan_id` is discarded: a new plan's addresses are
    /// drawn above it, so they take the discarded plan's indices again.
    pub fn address_cursor_after_discard(&self, plan_id: i64, wallet_id: i64) -> Result<i64> {
        Ok(self
            .address_fates(plan_id, &HashSet::new())?
            .iter()
            .filter(|a| a.wallet_id == wallet_id && a.fate != Fate::Reclaimed)
            .map(|a| a.index)
            .max()
            .unwrap_or(-1))
    }

    /// Redraw `basis.plan_id`: make the new plan with `make` and put it in place of the old
    /// one in ONE transaction (D130).
    ///
    /// In order, each refusal writing nothing: the plan gate ([`Error::RedrawRefused`]); the
    /// plan is no longer the one `basis` read — discarded, replaced, or a send rebuilt
    /// ([`Error::RedrawNotPossible`]); a send of the plan was handed to the network (never
    /// before Start; fail closed all the same); `make`'s own error, returned as it is; a
    /// handout drawn above a cursor that is not the one the discard leaves. Then the old
    /// plan is discarded (its coins released, its addresses reclaimed, its signatures
    /// gone) and the new plan written with the old one's output shape, smallest output
    /// (the default for a plan saved without one) and order; any failure in there (a coin the new
    /// plan claims that the vault does not hold) rolls the whole step back.
    pub fn redraw_plan<E: From<Error>>(
        &self,
        basis: &RedrawBasis,
        make: impl FnOnce() -> std::result::Result<NewPlan, E>,
    ) -> std::result::Result<Redrawn, E> {
        let plan_id = basis.plan_id;
        let changed = || Error::RedrawNotPossible {
            plan_id,
            reason: "the plan changed while the new plan was being made — try again".into(),
        };
        let now = match self.redraw_basis(plan_id) {
            Err(Error::PlanNotFound(_)) => return Err(changed().into()),
            other => other?,
        };
        if now != *basis {
            return Err(changed().into());
        }
        self.refuse_if_handed_to_network(plan_id)?;
        let new = make()?;
        if let Some(h) = &new.handout {
            if self.address_cursor_after_discard(plan_id, h.wallet_id)? != h.drawn_above {
                return Err(changed().into());
            }
        }
        let tx = self.store().conn().unchecked_transaction().map_err(Error::from)?;
        let discarded = self.discard_plan_within_transaction(plan_id, &[])?;
        let (wallet_id, addresses) = match &new.handout {
            Some(h) => (Some(h.wallet_id), h.addresses.as_slice()),
            None => (None, &[][..]),
        };
        let new_id = self.insert_plan(&new.plan, basis.pace, wallet_id, addresses, new.notes.as_ref())?;
        self.store()
            .conn()
            .execute(
                "UPDATE plans SET output_shape = ?1, min_output_sats = ?2, key_visible_first = ?4 WHERE id = ?3",
                rusqlite::params![
                    basis.shape.as_str(),
                    basis.min_output_sats.unwrap_or(planner::FeeContext::DEFAULT_MIN_OUTPUT_SATS) as i64,
                    new_id,
                    basis.order.is_key_visible_first()
                ],
            )
            .map_err(Error::from)?;
        tx.commit().map_err(Error::from)?;
        tracing::info!(old_plan_id = plan_id, plan_id = new_id, txs = new.plan.tx_count, "plan redrawn (D130)");
        Ok(Redrawn { plan_id: new_id, discarded })
    }

    /// Fail closed: a plan any of whose sends is leased, marked exposed or in a
    /// network-exposed state is not discarded by a Redraw (Start comes first, so this
    /// never holds for a plan the gate allows).
    fn refuse_if_handed_to_network(&self, plan_id: i64) -> Result<()> {
        let rows: Vec<(String, Option<i64>)> = {
            let mut stmt = self.store().conn().prepare("SELECT state, exposed_at FROM planned_txs WHERE plan_id = ?1")?;
            let rows = stmt.query_map([plan_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
            rows
        };
        let exposed = rows.iter().any(|(state, at)| {
            at.is_some() || TxState::from_db(state).map_or(true, TxState::is_network_exposed)
        });
        if exposed || self.live_lease_count(plan_id)? > 0 {
            return Err(Error::RedrawNotPossible {
                plan_id,
                reason: "a send of this plan was handed to the network — the plan cannot be replaced".into(),
            });
        }
        Ok(())
    }

    /// Discard `plan_id` inside the caller's transaction (the caller commits): release its
    /// coins — un-claim them, or delete the coins of `released` transactions that are proven
    /// spent by a confirmed competing transaction — reclaim its destination addresses, and
    /// delete its PSBTs, its planned transactions and the plan row.
    ///
    /// Address reclaim (audit §7 note 3): rows are reclaimed per wallet ABOVE the highest
    /// index any SURVIVING plan's outputs reference — exactly the discarded plan's handout
    /// (draws resume above the prior high-water, so all of its rows sit above every
    /// surviving plan's) plus any never-exposed folded draws orphaned by earlier resets —
    /// minus every address a released transaction pays or a past release archived
    /// ([`ARCHIVE_EVENT_KINDS`]): those indices stay burned, as a released transaction can
    /// confirm after a reorg.
    pub fn discard_plan_within_transaction(&self, plan_id: i64, released: &[ReleasedTx]) -> Result<Discarded> {
        let conn = self.store().conn();
        let (released_inputs, live_inputs): (Vec<String>, Vec<String>) = {
            let mut stmt = conn.prepare("SELECT id, spec FROM planned_txs WHERE plan_id = ?1")?;
            let specs: Vec<(i64, String)> =
                stmt.query_map([plan_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
            let unspent: HashMap<i64, HashSet<&str>> =
                released.iter().map(|c| (c.id, c.unspent_inputs.iter().map(String::as_str).collect())).collect();
            let mut dead = Vec::new();
            let mut live = Vec::new();
            for (id, s) in &specs {
                let Ok(ins) = spec_inputs(s) else { continue };
                for op in ins.iter().filter_map(|i| i.as_str()) {
                    let is_spent = unspent.get(id).is_some_and(|u| !u.contains(op));
                    if is_spent { &mut dead } else { &mut live }.push(op.to_string());
                }
            }
            (dead, live)
        };
        let released_outputs: HashSet<String> = released.iter().flat_map(|c| c.outputs.iter().cloned()).collect();
        let fates = self.address_fates(plan_id, &released_outputs)?;

        // The inputs a confirmed foreign tx provably spent: delete their rows outright so the
        // next plan can never draw a dead coin. Everything else is unspent as far as anyone
        // proved (never broadcast, or beside a spent coin in a dead tx): just un-claim.
        let mut inputs_deleted = 0;
        for op in &released_inputs {
            inputs_deleted += conn.execute("DELETE FROM utxos WHERE outpoint = ?1", [op])?;
        }
        for op in &live_inputs {
            conn.execute("UPDATE utxos SET spent_in_plan = 0 WHERE outpoint = ?1", [op])?;
        }
        let mut discarded =
            Discarded { inputs_released: released_inputs.len() + live_inputs.len(), inputs_deleted, ..Default::default() };
        for a in &fates {
            match a.fate {
                Fate::Survives => {}
                Fate::Kept => discarded.addresses_kept += 1,
                Fate::Reclaimed => discarded.addresses_reclaimed += conn.execute("DELETE FROM addresses WHERE id = ?1", [a.id])?,
            }
        }
        conn.execute(
            "DELETE FROM psbts WHERE planned_tx_id IN (SELECT id FROM planned_txs WHERE plan_id = ?1)",
            [plan_id],
        )?;
        conn.execute("DELETE FROM planned_txs WHERE plan_id = ?1", [plan_id])?;
        conn.execute("DELETE FROM plans WHERE id = ?1", [plan_id])?;
        Ok(discarded)
    }

    /// Every destination address row and what discarding `plan_id` does with it (the
    /// reclaim rule of [`Self::discard_plan_within_transaction`]).
    fn address_fates(&self, plan_id: i64, released_outputs: &HashSet<String>) -> Result<Vec<AddressFate>> {
        let conn = self.store().conn();
        let mut protected = released_outputs.clone();
        {
            let mut stmt = conn.prepare("SELECT detail FROM events WHERE kind IN (?1, ?2)")?;
            let details: Vec<String> = stmt
                .query_map([ARCHIVE_EVENT_KINDS[0], ARCHIVE_EVENT_KINDS[1]], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            for d in details {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&d) {
                    protected.extend(
                        v["outputs"].as_array().cloned().unwrap_or_default().iter().filter_map(|a| a.as_str().map(String::from)),
                    );
                }
            }
        }
        // Per wallet, the highest derivation index any SURVIVING plan's outputs reference.
        let surviving_max: HashMap<i64, i64> = {
            let mut stmt = conn.prepare("SELECT spec FROM planned_txs WHERE plan_id != ?1")?;
            let specs: Vec<String> = stmt.query_map([plan_id], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            let mut max: HashMap<i64, i64> = HashMap::new();
            for s in &specs {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(s) else { continue };
                for o in v["outputs"].as_array().cloned().unwrap_or_default() {
                    let Some(addr) = o["to_address"].as_str() else { continue };
                    let row: Option<(i64, i64)> = conn
                        .query_row("SELECT wallet_id, derivation_index FROM addresses WHERE address = ?1", [addr], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })
                        .ok();
                    if let Some((wallet_id, idx)) = row {
                        max.entry(wallet_id).and_modify(|m| *m = (*m).max(idx)).or_insert(idx);
                    }
                }
            }
            max
        };
        let mut stmt = conn.prepare("SELECT id, wallet_id, address, derivation_index FROM addresses")?;
        let rows: Vec<(i64, i64, String, i64)> =
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows
            .into_iter()
            .map(|(id, wallet_id, address, index)| {
                let fate = if index <= surviving_max.get(&wallet_id).copied().unwrap_or(-1) {
                    Fate::Survives
                } else if protected.contains(&address) {
                    Fate::Kept
                } else {
                    Fate::Reclaimed
                };
                AddressFate { id, wallet_id, index, fate }
            })
            .collect())
    }
}
