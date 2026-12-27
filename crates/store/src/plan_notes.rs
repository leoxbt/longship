//! What creating a plan had to say, kept with the plan (schema v17): how its fee was chosen,
//! the coins it left out, and what the destination address check found. The server writes it
//! in the transaction that writes the plan and gives it back on `GET /plan`, so Saved review
//! shows the plan's notes on every visit.

use crate::{Result, Store};
use serde::{Deserialize, Serialize};

/// The facts behind a plan's notes.
#[derive(Debug, Clone, PartialEq)]
pub struct PlanNotes {
    /// Where the fee centre came from: `live`, `live-clamped`, `fallback` or `override`.
    pub fee_source: String,
    /// The fee centre used, sat/vB.
    pub fee_sat_per_vb: f64,
    /// Why there was no live estimate, for a `fallback` plan.
    pub fee_note: Option<String>,
    /// The fees are above the guard and the plan was allowed for its manual fee range (D65).
    pub fee_warning: Option<String>,
    /// The coins the plan left out.
    pub skipped_coins: SkippedCoins,
    /// `checked` or `unchecked`: were the destination addresses looked up on the chain?
    pub address_freshness: String,
    /// Destination addresses passed over because they already had history.
    pub stale_addresses_skipped: Vec<String>,
}

/// The coins a plan left out, by reason.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedCoins {
    /// Too small for this fee rate (D65).
    pub uneconomical: SkippedGroup,
    /// Not yet in a block (D68).
    pub unconfirmed: SkippedGroup,
    /// Coins the plan was not asked to move that sit on an address it spends from
    /// (key-exposure decision 12). Empty, and absent from the vault, when there are none and
    /// for a plan made before the coins of one address moved together.
    #[serde(default, skip_serializing_if = "SkippedGroup::is_empty")]
    pub not_selected: SkippedGroup,
}

/// The coins left out for one reason.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedGroup {
    /// Their total value.
    pub sats: u64,
    /// The coins.
    pub outpoints: Vec<String>,
    /// Those of them that sit on an address the plan spends from, so that stay behind on an
    /// address whose key the plan shows. Not filled for [`SkippedCoins::not_selected`], where
    /// it would be all of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on_planned_address: Vec<String>,
}

impl SkippedGroup {
    fn is_empty(&self) -> bool {
        self.outpoints.is_empty()
    }
}

impl Store {
    /// Keep `notes` with a plan, inside the caller's transaction if one is open.
    pub fn save_plan_notes(&self, plan_id: i64, notes: &PlanNotes) -> Result<()> {
        self.conn().execute(
            "UPDATE plans SET fee_source = ?2, fee_sat_per_vb = ?3, fee_note = ?4, fee_warning = ?5,
                    skipped_coins = ?6, stale_addresses_skipped = ?7, address_freshness = ?8
              WHERE id = ?1",
            rusqlite::params![
                plan_id,
                notes.fee_source,
                notes.fee_sat_per_vb,
                notes.fee_note,
                notes.fee_warning,
                to_json(&notes.skipped_coins)?,
                to_json(&notes.stale_addresses_skipped)?,
                notes.address_freshness,
            ],
        )?;
        Ok(())
    }

    /// The notes kept with a plan; `None` for a plan made before v17.
    pub fn plan_notes(&self, plan_id: i64) -> Result<Option<PlanNotes>> {
        let notes = self.conn().query_row(
            "SELECT fee_source, fee_sat_per_vb, fee_note, fee_warning, skipped_coins,
                    stale_addresses_skipped, address_freshness
               FROM plans WHERE id = ?1",
            [plan_id],
            |r| {
                let Some(fee_source) = r.get(0)? else { return Ok(None) };
                Ok(Some(PlanNotes {
                    fee_source,
                    fee_sat_per_vb: r.get(1)?,
                    fee_note: r.get(2)?,
                    fee_warning: r.get(3)?,
                    skipped_coins: from_json(r, 4)?,
                    stale_addresses_skipped: from_json(r, 5)?,
                    address_freshness: r.get(6)?,
                }))
            },
        )?;
        Ok(notes)
    }
}

fn to_json<T: Serialize>(value: &T) -> rusqlite::Result<String> {
    serde_json::to_string(value).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
}

fn from_json<T: serde::de::DeserializeOwned>(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<T> {
    let text: String = row.get(column)?;
    serde_json::from_str(&text)
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(column, rusqlite::types::Type::Text, Box::new(e)))
}
