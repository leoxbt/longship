//! D126 — a plan's current **pace**: its latest pace change, else the pace it was made with.
//!
//! The plan row keeps the dial the plan was made with; a pace change is recorded in the
//! activity log as a `plan.repaced` event (no schema change, so going back to `0.1.0:33`
//! keeps reading it). The event names its plan by id AND creation time: `plans.id` has no
//! AUTOINCREMENT, so a plan reset and made again can reuse the id, and the creation time
//! keeps a deleted plan's changes from attaching to its successor. The event is exempt from
//! the activity log's rolling prune: it is the only record of the pace.

use rusqlite::OptionalExtension;

use crate::engine::{Engine, RepaceOutcome};
use crate::error::{Error, Result};

/// The activity-log event kind of a pace change. Never pruned (see the module docs).
pub const PACE_EVENT_KIND: &str = "plan.repaced";

/// A plan's pace: the one it was made with, the current one, and when it last changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurrentPace {
    /// The pace the plan was made with (the plan row's dial).
    pub original: u8,
    /// The current pace: the latest change's, else [`Self::original`].
    pub current: u8,
    /// When the latest change was recorded (unix), if the pace ever changed.
    pub changed_at: Option<i64>,
}

/// The schedule a pace change applies (D127): a **Draw**'s windows and the waiting sends
/// they were drawn for, in the same order — window `i` goes to send `sends[i]`. The pace
/// change writes it only while exactly these sends are waiting, in this order
/// ([`Engine::waiting_sends`] order, earliest window first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrawForSends {
    /// The waiting sends the draw was made for (planned tx ids), in waiting-send order.
    pub sends: Vec<i64>,
    /// Absolute `(not_before, not_after)` send windows, in the order they are applied.
    pub windows: Vec<(i64, i64)>,
}

/// The text every pace-change event of one plan starts with: its id AND its creation time.
fn pace_event_prefix(plan_id: i64, plan_created_at: i64) -> String {
    format!("plan_id={plan_id} plan_created={plan_created_at} ")
}

impl<'a> Engine<'a> {
    /// The plan's original dial and creation time; a missing plan is [`Error::PlanNotFound`].
    fn plan_dial_and_created_at(&self, plan_id: i64) -> Result<(u8, i64)> {
        self.store()
            .conn()
            .query_row("SELECT dial, created_at FROM plans WHERE id = ?1", [plan_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
            .ok_or(Error::PlanNotFound(plan_id))
    }

    /// When the plan was made (unix). Plan ids are reused after a reset; the id and this
    /// together name one plan (D127: what a Change pace card is bound to). A missing plan is
    /// [`Error::PlanNotFound`].
    pub fn plan_created_at(&self, plan_id: i64) -> Result<i64> {
        Ok(self.plan_dial_and_created_at(plan_id)?.1)
    }

    /// The plan's current pace: the `to_dial` of its latest pace change, else the pace it
    /// was made with. A latest record whose pace does not read (outside 1–10) counts as no
    /// change. A missing plan is [`Error::PlanNotFound`].
    pub fn current_pace(&self, plan_id: i64) -> Result<CurrentPace> {
        let (original, created_at) = self.plan_dial_and_created_at(plan_id)?;
        // `LIKE` treats `_` and `%` as wildcards; the prefix holds digits, `=`, `_` and
        // spaces, and an exact prefix compare (`substr`) keeps the match exact.
        let prefix = pace_event_prefix(plan_id, created_at);
        let latest: Option<(String, i64)> = self
            .store()
            .conn()
            .query_row(
                "SELECT detail, created_at FROM events WHERE kind = ?1 AND substr(detail, 1, length(?2)) = ?2
                 ORDER BY id DESC LIMIT 1",
                rusqlite::params![PACE_EVENT_KIND, prefix],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let changed = latest.and_then(|(detail, at)| {
            detail
                .split_whitespace()
                .find_map(|kv| kv.strip_prefix("to_dial="))
                .and_then(|v| v.parse::<u8>().ok())
                .filter(|d| (1..=10).contains(d))
                .map(|d| (d, at))
        });
        Ok(match changed {
            Some((current, at)) => CurrentPace { original, current, changed_at: Some(at) },
            None => CurrentPace { original, current: original, changed_at: None },
        })
    }

    /// Record a pace change ([`Self::repace_plan`]'s outcome) in the activity log:
    /// `plan_id=… plan_created=… from_dial=… to_dial=… ` followed by `rest`, the caller's
    /// account of the change (`moved=… … paused=…`). Written inside the change's own
    /// transaction, so the record and the windows land together or not at all.
    pub(crate) fn record_pace_change(&self, change: &RepaceOutcome, rest: &str) -> Result<()> {
        let (_, created_at) = self.plan_dial_and_created_at(change.plan_id)?;
        self.store().conn().execute(
            "INSERT INTO events (kind, detail) VALUES (?1, ?2)",
            rusqlite::params![
                PACE_EVENT_KIND,
                format!(
                    "{}from_dial={} to_dial={} {rest}",
                    pace_event_prefix(change.plan_id, created_at),
                    change.from_pace,
                    change.to_pace
                )
            ],
        )?;
        Ok(())
    }
}
