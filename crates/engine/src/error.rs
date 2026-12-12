//! Error type for the engine crate.

/// Result alias for engine operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors the engine can produce.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A persistence error from the store.
    #[error("store error: {0}")]
    Store(#[from] store::Error),

    /// A direct SQLite error (the engine queries `store.conn()` for state-machine reads/writes).
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// A wallet error (PSBT build, address derivation).
    #[error("wallet error: {0}")]
    Wallet(#[from] wallet::Error),

    /// A chain error (sync, broadcast, fee estimation).
    #[error("chain error: {0}")]
    Chain(#[from] chain::Error),

    /// A planner error.
    #[error("planner error: {0}")]
    Planner(#[from] planner::Error),

    /// An illegal state transition was attempted on a planned tx.
    #[error("illegal state transition for tx {tx_id}: {from} -> {to}")]
    IllegalTransition {
        /// The planned tx id.
        tx_id: i64,
        /// Current state.
        from: String,
        /// Attempted next state.
        to: String,
    },

    /// The double-spend guard fired: an outpoint was requested by two planned txs.
    #[error("double-spend guard: outpoint {0} already allocated to another planned tx")]
    DoubleSpend(String),

    /// The engine is paused; the requested action requires it to be running.
    #[error("engine is paused")]
    Paused,

    /// A referenced planned tx was not found.
    #[error("planned tx {0} not found")]
    TxNotFound(i64),

    /// A referenced plan was not found.
    #[error("plan {0} not found")]
    PlanNotFound(i64),

    /// Start was pressed on a plan that is already started (D55). Idempotency is the
    /// caller's to decide — the engine names the fact so a second click is a clear 409,
    /// never a second re-anchor.
    #[error("plan {plan_id} was already started at {started_at}")]
    PlanAlreadyStarted {
        /// The plan.
        plan_id: i64,
        /// Unix time of the original Start.
        started_at: u64,
    },

    /// Start was refused: the plan is not in a startable shape (unsigned transactions, a
    /// live broadcast lease, a completed plan). `reason` is user-facing.
    #[error("plan {plan_id} cannot be started: {reason}")]
    PlanNotStartable {
        /// The plan.
        plan_id: i64,
        /// Why, in plain words (names counts, never addresses).
        reason: String,
    },

    /// An engine invariant did not hold (a record that would not serialize, a row that
    /// changed inside one transaction).
    #[error("{0}")]
    Invariant(String),

    /// A send-window write was refused and rolled back whole: `changed` of its sends were
    /// no longer as read (another plan, a new identity, another state or window), are going
    /// out right now, or are stopped. Nothing moved. Callers word it for their action.
    #[error("{changed} send(s) of plan {plan_id} changed while their windows were being moved — nothing was moved")]
    WindowsChanged {
        /// The plan.
        plan_id: i64,
        /// How many moves missed.
        changed: usize,
    },

    /// A pace change was refused by the plan gate (D126): the same pace, the plan is
    /// completed or not started, a send is going out right now, or nothing signed is
    /// waiting. Nothing was written.
    #[error("{}", reason.message(*plan_id))]
    PaceRefused {
        /// The plan.
        plan_id: i64,
        /// The plan gate's reason.
        reason: crate::PaceRefusal,
    },

    /// A pace change the plan gate allowed failed while it was written (a draw of the
    /// wrong shape, a send that changed under the read). Nothing was written.
    #[error("{}", pace_not_changeable(*plan_id, reason))]
    PaceNotChangeable {
        /// The plan.
        plan_id: i64,
        /// Why, in plain words.
        reason: String,
    },

    /// A pace change was given a schedule drawn for other sends than the ones waiting now
    /// (D127): one went out, was retried or stopped, or the order changed since the draw.
    /// Nothing was written.
    #[error("the waiting sends changed since this schedule was drawn — nothing was moved")]
    WaitingSendsChanged {
        /// The plan.
        plan_id: i64,
    },

    /// A Redraw was refused by the plan gate (D125, D130): the plan is finished or started,
    /// was made with a manual fee range, or spends no coins. The message is the gate's
    /// wording, bare. Nothing was written.
    #[error("{reason}")]
    RedrawRefused {
        /// The plan.
        plan_id: i64,
        /// The plan gate's reason.
        reason: crate::RedrawRefusal,
    },

    /// A Redraw the plan gate allowed could not run (D130): the plan changed while the new
    /// one was being made, or a send of it was handed to the network. Nothing was written;
    /// the current plan stays as it was.
    #[error("{reason}")]
    RedrawNotPossible {
        /// The plan.
        plan_id: i64,
        /// Why, in plain words.
        reason: String,
    },
}

/// "the pace of plan N cannot be changed: <reason>" — the one place the prefix is worded.
pub(crate) fn pace_not_changeable(plan_id: i64, reason: &dyn std::fmt::Display) -> String {
    format!("the pace of plan {plan_id} cannot be changed: {reason}")
}
