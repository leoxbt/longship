//! The plan gate: "may this plan start, change pace or be redrawn right now, and if not,
//! why". One engine call per plan ([`crate::Engine::plan_gate`]) answers every action; a
//! preview formats the answer and the action runs the same gate first, so the two agree by
//! construction. Each refusal is a typed reason whose wording lives once, on its `Display`.

use std::fmt;

/// One action's answer: allowed, or refused with a typed reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict<R> {
    /// The action may run now.
    Allowed,
    /// The action is refused; the reason's `Display` is the user-facing wording.
    Refused(R),
}

impl<R> Verdict<R> {
    /// The refusal, if any.
    pub fn refusal(&self) -> Option<&R> {
        match self {
            Verdict::Allowed => None,
            Verdict::Refused(r) => Some(r),
        }
    }
}

/// Why a plan's pace cannot change right now (D126).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaceRefusal {
    /// The plan already runs at the pace asked for: the same pace is never redrawn.
    SamePace {
        /// The plan's current pace.
        pace: u8,
    },
    /// The plan is completed (history).
    Finished,
    /// The plan has not been started: its windows are placeholders Start anchors.
    NotStarted,
    /// A send is going out right now (a live broadcast lease): every waiting send moves
    /// together, so the change waits the minute for it to settle.
    SendGoingOut,
    /// No signed send is waiting: nothing to move.
    NothingWaiting,
}

impl fmt::Display for PaceRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PaceRefusal::SamePace { pace } => write!(
                f,
                "the plan already runs at pace {pace} — choose a different pace (the same pace is never redrawn)"
            ),
            PaceRefusal::Finished => f.write_str("the plan is completed"),
            PaceRefusal::NotStarted => f.write_str(
                "the migration has not been started — the pace is set on the Pace step until Start",
            ),
            PaceRefusal::SendGoingOut => {
                f.write_str("a send is going out right now — try again in a minute, once it has settled")
            }
            PaceRefusal::NothingWaiting => f.write_str("no signed send is waiting — nothing to move"),
        }
    }
}

impl PaceRefusal {
    /// The message a refused pace change carries ([`crate::Error::PaceRefused`]): the same
    /// pace reads bare; every other reason names the plan whose pace cannot change.
    pub(crate) fn message(&self, plan_id: i64) -> String {
        match self {
            PaceRefusal::SamePace { .. } => self.to_string(),
            other => crate::error::pace_not_changeable(plan_id, other),
        }
    }
}

/// Why a plan cannot be redrawn right now (D125, D130): a Redraw makes a new plan from the
/// same coins, pace and outputs before Start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedrawRefusal {
    /// The plan is completed (history).
    Finished,
    /// The plan has started: its schedule is running.
    Started,
    /// The plan was made with a manual fee range, which is not saved with the plan: a new
    /// plan would be made at the live estimate instead.
    ManualFeeRange,
    /// The plan spends no coins: there is nothing to make a new plan from.
    NoCoins,
}

impl fmt::Display for RedrawRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RedrawRefusal::Finished => "the latest plan is finished — create a new one in Pace & fees",
            RedrawRefusal::Started => {
                "the plan has started — its schedule is running; a new draw is only possible before Start"
            }
            RedrawRefusal::ManualFeeRange => {
                "this plan was made with a manual fee range, which is not saved with the plan — use Edit \
                 plan, then Create again with your range"
            }
            RedrawRefusal::NoCoins => "the plan has no coins to draw again",
        })
    }
}

/// Why a plan cannot start right now (D55). The order is the order Start checks them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartRefusal {
    /// The plan was started already: a second Start never shifts the windows again.
    AlreadyStarted {
        /// Unix time of the original Start.
        started_at: u64,
    },
    /// The plan is completed (history).
    Finished,
    /// Some transactions are not signed yet: every one must be, before Start.
    Unsigned {
        /// Each state that is not `signed`, with its count, by state name.
        states: Vec<(String, i64)>,
    },
    /// The plan has no transactions.
    NoTransactions,
    /// A send is going out right now (live broadcast leases).
    SendGoingOut {
        /// How many leases are live.
        leases: usize,
    },
}

impl fmt::Display for StartRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartRefusal::AlreadyStarted { started_at } => write!(f, "the plan was already started at {started_at}"),
            StartRefusal::Finished => f.write_str("the plan is completed"),
            StartRefusal::Unsigned { states } => {
                let n: i64 = states.iter().map(|(_, n)| n).sum();
                let named = states.iter().map(|(s, n)| format!("{n} {s}")).collect::<Vec<_>>().join(", ");
                write!(f, "{n} transaction(s) still need a signature ({named}) — sign every transaction, then start")
            }
            StartRefusal::NoTransactions => f.write_str("the plan has no transactions"),
            StartRefusal::SendGoingOut { leases } => write!(
                f,
                "{leases} broadcast lease(s) are live — a send is in flight; wait for the scheduler to settle"
            ),
        }
    }
}

impl StartRefusal {
    /// The error a refused Start returns: a second Start is
    /// [`crate::Error::PlanAlreadyStarted`]; every other reason is
    /// [`crate::Error::PlanNotStartable`] carrying this reason's words.
    pub(crate) fn into_error(self, plan_id: i64) -> crate::Error {
        match self {
            StartRefusal::AlreadyStarted { started_at } => crate::Error::PlanAlreadyStarted { plan_id, started_at },
            other => crate::Error::PlanNotStartable { plan_id, reason: other.to_string() },
        }
    }
}

/// The plan gate of one plan: an answer per action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanGate {
    /// The plan answered for.
    pub plan_id: i64,
    /// The plan's current pace ([`crate::Engine::current_pace`]).
    pub current_pace: u8,
    /// Change pace to some other pace.
    pub(crate) change_pace: Verdict<PaceRefusal>,
    /// Redraw: a new plan from the same coins, pace and outputs, in place of this one.
    pub(crate) redraw: Verdict<RedrawRefusal>,
    /// Start.
    pub(crate) start: Verdict<StartRefusal>,
}

impl PlanGate {
    /// May the plan start?
    pub fn start(&self) -> Verdict<StartRefusal> {
        self.start.clone()
    }

    /// May the pace change (to a pace other than the current one)?
    pub fn change_pace(&self) -> Verdict<PaceRefusal> {
        self.change_pace.clone()
    }

    /// May the plan be redrawn ([`crate::Engine::redraw_plan`])?
    pub fn redraw(&self) -> Verdict<RedrawRefusal> {
        self.redraw.clone()
    }

    /// May the pace change to `to`? The plan's current pace is answered first, then
    /// [`Self::change_pace`].
    pub fn change_pace_to(&self, to: u8) -> Verdict<PaceRefusal> {
        if self.current_pace == to {
            return Verdict::Refused(PaceRefusal::SamePace { pace: to });
        }
        self.change_pace()
    }
}
