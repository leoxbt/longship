//! `engine` — the migration engine for the seed-migration tool.
//!
//! Drives planned transactions through the per-UTXO state machine (spec §4.2), persisting
//! every transition in the store so a crash/restart resumes cleanly. Signing is abstracted
//! behind the [`Signer`] trait (the Trezor implements it in M6; tests stub it). The engine
//! enforces the double-spend guard, the schedule windows, and the pause/resume kill switch.

mod engine;
mod error;
mod pace;
mod plan_gate;
mod redraw;
mod send_stop;
mod state;
mod waiting_sends;

pub use engine::{
    generate_and_commit, BroadcastLease, Dial, Engine, RepaceOutcome, SignedTx, Signer, StartOutcome,
    STANDARD_GAP_LIMIT,
};
pub use error::{Error, Result};
pub use pace::{CurrentPace, DrawForSends, PACE_EVENT_KIND};
pub use plan_gate::{PaceRefusal, PlanGate, RedrawRefusal, StartRefusal, Verdict};
pub use redraw::{Discarded, Handout, NewPlan, RedrawBasis, Redrawn, ReleasedTx, ARCHIVE_EVENT_KINDS};
pub use send_stop::{AddressUsedStop, SendAnyway, ADDRESS_USED_STOP_PREFIX, GIVEN_UP_PREFIX, SEND_ANYWAY_PREFIX};
pub use state::TxState;
pub use waiting_sends::{Behind, GapKept, Rescheduled, WaitingSend, WindowMove, WindowRow};
