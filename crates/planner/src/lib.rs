//! `planner` — the pure migration planner for the seed-migration tool.
//!
//! Turns the old wallet's UTXO set into a privacy-preserving [`MigrationPlan`]: which UTXO
//! moves where, in what (decorrelated) amounts, on what (randomized) schedule. The planner is
//! a **pure function** — no network, no Trezor, no DB — so it is exhaustively testable.
//!
//! The privacy invariants it enforces are documented in `docs/design/privacy-model.md` and
//! spec §4.1. Honest limit: this is timing/amount jitter, not CoinJoin/CoinSwap.

mod address_group;
pub mod draw;
mod error;
mod plan;
mod types;

pub use address_group::sends_an_address_apart;
pub use error::{Error, Result};
pub use plan::{
    estimate_output_vbytes, expected_gap_secs, output_count_range, output_count_range_min,
    output_count_range_shaped, AddressSource, Planner,
    VecAddressSource,
};
pub use types::{
    Dial, FeeContext, InputUtxo, KeyExposure, MigrationPlan, OutputShape, PlanOutcome, PlannedOutput,
    PlannedTx, ScheduleSpread, ScriptType, SendOrder, SendSpread, SkipReason, SkippedCoin, SkippedCoins,
};
