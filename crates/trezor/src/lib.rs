//! `trezor` — the Trezor hardware-wallet service for the seed-migration tool.
//!
//! Signs PSBTs on a USB-connected Trezor and fetches account xpubs for import (spec §4.4).
//! The device never exposes private keys; this service only ever handles xpubs and PSBTs.
//! Includes an export/import-PSBT fallback so a migration is never blocked on USB friction.
//!
//! **This is the most delicate integration in the tool** (the PSBT→SignTx glue). It is verified
//! against the Trezor emulator and a real-device signet checklist
//! (`docs/runbooks/trezor-signet.md`) before any mainnet use.

mod error;
mod fallback;
mod service;
mod signer;

pub use error::{Error, Result};
pub use fallback::{export_psbt, import_psbt, is_fully_signed, parse_psbt_base64};
pub use service::{
    DeviceSettings, InteractionHandler, LocatedMultisigAddress, MultisigAddress, MultisigDisplay,
    NoInteraction, OnDevice, PassphraseEntry, PubkeyOrdering, SignOutcome, TrezorService,
};
pub use signer::{sign_psbt_to_tx, TrezorSignedTx};

pub use bitcoin::Network;
