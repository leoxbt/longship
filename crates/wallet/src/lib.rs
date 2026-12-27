//! `wallet` — the watch-only BDK wallet service for the seed-migration tool.
//!
//! Responsibilities (spec §4.3):
//! - Import watch-only wallets from output descriptors or pasted xpubs (multi-script-type).
//! - Derive fresh receive/change addresses.
//! - List UTXOs (populated by chain sync, M3).
//!
//! The service is **xpub-only by design**: it never sees, derives, or stores private keys.
//! Signing is delegated to the Trezor (M6). See `docs/planning/decisions.md` #2, #3.

mod descriptor;
mod error;
mod finalize;
mod merge;
mod multisig;
mod verify;
mod wallet;

pub use descriptor::{
    account_index, derive_addresses, descriptor_for, descriptor_for_account,
    descriptor_for_with_origin, DescriptorEntry, DescriptorSet, ScriptType,
};
pub use error::{Error, Result};
pub use finalize::{finalize_psbt, has_unfinalized_signatures};
pub use merge::{merge_signed_psbt, prove_signed_tx, MergeOutcome};
pub use multisig::{
    sortedmulti_k_n,
    derive_receive_addresses, descriptor_identity, slip132_to_bip32, Cosigner, CosignerInput, MultisigPolicy, Slip132Kind,
    MAX_COSIGNERS,
};
pub use verify::{parse_multisig_script, signed_tx_matches_psbt, verify_signed_blob, VerifyError};
pub use wallet::{LocalUtxo, WatchWallet};

pub use bdk_wallet::bitcoin::Network;
