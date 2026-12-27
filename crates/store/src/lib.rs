//! `store` — the encrypted (SQLCipher) SQLite persistence layer for the seed-migration tool.
//!
//! The store holds only **watch-only** material and the migration plan: descriptors/xpubs,
//! discovered UTXOs, plans, planned-transaction state, PSBTs, handed-out addresses, and an
//! audit log. It never holds private keys or seeds — the tool is xpub-only by design.
//!
//! Encryption: the whole database file is encrypted by SQLCipher with a key derived from the
//! user's passphrase via Argon2id. The KDF salt lives in a sidecar file (`<db>.salt`); a salt
//! is not a secret. Opening with the wrong passphrase fails without revealing whether the
//! passphrase or the file was at fault (no oracle).

mod amounts;
mod backup;
mod error;
mod hint;
mod labels;
mod migrations;
mod plan_notes;
mod restore;
mod resume;
mod store;
mod unzip;
mod vault_name;

pub use amounts::{psbt_amounts, PsbtAmounts, PsbtInputAmount};
pub use backup::{BACKUP_MAX_DB_BYTES, BACKUP_MAX_SALT_BYTES};
pub use error::{Error, Result};
pub use hint::{hint_path, read_hint, write_hint, VaultHint};
pub use labels::{typed_wallet_name, LabelEntry};
pub use plan_notes::{PlanNotes, SkippedCoins, SkippedGroup};
pub use restore::{restore_backup, RestoreError};
pub use resume::{read_resume_key, remove_resume_key, remove_unfinished_resume_key, resume_key_path, write_resume_key};
pub use store::{overwrite_and_delete, secure_erase_files, Store, VaultKey, WipeOutcome, WipeReport};
pub use vault_name::is_safe_vault_name;
