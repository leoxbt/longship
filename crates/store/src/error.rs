//! Error type for the store crate.

/// Result alias for store operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors the store can produce.
///
/// Note on the `IncorrectPassphrase` vs `Corrupt` distinction: SQLCipher keyed with the wrong
/// passphrase fails to read the database header and reports "file is not a database". We
/// cannot distinguish a wrong passphrase from genuine corruption with certainty, so
/// [`Error::Open`] deliberately does not claim the passphrase was wrong (that would be an
/// oracle). Callers should treat an open failure as "wrong passphrase or corrupt file".
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A SQLite/SQLCipher error from the underlying driver.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Failed to derive the encryption key from the passphrase.
    #[error("key derivation failed: {0}")]
    KeyDerivation(String),

    /// Failed to open/create the encrypted database (wrong passphrase or corrupt file).
    #[error("failed to open encrypted store: {0}")]
    Open(String),

    /// A migration failed to apply.
    #[error("migration {version} failed: {reason}")]
    Migration {
        /// The migration version that failed.
        version: u32,
        /// Why it failed.
        reason: String,
    },

    /// The database schema version is newer than this build understands.
    #[error("database schema version {found} is newer than supported {supported}")]
    SchemaTooNew {
        /// Version found in the database.
        found: u32,
        /// Highest version this build supports.
        supported: u32,
    },

    /// The DB file exists but its `<db>.salt` sidecar does not — almost always a partial
    /// backup/restore (only the `.db` was copied). Distinct from [`Error::Open`] so the
    /// message can name the missing file and the fix; presence of a file is observable
    /// anyway, so this is not a passphrase oracle.
    #[error("salt sidecar not found at {} — a vault backup must include BOTH the .db file and its .salt sidecar; without the sidecar the vault cannot be opened", path.display())]
    SaltSidecarMissing {
        /// Where the sidecar was expected.
        path: std::path::PathBuf,
    },

    /// The DB file exists but is EMPTY (0 bytes): a creation reserved the name and never
    /// wrote the database — it is either still running (the window between reserving the
    /// file and the first SQLCipher page is a few syscalls plus the KDF) or it died there.
    /// Refused rather than opened: SQLCipher accepts an empty file under ANY key, so opening
    /// it would silently turn the caller's passphrase — right or wrong — into the vault's.
    #[error("vault file {} is empty (0 bytes): a vault creation was interrupted before the database was written, or is still in progress — if no creation is running, delete the empty .db (and its .salt, if any) and create the vault again", path.display())]
    VaultIncomplete {
        /// The empty database file.
        path: std::path::PathBuf,
    },

    /// The vault is larger than the backup format holds (D181): a backup that a restore would
    /// refuse is not made.
    #[error("{file} is larger than a backup can hold ({max} bytes). Stop longship and copy the vault's .db and .db.salt files instead.")]
    BackupTooLarge {
        /// The file that is too large, by its own name.
        file: String,
        /// The most it may hold.
        max: u64,
    },

    /// An I/O error touching the database file.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// The vault was created for a different network than the server is running. A vault is
    /// cryptographically bound to one network (xpub≠tpub, different derivation paths), so this
    /// is a hard refusal, not a warning.
    #[error("vault network mismatch: vault is {vault}, server is {server}")]
    NetworkMismatch {
        /// The network stamped into the vault at creation.
        vault: String,
        /// The network the server is currently running.
        server: String,
    },

    /// The BIP-329 label export found the vault inconsistent with itself (a signed
    /// transaction that does not match its recorded txid, a planned output the transaction
    /// on file does not pay, no transaction on file at all). Refusing is the only safe
    /// answer: a wrong output index labels the wrong coin.
    #[error("label export: {0}")]
    Labels(String),
}
