//! The encrypted store: open/create + key derivation + migrations.

use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::amounts::PsbtAmounts;
use crate::labels::LabelEntry;
use crate::error::{Error, Result};
use crate::migrations::{LATEST_VERSION, MIGRATIONS};

/// Argon2id parameters for one vault. Persisted in the salt sidecar (per-vault) so the
/// cost can be raised in future releases without breaking existing vaults — each vault
/// carries the params it was created with, and `open` derives with those.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

/// Params for vaults created by THIS build: 64 MiB / t=3 (RFC 9106-recommended territory,
/// well under a second per unlock). The vault file holds the old↔new wallet linkage — the
/// KDF is the only brake on offline brute-force, so it's kept well above the OWASP floor.
const CURRENT_KDF: KdfParams = KdfParams { m_cost_kib: 65_536, t_cost: 3, p_cost: 1 };

/// Params for vaults created before the sidecar carried them (raw 16-byte salt sidecar).
/// They keep opening with their original cost — no auto-rekey (a crash mid-rekey could
/// corrupt the vault; conservative choice, see D18). Disposable dev vaults should be
/// recreated to pick up the stronger params.
const LEGACY_KDF: KdfParams = KdfParams { m_cost_kib: 19_456, t_cost: 2, p_cost: 1 };

/// Sanity caps for params parsed from a sidecar (guards against a corrupted/hostile
/// sidecar making `open` attempt a huge allocation).
const MAX_M_KIB: u32 = 1_048_576; // 1 GiB
const MAX_T: u32 = 32;
const MAX_P: u32 = 16;

/// Length of the random KDF salt.
const SALT_LEN: usize = 16;

/// Magic first line of the versioned salt sidecar (`<db>.salt`).
const SIDECAR_MAGIC: &str = "SMKDF1";

/// An open, encrypted store.
///
/// The passphrase is used only at open time to derive the SQLCipher key and is then dropped.
/// The `Connection` holds no copy of the passphrase. Construct via [`Store::open`].
pub struct Store {
    conn: Connection,
}

/// The 256-bit SQLCipher key a vault was opened with, wiped on drop. Handed out only by the
/// `*_keyed` open/create calls, for D123 (the plan keeps sending after a restart): the
/// server saves it beside the vault while a plan sends, so the vault can open again with
/// nobody there. Never the passphrase.
pub type VaultKey = Zeroizing<[u8; 32]>;

impl Store {
    /// Open (creating if necessary) the encrypted database at `path` with `passphrase`.
    ///
    /// Behavior:
    /// - If the file does not exist, it is created: a fresh random salt is generated, the key
    ///   is derived, and all migrations are applied.
    /// - If the file exists, the stored salt is read and the key derived; if the passphrase is
    ///   wrong (or the file is corrupt), this returns [`Error::Open`].
    ///
    /// The passphrase is zeroized on all paths. This function does not distinguish "wrong
    /// passphrase" from "corrupt file" (that distinction would be an oracle).
    ///
    /// The existence check and the create are NOT one atomic step: two callers can both see
    /// the file missing. That is safe — [`Store::create`] owns the name exclusively, so one
    /// of them creates and the other gets `AlreadyExists` — but a caller that must never
    /// open a vault it did not create should call [`Store::create`] directly.
    pub fn open(path: &Path, passphrase: &str) -> Result<Self> {
        if path.exists() {
            Self::open_existing(path, passphrase)
        } else {
            Self::create(path, passphrase)
        }
    }

    /// Create a NEW vault at `path`. Never opens an existing one: if anything already sits
    /// at `path` — a vault, an empty reservation of a creation in flight, a dangling
    /// symlink — this fails with [`Error::Io`] of kind `AlreadyExists` having touched
    /// nothing.
    ///
    /// Ownership first, publication second (audit 2026-09-07 F01). The database file is
    /// `create_new`ed BEFORE anything else: that single syscall is the per-vault
    /// reservation, so of any number of concurrent creators exactly one proceeds past it,
    /// and only that one ever writes the sidecar. The old order wrote the sidecar first and
    /// reserved the name last, so a second creator could replace the salt while the first
    /// was still deriving its key, then delete it on its own `create_new` failure — a vault
    /// that reported success and could never be reopened.
    ///
    /// Cleanup on failure is limited to what this attempt owns: the reserved file, and the
    /// sidecar only once this attempt has published it.
    ///
    /// The salt CANNOT live inside the encrypted database: SQLCipher encrypts the whole file,
    /// so reading an in-DB salt would already require the key, which requires the salt —
    /// chicken and egg. It lives in the `<db>.salt` sidecar; a salt is not a secret, its only
    /// job is to make the derived key unique per database.
    pub fn create(path: &Path, passphrase: &str) -> Result<Self> {
        Self::create_keyed(path, passphrase).map(|(store, _key)| store)
    }

    /// [`Store::create`], also returning the key the new vault is encrypted with (D123).
    pub fn create_keyed(path: &Path, passphrase: &str) -> Result<(Self, VaultKey)> {
        // Reserve the name: create the DB file ourselves, owner-only, BEFORE SQLite opens
        // it. `create_new` is the exclusive step — it fails on anything already there. (It
        // is also why SQLite's own umask-honouring create path is not used: the sidecar and
        // the token file are explicitly 0600 (audit E2-F10 / MN-L6). An empty file is a
        // valid new database to SQLite/SQLCipher, and SQLite gives the rollback journal the
        // main file's mode, so `<db>-journal` is 0600 as well.)
        create_private_db_file(path)?;
        #[cfg(test)]
        create_hooks::fire(path, create_hooks::Stage::Reserved);

        let mut salt_published = false;
        match Self::fill_reserved(path, passphrase, &mut salt_published) {
            Ok(opened) => {
                tracing::info!(?path, "created new encrypted store");
                Ok(opened)
            }
            Err(e) => {
                // No half-vaults — but remove only what this attempt owns: the reservation,
                // and the sidecar if WE published it. A sidecar this attempt never wrote is
                // not ours to delete.
                if salt_published {
                    let _ = std::fs::remove_file(salt_path(path));
                }
                let _ = std::fs::remove_file(path);
                Err(e)
            }
        }
    }

    /// The part of [`Store::create`] that runs with the name reserved: publish the sidecar,
    /// derive the key, write the database. `salt_published` flips to `true` the moment the
    /// sidecar is renamed into place so the caller's cleanup can tell what it owns.
    ///
    /// Order of publication: sidecar first, then the first SQLCipher page. The gap between
    /// the reservation and the sidecar landing holds no KDF — a few syscalls — and a crash
    /// anywhere before the database is written leaves a 0-byte file that
    /// [`Store::open_existing`] refuses by name ([`Error::VaultIncomplete`]) instead of
    /// adopting under whatever passphrase comes next.
    fn fill_reserved(path: &Path, passphrase: &str, salt_published: &mut bool) -> Result<(Self, VaultKey)> {
        let mut salt = [0u8; SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        write_salt(path, &salt, CURRENT_KDF)?;
        *salt_published = true;
        #[cfg(test)]
        create_hooks::fire(path, create_hooks::Stage::SaltPublished);

        let key = derive_key(passphrase, &salt, CURRENT_KDF)?;
        let conn = Self::connect_keyed(path, &key)?;
        let store = Self { conn };
        store.init_meta()?;
        store.migrate()?;
        Ok((store, key))
    }

    /// Open an EXISTING vault at `path`. Never creates one: a missing file is an I/O
    /// `NotFound` error, a missing sidecar is [`Error::SaltSidecarMissing`], and an empty
    /// (0-byte) file — a creation that is still in flight or died before writing the
    /// database — is [`Error::VaultIncomplete`], because SQLCipher would otherwise accept
    /// that empty file under ANY key and the first passphrase typed would become the
    /// vault's.
    pub fn open_existing(path: &Path, passphrase: &str) -> Result<Self> {
        Self::open_existing_keyed(path, passphrase).map(|(store, _key)| store)
    }

    /// [`Store::open_existing`], also returning the key the vault opened with (D123).
    pub fn open_existing_keyed(path: &Path, passphrase: &str) -> Result<(Self, VaultKey)> {
        if std::fs::metadata(path)?.len() == 0 {
            return Err(Error::VaultIncomplete { path: path.to_path_buf() });
        }
        // Read salt + KDF params from the sidecar, derive the key, open.
        let (salt, kdf) = read_sidecar(path)?;
        let key = derive_key(passphrase, &salt, kdf)?;
        let store = Self::open_with_key(path, &key)?;
        tracing::info!(?path, m_kib = kdf.m_cost_kib, t = kdf.t_cost, "opened encrypted store");
        Ok((store, key))
    }

    /// D123: open an EXISTING vault with its raw key — no passphrase, no KDF. Used only by
    /// the server's boot path, with the key it saved beside the vault while a plan was
    /// sending ([`crate::read_resume_key`]). Same checks as [`Store::open_existing`]: an
    /// empty file is refused by name, a wrong key is the same ambiguous [`Error::Open`],
    /// a newer schema is refused, and migrations run.
    pub fn open_with_key(path: &Path, key: &[u8; 32]) -> Result<Self> {
        if std::fs::metadata(path)?.len() == 0 {
            return Err(Error::VaultIncomplete { path: path.to_path_buf() });
        }
        let conn = Self::connect_keyed(path, key)
            .map_err(|_| Error::Open("incorrect passphrase or corrupt database".into()))?;
        // Force a read so a wrong key fails here (SQLCipher only validates the key on the
        // first statement that touches the database), not on some later query.
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
            .map_err(|_| Error::Open("incorrect passphrase or corrupt database".into()))?;

        let store = Self { conn };
        store.check_schema_version()?;
        store.migrate()?;
        Ok(store)
    }

    /// D122: check `passphrase` against the vault at `path` WITHOUT opening it as a store.
    /// A short-lived READ-ONLY connection derives the key, reads one page and is dropped:
    /// no migration, no pragma that writes. So it can run next to the live connection of a
    /// vault that is sending in the background, and the screen is unlocked on that live
    /// store — two connections never write. A wrong passphrase is [`Error::Open`], like
    /// [`Self::open_existing`]; a database held busy by the live connection past the wait
    /// is a plain SQLite error, never reported as a wrong passphrase.
    pub fn verify_passphrase(path: &Path, passphrase: &str) -> Result<()> {
        if std::fs::metadata(path)?.len() == 0 {
            return Err(Error::VaultIncomplete { path: path.to_path_buf() });
        }
        let (salt, kdf) = read_sidecar(path)?;
        let key = derive_key(passphrase, &salt, kdf)?;
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let hex_key = Zeroizing::new(to_hex(&key[..]));
        conn.execute_batch(&Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", *hex_key)))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        match conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(())) {
            Ok(()) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, msg))
                if matches!(e.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) =>
            {
                Err(Error::Sqlite(rusqlite::Error::SqliteFailure(e, msg)))
            }
            Err(_) => Err(Error::Open("incorrect passphrase or corrupt database".into())),
        }
    }

    /// Connect to `path` and apply the SQLCipher key + hardening pragmas.
    fn connect_keyed(path: &Path, key: &[u8; 32]) -> Result<Connection> {
        // Create parent dirs if needed.
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        apply_key(&conn, key)?;
        Ok(conn)
    }

    /// Create the internal bookkeeping tables (schema version tracking). The KDF salt is NOT
    /// stored in the database — it lives in the sidecar file (see [`Store::open`]).
    fn init_meta(&self) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                 version INTEGER PRIMARY KEY,
                 name TEXT NOT NULL,
                 applied_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
             );",
        )?;
        Ok(())
    }

    /// Refuse to open a database from a newer build than this one.
    fn check_schema_version(&self) -> Result<()> {
        let found: u32 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if found > LATEST_VERSION {
            return Err(Error::SchemaTooNew {
                found,
                supported: LATEST_VERSION,
            });
        }
        Ok(())
    }

    /// Apply any pending migrations, in order, each in its own transaction.
    fn migrate(&self) -> Result<()> {
        let applied: u32 = self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )?;

        for m in MIGRATIONS.iter().filter(|m| m.version > applied) {
            // Rebuild-style migrations (v4) DROP a parent table while child rows (psbts →
            // planned_txs) still reference it — SQLite's implicit DELETE on DROP fails under
            // FK enforcement, and defer_foreign_keys is defeated by the drop+rename dance.
            // The canonical recipe: FKs OFF around the whole migration (the pragma is a
            // no-op inside a transaction, so it must wrap it). The copy preserves ids, so
            // integrity holds and enforcement returns right after.
            self.conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
            let tx = self.conn.unchecked_transaction()?;
            tx.execute_batch(m.sql).map_err(|e| Error::Migration {
                version: m.version,
                reason: e.to_string(),
            })?;
            // A Rust-side backfill (D56) runs in the same transaction: a failure rolls the
            // whole version back, so the schema never advances past a half-filled column.
            if let Some(backfill) = m.backfill {
                backfill(&tx).map_err(|reason| Error::Migration { version: m.version, reason })?;
            }
            tx.execute(
                "INSERT INTO schema_migrations (version, name) VALUES (?1, ?2)",
                rusqlite::params![m.version, m.name],
            )?;
            tx.commit().map_err(|e| Error::Migration {
                version: m.version,
                reason: e.to_string(),
            })?;
            self.conn.execute_batch("PRAGMA foreign_keys = ON;")?;
            tracing::info!(version = m.version, name = m.name, "applied migration");
        }
        Ok(())
    }

    /// The current schema version.
    pub fn schema_version(&self) -> Result<u32> {
        Ok(self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )?)
    }

    /// Access the underlying connection.
    ///
    /// Exposed so typed table helpers (added in later milestones) and integration tests can run
    /// queries. Callers must respect the tool's core invariant: this connection carries
    /// **watch-only** data only — never write private keys or seeds into it.
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// The amounts of a planned tx's newest parseable PSBT blob (D56): the input total, the
    /// fee, and every input's value + scriptPubKey as the signing device sees them. `None`
    /// when the tx has no parseable PSBT (never built, or only raw signed hex on file) —
    /// a reader then says "unknown", never 0. Readers prefer the row's persisted
    /// `input_sats` / `fee_sats` (written from this same parse at build time) and use this
    /// for per-input detail and for rows that predate v12's backfill.
    pub fn tx_psbt_amounts(&self, planned_tx_id: i64) -> Option<PsbtAmounts> {
        crate::amounts::latest_psbt_amounts(&self.conn, planned_tx_id)
    }

    /// BIP-329 label records for a plan's destination side (D66, D114): every signed-or-later
    /// tx, its addresses and its outputs, labelled `<source wallet> · <old coin> · <part>`,
    /// so the destination wallet can avoid co-spending across old coins. Empty when nothing
    /// in the plan is signed yet; an error when the vault contradicts itself (see
    /// [`Error::Labels`]).
    pub fn plan_labels(&self, plan_id: i64) -> Result<Vec<LabelEntry>> {
        crate::labels::plan_labels(&self.conn, plan_id)
    }

    /// Read a `settings` value, or `None` if unset. Settings are sensitive configuration (the
    /// custom electrum node, Tor/clearnet choice) persisted inside the encrypted vault.
    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let mut stmt = self.conn.prepare("SELECT value FROM settings WHERE key = ?1")?;
        let mut rows = stmt.query(rusqlite::params![key])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get(0)?)),
            None => Ok(None),
        }
    }

    /// This vault's durable UUID (stamped by migration v8, stable across reopens). It binds
    /// deferred writes to the vault they were read from: a route or scheduler pass captures
    /// it before releasing the store lock for network/device I/O and refuses to write when
    /// the store present afterwards carries a different one (audit F2 — a vault switch
    /// mid-pass must never receive another vault's results). Post-v8 the setting always
    /// exists; its absence means the migration did not run and is an error, never a default.
    pub fn vault_uuid(&self) -> Result<String> {
        self.get_setting("vault.uuid")?.ok_or(Error::Migration {
            version: 8,
            reason: "vault.uuid setting missing — v8 migration did not run".into(),
        })
    }

    /// Write (upsert) a `settings` value.
    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=strftime('%s','now')",
            rusqlite::params![key, value],
        )?;
        Ok(())
    }

    /// Secure-erase the database file and its salt sidecar (spec: runbooks/secure-erase.md).
    ///
    /// Overwrites the DB file with random bytes before deleting it (best-effort; on SSDs/APFS
    /// wear-leveling means the real guarantee is that the DB was encrypted — once the file and
    /// salt are gone and the passphrase forgotten, residual blocks hold only ciphertext).
    /// Also removes crash-orphaned journal siblings (`-journal`; pages are SQLCipher
    /// ciphertext, so this is hygiene) and the plaintext PSBT-export directory convention
    /// (`psbt-exports/` next to the vault — an exported PSBT IS the old→new linkage).
    /// Consumes the `Store` so no handle outlives the erase. The returned [`WipeReport`]
    /// says, per file, whether the overwrite pass landed before the unlink.
    pub fn secure_erase(self, path: &Path) -> Result<WipeReport> {
        // Close the connection before touching the file.
        drop(self.conn);
        let report = secure_erase_files(path)?;
        tracing::warn!(?path, "secure-erased store");
        Ok(report)
    }
}

/// Outcome of wiping one file: the file is gone either way; `overwritten` records whether
/// the random-bytes pass landed before the unlink (it can fail independently — e.g. a
/// chmod-0400 export is deletable but not writable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WipeOutcome {
    /// The random-overwrite pass fully succeeded (write + fsync) before deletion.
    pub overwritten: bool,
}

/// Aggregate outcome of a vault wipe: every listed file was deleted, but only the ones in
/// `overwritten` got the random-overwrite pass first. `deleted_without_overwrite` is the
/// honest remainder — for the encrypted DB/salt/journal that still means ciphertext-only
/// residue, but for plaintext `psbt-exports/` files it means recoverable linkage, so
/// callers should surface it rather than claim a full wipe. `left_behind` names anything
/// under `psbt-exports/` that could not be removed at all (R7: the directory walk used to
/// skip subdirectories and swallow the `remove_dir` failure, so a surviving PSBT was
/// reported as a clean wipe).
#[derive(Debug, Default, serde::Serialize)]
pub struct WipeReport {
    /// Files overwritten with random bytes, then deleted.
    pub overwritten: Vec<std::path::PathBuf>,
    /// Files deleted WITHOUT a successful overwrite pass.
    pub deleted_without_overwrite: Vec<std::path::PathBuf>,
    /// Paths under `psbt-exports/` that still exist after the wipe (unreadable directory,
    /// undeletable entry, the directory itself) — plaintext linkage may remain on disk.
    pub left_behind: Vec<std::path::PathBuf>,
}

impl WipeReport {
    /// True when every deleted file also got its overwrite pass AND nothing was left behind.
    pub fn fully_overwritten(&self) -> bool {
        self.deleted_without_overwrite.is_empty() && self.left_behind.is_empty()
    }

    fn record(&mut self, path: &Path, outcome: WipeOutcome) {
        if outcome.overwritten {
            self.overwritten.push(path.to_path_buf());
        } else {
            // Logged here so callers that discard the report still leave a trace.
            tracing::warn!(?path, "deleted WITHOUT overwrite (file was not writable?)");
            self.deleted_without_overwrite.push(path.to_path_buf());
        }
    }
}

/// Wipe a vault's whole file set from disk WITHOUT opening it: the DB, its `.salt` sidecar,
/// its `.meta` list hint, its `.resume` saved key (D123), crash-orphaned journal siblings, and the plaintext `psbt-exports/`
/// convention directory next to it (an exported PSBT IS the old→new linkage). Same
/// random-overwrite wipe as [`Store::secure_erase`].
///
/// Public so the two "vault present but unopenable / not opened here" paths — the CLI
/// `secure-erase` fallback and the in-UI erase of a locked vault — reuse one implementation
/// instead of drifting (D19 lesson: the fallback once zero-filled and skipped siblings).
/// The [`WipeReport`] names any file that was deleted without its overwrite pass.
pub fn secure_erase_files(path: &Path) -> Result<WipeReport> {
    let mut report = WipeReport::default();
    report.record(path, overwrite_and_delete(path)?);
    let salt = salt_path(path);
    if salt.exists() {
        report.record(&salt, overwrite_and_delete(&salt)?);
    }
    // The hint is a plaintext display cache any local process can plant (see `hint.rs`):
    // never followed, and a failure on it never stops the wipe of the files after it.
    wipe_untrusted_file(&crate::hint::hint_path(path), &mut report);
    // D123: the saved key of a vault whose plan was sending — and a half-written one.
    wipe_untrusted_file(&crate::resume::resume_key_path(path), &mut report);
    wipe_untrusted_file(&crate::resume::resume_tmp_path(path), &mut report);
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        let p = std::path::PathBuf::from(p);
        if p.exists() {
            report.record(&p, overwrite_and_delete(&p)?);
        }
    }
    // Plaintext PSBT exports (the linkage itself) — wiped when the convention dir exists.
    // `symlink_metadata`: a symlink named `psbt-exports` is removed as a link, never followed
    // into wherever it points.
    if let Some(parent) = path.parent() {
        let exports = parent.join("psbt-exports");
        if let Ok(meta) = std::fs::symlink_metadata(&exports) {
            if meta.file_type().is_symlink() {
                if std::fs::remove_file(&exports).is_err() {
                    report.left_behind.push(exports.clone());
                }
            } else if meta.is_dir() {
                wipe_tree(&exports, &mut report);
            }
        }
    }
    Ok(report)
}

/// Wipe a file whose path anyone with write access to the vault directory could have
/// planted (the `.meta` hint): a regular file is overwritten then deleted; a symlink, FIFO
/// or other non-file is removed as itself, never followed or opened — a link to the
/// user's other files must not get *its target* overwritten. Nothing is fatal: whatever
/// cannot be removed is named in `left_behind`, and the wipe goes on.
pub(crate) fn wipe_untrusted_file(path: &Path, report: &mut WipeReport) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return; // absent
    };
    if meta.is_file() {
        match overwrite_and_delete(path) {
            Ok(outcome) => report.record(path, outcome),
            Err(_) => report.left_behind.push(path.to_path_buf()),
        }
    } else if std::fs::remove_file(path).is_err() {
        report.left_behind.push(path.to_path_buf());
    }
}

/// Wipe a plaintext export tree: every regular file overwritten-then-deleted, every
/// subdirectory walked and removed bottom-up, every symlink removed as a link (never
/// followed — a link into the user's other files must not get *its target* overwritten).
/// Nothing is swallowed: whatever still exists afterwards is named in `left_behind`.
fn wipe_tree(dir: &Path, report: &mut WipeReport) {
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for e in entries.flatten() {
                let p = e.path();
                let Ok(ft) = e.file_type() else {
                    report.left_behind.push(p);
                    continue;
                };
                if ft.is_symlink() {
                    if std::fs::remove_file(&p).is_err() {
                        report.left_behind.push(p);
                    }
                } else if ft.is_dir() {
                    wipe_tree(&p, report);
                } else {
                    match overwrite_and_delete(&p) {
                        Ok(outcome) => report.record(&p, outcome),
                        Err(_) => report.left_behind.push(p),
                    }
                }
            }
        }
        Err(_) => {
            report.left_behind.push(dir.to_path_buf());
            return;
        }
    }
    if std::fs::remove_dir(dir).is_err() && dir.exists() {
        report.left_behind.push(dir.to_path_buf());
    }
}

/// Overwrite a file with random bytes (its current size), then delete it.
///
/// The file is deleted even when the overwrite pass fails (gone beats readable), but the
/// outcome says so honestly — a chmod-0400 file unlinks fine yet was never overwritten,
/// and claiming a full wipe there would be a lie.
///
/// Public so the `longship secure-erase` fallback path (vault present but unopenable) can
/// give the same random-overwrite wipe as the open path — zeroes there would be a weaker,
/// inconsistent story.
pub fn overwrite_and_delete(path: &Path) -> Result<WipeOutcome> {
    use std::io::Write;
    let overwritten = std::fs::metadata(path)
        .and_then(|meta| {
            let len = meta.len() as usize;
            let mut buf = vec![0u8; len.max(4096)];
            rand::rngs::OsRng.fill_bytes(&mut buf);
            let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
            f.write_all(&buf[..len.max(1)])?;
            f.sync_all()
        })
        .is_ok();
    std::fs::remove_file(path)?;
    Ok(WipeOutcome { overwritten })
}

/// Derive the 256-bit SQLCipher key from a passphrase + salt using Argon2id with the
/// vault's persisted params. The returned key is wrapped in `Zeroizing` so it is wiped on
/// drop.
fn derive_key(passphrase: &str, salt: &[u8], kdf: KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| Error::KeyDerivation(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|e| Error::KeyDerivation(e.to_string()))?;
    Ok(key)
}

/// Apply the SQLCipher key and hardening pragmas to a connection.
///
/// The key travels as hex inside SQL text (rusqlite doesn't expose the sqlite3_key C API),
/// so both the hex string and the statement are built in `Zeroizing` buffers — wiped on
/// drop rather than lingering on the heap until GC. SQLite's internal copy of the statement
/// text is the one residual copy we can't reach without the C API; documented as accepted.
fn apply_key(conn: &Connection, key: &[u8; 32]) -> Result<()> {
    let hex_key = Zeroizing::new(to_hex(key));
    let pragma = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", *hex_key));
    // SQLCipher reads the key on the first statement that touches the database.
    conn.execute_batch(&pragma)?;
    // Hardening / correctness pragmas. WAL is *not* enabled: WAL keeps a separate -wal file
    // that may contain plaintext pages depending on cipher settings; journal_mode=DELETE keeps
    // everything in the single encrypted main file, which matters for secure-erase.
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    // journal_mode is load-bearing (secure-erase assumes one encrypted main file), and the
    // pragma reports the mode it actually ended up in — so read it back and refuse anything
    // but DELETE instead of assuming.
    let mode: String = conn.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("delete") {
        return Err(Error::Open(format!(
            "journal_mode is '{mode}' after requesting DELETE — refusing to run with sibling journal files"
        )));
    }
    conn.execute_batch(
        "PRAGMA synchronous = FULL;
         PRAGMA cipher_page_size = 4096;",
    )?;
    Ok(())
}

/// Create an empty, owner-only (0600 on Unix) file at `path` for SQLite to adopt as a new
/// database. `create_new` refuses an existing file (or a dangling symlink) rather than
/// silently taking it over.
fn create_private_db_file(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?;
    Ok(())
}

/// Path of the salt sidecar for a given DB path: `<db>.salt`.
pub(crate) fn salt_path(db_path: &Path) -> std::path::PathBuf {
    let mut p = db_path.as_os_str().to_owned();
    p.push(".salt");
    p.into()
}

/// Read the KDF salt (+ params) from the sidecar file.
///
/// Two formats:
/// - **Versioned** (`SMKDF1\n<m_kib> <t> <p>\n<16 raw salt bytes>`): current — carries the
///   per-vault Argon2 params so future cost bumps don't break existing vaults.
/// - **Legacy** (exactly 16 raw bytes): pre-versioning vaults — opened with the original
///   params (see `LEGACY_KDF`).
pub(crate) fn read_sidecar(db_path: &Path) -> Result<(Vec<u8>, KdfParams)> {
    let sp = salt_path(db_path);
    // A missing sidecar gets a dedicated error: the bare ENOENT named no file, and the
    // usual cause (a backup that copied only the .db) has a specific fix to point at.
    let bytes = std::fs::read(&sp).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::SaltSidecarMissing { path: sp.clone() }
        } else {
            Error::Io(e)
        }
    })?;
    parse_sidecar(&bytes)
}

/// The salt and params in a sidecar file's bytes, in either format of [`read_sidecar`].
pub(crate) fn parse_sidecar(bytes: &[u8]) -> Result<(Vec<u8>, KdfParams)> {
    if bytes.len() == SALT_LEN {
        return Ok((bytes.to_vec(), LEGACY_KDF));
    }
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.split('\n');
    if lines.next() != Some(SIDECAR_MAGIC) {
        return Err(Error::Open(format!(
            "salt sidecar is neither a known format nor 16 bytes (len {})",
            bytes.len()
        )));
    }
    let header = lines.next().unwrap_or("");
    let mut parts = header.split_whitespace().map(str::parse::<u32>);
    let (m, t, p) = match (parts.next(), parts.next(), parts.next()) {
        (Some(Ok(m)), Some(Ok(t)), Some(Ok(p))) => (m, t, p),
        _ => return Err(Error::Open("salt sidecar has a malformed KDF header".into())),
    };
    if m == 0 || m > MAX_M_KIB || t == 0 || t > MAX_T || p == 0 || p > MAX_P {
        return Err(Error::Open(format!(
            "salt sidecar KDF params out of sane range: m={m} t={t} p={p}"
        )));
    }
    let salt_hex = lines.next().unwrap_or("");
    let salt = hex_decode(salt_hex)?;
    if salt.len() != SALT_LEN {
        return Err(Error::Open(format!(
            "salt sidecar salt length {} (want {SALT_LEN})",
            salt.len()
        )));
    }
    Ok((salt, KdfParams { m_cost_kib: m, t_cost: t, p_cost: p }))
}

/// Write the KDF salt + params to the sidecar file — ATOMICALLY: temp file + fsync +
/// rename + directory fsync, so a crash can never leave a torn sidecar (a wrong-length
/// salt made the vault permanently unopenable under the old plain-write). Permissions
/// 0600 on Unix from the first instant (salt isn't a secret, but restrictive is right).
///
/// The temp file is uniquely named (`<db>.salt.<random>.tmp`) and `create_new`ed: two
/// writers for the same vault can never share, truncate, or rename each other's temp (the
/// old fixed `<db>.salt.tmp` let them). Only this call's own temp is removed on failure.
fn write_salt(db_path: &Path, salt: &[u8], kdf: KdfParams) -> Result<()> {
    use std::io::Write;
    let path = salt_path(db_path);
    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let tmp = {
        let mut p = path.as_os_str().to_owned();
        p.push(format!(".{}.tmp", to_hex(&nonce)));
        std::path::PathBuf::from(p)
    };
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = (|| {
        let mut f = opts.open(&tmp)?;
        writeln!(f, "{SIDECAR_MAGIC}")?;
        writeln!(f, "{} {} {}", kdf.m_cost_kib, kdf.t_cost, kdf.p_cost)?;
        writeln!(f, "{}", to_hex(salt))?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &path)
    })();
    if let Err(e) = written {
        // Ours alone (unique name, create_new) — safe to remove whether or not it exists.
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    // Make the rename itself durable: the data was fsynced, the directory entry pointing
    // at it was not. Best-effort — some filesystems refuse fsync on a directory handle,
    // and that must not fail a creation whose files are already correct on disk.
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Test-only injection points inside [`Store::create`], so a regression test can park one
/// creator at a known stage and send a second one through. Hooks are keyed on nothing —
/// each installed hook filters on the path it cares about, so tests stay independent under
/// the parallel test runner.
#[cfg(test)]
pub(crate) mod create_hooks {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    /// Where in the creation a hook fires.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Stage {
        /// The DB file has been `create_new`ed (the name is owned); no sidecar yet.
        Reserved,
        /// The sidecar is renamed into place; the key is not yet derived, the DB is empty.
        SaltPublished,
    }

    type Hook = Arc<dyn Fn(&Path, Stage) + Send + Sync>;

    static HOOKS: Mutex<Vec<(u64, Hook)>> = Mutex::new(Vec::new());
    static NEXT_ID: Mutex<u64> = Mutex::new(0);

    /// Removes its hook on drop.
    pub(crate) struct HookGuard(u64);

    impl Drop for HookGuard {
        fn drop(&mut self) {
            HOOKS.lock().unwrap().retain(|(id, _)| *id != self.0);
        }
    }

    pub(crate) fn install(hook: impl Fn(&Path, Stage) + Send + Sync + 'static) -> HookGuard {
        let id = {
            let mut n = NEXT_ID.lock().unwrap();
            *n += 1;
            *n
        };
        HOOKS.lock().unwrap().push((id, Arc::new(hook)));
        HookGuard(id)
    }

    /// Snapshot the hooks, then call them with the registry unlocked: a hook that parks the
    /// creator must not park every other test's `Store::open` with it.
    pub(crate) fn fire(path: &Path, stage: Stage) {
        let hooks: Vec<Hook> = HOOKS.lock().unwrap().iter().map(|(_, h)| Arc::clone(h)).collect();
        for h in hooks {
            h(path, stage);
        }
    }
}

/// Lowercase hex encode.
fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Hex decode (sidecar salt line); rejects non-hex input.
fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Open("salt sidecar salt line is not valid hex".into()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| Error::Open(e.to_string())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// D122: the password check runs next to the live store, writes nothing, and tells a
    /// right passphrase from a wrong one.
    #[test]
    fn verify_passphrase_beside_the_live_store() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("live.db");
        let store = Store::open(&db, "right horse battery").unwrap();
        store.set_setting("x", "1").unwrap();
        let before = std::fs::read(&db).unwrap();
        Store::verify_passphrase(&db, "right horse battery").expect("right passphrase");
        assert!(matches!(Store::verify_passphrase(&db, "wrong"), Err(Error::Open(_))), "wrong passphrase");
        assert_eq!(std::fs::read(&db).unwrap(), before, "the check wrote nothing");
        // The live store still works after the check.
        store.set_setting("x", "2").unwrap();
        assert_eq!(store.get_setting("x").unwrap().as_deref(), Some("2"));
    }

    #[test]
    fn settings_round_trip_and_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("s.db");
        let store = Store::open(&db, "pw").unwrap();
        assert_eq!(store.get_setting("chain.electrum_url").unwrap(), None);
        store.set_setting("chain.electrum_url", "ssl://node.example:50002").unwrap();
        store.set_setting("chain.tor_enabled", "true").unwrap();
        assert_eq!(
            store.get_setting("chain.electrum_url").unwrap().as_deref(),
            Some("ssl://node.example:50002")
        );
        // Overwrite in place.
        store.set_setting("chain.tor_enabled", "false").unwrap();
        assert_eq!(store.get_setting("chain.tor_enabled").unwrap().as_deref(), Some("false"));
        // Persist across a reopen (same passphrase).
        drop(store);
        let store = Store::open(&db, "pw").unwrap();
        assert_eq!(store.get_setting("chain.tor_enabled").unwrap().as_deref(), Some("false"));
    }

    /// New vaults carry the CURRENT (strong) KDF params in the sidecar, and they round-trip.
    #[test]
    fn sidecar_carries_current_kdf_params() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("kdf.db");
        Store::open(&db, "pw").unwrap();
        let (salt, kdf) = read_sidecar(&db).unwrap();
        assert_eq!(salt.len(), SALT_LEN);
        assert_eq!(kdf, CURRENT_KDF, "fresh vaults persist the strong params");
        // Reopen works with the persisted params.
        Store::open(&db, "pw").unwrap();
    }

    /// Pre-versioning sidecars (exactly 16 raw bytes) still open — with LEGACY params.
    #[test]
    fn legacy_raw_sidecar_opens_with_legacy_params() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("legacy.db");
        // Simulate exactly what a pre-P3 build produced: raw sidecar + legacy-params vault.
        let mut salt = [0u8; SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        std::fs::write(salt_path(&db), salt).unwrap(); // raw 16 bytes, no header
        let key = derive_key("pw", &salt, LEGACY_KDF).unwrap();
        let conn = Store::connect_keyed(&db, &key).unwrap();
        let store = Store { conn };
        store.init_meta().unwrap();
        store.migrate().unwrap();
        drop(store);

        // The public path reads the raw sidecar, derives with LEGACY params, opens cleanly.
        let (s2, kdf) = read_sidecar(&db).unwrap();
        assert_eq!(s2, salt.to_vec());
        assert_eq!(kdf, LEGACY_KDF);
        Store::open(&db, "pw").unwrap();
    }

    /// A torn/garbage sidecar fails loudly instead of mangling into a wrong key.
    #[test]
    fn corrupt_sidecar_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("bad.db");
        let sp = salt_path(&db);
        std::fs::write(&sp, b"garbage-that-is-not-16-bytes-long!!").unwrap();
        assert!(read_sidecar(&db).is_err());
        // Out-of-range params in an otherwise valid header are refused.
        std::fs::write(&sp, format!("{SIDECAR_MAGIC}\n999999999 3 1\n{}\n", "0".repeat(32))).unwrap();
        assert!(read_sidecar(&db).is_err());
        // Non-hex salt line is refused.
        std::fs::write(&sp, format!("{SIDECAR_MAGIC}\n65536 3 1\nzz-not-hex\n")).unwrap();
        assert!(read_sidecar(&db).is_err());
    }

    /// A missing sidecar next to an existing DB is the partial-backup case — it must name
    /// the missing file and the fix, not surface as a bare ENOENT.
    #[test]
    fn missing_sidecar_gets_a_named_error() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("nosalt.db");
        Store::open(&db, "pw").unwrap();
        std::fs::remove_file(salt_path(&db)).unwrap();
        let err = match Store::open(&db, "pw") {
            Err(e) => e,
            Ok(_) => panic!("open must fail without the sidecar"),
        };
        match &err {
            Error::SaltSidecarMissing { path } => assert_eq!(path, &salt_path(&db)),
            other => panic!("expected SaltSidecarMissing, got {other:?}"),
        }
        let msg = err.to_string();
        assert!(msg.contains("nosalt.db.salt"), "names the missing file: {msg}");
        assert!(msg.contains("BOTH"), "says a backup needs both halves: {msg}");
    }

    /// Fresh vault files are owner-only regardless of the caller's umask: the `.db` itself
    /// and the rollback journal SQLite creates beside it (audit E2-F10 / MN-L6 — both were
    /// 0644 under umask 022 while the salt sidecar and the token file were 0600).
    #[test]
    #[cfg(unix)]
    fn fresh_db_and_journal_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("perm.db");
        let store = Store::open(&db, "pw").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&db), 0o600, "db file is owner-only");
        assert_eq!(mode(&salt_path(&db)), 0o600, "salt sidecar is owner-only");
        // Hold a write transaction open so the DELETE-mode rollback journal exists on disk.
        store.conn().execute_batch("BEGIN; CREATE TABLE perm_probe (x INTEGER);").unwrap();
        let journal = dir.path().join("perm.db-journal");
        assert!(journal.exists(), "rollback journal exists inside an open write transaction");
        assert_eq!(mode(&journal), 0o600, "journal inherits the db file's mode");
        store.conn().execute_batch("ROLLBACK;").unwrap();
        assert!(!journal.exists(), "journal_mode=DELETE removes it again");
        // Reopening an existing vault never touches the mode.
        drop(store);
        Store::open(&db, "pw").unwrap();
        assert_eq!(mode(&db), 0o600);
    }

    /// The wipe reports honestly: a file that can be unlinked but not written (chmod 0400)
    /// is deleted, and the outcome/report says the overwrite never landed.
    #[test]
    #[cfg(unix)]
    fn wipe_reports_deleted_without_overwrite() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();

        let locked = dir.path().join("export.psbt");
        std::fs::write(&locked, b"cHNidP8...").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o400)).unwrap();
        let outcome = overwrite_and_delete(&locked).unwrap();
        assert!(!outcome.overwritten, "0400 file cannot have been overwritten");
        assert!(!locked.exists(), "still deleted (gone beats readable)");

        let writable = dir.path().join("plain.bin");
        std::fs::write(&writable, b"data").unwrap();
        assert!(overwrite_and_delete(&writable).unwrap().overwritten);

        // Aggregation: a vault whose psbt export is read-only shows up in the report.
        let db = dir.path().join("wipe.db");
        Store::open(&db, "pw").unwrap();
        let exports = dir.path().join("psbt-exports");
        std::fs::create_dir_all(&exports).unwrap();
        let ro = exports.join("tx-1.psbt");
        std::fs::write(&ro, b"cHNidP8...").unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o400)).unwrap();
        let report = secure_erase_files(&db).unwrap();
        assert!(!report.fully_overwritten());
        assert_eq!(report.deleted_without_overwrite, vec![ro.clone()]);
        assert!(report.overwritten.contains(&db) && report.overwritten.contains(&salt_path(&db)));
        assert!(!ro.exists() && !db.exists());
        assert!(report.left_behind.is_empty());
    }

    /// R7: the export wipe walks SUBDIRECTORIES (a PSBT saved in `psbt-exports/plan-3/` used
    /// to survive while the wipe reported clean), removes a symlink as a link without
    /// touching its target, and names anything it could not remove instead of swallowing the
    /// failure.
    #[test]
    #[cfg(unix)]
    fn export_wipe_recurses_never_follows_symlinks_and_reports_leftovers() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("wipe.db");
        Store::open(&db, "pw").unwrap();
        let exports = dir.path().join("psbt-exports");
        let nested = exports.join("plan-3").join("batch-1");
        std::fs::create_dir_all(&nested).unwrap();
        let top = exports.join("tx-1.psbt");
        let deep = nested.join("tx-7.psbt");
        std::fs::write(&top, b"cHNidP8...").unwrap();
        std::fs::write(&deep, b"cHNidP8...deep").unwrap();
        // A symlink inside the export dir pointing at a file OUTSIDE it: the link goes, the
        // target keeps its bytes (it must never be overwritten through the link).
        let outside = dir.path().join("keep-me.txt");
        std::fs::write(&outside, b"user data, not ours").unwrap();
        let link = exports.join("link-to-outside");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let report = secure_erase_files(&db).unwrap();
        assert!(!exports.exists(), "the whole export tree is gone");
        assert!(report.overwritten.contains(&top) && report.overwritten.contains(&deep), "{report:?}");
        assert!(!report.overwritten.contains(&outside) && !report.deleted_without_overwrite.contains(&outside));
        assert_eq!(std::fs::read(&outside).unwrap(), b"user data, not ours", "symlink target untouched");
        assert!(report.fully_overwritten(), "{report:?}");

        // A subdirectory that cannot be read is NAMED, and the wipe is not called clean.
        let db2 = dir.path().join("wipe2.db");
        Store::open(&db2, "pw").unwrap();
        let exports2 = dir.path().join("psbt-exports");
        let locked = exports2.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("tx-9.psbt"), b"cHNidP8...").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let report = secure_erase_files(&db2).unwrap();
        // Restore permissions so the tempdir can clean up.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!report.fully_overwritten(), "{report:?}");
        assert!(report.left_behind.contains(&locked) && report.left_behind.contains(&exports2), "{report:?}");
        assert!(locked.join("tx-9.psbt").exists(), "the PSBT the wipe could not reach is still there — and now the report says so");
    }

    /// The `.meta` hint is plantable (hint.rs): a symlink there is removed as a link, its
    /// target keeps its bytes, and a hint that cannot be removed (a directory) is named in
    /// the report without stopping the wipe of the journal sibling after it (review
    /// 2026-10-30, PR #2).
    #[test]
    #[cfg(unix)]
    fn erase_never_follows_a_planted_hint_and_goes_on_past_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("hint.db");
        Store::open(&db, "pw").unwrap();
        let hint = crate::hint::hint_path(&db);
        let _ = std::fs::remove_file(&hint);
        let outside = dir.path().join("keep-me.txt");
        std::fs::write(&outside, b"user data, not ours").unwrap();
        std::os::unix::fs::symlink(&outside, &hint).unwrap();
        let report = secure_erase_files(&db).unwrap();
        assert!(std::fs::symlink_metadata(&hint).is_err(), "the link is gone");
        assert_eq!(std::fs::read(&outside).unwrap(), b"user data, not ours", "symlink target untouched");
        assert!(report.fully_overwritten(), "{report:?}");

        let db2 = dir.path().join("hint2.db");
        Store::open(&db2, "pw").unwrap();
        let hint2 = crate::hint::hint_path(&db2);
        let _ = std::fs::remove_file(&hint2);
        std::fs::create_dir(&hint2).unwrap();
        std::fs::write(hint2.join("x"), b"x").unwrap();
        let journal = dir.path().join("hint2.db-journal");
        std::fs::write(&journal, b"orphaned journal pages").unwrap();
        let report = secure_erase_files(&db2).unwrap();
        assert!(!db2.exists() && !journal.exists(), "the wipe went on past the hint");
        assert!(report.left_behind.contains(&hint2) && !report.fully_overwritten(), "{report:?}");
    }

    /// The v6 migration path an EXISTING vault takes on open: build a vault stopped at v5
    /// (exactly what a pre-v6 build left on disk, including a legacy-shape utxos row),
    /// reopen it through the public path, and check the enrichment columns appear online
    /// with sane defaults (is_change=0, the nullable columns NULL).
    #[test]
    fn v6_enriches_utxos_on_existing_vault_open() {
        use crate::migrations::MIGRATIONS;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v5.db");

        // Create the vault the way a v5-era build did: same key path, migrations 1..=5 only.
        let mut salt = [0u8; SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        write_salt(&db, &salt, CURRENT_KDF).unwrap();
        let key = derive_key("pw", &salt, CURRENT_KDF).unwrap();
        let conn = Store::connect_keyed(&db, &key).unwrap();
        let store = Store { conn };
        store.init_meta().unwrap();
        for m in MIGRATIONS.iter().filter(|m| m.version <= 5) {
            store.conn.execute_batch(m.sql).unwrap();
            store
                .conn
                .execute(
                    "INSERT INTO schema_migrations (version, name) VALUES (?1, ?2)",
                    rusqlite::params![m.version, m.name],
                )
                .unwrap();
        }
        assert_eq!(store.schema_version().unwrap(), 5);
        // A row with the v5 column set — the shape every pre-v6 vault holds.
        store.conn.execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')", [],
        ).unwrap();
        store.conn.execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('aa:0', 1, 'bcrt1qaddr', 'wpkh', 71340000, 3)", [],
        ).unwrap();
        drop(store);

        // Public open migrates online (through v6 and any later versions).
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.schema_version().unwrap(), LATEST_VERSION, "old vault migrates on open");
        let (is_change, height, ts, hist): (i64, Option<i64>, Option<i64>, Option<i64>) = s
            .conn()
            .query_row(
                "SELECT is_change, confirmed_height, confirmed_at_ts, address_history_count
                 FROM utxos WHERE outpoint='aa:0'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(is_change, 0, "pre-v6 rows default to receive until the next sync");
        assert_eq!(height, None, "confirmation data unknown until the next sync");
        assert_eq!(ts, None);
        assert_eq!(hist, None, "history count unknown (NULL) until fetched");
        // The row's v5 data is untouched.
        let sats: i64 = s
            .conn()
            .query_row("SELECT amount_sats FROM utxos WHERE outpoint='aa:0'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sats, 71_340_000);
    }

    /// Build a vault stopped at schema version `stop` — the exact on-disk state a build of
    /// that era left behind — so migration tests can reopen it through the public path.
    fn vault_at_version(db: &Path, stop: u32) -> Store {
        let mut salt = [0u8; SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        write_salt(db, &salt, CURRENT_KDF).unwrap();
        let key = derive_key("pw", &salt, CURRENT_KDF).unwrap();
        let conn = Store::connect_keyed(db, &key).unwrap();
        let store = Store { conn };
        store.init_meta().unwrap();
        for m in MIGRATIONS.iter().filter(|m| m.version <= stop) {
            store.conn.execute_batch(m.sql).unwrap();
            if let Some(backfill) = m.backfill {
                backfill(&store.conn).unwrap();
            }
            store
                .conn
                .execute(
                    "INSERT INTO schema_migrations (version, name) VALUES (?1, ?2)",
                    rusqlite::params![m.version, m.name],
                )
                .unwrap();
        }
        assert_eq!(store.schema_version().unwrap(), stop);
        store
    }

    /// The v7 migration path an EXISTING vault takes on open (audit F1): duplicate wallet
    /// rows collapse to one active row per (role, script_type) — latest import wins, the
    /// destination to one active row overall — the address cursor re-anchors onto the
    /// surviving destination row when the duplicate derives from the SAME xpub (§7 note 1
    /// landmine), UTXOs re-anchor to the active old row of their own script type (§7 note
    /// 21), and the schema itself then refuses a second active row per (role, type).
    #[test]
    fn v7_single_active_wallet_and_cursor_reanchor_on_existing_vault_open() {
        const TPUB_OLD: &str = "tpubDCXZhr2gyU3AsjyhdMmLs8MWsyMTcnjRB5A1UYshxLwaLe6nc9QxFTLUEent47xh2RvUDQekahUW1A3Xr2iTjEsSQqeG3q3JW5YiV9Mrg6z";
        const TPUB_NEW: &str = "tpubDDKt73GkzH3uet2VMDrbFDhsc6QsFFvL9UhyVvve7TXwLuwHfw2Dd1kF8se2mxnrFBXH19s8Mb4FLFCe8sbF9yHPiy1rzp9zjBzbquNmLbs";
        const TPUB_THIRD: &str = "tpubDDNRbZGvdA33cgpY5uy2mmphT7sK4uciRjcQScSd64S5KRyZDxHcPuzs24or84Hywugb2JbEEt2jWH8fduiN9cmZzkSj8sSSx6txXkhXyZs";
        let dir = tempfile::tempdir().unwrap();

        // Scenario A: the note-1 landmine vault — same destination xpub imported twice
        // (second time with a fingerprint origin), plan handout recorded under the FIRST
        // import's id; plus a note-21 UTXO stored under the wrong old-wallet row.
        let db = dir.path().join("v6-landmine.db");
        {
            let s = vault_at_version(&db, 6);
            let ins = |role: &str, st: &str, desc: String| {
                s.conn
                    .execute(
                        "INSERT INTO wallets (role, descriptor, script_type, source) VALUES (?1, ?2, ?3, 'xpub')",
                        rusqlite::params![role, desc, st],
                    )
                    .unwrap();
                s.conn.last_insert_rowid()
            };
            let old_wpkh = ins("old", "wpkh", format!("wpkh({TPUB_OLD}/<0;1>/*)"));
            let new_first = ins("new", "wpkh", format!("wpkh({TPUB_NEW}/<0;1>/*)"));
            let _new_second =
                ins("new", "wpkh", format!("wpkh([976d1a60/84'/1'/0']{TPUB_NEW}/<0;1>/*)"));
            let _old_tr = ins("old", "tr", format!("tr({TPUB_OLD}/<0;1>/*)"));
            // Cursor rows from a plan generated while new_first was the newest row.
            for (addr, idx) in [("bcrt1qdest0", 0i64), ("bcrt1qdest1", 1i64)] {
                s.conn.execute(
                    "INSERT INTO addresses (wallet_id, address, derivation, derivation_index, used)
                     VALUES (?1, ?2, ?3, ?4, 1)",
                    rusqlite::params![new_first, addr, format!("external/{idx}"), idx],
                ).unwrap();
            }
            // Note-21 shape: a taproot coin stored under the FIRST old row's id.
            s.conn.execute(
                "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
                 VALUES ('aa:0', ?1, 'bcrt1ptr', 'tr', 50000, 3),
                        ('bb:1', ?1, 'bcrt1qwp', 'wpkh', 70000, 3)",
                [old_wpkh],
            ).unwrap();
        }
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.schema_version().unwrap(), LATEST_VERSION);
        let active: Vec<(String, String, i64)> = s
            .conn()
            .prepare("SELECT role, script_type, id FROM wallets WHERE active = 1 ORDER BY role, script_type")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert_eq!(
            active.iter().map(|(r, t, _)| (r.as_str(), t.as_str())).collect::<Vec<_>>(),
            [("new", "wpkh"), ("old", "tr"), ("old", "wpkh")],
            "one active row per (role, script_type): {active:?}"
        );
        let new_active = active.iter().find(|(r, _, _)| r == "new").unwrap().2;
        assert_eq!(new_active, 3, "latest destination import wins");
        // The cursor moved to the surviving same-xpub row — the landmine (§7 note 1).
        let (n_addr, anchored): (i64, i64) = s
            .conn()
            .query_row(
                "SELECT COUNT(*), COUNT(CASE WHEN wallet_id = ?1 THEN 1 END) FROM addresses",
                [new_active],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((n_addr, anchored), (2, 2), "cursor rows re-anchored to the active row");
        // Note 21: each UTXO now hangs off the active old row of its OWN script type.
        let tr_wallet: i64 = s
            .conn()
            .query_row("SELECT wallet_id FROM utxos WHERE outpoint = 'aa:0'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tr_wallet, 4, "tr coin re-anchored to the tr descriptor's row");
        let wpkh_wallet: i64 = s
            .conn()
            .query_row("SELECT wallet_id FROM utxos WHERE outpoint = 'bb:1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(wpkh_wallet, 1, "wpkh coin stays under the wpkh row");
        // The unique partial index now enforces the invariant at the schema level.
        let dup = s.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, source, active)
             VALUES ('new', 'wpkh(x/<0;1>/*)', 'wpkh', 'xpub', 1)",
            [],
        );
        assert!(dup.is_err(), "a second ACTIVE (role, script_type) row must be refused");
        drop(s);

        // Scenario B: a corrected destination (DIFFERENT xpub) — the old import's cursor
        // rows must NOT be grafted onto the new key's row.
        let db_b = dir.path().join("v6-corrected.db");
        {
            let s = vault_at_version(&db_b, 6);
            s.conn.execute(
                "INSERT INTO wallets (role, descriptor, script_type, source) VALUES
                 ('new', ?1, 'wpkh', 'xpub'), ('new', ?2, 'wpkh', 'xpub')",
                rusqlite::params![
                    format!("wpkh({TPUB_NEW}/<0;1>/*)"),
                    format!("wpkh({TPUB_THIRD}/<0;1>/*)")
                ],
            ).unwrap();
            s.conn.execute(
                "INSERT INTO addresses (wallet_id, address, derivation, derivation_index, used)
                 VALUES (1, 'bcrt1qother0', 'external/0', 0, 1)",
                [],
            ).unwrap();
        }
        let s = Store::open(&db_b, "pw").unwrap();
        let (active_id, cursor_holder): (i64, i64) = (
            s.conn()
                .query_row("SELECT id FROM wallets WHERE role='new' AND active=1", [], |r| r.get(0))
                .unwrap(),
            s.conn().query_row("SELECT wallet_id FROM addresses", [], |r| r.get(0)).unwrap(),
        );
        assert_eq!(active_id, 2, "the corrected (latest) import is the active destination");
        assert_eq!(cursor_holder, 1, "a different-xpub duplicate's cursor is NOT re-anchored");
    }

    /// The v8 migration path an EXISTING vault takes on open (audit N3/F2): planned_txs is
    /// rebuilt with AUTOINCREMENT (deleted ids are never reused again) and every row gets a
    /// unique identity nonce; the vault is stamped with a durable UUID that survives
    /// reopens; and the broadcast_leases table exists. Existing row data is untouched.
    #[test]
    fn v8_identity_autoincrement_and_vault_uuid_on_existing_vault_open() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v7.db");
        {
            let s = vault_at_version(&db, 7);
            s.conn.execute(
                "INSERT INTO plans (dial, privacy_score, notes, status) VALUES (5, 0.5, '', 'approved')",
                [],
            ).unwrap();
            // Two rows, one mid-flight with a txid — the exact shape a pre-v8 vault holds.
            s.conn.execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, txid, broadcast_failures)
                 VALUES (1, 0, '{}', 'broadcasting', 'aa11', 0),
                        (1, 1, '{}', 'signed', NULL, 2)",
                [],
            ).unwrap();
        }
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.schema_version().unwrap(), LATEST_VERSION, "old vault migrates on open");

        // Row data preserved; each row got a unique non-empty identity nonce.
        let rows: Vec<(i64, String, Option<String>, i64, String)> = s
            .conn()
            .prepare("SELECT id, state, txid, broadcast_failures, identity FROM planned_txs ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].0, rows[0].1.as_str(), rows[0].2.as_deref(), rows[0].3),
                   (1, "broadcasting", Some("aa11"), 0));
        assert_eq!((rows[1].0, rows[1].1.as_str(), rows[1].2.as_deref(), rows[1].3),
                   (2, "signed", None, 2));
        assert!(rows.iter().all(|r| r.4.len() == 32), "32-hex nonce per row: {rows:?}");
        assert_ne!(rows[0].4, rows[1].4, "identities are unique per row");

        // AUTOINCREMENT: delete the highest row, insert a new one — the freed id is NOT
        // reused (the pre-v8 rowid reuse is what let a stale in-flight write rebind, N3).
        s.conn().execute("DELETE FROM planned_txs WHERE id = 2", []).unwrap();
        s.conn().execute(
            "INSERT INTO planned_txs (plan_id, seq, spec) VALUES (1, 2, '{}')", [],
        ).unwrap();
        let new_id = s.conn().last_insert_rowid();
        assert_eq!(new_id, 3, "deleted id 2 is never handed out again");

        // The vault UUID: stamped, 32 hex chars, stable across reopen.
        let uuid = s.vault_uuid().unwrap();
        assert_eq!(uuid.len(), 32, "{uuid}");
        drop(s);
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.vault_uuid().unwrap(), uuid, "uuid survives reopen");

        // The leases table exists with its expected shape.
        s.conn().execute(
            "INSERT INTO broadcast_leases (planned_tx_id, identity, vault_uuid, txid)
             VALUES (1, 'i', ?1, 't')",
            [&uuid],
        ).unwrap();
        let n: i64 = s.conn().query_row(
            "SELECT count(*) FROM broadcast_leases", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
    }

    /// The v9 migration path an EXISTING vault takes on open (audit F4/F5): planned_txs is
    /// rebuilt so `confirming` is a legal state and the confirmation-observation columns
    /// exist; row data, identities, AND the AUTOINCREMENT high-water mark survive (an id
    /// freed by a pre-v9 reset is still never handed out again — N3 must not regress
    /// through the rebuild); child rows (psbts, leases) still resolve; plans gained the
    /// verification columns.
    #[test]
    fn v9_confirming_state_and_id_high_water_on_existing_vault_open() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v8.db");
        {
            let s = vault_at_version(&db, 8);
            s.conn.execute(
                "INSERT INTO plans (dial, privacy_score, notes, status) VALUES (5, 0.5, '', 'approved')",
                [],
            ).unwrap();
            s.conn.execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, txid, rebroadcast_count)
                 VALUES (1, 0, '{}', 'broadcasting', 'aa11', 2),
                        (1, 1, '{}', 'signed', NULL, 0),
                        (1, 2, '{}', 'queued', NULL, 0)",
                [],
            ).unwrap();
            // A pre-v9 reset freed id 3: the counter must remember it across the rebuild.
            s.conn.execute("DELETE FROM planned_txs WHERE id = 3", []).unwrap();
            s.conn.execute(
                "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (1, 'signed', 'beef')",
                [],
            ).unwrap();
            let uuid = s.vault_uuid().unwrap();
            s.conn.execute(
                "INSERT INTO broadcast_leases (planned_tx_id, identity, vault_uuid, txid)
                 VALUES (2, 'i', ?1, 't')",
                [&uuid],
            ).unwrap();
        }
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.schema_version().unwrap(), LATEST_VERSION, "old vault migrates on open");

        type Row = (i64, String, Option<String>, i64, String, Option<i64>, i64);
        let rows: Vec<Row> = s
            .conn()
            .prepare("SELECT id, state, txid, rebroadcast_count, identity, confirmed_height, confirmations
                      FROM planned_txs ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].0, rows[0].1.as_str(), rows[0].2.as_deref(), rows[0].3, rows[0].5, rows[0].6),
                   (1, "broadcasting", Some("aa11"), 2, None, 0));
        assert_eq!((rows[1].0, rows[1].1.as_str(), rows[1].3), (2, "signed", 0));
        assert!(rows.iter().all(|r| r.4.len() == 32), "identities preserved: {rows:?}");

        // The new state is legal; the observation columns take values.
        s.conn().execute(
            "UPDATE planned_txs SET state = 'confirming', confirmed_height = 100,
                    confirmed_block_hash = 'h', confirmations = 1 WHERE id = 1",
            [],
        ).expect("confirming is a legal state post-v9");

        // Id high-water mark preserved through the rebuild: the freed id 3 is never reused.
        s.conn().execute(
            "INSERT INTO planned_txs (plan_id, seq, spec) VALUES (1, 3, '{}')", [],
        ).unwrap();
        assert_eq!(s.conn().last_insert_rowid(), 4, "id 3 (freed pre-v9) stays unused");

        // Child rows still resolve after the rebuild.
        let (psbts, leases): (i64, i64) = s.conn().query_row(
            "SELECT (SELECT count(*) FROM psbts p JOIN planned_txs t ON t.id = p.planned_tx_id),
                    (SELECT count(*) FROM broadcast_leases l JOIN planned_txs t ON t.id = l.planned_tx_id)",
            [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!((psbts, leases), (1, 1));

        // Plans carry the verification columns (NULL until the scheduler verifies).
        let v: Option<String> = s.conn().query_row(
            "SELECT verification FROM plans WHERE id = 1", [], |r| r.get(0)).unwrap();
        assert!(v.is_none());
        s.conn().execute(
            "UPDATE plans SET verification = '{\"status\":\"verified\"}', verified_at = 1 WHERE id = 1", [],
        ).unwrap();
    }

    /// The v10 migration path an EXISTING vault takes on open (post-remediation M1/M2):
    /// `planned_txs.exposed_at` exists, is NULL for rows whose signed bytes never left the
    /// machine (queued / signed-but-unsent / a build failure with zero strikes), and is
    /// backfilled for every row that provably was handed to a server — exposed states,
    /// leased rows, and `failed` rows that accrued broadcast strikes.
    #[test]
    fn v10_exposure_marker_backfill_on_existing_vault_open() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v9.db");
        {
            let s = vault_at_version(&db, 9);
            s.conn.execute(
                "INSERT INTO plans (dial, privacy_score, notes, status) VALUES (5, 0.5, '', 'approved')",
                [],
            ).unwrap();
            s.conn.execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, txid, broadcast_failures, updated_at)
                 VALUES (1, 0, '{}', 'broadcasting', 'aa11', 0, 1000),
                        (1, 1, '{}', 'signed', 'bb22', 0, 1001),
                        (1, 2, '{}', 'failed', 'cc33', 3, 1002),
                        (1, 3, '{}', 'failed', NULL, 0, 1003),
                        (1, 4, '{}', 'queued', NULL, 0, 1004),
                        (1, 5, '{}', 'signed', 'ee55', 0, 1005),
                        (1, 6, '{}', 'confirmed', 'ff66', 0, 1006)",
                [],
            ).unwrap();
            let uuid = s.vault_uuid().unwrap();
            // Row 6 is `signed` under a lease: it may already be on the wire.
            s.conn.execute(
                "INSERT INTO broadcast_leases (planned_tx_id, identity, vault_uuid, txid)
                 VALUES (6, 'i', ?1, 'ee55')",
                [&uuid],
            ).unwrap();
        }
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.schema_version().unwrap(), LATEST_VERSION, "old vault migrates on open");
        let rows: Vec<(i64, String, Option<i64>)> = s
            .conn()
            .prepare("SELECT id, state, exposed_at FROM planned_txs ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        let exposed: Vec<(i64, Option<i64>)> = rows.iter().map(|(id, _, e)| (*id, *e)).collect();
        assert_eq!(
            exposed,
            vec![
                (1, Some(1000)), // broadcasting: exposed by state
                (2, None),       // signed, unleased: never left the machine
                (3, Some(1002)), // failed WITH strikes: struck on the send path
                (4, None),       // failed, no strikes: a build/sign failure
                (5, None),       // queued
                (6, Some(1005)), // signed under a lease
                (7, Some(1006)), // confirmed
            ],
            "{rows:?}"
        );
        // A fresh row gets no marker until a broadcast path stamps it.
        s.conn().execute("INSERT INTO planned_txs (plan_id, seq, spec) VALUES (1, 7, '{}')", []).unwrap();
        let e: Option<i64> = s.conn().query_row(
            "SELECT exposed_at FROM planned_txs WHERE seq = 7", [], |r| r.get(0)).unwrap();
        assert!(e.is_none());
    }

    /// D55: the v11 backfill rule. Every plan that predates `plans.started_at` was driven
    /// under the old contract (signing was the only gate; the planner's clock started at
    /// generation), so on upgrade it is ALREADY started — at its creation time, the anchor
    /// its windows were laid against — and its signed-but-unbroadcast rows keep their
    /// windows exactly. A plan inserted AFTER the migration starts life un-started (NULL).
    #[test]
    fn v11_started_at_backfill_on_existing_vault_open() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v10.db");
        {
            let s = vault_at_version(&db, 10);
            s.conn.execute(
                "INSERT INTO plans (dial, privacy_score, notes, status, created_at)
                 VALUES (5, 0.5, '', 'approved', 1700000000),
                        (3, 0.3, '', 'completed', 1700001000)",
                [],
            ).unwrap();
            s.conn.execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, not_before, not_after)
                 VALUES (1, 0, '{}', 'signed', 1700003600, 1700007200),
                        (1, 1, '{}', 'broadcasting', 1700009000, 1700012600)",
                [],
            ).unwrap();
        }
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.schema_version().unwrap(), LATEST_VERSION, "old vault migrates on open");
        let rows: Vec<(i64, Option<i64>, i64)> = s
            .conn()
            .prepare("SELECT id, started_at, created_at FROM plans ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert_eq!(
            rows,
            vec![(1, Some(1_700_000_000), 1_700_000_000), (2, Some(1_700_001_000), 1_700_001_000)],
            "every pre-existing plan is started at its creation time: {rows:?}"
        );
        // The windows of the in-flight plan are untouched by the upgrade.
        let w: Vec<(i64, i64)> = s
            .conn()
            .prepare("SELECT not_before, not_after FROM planned_txs ORDER BY seq")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert_eq!(w, vec![(1_700_003_600, 1_700_007_200), (1_700_009_000, 1_700_012_600)]);
        // A plan created after the migration is NOT started until Start is pressed.
        s.conn().execute("INSERT INTO plans (dial, status) VALUES (4, 'approved')", []).unwrap();
        let st: Option<i64> = s
            .conn()
            .query_row("SELECT started_at FROM plans WHERE id = 3", [], |r| r.get(0))
            .unwrap();
        assert!(st.is_none(), "a fresh plan waits for Start");
    }

    /// D56: the v12 backfill rule. A vault whose confirmed plan already had its `utxos`
    /// rows pruned (the live symptom: every amount reader showed 0) gets `input_sats` /
    /// `fee_sats` on every planned tx from its NEWEST PARSEABLE PSBT blob — the signed row
    /// (raw tx hex, no input values) is skipped, the unsigned PSBT beneath it answers; a
    /// row whose only blob is unreadable, and a never-built row, stay NULL ("unknown",
    /// never 0). Everything else on the rows is untouched.
    #[test]
    fn v12_amounts_backfill_from_psbt_blobs_on_a_vault_whose_utxo_rows_are_gone() {
        use crate::amounts::testutil::{psbt_b64, raw_tx_hex};
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v11.db");
        let confirmed_psbt = psbt_b64(&[(1, 0, 500_000)], &[300_000, 190_000], true, true);
        let signed_psbt = psbt_b64(&[(2, 1, 400_000), (3, 0, 100_000)], &[480_000], true, false);
        let rebuilt_old = psbt_b64(&[(4, 0, 250_000)], &[240_000], true, false);
        let rebuilt_new = psbt_b64(&[(4, 0, 250_000)], &[241_000], true, false);
        {
            let s = vault_at_version(&db, 11);
            s.conn.execute(
                "INSERT INTO plans (dial, privacy_score, notes, status, created_at, started_at)
                 VALUES (5, 0.5, '', 'completed', 1700000000, 1700000000)",
                [],
            ).unwrap();
            // No utxos rows at all: the plan's inputs were pruned on confirmation.
            s.conn.execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, txid) VALUES
                    (1, 0, '{}', 'confirmed', 'aa'),
                    (1, 1, '{}', 'signed', 'bb'),
                    (1, 2, '{}', 'awaiting_signature', NULL),
                    (1, 3, '{}', 'awaiting_signature', NULL),
                    (1, 4, '{}', 'queued', NULL)",
                [],
            ).unwrap();
            for (id, kind, blob) in [
                (1, "unsigned", confirmed_psbt.clone()),
                (1, "signed", raw_tx_hex()),      // newest for tx 1: raw hex, no amounts
                (2, "unsigned", signed_psbt.clone()),
                (2, "signed", raw_tx_hex()),
                (3, "unsigned", rebuilt_old.clone()),
                (3, "unsigned", rebuilt_new.clone()), // a rebuild: the newest blob wins
                (4, "unsigned", "cHNidA".to_string()), // unreadable: stays unknown
            ] {
                s.conn.execute(
                    "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, ?2, ?3)",
                    rusqlite::params![id, kind, blob],
                ).unwrap();
            }
        }
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.schema_version().unwrap(), LATEST_VERSION, "old vault migrates on open");
        type Row = (i64, String, Option<i64>, Option<i64>, Option<String>);
        let rows: Vec<Row> = s
            .conn()
            .prepare("SELECT id, state, input_sats, fee_sats, txid FROM planned_txs ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert_eq!(
            rows,
            vec![
                (1, "confirmed".into(), Some(500_000), Some(10_000), Some("aa".into())),
                (2, "signed".into(), Some(500_000), Some(20_000), Some("bb".into())),
                (3, "awaiting_signature".into(), Some(250_000), Some(9_000), None),
                (4, "awaiting_signature".into(), None, None, None),
                (5, "queued".into(), None, None, None),
            ],
            "{rows:?}"
        );
        let utxos: i64 = s.conn().query_row("SELECT count(*) FROM utxos", [], |r| r.get(0)).unwrap();
        assert_eq!(utxos, 0, "the backfill needed no utxo rows");
        // The blob reader agrees with the persisted columns, per input.
        let a = s.tx_psbt_amounts(2).unwrap();
        assert_eq!((a.input_sats, a.fee_sats), (500_000, 20_000));
        assert_eq!(a.inputs.iter().map(|i| i.amount_sats).collect::<Vec<_>>(), vec![400_000, 100_000]);
        assert!(s.tx_psbt_amounts(4).is_none());
        assert!(s.tx_psbt_amounts(5).is_none());
        // A row inserted after the migration starts unknown until the engine records a build.
        s.conn().execute("INSERT INTO planned_txs (plan_id, seq, spec) VALUES (1, 9, '{}')", []).unwrap();
        let fresh: (Option<i64>, Option<i64>) = s
            .conn()
            .query_row("SELECT input_sats, fee_sats FROM planned_txs WHERE seq = 9", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(fresh, (None, None));
    }

    /// The v16 migration path an EXISTING vault takes on open (first-box-run follow-ups
    /// K4): the wallets imported before it have no recorded device, whatever their source
    /// says, and everything else about them reads back as it was.
    #[test]
    fn v16_wallet_device_is_empty_on_every_row_of_an_existing_vault() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v15.db");
        {
            let s = vault_at_version(&db, 15);
            s.conn.execute(
                "INSERT INTO wallets (role, descriptor, script_type, source) VALUES
                 ('old', 'wpkh(a/<0;1>/*)', 'wpkh', 'trezor-usb'),
                 ('old', 'tr(b/<0;1>/*)', 'tr', 'xpub'),
                 ('new', 'wpkh(c/<0;1>/*)', 'wpkh', 'trezor-browser')",
                [],
            ).unwrap();
        }
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.schema_version().unwrap(), LATEST_VERSION, "old vault migrates on open");
        let rows: Vec<(String, String, Option<String>)> = s
            .conn()
            .prepare("SELECT descriptor, source, device FROM wallets ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        let row = |d: &str, source: &str| (d.to_string(), source.to_string(), None);
        assert_eq!(rows, [
            row("wpkh(a/<0;1>/*)", "trezor-usb"),
            row("tr(b/<0;1>/*)", "xpub"),
            row("wpkh(c/<0;1>/*)", "trezor-browser"),
        ]);
    }

    /// The v17 migration path an EXISTING vault takes on open (first-box-run follow-ups K3):
    /// a plan made before it has no notes kept, and reads back as it was.
    #[test]
    fn v17_a_plan_of_an_existing_vault_has_no_notes() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v16.db");
        {
            let s = vault_at_version(&db, 16);
            s.conn.execute(
                "INSERT INTO plans (dial, privacy_score, notes, status)
                 VALUES (5, 0.5, 'One source coin per transaction.', 'approved')", [],
            ).unwrap();
        }
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.schema_version().unwrap(), LATEST_VERSION, "old vault migrates on open");
        assert_eq!(s.plan_notes(1).unwrap(), None);
        let row: (String, String) = s.conn()
            .query_row("SELECT notes, status FROM plans WHERE id = 1", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(row, ("One source coin per transaction.".into(), "approved".into()));
    }

    /// The v18 migration path an EXISTING vault takes on open (key-exposure 02): its coins
    /// are kept and their key exposure is not known, neither visible nor hidden.
    #[test]
    fn v18_the_coins_of_an_existing_vault_have_no_known_exposure() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v17.db");
        {
            let s = vault_at_version(&db, 17);
            s.conn.execute("INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','tr(a/<0;1>/*)','tr','xpub')", []).unwrap();
            s.conn.execute(
                "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
                 VALUES ('aa:0', 1, 'bcrt1pcoin', 'tr', 70000, 3)", [],
            ).unwrap();
        }
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.schema_version().unwrap(), LATEST_VERSION, "old vault migrates on open");
        let row: (i64, Option<bool>) = s.conn()
            .query_row("SELECT amount_sats, key_visible FROM utxos WHERE outpoint = 'aa:0'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(row, (70000, None));
    }

    /// The v19 migration path an EXISTING vault takes on open (key-exposure 07): its plan is
    /// switched off and its sends have no record of what they held.
    #[test]
    fn v19_a_plan_of_an_existing_vault_is_switched_off_and_its_sends_have_no_record() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v18.db");
        {
            let s = vault_at_version(&db, 18);
            s.conn.execute("INSERT INTO plans (dial, status) VALUES (5, 'approved')", []).unwrap();
            s.conn.execute("INSERT INTO planned_txs (plan_id, seq, spec, not_before) VALUES (1, 0, '{}', 77)", []).unwrap();
        }
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.schema_version().unwrap(), 19, "old vault migrates on open");
        let row: (bool, i64, Option<String>) = s.conn().query_row(
            "SELECT p.key_visible_first, t.not_before, t.key_exposure FROM plans p JOIN planned_txs t ON t.plan_id = p.id",
            [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        assert_eq!(row, (false, 77, None));
    }

    /// The v14 migration path an EXISTING vault takes on open (decision #14 / D74): every
    /// wallet row reads back as account 0 (the only account the pre-v14 import ever
    /// fetched), and the active-set index now keys on (role, script_type, account) — a
    /// second active account of the same type is accepted, a duplicate is still refused,
    /// and superseded (inactive) rows stay free of the constraint as before.
    #[test]
    fn v14_wallet_account_column_and_per_account_active_index_on_existing_vault_open() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v13.db");
        {
            let s = vault_at_version(&db, 13);
            s.conn.execute(
                "INSERT INTO wallets (role, descriptor, script_type, source, active) VALUES
                 ('old', 'wpkh(a/<0;1>/*)', 'wpkh', 'trezor-browser', 1),
                 ('old', 'tr(b/<0;1>/*)', 'tr', 'trezor-browser', 1),
                 ('old', 'wpkh(z/<0;1>/*)', 'wpkh', 'xpub', 0),
                 ('new', 'wpkh(c/<0;1>/*)', 'wpkh', 'xpub', 1)",
                [],
            ).unwrap();
        }
        let s = Store::open(&db, "pw").unwrap();
        assert_eq!(s.schema_version().unwrap(), LATEST_VERSION, "old vault migrates on open");
        let rows: Vec<(String, String, i64, i64)> = s
            .conn()
            .prepare("SELECT role, script_type, account, active FROM wallets ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|(_, _, account, _)| *account == 0), "every pre-v14 row is account 0: {rows:?}");
        assert_eq!(rows.iter().filter(|(_, _, _, active)| *active == 1).count(), 3, "activity untouched");
        // (old, wpkh, 1) joins the active set next to (old, wpkh, 0)…
        s.conn()
            .execute(
                "INSERT INTO wallets (role, descriptor, script_type, source, active, account)
                 VALUES ('old', 'wpkh(d/<0;1>/*)', 'wpkh', 'trezor-browser', 1, 1)",
                [],
            )
            .unwrap();
        // …a second active (old, wpkh, 1) or (old, wpkh, 0) is refused by the schema…
        for account in [0, 1] {
            let dup = s.conn().execute(
                "INSERT INTO wallets (role, descriptor, script_type, source, active, account)
                 VALUES ('old', 'wpkh(e/<0;1>/*)', 'wpkh', 'xpub', 1, ?1)",
                [account],
            );
            assert!(dup.is_err(), "a second ACTIVE (old, wpkh, {account}) row must be refused");
        }
        // …while an INACTIVE duplicate (a superseded import) is history and always allowed.
        s.conn()
            .execute(
                "INSERT INTO wallets (role, descriptor, script_type, source, active, account)
                 VALUES ('old', 'wpkh(f/<0;1>/*)', 'wpkh', 'xpub', 0, 1)",
                [],
            )
            .unwrap();
        let active: Vec<(String, String, i64)> = s
            .conn()
            .prepare("SELECT role, script_type, account FROM wallets WHERE active = 1 ORDER BY role, script_type, account")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert_eq!(
            active.iter().map(|(r, t, a)| (r.as_str(), t.as_str(), *a)).collect::<Vec<_>>(),
            [("new", "wpkh", 0), ("old", "tr", 0), ("old", "wpkh", 0), ("old", "wpkh", 1)],
            "one active row per (role, script_type, account): {active:?}"
        );
    }

    /// A missing file still fails the wipe (nothing was erased) rather than reporting one.
    #[test]
    fn wipe_of_missing_file_errors() {
        let dir = tempfile::tempdir().unwrap();
        assert!(overwrite_and_delete(&dir.path().join("absent")).is_err());
    }

    /// journal_mode=DELETE is load-bearing (single encrypted main file → secure-erase story);
    /// apply_key now reads the resulting mode back, so an open store IS the checked invariant.
    #[test]
    fn journal_mode_is_delete_after_open() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("jm.db"), "pw").unwrap();
        let mode: String =
            store.conn().query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "delete");
    }

    /// Failed creation leaves no half-vault behind (a reservation that cannot even be taken
    /// publishes nothing; see `failed_create_removes_only_what_it_owns` for the later stages).
    #[test]
    fn failed_create_cleans_both_files() {
        let dir = tempfile::tempdir().unwrap();
        // Simulate a creation failure: point at a path whose parent is a FILE.
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let doomed = blocker.join("vault.db"); // parent is a file → create fails
        assert!(Store::open(&doomed, "pw").is_err());
        assert!(!salt_path(&doomed).exists(), "no orphan sidecar after failed create");
    }

    // ---- audit 2026-09-07 F01: concurrent creation of the same vault name ----

    use create_hooks::Stage;

    /// Sorted names of everything in `dir` — the whole-directory view a test uses to prove
    /// a creator left nothing behind (no temp files, no stray sidecar).
    fn dir_entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn is_already_exists(r: &Result<()>) -> bool {
        matches!(r, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists)
    }

    /// Park a creator of `db` (own thread, `first_pw`) at `stage`, run `during` while it is
    /// parked, release it, and return `(creator's result, during's result)`.
    fn with_parked_creator<T>(
        db: &Path,
        first_pw: &'static str,
        stage: Stage,
        during: impl FnOnce() -> T,
    ) -> (Result<()>, T) {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Condvar, Mutex};
        let entered = Arc::new(AtomicBool::new(false));
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let _hook = {
            let (db, entered, gate) = (db.to_path_buf(), entered.clone(), gate.clone());
            create_hooks::install(move |p, s| {
                if p == db && s == stage {
                    entered.store(true, Ordering::SeqCst);
                    let (m, cv) = &*gate;
                    let mut open = m.lock().unwrap();
                    while !*open {
                        open = cv.wait(open).unwrap();
                    }
                }
            })
        };
        let first = {
            let db = db.to_path_buf();
            std::thread::spawn(move || Store::create(&db, first_pw).map(drop))
        };
        let start = std::time::Instant::now();
        while !entered.load(Ordering::SeqCst) {
            assert!(start.elapsed().as_secs() < 60, "creator never reached {stage:?}");
            std::thread::yield_now();
        }
        let out = during();
        {
            let (m, cv) = &*gate;
            *m.lock().unwrap() = true;
            cv.notify_all();
        }
        (first.join().unwrap(), out)
    }

    /// Two creators for the same unused name, at both stages the first can be caught in
    /// (name reserved / sidecar published), with equal and with different passwords:
    /// exactly one succeeds, the loser gets `AlreadyExists` having neither replaced nor
    /// deleted the winner's sidecar nor left a temp file, and the vault reopens with the
    /// winner's password only.
    #[test]
    fn concurrent_create_exactly_one_wins_and_loser_touches_nothing() {
        for stage in [Stage::Reserved, Stage::SaltPublished] {
            for (first_pw, second_pw) in [
                ("first-passphrase", "second-passphrase"),
                ("same-passphrase", "same-passphrase"),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let db = dir.path().join("new.db");
                let salt = salt_path(&db);
                let (first, salt_seen) = with_parked_creator(&db, first_pw, stage, || {
                    let before = std::fs::read(&salt).ok();
                    assert_eq!(before.is_some(), stage == Stage::SaltPublished, "{stage:?}");
                    assert_eq!(std::fs::metadata(&db).unwrap().len(), 0, "name reserved, DB not yet written");

                    let second = Store::create(&db, second_pw).map(drop);
                    assert!(is_already_exists(&second), "{stage:?}/{first_pw}/{second_pw}: loser gets AlreadyExists, got {second:?}");

                    let after = std::fs::read(&salt).ok();
                    assert_eq!(before, after, "{stage:?}: loser must neither replace nor delete the sidecar");
                    assert_eq!(std::fs::metadata(&db).unwrap().len(), 0, "loser did not write the reserved file");
                    let expected: Vec<String> = match stage {
                        Stage::Reserved => vec!["new.db".into()],
                        Stage::SaltPublished => vec!["new.db".into(), "new.db.salt".into()],
                    };
                    assert_eq!(dir_entries(dir.path()), expected, "{stage:?}: loser left no temp files");
                    after
                });
                first.unwrap_or_else(|e| panic!("{stage:?}: the reserving creator succeeds: {e}"));
                assert_eq!(dir_entries(dir.path()), ["new.db", "new.db.salt"], "{stage:?}: exactly the pair, no temp");
                if let Some(seen) = salt_seen {
                    assert_eq!(std::fs::read(&salt).unwrap(), seen, "{stage:?}: the sidecar the loser saw is the one that stayed");
                }
                drop(Store::open(&db, first_pw).unwrap_or_else(|e| panic!("{stage:?}: winner's vault reopens with its password: {e}")));
                if first_pw != second_pw {
                    assert!(
                        matches!(Store::open(&db, second_pw), Err(Error::Open(_))),
                        "{stage:?}: the loser's password does not open the winner's vault"
                    );
                }
            }
        }
    }

    /// The audit's reproduction (`audit_duplicate_create_destroys_winning_salt`), kept as
    /// the regression: the second creator starts the moment the first sidecar is visible.
    /// Under the old order that moment was "inside the first creator's KDF, before its DB
    /// existed", and the second creator's failure deleted the salt the first was keying
    /// with. Now a sidecar can only appear after the name is owned, so the second creator
    /// must lose, and lose without touching anything. No hook — plain timing, as audited.
    #[test]
    fn duplicate_create_cannot_destroy_winning_salt() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("new.db");
        let salt = salt_path(&db);
        let first = {
            let db = db.clone();
            std::thread::spawn(move || Store::create(&db, "first-passphrase").map(drop))
        };
        let start = std::time::Instant::now();
        while !salt.exists() {
            assert!(start.elapsed().as_secs() < 60, "first creator never published a sidecar");
            std::thread::yield_now();
        }
        assert!(db.exists(), "the sidecar is never visible before the database is reserved");
        let second = Store::create(&db, "second-passphrase").map(drop);
        let first = first.join().unwrap();

        first.expect("first creator succeeds");
        assert!(is_already_exists(&second), "second creator loses: {second:?}");
        assert_eq!(dir_entries(dir.path()), ["new.db", "new.db.salt"]);
        drop(Store::open(&db, "first-passphrase").expect("the winner's vault reopens"));
        assert!(matches!(Store::open(&db, "second-passphrase"), Err(Error::Open(_))));
    }

    /// A 0-byte DB file (a creation still in flight, or one that died between reserving the
    /// name and writing the database) is refused by name — with or without a sidecar — and
    /// never adopted under whatever passphrase is offered. `create` refuses to take it over
    /// too, and neither path touches the files.
    #[test]
    fn empty_db_file_is_refused_not_adopted() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("stub.db");
        let salt = salt_path(&db);
        std::fs::write(&db, b"").unwrap();

        // No sidecar: this is NOT the partial-backup error (that advice would be wrong here).
        match Store::open(&db, "pw") {
            Err(Error::VaultIncomplete { path }) => assert_eq!(path, db),
            other => panic!("expected VaultIncomplete, got {:?}", other.map(drop)),
        }
        // With a valid sidecar: still refused — SQLCipher would accept the empty file under
        // ANY key, so "pw" (or a typo of it) would silently become the vault's passphrase.
        write_salt(&db, &[7u8; SALT_LEN], CURRENT_KDF).unwrap();
        let sidecar_bytes = std::fs::read(&salt).unwrap();
        let err = Store::open(&db, "pw").err().expect("refused");
        assert!(matches!(err, Error::VaultIncomplete { .. }), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("stub.db") && msg.contains("0 bytes") && msg.contains("interrupted"), "{msg}");

        let create = Store::create(&db, "pw").map(drop);
        assert!(is_already_exists(&create), "{create:?}");

        assert_eq!(std::fs::metadata(&db).unwrap().len(), 0, "nothing wrote the stub");
        assert_eq!(std::fs::read(&salt).unwrap(), sidecar_bytes, "nothing touched the sidecar");
        assert_eq!(dir_entries(dir.path()), ["stub.db", "stub.db.salt"]);
    }

    /// Cleanup after a failure is limited to what the attempt owns. Failing BEFORE the
    /// sidecar is published (here: `<db>.salt` is a directory, so the rename cannot land)
    /// removes the reservation and nothing else; failing AFTER publication (the DB is made
    /// unreadable once the sidecar is in place) removes both halves — and in both cases no
    /// temp file survives.
    #[test]
    fn failed_create_removes_only_what_it_owns() {
        // Before publication: the sidecar path is occupied by something that is not ours.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("blocked.db");
        std::fs::create_dir(salt_path(&db)).unwrap();
        assert!(Store::create(&db, "pw").is_err());
        assert!(!db.exists(), "the reservation is released");
        assert!(salt_path(&db).is_dir(), "the sidecar path we never published is left alone");
        assert_eq!(dir_entries(dir.path()), ["blocked.db.salt"], "no temp file left");

        // After publication: corrupt the reserved DB at SaltPublished so the first SQLCipher
        // read fails; the attempt owns both files by then and removes both.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("doomed.db");
        let _hook = {
            let db = db.clone();
            create_hooks::install(move |p, s| {
                if p == db && s == Stage::SaltPublished {
                    std::fs::write(&db, vec![0xA5u8; 4096]).unwrap();
                }
            })
        };
        assert!(Store::create(&db, "pw").is_err());
        assert!(dir_entries(dir.path()).is_empty(), "both halves and any temp removed: {:?}", dir_entries(dir.path()));
    }
}
