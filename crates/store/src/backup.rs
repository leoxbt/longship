//! A **Backup** as one file (D181): a zip with the vault's two files under their own names.
//!
//! The format we write (`restore` also takes the two files packed again by another program, D187):
//! - exactly two entries, in this order: `<name>.db` (the encrypted database), then
//!   `<name>.db.salt` (its KDF salt; the vault cannot be opened without it);
//! - no folders, no comment, no other entry: never the saved key (`.resume`, or its
//!   half-written `.resume.tmp`) and never the list label (`.meta`);
//! - both stored, not compressed: encrypted bytes do not shrink;
//! - at most [`BACKUP_MAX_DB_BYTES`] and [`BACKUP_MAX_SALT_BYTES`], so that a restore can
//!   refuse anything larger before it writes. A vault above them gets no backup.
//!
//! The zip itself is not encrypted, and shows the vault's name and size. What is in the vault
//! needs its password, as before.

use std::io::{Cursor, Read, Write};
use std::path::Path;

use rusqlite::{Transaction, TransactionBehavior};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::store::{read_sidecar, salt_path};
use crate::{Error, Result, Store};

/// The largest database a backup holds: 1 GiB.
pub const BACKUP_MAX_DB_BYTES: u64 = 1 << 30;
/// The largest salt file a backup holds: 1 KiB (today's is under 60 bytes).
pub const BACKUP_MAX_SALT_BYTES: u64 = 1 << 10;

impl Store {
    /// This open vault, whose file is `path`, as a backup zip.
    ///
    /// Both files are read inside one SQLite write transaction that writes nothing. Taking it
    /// first rolls back whatever an interrupted write left, and until it ends no connection,
    /// in this process or another, can write; with `journal_mode = DELETE` the main file is
    /// then the whole database. The caller keeps the store to itself meanwhile (`&self` on a
    /// connection that is not shared between threads).
    pub fn backup(&self, path: &Path) -> Result<Vec<u8>> {
        let salt_path = salt_path(path);
        let still = Transaction::new_unchecked(self.conn(), TransactionBehavior::Immediate)?;
        // A salt no vault opens with would make a backup nobody can open.
        read_sidecar(path)?;
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        add(&mut zip, path, BACKUP_MAX_DB_BYTES)?;
        add(&mut zip, &salt_path, BACKUP_MAX_SALT_BYTES)?;
        still.rollback()?;
        Ok(zip.finish().map_err(std::io::Error::from)?.into_inner())
    }
}

/// Copy the file at `path` into the zip under its own name.
fn add(zip: &mut ZipWriter<Cursor<Vec<u8>>>, path: &Path, max: u64) -> Result<()> {
    let name = path.file_name().and_then(|n| n.to_str())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "the vault's file name is not plain text"))?;
    let mut file = std::fs::File::open(path)?;
    if file.metadata()?.len() > max {
        return Err(Error::BackupTooLarge { file: name.to_string(), max });
    }
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .unix_permissions(0o600);
    zip.start_file(name, options).map_err(std::io::Error::from)?;
    let mut chunk = vec![0u8; 256 * 1024];
    loop {
        match file.read(&mut chunk)? {
            0 => return Ok(()),
            n => zip.write_all(&chunk[..n])?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A vault larger than a restore would take gets no backup, and says what to do instead.
    #[test]
    fn a_vault_too_large_for_a_backup_is_refused_in_words() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("big.db");
        let store = Store::create(&db, "pw").unwrap();
        // Empty space after the database: 1 GiB and one byte, without writing it.
        std::fs::OpenOptions::new().write(true).open(&db).unwrap().set_len(1_073_741_825).unwrap();
        let e = store.backup(&db).unwrap_err();
        assert_eq!(e.to_string(), "big.db is larger than a backup can hold (1073741824 bytes). Stop longship and copy the vault's .db and .db.salt files instead.");
    }

    /// Without its salt file no copy of the vault could be opened: no backup is made, and the
    /// vault stays usable.
    #[test]
    fn a_vault_without_its_salt_file_gets_no_backup() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.db");
        let store = Store::create(&db, "pw").unwrap();
        std::fs::remove_file(dir.path().join("v.db.salt")).unwrap();
        assert!(matches!(store.backup(&db), Err(Error::SaltSidecarMissing { .. })));
        store.set_setting("k", "v").unwrap();
    }
}
