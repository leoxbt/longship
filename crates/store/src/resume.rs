//! D123 — the saved key that lets a vault keep sending after a restart.
//!
//! While a vault's plan is sending, the server keeps that vault's raw SQLCipher key in a
//! small file beside it, `<db>.resume`, so that after a restart or a power cut it can open
//! the vault again with nobody there and carry on. That is the whole trade: **anyone who can
//! read this file can open the vault** (read it, not move coins — the vault holds xpubs
//! only). The StartOS data drive does not protect it (LUKS with a fixed built-in password,
//! start-technologies PR #4568), so the file exists only while a plan sends and is removed
//! when the plan settles, pauses, or the vault closes or is erased. On a copy-on-write
//! filesystem or an SSD the old bytes can stay on the disk after a removal; nothing here
//! claims otherwise. The StartOS package leaves `*.resume` out of its backups.
//!
//! Format (text, owner-only): `SMRESUME1\n<64 hex chars>\n`. Never the passphrase.
//!
//! The file is written under the same hostile-directory rules as the `.meta` hint: a
//! symlink planted at the path is replaced as itself, never written through, and a read
//! refuses anything but a regular file.

use std::io::Write;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::store::VaultKey;

/// First line of a saved-key file.
const MAGIC: &str = "SMRESUME1";

/// Longest file a read accepts: the magic, a newline, 64 hex chars, a newline — with room.
const MAX_LEN: u64 = 128;

/// Path of the saved key for a given DB path: `<db>.resume`.
pub fn resume_key_path(db_path: &Path) -> PathBuf {
    let mut p = db_path.as_os_str().to_owned();
    p.push(".resume");
    p.into()
}

/// The temporary name a write goes through before it is renamed into place.
pub(crate) fn resume_tmp_path(db_path: &Path) -> PathBuf {
    let mut p = db_path.as_os_str().to_owned();
    p.push(".resume.tmp");
    p.into()
}

/// Save `key` beside the vault at `db_path`, owner-only (0600 on Unix), replacing any
/// previous one. Written to a temporary name, flushed to disk, then renamed into place, so a
/// power cut leaves either the old file, the new one, or none — never half a key.
pub fn write_resume_key(db_path: &Path, key: &[u8; 32]) -> Result<()> {
    let tmp = resume_tmp_path(db_path);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let body = Zeroizing::new(format!("{MAGIC}\n{}\n", *hex(key)));
    let written = (|| -> std::io::Result<()> {
        let mut file = opts.open(&tmp)?;
        file.write_all(body.as_bytes())?;
        file.sync_all()
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    // `rename` replaces whatever entry sits at the final name — a planted symlink included —
    // as itself; it never writes through it.
    if let Err(e) = std::fs::rename(&tmp, resume_key_path(db_path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Some(dir) = db_path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Read the saved key beside the vault at `db_path`. `Ok(None)` when there is none. A file
/// that is not a regular file (a planted symlink, a directory) or does not parse is an
/// error — never a key.
pub fn read_resume_key(db_path: &Path) -> Result<Option<VaultKey>> {
    let path = resume_key_path(db_path);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() {
        return Err(Error::Open(format!("{} is not a regular file — ignored", path.display())));
    }
    if meta.len() > MAX_LEN {
        return Err(Error::Open(format!("{} is too long to be a saved key — ignored", path.display())));
    }
    let text = Zeroizing::new(std::fs::read_to_string(&path)?);
    let mut lines = text.lines();
    if lines.next() != Some(MAGIC) {
        return Err(Error::Open(format!("{} is not a longship saved key — ignored", path.display())));
    }
    let hexkey = lines.next().unwrap_or("").trim();
    if hexkey.len() != 64 || !hexkey.chars().all(|c| c.is_ascii_hexdigit()) || lines.any(|l| !l.trim().is_empty()) {
        return Err(Error::Open(format!("{} is damaged — ignored", path.display())));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hexkey[2 * i..2 * i + 2], 16)
            .map_err(|_| Error::Open(format!("{} is damaged — ignored", path.display())))?;
    }
    Ok(Some(key))
}

/// Remove the saved key beside the vault at `db_path` (and a half-written one): a regular
/// file is overwritten, then deleted; anything else is removed as itself, never followed.
/// Returns whether a saved key was there. Best effort on the overwrite — on a copy-on-write
/// filesystem or an SSD the old bytes may survive elsewhere on the disk.
pub fn remove_resume_key(db_path: &Path) -> bool {
    let path = resume_key_path(db_path);
    let existed = std::fs::symlink_metadata(&path).is_ok();
    let mut report = crate::store::WipeReport::default();
    crate::store::wipe_untrusted_file(&path, &mut report);
    crate::store::wipe_untrusted_file(&resume_tmp_path(db_path), &mut report);
    for left in &report.left_behind {
        tracing::warn!(path = ?left, "could not remove a saved vault key");
    }
    existed
}

/// D136: remove a saved key left under its temporary name (`<db>.resume.tmp`) by a crash
/// between the write and the rename, the same way [`remove_resume_key`] removes one; the
/// finished `<db>.resume` is left alone. Run at boot for every vault, whether it resumes or
/// not. Returns whether one was there.
pub fn remove_unfinished_resume_key(db_path: &Path) -> bool {
    let path = resume_tmp_path(db_path);
    let existed = std::fs::symlink_metadata(&path).is_ok();
    let mut report = crate::store::WipeReport::default();
    crate::store::wipe_untrusted_file(&path, &mut report);
    for left in &report.left_behind {
        tracing::warn!(path = ?left, "could not remove a saved vault key");
    }
    existed
}

fn hex(bytes: &[u8]) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    /// The key a vault is created with opens it again, through the file, with no passphrase;
    /// the file is owner-only; removing it leaves nothing behind.
    #[test]
    fn saved_key_round_trips_and_opens_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.db");
        let (store, key) = Store::create_keyed(&db, "correct horse battery staple 42").unwrap();
        store.set_setting("probe", "yes").unwrap();
        drop(store);

        assert!(read_resume_key(&db).unwrap().is_none(), "nothing saved yet");
        write_resume_key(&db, &key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(resume_key_path(&db)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the saved key is owner-only");
        }
        assert!(!resume_tmp_path(&db).exists(), "no temporary file left");
        let back = read_resume_key(&db).unwrap().expect("saved");
        assert_eq!(*back, *key);
        let reopened = Store::open_with_key(&db, &back).unwrap();
        assert_eq!(reopened.get_setting("probe").unwrap().as_deref(), Some("yes"));
        drop(reopened);

        // The keyed open hands back the same key the passphrase derives.
        let (_s, again) = Store::open_existing_keyed(&db, "correct horse battery staple 42").unwrap();
        assert_eq!(*again, *key);

        assert!(remove_resume_key(&db), "it was there");
        assert!(!resume_key_path(&db).exists());
        assert!(!remove_resume_key(&db), "nothing left to remove");
    }

    /// A wrong key is the same ambiguous open error as a wrong passphrase.
    #[test]
    fn a_wrong_saved_key_does_not_open_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.db");
        drop(Store::create(&db, "correct horse battery staple 42").unwrap());
        let wrong = [7u8; 32];
        assert!(matches!(Store::open_with_key(&db, &wrong), Err(Error::Open(_))));
    }

    /// Damaged, foreign or planted files are refused, never read as a key.
    #[test]
    fn damaged_or_planted_files_are_not_keys() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.db");
        let path = resume_key_path(&db);
        for body in ["", "SMRESUME1\n", "SMRESUME1\nzz\n", "OTHER\n00\n",
                     &format!("SMRESUME1\n{}\n", "ab".repeat(31)),
                     &format!("SMRESUME1\n{}\nextra\n", "ab".repeat(32))] {
            std::fs::write(&path, body).unwrap();
            assert!(read_resume_key(&db).is_err(), "refused: {body:?}");
        }
        std::fs::remove_file(&path).unwrap();
        #[cfg(unix)]
        {
            // A symlink planted at the path: never followed on read, replaced as itself on
            // write — its target is untouched.
            let target = dir.path().join("elsewhere");
            std::fs::write(&target, "keep me").unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();
            assert!(read_resume_key(&db).is_err());
            write_resume_key(&db, &[1u8; 32]).unwrap();
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep me");
            assert!(std::fs::symlink_metadata(&path).unwrap().is_file());
            assert_eq!(*read_resume_key(&db).unwrap().unwrap(), [1u8; 32]);
        }
    }

    /// D136: a crash between the temporary write and the rename leaves the key under the
    /// temporary name. The boot step wipes it; with no `.resume` there is nothing to resume.
    #[test]
    fn a_leftover_temporary_key_is_wiped_and_resumes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.db");
        std::fs::write(resume_tmp_path(&db), format!("SMRESUME1\n{}\n", "ab".repeat(32))).unwrap();

        assert!(remove_unfinished_resume_key(&db), "it was there");
        assert!(std::fs::symlink_metadata(resume_tmp_path(&db)).is_err(), "the temporary key is gone");
        assert!(read_resume_key(&db).unwrap().is_none(), "nothing resumes");
        assert!(!remove_unfinished_resume_key(&db), "nothing left to remove");
    }

    /// D136: beside a finished `.resume`, the leftover temporary key goes and the saved key
    /// stays, so the vault resumes as before.
    #[test]
    fn a_leftover_temporary_key_beside_a_saved_one_leaves_the_saved_one() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.db");
        write_resume_key(&db, &[5u8; 32]).unwrap();
        std::fs::write(resume_tmp_path(&db), format!("SMRESUME1\n{}\n", "cd".repeat(32))).unwrap();

        assert!(remove_unfinished_resume_key(&db));
        assert!(std::fs::symlink_metadata(resume_tmp_path(&db)).is_err(), "the temporary key is gone");
        assert_eq!(*read_resume_key(&db).unwrap().unwrap(), [5u8; 32], "the saved key is untouched");
    }

    /// Erasing a vault takes its saved key with it.
    #[test]
    fn erase_wipes_the_saved_key() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.db");
        let (store, key) = Store::create_keyed(&db, "correct horse battery staple 42").unwrap();
        drop(store);
        write_resume_key(&db, &key).unwrap();
        crate::secure_erase_files(&db).unwrap();
        assert!(!resume_key_path(&db).exists());
    }
}
