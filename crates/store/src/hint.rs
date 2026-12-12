//! The vault hint: a small PLAINTEXT sidecar (`<db>.meta`) that lets the vault list say
//! which network a vault is for and when it was last opened, without the passphrase.
//!
//! It is a display cache, never an authority. The network a vault runs on is the stamp
//! inside the encrypted database; the hint is rewritten from that stamp on every successful
//! open, so a missing, stale or tampered hint can only mislabel a row in the list — the
//! vault still opens on its real network. A backup stays two files (`.db` + `.salt`): a
//! vault restored without its hint simply shows no network until it is opened once.
//!
//! Being plaintext, it tells anyone who can read the vault directory which network the
//! vault is for. Nothing else goes in here — no wallet, plan or progress data.

use std::io::{Read, Write};
use std::path::Path;

/// Largest hint the reader accepts. A real one is under 100 bytes; anything bigger was not
/// written by this app.
const MAX_HINT_BYTES: u64 = 4096;

/// What the vault list may show for a vault that is not open.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VaultHint {
    /// The network stamp found inside the vault at its last open. `None` = the vault has
    /// no stamp (created before stamps existed).
    #[serde(default)]
    pub network: Option<String>,
    /// Unix seconds of the last successful open (or the creation).
    #[serde(default)]
    pub last_opened_at: Option<u64>,
}

/// Path of the hint sidecar for a given DB path: `<db>.meta`.
pub fn hint_path(db_path: &Path) -> std::path::PathBuf {
    let mut p = db_path.as_os_str().to_owned();
    p.push(".meta");
    p.into()
}

/// Read the hint next to `db_path`. Anything unexpected — no file, too large, not the
/// expected JSON — is `None`: the caller shows the vault without a label.
///
/// The content is untrusted (any local process can write the vault directory): callers
/// must validate `network` against the names they know before showing it.
pub fn read_hint(db_path: &Path) -> Option<VaultHint> {
    let path = hint_path(db_path);
    // Only a regular file is opened: a FIFO (or a link to one, or to a device) planted
    // here would block the open forever inside the vault-list request.
    if !std::fs::metadata(&path).ok()?.is_file() {
        return None;
    }
    let file = std::fs::File::open(&path).ok()?;
    let mut text = String::new();
    file.take(MAX_HINT_BYTES + 1).read_to_string(&mut text).ok()?;
    if text.len() as u64 > MAX_HINT_BYTES {
        return None;
    }
    serde_json::from_str(&text).ok()
}

/// Write the hint next to `db_path`, owner-only (0600 on Unix), replacing any previous one.
///
/// The old file is removed first and the new one made with `create_new`, so a symlink
/// planted at the hint path is replaced, never written through.
pub fn write_hint(db_path: &Path, hint: &VaultHint) -> std::io::Result<()> {
    let path = hint_path(db_path);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    file.write_all(serde_json::to_string(hint).map_err(std::io::Error::other)?.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hint_round_trips_and_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.db");
        assert_eq!(read_hint(&db), None, "no hint yet");
        let hint = VaultHint { network: Some("Signet".into()), last_opened_at: Some(1_800_000_000) };
        write_hint(&db, &hint).unwrap();
        assert_eq!(hint_path(&db), dir.path().join("v.db.meta"));
        assert_eq!(read_hint(&db), Some(hint));
        // A second write replaces the first.
        let later = VaultHint { network: None, last_opened_at: Some(1_800_000_060) };
        write_hint(&db, &later).unwrap();
        assert_eq!(read_hint(&db), Some(later));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(hint_path(&db)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn unreadable_hints_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.db");
        std::fs::write(hint_path(&db), b"not json").unwrap();
        assert_eq!(read_hint(&db), None);
        std::fs::write(hint_path(&db), vec![b' '; MAX_HINT_BYTES as usize + 1]).unwrap();
        assert_eq!(read_hint(&db), None, "an oversized file is not parsed");
        std::fs::write(hint_path(&db), br#"{"network":7}"#).unwrap();
        assert_eq!(read_hint(&db), None, "a wrong shape is not a hint");
        // Unknown fields are tolerated (a later version may add some).
        std::fs::write(hint_path(&db), br#"{"network":"Bitcoin","later":1}"#).unwrap();
        assert_eq!(read_hint(&db).unwrap().network.as_deref(), Some("Bitcoin"));
    }

    /// A FIFO planted at the hint path is not opened: the open would block the vault-list
    /// request forever (review 2026-10-30, PR #2).
    #[cfg(unix)]
    #[test]
    fn a_planted_fifo_is_not_opened() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.db");
        let ok = std::process::Command::new("mkfifo").arg(hint_path(&db)).status().unwrap().success();
        assert!(ok, "mkfifo");
        assert_eq!(read_hint(&db), None);
    }

    /// A symlink planted at the hint path must be replaced, not followed: the write may
    /// never land in whatever the link points at.
    #[cfg(unix)]
    #[test]
    fn write_replaces_a_planted_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.db");
        let target = dir.path().join("precious.txt");
        std::fs::write(&target, b"keep me").unwrap();
        std::os::unix::fs::symlink(&target, hint_path(&db)).unwrap();
        write_hint(&db, &VaultHint { network: Some("Bitcoin".into()), last_opened_at: None }).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"keep me", "the link target is untouched");
        assert!(!std::fs::symlink_metadata(hint_path(&db)).unwrap().file_type().is_symlink());
        assert_eq!(read_hint(&db).unwrap().network.as_deref(), Some("Bitcoin"));
    }
}
