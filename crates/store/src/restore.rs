//! Putting a **Backup** back as a new vault (D182). The format is in [`crate::backup`].
//!
//! A backup that was unpacked and packed again is taken too (D187): the same two files, both at
//! the top or both in one folder, stored or deflated, and beside them only what macOS adds.
//! [`the_two_files`] is the one place that decides this, from the list alone, before anything
//! is unpacked or written.
//!
//! The zip is treated as hostile: it comes from a download folder or a USB stick. How its list
//! and its entries are read is in [`crate::unzip`]. Here, names go through the vault-name rule
//! and are compared, never joined as they come; the folder's name is used for nothing; sizes are
//! checked as declared and again as the bytes arrive. Nothing is decrypted and no password is
//! asked for, so whether the vault opens is not known until the user opens it.
//!
//! **Both files or none.** They are written into a folder of their own inside the vault
//! directory, flushed, and then hard-linked under their real names, the salt first. A hard link
//! never replaces anything, and a vault is only listed by its `.db`, so a running longship sees
//! either no vault or a whole one, and a vault made at the same moment wins over the restore.
//! A power cut between the two links leaves the salt file alone, which the next restore of the
//! same backup accepts.

use std::collections::HashSet;
use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rand::RngCore;

use crate::store::{parse_sidecar, salt_path};
use crate::unzip::{Entry, Unzip};
use crate::{is_safe_vault_name, BACKUP_MAX_DB_BYTES, BACKUP_MAX_SALT_BYTES};

/// The largest backup file: both vault files at their limits, and room for the zip's own records,
/// for the small files macOS adds, and for what deflating adds to bytes that do not shrink (under
/// one part in a thousand).
const MAX_FILE_BYTES: u64 = BACKUP_MAX_DB_BYTES + BACKUP_MAX_SALT_BYTES + (4 << 20);

/// The files that can lie beside a vault's `.db`, by what follows it. The list label
/// (`.meta`) is not here: it is only a label, and is written again when the vault opens.
const COMPANIONS: [&str; 6] = [".salt", "-journal", "-wal", "-shm", ".resume", ".resume.tmp"];

/// Folders for files on their way in start with this. The vault list never shows them.
const STAGING_PREFIX: &str = ".restore-";
/// One this old was left by a restore that was cut off.
const STAGING_STALE: Duration = Duration::from_secs(60 * 60);

/// Why a backup was not restored, in words for the user.
#[derive(Debug, thiserror::Error)]
pub enum RestoreError {
    #[error("There is no file at {}.", .0.display())]
    NoFile(PathBuf),
    #[error("{} is a folder, not a file. Docker makes an empty folder when there is no file at the path you gave: check that path.", .0.display())]
    Folder(PathBuf),
    #[error("longship may not read {}. Allow every user of this computer to read the file (on Mac and Linux: chmod a+r), then try again.", .0.display())]
    MayNotRead(PathBuf),
    #[error("The backup file could not be read: {0}.")]
    Read(std::io::Error),
    #[error("This is not a longship backup, or it is damaged or incomplete. Use the .zip file as Download backup gave it.")]
    NotABackup,
    #[error("This is not a longship backup: a backup holds one vault's .db file and its .db.salt file, both at the top or both in one folder, and nothing else. Use the .zip file as Download backup gave it, or zip a folder with only those two files in it.")]
    WrongContents,
    #[error("The vault name inside this file is not one longship accepts.")]
    WrongName,
    #[error("This .zip file has a password of its own, or is compressed in a way longship does not read. Use the .zip file as Download backup gave it, or zip the folder again as an ordinary .zip without a password.")]
    PackedOtherwise,
    #[error("This file holds more than a longship backup can.")]
    TooLarge,
    #[error("A vault named \"{0}\" is already here, and a restore never replaces a vault.")]
    VaultExists(String),
    #[error("\"{0}\" is left in the vault folder from an earlier vault of this name. Move it away, then restore again.")]
    LeftOver(String),
    #[error("The vault folder {} could not be written: {error}.", dir.display())]
    Write { dir: PathBuf, error: std::io::Error },
}

type Result<T> = std::result::Result<T, RestoreError>;

/// Unpack the backup at `file` into `vault_dir` (made if missing) as a new vault, and give the
/// vault's name. On an error nothing of this attempt is left there.
pub fn restore_backup(file: &Path, vault_dir: &Path) -> Result<String> {
    let mut zip = open(file)?;
    let (name, db_index, salt_index) = the_two_files(&zip.entries)?;
    let mut salt = Vec::new();
    zip.unpack(salt_index, BACKUP_MAX_SALT_BYTES, |bytes| {
        salt.extend_from_slice(bytes);
        Ok(())
    })?;
    parse_sidecar(&salt).map_err(|_| RestoreError::NotABackup)?;

    let db = vault_dir.join(format!("{name}.db"));
    refuse_if_taken(&name, &db, &salt)?;

    let failed = |error| RestoreError::Write { dir: vault_dir.to_path_buf(), error };
    let made_dir = !vault_dir.exists();
    std::fs::create_dir_all(vault_dir).map_err(failed)?;
    let restored = (|| {
        remove_stale_staging(vault_dir);
        let staging = Staging::new(vault_dir).map_err(failed)?;
        let (new_db, new_salt) = (staging.0.join("db"), staging.0.join("salt"));
        let mut out = create_private(&new_db).map_err(failed)?;
        let size = zip.unpack(db_index, BACKUP_MAX_DB_BYTES, |bytes| out.write_all(bytes).map_err(failed))?;
        if size == 0 {
            return Err(RestoreError::NotABackup);
        }
        out.sync_all().map_err(failed)?;
        let mut out = create_private(&new_salt).map_err(failed)?;
        out.write_all(&salt).and_then(|()| out.sync_all()).map_err(failed)?;
        put_in_place(&name, &db, &new_db, &new_salt, &salt, failed)
    })();
    if restored.is_err() && made_dir {
        let _ = std::fs::remove_dir(vault_dir); // only when empty
    }
    restored.map(|()| name)
}

/// Open the backup file and read the zip's list of contents.
fn open(path: &Path) -> Result<Unzip> {
    let denied = |e: std::io::Error| match e.kind() {
        ErrorKind::NotFound => RestoreError::NoFile(path.to_path_buf()),
        ErrorKind::PermissionDenied => RestoreError::MayNotRead(path.to_path_buf()),
        _ => RestoreError::Read(e),
    };
    // Asked before opening: opening a pipe would wait for ever.
    let meta = std::fs::metadata(path).map_err(denied)?;
    if meta.is_dir() {
        return Err(RestoreError::Folder(path.to_path_buf()));
    }
    if !meta.is_file() {
        return Err(RestoreError::NotABackup);
    }
    let file = File::open(path).map_err(denied)?;
    let len = file.metadata().map_err(RestoreError::Read)?.len();
    if len > MAX_FILE_BYTES {
        return Err(RestoreError::TooLarge);
    }
    Unzip::open(file, len)
}

/// The vault's name and the places of its two files in the list, or a refusal. Every other
/// entry must be one that macOS adds; those are never unpacked.
fn the_two_files(entries: &[Entry]) -> Result<(String, usize, usize)> {
    let names: Vec<&[u8]> = entries.iter().map(|e| e.name.as_slice()).collect();
    if !names.iter().all(|n| is_plain_path(n)) || names.iter().collect::<HashSet<_>>().len() != names.len() {
        return Err(RestoreError::WrongContents);
    }
    // `__MACOSX/` holds what Finder keeps of the files beside their contents.
    let mut rest: Vec<usize> = (0..names.len()).filter(|&i| !names[i].starts_with(b"__MACOSX/")).collect();
    let db = rest.iter().copied().find(|&i| names[i].ends_with(b".db")).ok_or(RestoreError::WrongContents)?;
    let salt_name = [names[db], b".salt"].concat();
    let salt = rest.iter().copied().find(|&i| names[i] == salt_name).ok_or(RestoreError::WrongContents)?;

    // The folder with its `/`, or nothing.
    let (folder, file) = names[db].split_at(names[db].iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1));
    let ds_store = [folder, b".DS_Store"].concat();
    rest.retain(|&i| i != db && i != salt && names[i] != folder && names[i] != b".DS_Store" && names[i] != ds_store);
    if !rest.is_empty() || folder.iter().filter(|&&b| b == b'/').count() > 1 {
        return Err(RestoreError::WrongContents);
    }

    let name = std::str::from_utf8(file).ok().and_then(|f| f.strip_suffix(".db"))
        .filter(|n| is_safe_vault_name(n)).ok_or(RestoreError::WrongName)?;
    if !entries.iter().all(Entry::is_readable) {
        return Err(RestoreError::PackedOtherwise);
    }
    if entries[db].size > BACKUP_MAX_DB_BYTES || entries[salt].size > BACKUP_MAX_SALT_BYTES {
        return Err(RestoreError::TooLarge);
    }
    Ok((name.to_string(), db, salt))
}

/// Whether an entry's name stays inside the folder it is unpacked in, on every system: no `..`,
/// not from the root, no backslash. A `/` at the end, which a folder has, is fine.
fn is_plain_path(name: &[u8]) -> bool {
    !name.contains(&b'\\')
        && name.strip_suffix(b"/").unwrap_or(name).split(|&b| b == b'/').all(|part| !matches!(part, b"" | b"." | b".."))
}

/// Refuse a name that is in use, or that an earlier vault left files under. A salt file equal
/// to the backup's own is what a restore that was cut off leaves, and is accepted.
fn refuse_if_taken(name: &str, db: &Path, salt: &[u8]) -> Result<()> {
    let there = |p: &Path| std::fs::symlink_metadata(p).is_ok();
    if there(db) {
        return Err(RestoreError::VaultExists(name.to_string()));
    }
    for end in COMPANIONS {
        let file = format!("{name}.db{end}");
        let path = db.with_file_name(&file);
        if there(&path) && !(end == ".salt" && holds(&path, salt)) {
            return Err(RestoreError::LeftOver(file));
        }
    }
    Ok(())
}

/// Whether `path` is a plain file with exactly these bytes.
fn holds(path: &Path, bytes: &[u8]) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() == bytes.len() as u64)
        && std::fs::read(path).is_ok_and(|found| found == bytes)
}

/// Give both finished files their real names. See the module's note on the order.
fn put_in_place(
    name: &str, db: &Path, new_db: &Path, new_salt: &Path, salt: &[u8],
    failed: impl Fn(std::io::Error) -> RestoreError,
) -> Result<()> {
    let salt_file = salt_path(db);
    let salt_is_ours = match std::fs::hard_link(new_salt, &salt_file) {
        Ok(()) => true,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            if !holds(&salt_file, salt) {
                return Err(RestoreError::VaultExists(name.to_string()));
            }
            false
        }
        Err(e) => return Err(failed(e)),
    };
    sync_dir(db);
    match std::fs::hard_link(new_db, db) {
        Ok(()) => {
            sync_dir(db);
            Ok(())
        }
        // Someone took the name since the first check. The salt file stays: the one who has the
        // name either put it there, or is creating a vault and replaces it with its own
        // (`Store::create`); removing it could take away theirs.
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(RestoreError::VaultExists(name.to_string())),
        Err(e) => {
            if salt_is_ours {
                let _ = std::fs::remove_file(&salt_file);
            }
            Err(failed(e))
        }
    }
}

/// Make new names in the vault directory durable. Best effort: some file systems refuse it.
fn sync_dir(db: &Path) {
    if let Some(dir) = db.parent().filter(|d| !d.as_os_str().is_empty()) {
        if let Ok(dir) = File::open(dir) {
            let _ = dir.sync_all();
        }
    }
}

/// A folder of this restore's own in the vault directory, removed with what is in it at the end.
struct Staging(PathBuf);

impl Staging {
    fn new(vault_dir: &Path) -> std::io::Result<Self> {
        let path = vault_dir.join(format!("{STAGING_PREFIX}{:016x}", rand::rngs::OsRng.next_u64()));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Remove what restores that were killed left behind; it can be as large as a vault.
fn remove_stale_staging(vault_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(vault_dir) else { return };
    for entry in entries.flatten() {
        let ours = entry.file_name().to_string_lossy().starts_with(STAGING_PREFIX);
        let Ok(meta) = entry.metadata() else { continue }; // of the entry itself, not a link's target
        let old = meta.modified().is_ok_and(|t| SystemTime::now().duration_since(t).is_ok_and(|age| age > STAGING_STALE));
        if ours && meta.is_dir() && old {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// A new file only its owner can read.
fn create_private(path: &Path) -> std::io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}
