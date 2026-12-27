//! `longship restore <file>` (D182): puts a downloaded backup back as a new vault. Reads the
//! command line and prints the outcome; the work and its rules are [`store::restore_backup`].

use std::ffi::OsString;
use std::path::PathBuf;

/// Run with the arguments after `restore`. Gives the exit status: 0 restored, 1 refused,
/// 2 a wrong command line.
pub fn run(args: impl Iterator<Item = OsString>) -> i32 {
    let Some((file, vault_dir)) = parse(args) else {
        eprintln!("usage: longship restore <backup.zip> [--vault-dir DIR]");
        return 2;
    };
    match store::restore_backup(&file, &vault_dir) {
        Ok(name) => {
            println!("Restored the vault \"{name}\". Open it in the page with its password.");
            println!("Never run two copies of the same vault: each would send on a schedule of its own.");
            0
        }
        Err(why) => {
            eprintln!("Nothing was restored. {why}");
            1
        }
    }
}

/// The backup file and the vault directory (`vaults`, as for the server, unless given).
fn parse(mut args: impl Iterator<Item = OsString>) -> Option<(PathBuf, PathBuf)> {
    let (mut file, mut vault_dir) = (None, PathBuf::from("vaults"));
    while let Some(arg) = args.next() {
        if arg == "--vault-dir" {
            vault_dir = args.next()?.into();
        } else if arg.to_string_lossy().starts_with("--") || file.is_some() {
            return None;
        } else {
            file = Some(PathBuf::from(arg));
        }
    }
    Some((file?, vault_dir))
}
