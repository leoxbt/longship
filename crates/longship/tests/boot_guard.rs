//! N6 boot-guard regression: an explicit `--db` path must EXIST; creating a fresh vault is
//! opt-in via `--create`. The guards live in `main` (past the parser), so these are process
//! tests against the real binary. Every refusal exits before a port is bound, so the failing
//! cases are plain `.output()` waits; the success cases wait for the boot URL — printed only
//! after the vault opened and the server bound — then kill the child.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn longship() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_longship"));
    // Never inherit a passphrase or legacy env var from the developer's shell — each case sets its own.
    c.env_remove("LONGSHIP_PASSPHRASE");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SEEDMIG_") {
            c.env_remove(k);
        }
    }
    c
}

/// Kill-on-drop wrapper so a panicking assertion can't leak a running server.
struct Spawned(Child);
impl Drop for Spawned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Wait for the boot banner (`longship is running`) on the child's stdout, then return — it
/// prints only after the vault opened and the server bound. (With stdout piped the server
/// deliberately withholds the `#token=` URL, so the banner is the sentinel, not the URL.)
/// Panics if the process exits or stays silent past the deadline.
fn wait_for_boot(child: &mut Child) {
    let stdout = child.stdout.take().expect("stdout piped");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            if line.contains("longship is running") {
                let _ = tx.send(());
                break;
            }
        }
    });
    rx.recv_timeout(Duration::from_secs(120))
        .expect("server did not print the boot banner (vault open or bind failed)");
}

#[test]
fn missing_db_without_create_refuses_and_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("typo").join("longship.db");
    let out = longship()
        .args(["--db", db.to_str().unwrap(), "--network", "regtest", "--port", "0"])
        .env("LONGSHIP_PASSPHRASE", "boot-guard-test")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "expected refusal, stderr: {stderr}");
    assert!(stderr.contains("no vault at"), "stderr: {stderr}");
    assert!(stderr.contains("--create"), "refusal must name the escape hatch, stderr: {stderr}");
    // The whole point: nothing was created — no db, no salt sidecar, not even the parent dir.
    assert!(!db.exists(), "db must not be created");
    assert!(!db.parent().unwrap().exists(), "no directories created either");
}

#[test]
fn create_on_existing_vault_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("real.db");
    std::fs::write(&db, b"pre-existing").unwrap();
    let out = longship()
        .args(["--db", db.to_str().unwrap(), "--create", "--network", "regtest", "--port", "0"])
        .env("LONGSHIP_PASSPHRASE", "boot-guard-test")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "expected refusal, stderr: {stderr}");
    assert!(stderr.contains("already exists"), "stderr: {stderr}");
    assert_eq!(std::fs::read(&db).unwrap(), b"pre-existing", "file untouched");
}

#[test]
fn create_without_db_is_an_argument_error() {
    let out = longship().args(["--create"]).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(stderr.contains("--create requires --db"), "stderr: {stderr}");
}

/// The legitimate first run: `--create` makes the vault, and a second boot WITHOUT
/// `--create` opens it — the guard must not break either half of the dev/test shortcut.
#[test]
fn create_then_reopen_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("fresh.db");
    let salt = dir.path().join("fresh.db.salt");

    let mut child = Spawned(
        longship()
            .args(["--db", db.to_str().unwrap(), "--create", "--network", "regtest", "--port", "0"])
            .env("LONGSHIP_PASSPHRASE", "boot-guard-test")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    wait_for_boot(&mut child.0);
    assert!(db.exists() && salt.exists(), "vault + salt sidecar created");
    drop(child); // kill before reopening (journal_mode=DELETE — no -wal to race)

    let mut child = Spawned(
        longship()
            .args(["--db", db.to_str().unwrap(), "--network", "regtest", "--port", "0"])
            .env("LONGSHIP_PASSPHRASE", "boot-guard-test")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    wait_for_boot(&mut child.0); // opening the now-existing vault still boots
}

#[test]
fn old_env_vars_are_refused_naming_the_new_variable() {
    let cases = [
        ("SEEDMIG_PASSPHRASE", "LONGSHIP_PASSPHRASE"),
        ("SEEDMIG_REGTEST", "LONGSHIP_REGTEST"),
        ("SEEDMIG_REGTEST_REORG", "LONGSHIP_REGTEST_REORG"),
        ("SEEDMIG_TOR_CONTROL_PASSWORD", "LONGSHIP_TOR_CONTROL_PASSWORD"),
        ("SEEDMIG_TOR_SOCKS", "LONGSHIP_TOR_SOCKS"),
        ("SEEDMIG_PRICE_SOCKS", "LONGSHIP_PRICE_SOCKS"),
        ("SEEDMIG_DIAG_SAMPLE", "LONGSHIP_DIAG_SAMPLE"),
    ];
    for (old, new) in cases {
        let out = longship()
            .args(["--network", "regtest", "--port", "0"])
            .env(old, "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{old}: expected argument error exit 2, stderr: {stderr}");
        assert!(stderr.contains("argument error"), "{old}: expected argument error text, stderr: {stderr}");
        assert!(stderr.contains(new), "{old}: expected message naming {new}, stderr: {stderr}");
        assert_eq!(stderr.lines().count(), 1, "{old}: expected one line on stderr, got: {stderr}");
    }
}

#[test]
fn secure_erase_without_db_defaults_to_data_longship_db() {
    let out = longship().args(["secure-erase"]).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(stderr.contains("data/longship.db"), "default --db must be data/longship.db, got: {stderr}");
}

/// What a start with `--bind 0.0.0.0` and `flags` writes to stderr before the server is up.
fn stderr_of_a_start_on_every_address(flags: &[&str]) -> String {
    use std::io::Read;
    let dir = tempfile::tempdir().unwrap();
    let mut child = Spawned(
        longship()
            .args(["--bind", "0.0.0.0", "--port", "0", "--network", "regtest", "--tick-secs", "0"])
            .args(["--vault-dir", dir.path().to_str().unwrap()])
            .args(flags)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    wait_for_boot(&mut child.0);
    child.0.kill().unwrap();
    let mut said = String::new();
    child.0.stderr.take().unwrap().read_to_string(&mut said).unwrap();
    said
}

/// The Docker version listens on every address of its container on purpose: its compose file
/// publishes the page on this computer only. Everywhere else the warning stays.
#[test]
fn only_the_docker_version_starts_without_the_reverse_proxy_warning() {
    assert_eq!(stderr_of_a_start_on_every_address(&["--docker"]), "");
    for flags in [&[][..], &["--startos"][..]] {
        let said = stderr_of_a_start_on_every_address(flags);
        assert!(said.contains("WARNING: binding 0.0.0.0 (not localhost)"), "{flags:?}: {said}");
    }
}
