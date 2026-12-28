//! D93 through the REAL binary, with no network at all: a vault seeded with a started plan
//! and one `broadcasting` transaction, booted against a port nothing listens on, on a 1 s
//! heartbeat. Every beat's confirm pass fails and the process raises the same warning each
//! time. This proves the path no in-process test can: the tracing layer the binary
//! installs → the queue → the write at the end of a beat → ONE `log.warn` row that counts
//! its repeats → the digest's contact line → the export's attention list and contact table.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const PASS: &str = "audit-trail-test";

/// Kill-on-drop wrapper so a panicking assertion can't leak a running server.
struct Spawned(Child);
impl Drop for Spawned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for_boot(child: &mut Child) {
    let stdout = child.stdout.take().expect("stdout piped");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if line.contains("longship is running") {
                let _ = tx.send(());
            }
        }
    });
    rx.recv_timeout(Duration::from_secs(120)).expect("server did not print the boot banner");
}

#[tokio::test]
async fn a_warning_raised_every_beat_reaches_the_vault_once_and_the_export_explains_it() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("trail.db");
    {
        // A started plan with one transaction on the wire: the heartbeat has something to
        // watch, so every beat tries to reach the (dead) server.
        let s = store::Store::open(&db, PASS).unwrap();
        s.conn()
            .execute_batch(&format!(
                "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub');
                 INSERT INTO plans (dial, privacy_score, notes, status, started_at)
                     VALUES (5, 0.5, '', 'approved', strftime('%s','now'));
                 INSERT INTO planned_txs (plan_id, seq, spec, state, txid, not_before, not_after)
                     VALUES (1, 0, '{{\"inputs\":[\"seed0:0\"],\"outputs\":[{{\"amount_sats\":90000,\"to_address\":\"bcrt1qx\"}}]}}',
                             'broadcasting', '{}', strftime('%s','now') - 100, strftime('%s','now') + 3600);",
                "a".repeat(64)
            ))
            .unwrap();
    }
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let token_file = dir.path().join("token");
    let mut child = Command::new(env!("CARGO_BIN_EXE_longship"))
        .env_remove("LONGSHIP_PASSPHRASE")
        .env("LONGSHIP_PASSPHRASE", PASS)
        .args(["--db", db.to_str().unwrap(), "--vault-dir", dir.path().join("vaults").to_str().unwrap(),
               "--network", "regtest", "--electrum", "tcp://127.0.0.1:1", "--port", &port.to_string(),
               "--tick-secs", "1", "--token-file", token_file.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn longship");
    wait_for_boot(&mut child);
    let _server = Spawned(child);
    let token = std::fs::read_to_string(&token_file).unwrap().trim().to_string();

    // Beats come 0.5–1.5 s apart: after 8 s at least four have failed the same way.
    tokio::time::sleep(Duration::from_secs(8)).await;
    // A vault route wants the open vault session named (vault-and-scan-follow-ups 06).
    let status: serde_json::Value = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/api/vault/status"))
        .header("x-longship-token", &token)
        .send().await.unwrap().json().await.unwrap();
    let export: serde_json::Value = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/api/events/export"))
        .header("x-longship-token", &token)
        .header("x-longship-vault", status["generation"].as_u64().unwrap().to_string())
        .send().await.unwrap().json().await.unwrap();
    let events = export["events"].as_array().unwrap();
    let of = |kind: &str| -> Vec<&str> {
        events.iter().filter(|e| e["kind"] == kind).map(|e| e["detail"].as_str().unwrap()).collect()
    };

    // The session's first line says where balances are read from, and how.
    assert_eq!(events[0]["kind"], "vault.opened");
    let opened = events[0]["detail"].as_str().unwrap();
    assert!(opened.contains(" read_via=127.0.0.1:1 read_transport=direct failed_opens_before=0"), "{opened}");

    // The warning the process raised every beat: one row, counting.
    let failing: Vec<&str> = of("log.warn").into_iter().filter(|d| d.contains("scheduler beat phase failed")).collect();
    assert_eq!(failing.len(), 1, "one row for a warning that repeats: {:?}", of("log.warn"));
    assert!(failing[0].starts_with("[server::scheduler] scheduler beat phase failed (the other phases ran) problem=confirm pass: "), "{}", failing[0]);
    let seen: u64 = failing[0].split(" · seen ").nth(1).and_then(|t| t.split_whitespace().next()).and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("the row counts its repeats: {}", failing[0]));
    assert!(seen >= 3, "{}", failing[0]);
    // The streak has one start event, not one per beat.
    assert_eq!(of("scheduler.backend_unreachable").len(), 1);

    // The digest: the beats ran, and every connection attempt to the dead server is counted.
    let digest = of("app.digest");
    let last = digest.last().expect("an export closes the digest period");
    let field = |name: &str| -> u64 {
        last.split_whitespace().find_map(|t| t.strip_prefix(name)).and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("{name} in {last}"))
    };
    assert!(field("beats=") >= 3, "{last}");
    assert!(last.contains(" | 127.0.0.1:1 direct ok=0 failed="), "{last}");
    let contacts = export["network_contacts"].as_array().unwrap();
    assert_eq!(contacts.len(), 1, "{contacts:?}");
    assert_eq!((contacts[0]["server"].as_str(), contacts[0]["role"].as_str(), contacts[0]["transport"].as_str()),
        (Some("127.0.0.1:1"), Some("reads"), Some("direct")));
    assert!(contacts[0]["connections_failed"].as_u64().unwrap() >= 3 && contacts[0]["connections_ok"] == 0, "{contacts:?}");

    // And the reader is pointed at both without reading the log.
    let whys: Vec<&str> = export["attention"]["items"].as_array().unwrap().iter().map(|i| i["why"].as_str().unwrap()).collect();
    assert!(whys.contains(&"the app logged a warning"), "{whys:?}");
    assert!(whys.contains(&"a beat could not reach the network"), "{whys:?}");
    assert_eq!(export["attention"]["problems"], 0, "a server that is down is a note, not a fault of the app: {}", export["attention"]);
}

/// D194: what StartOS, Docker and Ctrl-C send is an orderly stop, and the vault's log says so:
/// the process ends by itself, and the last line of the session is the stop. A kill leaves none.
#[cfg(unix)]
#[test]
fn a_stop_that_was_asked_for_is_the_last_line_of_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("stop.db");
    drop(store::Store::open(&db, PASS).unwrap());
    let run_until = |signal: &str| -> Option<i32> {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut child = Command::new(env!("CARGO_BIN_EXE_longship"))
            .env("LONGSHIP_PASSPHRASE", PASS)
            .args(["--db", db.to_str().unwrap(), "--vault-dir", dir.path().join("vaults").to_str().unwrap(),
                   "--network", "regtest", "--electrum", "tcp://127.0.0.1:1", "--port", &port.to_string(), "--tick-secs", "0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn longship");
        wait_for_boot(&mut child);
        let mut server = Spawned(child);
        assert!(Command::new("kill").args([signal, &server.0.id().to_string()]).status().unwrap().success());
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = server.0.try_wait().unwrap() { return status.code() }
            assert!(std::time::Instant::now() < deadline, "still running 20 s after {signal}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let last_kind = || -> String {
        let s = store::Store::open(&db, PASS).unwrap();
        s.conn().query_row("SELECT kind FROM events ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap()
    };
    for signal in ["-TERM", "-INT"] {
        assert_eq!(run_until(signal), Some(0), "{signal}");
        assert_eq!(last_kind(), "app.stopped", "{signal}");
    }
    assert_eq!(run_until("-KILL"), None);
    assert_ne!(last_kind(), "app.stopped");

    // A start that finds its port taken ends before it opens a session: the next reader of the
    // log would take that session for one that was cut off.
    let sessions = || -> i64 {
        let s = store::Store::open(&db, PASS).unwrap();
        s.conn().query_row("SELECT count(*) FROM events WHERE kind = 'vault.opened'", [], |r| r.get(0)).unwrap()
    };
    let (before, taken) = (sessions(), std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let refused = Command::new(env!("CARGO_BIN_EXE_longship"))
        .env("LONGSHIP_PASSPHRASE", PASS)
        .args(["--db", db.to_str().unwrap(), "--vault-dir", dir.path().join("vaults").to_str().unwrap(),
               "--network", "regtest", "--electrum", "tcp://127.0.0.1:1",
               "--port", &taken.local_addr().unwrap().port().to_string(), "--tick-secs", "0"])
        .output().unwrap();
    assert!(!refused.status.success());
    assert_eq!(sessions(), before);
}
