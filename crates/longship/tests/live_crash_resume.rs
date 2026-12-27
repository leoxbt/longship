//! LIVE crash-resume (gated: `LONGSHIP_REGTEST=1` + the local regtest stack): the REAL
//! binary, a real plan, a real broadcast by the real scheduler heartbeat, `kill -9`, and a
//! restart that recovers a durable broadcast lease against real electrs (audit F2/F3).
//!
//! The lease/record write is atomic, so a kill can never be observed *inside* the
//! send→record window — the test therefore rebuilds that exact window in the vault while
//! the process is dead (the send happened: electrs holds the txid; the record did not:
//! row `signed` + a stale lease) and proves the restarted server resolves it by asking the
//! network, then confirms and completes the plan.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn gated() -> bool {
    std::env::var("LONGSHIP_REGTEST").ok().as_deref() == Some("1")
}

const PASS: &str = "crash-resume-test";
const ELECTRUM: &str = "tcp://127.0.0.1:60401";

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
    // Keep draining after the banner: the child's tracing output goes to this pipe, and a
    // closed reader would just fill its stderr with broken-pipe complaints.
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

fn spawn_server(db: &std::path::Path, vault_dir: &std::path::Path, token_file: &std::path::Path, port: u16, create: bool) -> Spawned {
    let mut c = Command::new(env!("CARGO_BIN_EXE_longship"));
    c.env_remove("LONGSHIP_PASSPHRASE");
    c.args(["--db", db.to_str().unwrap(), "--vault-dir", vault_dir.to_str().unwrap(),
            "--network", "regtest", "--electrum", ELECTRUM, "--port", &port.to_string(),
            "--tick-secs", "2", "--token-file", token_file.to_str().unwrap()]);
    if create {
        c.arg("--create");
    }
    let mut child = c.env("LONGSHIP_PASSPHRASE", PASS)
        .stdout(Stdio::piped()).stderr(Stdio::inherit())
        .spawn().expect("spawn longship");
    wait_for_boot(&mut child);
    Spawned(child)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn regtest_cli(args: &[&str]) -> String {
    let bin = ["/opt/homebrew/bin/bitcoin-cli", "/usr/local/opt/bitcoin/bin/bitcoin-cli"]
        .iter().find(|p| std::path::Path::new(p).exists()).map(|s| s.to_string())
        .unwrap_or_else(|| "bitcoin-cli".into());
    let datadir = format!("{}/.bitcoin-regtest", std::env::var("HOME").unwrap());
    let out = Command::new(bin).arg("-regtest").arg(format!("-datadir={datadir}"))
        .arg("-rpcwallet=miner").args(args).output().expect("run bitcoin-cli");
    assert!(out.status.success(), "bitcoin-cli {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

mod live_sign {
    use bdk_wallet::bitcoin::bip32::{ChildNumber, Xpriv, Xpub};
    use bdk_wallet::bitcoin::secp256k1::Secp256k1;
    use bdk_wallet::bitcoin::Network;

    fn account(seed: [u8; 32]) -> Xpriv {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Regtest, &seed).unwrap();
        let path = [
            ChildNumber::from_hardened_idx(84).unwrap(),
            ChildNumber::from_hardened_idx(1).unwrap(),
            ChildNumber::from_hardened_idx(0).unwrap(),
        ];
        master.derive_priv(&secp, &path).unwrap()
    }
    pub fn account_tpub(seed: [u8; 32]) -> String {
        Xpub::from_priv(&Secp256k1::new(), &account(seed)).to_string()
    }
    pub fn sign(psbt_base64: &str, seed: [u8; 32]) -> String {
        use bdk_wallet::bitcoin::psbt::Psbt;
        let axprv = account(seed).to_string();
        let w = bdk_wallet::Wallet::create(format!("wpkh({axprv}/0/*)"), format!("wpkh({axprv}/1/*)"))
            .network(Network::Regtest).create_wallet_no_persist().unwrap();
        let mut psbt: Psbt = psbt_base64.parse().unwrap();
        assert!(w.sign(&mut psbt, bdk_wallet::SignOptions::default()).expect("sign"));
        bdk_wallet::bitcoin::consensus::encode::serialize_hex(&psbt.extract_tx().unwrap())
    }
    /// Fresh keys per run (no fixed regtest seed can collide with an earlier run's history).
    pub fn fresh_seed(tag: u8) -> [u8; 32] {
        use bdk_wallet::bitcoin::hashes::{sha256, Hash};
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        sha256::Hash::hash(format!("longship-crash-resume-{tag}-{nanos}-{}", std::process::id()).as_bytes()).to_byte_array()
    }
}

struct Api {
    base: String,
    tok: String,
    client: reqwest::Client,
}

impl Api {
    /// The vault session open in the server now: every vault route wants it named
    /// (vault-and-scan-follow-ups 06). Read for each request, so a restart is followed.
    async fn vault(&self) -> String {
        let status: serde_json::Value = self.client.get(format!("{}/api/vault/status", self.base)).header("x-longship-token", &self.tok)
            .send().await.unwrap().json().await.unwrap();
        status["generation"].as_u64().unwrap().to_string()
    }
    async fn get(&self, path: &str) -> serde_json::Value {
        self.client.get(format!("{}/api/{path}", self.base)).header("x-longship-token", &self.tok)
            .header("x-longship-vault", self.vault().await)
            .send().await.unwrap().json().await.unwrap()
    }
    async fn post(&self, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
        let r = self.client.post(format!("{}/api/{path}", self.base)).header("x-longship-token", &self.tok)
            .header("x-longship-vault", self.vault().await)
            .json(&body).send().await.unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(serde_json::json!(null)))
    }
}

fn api(port: u16, token_file: &std::path::Path) -> Api {
    Api {
        base: format!("http://127.0.0.1:{port}"),
        tok: std::fs::read_to_string(token_file).unwrap().trim().to_string(),
        client: reqwest::Client::new(),
    }
}

#[tokio::test]
async fn live_regtest_kill9_between_beats_recovers_lease_and_completes() {
    if !gated() {
        // Straight to fd 2 (not `eprintln!`) so libtest's capture cannot hide the skip (readiness H4).
        let _ = std::io::Write::write_all(&mut std::io::stderr(), b"SKIPPED live_regtest_kill9_between_beats_recovers_lease_and_completes: set LONGSHIP_REGTEST=1 and bring up the regtest stack (docs/runbooks/regtest-e2e.md)\n");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("crash.db");
    let vault_dir = dir.path().join("vaults");
    let token_file = dir.path().join("token");
    let port = free_port();

    // --- Run 1: a real plan, signed, scheduled, first tx broadcast by the heartbeat ---
    let server = spawn_server(&db, &vault_dir, &token_file, port, true);
    let a = api(port, &token_file);
    let (src_seed, dst_seed) = (live_sign::fresh_seed(1), live_sign::fresh_seed(2));
    let (src_tpub, dst_tpub) = (live_sign::account_tpub(src_seed), live_sign::account_tpub(dst_seed));
    for (role, tpub) in [("old", &src_tpub), ("new", &dst_tpub)] {
        let (st, v) = a.post(&format!("wallets/{role}/import"), serde_json::json!({"xpub": tpub, "script_type": "wpkh"})).await;
        assert_eq!(st, 200, "{v}");
    }
    let src_addrs = wallet::derive_addresses(wallet::ScriptType::Wpkh, &src_tpub, wallet::Network::Regtest, &[0], 0, 2).unwrap();
    regtest_cli(&["sendtoaddress", &src_addrs[0], "0.005"]);
    regtest_cli(&["sendtoaddress", &src_addrs[1], "0.004"]);
    let mine_to = regtest_cli(&["getnewaddress"]);
    regtest_cli(&["generatetoaddress", "1", &mine_to]);
    // Both funding outputs indexed AND mined: a coin electrs still reports from the
    // mempool has 0 confirmations and is never planned (D68), so waiting for "visible"
    // alone races the block index.
    let mut confirmed = 0;
    for _ in 0..60 {
        let (st, v) = a.post("wallets/old/sync", serde_json::json!({})).await;
        assert_eq!(st, 200, "{v}");
        let coins = a.get("wallets/old/utxos").await;
        confirmed = coins.as_array()
            .map(|c| c.iter().filter(|u| u["confirmations"].as_u64().unwrap_or(0) >= 1).count())
            .unwrap_or(0);
        if confirmed >= 2 { break; }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(confirmed, 2, "electrs indexed both funding outputs as confirmed");
    let (st, v) = a.post("plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["tx_count"], 2, "{v}");
    let (st, v) = a.post("txs/build-all", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    for b in v["built"].as_array().unwrap() {
        let id = b["id"].as_i64().unwrap();
        let raw = live_sign::sign(b["psbt"].as_str().unwrap(), src_seed);
        let (st, v) = a.post(&format!("txs/{id}/submit-signed"), serde_json::json!({"psbt": raw})).await;
        assert_eq!(st, 200, "{v}");
    }
    // D55: Start anchors the schedule; reschedule is refused before it (R3).
    let (st, v) = a.post("plan/start", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = a.post("plan/reschedule", serde_json::json!({"start_offset_secs": 1, "spacing_secs": 1, "window_secs": 3600})).await;
    assert_eq!(st, 200, "{v}");

    // The heartbeat (2 s) leases + sends ONE tx per beat. Wait for the first.
    let mut first: Option<(i64, String)> = None;
    for _ in 0..40 {
        let txs = a.get("txs").await;
        if let Some(t) = txs.as_array().unwrap().iter().find(|t| t["state"] == "broadcasting") {
            first = Some((t["id"].as_i64().unwrap(), t["txid"].as_str().unwrap().to_string()));
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let (id1, txid1) = first.expect("the scheduler broadcast a tx");
    eprintln!("run 1: tx {id1} broadcasting as {txid1}; killing -9");

    // --- kill -9 between beats ---
    drop(server); // SIGKILL + reap

    // --- The vault is the truth. Inspect, then rebuild the crash window. ---
    {
        let s = store::Store::open(&db, PASS).unwrap();
        let (state, txid, leases, ident): (String, Option<String>, i64, String) = s.conn().query_row(
            "SELECT state, txid, (SELECT count(*) FROM broadcast_leases), identity FROM planned_txs WHERE id=?1",
            [id1], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap();
        assert_eq!((state.as_str(), txid.as_deref(), leases), ("broadcasting", Some(txid1.as_str()), 0),
            "the record (state + txid) and the lease consumption were one transaction");
        // The send→record crash window, as a process dying right after the electrs send
        // would leave it: still `signed`, lease older than the stale threshold.
        let uuid = s.vault_uuid().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='signed' WHERE id=?1", [id1]).unwrap();
        s.conn().execute(
            "INSERT INTO broadcast_leases (planned_tx_id, identity, vault_uuid, txid, created_at)
             VALUES (?1, ?2, ?3, ?4, strftime('%s','now') - 700)",
            rusqlite::params![id1, ident, uuid, txid1]).unwrap();
    }

    // --- Run 2: restart; the heartbeat resolves the lease against real electrs ---
    let server = spawn_server(&db, &vault_dir, &token_file, port, false);
    let a = api(port, &token_file); // the token rotates per run
    let mut recovered = false;
    for _ in 0..40 {
        let ev = a.get("events?kind=tx.broadcast_recovered").await;
        if ev["events"].as_array().map(|e| !e.is_empty()).unwrap_or(false) {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(recovered, "the stale lease was resolved by asking the network");
    let txs = a.get("txs").await;
    let t1 = txs.as_array().unwrap().iter().find(|t| t["id"] == id1).unwrap();
    assert_eq!(t1["state"], "broadcasting", "{txs}");
    assert_eq!(t1["txid"], serde_json::json!(txid1), "{txs}");
    let (st, v) = a.post("plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "on-chain: {v}");

    // Drive to completion: mine whenever something is in the mempool, one beat at a time.
    let mut done = false;
    for _ in 0..120 {
        let txs = a.get("txs").await;
        let arr = txs.as_array().unwrap();
        if arr.iter().all(|t| t["state"] == "confirmed") {
            done = true;
            break;
        }
        if arr.iter().any(|t| t["state"] == "broadcasting") {
            regtest_cli(&["generatetoaddress", "1", &mine_to]);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    assert!(done, "both txs confirmed after the restart");
    let mut completed = false;
    for _ in 0..20 {
        let ev = a.get("events?kind=plan.completed").await;
        if ev["events"].as_array().map(|e| e.len() == 1).unwrap_or(false) {
            completed = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(completed, "plan auto-completed");
    let utxos = a.get("wallets/old/utxos").await;
    assert!(utxos.as_array().unwrap().is_empty(), "spent inputs released: {utxos}");
    eprintln!("crash-resume verified: {txid1} recovered after kill -9; plan completed");
    drop(server);
}
