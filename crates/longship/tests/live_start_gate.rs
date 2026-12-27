//! LIVE D55 (gated: `LONGSHIP_REGTEST=1` + the local regtest stack): the REAL binary with a
//! 2 s heartbeat, a real plan, the dial preview compared against it, real builds, test-key
//! signing, three-plus beats that must send NOTHING before Start, Start re-anchoring every
//! window by exactly `now − created_at`, the live status fields the header chip reads, a
//! re-schedule after Start, real broadcasts by the heartbeat to real electrs, mining to
//! depth, and auto-completion. Also greps the served SPA for the new copy.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn gated() -> bool {
    std::env::var("LONGSHIP_REGTEST").ok().as_deref() == Some("1")
}

const PASS: &str = "start-gate-test";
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

fn spawn_server(db: &std::path::Path, vault_dir: &std::path::Path, token_file: &std::path::Path, port: u16) -> Spawned {
    let mut c = Command::new(env!("CARGO_BIN_EXE_longship"));
    c.env_remove("LONGSHIP_PASSPHRASE");
    c.args(["--db", db.to_str().unwrap(), "--vault-dir", vault_dir.to_str().unwrap(),
            "--network", "regtest", "--electrum", ELECTRUM, "--port", &port.to_string(),
            "--tick-secs", "2", "--token-file", token_file.to_str().unwrap(), "--create"]);
    let mut child = c.env("LONGSHIP_PASSPHRASE", PASS)
        .stdout(Stdio::piped()).stderr(Stdio::inherit())
        .spawn().expect("spawn longship");
    wait_for_boot(&mut child);
    Spawned(child)
}

/// A free port in the 8780–8789 scratch range (the owner's live server sits on 8734).
fn scratch_port() -> u16 {
    (8780..=8789u16)
        .find(|p| std::net::TcpListener::bind(("127.0.0.1", *p)).is_ok())
        .expect("a free port in 8780..=8789")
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
    pub fn fresh_seed(tag: u8) -> [u8; 32] {
        use bdk_wallet::bitcoin::hashes::{sha256, Hash};
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        sha256::Hash::hash(format!("longship-start-gate-{tag}-{nanos}-{}", std::process::id()).as_bytes()).to_byte_array()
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
    async fn html(&self) -> String {
        self.client.get(format!("{}/", self.base)).send().await.unwrap().text().await.unwrap()
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn windows(txs: &serde_json::Value) -> Vec<(i64, i64, i64)> {
    let mut w: Vec<(i64, i64, i64)> = txs.as_array().unwrap().iter()
        .map(|t| (t["id"].as_i64().unwrap(), t["not_before"].as_i64().unwrap(), t["not_after"].as_i64().unwrap()))
        .collect();
    w.sort();
    w
}

#[tokio::test]
async fn live_regtest_start_gate_preview_and_completion() {
    if !gated() {
        let _ = std::io::Write::write_all(&mut std::io::stderr(), b"SKIPPED live_regtest_start_gate_preview_and_completion: set LONGSHIP_REGTEST=1 and bring up the regtest stack (docs/runbooks/regtest-e2e.md)\n");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("start.db");
    let vault_dir = dir.path().join("vaults");
    let token_file = dir.path().join("token");
    let port = scratch_port();
    let _server = spawn_server(&db, &vault_dir, &token_file, port);
    let a = Api {
        base: format!("http://127.0.0.1:{port}"),
        tok: std::fs::read_to_string(&token_file).unwrap().trim().to_string(),
        client: reqwest::Client::new(),
    };

    // The served SPA carries the new copy (served, not just compiled).
    let html = a.html().await;
    for needle in ["Start migration", "Not started", "What pace trades", "Scan from a hardware wallet",
                   "data-countdown", "/plan/preview", "/plan/start", "/chain/fee",
                   "Export log", "/events/export", "/events/sends"] {
        assert!(html.contains(needle), "served SPA lacks {needle:?}");
    }

    // Wallets + two real coins.
    let (src_seed, dst_seed) = (live_sign::fresh_seed(1), live_sign::fresh_seed(2));
    let (src_tpub, dst_tpub) = (live_sign::account_tpub(src_seed), live_sign::account_tpub(dst_seed));
    for (role, tpub) in [("old", &src_tpub), ("new", &dst_tpub)] {
        let (st, v) = a.post(&format!("wallets/{role}/import"), serde_json::json!({"xpub": tpub, "script_type": "wpkh"})).await;
        assert_eq!(st, 200, "{v}");
    }
    let src_addrs = wallet::derive_addresses(wallet::ScriptType::Wpkh, &src_tpub, wallet::Network::Regtest, &[0], 0, 2).unwrap();
    regtest_cli(&["sendtoaddress", &src_addrs[0], "0.006"]);
    regtest_cli(&["sendtoaddress", &src_addrs[1], "0.004"]);
    let mine_to = regtest_cli(&["getnewaddress"]);
    regtest_cli(&["generatetoaddress", "1", &mine_to]);
    let mut synced = 0;
    for _ in 0..60 {
        let (st, v) = a.post("wallets/old/sync", serde_json::json!({})).await;
        assert_eq!(st, 200, "{v}");
        synced = v["utxos"].as_u64().unwrap_or(0);
        if synced >= 2 { break; }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(synced, 2);

    // --- #1 the preview: a dry run against the real coins, real fee probe, nothing written ---
    let fee = a.get("chain/fee").await;
    assert!(["live", "live-clamped", "fallback"].contains(&fee["fee_source"].as_str().unwrap()), "{fee}");
    let events_before = a.get("events?limit=200").await["events"].as_array().unwrap().len();
    let mut body = serde_json::json!({"dials": "all"});
    if let Some(r) = fee["fee_sat_per_vb"].as_f64() { body["fee_sat_per_vb"] = serde_json::json!(r); }
    let (st, pv) = a.post("plan/preview", body).await;
    assert_eq!(st, 200, "{pv}");
    assert_eq!(pv["dials"].as_array().unwrap().len(), 10);
    assert!(pv["dials"].as_array().unwrap().iter().all(|d| d["tx_count"] == 2), "{pv}");
    assert_eq!(pv["utxo_count"], 2);
    let (st, single) = a.post("plan/preview", serde_json::json!({"dial": 3})).await;
    assert_eq!(st, 200, "{single}");
    assert_eq!(a.get("events?limit=200").await["events"].as_array().unwrap().len(), events_before, "the preview logged nothing");
    let (st, _) = a.post("plan/start", serde_json::json!({})).await;
    assert_eq!(st, 404, "no plan yet");
    let status = a.get("setup/status").await;
    assert!(status["plan"].is_null(), "the preview committed no plan: {status}");
    eprintln!("preview dial 3: {}", single["dials"][0]);

    // --- the real plan at dial 3, consistent with the preview ---
    let (st, plan) = a.post("plan/generate", serde_json::json!({"dial": 3})).await;
    assert_eq!(st, 200, "{plan}");
    assert_eq!(plan["tx_count"], pv["dials"][2]["tx_count"], "{plan}");
    let detail = a.get("plan/detail").await;
    let hi = pv["dials"][2]["outputs_per_tx_range"][1].as_u64().unwrap() as usize;
    for tx in detail["txs"].as_array().unwrap() {
        let n = tx["outputs"].as_array().unwrap().len();
        assert!((1..=hi).contains(&n), "{tx}");
    }
    assert!(detail["started_at"].is_null());
    eprintln!("real plan: txs={} fee={} (preview fee {})", plan["tx_count"], plan["total_fee_sats"], pv["dials"][2]["total_fee_sats"]);

    // --- build + sign; the plan waits for Start ---
    let (st, v) = a.post("txs/build-all", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let built = v["built"].as_array().unwrap().clone();
    assert_eq!(built.len(), 2);
    let (st, v) = a.post("plan/start", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("still need a signature"), "{v}");
    for b in &built {
        let id = b["id"].as_i64().unwrap();
        let raw = live_sign::sign(b["psbt"].as_str().unwrap(), src_seed);
        let (st, v) = a.post(&format!("txs/{id}/submit-signed"), serde_json::json!({"psbt": raw})).await;
        assert_eq!(st, 200, "{v}");
    }
    let st = a.get("setup/status").await;
    assert_eq!((st["can_start"].as_bool(), st["unsigned_count"].as_i64(), st["signed_held"].as_i64()), (Some(true), Some(0), Some(2)), "{st}");
    assert!(st["started_at"].is_null() && st["next_window_opens_at"].is_null(), "{st}");
    let before = windows(&a.get("txs").await);

    // --- ≥3 real beats before Start: nothing leaves, nothing moves ---
    tokio::time::sleep(Duration::from_secs(7)).await;
    let st = a.get("setup/status").await;
    assert!(st["scheduler_live"].as_bool().unwrap(), "the 2 s heartbeat is alive: {st}");
    assert!(st["scheduler_last_beat_age_secs"].as_u64().unwrap() <= 4, "{st}");
    let txs = a.get("txs").await;
    assert!(txs.as_array().unwrap().iter().all(|t| t["state"] == "signed"), "nothing broadcast before Start: {txs}");
    assert_eq!(windows(&txs), before, "the catch-up never touched the placeholders");
    let ev = a.get("events?kind=scheduler.catch_up").await;
    assert!(ev["events"].as_array().unwrap().is_empty(), "{ev}");
    let ev = a.get("events?kind=tx.broadcast").await;
    assert!(ev["events"].as_array().unwrap().is_empty(), "{ev}");
    let (st, v) = a.post("plan/reschedule", serde_json::json!({"start_offset_secs": 1})).await;
    assert_eq!(st, 409, "re-schedule waits for Start: {v}");

    // --- Start: every window moves by now − created_at, exactly ---
    let created_at = a.get("setup/status").await["plan"]["created_at"].as_i64().unwrap();
    let t0 = now_unix();
    let (st, v) = a.post("plan/start", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let delta = v["delta_secs"].as_i64().unwrap();
    assert!((delta - (t0 - created_at)).abs() <= 3, "delta {delta} vs now−created_at {}", t0 - created_at);
    let after = windows(&a.get("txs").await);
    for (b, x) in before.iter().zip(&after) {
        assert_eq!(b.0, x.0);
        assert_eq!((x.1 - b.1, x.2 - b.2), (delta, delta), "gaps and lengths preserved");
    }
    let first = after.iter().map(|w| w.1).min().unwrap();
    assert!(first > t0, "the first window opens at Start + the planner's own first gap");
    assert_eq!(v["first_window_opens_at"], first);
    let es = a.get("engine/status").await;
    assert_eq!(es["started_at"], v["started_at"]);
    assert_eq!(es["next_window_opens_at"], first, "{es}");
    assert!(es["scheduler_live"].as_bool().unwrap() && es["scheduler_last_beat_age_secs"].as_u64().unwrap() <= 4, "{es}");
    let (st, v) = a.post("plan/start", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(a.get("events?kind=plan.started").await["events"].as_array().unwrap().len(), 1);
    // Two more beats: the first re-anchored window is still ahead, so still nothing.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(a.get("txs").await.as_array().unwrap().iter().all(|t| t["state"] == "signed"));

    // --- re-schedule (legal after Start) to windows the heartbeat reaches within the test ---
    let (st, v) = a.post("plan/reschedule", serde_json::json!({"start_offset_secs": 1, "spacing_secs": 2, "window_secs": 3600})).await;
    assert_eq!(st, 200, "{v}");
    let mut done = false;
    for _ in 0..150 {
        let txs = a.get("txs").await;
        let arr = txs.as_array().unwrap();
        if arr.iter().all(|t| t["state"] == "confirmed") { done = true; break; }
        if arr.iter().any(|t| t["state"] == "broadcasting") {
            regtest_cli(&["generatetoaddress", "1", &mine_to]);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    assert!(done, "both txs confirmed by the real heartbeat");
    let mut completed = false;
    for _ in 0..30 {
        let ev = a.get("events?kind=plan.completed").await;
        if ev["events"].as_array().map(|e| e.len() == 1).unwrap_or(false) { completed = true; break; }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(completed, "plan auto-completed");
    let st = a.get("setup/status").await;
    assert_eq!(st["plan"]["status"], "completed", "{st}");
    let es = a.get("engine/status").await;
    assert_eq!(es["plan_status"], "completed");
    assert!(es["next_window_opens_at"].is_null(), "{es}");

    // --- D92: the trail the run left behind, read back through the real binary ---
    // Each send's own event carries its route (here the regtest node, no Tor) and its place
    // in the schedule; the report and the export are built from those events alone.
    let listed = a.get("events?kind=tx.broadcast&limit=50").await;
    let sent: Vec<&str> = listed["events"].as_array().unwrap().iter()
        .filter(|e| e["kind"] == "tx.broadcast").map(|e| e["detail"].as_str().unwrap()).collect();
    assert_eq!(sent.len(), 2, "{sent:?}");
    for d in &sent {
        assert!(d.contains(" via=127.0.0.1:60401 via_kind=node tor=no own_circuit=no newnym=off ")
            && d.contains(" trigger=heartbeat failures_before=0"), "{d}");
    }
    let report = a.get("events/sends").await;
    assert_eq!(report["checks"]["sends"], 2, "{report}");
    assert_eq!(report["checks"]["sends_through_the_node"], 2, "{report}");
    assert_eq!(report["checks"]["first_sends_inside_window"], 2, "{report}");
    assert!(report["sends"][1]["seconds_since_previous_send"].as_u64().unwrap() >= 1, "one send per beat: {report}");
    let export = a.get("events/export").await;
    assert_eq!(export["format"], "longship-activity-log");
    assert_eq!(export["network"], "regtest");
    assert_eq!(export["completeness"]["complete"], true, "{}", export["completeness"]);
    assert_eq!(export["sends"], report["sends"]);
    let kinds: Vec<&str> = export["events"].as_array().unwrap().iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds.first(), Some(&"vault.opened"), "a session starts with the build and the setup in force: {kinds:?}");
    assert_eq!(kinds.last(), Some(&"vault.log_exported"), "{kinds:?}");
    for kind in ["wallet.imported", "plan.generated", "tx.built", "tx.held", "plan.started", "plan.rescheduled",
                 "tx.broadcast", "tx.confirmed", "plan.verified", "plan.completed"] {
        assert!(kinds.contains(&kind), "{kind} is in the exported trail: {kinds:?}");
    }
    let opened = export["events"][0]["detail"].as_str().unwrap();
    assert!(opened.contains("network=regtest scheduler=on mean_gap_secs=2 min_gap_secs=1 send_via=node send_over_tor=no newnym=off"), "{opened}");
    let rows = export["transactions"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|t| t["state"] == "confirmed" && t["bytes_released_at"].is_i64() && t["failed_attempts"] == 0), "{rows:?}");

    // --- D93: what nobody wrote an event for, through the real binary ---
    let export = a.get("events/export").await;
    let events = export["events"].as_array().unwrap();
    let of = |kind: &str| -> Vec<&str> {
        events.iter().filter(|e| e["kind"] == kind).map(|e| e["detail"].as_str().unwrap()).collect()
    };
    // The request log: Start was answered 200 once and refused once; the dial preview,
    // called ten-plus times above, left nothing.
    assert!(of("api.done").iter().any(|d| d.starts_with("POST /api/plan/start status=200 ms=")), "{:?}", of("api.done"));
    assert!(of("api.refused").iter().any(|d| d.starts_with("POST /api/plan/start status=409 ms=") && d.contains(" error=")), "{:?}", of("api.refused"));
    assert!(events.iter().all(|e| !e["detail"].as_str().unwrap_or("").contains("/plan/preview")), "the preview stays silent");
    // The digest: the heartbeat ran, and the one server this app connected to is the
    // regtest node — directly, as configured.
    let digests = of("app.digest");
    assert!(!digests.is_empty(), "an export closes the digest period");
    let beats: u64 = digests.iter()
        .filter_map(|d| d.split_whitespace().find_map(|t| t.strip_prefix("beats=")).and_then(|n| n.parse::<u64>().ok()))
        .sum();
    assert!(beats >= 5, "the 2 s heartbeat is counted: {digests:?}");
    let contacts = export["network_contacts"].as_array().unwrap();
    assert_eq!(contacts.len(), 1, "{contacts:?}");
    assert_eq!((contacts[0]["server"].as_str(), contacts[0]["role"].as_str(), contacts[0]["transport"].as_str()),
        (Some("127.0.0.1:60401"), Some("reads"), Some("direct")), "{contacts:?}");
    assert!(contacts[0]["connections_ok"].as_u64().unwrap() >= 5 && contacts[0]["connections_failed"] == 0, "{contacts:?}");
    assert_eq!(export["sending_setup"]["balances_read_from"], "127.0.0.1:60401");
    // What needs a look: nothing. Tor is required on mainnet only (D107), so the two
    // plain-TCP regtest sends are the configured path, not problems. The refused Start is
    // among the notes.
    let items = export["attention"]["items"].as_array().unwrap();
    let whys = |level: &str| -> Vec<&str> {
        items.iter().filter(|i| i["level"] == level).map(|i| i["why"].as_str().unwrap()).collect()
    };
    let mut problems = whys("problem");
    problems.sort();
    assert!(problems.is_empty(), "{:?}", export["attention"]);
    assert!(whys("note").contains(&"the app refused a request"), "{:?}", whys("note"));
    // A released transaction shows what it spends and pays (it is on the wire).
    let rows = export["transactions"].as_array().unwrap();
    assert!(rows.iter().all(|t| t["inputs"].as_array().is_some_and(|i| i.len() as u64 == t["input_count"].as_u64().unwrap())
        && t["outputs"].as_array().is_some_and(|o| !o.is_empty() && o.iter().all(|x| x["amount_sats"].is_u64()))
        && t["fee_sats"].as_i64().is_some_and(|f| f > 0)), "{rows:?}");
    eprintln!("LIVE start-gate OK on port {port}: preview → plan → sign → 3+ silent beats → Start (delta {delta}s) → broadcast → confirmed → completed");
}
