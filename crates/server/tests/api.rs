//! M7 verification gate: drive the API end-to-end with an in-process server.
//!
//! Spins up the real router on an ephemeral port with a temp store, then exercises the auth
//! guard and the wallet-import → plan-generate → txs flow over HTTP.

mod common;

use std::sync::Arc;

use server::AppState;
use store::Store;
use wallet::Network;

/// Start a server on an ephemeral port; return (base_url, token, TempDir guard).
async fn start() -> (String, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let token = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        token.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:60401".into()),
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));
    let app = common::router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://127.0.0.1:{port}"), token, dir)
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

/// The old==new import guard rejects importing the SAME xpub for both roles, so tests use
/// two different tpubs: the standard fixture account (old) and the chain-crate regtest
/// fixture (new).
const TPUB_OLD: &str = "tpubDCXZhr2gyU3AsjyhdMmLs8MWsyMTcnjRB5A1UYshxLwaLe6nc9QxFTLUEent47xh2RvUDQekahUW1A3Xr2iTjEsSQqeG3q3JW5YiV9Mrg6z";
const TPUB_NEW: &str = "tpubDDKt73GkzH3uet2VMDrbFDhsc6QsFFvL9UhyVvve7TXwLuwHfw2Dd1kF8se2mxnrFBXH19s8Mb4FLFCe8sbF9yHPiy1rzp9zjBzbquNmLbs";
/// A third account-level tpub (the wallet crate's BIP32 test-vector fixture) for the
/// replace-semantics tests: import A, correct to B — the plan must pay B.
const TPUB_THIRD: &str = "tpubDDNRbZGvdA33cgpY5uy2mmphT7sK4uciRjcQScSd64S5KRyZDxHcPuzs24or84Hywugb2JbEEt2jWH8fduiN9cmZzkSj8sSSx6txXkhXyZs";

/// Start a server whose electrum URL points at a REFUSED port (fee falls back, freshness
/// check degrades to "unchecked" on regtest) and hand back the shared state for direct
/// store seeding. The standard rig for plan-level tests that need no chain.
async fn start_offline() -> (String, String, std::sync::Arc<AppState>, tempfile::TempDir) {
    start_with_electrum("tcp://127.0.0.1:1").await
}

async fn start_with_electrum(
    electrum_url: &str,
) -> (String, String, std::sync::Arc<AppState>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let (base, tok, state) = serve_vault(dir.path(), electrum_url).await;
    (base, tok, state, dir)
}

/// A server over the vault `t.db` in `dir` (created when it is not there yet). Called again
/// on the same directory it is a restart: a new state that knows only what the vault holds.
async fn serve_vault(dir: &std::path::Path, electrum_url: &str) -> (String, String, std::sync::Arc<AppState>) {
    let store = Store::open(&dir.join("t.db"), "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some(electrum_url.into()),
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    (format!("http://127.0.0.1:{port}"), tok, state)
}

/// Import a wpkh watch-wallet for each role (a different tpub per role — the same xpub for
/// both is a 400 since the old==new guard).
async fn import_both_wallets(base: &str, tok: &str) {
    for (role, tpub) in [("old", TPUB_OLD), ("new", TPUB_NEW)] {
        let r = client()
            .post(format!("{base}/api/wallets/{role}/import"))
            .header("x-longship-token", tok)
            .json(&serde_json::json!({"xpub": tpub, "script_type": "wpkh", "label": null}))
            .send().await.unwrap();
        let status = r.status();
        let body = r.text().await.unwrap_or_default();
        assert_eq!(status, 200, "import {role}: {body}");
    }
}

#[tokio::test]
async fn health_is_open_and_reports_network() {
    let (base, _tok, _dir) = start().await;
    let v: serde_json::Value = client().get(format!("{base}/health")).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["network"], "Regtest");
}

#[tokio::test]
async fn api_requires_token() {
    let (base, tok, _dir) = start().await;
    // No token -> 401.
    let r = client().get(format!("{base}/api/wallets/old/utxos")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    // Wrong token -> 401.
    let r = client()
        .get(format!("{base}/api/wallets/old/utxos"))
        .header("X-Longship-Token", "deadbeef")
        .send().await.unwrap();
    assert_eq!(r.status(), 401);
    // Old header name with the right token -> 401 (refused, never silently accepted).
    let r = client()
        .get(format!("{base}/api/wallets/old/utxos"))
        .header("X-Seedmig-Token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 401);
    // New header name with the right token -> 200.
    let r = client()
        .get(format!("{base}/api/wallets/old/utxos"))
        .header("X-Longship-Token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn import_rejects_xprv_and_bad_role() {
    let (base, tok, _dir) = start().await;
    // xprv must be rejected (watch-only).
    let r = client()
        .post(format!("{base}/api/wallets/old/import"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({
            "xpub": "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu",
            "script_type": "wpkh", "label": null
        }))
        .send().await.unwrap();
    assert_eq!(r.status(), 400, "xprv rejected");
    // Bad role -> 400.
    let r = client()
        .post(format!("{base}/api/wallets/middle/import"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"xpub":"xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8","script_type":"wpkh","label":null}))
        .send().await.unwrap();
    assert_eq!(r.status(), 400);
}

#[tokio::test]
async fn plan_generate_requires_utxos() {
    let (base, tok, _dir) = start().await;
    // Import old + new wallets (xpub-only). TESTNET tpubs (valid on regtest; a mainnet
    // xpub would be rejected by the network-kind check).
    import_both_wallets(&base, &tok).await;
    // No UTXOs yet -> generate fails with 400.
    let r = client()
        .post(format!("{base}/api/plan/generate"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"dial":5,"fee_budget_sats":null}))
        .send().await.unwrap();
    assert_eq!(r.status(), 400);
}

#[tokio::test]
async fn engine_status_and_txs_are_reachable() {
    let (base, tok, _dir) = start().await;
    let s: serde_json::Value = client()
        .get(format!("{base}/api/engine/status"))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(s["total"], 0);
    let t: serde_json::Value = client()
        .get(format!("{base}/api/txs"))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert!(t.is_array());
}

/// Pause/resume round-trip: the flag is shared state (routes + scheduler read the same
/// value), so BOTH status endpoints must flip together and the audit trail must record it.
/// Guards the UI bug where the paused banner stuck on "paused" after resume.
#[tokio::test]
async fn pause_resume_flips_both_status_endpoints_and_logs_events() {
    let (base, tok, _dir) = start().await;
    let get = |path: &str| {
        let url = format!("{base}{path}");
        let tok = tok.clone();
        async move {
            let s: serde_json::Value = client()
                .get(url)
                .header("x-longship-token", tok)
                .send().await.unwrap().json().await.unwrap();
            s
        }
    };
    let act = |a: &str| {
        let url = format!("{base}/api/engine/{a}");
        let what = a.to_string();
        let tok = tok.clone();
        async move {
            let r = client()
                .post(url)
                .header("x-longship-token", tok)
                .json(&serde_json::json!({}))
                .send().await.unwrap();
            assert_eq!(r.status(), 200, "{what} should succeed");
        }
    };

    assert_eq!(get("/api/engine/status").await["paused"], false, "boots unpaused");

    act("pause").await;
    assert_eq!(get("/api/engine/status").await["paused"], true, "engine/status after pause");
    assert_eq!(get("/api/setup/status").await["engine"]["paused"], true, "setup/status after pause");

    act("resume").await;
    assert_eq!(get("/api/engine/status").await["paused"], false, "engine/status after resume");
    assert_eq!(get("/api/setup/status").await["engine"]["paused"], false, "setup/status after resume");

    // The audit trail recorded both transitions.
    let ev = get("/api/events?kind=engine.").await;
    let kinds: Vec<&str> = ev["events"]
        .as_array().unwrap()
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"engine.paused"), "kinds: {kinds:?}");
    assert!(kinds.contains(&"engine.resumed"), "kinds: {kinds:?}");
}

#[tokio::test]
async fn setup_status_empty_vault_then_after_import() {
    let (base, tok, _dir) = start().await;
    // Empty vault: no wallets, no utxos, no plan, scheduler off.
    let s: serde_json::Value = client()
        .get(format!("{base}/api/setup/status"))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(s["source_wallet"], false);
    assert_eq!(s["destination_wallet"], false);
    assert_eq!(s["utxo_count"], 0);
    assert!(s["plan"].is_null());
    assert_eq!(s["engine"]["confirmed"], 0);
    assert_eq!(s["scheduler_live"], false);

    // Import both wallets -> flags flip, still no plan.
    import_both_wallets(&base, &tok).await;
    let s: serde_json::Value = client()
        .get(format!("{base}/api/setup/status"))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(s["source_wallet"], true);
    assert_eq!(s["destination_wallet"], true);
    assert!(s["plan"].is_null());
}

#[tokio::test]
async fn events_endpoint_returns_logged_rows() {
    let (base, tok, _dir) = start().await;
    // Trigger one logged event: wallet import logs "wallet.imported".
    let tpub = TPUB_OLD;
    client()
        .post(format!("{base}/api/wallets/old/import"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"xpub": tpub, "script_type": "wpkh", "label": "audit-test"}))
        .send().await.unwrap();

    let r: serde_json::Value = client()
        .get(format!("{base}/api/events?limit=10"))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    let evs = r["events"].as_array().unwrap();
    assert!(!evs.is_empty(), "expected at least one logged event");
    // Newest first: the request log's row for the import (D93), then the import itself.
    assert_eq!(evs[0]["kind"], "api.done");
    assert!(evs[0]["detail"].as_str().unwrap().starts_with("POST /api/wallets/"), "{}", evs[0]);
    assert_eq!(evs[1]["kind"], "wallet.imported");
    assert!(evs[1]["detail"].as_str().unwrap().contains("role=old"));

    // Kind filter: a prefix that matches nothing returns empty.
    let r: serde_json::Value = client()
        .get(format!("{base}/api/events?kind=tx."))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(r["events"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn plan_generate_rejects_empty_selection() {
    let (base, tok, _dir) = start().await;
    import_both_wallets(&base, &tok).await;
    // A selection that matches nothing in the (empty) UTXO set -> 400, not a panic.
    let r = client()
        .post(format!("{base}/api/plan/generate"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"dial":5,"fee_budget_sats":null,"selected_outpoints":["aa:0"]}))
        .send().await.unwrap();
    assert_eq!(r.status(), 400);
}

/// Fix B: submit-signed must reject a signed tx that doesn't match the planned PSBT
/// (foreign tx / tampered outputs), and accept + HOLD one that matches (never broadcast).
#[tokio::test]
async fn submit_signed_verifies_against_plan() {
    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::blockdata::transaction::{TxIn, TxOut, Version};
    use bdk_wallet::bitcoin::consensus::encode;
    use bdk_wallet::bitcoin::psbt::Psbt;
    use bdk_wallet::bitcoin::script::ScriptBuf;
    use bdk_wallet::bitcoin::{Amount, OutPoint, Sequence, Witness};
    use engine::Engine;
    use planner::{Dial, FeeContext, InputUtxo, ScriptType as PlanScriptType, VecAddressSource};

    // Manual state (like start(), but we seed the store before serving).
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:60401".into()),
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));

    // Seed: old wallet + 1 UTXO + a committed plan with one queued tx.
    let tx_id = {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')",
            [],
        ).unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('aa:0', 1, 'addr', 'wpkh', 100000, 10)",
            [],
        ).unwrap();
        let utxos = vec![InputUtxo {
            address: None,
            outpoint: "aa:0".into(),
            amount_sats: 100_000,
            script_type: PlanScriptType::Wpkh,
            confirmations: 10,
            key_exposure: Default::default(),
        }];
        let mut addrs = VecAddressSource::new((0..8).map(|i| format!("bc1qdst{i}")).collect());
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
        let eng = Engine::new(&s);
        engine::generate_and_commit(&eng, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee, &mut rand::thread_rng()).unwrap();
        let id: i64 = s.conn().query_row("SELECT id FROM planned_txs LIMIT 1", [], |r| r.get(0)).unwrap();

        // A parseable unsigned PSBT for that tx (contents don't need to be spendable —
        // verification compares submitted vs THIS blob).
        let script = ScriptBuf::from_hex("512103ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff51ae").unwrap();
        let plan_tx = bdk_wallet::bitcoin::Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: "1111111111111111111111111111111111111111111111111111111111111111"
                        .parse().unwrap(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut { value: Amount::from_sat(99_000), script_pubkey: script }],
        };
        let mut psbt = Psbt::from_unsigned_tx(plan_tx).unwrap();
        // Sighash enforcement reads the spent script type from the planned PSBT's utxo
        // data; a real planner PSBT always carries it.
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_hex("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
        });
        s.conn().execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'unsigned', ?2)",
            rusqlite::params![id, psbt.to_string()],
        ).unwrap();
        s.conn().execute("UPDATE planned_txs SET state='awaiting_signature' WHERE id=?1", [id]).unwrap();
        id
    };

    // Serve.
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");

    // Foreign signed tx: valid shape, witness present, but pays a DIFFERENT output.
    let attacker_script = ScriptBuf::from_hex("0014ffffffffffffffffffffffffffffffffffffffff").unwrap();
    let mut foreign = bdk_wallet::bitcoin::Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: "1111111111111111111111111111111111111111111111111111111111111111".parse().unwrap(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut { value: Amount::from_sat(99_000), script_pubkey: attacker_script }],
    };
    // SIGHASH_ALL-shaped p2wpkh signature material: [DER sig ending 0x01, 33-byte pubkey].
    let mut der_sig = vec![0x30, 0x44, 0x02, 0x20];
    der_sig.extend_from_slice(&[0x11; 32]);
    der_sig.extend_from_slice(&[0x02, 0x20]);
    der_sig.extend_from_slice(&[0x22; 32]);
    der_sig.push(0x01);
    let mut pubkey = vec![0x02];
    pubkey.extend_from_slice(&[0x33; 32]);
    for i in foreign.input.iter_mut() {
        i.witness = Witness::from(vec![der_sig.clone(), pubkey.clone()]);
    }
    let r = client()
        .post(format!("{base}/api/txs/{tx_id}/submit-signed"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({ "psbt": encode::serialize_hex(&foreign) }))
        .send().await.unwrap();
    assert_eq!(r.status(), 400, "foreign signed tx rejected");
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().unwrap_or("").contains("does not match"), "{body}");

    // State unchanged (still awaiting_signature, no signed blob recorded).
    {
        let s = state.store_guard().unwrap();
        let st: String = s.conn().query_row("SELECT state FROM planned_txs WHERE id=?1", [tx_id], |r| r.get(0)).unwrap();
        assert_eq!(st, "awaiting_signature");
        let n: i64 = s.conn().query_row("SELECT count(*) FROM psbts WHERE planned_tx_id=?1 AND kind='signed'", [tx_id], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "nothing recorded for the rejected tx");
    }

    // Matching signed tx (same outputs as the plan, witness added): accepted, held, NOT broadcast.
    let mut honest = foreign.clone();
    let plan_script = ScriptBuf::from_hex("512103ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff51ae").unwrap();
    honest.output[0].script_pubkey = plan_script;
    let r = client()
        .post(format!("{base}/api/txs/{tx_id}/submit-signed"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({ "psbt": encode::serialize_hex(&honest) }))
        .send().await.unwrap();
    assert_eq!(r.status(), 200, "matching signed tx accepted");
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["state"], "signed");
    assert!(v["held"].as_str().unwrap_or("").contains("held"), "{v}");

    // The contract the wizard's step-7 completion state depends on: once the last
    // awaiting tx is recorded signed, GET /txs/awaiting reports zero immediately (no
    // caching, no stale snapshot) and /setup/status counts it as signed_held.
    let r = client()
        .get(format!("{base}/api/txs/awaiting"))
        .header("x-longship-token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["count"], 0, "awaiting list empties right after the final submit: {v}");
    let r = client()
        .get(format!("{base}/api/setup/status"))
        .header("x-longship-token", &tok)
        .send().await.unwrap();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["awaiting_signature"], 0, "{v}");
    assert_eq!(v["signed_held"], 1, "{v}");
}

/// Fix C: destination addresses are never reused across plans whose handout may be funded.
/// A COMPLETED (fully confirmed) plan's addresses hold funds, so the next plan must hand
/// out a disjoint set, resuming after the persisted derivation high-water. (A DISCARDED
/// plan's addresses are provably unfunded and ARE reclaimed — see
/// `plan_reset_reclaims_destination_addresses`.)
#[tokio::test]
async fn plan_regeneration_never_reuses_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()), // refused -> fee fallback
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));

    // Import old + new wallets over the API (valid regtest tpub descriptors), then seed UTXOs.
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    import_both_wallets(&base, &tok).await;
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('aa:0', 1, 'addr', 'wpkh', 500000, 10)",
            [],
        ).unwrap();
    }

    let handout = || -> Vec<(String, i64)> {
        let s = state.store_guard().unwrap();
        let mut stmt = s.conn()
            .prepare("SELECT address, derivation_index FROM addresses ORDER BY derivation_index")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).unwrap()
            .filter_map(|r| r.ok()).collect()
    };

    // First plan.
    let r = client()
        .post(format!("{base}/api/plan/generate"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"dial":2,"fee_budget_sats":null}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let first: Vec<(String, i64)> = handout();
    assert!(!first.is_empty(), "handout recorded");
    let max_idx_first = first.iter().map(|(_, i)| *i).max().unwrap();

    // Complete the first plan (all txs confirmed and the plan verified/completed — its
    // handout is now funded on-chain; a confirmed-but-unverified plan stays active, D50),
    // seed a fresh UTXO, and generate again.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='confirmed'", []).unwrap();
        s.conn().execute("UPDATE plans SET status='completed'", []).unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('bb:1', 1, 'addr2', 'wpkh', 400000, 10)",
            [],
        ).unwrap();
    }
    let r = client()
        .post(format!("{base}/api/plan/generate"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"dial":2,"fee_budget_sats":null}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200, "a completed latest plan must not block a new one");
    // Second handout = only rows with indices beyond the first plan's high-water.
    let all_after_second: Vec<(String, i64)> = handout();
    let second: Vec<String> = all_after_second.iter()
        .filter(|(_, i)| *i > max_idx_first).map(|(a, _)| a.clone()).collect();
    assert!(!second.is_empty(), "second plan handed out fresh addresses");

    // Disjoint sets — no address handed out twice.
    let first_addrs: Vec<String> = first.iter().map(|(a, _)| a.clone()).collect();
    let overlap: Vec<&String> = first_addrs.iter().filter(|a| second.contains(a)).collect();
    assert!(overlap.is_empty(), "address reuse across plans: {overlap:?}");
    assert_eq!(all_after_second.len(), first.len() + second.len(), "append-only handout history");
}

/// The plan route over-provisions destination addresses (6/utxo + 8) but must record ONLY
/// the ones the planner consumed — recording the unused tail burned a derivation-index gap
/// per plan that broke destination-wallet recovery under a standard gap limit of 20.
#[tokio::test]
async fn plan_generate_records_only_consumed_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()), // refused -> fee fallback
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    import_both_wallets(&base, &tok).await;
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('aa:0', 1, 'addr', 'wpkh', 500000, 10)",
            [],
        ).unwrap();
    }
    let r = client()
        .post(format!("{base}/api/plan/generate"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"dial":5,"fee_budget_sats":null}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);

    let s = state.store_guard().unwrap();
    let recorded: i64 = s.conn().query_row("SELECT count(*) FROM addresses", [], |r| r.get(0)).unwrap();
    let max_idx: i64 = s.conn().query_row(
        "SELECT COALESCE(MAX(derivation_index), -1) FROM addresses", [], |r| r.get(0)).unwrap();
    let specs: Vec<String> = s.conn().prepare("SELECT spec FROM planned_txs").unwrap()
        .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
    let emitted: usize = specs.iter()
        .map(|sp| serde_json::from_str::<serde_json::Value>(sp).unwrap()["outputs"]
            .as_array().map(|a| a.len()).unwrap_or(0))
        .sum();

    // 1 UTXO → the pool is 1*6+8 = 14; the plan emits at most 4 outputs. Recorded must be
    // the consumed count (>= emitted, never the full pool) and CONTIGUOUS from index 0.
    assert!(recorded as usize >= emitted, "recorded {recorded} >= emitted {emitted}");
    assert!(recorded < 14, "must not record the whole over-provisioned pool ({recorded})");
    assert_eq!(max_idx, recorded - 1, "handout is contiguous from index 0");
}

/// plan/reset is scoped to the LATEST plan: a completed earlier migration in the same vault
/// neither blocks the reset nor loses its history; only the latest plan's rows and UTXO
/// claims are released. Resetting a plan that is itself partially on-chain still refuses.
#[tokio::test]
async fn reset_is_scoped_to_latest_plan() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()), // refused -> fee fallback
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");

    // No plan at all → 404.
    let r = client().post(format!("{base}/api/plan/reset"))
        .header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 404, "no plan to reset");

    // Wallets (FK targets), then plan 1 = a COMPLETED earlier migration (confirmed tx,
    // plan verified and marked completed — an unverified one is still active, D50).
    import_both_wallets(&base, &tok).await;
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("INSERT INTO plans (dial, status) VALUES (5, 'completed')", []).unwrap();
        s.conn().execute(
            "INSERT INTO planned_txs (plan_id, seq, spec, state, txid)
             VALUES (1, 0, '{\"inputs\":[\"old:0\"],\"outputs\":[{\"amount_sats\":1000,\"to_address\":\"x\"}]}', 'confirmed', 'deadbeef')",
            [],
        ).unwrap();
        // A fresh unspent UTXO for plan 2.
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('bb:1', 1, 'addr', 'wpkh', 400000, 10)",
            [],
        ).unwrap();
    }

    // Plan 2 (latest) claims bb:1.
    let r = client()
        .post(format!("{base}/api/plan/generate"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"dial":3,"fee_budget_sats":null}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    {
        let s = state.store_guard().unwrap();
        let claimed: i64 = s.conn().query_row(
            "SELECT spent_in_plan FROM utxos WHERE outpoint='bb:1'", [], |r| r.get(0)).unwrap();
        assert_eq!(claimed, 1, "plan 2 claimed the UTXO");
    }

    // Reset succeeds even though plan 1 has a confirmed tx (old behavior: global refusal).
    let r = client().post(format!("{base}/api/plan/reset"))
        .header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200, "completed plan 1 must not block resetting draft plan 2");

    let s = state.store_guard().unwrap();
    let plans: Vec<i64> = s.conn().prepare("SELECT id FROM plans").unwrap()
        .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
    assert_eq!(plans, vec![1], "only the completed plan 1 remains");
    let p1_state: String = s.conn().query_row(
        "SELECT state FROM planned_txs WHERE plan_id=1", [], |r| r.get(0)).unwrap();
    assert_eq!(p1_state, "confirmed", "plan 1 history intact");
    let released: i64 = s.conn().query_row(
        "SELECT spent_in_plan FROM utxos WHERE outpoint='bb:1'", [], |r| r.get(0)).unwrap();
    assert_eq!(released, 0, "plan 2's claim released");
    drop(s);

    // Now the LATEST plan is the completed plan 1 — resetting it must refuse (on-chain).
    let r = client().post(format!("{base}/api/plan/reset"))
        .header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 409, "a partially/fully on-chain plan cannot be reset");
}

/// A malformed fingerprint on xpub import must be a 400, not silently dropped — a dropped
/// origin surfaces weeks later as Trezor "Forbidden key path" at signing time.
#[tokio::test]
async fn import_rejects_malformed_fingerprint() {
    let (base, tok, _dir) = start().await;
    let tpub = TPUB_OLD;
    for bad in ["xyz", "976d1a6", "976d1a600", "not hex!"] {
        let r = client()
            .post(format!("{base}/api/wallets/old/import"))
            .header("x-longship-token", &tok)
            .json(&serde_json::json!({"xpub": tpub, "script_type": "wpkh", "fingerprint": bad}))
            .send().await.unwrap();
        assert_eq!(r.status(), 400, "fingerprint '{bad}' must be rejected");
    }
    // Valid fingerprint and empty-string (treated as absent) both succeed.
    for ok in [serde_json::json!("976d1a60"), serde_json::json!(""), serde_json::Value::Null] {
        let r = client()
            .post(format!("{base}/api/wallets/old/import"))
            .header("x-longship-token", &tok)
            .json(&serde_json::json!({"xpub": tpub, "script_type": "wpkh", "fingerprint": ok}))
            .send().await.unwrap();
        assert_eq!(r.status(), 200, "fingerprint {ok:?} must be accepted");
    }
}

/// POST /plan/reschedule — wiring: a state filter other than the waiting sends is a 400; the
/// waiting sends get fresh windows from the request's offset and length, the answer names
/// them, and the event is logged. The
/// re-schedule's rules are the engine's (`reschedule.rs`) and its geometry the planner's
/// (`the_re_schedule_draw_is_unchanged`, `re_schedule_windows_are_poisson_not_a_fixed_cadence`).
#[tokio::test]
async fn reschedule_shifts_signed_windows() {
    use planner::{Dial, FeeContext, InputUtxo, ScriptType as PlanScriptType, VecAddressSource};

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings::default(),
    ));

    // Seed: 2 UTXOs -> a committed plan with 2 queued txs, then flip both to `signed`
    // with windows fully in the past (the "expired" situation).
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')",
            [],
        ).unwrap();
        for (op, amt) in [("aa:0", 100_000u64), ("bb:1", 200_000)] {
            s.conn().execute(
                "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
                 VALUES (?1, 1, 'addr', 'wpkh', ?2, 10)",
                rusqlite::params![op, amt],
            ).unwrap();
        }
        let utxos = vec![
            InputUtxo { address: None, outpoint: "aa:0".into(), amount_sats: 100_000, script_type: PlanScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() },
            InputUtxo { address: None, outpoint: "bb:1".into(), amount_sats: 200_000, script_type: PlanScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() },
        ];
        let mut addrs = VecAddressSource::new((0..16).map(|i| format!("bc1qdst{i}")).collect());
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
        let eng = engine::Engine::new(&s);
        engine::generate_and_commit(&eng, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee, &mut rand::thread_rng()).unwrap();
        s.conn().execute(
            "UPDATE planned_txs SET state='signed', not_before=1000, not_after=2000",
            [],
        ).unwrap();
        // Started (D55): re-scheduling is only meaningful once Start anchored the schedule.
        s.conn().execute("UPDATE plans SET started_at = created_at", []).unwrap();
    }

    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");

    // D129: re-schedule moves only waiting sends; any other state filter -> 400.
    for bad in ["bogus", "awaiting_signature", "any"] {
        let r = client()
            .post(format!("{base}/api/plan/reschedule"))
            .header("x-longship-token", &tok)
            .json(&serde_json::json!({"state": bad}))
            .send().await.unwrap();
        assert_eq!(r.status(), 400, "state={bad}");
        let v: serde_json::Value = r.json().await.unwrap();
        assert!(v.to_string().contains("only waiting sends"), "state={bad}: {v}");
    }

    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let r = client()
        .post(format!("{base}/api/plan/reschedule"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"start_offset_secs":60,"spacing_secs":120,"window_secs":120,"state":"signed"}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["shifted"], 2, "{v}");

    // The answer names the windows written; the event is logged.
    {
        let s = state.store_guard().unwrap();
        let mut stmt = s.conn().prepare("SELECT not_before, not_after FROM planned_txs ORDER BY seq").unwrap();
        let rows: Vec<(i64, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
            .collect::<Result<_, _>>().unwrap();
        assert_eq!(rows.len(), 2);
        // The request's offset and window length reach the draw.
        for (nb, na) in &rows {
            assert!(*nb >= before + 59 && *na == nb + 120, "from now + start_offset_secs, window_secs long: {rows:?}");
        }
        assert_eq!(v["order"], "shuffled");
        assert_eq!(v["first_not_before"].as_i64().unwrap(), rows.iter().map(|w| w.0).min().unwrap());
        assert_eq!(v["last_not_after"].as_i64().unwrap(), rows.iter().map(|w| w.1).max().unwrap());
        let n: i64 = s.conn().query_row(
            "SELECT count(*) FROM events WHERE kind='plan.rescheduled'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
    }
}

/// POST /vault/erase — typed-name confirmation gate + the full file-set wipe
/// (db + salt + psbt-exports/). Erasing the OPEN vault locks it first; the server stays up.
#[tokio::test]
async fn vault_erase_wipes_files_and_gates_on_typed_name() {
    let dir = tempfile::tempdir().unwrap();
    let vdir = dir.path().join("vaults");
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(
        Network::Regtest,
        tok.clone(),
        server::ChainSettings::default(),
        vdir.clone(),
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");

    // Create a vault (strong password) — leaves it OPEN.
    let strong = "correct horse battery staple fjord 9!";
    let r = client()
        .post(format!("{base}/api/vault/create"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"name":"gone","password":strong}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let db = vdir.join("gone.db");
    let salt = vdir.join("gone.db.salt");
    let hint = vdir.join("gone.db.meta");
    assert!(db.exists() && salt.exists() && hint.exists());

    // Simulate the plaintext-export convention dir next to the vault.
    let exports = vdir.join("psbt-exports");
    std::fs::create_dir_all(&exports).unwrap();
    std::fs::write(exports.join("leak.psbt"), b"cHNidP8-plaintext-linkage").unwrap();

    // Wrong typed confirmation -> 400, nothing touched.
    let r = client()
        .post(format!("{base}/api/vault/erase"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"name":"gone","confirm_name":"Gone"}))
        .send().await.unwrap();
    assert_eq!(r.status(), 400);
    assert!(db.exists(), "nothing erased on a failed confirmation");

    // Correct erase of the OPEN vault -> 200, files gone, vault locked, server alive.
    let r = client()
        .post(format!("{base}/api/vault/erase"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"name":"gone","confirm_name":"gone"}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(!db.exists(), "db wiped");
    assert!(!salt.exists(), "salt sidecar wiped");
    assert!(!hint.exists(), "list hint wiped");
    assert!(!exports.exists(), "psbt-exports/ convention wiped");
    assert!(!dir.path().join("gone.db-journal").exists());
    let v: serde_json::Value = client()
        .get(format!("{base}/api/vault/status"))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(v["unlocked"], false, "erasing the open vault locks it");

    // Unknown vault -> 404.
    let r = client()
        .post(format!("{base}/api/vault/erase"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"name":"never-was","confirm_name":"never-was"}))
        .send().await.unwrap();
    assert_eq!(r.status(), 404);
}

/// The manual fee range is bounded on BOTH ends: an unbounded `hi` let a fat-fingered
/// 100000 sat/vB range burn the whole balance as fees (the midpoint is what's used).
#[tokio::test]
async fn fee_range_upper_bound_is_enforced() {
    let (base, tok, _dir) = start().await;
    let r = client()
        .post(format!("{base}/api/plan/generate"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"dial":5,"fee_budget_sats":null,"fee_range_sat_per_vb":[5.0,100000.0]}))
        .send().await.unwrap();
    assert_eq!(r.status(), 400);
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().unwrap_or("").contains("fee_range"), "{body}");
}

/// Old==new guard: importing the SAME xpub for both roles would "migrate" a wallet to
/// itself — every fee burned, every output linked, no key rotation. Hard 400.
#[tokio::test]
async fn import_rejects_same_xpub_for_both_roles() {
    let (base, tok, _dir) = start().await;
    let r = client()
        .post(format!("{base}/api/wallets/old/import"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh", "label": null}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let r = client()
        .post(format!("{base}/api/wallets/new/import"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh", "label": null}))
        .send().await.unwrap();
    assert_eq!(r.status(), 400, "same xpub for both roles must be rejected");
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(
        body["error"].as_str().unwrap_or("").contains("already imported as the old"),
        "{body}"
    );
}

/// Same master fingerprint but a DIFFERENT xpub (same seed, different account) stays a
/// WARNING, never an error — the regtest/e2e fixtures rely on exactly this setup.
#[tokio::test]
async fn import_warns_on_same_fingerprint_different_xpub() {
    let (base, tok, _dir) = start().await;
    let r = client()
        .post(format!("{base}/api/wallets/old/import"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh", "fingerprint": "976d1a60"}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let first: serde_json::Value = r.json().await.unwrap();
    assert!(first["warning"].is_null(), "no other role yet — no warning: {first}");

    let r = client()
        .post(format!("{base}/api/wallets/new/import"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh", "fingerprint": "976d1a60"}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200, "same fingerprint + different xpub must remain allowed");
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(
        body["warning"].as_str().unwrap_or("").contains("another account of the same seed"),
        "warning present: {body}"
    );
    // The warning leaves an audit trail.
    let ev: serde_json::Value = client()
        .get(format!("{base}/api/events?kind=wallet.same_fingerprint"))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(ev["events"].as_array().unwrap().len(), 1);
}

/// Key exposure, decision 20: another account of the source's seed is described as what it
/// is (a way off visible keys, no way out of a compromised seed), whichever wallet is
/// imported first. A Taproot destination gets nothing off visible keys, so that sentence is
/// left out for it. The source's own xpub is refused in both orders.
#[tokio::test]
async fn another_account_of_one_seed_is_described_as_what_it_is_in_either_import_order() {
    let said = "Saved. This wallet is another account of the same seed. It gets your coins off visible keys. \
                It does not help if the seed itself was seen or stolen: use a new seed for that.";
    let said_taproot = "Saved. This wallet is another account of the same seed. \
                It does not help if the seed itself was seen or stolen: use a new seed for that.";
    for (first, second) in [("old", "new"), ("new", "old")] {
        for (destination_type, expected) in [("wpkh", said), ("tr", said_taproot)] {
            let type_of = |role: &str| if role == "new" { destination_type } else { "wpkh" };
            let (base, tok, _state, _dir) = start_offline().await;
            let (s, v) = api_post(&base, &tok, &format!("wallets/{first}/import"), serde_json::json!({"xpub": TPUB_OLD, "script_type": type_of(first), "fingerprint": "976d1a60"})).await;
            assert_eq!((s, &v["warning"]), (200, &serde_json::Value::Null), "{first} first: {v}");
            let (s, v) = api_post(&base, &tok, &format!("wallets/{second}/import"), serde_json::json!({"xpub": TPUB_OLD, "script_type": type_of(second), "fingerprint": "976d1a60"})).await;
            assert_eq!(s, 400, "the same xpub for both roles, {first} first: {v}");
            let (s, v) = api_post(&base, &tok, &format!("wallets/{second}/import"), serde_json::json!({"xpub": TPUB_NEW, "script_type": type_of(second), "fingerprint": "976d1a60"})).await;
            assert_eq!((s, v["warning"].as_str()), (200, Some(expected)), "{first} first, destination {destination_type}: {v}");
        }
    }
}

/// Key exposure, decision 19: the server accepts a Taproot destination, pasted or from a
/// device, and says in its answer what Taproot shows; never for a source or another address
/// type. The page asks with the same words before it sends the import.
#[tokio::test]
async fn a_taproot_destination_is_stored_and_its_answer_says_the_key_shows() {
    let said = "Taproot shows the public key as soon as coins arrive. Native SegWit keeps it hidden until you spend.";
    let (base, tok, _state, _dir) = start_offline().await;
    let pasted = |xpub: &str, st: &str| serde_json::json!({"xpub": xpub, "script_type": st});
    let device = |xpub: &str, st: &str| serde_json::json!({"fingerprint": "aabbccdd", "accounts": [{"script_type": st, "xpub": xpub}]});
    for (path, body, expected) in [
        ("wallets/old/import", pasted(TPUB_OLD, "tr"), None),
        ("wallets/old/import", pasted(TPUB_OLD, "all"), None),
        ("wallets/old/import-device", device(TPUB_OLD, "tr"), None),
        ("wallets/new/import", pasted(TPUB_NEW, "wpkh"), None),
        ("wallets/new/import-device", device(TPUB_NEW, "wpkh"), None),
        ("wallets/new/import", pasted(TPUB_NEW, "tr"), Some(said)),
        ("wallets/new/import-device", device(TPUB_NEW, "tr"), Some(said)),
    ] {
        let (s, v) = api_post(&base, &tok, path, body.clone()).await;
        assert_eq!((s, v["taproot_warning"].as_str()), (200, expected), "{path} {body}: {v}");
    }
    let wallets = api_get(&base, &tok, "wallets").await;
    let stored = wallets.as_array().unwrap().iter().find(|w| w["role"] == "new" && w["active"] == true).unwrap();
    assert_eq!(stored["script_type"], "tr", "{stored}");
    let page = client().get(&base).send().await.unwrap().text().await.unwrap();
    assert_eq!(page.matches(said).count(), 1, "the page asks with the server's words");
}

/// POST /txs/:id/retry — wiring: a `failed` tx is re-queued and the retry logged; any
/// non-retryable state is a 409, an unknown id a 404. The strike reset and the retry's
/// windows are the engine's tests (`retry_resets_strikes_and_refuses_conflicted`, `retry.rs`).
#[tokio::test]
async fn retry_requeues_failed_tx_and_rejects_wrong_state() {
    use planner::{Dial, FeeContext, InputUtxo, ScriptType as PlanScriptType, VecAddressSource};

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings::default(),
    ));

    // Seed: 2 UTXOs -> a committed plan with 2 queued txs; force one to `failed` with
    // accumulated strikes (the broadcast-strike path).
    let (failed_id, queued_id) = {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')",
            [],
        ).unwrap();
        for (op, amt) in [("aa:0", 100_000u64), ("bb:1", 200_000)] {
            s.conn().execute(
                "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
                 VALUES (?1, 1, 'addr', 'wpkh', ?2, 10)",
                rusqlite::params![op, amt],
            ).unwrap();
        }
        let utxos = vec![
            InputUtxo { address: None, outpoint: "aa:0".into(), amount_sats: 100_000, script_type: PlanScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() },
            InputUtxo { address: None, outpoint: "bb:1".into(), amount_sats: 200_000, script_type: PlanScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() },
        ];
        let mut addrs = VecAddressSource::new((0..16).map(|i| format!("bc1qdst{i}")).collect());
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
        let eng = engine::Engine::new(&s);
        engine::generate_and_commit(&eng, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee, &mut rand::thread_rng()).unwrap();
        let ids: Vec<i64> = s.conn().prepare("SELECT id FROM planned_txs ORDER BY seq").unwrap()
            .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        s.conn().execute(
            "UPDATE planned_txs SET state='failed', broadcast_failures=3 WHERE id=?1",
            [ids[0]],
        ).unwrap();
        (ids[0], ids[1])
    };

    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");

    // Retry the failed tx -> 200, state queued, event logged.
    let r = client()
        .post(format!("{base}/api/txs/{failed_id}/retry"))
        .header("x-longship-token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["state"], "queued");
    {
        let s = state.store_guard().unwrap();
        let n: i64 = s.conn().query_row(
            "SELECT count(*) FROM events WHERE kind='tx.retried'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
    }

    // Retry on a queued tx -> 409 (illegal transition), and an unknown id -> 404.
    let r = client()
        .post(format!("{base}/api/txs/{queued_id}/retry"))
        .header("x-longship-token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 409, "retry is only for failed");
    let r = client()
        .post(format!("{base}/api/txs/999999/retry"))
        .header("x-longship-token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 404);
}

/// D124: a transaction stopped because a new address it pays was already used. The page
/// sees why (`address_used` on the row, the count in the engine status, the StartOS word
/// while screen-locked); Send anyway releases only a stopped row and gives it a fresh window
/// when its own has passed; Don't send fails it, never exposed; both leave a trail line with
/// no address in it.
#[tokio::test]
async fn a_stopped_send_is_shown_and_released_or_given_up_by_hand() {
    let (base, tok, state, _dir) = start_offline().await;
    let (a, b) = seed_two_tx_plan(&state);
    let now = server::scheduler::now_unix_for_tests() as i64;
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE plans SET started_at = ?1", [now - 7_200]).unwrap();
        for (id, txid) in [(a, "aa".repeat(32)), (b, "bb".repeat(32))] {
            s.conn().execute(
                "UPDATE planned_txs SET state='signed', txid=?2, not_before=?3, not_after=?4 WHERE id=?1",
                rusqlite::params![id, txid, now - 3_600, now - 1_800]).unwrap();
            let ident = engine::Engine::new(&s).tx_identity(id).unwrap();
            assert!(engine::Engine::new(&s).stop_for_address_used(id, &ident, &txid, &["bcrt1qreusedaddress".into()], now as u64).unwrap());
        }
    }
    let get = |p: &str| client().get(format!("{base}/api/{p}")).header("x-longship-token", &tok).send();
    let post = |p: String| client().post(format!("{base}/api/{p}")).header("x-longship-token", &tok).body("{}").send();
    let txs: serde_json::Value = get("txs").await.unwrap().json().await.unwrap();
    let row = txs.as_array().unwrap().iter().find(|t| t["id"] == a).unwrap().clone();
    assert_eq!(row["address_used"]["addresses"], serde_json::json!(["bcrt1qreusedaddress"]), "{row}");
    let st: serde_json::Value = get("engine/status").await.unwrap().json().await.unwrap();
    assert_eq!(st["address_used_stopped"], 2, "{st}");
    assert_eq!(st["expired_signed"], 0, "a stopped row is never a missed window: {st}");
    assert!(st["next_window_opens_at"].is_null(), "nothing waits for a window: {st}");

    // Send anyway: only a stopped row; its lapsed window moves to now, nothing else moves.
    let refusal = |r: reqwest::Response| async move {
        assert_eq!(r.status(), 409);
        let body: serde_json::Value = r.json().await.unwrap();
        body["error"].as_str().unwrap_or("").to_string()
    };
    assert_eq!(refusal(post("txs/999999/send-anyway".into()).await.unwrap()).await,
        "transaction 999999 is not stopped — only a transaction stopped because a new address it pays was already used can be sent anyway");
    assert_eq!(refusal(post("txs/999999/dont-send".into()).await.unwrap()).await,
        "transaction 999999 is not stopped — only a transaction stopped because a new address it pays was already used can be given up here");
    let r = post(format!("txs/{a}/send-anyway")).await.unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["window_moved"], true, "{v}");
    assert!(v["not_before"].as_i64().unwrap() >= now, "{v}");
    assert_eq!(post(format!("txs/{a}/send-anyway")).await.unwrap().status(), 409, "released once");
    // Don't send: the other one fails, never exposed.
    let r = post(format!("txs/{b}/dont-send")).await.unwrap();
    assert_eq!(r.status(), 200);
    let s = state.store_guard().unwrap();
    let (st_b, exposed_b, nb_b): (String, Option<i64>, i64) = s.conn().query_row(
        "SELECT state, exposed_at, not_before FROM planned_txs WHERE id=?1", [b], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    assert_eq!((st_b.as_str(), exposed_b, nb_b), ("failed", None, now - 3_600), "failed, never exposed, window untouched");
    let ev = |k: &str| -> Vec<String> {
        let mut stmt = s.conn().prepare("SELECT detail FROM events WHERE kind = ?1").unwrap();
        stmt.query_map([k], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect()
    };
    let (sent, given) = (ev("tx.sent_anyway_address_used"), ev("tx.not_sent_address_used"));
    assert_eq!((sent.len(), given.len()), (1, 1));
    assert!(!sent[0].contains("bcrt1q") && !given[0].contains("bcrt1q"), "no address in the trail");
    assert!(engine::Engine::new(&s).address_used_stops().unwrap().is_empty());
    // The exit Don't send promises: the given-up row says why (no Retry offered on the page),
    // and once nothing else moves the plan archives as a partial outcome with its coin back.
    let b_input: String = {
        let spec: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id=?1", [b], |r| r.get(0)).unwrap();
        serde_json::from_str::<serde_json::Value>(&spec).unwrap()["inputs"][0].as_str().unwrap().to_string()
    };
    s.conn().execute("UPDATE utxos SET spent_in_plan = 1 WHERE outpoint = ?1", [&b_input]).unwrap();
    s.conn().execute("UPDATE planned_txs SET state='confirmed' WHERE id=?1", [a]).unwrap();
    drop(s);
    let txs: serde_json::Value = get("txs").await.unwrap().json().await.unwrap();
    let row_b = txs.as_array().unwrap().iter().find(|t| t["id"] == b).unwrap().clone();
    assert_eq!((row_b["state"].as_str(), row_b["address_used_given_up"].as_bool()), (Some("failed"), Some(true)), "{row_b}");
    let r = post("plan/complete".into()).await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let s = state.store_guard().unwrap();
    let status: String = s.conn().query_row("SELECT status FROM plans ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
    let claimed: i64 = s.conn().query_row("SELECT spent_in_plan FROM utxos WHERE outpoint = ?1", [&b_input], |r| r.get(0)).unwrap();
    assert_eq!((status.as_str(), claimed), ("completed", 0), "archived; the coin that was not sent is free to plan again");
}

/// Seed an offline AppState with an old wallet, two UTXOs, and a committed 2-tx plan;
/// return the two planned-tx ids in seq order. Shared rig for the audit-N7 state-gate
/// tests below (same seeding the retry test uses).
fn seed_two_tx_plan(state: &Arc<AppState>) -> (i64, i64) {
    use planner::{Dial, FeeContext, InputUtxo, ScriptType as PlanScriptType, VecAddressSource};
    let s = state.store_guard().unwrap();
    s.conn().execute(
        "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')",
        [],
    ).unwrap();
    for (op, amt) in [("aa:0", 100_000u64), ("bb:1", 200_000)] {
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES (?1, 1, 'addr', 'wpkh', ?2, 10)",
            rusqlite::params![op, amt],
        ).unwrap();
    }
    let utxos = vec![
        InputUtxo { address: None, outpoint: "aa:0".into(), amount_sats: 100_000, script_type: PlanScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() },
        InputUtxo { address: None, outpoint: "bb:1".into(), amount_sats: 200_000, script_type: PlanScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() },
    ];
    let mut addrs = VecAddressSource::new((0..16).map(|i| format!("bc1qdst{i}")).collect());
    let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
    let eng = engine::Engine::new(&s);
    engine::generate_and_commit(&eng, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee, &mut rand::thread_rng()).unwrap();
    let ids: Vec<i64> = s.conn().prepare("SELECT id FROM planned_txs ORDER BY seq").unwrap()
        .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
    (ids[0], ids[1])
}

/// Audit N7 regression: POST /txs/:id/build on a tx that is not `queued` must be a 409
/// naming the actual state — and must leave the row exactly as it was. Pre-fix, the route
/// discarded begin_build's "no", built anyway, failed at phase 3, and demoted the tx to
/// `queued` via failed — destroying a recorded signature (`signed`) or orphaning a
/// mempool-live tx (`broadcasting`) so the confirm pass never saw it. A stale second
/// browser tab is enough to send this request.
#[tokio::test]
async fn build_refuses_non_queued_states_and_preserves_them() {
    let (base, tok, state, _dir) = start_offline().await;
    let (signed_id, broadcasting_id) = seed_two_tx_plan(&state);
    {
        let s = state.store_guard().unwrap();
        // Tx A: signed, with its recorded signature (the artifact the bug destroyed).
        s.conn().execute(
            "UPDATE planned_txs SET state='signed', txid='sigtxid' WHERE id=?1", [signed_id]).unwrap();
        s.conn().execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', 'deadbeef')",
            [signed_id]).unwrap();
        // Tx B: live in the mempool.
        s.conn().execute(
            "UPDATE planned_txs SET state='broadcasting', txid='livetxid' WHERE id=?1",
            [broadcasting_id]).unwrap();
    }

    for (id, want_state, want_msg) in [
        (signed_id, "signed", "already signed"),
        (broadcasting_id, "broadcasting", "already broadcast"),
    ] {
        let r = client()
            .post(format!("{base}/api/txs/{id}/build"))
            .header("x-longship-token", &tok)
            .send().await.unwrap();
        assert_eq!(r.status(), 409, "build on a {want_state} tx is refused");
        let v: serde_json::Value = r.json().await.unwrap();
        let err = v["error"].as_str().unwrap();
        assert!(err.contains(want_msg) && err.contains(want_state),
            "409 names the state and consequence: {err}");
        let s = state.store_guard().unwrap();
        let st: String = s.conn().query_row(
            "SELECT state FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
        assert_eq!(st, want_state, "state untouched by the refused build");
    }
    // The recorded signature survives. (Scoped: holding the guard across the next
    // request's await would deadlock the server's own store_guard.)
    {
        let s = state.store_guard().unwrap();
        let sig_rows: i64 = s.conn().query_row(
            "SELECT count(*) FROM psbts WHERE planned_tx_id=?1 AND kind='signed'",
            [signed_id], |r| r.get(0)).unwrap();
        assert_eq!(sig_rows, 1, "signature psbt row survives");
    }
    // Unknown id stays a 404, not a 409.
    let r = client()
        .post(format!("{base}/api/txs/999999/build"))
        .header("x-longship-token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 404);
}

/// D121: a build refused AFTER its claim (`queued` → `building`) but before the lock is
/// released — a coin whose source wallet was since replaced, a coin row gone — leaves the
/// row `queued`, not `building` until the next vault open. Through the single route and
/// through the batch (where it is `skipped` / `failed` and nothing is scanned).
#[tokio::test]
async fn a_build_refused_in_its_first_phase_leaves_the_row_queued() {
    let (base, tok, state, _dir) = start_offline().await;
    let (a, b) = seed_two_tx_plan(&state);
    let st = |id: i64| -> String {
        state.store_guard().unwrap().conn().query_row("SELECT state FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap()
    };
    // Tx A: its source wallet row was replaced (inactive) → 409 naming it.
    { state.store_guard().unwrap().conn().execute("UPDATE wallets SET active = 0", []).unwrap(); }
    let (code, v) = api_post(&base, &tok, &format!("txs/{a}/build"), serde_json::json!({})).await;
    assert_eq!(code, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("replaced"), "{v}");
    assert_eq!(st(a), "queued", "reverted under the claim's own lock");
    // Tx B: its coin row is gone → an error after the claim, still queued.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE wallets SET active = 1", []).unwrap();
        s.conn().execute("DELETE FROM utxos WHERE outpoint = 'bb:1'", []).unwrap();
    }
    let (code, v) = api_post(&base, &tok, &format!("txs/{b}/build"), serde_json::json!({})).await;
    assert!(code >= 400, "{v}");
    assert_eq!(st(b), "queued");
    // The batch: A refused (replaced wallet → skipped), B failed; both stay queued, no scan.
    { state.store_guard().unwrap().conn().execute("UPDATE wallets SET active = 0", []).unwrap(); }
    let (code, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!((v["count"].as_u64(), v["batch"]["scans"].as_u64()), (Some(0), Some(0)), "{v}");
    assert_eq!(v["skipped"].as_array().unwrap().len() + v["failed"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!((st(a), st(b)), ("queued".to_string(), "queued".to_string()));
}

/// Audit N7 / §7 note 11: build-all snapshots the queued ids and awaits between builds, so
/// a tx can leave `queued` mid-loop. Each iteration re-validates via begin_build, and a
/// 409 deny lands in `skipped` — not `failed`, and never a build. Pause is the
/// deterministic way to make every iteration's deny fire through the loop's classification
/// branch (a mid-loop state change produces the same 409 path, pinned by the test above).
#[tokio::test]
async fn build_all_reports_denied_txs_as_skipped() {
    let (base, tok, state, _dir) = start_offline().await;
    let (a, b) = seed_two_tx_plan(&state);

    let r = client()
        .post(format!("{base}/api/engine/pause"))
        .header("x-longship-token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 200);

    let r = client()
        .post(format!("{base}/api/txs/build-all"))
        .header("x-longship-token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["count"], 0);
    assert_eq!(v["built"].as_array().unwrap().len(), 0);
    assert_eq!(v["failed"].as_array().unwrap().len(), 0, "a deny is not a failure: {v}");
    assert_eq!(v["skipped"].as_array().unwrap().len(), 2, "both denies reported as skipped: {v}");

    // Nothing moved: both txs still queued.
    let s = state.store_guard().unwrap();
    for id in [a, b] {
        let st: String = s.conn().query_row(
            "SELECT state FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
        assert_eq!(st, "queued");
    }
}

/// Audit §7 note 38: /txs/:id/sign-trezor refuses any non-`awaiting_signature` state with
/// a 409 BEFORE any device interaction. The offline rig has no Trezor, so reaching the
/// device path would surface as a 500 ("trezor task/sign") — asserting 409 proves the
/// precheck fired first and the user is never walked through an on-device confirmation
/// for a tx that cannot accept the signature.
#[tokio::test]
async fn sign_trezor_refuses_wrong_state_before_touching_the_device() {
    let (base, tok, state, _dir) = start_offline().await;
    let (confirmed_id, queued_id) = seed_two_tx_plan(&state);
    {
        let s = state.store_guard().unwrap();
        // Give the confirmed tx an unsigned PSBT row: the pre-fix route found it and went
        // straight to the device, failing only at the final transition.
        s.conn().execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'unsigned', 'cHNidA')",
            [confirmed_id]).unwrap();
        s.conn().execute(
            "UPDATE planned_txs SET state='confirmed', txid='donetxid' WHERE id=?1",
            [confirmed_id]).unwrap();
    }

    for (id, want_state) in [(confirmed_id, "confirmed"), (queued_id, "queued")] {
        let r = client()
            .post(format!("{base}/api/txs/{id}/sign-trezor"))
            .header("x-longship-token", &tok)
            .send().await.unwrap();
        assert_eq!(r.status(), 409, "sign-trezor on a {want_state} tx is a 409, not a device attempt");
        let v: serde_json::Value = r.json().await.unwrap();
        let err = v["error"].as_str().unwrap();
        assert!(err.contains(want_state), "409 names the state: {err}");
    }
    // Unknown id: 404.
    let r = client()
        .post(format!("{base}/api/txs/999999/sign-trezor"))
        .header("x-longship-token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 404);
}

/// R9 finding: a device signature that fails — no device, a reject on its screen, an
/// unplug, an input type the USB path cannot sign — leaves a `tx.sign_failed` event with
/// the row id, not just an HTTP error. The offline rig has no Trezor, so the device call
/// itself is the failure; the row stays `awaiting_signature`.
#[tokio::test]
async fn refused_device_signature_leaves_an_audit_event() {
    let (base, tok, state, _dir) = start_offline().await;
    let (_confirmed_id, queued_id) = seed_two_tx_plan(&state);
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'unsigned', 'cHNidA')",
            [queued_id]).unwrap();
        s.conn().execute("UPDATE planned_txs SET state='awaiting_signature' WHERE id=?1", [queued_id]).unwrap();
    }
    let r = client()
        .post(format!("{base}/api/txs/{queued_id}/sign-trezor"))
        .header("x-longship-token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 500, "the device call is the failure in the offline rig");
    assert_eq!(events_of(&state, "tx.sign_failed"), 1);
    let ev = api_get(&base, &tok, "events?kind=tx.sign_failed").await;
    let detail = ev["events"][0]["detail"].as_str().unwrap();
    assert!(detail.starts_with(&format!("id={queued_id} trezor")), "{detail}");
    assert_eq!(events_of(&state, "tx.signed_trezor"), 0);
    let s = state.store_guard().unwrap();
    let st: String = s.conn().query_row("SELECT state FROM planned_txs WHERE id=?1", [queued_id], |r| r.get(0)).unwrap();
    assert_eq!(st, "awaiting_signature");
}

/// Crash-orphaned `building` rows are recovered to `queued` when the vault opens (a crash
/// between begin_build and record_psbt_built otherwise leaves them stuck forever), with an
/// `engine.recovered_building` audit event.
#[tokio::test]
async fn vault_open_recovers_stuck_building_rows() {
    let dir = tempfile::tempdir().unwrap();
    let vdir = dir.path().join("vaults");
    std::fs::create_dir_all(&vdir).unwrap();

    // Simulate the crashed process: a vault whose plan has a tx stuck in `building`.
    {
        let s = Store::open(&vdir.join("crashy.db"), "pw").unwrap();
        s.conn().execute("INSERT INTO plans (dial, status) VALUES (5, 'approved')", []).unwrap();
        s.conn().execute(
            "INSERT INTO planned_txs (plan_id, seq, spec, state) VALUES (1, 0, '{}', 'building')",
            [],
        ).unwrap();
    } // connection drops — the "crash"

    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(
        Network::Regtest,
        tok.clone(),
        server::ChainSettings::default(),
        vdir,
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");

    let r = client()
        .post(format!("{base}/api/vault/open"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"name":"crashy","password":"pw"}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);

    let s = state.store_guard().unwrap();
    let st: String = s.conn().query_row(
        "SELECT state FROM planned_txs WHERE plan_id=1", [], |r| r.get(0)).unwrap();
    assert_eq!(st, "queued", "building row recovered on vault open");
    let detail: String = s.conn().query_row(
        "SELECT detail FROM events WHERE kind='engine.recovered_building'", [], |r| r.get(0)).unwrap();
    assert!(detail.contains("ids=[1]"), "recovered ids logged: {detail}");
}

/// plan/reset reclaims the plan's destination-address handout: reset is only legal when
/// nothing is on-chain, so those addresses are provably unfunded — leaving the rows burned
/// their derivation indices (gap-limit hazard). The next plan reuses the same start index.
#[tokio::test]
async fn plan_reset_reclaims_destination_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()), // refused -> fee fallback
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    import_both_wallets(&base, &tok).await;
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('aa:0', 1, 'addr', 'wpkh', 500000, 10)",
            [],
        ).unwrap();
    }
    let gen = || async {
        client()
            .post(format!("{base}/api/plan/generate"))
            .header("x-longship-token", &tok)
            .json(&serde_json::json!({"dial":2,"fee_budget_sats":null}))
            .send().await.unwrap()
    };
    let idx_range = || {
        let s = state.store_guard().unwrap();
        s.conn().query_row(
            "SELECT COUNT(*), COALESCE(MIN(derivation_index),-1), COALESCE(MAX(derivation_index),-1) FROM addresses",
            [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))).unwrap()
    };

    assert_eq!(gen().await.status(), 200);
    let (count1, min1, _max1) = idx_range();
    assert!(count1 > 0, "first plan recorded a handout");
    assert_eq!(min1, 0, "first plan starts at derivation index 0");

    // Reset: the handout rows are deleted with the plan — the indices come back.
    let r = client().post(format!("{base}/api/plan/reset"))
        .header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["addresses_reclaimed"].as_i64().unwrap(), count1, "{v}");
    let (count_after_reset, _, _) = idx_range();
    assert_eq!(count_after_reset, 0, "the discarded plan's address rows are gone");

    // The next plan starts at the SAME index — no burned gap.
    assert_eq!(gen().await.status(), 200);
    let (count2, min2, _max2) = idx_range();
    assert!(count2 > 0);
    assert_eq!(min2, 0, "second plan reuses the reclaimed start index");
}

/// A latest plan with any non-confirmed tx blocks plan/generate (the scheduler only drives
/// the LATEST plan — a new one would silently strand the old plan's in-flight txs); reset
/// unblocks it. (The fully-confirmed-latest case staying ALLOWED is covered by
/// `plan_regeneration_never_reuses_addresses`.)
#[tokio::test]
async fn generate_blocks_while_latest_plan_is_active() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()), // refused -> fee fallback
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    import_both_wallets(&base, &tok).await;
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('aa:0', 1, 'addr', 'wpkh', 500000, 10)",
            [],
        ).unwrap();
    }
    let gen = || async {
        client()
            .post(format!("{base}/api/plan/generate"))
            .header("x-longship-token", &tok)
            .json(&serde_json::json!({"dial":2,"fee_budget_sats":null}))
            .send().await.unwrap()
    };

    assert_eq!(gen().await.status(), 200);
    let r = gen().await;
    assert_eq!(r.status(), 409, "queued txs on the latest plan block a new plan");
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().unwrap_or("").contains("still active"), "{body}");

    let r = client().post(format!("{base}/api/plan/reset"))
        .header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(gen().await.status(), 200, "reset unblocks generation");
}

/// D153 wiring: `/setup/status` carries the gap limit the plan's destination wallet needs,
/// as the engine answers it (the rule is tested there). 25 whole coins pay the destination
/// addresses 0 to 24: the number is 25. Without a plan there is no plan object to carry one.
#[tokio::test]
async fn setup_status_gives_the_gap_limit_the_plan_needs() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()), // refused -> fee fallback
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    import_both_wallets(&base, &tok).await;

    let before = api_get(&base, &tok, "setup/status").await;
    assert!(before["plan"].is_null(), "no plan, no number: {before}");

    for i in 0..25 {
        seed_utxo(&state, &format!("{i:02x}:0"), 700_000 + i * 1_000);
    }
    let r = client()
        .post(format!("{base}/api/plan/generate"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"dial": 2, "fee_budget_sats": null, "whole_coins": true}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);

    let after = api_get(&base, &tok, "setup/status").await;
    assert_eq!(after["plan"]["tx_count"], 25, "{after}");
    assert_eq!(after["plan"]["destination_gap_limit"], 25, "{after}");
}

/// Decision #13: `whole_coins: true` plans every coin as exactly ONE output at any dial —
/// including a 0.8 BTC coin that the split default fans out at dial 10 — and the shape is
/// persisted and reported: the generate response, `GET /plan`, `/plan/detail`, the notes,
/// `plan.generated`'s `shape=` and a `plan.whole_coins` event. The preview reports the same
/// shape with a `[1, 1]` range for every dial. Everything else is unchanged: one coin per tx
/// (each coin has its own address), a fresh address per output, the coin claimed, and a
/// positive fee. Default stays split.
#[tokio::test]
async fn plan_whole_coins_moves_each_coin_to_one_address() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()), // refused -> fee fallback
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 80_000_000); // 0.8 BTC: dial 10 splits it under the default
    seed_utxo(&state, "bb:0", 80_000_000); // an equal twin: whole outputs must still differ
    seed_utxo(&state, "cc:1", 700_000);
    let post = |path: &'static str, body: serde_json::Value| {
        let base = base.clone();
        let tok = tok.clone();
        async move {
            client().post(format!("{base}/api/{path}")).header("x-longship-token", &tok).json(&body).send().await.unwrap()
        }
    };
    let get = |path: &'static str| {
        let base = base.clone();
        let tok = tok.clone();
        async move {
            client().get(format!("{base}/api/{path}")).header("x-longship-token", &tok).send().await.unwrap().json::<serde_json::Value>().await.unwrap()
        }
    };

    // Preview: the whole shape is [1, 1] at every dial; the default is not.
    let pv = post("plan/preview", serde_json::json!({"dials": "all", "whole_coins": true})).await.json::<serde_json::Value>().await.unwrap();
    assert_eq!(pv["output_shape"], "whole", "{pv}");
    for d in pv["dials"].as_array().unwrap() {
        assert_eq!(d["outputs_per_tx_range"], serde_json::json!([1, 1]), "{d}");
        assert_eq!(d["total_outputs"], 3, "{d}");
    }
    let pv = post("plan/preview", serde_json::json!({"dials": "all"})).await.json::<serde_json::Value>().await.unwrap();
    assert_eq!(pv["output_shape"], "split", "{pv}");
    assert!(pv["dials"].as_array().unwrap().iter().any(|d| d["outputs_per_tx_range"][1].as_u64().unwrap() > 1), "{pv}");

    // Generate whole at dial 10.
    let r = post("plan/generate", serde_json::json!({"dial": 10, "fee_budget_sats": null, "whole_coins": true})).await;
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["output_shape"], "whole", "{v}");
    assert_eq!(v["tx_count"], 3, "{v}");
    let notes = v["privacy_notes"].as_str().unwrap();
    assert!(notes.contains("WHOLE COINS") && notes.contains("NOT decorrelated"), "{notes}");
    let plan = get("plan").await;
    assert_eq!(plan["output_shape"], "whole", "{plan}");
    let detail = get("plan/detail").await;
    assert_eq!(detail["output_shape"], "whole", "{detail}");
    let txs = detail["txs"].as_array().unwrap();
    assert_eq!(txs.len(), 3);
    let mut addrs = std::collections::HashSet::new();
    let mut amounts = std::collections::HashSet::new();
    for t in txs {
        let outs = t["outputs"].as_array().unwrap();
        assert_eq!(outs.len(), 1, "one output per coin: {t}");
        assert_eq!(t["inputs"].as_array().map_or(1, |i| i.len()), 1, "one coin per tx: {t}");
        assert!(addrs.insert(outs[0]["to_address"].as_str().unwrap().to_string()), "fresh address: {t}");
        assert!(amounts.insert(outs[0]["amount_sats"].as_u64().unwrap()), "equal twins never yield equal outputs: {t}");
    }
    {
        let s = state.store_guard().unwrap();
        let claimed: i64 = s.conn().query_row("SELECT count(*) FROM utxos WHERE spent_in_plan=1", [], |r| r.get(0)).unwrap();
        assert_eq!(claimed, 3, "every coin is claimed by the plan");
        let shape: String = s.conn().query_row("SELECT output_shape FROM plans ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
        assert_eq!(shape, "whole");
        let gen_detail: String = s.conn().query_row("SELECT detail FROM events WHERE kind='plan.generated' ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
        assert!(gen_detail.contains("shape=whole"), "{gen_detail}");
        let whole_events: i64 = s.conn().query_row("SELECT count(*) FROM events WHERE kind='plan.whole_coins'", [], |r| r.get(0)).unwrap();
        assert_eq!(whole_events, 1);
    }

    // Reset, generate the default at the same dial: the big coins split, the shape says so.
    let r = post("plan/reset", serde_json::json!({})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let r = post("plan/generate", serde_json::json!({"dial": 10, "fee_budget_sats": null})).await;
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["output_shape"], "split", "{v}");
    let detail = get("plan/detail").await;
    assert_eq!(detail["output_shape"], "split", "{detail}");
    assert!(detail["txs"].as_array().unwrap().iter().any(|t| t["outputs"].as_array().unwrap().len() > 1), "the default splits a 0.8 BTC coin at dial 10: {detail}");
    let s = state.store_guard().unwrap();
    let whole_events: i64 = s.conn().query_row("SELECT count(*) FROM events WHERE kind='plan.whole_coins'", [], |r| r.get(0)).unwrap();
    assert_eq!(whole_events, 1, "no whole-coins event for a split plan");
}

/// D68 (`decisions.md` #11): a zero-confirmation source coin is never planned. It is set
/// aside before the planner runs and reported everywhere the D65 skip is — the response's
/// `skipped_coins.unconfirmed` (not `skipped_dust`, which stays uneconomical-only), the
/// plan's kept notes, a `plan.unconfirmed_skipped` event — and left unclaimed, out of every
/// spec. A wallet whose every coin is unconfirmed is refused with that reason.
#[tokio::test]
async fn plan_skips_unconfirmed_utxos() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()), // refused -> fee fallback
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    import_both_wallets(&base, &tok).await;
    let gen = || async {
        client()
            .post(format!("{base}/api/plan/generate"))
            .header("x-longship-token", &tok)
            .json(&serde_json::json!({"dial":2,"fee_budget_sats":null}))
            .send().await.unwrap()
    };
    let insert = |outpoint: &str, sats: i64, confs: i64| {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES (?1, 1, 'addr-' || ?1, 'wpkh', ?2, ?3)",
            rusqlite::params![outpoint, sats, confs],
        ).unwrap();
    };

    // ONLY an unconfirmed coin: refused with the reason, never planned empty.
    insert("uu:0", 300_000, 0);
    let r = gen().await;
    assert_eq!(r.status(), 400, "an all-unconfirmed wallet is refused");
    let v: serde_json::Value = r.json().await.unwrap();
    assert!(v["error"].as_str().unwrap().contains("is confirmed yet"), "{v}");
    assert_eq!(count_rows(&state, "plans"), 0, "a refusal writes nothing");

    // A confirmed coin beside it: the plan moves the confirmed coin only.
    insert("aa:0", 500_000, 10);
    let r = gen().await;
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["tx_count"], 1, "{v}");
    assert!(v["skipped_dust"].as_array().map_or(true, |a| a.is_empty()), "skipped_dust stays uneconomical-only (omitted when empty): {v}");
    assert_eq!((v["skipped_coins"]["count"].as_u64(), v["skipped_coins"]["sats"].as_u64()), (Some(1), Some(300_000)), "{v}");
    assert_eq!(v["skipped_coins"]["unconfirmed"], serde_json::json!({"count": 1, "sats": 300_000, "outpoints": ["uu:0"]}), "{v}");
    assert_eq!(v["skipped_coins"]["uneconomical"]["count"], 0, "{v}");
    assert!(!v["privacy_notes"].as_str().unwrap().contains("unconfirmed"), "said once, as a note: {v}");
    let s = state.store_guard().unwrap();
    let claimed: i64 = s.conn().query_row(
        "SELECT spent_in_plan FROM utxos WHERE outpoint='uu:0'", [], |r| r.get(0)).unwrap();
    assert_eq!(claimed, 0, "the unconfirmed coin is not claimed by the plan");
    let specs: Vec<String> = s.conn().prepare("SELECT spec FROM planned_txs").unwrap()
        .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
    assert!(specs.iter().all(|sp| !sp.contains("uu:0")), "no planned tx spends the unconfirmed coin");
    let detail: String = s.conn().query_row(
        "SELECT detail FROM events WHERE kind='plan.unconfirmed_skipped'", [], |r| r.get(0)).unwrap();
    assert!(detail.contains("1 coin(s) (300000 sats)") && detail.contains("uu:0"), "{detail}");
    let dust_events: i64 = s.conn().query_row(
        "SELECT count(*) FROM events WHERE kind='plan.dust_skipped'", [], |r| r.get(0)).unwrap();
    assert_eq!(dust_events, 0, "not an uneconomical skip");
}

/// Dust griefing: a single UTXO too small to cover its own fee (anyone can send 600 sats to
/// a public old address) is excluded — named in `skipped_dust` — instead of failing the
/// whole plan. When EVERY coin is dust the planner's own error still surfaces.
#[tokio::test]
async fn plan_skips_dust_utxos() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()), // refused -> fee fallback
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    import_both_wallets(&base, &tok).await;
    let gen = || async {
        client()
            .post(format!("{base}/api/plan/generate"))
            .header("x-longship-token", &tok)
            .json(&serde_json::json!({"dial":2,"fee_budget_sats":null}))
            .send().await.unwrap()
    };

    // ONLY dust in the wallet: the DustUtxo error stands (nothing is silently planned).
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('dd:0', 1, 'dustaddr', 'wpkh', 600, 10)",
            [],
        ).unwrap();
    }
    assert_eq!(gen().await.status(), 400, "an all-dust wallet still errors");

    // Dust among normal coins: plan succeeds, the dust outpoint is named and left unclaimed.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('aa:0', 1, 'addr', 'wpkh', 500000, 10)",
            [],
        ).unwrap();
    }
    let r = gen().await;
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["skipped_dust"], serde_json::json!(["dd:0"]), "{v}");

    let s = state.store_guard().unwrap();
    let claimed: i64 = s.conn().query_row(
        "SELECT spent_in_plan FROM utxos WHERE outpoint='dd:0'", [], |r| r.get(0)).unwrap();
    assert_eq!(claimed, 0, "the skipped dust coin is not claimed by the plan");
    let specs: Vec<String> = s.conn().prepare("SELECT spec FROM planned_txs").unwrap()
        .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
    assert!(specs.iter().all(|sp| !sp.contains("dd:0")), "no planned tx spends the dust coin");
    let n: i64 = s.conn().query_row(
        "SELECT count(*) FROM events WHERE kind='plan.dust_skipped'", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 1, "dust exclusion is audited");
}

/// Erase honesty: a file that was deleted but could NOT be overwritten first is reported
/// under `deleted_without_overwrite` instead of being silently claimed as wiped.
#[cfg(unix)]
#[tokio::test]
async fn vault_erase_reports_unoverwritten_files() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let vdir = dir.path().join("vaults");
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(
        Network::Regtest,
        tok.clone(),
        server::ChainSettings::default(),
        vdir.clone(),
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");

    let strong = "correct horse battery staple fjord 9!";
    let r = client()
        .post(format!("{base}/api/vault/create"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"name":"honest","password":strong}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);

    // A read-only export: deletable (the dir is writable) but NOT overwritable.
    let exports = vdir.join("psbt-exports");
    std::fs::create_dir_all(&exports).unwrap();
    let ro = exports.join("leak.psbt");
    std::fs::write(&ro, b"cHNidP8-plaintext-linkage").unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o444)).unwrap();

    let r = client()
        .post(format!("{base}/api/vault/erase"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"name":"honest","confirm_name":"honest"}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["fully_overwritten"], false, "{v}");
    let listed: Vec<&str> = v["deleted_without_overwrite"].as_array().unwrap()
        .iter().filter_map(|p| p.as_str()).collect();
    assert!(listed.iter().any(|p| p.ends_with("leak.psbt")), "read-only export named: {listed:?}");
    assert!(!ro.exists(), "the file is still deleted");
}

/// A locked-boot rig with an app-managed vault dir (the shape `/vault/*` needs) and one
/// vault created — and therefore OPEN. Returns (base, tok, state, vault_dir, TempDir).
async fn start_vault_rig(name: &str) -> (String, String, Arc<AppState>, std::path::PathBuf, tempfile::TempDir) {
    // Refused electrum port → fee fallback, freshness unchecked.
    start_vault_rig_with(name, "tcp://127.0.0.1:1").await
}

/// [`start_vault_rig`] reading from `electrum_url` (a fake chain).
async fn start_vault_rig_with(name: &str, electrum_url: &str) -> (String, String, Arc<AppState>, std::path::PathBuf, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let vdir = dir.path().join("vaults");
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some(electrum_url.into()),
            tor_enabled: Some(false),
            ..Default::default()
        },
        vdir.clone(),
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    let (st, v) = api_post(&base, &tok, "vault/create",
        serde_json::json!({"name": name, "password": "correct horse battery staple fjord 9!"})).await;
    assert_eq!(st, 200, "{v}");
    (base, tok, state, vdir, dir)
}

/// D51 (post-remediation M6): `/vault/erase` was the one remaining path to audit F2's
/// "sent tx with zero record" — a typed-name erase of a vault with a broadcast in flight.
/// The route now inspects the OPEN target vault and refuses (409 naming the plan status,
/// in-flight counts, and the `force` way out) while its latest plan is not completed —
/// queued work, a live broadcast lease, or every tx confirmed but the chain verification
/// not done — and erases without force once the plan is completed.
#[tokio::test]
async fn vault_erase_refuses_while_a_migration_is_in_flight_unless_completed() {
    let (base, tok, state, vdir, _dir) = start_vault_rig("live").await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let erase = || api_post(&base, &tok, "vault/erase", serde_json::json!({"name": "live", "confirm_name": "live"}));
    let db = vdir.join("live.db");

    // Queued work → refused, naming the plan; nothing touched, vault still open.
    let (st, v) = erase().await;
    assert_eq!(st, 409, "{v}");
    let err = v["error"].as_str().unwrap();
    assert!(err.contains("plan #1") && err.contains("not yet confirmed") && err.contains("\"force\": true"), "{err}");
    assert!(db.exists() && vdir.join("live.db.salt").exists(), "nothing erased");
    assert_eq!(api_get(&base, &tok, "vault/status").await["unlocked"], true, "still open");

    // A live broadcast lease → refused, naming the in-flight broadcast.
    let id: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT id FROM planned_txs ORDER BY seq LIMIT 1", [], |r| r.get(0)).unwrap()
    };
    let (txid, _hex) = seed_signed_with_real_tx(&state, id, &"11".repeat(32));
    {
        let s = state.store_guard().unwrap();
        let e = server_engine(&s);
        let ident = e.tx_identity(id).unwrap();
        assert!(e.acquire_broadcast_lease(id, &ident, &s.vault_uuid().unwrap(), &txid).unwrap());
    }
    let (st, v) = erase().await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("1 broadcast(s) in flight"), "{v}");
    {
        let s = state.store_guard().unwrap();
        assert!(server_engine(&s).release_broadcast_lease(id).unwrap());
    }

    // Every tx confirmed but the plan NOT verified/completed (D43's "do not erase") → refused.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='confirmed'", []).unwrap();
    }
    let (st, v) = erase().await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("NOT been verified"), "{v}");
    assert!(db.exists());

    // Completed, but the last transactions one block deep → refused until they are six
    // deep (D117: one block counts as confirmed, an erase waits for the reorg watch).
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE plans SET status='completed'", []).unwrap();
        // Anchored, as the confirm pass records a real confirmation (the watch moves these).
        s.conn().execute("UPDATE planned_txs SET confirmations=1, txid=printf('%064x', id), confirmed_height=100, confirmed_block_hash='bb'", []).unwrap();
    }
    let (st, v) = erase().await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("less than 6 blocks deep"), "{v}");
    let setup = api_get(&base, &tok, "setup/status").await;
    assert!(setup["engine"]["settling"].as_i64().unwrap() > 0, "{setup}");
    assert!(db.exists());

    // Completed and six blocks deep → history; erases without force, locks, wipes.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET confirmations=6", []).unwrap();
    }
    let (st, v) = erase().await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["erased"], true);
    assert!(!db.exists() && !vdir.join("live.db.salt").exists(), "wiped");
    assert_eq!(api_get(&base, &tok, "vault/status").await["unlocked"], false);
}

/// D51: `force: true` (the UI's second, differently-worded confirmation) overrides the
/// guard on an in-flight vault; and a vault that is NOT open cannot be inspected at all
/// (encrypted; the route takes no passphrase by design), so it is refused without force —
/// the refusal says to open it first — and erased with it.
#[tokio::test]
async fn vault_erase_force_overrides_the_guard_and_a_closed_vault_needs_it() {
    let (base, tok, state, vdir, _dir) = start_vault_rig("forced").await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let (st, v) = api_post(&base, &tok, "vault/erase",
        serde_json::json!({"name": "forced", "confirm_name": "forced"})).await;
    assert_eq!(st, 409, "{v}");
    // The typed name still gates even with force.
    let (st, _) = api_post(&base, &tok, "vault/erase",
        serde_json::json!({"name": "forced", "confirm_name": "Forced", "force": true})).await;
    assert_eq!(st, 400);
    assert!(vdir.join("forced.db").exists());
    let (st, v) = api_post(&base, &tok, "vault/erase",
        serde_json::json!({"name": "forced", "confirm_name": "forced", "force": true})).await;
    assert_eq!(st, 200, "{v}");
    assert!(!vdir.join("forced.db").exists(), "forced erase wipes the in-flight vault");
    assert_eq!(api_get(&base, &tok, "vault/status").await["unlocked"], false);

    // A closed vault: created (open), then locked → cannot be inspected.
    let (st, v) = api_post(&base, &tok, "vault/create",
        serde_json::json!({"name": "closed", "password": "correct horse battery staple fjord 9!"})).await;
    assert_eq!(st, 200, "{v}");
    let (st, _) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(st, 200);
    let (st, v) = api_post(&base, &tok, "vault/erase",
        serde_json::json!({"name": "closed", "confirm_name": "closed"})).await;
    assert_eq!(st, 409, "{v}");
    let err = v["error"].as_str().unwrap();
    assert!(err.contains("not the open vault") && err.contains("\"force\": true"), "{err}");
    assert!(vdir.join("closed.db").exists());
    let (st, v) = api_post(&base, &tok, "vault/erase",
        serde_json::json!({"name": "closed", "confirm_name": "closed", "force": true})).await;
    assert_eq!(st, 200, "{v}");
    assert!(!vdir.join("closed.db").exists());
}

/// A vault whose `.salt` sidecar is missing (partial backup: only the .db was copied) gets
/// an actionable 409 naming the sidecar — not a generic 500 or a wrong-password 401.
#[tokio::test]
async fn vault_open_without_salt_sidecar_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let vdir = dir.path().join("vaults");
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(
        Network::Regtest,
        tok.clone(),
        server::ChainSettings::default(),
        vdir.clone(),
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");

    let strong = "correct horse battery staple fjord 9!";
    let r = client()
        .post(format!("{base}/api/vault/create"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"name":"halfbackup","password":strong}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let r = client()
        .post(format!("{base}/api/vault/lock"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);

    // The partial backup: the .db survives, the sidecar is gone.
    std::fs::remove_file(vdir.join("halfbackup.db.salt")).unwrap();

    let r = client()
        .post(format!("{base}/api/vault/open"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"name":"halfbackup","password":strong}))
        .send().await.unwrap();
    assert_eq!(r.status(), 409, "missing sidecar is a distinct, actionable error");
    let body: serde_json::Value = r.json().await.unwrap();
    let msg = body["error"].as_str().unwrap_or("");
    assert!(msg.contains("salt sidecar"), "{body}");
    assert!(msg.contains(".salt"), "{body}");
}

/// Every /api response carries `Cache-Control: no-store` — bodies hold xpubs, PSBTs, and
/// plan linkage; none of it may land in a browser or proxy cache. Auth rejections included.
#[tokio::test]
async fn api_responses_carry_no_store_cache_control() {
    let (base, tok, _dir) = start().await;
    let r = client()
        .get(format!("{base}/api/vault/status"))
        .header("x-longship-token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers().get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    // A 401 (outermost layer wraps the auth middleware) carries it too.
    let r = client().get(format!("{base}/api/txs")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(
        r.headers().get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

/// The import script_type contract: an explicit single type creates exactly ONE descriptor
/// (no more silent all-four imports), "all" keeps the multi-script safety net for the
/// SOURCE (four descriptors, so legacy/nested/taproot funds aren't invisible), and the
/// DESTINATION must pick exactly one type ("all" → 400 — outputs derive from one descriptor).
#[tokio::test]
async fn import_script_type_contract() {
    let (base, tok, _dir) = start().await;
    // Single explicit type → exactly one descriptor of that type.
    let r = client()
        .post(format!("{base}/api/wallets/old/import"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"xpub": TPUB_OLD, "script_type": "tr", "label": null}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["descriptors"], 1);
    let wallets: serde_json::Value = client()
        .get(format!("{base}/api/wallets"))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    let rows = wallets.as_array().unwrap();
    assert_eq!(rows.len(), 1, "one row only: {wallets}");
    assert_eq!(rows[0]["script_type"], "tr");
    assert!(rows[0]["descriptor"].as_str().unwrap().starts_with("tr("), "{wallets}");

    // "all" for the source → the four-type safety net.
    let (base, tok, _dir) = start().await;
    let r = client()
        .post(format!("{base}/api/wallets/old/import"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"xpub": TPUB_OLD, "script_type": "all", "label": null}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["descriptors"], 4);
    let wallets: serde_json::Value = client()
        .get(format!("{base}/api/wallets"))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    let types: Vec<&str> = wallets.as_array().unwrap().iter()
        .map(|w| w["script_type"].as_str().unwrap()).collect();
    assert_eq!(types, ["pkh", "sh-wpkh", "wpkh", "tr"], "{wallets}");

    // "all" for the destination → 400.
    let r = client()
        .post(format!("{base}/api/wallets/new/import"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"xpub": TPUB_NEW, "script_type": "all", "label": null}))
        .send().await.unwrap();
    assert_eq!(r.status(), 400);
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(
        body["error"].as_str().unwrap_or("").contains("single script type"),
        "{body}"
    );
}

/// Missing, empty, and unknown script_type are each a hard 400 for both roles — never a
/// silent default (four descriptors confused users; one could hide funds).
#[tokio::test]
async fn import_requires_script_type() {
    let (base, tok, _dir) = start().await;
    for (role, tpub) in [("old", TPUB_OLD), ("new", TPUB_NEW)] {
        for bad in [serde_json::Value::Null, serde_json::json!(""), serde_json::json!("  ")] {
            let r = client()
                .post(format!("{base}/api/wallets/{role}/import"))
                .header("x-longship-token", &tok)
                .json(&serde_json::json!({"xpub": tpub, "script_type": bad, "label": null}))
                .send().await.unwrap();
            assert_eq!(r.status(), 400, "{role}: missing/empty script_type must 400");
            let body: serde_json::Value = r.json().await.unwrap();
            assert!(
                body["error"].as_str().unwrap_or("").contains("script_type is required"),
                "{body}"
            );
        }
        // Unknown value → 400 too.
        let r = client()
            .post(format!("{base}/api/wallets/{role}/import"))
            .header("x-longship-token", &tok)
            .json(&serde_json::json!({"xpub": tpub, "script_type": "p2pkh", "label": null}))
            .send().await.unwrap();
        assert_eq!(r.status(), 400, "{role}: unknown script_type must 400");
    }
    // Nothing was persisted by any of the rejected imports.
    let wallets: serde_json::Value = client()
        .get(format!("{base}/api/wallets"))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(wallets.as_array().unwrap().len(), 0, "{wallets}");
}

/// Guards the fresh-vault pause-banner bug: a brand-new vault must report NOT paused on both
/// status endpoints — including when a pause from a previous vault's session is still set in
/// AppState (the flag is process-wide and used to leak across /vault/lock + /vault/create,
/// greeting a vault with no plan and no txs with "Engine paused").
#[tokio::test]
async fn fresh_vault_create_is_unpaused_even_after_prior_pause() {
    let dir = tempfile::tempdir().unwrap();
    let vdir = dir.path().join("vaults");
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(
        Network::Regtest,
        tok.clone(),
        server::ChainSettings::default(),
        vdir.clone(),
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    let get = |path: &str| {
        let base = base.clone();
        let tok = tok.clone();
        let path = path.to_string();
        async move {
            client()
                .get(format!("{base}{path}"))
                .header("x-longship-token", &tok)
                .send().await.unwrap()
                .json::<serde_json::Value>().await.unwrap()
        }
    };
    let post = |path: &str, body: serde_json::Value| {
        let base = base.clone();
        let tok = tok.clone();
        let path = path.to_string();
        async move {
            let r = client()
                .post(format!("{base}{path}"))
                .header("x-longship-token", &tok)
                .json(&body)
                .send().await.unwrap();
            assert_eq!(r.status(), 200, "POST {path}");
        }
    };
    let strong = "correct horse battery staple fjord 9!";

    // The reported repro: locked boot -> create the first vault -> must be unpaused.
    post("/api/vault/create", serde_json::json!({"name":"first","password":strong})).await;
    assert_eq!(get("/api/engine/status").await["paused"], false, "fresh vault: engine/status");
    assert_eq!(
        get("/api/setup/status").await["engine"]["paused"], false,
        "fresh vault: setup/status"
    );

    // The leak path: pause, lock, create a brand-new vault -> the stale pause must NOT
    // follow it (nothing exists in the new vault that a resume could broadcast).
    post("/api/engine/pause", serde_json::json!({})).await;
    assert_eq!(get("/api/engine/status").await["paused"], true, "pause took effect");
    post("/api/vault/lock", serde_json::json!({})).await;
    post("/api/vault/create", serde_json::json!({"name":"second","password":strong})).await;
    assert_eq!(
        get("/api/engine/status").await["paused"], false,
        "a previous session's pause must not leak into a freshly created vault"
    );
    assert_eq!(get("/api/setup/status").await["engine"]["paused"], false, "setup/status agrees");
}

/// Guards the CSS root cause of the same bug: `.banner { display:flex }` appears LATER in the
/// stylesheet than the `.hidden` hide-utility at equal specificity, so without `!important`
/// the flex rule out-cascades `display:none` and `classList.add("hidden")` is a visual no-op —
/// the "Engine paused" banner rendered on every fresh vault regardless of the paused flag
/// (verified in headless chromium: computed display was `flex` with the hidden class present).
#[tokio::test]
async fn spa_hide_utility_out_cascades_banner_display() {
    let (base, _tok, _dir) = start().await;
    let html = client().get(&base).send().await.unwrap().text().await.unwrap();
    assert!(
        html.contains(".hidden { display:none !important; }"),
        "the .hidden utility must carry !important so later same-specificity display rules \
         (e.g. `.banner {{ display:flex }}`) cannot re-show hidden elements"
    );
    assert!(
        html.contains(r#"class="banner paused hidden" id="paused-banner""#),
        "the paused banner must default to hidden in the static HTML"
    );
}

/// D26 sync-step enrichment: the UTXO listing carries the new per-coin fields — change flag,
/// on-chain confirmation height/time, address history count (nullable = unknown), and the
/// computed live-coins-per-address grouping — without disturbing the pre-existing shape.
#[tokio::test]
async fn utxo_listing_reports_enrichment_fields() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.db");
    let store = Store::open(&db, "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:60401".into()),
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')",
            [],
        ).unwrap();
        // Two live coins on ONE address (reuse), confirmed with real anchor data + history 4.
        for (op, sats) in [("aa:0", 70_000_000i64), ("bb:1", 1_340_000i64)] {
            s.conn().execute(
                "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations,
                                    is_change, confirmed_height, confirmed_at_ts, address_history_count)
                 VALUES (?1, 1, 'bcrt1qshared', 'wpkh', ?2, 3, 0, 100, 1755000000, 4)",
                rusqlite::params![op, sats],
            ).unwrap();
        }
        // A change coin, unconfirmed, history never fetched (NULL = unknown).
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations, is_change)
             VALUES ('cc:0', 1, 'bcrt1qsolo', 'wpkh', 9000, 0, 1)",
            [],
        ).unwrap();
    }
    let app = common::router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");

    let rows: Vec<serde_json::Value> = client()
        .get(format!("{base}/api/wallets/old/utxos"))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(rows.len(), 3);
    let by_op = |op: &str| rows.iter().find(|r| r["outpoint"] == op).unwrap();

    // Reused address: both coins report the shared grouping + persisted history/anchor data.
    for op in ["aa:0", "bb:1"] {
        let r = by_op(op);
        assert_eq!(r["coins_on_address"], 2, "{op}: two live coins share bcrt1qshared");
        assert_eq!(r["address_history_count"], 4, "{op}: persisted history count round-trips");
        assert_eq!(r["is_change"], false);
        assert_eq!(r["confirmed_height"], 100);
        assert_eq!(r["confirmed_at_ts"], 1_755_000_000i64, "on-chain time, not created_at");
        // Pre-existing shape is intact (the concurrent import-summary consumer relies on it).
        assert!(r["amount_sats"].is_u64() && r["address"].is_string() && r["planned"].is_boolean());
    }
    // Solo change coin: change label round-trips; unknowns are honest nulls, not zeros.
    let r = by_op("cc:0");
    assert_eq!(r["is_change"], true, "persisted change flag surfaces");
    assert_eq!(r["coins_on_address"], 1);
    assert!(r["address_history_count"].is_null(), "unfetched history is null (unknown)");
    assert!(r["confirmed_at_ts"].is_null() && r["confirmed_height"].is_null(), "unconfirmed → null");
}

// ---------- tools: xpub explorer (POST /api/tools/xpub-scan) ----------

/// Validation contract of the xpub explorer: every malformed input is a clear 400 BEFORE any
/// network I/O, so these run without electrs.
#[tokio::test]
async fn xpub_scan_validates_inputs() {
    let (base, tok, _dir) = start().await;
    let post = |body: serde_json::Value| {
        let url = format!("{base}/api/tools/xpub-scan");
        let tok = tok.clone();
        async move {
            client().post(url).header("x-longship-token", tok).json(&body).send().await.unwrap()
        }
    };

    // Invalid xpub → 400.
    let r = post(serde_json::json!({"xpub":"notakey","script_type":"wpkh"})).await;
    assert_eq!(r.status(), 400, "garbage xpub");

    // Wrong-network key (mainnet xpub on a regtest server) → 400, same as wallet import.
    let r = post(serde_json::json!({
        "xpub":"xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
        "script_type":"wpkh"})).await;
    assert_eq!(r.status(), 400, "mainnet xpub on regtest");

    // Private material → 400 (watch-only tool, everywhere).
    let r = post(serde_json::json!({
        "xpub":"xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu",
        "script_type":"wpkh"})).await;
    assert_eq!(r.status(), 400, "xprv refused");

    // Missing / empty / 'all' script type → 400 (the import forms' vocabulary, one type per run).
    for body in [
        serde_json::json!({"xpub": TPUB_OLD}),
        serde_json::json!({"xpub": TPUB_OLD, "script_type": ""}),
        serde_json::json!({"xpub": TPUB_OLD, "script_type": "all"}),
        serde_json::json!({"xpub": TPUB_OLD, "script_type": "p2wtf"}),
    ] {
        let r = post(body.clone()).await;
        assert_eq!(r.status(), 400, "script_type contract: {body}");
    }

    // Hardened custom sub-path → 400 with a plain-language explanation.
    let r = post(serde_json::json!({"xpub": TPUB_OLD, "script_type":"wpkh", "sub_path":"0'/1"})).await;
    assert_eq!(r.status(), 400);
    let e: serde_json::Value = r.json().await.unwrap();
    assert!(e["error"].as_str().unwrap().contains("hardened"), "{e}");
    let r = post(serde_json::json!({"xpub": TPUB_OLD, "script_type":"wpkh", "sub_path":"0h"})).await;
    assert_eq!(r.status(), 400);

    // Non-numeric sub-path → 400.
    let r = post(serde_json::json!({"xpub": TPUB_OLD, "script_type":"wpkh", "sub_path":"abc"})).await;
    assert_eq!(r.status(), 400);

    // Gap limit bounds: 0 and 201 → 400.
    for gap in [0, 201] {
        let r = post(serde_json::json!({"xpub": TPUB_OLD, "script_type":"wpkh", "gap_limit": gap})).await;
        assert_eq!(r.status(), 400, "gap_limit {gap}");
    }
}

/// Locked vault → the standard auth contract: no token 401, valid token but no open vault 409.
#[tokio::test]
async fn xpub_scan_requires_token_and_open_vault() {
    let dir = tempfile::tempdir().unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:60401".into()),
            tor_enabled: Some(false),
            ..Default::default()
        },
        dir.path().join("vaults"),
    ));
    let app = common::router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");

    let body = serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh"});
    // No token → 401 (middleware).
    let r = client().post(format!("{base}/api/tools/xpub-scan")).json(&body).send().await.unwrap();
    assert_eq!(r.status(), 401);
    // Valid token, vault locked → 409 "no vault open" (same as every data route).
    let r = client()
        .post(format!("{base}/api/tools/xpub-scan"))
        .header("x-longship-token", &tok)
        .json(&body)
        .send().await.unwrap();
    assert_eq!(r.status(), 409);
    let e: serde_json::Value = r.json().await.unwrap();
    assert!(e["error"].as_str().unwrap().contains("no vault open"), "{e}");
}

/// Happy path against the live regtest stack (electrs on :60401): derives real addresses and
/// returns per-address balances + usage. Gated like the other live-stack tests —
/// `LONGSHIP_REGTEST=1 cargo test -p server --test api xpub_scan_happy_path`.
#[tokio::test]
async fn xpub_scan_happy_path_returns_derived_addresses() {
    if std::env::var("LONGSHIP_REGTEST").ok().as_deref() != Some("1") {
        // Straight to fd 2 (not `eprintln!`) so libtest's capture cannot hide the skip (readiness H4).
        let _ = std::io::Write::write_all(&mut std::io::stderr(), b"SKIPPED xpub_scan_happy_path_returns_derived_addresses: set LONGSHIP_REGTEST=1 and bring up the regtest stack (docs/runbooks/regtest-e2e.md)\n");
        return;
    }
    let (base, tok, _dir) = start().await;
    let r = client()
        .post(format!("{base}/api/tools/xpub-scan"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh", "gap_limit": 20}))
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    let rows = v["addresses"].as_array().unwrap();

    // Both standard branches scanned, at least the gap-limit run per branch.
    assert_eq!(v["sub_paths"], serde_json::json!(["0", "1"]));
    assert!(rows.len() >= 40, "≥ 20 rows per branch, got {}", rows.len());
    assert_eq!(v["scanned"], rows.len());

    // The derived addresses are the SAME ones the wallet crate derives for this descriptor
    // (row 0 = receive index 0), and they are regtest native-segwit.
    let expect = wallet::derive_addresses(
        wallet::ScriptType::Wpkh, TPUB_NEW, Network::Regtest, &[0], 0, 1).unwrap();
    assert_eq!(rows[0]["path"], "0/0");
    assert_eq!(rows[0]["address"], expect[0].as_str());
    assert!(rows.iter().all(|r| r["address"].as_str().unwrap().starts_with("bcrt1q")));

    // Totals are consistent with the rows.
    let sum: i64 = rows.iter().map(|r| r["balance_sats"].as_i64().unwrap()).sum();
    assert_eq!(v["total_balance_sats"].as_i64().unwrap(), sum);
    let used = rows.iter().filter(|r| r["used"] == true).count();
    assert_eq!(v["used"].as_u64().unwrap() as usize, used);
    let funded = rows.iter().filter(|r| r["balance_sats"].as_i64().unwrap() != 0).count();
    assert_eq!(v["funded"].as_u64().unwrap() as usize, funded);

    // Restricting to one branch returns only that branch.
    let v: serde_json::Value = client()
        .post(format!("{base}/api/tools/xpub-scan"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh", "sub_path": "1", "gap_limit": 5}))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(v["sub_paths"], serde_json::json!(["1"]));
    assert!(v["addresses"].as_array().unwrap().iter().all(|r| r["path"].as_str().unwrap().starts_with("1/")));
}

// ---------- F1: one active wallet set per role; imports REPLACE ----------

async fn import(base: &str, tok: &str, role: &str, body: serde_json::Value) -> reqwest::Response {
    client()
        .post(format!("{base}/api/wallets/{role}/import"))
        .header("x-longship-token", tok)
        .json(&body)
        .send().await.unwrap()
}

fn seed_utxo(state: &Arc<AppState>, outpoint: &str, sats: i64) {
    let s = state.store_guard().unwrap();
    s.conn().execute(
        "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
         VALUES (?1, 1, 'addr-' || ?1, 'wpkh', ?2, 10)",
        rusqlite::params![outpoint, sats],
    ).unwrap();
}

/// A coin no block includes yet (D68: never planned).
fn seed_unconfirmed_utxo(state: &Arc<AppState>, outpoint: &str, sats: i64) {
    seed_utxo(state, outpoint, sats);
    state.store_guard().unwrap().conn()
        .execute("UPDATE utxos SET confirmations = 0 WHERE outpoint = ?1", [outpoint]).unwrap();
}

async fn generate(base: &str, tok: &str) -> reqwest::Response {
    client()
        .post(format!("{base}/api/plan/generate"))
        .header("x-longship-token", tok)
        .json(&serde_json::json!({"dial":2,"fee_budget_sats":null}))
        .send().await.unwrap()
}

/// THE F1 defect: import destination A, correct it to B — the plan must pay B, and the
/// address cursor must be recorded under the exact row the descriptor came from. Before
/// the fix both imports coexisted, planning read the OLDEST row (A) and recorded the
/// cursor under the NEWEST id (B): the "corrected" migration still paid A.
#[tokio::test]
async fn destination_reimport_replaces_wallet_and_plan_pays_the_replacement() {
    let (base, tok, state, _dir) = start_offline().await;
    // old + destination A, then the correction to B.
    let r = import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 200);
    let r = import(&base, &tok, "new", serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 200);
    let r = import(&base, &tok, "new", serde_json::json!({"xpub": TPUB_THIRD, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 200, "correcting the destination must be possible");
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["replaced"], 1, "the previous destination was superseded: {body}");

    // GET /wallets: exactly one ACTIVE destination — the correction; A is history.
    let wallets: serde_json::Value = client()
        .get(format!("{base}/api/wallets")).header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    let news: Vec<&serde_json::Value> = wallets.as_array().unwrap().iter()
        .filter(|w| w["role"] == "new").collect();
    assert_eq!(news.len(), 2, "history rows stay in the vault: {wallets}");
    let active: Vec<&&serde_json::Value> = news.iter().filter(|w| w["active"] == true).collect();
    assert_eq!(active.len(), 1, "exactly one active destination: {wallets}");
    assert!(active[0]["descriptor"].as_str().unwrap().contains(TPUB_THIRD));

    seed_utxo(&state, "aa:0", 500_000);
    let r = generate(&base, &tok).await;
    assert_eq!(r.status(), 200);

    // Every planned output pays an address derived from B — and NONE from A.
    let from_b = wallet::derive_addresses(
        wallet::ScriptType::Wpkh, TPUB_THIRD, Network::Regtest, &[0], 0, 40).unwrap();
    let from_a = wallet::derive_addresses(
        wallet::ScriptType::Wpkh, TPUB_NEW, Network::Regtest, &[0], 0, 40).unwrap();
    let s = state.store_guard().unwrap();
    let specs: Vec<String> = s.conn().prepare("SELECT spec FROM planned_txs").unwrap()
        .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
    let outputs: Vec<String> = specs.iter().flat_map(|sp| {
        serde_json::from_str::<serde_json::Value>(sp).unwrap()["outputs"]
            .as_array().cloned().unwrap_or_default().iter()
            .filter_map(|o| o["to_address"].as_str().map(String::from)).collect::<Vec<_>>()
    }).collect();
    assert!(!outputs.is_empty());
    for out in &outputs {
        assert!(from_b.contains(out), "output {out} not derived from the corrected xpub");
        assert!(!from_a.contains(out), "output {out} pays the SUPERSEDED destination — F1");
    }
    // Cursor and descriptor from the SAME row: every handout row hangs off the active id.
    let active_id: i64 = s.conn().query_row(
        "SELECT id FROM wallets WHERE role='new' AND active=1", [], |r| r.get(0)).unwrap();
    let (n, under_active): (i64, i64) = s.conn().query_row(
        "SELECT COUNT(*), COUNT(CASE WHEN wallet_id = ?1 THEN 1 END) FROM addresses",
        [active_id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert!(n > 0);
    assert_eq!(n, under_active, "cursor recorded under the same row the descriptor came from");
}

/// The §7 note 1 landmine: re-import the SAME destination xpub (adding the fingerprint),
/// after a confirmed plan — the cursor must survive the replace (re-anchored to the new
/// row), so the next generate continues above the old high-water instead of dying on the
/// addresses UNIQUE constraint as a raw 500 forever. Also: replacing with a DIFFERENT key
/// after a completed migration is refused with guidance.
#[tokio::test]
async fn same_destination_reimport_after_confirmed_plan_keeps_planning() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let high_water_before: i64 = {
        let s = state.store_guard().unwrap();
        // A COMPLETED migration (confirmed AND verified/completed — an unverified one is
        // still the active plan, D50).
        s.conn().execute("UPDATE planned_txs SET state='confirmed'", []).unwrap();
        s.conn().execute("UPDATE plans SET status='completed'", []).unwrap();
        s.conn().query_row("SELECT MAX(derivation_index) FROM addresses", [], |r| r.get(0)).unwrap()
    };

    // A DIFFERENT key cannot replace a destination a completed migration already paid.
    let r = import(&base, &tok, "new", serde_json::json!({"xpub": TPUB_THIRD, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 409, "different-key replace after a completed migration");
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().unwrap_or("").contains("completed migration"), "{body}");

    // The SAME key re-imported (e.g. to add the forgotten fingerprint) replaces cleanly…
    let r = import(&base, &tok, "new",
        serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh", "fingerprint": "976d1a60"})).await;
    assert_eq!(r.status(), 200, "same-key re-import must succeed");
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["replaced"], 1, "{body}");

    // …and the vault can still plan: the cursor moved WITH the wallet, so the new plan
    // draws strictly above the confirmed plan's indices (no UNIQUE 500, no reuse).
    seed_utxo(&state, "bb:1", 400_000);
    let r = generate(&base, &tok).await;
    assert_eq!(r.status(), 200, "the vault must keep planning after a same-key re-import: {}",
        r.text().await.unwrap_or_default());
    let s = state.store_guard().unwrap();
    let active_id: i64 = s.conn().query_row(
        "SELECT id FROM wallets WHERE role='new' AND active=1", [], |r| r.get(0)).unwrap();
    let (total, under_active, min_new): (i64, i64, i64) = s.conn().query_row(
        "SELECT COUNT(*), COUNT(CASE WHEN wallet_id = ?1 THEN 1 END),
                MIN(CASE WHEN derivation_index > ?2 THEN derivation_index END)
         FROM addresses",
        rusqlite::params![active_id, high_water_before], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    assert_eq!(total, under_active, "ALL cursor rows re-anchored onto the active row");
    assert_eq!(min_new, high_water_before + 1, "second plan resumed right above the high-water");
}

/// While a plan is ACTIVE, swapping either wallet to a different key is refused (the plan's
/// outputs/claims would silently dangle) — but a same-key destination re-import (fingerprint
/// fix) stays possible, and after a reset a source swap replaces the set and drops the
/// superseded wallet's now-meaningless coin rows.
#[tokio::test]
async fn wallet_swap_refused_while_plan_active_but_same_key_and_post_reset_allowed() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);

    // Different-key destination swap mid-plan → 409 naming the way out.
    let r = import(&base, &tok, "new", serde_json::json!({"xpub": TPUB_THIRD, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 409);
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().unwrap_or("").contains("reset the plan"), "{body}");

    // Different-key SOURCE swap mid-plan → 409 too (the plan claims its coins).
    let r = import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_THIRD, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 409);
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().unwrap_or("").contains("reset the plan"), "{body}");

    // Same-key destination re-import mid-plan (adds the fingerprint) → allowed; addresses
    // stay valid because the key — and so every address — is unchanged.
    let r = import(&base, &tok, "new",
        serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh", "fingerprint": "976d1a60"})).await;
    assert_eq!(r.status(), 200, "same-key fingerprint fix must work mid-plan");

    // After a reset, a different-key source import replaces the set and deletes the
    // superseded wallet's unclaimed coin rows (they'd otherwise be planned unspendably).
    let r = client().post(format!("{base}/api/plan/reset"))
        .header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let r = import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_THIRD, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 200, "source swap after reset");
    let s = state.store_guard().unwrap();
    let leftover: i64 = s.conn().query_row("SELECT COUNT(*) FROM utxos", [], |r| r.get(0)).unwrap();
    assert_eq!(leftover, 0, "the superseded source's coins are gone (re-sync scans the new one)");
    let active_old: Vec<String> = s.conn()
        .prepare("SELECT descriptor FROM wallets WHERE role='old' AND active=1").unwrap()
        .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
    assert_eq!(active_old.len(), 1);
    assert!(active_old[0].contains(TPUB_THIRD));
}

/// D50 (diff-review L9): a plan whose every tx is `confirmed` but which the scheduler has
/// not yet VERIFIED against the chain (status still `approved`) is still the active plan —
/// a new plan generated in that window would make it non-latest, its verification would
/// never run, and "completion is a verified claim" (D43) would silently not hold. The
/// generate gate names the wait; the destination stays un-replaceable; once the plan is
/// completed both are released.
#[tokio::test]
async fn fully_confirmed_but_unverified_plan_blocks_generate_until_completed() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='confirmed'", []).unwrap();
    }
    seed_utxo(&state, "bb:1", 400_000);
    let r = generate(&base, &tok).await;
    assert_eq!(r.status(), 409, "confirmed-but-unverified is still active");
    let body: serde_json::Value = r.json().await.unwrap();
    let err = body["error"].as_str().unwrap_or("");
    assert!(err.contains("not completed yet") && err.contains("verifies"), "{err}");
    let r = import(&base, &tok, "new", serde_json::json!({"xpub": TPUB_THIRD, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 409, "the destination it paid cannot be swapped before verification");
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE plans SET status='completed'", []).unwrap();
    }
    assert_eq!(generate(&base, &tok).await.status(), 200, "a completed plan is history");
}

/// D50 (diff-review L2): a key the Trezor itself attested as the SOURCE seed can never
/// be pasted as the destination — active or superseded. D34's active-only rule still
/// applies to PASTED superseded rows (an honest wrong-role correction).
#[tokio::test]
async fn device_attested_source_xpub_is_never_accepted_as_destination_even_after_replace() {
    let (base, tok, state, _dir) = start_offline().await;
    {
        // What a replaced device import leaves behind: an inactive, trezor-attested source row.
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO wallets (role, label, descriptor, script_type, source, active)
             VALUES ('old', NULL, ?1, 'wpkh', 'trezor-usb', 0)",
            [format!("wpkh([00000000/84h/1h/0h]{TPUB_THIRD}/<0;1>/*)")]).unwrap();
    }
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh"})).await.status(), 200);
    let r = import(&base, &tok, "new", serde_json::json!({"xpub": TPUB_THIRD, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 400, "the compromised seed's own key as destination");
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().unwrap_or("").contains("Trezor as the SOURCE"), "{body}");
    {
        // A pasted (not device-attested) superseded source row stays correctable.
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO wallets (role, label, descriptor, script_type, source, active)
             VALUES ('old', NULL, ?1, 'wpkh', 'xpub', 0)",
            [format!("wpkh({TPUB_NEW}/<0;1>/*)")]).unwrap();
    }
    assert_eq!(import(&base, &tok, "new", serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh"})).await.status(), 200);
}

/// Regtest e2e F5: `GET /plan` reported the OUTPUT sum as the input total and a flat
/// `total_fee_sats: 0`. It now resolves inputs against the claimed coin rows, like
/// `/plan/detail`, and agrees with the generate response.
#[tokio::test]
async fn get_plan_reports_input_and_fee_totals_from_the_claimed_coins() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    seed_utxo(&state, "bb:0", 400_000);
    let r = generate(&base, &tok).await;
    assert_eq!(r.status(), 200);
    let gen: serde_json::Value = r.json().await.unwrap();
    assert_eq!(gen["total_input_sats"], 900_000, "{gen}");
    let fee = gen["total_fee_sats"].as_u64().unwrap();
    assert!(fee > 0, "{gen}");
    let plan = api_get(&base, &tok, "plan").await;
    assert_eq!(plan["total_input_sats"], 900_000, "{plan}");
    assert_eq!(plan["total_fee_sats"], fee, "{plan}");
    let detail = api_get(&base, &tok, "plan/detail").await;
    assert_eq!(detail["total_fee_sats"], fee, "{detail}");
}

// ---------- N2: fresh-address guarantee checked against the CHAIN ----------

/// Minimal fake Electrum server: newline-delimited JSON-RPC over TCP, one thread per
/// connection. Answers ping, a no-estimate fee call, and scripthash balance/history —
/// scripthashes in `used` report one history entry (an address with on-chain history).
fn spawn_fake_electrum(used: std::collections::HashSet<String>) -> u16 {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { break };
            let used = used.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut conn = conn;
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let Ok(req) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                    let result = match req["method"].as_str().unwrap_or("") {
                        "server.version" => serde_json::json!(["fake-electrs 0.0", "1.4"]),
                        "blockchain.scripthash.get_balance" =>
                            serde_json::json!({"confirmed": 0, "unconfirmed": 0}),
                        "blockchain.scripthash.get_history" => {
                            if used.contains(req["params"][0].as_str().unwrap_or("")) {
                                serde_json::json!([{"height": 100, "tx_hash": "aa".repeat(32)}])
                            } else {
                                serde_json::json!([])
                            }
                        }
                        "blockchain.estimatefee" => serde_json::json!(-1.0), // no estimate
                        _ => serde_json::json!(null),                        // ping etc.
                    };
                    let resp = serde_json::json!({"jsonrpc": "2.0", "id": req["id"], "result": result});
                    if conn.write_all(format!("{resp}\n").as_bytes()).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// The Electrum protocol's script hash: sha256 of the scriptPubKey, byte-reversed, hex.
fn electrum_scripthash(addr: &str) -> String {
    use bdk_wallet::bitcoin::hashes::{sha256, Hash};
    use std::str::FromStr;
    let spk = bdk_wallet::bitcoin::Address::from_str(addr).unwrap()
        .assume_checked().script_pubkey();
    let mut h = sha256::Hash::hash(spk.as_bytes()).to_byte_array();
    h.reverse();
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// N2: an address inside the handout range that the CHAIN says has history (a previous
/// tranche through an erased vault, or the destination wallet in concurrent use) must be
/// skipped — the plan advances past it, records only fresh addresses, and says so.
#[tokio::test]
async fn plan_skips_destination_addresses_with_onchain_history() {
    // Destination receive addresses 0 and 2 already have history on the fake chain.
    let derived = wallet::derive_addresses(
        wallet::ScriptType::Wpkh, TPUB_NEW, Network::Regtest, &[0], 0, 20).unwrap();
    let used: std::collections::HashSet<String> =
        [electrum_scripthash(&derived[0]), electrum_scripthash(&derived[2])].into();
    let port = spawn_fake_electrum(used);

    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    let r = generate(&base, &tok).await;
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["address_freshness"], "checked", "{body}");
    assert_eq!(
        body["stale_addresses_skipped"],
        serde_json::json!([derived[0], derived[2]]),
        "both used addresses surfaced: {body}"
    );

    {
        let s = state.store_guard().unwrap();
        // No planned output pays a used address; the plan advanced past them.
        let specs: Vec<String> = s.conn().prepare("SELECT spec FROM planned_txs").unwrap()
            .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        let outputs: Vec<String> = specs.iter().flat_map(|sp| {
            serde_json::from_str::<serde_json::Value>(sp).unwrap()["outputs"]
                .as_array().cloned().unwrap_or_default().iter()
                .filter_map(|o| o["to_address"].as_str().map(String::from)).collect::<Vec<_>>()
        }).collect();
        assert!(!outputs.is_empty());
        assert!(!outputs.contains(&derived[0]) && !outputs.contains(&derived[2]),
            "a used destination address entered the plan: {outputs:?}");
        assert!(outputs.contains(&derived[1]), "the fresh index 1 is drawn normally");
        // The handout never records the used indices (0 and 2 stay skippable, never burned).
        let recorded: Vec<i64> = s.conn()
            .prepare("SELECT derivation_index FROM addresses ORDER BY derivation_index").unwrap()
            .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        assert!(!recorded.contains(&0) && !recorded.contains(&2), "{recorded:?}");
        assert!(recorded.contains(&1));
    } // guard dropped before the next HTTP request (single-threaded test runtime)
    // Loud audit trail.
    let ev: serde_json::Value = client()
        .get(format!("{base}/api/events?kind=plan.stale_addresses_skipped"))
        .header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(ev["events"].as_array().unwrap().len(), 1, "{ev}");
}

/// First-box-run follow-ups 04: what creating a plan had to say (its fee source and rate, the
/// coins it left out, the destination addresses it passed over, whether they were checked)
/// is on `GET /plan` in that session and after a restart.
#[tokio::test]
async fn get_plan_gives_the_plans_notes_back_after_a_restart() {
    let derived = wallet::derive_addresses(
        wallet::ScriptType::Wpkh, TPUB_NEW, Network::Regtest, &[0], 0, 20).unwrap();
    let electrum = format!("tcp://127.0.0.1:{}", spawn_fake_electrum([electrum_scripthash(&derived[0])].into()));
    let (base, tok, state, dir) = start_with_electrum(&electrum).await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    seed_utxo(&state, "bb:0", 2_000); // loses 27.5% to fees at 5 sat/vB
    seed_unconfirmed_utxo(&state, "uu:0", 300_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);

    let check = |p: &serde_json::Value| {
        assert_eq!(p["fee_source"], "fallback", "{p}");
        assert_eq!(p["fee_sat_per_vb"], 5.0, "{p}");
        assert!(p["fee_note"].as_str().is_some_and(|n| n.contains("estimate")), "why there was no live estimate: {p}");
        assert!(p["fee_warning"].is_null(), "{p}");
        assert_eq!(p["skipped_coins"], serde_json::json!({
            "count": 2, "sats": 302_000,
            "uneconomical": {"count": 1, "sats": 2_000, "outpoints": ["bb:0"]},
            "unconfirmed": {"count": 1, "sats": 300_000, "outpoints": ["uu:0"]},
        }), "{p}");
        assert_eq!(p["skipped_dust"], serde_json::json!(["bb:0"]), "{p}");
        assert_eq!(p["stale_addresses_skipped"], serde_json::json!([derived[0]]), "{p}");
        assert_eq!(p["address_freshness"], "checked", "{p}");
    };
    check(&api_get(&base, &tok, "plan").await);

    state.lock();
    let (base, tok, _state) = serve_vault(dir.path(), &electrum).await;
    check(&api_get(&base, &tok, "plan").await);
}

/// The Redraw route hands the engine the new plan's notes, and `GET /plan` answers them.
#[tokio::test]
async fn get_plan_gives_the_notes_of_a_redrawn_plan() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);

    let (st, v) = api_post(&base, &tok, "plan/regenerate", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let p = api_get(&base, &tok, "plan").await;
    assert_eq!(p["plan_id"], v["plan_id"], "{p}");
    assert_eq!((p["fee_source"].as_str(), p["address_freshness"].as_str()), (Some("fallback"), Some("unchecked")), "{p}");
}

/// A plan as a vault made it before plan notes were kept (v17): its privacy notes, no plan
/// notes. By SQL: no code writes a plan without its plan notes any more.
fn insert_plan_without_plan_notes(state: &Arc<AppState>) {
    state.store_guard().unwrap().conn().execute(
        "INSERT INTO plans (dial, privacy_score, notes, status) VALUES (5, 0.5, 'One source coin per transaction.', 'approved')", [],
    ).unwrap();
}

/// A plan made before the notes were kept (v17) answers as it did then.
#[tokio::test]
async fn get_plan_says_unknown_for_a_plan_without_notes() {
    let (base, tok, state, _dir) = start_offline().await;
    insert_plan_without_plan_notes(&state);
    let p = api_get(&base, &tok, "plan").await;
    assert_eq!(p["privacy_notes"], "One source coin per transaction. (progress: 0/0 confirmed)", "its privacy notes are not plan notes: {p}");
    assert_eq!((p["fee_source"].as_str(), p["fee_sat_per_vb"].as_f64()), (Some("unknown"), Some(0.0)), "{p}");
    assert_eq!(p["address_freshness"], "unknown", "{p}");
    for absent in ["fee_note", "fee_warning", "skipped_coins", "skipped_dust", "stale_addresses_skipped"] {
        assert!(p[absent].is_null(), "{absent}: {p}");
    }
}

// ---------- N5: reset must not erase a broadcast transaction that can still win ----------

/// Build a minimal real transaction: `inputs` as (txid, vout), `outputs` as (address, sats).
/// Returns (txid, raw hex).
fn make_raw_tx(inputs: &[(&str, u32)], outputs: &[(String, u64)]) -> (String, String) {
    use bdk_wallet::bitcoin::{
        absolute, transaction, Address, Amount, OutPoint, ScriptBuf, Sequence, Transaction,
        TxIn, TxOut, Witness,
    };
    use std::str::FromStr;
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: inputs.iter().map(|(txid, vout)| TxIn {
            previous_output: OutPoint::new(txid.parse().unwrap(), *vout),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::default(),
        }).collect(),
        output: outputs.iter().map(|(addr, sats)| TxOut {
            value: Amount::from_sat(*sats),
            script_pubkey: Address::from_str(addr).unwrap().assume_checked().script_pubkey(),
        }).collect(),
    };
    (
        tx.compute_txid().to_string(),
        bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx),
    )
}

/// N5 regression, offline half: a CONFLICTED tx blocks `/plan/reset` outright — without
/// the acknowledgment it is refused with the honest wait-vs-release guidance, and WITH the
/// acknowledgment it still fails CLOSED when the chain cannot prove the competitor
/// confirmed. Nothing is deleted either way, and the conflicted tx is not retryable (the
/// old retry → queued → reset two-step would reopen the same erase-the-winner hole).
#[tokio::test]
async fn reset_refuses_live_conflicts_and_fails_closed_without_chain_proof() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);

    let tx_id: i64 = {
        let s = state.store_guard().unwrap();
        let id: i64 = s.conn().query_row(
            "SELECT id FROM planned_txs ORDER BY seq LIMIT 1", [], |r| r.get(0)).unwrap();
        s.conn().execute(
            "UPDATE planned_txs SET state='conflicted', txid=?1 WHERE id=?2",
            rusqlite::params!["ab".repeat(32), id]).unwrap();
        s.conn().execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', 'beef')",
            [id]).unwrap();
        id
    };
    let census = || {
        let s = state.store_guard().unwrap();
        s.conn().query_row(
            "SELECT (SELECT count(*) FROM planned_txs),
                    (SELECT count(*) FROM psbts WHERE kind='signed'),
                    (SELECT count(*) FROM addresses)",
            [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))).unwrap()
    };
    let before = census();
    assert!(before.0 > 0 && before.1 == 1 && before.2 > 0);

    // 1. Plain reset → refused, names both honest options.
    let r = client().post(format!("{base}/api/plan/reset"))
        .header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 409);
    let body: serde_json::Value = r.json().await.unwrap();
    let msg = body["error"].as_str().unwrap_or("");
    assert!(msg.contains("can still confirm"), "{msg}");
    assert!(msg.contains("acknowledge_dead_conflicts"), "{msg}");

    // 2. Acknowledged, but the chain is unreachable → fail CLOSED, never delete on faith.
    let r = client().post(format!("{base}/api/plan/reset"))
        .header("x-longship-token", &tok)
        .json(&serde_json::json!({"acknowledge_dead_conflicts": true}))
        .send().await.unwrap();
    assert_eq!(r.status(), 409, "no chain proof = no release");
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().unwrap_or("").contains("refusing to release"), "{body}");

    // 3. Nothing was touched by either refusal.
    assert_eq!(census(), before, "refused resets must not mutate anything");

    // 4. And the conflicted tx is not retryable.
    let r = client().post(format!("{base}/api/txs/{tx_id}/retry"))
        .header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 409, "conflicted is not an exit-worthy state for retry");
    {
        let s = state.store_guard().unwrap();
        let st: String = s.conn().query_row(
            "SELECT state FROM planned_txs WHERE id=?1", [tx_id], |r| r.get(0)).unwrap();
        assert_eq!(st, "conflicted");
    }
}

/// N5 regression, chain half: the acknowledged release is refused while the competing
/// spend is UNCONFIRMED (our tx can still win), succeeds once the competitor has >= 1
/// conf, archives the released tx's signed raw hex + txid in a permanent
/// `tx.conflict_released` event, KEEPS its destination-address rows (a reorg
/// surprise-confirm must land on tracked, never-rehanded addresses — across later resets
/// too), deletes the provably-spent input row, and unblocks plan generation.
#[tokio::test]
async fn reset_release_verifies_foreign_confirm_archives_hex_and_keeps_addresses() {
    // A header-serving fake (R2): the release proof verifies the competitor's inclusion
    // by merkle branch against the verified header chain, so a bare history height is
    // no longer enough for the "confirmed" step below.
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);

    // The plan's first tx: rewrite history as if it was broadcast and then double-spent.
    // Our raw tx pays the plan's REAL spec outputs so the address-keep check is honest.
    let (tx_id, spec_outputs): (i64, Vec<(String, u64)>) = {
        let s = state.store_guard().unwrap();
        let (id, spec): (i64, String) = s.conn().query_row(
            "SELECT id, spec FROM planned_txs ORDER BY seq LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        let v: serde_json::Value = serde_json::from_str(&spec).unwrap();
        let outs = v["outputs"].as_array().unwrap().iter().map(|o| (
            o["to_address"].as_str().unwrap().to_string(),
            o["amount_sats"].as_u64().unwrap(),
        )).collect();
        (id, outs)
    };

    // The little chain: funding tx F pays the source address; our tx A and the foreign
    // competitor X both spend F:0.
    let src = wallet::derive_addresses(
        wallet::ScriptType::Wpkh, TPUB_OLD, Network::Regtest, &[0], 0, 2).unwrap();
    let dummy_prev = "11".repeat(32);
    let (f_txid, f_hex) = make_raw_tx(&[(dummy_prev.as_str(), 0)], &[(src[0].clone(), 500_000)]);
    let (a_txid, a_hex) = make_raw_tx(
        &[(f_txid.as_str(), 0)],
        &spec_outputs.iter().map(|(a, s)| (a.clone(), *s)).collect::<Vec<_>>(),
    );
    let (x_txid, x_hex) = make_raw_tx(&[(f_txid.as_str(), 0)], &[(src[1].clone(), 490_000)]);
    // F mined; A and X both in the MEMPOOL (race live). Histories, headers and merkle
    // proofs are all derived from the chain.
    {
        let mut c = chain.lock().unwrap();
        c.add_tx(&f_hex);
        c.mine(Some(&f_txid));
        c.add_tx(&a_hex);
        c.add_tx(&x_hex);
    }

    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "UPDATE planned_txs SET state='conflicted', txid=?1 WHERE id=?2",
            rusqlite::params![a_txid, tx_id]).unwrap();
        s.conn().execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', ?2)",
            rusqlite::params![tx_id, a_hex]).unwrap();
    }

    // Race live → the acknowledged release is REFUSED with proof-based reasoning.
    let ack_reset = || async {
        client().post(format!("{base}/api/plan/reset"))
            .header("x-longship-token", &tok)
            .json(&serde_json::json!({"acknowledge_dead_conflicts": true}))
            .send().await.unwrap()
    };
    let r = ack_reset().await;
    assert_eq!(r.status(), 409, "unconfirmed competitor: our tx can still win");
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().unwrap_or("").contains("can still confirm"), "{body}");

    // The competitor confirms — a real block, proven by merkle branch against the verified
    // header at depth (R2) → the release is now provable and proceeds.
    let x_height = chain.lock().unwrap().mine(Some(&x_txid));
    let r = ack_reset().await;
    let status = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["released"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["released"][0]["txid"], serde_json::json!(a_txid), "{v}");
    assert_eq!(v["released"][0]["foreign_txid"], serde_json::json!(x_txid), "{v}");
    assert_eq!(v["released"][0]["foreign_height"], serde_json::json!(x_height), "{v}");
    let kept = v["addresses_kept"].as_u64().unwrap();
    assert_eq!(kept as usize, spec_outputs.len(), "every released output stays tracked: {v}");

    {
        let s = state.store_guard().unwrap();
        // The signed raw hex survives the reset, archived in a permanent event.
        let detail: String = s.conn().query_row(
            "SELECT detail FROM events WHERE kind='tx.conflict_released'", [], |r| r.get(0)).unwrap();
        let d: serde_json::Value = serde_json::from_str(&detail).unwrap();
        assert_eq!(d["raw_hex"], serde_json::json!(a_hex), "the broadcast artifact is recoverable");
        assert_eq!(d["txid"], serde_json::json!(a_txid));
        assert_eq!(d["foreign_txid"], serde_json::json!(x_txid));
        // The released tx's destination rows are KEPT; the plan is gone; the provably
        // spent input row is deleted so it can never be planned again.
        for (addr, _) in &spec_outputs {
            let n: i64 = s.conn().query_row(
                "SELECT count(*) FROM addresses WHERE address=?1", [addr], |r| r.get(0)).unwrap();
            assert_eq!(n, 1, "released output {addr} must stay tracked");
        }
        let plans: i64 = s.conn().query_row("SELECT count(*) FROM plans", [], |r| r.get(0)).unwrap();
        assert_eq!(plans, 0);
        let utxo: i64 = s.conn().query_row(
            "SELECT count(*) FROM utxos WHERE outpoint='aa:0'", [], |r| r.get(0)).unwrap();
        assert_eq!(utxo, 0, "the double-spent coin is gone, not re-plannable");
    }

    // Generation is unblocked, and the next plan starts ABOVE the kept indices — the
    // released tx's addresses are never re-handed.
    let kept_max: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row(
            "SELECT MAX(derivation_index) FROM addresses", [], |r| r.get(0)).unwrap()
    };
    seed_utxo(&state, "bb:1", 400_000);
    assert_eq!(generate(&base, &tok).await.status(), 200, "release unblocks planning");
    {
        let s = state.store_guard().unwrap();
        // Every kept row still has its own index, and every NEW row sits strictly above.
        let below_or_at: i64 = s.conn().query_row(
            "SELECT count(*) FROM addresses WHERE derivation_index <= ?1",
            [kept_max], |r| r.get(0)).unwrap();
        let total: i64 = s.conn().query_row(
            "SELECT count(*) FROM addresses", [], |r| r.get(0)).unwrap();
        assert_eq!(below_or_at as usize, spec_outputs.len(),
            "at/below the kept high-water there are ONLY the kept rows");
        assert!(total > below_or_at, "the new plan drew fresh rows above the kept indices");
    }

    // And a LATER reset (no conflicts this time) still keeps the archived addresses:
    // the protection is durable, derived from the permanent release events.
    let r = client().post(format!("{base}/api/plan/reset"))
        .header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200);
    {
        let s = state.store_guard().unwrap();
        for (addr, _) in &spec_outputs {
            let n: i64 = s.conn().query_row(
                "SELECT count(*) FROM addresses WHERE address=?1", [addr], |r| r.get(0)).unwrap();
            assert_eq!(n, 1, "released output {addr} survives later resets too");
        }
    }
}

/// Audit §7 note 3: the reclaim no longer assumes the plan's first drawn address appears
/// in an output. Simulate a dust-folded FIRST draw (the lowest handout index missing from
/// every spec output): the old min-matched-index sweep stranded that row forever; the new
/// derivation (rows above the surviving plans' high-water) reclaims it with the rest.
#[tokio::test]
async fn reset_reclaims_folded_first_draw_not_just_output_matched_rows() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);

    // Rewrite the plan's specs as if the LOWEST drawn index was folded away: drop that
    // address from every output list (its row stays recorded — exactly note 3's shape).
    {
        let s = state.store_guard().unwrap();
        let lowest: String = s.conn().query_row(
            "SELECT address FROM addresses ORDER BY derivation_index ASC LIMIT 1",
            [], |r| r.get(0)).unwrap();
        let rows: Vec<(i64, String)> = s.conn().prepare("SELECT id, spec FROM planned_txs").unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
            .filter_map(|r| r.ok()).collect();
        for (id, spec) in rows {
            let mut v: serde_json::Value = serde_json::from_str(&spec).unwrap();
            let outs = v["outputs"].as_array().cloned().unwrap_or_default();
            let filtered: Vec<serde_json::Value> = outs.into_iter()
                .filter(|o| o["to_address"].as_str() != Some(lowest.as_str())).collect();
            v["outputs"] = serde_json::json!(filtered);
            s.conn().execute("UPDATE planned_txs SET spec=?1 WHERE id=?2",
                rusqlite::params![v.to_string(), id]).unwrap();
        }
    }

    let r = client().post(format!("{base}/api/plan/reset"))
        .header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200);
    {
        let s = state.store_guard().unwrap();
        let left: i64 = s.conn().query_row(
            "SELECT count(*) FROM addresses", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0, "no stranded handout rows — including the folded first draw");
    }
}

// ---------- N5 live verification (gated: LONGSHIP_REGTEST=1 + the local regtest stack) ----------

/// Shell out to bitcoin-cli against the regtest miner wallet (docs/runbooks/regtest-e2e.md).
/// Sync the source wallet until `n` coins are visible AND confirmed. D68: a coin electrs
/// still reports from the mempool carries `confirmations = 0` and is never planned, so the
/// old "visible" wait raced the block index and could hand `plan/generate` an unconfirmed
/// coin (the reorg gate 400ed exactly that way on 2026-09-01).
async fn sync_until_confirmed(base: &str, tok: &str, n: usize) {
    for _ in 0..60 {
        let (st, v) = api_post(base, tok, "wallets/old/sync", serde_json::json!({})).await;
        assert_eq!(st, 200, "{v}");
        let coins = api_get(base, tok, "wallets/old/utxos").await;
        let confirmed = coins.as_array()
            .map(|a| a.iter().filter(|u| u["confirmations"].as_u64().unwrap_or(0) >= 1).count())
            .unwrap_or(0);
        if confirmed >= n { return; }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    panic!("electrs did not index {n} confirmed funding output(s) in time");
}

fn regtest_cli(args: &[&str]) -> String {
    let bin = ["/opt/homebrew/bin/bitcoin-cli", "/usr/local/opt/bitcoin/bin/bitcoin-cli"]
        .iter()
        .find(|p| std::path::Path::new(p).exists())
        .map(|s| s.to_string())
        .unwrap_or_else(|| "bitcoin-cli".into());
    let datadir = format!("{}/.bitcoin-regtest", std::env::var("HOME").unwrap());
    let out = std::process::Command::new(bin)
        .arg("-regtest")
        .arg(format!("-datadir={datadir}"))
        .arg("-rpcwallet=miner")
        .args(args)
        .output()
        .expect("run bitcoin-cli");
    assert!(out.status.success(), "bitcoin-cli {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Poll electrs until `txid` shows up in `script`'s history (optionally confirmed) —
/// electrs indexes new blocks/mempool with a small lag.
async fn wait_for_spender(
    url: &str,
    script: bdk_wallet::bitcoin::ScriptBuf,
    txid: &str,
    want_confirmed: bool,
) {
    for _ in 0..120 {
        let (u, s, t) = (url.to_string(), script.clone(), txid.to_string());
        let found = tokio::task::spawn_blocking(move || {
            let svc = chain::ChainService::new(chain::ChainBackend::regtest(&u), Network::Regtest).ok()?;
            let h = svc.script_history(&s).ok()?;
            Some(h.iter().any(|(id, ht)| *id == t && (!want_confirmed || *ht > 0)))
        })
        .await
        .unwrap();
        if found == Some(true) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("timed out waiting for {txid} in electrs history (confirmed={want_confirmed})");
}

fn btc(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}

/// N5 release path against a REAL double-spend on the live regtest stack: fund a coin,
/// craft OUR tx A spending it to the plan's actual output addresses (never sent — exactly
/// the erased-winner artifact), then sign and SEND competitor X. While X is in the mempool
/// the acknowledged release refuses (ours could still win); after X confirms, the release
/// verifies it via real electrs, archives A's raw hex, and keeps A's destination rows.
#[tokio::test]
async fn live_regtest_release_after_real_double_spend() {
    if std::env::var("LONGSHIP_REGTEST").ok().as_deref() != Some("1") {
        // Straight to fd 2 (not `eprintln!`) so libtest's capture cannot hide the skip (readiness H4).
        let _ = std::io::Write::write_all(&mut std::io::stderr(), b"SKIPPED live_regtest_release_after_real_double_spend: set LONGSHIP_REGTEST=1 and bring up the regtest stack (docs/runbooks/regtest-e2e.md)\n");
        return;
    }
    use std::str::FromStr;
    let url = "tcp://127.0.0.1:60401";
    let (base, tok, state, _dir) = start_with_electrum(url).await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    let r = generate(&base, &tok).await;
    let status = r.status();
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(status, 200, "{body}");

    let (tx_id, spec_outputs): (i64, Vec<(String, u64)>) = {
        let s = state.store_guard().unwrap();
        let (id, spec): (i64, String) = s.conn().query_row(
            "SELECT id, spec FROM planned_txs ORDER BY seq LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        let v: serde_json::Value = serde_json::from_str(&spec).unwrap();
        let outs = v["outputs"].as_array().unwrap().iter().map(|o| (
            o["to_address"].as_str().unwrap().to_string(),
            o["amount_sats"].as_u64().unwrap(),
        )).collect();
        (id, outs)
    };

    // Real chain: fund a miner-owned coin, confirm it.
    let p_addr = regtest_cli(&["getnewaddress"]);
    let f_txid = regtest_cli(&["sendtoaddress", &p_addr, "0.01"]);
    let mine_to = regtest_cli(&["getnewaddress"]);
    regtest_cli(&["generatetoaddress", "1", &mine_to]);
    // No -txindex on the dev node: fetch the wallet tx and decode it.
    let g: serde_json::Value =
        serde_json::from_str(&regtest_cli(&["gettransaction", &f_txid])).unwrap();
    let f: serde_json::Value = serde_json::from_str(
        &regtest_cli(&["decoderawtransaction", g["hex"].as_str().unwrap()])).unwrap();
    let vout = f["vout"].as_array().unwrap().iter()
        .find(|o| o["scriptPubKey"]["address"].as_str() == Some(p_addr.as_str()))
        .expect("funded output")["n"].as_u64().unwrap();
    let inputs_json = format!(r#"[{{"txid":"{f_txid}","vout":{vout}}}]"#);

    // OUR tx A: pays the plan's REAL spec outputs. Never signed, never sent — the release
    // check reads only its prevouts, and this is precisely the "erased winner" artifact.
    let mut outs = serde_json::Map::new();
    for (addr, sats) in &spec_outputs {
        outs.insert(addr.clone(), serde_json::json!(btc(*sats)));
    }
    let a_hex = regtest_cli(&["createrawtransaction", &inputs_json,
        &serde_json::Value::Object(outs).to_string()]);
    let a: serde_json::Value =
        serde_json::from_str(&regtest_cli(&["decoderawtransaction", &a_hex])).unwrap();
    let a_txid = a["txid"].as_str().unwrap().to_string();

    // Competitor X: spends the SAME coin back to the miner — signed and SENT for real.
    let x_dest = regtest_cli(&["getnewaddress"]);
    let x_raw = regtest_cli(&["createrawtransaction", &inputs_json,
        &format!(r#"{{"{x_dest}":0.00950000}}"#)]);
    let signed: serde_json::Value =
        serde_json::from_str(&regtest_cli(&["signrawtransactionwithwallet", &x_raw])).unwrap();
    assert_eq!(signed["complete"], serde_json::json!(true), "{signed}");
    let x_txid = regtest_cli(&["sendrawtransaction", signed["hex"].as_str().unwrap()]);

    // The vault's view: A was broadcast and flagged conflicted.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "UPDATE planned_txs SET state='conflicted', txid=?1 WHERE id=?2",
            rusqlite::params![a_txid, tx_id]).unwrap();
        s.conn().execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', ?2)",
            rusqlite::params![tx_id, a_hex]).unwrap();
    }

    let p_script = bdk_wallet::bitcoin::Address::from_str(&p_addr).unwrap()
        .assume_checked().script_pubkey();
    let ack_reset = || async {
        client().post(format!("{base}/api/plan/reset"))
            .header("x-longship-token", &tok)
            .json(&serde_json::json!({"acknowledge_dead_conflicts": true}))
            .send().await.unwrap()
    };

    // Phase 1: X in the MEMPOOL only → release refused, race still live.
    wait_for_spender(url, p_script.clone(), &x_txid, false).await;
    let r = ack_reset().await;
    assert_eq!(r.status(), 409, "mempool competitor: ours can still win");
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().unwrap_or("").contains("can still confirm"), "{body}");

    // Phase 2: X confirms for real → provably dead → release proceeds.
    regtest_cli(&["generatetoaddress", "1", &mine_to]);
    wait_for_spender(url, p_script, &x_txid, true).await;
    let r = ack_reset().await;
    let status = r.status();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["released"][0]["txid"], serde_json::json!(a_txid), "{v}");
    assert_eq!(v["released"][0]["foreign_txid"], serde_json::json!(x_txid), "{v}");

    {
        let s = state.store_guard().unwrap();
        let detail: String = s.conn().query_row(
            "SELECT detail FROM events WHERE kind='tx.conflict_released'", [], |r| r.get(0)).unwrap();
        let d: serde_json::Value = serde_json::from_str(&detail).unwrap();
        assert_eq!(d["raw_hex"], serde_json::json!(a_hex));
        for (addr, _) in &spec_outputs {
            let n: i64 = s.conn().query_row(
                "SELECT count(*) FROM addresses WHERE address=?1", [addr], |r| r.get(0)).unwrap();
            assert_eq!(n, 1, "released output {addr} stays tracked");
        }
        let plans: i64 = s.conn().query_row("SELECT count(*) FROM plans", [], |r| r.get(0)).unwrap();
        assert_eq!(plans, 0, "plan gone; generation unblocked");
    }
    eprintln!("live release verified: our={a_txid} foreign={x_txid}");
}

// ---------- audit N3 / F2 / F3 / §7 notes 11+23: leases, identity, TOCTOU, completion ----------

type SharedTxs = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>;
type SharedHistory =
    std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<(String, i32)>>>>;
type SharedSent = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

/// Fake Electrum with a mempool: `transaction.get` from `txs` (unknown = protocol error),
/// `transaction.broadcast` records the txid in `sent` and adds the tx to `txs`, script
/// history from `history`, and `estimatefee` answered after `fee_delay_ms` (a slow server
/// makes the plan-generate race window wide enough to be deterministic).
fn spawn_fake_electrum_full(
    txs: SharedTxs,
    history: SharedHistory,
    sent: SharedSent,
    fee_delay_ms: u64,
) -> u16 {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { break };
            let (txs, history, sent) = (txs.clone(), history.clone(), sent.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut conn = conn;
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let Ok(req) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                    let result = match req["method"].as_str().unwrap_or("") {
                        "server.version" => serde_json::json!(["fake-electrs 0.0", "1.4"]),
                        "blockchain.scripthash.get_balance" =>
                            serde_json::json!({"confirmed": 0, "unconfirmed": 0}),
                        "blockchain.scripthash.get_history" => {
                            let sh = req["params"][0].as_str().unwrap_or("");
                            match history.lock().unwrap().get(sh) {
                                Some(entries) => serde_json::json!(entries.iter().map(|(txid, h)|
                                    serde_json::json!({"height": h, "tx_hash": txid})).collect::<Vec<_>>()),
                                None => serde_json::json!([]),
                            }
                        }
                        "blockchain.transaction.get" => {
                            let txid = req["params"][0].as_str().unwrap_or("");
                            match txs.lock().unwrap().get(txid) {
                                Some(hex) => serde_json::json!(hex),
                                None => {
                                    let resp = serde_json::json!({"jsonrpc": "2.0", "id": req["id"],
                                        "error": {"code": 2, "message": "No such mempool or blockchain transaction"}});
                                    if conn.write_all(format!("{resp}\n").as_bytes()).is_err() { break; }
                                    continue;
                                }
                            }
                        }
                        "blockchain.transaction.broadcast" => {
                            let hex = req["params"][0].as_str().unwrap_or("").to_string();
                            let tx: bdk_wallet::bitcoin::Transaction =
                                bdk_wallet::bitcoin::consensus::encode::deserialize(&hex::decode(&hex).unwrap()).unwrap();
                            let txid = tx.compute_txid().to_string();
                            txs.lock().unwrap().insert(txid.clone(), hex);
                            sent.lock().unwrap().push(txid.clone());
                            serde_json::json!(txid)
                        }
                        "blockchain.estimatefee" => {
                            std::thread::sleep(std::time::Duration::from_millis(fee_delay_ms));
                            serde_json::json!(-1.0)
                        }
                        _ => serde_json::json!(null),
                    };
                    let resp = serde_json::json!({"jsonrpc": "2.0", "id": req["id"], "result": result});
                    if conn.write_all(format!("{resp}\n").as_bytes()).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

fn shared<T>(v: T) -> std::sync::Arc<std::sync::Mutex<T>> {
    std::sync::Arc::new(std::sync::Mutex::new(v))
}

/// Put the plan's tx `id` into `signed` with a real raw tx paying its spec outputs, an
/// open window, and the txid persisted (as the sign paths now do). Returns (txid, hex).
fn seed_signed_with_real_tx(state: &Arc<AppState>, id: i64, prev_tag: &str) -> (String, String) {
    let s = state.store_guard().unwrap();
    let spec: String = s.conn().query_row(
        "SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
    let v: serde_json::Value = serde_json::from_str(&spec).unwrap();
    let outs: Vec<(String, u64)> = v["outputs"].as_array().unwrap().iter().map(|o| (
        o["to_address"].as_str().unwrap().to_string(), o["amount_sats"].as_u64().unwrap())).collect();
    let (txid, hex) = make_raw_tx(&[(prev_tag, 0)], &outs);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    s.conn().execute(
        "UPDATE planned_txs SET state='signed', txid=?1, not_before=?2, not_after=?3 WHERE id=?4",
        rusqlite::params![txid, now - 10, now + 3600, id]).unwrap();
    s.conn().execute(
        "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', ?2)",
        rusqlite::params![id, hex]).unwrap();
    // A hand-set open window models a plan whose Start was pressed (D55): the scheduler
    // drives only started plans, so the rig stamps the plan started as of its creation.
    s.conn().execute(
        "UPDATE plans SET started_at = COALESCE(started_at, created_at)
         WHERE id = (SELECT plan_id FROM planned_txs WHERE id = ?1)", [id]).unwrap();
    (txid, hex)
}

fn events_of(state: &Arc<AppState>, kind: &str) -> i64 {
    let s = state.store_guard().unwrap();
    s.conn().query_row("SELECT count(*) FROM events WHERE kind=?1", [kind], |r| r.get(0)).unwrap()
}

fn tx_row(state: &Arc<AppState>, id: i64) -> (String, Option<String>, i64) {
    let s = state.store_guard().unwrap();
    s.conn().query_row(
        "SELECT state, txid, (SELECT count(*) FROM broadcast_leases WHERE planned_tx_id=?1)
         FROM planned_txs WHERE id=?1",
        [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
}

/// F2: `/plan/reset` is refused while a broadcast lease is live — a leased tx may already
/// be on the wire even though its state still says `signed` (the pre-fix one-shot window
/// where reset erased the only copy of a tx the network already held). Released → allowed.
#[tokio::test]
async fn reset_refused_while_a_broadcast_lease_is_live() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let id: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT id FROM planned_txs ORDER BY seq LIMIT 1", [], |r| r.get(0)).unwrap()
    };
    let (txid, _hex) = seed_signed_with_real_tx(&state, id, &"11".repeat(32));
    {
        // The broadcast pass's phase 1, as a crashed/in-flight pass would leave it.
        let s = state.store_guard().unwrap();
        let e = server_engine(&s);
        let ident = e.tx_identity(id).unwrap();
        assert!(e.acquire_broadcast_lease(id, &ident, &s.vault_uuid().unwrap(), &txid).unwrap());
    }
    let reset = || async {
        client().post(format!("{base}/api/plan/reset")).header("x-longship-token", &tok).send().await.unwrap()
    };
    let r = reset().await;
    assert_eq!(r.status(), 409);
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().unwrap_or("").contains("in flight"), "{body}");
    assert_eq!(tx_row(&state, id).0, "signed", "nothing deleted");
    // The completion path refuses on the same gate.
    let r = client().post(format!("{base}/api/plan/complete")).header("x-longship-token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 409);

    {
        let s = state.store_guard().unwrap();
        assert!(server_engine(&s).release_broadcast_lease(id).unwrap());
    }
    assert_eq!(reset().await.status(), 200, "no lease → resettable (signed is not exposed)");
}

fn server_engine(store: &store::Store) -> engine::Engine<'_> {
    engine::Engine::new(store)
}

/// F2/F3 through the real tick route against a fake mempool: a send is bracketed by a
/// durable lease and recorded (state + txid) atomically with the lease's consumption;
/// a crash between send and record (simulated: row back to `signed`, lease left behind
/// and aged past the stale threshold) is RECOVERED on the next pass by asking the
/// network — the tx is not re-sent; a crash before the send (lease for a txid the server
/// never saw) releases the lease so the tx is due again, and the following pass sends it.
#[tokio::test]
async fn tick_records_under_lease_and_recovers_stale_leases_via_the_network() {
    let txs = shared(std::collections::HashMap::new());
    let history = shared(std::collections::HashMap::new());
    let sent = shared(Vec::new());
    let port = spawn_fake_electrum_full(txs.clone(), history.clone(), sent.clone(), 0);
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    seed_utxo(&state, "bb:0", 400_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let ids: Vec<i64> = {
        let s = state.store_guard().unwrap();
        let ids: Vec<i64> = s.conn().prepare("SELECT id FROM planned_txs ORDER BY seq").unwrap()
            .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        ids
    };
    assert_eq!(ids.len(), 2);
    let (txid_a, _) = seed_signed_with_real_tx(&state, ids[0], &"aa".repeat(32));
    let (txid_b, _) = seed_signed_with_real_tx(&state, ids[1], &"bb".repeat(32));
    let tick = || async {
        let r = client().post(format!("{base}/api/engine/tick")).header("x-longship-token", &tok)
            .send().await.unwrap();
        assert_eq!(r.status(), 200);
        let v: serde_json::Value = r.json().await.unwrap();
        v
    };

    // 1. Normal passes: both due → ONE per tick (audit F6: the manual tick is a beat, not a
    // drain); each recorded with its txid, no lease left.
    let v = tick().await;
    assert_eq!(v["broadcasted"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["deferred"], 1, "{v}");
    assert_eq!(sent.lock().unwrap().len(), 1);
    assert_eq!(tx_row(&state, ids[0]), ("broadcasting".into(), Some(txid_a.clone()), 0));
    assert_eq!(tx_row(&state, ids[1]).0, "signed", "the second waits for the next tick");
    let v = tick().await;
    assert_eq!(v["broadcasted"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(sent.lock().unwrap().len(), 2);
    assert_eq!(tx_row(&state, ids[1]), ("broadcasting".into(), Some(txid_b.clone()), 0));
    assert_eq!(events_of(&state, "tx.broadcast"), 2);

    // 2. Crash AFTER the send, BEFORE the record: the vault shows `signed` + a lease. Age
    // the lease past the stale threshold; the next pass asks the network, learns the tx
    // is out there, records it — and does NOT re-send.
    {
        let s = state.store_guard().unwrap();
        let e = server_engine(&s);
        let ident = e.tx_identity(ids[0]).unwrap();
        s.conn().execute("UPDATE planned_txs SET state='signed' WHERE id=?1", [ids[0]]).unwrap();
        assert!(e.acquire_broadcast_lease(ids[0], &ident, &s.vault_uuid().unwrap(), &txid_a).unwrap());
        s.conn().execute(
            "UPDATE broadcast_leases SET created_at = strftime('%s','now') - 700 WHERE planned_tx_id=?1",
            [ids[0]]).unwrap();
    }
    let v = tick().await;
    assert_eq!(v["broadcasted"], serde_json::json!([txid_a]), "recovered, reported: {v}");
    assert_eq!(sent.lock().unwrap().len(), 2, "NOT re-sent — the network already had it");
    assert_eq!(tx_row(&state, ids[0]), ("broadcasting".into(), Some(txid_a.clone()), 0));
    assert_eq!(events_of(&state, "tx.broadcast_recovered"), 1);

    // 3. Crash BEFORE the send: a lease whose txid the server never saw. The pass sends it
    // RIGHT THEN under the same lease (post-remediation M2 — the lease is never released
    // un-sent, so there is no un-leased window in which a reset could erase a tx that
    // might be in a mempool); the following pass has nothing left to do.
    {
        let s = state.store_guard().unwrap();
        let e = server_engine(&s);
        let ident = e.tx_identity(ids[1]).unwrap();
        s.conn().execute("UPDATE planned_txs SET state='signed' WHERE id=?1", [ids[1]]).unwrap();
        // Pretend the earlier send never happened on the network side either.
        txs.lock().unwrap().remove(&txid_b);
        assert!(e.acquire_broadcast_lease(ids[1], &ident, &s.vault_uuid().unwrap(), &txid_b).unwrap());
        s.conn().execute(
            "UPDATE broadcast_leases SET created_at = strftime('%s','now') - 700 WHERE planned_tx_id=?1",
            [ids[1]]).unwrap();
    }
    let v = tick().await;
    assert_eq!(v["broadcasted"], serde_json::json!([txid_b]), "re-sent under the recovered lease: {v}");
    assert_eq!(sent.lock().unwrap().len(), 3, "now actually sent");
    assert_eq!(tx_row(&state, ids[1]), ("broadcasting".into(), Some(txid_b.clone()), 0), "lease consumed by the record");
    let v = tick().await;
    assert!(v["broadcasted"].as_array().unwrap().is_empty(), "nothing left: {v}");
    assert_eq!(sent.lock().unwrap().len(), 3);
    // Invariant: no broadcasting row without a txid, ever.
    let nulls: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT count(*) FROM planned_txs WHERE state='broadcasting' AND txid IS NULL",
            [], |r| r.get(0)).unwrap()
    };
    assert_eq!(nulls, 0);
}

/// §7 notes 13/23: two concurrent `/plan/generate` with DISJOINT selections both pass the
/// phase-1 active-plan check (the network phases take real time); only one may commit,
/// or the scheduler (which drives only the latest plan) strands the earlier plan's signed
/// txs. The phase-3 re-check under the commit's lock makes exactly one succeed. The slow
/// fake fee estimate widens the race window so the interleaving is the real one.
#[tokio::test]
async fn concurrent_generates_commit_exactly_one_plan() {
    let port = spawn_fake_electrum_full(
        shared(std::collections::HashMap::new()), shared(std::collections::HashMap::new()),
        shared(Vec::new()), 700);
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    seed_utxo(&state, "bb:1", 400_000);
    let gen = |sel: &'static str| {
        let (base, tok) = (base.clone(), tok.clone());
        async move {
            client().post(format!("{base}/api/plan/generate")).header("x-longship-token", tok)
                .json(&serde_json::json!({"dial": 2, "selected_outpoints": [sel]}))
                .send().await.unwrap().status().as_u16()
        }
    };
    let (a, b) = tokio::join!(gen("aa:0"), gen("bb:1"));
    let mut got = vec![a, b];
    got.sort();
    assert_eq!(got, vec![200, 409], "exactly one commits, the other is refused");
    let plans: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT count(*) FROM plans", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(plans, 1, "one plan in the vault");
}

/// The mid-migration deadlock (audit F3; D37's noted-undone brick): a plan with one
/// CONFIRMED tx, one CONFLICTED tx whose competitor confirmed, and one FAILED tx had no
/// exit — reset is rightly blocked by the confirmed row, and the generate gate counted
/// every non-confirmed row. `/plan/complete` is that exit: refused without the
/// acknowledgment and while the competitor is unconfirmed (fail closed), then it archives
/// the dead tx exactly like a reset release (hex + txid in a prune-exempt event, addresses
/// KEPT, spent input deleted), releases the failed tx's claim, marks the plan completed —
/// and the successor plan generates.
#[tokio::test]
async fn partial_plan_with_dead_conflict_completes_and_unblocks_the_successor() {
    // A header-serving fake (R2): the completion release proves the competitor's
    // inclusion against the verified header chain, not a bare history height.
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    seed_utxo(&state, "bb:0", 400_000);
    seed_utxo(&state, "cc:0", 300_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let (ids, specs): (Vec<i64>, Vec<serde_json::Value>) = {
        let s = state.store_guard().unwrap();
        let rows: Vec<(i64, String)> = s.conn().prepare("SELECT id, spec FROM planned_txs ORDER BY seq").unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().filter_map(|r| r.ok()).collect();
        let out: (Vec<i64>, Vec<serde_json::Value>) = (
            rows.iter().map(|(i, _)| *i).collect(),
            rows.iter().map(|(_, sp)| serde_json::from_str(sp).unwrap()).collect(),
        );
        out
    };
    assert_eq!(ids.len(), 3, "one tx per coin");
    let input_of = |i: usize| specs[i]["inputs"][0].as_str().unwrap().to_string();
    let outputs_of = |i: usize| -> Vec<(String, u64)> {
        specs[i]["outputs"].as_array().unwrap().iter().map(|o| (
            o["to_address"].as_str().unwrap().to_string(), o["amount_sats"].as_u64().unwrap())).collect()
    };

    // The little chain for the conflicted tx (index 1): funding F pays a source address;
    // our A and the competitor X both spend F:0.
    let src = wallet::derive_addresses(
        wallet::ScriptType::Wpkh, TPUB_OLD, Network::Regtest, &[0], 0, 2).unwrap();
    let (f_txid, f_hex) = make_raw_tx(&[(&"11".repeat(32), 0)], &[(src[0].clone(), 400_000)]);
    let (a_txid, a_hex) = make_raw_tx(&[(f_txid.as_str(), 0)], &outputs_of(1));
    let (x_txid, x_hex) = make_raw_tx(&[(f_txid.as_str(), 0)], &[(src[1].clone(), 390_000)]);
    {
        let mut c = chain.lock().unwrap();
        c.add_tx(&f_hex);
        c.mine(Some(&f_txid));
        c.add_tx(&a_hex);
        c.add_tx(&x_hex);
    }
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='confirmed', txid='c0' WHERE id=?1", [ids[0]]).unwrap();
        s.conn().execute("UPDATE planned_txs SET state='conflicted', txid=?1 WHERE id=?2",
            rusqlite::params![a_txid, ids[1]]).unwrap();
        s.conn().execute("INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', ?2)",
            rusqlite::params![ids[1], a_hex]).unwrap();
        s.conn().execute("UPDATE planned_txs SET state='failed' WHERE id=?1", [ids[2]]).unwrap();
    }
    let post = |path: &'static str, body: serde_json::Value| {
        let (base, tok) = (base.clone(), tok.clone());
        async move {
            let r = client().post(format!("{base}/api/{path}")).header("x-longship-token", tok)
                .json(&body).send().await.unwrap();
            let status = r.status().as_u16();
            let v: serde_json::Value = r.json().await.unwrap();
            (status, v)
        }
    };

    // The brick, as it stood: reset blocked by the confirmed row; generate blocked by the
    // non-confirmed rows — but the refusal now names the exit.
    let (st, v) = post("plan/reset", serde_json::json!({"acknowledge_dead_conflicts": true})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("partially on-chain"), "{v}");
    let (st, v) = post("plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("/plan/complete"), "{v}");

    // Completion: refused without the acknowledgment; refused with it while X is in the
    // mempool (ours can still win) — nothing changes either time.
    let (st, v) = post("plan/complete", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("acknowledge_dead_conflicts"), "{v}");
    let (st, v) = post("plan/complete", serde_json::json!({"acknowledge_dead_conflicts": true})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("can still confirm"), "{v}");
    {
        let s = state.store_guard().unwrap();
        let status: String = s.conn().query_row("SELECT status FROM plans", [], |r| r.get(0)).unwrap();
        assert_eq!(status, "approved", "refusals mutate nothing");
    }

    // X confirms (a real block, merkle-proven against the verified chain — R2) →
    // provably dead → completion proceeds.
    chain.lock().unwrap().mine(Some(&x_txid));
    let (st, v) = post("plan/complete", serde_json::json!({"acknowledge_dead_conflicts": true})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["confirmed"], 1, "{v}");
    assert_eq!(v["failed"], 1, "{v}");
    assert_eq!(v["failed_inputs_released"], 1, "{v}");
    assert_eq!(v["released"][0]["txid"], serde_json::json!(a_txid), "{v}");
    assert_eq!(v["released"][0]["foreign_txid"], serde_json::json!(x_txid), "{v}");
    {
        let s = state.store_guard().unwrap();
        let status: String = s.conn().query_row("SELECT status FROM plans", [], |r| r.get(0)).unwrap();
        assert_eq!(status, "completed");
        // Rows are history, not deleted; states untouched.
        let states: Vec<String> = s.conn().prepare("SELECT state FROM planned_txs ORDER BY seq").unwrap()
            .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        assert_eq!(states, vec!["confirmed", "conflicted", "failed"]);
        // The dead tx: archived (same shape as a reset release), addresses kept, input gone.
        let detail: String = s.conn().query_row(
            "SELECT detail FROM events WHERE kind='tx.conflict_released'", [], |r| r.get(0)).unwrap();
        let d: serde_json::Value = serde_json::from_str(&detail).unwrap();
        assert_eq!(d["raw_hex"], serde_json::json!(a_hex));
        assert_eq!(d["released_via"], "plan.complete");
        for (addr, _) in outputs_of(1) {
            let n: i64 = s.conn().query_row("SELECT count(*) FROM addresses WHERE address=?1", [&addr], |r| r.get(0)).unwrap();
            assert_eq!(n, 1, "released output {addr} stays tracked");
        }
        let gone: i64 = s.conn().query_row("SELECT count(*) FROM utxos WHERE outpoint=?1", [input_of(1)], |r| r.get(0)).unwrap();
        assert_eq!(gone, 0, "the provably-spent input is never re-plannable");
        // The failed tx's coin is released for the successor plan.
        let claimed: i64 = s.conn().query_row("SELECT spent_in_plan FROM utxos WHERE outpoint=?1", [input_of(2)], |r| r.get(0)).unwrap();
        assert_eq!(claimed, 0);
    }
    assert_eq!(events_of(&state, "plan.completed"), 1);
    // Already completed → idempotent refusal; and the successor plan generates (over the
    // released coin only — the confirmed tx's input stays claimed until pruned).
    let (st, _) = post("plan/complete", serde_json::json!({})).await;
    assert_eq!(st, 409);
    let (st, v) = post("plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "successor plan unblocked: {v}");
    assert_eq!(v["tx_count"], 1, "{v}");
    {
        let s = state.store_guard().unwrap();
        let plans: i64 = s.conn().query_row("SELECT count(*) FROM plans", [], |r| r.get(0)).unwrap();
        assert_eq!(plans, 2);
        let new_input: String = s.conn().query_row(
            "SELECT spec FROM planned_txs WHERE plan_id = 2", [], |r| r.get(0)).unwrap();
        assert!(new_input.contains(&input_of(2)), "the successor spends the released coin: {new_input}");
    }
}

// ---------- LIVE (gated: LONGSHIP_REGTEST=1): the register through a real plan ----------

/// Test-key signing for the live runs: the production signer is a Trezor; here a fixed
/// regtest seed stands in (same approach as engine/tests/e2e_migration.rs's testutil).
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

    /// The depth-3 account tpub (what the import route requires, D33).
    pub fn account_tpub(seed: [u8; 32]) -> String {
        Xpub::from_priv(&Secp256k1::new(), &account(seed)).to_string()
    }

    /// Sign a PSBT with the seed's account key; returns the raw signed tx hex.
    pub fn sign(psbt_base64: &str, seed: [u8; 32]) -> String {
        let psbt: bdk_wallet::bitcoin::psbt::Psbt = sign_psbt(psbt_base64, seed).parse().unwrap();
        bdk_wallet::bitcoin::consensus::encode::serialize_hex(&psbt.extract_tx().unwrap())
    }

    /// The same as a finalized PSBT, the form a coordinator gives back.
    pub fn sign_psbt(psbt_base64: &str, seed: [u8; 32]) -> String {
        use bdk_wallet::bitcoin::psbt::Psbt;
        let axprv = account(seed).to_string();
        let w = bdk_wallet::Wallet::create(format!("wpkh({axprv}/0/*)"), format!("wpkh({axprv}/1/*)"))
            .network(Network::Regtest)
            .create_wallet_no_persist()
            .unwrap();
        let mut psbt: Psbt = psbt_base64.parse().unwrap();
        let finalized = w.sign(&mut psbt, bdk_wallet::SignOptions::default()).expect("sign");
        assert!(finalized, "psbt fully signed");
        psbt.to_string()
    }

    pub fn random_seed() -> [u8; 32] {
        use rand::RngCore;
        let mut s = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut s);
        s
    }
}

async fn api_get(base: &str, tok: &str, path: &str) -> serde_json::Value {
    client().get(format!("{base}/api/{path}")).header("x-longship-token", tok)
        .send().await.unwrap().json().await.unwrap()
}

async fn api_post(base: &str, tok: &str, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    let r = client().post(format!("{base}/api/{path}")).header("x-longship-token", tok)
        .json(&body).send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(serde_json::json!(null)))
}

/// A real plan on the live regtest stack, end to end through the HTTP API: fresh source +
/// destination keys, real funding via bitcoin-cli, real electrs sync, plan generation with
/// the on-chain freshness check, real PSBT builds, test-key signing through
/// `submit-signed` (txid persisted at sign time), a mid-flight reset attempt refused by a
/// live lease, a real broadcast through the tick (lease acquired → sent → recorded +
/// consumed), a second reset refused because the plan is on-chain, then the REAL scheduler
/// heartbeat confirming both txs against electrs, auto-completing the plan and releasing
/// the spent input rows — after which generation is gated by "no coins", not by the plan.
#[tokio::test]
async fn live_regtest_plan_sign_broadcast_with_reset_attempts_midflight() {
    if std::env::var("LONGSHIP_REGTEST").ok().as_deref() != Some("1") {
        // Straight to fd 2 (not `eprintln!`) so libtest's capture cannot hide the skip (readiness H4).
        let _ = std::io::Write::write_all(&mut std::io::stderr(), b"SKIPPED live_regtest_plan_sign_broadcast_with_reset_attempts_midflight: set LONGSHIP_REGTEST=1 and bring up the regtest stack (docs/runbooks/regtest-e2e.md)\n");
        return;
    }
    let url = "tcp://127.0.0.1:60401";
    let (base, tok, state, _dir) = start_with_electrum(url).await;
    let (src_seed, dst_seed) = (live_sign::random_seed(), live_sign::random_seed());
    let (src_tpub, dst_tpub) = (live_sign::account_tpub(src_seed), live_sign::account_tpub(dst_seed));
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": src_tpub, "script_type": "wpkh"})).await.status(), 200);
    assert_eq!(import(&base, &tok, "new", serde_json::json!({"xpub": dst_tpub, "script_type": "wpkh"})).await.status(), 200);

    // Fund two source coins for real and let electrs index them.
    let src_addrs = wallet::derive_addresses(
        wallet::ScriptType::Wpkh, &src_tpub, Network::Regtest, &[0], 0, 2).unwrap();
    regtest_cli(&["sendtoaddress", &src_addrs[0], "0.005"]);
    regtest_cli(&["sendtoaddress", &src_addrs[1], "0.004"]);
    let mine_to = regtest_cli(&["getnewaddress"]);
    regtest_cli(&["generatetoaddress", "1", &mine_to]);
    sync_until_confirmed(&base, &tok, 2).await; // both funding outputs indexed AND mined (D68)

    // Plan (real freshness check against electrs), build (real scans), sign, submit.
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["address_freshness"], "checked", "{v}");
    assert_eq!(v["tx_count"], 2, "{v}");
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let built = v["built"].as_array().unwrap().clone();
    assert_eq!(built.len(), 2, "{v}");
    let mut ids = Vec::new();
    for b in &built {
        let id = b["id"].as_i64().unwrap();
        let raw = live_sign::sign(b["psbt"].as_str().unwrap(), src_seed);
        let (st, v) = api_post(&base, &tok, &format!("txs/{id}/submit-signed"), serde_json::json!({"psbt": raw})).await;
        assert_eq!(st, 200, "{v}");
        let expected = v["expected_txid"].as_str().unwrap().to_string();
        let row = tx_row(&state, id);
        assert_eq!(row, ("signed".into(), Some(expected), 0), "txid persisted at sign time (F3)");
        ids.push(id);
    }
    // D55: Start anchors the schedule; reschedule is refused before it (R3 — this gate
    // had been 409ing here since the Start gate landed, so its properties went unproven).
    let (st, v) = api_post(&base, &tok, "plan/start", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/reschedule",
        serde_json::json!({"start_offset_secs": 1, "spacing_secs": 1, "window_secs": 3600})).await;
    assert_eq!(st, 200, "{v}");
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    // Mid-flight: a live lease (exactly what a pass holds while its Tor send is in
    // progress) refuses the reset over real HTTP; released, the reset would be legal.
    {
        let s = state.store_guard().unwrap();
        let e = server_engine(&s);
        let (ident, txid) = (e.tx_identity(ids[0]).unwrap(), tx_row_txid(&s, ids[0]));
        assert!(e.acquire_broadcast_lease(ids[0], &ident, &s.vault_uuid().unwrap(), &txid).unwrap());
    }
    let (st, v) = api_post(&base, &tok, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("in flight"), "{v}");
    {
        let s = state.store_guard().unwrap();
        assert!(server_engine(&s).release_broadcast_lease(ids[0]).unwrap());
    }

    // Real broadcast through the tick: lease → electrs → record + consume — ONE tx per tick
    // (audit F6: the manual tick is a beat, not a drain), and the second window opens a
    // random (mean 1 s) gap after the first, so tick until both are out.
    let mut out = 0usize;
    for _ in 0..40 {
        let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
        assert_eq!(st, 200, "{v}");
        let n = v["broadcasted"].as_array().unwrap().len();
        assert!(n <= 1, "never more than one per tick: {v}");
        out += n;
        if out == 2 { break; }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert_eq!(out, 2, "both txs went out, one tick each");
    let svc = chain::ChainService::new(chain::ChainBackend::regtest(url), Network::Regtest).unwrap();
    for &id in &ids {
        let (state_s, txid, leases) = tx_row(&state, id);
        assert_eq!((state_s.as_str(), leases), ("broadcasting", 0));
        let txid = txid.expect("txid");
        let mut seen = false;
        for _ in 0..60 {
            if svc.transaction_exists(&txid).unwrap_or(false) { seen = true; break; }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        assert!(seen, "electrs holds {txid} in its mempool");
    }
    // On-chain now: reset is refused for the plan, not for a lease.
    let (st, v) = api_post(&base, &tok, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("partially on-chain"), "{v}");

    // The REAL heartbeat confirms them against electrs, completes the plan, releases claims.
    regtest_cli(&["generatetoaddress", "1", &mine_to]);
    server::scheduler::spawn(state.clone(), std::time::Duration::from_secs(1));
    let mut all_confirmed = false;
    for _ in 0..90 {
        let txs = api_get(&base, &tok, "txs").await;
        if txs.as_array().unwrap().iter().all(|t| t["state"] == "confirmed") {
            all_confirmed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    assert!(all_confirmed, "scheduler confirmed both txs by txid");
    for _ in 0..20 {
        if events_of(&state, "plan.completed") == 1 { break; }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    assert_eq!(events_of(&state, "plan.completed"), 1, "auto-completed");
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    assert!(utxos.as_array().unwrap().is_empty(), "spent inputs released: {utxos}");
    // The completed plan is history: generation is gated by "no coins", not "plan active".
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("no unspent UTXOs"), "{v}");
    eprintln!("live plan verified: ids={ids:?}");
}

fn tx_row_txid(s: &store::Store, id: i64) -> String {
    s.conn().query_row("SELECT txid FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap()
}

// ---------- audit F4 / F5: confirmation depth, reorg, header checks, fail-closed sync, verified completion ----------

/// A tiny in-memory REGTEST chain behind a fake Electrum server: real headers (linked,
/// proof-of-work ground against the regtest target, starting from the real regtest
/// genesis), one transaction per block (so every merkle proof is the empty branch),
/// script histories derived from the transactions it knows (funding AND spending),
/// a mempool, and knobs to misbehave (fail a script's history query; hide all history).
/// Enough for `bdk_electrum`'s full scan, the scheduler's header check, the confirm
/// pass, and the completion verification to run for real against it.
struct FakeChain {
    headers: Vec<bdk_wallet::bitcoin::block::Header>,
    /// txids per height (genesis: none).
    blocks: Vec<Vec<String>>,
    txs: std::collections::HashMap<String, bdk_wallet::bitcoin::Transaction>,
    mempool: std::collections::HashSet<String>,
    sent: Vec<String>,
    /// `get_history` answers a protocol error for these scripthashes (a descriptor whose
    /// scan fails while the others succeed).
    poison_scripthashes: std::collections::HashSet<String>,
    /// Every `get_history` answers empty — a "successful" scan that shows nothing.
    hide_history: bool,
    /// While `Some` and closed, every `get_history` blocks until the gate opens — a scan
    /// held in flight so something else can happen in the store meanwhile (D50).
    history_gate: Option<std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>>,
    /// `get_history` requests received (counted BEFORE any gate).
    history_calls: usize,
    /// The same, per scripthash: how many times each script was asked about (D121 — one
    /// full scan asks each script of a descriptor once).
    history_by_sh: std::collections::HashMap<String, usize>,
    /// Connections accepted so far; the first is number 1.
    connections: usize,
    /// Connections that began the way the app begins each connection it opens itself: with
    /// a `server.ping`. The Electrum client's own reconnect inside one request sends none.
    pinged_connections: usize,
    /// Connections numbered up to this never answer a `get_history` (they stay open and
    /// answer everything else): a server that is slow at first and answers later.
    silent_history_connections: usize,
    /// Connections numbered up to this are closed by the server at their first
    /// `get_history`: a connection that drops mid-scan.
    dropped_history_connections: usize,
    /// `get_history` for these scripthashes is never answered, on any connection: one
    /// descriptor whose scan gets no answer while the others are answered.
    silent_scripthashes: std::collections::HashSet<String>,
    /// When not 0: the server stops listening once it has accepted this many connections.
    /// The ones it has stay open; a later connection is refused.
    stop_listening_after: usize,
    /// Every request received, in order: its method. What a scan asks the server for.
    requests: Vec<String>,
}

impl FakeChain {
    fn new() -> Self {
        let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Regtest).header;
        Self {
            headers: vec![genesis],
            blocks: vec![Vec::new()],
            txs: Default::default(),
            mempool: Default::default(),
            sent: Vec::new(),
            poison_scripthashes: Default::default(),
            hide_history: false,
            history_gate: None,
            history_calls: 0,
            history_by_sh: Default::default(),
            connections: 0,
            pinged_connections: 0,
            silent_history_connections: 0,
            dropped_history_connections: 0,
            silent_scripthashes: Default::default(),
            stop_listening_after: 0,
            requests: Vec::new(),
        }
    }
    fn tip(&self) -> usize {
        self.headers.len() - 1
    }
    fn add_tx(&mut self, hex: &str) -> String {
        let tx: bdk_wallet::bitcoin::Transaction =
            bdk_wallet::bitcoin::consensus::encode::deserialize(&hex::decode(hex).unwrap()).unwrap();
        let txid = tx.compute_txid().to_string();
        self.txs.insert(txid.clone(), tx);
        self.mempool.insert(txid.clone());
        txid
    }
    /// Mine one block holding `txid` (or an empty one): real PoW under the regtest target.
    fn mine(&mut self, txid: Option<&str>) -> usize {
        use bdk_wallet::bitcoin::block::{Header, Version};
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{CompactTarget, TxMerkleNode, Txid};
        use std::str::FromStr;
        let merkle_root = match txid {
            Some(t) => TxMerkleNode::from_raw_hash(Txid::from_str(t).unwrap().to_raw_hash()),
            None => TxMerkleNode::all_zeros(),
        };
        let mut h = Header {
            version: Version::TWO,
            prev_blockhash: self.headers.last().unwrap().block_hash(),
            merkle_root,
            time: 1_700_000_000 + self.headers.len() as u32,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        while h.validate_pow(h.target()).is_err() {
            h.nonce += 1;
        }
        self.headers.push(h);
        self.blocks.push(txid.map(|t| vec![t.to_string()]).unwrap_or_default());
        if let Some(t) = txid {
            self.mempool.remove(t);
        }
        self.tip()
    }
    /// Drop the last `n` blocks; their transactions return to the mempool.
    fn reorg(&mut self, n: usize) {
        for _ in 0..n {
            self.headers.pop();
            for t in self.blocks.pop().unwrap_or_default() {
                self.mempool.insert(t);
            }
        }
    }
    fn height_of(&self, txid: &str) -> Option<usize> {
        self.blocks.iter().position(|b| b.iter().any(|t| t == txid))
    }
    fn scripthash(script: &bdk_wallet::bitcoin::Script) -> String {
        use bdk_wallet::bitcoin::hashes::{sha256, Hash};
        let mut h = sha256::Hash::hash(script.as_bytes()).to_byte_array();
        h.reverse();
        h.iter().map(|b| format!("{b:02x}")).collect()
    }
    /// Electrum-style history for a scripthash: every known tx paying the script or
    /// spending an output that pays it; height 0 = mempool.
    fn history(&self, sh: &str) -> Vec<(String, i32)> {
        if self.hide_history {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (txid, tx) in &self.txs {
            let pays = tx.output.iter().any(|o| Self::scripthash(&o.script_pubkey) == sh);
            let spends = tx.input.iter().any(|i| {
                self.txs
                    .get(&i.previous_output.txid.to_string())
                    .and_then(|p| p.output.get(i.previous_output.vout as usize))
                    .map(|o| Self::scripthash(&o.script_pubkey) == sh)
                    .unwrap_or(false)
            });
            if pays || spends {
                let h = self.height_of(txid).map(|h| h as i32).unwrap_or(0);
                out.push((txid.clone(), h));
            }
        }
        out.sort_by_key(|(t, h)| (if *h == 0 { i32::MAX } else { *h }, t.clone()));
        out
    }
}

type SharedChain = std::sync::Arc<std::sync::Mutex<FakeChain>>;

fn spawn_fake_chain(chain: SharedChain) -> u16 {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { break };
            let chain = chain.clone();
            let (number, last) = { let mut c = chain.lock().unwrap(); c.connections += 1; (c.connections, c.connections == c.stop_listening_after) };
            std::thread::spawn(move || {
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut conn = conn;
                let mut line = String::new();
                let mut pinged = false;
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let Ok(req) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                    let id = req["id"].clone();
                    chain.lock().unwrap().requests.push(req["method"].as_str().unwrap_or("").to_string());
                    if req["method"].as_str() == Some("server.ping") && !pinged {
                        pinged = true;
                        chain.lock().unwrap().pinged_connections += 1;
                    }
                    if req["method"].as_str() == Some("blockchain.scripthash.get_history") {
                        let (silent, dropped) = {
                            let c = chain.lock().unwrap();
                            (number <= c.silent_history_connections || c.silent_scripthashes.contains(req["params"][0].as_str().unwrap_or("")),
                                number <= c.dropped_history_connections)
                        };
                        if dropped {
                            break;
                        }
                        if silent {
                            continue;
                        }
                    }
                    // A gated history query waits OUTSIDE the chain lock (other requests keep flowing).
                    if req["method"].as_str() == Some("blockchain.scripthash.get_history") {
                        let gate = {
                            let mut c = chain.lock().unwrap();
                            c.history_calls += 1;
                            let sh = req["params"][0].as_str().unwrap_or("").to_string();
                            *c.history_by_sh.entry(sh).or_default() += 1;
                            c.history_gate.clone()
                        };
                        if let Some(gate) = gate {
                            let (open, cv) = &*gate;
                            let mut g = open.lock().unwrap();
                            while !*g {
                                g = cv.wait(g).unwrap();
                            }
                        }
                    }
                    let hex_of = |h: &bdk_wallet::bitcoin::block::Header| bdk_wallet::bitcoin::consensus::encode::serialize_hex(h);
                    let (result, error): (serde_json::Value, Option<serde_json::Value>) = {
                        let c = chain.lock().unwrap();
                        match req["method"].as_str().unwrap_or("") {
                            "server.version" => (serde_json::json!(["fake-chain 0.0", "1.4"]), None),
                            "blockchain.headers.subscribe" => (
                                serde_json::json!({"height": c.tip(), "hex": hex_of(&c.headers[c.tip()])}),
                                None,
                            ),
                            "blockchain.block.header" => {
                                let h = req["params"][0].as_u64().unwrap_or(u64::MAX) as usize;
                                match c.headers.get(h) {
                                    Some(hdr) => (serde_json::json!(hex_of(hdr)), None),
                                    None => (serde_json::Value::Null, Some(serde_json::json!({"code": 1, "message": "height out of range"}))),
                                }
                            }
                            "blockchain.block.headers" => {
                                let start = req["params"][0].as_u64().unwrap_or(0) as usize;
                                let count = req["params"][1].as_u64().unwrap_or(0) as usize;
                                let end = (start + count).min(c.headers.len());
                                let slice = if start < end { &c.headers[start..end] } else { &c.headers[0..0] };
                                let hex: String = slice.iter().map(hex_of).collect();
                                (serde_json::json!({"count": slice.len(), "hex": hex, "max": 2016}), None)
                            }
                            "blockchain.scripthash.get_history" => {
                                let sh = req["params"][0].as_str().unwrap_or("");
                                if c.poison_scripthashes.contains(sh) {
                                    (serde_json::Value::Null, Some(serde_json::json!({"code": 1, "message": "poisoned script (test)"})))
                                } else {
                                    (serde_json::json!(c.history(sh).iter().map(|(t, h)|
                                        serde_json::json!({"height": h, "tx_hash": t})).collect::<Vec<_>>()), None)
                                }
                            }
                            "blockchain.scripthash.get_balance" => (serde_json::json!({"confirmed": 0, "unconfirmed": 0}), None),
                            "blockchain.transaction.get" => {
                                let txid = req["params"][0].as_str().unwrap_or("");
                                match c.txs.get(txid) {
                                    Some(tx) => (serde_json::json!(bdk_wallet::bitcoin::consensus::encode::serialize_hex(tx)), None),
                                    None => (serde_json::Value::Null, Some(serde_json::json!({"code": 2, "message": "No such mempool or blockchain transaction"}))),
                                }
                            }
                            "blockchain.transaction.get_merkle" => {
                                let txid = req["params"][0].as_str().unwrap_or("");
                                let h = req["params"][1].as_u64().unwrap_or(u64::MAX) as usize;
                                if c.blocks.get(h).map(|b| b.iter().any(|t| t == txid)).unwrap_or(false) {
                                    (serde_json::json!({"block_height": h, "merkle": [], "pos": 0}), None)
                                } else {
                                    (serde_json::Value::Null, Some(serde_json::json!({"code": 1, "message": "tx not in that block"})))
                                }
                            }
                            "blockchain.transaction.broadcast" => {
                                drop(c);
                                let hex = req["params"][0].as_str().unwrap_or("").to_string();
                                let mut c = chain.lock().unwrap();
                                let txid = c.add_tx(&hex);
                                c.sent.push(txid.clone());
                                (serde_json::json!(txid), None)
                            }
                            "blockchain.estimatefee" => (serde_json::json!(-1.0), None),
                            _ => (serde_json::Value::Null, None),
                        }
                    };
                    let resp = match error {
                        Some(e) => serde_json::json!({"jsonrpc": "2.0", "id": id, "error": e}),
                        None => serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result}),
                    };
                    if conn.write_all(format!("{resp}\n").as_bytes()).is_err() {
                        break;
                    }
                }
            });
            if last {
                break; // the listener closes here: the next connection is refused
            }
        }
    });
    port
}

/// A coinbase-shaped funding tx paying `addr` (bdk skips prevout fetching for coinbases,
/// so the fake chain needs no ancestry). Returns (txid, hex).
fn coinbase_to(addr: &str, sats: u64, tag: u8) -> (String, String) {
    use bdk_wallet::bitcoin::{absolute, transaction, Address, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
    use std::str::FromStr;
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x01, tag]), // distinct per funding tx
            sequence: Sequence::MAX,
            witness: Witness::default(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: Address::from_str(addr).unwrap().assume_checked().script_pubkey(),
        }],
    };
    (tx.compute_txid().to_string(), bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx))
}

fn tx_watch(state: &Arc<AppState>, id: i64) -> (String, i64, Option<i64>) {
    let s = state.store_guard().unwrap();
    s.conn().query_row(
        "SELECT state, confirmations, confirmed_height FROM planned_txs WHERE id=?1",
        [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
}

/// Poll `f` (a store read) up to `secs` seconds.
async fn wait_until(what: &str, secs: u64, f: impl Fn() -> bool) {
    for _ in 0..(secs * 4) {
        if f() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("timed out after {secs}s waiting for: {what}");
}

fn old_address(index: u32) -> String {
    wallet::derive_addresses(wallet::ScriptType::Wpkh, TPUB_OLD, Network::Regtest, &[0], index, 1).unwrap()[0].clone()
}

/// F4 end to end against a fake chain with REAL headers and merkle proofs, driven by the
/// REAL scheduler heartbeat: broadcast → seen in a block below depth = `confirming`
/// (depth shown per beat) → a REORG that drops its block returns it to `broadcasting`
/// with `tx.reorged`, its input still claimed and its signed hex intact → re-mined and
/// buried to depth = `confirmed` → the completion verification passes (fresh source
/// re-scan empty, destination outputs on-chain at depth) → `plan.completed`.
#[tokio::test]
async fn confirming_reaches_confirmed_at_depth_and_a_reorg_returns_it_to_broadcasting() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    // Raise the depth above regtest's 1 so the intermediate state is observable.
    { state.store_guard().unwrap().set_setting("confirm.depth", "3").unwrap(); }
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 1);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }

    // A real full scan through the route against the fake (headers, histories, merkle).
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 1, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["tx_count"], 1, "{v}");
    let id: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT id FROM planned_txs ORDER BY seq LIMIT 1", [], |r| r.get(0)).unwrap()
    };
    let (txid, _hex) = seed_signed_with_real_tx(&state, id, &funding_txid);
    let v = api_get(&base, &tok, "engine/status").await;
    assert_eq!(v["confirmation_depth"], 3, "{v}");

    // Broadcast through the tick → the fake's mempool.
    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    assert!(chain.lock().unwrap().mempool.contains(&txid));

    // The real heartbeat drives everything from here.
    server::scheduler::spawn(state.clone(), std::time::Duration::from_secs(1));
    let mined_at = chain.lock().unwrap().mine(Some(&txid));
    wait_until("confirming at 1/3", 30, || tx_watch(&state, id).0 == "confirming").await;
    assert_eq!(tx_watch(&state, id), ("confirming".into(), 1, Some(mined_at as i64)));
    assert_eq!(events_of(&state, "tx.confirming"), 1);
    assert_eq!(events_of(&state, "tx.confirmed"), 0);
    let txs = api_get(&base, &tok, "txs").await;
    assert_eq!(txs[0]["state"], "confirming", "{txs}");
    assert_eq!(txs[0]["confirmations"], 1, "{txs}");
    let st_v = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st_v["engine"]["confirming"], 1, "{st_v}");
    assert_eq!(st_v["engine"]["confirmed"], 0, "{st_v}");
    // Completion is refused while a tx is confirming: it is still being driven.
    let (st, v) = api_post(&base, &tok, "plan/complete", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "confirming is network-exposed: {v}");

    // One more block: 2/3, still confirming (depth re-measured, no new entry event).
    chain.lock().unwrap().mine(None);
    wait_until("2/3 confirmations", 30, || tx_watch(&state, id).1 == 2).await;
    assert_eq!(tx_watch(&state, id).0, "confirming");
    assert_eq!(events_of(&state, "tx.confirming"), 1);

    // REORG: both blocks drop out; our tx is back in the mempool.
    chain.lock().unwrap().reorg(2);
    assert!(chain.lock().unwrap().mempool.contains(&txid));
    wait_until("reorg → broadcasting", 30, || tx_watch(&state, id).0 == "broadcasting").await;
    assert_eq!(tx_watch(&state, id), ("broadcasting".into(), 0, None));
    assert_eq!(events_of(&state, "tx.reorged"), 1);
    {
        let s = state.store_guard().unwrap();
        let claimed: i64 = s.conn().query_row(
            "SELECT spent_in_plan FROM utxos WHERE outpoint = ?1", [format!("{funding_txid}:0")], |r| r.get(0)).unwrap();
        assert_eq!(claimed, 1, "input stays claimed across the reorg");
        let blobs: i64 = s.conn().query_row(
            "SELECT count(*) FROM psbts WHERE planned_tx_id=?1 AND kind='signed'", [id], |r| r.get(0)).unwrap();
        assert_eq!(blobs, 1, "signed hex intact");
    }
    assert_eq!(events_of(&state, "plan.completed"), 0);

    // Re-mined and buried to depth: confirmed → verified → completed.
    let remined_at = chain.lock().unwrap().mine(Some(&txid));
    wait_until("confirming again (depth from scratch)", 30, || tx_watch(&state, id) == ("confirming".into(), 1, Some(remined_at as i64))).await;
    chain.lock().unwrap().mine(None);
    chain.lock().unwrap().mine(None);
    wait_until("confirmed at 3/3", 30, || tx_watch(&state, id).0 == "confirmed").await;
    assert_eq!(tx_watch(&state, id).1, 3);
    assert_eq!(events_of(&state, "tx.confirmed"), 1);
    wait_until("plan verified + completed", 30, || events_of(&state, "plan.completed") == 1).await;
    assert_eq!(events_of(&state, "plan.verified"), 1);
    assert_eq!(events_of(&state, "plan.verification_failed"), 0);
    let st_v = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st_v["plan"]["status"], "completed", "{st_v}");
    assert_eq!(st_v["plan"]["verification"]["status"], "verified", "{st_v}");
    assert_eq!(st_v["plan"]["verification"]["depth"], 3, "{st_v}");
    assert_eq!(st_v["plan"]["verification"]["source_residual_sats"], 0, "{st_v}");
    // Headers were checked on every beat; nothing was ever refused.
    assert_eq!(events_of(&state, "chain.header_check_failed"), 0);
    // The signed blob survives completion (note 17).
    let s = state.store_guard().unwrap();
    let blobs: i64 = s.conn().query_row(
        "SELECT count(*) FROM psbts WHERE planned_tx_id=?1 AND kind='signed'", [id], |r| r.get(0)).unwrap();
    assert_eq!(blobs, 1);
}

/// F5: every tx reads `confirmed`, but a FRESH re-scan shows the migrated coin still
/// unspent on the source and the destination has never seen our txid — the plan must NOT
/// be marked completed; the failure is recorded on the plan (what the UI shows) and in a
/// `plan.verification_failed` event. Once the chain really carries the tx at depth, the
/// next beat verifies and completes.
#[tokio::test]
async fn completion_is_refused_until_the_chain_verifies_source_empty_and_outputs_at_depth() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 2);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let id: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT id FROM planned_txs ORDER BY seq LIMIT 1", [], |r| r.get(0)).unwrap()
    };
    let (txid, hex) = seed_signed_with_real_tx(&state, id, &funding_txid);
    // A false "confirmed" row: the state says done, the chain has never seen the tx.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='confirmed', confirmations=1 WHERE id=?1", [id]).unwrap();
    }
    server::scheduler::spawn(state.clone(), std::time::Duration::from_secs(1));
    wait_until("verification failure recorded", 30, || events_of(&state, "plan.verification_failed") == 1).await;
    assert_eq!(events_of(&state, "plan.completed"), 0, "NOT completed");
    let st_v = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st_v["plan"]["status"], "approved", "{st_v}");
    let ver = &st_v["plan"]["verification"];
    assert_eq!(ver["status"], "failed", "{st_v}");
    assert_eq!(ver["migrated_inputs_still_live"], serde_json::json!([format!("{funding_txid}:0")]), "{st_v}");
    let unverified = ver["unverified_outputs"].as_array().unwrap();
    assert_eq!(unverified.len(), ver["outputs_checked"].as_u64().unwrap() as usize, "every output unverified: {st_v}");
    assert!(!unverified.is_empty(), "{st_v}");
    // D75: the outputs are proven by the txid's anchor, never by asking about the address —
    // a chain that has never seen the tx has no anchor for it.
    assert!(unverified.iter().all(|o| o["reason"].as_str().unwrap().contains("no block anchor in the source scan")), "{st_v}");
    assert_eq!(ver["proof"], "txid-inclusion", "{st_v}");
    // The chain catches up: the tx is mined at depth (regtest depth 1) → verified, completed.
    { let mut c = chain.lock().unwrap(); c.add_tx(&hex); c.mine(Some(&txid)); }
    wait_until("verified + completed", 30, || events_of(&state, "plan.completed") == 1).await;
    assert_eq!(events_of(&state, "plan.verified"), 1);
    let st_v = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st_v["plan"]["verification"]["status"], "verified", "{st_v}");
    assert_eq!(st_v["plan"]["verification"]["migrated_inputs_still_live"], serde_json::json!([]), "{st_v}");
}

// ---------------------------------------------------------------------------------------
// D121: "Prepare transactions" — one scan per source descriptor per batch, one batch at a
// time, and progress that belongs to the vault and session that started it.
// ---------------------------------------------------------------------------------------

/// Two source accounts of one key — wpkh and taproot, from an `all` import that also adds
/// pkh and sh-wpkh — funded on the fake chain with three wpkh coins and two taproot coins,
/// synced and planned (one transaction per coin). Returns the first receive address of the
/// wpkh, tr, pkh and sh-wpkh descriptors.
async fn two_account_plan(chain: &SharedChain, base: &str, tok: &str) -> [String; 4] {
    assert_eq!(import(base, tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "all", "label": "Old  Trezor"})).await.status(), 200);
    assert_eq!(import(base, tok, "new", serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh"})).await.status(), 200);
    let addrs = |st: wallet::ScriptType| wallet::derive_addresses(st, TPUB_OLD, Network::Regtest, &[0], 0, 3).unwrap();
    let (wpkh, tr) = (addrs(wallet::ScriptType::Wpkh), addrs(wallet::ScriptType::Tr));
    {
        let mut c = chain.lock().unwrap();
        for (i, a) in wpkh.iter().take(3).chain(tr.iter().take(2)).enumerate() {
            let (txid, hex) = coinbase_to(a, 400_000 + 10_000 * i as u64, 60 + i as u8);
            c.add_tx(&hex);
            c.mine(Some(&txid));
        }
    }
    let (st, v) = api_post(base, tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 5, "{v}");
    let (st, v) = api_post(base, tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["tx_count"], 5, "{v}");
    [wpkh[0].clone(), tr[0].clone(), addrs(wallet::ScriptType::Pkh)[0].clone(), addrs(wallet::ScriptType::ShWpkh)[0].clone()]
}

/// D173: the Sign step gives a Ledger the wallet policy of the coin it signs, so every
/// prepared transaction names its own source wallet, not just "the source".
#[tokio::test]
async fn each_prepared_transaction_names_the_source_wallet_of_its_coin() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, _state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    let [wpkh, tr, ..] = two_account_plan(&chain, &base, &tok).await;
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");

    let v = api_get(&base, &tok, "txs/awaiting").await;
    assert_eq!(v["count"], 5, "{v}");
    let source_of = |address: &str| v["items"].as_array().unwrap().iter()
        .find(|i| i["details"]["inputs"][0]["address"] == address).unwrap()["source"].clone();
    assert_eq!(source_of(&wpkh), serde_json::json!({"script_type": "wpkh", "descriptor": format!("wpkh({TPUB_OLD}/<0;1>/*)")}));
    assert_eq!(source_of(&tr), serde_json::json!({"script_type": "tr", "descriptor": format!("tr({TPUB_OLD}/<0;1>/*)")}));
}

/// How many times the fake chain was asked about each address's script.
fn asked(chain: &SharedChain, addrs: &[String]) -> Vec<usize> {
    let c = chain.lock().unwrap();
    addrs.iter().map(|a| c.history_by_sh.get(&electrum_scripthash(a)).copied().unwrap_or(0)).collect()
}

/// Every field kind a signer reads, per input, as a comparable shape (not the values: BDK
/// shuffles outputs, and two coins have different prevouts).
fn psbt_shape(b64: &str) -> Vec<(bool, bool, usize, usize, bool)> {
    let psbt: bdk_wallet::bitcoin::Psbt = b64.parse().unwrap();
    assert_eq!(psbt.unsigned_tx.lock_time, bdk_wallet::bitcoin::absolute::LockTime::ZERO);
    psbt.inputs.iter().map(|i| (
        i.witness_utxo.is_some(),
        i.non_witness_utxo.is_some(),
        i.bip32_derivation.len(),
        i.tap_key_origins.len(),
        i.tap_internal_key.is_some(),
    )).collect()
}

/// The planned spend of one row: (input outpoints, outputs as a sorted list, fee).
fn planned_spend(state: &Arc<AppState>, id: i64) -> (Vec<String>, Vec<(String, u64)>) {
    let s = state.store_guard().unwrap();
    let spec: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id = ?1", [id], |r| r.get(0)).unwrap();
    let spec: serde_json::Value = serde_json::from_str(&spec).unwrap();
    let inputs = spec["inputs"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    let mut outputs: Vec<(String, u64)> = spec["outputs"].as_array().unwrap().iter()
        .map(|o| (o["to_address"].as_str().unwrap().to_string(), o["amount_sats"].as_u64().unwrap())).collect();
    outputs.sort();
    (inputs, outputs)
}

/// D121: a batch scans each source descriptor ONCE — the first time one of its
/// transactions needs it — and builds every later transaction of that descriptor from the
/// synced wallet. Five transactions over two accounts: each account's scripts are asked
/// about once (before: once per transaction), the two accounts with no transaction in the
/// plan never, every PSBT spends exactly its plan, and a batch-reused build has the same
/// signer-facing shape as a fresh single-transaction build of the same account.
#[tokio::test]
async fn build_all_scans_each_source_account_once_and_builds_every_transaction() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    let probes = two_account_plan(&chain, &base, &tok).await;
    let before = asked(&chain, &probes);

    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["count"], 5, "{v}");
    assert_eq!(v["failed"], serde_json::json!([]), "{v}");
    assert_eq!(v["skipped"], serde_json::json!([]), "{v}");
    assert_eq!(v["joined"], false, "{v}");
    let after = asked(&chain, &probes);
    let delta: Vec<usize> = after.iter().zip(&before).map(|(a, b)| a - b).collect();
    assert_eq!(delta, vec![1, 1, 0, 0], "wpkh and tr scanned once each, pkh and sh-wpkh never (asked before {before:?}, after {after:?})");

    // The progress record the readout shows: 2 scans for 2 accounts, 5 of 5, each line.
    let b = &v["batch"];
    assert_eq!((b["running"].as_bool(), b["total"].as_u64(), b["built"].as_u64(), b["scans"].as_u64(), b["sources"].as_u64()),
        (Some(false), Some(5), Some(5), Some(2), Some(2)), "{b}");
    assert_eq!(b["phase"]["kind"], "done", "{b}");
    let items = b["items"].as_array().unwrap();
    assert!(items.iter().all(|i| i["status"] == "built"), "{b}");
    assert_eq!(items.iter().filter(|i| i["scan"] == "ran").count(), 2, "{b}");
    assert_eq!(items.iter().filter(|i| i["scan"] == "reused").count(), 3, "{b}");
    let mut sources: Vec<&str> = items.iter().map(|i| i["source"].as_str().unwrap()).collect();
    sources.sort();
    sources.dedup();
    assert_eq!(sources, vec!["Old Trezor · Native SegWit · account 0", "Old Trezor · Taproot · account 0"], "the import label, then the account: {b}");
    assert!(b.to_string().find("cHNid").is_none(), "no PSBT in the progress record");
    // The plain GET says the same, and carries no PSBT either.
    let g = api_get(&base, &tok, "txs/build-all").await;
    assert_eq!(g["batch"]["batch_id"], b["batch_id"], "{g}");
    assert!(!g.to_string().contains("cHNid"), "{g}");

    // One audit row for the batch, one per built transaction.
    assert_eq!(events_of(&state, "tx.build_all"), 1);
    assert_eq!(events_of(&state, "tx.built"), 5);
    let ev = api_get(&base, &tok, "events?kind=tx.build_all").await;
    assert!(ev["events"][0]["detail"].as_str().unwrap().starts_with("built=5 skipped=0 failed=0 scans=2 "), "{ev}");

    // Every PSBT spends exactly its plan: the input, the outputs, the fee, nLockTime 0.
    let mut shapes = std::collections::HashMap::new();
    for built in v["built"].as_array().unwrap() {
        let id = built["id"].as_i64().unwrap();
        let b64 = built["psbt"].as_str().unwrap();
        let psbt: bdk_wallet::bitcoin::Psbt = b64.parse().unwrap();
        let (inputs, outputs) = planned_spend(&state, id);
        let spent: Vec<String> = psbt.unsigned_tx.input.iter().map(|i| i.previous_output.to_string()).collect();
        assert_eq!(spent, inputs, "tx {id}");
        let mut paid: Vec<(String, u64)> = psbt.unsigned_tx.output.iter().map(|o| (
            bdk_wallet::bitcoin::Address::from_script(&o.script_pubkey, Network::Regtest).unwrap().to_string(),
            o.value.to_sat())).collect();
        paid.sort();
        assert_eq!(paid, outputs, "tx {id}: exactly the planned outputs");
        let item = items.iter().find(|i| i["id"] == id).unwrap();
        shapes.entry(item["source"].as_str().unwrap().to_string()).or_insert_with(Vec::new).push(psbt_shape(b64));
    }
    for (source, list) in &shapes {
        assert!(list.windows(2).all(|w| w[0] == w[1]), "{source}: every build of one account has one shape: {list:?}");
    }

    // A fresh plan: one transaction built on its own (its own scan) has the same shape as
    // the batch's reused builds of that account.
    let (st, v) = api_post(&base, &tok, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let ids = plan_ids(&state);
    let before = asked(&chain, &probes);
    for id in ids {
        let (st, v) = api_post(&base, &tok, &format!("txs/{id}/build"), serde_json::json!({})).await;
        assert_eq!(st, 200, "{v}");
        let shape = psbt_shape(v["psbt"].as_str().unwrap());
        assert!(shapes.values().any(|l| l[0] == shape), "a single build {shape:?} matches a batch build: {shapes:?}");
    }
    let after = asked(&chain, &probes);
    let delta: Vec<usize> = after.iter().zip(&before).map(|(a, b)| a - b).collect();
    assert_eq!(delta, vec![3, 2, 0, 0], "the single-transaction route still scans per transaction");
}

/// D121: one batch at a time. While a batch is held mid-scan, a second POST (another tab,
/// a double click) gets the running batch instead of starting one, a waiting POST joins it
/// and gets its answer, GET reports the scan in plain words, and polling writes nothing.
/// When it ends: every transaction built once, one `tx.build_all` row.
#[tokio::test]
async fn build_all_runs_one_batch_at_a_time_and_reports_progress_without_writing() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    two_account_plan(&chain, &base, &tok).await;
    let gate = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    chain.lock().unwrap().history_gate = Some(gate.clone());

    let (st, first) = api_post(&base, &tok, "txs/build-all", serde_json::json!({"wait": false})).await;
    assert_eq!(st, 200, "{first}");
    assert_eq!(first["started"], true, "{first}");
    assert_eq!((first["batch"]["running"].as_bool(), first["batch"]["total"].as_u64(), first["batch"]["done"].as_u64()), (Some(true), Some(5), Some(0)), "{first}");
    let id = first["batch"]["batch_id"].clone();
    let (st, second) = api_post(&base, &tok, "txs/build-all", serde_json::json!({"wait": false})).await;
    assert_eq!(st, 200, "a second caller is answered, not refused: {second}");
    assert_eq!((second["started"].as_bool(), &second["batch"]["batch_id"]), (Some(false), &id), "{second}");
    let joiner = {
        let (base, tok) = (base.clone(), tok.clone());
        tokio::spawn(async move { api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await })
    };

    // The first transaction's account scan is held at the gate.
    let mut g = serde_json::Value::Null;
    for _ in 0..100 {
        g = api_get(&base, &tok, "txs/build-all").await;
        if g["batch"]["phase"]["kind"] == "scanning" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let b = &g["batch"];
    assert_eq!(b["phase"]["kind"], "scanning", "{g}");
    let first_item = &b["items"][0];
    assert_eq!(b["phase"]["source"], first_item["source"], "the phase names the account being scanned: {g}");
    assert_eq!(b["phase"]["seq"], first_item["seq"], "{g}");
    assert_eq!(first_item["status"], "scanning", "{g}");
    assert_eq!((b["running"].as_bool(), b["done"].as_u64()), (Some(true), Some(0)), "{g}");
    let rows_now = || -> i64 { state.store_guard().unwrap().conn().query_row("SELECT count(*) FROM events", [], |r| r.get(0)).unwrap() };
    let events_before = rows_now();
    for _ in 0..25 {
        let g = api_get(&base, &tok, "txs/build-all").await;
        assert_eq!(g["batch"]["batch_id"], id);
    }
    assert_eq!(rows_now(), events_before, "polling the progress writes no event");
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({"wait": false})).await;
    assert_eq!((st, v["started"].as_bool()), (200, Some(false)), "still one batch: {v}");

    // Release the scan: the batch finishes; the joined caller gets the batch's answer.
    { let (open, cv) = &*gate; *open.lock().unwrap() = true; cv.notify_all(); }
    let (st, joined) = joiner.await.unwrap();
    assert_eq!(st, 200, "{joined}");
    assert_eq!((joined["count"].as_u64(), joined["joined"].as_bool()), (Some(5), Some(true)), "{joined}");
    assert_eq!(joined["batch"]["batch_id"], id, "{joined}");
    assert_eq!(joined["batch"]["scans"], 2, "{joined}");
    let g = api_get(&base, &tok, "txs/build-all").await;
    assert_eq!((g["batch"]["running"].as_bool(), g["batch"]["built"].as_u64()), (Some(false), Some(5)), "{g}");
    assert_eq!(events_of(&state, "tx.build_all"), 1, "one batch, one summary row");
    assert_eq!(events_of(&state, "tx.built"), 5, "every transaction built once");
    let txs = api_get(&base, &tok, "txs").await;
    assert!(txs.as_array().unwrap().iter().all(|t| t["state"] == "awaiting_signature"), "{txs}");

    // A new POST after the end starts a new batch, which finds nothing left to prepare.
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!((st, v["count"].as_u64(), v["joined"].as_bool()), (200, Some(0), Some(false)), "{v}");
    assert_ne!(v["batch"]["batch_id"], id, "{v}");
    assert_eq!(events_of(&state, "tx.build_all"), 2);
}

/// D121: the progress belongs to the vault and session that started it. Locked mid-scan,
/// GET shows nothing; reopened, still nothing (a new session), and the batch from before
/// stops: the transaction it held is not recorded into the new session (the reopen put it
/// back in the queue), it prepares nothing more and writes no summary there. A new batch
/// waits for it to stop, then prepares everything.
#[tokio::test]
async fn build_progress_belongs_to_the_vault_session_that_started_it() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _vdir, _dir) = start_vault_rig_with("prep", &format!("tcp://127.0.0.1:{port}")).await;
    two_account_plan(&chain, &base, &tok).await;
    let gate = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    chain.lock().unwrap().history_gate = Some(gate.clone());
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({"wait": false})).await;
    assert_eq!((st, v["started"].as_bool()), (200, Some(true)), "{v}");
    let old_id = v["batch"]["batch_id"].clone();
    for _ in 0..100 {
        if api_get(&base, &tok, "txs/build-all").await["batch"]["phase"]["kind"] == "scanning" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let (st, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let g = api_get(&base, &tok, "txs/build-all").await;
    assert_eq!(g, serde_json::json!({"batch": null}), "locked: no progress to show");
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "prep", "password": "correct horse battery staple fjord 9!"})).await;
    assert_eq!(st, 200, "{v}");
    let g = api_get(&base, &tok, "txs/build-all").await;
    assert_eq!(g, serde_json::json!({"batch": null}), "a new session does not show the old one's batch");
    let queued = || -> i64 { state.store_guard().unwrap().conn().query_row("SELECT count(*) FROM planned_txs WHERE state = 'queued'", [], |r| r.get(0)).unwrap() };
    assert_eq!(queued(), 5, "the reopen re-queued the row the old batch held");
    // While the old batch is still stopping, a new one is refused (409), not run alongside.
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({"wait": false})).await;
    assert_eq!(st, 409, "{v}");

    { let (open, cv) = &*gate; *open.lock().unwrap() = true; cv.notify_all(); }
    // The old batch finishes its held scan, then stops (GET cannot tell — it shows no batch
    // of another session by design): wait for the chain to go quiet.
    chain_quiet(&chain, 1000).await;
    assert_eq!(queued(), 5, "it recorded nothing into the new session");
    assert_eq!(events_of(&state, "tx.built"), 0);
    assert_eq!(events_of(&state, "tx.build_all"), 0, "no summary row in a session it did not run in");

    // A 409 starts nothing, so retrying it is safe until the old batch is gone.
    let mut answer = (0, serde_json::Value::Null);
    for _ in 0..60 {
        answer = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
        if answer.0 != 409 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (st, v) = answer;
    assert_eq!((st, v["count"].as_u64()), (200, Some(5)), "{v}");
    assert_ne!(v["batch"]["batch_id"], old_id);
    assert_eq!(events_of(&state, "tx.build_all"), 1);
}

/// The words Prepare transactions is refused with while a batch that is not this plan's is
/// still ending.
const BATCH_STILL_STOPPING: &str = "the preparation started for the vault or plan open before is still stopping \
    (it ends after its current transaction) — press Prepare transactions again in a moment";

/// Code review 2, finding 1: a plan is reset while Prepare transactions runs, and the next
/// plan gets the same number (plan ids are reused). The old plan's batch is not the new
/// plan's: its lines are not shown for it, while it runs or after it ended, and a press of
/// Prepare transactions on the new plan does not join it. While the old batch is still
/// ending the press is refused and starts nothing; once it has ended the press starts a
/// batch of the new plan, which prepares all of it.
#[tokio::test]
async fn a_batch_running_when_its_plan_is_reset_is_never_the_next_plans() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    two_account_plan(&chain, &base, &tok).await;
    let plan_number = || -> i64 { state.store_guard().unwrap().conn().query_row("SELECT id FROM plans", [], |r| r.get(0)).unwrap() };
    assert_eq!(plan_number(), 1);
    let old_txs = plan_ids(&state);
    let gate = closed_gate();
    { let mut c = chain.lock().unwrap(); c.history_gate = Some(gate.clone()); c.history_calls = 0; }
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({"wait": false})).await;
    assert_eq!((st, v["started"].as_bool()), (200, Some(true)), "{v}");
    let old_batch = v["batch"]["batch_id"].clone();
    // Not the batch's phase: it says "scanning" before its request is at the gate, and with
    // the gate lifted by then nothing holds the batch.
    wait_until("the batch's scan at the gate", 15, || chain.lock().unwrap().history_calls > 0).await;
    // Only the batch's scan stays held: every later request to the read server flows.
    chain.lock().unwrap().history_gate = None;

    // The plan is discarded while its batch runs, and the same coins are planned again.
    let (st, v) = api_post(&base, &tok, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 200, "a reset is allowed while a transaction is being prepared: {v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!((st, v["tx_count"].as_u64()), (200, Some(5)), "{v}");
    assert_eq!(plan_number(), 1, "the new plan has the old plan's number");
    let new_txs = plan_ids(&state);
    assert!(new_txs.iter().all(|id| !old_txs.contains(id)), "{old_txs:?} {new_txs:?}");

    // The old batch still runs. It is not shown as the new plan's, and a press does not join it.
    let g = api_get(&base, &tok, "txs/build-all").await;
    assert_eq!(g, serde_json::json!({"batch": null}), "the old plan's running batch is not the new plan's");
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({"wait": false})).await;
    assert_eq!((st, v["error"].as_str()), (409, Some(BATCH_STILL_STOPPING)), "{v}");
    assert_eq!(plan_states(&state), vec!["queued"; 5], "the refused press prepared nothing");

    open_gate(&gate);
    // A 409 starts nothing, so the press is repeated until the old batch has ended.
    let mut answer = (0, serde_json::Value::Null);
    for _ in 0..100 {
        // The old batch's record is never the new plan's, running or ended.
        let g = api_get(&base, &tok, "txs/build-all").await;
        assert_eq!(g, serde_json::json!({"batch": null}), "before the new plan's own batch");
        answer = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
        if answer.0 != 409 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (st, v) = answer;
    assert_eq!((st, v["count"].as_u64(), v["joined"].as_bool()), (200, Some(5), Some(false)), "{v}");
    assert_ne!(v["batch"]["batch_id"], old_batch, "{v}");
    let built: Vec<i64> = v["built"].as_array().unwrap().iter().map(|b| b["id"].as_i64().unwrap()).collect();
    assert_eq!(built, new_txs, "the new plan's transactions, in its order: {v}");
    assert!(v["built"].as_array().unwrap().iter().all(|b| b["psbt"].is_string()), "{v}");
    assert_eq!(plan_states(&state), vec!["awaiting_signature"; 5]);
    let g = api_get(&base, &tok, "txs/build-all").await;
    assert_eq!((&g["batch"]["batch_id"], g["batch"]["built"].as_u64()), (&v["batch"]["batch_id"], Some(5)), "{g}");
    // Nothing of the old plan was prepared: each transaction was built once, in the new batch.
    assert_eq!(events_of(&state, "tx.built"), 5);
    // The old batch ended by itself: the transaction it held and the four after it were
    // gone, so each was skipped, with no further scan. Its summary row is still written.
    let summaries: Vec<String> = event_details(&state, "tx.build_all").iter()
        .map(|d| d.split(" ms=").next().unwrap().to_string()).collect();
    assert_eq!(summaries, vec!["built=0 skipped=5 failed=0 scans=1", "built=5 skipped=0 failed=0 scans=2"]);
}

/// The redraw discards a plan too (D157): the batch that prepared the old plan, ended and
/// still on the page, is not shown for the plan drawn in its place.
#[tokio::test]
async fn a_redraw_leaves_no_batch_of_the_plan_it_replaced() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    two_account_plan(&chain, &base, &tok).await;
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!((st, v["count"].as_u64()), (200, Some(5)), "{v}");
    let g = api_get(&base, &tok, "txs/build-all").await;
    assert_eq!((g["batch"]["running"].as_bool(), g["batch"]["built"].as_u64()), (Some(false), Some(5)), "{g}");

    let (st, v) = api_post(&base, &tok, "plan/regenerate", serde_json::json!({})).await;
    assert_eq!((st, v["tx_count"].as_u64()), (200, Some(5)), "{v}");
    let g = api_get(&base, &tok, "txs/build-all").await;
    assert_eq!(g, serde_json::json!({"batch": null}), "the replaced plan's batch is not the new plan's");
    assert_eq!(plan_states(&state), vec!["queued"; 5]);
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!((st, v["count"].as_u64(), v["joined"].as_bool()), (200, Some(5), Some(false)), "{v}");
}

/// The states of the current plan's transactions, in the plan's order.
fn plan_states(state: &Arc<AppState>) -> Vec<String> {
    let s = state.store_guard().unwrap();
    let mut stmt = s.conn().prepare("SELECT state FROM planned_txs ORDER BY seq").unwrap();
    let rows: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
    rows
}

/// Wait until the fake chain has had no history request for `quiet_ms`.
async fn chain_quiet(chain: &SharedChain, quiet_ms: u64) {
    let mut last = chain.lock().unwrap().history_calls;
    let mut quiet = 0;
    while quiet < quiet_ms {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let now = chain.lock().unwrap().history_calls;
        if now == last {
            quiet += 50;
        } else {
            (last, quiet) = (now, 0);
        }
    }
}

/// F5: a source sync with ANY failing descriptor scan is an error (502 naming the script
/// type) and records NOTHING — never a partial coin list presented as success. Once the
/// server behaves, the same sync succeeds.
#[tokio::test]
async fn sync_fails_closed_when_any_descriptor_scan_fails() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    // Source with EVERY script type (four descriptors); coin on the wpkh branch.
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "all"})).await.status(), 200);
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 3);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }
    // Poison the legacy (pkh) branch: its first history batch errors.
    let pkh = wallet::derive_addresses(wallet::ScriptType::Pkh, TPUB_OLD, Network::Regtest, &[0], 0, 10).unwrap();
    { let mut c = chain.lock().unwrap(); c.poison_scripthashes = pkh.iter().map(|a| electrum_scripthash(a)).collect(); }

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 502, "{v}");
    let err = v["error"].as_str().unwrap();
    assert!(err.contains("INCOMPLETE") && err.contains("pkh") && err.contains("nothing"), "{err}");
    // A protocol error inside a descriptor's scan is not a scan that was interrupted: it
    // gets no second try.
    assert!(!err.contains("tried twice"), "{err}");
    assert_eq!(events_of(&state, "wallet.sync_second_try"), 0);
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    assert!(utxos.as_array().unwrap().is_empty(), "nothing recorded: {utxos}");
    assert_eq!(events_of(&state, "wallet.sync_failed"), 1);
    assert_eq!(events_of(&state, "wallet.synced"), 0);
    // A failed scan is over: the progress route says none runs (and keeps how it ended:
    // `sync_progress_gives_the_last_scans_outcome_when_no_scan_runs`).
    let over = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!((over["running"].as_bool(), over["checked"].as_u64(), over["started_at"].is_null(), over["second_try"].as_bool()),
        (Some(false), Some(0), true, Some(false)), "{over}");

    // Server fixed → the same sync records the coin.
    chain.lock().unwrap().poison_scripthashes.clear();
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 1, "{v}");
    // The count runs across all four descriptors: the wpkh one asks about 60 + 50
    // addresses (its address 0 is used), each of the three empty ones about 50 + 50.
    assert_eq!(v["checked"], 410, "{v}");
    assert_eq!(v["pruned"], 0, "{v}");
    assert_eq!(v["suspicious"], false, "{v}");
}

/// The read server is slow at first (ticket 06): the scan's first try gets no answer on its
/// connection, nor on the one the Electrum client opens by itself inside that try. The
/// second try, on a connection the app opens anew, answers: the sync is a normal success,
/// the coin is recorded, and the address count is that of one scan, not of both tries.
#[tokio::test]
async fn a_scan_whose_first_try_times_out_is_tried_once_more_on_a_new_connection() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh"})).await.status(), 200);
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 3);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); c.silent_history_connections = 2; }
    state.set_scan_request_timeout_secs(1);

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v, serde_json::json!({"utxos": 1, "total_sats": 500_000, "pruned": 0, "suspicious": false, "checked": 110}));
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    assert_eq!(utxos.as_array().unwrap().len(), 1, "the coin is recorded: {utxos}");
    // Both tries are in the vault's log: the first failure with its reason and that a
    // second try follows, then the success.
    assert_eq!(event_details(&state, "wallet.sync_second_try"), vec![
        "wpkh: electrum backend error: the read server did not answer within 1 s (busy, still indexing, or unreachable) — trying once more on a new connection".to_string()]);
    assert_eq!(events_of(&state, "wallet.synced"), 1);
    assert_eq!(events_of(&state, "wallet.sync_failed"), 0);
    // The diagnostic log, the one made to be shared, keeps that line (a scan that worked
    // is left out of it, so a server that needs two tries every time shows as these).
    let diagnostic: serde_json::Value = client().get(format!("{base}/api/events/export/diagnostic"))
        .header("x-longship-token", &tok).send().await.unwrap().json().await.unwrap();
    let second_tries: Vec<&str> = diagnostic["events"].as_array().unwrap().iter()
        .filter(|e| e["kind"] == "wallet.sync_second_try").map(|e| e["detail"].as_str().unwrap()).collect();
    assert_eq!(second_tries, vec![
        "wpkh: electrum backend error: the read server did not answer within 1 s (busy, still indexing, or unreachable) — trying once more on a new connection"]);
    // Four connections: the first try's, the client's own reconnect inside it, the second
    // try's, and the address-history lookup's after the scan. The app opened three of them
    // itself; with the second try on the first try's connection it would be two.
    let (connections, pinged) = { let c = chain.lock().unwrap(); (c.connections, c.pinged_connections) };
    assert_eq!((connections, pinged), (4, 3));
}

/// The same when the connection drops mid-scan instead of going silent.
#[tokio::test]
async fn a_scan_whose_connection_drops_is_tried_once_more_on_a_new_connection() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh"})).await.status(), 200);
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 3);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); c.dropped_history_connections = 2; }

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v, serde_json::json!({"utxos": 1, "total_sats": 500_000, "pruned": 0, "suspicious": false, "checked": 110}));
    assert_eq!(events_of(&state, "wallet.sync_second_try"), 1);
    assert_eq!(events_of(&state, "wallet.synced"), 1);
    let (connections, pinged) = { let c = chain.lock().unwrap(); (c.connections, c.pinged_connections) };
    assert_eq!((connections, pinged), (4, 3));
}

/// A refused connection does not pass by itself: the sync fails at once, as before, with
/// no second try. (The scan here is refused at its first connect; that a refusal inside a
/// descriptor's scan is not tried again either is the rule tested in `chain`.)
#[tokio::test]
async fn a_refused_connection_fails_the_scan_after_one_try() {
    let (base, tok, state, _dir) = start_with_electrum("tcp://127.0.0.1:1").await; // nothing listens
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh"})).await.status(), 200);

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_ne!(st, 200, "{v}");
    let err = v["error"].as_str().unwrap();
    assert!(err.contains("Connection refused"), "{err}");
    assert!(!err.contains("tried twice"), "{err}");
    assert_eq!(events_of(&state, "wallet.sync_second_try"), 0);
    assert_eq!(events_of(&state, "wallet.synced"), 0);
}

/// A read server that accepts the connection, answers the connect ping and then never
/// answers the scan (busy, still indexing, stuck): the scan is tried twice, each try on its
/// own connection, and then the sync fails with the route's sentence, the reason in words
/// that name the timeout (not the OS text for a socket read that timed out, "Resource
/// temporarily unavailable (os error 11)") and the fact that it was tried twice. Nothing is
/// recorded. While the second try runs the progress route says so, and its count never
/// goes down. The timeout is 1 s here instead of 60; the client's two attempts inside each
/// try, its 2 s pause between them and the pause before the second try are real.
#[tokio::test]
async fn sync_against_a_server_that_never_answers_the_scan_is_tried_twice_then_fails_and_records_nothing() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh"})).await.status(), 200);
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 3);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); c.silent_history_connections = usize::MAX; }
    state.set_scan_request_timeout_secs(1);

    let sync = { let (base, tok) = (base.clone(), tok.clone());
        tokio::spawn(async move { api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await }) };
    // Watch the progress route until the scan is over.
    let mut seen: Vec<(u64, bool)> = Vec::new(); // (checked, second_try) of every running answer
    while !sync.is_finished() {
        let p = api_get(&base, &tok, "wallets/old/sync/progress").await;
        if p["running"] == true {
            seen.push((p["checked"].as_u64().unwrap(), p["second_try"].as_bool().unwrap()));
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (st, v) = sync.await.unwrap();
    assert_eq!(st, 502, "{v}");
    assert_eq!(v["error"], "source scan INCOMPLETE: 1 of 1 descriptor scan(s) failed (wpkh: electrum backend error: \
        the read server did not answer within 1 s (busy, still indexing, or unreachable), tried twice) — nothing \
        was recorded, because a partial coin list presented as complete is how a migration \
        silently leaves funds behind. Fix the node connection and sync again");
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    assert!(utxos.as_array().unwrap().is_empty(), "nothing recorded: {utxos}");
    assert_eq!(events_of(&state, "wallet.sync_second_try"), 1);
    assert_eq!(event_details(&state, "wallet.sync_failed"), vec![
        "1 of 1 descriptor scan(s) failed — nothing recorded: wpkh: electrum backend error: the read server did not answer within 1 s (busy, still indexing, or unreachable), tried twice".to_string()]);
    assert_eq!(events_of(&state, "wallet.synced"), 0);
    // The first try asked about its first ten addresses and got no answer; the second try
    // asks about the same ten, so the count stays at ten throughout.
    assert!(seen.iter().any(|(_, second)| !second) && seen.iter().any(|(_, second)| *second), "both tries were seen running: {seen:?}");
    let first_second = seen.iter().position(|(_, second)| *second).unwrap();
    assert!(seen[first_second..].iter().all(|(_, second)| *second), "the second try runs to the end: {seen:?}");
    assert!(seen[first_second..].iter().all(|(checked, _)| *checked == 10), "{seen:?}");
    assert!(seen.windows(2).all(|w| w[0].0 <= w[1].0), "the count never goes down: {seen:?}");
    // No scan runs any more, and that answer says no second try.
    let over = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!((over["running"].as_bool(), over["checked"].as_u64(), over["started_at"].is_null(), over["second_try"].as_bool()),
        (Some(false), Some(0), true, Some(false)), "{over}");
}

/// The scripthashes of the first ten receive addresses of one address type of the source.
fn first_scripthashes(script_type: wallet::ScriptType) -> std::collections::HashSet<String> {
    wallet::derive_addresses(script_type, TPUB_OLD, Network::Regtest, &[0], 0, 10).unwrap()
        .iter().map(|a| electrum_scripthash(a)).collect()
}

/// A source with all four address types, the coin on the wpkh one. Answers the app's
/// address, its token, its state and the temp dir that holds it.
async fn four_type_source_with_one_coin(chain: &SharedChain) -> (String, String, Arc<AppState>, tempfile::TempDir) {
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "all"})).await.status(), 200);
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 3);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }
    state.set_scan_request_timeout_secs(1);
    (base, tok, state, dir)
}

/// More than one descriptor, the read server slow at first: the first address type's scan
/// gets no answer and is tried once more on a new connection; the three after it are
/// scanned on that connection. A normal success, with the address count of one scan of
/// each type.
#[tokio::test]
async fn a_second_try_on_the_first_of_four_address_types_leaves_the_rest_scanned_once() {
    let chain = shared(FakeChain::new());
    let (base, tok, state, _dir) = four_type_source_with_one_coin(&chain).await;
    chain.lock().unwrap().silent_history_connections = 2;

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v, serde_json::json!({"utxos": 1, "total_sats": 500_000, "pruned": 0, "suspicious": false, "checked": 410}));
    assert_eq!(event_details(&state, "wallet.sync_second_try"), vec![
        "pkh: electrum backend error: the read server did not answer within 1 s (busy, still indexing, or unreachable) — trying once more on a new connection".to_string()]);
    assert_eq!(events_of(&state, "wallet.synced"), 1);
    // The same four connections as with one address type: the three types after the second
    // try opened none of their own.
    let (connections, pinged) = { let c = chain.lock().unwrap(); (c.connections, c.pinged_connections) };
    assert_eq!((connections, pinged), (4, 3));
}

/// One address type of four gets no answer on either try; the other three are answered,
/// one of them with the coin. The sync fails and records nothing, the coin included.
#[tokio::test]
async fn one_address_type_failing_twice_beside_three_that_succeed_records_nothing() {
    let chain = shared(FakeChain::new());
    let (base, tok, state, _dir) = four_type_source_with_one_coin(&chain).await;
    chain.lock().unwrap().silent_scripthashes = first_scripthashes(wallet::ScriptType::ShWpkh);

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 502, "{v}");
    assert_eq!(v["error"], "source scan INCOMPLETE: 1 of 4 descriptor scan(s) failed (sh-wpkh: electrum backend error: \
        the read server did not answer within 1 s (busy, still indexing, or unreachable), tried twice) — nothing \
        was recorded, because a partial coin list presented as complete is how a migration \
        silently leaves funds behind. Fix the node connection and sync again");
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    assert!(utxos.as_array().unwrap().is_empty(), "nothing recorded: {utxos}");
    assert_eq!(events_of(&state, "wallet.sync_second_try"), 1);
    assert_eq!(events_of(&state, "wallet.synced"), 0);
}

/// Once one address type has failed twice the sync can only fail, so the types after it are
/// scanned once and get no second try. Every one of them is still scanned, and the failure
/// counts them all. Here the server answers no scan at all: four types, one second try.
#[tokio::test]
async fn after_one_address_type_has_failed_twice_the_later_ones_get_no_second_try() {
    let chain = shared(FakeChain::new());
    let (base, tok, state, _dir) = four_type_source_with_one_coin(&chain).await;
    chain.lock().unwrap().silent_history_connections = usize::MAX;

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 502, "{v}");
    assert_eq!(v["error"], "source scan INCOMPLETE: 4 of 4 descriptor scan(s) failed (\
        pkh: electrum backend error: the read server did not answer within 1 s (busy, still indexing, or unreachable), tried twice; \
        sh-wpkh: electrum backend error: the read server did not answer within 1 s (busy, still indexing, or unreachable); \
        wpkh: electrum backend error: the read server did not answer within 1 s (busy, still indexing, or unreachable); \
        tr: electrum backend error: the read server did not answer within 1 s (busy, still indexing, or unreachable)) — nothing \
        was recorded, because a partial coin list presented as complete is how a migration \
        silently leaves funds behind. Fix the node connection and sync again");
    assert_eq!(event_details(&state, "wallet.sync_second_try"), vec![
        "pkh: electrum backend error: the read server did not answer within 1 s (busy, still indexing, or unreachable) — trying once more on a new connection".to_string()]);
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    assert!(utxos.as_array().unwrap().is_empty(), "nothing recorded: {utxos}");
    assert_eq!(events_of(&state, "wallet.synced"), 0);
}

/// The same after a failure that gets no second try of its own: the first address type
/// fails on a protocol error, a later one gets no answer. Neither is tried again.
#[tokio::test]
async fn after_an_address_type_failed_on_an_error_that_is_not_retried_a_later_timeout_gets_no_second_try() {
    let chain = shared(FakeChain::new());
    let (base, tok, state, _dir) = four_type_source_with_one_coin(&chain).await;
    { let mut c = chain.lock().unwrap();
      c.poison_scripthashes = first_scripthashes(wallet::ScriptType::Pkh);
      c.silent_scripthashes = first_scripthashes(wallet::ScriptType::Tr); }

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 502, "{v}");
    let err = v["error"].as_str().unwrap();
    assert!(err.starts_with("source scan INCOMPLETE: 2 of 4 descriptor scan(s) failed (pkh: "), "{err}");
    assert!(err.contains("; tr: electrum backend error: the read server did not answer within 1 s (busy, still indexing, or unreachable)) — nothing"), "{err}");
    assert!(!err.contains("tried twice"), "{err}");
    assert_eq!(events_of(&state, "wallet.sync_second_try"), 0);
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    assert!(utxos.as_array().unwrap().is_empty(), "nothing recorded: {utxos}");
}

/// The second try's new connection cannot be made: the server went away after the first
/// try. The address type fails with the reason the connection gave, and nothing is recorded.
#[tokio::test]
async fn a_second_try_that_cannot_connect_fails_the_scan_and_records_nothing() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh"})).await.status(), 200);
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 3);
    // Two connections belong to the first try (its own, and the Electrum client's reconnect
    // inside it); the third would be the second try's.
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid));
      c.silent_history_connections = usize::MAX; c.stop_listening_after = 2; }
    state.set_scan_request_timeout_secs(1);

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 502, "{v}");
    let err = v["error"].as_str().unwrap();
    assert!(err.starts_with("source scan INCOMPLETE: 1 of 1 descriptor scan(s) failed (wpkh: "), "{err}");
    assert!(err.contains("Connection refused"), "{err}");
    assert_eq!(events_of(&state, "wallet.sync_second_try"), 1, "the second try was started");
    assert_eq!(events_of(&state, "wallet.sync_failed"), 1);
    assert_eq!(events_of(&state, "wallet.synced"), 0);
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    assert!(utxos.as_array().unwrap().is_empty(), "nothing recorded: {utxos}");
    assert_eq!(chain.lock().unwrap().connections, 2, "no third connection was accepted");
}

/// §7 notes 12/30/57 on the manual sync: a claimed coin is never deleted by a scan; a
/// "successful" scan showing NONE of the known unclaimed coins is refused as suspicious
/// (nothing deleted, event logged); a coin genuinely spent elsewhere IS pruned.
#[tokio::test]
async fn sync_prunes_spent_unclaimed_coins_but_never_claimed_ones_and_refuses_empty_scans() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (f0, f0_hex) = coinbase_to(&old_address(0), 500_000, 4);
    let (f1, f1_hex) = coinbase_to(&old_address(1), 400_000, 5);
    { let mut c = chain.lock().unwrap(); c.add_tx(&f0_hex); c.mine(Some(&f0)); c.add_tx(&f1_hex); c.mine(Some(&f1)); }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 2, "{v}");
    // Plan over coin 0 only → it is CLAIMED; coin 1 stays unclaimed.
    let (st, v) = api_post(&base, &tok, "plan/generate",
        serde_json::json!({"dial": 2, "selected_outpoints": [format!("{f0}:0")]})).await;
    assert_eq!(st, 200, "{v}");
    let rows = || -> Vec<(String, i64)> {
        let s = state.store_guard().unwrap();
        let mut stmt = s.conn().prepare("SELECT outpoint, spent_in_plan FROM utxos ORDER BY outpoint").unwrap();
        let v: Vec<(String, i64)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
            .filter_map(|r| r.ok()).collect();
        v
    };
    assert_eq!(rows().len(), 2);

    // Malicious/empty scan: the known coins vanish with NO spender in the history →
    // suspicious, nothing deleted.
    chain.lock().unwrap().hide_history = true;
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 0, "{v}");
    assert_eq!(v["suspicious"], true, "{v}");
    assert_eq!(v["pruned"], 0, "{v}");
    assert_eq!(rows().len(), 2, "both rows survive: {:?}", rows());
    assert_eq!(events_of(&state, "chain.scan_suspicious"), 1);

    // Coin 1 really spent elsewhere (a foreign tx, mined); coin 0's row stays claimed even
    // though — with our tx only in the store, never sent — the chain still shows it live.
    chain.lock().unwrap().hide_history = false;
    let (spend, spend_hex) = make_raw_tx(&[(&f1, 0)], &[("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_string(), 399_000)]);
    { let mut c = chain.lock().unwrap(); c.add_tx(&spend_hex); c.mine(Some(&spend)); }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 1, "{v}");
    assert_eq!(v["pruned"], 1, "{v}");
    assert_eq!(v["suspicious"], false, "{v}");
    assert_eq!(rows(), vec![(format!("{f0}:0"), 1)], "the unclaimed spent coin is gone; the claimed one stays claimed");
    assert_eq!(events_of(&state, "wallet.utxos_pruned"), 1);

    // And an empty scan against a store whose only rows are CLAIMED deletes nothing either
    // (and is not even suspicious: nothing unclaimed vanished).
    chain.lock().unwrap().hide_history = true;
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["suspicious"], false, "{v}");
    assert_eq!(rows(), vec![(format!("{f0}:0"), 1)]);
}

/// The count of coin rows hanging off a wallet row that is no longer active — phantoms.
fn phantom_rows(state: &Arc<AppState>) -> i64 {
    let s = state.store_guard().unwrap();
    s.conn().query_row(
        "SELECT count(*) FROM utxos u JOIN wallets w ON w.id = u.wallet_id WHERE w.active = 0",
        [], |r| r.get(0)).unwrap()
}

/// A closed history gate for the fake chain: `get_history` blocks until `open_gate`.
fn closed_gate() -> std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)> {
    std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()))
}
fn open_gate(gate: &std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>) {
    let (open, cv) = &**gate;
    *open.lock().unwrap() = true;
    cv.notify_all();
}

/// D50 (diff-review M2): a source sync whose scan is still in flight when the source
/// wallet is REPLACED must not write its results — they belong to the superseded key, and
/// once written under the now-inactive wallet ids no later scan may delete them (note 57),
/// the planner would plan them, and every build would fail. The route captures the active
/// old-wallet id set with the descriptors and refuses the write phase (409, nothing
/// recorded) when it changed; the next plan draws nothing stale. Defense in depth: a row
/// that somehow sits under a retired wallet id is invisible to the coin listing, the setup
/// status, and plan generation.
#[tokio::test]
async fn sync_in_flight_across_a_source_replace_is_refused_and_leaves_no_phantom_coins() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 41);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 1, "{v}");

    // Hold the next scan in flight…
    let gate = closed_gate();
    { let mut c = chain.lock().unwrap(); c.history_gate = Some(gate.clone()); c.history_calls = 0; }
    let sync = {
        let (b, t) = (base.clone(), tok.clone());
        tokio::spawn(async move { api_post(&b, &t, "wallets/old/sync", serde_json::json!({})).await })
    };
    wait_until("scan in flight", 15, || chain.lock().unwrap().history_calls > 0).await;
    // …replace the source with a DIFFERENT key meanwhile (no plan: allowed; the superseded
    // wallet's unclaimed coin is deleted by the replace)…
    let r = import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_THIRD, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["replaced"], 1, "{body}");
    // …then let the stale scan land.
    open_gate(&gate);
    let (st, v) = sync.await.unwrap();
    assert_eq!(st, 409, "the late write is refused: {v}");
    assert!(v["error"].as_str().unwrap().contains("source wallet changed"), "{v}");
    assert_eq!(events_of(&state, "wallet.sync_failed"), 1);
    assert_eq!(events_of(&state, "wallet.synced"), 1, "only the first sync recorded anything");
    assert_eq!(phantom_rows(&state), 0, "nothing resurrected under the retired wallet id");
    {
        let s = state.store_guard().unwrap();
        let n: i64 = s.conn().query_row("SELECT count(*) FROM utxos", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "the superseded key's coin stays gone");
    }
    // The next plan is clean: nothing stale to draw (the new key holds no coins).
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("no unspent UTXOs"), "{v}");
    // A fresh sync of the replacement key works (gate open) and finds nothing.
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 0, "{v}");
    assert_eq!(v["suspicious"], false, "{v}");

    // Defense in depth: a coin row smuggled under the RETIRED wallet id (what the pre-fix
    // late write produced) is invisible everywhere a plan could draw from.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('ph:0', 1, 'phantom', 'wpkh', 700000, 10)", []).unwrap();
    }
    assert_eq!(phantom_rows(&state), 1);
    let listed = api_get(&base, &tok, "wallets/old/utxos").await;
    assert!(listed.as_array().unwrap().is_empty(), "the listing hides the phantom: {listed}");
    let status = api_get(&base, &tok, "setup/status").await;
    assert_eq!(status["utxo_count"], 0, "{status}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 400, "the planner never sees the phantom: {v}");
    let (st, v) = api_post(&base, &tok, "plan/generate",
        serde_json::json!({"dial": 2, "selected_outpoints": ["ph:0"]})).await;
    assert_eq!(st, 400, "not even by explicit selection: {v}");
}

/// first-box-run 04: while a scan runs, `GET /wallets/old/sync/progress` says so and how
/// many addresses were asked about so far; with no scan running it answers the idle body.
/// The held scan has sent its first batch of 10 and waits for the answer. The sync answer
/// carries the scan's final count (110: the rule is tested in `chain`, `tests/scan_count.rs`).
#[tokio::test]
async fn sync_progress_reports_a_growing_count_while_a_scan_runs() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, _state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 41);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }
    assert_eq!(api_get(&base, &tok, "wallets/old/sync/progress").await, scan_idle());

    let gate = closed_gate();
    { let mut c = chain.lock().unwrap(); c.history_gate = Some(gate.clone()); c.history_calls = 0; }
    let sync = {
        let (b, t) = (base.clone(), tok.clone());
        tokio::spawn(async move { api_post(&b, &t, "wallets/old/sync", serde_json::json!({})).await })
    };
    wait_until("scan in flight", 15, || chain.lock().unwrap().history_calls > 0).await;
    let held = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!(held["running"], true, "{held}");
    assert_eq!(held["checked"], 10, "{held}");
    let started_at = held["started_at"].as_u64().unwrap();
    assert!(started_at > 1_700_000_000, "a unix time: {held}");
    assert_eq!(held["second_try"], false, "{held}");
    assert_eq!(held["last"], serde_json::Value::Null, "{held}");
    assert_eq!(held.as_object().unwrap().len(), 5, "the count, the second-try flag and the outcome before it; nothing about which addresses: {held}");

    // Answer the first batch one request at a time: each request waits at the gate that
    // was in place when it arrived. The eleventh request is the first of the second batch,
    // so the scan has then asked about 20 addresses.
    let mut gate = gate;
    for answered in 1..=10 {
        let next = closed_gate();
        chain.lock().unwrap().history_gate = Some(next.clone());
        open_gate(&gate);
        gate = next;
        wait_until("the next request", 15, || chain.lock().unwrap().history_calls > answered).await;
        let p = api_get(&base, &tok, "wallets/old/sync/progress").await;
        assert_eq!(p["running"], true, "{p}");
        assert!(p["checked"].as_u64().unwrap() >= 10, "never below the first batch: {p}");
    }
    let held = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!(held, serde_json::json!({"running": true, "checked": 20, "started_at": started_at, "second_try": false, "last": null}));

    chain.lock().unwrap().history_gate = None;
    open_gate(&gate);
    let (st, v) = sync.await.unwrap();
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["checked"], 110, "{v}");
    let over = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!((over["running"].as_bool(), over["checked"].as_u64(), over["started_at"].is_null()), (Some(false), Some(0), true), "{over}");
    assert_eq!(last_scan(&over).as_object().unwrap().len(), 3, "ok, the coin count and no failure words; nothing about which addresses: {over}");
}

/// first-box-run 04: a scan the browser stopped waiting for is still running, and the
/// progress route says so until the scan itself ends. The sync request is dropped mid-scan
/// (its task aborted, which closes the connection, as a browser abort does) while the
/// server still waits for the first batch of 10.
#[tokio::test]
async fn sync_progress_keeps_reporting_a_scan_whose_request_was_dropped() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 41);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }

    let gate = closed_gate();
    { let mut c = chain.lock().unwrap(); c.history_gate = Some(gate.clone()); c.history_calls = 0; }
    let sync = {
        let (b, t) = (base.clone(), tok.clone());
        tokio::spawn(async move { api_post(&b, &t, "wallets/old/sync", serde_json::json!({})).await })
    };
    wait_until("scan in flight", 15, || chain.lock().unwrap().history_calls > 0).await;
    sync.abort();
    assert!(sync.await.unwrap_err().is_cancelled());
    // Long enough for the server to notice the closed connection and drop the request.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let held = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!((held["running"].as_bool(), held["checked"].as_u64()), (Some(true), Some(10)), "{held}");

    // The scan ends by itself once the server answers; then nothing is running, and what
    // it found is recorded and kept as the last outcome although nobody waited for it
    // (vault-and-scan-follow-ups 02: a page loaded meanwhile is told how it ended).
    chain.lock().unwrap().history_gate = None;
    open_gate(&gate);
    let mut last = held;
    for _ in 0..300 {
        last = api_get(&base, &tok, "wallets/old/sync/progress").await;
        if last["running"] == false { break; }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!((last["running"].as_bool(), last["checked"].as_u64()), (Some(false), Some(0)), "{last}");
    assert_eq!(last_scan(&last), serde_json::json!({"ok": true, "utxos": 1, "error": null}));
    assert_eq!(coin_rows(&state), vec![(format!("{funding_txid}:0"), 500_000)]);
}

/// first-box-run 04: the progress route is refused exactly as the sync route is: 401
/// without the token, 409 with no vault open, 423 behind a locked screen.
#[tokio::test]
async fn sync_progress_requires_auth_and_an_unlocked_vault() {
    let dir = tempfile::tempdir().unwrap();
    let (base, tok, _state) = start_locked(Network::Regtest, dir.path()).await;
    let no_token = client().get(format!("{base}/api/wallets/old/sync/progress")).send().await.unwrap();
    assert_eq!(no_token.status(), 401);
    assert_eq!(get_status(&base, &tok, "wallets/old/sync/progress").await, 409);
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 409, "the sync route, for comparison: {v}");

    let (base, tok, _state, _vdir, _dir) = sending_vault_rig("bg").await;
    assert_eq!(get_status(&base, &tok, "wallets/old/sync/progress").await, 200);
    let (st, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["screen_locked"], true, "{v}");
    assert_eq!(get_status(&base, &tok, "wallets/old/sync/progress").await, 423);
    let (st, _) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 423);
}

/// The progress answer when no scan runs and none has ended in this session.
fn scan_idle() -> serde_json::Value {
    serde_json::json!({"running": false, "checked": 0, "started_at": null, "second_try": false, "last": null})
}

/// The progress answer's kept outcome with its time taken out (checked to be a unix time).
fn last_scan(progress: &serde_json::Value) -> serde_json::Value {
    let mut last = progress["last"].clone();
    let ended = last.as_object_mut().unwrap_or_else(|| panic!("no kept outcome: {progress}")).remove("ended_at");
    assert!(ended.and_then(|t| t.as_u64()).is_some_and(|t| t > 1_700_000_000), "ended_at is a unix time: {progress}");
    last
}

/// Start a sync request in the background.
fn spawn_sync(base: &str, tok: &str) -> tokio::task::JoinHandle<(u16, serde_json::Value)> {
    let (b, t) = (base.to_string(), tok.to_string());
    tokio::spawn(async move { api_post(&b, &t, "wallets/old/sync", serde_json::json!({})).await })
}

/// vault-and-scan-follow-ups 02: one source scan at a time per vault. A second sync while
/// one runs starts no scan: it waits for the running one and gets the same answer. The
/// read server sees one scan's requests (each script asked about once), the coins are
/// recorded once. (Before: `a_second_sync_while_one_runs_still_runs_and_answers`, which
/// pinned that both scans ran. What two scans side by side recorded was shown by two tests
/// that passed on that server and cannot be driven through the route any more: commit
/// `739c207`, and the ticket's Comments.)
#[tokio::test]
async fn a_second_sync_while_one_runs_starts_no_scan_and_gets_the_same_answer() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 41);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }

    let gate = closed_gate();
    { let mut c = chain.lock().unwrap(); c.history_gate = Some(gate.clone()); c.history_calls = 0; c.history_by_sh.clear(); }
    let first = spawn_sync(&base, &tok);
    wait_until("first scan in flight", 15, || chain.lock().unwrap().history_calls >= 1).await;
    let second = spawn_sync(&base, &tok);
    wait_until("the second request waits for the running scan", 15, || state.scan_requests_waiting() == 1).await;
    assert_eq!(chain.lock().unwrap().history_calls, 1, "the second request started no scan");
    let held = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!((held["running"].as_bool(), held["checked"].as_u64()), (Some(true), Some(10)), "{held}");

    chain.lock().unwrap().history_gate = None;
    open_gate(&gate);
    let (first, second) = (first.await.unwrap(), second.await.unwrap());
    assert_eq!(first, (200, serde_json::json!({"utxos": 1, "total_sats": 500_000, "pruned": 0, "suspicious": false, "checked": 110})));
    assert_eq!(second, first, "the waiting request gets the running scan's answer");
    {
        let c = chain.lock().unwrap();
        // 110 for the scan, and one more for the coin's address (how often it was used).
        assert_eq!(c.history_calls, 111, "one scan's requests, not two");
        assert_eq!(c.history_by_sh.values().filter(|asked| **asked > 1).count(), 1, "only the coin's address was asked about again");
        assert_eq!(c.history_by_sh.values().copied().max(), Some(2));
    }
    assert_eq!(events_of(&state, "wallet.synced"), 1, "recorded once");
    assert_eq!(coin_rows(&state), vec![(format!("{funding_txid}:0"), 500_000)]);
}

/// vault-and-scan-follow-ups 02: the same when the one scan fails. Both requests get the
/// failure, in the same words; the fail-closed rule stands and nothing is recorded.
#[tokio::test]
async fn a_second_sync_while_one_runs_gets_the_same_failure_and_nothing_is_recorded() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 41);
    let wpkh = wallet::derive_addresses(wallet::ScriptType::Wpkh, TPUB_OLD, Network::Regtest, &[0], 0, 10).unwrap();
    let gate = closed_gate();
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid));
      c.poison_scripthashes = wpkh.iter().map(|a| electrum_scripthash(a)).collect();
      c.history_gate = Some(gate.clone()); c.history_calls = 0; }

    let first = spawn_sync(&base, &tok);
    wait_until("first scan in flight", 15, || chain.lock().unwrap().history_calls >= 1).await;
    let second = spawn_sync(&base, &tok);
    wait_until("the second request waits for the running scan", 15, || state.scan_requests_waiting() == 1).await;
    assert_eq!(chain.lock().unwrap().history_calls, 1, "the second request started no scan");

    chain.lock().unwrap().history_gate = None;
    open_gate(&gate);
    let (first, second) = (first.await.unwrap(), second.await.unwrap());
    assert_eq!(first.0, 502, "{first:?}");
    let words = first.1["error"].as_str().unwrap().to_string();
    assert!(words.starts_with("source scan INCOMPLETE: 1 of 1 descriptor scan(s) failed (wpkh: ") && words.contains("poisoned script (test)"), "{words}");
    assert_eq!(second, first, "the waiting request gets the same failure");
    assert_eq!(events_of(&state, "wallet.sync_failed"), 1, "one scan failed, not two");
    assert_eq!(events_of(&state, "wallet.synced"), 0);
    assert_eq!(coin_rows(&state), Vec::<(String, i64)>::new(), "nothing recorded");
}

/// vault-and-scan-follow-ups 02: the server keeps the last scan's outcome for the open
/// vault and the progress route gives it when no scan runs: failed, with the words the
/// starting request got; or ok, with the coin count. While a scan runs it gives none.
#[tokio::test]
async fn sync_progress_gives_the_last_scans_outcome_when_no_scan_runs() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, _state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 41);
    let wpkh = wallet::derive_addresses(wallet::ScriptType::Wpkh, TPUB_OLD, Network::Regtest, &[0], 0, 10).unwrap();
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid));
      c.poison_scripthashes = wpkh.iter().map(|a| electrum_scripthash(a)).collect(); }
    assert_eq!(api_get(&base, &tok, "wallets/old/sync/progress").await, scan_idle(), "no scan yet");

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 502, "{v}");
    let after = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!((after["running"].as_bool(), after["checked"].as_u64()), (Some(false), Some(0)), "{after}");
    assert_eq!(last_scan(&after), serde_json::json!({"ok": false, "utxos": null, "error": v["error"]}),
        "the failure, in the words the request got");
    assert!(v["error"].as_str().unwrap().starts_with("source scan INCOMPLETE: 1 of 1 descriptor scan(s) failed (wpkh: "), "{v}");

    // The next scan, held: while it runs, the outcome before it is not given.
    let gate = closed_gate();
    { let mut c = chain.lock().unwrap(); c.poison_scripthashes.clear(); c.history_gate = Some(gate.clone()); c.history_calls = 0; }
    let sync = spawn_sync(&base, &tok);
    wait_until("scan in flight", 15, || chain.lock().unwrap().history_calls >= 1).await;
    let held = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!((held["running"].as_bool(), held["last"].is_null()), (Some(true), true), "{held}");
    chain.lock().unwrap().history_gate = None;
    open_gate(&gate);
    let (st, v) = sync.await.unwrap();
    assert_eq!(st, 200, "{v}");
    let after = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!(after["running"], false, "{after}");
    assert_eq!(last_scan(&after), serde_json::json!({"ok": true, "utxos": 1, "error": null}));
}

/// vault-and-scan-follow-ups 02: the kept outcome belongs to the open vault's session.
/// Closing the vault forgets it: another vault never sees it, and the same vault opened
/// again does not either.
#[tokio::test]
async fn closing_the_vault_forgets_the_scan_outcome_and_another_vault_never_sees_it() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, _state, _vdir, _dir) = start_vault_rig_with("one", &format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let wpkh = wallet::derive_addresses(wallet::ScriptType::Wpkh, TPUB_OLD, Network::Regtest, &[0], 0, 10).unwrap();
    chain.lock().unwrap().poison_scripthashes = wpkh.iter().map(|a| electrum_scripthash(a)).collect();
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 502, "{v}");
    let kept = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!(last_scan(&kept), serde_json::json!({"ok": false, "utxos": null, "error": v["error"]}));

    let (st, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!((st, v["screen_locked"].as_bool()), (200, Some(false)), "the vault closed: {v}");
    let (st, v) = api_post(&base, &tok, "vault/create", serde_json::json!({"name": "two", "password": BG_PW})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(api_get(&base, &tok, "wallets/old/sync/progress").await, scan_idle(), "another vault");

    let (st, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "one", "password": BG_PW})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(api_get(&base, &tok, "wallets/old/sync/progress").await, scan_idle(), "the same vault, opened again");
}

/// vault-and-scan-follow-ups 02: a scan still running when its vault is closed and opened
/// again is that vault's one scan. The progress route shows it, a sync asked for now waits
/// for it and starts none, and what it found is recorded once. It began before the close,
/// so it leaves no outcome behind.
#[tokio::test]
async fn a_sync_after_the_vault_was_closed_and_opened_again_waits_for_the_scan_still_running() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _vdir, _dir) = start_vault_rig_with("one", &format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 41);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }

    let gate = closed_gate();
    { let mut c = chain.lock().unwrap(); c.history_gate = Some(gate.clone()); c.history_calls = 0; }
    let first = spawn_sync(&base, &tok);
    wait_until("scan in flight", 15, || chain.lock().unwrap().history_calls >= 1).await;
    let (st, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!((st, v["screen_locked"].as_bool()), (200, Some(false)), "the vault closed: {v}");
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "one", "password": BG_PW})).await;
    assert_eq!(st, 200, "{v}");

    let held = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!((held["running"].as_bool(), held["checked"].as_u64()), (Some(true), Some(10)), "{held}");
    let second = spawn_sync(&base, &tok);
    wait_until("the second request waits for the running scan", 15, || state.scan_requests_waiting() == 1).await;
    assert_eq!(chain.lock().unwrap().history_calls, 1, "the second request started no scan");

    chain.lock().unwrap().history_gate = None;
    open_gate(&gate);
    let (first, second) = (first.await.unwrap(), second.await.unwrap());
    assert_eq!(first, (200, serde_json::json!({"utxos": 1, "total_sats": 500_000, "pruned": 0, "suspicious": false, "checked": 110})));
    assert_eq!(second, first);
    assert_eq!(chain.lock().unwrap().history_calls, 111, "one scan's requests");
    assert_eq!(coin_rows(&state), vec![(format!("{funding_txid}:0"), 500_000)]);
    assert_eq!(api_get(&base, &tok, "wallets/old/sync/progress").await, scan_idle(), "no outcome of a scan from before the close");
}

/// vault-and-scan-follow-ups 02: a sync asked for after the source was replaced does not
/// wait for the scan of the key it replaced (that scan can only be refused): it scans the
/// new key itself. The refused scan, ending later, does not take the kept outcome.
#[tokio::test]
async fn a_sync_of_a_replaced_source_does_not_wait_for_the_scan_of_the_old_key() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 41);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }

    let gate = closed_gate();
    { let mut c = chain.lock().unwrap(); c.history_gate = Some(gate.clone()); c.history_calls = 0; }
    let old_scan = spawn_sync(&base, &tok);
    wait_until("scan in flight", 15, || chain.lock().unwrap().history_calls > 0).await;
    let r = import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_THIRD, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 200);
    chain.lock().unwrap().history_gate = None; // the old key's scan still waits at its own gate

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!((st, v["utxos"].as_u64(), v["checked"].as_u64()), (200, Some(0), Some(100)), "the new key's own scan: {v}");

    open_gate(&gate);
    let (st, v) = old_scan.await.unwrap();
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("source wallet changed"), "{v}");
    let after = api_get(&base, &tok, "wallets/old/sync/progress").await;
    assert_eq!(after["running"], false, "{after}");
    assert_eq!(last_scan(&after), serde_json::json!({"ok": true, "utxos": 0, "error": null}), "the new key's scan is the last one");
    assert_eq!(coin_rows(&state), Vec::<(String, i64)>::new());
}

/// The source's coin rows as recorded, in outpoint order.
fn coin_rows(state: &Arc<AppState>) -> Vec<(String, i64)> {
    let s = state.store_guard().unwrap();
    let mut stmt = s.conn().prepare("SELECT outpoint, amount_sats FROM utxos ORDER BY outpoint").unwrap();
    let rows: Vec<(String, i64)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().filter_map(|r| r.ok()).collect();
    rows
}

/// Start a scan with `start` and hold it once the read server has answered its first two
/// history requests (addresses 0 and 1 of the first descriptor): it has read those and
/// waits at the gate returned. Requests of other scans flow freely meanwhile.
async fn held_after_two_addresses<T>(
    chain: &SharedChain, start: impl FnOnce() -> T,
) -> (T, std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>) {
    let mut gate = closed_gate();
    { let mut c = chain.lock().unwrap(); c.history_gate = Some(gate.clone()); c.history_calls = 0; }
    let scan = start();
    wait_until("the scan in flight", 15, || chain.lock().unwrap().history_calls >= 1).await;
    for answered in 1..=2 {
        let next = closed_gate();
        chain.lock().unwrap().history_gate = Some(next.clone());
        open_gate(&gate);
        gate = next;
        wait_until("the scan's next request", 15, || chain.lock().unwrap().history_calls > answered).await;
    }
    chain.lock().unwrap().history_gate = None;
    (scan, gate)
}

/// The words a scan answers when its list was not recorded (D155).
const SCAN_NOT_RECORDED: &str = "This scan was not recorded: the coin list changed while it read the chain, and neither the scan nor the list is known to be the newer. Scan again for a list that is up to date. While a transaction is being watched, the migration refreshes the list itself about every minute.";

/// A source of one coin X at address 0, a plan of one transaction spending it, signed.
/// Returns X's txid, the planned transaction's id and its txid.
async fn one_coin_plan_signed(chain: &SharedChain, base: &str, tok: &str, state: &Arc<AppState>, tag: u8) -> (String, i64, String) {
    import_both_wallets(base, tok).await;
    let (x, x_hex) = coinbase_to(&old_address(0), 500_000, tag);
    { let mut c = chain.lock().unwrap(); c.add_tx(&x_hex); c.mine(Some(&x)); }
    let (st, v) = api_post(base, tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(base, tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let id: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT id FROM planned_txs ORDER BY seq LIMIT 1", [], |r| r.get(0)).unwrap()
    };
    let (txid, _hex) = seed_signed_with_real_tx(state, id, &x);
    (x, id, txid)
}

/// vault-and-scan-follow-ups 07: a scan the user started reads the address of coin X and is
/// held. The plan's transaction spending X is sent and mined, and a beat confirms it: X's
/// row is gone. The held scan ends after that with X still in its list. Its list is older
/// than what is recorded, so it is not written: X does not come back as a coin to plan
/// with, and the scan's answer says so in plain words, with the recorded list's numbers.
#[tokio::test]
async fn a_user_scan_that_read_a_coin_before_the_beat_confirmed_its_spend_does_not_put_it_back() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    let (_x, id, txid) = one_coin_plan_signed(&chain, &base, &tok, &state, 81).await;

    let (held_scan, gate) = held_after_two_addresses(&chain, || spawn_sync(&base, &tok)).await;

    // The transaction is sent, mined, and confirmed by the next beat (regtest: one block).
    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    chain.lock().unwrap().mine(Some(&txid));
    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(tx_watch(&state, id).0, "confirmed", "{v}");
    assert_eq!(coin_rows(&state), Vec::<(String, i64)>::new(), "the spent coin's row is gone");

    open_gate(&gate);
    let (st, v) = held_scan.await.unwrap();
    assert_eq!(coin_rows(&state), Vec::<(String, i64)>::new(), "the spent coin is not back");
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["not_recorded"], SCAN_NOT_RECORDED, "{v}");
    assert_eq!((v["utxos"].as_u64(), v["total_sats"].as_u64(), v["pruned"].as_u64(), v["suspicious"].as_bool()),
        (Some(0), Some(0), Some(0), Some(false)), "the recorded list's numbers, not this scan's: {v}");
    assert_eq!(api_get(&base, &tok, "wallets/old/utxos").await, serde_json::json!([]), "nor in the list the page reads");
    assert_eq!(events_of(&state, "chain.scan_suspicious"), 0);
    assert_eq!(event_details(&state, "wallet.scan_not_recorded"),
        vec!["a scan the user started ended after the coin list had changed — its list was not recorded".to_string()]);
}

/// vault-and-scan-follow-ups 07, the mirror: the beat's own scan reads addresses 0 and 1
/// and is held. Coin Y then arrives at address 1 and a scan the user started records it.
/// The beat's scan ends after that without Y in its list. Its list is not written, so Y
/// (which it never saw, and for which it has no spender) is not called suspicious. The
/// beat itself is not stopped: it confirms the transaction it was watching.
#[tokio::test]
async fn a_beat_scan_that_ends_after_a_user_scan_recorded_writes_nothing_and_still_confirms() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    let (_x, id, txid) = one_coin_plan_signed(&chain, &base, &tok, &state, 82).await;
    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    chain.lock().unwrap().mine(Some(&txid));

    let (held_beat, gate) = held_after_two_addresses(&chain, || {
        let (b, t) = (base.clone(), tok.clone());
        tokio::spawn(async move { api_post(&b, &t, "engine/tick", serde_json::json!({})).await })
    }).await;

    let (y, y_hex) = coinbase_to(&old_address(1), 400_000, 83);
    { let mut c = chain.lock().unwrap(); c.add_tx(&y_hex); c.mine(Some(&y)); }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!((v["utxos"].as_u64(), v["suspicious"].as_bool(), v.get("not_recorded")), (Some(1), Some(false), None), "the user's scan: {v}");

    open_gate(&gate);
    let (st, v) = held_beat.await.unwrap();
    assert_eq!(st, 200, "{v}");
    assert_eq!(events_of(&state, "chain.scan_suspicious"), 0, "no false alarm about the coin the beat never saw");
    assert_eq!(event_details(&state, "wallet.scan_not_recorded"),
        vec!["the beat's scan ended after the coin list had changed — its list was not recorded; the beat went on with what it read".to_string()]);
    assert_eq!(tx_watch(&state, id).0, "confirmed", "the beat still confirmed its transaction: {v}");
    assert_eq!(coin_rows(&state), vec![(format!("{y}:0"), 400_000)], "the user's newer list, less the confirmed input");
}

/// A source of one coin F at address 0 and a plan of one transaction spending it, which
/// has lost to a competing transaction X: a scan the user started read address 0 while F
/// was unspent and is held (the first two values returned); then X, which spends F
/// elsewhere, was mined, and the plan's own transaction is marked conflicted, as a beat
/// that saw X would mark it. Returns the held scan, its gate, and F's outpoint.
async fn held_scan_over_a_coin_lost_to_a_competitor(
    chain: &SharedChain, base: &str, tok: &str, state: &Arc<AppState>, tag: u8,
) -> (tokio::task::JoinHandle<(u16, serde_json::Value)>, std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>, String) {
    import_both_wallets(base, tok).await;
    let (f, f_hex) = coinbase_to(&old_address(0), 500_000, tag);
    { let mut c = chain.lock().unwrap(); c.add_tx(&f_hex); c.mine(Some(&f)); }
    let (st, v) = api_post(base, tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!((st, v["utxos"].as_u64()), (200, Some(1)), "{v}");
    let (st, v) = api_post(base, tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!((st, v["tx_count"].as_u64()), (200, Some(1)), "{v}");
    let id = plan_ids(state)[0];
    assert_eq!(coin_rows(state), vec![(format!("{f}:0"), 500_000)]);

    let (held_scan, gate) = held_after_two_addresses(chain, || spawn_sync(base, tok)).await;

    // The plan's transaction A (never mined) and the competitor X, which is.
    let (ours, ours_hex) = seed_signed_with_real_tx(state, id, &f);
    let (x, x_hex) = make_raw_tx(&[(&f, 0)], &[("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_string(), 499_000)]);
    { let mut c = chain.lock().unwrap(); c.add_tx(&ours_hex); c.add_tx(&x_hex); c.mine(Some(&x)); }
    state.store_guard().unwrap().conn().execute(
        "UPDATE planned_txs SET state = 'conflicted', txid = ?1 WHERE id = ?2", rusqlite::params![ours, id]).unwrap();
    (held_scan, gate, format!("{f}:0"))
}

/// Code review 2, finding 3: a coin's row is removed because a competing transaction that
/// spends it is proven confirmed (the reset with the acknowledgement). A scan the user
/// started read the coin as unspent before that and ends after it. Its list is older than
/// the removal, so it is not written: the dead coin does not come back as a coin to plan
/// with. The next scan is recorded.
#[tokio::test]
async fn a_scan_that_read_a_coin_before_its_plan_was_reset_over_a_dead_conflict_does_not_put_it_back() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    let (held_scan, gate, _coin) = held_scan_over_a_coin_lost_to_a_competitor(&chain, &base, &tok, &state, 86).await;

    let (st, v) = api_post(&base, &tok, "plan/reset", serde_json::json!({"acknowledge_dead_conflicts": true})).await;
    assert_eq!((st, v["released"].as_array().map(Vec::len)), (200, Some(1)), "{v}");
    assert_eq!(coin_rows(&state), Vec::<(String, i64)>::new(), "the dead coin's row is gone");

    open_gate(&gate);
    let (st, v) = held_scan.await.unwrap();
    assert_eq!(coin_rows(&state), Vec::<(String, i64)>::new(), "the dead coin is not back");
    assert_eq!((st, v["not_recorded"].as_str(), v["utxos"].as_u64()), (200, Some(SCAN_NOT_RECORDED), Some(0)), "{v}");
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!((st, v["utxos"].as_u64(), v.get("not_recorded")), (200, Some(0), None), "the next scan is recorded: {v}");
}

/// The same for the other route that removes such a coin: `/plan/complete` with the
/// acknowledgement. No beat scans after a completed plan, so a coin written back here
/// would have stayed until the user scanned again.
#[tokio::test]
async fn a_scan_that_read_a_coin_before_its_plan_was_completed_over_a_dead_conflict_does_not_put_it_back() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    let (held_scan, gate, _coin) = held_scan_over_a_coin_lost_to_a_competitor(&chain, &base, &tok, &state, 87).await;

    let (st, v) = api_post(&base, &tok, "plan/complete", serde_json::json!({"acknowledge_dead_conflicts": true})).await;
    assert_eq!((st, v["completed"].as_bool(), v["released"].as_array().map(Vec::len)), (200, Some(true), Some(1)), "{v}");
    assert_eq!(coin_rows(&state), Vec::<(String, i64)>::new(), "the dead coin's row is gone");

    open_gate(&gate);
    let (st, v) = held_scan.await.unwrap();
    assert_eq!(coin_rows(&state), Vec::<(String, i64)>::new(), "the dead coin is not back");
    assert_eq!((st, v["not_recorded"].as_str(), v["utxos"].as_u64()), (200, Some(SCAN_NOT_RECORDED), Some(0)), "{v}");
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!((st, v["utxos"].as_u64(), v.get("not_recorded")), (200, Some(0), None), "the next scan is recorded: {v}");
}

/// Code review 2, finding 4 (D155): the removal of a confirmed transaction's inputs counts
/// as a change of the list by itself, also on a beat whose own scan recorded no complete
/// list. A source of four address types; the coin X is on the first one scanned. A scan
/// the user started reads X's address and is held. One address type then fails for the
/// beat, so its scans are partial: they prune nothing and do not move the count. The beat
/// still confirms the transaction that spends X and removes X's row. The held scan ends
/// after that: X is not written back.
#[tokio::test]
async fn a_beat_whose_scan_was_partial_still_stops_an_older_user_scan_when_it_removes_confirmed_inputs() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "all"})).await.status(), 200);
    assert_eq!(import(&base, &tok, "new", serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh"})).await.status(), 200);
    // Legacy is the first address type a scan reads.
    let legacy = wallet::derive_addresses(wallet::ScriptType::Pkh, TPUB_OLD, Network::Regtest, &[0], 0, 1).unwrap();
    let (x, x_hex) = coinbase_to(&legacy[0], 500_000, 88);
    { let mut c = chain.lock().unwrap(); c.add_tx(&x_hex); c.mine(Some(&x)); }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!((st, v["utxos"].as_u64()), (200, Some(1)), "{v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!((st, v["tx_count"].as_u64()), (200, Some(1)), "{v}");
    let id = plan_ids(&state)[0];
    let (txid, _hex) = seed_signed_with_real_tx(&state, id, &x);

    let (held_scan, gate) = held_after_two_addresses(&chain, || spawn_sync(&base, &tok)).await;

    // From here on the read server fails on one address type: every beat's scan is partial.
    chain.lock().unwrap().poison_scripthashes = first_scripthashes(wallet::ScriptType::ShWpkh);
    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    chain.lock().unwrap().mine(Some(&txid));
    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(tx_watch(&state, id).0, "confirmed", "{v}");
    assert_eq!(coin_rows(&state), Vec::<(String, i64)>::new(), "the spent coin's row is gone");
    assert_eq!(events_of(&state, "wallet.synced"), 1, "no complete scan was recorded since the user's first");

    // The read server is well again, so the held scan itself is complete.
    chain.lock().unwrap().poison_scripthashes.clear();
    open_gate(&gate);
    let (st, v) = held_scan.await.unwrap();
    assert_eq!(coin_rows(&state), Vec::<(String, i64)>::new(), "the spent coin is not back");
    assert_eq!((st, v["not_recorded"].as_str(), v["utxos"].as_u64()), (200, Some(SCAN_NOT_RECORDED), Some(0)), "{v}");
}

/// Code review 2, finding 4 (D155): the same removal when it is made as the vault opens. A
/// scan the user started reads coin X's address and is held. The transaction that spends X
/// is sent and mined; the vault is closed before a beat has removed X's row, and its file
/// then holds what a beat interrupted right after it confirmed leaves: the transaction
/// confirmed, X's row still claimed. The vault is opened again, which removes the row.
/// The held scan, from before the close, ends after that: X is not written back.
#[tokio::test]
async fn a_scan_from_before_the_vault_closed_does_not_put_back_a_coin_removed_as_it_opened_again() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, vdir, _dir) = start_vault_rig_with("held", &format!("tcp://127.0.0.1:{port}")).await;
    let (x, id, txid) = one_coin_plan_signed(&chain, &base, &tok, &state, 89).await;

    let (held_scan, gate) = held_after_two_addresses(&chain, || spawn_sync(&base, &tok)).await;

    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    chain.lock().unwrap().mine(Some(&txid));
    let (st, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!((st, v["screen_locked"].as_bool()), (200, Some(false)), "the vault is closed: {v}");
    {
        // No interface marks a transaction confirmed in a closed vault.
        let closed = Store::open_existing(&vdir.join("held.db"), PW).unwrap();
        closed.conn().execute("UPDATE planned_txs SET state = 'confirmed' WHERE id = ?1", [id]).unwrap();
        let claimed: i64 = closed.conn().query_row("SELECT spent_in_plan FROM utxos WHERE outpoint = ?1", [format!("{x}:0")], |r| r.get(0)).unwrap();
        assert_eq!(claimed, 1, "the coin's row is still there, claimed");
    }
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "held", "password": PW})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(coin_rows(&state), Vec::<(String, i64)>::new(), "opening removed the confirmed transaction's input");

    open_gate(&gate);
    let (st, v) = held_scan.await.unwrap();
    assert_eq!(coin_rows(&state), Vec::<(String, i64)>::new(), "the spent coin is not back");
    assert_eq!((st, v["not_recorded"].as_str(), v["utxos"].as_u64()), (200, Some(SCAN_NOT_RECORDED), Some(0)), "{v}");
}

/// Code review 2, finding 4 (D155): a scan whose first try of the first address type is
/// interrupted throws away what it read and begins to read again, so it notes the list's
/// count again. Here the list changes during the first try (a beat removes a confirmed
/// transaction's input, with no scan of its own). Everything the second try reads is read
/// after that change, so the scan is recorded.
#[tokio::test]
async fn a_scan_that_starts_over_after_the_list_changed_is_recorded() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (x, x_hex) = coinbase_to(&old_address(0), 500_000, 90);
    let (w, w_hex) = coinbase_to(&old_address(3), 400_000, 91);
    { let mut c = chain.lock().unwrap(); c.add_tx(&x_hex); c.mine(Some(&x)); c.add_tx(&w_hex); c.mine(Some(&w)); }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!((st, v["utxos"].as_u64()), (200, Some(2)), "{v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!((st, v["tx_count"].as_u64()), (200, Some(2)), "{v}");
    let spends_x: i64 = state.store_guard().unwrap().conn()
        .query_row("SELECT id FROM planned_txs WHERE spec LIKE ?1", [format!("%{x}:0%")], |r| r.get(0)).unwrap();

    // The scan's first try gets no answer: its connection and the client's own reconnect.
    state.set_scan_request_timeout_secs(1);
    let connections_before = {
        let mut c = chain.lock().unwrap();
        c.silent_history_connections = c.connections + 2;
        c.connections
    };
    let scan = spawn_sync(&base, &tok);
    wait_until("the scan's first try has connected", 15, || chain.lock().unwrap().connections > connections_before).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(events_of(&state, "wallet.sync_second_try"), 0, "the first try is still waiting");

    // Meanwhile the list changes: a beat finds a confirmed transaction whose input is still
    // recorded and removes it. (No interface confirms a transaction without the chain.)
    state.store_guard().unwrap().conn().execute(
        "UPDATE planned_txs SET state = 'confirmed', txid = 'c0' WHERE id = ?1", [spends_x]).unwrap();
    let connections_at_the_beat = chain.lock().unwrap().connections;
    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(coin_rows(&state), vec![(format!("{w}:0"), 400_000)], "the beat removed the confirmed input");
    assert_eq!(chain.lock().unwrap().connections, connections_at_the_beat, "that beat asked the read server nothing");
    assert_eq!(events_of(&state, "wallet.sync_second_try"), 0, "the list changed during the first try");

    let (st, v) = scan.await.unwrap();
    assert_eq!(events_of(&state, "wallet.sync_second_try"), 1, "the scan was tried a second time");
    assert_eq!((st, v.get("not_recorded")), (200, None), "the second try read everything after the change: {v}");
    assert_eq!(events_of(&state, "wallet.synced"), 2, "{v}");
    assert_eq!(events_of(&state, "wallet.scan_not_recorded"), 0);
}

/// vault-and-scan-follow-ups 07, the question it asks first: what happens to a plan made
/// over a coin that is recorded but already spent (a phantom). Coin X is spent elsewhere
/// after the last scan; coin W is fine. The plan is made over both. X's transaction cannot
/// be built, so it cannot be signed, so the plan cannot be started: nothing of it is sent.
/// A scan does not remove X while the plan claims it. The way out is to reset the plan and
/// scan: X is then removed and a new plan holds W only.
#[tokio::test]
async fn a_plan_over_a_coin_that_is_already_spent_cannot_be_built_or_started_until_it_is_reset() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (x, x_hex) = coinbase_to(&old_address(0), 500_000, 84);
    let (w, w_hex) = coinbase_to(&old_address(3), 400_000, 85);
    { let mut c = chain.lock().unwrap(); c.add_tx(&x_hex); c.mine(Some(&x)); c.add_tx(&w_hex); c.mine(Some(&w)); }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (spend, spend_hex) = make_raw_tx(&[(&x, 0)], &[("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_string(), 499_000)]);
    { let mut c = chain.lock().unwrap(); c.add_tx(&spend_hex); c.mine(Some(&spend)); }

    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "the plan is made: nothing checks a recorded coin against the chain here: {v}");
    assert_eq!(v["tx_count"], 2, "{v}");
    let tx_spending = |coin: &str| -> i64 {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT id FROM planned_txs WHERE spec LIKE ?1", [format!("%{coin}:0%")], |r| r.get(0)).unwrap()
    };
    let (phantom_tx, good_tx) = (tx_spending(&x), tx_spending(&w));

    let (st, v) = api_post(&base, &tok, &format!("txs/{phantom_tx}/build"), serde_json::json!({})).await;
    // D157: the answer says what happened and what to do, and names the coin.
    let spent_words = format!("This coin was spent outside this migration after the last scan: reset the plan \
        (Edit plan…), scan the source, plan again. Coin {x}:0");
    assert_eq!((st, v["error"].as_str()), (400, Some(spent_words.as_str())), "{v}");
    assert_eq!(tx_watch(&state, phantom_tx).0, "queued", "back in the queue, not failed");
    // The log entry says the same; the library's own words are kept beside them, not in them.
    assert_eq!(event_details(&state, "tx.build_failed"), vec![format!(
        "id={phantom_tx} cause=coin_spent lib=bdk wallet error: add_utxo {x}:0: UTXO not found in the internal database \
         for txid: {x} with vout: 0 err={spent_words}")]);
    // What the page shows as the transaction's last answer is the plain words alone.
    let journey = api_get(&base, &tok, "plan/journey").await;
    let last_errors: Vec<&str> = journey["txs"].as_array().unwrap().iter().filter_map(|t| t["last_error"].as_str()).collect();
    assert_eq!(last_errors, vec![spent_words.as_str()], "{journey}");
    // The diagnostic log, the one made to be shared, keeps the library's words and not the coin.
    let r = client().get(format!("{base}/api/events/export/diagnostic")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200, "the file's last check finds nothing of the migration in it");
    let diagnostic: serde_json::Value = r.json().await.unwrap();
    let shared: Vec<&str> = diagnostic["events"].as_array().unwrap().iter()
        .filter(|e| e["kind"] == "tx.build_failed").filter_map(|e| e["detail"].as_str()).collect();
    assert_eq!(shared.len(), 1, "{diagnostic}");
    assert!(shared[0].contains("UTXO not found in the internal database") && shared[0].contains("spent outside this migration")
        && !shared[0].contains(x.as_str()), "{}", shared[0]);
    // The plan cannot be started while a transaction is unsigned: nothing of it is sent.
    let (st, v) = api_post(&base, &tok, "plan/start", serde_json::json!({})).await;
    assert_eq!((st, v["error"].as_str()), (409, Some(
        "plan 1 cannot be started: 2 transaction(s) still need a signature (2 queued) — sign every transaction, then start")), "{v}");
    // The other transaction builds: the failure is that one transaction's.
    let (st, v) = api_post(&base, &tok, &format!("txs/{good_tx}/build"), serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(tx_watch(&state, good_tx).0, "awaiting_signature");

    // A scan does not remove the coin now: it is claimed by the plan.
    let both = { let mut r = vec![(format!("{x}:0"), 500_000), (format!("{w}:0"), 400_000)]; r.sort(); r };
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!((st, v["utxos"].as_u64(), v["pruned"].as_u64()), (200, Some(1), Some(0)), "{v}");
    assert_eq!(coin_rows(&state), both);
    let (st, v) = api_post(&base, &tok, &format!("txs/{phantom_tx}/build"), serde_json::json!({})).await;
    assert_eq!((st, v["error"].as_str()), (400, Some(spent_words.as_str())), "and its transaction still cannot be built: {v}");
    // Prepare transactions (the batch) gives the same words, and the cause as a field of its own.
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["failed"], serde_json::json!([{"id": phantom_tx, "error": spent_words, "cause": "coin_spent"}]), "{v}");
    let line: Vec<_> = v["batch"]["items"].as_array().unwrap().iter()
        .map(|i| (i["id"].as_i64(), i["status"].as_str(), i["cause"].as_str(), i["reason"].as_str())).collect();
    assert_eq!(line, vec![(Some(phantom_tx), Some("failed"), Some("coin_spent"), Some(spent_words.as_str()))], "{v}");

    // The way out: reset the plan (nothing of it was sent), scan, plan again.
    let (st, v) = api_post(&base, &tok, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!((st, v["utxos"].as_u64(), v["pruned"].as_u64(), v["suspicious"].as_bool()), (200, Some(1), Some(1), Some(false)), "{v}");
    assert_eq!(coin_rows(&state), vec![(format!("{w}:0"), 400_000)], "the spent coin is removed once no plan claims it");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!((st, v["tx_count"].as_u64()), (200, Some(1)), "{v}");
    // The old plan's batch, with its failed line, is not the new plan's.
    let g = api_get(&base, &tok, "txs/build-all").await;
    assert_eq!(g["batch"], serde_json::Value::Null, "{g}");
    // The new plan builds.
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!((st, v["count"].as_u64(), v["failed"].as_array().map(Vec::len)), (200, Some(1), Some(0)), "{v}");
    assert_eq!(v["batch"]["items"][0]["cause"], serde_json::Value::Null, "{v}");
}

/// D157: only a spend the build's own scan saw is called a spend. A coin the read server
/// does not show, with no transaction spending it, keeps the wallet library's words (a
/// server that hides history is not a spend), and a scan that fails keeps the scan's words
/// ("could not check" is never "spent").
#[tokio::test]
async fn a_build_that_fails_for_another_reason_keeps_its_own_words() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (x, x_hex) = coinbase_to(&old_address(0), 500_000, 84);
    { let mut c = chain.lock().unwrap(); c.add_tx(&x_hex); c.mine(Some(&x)); }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!((st, v["tx_count"].as_u64()), (200, Some(1)), "{v}");
    let id = plan_ids(&state)[0];

    // The read server shows nothing at all: the coin is not there, and neither is a spender.
    chain.lock().unwrap().hide_history = true;
    let library_words = format!("bdk wallet error: add_utxo {x}:0: UTXO not found in the internal database for txid: {x} with vout: 0");
    let (st, v) = api_post(&base, &tok, &format!("txs/{id}/build"), serde_json::json!({})).await;
    assert_eq!((st, v["error"].as_str()), (400, Some(library_words.as_str())), "{v}");
    assert_eq!(event_details(&state, "tx.build_failed"), vec![format!("id={id} err={library_words}")]);
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["failed"], serde_json::json!([{"id": id, "error": library_words}]), "no cause is named: {v}");
    assert_eq!(v["batch"]["items"][0]["cause"], serde_json::Value::Null, "{v}");

    // The read server fails on the coin's address: the build could not check anything.
    { let mut c = chain.lock().unwrap(); c.hide_history = false; c.poison_scripthashes = [electrum_scripthash(&old_address(0))].into_iter().collect(); }
    let (st, v) = api_post(&base, &tok, &format!("txs/{id}/build"), serde_json::json!({})).await;
    let words = v["error"].as_str().unwrap().to_string();
    assert!(st == 500 && !words.contains("spent") && !words.contains("Edit plan"), "the scan's own failure, as before: {st} {v}");
    assert_eq!(tx_watch(&state, id).0, "queued");

    // The coin is spent, by a transaction this vault itself sent (recorded as a planned
    // transaction's txid): not "outside this migration", so that is not said.
    let (spend, spend_hex) = make_raw_tx(&[(&x, 0)], &[("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_string(), 499_000)]);
    // The spend is not in a block yet: a spender in the mempool counts, as it does for a scan.
    { let mut c = chain.lock().unwrap(); c.poison_scripthashes.clear(); c.add_tx(&spend_hex); }
    { state.store_guard().unwrap().conn().execute("UPDATE planned_txs SET txid = ?1 WHERE id = ?2", rusqlite::params![spend, id]).unwrap(); }
    let (st, v) = api_post(&base, &tok, &format!("txs/{id}/build"), serde_json::json!({})).await;
    assert_eq!((st, v["error"].as_str()), (400, Some(library_words.as_str())), "{v}");
    assert_eq!(event_details(&state, "tx.build_failed").last().map(String::as_str), Some(format!("id={id} err={library_words}").as_str()));
    // The same spend, once it is nobody's here: now it is a coin spent outside the migration.
    { state.store_guard().unwrap().conn().execute("UPDATE planned_txs SET txid = NULL WHERE id = ?1", [id]).unwrap(); }
    let (st, v) = api_post(&base, &tok, &format!("txs/{id}/build"), serde_json::json!({})).await;
    assert_eq!((st, v["error"].as_str()), (400, Some(format!("This coin was spent outside this migration after the last scan: \
        reset the plan (Edit plan…), scan the source, plan again. Coin {x}:0").as_str())), "{v}");
}

/// D50, the scheduler's own sync (the active-wallet guard of the coin list's write): a heartbeat scan held
/// in flight across a SAME-KEY source re-import (allowed mid-plan — it only adds a
/// fingerprint) carries rows tagged with the retired wallet id; writing them would
/// re-anchor the plan's claimed coin back onto the inactive row, where the planner and the
/// build path could no longer see it. The guard refuses rows for inactive wallets, so the
/// coin stays on the active row. Driven by the REAL heartbeat with one beat in flight.
#[tokio::test]
async fn heartbeat_sync_in_flight_across_a_same_key_reimport_keeps_coins_on_the_active_wallet() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 42);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let id: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT id FROM planned_txs ORDER BY seq LIMIT 1", [], |r| r.get(0)).unwrap()
    };
    let (txid, _hex) = seed_signed_with_real_tx(&state, id, &funding_txid);
    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    let coin_wallet = || -> i64 {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT wallet_id FROM utxos WHERE outpoint = ?1",
            [format!("{funding_txid}:0")], |r| r.get(0)).unwrap()
    };
    let active_old = || -> i64 {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT id FROM wallets WHERE role='old' AND active=1", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(coin_wallet(), active_old());

    // The heartbeat's confirm pass scans the source every beat while the tx is
    // broadcasting; hold that scan in flight.
    let gate = closed_gate();
    { let mut c = chain.lock().unwrap(); c.history_gate = Some(gate.clone()); c.history_calls = 0; }
    server::scheduler::spawn(state.clone(), std::time::Duration::from_secs(2));
    wait_until("the beat's scan in flight", 20, || chain.lock().unwrap().history_calls > 0).await;
    assert!(state.scheduler_last_beat_age().is_none(), "the first beat is still running");
    // Same-key re-import mid-plan (fingerprint fix): the claimed coin moves to the new row.
    let r = import(&base, &tok, "old",
        serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh", "fingerprint": "976d1a60"})).await;
    assert_eq!(r.status(), 200, "same-key re-import is allowed mid-plan");
    let new_active = active_old();
    assert_eq!(coin_wallet(), new_active, "re-anchored onto the new active row");
    assert_eq!(phantom_rows(&state), 0);
    // Let the stale beat land and finish.
    open_gate(&gate);
    wait_until("the held beat completed", 30, || state.scheduler_last_beat_age().is_some()).await;
    assert_eq!(coin_wallet(), new_active, "the late upsert (tagged with the retired id) was refused");
    assert_eq!(phantom_rows(&state), 0, "no coin hangs off the retired wallet row");
    {
        let s = state.store_guard().unwrap();
        let claimed: i64 = s.conn().query_row("SELECT spent_in_plan FROM utxos WHERE outpoint = ?1",
            [format!("{funding_txid}:0")], |r| r.get(0)).unwrap();
        assert_eq!(claimed, 1, "the plan's claim is intact");
    }
}

/// F4 / §7 note 33: the manual confirm route exists only on regtest (404 elsewhere — it
/// flips state with zero chain access) and, on regtest, is refused while the engine is
/// paused (the UI promises "confirmations are frozen").
#[tokio::test]
async fn manual_confirm_is_regtest_only_and_refused_while_paused() {
    // Off-regtest: the route does not exist.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(store, Network::Signet, tok.clone(), server::ChainSettings {
        electrum_url: Some("tcp://127.0.0.1:1".into()), tor_enabled: Some(false), ..Default::default()
    }));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    let (id, _) = seed_two_tx_plan(&state);
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='broadcasting', txid='ab' WHERE id=?1", [id]).unwrap();
    }
    let (st, v) = api_post(&base, &tok, &format!("txs/{id}/confirm"), serde_json::json!({})).await;
    assert_eq!(st, 404, "{v}");
    assert!(v["error"].as_str().unwrap().contains("regtest"), "{v}");
    assert_eq!(tx_row(&state, id).0, "broadcasting", "untouched");

    // Regtest: refused while paused, allowed once resumed.
    let (base, tok, state, _dir) = start_offline().await;
    let (id, _) = seed_two_tx_plan(&state);
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='broadcasting', txid='ab' WHERE id=?1", [id]).unwrap();
    }
    let (st, _) = api_post(&base, &tok, "engine/pause", serde_json::json!({})).await;
    assert_eq!(st, 200);
    let (st, v) = api_post(&base, &tok, &format!("txs/{id}/confirm"), serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().to_lowercase().contains("paused"), "{v}");
    assert_eq!(tx_row(&state, id).0, "broadcasting", "frozen while paused");
    let (st, _) = api_post(&base, &tok, "engine/resume", serde_json::json!({})).await;
    assert_eq!(st, 200);
    let (st, v) = api_post(&base, &tok, &format!("txs/{id}/confirm"), serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(tx_row(&state, id).0, "confirmed");
}

/// Put tx `id` into `signed` with a real raw tx and an explicit window (no txid persisted —
/// the pass computes it from the blob). Returns (txid, hex).
fn seed_signed_with_window(state: &Arc<AppState>, id: i64, prev_tag: &str, nb: i64, na: i64) -> (String, String) {
    let (txid, hex) = seed_signed_with_real_tx(state, id, prev_tag);
    let s = state.store_guard().unwrap();
    s.conn().execute(
        "UPDATE planned_txs SET not_before=?1, not_after=?2 WHERE id=?3",
        rusqlite::params![nb, na, id]).unwrap();
    (txid, hex)
}

/// Audit F6 + §5 gap 2 over HTTP: a plan whose schedule fell behind (one lapsed window, one
/// opened window, one future window) is re-anchored by the manual tick — the whole remaining
/// schedule shifts so the earliest window opens now, gaps preserved — and exactly ONE tx goes
/// out. A second tick right away sends nothing (the next window is hours away) instead of
/// draining the backlog.
#[tokio::test]
async fn manual_tick_reanchors_backlog_and_sends_exactly_one() {
    let txs = shared(std::collections::HashMap::new());
    let history = shared(std::collections::HashMap::new());
    let sent = shared(Vec::new());
    let port = spawn_fake_electrum_full(txs.clone(), history.clone(), sent.clone(), 0);
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    seed_utxo(&state, "bb:0", 400_000);
    seed_utxo(&state, "cc:0", 300_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let ids: Vec<i64> = {
        let s = state.store_guard().unwrap();
        let ids: Vec<i64> = s.conn().prepare("SELECT id FROM planned_txs ORDER BY seq").unwrap()
            .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        ids
    };
    assert_eq!(ids.len(), 3);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let (txid_a, _) = seed_signed_with_window(&state, ids[0], &"aa".repeat(32), now - 7_200, now - 3_600);
    seed_signed_with_window(&state, ids[1], &"bb".repeat(32), now - 3_000, now + 600);
    seed_signed_with_window(&state, ids[2], &"cc".repeat(32), now + 1_800, now + 5_400);

    let tick = || async {
        let r = client().post(format!("{base}/api/engine/tick")).header("x-longship-token", &tok)
            .send().await.unwrap();
        assert_eq!(r.status(), 200);
        let v: serde_json::Value = r.json().await.unwrap();
        v
    };
    let v = tick().await;
    assert_eq!(v["broadcasted"], serde_json::json!([txid_a]), "exactly the earliest tx: {v}");
    assert_eq!(v["reanchored"], 3, "{v}");
    assert_eq!(v["deferred"], 0, "after the re-anchor only one window is open: {v}");
    let next = v["next_window_opens_at"].as_i64().unwrap();
    // Original gap A→B was 4 200 s; A now opens ~now, so B opens ~now + 4 200.
    assert!((next - (now + 4_200)).abs() <= 5, "gap preserved: next={next} now={now}");
    assert_eq!(sent.lock().unwrap().len(), 1);
    {
        let s = state.store_guard().unwrap();
        let w = |id: i64| -> (i64, i64) { s.conn().query_row(
            "SELECT not_before, not_after FROM planned_txs WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap() };
        let (a, b, c) = (w(ids[0]), w(ids[1]), w(ids[2]));
        assert_eq!(b.0 - a.0, 4_200, "A→B gap preserved");
        assert_eq!(c.0 - b.0, 4_800, "B→C gap preserved");
        assert_eq!(a.1 - a.0, 3_600, "window lengths preserved");
    }
    assert_eq!(events_of(&state, "scheduler.catch_up"), 1);
    // Clicking again does NOT drain: nothing is due until B's window opens.
    let v = tick().await;
    assert!(v["broadcasted"].as_array().unwrap().is_empty(), "no burst on repeated clicks: {v}");
    assert_eq!(sent.lock().unwrap().len(), 1);
    assert_eq!(tx_row(&state, ids[1]).0, "signed");
}

/// §7 notes 54/55 over HTTP: `/chain/status?probe=false` answers from state alone — the
/// transport is "unverified" until a probe proves it, and rotation reports OFF (with the
/// policy for this network) rather than hiding behind `--help`.
#[tokio::test]
async fn chain_status_without_probe_reports_unverified_transport_and_rotation_state() {
    // Regtest (direct): never "tor", rotation not configured.
    let (base, tok, _state, _dir) = start_offline().await;
    let r = client().get(format!("{base}/api/chain/status?probe=false")).header("x-longship-token", &tok)
        .send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["transport"], "regtest direct");
    assert_eq!(v["transport_verified"], false);
    assert!(v["proof"].is_null(), "no probe ran: {v}");
    assert!(v["electrum"].is_null(), "no probe ran: {v}");
    assert_eq!(v["rotation"]["configured"], false);
    assert_eq!(v["rotation"]["held"], false);
    assert_eq!(v["rotation"]["policy"], "proceed-unrotated");

    // A Tor backend (signet, Tor on, SOCKS pinned to a dead port so nothing is dialed):
    // "tor (unverified)" from configuration; the label only flips after a green probe.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store, Network::Signet, tok.clone(),
        server::ChainSettings {
            electrum_url: Some("ssl://example.onion:50002".into()),
            tor_enabled: Some(true),
            tor_socks5: Some("127.0.0.1:1".into()),
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    let r = client().get(format!("{base}/api/chain/status?probe=false")).header("x-longship-token", &tok)
        .send().await.unwrap();
    let v: serde_json::Value = r.json().await.unwrap();
    assert_eq!(v["transport"], "tor");
    assert_eq!(v["transport_label"], "tor (unverified)", "{v}");
    assert_eq!(v["transport_verified"], false);
    assert_eq!(v["rotation"]["configured"], false, "no --tor-control: {v}");
    // A recorded green proof (what a real probe stores) flips the label; a settings change
    // drops it again.
    state.record_tor_proof(chain::TorProof {
        state: chain::ProofState::Green, detail: "ok".into(), exit_ip: Some("198.51.100.7".into()),
        verified: true, socks_owned_by_control: None, control_note: None,
    });
    let v: serde_json::Value = client().get(format!("{base}/api/chain/status?probe=false"))
        .header("x-longship-token", &tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["transport_label"], "tor (verified)", "{v}");
    assert_eq!(v["transport_verified"], true);
    assert_eq!(v["proof"]["exit_ip"], "198.51.100.7");
    state.set_chain_settings(state.chain_settings());
    let v: serde_json::Value = client().get(format!("{base}/api/chain/status?probe=false"))
        .header("x-longship-token", &tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["transport_label"], "tor (unverified)", "a settings change drops the proof: {v}");
}

/// D58 (StartOS same-box electrs): with `--electrum-local` the status surface says
/// `local node` — never "tor", never "unverified" — reports `electrum_local`, and rotation
/// is not configured; `/chain/node` accepts `local:true` only for a private-IP literal
/// (400 for a public host, no clearnet ack needed on mainnet), persists the flag with the
/// URL, and a later Tor save clears it.
#[tokio::test]
async fn local_node_status_label_and_node_route_locality() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store, Network::Bitcoin, tok.clone(),
        server::ChainSettings {
            // Loopback (a private-range literal like the bridge's 10.0.3.1, but refused
            // instantly here instead of timing out on an unroutable address).
            electrum_url: Some("tcp://127.0.0.1:1".into()),
            tor_enabled: Some(false),
            electrum_local: true,
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    async fn status(base: &str, tok: &str) -> serde_json::Value {
        client().get(format!("{base}/api/chain/status?probe=false")).header("x-longship-token", tok)
            .send().await.unwrap().json().await.unwrap()
    }
    async fn post(base: &str, tok: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
        let r = client().post(format!("{base}/api/chain/node")).header("x-longship-token", tok)
            .json(&body).send().await.unwrap();
        (r.status().as_u16(), r.json().await.unwrap())
    }

    let v = status(&base, &tok).await;
    assert_eq!(v["network"], "Bitcoin");
    assert_eq!(v["transport"], "local node", "{v}");
    assert_eq!(v["transport_label"], "local node", "{v}");
    assert_eq!(v["electrum_local"], true);
    assert_eq!(v["tor_enabled"], false);
    assert_eq!(v["ack_set"], false, "no clearnet ack was needed: {v}");
    assert_eq!(v["transport_verified"], false);
    assert_eq!(v["rotation"]["configured"], false);
    assert_eq!(v["electrum_url"], "tcp://127.0.0.1:1");

    // The probe path never dials anything for a local node's Tor proof (Amber, no I/O); the
    // electrum probe hits the (dead) bridge address and reports the failure honestly.
    let v: serde_json::Value = client().get(format!("{base}/api/chain/status"))
        .header("x-longship-token", &tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["proof"]["state"], "amber", "{v}");
    assert_eq!(v["proof"]["verified"], false);
    assert!(v["proof"]["detail"].as_str().unwrap().contains("local node"), "{v}");
    assert_eq!(v["electrum"]["ok"], false, "{v}");
    assert_eq!(v["transport_label"], "local node", "a probe never relabels a local node: {v}");

    // /chain/node with local:true — a public host is refused outright…
    let (code, v) = post(&base, &tok, serde_json::json!({"electrum_url":"ssl://203.0.113.5:50002","local":true})).await;
    assert_eq!(code, 400, "{v}");
    let (code, v) = post(&base, &tok, serde_json::json!({"electrum_url":"ssl://node.example:50002","local":true})).await;
    assert_eq!(code, 400, "{v}");
    // …and a hostname-free private IP is accepted with no ack on mainnet, Tor forced off.
    let (code, v) = post(&base, &tok, serde_json::json!({
        "electrum_url":"tcp://192.168.1.9:50001","local":true,"tor_enabled":true,"clearnet_ack":false
    })).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["transport"], "local node");
    assert_eq!(v["tor_enabled"], false);
    assert_eq!(v["electrum_local"], true);
    let v = status(&base, &tok).await;
    assert_eq!(v["electrum_url"], "tcp://192.168.1.9:50001");
    assert_eq!(v["transport_label"], "local node");
    // Persisted with the URL, so a reload of the vault's settings reproduces it.
    state.load_chain_settings();
    assert!(state.chain_settings().electrum_local);
    // The name newer StartOS versions give the container bridge is the one name accepted.
    let (code, v) = post(&base, &tok, serde_json::json!({"electrum_url":"tcp://startos.internal:49517","local":true})).await;
    assert_eq!((code, v["transport"].as_str()), (200, Some("local node")), "{v}");
    assert_eq!(v["electrum_url"], "tcp://startos.internal:49517");

    // Without the flag, the ordinary mainnet rule stands: a direct node needs the ack…
    let (code, v) = post(&base, &tok, serde_json::json!({"electrum_url":"tcp://192.168.1.9:50001","tor_enabled":false})).await;
    assert_eq!(code, 400, "{v}");
    // …and a Tor save clears the local flag.
    let (code, v) = post(&base, &tok, serde_json::json!({"electrum_url":"ssl://x.onion:50002","tor_enabled":true})).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["transport"], "tor");
    assert_eq!(v["electrum_local"], false);
    let v = status(&base, &tok).await;
    assert_eq!(v["transport_label"], "tor (unverified)", "{v}");
    assert_eq!(v["electrum_local"], false);
    state.load_chain_settings();
    assert!(!state.chain_settings().electrum_local, "the Tor save persisted local=false");
}

/// D119: the private-broadcast declaration is kept only for sends through the OWN node —
/// a local node and no pool — survives a reload of the vault's settings, is reported by
/// /chain/status, and is dropped by any save that moves sends elsewhere.
#[tokio::test]
async fn node_private_broadcast_is_kept_only_for_sends_through_the_own_node() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store, Network::Bitcoin, tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()),
            tor_enabled: Some(false),
            electrum_local: true,
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    async fn status(base: &str, tok: &str) -> serde_json::Value {
        client().get(format!("{base}/api/chain/status?probe=false")).header("x-longship-token", tok)
            .send().await.unwrap().json().await.unwrap()
    }
    async fn post(base: &str, tok: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
        let r = client().post(format!("{base}/api/chain/node")).header("x-longship-token", tok)
            .json(&body).send().await.unwrap();
        (r.status().as_u16(), r.json().await.unwrap())
    }
    assert_eq!(status(&base, &tok).await["broadcast"]["private_broadcast"], false);

    // Own node, no pool, declared → kept, reported, persisted.
    let (code, v) = post(&base, &tok, serde_json::json!({
        "electrum_url":"tcp://10.0.3.1:50001","local":true,"broadcast_electrum_urls":[],"node_private_broadcast":true
    })).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["node_private_broadcast"], true, "{v}");
    assert_eq!(status(&base, &tok).await["broadcast"]["private_broadcast"], true);
    state.load_chain_settings();
    assert!(state.node_private_broadcast(), "persisted in the vault");
    // A save that does not mention it leaves it as it was.
    let (code, v) = post(&base, &tok, serde_json::json!({"electrum_url":"tcp://10.0.3.1:50001","local":true})).await;
    assert_eq!((code, &v["node_private_broadcast"]), (200, &serde_json::json!(true)), "{v}");
    // ...but only for the same node: it was declared about that node's Bitcoin Core.
    let (code, v) = post(&base, &tok, serde_json::json!({"electrum_url":"tcp://192.168.1.50:50001","local":true})).await;
    assert_eq!((code, &v["node_private_broadcast"]), (200, &serde_json::json!(false)), "another node: {v}");
    let (code, v) = post(&base, &tok, serde_json::json!({
        "electrum_url":"tcp://10.0.3.1:50001","local":true,"broadcast_electrum_urls":[],"node_private_broadcast":true
    })).await;
    assert_eq!((code, &v["node_private_broadcast"]), (200, &serde_json::json!(true)), "{v}");

    // Sends moved to a pool → the declaration no longer describes them: dropped.
    let (code, v) = post(&base, &tok, serde_json::json!({
        "electrum_url":"tcp://10.0.3.1:50001","local":true,
        "broadcast_electrum_urls":["ssl://btcwraithqcbsgrw6lpwv7r4oycc5fpvlhlq6fvcxmuhu5lzfnihqoqd.onion:50002"],
        "node_private_broadcast":true
    })).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["node_private_broadcast"], false, "a pool send is not the node's private broadcast: {v}");
    assert_eq!(status(&base, &tok).await["broadcast"]["private_broadcast"], false);

    // A read server that is not the own node → dropped too, even when asked for.
    let (code, v) = post(&base, &tok, serde_json::json!({
        "electrum_url":"ssl://x.onion:50002","tor_enabled":true,"broadcast_electrum_urls":[],"node_private_broadcast":true
    })).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["node_private_broadcast"], false, "{v}");
    state.load_chain_settings();
    assert!(!state.node_private_broadcast());
}

/// F4 LIVE on the regtest stack (bitcoind + electrs): a real plan through the API (fresh
/// keys, real funding, real sync, real build, test-key signing, real broadcast through the
/// tick), the REAL heartbeat with the vault's depth raised to 3, then a REAL reorg —
/// `invalidateblock` on the block that holds our tx (bitcoind returns it to the mempool)
/// — which the heartbeat must turn into `confirming → broadcasting` + `tx.reorged` with
/// the input still claimed, before re-mining buries it to depth, the completion
/// verification passes against electrs, and the plan completes.
///
/// **Gated separately (`LONGSHIP_REGTEST_REORG=1` in addition to `LONGSHIP_REGTEST=1`)
/// because the fixture's `mempool/electrs` image (D4) cannot survive a reorg**: on the
/// `invalidateblock` it panics (`new_index/schema.rs:330`, an `assert_eq!` of the indexed
/// block hash against the chain's) and Docker restarts it in a loop until bitcoind's
/// active branch matches its index again. Verified 2026-08-26: everything up to and
/// including `confirming` at 1/3 against real electrs headers passed; the demotion could
/// not be observed because electrs died on the reorg. Recovery after such a run:
/// `bitcoin-cli invalidateblock <new block at that height>` then
/// `bitcoin-cli reconsiderblock <original block>` — electrs resumes on its next restart.
/// Run this test only against a reorg-capable Electrum server.
#[tokio::test]
async fn live_regtest_reorg_of_a_confirming_tx_returns_to_broadcasting_then_confirms_at_depth() {
    if std::env::var("LONGSHIP_REGTEST").ok().as_deref() != Some("1")
        || std::env::var("LONGSHIP_REGTEST_REORG").ok().as_deref() != Some("1")
    {
        // Straight to fd 2 (not `eprintln!`) so libtest's capture cannot hide the skip (readiness H4).
        let _ = std::io::Write::write_all(&mut std::io::stderr(), b"SKIPPED live_regtest_reorg_of_a_confirming_tx_returns_to_broadcasting_then_confirms_at_depth: set LONGSHIP_REGTEST=1 AND LONGSHIP_REGTEST_REORG=1 (see the doc comment: mempool/electrs crashes on a reorg)\n");
        return;
    }
    let url = "tcp://127.0.0.1:60401";
    let (base, tok, state, _dir) = start_with_electrum(url).await;
    let (src_seed, dst_seed) = (live_sign::random_seed(), live_sign::random_seed());
    let (src_tpub, dst_tpub) = (live_sign::account_tpub(src_seed), live_sign::account_tpub(dst_seed));
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": src_tpub, "script_type": "wpkh"})).await.status(), 200);
    assert_eq!(import(&base, &tok, "new", serde_json::json!({"xpub": dst_tpub, "script_type": "wpkh"})).await.status(), 200);
    { state.store_guard().unwrap().set_setting("confirm.depth", "3").unwrap(); }

    // Fund one source coin for real and let electrs index it.
    let src_addrs = wallet::derive_addresses(
        wallet::ScriptType::Wpkh, &src_tpub, Network::Regtest, &[0], 0, 1).unwrap();
    regtest_cli(&["sendtoaddress", &src_addrs[0], "0.005"]);
    let mine_to = regtest_cli(&["getnewaddress"]);
    regtest_cli(&["generatetoaddress", "1", &mine_to]);
    sync_until_confirmed(&base, &tok, 1).await; // the funding output indexed AND mined (D68)

    // Plan, build, sign, submit, schedule, broadcast for real.
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let built = v["built"].as_array().unwrap().clone();
    assert_eq!(built.len(), 1, "{v}");
    let id = built[0]["id"].as_i64().unwrap();
    let raw = live_sign::sign(built[0]["psbt"].as_str().unwrap(), src_seed);
    let (st, v) = api_post(&base, &tok, &format!("txs/{id}/submit-signed"), serde_json::json!({"psbt": raw})).await;
    assert_eq!(st, 200, "{v}");
    let txid = v["expected_txid"].as_str().unwrap().to_string();
    // D55: Start first (R3 — reschedule is refused on an un-started plan).
    let (st, v) = api_post(&base, &tok, "plan/start", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/reschedule",
        serde_json::json!({"start_offset_secs": 1, "spacing_secs": 1, "window_secs": 3600})).await;
    assert_eq!(st, 200, "{v}");
    // Wait for the window to actually open (the reschedule anchors it on its own clock),
    // then tick until the send happens.
    let mut sent = false;
    for _ in 0..90 {
        let txs = api_get(&base, &tok, "txs").await;
        let not_before = txs[0]["not_before"].as_i64().unwrap_or(i64::MAX);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        if now >= not_before {
            let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
            assert_eq!(st, 200, "{v}");
            if v["broadcasted"] == serde_json::json!([txid]) { sent = true; break; }
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    assert!(sent, "the tick broadcast {txid} once its window opened");
    let svc = chain::ChainService::new(chain::ChainBackend::regtest(url), Network::Regtest).unwrap();
    let mut seen = false;
    for _ in 0..60 {
        if svc.transaction_exists(&txid).unwrap_or(false) { seen = true; break; }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(seen, "electrs holds {txid} in its mempool");

    // The real heartbeat. Mine ONE block → confirming at 1/3.
    server::scheduler::spawn(state.clone(), std::time::Duration::from_secs(1));
    regtest_cli(&["generatetoaddress", "1", &mine_to]);
    let block_with_tx = regtest_cli(&["getbestblockhash"]);
    wait_until("live: confirming at 1/3", 120, || tx_watch(&state, id).0 == "confirming").await;
    let (_, confs, height) = tx_watch(&state, id);
    assert_eq!(confs, 1, "depth measured against the verified electrs tip");
    let height = height.expect("block height recorded");
    assert_eq!(events_of(&state, "tx.confirming"), 1);
    assert_eq!(events_of(&state, "tx.confirmed"), 0);
    let (st, v) = api_post(&base, &tok, "plan/complete", serde_json::json!({})).await;
    assert_eq!(st, 409, "completion waits for depth: {v}");

    // A REAL reorg: disconnect the block that holds our tx. bitcoind returns the tx to
    // its mempool; electrs follows the chain; the heartbeat must demote ours.
    regtest_cli(&["invalidateblock", &block_with_tx]);
    wait_until("live: reorg → broadcasting", 180, || tx_watch(&state, id).0 == "broadcasting").await;
    assert_eq!(tx_watch(&state, id), ("broadcasting".into(), 0, None));
    assert_eq!(events_of(&state, "tx.reorged"), 1);
    {
        let s = state.store_guard().unwrap();
        let claimed: i64 = s.conn().query_row(
            "SELECT count(*) FROM utxos WHERE spent_in_plan = 1", [], |r| r.get(0)).unwrap();
        assert_eq!(claimed, 1, "the input stays claimed across the reorg");
    }
    assert_eq!(events_of(&state, "plan.completed"), 0);

    // Re-mine on the surviving chain: the first block takes our tx back from the mempool,
    // two more bury it to depth 3 → confirmed → verified against electrs → completed.
    regtest_cli(&["generatetoaddress", "3", &mine_to]);
    wait_until("live: confirmed at 3/3", 180, || tx_watch(&state, id).0 == "confirmed").await;
    let (_, confs, new_height) = tx_watch(&state, id);
    assert_eq!(confs, 3);
    assert_eq!(new_height, Some(height), "re-mined at the same height on the new branch");
    wait_until("live: plan verified + completed", 120, || events_of(&state, "plan.completed") == 1).await;
    assert_eq!(events_of(&state, "plan.verified"), 1);
    assert_eq!(events_of(&state, "plan.verification_failed"), 0);
    assert_eq!(events_of(&state, "chain.header_check_failed"), 0, "real electrs headers verified every beat");
    let st_v = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st_v["plan"]["verification"]["status"], "verified", "{st_v}");
    assert_eq!(st_v["plan"]["verification"]["depth"], 3, "{st_v}");
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    assert!(utxos.as_array().unwrap().is_empty(), "spent input released after completion: {utxos}");
    // Leave the node tidy (the invalidated block is on a shorter branch now; harmless).
    regtest_cli(&["reconsiderblock", &block_with_tx]);
    eprintln!("live reorg verified: id={id} txid={txid} height={height}");
}

// ---------- D55: dial preview, explicit Start, live status, Trezor explorer ----------

fn count_rows(state: &Arc<AppState>, table: &str) -> i64 {
    let s = state.store_guard().unwrap();
    s.conn().query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap()
}

/// Every persistent table the preview must not touch, as a snapshot. `events` counts what
/// happened to the vault, not the request log (D93: `api.*` rows record that a request was
/// answered — a refusal now leaves exactly one of those and nothing else).
fn persistence_snapshot(state: &Arc<AppState>) -> Vec<(&'static str, i64)> {
    ["plans", "planned_txs", "psbts", "addresses", "events", "utxos", "wallets", "broadcast_leases"]
        .into_iter()
        .map(|t| (t, if t == "events" { count_rows(state, "events WHERE kind NOT LIKE 'api.%'") } else { count_rows(state, t) }))
        .collect()
}

/// D109 (decision #18): the smallest output. Absent = 0.0005 BTC; it is applied to the
/// preview and the plan, saved with the plan (`GET /plan`, `/plan/detail`, the
/// `plan.generated` event), and a value outside 546 sats–0.1 BTC is a 400. Coins under twice
/// the minimum move whole; every output of a split coin is at least the minimum.
#[tokio::test]
async fn smallest_output_is_applied_saved_and_shown() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 80_000);
    seed_utxo(&state, "bb:0", 99_999);
    seed_utxo(&state, "cc:0", 60_000_000);

    for bad in [100u64, 545, 10_000_001, 20_000_000] {
        for route in ["plan/preview", "plan/generate"] {
            let (st, v) = api_post(&base, &tok, route, serde_json::json!({"dial": 3, "dials": "all", "min_output_sats": bad})).await;
            assert_eq!(st, 400, "{route} {bad}: {v}");
            assert!(v["error"].as_str().unwrap().contains("min_output_sats"), "{v}");
        }
    }
    // Preview: the default, and the range it implies for the biggest coin.
    let (st, v) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dials": "all"})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["min_output_sats"], 50_000, "{v}");
    assert_eq!(v["dials"][0]["outputs_per_tx_range"], serde_json::json!([1, 4]), "{v}");
    // The two small coins alone: one output each at the default; the full 1–4 at the dust
    // limit (no extra floor).
    let small = serde_json::json!(["aa:0", "bb:0"]);
    let (st, v) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dials": "all", "selected_outpoints": small})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["dials"][0]["outputs_per_tx_range"], serde_json::json!([1, 1]), "under 0.001 BTC moves whole: {v}");
    assert_eq!(v["dials"][0]["total_outputs"], 2, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dials": "all", "selected_outpoints": small, "min_output_sats": 546})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["min_output_sats"], 546);
    assert_eq!(v["dials"][0]["outputs_per_tx_range"], serde_json::json!([1, 4]), "{v}");

    let check_plan = |detail: &serde_json::Value, min: u64| {
        assert_eq!(detail["min_output_sats"], min, "{detail}");
        for tx in detail["txs"].as_array().unwrap() {
            let coin = tx["inputs"][0]["amount_sats"].as_u64().unwrap();
            let outs: Vec<u64> = tx["outputs"].as_array().unwrap().iter().map(|o| o["amount_sats"].as_u64().unwrap()).collect();
            assert!(outs.len() <= ((coin / min) as usize).max(1), "{coin}: {outs:?}");
            if coin < 2 * min {
                assert_eq!(outs.len(), 1, "{coin} sats moves whole: {outs:?}");
            } else if outs.len() > 1 {
                assert!(outs.iter().all(|o| *o >= min), "{coin}: {outs:?}");
            }
        }
    };
    // Generate with the default: saved and shown everywhere.
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 3})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["min_output_sats"], 50_000, "{v}");
    check_plan(&api_get(&base, &tok, "plan/detail").await, 50_000);
    assert_eq!(api_get(&base, &tok, "plan").await["min_output_sats"], 50_000);
    {
        let s = state.store_guard().unwrap();
        let ev: String = s.conn().query_row("SELECT detail FROM events WHERE kind='plan.generated' ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
        assert!(ev.contains(" min_output_sats=50000 "), "{ev}");
    }
    // A different minimum on the next plan.
    let (st, v) = api_post(&base, &tok, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 3, "min_output_sats": 1_000_000})).await;
    assert_eq!(st, 200, "{v}");
    check_plan(&api_get(&base, &tok, "plan/detail").await, 1_000_000);
}

/// D55/#1: `/plan/preview` is the pure planner as a dry run — no plan rows, no address
/// rows, no events, no PSBTs, no chain calls (the rig's node is a REFUSED port and the
/// preview still answers) — for one dial or all ten, on a fixed seed; its numbers agree
/// with a real plan at the same dial on the invariants the planner guarantees (tx count =
/// one per coin, output counts inside the reported range, the same input total), and
/// `/chain/fee` classifies the estimate exactly as the plan route does.
#[tokio::test]
async fn plan_preview_has_no_side_effects_and_matches_a_real_plan() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 60_000_000); // > 0.5 BTC: the widest split range
    seed_utxo(&state, "bb:0", 7_000_000);
    seed_utxo(&state, "cc:0", 300_000);
    let before = persistence_snapshot(&state);

    // The fee probe on a dead node: the regtest fallback, named — never a 500.
    let f = api_get(&base, &tok, "chain/fee").await;
    assert_eq!(f["fee_source"], "fallback", "{f}");
    assert_eq!(f["fee_sat_per_vb"], 5.0, "{f}");
    assert!(f["fee_note"].as_str().unwrap().contains("unavailable"), "{f}");

    // Bad requests: no dial, dial out of range, malformed range.
    for body in [serde_json::json!({}), serde_json::json!({"dial": 0}), serde_json::json!({"dial": 11}),
                 serde_json::json!({"dial": 3, "fee_range_sat_per_vb": [10.0, 2.0]})] {
        let (st, v) = api_post(&base, &tok, "plan/preview", body.clone()).await;
        assert_eq!(st, 400, "{body}: {v}");
    }

    // All ten dials in one call.
    let (st, v) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dials": "all"})).await;
    assert_eq!(st, 200, "{v}");
    let dials = v["dials"].as_array().unwrap();
    assert_eq!(dials.len(), 10, "{v}");
    assert_eq!(v["utxo_count"], 3);
    assert_eq!(v["total_input_sats"], 67_300_000);
    assert_eq!(v["smallest_utxo_sats"], 300_000);
    assert_eq!(v["fee_source"], "fallback", "no fee given → the 5 sat/vB fallback: {v}");
    assert_eq!(v["fee_sat_per_vb"], 5.0);
    assert_eq!(v["seed"], "fixed");
    let mut prev_gap = 0u64;
    for (i, d) in dials.iter().enumerate() {
        assert_eq!(d["dial"], (i + 1) as u64, "{d}");
        assert_eq!(d["tx_count"], 3, "one tx per coin at every dial: {d}");
        let r = d["outputs_per_tx_range"].as_array().unwrap();
        assert!(r[0].as_u64().unwrap() >= 1 && r[1].as_u64().unwrap() <= 4 && r[0].as_u64() <= r[1].as_u64(), "{d}");
        let gap = d["expected_gap_secs"].as_u64().unwrap();
        assert!(gap > prev_gap, "the mean gap grows with the dial: {d}");
        prev_gap = gap;
        assert!(d["first_window_offset_secs"].as_u64().unwrap() > 0, "{d}");
        assert!(d["last_window_offset_secs"].as_u64().unwrap() >= d["first_window_offset_secs"].as_u64().unwrap());
        assert!(d["completion_offset_secs"].as_u64().unwrap() >= d["last_window_offset_secs"].as_u64().unwrap());
        assert!(d["privacy_score"].as_f64().unwrap() > 0.0 && d["privacy_score"].as_f64().unwrap() <= 1.0);
        assert!(d["total_fee_sats"].as_u64().unwrap() > 0);
    }
    assert_eq!(dials[0]["expected_gap_secs"], 1800, "dial 1: 30 min mean gap");
    assert_eq!(dials[9]["expected_gap_secs"], 259_200, "dial 10: 3 days mean gap");
    // D106: the dial trades timing only. Output counts and fees ignore it, and every dial
    // previews on the same seed, so all ten show the same outputs and the same fee.
    for d in dials {
        assert_eq!(d["total_outputs"], dials[0]["total_outputs"], "outputs moved with the dial: {d}");
        assert_eq!(d["total_fee_sats"], dials[0]["total_fee_sats"], "the fee moved with the dial: {d}");
        assert_eq!(d["outputs_per_tx_range"], serde_json::json!([1, 4]), "{d}");
    }
    assert!(dials[9]["completion_offset_secs"].as_u64() > dials[0]["completion_offset_secs"].as_u64(), "while the schedule does");
    // The fixed seed holds still: the same request previews the same numbers.
    let (_, again) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dials": "all"})).await;
    assert_eq!(again["dials"], v["dials"], "stable while sliding");

    // One dial, with the UI's fetched estimate and with a manual range.
    let (st, one) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dial": 4, "fee_sat_per_vb": 12.5})).await;
    assert_eq!(st, 200, "{one}");
    assert_eq!(one["fee_source"], "provided");
    assert_eq!(one["fee_sat_per_vb"], 12.5);
    assert_eq!(one["dials"].as_array().unwrap().len(), 1);
    assert_eq!(one["dials"][0]["dial"], 4);
    let (st, over) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dial": 4, "fee_range_sat_per_vb": [8.0, 12.0]})).await;
    assert_eq!(st, 200, "{over}");
    assert_eq!(over["fee_source"], "override");
    assert_eq!(over["fee_sat_per_vb"], 10.0);
    assert_eq!(over["band_cap_sat_per_vb"], 12.0);
    // A selection previews only those coins.
    let (st, sel) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dial": 2, "selected_outpoints": ["cc:0"]})).await;
    assert_eq!(st, 200, "{sel}");
    assert_eq!(sel["utxo_count"], 1);
    assert_eq!(sel["dials"][0]["tx_count"], 1);

    // ZERO side effects: every table exactly as before, the address cursor untouched.
    assert_eq!(persistence_snapshot(&state), before, "the preview wrote nothing");
    let cursor: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT COALESCE(MAX(derivation_index), -1) FROM addresses", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(cursor, -1, "no destination address was handed out");

    // Consistency with the real plan at the same dial.
    let (st, plan) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 4})).await;
    assert_eq!(st, 200, "{plan}");
    let pv = &dials[3];
    assert_eq!(plan["tx_count"], pv["tx_count"], "same coins, same tx count");
    assert_eq!(plan["total_input_sats"], pv["total_input_sats"]);
    let detail = api_get(&base, &tok, "plan/detail").await;
    let hi = pv["outputs_per_tx_range"][1].as_u64().unwrap() as usize;
    for tx in detail["txs"].as_array().unwrap() {
        let n = tx["outputs"].as_array().unwrap().len();
        assert!((1..=hi).contains(&n), "outputs {n} outside the previewed range 1..={hi}: {tx}");
    }
    let real_fee = plan["total_fee_sats"].as_u64().unwrap();
    let pv_fee = pv["total_fee_sats"].as_u64().unwrap();
    assert!(real_fee >= pv_fee / 3 && real_fee <= pv_fee * 3, "fee in the previewed range: real {real_fee} vs preview {pv_fee}");
    // With every coin claimed by the plan there is nothing left to preview: a plain 400
    // (the dial step is locked once a plan exists anyway), and still nothing written.
    let snap = persistence_snapshot(&state);
    let (st, v) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dial": 7})).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("no unspent UTXOs"), "{v}");
    assert_eq!(persistence_snapshot(&state), snap);
}

/// D65 plan-level fee guard, on the offline rig (the 5 sat/vB fallback): three 4 000-sat
/// coins pay 413–688 sats each for one output — 10.3–17.2%, above the 10% guard at every
/// draw and within the 20% per-coin share. The preview says so; `/plan/generate` REFUSES
/// with the numbers, the rate and its source, and both remedies, and writes nothing. The
/// same request with a manual fee range goes through, with the same facts as a
/// `fee_warning` in the response, on `/plan` from then on, and in the event log.
#[tokio::test]
async fn plan_fee_guard_refuses_an_expensive_plan_and_a_manual_range_earns_a_warning() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    for op in ["aa:0", "bb:0", "cc:0"] {
        seed_utxo(&state, op, 4_000);
    }
    let before = persistence_snapshot(&state);

    let (st, pv) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{pv}");
    assert_eq!(pv["fee_limit_pct"], 10, "{pv}");
    assert_eq!(pv["dials"][0]["fee_over_limit"], true, "{pv}");
    assert_eq!((pv["dials"][0]["skipped_coins"]["count"].as_u64(), pv["dials"][0]["skipped_coins"]["sats"].as_u64()), (Some(0), Some(0)), "{pv}");
    assert!(pv["dials"][0]["fee_pct"].as_f64().unwrap() > 10.0, "{pv}");

    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 400, "{v}");
    let err = v["error"].as_str().unwrap();
    assert!(err.starts_with("refusing to plan: fees of "), "{err}");
    assert!(err.contains("% of the 12000 sats this plan moves"), "{err}");
    assert!(err.contains("above the 10% guard"), "{err}");
    assert!(err.contains("(fee rate 5 sat/vB, source: fallback)"), "{err}");
    assert!(err.contains("Set a manual fee range in the Dial step") && err.contains("or wait for lower fees"), "{err}");
    assert_eq!(persistence_snapshot(&state), before, "a refusal writes nothing — no plan, no addresses, no events");
    // D93: the refusal itself is on record, with its reason — and the preview before it is not.
    assert_eq!(count_rows(&state, "events WHERE kind = 'api.refused' AND detail LIKE 'POST /api/plan/generate status=%'"), 1);
    assert_eq!(count_rows(&state, "events WHERE kind LIKE 'api.%' AND detail LIKE '%/plan/preview%'"), 0);
    assert_eq!(count_rows(&state, "utxos WHERE spent_in_plan=1"), 0, "nothing claimed");

    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2, "fee_range_sat_per_vb": [4.0, 6.0]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["fee_source"], "override");
    let w = v["fee_warning"].as_str().unwrap();
    assert!(w.starts_with("fees of "), "{w}");
    assert!(w.contains("% of the 12000 sats this plan moves — above the 10% guard (fee rate 5 sat/vB, source: override)"), "{w}");
    assert!(w.ends_with("planned anyway because the fee range was set by hand"), "{w}");
    let fee = v["total_fee_sats"].as_u64().unwrap();
    assert!(fee * 100 > 12_000 * 10 && fee * 100 <= 12_000 * 20, "fee {fee} of 12000: over the guard, within the per-coin share");
    assert_eq!((v["skipped_coins"]["count"].as_u64(), v["skipped_coins"]["sats"].as_u64()), (Some(0), Some(0)), "{v}");
    // Kept with the plan: the Review step sees it on every visit, not only right now.
    let p = api_get(&base, &tok, "plan").await;
    assert_eq!(p["fee_warning"], w, "{p}");
    for answer in [&v, &p] {
        assert!(!answer["privacy_notes"].as_str().unwrap().contains("Fee warning"), "said once, as a note: {answer}");
    }
    let d = api_get(&base, &tok, "plan/detail").await;
    assert_eq!(d["fee_limit_pct"], 10, "{d}");
    assert!(d["total_fee_sats"].as_u64().unwrap() * 100 > d["total_input_sats"].as_u64().unwrap() * 10, "{d}");
    let (n, detail): (i64, String) = {
        let s = state.store_guard().unwrap();
        s.conn().query_row(
            "SELECT count(*), MAX(detail) FROM events WHERE kind='plan.fee_warning'", [],
            |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
    };
    assert_eq!(n, 1, "the override is audited once");
    assert_eq!(detail, w);
}

/// D65 skipped-coin reporting: a 2 000-sat coin (one output at 5 sat/vB is 550 sats,
/// 27.5% — uneconomical) and a 600-sat dust coin are left behind, and the leaving is never
/// silent: `skipped_coins {count, sats}` in every preview entry and in the generate
/// response (and on `/plan` later: `get_plan_gives_the_plans_notes_back_after_a_restart`), the
/// audit event with the sats, and the coins stay unclaimed. When NOTHING is plannable the
/// answer is a 400 naming the totals, the fee source, and the remedies.
#[tokio::test]
async fn plan_reports_skipped_coins_in_preview_generate_and_events() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    seed_utxo(&state, "bb:0", 2_000);
    seed_utxo(&state, "cc:0", 600);
    let before = persistence_snapshot(&state);

    let (st, pv) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dials": "all"})).await;
    assert_eq!(st, 200, "{pv}");
    assert_eq!(pv["coin_fee_limit_pct"], 20, "{pv}");
    for d in pv["dials"].as_array().unwrap() {
        assert_eq!((d["skipped_coins"]["count"].as_u64(), d["skipped_coins"]["sats"].as_u64()), (Some(2), Some(2600)), "{d}");
        assert_eq!((d["skipped_coins"]["uneconomical"]["count"].as_u64(), d["skipped_coins"]["unconfirmed"]["count"].as_u64()), (Some(2), Some(0)), "D65 reason, none unconfirmed: {d}");
        assert_eq!(d["skipped_dust"], 2, "{d}");
        assert_eq!(d["tx_count"], 1, "{d}");
        assert_eq!(d["total_input_sats"], 500_000, "{d}");
        assert_eq!(d["fee_over_limit"], false, "{d}");
    }
    // Nothing plannable (selection = the two small coins): a 400 with the totals — and a
    // preview still writes nothing.
    let sel = serde_json::json!({"dial": 3, "selected_outpoints": ["bb:0", "cc:0"]});
    let (st, v) = api_post(&base, &tok, "plan/preview", sel.clone()).await;
    assert_eq!(st, 400, "{v}");
    let err = v["error"].as_str().unwrap();
    assert!(err.starts_with("none of the 2 coin(s) (2600 sats) can be moved at 5.00 sat/vB"), "{err}");
    assert!(err.contains("(fee source: fallback)") && err.contains("manual fee range in the Dial step"), "{err}");
    assert_eq!(persistence_snapshot(&state), before, "previews write nothing");
    let (st, v) = api_post(&base, &tok, "plan/generate", sel).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().starts_with("none of the 2 coin(s) (2600 sats)"), "{v}");
    assert_eq!(count_rows(&state, "plans"), 0);
    assert_eq!(count_rows(&state, "utxos WHERE spent_in_plan=1"), 0);

    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 3})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["tx_count"], 1, "{v}");
    assert_eq!(v["total_input_sats"], 500_000, "{v}");
    assert_eq!((v["skipped_coins"]["count"].as_u64(), v["skipped_coins"]["sats"].as_u64()), (Some(2), Some(2600)), "{v}");
    assert_eq!(v["skipped_coins"]["uneconomical"]["count"], 2, "{v}");
    assert_eq!(v["skipped_coins"]["unconfirmed"]["count"], 0, "{v}");
    let mut ops: Vec<&str> = v["skipped_dust"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
    ops.sort_unstable();
    assert_eq!(ops, ["bb:0", "cc:0"], "{v}");
    assert!(v["fee_warning"].is_null(), "0.2% of the amount: no warning: {v}");
    let notes = v["privacy_notes"].as_str().unwrap();
    assert!(notes.contains("Total moved: 500000 sats."), "{notes}");
    assert!(!notes.contains("skipped"), "said once, as a note: {notes}");
    {
        let s = state.store_guard().unwrap();
        for op in ["bb:0", "cc:0"] {
            let claimed: i64 = s.conn().query_row(
                "SELECT spent_in_plan FROM utxos WHERE outpoint=?1", [op], |r| r.get(0)).unwrap();
            assert_eq!(claimed, 0, "{op} stays on the old seed, unclaimed");
        }
        let detail: String = s.conn().query_row(
            "SELECT detail FROM events WHERE kind='plan.dust_skipped'", [], |r| r.get(0)).unwrap();
        assert!(detail.contains("excluded 2 coin(s) (2600 sats) uneconomical at 5 sat/vB (fallback)"), "{detail}");
        assert!(detail.contains("bb:0") && detail.contains("cc:0"), "{detail}");
    }
}

/// Put the plan's tx `id` into `signed` with a real raw tx paying its spec outputs and the
/// txid persisted — WITHOUT touching its window or the plan's Start state (D55 rigs).
fn seed_signed_unstarted(state: &Arc<AppState>, id: i64, prev_tag: &str) -> (String, String) {
    let s = state.store_guard().unwrap();
    let spec: String = s.conn().query_row(
        "SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
    let v: serde_json::Value = serde_json::from_str(&spec).unwrap();
    let outs: Vec<(String, u64)> = v["outputs"].as_array().unwrap().iter().map(|o| (
        o["to_address"].as_str().unwrap().to_string(), o["amount_sats"].as_u64().unwrap())).collect();
    let (txid, hex) = make_raw_tx(&[(prev_tag, 0)], &outs);
    s.conn().execute("UPDATE planned_txs SET state='signed', txid=?1 WHERE id=?2", rusqlite::params![txid, id]).unwrap();
    s.conn().execute(
        "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', ?2)",
        rusqlite::params![id, hex]).unwrap();
    (txid, hex)
}

fn windows_of(state: &Arc<AppState>, ids: &[i64]) -> Vec<(i64, i64)> {
    let s = state.store_guard().unwrap();
    ids.iter().map(|id| s.conn().query_row(
        "SELECT not_before, not_after FROM planned_txs WHERE id=?1", [id],
        |r| Ok((r.get(0)?, r.get(1)?))).unwrap()).collect()
}

fn plan_ids(state: &Arc<AppState>) -> Vec<i64> {
    let s = state.store_guard().unwrap();
    let ids: Vec<i64> = s.conn().prepare("SELECT id FROM planned_txs ORDER BY seq").unwrap()
        .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
    ids
}

/// D55/#2 over HTTP — wiring: a generated plan waits for Start (status payload: `started_at`
/// null, `can_start` false, `unsigned_count`, no `next_window_opens_at`); a plan gate
/// refusal of Start is a 409 with its words, re-schedule is a 409 before Start; with every
/// tx signed Start anchors at `now − created_at`, stamps `started_at`, logs `plan.started`,
/// the status payload flips (`next_window_opens_at` = the first re-anchored window), a
/// second Start is a 409, and re-schedule works after. The refusal matrix and the re-anchor
/// (gaps, lengths, order) are the engine's tests (`the_plan_gate_answers_whether_the_plan_may_start`,
/// `unstarted_plan_is_never_due_and_start_reanchors_preserving_gaps`).
#[tokio::test]
async fn plan_start_is_wired_to_the_plan_gate_and_the_status_payload_follows() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    seed_utxo(&state, "bb:0", 400_000);
    seed_utxo(&state, "cc:0", 300_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let ids = plan_ids(&state);
    assert_eq!(ids.len(), 3);

    let st = api_get(&base, &tok, "setup/status").await;
    assert!(st["plan"]["started_at"].is_null(), "{st}");
    assert_eq!(st["plan"]["can_start"], false);
    assert_eq!(st["plan"]["unsigned_count"], 3);
    assert_eq!(st["started_at"], serde_json::Value::Null);
    assert_eq!(st["can_start"], false);
    assert_eq!(st["unsigned_count"], 3);
    assert!(st["next_window_opens_at"].is_null(), "no window is live before Start: {st}");
    assert!(st["plan"]["start_preview"]["first_window_offset_secs"].as_u64().unwrap() > 0, "{st}");
    let es = api_get(&base, &tok, "engine/status").await;
    assert_eq!(es["plan_status"], "approved");
    assert!(es["started_at"].is_null() && es["next_window_opens_at"].is_null(), "{es}");
    assert_eq!((es["can_start"].as_bool(), es["unsigned_count"].as_i64(), es["signed_held"].as_u64()), (Some(false), Some(3), Some(0)));
    assert!(es["scheduler_last_beat_age_secs"].is_null() && es["scheduler_live"] == false, "no heartbeat in this rig: {es}");

    let (s, v) = api_post(&base, &tok, "plan/start", serde_json::json!({})).await;
    assert_eq!(s, 409, "{v}");
    assert_eq!(v["error"].as_str().unwrap(), format!("plan {} cannot be started: 3 transaction(s) still need a signature (3 queued) — sign every transaction, then start", st["plan"]["id"]), "{v}");
    let (s, v) = api_post(&base, &tok, "plan/reschedule", serde_json::json!({"start_offset_secs": 1})).await;
    assert_eq!(s, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("not been started"), "{v}");

    // Sign every one.
    seed_signed_unstarted(&state, ids[0], &"aa".repeat(32));
    seed_signed_unstarted(&state, ids[1], &"bb".repeat(32));
    seed_signed_unstarted(&state, ids[2], &"cc".repeat(32));
    let st = api_get(&base, &tok, "setup/status").await;
    assert_eq!((st["can_start"].as_bool(), st["unsigned_count"].as_i64()), (Some(true), Some(0)), "{st}");
    assert_eq!(st["signed_held"], 3);

    // Pretend the plan was generated a day ago (the planner's windows sit a day back).
    { state.store_guard().unwrap().conn().execute("UPDATE plans SET created_at = created_at - 86400", []).unwrap(); }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let (s, v) = api_post(&base, &tok, "plan/start", serde_json::json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["shifted"], 3, "{v}");
    let delta = v["delta_secs"].as_i64().unwrap();
    assert!((delta - 86400).abs() <= 5, "now − created_at: {v}");
    let after = windows_of(&state, &ids);
    let first = after.iter().map(|w| w.0).min().unwrap();
    assert_eq!(v["first_window_opens_at"], first);
    assert!(first > now, "the first window opens at Start + the planner's own first gap: {first} > {now}");
    assert_eq!(v["last_window_closes_at"], after.iter().map(|w| w.1).max().unwrap());
    let started_at = v["started_at"].as_i64().unwrap();
    assert!((started_at - now).abs() <= 5);
    assert_eq!(events_of(&state, "plan.started"), 1);

    let st = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st["plan"]["started_at"], started_at, "{st}");
    assert_eq!(st["can_start"], false);
    assert_eq!(st["next_window_opens_at"], first, "{st}");
    assert_eq!(st["last_window_closes_at"], v["last_window_closes_at"]);
    assert!(st["plan"]["start_preview"].is_null());
    let es = api_get(&base, &tok, "engine/status").await;
    assert_eq!(es["started_at"], started_at);
    assert_eq!(es["next_window_opens_at"], first);
    assert_eq!(es["signed_held"], 3);
    let d = api_get(&base, &tok, "plan/detail").await;
    assert_eq!(d["started_at"], started_at);

    // Idempotency = a clear 409, never a second shift.
    let (s, v) = api_post(&base, &tok, "plan/start", serde_json::json!({})).await;
    assert_eq!(s, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("already started"), "{v}");
    assert_eq!(events_of(&state, "plan.started"), 1);
    // Re-schedule is available after Start.
    let (s, v) = api_post(&base, &tok, "plan/reschedule", serde_json::json!({"start_offset_secs": 60, "spacing_secs": 60, "window_secs": 60})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["shifted"], 3);
}

// ---------- vault-and-scan-follow-ups 06: a page acts only on the vault it opened ----------

/// The header a request names its vault session with (the generation `/vault/status` gives).
const VAULT_HEADER: &str = "x-longship-vault";
const PW: &str = "correct horse battery staple fjord 9!";

/// A request with the token and, when given, the vault generation it was made under.
/// Sent by a plain client to a server with no helper in front of it ([`start_two_vaults`]).
async fn send_as(method: &str, base: &str, tok: &str, path: &str, generation: Option<&str>, body: Option<serde_json::Value>) -> (u16, serde_json::Value) {
    let mut r = reqwest::Client::new().request(method.parse().unwrap(), format!("{base}/api/{path}")).header("x-longship-token", tok);
    if let Some(g) = generation { r = r.header(VAULT_HEADER, g); }
    if let Some(b) = body { r = r.json(&b); }
    let r = r.send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(serde_json::json!(null)))
}

/// Vault "a" opened, locked, then vault "b" opened in the same server, as two tabs do it.
/// The server is the router as shipped: nothing adds a generation to a request here.
/// Returns (base, tok, state, a's generation, b's generation, TempDir).
async fn start_two_vaults() -> (String, String, Arc<AppState>, String, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(
        Network::Regtest, tok.clone(),
        server::ChainSettings { electrum_url: Some("tcp://127.0.0.1:1".into()), tor_enabled: Some(false), ..Default::default() },
        dir.path().join("vaults"),
    ));
    let app = server::build_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let generation = |v: &serde_json::Value| v["generation"].as_u64().unwrap().to_string();
    let (s, v) = send_as("POST", &base, &tok, "vault/create", None, Some(serde_json::json!({"name": "a", "password": PW}))).await;
    assert_eq!(s, 200, "{v}");
    let a = generation(&v);
    let (s, v) = send_as("POST", &base, &tok, "vault/lock", Some(&a), Some(serde_json::json!({}))).await;
    assert_eq!((s, v["unlocked"].as_bool()), (200, Some(false)), "{v}");
    let (s, v) = send_as("POST", &base, &tok, "vault/create", None, Some(serde_json::json!({"name": "b", "password": PW}))).await;
    assert_eq!(s, 200, "{v}");
    let b = generation(&v);
    assert_ne!(a, b, "each open is a session of its own");
    (base, tok, state, a, b, dir)
}

/// Every row of the open vault's log: a refused request must add none.
fn event_rows(state: &Arc<AppState>) -> i64 {
    state.store_guard().unwrap().conn().query_row("SELECT count(*) FROM events", [], |r| r.get(0)).unwrap()
}

/// The words a request made under another vault session is refused with, and the words for
/// one that names none.
const REFUSED_OTHER_VAULT: &str = "this page was opened under a vault that is no longer the open one — nothing was done; open your vault again from the vault list";
const REFUSED_NO_VAULT_NAMED: &str = "this request does not say which open vault it is for (the X-Longship-Vault header, the generation /api/vault/status gives) — nothing was done";

/// The review's case (finding 1): a page that opened vault A presses Start after another tab
/// locked A and opened B. The request carries the token, which is the same for both. It is
/// refused with its own status, B's plan is not started and B's log gains no row. A request
/// that names no vault is refused the same way. B's own page starts B's plan.
#[tokio::test]
async fn a_start_pressed_on_a_page_of_another_vault_is_refused_and_starts_nothing() {
    let (base, tok, state, a, b, _dir) = start_two_vaults().await;
    for (role, tpub) in [("old", TPUB_OLD), ("new", TPUB_NEW)] {
        let (s, v) = send_as("POST", &base, &tok, &format!("wallets/{role}/import"), Some(&b),
            Some(serde_json::json!({"xpub": tpub, "script_type": "wpkh", "label": null}))).await;
        assert_eq!(s, 200, "{v}");
    }
    seed_utxo(&state, "aa:0", 500_000);
    let (s, v) = send_as("POST", &base, &tok, "plan/generate", Some(&b), Some(serde_json::json!({"dial":2,"fee_budget_sats":null}))).await;
    assert_eq!(s, 200, "{v}");
    for id in plan_ids(&state) { seed_signed_unstarted(&state, id, &"aa".repeat(32)); }
    let (s, st) = send_as("GET", &base, &tok, "setup/status", Some(&b), None).await;
    assert_eq!((s, st["can_start"].as_bool()), (200, Some(true)), "b's plan is signed and can start: {st}");
    let rows = event_rows(&state);

    let (s, v) = send_as("POST", &base, &tok, "plan/start", Some(&a), Some(serde_json::json!({}))).await;
    assert_eq!(s, 412, "a's page pressed Start: {v}");
    assert_eq!(v["error"], REFUSED_OTHER_VAULT);
    assert_eq!(v["vault_changed"], true, "{v}");
    let (s, v) = send_as("POST", &base, &tok, "plan/start", None, Some(serde_json::json!({}))).await;
    assert_eq!(s, 412, "a request that names no vault: {v}");
    assert_eq!(v["error"], REFUSED_NO_VAULT_NAMED);
    let (s, v) = send_as("POST", &base, &tok, "plan/start", Some("not a number"), Some(serde_json::json!({}))).await;
    assert_eq!((s, v["error"].as_str()), (412, Some(REFUSED_NO_VAULT_NAMED)), "a generation that is no number: {v}");

    assert_eq!(events_of(&state, "plan.started"), 0, "b's plan was not started");
    let (_, st) = send_as("GET", &base, &tok, "setup/status", Some(&b), None).await;
    assert!(st["plan"]["started_at"].is_null(), "{st}");
    assert_eq!(event_rows(&state), rows, "a refused request leaves nothing in b's log");

    let (s, v) = send_as("POST", &base, &tok, "plan/start", Some(&b), Some(serde_json::json!({}))).await;
    assert_eq!(s, 200, "b's own page starts b's plan: {v}");
    assert_eq!(events_of(&state, "plan.started"), 1);
}

/// The other presses the review names as bound to no vault: an import, Discard, Prepare,
/// pause, a settings write and Lock, each sent by vault A's page after B was opened. Every
/// one is refused, and B is as it was: no wallet, not paused, no explorer saved, still
/// open, no new row in its log. Then B's own page pauses B.
#[tokio::test]
async fn every_press_of_another_vaults_page_is_refused_and_changes_nothing() {
    let (base, tok, state, a, b, _dir) = start_two_vaults().await;
    let rows = event_rows(&state);
    let presses = [
        ("an import", "wallets/old/import", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh", "label": null})),
        ("Discard", "plan/reset", serde_json::json!({})),
        ("Prepare", "txs/build-all", serde_json::json!({})),
        ("pause", "engine/pause", serde_json::json!({})),
        ("a settings write", "settings/explorer", serde_json::json!({"explorer_base": "https://mempool.space"})),
        ("Lock", "vault/lock", serde_json::json!({})),
    ];
    for (what, path, body) in &presses {
        for (named, generation, words) in [("a's generation", Some(a.as_str()), REFUSED_OTHER_VAULT), ("no generation", None, REFUSED_NO_VAULT_NAMED)] {
            let (s, v) = send_as("POST", &base, &tok, path, generation, Some(body.clone())).await;
            assert_eq!((s, v["error"].as_str()), (412, Some(words)), "{what} with {named}: {v}");
        }
    }
    let (_, st) = send_as("GET", &base, &tok, "vault/status", None, None).await;
    assert_eq!((st["unlocked"].as_bool(), st["generation"].as_u64().map(|g| g.to_string())), (Some(true), Some(b.clone())), "b is still the open vault: {st}");
    let (_, w) = send_as("GET", &base, &tok, "wallets", Some(&b), None).await;
    assert_eq!(w.as_array().map(Vec::len), Some(0), "no wallet was imported into b: {w}");
    let (_, es) = send_as("GET", &base, &tok, "engine/status", Some(&b), None).await;
    assert_eq!(es["paused"], false, "{es}");
    let (_, ex) = send_as("GET", &base, &tok, "settings/explorer", Some(&b), None).await;
    assert!(ex["explorer_base"].is_null(), "{ex}");
    assert_eq!(event_rows(&state), rows, "nothing was written into b's log");

    let (s, v) = send_as("POST", &base, &tok, "engine/pause", Some(&b), Some(serde_json::json!({}))).await;
    assert_eq!(s, 200, "b's own page pauses b: {v}");
    let (_, es) = send_as("GET", &base, &tok, "engine/status", Some(&b), None).await;
    assert_eq!(es["paused"], true, "{es}");
}

/// The routes that belong to no open vault. A literal, not read from the server: a route
/// added to this list in `lib.rs` (`belongs_to_no_vault`) fails the walk below until it is
/// added here too, with a reason there.
const UNBOUND_API_ROUTES: [(&str, &str); 7] = [
    ("GET", "/vault/status"),
    ("GET", "/vault/list"),
    ("POST", "/vault/open"),
    ("POST", "/vault/create"),
    ("POST", "/vault/erase"),
    ("POST", "/vault/pause-close"),
    ("GET", "/chain/status"),
];

/// Every `.route("…", get(…).post(…))` between two marks of the server's route table
/// (`crates/server/src/lib.rs`), as (method, path). Axum does not list a router's routes, so
/// the table is read as written.
fn routes_between(from: &str, to: &str) -> Vec<(&'static str, String)> {
    let src = include_str!("../src/lib.rs");
    let start = src.find(from).unwrap_or_else(|| panic!("lib.rs no longer has the line `{from}`"));
    let table = &src[start..start + src[start..].find(to).unwrap_or_else(|| panic!("lib.rs no longer has `{to}` after `{from}`"))];
    let mut found = Vec::new();
    // A comment can hold the word; only code lines are read.
    let code: String = table.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
    let mut rest = code.as_str();
    while let Some(at) = rest.find(".route(") {
        rest = &rest[at + ".route(".len()..];
        let next = rest.find(".route(").or_else(|| rest.find(".route_layer(")).or_else(|| rest.find(".nest(")).unwrap_or(rest.len());
        let one = &rest[..next];
        let path = one.split('"').nth(1).expect("a route's path is a string").to_string();
        let handlers = one.split('"').nth(2).unwrap();
        let mut methods = 0;
        for (word, method) in [("get(", "GET"), ("post(", "POST")] {
            if handlers.contains(word) { found.push((method, path.clone())); methods += 1; }
        }
        assert!(methods > 0, "the route {path} has a method this walk does not know ({handlers}): teach it");
        for other in ["put(", "delete(", "patch(", "any(", "on(", "head(", "options("] {
            assert!(!handlers.contains(other), "the route {path} has a method this walk does not know ({other}): teach it");
        }
    }
    found
}

/// The whole route table, walked: under `/api`, every route but the seven of
/// [`UNBOUND_API_ROUTES`] refuses a request made under another vault session, and one that
/// names none, before its handler runs. A route added to the table is bound with no line
/// written for it; this walk fails when one is not. The seven answer as they did. What a
/// browser asks for with no script (the page, its code, its fonts) needs neither the token
/// nor a generation.
#[tokio::test]
async fn every_route_but_the_ones_of_no_vault_refuses_another_vaults_page() {
    let (base, tok, _state, a, _b, _dir) = start_two_vaults().await;
    let api = routes_between("let api = Router::new()", ".route_layer(");
    // The walk reads the table up to its first layer. A route added after the layers would
    // be outside the walk, and outside the session gate and the token check as well.
    let table = include_str!("../src/lib.rs");
    let layers_on = &table[table.find(".route_layer(").expect("the /api table has its layers")..];
    let after_layers = &layers_on[..layers_on.find("Router::new()\n        .route(\"/health\"").expect("the page's own table follows the /api table")];
    // A comment can hold the word; only code lines are read.
    let late: Vec<&str> = after_layers.lines().filter(|l| !l.trim_start().starts_with("//") && l.contains(".route(")).collect();
    assert_eq!(late, Vec::<&str>::new(), "a route is added to the /api table after its layers: move it above the first .route_layer(");
    // 79 when this was written (71 paths, 8 of them with two methods), counted by hand.
    assert!(api.len() >= 79, "the walk found {} routes under /api: it no longer reads the table", api.len());
    for known in [("POST", "/plan/start"), ("POST", "/wallets/{role}/import"), ("GET", "/txs/{id}/psbt"), ("POST", "/vault/lock"), ("GET", "/price")] {
        assert!(api.iter().any(|(m, p)| (*m, p.as_str()) == known), "the walk did not find {known:?}");
    }
    for unbound in UNBOUND_API_ROUTES {
        assert!(api.iter().any(|(m, p)| (*m, p.as_str()) == unbound), "{unbound:?} is no longer a route: take it off the list");
    }
    for (method, path) in &api {
        let url = path.replace("{role}", "old").replace("{id}", "1");
        assert!(!url.contains('{'), "the route {path} has a part this walk does not fill in");
        let unbound = UNBOUND_API_ROUTES.iter().any(|(m, p)| m == method && p == path);
        for generation in [Some(a.as_str()), None] {
            let (s, v) = send_as(method, &base, &tok, &url[1..], generation, (*method == "POST").then(|| serde_json::json!({}))).await;
            if unbound {
                assert_ne!(s, 412, "{method} {path} belongs to no vault and must answer (generation {generation:?}): {v}");
            } else {
                assert_eq!((s, v["vault_changed"].as_bool()), (412, Some(true)), "{method} {path} must refuse a request of another vault session (generation {generation:?}): {v}");
            }
        }
    }
    // Outside /api: no token, no generation, no script.
    let page = routes_between("Router::new()\n        .route(\"/health\"", ".nest(\"/api\", api)");
    assert!(page.len() >= 8, "the walk found {} routes outside /api", page.len());
    for (method, path) in &page {
        let r = reqwest::Client::new().request(method.parse().unwrap(), format!("{base}{path}")).send().await.unwrap();
        assert_eq!(r.status(), 200, "{method} {path} is served to a browser as it is");
    }
}

/// Code review 2, finding 4 (ticket 06): a full close alone ends the vault session, with
/// no other vault opened after it. A page of the closed vault is told its vault changed
/// (412, so it shows the vault list), not "no vault open" (409, which leaves it on the
/// closed vault's screens).
#[tokio::test]
async fn a_page_of_a_vault_that_was_closed_is_refused_as_another_session_with_nothing_opened_since() {
    let dir = tempfile::tempdir().unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(
        Network::Regtest, tok.clone(),
        server::ChainSettings { electrum_url: Some("tcp://127.0.0.1:1".into()), tor_enabled: Some(false), ..Default::default() },
        dir.path().join("vaults"),
    ));
    let app = server::build_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let (s, v) = send_as("POST", &base, &tok, "vault/create", None, Some(serde_json::json!({"name": "only", "password": PW}))).await;
    assert_eq!(s, 200, "{v}");
    let session = v["generation"].as_u64().unwrap().to_string();
    let (s, v) = send_as("GET", &base, &tok, "wallets", Some(&session), None).await;
    assert_eq!(s, 200, "the page of the open vault: {v}");

    let (s, v) = send_as("POST", &base, &tok, "vault/lock", Some(&session), Some(serde_json::json!({}))).await;
    assert_eq!((s, v["unlocked"].as_bool(), v["screen_locked"].as_bool()), (200, Some(false), Some(false)), "{v}");
    for (method, path) in [("GET", "wallets"), ("GET", "plan"), ("POST", "plan/start")] {
        let (s, v) = send_as(method, &base, &tok, path, Some(&session), (method == "POST").then(|| serde_json::json!({}))).await;
        assert_eq!((s, v["vault_changed"].as_bool(), v["error"].as_str()), (412, Some(true), Some(REFUSED_OTHER_VAULT)), "{method} {path}: {v}");
    }
}

/// With no vault open: the vault list's own requests and the box's two health checks
/// answer a request that carries the token alone, and a vault is created and opened that
/// way. A vault route asked the same way is refused: the price is one (it reads the open
/// vault's price setting), so is the page's own error report.
#[tokio::test]
async fn with_no_vault_open_the_vault_list_and_the_health_checks_answer_without_a_generation() {
    let dir = tempfile::tempdir().unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(
        Network::Regtest, tok.clone(),
        server::ChainSettings { electrum_url: Some("tcp://127.0.0.1:1".into()), tor_enabled: Some(false), ..Default::default() },
        dir.path().join("vaults"),
    ));
    let app = server::build_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });

    let (s, st) = send_as("GET", &base, &tok, "vault/status", None, None).await;
    assert_eq!((s, st["unlocked"].as_bool(), st["migration"].as_str()), (200, Some(false), Some("nothing")), "{st}");
    let (s, v) = send_as("GET", &base, &tok, "vault/list", None, None).await;
    assert_eq!((s, v["vaults"].as_array().map(Vec::len)), (200, Some(0)), "{v}");
    let (s, v) = send_as("GET", &base, &tok, "chain/status?probe=false", None, None).await;
    assert_eq!(s, 200, "the box's node health check: {v}");
    let (s, v) = send_as("POST", &base, &tok, "vault/pause-close", None, Some(serde_json::json!({}))).await;
    assert_eq!((s, v["error"].as_str().map(|e| e.starts_with("no vault is sending in the background"))), (409, Some(true)), "{v}");
    let (s, v) = send_as("POST", &base, &tok, "vault/erase", None, Some(serde_json::json!({"name": "gone", "confirm_name": "gone"}))).await;
    assert_eq!((s, v["error"].as_str()), (404, Some("no vault named 'gone'")), "{v}");

    for path in ["price", "engine/status", "wallets"] {
        let (s, v) = send_as("GET", &base, &tok, path, None, None).await;
        assert_eq!((s, v["error"].as_str()), (412, Some(REFUSED_NO_VAULT_NAMED)), "{path}: {v}");
    }
    let (s, v) = send_as("POST", &base, &tok, "events/client", None, Some(serde_json::json!({"kind": "error", "text": "x"}))).await;
    assert_eq!(s, 412, "{v}");

    let (s, v) = send_as("POST", &base, &tok, "vault/create", None, Some(serde_json::json!({"name": "first", "password": PW}))).await;
    assert_eq!(s, 200, "{v}");
    let first = v["generation"].as_u64().unwrap().to_string();
    let (s, v) = send_as("GET", &base, &tok, "price", Some(&first), None).await;
    assert_eq!((s, v["mode"].as_str()), (200, Some("off")), "the price, asked by the page of the open vault: {v}");
    // A wrong token is still the token's refusal, whatever the request names.
    let (s, _) = send_as("GET", &base, "deadbeef", "price", Some(&first), None).await;
    assert_eq!(s, 401);
}

/// A page is not refused in its own vault. Closed and opened again from the vault list,
/// the open's answer gives the new session and the old one is refused. Locked while its
/// plan sends (D122: the screen locks, the vault stays open) and opened again with its
/// password, it is the same session: the page that never left is still that vault's page,
/// and while the screen is locked it is told so (423), not that the vault changed.
#[tokio::test]
async fn a_page_that_opened_its_vault_again_is_not_refused() {
    let (base, tok, state, _a, b, _dir) = start_two_vaults().await;
    let (s, v) = send_as("POST", &base, &tok, "vault/lock", Some(&b), Some(serde_json::json!({}))).await;
    assert_eq!((s, v["screen_locked"].as_bool()), (200, Some(false)), "nothing sends: the vault closes: {v}");
    let (s, v) = send_as("POST", &base, &tok, "vault/open", None, Some(serde_json::json!({"name": "b", "password": PW}))).await;
    assert_eq!(s, 200, "{v}");
    let again = v["generation"].as_u64().unwrap().to_string();
    assert_ne!(again, b, "closed and opened again is a new session");
    let (_, st) = send_as("GET", &base, &tok, "vault/status", None, None).await;
    assert_eq!(st["generation"].as_u64().map(|g| g.to_string()), Some(again.clone()), "the status gives the session the open gave: {st}");
    assert_eq!(send_as("GET", &base, &tok, "setup/status", Some(&again), None).await.0, 200);
    assert_eq!(send_as("GET", &base, &tok, "setup/status", Some(&b), None).await.0, 412, "the page from before the close");

    // A plan that sends: Lock locks the screen only.
    state.set_scheduler_interval(std::time::Duration::from_secs(60));
    for (role, tpub) in [("old", TPUB_OLD), ("new", TPUB_NEW)] {
        let (s, v) = send_as("POST", &base, &tok, &format!("wallets/{role}/import"), Some(&again),
            Some(serde_json::json!({"xpub": tpub, "script_type": "wpkh", "label": null}))).await;
        assert_eq!(s, 200, "{v}");
    }
    seed_utxo(&state, "aa:0", 500_000);
    let (s, v) = send_as("POST", &base, &tok, "plan/generate", Some(&again), Some(serde_json::json!({"dial":2,"fee_budget_sats":null}))).await;
    assert_eq!(s, 200, "{v}");
    seed_signed_with_real_tx(&state, plan_ids(&state)[0], &"22".repeat(32));
    state.store_guard().unwrap().conn().execute("UPDATE plans SET started_at = strftime('%s','now')", []).unwrap();
    let (s, v) = send_as("POST", &base, &tok, "vault/lock", Some(&again), Some(serde_json::json!({}))).await;
    assert_eq!((s, v["screen_locked"].as_bool()), (200, Some(true)), "{v}");
    let (s, v) = send_as("GET", &base, &tok, "setup/status", Some(&again), None).await;
    assert_eq!((s, v["screen_locked"].as_bool()), (423, Some(true)), "locked, not changed: {v}");
    let (s, v) = send_as("POST", &base, &tok, "vault/open", None, Some(serde_json::json!({"name": "b", "password": PW}))).await;
    assert_eq!((s, v["generation"].as_u64().map(|g| g.to_string())), (200, Some(again.clone())), "the same session: {v}");
    assert_eq!(send_as("GET", &base, &tok, "setup/status", Some(&again), None).await.0, 200, "the page that never left");
}

/// D55/#2 through the beat: an un-started plan whose (placeholder) windows have all
/// lapsed is NEVER broadcast by the beat (three manual ticks = three beats send nothing,
/// name "not started"), never re-anchored by the catch-up (windows untouched, no
/// `scheduler.catch_up`), never reported expired, and stays resettable; after Start the
/// same rig broadcasts on its re-anchored (then re-scheduled) windows.
#[tokio::test]
async fn unstarted_plan_never_broadcasts_or_reanchors_until_start() {
    let txs = shared(std::collections::HashMap::new());
    let history = shared(std::collections::HashMap::new());
    let sent = shared(Vec::new());
    let port = spawn_fake_electrum_full(txs.clone(), history.clone(), sent.clone(), 0);
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    seed_utxo(&state, "bb:0", 400_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let ids = plan_ids(&state);
    let (txid_a, _) = seed_signed_unstarted(&state, ids[0], &"aa".repeat(32));
    seed_signed_unstarted(&state, ids[1], &"bb".repeat(32));
    // Signed a day after planning: every placeholder window has lapsed by now.
    { state.store_guard().unwrap().conn().execute_batch(
        "UPDATE plans SET created_at = created_at - 86400; \
         UPDATE planned_txs SET not_before = not_before - 86400, not_after = not_after - 86400;").unwrap(); }
    let before = windows_of(&state, &ids);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    assert!(before.iter().all(|w| w.1 < now), "every window lapsed: {before:?}");

    for beat in 1..=3 {
        let (s, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
        assert_eq!(s, 200, "beat {beat}: {v}");
        assert!(v["broadcasted"].as_array().unwrap().is_empty(), "beat {beat}: nothing sent before Start: {v}");
        assert_eq!(v["reanchored"], 0, "beat {beat}: never re-anchored: {v}");
        assert_eq!(v["circuit_note"], "not started", "beat {beat}: {v}");
        assert!(v["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap().contains("not been started")), "beat {beat}: {v}");
        assert!(v["expired_signed"].as_array().unwrap().is_empty(), "beat {beat}: placeholders are never 'expired': {v}");
    }
    assert!(sent.lock().unwrap().is_empty(), "nothing reached the network");
    assert_eq!(windows_of(&state, &ids), before, "the catch-up left the placeholders alone");
    assert_eq!(events_of(&state, "scheduler.catch_up"), 0);
    assert_eq!(events_of(&state, "scheduler.expired_signed"), 0);
    let es = api_get(&base, &tok, "engine/status").await;
    assert_eq!(es["expired_signed"], 0, "{es}");
    assert_eq!(tx_row(&state, ids[0]).0, "signed");

    // Start: windows re-anchor a day forward (into the future), nothing due yet.
    let (s, v) = api_post(&base, &tok, "plan/start", serde_json::json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["first_window_opens_at"].as_i64().unwrap() > now, "{v}");
    let (s, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["broadcasted"].as_array().unwrap().is_empty(), "first window is still ahead: {v}");
    assert_eq!(v["next_window_opens_at"].as_i64().unwrap(), windows_of(&state, &ids).iter().map(|w| w.0).min().unwrap());
    // Bring the schedule forward the supported way (re-schedule is legal after Start) and
    // the beat sends exactly one.
    let (s, v) = api_post(&base, &tok, "plan/reschedule", serde_json::json!({"start_offset_secs": 1, "spacing_secs": 3600, "window_secs": 3600})).await;
    assert_eq!(s, 200, "{v}");
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let (s, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["broadcasted"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(sent.lock().unwrap().len(), 1);
    let first_sent = v["broadcasted"][0].as_str().unwrap().to_string();
    assert!(first_sent == txid_a || tx_row(&state, ids[1]).1.as_deref() == Some(first_sent.as_str()));
}

/// D55/#2: an un-started plan is resettable exactly as before (nothing is on the network).
#[tokio::test]
async fn unstarted_plan_is_resettable() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let ids = plan_ids(&state);
    seed_signed_unstarted(&state, ids[0], &"aa".repeat(32));
    let (s, v) = api_post(&base, &tok, "plan/reset", serde_json::json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(count_rows(&state, "plans"), 0);
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    assert_eq!(utxos[0]["planned"], false, "coin released: {utxos}");
}

/// The Trezor explorer's device boundary, stubbed: hands back a known tpub.
struct StubDevice {
    xpub: String,
    calls: std::sync::Arc<std::sync::Mutex<Vec<(String, bool)>>>,
}
impl server::DeviceXpubSource for StubDevice {
    fn account_xpub(&mut self, path: &str, _network: Network, show_display: bool) -> Result<(String, String), String> {
        self.calls.lock().unwrap().push((path.to_string(), show_display));
        Ok((self.xpub.clone(), "976d1a60".into()))
    }
}

/// Change #5: the Trezor-sourced explorer runs EXACTLY the pasted-xpub scan — same
/// addresses, same statuses, same totals for the same key (device stubbed at the service
/// boundary; the chain is a fake electrum with two used addresses) — reports the xpub,
/// fingerprint and `m/purpose'/coin'/account'` path per type, honors the account index,
/// and writes no wallet or address rows (one audit line without the xpub). Input errors
/// are 400s before any device or chain access.
#[tokio::test]
async fn xpub_scan_trezor_matches_the_pasted_explorer_and_writes_nothing() {
    // Two used addresses: receive index 1 and change index 0 of the fixture account.
    let r1 = wallet::derive_addresses(wallet::ScriptType::Wpkh, TPUB_OLD, Network::Regtest, &[0], 1, 1).unwrap();
    let c0 = wallet::derive_addresses(wallet::ScriptType::Wpkh, TPUB_OLD, Network::Regtest, &[1], 0, 1).unwrap();
    let used: std::collections::HashSet<String> = [electrum_scripthash(&r1[0]), electrum_scripthash(&c0[0])].into_iter().collect();
    let port = spawn_fake_electrum(used);
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    let before = persistence_snapshot(&state);

    let (s, v) = api_post(&base, &tok, "tools/xpub-scan", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh", "gap_limit": 5})).await;
    assert_eq!(s, 200, "{v}");
    let pasted = v["addresses"].clone();
    assert_eq!(v["used"], 2, "{v}");

    let calls = shared(Vec::new());
    let req: server::XpubScanTrezorReq = serde_json::from_value(serde_json::json!({"script_type": "wpkh", "account": 3, "gap_limit": 5})).unwrap();
    let resp = server::xpub_scan_trezor_with(state.clone(), req, Box::new(StubDevice { xpub: TPUB_OLD.into(), calls: calls.clone() })).await
        .unwrap_or_else(|e| panic!("{}", e.message));
    let resp = serde_json::to_value(&resp).unwrap();
    assert_eq!(resp["account"], 3);
    assert_eq!(resp["gap_limit"], 5);
    let accts = resp["accounts"].as_array().unwrap();
    assert_eq!(accts.len(), 1, "{resp}");
    let a = &accts[0];
    assert_eq!(a["script_type"], "wpkh");
    assert_eq!(a["path"], "m/84'/1'/3'", "regtest coin type 1', the requested account: {a}");
    assert_eq!(a["xpub"], TPUB_OLD);
    assert_eq!(a["fingerprint"], "976d1a60");
    assert_eq!(a["sub_paths"], serde_json::json!(["0", "1"]));
    assert_eq!(a["addresses"], pasted, "identical scan output for the same xpub");
    assert_eq!((a["used"].as_u64(), a["scanned"].as_u64()), (v["used"].as_u64(), v["scanned"].as_u64()));
    assert_eq!(a["total_balance_sats"], v["total_balance_sats"]);
    assert_eq!(*calls.lock().unwrap(), vec![("m/84'/1'/3'".to_string(), false)], "one device call, no display prompt by default");

    // "all" = four device prompts (one per type, in the standard order), display when asked.
    let calls2 = shared(Vec::new());
    let req: server::XpubScanTrezorReq = serde_json::from_value(serde_json::json!({"script_type": "all", "gap_limit": 2, "show_display": true})).unwrap();
    let resp = server::xpub_scan_trezor_with(state.clone(), req, Box::new(StubDevice { xpub: TPUB_OLD.into(), calls: calls2.clone() })).await
        .unwrap_or_else(|e| panic!("{}", e.message));
    let types: Vec<String> = resp.accounts.iter().map(|a| a.script_type.clone()).collect();
    assert_eq!(types, vec!["pkh", "sh-wpkh", "wpkh", "tr"]);
    let paths: Vec<(String, bool)> = calls2.lock().unwrap().clone();
    assert_eq!(paths, vec![("m/44'/1'/0'".to_string(), true), ("m/49'/1'/0'".to_string(), true), ("m/84'/1'/0'".to_string(), true), ("m/86'/1'/0'".to_string(), true)]);

    // Nothing persisted except the audit lines (never the xpub).
    let mut after = persistence_snapshot(&state);
    let ev_after = after.iter_mut().find(|(t, _)| *t == "events").unwrap();
    let ev_before = before.iter().find(|(t, _)| *t == "events").unwrap().1;
    assert_eq!(ev_after.1, ev_before + 3, "one audit line per scan");
    ev_after.1 = ev_before;
    assert_eq!(after, before, "no wallet/address/plan rows written");
    {
        let s = state.store_guard().unwrap();
        let leak: i64 = s.conn().query_row("SELECT count(*) FROM events WHERE detail LIKE '%tpub%'", [], |r| r.get(0)).unwrap();
        assert_eq!(leak, 0, "the xpub never reaches the audit log");
        let n: i64 = s.conn().query_row("SELECT count(*) FROM events WHERE kind='tools.xpub_scan_trezor'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2);
    }

    // Input validation happens before any device or chain access.
    for body in [serde_json::json!({}), serde_json::json!({"script_type": "bogus"}), serde_json::json!({"script_type": "wpkh", "gap_limit": 0}),
                 serde_json::json!({"script_type": "wpkh", "account": 2147483648u64})] {
        let (s, v) = api_post(&base, &tok, "tools/xpub-scan/trezor", body.clone()).await;
        assert_eq!(s, 400, "{body}: {v}");
    }
}

/// The device boundary answering the way an absent/locked Trezor does.
struct AbsentDevice;
impl server::DeviceXpubSource for AbsentDevice {
    fn account_xpub(&mut self, path: &str, _network: Network, _show_display: bool) -> Result<(String, String), String> {
        Err(format!("trezor get_xpub {path}: no Trezor device found"))
    }
}

/// Change #5: a device failure (absent, locked, busy) is a clean 500 naming the device
/// problem — the same text the wizard's Trezor import gives — with no panic and nothing
/// written. The boundary is stubbed: this rig must never open a USB session on the
/// machine's real Trezor (the owner's device may be mid-rehearsal), so the real
/// `TrezorXpubSource` is exercised only by hand with a device.
#[tokio::test]
async fn xpub_scan_trezor_without_a_device_is_a_clean_error_and_writes_nothing() {
    let (_base, _tok, state, _dir) = start_offline().await;
    let before = persistence_snapshot(&state);
    let req: server::XpubScanTrezorReq = serde_json::from_value(serde_json::json!({"script_type": "all"})).unwrap();
    let err = server::xpub_scan_trezor_with(state.clone(), req, Box::new(AbsentDevice)).await.err().expect("a device failure is an error");
    assert_eq!(err.status, 500, "{}", err.message);
    assert!(err.message.contains("no Trezor device found") && err.message.contains("m/44'/1'/0'"), "names the device problem and the path: {}", err.message);
    assert_eq!(persistence_snapshot(&state), before, "nothing written on a device failure");
}

// ---------- D64: hidden-wallet (passphrase) protection set on the device from the tool ----------

/// A device whose passphrase setting starts at `on` and flips when asked — unless `stuck`,
/// in which case it accepts the request and keeps reporting the old value (a device that
/// answered Success yet did not change, or a Cancel that some firmware reports as success).
struct SettingDevice { on: bool, stuck: bool, sets: Vec<bool> }
impl server::DevicePassphraseSetting for SettingDevice {
    fn get(&mut self) -> Result<trezor::DeviceSettings, String> {
        Ok(trezor::DeviceSettings { passphrase_protection: self.on, label: Some("rehearsal".into()), model: "T".into() })
    }
    fn set(&mut self, enabled: bool) -> Result<trezor::DeviceSettings, String> {
        self.sets.push(enabled);
        if !self.stuck { self.on = enabled; }
        self.get()
    }
}
struct AbsentSettingDevice;
impl server::DevicePassphraseSetting for AbsentSettingDevice {
    fn get(&mut self) -> Result<trezor::DeviceSettings, String> { Err("trezor passphrase-protection: no Trezor device found".into()) }
    fn set(&mut self, _enabled: bool) -> Result<trezor::DeviceSettings, String> { self.get() }
}

/// The read answers what the device reports; the change answers the setting re-read from
/// the device and logs one audit line. Nothing else is written: the setting lives in the
/// device. The boundary is stubbed — the rig must never open a USB session on the machine's
/// real Trezor.
#[tokio::test]
async fn passphrase_protection_is_read_from_and_set_on_the_device() {
    let (_base, _tok, state, _dir) = start_offline().await;
    let r = server::trezor_passphrase_get_with(state.clone(), Box::new(SettingDevice { on: false, stuck: false, sets: vec![] })).await.unwrap();
    assert!(!r.enabled && r.label.as_deref() == Some("rehearsal") && r.model == "T");

    let req: server::DevicePassphraseReq = serde_json::from_value(serde_json::json!({"enabled": true})).unwrap();
    let r = server::trezor_passphrase_set_with(state.clone(), req, Box::new(SettingDevice { on: false, stuck: false, sets: vec![] })).await.unwrap();
    assert!(r.enabled, "answers the re-read setting");
    assert_eq!(events_of(&state, "device.passphrase_protection"), 1, "one audit line");
    let detail: String = state.store_guard().unwrap().conn()
        .query_row("SELECT detail FROM events WHERE kind='device.passphrase_protection'", [], |r| r.get(0)).unwrap();
    assert!(detail.contains("enabled=true") && detail.contains("path=server-usb") && detail.contains("model=T"), "{detail}");

    let req: server::DevicePassphraseReq = serde_json::from_value(serde_json::json!({"enabled": false})).unwrap();
    let r = server::trezor_passphrase_set_with(state.clone(), req, Box::new(SettingDevice { on: true, stuck: false, sets: vec![] })).await.unwrap();
    assert!(!r.enabled);
}

/// A device that reports the OLD setting after the change is a 500 naming both values —
/// the tool never claims a change the device does not confirm — and logs nothing.
#[tokio::test]
async fn passphrase_protection_change_the_device_does_not_report_is_an_error() {
    let (_base, _tok, state, _dir) = start_offline().await;
    let req: server::DevicePassphraseReq = serde_json::from_value(serde_json::json!({"enabled": true})).unwrap();
    let err = server::trezor_passphrase_set_with(state.clone(), req, Box::new(SettingDevice { on: false, stuck: true, sets: vec![] })).await.err().expect("a mismatch is an error");
    assert_eq!(err.status, 500, "{}", err.message);
    assert!(err.message.contains("reports passphrase protection OFF") && err.message.contains("expected ON"), "{}", err.message);
    assert_eq!(events_of(&state, "device.passphrase_protection"), 0, "nothing logged");
}

/// No device: a clean 500 naming the problem, for the read and the change alike.
#[tokio::test]
async fn passphrase_protection_without_a_device_is_a_clean_error() {
    let (_base, _tok, state, _dir) = start_offline().await;
    let before = persistence_snapshot(&state);
    let err = server::trezor_passphrase_get_with(state.clone(), Box::new(AbsentSettingDevice)).await.err().unwrap();
    assert_eq!(err.status, 500);
    assert!(err.message.contains("no Trezor device found"), "{}", err.message);
    let req: server::DevicePassphraseReq = serde_json::from_value(serde_json::json!({"enabled": true})).unwrap();
    let err = server::trezor_passphrase_set_with(state.clone(), req, Box::new(AbsentSettingDevice)).await.err().unwrap();
    assert_eq!(err.status, 500);
    assert!(err.message.contains("no Trezor device found"), "{}", err.message);
    assert_eq!(persistence_snapshot(&state), before, "nothing written");
}

/// The routes exist behind the token (the real device boundary is never exercised here: on
/// a machine without a Trezor both answer the absent-device 500, which is all this pins).
#[tokio::test]
async fn passphrase_protection_routes_are_wired() {
    let (base, tok, _dir) = start().await;
    let r = client().get(format!("{base}/api/tools/trezor/passphrase-protection")).send().await.unwrap();
    assert_eq!(r.status(), 401, "token required");
    let r = client().post(format!("{base}/api/tools/trezor/passphrase-protection")).header("x-longship-token", &tok)
        .json(&serde_json::json!({"enabled": "yes"})).send().await.unwrap();
    assert!(r.status() == 400 || r.status() == 422, "a malformed body is rejected before any device I/O: {}", r.status());
}

// ---------- D56: amounts independent of the utxo rows; unsigned_count = the unsigned pipeline ----------

/// The persisted `(input_sats, fee_sats)` of a planned tx.
fn persisted_amounts(state: &Arc<AppState>, id: i64) -> (Option<i64>, Option<i64>) {
    let s = state.store_guard().unwrap();
    s.conn().query_row("SELECT input_sats, fee_sats FROM planned_txs WHERE id=?1", [id],
        |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
}

fn utxo_rows(state: &Arc<AppState>) -> i64 {
    let s = state.store_guard().unwrap();
    s.conn().query_row("SELECT count(*) FROM utxos", [], |r| r.get(0)).unwrap()
}

/// D56 (audit §7 notes 31/36, seen live on the owner's signet vault): a real plan on the
/// fake chain — fresh keys, real funding, real sync, a real PSBT build through the route,
/// test-key signing through `submit-signed`, a real broadcast through the tick, the REAL
/// heartbeat confirming it and completing the plan, which PRUNES the spent `utxos` rows —
/// after which `/plan/detail`, `/txs/:id/psbt` (the pre-sign "VERIFY these" table) and
/// `/plan` still report the ORIGINAL input amount, address and fee (persisted on the row
/// when the PSBT was built). With the persisted columns NULLed (a pre-v12 row) the readers
/// fall back to the PSBT blob, same numbers; with no blob either they answer null +
/// `amounts_known: false` — never 0. And the completed plan reports `unsigned_count: 0`.
#[tokio::test]
async fn amounts_survive_confirmation_and_the_pruning_of_the_spent_utxo_rows() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    let (src_seed, dst_seed) = (live_sign::random_seed(), live_sign::random_seed());
    let (src_tpub, dst_tpub) = (live_sign::account_tpub(src_seed), live_sign::account_tpub(dst_seed));
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": src_tpub, "script_type": "wpkh"})).await.status(), 200);
    assert_eq!(import(&base, &tok, "new", serde_json::json!({"xpub": dst_tpub, "script_type": "wpkh"})).await.status(), 200);
    let src_addr = wallet::derive_addresses(wallet::ScriptType::Wpkh, &src_tpub, Network::Regtest, &[0], 0, 1).unwrap()[0].clone();
    let (funding_txid, funding_hex) = coinbase_to(&src_addr, 500_000, 9);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 1, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["tx_count"], 1, "{v}");
    let gen_fee = v["total_fee_sats"].as_u64().unwrap();
    assert!(gen_fee > 0, "{v}");
    let id = plan_ids(&state)[0];
    let outpoint = format!("{funding_txid}:0");

    // Before the build: nothing persisted, the never-built row resolves via its utxo row.
    assert_eq!(persisted_amounts(&state, id), (None, None));
    let d = api_get(&base, &tok, "plan/detail").await;
    assert_eq!(d["txs"][0]["amounts_source"], "utxo_rows", "{d}");
    assert_eq!(d["txs"][0]["input_sats"], 500_000, "{d}");
    assert_eq!(d["txs"][0]["fee_sats"], gen_fee, "{d}");
    assert_eq!(d["amounts_complete"], true, "{d}");

    // A real build through the route: the PSBT's own values are persisted on the row.
    let (st, v) = api_post(&base, &tok, &format!("txs/{id}/build"), serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let psbt_b64 = v["psbt"].as_str().unwrap().to_string();
    assert_eq!(persisted_amounts(&state, id), (Some(500_000), Some(gen_fee as i64)), "persisted at build time");
    let p = api_get(&base, &tok, &format!("txs/{id}/psbt")).await;
    assert_eq!(p["amounts_source"], "persisted", "{p}");
    assert_eq!(p["amounts_known"], true, "{p}");
    assert_eq!((p["input_sats"].as_u64(), p["fee_sats"].as_u64()), (Some(500_000), Some(gen_fee)), "{p}");
    assert_eq!(p["inputs"][0]["outpoint"], outpoint, "{p}");
    assert_eq!(p["inputs"][0]["amount_sats"], 500_000, "{p}");
    assert_eq!(p["inputs"][0]["address"], src_addr, "{p}");
    let out_sum: u64 = p["outputs"].as_array().unwrap().iter().map(|o| o["amount_sats"].as_u64().unwrap()).sum();
    assert_eq!(out_sum + gen_fee, 500_000, "fee = inputs − outputs: {p}");
    // D95: the same transaction as the signer will show it — read from the PSBT just built.
    let view = &p["signing_view"];
    assert_eq!(view["inputs"], serde_json::json!([{"outpoint": outpoint, "amount_sats": 500_000, "address": src_addr}]), "{p}");
    assert_eq!((view["input_sats"].as_u64(), view["fee_sats"].as_u64()), (Some(500_000), Some(gen_fee)), "{p}");
    assert_eq!(view["matches_plan"], true, "{p}");
    let pairs = |outs: &serde_json::Value| -> Vec<(String, u64)> {
        let mut v: Vec<(String, u64)> = outs.as_array().unwrap().iter()
            .map(|o| (o["to_address"].as_str().unwrap().to_string(), o["amount_sats"].as_u64().unwrap())).collect();
        v.sort();
        v
    };
    assert_eq!(pairs(&view["outputs"]), pairs(&p["outputs"]), "the plan's outputs, in the PSBT's order: {p}");
    let snapshot_before = {
        let mut d = api_get(&base, &tok, "plan/detail").await;
        d["now_unix"] = serde_json::Value::Null;
        d
    };
    assert_eq!(snapshot_before["txs"][0]["amounts_source"], "persisted", "{snapshot_before}");

    // Test-key signing → held; the window opened by hand and the plan started (as the
    // confirmation rig does), one real broadcast through the tick.
    let signed_hex = live_sign::sign(&psbt_b64, src_seed);
    let (st, v) = api_post(&base, &tok, &format!("txs/{id}/submit-signed"), serde_json::json!({"psbt": signed_hex})).await;
    assert_eq!(st, 200, "{v}");
    let txid = tx_row_txid(&state.store_guard().unwrap(), id);
    started_and_due(&state, Some(id));
    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");

    // The real heartbeat: mined at depth 1 → confirmed → verified → completed → pruned.
    server::scheduler::spawn(state.clone(), std::time::Duration::from_secs(1));
    chain.lock().unwrap().mine(Some(&txid));
    wait_until("confirmed", 30, || tx_watch(&state, id).0 == "confirmed").await;
    wait_until("plan completed", 30, || events_of(&state, "plan.completed") == 1).await;
    wait_until("spent utxo rows pruned", 30, || utxo_rows(&state) == 0).await;
    assert_eq!(events_of(&state, "engine.spent_inputs_pruned"), 1);

    // THE symptom: every amount reader used to show 0 here. Now: the original numbers.
    let d = api_get(&base, &tok, "plan/detail").await;
    let t = &d["txs"][0];
    assert_eq!(t["state"], "confirmed", "{d}");
    assert_eq!(t["amounts_source"], "persisted", "{d}");
    assert_eq!(t["amounts_known"], true, "{d}");
    assert_eq!((t["input_sats"].as_u64(), t["fee_sats"].as_u64()), (Some(500_000), Some(gen_fee)), "{d}");
    assert_eq!(t["inputs"][0]["amount_sats"], 500_000, "{d}");
    assert_eq!(t["inputs"][0]["address"], src_addr, "address derived from the PSBT once the utxo row is gone: {d}");
    assert_eq!((d["total_input_sats"].as_u64(), d["total_fee_sats"].as_u64()), (Some(500_000), Some(gen_fee)), "{d}");
    assert_eq!((d["amounts_complete"].as_bool(), d["unknown_amount_txs"].as_u64()), (Some(true), Some(0)), "{d}");
    {
        let mut after = d.clone();
        after["now_unix"] = serde_json::Value::Null;
        // Everything about amounts is byte-identical to the pre-sign snapshot; only the
        // tx's state/txid/windows and the plan's started_at moved on.
        for key in ["inputs", "outputs", "input_sats", "fee_sats", "amounts_known", "amounts_source", "fee_band_sat_per_vb"] {
            assert_eq!(after["txs"][0][key], snapshot_before["txs"][0][key], "{key} changed across confirmation");
        }
        for key in ["total_input_sats", "total_fee_sats", "amounts_complete", "unknown_amount_txs", "tx_count"] {
            assert_eq!(after[key], snapshot_before[key], "{key} changed across confirmation");
        }
    }
    let p = api_get(&base, &tok, &format!("txs/{id}/psbt")).await;
    assert_eq!((p["input_sats"].as_u64(), p["fee_sats"].as_u64()), (Some(500_000), Some(gen_fee)), "{p}");
    assert_eq!(p["inputs"][0]["amount_sats"], 500_000, "{p}");
    assert_eq!(p["inputs"][0]["address"], src_addr, "{p}");
    let plan = api_get(&base, &tok, "plan").await;
    assert_eq!((plan["total_input_sats"].as_u64(), plan["total_fee_sats"].as_u64()), (Some(500_000), Some(gen_fee)), "{plan}");
    assert_eq!(plan["amounts_complete"], true, "{plan}");
    // Bug 2 on the same plan: three-of-three confirmed used to read "3 unsigned".
    let st_v = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st_v["plan"]["status"], "completed", "{st_v}");
    assert_eq!((st_v["unsigned_count"].as_i64(), st_v["can_start"].as_bool()), (Some(0), Some(false)), "{st_v}");
    assert_eq!((st_v["plan"]["unsigned_count"].as_i64(), st_v["plan"]["can_start"].as_bool()), (Some(0), Some(false)), "{st_v}");
    let es = api_get(&base, &tok, "engine/status").await;
    assert_eq!((es["unsigned_count"].as_i64(), es["can_start"].as_bool()), (Some(0), Some(false)), "{es}");

    // A pre-v12 row (nothing persisted): the readers fall back to the PSBT blob itself.
    { state.store_guard().unwrap().conn().execute("UPDATE planned_txs SET input_sats=NULL, fee_sats=NULL", []).unwrap(); }
    let d = api_get(&base, &tok, "plan/detail").await;
    assert_eq!(d["txs"][0]["amounts_source"], "psbt", "{d}");
    assert_eq!((d["txs"][0]["input_sats"].as_u64(), d["txs"][0]["fee_sats"].as_u64()), (Some(500_000), Some(gen_fee)), "{d}");
    assert_eq!(d["txs"][0]["inputs"][0]["amount_sats"], 500_000, "{d}");
    assert_eq!(d["txs"][0]["inputs"][0]["address"], src_addr, "{d}");
    assert_eq!((d["total_input_sats"].as_u64(), d["total_fee_sats"].as_u64()), (Some(500_000), Some(gen_fee)), "{d}");
    let plan = api_get(&base, &tok, "plan").await;
    assert_eq!((plan["total_input_sats"].as_u64(), plan["total_fee_sats"].as_u64()), (Some(500_000), Some(gen_fee)), "{plan}");

    // No blob and no utxo row either: unknown — null, flagged, never 0.
    { state.store_guard().unwrap().conn().execute("DELETE FROM psbts", []).unwrap(); }
    let d = api_get(&base, &tok, "plan/detail").await;
    let t = &d["txs"][0];
    assert_eq!(t["amounts_source"], "unknown", "{d}");
    assert_eq!(t["amounts_known"], false, "{d}");
    assert!(t["input_sats"].is_null() && t["fee_sats"].is_null(), "{d}");
    assert!(t["inputs"][0]["amount_sats"].is_null(), "never 0: {d}");
    assert!(t["inputs"][0]["address"].is_null(), "never the outpoint as an address: {d}");
    assert_eq!(t["inputs"][0]["outpoint"], outpoint, "{d}");
    assert_eq!((d["amounts_complete"].as_bool(), d["unknown_amount_txs"].as_u64()), (Some(false), Some(1)), "{d}");
    assert_eq!((d["total_input_sats"].as_u64(), d["total_fee_sats"].as_u64()), (Some(0), Some(0)), "totals over the known txs only, flagged partial: {d}");
    let plan = api_get(&base, &tok, "plan").await;
    assert_eq!((plan["amounts_complete"].as_bool(), plan["unknown_amount_txs"].as_u64()), (Some(false), Some(1)), "{plan}");
}

/// D56 (bug 2): `unsigned_count` counts ONLY the txs still on the way to a signature
/// (queued / building / awaiting_signature) and is 0 once the plan is started or
/// completed — the pre-fix `state != 'signed'` reported a completed plan's three confirmed
/// txs as "3 unsigned" (`can_start: false`, "3 to sign" in the chip). `can_start` stays
/// exact: a `failed` row of an un-started plan blocks Start without being "unsigned"
/// (the engine's refusal names it). All three status surfaces carry the same number.
#[tokio::test]
async fn unsigned_count_is_the_unsigned_pipeline_and_zero_once_started_or_completed() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    seed_utxo(&state, "bb:0", 400_000);
    seed_utxo(&state, "cc:0", 300_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let ids = plan_ids(&state);
    assert_eq!(ids.len(), 3);
    let set_state = |id: i64, st: &str| {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state=?1 WHERE id=?2", rusqlite::params![st, id]).unwrap();
    };
    let gate = |st: &serde_json::Value| (st["unsigned_count"].as_i64().unwrap(), st["can_start"].as_bool().unwrap());
    async fn all_three(base: &str, tok: &str) -> ((i64, bool), (i64, bool), (i64, bool)) {
        let st = api_get(base, tok, "setup/status").await;
        let es = api_get(base, tok, "engine/status").await;
        let g = |v: &serde_json::Value| (v["unsigned_count"].as_i64().unwrap(), v["can_start"].as_bool().unwrap());
        (g(&st), g(&st["plan"]), g(&es))
    }

    // Un-started: every pipeline state counts, `signed` and `failed` do not.
    assert_eq!(all_three(&base, &tok).await, ((3, false), (3, false), (3, false)), "3 queued");
    set_state(ids[0], "building");
    set_state(ids[1], "awaiting_signature");
    assert_eq!(all_three(&base, &tok).await, ((3, false), (3, false), (3, false)), "queued + building + awaiting");
    set_state(ids[2], "signed");
    assert_eq!(all_three(&base, &tok).await, ((2, false), (2, false), (2, false)));
    set_state(ids[0], "failed");
    let (a, b, c) = all_three(&base, &tok).await;
    assert_eq!((a, b, c), ((1, false), (1, false), (1, false)), "a failed row is not 'unsigned' but still blocks Start");
    set_state(ids[0], "signed");
    set_state(ids[1], "signed");
    assert_eq!(all_three(&base, &tok).await, ((0, true), (0, true), (0, true)), "all signed: Start possible");

    // Started: 0 whatever the rows say (a started plan's txs are past signing).
    let (s, v) = api_post(&base, &tok, "plan/start", serde_json::json!({})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(all_three(&base, &tok).await, ((0, false), (0, false), (0, false)));
    set_state(ids[0], "broadcasting");
    set_state(ids[1], "confirming");
    set_state(ids[2], "confirmed");
    assert_eq!(all_three(&base, &tok).await, ((0, false), (0, false), (0, false)), "in flight");
    set_state(ids[0], "confirmed");
    set_state(ids[1], "confirmed");
    let st = api_get(&base, &tok, "setup/status").await;
    assert_eq!(gate(&st), (0, false), "3/3 confirmed is not '3 unsigned': {st}");
    assert_eq!(st["engine"]["confirmed"], 3, "{st}");

    // Completed: 0.
    { state.store_guard().unwrap().conn().execute("UPDATE plans SET status='completed'", []).unwrap(); }
    assert_eq!(all_three(&base, &tok).await, ((0, false), (0, false), (0, false)));
    // Even a completed plan that somehow carries a non-terminal row does not read as
    // "unsigned" — the plan is history (D41), nothing about it is waiting for a signature.
    set_state(ids[0], "queued");
    assert_eq!(all_three(&base, &tok).await, ((0, false), (0, false), (0, false)));
}

// ---------- D57: a completed plan is history, not the current plan ----------

/// D57 (the owner's signet reproduction): plan 1 completed, plan 2 generated, then "Edit
/// plan" → `/plan/reset` deletes plan 2 and the LATEST plan is the completed plan 1 again.
/// Every status surface must say that plan is not current; approve / build-all / retry on
/// it are REFUSED (409) and write and log nothing — the pre-fix approve flipped the
/// archived plan back to `approved` (`plan.reviewed` → `tx.build_all built=0`, then the beat
/// re-verified and re-completed it). A fresh generate is what makes a current plan again.
#[tokio::test]
async fn reset_with_a_completed_predecessor_leaves_history_not_a_current_plan() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    // Plan 1 = a completed earlier migration (verified), archived partial shape: one
    // confirmed tx plus one failed row whose coin was released — the retry target.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO plans (dial, privacy_score, notes, status, verification, verified_at, started_at)
             VALUES (5, 0.5, 'previous', 'completed', '{\"status\":\"verified\",\"depth\":1}', 1700000000, 1699990000)",
            [],
        ).unwrap();
        s.conn().execute(
            "INSERT INTO planned_txs (plan_id, seq, spec, state, txid, not_before, not_after)
             VALUES (1, 0, '{\"inputs\":[\"old:0\"],\"outputs\":[{\"amount_sats\":1000,\"to_address\":\"x\"}]}', 'confirmed', 'deadbeef', 1699990100, 1699993700),
                    (1, 1, '{\"inputs\":[\"old:1\"],\"outputs\":[{\"amount_sats\":1000,\"to_address\":\"y\"}]}', 'failed', NULL, 1699990200, 1699993800)",
            [],
        ).unwrap();
        s.conn().execute(
            "INSERT INTO events (kind, detail) VALUES ('plan.verified', 'plan_id=1'), ('plan.completed', 'plan_id=1')",
            [],
        ).unwrap();
    }
    let failed_id: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT id FROM planned_txs WHERE state='failed'", [], |r| r.get(0)).unwrap()
    };
    seed_utxo(&state, "bb:1", 400_000);

    // Plan 2 (current).
    let r = generate(&base, &tok).await;
    assert_eq!(r.status(), 200);
    let gen: serde_json::Value = r.json().await.unwrap();
    assert_eq!(gen["plan_id"], 2, "{gen}");
    assert_eq!(gen["is_current"], true, "{gen}");
    assert_eq!(gen["status"], "approved", "{gen}");
    let st = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st["plan"]["id"], 2, "{st}");
    assert_eq!(st["plan"]["is_current"], true, "{st}");

    // "Edit plan" → reset deletes plan 2; the completed plan 1 is latest again.
    let (code, v) = api_post(&base, &tok, "plan/reset", serde_json::json!({})).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(events_of(&state, "plan.reset"), 1);
    let st = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st["plan"]["id"], 1, "{st}");
    assert_eq!(st["plan"]["status"], "completed", "{st}");
    assert_eq!(st["plan"]["is_current"], false, "the completed plan is not current: {st}");
    assert_eq!(st["can_start"], false, "{st}");
    let plan = api_get(&base, &tok, "plan").await;
    assert_eq!(plan["plan_id"], 1, "{plan}");
    assert_eq!(plan["status"], "completed", "{plan}");
    assert_eq!(plan["is_current"], false, "{plan}");
    let detail = api_get(&base, &tok, "plan/detail").await;
    assert_eq!(detail["plan_id"], 1, "{detail}");
    assert_eq!(detail["plan_status"], "completed", "{detail}");
    assert_eq!(detail["is_current"], false, "{detail}");

    let plan1 = || {
        let s = state.store_guard().unwrap();
        let row: (String, Option<String>, Option<i64>) = s.conn().query_row(
            "SELECT status, verification, verified_at FROM plans WHERE id=1", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        let states: Vec<String> = s.conn().prepare("SELECT state FROM planned_txs WHERE plan_id=1 ORDER BY seq").unwrap()
            .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        (row, states)
    };
    let before = plan1();
    let events_before: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT count(*) FROM events WHERE kind NOT LIKE 'api.%'", [], |r| r.get(0)).unwrap()
    };

    // Approve on the completed plan: refused, and it stays completed (the actual bug).
    let (code, v) = api_post(&base, &tok, "plan/review", serde_json::json!({})).await;
    assert_eq!(code, 409, "{v}");
    let err = v["error"].as_str().unwrap_or("");
    assert!(err.contains("plan 1 is completed") && err.contains("generate a new plan"), "{v}");
    assert_eq!(events_of(&state, "plan.reviewed"), 0, "nothing logged");
    // Build-all on the completed plan: refused, no `tx.build_all built=0`.
    let (code, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!(code, 409, "{v}");
    assert_eq!(events_of(&state, "tx.build_all"), 0, "nothing logged");
    // Retry of the archived plan's failed row: refused too.
    let (code, v) = api_post(&base, &tok, &format!("txs/{failed_id}/retry"), serde_json::json!({})).await;
    assert_eq!(code, 409, "{v}");
    assert!(v["error"].as_str().unwrap_or("").contains("completed plan"), "{v}");
    assert_eq!(events_of(&state, "tx.retried"), 0);
    assert_eq!(plan1(), before, "the completed plan is untouched by every refused write");
    let events_after: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT count(*) FROM events WHERE kind NOT LIKE 'api.%'", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(events_after, events_before, "refusals change nothing — only the request log says they were refused (D93)");
    // Its history stays readable: verified once, completed once.
    assert_eq!(events_of(&state, "plan.verified"), 1);
    assert_eq!(events_of(&state, "plan.completed"), 1);

    // A fresh generate is the way forward: plan 3 is current, approve and build-all act
    // on IT (build-all is a 200 whose builds fail on the refused node — the route ran).
    let r = generate(&base, &tok).await;
    assert_eq!(r.status(), 200, "the completed plan never blocks a new one");
    let gen: serde_json::Value = r.json().await.unwrap();
    let new_id = gen["plan_id"].as_i64().unwrap();
    assert_ne!(new_id, 1, "{gen}");
    assert_eq!(gen["is_current"], true, "{gen}");
    let st = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st["plan"]["id"], new_id, "{st}");
    assert_eq!(st["plan"]["is_current"], true, "{st}");
    let (code, v) = api_post(&base, &tok, "plan/review", serde_json::json!({})).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["plan_id"], new_id, "{v}");
    assert_eq!(events_of(&state, "plan.reviewed"), 1);
    {
        let s = state.store_guard().unwrap();
        let detail: String = s.conn().query_row(
            "SELECT detail FROM events WHERE kind='plan.reviewed'", [], |r| r.get(0)).unwrap();
        assert!(detail.starts_with(&format!("plan_id={new_id} — ")), "{detail}");
    }
    let (code, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(events_of(&state, "tx.build_all"), 1);
    assert_eq!(plan1(), before, "plan 1 still the untouched previous migration");
}

/// D57 on the real heartbeat over the fake chain: once a plan is verified and completed,
/// later beats — with the tip moving (a new tip changes the `plan.verified` wording, so
/// `log_once` would NOT have deduplicated a re-run) — never re-verify or re-complete it,
/// and `/plan/review` can no longer reopen it (the pre-fix path that caused exactly that).
#[tokio::test]
async fn completed_plan_is_not_reverified_on_later_beats_and_approve_cannot_reopen_it() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_both_wallets(&base, &tok).await;
    let (funding_txid, funding_hex) = coinbase_to(&old_address(0), 500_000, 1);
    { let mut c = chain.lock().unwrap(); c.add_tx(&funding_hex); c.mine(Some(&funding_txid)); }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["is_current"], true, "{v}");
    let id: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT id FROM planned_txs ORDER BY seq LIMIT 1", [], |r| r.get(0)).unwrap()
    };
    let (txid, _hex) = seed_signed_with_real_tx(&state, id, &funding_txid);
    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");

    // The real heartbeat: mined at regtest depth 1 → confirmed → verified → completed.
    server::scheduler::spawn(state.clone(), std::time::Duration::from_secs(1));
    chain.lock().unwrap().mine(Some(&txid));
    wait_until("plan verified + completed", 30, || events_of(&state, "plan.completed") == 1).await;
    assert_eq!(events_of(&state, "plan.verified"), 1);
    let st_v = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st_v["plan"]["status"], "completed", "{st_v}");
    assert_eq!(st_v["plan"]["is_current"], false, "{st_v}");
    assert_eq!(st_v["plan"]["verification"]["status"], "verified", "{st_v}");
    let verified_at = || -> i64 {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT verified_at FROM plans WHERE id=1", [], |r| r.get(0)).unwrap()
    };
    let stamp = verified_at();

    // The reopen attempt: refused, nothing written.
    let (st, v) = api_post(&base, &tok, "plan/review", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(events_of(&state, "plan.reviewed"), 0);
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(events_of(&state, "tx.build_all"), 0);

    // Later beats with the tip moving: still verified once, completed once, same stamp.
    for _ in 0..3 {
        chain.lock().unwrap().mine(None);
        tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
    }
    let beats_ok = state.scheduler_last_beat_age().map(|a| a <= 3).unwrap_or(false);
    assert!(beats_ok, "the heartbeat kept beating");
    assert_eq!(events_of(&state, "plan.verified"), 1, "never re-verified");
    assert_eq!(events_of(&state, "plan.completed"), 1, "never re-completed");
    assert_eq!(events_of(&state, "plan.verification_failed"), 0);
    assert_eq!(verified_at(), stamp, "the stored verdict stands");
    let st_v = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st_v["plan"]["status"], "completed", "{st_v}");
    assert_eq!(st_v["plan"]["is_current"], false, "{st_v}");
}

// ---------- D59: Trezor driven from the browser (bhwi WASM over WebUSB) ----------

/// The browser hardware-wallet module is served from the SPA's own origin, and the CSP
/// admits exactly that (`script-src 'self'` + `'wasm-unsafe-eval'`) — no remote origin.
#[tokio::test]
async fn hw_module_is_served_same_origin_and_csp_admits_it() {
    let (base, _tok, _dir) = start().await;
    let r = client().get(format!("{base}/hw/bhwi_wasm.js")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers().get("content-type").unwrap().to_str().unwrap().starts_with("text/javascript"));
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    let js = r.text().await.unwrap();
    assert!(js.contains("connect_trezor") && js.contains("sign_psbt") && js.contains("get_extended_pubkey"), "glue exports the Trezor API");
    assert!(js.contains("toggle_passphrase") && js.contains("set_trezor_passphrase"), "glue exports the passphrase controls (D63/D64)");
    assert!(js.contains("trezor_protocol"), "glue reports the wire protocol — THP for a Safe 7 (D91)");

    let r = client().get(format!("{base}/hw/bhwi_wasm_bg.wasm")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers().get("content-type").unwrap(), "application/wasm");
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    let wasm = r.bytes().await.unwrap();
    assert_eq!(&wasm[..4], b"\0asm", "a WebAssembly module");

    let r = client().get(format!("{base}/")).send().await.unwrap();
    let csp = r.headers().get("content-security-policy").unwrap().to_str().unwrap().to_string();
    assert!(csp.contains("script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'"), "{csp}");
    assert!(!csp.contains("http:") && !csp.contains("https:"), "no remote origins: {csp}");
    let html = r.text().await.unwrap();
    assert!(html.contains("import(\"/hw/bhwi_wasm.js\")"), "the SPA loads the module from its own origin");
    assert!(!html.contains("connect.trezor.io"), "no vendor service anywhere in the page");
}

/// The three bundled typefaces (Space Grotesk 500, DM Sans 400/500, IBM Plex Mono 400) are served
/// from this origin with `font/woff2` and `Cache-Control: no-store`, admitted by `font-src 'self'`.
#[tokio::test]
async fn fonts_are_served_same_origin_with_no_store() {
    let (base, _tok, _dir) = start().await;
    for path in [
        "/fonts/space-grotesk-500.woff2",
        "/fonts/dm-sans.woff2",
        "/fonts/ibm-plex-mono-400.woff2",
    ] {
        let r = client().get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(r.status(), 200, "{path}");
        assert_eq!(r.headers().get("content-type").unwrap(), "font/woff2", "{path}");
        assert_eq!(r.headers().get("cache-control").unwrap(), "no-store", "{path}");
        assert_eq!(r.headers().get("x-content-type-options").unwrap(), "nosniff", "{path}");
        let bytes = r.bytes().await.unwrap();
        assert!(bytes.len() > 1024, "{path} should be a non-empty font file");
        assert_eq!(&bytes[..4], b"wOF2", "{path} should be a WOFF2 font");
    }

    let r = client().get(format!("{base}/")).send().await.unwrap();
    let csp = r.headers().get("content-security-policy").unwrap().to_str().unwrap().to_string();
    assert!(csp.contains("font-src 'self'"), "{csp}");
    let html = r.text().await.unwrap();
    for path in [
        "/fonts/space-grotesk-500.woff2",
        "/fonts/dm-sans.woff2",
        "/fonts/ibm-plex-mono-400.woff2",
    ] {
        assert!(html.contains(path), "SPA should reference {path}");
    }
}

/// The SVG favicon is served from this origin with `image/svg+xml` and `Cache-Control: no-store`,
/// and linked in the SPA `<head>`.
#[tokio::test]
async fn brand_favicon_is_served_same_origin_with_no_store() {
    let (base, _tok, _dir) = start().await;
    for path in ["/brand/favicon.svg", "/favicon.svg"] {
        let r = client().get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(r.status(), 200, "{path}");
        assert_eq!(r.headers().get("content-type").unwrap(), "image/svg+xml", "{path}");
        assert_eq!(r.headers().get("cache-control").unwrap(), "no-store", "{path}");
        assert_eq!(r.headers().get("x-content-type-options").unwrap(), "nosniff", "{path}");
        let body = r.text().await.unwrap();
        assert!(body.starts_with("<svg "), "{path} should be an SVG");
        assert!(body.contains("prefers-color-scheme:dark"), "{path} should switch with system theme");
    }

    let r = client().get(format!("{base}/")).send().await.unwrap();
    let html = r.text().await.unwrap();
    assert!(
        html.contains(r#"<link rel="icon" type="image/svg+xml" href="/brand/favicon.svg">"#),
        "SPA should link /brand/favicon.svg"
    );
}

async fn import_device(base: &str, tok: &str, role: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    let r = client()
        .post(format!("{base}/api/wallets/{role}/import-device"))
        .header("x-longship-token", tok)
        .json(&body)
        .send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(serde_json::Value::Null))
}

/// `import-device` takes what the page fetched from the device and applies the same
/// contract as the server-USB import: origin fingerprint embedded per script type, one type
/// for the destination, no duplicates, account-level keys only, source `trezor-browser` —
/// which the cross-role guard then treats as device-attested.
#[tokio::test]
async fn import_device_contract_and_attestation() {
    let (base, tok, _dir) = start().await;
    let fp = "976d1a60";

    // Source: two types, each its own account xpub.
    let (st, v) = import_device(&base, &tok, "old", serde_json::json!({
        "fingerprint": fp, "display_verified": false, "transport": "webusb",
        "accounts": [{"script_type": "wpkh", "xpub": TPUB_OLD}, {"script_type": "tr", "xpub": TPUB_THIRD}],
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["descriptors"], 2);
    let cap = v["captured"].as_array().unwrap();
    assert_eq!(cap.len(), 2);
    assert!(cap[0]["descriptor"].as_str().unwrap().contains("[976d1a60/84'/1'/0']"), "{}", cap[0]);
    assert!(cap[1]["descriptor"].as_str().unwrap().contains("[976d1a60/86'/1'/0']"), "{}", cap[1]);
    let ws: serde_json::Value = client().get(format!("{base}/api/wallets")).header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    let rows: Vec<&serde_json::Value> = ws.as_array().unwrap().iter().filter(|w| w["role"] == "old" && w["active"] == true).collect();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|w| w["source"] == "trezor-browser"), "{ws}");

    // Destination: exactly one type.
    let (st, v) = import_device(&base, &tok, "new", serde_json::json!({
        "fingerprint": "aabbccdd",
        "accounts": [{"script_type": "wpkh", "xpub": TPUB_NEW}, {"script_type": "tr", "xpub": TPUB_NEW}],
    })).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("exactly one"), "{v}");
    let (st, v) = import_device(&base, &tok, "new", serde_json::json!({
        "fingerprint": "aabbccdd", "display_verified": true,
        "accounts": [{"script_type": "wpkh", "xpub": TPUB_NEW}],
    })).await;
    assert_eq!(st, 200, "{v}");

    // Contract violations are 400s, never partial imports.
    for (label, body) in [
        ("duplicate type", serde_json::json!({"fingerprint": fp, "accounts": [{"script_type": "wpkh", "xpub": TPUB_OLD}, {"script_type": "wpkh", "xpub": TPUB_THIRD}]})),
        ("unknown type", serde_json::json!({"fingerprint": fp, "accounts": [{"script_type": "p2wsh", "xpub": TPUB_OLD}]})),
        ("no accounts", serde_json::json!({"fingerprint": fp, "accounts": []})),
        ("bad fingerprint", serde_json::json!({"fingerprint": "976d1a6", "accounts": [{"script_type": "wpkh", "xpub": TPUB_OLD}]})),
        ("not an account key", serde_json::json!({"fingerprint": fp, "accounts": [{"script_type": "wpkh", "xpub": "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp"}]})),
    ] {
        let (st, v) = import_device(&base, &tok, "old", body).await;
        assert_eq!(st, 400, "{label}: {v}");
    }
    let (st, _) = import_device(&base, &tok, "middle", serde_json::json!({"fingerprint": fp, "accounts": [{"script_type": "wpkh", "xpub": TPUB_OLD}]})).await;
    assert_eq!(st, 400);

    // The browser-attested source key can never become the destination (D50 guard).
    let r = import(&base, &tok, "new", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 400);
    let v: serde_json::Value = r.json().await.unwrap();
    assert!(v["error"].as_str().unwrap().contains("SOURCE"), "{v}");
}

/// The wallet row says which device family it was imported from, as the page named it. An
/// import without a device (a pasted key, an older page) leaves it empty, a family the page
/// does not offer is refused before anything is written, and `source` keeps its value.
#[tokio::test]
async fn a_wallet_row_records_the_device_it_was_imported_from() {
    let (base, tok, state, _dir) = start_offline().await;
    let body = |xpub: &str, device: serde_json::Value| serde_json::json!({
        "fingerprint": "976d1a60", "transport": "webhid", "device": device,
        "accounts": [{"script_type": "wpkh", "xpub": xpub}],
    });
    for refused in ["bitbox02", "Ledger", "keystone", ""] {
        let (st, v) = import_device(&base, &tok, "new", body(TPUB_NEW, refused.into())).await;
        assert_eq!(st, 400, "{refused:?}: {v}");
        assert_eq!(v["error"], "device must be one of trezor, ledger, bitbox, coldcard, jade", "{refused:?}");
    }
    assert_eq!(count_rows(&state, "wallets"), 0, "a refused import writes nothing");

    for family in ["trezor", "ledger", "bitbox", "coldcard", "jade"] {
        let (st, v) = import_device(&base, &tok, "new", body(TPUB_NEW, family.into())).await;
        assert_eq!(st, 200, "{family}: {v}");
        let row = active_wallet(&base, &tok, "new").await;
        assert_eq!(row["device"], family, "{row}");
        assert_eq!(row["source"], "trezor-browser", "{row}");
    }

    // No device named: the row says so, also when it replaces one that had a device.
    let mut older_page = body(TPUB_NEW, serde_json::Value::Null);
    older_page.as_object_mut().unwrap().remove("device");
    let (st, v) = import_device(&base, &tok, "new", older_page).await;
    assert_eq!(st, 200, "{v}");
    let row = active_wallet(&base, &tok, "new").await;
    assert!(row.get("device").is_some_and(|d| d.is_null()), "{row}");

    let r = import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 200);
    let row = active_wallet(&base, &tok, "old").await;
    assert!(row.get("device").is_some_and(|d| d.is_null()), "a pasted key has no device: {row}");
}

/// The role's one active row, as `GET /wallets` gives it.
async fn active_wallet(base: &str, tok: &str, role: &str) -> serde_json::Value {
    let ws = api_get(base, tok, "wallets").await;
    let rows: Vec<serde_json::Value> = ws.as_array().unwrap().iter()
        .filter(|w| w["role"] == role && w["active"] == true).cloned().collect();
    assert_eq!(rows.len(), 1, "{ws}");
    rows[0].clone()
}

/// Decision #14 / D74 fixtures: the master fingerprint and the account keys at
/// `m/84'/1'/0'`, `m/84'/1'/1'`, `m/84'/1'/2'` of one deterministic REGTEST seed — a real
/// multi-account wallet, so origin consistency (master ≠ own ≠ parent fingerprint) and the
/// per-key account index are the genuine article, not hand-typed constants.
fn regtest_seed_accounts(seed_byte: u8) -> (String, Vec<String>) {
    use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
    use bdk_wallet::bitcoin::secp256k1::Secp256k1;
    let secp = Secp256k1::new();
    let master = Xpriv::new_master(bdk_wallet::bitcoin::Network::Regtest, &[seed_byte; 32]).unwrap();
    let fp = master.fingerprint(&secp).to_string();
    let accounts = (0..3u32)
        .map(|k| {
            let path: DerivationPath = format!("m/84'/1'/{k}'").parse().unwrap();
            Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap()).to_string()
        })
        .collect();
    (fp, accounts)
}

/// The active source rows as `GET /wallets` shows them: `(account, path)`, in row order.
async fn active_source_accounts(base: &str, tok: &str) -> Vec<(u64, String)> {
    api_get(base, tok, "wallets").await.as_array().unwrap().iter()
        .filter(|w| w["role"] == "old" && w["active"] == true)
        .map(|w| (w["account"].as_u64().unwrap(), w["path"].as_str().unwrap().to_string()))
        .collect()
}

/// A pasted key names its own account: the import answer carries the key's `account` and
/// `path` (the page prints them; it has no account field for a pasted key), and the stored
/// row says the same. A stated `account` that matches answers the same two fields.
#[tokio::test]
async fn paste_import_answer_names_the_keys_account() {
    let (base, tok, _state, _dir) = start_offline().await;
    let (_fp, acct) = regtest_seed_accounts(0x35);

    let (st, v) = api_post(&base, &tok, "wallets/old/import", serde_json::json!({"xpub": acct[1], "script_type": "wpkh"})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["account"], 1, "{v}");
    assert_eq!(v["path"], "m/84'/1'/1'", "{v}");
    assert_eq!(active_source_accounts(&base, &tok).await, vec![(1, "m/84'/1'/1'".to_string())]);

    let (st, v) = api_post(&base, &tok, "wallets/old/import", serde_json::json!({"xpub": acct[0], "script_type": "wpkh"})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["account"], 0, "{v}");
    assert_eq!(v["path"], "m/84'/1'/0'", "{v}");
    assert_eq!(active_source_accounts(&base, &tok).await, vec![(0, "m/84'/1'/0'".to_string())]);

    let (st, v) = api_post(&base, &tok, "wallets/old/import", serde_json::json!({"xpub": acct[2], "script_type": "wpkh", "account": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["account"], 2, "{v}");
    assert_eq!(v["path"], "m/84'/1'/2'", "{v}");

    // The destination side answers the same way.
    let (st, v) = api_post(&base, &tok, "wallets/new/import", serde_json::json!({"xpub": acct[0], "script_type": "wpkh"})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["account"], 0, "{v}");
    assert_eq!(v["path"], "m/84'/1'/0'", "{v}");

    // Every address type: one row per type, all at the key's account. The answer's path is
    // the first type's; each row keeps its own.
    let (st, v) = api_post(&base, &tok, "wallets/old/import", serde_json::json!({"xpub": acct[1], "script_type": "all"})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["account"], 1, "{v}");
    assert_eq!(v["path"], "m/44'/1'/1'", "{v}");
    assert_eq!(active_source_accounts(&base, &tok).await, vec![
        (1, "m/44'/1'/1'".to_string()),
        (1, "m/49'/1'/1'".to_string()),
        (1, "m/84'/1'/1'".to_string()),
        (1, "m/86'/1'/1'".to_string()),
    ]);
}

/// The account in the import answer is the paste answer's alone: a device import names its
/// accounts per captured key, and a multisig has no single account.
#[tokio::test]
async fn device_and_multisig_import_answers_carry_no_account() {
    let (base, tok, _state, _dir) = start_offline().await;
    let (fp, acct) = regtest_seed_accounts(0x36);

    let (st, v) = import_device(&base, &tok, "old", serde_json::json!({
        "fingerprint": fp, "accounts": [{"script_type": "wpkh", "account": 1, "xpub": acct[1]}],
    })).await;
    assert_eq!(st, 200, "{v}");
    assert!(v.get("account").is_none() && v.get("path").is_none(), "{v}");

    let (desc, _policy) = multisig_fixture();
    let (st, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({"descriptor": desc})).await;
    assert_eq!(st, 200, "{v}");
    assert!(v.get("account").is_none() && v.get("path").is_none(), "{v}");
}

/// R9 finding: a specific-mode import after a whole-wallet import keeps the documented
/// one-active-set rule (the other accounts' rows go inactive) but must SAY so — the
/// response warning names the dropped accounts and the `wallet.replaced` event records
/// them; a re-import covering the same accounts warns about nothing.
#[tokio::test]
async fn replacing_import_that_drops_accounts_warns_and_names_them() {
    let (base, tok, _state, _dir) = start_offline().await;
    let (fp, acct) = regtest_seed_accounts(0x33);
    let (st, v) = import_device(&base, &tok, "old", serde_json::json!({
        "fingerprint": fp,
        "accounts": [{"script_type": "wpkh", "account": 0, "xpub": acct[0]}, {"script_type": "wpkh", "account": 1, "xpub": acct[1]}],
    })).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["warning"].is_null(), "a first import warns about nothing: {v}");
    // Same accounts again: replaced, nothing dropped, no warning.
    let (st, v) = import_device(&base, &tok, "old", serde_json::json!({
        "fingerprint": fp,
        "accounts": [{"script_type": "wpkh", "account": 0, "xpub": acct[0]}, {"script_type": "wpkh", "account": 1, "xpub": acct[1]}],
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["replaced"], 2, "{v}");
    assert!(v["warning"].is_null(), "same coverage → no narrowing warning: {v}");
    // Account 1 alone: account 0 leaves the active set — the warning names it.
    let (st, v) = import_device(&base, &tok, "old", serde_json::json!({
        "fingerprint": fp, "accounts": [{"script_type": "wpkh", "account": 1, "xpub": acct[1]}],
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["replaced"], 2, "{v}");
    let w = v["warning"].as_str().expect("narrowing warning");
    assert!(w.contains("dropped wpkh·0") && !w.contains("wpkh·1") && w.contains("no longer scanned or planned"), "{w}");
    let ev = api_get(&base, &tok, "events?kind=wallet.replaced").await;
    let last = ev["events"].as_array().unwrap().iter().map(|e| e["detail"].as_str().unwrap().to_string()).max_by_key(|d| d.contains("dropped=")).unwrap();
    assert!(last.contains("dropped=wpkh·0"), "{last}");
}

/// R10 / decision #14, the import + planning contract (offline rig — the chain-dependent
/// half lives in `e2e_hostile.rs`): two accounts of one type import as two active rows with
/// their own origins and paths; a key labelled with the wrong account is refused naming
/// both; the paste path records the key's own account; `plan/generate`'s
/// `source_wallet_ids` scopes a plan to one account (its notes and event say so), refuses
/// ids that are not active source rows, and a successor plan for the other account draws
/// destination addresses disjoint from the first; dropping an account whose coin an active
/// plan claims is refused, a same-key re-import keeps the claimed coin on an active row.
#[tokio::test]
async fn multi_account_import_rows_and_plan_scope() {
    let (base, tok, state, _dir) = start_offline().await;
    let (fp, acct) = regtest_seed_accounts(0x31);

    // Two accounts of one type → two active rows, each with its own origin and path.
    let (st, v) = import_device(&base, &tok, "old", serde_json::json!({
        "fingerprint": fp, "transport": "webusb",
        "accounts": [{"script_type": "wpkh", "account": 0, "xpub": acct[0]}, {"script_type": "wpkh", "account": 1, "xpub": acct[1]}],
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["descriptors"], 2);
    let cap = v["captured"].as_array().unwrap();
    assert_eq!(cap[0]["account"], 0);
    assert_eq!(cap[1]["account"], 1);
    assert_eq!(cap[1]["path"], "m/84'/1'/1'");
    assert!(cap[0]["descriptor"].as_str().unwrap().contains(&format!("[{fp}/84'/1'/0']")), "{}", cap[0]);
    assert!(cap[1]["descriptor"].as_str().unwrap().contains(&format!("[{fp}/84'/1'/1']")), "{}", cap[1]);
    assert!(v["discovery"].is_null(), "the page-driven import carries no server discovery: {v}");
    let rows = |ws: &serde_json::Value| -> Vec<(i64, u64, String)> {
        ws.as_array().unwrap().iter().filter(|w| w["role"] == "old" && w["active"] == true)
            .map(|w| (w["id"].as_i64().unwrap(), w["account"].as_u64().unwrap(), w["path"].as_str().unwrap().to_string())).collect()
    };
    let active = rows(&api_get(&base, &tok, "wallets").await);
    assert_eq!(active.len(), 2, "{active:?}");
    assert_eq!((active[0].1, active[0].2.as_str()), (0, "m/84'/1'/0'"));
    assert_eq!((active[1].1, active[1].2.as_str()), (1, "m/84'/1'/1'"));
    let ev = api_get(&base, &tok, "events?limit=50").await;
    let imported = ev["events"].as_array().unwrap().iter().find(|e| e["kind"] == "wallet.imported_trezor").expect("event");
    assert!(imported["detail"].as_str().unwrap().contains("wpkh@0(m/84'/1'/0'),wpkh@1(m/84'/1'/1')"), "{imported}");

    // A key labelled with the wrong account is refused naming both — never stamped
    // with an origin that mis-states its path.
    let (st, v) = import_device(&base, &tok, "old", serde_json::json!({
        "fingerprint": fp, "accounts": [{"script_type": "wpkh", "account": 0, "xpub": acct[1]}],
    })).await;
    assert_eq!(st, 400, "{v}");
    let e = v["error"].as_str().unwrap();
    assert!(e.contains("account index 1'") && e.contains("account #0 was requested"), "{e}");
    // The same (type, account) twice is a 400, two different accounts of one type is not.
    let (st, v) = import_device(&base, &tok, "old", serde_json::json!({
        "fingerprint": fp, "accounts": [{"script_type": "wpkh", "account": 1, "xpub": acct[1]}, {"script_type": "wpkh", "account": 1, "xpub": acct[2]}],
    })).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("listed twice"), "{v}");
    // The destination takes one entry, at whichever account it names.
    let (st, v) = import_device(&base, &tok, "new", serde_json::json!({
        "fingerprint": "aabbccdd", "accounts": [{"script_type": "wpkh", "account": 0, "xpub": TPUB_NEW}, {"script_type": "wpkh", "account": 1, "xpub": TPUB_THIRD}],
    })).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("exactly one"), "{v}");
    // Server discovery is for the source only.
    let (st, v) = api_post(&base, &tok, "wallets/new/import-trezor",
        serde_json::json!({"xpub": "", "script_type": "wpkh", "discover_accounts": true})).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("source wallet"), "{v}");

    // The paste path records the key's OWN account (no `account` given) and stamps the
    // origin at it; a stated account must match.
    let r = import(&base, &tok, "old", serde_json::json!({"xpub": acct[1], "script_type": "wpkh", "fingerprint": fp})).await;
    assert_eq!(r.status(), 200);
    let pasted = rows(&api_get(&base, &tok, "wallets").await);
    assert_eq!(pasted.len(), 1, "a paste replaces the active set: {pasted:?}");
    assert_eq!(pasted[0].1, 1, "account read from the key");
    let ws = api_get(&base, &tok, "wallets").await;
    let d = ws.as_array().unwrap().iter().find(|w| w["id"] == pasted[0].0).unwrap()["descriptor"].as_str().unwrap().to_string();
    assert!(d.contains(&format!("[{fp}/84'/1'/1']")), "{d}");
    let r = import(&base, &tok, "old", serde_json::json!({"xpub": acct[1], "script_type": "wpkh", "account": 0})).await;
    assert_eq!(r.status(), 400, "a stated account must match the key");
    let r = import(&base, &tok, "old", serde_json::json!({"xpub": acct[1], "script_type": "wpkh", "account": 2147483648u64})).await;
    assert_eq!(r.status(), 400, "hardened-range account index");

    // Back to the two-account set (the paste row is superseded), plus a destination.
    let (st, v) = import_device(&base, &tok, "old", serde_json::json!({
        "fingerprint": fp, "accounts": [{"script_type": "wpkh", "account": 0, "xpub": acct[0]}, {"script_type": "wpkh", "account": 1, "xpub": acct[1]}],
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["replaced"], 1);
    let r = import(&base, &tok, "new", serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh"})).await;
    assert_eq!(r.status(), 200);
    let active = rows(&api_get(&base, &tok, "wallets").await);
    let (id0, id1) = (active[0].0, active[1].0);
    assert_eq!((active[0].1, active[1].1), (0, 1));
    let new_id: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT id FROM wallets WHERE role='new' AND active=1", [], |r| r.get(0)).unwrap()
    };

    // Coins on both accounts (seeded under their own rows, as a sync records them).
    {
        let s = state.store_guard().unwrap();
        for (op, wid, sats) in [("a0:0", id0, 500_000i64), ("a1:0", id1, 400_000), ("a1:1", id1, 300_000)] {
            s.conn().execute(
                "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
                 VALUES (?1, ?2, 'addr-' || ?1, 'wpkh', ?3, 10)",
                rusqlite::params![op, wid, sats]).unwrap();
        }
    }
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    let acct_of = |op: &str| utxos.as_array().unwrap().iter().find(|u| u["outpoint"] == op).map(|u| (u["wallet_id"].as_i64().unwrap(), u["account"].as_u64().unwrap())).unwrap();
    assert_eq!(acct_of("a0:0"), (id0, 0));
    assert_eq!(acct_of("a1:1"), (id1, 1));

    // Scope refusals: not an active source row, the destination, an empty list.
    for (label, ids) in [("unknown", serde_json::json!([999])), ("destination", serde_json::json!([new_id])), ("empty", serde_json::json!([]))] {
        let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2, "source_wallet_ids": ids})).await;
        assert_eq!(st, 400, "{label}: {v}");
        let (st, v) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dial": 2, "source_wallet_ids": ids})).await;
        assert_eq!(st, 400, "preview {label}: {v}");
    }
    // The preview honours the scope too (account 1 alone = two coins).
    let (st, v) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dial": 2, "source_wallet_ids": [id1]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["dials"][0]["tx_count"], 2, "{v}");

    // Plan 1: account 1 only → two txs, only account-1 inputs, the scope in the notes and
    // the event; the account-0 coin stays unclaimed.
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2, "source_wallet_ids": [id1]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["tx_count"], 2, "{v}");
    assert!(v["privacy_notes"].as_str().unwrap().contains("Scope: 1 of 2 source accounts (wpkh·1)"), "{v}");
    let plan1 = v["plan_id"].as_i64().unwrap();
    let specs = |plan: i64| -> Vec<serde_json::Value> {
        let s = state.store_guard().unwrap();
        let out: Vec<serde_json::Value> = s.conn().prepare("SELECT spec FROM planned_txs WHERE plan_id=?1 ORDER BY seq").unwrap()
            .query_map([plan], |r| r.get::<_, String>(0)).unwrap().filter_map(|r| r.ok())
            .map(|t| serde_json::from_str(&t).unwrap()).collect();
        out
    };
    let inputs = |plan: i64| -> Vec<String> {
        specs(plan).iter().flat_map(|sp| sp["inputs"].as_array().unwrap().iter().map(|i| i.as_str().unwrap().to_string()).collect::<Vec<_>>()).collect()
    };
    let mut in1 = inputs(plan1); in1.sort();
    assert_eq!(in1, vec!["a1:0", "a1:1"], "only account-1 coins");
    let ev = api_get(&base, &tok, "events?limit=50").await;
    let gen = ev["events"].as_array().unwrap().iter().find(|e| e["kind"] == "plan.generated").unwrap();
    assert!(gen["detail"].as_str().unwrap().contains("scope=1 of 2 source accounts (wpkh·1)"), "{gen}");
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    assert_eq!(utxos.as_array().unwrap().iter().find(|u| u["outpoint"] == "a0:0").unwrap()["planned"], false);

    // Dropping account 0 is fine while the plan claims only account 1…
    let (st, v) = import_device(&base, &tok, "old", serde_json::json!({
        "fingerprint": fp, "accounts": [{"script_type": "wpkh", "account": 1, "xpub": acct[1]}],
    })).await;
    assert_eq!(st, 200, "dropping an unclaimed account mid-plan: {v}");
    {
        let s = state.store_guard().unwrap();
        let (active, account): (i64, u32) = s.conn().query_row(
            "SELECT w.active, w.account FROM utxos u JOIN wallets w ON w.id = u.wallet_id WHERE u.outpoint='a1:0'",
            [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!((active, account), (1, 1), "the claimed coin followed its key onto the new active row");
        let gone: i64 = s.conn().query_row("SELECT count(*) FROM utxos WHERE outpoint='a0:0'", [], |r| r.get(0)).unwrap();
        assert_eq!(gone, 0, "the dropped account's unclaimed coin is deleted, not left as a phantom");
    }
    // …but dropping the account the plan claims is refused naming it.
    let (st, v) = import_device(&base, &tok, "old", serde_json::json!({
        "fingerprint": fp, "accounts": [{"script_type": "wpkh", "account": 0, "xpub": acct[0]}],
    })).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("account 1"), "{v}");
    // Restore both accounts (same keys) and the account-0 coin.
    let (st, v) = import_device(&base, &tok, "old", serde_json::json!({
        "fingerprint": fp, "accounts": [{"script_type": "wpkh", "account": 0, "xpub": acct[0]}, {"script_type": "wpkh", "account": 1, "xpub": acct[1]}],
    })).await;
    assert_eq!(st, 200, "{v}");
    let active = rows(&api_get(&base, &tok, "wallets").await);
    let (id0b, id1b) = (active[0].0, active[1].0);
    assert!(id0b > id1 && id1b > id1, "fresh rows");
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('a0:0', ?1, 'addr-a0:0', 'wpkh', 500000, 10)", [id0b]).unwrap();
        // Plan 1 completes (its two txs confirmed, the plan archived) — the successor may be generated.
        s.conn().execute("UPDATE planned_txs SET state='confirmed' WHERE plan_id=?1", [plan1]).unwrap();
        s.conn().execute("UPDATE plans SET status='completed' WHERE id=?1", [plan1]).unwrap();
    }
    // Plan 2: account 0 alone. Its destination addresses are disjoint from plan 1's (the
    // cursor is per destination row and never rewinds), and nothing of account 1 is in it.
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2, "source_wallet_ids": [id0b]})).await;
    assert_eq!(st, 200, "{v}");
    let plan2 = v["plan_id"].as_i64().unwrap();
    assert_eq!(inputs(plan2), vec!["a0:0"]);
    assert!(v["privacy_notes"].as_str().unwrap().contains("Scope: 1 of 2 source accounts (wpkh·0)"), "{v}");
    let outs = |plan: i64| -> std::collections::HashSet<String> {
        specs(plan).iter().flat_map(|sp| sp["outputs"].as_array().unwrap().iter().map(|o| o["to_address"].as_str().unwrap().to_string()).collect::<Vec<_>>()).collect()
    };
    assert!(outs(plan1).is_disjoint(&outs(plan2)), "successor plans never share a destination address");
    assert!(v["address_freshness"].is_string(), "{v}");
    // An unscoped plan says nothing about scope (the default = every account).
    {
        let s = state.store_guard().unwrap();
        let notes: String = s.conn().query_row("SELECT notes FROM plans WHERE id=?1", [plan2], |r| r.get(0)).unwrap();
        assert!(notes.contains("Scope:"), "{notes}");
    }
}

/// The explorer fed by the page: every requested type must come with its xpub (a gap is
/// the page's bug → 400 before any chain traffic), and the fingerprint must be well-formed.
#[tokio::test]
async fn xpub_scan_device_requires_every_requested_type() {
    let (base, tok, _dir) = start().await;
    let post = |body: serde_json::Value| {
        let base = base.clone(); let tok = tok.clone();
        async move {
            let r = client().post(format!("{base}/api/tools/xpub-scan/device")).header("x-longship-token", &tok)
                .json(&body).send().await.unwrap();
            (r.status().as_u16(), r.json::<serde_json::Value>().await.unwrap_or_default())
        }
    };
    let (st, v) = post(serde_json::json!({"script_type": "all", "fingerprint": "976d1a60", "accounts": [{"script_type": "wpkh", "xpub": TPUB_OLD}]})).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("no xpub supplied for pkh"), "{v}");
    let (st, v) = post(serde_json::json!({"script_type": "wpkh", "fingerprint": "zz", "accounts": [{"script_type": "wpkh", "xpub": TPUB_OLD}]})).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("fingerprint"), "{v}");
}

/// A device driven from the browser returns the PSBT with `partial_sigs` and nothing
/// finalized. `submit-signed` finalizes it (which verifies the signature against the spent
/// script), then applies Fix B like any paste. A signature over different outputs — i.e.
/// one that does not verify — is refused before anything is recorded; an unsigned PSBT too.
#[tokio::test]
async fn submit_signed_finalizes_device_partial_sigs() {
    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::blockdata::transaction::{TxIn, TxOut, Version};
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::psbt::Psbt;
    use bdk_wallet::bitcoin::script::ScriptBuf;
    use bdk_wallet::bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
    use bdk_wallet::bitcoin::sighash::{EcdsaSighashType, SighashCache};
    use bdk_wallet::bitcoin::{Amount, OutPoint, PublicKey, Sequence, Witness};
    use engine::Engine;
    use planner::{Dial, FeeContext, InputUtxo, ScriptType as PlanScriptType, VecAddressSource};

    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[9u8; 32]).unwrap();
    let pk = PublicKey::new(sk.public_key(&secp));
    let spent_spk = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap());
    let spent = Amount::from_sat(100_000);
    let plan_script = ScriptBuf::from_hex("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();

    let (base, tok, state, _dir) = start_offline().await;
    let tx_id = {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','trezor-browser')", []).unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES ('aa:0', 1, 'addr', 'wpkh', 100000, 10)", []).unwrap();
        let utxos = vec![InputUtxo { address: None, outpoint: "aa:0".into(), amount_sats: 100_000, script_type: PlanScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() }];
        let mut addrs = VecAddressSource::new((0..8).map(|i| format!("bc1qdst{i}")).collect());
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: 1_700_000_000 };
        let eng = Engine::new(&s);
        engine::generate_and_commit(&eng, &utxos, &mut addrs, Dial::new(2).unwrap(), &fee, &mut rand::thread_rng()).unwrap();
        let id: i64 = s.conn().query_row("SELECT id FROM planned_txs LIMIT 1", [], |r| r.get(0)).unwrap();
        let plan_tx = bdk_wallet::bitcoin::Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: "2222222222222222222222222222222222222222222222222222222222222222".parse().unwrap(), vout: 0 },
                script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness: Witness::new(),
            }],
            output: vec![TxOut { value: Amount::from_sat(99_000), script_pubkey: plan_script.clone() }],
        };
        let mut psbt = Psbt::from_unsigned_tx(plan_tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut { value: spent, script_pubkey: spent_spk.clone() });
        s.conn().execute("INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'unsigned', ?2)",
            rusqlite::params![id, psbt.to_string()]).unwrap();
        s.conn().execute("UPDATE planned_txs SET state='awaiting_signature' WHERE id=?1", [id]).unwrap();
        id
    };
    let unsigned: String = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT psbt_base64 FROM psbts WHERE planned_tx_id=?1", [tx_id], |r| r.get(0)).unwrap()
    };
    // What the device returns: the PSBT with the signature in partial_sigs, no final fields.
    let device_sign = |psbt: &mut Psbt| {
        let sighash = SighashCache::new(&psbt.unsigned_tx)
            .p2wpkh_signature_hash(0, &spent_spk, spent, EcdsaSighashType::All).unwrap();
        let signature = secp.sign_ecdsa(&Message::from_digest(sighash.to_byte_array()), &sk);
        psbt.inputs[0].partial_sigs.insert(pk, bdk_wallet::bitcoin::ecdsa::Signature { signature, sighash_type: EcdsaSighashType::All });
    };
    let submit = |body: String| {
        let base = base.clone(); let tok = tok.clone();
        async move {
            let r = client().post(format!("{base}/api/txs/{tx_id}/submit-signed")).header("x-longship-token", &tok)
                .json(&serde_json::json!({ "psbt": body })).send().await.unwrap();
            (r.status().as_u16(), r.json::<serde_json::Value>().await.unwrap_or_default())
        }
    };

    // Unsigned: refused as unsigned, not as "finalize failed".
    let (st, v) = submit(unsigned.clone()).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("not signed"), "{v}");

    // Signed over DIFFERENT outputs (the signature does not verify for the plan's tx):
    // finalization is where it dies, before Fix B and before any write.
    let mut wrong: Psbt = unsigned.parse().unwrap();
    wrong.unsigned_tx.output[0].value = Amount::from_sat(98_000);
    device_sign(&mut wrong);
    let mut forged: Psbt = unsigned.parse().unwrap();
    forged.inputs[0].partial_sigs = wrong.inputs[0].partial_sigs.clone();
    let (st, v) = submit(forged.to_string()).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("cannot finalize"), "{v}");
    {
        let s = state.store_guard().unwrap();
        let st: String = s.conn().query_row("SELECT state FROM planned_txs WHERE id=?1", [tx_id], |r| r.get(0)).unwrap();
        assert_eq!(st, "awaiting_signature");
        let n: i64 = s.conn().query_row("SELECT count(*) FROM psbts WHERE planned_tx_id=?1 AND kind='signed'", [tx_id], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "nothing recorded");
    }

    // The honest device result: finalized here, verified against the plan, held.
    let mut signed: Psbt = unsigned.parse().unwrap();
    device_sign(&mut signed);
    assert!(signed.inputs[0].final_script_witness.is_none(), "fixture is NOT finalized");
    let (st, v) = submit(signed.to_string()).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["state"], "signed");
    assert!(v["held"].as_str().unwrap().contains("held"), "{v}");
    {
        let s = state.store_guard().unwrap();
        let st: String = s.conn().query_row("SELECT state FROM planned_txs WHERE id=?1", [tx_id], |r| r.get(0)).unwrap();
        assert_eq!(st, "signed");
        let raw: String = s.conn().query_row(
            "SELECT psbt_base64 FROM psbts WHERE planned_tx_id=?1 AND kind='signed' ORDER BY id DESC LIMIT 1", [tx_id], |r| r.get(0)).unwrap();
        let tx: bdk_wallet::bitcoin::Transaction = bdk_wallet::bitcoin::consensus::encode::deserialize_hex(&raw).unwrap();
        assert_eq!(tx.input[0].witness.len(), 2, "a broadcastable p2wpkh witness was assembled");
        assert_eq!(tx.output[0].script_pubkey, plan_script);
    }
}

// ---------- D60: split read / broadcast backends ----------

/// `/chain/node` takes a broadcast server (public host, tcp/ssl, never a private IP),
/// persists it with the node keys, `""` clears it; `/chain/status` reports where sends go
/// (`broadcast.split`, its URL, a Tor transport label) while the node stays the read
/// transport; the audit line names it.
#[tokio::test]
async fn broadcast_server_round_trip_and_status() {
    let (base, tok, state, _dir) = start_offline().await;
    let post = |body: serde_json::Value| {
        let base = base.clone(); let tok = tok.clone();
        async move {
            let r = client().post(format!("{base}/api/chain/node")).header("x-longship-token", &tok)
                .json(&body).send().await.unwrap();
            (r.status().as_u16(), r.json::<serde_json::Value>().await.unwrap_or_default())
        }
    };
    // Refusals: private IP, bad scheme, metacharacters.
    for (bad, why) in [
        ("tcp://10.0.3.1:50001", "private"),
        ("ssl://127.0.0.1:50002", "private"),
        ("http://example.onion:50002", "tcp://"),
        ("ssl://exa<mple.onion:50002", "malformed"),
    ] {
        let (st, v) = post(serde_json::json!({"electrum_url": "tcp://127.0.0.1:1", "tor_enabled": false, "broadcast_electrum_url": bad})).await;
        assert_eq!(st, 400, "{bad}: {v}");
        assert!(v["error"].as_str().unwrap().contains(why), "{bad}: {v}");
        assert!(!state.broadcast_split(), "a refused save changes nothing");
    }
    // Accepted: the node stays a direct regtest read backend, sends get the Tor route.
    let (st, v) = post(serde_json::json!({"electrum_url": "tcp://127.0.0.1:1", "tor_enabled": false, "broadcast_electrum_url": " ssl://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion:50002 "})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcast_electrum_url"], "ssl://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion:50002");
    assert_eq!(v["broadcast_transport"], "tor");
    assert_eq!(v["transport"], "regtest direct", "reads unchanged");
    assert!(state.broadcast_split());
    {
        let s = state.store_guard().unwrap();
        let persisted = s.get_setting("chain.broadcast_pool").unwrap().unwrap();
        assert!(persisted.contains(".onion:50002\"]"), "{persisted}");
        let ev: String = s.conn().query_row(
            "SELECT detail FROM events WHERE kind='chain.node_changed' ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
        assert!(ev.contains("broadcast=pool of 1"), "{ev}");
    }
    let v: serde_json::Value = client().get(format!("{base}/api/chain/status?probe=false")).header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(v["broadcast"]["split"], true, "{v}");
    assert!(v["broadcast"]["electrum_url"].as_str().unwrap().ends_with(".onion:50002"), "{v}");
    assert_eq!(v["broadcast"]["transport"], "tor", "{v}");
    assert_eq!(v["broadcast"]["transport_label"], "tor (unverified)", "{v}");
    assert_eq!(v["broadcast"]["isolated"], true, "{v}");
    assert_eq!(v["transport"], "regtest direct", "the read transport is unchanged: {v}");

    // Absent field: the broadcast server is kept; "" clears it.
    let (st, v) = post(serde_json::json!({"electrum_url": "tcp://127.0.0.1:1", "tor_enabled": false})).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["broadcast_electrum_url"].as_str().is_some(), "kept when the field is absent: {v}");
    let (st, v) = post(serde_json::json!({"electrum_url": "tcp://127.0.0.1:1", "tor_enabled": false, "broadcast_electrum_url": ""})).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["broadcast_electrum_url"].is_null(), "{v}");
    assert!(!state.broadcast_split());
    {
        let s = state.store_guard().unwrap();
        assert_eq!(s.get_setting("chain.broadcast_pool").unwrap().as_deref(), Some("[]"), "cleared explicitly");
    }
    // D62: a pool of several, persisted as a list; the built-in list endpoint has provenance.
    let (st, v) = post(serde_json::json!({"electrum_url": "tcp://127.0.0.1:1", "tor_enabled": false, "broadcast_electrum_urls": ["ssl://p1.onion:50002", "tcp://p2.onion:50001", "ssl://p1.onion:50002"]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcast_pool"].as_array().unwrap().len(), 2, "deduped: {v}");
    assert_eq!(state.broadcast_pool().len(), 2);
    let (st, v) = post(serde_json::json!({"electrum_url": "tcp://127.0.0.1:1", "tor_enabled": false, "broadcast_electrum_urls": ["ssl://p1.onion:50002", "tcp://10.0.0.5:50001"]})).await;
    assert_eq!(st, 400, "{v}");
    assert_eq!(state.broadcast_pool().len(), 2, "a refused list changes nothing");
    let (st, v) = post(serde_json::json!({"electrum_url": "tcp://127.0.0.1:1", "tor_enabled": false, "broadcast_electrum_urls": []})).await;
    assert_eq!(st, 200, "{v}");
    assert!(!state.broadcast_split());
    let d: serde_json::Value = client().get(format!("{base}/api/chain/pool-defaults")).header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(d["network"], "Regtest");
    assert!(d["urls"].as_array().unwrap().is_empty(), "no built-in servers on regtest: {d}");
    assert_eq!(d["source_commit"].as_str().unwrap().len(), 40);
    let v: serde_json::Value = client().get(format!("{base}/api/chain/status?probe=false")).header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(v["broadcast"]["split"], false, "{v}");
    assert!(v["broadcast"]["electrum_url"].is_null(), "{v}");
    assert_eq!(v["broadcast"]["transport"], "regtest direct", "sends go where reads go again: {v}");
}

/// A vault's explicit "" beats a boot-level `--broadcast-electrum`; a vault with nothing
/// persisted inherits it; a persisted URL wins over the boot flag.
#[tokio::test]
async fn broadcast_server_boot_flag_and_vault_override() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    let state = Arc::new(AppState::new(
        store, Network::Regtest, AppState::fresh_token(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()),
            tor_enabled: Some(false),
            broadcast_pool: vec!["ssl://boot.onion:50002".into()],
            ..Default::default()
        },
    ));
    state.load_chain_settings();
    assert_eq!(state.broadcast_pool(), vec!["ssl://boot.onion:50002".to_string()], "inherited");
    assert!(!state.send_route_saved(), "the boot default is not the vault's own route");
    // Pre-D62 single-server key: a one-entry pool; blank = off.
    { state.store_guard().unwrap().set_setting("chain.broadcast_electrum_url", "ssl://legacy.onion:50002").unwrap(); }
    state.load_chain_settings();
    assert_eq!(state.broadcast_pool(), vec!["ssl://legacy.onion:50002".to_string()]);
    assert!(state.send_route_saved(), "the pre-D62 key is the vault's own route");
    { state.store_guard().unwrap().set_setting("chain.broadcast_electrum_url", "").unwrap(); }
    state.load_chain_settings();
    assert!(state.broadcast_pool().is_empty(), "an explicit blank switches it off");
    assert!(state.send_route_saved(), "a blank one too");
    // The D62 pool key wins over everything.
    { state.store_guard().unwrap().set_setting("chain.broadcast_pool", "[\"ssl://v1.onion:50002\",\"ssl://v2.onion:50002\"]").unwrap(); }
    state.load_chain_settings();
    assert_eq!(state.broadcast_pool().len(), 2);
    { state.store_guard().unwrap().set_setting("chain.broadcast_pool", "[]").unwrap(); }
    state.load_chain_settings();
    assert!(state.broadcast_pool().is_empty(), "[] = explicitly none");
}

/// D93: the request log and the page's own reports. Every request that changes something
/// leaves a row with what was answered — method, path, status, the refusal text, never a
/// body; a read leaves none; a request without the token is counted for the digest, never
/// written; and what the page reports going wrong on its side is one bounded line.
#[tokio::test]
async fn request_log_records_changes_and_refusals_and_the_page_reports_its_errors() {
    let (base, tok, state, _dir) = start_offline().await;
    let details = |kind: &'static str| -> Vec<String> {
        let s = state.store_guard().unwrap();
        let mut stmt = s.conn().prepare("SELECT detail FROM events WHERE kind = ?1 ORDER BY id").unwrap();
        let v: Vec<String> = stmt.query_map([kind], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        v
    };
    // A read leaves nothing.
    api_get(&base, &tok, "events?limit=5").await;
    assert!(details("api.done").is_empty() && details("api.refused").is_empty());

    // A change that worked, and one the app refused (no plan to approve).
    let (st, v) = api_post(&base, &tok, "engine/pause", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&base, &tok, "plan/review", serde_json::json!({"password": "never-logged-secret"})).await;
    assert!((400..500).contains(&st), "{v}");
    let done = details("api.done");
    assert_eq!(done.len(), 1, "{done:?}");
    assert!(done[0].starts_with("POST /api/engine/pause status=200 ms="), "{}", done[0]);
    let refused = details("api.refused");
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].starts_with(&format!("POST /api/plan/review status={st} ms=")), "{}", refused[0]);
    assert!(refused[0].contains(&format!(" error={}", v["error"].as_str().unwrap())), "the refusal text is quoted: {}", refused[0]);
    assert!(!refused[0].contains("never-logged-secret"), "never a request body");

    // The page's own reports: one bounded line each, of a known kind only.
    let (st, v) = api_post(&base, &tok, "events/client", serde_json::json!({"kind": "toast", "text": "Trezor: the device refused\nthe second line"})).await;
    assert_eq!((st, &v["recorded"]), (200, &serde_json::json!(true)), "{v}");
    let (st, _) = api_post(&base, &tok, "events/client", serde_json::json!({"kind": "error", "text": "x".repeat(5000)})).await;
    assert_eq!(st, 200);
    let (st, _) = api_post(&base, &tok, "events/client", serde_json::json!({"kind": "anything", "text": "x"})).await;
    assert_eq!(st, 400);
    assert_eq!(details("ui.error_shown"), vec!["Trezor: the device refused the second line".to_string()]);
    let script = details("ui.error");
    assert_eq!(script.len(), 1);
    assert_eq!(script[0].chars().count(), 801, "capped at 800 characters and an ellipsis");
    assert!(details("api.done").len() == 1 && details("api.refused").len() == 1, "the page's reports are not also request rows");

    // The connection test, as the StartOS health check runs it every minute: one row for
    // the outcome, not one per test.
    for _ in 0..3 {
        let v = api_get(&base, &tok, "chain/status?probe=true&tor_proof=false").await;
        assert_eq!(v["electrum"]["ok"], false, "{v}");
    }
    let probes = details("chain.probe");
    assert_eq!(probes.len(), 1, "{probes:?}");
    assert!(probes[0].starts_with("reads=failed sends_answering=node tor=not_checked — "), "{}", probes[0]);

    // Without the token: refused, counted, never written.
    let r = client().post(format!("{base}/api/engine/pause")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(details("api.refused").len(), 1, "whoever can reach the port cannot fill the log");

    // The export closes the digest period: the tokenless request is in it as a number,
    // and the attention list names it and the refusal.
    let doc: serde_json::Value = client().get(format!("{base}/api/events/export")).header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    let digest = details("app.digest");
    assert!(digest.last().unwrap().contains(" unauthorized_requests=1 "), "{digest:?}");
    let whys: Vec<&str> = doc["attention"]["items"].as_array().unwrap().iter().map(|i| i["why"].as_str().unwrap()).collect();
    for expected in ["1 request(s) arrived without the access token", "the app refused a request", "the page hit a script error", "the page showed an error message"] {
        assert!(whys.contains(&expected), "{expected}: {whys:?}");
    }
    // (No totals here: the connection ledger is process-wide, and the other tests in this
    // binary connect to their own fakes while this one runs.)
    let script_error = doc["attention"]["items"].as_array().unwrap().iter().find(|i| i["kind"] == "ui.error").unwrap();
    assert_eq!(script_error["level"], "problem");
    assert_eq!(doc["sending_setup"]["balances_read_from"], "127.0.0.1:1");
    assert_eq!(doc["sending_setup"]["balances_read_over"], "direct");
    assert!(doc["network_contacts"].is_array());
}

/// D92: GET /events/export is the whole audit trail as one download — every event the
/// vault holds, oldest first, the send report on top, the export's own event last — with
/// no raw transaction in it, an honest completeness block once the vault has pruned, and
/// the token required like every other route.
#[tokio::test]
async fn activity_export_is_the_whole_trail_without_raw_transactions() {
    let (base, tok, state, _dir) = start_offline().await;
    let raw = "02000000".to_string() + &"ab".repeat(120);
    let txid = "c".repeat(64);
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("INSERT INTO events (kind, detail) VALUES ('plan.generated', 'plan_id=1')", []).unwrap();
        s.conn().execute("INSERT INTO events (kind, detail) VALUES ('tx.broadcast', ?1)", [format!(
            "id=1 txid={txid} via=aaa.onion:50002 via_kind=pool pool=2 tor=yes own_circuit=yes circuit_tag=0a0b0c0d \
             newnym=off prev_via=none skipped=0 connect_ms=900 sent_at=150 since_prev_send=none window=100..200 \
             trigger=heartbeat failures_before=0")]).unwrap();
        s.conn().execute("INSERT INTO events (kind, detail) VALUES ('tx.conflict_released', ?1)", [format!("id=2 raw_hex={raw}")]).unwrap();
    }
    let r = client().get(format!("{base}/api/events/export")).send().await.unwrap();
    assert_eq!(r.status(), 401);

    let r = client().get(format!("{base}/api/events/export")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let disposition = r.headers()["content-disposition"].to_str().unwrap().to_string();
    assert!(disposition.starts_with("attachment; filename=\"longship-activity-t-regtest-") && disposition.ends_with(".json\""), "vault, network, stamp: {disposition}");
    assert!(r.headers()["content-type"].to_str().unwrap().starts_with("application/json"));
    assert_eq!(r.headers()["cache-control"], "no-store");
    let body = r.text().await.unwrap();
    assert!(!body.contains(&raw), "a raw transaction never leaves in an export");
    let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["format"], "longship-activity-log");
    assert_eq!(doc["format_version"], 1);
    assert_eq!(doc["network"], "regtest");
    assert_eq!(doc["app"]["version"], env!("CARGO_PKG_VERSION"));
    assert!(doc["warning"].as_str().unwrap().starts_with("NOT ENCRYPTED"));
    assert!(doc["how_to_read"].as_array().unwrap().iter().any(|l| l.as_str().unwrap().contains("cannot see which relays")),
        "the file says what it cannot show");

    let events = doc["events"].as_array().unwrap();
    assert!(events.windows(2).all(|w| w[0]["id"].as_i64() < w[1]["id"].as_i64()), "oldest first");
    assert_eq!(events.last().unwrap()["kind"], "vault.log_exported", "the export is its own last event");
    assert!(events.iter().all(|e| e["at_utc"].as_str().is_some_and(|t| t.len() == 20 && t.ends_with('Z'))));
    let archived = events.iter().find(|e| e["kind"] == "tx.conflict_released").unwrap();
    assert_eq!(archived["detail"], "id=2 raw_hex=<248 hex characters, kept in the vault>");
    assert!(events.iter().any(|e| e["detail"].as_str().is_some_and(|d| d.contains(&txid))), "txids stay");
    assert_eq!(doc["completeness"]["events_in_this_file"], events.len());
    assert_eq!(doc["completeness"]["complete"], true);
    assert_eq!(doc["completeness"]["events_pruned_before_this_export"], 0);
    assert_eq!(doc["sends"][0]["server"], "aaa.onion:50002");
    assert_eq!(doc["sends"][0]["circuit_tag"], "0a0b0c0d");
    assert_eq!(doc["checks"]["sends"], 1);
    assert!(doc["transactions"].as_array().unwrap().is_empty(), "no plan rows in this vault");
    // D93: what needs a look comes with the file — here the archived release.
    let whys: Vec<&str> = doc["attention"]["items"].as_array().unwrap().iter().map(|i| i["why"].as_str().unwrap()).collect();
    assert!(whys.contains(&"a broadcast transaction was released after losing a conflict"), "{whys:?}");
    assert!(doc["attention"]["items"].as_array().unwrap().iter().all(|i| !i["detail"].as_str().unwrap().contains(&raw[..80])),
        "no raw transaction in the attention list either");
    // The vault still holds the raw bytes — only the file leaves them out.
    let kept: String = state.store_guard().unwrap().conn()
        .query_row("SELECT detail FROM events WHERE kind='tx.conflict_released'", [], |r| r.get(0)).unwrap();
    assert!(kept.contains(&raw));

    // Once the vault has pruned, the file says so instead of passing for complete.
    state.store_guard().unwrap().conn().execute("DELETE FROM events WHERE kind='plan.generated'", []).unwrap();
    let doc: serde_json::Value = client().get(format!("{base}/api/events/export")).header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(doc["completeness"]["complete"], false);
    assert_eq!(doc["completeness"]["events_pruned_before_this_export"], 1);
    let exports = doc["events"].as_array().unwrap().iter().filter(|e| e["kind"] == "vault.log_exported").count();
    assert_eq!(exports, 2, "an earlier export is part of the trail");

    // The same report, without the download, for the Activity tab.
    let report = api_get(&base, &tok, "events/sends").await;
    assert_eq!(report["sends"], doc["sends"]);
    assert_eq!(report["checks"], doc["checks"]);
}

/// D113: GET /events/export/diagnostic is the log made to be shared — the errors, the
/// failures and the connections, without a txid, an address, an amount, a server name, the
/// vault's identity or a date; the migration's own successes are not in it at all.
#[tokio::test]
async fn diagnostic_export_keeps_the_errors_and_leaves_the_migration_out() {
    let (base, tok, state, _dir) = start_offline().await;
    let txid = "9f".repeat(32);
    let uuid = state.store_guard().unwrap().vault_uuid().unwrap();
    let onion = "explorerzydxu5ecjrkwceayqybizmpjjznk5izmitf2modhcusuqlid.onion:110";
    let address = "bcrt1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
    let t0: i64 = 1_791_305_572;
    {
        let s = state.store_guard().unwrap();
        let add = |kind: &str, detail: String, at: i64| {
            s.conn().execute("INSERT INTO events (kind, detail, created_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![kind, detail, at]).unwrap();
        };
        add("vault.opened", "app=0.1.0 network=regtest read_via=127.0.0.1:1 read_transport=direct failed_opens_before=0".into(), t0);
        add("wallet.synced", "utxos=25 total_sats=2275423 pruned=0".into(), t0 + 60);
        add("plan.generated", "plan_id=1 dial=5 txs=25 fee_sat_per_vb=1".into(), t0 + 120);
        add("chain.probe", "reads=failed — tip 970203 · tcp://127.0.0.1:1 connection refused".into(), t0 + 3_600);
        add("tx.broadcast_attempt_failed", format!(
            "id=3 strike=1/3 txid={txid} via={onion} via_kind=pool tor=yes circuit_tag=53ca3d8e sent_at={} error=server said: bad-txns-inputs-missingorspent", t0 + 7_260), t0 + 7_260);
        add("tx.broadcast", format!("id=3 txid={txid} via=other.onion:50001 via_kind=pool tor=yes own_circuit=yes sent_at={}", t0 + 7_300), t0 + 7_300);
        add("log.warn", "[electrum] call 'server_features' failed with Resource temporarily unavailable (os error 11) · seen 3 times, last at 2026-10-13 12:34:56 UTC".into(), t0 + 90_000);
        add("ui.error_shown", format!("Trezor refused: output {address} 0.00050000 BTC in vault {uuid}"), t0 + 90_060);
        add("app.digest", format!("since={t0} until={} beats=60 beats_failed=2 | 127.0.0.1:1 direct ok=3 failed=9 | {onion} tor+own_circuit ok=1 failed=1", t0 + 3_600), t0 + 3_600);
    }
    let r = client().get(format!("{base}/api/events/export/diagnostic")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = client().get(format!("{base}/api/events/export/diagnostic")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-disposition"], "attachment; filename=\"longship-diagnostic-regtest.json\"",
        "no vault name and no date in the file name");
    assert_eq!(r.headers()["cache-control"], "no-store");
    let body = r.text().await.unwrap();
    for gone in [txid.as_str(), ".onion", address, "0.00050000", "2275423", "970203", "53ca3d8e", &uuid, "2026-10-13", "12:34:56",
                 &t0.to_string(), &(t0 + 7_260).to_string(), "\"at\"", "at_utc", "exported_at"] {
        assert!(!body.contains(gone), "{gone} is in the diagnostic log:\n{body}");
    }
    let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["format"], "longship-diagnostic-log");
    assert_eq!(doc["network"], "regtest");
    let kinds: Vec<&str> = doc["events"].as_array().unwrap().iter().map(|e| e["kind"].as_str().unwrap()).collect();
    for left_out in ["wallet.synced", "plan.generated", "tx.broadcast"] {
        assert!(!kinds.contains(&left_out), "{left_out} is the migration: {kinds:?}");
    }
    for kept in ["vault.opened", "chain.probe", "tx.broadcast_attempt_failed", "log.warn", "ui.error_shown", "app.digest", "vault.log_exported"] {
        assert!(kinds.contains(&kept), "{kept} is what diagnosing needs: {kinds:?}");
    }
    let event = |kind: &str| doc["events"].as_array().unwrap().iter().find(|e| e["kind"] == kind).unwrap().clone();
    let failed = event("tx.broadcast_attempt_failed");
    assert_eq!(failed["t"], "+0d 02:01", "time since the first event, to the minute");
    let detail = failed["detail"].as_str().unwrap();
    assert!(detail.contains("via=onion-01") && detail.contains("txid=<removed>") && detail.contains("bad-txns-inputs-missingorspent"), "{detail}");
    assert!(event("log.warn")["detail"].as_str().unwrap().contains("(os error 11) · seen 3 times"), "the error text stays");
    assert!(event("chain.probe")["detail"].as_str().unwrap().contains("node connection refused"), "the read server is 'node'");
    assert!(event("vault.log_exported")["detail"].as_str().unwrap().starts_with("mode=diagnostic"));
    let contacts = doc["network_contacts"].as_array().unwrap();
    assert!(contacts.iter().any(|c| c["server"] == "onion-01" && c["connections_failed"] == 1), "same pseudonym in every section: {contacts:?}");
    assert!(contacts.iter().any(|c| c["server"] == "node" && c["role"] == "reads"), "{contacts:?}");
    let whys: Vec<&str> = doc["attention"]["items"].as_array().unwrap().iter().map(|i| i["why"].as_str().unwrap()).collect();
    assert!(whys.contains(&"a send attempt failed") && whys.contains(&"the server balances are read from stopped answering and has not answered a test since"), "{whys:?}");

    // The full log is unchanged: it still has everything, and records the diagnostic copy.
    let full = client().get(format!("{base}/api/events/export")).header("x-longship-token", &tok).send().await.unwrap().text().await.unwrap();
    assert!(full.contains(&txid) && full.contains("mode=diagnostic"));
}

/// D192: the diagnostic log does not say how many transactions the migration has. Two vaults
/// that differ only in that number give the same file: the send checks, the broadcast
/// server's contacts, the page's messages and the scheduler's lines.
#[tokio::test]
async fn the_diagnostic_log_does_not_count_the_migration() {
    async fn shared(sends: usize) -> serde_json::Value {
        let (base, tok, state, _dir) = start_offline().await;
        let t0: i64 = 1_791_305_572;
        {
            let s = state.store_guard().unwrap();
            let add = |kind: &str, detail: String| {
                s.conn().execute("INSERT INTO events (kind, detail, created_at) VALUES (?1, ?2, ?3)",
                    rusqlite::params![kind, detail, t0]).unwrap();
            };
            for id in 1..=sends {
                // To one pool server each time, without Tor and outside its window: every check fails.
                add("tx.broadcast", format!("id={id} txid={id:064x} via=pool.onion:50001 via_kind=pool tor=no own_circuit=no sent_at={} \
                    since_prev_send=60 window={}..{} trigger=heartbeat failures_before=0", t0 + 900, t0, t0 + 60));
            }
            let ids: Vec<usize> = (1..=sends).collect();
            add("ui.error_shown", format!("Trezor batch: {sends} signed & held, 1 failed"));
            add("ui.error_shown", format!("stopped after tx #{sends} — {sends} signed & held"));
            add("api.refused", format!("POST /api/txs/build-all status=409 ms=7 error={sends} transactions are already signed (os error 11)"));
            add("scheduler.backlog", format!("{sends} txs due; sending 1 per beat — catch-up paced to preserve the stagger"));
            add("scheduler.broadcast_paced", format!("due={sends} wait_secs=30 — nothing sent this beat"));
            add("scheduler.broadcast_failures", format!("marked_failed={ids:?} strikes={sends}"));
            add("log.warn", format!("[server::scheduler] signed txs past their broadcast window ids={ids:?} · seen 3 times"));
            // Warnings that count in a field, and one that names the last row.
            for field in ["skipped", "due", "rows", "reorged", "conflicted", "contested", "planned_tx_id"] {
                add("log.warn", format!("[server::scheduler] something about the sends {field}={sends}"));
            }
            add("plan.redraw", format!("plan_id=2 dial=balanced coins={sends} new_plan_id=3 — replaced before Start"));
            for _ in 0..sends {
                add("engine.tick", "broadcasted=1 deferred=0 rotated=true circuit=\"new\"".into());
            }
            add("app.digest", format!("since={t0} until={} beats=60 beats_failed=0 | pool.onion:50001 tor ok={sends} failed=1", t0 + 3_600));
        }
        api_get(&base, &tok, "events/export/diagnostic").await
    }
    /// What was seeded above, without what the running app adds (its own session and digest).
    fn seeded(doc: &serde_json::Value) -> serde_json::Value {
        let kinds = ["ui.error_shown", "api.refused", "scheduler.backlog", "scheduler.broadcast_paced", "scheduler.broadcast_failures", "log.warn", "tx.broadcast",
            "plan.redraw", "engine.tick"];
        let of = |rows: &serde_json::Value| -> Vec<serde_json::Value> {
            rows.as_array().unwrap().iter()
                .filter(|r| kinds.contains(&r["kind"].as_str().unwrap()) || r["detail"].as_str().unwrap().contains("onion-01"))
                .cloned().collect()
        };
        let contacts: Vec<&serde_json::Value> = doc["network_contacts"].as_array().unwrap().iter().filter(|c| c["server"] == "onion-01").collect();
        serde_json::json!({ "checks": doc["checks"], "attention": of(&doc["attention"]["items"]), "events": of(&doc["events"]), "contacts": contacts })
    }
    let (seven, twelve) = (seeded(&shared(7).await), seeded(&shared(12).await));
    assert_eq!(seven, twelve);
    // A list too long for one line is cut before its end: it still loses its members.
    assert_eq!(seven, seeded(&shared(400).await));

    // What it still says: which checks failed, and for some sends or all of them.
    assert_eq!(seven["checks"]["sends_not_over_tor"], "all");
    assert_eq!(seven["checks"]["first_sends_outside_window"], "all");
    assert_eq!(seven["checks"]["same_server_twice_in_a_row"], "some");
    assert_eq!(seven["checks"]["sends_without_route_recorded"], "none");
    let text = seven.to_string();
    for kept in ["Trezor batch: <n> signed & held, <n> failed", "status=409 ms=7", "(os error 11)", "seen 3 times",
                 "onion-01 tor failed=1", "at least one send was sent outside its window"] {
        assert!(text.contains(kept), "{kept}: {text}");
    }
    assert_eq!(seven["contacts"][0]["connections_failed"], 1);
}

/// D192: a send by the node's own private broadcast is not counted as one that missed Tor
/// (D119 judges it nowhere else either); the file says that is how the sends went.
#[tokio::test]
async fn the_diagnostic_log_does_not_blame_a_private_broadcast_for_missing_tor() {
    let (base, tok, state, _dir) = start_offline().await;
    {
        let s = state.store_guard().unwrap();
        for id in 1..=3 {
            s.conn().execute("INSERT INTO events (kind, detail) VALUES ('tx.broadcast', ?1)", [format!(
                "id={id} txid={id:064x} via=127.0.0.1:1 via_kind=node private_broadcast=declared tor=no own_circuit=no sent_at=150 window=100..200")]).unwrap();
        }
    }
    let checks = api_get(&base, &tok, "events/export/diagnostic").await["checks"].clone();
    assert_eq!(checks["sends_by_private_broadcast"], "all");
    assert_eq!(checks["sends_not_over_tor"], "none");
    assert_eq!(checks["sends_without_own_circuit_request"], "none");
}

/// D113, by hand: run a real exported activity log through the diagnostic filter and look
/// at what would be shared. `LONGSHIP_DIAG_SAMPLE=<full export.json>` (stays on this
/// machine); the result is written next to it as `<name>.diagnostic.json`.
#[tokio::test]
async fn diagnostic_export_of_a_real_log() {
    let Ok(path) = std::env::var("LONGSHIP_DIAG_SAMPLE") else { return };
    let full: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let (base, tok, state, _dir) = start_offline().await;
    {
        let s = state.store_guard().unwrap();
        for e in full["events"].as_array().unwrap() {
            s.conn().execute("INSERT INTO events (kind, detail, created_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![e["kind"].as_str(), e["detail"].as_str(), e["at"].as_i64()]).unwrap();
        }
    }
    let r = client().get(format!("{base}/api/events/export/diagnostic")).header("x-longship-token", &tok).send().await.unwrap();
    let status = r.status();
    let body = r.text().await.unwrap();
    assert_eq!(status, 200, "{body}");
    let out = format!("{}.diagnostic.json", path.trim_end_matches(".json"));
    std::fs::write(&out, &body).unwrap();
    eprintln!("wrote {out}");
}

/// D66/D114: GET /plan/labels is the destination side of the plan as a BIP-329 file — each
/// record labelled with its source wallet's name, its old coin and its part, output indices
/// read from the signed transaction on file; never an old address or a full old txid. 409
/// before anything is signed, 404 without a plan, 401 without the token.
#[tokio::test]
async fn plan_labels_export_names_wallet_coin_and_part() {
    use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::{absolute, transaction, Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};

    let (base, tok, state, _dir) = start_offline().await;
    // Fresh vault: no plan at all.
    let r = client().get(format!("{base}/api/plan/labels")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 404);

    let p2wpkh = |b: u8| {
        let mut v = vec![0x00, 0x14];
        v.extend_from_slice(&[b; 20]);
        let spk = ScriptBuf::from_bytes(v);
        (Address::from_script(&spk, Network::Regtest).unwrap().to_string(), spk)
    };
    let tx_paying = |outs: &[(ScriptBuf, u64)]| Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::all_zeros(), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![0x30, 0x44], vec![0x02; 33]]),
        }],
        output: outs.iter().map(|(s, v)| TxOut { value: Amount::from_sat(*v), script_pubkey: s.clone() }).collect(),
    };
    let (a1, s1) = p2wpkh(0x11);
    let (a2, s2) = p2wpkh(0x22);
    let (a3, s3) = p2wpkh(0x33);
    let old_addr = p2wpkh(0x99).0;
    let (coin_a, coin_b, coin_c) = (format!("{}:0", "aa".repeat(32)), format!("{}:1", "bb".repeat(32)), format!("{}:0", "cc".repeat(32)));
    // Coin A → a1 + a2 (signed tx holds them in the opposite order); coin B → a3.
    let tx_a = tx_paying(&[(s2, 40_000), (s1, 60_000)]);
    let mut tx_b = tx_paying(&[(s3, 99_001)]);
    tx_b.input[0].previous_output = std::str::FromStr::from_str(&coin_b).unwrap();
    // Coin B's row is pruned (a finished coin): its unsigned PSBT's key origin names the
    // wallet — account 0's row, not account 1's.
    let psbt_b = {
        use bdk_wallet::bitcoin::bip32::{DerivationPath, Fingerprint};
        use std::str::FromStr;
        let mut unsigned = tx_b.clone();
        unsigned.input[0].witness = Witness::default();
        let mut p = bdk_wallet::bitcoin::psbt::Psbt::from_unsigned_tx(unsigned).unwrap();
        let key = bdk_wallet::bitcoin::secp256k1::PublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
        p.inputs[0].bip32_derivation.insert(
            key, (Fingerprint::from_str("976d1a60").unwrap(), DerivationPath::from_str("m/84'/1'/0'/0/4").unwrap()));
        p.to_string()
    };
    let (txid_a, txid_b) = (tx_a.compute_txid().to_string(), tx_b.compute_txid().to_string());
    let spec = |input: &str, outs: &[(&str, u64)]| {
        serde_json::json!({"seq": 0, "inputs": [input],
            "outputs": outs.iter().map(|(a, v)| serde_json::json!({"amount_sats": v, "to_address": a})).collect::<Vec<_>>()})
        .to_string()
    };
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("INSERT INTO plans (id, dial, status) VALUES (1, 2, 'approved')", []).unwrap();
        // Account 0 carries the label typed at import; account 1 was left blank.
        s.conn().execute(
            "INSERT INTO wallets (role, label, descriptor, script_type, account, source) VALUES ('old', 'Old Trezor', ?1, 'wpkh', 0, 'xpub')",
            [format!("wpkh([976d1a60/84'/1'/0']{TPUB_OLD}/<0;1>/*)")]).unwrap();
        s.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, account, source) VALUES ('old', ?1, 'wpkh', 1, 'xpub')",
            [format!("wpkh([976d1a60/84'/1'/1']{TPUB_OLD}/<0;1>/*)")]).unwrap();
        s.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations) VALUES (?1, 2, ?2, 'wpkh', 100000, 10)",
            [&coin_a, &old_addr]).unwrap();
        for (seq, st, txid, sp, input_sats, blobs) in [
            (0, "confirmed", Some(txid_a.as_str()), spec(&coin_a, &[(&a1, 60_000), (&a2, 40_000)]), Some(100_000),
                vec![("signed", serialize_hex(&tx_a))]),
            (1, "signed", Some(txid_b.as_str()), spec(&coin_b, &[(&a3, 99_001)]), Some(99_500),
                vec![("unsigned", psbt_b.clone()), ("signed", serialize_hex(&tx_b))]),
            (2, "queued", None, spec(&coin_c, &[(&a1, 5)]), None, vec![]),
        ] {
            s.conn().execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, txid, input_sats) VALUES (1, ?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![seq, sp, st, txid, input_sats]).unwrap();
            let id = s.conn().last_insert_rowid();
            for (kind, blob) in blobs {
                s.conn().execute("INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, ?2, ?3)", rusqlite::params![id, kind, blob]).unwrap();
            }
        }
    }

    // No token → 401 (the route sits behind the same guard as everything else).
    let r = client().get(format!("{base}/api/plan/labels")).send().await.unwrap();
    assert_eq!(r.status(), 401);

    let r = client().get(format!("{base}/api/plan/labels")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let ct = r.headers().get("content-type").unwrap().to_str().unwrap().to_string();
    let cd = r.headers().get("content-disposition").unwrap().to_str().unwrap().to_string();
    assert_eq!(ct, "application/jsonl; charset=utf-8");
    // The name says which vault, which network and when (review 2026-10-06).
    assert!(cd.starts_with("attachment; filename=\"longship-labels-") && cd.ends_with(".jsonl\""), "{cd}");
    assert!(cd.contains("-regtest-"), "{cd}");
    let stamp = cd.rsplit('-').next().unwrap().trim_end_matches(".jsonl\"");
    assert_eq!(stamp.len(), 6, "a UTC time of day: {cd}");
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    let body = r.text().await.unwrap();
    assert!(body.ends_with('\n'));
    let recs: Vec<serde_json::Value> = body.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    // 2 txs + 3 addresses + 3 outputs; the queued coin contributes nothing.
    assert_eq!(recs.len(), 8, "{body}");
    let kinds = |k: &str| recs.iter().filter(|r| r["type"] == k).count();
    assert_eq!((kinds("tx"), kinds("addr"), kinds("output")), (2, 3, 3));
    let label = |reference: &str| recs.iter().find(|r| r["ref"] == reference).unwrap_or_else(|| panic!("no record for {reference}"))["label"].as_str().unwrap().to_string();
    // Coin A: its row names account 1 (no label typed); a2 is output 0 of the signed tx.
    assert_eq!(label(&txid_a), "Native SegWit #1 · aaaaaaaa:0 · 0.00100000 BTC → 2 parts");
    assert_eq!(label(&a2), "Native SegWit #1 · aaaaaaaa:0 · 1/2");
    assert_eq!(label(&a1), "Native SegWit #1 · aaaaaaaa:0 · 2/2");
    // Coin B: no row left; the PSBT's key origin names account 0, by its typed label.
    assert_eq!(label(&txid_b), "Old Trezor · bbbbbbbb:1 · 0.00099500 BTC → whole");
    assert_eq!(label(&a3), "Old Trezor · bbbbbbbb:1 · whole");
    // vout from the signed tx (a1 is output 1 there, whatever the spec order says), with value.
    let out = recs.iter().find(|r| r["ref"] == format!("{txid_a}:1")).unwrap();
    assert_eq!((out["label"].as_str().unwrap(), out["value"].as_u64().unwrap()), (label(&a1).as_str(), 60_000));
    assert_eq!(recs.iter().find(|r| r["ref"] == format!("{txid_b}:0")).unwrap()["value"], 99_001);
    // No old address, no old txid in full, no unsigned coin, no input/origin records.
    for forbidden in ["aa".repeat(32).as_str(), "bb".repeat(32).as_str(), "cccccccc", old_addr.as_str(), "\"input\"", "origin", "spendable"] {
        assert!(!body.contains(forbidden), "{forbidden} leaked into the label export:\n{body}");
    }

    // Nothing signed yet → 409 naming the reason.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='queued', txid=NULL", []).unwrap();
    }
    let r = client().get(format!("{base}/api/plan/labels")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 409);
    let v: serde_json::Value = r.json().await.unwrap();
    assert!(v["error"].as_str().unwrap().starts_with("labels_not_ready"));
}

// ---------- Decision #16: a P2WSH multisig destination ----------

/// A BIP48 P2WSH cosigner key for regtest (coin type 1'), derived in-test from a documented
/// seed so the fixture cannot drift: `(master fingerprint, account xpub)`.
fn cosigner_fixture(seed_byte: u8, account: u32) -> (String, String) {
    use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
    use bdk_wallet::bitcoin::secp256k1::Secp256k1;
    use std::str::FromStr;
    let secp = Secp256k1::new();
    let seed: Vec<u8> = (0u8..16).map(|i| i.wrapping_add(seed_byte)).collect();
    let master = Xpriv::new_master(bdk_wallet::bitcoin::NetworkKind::Test, &seed).unwrap();
    let path = DerivationPath::from_str(&format!("m/48'/1'/{account}'/2'")).unwrap();
    let acct = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap());
    (Xpub::from_priv(&secp, &master).fingerprint().to_string(), acct.to_string())
}

/// The 2-of-3 policy the multisig tests pay: cosigners from seeds 0 (account 0), 7
/// (account 0) and 42 (account 3), with origins.
fn multisig_fixture() -> (String, wallet::MultisigPolicy) {
    let keys = [(0u8, 0u32), (7, 0), (42, 3)];
    let parts: Vec<String> = keys
        .iter()
        .map(|&(b, a)| {
            let (fp, xpub) = cosigner_fixture(b, a);
            format!("[{fp}/48'/1'/{a}'/2']{xpub}/<0;1>/*")
        })
        .collect();
    let desc = format!("wsh(sortedmulti(2,{}))", parts.join(","));
    let policy = wallet::MultisigPolicy::parse_descriptor(&desc, Network::Regtest).unwrap();
    (desc, policy)
}

async fn import_old(base: &str, tok: &str) {
    let (s, v) = api_post(base, tok, "wallets/old/import", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh"})).await;
    assert_eq!(s, 200, "{v}");
}

/// Import by descriptor and by the cosigner form persist the SAME row: canonical
/// descriptor, `wsh` script type, `multisig` source, policy label as the path, first
/// three addresses equal to the offline list — and nothing key-shaped in the audit log.
#[tokio::test]
async fn multisig_destination_imports_by_descriptor_and_form_identically() {
    let (base, tok, state, _dir) = start_offline().await;
    import_old(&base, &tok).await;
    let (desc, policy) = multisig_fixture();

    let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({"descriptor": desc, "label": "vault"})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["role"], "new");
    assert_eq!(v["replaced"], 0);
    let ms = &v["multisig"];
    assert_eq!(ms["label"], "2-of-3");
    assert_eq!(ms["threshold"], 2);
    assert_eq!(ms["n"], 3);
    assert_eq!(ms["descriptor"], policy.to_descriptor());
    assert!(ms["descriptor"].as_str().unwrap().contains('#'), "checksum in the canonical form");
    let first: Vec<String> = ms["first_addresses"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect();
    assert_eq!(first, policy.derive_addresses(0, 3).unwrap());
    assert!(first.iter().all(|a| a.starts_with("bcrt1q") && a.len() == 64), "P2WSH on regtest: {first:?}");
    let cos = ms["cosigners"].as_array().unwrap();
    assert_eq!(cos.len(), 3);
    assert!(cos.iter().all(|c| c["fingerprint"].is_string() && c["path"].is_string()), "{cos:?}");
    assert!(cos.iter().any(|c| c["account"] == 3), "{cos:?}");

    // The row as listed.
    let rows = api_get(&base, &tok, "wallets").await;
    let new_rows: Vec<&serde_json::Value> = rows.as_array().unwrap().iter().filter(|r| r["role"] == "new" && r["active"] == true).collect();
    assert_eq!(new_rows.len(), 1, "{rows}");
    assert_eq!(new_rows[0]["script_type"], "wsh");
    assert_eq!(new_rows[0]["source"], "multisig");
    assert_eq!(new_rows[0]["path"], "2-of-3 P2WSH (BIP48)");
    assert_eq!(new_rows[0]["label"], "vault");
    assert_eq!(new_rows[0]["account"], 0);

    // The offline list matches the summary and keeps going.
    let v = api_get(&base, &tok, "wallets/new/addresses?start=0&count=3").await;
    assert_eq!(v["script_type"], "wsh");
    assert_eq!(v["addresses"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect::<Vec<_>>(), first);
    let v = api_get(&base, &tok, "wallets/new/addresses?start=5&count=2").await;
    assert_eq!(v["addresses"].as_array().unwrap().len(), 2);
    assert_eq!(v["addresses"][0], policy.derive_address(5).unwrap().to_string());
    let (s, _) = api_post(&base, &tok, "wallets/new/verify-address", serde_json::json!({"index": 0})).await;
    assert_ne!(s, 200, "no device on this rig");

    // Same policy through the form (one key as a SLIP-132 Vpub, one without origin):
    // a replace of the same wallet, same canonical descriptor.
    let (fp0, x0) = cosigner_fixture(0, 0);
    let (_, x7) = cosigner_fixture(7, 0);
    let (fp42, x42) = cosigner_fixture(42, 3);
    let vpub = {
        use bdk_wallet::bitcoin::base58;
        let mut data = base58::decode_check(&x0).unwrap();
        data[0..4].copy_from_slice(&[0x02, 0x57, 0x54, 0x83]);
        base58::encode_check(&data)
    };
    assert!(vpub.starts_with("Vpub"));
    let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({
        "threshold": 2,
        "cosigners": [
            {"key": vpub, "fingerprint": fp0, "path": "m/48'/1'/0'/2'"},
            {"key": x7},
            {"key": x42, "fingerprint": fp42, "path": "m/48h/1h/3h/2h"},
        ]
    })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["replaced"], 1);
    assert!(v["warning"].is_null(), "no dropped-accounts noise for a destination: {v}");
    let d2 = v["multisig"]["descriptor"].as_str().unwrap();
    assert!(d2.contains(&x0) && !d2.contains("Vpub"), "converted: {d2}");
    let rows = api_get(&base, &tok, "wallets").await;
    let active: Vec<&serde_json::Value> = rows.as_array().unwrap().iter().filter(|r| r["role"] == "new" && r["active"] == true).collect();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0]["source"], "multisig");

    {
        let s = state.store_guard().unwrap();
        let leak: i64 = s.conn().query_row("SELECT count(*) FROM events WHERE detail LIKE '%tpub%' OR detail LIKE '%wsh(%'", [], |r| r.get(0)).unwrap();
        assert_eq!(leak, 0, "no key or descriptor reaches the audit log");
        let n: i64 = s.conn().query_row("SELECT count(*) FROM events WHERE kind='wallet.imported' AND detail LIKE '%sortedmulti%'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2);
    }
}

/// A plan against a multisig destination pays fresh P2WSH addresses in cursor order, the
/// handout is recorded, a same-policy re-import (origins added) re-anchors the cursor
/// rows onto the new row, and a different policy is refused while the plan is active.
#[tokio::test]
async fn multisig_destination_plan_pays_p2wsh_addresses_in_cursor_order() {
    let (base, tok, state, _dir) = start_offline().await;
    import_old(&base, &tok).await;
    let (desc, policy) = multisig_fixture();
    // Import WITHOUT origins first: the later re-import with origins is the same wallet.
    let bare = wallet::MultisigPolicy::parse_descriptor(
        &format!("wsh(sortedmulti(2,{}))", policy.xpub_strings().iter().map(|x| format!("{x}/<0;1>/*")).collect::<Vec<_>>().join(",")),
        Network::Regtest,
    ).unwrap();
    let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({"descriptor": bare.to_descriptor()})).await;
    assert_eq!(s, 200, "{v}");
    let first_row = v["wallet_id"].as_i64().unwrap();

    seed_utxo(&state, "aa:0", 500_000);
    seed_utxo(&state, "bb:1", 700_000);
    let r = generate(&base, &tok).await;
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["address_freshness"], "unchecked", "offline regtest rig: {body}");

    let outputs: Vec<String> = {
        let s = state.store_guard().unwrap();
        let specs: Vec<String> = s.conn().prepare("SELECT spec FROM planned_txs ORDER BY seq").unwrap()
            .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        specs.iter().flat_map(|sp| {
            serde_json::from_str::<serde_json::Value>(sp).unwrap()["outputs"].as_array().cloned().unwrap_or_default()
                .iter().filter_map(|o| o["to_address"].as_str().map(String::from)).collect::<Vec<_>>()
        }).collect()
    };
    assert!(!outputs.is_empty());
    let expected = policy.derive_addresses(0, outputs.len() as u32).unwrap();
    let mut sorted_outputs = outputs.clone();
    sorted_outputs.sort();
    let mut sorted_expected = expected.clone();
    sorted_expected.sort();
    assert_eq!(sorted_outputs, sorted_expected, "every output is a policy address from index 0 up, none skipped: {outputs:?}");
    assert!(outputs.iter().all(|a| a.len() == 64 && a.starts_with("bcrt1q")), "P2WSH: {outputs:?}");
    {
        let s = state.store_guard().unwrap();
        let (n, wid): (i64, i64) = s.conn().query_row("SELECT count(*), min(wallet_id) FROM addresses", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(n as usize, outputs.len());
        assert_eq!(wid, first_row);
    }

    // Same policy, now with origins: allowed mid-plan (no address changes), cursor rows
    // move to the new row.
    let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({"descriptor": desc})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["replaced"], 1);
    let second_row = v["wallet_id"].as_i64().unwrap();
    assert_ne!(second_row, first_row);
    {
        let s = state.store_guard().unwrap();
        let (n, wid): (i64, i64) = s.conn().query_row("SELECT count(*), min(wallet_id) FROM addresses", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(n as usize, outputs.len(), "handout rows kept");
        assert_eq!(wid, second_row, "re-anchored onto the new row");
        let (maxw,): (i64,) = s.conn().query_row("SELECT max(wallet_id) FROM addresses", [], |r| Ok((r.get(0)?,))).unwrap();
        assert_eq!(maxw, second_row);
    }

    // A different policy (threshold 3-of-3) while the plan is active: refused.
    let three = wallet::MultisigPolicy::parse_descriptor(
        &format!("wsh(sortedmulti(3,{}))", policy.xpub_strings().iter().map(|x| format!("{x}/<0;1>/*")).collect::<Vec<_>>().join(",")),
        Network::Regtest,
    ).unwrap();
    let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({"descriptor": three.to_descriptor()})).await;
    assert_eq!(s, 409, "{v}");
    // And a single-sig destination while the plan pays the multisig: refused the same way.
    let (s, v) = api_post(&base, &tok, "wallets/new/import", serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh"})).await;
    assert_eq!(s, 409, "{v}");
}

/// The single-sig routes never accept `wsh`, and the multisig route refuses what it
/// cannot build, each with the pointer to the right place.
#[tokio::test]
async fn wsh_is_refused_on_every_single_sig_route_and_the_multisig_route_validates() {
    let (base, tok, _state, _dir) = start_offline().await;
    let (s, v) = api_post(&base, &tok, "wallets/old/import", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wsh"})).await;
    assert_eq!(s, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("single-signature"), "{v}");
    let (s, v) = api_post(&base, &tok, "wallets/new/import", serde_json::json!({"xpub": TPUB_NEW, "script_type": "wsh"})).await;
    assert_eq!(s, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("multisig import"), "{v}");
    // A pasted SLIP-132 multisig key on the single-sig route points at the multisig import.
    let (_, x0) = cosigner_fixture(0, 0);
    let vpub = {
        use bdk_wallet::bitcoin::base58;
        let mut data = base58::decode_check(&x0).unwrap();
        data[0..4].copy_from_slice(&[0x02, 0x57, 0x54, 0x83]);
        base58::encode_check(&data)
    };
    let (s, v) = api_post(&base, &tok, "wallets/new/import", serde_json::json!({"xpub": vpub, "script_type": "wpkh"})).await;
    assert_eq!(s, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("MULTISIG") && v["error"].as_str().unwrap().contains("multisig import"), "{v}");
    // The explorer routes stay single-sig too.
    let (s, v) = api_post(&base, &tok, "tools/xpub-scan", serde_json::json!({"xpub": x0, "script_type": "wsh"})).await;
    assert_eq!(s, 400, "{v}");

    let (desc, _) = multisig_fixture();
    let (_, x7) = cosigner_fixture(7, 0);
    let bad: Vec<(serde_json::Value, &str)> = vec![
        (serde_json::json!({}), "paste"),
        (serde_json::json!({"descriptor": desc, "threshold": 2, "cosigners": [{"key": x0}, {"key": x7}]}), "not both"),
        (serde_json::json!({"cosigners": [{"key": x0}, {"key": x7}]}), "threshold is required"),
        (serde_json::json!({"threshold": 3, "cosigners": [{"key": x0}, {"key": x7}]}), "threshold"),
        (serde_json::json!({"threshold": 1, "cosigners": [{"key": x0}, {"key": x0}]}), "same key"),
        (serde_json::json!({"threshold": 1, "cosigners": [{"key": TPUB_OLD}, {"key": x7}]}), "depth 3"),
        (serde_json::json!({"descriptor": desc.replace("sortedmulti", "multi")}), "sortedmulti"),
        (serde_json::json!({"descriptor": format!("sh({desc})")}), "P2SH"),
        (serde_json::json!({"descriptor": format!("wpkh({x0}/<0;1>/*)")}), "single-signature"),
    ];
    for (body, needle) in bad {
        let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", body.clone()).await;
        assert_eq!(s, 400, "{body}: {v}");
        assert!(v["error"].as_str().unwrap().contains(needle), "{body}: {v}");
    }
    let (s, v) = api_post(&base, &tok, "wallets/new/verify-address", serde_json::json!({"index": 0})).await;
    assert_eq!(s, 400, "no destination yet: {v}");
    let r = client().get(format!("{base}/api/wallets/new/addresses?count=0")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 400);
}

/// A cosigner whose seed is the SOURCE seed is allowed but named in the warning.
#[tokio::test]
async fn multisig_cosigner_on_the_source_seed_is_warned_by_name() {
    let (base, tok, _state, _dir) = start_offline().await;
    // Source: the vector-1 seed's wpkh account (master fingerprint 3442193e).
    let (s, v) = api_post(&base, &tok, "wallets/old/import", serde_json::json!({"xpub": TPUB_THIRD, "script_type": "wpkh", "fingerprint": "3442193e"})).await;
    assert_eq!(s, 200, "{v}");
    let (fp0, _) = cosigner_fixture(0, 0);
    assert_eq!(fp0, "3442193e", "seed 0 IS the BIP32 vector-1 seed");
    let (desc, _) = multisig_fixture();
    let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({"descriptor": desc})).await;
    assert_eq!(s, 200, "{v}");
    let w = v["warning"].as_str().expect("same-seed warning");
    assert!(w.contains("cosigner") && w.contains("master fingerprint"), "{w}");

    // The other order, and a cosigner that is NOT first in the canonical descriptor: the
    // multisig is imported first, then a source whose seed is cosigner c018c14e (seed 7,
    // third in key order) — every origin is checked, not just the first bracket.
    let (base, tok, _state, _dir) = start_offline().await;
    let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({"descriptor": desc})).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["warning"].is_null(), "no source yet: {v}");
    let (fp7, _) = cosigner_fixture(7, 0);
    let positions: Vec<String> = v["multisig"]["cosigners"].as_array().unwrap().iter().map(|c| c["fingerprint"].as_str().unwrap().to_string()).collect();
    assert_eq!(positions.iter().position(|f| f == &fp7), Some(2), "{positions:?}");
    let (s, v) = api_post(&base, &tok, "wallets/old/import", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh", "fingerprint": fp7})).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["warning"].as_str().unwrap_or("").contains("master fingerprint"), "third cosigner's seed as source must warn: {v}");
    let (s, v) = api_post(&base, &tok, "wallets/old/import", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh", "fingerprint": "00000000"})).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["warning"].is_null(), "an unrelated seed does not warn: {v}");
}

/// A stubbed cosigner device: answers BIP48 paths from `seed_byte`, and derives multisig
/// addresses from the real policy (or lies, when `wrong` is set).
struct CosignerDevice {
    seed_byte: u8,
    wrong: bool,
    calls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}
impl server::DeviceXpubSource for CosignerDevice {
    fn account_xpub(&mut self, path: &str, _network: Network, _show_display: bool) -> Result<(String, String), String> {
        use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
        use bdk_wallet::bitcoin::secp256k1::Secp256k1;
        use std::str::FromStr;
        self.calls.lock().unwrap().push(path.to_string());
        let secp = Secp256k1::new();
        let seed: Vec<u8> = (0u8..16).map(|i| i.wrapping_add(self.seed_byte)).collect();
        let master = Xpriv::new_master(bdk_wallet::bitcoin::NetworkKind::Test, &seed).unwrap();
        let p = DerivationPath::from_str(path).map_err(|e| e.to_string())?;
        let acct = Xpub::from_priv(&secp, &master.derive_priv(&secp, &p).unwrap());
        Ok((acct.to_string(), Xpub::from_priv(&secp, &master).fingerprint().to_string()))
    }
    fn multisig_address(&mut self, own_account_path: &str, index: u32, display: &trezor::MultisigDisplay, network: Network, show_display: bool) -> Result<trezor::MultisigAddress, String> {
        assert!(show_display);
        self.calls.lock().unwrap().push(format!("show {own_account_path}/0/{index}"));
        // Re-derive from the cosigner set the way the firmware does: sortedmulti over the
        // derived keys at [0, index].
        let desc = format!("wsh(sortedmulti({},{}))", display.threshold,
            display.cosigner_xpubs.iter().map(|x| format!("{x}/0/*")).collect::<Vec<_>>().join(","));
        let mut addrs = wallet::derive_receive_addresses(&desc, network, index, 1).map_err(|e| e.to_string())?;
        if self.wrong {
            addrs = wallet::derive_receive_addresses(&desc, network, index + 1, 1).map_err(|e| e.to_string())?;
        }
        Ok(trezor::MultisigAddress { address: addrs.remove(0), ordering: trezor::PubkeyOrdering::Lexicographic, firmware: "2.8.9".into() })
    }
}

/// The verify route finds the device's cosigner key (account 0 directly, via its origin
/// path, or by walking accounts), asks for the address, compares it with the stored
/// policy, and logs the outcome; a non-cosigner device is a 400, a mismatch a 409, a
/// single-sig destination a 400.
#[tokio::test]
async fn verify_address_locates_the_cosigner_and_compares_with_the_policy() {
    let (base, tok, state, _dir) = start_offline().await;
    import_old(&base, &tok).await;
    let (desc, policy) = multisig_fixture();
    let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({"descriptor": desc})).await;
    assert_eq!(s, 200, "{v}");

    // Seed 0: cosigner at account 0 — found on the first call.
    let calls = shared(Vec::new());
    let req = server::VerifyAddressReq { index: 4 };
    let resp = server::verify_multisig_address_with(state.clone(), req, Box::new(CosignerDevice { seed_byte: 0, wrong: false, calls: calls.clone() })).await
        .unwrap_or_else(|e| panic!("{}", e.message));
    assert!(resp.matches);
    assert_eq!(resp.index, 4);
    assert_eq!(resp.expected, policy.derive_address(4).unwrap().to_string());
    assert_eq!(resp.device, resp.expected);
    assert_eq!(resp.cosigner_path, "m/48'/1'/0'/2'");
    assert_eq!(resp.cosigner_fingerprint, "3442193e");
    assert_eq!(*calls.lock().unwrap(), vec!["m/48'/1'/0'/2'".to_string(), "show m/48'/1'/0'/2'/0/4".to_string()]);

    // Seed 42: its cosigner is account 3, named by the origin — one probe, then the path.
    let calls = shared(Vec::new());
    let resp = server::verify_multisig_address_with(state.clone(), server::VerifyAddressReq { index: 0 }, Box::new(CosignerDevice { seed_byte: 42, wrong: false, calls: calls.clone() })).await
        .unwrap_or_else(|e| panic!("{}", e.message));
    assert!(resp.matches);
    assert_eq!(resp.cosigner_path, "m/48'/1'/3'/2'");
    assert_eq!(*calls.lock().unwrap(), vec!["m/48'/1'/0'/2'".to_string(), "m/48'/1'/3'/2'".to_string(), "show m/48'/1'/3'/2'/0/0".to_string()]);

    // Seed 99: not a cosigner — every account probed, then a 400, nothing shown.
    let calls = shared(Vec::new());
    let err = server::verify_multisig_address_with(state.clone(), server::VerifyAddressReq { index: 0 }, Box::new(CosignerDevice { seed_byte: 99, wrong: false, calls: calls.clone() })).await
        .expect_err("not a cosigner");
    assert_eq!(err.status, 400, "{}", err.message);
    assert!(err.message.contains("none of the 3 cosigner keys"), "{}", err.message);
    {
        let c = calls.lock().unwrap();
        assert_eq!(c.len() as u32, server::ACCOUNT_CAP + 1, "accounts 0..=cap probed: {c:?}");
        assert!(!c.iter().any(|x| x.starts_with("show")));
    }

    // A device that derives a different address: 409, do not send.
    let err = server::verify_multisig_address_with(state.clone(), server::VerifyAddressReq { index: 1 }, Box::new(CosignerDevice { seed_byte: 7, wrong: true, calls: shared(Vec::new()) })).await
        .expect_err("mismatch");
    assert_eq!(err.status, 409, "{}", err.message);
    assert!(err.message.contains("DIFFERENT address") && err.message.contains("do NOT send"), "{}", err.message);

    {
        let s = state.store_guard().unwrap();
        let rows: Vec<String> = s.conn().prepare("SELECT detail FROM events WHERE kind='wallet.multisig_verified' ORDER BY id").unwrap()
            .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        assert_eq!(rows.len(), 3, "{rows:?}");
        assert!(rows[0].contains("index=4 matches=true") && rows[0].contains("m/48'/1'/0'/2'"), "{rows:?}");
        assert!(rows[2].contains("index=1 matches=false"), "{rows:?}");
        let leak: i64 = s.conn().query_row("SELECT count(*) FROM events WHERE detail LIKE '%bcrt1%'", [], |r| r.get(0)).unwrap();
        assert_eq!(leak, 0, "no address in the audit log");
    }

    // No device reachable — no USB on this machine (a StartOS box), or nothing plugged in:
    // a 400 "not checked", never the 409 the page reads as "do not migrate" (mainnet
    // 2026-10-31: the box's server-USB call panicked and the page said do not migrate).
    struct NoUsb;
    impl server::DeviceXpubSource for NoUsb {
        fn account_xpub(&mut self, path: &str, _network: Network, _show_display: bool) -> Result<(String, String), String> {
            Err(format!("trezor get_xpub {path}: {}", trezor::Error::UsbUnavailable("Other".into())))
        }
    }
    for source in [Box::new(NoUsb) as Box<dyn server::DeviceXpubSource>, Box::new(AbsentDevice)] {
        let err = server::verify_multisig_address_with(state.clone(), server::VerifyAddressReq { index: 0 }, source).await.err().unwrap();
        assert_eq!(err.status, 400, "{}", err.message);
    }

    // Index cap.
    let err = server::verify_multisig_address_with(state.clone(), server::VerifyAddressReq { index: 5000 }, Box::new(CosignerDevice { seed_byte: 0, wrong: false, calls: shared(Vec::new()) })).await.err().unwrap();
    assert_eq!(err.status, 400);

    // A single-sig destination has nothing to verify this way.
    let (s, v) = api_post(&base, &tok, "wallets/new/import", serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh"})).await;
    assert_eq!(s, 200, "{v}");
    let err = server::verify_multisig_address_with(state.clone(), server::VerifyAddressReq { index: 0 }, Box::new(CosignerDevice { seed_byte: 0, wrong: false, calls: shared(Vec::new()) })).await.err().unwrap();
    assert_eq!(err.status, 400);
    assert!(err.message.contains("single-signature"), "{}", err.message);
    // The offline list still works for a single-sig destination.
    let v = api_get(&base, &tok, "wallets/new/addresses?count=2").await;
    assert_eq!(v["script_type"], "wpkh");
    assert_eq!(v["addresses"][0], wallet::derive_addresses(wallet::ScriptType::Wpkh, TPUB_NEW, Network::Regtest, &[0], 0, 1).unwrap()[0]);
}

/// The cosigner-key fetch returns the device's BIP48 key with its fingerprint and path,
/// shown on the device, for the requested account; a device failure is a clean 500.
#[tokio::test]
async fn cosigner_key_fetch_returns_the_bip48_key_for_the_account() {
    let (_base, _tok, state, _dir) = start_offline().await;
    let calls = shared(Vec::new());
    let resp = server::cosigner_key_with(state.clone(), server::CosignerKeyReq { account: Some(3) }, Box::new(CosignerDevice { seed_byte: 42, wrong: false, calls: calls.clone() })).await
        .unwrap_or_else(|e| panic!("{}", e.message));
    let (fp, xpub) = cosigner_fixture(42, 3);
    assert_eq!(resp.xpub, xpub);
    assert_eq!(resp.fingerprint, fp);
    assert_eq!(resp.path, "m/48'/1'/3'/2'");
    assert_eq!(resp.account, 3);
    assert_eq!(*calls.lock().unwrap(), vec!["m/48'/1'/3'/2'".to_string()]);
    let err = server::cosigner_key_with(state.clone(), server::CosignerKeyReq { account: None }, Box::new(AbsentDevice)).await.err().unwrap();
    assert_eq!(err.status, 500);
    assert!(err.message.contains("no Trezor device found"), "{}", err.message);
    let err = server::cosigner_key_with(state.clone(), server::CosignerKeyReq { account: Some(0x8000_0000) }, Box::new(AbsentDevice)).await.err().unwrap();
    assert_eq!(err.status, 400);
}

/// The pre-plan freshness check treats a P2WSH destination address like any other: a
/// used policy address is skipped and surfaced, the plan advances past it.
#[tokio::test]
async fn plan_skips_used_p2wsh_destination_addresses() {
    let (desc, policy) = multisig_fixture();
    let derived = policy.derive_addresses(0, 20).unwrap();
    let used: std::collections::HashSet<String> = [electrum_scripthash(&derived[1])].into();
    let port = spawn_fake_electrum(used);
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_old(&base, &tok).await;
    let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({"descriptor": desc})).await;
    assert_eq!(s, 200, "{v}");
    seed_utxo(&state, "aa:0", 500_000);
    let r = generate(&base, &tok).await;
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["address_freshness"], "checked", "{body}");
    assert_eq!(body["stale_addresses_skipped"], serde_json::json!([derived[1]]), "{body}");
    let s = state.store_guard().unwrap();
    let recorded: Vec<i64> = s.conn().prepare("SELECT derivation_index FROM addresses ORDER BY derivation_index").unwrap()
        .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
    assert!(recorded.contains(&0) && !recorded.contains(&1), "{recorded:?}");
}

/// D80: browsing another network does not switch the vault, and liveness checks use only
/// Tor SOCKS destinations from the bundled list (even on a regtest/direct instance).
#[tokio::test]
async fn pool_directory_is_read_only_network_scoped_and_probes_only_through_tor() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks = proxy.local_addr().unwrap().to_string();
    let dir = tempfile::tempdir().unwrap();
    let token = AppState::fresh_token();
    let state = Arc::new(AppState::locked(Network::Regtest, token.clone(), server::ChainSettings {
        tor_socks5: Some(socks),
        ..Default::default()
    }, dir.path().join("vaults")));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = common::router(state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let endpoint = format!("{base}/api/chain/pool-defaults");
    assert_eq!(client().get(&endpoint).send().await.unwrap().status(), 401);
    let get = |query: &str| client().get(format!("{endpoint}{query}")).header("x-longship-token", &token);
    let local: serde_json::Value = get("").send().await.unwrap().json().await.unwrap();
    assert_eq!(local["network"], "Regtest");
    assert_eq!(local["urls"], serde_json::json!([]));
    assert!(local["empty_reason"].as_str().unwrap().contains("private test chain"));
    let listed: serde_json::Value = get("?network=bitcoin").send().await.unwrap().json().await.unwrap();
    assert_eq!(listed["urls"], serde_json::json!(chain::default_pool(Network::Bitcoin)));
    assert!(listed["checked_at"].is_null());
    assert_eq!(listed["servers"], serde_json::json!([]));
    // A local directory read must not even connect to the SOCKS proxy.
    assert!(tokio::time::timeout(std::time::Duration::from_millis(50), proxy.accept()).await.is_err());
    assert_eq!(get("?network=not-a-network").send().await.unwrap().status(), 400);

    let count = listed["urls"].as_array().unwrap().len();
    let socks_task = tokio::spawn(async move {
        // The first connection is the proxy liveness check: a bare TCP connect, closed
        // without a SOCKS greeting. Only then does the per-server fan-out start.
        let (mut precheck, _) = proxy.accept().await.unwrap();
        let mut byte = [0u8; 1];
        assert!(matches!(precheck.read(&mut byte).await, Ok(0) | Err(_)), "the proxy check must not speak SOCKS");
        let mut hosts = Vec::new();
        for _ in 0..count {
            let (mut stream, _) = proxy.accept().await.unwrap();
            let mut greeting = [0u8; 2];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting[0], 5);
            let mut methods = vec![0u8; greeting[1] as usize];
            stream.read_exact(&mut methods).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut command = [0u8; 5];
            stream.read_exact(&mut command).await.unwrap();
            assert_eq!(&command[..4], &[5, 1, 0, 3], "Tor resolves an onion DOMAIN, never local DNS");
            let mut host = vec![0u8; command[4] as usize];
            stream.read_exact(&mut host).await.unwrap();
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await.unwrap();
            hosts.push(String::from_utf8(host).unwrap());
            // Refuse the SOCKS connection: no Electrum or wallet operation is possible.
            stream.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        }
        hosts
    });
    let checked = directory_check(|| get("?network=bitcoin&probe=true")).await;
    assert_eq!(checked["usable_count"], 0);
    assert_eq!(checked["servers"].as_array().unwrap().len(), count);
    assert!(checked["checked_at"].as_u64().unwrap() > 0);
    assert!(checked["servers"].as_array().unwrap().iter().all(|s| s["probe"]["ok"] == false));
    let mut hosts = socks_task.await.unwrap();
    hosts.sort();
    let mut expected = chain::default_pool(Network::Bitcoin).iter().map(|u| chain::pool_host(u).to_string()).collect::<Vec<_>>();
    expected.sort();
    assert_eq!(hosts, expected);
    assert_eq!(state.network(), Network::Regtest, "browsing must never change the application network");
    assert!(state.broadcast_pool().is_empty(), "no configuration change");
    assert!(state.store_guard().is_err(), "no vault was opened");
}

/// Run a directory check (`?probe=true`), waiting out one that is already running. The
/// route admits ONE check at a time process-wide (409 "already running"), and the two
/// directory tests share this test process: without the wait, whichever asks second while
/// the other holds the slot gets the 409 instead of its answer.
async fn directory_check(request: impl Fn() -> reqwest::RequestBuilder) -> serde_json::Value {
    for _ in 0..300 {
        let response = request().send().await.unwrap();
        let status = response.status().as_u16();
        let body: serde_json::Value = response.json().await.unwrap();
        let busy = status == 409 && body["error"].as_str().is_some_and(|e| e.contains("already running"));
        if !busy {
            return body;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("the directory check slot never became free");
}

/// With nothing listening at the SOCKS address the directory check reports the PROXY as
/// down and probes nothing — not fourteen "unreachable" servers under a fresh timestamp.
#[tokio::test]
async fn pool_directory_names_a_dead_proxy_instead_of_blaming_every_server() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = closed.local_addr().unwrap().to_string();
    drop(closed); // the port is now closed: connect is refused
    let dir = tempfile::tempdir().unwrap();
    let token = AppState::fresh_token();
    let state = Arc::new(AppState::locked(Network::Regtest, token.clone(), server::ChainSettings {
        tor_socks5: Some(socks.clone()),
        ..Default::default()
    }, dir.path().join("vaults")));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = common::router(state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let checked = directory_check(|| {
        client()
            .get(format!("{base}/api/chain/pool-defaults?network=Bitcoin&probe=true"))
            .header("x-longship-token", &token)
    })
    .await;
    assert_eq!(checked["network"], "Bitcoin", "network names are case-insensitive");
    assert!(checked["checked_at"].is_null(), "nothing was measured");
    assert_eq!(checked["servers"], serde_json::json!([]));
    assert_eq!(checked["usable_count"], 0);
    let reason = checked["proxy_error"].as_str().unwrap();
    assert!(reason.contains(&socks) && reason.contains("not checked"), "{reason}");
}

/// D99: the app's own server discovery. It needs a vault, a network with public servers
/// and a reachable Tor proxy; it runs once at a time in the background; its progress and
/// result are on the status surface; the result is written into the vault's found list
/// and recorded in the trail; every server it contacted is in the export's contact table
/// with the role "server directory". With a proxy that refuses every connection the run
/// asks every seed (the bundled pool, the onions heard of, the clearnet crawl seeds),
/// hears of nothing new, verifies nothing — and says so.
#[tokio::test]
async fn server_discovery_runs_in_the_background_and_records_itself() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks = proxy.local_addr().unwrap().to_string();
    // A SOCKS5 proxy that refuses every connection it is asked for, counting them.
    let dialled = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen = dialled.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = proxy.accept().await else { break };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if stream.read_exact(&mut greeting).await.is_err() { return; }
                let mut methods = vec![0u8; greeting[1] as usize];
                if stream.read_exact(&mut methods).await.is_err() { return; }
                if stream.write_all(&[5, 0]).await.is_err() { return; }
                let mut command = [0u8; 5];
                if stream.read_exact(&mut command).await.is_err() { return; }
                assert_eq!(&command[..3], &[5, 1, 0]);
                let host = match command[3] {
                    3 => { let mut h = vec![0u8; command[4] as usize]; stream.read_exact(&mut h).await.unwrap(); String::from_utf8(h).unwrap() }
                    1 => { let mut h = [0u8; 3]; stream.read_exact(&mut h).await.unwrap(); format!("{}.{}.{}.{}", command[4], h[0], h[1], h[2]) }
                    _ => String::from("?"),
                };
                let mut port = [0u8; 2];
                let _ = stream.read_exact(&mut port).await;
                seen.lock().unwrap().push(host);
                let _ = stream.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            });
        }
    });

    // No vault, regtest: nothing to discover from, and the status surface is empty.
    let dir = tempfile::tempdir().unwrap();
    let (base, tok, _state) = start_locked(Network::Regtest, dir.path()).await;
    let r = client().post(format!("{base}/api/chain/pool-discover")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 400);
    assert!(r.json::<serde_json::Value>().await.unwrap()["error"].as_str().unwrap().contains("regtest"));
    let status: serde_json::Value = client().get(format!("{base}/api/chain/pool-discover")).header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(status, serde_json::json!({"running": null, "last": null}));

    // A mainnet vault on a local node, the fake proxy as its Tor.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store, Network::Bitcoin, tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()),
            tor_enabled: Some(false),
            electrum_local: true,
            tor_socks5: Some(socks.clone()),
            ..Default::default()
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let get = |path: &str| client().get(format!("{base}{path}")).header("x-longship-token", &tok);
    assert_eq!(client().post(format!("{base}/api/chain/pool-discover")).send().await.unwrap().status(), 401);

    let seeds = chain::discovery_seeds(Network::Bitcoin);
    let r = client().post(format!("{base}/api/chain/pool-discover")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let started: serde_json::Value = r.json().await.unwrap();
    assert_eq!(started["started"], true);
    assert_eq!(started["seeds"].as_u64().unwrap() as usize, seeds.len());
    // One at a time: a second start, and a directory check, are refused while it runs.
    let again = client().post(format!("{base}/api/chain/pool-discover")).header("x-longship-token", &tok).send().await.unwrap();
    let busy_or_done = again.status().as_u16();
    assert!(busy_or_done == 409 || busy_or_done == 200, "{busy_or_done}");
    let mut last = serde_json::Value::Null;
    for _ in 0..600 {
        let status: serde_json::Value = get("/api/chain/pool-discover").send().await.unwrap().json().await.unwrap();
        if let Some(r) = status["running"].as_object() {
            assert_eq!(r["network"], "bitcoin");
            assert!(r["started_at"].as_u64().unwrap() > 0);
            if let Some(p) = r["progress"].as_object() {
                assert!(matches!(p["phase"].as_str(), Some("crawling" | "verifying")), "{status}");
            }
        } else if !status["last"].is_null() {
            last = status["last"].clone();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(!last.is_null(), "the discovery never finished");
    assert_eq!(last["network"], "bitcoin");
    assert_eq!(last["persisted"], true);
    assert_eq!(last["seeds"].as_u64().unwrap() as usize, seeds.len());
    assert_eq!(last["servers_asked"].as_u64().unwrap() as usize, seeds.len(), "every seed was asked once: {last}");
    assert_eq!(last["answered"], 0);
    let onion_seeds = seeds.iter().filter(|u| u.contains(".onion:")).count();
    assert_eq!(last["onions_heard_of"].as_u64().unwrap() as usize, onion_seeds, "with nobody answering, the onions known are the seeds' onions");
    assert_eq!((last["verified"].as_u64(), last["within_tip"].as_u64(), last["new_servers"].as_u64()), (Some(0), Some(0), Some(0)));
    assert_eq!(last["new_urls"], serde_json::json!([]), "the addresses a search added are named, here none: {last}");
    let servers = last["servers"].as_array().unwrap();
    assert_eq!(servers.len(), onion_seeds);
    assert!(servers.iter().all(|s| s["usable"] == false && s["attempts"] == 2), "every silent onion was asked twice: {}", servers[0]);
    assert!(servers[0]["probe"]["detail"].as_str().unwrap().contains("cannot reach"), "{}", servers[0]);
    // Every seed was dialled through the proxy — the clearnet ones too, by name.
    let hosts = dialled.lock().unwrap().clone();
    for url in &seeds {
        assert!(hosts.contains(&chain::pool_host(url).to_string()), "{url} was not dialled through the proxy");
    }

    // The directory now reports the discovery's verification as a dated check; the
    // vault's found list is written (empty) and the run is in the trail.
    let d: serde_json::Value = get("/api/chain/pool-defaults").send().await.unwrap().json().await.unwrap();
    assert_eq!(d["checked_by"], "discovery", "{d}");
    assert_eq!(d["checked_at"], last["at"]);
    assert_eq!(d["usable_count"], 0);
    assert_eq!(d["bundled_count"].as_u64().unwrap() as usize, chain::default_pool(Network::Bitcoin).len());
    assert_eq!(d["found"], serde_json::json!([]));
    assert_eq!(d["servers"].as_array().unwrap().len(), chain::default_pool(Network::Bitcoin).len(), "{d}");
    assert_eq!(state.found_servers(), Vec::<server::FoundServer>::new());
    {
        let store = state.store_guard().unwrap();
        let saved = store.get_setting("chain.discovered_pool").unwrap().unwrap();
        let doc: serde_json::Value = serde_json::from_str(&saved).unwrap();
        assert_eq!(doc["network"], "bitcoin");
        assert_eq!(doc["servers"], serde_json::json!([]));
    }
    let events: serde_json::Value = get("/api/events?kind=pool.").send().await.unwrap().json().await.unwrap();
    let kinds: Vec<&str> = events["events"].as_array().unwrap().iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, vec!["pool.discovered", "pool.discovery_started"], "{events}");
    let done = events["events"][0]["detail"].as_str().unwrap();
    assert!(done.contains(&format!("seeds={} asked={} answered=0 heard_of={onion_seeds} verified=0 within_tip=0 new=0 found_total=0", seeds.len(), seeds.len())), "{done}");
    assert!(done.contains("retry=true"), "{done}");
    // The export names every contacted server with its role.
    let export: serde_json::Value = get("/api/events/export").send().await.unwrap().json().await.unwrap();
    let contacts = export["network_contacts"].as_array().unwrap();
    let directory: Vec<&serde_json::Value> = contacts.iter().filter(|c| c["role"] == "server directory").collect();
    assert!(directory.len() >= seeds.len(), "{} directory contacts for {} seeds", directory.len(), seeds.len());
    assert!(directory.iter().all(|c| c["over_tor"] == true && c["connections_ok"] == 0 && c["connections_failed"].as_u64().unwrap() >= 1), "{:?}", directory[0]);
    // A search that found nothing is not a fault. (The contact ledger is process-wide and
    // other tests in this binary dial servers of their own, so only items about the
    // discovery's servers are judged here.)
    let about_discovery: Vec<&serde_json::Value> = export["attention"]["items"].as_array().unwrap().iter()
        .filter(|i| i["level"] == "problem" && seeds.iter().any(|u| i["why"].as_str().unwrap_or("").contains(chain::pool_host(u))))
        .collect();
    assert!(about_discovery.is_empty(), "{about_discovery:?}");

    // A second run is allowed once the first has ended.
    let r = client().post(format!("{base}/api/chain/pool-discover")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200);
}

/// D99: a discovery is refused, nothing searched, when the Tor proxy itself is down.
#[tokio::test]
async fn server_discovery_refuses_to_start_without_tor() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = closed.local_addr().unwrap().to_string();
    drop(closed);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store, Network::Bitcoin, tok.clone(),
        server::ChainSettings { electrum_url: Some("tcp://127.0.0.1:1".into()), tor_enabled: Some(false), electrum_local: true, tor_socks5: Some(socks.clone()), ..Default::default() },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let r = client().post(format!("{base}/api/chain/pool-discover")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 409);
    let body: serde_json::Value = r.json().await.unwrap();
    let reason = body["error"].as_str().unwrap();
    assert!(reason.contains(&socks) && reason.contains("nothing was searched"), "{reason}");
    let status: serde_json::Value = client().get(format!("{base}/api/chain/pool-discover")).header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(status, serde_json::json!({"running": null, "last": null}));
    let events: serde_json::Value = client().get(format!("{base}/api/events?kind=pool.")).header("x-longship-token", &tok)
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(events["events"].as_array().unwrap().len(), 0, "a refused start is not a run: {events}");
}

// =======================================================================================
// Audit 2026-09-07 F03/F05 — slow operations vs. a changed vault/network context
// =======================================================================================

/// A locked-boot server over `vdir`, started on `boot`. Returns (base, tok, state).
async fn start_locked(boot: Network, vdir: &std::path::Path) -> (String, String, Arc<AppState>) {
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(boot, tok.clone(), Default::default(), vdir.into()));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    (format!("http://127.0.0.1:{port}"), tok, state)
}

/// F05 under D90 (the network moves with the vault): an open whose KDF outlives ANOTHER
/// vault's install must not replace that vault — or its network. The late open is refused
/// (409) and the app stays on the vault that won, on that vault's network. After a lock
/// the same open succeeds and brings its own network with it.
#[tokio::test]
async fn an_open_that_outlives_another_vaults_install_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let signet = dir.path().join("signet.db");
    drop(AppState::create_stamped(&signet, "pw", Network::Signet).unwrap());
    let mainnet = dir.path().join("mainnet.db");
    let winner = AppState::create_stamped(&mainnet, "pw", Network::Bitcoin).unwrap();
    let (base, tok, state) = start_locked(Network::Bitcoin, dir.path()).await;
    let open = |base: String, t: String| async move {
        api_post(&base, &t, "vault/open", serde_json::json!({"name": "signet", "password": "pw"})).await
    };
    let pending = tokio::spawn(open(base.clone(), tok.clone()));
    // Long enough for the request to be inside its KDF (the Argon2 parameters make an
    // open take well over this), short enough that it has not finished.
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert!(!pending.is_finished(), "the open is still inside its KDF");
    state.install_store(winner, &mainnet);
    let (st, v) = pending.await.unwrap();
    assert_eq!(st, 409, "{v}");
    // Either the install-time generation check (the open was inside its KDF when the
    // other vault landed) or, on a loaded machine where the request only reached the
    // handler afterwards, the one-vault-at-a-time refusal — both leave the winner alone.
    let refusal = v["error"].as_str().unwrap();
    assert!(
        refusal.contains("changed while this vault was opening") || refusal.contains("already open"),
        "{v}"
    );
    assert_eq!(state.network(), Network::Bitcoin, "the signet vault must not bring its network into the mainnet session");
    assert!(state.vault_path().unwrap().ends_with("mainnet.db"), "the vault that won is still the open one");
    // Once the app is locked the same open is fine, and the network follows the vault.
    state.lock();
    let (st, v) = open(base.clone(), tok.clone()).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["network"], "Signet", "{v}");
    assert_eq!(state.network(), Network::Signet);
    assert!(v["generation"].as_u64().unwrap() > 0, "the response carries the lifecycle generation: {v}");
}

/// D90: the network belongs to the vault. Create names it; open needs only the name and
/// the password and runs the app on the vault's network; lock returns to the boot network;
/// the list says which network each vault is for without a password.
#[tokio::test]
async fn open_runs_the_app_on_the_vaults_network_and_the_list_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let (base, tok, state) = start_locked(Network::Bitcoin, dir.path()).await;
    let strong = "correct horse battery staple fjord 9!";
    let status = api_get(&base, &tok, "vault/status").await;
    assert_eq!(status["network"], "Bitcoin", "{status}");
    assert_eq!(status["boot_network"], "Bitcoin", "{status}");
    assert_eq!(status["create_networks"], serde_json::json!(["Bitcoin", "Signet", "Testnet"]), "{status}");

    // Create for signet on a mainnet boot: no switch, the request names the network.
    let (st, v) = api_post(&base, &tok, "vault/create",
        serde_json::json!({"name": "practice", "password": strong, "network": "signet"})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["network"], "Signet", "{v}");
    assert_eq!(state.network(), Network::Signet);
    let status = api_get(&base, &tok, "vault/status").await;
    assert_eq!((&status["network"], &status["vault_network"], &status["boot_network"]),
        (&serde_json::json!("Signet"), &serde_json::json!("Signet"), &serde_json::json!("Bitcoin")), "{status}");

    // One vault at a time: a second open or create needs a lock first, and changes nothing.
    let (st, v) = api_post(&base, &tok, "vault/create",
        serde_json::json!({"name": "second", "password": strong, "network": "bitcoin"})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("already open"), "{v}");
    assert!(!dir.path().join("second.db").exists(), "the refused create wrote nothing");
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "practice", "password": strong})).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(state.network(), Network::Signet);

    // Lock: back to the boot network.
    let (st, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!((st, &v["network"]), (200, &serde_json::json!("Bitcoin")), "{v}");
    assert_eq!(api_get(&base, &tok, "vault/status").await["network"], "Bitcoin");

    // A mainnet vault next to it (the network field is optional: absent = the boot network).
    let (st, v) = api_post(&base, &tok, "vault/create", serde_json::json!({"name": "real", "password": strong})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["network"], "Bitcoin", "{v}");
    api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;

    // The list names each vault's network and last open, with nothing unlocked.
    let list = api_get(&base, &tok, "vault/list").await;
    let rows = list["vaults"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{list}");
    assert_eq!((&rows[0]["name"], &rows[0]["network"]), (&serde_json::json!("practice"), &serde_json::json!("Signet")), "{list}");
    assert_eq!((&rows[1]["name"], &rows[1]["network"]), (&serde_json::json!("real"), &serde_json::json!("Bitcoin")), "{list}");
    assert!(rows.iter().all(|r| r["last_opened_at"].as_u64().unwrap() > 1_700_000_000 && r["unstamped"] == false), "{list}");

    // Open the signet vault from the mainnet-booted, locked app: name + password, nothing else.
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "practice", "password": strong})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["network"], "Signet", "{v}");
    assert_eq!(state.network(), Network::Signet);
    // A wrong password is still the ambiguous 401 and leaves the app locked on boot.
    api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "practice", "password": "nope"})).await;
    assert_eq!(st, 401, "{v}");
    assert_eq!((state.is_unlocked(), state.network()), (false, Network::Bitcoin));
}

/// D90: what `/vault/create` refuses — regtest outside a regtest boot (the dev path) and a
/// network it does not know — and that a regtest boot offers and serves regtest.
#[tokio::test]
async fn create_refuses_regtest_outside_a_regtest_boot_and_unknown_networks() {
    let dir = tempfile::tempdir().unwrap();
    let strong = "correct horse battery staple fjord 9!";
    let (base, tok, state) = start_locked(Network::Signet, dir.path()).await;
    for (network, needle) in [("regtest", "--network regtest"), ("liquid", "unknown network")] {
        let (st, v) = api_post(&base, &tok, "vault/create",
            serde_json::json!({"name": "x", "password": strong, "network": network})).await;
        assert_eq!(st, 400, "{network}: {v}");
        assert!(v["error"].as_str().unwrap().contains(needle), "{network}: {v}");
    }
    assert!(!dir.path().join("x.db").exists(), "nothing was created");
    assert!(!state.is_unlocked());
    // A regtest vault that reaches a non-regtest boot (copied in) is refused at open.
    drop(AppState::create_stamped(&dir.path().join("dev.db"), "pw", Network::Regtest).unwrap());
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "dev", "password": "pw"})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("--network regtest"), "{v}");
    assert_eq!((state.is_unlocked(), state.network()), (false, Network::Signet));

    let dev_dir = tempfile::tempdir().unwrap();
    let (base, tok, state) = start_locked(Network::Regtest, dev_dir.path()).await;
    assert_eq!(api_get(&base, &tok, "vault/status").await["create_networks"],
        serde_json::json!(["Bitcoin", "Signet", "Testnet", "Regtest"]));
    let (st, v) = api_post(&base, &tok, "vault/create",
        serde_json::json!({"name": "dev", "password": strong, "network": "regtest"})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(state.network(), Network::Regtest);
}

/// The list hint is plaintext that any local process can write: a hostile or broken one
/// must never reach the welcome screen. A vault with no hint, and one with no stamp, are
/// listed without a network — the second marked as such once it has been opened.
#[tokio::test]
async fn the_vault_list_never_passes_on_an_untrusted_hint() {
    let dir = tempfile::tempdir().unwrap();
    let (base, tok, state) = start_locked(Network::Signet, dir.path()).await;
    drop(Store::open(&dir.path().join("legacy.db"), "pw").unwrap()); // store-level: no stamp, no hint
    drop(Store::open(&dir.path().join("planted.db"), "pw").unwrap());
    std::fs::write(dir.path().join("planted.db.meta"),
        br#"{"network":"<img src=x onerror=alert(1)>","last_opened_at":5}"#).unwrap();
    drop(Store::open(&dir.path().join("garbage.db"), "pw").unwrap());
    std::fs::write(dir.path().join("garbage.db.meta"), b"\xff\xfe not json").unwrap();

    let row = |list: &serde_json::Value, name: &str| -> serde_json::Value {
        list["vaults"].as_array().unwrap().iter().find(|r| r["name"] == name).unwrap().clone()
    };
    let list = api_get(&base, &tok, "vault/list").await;
    assert_eq!(list["vaults"].as_array().unwrap().len(), 3, "hint files are not vaults: {list}");
    assert_eq!(row(&list, "legacy"), serde_json::json!({"name": "legacy", "network": null, "unstamped": false, "last_opened_at": null, "sending_in_background": false, "needs_you": null}));
    assert_eq!(row(&list, "planted")["network"], serde_json::Value::Null, "an unknown network name is dropped: {list}");
    assert_eq!(row(&list, "garbage"), serde_json::json!({"name": "garbage", "network": null, "unstamped": false, "last_opened_at": null, "sending_in_background": false, "needs_you": null}));
    assert!(!list.to_string().contains("onerror"), "{list}");

    // Opening the legacy vault runs it on the boot network, leaves it unstamped, and the
    // list then says so instead of promising a label.
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "legacy", "password": "pw"})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["network"], "Signet", "{v}");
    assert!(api_get(&base, &tok, "vault/status").await["vault_network"].is_null());
    state.lock();
    let legacy = row(&api_get(&base, &tok, "vault/list").await, "legacy");
    assert_eq!((&legacy["network"], &legacy["unstamped"]), (&serde_json::Value::Null, &serde_json::json!(true)), "{legacy}");
    assert!(legacy["last_opened_at"].as_u64().unwrap() > 1_700_000_000, "{legacy}");

    // A planted hint is replaced by the truth on the next open.
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "planted", "password": "pw"})).await;
    assert_eq!(st, 200, "{v}");
    let hint = store::read_hint(&dir.path().join("planted.db")).unwrap();
    assert_eq!(hint.network, None, "rewritten from the vault's own (absent) stamp");
}

/// A device that answers only when the test lets it: "the user is looking at the Trezor
/// prompt" for as long as the gate is closed.
struct GatedDevice {
    entered: std::sync::Arc<std::sync::atomic::AtomicBool>,
    gate: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
}
impl server::DeviceXpubSource for GatedDevice {
    fn account_xpub(&mut self, _path: &str, _network: Network, _display: bool) -> Result<(String, String), String> {
        self.entered.store(true, std::sync::atomic::Ordering::SeqCst);
        let (open, cv) = &*self.gate;
        let mut g = open.lock().unwrap();
        while !*g {
            g = cv.wait(g).unwrap();
        }
        Ok((TPUB_NEW.into(), "12345678".into()))
    }
}

/// F03: a server-USB import whose device prompt is answered AFTER the open vault was
/// replaced is refused (409) and writes nothing into the replacement — the keys were
/// gathered for the vault the user was in when they pressed Import.
#[tokio::test]
async fn a_device_import_answered_after_a_vault_switch_is_refused() {
    let (_base, _tok, state, _dir) = start_offline().await;
    let bdir = tempfile::tempdir().unwrap();
    let bpath = bdir.path().join("b.db");
    let replacement = Store::open(&bpath, "pw").unwrap();
    let gate = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let entered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let req: server::ImportXpubReq = serde_json::from_value(serde_json::json!({"xpub": "", "script_type": "wpkh"})).unwrap();
    let device = GatedDevice { entered: entered.clone(), gate: gate.clone() };
    let task = tokio::spawn(server::import_wallet_trezor_with(state.clone(), "new".into(), req, Box::new(device)));
    wait_until("device prompt reached", 10, || entered.load(std::sync::atomic::Ordering::SeqCst)).await;
    state.install_store(replacement, &bpath);
    { let (open, cv) = &*gate; *open.lock().unwrap() = true; cv.notify_all(); }
    let err = task.await.unwrap().err().expect("a stale device result must be refused");
    assert_eq!(err.status.as_u16(), 409, "{}", err.message);
    assert!(err.message.contains("changed while this operation was running"), "{}", err.message);
    assert_eq!(count_rows(&state, "wallets"), 0, "nothing written into the replacement vault");
}

/// The browser-driven import carries the generation the page read before the device
/// prompt; a stale one is refused the same way, a current one is accepted.
#[tokio::test]
async fn a_browser_device_import_with_a_stale_generation_is_refused() {
    let (base, tok, state, _dir) = start_offline().await;
    let status = api_get(&base, &tok, "vault/status").await;
    let generation = status["generation"].as_u64().expect("status exposes the generation");
    let body = |g: u64| serde_json::json!({
        "fingerprint": "12345678",
        "accounts": [{"script_type": "wpkh", "account": 0, "xpub": TPUB_NEW}],
        "display_verified": true, "transport": "webusb", "vault_generation": g
    });
    // Lock + reopen the same vault: a new generation, the old one is stale.
    state.lock();
    let reopened = Store::open(&_dir.path().join("t.db"), "pw").unwrap();
    state.install_store(reopened, &_dir.path().join("t.db"));
    let (st, v) = api_post(&base, &tok, "wallets/new/import-device", body(generation)).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(count_rows(&state, "wallets"), 0);
    let current = api_get(&base, &tok, "vault/status").await["generation"].as_u64().unwrap();
    assert!(current > generation);
    let (st, v) = api_post(&base, &tok, "wallets/new/import-device", body(current)).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(count_rows(&state, "wallets"), 1);
}

/// F01 at the route: two creates for the same unused name at the same moment — exactly one
/// 200, the other 409, the winner's vault reopens with the winner's password and the loser's
/// password is refused (nothing of the loser's touched the winner's files).
#[tokio::test]
async fn concurrent_creates_of_one_name_leave_exactly_one_openable_vault() {
    let dir = tempfile::tempdir().unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(Network::Regtest, tok.clone(), Default::default(), dir.path().into()));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let create = |t: String, pw: &'static str| async move {
        let r = client().post(format!("http://127.0.0.1:{port}/api/vault/create")).header("x-longship-token", t)
            .json(&serde_json::json!({"name": "shared", "password": pw})).send().await.unwrap();
        (pw, r.status().as_u16(), r.json::<serde_json::Value>().await.unwrap())
    };
    let strong_a = "correct-horse-battery-staple-A1";
    let strong_b = "correct-horse-battery-staple-B2";
    let (a, b) = tokio::join!(create(tok.clone(), strong_a), create(tok.clone(), strong_b));
    let mut outcomes = [a, b];
    outcomes.sort_by_key(|o| o.1);
    assert_eq!((outcomes[0].1, outcomes[1].1), (200, 409), "{:?} / {:?}", outcomes[0].2, outcomes[1].2);
    // The loser is refused either by the route's pre-check (the winner had already finished)
    // or, when both passed it, by the store's reservation — both are "already exists".
    let loser = outcomes[1].2["error"].as_str().unwrap();
    assert!(loser.contains("created a moment ago") || loser.contains("already exists"), "{loser}");
    let (winner_pw, loser_pw) = (outcomes[0].0, outcomes[1].0);
    assert!(state.is_unlocked());
    state.lock();
    let path = dir.path().join("shared.db");
    assert!(path.metadata().unwrap().len() > 0, "the winner's database was written");
    assert!(dir.path().join("shared.db.salt").exists(), "the winner's sidecar survived the loser");
    assert!(Store::open_existing(&path, loser_pw).is_err(), "the loser's password opens nothing");
    drop(Store::open_existing(&path, winner_pw).expect("the winner's password reopens the vault"));
}

/// D88: the explorer is a per-vault setting, absent by default; only an instance the user
/// plausibly owns is accepted (private IP, localhost, .local, .onion), never a public one;
/// the stored value is normalised to the instance root with a trailing slash.
#[tokio::test]
async fn explorer_setting_is_empty_by_default_and_refuses_public_hosts() {
    let (base, tok, _state, _dir) = start_offline().await;
    let v = api_get(&base, &tok, "settings/explorer").await;
    assert!(v["explorer_base"].is_null(), "{v}");
    for bad in [
        "https://mempool.space/",
        "https://explorer.example.com:443/",
        "https://8.8.8.8/",
        "ftp://192.168.1.10/",
        "https://user:pw@192.168.1.10/",
        "https://192.168.1.10/tx/?x=1",
        "https://192.168.1.10/some/page",
    ] {
        let (st, v) = api_post(&base, &tok, "settings/explorer", serde_json::json!({"explorer_base": bad})).await;
        assert_eq!(st, 400, "{bad}: {v}");
    }
    assert!(api_get(&base, &tok, "settings/explorer").await["explorer_base"].is_null(), "nothing was stored");
    for (ok, want) in [
        ("https://192.168.1.171:63683", "https://192.168.1.171:63683/"),
        ("http://localhost:4080/", "http://localhost:4080/"),
        ("https://mempool.local/", "https://mempool.local/"),
        ("http://abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz1234.onion/", "http://abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz1234.onion/"),
    ] {
        let (st, v) = api_post(&base, &tok, "settings/explorer", serde_json::json!({"explorer_base": ok})).await;
        assert_eq!(st, 200, "{ok}: {v}");
        assert_eq!(v["explorer_base"], want);
        assert_eq!(api_get(&base, &tok, "settings/explorer").await["explorer_base"], want);
    }
    let (st, v) = api_post(&base, &tok, "settings/explorer", serde_json::json!({"explorer_base": ""})).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["explorer_base"].is_null());
    assert!(api_get(&base, &tok, "settings/explorer").await["explorer_base"].is_null(), "cleared");
}

/// D103: the Activity console's log. `annotate=true` gives each row the run report's
/// verdict on it; `level` asks for the newest rows *of that level* (not the marked ones
/// among the newest N); a plain call answers exactly what it always did.
#[tokio::test]
async fn events_route_labels_each_row_and_filters_by_level() {
    let (base, tok, state, _dir) = start_offline().await;
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("DELETE FROM events", []).unwrap();
        for (kind, detail) in [
            ("log.error", "[server::scheduler] beat PANICKED"),
            ("wallet.imported", "role=old"),
            ("plan.fee_floored", "electrum fee estimate 0.366 sat/vB is below the 1 sat/vB floor"),
            ("tx.signed", "tx=1"),
            ("log.warn", "[electrum_client::client] call 'ping' failed"),
            ("tx.confirmed", "tx=1"),
            ("tx.confirmed", "tx=2"),
        ] {
            s.conn().execute("INSERT INTO events (kind, detail) VALUES (?1, ?2)", [kind, detail]).unwrap();
        }
    }
    let kinds = |v: &serde_json::Value| -> Vec<String> {
        v["events"].as_array().unwrap().iter().map(|e| e["kind"].as_str().unwrap().to_string()).collect()
    };

    // A plain call: the rows, nothing else — no verdict, no report.
    let plain = api_get(&base, &tok, "events?limit=3").await;
    assert_eq!(kinds(&plain), ["tx.confirmed", "tx.confirmed", "log.warn"]);
    assert!(plain["events"][0].get("level").is_none() && plain.get("problems").is_none(), "{plain}");

    // Annotated: every row says how the report reads it, and the response counts them.
    let all = api_get(&base, &tok, "events?annotate=true&limit=5000").await;
    assert_eq!(kinds(&all), ["tx.confirmed", "tx.confirmed", "log.warn", "tx.signed", "plan.fee_floored", "wallet.imported", "log.error"]);
    let verdict = |v: &serde_json::Value, i: usize| (v["events"][i]["level"].clone(), v["events"][i]["why"].clone());
    assert_eq!(verdict(&all, 0), (serde_json::Value::Null, serde_json::Value::Null), "an ordinary event carries no verdict");
    assert_eq!(verdict(&all, 2), (serde_json::json!("note"), serde_json::json!("the app logged a warning")));
    assert_eq!(verdict(&all, 4).0, "note");
    assert_eq!(verdict(&all, 6), (serde_json::json!("problem"), serde_json::json!("the app logged an internal error")));
    assert_eq!((all["total"].as_i64(), all["problems"].as_u64(), all["notes"].as_u64()), (Some(7), Some(1), Some(2)), "{all}");
    assert_eq!(all["unplaced"], serde_json::json!([]));

    // A level is asked of the whole log: the two newest notes are older than the two newest rows.
    let attention = api_get(&base, &tok, "events?level=attention&limit=2").await;
    assert_eq!(kinds(&attention), ["log.warn", "plan.fee_floored"]);
    assert_eq!(attention["events"][0]["level"], "note", "a level implies the verdicts");
    let problems = api_get(&base, &tok, "events?level=problem").await;
    assert_eq!(kinds(&problems), ["log.error"]);
    // …and combines with the kind prefix.
    let warned_logs = api_get(&base, &tok, "events?level=attention&kind=log.").await;
    assert_eq!(kinds(&warned_logs), ["log.warn", "log.error"]);
    assert_eq!(kinds(&api_get(&base, &tok, "events?level=all&kind=tx.").await), ["tx.confirmed", "tx.confirmed", "tx.signed"]);

    let refused = client().get(format!("{base}/api/events?level=loud")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(refused.status().as_u16(), 400);
}

/// D104: GET /plan/journey is the Timeline's one call — the plan as /plan/detail gives it,
/// each transaction's lifecycle folded from its `tx.*` events, the plan's sends and the
/// send checks. Three rows: one confirmed (built → signed on the device → sent over Tor →
/// seen in a block → confirmed, two blocks deep and still under the six-block watch), one
/// failed after three strikes (the last error on record), one signed and held.
#[tokio::test]
async fn plan_journey_folds_each_transactions_events_into_its_lifecycle() {
    let (base, tok, state, _dir) = start_offline().await;
    let txid_ok = "a".repeat(64);
    let txid_failed = "b".repeat(64);
    let txid_held = "c".repeat(64);
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO plans (dial, privacy_score, notes, status, started_at, created_at) VALUES (5, 0.5, 'n', 'approved', 1700000000, 1699990000)",
            [],
        ).unwrap();
        s.conn().execute(
            "INSERT INTO planned_txs (plan_id, seq, spec, state, txid, not_before, not_after, input_sats, fee_sats,
                                      confirmed_height, confirmed_block_hash, confirmations, broadcast_failures)
             VALUES (1, 0, '{\"inputs\":[\"old:0\"],\"outputs\":[{\"amount_sats\":90000,\"to_address\":\"x\"}]}', 'confirmed', ?1, 1700000100, 1700003700, 100000, 10000, 800, 'h800', 2, 0),
                    (1, 1, '{\"inputs\":[\"old:1\"],\"outputs\":[{\"amount_sats\":90000,\"to_address\":\"y\"}]}', 'failed', ?2, 1700004000, 1700007600, 100000, 10000, NULL, NULL, 0, 3),
                    (1, 2, '{\"inputs\":[\"old:2\"],\"outputs\":[{\"amount_sats\":90000,\"to_address\":\"z\"}]}', 'signed', ?3, 1700008000, 1700011600, 100000, 10000, NULL, NULL, 0, 0)",
            rusqlite::params![txid_ok, txid_failed, txid_held],
        ).unwrap();
        let ev = |kind: &str, detail: String, at: i64| {
            s.conn().execute("INSERT INTO events (kind, detail, created_at) VALUES (?1, ?2, ?3)", rusqlite::params![kind, detail, at]).unwrap();
        };
        // Another vault's-worth of noise: a send of a transaction this plan does not own.
        ev("tx.broadcast", format!("id=99 txid={} via=zzz.onion:50002 via_kind=pool tor=yes own_circuit=yes sent_at=1699999000", "9".repeat(64)), 1699999000);
        // Transaction 1: the full road.
        ev("tx.built", "id=1".into(), 1699995000);
        ev("tx.signed_trezor", format!("id=1 txid={txid_ok}"), 1699995100);
        ev("tx.broadcast", format!(
            "id=1 txid={txid_ok} via=aaa.onion:50002 via_kind=pool pool=2 tor=yes own_circuit=yes circuit_tag=0a0b0c0d \
             newnym=off prev_via=none skipped=0 connect_ms=900 sent_at=1700000500 since_prev_send=none window=1700000100..1700003700 \
             trigger=heartbeat failures_before=0"), 1700000501);
        ev("tx.mempool_check", format!("id=1 txid={txid_ok} result=still_known via=aaa.onion:50002 — asked whether the server still holds it"), 1700000900);
        ev("tx.confirming", format!("id=1 txid={txid_ok} height=800 confirmations=1/2 — seen in a block; held as confirming"), 1700001200);
        ev("tx.confirmed", format!("id=1 txid={txid_ok} height=800 confirmations=2 depth=2"), 1700001800);
        // Transaction 2: three strikes, then given up on.
        ev("tx.built", "id=2".into(), 1699995200);
        ev("tx.held", format!("id=2 txid={txid_failed}"), 1699995300);
        for (n, at) in [(1, 1700004100), (2, 1700004400), (3, 1700004700)] {
            ev("tx.broadcast_attempt_failed", format!(
                "id=2 strike={n}/3 handed_to_server=yes via=bbb.onion:50002 via_kind=pool tor=yes own_circuit=yes sent_at={at} trigger=heartbeat error=server {n} said: connection refused (os error 61)"), at);
        }
        ev("tx.broadcast_failed", "id=2 strikes=3 last_error=server 3 said: connection refused (os error 61) — isolated so the rest of the plan continues".into(), 1700004700);
        // Transaction 3: signed by paste, waiting for its window.
        ev("tx.built", "id=3".into(), 1699995400);
        ev("tx.held", format!("id=3 txid={txid_held}"), 1699995500);
    }

    let r = client().get(format!("{base}/api/plan/journey")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let j = api_get(&base, &tok, "plan/journey").await;
    assert_eq!(j["plan_id"], 1, "{j}");
    assert_eq!(j["started_at"], 1700000000, "{j}");
    assert_eq!(j["is_current"], true, "{j}");
    assert_eq!(j["tx_count"], 3, "{j}");
    assert_eq!(j["total_input_sats"], 300000, "{j}");
    assert_eq!(j["total_fee_sats"], 30000, "{j}");
    assert_eq!(j["amounts_complete"], true, "{j}");
    assert_eq!(j["watch_blocks"], 6, "{j}");
    assert!(j["confirmation_depth"].as_u64().unwrap() >= 1, "{j}");
    let detail = api_get(&base, &tok, "plan/detail").await;
    assert_eq!(j["start_unix"], detail["start_unix"], "the journey carries the plan exactly as /plan/detail does");
    assert_eq!(j["end_unix"], detail["end_unix"]);

    let txs = j["txs"].as_array().unwrap();
    assert_eq!(txs.len(), 3);
    let ok = &txs[0];
    assert_eq!(ok["state"], "confirmed", "{ok}");
    assert_eq!(ok["window"], serde_json::json!({"open": 1700000100, "close": 1700003700}), "{ok}");
    assert_eq!(ok["built_at"], 1699995000, "{ok}");
    assert_eq!(ok["signed_at"], 1699995100, "{ok}");
    assert_eq!(ok["sent_at"], 1700000500, "the send's own sent_at, not the event's write time: {ok}");
    assert_eq!(ok["mempool_at"], 1700000500, "{ok}");
    assert_eq!(ok["sent_via"], "aaa.onion:50002", "{ok}");
    assert_eq!(ok["sent_via_kind"], "pool", "{ok}");
    assert_eq!(ok["sent_over_tor"], true, "{ok}");
    assert_eq!(ok["own_circuit"], true, "{ok}");
    assert_eq!(ok["circuit_tag"], "0a0b0c0d", "{ok}");
    assert_eq!(ok["mempool_checked_at"], 1700000900, "{ok}");
    assert_eq!(ok["mempool_check"], "still_known", "{ok}");
    assert_eq!(ok["block"], serde_json::json!({"height": 800, "at": 1700001200}), "the block's time is when the trail first saw it there: {ok}");
    assert_eq!(ok["confirmed_at"], 1700001800, "{ok}");
    assert_eq!(ok["confirmations"], 2, "the row's last verified depth: {ok}");
    assert_eq!(ok["watched"], serde_json::json!({"done": false, "blocks_seen": 2, "blocks": 6}), "{ok}");
    assert_eq!(ok["attempts_failed"], 0, "{ok}");
    assert_eq!(ok["last_error"], serde_json::Value::Null, "{ok}");
    assert_eq!(ok["failed_at"], serde_json::Value::Null, "{ok}");
    assert_eq!(ok["conflict"], serde_json::Value::Null, "{ok}");
    assert_eq!(ok["input_sats"], 100000, "{ok}");
    assert_eq!(ok["fee_sats"], 10000, "{ok}");

    let failed = &txs[1];
    assert_eq!(failed["state"], "failed", "{failed}");
    assert_eq!(failed["signed_at"], 1699995300, "a pasted signature counts as signed: {failed}");
    assert_eq!(failed["sent_at"], serde_json::Value::Null, "{failed}");
    assert_eq!(failed["attempts_failed"], 3, "{failed}");
    assert_eq!(failed["failed_at"], 1700004700, "{failed}");
    assert_eq!(failed["last_error"], "server 3 said: connection refused (os error 61)", "the free text, without the note: {failed}");
    assert_eq!(failed["block"], serde_json::Value::Null, "{failed}");
    assert_eq!(failed["confirmations"], serde_json::Value::Null, "{failed}");
    assert_eq!(failed["watched"], serde_json::Value::Null, "{failed}");

    let held = &txs[2];
    assert_eq!(held["state"], "signed", "{held}");
    assert_eq!(held["built_at"], 1699995400, "{held}");
    assert_eq!(held["signed_at"], 1699995500, "{held}");
    assert_eq!(held["sent_at"], serde_json::Value::Null, "{held}");
    assert_eq!(held["sent_via"], serde_json::Value::Null, "{held}");
    assert_eq!(held["confirmed_at"], serde_json::Value::Null, "{held}");
    assert_eq!(held["attempts_failed"], 0, "{held}");

    // The sends: this plan's only, as /events/sends lists them; the checks as that route reports.
    let sends = j["sends"].as_array().unwrap();
    assert_eq!(sends.len(), 1, "the other plan's send is not this plan's: {sends:?}");
    assert_eq!(sends[0]["tx"], 1);
    assert_eq!(sends[0]["server"], "aaa.onion:50002");
    assert_eq!(sends[0]["sent_inside_window"], true);
    assert_eq!(sends[0]["over_tor"], true);
    assert_eq!(j["checks"]["sends"], 2, "the checks are the vault's: {}", j["checks"]);
    assert!(j["checks"]["summary"].as_str().is_some());

    // A retry starts the lifecycle over: the failed row's strikes and error are history.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='queued', txid=NULL, broadcast_failures=0 WHERE id=2", []).unwrap();
        s.conn().execute("INSERT INTO events (kind, detail, created_at) VALUES ('tx.retried', 'id=2 to=queued', 1700005000)", []).unwrap();
    }
    let j = api_get(&base, &tok, "plan/journey").await;
    let retried = &j["txs"][1];
    assert_eq!(retried["state"], "queued", "{retried}");
    assert_eq!(retried["retries"], 1, "{retried}");
    assert_eq!(retried["signed_at"], serde_json::Value::Null, "{retried}");
    assert_eq!(retried["failed_at"], serde_json::Value::Null, "{retried}");
    assert_eq!(retried["last_error"], serde_json::Value::Null, "{retried}");
    assert_eq!(retried["attempts_failed"], 0, "{retried}");

    // No plan at all: 404, like /plan/detail.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("DELETE FROM planned_txs", []).unwrap();
        s.conn().execute("DELETE FROM plans", []).unwrap();
    }
    let r = client().get(format!("{base}/api/plan/journey")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 404);
}

// ---------- Decision #20 (D118): migrating FROM a P2WSH multisig ----------

/// A 2-of-3 source policy from cosigner seeds `seeds` (all at BIP48 account `account`),
/// keys suffixed `suffix` (`/<0;1>/*` multipath, `/0/*` receive-only) — Sparrow's export.
fn ms_source_text(seeds: &[u8], account: u32, suffix: &str) -> String {
    let parts: Vec<String> = seeds
        .iter()
        .map(|&b| {
            let (fp, xpub) = cosigner_fixture(b, account);
            format!("[{fp}/48'/1'/{account}'/2']{xpub}{suffix}")
        })
        .collect();
    format!("wsh(sortedmulti(2,{}))", parts.join(","))
}

/// The cosigners' signing side, as the coordinator would drive them (test keys only).
mod ms_sign {
    use bdk_wallet::bitcoin::bip32::Xpriv;
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::psbt::Psbt;
    use bdk_wallet::bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
    use bdk_wallet::bitcoin::sighash::{EcdsaSighashType, SighashCache};
    use bdk_wallet::bitcoin::{ecdsa, NetworkKind, PublicKey};

    /// The master key of cosigner seed `b` (the seed `cosigner_fixture` derives from).
    pub fn master(b: u8) -> Xpriv {
        let seed: Vec<u8> = (0u8..16).map(|i| i.wrapping_add(b)).collect();
        Xpriv::new_master(NetworkKind::Test, &seed).unwrap()
    }

    fn sign_with(psbt_b64: &str, key_of: impl Fn(&Psbt, usize) -> (SecretKey, PublicKey)) -> String {
        let secp = Secp256k1::new();
        let mut psbt: Psbt = psbt_b64.parse().unwrap();
        for i in 0..psbt.inputs.len() {
            let ws = psbt.inputs[i].witness_script.clone().expect("witness script");
            let amount = psbt.inputs[i].witness_utxo.as_ref().expect("witness utxo").value;
            let digest = SighashCache::new(&psbt.unsigned_tx)
                .p2wsh_signature_hash(i, &ws, amount, EcdsaSighashType::All)
                .unwrap();
            let (sk, pk) = key_of(&psbt, i);
            let signature = secp.sign_ecdsa(&Message::from_digest(digest.to_byte_array()), &sk);
            psbt.inputs[i].partial_sigs.insert(pk, ecdsa::Signature { signature, sighash_type: EcdsaSighashType::All });
        }
        psbt.to_string()
    }

    /// Add cosigner `b`'s signature to every input — its key found by fingerprint in the
    /// input's key origins, the real P2WSH sighash, SIGHASH_ALL.
    pub fn sign(psbt_b64: &str, b: u8) -> String {
        let secp = Secp256k1::new();
        let m = master(b);
        let fp = m.fingerprint(&secp);
        sign_with(psbt_b64, |psbt, i| {
            let (pk, (_, path)) = psbt.inputs[i].bip32_derivation.iter().find(|(_, (f, _))| *f == fp).expect("this cosigner's key");
            let sk = m.derive_priv(&secp, path).unwrap().private_key;
            assert_eq!(&sk.public_key(&secp), pk);
            (sk, PublicKey::new(*pk))
        })
    }

    /// A VALID signature over the real sighash by a key that is NOT in the script.
    pub fn sign_foreign(psbt_b64: &str) -> String {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x5a; 32]).unwrap();
        sign_with(psbt_b64, |_, _| (sk, PublicKey::new(sk.public_key(&secp))))
    }

    /// Finalize the way the coordinator does when the k-th cosigner signs in the same
    /// session: final witness set, partial signatures stripped.
    pub fn finalize(psbt_b64: &str) -> String {
        let mut psbt: Psbt = psbt_b64.parse().unwrap();
        wallet::finalize_psbt(&mut psbt).unwrap();
        for i in psbt.inputs.iter_mut() {
            assert!(i.final_script_witness.is_some(), "finalized");
            i.partial_sigs.clear();
        }
        psbt.to_string()
    }

    /// The final raw transaction a coordinator would export after finalizing.
    pub fn extract_hex(finalized_b64: &str) -> String {
        let psbt: Psbt = finalized_b64.parse().unwrap();
        bdk_wallet::bitcoin::consensus::encode::serialize_hex(&psbt.extract_tx().unwrap())
    }
}

fn event_details(state: &Arc<AppState>, kind: &str) -> Vec<String> {
    let s = state.store_guard().unwrap();
    let mut stmt = s.conn().prepare("SELECT detail FROM events WHERE kind=?1 ORDER BY id").unwrap();
    let rows = stmt.query_map([kind], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
    rows
}

/// Decision #20: the multisig source import. Both Sparrow forms give the same canonical
/// row and the same receive AND change addresses (the policy's own derivation); the row
/// sits BESIDE the single-sig source (a plan may mix them), and a single-sig re-import
/// leaves it active; every other descriptor kind is refused naming what was pasted;
/// cosigners at different accounts are refused; the event carries threshold/n only; and
/// `/setup/status` reports the source as a 2-of-3.
#[tokio::test]
async fn multisig_source_imports_both_forms_beside_the_single_sig_source() {
    let (base, tok, state, _dir) = start_offline().await;
    import_old(&base, &tok).await;
    let multipath = ms_source_text(&[1, 2, 3], 0, "/<0;1>/*");
    let policy = wallet::MultisigPolicy::parse_source_descriptor(&multipath, Network::Regtest).unwrap();

    let (s, v) = api_post(&base, &tok, "wallets/old/import-multisig", serde_json::json!({"descriptor": multipath, "label": "Vault"})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!((v["threshold"].as_u64(), v["n"].as_u64()), (Some(2), Some(3)), "{v}");
    assert_eq!(v["label"], "Vault");
    let cos = v["cosigners"].as_array().unwrap();
    assert_eq!(cos.len(), 3);
    for &b in &[1u8, 2, 3] {
        let (fp, xpub) = cosigner_fixture(b, 0);
        assert!(cos.iter().any(|c| c["fingerprint"] == fp && c["xpub"] == xpub && c["path"] == "m/48'/1'/0'/2'"), "{v}");
    }
    assert_eq!(v["first_receive"], serde_json::json!(policy.derive_addresses(0, 3).unwrap()), "{v}");
    assert_eq!(v["first_change"], serde_json::json!(policy.derive_change_addresses(0, 3).unwrap()), "{v}");
    assert_ne!(v["first_receive"], v["first_change"]);
    assert_eq!(v["warnings"], serde_json::json!([]), "unrelated keys: {v}");
    assert_eq!(v["replaced"], 0, "a first multisig import replaces nothing: {v}");
    let ms_id = v["wallet_id"].as_i64().unwrap();

    let wallets = api_get(&base, &tok, "wallets").await;
    let active_old: Vec<&serde_json::Value> = wallets.as_array().unwrap().iter().filter(|w| w["role"] == "old" && w["active"] == true).collect();
    let mut kinds: Vec<&str> = active_old.iter().map(|w| w["script_type"].as_str().unwrap()).collect();
    kinds.sort();
    assert_eq!(kinds, vec!["wpkh", "wsh"], "the single-sig source stays beside the multisig: {wallets}");
    let row = active_old.iter().find(|w| w["script_type"] == "wsh").unwrap();
    assert_eq!((row["id"].as_i64(), row["source"].as_str(), row["account"].as_u64()), (Some(ms_id), Some("descriptor"), Some(0)));
    assert_eq!(row["descriptor"], policy.to_descriptor(), "the canonical <0;1>/* form");
    assert!(row["path"].as_str().unwrap().contains("2-of-3"), "{row}");

    // The receive-only form: same canonical row, same change chain (/1/*, the BIP48 rule).
    let (s, v) = api_post(&base, &tok, "wallets/old/import-multisig",
        serde_json::json!({"descriptor": ms_source_text(&[3, 1, 2], 0, "/0/*")})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["first_change"], serde_json::json!(policy.derive_change_addresses(0, 3).unwrap()), "{v}");
    assert_eq!(v["warnings"], serde_json::json!([]), "a same-policy re-import drops nothing: {v}");
    assert_eq!(v["replaced"], 1, "the same policy's row is superseded: {v}");
    let wallets = api_get(&base, &tok, "wallets").await;
    let active_old: Vec<&serde_json::Value> = wallets.as_array().unwrap().iter().filter(|w| w["role"] == "old" && w["active"] == true).collect();
    assert_eq!(active_old.len(), 2, "re-import replaced the wsh row only: {wallets}");
    assert!(active_old.iter().any(|w| w["script_type"] == "wsh" && w["descriptor"] == policy.to_descriptor()));

    // A single-sig re-import replaces the single-sig set and leaves the multisig active.
    let (s, v) = api_post(&base, &tok, "wallets/old/import", serde_json::json!({"xpub": TPUB_THIRD, "script_type": "wpkh"})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["replaced"], 1, "{v}");
    let wallets = api_get(&base, &tok, "wallets").await;
    let active_old: Vec<&serde_json::Value> = wallets.as_array().unwrap().iter().filter(|w| w["role"] == "old" && w["active"] == true).collect();
    assert_eq!(active_old.len(), 2, "{wallets}");
    assert!(active_old.iter().any(|w| w["script_type"] == "wsh"));

    // Refusals, each naming what was pasted; nothing written.
    let with_origins = |suffix: &str| ms_source_text(&[1, 2, 3], 0, suffix);
    let bare: Vec<String> = [1u8, 2, 3].iter().map(|&b| format!("{}/<0;1>/*", cosigner_fixture(b, 0).1)).collect();
    let (_, x1) = cosigner_fixture(1, 0);
    let bad: Vec<(serde_json::Value, &[&str])> = vec![
        (serde_json::json!({}), &["output descriptor"]),
        (serde_json::json!({"descriptor": format!("sh({})", with_origins("/<0;1>/*"))}), &["nested", "P2WSH"]),
        (serde_json::json!({"descriptor": with_origins("/<0;1>/*").replace("wsh(sortedmulti", "sh(sortedmulti")}), &["P2SH"]),
        (serde_json::json!({"descriptor": with_origins("/<0;1>/*").replace("sortedmulti", "multi")}), &["sortedmulti"]),
        (serde_json::json!({"descriptor": format!("wpkh({TPUB_OLD}/<0;1>/*)")}), &["single-sig"]),
        (serde_json::json!({"descriptor": format!("wsh(sortedmulti(2,{}))", bare.join(","))}), &["fingerprint"]),
        (serde_json::json!({"descriptor": with_origins("/<0;1>/*").replace(&x1, "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK")}), &["PRIVATE"]),
    ];
    let rows_before: i64 = state.store_guard().unwrap().conn().query_row("SELECT count(*) FROM wallets", [], |r| r.get(0)).unwrap();
    for (body, needles) in bad {
        let (s, v) = api_post(&base, &tok, "wallets/old/import-multisig", body.clone()).await;
        assert_eq!(s, 400, "{body}: {v}");
        let e = v["error"].as_str().unwrap();
        for n in needles {
            assert!(e.contains(n), "{body}: '{n}' not in {e}");
        }
        assert!(!e.contains("tprv8Zgx"), "a private key is never echoed: {e}");
    }
    // Cosigners at accounts 0, 0 and 3: refused rather than filed under one of them.
    let (fa, xa) = cosigner_fixture(1, 0);
    let (fb, xb) = cosigner_fixture(2, 0);
    let (fc, xc) = cosigner_fixture(3, 3);
    let mixed = format!(
        "wsh(sortedmulti(2,[{fa}/48'/1'/0'/2']{xa}/<0;1>/*,[{fb}/48'/1'/0'/2']{xb}/<0;1>/*,[{fc}/48'/1'/3'/2']{xc}/<0;1>/*))");
    let (s, v) = api_post(&base, &tok, "wallets/old/import-multisig", serde_json::json!({"descriptor": mixed})).await;
    assert_eq!(s, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("different BIP48 accounts (0, 3)"), "{v}");
    let rows_after: i64 = state.store_guard().unwrap().conn().query_row("SELECT count(*) FROM wallets", [], |r| r.get(0)).unwrap();
    assert_eq!(rows_after, rows_before, "no refusal wrote a row");

    // The event: the policy's shape only — no key, fingerprint or descriptor.
    let ev = event_details(&state, "wallet.imported_multisig_source");
    assert_eq!(ev, vec!["threshold=2 n=3".to_string(), "threshold=2 n=3".to_string()]);

    let st = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st["source_wallet"], true);
    assert_eq!(st["source_single_sig"], true);
    let ms = st["source_multisig"].as_array().unwrap();
    assert_eq!(ms.len(), 1, "{st}");
    assert_eq!((ms[0]["threshold"].as_u64(), ms[0]["n"].as_u64(), ms[0]["account"].as_u64()), (Some(2), Some(3), Some(0)), "{st}");
}

/// Decision #20: one multisig source is kept per BIP48 account (the vault's one active row
/// per account). A DIFFERENT policy at the same account — Sparrow puts every multisig at
/// account 0 — replaces the stored one, and the answer says so, naming the replaced policy:
/// its coins are no longer migrated, which must never pass without a word. A policy at
/// another account is kept beside it.
#[tokio::test]
async fn a_second_multisig_source_at_the_same_account_is_named_when_it_replaces_the_first() {
    let (base, tok, _state, _dir) = start_offline().await;
    let a = ms_source_text(&[1, 2, 3], 0, "/<0;1>/*");
    let (s, v) = api_post(&base, &tok, "wallets/old/import-multisig", serde_json::json!({"descriptor": a})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["replaced"], 0, "{v}");

    // B: a different 2-of-3, also at account 0.
    let b = ms_source_text(&[4, 5, 6], 0, "/<0;1>/*");
    let (s, v) = api_post(&base, &tok, "wallets/old/import-multisig", serde_json::json!({"descriptor": b})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["replaced"], 1, "{v}");
    let warnings = v["warnings"].as_array().unwrap();
    let note = warnings.iter().filter_map(|w| w.as_str()).find(|w| w.contains("REPLACED")).unwrap_or_else(|| panic!("no replaced note: {v}"));
    assert!(note.contains("2-of-3") && note.contains("account 0"), "{note}");
    for seed in [1u8, 2, 3] {
        let (fp, _) = cosigner_fixture(seed, 0);
        assert!(note.contains(&fp), "the replaced policy's fingerprint {fp} is named: {note}");
    }
    for seed in [4u8, 5, 6] {
        let (fp, _) = cosigner_fixture(seed, 0);
        assert!(!note.contains(&fp), "the new policy is not the one named: {note}");
    }
    let wallets = api_get(&base, &tok, "wallets").await;
    let active_wsh: Vec<&serde_json::Value> = wallets.as_array().unwrap().iter()
        .filter(|w| w["role"] == "old" && w["active"] == true && w["script_type"] == "wsh").collect();
    assert_eq!(active_wsh.len(), 1, "{wallets}");
    let pb = wallet::MultisigPolicy::parse_source_descriptor(&b, Network::Regtest).unwrap();
    assert_eq!(active_wsh[0]["descriptor"], pb.to_descriptor());

    // B again: the same policy re-imported — replaced, no note.
    let (s, v) = api_post(&base, &tok, "wallets/old/import-multisig", serde_json::json!({"descriptor": b})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["replaced"], 1, "{v}");
    assert_eq!(v["warnings"], serde_json::json!([]), "{v}");

    // C at account 1: kept beside B, nothing replaced.
    let c = ms_source_text(&[1, 2, 3], 1, "/<0;1>/*");
    let (s, v) = api_post(&base, &tok, "wallets/old/import-multisig", serde_json::json!({"descriptor": c})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!((v["replaced"].as_u64(), v["warnings"].clone()), (Some(0), serde_json::json!([])), "{v}");
    let st = api_get(&base, &tok, "setup/status").await;
    assert_eq!(st["source_multisig"].as_array().unwrap().len(), 2, "{st}");
}

/// Decision #20 item 6: a key that is a cosigner on both sides is the same-seed case —
/// saved with the warning, in either import order — while the SAME policy on both sides
/// is the same wallet and refused. A single-sig destination whose seed is a source
/// cosigner's is warned too (every cosigner origin of the source is checked).
#[tokio::test]
async fn multisig_source_shares_the_same_seed_warning_with_the_destination() {
    // Source first, then a destination multisig sharing cosigner seed 1.
    let (base, tok, _state, _dir) = start_offline().await;
    let source = ms_source_text(&[1, 2, 3], 0, "/<0;1>/*");
    let (s, v) = api_post(&base, &tok, "wallets/old/import-multisig", serde_json::json!({"descriptor": source})).await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({"descriptor": source})).await;
    assert_eq!(s, 400, "the same policy on both sides: {v}");
    assert!(v["error"].as_str().unwrap().contains("different wallets"), "{v}");
    let dest = ms_source_text(&[1, 7, 9], 0, "/<0;1>/*");
    let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({"descriptor": dest})).await;
    assert_eq!(s, 200, "a shared cosigner is saved: {v}");
    assert!(v["warning"].as_str().unwrap_or("").contains("SAME seed"), "{v}");
    assert!(v["warning"].as_str().unwrap_or("").contains("IDENTICAL cosigner key") && !v["warning"].as_str().unwrap_or("").contains("different account"),
        "an identical key is said as such: {v}");

    // Destination first, then the source multisig sharing that cosigner.
    let (base, tok, state, _dir) = start_offline().await;
    let (s, v) = api_post(&base, &tok, "wallets/new/import-multisig", serde_json::json!({"descriptor": dest})).await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = api_post(&base, &tok, "wallets/old/import-multisig", serde_json::json!({"descriptor": source})).await;
    assert_eq!(s, 200, "{v}");
    let w = v["warnings"].as_array().unwrap();
    assert_eq!(w.len(), 1, "{v}");
    assert!(w[0].as_str().unwrap().contains("SAME seed") && w[0].as_str().unwrap().contains("cosigner of this source multisig"), "{v}");
    assert!(events_of(&state, "wallet.same_fingerprint") >= 1);

    // A single-sig destination of cosigner 3's seed (third in key order): warned.
    let (base, tok, _state, _dir) = start_offline().await;
    let (s, v) = api_post(&base, &tok, "wallets/old/import-multisig", serde_json::json!({"descriptor": source})).await;
    assert_eq!(s, 200, "{v}");
    let (fp3, _) = cosigner_fixture(3, 0);
    let (s, v) = api_post(&base, &tok, "wallets/new/import", serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh", "fingerprint": fp3})).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["warning"].as_str().unwrap_or("").contains("master fingerprint"), "{v}");
}

/// Decision #20 end to end on the fake chain: a single-sig source and a 2-of-3 multisig
/// source (coins on its receive AND change chains) in ONE plan. Each tx's signing route
/// follows its coin; a multisig PSBT carries the witness script, every cosigner's origin,
/// both previous-output forms and the global xpubs; in-app device signing refuses it
/// (409) before any device I/O; a foreign tx's PSBT and a valid signature by a key outside
/// the policy are refused with nothing merged; then the three pasted shapes — a partial
/// (1 of 2, re-paste counted once, the merged PSBT served to the next cosigner, then
/// completed), a partial through submit-batch completed by a coordinator-FINALIZED PSBT,
/// and the final raw transaction — and the single-sig tx signed as today. Every tx pays at
/// least its band's floor at its REAL signed size (the multisig input sized as 2-of-3,
/// not 68 vB). The heartbeat broadcasts, confirms and verifies the plan (a fresh re-scan
/// of both source rows), and the BIP-329 labels name each coin's own source wallet.
#[tokio::test]
async fn a_mixed_plan_signs_multisig_through_the_coordinator_and_single_sig_as_before() {
    use bdk_wallet::bitcoin::psbt::Psbt;
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    let (src_seed, dst_seed) = (live_sign::random_seed(), live_sign::random_seed());
    let (src_tpub, dst_tpub) = (live_sign::account_tpub(src_seed), live_sign::account_tpub(dst_seed));
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": src_tpub, "script_type": "wpkh", "label": "Single"})).await.status(), 200);
    let ms_text = ms_source_text(&[1, 2, 3], 0, "/<0;1>/*");
    let policy = wallet::MultisigPolicy::parse_source_descriptor(&ms_text, Network::Regtest).unwrap();
    let (st, v) = api_post(&base, &tok, "wallets/old/import-multisig", serde_json::json!({"descriptor": ms_text, "label": "Vault"})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(import(&base, &tok, "new", serde_json::json!({"xpub": dst_tpub, "script_type": "wpkh"})).await.status(), 200);

    // Fund: one single-sig coin, two multisig receive coins and one multisig CHANGE coin.
    let ss_addr = wallet::derive_addresses(wallet::ScriptType::Wpkh, &src_tpub, Network::Regtest, &[0], 0, 1).unwrap()[0].clone();
    let funding = [
        (ss_addr.clone(), 300_000u64, 31u8),
        (policy.derive_address(0).unwrap().to_string(), 400_000, 32),
        (policy.derive_address(1).unwrap().to_string(), 350_000, 33),
        (policy.derive_change_address(0).unwrap().to_string(), 320_000, 34),
    ];
    let mut ms_outpoints = std::collections::HashSet::new();
    for (i, (addr, sats, tag)) in funding.iter().enumerate() {
        let (txid, hex) = coinbase_to(addr, *sats, *tag);
        let mut c = chain.lock().unwrap();
        c.add_tx(&hex);
        c.mine(Some(&txid));
        if i > 0 {
            ms_outpoints.insert(format!("{txid}:0"));
        }
    }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 4, "both source rows scanned, the change chain included: {v}");
    let utxos = api_get(&base, &tok, "wallets/old/utxos").await;
    let mut kinds: Vec<&str> = utxos.as_array().unwrap().iter().map(|u| u["script_type"].as_str().unwrap()).collect();
    kinds.sort();
    assert_eq!(kinds, vec!["wpkh", "wsh", "wsh", "wsh"], "{utxos}");

    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["tx_count"], 4, "{v}");
    let detail = api_get(&base, &tok, "plan/detail").await;
    let mut ms_ids = Vec::new();
    let mut ss_id = 0;
    for t in detail["txs"].as_array().unwrap() {
        let id = t["id"].as_i64().unwrap();
        if ms_outpoints.contains(t["inputs"][0]["outpoint"].as_str().unwrap()) {
            assert_eq!((t["signing"].as_str(), &t["signatures"]), (Some("coordinator"), &serde_json::json!({"have": 0, "need": 2})), "queued multisig: {t}");
            ms_ids.push(id);
        } else {
            assert_eq!((t["signing"].as_str(), &t["signatures"]), (Some("device"), &serde_json::Value::Null), "{t}");
            ss_id = id;
        }
    }
    assert_eq!(ms_ids.len(), 3);

    // Build: every tx, the multisig ones through the multisig descriptor.
    let (st, v) = api_post(&base, &tok, "txs/build-all", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["count"], 4, "{v}");
    let txs = api_get(&base, &tok, "txs").await;
    for t in txs.as_array().unwrap() {
        let multisig = ms_ids.contains(&t["id"].as_i64().unwrap());
        assert_eq!(t["state"], "awaiting_signature", "{t}");
        assert_eq!(t["signing"], if multisig { "coordinator" } else { "device" }, "{t}");
        assert_eq!(t["signatures"], if multisig { serde_json::json!({"have": 0, "need": 2}) } else { serde_json::Value::Null }, "{t}");
    }
    let psbt_of = |p: &serde_json::Value| p["psbt"].as_str().unwrap().to_string();
    let mut unsigned = std::collections::HashMap::new();
    for &id in ms_ids.iter().chain([ss_id].iter()) {
        unsigned.insert(id, psbt_of(&api_get(&base, &tok, &format!("txs/{id}/psbt")).await));
    }
    for &id in &ms_ids {
        let p: Psbt = unsigned[&id].parse().unwrap();
        let i0 = &p.inputs[0];
        assert!(i0.witness_script.is_some() && i0.witness_utxo.is_some() && i0.non_witness_utxo.is_some(), "tx {id}");
        assert_eq!(i0.bip32_derivation.len(), 3, "every cosigner's key origin");
        assert_eq!(p.xpub.len(), 3, "the global xpubs (Coldcard)");
        let fps: std::collections::HashSet<String> = p.xpub.values().map(|(f, _)| f.to_string()).collect();
        let want: std::collections::HashSet<String> = [1u8, 2, 3].iter().map(|&b| cosigner_fixture(b, 0).0).collect();
        assert_eq!(fps, want);
    }
    let (y, x, z) = (ms_ids[0], ms_ids[1], ms_ids[2]);
    let unsigned_rows = |id: i64| -> i64 {
        state.store_guard().unwrap().conn().query_row(
            "SELECT count(*) FROM psbts WHERE planned_tx_id=?1 AND kind='unsigned'", [id], |r| r.get(0)).unwrap()
    };

    // In-app device signing refuses a multisig tx, before the device is touched.
    let (st, v) = api_post(&base, &tok, &format!("txs/{y}/sign-trezor"), serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(v["error"], "this transaction spends a multisig coin — sign it in your coordinator (Sparrow) and paste it back");
    assert_eq!(tx_row(&state, y).0, "awaiting_signature");

    // Refusals with nothing merged: another tx's PSBT; a valid signature by a foreign key.
    let (st, v) = api_post(&base, &tok, &format!("txs/{y}/submit-signed"), serde_json::json!({"psbt": ms_sign::sign(&unsigned[&x], 1)})).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("different transaction"), "{v}");
    let (st, v) = api_post(&base, &tok, &format!("txs/{y}/submit-signed"), serde_json::json!({"psbt": ms_sign::sign_foreign(&unsigned[&y])})).await;
    assert_eq!(st, 400, "{v}");
    let (st, v) = api_post(&base, &tok, &format!("txs/{y}/submit-signed"), serde_json::json!({"psbt": unsigned[&y]})).await;
    assert_eq!(st, 400, "the unsigned PSBT pasted back: {v}");
    assert_eq!(unsigned_rows(y), 1, "nothing merged");
    assert_eq!(tx_row(&state, y).0, "awaiting_signature");

    // Y — one cosigner at a time: 1 of 2, the merged PSBT served, then 2 of 2.
    let a = ms_sign::sign(&unsigned[&y], 1);
    let (st, v) = api_post(&base, &tok, &format!("txs/{y}/submit-signed"), serde_json::json!({"psbt": a})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v, serde_json::json!({"id": y, "state": "awaiting_signature", "signatures": {"have": 1, "need": 2}}));
    let row = api_get(&base, &tok, "txs").await.as_array().unwrap().iter().find(|t| t["id"] == y).unwrap().clone();
    assert_eq!((row["state"].as_str(), &row["signatures"]), (Some("awaiting_signature"), &serde_json::json!({"have": 1, "need": 2})));
    let merged = psbt_of(&api_get(&base, &tok, &format!("txs/{y}/psbt")).await);
    let mp: Psbt = merged.parse().unwrap();
    assert_eq!(mp.unsigned_tx, unsigned[&y].parse::<Psbt>().unwrap().unsigned_tx, "the same transaction");
    assert_eq!(mp.inputs[0].partial_sigs.len(), 1, "the merged partial goes to the next cosigner");
    assert_eq!(event_details(&state, "tx.partially_signed"), vec![format!("id={y} have=1 need=2")]);
    let (st, v) = api_post(&base, &tok, &format!("txs/{y}/submit-signed"), serde_json::json!({"psbt": a})).await;
    assert_eq!((st, &v["signatures"]), (200, &serde_json::json!({"have": 1, "need": 2})), "a re-paste counts once: {v}");
    assert_eq!(event_details(&state, "tx.partially_signed").len(), 1, "and logs nothing new");
    assert_eq!(unsigned_rows(y), 2);
    let (st, v) = api_post(&base, &tok, &format!("txs/{y}/submit-signed"), serde_json::json!({"psbt": ms_sign::sign(&merged, 2)})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!((v["state"].as_str(), &v["signatures"]), (Some("signed"), &serde_json::json!({"have": 2, "need": 2})), "{v}");
    let y_txid = unsigned[&y].parse::<Psbt>().unwrap().unsigned_tx.compute_txid().to_string();
    assert_eq!(v["expected_txid"], y_txid);
    assert_eq!(tx_row(&state, y).1.as_deref(), Some(y_txid.as_str()));

    // A cosigner's line for a tx that is NOT waiting for signatures (queued again) is
    // refused with what to do — never "already signed", which made the page drop the line
    // and the signature with it (review 2026-11-01).
    let set_state = |id: i64, st: &str| {
        state.store_guard().unwrap().conn().execute("UPDATE planned_txs SET state = ?1 WHERE id = ?2", rusqlite::params![st, id]).unwrap();
    };
    set_state(x, "queued");
    let (st, v) = api_post(&base, &tok, "txs/submit-batch", serde_json::json!({"items": [{"result": ms_sign::sign(&unsigned[&x], 2)}]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!((v["results"][0]["ok"].as_bool(), v["results"][0]["already"].as_bool()), (Some(false), None), "{v}");
    assert!(v["results"][0]["error"].as_str().unwrap_or("").contains("build it first"), "{v}");
    set_state(x, "awaiting_signature");

    // X — a partial through submit-batch, completed by a coordinator-finalized PSBT.
    let (st, v) = api_post(&base, &tok, "txs/submit-batch", serde_json::json!({"items": [{"result": ms_sign::sign(&unsigned[&x], 2)}]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!((v["signed"].as_u64(), v["partially_signed"].as_u64()), (Some(0), Some(1)), "{v}");
    assert_eq!((v["results"][0]["ok"].as_bool(), v["results"][0]["id"].as_i64(), &v["results"][0]["signatures"]),
        (Some(true), Some(x), &serde_json::json!({"have": 1, "need": 2})), "{v}");
    let merged = psbt_of(&api_get(&base, &tok, &format!("txs/{x}/psbt")).await);
    let finalized = ms_sign::finalize(&ms_sign::sign(&merged, 3));
    let (st, v) = api_post(&base, &tok, &format!("txs/{x}/submit-signed"), serde_json::json!({"psbt": finalized})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!((v["state"].as_str(), &v["signatures"]), (Some("signed"), &serde_json::json!({"have": 2, "need": 2})), "{v}");

    // Z — the final raw transaction (cosigners 2 and 3), exported after finalizing.
    let raw = ms_sign::extract_hex(&ms_sign::finalize(&ms_sign::sign(&ms_sign::sign(&unsigned[&z], 2), 3)));
    let (st, v) = api_post(&base, &tok, &format!("txs/{z}/submit-signed"), serde_json::json!({"psbt": raw})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!((v["state"].as_str(), &v["signatures"]), (Some("signed"), &serde_json::json!({"have": 2, "need": 2})), "{v}");

    // The single-sig tx: signed as today, and its answer is today's.
    let (st, v) = api_post(&base, &tok, &format!("txs/{ss_id}/submit-signed"), serde_json::json!({"psbt": live_sign::sign(&unsigned[&ss_id], src_seed)})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["state"], "signed");
    assert!(v.get("signatures").is_none(), "{v}");

    let txs = api_get(&base, &tok, "txs").await;
    for t in txs.as_array().unwrap() {
        assert_eq!(t["state"], "signed", "{t}");
        let multisig = ms_ids.contains(&t["id"].as_i64().unwrap());
        assert_eq!(t["signatures"], if multisig { serde_json::json!({"have": 2, "need": 2}) } else { serde_json::Value::Null }, "{t}");
    }

    // The fee: every tx pays at least its rate (the band's midpoint, plan.rs) at its REAL
    // signed size — a 2-of-3 input sized as P2WPKH (68 vB vs ~105) would always pay under.
    let detail = api_get(&base, &tok, "plan/detail").await;
    for t in detail["txs"].as_array().unwrap() {
        let id = t["id"].as_i64().unwrap();
        let hex: String = state.store_guard().unwrap().conn().query_row(
            "SELECT psbt_base64 FROM psbts WHERE planned_tx_id=?1 AND kind='signed'", [id], |r| r.get(0)).unwrap();
        let signed: bdk_wallet::bitcoin::Transaction = bdk_wallet::bitcoin::consensus::encode::deserialize_hex(&hex).unwrap();
        let fee = t["fee_sats"].as_u64().unwrap() as f64;
        let rate = (t["fee_band_sat_per_vb"][0].as_f64().unwrap() + t["fee_band_sat_per_vb"][1].as_f64().unwrap()) / 2.0;
        let vsize = signed.vsize() as f64;
        assert!(fee + 1.0 >= rate * vsize, "tx {id}: {fee} sats < {rate} sat/vB × {vsize} vB");
        if ms_ids.contains(&id) {
            assert!(vsize > 11.0 + 68.0 + 31.0 * t["outputs"].as_array().unwrap().len() as f64, "a 2-of-3 spend is heavier than single-sig: {vsize}");
        }
    }

    // Broadcast, confirm, verify — the heartbeat over both source rows.
    started_and_due(&state, None);
    // One send per beat (the pace floor), each beat re-scanning both source rows: about a
    // minute for four txs in a debug build; the budget is generous for a loaded machine.
    server::scheduler::spawn(state.clone(), std::time::Duration::from_secs(1));
    for _ in 0..720 {
        {
            let mut c = chain.lock().unwrap();
            let pending: Vec<String> = c.sent.iter().filter(|t| c.height_of(t).is_none()).cloned().collect();
            for t in pending {
                c.mine(Some(&t));
            }
        }
        if events_of(&state, "plan.completed") == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    if events_of(&state, "plan.completed") != 1 {
        let s = state.store_guard().unwrap();
        let mut stmt = s.conn().prepare("SELECT kind, detail FROM events ORDER BY id DESC LIMIT 20").unwrap();
        let ev: Vec<(String, Option<String>)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(|r| r.unwrap()).collect();
        let mut stmt = s.conn().prepare("SELECT id, state, txid FROM planned_txs").unwrap();
        let rows: Vec<(i64, String, Option<String>)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(|r| r.unwrap()).collect();
        panic!("not completed: rows {rows:?} sent {:?} events {ev:#?}", chain.lock().unwrap().sent);
    }
    let txs = api_get(&base, &tok, "txs").await;
    for t in txs.as_array().unwrap() {
        assert_eq!(t["state"], "confirmed", "{t}");
        let multisig = ms_ids.contains(&t["id"].as_i64().unwrap());
        assert_eq!(t["signing"], if multisig { "coordinator" } else { "device" }, "after confirmation: {t}");
    }

    // D114 labels: each coin named after its own source wallet row.
    let r = client().get(format!("{base}/api/plan/labels")).header("x-longship-token", &tok).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let body = r.text().await.unwrap();
    let txid_of = |id: i64| tx_row(&state, id).1.unwrap();
    for line in body.lines() {
        let e: serde_json::Value = serde_json::from_str(line).unwrap();
        if e["type"] != "tx" {
            continue;
        }
        let label = e["label"].as_str().unwrap();
        if e["ref"] == txid_of(ss_id) {
            assert!(label.starts_with("Single · "), "{label}");
        } else {
            assert!(ms_ids.iter().any(|&id| e["ref"] == txid_of(id)), "{line}");
            assert!(label.starts_with("Vault · "), "{label}");
        }
    }
}

// ---------- key-exposure 05 (ADR 0001): coins on one address move together ----------

/// A confirmed coin of source wallet 1 on `address`.
fn seed_coin_on(state: &Arc<AppState>, outpoint: &str, address: &str, sats: i64) {
    seed_utxo(state, outpoint, sats);
    state.store_guard().unwrap().conn()
        .execute("UPDATE utxos SET address = ?2 WHERE outpoint = ?1", [outpoint, address]).unwrap();
}

/// The coins of each send of the current plan, sorted, as `/plan/detail` lists them.
async fn planned_sends(base: &str, tok: &str) -> Vec<Vec<String>> {
    let d = api_get(base, tok, "plan/detail").await;
    let mut sends: Vec<Vec<String>> = d["txs"].as_array().unwrap().iter().map(|t| {
        let mut ops: Vec<String> = t["inputs"].as_array().unwrap().iter().map(|i| i["outpoint"].as_str().unwrap().to_string()).collect();
        ops.sort();
        ops
    }).collect();
    sends.sort();
    sends
}

/// Three coins on one address and one on another are two sends: in the estimate at every
/// pace, in the plan it leads to, and after a Redraw.
#[tokio::test]
async fn the_estimate_and_the_plan_count_address_groups_not_coins() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    for (op, address, sats) in [("aa:0", "bcrt1qshared", 40_000), ("bb:0", "bcrt1qshared", 40_000), ("cc:0", "bcrt1qshared", 40_000), ("dd:0", "bcrt1qother", 30_000)] {
        seed_coin_on(&state, op, address, sats);
    }
    let preview = |body: serde_json::Value| { let (base, tok) = (base.clone(), tok.clone()); async move {
        let (st, v) = api_post(&base, &tok, "plan/preview", body).await;
        assert_eq!(st, 200, "{v}");
        v
    }};
    let all = preview(serde_json::json!({"dials": "all"})).await;
    // One coin of each address: two sends without any sharing, so the same usual length.
    let two = preview(serde_json::json!({"dials": "all", "selected_outpoints": ["aa:0", "dd:0"]})).await;
    assert_eq!((all["utxo_count"].as_u64(), all["total_input_sats"].as_u64()), (Some(4), Some(150_000)), "{all}");
    for (d, t) in all["dials"].as_array().unwrap().iter().zip(two["dials"].as_array().unwrap()) {
        assert_eq!(d["tx_count"], 2, "{d}");
        assert_eq!((d["total_input_sats"].as_u64(), d["smallest_send_sats"].as_u64()), (Some(150_000), Some(30_000)), "{d}");
        assert_eq!(d["completion_range_secs"], t["completion_range_secs"], "{d}");
        // 40 000 sats cannot give two outputs of 50 000; the 120 000 on the shared address can.
        assert_eq!((&d["outputs_per_tx_range"], &t["outputs_per_tx_range"]), (&serde_json::json!([1, 2]), &serde_json::json!([1, 1])), "{d}");
        // Four inputs and two or three outputs at 5 sat/vB, and up to a quarter more or less.
        let fee = d["total_fee_sats"].as_u64().unwrap();
        assert!((1_300..=4_500).contains(&fee), "{d}");
    }

    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 4})).await;
    assert_eq!((st, v["tx_count"].as_u64(), v["total_input_sats"].as_u64()), (200, Some(2), Some(150_000)), "{v}");
    let want = vec![vec!["aa:0".to_string(), "bb:0".into(), "cc:0".into()], vec!["dd:0".into()]];
    assert_eq!(planned_sends(&base, &tok).await, want);
    assert_eq!(count_rows(&state, "utxos WHERE spent_in_plan = 1"), 4, "every coin of a group is claimed");
    assert!(v["skipped_coins"]["not_selected"].is_null(), "nothing was left on a planned address: {v}");

    let (st, v) = api_post(&base, &tok, "plan/regenerate", serde_json::json!({})).await;
    assert_eq!((st, v["tx_count"].as_u64()), (200, Some(2)), "{v}");
    assert_eq!(planned_sends(&base, &tok).await, want);
}

/// Coins left behind are named, and those that sit on an address the plan spends from are
/// named again as such: their address will show its key. At 5 sat/vB an input costs 340
/// sats, more than a fifth of 1 600. The estimate says the same, and so does the plan after
/// a restart.
#[tokio::test]
async fn the_plan_notes_say_which_coins_left_behind_share_an_address_with_the_plan() {
    let electrum = format!("tcp://127.0.0.1:{}", spawn_fake_electrum(Default::default()));
    let (base, tok, state, dir) = start_with_electrum(&electrum).await;
    import_both_wallets(&base, &tok).await;
    seed_coin_on(&state, "aa:0", "bcrt1qshared", 500_000);
    seed_coin_on(&state, "ab:0", "bcrt1qshared", 1_600);
    seed_coin_on(&state, "ac:0", "bcrt1qshared", 300_000);
    seed_coin_on(&state, "ba:0", "bcrt1qdusty", 1_600);
    seed_coin_on(&state, "ca:0", "bcrt1qpending", 200_000);
    state.store_guard().unwrap().conn().execute("UPDATE utxos SET confirmations = 0 WHERE outpoint IN ('ac:0', 'ca:0')", []).unwrap();
    let want = serde_json::json!({
        "count": 4, "sats": 503_200,
        "uneconomical": {"count": 2, "sats": 3_200, "outpoints": ["ab:0", "ba:0"], "on_planned_address": ["ab:0"]},
        "unconfirmed": {"count": 2, "sats": 500_000, "outpoints": ["ac:0", "ca:0"], "on_planned_address": ["ac:0"]},
    });
    let (st, pv) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dial": 2})).await;
    assert_eq!((st, &pv["dials"][0]["skipped_coins"]), (200, &want), "{pv}");
    let v: serde_json::Value = generate(&base, &tok).await.json().await.unwrap();
    assert_eq!(v["skipped_coins"], want, "{v}");
    assert_eq!(planned_sends(&base, &tok).await, vec![vec!["aa:0".to_string()]]);

    state.lock();
    let (base, tok, _state) = serve_vault(dir.path(), &electrum).await;
    assert_eq!(api_get(&base, &tok, "plan").await["skipped_coins"], want);
}

/// A selection that splits an address is planned as given: no coin is added, and the notes
/// name the coins that stay on an address this plan spends from.
#[tokio::test]
async fn a_partial_selection_of_one_address_is_planned_as_given_with_a_note() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    for (op, address, sats) in [("aa:0", "bcrt1qshared", 500_000), ("bb:0", "bcrt1qshared", 400_000), ("cc:0", "bcrt1qshared", 300_000), ("dd:0", "bcrt1qother", 200_000)] {
        seed_coin_on(&state, op, address, sats);
    }
    let body = serde_json::json!({"dial": 3, "selected_outpoints": ["aa:0", "bb:0"]});
    let stays = serde_json::json!({
        "count": 0, "sats": 0,
        "uneconomical": {"count": 0, "sats": 0, "outpoints": []},
        "unconfirmed": {"count": 0, "sats": 0, "outpoints": []},
        "not_selected": {"count": 1, "sats": 300_000, "outpoints": ["cc:0"]},
    });
    let (st, pv) = api_post(&base, &tok, "plan/preview", body.clone()).await;
    assert_eq!((st, &pv["dials"][0]["skipped_coins"], pv["dials"][0]["tx_count"].as_u64()), (200, &stays, Some(1)), "{pv}");
    let (st, v) = api_post(&base, &tok, "plan/generate", body).await;
    assert_eq!((st, &v["skipped_coins"]), (200, &stays), "{v}");
    let want = vec![vec!["aa:0".to_string(), "bb:0".into()]];
    assert_eq!(planned_sends(&base, &tok).await, want);
    assert_eq!(count_rows(&state, "utxos WHERE spent_in_plan = 1"), 2, "no coin was added");
    assert_eq!(count_rows(&state, "events WHERE kind = 'plan.address_split' AND detail LIKE '%cc:0%'"), 1);

    // A Redraw moves the same coins and says the same.
    let (st, v) = api_post(&base, &tok, "plan/regenerate", serde_json::json!({})).await;
    assert_eq!((st, &v["skipped_coins"]), (200, &stays), "{v}");
    assert_eq!(planned_sends(&base, &tok).await, want);
    assert_eq!(api_get(&base, &tok, "plan").await["skipped_coins"], stays);
}

/// A plan stored by an older version, with one address's coins in separate sends: opening
/// the vault again leaves it exactly as it was, started or not. Before Start the plan's
/// details say so, for the page to suggest a Redraw, and a Redraw then groups the coins.
#[tokio::test]
async fn a_stored_plan_that_sends_one_addresss_coins_apart_is_left_as_it_is() {
    for started in [false, true] {
        let (base, tok, state, dir) = start_offline().await;
        import_both_wallets(&base, &tok).await;
        seed_utxo(&state, "aa:0", 500_000);
        seed_utxo(&state, "bb:0", 400_000);
        assert_eq!(generate(&base, &tok).await.status(), 200);
        {
            // By SQL: no code plans one address's coins apart any more.
            let s = state.store_guard().unwrap();
            s.conn().execute("UPDATE utxos SET address = 'bcrt1qshared'", []).unwrap();
            if started {
                s.conn().execute("UPDATE plans SET started_at = created_at", []).unwrap();
            }
        }
        let stored = |state: &Arc<AppState>| -> Vec<(i64, String, i64, i64)> {
            let s = state.store_guard().unwrap();
            let mut q = s.conn().prepare("SELECT id, spec, not_before, not_after FROM planned_txs ORDER BY id").unwrap();
            let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().collect::<Result<_, _>>().unwrap();
            rows
        };
        let before = stored(&state);
        assert_eq!(before.len(), 2);
        state.lock();
        let (base, tok, state) = serve_vault(dir.path(), "tcp://127.0.0.1:1").await;
        assert_eq!(planned_sends(&base, &tok).await, vec![vec!["aa:0".to_string()], vec!["bb:0".into()]], "started: {started}");
        assert_eq!(stored(&state), before, "started: {started}");
        assert_eq!(api_get(&base, &tok, "plan/detail").await["address_apart"], !started, "started: {started}");
        let (st, v) = api_post(&base, &tok, "plan/regenerate", serde_json::json!({})).await;
        if started {
            assert_eq!(st, 409, "{v}");
            assert_eq!(stored(&state), before);
        } else {
            assert_eq!((st, v["tx_count"].as_u64()), (200, Some(1)), "{v}");
            assert_eq!(planned_sends(&base, &tok).await, vec![vec!["aa:0".to_string(), "bb:0".into()]]);
            assert_eq!(api_get(&base, &tok, "plan/detail").await["address_apart"], false);
        }
    }
}

// ---------- key-exposure 07: send key-visible coins first ----------

/// What the last scan found of a coin's key: `Some(true)` Key visible, `None` Not known.
fn seed_coin_exposed(state: &Arc<AppState>, outpoint: &str, key_visible: Option<bool>) {
    seed_coin_on(state, outpoint, &format!("bcrt1q{}", outpoint.replace(':', "x")), 1_000_000 + i64::from(outpoint.as_bytes()[0]) * 7_919);
    state.store_guard().unwrap().conn()
        .execute("UPDATE utxos SET key_visible = ?2 WHERE outpoint = ?1", rusqlite::params![outpoint, key_visible]).unwrap();
}

/// Two coins with a visible key, one not known, four hidden.
fn seed_seven_coins(state: &Arc<AppState>) {
    for (op, key) in [("aa:0", Some(true)), ("bb:0", Some(true)), ("cc:0", None),
        ("dd:0", Some(false)), ("ee:0", Some(false)), ("ff:0", Some(false)), ("gg:0", Some(false))] {
        seed_coin_exposed(state, op, key);
    }
}

/// `(coin, key exposure)` of every send of the current plan, in the order they leave.
async fn exposure_in_time_order(base: &str, tok: &str) -> Vec<(String, Option<String>)> {
    let d = api_get(base, tok, "plan/detail").await;
    let mut txs = d["txs"].as_array().unwrap().clone();
    txs.sort_by_key(|t| t["not_before"].as_i64().unwrap());
    txs.iter().map(|t| {
        assert!(t.get("key_exposure").is_some(), "every send answers it, null for an older plan: {t}");
        (t["inputs"][0]["outpoint"].as_str().unwrap().to_string(), t["key_exposure"].as_str().map(str::to_string))
    }).collect()
}

/// Stories 23, 28 and 31: the estimate, the plan, a restart and a Redraw agree on the switch,
/// and with it on the visible and not known coins leave first.
#[tokio::test]
async fn the_switch_sends_key_visible_coins_first_and_stays_with_the_plan() {
    let (base, tok, state, dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_seven_coins(&state);
    let (st, pv) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dial": 3, "key_visible_first": true})).await;
    assert_eq!((st, &pv["key_visible_first"], pv["dials"][0]["tx_count"].as_u64()), (200, &serde_json::json!(true), Some(7)), "{pv}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 3, "key_visible_first": true})).await;
    assert_eq!((st, &v["key_visible_first"]), (200, &serde_json::json!(true)), "{v}");

    let first = [("aa:0", "visible"), ("bb:0", "visible"), ("cc:0", "not_known")].map(|(c, e)| (c.to_string(), Some(e.to_string())));
    let check = |mut sends: Vec<(String, Option<String>)>, when: &str| {
        assert_eq!(sends.len(), 7, "{when}");
        sends[..3].sort();
        assert_eq!(sends[..3], first, "{when}");
        assert!(sends[3..].iter().all(|s| s.1.as_deref() == Some("hidden")), "{when}: {sends:?}");
    };
    check(exposure_in_time_order(&base, &tok).await, "made");
    assert_eq!(count_rows(&state, "events WHERE kind = 'plan.generated' AND detail LIKE '% key_visible_first=true %'"), 1);

    state.lock();
    let (base, tok, state) = serve_vault(dir.path(), "tcp://127.0.0.1:1").await;
    for path in ["plan", "plan/detail"] {
        assert_eq!(api_get(&base, &tok, path).await["key_visible_first"], true, "{path} after a restart");
    }
    check(exposure_in_time_order(&base, &tok).await, "after a restart");

    // Seven sends come out in this order by chance once in 35: five Redraws do not.
    for n in 0..5 {
        let (st, v) = api_post(&base, &tok, "plan/regenerate", serde_json::json!({})).await;
        assert_eq!((st, &v["key_visible_first"]), (200, &serde_json::json!(true)), "{v}");
        assert_eq!(api_get(&base, &tok, "plan").await["key_visible_first"], true);
        check(exposure_in_time_order(&base, &tok).await, &format!("redraw {n}"));
    }
    drop(state);
}

/// Story 24: off unless asked for. The sends say what they hold all the same, and over 40
/// plans the hidden coins are not always last.
#[tokio::test]
async fn without_the_switch_the_order_is_a_full_shuffle_and_every_send_still_says_what_it_held() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_seven_coins(&state);
    let (st, pv) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dial": 3})).await;
    assert_eq!((st, &pv["key_visible_first"]), (200, &serde_json::json!(false)), "{pv}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 3})).await;
    assert_eq!((st, &v["key_visible_first"]), (200, &serde_json::json!(false)), "{v}");
    let mut leaders = std::collections::HashSet::new();
    for _ in 0..40 {
        let mut sends = exposure_in_time_order(&base, &tok).await;
        leaders.insert(sends[0].1.clone().unwrap());
        sends.sort();
        assert_eq!(sends.iter().map(|s| s.1.as_deref().unwrap()).collect::<Vec<_>>(),
            ["visible", "visible", "not_known", "hidden", "hidden", "hidden", "hidden"]);
        assert_eq!(api_post(&base, &tok, "plan/regenerate", serde_json::json!({})).await.1["key_visible_first"], false);
    }
    assert!(leaders.contains("hidden"), "{leaders:?}");
}

/// Make the current plan one from before a send recorded what it holds. By SQL: no code
/// writes such a plan any more.
fn forget_key_exposure(state: &Arc<AppState>) {
    state.store_guard().unwrap().conn().execute("UPDATE planned_txs SET key_exposure = NULL", []).unwrap();
}

/// A plan from before the switch opens, reads as switched off, and says of no send what it
/// held.
#[tokio::test]
async fn a_plan_from_before_the_switch_has_no_record() {
    let (base, tok, state, dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_coin_exposed(&state, "aa:0", Some(true));
    assert_eq!(generate(&base, &tok).await.status(), 200);
    forget_key_exposure(&state);
    state.lock();
    let (base, tok, _state) = serve_vault(dir.path(), "tcp://127.0.0.1:1").await;
    assert_eq!(exposure_in_time_order(&base, &tok).await, [("aa:0".to_string(), None)]);
    assert_eq!(api_get(&base, &tok, "plan").await["key_visible_first"], false);
}

/// Story 29 and 30 (key-exposure 08): after Change pace and after the older reschedule the
/// visible and not known coins still leave first, and each send gets the window the card showed
/// for it. With the switch off both are a full shuffle and say so.
#[tokio::test]
async fn a_new_schedule_keeps_key_visible_coins_first_when_the_switch_is_on() {
    for on in [true, false] {
        let (base, tok, state, _dir) = start_offline().await;
        import_both_wallets(&base, &tok).await;
        seed_seven_coins(&state);
        let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 9, "key_visible_first": on})).await;
        assert_eq!(st, 200, "{v}");
        {
            // Signed and started through the engine: no device in this test.
            let s = state.store_guard().unwrap();
            let eng = engine::Engine::new(&s);
            let plan_id: i64 = s.conn().query_row("SELECT id FROM plans", [], |r| r.get(0)).unwrap();
            for id in eng.txs_in_state(plan_id, engine::TxState::Queued).unwrap() {
                eng.begin_build(id).unwrap();
                eng.record_psbt_built(id, "cHNidP8unsigned").unwrap();
                let ident = eng.tx_identity(id).unwrap();
                eng.record_signed(id, "0200beef", &format!("{id:064x}"), &ident, 1_700_000_000).unwrap();
            }
            let now = server::scheduler::now_unix_for_tests();
            eng.start_plan_anchored(plan_id, now, now).unwrap();
        }
        let want = if on { "key_visible_first" } else { "shuffled" };
        let mut hidden_led = false;
        // By chance the first three come out right once in 35.
        for dial in [6u8, 7, 6, 7, 6, 7, 6, 7] {
            let p = api_get(&base, &tok, &format!("plan/pace?dial={dial}")).await;
            assert_eq!(p["order"], want, "{p}");
            let (st, v) = api_post(&base, &tok, "plan/pace", serde_json::json!({"dial": dial, "card": p["card"], "draw_id": p["draw"]["id"]})).await;
            assert_eq!(st, 200, "{v}");
            let txs = api_get(&base, &tok, "plan/detail").await["txs"].as_array().unwrap().clone();
            let shown = p["draw"]["sends"].as_array().unwrap();
            assert_eq!(shown.len(), 7);
            for w in shown {
                let t = txs.iter().find(|t| t["id"] == w["id"]).unwrap_or_else(|| panic!("no send named: {w}"));
                assert_eq!((&t["not_before"], &t["not_after"]), (&w["opens_at"], &w["closes_at"]), "the send got the window shown for it");
            }
            for action in ["pace", "reschedule"] {
                if action == "reschedule" {
                    let (st, v) = api_post(&base, &tok, "plan/reschedule", serde_json::json!({"start_offset_secs": 9000})).await;
                    assert_eq!((st, &v["order"]), (200, &serde_json::json!(want)), "{v}");
                }
                let sends = exposure_in_time_order(&base, &tok).await;
                let hidden_early = sends[..3].iter().any(|s| s.1.as_deref() == Some("hidden"));
                assert!(!(on && hidden_early), "{action} at pace {dial}: {sends:?}");
                hidden_led |= hidden_early;
            }
        }
        assert_eq!(hidden_led, !on, "off is a full shuffle");
        let s = state.store_guard().unwrap();
        let mut q = s.conn().prepare("SELECT kind || ': ' || detail FROM events WHERE kind IN ('plan.repaced', 'plan.rescheduled')").unwrap();
        let lines: Vec<String> = q.query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
        assert_eq!(lines.len(), 16);
        for line in lines {
            assert!(line.contains(&format!(" order={want} ")), "{line}");
        }
    }
}

// ---------- key-exposure 09: when key-visible coins leave, and what moved ----------

/// Story 26: the estimate at every pace and the saved plan say when the last Key visible coin
/// usually leaves: the same number for the same coins, pace and switch, sooner with the switch
/// on, and none without such a coin or in a plan from before the record.
#[tokio::test]
async fn the_estimate_and_the_saved_plan_say_when_the_last_key_visible_coin_leaves() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_seven_coins(&state);
    let last = |body: serde_json::Value| { let (base, tok) = (base.clone(), tok.clone()); async move {
        let (st, v) = api_post(&base, &tok, "plan/preview", body).await;
        assert_eq!(st, 200, "{v}");
        v["dials"].as_array().unwrap().iter().map(|d| {
            assert!(d.get("last_key_visible_secs").is_some(), "answered at every pace, null when there is none: {d}");
            d["last_key_visible_secs"].as_u64()
        }).collect::<Vec<_>>()
    }};
    let off = last(serde_json::json!({"dials": "all"})).await;
    assert_eq!(off, last(serde_json::json!({"dials": "all"})).await, "it stays put");
    assert!(off.len() == 10 && off.windows(2).all(|p| p[0].unwrap() < p[1].unwrap()), "it moves with the pace: {off:?}");
    let on = last(serde_json::json!({"dials": "all", "key_visible_first": true})).await;
    assert!(on.iter().zip(&off).all(|(on, off)| on.unwrap() < off.unwrap()), "{on:?} {off:?}");
    // One key-visible coin instead of two: another selection, another answer.
    let one = last(serde_json::json!({"dial": 3, "selected_outpoints": ["aa:0", "dd:0", "ee:0"]})).await;
    assert!(one[0].unwrap() < off[2].unwrap(), "{one:?} {off:?}");
    for none in [serde_json::json!(["dd:0", "ee:0"]), serde_json::json!(["cc:0", "dd:0"])] {
        assert_eq!(last(serde_json::json!({"dial": 3, "selected_outpoints": none})).await, [None], "hidden or not known only");
    }

    for (switch, want) in [(false, off[2]), (true, on[2])] {
        let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 3, "key_visible_first": switch})).await;
        assert_eq!(st, 200, "{v}");
        let saved = || async { api_get(&base, &tok, "plan/detail").await["pace_spread"]["last_key_visible_secs"].as_u64() };
        assert_eq!(saved().await, want, "switch {switch}");
        assert_eq!(api_post(&base, &tok, "plan/regenerate", serde_json::json!({})).await.0, 200);
        assert_eq!(saved().await, want, "switch {switch}, after a Redraw");
        forget_key_exposure(&state);
        assert_eq!(saved().await, None, "a plan from before the record");
        assert_eq!(api_post(&base, &tok, "plan/reset", serde_json::json!({})).await.0, 200);
    }
}

/// 675 P2PKH coins (148 vB each) on one address are too big for one transaction the network relays: two
/// sends next to each other, which is no reason to suggest a Redraw.
#[tokio::test]
async fn an_address_with_very_many_coins_is_planned_as_neighbouring_sends() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    // By SQL, in one statement: one write per coin takes seconds.
    state.store_guard().unwrap().conn().execute(
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 674)
         INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
         SELECT printf('%064x:0', i), 1, 'mshared', 'pkh', 100000, 10 FROM n", []).unwrap();
    for i in 0..4 {
        seed_utxo(&state, &format!("a{i}:0"), 1_000_000);
    }
    let (st, v) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dial": 4})).await;
    assert_eq!((st, v["dials"][0]["tx_count"].as_u64()), (200, Some(6)), "{v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 4})).await;
    assert_eq!((st, v["tx_count"].as_u64(), v["skipped_coins"]["count"].as_u64()), (200, Some(6), Some(0)), "{v}");
    let d = api_get(&base, &tok, "plan/detail").await;
    assert_eq!(d["address_apart"], false);
    let held: Vec<usize> = d["txs"].as_array().unwrap().iter().map(|t| t["inputs"].as_array().unwrap().len()).collect();
    let first = held.iter().position(|&n| n > 1).unwrap();
    assert_eq!(held[first..first + 2], [338, 337], "{held:?}");
}

// ---------- key-exposure 04 (ADR 0001): a send that holds several coins of one address ----------

/// Which source an address group's three coins belong to.
#[derive(Clone, Copy, PartialEq)]
enum GroupSource {
    SingleSig,
    Multisig,
}

/// A vault whose one planned send holds three coins of ONE address (500 000, 300 000 and
/// 200 000 sats), built and waiting for a signature.
struct GroupSend {
    base: String,
    tok: String,
    state: Arc<AppState>,
    chain: SharedChain,
    /// The planned transaction.
    id: i64,
    /// Its three coins, in the plan's order.
    coins: Vec<String>,
    /// The PSBT the server built.
    unsigned: String,
    seed: [u8; 32],
    electrum_url: String,
    dir: tempfile::TempDir,
}

/// The plan is started and the window of send `id`, or of every send, is open: the clock is the
/// only thing faked. By SQL: through the interface a window opens only when its time comes.
fn started_and_due(state: &Arc<AppState>, id: Option<i64>) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let s = state.store_guard().unwrap();
    s.conn().execute("UPDATE plans SET started_at = created_at", []).unwrap();
    s.conn().execute("UPDATE planned_txs SET not_before = ?1, not_after = ?2 WHERE id = COALESCE(?3, id)",
        rusqlite::params![now - 10, now + 3600, id]).unwrap();
}

/// The source wallet an address group belongs to, imported; its first address.
async fn import_group_source(base: &str, tok: &str, source: GroupSource, seed: [u8; 32]) -> String {
    match source {
        GroupSource::SingleSig => {
            let tpub = live_sign::account_tpub(seed);
            assert_eq!(import(base, tok, "old", serde_json::json!({"xpub": tpub, "script_type": "wpkh", "label": "Old"})).await.status(), 200);
            wallet::derive_addresses(wallet::ScriptType::Wpkh, &tpub, Network::Regtest, &[0], 0, 1).unwrap()[0].clone()
        }
        GroupSource::Multisig => {
            let text = ms_source_text(&[1, 2, 3], 0, "/<0;1>/*");
            let (st, v) = api_post(base, tok, "wallets/old/import-multisig", serde_json::json!({"descriptor": text, "label": "Old"})).await;
            assert_eq!(st, 200, "{v}");
            wallet::MultisigPolicy::parse_source_descriptor(&text, Network::Regtest).unwrap().derive_address(0).unwrap().to_string()
        }
    }
}

/// The planner puts the three coins in one send by itself. Only the amounts and the fee are
/// stored by the test, so that the expected values below can be literals.
async fn group_send(source: GroupSource) -> GroupSend {
    let chain = shared(FakeChain::new());
    let electrum_url = format!("tcp://127.0.0.1:{}", spawn_fake_chain(chain.clone()));
    let (base, tok, state, dir) = start_with_electrum(&electrum_url).await;
    let seed = [0x51; 32];
    let address = import_group_source(&base, &tok, source, seed).await;
    let dst = live_sign::account_tpub([0x52; 32]);
    assert_eq!(import(&base, &tok, "new", serde_json::json!({"xpub": dst, "script_type": "wpkh"})).await.status(), 200);
    let mut coins = Vec::new();
    for (sats, tag) in [(500_000u64, 61u8), (300_000, 62), (200_000, 63)] {
        let (txid, hex) = coinbase_to(&address, sats, tag);
        let mut c = chain.lock().unwrap();
        c.add_tx(&hex);
        c.mine(Some(&txid));
        coins.push(format!("{txid}:0"));
    }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!((st, v["utxos"].as_u64()), (200, Some(3)), "{v}");
    // Drawn again until the plan splits the coins over two new addresses or more.
    let (id, mut spec) = {
        let mut drawn = None;
        for _ in 0..60 {
            let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
            assert_eq!((st, v["tx_count"].as_u64()), (200, Some(1)), "{v}");
            let id = plan_ids(&state)[0];
            let s = state.store_guard().unwrap();
            let spec: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id = ?1", [id], |r| r.get(0)).unwrap();
            let spec: serde_json::Value = serde_json::from_str(&spec).unwrap();
            assert_eq!(spec["inputs"], serde_json::json!(coins));
            if spec["outputs"].as_array().unwrap().len() >= 2 {
                drawn = Some((id, spec));
                break;
            }
            drop(s);
            let (st, v) = api_post(&base, &tok, "plan/reset", serde_json::json!({})).await;
            assert_eq!(st, 200, "{v}");
        }
        drawn.expect("60 draws gave no send with two outputs")
    };
    {
        // 1 000 000 sats in, 3 000 of them the fee, over two addresses the plan drew.
        let to = |i: usize| spec["outputs"][i]["to_address"].clone();
        spec["outputs"] = serde_json::json!([
            {"amount_sats": 600_000, "to_address": to(0)},
            {"amount_sats": 397_000, "to_address": to(1)},
        ]);
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET spec = ?1 WHERE id = ?2", rusqlite::params![spec.to_string(), id]).unwrap();
    }
    let (st, v) = api_post(&base, &tok, &format!("txs/{id}/build"), serde_json::json!({})).await;
    assert_eq!((st, v["state"].as_str()), (200, Some("awaiting_signature")), "{v}");
    let unsigned = api_get(&base, &tok, &format!("txs/{id}/psbt")).await["psbt"].as_str().unwrap().to_string();
    GroupSend { base, tok, state, chain, id, coins, unsigned, seed, electrum_url, dir }
}

impl GroupSend {
    async fn post(&self, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
        api_post(&self.base, &self.tok, path, body).await
    }
    async fn submit(&self, result: &str) -> (u16, serde_json::Value) {
        self.post(&format!("txs/{}/submit-signed", self.id), serde_json::json!({"psbt": result})).await
    }
    /// The one line of `POST /txs/submit-batch` for `result`.
    async fn submit_in_batch(&self, result: &str) -> serde_json::Value {
        let (st, v) = self.post("txs/submit-batch", serde_json::json!({"items": [{"result": result}]})).await;
        assert_eq!(st, 200, "{v}");
        v["results"][0].clone()
    }
    /// The send as `/plan/detail` reports it.
    async fn detail(&self) -> serde_json::Value {
        api_get(&self.base, &self.tok, "plan/detail").await["txs"][0].clone()
    }
    /// The completion proof the page shows.
    async fn proof(&self) -> serde_json::Value {
        api_get(&self.base, &self.tok, "setup/status").await["plan"]["verification"].clone()
    }
    async fn tick(&self) -> serde_json::Value {
        let (st, v) = self.post("engine/tick", serde_json::json!({})).await;
        assert_eq!(st, 200, "{v}");
        v
    }
    /// The complete signed transaction.
    fn signed(&self, source: GroupSource) -> bdk_wallet::bitcoin::Transaction {
        let hex = match source {
            GroupSource::SingleSig => live_sign::sign(&self.unsigned, self.seed),
            GroupSource::Multisig => ms_sign::extract_hex(&ms_sign::finalize(&ms_sign::sign(&ms_sign::sign(&self.unsigned, 1), 3))),
        };
        bdk_wallet::bitcoin::consensus::encode::deserialize_hex(&hex).unwrap()
    }
    /// Signed, due and sent by one beat. Returns its txid.
    async fn sent(&self, source: GroupSource) -> String {
        let tx = self.signed(source);
        let (st, v) = self.submit(&tx_hex(&tx)).await;
        assert_eq!((st, v["state"].as_str()), (200, Some("signed")), "{v}");
        started_and_due(&self.state, None);
        let v = self.tick().await;
        let txid = tx.compute_txid().to_string();
        assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
        txid
    }
    fn state_of(&self) -> String {
        tx_row(&self.state, self.id).0
    }
    fn coins_listed(&self) -> Vec<String> {
        coin_rows(&self.state).into_iter().map(|(o, _)| o).collect()
    }
}

fn tx_hex(tx: &bdk_wallet::bitcoin::Transaction) -> String {
    bdk_wallet::bitcoin::consensus::encode::serialize_hex(tx)
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

/// A transaction that is not the plan's, spending `coin` to an address outside both wallets.
fn spent_elsewhere(coin: &str) -> (String, String) {
    make_raw_tx(&[(coin.split(':').next().unwrap(), 0)],
        &[("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_string(), 150_000)])
}

/// The whole life of a send that holds three coins: built, signed, recorded, sent once,
/// confirmed, every coin gone from the list, the completion proven, and its new coins named
/// after all three old ones.
async fn a_group_send_goes_from_build_to_completion(source: GroupSource) {
    let g = group_send(source).await;
    let psbt: bdk_wallet::bitcoin::psbt::Psbt = g.unsigned.parse().unwrap();
    assert_eq!(sorted(psbt.unsigned_tx.input.iter().map(|i| i.previous_output.to_string()).collect()), sorted(g.coins.clone()));
    let t = g.detail().await;
    assert_eq!((t["input_sats"].as_u64(), t["fee_sats"].as_u64()), (Some(1_000_000), Some(3_000)), "{t}");
    let shown: Vec<(String, u64)> = t["inputs"].as_array().unwrap().iter()
        .map(|i| (i["outpoint"].as_str().unwrap().to_string(), i["amount_sats"].as_u64().unwrap())).collect();
    assert_eq!(shown, vec![(g.coins[0].clone(), 500_000), (g.coins[1].clone(), 300_000), (g.coins[2].clone(), 200_000)]);

    let txid = g.sent(source).await;
    assert_eq!(g.state_of(), "broadcasting");
    assert_eq!(sorted(g.coins_listed()), sorted(g.coins.clone()), "claimed until it confirms");
    g.chain.lock().unwrap().mine(Some(&txid));
    g.tick().await;
    assert_eq!(g.state_of(), "confirmed");
    assert_eq!(g.coins_listed(), Vec::<String>::new(), "all three coins left the list");
    assert_eq!(g.chain.lock().unwrap().sent, vec![txid.clone()], "sent once");
    let proof = g.proof().await;
    assert_eq!((proof["status"].as_str(), proof["source_residual_sats"].as_u64()), (Some("verified"), Some(0)), "{proof}");
    assert!(proof["key_visible"].is_null(), "no coin of this plan had a visible key (key-exposure 09): {proof}");

    let r = client().get(format!("{}/api/plan/labels", g.base)).header("x-longship-token", &g.tok).send().await.unwrap();
    let body = r.text().await.unwrap();
    let label: serde_json::Value = body.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|e| e["type"] == "tx").unwrap();
    let names: Vec<String> = g.coins.iter().map(|c| format!("{}:0", &c[..8])).collect();
    assert_eq!(label["label"], format!("Old · {} + {} + {} · 0.01000000 BTC → 2 parts", names[0], names[1], names[2]));
}

#[tokio::test]
async fn a_single_sig_send_with_three_coins_goes_from_build_to_completion() {
    a_group_send_goes_from_build_to_completion(GroupSource::SingleSig).await;
}

#[tokio::test]
async fn a_multisig_send_with_three_coins_goes_from_build_to_completion() {
    a_group_send_goes_from_build_to_completion(GroupSource::Multisig).await;
}

/// A signed result that is not exactly the built transaction with every coin signed is
/// refused on both paste routes, and nothing is recorded: a coin missing, added or swapped;
/// a signature missing or invalid on any of the three inputs.
async fn a_group_send_refuses_every_result_that_is_not_the_built_one(source: GroupSource) {
    use bdk_wallet::bitcoin::OutPoint;
    let g = group_send(source).await;
    let good = g.signed(source);
    let mut bad = Vec::new();
    let foreign: OutPoint = format!("{}:0", "ee".repeat(32)).parse().unwrap();
    for i in 0..3 {
        let mut missing_coin = good.clone();
        missing_coin.input.remove(i);
        bad.push((format!("input {i} left out"), missing_coin));
        let mut swapped = good.clone();
        swapped.input[i].previous_output = foreign;
        bad.push((format!("input {i} swapped"), swapped));
        let mut unsigned = good.clone();
        unsigned.input[i].witness = Default::default();
        bad.push((format!("input {i} unsigned"), unsigned));
        // A real signature by the right key, made for another input.
        let mut invalid = good.clone();
        invalid.input[i].witness = good.input[(i + 1) % 3].witness.clone();
        bad.push((format!("input {i} with an invalid signature"), invalid));
    }
    let mut added = good.clone();
    added.input.push(good.input[0].clone());
    added.input[3].previous_output = foreign;
    bad.push(("a coin added".into(), added));

    for (what, tx) in &bad {
        let (st, v) = g.submit(&tx_hex(tx)).await;
        assert_eq!(st, 400, "{what}: {v}");
        let line = g.submit_in_batch(&tx_hex(tx)).await;
        assert_eq!(line["ok"], false, "{what}: {line}");
        assert_eq!(tx_row(&g.state, g.id), ("awaiting_signature".into(), None, 0), "{what}: nothing recorded");
    }
    // The same invalid signature inside a PSBT the signer finalized.
    let mut psbt: bdk_wallet::bitcoin::psbt::Psbt = g.unsigned.parse().unwrap();
    for (i, input) in psbt.inputs.iter_mut().enumerate() {
        input.final_script_witness = Some(good.input[if i == 2 { 0 } else { i }].witness.clone());
    }
    let (st, v) = g.submit(&psbt.to_string()).await;
    assert_eq!(st, 400, "{v}");
    let line = g.submit_in_batch(&psbt.to_string()).await;
    assert_eq!(line["ok"], false, "{line}");
    assert_eq!(g.state_of(), "awaiting_signature");

    let line = g.submit_in_batch(&tx_hex(&good)).await;
    assert_eq!(line["ok"], true, "the good one is taken: {line}");
    assert_eq!(g.state_of(), "signed");
}

#[tokio::test]
async fn a_single_sig_send_with_three_coins_refuses_every_other_result() {
    a_group_send_refuses_every_result_that_is_not_the_built_one(GroupSource::SingleSig).await;
}

#[tokio::test]
async fn a_multisig_send_with_three_coins_refuses_every_other_result() {
    a_group_send_refuses_every_result_that_is_not_the_built_one(GroupSource::Multisig).await;
}

/// A send of `coins` coins of one address, built and waiting for a signature. One transaction
/// paid the address that many times, and a PSBT carries the whole of it beside every coin.
struct LargeSend {
    base: String,
    tok: String,
    id: i64,
    unsigned: String,
    seed: [u8; 32],
    _dir: tempfile::TempDir,
}

async fn large_send(source: GroupSource, coins: usize) -> LargeSend {
    use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
    let chain = shared(FakeChain::new());
    let (base, tok, state, dir) = start_with_electrum(&format!("tcp://127.0.0.1:{}", spawn_fake_chain(chain.clone()))).await;
    let seed = [0x53; 32];
    let address = import_group_source(&base, &tok, source, seed).await;
    assert_eq!(import(&base, &tok, "new", serde_json::json!({"xpub": live_sign::account_tpub([0x54; 32]), "script_type": "wpkh"})).await.status(), 200);
    {
        let (_, hex) = coinbase_to(&address, 100_000, 0);
        let mut tx: bdk_wallet::bitcoin::Transaction = bdk_wallet::bitcoin::consensus::encode::deserialize_hex(&hex).unwrap();
        tx.output = vec![tx.output[0].clone(); coins];
        let mut c = chain.lock().unwrap();
        let txid = c.add_tx(&serialize_hex(&tx));
        c.mine(Some(&txid));
    }
    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!((st, v["utxos"].as_u64()), (200, Some(coins as u64)), "{v}");
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!((st, v["tx_count"].as_u64()), (200, Some(1)), "{v}");
    let id = plan_ids(&state)[0];
    let (st, v) = api_post(&base, &tok, &format!("txs/{id}/build"), serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    LargeSend { base, tok, id, unsigned: v["psbt"].as_str().unwrap().to_string(), seed, _dir: dir }
}

/// What the two routes that take a signed result are sent for a large send is far over the
/// 2 MB the other routes stop at: its signed PSBT holds one funding transaction per coin.
#[tokio::test]
async fn a_signed_result_of_a_large_send_is_taken_by_both_routes() {
    let two_mb = 2 * 1024 * 1024;
    let g = large_send(GroupSource::SingleSig, 230).await;
    let signed = live_sign::sign_psbt(&g.unsigned, g.seed);
    assert!(signed.len() > two_mb, "{}", signed.len());
    let (st, v) = api_post(&g.base, &g.tok, &format!("txs/{}/submit-signed", g.id), serde_json::json!({"psbt": signed})).await;
    assert_eq!((st, v["state"].as_str()), (200, Some("signed")), "{v}");

    // A multisig send: one cosigner by each route.
    let g = large_send(GroupSource::Multisig, 230).await;
    let one = ms_sign::sign(&g.unsigned, 1);
    assert!(one.len() > two_mb, "{}", one.len());
    let (st, v) = api_post(&g.base, &g.tok, &format!("txs/{}/submit-signed", g.id), serde_json::json!({"psbt": one})).await;
    assert_eq!((st, &v["signatures"]), (200, &serde_json::json!({"have": 1, "need": 2})), "{v}");
    let two = ms_sign::sign(&g.unsigned, 3);
    let (st, v) = api_post(&g.base, &g.tok, "txs/submit-batch", serde_json::json!({"items": [{"result": two}]})).await;
    assert_eq!((st, v["signed"].as_u64()), (200, Some(1)), "{v}");

    // No other route takes that much.
    let other = client().post(format!("{}/api/plan/generate", g.base)).header("x-longship-token", &g.tok)
        .json(&serde_json::json!({"dial": 2, "note": two})).send().await.unwrap();
    assert_eq!(other.status(), 413);
}

/// A cosigner's paste that signs only some of the coins is kept, though the count (the
/// smallest over the coins) does not move; the rest can follow in another paste.
#[tokio::test]
async fn a_multisig_paste_that_signs_only_some_of_the_coins_is_kept() {
    use bdk_wallet::bitcoin::psbt::Psbt;
    let g = group_send(GroupSource::Multisig).await;
    let whole: Psbt = ms_sign::sign(&g.unsigned, 1).parse().unwrap();
    let mut some = whole.clone();
    some.inputs[2].partial_sigs.clear();
    let mut rest = whole;
    rest.inputs[0].partial_sigs.clear();
    rest.inputs[1].partial_sigs.clear();

    let (st, v) = g.submit(&some.to_string()).await;
    assert_eq!((st, &v["signatures"]), (200, &serde_json::json!({"have": 0, "need": 2})), "{v}");
    let (st, v) = g.submit(&rest.to_string()).await;
    assert_eq!((st, &v["signatures"]), (200, &serde_json::json!({"have": 1, "need": 2})), "the first paste was kept: {v}");
    let (st, v) = g.submit(&ms_sign::sign(&g.unsigned, 2)).await;
    assert_eq!((st, v["state"].as_str()), (200, Some("signed")), "{v}");
}

/// The Prepare readout names a send's first coin and says how many more it holds.
#[tokio::test]
async fn the_prepare_readout_says_how_many_coins_a_send_holds() {
    let g = group_send(GroupSource::SingleSig).await;
    g.state.store_guard().unwrap().conn().execute("UPDATE planned_txs SET state = 'queued'", []).unwrap();
    let (st, v) = g.post("txs/build-all", serde_json::json!({})).await;
    assert_eq!((st, v["count"].as_u64()), (200, Some(1)), "{v}");
    let item = &v["batch"]["items"][0];
    assert_eq!((item["coin"].as_str(), item["inputs"].as_u64()), (Some(format!("{}:0 + 2 more", &g.coins[0][..8]).as_str()), Some(3)), "{item}");
}

/// The coins of one send belong to one source wallet. A stored send whose third coin is
/// another wallet's, or a replaced wallet's, is refused before anything is scanned, and
/// stays queued.
#[tokio::test]
async fn a_send_whose_coins_belong_to_different_wallets_is_not_built() {
    let g = group_send(GroupSource::SingleSig).await;
    let (st, v) = g.post("wallets/old/import-multisig", serde_json::json!({"descriptor": ms_source_text(&[1, 2, 3], 0, "/<0;1>/*")})).await;
    assert_eq!(st, 200, "{v}");
    let other = v["wallet_id"].as_i64().unwrap();
    let own = |wallet: i64| {
        let s = g.state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state = 'queued'", []).unwrap();
        s.conn().execute("UPDATE utxos SET wallet_id = ?1 WHERE outpoint = ?2", rusqlite::params![wallet, g.coins[2]]).unwrap();
    };
    own(other);
    let asked = g.chain.lock().unwrap().history_calls;
    let (st, v) = g.post(&format!("txs/{}/build", g.id), serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("belong to different source wallets"), "{v}");
    assert_eq!((g.state_of().as_str(), g.chain.lock().unwrap().history_calls), ("queued", asked));

    g.state.store_guard().unwrap().conn().execute("UPDATE wallets SET active = 0 WHERE id = ?1", [other]).unwrap();
    let (st, v) = g.post(&format!("txs/{}/build", g.id), serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("has since been replaced"), "{v}");
}

/// Conflicted when only the second or only the third coin was spent elsewhere, by a
/// transaction that is mined or one that is not — the rules of a one-coin send.
#[tokio::test]
async fn a_send_is_conflicted_when_any_one_of_its_coins_was_spent_elsewhere() {
    for (which, mined) in [(1, false), (2, true), (2, false)] {
        let g = group_send(GroupSource::SingleSig).await;
        let ours = g.sent(GroupSource::SingleSig).await;
        let (foreign, foreign_hex) = spent_elsewhere(&g.coins[which]);
        {
            // The competitor displaced ours from the server's mempool.
            let mut c = g.chain.lock().unwrap();
            c.mempool.remove(&ours);
            c.txs.remove(&ours);
            c.add_tx(&foreign_hex);
            if mined {
                c.mine(Some(&foreign));
            }
        }
        g.tick().await;
        assert_eq!(g.state_of(), "conflicted", "coin {which}, mined {mined}");
        let ev = event_details(&g.state, "tx.conflicted");
        assert!(ev.len() == 1 && ev[0].contains(&foreign), "{ev:?}");
        assert!(g.coins_listed().contains(&g.coins[0]), "its other coins stay claimed");
    }
}

/// Two coins of one send can have different competitors. Once the one on the THIRD coin is
/// mined ours is dead, also while the first coin's competitor is still unconfirmed. The
/// release then removes the coin that competitor spent, and gives the others back.
async fn a_dead_group_send_gives_back_the_coins_nobody_spent(release: &str) {
    let g = group_send(GroupSource::SingleSig).await;
    let ours = g.sent(GroupSource::SingleSig).await;
    let (first, first_hex) = spent_elsewhere(&g.coins[0]);
    let (third, third_hex) = spent_elsewhere(&g.coins[2]);
    {
        let mut c = g.chain.lock().unwrap();
        c.mempool.remove(&ours);
        c.txs.remove(&ours);
        c.add_tx(&first_hex);
    }
    g.tick().await;
    assert_eq!(g.state_of(), "conflicted");
    assert_eq!(events_of(&g.state, "tx.conflict_lost"), 0, "only an unconfirmed competitor so far");
    {
        let mut c = g.chain.lock().unwrap();
        c.add_tx(&third_hex);
        c.mine(Some(&third));
    }
    g.tick().await;
    let lost = event_details(&g.state, "tx.conflict_lost");
    assert!(lost.len() == 1 && lost[0].contains(&third) && !lost[0].contains(&first), "{lost:?}");

    // The unconfirmed competitor of coin 1 goes away: coins 1 and 2 are unspent.
    {
        let mut c = g.chain.lock().unwrap();
        c.mempool.remove(&first);
        c.txs.remove(&first);
    }
    // The server will not give the address's history: no proof, so nothing is released.
    let ack = serde_json::json!({"acknowledge_dead_conflicts": true});
    let script = electrum_scripthash(api_get(&g.base, &g.tok, "wallets/old/utxos").await[0]["address"].as_str().unwrap());
    g.chain.lock().unwrap().poison_scripthashes.insert(script);
    let (st, v) = g.post(release, ack.clone()).await;
    assert!(st == 409 && v["error"].as_str().unwrap().contains("script history failed"), "{st} {v}");
    assert_eq!((g.state_of().as_str(), g.coins_listed().len()), ("conflicted", 3));
    { let mut c = g.chain.lock().unwrap(); c.poison_scripthashes.clear(); c.requests.clear(); }

    let (st, v) = g.post(release, ack).await;
    assert_eq!((st, v["released"][0]["foreign_txid"].as_str()), (200, Some(third.as_str())), "{v}");
    let histories = g.chain.lock().unwrap().requests.iter().filter(|m| *m == "blockchain.scripthash.get_history").count();
    assert_eq!(histories, 1, "three coins of one address: its history is asked for once");
    let free: Vec<(String, bool)> = api_get(&g.base, &g.tok, "wallets/old/utxos").await.as_array().unwrap().iter()
        .map(|u| (u["outpoint"].as_str().unwrap().to_string(), u["planned"].as_bool().unwrap())).collect();
    assert_eq!(free, vec![(g.coins[0].clone(), false), (g.coins[1].clone(), false)],
        "largest first: the two unspent coins can be planned again, the spent one is gone");
}

#[tokio::test]
async fn a_reset_over_a_dead_group_send_gives_back_the_coins_nobody_spent() {
    a_dead_group_send_gives_back_the_coins_nobody_spent("plan/reset").await;
}

#[tokio::test]
async fn completing_over_a_dead_group_send_gives_back_the_coins_nobody_spent() {
    a_dead_group_send_gives_back_the_coins_nobody_spent("plan/complete").await;
}

/// A crash at each stage: while building, between the send and its record, and between the
/// confirmation and the removal of its coins. Each time the vault is opened again by a new
/// server; the send goes on, is sent once, and all three coins leave the list.
#[tokio::test]
async fn a_send_with_three_coins_resumes_after_a_crash_at_any_stage_and_is_sent_once() {
    let mut g = group_send(GroupSource::SingleSig).await;
    async fn restart(g: &mut GroupSend) {
        let (base, tok, state) = serve_vault(g.dir.path(), &g.electrum_url).await;
        (g.base, g.tok, g.state) = (base, tok, state);
    }
    // While building.
    g.state.store_guard().unwrap().conn().execute("UPDATE planned_txs SET state = 'building'", []).unwrap();
    { let s = g.state.store_guard().unwrap(); server_engine(&s).recover_stuck_building().unwrap(); }
    restart(&mut g).await;
    assert_eq!(g.state_of(), "queued");
    let (st, v) = g.post(&format!("txs/{}/build", g.id), serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    g.unsigned = v["psbt"].as_str().unwrap().to_string();

    // Between the send and its record: signed, leased, and the network has it.
    let txid = g.sent(GroupSource::SingleSig).await;
    {
        let s = g.state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state = 'signed'", []).unwrap();
        let e = server_engine(&s);
        let ident = e.tx_identity(g.id).unwrap();
        assert!(e.acquire_broadcast_lease(g.id, &ident, &s.vault_uuid().unwrap(), &txid).unwrap());
        s.conn().execute("UPDATE broadcast_leases SET created_at = strftime('%s','now') - 700", []).unwrap();
    }
    restart(&mut g).await;
    g.tick().await;
    assert_eq!(tx_row(&g.state, g.id), ("broadcasting".into(), Some(txid.clone()), 0), "recorded from the network");

    // Between the confirmation and the removal of its coins: two of the three rows are back.
    let rows: Vec<(String, i64)> = coin_rows(&g.state);
    assert_eq!(rows.len(), 3);
    g.chain.lock().unwrap().mine(Some(&txid));
    let saved: Vec<(String, i64, String, String, i64)> = {
        let s = g.state.store_guard().unwrap();
        let mut stmt = s.conn().prepare("SELECT outpoint, wallet_id, address, script_type, amount_sats FROM utxos").unwrap();
        let v = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).unwrap().map(|r| r.unwrap()).collect();
        v
    };
    g.tick().await;
    assert_eq!(g.state_of(), "confirmed");
    {
        let s = g.state.store_guard().unwrap();
        for (o, w, a, t, v) in &saved[1..] {
            s.conn().execute("INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations, spent_in_plan)
                              VALUES (?1, ?2, ?3, ?4, ?5, 5, 1)", rusqlite::params![o, w, a, t, v]).unwrap();
        }
        s.conn().execute("UPDATE plans SET status = 'approved', verification = NULL, verified_at = NULL", []).unwrap();
    }
    restart(&mut g).await;
    g.tick().await;
    assert_eq!(g.coins_listed(), Vec::<String>::new(), "the rest of its coins left the list");
    assert_eq!(g.proof().await["status"], "verified");
    assert_eq!(g.chain.lock().unwrap().sent, vec![txid], "never sent twice");
}

// ---------- key-exposure 09: what a finished plan moved off visible keys ----------

/// How the move of [`finished_move`] differs from a plain one.
#[derive(Clone, Copy, PartialEq)]
enum Finish {
    Verified,
    ToTaproot,
    /// The plan is one an older version made: no send says what it held.
    NoRecord,
    /// The other key-visible coin is planned too, and its send fails: archived as partial.
    OneSendFailed,
}

struct FinishedMove {
    dir: tempfile::TempDir,
    electrum_url: String,
    /// The plan's completion record, as the page reads it.
    record: serde_json::Value,
    /// The coins that stayed in the old wallet, by what was done with them.
    dust: String,
    unconfirmed: String,
    other: String,
    late: String,
}

/// A real scan, plan, signing and completion. Addresses 0 and 2 were spent from before. The
/// plan moves 500 000 sats from address 0 (Key visible) and 300 000 from address 1 (Key
/// hidden). In the old wallet stay: 300 sats on address 0, too small for its fee; 60 000 on
/// address 1, unconfirmed when the plan was made; 200 000 on address 2 and 250 000 on address
/// 3 (Key hidden), not selected; and 40 000 that reach address 0 after the plan was made.
async fn finished_move(finish: Finish) -> FinishedMove {
    let chain = shared(FakeChain::new());
    let electrum_url = format!("tcp://127.0.0.1:{}", spawn_fake_chain(chain.clone()));
    let (base, tok, state, dir) = start_with_electrum(&electrum_url).await;
    let (seed, tpub) = ([0x61; 32], live_sign::account_tpub([0x61; 32]));
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": tpub, "script_type": "wpkh"})).await.status(), 200);
    let to = if finish == Finish::ToTaproot { "tr" } else { "wpkh" };
    let new = import(&base, &tok, "new", serde_json::json!({"xpub": live_sign::account_tpub([0x62; 32]), "script_type": to})).await;
    assert_eq!(new.status(), 200);
    let at = wallet::derive_addresses(wallet::ScriptType::Wpkh, &tpub, Network::Regtest, &[0], 0, 4).unwrap();
    let fund = |address: usize, sats: u64, tag: u8| {
        let (txid, hex) = coinbase_to(&at[address], sats, tag);
        let mut c = chain.lock().unwrap();
        c.add_tx(&hex);
        c.mine(Some(&txid));
        format!("{txid}:0")
    };
    for (address, tag) in [(0, 71), (2, 72)] {
        let (txid, hex) = spent_elsewhere(&fund(address, 160_000, tag));
        let mut c = chain.lock().unwrap();
        c.add_tx(&hex);
        c.mine(Some(&txid));
    }
    let (visible, hidden) = (fund(0, 500_000, 73), fund(1, 300_000, 74));
    let dust = fund(0, 300, 75);
    let unconfirmed = {
        // Someone's payment, not mined (a coinbase cannot be unconfirmed).
        let (payer, payer_hex) = coinbase_to("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080", 61_000, 80);
        let (txid, hex) = make_raw_tx(&[(&payer, 0)], &[(at[1].clone(), 60_000)]);
        let mut c = chain.lock().unwrap();
        c.add_tx(&payer_hex);
        c.mine(Some(&payer));
        c.add_tx(&hex);
        format!("{txid}:0")
    };
    let (other, _unselected) = (fund(2, 200_000, 77), fund(3, 250_000, 78));
    assert_eq!(api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await.0, 200);
    let mut selected = vec![&visible, &hidden, &dust, &unconfirmed];
    if finish == Finish::OneSendFailed {
        selected.push(&other);
    }
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 2, "selected_outpoints": selected})).await;
    assert_eq!((st, v["tx_count"].as_u64()), (200, Some(selected.len() as u64 - 2)), "{v}");
    let late = fund(0, 40_000, 79);

    for id in plan_ids(&state) {
        let coin = api_get(&base, &tok, "plan/detail").await["txs"].as_array().unwrap().iter()
            .find(|t| t["id"] == id).unwrap()["inputs"][0]["outpoint"].as_str().unwrap().to_string();
        if coin == other {
            // By SQL: a send fails through the engine only after days of refused attempts.
            state.store_guard().unwrap().conn().execute("UPDATE planned_txs SET state = 'failed' WHERE id = ?1", [id]).unwrap();
            continue;
        }
        let (st, v) = api_post(&base, &tok, &format!("txs/{id}/build"), serde_json::json!({})).await;
        assert_eq!(st, 200, "{v}");
        let signed = live_sign::sign(v["psbt"].as_str().unwrap(), seed);
        let (st, v) = api_post(&base, &tok, &format!("txs/{id}/submit-signed"), serde_json::json!({"psbt": signed})).await;
        assert_eq!((st, v["state"].as_str()), (200, Some("signed")), "{v}");
        started_and_due(&state, Some(id));
        if finish == Finish::NoRecord {
            forget_key_exposure(&state);
        }
        let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
        assert_eq!((st, v["broadcasted"].as_array().unwrap().len()), (200, 1), "{v}");
        chain.lock().unwrap().mine(v["broadcasted"][0].as_str());
        assert_eq!(api_post(&base, &tok, "engine/tick", serde_json::json!({})).await.0, 200);
    }
    if finish == Finish::OneSendFailed {
        let (st, v) = api_post(&base, &tok, "plan/complete", serde_json::json!({})).await;
        assert_eq!(st, 200, "{v}");
    }
    let plan = api_get(&base, &tok, "setup/status").await["plan"].clone();
    assert_eq!(plan["status"], "completed", "{plan}");
    let left: Vec<String> = coin_rows(&state).into_iter().map(|(o, _)| o).collect();
    assert!(!left.contains(&visible) && !left.contains(&hidden), "the moved coins' rows are gone: {left:?}");
    state.lock();
    FinishedMove { dir, electrum_url, record: plan["verification"].clone(), dust, unconfirmed, other, late }
}

/// Stories 41 and 43: what left visible keys, and every key-visible coin still there with why.
/// Address 1's key is visible too by now: the plan spent from it.
#[tokio::test]
async fn a_finished_plan_says_what_moved_off_visible_keys_and_which_coins_remain() {
    let m = finished_move(Finish::Verified).await;
    assert_eq!(m.record["status"], "verified", "{}", m.record);
    let want = serde_json::json!({
        "moved_sats": 500_000,
        "destination_taproot": false,
        "remaining": [
            {"outpoint": m.other, "amount_sats": 200_000, "reason": "not_in_plan"},
            {"outpoint": m.unconfirmed, "amount_sats": 60_000, "reason": "unconfirmed"},
            {"outpoint": m.late, "amount_sats": 40_000, "reason": "not_in_plan"},
            {"outpoint": m.dust, "amount_sats": 300, "reason": "uneconomical"},
        ],
    });
    assert_eq!(m.record["key_visible"], want);
    let (base, tok, _state) = serve_vault(m.dir.path(), &m.electrum_url).await;
    assert_eq!(api_get(&base, &tok, "setup/status").await["plan"]["verification"]["key_visible"], want, "after a restart");
}

#[tokio::test]
async fn a_finished_plan_to_taproot_says_so() {
    let m = finished_move(Finish::ToTaproot).await;
    assert_eq!((&m.record["key_visible"]["destination_taproot"], &m.record["key_visible"]["moved_sats"]),
        (&serde_json::json!(true), &serde_json::json!(500_000)), "{}", m.record);
}

#[tokio::test]
async fn a_finished_plan_from_before_the_record_claims_nothing_about_visible_keys() {
    let m = finished_move(Finish::NoRecord).await;
    assert_eq!(m.record["status"], "verified", "{}", m.record);
    assert!(m.record["key_visible"].is_null(), "{}", m.record);
}

#[tokio::test]
async fn a_plan_archived_as_partial_counts_only_the_sends_that_confirmed() {
    let m = finished_move(Finish::OneSendFailed).await;
    assert_eq!(m.record["status"], "archived", "{}", m.record);
    assert_eq!(m.record["key_visible"]["moved_sats"], 500_000, "{}", m.record);
    assert_eq!(m.record["key_visible"]["remaining"][0], serde_json::json!({"outpoint": m.other, "amount_sats": 200_000, "reason": "not_sent"}), "{}", m.record);
}

// ---------- D122: background sending — Lock locks the screen while a plan sends ----------

/// A vault with a STARTED plan whose first transaction is signed and waiting for its
/// window — what the scheduler sends on its own — and the scheduler armed.
async fn sending_vault_rig(name: &str) -> (String, String, Arc<AppState>, std::path::PathBuf, tempfile::TempDir) {
    let (base, tok, state, vdir, dir) = start_vault_rig(name).await;
    state.set_scheduler_interval(std::time::Duration::from_secs(60));
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let id: i64 = {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT id FROM planned_txs ORDER BY seq LIMIT 1", [], |r| r.get(0)).unwrap()
    };
    seed_signed_with_real_tx(&state, id, &"22".repeat(32));
    state.store_guard().unwrap().conn()
        .execute("UPDATE plans SET started_at = strftime('%s','now')", []).unwrap();
    (base, tok, state, vdir, dir)
}

const BG_PW: &str = "correct horse battery staple fjord 9!";

async fn get_status(base: &str, tok: &str, path: &str) -> u16 {
    client().get(format!("{base}/api/{path}")).header("x-longship-token", tok)
        .send().await.unwrap().status().as_u16()
}

/// D122 decision 1: Lock with a plan sending keeps the vault open in the server behind a
/// locked screen. Every vault route is refused (423) while the vault list, the health
/// probe and the lifecycle routes answer; the list marks the vault; its password opens it
/// again on the same live store (a wrong one is the usual 401).
#[tokio::test]
async fn lock_with_a_sending_plan_locks_only_the_screen() {
    let (base, tok, state, _vdir, _dir) = sending_vault_rig("bg").await;
    let (st, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["screen_locked"], true, "{v}");
    assert!(state.is_unlocked() && state.is_screen_locked(), "the store stays installed");

    let s = api_get(&base, &tok, "vault/status").await;
    assert_eq!(s["unlocked"], false, "{s}");
    assert_eq!(s["screen_locked"], true, "{s}");
    assert_eq!(s["migration"], "sending_background", "{s}");
    assert!(s["vault_path"].is_null(), "no path while locked: {s}");
    let list = api_get(&base, &tok, "vault/list").await;
    let row = list["vaults"].as_array().unwrap().iter().find(|r| r["name"] == "bg").unwrap().clone();
    assert_eq!(row["sending_in_background"], true, "{list}");
    assert!(row.get("progress").is_none() && row.get("next_send").is_none(), "decision 4: no progress or times");

    // The gate: vault data waits for the password.
    for path in ["plan", "txs", "setup/status", "events", "wallets", "plan/journey", "engine/status"] {
        assert_eq!(get_status(&base, &tok, path).await, 423, "{path}");
    }
    let (st, _) = api_post(&base, &tok, "engine/resume", serde_json::json!({})).await;
    assert_eq!(st, 423);
    let (st, _) = api_post(&base, &tok, "engine/pause", serde_json::json!({})).await;
    assert_eq!(st, 423, "pausing goes through the vault list's pause-and-close");
    // ...while the health probe still answers (it is not a vault route).
    assert_ne!(get_status(&base, &tok, "chain/status?probe=false").await, 423);

    // A wrong password: the usual ambiguous 401, still locked.
    let (st, _) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "bg", "password": "nope"})).await;
    assert_eq!(st, 401);
    assert!(state.is_screen_locked());
    // The right one: shown again — same store, nothing re-installed.
    let generation = state.generation();
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "bg", "password": BG_PW})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["was_sending_in_background"], true, "{v}");
    assert_eq!(state.generation(), generation, "a screen unlock never looks like a vault change");
    assert_eq!(api_get(&base, &tok, "vault/status").await["unlocked"], true);
    assert_eq!(get_status(&base, &tok, "plan").await, 200);
    let s = state.store_guard().unwrap();
    for kind in ["vault.screen_locked", "vault.screen_unlocked"] {
        let n: i64 = s.conn().query_row("SELECT count(*) FROM events WHERE kind=?1", [kind], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "{kind}");
    }
    let closed: i64 = s.conn().query_row("SELECT count(*) FROM events WHERE kind='vault.locked'", [], |r| r.get(0)).unwrap();
    assert_eq!(closed, 0, "the vault never closed");
}

/// D122 decision 1, the other half: with nothing the scheduler can send on its own — no
/// started plan, a paused plan, or the scheduler off — Lock closes the vault as before.
#[tokio::test]
async fn lock_with_nothing_sending_closes_the_vault() {
    // No plan at all.
    let (base, tok, state, _vdir, _dir) = start_vault_rig("idle").await;
    state.set_scheduler_interval(std::time::Duration::from_secs(60));
    let (_, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(v["screen_locked"], false, "{v}");
    assert!(!state.is_unlocked());

    // A sending plan, but paused.
    let (base, tok, state, _vdir, _dir) = sending_vault_rig("paused").await;
    assert_eq!(api_post(&base, &tok, "engine/pause", serde_json::json!({})).await.0, 200);
    let (_, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(v["screen_locked"], false, "{v}");
    assert!(!state.is_unlocked());

    // A sending plan, but no scheduler (`--tick-secs 0`): nothing would send anyway.
    let (base, tok, state, _vdir, _dir) = start_vault_rig("noticks").await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 500_000);
    assert_eq!(generate(&base, &tok).await.status(), 200);
    let id: i64 = state.store_guard().unwrap().conn()
        .query_row("SELECT id FROM planned_txs ORDER BY seq LIMIT 1", [], |r| r.get(0)).unwrap();
    seed_signed_with_real_tx(&state, id, &"23".repeat(32));
    state.store_guard().unwrap().conn().execute("UPDATE plans SET started_at = strftime('%s','now')", []).unwrap();
    let (_, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(v["screen_locked"], false, "{v}");
    assert!(!state.is_unlocked());
}

/// D122 decision 2 + 5 + erase: from the vault list, Pause and close needs no password and
/// the vault opens paused; while it sends in the background no other vault opens or is
/// created, and it cannot be erased — `force` included.
#[tokio::test]
async fn pause_and_close_from_the_list_and_the_refusals_while_sending() {
    let (base, tok, state, vdir, _dir) = sending_vault_rig("busy").await;
    // Pause-and-close is only for a vault sending in the background.
    let (st, _) = api_post(&base, &tok, "vault/pause-close", serde_json::json!({})).await;
    assert_eq!(st, 409, "the screen is open: pause from the Overview");
    assert_eq!(api_post(&base, &tok, "vault/lock", serde_json::json!({})).await.1["screen_locked"], true);

    // One vault at a time (decision 5).
    let (st, v) = api_post(&base, &tok, "vault/create",
        serde_json::json!({"name": "other", "password": BG_PW, "network": "regtest"})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("sending in the background"), "{v}");
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "other", "password": BG_PW})).await;
    assert_eq!(st, 409, "{v}");
    // No erase while it sends, `force` included.
    for force in [false, true] {
        let (st, v) = api_post(&base, &tok, "vault/erase",
            serde_json::json!({"name": "busy", "confirm_name": "busy", "force": force})).await;
        assert_eq!(st, 409, "force={force}: {v}");
        assert!(v["error"].as_str().unwrap().contains("pause and close"), "{v}");
    }
    assert!(vdir.join("busy.db").exists());

    // Pause and close: no password; the key leaves memory.
    let (st, v) = api_post(&base, &tok, "vault/pause-close", serde_json::json!({"name": "busy"})).await;
    assert_eq!((st, v["name"].as_str()), (200, Some("busy")), "{v}");
    assert!(!state.is_unlocked() && !state.is_screen_locked());
    assert_eq!(api_get(&base, &tok, "vault/status").await["migration"], "nothing");
    // It opens paused (the flag is in the vault, N4); resuming is the user's, with the password.
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "busy", "password": BG_PW})).await;
    assert_eq!(st, 200, "{v}");
    assert!(state.is_paused(), "opens paused");
    let s = state.store_guard().unwrap();
    let why: String = s.conn().query_row(
        "SELECT detail FROM events WHERE kind='vault.locked' ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
    assert!(why.contains("paused and closed from the vault list"), "{why}");
}

/// Code review 2, finding 6: Pause and close is pressed on a row of the vault list, and the
/// list can be older than the server (another tab closed the vault it shows as sending, and
/// a different vault went to the background since). The request names the row's vault, and
/// the server pauses and closes only that one: for another name, or none, it refuses in
/// plain words and the vault that is sending goes on sending.
#[tokio::test]
async fn pause_and_close_acts_only_on_the_vault_the_request_names() {
    let (base, tok, state, vdir, _dir) = sending_vault_rig("busy").await;
    assert_eq!(api_post(&base, &tok, "vault/lock", serde_json::json!({})).await.1["screen_locked"], true);
    let still_sending = || state.is_unlocked() && state.is_screen_locked() && !state.is_paused();

    let (st, v) = api_post(&base, &tok, "vault/pause-close", serde_json::json!({"name": "other"})).await;
    assert_eq!((st, v["error"].as_str()), (409, Some(
        "nothing was paused or closed: \"other\" is not the vault that is sending in the background. Look at the vault list again.")), "{v}");
    assert!(still_sending(), "the vault that is sending was not touched");
    let (st, v) = api_post(&base, &tok, "vault/pause-close", serde_json::json!({})).await;
    assert_eq!((st, v["error"].as_str()), (400, Some(
        "nothing was paused or closed: the request does not name the vault to pause and close.")), "{v}");
    assert!(still_sending(), "nor by a request that names none");
    assert_eq!(events_of(&state, "engine.paused"), 0);

    let (st, v) = api_post(&base, &tok, "vault/pause-close", serde_json::json!({"name": "busy"})).await;
    assert_eq!((st, v["closed"].as_bool(), v["paused"].as_bool(), v["name"].as_str()), (200, Some(true), Some(true), Some("busy")), "{v}");
    assert!(!state.is_unlocked() && !state.is_screen_locked());
    assert_eq!(events_in_file(&vdir.join("busy.db"), "engine.paused"), 1);
}

// ---------- D123: the plan keeps sending after a restart ----------

/// A fresh process over the same vault directory: what StartOS starts after a reboot, a
/// power cut, an update or a backup. The boot path runs before the API listens.
async fn restart_over(vdir: &std::path::Path, keep: bool) -> (String, String, Arc<AppState>) {
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(
        Network::Regtest,
        tok.clone(),
        server::ChainSettings { electrum_url: Some("tcp://127.0.0.1:1".into()), tor_enabled: Some(false), ..Default::default() },
        vdir.to_path_buf(),
    ));
    state.set_scheduler_interval(std::time::Duration::from_secs(60));
    state.set_keep_sending_after_restart(keep);
    server::resume_after_restart(&state).await;
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    (base, tok, state)
}

/// Events of `kind` in a vault that is closed — read straight from its file.
fn events_in_file(db: &std::path::Path, kind: &str) -> i64 {
    let s = Store::open_existing(db, BG_PW).unwrap();
    s.conn().query_row("SELECT count(*) FROM events WHERE kind=?1", [kind], |r| r.get(0)).unwrap()
}

/// D123: Lock with a plan sending saves the vault's key beside it; a new process over the
/// same directory opens that vault by itself, ALREADY screen-locked — every vault route is
/// refused from its first request — and the plan carries on. The password opens it again;
/// Pause and close takes the key with it.
#[tokio::test]
async fn a_sending_vault_opens_by_itself_after_a_restart_screen_locked() {
    let (base, tok, state, vdir, _dir) = sending_vault_rig("auto").await;
    state.set_keep_sending_after_restart(true);
    let db = vdir.join("auto.db");
    assert_eq!(api_post(&base, &tok, "vault/lock", serde_json::json!({})).await.1["screen_locked"], true);
    assert!(store::resume_key_path(&db).exists(), "the key is on disk before Lock answers");
    assert_eq!(events_of(&state, "vault.resume_key_saved"), 1);

    let (base, tok, state) = restart_over(&vdir, true).await;
    assert!(state.is_unlocked() && state.is_screen_locked(), "open in the server, locked to the page");
    let s = api_get(&base, &tok, "vault/status").await;
    assert_eq!(s["unlocked"], false, "{s}");
    assert_eq!(s["screen_locked"], true, "{s}");
    assert_eq!(s["migration"], "sending_background", "the StartOS Migration check: {s}");
    assert_eq!(s["keep_sending_after_restart"], true, "{s}");
    assert!(s["vault_path"].is_null(), "{s}");
    for path in ["plan", "txs", "events", "wallets", "engine/status"] {
        assert_eq!(get_status(&base, &tok, path).await, 423, "{path}: the gate holds from the first request");
    }
    let list = api_get(&base, &tok, "vault/list").await;
    let row = list["vaults"].as_array().unwrap().iter().find(|r| r["name"] == "auto").unwrap().clone();
    assert_eq!(row["sending_in_background"], true, "{list}");
    assert_eq!(events_of(&state, "vault.resumed_after_restart"), 1);
    assert_eq!(events_of(&state, "vault.screen_unlocked"), 0);

    let (st, _) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "auto", "password": "nope"})).await;
    assert_eq!(st, 401);
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "auto", "password": BG_PW})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["was_sending_in_background"], true, "{v}");
    assert_eq!(get_status(&base, &tok, "plan").await, 200);
    assert!(store::resume_key_path(&db).exists(), "still sending: the key stays");

    assert_eq!(api_post(&base, &tok, "vault/lock", serde_json::json!({})).await.1["screen_locked"], true);
    assert_eq!(api_post(&base, &tok, "vault/pause-close", serde_json::json!({"name": "auto"})).await.0, 200);
    assert!(!store::resume_key_path(&db).exists(), "pause and close takes the key with it");
    assert_eq!(events_in_file(&db, "vault.resume_key_removed"), 1);
    let (_, _, state) = restart_over(&vdir, true).await;
    assert!(!state.is_unlocked(), "nothing to open by itself any more");
}

/// D123: the saved key follows the plan, whether or not the screen is locked: there while
/// it sends (so a restart while you look at the vault resumes it too), gone while it is
/// paused, gone when the vault closes — and never written by a server that does not keep
/// sending after restarts.
#[tokio::test]
async fn the_saved_key_follows_the_plan() {
    let (base, tok, state, vdir, _dir) = sending_vault_rig("follow").await;
    state.set_keep_sending_after_restart(true);
    let key = store::resume_key_path(&vdir.join("follow.db"));
    assert_eq!(api_post(&base, &tok, "engine/resume", serde_json::json!({})).await.0, 200);
    assert!(key.exists(), "sending, screen open: saved");
    assert_eq!(api_post(&base, &tok, "engine/pause", serde_json::json!({})).await.0, 200);
    assert!(!key.exists(), "paused: removed");
    assert_eq!(api_post(&base, &tok, "engine/resume", serde_json::json!({})).await.0, 200);
    assert!(key.exists(), "resumed: saved again");
    assert_eq!(events_of(&state, "vault.resume_key_saved"), 2);
    assert_eq!(events_of(&state, "vault.resume_key_removed"), 1);
    assert_eq!(api_post(&base, &tok, "engine/pause", serde_json::json!({})).await.0, 200);
    let (_, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(v["screen_locked"], false, "paused: Lock closes the vault");
    assert!(!key.exists());
    // Opened paused: nothing is saved until it resumes.
    assert_eq!(api_post(&base, &tok, "vault/open", serde_json::json!({"name": "follow", "password": BG_PW})).await.0, 200);
    assert!(!key.exists());

    // A server that does not keep sending after restarts never writes one.
    let (base, tok, _state, vdir, _dir) = sending_vault_rig("nokeep").await;
    assert_eq!(api_post(&base, &tok, "vault/lock", serde_json::json!({})).await.1["screen_locked"], true);
    assert!(!store::resume_key_path(&vdir.join("nokeep.db")).exists());
    assert_eq!(api_get(&base, &tok, "vault/status").await["keep_sending_after_restart"], false);
}

/// D123: everything that goes wrong at boot fails closed — the vault stays closed and the
/// Migration check says it needs you. A damaged or wrong key is left for the password open
/// to replace; a server that does not keep sending after restarts opens nothing and removes
/// the key (D186: turned off, no key waits on the disk for the next open); two saved
/// keys open nothing; a restored backup without the key opens nothing.
#[tokio::test]
async fn a_restart_that_cannot_resume_fails_closed() {
    let (base, tok, state, vdir, _dir) = sending_vault_rig("fc").await;
    state.set_keep_sending_after_restart(true);
    let db = vdir.join("fc.db");
    assert_eq!(api_post(&base, &tok, "vault/lock", serde_json::json!({})).await.1["screen_locked"], true);
    let good = store::read_resume_key(&db).unwrap().unwrap();

    // Not keeping sending after restarts: nothing opens, and the key is gone from the disk.
    let (base, tok, st) = restart_over(&vdir, false).await;
    assert!(!st.is_unlocked());
    assert_eq!(api_get(&base, &tok, "vault/status").await["migration"], "nothing");
    assert!(!store::resume_key_path(&db).exists(), "turned off, no key stays on the disk");

    // A damaged key, then a wrong one: closed, "needs you", the file left in place.
    for bad in [None, Some([9u8; 32])] {
        match bad {
            None => std::fs::write(store::resume_key_path(&db), "garbage").unwrap(),
            Some(k) => store::write_resume_key(&db, &k).unwrap(),
        }
        let (base, tok, st) = restart_over(&vdir, true).await;
        assert!(!st.is_unlocked(), "{bad:?}");
        let s = api_get(&base, &tok, "vault/status").await;
        assert_eq!(s["migration"], "needs_you", "{s}");
        let list = api_get(&base, &tok, "vault/list").await;
        let row = list["vaults"].as_array().unwrap().iter().find(|r| r["name"] == "fc").unwrap().clone();
        assert!(row["needs_you"].as_str().unwrap().contains("could not open by itself"), "{row}");
        assert!(store::resume_key_path(&db).exists());
    }
    // The password open (plan still sending) puts the right key back; the next restart resumes.
    let (base, tok, _st) = restart_over(&vdir, true).await;
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "fc", "password": BG_PW})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(*store::read_resume_key(&db).unwrap().unwrap(), *good, "replaced with the vault's own key");
    let (_, _, st) = restart_over(&vdir, true).await;
    assert!(st.is_screen_locked(), "resumes again");

    // Two saved keys: nothing is guessed.
    let other = vdir.join("other.db");
    let (o, okey) = Store::create_keyed(&other, BG_PW).unwrap();
    drop(o);
    store::write_resume_key(&other, &okey).unwrap();
    let (base, tok, st) = restart_over(&vdir, true).await;
    assert!(!st.is_unlocked());
    assert_eq!(api_get(&base, &tok, "vault/status").await["migration"], "nothing");

    // A backup restored without the keys (StartOS leaves them out): nothing opens by itself.
    store::remove_resume_key(&other);
    store::remove_resume_key(&db);
    let (_, _, st) = restart_over(&vdir, true).await;
    assert!(!st.is_unlocked());
}

/// D136: a crash between writing a saved key and renaming it into place leaves it under its
/// temporary name. Every boot wipes those beside every vault, whether that vault resumes or
/// not (and whether this server keeps sending after restarts or not). The finished key is
/// untouched on a server that keeps sending, so the sending vault still resumes; any other
/// server removes it beside every vault (D186).
#[tokio::test]
async fn every_boot_wipes_a_leftover_temporary_key() {
    let (base, tok, state, vdir, _dir) = sending_vault_rig("tmpkey").await;
    state.set_keep_sending_after_restart(true);
    let db = vdir.join("tmpkey.db");
    assert_eq!(api_post(&base, &tok, "vault/lock", serde_json::json!({})).await.1["screen_locked"], true);
    let idle = vdir.join("idle.db");
    drop(Store::create(&idle, BG_PW).unwrap());
    let tmp = |p: &std::path::Path| {
        let mut s = p.as_os_str().to_owned();
        s.push(".resume.tmp");
        std::path::PathBuf::from(s)
    };
    let plant = || for p in [&db, &idle] {
        std::fs::write(tmp(p), format!("SMRESUME1\n{}\n", "ab".repeat(32))).unwrap();
    };

    for keep in [true, false] {
        plant();
        if !keep {
            store::write_resume_key(&idle, &[7u8; 32]).unwrap();
        }
        let (_, _, st) = restart_over(&vdir, keep).await;
        assert_eq!(st.is_screen_locked(), keep, "keep={keep}: resumes only when keeping on");
        for p in [&db, &idle] {
            assert!(std::fs::symlink_metadata(tmp(p)).is_err(), "keep={keep}: {} wiped", tmp(p).display());
        }
        assert_eq!(store::resume_key_path(&db).exists(), keep, "keep={keep}: the finished key stays only when keeping on");
        assert!(!store::resume_key_path(&idle).exists(), "keep={keep}: the idle vault has none");
    }
}

/// D123: a vault that opens by itself but whose plan has nothing left it can do alone
/// (here: its only transaction failed) closes again at once, takes its key with it, and
/// the vault list says it needs you.
#[tokio::test]
async fn a_resumed_vault_with_nothing_to_send_closes_at_once() {
    let (base, tok, state, vdir, _dir) = sending_vault_rig("done").await;
    state.set_keep_sending_after_restart(true);
    let db = vdir.join("done.db");
    assert_eq!(api_post(&base, &tok, "vault/lock", serde_json::json!({})).await.1["screen_locked"], true);
    state.store_guard().unwrap().conn().execute("UPDATE planned_txs SET state='failed'", []).unwrap();
    let (base, tok, st) = restart_over(&vdir, true).await;
    assert!(!st.is_unlocked() && !st.is_screen_locked());
    assert!(!store::resume_key_path(&db).exists());
    assert_eq!(api_get(&base, &tok, "vault/status").await["migration"], "needs_you");
    assert_eq!(events_in_file(&db, "vault.resumed_after_restart"), 1);
    assert_eq!(events_in_file(&db, "vault.resume_key_removed"), 1);
}

/// D125: the dial screen advertises a RANGE for each pace (typical + the middle 80% of
/// plans this size), and the saved plan is measured against that same range — one size at
/// one pace shows one range on both screens (wiring: both routes ask the one rule; the
/// rule itself, its fixed seed and its calibration are the planner's `draw.rs` tests).
#[tokio::test]
async fn the_dial_range_is_the_one_the_saved_plan_is_measured_against() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    for (i, sats) in [3_000_000i64, 2_500_000, 1_200_000, 900_000, 700_000].iter().enumerate() {
        seed_utxo(&state, &format!("{:02x}:0", 0xa0 + i), *sats);
    }
    let (st, v) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dials": "all"})).await;
    assert_eq!(st, 200, "{v}");
    let dials = v["dials"].as_array().unwrap();
    assert_eq!(dials.len(), 10, "{v}");

    let (st, p) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 7})).await;
    assert_eq!(st, 200, "{p}");
    let d = api_get(&base, &tok, "plan/detail").await;
    let ps = &d["pace_spread"];
    let seven = &dials[6];
    assert_eq!(ps["dial"], 7, "{ps}");
    assert_eq!(ps["tx_count"], seven["tx_count"], "{ps}");
    assert_eq!(ps["completion_secs"], serde_json::json!([seven["completion_range_secs"][0], seven["completion_typical_secs"], seven["completion_range_secs"][1]]),
        "the Review's range is the dial screen's range: {ps} vs {seven}");
    assert_eq!(ps["from_start_secs"].as_i64().unwrap(), d["end_unix"].as_i64().unwrap() - d["plan_created_at"].as_i64().unwrap(), "Start → the last window's close: {d}");
    assert_eq!(ps["redraw"], "available", "{ps}");
    // The journey (Timeline) carries the same field.
    assert_eq!(api_get(&base, &tok, "plan/journey").await["pace_spread"], *ps);
    // Started: no comparison (the schedule is running).
    state.store_guard().unwrap().conn().execute("UPDATE plans SET started_at = created_at", []).unwrap();
    assert!(api_get(&base, &tok, "plan/detail").await["pace_spread"].is_null());
}

/// D125/D130: `/plan/regenerate` is wired to the engine's Redraw — the saved plan's coins
/// (not the page's selection) and pace come back in a new plan that replaces the old one,
/// with one `plan.redraw` line — and the plan gate's refusals are a 409 with the plan
/// intact. (The gate's matrix and the all-or-nothing step are the engine's tests.)
#[tokio::test]
async fn regenerate_is_the_engines_redraw_and_its_refusals_are_409() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    for (op, sats) in [("aa:0", 4_000_000i64), ("bb:0", 3_000_000), ("cc:0", 2_000_000)] {
        seed_utxo(&state, op, sats);
    }
    let coins_of = |d: &serde_json::Value| -> Vec<String> {
        let mut v: Vec<String> = d["txs"].as_array().unwrap().iter()
            .flat_map(|t| t["inputs"].as_array().unwrap().iter().map(|i| i["outpoint"].as_str().unwrap().to_string()).collect::<Vec<_>>())
            .collect();
        v.sort();
        v
    };
    let (st, p) = api_post(&base, &tok, "plan/generate", serde_json::json!({
        "dial": 6, "selected_outpoints": ["aa:0", "cc:0"], "min_output_sats": 600_000})).await;
    assert_eq!(st, 200, "{p}");

    let (st, r) = api_post(&base, &tok, "plan/regenerate", serde_json::json!({})).await;
    assert_eq!(st, 200, "{r}");
    let after = api_get(&base, &tok, "plan/detail").await;
    assert_eq!(after["plan_id"], r["plan_id"]);
    assert_eq!(coins_of(&after), ["aa:0", "cc:0"], "the same coins — bb:0 stays out");
    assert_eq!((after["min_output_sats"].as_u64(), after["output_shape"].as_str()), (Some(600_000), Some("split")));
    assert_eq!(api_get(&base, &tok, "setup/status").await["plan"]["dial"], 6);
    {
        let s = state.store_guard().unwrap();
        let n: i64 = s.conn().query_row("SELECT count(*) FROM events WHERE kind = 'plan.redraw'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
        let plans: i64 = s.conn().query_row("SELECT count(*) FROM plans", [], |r| r.get(0)).unwrap();
        assert_eq!(plans, 1, "the old plan is gone, not kept alongside");
    }

    // A plan gate refusal: 409 with the gate's words, nothing changed.
    state.store_guard().unwrap().conn().execute("UPDATE plans SET started_at = created_at", []).unwrap();
    let (st, v) = api_post(&base, &tok, "plan/regenerate", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(v["error"], "the plan has started — its schedule is running; a new draw is only possible before Start", "{v}");
    assert_eq!(api_get(&base, &tok, "plan/detail").await["plan_id"], r["plan_id"]);
    state.store_guard().unwrap().conn().execute("UPDATE plans SET started_at = NULL", []).unwrap();

    // A manual fee range: the Review says why, and the press is refused.
    assert_eq!(api_post(&base, &tok, "plan/reset", serde_json::json!({})).await.0, 200);
    let (st, v) = api_post(&base, &tok, "plan/generate", serde_json::json!({"dial": 4, "fee_range_sat_per_vb": [2.0, 3.0]})).await;
    assert_eq!(st, 200, "{v}");
    let d = api_get(&base, &tok, "plan/detail").await;
    assert_eq!(d["pace_spread"]["redraw"], "manual_fee", "{}", d["pace_spread"]);
    let (st, v) = api_post(&base, &tok, "plan/regenerate", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("manual fee range"), "{v}");
    assert_eq!(api_get(&base, &tok, "plan/detail").await["plan_id"], d["plan_id"], "still there");
}

/// Seed a legacy plan row directly so we can test that a vault with only a plan (and no
/// `onboarding.completed` setting) is automatically treated as onboarding-complete.
fn seed_legacy_plan_row(state: &Arc<AppState>) {
    let store = state.store_guard().unwrap();
    store
        .conn()
        .execute("INSERT INTO plans (dial, status) VALUES (5, 'draft')", [])
        .unwrap();
}

#[tokio::test]
async fn onboarding_state_tracks_fresh_vault_persists_across_lock_and_autocompletes_for_existing_vaults() {
    let dir = tempfile::tempdir().unwrap();
    let (base, tok, state) = start_locked(Network::Regtest, dir.path()).await;

    // Auth gate: missing token is 401 on both GET and POST.
    let r = client().get(format!("{base}/api/settings/onboarding")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = client()
        .post(format!("{base}/api/settings/onboarding"))
        .json(&serde_json::json!({ "completed": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // Locked vault gate: 409 when no vault is open.
    assert_eq!(get_status(&base, &tok, "settings/onboarding").await, 409);
    let (st, _) = api_post(&base, &tok, "settings/onboarding", serde_json::json!({ "completed": true })).await;
    assert_eq!(st, 409);

    // Fresh empty vault starts incomplete.
    let (st, v) = api_post(&base, &tok, "vault/create", serde_json::json!({
        "name": "fresh", "password": "correct horse battery", "network": "regtest"
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(api_get(&base, &tok, "settings/onboarding").await, serde_json::json!({ "completed": false }));

    // Posting completed=false is refused and leaves state false.
    let (st, _) = api_post(&base, &tok, "settings/onboarding", serde_json::json!({ "completed": false })).await;
    assert_eq!(st, 400);
    assert_eq!(api_get(&base, &tok, "settings/onboarding").await, serde_json::json!({ "completed": false }));

    // Posting completed=true persists across lock + reopen.
    let (st, v) = api_post(&base, &tok, "settings/onboarding", serde_json::json!({ "completed": true })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v, serde_json::json!({ "completed": true }));
    assert_eq!(api_get(&base, &tok, "settings/onboarding").await, serde_json::json!({ "completed": true }));

    // Diagnostic export stays clean (200) after onboarding completion.
    assert_eq!(get_status(&base, &tok, "events/export/diagnostic").await, 200);

    // Lock and reopen: persisted value survives encryption round-trip.
    let (st, _) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(st, 200);
    assert_eq!(get_status(&base, &tok, "settings/onboarding").await, 409);
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({
        "name": "fresh", "password": "correct horse battery"
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(api_get(&base, &tok, "settings/onboarding").await, serde_json::json!({ "completed": true }));

    // Existing vault with a wallet automatically reports completed=true without POSTing.
    let (st, _) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(st, 200);
    let (st, v) = api_post(&base, &tok, "vault/create", serde_json::json!({
        "name": "has-wallet", "password": "correct horse battery", "network": "regtest"
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(api_get(&base, &tok, "settings/onboarding").await, serde_json::json!({ "completed": false }));
    let (st, v) = api_post(&base, &tok, "wallets/old/import", serde_json::json!({
        "xpub": TPUB_OLD, "script_type": "wpkh", "label": null
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(api_get(&base, &tok, "settings/onboarding").await, serde_json::json!({ "completed": true }));

    // Existing vault with a plan (no wallets, no setting) automatically reports completed=true.
    let (st, _) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(st, 200);
    let (st, v) = api_post(&base, &tok, "vault/create", serde_json::json!({
        "name": "has-plan", "password": "correct horse battery", "network": "regtest"
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(api_get(&base, &tok, "settings/onboarding").await, serde_json::json!({ "completed": false }));
    seed_legacy_plan_row(&state);
    assert_eq!(api_get(&base, &tok, "settings/onboarding").await, serde_json::json!({ "completed": true }));
}

#[tokio::test]
async fn chain_detect_requires_auth_and_unlocked_vault_ignores_public_hints_and_detects_local_mock() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let dir = tempfile::tempdir().unwrap();
    let (base_locked, tok_locked, _state_locked) = start_locked(Network::Bitcoin, dir.path()).await;

    // Auth gate: missing token -> 401.
    let r = client()
        .post(format!("{base_locked}/api/chain/detect"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // Locked vault gate: no open vault -> 409.
    let (st, _) = api_post(&base_locked, &tok_locked, "chain/detect", serde_json::json!({})).await;
    assert_eq!(st, 409);

    // Ephemeral loopback mock Electrum server.
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = mock_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = mock_listener.accept().await {
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() {
                    let _ = write_half
                        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":[\"mock-electrs/0.11\",\"1.4\"]}\n")
                        .await;
                }
            });
        }
    });

    // Server with an unlocked vault configured for the local mock node.
    let mock_url = format!("tcp://127.0.0.1:{mock_port}");
    let dir2 = tempfile::tempdir().unwrap();
    let store = Store::open(&dir2.path().join("detect.db"), "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        Network::Bitcoin,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some(mock_url.clone()),
            tor_enabled: Some(false),
            electrum_local: true,
            ..Default::default()
        },
    ));
    let app = common::router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");

    // Snapshot saved settings before detection.
    let before_status = api_get(&base, &tok, "chain/status?probe=false").await;
    let before_explorer = api_get(&base, &tok, "settings/explorer").await;

    // Empty body works and detects our loopback mock listener.
    let r = client()
        .post(format!("{base}/api/chain/detect"))
        .header("x-longship-token", &tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    let probed_ms = body["probed_ms"].as_u64().expect("probed_ms is a u64");
    assert!(probed_ms < 2000, "detect exceeded 2s budget: {probed_ms}ms");
    let candidates = body["candidates"].as_array().unwrap();
    let expected_mock = serde_json::json!({
        "kind": "electrum",
        "preset": "localhost",
        "label": "Your node",
        "url": mock_url,
        "local": true,
        "note": "mock-electrs/0.11",
        "link_url": null,
    });
    assert!(
        candidates.contains(&expected_mock),
        "expected mock candidate {expected_mock} in {candidates:?}"
    );
    let tried = body["tried"].as_array().expect("tried is an array");
    let expected_tried = serde_json::json!({
        "kind": "electrum",
        "preset": "localhost",
        "label": "Your node",
        "address": format!("127.0.0.1:{mock_port}"),
        "answered": true,
    });
    assert_eq!(
        tried.first(),
        Some(&expected_tried),
        "expected mock tried entry {expected_tried} first in {tried:?}"
    );

    // Public IP and `.onion` host_hints are ignored cleanly (never dialed, never returned).
    for bad_hint in ["1.1.1.1", "8.8.8.8", "example123456.onion"] {
        let (st, v) = api_post(
            &base,
            &tok,
            "chain/detect",
            serde_json::json!({ "host_hint": bad_hint }),
        )
        .await;
        assert_eq!(st, 200, "bad_hint={bad_hint}: {v}");
        let list = v["candidates"].as_array().unwrap();
        assert!(
            list.iter().all(|c| {
                let u = c["url"].as_str().unwrap_or("");
                !u.contains("1.1.1.1") && !u.contains("8.8.8.8") && !u.contains(".onion")
            }),
            "public or onion host leaked into candidates: {list:?}"
        );
        let tried_list = v["tried"].as_array().expect("tried is an array");
        assert!(
            tried_list.iter().all(|t| {
                let addr = t["address"].as_str().unwrap_or("");
                !addr.contains("1.1.1.1") && !addr.contains("8.8.8.8") && !addr.contains(".onion")
            }),
            "public or onion host leaked into tried: {tried_list:?}"
        );
    }

    // Detection must never mutate saved vault settings.
    assert_eq!(api_get(&base, &tok, "chain/status?probe=false").await["electrum_url"], before_status["electrum_url"]);
    assert_eq!(api_get(&base, &tok, "settings/explorer").await, before_explorer);
}

/// `--startos`: the detect report and chain status say the app runs on StartOS, and detect
/// tries the StartOS services only (here: the Mempool, a loopback listener standing in).
#[tokio::test]
async fn on_startos_detect_and_status_say_so_and_detect_tries_startos_services_only() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mempool = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mempool_port = mempool.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = mempool.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n890000").await;
        }
    });

    // Off StartOS: both say false.
    let (base, tok, state, _dir) = start_offline().await;
    assert_eq!(api_get(&base, &tok, "chain/status?probe=false").await["startos"], false);
    let (st, report) = api_post(&base, &tok, "chain/detect", serde_json::json!({})).await;
    assert_eq!(st, 200, "{report}");
    assert_eq!(report["startos"], false);

    // On StartOS, with a custom read server (no saved own node) and a host hint from the page.
    state.set_startos(Some(server::StartosBoot {
        mempool: Some(format!("http://127.0.0.1:{mempool_port}")),
        mempool_link: Some("https://mempool-abc.local/".into()),
    }));
    assert_eq!(api_get(&base, &tok, "chain/status?probe=false").await["startos"], true);
    let (st, report) = api_post(&base, &tok, "chain/detect", serde_json::json!({ "host_hint": "192.168.1.50" })).await;
    assert_eq!(st, 200, "{report}");
    assert_eq!(report["startos"], true);
    assert_eq!(
        report["candidates"],
        serde_json::json!([{
            "kind": "explorer",
            "preset": "startos",
            "label": "StartOS mempool",
            "url": format!("http://127.0.0.1:{mempool_port}"),
            "local": true,
            "note": "block 890,000",
            "link_url": "https://mempool-abc.local/",
        }])
    );
    assert_eq!(
        report["tried"],
        serde_json::json!([{
            "kind": "explorer",
            "preset": "startos",
            "label": "StartOS mempool",
            "address": format!("127.0.0.1:{mempool_port}"),
            "answered": true,
        }])
    );
    // The check saved nothing: no explorer was set by it.
    assert_eq!(api_get(&base, &tok, "settings/explorer").await, serde_json::json!({ "explorer_base": null }));
}

/// The page says how to get a new link when its own no longer works, so it has to know where
/// longship runs without a token: `/health` says so. The page holds the command the start log names.
#[tokio::test]
async fn without_a_token_the_page_learns_it_is_the_docker_version_and_holds_its_link_command() {
    let (base, _tok, state, _dir) = start_offline().await;
    let get = |path: &str| client().get(format!("{base}{path}")).send();
    let health: serde_json::Value = get("/health").await.unwrap().json().await.unwrap();
    assert_eq!(health["docker"], false);
    state.set_docker(true);
    let health: serde_json::Value = get("/health").await.unwrap().json().await.unwrap();
    assert_eq!(health["docker"], true);
    let page = get("/").await.unwrap().text().await.unwrap();
    assert!(page.contains("docker compose exec longship longship link"));
    assert!(page.contains(r#"docker compose run --rm --no-deps -v "./BACKUP.zip:/backup.zip:ro" longship restore /backup.zip"#));
    assert!(!page.contains("{{"), "a sentence of the server was not written in");
}

/// What a new vault says about backups: the two files by hand only where a user can reach them,
/// which a Docker volume does not allow.
#[tokio::test]
async fn a_new_vault_names_the_backup_a_user_can_make_there() {
    let dir = tempfile::tempdir().unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(Network::Signet, tok.clone(), server::ChainSettings::default(), dir.path().join("vaults")));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    for (name, docker, by_hand) in [("one", false, true), ("two", true, false)] {
        state.set_docker(docker);
        let (code, v) = api_post(&base, &tok, "vault/create", serde_json::json!({"name": name, "password": "correct horse battery staple fjord 9!"})).await;
        assert_eq!(code, 200, "{v}");
        let note = v["backup_note"].as_str().unwrap();
        assert!(note.starts_with("Download backup saves it as one encrypted file"), "{note}");
        assert_eq!(note.contains(".db.salt"), by_hand, "{note}");
        assert_eq!(api_post(&base, &tok, "vault/lock", serde_json::json!({})).await.0, 200);
    }
}

/// `--docker`: chain status says the app runs as the Docker version; the page never guesses.
#[tokio::test]
async fn chain_status_says_when_it_is_the_docker_version() {
    let (base, tok, state, _dir) = start_offline().await;
    assert_eq!(api_get(&base, &tok, "chain/status?probe=false").await["docker"], false);
    state.set_docker(true);
    let status = api_get(&base, &tok, "chain/status?probe=false").await;
    assert_eq!(status["docker"], true);
    assert_eq!(status["startos"], false);
}

/// A Signet vault whose Tor proxy only counts who connects and hangs up, so every dial of a
/// server is seen, whatever its address. `electrum` is what `--electrum` was given.
async fn start_behind_counting_tor(electrum: Option<&str>) -> (String, String, Arc<AppState>, Arc<std::sync::atomic::AtomicUsize>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let tok = AppState::fresh_token();
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let boot = server::ChainSettings {
        electrum_url: electrum.map(str::to_string),
        tor_enabled: Some(true),
        tor_socks5: Some(proxy.local_addr().unwrap().to_string()),
        ..Default::default()
    };
    let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = dials.clone();
    std::thread::spawn(move || for _hung_up in proxy.incoming() {
        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    });
    let state = Arc::new(AppState::new(Store::open(&dir.path().join("t.db"), "pw").unwrap(), Network::Signet, tok.clone(), boot));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    (base, tok, state, dials, dir)
}

const NO_SERVER: &str = "No server chosen yet. Choose the server to read from under Connection, then try again.";

/// Ticket 15 of the Docker version: a new vault there has no read server until one is saved or
/// `--electrum` names one. The page's connection test then contacts nothing and says so.
#[tokio::test]
async fn in_the_docker_version_a_vault_without_a_server_says_so_and_dials_nothing() {
    let (base, tok, state, dials, _dir) = start_behind_counting_tor(None).await;
    let dialled = || dials.swap(0, std::sync::atomic::Ordering::SeqCst);
    state.set_docker(true);

    let status = api_get(&base, &tok, "chain/status?pool=true&test=abc").await;
    assert_eq!((dialled(), &status["server_chosen"], &status["electrum_url"], &status["electrum"]),
        (0, &serde_json::json!(false), &serde_json::Value::Null, &serde_json::Value::Null), "{status}");
    assert_eq!((status["transport"].as_str(), status["broadcast"]["transport"].as_str()), (Some("tor"), Some("tor")), "{status}");
    assert_eq!(events_of(&state, "chain.probe"), 0, "no test ran, so the log holds no result");

    // Asked for without the page's test id, the Tor proof still runs: Tor needs no server.
    let status = api_get(&base, &tok, "chain/status?send_probe=false").await;
    assert_eq!((dialled(), status["proof"]["state"].as_str(), &status["electrum"]), (1, Some("red"), &serde_json::Value::Null), "{status}");

    // A saved server ends the state, and is tested as in every other version.
    let (code, v) = api_post(&base, &tok, "chain/node", serde_json::json!({"electrum_url": "tcp://node.example.org:50001"})).await;
    assert_eq!(code, 200, "{v}");
    let status = api_get(&base, &tok, "chain/status?tor_proof=false&test=abc").await;
    assert_eq!((&status["server_chosen"], &status["electrum"]["ok"]), (&serde_json::json!(true), &serde_json::json!(false)), "{status}");
    assert!(dialled() > 0, "the saved server is asked");
}

/// Reading fees, scanning, planning and the beat refuse in one sentence and contact nothing; a
/// signed send that is due stays signed, whether it would go through a pool or the read server.
#[tokio::test]
async fn in_the_docker_version_nothing_reads_or_sends_before_a_server_is_chosen() {
    for pool in [&[][..], &["tcp://electrum.example.org:50001"][..]] {
        let (base, tok, state, dials, _dir) = start_behind_counting_tor(None).await;
        import_both_wallets(&base, &tok).await;
        seed_utxo(&state, "aa:0", 500_000);
        assert_eq!(generate(&base, &tok).await.status(), 200, "off the Docker version a test network plans without an answer");
        let id = plan_ids(&state)[0];
        seed_signed_with_real_tx(&state, id, &"ab".repeat(32));
        let mut settings = state.chain_settings();
        settings.broadcast_pool = pool.iter().map(|s| s.to_string()).collect();
        state.set_chain_settings(settings);
        state.set_docker(true);
        dials.store(0, std::sync::atomic::Ordering::SeqCst);

        assert_eq!(api_get(&base, &tok, "chain/fee").await["error"], NO_SERVER);
        for (path, body) in [
            ("wallets/old/sync", serde_json::json!({})),
            ("tools/xpub-scan", serde_json::json!({"xpub": TPUB_OLD, "script_type": "wpkh"})),
            ("wallets/old/discover", serde_json::json!({"fingerprint": "d34db33f", "accounts": [{"script_type": "wpkh", "xpub": TPUB_OLD}]})),
        ] {
            let (code, v) = api_post(&base, &tok, path, body).await;
            assert_eq!((code, v["error"].as_str()), (409, Some(NO_SERVER)), "{path}: {v}");
        }
        let (code, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
        assert_eq!(code, 200, "{v}");
        assert_eq!(v["broadcasted"], serde_json::json!([]), "{v}");
        assert!(v["warnings"].to_string().contains("No server chosen yet"), "{v}");
        let (tx_state, _, leases) = tx_row(&state, id);
        assert_eq!((tx_state.as_str(), leases), ("signed", 0), "the send waits, and costs no strike");
        assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 0, "pool {pool:?}");
    }
}

/// A given `--electrum` is a chosen server, also when it is the developer default's address. The
/// plain build and StartOS keep that default.
#[tokio::test]
async fn a_given_server_and_every_other_version_are_as_before() {
    let default = "tcp://127.0.0.1:60401";
    for (given, docker, startos) in [(Some(default), true, false), (None, false, false), (None, false, true)] {
        let (base, tok, state, dials, _dir) = start_behind_counting_tor(given).await;
        state.set_docker(docker);
        state.set_startos(startos.then(server::StartosBoot::default));
        let status = api_get(&base, &tok, "chain/status?tor_proof=false&test=abc").await;
        assert_eq!((&status["server_chosen"], status["electrum_url"].as_str(), &status["electrum"]["ok"]),
            (&serde_json::json!(true), Some(default), &serde_json::json!(false)), "{status}");
        assert!(dials.load(std::sync::atomic::Ordering::SeqCst) > 0, "{given:?} docker={docker} startos={startos}");
    }
}

/// The own node in the Docker version: the user's computer by its Docker name, in that exact
/// spelling. A loopback address would be the container's own, so it is refused for every kind
/// of read server, with the name to use. Off the Docker version both are as before.
#[tokio::test]
async fn the_docker_version_takes_this_computer_by_name_and_refuses_loopback() {
    let dir = tempfile::tempdir().unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        Store::open(&dir.path().join("t.db"), "pw").unwrap(), Network::Bitcoin, tok.clone(), server::ChainSettings::default(),
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let save = |url: &str, local: bool| api_post(&base, &tok, "chain/node", serde_json::json!({ "electrum_url": url, "local": local }));
    let name = "tcp://host.docker.internal:50001";

    // Not the Docker version: loopback is this computer, and the name is any other name.
    let (code, v) = save(name, true).await;
    assert_eq!(code, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("'host.docker.internal' is a hostname"), "{v}");
    let (code, v) = save("tcp://127.0.0.1:50001", true).await;
    assert_eq!(code, 200, "{v}");

    // A vault that saved it there and is opened here: nothing is dialled, the connection test
    // says why, and the page still gets its status.
    state.set_docker(true);
    let status = api_get(&base, &tok, "chain/status?tor_proof=false").await;
    let detail = status["electrum"]["detail"].as_str().unwrap_or_else(|| panic!("{status}"));
    assert!(detail.contains("127.0.0.1 is not this computer") && detail.contains("tcp://host.docker.internal:50001"), "{detail}");

    let (code, v) = save(name, true).await;
    assert_eq!((code, v["electrum_url"].as_str(), v["transport"].as_str()), (200, Some(name), Some("local node")), "{v}");
    for (url, local) in [("tcp://127.0.0.1:50001", true), ("tcp://127.0.0.1:50001", false)] {
        let (code, v) = save(url, local).await;
        assert_eq!((code, v["error"].as_str()), (400, Some("In the Docker version, 127.0.0.1 is not this computer. For a node on this computer, choose Own node and type tcp://host.docker.internal:50001")), "{url} {local}");
    }
    assert_eq!(api_get(&base, &tok, "chain/status?probe=false").await["electrum_url"], name, "a refused save changes nothing");
}

/// The app as a StartOS service with a signet vault open and nothing saved in it; `boot_url` is
/// the box's own node.
async fn start_on_startos(boot_url: &str) -> (String, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let tok = AppState::fresh_token();
    let boot = server::ChainSettings {
        electrum_url: Some(boot_url.into()),
        tor_enabled: Some(false),
        electrum_local: true,
        ..Default::default()
    };
    let state = Arc::new(AppState::new(Store::open(&dir.path().join("t.db"), "pw").unwrap(), Network::Signet, tok.clone(), boot));
    state.set_startos(Some(server::StartosBoot::default()));
    let app = common::router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    (base, tok, dir)
}

/// Detection asks the address chain status offers as well as the saved one, so a node that
/// moved to a new port is found. It saves nothing.
#[tokio::test]
async fn on_startos_detect_finds_the_box_s_node_at_the_offered_address() {
    let new_port = spawn_fake_electrum(Default::default());
    let (base, tok, _dir) = start_on_startos(&format!("tcp://127.0.0.1:{new_port}")).await;
    let saved = "tcp://127.0.0.1:1";
    let (st, v) = api_post(&base, &tok, "chain/node", serde_json::json!({ "electrum_url": saved, "local": true })).await;
    assert_eq!(st, 200, "{v}");

    let (st, report) = api_post(&base, &tok, "chain/detect", serde_json::json!({})).await;
    assert_eq!(st, 200, "{report}");
    let found: Vec<_> = report["candidates"].as_array().unwrap().iter().map(|c| c["url"].as_str().unwrap()).collect();
    assert_eq!(found, [format!("tcp://127.0.0.1:{new_port}")], "{report}");
    assert_eq!(api_get(&base, &tok, "chain/status?probe=false").await["electrum_url"], saved, "the saved address stays in use");
}

/// Chain status carries the box's node at its new port to a vault that saved the old one, and
/// null when there is no offer. Saving the offered address leaves the send route as it was.
#[tokio::test]
async fn on_startos_chain_status_offers_the_boot_node_to_a_vault_on_its_old_port() {
    let (base, tok, _dir) = start_on_startos("tcp://127.0.0.1:50011").await;

    // The vault sends through a pool of its own; the save below leaves the pool out, as the
    // page's "Use the new address" does, and it stays.
    let pool = serde_json::json!(["ssl://p1.onion:50002"]);
    let (st, v) = api_post(&base, &tok, "chain/node", serde_json::json!({
        "electrum_url": "tcp://127.0.0.1:50001", "local": true, "broadcast_electrum_urls": pool })).await;
    assert_eq!(st, 200, "{v}");

    let status = api_get(&base, &tok, "chain/status?probe=false").await;
    assert_eq!(status["electrum_url"], "tcp://127.0.0.1:50001", "the vault's own address stays in use");
    assert_eq!(status["offered_node"], serde_json::json!({ "electrum_url": "tcp://127.0.0.1:50011", "electrum_local": true }));

    let (st, v) = api_post(&base, &tok, "chain/node", serde_json::json!({ "electrum_url": "tcp://127.0.0.1:50011", "local": true })).await;
    assert_eq!(st, 200, "{v}");
    let status = api_get(&base, &tok, "chain/status?probe=false").await;
    assert_eq!(status.get("offered_node"), Some(&serde_json::Value::Null));
    assert_eq!(status["broadcast"]["pool"], pool, "the send route is kept");
}

/// `broadcast.saved` says whether the vault itself holds a send route. The boot default is
/// reported as the route in use, and it is not a saved one. Both answers of the page are saved
/// routes, also the read server (no pool), and the next vault starts with none.
#[tokio::test]
async fn chain_status_says_whether_the_vault_has_a_saved_send_route() {
    let dir = tempfile::tempdir().unwrap();
    let tok = AppState::fresh_token();
    let boot = server::ChainSettings {
        electrum_url: Some("tcp://127.0.0.1:1".into()),
        tor_enabled: Some(false),
        electrum_local: true,
        broadcast_pool: vec!["ssl://boot.onion:50002".into()],
        ..Default::default()
    };
    let state = Arc::new(AppState::locked(Network::Signet, tok.clone(), boot, dir.path().into()));
    let app = common::router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let strong = "Correct-horse-battery-staple-42!";

    let status = api_get(&base, &tok, "chain/status?probe=false").await;
    assert_eq!(status["broadcast"]["saved"], false, "no vault is open: {status}");

    for (name, urls) in [("pool", serde_json::json!(["ssl://p1.onion:50002"])), ("same", serde_json::json!([]))] {
        let (st, v) = api_post(&base, &tok, "vault/create", serde_json::json!({ "name": name, "password": strong })).await;
        assert_eq!(st, 200, "{v}");
        let status = api_get(&base, &tok, "chain/status?probe=false").await;
        assert_eq!(status["broadcast"]["pool"], serde_json::json!(["ssl://boot.onion:50002"]), "{name}: the boot default is in use");
        assert_eq!(status["broadcast"]["saved"], false, "{name}: a new vault has no route of its own");

        let (st, v) = api_post(&base, &tok, "chain/node", serde_json::json!({
            "electrum_url": "tcp://127.0.0.1:1", "local": true, "broadcast_electrum_urls": urls })).await;
        assert_eq!(st, 200, "{v}");
        let status = api_get(&base, &tok, "chain/status?probe=false").await;
        assert_eq!(status["broadcast"]["pool"], urls, "{name}");
        assert_eq!(status["broadcast"]["saved"], true, "{name}");

        let (st, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
        assert_eq!(st, 200, "{v}");
        let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({ "name": name, "password": strong })).await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(api_get(&base, &tok, "chain/status?probe=false").await["broadcast"]["saved"], true, "{name}: opened again");
        let (st, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
        assert_eq!(st, 200, "{v}");
    }
}

/// Insert a minimal plan row directly because creating multiple plans in one vault without
/// a live Electrum node to complete the first has no HTTP route.
fn seed_plan_for_landfall(state: &Arc<AppState>) {
    let store = state.store_guard().unwrap();
    store
        .conn()
        .execute("INSERT INTO plans (dial, status) VALUES (5, 'draft')", [])
        .unwrap();
}

#[tokio::test]
async fn landfall_setting_tracks_highest_shown_plan_and_refuses_unknown_or_locked() {
    let dir = tempfile::tempdir().unwrap();
    let (base, tok, state) = start_locked(Network::Regtest, dir.path()).await;

    // Auth gate: missing token is 401 on both GET and POST.
    let r = client().get(format!("{base}/api/settings/landfall")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = client()
        .post(format!("{base}/api/settings/landfall"))
        .json(&serde_json::json!({ "plan_id": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // Locked vault gate: 409 when no vault is open.
    assert_eq!(get_status(&base, &tok, "settings/landfall").await, 409);
    let (st, _) = api_post(&base, &tok, "settings/landfall", serde_json::json!({ "plan_id": 1 })).await;
    assert_eq!(st, 409);

    // Fresh vault answers null.
    let (st, v) = api_post(&base, &tok, "vault/create", serde_json::json!({
        "name": "landfall", "password": "correct horse battery", "network": "regtest"
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        api_get(&base, &tok, "settings/landfall").await,
        serde_json::json!({ "shown_plan_id": null })
    );

    // An id that is no plan in this vault is refused with 400 and stores nothing.
    for unknown_id in [0, -1, 99] {
        let (st, _) = api_post(&base, &tok, "settings/landfall", serde_json::json!({ "plan_id": unknown_id })).await;
        assert_eq!(st, 400, "unknown plan_id={unknown_id} must be refused");
        assert_eq!(
            api_get(&base, &tok, "settings/landfall").await,
            serde_json::json!({ "shown_plan_id": null })
        );
    }

    // Existing plan (even draft / unverified): POST stores it and GET returns it.
    seed_plan_for_landfall(&state); // plan id 1
    let (st, v) = api_post(&base, &tok, "settings/landfall", serde_json::json!({ "plan_id": 1 })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v, serde_json::json!({ "shown_plan_id": 1 }));
    assert_eq!(
        api_get(&base, &tok, "settings/landfall").await,
        serde_json::json!({ "shown_plan_id": 1 })
    );

    // Lock and reopen: persisted plan id survives encrypted storage round-trip.
    let (st, _) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(st, 200);
    assert_eq!(get_status(&base, &tok, "settings/landfall").await, 409);
    let (st, _) = api_post(&base, &tok, "settings/landfall", serde_json::json!({ "plan_id": 1 })).await;
    assert_eq!(st, 409);

    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({
        "name": "landfall", "password": "correct horse battery"
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        api_get(&base, &tok, "settings/landfall").await,
        serde_json::json!({ "shown_plan_id": 1 })
    );

    // A higher existing plan id advances the stored value; a lower existing plan id leaves the higher.
    seed_plan_for_landfall(&state); // plan id 2
    let (st, v) = api_post(&base, &tok, "settings/landfall", serde_json::json!({ "plan_id": 2 })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v, serde_json::json!({ "shown_plan_id": 2 }));
    assert_eq!(
        api_get(&base, &tok, "settings/landfall").await,
        serde_json::json!({ "shown_plan_id": 2 })
    );

    let (st, v) = api_post(&base, &tok, "settings/landfall", serde_json::json!({ "plan_id": 1 })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v, serde_json::json!({ "shown_plan_id": 2 }));
    assert_eq!(
        api_get(&base, &tok, "settings/landfall").await,
        serde_json::json!({ "shown_plan_id": 2 })
    );

    // Unknown plan id after a stored value is still 400 and leaves GET unchanged.
    let (st, _) = api_post(&base, &tok, "settings/landfall", serde_json::json!({ "plan_id": 99 })).await;
    assert_eq!(st, 400);
    assert_eq!(
        api_get(&base, &tok, "settings/landfall").await,
        serde_json::json!({ "shown_plan_id": 2 })
    );

    // No landfall event logged; diagnostic export stays clean.
    assert_eq!(api_get(&base, &tok, "events?kind=ui.").await["events"], serde_json::json!([]));
    assert_eq!(get_status(&base, &tok, "events/export/diagnostic").await, 200);

    // Lock and reopen once more: highest id (2) is still what persisted.
    let (st, _) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(st, 200);
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({
        "name": "landfall", "password": "correct horse battery"
    })).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        api_get(&base, &tok, "settings/landfall").await,
        serde_json::json!({ "shown_plan_id": 2 })
    );
}

/// first-box-run 05: `GET /chain/status/progress` is wiring. It needs the token and an open
/// vault behind an unlocked screen; it answers only the test whose id it is given; a status
/// request without an id writes nothing; a newer id replaces the older; a lock clears it.
#[tokio::test]
async fn connection_test_progress_is_for_the_pages_own_test_in_an_open_vault() {
    const EMPTY: &str = r#"{"running":false,"read":null,"tor":null,"servers":[]}"#;
    let empty: serde_json::Value = serde_json::from_str(EMPTY).unwrap();
    let (base, tok, state, _vdir, _dir) = start_vault_rig("progress").await;
    state.set_scheduler_interval(std::time::Duration::from_secs(60));

    // The token, as on every route; and the id is required.
    assert_eq!(client().get(format!("{base}/api/chain/status/progress?test=a")).send().await.unwrap().status(), 401);
    assert_eq!(get_status(&base, &tok, "chain/status/progress").await, 400);
    assert_eq!(get_status(&base, &tok, "chain/status?probe=false&test=no%20spaces").await, 400);
    assert_eq!(
        api_get(&base, &tok, "chain/status?probe=false&test=no%20spaces").await["error"],
        "test: 1 to 64 letters, digits, '-' or '_'"
    );
    assert_eq!(api_get(&base, &tok, "chain/status/progress?test=a").await, empty, "nothing tested yet");

    // A test without a pool, read server refused, no Tor route (regtest, direct).
    let status = api_get(&base, &tok, "chain/status?test=a").await;
    let a = api_get(&base, &tok, "chain/status/progress?test=a").await;
    assert_eq!(a["running"], false, "{a}");
    assert_eq!(a["read"]["ok"], false, "{a}");
    assert_eq!(a["read"]["detail"], status["electrum"]["detail"], "{a}");
    assert_eq!(a["tor"], "not_needed", "{a}");
    assert_eq!(a["servers"], serde_json::json!([]), "{a}");

    // Without an id: the status answers as before and the record stays as it was.
    let plain = api_get(&base, &tok, "chain/status").await;
    assert_eq!(plain["electrum"]["ok"], false, "{plain}");
    assert_eq!(api_get(&base, &tok, "chain/status/progress?test=a").await, a);
    // A newer id replaces the older one.
    api_get(&base, &tok, "chain/status?test=b").await;
    assert_eq!(api_get(&base, &tok, "chain/status/progress?test=a").await, empty);
    assert_eq!(api_get(&base, &tok, "chain/status/progress?test=b").await["tor"], "not_needed");

    // A lock ends the session: no vault, no record; a fresh open starts empty.
    let (st, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!((st, &v["screen_locked"]), (200, &serde_json::json!(false)), "{v}");
    assert_eq!(get_status(&base, &tok, "chain/status/progress?test=b").await, 409);
    // The health check may still ask with no vault open; an id changes nothing then.
    assert_eq!(get_status(&base, &tok, "chain/status?test=c").await, 200);
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "progress", "password": "correct horse battery staple fjord 9!"})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(api_get(&base, &tok, "chain/status/progress?test=b").await, empty);
    assert_eq!(api_get(&base, &tok, "chain/status/progress?test=c").await, empty);

    // Behind a locked screen (a plan sending in the background): refused like every vault
    // route, and the status route, which still answers there, records nothing.
    let (base, tok, _state, _vdir, _dir) = sending_vault_rig("progress-bg").await;
    api_get(&base, &tok, "chain/status?test=before").await;
    assert_eq!(api_get(&base, &tok, "chain/status/progress?test=before").await["tor"], "not_needed");
    let (_, v) = api_post(&base, &tok, "vault/lock", serde_json::json!({})).await;
    assert_eq!(v["screen_locked"], true, "{v}");
    assert_eq!(get_status(&base, &tok, "chain/status/progress?test=d").await, 423);
    assert_eq!(get_status(&base, &tok, "chain/status?test=d").await, 200);
    let (st, v) = api_post(&base, &tok, "vault/open", serde_json::json!({"name": "progress-bg", "password": BG_PW})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(api_get(&base, &tok, "chain/status/progress?test=d").await, empty);
    assert_eq!(api_get(&base, &tok, "chain/status/progress?test=before").await, empty, "the lock cleared it");
}

// ---------- Key exposure (key-exposure 02): Key visible, Key hidden, Not known ----------

/// Put `hex` on the fake chain in a block of its own; its txid.
fn put_mined(chain: &SharedChain, hex: &str) -> String {
    let mut c = chain.lock().unwrap();
    let txid = c.add_tx(hex);
    c.mine(Some(&txid));
    txid
}

/// Pay `sats` to `addr` in a block; the txid.
fn pay(chain: &SharedChain, addr: &str, sats: u64, tag: u8) -> String {
    put_mined(chain, &coinbase_to(addr, sats, tag).1)
}

/// An address that is not the source's.
fn foreign_address() -> String {
    wallet::derive_addresses(wallet::ScriptType::Wpkh, TPUB_NEW, Network::Regtest, &[0], 0, 1).unwrap()[0].clone()
}

/// How many times each method was asked for, by name.
fn requests_by_method(chain: &SharedChain) -> std::collections::BTreeMap<String, usize> {
    let mut by = std::collections::BTreeMap::new();
    for m in &chain.lock().unwrap().requests {
        *by.entry(m.clone()).or_insert(0) += 1;
    }
    by
}

/// Story 8: seeing exposure asks the read server for nothing beyond the normal scan. The
/// numbers were taken from the scan as it was BEFORE exposure existed (this test passed
/// unchanged then): one wpkh wallet with coins on three addresses, one of them spent from.
#[tokio::test]
async fn a_scan_asks_the_read_server_for_what_it_asked_before_exposure_existed() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, _state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_old(&base, &tok).await;
    pay(&chain, &old_address(0), 100_000, 1);
    pay(&chain, &old_address(1), 200_000, 2);
    let spent = pay(&chain, &old_address(2), 300_000, 3);
    pay(&chain, &old_address(2), 400_000, 4);
    put_mined(&chain, &make_raw_tx(&[(&spent, 0)], &[(foreign_address(), 299_000)]).1);
    chain.lock().unwrap().requests.clear();

    let (st, v) = api_post(&base, &tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!((st, v["utxos"].as_u64()), (200, Some(3)), "{v}");
    let asked: Vec<(String, usize)> = requests_by_method(&chain).into_iter().collect();
    assert_eq!(asked, [
        ("blockchain.block.header", 5),
        ("blockchain.block.headers", 1),
        ("blockchain.headers.subscribe", 1),
        // 60 receive and 50 change addresses, then the 3 addresses holding coins once more
        // for their usage counts.
        ("blockchain.scripthash.get_history", 113),
        ("blockchain.transaction.get", 5),
        ("blockchain.transaction.get_merkle", 5),
        ("server.ping", 2),
        ("server.version", 2),
    ].map(|(m, n)| (m.to_string(), n)));
}

/// `GET wallets/old/utxos`, one line per coin: its address, its sats, and its key exposure
/// (`Some(true)` Key visible, `Some(false)` Key hidden, `None` Not known). By sats.
async fn exposures(base: &str, tok: &str) -> Vec<(String, u64, Option<bool>)> {
    let coins = api_get(base, tok, "wallets/old/utxos").await;
    let mut out: Vec<_> = coins.as_array().unwrap().iter().map(|c| {
        assert!(c.get("key_visible").is_some(), "every coin answers its exposure: {c}");
        (c["address"].as_str().unwrap().to_string(), c["amount_sats"].as_u64().unwrap(), c["key_visible"].as_bool())
    }).collect();
    out.sort_by_key(|(_, sats, _)| *sats);
    out
}

async fn scan_source(base: &str, tok: &str) -> serde_json::Value {
    let (st, v) = api_post(base, tok, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    v
}

/// Stories 1, 4, 6 and decision 1: what each kind of history makes of a coin.
#[tokio::test]
async fn a_scan_says_of_each_coin_whether_its_key_is_visible() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, _state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    assert_eq!(import(&base, &tok, "old", serde_json::json!({"xpub": TPUB_OLD, "script_type": "all"})).await.status(), 200);
    let taproot = wallet::derive_addresses(wallet::ScriptType::Tr, TPUB_OLD, Network::Regtest, &[0], 0, 1).unwrap()[0].clone();
    // Address 0: received once. Address 1: received twice. Neither was spent from.
    pay(&chain, &old_address(0), 10_000, 1);
    pay(&chain, &old_address(1), 20_000, 2);
    pay(&chain, &old_address(1), 21_000, 3);
    // Address 2: one of its two coins was spent in a block. Address 3: in the mempool only.
    let spent = pay(&chain, &old_address(2), 90_000, 4);
    pay(&chain, &old_address(2), 30_000, 5);
    put_mined(&chain, &make_raw_tx(&[(&spent, 0)], &[(foreign_address(), 89_000)]).1);
    let spent = pay(&chain, &old_address(3), 91_000, 6);
    pay(&chain, &old_address(3), 40_000, 7);
    chain.lock().unwrap().add_tx(&make_raw_tx(&[(&spent, 0)], &[(foreign_address(), 90_000)]).1);
    // Address 4: its coin was spent together with one of address 5 by a transaction that was
    // then replaced by one spending only address 5's. The coin is unspent, its key was shown.
    let kept = pay(&chain, &old_address(4), 50_000, 8);
    let gone = pay(&chain, &old_address(5), 92_000, 9);
    chain.lock().unwrap().add_tx(&make_raw_tx(&[(&kept, 0), (&gone, 0)], &[(foreign_address(), 141_000)]).1);
    put_mined(&chain, &make_raw_tx(&[(&gone, 0)], &[(foreign_address(), 80_000)]).1);
    // Taproot: received once, never spent from.
    pay(&chain, &taproot, 60_000, 10);

    scan_source(&base, &tok).await;
    assert_eq!(exposures(&base, &tok).await, vec![
        (old_address(0), 10_000, Some(false)),
        (old_address(1), 20_000, Some(false)),
        (old_address(1), 21_000, Some(false)),
        (old_address(2), 30_000, Some(true)),
        (old_address(3), 40_000, Some(true)),
        (old_address(4), 50_000, Some(true)),
        (taproot, 60_000, Some(true)),
    ]);
    // What the "Reused address" flag reads is as before: two coins, two transactions.
    let coins = api_get(&base, &tok, "wallets/old/utxos").await;
    let twice = coins.as_array().unwrap().iter().find(|c| c["amount_sats"] == 20_000).unwrap();
    assert_eq!((twice["coins_on_address"].as_u64(), twice["address_history_count"].as_u64()), (Some(2), Some(2)), "{twice}");
}

/// Story 5: a multisig address that was spent from has shown its script.
#[tokio::test]
async fn a_multisig_coin_on_an_address_spent_from_reads_key_visible() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, _state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    let (st, v) = api_post(&base, &tok, "wallets/old/import-multisig",
        serde_json::json!({"descriptor": ms_source_text(&[0, 7, 42], 0, "/<0;1>/*")})).await;
    assert_eq!(st, 200, "{v}");
    let address = |i: usize| v["first_receive"][i].as_str().unwrap().to_string();
    pay(&chain, &address(0), 10_000, 1);
    let spent = pay(&chain, &address(1), 90_000, 2);
    pay(&chain, &address(1), 20_000, 3);
    put_mined(&chain, &make_raw_tx(&[(&spent, 0)], &[(foreign_address(), 89_000)]).1);

    scan_source(&base, &tok).await;
    assert_eq!(exposures(&base, &tok).await, vec![(address(0), 10_000, Some(false)), (address(1), 20_000, Some(true))]);
}

/// Stories 9 and 10: a coin whose exposure was never checked reads Not known, a scan fills
/// it in, an address spent from later changes at the next scan, and a key once seen stays
/// visible when the read server no longer shows the spend (a replaced transaction is
/// forgotten; a lagging server hides one).
#[tokio::test]
async fn exposure_is_filled_in_by_a_scan_and_follows_a_later_spend() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    import_old(&base, &tok).await;
    let first = pay(&chain, &old_address(0), 90_000, 1);
    pay(&chain, &old_address(0), 10_000, 2);
    pay(&chain, &old_address(1), 20_000, 3);
    scan_source(&base, &tok).await;
    forget_exposure(&state);
    assert_eq!(exposures(&base, &tok).await, vec![
        (old_address(0), 10_000, None), (old_address(1), 20_000, None), (old_address(0), 90_000, None)]);

    scan_source(&base, &tok).await;
    assert_eq!(exposures(&base, &tok).await, vec![
        (old_address(0), 10_000, Some(false)), (old_address(1), 20_000, Some(false)), (old_address(0), 90_000, Some(false))]);

    let spend = chain.lock().unwrap().add_tx(&make_raw_tx(&[(&first, 0)], &[(foreign_address(), 89_000)]).1);
    scan_source(&base, &tok).await;
    assert_eq!(exposures(&base, &tok).await, vec![(old_address(0), 10_000, Some(true)), (old_address(1), 20_000, Some(false))]);

    // The spend is replaced and forgotten: both coins of address 0 are unspent again, and
    // its key has been seen all the same.
    { let mut c = chain.lock().unwrap(); c.txs.remove(&spend); c.mempool.remove(&spend); }
    scan_source(&base, &tok).await;
    assert_eq!(exposures(&base, &tok).await, vec![
        (old_address(0), 10_000, Some(true)), (old_address(1), 20_000, Some(false)), (old_address(0), 90_000, Some(true))]);
}

/// The scheduler's own scan records exposure too, for coins it knows and for new ones; and
/// the plan's coin whose spend it has seen in the mempool reads Key visible.
#[tokio::test]
async fn the_beats_own_scan_records_exposure() {
    let chain = shared(FakeChain::new());
    let port = spawn_fake_chain(chain.clone());
    let (base, tok, state, _dir) = start_with_electrum(&format!("tcp://127.0.0.1:{port}")).await;
    let (_x, id, txid) = one_coin_plan_signed(&chain, &base, &tok, &state, 81).await;
    let spent = pay(&chain, &old_address(1), 90_000, 1);
    pay(&chain, &old_address(1), 10_000, 2);
    scan_source(&base, &tok).await;
    assert_eq!(exposures(&base, &tok).await, vec![
        (old_address(1), 10_000, Some(false)), (old_address(1), 90_000, Some(false)), (old_address(0), 500_000, Some(false))]);

    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!((st, &v["broadcasted"]), (200, &serde_json::json!([txid])), "{v}");
    put_mined(&chain, &make_raw_tx(&[(&spent, 0)], &[(foreign_address(), 89_000)]).1);
    pay(&chain, &old_address(2), 30_000, 3);
    let (st, v) = api_post(&base, &tok, "engine/tick", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(tx_watch(&state, id).0, "broadcasting", "sent, in no block yet: {v}");
    assert_eq!(exposures(&base, &tok).await, vec![
        (old_address(1), 10_000, Some(true)), (old_address(2), 30_000, Some(false)), (old_address(0), 500_000, Some(true))]);
}

/// Coins as a vault from before exposure was recorded holds them. No interface writes such
/// a row any more; that the upgrade leaves them so is the store's test.
fn forget_exposure(state: &Arc<AppState>) {
    state.store_guard().unwrap().conn().execute("UPDATE utxos SET key_visible = NULL", []).unwrap();
}

// ---------- D181: Download backup ----------

/// `GET /api/vault/backup`: the status, the headers and the body as they came.
async fn get_backup(base: &str, tok: &str) -> (u16, reqwest::header::HeaderMap, Vec<u8>) {
    let r = client().get(format!("{base}/api/vault/backup")).header("x-longship-token", tok).send().await.unwrap();
    (r.status().as_u16(), r.headers().clone(), r.bytes().await.unwrap().to_vec())
}

/// The files in a backup, by name, in the order the zip lists them.
fn unzip(bytes: Vec<u8>) -> Vec<(String, Vec<u8>)> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    (0..zip.len()).map(|i| {
        let mut f = zip.by_index(i).unwrap();
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut body).unwrap();
        (f.name().to_string(), body)
    }).collect()
}

/// Put a backup's files in a folder of their own and open the vault with its password, after
/// the database's own two checks: SQLCipher's over every encrypted page, SQLite's over the rest.
fn open_backup(bytes: Vec<u8>, password: &str) -> (Store, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let files = unzip(bytes);
    for (name, body) in &files { std::fs::write(dir.path().join(name), body).unwrap(); }
    let store = Store::open_existing(&dir.path().join(&files[0].0), password).unwrap();
    let bad_pages: Vec<String> = store.conn().prepare("PRAGMA cipher_integrity_check").unwrap()
        .query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
    assert!(bad_pages.is_empty(), "{bad_pages:?}");
    let check: String = store.conn().query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
    assert_eq!(check, "ok");
    (store, dir)
}

/// One zip with the vault's two files under their own names, and nothing else: not the saved
/// key, not its half-written form, not the list label, although all three lie beside them.
#[tokio::test]
async fn a_backup_is_the_vaults_two_files_and_nothing_else() {
    let (base, tok, state, vdir, _dir) = sending_vault_rig("my vault").await;
    // Lock saves the key while the plan sends; opening the vault again leaves it there.
    state.set_keep_sending_after_restart(true);
    assert_eq!(api_post(&base, &tok, "vault/lock", serde_json::json!({})).await.1["screen_locked"], true);
    assert_eq!(api_post(&base, &tok, "vault/open", serde_json::json!({"name": "my vault", "password": BG_PW})).await.0, 200);
    std::fs::write(vdir.join("my vault.db.resume.tmp"), b"half a key").unwrap();
    for beside in ["my vault.db.resume", "my vault.db.resume.tmp", "my vault.db.meta"] {
        assert!(vdir.join(beside).exists(), "{beside} lies beside the vault");
    }

    let (st, headers, body) = get_backup(&base, &tok).await;
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(headers["content-type"], "application/zip");
    assert_eq!(headers["cache-control"], "no-store");
    let name = headers["content-disposition"].to_str().unwrap();
    assert!(name.starts_with("attachment; filename=\"longship-backup-my_vault-regtest-") && name.ends_with(".zip\""), "{name}");
    let names: Vec<String> = unzip(body.clone()).into_iter().map(|f| f.0).collect();
    assert_eq!(names, ["my vault.db", "my vault.db.salt"]);
    let (copy, _copy_dir) = open_backup(body, BG_PW);
    let sends: i64 = copy.conn().query_row("SELECT count(*) FROM planned_txs WHERE state='signed'", [], |r| r.get(0)).unwrap();
    assert_eq!(sends, 1, "the signed send is in the backup");
}

/// The log says that a backup was downloaded, with no file name and no path, and so does the
/// diagnostic log. A refused request leaves no such line.
#[tokio::test]
async fn a_downloaded_backup_is_in_the_event_log_without_a_name() {
    let (base, tok, state, _vdir, _dir) = start_vault_rig("secretname").await;
    assert_eq!(client().get(format!("{base}/api/vault/backup")).send().await.unwrap().status(), 401, "no token");
    assert_eq!(events_of(&state, "vault.backup_downloaded"), 0);
    assert_eq!(get_backup(&base, &tok).await.0, 200);
    let detail: String = state.store_guard().unwrap().conn()
        .query_row("SELECT detail FROM events WHERE kind='vault.backup_downloaded'", [], |r| r.get(0)).unwrap();
    assert_eq!(detail, "a backup of this vault was downloaded: still encrypted, it opens with the vault's password");
    let diagnostic = api_get(&base, &tok, "events/export/diagnostic").await;
    assert!(diagnostic["events"].as_array().unwrap().iter().any(|e| e["kind"] == "vault.backup_downloaded"), "{diagnostic}");
}

/// The page of a vault that is no longer open gets no backup of the one that is, and with no
/// vault open there is nothing to download.
#[tokio::test]
async fn a_backup_needs_the_open_vault_and_its_session() {
    let (base, tok, state, a, b, _dir) = start_two_vaults().await;
    let rows = event_rows(&state);
    let (s, v) = send_as("GET", &base, &tok, "vault/backup", Some(&a), None).await;
    assert_eq!((s, v["error"].as_str()), (412, Some(REFUSED_OTHER_VAULT)));
    let (s, v) = send_as("GET", &base, &tok, "vault/backup", None, None).await;
    assert_eq!((s, v["error"].as_str()), (412, Some(REFUSED_NO_VAULT_NAMED)));
    assert_eq!(event_rows(&state), rows);
    assert_eq!(send_as("GET", &base, &tok, "vault/backup", Some(&b), None).await.0, 200);
    assert_eq!(send_as("POST", &base, &tok, "vault/lock", Some(&b), Some(serde_json::json!({}))).await.0, 200);
    let now = state.generation().to_string();
    let (s, v) = send_as("GET", &base, &tok, "vault/backup", Some(&now), None).await;
    assert_eq!((s, v["error"].as_str()), (409, Some("no vault open — open or create a vault first")));
}

/// Behind the locked screen, with the plan still sending, a backup waits for the password.
#[tokio::test]
async fn a_backup_is_refused_behind_the_locked_screen() {
    let (base, tok, state, _vdir, _dir) = sending_vault_rig("bg").await;
    assert_eq!(get_backup(&base, &tok).await.0, 200, "while the plan sends");
    assert_eq!(api_post(&base, &tok, "vault/lock", serde_json::json!({})).await.1["screen_locked"], true);
    assert_eq!(get_backup(&base, &tok).await.0, 423);
    assert_eq!(events_of(&state, "vault.backup_downloaded"), 1);
}

/// A backup taken while the vault is being written is one moment of it. The scheduler beats
/// (its own writes) and a second writer commits two rows at a time in transactions of many
/// pages; every backup opens, passes the database's checks and holds both rows or neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_taken_while_the_scheduler_writes_is_whole() {
    let (base, tok, state, _vdir, _dir) = sending_vault_rig("busy").await;
    server::scheduler::spawn(state.clone(), std::time::Duration::from_millis(20));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = std::thread::spawn({
        let (state, stop) = (state.clone(), stop.clone());
        move || {
            let mut n = 0;
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                {
                    let s = state.store_guard().unwrap();
                    let tx = s.conn().unchecked_transaction().unwrap();
                    for half in ["test.half_a", "test.half_b"] {
                        tx.execute("INSERT INTO events (kind, detail) VALUES (?1, hex(randomblob(20000)))", [half]).unwrap();
                    }
                    tx.commit().unwrap();
                }
                n += 1;
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            n
        }
    });
    let mut seen = Vec::new();
    for _ in 0..5 {
        let (st, _, body) = get_backup(&base, &tok).await;
        assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
        let (copy, _copy_dir) = open_backup(body, BG_PW);
        let count = |kind: &str| -> i64 {
            copy.conn().query_row("SELECT count(*) FROM events WHERE kind=?1", [kind], |r| r.get(0)).unwrap()
        };
        assert_eq!(count("test.half_a"), count("test.half_b"));
        seen.push(count("test.half_a"));
    }
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(writer.join().unwrap() > 5);
    assert!(seen.first() < seen.last(), "the vault was written between the backups: {seen:?}");
}
