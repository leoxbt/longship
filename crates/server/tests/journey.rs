//! Route edge cases for the redesigned screens (D104 / D105 test suite, layer `route-tests`).
//!
//! What this covers:
//! - `GET /plan/journey` — the Timeline's one call: the lifecycle of every transaction
//!   folded from the audit trail (`routes::plan_journey`, `TxJourney::apply`) over a
//!   seeded plan and seeded `tx.*` events in the exact shapes the app writes — the happy
//!   path, an external signature, strikes and the last error (hostile text passes through
//!   unchanged: escaping is the page's job), a retry that starts the fold over, re-sends,
//!   reorgs, conflicts, an old plan with no trail, another plan's events, malformed
//!   details, the plan's sends against the vault's checks, the row's columns winning over
//!   the trail, a 1000 × 6 fold timed, and the guards (401 / 404 / locked vault).
//! - The Overview's reads agreeing on one seeded plan: `/txs`, `/plan/detail`,
//!   `/engine/status`, `/setup/status`, `/events/sends`, `/plan/journey`.
//! - `/plan/preview` `dials` carrying what the pace chart reads, for both output shapes.
//! - `/events?annotate=true&level=…` counting what the run report (`/events/sends`) counts.
//!
//! Hermetic: an in-process server on an ephemeral port, a temp SQLCipher vault, no
//! network (the electrum URL is a refused port), no regtest, no device. Plans, rows and
//! events are written straight into the store; nothing here drives the scheduler.
//!
//! Run: `cargo test -p server --test journey` (each test is a fraction of a second; the
//! timed fold prints its time with `--nocapture`).

mod common;

use std::sync::Arc;

use server::AppState;
use store::Store;
use wallet::Network;

// ---------- the rig (the few helpers of tests/api.rs this file needs) ----------

/// A server whose electrum URL is a REFUSED port: every chain read fails fast, nothing
/// here needs one. Returns (base_url, token, shared state for seeding, temp-dir guard).
async fn start_offline() -> (String, String, Arc<AppState>, tempfile::TempDir) {
    start_offline_on(Network::Regtest).await
}

/// The same rig on a chosen network: the run report's Tor rules exempt regtest (plain
/// TCP is its configured path), so a test about those rules boots on signet.
async fn start_offline_on(network: Network) -> (String, String, Arc<AppState>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::new(
        store,
        network,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()),
            tor_enabled: Some(false),
            ..Default::default()
        },
    ));
    let base = serve(state.clone()).await;
    (base, tok, state, dir)
}

/// A server booted with no vault open (the shape every data route answers 409 on).
async fn start_locked() -> (String, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(
        Network::Regtest,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some("tcp://127.0.0.1:1".into()),
            tor_enabled: Some(false),
            ..Default::default()
        },
        dir.path().join("vaults"),
    ));
    let base = serve(state).await;
    (base, tok, dir)
}

async fn serve(state: Arc<AppState>) -> String {
    let app = common::router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://127.0.0.1:{port}")
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

/// The contact ledger (`chain::take_contacts`) is process-wide, and the run report counts
/// what is in it: a test that contacts a server (the price test) holds this for writing and
/// empties the ledger before letting go; every other request holds it for reading, so no
/// report ever sees another test's contact (a flaky `annotated_events…` count, 2026-10-30).
static CONTACTS: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

/// `GET /api/<path>` with the token: (status, body as JSON, or null when not JSON).
async fn api_get(base: &str, tok: &str, path: &str) -> (u16, serde_json::Value) {
    let _ledger = CONTACTS.read().await;
    api_get_unlocked(base, tok, path).await
}

async fn api_post(base: &str, tok: &str, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    let _ledger = CONTACTS.read().await;
    api_post_unlocked(base, tok, path, body).await
}

/// [`api_get`] for the test that holds [`CONTACTS`] for writing.
async fn api_get_unlocked(base: &str, tok: &str, path: &str) -> (u16, serde_json::Value) {
    let r = client().get(format!("{base}/api/{path}")).header("x-longship-token", tok).send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(serde_json::Value::Null))
}

async fn api_post_unlocked(base: &str, tok: &str, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    let r = client().post(format!("{base}/api/{path}")).header("x-longship-token", tok).json(&body).send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(serde_json::Value::Null))
}

/// The journey, asserted 200.
async fn journey(base: &str, tok: &str) -> serde_json::Value {
    let (st, j) = api_get(base, tok, "plan/journey").await;
    assert_eq!(st, 200, "GET /plan/journey: {j}");
    j
}

/// The transaction with this planned-tx id in a journey (or detail) payload.
fn tx_in(doc: &serde_json::Value, id: i64) -> &serde_json::Value {
    doc["txs"]
        .as_array()
        .and_then(|txs| txs.iter().find(|t| t["id"] == id))
        .unwrap_or_else(|| panic!("tx {id} missing from {}", doc["txs"]))
}

/// The two tpubs `tests/api.rs` imports (the old==new guard refuses one tpub for both).
const TPUB_OLD: &str = "tpubDCXZhr2gyU3AsjyhdMmLs8MWsyMTcnjRB5A1UYshxLwaLe6nc9QxFTLUEent47xh2RvUDQekahUW1A3Xr2iTjEsSQqeG3q3JW5YiV9Mrg6z";
const TPUB_NEW: &str = "tpubDDKt73GkzH3uet2VMDrbFDhsc6QsFFvL9UhyVvve7TXwLuwHfw2Dd1kF8se2mxnrFBXH19s8Mb4FLFCe8sbF9yHPiy1rzp9zjBzbquNmLbs";

async fn import_both_wallets(base: &str, tok: &str) {
    for (role, tpub) in [("old", TPUB_OLD), ("new", TPUB_NEW)] {
        let (st, v) = api_post(base, tok, &format!("wallets/{role}/import"),
            serde_json::json!({"xpub": tpub, "script_type": "wpkh", "label": null})).await;
        assert_eq!(st, 200, "import {role}: {v}");
    }
}

fn seed_utxo(state: &Arc<AppState>, outpoint: &str, sats: i64) {
    let s = state.store_guard().unwrap();
    s.conn().execute(
        "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
         VALUES (?1, 1, 'addr-' || ?1, 'wpkh', ?2, 10)",
        rusqlite::params![outpoint, sats],
    ).unwrap();
}

// ---------- seeding a plan, its rows and its trail ----------

/// A plan's anchor: the clock the seeded windows and events are laid against (a fixed
/// past instant, so nothing here depends on the wall clock).
const T0: i64 = 1_760_000_000;

/// A fake txid: 64 hex characters that differ per planned tx.
fn txid_of(id: i64) -> String {
    format!("{id:064x}")
}

/// A plan of `n` transactions straight in the store, windows one hour apart from
/// `created_at` (all 0 when `created_at` is 0: the pre-D55 shape), amounts persisted the
/// way a built row has them. Returns (plan_id, planned-tx ids in seq order).
fn seed_plan(state: &Arc<AppState>, n: usize, created_at: i64, started_at: Option<i64>) -> (i64, Vec<i64>) {
    let s = state.store_guard().unwrap();
    let conn = s.conn();
    conn.execute(
        "INSERT INTO plans (dial, status, created_at, started_at, privacy_score, notes)
         VALUES (3, 'approved', ?1, ?2, 0.8, 'seeded by tests/journey.rs')",
        rusqlite::params![created_at, started_at],
    ).unwrap();
    let plan_id = conn.last_insert_rowid();
    conn.execute_batch("BEGIN").unwrap();
    let mut ids = Vec::with_capacity(n);
    {
        let mut ins = conn.prepare(
            "INSERT INTO planned_txs (plan_id, seq, spec, state, not_before, not_after, input_sats, fee_sats)
             VALUES (?1, ?2, ?3, 'queued', ?4, ?5, ?6, ?7)").unwrap();
        for seq in 0..n {
            let (open, close) = if created_at == 0 {
                (0, 0)
            } else {
                let open = created_at + 600 + seq as i64 * 3600;
                (open, open + 1800)
            };
            let input = 100_000 + seq as i64 * 1_000;
            let fee = 500 + seq as i64;
            let spec = serde_json::json!({
                "seq": seq,
                "inputs": [format!("{:064x}:{}", 0xabc0 + seq, 0)],
                "is_two_input_exception": false,
                "outputs": [{"amount_sats": input - fee, "to_address": format!("bcrt1qseed{seq}")}],
                "fee_band_sat_per_vb": [4.0, 6.0],
                "not_before": open, "not_after": close,
            });
            ins.execute(rusqlite::params![plan_id, seq as i64, spec.to_string(), open, close, input, fee]).unwrap();
            ids.push(conn.last_insert_rowid());
        }
    }
    conn.execute_batch("COMMIT").unwrap();
    (plan_id, ids)
}

/// The columns of a planned-tx row the journey reads back ("the row wins").
#[derive(Default)]
struct Row<'a> {
    state: &'a str,
    txid: bool,
    height: Option<i64>,
    confirmations: i64,
    strikes: i64,
    resends: i64,
    last_resent: Option<i64>,
}

fn set_row(state: &Arc<AppState>, id: i64, row: Row<'_>) {
    let s = state.store_guard().unwrap();
    s.conn().execute(
        "UPDATE planned_txs SET state=?2, txid=?3, confirmed_height=?4, confirmations=?5,
                broadcast_failures=?6, rebroadcast_count=?7, last_rebroadcast_ts=?8
         WHERE id=?1",
        rusqlite::params![id, row.state, row.txid.then(|| txid_of(id)), row.height, row.confirmations,
                          row.strikes, row.resends, row.last_resent],
    ).unwrap();
}

/// One audit-trail row at an explicit time (`detail` NULL when `None`).
fn ev(state: &Arc<AppState>, kind: &str, detail: Option<&str>, at: i64) {
    let s = state.store_guard().unwrap();
    s.conn().execute(
        "INSERT INTO events (kind, detail, created_at) VALUES (?1, ?2, ?3)",
        rusqlite::params![kind, detail, at],
    ).unwrap();
}

/// A route the way `scheduler::SendRoute::fields` writes it.
fn route(via: &str, kind: &str, tor: bool, own_circuit: Option<&str>) -> String {
    let mut f = format!("via={via} via_kind={kind}");
    if kind == "pool" {
        f.push_str(" pool=5");
    }
    f.push_str(&format!(" tor={}", if tor { "yes" } else { "no" }));
    match own_circuit {
        Some(tag) => f.push_str(&format!(" own_circuit=yes circuit_tag={tag}")),
        None => f.push_str(" own_circuit=no"),
    }
    f.push_str(" newnym=off");
    if kind == "pool" {
        f.push_str(" prev_via=none");
    }
    f.push_str(" skipped=0 connect_ms=812");
    f
}

/// The route of a pool send over Tor on its own circuit — the one that passes every check.
fn good_route(n: usize) -> String {
    route(&format!("server{n}.onion:50001"), "pool", true, Some(&format!("tag{n:04}")))
}

/// A `tx.broadcast` detail the way the scheduler writes it: the id and txid, the route,
/// then `scheduler::send_context_fields`.
fn broadcast_detail(id: i64, route: &str, sent_at: i64, window: (i64, i64), failures_before: i64) -> String {
    format!(
        "id={id} txid={} {route} sent_at={sent_at} since_prev_send=none window={}..{} trigger=scheduler failures_before={failures_before}",
        txid_of(id), window.0, window.1,
    )
}

/// The planned window of a seeded row.
fn window_of(state: &Arc<AppState>, id: i64) -> (i64, i64) {
    let s = state.store_guard().unwrap();
    s.conn().query_row("SELECT not_before, not_after FROM planned_txs WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
}

/// The whole happy path for one row, at `t + k` seconds per step; returns the times
/// (built, signed, sent, mempool_check, confirming, confirmed).
fn seed_happy_path(state: &Arc<AppState>, id: i64, t: i64, route: &str) -> [i64; 6] {
    let txid = txid_of(id);
    let w = window_of(state, id);
    let times = [t, t + 10, t + 20, t + 30, t + 40, t + 50];
    ev(state, "tx.built", Some(&format!("id={id}")), times[0]);
    ev(state, "tx.signed_trezor", Some(&format!("id={id} txid={txid}")), times[1]);
    ev(state, "tx.broadcast", Some(&broadcast_detail(id, route, times[2], w, 0)), times[2]);
    ev(state, "tx.mempool_check", Some(&format!("id={id} txid={txid} result=still_known {route} — asked whether the server still holds the transaction")), times[3]);
    ev(state, "tx.confirming", Some(&format!("id={id} txid={txid} height=100 confirmations=1/1 — seen in a block")), times[4]);
    ev(state, "tx.confirmed", Some(&format!("id={id} txid={txid} height=100 confirmations=1 depth=1")), times[5]);
    times
}

// ---------- GET /plan/journey ----------

/// Built → signed on the device → sent (every route field) → mempool check → in a block →
/// confirmed → watched six blocks: every field of the journey carries the right time or
/// value, the plan-level depth and watch, and the send is listed with its checks passing.
#[tokio::test]
async fn journey_folds_the_full_happy_path_into_every_field() {
    let (base, tok, state, _dir) = start_offline().await;
    let (plan_id, ids) = seed_plan(&state, 2, T0, Some(T0 + 100));
    let (a, b) = (ids[0], ids[1]);
    let route_a = good_route(1);
    let ta = seed_happy_path(&state, a, T0 + 1_000, &route_a);
    set_row(&state, a, Row { state: "confirmed", txid: true, height: Some(100), confirmations: 6, ..Row::default() });
    // The second row is three blocks in: confirmed, watch not done.
    let tb = seed_happy_path(&state, b, T0 + 5_000, &good_route(2));
    set_row(&state, b, Row { state: "confirmed", txid: true, height: Some(103), confirmations: 3, ..Row::default() });
    {
        // The trail speaks of block 103 for b.
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE events SET detail = replace(detail, 'height=100', 'height=103') WHERE detail LIKE 'id=' || ?1 || ' %'", [b]).unwrap();
    }

    let j = journey(&base, &tok).await;
    // The plan as /plan/detail reports it, plus the two plan-level constants.
    assert_eq!(j["plan_id"], plan_id);
    assert_eq!(j["tx_count"], 2);
    assert_eq!(j["plan_status"], "approved");
    assert_eq!(j["is_current"], true);
    assert_eq!(j["started_at"], T0 + 100);
    assert_eq!(j["plan_created_at"], T0);
    assert_eq!(j["confirmation_depth"], 1, "regtest depth");
    assert_eq!(j["watch_blocks"], 6, "D101 watch");
    assert_eq!(j["amounts_complete"], true);
    assert_eq!(j["total_fee_sats"], 500 + 501);

    let t = tx_in(&j, a);
    let (open, close) = window_of(&state, a);
    assert_eq!(t["seq"], 0);
    assert_eq!(t["state"], "confirmed");
    assert_eq!(t["txid"], txid_of(a));
    assert_eq!(t["amounts_source"], "persisted");
    assert_eq!(t["input_sats"], 100_000);
    assert_eq!(t["fee_sats"], 500);
    assert_eq!(t["window"], serde_json::json!({"open": open, "close": close}));
    assert_eq!(t["built_at"], ta[0]);
    assert_eq!(t["signed_at"], ta[1]);
    assert_eq!(t["sent_at"], ta[2]);
    assert_eq!(t["mempool_at"], ta[2], "accepted = the send");
    assert_eq!(t["sent_via"], "server1.onion:50001");
    assert_eq!(t["sent_via_kind"], "pool");
    assert_eq!(t["sent_over_tor"], true);
    assert_eq!(t["own_circuit"], true);
    assert_eq!(t["circuit_tag"], "tag0001");
    assert_eq!(t["mempool_checked_at"], ta[3]);
    assert_eq!(t["mempool_check"], "still_known");
    assert_eq!(t["block"], serde_json::json!({"height": 100, "at": ta[4]}), "the block's time is the confirming beat");
    assert_eq!(t["confirmed_at"], ta[5]);
    assert_eq!(t["confirmations"], 6, "the row's last verified depth");
    assert_eq!(t["depth"], 1);
    assert_eq!(t["watched"], serde_json::json!({"done": true, "blocks_seen": 6, "blocks": 6}));
    for quiet in ["failed_at", "last_error", "last_resent_at", "reorg_suspected_at", "conflict"] {
        assert!(t[quiet].is_null(), "{quiet} should be null on a clean path: {t}");
    }
    assert_eq!(t["attempts_failed"], 0);
    assert_eq!(t["resends"], 0);
    assert_eq!(t["reorgs"], 0);
    assert_eq!(t["retries"], 0);

    let t = tx_in(&j, b);
    assert_eq!(t["block"], serde_json::json!({"height": 103, "at": tb[4]}));
    assert_eq!(t["confirmed_at"], tb[5]);
    assert_eq!(t["watched"], serde_json::json!({"done": false, "blocks_seen": 3, "blocks": 6}));

    // The plan's sends, oldest first, with the report's checks.
    let sends = j["sends"].as_array().unwrap();
    assert_eq!(sends.len(), 2, "{}", j["sends"]);
    assert_eq!(sends[0]["tx"], a);
    assert_eq!(sends[0]["what"], "send");
    assert_eq!(sends[0]["server"], "server1.onion:50001");
    assert_eq!(sends[0]["over_tor"], true);
    assert_eq!(sends[0]["own_circuit"], true);
    assert_eq!(sends[0]["sent_inside_window"], true);
    assert_eq!(sends[0]["txid"], txid_of(a));
    assert_eq!(sends[1]["tx"], b);
    assert_eq!(sends[1]["same_server_as_previous_send"], false);
    assert_eq!(j["checks"]["sends"], 2);
    assert_eq!(j["checks"]["all_good"], true, "{}", j["checks"]);
    assert_eq!(j["checks"]["needs_attention"], false);
}

/// A signature that arrived from outside (`tx.signed` from an older build, `tx.held` from
/// a submitted PSBT) dates `signed_at` exactly like a device signature; the latest of the
/// signing events is the one the Timeline shows.
#[tokio::test]
async fn journey_dates_an_external_signature_like_a_device_one() {
    let (base, tok, state, _dir) = start_offline().await;
    let (_, ids) = seed_plan(&state, 3, T0, None);
    let (dev, ext, old) = (ids[0], ids[1], ids[2]);
    ev(&state, "tx.built", Some(&format!("id={dev}")), T0 + 1);
    ev(&state, "tx.signed_trezor", Some(&format!("id={dev} txid={}", txid_of(dev))), T0 + 2);
    ev(&state, "tx.built", Some(&format!("id={ext}")), T0 + 3);
    ev(&state, "tx.held", Some(&format!("id={ext} txid={}", txid_of(ext))), T0 + 4);
    ev(&state, "tx.signed", Some(&format!("id={old} txid={}", txid_of(old))), T0 + 5);
    for id in [dev, ext, old] {
        set_row(&state, id, Row { state: "signed", txid: true, ..Row::default() });
    }
    let j = journey(&base, &tok).await;
    assert_eq!(tx_in(&j, dev)["signed_at"], T0 + 2);
    assert_eq!(tx_in(&j, ext)["signed_at"], T0 + 4);
    assert_eq!(tx_in(&j, ext)["built_at"], T0 + 3);
    assert_eq!(tx_in(&j, old)["signed_at"], T0 + 5);
    assert!(tx_in(&j, old)["built_at"].is_null(), "no tx.built on record");
    for id in [dev, ext, old] {
        let t = tx_in(&j, id);
        assert!(t["sent_at"].is_null() && t["block"].is_null() && t["confirmed_at"].is_null(), "{t}");
        assert!(t["confirmations"].is_null(), "not in a block: {t}");
        assert!(t["watched"].is_null(), "only confirmed rows are watched: {t}");
    }
}

/// Three failed attempts then the give-up: the strike count comes from the row, the
/// failure time and the last error from the trail — the error text exactly as the server
/// sent it, tags and all (the page escapes; the route must not alter evidence).
#[tokio::test]
async fn journey_counts_strikes_and_keeps_the_last_error_verbatim() {
    let (base, tok, state, _dir) = start_offline().await;
    let (_, ids) = seed_plan(&state, 2, T0, Some(T0));
    let (a, b) = (ids[0], ids[1]);
    let w = window_of(&state, a);
    ev(&state, "tx.built", Some(&format!("id={a}")), T0 + 1);
    ev(&state, "tx.signed_trezor", Some(&format!("id={a} txid={}", txid_of(a))), T0 + 2);
    let errors = [
        "connection refused by 10.0.0.1:50001",
        "<b>bold</b> & <script>alert(1)</script> \"quoted\" = equals",
        "timed out after 30 s",
    ];
    for (n, err) in errors.iter().enumerate() {
        let detail = format!("id={a} strike={}/3 {} sent_at={} since_prev_send=none window={}..{} trigger=scheduler failures_before={n} error={err}",
            n + 1, good_route(n), T0 + 100 + n as i64, w.0, w.1);
        ev(&state, "tx.broadcast_attempt_failed", Some(&detail), T0 + 100 + n as i64);
    }
    let gave_up = T0 + 200;
    ev(&state, "tx.broadcast_failed", Some(&format!(
        "id={a} strikes=3 last_error=<b>final</b> & 'last' — isolated so the rest of the plan continues. Its signed bytes WERE handed to the server")), gave_up);
    set_row(&state, a, Row { state: "failed", txid: true, strikes: 3, ..Row::default() });

    // b: the give-up line without `last_error=` falls back to the last attempt's error.
    ev(&state, "tx.broadcast_attempt_failed", Some(&format!("id={b} strike=3/3 {} error=server said no", good_route(9))), T0 + 300);
    ev(&state, "tx.broadcast_failed", Some(&format!("id={b} strikes=3")), T0 + 301);
    set_row(&state, b, Row { state: "failed", txid: true, strikes: 3, ..Row::default() });

    let j = journey(&base, &tok).await;
    let t = tx_in(&j, a);
    assert_eq!(t["state"], "failed");
    assert_eq!(t["attempts_failed"], 3);
    assert_eq!(t["failed_at"], gave_up);
    assert_eq!(t["last_error"], "<b>final</b> & 'last'", "verbatim, the note after the dash dropped: {t}");
    assert!(t["sent_at"].is_null(), "a failed attempt is not a send: {t}");
    assert!(t["block"].is_null() && t["confirmed_at"].is_null() && t["watched"].is_null(), "{t}");
    let t = tx_in(&j, b);
    assert_eq!(t["last_error"], "server said no");
    assert_eq!(t["failed_at"], T0 + 301);
    // Failed attempts are not sends: nothing listed, nothing to check.
    assert_eq!(j["sends"].as_array().unwrap().len(), 0);
    assert_eq!(j["checks"]["sends"], 0);
}

/// `tx.retried` starts the lifecycle over: the failure history before it is gone from the
/// fold (the row's strike counter was reset by the retry), the retry is counted, and the
/// send and confirmation that follow are the ones shown.
#[tokio::test]
async fn journey_starts_over_after_a_retry_and_the_later_success_wins() {
    let (base, tok, state, _dir) = start_offline().await;
    let (_, ids) = seed_plan(&state, 1, T0, Some(T0));
    let a = ids[0];
    let w = window_of(&state, a);
    ev(&state, "tx.built", Some(&format!("id={a}")), T0 + 1);
    ev(&state, "tx.signed_trezor", Some(&format!("id={a} txid={}", txid_of(a))), T0 + 2);
    for n in 1..=3 {
        ev(&state, "tx.broadcast_attempt_failed", Some(&format!("id={a} strike={n}/3 {} error=refused #{n}", good_route(n as usize))), T0 + 10 + n);
    }
    ev(&state, "tx.broadcast_failed", Some(&format!("id={a} strikes=3 last_error=refused #3 — isolated")), T0 + 20);
    ev(&state, "tx.retried", Some(&format!("id={a} to=signed")), T0 + 30);
    // The second attempt: a send that went through, a block, depth.
    ev(&state, "tx.broadcast", Some(&broadcast_detail(a, &good_route(4), T0 + 40, w, 0)), T0 + 40);
    ev(&state, "tx.confirming", Some(&format!("id={a} txid={} height=120 confirmations=1/1", txid_of(a))), T0 + 50);
    ev(&state, "tx.confirmed", Some(&format!("id={a} txid={} height=120 confirmations=1 depth=1", txid_of(a))), T0 + 60);
    set_row(&state, a, Row { state: "confirmed", txid: true, height: Some(120), confirmations: 1, strikes: 0, ..Row::default() });

    let j = journey(&base, &tok).await;
    let t = tx_in(&j, a);
    assert_eq!(t["retries"], 1);
    assert_eq!(t["attempts_failed"], 0, "the row's counter after the retry");
    assert!(t["failed_at"].is_null(), "the failure before the retry is history: {t}");
    assert!(t["last_error"].is_null(), "{t}");
    assert!(t["built_at"].is_null() && t["signed_at"].is_null(), "the retry put it back to signed by hand — no new build or signature on record: {t}");
    assert_eq!(t["sent_at"], T0 + 40);
    assert_eq!(t["sent_via"], "server4.onion:50001");
    assert_eq!(t["block"], serde_json::json!({"height": 120, "at": T0 + 50}));
    assert_eq!(t["confirmed_at"], T0 + 60);
    assert_eq!(t["watched"], serde_json::json!({"done": false, "blocks_seen": 1, "blocks": 6}));
    // Two retries, each wiping the slate.
    ev(&state, "tx.retried", Some(&format!("id={a} to=queued")), T0 + 70);
    let j = journey(&base, &tok).await;
    let t = tx_in(&j, a);
    assert_eq!(t["retries"], 2);
    assert!(t["sent_at"].is_null() && t["confirmed_at"].is_null() && t["sent_via"].is_null(), "{t}");
}

/// A transaction that left the mempool and was sent again: `resends` and
/// `last_resent_at` come from the row; every send and re-send is in `sends` in order and
/// the checks count them all.
#[tokio::test]
async fn journey_counts_resends_from_the_row_and_dates_the_last_one() {
    let (base, tok, state, _dir) = start_offline().await;
    let (_, ids) = seed_plan(&state, 1, T0, Some(T0));
    let a = ids[0];
    let w = window_of(&state, a);
    let t0 = w.0; // sent inside its window; the re-sends come later
    ev(&state, "tx.broadcast", Some(&broadcast_detail(a, &good_route(1), t0 + 10, w, 0)), t0 + 10);
    ev(&state, "tx.mempool_check", Some(&format!("id={a} txid={} result=gone {}", txid_of(a), good_route(2))), t0 + 20);
    for attempt in 1..=2 {
        let detail = format!("id={a} txid={} attempt={attempt} {} sent_at={} since_prev_send=10 window={}..{} trigger=rebroadcast failures_before=0 — the transaction was no longer in the mempool",
            txid_of(a), good_route(2 + attempt), t0 + 100 * attempt as i64, w.0, w.1);
        ev(&state, "tx.rebroadcast", Some(&detail), t0 + 100 * attempt as i64);
    }
    set_row(&state, a, Row { state: "broadcasting", txid: true, resends: 2, last_resent: Some(t0 + 200), ..Row::default() });

    let j = journey(&base, &tok).await;
    let t = tx_in(&j, a);
    assert_eq!(t["sent_at"], t0 + 10, "the first send: a re-send does not move it");
    assert_eq!(t["sent_via"], "server1.onion:50001");
    assert_eq!(t["resends"], 2);
    assert_eq!(t["last_resent_at"], t0 + 200);
    assert_eq!(t["mempool_checked_at"], t0 + 20);
    assert_eq!(t["mempool_check"], "gone");
    assert!(t["block"].is_null() && t["confirmations"].is_null() && t["watched"].is_null(), "still on the network: {t}");
    let sends = j["sends"].as_array().unwrap();
    assert_eq!(sends.iter().map(|s| s["what"].as_str().unwrap()).collect::<Vec<_>>(), ["send", "re-send", "re-send"]);
    assert!(sends.iter().all(|s| s["tx"] == a));
    assert!(sends[1]["sent_inside_window"].is_null(), "the window binds the first send only: {}", sends[1]);
    assert_eq!(j["checks"]["sends"], 3);
    assert_eq!(j["checks"]["different_servers_used"], 3);
    assert_eq!(j["checks"]["all_good"], true, "{}", j["checks"]);
}

/// A reorg: suspected (the record stays confirmed, the time is kept), then re-confirmed
/// in a new block (the block moves, the reorg is counted); and a reorg that sent the row
/// back to the network (the block is gone, so is the confirmation time).
#[tokio::test]
async fn journey_tracks_reorgs_and_moves_the_block_with_them() {
    let (base, tok, state, _dir) = start_offline().await;
    let (_, ids) = seed_plan(&state, 2, T0, Some(T0));
    let (a, b) = (ids[0], ids[1]);
    let w = window_of(&state, a);
    for (id, t) in [(a, T0), (b, T0 + 1_000)] {
        ev(&state, "tx.broadcast", Some(&broadcast_detail(id, &good_route(id as usize), t + 10, w, 0)), t + 10);
        ev(&state, "tx.confirming", Some(&format!("id={id} txid={} height=100 confirmations=1/1", txid_of(id))), t + 20);
        ev(&state, "tx.confirmed", Some(&format!("id={id} txid={} height=100 confirmations=1 depth=1", txid_of(id))), t + 30);
    }
    // a: suspected, then found again three blocks on.
    ev(&state, "tx.reorg_suspected", Some(&format!("id={a} txid={} height=100 block=aa chain_block_at_height=bb — the block this CONFIRMED transaction was recorded in is no longer the verified chain's block", txid_of(a))), T0 + 40);
    ev(&state, "tx.reconfirmed", Some(&format!("id={a} txid={} was_height=100 was_block=aa height=103 block=cc confirmations=2 — in a new verified block", txid_of(a))), T0 + 50);
    set_row(&state, a, Row { state: "confirmed", txid: true, height: Some(103), confirmations: 2, ..Row::default() });
    // b: its block left the chain while it was confirming — back to broadcasting.
    ev(&state, "tx.reorged", Some(&format!("id={b} txid={} — the block that held this tx is no longer in the chain (reorg); back to broadcasting", txid_of(b))), T0 + 1_040);
    set_row(&state, b, Row { state: "broadcasting", txid: true, height: None, confirmations: 0, ..Row::default() });

    let j = journey(&base, &tok).await;
    let t = tx_in(&j, a);
    assert_eq!(t["reorgs"], 1);
    assert_eq!(t["reorg_suspected_at"], T0 + 40);
    assert_eq!(t["block"], serde_json::json!({"height": 103, "at": T0 + 50}), "the new block, dated by the reconfirmation");
    assert_eq!(t["confirmed_at"], T0 + 30, "the record stayed confirmed throughout");
    assert_eq!(t["confirmations"], 2);
    assert_eq!(t["watched"], serde_json::json!({"done": false, "blocks_seen": 2, "blocks": 6}));
    let t = tx_in(&j, b);
    assert_eq!(t["reorgs"], 1);
    assert!(t["reorg_suspected_at"].is_null());
    assert!(t["block"].is_null(), "no block any more: {t}");
    assert!(t["confirmed_at"].is_null() && t["confirmations"].is_null() && t["watched"].is_null(), "{t}");
    assert_eq!(t["sent_at"], T0 + 1_010, "the send stands");
}

/// Every conflict event names the last word: `conflict{kind, at}` is the newest of
/// `tx.conflicted` / `tx.contested` / `tx.conflict_won` / `tx.conflict_lost`.
#[tokio::test]
async fn journey_names_the_last_conflict_event() {
    let (base, tok, state, _dir) = start_offline().await;
    let (_, ids) = seed_plan(&state, 3, T0, Some(T0));
    let (won, lost, open) = (ids[0], ids[1], ids[2]);
    let w = window_of(&state, won);
    for (n, id) in ids.iter().enumerate() {
        ev(&state, "tx.broadcast", Some(&broadcast_detail(*id, &good_route(n), T0 + 10, w, 0)), T0 + 10);
    }
    ev(&state, "tx.contested", Some(&format!("id={won} our={} — the server reports an unconfirmed tx ff spending input x alongside ours", txid_of(won))), T0 + 20);
    ev(&state, "tx.conflicted", Some(&format!("id={won} our={} input also spent by unconfirmed tx ff", txid_of(won))), T0 + 30);
    ev(&state, "tx.conflict_won", Some(&format!("id={won} txid={} height=100 — the competing spend was evicted and OUR tx confirmed at depth", txid_of(won))), T0 + 40);
    ev(&state, "tx.confirmed", Some(&format!("id={won} txid={} height=100 confirmations=1 depth=1", txid_of(won))), T0 + 40);
    set_row(&state, won, Row { state: "confirmed", txid: true, height: Some(100), confirmations: 1, ..Row::default() });
    ev(&state, "tx.conflicted", Some(&format!("id={lost} our={} input also spent by unconfirmed tx ee", txid_of(lost))), T0 + 50);
    ev(&state, "tx.conflict_lost", Some(&format!("id={lost} our={} foreign=ee height=101 — a competing spend confirmed instead of ours", txid_of(lost))), T0 + 60);
    set_row(&state, lost, Row { state: "conflicted", txid: true, ..Row::default() });
    ev(&state, "tx.contested", Some(&format!("id={open} our={} — WARNING ONLY", txid_of(open))), T0 + 70);
    set_row(&state, open, Row { state: "broadcasting", txid: true, ..Row::default() });

    let j = journey(&base, &tok).await;
    assert_eq!(tx_in(&j, won)["conflict"], serde_json::json!({"kind": "conflict_won", "at": T0 + 40}));
    assert_eq!(tx_in(&j, won)["confirmed_at"], T0 + 40);
    assert_eq!(tx_in(&j, won)["block"], serde_json::json!({"height": 100, "at": T0 + 40}), "straight to depth: the block's time is the confirmation");
    assert_eq!(tx_in(&j, lost)["conflict"], serde_json::json!({"kind": "conflict_lost", "at": T0 + 60}));
    assert_eq!(tx_in(&j, lost)["state"], "conflicted");
    assert!(tx_in(&j, lost)["watched"].is_null() && tx_in(&j, lost)["confirmations"].is_null());
    assert_eq!(tx_in(&j, open)["conflict"], serde_json::json!({"kind": "contested", "at": T0 + 70}));
}

/// A plan written before the trail carried these events (or whose trail was pruned), with
/// the pre-D55 `created_at = 0` and zero windows: every lifecycle field is null, nothing
/// panics, and the plan-level timing degrades the way `/plan/detail` does.
#[tokio::test]
async fn journey_of_an_old_plan_with_no_trail_is_all_nulls() {
    let (base, tok, state, _dir) = start_offline().await;
    let (plan_id, ids) = seed_plan(&state, 3, 0, None);
    set_row(&state, ids[1], Row { state: "confirmed", txid: true, height: Some(7), confirmations: 9, ..Row::default() });
    set_row(&state, ids[2], Row { state: "confirming", txid: true, height: None, confirmations: 0, ..Row::default() });
    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let j = journey(&base, &tok).await;
    assert_eq!(j["plan_id"], plan_id);
    assert_eq!(j["plan_created_at"], 0);
    assert!(j["started_at"].is_null());
    assert_eq!(j["end_unix"], 0);
    assert_eq!(j["duration_secs"], 0);
    assert!(j["start_unix"].as_i64().unwrap() >= before, "no planned window → start is now: {}", j["start_unix"]);
    assert_eq!(j["sends"].as_array().unwrap().len(), 0);
    assert_eq!(j["checks"]["sends"], 0);
    assert!(j["checks"]["summary"].as_str().unwrap().contains("No transaction has been sent"), "{}", j["checks"]);
    let nulls = ["built_at", "signed_at", "sent_at", "sent_via", "sent_via_kind", "sent_over_tor", "own_circuit",
                 "circuit_tag", "mempool_at", "mempool_checked_at", "mempool_check", "failed_at", "last_error",
                 "last_resent_at", "reorg_suspected_at", "conflict"];
    for id in &ids {
        let t = tx_in(&j, *id);
        for key in nulls {
            assert!(t[key].is_null(), "tx {id} {key} = {} without a trail", t[key]);
        }
        assert_eq!(t["window"], serde_json::json!({"open": 0, "close": 0}));
        assert_eq!(t["attempts_failed"], 0);
        assert_eq!(t["resends"], 0);
        assert_eq!(t["reorgs"], 0);
        assert_eq!(t["retries"], 0);
        assert_eq!(t["depth"], 1);
    }
    assert!(tx_in(&j, ids[0])["block"].is_null() && tx_in(&j, ids[0])["watched"].is_null() && tx_in(&j, ids[0])["confirmations"].is_null());
    // Confirmed with a block on the row but no trail: the height stands, its time is unknown.
    assert_eq!(tx_in(&j, ids[1])["block"], serde_json::json!({"height": 7, "at": null}));
    assert!(tx_in(&j, ids[1])["confirmed_at"].is_null());
    assert_eq!(tx_in(&j, ids[1])["confirmations"], 9);
    assert_eq!(tx_in(&j, ids[1])["watched"], serde_json::json!({"done": true, "blocks_seen": 9, "blocks": 6}));
    // Confirming with no height recorded: no block to show, the depth is still reported.
    assert!(tx_in(&j, ids[2])["block"].is_null());
    assert_eq!(tx_in(&j, ids[2])["confirmations"], 0);
}

/// Events whose `id=` is another plan's transaction (or no transaction at all) do not
/// touch this plan's rows, and the sends listed are this plan's alone.
#[tokio::test]
async fn journey_ignores_events_that_belong_to_another_plan() {
    let (base, tok, state, _dir) = start_offline().await;
    let (old_plan, old_ids) = seed_plan(&state, 2, T0 - 100_000, Some(T0 - 100_000));
    let w = window_of(&state, old_ids[0]);
    for (n, id) in old_ids.iter().enumerate() {
        seed_happy_path(&state, *id, T0 - 90_000 + n as i64 * 100, &good_route(n));
        set_row(&state, *id, Row { state: "confirmed", txid: true, height: Some(50), confirmations: 9, ..Row::default() });
    }
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE plans SET status='completed' WHERE id=?1", [old_plan]).unwrap();
    }
    let (new_plan, new_ids) = seed_plan(&state, 2, T0, None);
    // A tx id that exists in no plan, and a row of the new plan with nothing on record.
    ev(&state, "tx.broadcast", Some(&broadcast_detail(999_999, &good_route(7), T0 + 5, w, 0)), T0 + 5);
    ev(&state, "tx.confirmed", Some("id=999999 txid=00 height=1 confirmations=1 depth=1"), T0 + 6);
    set_row(&state, new_ids[0], Row { state: "signed", txid: true, ..Row::default() });

    let j = journey(&base, &tok).await;
    assert_eq!(j["plan_id"], new_plan, "the latest plan");
    assert_eq!(j["is_current"], true);
    for id in &new_ids {
        let t = tx_in(&j, *id);
        for key in ["built_at", "signed_at", "sent_at", "sent_via", "block", "confirmed_at", "conflict"] {
            assert!(t[key].is_null(), "tx {id} {key} = {} came from another plan's trail", t[key]);
        }
    }
    assert!(j["txs"].as_array().unwrap().iter().all(|t| !old_ids.contains(&t["id"].as_i64().unwrap())));
    assert_eq!(j["sends"].as_array().unwrap().len(), 0, "the old plan's sends and the orphan are not this plan's: {}", j["sends"]);
    // The checks are the vault's (the doc comment says so): they still count every send.
    assert_eq!(j["checks"]["sends"], 3, "{}", j["checks"]);
    let (_, report) = api_get(&base, &tok, "events/sends").await;
    assert_eq!(j["checks"], report["checks"], "the same checks /events/sends shows");
}

/// Malformed details — a non-numeric id, no detail, an empty value, a truncated route, a
/// height that is not a number, an unparsable `sent_at`, an over-long error — are skipped
/// or degraded field by field; the route answers 200 and the well-formed events still fold.
#[tokio::test]
async fn journey_skips_malformed_event_details_without_panicking() {
    let (base, tok, state, _dir) = start_offline().await;
    let (_, ids) = seed_plan(&state, 2, T0, Some(T0));
    let (a, b) = (ids[0], ids[1]);
    let bad: &[(&str, Option<String>)] = &[
        ("tx.built", Some("id=abc".into())),
        ("tx.built", Some(String::new())),
        ("tx.built", None),
        ("tx.built", Some("id=".into())),
        ("tx.built", Some("id".into())),
        ("tx.built", Some("=".into())),
        ("tx.built", Some(format!("id={a}={a}"))),
        ("tx.built", Some("id=-1".into())),
        ("tx.built", Some("id=99999999999999999999999".into())),
        ("tx.signed_trezor", Some(format!("txid={} id={a}x", txid_of(a)))),
        ("tx.broadcast", Some("via=x".into())),
        ("tx.broadcast", Some(" — id=1 a note that only looks like a head".into())),
        ("tx.weird_kind_nobody_writes", Some(format!("id={a}"))),
        ("tx.", Some(format!("id={a}"))),
    ];
    for (n, (kind, detail)) in bad.iter().enumerate() {
        ev(&state, kind, detail.as_deref(), T0 + n as i64);
    }
    // Well-formed events for a, with degraded values inside them.
    ev(&state, "tx.built", Some(&format!("id={a}")), T0 + 100);
    ev(&state, "tx.broadcast", Some(&format!("id={a}")), T0 + 110); // no route, no sent_at
    ev(&state, "tx.confirming", Some(&format!("id={a} height=notanumber")), T0 + 120);
    ev(&state, "tx.confirmed", Some(&format!("id={a} txid={}", txid_of(a))), T0 + 130); // no height
    let long = "e".repeat(1_000);
    ev(&state, "tx.broadcast_attempt_failed", Some(&format!("id={a} strike=1/3 error={long}")), T0 + 140);
    ev(&state, "tx.broadcast_failed", Some(&format!("id={a} strikes=3 last_error=")), T0 + 150); // empty → the attempt's
    set_row(&state, a, Row { state: "confirmed", txid: true, height: Some(100), confirmations: 1, strikes: 3, ..Row::default() });
    // b: a send whose sent_at is garbage falls back to the event's time; a mempool check
    // with no result; a conflict with nothing after the id.
    ev(&state, "tx.broadcast", Some(&format!("id={b} txid={} via=s via_kind=pool tor=maybe own_circuit=1 sent_at=xyz window=1..", txid_of(b))), T0 + 200);
    ev(&state, "tx.mempool_check", Some(&format!("id={b}")), T0 + 210);
    ev(&state, "tx.conflicted", Some(&format!("id={b}")), T0 + 220);
    set_row(&state, b, Row { state: "conflicted", txid: true, ..Row::default() });

    let j = journey(&base, &tok).await;
    let t = tx_in(&j, a);
    assert_eq!(t["built_at"], T0 + 100, "the well-formed build after the junk: {t}");
    assert!(t["signed_at"].is_null(), "`id={a}x` is not this id: {t}");
    assert_eq!(t["sent_at"], T0 + 110, "no sent_at= → the event's time");
    assert!(t["sent_via"].is_null() && t["sent_over_tor"].is_null() && t["own_circuit"].is_null() && t["circuit_tag"].is_null(), "{t}");
    assert_eq!(t["confirmed_at"], T0 + 130);
    assert_eq!(t["block"], serde_json::json!({"height": 100, "at": null}), "the row's height; the trail never said which block");
    assert_eq!(t["attempts_failed"], 3);
    assert_eq!(t["failed_at"], T0 + 150);
    let err = t["last_error"].as_str().unwrap();
    assert_eq!(err.chars().count(), 241, "capped at 240 characters plus the ellipsis: {}", err.len());
    assert!(err.ends_with('…') && err.starts_with("eeee"));
    let t = tx_in(&j, b);
    assert_eq!(t["sent_at"], T0 + 200, "unparsable sent_at= → the event's time");
    assert_eq!(t["sent_via"], "s");
    assert_eq!(t["sent_over_tor"], false, "`maybe` is not `yes`");
    assert_eq!(t["own_circuit"], false);
    assert_eq!(t["mempool_checked_at"], T0 + 210);
    assert!(t["mempool_check"].is_null());
    assert_eq!(t["conflict"], serde_json::json!({"kind": "conflicted", "at": T0 + 220}));
    // The send report reads the same rows: the route-less send is listed as not recorded,
    // the garbage one with what could be read.
    let sends = j["sends"].as_array().unwrap();
    assert_eq!(sends.len(), 2, "{}", j["sends"]);
    assert_eq!(sends[0]["tx"], a);
    assert_eq!(sends[0]["route_recorded"], false);
    assert_eq!(sends[1]["tx"], b);
    assert_eq!(sends[1]["route_recorded"], true);
    assert!(sends[1]["window_opens"].is_null() && sends[1]["sent_inside_window"].is_null(), "{}", sends[1]);
}

/// Two plans, sends on both: `sends` lists only this plan's (oldest first, every kind), and
/// `checks` is exactly what `/events/sends` reports for the vault.
#[tokio::test]
async fn journey_lists_only_this_plans_sends_and_its_checks_are_the_reports() {
    let (base, tok, state, _dir) = start_offline().await;
    let (_, old_ids) = seed_plan(&state, 1, T0 - 50_000, Some(T0 - 50_000));
    let wo = window_of(&state, old_ids[0]);
    ev(&state, "tx.broadcast", Some(&broadcast_detail(old_ids[0], &route("node:50001", "node", false, None), T0 - 49_000, wo, 0)), T0 - 49_000);
    let (_, ids) = seed_plan(&state, 2, T0, Some(T0));
    let (a, b) = (ids[0], ids[1]);
    let w = window_of(&state, a);
    ev(&state, "tx.broadcast", Some(&broadcast_detail(a, &good_route(1), T0 + 10, w, 0)), T0 + 10);
    ev(&state, "tx.broadcast_recovered", Some(&format!("id={b} txid={} — sent under a lease an interrupted pass left behind", txid_of(b))), T0 + 20);
    ev(&state, "tx.rebroadcast", Some(&format!("id={a} txid={} attempt=1 {} sent_at={} since_prev_send=30 window={}..{} trigger=rebroadcast failures_before=0", txid_of(a), good_route(1), T0 + 40, w.0, w.1)), T0 + 40);
    set_row(&state, a, Row { state: "broadcasting", txid: true, resends: 1, last_resent: Some(T0 + 40), ..Row::default() });
    set_row(&state, b, Row { state: "broadcasting", txid: true, ..Row::default() });

    let j = journey(&base, &tok).await;
    let sends = j["sends"].as_array().unwrap();
    assert_eq!(sends.iter().map(|s| (s["tx"].as_i64().unwrap(), s["what"].as_str().unwrap().to_string())).collect::<Vec<_>>(),
               vec![(a, "send".into()), (b, "recovered".into()), (a, "re-send".into())]);
    assert!(sends.windows(2).all(|p| p[0]["at"].as_i64() <= p[1]["at"].as_i64()), "oldest first");
    assert_eq!(tx_in(&j, b)["sent_at"], T0 + 20, "a recovered send dates the send by the event");
    let (st, report) = api_get(&base, &tok, "events/sends").await;
    assert_eq!(st, 200);
    assert_eq!(report["sends"].as_array().unwrap().len(), 4, "the vault's sends: {}", report["sends"]);
    assert_eq!(j["checks"], report["checks"]);
    assert_eq!(j["checks"]["sends"], 3, "network sends (a recovered one is not a network send): {}", j["checks"]);
    assert_eq!(j["checks"]["sends_through_the_node"], 1);
    assert_eq!(j["checks"]["same_server_twice_in_a_row"], 1, "a's re-send went to a's first server");
    assert_eq!(j["checks"]["needs_attention"], true);
    // Every send listed by the journey is one the report lists, by event id.
    let report_ids: Vec<i64> = report["sends"].as_array().unwrap().iter().map(|s| s["event_id"].as_i64().unwrap()).collect();
    assert!(sends.iter().all(|s| report_ids.contains(&s["event_id"].as_i64().unwrap())));
}

/// Where the row and the trail disagree, the row wins: state, txid, block height,
/// confirmations, strikes and re-sends come from `planned_txs`; the trail only dates them,
/// and a block time is used only when the trail speaks of the same block.
#[tokio::test]
async fn journey_lets_the_row_win_over_the_trail() {
    let (base, tok, state, _dir) = start_offline().await;
    let (_, ids) = seed_plan(&state, 2, T0, Some(T0));
    let (a, b) = (ids[0], ids[1]);
    let w = window_of(&state, a);
    // The trail says a confirmed in block 140 with 3 confirmations, failed twice, was re-sent 4 times.
    ev(&state, "tx.broadcast", Some(&broadcast_detail(a, &good_route(1), T0 + 10, w, 0)), T0 + 10);
    for n in 1..=4 {
        ev(&state, "tx.rebroadcast", Some(&format!("id={a} txid={} attempt={n} {}", txid_of(a), good_route(n as usize))), T0 + 20 + n);
    }
    ev(&state, "tx.broadcast_attempt_failed", Some(&format!("id={a} strike=1/3 {} error=one", good_route(5))), T0 + 30);
    ev(&state, "tx.broadcast_attempt_failed", Some(&format!("id={a} strike=2/3 {} error=two", good_route(6))), T0 + 31);
    ev(&state, "tx.confirming", Some(&format!("id={a} txid={} height=140 confirmations=1/1", txid_of(a))), T0 + 40);
    ev(&state, "tx.confirmed", Some(&format!("id={a} txid={} height=140 confirmations=3 depth=1", txid_of(a))), T0 + 50);
    // The row: still confirming, in block 150, 1 confirmation, no strikes, one re-send.
    set_row(&state, a, Row { state: "confirming", txid: true, height: Some(150), confirmations: 1, strikes: 0, resends: 1, last_resent: Some(T0 + 99) });
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET txid='rowtxid' WHERE id=?1", [a]).unwrap();
    }
    // b: the trail knows a confirmed block, the row says it is only signed (a reset of
    // some kind): no block, no confirmation, no watch.
    ev(&state, "tx.confirmed", Some(&format!("id={b} txid={} height=140 confirmations=1 depth=1", txid_of(b))), T0 + 60);
    set_row(&state, b, Row { state: "signed", txid: true, height: Some(140), confirmations: 1, ..Row::default() });

    let j = journey(&base, &tok).await;
    let t = tx_in(&j, a);
    assert_eq!(t["state"], "confirming");
    assert_eq!(t["txid"], "rowtxid");
    assert_eq!(t["block"], serde_json::json!({"height": 150, "at": null}), "the row's block; the trail's time was for 140");
    assert_eq!(t["confirmations"], 1);
    assert!(t["confirmed_at"].is_null(), "not confirmed by the row");
    assert!(t["watched"].is_null());
    assert_eq!(t["attempts_failed"], 0, "the row's counter");
    assert_eq!(t["last_error"], "two", "the trail still tells the last error");
    assert_eq!(t["resends"], 1);
    assert_eq!(t["last_resent_at"], T0 + 99);
    let t = tx_in(&j, b);
    assert_eq!(t["state"], "signed");
    assert!(t["block"].is_null() && t["confirmations"].is_null() && t["confirmed_at"].is_null() && t["watched"].is_null(), "{t}");
    // /txs and /plan/detail say the same of the row.
    let (_, txs) = api_get(&base, &tok, "txs").await;
    let row = txs.as_array().unwrap().iter().find(|r| r["id"] == a).unwrap();
    assert_eq!(row["state"], "confirming");
    assert_eq!(row["confirmed_height"], 150);
    assert_eq!(row["confirmations"], 1);
    let (_, d) = api_get(&base, &tok, "plan/detail").await;
    assert_eq!(tx_in(&d, a)["state"], "confirming");
    assert_eq!(tx_in(&d, a)["txid"], "rowtxid");
}

/// A thousand transactions with six events each fold in well under a second — the
/// Timeline polls this every 15 s. The bound is generous (a loaded machine, a debug
/// build); the time is printed with `--nocapture`.
#[tokio::test]
async fn journey_folds_a_thousand_transactions_in_well_under_a_second() {
    let (base, tok, state, _dir) = start_offline().await;
    let n = 1_000usize;
    let (_, ids) = seed_plan(&state, n, T0, Some(T0));
    {
        let s = state.store_guard().unwrap();
        let conn = s.conn();
        conn.execute_batch("BEGIN").unwrap();
        {
            let mut ins = conn.prepare("INSERT INTO events (kind, detail, created_at) VALUES (?1, ?2, ?3)").unwrap();
            let mut upd = conn.prepare(
                "UPDATE planned_txs SET state='confirmed', txid=?2, confirmed_height=?3, confirmations=6 WHERE id=?1").unwrap();
            for (i, id) in ids.iter().enumerate() {
                let (id, txid) = (*id, txid_of(*id));
                // The window seed_plan gave this row; the lifecycle sits inside it.
                let (open, close) = (T0 + 600 + i as i64 * 3600, T0 + 600 + i as i64 * 3600 + 1800);
                let t = open + 60;
                let route = good_route(i % 7);
                let rows: [(&str, String); 6] = [
                    ("tx.built", format!("id={id}")),
                    ("tx.signed_trezor", format!("id={id} txid={txid}")),
                    ("tx.broadcast", broadcast_detail(id, &route, t + 20, (open, close), 0)),
                    ("tx.mempool_check", format!("id={id} txid={txid} result=still_known {route} — asked")),
                    ("tx.confirming", format!("id={id} txid={txid} height={} confirmations=1/1 — seen in a block", 1000 + i)),
                    ("tx.confirmed", format!("id={id} txid={txid} height={} confirmations=1 depth=1", 1000 + i)),
                ];
                for (k, (kind, detail)) in rows.iter().enumerate() {
                    ins.execute(rusqlite::params![kind, detail, t + k as i64 * 10]).unwrap();
                }
                upd.execute(rusqlite::params![id, txid, 1000 + i as i64]).unwrap();
            }
        }
        conn.execute_batch("COMMIT").unwrap();
    }
    let started = std::time::Instant::now();
    let j = journey(&base, &tok).await;
    let took = started.elapsed();
    println!("GET /plan/journey over {n} txs × 6 events: {} ms", took.as_millis());
    assert!(took < std::time::Duration::from_secs(3), "the fold took {took:?} — the Timeline polls this every 15 s");
    assert_eq!(j["tx_count"], n);
    assert_eq!(j["txs"].as_array().unwrap().len(), n);
    assert_eq!(j["sends"].as_array().unwrap().len(), n);
    assert_eq!(j["checks"]["sends"], n);
    assert_eq!(j["checks"]["first_sends_inside_window"], n);
    assert_eq!(j["checks"]["all_good"], true, "seven servers in rotation, every send over Tor on its own circuit: {}", j["checks"]);
    let last = tx_in(&j, *ids.last().unwrap());
    assert_eq!(last["block"]["height"], 1000 + n as i64 - 1);
    assert_eq!(last["watched"]["done"], true);
    assert!(last["built_at"].as_i64().unwrap() < last["confirmed_at"].as_i64().unwrap());
    assert!(j["txs"].as_array().unwrap().iter().all(|t| t["sent_at"].is_i64() && t["confirmed_at"].is_i64()));
}

/// The guards every data route shares: 401 without the token, 404 "no plan" on an empty
/// vault, 409 "no vault open" while locked.
#[tokio::test]
async fn journey_needs_the_token_a_plan_and_an_open_vault() {
    let (base, tok, _state, _dir) = start_offline().await;
    let r = client().get(format!("{base}/api/plan/journey")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = client().get(format!("{base}/api/plan/journey")).header("x-longship-token", "nope").send().await.unwrap();
    assert_eq!(r.status(), 401);
    let (st, v) = api_get(&base, &tok, "plan/journey").await;
    assert_eq!(st, 404, "{v}");
    assert!(v["error"].as_str().unwrap().contains("no plan"), "{v}");
    let (base, tok, _dir) = start_locked().await;
    let (st, v) = api_get(&base, &tok, "plan/journey").await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("no vault open"), "{v}");
}

// ---------- the Overview's reads ----------

/// One plan with a row in every state: `/txs`, `/plan/detail`, `/engine/status`,
/// `/setup/status`, `/events/sends` and `/plan/journey` report the same figures — the
/// Overview refuses to render when `/txs` and `/engine/status` disagree, so they must not.
#[tokio::test]
async fn overview_routes_agree_on_the_counts_of_a_seeded_plan() {
    let (base, tok, state, _dir) = start_offline().await;
    // Two confirmed, one confirming, one broadcasting, one signed, one awaiting a
    // signature, one queued, one failed, one conflicted: nine rows.
    let (plan_id, ids) = seed_plan(&state, 9, T0, None);
    let states = ["confirmed", "confirmed", "confirming", "broadcasting", "signed", "awaiting_signature", "queued", "failed", "conflicted"];
    let w = window_of(&state, ids[0]);
    for (i, st) in states.iter().enumerate() {
        let id = ids[i];
        let sent = matches!(*st, "confirmed" | "confirming" | "broadcasting" | "conflicted");
        set_row(&state, id, Row {
            state: st,
            txid: !matches!(*st, "awaiting_signature" | "queued"),
            height: if *st == "confirmed" || *st == "confirming" { Some(100 + i as i64) } else { None },
            confirmations: if *st == "confirmed" { 6 } else if *st == "confirming" { 1 } else { 0 },
            strikes: if *st == "failed" { 3 } else { 0 },
            ..Row::default()
        });
        if sent {
            let at = w.0 + 10 + i as i64; // inside the window the event names
            ev(&state, "tx.broadcast", Some(&broadcast_detail(id, &good_route(i), at, w, 0)), at);
        }
    }
    ev(&state, "tx.broadcast_failed", Some(&format!("id={} strikes=3 last_error=refused — isolated", ids[7])), w.0 + 100);
    ev(&state, "tx.conflicted", Some(&format!("id={} our={} input also spent by unconfirmed tx ff", ids[8], txid_of(ids[8]))), w.0 + 101);
    // A competing spend reported for the broadcasting row (decision #12: `contested` is
    // read from the trail since the row was last handed to a server, never from row state).
    ev(&state, "tx.contested", Some(&format!("id={} our={} — the server reports an unconfirmed tx ee spending input x alongside ours", ids[3], txid_of(ids[3]))), w.0 + 102);

    let (_, status) = api_get(&base, &tok, "engine/status").await;
    assert_eq!(status["plan_id"], plan_id);
    assert_eq!(status["total"], 9, "{status}");
    assert_eq!(status["confirmed"], 2);
    assert_eq!(status["confirming"], 1);
    assert_eq!(status["broadcasting"], 1);
    assert_eq!(status["signed_held"], 1);
    assert_eq!(status["failed"], 1);
    assert_eq!(status["conflicted"], 1);
    assert_eq!(status["contested"], 1, "the broadcasting row with a tx.contested since it was exposed");
    assert_eq!(status["drivable"], 9 - 2 - 1 - 1, "total − confirmed − conflicted − failed");
    assert_eq!(status["unsigned_count"], 2, "awaiting + queued, before Start");
    assert_eq!(status["expired_signed"], 0, "an un-started plan has no lapsed window");
    assert_eq!(status["can_start"], false);
    assert_eq!(status["plan_status"], "approved");
    assert_eq!(status["confirmation_depth"], 1);

    let (_, txs) = api_get(&base, &tok, &format!("txs?plan_id={plan_id}")).await;
    let txs = txs.as_array().unwrap();
    assert_eq!(txs.len(), 9, "the Overview throws when /txs and /engine/status differ");
    let count = |st: &str| txs.iter().filter(|t| t["state"] == st).count();
    assert_eq!(count("confirmed"), 2);
    assert_eq!(count("confirming"), 1);
    assert_eq!(count("broadcasting"), 1);
    assert_eq!(count("signed"), 1);
    assert_eq!(count("awaiting_signature"), 1);
    assert_eq!(count("queued"), 1);
    assert_eq!(count("failed"), 1);
    assert_eq!(count("conflicted"), 1);
    assert!(txs.windows(2).all(|p| p[0]["seq"].as_i64() < p[1]["seq"].as_i64()), "seq order");
    for st in ["confirmed", "failed", "queued"] {
        let (_, only) = api_get(&base, &tok, &format!("txs?state={st}")).await;
        assert_eq!(only.as_array().unwrap().len(), count(st), "?state={st}");
        assert!(only.as_array().unwrap().iter().all(|t| t["state"] == st));
    }
    let (_, none) = api_get(&base, &tok, "txs?state=nonsense").await;
    assert_eq!(none.as_array().unwrap().len(), 0);
    let (_, other) = api_get(&base, &tok, "txs?plan_id=424242").await;
    assert_eq!(other.as_array().unwrap().len(), 0, "another plan id lists nothing, not the latest plan");

    let (_, detail) = api_get(&base, &tok, "plan/detail").await;
    assert_eq!(detail["plan_id"], plan_id);
    assert_eq!(detail["tx_count"], 9);
    let dcount = |st: &str| detail["txs"].as_array().unwrap().iter().filter(|t| t["state"] == st).count();
    for st in states {
        assert_eq!(dcount(st), count(st), "/plan/detail vs /txs on {st}");
    }
    assert_eq!(detail["total_fee_sats"], (0..9).map(|i| 500 + i).sum::<i64>());
    assert_eq!(detail["amounts_complete"], true);

    let (_, setup) = api_get(&base, &tok, "setup/status").await;
    assert_eq!(setup["plan"]["id"], plan_id);
    assert_eq!(setup["plan"]["tx_count"], 9);
    assert_eq!(setup["plan"]["confirmed"], 2);
    assert_eq!(setup["plan"]["confirming"], 1);
    assert_eq!(setup["awaiting_signature"], 1);
    assert_eq!(setup["signed_held"], 1);
    assert_eq!(setup["unsigned_count"], 2);
    assert_eq!(setup["engine"]["total"], 9);
    assert_eq!(setup["engine"]["confirmed"], 2);
    assert_eq!(setup["engine"]["confirming"], 1);
    assert_eq!(setup["engine"]["failed"], 1);
    assert_eq!(setup["engine"]["conflicted"], 1);
    assert_eq!(setup["engine"]["drivable"], 5);
    assert_eq!(setup["engine"]["expired_signed"], 0);

    let (_, report) = api_get(&base, &tok, "events/sends").await;
    assert_eq!(report["sends"].as_array().unwrap().len(), 5, "one send per row that reached the network (two confirmed, confirming, broadcasting, conflicted)");
    assert_eq!(report["checks"]["sends"], 5);
    assert_eq!(report["checks"]["all_good"], true, "{}", report["checks"]);
    assert_eq!(report["attention"]["problems"], 3, "the give-up, the conflict, the contest: {}", report["attention"]);
    assert_eq!(report["attention"]["notes"], 0, "{}", report["attention"]);

    let j = journey(&base, &tok).await;
    assert_eq!(j["tx_count"], 9);
    assert_eq!(j["sends"].as_array().unwrap().len(), 5);
    assert_eq!(j["checks"], report["checks"]);
    let jcount = |st: &str| j["txs"].as_array().unwrap().iter().filter(|t| t["state"] == st).count();
    for st in states {
        assert_eq!(jcount(st), count(st), "/plan/journey vs /txs on {st}");
    }
    assert_eq!(j["txs"].as_array().unwrap().iter().filter(|t| t["watched"].is_object()).count(), 2, "only confirmed rows are watched");
    assert_eq!(j["txs"].as_array().unwrap().iter().filter(|t| t["block"].is_object()).count(), 3, "confirmed + confirming have a block");

    // After Start the same routes still agree, and the signed row's lapsed window counts.
    {
        let s = state.store_guard().unwrap();
        s.conn().execute("UPDATE plans SET started_at=?1 WHERE id=?2", rusqlite::params![T0, plan_id]).unwrap();
    }
    let (_, status) = api_get(&base, &tok, "engine/status").await;
    assert_eq!(status["started_at"], T0);
    assert_eq!(status["expired_signed"], 1, "the signed row's window (in the past) has lapsed");
    assert_eq!(status["unsigned_count"], 0, "settled by Start");
    assert_eq!(status["total"], 9);
    let (_, setup) = api_get(&base, &tok, "setup/status").await;
    assert_eq!(setup["engine"]["expired_signed"], 1);
    assert_eq!(setup["started_at"], T0);
}

/// `/plan/preview?dials=all` carries, for every one of the ten dials and both output
/// shapes, the fields the pace chart and the trade-off table read — numeric, consistent
/// with each other, and one output per coin for whole coins.
#[tokio::test]
async fn preview_dials_carry_what_the_pace_chart_reads_for_both_shapes() {
    let (base, tok, state, _dir) = start_offline().await;
    import_both_wallets(&base, &tok).await;
    seed_utxo(&state, "aa:0", 60_000_000);
    seed_utxo(&state, "bb:0", 7_000_000);
    seed_utxo(&state, "cc:0", 300_000);
    let (_, m) = api_get(&base, &tok, "events?limit=5").await;
    let events_before = m["events"].as_array().unwrap().len();

    for whole in [false, true] {
        let (st, p) = api_post(&base, &tok, "plan/preview", serde_json::json!({"dials": "all", "whole_coins": whole})).await;
        assert_eq!(st, 200, "whole_coins={whole}: {p}");
        assert_eq!(p["output_shape"], if whole { "whole" } else { "split" });
        assert_eq!(p["utxo_count"], 3);
        assert!(p["fee_limit_pct"].is_number() && p["total_input_sats"].is_number(), "{p}");
        let dials = p["dials"].as_array().unwrap();
        assert_eq!(dials.len(), 10, "{p}");
        for (i, d) in dials.iter().enumerate() {
            assert_eq!(d["dial"], (i + 1) as u64, "{d}");
            for key in ["tx_count", "total_outputs", "total_fee_sats", "total_input_sats", "fee_pct",
                        "completion_offset_secs", "first_window_offset_secs", "privacy_score"] {
                assert!(d[key].is_number(), "dial {} {key} = {} (whole_coins={whole})", i + 1, d[key]);
            }
            let (txs, outs) = (d["tx_count"].as_u64().unwrap(), d["total_outputs"].as_u64().unwrap());
            assert_eq!(txs, 3, "one transaction per coin: {d}");
            if whole {
                assert_eq!(outs, txs, "whole coins: one output per coin: {d}");
            } else {
                assert!(outs >= txs && outs <= 4 * txs, "split: 1–4 outputs per coin: {d}");
            }
            let (fee, input) = (d["total_fee_sats"].as_f64().unwrap(), d["total_input_sats"].as_f64().unwrap());
            assert!(fee > 0.0 && input > 0.0);
            let pct = d["fee_pct"].as_f64().unwrap();
            assert!((pct - fee * 100.0 / input).abs() < 0.001, "fee_pct is fee/input to three decimals: {d}");
            let (first, completion) = (d["first_window_offset_secs"].as_u64().unwrap(), d["completion_offset_secs"].as_u64().unwrap());
            assert!(first > 0 && completion >= first, "{d}");
            let score = d["privacy_score"].as_f64().unwrap();
            assert!(score > 0.0 && score <= 1.0, "{d}");
            assert!(d["fee_over_limit"].is_boolean() && d["skipped_coins"].is_object(), "{d}");
        }
        // The table reads the lowest and the highest pace against the chosen one.
        assert!(dials[9]["completion_offset_secs"].as_u64().unwrap() > dials[0]["completion_offset_secs"].as_u64().unwrap());
    }
    // A preview is a dry run: no plan, no events.
    let (st, v) = api_get(&base, &tok, "plan/journey").await;
    assert_eq!(st, 404, "no plan was created: {v}");
    let (_, m) = api_get(&base, &tok, "events?limit=5").await;
    assert_eq!(m["events"].as_array().unwrap().len(), events_before, "no event was written");
}

/// D107: Tor is judged on mainnet only. The same run on signet — a give-up, a conflict, a
/// send without Tor, a re-send on a shared circuit — has two problems (the give-up and the
/// conflict); the send without Tor and the shared circuit are the configured path, and the
/// send checks do not ask for attention because of them.
#[tokio::test]
async fn tor_is_not_judged_off_mainnet() {
    for network in [Network::Signet, Network::Testnet, Network::Regtest] {
        let (base, tok, state, _dir) = start_offline_on(network).await;
        let (_, ids) = seed_plan(&state, 3, T0, Some(T0));
        let (a, b, c) = (ids[0], ids[1], ids[2]);
        let w = window_of(&state, a);
        ev(&state, "tx.broadcast_failed", Some(&format!("id={b} strikes=3 last_error=refused — isolated")), T0 + 20);
        ev(&state, "tx.conflicted", Some(&format!("id={c} our={} input also spent", txid_of(c))), T0 + 21);
        let t0 = w.0;
        ev(&state, "tx.broadcast", Some(&broadcast_detail(a, &route("plain.example:50001", "pool", false, None), t0 + 30, w, 0)), t0 + 30);
        ev(&state, "tx.rebroadcast", Some(&format!("id={c} txid={} attempt=1 {} sent_at={} since_prev_send=1 window={}..{} trigger=rebroadcast failures_before=0", txid_of(c), route("shared.onion:50001", "pool", true, None), t0 + 32, w.0, w.1)), t0 + 32);
        let (st, report) = api_get(&base, &tok, "events/sends").await;
        assert_eq!(st, 200);
        let attention = &report["attention"];
        assert_eq!(attention["problems"], 2, "{network:?}: only the give-up and the conflict: {attention}");
        let whys: Vec<&str> = attention["items"].as_array().unwrap().iter().map(|i| i["why"].as_str().unwrap()).collect();
        assert!(!whys.iter().any(|w| w.contains("Tor")), "{network:?}: nothing about Tor: {whys:?}");
        assert_eq!(report["checks"]["tor_required"], false, "{network:?}");
        assert_eq!(report["checks"]["sends_over_tor"], 1, "{network:?}: the counts stay raw");
        assert!(report["checks"]["summary"].as_str().unwrap().contains("Tor is required on mainnet only"), "{network:?}: {}", report["checks"]);
    }
}

/// `GET /events?annotate=true` / `?level=…` counts what the run report counts: the same
/// `problems` and `notes` as `/events/sends`, one row per marked event (an event carrying
/// both a note and a problem is one problem row), nothing marked on a plain call, and a
/// bad level refused.
#[tokio::test]
async fn annotated_events_count_what_the_run_report_counts() {
    // On mainnet: a send without Tor is a problem there, and only there (D107 — off mainnet
    // it is the configured path; `tor_is_not_judged_off_mainnet` below).
    let (base, tok, state, _dir) = start_offline_on(Network::Bitcoin).await;
    let (_, ids) = seed_plan(&state, 3, T0, Some(T0));
    let (a, b, c) = (ids[0], ids[1], ids[2]);
    let w = window_of(&state, a);
    // Notes by kind: three failed attempts, a retry, a re-send.
    for n in 1..=3 {
        ev(&state, "tx.broadcast_attempt_failed", Some(&format!("id={a} strike={n}/3 {} error=refused", good_route(n as usize))), T0 + n);
    }
    ev(&state, "tx.retried", Some(&format!("id={a} to=signed")), T0 + 10);
    // Problems by kind: a give-up, a conflict.
    ev(&state, "tx.broadcast_failed", Some(&format!("id={b} strikes=3 last_error=refused — isolated")), T0 + 20);
    ev(&state, "tx.conflicted", Some(&format!("id={c} our={} input also spent", txid_of(c))), T0 + 21);
    // A send that passes every check (not marked), one not over Tor (a problem on a
    // `tx.broadcast` row), and a re-send on a shared circuit (a note by kind AND a problem
    // by its check: one row, level problem, two reasons).
    let t0 = w.0; // the sends go out inside the window they name
    ev(&state, "tx.broadcast", Some(&broadcast_detail(a, &good_route(1), t0 + 30, w, 0)), t0 + 30);
    ev(&state, "tx.broadcast", Some(&broadcast_detail(b, &route("plain.example:50001", "pool", false, None), t0 + 31, w, 0)), t0 + 31);
    ev(&state, "tx.rebroadcast", Some(&format!("id={c} txid={} attempt=1 {} sent_at={} since_prev_send=1 window={}..{} trigger=rebroadcast failures_before=0", txid_of(c), route("shared.onion:50001", "pool", true, None), t0 + 32, w.0, w.1)), t0 + 32);
    // Ordinary rows nobody marks.
    ev(&state, "tx.built", Some(&format!("id={a}")), t0 + 40);
    ev(&state, "plan.reviewed", Some("plan_id=1 — on screen"), t0 + 41);

    let (st, report) = api_get(&base, &tok, "events/sends").await;
    assert_eq!(st, 200);
    let attention = &report["attention"];
    let items = attention["items"].as_array().unwrap();
    assert_eq!(attention["problems"], 4, "give-up, conflict, the clearnet send, the shared-circuit re-send: {attention}");
    assert_eq!(attention["notes"], 5, "three attempts, the retry, the re-send by kind: {attention}");
    let problem_ids: std::collections::BTreeSet<i64> = items.iter().filter(|i| i["level"] == "problem").map(|i| i["event_id"].as_i64().unwrap()).collect();
    let marked_ids: std::collections::BTreeSet<i64> = items.iter().map(|i| i["event_id"].as_i64().unwrap()).collect();
    assert!(!problem_ids.contains(&0), "every item here sits on an event: {attention}");

    let (st, problems) = api_get(&base, &tok, "events?level=problem&limit=5000").await;
    assert_eq!(st, 200, "{problems}");
    assert_eq!(problems["problems"], attention["problems"]);
    assert_eq!(problems["notes"], attention["notes"]);
    assert_eq!(problems["unplaced"].as_array().unwrap().len(), 0, "{}", problems["unplaced"]);
    let rows = problems["events"].as_array().unwrap();
    assert_eq!(rows.len(), problem_ids.len(), "one row per event that carries a problem: {rows:?}");
    assert!(rows.iter().all(|r| r["level"] == "problem"), "{rows:?}");
    assert!(rows.windows(2).all(|p| p[0]["id"].as_i64() > p[1]["id"].as_i64()), "newest first");
    let resend = rows.iter().find(|r| r["kind"] == "tx.rebroadcast").expect("the shared-circuit re-send is a problem row");
    let why = resend["why"].as_str().unwrap();
    assert!(why.contains("sent again") && why.contains("circuit of its own"), "both reasons on one row: {why}");
    let clearnet = rows.iter().find(|r| r["detail"].as_str().unwrap().contains("plain.example")).expect("the clearnet send");
    assert!(clearnet["why"].as_str().unwrap().contains("not sent over Tor"), "{clearnet}");

    let (_, marked) = api_get(&base, &tok, "events?level=attention&limit=5000").await;
    let rows = marked["events"].as_array().unwrap();
    assert_eq!(rows.len(), marked_ids.len(), "one row per marked event: {rows:?}");
    assert_eq!(rows.iter().filter(|r| r["level"] == "problem").count(), problem_ids.len());
    assert_eq!(rows.iter().filter(|r| r["level"] == "note").count(), marked_ids.len() - problem_ids.len());

    // `annotate=true` keeps every row and marks the few; a plain call marks nothing.
    let (_, all) = api_get(&base, &tok, "events?annotate=true&limit=5000").await;
    let rows = all["events"].as_array().unwrap();
    assert_eq!(all["total"], rows.len(), "{}", all["total"]);
    assert_eq!(rows.iter().filter(|r| !r["level"].is_null()).count(), marked_ids.len());
    assert!(rows.iter().filter(|r| r["level"].is_null()).all(|r| r["why"].is_null()));
    assert!(rows.iter().any(|r| r["kind"] == "plan.reviewed" && r["level"].is_null()));
    let (_, plain) = api_get(&base, &tok, "events?limit=5000").await;
    assert!(plain.get("problems").is_none() && plain.get("total").is_none(), "{plain}");
    assert!(plain["events"].as_array().unwrap().iter().all(|r| r.get("level").is_none()));
    // The kind filter and the level compose; a level nobody defined is a 400.
    let (_, tx_problems) = api_get(&base, &tok, "events?level=problem&kind=tx.broadcast_&limit=5000").await;
    assert_eq!(tx_problems["events"].as_array().unwrap().iter().map(|r| r["kind"].as_str().unwrap()).collect::<Vec<_>>(), ["tx.broadcast_failed"]);
    assert_eq!(tx_problems["problems"], attention["problems"], "the counts are the report's, not the page's");
    let (st, v) = api_get(&base, &tok, "events?level=urgent").await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("level must be"), "{v}");
}

/// On StartOS the dollar-value source can be the box's Mempool by name. The vault saves the
/// name, never the bridge address: StartOS assigns the port at run time, so the address is
/// taken from the boot flag at each fetch.
#[tokio::test]
async fn dollar_values_from_the_startos_mempool_are_saved_by_name_and_resolved_at_fetch_time() {
    let _ledger = CONTACTS.write().await;
    let (base, tok, state, _dir) = start_offline_on(Network::Bitcoin).await;
    let by_name = serde_json::json!({"mode": "fetch", "source": "startos-mempool"});

    // Refused when the app was not told where the StartOS Mempool is.
    let (st, v) = api_post_unlocked(&base, &tok, "settings/price", by_name.clone()).await;
    assert_eq!(st, 400, "{v}");
    assert_eq!(v["error"], "the StartOS Mempool is not available: this app was not started with --startos-mempool");
    state.set_startos(Some(server::StartosBoot::default()));
    let (st, v) = api_post_unlocked(&base, &tok, "settings/price", by_name.clone()).await;
    assert_eq!(st, 400, "--startos alone names no Mempool: {v}");
    let (_, set) = api_get_unlocked(&base, &tok, "settings/price").await;
    assert_eq!((set["mode"].as_str(), set["source"].as_str()), (Some("off"), Some("kraken")), "a refusal saves nothing: {set}");

    // With the flag: fetched from the flag's address, directly.
    let (port, hits) = spawn_fake_price_server(82522.0);
    state.set_startos(Some(server::StartosBoot { mempool: Some(format!("http://127.0.0.1:{port}")), mempool_link: None }));
    let (st, v) = api_post_unlocked(&base, &tok, "settings/price", by_name).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!((v["source"].as_str(), v["source_label"].as_str()), (Some("startos-mempool"), Some("StartOS mempool")), "{v}");
    let (_, p) = api_get_unlocked(&base, &tok, "price").await;
    assert_eq!(p["usd"].as_f64(), Some(82522.0), "{p}");
    assert_eq!((p["source"].as_str(), p["over_tor"].as_bool()), (Some("StartOS mempool"), Some(false)), "{p}");
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    let (_, sends) = api_get_unlocked(&base, &tok, "events/sends").await;
    let row = sends["network_contacts"].as_array().unwrap().iter()
        .find(|c| c["server"] == format!("127.0.0.1:{port}")).cloned().unwrap_or_else(|| panic!("{sends}"));
    assert_eq!((row["role"].as_str(), row["transport"].as_str()), (Some("price"), Some("direct")), "{row}");

    // Mempool was reinstalled and StartOS gave it another port: the same saved setting
    // fetches from the new address after a restart with the new flag.
    let (new_port, new_hits) = spawn_fake_price_server(82600.0);
    state.set_startos(Some(server::StartosBoot { mempool: Some(format!("http://127.0.0.1:{new_port}")), mempool_link: None }));
    let (_, p) = api_get_unlocked(&base, &tok, "price").await;
    assert_eq!(p["usd"].as_f64(), Some(82600.0), "{p}");
    assert_eq!((hits.load(std::sync::atomic::Ordering::SeqCst), new_hits.load(std::sync::atomic::Ordering::SeqCst)), (1, 1));
    let (_, set) = api_get_unlocked(&base, &tok, "settings/price").await;
    assert_eq!(set["source"], "startos-mempool", "the name is what is saved: {set}");

    // Newer StartOS versions name the bridge: that is this box too, asked directly and not over
    // Tor. The price is put in the cache first, so the test looks the name up nowhere.
    state.set_startos(Some(server::StartosBoot { mempool: Some("http://startos.internal:49720".into()), mempool_link: None }));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    state.set_cached_price(Some(("http://startos.internal:49720/".into(), 82700.0, now)));
    let (_, p) = api_get_unlocked(&base, &tok, "price").await;
    assert_eq!((p["usd"].as_f64(), p["over_tor"].as_bool()), (Some(82700.0), Some(false)), "{p}");

    // The vault is later opened by an app without the flag: no number, and the reason.
    state.set_startos(None);
    let (st, p) = api_get_unlocked(&base, &tok, "price").await;
    assert_eq!(st, 200);
    assert!(p["usd"].is_null(), "{p}");
    assert_eq!(p["error"], "the StartOS Mempool is not available: this app was not started with --startos-mempool");
    let _ = chain::take_contacts();
}

/// In the Docker version a Mempool on the user's computer is asked by Docker's name for it,
/// directly. A loopback address would be the container's own, so it is refused with what to
/// type, and a vault that saved one elsewhere says why it has no price.
#[tokio::test]
async fn in_the_docker_version_dollar_values_come_from_this_computer_by_its_docker_name() {
    let (base, tok, state, _dir) = start_offline_on(Network::Bitcoin).await;
    let save = |source: &str| api_post_unlocked(&base, &tok, "settings/price", serde_json::json!({"mode": "fetch", "source": source}));
    let name = "http://host.docker.internal:3006/";

    // Not the Docker version: loopback is this computer.
    let (st, v) = save("http://localhost:4080").await;
    assert_eq!(st, 200, "{v}");

    // That vault opened here.
    state.set_docker(true);
    let (st, p) = api_get_unlocked(&base, &tok, "price").await;
    assert_eq!((st, p["error"].as_str()), (200, Some("In the Docker version, localhost is not this computer. For a Mempool on this computer, type http://host.docker.internal:4080/")), "{p}");
    for (typed, said) in [
        ("http://127.0.0.1:3006", "In the Docker version, 127.0.0.1 is not this computer. For a Mempool on this computer, type http://host.docker.internal:3006/"),
        ("http://[::1]:3006/", "In the Docker version, ::1 is not this computer. For a Mempool on this computer, type http://host.docker.internal:3006/"),
        ("https://LocalHost:4443/", "In the Docker version, localhost is not this computer. For a Mempool on this computer, type http://host.docker.internal:3006/"),
    ] {
        let (st, v) = save(typed).await;
        assert_eq!((st, v["error"].as_str()), (400, Some(said)), "{typed}");
    }

    // Asked directly, not over Tor. The price is put in the cache first, so the test looks the
    // name up nowhere.
    let (st, v) = save(name).await;
    assert_eq!((st, v["source"].as_str()), (200, Some(name)), "{v}");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    state.set_cached_price(Some((name.into(), 82700.0, now)));
    let (_, p) = api_get_unlocked(&base, &tok, "price").await;
    assert_eq!((p["usd"].as_f64(), p["over_tor"].as_bool()), (Some(82700.0), Some(false)), "{p}");

    // Elsewhere the name is any other name: over Tor, as before.
    state.set_docker(false);
    let (_, p) = api_get_unlocked(&base, &tok, "price").await;
    assert_eq!((p["usd"].as_f64(), p["over_tor"].as_bool()), (Some(82700.0), Some(true)), "{p}");
}

/// A fake mempool price endpoint on loopback: answers `GET …/api/v1/prices` with `usd` and
/// counts the requests it served.
fn spawn_fake_price_server(usd: f64) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut buf = [0u8; 2048];
            let n = conn.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let body = if req.starts_with("GET /api/v1/prices ") { format!(r#"{{"time":1,"USD":{usd},"EUR":1}}"#) } else { "{}".into() };
            let _ = conn.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}").as_bytes());
        }
    });
    (port, hits)
}

/// D110: dollar values. Off by default (no request at all); a typed price on mainnet only
/// ("test coins have no value" elsewhere); a fetched price from the user's own mempool on
/// their network goes direct, is reused for 10 minutes, and shows in the servers table as
/// "price" without a Tor flag; bad settings are 400s; and no price ever lands in an event
/// or the export.
#[tokio::test]
async fn dollar_values_are_opt_in_mainnet_only_and_never_recorded() {
    let _ledger = CONTACTS.write().await;
    // Off by default.
    let (base, tok, _state, _dir) = start_offline_on(Network::Bitcoin).await;
    let (st, p) = api_get_unlocked(&base, &tok, "price").await;
    assert_eq!(st, 200);
    assert_eq!((p["usd"].clone(), p["mode"].as_str()), (serde_json::Value::Null, Some("off")), "{p}");
    let (_, set) = api_get_unlocked(&base, &tok, "settings/price").await;
    assert_eq!(set["mode"], "off");
    assert_eq!(set["mainnet"], true);

    // Bad settings.
    for body in [serde_json::json!({"mode": "loud"}), serde_json::json!({"mode": "manual"}), serde_json::json!({"mode": "manual", "manual_usd": -1.0}),
                 serde_json::json!({"mode": "fetch", "source": "ftp://x"}), serde_json::json!({"mode": "fetch", "source": "http://u:p@x/"})] {
        let (st, v) = api_post_unlocked(&base, &tok, "settings/price", body.clone()).await;
        assert_eq!(st, 400, "{body}: {v}");
    }

    // A typed price.
    let (st, v) = api_post_unlocked(&base, &tok, "settings/price", serde_json::json!({"mode": "manual", "manual_usd": 82500.0})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["manual_usd"], 82500.0);
    let (_, p) = api_get_unlocked(&base, &tok, "price").await;
    assert_eq!((p["usd"].as_f64(), p["source"].as_str()), (Some(82500.0), Some("typed by you")), "{p}");

    // Fetched from "my own mempool" on loopback: direct, cached.
    let (port, hits) = spawn_fake_price_server(82522.0);
    let (st, v) = api_post_unlocked(&base, &tok, "settings/price", serde_json::json!({"mode": "fetch", "source": format!("http://127.0.0.1:{port}/")})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["source_label"], "mempool at 127.0.0.1");
    let (_, p) = api_get_unlocked(&base, &tok, "price").await;
    assert_eq!(p["usd"].as_f64(), Some(82522.0), "{p}");
    assert_eq!(p["over_tor"], false, "own network: direct");
    let (_, again) = api_get_unlocked(&base, &tok, "price").await;
    assert_eq!(again["usd"].as_f64(), Some(82522.0));
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1, "reused for 10 minutes");
    let (_, sends) = api_get_unlocked(&base, &tok, "events/sends").await;
    let row = sends["network_contacts"].as_array().unwrap().iter()
        .find(|c| c["server"] == format!("127.0.0.1:{port}")).cloned().unwrap_or_else(|| panic!("{sends}"));
    assert_eq!((row["role"].as_str(), row["transport"].as_str()), (Some("price"), Some("direct")), "{row}");
    assert!(!sends["attention"]["items"].as_array().unwrap().iter().any(|i| i["why"].as_str().unwrap_or("").contains(&port.to_string())),
        "your own mempool, direct, is not flagged: {}", sends["attention"]);

    // Nothing recorded: the settings changes are logged, the price never is.
    let (_, export) = api_get_unlocked(&base, &tok, "events/export").await;
    let text = export.to_string();
    assert!(text.contains("ui.price_changed"), "the change is in the trail");
    assert!(!text.contains("82500") && !text.contains("82522"), "no price in the export");

    // Off mainnet: never a number.
    let (base, tok, _state, _dir) = start_offline_on(Network::Signet).await;
    let (st, _) = api_post_unlocked(&base, &tok, "settings/price", serde_json::json!({"mode": "manual", "manual_usd": 82500.0})).await;
    assert_eq!(st, 200);
    let (_, p) = api_get_unlocked(&base, &tok, "price").await;
    assert!(p["usd"].is_null() && p["reason"].as_str().unwrap().contains("mainnet only"), "{p}");
    // This test's contact with the fake price server leaves with it (see CONTACTS).
    let _ = chain::take_contacts();
}
