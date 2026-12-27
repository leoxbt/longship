//! D126/D127: the pace routes over the real HTTP API — wiring only. `GET /plan/pace` reaches
//! the engine's plan gate and the card's memory of its schedules; `POST /plan/pace` applies
//! the card's schedule through the engine's pace change; every schedule reader reports the
//! new times, the pace record carries the route's account, and a paused engine stays
//! paused. What a change moves, the refusal matrix and the current pace are the engine's
//! tests (`state_machine.rs`, `current_pace.rs`); the card's rules are `pace_card`'s; the
//! ranges are the planner's.

mod common;

use std::sync::Arc;

use planner::{Dial, FeeContext, InputUtxo, ScriptType as PlanScriptType, VecAddressSource};
use server::AppState;
use wallet::Network;

const VAULT: &str = "pace";
const PASSWORD: &str = "correct horse battery staple fjord 9!";

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// A started plan of five sends at pace 8 in a vault: one on the network, one failed, three
/// signed and waiting (with signed bytes on record).
async fn started_plan() -> (Arc<AppState>, String, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let tok = AppState::fresh_token();
    let state = Arc::new(AppState::locked(Network::Regtest, tok.clone(), server::ChainSettings::default(), dir.path().join("vaults")));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let base = format!("http://127.0.0.1:{port}");
    let (code, v) = post(&base, &tok, "/vault/create", serde_json::json!({"name": VAULT, "password": PASSWORD})).await;
    assert_eq!(code, 200, "{v}");
    {
        let s = state.store_guard().unwrap();
        s.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')", []).unwrap();
        let ops: Vec<String> = (0..5).map(|i| format!("{:064x}:0", i + 1)).collect();
        for op in &ops {
            s.conn().execute(
                "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
                 VALUES (?1, 1, 'addr', 'wpkh', 300000, 10)", [op]).unwrap();
        }
        let utxos: Vec<InputUtxo> = ops.iter().map(|o| InputUtxo {
            address: None,
            outpoint: o.clone(), amount_sats: 300_000, script_type: PlanScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() }).collect();
        let mut addrs = VecAddressSource::new((0..40).map(|i| format!("bc1qdst{i}")).collect());
        let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: now() as u64 - 7200 };
        let eng = engine::Engine::new(&s);
        let plan_id = engine::generate_and_commit(&eng, &utxos, &mut addrs, Dial::new(8).unwrap(), &fee, &mut rand::thread_rng()).unwrap();
        let ids = eng.txs_in_state(plan_id, engine::TxState::Queued).unwrap();
        for &id in &ids {
            eng.begin_build(id).unwrap();
            eng.record_psbt_built(id, "cHNidP8unsigned").unwrap();
            let ident = eng.tx_identity(id).unwrap();
            eng.record_signed(id, &format!("0200beef{id:02}"), &format!("{id:064x}"), &ident, 1_700_000_000).unwrap();
        }
        eng.start_plan_anchored(plan_id, now() as u64 - 3600, now() as u64 - 7200).unwrap();
        eng.record_broadcast(ids[0], &format!("{:064x}", ids[0])).unwrap();
        assert!(eng.mark_failed(ids[1]).unwrap());
    }
    (state, base, tok, dir)
}

async fn get(base: &str, tok: &str, path: &str) -> (u16, serde_json::Value) {
    let r = client().get(format!("{base}/api{path}")).header("x-longship-token", tok).send().await.unwrap();
    let code = r.status().as_u16();
    (code, r.json().await.unwrap_or(serde_json::Value::Null))
}

async fn post(base: &str, tok: &str, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    let r = client().post(format!("{base}/api{path}")).header("x-longship-token", tok).json(&body).send().await.unwrap();
    let code = r.status().as_u16();
    (code, r.json().await.unwrap_or(serde_json::Value::Null))
}

fn event_count(state: &AppState, kind: &str) -> i64 {
    state.store_guard().unwrap().conn().query_row(
        "SELECT count(*) FROM events WHERE kind = ?1", [kind], |r| r.get(0)).unwrap()
}

/// The waiting sends' windows as `/txs` reports them, sorted.
async fn waiting_windows(base: &str, tok: &str) -> Vec<(i64, i64)> {
    let (_, txs) = get(base, tok, "/txs").await;
    let mut w: Vec<(i64, i64)> = txs.as_array().unwrap().iter().filter(|t| t["state"] == "signed")
        .map(|t| (t["not_before"].as_i64().unwrap(), t["not_after"].as_i64().unwrap())).collect();
    w.sort_unstable();
    w
}

/// Every send of the plan as `/txs` reports it: what "nothing written" compares.
async fn txs(base: &str, tok: &str) -> serde_json::Value {
    let (code, txs) = get(base, tok, "/txs").await;
    assert_eq!(code, 200, "{txs}");
    txs
}

/// Every send's window as `/txs` reports it, by id.
async fn all_windows(base: &str, tok: &str) -> Vec<(i64, Option<i64>, Option<i64>)> {
    txs(base, tok).await.as_array().unwrap().iter()
        .map(|t| (t["id"].as_i64().unwrap(), t["not_before"].as_i64(), t["not_after"].as_i64())).collect()
}

/// The `draw.sends` a card shows, as pairs.
fn shown_sends(p: &serde_json::Value) -> Vec<(i64, i64)> {
    p["draw"]["sends"].as_array().unwrap_or_else(|| panic!("no draw: {p}")).iter()
        .map(|s| (s["opens_at"].as_i64().unwrap(), s["closes_at"].as_i64().unwrap())).collect()
}

#[tokio::test]
async fn the_pace_routes_are_wired_and_apply_writes_the_shown_schedule() {
    let (state, base, tok, _dir) = started_plan().await;

    // The facts, before anything changes; the plain GET opens no card and shows no draw.
    let (code, p) = get(&base, &tok, "/plan/pace").await;
    assert_eq!(code, 200, "{p}");
    assert_eq!((p["dial"].as_u64(), p["original_dial"].as_u64()), (Some(8), Some(8)), "{p}");
    assert!(p["changed_at"].is_null(), "{p}");
    assert_eq!(p["waiting"], 3, "{p}");
    assert_eq!(p["keep_times"]["failed"], 1, "{p}");
    assert_eq!(p["keep_times"]["need_signature"], 0, "{p}");
    assert_eq!((p["can_change"].as_bool(), p["paused"].as_bool()), (Some(true), Some(false)), "{p}");
    assert!(p["spread"].is_null() && p["card"].is_null() && p["draw"].is_null(), "no dial asked: {p}");

    // A preview opens a card, carries the range and the draw, and writes nothing; a dial
    // outside 1–10 is a 400.
    let txs_before = txs(&base, &tok).await;
    let events_before = get(&base, &tok, "/events?limit=5000").await.1;
    let t0 = now();
    // Seed 1: the card's first schedule at pace 6 for these three sends is `pace_card`'s
    // seed-1 schedule (inside the usual range, last send 44817 s after it was drawn).
    state.seed_pace_card_generator(1);
    let (code, p6) = get(&base, &tok, "/plan/pace?dial=6").await;
    assert_eq!(code, 200, "{p6}");
    assert_eq!((p6["spread"]["dial"].as_u64(), p6["spread"]["last_send_secs"].as_array().map(Vec::len)), (Some(6), Some(3)), "{p6}");
    let card = p6["card"].as_str().unwrap_or_else(|| panic!("no card: {p6}")).to_string();
    let d = &p6["draw"];
    assert_eq!((d["dial"].as_u64(), d["replaced"].is_null()), (Some(6), true), "{p6}");
    assert!(d["drawn_at"].as_i64().unwrap() >= t0, "{p6}");
    let shown = shown_sends(&p6);
    let at = d["drawn_at"].as_i64().unwrap();
    let from_drawn = |t: &serde_json::Value| t.as_i64().unwrap() - at;
    assert_eq!(shown.iter().map(|(o, c)| (o - at, c - at)).collect::<Vec<_>>(), vec![(24346, 46404), (25828, 48703), (44817, 66780)], "{p6}");
    assert_eq!((from_drawn(&d["first_send_at"]), from_drawn(&d["last_send_at"]), from_drawn(&d["last_window_closes_at"])), (24346, 44817, 66780), "{p6}");
    assert_eq!(get(&base, &tok, "/plan/pace?dial=11").await.0, 400);
    assert_eq!(txs(&base, &tok).await, txs_before, "a preview writes nothing");
    assert_eq!(get(&base, &tok, "/events?limit=5000").await.1, events_before, "a preview logs nothing");

    // The card id round trip: the same card and pace show the same draw, after another pace.
    let (_, p5) = get(&base, &tok, &format!("/plan/pace?dial=5&card={card}")).await;
    assert_eq!(p5["card"].as_str(), Some(card.as_str()), "{p5}");
    let (_, again) = get(&base, &tok, &format!("/plan/pace?dial=6&card={card}")).await;
    assert_eq!((again["card"].as_str(), &again["draw"]), (Some(card.as_str()), d), "{again}");
    // Plain GETs (the page reloading its facts) open no card, so none can evict this one.
    for _ in 0..6 {
        assert!(get(&base, &tok, "/plan/pace").await.1["card"].is_null());
    }

    // 400 without a card or without the schedule's id, and nothing written.
    let draw_id = d["id"].as_u64().unwrap_or_else(|| panic!("no draw.id: {p6}"));
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 6, "draw_id": draw_id})).await;
    assert_eq!(code, 400, "{v}");
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 6, "card": card})).await;
    assert_eq!(code, 400, "{v}");
    assert_eq!(post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 0, "card": card, "draw_id": draw_id})).await.0, 400);
    assert_eq!(txs(&base, &tok).await, txs_before);

    // Paused: the change writes exactly the shown windows and the engine STAYS paused.
    assert_eq!(post(&base, &tok, "/engine/pause", serde_json::json!({})).await.0, 200);
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 6, "card": card, "draw_id": draw_id})).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!((v["moved"].as_u64(), v["from_dial"].as_u64(), v["dial"].as_u64()), (Some(3), Some(8), Some(6)), "{v}");
    assert_eq!(v["paused"], true, "{v}");
    assert!(state.is_paused(), "a pace change never resumes the engine");
    assert_eq!(get(&base, &tok, "/engine/status").await.1["paused"], true);
    assert_eq!(waiting_windows(&base, &tok).await, shown, "Apply writes exactly the windows the card showed");
    assert_eq!(v["first_window_opens_at"].as_i64(), Some(shown[0].0), "{v}");
    assert_eq!(v["last_window_opens_at"].as_i64(), Some(shown[2].0), "{v}");

    // Every schedule reader reports the new times, send by send.
    let (_, txs) = get(&base, &tok, "/txs").await;
    let new: Vec<(i64, i64, i64)> = txs.as_array().unwrap().iter().filter(|t| t["state"] == "signed")
        .map(|t| (t["id"].as_i64().unwrap(), t["not_before"].as_i64().unwrap(), t["not_after"].as_i64().unwrap())).collect();
    assert_eq!(new.len(), 3);
    let (_, detail) = get(&base, &tok, "/plan/detail").await;
    let (_, journey) = get(&base, &tok, "/plan/journey").await;
    for (id, nb, na) in &new {
        let find = |list: &serde_json::Value| list.as_array().unwrap().iter()
            .find(|t| t["id"].as_i64() == Some(*id)).cloned().unwrap_or_else(|| panic!("tx {id} missing: {list}"));
        for (name, t) in [("detail", find(&detail["txs"])), ("journey", find(&journey["txs"]))] {
            assert_eq!((t["not_before"].as_i64(), t["not_after"].as_i64()), (Some(*nb), Some(*na)), "{name}: {t}");
        }
    }

    // Single use: the same card and pace again is the plan gate's same-pace refusal now;
    // the status reports the new pace and the next window.
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 6, "card": card, "draw_id": draw_id})).await;
    assert_eq!(code, 409, "{v}");
    let (_, st) = get(&base, &tok, "/setup/status").await;
    assert_eq!(st["plan"]["pace"]["dial"], 6, "{st}");
    assert_eq!(st["plan"]["pace"]["original_dial"], 8, "{st}");
    assert!(st["plan"]["pace"]["changed_at"].as_i64().unwrap() >= t0, "{st}");
    assert_eq!(st["next_window_opens_at"].as_i64(), Some(shown[0].0), "{st}");

    // The pace on record is now 6: a change to 4 goes from 6, and is recorded with the
    // route's account.
    let (_, p4) = get(&base, &tok, &format!("/plan/pace?dial=4&card={card}")).await;
    assert_eq!(p4["card"].as_str(), Some(card.as_str()), "the card stays open after Apply: {p4}");
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 4, "card": card, "draw_id": p4["draw"]["id"]})).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["from_dial"], 6, "{v}");
    assert_eq!(waiting_windows(&base, &tok).await, shown_sends(&p4));
    let (_, p) = get(&base, &tok, "/plan/pace").await;
    assert_eq!((p["dial"].as_u64(), p["original_dial"].as_u64()), (Some(4), Some(8)), "{p}");
    assert_eq!(event_count(&state, "plan.repaced"), 2);
    let detail: String = state.store_guard().unwrap().conn().query_row(
        "SELECT detail FROM events WHERE kind='plan.repaced' ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
    assert!(detail.starts_with("plan_id=") && detail.contains("from_dial=6 to_dial=4 moved=3") && detail.contains("paused=true"), "{detail}");
}

/// Wiring only (the refusals themselves are the engine's plan gate tests and `pace_card`'s):
/// a gate refusal is a 409 with its words on Apply and the same words on the card; a card
/// refusal is a 409 with its words; a completed plan keeps the write routes' own 409.
#[tokio::test]
async fn each_refusal_reaches_apply_with_its_words_and_nothing_is_written() {
    let (state, base, tok, _dir) = started_plan().await;
    let plan_id: i64 = state.store_guard().unwrap().conn().query_row("SELECT id FROM plans", [], |r| r.get(0)).unwrap();
    let (_, p6) = get(&base, &tok, "/plan/pace?dial=6").await;
    let card = p6["card"].as_str().unwrap().to_string();
    let draw_id = p6["draw"]["id"].clone();
    let before = all_windows(&base, &tok).await;
    let refused = |code: u16, v: &serde_json::Value, words: &str| {
        assert_eq!((code, v["error"].as_str()), (409, Some(words)), "{v}");
    };

    // The current pace: the card asked about it says what Apply says, and shows no draw.
    let same = "the plan already runs at pace 8 — choose a different pace (the same pace is never redrawn)";
    let (_, p) = get(&base, &tok, &format!("/plan/pace?dial=8&card={card}")).await;
    assert_eq!((&p["can_change"], &p["why_not"], &p["draw"]), (&serde_json::json!(false), &serde_json::json!(same), &serde_json::Value::Null), "{p}");
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 8, "card": card, "draw_id": draw_id})).await;
    refused(code, &v, same);

    // The card's own refusals.
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 6, "card": "not-a-card", "draw_id": draw_id})).await;
    refused(code, &v, "the server no longer holds this card's schedules (it restarted, or the card was closed) — nothing was moved; the card now shows a new schedule");
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 5, "card": card, "draw_id": draw_id})).await;
    refused(code, &v, "this card shows no schedule for pace 5 — move the dial to it to see one; nothing was moved");

    // A send stopped since the draw: the waiting sends changed. The card then shows a new
    // schedule and says why.
    {
        let s = state.store_guard().unwrap();
        let eng = engine::Engine::new(&s);
        let id = eng.waiting_sends(plan_id).unwrap()[0].id;
        assert!(eng.mark_failed(id).unwrap());
    }
    let before_changed = txs(&base, &tok).await;
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 6, "card": card, "draw_id": draw_id})).await;
    refused(code, &v, "the waiting sends changed since this schedule was drawn — nothing was moved");
    assert_eq!(txs(&base, &tok).await, before_changed, "nothing moved");
    let (_, p) = get(&base, &tok, &format!("/plan/pace?dial=6&card={card}")).await;
    assert_eq!((p["card"].as_str(), p["draw"]["replaced"].as_str()), (Some(card.as_str()), Some("sends_changed")), "{p}");
    assert_eq!(shown_sends(&p).len(), 2, "{p}");

    // A lock and unlock: the card's schedule belongs to the session that ended.
    assert_eq!(post(&base, &tok, "/vault/lock", serde_json::json!({})).await.0, 200);
    let (code, v) = post(&base, &tok, "/vault/open", serde_json::json!({"name": VAULT, "password": PASSWORD})).await;
    assert_eq!(code, 200, "{v}");
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 6, "card": card, "draw_id": draw_id})).await;
    refused(code, &v, "the vault was locked or reopened since this schedule was drawn — nothing was moved; the card now shows a new schedule");
    let (_, p) = get(&base, &tok, &format!("/plan/pace?dial=6&card={card}")).await;
    assert_ne!(p["card"].as_str(), Some(card.as_str()), "a new card for the new session: {p}");
    let card = p["card"].as_str().unwrap().to_string();

    // A send going out right now (a live broadcast lease): the gate's words, on both.
    {
        let s = state.store_guard().unwrap();
        let eng = engine::Engine::new(&s);
        let id = eng.waiting_sends(plan_id).unwrap()[0].id;
        let ident = eng.tx_identity(id).unwrap();
        let txid: String = s.conn().query_row("SELECT txid FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
        assert!(eng.acquire_broadcast_lease(id, &ident, &s.vault_uuid().unwrap(), &txid).unwrap());
    }
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 6, "card": card, "draw_id": draw_id})).await;
    refused(code, &v, &format!(
        "the pace of plan {plan_id} cannot be changed: a send is going out right now — try again in a minute, once it has settled"));
    let (_, p) = get(&base, &tok, &format!("/plan/pace?dial=6&card={card}")).await;
    assert_eq!(p["can_change"], false, "{p}");
    assert_eq!(p["why_not"], "a send is going out right now — try again in a minute, once it has settled", "{p}");
    assert!(p["draw"].is_null(), "{p}");

    // Completed: the previous migration is history.
    state.store_guard().unwrap().conn().execute("UPDATE plans SET status = 'completed'", []).unwrap();
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 5, "card": card, "draw_id": draw_id})).await;
    refused(code, &v, &format!(
        "plan {plan_id} is completed — it is the previous migration, not the current plan, and cannot be approved, built or started again; generate a new plan (Wizard → Dial step / POST /plan/generate)"));
    let (_, p) = get(&base, &tok, "/plan/pace").await;
    assert_eq!((&p["can_change"], &p["why_not"]), (&serde_json::json!(false), &serde_json::json!("the plan is completed")), "{p}");
    assert_eq!(event_count(&state, "plan.repaced"), 0);
    assert_eq!(all_windows(&base, &tok).await, before, "no refusal moved a window");
}

/// Wiring only (the rule is `pace_card`'s and the planner's): every `draw` says where it
/// lands and whether Draw again is offered; `draw_again=1` inside the usual range is a 409
/// with its words and nothing changes, outside it a new `draw` that the card then holds. The
/// card's generator is seeded: these are `pace_card`'s seed-1 (usual) and seed-11 (early)
/// schedules for three sends at pace 6.
#[tokio::test]
async fn draw_again_is_wired_with_its_position_and_refusal() {
    let (state, base, tok, _dir) = started_plan().await;
    let before = txs(&base, &tok).await;
    let last_send_secs = |p: &serde_json::Value| p["draw"]["last_send_at"].as_i64().unwrap() - p["draw"]["drawn_at"].as_i64().unwrap();
    let verdict = |p: &serde_json::Value| (p["draw"]["position"].clone(), p["draw"]["can_draw_again"].clone());

    // Inside the usual range: refused with its words, the schedule unchanged.
    state.seed_pace_card_generator(1);
    let (_, p) = get(&base, &tok, "/plan/pace?dial=6").await;
    assert_eq!((verdict(&p), last_send_secs(&p)), ((serde_json::json!("usual"), serde_json::json!(false)), 44817), "{p}");
    let card = p["card"].as_str().unwrap().to_string();
    let (code, r) = get(&base, &tok, &format!("/plan/pace?dial=6&card={card}&draw_again=1")).await;
    assert_eq!((code, r["error"].as_str()), (409, Some(
        "this schedule at pace 6 is inside the usual range — Draw again is only for a schedule earlier or later than usual; nothing was changed")), "{r}");
    let (_, again) = get(&base, &tok, &format!("/plan/pace?dial=6&card={card}")).await;
    assert_eq!(again["draw"], p["draw"], "refused: the schedule is unchanged");

    // Earlier than usual: Draw again answers a new schedule on the same card, and holds it.
    state.seed_pace_card_generator(11);
    let (_, p) = get(&base, &tok, "/plan/pace?dial=6").await;
    assert_eq!((verdict(&p), last_send_secs(&p)), ((serde_json::json!("early"), serde_json::json!(true)), 19101), "{p}");
    let card = p["card"].as_str().unwrap().to_string();
    let (code, r) = get(&base, &tok, &format!("/plan/pace?dial=6&card={card}&draw_again=1")).await;
    assert_eq!(code, 200, "{r}");
    assert_eq!((r["card"].as_str(), &r["draw"]["replaced"]), (Some(card.as_str()), &serde_json::Value::Null), "{r}");
    assert_eq!((verdict(&r), last_send_secs(&r)), ((serde_json::json!("early"), serde_json::json!(true)), 32079), "a new schedule (early again on this seed): {r}");
    let (_, again) = get(&base, &tok, &format!("/plan/pace?dial=6&card={card}")).await;
    assert_eq!(again["draw"], r["draw"], "the card holds the new schedule");
    assert_eq!(txs(&base, &tok).await, before, "Draw again writes nothing");
}

/// D127 ticket 04, wiring only (the rules are `pace_card`'s): the card says when its
/// schedule runs out, and Apply on a schedule that ran out is a 409 with its words and
/// nothing written; the next ask shows a new schedule and says why. The card's clock is
/// moved ahead, not slept on.
#[tokio::test]
async fn a_schedule_that_ran_out_is_refused_on_apply_and_replaced_on_the_card() {
    let (state, base, tok, _dir) = started_plan().await;
    // Seed 42 at pace 10: the first send is hours away, so the schedule runs out 15 minutes
    // after it was drawn.
    state.seed_pace_card_generator(42);
    let (_, p) = get(&base, &tok, "/plan/pace?dial=10").await;
    let card = p["card"].as_str().unwrap().to_string();
    let d = &p["draw"];
    assert_eq!(d["expires_at"].as_i64().unwrap() - d["drawn_at"].as_i64().unwrap(), 900, "{p}");

    let before = txs(&base, &tok).await;
    state.move_pace_card_clock_ahead(900);
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 10, "card": card, "draw_id": d["id"]})).await;
    assert_eq!((code, v["error"].as_str()), (409, Some(
        "this schedule ran out: a schedule is held for 15 minutes — nothing was moved; the card now shows a new schedule")), "{v}");
    assert_eq!(txs(&base, &tok).await, before, "nothing moved");
    assert_eq!(event_count(&state, "plan.repaced"), 0);

    let (_, p) = get(&base, &tok, &format!("/plan/pace?dial=10&card={card}")).await;
    assert_eq!((p["card"].as_str(), p["draw"]["replaced"].as_str()), (Some(card.as_str()), Some("expired")), "{p}");
}

/// D127 decision 1, wiring only (the rule is `pace_card`'s): Apply names the schedule the
/// card showed; when the card's timer replaced it while the confirmation was open, Apply of
/// the old one is a 409 with its words and nothing is written.
#[tokio::test]
async fn apply_of_a_schedule_replaced_while_confirming_is_refused() {
    let (state, base, tok, _dir) = started_plan().await;
    let (_, shown) = get(&base, &tok, "/plan/pace?dial=10").await;
    let card = shown["card"].as_str().unwrap().to_string();
    // The schedule runs out with the dialog open; the card's timer asks again.
    state.move_pace_card_clock_ahead(900);
    let (_, held) = get(&base, &tok, &format!("/plan/pace?dial=10&card={card}")).await;
    assert_eq!(held["draw"]["replaced"], "expired", "{held}");
    assert_eq!((&shown["draw"]["id"], &held["draw"]["id"]), (&serde_json::json!(1), &serde_json::json!(2)), "{held}");

    let before = txs(&base, &tok).await;
    let (code, v) = post(&base, &tok, "/plan/pace", serde_json::json!({"dial": 10, "card": card, "draw_id": shown["draw"]["id"]})).await;
    assert_eq!((code, v["error"].as_str()), (409, Some(
        "the schedule shown is no longer the one held for pace 10 — nothing was moved; the card now shows a new schedule")), "{v}");
    assert_eq!(txs(&base, &tok).await, before, "nothing moved");
    assert_eq!(event_count(&state, "plan.repaced"), 0);
}
