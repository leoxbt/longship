//! Redraw (D125, D130): a new plan from the saved plan's coins, pace, output shape and
//! smallest output, made in place of the current one before Start — all or nothing. The
//! plan gate answers whether it may run; a failure anywhere leaves the current plan, its
//! coins and its addresses exactly as they were.

use engine::{Engine, Error, Handout, NewPlan, RedrawRefusal, Verdict};
use planner::{Dial, FeeContext, InputUtxo, MigrationPlan, OutputShape, ScriptType, VecAddressSource};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use store::{PlanNotes, SkippedCoins, SkippedGroup, Store};

const NOW: u64 = 1_700_000_000;
const DEST: i64 = 2;

fn test_store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    (dir, s)
}

/// A vault with an old wallet (id 1) holding `coins` and a destination wallet (id 2). Fixture
/// by SQL: no engine interface imports a wallet or its coins (the server's sync does).
fn vault(coins: &[&str]) -> (tempfile::TempDir, Store) {
    let (dir, store) = test_store();
    for role in ["old", "new"] {
        store.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES (?1,'d','wpkh','xpub')", [role],
        ).unwrap();
    }
    for op in coins {
        store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES (?1, 1, 'addr', 'wpkh', 2000000, 10)", [op],
        ).unwrap();
    }
    (dir, store)
}

/// Destination address `i` of the test wallet.
fn dest(i: i64) -> String {
    format!("bc1qdst{i}")
}

/// A plan over `coins` paying destination addresses drawn above `cursor`, with the
/// handout it consumed.
fn make(coins: &[String], pace: u8, cursor: i64, seed: u64) -> NewPlan {
    let utxos: Vec<InputUtxo> = coins.iter().map(|o| InputUtxo {
        address: None,
        outpoint: o.clone(), amount_sats: 2_000_000, script_type: ScriptType::Wpkh, confirmations: 10,
        key_exposure: Default::default(),
    }).collect();
    let mut addrs = VecAddressSource::new((cursor + 1..cursor + 1 + 40).map(dest).collect());
    let fee = FeeContext { market_sat_per_vb: 5.0, now_unix: NOW };
    let plan = planner::Planner::plan(&utxos, &mut addrs, Dial::new(pace).unwrap(), &fee, &mut ChaCha8Rng::seed_from_u64(seed)).unwrap();
    NewPlan { handout: Some(handout_of(&plan, cursor)), plan, notes: None }
}

/// The addresses `plan` pays, as a handout drawn above `cursor`.
fn handout_of(plan: &MigrationPlan, cursor: i64) -> Handout {
    let mut addresses: Vec<(String, i64)> = plan.txs.iter().flat_map(|t| &t.outputs)
        .map(|o| (o.to_address.clone(), o.to_address.trim_start_matches("bc1qdst").parse().unwrap()))
        .collect();
    addresses.sort_by_key(|a| a.1);
    addresses.dedup();
    Handout { wallet_id: DEST, drawn_above: cursor, addresses }
}

/// A committed plan over `coins` at pace 3, split outputs, smallest output 600 000 sats. The
/// shape and smallest output are set by SQL, as the server does: the engine's commit takes
/// neither.
fn committed(store: &Store, coins: &[&str]) -> i64 {
    let coins: Vec<String> = coins.iter().map(|c| c.to_string()).collect();
    let made = make(&coins, 3, -1, 7);
    let h = made.handout.unwrap();
    let id = Engine::new(store).commit_plan(&made.plan, Dial::new(3).unwrap(), Some(DEST), &h.addresses, None).unwrap();
    store.conn().execute("UPDATE plans SET output_shape='split', min_output_sats=600000 WHERE id=?1", [id]).unwrap();
    id
}

/// Plan notes of a plan made at `rate` without a live estimate, with `left_out` set aside.
fn notes(rate: f64, left_out: &[&str]) -> PlanNotes {
    PlanNotes {
        fee_source: "fallback".into(),
        fee_sat_per_vb: rate,
        fee_note: Some("electrum fee estimate unavailable (refused)".into()),
        fee_warning: None,
        skipped_coins: SkippedCoins {
            unconfirmed: SkippedGroup { sats: 300_000, outpoints: left_out.iter().map(|o| o.to_string()).collect(), ..Default::default() },
            ..Default::default()
        },
        address_freshness: "unchecked".into(),
        stale_addresses_skipped: vec![],
    }
}

/// The `plan.generated` line the server writes when it makes a plan (by SQL: the server
/// writes it, not the engine).
fn generated_with(store: &Store, plan_id: i64, fee_source: &str) {
    store.conn().execute(
        "INSERT INTO events (kind, detail) VALUES ('plan.generated', ?1)",
        [format!("plan_id={plan_id} dial=3 txs=2 fee_source={fee_source} fee_sat_per_vb=5 shape=split min_output_sats=600000 scope=all")],
    ).unwrap();
}

/// Every column of every row of `table`, as text — a before/after snapshot. Read by SQL: "the
/// vault is exactly as it was" has no narrower reader.
fn snapshot(store: &Store, table: &str) -> Vec<Vec<(String, String)>> {
    let mut stmt = store.conn().prepare(&format!("SELECT * FROM {table} ORDER BY 1")).unwrap();
    let names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let n = names.len();
    stmt.query_map([], |r| {
        (0..n).map(|i| {
            let v: rusqlite::types::Value = r.get(i)?;
            Ok((names[i].clone(), format!("{v:?}")))
        }).collect::<rusqlite::Result<Vec<_>>>()
    }).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
}

fn vault_snapshot(store: &Store) -> Vec<Vec<Vec<(String, String)>>> {
    ["plans", "planned_txs", "utxos", "addresses", "psbts", "events"].iter().map(|t| snapshot(store, t)).collect()
}

/// Fixture by SQL: move a plan that was never signed to a later phase (`set` is the SQL
/// assignment) — Start needs every send signed and completion needs the chain.
fn set_plan(store: &Store, plan_id: i64, set: &str) {
    store.conn().execute(&format!("UPDATE plans SET {set} WHERE id = ?1"), [plan_id]).unwrap();
}

/// The plans in the vault and the destination addresses recorded, lowest index first. Read
/// by SQL: the engine reads one plan at a time and has no reader for the address rows.
fn plans_and_addresses(store: &Store) -> (i64, Vec<(String, i64)>) {
    let plans = store.conn().query_row("SELECT count(*) FROM plans", [], |r| r.get(0)).unwrap();
    let mut s = store.conn().prepare("SELECT address, derivation_index FROM addresses ORDER BY 2").unwrap();
    let addresses = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<Result<_, _>>().unwrap();
    (plans, addresses)
}

fn refusal(v: Verdict<RedrawRefusal>) -> (RedrawRefusal, String) {
    match v {
        Verdict::Refused(r) => (r.clone(), r.to_string()),
        Verdict::Allowed => panic!("expected a refusal"),
    }
}

/// The plan gate's redraw answer: allowed before Start, refused in today's order with
/// today's words.
#[test]
fn the_plan_gate_answers_whether_the_plan_may_be_redrawn() {
    let (_dir, store) = vault(&["aa:0", "bb:0"]);
    let engine = Engine::new(&store);
    let plan_id = committed(&store, &["aa:0", "bb:0"]);
    generated_with(&store, plan_id, "live");
    assert_eq!(engine.plan_gate(plan_id).unwrap().redraw(), Verdict::Allowed);

    generated_with(&store, plan_id, "override");
    assert_eq!(refusal(engine.plan_gate(plan_id).unwrap().redraw()), (RedrawRefusal::ManualFeeRange,
        "this plan was made with a manual fee range, which is not saved with the plan — use Edit plan, then Create again with your range".into()));

    set_plan(&store, plan_id, "started_at = created_at");
    assert_eq!(refusal(engine.plan_gate(plan_id).unwrap().redraw()), (RedrawRefusal::Started,
        "the plan has started — its schedule is running; a new draw is only possible before Start".into()));

    set_plan(&store, plan_id, "status = 'completed'");
    assert_eq!(refusal(engine.plan_gate(plan_id).unwrap().redraw()), (RedrawRefusal::Finished,
        "the latest plan is finished — create a new one in Pace & fees".into()));

    // A plan that spends nothing.
    let empty = MigrationPlan { txs: vec![], tx_count: 0, total_input_sats: 0, total_fee_sats: 0,
        completion_unix: NOW, privacy_score: 0.0, privacy_notes: String::new() };
    let empty_id = engine.commit_plan(&empty, Dial::new(3).unwrap(), None, &[], None).unwrap();
    assert_eq!(refusal(engine.plan_gate(empty_id).unwrap().redraw()), (RedrawRefusal::NoCoins,
        "the plan has no coins to draw again".into()));
}

/// A redraw replaces the plan by one made from the same coins, pace, output shape and
/// smallest output, paying the same destination addresses' indices again (no gap for the
/// wallet's scan) — and it is the only plan left.
#[test]
fn a_redraw_makes_a_new_plan_from_the_saved_one_and_discards_it_in_one_step() {
    let (_dir, store) = vault(&["aa:0", "bb:0", "cc:0"]);
    let engine = Engine::new(&store);
    let old = committed(&store, &["aa:0", "cc:0"]);
    assert_eq!(plans_and_addresses(&store).1[0].1, 0, "the old plan's handout starts at index 0");

    let basis = engine.redraw_basis(old).unwrap();
    assert_eq!(basis.plan_id, old);
    assert_eq!(basis.pace.value(), 3);
    assert_eq!((basis.shape, basis.min_output_sats), (OutputShape::Split, Some(600_000)));
    let mut coins = basis.coins.clone();
    coins.sort();
    assert_eq!(coins, ["aa:0", "cc:0"], "the saved plan's coins — bb:0 stays out");
    let cursor = engine.address_cursor_after_discard(old, DEST).unwrap();
    assert_eq!(cursor, -1, "the old plan's addresses come back to be drawn again");

    let made = make(&basis.coins, 3, cursor, 99);
    let new_addresses: Vec<String> = made.handout.as_ref().unwrap().addresses.iter().map(|a| a.0.clone()).collect();
    let redrawn = engine.redraw_plan(&basis, || Ok::<_, Error>(made)).unwrap();
    assert!(redrawn.discarded.addresses_reclaimed > 0);

    let new = engine.redraw_basis(redrawn.plan_id).unwrap();
    let mut new_coins = new.coins.clone();
    new_coins.sort();
    assert_eq!(new_coins, ["aa:0", "cc:0"]);
    assert_eq!((new.pace.value(), new.shape, new.min_output_sats), (3, OutputShape::Split, Some(600_000)));
    let (plans, recorded) = plans_and_addresses(&store);
    assert_eq!(plans, 1, "the old plan is gone, not kept alongside");
    assert_eq!(recorded.iter().map(|a| a.0.clone()).collect::<Vec<_>>(), new_addresses);
    assert_eq!(recorded[0].1, 0, "drawn from the same index the old plan started at");

    // The coins are claimed by the new plan: a second plan over them is a double spend.
    let again = make(&["aa:0".to_string()], 3, 50, 1);
    assert!(matches!(engine.commit_plan(&again.plan, Dial::new(3).unwrap(), None, &[], None), Err(Error::DoubleSpend(_))));
}

/// Plan notes are kept with the plan they were made with, and a Redraw puts the new plan's in
/// their place: what the old plan left out is no longer said. A Redraw that fails keeps them.
#[test]
fn plan_notes_belong_to_their_plan_and_a_redraw_replaces_them() {
    let (_dir, store) = vault(&["aa:0", "bb:0"]);
    let engine = Engine::new(&store);
    let made = make(&["aa:0".to_string()], 3, -1, 7);
    let handed_out = made.handout.unwrap().addresses;
    let first = notes(5.0, &["uu:0"]);
    let old = engine.commit_plan(&made.plan, Dial::new(3).unwrap(), Some(DEST), &handed_out, Some(&first)).unwrap();
    assert_eq!(store.plan_notes(old).unwrap(), Some(first.clone()));

    let basis = engine.redraw_basis(old).unwrap();
    engine.redraw_plan(&basis, || Err::<NewPlan, _>(Error::Invariant("no fee estimate".into()))).unwrap_err();
    assert_eq!(store.plan_notes(old).unwrap(), Some(first), "a failed redraw leaves the plan its notes");

    let second = notes(2.5, &[]);
    let cursor = engine.address_cursor_after_discard(old, DEST).unwrap();
    let made = NewPlan { notes: Some(second.clone()), ..make(&basis.coins, 3, cursor, 99) };
    let redrawn = engine.redraw_plan(&basis, || Ok::<_, Error>(made)).unwrap();
    assert_eq!(store.plan_notes(redrawn.plan_id).unwrap(), Some(second));

    // A plan made without any has none.
    let other = make(&["bb:0".to_string()], 3, 50, 1);
    let bare = engine.commit_plan(&other.plan, Dial::new(3).unwrap(), None, &[], None);
    assert_eq!(store.plan_notes(bare.unwrap()).unwrap(), None);
}

/// Any failure leaves the current plan, its coins and its addresses exactly as they were:
/// a make step that fails, and a new plan that fails while it is written — after the old
/// one was already discarded inside the same transaction.
#[test]
fn a_redraw_that_fails_leaves_the_plan_its_coins_and_its_addresses_untouched() {
    let (_dir, store) = vault(&["aa:0", "bb:0"]);
    let engine = Engine::new(&store);
    let old = committed(&store, &["aa:0", "bb:0"]);
    let before = vault_snapshot(&store);
    let basis = engine.redraw_basis(old).unwrap();

    // The make step fails (the fee guard, the planner): its error comes back.
    let err = engine.redraw_plan(&basis, || Err::<NewPlan, _>(Error::Invariant("no fee estimate".into()))).unwrap_err();
    assert_eq!(err.to_string(), "no fee estimate");
    assert_eq!(vault_snapshot(&store), before);

    // The new plan spends a coin the vault does not hold: the claim fails after the old
    // plan's rows were deleted, and the whole step rolls back.
    let cursor = engine.address_cursor_after_discard(old, DEST).unwrap();
    let bad = make(&["aa:0".to_string(), "zz:9".to_string()], 3, cursor, 5);
    let err = engine.redraw_plan(&basis, || Ok::<_, Error>(bad)).unwrap_err();
    assert!(matches!(err, Error::DoubleSpend(ref op) if op == "zz:9"), "{err}");
    assert_eq!(vault_snapshot(&store), before);
    assert_eq!(engine.plan_gate(old).unwrap().redraw(), Verdict::Allowed, "the plan is still there to redraw");
}

/// A redraw runs the plan gate first, and refuses with nothing written when the plan it
/// read is no longer the plan it would discard.
#[test]
fn a_redraw_is_refused_by_the_plan_gate_and_when_the_plan_changed_under_it() {
    let (_dir, store) = vault(&["aa:0", "bb:0"]);
    let engine = Engine::new(&store);
    let old = committed(&store, &["aa:0", "bb:0"]);
    let basis = engine.redraw_basis(old).unwrap();
    let cursor = engine.address_cursor_after_discard(old, DEST).unwrap();

    set_plan(&store, old, "started_at = created_at");
    assert!(matches!(engine.redraw_basis(old), Err(Error::RedrawRefused { reason: RedrawRefusal::Started, .. })));
    let before = vault_snapshot(&store);
    let err = engine.redraw_plan(&basis, || -> Result<NewPlan, Error> { panic!("the make step never runs") }).unwrap_err();
    assert_eq!(err.to_string(), RedrawRefusal::Started.to_string(), "the gate's words, bare");
    assert_eq!(vault_snapshot(&store), before);
    set_plan(&store, old, "started_at = NULL");

    // A new plan drawn above a cursor that has since moved would leave a gap or reuse an
    // address: refused, nothing written.
    let before = vault_snapshot(&store);
    let stale = make(&basis.coins, 3, cursor + 5, 3);
    let err = engine.redraw_plan(&basis, || Ok::<_, Error>(stale)).unwrap_err();
    assert!(matches!(err, Error::RedrawNotPossible { .. }), "{err}");
    assert_eq!(vault_snapshot(&store), before);

    // The plan was replaced by another (plan ids are reused): the old basis is refused.
    let other = Engine::new(&store).redraw_plan(&basis, || Ok::<_, Error>(make(&basis.coins, 3, cursor, 4))).unwrap();
    assert_eq!(other.plan_id, old, "the id comes back");
    let before = vault_snapshot(&store);
    let err = engine.redraw_plan(&basis, || -> Result<NewPlan, Error> { panic!("the make step never runs") }).unwrap_err();
    assert!(matches!(err, Error::RedrawNotPossible { .. }), "{err}");
    assert_eq!(vault_snapshot(&store), before);
}
