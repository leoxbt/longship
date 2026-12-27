//! Waiting sends: the one engine module that answers which sends are waiting, due now,
//! late, and whether a plan is behind (deepen-core 06). A waiting send is signed, not going
//! out right now (no broadcast lease) and not stopped (D124).
//!
//! Every case runs on a real started plan whose windows come from the planner (pace 10:
//! windows about two hours long, days apart, so they never overlap) and are read back
//! through the module; the clock is placed relative to them.

use engine::{Behind, Engine, GapKept, Signer, SignedTx, TxState, WindowRow};
use planner::{Dial, FeeContext, InputUtxo, ScriptType, VecAddressSource};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use store::Store;

struct StubSigner;
impl Signer for StubSigner {
    fn sign(&mut self, planned_tx_id: i64, _psbt: &str) -> engine::Result<SignedTx> {
        Ok(SignedTx { planned_tx_id, txid: format!("stubtxid{planned_tx_id}"), raw_hex: format!("beef{planned_tx_id:02}") })
    }
}

const NOW: u64 = 1_700_000_000;
/// The manual tick's grace: a window that opened less than this long ago is due, not missed.
const GRACE: u64 = 90;

/// Fixture by SQL: no engine interface imports a wallet or its coins (the server's sync
/// does).
fn seed_coins(store: &Store, outpoints: &[String]) {
    store.conn().execute(
        "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')", []).unwrap();
    for op in outpoints {
        store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES (?1, 1, 'addr', 'wpkh', 150000, 10)", [op]).unwrap();
    }
}

/// A plan of four signed sends at `pace` (started at NOW unless `start` is false) and its
/// four windows in window order.
fn plan(start: bool, pace: u8) -> (tempfile::TempDir, Store, i64, Vec<WindowRow>) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    let outpoints: Vec<String> = (0..4).map(|i| format!("op{i}:0")).collect();
    seed_coins(&store, &outpoints);
    let engine = Engine::new(&store);
    let utxos: Vec<InputUtxo> = outpoints.iter()
        .map(|o| InputUtxo { address: None, outpoint: o.clone(), amount_sats: 150_000, script_type: ScriptType::Wpkh, confirmations: 10, key_exposure: Default::default() })
        .collect();
    let mut addrs = VecAddressSource::new((0..32).map(|i| format!("bc1qdst{i}")).collect());
    let mut rng = ChaCha8Rng::seed_from_u64(7);
    let plan_id = engine::generate_and_commit(&engine, &utxos, &mut addrs, Dial::new(pace).unwrap(),
        &FeeContext { market_sat_per_vb: 5.0, now_unix: NOW }, &mut rng).unwrap();
    let ids = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    for (i, &id) in ids.iter().enumerate() {
        engine.begin_build(id).unwrap();
        engine.record_psbt_built(id, &format!("psbt{i}")).unwrap();
    }
    engine.sign_ready_batch(plan_id, &mut StubSigner, 1_700_000_000).unwrap();
    if start {
        engine.start_plan_anchored(plan_id, NOW, NOW).unwrap();
    }
    let rows = engine.waiting_sends(plan_id).unwrap();
    assert_eq!(rows.len(), 4, "every signed send of a fresh plan is waiting");
    for w in rows.windows(2).filter(|_| pace == 10) {
        assert!(w[0].not_after < w[1].not_before, "precondition: the windows do not overlap: {rows:?}");
    }
    (dir, store, plan_id, rows)
}

/// Where the clock stands, relative to one send's window (by position in window order).
#[derive(Clone, Copy, Debug)]
enum Clock {
    /// One second before it opens.
    Before(usize),
    /// The second it opens.
    Opens(usize),
    /// The last second it is open.
    Closes(usize),
    /// One second after it closed.
    After(usize),
}

impl Clock {
    fn at(self, rows: &[WindowRow]) -> u64 {
        (match self {
            Clock::Before(i) => rows[i].not_before - 1,
            Clock::Opens(i) => rows[i].not_before,
            Clock::Closes(i) => rows[i].not_after,
            Clock::After(i) => rows[i].not_after + 1,
        }) as u64
    }
}

/// What is done to the plan before the clock is read.
#[derive(Clone, Copy, Debug)]
enum Setup {
    /// A started plan, nothing else.
    Started,
    /// Never started: its windows are placeholders.
    NotStarted,
    /// The engine is paused.
    Paused,
    /// Send `.0` is going out right now (holds a broadcast lease).
    InFlight(usize),
    /// Send `.0` is stopped (a new address it pays was already used, D124).
    Stopped(usize),
}

struct Case {
    name: &'static str,
    setup: Setup,
    clock: Clock,
    /// Positions (window order) of the waiting sends.
    waiting: &'static [usize],
    /// Positions of the sends due now, in the order they are handed out.
    due: &'static [usize],
    /// Positions of the waiting sends whose window opened and is still open (the beat's
    /// "anything to run the send pass for"; pause is the beat's own check).
    open: &'static [usize],
    /// Positions of the late sends (window lapsed unsent).
    late: &'static [usize],
    /// `Some((overdue, late))` when the plan is behind.
    behind: Option<(usize, usize)>,
}

const ALL: &[usize] = &[0, 1, 2, 3];

const CASES: &[Case] = &[
    Case { name: "before the first window: nothing due, nothing late", setup: Setup::Started, clock: Clock::Before(0),
        waiting: ALL, due: &[], open: &[], late: &[], behind: None },
    Case { name: "a window is due from the second it opens", setup: Setup::Started, clock: Clock::Opens(0),
        waiting: ALL, due: &[0], open: &[0], late: &[], behind: None },
    Case { name: "…until its last second; one open window is not behind", setup: Setup::Started, clock: Clock::Closes(0),
        waiting: ALL, due: &[0], open: &[0], late: &[], behind: None },
    Case { name: "a lapsed window is late, and one late send is behind", setup: Setup::Started, clock: Clock::After(0),
        waiting: ALL, due: &[], open: &[], late: &[0], behind: Some((1, 1)) },
    Case { name: "a window that just opened is not yet overdue", setup: Setup::Started, clock: Clock::Opens(1),
        waiting: ALL, due: &[1], open: &[1], late: &[0], behind: Some((1, 1)) },
    Case { name: "two lapsed windows", setup: Setup::Started, clock: Clock::After(1),
        waiting: ALL, due: &[], open: &[], late: &[0, 1], behind: Some((2, 2)) },
    Case { name: "a send going out right now is not waiting and not due", setup: Setup::InFlight(0), clock: Clock::Opens(0),
        waiting: &[1, 2, 3], due: &[], open: &[], late: &[], behind: None },
    // Today's rule, kept on purpose: the missed-window count still names a send whose lease
    // is resolving after its window lapsed (it is the one the catch-up cannot move).
    Case { name: "a send going out right now whose window lapsed is still counted late", setup: Setup::InFlight(0), clock: Clock::After(0),
        waiting: &[1, 2, 3], due: &[], open: &[], late: &[0], behind: None },
    // D133: while a send is going out (or an interrupted one is unresolved) the catch-up
    // waits for it — that send's own record keeps the planned gap behind it.
    Case { name: "while a send is going out the plan is not behind, even with a lapsed window", setup: Setup::InFlight(0), clock: Clock::After(1),
        waiting: &[1, 2, 3], due: &[], open: &[], late: &[0, 1], behind: None },
    Case { name: "a stopped send is not waiting and not due", setup: Setup::Stopped(0), clock: Clock::Opens(0),
        waiting: &[1, 2, 3], due: &[], open: &[], late: &[], behind: None },
    Case { name: "a stopped send is never late and never puts the plan behind", setup: Setup::Stopped(0), clock: Clock::After(0),
        waiting: &[1, 2, 3], due: &[], open: &[], late: &[], behind: None },
    Case { name: "the sends behind a stopped one stay due", setup: Setup::Stopped(0), clock: Clock::Opens(1),
        waiting: &[1, 2, 3], due: &[1], open: &[1], late: &[], behind: None },
    Case { name: "an un-started plan waits, but nothing is due, late or behind", setup: Setup::NotStarted, clock: Clock::After(3),
        waiting: ALL, due: &[], open: &[], late: &[], behind: None },
    Case { name: "an un-started plan has no open window", setup: Setup::NotStarted, clock: Clock::Opens(0),
        waiting: ALL, due: &[], open: &[], late: &[], behind: None },
    Case { name: "paused: nothing is handed out, the rest reads as usual", setup: Setup::Paused, clock: Clock::After(0),
        waiting: ALL, due: &[], open: &[], late: &[0], behind: Some((1, 1)) },
    Case { name: "paused inside a window", setup: Setup::Paused, clock: Clock::Opens(0),
        waiting: ALL, due: &[], open: &[0], late: &[], behind: None },
];

/// Each case on its own fresh store (opening an encrypted store takes seconds, so the cases
/// run side by side).
#[test]
fn waiting_sends_rules() {
    std::thread::scope(|scope| {
        for case in CASES {
            scope.spawn(|| check(case));
        }
    });
}

fn check(case: &Case) {
    let (_dir, store, plan_id, rows) = plan(!matches!(case.setup, Setup::NotStarted), 10);
    let engine = Engine::with_paused(&store, matches!(case.setup, Setup::Paused));
    match case.setup {
        Setup::InFlight(i) => {
            let id = rows[i].id;
            let uuid = store.vault_uuid().unwrap();
            assert!(engine.acquire_broadcast_lease(id, &rows[i].identity, &uuid, &format!("stubtxid{id}")).unwrap());
        }
        Setup::Stopped(i) => {
            let id = rows[i].id;
            assert!(engine.stop_for_address_used(id, &rows[i].identity, &format!("stubtxid{id}"), &["bc1qreused".into()], NOW).unwrap());
        }
        Setup::Started | Setup::NotStarted | Setup::Paused => {}
    }
    let now = case.clock.at(&rows);
    let ids = |pos: &[usize]| pos.iter().map(|&i| rows[i].id).collect::<Vec<i64>>();
    let name = case.name;

    let waiting: Vec<WindowRow> = engine.waiting_sends(plan_id).unwrap();
    let expected_waiting: Vec<WindowRow> = case.waiting.iter().map(|&i| rows[i].clone()).collect();
    assert_eq!(waiting, expected_waiting, "{name}: waiting");

    let due = engine.due_broadcasts(plan_id, now).unwrap();
    assert_eq!(due.iter().map(|(id, _)| *id).collect::<Vec<_>>(), ids(case.due), "{name}: due");
    for (id, raw) in &due {
        assert_eq!(raw, &format!("beef{id:02}"), "{name}: the due send carries its signed bytes");
    }

    let mut open = engine.waiting_with_open_window(plan_id, now).unwrap();
    open.sort();
    assert_eq!(open, ids(case.open), "{name}: open windows");

    let mut late = engine.expired_signed(plan_id, now).unwrap();
    late.sort();
    assert_eq!(late, ids(case.late), "{name}: late");

    let behind = engine.behind(plan_id, now, GRACE).unwrap();
    match case.behind {
        None => assert_eq!(behind, None, "{name}: behind"),
        Some((overdue, expired)) => {
            let Behind { rows: moved, overdue: o, expired: e } = behind.unwrap_or_else(|| panic!("{name}: behind"));
            assert_eq!((o, e), (overdue, expired), "{name}: overdue, late");
            assert_eq!(moved, expected_waiting, "{name}: a plan behind moves every waiting send");
        }
    }
}

/// Due sends are handed out earliest window first (the beat sends the head of the list).
/// At pace 1 the windows are about eleven hours long and overlap.
#[test]
fn due_sends_come_earliest_window_first() {
    let (_dir, store, plan_id, rows) = plan(true, 1);
    let engine = Engine::new(&store);
    let now = rows[1].not_before as u64;
    assert!(rows[0].not_after as u64 >= now && rows[1].not_after as u64 >= now, "precondition: two windows open: {rows:?}");
    let due: Vec<i64> = engine.due_broadcasts(plan_id, now).unwrap().into_iter().map(|(id, _)| id).collect();
    assert_eq!(&due[..2], &[rows[0].id, rows[1].id]);
}

/// Two waiting windows opened more than the grace ago, neither lapsed: behind. One second
/// earlier the second one is still inside the grace (merely due): not behind. At pace 1 the
/// windows are about eleven hours long and overlap.
#[test]
fn two_overdue_windows_put_a_plan_behind_one_opened_within_the_grace_does_not() {
    let (_dir, store, plan_id, rows) = plan(true, 1);
    let engine = Engine::new(&store);
    let now = rows[1].not_before as u64 + GRACE;
    assert!(rows[0].not_after as u64 >= now && rows[1].not_after as u64 >= now, "precondition: neither lapsed: {rows:?}");
    assert!(rows[2].not_before as u64 > now - GRACE, "precondition: the third is not overdue: {rows:?}");
    let behind = engine.behind(plan_id, now, GRACE).unwrap().expect("two overdue");
    assert_eq!((behind.overdue, behind.expired), (2, 0));
    assert_eq!(engine.behind(plan_id, now - 1, GRACE).unwrap(), None, "the second opened within the grace");
}

/// Send `row` the way the pass does: lease it, then record it as sent.
fn send(engine: &Engine, store: &Store, row: &WindowRow) {
    let uuid = store.vault_uuid().unwrap();
    let txid = format!("stubtxid{}", row.id);
    assert!(engine.acquire_broadcast_lease(row.id, &row.identity, &uuid, &txid).unwrap());
    assert!(engine.record_broadcast_leased(row.id, &txid, &row.identity, &uuid).unwrap());
}

/// Lease `row` as a pass a crash interrupted would leave it: the lease older than the
/// stale-lease age, never resolved.
fn interrupt(engine: &Engine, store: &Store, row: &WindowRow) {
    let uuid = store.vault_uuid().unwrap();
    assert!(engine.acquire_broadcast_lease(row.id, &row.identity, &uuid, &format!("stubtxid{}", row.id)).unwrap());
    store.conn().execute(
        "UPDATE broadcast_leases SET created_at = strftime('%s','now') - 700 WHERE planned_tx_id = ?1", [row.id]).unwrap();
}

/// The stale-lease age the server uses (a lease older than this was left by a crash).
const STALE: u64 = 600;

/// Each send as (id, window open, window close).
fn bounds(rows: &[WindowRow]) -> Vec<(i64, i64, i64)> {
    rows.iter().map(|r| (r.id, r.not_before, r.not_after)).collect()
}

/// D133: a send that went out late (here an hour after its window opened) moves every
/// waiting send later by that hour, so the next one still opens the planned gap after the
/// moment the late one actually went out; window lengths and order are kept.
#[test]
fn a_late_send_keeps_the_planned_gap_behind_it() {
    let (_dir, store, plan_id, rows) = plan(true, 10);
    let engine = Engine::new(&store);
    send(&engine, &store, &rows[0]);
    let kept = engine.keep_gap_after_send(plan_id, rows[0].id, 1_700_649_104, GRACE, STALE).unwrap();
    assert_eq!(kept, Some(GapKept { shifted: 3, late_secs: 3_600 }));
    assert_eq!(bounds(&engine.waiting_sends(plan_id).unwrap()),
        vec![(2, 1_700_807_532, 1_700_815_181), (3, 1_701_100_716, 1_701_108_704), (4, 1_701_295_173, 1_701_302_789)],
        "every waiting send one hour later");
}

/// D133: a send that went out within the grace of its window opening is on time — no window
/// moves.
#[test]
fn an_on_time_send_moves_no_window() {
    let (_dir, store, plan_id, rows) = plan(true, 10);
    let engine = Engine::new(&store);
    send(&engine, &store, &rows[0]);
    let kept = engine.keep_gap_after_send(plan_id, rows[0].id, 1_700_645_594, GRACE, STALE).unwrap();
    assert_eq!(kept, None);
    assert_eq!(engine.waiting_sends(plan_id).unwrap(), rows[1..].to_vec());
}

/// D133 keeps D55, D124 and audit F2: a stopped send and one going out right now keep their
/// windows when a late send moves the rest, and an un-started plan is never moved.
#[test]
fn a_late_send_moves_only_waiting_sends_of_a_started_plan() {
    let (_dir, store, plan_id, rows) = plan(true, 10);
    let engine = Engine::new(&store);
    let uuid = store.vault_uuid().unwrap();
    assert!(engine.stop_for_address_used(rows[2].id, &rows[2].identity, &format!("stubtxid{}", rows[2].id), &["bc1qreused".into()], NOW).unwrap());
    assert!(engine.acquire_broadcast_lease(rows[3].id, &rows[3].identity, &uuid, &format!("stubtxid{}", rows[3].id)).unwrap());
    send(&engine, &store, &rows[0]);
    let kept = engine.keep_gap_after_send(plan_id, rows[0].id, 1_700_646_104, GRACE, STALE).unwrap();
    assert_eq!(kept, Some(GapKept { shifted: 1, late_secs: 600 }));
    assert_eq!(bounds(&engine.waiting_sends(plan_id).unwrap()), vec![(2, 1_700_804_532, 1_700_812_181)]);
    engine.release_broadcast_lease(rows[3].id).unwrap();
    assert_eq!(bounds(&engine.waiting_sends(plan_id).unwrap()),
        vec![(2, 1_700_804_532, 1_700_812_181), (4, 1_701_291_573, 1_701_299_189)],
        "the send that was going out kept its window");

    let (_dir2, store2, plan2, rows2) = plan(false, 10);
    let engine2 = Engine::new(&store2);
    assert_eq!(engine2.keep_gap_after_send(plan2, rows2[0].id, 1_700_649_104, GRACE, STALE).unwrap(), None);
    assert_eq!(engine2.waiting_sends(plan2).unwrap(), rows2, "an un-started plan is not moved");
}


/// D133 with two interrupted sends: when the first goes out late, the second (still leased,
/// never resolved) moves with the waiting sends by the same lateness, and it is not handed
/// back for resolving before its moved window opens. So it goes out the planned gap after the
/// first, and its own lateness is then within the grace (nothing moves twice).
#[test]
fn an_interrupted_send_moves_with_the_waiting_sends_and_waits_for_its_window() {
    let (_dir, store, plan_id, rows) = plan(true, 10);
    let engine = Engine::new(&store);
    interrupt(&engine, &store, &rows[1]);
    send(&engine, &store, &rows[0]);
    let kept = engine.keep_gap_after_send(plan_id, rows[0].id, 1_700_649_104, GRACE, STALE).unwrap();
    assert_eq!(kept, Some(GapKept { shifted: 3, late_secs: 3_600 }));
    assert_eq!(bounds(&engine.waiting_sends(plan_id).unwrap()),
        vec![(3, 1_701_100_716, 1_701_108_704), (4, 1_701_295_173, 1_701_302_789)]);
    let interrupted_at = |now: u64| -> Vec<i64> {
        engine.interrupted_sends(STALE, now).unwrap().iter().map(|l| l.planned_tx_id).collect()
    };
    assert_eq!(interrupted_at(1_700_807_531), Vec::<i64>::new(), "its moved window has not opened");
    assert_eq!(interrupted_at(1_700_807_532), vec![2], "from the second its moved window opens");
}
