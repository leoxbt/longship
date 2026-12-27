//! The gap limit a plan's destination wallet needs (D153): wallet software stops looking
//! for coins after a run of unused addresses (20 by default), and a plan pays its
//! destination addresses in no promised order. The engine answers the one number that is
//! safe whatever the order: the highest address index the plan pays, plus one. No answer
//! when the usual 20 already covers it, or when an index is not known.

use engine::Engine;
use planner::{Dial, MigrationPlan, PlannedOutput, PlannedTx};
use store::Store;

const DEST: i64 = 2;

/// A vault with an old wallet (id 1) and a destination wallet (id 2). Fixture by SQL: no
/// engine interface imports a wallet (the server does).
fn vault() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
    for role in ["old", "new"] {
        store.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES (?1,'d','wpkh','xpub')", [role],
        ).unwrap();
    }
    (dir, store)
}

/// Destination address `i` of the test wallet.
fn dest(i: i64) -> String {
    format!("bc1qdst{i}")
}

/// Commit a plan named `tag` with one transaction per entry of `pays`, each paying the
/// destination addresses at those indices; `handed_out` is the handout recorded with it.
/// The coins are put in by SQL: no engine interface records a coin (the server's scan does).
fn commit(store: &Store, tag: &str, pays: &[Vec<i64>], handed_out: &[i64]) -> i64 {
    let txs: Vec<PlannedTx> = pays.iter().enumerate().map(|(seq, indices)| {
        let outpoint = format!("{tag}{seq}:0");
        store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES (?1, 1, 'addr', 'wpkh', 2000000, 10)", [&outpoint],
        ).unwrap();
        PlannedTx {
            seq,
            inputs: vec![outpoint],
            is_two_input_exception: false,
            outputs: indices.iter().map(|i| PlannedOutput { amount_sats: 400_000, to_address: dest(*i) }).collect(),
            not_before: 1_700_000_000,
            not_after: 1_700_003_600,
            fee_band_sat_per_vb: (4.5, 5.5),
            key_exposure: None,
        }
    }).collect();
    let plan = MigrationPlan {
        tx_count: txs.len(), txs, total_input_sats: 2_000_000 * pays.len() as u64, total_fee_sats: 0,
        completion_unix: 1_700_003_600, privacy_score: 0.5, privacy_notes: String::new(),
    };
    let handout: Vec<(String, i64)> = handed_out.iter().map(|i| (dest(*i), *i)).collect();
    Engine::new(store).commit_plan(&plan, Dial::new(3).unwrap(), Some(DEST), &handout, None).unwrap()
}

/// The row of destination address `i` as a vault from before the index was kept holds it:
/// a full path as its derivation, and the index 0 that store migration 3 gave every older
/// row. By SQL: no interface writes such a row any more.
fn row_from_before_indices_were_kept(store: &Store, i: i64) {
    store.conn().execute(
        "INSERT INTO addresses (wallet_id, address, derivation, derivation_index, used)
         VALUES (?1, ?2, ?3, 0, 1)",
        rusqlite::params![DEST, dest(i), format!("m/84'/0'/0'/0/{i}")],
    ).unwrap();
}

/// `from..=to` in transactions of four outputs, as a plan pays them.
fn in_fours(from: i64, to: i64) -> Vec<Vec<i64>> {
    (from..=to).collect::<Vec<_>>().chunks(4).map(|c| c.to_vec()).collect()
}

#[test]
fn a_plan_paying_addresses_0_to_99_needs_a_gap_limit_of_100() {
    let (_dir, store) = vault();
    let all: Vec<i64> = (0..=99).collect();
    let plan = commit(&store, "a", &in_fours(0, 99), &all);
    assert_eq!(Engine::new(&store).destination_gap_limit(plan).unwrap(), Some(100));
}

#[test]
fn a_second_plan_starting_at_index_100_covers_its_highest_index_not_its_own_count() {
    let (_dir, store) = vault();
    let first: Vec<i64> = (0..=99).collect();
    commit(&store, "a", &in_fours(0, 99), &first);
    // Twelve outputs, indices 100 to 111: the number is 112, not 12.
    let second: Vec<i64> = (100..=111).collect();
    let plan = commit(&store, "b", &in_fours(100, 111), &second);
    assert_eq!(Engine::new(&store).destination_gap_limit(plan).unwrap(), Some(112));
}

#[test]
fn a_plan_the_usual_20_already_covers_gets_no_number() {
    let (_dir, store) = vault();
    let twenty: Vec<i64> = (0..=19).collect();
    let plan = commit(&store, "a", &in_fours(0, 19), &twenty);
    assert_eq!(Engine::new(&store).destination_gap_limit(plan).unwrap(), None);
}

#[test]
fn one_address_past_the_usual_20_gets_a_number() {
    let (_dir, store) = vault();
    let reach: Vec<i64> = (0..=20).collect();
    let plan = commit(&store, "a", &in_fours(0, 20), &reach);
    assert_eq!(Engine::new(&store).destination_gap_limit(plan).unwrap(), Some(21));
}

#[test]
fn the_number_follows_the_highest_address_paid_not_the_highest_handed_out() {
    let (_dir, store) = vault();
    // Addresses 0 to 30 were drawn; the last one's output was folded away, so 29 is the
    // highest address that receives a coin.
    let drawn: Vec<i64> = (0..=30).collect();
    let plan = commit(&store, "a", &in_fours(0, 29), &drawn);
    assert_eq!(Engine::new(&store).destination_gap_limit(plan).unwrap(), Some(30));
}

#[test]
fn a_paid_address_with_no_recorded_index_gives_no_number() {
    let (_dir, store) = vault();
    // No row for address 40: its index is not recorded.
    let recorded: Vec<i64> = (0..=39).collect();
    let plan = commit(&store, "a", &in_fours(0, 40), &recorded);
    assert_eq!(Engine::new(&store).destination_gap_limit(plan).unwrap(), None);
}

#[test]
fn a_paid_address_recorded_before_indices_were_kept_gives_no_number() {
    let (_dir, store) = vault();
    let recorded: Vec<i64> = (0..=39).collect();
    let plan = commit(&store, "a", &in_fours(0, 40), &recorded);
    row_from_before_indices_were_kept(&store, 40);
    assert_eq!(Engine::new(&store).destination_gap_limit(plan).unwrap(), None);
}

#[test]
fn a_plan_with_no_transactions_and_a_plan_that_does_not_exist_get_no_number() {
    let (_dir, store) = vault();
    let empty = commit(&store, "a", &[], &[]);
    assert_eq!(Engine::new(&store).destination_gap_limit(empty).unwrap(), None);
    assert_eq!(Engine::new(&store).destination_gap_limit(999).unwrap(), None);
}
