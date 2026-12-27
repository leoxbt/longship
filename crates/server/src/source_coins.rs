//! The source coin list: the one place a scan's result is written into a vault (D155).
//!
//! Two kinds of scan write it: a scan the user started (`POST /wallets/old/sync`) and the
//! beat's own scan (the confirm pass and the completion check). Both read the chain for
//! seconds or minutes with no lock held, so they can overlap, and a scan that read an
//! address before a coin on it was spent could end after the spend was recorded and write
//! the coin back. [`CoinList::record`] is the only way to write a scan's result, and it
//! writes only when nothing has brought the list up to date since the scan began to read:
//!
//! - **What is guaranteed.** Every list a complete scan records was read, all of it, after
//!   the list recorded before it was written. A recorded list is never replaced by one
//!   that was read, even in part, before it. A scan that began to read after the last
//!   change of the list is always recorded.
//! - **What is not.** Of two scans that overlap, the first to end is recorded and the other
//!   is not, although the other may have read some addresses later. Neither is known to be
//!   the newer one address by address, so the second is dropped whole; the next scan reads
//!   the chain as it is then. And "began to read" is one moment, just before the first
//!   request: a scan can be dropped although everything it read is newer than the list,
//!   when its first answer came only after a record made in between, or when it began
//!   between a beat's record and that beat's removal of confirmed inputs. The rule errs
//!   towards not writing; the recorded list then stands until the next scan.
//!
//! The rows are also never written into another vault than the one the scan read for, nor
//! after the source wallet was replaced (D50), and the prune rules ([`prune_spent`]) and
//! the fail-closed rule (a scan with a failed descriptor prunes nothing; the user's scan
//! never gets here with one) are the ones they were.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

/// A coin a scan found: the source wallet row whose descriptor found it, that row's
/// script type, and the coin.
pub(crate) type FoundCoin = (i64, String, wallet::LocalUtxo);

/// Per vault, how many times its source coin list was brought up to date. In memory: a
/// scan does not outlive the process. Kept across a close and reopen of the vault, because
/// a scan that began before the close still writes into that vault.
#[derive(Default)]
pub(crate) struct CoinList {
    changes: Mutex<HashMap<String, u64>>,
}

/// A scan's place in the order of writes: taken when it begins to read the chain.
pub(crate) struct ScanReading {
    vault_uuid: String,
    /// The active source wallet rows it scans.
    source: Vec<i64>,
    /// The vault's count of changes when the reading began.
    seen: u64,
}

/// Why a scan's result was not written.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotRecorded {
    /// Another vault is open than the one the scan read for.
    VaultChanged,
    /// The source wallet was replaced while the scan read (D50).
    SourceChanged,
    /// The coin list was brought up to date after the scan began to read.
    ListChanged,
    /// The vault or its source rows could not be read: nothing is written.
    Unreadable(String),
}

impl std::fmt::Display for NotRecorded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VaultChanged => f.write_str("the open vault changed during the scan"),
            Self::SourceChanged => f.write_str("the source wallet changed during the scan"),
            // True whichever of the two is the newer (the scan can have seen a coin the list
            // lacks, as the list can hold a change the scan missed), and it gives the remedy.
            Self::ListChanged => f.write_str(
                "This scan was not recorded: the coin list changed while it read the chain, and \
                 neither the scan nor the list is known to be the newer. Scan again for a list that \
                 is up to date. While a transaction is being watched, the migration refreshes the \
                 list itself about every minute."),
            Self::Unreadable(e) => write!(f, "the vault could not be read: {e}"),
        }
    }
}

/// What a prune pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PruneOutcome {
    /// Unclaimed rows deleted because the scan SAW a spender of their outpoint.
    pub deleted: usize,
    /// Claimed rows that left the live set but were KEPT (their planned tx is not
    /// confirmed at depth — the row is released by the confirmed-input prune, a reset, or
    /// the completion archive, never by a scan).
    pub kept_claimed: usize,
    /// The scan was refused as authoritative for at least one coin: an unclaimed coin
    /// vanished from the live set with NO spending transaction in the scanned history,
    /// which is what a lying, lagging, or wrong-network server looks like. Nothing was
    /// deleted for those coins; `chain.scan_suspicious` names them.
    pub suspicious: bool,
}

impl CoinList {
    /// A scan of `vault_uuid`'s active source rows `source` begins to read the chain.
    /// Call it immediately before the scan's first request to the read server, and again
    /// when the scan throws away everything it has read and starts over: a list recorded
    /// before this call is older than everything the scan reads after it.
    pub(crate) fn begin_reading(&self, vault_uuid: &str, source: &[i64]) -> ScanReading {
        let seen = self.lock().get(vault_uuid).copied().unwrap_or(0);
        ScanReading { vault_uuid: vault_uuid.to_string(), source: source.to_vec(), seen }
    }

    /// The vault's coin list was brought up to date by something other than a scan (a
    /// confirmed transaction's inputs were removed): a scan that began to read before this
    /// may still show those coins, so it is not recorded. Call it under the store guard
    /// the change was made with.
    pub(crate) fn changed_outside_a_scan(&self, vault_uuid: &str) {
        *self.lock().entry(vault_uuid.to_string()).or_insert(0) += 1;
    }

    /// Write what a scan found into the open vault `store`: every found coin is upserted,
    /// and when the scan was complete (`spent` is given: every descriptor scan
    /// succeeded) the rows that left the live set are pruned under [`prune_spent`]'s
    /// rules, with `spent` ([`spent_coins`]) the outpoints the scan saw a transaction
    /// spend. Nothing is written, and the reason is the answer, when the vault is
    /// not the one the scan read for, when the source wallet was replaced, or when the
    /// list was brought up to date after the scan began to read.
    ///
    /// A scan with a failed descriptor (the beat's; the user's scan fails closed before
    /// it gets here) is under the same order but is not itself an up-to-date list: it adds
    /// what it found, prunes nothing, and a complete scan that overlaps it is still
    /// recorded.
    pub(crate) fn record(
        &self,
        store: &store::Store,
        reading: &ScanReading,
        found: &[FoundCoin],
        spent: Option<&HashSet<String>>,
    ) -> Result<Option<PruneOutcome>, NotRecorded> {
        let unreadable = |e: &dyn std::fmt::Display| NotRecorded::Unreadable(e.to_string());
        if store.vault_uuid().map_err(|e| unreadable(&e))? != reading.vault_uuid {
            return Err(NotRecorded::VaultChanged);
        }
        let source: Vec<i64> = store
            .conn()
            .prepare("SELECT id FROM wallets WHERE role='old' AND active=1 ORDER BY id")
            .and_then(|mut s| s.query_map([], |r| r.get(0)).and_then(|rows| rows.collect()))
            .map_err(|e| unreadable(&e))?;
        if source != reading.source {
            return Err(NotRecorded::SourceChanged);
        }
        // Held from the check to the last row: two scans cannot both pass it.
        let mut changes = self.lock();
        let count = changes.entry(reading.vault_uuid.clone()).or_insert(0);
        if *count != reading.seen {
            return Err(NotRecorded::ListChanged);
        }
        upsert(store, found);
        record_exposure(store, spent);
        let Some(spent) = spent else { return Ok(None) };
        let live: HashSet<String> = found.iter().map(|(_, _, u)| u.outpoint.clone()).collect();
        let prune = prune_spent(store, &live, spent);
        *count += 1;
        Ok(Some(prune))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, u64>> {
        // A poisoned count is still a count.
        self.changes.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Every coin a finished scan saw a transaction spend, over all the source's wallets. It walks
/// each wallet's history once, so it is made before the store lock is taken.
pub(crate) fn spent_coins(wallets: &[wallet::WatchWallet]) -> HashSet<String> {
    wallets.iter().flat_map(|w| w.spent_outpoints()).collect()
}

/// Upsert scanned coins with their enrichment fields.
fn upsert(store: &store::Store, rows: &[FoundCoin]) {
    // D50 (diff-review M2) defense in depth: a row may only hang off an ACTIVE wallet. A
    // scan that outlived a source replace (route or beat) must not resurrect the
    // superseded key's coins — nor re-anchor a same-key coin back onto its retired id.
    // Fails closed: an unreadable wallet table refuses every row.
    let active: HashSet<i64> = store.conn()
        .prepare("SELECT id FROM wallets WHERE active = 1")
        .and_then(|mut s| s.query_map([], |r| r.get(0)).map(|it| it.filter_map(|r| r.ok()).collect()))
        .unwrap_or_default();
    for (wallet_id, script_type, u) in rows {
        if !active.contains(wallet_id) {
            tracing::warn!(wallet_id, "upsert refused: wallet no longer active (source replaced during the scan)");
            continue;
        }
        let _ = store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations,
                                is_change, confirmed_height, confirmed_at_ts, key_visible)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(outpoint) DO UPDATE SET wallet_id=excluded.wallet_id, amount_sats=excluded.amount_sats, confirmations=excluded.confirmations, script_type=excluded.script_type,
                 is_change=excluded.is_change, confirmed_height=excluded.confirmed_height, confirmed_at_ts=excluded.confirmed_at_ts,
                 key_visible=MAX(excluded.key_visible, COALESCE(utxos.key_visible, 0))",
            rusqlite::params![u.outpoint, wallet_id, u.address, script_type, u.amount_sats, u.confirmations,
                              u.is_change, u.confirmed_height, u.confirmed_at_ts, u.key_visible],
        );
    }
}

/// The part of key exposure one coin's own scan result does not say. A key once seen stays
/// visible: a scan that no longer shows the spend (its transaction was replaced and
/// forgotten, or the server lags) does not hide it again. The key belongs to the address,
/// so every recorded coin of it reads the same. A coin still recorded whose own spend the
/// scan saw (a plan's coin, sent and waiting for its block) has shown its key too.
fn record_exposure(store: &store::Store, spent: Option<&HashSet<String>>) {
    if let Some(spent) = spent {
        let unseen: Vec<String> = store.conn()
            .prepare("SELECT outpoint FROM utxos WHERE key_visible IS NOT 1")
            .and_then(|mut s| s.query_map([], |r| r.get(0)).map(|rows| rows.filter_map(|r| r.ok()).collect()))
            .unwrap_or_default();
        for op in unseen.iter().filter(|op| spent.contains(*op)) {
            let _ = store.conn().execute("UPDATE utxos SET key_visible = 1 WHERE outpoint = ?1", [op]);
        }
    }
    let _ = store.conn().execute(
        "UPDATE utxos SET key_visible = 1
          WHERE key_visible IS NOT 1 AND address IN (SELECT address FROM utxos WHERE key_visible = 1)", []);
}

/// Delete store UTXO rows that are no longer live on-chain, under the safety rules from
/// audit §7 notes 12/30/57. `spent` holds the outpoints the scan observed a transaction
/// spending.
///
/// - a row CLAIMED by a planned tx (`spent_in_plan = 1`) is never deleted by a scan. Its
///   spending tx may merely be in the mempool (note 12 — the retry path still needs the
///   amount row), or the scan may be lying (note 57 — deleting the row would also drop
///   the claim and let the coin be planned twice). Claimed rows are released only by
///   [`crate::scheduler::prune_confirmed_inputs`] (txid-matched confirmation at depth), a
///   plan reset, or the completion archive;
/// - an UNCLAIMED row that left the live set is deleted only when the scan can EXPLAIN
///   why — it saw a transaction spending that outpoint (a coin spent elsewhere, note 30).
///   A coin that simply vanished — no spender in the history — is a server that hid
///   history (an empty-but-"successful" scan, note 57), not a spend: the row is kept and
///   `chain.scan_suspicious` says so.
fn prune_spent(store: &store::Store, live: &HashSet<String>, spent: &HashSet<String>) -> PruneOutcome {
    use crate::scheduler::{log_event, log_event_once};
    let rows: Vec<(String, i64)> = store
        .conn()
        .prepare("SELECT outpoint, spent_in_plan FROM utxos")
        .and_then(|mut s| s.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map(|rows| rows.filter_map(|r| r.ok()).collect()))
        .unwrap_or_default();
    let kept_claimed = rows.iter().filter(|(op, c)| *c == 1 && !live.contains(op)).count();
    let (explained, unexplained): (Vec<&String>, Vec<&String>) = rows
        .iter()
        .filter(|(op, c)| *c == 0 && !live.contains(op))
        .map(|(op, _)| op)
        .partition(|op| spent.contains(*op));
    let mut deleted = 0usize;
    for op in &explained {
        deleted += store
            .conn()
            .execute("DELETE FROM utxos WHERE outpoint = ?1 AND spent_in_plan = 0", rusqlite::params![op])
            .unwrap_or(0);
    }
    if deleted > 0 {
        log_event(store, "wallet.utxos_pruned", &format!(
            "{deleted} unclaimed coin(s) were spent elsewhere (a spending transaction is in the scanned history) and were removed: {}",
            explained.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
        tracing::info!(deleted, kept_claimed, "pruned spent unclaimed utxo rows");
    }
    let suspicious = !unexplained.is_empty();
    if suspicious {
        log_event_once(store, "chain.scan_suspicious", &format!(
            "a successful scan no longer shows {} previously known unclaimed coin(s) on the source wallet but shows NO transaction spending them: {} — treated as NOT authoritative (a lying, lagging, or wrong-network server looks exactly like this); the rows were kept. If the coins really were spent elsewhere, the spend appears in the next honest scan and the rows are removed then",
            unexplained.len(),
            unexplained.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
        tracing::warn!(unexplained = unexplained.len(), "scan hid known coins without a spender — refusing to prune them (suspicious)");
    }
    PruneOutcome { deleted, kept_claimed, suspicious }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_store() -> (tempfile::TempDir, store::Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = store::Store::open(&dir.path().join("t.db"), "pw").unwrap();
        (dir, s)
    }

    /// One active source wallet row; its id. No interface in this crate creates a wallet
    /// row without the import route.
    fn seed_source(store: &store::Store) -> i64 {
        store.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')", []).unwrap();
        store.conn().last_insert_rowid()
    }

    /// A coin row a plan has claimed. No interface in this crate claims a coin without a plan.
    fn seed_claimed_coin(store: &store::Store, wallet_id: i64, outpoint: &str) {
        store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations, spent_in_plan)
             VALUES (?1, ?2, 'addr', 'wpkh', 100000, 10, 1)", rusqlite::params![outpoint, wallet_id]).unwrap();
    }

    fn coin(wallet_id: i64, outpoint: &str) -> FoundCoin {
        (wallet_id, "wpkh".to_string(), wallet::LocalUtxo {
            outpoint: outpoint.to_string(),
            amount_sats: 1000,
            address: format!("addr-{outpoint}"),
            is_change: false,
            confirmations: 5,
            confirmed_height: Some(100),
            confirmed_at_ts: Some(1_700_000_000),
            key_visible: false,
        })
    }

    /// The recorded coin rows, in outpoint order.
    fn rows(store: &store::Store) -> Vec<String> {
        store.conn().prepare("SELECT outpoint FROM utxos ORDER BY outpoint").unwrap()
            .query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
    }

    fn event_count(store: &store::Store, kind: &str) -> i64 {
        store.conn().query_row("SELECT count(*) FROM events WHERE kind = ?1", [kind], |r| r.get(0)).unwrap()
    }

    /// What a scan saw spent: nothing, or coin X.
    fn no_spender() -> HashSet<String> { HashSet::new() }
    fn x_was_spent() -> HashSet<String> { HashSet::from(["x:0".to_string()]) }

    /// A vault with one source row and coin X recorded by a first scan.
    fn vault_with_coin_x() -> (tempfile::TempDir, store::Store, CoinList, String, i64) {
        let (dir, store) = test_store();
        let wallet = seed_source(&store);
        let vault = store.vault_uuid().unwrap();
        let list = CoinList::default();
        let first = list.begin_reading(&vault, &[wallet]);
        assert_eq!(list.record(&store, &first, &[coin(wallet, "x:0")], Some(&no_spender())),
            Ok(Some(PruneOutcome::default())));
        assert_eq!(rows(&store), ["x:0"]);
        (dir, store, list, vault, wallet)
    }

    #[test]
    fn a_scan_that_began_to_read_after_the_last_record_is_recorded() {
        let (_dir, store, list, vault, wallet) = vault_with_coin_x();
        let second = list.begin_reading(&vault, &[wallet]);
        assert_eq!(list.record(&store, &second, &[coin(wallet, "y:0")], Some(&x_was_spent())),
            Ok(Some(PruneOutcome { deleted: 1, kept_claimed: 0, suspicious: false })));
        assert_eq!(rows(&store), ["y:0"]);
    }

    /// The stale write: scan A read coin X, then X was spent and Y arrived, scan B read
    /// that and was recorded. A ends after B. A's list is not written: X is not back, and
    /// Y, which A never saw, is not called suspicious.
    #[test]
    fn a_scan_that_began_to_read_before_a_record_is_not_written_over_it() {
        let (_dir, store, list, vault, wallet) = vault_with_coin_x();
        let a = list.begin_reading(&vault, &[wallet]);
        let b = list.begin_reading(&vault, &[wallet]);
        assert!(list.record(&store, &b, &[coin(wallet, "y:0")], Some(&x_was_spent())).is_ok());
        assert_eq!(list.record(&store, &a, &[coin(wallet, "x:0")], Some(&no_spender())), Err(NotRecorded::ListChanged));
        assert_eq!(rows(&store), ["y:0"]);
        assert_eq!(event_count(&store, "chain.scan_suspicious"), 0);
    }

    /// The same with the scans' beginnings the other way round: B began to read after A
    /// did, yet read coin X's address before the spend, and A (slower to start, or on a
    /// second try) read it after. A is recorded first. B began later but is not newer:
    /// it is not written either.
    #[test]
    fn beginning_later_does_not_make_a_scan_newer_than_a_record_made_while_it_read() {
        let (_dir, store, list, vault, wallet) = vault_with_coin_x();
        let a = list.begin_reading(&vault, &[wallet]);
        let b = list.begin_reading(&vault, &[wallet]);
        assert!(list.record(&store, &a, &[coin(wallet, "y:0")], Some(&x_was_spent())).is_ok());
        assert_eq!(list.record(&store, &b, &[coin(wallet, "x:0")], Some(&no_spender())), Err(NotRecorded::ListChanged));
        assert_eq!(rows(&store), ["y:0"]);
    }

    /// A scan that threw away what it had read and began again after a record has read
    /// everything after it: it is the newer one and is recorded.
    #[test]
    fn a_scan_that_starts_over_after_a_record_is_recorded() {
        let (_dir, store, list, vault, wallet) = vault_with_coin_x();
        let _first_try = list.begin_reading(&vault, &[wallet]);
        let other = list.begin_reading(&vault, &[wallet]);
        assert!(list.record(&store, &other, &[coin(wallet, "x:0")], Some(&no_spender())).is_ok());
        let second_try = list.begin_reading(&vault, &[wallet]);
        assert_eq!(list.record(&store, &second_try, &[coin(wallet, "y:0")], Some(&x_was_spent())),
            Ok(Some(PruneOutcome { deleted: 1, kept_claimed: 0, suspicious: false })));
        assert_eq!(rows(&store), ["y:0"]);
    }

    /// A confirmed transaction's inputs were removed while a scan read: the scan may still
    /// show them, so it is not written. The next scan is.
    #[test]
    fn a_change_outside_a_scan_stops_a_scan_that_began_before_it() {
        let (_dir, store, list, vault, wallet) = vault_with_coin_x();
        let before = list.begin_reading(&vault, &[wallet]);
        store.conn().execute("DELETE FROM utxos WHERE outpoint = 'x:0'", []).unwrap();
        list.changed_outside_a_scan(&vault);
        assert_eq!(list.record(&store, &before, &[coin(wallet, "x:0")], Some(&no_spender())), Err(NotRecorded::ListChanged));
        assert_eq!(rows(&store), Vec::<String>::new());
        let after = list.begin_reading(&vault, &[wallet]);
        assert_eq!(list.record(&store, &after, &[], Some(&no_spender())), Ok(Some(PruneOutcome::default())));
    }

    /// A scan with a failed descriptor adds what it found and prunes nothing. It is under
    /// the order (not written after a record made while it read), but it is not an
    /// up-to-date list itself: a complete scan that overlaps it is still recorded.
    #[test]
    fn an_incomplete_scan_adds_coins_prunes_nothing_and_does_not_stop_a_complete_one() {
        let (_dir, store, list, vault, wallet) = vault_with_coin_x();
        let incomplete = list.begin_reading(&vault, &[wallet]);
        let complete = list.begin_reading(&vault, &[wallet]);
        let late_incomplete = list.begin_reading(&vault, &[wallet]);
        assert_eq!(list.record(&store, &incomplete, &[coin(wallet, "y:0")], None), Ok(None));
        assert_eq!(rows(&store), ["x:0", "y:0"], "x is kept: nothing is pruned on a partial view");
        assert_eq!(list.record(&store, &complete, &[coin(wallet, "x:0"), coin(wallet, "y:0")], Some(&no_spender())),
            Ok(Some(PruneOutcome::default())));
        assert_eq!(list.record(&store, &late_incomplete, &[coin(wallet, "z:0")], None), Err(NotRecorded::ListChanged));
        assert_eq!(rows(&store), ["x:0", "y:0"]);
    }

    #[test]
    fn a_scan_is_not_written_into_another_vault_or_a_replaced_source() {
        let (_dir, store, list, vault, wallet) = vault_with_coin_x();
        let other_vault = list.begin_reading("another-vault", &[wallet]);
        assert_eq!(list.record(&store, &other_vault, &[coin(wallet, "y:0")], Some(&x_was_spent())), Err(NotRecorded::VaultChanged));
        let old_source = list.begin_reading(&vault, &[wallet]);
        store.conn().execute("UPDATE wallets SET active = 0 WHERE id = ?1", [wallet]).unwrap();
        let replacement = seed_source(&store);
        assert_eq!(list.record(&store, &old_source, &[coin(wallet, "y:0")], Some(&x_was_spent())), Err(NotRecorded::SourceChanged));
        assert_eq!(rows(&store), ["x:0"], "nothing added, nothing pruned");
        assert_eq!(event_count(&store, "chain.scan_suspicious"), 0);
        // A row for a wallet that is not active is refused even inside a scan of the active one.
        let new_source = list.begin_reading(&vault, &[replacement]);
        assert!(list.record(&store, &new_source, &[coin(wallet, "y:0"), coin(replacement, "z:0")], None).is_ok());
        assert_eq!(rows(&store), ["x:0", "z:0"]);
    }

    /// Another vault's changes do not stop this vault's scan.
    #[test]
    fn the_order_is_kept_per_vault() {
        let (_dir, store, list, vault, wallet) = vault_with_coin_x();
        let scan = list.begin_reading(&vault, &[wallet]);
        list.changed_outside_a_scan("another-vault");
        assert!(list.record(&store, &scan, &[coin(wallet, "x:0")], Some(&no_spender())).is_ok());
    }

    /// §7 notes 12/30/57: a scan prune never deletes a CLAIMED row (its tx may be merely
    /// in the mempool, or the scan may be lying); prunes an unclaimed row that left the
    /// live set only when the scan SAW its spender (spent elsewhere); and keeps — flagging
    /// as suspicious — an unclaimed coin that vanished with no spender in the history
    /// (an empty-but-"successful" scan).
    #[test]
    fn prune_keeps_claimed_rows_and_refuses_unexplained_disappearances() {
        let (_dir, store) = test_store();
        let wallet = seed_source(&store);
        let vault = store.vault_uuid().unwrap();
        let list = CoinList::default();
        seed_claimed_coin(&store, wallet, "seed0:0");
        let scan = |found: &[FoundCoin], spent: &HashSet<String>| {
            let reading = list.begin_reading(&vault, &[wallet]);
            list.record(&store, &reading, found, Some(spent)).unwrap().unwrap()
        };
        scan(&[coin(wallet, "free1:0"), coin(wallet, "free2:0")], &no_spender());
        assert_eq!(rows(&store), ["free1:0", "free2:0", "seed0:0"]);

        // Malicious/empty scan: every coin vanished, no spender seen → nothing deleted.
        assert_eq!(scan(&[], &no_spender()), PruneOutcome { deleted: 0, kept_claimed: 1, suspicious: true });
        assert_eq!(rows(&store), ["free1:0", "free2:0", "seed0:0"]);
        assert_eq!(event_count(&store, "chain.scan_suspicious"), 1);
        scan(&[], &no_spender());
        assert_eq!(event_count(&store, "chain.scan_suspicious"), 1, "logged once per detail");

        // free2 spent elsewhere WITH its spender in the history → pruned; the claimed row
        // whose outpoint is ALSO absent (its tx is in the mempool) is kept, claim intact —
        // even though the scan saw a spender for it (ours).
        assert_eq!(scan(&[coin(wallet, "free1:0")], &HashSet::from(["free2:0".to_string(), "seed0:0".to_string()])), PruneOutcome { deleted: 1, kept_claimed: 1, suspicious: false });
        assert_eq!(rows(&store), ["free1:0", "seed0:0"]);
        let claimed: i64 = store.conn().query_row(
            "SELECT spent_in_plan FROM utxos WHERE outpoint='seed0:0'", [], |r| r.get(0)).unwrap();
        assert_eq!(claimed, 1, "claimed row survives with its claim");
        assert_eq!(event_count(&store, "wallet.utxos_pruned"), 1);

        // free1 vanishes without a spender → kept + suspicious; the same scan explaining
        // it later (spender seen) → pruned.
        assert_eq!(scan(&[], &no_spender()), PruneOutcome { deleted: 0, kept_claimed: 1, suspicious: true });
        assert_eq!(rows(&store), ["free1:0", "seed0:0"]);
        assert_eq!(scan(&[], &HashSet::from(["free1:0".to_string()])), PruneOutcome { deleted: 1, kept_claimed: 1, suspicious: false });
        assert_eq!(rows(&store), ["seed0:0"], "only the claimed row remains");
    }
}
