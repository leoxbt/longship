//! D121: "Prepare transactions" as one background batch per open vault.
//!
//! The batch builds every `queued` transaction of the current plan (the route and its lock
//! discipline live in `routes.rs`). Two things are kept here:
//!
//! - **The scan cache.** A transaction's PSBT needs its source account's wallet synced, and
//!   that full scan — not the PSBT build — was nearly all of a batch's time: one scan per
//!   transaction of the same descriptor, one after another. The cache scans a descriptor
//!   the first time a transaction of the batch needs it and hands the synced wallet to
//!   every later transaction of that descriptor. A batch never scans more than one scan per
//!   transaction (what it did before); a descriptor whose scan failed twice is not scanned a
//!   third time in the same batch.
//! - **The progress record** the Sign step polls: N of M, what is happening now, and one
//!   line per finished transaction. It belongs to the vault and lifecycle generation that
//!   started it (the route drops it from view when either moved or the plan changed). It
//!   carries no PSBT; the outpoints and account names in it are what `/txs` already shows,
//!   and none of it goes into the process journal.

use std::collections::HashMap;
use std::sync::Arc;

use serde::Serialize;
use wallet::WatchWallet;

/// How many times one batch scans a descriptor whose scan failed before it gives up on it
/// for the rest of the batch (each later transaction of that account fails at once, with
/// the scan's reason). Two: one dropped connection (the box's electrs dropped about one in
/// twenty on 2026-10-11/12, D112) costs one transaction, not the account; a node that is
/// really down costs two timeouts, not one per transaction.
pub(crate) const MAX_SCAN_ATTEMPTS: u32 = 2;

/// Where one transaction of the batch is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ItemStatus {
    Pending,
    Scanning,
    Preparing,
    Built,
    Skipped,
    Failed,
}

impl ItemStatus {
    pub(crate) fn finished(self) -> bool {
        matches!(self, Self::Built | Self::Skipped | Self::Failed)
    }
}

/// Whether a transaction's build ran the scan of its account or reused one an earlier
/// transaction of the batch ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ScanUse {
    Ran,
    Reused,
}

/// One transaction of the batch, as the readout lists it.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct BatchItem {
    pub id: i64,
    /// The plan's order, 0-based (the page shows `seq + 1`).
    pub seq: i64,
    /// The coins it spends, in short ([`short_coins`]).
    pub coin: String,
    pub inputs: usize,
    pub outputs: usize,
    /// The source account the coin belongs to, e.g. `Native SegWit · account 0`.
    pub source: Option<String>,
    pub status: ItemStatus,
    /// Why it was skipped or failed — the route's own message.
    pub reason: Option<String>,
    /// The failure's cause when it is one the page acts on: `coin_spent` (D157), a coin
    /// the plan claims that this build's scan saw spent by a transaction not of this vault.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<&'static str>,
    /// How long its build took, its account's scan included when it ran one.
    pub ms: Option<u64>,
    pub scan: Option<ScanUse>,
}

/// What the batch is doing right now.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Phase {
    Starting,
    Scanning { source: String, id: i64, seq: i64 },
    Preparing { id: i64, seq: i64, coin: String, outputs: usize },
    Done,
    /// The batch ended before its last transaction: the vault was locked or switched, or
    /// the task itself ended unexpectedly.
    Stopped { reason: String },
}

/// The POST answer of a finished batch (PSBTs included) for the callers waiting on it.
pub(crate) type BatchAnswer = Option<Arc<serde_json::Value>>;

/// Which plan a batch prepares. A plan's number does not name it: numbers are reused (the
/// plan made after a reset is plan 1 again). Its first transaction's id does, because a
/// transaction id is never given twice in a vault (`planned_txs.id` is AUTOINCREMENT), so
/// two plans of one vault never share it. `None` only for a plan with no transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PlanIdentity {
    pub plan_id: i64,
    pub first_tx: Option<i64>,
}

/// One batch: who it belongs to, where it is, and how its callers learn it ended.
pub(crate) struct BuildBatch {
    pub batch_id: u64,
    pub generation: u64,
    pub vault_uuid: String,
    /// The plan it prepares. A batch is shown for, and joined from, that plan only: a plan
    /// discarded while its batch runs (a reset, a redraw) leaves a batch that is nobody's.
    pub plan: PlanIdentity,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub phase: Phase,
    pub items: Vec<BatchItem>,
    /// Distinct source descriptors among the transactions (the most scans a clean batch runs).
    pub sources: usize,
    pub scans: u32,
    pub scan_ms: u64,
    pub build_ms: u64,
    pub elapsed_ms: Option<u64>,
    pub started: std::time::Instant,
    pub done: tokio::sync::watch::Receiver<BatchAnswer>,
}

impl BuildBatch {
    pub(crate) fn running(&self) -> bool {
        self.finished_at.is_none()
    }

    fn count(&self, s: ItemStatus) -> usize {
        self.items.iter().filter(|i| i.status == s).count()
    }

    /// The progress record the Sign step reads (GET /txs/build-all). No PSBTs.
    pub(crate) fn snapshot(&self) -> serde_json::Value {
        let done = self.items.iter().filter(|i| i.status.finished()).count();
        serde_json::json!({
            "batch_id": self.batch_id,
            "plan_id": self.plan.plan_id,
            "running": self.running(),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "elapsed_ms": self.elapsed_ms.unwrap_or_else(|| self.started.elapsed().as_millis() as u64),
            "total": self.items.len(),
            "done": done,
            "built": self.count(ItemStatus::Built),
            "skipped": self.count(ItemStatus::Skipped),
            "failed": self.count(ItemStatus::Failed),
            "sources": self.sources,
            "scans": self.scans,
            "scan_ms": self.scan_ms,
            "build_ms": self.build_ms,
            "phase": self.phase,
            "items": self.items,
        })
    }
}

/// `<txid 8>:<vout>` — the short coin name the label file and the Timeline use (D114).
pub(crate) fn short_coin(outpoint: &str) -> String {
    match outpoint.rsplit_once(':') {
        Some((txid, vout)) => format!("{}:{vout}", txid.get(..8).unwrap_or(txid)),
        None => outpoint.get(..8).unwrap_or(outpoint).to_string(),
    }
}

/// The coins of one send in one short name: the coin, or the first one and how many more
/// share its address and its send: `4f3ae1c2:1 + 2 more`.
pub(crate) fn short_coins(outpoints: &[&str]) -> String {
    match outpoints {
        [] => String::new(),
        [one] => short_coin(one),
        [first, more @ ..] => format!("{} + {} more", short_coin(first), more.len()),
    }
}

/// A source account's name: the label typed at import, cleaned and cut the way the label
/// file writes it (D114), then the account as the Coins step's scope picker writes it —
/// `Old Trezor · Native SegWit · account 0`, `Multisig · 2-of-3`. The account part stays
/// when there is a label: one import of every address type gives several rows one label.
pub(crate) fn source_label(label: Option<&str>, script_type: &str, account: u32, descriptor: &str) -> String {
    let account_part = if script_type == "wsh" {
        match wallet::sortedmulti_k_n(descriptor) {
            Some((k, n)) => format!("Multisig · {k}-of-{n}"),
            None => "Multisig".to_string(),
        }
    } else {
        let name = match script_type {
            "wpkh" => "Native SegWit",
            "pkh" => "Legacy",
            "sh-wpkh" => "Nested SegWit",
            "tr" => "Taproot",
            other => other,
        };
        format!("{name} · account {account}")
    };
    match store::typed_wallet_name(label) {
        Some(typed) => format!("{typed} · {account_part}"),
        None => account_part,
    }
}

/// One descriptor's slot in the batch's cache.
enum Slot {
    /// Synced and not lent out.
    Ready(Box<WatchWallet>),
    /// Lent to the transaction being built; [`ScanCache::put_back`] returns it.
    Lent,
    /// The last scan failed; `attempts` scans have failed so far.
    Failed { reason: String, attempts: u32 },
}

/// What [`ScanCache::lookup`] tells the batch to do for a transaction.
pub(crate) enum Lookup {
    /// A synced wallet from an earlier scan of this batch.
    Ready(Box<WatchWallet>),
    /// Scan the descriptor (first use, a retry after one failure, or a wallet that was lent
    /// and never came back), then [`ScanCache::record_scan`].
    Scan,
    /// The descriptor's scan already failed [`MAX_SCAN_ATTEMPTS`] times in this batch.
    GaveUp(String),
}

/// The per-batch scan cache, keyed by the source descriptor string (decision #14: several
/// accounts and script types per plan; decision #20: multisig sources).
#[derive(Default)]
pub(crate) struct ScanCache {
    slots: HashMap<String, Slot>,
    /// Scans this batch ran (failed ones included).
    pub scans: u32,
}

impl ScanCache {
    pub(crate) fn lookup(&mut self, descriptor: &str) -> Lookup {
        match self.slots.get_mut(descriptor) {
            Some(slot @ Slot::Ready(_)) => match std::mem::replace(slot, Slot::Lent) {
                Slot::Ready(w) => Lookup::Ready(w),
                _ => unreachable!("matched Ready"),
            },
            Some(Slot::Failed { reason, attempts }) if *attempts >= MAX_SCAN_ATTEMPTS => {
                Lookup::GaveUp(reason.clone())
            }
            _ => Lookup::Scan,
        }
    }

    /// Record a scan the batch ran for `descriptor`: a synced wallet is lent straight to the
    /// caller (and must be [`Self::put_back`]); a failure is remembered with its reason.
    pub(crate) fn record_scan(
        &mut self,
        descriptor: &str,
        result: Result<WatchWallet, String>,
    ) -> Result<Box<WatchWallet>, String> {
        self.scans += 1;
        match result {
            Ok(w) => {
                self.slots.insert(descriptor.to_string(), Slot::Lent);
                Ok(Box::new(w))
            }
            Err(reason) => {
                let attempts = match self.slots.get(descriptor) {
                    Some(Slot::Failed { attempts, .. }) => attempts + 1,
                    _ => 1,
                };
                self.slots.insert(descriptor.to_string(), Slot::Failed { reason: reason.clone(), attempts });
                Err(reason)
            }
        }
    }

    /// Return a lent wallet for the next transaction of its descriptor.
    pub(crate) fn put_back(&mut self, descriptor: &str, wallet: Box<WatchWallet>) {
        self.slots.insert(descriptor.to_string(), Slot::Ready(wallet));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wallet::{descriptor_for, Network, ScriptType};

    // The account tpubs api.rs uses (two different keys).
    const TPUB_A: &str = "tpubDCXZhr2gyU3AsjyhdMmLs8MWsyMTcnjRB5A1UYshxLwaLe6nc9QxFTLUEent47xh2RvUDQekahUW1A3Xr2iTjEsSQqeG3q3JW5YiV9Mrg6z";
    const TPUB_B: &str = "tpubDDKt73GkzH3uet2VMDrbFDhsc6QsFFvL9UhyVvve7TXwLuwHfw2Dd1kF8se2mxnrFBXH19s8Mb4FLFCe8sbF9yHPiy1rzp9zjBzbquNmLbs";

    fn desc(st: ScriptType, key: &str) -> String {
        descriptor_for(st, key, Network::Regtest).unwrap()
    }

    /// Drive the cache the way the batch does for a sequence of transactions (one
    /// descriptor each): look up, scan when told to, build, put the wallet back. `fails`
    /// says which scan calls (1-based, over the whole batch) fail. Returns the scan calls
    /// and, per transaction, whether it got a wallet.
    fn run(txs: &[&str], fails: &[u32]) -> (u32, Vec<bool>) {
        let mut cache = ScanCache::default();
        let mut calls = 0u32;
        let mut got = Vec::new();
        for d in txs {
            let wallet = match cache.lookup(d) {
                Lookup::Ready(w) => Ok(w),
                Lookup::GaveUp(r) => Err(r),
                Lookup::Scan => {
                    calls += 1;
                    let result = if fails.contains(&calls) {
                        Err(format!("scan {calls} failed"))
                    } else {
                        Ok(WatchWallet::from_descriptor(d, Network::Regtest).unwrap())
                    };
                    cache.record_scan(d, result)
                }
            };
            got.push(wallet.is_ok());
            if let Ok(w) = wallet {
                cache.put_back(d, w);
            }
        }
        assert_eq!(cache.scans, calls, "the cache counts every scan it asked for");
        (calls, got)
    }

    /// Three source accounts (two script types of one key, one of another), interleaved the
    /// way a plan's order mixes them: one scan per account, every transaction served.
    #[test]
    fn each_descriptor_is_scanned_once_per_batch() {
        let (a, b, c) = (desc(ScriptType::Wpkh, TPUB_A), desc(ScriptType::Tr, TPUB_A), desc(ScriptType::Wpkh, TPUB_B));
        let txs = [&a, &b, &a, &c, &b, &a, &c, &a];
        let txs: Vec<&str> = txs.iter().map(|s| s.as_str()).collect();
        let (scans, got) = run(&txs, &[]);
        assert_eq!(scans, 3, "one scan per distinct descriptor");
        assert!(got.iter().all(|g| *g), "every transaction got a synced wallet");
    }

    /// A failed scan is retried once by the next transaction of that account; after the
    /// second failure the rest of that account fails without another scan, while the other
    /// account is unaffected. Never more scans than transactions.
    #[test]
    fn a_failing_descriptor_is_tried_twice_then_given_up() {
        let (a, b) = (desc(ScriptType::Wpkh, TPUB_A), desc(ScriptType::Wpkh, TPUB_B));
        // scan 1 = a (fails), scan 2 = b (ok), scan 3 = a again (fails) → a given up.
        let txs = [a.as_str(), b.as_str(), a.as_str(), b.as_str(), a.as_str(), a.as_str()];
        let (scans, got) = run(&txs, &[1, 3]);
        assert_eq!(scans, 3, "a twice, b once");
        assert_eq!(got, vec![false, true, false, true, false, false]);

        // A transient failure: the retry succeeds and the account is served from then on.
        let (scans, got) = run(&[a.as_str(), a.as_str(), a.as_str(), a.as_str()], &[1]);
        assert_eq!(scans, 2);
        assert_eq!(got, vec![false, true, true, true]);
    }

    /// The bound the fix promises: whatever the order and the failures, a batch scans at
    /// most once per transaction (the old cost) and at most `sources × MAX_SCAN_ATTEMPTS`.
    #[test]
    fn a_batch_never_scans_more_than_before() {
        let ds = [desc(ScriptType::Wpkh, TPUB_A), desc(ScriptType::Tr, TPUB_A), desc(ScriptType::Pkh, TPUB_B)];
        for seed in 0u32..40 {
            let txs: Vec<&str> = (0..12).map(|i| ds[((i * 7 + seed * 3) % 3) as usize].as_str()).collect();
            let fails: Vec<u32> = (1..=12).filter(|n| (n * 13 + seed) % 4 == 0).collect();
            let (scans, _) = run(&txs, &fails);
            assert!(scans as usize <= txs.len(), "seed {seed}: {scans} scans for {} txs", txs.len());
            assert!(scans <= 3 * MAX_SCAN_ATTEMPTS, "seed {seed}: {scans} scans");
        }
    }

    /// A wallet lent out and never returned (its build task died) is scanned again rather
    /// than reported as cached.
    #[test]
    fn a_wallet_that_never_came_back_is_scanned_again() {
        let a = desc(ScriptType::Wpkh, TPUB_A);
        let mut cache = ScanCache::default();
        assert!(matches!(cache.lookup(&a), Lookup::Scan));
        let w = cache.record_scan(&a, Ok(WatchWallet::from_descriptor(&a, Network::Regtest).unwrap())).unwrap();
        drop(w);
        assert!(matches!(cache.lookup(&a), Lookup::Scan));
    }

    #[test]
    fn coin_and_account_names() {
        assert_eq!(short_coin(&format!("{}:3", "4f3ae1c2".repeat(8))), "4f3ae1c2:3");
        assert_eq!(short_coin("abc:0"), "abc:0");
        assert_eq!(source_label(None, "wpkh", 0, ""), "Native SegWit · account 0");
        assert_eq!(source_label(Some("  "), "tr", 2, ""), "Taproot · account 2");
        assert_eq!(source_label(None, "sh-wpkh", 1, ""), "Nested SegWit · account 1");
        assert_eq!(source_label(None, "wsh", 0, "not a descriptor"), "Multisig");
        assert_eq!(source_label(Some("Old  Trezor"), "wpkh", 0, ""), "Old Trezor · Native SegWit · account 0");
        // A hostile label is collapsed and cut like the label file's (escaping is the
        // page's job: the readout writes it as text).
        assert_eq!(
            source_label(Some("<img src=x\nonerror=alert(1)>\u{0}and much more text"), "tr", 0, ""),
            "<img src=x onerror=aler… · Taproot · account 0"
        );
    }
}
