//! What the scans of one vault session have already read and that can never change (D176).
//!
//! A beat rebuilds the source wallet from its descriptors and scans it from the start, so
//! that what it decides comes from what the server says now. Without a memory it also
//! downloaded every transaction, every previous transaction and every inclusion proof again,
//! one request at a time, on every beat: a busy server stretched a beat to minutes.
//!
//! Two things are kept, because neither can go stale:
//! - a transaction whose bytes hash to the id that was asked for. Bytes that do not are used
//!   for that scan as before, and never kept;
//! - an inclusion proof that fitted the block header at its height. It is used again only
//!   for the same height, and only when it fits the header the server serves there in the
//!   scan that asks; after a reorg it does not, and a new one is asked for. The library's
//!   finished anchors are not kept: one holds the height the server CLAIMED, which no proof
//!   shows, so a server that lied once would be believed after it stopped.
//!
//! Everything that can change is asked for on every scan: the tip, the headers, and the
//! history of every address. Block headers are never kept: the library looks them up by
//! height alone, and a reorg would leave the old one there. So nothing kept here has to be
//! dropped when the read server changes.
//!
//! Held in memory only, never written to the vault or the disk.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use bdk_electrum::BdkElectrumClient;
use bdk_wallet::bitcoin::block::Header;
use bdk_wallet::bitcoin::{Script, Transaction, Txid};
use electrum_client::utils::validate_merkle_proof;
use electrum_client::{
    Batch, BroadcastPackageRes, ElectrumApi, Error, EstimationMode, GetBalanceRes, GetHeadersRes, GetHistoryRes,
    GetMerkleRes, ListUnspentRes, MempoolInfoRes, Param, RawHeaderNotification, ScriptStatus, ServerFeaturesRes,
    TxidFromPosRes,
};

/// How many inclusion proofs are asked for in one go: a server that stops answering half-way
/// through a large wallet then costs one group of them, not all.
const PROOFS_PER_REQUEST: usize = 50;

/// The most transaction bytes kept. A wallet beyond it still scans; what does not fit is
/// downloaded again on each scan.
const MAX_TX_BYTES: usize = 32 * 1024 * 1024;

/// See the module's own words. One per vault session; shared by the scans that run in it.
#[derive(Default)]
pub struct ScanMemory(Mutex<Remembered>);

#[derive(Default)]
struct Remembered {
    txs: HashMap<Txid, Arc<Transaction>>,
    tx_bytes: usize,
    /// By transaction and the height the proof is for.
    proofs: HashMap<(Txid, usize), GetMerkleRes>,
}

impl ScanMemory {
    /// A poisoned lock is still good data: every entry was complete when it was put in.
    fn held(&self) -> MutexGuard<'_, Remembered> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A client for ONE scan over `inner`: it starts with what is remembered, and remembers
    /// each transaction and proof as it arrives, so a scan that is broken off keeps what it
    /// read.
    pub(crate) fn client<E: ElectrumApi>(&self, inner: E) -> BdkElectrumClient<RememberingClient<'_, E>> {
        let client = BdkElectrumClient::new(RememberingClient { inner, memory: self, headers: Default::default() });
        client.populate_tx_cache(self.held().txs.values().cloned());
        client
    }

    fn remember_tx(&self, asked: &Txid, tx: &Transaction, max_bytes: usize) {
        // The library does not check this: a server can answer with any transaction.
        if tx.compute_txid() != *asked {
            tracing::warn!("the read server answered a transaction request with another transaction — not remembered");
            return;
        }
        let mut held = self.held();
        let size = tx.total_size();
        if held.tx_bytes + size <= max_bytes && held.txs.insert(*asked, Arc::new(tx.clone())).is_none() {
            held.tx_bytes += size;
        }
    }
}

/// `inner` for one scan, telling the memory what it downloads and answering proofs from it.
/// (Transactions are answered by the library's own cache, filled when the scan starts.)
pub(crate) struct RememberingClient<'m, E> {
    inner: E,
    memory: &'m ScanMemory,
    /// The headers served in THIS scan, which a remembered proof has to fit.
    headers: Mutex<HashMap<usize, Header>>,
}

impl<E> RememberingClient<'_, E> {
    fn fits(&self, (txid, height): &(Txid, usize), proof: &GetMerkleRes) -> bool {
        let headers = self.headers.lock().unwrap_or_else(|e| e.into_inner());
        headers.get(height).is_some_and(|h| validate_merkle_proof(txid, &h.merkle_root, proof))
    }
}

/// Calls handed to `inner` as they are.
macro_rules! pass_on {
    ($(fn $name:ident(&self $(, $arg:ident: $ty:ty)*) -> $ret:ty;)*) => {
        $(fn $name(&self $(, $arg: $ty)*) -> Result<$ret, Error> { self.inner.$name($($arg),*) })*
    };
}
macro_rules! pass_on_batch {
    ($(fn $name:ident<$($life:lifetime)?>(items of $item:ty) -> $ret:ty;)*) => {
        $(fn $name<$($life,)? I>(&self, items: I) -> Result<$ret, Error>
        where
            I: IntoIterator + Clone,
            I::Item: Borrow<$item>,
        {
            self.inner.$name(items)
        })*
    };
}

impl<E: ElectrumApi> ElectrumApi for RememberingClient<'_, E> {
    fn transaction_get(&self, txid: &Txid) -> Result<Transaction, Error> {
        let tx = self.inner.transaction_get(txid)?;
        self.memory.remember_tx(txid, &tx, MAX_TX_BYTES);
        Ok(tx)
    }

    /// What the library asks right before the proofs: the header at each height they are for.
    fn batch_block_header<I>(&self, heights: I) -> Result<Vec<Header>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<u32>,
    {
        let served = self.inner.batch_block_header(heights.clone())?;
        let mut headers = self.headers.lock().unwrap_or_else(|e| e.into_inner());
        headers.extend(heights.into_iter().map(|h| *h.borrow() as usize).zip(served.iter().copied()));
        Ok(served)
    }

    /// One proof per item, in order: a remembered one that fits, else the server's.
    fn batch_transaction_get_merkle<I>(&self, items: I) -> Result<Vec<GetMerkleRes>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<(Txid, usize)>,
    {
        let asked: Vec<(Txid, usize)> = items.into_iter().map(|i| *i.borrow()).collect();
        let mut proofs: HashMap<(Txid, usize), GetMerkleRes> = {
            let held = self.memory.held();
            asked.iter().filter_map(|i| held.proofs.get(i).map(|p| (*i, p.clone()))).collect()
        };
        proofs.retain(|item, proof| self.fits(item, proof));
        let missing: Vec<(Txid, usize)> = asked.iter().filter(|i| !proofs.contains_key(i)).copied().collect();
        for group in missing.chunks(PROOFS_PER_REQUEST) {
            for (item, proof) in group.iter().zip(self.inner.batch_transaction_get_merkle(group)?) {
                if self.fits(item, &proof) {
                    self.memory.held().proofs.insert(*item, proof.clone());
                }
                proofs.insert(*item, proof);
            }
        }
        asked
            .iter()
            .map(|i| proofs.get(i).cloned().ok_or_else(|| Error::Message("fewer inclusion proofs than asked for".into())))
            .collect()
    }

    fn raw_call(&self, method: &str, params: impl IntoIterator<Item = Param>) -> Result<serde_json::Value, Error> {
        self.inner.raw_call(method, params)
    }
    fn transaction_broadcast_package_raw<T: AsRef<[u8]>>(&self, raw_txs: &[T]) -> Result<BroadcastPackageRes, Error> {
        self.inner.transaction_broadcast_package_raw(raw_txs)
    }

    pass_on! {
        fn batch_call(&self, batch: &Batch) -> Vec<serde_json::Value>;
        fn block_headers_subscribe_raw(&self) -> RawHeaderNotification;
        fn block_headers_pop_raw(&self) -> Option<RawHeaderNotification>;
        fn block_header_raw(&self, height: usize) -> Vec<u8>;
        fn block_headers(&self, start: usize, count: usize) -> GetHeadersRes;
        fn estimate_fee(&self, blocks: usize, mode: Option<EstimationMode>) -> f64;
        fn relay_fee(&self) -> f64;
        fn script_subscribe(&self, script: &Script) -> Option<ScriptStatus>;
        fn script_unsubscribe(&self, script: &Script) -> bool;
        fn script_pop(&self, script: &Script) -> Option<ScriptStatus>;
        fn script_get_balance(&self, script: &Script) -> GetBalanceRes;
        fn script_get_history(&self, script: &Script) -> Vec<GetHistoryRes>;
        fn script_list_unspent(&self, script: &Script) -> Vec<ListUnspentRes>;
        fn transaction_get_raw(&self, txid: &Txid) -> Vec<u8>;
        fn transaction_broadcast_raw(&self, raw_tx: &[u8]) -> Txid;
        fn transaction_get_merkle(&self, txid: &Txid, height: usize) -> GetMerkleRes;
        fn txid_from_pos(&self, height: usize, pos: usize) -> Txid;
        fn txid_from_pos_with_merkle(&self, height: usize, pos: usize) -> TxidFromPosRes;
        fn server_features(&self) -> ServerFeaturesRes;
        fn mempool_get_info(&self) -> MempoolInfoRes;
        fn ping(&self) -> ();
        fn calls_made(&self) -> usize;
    }
    pass_on_batch! {
        fn batch_script_subscribe<'s>(items of &'s Script) -> Vec<Option<ScriptStatus>>;
        fn batch_script_get_balance<'s>(items of &'s Script) -> Vec<GetBalanceRes>;
        fn batch_script_get_history<'s>(items of &'s Script) -> Vec<Vec<GetHistoryRes>>;
        fn batch_script_list_unspent<'s>(items of &'s Script) -> Vec<Vec<ListUnspentRes>>;
        fn batch_transaction_get_raw<'t>(items of &'t Txid) -> Vec<Vec<u8>>;
        fn batch_block_header_raw<>(items of u32) -> Vec<Vec<u8>>;
        fn batch_estimate_fee<>(items of usize) -> Vec<f64>;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::{absolute, transaction, Amount, ScriptBuf, TxOut};

    fn tx(sats: u64) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut { value: Amount::from_sat(sats), script_pubkey: ScriptBuf::new() }],
        }
    }

    #[test]
    fn only_the_transaction_asked_for_is_kept_once_and_up_to_the_limit() {
        let memory = ScanMemory::default();
        let (a, b, c) = (tx(1), tx(2), tx(3));
        let two = a.total_size() * 2;
        memory.remember_tx(&a.compute_txid(), &b, two);
        assert!(memory.held().txs.is_empty(), "other bytes than the ones asked for");
        for t in [&a, &a, &b, &c] {
            memory.remember_tx(&t.compute_txid(), t, two);
        }
        let held = memory.held();
        assert_eq!((held.txs.len(), held.tx_bytes), (2, two), "the same one counts once; the third does not fit");
        assert!(held.txs.contains_key(&a.compute_txid()) && held.txs.contains_key(&b.compute_txid()));
    }
}
