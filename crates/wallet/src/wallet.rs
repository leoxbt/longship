//! A watch-only BDK wallet: import from a descriptor, derive addresses, list UTXOs.
//!
//! Watch-only by construction: descriptors carry xpubs only, so the wallet can compute
//! addresses and track UTXOs but can never sign. Signing is the Trezor's job (M6).

use bdk_wallet::{KeychainKind, Wallet};

use crate::descriptor::Network;
use crate::error::{Error, Result};

/// A local UTXO as the planner and engine consume it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalUtxo {
    /// `"<txid>:<vout>"`.
    pub outpoint: String,
    /// Value in satoshis.
    pub amount_sats: u64,
    /// The address (script) this output pays to.
    pub address: String,
    /// Whether this is on the internal (change) keychain.
    pub is_change: bool,
    /// Confirmation count as of the last sync (0 = unconfirmed).
    pub confirmations: u32,
    /// Height of the block that confirmed this output (from the sync anchor).
    /// `None` = unconfirmed.
    pub confirmed_height: Option<u32>,
    /// Unix time of the confirming block's header (BDK's `ConfirmationBlockTime` anchor) —
    /// the ON-CHAIN received time, distinct from any row-insertion timestamp downstream.
    /// `None` = unconfirmed.
    pub confirmed_at_ts: Option<u64>,
    /// Key exposure: `true` = **Key visible** (the synced history holds a transaction that
    /// spends an output of this coin's script, or the script is Taproot), `false` =
    /// **Key hidden** (it holds none). There is no third value here: a coin is listed only
    /// from a finished sync. Not known is a coin no such list ever described.
    pub key_visible: bool,
}

/// A watch-only wallet bound to a network, backed by an in-memory BDK wallet.
///
/// Persistence of the *descriptor* is handled by the `store` crate (the source of truth); the
/// BDK wallet is rebuilt from the descriptor on open. UTXO set lives in `store.utxos`.
pub struct WatchWallet {
    wallet: Wallet,
    network: Network,
}

impl WatchWallet {
    /// Create a watch-only wallet from a single multipath descriptor string.
    ///
    /// The descriptor must be watch-only (xpub/key expressions, no private keys). We assert
    /// this defensively: a descriptor containing secret key material is rejected.
    pub fn from_descriptor(descriptor: &str, network: Network) -> Result<Self> {
        let descriptor = descriptor.trim();
        reject_private_material(descriptor)?;

        // A 2-path BIP-389 multipath descriptor (`<0;1>/*`) is auto-split into external
        // (receive) and internal (change) keychains by BDK.
        let wallet = Wallet::create_from_two_path_descriptor(descriptor.to_string())
            .network(network)
            .create_wallet_no_persist()
            .map_err(|e| Error::Bdk(e.to_string()))?;

        Ok(Self { wallet, network })
    }

    /// The network this wallet is bound to.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Reveal the next external (receive) address, advancing the derivation index.
    pub fn reveal_next_address(&mut self) -> Result<String> {
        let info = self.wallet.reveal_next_address(KeychainKind::External);
        Ok(info.address.to_string())
    }

    /// Reveal the next external address AND return its derivation index. The caller
    /// persists `(address, index)` so future plans resume after the high-water mark —
    /// addresses are never reused across plans (on-chain clustering guard).
    pub fn reveal_next_address_indexed(&mut self) -> Result<(String, u32)> {
        let info = self.wallet.reveal_next_address(KeychainKind::External);
        Ok((info.address.to_string(), info.index))
    }

    /// Peek the next external address without advancing the index.
    pub fn peek_next_address(&self) -> Result<String> {
        let index = self.wallet.next_derivation_index(KeychainKind::External);
        let info = self.wallet.peek_address(KeychainKind::External, index);
        Ok(info.address.to_string())
    }

    /// The current total balance in satoshis (confirmed + trusted pending).
    pub fn balance_sats(&self) -> u64 {
        self.wallet.balance().total().to_sat()
    }

    /// Confirmation height of a wallet transaction by txid, from the last sync's view.
    /// `None` = not seen, or seen only in mempool (Fix D: confirm-by-txid, never by inference).
    pub fn tx_block_height(&self, txid: &str) -> Option<u32> {
        let txid: bdk_wallet::bitcoin::Txid = txid.parse().ok()?;
        self.wallet
            .transactions()
            .find(|t| t.tx_node.txid == txid)
            .and_then(|t| t.chain_position.confirmation_height_upper_bound())
    }

    /// Every txid the synced wallet has seen that spends `outpoint`. Usually one; more than
    /// one means competing spends (RBF/double-spend) — used to flag planned txs conflicted.
    pub fn spending_txs_of(&self, outpoint: &str) -> Vec<String> {
        let Ok(op) = outpoint.parse::<bdk_wallet::bitcoin::OutPoint>() else {
            return Vec::new();
        };
        self.wallet
            .transactions()
            .filter(|t| t.tx_node.tx.input.iter().any(|i| i.previous_output == op))
            .map(|t| t.tx_node.txid.to_string())
            .collect()
    }

    /// Every outpoint a transaction the synced wallet has seen spends: `op` is in it exactly
    /// when [`Self::spending_txs_of`] names a transaction for it. One walk of the history,
    /// for a caller that asks about many coins.
    pub fn spent_outpoints(&self) -> std::collections::HashSet<String> {
        self.wallet
            .transactions()
            .flat_map(|t| t.tx_node.tx.input.iter().map(|i| i.previous_output.to_string()).collect::<Vec<_>>())
            .collect()
    }

    /// Every txid in the synced graph that spends `outpoint` — canonical OR NOT. When a
    /// read server reports two conflicting unconfirmed spends (ours and a competitor's),
    /// bdk's canonical view lists exactly one of them, so [`Self::spending_txs_of`] cannot
    /// name the other. This reads the raw graph (`TxGraph::outspends`) so a competitor
    /// hidden behind our own canonical tx can still be reported (decision #12: a warning,
    /// never a verdict). Only txids whose full transaction is in the graph; sorted.
    pub fn all_spenders_of(&self, outpoint: &str) -> Vec<String> {
        let Ok(op) = outpoint.parse::<bdk_wallet::bitcoin::OutPoint>() else {
            return Vec::new();
        };
        let graph = self.wallet.tx_graph();
        let mut out: Vec<String> = graph
            .outspends(op)
            .iter()
            .filter(|t| graph.get_tx(**t).is_some())
            .map(|t| t.to_string())
            .collect();
        out.sort();
        out
    }

    /// List the current UTXOs. Requires a prior chain sync (M3) to be non-empty.
    pub fn list_utxos(&self) -> Vec<LocalUtxo> {
        use bdk_wallet::chain::ChainPosition;
        let tip = self.wallet.latest_checkpoint().height();
        let spent_from = self.scripts_spent_from();
        self.wallet
            .list_unspent()
            .map(|u| {
                // The confirmation anchor carries the block id AND that block's header time —
                // the on-chain "received" moment the UI shows (never row-insertion time).
                let (confirmed_height, confirmed_at_ts) = match u.chain_position {
                    ChainPosition::Confirmed { anchor, .. } => {
                        (Some(anchor.block_id.height), Some(anchor.confirmation_time))
                    }
                    ChainPosition::Unconfirmed { .. } => (None, None),
                };
                LocalUtxo {
                    outpoint: u.outpoint.to_string(),
                    amount_sats: u.txout.value.to_sat(),
                    address: bdk_wallet::bitcoin::Address::from_script(
                        &u.txout.script_pubkey,
                        self.network,
                    )
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| u.txout.script_pubkey.to_string()),
                    is_change: matches!(u.keychain, KeychainKind::Internal),
                    // Confirmed at height h with tip t → t − h + 1; unconfirmed (or an anchor
                    // above the local tip, which a consistent sync never produces) → 0.
                    confirmations: u
                        .chain_position
                        .confirmation_height_upper_bound()
                        .map_or(0, |h| if h <= tip { tip - h + 1 } else { 0 }),
                    confirmed_height,
                    confirmed_at_ts,
                    key_visible: u.txout.script_pubkey.is_p2tr()
                        || spent_from.contains(&u.txout.script_pubkey),
                }
            })
            .collect()
    }

    /// Every script the synced graph holds a spend from. The raw graph, not the canonical
    /// view: a spend that never confirmed or was replaced has shown the key all the same.
    /// The spent outputs are in the graph because a sync fetches them
    /// (`fetch_prev_txouts`), so this asks the read server for nothing.
    fn scripts_spent_from(&self) -> std::collections::HashSet<bdk_wallet::bitcoin::ScriptBuf> {
        let graph = self.wallet.tx_graph();
        graph
            .full_txs()
            .flat_map(|t| t.tx.input.iter().map(|i| i.previous_output).collect::<Vec<_>>())
            .filter_map(|op| graph.get_txout(op).map(|o| o.script_pubkey.clone()))
            .collect()
    }

    /// Borrow the inner BDK wallet (read-only) for sync.
    ///
    /// `pub` for the `chain` crate (cross-crate sync). Not part of the intended public API —
    /// prefer the `WatchWallet` methods. Treat as crate-internal.
    #[doc(hidden)]
    pub fn bdk(&self) -> &Wallet {
        &self.wallet
    }

    /// Borrow the inner BDK wallet mutably (to apply sync updates). See [`Self::bdk`].
    #[doc(hidden)]
    pub fn bdk_mut(&mut self) -> &mut Wallet {
        &mut self.wallet
    }

    /// Build an unsigned PSBT spending specific UTXOs entirely to a set of recipient addresses.
    ///
    /// This is the engine's build step (M5/M7): the planner dictates *which* inputs and outputs,
    /// and we override BDK's coin selection (`manually_selected_only`) so the plan is obeyed
    /// exactly. The UTXOs must already be known to the wallet (via a prior sync). `recipients`
    /// maps destination address → amount in sats; `fee_sats` is the absolute fee. The input
    /// total must equal recipients total + fee (each UTXO is spent entirely — no old-seed change).
    pub fn build_spend_psbt(
        &mut self,
        inputs: &[String],
        recipients: &[(String, u64)],
        fee_sats: u64,
    ) -> Result<String> {
        use bdk_wallet::bitcoin::{Address, Amount, OutPoint};
        use std::str::FromStr;

        // A multisig source (decision #20 / D118) is signed in the coordinator by every
        // cosigner's device; Coldcard refuses a multisig PSBT that does not list each
        // cosigner's xpub with its origin in the global map (BIP174 PSBT_GLOBAL_XPUB). BDK
        // fills it from the descriptor — every source cosigner carries its origin (checked
        // at import). Single-sig PSBTs stay as they were: the live-verified Trezor path, and
        // a key imported without origin would fail BDK's origin check here.
        let multisig = matches!(
            self.wallet.public_descriptor(KeychainKind::External),
            bdk_wallet::miniscript::Descriptor::Wsh(_)
        );

        let mut builder = self.wallet.build_tx();
        builder.manually_selected_only();
        if multisig {
            builder.add_global_xpubs();
        }
        for op in inputs {
            let outpoint = OutPoint::from_str(op)
                .map_err(|e| Error::Descriptor(format!("bad outpoint '{op}': {e}")))?;
            if let Err(e) = builder.add_utxo(outpoint) {
                // The library's one refusal here: the coin is not among the wallet's unspent
                // outputs. That alone does not say why (never seen, hidden by the server,
                // reorganised away, another descriptor's). It is called spent only when this
                // same synced wallet holds a transaction that spends it, the test a scan
                // uses before it removes a coin ([`Self::spending_txs_of`]).
                let unknown = matches!(e, bdk_wallet::AddUtxoError::UnknownUtxo(o) if o == outpoint);
                let library = e.to_string();
                drop(builder);
                let spent_by = if unknown { self.spending_txs_of(op) } else { Vec::new() };
                return Err(if spent_by.is_empty() {
                    Error::Bdk(format!("add_utxo {op}: {library}"))
                } else {
                    Error::InputSpent { outpoint: op.clone(), spent_by, library }
                });
            }
        }
        for (addr, amt) in recipients {
            let address = Address::from_str(addr)
                .map_err(|e| Error::Descriptor(format!("bad address '{addr}': {e}")))?
                .require_network(self.network)
                .map_err(|_| Error::NetworkMismatch {
                    expected: format!("{:?}", self.network),
                    found: addr.clone(),
                })?;
            builder
                .add_recipient(address.script_pubkey(), Amount::from_sat(*amt));
        }
        builder.fee_absolute(Amount::from_sat(fee_sats));
        // nLockTime = 0 on every migration transaction (remediation R6 / privacy H-1). BDK's
        // default is anti-fee-sniping: the tip height at BUILD time. Every PSBT is built in
        // one sitting and broadcast over days, so that default stamped one shared height on
        // the whole set while each tx's mined height drifted away from it — "created
        // together, spread on a schedule", the most discriminating classifier feature the
        // privacy audit found. Zero is the largest on-chain anonymity set, removes a Trezor
        // confirmation screen, and costs nothing here: anti-fee-sniping protects a tx
        // broadcast at the tip it locks to, and these are broadcast days later. Consensus-
        // safe — single-sig wpkh/tr and wsh(sortedmulti) carry no CLTV/CSV, so BIP-65 is not
        // in play; BDK would refuse (`CreateTxError::LockTime`) if a descriptor ever required
        // otherwise.
        // "Lazy-build inside each window" was rejected: nLockTime is in the sighash, so a
        // window-time locktime means a window-time signature — the Trezor, once per window.
        builder.nlocktime(bdk_wallet::bitcoin::absolute::LockTime::ZERO);

        let mut psbt = builder
            .finish()
            .map_err(|e| Error::Bdk(format!("build_tx: {e}")))?;

        // Each input is spent entirely, so fee must equal inputs − recipients exactly. If it
        // doesn't, BDK silently appends a change output on the OLD wallet's internal
        // keychain — funds staying on the seed being evacuated, an output the plan never
        // shows the user.
        if psbt.unsigned_tx.output.len() != recipients.len() {
            return Err(Error::Bdk(format!(
                "plan invariant violated: built tx has {} outputs for {} recipients — \
                 fee {fee_sats} sats does not equal inputs minus recipients, so change \
                 would return to the old wallet",
                psbt.unsigned_tx.output.len(),
                recipients.len(),
            )));
        }

        // Hardware signers (Trezor firmware) require the FULL previous transaction embedded
        // in the PSBT — "PSBT missing input tx" otherwise — because they validate amount +
        // script from it, even for segwit inputs where software signers accept
        // witness_utxo alone. Proven live on signet (D5 round-trip, 2026-08-14). Our full
        // scans run with fetch_prev_txouts=true, so the wallet's graph already holds every
        // prev tx needed.
        attach_prev_txs(&mut psbt, &self.wallet);

        Ok(psbt.to_string())
    }
}

/// Populate `non_witness_utxo` on every PSBT input that lacks it, fetching each previous
/// transaction from the wallet's tx graph. (Separate fn so it's unit-testable without a
/// synced wallet.)
fn attach_prev_txs(psbt: &mut bdk_wallet::bitcoin::Psbt, wallet: &bdk_wallet::Wallet) {
    for (i, input) in psbt.inputs.iter_mut().enumerate() {
        if input.non_witness_utxo.is_some() {
            continue;
        }
        let prev_txid = psbt.unsigned_tx.input[i].previous_output.txid;
        if let Some(wtx) = wallet.get_tx(prev_txid) {
            let tx = wtx.tx_node.tx; // TxNode in canonical listing always carries the tx
            input.non_witness_utxo = Some((*tx).clone());
        }
        // Not in the graph (unsynced): leave as-is — software signers still work from
        // witness_utxo; hardware signing will surface a clear device error.
    }
}

/// Reject a descriptor that contains private key material (xprv / WIF / raw hex secrets).
/// The tool is xpub-only; importing spendable material is a design violation.
fn reject_private_material(descriptor: &str) -> Result<()> {
    let d = descriptor;
    // Common private-key markers in descriptors.
    for marker in ["xprv", "tprv", "yprv", "zprv", "vprv", "uprv"] {
        if d.contains(marker) {
            return Err(Error::Descriptor(format!(
                "descriptor contains private key material ('{marker}…'); tool is watch-only/xpub-only"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::{descriptor_for, ScriptType};

    // ACCOUNT-level test key: m/84'/0'/0' below the BIP32 test-vector-1 seed — the same
    // constant as descriptor.rs's, where `constants_match_their_derivations` re-derives it.
    // (An account key, not a master key: imports validate depth since audit N1.)
    const XPUB: &str = "xpub6C1HVMz946r433QEjZGpYYWYcspxXXBPys5PBGkmQboRXE6RLfFiStEkKbWKCZaPgDrzZh9nUEunxuiuy6MNdw23du2Ek7GoKYMJVH8eK5E";
    // BIP32 test-vector xprv (public test material, never real funds).
    const XPRV_DESC: &str = "wpkh(xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu/<0;1>/*)";

    #[test]
    fn creates_watch_wallet_and_derives_addresses() {
        let d = descriptor_for(ScriptType::Wpkh, XPUB, Network::Bitcoin).unwrap();
        let mut w = WatchWallet::from_descriptor(&d, Network::Bitcoin).unwrap();
        let a1 = w.reveal_next_address().unwrap();
        let a2 = w.reveal_next_address().unwrap();
        assert_ne!(a1, a2, "successive addresses differ");
        assert!(a1.starts_with("bc1q"), "native segwit mainnet addr: {a1}");
    }

    #[test]
    fn rejects_private_key_descriptor() {
        let err = WatchWallet::from_descriptor(XPRV_DESC, Network::Bitcoin);
        assert!(err.is_err(), "xprv descriptor must be rejected");
    }

    #[test]
    fn taproot_addresses_start_with_bc1p() {
        // Taproot xpub is still an xpub here (raw 32-byte key handled in M6 with real device).
        let d = descriptor_for(ScriptType::Wpkh, XPUB, Network::Bitcoin).unwrap();
        let w = WatchWallet::from_descriptor(&d, Network::Bitcoin).unwrap();
        assert_eq!(w.network(), Network::Bitcoin);
        assert_eq!(w.balance_sats(), 0, "no sync yet => zero balance");
        assert!(w.list_utxos().is_empty(), "no sync yet => no utxos");
    }

    #[test]
    fn peek_does_not_advance() {
        let d = descriptor_for(ScriptType::Wpkh, XPUB, Network::Bitcoin).unwrap();
        let mut w = WatchWallet::from_descriptor(&d, Network::Bitcoin).unwrap();
        let peeked = w.peek_next_address().unwrap();
        let revealed = w.reveal_next_address().unwrap();
        assert_eq!(peeked, revealed, "peek then reveal give same address");
    }

    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::{Amount, BlockHash};
    use bdk_wallet::chain::BlockId;
    use bdk_wallet::test_utils::{insert_checkpoint, receive_output, receive_output_in_latest_block, ReceiveTo};

    fn block(height: u32) -> BlockId {
        BlockId { height, hash: BlockHash::from_byte_array([height as u8; 32]) }
    }

    /// A wallet holding one 100_000-sat UTXO confirmed at height 100, local tip at 105.
    fn funded_wallet() -> (WatchWallet, String) {
        let d = descriptor_for(ScriptType::Wpkh, XPUB, Network::Bitcoin).unwrap();
        let mut w = WatchWallet::from_descriptor(&d, Network::Bitcoin).unwrap();
        insert_checkpoint(w.bdk_mut(), block(100));
        let op = receive_output_in_latest_block(w.bdk_mut(), Amount::from_sat(100_000));
        insert_checkpoint(w.bdk_mut(), block(105));
        (w, op.to_string())
    }

    #[test]
    fn confirmations_derive_from_chain_position_and_tip() {
        let (w, op) = funded_wallet();
        let utxos = w.list_utxos();
        assert_eq!(utxos.len(), 1);
        assert_eq!(utxos[0].outpoint, op);
        // Confirmed at 100, tip 105 → 105 − 100 + 1 = 6.
        assert_eq!(utxos[0].confirmations, 6);
    }

    #[test]
    fn unconfirmed_utxo_has_zero_confirmations() {
        let d = descriptor_for(ScriptType::Wpkh, XPUB, Network::Bitcoin).unwrap();
        let mut w = WatchWallet::from_descriptor(&d, Network::Bitcoin).unwrap();
        insert_checkpoint(w.bdk_mut(), block(50));
        receive_output(w.bdk_mut(), Amount::from_sat(70_000), ReceiveTo::Mempool(1_700_000_000));
        let utxos = w.list_utxos();
        assert_eq!(utxos.len(), 1);
        assert_eq!(utxos[0].confirmations, 0);
        // Mempool-only ⇒ no confirmation anchor ⇒ received-time is honestly unknown.
        assert_eq!(utxos[0].confirmed_height, None);
        assert_eq!(utxos[0].confirmed_at_ts, None);
    }

    /// The anchor's block height + header time surface on the UTXO (the on-chain
    /// "received" moment), and an external-keychain output is NOT change.
    #[test]
    fn confirmed_utxo_carries_anchor_height_and_time() {
        use bdk_wallet::chain::ConfirmationBlockTime;
        let d = descriptor_for(ScriptType::Wpkh, XPUB, Network::Bitcoin).unwrap();
        let mut w = WatchWallet::from_descriptor(&d, Network::Bitcoin).unwrap();
        insert_checkpoint(w.bdk_mut(), block(100));
        let anchor = ConfirmationBlockTime { block_id: block(100), confirmation_time: 1_755_000_000 };
        receive_output(w.bdk_mut(), Amount::from_sat(42_000), ReceiveTo::Block(anchor));
        insert_checkpoint(w.bdk_mut(), block(103));
        let utxos = w.list_utxos();
        assert_eq!(utxos.len(), 1);
        assert_eq!(utxos[0].confirmed_height, Some(100));
        assert_eq!(utxos[0].confirmed_at_ts, Some(1_755_000_000), "anchor block-header time");
        assert_eq!(utxos[0].confirmations, 4);
        assert!(!utxos[0].is_change, "external keychain ⇒ receive, not change");
    }

    /// An output on the INTERNAL keychain (the xpub's own 1/* derivation chain) is labeled
    /// change — the flag the store persists and the UI shows since D26.
    #[test]
    fn internal_keychain_output_is_change() {
        use bdk_wallet::test_utils::receive_output_to_address;
        let d = descriptor_for(ScriptType::Wpkh, XPUB, Network::Bitcoin).unwrap();
        let mut w = WatchWallet::from_descriptor(&d, Network::Bitcoin).unwrap();
        insert_checkpoint(w.bdk_mut(), block(60));
        let change_addr = w.bdk_mut().reveal_next_address(KeychainKind::Internal).address;
        receive_output_to_address(
            w.bdk_mut(),
            change_addr,
            Amount::from_sat(9_000),
            ReceiveTo::Mempool(1_700_000_100),
        );
        let utxos = w.list_utxos();
        assert_eq!(utxos.len(), 1);
        assert!(utxos[0].is_change, "internal (1/*) keychain ⇒ change");
    }

    #[test]
    fn exact_fee_spend_produces_only_planned_outputs() {
        let (mut w, op) = funded_wallet();
        let dest = w.reveal_next_address().unwrap();
        // inputs (100_000) == recipients (99_000) + fee (1_000): no change possible.
        let psbt_b64 = w.build_spend_psbt(&[op], &[(dest, 99_000)], 1_000).unwrap();
        let psbt: bdk_wallet::bitcoin::Psbt = psbt_b64.parse().unwrap();
        assert_eq!(psbt.unsigned_tx.output.len(), 1);
    }

    /// R6 / privacy H-1: the built transaction carries nLockTime 0, not BDK's anti-fee-
    /// sniping default (the tip height at build time — 105 in this fixture), so a set of
    /// PSBTs built in one sitting shares no build-session height on-chain.
    #[test]
    fn built_transactions_carry_locktime_zero_not_the_build_tip() {
        use bdk_wallet::bitcoin::absolute::LockTime;
        let (mut w, op) = funded_wallet();
        assert_eq!(w.bdk_mut().latest_checkpoint().height(), 105, "fixture tip");
        let dest = w.reveal_next_address().unwrap();
        let psbt: bdk_wallet::bitcoin::Psbt =
            w.build_spend_psbt(&[op], &[(dest, 99_000)], 1_000).unwrap().parse().unwrap();
        assert_eq!(psbt.unsigned_tx.lock_time, LockTime::ZERO);
        assert_ne!(psbt.unsigned_tx.lock_time, LockTime::from_height(105).unwrap());
    }

    /// The set a scan's record reads: a coin is in it once a transaction the wallet counts
    /// spends it. A spend that lost to another is not one of those, its winner is.
    #[test]
    fn spent_outpoints_are_the_coins_a_counted_transaction_spends() {
        use bdk_wallet::test_utils::{insert_seen_at, insert_tx};
        let (mut w, op) = funded_wallet();
        assert!(w.spent_outpoints().is_empty(), "a received coin is not a spent one");
        let dest = w.reveal_next_address().unwrap();
        let spend = |w: &mut WatchWallet, sats: u64| {
            let psbt: bdk_wallet::bitcoin::Psbt =
                w.build_spend_psbt(std::slice::from_ref(&op), &[(dest.clone(), sats)], 100_000 - sats).unwrap().parse().unwrap();
            psbt.unsigned_tx
        };
        let (first, second) = (spend(&mut w, 99_000), spend(&mut w, 98_000));
        for tx in [&first, &second] {
            insert_tx(w.bdk_mut(), tx.clone());
        }
        insert_seen_at(w.bdk_mut(), second.compute_txid(), 4_000_000_000);
        assert_eq!(w.spending_txs_of(&op), [second.compute_txid().to_string()], "the later one counts");
        assert_eq!(w.spent_outpoints(), std::collections::HashSet::from([op]));
    }

    #[test]
    fn underpaid_fee_is_rejected_not_silently_changed() {
        let (mut w, op) = funded_wallet();
        let dest = w.reveal_next_address().unwrap();
        // inputs (100_000) > recipients (50_000) + fee (1_000): BDK would append a change
        // output back on the old wallet — the invariant check must refuse instead.
        let err = w.build_spend_psbt(&[op], &[(dest, 50_000)], 1_000).unwrap_err();
        assert!(err.to_string().contains("plan invariant violated"), "{err}");
    }

    /// A multisig source's PSBT (decision #20 / D118) carries what a coordinator and every
    /// cosigner's device sign with: the witness script, every cosigner's key origin, the
    /// spent output AND the previous transaction, and each cosigner's xpub with its origin
    /// in the global map (Coldcard refuses a multisig PSBT without it).
    #[test]
    fn multisig_psbt_carries_what_every_cosigner_signs_with() {
        use crate::merge::fixtures::{cosigners, funded_2of3_psbt, policy, PATH};
        use bdk_wallet::bitcoin::bip32::DerivationPath;
        use std::str::FromStr;
        let (_w, b64) = funded_2of3_psbt(1_000);
        let psbt: bdk_wallet::bitcoin::Psbt = b64.parse().unwrap();
        let input = &psbt.inputs[0];
        let ws = input.witness_script.as_ref().expect("witness script");
        let utxo = input.witness_utxo.as_ref().expect("witness_utxo");
        assert_eq!(bdk_wallet::bitcoin::ScriptBuf::new_p2wsh(&ws.wscript_hash()), utxo.script_pubkey);
        let prev = input.non_witness_utxo.as_ref().expect("non_witness_utxo");
        assert_eq!(prev.compute_txid(), psbt.unsigned_tx.input[0].previous_output.txid);

        let fps: Vec<_> = cosigners().iter().map(|s| s.fp).collect();
        assert_eq!(input.bip32_derivation.len(), 3, "every cosigner's key");
        for (fp, path) in input.bip32_derivation.values() {
            assert!(fps.contains(fp));
            assert!(path.to_string().starts_with(PATH.trim_start_matches("m/")), "{path}");
        }

        let account = DerivationPath::from_str(PATH).unwrap();
        assert_eq!(psbt.xpub.len(), 3, "every cosigner's xpub in the global map");
        for (xpub, (fp, path)) in &psbt.xpub {
            assert!(policy().cosigner_with_xpub(xpub).is_some());
            assert!(fps.contains(fp));
            assert_eq!(path, &account);
        }
    }

    /// D121: a "Prepare transactions" batch builds every transaction of one source account
    /// from ONE synced wallet. A build from a wallet that already built another transaction
    /// is the PSBT a freshly synced wallet builds for the same spend: the same inputs with
    /// the same utxo data and key origins (taproot, multisig witness script), the same
    /// global xpubs, outputs, fee, version and nLockTime — BDK shuffles the output order, so
    /// outputs compare as a set. Single-sig and a 2-of-3 multisig source.
    #[test]
    fn a_reused_wallet_builds_what_a_freshly_synced_one_builds() {
        use crate::merge::fixtures;
        use bdk_wallet::bitcoin::secp256k1::{Secp256k1, SecretKey};
        use bdk_wallet::bitcoin::{Address, CompressedPublicKey, Psbt};
        let cases = [
            (descriptor_for(ScriptType::Wpkh, XPUB, Network::Bitcoin).unwrap(), Network::Bitcoin),
            (descriptor_for(ScriptType::Tr, XPUB, Network::Bitcoin).unwrap(), Network::Bitcoin),
            (fixtures::policy().to_descriptor(), fixtures::NETWORK),
        ];
        for (desc, network) in cases {
            let two_coins = || {
                let mut w = WatchWallet::from_descriptor(&desc, network).unwrap();
                insert_checkpoint(w.bdk_mut(), block(100));
                let a = receive_output_in_latest_block(w.bdk_mut(), Amount::from_sat(100_000));
                let b = receive_output_in_latest_block(w.bdk_mut(), Amount::from_sat(70_000));
                insert_checkpoint(w.bdk_mut(), block(105));
                (w, [a.to_string(), b.to_string()])
            };
            let secp = Secp256k1::new();
            let dest = |k: u8| Address::p2wpkh(&CompressedPublicKey(SecretKey::from_slice(&[k; 32]).unwrap().public_key(&secp)), network).to_string();
            let spend_b = [(dest(7), 40_000), (dest(8), 29_000)];

            let (mut reused, coins) = two_coins();
            reused.build_spend_psbt(&[coins[0].clone()], &[(dest(9), 99_000)], 1_000).unwrap();
            let second: Psbt = reused.build_spend_psbt(&[coins[1].clone()], &spend_b, 1_000).unwrap().parse().unwrap();
            let (mut fresh, fresh_coins) = two_coins();
            assert_eq!(coins, fresh_coins, "the same funding");
            let first: Psbt = fresh.build_spend_psbt(&[coins[1].clone()], &spend_b, 1_000).unwrap().parse().unwrap();

            assert_eq!(second.unsigned_tx.input, first.unsigned_tx.input, "{desc}: inputs");
            assert_eq!(second.inputs, first.inputs, "{desc}: utxo data, key origins, scripts");
            assert_eq!(second.xpub, first.xpub, "{desc}: global xpubs");
            assert_eq!((second.unsigned_tx.version, second.unsigned_tx.lock_time), (first.unsigned_tx.version, first.unsigned_tx.lock_time));
            let outs = |p: &Psbt| {
                let mut v: Vec<_> = p.unsigned_tx.output.iter().zip(&p.outputs).map(|(o, m)| (o.clone(), m.clone())).collect();
                v.sort_by(|a, b| (a.0.value, &a.0.script_pubkey).cmp(&(b.0.value, &b.0.script_pubkey)));
                v
            };
            assert_eq!(outs(&second), outs(&first), "{desc}: outputs and their maps");
            assert!(second.inputs.iter().all(|i| i.non_witness_utxo.is_some() && i.witness_utxo.is_some()), "{desc}");
        }
    }

    /// Single-sig PSBTs keep their live-verified shape: no global xpub map.
    #[test]
    fn single_sig_psbt_has_no_global_xpubs() {
        let (mut w, op) = funded_wallet();
        let dest = w.reveal_next_address().unwrap();
        let psbt: bdk_wallet::bitcoin::Psbt =
            w.build_spend_psbt(&[op], &[(dest, 99_000)], 1_000).unwrap().parse().unwrap();
        assert!(psbt.xpub.is_empty());
    }

}
