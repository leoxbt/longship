//! Combining the signatures of a multisig source (decision #20 / D118).
//!
//! A multisig coin is signed outside this tool, in the user's coordinator (Sparrow), by k
//! of its n cosigners — often one device at a time. The tool hands out the unsigned PSBT
//! and takes back whatever the coordinator exports, in one of three shapes:
//!
//! - (a) fewer than k signatures (`partial_sigs`) — kept, merged with what came before
//!   ("1 of 2 signatures"), and served to the next cosigner;
//! - (b) k or more signatures after the merge — finalized here, by the same miniscript
//!   finalizer as a device's raw signatures (D59, [`crate::finalize_psbt`]);
//! - (c) already finalized by the coordinator (`final_script_witness` set, `partial_sigs`
//!   stripped) — the likely shape when both cosigners signed in one Sparrow session —
//!   taken as is once its witness is proven to satisfy the spent script.
//!
//! Every signature is verified before anything is kept, against data from the PSBT this
//! tool built (the spent amount, the witness script), never against what the paste says
//! about itself: a paste that lied about the prevout would otherwise verify against its
//! own lie. The rules: the same unsigned transaction exactly; ECDSA SIGHASH_ALL only (any
//! other flag lets the outputs be rewritten after signing); the key one of the script's
//! own; the signature valid over the real sighash. One bad signature refuses the whole
//! paste — nothing is merged. Single-sig inputs (k = 1) go through the same rules, so a
//! caller can use this for every transaction.

use std::collections::BTreeMap;

use bdk_wallet::bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::psbt::{Input, Psbt};
use bdk_wallet::bitcoin::secp256k1::{Message, Secp256k1, Verification, XOnlyPublicKey};
use bdk_wallet::bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bdk_wallet::bitcoin::{ecdsa, taproot, Amount, PublicKey, ScriptBuf, Transaction, TxOut};
use bdk_wallet::miniscript::interpreter::Interpreter;
use bdk_wallet::miniscript::psbt::PsbtExt;

use crate::finalize::finalize_psbt;
use crate::verify::{parse_multisig_script, signed_tx_matches_psbt, verify_input_sighash};
use crate::{Error, Result};

/// What a merge left: the PSBT to keep, the signature count, and — once complete — the
/// signed transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOutcome {
    /// The PSBT to store: the merged partial (still carrying the witness script, every
    /// cosigner's key origin and the global xpubs, for the next cosigner), or the
    /// finalized PSBT once `final_tx_hex` is set.
    pub psbt_b64: String,
    /// Distinct valid signatures held — the smallest count over the inputs, capped at
    /// `need`. Equal to `need` once complete.
    pub have: usize,
    /// Signatures required (`k`; 1 for a single-sig input).
    pub need: usize,
    /// The paste gave at least one input something the stored PSBT did not hold. With
    /// several inputs `have` alone cannot say so: it is the smallest count, and a paste
    /// that signs only some of them leaves it unchanged.
    pub added: bool,
    /// The finalized, verified signed transaction, once every input is satisfied.
    pub final_tx_hex: Option<String>,
}

/// Merge a PSBT pasted back from the coordinator into the one this tool holds for the
/// transaction (`current`: the unsigned PSBT, or a partial a previous merge stored).
///
/// Refused (`Error::Verify`, nothing merged): a PSBT for a different transaction; a
/// signature with a flag other than SIGHASH_ALL, by a key the spent script does not
/// name, or that does not verify; a finalized input whose witness does not satisfy the
/// spent script; a paste with no signature at all (the unsigned PSBT pasted back).
/// A paste whose signatures the tool already holds is NOT refused: it merges to the same
/// count (a signature counts once per key), so pasting the same file twice is harmless.
pub fn merge_signed_psbt(current_b64: &str, pasted_b64: &str) -> Result<MergeOutcome> {
    let current: Psbt = current_b64
        .trim()
        .parse()
        .map_err(|e| Error::Verify(format!("cannot read the stored PSBT ({e})")))?;
    let pasted: Psbt = pasted_b64.trim().parse().map_err(|e| {
        Error::Verify(format!(
            "cannot read the pasted PSBT ({e}) — paste the PSBT exactly as the coordinator \
             exported it (base64)"
        ))
    })?;
    if pasted.unsigned_tx != current.unsigned_tx {
        return Err(Error::Verify(
            "the pasted PSBT is for a different transaction than the one built for this coin \
             (its inputs, outputs, fee or locktime differ) — nothing was merged. Sign the PSBT \
             downloaded for this transaction"
                .into(),
        ));
    }
    if pasted.inputs.iter().all(|i| !is_final(i) && i.partial_sigs.is_empty() && i.tap_key_sig.is_none()) {
        return Err(Error::Verify(
            "the pasted PSBT carries no signature — sign it in the coordinator first, then \
             paste the signed PSBT"
                .into(),
        ));
    }

    let secp = Secp256k1::verification_only();
    let prevouts = (0..current.inputs.len())
        .map(|i| spent_output(&current, i))
        .collect::<Result<Vec<TxOut>>>()?;
    let mut cache = SighashCache::new(&current.unsigned_tx);
    let mut merged = current.clone();
    let mut have = usize::MAX;
    let mut need = 0usize;
    let mut complete = true;

    for (i, (cur, pst)) in current.inputs.iter().zip(&pasted.inputs).enumerate() {
        let spend = Spend::of(cur, &prevouts[i], i)?;
        let k = spend.k();
        let have_i = if is_final(cur) {
            k
        } else if is_final(pst) {
            // Shape (c): only the final fields cross over, and each is proven here against
            // the spent script (interpreter + SIGHASH_ALL). It cannot wait for the last
            // input: while another one is incomplete the merge is kept as a partial, and a
            // bad witness kept as final could never be replaced.
            prove_final_input(&secp, &current, &prevouts, i, pst)?;
            let m = &mut merged.inputs[i];
            m.final_script_witness = pst.final_script_witness.clone();
            m.final_script_sig = pst.final_script_sig.clone();
            m.partial_sigs.clear();
            m.tap_key_sig = None;
            k
        } else if let Spend::Taproot { output_key } = spend {
            if !pst.partial_sigs.is_empty() {
                return Err(Error::Verify(format!(
                    "input {i}: an ECDSA signature on a taproot input — not a signature this \
                     coin can take"
                )));
            }
            for sig in [cur.tap_key_sig, pst.tap_key_sig].into_iter().flatten() {
                check_schnorr(&secp, &mut cache, &prevouts, i, output_key, &sig)?;
            }
            merged.inputs[i].tap_key_sig = cur.tap_key_sig.or(pst.tap_key_sig);
            usize::from(merged.inputs[i].tap_key_sig.is_some())
        } else {
            // Shapes (a)/(b): the union, keyed by public key — the same cosigner's
            // signature counts once, whichever paste it came in.
            let mut sigs: BTreeMap<PublicKey, ecdsa::Signature> = BTreeMap::new();
            for (pk, sig) in cur.partial_sigs.iter().chain(&pst.partial_sigs) {
                check_ecdsa(&secp, &mut cache, &spend, i, pk, sig)?;
                sigs.entry(*pk).or_insert(*sig);
            }
            let n = sigs.len();
            merged.inputs[i].partial_sigs = sigs;
            n
        };
        have = have.min(have_i.min(k));
        need = need.max(k);
        complete &= have_i >= k;
    }

    let added = merged != current;
    if !complete {
        return Ok(MergeOutcome { psbt_b64: merged.to_string(), have, need, added, final_tx_hex: None });
    }
    // Shape (b) assembles the witnesses (shape (c)'s are kept: the finalizer leaves a
    // finalized input alone); `extract` then runs the interpreter over every input — each
    // signature checked against the spent script — and the plan check binds the result
    // to the transaction built here, SIGHASH_ALL in every final witness included.
    let mut finalized = merged;
    finalize_psbt(&mut finalized)?;
    let tx: Transaction = finalized.extract(&secp).map_err(|_| {
        Error::Verify(
            "the signed transaction does not satisfy the coin it spends — a signature is \
             missing or does not verify. Nothing was kept"
                .into(),
        )
    })?;
    signed_tx_matches_psbt(&current, &tx)?;
    Ok(MergeOutcome { psbt_b64: finalized.to_string(), have: need, need, added, final_tx_hex: Some(serialize_hex(&tx)) })
}

/// Prove a complete signed transaction (raw hex) against the PSBT this tool built: the same
/// transaction, SIGHASH_ALL on every input, and **every input's signature valid** for the
/// coin it spends. [`crate::verify_signed_blob`] checks the first two only and leaves
/// validity to the network. That is not enough for a transaction with several coins: one
/// bad signature among good ones would hold all of them until the send window, and only
/// then fail.
pub fn prove_signed_tx(unsigned_psbt_b64: &str, signed_tx_hex: &str) -> Result<()> {
    let planned: Psbt = unsigned_psbt_b64
        .trim()
        .parse()
        .map_err(|e| Error::Verify(format!("cannot read the stored PSBT ({e})")))?;
    let tx: Transaction = deserialize_hex(signed_tx_hex.trim())
        .map_err(|e| Error::Verify(format!("cannot read the signed transaction ({e})")))?;
    signed_tx_matches_psbt(&planned, &tx)?;
    let prevouts = (0..planned.inputs.len())
        .map(|i| spent_output(&planned, i))
        .collect::<Result<Vec<TxOut>>>()?;
    let secp = Secp256k1::verification_only();
    for i in 0..tx.input.len() {
        satisfies(&secp, &tx, &prevouts, i)?;
    }
    Ok(())
}

/// The final fields of `signed` satisfy the coin input `i` of `current` spends, with every
/// signature SIGHASH_ALL.
fn prove_final_input<C: Verification>(
    secp: &Secp256k1<C>,
    current: &Psbt,
    prevouts: &[TxOut],
    i: usize,
    signed: &Input,
) -> Result<()> {
    let mut tx = current.unsigned_tx.clone();
    tx.input[i].witness = signed.final_script_witness.clone().unwrap_or_default();
    tx.input[i].script_sig = signed.final_script_sig.clone().unwrap_or_default();
    satisfies(secp, &tx, prevouts, i)?;
    Ok(verify_input_sighash(current, &tx, i)?)
}

/// Run the script interpreter over input `i` of `tx`: every signature in its witness (or
/// scriptSig) is checked against the output it spends.
fn satisfies<C: Verification>(secp: &Secp256k1<C>, tx: &Transaction, prevouts: &[TxOut], i: usize) -> Result<()> {
    let refused = || {
        Error::Verify(format!(
            "input {i}: the signed transaction does not satisfy the coin it spends — a \
             signature is missing or does not verify. Nothing was kept"
        ))
    };
    let txin = &tx.input[i];
    let interpreter = Interpreter::from_txdata(
        &prevouts[i].script_pubkey,
        &txin.script_sig,
        &txin.witness,
        txin.sequence,
        tx.lock_time,
    )
    .map_err(|_| refused())?;
    let all = Prevouts::All(prevouts);
    let proven = interpreter.iter(secp, tx, i, &all).all(|constraint| constraint.is_ok());
    if proven { Ok(()) } else { Err(refused()) }
}

/// What an input spends, as far as checking a signature needs — read from the PSBT this
/// tool built.
enum Spend {
    /// P2WSH `k`-of-`n` CHECKMULTISIG (a multisig source).
    Multi { k: usize, keys: Vec<PublicKey>, witness_script: ScriptBuf, amount: Amount },
    /// P2WPKH, or P2SH-wrapped P2WPKH: `script_code` is the P2WPKH program script.
    Wpkh { script_code: ScriptBuf, amount: Amount },
    /// P2PKH (legacy sighash).
    Pkh { spk: ScriptBuf },
    /// P2TR key path.
    Taproot { output_key: XOnlyPublicKey },
}

impl Spend {
    fn of(input: &Input, utxo: &TxOut, i: usize) -> Result<Self> {
        let spk = &utxo.script_pubkey;
        let amount = utxo.value;
        if spk.is_p2wsh() {
            let ws = input.witness_script.as_ref().ok_or_else(|| {
                Error::Verify(format!("input {i}: the stored PSBT carries no witness script for this multisig coin"))
            })?;
            if &ScriptBuf::new_p2wsh(&ws.wscript_hash()) != spk {
                return Err(Error::Verify(format!(
                    "input {i}: the stored witness script does not match the coin it spends"
                )));
            }
            let (k, raw) = parse_multisig_script(ws).ok_or_else(|| {
                Error::Verify(format!("input {i}: the witness script is not a k-of-n multisig this tool spends"))
            })?;
            let keys = raw
                .into_iter()
                .map(PublicKey::from_slice)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|_| Error::Verify(format!("input {i}: the witness script holds an invalid public key")))?;
            Ok(Spend::Multi { k, keys, witness_script: ws.clone(), amount })
        } else if spk.is_p2wpkh() {
            Ok(Spend::Wpkh { script_code: spk.clone(), amount })
        } else if spk.is_p2sh() {
            let redeem = input
                .redeem_script
                .as_ref()
                .filter(|r| r.is_p2wpkh() && &ScriptBuf::new_p2sh(&r.script_hash()) == spk)
                .ok_or_else(|| Error::Verify(format!("input {i}: a P2SH coin that is not nested P2WPKH")))?;
            Ok(Spend::Wpkh { script_code: redeem.clone(), amount })
        } else if spk.is_p2pkh() {
            Ok(Spend::Pkh { spk: spk.clone() })
        } else if spk.is_p2tr() {
            let output_key = XOnlyPublicKey::from_slice(&spk.as_bytes()[2..34])
                .map_err(|_| Error::Verify(format!("input {i}: invalid taproot output key")))?;
            Ok(Spend::Taproot { output_key })
        } else {
            Err(Error::Verify(format!("input {i}: a coin of a script type this tool does not spend")))
        }
    }

    /// Signatures the input needs.
    fn k(&self) -> usize {
        match self {
            Spend::Multi { k, .. } => *k,
            _ => 1,
        }
    }

    /// Is `pk` a key the spent script lets sign?
    fn admits(&self, pk: &PublicKey) -> bool {
        match self {
            Spend::Multi { keys, .. } => keys.contains(pk),
            Spend::Wpkh { script_code, .. } => {
                pk.wpubkey_hash().is_ok_and(|h| &ScriptBuf::new_p2wpkh(&h) == script_code)
            }
            Spend::Pkh { spk } => &ScriptBuf::new_p2pkh(&pk.pubkey_hash()) == spk,
            Spend::Taproot { .. } => false,
        }
    }
}

/// One ECDSA signature: SIGHASH_ALL, by a key of the script, valid over the SIGHASH_ALL
/// digest of input `i` computed from the stored PSBT.
fn check_ecdsa<C: Verification>(
    secp: &Secp256k1<C>,
    cache: &mut SighashCache<&Transaction>,
    spend: &Spend,
    i: usize,
    pk: &PublicKey,
    sig: &ecdsa::Signature,
) -> Result<()> {
    if sig.sighash_type != EcdsaSighashType::All {
        return Err(Error::Verify(format!(
            "input {i}: a signature carries {}; only SIGHASH_ALL is accepted (other flags \
             let the outputs be changed after signing) — sign again with the default setting",
            sig.sighash_type
        )));
    }
    if !spend.admits(pk) {
        return Err(Error::Verify(format!(
            "input {i}: a signature by a key that is not one of this coin's keys — the PSBT \
             was signed by a device or wallet that is not a cosigner of this coin"
        )));
    }
    let digest: [u8; 32] = match spend {
        Spend::Multi { witness_script, amount, .. } => cache
            .p2wsh_signature_hash(i, witness_script, *amount, EcdsaSighashType::All)
            .map(|h| h.to_byte_array())
            .map_err(|e| Error::Verify(format!("input {i}: sighash: {e}")))?,
        Spend::Wpkh { script_code, amount } => cache
            .p2wpkh_signature_hash(i, script_code, *amount, EcdsaSighashType::All)
            .map(|h| h.to_byte_array())
            .map_err(|e| Error::Verify(format!("input {i}: sighash: {e}")))?,
        Spend::Pkh { spk } => cache
            .legacy_signature_hash(i, spk, EcdsaSighashType::All.to_u32())
            .map(|h| h.to_byte_array())
            .map_err(|e| Error::Verify(format!("input {i}: sighash: {e}")))?,
        Spend::Taproot { .. } => unreachable!("admits() refuses every ECDSA key on a taproot input"),
    };
    secp.verify_ecdsa(&Message::from_digest(digest), &sig.signature, &pk.inner).map_err(|_| {
        Error::Verify(format!(
            "input {i}: a signature does not verify against this transaction — it is \
             corrupted, or was made for a different one"
        ))
    })
}

/// A taproot key-path signature: DEFAULT or ALL, valid for the output key.
fn check_schnorr<C: Verification>(
    secp: &Secp256k1<C>,
    cache: &mut SighashCache<&Transaction>,
    prevouts: &[TxOut],
    i: usize,
    output_key: XOnlyPublicKey,
    sig: &taproot::Signature,
) -> Result<()> {
    if !matches!(sig.sighash_type, TapSighashType::Default | TapSighashType::All) {
        return Err(Error::Verify(format!(
            "input {i}: a signature carries {}; only SIGHASH_DEFAULT/ALL is accepted",
            sig.sighash_type
        )));
    }
    let digest = cache
        .taproot_key_spend_signature_hash(i, &Prevouts::All(prevouts), sig.sighash_type)
        .map_err(|e| Error::Verify(format!("input {i}: sighash: {e}")))?;
    secp.verify_schnorr(&sig.signature, &Message::from_digest(digest.to_byte_array()), &output_key)
        .map_err(|_| {
            Error::Verify(format!(
                "input {i}: a signature does not verify against this transaction — it is \
                 corrupted, or was made for a different one"
            ))
        })
}

/// The output input `i` spends, from the stored PSBT: `witness_utxo`, else the output of
/// `non_witness_utxo` (whose txid must be the one the input names). Both present must agree.
fn spent_output(psbt: &Psbt, i: usize) -> Result<TxOut> {
    let input = &psbt.inputs[i];
    let outpoint = psbt.unsigned_tx.input[i].previous_output;
    let from_prev_tx = match &input.non_witness_utxo {
        Some(tx) if tx.compute_txid() != outpoint.txid => {
            return Err(Error::Verify(format!("input {i}: the stored previous transaction is not the one spent")))
        }
        Some(tx) => tx.output.get(outpoint.vout as usize).cloned(),
        None => None,
    };
    match (&input.witness_utxo, from_prev_tx) {
        (Some(w), Some(p)) if *w != p => {
            Err(Error::Verify(format!("input {i}: the stored PSBT disagrees with itself about the coin spent")))
        }
        (Some(w), _) => Ok(w.clone()),
        (None, Some(p)) => Ok(p),
        (None, None) => Err(Error::Verify(format!("input {i}: the stored PSBT does not say what coin is spent"))),
    }
}

/// Finalized: a non-empty final witness or scriptSig (as in [`crate::has_unfinalized_signatures`]).
fn is_final(input: &Input) -> bool {
    input.final_script_witness.as_ref().is_some_and(|w| !w.is_empty())
        || input.final_script_sig.as_ref().is_some_and(|s| !s.is_empty())
}

/// Fixed test cosigners and a funded 2-of-3 source wallet, shared by this module's tests
/// and `wallet.rs`'s PSBT-shape test.
#[cfg(test)]
pub(crate) mod fixtures {
    use std::str::FromStr;

    use bdk_wallet::bitcoin::bip32::{DerivationPath, Fingerprint, Xpriv, Xpub};
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::psbt::Psbt;
    use bdk_wallet::bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
    use bdk_wallet::bitcoin::sighash::{EcdsaSighashType, SighashCache};
    use bdk_wallet::bitcoin::{ecdsa, Address, Amount, BlockHash, CompressedPublicKey, Network, NetworkKind, PublicKey};
    use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};
    use bdk_wallet::test_utils::{insert_checkpoint, receive_output_in_latest_block, receive_output_to_address};
    use bdk_wallet::KeychainKind;

    use crate::{MultisigPolicy, WatchWallet};

    pub(crate) const NETWORK: Network = Network::Regtest;
    pub(crate) const PATH: &str = "m/48'/1'/0'/2'";

    /// A cosigner seed's master key — public test material, never real funds.
    pub(crate) struct Signer {
        pub master: Xpriv,
        pub fp: Fingerprint,
    }

    pub(crate) fn signer(byte: u8) -> Signer {
        let secp = Secp256k1::new();
        let seed: Vec<u8> = (0u8..16).map(|i| i.wrapping_add(byte)).collect();
        let master = Xpriv::new_master(NetworkKind::Test, &seed).unwrap();
        Signer { fp: master.fingerprint(&secp), master }
    }

    impl Signer {
        /// `[fp/48'/1'/0'/2']tpub…{suffix}` — the key as Sparrow writes it.
        pub fn key_expr(&self, suffix: &str) -> String {
            let secp = Secp256k1::new();
            let path = DerivationPath::from_str(PATH).unwrap();
            let xpub = Xpub::from_priv(&secp, &self.master.derive_priv(&secp, &path).unwrap());
            format!("[{}/48'/1'/0'/2']{xpub}{suffix}", self.fp)
        }
    }

    pub(crate) fn cosigners() -> [Signer; 3] {
        [signer(1), signer(2), signer(3)]
    }

    /// The 2-of-3 source descriptor text, keys suffixed `suffix` (`/<0;1>/*` or `/0/*`).
    pub(crate) fn descriptor_text(suffix: &str) -> String {
        let keys: Vec<String> = cosigners().iter().map(|s| s.key_expr(suffix)).collect();
        format!("wsh(sortedmulti(2,{}))", keys.join(","))
    }

    pub(crate) fn policy() -> MultisigPolicy {
        MultisigPolicy::parse_source_descriptor(&descriptor_text("/<0;1>/*"), NETWORK).unwrap()
    }

    fn block(height: u32) -> BlockId {
        BlockId { height, hash: BlockHash::from_byte_array([height as u8; 32]) }
    }

    /// A 2-of-3 watch wallet holding one 100_000-sat coin (confirmed, prev tx in the
    /// graph), and the unsigned PSBT spending it to a single-sig address for `fee`.
    pub(crate) fn funded_2of3_psbt(fee: u64) -> (WatchWallet, String) {
        let mut w = WatchWallet::from_descriptor(&policy().to_descriptor(), NETWORK).unwrap();
        insert_checkpoint(w.bdk_mut(), block(100));
        let op = receive_output_in_latest_block(w.bdk_mut(), Amount::from_sat(100_000));
        insert_checkpoint(w.bdk_mut(), block(105));
        let secp = Secp256k1::new();
        let dest_key = CompressedPublicKey(SecretKey::from_slice(&[9u8; 32]).unwrap().public_key(&secp));
        let dest = Address::p2wpkh(&dest_key, NETWORK).to_string();
        let psbt = w.build_spend_psbt(&[op.to_string()], &[(dest, 100_000 - fee)], fee).unwrap();
        (w, psbt)
    }

    /// The same 2-of-3 wallet holding THREE coins on one address (an address group, ADR
    /// 0001), and the unsigned PSBT that spends all three in one transaction.
    pub(crate) fn funded_2of3_group_psbt(fee: u64) -> (WatchWallet, String) {
        let mut w = WatchWallet::from_descriptor(&policy().to_descriptor(), NETWORK).unwrap();
        insert_checkpoint(w.bdk_mut(), block(100));
        let addr = w.bdk_mut().next_unused_address(KeychainKind::External).address;
        let at = ConfirmationBlockTime { block_id: block(100), confirmation_time: 0 };
        let ops: Vec<String> = [100_000u64, 60_000, 40_000]
            .iter()
            .map(|v| receive_output_to_address(w.bdk_mut(), addr.clone(), Amount::from_sat(*v), at).to_string())
            .collect();
        insert_checkpoint(w.bdk_mut(), block(105));
        let secp = Secp256k1::new();
        let dest_key = CompressedPublicKey(SecretKey::from_slice(&[9u8; 32]).unwrap().public_key(&secp));
        let dest = Address::p2wpkh(&dest_key, NETWORK).to_string();
        let psbt = w.build_spend_psbt(&ops, &[(dest, 200_000 - fee)], fee).unwrap();
        (w, psbt)
    }

    /// Sign every input of `psbt_b64` as `who` would in the coordinator: the key found by
    /// its fingerprint in the input's key origins, the real P2WSH sighash with `flag`.
    pub(crate) fn sign(psbt_b64: &str, who: &Signer, flag: EcdsaSighashType) -> Psbt {
        let secp = Secp256k1::new();
        let mut psbt: Psbt = psbt_b64.parse().unwrap();
        for i in 0..psbt.inputs.len() {
            let ws = psbt.inputs[i].witness_script.clone().expect("witness script");
            let amount = psbt.inputs[i].witness_utxo.as_ref().expect("witness utxo").value;
            let digest =
                SighashCache::new(&psbt.unsigned_tx).p2wsh_signature_hash(i, &ws, amount, flag).unwrap();
            let mine: Vec<_> = psbt.inputs[i]
                .bip32_derivation
                .iter()
                .filter(|(_, (fp, _))| *fp == who.fp)
                .map(|(pk, (_, path))| (*pk, path.clone()))
                .collect();
            assert_eq!(mine.len(), 1, "one key of this signer per input");
            let (pk, path) = &mine[0];
            let sk = who.master.derive_priv(&secp, path).unwrap().private_key;
            assert_eq!(&sk.public_key(&secp), pk);
            let signature = secp.sign_ecdsa(&Message::from_digest(digest.to_byte_array()), &sk);
            psbt.inputs[i].partial_sigs.insert(PublicKey::new(*pk), ecdsa::Signature { signature, sighash_type: flag });
        }
        psbt
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use crate::{finalize_psbt, verify_signed_blob};
    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::blockdata::transaction::{TxIn, Version};
    use bdk_wallet::bitcoin::secp256k1::SecretKey;
    use bdk_wallet::bitcoin::OutPoint;

    fn all() -> EcdsaSighashType {
        EcdsaSighashType::All
    }

    fn err(current: &str, pasted: &Psbt) -> String {
        merge_signed_psbt(current, &pasted.to_string()).unwrap_err().to_string()
    }

    /// The final transaction is the planned one, carries a 2-of-3 witness
    /// ([dummy, sig, sig, script]) and passes the signed-blob check the server runs.
    fn assert_final(unsigned: &str, out: &MergeOutcome) {
        assert_eq!((out.have, out.need), (2, 2));
        let hex = out.final_tx_hex.as_ref().expect("final tx");
        let tx: Transaction = deserialize_hex(hex).unwrap();
        let planned: Psbt = unsigned.parse().unwrap();
        assert_eq!(tx.compute_txid(), planned.unsigned_tx.compute_txid());
        assert_eq!(tx.input[0].witness.len(), 4, "[dummy, sig, sig, witness script]");
        assert!(tx.input[0].witness.iter().next().unwrap().is_empty(), "CHECKMULTISIG dummy");
        verify_signed_blob(unsigned, hex).unwrap();
        let finalized: Psbt = out.psbt_b64.parse().unwrap();
        assert!(finalized.inputs[0].final_script_witness.is_some());
    }

    #[test]
    fn shape_a_one_signature_then_a_second_cosigner_completes_it() {
        let [a, b, _] = cosigners();
        let (_w, unsigned) = funded_2of3_psbt(1_000);

        let first = merge_signed_psbt(&unsigned, &sign(&unsigned, &a, all()).to_string()).unwrap();
        assert_eq!((first.have, first.need, first.final_tx_hex.as_deref()), (1, 2, None));
        // The stored partial is still a PSBT the next cosigner can sign: everything the
        // tool built is kept, plus the first signature.
        let partial: Psbt = first.psbt_b64.parse().unwrap();
        let input = &partial.inputs[0];
        assert_eq!(input.partial_sigs.len(), 1);
        assert!(input.witness_script.is_some() && input.witness_utxo.is_some() && input.non_witness_utxo.is_some());
        assert_eq!(input.bip32_derivation.len(), 3);
        assert_eq!(partial.xpub.len(), 3);

        // The second cosigner signed the original download (not the merged partial).
        let done = merge_signed_psbt(&first.psbt_b64, &sign(&unsigned, &b, all()).to_string()).unwrap();
        assert_final(&unsigned, &done);

        // …or the merged partial, so the paste carries both signatures.
        let done = merge_signed_psbt(&first.psbt_b64, &sign(&first.psbt_b64, &b, all()).to_string()).unwrap();
        assert_final(&unsigned, &done);
    }

    #[test]
    fn shape_b_both_signatures_in_one_paste_finalize() {
        let [a, _, c] = cosigners();
        let (_w, unsigned) = funded_2of3_psbt(1_000);
        let both = sign(&sign(&unsigned, &a, all()).to_string(), &c, all());
        assert_final(&unsigned, &merge_signed_psbt(&unsigned, &both.to_string()).unwrap());
    }

    #[test]
    fn shape_c_a_psbt_finalized_in_the_coordinator_is_checked_and_taken() {
        let [a, b, _] = cosigners();
        let (_w, unsigned) = funded_2of3_psbt(1_000);
        let mut done = sign(&sign(&unsigned, &a, all()).to_string(), &b, all());
        finalize_psbt(&mut done).unwrap();
        // What Sparrow exports: final witness set, signatures and script data stripped.
        assert!(done.inputs[0].partial_sigs.is_empty() && done.inputs[0].witness_script.is_none());
        let out = merge_signed_psbt(&unsigned, &done.to_string()).unwrap();
        assert_final(&unsigned, &out);
        assert_eq!(out.final_tx_hex, Some(serialize_hex(&done.clone().extract_tx().unwrap())));

        // Also on top of a stored partial.
        let first = merge_signed_psbt(&unsigned, &sign(&unsigned, &a, all()).to_string()).unwrap();
        assert_final(&unsigned, &merge_signed_psbt(&first.psbt_b64, &done.to_string()).unwrap());
    }

    #[test]
    fn shape_c_refuses_a_final_witness_that_does_not_satisfy_or_is_not_sighash_all() {
        let [a, b, c] = cosigners();
        let (_w, unsigned) = funded_2of3_psbt(1_000);

        // A final witness whose second signature is a valid signature by a cosigner — over
        // a different message: the interpreter catches it.
        let mut done = sign(&sign(&unsigned, &a, all()).to_string(), &b, all());
        finalize_psbt(&mut done).unwrap();
        let other = sign(&funded_2of3_psbt(2_000).1, &c, all());
        let foreign_sig = other.inputs[0].partial_sigs.values().next().unwrap().to_vec();
        let mut items: Vec<Vec<u8>> = done.inputs[0].final_script_witness.as_ref().unwrap().to_vec();
        items[2] = foreign_sig;
        done.inputs[0].final_script_witness = Some(items.into());
        let e = err(&unsigned, &done);
        assert!(e.contains("does not satisfy"), "{e}");

        // Both signatures SIGHASH_NONE, finalized elsewhere: cryptographically valid, so the
        // interpreter passes it — the flag gate must not.
        let mut none = sign(&sign(&unsigned, &a, EcdsaSighashType::None).to_string(), &b, EcdsaSighashType::None);
        finalize_psbt(&mut none).unwrap();
        let e = err(&unsigned, &none);
        assert!(e.contains("SIGHASH_ALL"), "{e}");
    }

    #[test]
    fn a_psbt_for_a_different_transaction_is_refused() {
        let [a, _, _] = cosigners();
        let (_w, unsigned) = funded_2of3_psbt(1_000);
        // Same coin, another fee (so another output amount), signed by a real cosigner.
        let (_w2, other) = funded_2of3_psbt(2_000);
        let e = err(&unsigned, &sign(&other, &a, all()));
        assert!(e.contains("different transaction"), "{e}");
        let planned: Psbt = unsigned.parse().unwrap();
        assert!(!e.contains(&planned.unsigned_tx.compute_txid().to_string()), "no txid in the message");
    }

    #[test]
    fn a_corrupted_signature_is_refused_and_nothing_is_merged() {
        let [a, _, _] = cosigners();
        let (_w, unsigned) = funded_2of3_psbt(1_000);
        let mut bad = sign(&unsigned, &a, all());
        // A well-formed signature by the right key over the wrong message.
        let secp = Secp256k1::new();
        let path = bad.inputs[0].bip32_derivation.values().find(|(fp, _)| *fp == a.fp).unwrap().1.clone();
        let sk = a.master.derive_priv(&secp, &path).unwrap().private_key;
        let sig = bad.inputs[0].partial_sigs.values_mut().next().unwrap();
        sig.signature = secp.sign_ecdsa(&Message::from_digest([7u8; 32]), &sk);
        let e = err(&unsigned, &bad);
        assert!(e.contains("does not verify"), "{e}");

        // On top of a stored partial holding the same cosigner's GOOD signature: the bad
        // one is still checked, and the paste refused as a whole.
        let first = merge_signed_psbt(&unsigned, &sign(&unsigned, &a, all()).to_string()).unwrap();
        let e = err(&first.psbt_b64, &bad);
        assert!(e.contains("does not verify"), "{e}");
    }

    #[test]
    fn a_signature_by_a_key_outside_the_script_is_refused() {
        let [a, _, _] = cosigners();
        let (_w, unsigned) = funded_2of3_psbt(1_000);
        // A fourth seed signs the RIGHT sighash correctly at the cosigners' path: the
        // signature verifies for its own key, so only membership can refuse it.
        let stranger = signer(99);
        let psbt: Psbt = unsigned.parse().unwrap();
        let secp = Secp256k1::new();
        let (_, (_, path)) = psbt.inputs[0].bip32_derivation.iter().find(|(_, (fp, _))| *fp == a.fp).unwrap();
        let sk = stranger.master.derive_priv(&secp, path).unwrap().private_key;
        let ws = psbt.inputs[0].witness_script.clone().unwrap();
        let amount = psbt.inputs[0].witness_utxo.as_ref().unwrap().value;
        let digest = SighashCache::new(&psbt.unsigned_tx).p2wsh_signature_hash(0, &ws, amount, all()).unwrap();
        let signature = secp.sign_ecdsa(&Message::from_digest(digest.to_byte_array()), &sk);
        let mut pasted = psbt.clone();
        pasted.inputs[0]
            .partial_sigs
            .insert(PublicKey::new(sk.public_key(&secp)), ecdsa::Signature { signature, sighash_type: all() });
        let e = err(&unsigned, &pasted);
        assert!(e.contains("not one of this coin's keys"), "{e}");
    }

    #[test]
    fn a_sighash_none_signature_is_refused() {
        let [a, _, _] = cosigners();
        let (_w, unsigned) = funded_2of3_psbt(1_000);
        // A valid signature over the SIGHASH_NONE digest — refused for its flag.
        let e = err(&unsigned, &sign(&unsigned, &a, EcdsaSighashType::None));
        assert!(e.contains("SIGHASH_ALL"), "{e}");
        let e = err(&unsigned, &sign(&unsigned, &a, EcdsaSighashType::AllPlusAnyoneCanPay));
        assert!(e.contains("SIGHASH_ALL"), "{e}");
    }

    #[test]
    fn the_same_signature_twice_counts_once() {
        let [a, _, _] = cosigners();
        let (_w, unsigned) = funded_2of3_psbt(1_000);
        let pasted = sign(&unsigned, &a, all()).to_string();
        let first = merge_signed_psbt(&unsigned, &pasted).unwrap();
        let again = merge_signed_psbt(&first.psbt_b64, &pasted).unwrap();
        assert_eq!((again.have, again.need, again.final_tx_hex.as_deref()), (1, 2, None));
        let p: Psbt = again.psbt_b64.parse().unwrap();
        assert_eq!(p.inputs[0].partial_sigs.len(), 1);
        // The merged partial pasted back onto itself: still one.
        let same = merge_signed_psbt(&first.psbt_b64, &first.psbt_b64).unwrap();
        assert_eq!(same.have, 1);
    }

    #[test]
    fn an_unsigned_paste_and_garbage_are_refused() {
        let (_w, unsigned) = funded_2of3_psbt(1_000);
        let e = merge_signed_psbt(&unsigned, &unsigned).unwrap_err().to_string();
        assert!(e.contains("no signature"), "{e}");
        let e = merge_signed_psbt(&unsigned, "not a psbt").unwrap_err().to_string();
        assert!(e.contains("cannot read the pasted PSBT"), "{e}");
    }

    /// An address group (ADR 0001): three coins of one address in one transaction. Each
    /// cosigner signs every input, and the two pastes complete all three.
    #[test]
    fn three_coins_of_one_address_complete_with_two_cosigners() {
        let [a, b, _] = cosigners();
        let (_w, unsigned) = funded_2of3_group_psbt(1_000);
        let first = merge_signed_psbt(&unsigned, &sign(&unsigned, &a, all()).to_string()).unwrap();
        assert_eq!((first.have, first.need, first.final_tx_hex.as_deref()), (1, 2, None));
        let done = merge_signed_psbt(&first.psbt_b64, &sign(&unsigned, &b, all()).to_string()).unwrap();
        let hex = done.final_tx_hex.as_ref().expect("final tx");
        let tx: Transaction = deserialize_hex(hex).unwrap();
        assert_eq!(tx.input.len(), 3);
        assert!(tx.input.iter().all(|i| i.witness.len() == 4), "[dummy, sig, sig, witness script] on every input");
        verify_signed_blob(&unsigned, hex).unwrap();
    }

    /// A coordinator may hand back one input finalized and the others not. The finalized one
    /// is proven before the partial is kept: a bad witness stored as final could never be
    /// replaced by a good one, and the coins would be stuck.
    #[test]
    fn a_bad_final_witness_is_refused_while_other_inputs_are_still_incomplete() {
        let [a, b, _] = cosigners();
        let (_w, unsigned) = funded_2of3_group_psbt(1_000);
        let both = sign(&sign(&unsigned, &a, all()).to_string(), &b, all());
        let mut done = both.clone();
        finalize_psbt(&mut done).unwrap();
        for bad_at in 0..3 {
            // Input `bad_at` is final and carries another input's witness; the rest hold one signature.
            let mut pasted = sign(&unsigned, &a, all());
            pasted.inputs[bad_at].partial_sigs.clear();
            pasted.inputs[bad_at].final_script_witness = done.inputs[(bad_at + 1) % 3].final_script_witness.clone();
            let e = err(&unsigned, &pasted);
            assert!(e.contains("does not satisfy"), "input {bad_at}: {e}");
            // Its own witness is taken, and the other cosigner completes the rest.
            pasted.inputs[bad_at].final_script_witness = done.inputs[bad_at].final_script_witness.clone();
            let kept = merge_signed_psbt(&unsigned, &pasted.to_string()).unwrap();
            assert_eq!((kept.have, kept.need, kept.final_tx_hex.as_deref()), (1, 2, None));
            let end = merge_signed_psbt(&kept.psbt_b64, &sign(&unsigned, &b, all()).to_string()).unwrap();
            assert!(end.final_tx_hex.is_some(), "input {bad_at}");
        }
        // A final witness with SIGHASH_NONE signatures satisfies the script; its flag refuses it.
        let mut none = sign(&sign(&unsigned, &a, EcdsaSighashType::None).to_string(), &b, EcdsaSighashType::None);
        finalize_psbt(&mut none).unwrap();
        let mut pasted = sign(&unsigned, &a, all());
        pasted.inputs[1].partial_sigs.clear();
        pasted.inputs[1].final_script_witness = none.inputs[1].final_script_witness.clone();
        let e = err(&unsigned, &pasted);
        assert!(e.contains("SIGHASH_ALL"), "{e}");
    }

    /// One bad signature on the second or third input refuses the whole paste.
    #[test]
    fn a_bad_signature_on_any_input_refuses_the_paste() {
        let [a, _, _] = cosigners();
        let (_w, unsigned) = funded_2of3_group_psbt(1_000);
        for bad_at in 0..3 {
            let mut pasted = sign(&unsigned, &a, all());
            let other = pasted.inputs[(bad_at + 1) % 3].partial_sigs.clone();
            pasted.inputs[bad_at].partial_sigs = other;
            let e = err(&unsigned, &pasted);
            assert!(e.contains(&format!("input {bad_at}")) && e.contains("does not verify"), "{e}");
        }
    }

    /// The count is the smallest over the inputs, so a paste that signs only some of them
    /// leaves it unchanged; `added` says there is still something new to keep.
    #[test]
    fn signatures_for_only_some_inputs_are_reported_as_added() {
        let [a, b, _] = cosigners();
        let (_w, unsigned) = funded_2of3_group_psbt(1_000);
        let mut some = sign(&unsigned, &a, all());
        some.inputs[2].partial_sigs.clear();
        let first = merge_signed_psbt(&unsigned, &some.to_string()).unwrap();
        assert_eq!((first.have, first.added), (0, true));
        let again = merge_signed_psbt(&first.psbt_b64, &some.to_string()).unwrap();
        assert_eq!((again.have, again.added), (0, false), "the same paste twice adds nothing");
        // The missing one arrives alone, then the other cosigner completes the transaction.
        let mut rest = sign(&unsigned, &a, all());
        rest.inputs[0].partial_sigs.clear();
        rest.inputs[1].partial_sigs.clear();
        let full = merge_signed_psbt(&first.psbt_b64, &rest.to_string()).unwrap();
        assert_eq!((full.have, full.added), (1, true));
        let done = merge_signed_psbt(&full.psbt_b64, &sign(&unsigned, &b, all()).to_string()).unwrap();
        assert!(done.added && done.final_tx_hex.is_some());
    }

    /// Every signature of a several-coin transaction is proven, not only its shape: a
    /// missing one, or one taken from another input, on the second or third input.
    #[test]
    fn a_signed_transaction_is_proven_on_every_input() {
        let [a, b, _] = cosigners();
        let (_w, unsigned) = funded_2of3_group_psbt(1_000);
        let mut done = sign(&sign(&unsigned, &a, all()).to_string(), &b, all());
        finalize_psbt(&mut done).unwrap();
        let good = done.extract_tx().unwrap();
        prove_signed_tx(&unsigned, &serialize_hex(&good)).unwrap();
        for bad_at in 0..3 {
            let mut swapped = good.clone();
            swapped.input[bad_at].witness = good.input[(bad_at + 1) % 3].witness.clone();
            let hex = serialize_hex(&swapped);
            verify_signed_blob(&unsigned, &hex).expect("shape and flag alone do not see it");
            let e = prove_signed_tx(&unsigned, &hex).unwrap_err().to_string();
            assert!(e.contains(&format!("input {bad_at}")) && e.contains("does not satisfy"), "{e}");

            let mut missing = good.clone();
            missing.input[bad_at].witness = Default::default();
            assert!(prove_signed_tx(&unsigned, &serialize_hex(&missing)).is_err(), "input {bad_at} unsigned");
        }
        let mut fewer = good.clone();
        fewer.input.pop();
        let e = prove_signed_tx(&unsigned, &serialize_hex(&fewer)).unwrap_err().to_string();
        assert!(e.contains("input count mismatch"), "{e}");
    }

    /// k = 1: a single-sig P2WPKH input signed by its device finalizes through the same
    /// call, so a caller can merge every transaction the same way.
    #[test]
    fn a_single_sig_input_finalizes_with_one_signature() {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[7u8; 32]).unwrap();
        let pk = PublicKey::new(sk.public_key(&secp));
        let spk = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap());
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: "1111111111111111111111111111111111111111111111111111111111111111".parse().unwrap(),
                    vout: 0,
                },
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(99_000),
                script_pubkey: ScriptBuf::from_hex("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            }],
        };
        let mut unsigned = Psbt::from_unsigned_tx(tx).unwrap();
        unsigned.inputs[0].witness_utxo = Some(TxOut { value: Amount::from_sat(100_000), script_pubkey: spk.clone() });
        let digest = SighashCache::new(&unsigned.unsigned_tx)
            .p2wpkh_signature_hash(0, &spk, Amount::from_sat(100_000), all())
            .unwrap();
        let mut signed = unsigned.clone();
        let signature = secp.sign_ecdsa(&Message::from_digest(digest.to_byte_array()), &sk);
        signed.inputs[0].partial_sigs.insert(pk, ecdsa::Signature { signature, sighash_type: all() });

        let out = merge_signed_psbt(&unsigned.to_string(), &signed.to_string()).unwrap();
        assert_eq!((out.have, out.need), (1, 1));
        let hex = out.final_tx_hex.expect("final");
        verify_signed_blob(&unsigned.to_string(), &hex).unwrap();

        // Another key's valid signature on this coin is refused by membership.
        let other = SecretKey::from_slice(&[8u8; 32]).unwrap();
        let mut foreign = unsigned.clone();
        let signature = secp.sign_ecdsa(&Message::from_digest(digest.to_byte_array()), &other);
        foreign.inputs[0]
            .partial_sigs
            .insert(PublicKey::new(other.public_key(&secp)), ecdsa::Signature { signature, sighash_type: all() });
        let e = err(&unsigned.to_string(), &foreign);
        assert!(e.contains("not one of this coin's keys"), "{e}");
    }
}
