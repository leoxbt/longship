//! Signed-transaction verification (Fix B): every signed tx — from the Trezor or pasted
//! (PSBT or raw hex) — must match the unsigned PSBT the planner produced before it is
//! recorded or broadcast.
//!
//! Threat: a faulty/malicious signer (device or human paste) returns a tx paying different
//! addresses, spending different inputs, or carrying a different locktime. Input/output
//! equality against the plan's PSBT blocks all of these. This is the same check Sparrow and
//! Electrum perform on device-returned transactions.
//!
//! Beyond content equality, every input's signature must commit to ALL outputs: an ECDSA
//! signature carrying SIGHASH_NONE/SINGLE/ANYONECANPAY (or a taproot one other than
//! DEFAULT/ALL) matches the planned contents yet lets anyone rewrite the outputs before
//! broadcast. Cryptographic validity is not checked here; the sighash *flag* is, because a
//! non-ALL flag is invisible to content comparison. For one coin, validity is left to the
//! network at broadcast; for several coins in one transaction the server also calls
//! [`crate::prove_signed_tx`], which proves every signature before anything is recorded.

use bdk_wallet::bitcoin::consensus::encode;
use bdk_wallet::bitcoin::psbt::Psbt;
use bdk_wallet::bitcoin::script::{Instruction, Script, ScriptBuf};
use bdk_wallet::bitcoin::Transaction;

use crate::{Error, Result};

/// Why a signed tx was rejected against the planned PSBT.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("input count mismatch: signed tx has {signed}, plan has {planned}")]
    InputCount { signed: usize, planned: usize },
    #[error("input {index} outpoint mismatch: signed tx spends {signed}, plan spends {planned}")]
    InputOutpoint { index: usize, signed: String, planned: String },
    #[error("input {index} sequence mismatch: signed {signed}, plan {planned}")]
    InputSequence { index: usize, signed: u32, planned: u32 },
    #[error("output count mismatch: signed tx has {signed}, plan has {planned}")]
    OutputCount { signed: usize, planned: usize },
    #[error("output {index} amount mismatch: signed tx pays {signed} sats, plan pays {planned} sats")]
    OutputValue { index: usize, signed: u64, planned: u64 },
    #[error("output {index} destination mismatch: signed tx pays {signed}, plan pays {planned}")]
    OutputScript { index: usize, signed: String, planned: String },
    #[error("locktime mismatch: signed {signed}, plan {planned}")]
    LockTime { signed: u32, planned: u32 },
    #[error("version mismatch: signed {signed}, plan {planned}")]
    Version { signed: i32, planned: i32 },
    #[error("input {index}: planned PSBT carries no witness_utxo/non_witness_utxo; cannot determine the spent script type for sighash verification")]
    InputScriptUnknown { index: usize },
    #[error("input {index}: unsupported spent script type ({script}); sighash cannot be verified")]
    UnsupportedScriptType { index: usize, script: String },
    #[error("input {index}: no acceptable signature: {reason}")]
    SignatureShape { index: usize, reason: String },
    #[error("input {index}: signature carries sighash 0x{sighash:02x}; only SIGHASH_ALL is accepted (other flags do not bind the outputs)")]
    SighashFlag { index: usize, sighash: u8 },
}

impl From<VerifyError> for Error {
    fn from(e: VerifyError) -> Self {
        Error::Verify(e.to_string())
    }
}

/// Verify a signed transaction matches the planned unsigned PSBT exactly: same inputs
/// (outpoints, sequences, order), same outputs (script_pubkey, value, order), same
/// locktime and version — and then that every input's signature commits to ALL outputs
/// (SIGHASH_ALL for ECDSA; DEFAULT or ALL for taproot keypath). Witness/scriptSig
/// content is otherwise not compared (that's the signature material the signer
/// legitimately added).
pub fn signed_tx_matches_psbt(psbt: &Psbt, tx: &Transaction) -> std::result::Result<(), VerifyError> {
    let unsigned = &psbt.unsigned_tx;

    if tx.input.len() != unsigned.input.len() {
        return Err(VerifyError::InputCount { signed: tx.input.len(), planned: unsigned.input.len() });
    }
    for (i, (sin, pin)) in tx.input.iter().zip(unsigned.input.iter()).enumerate() {
        if sin.previous_output != pin.previous_output {
            return Err(VerifyError::InputOutpoint {
                index: i,
                signed: sin.previous_output.to_string(),
                planned: pin.previous_output.to_string(),
            });
        }
        if sin.sequence != pin.sequence {
            return Err(VerifyError::InputSequence {
                index: i,
                signed: sin.sequence.0,
                planned: pin.sequence.0,
            });
        }
    }

    if tx.output.len() != unsigned.output.len() {
        return Err(VerifyError::OutputCount { signed: tx.output.len(), planned: unsigned.output.len() });
    }
    for (i, (sout, pout)) in tx.output.iter().zip(unsigned.output.iter()).enumerate() {
        if sout.value != pout.value {
            return Err(VerifyError::OutputValue {
                index: i,
                signed: sout.value.to_sat(),
                planned: pout.value.to_sat(),
            });
        }
        if sout.script_pubkey != pout.script_pubkey {
            return Err(VerifyError::OutputScript {
                index: i,
                signed: sout.script_pubkey.to_asm_string(),
                planned: pout.script_pubkey.to_asm_string(),
            });
        }
    }

    if tx.lock_time != unsigned.lock_time {
        return Err(VerifyError::LockTime { signed: tx.lock_time.to_consensus_u32(), planned: unsigned.lock_time.to_consensus_u32() });
    }
    if tx.version != unsigned.version {
        return Err(VerifyError::Version { signed: tx.version.0, planned: unsigned.version.0 });
    }

    for i in 0..tx.input.len() {
        verify_input_sighash(psbt, tx, i)?;
    }
    Ok(())
}

/// The script_pubkey the plan says input `i` spends, from the planned PSBT's own utxo data
/// (`witness_utxo`, else `non_witness_utxo`). The PSBT is ours (planner-built), so it is the
/// trusted source of what each input's script type is.
fn planned_spent_script(psbt: &Psbt, i: usize) -> Option<&Script> {
    let input = psbt.inputs.get(i)?;
    if let Some(wu) = &input.witness_utxo {
        return Some(&wu.script_pubkey);
    }
    let prev_tx = input.non_witness_utxo.as_ref()?;
    let vout = psbt.unsigned_tx.input.get(i)?.previous_output.vout as usize;
    Some(&prev_tx.output.get(vout)?.script_pubkey)
}

/// Enforce SIGHASH_ALL on input `i` of the signed tx, for the script types this tool
/// spends (p2wpkh, p2sh-wpkh, p2pkh, p2tr keypath, and the p2wsh `sortedmulti` of a
/// multisig source). This is a security gate: anything
/// ambiguous — unknown script type, unexpected witness/scriptSig shape, taproot annex —
/// is rejected, never given the benefit of the doubt.
pub(crate) fn verify_input_sighash(psbt: &Psbt, tx: &Transaction, i: usize) -> std::result::Result<(), VerifyError> {
    let spk = planned_spent_script(psbt, i).ok_or(VerifyError::InputScriptUnknown { index: i })?;
    let input = &tx.input[i];
    let witness: Vec<&[u8]> = input.witness.iter().collect();

    if spk.is_p2wpkh() {
        // witness = [sig, pubkey], empty scriptSig.
        if !input.script_sig.is_empty() {
            return Err(shape(i, "p2wpkh input has a non-empty scriptSig"));
        }
        let &[sig, pubkey] = witness.as_slice() else {
            return Err(shape(i, format!("p2wpkh witness has {} elements, expected [signature, pubkey]", witness.len())));
        };
        check_pubkey(i, pubkey)?;
        check_ecdsa_sighash(i, sig)
    } else if spk.is_p2sh() {
        // Only sh(wpkh(…)) exists in this tool: scriptSig = one push of the p2wpkh redeem
        // script, witness = [sig, pubkey]. Any other p2sh spend is out of scope → reject.
        let mut pushes = input.script_sig.instructions();
        let redeem = match (pushes.next(), pushes.next()) {
            (Some(Ok(Instruction::PushBytes(r))), None) => r.as_bytes(),
            _ => return Err(shape(i, "p2sh scriptSig is not a single redeem-script push")),
        };
        if !Script::from_bytes(redeem).is_p2wpkh() {
            return Err(shape(i, "p2sh redeem script is not p2wpkh (only sh-wpkh is produced by this tool)"));
        }
        let &[sig, pubkey] = witness.as_slice() else {
            return Err(shape(i, format!("sh-wpkh witness has {} elements, expected [signature, pubkey]", witness.len())));
        };
        check_pubkey(i, pubkey)?;
        check_ecdsa_sighash(i, sig)
    } else if spk.is_p2pkh() {
        // scriptSig = push(sig) push(pubkey), no witness.
        if !witness.is_empty() {
            return Err(shape(i, "p2pkh input has a witness"));
        }
        let mut pushes = input.script_sig.instructions();
        let (sig, pubkey) = match (pushes.next(), pushes.next(), pushes.next()) {
            (Some(Ok(Instruction::PushBytes(s))), Some(Ok(Instruction::PushBytes(p))), None) => {
                (s.as_bytes(), p.as_bytes())
            }
            _ => return Err(shape(i, "p2pkh scriptSig is not [signature push, pubkey push]")),
        };
        check_pubkey(i, pubkey)?;
        check_ecdsa_sighash(i, sig)
    } else if spk.is_p2tr() {
        // Keypath spend: witness = [sig] (64 bytes = SIGHASH_DEFAULT, 65 ending 0x01 = ALL).
        // An annex (BIP341: last element starting 0x50) or a script-path stack is nothing
        // this tool produces → reject.
        if !input.script_sig.is_empty() {
            return Err(shape(i, "p2tr input has a non-empty scriptSig"));
        }
        let &[sig] = witness.as_slice() else {
            if witness.last().is_some_and(|w| w.first() == Some(&0x50)) {
                return Err(shape(i, "p2tr witness carries an annex; this tool never produces one"));
            }
            return Err(shape(i, format!("p2tr witness has {} elements, expected a single keypath signature", witness.len())));
        };
        match sig.len() {
            64 => Ok(()), // implicit SIGHASH_DEFAULT (commits to all outputs)
            65 => match sig[64] {
                0x01 => Ok(()),
                flag => Err(VerifyError::SighashFlag { index: i, sighash: flag }),
            },
            n => Err(shape(i, format!("p2tr signature is {n} bytes, expected 64 or 65"))),
        }
    } else if spk.is_p2wsh() {
        // A multisig source (decision #20 / D118): witness = [empty (the CHECKMULTISIG
        // dummy), sig₁ … sigₖ, witness script], empty scriptSig. The script must be the
        // one the spent output commits to and a plain k-of-n CHECKMULTISIG — the only
        // P2WSH this tool spends — with exactly k signatures, each SIGHASH_ALL.
        if !input.script_sig.is_empty() {
            return Err(shape(i, "p2wsh input has a non-empty scriptSig"));
        }
        let Some((&script, rest)) = witness.split_last() else {
            return Err(shape(i, "p2wsh input has an empty witness"));
        };
        let script = Script::from_bytes(script);
        if ScriptBuf::new_p2wsh(&script.wscript_hash()).as_script() != spk {
            return Err(shape(i, "p2wsh witness script does not hash to the spent output"));
        }
        let Some((k, keys)) = parse_multisig_script(script) else {
            return Err(shape(i, "p2wsh witness script is not a k-of-n CHECKMULTISIG (the only P2WSH this tool spends)"));
        };
        let Some((dummy, sigs)) = rest.split_first() else {
            return Err(shape(i, "p2wsh witness has no CHECKMULTISIG dummy element"));
        };
        if !dummy.is_empty() {
            return Err(shape(i, "p2wsh CHECKMULTISIG dummy element is not empty"));
        }
        if sigs.len() != k {
            return Err(shape(i, format!("p2wsh witness has {} signatures for a {k}-of-{} script", sigs.len(), keys.len())));
        }
        for sig in sigs {
            check_ecdsa_sighash(i, sig)?;
        }
        Ok(())
    } else {
        Err(VerifyError::UnsupportedScriptType { index: i, script: spk.to_asm_string() })
    }
}

/// Read a `k`-of-`n` CHECKMULTISIG script — `OP_k <key₁> … <keyₙ> OP_n OP_CHECKMULTISIG`,
/// what `sortedmulti` compiles to — into `k` and its keys (33-byte compressed, in script
/// order). `None` for anything else, including a key count that disagrees with `OP_n`.
pub fn parse_multisig_script(script: &Script) -> Option<(usize, Vec<&[u8]>)> {
    use bdk_wallet::bitcoin::opcodes::all::{OP_CHECKMULTISIG, OP_PUSHNUM_1, OP_PUSHNUM_16};
    let small_int = |op: bdk_wallet::bitcoin::Opcode| -> Option<usize> {
        let b = op.to_u8();
        (OP_PUSHNUM_1.to_u8()..=OP_PUSHNUM_16.to_u8())
            .contains(&b)
            .then(|| usize::from(b - OP_PUSHNUM_1.to_u8()) + 1)
    };
    let mut ops = script.instructions();
    let k = match ops.next()? {
        Ok(Instruction::Op(op)) => small_int(op)?,
        _ => return None,
    };
    let mut keys = Vec::new();
    let n = loop {
        match ops.next()? {
            Ok(Instruction::PushBytes(b)) if b.len() == 33 => keys.push(b.as_bytes()),
            Ok(Instruction::Op(op)) => break small_int(op)?,
            _ => return None,
        }
    };
    match (ops.next()?, ops.next()) {
        (Ok(Instruction::Op(op)), None) if op == OP_CHECKMULTISIG => {}
        _ => return None,
    }
    (n == keys.len() && k <= n).then_some((k, keys))
}

fn shape(index: usize, reason: impl Into<String>) -> VerifyError {
    VerifyError::SignatureShape { index, reason: reason.into() }
}

/// A compressed (33-byte) or uncompressed (65-byte) secp pubkey, by length. (Key validity
/// is the network's problem; length is enough to rule out sig/pubkey confusion here.)
fn check_pubkey(i: usize, pubkey: &[u8]) -> std::result::Result<(), VerifyError> {
    match pubkey.len() {
        33 | 65 => Ok(()),
        n => Err(shape(i, format!("pubkey is {n} bytes, expected 33 or 65"))),
    }
}

/// A DER ECDSA signature with its sighash byte appended: `30 <len> <r,s…> <sighash>`.
/// Shape checks are deliberately structural (header byte + internal length), tolerant of
/// every real DER length; the sighash flag is always the LAST byte, and only 0x01
/// (SIGHASH_ALL) passes.
fn check_ecdsa_sighash(i: usize, sig: &[u8]) -> std::result::Result<(), VerifyError> {
    // Min: 30 06 [1-byte r][1-byte s] + flag = 9; max: 72-byte DER + flag = 73.
    if sig.len() < 9 || sig.len() > 73 {
        return Err(shape(i, format!("signature is {} bytes, outside DER bounds", sig.len())));
    }
    if sig[0] != 0x30 {
        return Err(shape(i, "signature does not start with a DER sequence (0x30)"));
    }
    if sig[1] as usize != sig.len() - 3 {
        return Err(shape(i, "DER length byte does not cover signature body + sighash byte"));
    }
    match sig[sig.len() - 1] {
        0x01 => Ok(()),
        flag => Err(VerifyError::SighashFlag { index: i, sighash: flag }),
    }
}

/// String-in convenience for the three choke points (Trezor sign, submit-signed,
/// submit-batch): parse the planned unsigned PSBT (base64) + the signed tx (raw hex),
/// then compare. Rejects with a precise reason on any mismatch.
pub fn verify_signed_blob(unsigned_psbt_b64: &str, signed_tx_hex: &str) -> Result<()> {
    let psbt: Psbt = unsigned_psbt_b64.trim().parse::<Psbt>()
        .map_err(|e| Error::Verify(format!("parse planned PSBT: {e}")))?;
    let tx: Transaction = encode::deserialize_hex(signed_tx_hex.trim())
        .map_err(|e| Error::Verify(format!("parse signed tx: {e}")))?;
    signed_tx_matches_psbt(&psbt, &tx).map_err(|e| Error::Verify(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::blockdata::transaction::{TxIn, TxOut, Version};
    use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
    use bdk_wallet::bitcoin::script::{PushBytesBuf, ScriptBuf};
    use bdk_wallet::bitcoin::witness::Witness;
    use bdk_wallet::bitcoin::{Amount, OutPoint, Txid};
    use std::str::FromStr;

    /// A DER-shaped ECDSA signature (structurally valid, not cryptographically) with the
    /// given sighash flag appended. 71 bytes total, a typical real length.
    fn der_sig(flag: u8) -> Vec<u8> {
        let mut sig = vec![0x30, 0x44, 0x02, 0x20];
        sig.extend_from_slice(&[0x11; 32]); // r
        sig.extend_from_slice(&[0x02, 0x20]);
        sig.extend_from_slice(&[0x22; 32]); // s
        sig.push(flag);
        sig
    }

    fn pubkey33() -> Vec<u8> {
        let mut pk = vec![0x02];
        pk.extend_from_slice(&[0x33; 32]);
        pk
    }

    fn p2wpkh_spk() -> ScriptBuf {
        ScriptBuf::from_hex("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap()
    }

    fn fixture() -> (Psbt, Transaction) {
        let prev = Txid::from_str(
            "0000000000000000000000000000000000000000000000000000000000000001",
        ).unwrap();
        let script = ScriptBuf::from_hex("512103ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff51ae").unwrap();
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint { txid: prev, vout: 0 },
                    script_sig: ScriptBuf::new(),
                    sequence: bdk_wallet::bitcoin::Sequence::MAX,
                    witness: Witness::new(),
                },
                TxIn {
                    previous_output: OutPoint { txid: prev, vout: 1 },
                    script_sig: ScriptBuf::new(),
                    sequence: bdk_wallet::bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                },
            ],
            output: vec![
                TxOut { value: Amount::from_sat(90_000), script_pubkey: script.clone() },
                TxOut { value: Amount::from_sat(10_000), script_pubkey: script.clone() },
            ],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx.clone()).unwrap();
        for input in psbt.inputs.iter_mut() {
            input.witness_utxo = Some(TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: p2wpkh_spk(),
            });
        }
        (psbt, tx)
    }

    /// "Sign" every (p2wpkh) input with a SIGHASH_ALL-shaped [sig, pubkey] witness.
    fn signed_variant(tx: &Transaction) -> String {
        let mut s = tx.clone();
        let w = Witness::from(vec![der_sig(0x01), pubkey33()]);
        for i in s.input.iter_mut() {
            i.witness = w.clone();
        }
        serialize_hex(&s)
    }

    /// A 1-in/1-out planned PSBT whose input spends `spent_spk`, plus its content-matching
    /// signed tx carrying `script_sig`/`witness` — the harness for per-script-type sighash
    /// tests.
    fn single_input_pair(spent_spk: ScriptBuf, script_sig: ScriptBuf, witness: Witness) -> (Psbt, Transaction) {
        let prev = Txid::from_str(
            "0000000000000000000000000000000000000000000000000000000000000002",
        ).unwrap();
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: prev, vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: bdk_wallet::bitcoin::Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut { value: Amount::from_sat(40_000), script_pubkey: p2wpkh_spk() }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx.clone()).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: spent_spk,
        });
        let mut signed = tx;
        signed.input[0].script_sig = script_sig;
        signed.input[0].witness = witness;
        (psbt, signed)
    }

    fn push(bytes: &[u8]) -> PushBytesBuf {
        PushBytesBuf::try_from(bytes.to_vec()).unwrap()
    }

    #[test]
    fn exact_match_with_sighash_all_passes() {
        let (psbt, tx) = fixture();
        signed_tx_matches_psbt(&psbt, &encode::deserialize_hex(&signed_variant(&tx)).unwrap()).unwrap();
        // The blob helper round-trips the same.
        let psbt_b64 = psbt.to_string();
        verify_signed_blob(&psbt_b64, &signed_variant(&tx)).unwrap();
    }

    #[test]
    fn unsigned_content_match_is_rejected() {
        // Content equality alone no longer passes: an input with no signature material is
        // rejected (empty witness).
        let (psbt, tx) = fixture();
        let err = signed_tx_matches_psbt(&psbt, &tx).unwrap_err();
        assert!(matches!(err, VerifyError::SignatureShape { index: 0, .. }), "{err}");
    }

    #[test]
    fn p2wpkh_rejects_non_all_sighash_flags() {
        for flag in [0x02u8, 0x03, 0x81] {
            let (psbt, tx) = single_input_pair(
                p2wpkh_spk(),
                ScriptBuf::new(),
                Witness::from(vec![der_sig(flag), pubkey33()]),
            );
            let err = signed_tx_matches_psbt(&psbt, &tx).unwrap_err();
            assert!(
                matches!(err, VerifyError::SighashFlag { index: 0, sighash } if sighash == flag),
                "flag 0x{flag:02x}: {err}"
            );
        }
    }

    #[test]
    fn p2wpkh_rejects_missing_or_malformed_signature() {
        // Empty witness.
        let (psbt, tx) = single_input_pair(p2wpkh_spk(), ScriptBuf::new(), Witness::new());
        assert!(matches!(
            signed_tx_matches_psbt(&psbt, &tx).unwrap_err(),
            VerifyError::SignatureShape { index: 0, .. }
        ));
        // Witness present but not DER-shaped (the old fixture's 32-byte filler).
        let (psbt, tx) = single_input_pair(
            p2wpkh_spk(),
            ScriptBuf::new(),
            Witness::from(vec![vec![0x02u8; 32], pubkey33()]),
        );
        assert!(matches!(
            signed_tx_matches_psbt(&psbt, &tx).unwrap_err(),
            VerifyError::SignatureShape { index: 0, .. }
        ));
        // Single-element witness (sig without pubkey).
        let (psbt, tx) = single_input_pair(
            p2wpkh_spk(),
            ScriptBuf::new(),
            Witness::from(vec![der_sig(0x01)]),
        );
        assert!(matches!(
            signed_tx_matches_psbt(&psbt, &tx).unwrap_err(),
            VerifyError::SignatureShape { index: 0, .. }
        ));
    }

    #[test]
    fn sh_wpkh_accepts_all_and_rejects_none() {
        let redeem = p2wpkh_spk();
        let spk = ScriptBuf::new_p2sh(&redeem.script_hash());
        let script_sig = ScriptBuf::builder().push_slice(push(redeem.as_bytes())).into_script();
        let (psbt, tx) = single_input_pair(
            spk.clone(),
            script_sig.clone(),
            Witness::from(vec![der_sig(0x01), pubkey33()]),
        );
        signed_tx_matches_psbt(&psbt, &tx).unwrap();

        let (psbt, tx) = single_input_pair(
            spk.clone(),
            script_sig,
            Witness::from(vec![der_sig(0x02), pubkey33()]),
        );
        assert!(matches!(
            signed_tx_matches_psbt(&psbt, &tx).unwrap_err(),
            VerifyError::SighashFlag { index: 0, sighash: 0x02 }
        ));

        // A p2sh scriptSig whose redeem is not p2wpkh is out of scope → rejected.
        let bogus_redeem = ScriptBuf::from_hex("51").unwrap(); // OP_TRUE
        let script_sig = ScriptBuf::builder().push_slice(push(bogus_redeem.as_bytes())).into_script();
        let (psbt, tx) = single_input_pair(spk, script_sig, Witness::from(vec![der_sig(0x01), pubkey33()]));
        assert!(matches!(
            signed_tx_matches_psbt(&psbt, &tx).unwrap_err(),
            VerifyError::SignatureShape { index: 0, .. }
        ));
    }

    #[test]
    fn p2pkh_accepts_all_and_rejects_none() {
        let spk = ScriptBuf::from_hex("76a914bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb88ac").unwrap();
        let sig_all = ScriptBuf::builder()
            .push_slice(push(&der_sig(0x01)))
            .push_slice(push(&pubkey33()))
            .into_script();
        let (psbt, tx) = single_input_pair(spk.clone(), sig_all, Witness::new());
        signed_tx_matches_psbt(&psbt, &tx).unwrap();

        let sig_none = ScriptBuf::builder()
            .push_slice(push(&der_sig(0x02)))
            .push_slice(push(&pubkey33()))
            .into_script();
        let (psbt, tx) = single_input_pair(spk, sig_none, Witness::new());
        assert!(matches!(
            signed_tx_matches_psbt(&psbt, &tx).unwrap_err(),
            VerifyError::SighashFlag { index: 0, sighash: 0x02 }
        ));
    }

    #[test]
    fn p2tr_keypath_accepts_default_and_explicit_all() {
        let spk = ScriptBuf::from_hex(
            "5120cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        ).unwrap();
        // 64 bytes: implicit SIGHASH_DEFAULT.
        let (psbt, tx) = single_input_pair(spk.clone(), ScriptBuf::new(), Witness::from(vec![vec![0xabu8; 64]]));
        signed_tx_matches_psbt(&psbt, &tx).unwrap();
        // 65 bytes ending 0x01: explicit SIGHASH_ALL.
        let mut sig = vec![0xabu8; 64];
        sig.push(0x01);
        let (psbt, tx) = single_input_pair(spk, ScriptBuf::new(), Witness::from(vec![sig]));
        signed_tx_matches_psbt(&psbt, &tx).unwrap();
    }

    #[test]
    fn p2tr_rejects_bad_flag_annex_and_bad_length() {
        let spk = ScriptBuf::from_hex(
            "5120cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        ).unwrap();
        // 65 bytes ending 0x02 (SIGHASH_NONE).
        let mut sig = vec![0xabu8; 64];
        sig.push(0x02);
        let (psbt, tx) = single_input_pair(spk.clone(), ScriptBuf::new(), Witness::from(vec![sig]));
        assert!(matches!(
            signed_tx_matches_psbt(&psbt, &tx).unwrap_err(),
            VerifyError::SighashFlag { index: 0, sighash: 0x02 }
        ));
        // Annex present → rejected outright.
        let (psbt, tx) = single_input_pair(
            spk.clone(),
            ScriptBuf::new(),
            Witness::from(vec![vec![0xabu8; 64], vec![0x50, 0x00]]),
        );
        let err = signed_tx_matches_psbt(&psbt, &tx).unwrap_err();
        assert!(err.to_string().contains("annex"), "{err}");
        // 63-byte signature.
        let (psbt, tx) = single_input_pair(spk, ScriptBuf::new(), Witness::from(vec![vec![0xabu8; 63]]));
        assert!(matches!(
            signed_tx_matches_psbt(&psbt, &tx).unwrap_err(),
            VerifyError::SignatureShape { index: 0, .. }
        ));
    }

    #[test]
    fn missing_utxo_info_and_unknown_script_type_are_rejected() {
        // No witness_utxo/non_witness_utxo in the planned PSBT → script type unknowable.
        let (mut psbt, tx) = single_input_pair(
            p2wpkh_spk(),
            ScriptBuf::new(),
            Witness::from(vec![der_sig(0x01), pubkey33()]),
        );
        psbt.inputs[0].witness_utxo = None;
        assert!(matches!(
            signed_tx_matches_psbt(&psbt, &tx).unwrap_err(),
            VerifyError::InputScriptUnknown { index: 0 }
        ));
        // A spent script outside the four supported types (bare OP_RETURN here).
        let (psbt, tx) = single_input_pair(
            ScriptBuf::from_hex("6a04deadbeef").unwrap(),
            ScriptBuf::new(),
            Witness::from(vec![der_sig(0x01), pubkey33()]),
        );
        assert!(matches!(
            signed_tx_matches_psbt(&psbt, &tx).unwrap_err(),
            VerifyError::UnsupportedScriptType { index: 0, .. }
        ));
    }

    #[test]
    fn non_witness_utxo_fallback_determines_script_type() {
        // Planned PSBT with non_witness_utxo only (legacy shape): the spent script comes
        // from the embedded previous tx at the input's vout.
        let (mut psbt, tx) = single_input_pair(
            p2wpkh_spk(),
            ScriptBuf::new(),
            Witness::from(vec![der_sig(0x01), pubkey33()]),
        );
        psbt.inputs[0].witness_utxo = None;
        psbt.inputs[0].non_witness_utxo = Some(Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut { value: Amount::from_sat(50_000), script_pubkey: p2wpkh_spk() }],
        });
        signed_tx_matches_psbt(&psbt, &tx).unwrap();
    }

    #[test]
    fn mutated_output_value_is_rejected() {
        let (psbt, mut tx) = fixture();
        tx.output[0].value = bdk_wallet::bitcoin::Amount::from_sat(89_999);
        let err = signed_tx_matches_psbt(&psbt, &tx).unwrap_err();
        assert!(err.to_string().contains("output 0 amount"), "{err}");
    }

    #[test]
    fn swapped_output_script_is_rejected() {
        let (psbt, mut tx) = fixture();
        let other = ScriptBuf::from_hex("0014ffffffffffffffffffffffffffffffffffffffff").unwrap();
        tx.output[1].script_pubkey = other;
        let err = signed_tx_matches_psbt(&psbt, &tx).unwrap_err();
        assert!(err.to_string().contains("output 1 destination"), "{err}");
    }

    #[test]
    fn dropped_input_is_rejected() {
        let (psbt, mut tx) = fixture();
        tx.input.pop();
        let err = signed_tx_matches_psbt(&psbt, &tx).unwrap_err();
        assert!(err.to_string().contains("input count"), "{err}");
    }

    #[test]
    fn foreign_input_outpoint_is_rejected() {
        let (psbt, mut tx) = fixture();
        let other = Txid::from_str(
            "9999999999999999999999999999999999999999999999999999999999999999",
        ).unwrap();
        tx.input[0].previous_output = OutPoint { txid: other, vout: 5 };
        let err = signed_tx_matches_psbt(&psbt, &tx).unwrap_err();
        assert!(err.to_string().contains("input 0 outpoint"), "{err}");
    }

    #[test]
    fn changed_locktime_is_rejected() {
        let (psbt, mut tx) = fixture();
        tx.lock_time = LockTime::from_consensus(7);
        let err = signed_tx_matches_psbt(&psbt, &tx).unwrap_err();
        assert!(err.to_string().contains("locktime"), "{err}");
    }

    #[test]
    fn reordered_outputs_are_rejected() {
        let (psbt, mut tx) = fixture();
        tx.output.reverse();
        let err = signed_tx_matches_psbt(&psbt, &tx).unwrap_err();
        assert!(!err.to_string().is_empty());
    }

    // ---- p2wsh sortedmulti, a multisig source (decision #20 / D118) ----

    /// The planned 2-of-3 PSBT and its real signed transaction (two cosigners' signatures
    /// over the real sighash, finalized by miniscript).
    fn p2wsh_signed() -> (Psbt, Transaction) {
        use crate::merge::fixtures::{cosigners, funded_2of3_psbt, sign};
        use bdk_wallet::bitcoin::sighash::EcdsaSighashType;
        let [a, b, _] = cosigners();
        let (_w, unsigned) = funded_2of3_psbt(1_000);
        let mut signed = sign(&sign(&unsigned, &a, EcdsaSighashType::All).to_string(), &b, EcdsaSighashType::All);
        crate::finalize_psbt(&mut signed).unwrap();
        (unsigned.parse().unwrap(), signed.extract_tx().unwrap())
    }

    fn with_witness(tx: &Transaction, items: Vec<Vec<u8>>) -> Transaction {
        let mut t = tx.clone();
        t.input[0].witness = Witness::from(items);
        t
    }

    #[test]
    fn p2wsh_multisig_accepts_all_and_rejects_other_flags() {
        let (psbt, tx) = p2wsh_signed();
        signed_tx_matches_psbt(&psbt, &tx).unwrap();
        let items: Vec<Vec<u8>> = tx.input[0].witness.to_vec();
        assert_eq!(items.len(), 4);
        for flag in [0x02u8, 0x03, 0x81] {
            let mut bad = items.clone();
            *bad[2].last_mut().unwrap() = flag;
            let err = signed_tx_matches_psbt(&psbt, &with_witness(&tx, bad)).unwrap_err();
            assert!(matches!(err, VerifyError::SighashFlag { index: 0, sighash } if sighash == flag), "{err}");
        }
    }

    #[test]
    fn p2wsh_multisig_rejects_a_malformed_witness() {
        let (psbt, tx) = p2wsh_signed();
        let items: Vec<Vec<u8>> = tx.input[0].witness.to_vec();
        let check = |w: Vec<Vec<u8>>, needle: &str| {
            let err = signed_tx_matches_psbt(&psbt, &with_witness(&tx, w)).unwrap_err().to_string();
            assert!(err.contains(needle), "{needle}: {err}");
        };
        // One signature short of k.
        check(vec![items[0].clone(), items[1].clone(), items[3].clone()], "1 signatures for a 2-of-3");
        // A non-empty CHECKMULTISIG dummy.
        check(vec![vec![1], items[1].clone(), items[2].clone(), items[3].clone()], "dummy");
        // A witness script that is not the one the output commits to.
        let mut other_script = items[3].clone();
        other_script[0] = 0x51; // OP_1: a 1-of-3 — another script, another hash
        check(vec![items[0].clone(), items[1].clone(), items[2].clone(), other_script], "does not hash");
        check(vec![], "empty witness");
        // A scriptSig on a native segwit spend.
        let mut t = tx.clone();
        t.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
        let err = signed_tx_matches_psbt(&psbt, &t).unwrap_err().to_string();
        assert!(err.contains("non-empty scriptSig"), "{err}");
    }

    #[test]
    fn multisig_script_parser_reads_k_and_keys_and_nothing_else() {
        let (psbt, _) = p2wsh_signed();
        let ws = psbt.inputs[0].witness_script.clone().unwrap();
        let (k, keys) = parse_multisig_script(&ws).unwrap();
        assert_eq!((k, keys.len()), (2, 3));
        // Keys appear sorted (sortedmulti).
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
        assert!(parse_multisig_script(&p2wpkh_spk()).is_none());
        // OP_n that disagrees with the key count.
        let mut bytes = ws.to_bytes();
        let n_at = bytes.len() - 2;
        bytes[n_at] = 0x52;
        assert!(parse_multisig_script(Script::from_bytes(&bytes)).is_none());
        // Trailing opcode after CHECKMULTISIG.
        let mut bytes = ws.to_bytes();
        bytes.push(0x51);
        assert!(parse_multisig_script(Script::from_bytes(&bytes)).is_none());
    }

}
