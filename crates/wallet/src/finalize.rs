//! Finalization of a signed-but-not-finalized PSBT (D59).
//!
//! A hardware wallet driven from the browser (bhwi's Trezor interpreter, served at `/hw/`)
//! hands the PSBT back with each input's signature in `partial_sigs` (`tap_key_sig` for
//! taproot) and no `final_script_witness` / `final_script_sig` — the signer's job ends at
//! the signature; assembling the witness is the coordinator's. Sparrow and Electrum export
//! already-finalized PSBTs, so the paste paths never needed this.
//!
//! miniscript's finalizer does the assembly for every script type this tool imports (pkh,
//! sh-wpkh, wpkh, tr) and, while doing so, **verifies each signature against the spent
//! script with the interpreter** — a PSBT that finalizes here carries signatures that are
//! cryptographically valid for exactly the inputs it spends. Content equality against the
//! plan (Fix B) and the sighash-flag check stay downstream in [`crate::verify_signed_blob`].

use bdk_wallet::bitcoin::psbt::Psbt;
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::miniscript::psbt::PsbtExt;

use crate::{Error, Result};

/// Does any input carry a signature without being finalized? True for what a device
/// returning raw signatures hands back; false for an unsigned PSBT and for a finalized one.
pub fn has_unfinalized_signatures(psbt: &Psbt) -> bool {
    psbt.inputs.iter().any(|input| {
        let finalized = input.final_script_witness.as_ref().is_some_and(|w| !w.is_empty())
            || input.final_script_sig.as_ref().is_some_and(|s| !s.is_empty());
        !finalized && (!input.partial_sigs.is_empty() || input.tap_key_sig.is_some())
    })
}

/// Assemble the final witness / scriptSig of every input from its signatures, verifying
/// each signature against the spent script on the way. Fails — leaving the PSBT untouched
/// in the sense that nothing is recorded by the caller — if any input lacks the data or its
/// signature does not verify; the message names the failing inputs.
pub fn finalize_psbt(psbt: &mut Psbt) -> Result<()> {
    let secp = Secp256k1::verification_only();
    psbt.finalize_mut(&secp).map_err(|errors| {
        Error::Verify(format!(
            "cannot finalize the signed PSBT: {}",
            errors.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ")
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::blockdata::transaction::{TxIn, TxOut, Version};
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::secp256k1::{Message, SecretKey};
    use bdk_wallet::bitcoin::sighash::{EcdsaSighashType, SighashCache};
    use bdk_wallet::bitcoin::{Amount, OutPoint, PublicKey, ScriptBuf, Transaction};

    const SPENT_SATS: u64 = 100_000;

    /// A 1-in/1-out p2wpkh PSBT signed by a test key, in the shape a device returning raw
    /// signatures produces: `partial_sigs` filled, nothing finalized.
    fn device_signed_wpkh_psbt() -> Psbt {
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
                value: Amount::from_sat(SPENT_SATS - 1_000),
                script_pubkey: ScriptBuf::from_hex("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut { value: Amount::from_sat(SPENT_SATS), script_pubkey: spk.clone() });
        let sighash = SighashCache::new(&psbt.unsigned_tx)
            .p2wpkh_signature_hash(0, &spk, Amount::from_sat(SPENT_SATS), EcdsaSighashType::All)
            .unwrap();
        let signature = secp.sign_ecdsa(&Message::from_digest(sighash.to_byte_array()), &sk);
        psbt.inputs[0].partial_sigs.insert(
            pk,
            bdk_wallet::bitcoin::ecdsa::Signature { signature, sighash_type: EcdsaSighashType::All },
        );
        psbt
    }

    #[test]
    fn device_partial_sig_finalizes_into_a_broadcastable_witness() {
        let mut psbt = device_signed_wpkh_psbt();
        assert!(has_unfinalized_signatures(&psbt));
        finalize_psbt(&mut psbt).unwrap();
        assert!(!has_unfinalized_signatures(&psbt));
        let witness = psbt.inputs[0].final_script_witness.as_ref().expect("final witness");
        assert_eq!(witness.len(), 2, "[sig, pubkey]");
        assert_eq!(witness.last().unwrap().len(), 33, "compressed pubkey");
        let tx = psbt.extract_tx().unwrap();
        assert_eq!(tx.input[0].witness.len(), 2);
    }

    #[test]
    fn a_signature_over_different_outputs_does_not_finalize() {
        // The signature commits to the outputs; rewriting one after signing must fail the
        // interpreter check inside finalization, not produce a witness that dies at broadcast.
        let mut psbt = device_signed_wpkh_psbt();
        psbt.unsigned_tx.output[0].value = Amount::from_sat(SPENT_SATS - 2_000);
        let err = finalize_psbt(&mut psbt).unwrap_err();
        assert!(err.to_string().contains("cannot finalize"), "{err}");
        assert!(psbt.inputs[0].final_script_witness.is_none());
    }

    #[test]
    fn an_unsigned_psbt_is_neither_unfinalized_nor_finalizable() {
        let mut psbt = device_signed_wpkh_psbt();
        psbt.inputs[0].partial_sigs.clear();
        assert!(!has_unfinalized_signatures(&psbt));
        assert!(finalize_psbt(&mut psbt).is_err());
    }
}
