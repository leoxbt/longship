//! Bridge: turn a device signing operation into a broadcast-ready signed transaction.
//!
//! The engine (M5) drives signing through a small contract: given an unsigned PSBT, produce a
//! signed transaction. This module adapts [`TrezorService`] to that contract.
//!
//! Strategy (conservative): **prefer the device's own serialized signed transaction** — the
//! device finalizes correctly for every script type, whereas hand-assembling witnesses from raw
//! signatures is exactly the delicate, easy-to-get-wrong code we want to avoid (trezor-client's
//! own author left `apply_signature` as a TODO). We only fall back to applying raw signatures
//! if the device didn't stream a serialized tx.

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::psbt::Psbt;
use bitcoin::{Network, Transaction};

use crate::error::{Error, Result};
use crate::fallback::parse_psbt_base64;
use crate::service::{InteractionHandler, TrezorService};

/// The outcome of signing a PSBT on the device.
pub struct TrezorSignedTx {
    /// The signed transaction's txid.
    pub txid: String,
    /// The raw signed transaction, hex-encoded, ready to broadcast.
    pub raw_hex: String,
}

/// Sign an unsigned PSBT (base64) on the device and return the finalized signed transaction.
///
/// Parses the PSBT, drives the device `SignTx` loop, and returns the device's serialized
/// signed transaction. Interaction (PIN/passphrase) is resolved via `handler`.
pub fn sign_psbt_to_tx(
    service: &TrezorService,
    psbt_base64: &str,
    network: Network,
    handler: &mut dyn InteractionHandler,
) -> Result<TrezorSignedTx> {
    let psbt: Psbt = parse_psbt_base64(psbt_base64)?;
    let outcome = service.sign_psbt(&psbt, network, handler)?;

    // Prefer the device's serialized signed tx.
    if let Some(raw) = outcome.serialized_tx {
        let tx: Transaction = bitcoin::consensus::encode::deserialize(&raw)
            .map_err(|e| Error::Psbt(format!("deserialize device-signed tx: {e}")))?;
        return Ok(TrezorSignedTx {
            txid: tx.compute_txid().to_string(),
            raw_hex: serialize_hex(&tx),
        });
    }

    // Fallback: the device returned raw signatures but no serialized tx. Assembling witnesses
    // by hand is the delicate path we deliberately avoid; surface a clear, actionable error
    // pointing at the export-PSBT fallback instead of risking a malformed transaction.
    Err(Error::Unsupported(
        "device returned signatures but no serialized signed tx; use the export-PSBT \
         fallback (sign in Trezor Suite, import the signed PSBT) for this transaction"
            .into(),
    ))
}
