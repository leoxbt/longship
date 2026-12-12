//! Export/Import PSBT fallback (spec §4.4): if direct USB signing hits device/firmware
//! friction, the migration is never blocked — export the PSBT, sign externally (Trezor
//! Suite), and import the signed PSBT back for validation + broadcast.

use std::path::Path;

use bitcoin::psbt::Psbt;

use crate::error::{Error, Result};

/// Export a PSBT to a file (base64, the standard interchange encoding).
/// Write a PSBT to `path` as base64 (the interchange encoding Trezor Suite uses).
///
/// **WARNING — plaintext linkage:** an unsigned PSBT contains exactly the old→new
/// relationship this tool exists to hide. Callers MUST write exports under a
/// `psbt-exports/` directory next to the vault — `secure-erase` wipes that directory by
/// convention, so nothing sensitive outlives the vault.
pub fn export_psbt(psbt: &Psbt, path: &Path) -> Result<()> {
    std::fs::write(path, psbt.to_string())
        .map_err(|e| Error::Psbt(format!("write {}: {e}", path.display())))?;
    Ok(())
}

/// Import a PSBT from a base64 file (as produced by Trezor Suite after signing).
pub fn import_psbt(path: &Path) -> Result<Psbt> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| Error::Psbt(format!("read {}: {e}", path.display())))?;
    parse_psbt_base64(contents.trim())
}

/// Parse a base64 PSBT string.
pub fn parse_psbt_base64(s: &str) -> Result<Psbt> {
    s.parse::<Psbt>()
        .map_err(|e| Error::Psbt(format!("parse base64 PSBT: {e}")))
}

/// Validate that an imported (externally-signed) PSBT is fully signed. What "fully" means
/// depends on each input's script type (read from the PSBT's own utxo data):
/// p2wpkh/p2tr need a final witness, p2pkh a final scriptSig, and sh-wpkh needs BOTH (the
/// redeem-script push AND the witness) — accepting either alone passes a half-finalized
/// input that fails at broadcast. Unknown script type falls back to either-is-enough; the
/// plan-verification gate still checks signatures downstream.
pub fn is_fully_signed(psbt: &Psbt) -> bool {
    if psbt.inputs.is_empty() {
        return false;
    }
    psbt.inputs.iter().enumerate().all(|(i, input)| {
        let has_witness = input.final_script_witness.as_ref().is_some_and(|w| !w.is_empty());
        let has_script_sig = input.final_script_sig.as_ref().is_some_and(|s| !s.is_empty());
        match spent_script_pubkey(psbt, i) {
            Some(spk) if spk.is_p2sh() => has_witness && has_script_sig,
            Some(spk) if spk.is_p2wpkh() || spk.is_p2wsh() || spk.is_p2tr() => has_witness,
            Some(spk) if spk.is_p2pkh() => has_script_sig,
            _ => has_witness || has_script_sig,
        }
    })
}

/// The script_pubkey input `i` spends, from the PSBT's `witness_utxo`/`non_witness_utxo`.
fn spent_script_pubkey(psbt: &Psbt, i: usize) -> Option<&bitcoin::Script> {
    let input = psbt.inputs.get(i)?;
    if let Some(wu) = &input.witness_utxo {
        return Some(&wu.script_pubkey);
    }
    let prev_tx = input.non_witness_utxo.as_ref()?;
    let vout = psbt.unsigned_tx.input.get(i)?.previous_output.vout as usize;
    Some(&prev_tx.output.get(vout)?.script_pubkey)
}
