//! Per-transaction amounts derived from a PSBT blob (D56).
//!
//! The `utxos` rows a plan claimed are deleted once the spending tx is confirmed
//! (`prune_confirmed_inputs`, audit §7 note 18), so nothing that *displays* a transaction's
//! input total or fee may depend on them. The unsigned PSBT the wallet builds carries every
//! input's value (`witness_utxo` for segwit, `non_witness_utxo` for legacy) and every output,
//! which is exactly what the signing device shows the user. This module is the ONE place
//! those numbers are read from a blob: the engine persists them on `planned_txs` when the
//! PSBT is recorded, the v12 migration backfills older rows from their blobs, and the API
//! readers fall back to it for rows that predate both.

use bitcoin::psbt::Psbt;
use rusqlite::Connection;

/// One PSBT input's amount, in PSBT order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtInputAmount {
    /// `"<txid>:<vout>"` — the same key the `utxos` table and the planned spec use.
    pub outpoint: String,
    pub amount_sats: u64,
    /// The spent output's scriptPubKey (raw bytes) — lets a reader derive the address once
    /// the `utxos` row is gone.
    pub script_pubkey: Vec<u8>,
}

/// Amounts of a PSBT: inputs, outputs, and the fee they imply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtAmounts {
    /// Sum of every input's value.
    pub input_sats: u64,
    /// Sum of every output's value.
    pub output_sats: u64,
    /// `input_sats − output_sats`.
    pub fee_sats: u64,
    pub inputs: Vec<PsbtInputAmount>,
}

/// Parse a base64 PSBT and read its amounts. `None` when the blob is not a PSBT, any input
/// carries no spendable-output data (no `witness_utxo`, and no `non_witness_utxo` whose txid
/// matches the outpoint), or the outputs exceed the inputs — a reader must then say
/// "unknown", never 0.
pub fn psbt_amounts(psbt_base64: &str) -> Option<PsbtAmounts> {
    let psbt: Psbt = psbt_base64.trim().parse().ok()?;
    let mut inputs = Vec::with_capacity(psbt.inputs.len());
    let mut input_sats = 0u64;
    for (i, txin) in psbt.unsigned_tx.input.iter().enumerate() {
        let pin = psbt.inputs.get(i)?;
        let prev = txin.previous_output;
        let spent = match (&pin.witness_utxo, &pin.non_witness_utxo) {
            (Some(wu), _) => wu.clone(),
            (None, Some(prev_tx)) if prev_tx.compute_txid() == prev.txid => {
                prev_tx.output.get(prev.vout as usize)?.clone()
            }
            _ => return None,
        };
        input_sats = input_sats.checked_add(spent.value.to_sat())?;
        inputs.push(PsbtInputAmount {
            outpoint: format!("{}:{}", prev.txid, prev.vout),
            amount_sats: spent.value.to_sat(),
            script_pubkey: spent.script_pubkey.to_bytes(),
        });
    }
    let mut output_sats = 0u64;
    for out in &psbt.unsigned_tx.output {
        output_sats = output_sats.checked_add(out.value.to_sat())?;
    }
    let fee_sats = input_sats.checked_sub(output_sats)?;
    Some(PsbtAmounts { input_sats, output_sats, fee_sats, inputs })
}

/// The amounts of a planned tx's newest parseable PSBT blob (newest `psbts` row first —
/// a signed row usually holds raw tx hex, which carries no input values, so the search
/// continues to the unsigned PSBT beneath it). `None` when no blob yields amounts.
pub(crate) fn latest_psbt_amounts(conn: &Connection, planned_tx_id: i64) -> Option<PsbtAmounts> {
    let mut stmt = conn
        .prepare("SELECT psbt_base64 FROM psbts WHERE planned_tx_id = ?1 ORDER BY id DESC")
        .ok()?;
    let blobs: Vec<String> = stmt
        .query_map([planned_tx_id], |r| r.get::<_, String>(0))
        .ok()?
        .filter_map(|b| b.ok())
        .collect();
    blobs.iter().find_map(|b| psbt_amounts(b))
}

/// v12 backfill: every `planned_txs` row without persisted amounts takes them from its
/// newest parseable PSBT blob. Rows with no such blob (never built, or built by a version
/// whose blob is unreadable) stay NULL — "unknown" is the honest answer, and the readers
/// fall back to the `utxos` rows for those while they exist.
pub(crate) fn backfill_v12(conn: &Connection) -> std::result::Result<(), String> {
    let ids: Vec<i64> = conn
        .prepare(
            "SELECT id FROM planned_txs
              WHERE input_sats IS NULL
                AND id IN (SELECT planned_tx_id FROM psbts)
              ORDER BY id",
        )
        .and_then(|mut s| s.query_map([], |r| r.get(0)).map(|rows| rows.filter_map(|r| r.ok()).collect()))
        .map_err(|e| format!("v12 backfill scan: {e}"))?;
    let (mut filled, mut unresolved) = (0usize, 0usize);
    for id in ids {
        match latest_psbt_amounts(conn, id) {
            Some(a) => {
                conn.execute(
                    "UPDATE planned_txs SET input_sats = ?2, fee_sats = ?3 WHERE id = ?1 AND input_sats IS NULL",
                    rusqlite::params![id, a.input_sats as i64, a.fee_sats as i64],
                )
                .map_err(|e| format!("v12 backfill tx {id}: {e}"))?;
                filled += 1;
            }
            None => unresolved += 1,
        }
    }
    tracing::info!(filled, unresolved, "v12: per-tx amounts backfilled from PSBT blobs");
    Ok(())
}

#[cfg(test)]
pub(crate) mod testutil {
    //! A hand-built p2wpkh PSBT for the amount tests (no wallet, no chain).
    use bitcoin::hashes::Hash;
    use bitcoin::psbt::Psbt;
    use bitcoin::{absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};

    /// Build an unsigned PSBT spending `inputs` (`(txid-tag, vout, value)`) to `outputs`
    /// (`(value)`; a fixed dummy p2wpkh script). `witness` = attach `witness_utxo`;
    /// `non_witness` = attach a matching `non_witness_utxo` instead (legacy shape);
    /// neither = an input with no spendable-output data at all.
    pub(crate) fn psbt_b64(inputs: &[(u8, u32, u64)], outputs: &[u64], witness: bool, non_witness: bool) -> String {
        let spk = ScriptBuf::from_bytes({
            let mut v = vec![0x00, 0x14];
            v.extend_from_slice(&[0xab; 20]);
            v
        });
        let mut prevs = Vec::new();
        let mut txins = Vec::new();
        for (tag, vout, value) in inputs {
            // A previous transaction with `vout + 1` outputs, the spent one at `vout`.
            let prev = Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::from_bytes(vec![0x01, *tag]),
                    sequence: Sequence::MAX,
                    witness: Witness::default(),
                }],
                output: (0..=*vout)
                    .map(|i| TxOut { value: Amount::from_sat(if i == *vout { *value } else { 1 }), script_pubkey: spk.clone() })
                    .collect(),
            };
            let txid: Txid = prev.compute_txid();
            txins.push(TxIn {
                previous_output: OutPoint { txid, vout: *vout },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::default(),
            });
            prevs.push((prev, *value));
        }
        let unsigned = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: txins,
            output: outputs.iter().map(|v| TxOut { value: Amount::from_sat(*v), script_pubkey: spk.clone() }).collect(),
        };
        let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
        for (i, (prev, value)) in prevs.into_iter().enumerate() {
            if witness {
                psbt.inputs[i].witness_utxo = Some(TxOut { value: Amount::from_sat(value), script_pubkey: spk.clone() });
            }
            if non_witness {
                psbt.inputs[i].non_witness_utxo = Some(prev);
            }
        }
        psbt.to_string()
    }

    /// The outpoint string of input `i` of a PSBT built by [`psbt_b64`].
    pub(crate) fn outpoint_of(psbt_b64: &str, i: usize) -> String {
        let psbt: Psbt = psbt_b64.parse().unwrap();
        let op = psbt.unsigned_tx.input[i].previous_output;
        format!("{}:{}", op.txid, op.vout)
    }

    /// Something that is not a PSBT at all (a raw signed-tx hex, as the `signed` rows hold).
    pub(crate) fn raw_tx_hex() -> String {
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: Txid::all_zeros(), vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&[vec![0x30, 0x44], vec![0x02; 33]]),
            }],
            output: vec![TxOut { value: Amount::from_sat(1), script_pubkey: ScriptBuf::new() }],
        };
        bitcoin::consensus::encode::serialize_hex(&tx)
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::{outpoint_of, psbt_b64, raw_tx_hex};
    use super::psbt_amounts;

    #[test]
    fn amounts_come_from_witness_utxo_or_non_witness_utxo() {
        let w = psbt_b64(&[(1, 0, 500_000), (2, 3, 250_000)], &[700_000, 40_000], true, false);
        let a = psbt_amounts(&w).unwrap();
        assert_eq!((a.input_sats, a.output_sats, a.fee_sats), (750_000, 740_000, 10_000));
        assert_eq!(a.inputs.len(), 2);
        assert_eq!(a.inputs[0].outpoint, outpoint_of(&w, 0));
        assert_eq!(a.inputs[1].outpoint, outpoint_of(&w, 1));
        assert!(a.inputs[1].outpoint.ends_with(":3"));
        assert_eq!((a.inputs[0].amount_sats, a.inputs[1].amount_sats), (500_000, 250_000));
        assert_eq!(a.inputs[0].script_pubkey.len(), 22, "p2wpkh script kept for address derivation");

        // Legacy shape: only the previous transaction is attached.
        let nw = psbt_b64(&[(1, 2, 90_000)], &[80_000], false, true);
        let a = psbt_amounts(&nw).unwrap();
        assert_eq!((a.input_sats, a.fee_sats), (90_000, 10_000));

        // Both attached (the wallet's actual shape, D5): witness_utxo wins, same numbers.
        let both = psbt_b64(&[(1, 0, 90_000)], &[80_000], true, true);
        assert_eq!(psbt_amounts(&both).unwrap().fee_sats, 10_000);
    }

    #[test]
    fn unknown_is_none_never_zero() {
        // No spendable-output data on the input at all.
        assert!(psbt_amounts(&psbt_b64(&[(1, 0, 90_000)], &[80_000], false, false)).is_none());
        // Not a PSBT: raw signed hex, junk, empty.
        assert!(psbt_amounts(&raw_tx_hex()).is_none());
        assert!(psbt_amounts("cHNidA").is_none());
        assert!(psbt_amounts("not-a-psbt!!!").is_none());
        assert!(psbt_amounts("").is_none());
        // Outputs above inputs: a negative fee is not a number to display.
        assert!(psbt_amounts(&psbt_b64(&[(1, 0, 10_000)], &[80_000], true, false)).is_none());
    }
}
