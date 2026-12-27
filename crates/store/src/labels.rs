//! BIP-329 wallet-label export for a plan's destination side (D66, D114).
//!
//! The planner never co-spends old coins of two addresses, which is what breaks the
//! common-input-ownership heuristic (coins on ONE address are linked already, and a send may
//! hold all of them: ADR 0001) — and nothing stops the user's *destination* wallet from
//! co-spending two of the outputs it produced, re-linking their old coins (and the new
//! wallet) in one transaction.
//! This module labels every destination transaction, address, and output with the old coins it
//! came from, so a wallet that imports the file shows which outputs may be spent together.
//!
//! D114 (Leo, 2026-10-16: "better naming and better formatting for tags" in the file he
//! imports into Sparrow) replaced D66's opaque `group <tag> · N outputs`. A label reads
//! `<source wallet> · <old coin> · <part>`, e.g. `Old Trezor · 4f3ae1c2:1 · 1/3`:
//! - **source wallet**: the label typed when that wallet was imported, else its address type
//!   and account (`Native SegWit #1`); `source wallet` when the vault cannot tell;
//! - **old coin**: the first 8 characters of the old coin's txid and its output number,
//!   widened for the whole plan when two coins would read the same. A send that holds
//!   several old coins names each: `4f3ae1c2:1 + 9b0c1d2e:0`;
//! - **part**: `1/3` (by output index) or `whole`. The tx record reads
//!   `<wallet> · <coin> · <amount> BTC → 3 parts`.
//!
//! Records sort by wallet, then old coin, so one coin's parts sit together. The old coin is
//! one hop back on-chain from every destination tx anyway; what the file adds over D66 is the
//! wallet label the user typed.
//!
//! Output indices (`vout`) are never persisted — the wallet shuffles outputs at build time —
//! so they are read from the transaction on file: the signed raw tx (whose txid must match
//! the row's) or, beneath it, the unsigned PSBT. A missing blob or an output the blob does
//! not contain is a hard error: a wrong vout mislabels a coin, which is worse than no file.

use std::str::FromStr;

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, KeySource, Xpub};
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::psbt::Psbt;
use bitcoin::{Address, ScriptBuf, Transaction};
use rusqlite::{Connection, OptionalExtension};
use serde::Serialize;

use crate::error::{Error, Result};

/// One BIP-329 record. Serializes to exactly the spec's shape: `type`, `ref`, `label`, and
/// (outputs only) `value` in satoshis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LabelEntry {
    /// `tx`, `addr`, or `output` — the only record types this export emits.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// txid, address, or `txid:vout`.
    #[serde(rename = "ref")]
    pub reference: String,
    /// `<source wallet> · <old coin> · <part>` on an address or output, and
    /// `<source wallet> · <old coin> · <amount> BTC → <N parts | whole>` on the tx (D114).
    /// The rule itself lives in the UI and the docs, not in the label (Leo: keep it short).
    pub label: String,
    /// The output's amount in satoshis (BIP-329 optional field, outputs only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
}

/// Planned-tx states whose destination outputs exist (or will) on-chain: the txid is set at
/// sign time and never changes. `queued`/`building`/`awaiting_signature` have no txid;
/// `failed`/`conflicted` outputs are dead or unfunded.
const ELIGIBLE_STATES: [&str; 4] = ["signed", "broadcasting", "confirming", "confirmed"];

/// Old-coin txid lengths in characters: the short form, the fallback when two coins of one
/// plan read the same at the short form, and the whole txid (the check makes a shared name
/// impossible, not rare).
const COIN_SHORT: usize = 8;
const COIN_WIDE: usize = 16;
const COIN_FULL: usize = 64;

/// The longest typed wallet label kept, in characters (the ellipsis included), so the old
/// coin and the part still show in Sparrow's label column.
const WALLET_NAME_MAX: usize = 24;

/// The wallet part of a label when the vault cannot tell which source wallet a coin came
/// from — the import field's own placeholder.
const UNKNOWN_WALLET: &str = "source wallet";

/// Build the label records for `plan_id`. Empty when no tx of the plan is eligible yet.
pub(crate) fn plan_labels(conn: &Connection, plan_id: i64) -> Result<Vec<LabelEntry>> {
    // (id, state, txid, spec, input_sats)
    type Row = (i64, String, Option<String>, String, Option<i64>);
    let mut stmt =
        conn.prepare("SELECT id, state, txid, spec, input_sats FROM planned_txs WHERE plan_id = ?1 ORDER BY seq")?;
    let rows: Vec<Row> = stmt
        .query_map([plan_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
        .collect::<std::result::Result<_, _>>()?;

    struct Coin {
        /// Every old coin the transaction spends, in the plan's order.
        sources: Vec<String>,
        wallet: String,
        input_sats: Option<u64>,
        txid: String,
        outputs: Vec<(String, u32, u64)>, // (address, vout, sats), by vout
    }
    let mut coins: Vec<Coin> = Vec::new();
    for (id, state, txid, spec, input_sats) in rows {
        if !ELIGIBLE_STATES.contains(&state.as_str()) {
            continue;
        }
        let txid = txid.ok_or_else(|| Error::Labels(format!("tx {id} is {state} but has no txid")))?;
        let spec: serde_json::Value =
            serde_json::from_str(&spec).map_err(|e| Error::Labels(format!("tx {id}: spec is not JSON: {e}")))?;
        let inputs: Vec<&str> = spec["inputs"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default();
        if inputs.is_empty() {
            return Err(Error::Labels(format!("tx {id}: spec names no input")));
        }
        let chain_outputs = tx_outputs_on_file(conn, id, &txid)?;
        let mut outputs = Vec::new();
        for (i, o) in spec["outputs"].as_array().into_iter().flatten().enumerate() {
            let address = o["to_address"]
                .as_str()
                .ok_or_else(|| Error::Labels(format!("tx {id}: output {i} has no address")))?;
            let sats = o["amount_sats"]
                .as_u64()
                .ok_or_else(|| Error::Labels(format!("tx {id}: output {i} has no amount")))?;
            let script = Address::from_str(address)
                .map_err(|e| Error::Labels(format!("tx {id}: output {i} address unparsable: {e}")))?
                .assume_checked()
                .script_pubkey();
            let vout = chain_outputs
                .iter()
                .position(|(spk, v)| *spk == script && *v == sats)
                .ok_or_else(|| Error::Labels(format!("tx {id}: output {i} ({sats} sat) is not in the transaction on file")))?;
            outputs.push((address.to_string(), vout as u32, sats));
        }
        outputs.sort_by_key(|(_, vout, _)| *vout);
        let sources = inputs.iter().map(|s| s.to_string()).collect();
        // The coins of one send share an address (ADR 0001), so one wallet owns them all.
        let wallet = source_wallet_name(conn, id, inputs[0])?.unwrap_or_else(|| UNKNOWN_WALLET.to_string());
        coins.push(Coin { sources, wallet, input_sats: input_sats.map(|s| s as u64), txid, outputs });
    }
    if coins.is_empty() {
        return Ok(Vec::new());
    }

    let width = coin_width(&coins.iter().flat_map(|c| c.sources.iter().map(String::as_str)).collect::<Vec<_>>());
    // Keyed (wallet, old coin, part, record) so one coin's records sit together: the tx
    // first, then each part's address and output. The file's order says nothing about the
    // plan's schedule.
    let mut keyed: Vec<((String, String, usize, u8), LabelEntry)> = Vec::new();
    for coin in &coins {
        let name = format!("{} · {}", coin.wallet, coin_names(&coin.sources, width));
        let n = coin.outputs.len();
        let amount = coin.input_sats.map(|s| format!(" · {} BTC", btc(s))).unwrap_or_default();
        let shape = if n == 1 { "whole".to_string() } else { format!("{n} parts") };
        let key = |part: usize, record: u8| (coin.wallet.clone(), coin.sources.join(","), part, record);
        keyed.push((
            key(0, 0),
            LabelEntry { kind: "tx", reference: coin.txid.clone(), label: format!("{name}{amount} → {shape}"), value: None },
        ));
        for (k, (address, vout, sats)) in coin.outputs.iter().enumerate() {
            let part = if n == 1 { "whole".to_string() } else { format!("{}/{n}", k + 1) };
            let label = format!("{name} · {part}");
            keyed.push((key(k + 1, 0), LabelEntry { kind: "addr", reference: address.clone(), label: label.clone(), value: None }));
            keyed.push((
                key(k + 1, 1),
                LabelEntry { kind: "output", reference: format!("{}:{vout}", coin.txid), label, value: Some(*sats) },
            ));
        }
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(keyed.into_iter().map(|(_, e)| e).collect())
}

/// The name of the source wallet a coin came from. The `utxos` row names the wallet row
/// while it exists; `prune_confirmed_inputs` deletes it once the tx confirms, so for a
/// finished coin the input's key origin in a PSBT on file is matched against the source
/// rows' descriptors — fingerprint and account path, which tells account 0 from account 1
/// of one seed. `None` when neither answers: a label without its wallet, never a wrong one.
fn source_wallet_name(conn: &Connection, planned_tx_id: i64, outpoint: &str) -> Result<Option<String>> {
    let row: Option<(Option<String>, String, u32)> = conn
        .query_row(
            "SELECT w.label, w.script_type, w.account FROM utxos u JOIN wallets w ON w.id = u.wallet_id
             WHERE u.outpoint = ?1",
            [outpoint],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    if let Some((label, script_type, account)) = row {
        return Ok(Some(wallet_name(label.as_deref(), &script_type, account)));
    }
    let sources = input_key_sources(conn, planned_tx_id, outpoint)?;
    if sources.is_empty() {
        return Ok(None);
    }
    // Active rows first, then newest: a re-imported wallet goes by the name it has now.
    let mut stmt = conn.prepare(
        "SELECT label, script_type, account, descriptor FROM wallets WHERE role = 'old' ORDER BY active DESC, id DESC",
    )?;
    let rows: Vec<(Option<String>, String, u32, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<std::result::Result<_, _>>()?;
    for (label, script_type, account, descriptor) in rows {
        let origins = descriptor_key_sources(&descriptor);
        if origins.is_empty() {
            continue;
        }
        // Every key of the row must be among the input's origins: one for a single-key
        // row, all n cosigners for a multisig (decision #20 / D118) — so a multisig coin
        // is the multisig row's, never a single-sig row's that shares one seed.
        let owns = origins.iter().all(|(fp, origin)| {
            sources.iter().any(|(f, path)| {
                let path: &[ChildNumber] = path.as_ref();
                f == fp && path.len() == origin.len() + 2 && path[..origin.len()] == origin[..]
            })
        });
        if owns {
            return Ok(Some(wallet_name(label.as_deref(), &script_type, account)));
        }
    }
    Ok(None)
}

/// The key origins a PSBT on file records for the input spending `outpoint`: BIP32
/// derivations (pkh, sh-wpkh, wpkh) and taproot key origins (tr). Newest blob first; the
/// signed rows hold raw transaction hex, which carries none, so the unsigned PSBT answers.
fn input_key_sources(conn: &Connection, planned_tx_id: i64, outpoint: &str) -> Result<Vec<KeySource>> {
    let mut stmt = conn.prepare("SELECT psbt_base64 FROM psbts WHERE planned_tx_id = ?1 ORDER BY id DESC")?;
    let blobs: Vec<String> = stmt.query_map([planned_tx_id], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
    for blob in &blobs {
        let Ok(psbt) = blob.trim().parse::<Psbt>() else { continue };
        let Some(i) = psbt.unsigned_tx.input.iter().position(|t| t.previous_output.to_string() == outpoint) else {
            continue;
        };
        let Some(input) = psbt.inputs.get(i) else { continue };
        let mut sources: Vec<KeySource> = input.bip32_derivation.values().cloned().collect();
        sources.extend(input.tap_key_origins.values().map(|(_, source)| source.clone()));
        if !sources.is_empty() {
            return Ok(sources);
        }
    }
    Ok(Vec::new())
}

/// The key sources the wallet writes into a PSBT for a descriptor's keys, minus each key's
/// own `chain/index` steps: every origin `[fp/path]` the descriptor names — one for a
/// single-key descriptor, one per cosigner for a `wsh(sortedmulti)` policy (D118) — else
/// the xpub's own fingerprint and an empty path. Empty when nothing parses.
fn descriptor_key_sources(descriptor: &str) -> Vec<(Fingerprint, Vec<ChildNumber>)> {
    let mut origins = Vec::new();
    let mut rest = descriptor;
    while let Some(start) = rest.find('[') {
        let Some(len) = rest[start..].find(']') else { return Vec::new() };
        let origin = &rest[start + 1..start + len];
        let (fp, path) = origin.split_once('/').unwrap_or((origin, ""));
        let Ok(fp) = Fingerprint::from_str(fp) else { return Vec::new() };
        let path = if path.is_empty() {
            DerivationPath::master()
        } else {
            match DerivationPath::from_str(&format!("m/{path}")) {
                Ok(p) => p,
                Err(_) => return Vec::new(),
            }
        };
        origins.push((fp, path.as_ref().to_vec()));
        rest = &rest[start + len + 1..];
    }
    if !origins.is_empty() {
        return origins;
    }
    descriptor
        .split(|c: char| "()[]/,#".contains(c))
        .find_map(|token| Xpub::from_str(token).ok())
        .map(|xpub| vec![(xpub.fingerprint(), Vec::new())])
        .unwrap_or_default()
}

/// The label typed at import as the label file writes it (D114): whitespace and control
/// characters collapsed, cut to [`WALLET_NAME_MAX`] with `…`; `None` when blank. Also the
/// account name of the Prepare readout (D121).
pub fn typed_wallet_name(label: Option<&str>) -> Option<String> {
    let typed = label
        .unwrap_or("")
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if typed.is_empty() {
        return None;
    }
    if typed.chars().count() <= WALLET_NAME_MAX {
        return Some(typed);
    }
    let cut: String = typed.chars().take(WALLET_NAME_MAX - 1).collect();
    Some(format!("{}…", cut.trim_end()))
}

/// The wallet part of a label: the label typed at import ([`typed_wallet_name`]), else the
/// address type and account, e.g. `Native SegWit #1`.
fn wallet_name(label: Option<&str>, script_type: &str, account: u32) -> String {
    if let Some(typed) = typed_wallet_name(label) {
        return typed;
    }
    {
        let kind = match script_type {
            "pkh" => "Legacy",
            "sh-wpkh" => "Nested SegWit",
            "wpkh" => "Native SegWit",
            "tr" => "Taproot",
            "wsh" => "Multisig",
            other => other,
        };
        format!("{kind} #{account}")
    }
}

/// `4f3ae1c2:1`: the old coin's txid cut to `width` characters, with its output number.
fn coin_name(outpoint: &str, width: usize) -> String {
    match outpoint.rsplit_once(':') {
        Some((txid, vout)) => format!("{}:{vout}", txid.get(..width).unwrap_or(txid)),
        None => outpoint.to_string(),
    }
}

/// Every old coin of one send, each by its own name: `4f3ae1c2:1 + 9b0c1d2e:0`. A new coin
/// that carries several old ones names them all, however many.
fn coin_names(outpoints: &[String], width: usize) -> String {
    outpoints.iter().map(|o| coin_name(o, width)).collect::<Vec<_>>().join(" + ")
}

/// The shortest txid width at which no two different old coins of the plan read the same.
fn coin_width(sources: &[&str]) -> usize {
    [COIN_SHORT, COIN_WIDE]
        .into_iter()
        .find(|&width| {
            let mut seen: Vec<(String, &str)> = Vec::new();
            sources.iter().all(|s| {
                let name = coin_name(s, width);
                match seen.iter().find(|(n, _)| *n == name) {
                    Some((_, other)) => other == s,
                    None => {
                        seen.push((name, s));
                        true
                    }
                }
            })
        })
        .unwrap_or(COIN_FULL)
}

/// Satoshis as BTC with all eight decimals (D111: exact to the satoshi).
fn btc(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}

/// The outputs `(scriptPubKey, sats)` of the transaction on file for a planned tx, in
/// on-chain order. Newest `psbts` row first: a signed raw tx (its txid must equal the
/// row's — the guard against labelling a coin with a stale build), else an unsigned PSBT.
fn tx_outputs_on_file(conn: &Connection, planned_tx_id: i64, txid: &str) -> Result<Vec<(ScriptBuf, u64)>> {
    let mut stmt = conn.prepare("SELECT psbt_base64 FROM psbts WHERE planned_tx_id = ?1 ORDER BY id DESC")?;
    let blobs: Vec<String> = stmt.query_map([planned_tx_id], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
    // A PSBT whose unsigned txid is the recorded one is the mined transaction's own. One
    // that is not may be a REBUILD (a retried row whose original then mined — BDK shuffles
    // the outputs again), so an older blob that matches wins over it. The newest PSBT is the
    // fallback only when none matches: a nested-SegWit input's scriptSig is not in the
    // unsigned tx, so its txid can never match before signing.
    let mut fallback = None;
    for blob in &blobs {
        let blob = blob.trim();
        if let Ok(tx) = deserialize_hex::<Transaction>(blob) {
            if tx.compute_txid().to_string() != txid {
                return Err(Error::Labels(format!(
                    "tx {planned_tx_id}: the signed transaction on file does not match its recorded txid"
                )));
            }
            return Ok(outputs_of(&tx));
        }
        if let Ok(psbt) = blob.parse::<Psbt>() {
            if psbt.unsigned_tx.compute_txid().to_string() == txid {
                return Ok(outputs_of(&psbt.unsigned_tx));
            }
            fallback.get_or_insert(psbt.unsigned_tx);
        }
    }
    fallback
        .map(|tx| outputs_of(&tx))
        .ok_or_else(|| Error::Labels(format!("tx {planned_tx_id}: no transaction on file to read output indices from")))
}

fn outputs_of(tx: &Transaction) -> Vec<(ScriptBuf, u64)> {
    tx.output.iter().map(|o| (o.script_pubkey.clone(), o.value.to_sat())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use bitcoin::secp256k1::PublicKey;
    use bitcoin::{absolute, transaction, Amount, Network, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};

    const TPUB: &str = "tpubDCXZhr2gyU3AsjyhdMmLs8MWsyMTcnjRB5A1UYshxLwaLe6nc9QxFTLUEent47xh2RvUDQekahUW1A3Xr2iTjEsSQqeG3q3JW5YiV9Mrg6z";

    /// A p2wpkh regtest address whose script is `0014 <20 bytes of `b`>`.
    fn addr(b: u8) -> (String, ScriptBuf) {
        let spk = ScriptBuf::from_bytes({
            let mut v = vec![0x00, 0x14];
            v.extend_from_slice(&[b; 20]);
            v
        });
        (Address::from_script(&spk, Network::Regtest).unwrap().to_string(), spk)
    }

    /// An old coin's outpoint: a txid of 32 `b` bytes, output `vout`.
    fn old(b: u8, vout: u32) -> String {
        format!("{}:{vout}", format!("{b:02x}").repeat(32))
    }

    /// A one-input transaction spending `from` and paying `outputs`. `signed` attaches a
    /// witness (the shape a `signed` row holds); an unsigned one is what
    /// `Psbt::from_unsigned_tx` accepts.
    fn tx_paying(from: &str, outputs: &[(ScriptBuf, u64)], signed: bool) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::from_str(from).unwrap(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: if signed { Witness::from_slice(&[vec![0x30, 0x44], vec![0x02; 33]]) } else { Witness::default() },
            }],
            output: outputs.iter().map(|(s, v)| TxOut { value: Amount::from_sat(*v), script_pubkey: s.clone() }).collect(),
        }
    }

    fn open() -> (Store, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("t.db"), "pw").unwrap();
        store.conn().execute("INSERT INTO plans (id, dial) VALUES (1, 2)", []).unwrap();
        (store, dir)
    }

    fn spec(input: &str, outputs: &[(String, u64)]) -> String {
        let outs: Vec<_> = outputs.iter().map(|(a, v)| serde_json::json!({"amount_sats": v, "to_address": a})).collect();
        serde_json::json!({"seq": 0, "inputs": [input], "outputs": outs}).to_string()
    }

    fn insert_tx(store: &Store, seq: i64, state: &str, txid: Option<&str>, spec: &str) -> i64 {
        store
            .conn()
            .execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, txid) VALUES (1, ?1, ?2, ?3, ?4)",
                rusqlite::params![seq, spec, state, txid],
            )
            .unwrap();
        store.conn().last_insert_rowid()
    }

    fn insert_blob(store: &Store, tx_id: i64, kind: &str, blob: &str) {
        store
            .conn()
            .execute("INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, ?2, ?3)", rusqlite::params![tx_id, kind, blob])
            .unwrap();
    }

    fn insert_wallet(store: &Store, label: Option<&str>, script_type: &str, account: u32, descriptor: &str, active: bool) -> i64 {
        store
            .conn()
            .execute(
                "INSERT INTO wallets (role, label, descriptor, script_type, account, source, active)
                 VALUES ('old', ?1, ?2, ?3, ?4, 'xpub', ?5)",
                rusqlite::params![label, descriptor, script_type, account, active],
            )
            .unwrap();
        store.conn().last_insert_rowid()
    }

    fn label_of(entries: &[LabelEntry], reference: &str) -> String {
        entries.iter().find(|e| e.reference == reference).map(|e| e.label.clone()).unwrap_or_else(|| panic!("no record for {reference}"))
    }

    #[test]
    fn labels_name_the_old_coin_and_part_and_read_vout_from_the_signed_tx() {
        let (store, _d) = open();
        let (a1, s1) = addr(0x11);
        let (a2, s2) = addr(0x22);
        let (a3, s3) = addr(0x33);
        // Coin A → two outputs; the signed tx carries them in the OPPOSITE order to the spec.
        let tx_a = tx_paying(&old(0xaa, 0), &[(s2.clone(), 40_000), (s1.clone(), 60_000)], true);
        let txid_a = tx_a.compute_txid().to_string();
        let id_a = insert_tx(&store, 0, "confirmed", Some(&txid_a), &spec(&old(0xaa, 0), &[(a1.clone(), 60_000), (a2.clone(), 40_000)]));
        store.conn().execute("UPDATE planned_txs SET input_sats = 100345 WHERE id = ?1", [id_a]).unwrap();
        insert_blob(&store, id_a, "unsigned", "cHNidP8BAAAA"); // an older, unparsable row beneath
        insert_blob(&store, id_a, "signed", &bitcoin::consensus::encode::serialize_hex(&tx_a));
        // Coin B → one output, only an unsigned PSBT on file, its input total unknown.
        let tx_b = tx_paying(&old(0xbb, 1), &[(s3.clone(), 99_001)], false);
        let txid_b = tx_b.compute_txid().to_string();
        let id_b = insert_tx(&store, 1, "signed", Some(&txid_b), &spec(&old(0xbb, 1), &[(a3.clone(), 99_001)]));
        insert_blob(&store, id_b, "unsigned", &Psbt::from_unsigned_tx(tx_b).unwrap().to_string());
        // Ineligible rows contribute nothing: not yet signed, and a dead one with a txid.
        insert_tx(&store, 2, "queued", None, &spec(&old(0xcc, 0), &[(a1.clone(), 5)]));
        insert_tx(&store, 3, "failed", Some("f".repeat(64).as_str()), &spec(&old(0xdd, 0), &[(a2.clone(), 5)]));

        let entries = store.plan_labels(1).unwrap();
        let of = |kind: &str| entries.iter().filter(|e| e.kind == kind).collect::<Vec<_>>();
        assert_eq!((of("tx").len(), of("addr").len(), of("output").len()), (2, 3, 3));
        // No wallet on file: the coin and the part still name the group.
        assert_eq!(label_of(&entries, &txid_a), "source wallet · aaaaaaaa:0 · 0.00100345 BTC → 2 parts");
        // Parts follow the transaction on file: a2 is output 0 there, a1 output 1.
        assert_eq!(label_of(&entries, &a2), "source wallet · aaaaaaaa:0 · 1/2");
        assert_eq!(label_of(&entries, &a1), "source wallet · aaaaaaaa:0 · 2/2");
        assert_eq!(label_of(&entries, &format!("{txid_a}:1")), label_of(&entries, &a1));
        assert_eq!(label_of(&entries, &format!("{txid_a}:0")), label_of(&entries, &a2));
        // A one-output coin moved whole; an unknown input total is left out, never 0.
        assert_eq!(label_of(&entries, &txid_b), "source wallet · bbbbbbbb:1 → whole");
        assert_eq!(label_of(&entries, &a3), "source wallet · bbbbbbbb:1 · whole");
        let value = |r: String| entries.iter().find(|e| e.reference == r).unwrap().value;
        assert_eq!(value(format!("{txid_a}:1")), Some(60_000));
        assert_eq!(value(format!("{txid_a}:0")), Some(40_000));
        assert_eq!(value(format!("{txid_b}:0")), Some(99_001));
        // One coin's records together, the tx first, then each part's address and output.
        let order: Vec<&str> = entries.iter().map(|e| e.reference.as_str()).collect();
        let (out_a0, out_a1, out_b0) = (format!("{txid_a}:0"), format!("{txid_a}:1"), format!("{txid_b}:0"));
        assert_eq!(order, [&txid_a, &a2, &out_a0, &a1, &out_a1, &txid_b, &a3, &out_b0]);
        // Never the old txid in full, no ineligible coin, and the serialized shape is the spec's.
        let text: String = entries.iter().map(|e| serde_json::to_string(e).unwrap() + "\n").collect();
        for absent in [&old(0xaa, 0)[..64], "cccccccc", "dddddddd", "\"input\"", "origin"] {
            assert!(!text.contains(absent), "{absent} must not appear in the export:\n{text}");
        }
        let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(first["type"], "tx");
        assert!(first.get("ref").is_some() && first.get("label").is_some() && first.get("value").is_none());
        let out_line = text.lines().find(|l| l.contains("\"output\"")).unwrap();
        assert!(out_line.contains("\"value\":"));
        // Deterministic: a second export is byte-identical.
        assert_eq!(store.plan_labels(1).unwrap(), entries);
    }

    /// A row retried and rebuilt before F06 whose ORIGINAL transaction then mined: the
    /// newest blob is the rebuilt PSBT with its outputs reshuffled, and the output numbers
    /// come from the signed original beneath it, not from the rebuild (review 2026-10-30,
    /// PR #2).
    #[test]
    fn a_rebuilt_psbt_does_not_renumber_the_mined_transaction() {
        let (store, _d) = open();
        let (a1, s1) = addr(0x11);
        let (a2, s2) = addr(0x22);
        let mined = tx_paying(&old(0xaa, 0), &[(s1.clone(), 60_000), (s2.clone(), 40_000)], true);
        let txid = mined.compute_txid().to_string();
        let rebuilt = tx_paying(&old(0xaa, 0), &[(s2, 40_000), (s1, 60_000)], false);
        let id = insert_tx(&store, 0, "confirmed", Some(&txid), &spec(&old(0xaa, 0), &[(a1.clone(), 60_000), (a2.clone(), 40_000)]));
        insert_blob(&store, id, "signed", &bitcoin::consensus::encode::serialize_hex(&mined));
        insert_blob(&store, id, "unsigned", &Psbt::from_unsigned_tx(rebuilt).unwrap().to_string());
        let entries = store.plan_labels(1).unwrap();
        assert_eq!(label_of(&entries, &format!("{txid}:0")), label_of(&entries, &a1));
        assert_eq!(label_of(&entries, &format!("{txid}:1")), label_of(&entries, &a2));
    }

    /// A send that holds several coins of one address (ADR 0001): its new coins name ALL the
    /// old ones, each by its own txid and output number, on the tx, address and output.
    #[test]
    fn a_send_with_several_coins_names_every_old_coin() {
        let (store, _d) = open();
        let (a1, s1) = addr(0x11);
        let (a2, s2) = addr(0x22);
        let coins = [old(0xaa, 3), old(0xbb, 0), old(0xcc, 12)];
        let mut tx = tx_paying(&coins[2], &[(s1, 60_000), (s2, 40_000)], true);
        // On chain the inputs stand in another order than in the plan.
        for c in &coins[..2] {
            let mut more = tx.input[0].clone();
            more.previous_output = OutPoint::from_str(c).unwrap();
            tx.input.push(more);
        }
        let txid = tx.compute_txid().to_string();
        let mut plan: serde_json::Value = serde_json::from_str(&spec(&coins[0], &[(a1.clone(), 60_000), (a2.clone(), 40_000)])).unwrap();
        plan["inputs"] = serde_json::json!(coins);
        let id = insert_tx(&store, 0, "confirmed", Some(&txid), &plan.to_string());
        store.conn().execute("UPDATE planned_txs SET input_sats = 101000 WHERE id = ?1", [id]).unwrap();
        insert_blob(&store, id, "signed", &bitcoin::consensus::encode::serialize_hex(&tx));
        let entries = store.plan_labels(1).unwrap();
        assert_eq!(label_of(&entries, &txid), "source wallet · aaaaaaaa:3 + bbbbbbbb:0 + cccccccc:12 · 0.00101000 BTC → 2 parts");
        assert_eq!(label_of(&entries, &a1), "source wallet · aaaaaaaa:3 + bbbbbbbb:0 + cccccccc:12 · 1/2");
        assert_eq!(label_of(&entries, &format!("{txid}:1")), "source wallet · aaaaaaaa:3 + bbbbbbbb:0 + cccccccc:12 · 2/2");
    }

    /// Two coins of one send whose txids start with the same 8 characters are told apart, as
    /// two sends' coins are: the whole plan's names widen.
    #[test]
    fn coins_of_one_send_that_read_the_same_widen_the_names() {
        let (store, _d) = open();
        let (a1, s1) = addr(0x11);
        let one = format!("{}{}:0", "aa".repeat(4), "11".repeat(28));
        let two = format!("{}{}:0", "aa".repeat(4), "22".repeat(28));
        let mut tx = tx_paying(&one, &[(s1, 60_000)], true);
        let mut more = tx.input[0].clone();
        more.previous_output = OutPoint::from_str(&two).unwrap();
        tx.input.push(more);
        let txid = tx.compute_txid().to_string();
        let mut plan: serde_json::Value = serde_json::from_str(&spec(&one, &[(a1.clone(), 60_000)])).unwrap();
        plan["inputs"] = serde_json::json!([one, two]);
        let id = insert_tx(&store, 0, "confirmed", Some(&txid), &plan.to_string());
        insert_blob(&store, id, "signed", &bitcoin::consensus::encode::serialize_hex(&tx));
        let entries = store.plan_labels(1).unwrap();
        assert_eq!(label_of(&entries, &a1), "source wallet · aaaaaaaa11111111:0 + aaaaaaaa22222222:0 · whole");
    }

    /// A P2WSH (multisig) destination exports the same way: the address parses, the
    /// vout is found by scriptPubKey, the label is the coin's (decision #16).
    #[test]
    fn labels_cover_p2wsh_destination_outputs() {
        let (store, _d) = open();
        let spk = ScriptBuf::from_bytes({
            let mut v = vec![0x00, 0x20];
            v.extend_from_slice(&[0x5a; 32]);
            v
        });
        let a = Address::from_script(&spk, Network::Regtest).unwrap().to_string();
        assert_eq!(a.len(), 64);
        let (a2, s2) = addr(0x22);
        let tx = tx_paying(&old(0x01, 0), &[(s2, 40_000), (spk, 60_000)], true);
        let txid = tx.compute_txid().to_string();
        let id = insert_tx(&store, 0, "confirmed", Some(&txid), &spec(&old(0x01, 0), &[(a.clone(), 60_000), (a2.clone(), 40_000)]));
        insert_blob(&store, id, "signed", &bitcoin::consensus::encode::serialize_hex(&tx));
        let entries = store.plan_labels(1).unwrap();
        let out = entries.iter().find(|e| e.reference == format!("{txid}:1")).expect("the P2WSH output at vout 1");
        assert_eq!(out.value, Some(60_000));
        let addr_entry = entries.iter().find(|e| e.kind == "addr" && e.reference == a).expect("addr entry");
        assert_eq!(addr_entry.label, out.label);
        assert_eq!(out.label, "source wallet · 01010101:0 · 2/2");
    }

    /// D114: the wallet part is the label typed at import — from the coin's own row while it
    /// exists, and from the PSBT's key origin once the row is pruned (every coin of a finished
    /// plan) — else the address type and account; never another wallet's name.
    #[test]
    fn the_source_wallet_is_named_while_its_coin_row_exists_and_after_it_is_pruned() {
        let (store, _d) = open();
        let fp = Fingerprint::from_str("976d1a60").unwrap();
        // A superseded row with the same origin: the active row's name wins.
        insert_wallet(&store, Some("Old name"), "wpkh", 0, &format!("wpkh([976d1a60/84'/1'/0']{TPUB}/<0;1>/*)"), false);
        insert_wallet(&store, Some("  Old\tTrezor \n"), "wpkh", 0, &format!("wpkh([976d1a60/84'/1'/0']{TPUB}/<0;1>/*)"), true);
        let acct1 = insert_wallet(&store, None, "wpkh", 1, &format!("wpkh([976d1a60/84h/1h/1h]{TPUB}/<0;1>/*)#8xsmf3y6"), true);
        insert_wallet(&store, None, "tr", 0, &format!("tr({TPUB}/<0;1>/*)"), true); // xpub import, no fingerprint
        insert_wallet(&store, Some("A label far too long for Sparrow's column"), "pkh", 0, &format!("pkh([0badf00d/44'/1'/0']{TPUB}/<0;1>/*)"), true);

        let key = PublicKey::from_str("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
        let path = |p: &str| DerivationPath::from_str(p).unwrap();
        // One coin per case; each pays one output. `origin` = what its unsigned PSBT records.
        enum Origin {
            Row(i64),
            Bip32(Fingerprint, &'static str),
            Taproot(Fingerprint, &'static str),
        }
        let tr_fp = Xpub::from_str(TPUB).unwrap().fingerprint();
        let cases = [
            (0x01, Origin::Row(acct1), "Native SegWit #1"),
            (0x02, Origin::Bip32(fp, "m/84'/1'/0'/1/7"), "Old Trezor"),
            (0x03, Origin::Taproot(tr_fp, "m/0/3"), "Taproot #0"),
            (0x04, Origin::Bip32(Fingerprint::from_str("0badf00d").unwrap(), "m/44'/1'/0'/0/0"), "A label far too long fo…"),
            (0x05, Origin::Bip32(Fingerprint::from_str("deadbeef").unwrap(), "m/84'/1'/0'/0/0"), "source wallet"),
            // The seed's fingerprint, an account with no row: not account 0's or 1's name.
            (0x06, Origin::Bip32(fp, "m/84'/1'/2'/0/0"), "source wallet"),
        ];
        let mut want = Vec::new();
        for (seq, (b, origin, name)) in cases.into_iter().enumerate() {
            let (a, s) = addr(0x40 + b);
            let from = old(b, 0);
            let tx = tx_paying(&from, &[(s, 10_000)], false);
            let txid = tx.compute_txid().to_string();
            let id = insert_tx(&store, seq as i64, "confirmed", Some(&txid), &spec(&from, &[(a.clone(), 10_000)]));
            let mut psbt = Psbt::from_unsigned_tx(tx.clone()).unwrap();
            match origin {
                Origin::Row(wallet_id) => {
                    store
                        .conn()
                        .execute(
                            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats) VALUES (?1, ?2, 'x', 'wpkh', 10500)",
                            rusqlite::params![from, wallet_id],
                        )
                        .unwrap();
                }
                Origin::Bip32(f, p) => {
                    psbt.inputs[0].bip32_derivation.insert(key, (f, path(p)));
                }
                Origin::Taproot(f, p) => {
                    psbt.inputs[0].tap_key_origins.insert(key.x_only_public_key().0, (vec![], (f, path(p))));
                }
            }
            insert_blob(&store, id, "unsigned", &psbt.to_string());
            // The signed raw tx on top carries no key origin; the PSBT beneath answers.
            let mut signed = tx;
            signed.input[0].witness = Witness::from_slice(&[vec![0x30, 0x44], vec![0x02; 33]]);
            insert_blob(&store, id, "signed", &bitcoin::consensus::encode::serialize_hex(&signed));
            want.push((a, format!("{name} · {}:0 · whole", &from[..8])));
        }
        let entries = store.plan_labels(1).unwrap();
        for (a, label) in &want {
            assert_eq!(&label_of(&entries, a), label);
        }
        assert_eq!(want[3].1.split(" · ").next().unwrap().chars().count(), WALLET_NAME_MAX);
    }

    /// Decision #20 (D118): a multisig source coin's wallet is the multisig row — matched
    /// on EVERY cosigner's origin in the PSBT once the coin row is pruned — named by its
    /// typed label, else `Multisig #<account>`. A single-sig row of one cosigner's seed
    /// never takes it, and a PSBT holding only some of the policy's keys names nothing.
    #[test]
    fn a_multisig_source_coin_is_named_after_the_multisig_row() {
        let (store, _d) = open();
        let (fa, fb, fc) = ("aaaaaaaa", "bbbbbbbb", "cccccccc");
        // A single-sig row of cosigner A's seed, at the BIP84 path.
        insert_wallet(&store, Some("A single"), "wpkh", 0, &format!("wpkh([{fa}/84'/1'/0']{TPUB}/<0;1>/*)"), true);
        let multi = |keys: &[&str]| {
            let parts: Vec<String> = keys.iter().map(|f| format!("[{f}/48'/1'/0'/2']{TPUB}/<0;1>/*")).collect();
            format!("wsh(sortedmulti(2,{}))", parts.join(","))
        };
        insert_wallet(&store, Some("Vault 2of3"), "wsh", 0, &multi(&[fa, fb, fc]), true);
        insert_wallet(&store, None, "wsh", 1, &multi(&[fa, fb, "dddddddd"]).replace("48'/1'/0'", "48'/1'/1'"), true);

        let keys = [
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
        ];
        type Case<'a> = (u8, [(&'a str, &'a str); 3], &'a str);
        let cases: [Case; 4] = [
            (0x21, [(fa, "m/48'/1'/0'/2'/0/4"), (fb, "m/48'/1'/0'/2'/0/4"), (fc, "m/48'/1'/0'/2'/0/4")], "Vault 2of3"),
            (0x22, [(fa, "m/48'/1'/1'/2'/1/0"), (fb, "m/48'/1'/1'/2'/1/0"), ("dddddddd", "m/48'/1'/1'/2'/1/0")], "Multisig #1"),
            // Cosigner A's key only (a single-sig-shaped origin at 48'): no row owns it.
            (0x23, [(fa, "m/48'/1'/0'/2'/0/0"), ("eeeeeeee", "m/48'/1'/0'/2'/0/0"), ("ffffffff", "m/48'/1'/0'/2'/0/0")], "source wallet"),
            // Cosigner A at its BIP84 path is the single-sig row's coin, not the multisig's.
            (0x24, [(fa, "m/84'/1'/0'/0/2"), (fa, "m/84'/1'/0'/0/2"), (fa, "m/84'/1'/0'/0/2")], "A single"),
        ];
        let mut want = Vec::new();
        for (seq, (b, origins, name)) in cases.into_iter().enumerate() {
            let (a, s) = addr(0x60 + b);
            let from = old(b, 0);
            let tx = tx_paying(&from, &[(s, 10_000)], false);
            let txid = tx.compute_txid().to_string();
            let id = insert_tx(&store, seq as i64, "confirmed", Some(&txid), &spec(&from, &[(a.clone(), 10_000)]));
            let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
            for (k, (f, p)) in keys.iter().zip(origins) {
                psbt.inputs[0].bip32_derivation.insert(
                    PublicKey::from_str(k).unwrap(),
                    (Fingerprint::from_str(f).unwrap(), DerivationPath::from_str(p).unwrap()),
                );
            }
            insert_blob(&store, id, "unsigned", &psbt.to_string());
            want.push((a, format!("{name} · {}:0 · whole", &from[..8])));
        }
        let entries = store.plan_labels(1).unwrap();
        for (a, label) in &want {
            assert_eq!(&label_of(&entries, a), label);
        }
    }

    /// A PSBT whose input is not the spec's old coin names no wallet: the key origin belongs
    /// to whatever that PSBT spends, not to this coin.
    #[test]
    fn a_psbt_spending_another_coin_names_no_wallet() {
        let (store, _d) = open();
        insert_wallet(&store, Some("Old Trezor"), "wpkh", 0, &format!("wpkh([976d1a60/84'/1'/0']{TPUB}/<0;1>/*)"), true);
        let (a, s) = addr(0x77);
        let tx = tx_paying(&old(0x0e, 0), &[(s, 10_000)], false);
        let txid = tx.compute_txid().to_string();
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        let key = PublicKey::from_str("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
        psbt.inputs[0]
            .bip32_derivation
            .insert(key, (Fingerprint::from_str("976d1a60").unwrap(), DerivationPath::from_str("m/84'/1'/0'/0/1").unwrap()));
        let id = insert_tx(&store, 0, "signed", Some(&txid), &spec(&old(0x0f, 0), &[(a.clone(), 10_000)]));
        insert_blob(&store, id, "unsigned", &psbt.to_string());
        assert_eq!(label_of(&store.plan_labels(1).unwrap(), &a), "source wallet · 0f0f0f0f:0 · whole");
    }

    #[test]
    fn inconsistencies_are_errors_never_a_wrong_label() {
        let (store, _d) = open();
        let (a1, s1) = addr(0x55);
        let (a2, _) = addr(0x66);
        let from = old(0x09, 0);
        let tx = tx_paying(&from, &[(s1, 1_000)], true);
        let txid = tx.compute_txid().to_string();
        // No blob at all.
        let id = insert_tx(&store, 0, "signed", Some(&txid), &spec(&from, &[(a1.clone(), 1_000)]));
        assert!(matches!(store.plan_labels(1), Err(Error::Labels(m)) if m.contains("no transaction on file")));
        // A signed tx whose txid is not the row's.
        insert_blob(&store, id, "signed", &bitcoin::consensus::encode::serialize_hex(&tx_paying(&from, &[(addr(0x77).1, 1_000)], true)));
        assert!(matches!(store.plan_labels(1), Err(Error::Labels(m)) if m.contains("does not match")));
        store.conn().execute("DELETE FROM psbts", []).unwrap();
        // The right tx, but the spec names an output the tx does not pay.
        insert_blob(&store, id, "signed", &bitcoin::consensus::encode::serialize_hex(&tx));
        store
            .conn()
            .execute("UPDATE planned_txs SET spec = ?1 WHERE id = ?2", rusqlite::params![spec(&from, &[(a2, 1_000)]), id])
            .unwrap();
        assert!(matches!(store.plan_labels(1), Err(Error::Labels(m)) if m.contains("not in the transaction on file")));
        // Fixed spec → fine; and a plan with nothing signed yet is simply empty.
        store
            .conn()
            .execute("UPDATE planned_txs SET spec = ?1 WHERE id = ?2", rusqlite::params![spec(&from, &[(a1, 1_000)]), id])
            .unwrap();
        assert_eq!(store.plan_labels(1).unwrap().len(), 3);
        store.conn().execute("UPDATE planned_txs SET state = 'queued', txid = NULL", []).unwrap();
        assert!(store.plan_labels(1).unwrap().is_empty());
    }

    #[test]
    fn coin_names_widen_when_two_old_coins_read_the_same() {
        let a = old(0xab, 0);
        // Same first 8 characters, different txids.
        let b = format!("{}{}:0", &a[..8], "cd".repeat(28));
        assert_eq!(coin_width(&[&a, &old(0xcd, 0)]), COIN_SHORT);
        assert_eq!(coin_width(&[&a, &b]), COIN_WIDE);
        assert_eq!(coin_name(&b, COIN_WIDE), format!("{}:0", &b[..16]));
        // Same first 16: the whole txid.
        let c = format!("{}{}:0", &a[..16], "cd".repeat(24));
        assert_eq!(coin_width(&[&a, &c]), COIN_FULL);
        assert_eq!(coin_name(&c, COIN_FULL), c);
        // Two outputs of one old txid differ by their number; the same coin twice is no clash.
        assert_eq!(coin_width(&[&a, &old(0xab, 1)]), COIN_SHORT);
        assert_eq!(coin_width(&[&a, &a]), COIN_SHORT);
    }

    #[test]
    fn wallet_names_fall_back_to_the_address_type_and_account() {
        assert_eq!(wallet_name(None, "pkh", 0), "Legacy #0");
        assert_eq!(wallet_name(Some(" "), "sh-wpkh", 2), "Nested SegWit #2");
        assert_eq!(wallet_name(Some(""), "wpkh", 1), "Native SegWit #1");
        assert_eq!(wallet_name(None, "tr", 0), "Taproot #0");
        assert_eq!(wallet_name(Some("Cold\u{0}card  2019"), "wpkh", 0), "Cold card 2019");
        assert_eq!(btc(100_345), "0.00100345");
        assert_eq!(btc(2_100_000_000_000_000), "21000000.00000000");
    }
}
