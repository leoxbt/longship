//! How many addresses a full scan asks the server about (first-box-run 04), against a
//! pretend Electrum server on a local port: the regtest genesis block plus one block whose
//! only transaction pays one address of the wallet.

use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use bdk_wallet::bitcoin::block::{Header, Version};
use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
use bdk_wallet::bitcoin::hashes::{sha256, Hash};
use bdk_wallet::bitcoin::{
    absolute, transaction, Address, Amount, CompactTarget, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, TxOut,
    Witness,
};
use chain::{ChainBackend, ChainService};
use serde_json::{json, Value};
use wallet::{descriptor_for, ScriptType, WatchWallet};

/// A public regtest test key (the server tests' source wallet).
const TPUB: &str = "tpubDCXZhr2gyU3AsjyhdMmLs8MWsyMTcnjRB5A1UYshxLwaLe6nc9QxFTLUEent47xh2RvUDQekahUW1A3Xr2iTjEsSQqeG3q3JW5YiV9Mrg6z";

/// Serve a two-block chain in which `paid` (a script) received `sats` at height 1.
/// Returns the port.
fn spawn_pretend_electrum(paid: ScriptBuf, sats: u64) -> u16 {
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        // Coinbase-shaped, so the scan has no earlier transaction to fetch.
        input: vec![TxIn { previous_output: OutPoint::null(), script_sig: ScriptBuf::from_bytes(vec![0x01, 0x01]), sequence: Sequence::MAX, witness: Witness::default() }],
        output: vec![TxOut { value: Amount::from_sat(sats), script_pubkey: paid.clone() }],
    };
    let txid = tx.compute_txid();
    let genesis = bdk_wallet::bitcoin::constants::genesis_block(Network::Regtest).header;
    let mut block = Header {
        version: Version::TWO,
        prev_blockhash: genesis.block_hash(),
        // One transaction in the block: its id is the merkle root, the proof is empty.
        merkle_root: TxMerkleNode::from_raw_hash(txid.to_raw_hash()),
        time: 1_700_000_001,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    while block.validate_pow(block.target()).is_err() {
        block.nonce += 1;
    }
    let headers = [genesis, block];
    let paid_scripthash = {
        let mut h = sha256::Hash::hash(paid.as_bytes()).to_byte_array();
        h.reverse();
        h.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { break };
            let (tx, txid, paid_scripthash) = (tx.clone(), txid.to_string(), paid_scripthash.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut line = String::new();
                loop {
                    line.clear();
                    if !matches!(reader.read_line(&mut line), Ok(n) if n > 0) {
                        break;
                    }
                    let Ok(req) = serde_json::from_str::<Value>(&line) else { continue };
                    let refused = |message: &str| (Value::Null, Some(json!({"code": 1, "message": message})));
                    let (result, error) = match req["method"].as_str().unwrap_or("") {
                        "server.version" => (json!(["pretend 0.0", "1.4"]), None),
                        "blockchain.headers.subscribe" => (json!({"height": 1, "hex": serialize_hex(&headers[1])}), None),
                        "blockchain.block.header" => match headers.get(req["params"][0].as_u64().unwrap_or(u64::MAX) as usize) {
                            Some(h) => (json!(serialize_hex(h)), None),
                            None => refused("height out of range"),
                        },
                        "blockchain.block.headers" => {
                            let start = (req["params"][0].as_u64().unwrap_or(0) as usize).min(headers.len());
                            let end = (start + req["params"][1].as_u64().unwrap_or(0) as usize).min(headers.len());
                            let hex: String = headers[start..end].iter().map(serialize_hex).collect();
                            (json!({"count": end - start, "hex": hex, "max": 2016}), None)
                        }
                        "blockchain.scripthash.get_history" if req["params"][0] == paid_scripthash.as_str() => (json!([{"height": 1, "tx_hash": txid}]), None),
                        "blockchain.scripthash.get_history" => (json!([]), None),
                        "blockchain.transaction.get" if req["params"][0] == txid.as_str() => (json!(serialize_hex(&tx)), None),
                        "blockchain.transaction.get" => refused("no such transaction"),
                        "blockchain.transaction.get_merkle" => (json!({"block_height": 1, "merkle": [], "pos": 0}), None),
                        _ => (Value::Null, None),
                    };
                    let resp = match error {
                        Some(e) => json!({"jsonrpc": "2.0", "id": req["id"], "error": e}),
                        None => json!({"jsonrpc": "2.0", "id": req["id"], "result": result}),
                    };
                    if conn.write_all(format!("{resp}\n").as_bytes()).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// The scan stops after 50 unused addresses in a row and asks in batches of 10. One wpkh
/// wallet is a receive and a change chain. Worked by hand:
/// - receive chain, address 0 used: addresses 1..=50 are the 50 unused, and 50 sits in the
///   sixth batch (50..=59), so 60 are asked;
/// - change chain, nothing used: addresses 0..=49, so 50 are asked.
#[test]
fn a_full_scan_counts_each_address_it_asks_about() {
    let desc = descriptor_for(ScriptType::Wpkh, TPUB, Network::Regtest).unwrap();
    let first_receive = wallet::derive_addresses(ScriptType::Wpkh, TPUB, Network::Regtest, &[0], 0, 1).unwrap().remove(0);
    let paid = first_receive.parse::<Address<_>>().unwrap().assume_checked().script_pubkey();
    let port = spawn_pretend_electrum(paid, 500_000);

    let svc = ChainService::new(ChainBackend::regtest(format!("tcp://127.0.0.1:{port}")), Network::Regtest).unwrap();
    let mut w = WatchWallet::from_descriptor(&desc, Network::Regtest).unwrap();
    let checked = Arc::new(AtomicUsize::new(0));
    let count = checked.clone();
    let utxos = svc
        .full_scan_wallet_counted(&mut w, move || {
            count.fetch_add(1, Ordering::Relaxed);
        })
        .expect("full scan");

    assert_eq!(utxos.iter().map(|u| u.amount_sats).collect::<Vec<_>>(), vec![500_000], "the scan found the one coin");
    assert_eq!(checked.load(Ordering::Relaxed), 110);
}
