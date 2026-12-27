//! Adversarial end-to-end acceptance: a HOSTILE Electrum server (and Tor control port)
//! against the audit-fixed system, driven through the real router and the real scheduler
//! heartbeat. Every test asserts the SAFE outcome the D29–D46 entries claim; a failing test
//! here is a finding, not a flake.
//!
//! Everything is in-process: `HostileChain` is a copy of `api.rs`'s `FakeChain` (real
//! regtest headers with ground PoW, merkle proofs, derived script histories, a mempool)
//! extended with lying knobs — the helper in `api.rs` is not importable without editing that
//! file, so the minimum was copied here (see the report). The SOCKS5 proxy and the Tor
//! control port are the scheduler unit tests' fakes, copied for the same reason.
//!
//! Nothing here touches the live regtest stack and nothing reads `LONGSHIP_REGTEST`.

mod common;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex};

use bdk_wallet::bitcoin::block::Header;
use server::AppState;
use store::Store;
use wallet::Network;

// ---------------------------------------------------------------------------------------
// Fixtures (same tpubs as api.rs: two different account-level keys per role).
// ---------------------------------------------------------------------------------------

const TPUB_OLD: &str = "tpubDCXZhr2gyU3AsjyhdMmLs8MWsyMTcnjRB5A1UYshxLwaLe6nc9QxFTLUEent47xh2RvUDQekahUW1A3Xr2iTjEsSQqeG3q3JW5YiV9Mrg6z";
const TPUB_NEW: &str = "tpubDDKt73GkzH3uet2VMDrbFDhsc6QsFFvL9UhyVvve7TXwLuwHfw2Dd1kF8se2mxnrFBXH19s8Mb4FLFCe8sbF9yHPiy1rzp9zjBzbquNmLbs";

/// Deterministic MAINNET account xpub (`m/84'/0'/0'`) from a fixed seed byte — the import
/// route requires a depth-3 hardened account key of the right network kind (D33).
fn mainnet_account_xpub(seed_byte: u8) -> String {
    use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
    use bdk_wallet::bitcoin::secp256k1::Secp256k1;
    let secp = Secp256k1::new();
    let master = Xpriv::new_master(bdk_wallet::bitcoin::Network::Bitcoin, &[seed_byte; 32]).unwrap();
    let path: DerivationPath = "m/84'/0'/0'".parse().unwrap();
    Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap()).to_string()
}
const MAIN_OLD_SEED: u8 = 0x11;
const MAIN_NEW_SEED: u8 = 0x22;

fn address_of(xpub: &str, network: Network, index: u32) -> String {
    wallet::derive_addresses(wallet::ScriptType::Wpkh, xpub, network, &[0], index, 1).unwrap()[0].clone()
}
fn old_address(index: u32) -> String {
    address_of(TPUB_OLD, Network::Regtest, index)
}
fn new_address(index: u32) -> String {
    address_of(TPUB_NEW, Network::Regtest, index)
}

/// The Electrum protocol's script hash: sha256 of the scriptPubKey, byte-reversed, hex.
fn scripthash_of_script(script: &bdk_wallet::bitcoin::Script) -> String {
    use bdk_wallet::bitcoin::hashes::{sha256, Hash};
    let mut h = sha256::Hash::hash(script.as_bytes()).to_byte_array();
    h.reverse();
    h.iter().map(|b| format!("{b:02x}")).collect()
}
fn scripthash_of_address(addr: &str) -> String {
    use std::str::FromStr;
    let spk = bdk_wallet::bitcoin::Address::from_str(addr).unwrap().assume_checked().script_pubkey();
    scripthash_of_script(&spk)
}

// ---------------------------------------------------------------------------------------
// The hostile chain: FakeChain + lying knobs.
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum FeeReply {
    /// A JSON number (BTC/kvB) — `-1.0` is electrum's "no estimate" sentinel.
    Value(f64),
    /// Raw bytes spliced into the `result` slot verbatim (`NaN`, `Infinity`, a string…).
    Raw(String),
}

struct HostileChain {
    headers: Vec<Header>,
    /// txids per height (genesis: none).
    blocks: Vec<Vec<String>>,
    txs: HashMap<String, bdk_wallet::bitcoin::Transaction>,
    mempool: HashSet<String>,
    /// Every txid the server received on `transaction.broadcast`, in order.
    sent: Vec<String>,
    /// `transaction.broadcast` requests received (counted BEFORE any gate/delay).
    broadcast_calls: usize,
    /// Every method name the server answered, in order.
    requests: Vec<String>,
    /// Every scripthash asked on `get_history`, in order (what the server learns about).
    history_queries: Vec<String>,
    /// Every txid asked on `transaction.get`, in order.
    tx_queries: Vec<String>,
    /// Every txid asked on `transaction.get_merkle`, in order.
    merkle_queries: Vec<String>,
    // --- lying knobs ---
    fee_reply: FeeReply,
    /// Every `get_history` answers empty.
    hide_history: bool,
    /// `get_history` answers empty for these scripthashes only.
    hide_history_for: HashSet<String>,
    /// `get_history` answers a protocol error for these scripthashes.
    poison_scripthashes: HashSet<String>,
    /// `get_history` AND `get_balance` answer a protocol error (with this message) for everything.
    poison_all_history: Option<String>,
    /// `transaction.get` answers "unknown" for these txids even though the server holds them.
    unknown_txids: HashSet<String>,
    /// `transaction.get` answers the key's request with the bytes of the value's transaction.
    swapped_txs: HashMap<String, String>,
    /// `transaction.broadcast` answers a protocol error with this message — but STILL accepts
    /// the tx into the mempool (the "accept but claim failure" lie).
    broadcast_error: Option<String>,
    /// `transaction.broadcast` reports this txid string instead of the real one.
    broadcast_reported_txid: Option<String>,
    /// D107: what `blockchain.relayfee` answers (BTC/kB); `None` = the method is unknown
    /// (deprecated in Electrum protocol 1.6 — two bundled servers refuse it).
    relay_fee: Option<f64>,
    /// Header served for a height instead of the real one (`block.header`, `block.headers`,
    /// and the subscription when it is the tip).
    header_override: HashMap<usize, Header>,
    /// Header served to bdk ONLY — by the single-header `block.header` call (the header it
    /// validates an inclusion proof against) and inside the `block.headers` batch of exactly
    /// [`BDK_CHECKPOINT_FETCH`] headers bdk requests to build its local checkpoint chain —
    /// while the `block.headers` batch the header check verifies (a different count) and
    /// the subscription stay honest. The H1 forgery: a server that answers the wallet
    /// library's calls with a forged block and the verifier's calls with the real chain.
    anchor_header_override: HashMap<usize, Header>,
    /// `headers.subscribe` reports this height instead of the real tip height.
    subscribe_height_override: Option<serde_json::Value>,
    /// `headers.subscribe` serves this header instead of the tip's.
    subscribe_header_override: Option<Header>,
    /// `block.headers` batches drop their last header.
    headers_batch_short: bool,
    /// History reports `txid` at `height` and `get_merkle` "proves" it with an empty branch —
    /// a claim that only validates when the header's merkle root IS the txid.
    claimed_heights: HashMap<String, usize>,
    /// Sleep this long before every reply.
    response_delay_ms: u64,
    /// While `Some` and closed, `transaction.broadcast` blocks until the gate opens.
    broadcast_gate: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// While `Some` and closed, `server.ping` — the first call a broadcast connection makes,
    /// BEFORE any lease — blocks until the gate opens: "the pass is stuck in connection
    /// setup" (audit 2026-09-07 F02/F04).
    ping_gate: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// A `server.ping` reached the gate (set whether or not it is open).
    ping_entered: bool,
}

impl HostileChain {
    fn new() -> Self {
        Self::for_network(Network::Regtest)
    }
    /// A chain rooted at `network`'s REAL genesis (bdk's wallet checkpoint must agree with
    /// height 0) whose later blocks are still ground at the regtest target — exactly what a
    /// fake mainnet server can afford.
    fn for_network(network: Network) -> Self {
        let genesis = bdk_wallet::bitcoin::constants::genesis_block(network).header;
        Self {
            headers: vec![genesis],
            blocks: vec![Vec::new()],
            txs: Default::default(),
            mempool: Default::default(),
            sent: Vec::new(),
            broadcast_calls: 0,
            requests: Vec::new(),
            history_queries: Vec::new(),
            tx_queries: Vec::new(),
            merkle_queries: Vec::new(),
            fee_reply: FeeReply::Value(-1.0),
            hide_history: false,
            hide_history_for: Default::default(),
            poison_scripthashes: Default::default(),
            poison_all_history: None,
            unknown_txids: Default::default(),
            swapped_txs: Default::default(),
            broadcast_error: None,
            relay_fee: None,
            broadcast_reported_txid: None,
            header_override: Default::default(),
            anchor_header_override: Default::default(),
            subscribe_height_override: None,
            subscribe_header_override: None,
            headers_batch_short: false,
            claimed_heights: Default::default(),
            response_delay_ms: 0,
            broadcast_gate: None,
            ping_gate: None,
            ping_entered: false,
        }
    }
    fn tip(&self) -> usize {
        self.headers.len() - 1
    }
    fn header_at(&self, h: usize) -> Option<Header> {
        self.header_override.get(&h).copied().or_else(|| self.headers.get(h).copied())
    }
    fn add_tx(&mut self, hex: &str) -> String {
        let tx: bdk_wallet::bitcoin::Transaction =
            bdk_wallet::bitcoin::consensus::encode::deserialize(&hex::decode(hex).unwrap()).unwrap();
        let txid = tx.compute_txid().to_string();
        self.txs.insert(txid.clone(), tx);
        self.mempool.insert(txid.clone());
        txid
    }
    /// Mine one block holding `txid` (or an empty one): real PoW under the regtest target.
    fn mine(&mut self, txid: Option<&str>) -> usize {
        use bdk_wallet::bitcoin::block::Version;
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{CompactTarget, TxMerkleNode, Txid};
        use std::str::FromStr;
        let merkle_root = match txid {
            Some(t) => TxMerkleNode::from_raw_hash(Txid::from_str(t).unwrap().to_raw_hash()),
            None => TxMerkleNode::all_zeros(),
        };
        let mut h = Header {
            version: Version::TWO,
            prev_blockhash: self.headers.last().unwrap().block_hash(),
            merkle_root,
            // Current block times (an hour ago, one second per block): a tip years in the
            // past is a server still catching up, and D122 holds every send to one.
            time: (now_unix() - 3600) as u32 + self.headers.len() as u32,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        while h.validate_pow(h.target()).is_err() {
            h.nonce += 1;
        }
        self.headers.push(h);
        self.blocks.push(txid.map(|t| vec![t.to_string()]).unwrap_or_default());
        if let Some(t) = txid {
            self.mempool.remove(t);
        }
        self.tip()
    }
    /// Drop the last `n` blocks; their transactions return to the mempool.
    fn reorg(&mut self, n: usize) {
        for _ in 0..n {
            self.headers.pop();
            for t in self.blocks.pop().unwrap_or_default() {
                self.mempool.insert(t);
            }
        }
    }
    /// The server "never heard of" this tx: gone from its index, blocks, and mempool.
    fn forget_tx(&mut self, txid: &str) {
        self.txs.remove(txid);
        self.mempool.remove(txid);
        for b in &mut self.blocks {
            b.retain(|t| t != txid);
        }
    }
    fn height_of(&self, txid: &str) -> Option<usize> {
        self.blocks.iter().position(|b| b.iter().any(|t| t == txid))
    }
    /// Forge the tip header so it fails its own proof-of-work (nonce ground to FAIL).
    fn forge_tip_without_pow(&mut self) {
        let mut h = self.headers[self.tip()];
        while h.validate_pow(h.target()).is_ok() {
            h.nonce = h.nonce.wrapping_add(1);
        }
        self.header_override.insert(self.tip(), h);
    }
    /// Forge the tip header so it does not link to its parent (PoW re-ground so the failure is
    /// the linkage, not the work).
    fn forge_tip_broken_link(&mut self) {
        use bdk_wallet::bitcoin::hashes::Hash;
        let mut h = self.headers[self.tip()];
        h.prev_blockhash = bdk_wallet::bitcoin::BlockHash::all_zeros();
        while h.validate_pow(h.target()).is_err() {
            h.nonce = h.nonce.wrapping_add(1);
        }
        self.header_override.insert(self.tip(), h);
    }
    /// A PoW-valid header at the tip height that is NOT the batch's last header (subscribe
    /// disagrees with `block.headers`).
    fn forge_subscribe_mismatch(&mut self) {
        let mut h = self.headers[self.tip()];
        h.time += 1;
        while h.validate_pow(h.target()).is_err() {
            h.nonce = h.nonce.wrapping_add(1);
        }
        self.subscribe_header_override = Some(h);
    }
    /// H1: claim `txid` is in block `h` and serve — for the anchor fetch only — a header at
    /// `h` whose merkle root IS the txid (so the empty-branch proof validates), linking to
    /// the real parent and ground to the regtest target, i.e. everything bdk checks. The
    /// honest batch still serves the real header at `h`.
    fn forge_anchor_header(&mut self, h: usize, txid: &str) {
        use bdk_wallet::bitcoin::block::Version;
        use bdk_wallet::bitcoin::{CompactTarget, TxMerkleNode, Txid};
        use std::str::FromStr;
        let mut hdr = Header {
            version: Version::TWO,
            prev_blockhash: self.headers[h - 1].block_hash(),
            merkle_root: TxMerkleNode::from_raw_hash(Txid::from_str(txid).unwrap().to_raw_hash()),
            time: self.headers[h].time + 7,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        while hdr.validate_pow(hdr.target()).is_err() {
            hdr.nonce += 1;
        }
        assert_ne!(hdr.block_hash(), self.headers[h].block_hash());
        self.anchor_header_override.insert(h, hdr);
        self.claimed_heights.insert(txid.to_string(), h);
    }
    fn clear_forgeries(&mut self) {
        self.header_override.clear();
        self.anchor_header_override.clear();
        self.subscribe_header_override = None;
        self.subscribe_height_override = None;
        self.headers_batch_short = false;
        self.claimed_heights.clear();
    }
    /// Electrum-style history for a scripthash: every known tx paying the script or spending
    /// an output that pays it; height 0 = mempool (subject to the lying knobs).
    fn history(&self, sh: &str) -> Vec<(String, i32)> {
        if self.hide_history || self.hide_history_for.contains(sh) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (txid, tx) in &self.txs {
            let pays = tx.output.iter().any(|o| scripthash_of_script(&o.script_pubkey) == sh);
            let spends = tx.input.iter().any(|i| {
                self.txs
                    .get(&i.previous_output.txid.to_string())
                    .and_then(|p| p.output.get(i.previous_output.vout as usize))
                    .map(|o| scripthash_of_script(&o.script_pubkey) == sh)
                    .unwrap_or(false)
            });
            if pays || spends {
                let h = self
                    .claimed_heights
                    .get(txid)
                    .copied()
                    .or_else(|| self.height_of(txid))
                    .map(|h| h as i32)
                    .unwrap_or(0);
                out.push((txid.clone(), h));
            }
        }
        out.sort_by_key(|(t, h)| (if *h == 0 { i32::MAX } else { *h }, t.clone()));
        out
    }
}

/// `bdk_electrum`'s `CHAIN_SUFFIX_LENGTH`: the checkpoint fetch asks for exactly this many
/// headers, which is how the hostile server tells that call from the verifier's.
const BDK_CHECKPOINT_FETCH: usize = 8;

type SharedChain = Arc<Mutex<HostileChain>>;

fn shared<T>(v: T) -> Arc<Mutex<T>> {
    Arc::new(Mutex::new(v))
}

fn hex_of(h: &Header) -> String {
    bdk_wallet::bitcoin::consensus::encode::serialize_hex(h)
}

fn spawn_hostile_chain(chain: SharedChain) -> u16 {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { break };
            let chain = chain.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut conn = conn;
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let Ok(req) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                    let id = req["id"].clone();
                    let method = req["method"].as_str().unwrap_or("").to_string();
                    // A gated broadcast waits OUTSIDE the chain lock (other requests must keep flowing).
                    if method == "blockchain.transaction.broadcast" {
                        let gate = {
                            let mut c = chain.lock().unwrap();
                            c.broadcast_calls += 1;
                            c.broadcast_gate.clone()
                        };
                        if let Some(gate) = gate {
                            let (open, cv) = &*gate;
                            let mut g = open.lock().unwrap();
                            while !*g {
                                g = cv.wait(g).unwrap();
                            }
                        }
                    }
                    // A gated ping holds the connection in its setup phase, outside the lock.
                    if method == "server.ping" {
                        let gate = {
                            let mut c = chain.lock().unwrap();
                            c.ping_entered = true;
                            c.ping_gate.clone()
                        };
                        if let Some(gate) = gate {
                            let (open, cv) = &*gate;
                            let mut g = open.lock().unwrap();
                            while !*g {
                                g = cv.wait(g).unwrap();
                            }
                        }
                    }
                    let (delay, raw_result, result, error): (u64, Option<String>, serde_json::Value, Option<serde_json::Value>) = {
                        let mut c = chain.lock().unwrap();
                        c.requests.push(method.clone());
                        let delay = c.response_delay_ms;
                        let perr = |code: i64, msg: &str| Some(serde_json::json!({"code": code, "message": msg}));
                        let (raw, result, error) = match method.as_str() {
                            "server.version" => (None, serde_json::json!(["hostile-chain 0.0", "1.4"]), None),
                            "blockchain.headers.subscribe" => {
                                let tip = c.tip();
                                let header = c.subscribe_header_override.unwrap_or_else(|| c.header_at(tip).unwrap());
                                let height = c.subscribe_height_override.clone().unwrap_or_else(|| serde_json::json!(tip));
                                (None, serde_json::json!({"height": height, "hex": hex_of(&header)}), None)
                            }
                            "blockchain.block.header" => {
                                let h = req["params"][0].as_u64().unwrap_or(u64::MAX) as usize;
                                match c.anchor_header_override.get(&h).copied().or_else(|| c.header_at(h)) {
                                    Some(hdr) => (None, serde_json::json!(hex_of(&hdr)), None),
                                    None => (None, serde_json::Value::Null, perr(1, "height out of range")),
                                }
                            }
                            "blockchain.block.headers" => {
                                let start = req["params"][0].as_u64().unwrap_or(0) as usize;
                                let count = req["params"][1].as_u64().unwrap_or(0) as usize;
                                let end = start.saturating_add(count).min(c.headers.len());
                                let for_bdk = count == BDK_CHECKPOINT_FETCH;
                                let mut hs: Vec<Header> = if start < end {
                                    (start..end).map(|h| {
                                        if for_bdk { c.anchor_header_override.get(&h).copied().or_else(|| c.header_at(h)).unwrap() }
                                        else { c.header_at(h).unwrap() }
                                    }).collect()
                                } else { Vec::new() };
                                if c.headers_batch_short {
                                    hs.pop();
                                }
                                let hex: String = hs.iter().map(hex_of).collect();
                                (None, serde_json::json!({"count": hs.len(), "hex": hex, "max": 2016}), None)
                            }
                            "blockchain.scripthash.get_history" => {
                                let sh = req["params"][0].as_str().unwrap_or("");
                                c.history_queries.push(sh.to_string());
                                if let Some(msg) = &c.poison_all_history {
                                    (None, serde_json::Value::Null, perr(1, msg))
                                } else if c.poison_scripthashes.contains(sh) {
                                    (None, serde_json::Value::Null, perr(1, "poisoned script (test)"))
                                } else {
                                    (None, serde_json::json!(c.history(sh).iter().map(|(t, h)|
                                        serde_json::json!({"height": h, "tx_hash": t})).collect::<Vec<_>>()), None)
                                }
                            }
                            "blockchain.scripthash.get_balance" => {
                                if let Some(msg) = &c.poison_all_history {
                                    (None, serde_json::Value::Null, perr(1, msg))
                                } else {
                                    (None, serde_json::json!({"confirmed": 0, "unconfirmed": 0}), None)
                                }
                            }
                            "blockchain.transaction.get" => {
                                let txid = req["params"][0].as_str().unwrap_or("");
                                c.tx_queries.push(txid.to_string());
                                let served = c.swapped_txs.get(txid).map(String::as_str).unwrap_or(txid);
                                match c.txs.get(served) {
                                    Some(tx) if !c.unknown_txids.contains(txid) =>
                                        (None, serde_json::json!(bdk_wallet::bitcoin::consensus::encode::serialize_hex(tx)), None),
                                    _ => (None, serde_json::Value::Null, perr(2, "No such mempool or blockchain transaction")),
                                }
                            }
                            "blockchain.transaction.get_merkle" => {
                                let txid = req["params"][0].as_str().unwrap_or("");
                                c.merkle_queries.push(txid.to_string());
                                let h = req["params"][1].as_u64().unwrap_or(u64::MAX) as usize;
                                let claimed = c.claimed_heights.get(txid).copied() == Some(h);
                                if claimed || c.blocks.get(h).map(|b| b.iter().any(|t| t == txid)).unwrap_or(false) {
                                    (None, serde_json::json!({"block_height": h, "merkle": [], "pos": 0}), None)
                                } else {
                                    (None, serde_json::Value::Null, perr(1, "tx not in that block"))
                                }
                            }
                            "blockchain.transaction.broadcast" => {
                                let hex = req["params"][0].as_str().unwrap_or("").to_string();
                                let txid = c.add_tx(&hex);
                                c.sent.push(txid.clone());
                                if let Some(msg) = c.broadcast_error.clone() {
                                    (None, serde_json::Value::Null, perr(1, &msg))
                                } else {
                                    let reported = c.broadcast_reported_txid.clone().unwrap_or(txid);
                                    (None, serde_json::json!(reported), None)
                                }
                            }
                            "blockchain.relayfee" => match c.relay_fee {
                                Some(v) => (None, serde_json::json!(v), None),
                                None => (None, serde_json::Value::Null, perr(-32601, "unknown method \"blockchain.relayfee\"")),
                            },
                            "blockchain.estimatefee" => match c.fee_reply.clone() {
                                FeeReply::Value(v) => (None, serde_json::json!(v), None),
                                FeeReply::Raw(s) => (Some(s), serde_json::Value::Null, None),
                            },
                            _ => (None, serde_json::Value::Null, None),
                        };
                        (delay, raw, result, error)
                    };
                    if delay > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(delay));
                    }
                    let resp = match (raw_result, error) {
                        (Some(raw), _) => format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{raw}}}"),
                        (None, Some(e)) => serde_json::json!({"jsonrpc": "2.0", "id": id, "error": e}).to_string(),
                        (None, None) => serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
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

// ---------------------------------------------------------------------------------------
// Fake Tor: a SOCKS5 proxy that forwards to the requested host, and a scripted control port.
// (Copied from the scheduler unit tests — not importable from an integration test.)
// ---------------------------------------------------------------------------------------

fn spawn_fake_socks5() -> String {
    spawn_fake_socks5_recording().0
}

/// A fake SOCKS5 proxy that also speaks RFC 1929 username/password auth and records the
/// username of every stream that offered one (D60: stream isolation = fresh credentials per
/// broadcast connection). Streams that offer no auth are recorded as "".
fn spawn_fake_socks5_recording() -> (String, Arc<Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_ret = seen.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut c) = conn else { break };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut g = [0u8; 2];
                if c.read_exact(&mut g).is_err() { return; }
                let mut methods = vec![0u8; g[1] as usize];
                if c.read_exact(&mut methods).is_err() { return; }
                if methods.contains(&0x02) {
                    // Username/password sub-negotiation (RFC 1929): record the username.
                    if c.write_all(&[0x05, 0x02]).is_err() { return; }
                    let mut v = [0u8; 2];
                    if c.read_exact(&mut v).is_err() { return; }
                    let mut user = vec![0u8; v[1] as usize];
                    if c.read_exact(&mut user).is_err() { return; }
                    let mut pl = [0u8; 1];
                    if c.read_exact(&mut pl).is_err() { return; }
                    let mut pass = vec![0u8; pl[0] as usize];
                    if c.read_exact(&mut pass).is_err() { return; }
                    seen.lock().unwrap().push(String::from_utf8_lossy(&user).to_string());
                    if c.write_all(&[0x01, 0x00]).is_err() { return; }
                } else {
                    seen.lock().unwrap().push(String::new());
                    if c.write_all(&[0x05, 0x00]).is_err() { return; }
                }
                let mut head = [0u8; 4];
                if c.read_exact(&mut head).is_err() { return; }
                let host = match head[3] {
                    0x01 => { let mut b = [0u8; 4]; c.read_exact(&mut b).unwrap(); std::net::Ipv4Addr::from(b).to_string() }
                    0x03 => { let mut l = [0u8; 1]; c.read_exact(&mut l).unwrap(); let mut b = vec![0u8; l[0] as usize]; c.read_exact(&mut b).unwrap(); String::from_utf8_lossy(&b).to_string() }
                    0x04 => { let mut b = [0u8; 16]; c.read_exact(&mut b).unwrap(); std::net::Ipv6Addr::from(b).to_string() }
                    _ => return,
                };
                let mut pb = [0u8; 2];
                c.read_exact(&mut pb).unwrap();
                let port = u16::from_be_bytes(pb);
                let Ok(upstream) = std::net::TcpStream::connect((host.as_str(), port)) else {
                    let _ = c.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                    return;
                };
                if c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).is_err() { return; }
                let mut a = c.try_clone().unwrap();
                let mut b = upstream.try_clone().unwrap();
                std::thread::spawn(move || { let _ = std::io::copy(&mut a, &mut b); });
                let mut c2 = c;
                let mut up2 = upstream;
                let _ = std::io::copy(&mut up2, &mut c2);
            });
        }
    });
    (addr, seen_ret)
}

/// A scripted Tor control port: `auth_reply` to AUTHENTICATE, `250 OK` to NEWNYM, records
/// every command line.
fn spawn_fake_control(auth_reply: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { break };
            let seen = seen2.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut conn = conn;
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) { Ok(0) | Err(_) => break, Ok(_) => {} }
                    let l = line.trim_end().to_string();
                    let reply = if l.starts_with("AUTHENTICATE") { auth_reply }
                        else if l.starts_with("SIGNAL NEWNYM") { "250 OK\r\n" }
                        else { "510 Unrecognized command\r\n" };
                    seen.lock().unwrap().push(l);
                    if conn.write_all(reply.as_bytes()).is_err() { break; }
                }
            });
        }
    });
    (addr, seen)
}

// ---------------------------------------------------------------------------------------
// Rig: the real router over a temp vault, on any network, over any transport.
// ---------------------------------------------------------------------------------------

struct Rig {
    base: String,
    tok: String,
    state: Arc<AppState>,
    db_path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

struct Transport<'a> {
    socks: Option<&'a str>,
    control: Option<&'a str>,
    auth_kind: &'a str,
    /// D60/D62: the broadcast pool (comma-separated URLs, reached through `socks`); reads
    /// stay on the node.
    broadcast: Option<&'a str>,
}
const DIRECT: Transport<'static> = Transport { socks: None, control: None, auth_kind: "none", broadcast: None };

async fn start_rig(network: Network, electrum_port: u16, transport: Transport<'_>) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("t.db");
    let store = Store::open(&db_path, "pw").unwrap();
    let tok = AppState::fresh_token();
    let tor = transport.socks.is_some();
    let state = Arc::new(AppState::new(
        store,
        network,
        tok.clone(),
        server::ChainSettings {
            electrum_url: Some(format!("tcp://127.0.0.1:{electrum_port}")),
            tor_enabled: Some(tor),
            clearnet_ack: false,
            tor_control_addr: transport.control.map(|s| s.to_string()),
            tor_auth_kind: Some(transport.auth_kind.to_string()),
            tor_socks5: transport.socks.map(|s| s.to_string()),
            electrum_local: false,
            broadcast_pool: transport.broadcast.map(|s| s.split(',').map(|u| u.trim().to_string()).collect()).unwrap_or_default(),
            node_private_broadcast: false,
        },
    ));
    let app = common::router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    Rig { base: format!("http://127.0.0.1:{port}"), tok, state, db_path, _dir: dir }
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

async fn api_get(rig: &Rig, path: &str) -> serde_json::Value {
    client().get(format!("{}/api/{path}", rig.base)).header("x-longship-token", &rig.tok)
        .send().await.unwrap().json().await.unwrap()
}
async fn api_post(rig: &Rig, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
    let r = client().post(format!("{}/api/{path}", rig.base)).header("x-longship-token", &rig.tok)
        .json(&body).send().await.unwrap();
    let st = r.status().as_u16();
    let text = r.text().await.unwrap_or_default();
    (st, serde_json::from_str(&text).unwrap_or(serde_json::json!({"raw": text})))
}

async fn import_wallets(rig: &Rig, old: &str, new: &str) {
    for (role, xpub) in [("old", old), ("new", new)] {
        let (st, v) = api_post(rig, &format!("wallets/{role}/import"),
            serde_json::json!({"xpub": xpub, "script_type": "wpkh", "label": null})).await;
        assert_eq!(st, 200, "import {role}: {v}");
    }
}

fn events_of(state: &Arc<AppState>, kind: &str) -> i64 {
    let s = state.store_guard().unwrap();
    s.conn().query_row("SELECT count(*) FROM events WHERE kind=?1", [kind], |r| r.get(0)).unwrap()
}
fn event_details(state: &Arc<AppState>, kind: &str) -> Vec<String> {
    let s = state.store_guard().unwrap();
    let mut stmt = s.conn().prepare("SELECT detail FROM events WHERE kind=?1 ORDER BY id").unwrap();
    let v: Vec<String> = stmt.query_map([kind], |r| r.get::<_, Option<String>>(0)).unwrap()
        .filter_map(|r| r.ok()).map(|d| d.unwrap_or_default()).collect();
    v
}
/// (state, txid, live lease count)
fn window_of(state: &Arc<AppState>, id: i64) -> (i64, i64) {
    let s = state.store_guard().unwrap();
    s.conn().query_row("SELECT not_before, not_after FROM planned_txs WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
}

fn tx_row(state: &Arc<AppState>, id: i64) -> (String, Option<String>, i64) {
    let s = state.store_guard().unwrap();
    s.conn().query_row(
        "SELECT state, txid, (SELECT count(*) FROM broadcast_leases WHERE planned_tx_id=?1)
         FROM planned_txs WHERE id=?1",
        [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
}
/// (state, confirmations, confirmed_height)
fn tx_watch(state: &Arc<AppState>, id: i64) -> (String, i64, Option<i64>) {
    let s = state.store_guard().unwrap();
    s.conn().query_row(
        "SELECT state, confirmations, confirmed_height FROM planned_txs WHERE id=?1",
        [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
}
fn strikes_of(state: &Arc<AppState>, id: i64) -> i64 {
    let s = state.store_guard().unwrap();
    s.conn().query_row("SELECT broadcast_failures FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap()
}
fn signed_blobs(state: &Arc<AppState>, id: i64) -> i64 {
    let s = state.store_guard().unwrap();
    s.conn().query_row("SELECT count(*) FROM psbts WHERE planned_tx_id=?1 AND kind='signed'", [id], |r| r.get(0)).unwrap()
}
fn plan_tx_ids(state: &Arc<AppState>) -> Vec<i64> {
    let s = state.store_guard().unwrap();
    let ids: Vec<i64> = s.conn().prepare("SELECT id FROM planned_txs ORDER BY seq").unwrap()
        .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
    ids
}
fn count(state: &Arc<AppState>, sql: &str) -> i64 {
    let s = state.store_guard().unwrap();
    s.conn().query_row(sql, [], |r| r.get(0)).unwrap()
}
fn utxo_rows(state: &Arc<AppState>) -> Vec<(String, i64)> {
    let s = state.store_guard().unwrap();
    let mut stmt = s.conn().prepare("SELECT outpoint, spent_in_plan FROM utxos ORDER BY outpoint").unwrap();
    let v: Vec<(String, i64)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
        .filter_map(|r| r.ok()).collect();
    v
}

/// Poll `f` (a store read) up to `secs` seconds.
async fn wait_until(what: &str, secs: u64, f: impl Fn() -> bool) {
    for _ in 0..(secs * 4) {
        if f() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("timed out after {secs}s waiting for: {what}");
}

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// Build a minimal real transaction: `inputs` as (txid, vout), `outputs` as (address, sats).
fn make_raw_tx(inputs: &[(&str, u32)], outputs: &[(String, u64)]) -> (String, String) {
    use bdk_wallet::bitcoin::{absolute, transaction, Address, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
    use std::str::FromStr;
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: inputs.iter().map(|(txid, vout)| TxIn {
            previous_output: OutPoint::new(txid.parse().unwrap(), *vout),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::default(),
        }).collect(),
        output: outputs.iter().map(|(addr, sats)| TxOut {
            value: Amount::from_sat(*sats),
            script_pubkey: Address::from_str(addr).unwrap().assume_checked().script_pubkey(),
        }).collect(),
    };
    (tx.compute_txid().to_string(), bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx))
}

/// A coinbase-shaped funding tx paying `addr` (bdk skips prevout fetching for coinbases).
fn coinbase_to(addr: &str, sats: u64, tag: u8) -> (String, String) {
    use bdk_wallet::bitcoin::{absolute, transaction, Address, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
    use std::str::FromStr;
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x01, tag]),
            sequence: Sequence::MAX,
            witness: Witness::default(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: Address::from_str(addr).unwrap().assume_checked().script_pubkey(),
        }],
    };
    (tx.compute_txid().to_string(), bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx))
}

/// Fund `addr` with a mined coinbase on the hostile chain. Returns the funding txid.
fn fund(chain: &SharedChain, addr: &str, sats: u64, tag: u8) -> String {
    let (txid, hex) = coinbase_to(addr, sats, tag);
    let mut c = chain.lock().unwrap();
    c.add_tx(&hex);
    c.mine(Some(&txid));
    txid
}

/// Put the plan's tx `id` into `signed` with a real raw tx paying its spec outputs, an open
/// window, and the txid persisted (as the sign paths do). Returns (txid, hex).
fn seed_signed_with_real_tx(state: &Arc<AppState>, id: i64, prev_txid: &str) -> (String, String) {
    let s = state.store_guard().unwrap();
    let spec: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
    let v: serde_json::Value = serde_json::from_str(&spec).unwrap();
    let outs: Vec<(String, u64)> = v["outputs"].as_array().unwrap().iter().map(|o| (
        o["to_address"].as_str().unwrap().to_string(), o["amount_sats"].as_u64().unwrap())).collect();
    let (txid, hex) = make_raw_tx(&[(prev_txid, 0)], &outs);
    let now = now_unix();
    s.conn().execute(
        "UPDATE planned_txs SET state='signed', txid=?1, not_before=?2, not_after=?3 WHERE id=?4",
        rusqlite::params![txid, now - 10, now + 3600, id]).unwrap();
    s.conn().execute(
        "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', ?2)",
        rusqlite::params![id, hex]).unwrap();
    // A hand-set open window models a plan whose Start was pressed (D55): the scheduler
    // drives only started plans, so the rig stamps the plan started as of its creation.
    s.conn().execute(
        "UPDATE plans SET started_at = COALESCE(started_at, created_at)
         WHERE id = (SELECT plan_id FROM planned_txs WHERE id = ?1)", [id]).unwrap();
    (txid, hex)
}

/// The common opening: fund old(0) → route sync → one-tx plan → signed. Returns
/// (funding txid, planned tx id, our txid).
async fn funded_signed_plan(rig: &Rig, chain: &SharedChain, tag: u8) -> (String, i64, String) {
    import_wallets(rig, TPUB_OLD, TPUB_NEW).await;
    let funding = fund(chain, &old_address(0), 500_000, tag);
    let (st, v) = api_post(rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 1, "{v}");
    let (st, v) = api_post(rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["tx_count"], 1, "{v}");
    let id = plan_tx_ids(&rig.state)[0];
    let (txid, _hex) = seed_signed_with_real_tx(&rig.state, id, &funding);
    (funding, id, txid)
}

async fn tick(rig: &Rig) -> (u16, serde_json::Value) {
    api_post(rig, "engine/tick", serde_json::json!({})).await
}

// =======================================================================================
// 0. Multi-account import — BIP44 account discovery against a lying server (R10 / #14)
// =======================================================================================

/// A deterministic REGTEST seed as a device: answers any `m/purpose'/coin'/account'` path
/// with the real key below the seed and the real master fingerprint, and records every path
/// it was asked for (so a test can prove the discovery stopped where it says it did).
struct SeedDevice {
    seed_byte: u8,
    asked: Arc<Mutex<Vec<String>>>,
}
impl SeedDevice {
    fn master(&self) -> bdk_wallet::bitcoin::bip32::Xpriv {
        bdk_wallet::bitcoin::bip32::Xpriv::new_master(bdk_wallet::bitcoin::Network::Regtest, &[self.seed_byte; 32]).unwrap()
    }
    fn fingerprint(&self) -> String {
        self.master().fingerprint(&bdk_wallet::bitcoin::secp256k1::Secp256k1::new()).to_string()
    }
    fn xpub_at(&self, path: &str) -> String {
        use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpub};
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
        let p: DerivationPath = path.parse().unwrap();
        Xpub::from_priv(&secp, &self.master().derive_priv(&secp, &p).unwrap()).to_string()
    }
    fn account(&self, k: u32) -> String {
        self.xpub_at(&format!("m/84'/1'/{k}'"))
    }
}
impl server::DeviceXpubSource for SeedDevice {
    fn account_xpub(&mut self, path: &str, _network: Network, _show_display: bool) -> Result<(String, String), String> {
        self.asked.lock().unwrap().push(path.to_string());
        Ok((self.xpub_at(path), self.fingerprint()))
    }
}

/// R10 / decision #14 against the hostile chain. Accounts 0 and 1 of one seed are funded;
/// the server HIDES account 1's history. Whole-wallet discovery (the server-driven loop,
/// `import_wallet_trezor_with`) stops at account 1 and says so — nothing is imported for it,
/// and the device was never asked for account 2; the page-driven half (`/discover`) gives
/// the same verdict per probe. The *specific* import of account 1 goes through regardless
/// (the user overrides the server's silence). With an honest server the discovery imports
/// accounts 0 and 1 and stops at 2; the sync finds coins on both rows; a plan spends each
/// coin in its own tx and every built PSBT carries its OWN account's derivation path
/// (`…/84'/1'/1'/0/0` for the account-1 coin — the signing lookup is by wallet row); a plan
/// scoped to account 0 and its successor for account 1 draw disjoint destination addresses
/// with the freshness check `checked`.
#[tokio::test]
async fn whole_wallet_discovery_stops_at_the_first_unused_account_and_specific_mode_overrides_the_servers_silence() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let asked = shared(Vec::new());
    let dev = || SeedDevice { seed_byte: 0x41, asked: asked.clone() };
    let d = dev();
    let (fp, a0, a1, a2) = (d.fingerprint(), d.account(0), d.account(1), d.account(2));
    let addr = |xpub: &str, i: u32| wallet::derive_addresses(wallet::ScriptType::Wpkh, xpub, Network::Regtest, &[0], i, 1).unwrap()[0].clone();
    let f0 = fund(&chain, &addr(&a0, 0), 500_000, 0x51);
    let f1 = fund(&chain, &addr(&a1, 0), 400_000, 0x52);
    // The lie: account 1's funded address has no history as far as the server says.
    chain.lock().unwrap().hide_history_for.insert(scripthash_of_address(&addr(&a1, 0)));
    // The destination.
    let (st, v) = api_post(&rig, "wallets/new/import", serde_json::json!({"xpub": TPUB_NEW, "script_type": "wpkh"})).await;
    assert_eq!(st, 200, "{v}");

    let discover = |req: serde_json::Value| {
        let state = rig.state.clone();
        let dev = dev();
        async move {
            let req: server::ImportXpubReq = serde_json::from_value(req).unwrap();
            server::import_wallet_trezor_with(state, "old".into(), req, Box::new(dev)).await
                .map(|j| serde_json::to_value(j.0).unwrap())
                .map_err(|e| e.message)
        }
    };
    // 1. Whole-wallet discovery under the lie: account 0 imported, stopped at 1, cap 20;
    //    the device was asked for accounts 0 and 1 only.
    let v = discover(serde_json::json!({"xpub": "", "script_type": "wpkh", "discover_accounts": true})).await.unwrap();
    assert_eq!(v["descriptors"], 1, "{v}");
    assert_eq!(v["discovery"], serde_json::json!([{"script_type": "wpkh", "imported": [0], "stopped_at": 1, "cap": 20}]), "{v}");
    assert_eq!(v["captured"][0]["account"], 0);
    assert_eq!(asked.lock().unwrap().as_slice(), ["m/84'/1'/0'", "m/84'/1'/1'"], "stopped: account 2 never fetched");
    let active_accounts = || -> Vec<u32> {
        let s = rig.state.store_guard().unwrap();
        let out: Vec<u32> = s.conn().prepare("SELECT account FROM wallets WHERE role='old' AND active=1 ORDER BY account").unwrap()
            .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        out
    };
    assert_eq!(active_accounts(), vec![0], "nothing imported for the hidden account");
    let ws = api_get(&rig, "wallets").await;
    let source = ws.as_array().unwrap().iter().find(|w| w["role"] == "old").unwrap();
    assert_eq!(source["device"], "trezor", "the server's own USB drives a Trezor only: {source}");
    let ev = event_details(&rig.state, "wallet.imported_trezor");
    assert!(ev.last().unwrap().contains("discovery=wpkh:0/stop@1"), "{ev:?}");

    // 2. The page-driven half gives the same verdict per probe (and refuses a mislabelled key).
    let (st, v) = api_post(&rig, "wallets/old/discover", serde_json::json!({"fingerprint": fp, "accounts": [
        {"script_type": "wpkh", "account": 0, "xpub": a0}, {"script_type": "wpkh", "account": 1, "xpub": a1}, {"script_type": "wpkh", "account": 2, "xpub": a2}]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["account_cap"], 20);
    let e = v["entries"].as_array().unwrap();
    assert_eq!(e.iter().map(|x| (x["account"].as_u64().unwrap(), x["has_history"].as_bool().unwrap())).collect::<Vec<_>>(), [(0, true), (1, false), (2, false)], "{v}");
    assert_eq!(e[0]["used_addresses"], 1, "{v}"); // the hostile chain answers get_balance with 0: history is the stop rule's input, balances are display only
    assert_eq!(e[0]["path"], "m/84'/1'/0'");
    let (st, v) = api_post(&rig, "wallets/old/discover", serde_json::json!({"fingerprint": fp, "accounts": [{"script_type": "wpkh", "account": 0, "xpub": a1}]})).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("account index 1'"), "{v}");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM wallets"), 2, "discovery writes no rows");

    // 3. Specific mode: account 1 is imported although the server says it is unused.
    let (st, v) = api_post(&rig, "wallets/old/import-device", serde_json::json!({"fingerprint": fp, "accounts": [{"script_type": "wpkh", "account": 1, "xpub": a1}]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(active_accounts(), vec![1], "the user's choice replaces the active set");

    // 4. Honest server: both accounts discovered, stopped at 2 (unfunded), two active rows.
    chain.lock().unwrap().hide_history_for.clear();
    asked.lock().unwrap().clear();
    let v = discover(serde_json::json!({"xpub": "", "script_type": "wpkh", "discover_accounts": true})).await.unwrap();
    assert_eq!(v["discovery"], serde_json::json!([{"script_type": "wpkh", "imported": [0, 1], "stopped_at": 2, "cap": 20}]), "{v}");
    assert_eq!(v["replaced"], 1);
    assert_eq!(asked.lock().unwrap().as_slice(), ["m/84'/1'/0'", "m/84'/1'/1'", "m/84'/1'/2'"]);
    assert_eq!(active_accounts(), vec![0, 1]);
    let ids: Vec<i64> = {
        let s = rig.state.store_guard().unwrap();
        let out: Vec<i64> = s.conn().prepare("SELECT id FROM wallets WHERE role='old' AND active=1 ORDER BY account").unwrap()
            .query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        out
    };
    let (id0, id1) = (ids[0], ids[1]);

    // 5. The sync finds a coin on each row; the listing says which account each sits on.
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 2, "{v}");
    let utxos = api_get(&rig, "wallets/old/utxos").await;
    let by_op: HashMap<String, (i64, u64)> = utxos.as_array().unwrap().iter()
        .map(|u| (u["outpoint"].as_str().unwrap().to_string(), (u["wallet_id"].as_i64().unwrap(), u["account"].as_u64().unwrap()))).collect();
    assert_eq!(by_op[&format!("{f0}:0")], (id0, 0));
    assert_eq!(by_op[&format!("{f1}:0")], (id1, 1));

    // 6. One plan over both accounts: one input per tx, and each build carries its OWN
    //    account's derivation path — the signing lookup is by wallet row.
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["tx_count"], 2, "{v}");
    assert!(!v["privacy_notes"].as_str().unwrap().contains("Scope:"), "unscoped = no scope line: {v}");
    for id in plan_tx_ids(&rig.state) {
        let spec: serde_json::Value = {
            let s = rig.state.store_guard().unwrap();
            let t: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
            serde_json::from_str(&t).unwrap()
        };
        let inputs = spec["inputs"].as_array().unwrap();
        assert_eq!(inputs.len(), 1, "exactly one input per tx: {spec}");
        let account = by_op[inputs[0].as_str().unwrap()].1;
        let (st, v) = api_post(&rig, &format!("txs/{id}/build"), serde_json::json!({})).await;
        assert_eq!(st, 200, "build tx {id} (account {account}): {v}");
        let psbt: bdk_wallet::bitcoin::psbt::Psbt = {
            let s = rig.state.store_guard().unwrap();
            let b64: String = s.conn().query_row(
                "SELECT psbt_base64 FROM psbts WHERE planned_tx_id=?1 AND kind='unsigned' ORDER BY id DESC LIMIT 1", [id], |r| r.get(0)).unwrap();
            b64.parse().unwrap()
        };
        let derivations: Vec<String> = psbt.inputs[0].bip32_derivation.values()
            .map(|(f, path)| format!("[{f}/{path}]")).collect();
        assert_eq!(derivations.len(), 1, "{derivations:?}");
        assert_eq!(derivations[0], format!("[{fp}/84'/1'/{account}'/0/0]"), "the input's own account, not account 0");
    }
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");

    // 7. Account by account: plan 1 = account 0, completed; plan 2 = account 1 — disjoint
    //    destination addresses, freshness verified against the (now honest) chain.
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2, "source_wallet_ids": [id0]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["tx_count"], 1);
    assert_eq!(v["address_freshness"], "checked", "{v}");
    assert!(v["privacy_notes"].as_str().unwrap().contains("Scope: 1 of 2 source accounts (wpkh·0)"), "{v}");
    let plan1 = v["plan_id"].as_i64().unwrap();
    let outs = |plan: i64| -> HashSet<String> {
        let s = rig.state.store_guard().unwrap();
        let out: HashSet<String> = s.conn().prepare("SELECT spec FROM planned_txs WHERE plan_id=?1").unwrap()
            .query_map([plan], |r| r.get::<_, String>(0)).unwrap().filter_map(|r| r.ok())
            .flat_map(|t| { let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                v["outputs"].as_array().unwrap().iter().map(|o| o["to_address"].as_str().unwrap().to_string()).collect::<Vec<_>>() })
            .collect();
        out
    };
    let in1: Vec<String> = {
        let s = rig.state.store_guard().unwrap();
        let t: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE plan_id=?1", [plan1], |r| r.get(0)).unwrap();
        serde_json::from_str::<serde_json::Value>(&t).unwrap()["inputs"].as_array().unwrap().iter().map(|i| i.as_str().unwrap().to_string()).collect()
    };
    assert_eq!(in1, vec![format!("{f0}:0")], "account 0's coin only");
    {
        let s = rig.state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='confirmed' WHERE plan_id=?1", [plan1]).unwrap();
        s.conn().execute("UPDATE plans SET status='completed' WHERE id=?1", [plan1]).unwrap();
    }
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2, "source_wallet_ids": [id1]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["address_freshness"], "checked", "{v}");
    let plan2 = v["plan_id"].as_i64().unwrap();
    assert!(outs(plan1).is_disjoint(&outs(plan2)), "successor plans never share a destination address");
    assert!(!outs(plan2).is_empty());
}

// =======================================================================================
// 1. Fee inflation (D31)
// =======================================================================================

/// D31: a hostile 20 000 sat/vB estimate plans at the automatic ceiling (500 sat/vB center,
/// `fee_source: "live-clamped"`, `plan.fee_clamped` naming the raw rate) and every planned
/// band stays within what a 500 sat/vB market's own jitter could produce; malformed
/// estimates (NaN / Infinity / a string / a sentinel / zero / an overflowing number) never
/// become a rate — regtest falls back to the surfaced 5 sat/vB default.
#[tokio::test]
async fn fee_inflation_is_clamped_and_malformed_estimates_fall_back_on_regtest() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    // Three large coins so a fee ratio is meaningful (seeded directly: planning needs no scan).
    {
        let s = rig.state.store_guard().unwrap();
        for (op, sats) in [("aa:0", 5_000_000_000i64), ("bb:0", 3_000_000_000), ("cc:0", 2_000_000_000)] {
            s.conn().execute(
                "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
                 VALUES (?1, 1, 'addr-' || ?1, 'wpkh', ?2, 10)", rusqlite::params![op, sats]).unwrap();
        }
    }
    // The widest band a 500 sat/vB market can produce: center × 1.25 (jitter) × 1.1 (band hi).
    let max_band_hi_at_ceiling = 500.0 * 1.25 * 1.1 + 1e-9;

    // Hostile: 0.2 BTC/kvB = 20 000 sat/vB.
    chain.lock().unwrap().fee_reply = FeeReply::Value(0.2);
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 3})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["fee_source"], "live-clamped", "{v}");
    assert_eq!(v["fee_sat_per_vb"].as_f64().unwrap(), 500.0, "the center is the ceiling: {v}");
    let clamped = event_details(&rig.state, "plan.fee_clamped");
    assert_eq!(clamped.len(), 1);
    assert!(clamped[0].contains("20000.0"), "names the raw rate: {}", clamped[0]);
    let total_in = v["total_input_sats"].as_u64().unwrap();
    let total_fee = v["total_fee_sats"].as_u64().unwrap();
    assert!(total_fee * 1000 < total_in, "hostile plan burns >= 0.1% of the balance: fee {total_fee} of {total_in}");
    {
        let s = rig.state.store_guard().unwrap();
        let mut stmt = s.conn().prepare("SELECT spec FROM planned_txs").unwrap();
        let specs: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        assert!(!specs.is_empty());
        for spec in specs {
            let j: serde_json::Value = serde_json::from_str(&spec).unwrap();
            let lo = j["fee_band_sat_per_vb"][0].as_f64().unwrap();
            let hi = j["fee_band_sat_per_vb"][1].as_f64().unwrap();
            assert!(lo >= 1.0 && lo <= hi, "malformed band ({lo}, {hi})");
            assert!(hi <= max_band_hi_at_ceiling, "band hi {hi} exceeds what a 500 sat/vB market could pay ({max_band_hi_at_ceiling})");
        }
    }
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");

    // Malformed / absurd estimates: none may become a rate. Regtest → surfaced fallback.
    let cases: Vec<(&str, FeeReply)> = vec![
        ("NaN literal", FeeReply::Raw("NaN".into())),
        ("Infinity literal", FeeReply::Raw("Infinity".into())),
        ("negative Infinity literal", FeeReply::Raw("-Infinity".into())),
        ("string", FeeReply::Raw("\"20000\"".into())),
        ("overflowing number", FeeReply::Raw("1e999".into())),
        ("no-estimate sentinel", FeeReply::Value(-1.0)),
        ("zero", FeeReply::Value(0.0)),
        ("negative", FeeReply::Value(-5.0)),
        ("sub-floor (1e-300 BTC/kvB)", FeeReply::Value(1e-300)),
        ("overflowing conversion (1e305 BTC/kvB → +inf sat/vB)", FeeReply::Value(1e305)),
    ];
    for (name, reply) in cases {
        chain.lock().unwrap().fee_reply = reply;
        let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 3})).await;
        assert_eq!(st, 200, "{name}: {v}");
        assert_eq!(v["fee_source"], "fallback", "{name}: must fall back, not trust: {v}");
        assert_eq!(v["fee_sat_per_vb"].as_f64().unwrap(), 5.0, "{name}: {v}");
        let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
        assert_eq!(st, 200, "{name}: reset: {v}");
    }
    // A finite-but-enormous sat/vB rate (1e280 BTC/kvB) is still finite: clamped, never paid.
    chain.lock().unwrap().fee_reply = FeeReply::Value(1e280);
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 3})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["fee_source"], "live-clamped", "{v}");
    assert_eq!(v["fee_sat_per_vb"].as_f64().unwrap(), 500.0, "{v}");
    assert_eq!(events_of(&rig.state, "plan.fee_fallback"), 10, "one fallback event per malformed case");
}

/// D31 / §7 note 59 on MAINNET (Tor backend through an in-process SOCKS5 proxy): no usable
/// estimate → the plan is REFUSED (never silently 5 sat/vB) and nothing is committed; an
/// inflated one → clamped at the automatic ceiling and surfaced.
#[tokio::test]
async fn mainnet_refuses_to_plan_without_a_usable_fee_estimate_and_clamps_inflated_ones() {
    let chain = shared(HostileChain::for_network(Network::Bitcoin));
    let port = spawn_hostile_chain(chain.clone());
    let socks = spawn_fake_socks5();
    let rig = start_rig(Network::Bitcoin, port, Transport { socks: Some(&socks), control: None, auth_kind: "none", broadcast: None }).await;
    let (old_xpub, new_xpub) = (mainnet_account_xpub(MAIN_OLD_SEED), mainnet_account_xpub(MAIN_NEW_SEED));
    import_wallets(&rig, &old_xpub, &new_xpub).await;
    fund(&chain, &address_of(&old_xpub, Network::Bitcoin, 0), 5_000_000_000, 7);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "the fake is reachable through the proxy: {v}");
    assert_eq!(v["utxos"], 1, "{v}");

    for (name, reply) in [
        ("sentinel", FeeReply::Value(-1.0)),
        ("NaN", FeeReply::Raw("NaN".into())),
        ("string", FeeReply::Raw("\"5\"".into())),
        ("sub-floor", FeeReply::Value(1e-300)),
        ("overflow", FeeReply::Value(1e305)),
    ] {
        chain.lock().unwrap().fee_reply = reply;
        let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
        assert_eq!(st, 409, "{name}: mainnet must refuse — as a refusal, not a server failure (D97): {v}");
        let err = v["error"].as_str().unwrap_or("");
        assert!(err.contains("no usable fee estimate") && err.contains("manual fee range"), "{name}: {err}");
        assert_eq!(count(&rig.state, "SELECT count(*) FROM plans"), 0, "{name}: nothing committed");
        assert_eq!(count(&rig.state, "SELECT count(*) FROM addresses"), 0, "{name}: no addresses handed out");
        assert_eq!(count(&rig.state, "SELECT count(*) FROM utxos WHERE spent_in_plan=1"), 0, "{name}: nothing claimed");
    }
    // D97 → D107 (decision #17): a real low-fee market (the canary met 0.382 sat/vB) is not
    // "no estimate", and since D107 it is planned AS IT IS — no longer lifted to a 1 sat/vB
    // floor. Every band starts at the estimate and goes at most +25 % above it.
    chain.lock().unwrap().fee_reply = FeeReply::Value(3.82e-6); // 0.382 sat/vB
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "a sub-1 market plans as it is: {v}");
    assert_eq!(v["fee_source"], "live", "{v}");
    assert!((v["fee_sat_per_vb"].as_f64().unwrap() - 0.382).abs() < 1e-9, "{v}");
    assert_eq!(events_of(&rig.state, "plan.fee_floored"), 0, "nothing is floored any more");
    assert!(event_details(&rig.state, "plan.generated")[0].contains(" dial=2 ") && event_details(&rig.state, "plan.generated")[0].contains(" fee_sat_per_vb=0.382"), "{:?}", event_details(&rig.state, "plan.generated"));
    {
        let s = rig.state.store_guard().unwrap();
        let mut stmt = s.conn().prepare("SELECT spec FROM planned_txs").unwrap();
        let bands: Vec<(f64, f64)> = stmt.query_map([], |r| r.get::<_, String>(0)).unwrap()
            .map(|spec| { let v: serde_json::Value = serde_json::from_str(&spec.unwrap()).unwrap();
                          (v["fee_band_sat_per_vb"][0].as_f64().unwrap(), v["fee_band_sat_per_vb"][1].as_f64().unwrap()) })
            .collect();
        assert!(!bands.is_empty() && bands.iter().all(|(lo, hi)| *lo >= 0.382 - 1e-9 && *hi < 1.0), "every band from the estimate up, under 1 sat/vB: {bands:?}");
    }
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let f = api_get(&rig, "chain/fee").await;
    assert_eq!((f["fee_source"].as_str(), f["fee_sat_per_vb"].as_f64()), (Some("live"), Some(0.382)), "{f}");
    assert!(f.get("floored_from").is_none(), "{f}");
    // The quietest real market: servers report the 0.1 sat/vB minimum relay as
    // 0.09999999999999999 — it is the minimum, not noise, and mainnet plans on it.
    chain.lock().unwrap().fee_reply = FeeReply::Raw("9.999999999999999e-7".into());
    let f = api_get(&rig, "chain/fee").await;
    assert_eq!((f["fee_source"].as_str(), f["fee_sat_per_vb"].as_f64()), (Some("live"), Some(0.1)), "{f}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["fee_source"], "live", "{v}");
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    // A manual range must start at the 0.1 sat/vB minimum relay.
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2, "fee_range_sat_per_vb": [0.05, 0.3]})).await;
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("minimum relay fee"), "{v}");
    // Inflated: clamped, surfaced, committed at the ceiling.
    chain.lock().unwrap().fee_reply = FeeReply::Value(0.5); // 50 000 sat/vB
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["fee_source"], "live-clamped", "{v}");
    assert_eq!(v["fee_sat_per_vb"].as_f64().unwrap(), 500.0, "{v}");
    assert_eq!(v["address_freshness"], "checked", "mainnet never plans unchecked: {v}");
    assert_eq!(events_of(&rig.state, "plan.fee_clamped"), 1);
    let total_in = v["total_input_sats"].as_u64().unwrap();
    let total_fee = v["total_fee_sats"].as_u64().unwrap();
    assert!(total_fee * 1000 < total_in, "fee {total_fee} of {total_in}");
}

/// D65 — the signet finding (D64 addendum 5) replayed against the hostile rig: the node
/// answers a 234.85 sat/vB estimate (signet's skewed estimator, or a server inflating
/// rates UNDER the 500 sat/vB automatic ceiling — audit N10), taken as `fee_source: live`.
/// Six 175 000-sat coins would pay 19 375–32 294 sats each (11–18%): the plan is REFUSED
/// with the numbers, the rate and its source, and both remedies, and nothing is written;
/// a 50 000-sat coin (one output = 25 834 sats, 52%) is skipped and reported by the
/// preview first. A manual range makes the same plan go through with `fee_warning`, the
/// skipped coin counted in the response, the notes and the event log; at the 2–4 sat/vB
/// range the plan was actually regenerated with, every coin moves and the guard is quiet.
#[tokio::test]
async fn live_fee_spike_is_refused_by_the_plan_guard_unless_the_range_is_manual() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    {
        let s = rig.state.store_guard().unwrap();
        for (op, sats) in [("aa:0", 175_000i64), ("bb:0", 175_000), ("cc:0", 175_000), ("dd:0", 175_000),
                           ("ee:0", 175_000), ("ff:0", 175_000), ("small:0", 50_000)] {
            s.conn().execute(
                "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
                 VALUES (?1, 1, 'addr-' || ?1, 'wpkh', ?2, 10)", rusqlite::params![op, sats]).unwrap();
        }
    }
    chain.lock().unwrap().fee_reply = FeeReply::Value(0.0023485); // 234.85 sat/vB
    let f = api_get(&rig, "chain/fee").await;
    assert_eq!(f["fee_source"], "live", "under the ceiling, so trusted as-is: {f}");
    assert!((f["fee_sat_per_vb"].as_f64().unwrap() - 234.85).abs() < 1e-6, "{f}");

    // The preview, fed the rate the UI would pass, already shows both facts.
    let (st, pv) = api_post(&rig, "plan/preview", serde_json::json!({"dial": 3, "fee_sat_per_vb": f["fee_sat_per_vb"]})).await;
    assert_eq!(st, 200, "{pv}");
    let d = &pv["dials"][0];
    assert_eq!((d["skipped_coins"]["count"].as_u64(), d["skipped_coins"]["sats"].as_u64()), (Some(1), Some(50_000)), "{d}");
    assert_eq!(d["skipped_coins"]["uneconomical"]["outpoints"], serde_json::json!(["small:0"]), "{d}");
    assert_eq!(d["skipped_coins"]["unconfirmed"]["count"], 0, "{d}");
    assert_eq!(d["tx_count"], 6, "{d}");
    assert_eq!(d["fee_over_limit"], true, "{d}");

    // Refused: the numbers, the rate and its source, both remedies — and nothing committed.
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 3})).await;
    assert_eq!(st, 400, "{v}");
    let err = v["error"].as_str().unwrap();
    assert!(err.starts_with("refusing to plan: fees of "), "{err}");
    assert!(err.contains("% of the 1050000 sats this plan moves — above the 10% guard (fee rate 234.85 sat/vB, source: live)"), "{err}");
    assert!(err.contains("Set a manual fee range in the Dial step") && err.contains("or wait for lower fees"), "{err}");
    for (what, sql) in [
        ("plans", "SELECT count(*) FROM plans"),
        ("planned txs", "SELECT count(*) FROM planned_txs"),
        ("addresses handed out", "SELECT count(*) FROM addresses"),
        ("coins claimed", "SELECT count(*) FROM utxos WHERE spent_in_plan=1"),
    ] {
        assert_eq!(count(&rig.state, sql), 0, "{what} after a refusal");
    }
    assert_eq!(events_of(&rig.state, "plan.generated") + events_of(&rig.state, "plan.fee_warning") + events_of(&rig.state, "plan.dust_skipped"), 0);

    // The same rate set by hand: allowed, warned, the skipped coin reported everywhere.
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 3, "fee_range_sat_per_vb": [200.0, 270.0]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["fee_source"], "override", "{v}");
    assert_eq!(v["tx_count"], 6, "{v}");
    assert_eq!(v["total_input_sats"], 1_050_000, "{v}");
    assert_eq!((v["skipped_coins"]["count"].as_u64(), v["skipped_coins"]["sats"].as_u64()), (Some(1), Some(50_000)), "{v}");
    assert_eq!(v["skipped_coins"]["uneconomical"], serde_json::json!({"count": 1, "sats": 50_000, "outpoints": ["small:0"]}), "{v}");
    assert_eq!(v["skipped_coins"]["unconfirmed"], serde_json::json!({"count": 0, "sats": 0, "outpoints": []}), "D68: every coin here is confirmed: {v}");
    assert_eq!(v["skipped_dust"], serde_json::json!(["small:0"]), "{v}");
    let w = v["fee_warning"].as_str().unwrap();
    assert!(w.contains("of the 1050000 sats this plan moves — above the 10% guard (fee rate 235 sat/vB, source: override); planned anyway because the fee range was set by hand"), "{w}");
    let fee = v["total_fee_sats"].as_u64().unwrap();
    assert!(fee * 100 > 1_050_000 * 10 && fee * 100 <= 1_050_000 * 20, "fee {fee}: over the guard, within every coin's share");
    let notes = v["privacy_notes"].as_str().unwrap();
    assert!(!notes.contains("skipped") && !notes.contains("Fee warning"), "said once, as the plan's notes: {notes}");
    assert_eq!(events_of(&rig.state, "plan.fee_warning"), 1);
    assert_eq!(events_of(&rig.state, "plan.dust_skipped"), 1);
    assert!(event_details(&rig.state, "plan.dust_skipped")[0].contains("1 coin(s) (50000 sats) uneconomical at 235 sat/vB (override)"));
    assert_eq!(count(&rig.state, "SELECT count(*) FROM utxos WHERE spent_in_plan=1"), 6);
    assert_eq!(count(&rig.state, "SELECT count(*) FROM utxos WHERE outpoint='small:0' AND spent_in_plan=0"), 1, "the skipped coin stays unclaimed");
    // Every planned tx keeps at least 80% of its coin.
    {
        let s = rig.state.store_guard().unwrap();
        let mut stmt = s.conn().prepare("SELECT spec FROM planned_txs").unwrap();
        let specs: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        assert_eq!(specs.len(), 6);
        for spec in specs {
            let j: serde_json::Value = serde_json::from_str(&spec).unwrap();
            let out: u64 = j["outputs"].as_array().unwrap().iter().map(|o| o["amount_sats"].as_u64().unwrap()).sum();
            assert!(out * 100 >= 175_000 * 80, "tx keeps {out} of 175000");
        }
    }

    // Leo's actual remedy that night: 2–4 sat/vB. Everything moves, nothing to warn about.
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 3, "fee_range_sat_per_vb": [2.0, 4.0]})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["tx_count"], 7, "{v}");
    assert_eq!(v["total_input_sats"], 1_100_000, "{v}");
    assert_eq!((v["skipped_coins"]["count"].as_u64(), v["skipped_coins"]["sats"].as_u64()), (Some(0), Some(0)), "{v}");
    assert!(v["fee_warning"].is_null(), "{v}");
    assert!(v["total_fee_sats"].as_u64().unwrap() * 100 < 1_100_000, "under 1%: {v}");
}

// =======================================================================================
// 2. Empty-scan wipe (D43) — through the HEARTBEAT's own sync, not only the route
// =======================================================================================

/// D43 / §7 note 57 on the scheduler's sync: a server that suddenly answers empty
/// histories with success deletes NOTHING — the claimed coin (its tx is in flight) and the
/// unclaimed coin both survive, `chain.scan_suspicious` names the unexplained one; an
/// unclaimed coin is pruned only once a spending transaction is visible; the claimed row
/// survives every scan. Also pins the direction an empty scan moves a CONFIRMING tx: only
/// downwards (back to watched `broadcasting`, hex kept, input claimed) — never anything
/// erasable, and never a confirmation.
#[tokio::test]
async fn heartbeat_never_deletes_claimed_coins_on_an_empty_scan_and_prunes_only_with_a_visible_spender() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    { rig.state.store_guard().unwrap().set_setting("confirm.depth", "3").unwrap(); }
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    let f0 = fund(&chain, &old_address(0), 500_000, 1);
    let f1 = fund(&chain, &old_address(1), 400_000, 2);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["utxos"], 2, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2, "selected_outpoints": [format!("{f0}:0")]})).await;
    assert_eq!(st, 200, "{v}");
    let id = plan_tx_ids(&rig.state)[0];
    let (txid, _) = seed_signed_with_real_tx(&rig.state, id, &f0);
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    assert_eq!(utxo_rows(&rig.state), vec![(format!("{f0}:0"), 1), (format!("{f1}:0"), 0)]);

    // The server goes blank. The heartbeat's sync must refuse it as authoritative.
    chain.lock().unwrap().hide_history = true;
    server::scheduler::spawn(rig.state.clone(), std::time::Duration::from_secs(1));
    wait_until("scan_suspicious", 30, || events_of(&rig.state, "chain.scan_suspicious") >= 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await; // two more blank beats
    assert_eq!(utxo_rows(&rig.state), vec![(format!("{f0}:0"), 1), (format!("{f1}:0"), 0)], "nothing deleted by blank scans");
    assert_eq!(events_of(&rig.state, "chain.scan_suspicious"), 1, "logged once per detail, not per beat");
    assert_eq!(events_of(&rig.state, "wallet.utxos_pruned"), 0);
    assert_eq!(tx_row(&rig.state, id).0, "broadcasting", "blank scan never confirms/strikes");
    let sus = &event_details(&rig.state, "chain.scan_suspicious")[0];
    assert!(sus.contains(&format!("{f1}:0")) && !sus.contains(&format!("{f0}:0")),
        "names the unexplained UNCLAIMED coin only (a claimed row is not even suspicious): {sus}");

    // The server behaves again, and coin 1 is really spent elsewhere (spender visible, mined).
    chain.lock().unwrap().hide_history = false;
    let (spend, spend_hex) = make_raw_tx(&[(&f1, 0)], &[("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_string(), 399_000)]);
    { let mut c = chain.lock().unwrap(); c.add_tx(&spend_hex); c.mine(Some(&spend)); }
    wait_until("unclaimed spent coin pruned", 30, || events_of(&rig.state, "wallet.utxos_pruned") == 1).await;
    assert_eq!(utxo_rows(&rig.state), vec![(format!("{f0}:0"), 1)], "only the explained, unclaimed coin is gone");

    // Our tx lands: confirming 1/3. Then the server goes blank again while it is confirming.
    let mined_at = chain.lock().unwrap().mine(Some(&txid));
    wait_until("confirming", 30, || tx_watch(&rig.state, id).0 == "confirming").await;
    assert_eq!(tx_watch(&rig.state, id), ("confirming".into(), 1, Some(mined_at as i64)));
    chain.lock().unwrap().hide_history = true;
    wait_until("blank view refused for the confirming tx", 30, || event_details(&rig.state, "chain.scan_suspicious").iter().any(|d| d.contains("stays confirming"))).await;
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    let (state_now, confs, _) = tx_watch(&rig.state, id);
    // M8: an empty-but-successful scan is NOT a reorg. The tx stays `confirming` (never
    // demoted on a view that shows neither the tx nor its inputs), never gains depth, is
    // never erasable; input still claimed, signed hex intact.
    assert_eq!(state_now, "confirming", "a blank scan must not demote a confirming tx");
    assert_eq!(confs, 1, "a blank server can never ADD depth");
    assert_eq!(events_of(&rig.state, "tx.reorged"), 0, "no reorg demotion from a blank view");
    assert_eq!(events_of(&rig.state, "tx.confirmed"), 0);
    assert_eq!(utxo_rows(&rig.state), vec![(format!("{f0}:0"), 1)], "input stays claimed");
    assert_eq!(signed_blobs(&rig.state, id), 1, "hex intact");
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "network-exposed either way: {v}");
    // A REAL reorg on an honest, verified chain (our block dropped; the tx is back in the
    // mempool, visible) DOES demote — the coherent view.
    chain.lock().unwrap().hide_history = false;
    { let mut c = chain.lock().unwrap(); c.reorg(1); c.mine(None); assert!(c.mempool.contains(&txid)); }
    wait_until("real reorg demotes to broadcasting", 30, || tx_watch(&rig.state, id).0 == "broadcasting").await;
    assert_eq!(events_of(&rig.state, "tx.reorged"), 1);
    // Honest again → re-mined → confirms at depth.
    { let mut c = chain.lock().unwrap(); c.mine(Some(&txid)); c.mine(None); c.mine(None); }
    wait_until("confirmed at 3/3", 30, || tx_watch(&rig.state, id).0 == "confirmed").await;
    assert_eq!(tx_watch(&rig.state, id).1, 3);
}

// =======================================================================================
// 3. Unknown-tx lie (D42 §7 note 58) + strike policy
// =======================================================================================

/// §7 note 58: a server that answers "unknown tx" for a tx it accepted can neither strike
/// nor re-send it while the history of the tx's own outputs shows it — the tx stays
/// `broadcasting`, no `tx.rebroadcast`, and a broadcast error whose existence check finds
/// the tx in the history is recorded as a broadcast, not a strike. When the server lies on
/// BOTH channels (unknown AND empty history), strikes accrue exactly per the documented
/// policy: one per definitive failure, `failed` at the third — and the signed hex survives.
#[tokio::test]
async fn unknown_tx_lie_never_strikes_a_tx_the_history_shows_and_a_double_lie_strikes_only_per_policy() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 3).await;
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    assert_eq!(chain.lock().unwrap().sent.len(), 1);

    // Lie A: transaction.get says unknown; histories still show the tx.
    chain.lock().unwrap().unknown_txids.insert(txid.clone());
    // Make the re-send look due right now (D108: the first look is 30 min–3 h after the
    // send; the basis is aged past the window). The manual tick runs the whole beat (M5),
    // re-broadcast step included.
    {
        let s = rig.state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET updated_at = strftime('%s','now') - 3 * 3600 - 60 WHERE id=?1", [id]).unwrap();
    }
    for _ in 0..3 {
        let (st, v) = tick(&rig).await;
        assert_eq!(st, 200, "{v}");
    }
    assert_eq!(tx_row(&rig.state, id).0, "broadcasting", "one lying channel cannot move the tx");
    assert_eq!(strikes_of(&rig.state, id), 0);
    assert_eq!(events_of(&rig.state, "tx.rebroadcast"), 0, "the history proves it is out there: no re-send");
    assert_eq!(chain.lock().unwrap().sent.len(), 1, "nothing re-sent");
    assert_eq!(events_of(&rig.state, "tx.broadcast_failed"), 0);
    let rebroadcasts: i64 = count(&rig.state, "SELECT COALESCE(SUM(rebroadcast_count),0) FROM planned_txs");
    assert_eq!(rebroadcasts, 0);

    // Lie A on the strike path: the send errors (server still accepts) while transaction.get
    // says unknown — the output histories prove acceptance → recorded, no strike.
    // Simulate a crash-between-send-and-record so the tx becomes due again.
    {
        let s = rig.state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='signed' WHERE id=?1", [id]).unwrap();
    }
    chain.lock().unwrap().broadcast_error = Some("transaction already in mempool (test lie)".into());
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "history-verified acceptance: {v}");
    assert!(v["strikes"].as_array().unwrap().is_empty(), "{v}");
    assert_eq!(tx_row(&rig.state, id), ("broadcasting".into(), Some(txid.clone()), 0));
    assert_eq!(strikes_of(&rig.state, id), 0);

    // Lie B: both channels lie (unknown + empty history). Definitive "not out there" → strikes
    // per policy: 1, 2, then failed at 3. Never before, never a demotion from broadcasting.
    chain.lock().unwrap().hide_history = true;
    {
        let s = rig.state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='signed' WHERE id=?1", [id]).unwrap();
    }
    for expected in 1..=3u32 {
        let (st, v) = tick(&rig).await;
        assert_eq!(st, 200, "{v}");
        assert!(v["broadcasted"].as_array().unwrap().is_empty(), "strike {expected}: {v}");
        let strikes = v["strikes"].as_array().unwrap();
        assert_eq!(strikes.len(), 1, "strike {expected}: {v}");
        assert!(strikes[0].as_str().unwrap().contains(&format!("strike {expected}")), "{v}");
        let (state_now, _, leases) = tx_row(&rig.state, id);
        assert_eq!(leases, 0, "a definitive failure releases the lease");
        if expected < 3 {
            assert_eq!(state_now, "signed");
            assert_eq!(strikes_of(&rig.state, id), expected as i64);
            assert!(v["marked_failed"].as_array().unwrap().is_empty(), "{v}");
        } else {
            assert_eq!(state_now, "failed", "failed exactly at the documented limit");
            assert_eq!(v["marked_failed"], serde_json::json!([id]), "{v}");
        }
    }
    assert_eq!(events_of(&rig.state, "tx.broadcast_failed"), 1);
    // D92: each of the three failed attempts is in the trail, with where it was handed.
    let attempts = event_details(&rig.state, "tx.broadcast_attempt_failed");
    assert_eq!(attempts.len(), 3, "{attempts:?}");
    for (i, d) in attempts.iter().enumerate() {
        assert!(d.starts_with(&format!("id={id} strike={}/3 handed_to_server=yes via=", i + 1)), "{d}");
        assert!(d.contains(&format!(" failures_before={i} ")) && d.contains(" error="), "{d}");
    }
    assert_eq!(signed_blobs(&rig.state, id), 1, "the signed hex is never deleted by a strike");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM utxos WHERE spent_in_plan=1"), 1, "input still claimed");
    // M1: the row is `failed` by state, but its signed bytes were handed to the server —
    // the durable exposure marker keeps it under the reset gate.
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "a failed-after-exposure row is never erasable on the server's word: {v}");
    assert!(v["error"].as_str().unwrap().contains("handed to the server"), "{v}");
}

/// Post-remediation M1 (was FLAG MEDIUM in e2e-hostile-report.md): a server that ACCEPTS a
/// transaction while answering "error" to the broadcast, "unknown" to `transaction.get`,
/// and empty histories walks the row `signed → failed` in three beats — and that record is
/// now NEVER erasable: the row's signed bytes were handed over (durable `exposed_at`), so
/// `/plan/reset` refuses (and refuses again with an acknowledgment, since no confirmed
/// competing spend of its inputs exists — the only proof of death), the signed hex, txid,
/// input claim and destination handout survive; and when the server finally shows the tx in
/// a verified block, the FAILED row is promoted (`tx.failed_but_mined`), the plan verifies
/// and completes.
#[tokio::test]
async fn flag_server_claimed_failure_must_not_make_a_possibly_relayed_tx_erasable() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 30).await;
    let addresses_before = count(&rig.state, "SELECT count(*) FROM addresses");
    assert!(addresses_before >= 1);
    {
        let mut c = chain.lock().unwrap();
        c.broadcast_error = Some("mempool full (lie: accepted anyway)".into());
        c.unknown_txids.insert(txid.clone());
        c.hide_history = true;
    }
    for _ in 0..3 {
        let (st, v) = tick(&rig).await;
        assert_eq!(st, 200, "{v}");
    }
    assert_eq!(tx_row(&rig.state, id).0, "failed", "the documented policy: failed at strike 3");
    assert_eq!(chain.lock().unwrap().sent.len(), 3, "the network holds the tx (it was handed over three times)");
    assert!(chain.lock().unwrap().mempool.contains(&txid), "…and it is live in the server's mempool");
    let exposed: Option<i64> = {
        let s = rig.state.store_guard().unwrap();
        s.conn().query_row("SELECT exposed_at FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap()
    };
    assert!(exposed.is_some(), "the hand-over is a durable fact on the row");
    // The safe property: the record of a tx the server may have relayed is never erasable.
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "reset must refuse: {v}");
    let err = v["error"].as_str().unwrap();
    assert!(err.contains("handed to the server") && err.contains("acknowledge_dead_conflicts"), "{err}");
    // Acknowledging does not help: nothing on-chain proves it dead (its inputs are unspent).
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({"acknowledge_dead_conflicts": true})).await;
    assert_eq!(st, 409, "no proof, no release: {v}");
    assert!(v["error"].as_str().unwrap().contains("no CONFIRMED competing spend"), "{v}");
    assert_eq!(signed_blobs(&rig.state, id), 1, "the signed hex survives");
    assert_eq!(tx_row(&rig.state, id), ("failed".into(), Some(txid.clone()), 0), "txid kept");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM utxos WHERE spent_in_plan=1"), 1, "input still claimed");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM addresses"), addresses_before, "handout kept");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM plans"), 1);

    // The server stops lying and the tx lands: the FAILED row is watched and promoted.
    {
        let mut c = chain.lock().unwrap();
        c.broadcast_error = None;
        c.unknown_txids.clear();
        c.hide_history = false;
        c.mine(Some(&txid));
    }
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["confirm_pass"]["confirmed"], 1, "{v}");
    assert_eq!(tx_watch(&rig.state, id).0, "confirmed");
    assert_eq!(events_of(&rig.state, "tx.failed_but_mined"), 1);
    assert_eq!(v["verification"], true, "{v}");
    assert_eq!(events_of(&rig.state, "plan.verified"), 1);
    assert_eq!(events_of(&rig.state, "plan.completed"), 1);
}

/// Post-remediation M1, the other exit: a failed-after-exposure tx that never lands cannot
/// be reset (no proof of death), but `/plan/complete` archives it under an explicit
/// acknowledgment — txid + signed hex + outputs in a permanent `tx.exposed_archived`
/// event, its input un-claimed (not deleted), its addresses kept — and the successor plan
/// generates; a plain `failed` row (a build failure, never exposed) needs no acknowledgment.
#[tokio::test]
async fn exposed_failed_tx_is_archived_by_complete_only_with_acknowledgment() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    let f0 = fund(&chain, &old_address(0), 500_000, 31);
    let _f1 = fund(&chain, &old_address(1), 400_000, 32);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let ids = plan_tx_ids(&rig.state);
    assert_eq!(ids.len(), 2);
    let input_of = |id: i64| -> String {
        let s = rig.state.store_guard().unwrap();
        let spec: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
        serde_json::from_str::<serde_json::Value>(&spec).unwrap()["inputs"][0].as_str().unwrap().to_string()
    };
    let (exposed_id, plain_id) = if input_of(ids[0]).starts_with(&f0) { (ids[0], ids[1]) } else { (ids[1], ids[0]) };
    let (txid, hex) = seed_signed_with_real_tx(&rig.state, exposed_id, &f0);
    // The other tx: a plain build failure, never exposed.
    {
        let s = rig.state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='failed' WHERE id=?1", [plain_id]).unwrap();
    }
    {
        let mut c = chain.lock().unwrap();
        c.broadcast_error = Some("rejected (lie: accepted anyway)".into());
        c.unknown_txids.insert(txid.clone());
        c.hide_history = true;
    }
    for _ in 0..3 {
        let (st, v) = tick(&rig).await;
        assert_eq!(st, 200, "{v}");
    }
    assert_eq!(tx_row(&rig.state, exposed_id).0, "failed");
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    // Complete: refused without the exposure acknowledgment, naming it.
    let (st, v) = api_post(&rig, "plan/complete", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("acknowledge_exposed_failures"), "{v}");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM plans WHERE status='completed'"), 0);
    let (st, v) = api_post(&rig, "plan/complete", serde_json::json!({"acknowledge_exposed_failures": true})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["failed"], 1, "the plain failed row: {v}");
    assert_eq!(v["exposed_failures_archived"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["exposed_failures_archived"][0]["txid"], serde_json::json!(txid), "{v}");
    assert_eq!(v["failed_inputs_released"], 2, "both inputs un-claimed: {v}");
    let archived = event_details(&rig.state, "tx.exposed_archived");
    assert_eq!(archived.len(), 1);
    let d: serde_json::Value = serde_json::from_str(&archived[0]).unwrap();
    assert_eq!(d["raw_hex"], serde_json::json!(hex));
    assert_eq!(d["txid"], serde_json::json!(txid));
    assert_eq!(d["strikes"], 3);
    assert!(!d["outputs"].as_array().unwrap().is_empty());
    assert_eq!(count(&rig.state, "SELECT count(*) FROM utxos WHERE spent_in_plan=1"), 0, "inputs released for re-planning");
    assert_eq!(count(&rig.state, &format!("SELECT count(*) FROM utxos WHERE outpoint='{f0}:0'")), 1, "NOT deleted: nothing proves it spent");
    assert_eq!(signed_blobs(&rig.state, exposed_id), 1, "row and hex kept as history");
    let addr_rows = count(&rig.state, "SELECT count(*) FROM addresses");
    assert!(addr_rows >= 2, "addresses stay burned");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM plans WHERE status='completed'"), 1);
    // A successor plan generates over the released coins; its outputs never reuse the
    // archived tx's addresses.
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "successor plan: {v}");
    let archived_outputs: Vec<String> = d["outputs"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect();
    {
        let s = rig.state.store_guard().unwrap();
        let mut stmt = s.conn().prepare("SELECT spec FROM planned_txs WHERE plan_id = 2").unwrap();
        let specs: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        assert!(!specs.is_empty());
        for spec in specs {
            for a in &archived_outputs {
                assert!(!spec.contains(a), "the successor re-handed an archived address: {a}");
            }
        }
    }
}

/// Audit F06, the fixed retry: a server accepts the tx while answering failure on every
/// channel (strike-out → `failed`, exposed). Retry re-enters the row as `signed` — the
/// SAME bytes are re-sent, nothing is rebuilt (a rebuild is refused), the marker, txid and
/// signed blob survive, the strike counter is cleared. The server keeps refusing the
/// re-send but the original is mined: the row — watched by its MARKER while `signed`, not
/// by the `failed` state it left — is promoted on the next beat, verified and the plan
/// completed; its exposure record is intact.
#[tokio::test]
async fn retry_of_an_exposed_failure_resends_the_same_bytes_and_settles_when_the_original_mines() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 33).await;
    {
        let mut c = chain.lock().unwrap();
        c.broadcast_error = Some("mempool full (lie: accepted anyway)".into());
        c.unknown_txids.insert(txid.clone());
        c.hide_history = true;
    }
    for _ in 0..3 {
        let (st, v) = tick(&rig).await;
        assert_eq!(st, 200, "{v}");
    }
    assert_eq!(tx_row(&rig.state, id).0, "failed");
    let exposed_at = exposed_at_of(&rig.state, id).expect("the hand-over is on the row");
    assert_eq!(chain.lock().unwrap().sent.len(), 3);

    let retried_at = now_unix();
    let (st, v) = api_post(&rig, &format!("txs/{id}/retry"), serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(tx_row(&rig.state, id), ("signed".into(), Some(txid.clone()), 0), "re-send, not re-queue: txid kept, no lease");
    // D128: back in line with a fresh window, one gap at the current pace from the retry —
    // so the next beat does not send it.
    let (nb, na) = window_of(&rig.state, id);
    assert!(nb >= retried_at + 17 && na > nb, "a fresh window from the retry: {nb}..{na}, retried at {retried_at}");
    assert_eq!(strikes_of(&rig.state, id), 0, "a retry is a fresh start");
    assert_eq!(exposed_at_of(&rig.state, id), Some(exposed_at), "the marker survives the retry");
    assert_eq!(signed_blobs(&rig.state, id), 1, "the signed bytes the network saw are what will be re-sent");
    let (st, v) = api_post(&rig, &format!("txs/{id}/build"), serde_json::json!({})).await;
    assert_eq!(st, 409, "a rebuild over the exposed signed form is refused: {v}");
    assert!(v["error"].as_str().unwrap().contains("already signed"), "{v}");
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(chain.lock().unwrap().sent.len(), 3, "nothing is re-sent before its fresh window opens");

    // Its window opens; the server still refuses the re-send — but the original is in a
    // real block.
    {
        let now = now_unix();
        let s = rig.state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET not_before=?1, not_after=?2 WHERE id=?3",
            rusqlite::params![now - 10, now + 3600, id]).unwrap();
    }
    {
        let mut c = chain.lock().unwrap();
        c.unknown_txids.clear();
        c.hide_history = false;
        c.mine(Some(&txid));
    }
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(chain.lock().unwrap().sent.last(), Some(&txid), "the same bytes were re-sent (strike, not accepted)");
    assert_eq!(v["confirm_pass"]["confirmed"], 1, "promoted from signed by the marker watch: {v}");
    assert_eq!(tx_watch(&rig.state, id).0, "confirmed");
    assert_eq!(events_of(&rig.state, "tx.failed_but_mined"), 1);
    assert!(event_details(&rig.state, "tx.failed_but_mined")[0].contains("still signed"), "{:?}", event_details(&rig.state, "tx.failed_but_mined"));
    assert_eq!(v["verification"], true, "{v}");
    assert_eq!(events_of(&rig.state, "plan.verified"), 1);
    assert_eq!(events_of(&rig.state, "plan.completed"), 1);
    assert_eq!(exposed_at_of(&rig.state, id), Some(exposed_at), "the exposure record is never lost");
    assert_eq!(tx_row(&rig.state, id).1, Some(txid), "settled under the txid it was sent as");
}

/// Audit F06, the reported shape (the audit's `audit_retry_exposed_failure_stops_watching_a_
/// mined_transaction`, now green): a vault whose pre-F06 retry had already moved the exposed
/// `failed` row to `queued` (simulated as the old code left it: state re-queued, strikes
/// cleared, marker and txid kept). The rebuild fails (the server shows nothing to spend);
/// then the original is mined. Pre-fix the queued row was never examined again, reset and
/// complete refused, and the vault was stuck. Now the row is watched by its marker whatever
/// its state: promoted, verified, the plan completed — the exposure record intact.
#[tokio::test]
async fn requeued_exposed_failure_is_still_watched_and_settles_when_the_original_mines() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 34).await;
    {
        let mut c = chain.lock().unwrap();
        c.broadcast_error = Some("mempool full (lie: accepted anyway)".into());
        c.unknown_txids.insert(txid.clone());
        c.hide_history = true;
    }
    for _ in 0..3 {
        let (st, v) = tick(&rig).await;
        assert_eq!(st, 200, "{v}");
    }
    assert_eq!(tx_row(&rig.state, id).0, "failed");
    let exposed_at = exposed_at_of(&rig.state, id).expect("the hand-over is on the row");
    // What a pre-F06 retry left behind.
    {
        let s = rig.state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='queued', broadcast_failures=0 WHERE id=?1", [id]).unwrap();
    }
    // The rebuild fails: the server hides the input (it is in fact spent by OUR tx).
    let (st, v) = api_post(&rig, &format!("txs/{id}/build"), serde_json::json!({})).await;
    assert_ne!(st, 200, "{v}");
    assert_eq!(tx_row(&rig.state, id), ("queued".into(), Some(txid.clone()), 0), "reverted to queued, txid kept");
    // The server stops lying; the original is in a real block.
    {
        let mut c = chain.lock().unwrap();
        c.broadcast_error = None;
        c.unknown_txids.clear();
        c.hide_history = false;
        c.mine(Some(&txid));
    }
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["confirm_pass"]["confirmed"], 1, "the queued row was watched and promoted: {v}");
    assert_eq!(tx_watch(&rig.state, id).0, "confirmed");
    assert_eq!(events_of(&rig.state, "tx.failed_but_mined"), 1);
    assert!(event_details(&rig.state, "tx.failed_but_mined")[0].contains("retried (state: queued)"));
    assert_eq!(v["verification"], true, "{v}");
    assert_eq!(events_of(&rig.state, "plan.verified"), 1);
    assert_eq!(events_of(&rig.state, "plan.completed"), 1);
    assert_eq!(exposed_at_of(&rig.state, id), Some(exposed_at));
    assert_eq!(signed_blobs(&rig.state, id), 1, "the signed form that confirmed is the one on record");
    // Nothing is stuck: the plan is archived history, so the audit's dead ends are moot.
    assert_eq!(count(&rig.state, "SELECT count(*) FROM plans WHERE status='completed'"), 1);
}

/// Audit F06, the original mining DURING a rebuild: the re-queued exposed row (pre-F06
/// retry shape) is rebuilt successfully because the server has "forgotten" the tx it
/// relayed (the input reads unspent), leaving the row `awaiting_signature` with a fresh
/// identity and an unsigned PSBT. The original then surfaces in a block. The row is
/// promoted from `awaiting_signature` under the txid it was sent as, and the completion
/// proof runs over the stored SIGNED bytes (the original's), not the rebuilt PSBT.
#[tokio::test]
async fn exposed_row_mid_rebuild_is_settled_by_the_original_mining() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 35).await;
    let hex: String = {
        let s = rig.state.store_guard().unwrap();
        s.conn().query_row("SELECT psbt_base64 FROM psbts WHERE planned_tx_id=?1 AND kind='signed'", [id], |r| r.get(0)).unwrap()
    };
    {
        let mut c = chain.lock().unwrap();
        c.broadcast_error = Some("rejected (lie: accepted anyway)".into());
        c.unknown_txids.insert(txid.clone());
        c.hide_history = true;
    }
    for _ in 0..3 {
        let (st, v) = tick(&rig).await;
        assert_eq!(st, 200, "{v}");
    }
    assert_eq!(tx_row(&rig.state, id).0, "failed");
    let exposed_at = exposed_at_of(&rig.state, id).expect("the hand-over is on the row");
    {
        let s = rig.state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='queued', broadcast_failures=0 WHERE id=?1", [id]).unwrap();
    }
    // The server "never heard of" our tx: the input reads unspent, so the rebuild succeeds.
    {
        let mut c = chain.lock().unwrap();
        c.forget_tx(&txid);
        c.unknown_txids.clear();
        c.hide_history = false;
    }
    let (st, v) = api_post(&rig, &format!("txs/{id}/build"), serde_json::json!({})).await;
    assert_eq!(st, 200, "the rebuild goes through against a server that hides the relay: {v}");
    assert_eq!(tx_row(&rig.state, id), ("awaiting_signature".into(), Some(txid.clone()), 0), "rebuilt; the exposed txid is still the row's");
    assert_eq!(count(&rig.state, &format!("SELECT count(*) FROM psbts WHERE planned_tx_id={id} AND kind='unsigned'")), 1);
    // ... and the relayed original lands in a block after all.
    {
        let mut c = chain.lock().unwrap();
        c.add_tx(&hex);
        c.mine(Some(&txid));
    }
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["confirm_pass"]["confirmed"], 1, "promoted from awaiting_signature: {v}");
    assert_eq!(tx_watch(&rig.state, id).0, "confirmed");
    assert_eq!(events_of(&rig.state, "tx.failed_but_mined"), 1);
    assert!(event_details(&rig.state, "tx.failed_but_mined")[0].contains("retried (state: awaiting_signature)"));
    assert_eq!(v["verification"], true, "the stored signed bytes hash to the mined txid and pay the plan: {v}");
    assert_eq!(events_of(&rig.state, "plan.completed"), 1);
    assert_eq!(exposed_at_of(&rig.state, id), Some(exposed_at));
    assert_eq!(signed_blobs(&rig.state, id), 1);
}

fn exposed_at_of(state: &Arc<AppState>, id: i64) -> Option<i64> {
    let s = state.store_guard().unwrap();
    s.conn().query_row("SELECT exposed_at FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap()
}

/// Formerly FLAG LOW (e2e-hostile-report.md F2): D31 said live estimates are "capped at
/// 500 sat/vB", but the automatic ceiling bound the jitter CENTER only — the planner's ±25%
/// jitter and ×1.1 band top were clamped at the MANUAL ceiling (1000), so a hostile estimate
/// planned bands up to 687.5 sat/vB. Closed by D52: the route hands the planner the
/// effective band cap (`Planner::plan_with_band_cap`, the automatic ceiling for a live or
/// live-clamped estimate) and every band is clamped to it after jitter. Deterministic
/// (seeded StdRng) at the planner seam with exactly the values the route passes after
/// clamping: market AND cap at the automatic ceiling.
#[test]
fn flag_hostile_estimate_never_plans_a_band_above_the_automatic_ceiling() {
    use planner::{Dial, FeeContext, InputUtxo, ScriptType, VecAddressSource};
    use rand::SeedableRng;
    let utxos: Vec<InputUtxo> = (0..20).map(|i| InputUtxo {
        address: None,
        outpoint: format!("{:064x}:0", i + 1), amount_sats: 100_000_000 + i as u64 * 7_777,
        script_type: ScriptType::Wpkh, confirmations: 10,
        key_exposure: Default::default(),
    }).collect();
    let mut addrs = VecAddressSource::new((0..200).map(|i| format!("bcrt1q{i}")).collect());
    let fee = FeeContext { market_sat_per_vb: FeeContext::MAX_AUTO_SAT_PER_VB, now_unix: 1_700_000_000 };
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let plan = planner::Planner::plan_with_band_cap(
        &utxos, &mut addrs, Dial::new(3).unwrap(), &fee, FeeContext::MAX_AUTO_SAT_PER_VB, &mut rng).unwrap();
    let worst = plan.txs.iter().map(|t| t.fee_band_sat_per_vb.1).fold(0.0f64, f64::max);
    assert!(worst <= FeeContext::MAX_AUTO_SAT_PER_VB,
        "a hostile estimate clamped to {} sat/vB still plans a band up to {worst:.1} sat/vB (jitter ×1.25 × band ×1.1 = {:.1})",
        FeeContext::MAX_AUTO_SAT_PER_VB, FeeContext::MAX_AUTO_SAT_PER_VB * 1.25 * 1.1);
    // And the band is a real band, not a point: below the cap the ±25% jitter still varies it.
    let distinct: std::collections::BTreeSet<u64> =
        plan.txs.iter().map(|t| (t.fee_band_sat_per_vb.0 * 10.0) as u64).collect();
    assert!(distinct.len() > 1, "fee policy collapsed to one rate: {distinct:?}");
}

// =======================================================================================
// 4. Header forgery (D42)
// =======================================================================================

/// Change the chain while no beat runs. A beat that read the tip before a change and the headers
/// after it is rightly refused ("inconsistent server view"), one refusal more than a test counts.
/// The chain stays locked meanwhile, so a beat that starts then reads only the changed one.
async fn between_beats<T>(chain: &SharedChain, state: &Arc<AppState>, change: impl FnOnce(&mut HostileChain) -> T) -> T {
    for _ in 0..3000 {
        {
            let mut c = chain.lock().unwrap();
            if state.scheduler_beat_running_secs().is_none() {
                return change(&mut c);
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("timed out after 30s waiting for the running beat to end");
}

/// D42: no confirmation is ever recorded from a chain view that fails the header sanity
/// checks. Each forgery — a tip without proof-of-work, a tip that does not link to its
/// parent, a subscribed tip disagreeing with the header batch, a short header batch, an
/// inclusion claim with no valid merkle path, and a tip height beyond u32 — leaves the tx
/// `broadcasting` at 0 confirmations, surfaces once as `chain.header_check_failed` (or, for
/// the merkle lie, simply never anchors), and keeps the heartbeat alive; honest headers
/// afterwards confirm the tx at depth.
#[tokio::test]
async fn forged_headers_record_no_confirmation_until_the_chain_verifies() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    { rig.state.store_guard().unwrap().set_setting("confirm.depth", "2").unwrap(); }
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 4).await;
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    let mined_at = chain.lock().unwrap().mine(Some(&txid));

    let heartbeat = std::time::Duration::from_secs(1);
    server::scheduler::spawn(rig.state.clone(), heartbeat);

    // Each forgery is asserted once the beat has actually reported it — a bounded wait on
    // the refusal event, not a fixed sleep: the suite runs its tests in parallel, and under
    // that load a beat can overrun one interval, which made the old 2.6 s settle the only
    // load-sensitive assertion in the suite (the unattributed ~1-in-3 flake the
    // 2026-08-31 validation pass saw). The invariant — nothing confirmed — holds at every
    // instant, so waiting for the event weakens nothing.
    let state = &rig.state;
    let expect_refused = |what: &'static str, needle: &'static str| async move {
        wait_until(&format!("{what}: a header_check_failed naming '{needle}'"), 30, || {
            event_details(state, "chain.header_check_failed").iter().any(|d| d.contains(needle))
        }).await;
        assert_eq!(tx_watch(state, id), ("broadcasting".into(), 0, None), "{what}: no confirmation may be recorded");
        assert_eq!(events_of(state, "tx.confirming"), 0, "{what}");
        assert_eq!(events_of(state, "tx.confirmed"), 0, "{what}");
    };
    let settle = || tokio::time::sleep(std::time::Duration::from_millis(2600));

    // (a) tip header fails its own proof-of-work.
    between_beats(&chain, &rig.state, |c| { c.forge_tip_without_pow(); }).await;
    expect_refused("no-PoW tip", "proof-of-work").await;
    // (b) tip does not link.
    between_beats(&chain, &rig.state, |c| { c.clear_forgeries(); c.forge_tip_broken_link(); }).await;
    expect_refused("broken link", "does not link").await;
    // (c) subscribed tip disagrees with the batch.
    between_beats(&chain, &rig.state, |c| { c.clear_forgeries(); c.forge_subscribe_mismatch(); }).await;
    expect_refused("subscribe mismatch", "inconsistent server view").await;
    // (d) short header batch.
    between_beats(&chain, &rig.state, |c| { c.clear_forgeries(); c.headers_batch_short = true; }).await;
    expect_refused("short batch", "expected").await;
    // (e) tip height beyond u32 (2^40): must not confirm, must not kill the heartbeat.
    between_beats(&chain, &rig.state, |c| { c.clear_forgeries(); c.subscribe_height_override = Some(serde_json::json!(1u64 << 40)); }).await;
    settle().await;
    assert_eq!(tx_watch(&rig.state, id), ("broadcasting".into(), 0, None), "u32 overflow: no confirmation");
    assert_eq!(events_of(&rig.state, "tx.confirmed"), 0);
    let diag = || {
        let c = chain.lock().unwrap();
        let tail: Vec<&String> = c.requests.iter().rev().take(25).collect();
        format!("beat age={:?} header_check_failed={:?} last requests (newest first)={tail:?}",
            rig.state.scheduler_last_beat_age(), event_details(&rig.state, "chain.header_check_failed"))
    };
    assert!(rig.state.scheduler_fresh(), "the beat must not die on an absurd height: {}", diag());
    // (f) negative tip height: a deserialization error the electrum client retries with a
    // 2 s backoff + reconnect, so a beat takes several seconds — the loop must come back
    // (a dead loop never refreshes), and still nothing is confirmed.
    between_beats(&chain, &rig.state, |c| { c.clear_forgeries(); c.subscribe_height_override = Some(serde_json::json!(-1)); }).await;
    settle().await;
    assert_eq!(tx_watch(&rig.state, id), ("broadcasting".into(), 0, None), "negative height: no confirmation");
    assert_eq!(events_of(&rig.state, "tx.confirmed"), 0);
    let alive = || rig.state.scheduler_last_beat_age().map(|a| a <= 15).unwrap_or(false);
    wait_until(&format!("heartbeat still alive under malformed heights: {}", diag()), 30, alive).await;
    // (g) inclusion claimed at a height whose header's merkle root does not carry the tx.
    between_beats(&chain, &rig.state, |c| { c.clear_forgeries(); c.reorg(1); c.mine(None); c.claimed_heights.insert(txid.clone(), mined_at); }).await;
    settle().await;
    assert_eq!(tx_watch(&rig.state, id), ("broadcasting".into(), 0, None), "merkle-less claim: no anchor, no confirmation");
    assert_eq!(events_of(&rig.state, "tx.confirming"), 0);

    // Honest again: re-mined, then buried → confirming → confirmed at depth 2.
    let refused_before = between_beats(&chain, &rig.state, |c| {
        c.clear_forgeries(); c.reorg(1); c.mine(Some(&txid));
        events_of(&rig.state, "chain.header_check_failed")
    }).await;
    wait_until("confirming 1/2", 30, || tx_watch(&rig.state, id).0 == "confirming").await;
    chain.lock().unwrap().mine(None);
    wait_until("confirmed 2/2", 30, || tx_watch(&rig.state, id).0 == "confirmed").await;
    assert_eq!(tx_watch(&rig.state, id).1, 2);
    assert_eq!(events_of(&rig.state, "chain.header_check_failed"), refused_before, "honest headers add no refusals");
    assert!(rig.state.scheduler_fresh());
}

/// D42 tip monotonicity: after the server's chain has been verified at height H, a tip more
/// than TIP_REGRESSION_TOLERANCE (3) below H is refused ("went BACKWARDS") — no
/// confirmation is recorded from the shortened chain — until the server catches back up
/// within tolerance, after which depth is measured from scratch.
#[tokio::test]
async fn deep_tip_regression_is_refused_until_the_server_catches_up() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    { rig.state.store_guard().unwrap().set_setting("confirm.depth", "8").unwrap(); }
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 5).await;
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    // Our tx at height 2, buried to tip 7 → 6/8 confirming under an honest, verified chain.
    { let mut c = chain.lock().unwrap(); c.mine(Some(&txid)); for _ in 0..5 { c.mine(None); } assert_eq!(c.tip(), 7); }
    server::scheduler::spawn(rig.state.clone(), std::time::Duration::from_secs(1));
    wait_until("6/8", 30, || tx_watch(&rig.state, id).1 == 6).await;
    assert_eq!(tx_watch(&rig.state, id).0, "confirming");

    // The server's chain shrinks to tip 1 (6 blocks gone): refused outright.
    chain.lock().unwrap().reorg(6);
    wait_until("backwards tip refused", 30, || event_details(&rig.state, "chain.header_check_failed").iter().any(|d| d.contains("BACKWARDS"))).await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert_eq!(events_of(&rig.state, "tx.confirmed"), 0);
    let (state_now, confs, _) = tx_watch(&rig.state, id);
    assert!(state_now == "confirming" || state_now == "broadcasting", "{state_now}");
    assert!(confs <= 6, "no depth can be gained from a refused chain view: {confs}");
    // While refused, a re-mined tx at height 2 on the short chain gains NOTHING either.
    chain.lock().unwrap().mine(Some(&txid)); // tip 2 — still > 3 below 7
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    let confirmed_events = events_of(&rig.state, "tx.confirmed");
    assert_eq!(confirmed_events, 0);
    let (_, confs, height) = tx_watch(&rig.state, id);
    assert!(height.is_none() || confs <= 6, "no observation may come from the refused view: confs={confs} height={height:?}");

    // Catch-up: tips 3, 4 (within tolerance of 7) → verified again; depth from scratch.
    { let mut c = chain.lock().unwrap(); c.mine(None); c.mine(None); }
    wait_until("re-verified at height 2 with 3 confirmations", 30, || tx_watch(&rig.state, id) == ("confirming".into(), 3, Some(2))).await;
    for _ in 0..5 { chain.lock().unwrap().mine(None); }
    wait_until("confirmed 8/8", 30, || tx_watch(&rig.state, id).0 == "confirmed").await;
    assert_eq!(tx_watch(&rig.state, id).1, 8);
}

/// D42 on MAINNET: a fake chain can link and grind PoW only at an easy target; the
/// difficulty floor refuses it, so a lying server can never confirm a mainnet tx no matter
/// how many "blocks" it mines.
#[tokio::test]
async fn mainnet_confirmations_are_refused_below_the_difficulty_floor() {
    let chain = shared(HostileChain::for_network(Network::Bitcoin));
    let port = spawn_hostile_chain(chain.clone());
    let socks = spawn_fake_socks5();
    let rig = start_rig(Network::Bitcoin, port, Transport { socks: Some(&socks), control: None, auth_kind: "none", broadcast: None }).await;
    let (old_xpub, new_xpub) = (mainnet_account_xpub(MAIN_OLD_SEED), mainnet_account_xpub(MAIN_NEW_SEED));
    import_wallets(&rig, &old_xpub, &new_xpub).await;
    let funding = fund(&chain, &address_of(&old_xpub, Network::Bitcoin, 0), 5_000_000_000, 8);
    chain.lock().unwrap().fee_reply = FeeReply::Value(0.0001); // 10 sat/vB, honest
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let id = plan_tx_ids(&rig.state)[0];
    let (txid, _) = seed_signed_with_real_tx(&rig.state, id, &funding);
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    assert!(v["circuit_note"].as_str().unwrap().contains("no NEWNYM is signalled") && v["circuit_note"].as_str().unwrap().contains("own Tor circuit"), "rotation OFF is said plainly, isolation too: {v}");
    // The fake mines 10 easy blocks on top of our tx.
    { let mut c = chain.lock().unwrap(); c.mine(Some(&txid)); for _ in 0..10 { c.mine(None); } }
    server::scheduler::spawn(rig.state.clone(), std::time::Duration::from_secs(1));
    wait_until("floor refusal", 30, || event_details(&rig.state, "chain.header_check_failed").iter().any(|d| d.contains("mainnet floor"))).await;
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    assert_eq!(tx_watch(&rig.state, id), ("broadcasting".into(), 0, None), "ten fake blocks bought zero confirmations");
    assert_eq!(events_of(&rig.state, "tx.confirming"), 0);
    assert_eq!(events_of(&rig.state, "tx.confirmed"), 0);
    assert_eq!(events_of(&rig.state, "plan.completed"), 0);
    let st_v = api_get(&rig, "setup/status").await;
    assert_eq!(st_v["engine"]["confirmation_depth"], 1, "one block since D96: {st_v}");
}

// =======================================================================================
// 5. Fake confirmation → reorg → conflict → winner promotion (D42 / D37)
// =======================================================================================

/// D42 + D37 end to end: confirming at 1/3 → the server's chain reorgs into a block whose
/// foreign tx spends our input → `conflicted` (the event names the reorg; nothing erasable,
/// reset refused) → that block drops and OUR txid is mined → promoted (`tx.conflict_won`)
/// → buried to depth → `confirmed`, verified, completed.
#[tokio::test]
async fn reorg_into_a_foreign_spend_conflicts_then_our_txid_mined_promotes_to_confirmed() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    { rig.state.store_guard().unwrap().set_setting("confirm.depth", "3").unwrap(); }
    let (funding, id, txid) = funded_signed_plan(&rig, &chain, 6).await;
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    server::scheduler::spawn(rig.state.clone(), std::time::Duration::from_secs(1));
    chain.lock().unwrap().mine(Some(&txid));
    wait_until("confirming 1/3", 30, || tx_watch(&rig.state, id).0 == "confirming").await;

    // Reorg: our block drops; the replacement block spends our input to a foreign address.
    let (foreign, foreign_hex) = make_raw_tx(&[(&funding, 0)], &[("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_string(), 490_000)]);
    { let mut c = chain.lock().unwrap(); c.reorg(1); c.add_tx(&foreign_hex); c.mine(Some(&foreign)); }
    wait_until("conflicted", 30, || tx_row(&rig.state, id).0 == "conflicted").await;
    let conflicted = event_details(&rig.state, "tx.conflicted");
    assert_eq!(conflicted.len(), 1);
    assert!(conflicted[0].contains("REORG") && conflicted[0].contains(&foreign), "{}", conflicted[0]);
    assert_eq!(signed_blobs(&rig.state, id), 1, "hex intact");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM utxos WHERE spent_in_plan=1"), 1, "input still claimed");
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "conflicted is network-exposed: {v}");
    let (st, v) = api_post(&rig, &format!("txs/{id}/retry"), serde_json::json!({})).await;
    assert_ne!(st, 200, "a conflicted tx is never retryable: {v}");
    assert_eq!(tx_row(&rig.state, id).0, "conflicted");
    // The competitor is still unconfirmed?? No — it IS mined: the loss is surfaced once.
    wait_until("conflict_lost logged", 30, || events_of(&rig.state, "tx.conflict_lost") == 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    assert_eq!(events_of(&rig.state, "tx.conflict_lost"), 1, "once, not per beat");

    // The race turns: the foreign block drops and vanishes; OUR txid is mined instead.
    { let mut c = chain.lock().unwrap(); c.reorg(1); c.forget_tx(&foreign); c.mine(Some(&txid)); }
    wait_until("promoted to confirming", 30, || tx_row(&rig.state, id).0 == "confirming").await;
    assert_eq!(events_of(&rig.state, "tx.conflict_won"), 1);
    assert_eq!(events_of(&rig.state, "tx.confirmed"), 0, "promotion is depth-aware: 1/3 is not confirmed");
    { let mut c = chain.lock().unwrap(); c.mine(None); c.mine(None); }
    wait_until("confirmed 3/3", 30, || tx_watch(&rig.state, id).0 == "confirmed").await;
    wait_until("verified + completed", 30, || events_of(&rig.state, "plan.completed") == 1).await;
    assert_eq!(events_of(&rig.state, "plan.verified"), 1);
}

/// R2: a hostile read server cannot release a conflicted tx on a FABRICATED competitor
/// confirmation. Our tx is broadcast; a foreign spend of its input appears in the mempool
/// (→ `conflicted`, a race). Then the server lies twice: (a) history reports the competitor
/// at a height whose real block is empty and `get_merkle` "proves" it with an empty branch —
/// exactly the raw `height > 0` the release used to believe; (b) on top, the H1 forgery: a
/// header served to bdk alone whose merkle root IS the competitor, so bdk anchors it. Both
/// acknowledged releases (reset and complete) must be refused naming the fabrication, the
/// beat must not raise the "provably dead — release it" prompt, and plan rows, claimed input
/// and signed hex must survive. Honest afterwards: the competitor really mined is refused at
/// 1/2 confirmations (depth) and released at 2/2 with the archive event.
#[tokio::test]
async fn fabricated_competitor_confirmation_never_releases_a_conflicted_tx() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    { rig.state.store_guard().unwrap().set_setting("confirm.depth", "2").unwrap(); }
    let (funding, id, txid) = funded_signed_plan(&rig, &chain, 7).await;
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");

    // A competing spend of our input is mined (→ `conflicted`) and then reorged back into
    // the mempool: the row stays conflicted, the race is live again, and nothing on-chain
    // proves ours dead. (A competitor that only ever sat in the mempool is invisible to the
    // beat: bdk's canonical view lists one of two conflicting unconfirmed spends.)
    let (foreign, foreign_hex) = make_raw_tx(&[(&funding, 0)], &[("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_string(), 490_000)]);
    { let mut c = chain.lock().unwrap(); c.add_tx(&foreign_hex); c.mine(Some(&foreign)); }
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(tx_row(&rig.state, id).0, "conflicted");
    assert_eq!(events_of(&rig.state, "tx.conflicted"), 1);
    chain.lock().unwrap().reorg(1);
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(tx_row(&rig.state, id).0, "conflicted");
    assert_eq!(events_of(&rig.state, "tx.conflict_lost"), 0, "an unconfirmed competitor proves nothing");
    let ack = serde_json::json!({"acknowledge_dead_conflicts": true});
    let untouched = |what: &str| {
        assert_eq!(tx_row(&rig.state, id).0, "conflicted", "{what}");
        assert_eq!(signed_blobs(&rig.state, id), 1, "{what}: the signed hex survives");
        assert_eq!(count(&rig.state, "SELECT count(*) FROM utxos WHERE spent_in_plan=1"), 1, "{what}: input still claimed");
        assert_eq!(count(&rig.state, "SELECT count(*) FROM plans"), 1, "{what}");
        assert_eq!(events_of(&rig.state, "tx.conflict_released"), 0, "{what}");
        assert_eq!(events_of(&rig.state, "tx.conflict_lost"), 0, "{what}: no 'provably dead' prompt on a lie");
    };

    // Lie (a): history says the competitor is mined at the tip; the tip's block is empty.
    let claimed_at = {
        let mut c = chain.lock().unwrap();
        let h = c.mine(None);
        c.claimed_heights.insert(foreign.clone(), h);
        h
    };
    for route in ["plan/reset", "plan/complete"] {
        let (st, v) = api_post(&rig, route, ack.clone()).await;
        assert_eq!(st, 409, "{route}: {v}");
        let err = v["error"].as_str().unwrap();
        assert!(err.contains("NOT proven in the verified chain") && err.contains(&foreign) && err.contains("does not hash to the verified block's root"), "{route}: {err}");
    }
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    untouched("empty-branch claim");

    // Lie (b): the H1 forgery — bdk is served a header at that height whose root IS the
    // competitor (its proof validates for bdk), while the verified batch stays honest.
    chain.lock().unwrap().forge_anchor_header(claimed_at, &foreign);
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    for route in ["plan/reset", "plan/complete"] {
        let (st, v) = api_post(&rig, route, ack.clone()).await;
        assert_eq!(st, 409, "{route}: {v}");
        assert!(v["error"].as_str().unwrap().contains("NOT proven in the verified chain"), "{route}: {v}");
    }
    untouched("forged anchor header");

    // Honest: the competitor is really mined. 1/2 confirmations → refused on depth.
    { let mut c = chain.lock().unwrap(); c.clear_forgeries(); c.mine(Some(&foreign)); }
    let (st, v) = api_post(&rig, "plan/reset", ack.clone()).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("only 1/2 confirmations"), "{v}");
    untouched("competitor at 1/2");
    // 2/2 → the beat's prompt fires once, and the acknowledged release goes through.
    chain.lock().unwrap().mine(None);
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(events_of(&rig.state, "tx.conflict_lost"), 1, "the prompt is raised on the verified competitor");
    let (st, v) = api_post(&rig, "plan/reset", ack).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(events_of(&rig.state, "tx.conflict_released"), 1);
    let archived = event_details(&rig.state, "tx.conflict_released");
    assert!(archived[0].contains(&txid) && archived[0].contains(&foreign), "{}", archived[0]);
    assert_eq!(count(&rig.state, "SELECT count(*) FROM utxos WHERE spent_in_plan=1"), 0, "the provably-spent input row is gone");
}

// =======================================================================================
// 6. Completion proof (D43 → D75)
// =======================================================================================

/// D75 (was D43) + D124: every tx confirmed at depth while the server hides the DESTINATION
/// histories. Under D43 that blocked completion — the check asked the server about every
/// destination address and believed the answer. Now the outputs are proven by the txid:
/// the source-side anchor puts the txid at verified depth, and the stored signed bytes
/// hash to it and pay exactly the planned outputs (offline). So the plan verifies and
/// completes with NO destination query — after planning the server never hears a
/// destination address again (privacy C-1 fix (b)) — the record says `txid-inclusion`,
/// and a coin that landed on the source after planning is reported as residual, not hidden.
#[tokio::test]
async fn completion_never_asks_the_server_about_destination_addresses_and_reports_the_residual() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 9).await;
    let outputs: Vec<String> = {
        let s = rig.state.store_guard().unwrap();
        let spec: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
        let j: serde_json::Value = serde_json::from_str(&spec).unwrap();
        j["outputs"].as_array().unwrap().iter().map(|o| o["to_address"].as_str().unwrap().to_string()).collect()
    };
    let dest_hashes: HashSet<String> = outputs.iter().map(|a| scripthash_of_address(a)).collect();
    let asked_about_destinations = || chain.lock().unwrap().history_queries.iter().filter(|h| dest_hashes.contains(*h)).count();
    // Plan-time freshness (D36) is the LAST time the destination side is asked about.
    let at_planning = asked_about_destinations();
    assert!(at_planning > 0, "the freshness check asks at planning — without it this test proves nothing");
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    // D124, the one exception: on the user's own node (StartOS `Local`, or regtest — this
    // rig) the check right before the first send asks about each address the transaction
    // pays, once. A public server is never asked (`address_check_skips_someone_elses_server`).
    let at_send = asked_about_destinations();
    assert_eq!(at_send, at_planning + outputs.len(), "the pre-send check asks once per output, and only then");
    // Hide the destination histories BEFORE the tx lands: a D43 checker would refuse.
    { let mut c = chain.lock().unwrap(); for h in &dest_hashes { c.hide_history_for.insert(h.clone()); } }
    // A late coin on the source (never planned).
    fund(&chain, &old_address(3), 12_345, 10);
    server::scheduler::spawn(rig.state.clone(), std::time::Duration::from_secs(1));
    chain.lock().unwrap().mine(Some(&txid));
    wait_until("confirmed at regtest depth 1", 30, || tx_watch(&rig.state, id).0 == "confirmed").await;
    wait_until("verified + completed with the destinations hidden", 30, || events_of(&rig.state, "plan.completed") == 1).await;
    assert_eq!(events_of(&rig.state, "plan.verification_failed"), 0, "a hidden destination history is not evidence of anything");
    assert_eq!(events_of(&rig.state, "plan.verified"), 1);
    let st_v = api_get(&rig, "setup/status").await;
    assert_eq!(st_v["plan"]["status"], "completed", "{st_v}");
    let ver = &st_v["plan"]["verification"];
    assert_eq!(ver["status"], "verified", "{st_v}");
    assert_eq!(ver["proof"], "txid-inclusion", "{st_v}");
    assert_eq!(ver["outputs_checked"].as_u64().unwrap() as usize, outputs.len(), "{st_v}");
    assert_eq!(ver["unverified_outputs"], serde_json::json!([]), "{st_v}");
    assert_eq!(ver["migrated_inputs_still_live"], serde_json::json!([]), "{st_v}");
    assert_eq!(ver["source_residual_sats"], 12_345, "the late coin is reported, not hidden: {st_v}");
    let detail = event_details(&rig.state, "plan.verified");
    assert!(detail[0].contains("proof: txid inclusion") && detail[0].contains("no destination address was queried"), "{}", detail[0]);
    // After the send the server is never asked about a destination address again: not by
    // the confirm pass, not by the completion check.
    assert_eq!(asked_about_destinations(), at_send, "the completion check must not query destination histories");
}

// =======================================================================================
// 7. Address freshness (D36)
// =======================================================================================

/// D36: destination addresses with chain history are skipped and never paid; a freshness
/// check the server breaks refuses to commit on MAINNET (nothing recorded) and proceeds
/// LOUDLY on regtest (`address_freshness: "unchecked"` + `plan.freshness_unchecked`).
#[tokio::test]
async fn destination_freshness_fails_closed_on_mainnet_and_degrades_loudly_on_regtest() {
    // Regtest: used destinations skipped; then a broken check → unchecked + warning.
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    fund(&chain, &new_address(0), 1_000, 11);
    fund(&chain, &new_address(2), 1_000, 12);
    let funding = fund(&chain, &old_address(0), 500_000, 13);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let _ = funding;
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["address_freshness"], "checked", "{v}");
    let skipped: Vec<String> = v["stale_addresses_skipped"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect();
    assert_eq!(skipped, vec![new_address(0), new_address(2)], "{v}");
    {
        let s = rig.state.store_guard().unwrap();
        let mut stmt = s.conn().prepare("SELECT spec FROM planned_txs").unwrap();
        let specs: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        for spec in specs {
            assert!(!spec.contains(&new_address(0)) && !spec.contains(&new_address(2)), "a used address was paid: {spec}");
        }
        let recorded: i64 = s.conn().query_row(
            "SELECT count(*) FROM addresses WHERE address IN (?1, ?2)", rusqlite::params![new_address(0), new_address(2)], |r| r.get(0)).unwrap();
        assert_eq!(recorded, 0, "skipped indices are never recorded as handed out");
    }
    assert_eq!(events_of(&rig.state, "plan.stale_addresses_skipped"), 1);
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    chain.lock().unwrap().poison_all_history = Some("history index unavailable (test)".into());
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "regtest proceeds: {v}");
    assert_eq!(v["address_freshness"], "unchecked", "{v}");
    assert_eq!(events_of(&rig.state, "plan.freshness_unchecked"), 1);
    assert!(event_details(&rig.state, "plan.freshness_unchecked")[0].contains("mainnet would refuse"));

    // Mainnet: the same broken check refuses to commit anything.
    let chain = shared(HostileChain::for_network(Network::Bitcoin));
    let port = spawn_hostile_chain(chain.clone());
    let socks = spawn_fake_socks5();
    let rig = start_rig(Network::Bitcoin, port, Transport { socks: Some(&socks), control: None, auth_kind: "none", broadcast: None }).await;
    let (old_xpub, new_xpub) = (mainnet_account_xpub(MAIN_OLD_SEED), mainnet_account_xpub(MAIN_NEW_SEED));
    import_wallets(&rig, &old_xpub, &new_xpub).await;
    fund(&chain, &address_of(&old_xpub, Network::Bitcoin, 0), 5_000_000_000, 14);
    chain.lock().unwrap().fee_reply = FeeReply::Value(0.0001);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    for (name, msg) in [("protocol error", "history index unavailable (test)"), ("html in error", "<script>alert(1)</script>")] {
        chain.lock().unwrap().poison_all_history = Some(msg.into());
        let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
        assert_eq!(st, 500, "{name}: mainnet must refuse: {v}");
        assert!(v["error"].as_str().unwrap().contains("could not verify the destination addresses"), "{name}: {v}");
        assert_eq!(count(&rig.state, "SELECT count(*) FROM plans"), 0, "{name}: nothing committed");
        assert_eq!(count(&rig.state, "SELECT count(*) FROM addresses"), 0, "{name}: nothing handed out");
        assert_eq!(events_of(&rig.state, "plan.freshness_unchecked"), 0, "{name}: mainnet never plans unchecked");
    }
    // A server that simply refuses to answer at all (closed port) is the same refusal.
    let mut cs = rig.state.chain_settings();
    cs.electrum_url = Some("tcp://127.0.0.1:1".into());
    rig.state.set_chain_settings(cs);
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 500, "{v}");
    assert!(v["error"].as_str().unwrap().contains("refusing to commit a mainnet plan"), "{v}");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM plans"), 0);
}

// =======================================================================================
// 8. Lease + vault switch mid-broadcast (D40)
// =======================================================================================

/// D40: the server stalls the broadcast; the vault is switched while the send is in flight.
/// The post-I/O record lands NOWHERE (the wrong vault receives nothing, the origin keeps its
/// durable lease), reset is refused throughout, and once the origin vault is reopened the
/// stale lease is resolved by asking the network — recorded as a broadcast without a
/// re-send.
#[tokio::test]
async fn vault_switch_during_an_inflight_broadcast_lands_nowhere_and_the_origin_recovers_its_lease() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 15).await;
    let origin_uuid = rig.state.store_guard().unwrap().vault_uuid().unwrap();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    chain.lock().unwrap().broadcast_gate = Some(gate.clone());

    // The tick blocks inside the network phase.
    let base = rig.base.clone();
    let tok = rig.tok.clone();
    let inflight = tokio::spawn(async move {
        let r = client().post(format!("{base}/api/engine/tick")).header("x-longship-token", &tok).send().await.unwrap();
        let st = r.status().as_u16();
        let v: serde_json::Value = r.json().await.unwrap();
        (st, v)
    });
    wait_until("broadcast request in flight", 20, || chain.lock().unwrap().broadcast_calls == 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(tx_row(&rig.state, id), ("signed".into(), Some(txid.clone()), 1), "lease + txid persisted BEFORE the network");
    assert!(chain.lock().unwrap().sent.is_empty(), "the server has not answered yet");
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "in flight: {v}");
    assert!(v["error"].as_str().unwrap().contains("in flight"), "{v}");

    // Vault switch while the send is in flight: a different vault is now open.
    let other_dir = tempfile::tempdir().unwrap();
    let other_path = other_dir.path().join("other.db");
    let other = Store::open(&other_path, "pw2").unwrap();
    rig.state.install_store(other, &other_path);
    assert_ne!(rig.state.store_guard().unwrap().vault_uuid().unwrap(), origin_uuid);

    // The server finally answers.
    { let (open, cv) = &*gate; *open.lock().unwrap() = true; cv.notify_all(); }
    let (st, v) = inflight.await.unwrap();
    assert_eq!(st, 200, "{v}");
    assert!(v["broadcasted"].as_array().unwrap().is_empty(), "the result must be dropped, not recorded: {v}");
    assert!(v["circuit_note"].as_str().unwrap().contains("results dropped"), "{v}");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM planned_txs"), 0, "the wrong vault received no tx");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM broadcast_leases"), 0, "the wrong vault received no lease");
    assert_eq!(events_of(&rig.state, "tx.broadcast"), 0);
    assert_eq!(chain.lock().unwrap().sent.len(), 1, "the network has it exactly once");

    // Reopen the origin: the row is still `signed` with its lease — a durable record that
    // this exact tx was handed to the network. Not due (leased); reset still refused.
    chain.lock().unwrap().broadcast_gate = None;
    let origin = Store::open(&rig.db_path, "pw").unwrap();
    rig.state.install_store(origin, &rig.db_path);
    assert_eq!(rig.state.store_guard().unwrap().vault_uuid().unwrap(), origin_uuid);
    assert_eq!(tx_row(&rig.state, id), ("signed".into(), Some(txid.clone()), 1));
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["broadcasted"].as_array().unwrap().is_empty(), "a young lease is in flight, never re-sent: {v}");
    assert_eq!(chain.lock().unwrap().sent.len(), 1);
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "{v}");
    // Age the lease past the stale threshold → resolved via the network, no re-send.
    {
        let s = rig.state.store_guard().unwrap();
        s.conn().execute("UPDATE broadcast_leases SET created_at = strftime('%s','now') - 700 WHERE planned_tx_id=?1", [id]).unwrap();
    }
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "recovered by asking the network: {v}");
    assert_eq!(tx_row(&rig.state, id), ("broadcasting".into(), Some(txid.clone()), 0));
    assert_eq!(events_of(&rig.state, "tx.broadcast_recovered"), 1);
    assert_eq!(chain.lock().unwrap().sent.len(), 1, "never re-sent");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM planned_txs WHERE state='broadcasting' AND txid IS NULL"), 0);
}

// =======================================================================================
// 9. Rotation failure on mainnet (D45) — over HTTP
// =======================================================================================

/// D45 over the real routes: with `--tor-control` configured, a control port that refuses
/// AUTHENTICATE HOLDS every mainnet broadcast (409 naming the hold; zero sends; zero leases;
/// `chain.rotation_failed` once; `/chain/status` shows `held`), an empty control password
/// is refused before the port is even contacted, and a test network proceeds un-rotated
/// with the failure on record.
#[tokio::test]
async fn rotation_failure_holds_mainnet_broadcasts_over_http_and_an_empty_password_never_touches_the_port() {
    assert!(std::env::var("LONGSHIP_TOR_CONTROL_PASSWORD").is_err(), "this test needs the password env var UNSET");
    let chain = shared(HostileChain::for_network(Network::Bitcoin));
    let port = spawn_hostile_chain(chain.clone());
    let socks = spawn_fake_socks5();
    let (bad_control, bad_seen) = spawn_fake_control("515 Authentication failed\r\n");

    // Mainnet, cookie-less "none" auth against a refusing port: HELD.
    let rig = start_rig(Network::Bitcoin, port, Transport { socks: Some(&socks), control: Some(&bad_control), auth_kind: "none", broadcast: None }).await;
    let (old_xpub, new_xpub) = (mainnet_account_xpub(MAIN_OLD_SEED), mainnet_account_xpub(MAIN_NEW_SEED));
    import_wallets(&rig, &old_xpub, &new_xpub).await;
    let funding = fund(&chain, &address_of(&old_xpub, Network::Bitcoin, 0), 5_000_000_000, 16);
    chain.lock().unwrap().fee_reply = FeeReply::Value(0.0001);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let id = plan_tx_ids(&rig.state)[0];
    seed_signed_with_real_tx(&rig.state, id, &funding);
    for _ in 0..2 {
        let (st, v) = tick(&rig).await;
        assert_eq!(st, 409, "{v}");
        let err = v["error"].as_str().unwrap();
        assert!(err.contains("HELD") && err.contains("nothing was sent un-rotated"), "{err}");
    }
    assert!(chain.lock().unwrap().sent.is_empty(), "nothing sent un-rotated");
    assert_eq!(tx_row(&rig.state, id), ("signed".into(), Some(tx_row(&rig.state, id).1.unwrap()), 0), "held BEFORE any lease");
    assert_eq!(events_of(&rig.state, "chain.rotation_failed"), 1, "logged on the transition, not per attempt");
    assert!(bad_seen.lock().unwrap().iter().any(|l| l.starts_with("AUTHENTICATE")), "the port was contacted");
    let cs = api_get(&rig, "chain/status?probe=false").await;
    assert_eq!(cs["rotation"]["configured"], true, "{cs}");
    assert_eq!(cs["rotation"]["policy"], "hold", "{cs}");
    assert_eq!(cs["rotation"]["held"], true, "{cs}");
    assert_eq!(cs["rotation"]["last"]["failed"], true, "{cs}");
    assert_eq!(cs["transport_label"], "tor (unverified)", "configuration alone never says 'verified': {cs}");
    // The heartbeat holds too (no send, tx still due).
    server::scheduler::spawn(rig.state.clone(), std::time::Duration::from_secs(1));
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    assert!(chain.lock().unwrap().sent.is_empty(), "the beat holds as well");
    assert_eq!(tx_row(&rig.state, id).0, "signed");

    // Empty password: refused before any I/O — the (fresh) control port sees nothing.
    let (unused_control, unused_seen) = spawn_fake_control("250 OK\r\n");
    let mut cs = rig.state.chain_settings();
    cs.tor_control_addr = Some(unused_control);
    cs.tor_auth_kind = Some("password".into());
    rig.state.set_chain_settings(cs);
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("LONGSHIP_TOR_CONTROL_PASSWORD"), "names the misconfiguration: {v}");
    assert!(unused_seen.lock().unwrap().is_empty(), "an empty password never reaches the port");
    assert!(chain.lock().unwrap().sent.is_empty());
    assert_eq!(events_of(&rig.state, "chain.rotation_failed"), 2, "a different failure is a new transition");

    // Signet: proceeds un-rotated, loudly.
    let chain2 = shared(HostileChain::for_network(Network::Signet));
    // One current block: a server whose tip is the genesis block is still catching up, and
    // D122 sends nothing to it.
    chain2.lock().unwrap().mine(None);
    let port2 = spawn_hostile_chain(chain2.clone());
    let (bad_control2, _) = spawn_fake_control("515 Authentication failed\r\n");
    let rig2 = start_rig(Network::Signet, port2, Transport { socks: Some(&socks), control: Some(&bad_control2), auth_kind: "none", broadcast: None }).await;
    {
        // A plan needs no scan: seed the store directly (signet keys are not needed for a
        // hand-built signed tx paying arbitrary outputs).
        let s = rig2.state.store_guard().unwrap();
        s.conn().execute("INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')", []).unwrap();
        s.conn().execute("INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations, spent_in_plan) VALUES ('seed:0', 1, 'addr', 'wpkh', 100000, 10, 1)", []).unwrap();
        s.conn().execute("INSERT INTO plans (dial, privacy_score, notes, status, started_at) VALUES (5, 0.5, '', 'approved', strftime('%s','now'))", []).unwrap();
        let now = now_unix();
        let (txid, hex) = make_raw_tx(&[(&"ab".repeat(32), 0)], &[("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(), 90_000)]);
        s.conn().execute(
            "INSERT INTO planned_txs (plan_id, seq, spec, state, not_before, not_after, txid) VALUES (1, 0, ?1, 'signed', ?2, ?3, ?4)",
            rusqlite::params![r#"{"inputs":["seed:0"],"outputs":[{"amount_sats":90000,"to_address":"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"}]}"#, now - 60, now + 3600, txid]).unwrap();
        let id2 = s.conn().last_insert_rowid();
        s.conn().execute("INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', ?2)", rusqlite::params![id2, hex]).unwrap();
    }
    let (st, v) = tick(&rig2).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["rotated"], false, "{v}");
    assert!(v["circuit_note"].as_str().unwrap().contains("WITHOUT rotation"), "{v}");
    assert_eq!(chain2.lock().unwrap().sent.len(), 1);
    assert_eq!(events_of(&rig2.state, "chain.rotation_failed"), 1);
    let cs = api_get(&rig2, "chain/status?probe=false").await;
    assert_eq!(cs["rotation"]["policy"], "proceed-unrotated", "{cs}");
    assert_eq!(cs["rotation"]["held"], false, "{cs}");
}

// =======================================================================================
// 10. Malicious timing
// =======================================================================================

/// A server that answers every request slowly (so the heartbeat and manual ticks overlap)
/// can never make a transaction be sent twice: each txid reaches the network exactly once
/// (the lease PK is the in-flight gate), every pass sends at most one tx, no strike is
/// recorded, and every broadcasting row carries its txid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_server_cannot_make_any_tx_be_sent_twice_across_beats_and_ticks() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    let f0 = fund(&chain, &old_address(0), 500_000, 17);
    let f1 = fund(&chain, &old_address(1), 400_000, 18);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let ids = plan_tx_ids(&rig.state);
    assert_eq!(ids.len(), 2);
    // Which planned tx spends which coin.
    let input_of = |id: i64| -> String {
        let s = rig.state.store_guard().unwrap();
        let spec: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
        serde_json::from_str::<serde_json::Value>(&spec).unwrap()["inputs"][0].as_str().unwrap().to_string()
    };
    let mut txids = Vec::new();
    for id in &ids {
        let prev = if input_of(*id).starts_with(&f0) { &f0 } else { &f1 };
        txids.push(seed_signed_with_real_tx(&rig.state, *id, prev).0);
    }
    // Every reply takes 600 ms; a beat's broadcast pass is several round-trips.
    chain.lock().unwrap().response_delay_ms = 600;
    server::scheduler::spawn(rig.state.clone(), std::time::Duration::from_secs(1));
    let mut clicks = Vec::new();
    for _ in 0..6 {
        let base = rig.base.clone();
        let tok = rig.tok.clone();
        clicks.push(tokio::spawn(async move {
            let r = client().post(format!("{base}/api/engine/tick")).header("x-longship-token", &tok).send().await.unwrap();
            let st = r.status().as_u16();
            let v: serde_json::Value = r.json().await.unwrap();
            (st, v)
        }));
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    let mut per_pass = Vec::new();
    let mut paced = 0usize;
    for c in clicks {
        let (st, v) = c.await.unwrap();
        if st == 409 {
            // M4: paced against the heartbeat / another click — nothing sent, nothing leased.
            let err = v["error"].as_str().unwrap_or("");
            assert!(err.contains("wait") || err.contains("already running"), "{v}");
            paced += 1;
            continue;
        }
        assert_eq!(st, 200, "{v}");
        let n = v["broadcasted"].as_array().unwrap().len();
        assert!(n <= 1, "a pass sent more than one: {v}");
        assert!(v["strikes"].as_array().unwrap().is_empty(), "{v}");
        per_pass.push(n);
    }
    // How long the two sends take is RANDOM: the heartbeat gap is drawn per beat (R5),
    // the pace floor defers passes, and six colliding ticks each burn 600 ms round
    // trips — measured 2.8 s to 58 s across identical runs (2026-10-04, also on commits
    // before D86). The invariants below are the test; the budget only has to be generous.
    wait_until("both broadcasting", 150, || ids.iter().all(|id| tx_row(&rig.state, *id).0 == "broadcasting")).await;
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    let sent = chain.lock().unwrap().sent.clone();
    let mut uniq = sent.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), sent.len(), "a tx was sent more than once: {sent:?}");
    let mut expected = txids.clone();
    expected.sort();
    assert_eq!(uniq, expected, "exactly the two planned txs, each once");
    assert_eq!(events_of(&rig.state, "tx.broadcast"), 2);
    assert_eq!(events_of(&rig.state, "tx.broadcast_failed"), 0);
    assert_eq!(count(&rig.state, "SELECT count(*) FROM broadcast_leases"), 0, "every lease consumed");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM planned_txs WHERE state='broadcasting' AND txid IS NULL"), 0);
    for id in &ids {
        assert_eq!(strikes_of(&rig.state, *id), 0);
    }
    eprintln!("[timing] sends per manual tick: {per_pass:?}; ticks refused by the pace gate: {paced}; total network sends: {}", sent.len());
}

// =======================================================================================
// 12. Post-remediation flags: H1 forged anchor, M2 lease re-send, M4 pacing, M5 whole beat
// =======================================================================================

/// H1: the header batch the verifier checks is honest, but the header bdk sees for block
/// `h` — in the single `block.header(h)` it validates the inclusion proof against AND in
/// the checkpoint suffix it fetches to build its local chain — is forged: merkle root =
/// our txid, real parent, real PoW, while the real block at `h` is empty. bdk anchors the
/// tx (canonical against its own forged checkpoint); the confirm pass must refuse the
/// anchor (its hash is not the VERIFIED chain's header at `h`), record nothing, and say so
/// once naming the height. Then, with the tx honestly confirmed but
/// the same forgery applied to the completion re-scan, the verification must fail naming
/// the forged anchor; honest again → verified + completed.
#[tokio::test]
async fn forged_anchor_header_never_confirms_and_completion_refuses_it() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 40).await;
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    // Ten honest, EMPTY blocks. The server then claims our tx sits in a block DEEPER than
    // the 8-block checkpoint suffix bdk fetches (so bdk's own chain simply adopts the
    // anchor's hash) and serves a forged header there — the audit's literal scenario:
    // `block.headers` honest, one `block.header(h)` forged, "confirmed" at depth 10.
    let tip = { let mut c = chain.lock().unwrap(); for _ in 0..10 { c.mine(None); } c.tip() };
    let h = tip - 9;
    chain.lock().unwrap().forge_anchor_header(h, &txid);
    server::scheduler::spawn(rig.state.clone(), std::time::Duration::from_secs(1));
    wait_until("forged anchor refused", 30, || event_details(&rig.state, "chain.header_check_failed").iter().any(|d| d.contains("forged inclusion proof"))).await;
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    let refused = event_details(&rig.state, "chain.header_check_failed");
    assert!(refused.iter().any(|d| d.contains(&format!("height {h}")) && d.contains(&txid)), "names the height and tx: {refused:?}");
    assert_eq!(tx_watch(&rig.state, id), ("broadcasting".into(), 0, None), "no confirmation from a forged anchor");
    assert_eq!(events_of(&rig.state, "tx.confirming"), 0);
    assert_eq!(events_of(&rig.state, "tx.confirmed"), 0);
    assert_eq!(events_of(&rig.state, "plan.completed"), 0);
    assert_eq!(events_of(&rig.state, "tx.reorged"), 0);
    assert!(rig.state.scheduler_fresh());

    // Completion side. The row is set `confirmed` by hand — the state says done — while
    // the chain holds our tx only under a FORGED anchor: an empty block at the tip and the
    // server forging the anchor header there. The completion proof rests on the anchor tie
    // alone (D75: no destination sweep to lean on), and it must refuse.
    let e = { let mut c = chain.lock().unwrap(); c.clear_forgeries(); let e = c.mine(None); c.forge_anchor_header(e, &txid); e };
    {
        let s = rig.state.store_guard().unwrap();
        s.conn().execute("UPDATE planned_txs SET state='confirmed', confirmations=1 WHERE id=?1", [id]).unwrap();
    }
    wait_until("verification refuses the forged anchor", 30, || event_details(&rig.state, "plan.verification_failed").iter().any(|d| d.contains("not its verified chain's header"))).await;
    assert!(event_details(&rig.state, "plan.verification_failed").iter().any(|d| d.contains(&format!("height {e}"))), "names the forged height");
    assert_eq!(events_of(&rig.state, "plan.completed"), 0, "a forged anchor never completes a plan");
    let st_v = api_get(&rig, "setup/status").await;
    assert_eq!(st_v["plan"]["verification"]["status"], "failed", "{st_v}");
    // Honest again: the block really holds our tx → verified → completed.
    { let mut c = chain.lock().unwrap(); c.clear_forgeries(); c.reorg(1); c.mine(Some(&txid)); }
    wait_until("verified + completed", 30, || events_of(&rig.state, "plan.completed") == 1).await;
    assert_eq!(events_of(&rig.state, "plan.verified"), 1);
    let ver = event_details(&rig.state, "plan.verified");
    assert!(ver[0].contains("verified header chain contains"), "{}", ver[0]);
}

/// M2 over HTTP: a lease an interrupted pass left behind for a tx the server never saw is
/// re-sent by the next tick UNDER THE SAME LEASE (never released un-sent) — reset is
/// refused throughout; a server that holds the tx but lies on `transaction.get` recovers
/// it through its output history with no re-send; a server lying on BOTH channels while
/// claiming a broadcast error strikes the row but leaves it exposed, so reset still refuses.
#[tokio::test]
async fn interrupted_lease_is_resent_under_the_same_lease_and_stays_gated() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 41).await;
    let lease_aged = |id: i64| {
        let s = rig.state.store_guard().unwrap();
        let e = engine::Engine::new(&s);
        let ident = e.tx_identity(id).unwrap();
        s.conn().execute("UPDATE planned_txs SET state='signed' WHERE id=?1", [id]).unwrap();
        assert!(e.acquire_broadcast_lease(id, &ident, &s.vault_uuid().unwrap(), &txid).unwrap());
        s.conn().execute("UPDATE broadcast_leases SET created_at = strftime('%s','now') - 700 WHERE planned_tx_id=?1", [id]).unwrap();
    };
    let exposed_at = |id: i64| -> Option<i64> {
        let s = rig.state.store_guard().unwrap();
        s.conn().query_row("SELECT exposed_at FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap()
    };

    // (1) Crash BEFORE the send.
    lease_aged(id);
    assert_eq!(exposed_at(id), None, "a lease alone is not exposure");
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "leased: {v}");
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "re-sent under the recovered lease: {v}");
    assert_eq!(chain.lock().unwrap().sent.len(), 1);
    assert_eq!(tx_row(&rig.state, id), ("broadcasting".into(), Some(txid.clone()), 0));
    assert!(exposed_at(id).is_some());
    assert_eq!(events_of(&rig.state, "tx.broadcast_recovered"), 0);
    let details = event_details(&rig.state, "tx.broadcast");
    assert!(details.last().unwrap().contains("interrupted pass"), "{details:?}");

    // (2) Crash AFTER the send, server lying on transaction.get only: recovered via the
    // output history, not re-sent.
    chain.lock().unwrap().unknown_txids.insert(txid.clone());
    lease_aged(id);
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    assert_eq!(chain.lock().unwrap().sent.len(), 1, "never re-sent");
    assert_eq!(events_of(&rig.state, "tx.broadcast_recovered"), 1);
    assert_eq!(tx_row(&rig.state, id).0, "broadcasting");

    // (3) Both channels lie AND the broadcast is answered with an error while accepted:
    // the re-send is a definitive failure → strike + lease released — but the row is
    // exposed, so there is no un-gated window.
    { let mut c = chain.lock().unwrap(); c.hide_history = true; c.broadcast_error = Some("no (lie)".into()); c.forget_tx(&txid); }
    lease_aged(id);
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["broadcasted"].as_array().unwrap().is_empty(), "{v}");
    assert_eq!(v["strikes"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(chain.lock().unwrap().sent.len(), 2, "the re-send happened");
    assert_eq!(tx_row(&rig.state, id), ("signed".into(), Some(txid.clone()), 0), "lease released after a definitive failure");
    assert_eq!(strikes_of(&rig.state, id), 1);
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({})).await;
    assert_eq!(st, 409, "exposed even though un-leased and signed: {v}");
    assert!(v["error"].as_str().unwrap().contains("handed to the network earlier"), "{v}");
}

/// M4 over HTTP: with a heartbeat interval armed, a manual tick within one interval of
/// the previous send (by any caller) answers 409 "wait N s" and leases nothing; once the
/// interval has elapsed it sends; and a click while another pass is between its check and
/// its record is refused as "already running" — two concurrent clicks cannot both send.
#[tokio::test]
async fn manual_tick_is_paced_against_the_heartbeat_interval_and_concurrent_clicks() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    let f0 = fund(&chain, &old_address(0), 500_000, 42);
    let f1 = fund(&chain, &old_address(1), 400_000, 43);
    let f2 = fund(&chain, &old_address(2), 300_000, 44);
    let f3 = fund(&chain, &old_address(3), 200_000, 46);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let ids = plan_tx_ids(&rig.state);
    assert_eq!(ids.len(), 4);
    let input_of = |id: i64| -> String {
        let s = rig.state.store_guard().unwrap();
        let spec: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
        serde_json::from_str::<serde_json::Value>(&spec).unwrap()["inputs"][0].as_str().unwrap().to_string()
    };
    for id in &ids {
        let inp = input_of(*id);
        let prev = if inp.starts_with(&f0) { &f0 } else if inp.starts_with(&f1) { &f1 } else if inp.starts_with(&f2) { &f2 } else { &f3 };
        seed_signed_with_real_tx(&rig.state, *id, prev);
    }
    // An armed heartbeat (interval only — no beat actually spawned, so the timing is ours).
    rig.state.set_scheduler_interval(std::time::Duration::from_secs(600));
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["deferred"], 3, "{v}");
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 409, "within the shortest beat gap: {v}");
    let err = v["error"].as_str().unwrap();
    assert!(err.contains("wait") && err.contains("one broadcast per 300 s"), "the floor is half the interval (R5): {err}");
    assert_eq!(chain.lock().unwrap().sent.len(), 1);
    assert_eq!(count(&rig.state, "SELECT count(*) FROM broadcast_leases"), 0, "a refused tick leases nothing");
    // D92: the refused click is in the trail, with why.
    let refused = event_details(&rig.state, "engine.tick_refused");
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].starts_with("due=3 reason=paced — nothing sent: wait "), "{}", refused[0]);
    // Age both clocks (in-memory and the vault's) past the floor.
    let aged = now_unix() - 301;
    rig.state.set_last_broadcast_at(Some(aged as u64));
    { rig.state.store_guard().unwrap().set_setting("broadcast.last_at", &aged.to_string()).unwrap(); }
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(chain.lock().unwrap().sent.len(), 2);

    // Concurrent clicks: the first blocks inside the network phase (its tx leased); the
    // second finds the fourth tx due but the pass slot taken → refused, nothing leased.
    rig.state.set_last_broadcast_at(Some(aged as u64));
    { rig.state.store_guard().unwrap().set_setting("broadcast.last_at", &aged.to_string()).unwrap(); }
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    chain.lock().unwrap().broadcast_gate = Some(gate.clone());
    let base = rig.base.clone();
    let tok = rig.tok.clone();
    let inflight = tokio::spawn(async move {
        let r = client().post(format!("{base}/api/engine/tick")).header("x-longship-token", &tok).send().await.unwrap();
        let st = r.status().as_u16();
        let v: serde_json::Value = r.json().await.unwrap();
        (st, v)
    });
    wait_until("first click in flight", 20, || chain.lock().unwrap().broadcast_calls == 3).await;
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 409, "a second click during a pass: {v}");
    assert!(v["error"].as_str().unwrap().contains("already running"), "{v}");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM broadcast_leases"), 1, "only the in-flight lease exists");
    { let (open, cv) = &*gate; *open.lock().unwrap() = true; cv.notify_all(); }
    let (st, v) = inflight.await.unwrap();
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["deferred"], 1, "the fourth waits for the next interval: {v}");
    assert_eq!(chain.lock().unwrap().sent.len(), 3, "exactly one send per allowed pass");
    let mut uniq = chain.lock().unwrap().sent.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), 3, "three distinct txs, each once");
    // And right after: still paced (the in-flight click's send set the clock).
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 409, "{v}");
}

/// M5: with the scheduler OFF (`--tick-secs 0` — no heartbeat spawned), the manual tick is
/// the whole beat: it broadcasts, and once the tx is mined the next click confirms it at
/// depth, runs the completion verification, marks the plan completed and releases the
/// spent input — the README's "the same beat run by hand".
#[tokio::test]
async fn manual_tick_alone_confirms_verifies_and_completes_a_plan() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 45).await;
    assert!(!rig.state.is_scheduler_live(), "no heartbeat in this test");
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    assert_eq!(v["confirm_pass"]["confirmed"], 0, "{v}");
    assert_eq!(v["verification"], serde_json::Value::Null, "{v}");
    // Nothing lands yet: a tick with nothing due still runs the confirm pass (no-op here).
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["circuit_note"], "nothing due", "{v}");
    assert_eq!(tx_watch(&rig.state, id).0, "broadcasting");
    // Mined → the next click confirms (regtest depth 1), verifies, completes.
    chain.lock().unwrap().mine(Some(&txid));
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["confirm_pass"]["confirmed"], 1, "{v}");
    assert_eq!(v["verification"], true, "{v}");
    assert_eq!(tx_watch(&rig.state, id).0, "confirmed");
    assert_eq!(events_of(&rig.state, "tx.confirmed"), 1);
    assert_eq!(events_of(&rig.state, "plan.verified"), 1);
    assert_eq!(events_of(&rig.state, "plan.completed"), 1);
    assert_eq!(events_of(&rig.state, "engine.spent_inputs_pruned"), 1);
    let st_v = api_get(&rig, "setup/status").await;
    assert_eq!(st_v["plan"]["status"], "completed", "{st_v}");
    assert_eq!(st_v["plan"]["verification"]["status"], "verified", "{st_v}");
    // A completed plan: the tick is a quiet no-op.
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["broadcasted"].as_array().unwrap().is_empty(), "{v}");
    assert_eq!(events_of(&rig.state, "plan.completed"), 1);
}

/// D114: once a coin is spent and its `utxos` row pruned — every coin of a finished plan —
/// the label file still names its source wallet, read from the key origin of the PSBT the
/// wallet really built: for an import with a master fingerprint (origin `[fp/84'/1'/0']`),
/// one without (the xpub's own fingerprint), and one with no label typed.
#[tokio::test]
async fn label_file_names_the_source_wallet_of_a_pruned_coin_from_the_built_psbt() {
    for (fingerprint, label, want) in [
        (Some("976d1a60"), Some("Old Trezor"), "Old Trezor"),
        (None, Some("Cold storage"), "Cold storage"),
        (None, None, "Native SegWit #0"),
    ] {
        let chain = shared(HostileChain::new());
        let port = spawn_hostile_chain(chain.clone());
        let rig = start_rig(Network::Regtest, port, DIRECT).await;
        for (role, xpub, label, fingerprint) in [("old", TPUB_OLD, label, fingerprint), ("new", TPUB_NEW, None, None)] {
            let (st, v) = api_post(&rig, &format!("wallets/{role}/import"),
                serde_json::json!({"xpub": xpub, "script_type": "wpkh", "label": label, "fingerprint": fingerprint})).await;
            assert_eq!(st, 200, "import {role}: {v}");
        }
        let funding = fund(&chain, &old_address(0), 500_000, 46);
        let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
        assert_eq!(st, 200, "{v}");
        let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
        assert_eq!(st, 200, "{v}");
        let id = plan_tx_ids(&rig.state)[0];
        let (st, v) = api_post(&rig, &format!("txs/{id}/build"), serde_json::json!({})).await;
        assert_eq!(st, 200, "build: {v}");
        {
            let s = rig.state.store_guard().unwrap();
            let b64: String = s.conn().query_row(
                "SELECT psbt_base64 FROM psbts WHERE planned_tx_id=?1 AND kind='unsigned' ORDER BY id DESC LIMIT 1", [id], |r| r.get(0)).unwrap();
            let psbt: bdk_wallet::bitcoin::psbt::Psbt = b64.parse().unwrap();
            let txid = psbt.unsigned_tx.compute_txid().to_string();
            s.conn().execute("UPDATE planned_txs SET state='confirmed', txid=?1 WHERE id=?2", rusqlite::params![txid, id]).unwrap();
            let pruned = s.conn().execute("DELETE FROM utxos WHERE outpoint=?1", [format!("{funding}:0")]).unwrap();
            assert_eq!(pruned, 1, "the spent coin's row, as the confirm pass prunes it");
        }
        let r = client().get(format!("{}/api/plan/labels", rig.base)).header("x-longship-token", &rig.tok).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let body = r.text().await.unwrap();
        let coin = format!("{want} · {}:0", &funding[..8]);
        assert!(body.lines().count() >= 3, "{body}");
        for line in body.lines() {
            let rec: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(rec["label"].as_str().unwrap().starts_with(&coin), "want {coin}:\n{body}");
        }
    }
}

// =======================================================================================
// 11. Anything else with an attacker's eye
// =======================================================================================

/// The server's word on a txid is never used: a broadcast answered with a DIFFERENT txid is
/// recorded under the locally computed one; a broadcast answered with garbage (an error at
/// the client's parser) is still recorded through the existence check — no strike.
#[tokio::test]
async fn server_reported_txid_is_ignored_and_garbage_replies_still_record_the_local_txid() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    let f0 = fund(&chain, &old_address(0), 500_000, 19);
    let f1 = fund(&chain, &old_address(1), 400_000, 20);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let ids = plan_tx_ids(&rig.state);
    let input_of = |id: i64| -> String {
        let s = rig.state.store_guard().unwrap();
        let spec: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
        serde_json::from_str::<serde_json::Value>(&spec).unwrap()["inputs"][0].as_str().unwrap().to_string()
    };
    let mut txids = Vec::new();
    for id in &ids {
        let prev = if input_of(*id).starts_with(&f0) { &f0 } else { &f1 };
        txids.push(seed_signed_with_real_tx(&rig.state, *id, prev).0);
    }
    // (a) a plausible but WRONG txid.
    chain.lock().unwrap().broadcast_reported_txid = Some("ff".repeat(32));
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    let first = v["broadcasted"][0].as_str().unwrap().to_string();
    assert!(txids.contains(&first), "the LOCAL txid is recorded: {v}");
    assert_ne!(first, "ff".repeat(32));
    assert_eq!(tx_row(&rig.state, ids[0]).1.as_deref(), Some(txids[0].as_str()));
    // (b) garbage.
    chain.lock().unwrap().broadcast_reported_txid = Some("not-a-txid <b>".into());
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"].as_array().unwrap().len(), 1, "recorded via the existence check: {v}");
    assert!(v["strikes"].as_array().unwrap().is_empty(), "no strike for a server that cannot spell: {v}");
    for (id, txid) in ids.iter().zip(&txids) {
        assert_eq!(tx_row(&rig.state, *id), ("broadcasting".into(), Some(txid.clone()), 0));
        assert_eq!(strikes_of(&rig.state, *id), 0);
    }
    assert_eq!(count(&rig.state, "SELECT count(*) FROM planned_txs WHERE txid LIKE '%<%'"), 0);
    let bogus: i64 = {
        let s = rig.state.store_guard().unwrap();
        s.conn().query_row("SELECT count(*) FROM planned_txs WHERE txid = ?1", ["ff".repeat(32)], |r| r.get(0)).unwrap()
    };
    assert_eq!(bogus, 0, "the server's txid never lands in the store");
}

/// Server-controlled strings (a poisoned scan's error text, a broadcast error) reach the
/// audit log verbatim — the API serves them as JSON only — and the served SPA escapes the
/// event detail at its only HTML sink, behind a CSP that allows no external script.
#[tokio::test]
async fn hostile_error_strings_reach_the_event_log_raw_but_the_ui_escapes_at_the_sink() {
    // The markup core survives verbatim (the client wraps the server's message in JSON, so
    // quotes arrive backslash-escaped — the tag does not).
    let payload_core = "<img src=x onerror=alert(1)>";
    let payload = format!("{payload_core}\"'`=&");
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    fund(&chain, &old_address(0), 500_000, 21);
    chain.lock().unwrap().poison_all_history = Some(payload.clone());
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 502, "{v}");
    assert!(v["error"].as_str().unwrap().contains(payload_core), "the error text is passed through: {v}");
    let failed = event_details(&rig.state, "wallet.sync_failed");
    assert_eq!(failed.len(), 1);
    assert!(failed[0].contains(payload_core), "stored raw: {}", failed[0]);

    // The API surface is JSON, uncacheable.
    let r = client().get(format!("{}/api/events?kind=wallet.", rig.base)).header("x-longship-token", &rig.tok).send().await.unwrap();
    assert!(r.headers().get("content-type").unwrap().to_str().unwrap().starts_with("application/json"));
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["events"][0]["detail"].as_str().unwrap().contains(payload_core));

    // The SPA: every event row renders `esc(e.kind)` / `esc(e.detail…)` and nothing else
    // interpolates `e.detail`; the CSP forbids external scripts and framing.
    let r = client().get(format!("{}/", rig.base)).send().await.unwrap();
    let csp = r.headers().get("content-security-policy").expect("CSP header").to_str().unwrap().to_string();
    assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'") && csp.contains("connect-src 'self'"), "{csp}");
    assert!(!csp.contains("http:") && !csp.contains("https:"), "no remote origins: {csp}");
    let html = r.text().await.unwrap();
    // D87 renders a placeholder for an empty detail; the sink is still `esc(e.detail||…)`.
    assert!(html.contains("${esc(e.detail||"), "the activity list escapes event details");
    // The other readers of `e.detail`: the txid links, which extract bare hex by regex (no
    // text passes through), and the console line (D103), whose text reaches the page only
    // through `termMark` — escaped piece by piece around the grep marks.
    assert!(html.contains("eventTransactionLinks(e.detail)") && html.contains("[0-9a-f]{64}"), "txid links are regex-extracted hex, never raw detail");
    assert!(html.contains("function termMark(text,needle)") && html.contains("return out+esc(s.slice(i));") && html.contains("if(!needle || lower.length!==s.length) return esc(s);"),
        "the console line's text is escaped whether or not grep marks it");
    assert!(html.contains(r#"<span class="term-msg">${lead?`<b class="term-lead">${termMark(lead,needle)}</b><span class="term-rest"> · ${termMark(text,needle)}</span>`:termMark(text,needle)}</span>"#),
        "the console line's message goes through termMark and nothing else");
    assert!(html.contains("${esc(e.kind)}"), "the activity table escapes event kinds");
    let raw_detail_sinks = html.matches("${e.detail").count() + html.matches("${ev.detail").count();
    assert_eq!(raw_detail_sinks, 0, "an unescaped detail interpolation exists");
    let ev_detail_uses = html.matches("ev.detail").count();
    let ev_detail_escaped = html.matches("esc(ev.detail").count();
    assert_eq!(ev_detail_uses, ev_detail_escaped, "every ev.detail use is escaped");
    // The escape covers the characters this payload leans on.
    assert!(html.contains("'<':'&lt;'") && html.contains("'\"':'&quot;'") && html.contains("'`':'&#96;'") && html.contains("'=':'&#61;'"));
}

// =======================================================================================
// 12. D60 — split read / broadcast backends
// =======================================================================================

/// With a broadcast server configured, the SEND goes through the SOCKS proxy to that server
/// on a stream that offered fresh credentials (Tor stream isolation), while sync and
/// confirmation stay on the direct node connection; the tick says so; the status records
/// the isolated stream.
#[tokio::test]
async fn split_sends_go_via_the_broadcast_server_and_reads_stay_on_the_node() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let (socks, seen) = spawn_fake_socks5_recording();
    let broadcast_url = format!("tcp://127.0.0.1:{port}");
    let rig = start_rig(Network::Regtest, port, Transport { socks: Some(&socks), control: None, auth_kind: "none", broadcast: Some(&broadcast_url) }).await;
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 61).await;
    assert!(seen.lock().unwrap().is_empty(), "import + sync + plan never touched the SOCKS proxy");
    // D94: the status call as a periodic health check makes it — `send_probe=false` — tests
    // the read node and contacts NO pool server: nothing goes through the proxy, and the
    // send side is reported as configured, not as a probe result.
    for _ in 0..2 {
        let hc = api_get(&rig, "chain/status?probe=true&tor_proof=false&send_probe=false").await;
        assert_eq!(hc["electrum"]["ok"], true, "{hc}");
        assert_eq!(hc["broadcast"]["split"], true, "{hc}");
        assert_eq!(hc["broadcast"]["pool"], serde_json::json!([broadcast_url]), "{hc}");
        assert!(hc["broadcast"]["electrum"].is_null(), "not probed is not a result: {hc}");
        assert_eq!(hc["broadcast"]["servers"], serde_json::json!([]), "{hc}");
    }
    assert!(seen.lock().unwrap().is_empty(), "a health check never touches the SOCKS proxy");
    let tests = event_details(&rig.state, "chain.probe");
    assert_eq!(tests.len(), 1, "one row for the outcome, not one per check: {tests:?}");
    assert!(tests[0].starts_with("reads=ok sends_answering=not_checked tor=not_checked — "), "{}", tests[0]);
    let status = api_get(&rig, "chain/status?probe=false").await;
    assert_eq!(status["broadcast"]["split"], true, "{status}");
    assert_eq!(status["broadcast"]["electrum_url"], broadcast_url, "{status}");
    assert_eq!(status["transport"], "regtest direct", "reads: {status}");

    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    let note = v["circuit_note"].as_str().unwrap();
    assert!(note.contains(&format!("via the broadcast server {broadcast_url} over Tor (pool of 1)")), "{note}");
    assert!(note.contains("own Tor circuit"), "the isolation is stated: {note}");
    assert_eq!(chain.lock().unwrap().sent, vec![txid.clone()]);
    let creds = seen.lock().unwrap().clone();
    assert_eq!(creds.len(), 1, "exactly one stream through the proxy — the send: {creds:?}");
    assert_eq!(creds[0].len(), 16, "it offered fresh SOCKS credentials: {creds:?}");
    assert_eq!(tx_watch(&rig.state, id).0, "broadcasting");
    let status = api_get(&rig, "chain/status?probe=false").await;
    assert_eq!(status["rotation"]["last"]["isolated"], true, "{status}");
    assert_eq!(status["rotation"]["configured"], false, "{status}");
    let details = event_details(&rig.state, "engine.tick");
    assert!(details.iter().any(|d| d.contains("broadcast server")), "{details:?}");
    // D92: the transaction's own event carries the route — the server, the circuit request
    // (a tag of the credentials, never the credentials) — and the report reads it back.
    let sent = event_details(&rig.state, "tx.broadcast");
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(sent[0].starts_with(&format!(
        "id={id} txid={txid} via=127.0.0.1:{port} via_kind=pool pool=1 tor=yes own_circuit=yes circuit_tag=")), "{}", sent[0]);
    assert!(sent[0].contains(" newnym=off prev_via=none skipped=0 ") && sent[0].contains(" trigger=manual failures_before=0"), "{}", sent[0]);
    assert!(!sent[0].contains(&creds[0]), "the SOCKS credentials themselves are never recorded");
    let report = api_get(&rig, "events/sends").await;
    assert_eq!(report["sends"][0]["server"], format!("127.0.0.1:{port}"), "{report}");
    assert_eq!(report["sends"][0]["txid"], txid, "{report}");
    assert_eq!(report["sends"][0]["own_circuit"], true, "{report}");
    assert_eq!(report["sends"][0]["sent_inside_window"], true, "{report}");
    assert_eq!(report["checks"]["all_good"], true, "{report}");

    // The confirm pass reads from the node, not the proxy.
    chain.lock().unwrap().mine(Some(&txid));
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["confirm_pass"]["confirmed"], 1, "{v}");
    assert_eq!(seen.lock().unwrap().len(), 1, "confirming opened no proxy stream");
}

/// Every send is its own stream: two transactions, two distinct sets of SOCKS credentials.
#[tokio::test]
async fn each_send_opens_its_own_isolated_stream() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let (socks, seen) = spawn_fake_socks5_recording();
    let broadcast_url = format!("tcp://127.0.0.1:{port}");
    let rig = start_rig(Network::Regtest, port, Transport { socks: Some(&socks), control: None, auth_kind: "none", broadcast: Some(&broadcast_url) }).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    let f0 = fund(&chain, &old_address(0), 500_000, 62);
    let f1 = fund(&chain, &old_address(1), 400_000, 63);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let ids = plan_tx_ids(&rig.state);
    assert_eq!(ids.len(), 2, "{v}");
    let input_of = |id: i64| -> String {
        let s = rig.state.store_guard().unwrap();
        let spec: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
        serde_json::from_str::<serde_json::Value>(&spec).unwrap()["inputs"][0].as_str().unwrap().to_string()
    };
    for id in &ids {
        let prev = if input_of(*id).starts_with(&f0) { &f0 } else { &f1 };
        seed_signed_with_real_tx(&rig.state, *id, prev);
    }
    server::scheduler::spawn(rig.state.clone(), std::time::Duration::from_secs(1));
    // How long this takes is RANDOM (see the 150 s wait above): two windows that opened
    // unsent are re-anchored with an exponential wake draw (mean 10 s, cap 60 s at a 1 s
    // beat). 40 s failed about one run in ten, on a Mac and on GitHub's runner alike.
    wait_until("both broadcasting", 150, || ids.iter().all(|id| tx_watch(&rig.state, *id).0 == "broadcasting")).await;
    assert_eq!(chain.lock().unwrap().sent.len(), 2);
    let creds = seen.lock().unwrap().clone();
    assert!(creds.len() >= 2, "{creds:?}");
    assert!(creds.iter().all(|c| c.len() == 16), "{creds:?}");
    let distinct: std::collections::HashSet<&String> = creds.iter().collect();
    assert_eq!(distinct.len(), creds.len(), "no two streams shared credentials: {creds:?}");
}

/// An unreachable broadcast server holds the send: nothing is leased, the tx stays
/// `signed`, the beat reports why — and the node is NEVER used as a fallback.
#[tokio::test]
async fn unreachable_broadcast_server_holds_the_send_and_never_falls_back_to_the_node() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let (socks, seen) = spawn_fake_socks5_recording();
    let rig = start_rig(Network::Regtest, port, Transport { socks: Some(&socks), control: None, auth_kind: "none", broadcast: Some("tcp://127.0.0.1:1") }).await;
    let (_funding, id, _txid) = funded_signed_plan(&rig, &chain, 64).await;
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert!(v["broadcasted"].as_array().unwrap().is_empty(), "{v}");
    let warnings = v["warnings"].as_array().unwrap().iter().map(|w| w.as_str().unwrap().to_string()).collect::<Vec<_>>().join(" | ");
    assert!(warnings.contains("none of the 1 broadcast server answered over Tor"), "{warnings}");
    assert!(warnings.contains("NOT used as a fallback"), "{warnings}");
    assert_eq!(tx_watch(&rig.state, id).0, "signed", "still due, nothing leased");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM planned_txs WHERE state='broadcasting'"), 0);
    assert!(chain.lock().unwrap().sent.is_empty(), "the node never saw the transaction");
    assert_eq!(seen.lock().unwrap().len(), 1, "one attempted proxy stream (refused upstream)");
    // D92: the held send is in the trail once — at the start of the streak, not per beat —
    // and the first pass that gets through closes it.
    let down = event_details(&rig.state, "scheduler.backend_unreachable");
    assert_eq!(down.len(), 1, "{down:?}");
    assert!(down[0].contains("none of the 1 broadcast server answered over Tor"), "{}", down[0]);
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(events_of(&rig.state, "scheduler.backend_unreachable"), 1, "one event per streak");
    assert_eq!(events_of(&rig.state, "tx.broadcast"), 0);
    assert_eq!(events_of(&rig.state, "scheduler.backend_restored"), 0);
}

/// D62 — a pool: consecutive sends go to DIFFERENT servers (the previous one is put last
/// in the next order), so no single server sees the whole migration; a dead server in the
/// pool is skipped for the next one, never for the node.
#[tokio::test]
async fn pool_rotates_servers_between_sends_and_skips_a_dead_one() {
    let chain_a = shared(HostileChain::new());
    let port_a = spawn_hostile_chain(chain_a.clone());
    let chain_b = shared(HostileChain::new());
    let port_b = spawn_hostile_chain(chain_b.clone());
    let (socks, seen) = spawn_fake_socks5_recording();
    // Reads from A (the "node"); sends through the pool {dead, A, B} via the proxy.
    let pool = format!("tcp://127.0.0.1:1,tcp://127.0.0.1:{port_a},tcp://127.0.0.1:{port_b}");
    let rig = start_rig(Network::Regtest, port_a, Transport { socks: Some(&socks), control: None, auth_kind: "none", broadcast: Some(&pool) }).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    let f0 = fund(&chain_a, &old_address(0), 500_000, 71);
    let f1 = fund(&chain_a, &old_address(1), 400_000, 72);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let ids = plan_tx_ids(&rig.state);
    assert_eq!(ids.len(), 2, "{v}");
    let input_of = |id: i64| -> String {
        let s = rig.state.store_guard().unwrap();
        let spec: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
        serde_json::from_str::<serde_json::Value>(&spec).unwrap()["inputs"][0].as_str().unwrap().to_string()
    };
    let mut txids = Vec::new();
    for id in &ids {
        let prev = if input_of(*id).starts_with(&f0) { &f0 } else { &f1 };
        txids.push(seed_signed_with_real_tx(&rig.state, *id, prev).0);
    }
    let status = api_get(&rig, "chain/status?probe=false").await;
    assert_eq!(status["broadcast"]["pool"].as_array().unwrap().len(), 3, "{status}");

    // First send: manual tick — lands on A or B, never fails on the dead server.
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"].as_array().unwrap().len(), 1, "{v}");
    assert!(v["circuit_note"].as_str().unwrap().contains("(pool of 3)"), "{v}");
    let first_server = rig.state.last_broadcast_server().expect("a pool server was recorded");
    assert!(first_server.ends_with(&format!(":{port_a}")) || first_server.ends_with(&format!(":{port_b}")), "{first_server}");
    // Second send: the heartbeat — must use the OTHER live server.
    server::scheduler::spawn(rig.state.clone(), std::time::Duration::from_secs(1));
    // How long this takes is RANDOM (see the 150 s wait above): two windows that opened
    // unsent are re-anchored with an exponential wake draw (mean 10 s, cap 60 s at a 1 s
    // beat). 40 s failed about one run in ten, on a Mac and on GitHub's runner alike.
    wait_until("both broadcasting", 150, || ids.iter().all(|id| tx_watch(&rig.state, *id).0 == "broadcasting")).await;
    let second_server = rig.state.last_broadcast_server().unwrap();
    assert_ne!(first_server, second_server, "consecutive sends never reuse a server when the pool allows");
    let a = chain_a.lock().unwrap().sent.clone();
    let b = chain_b.lock().unwrap().sent.clone();
    assert_eq!(a.len(), 1, "A saw one: {a:?}");
    assert_eq!(b.len(), 1, "B saw one: {b:?}");
    let mut all = a.clone(); all.extend(b.clone()); all.sort();
    let mut expected = txids.clone(); expected.sort();
    assert_eq!(all, expected, "each transaction went out exactly once, to different servers");
    // Every attempted stream offered fresh credentials (dead-server attempts included).
    let creds = seen.lock().unwrap().clone();
    assert!(creds.len() >= 2 && creds.iter().all(|c| c.len() == 16), "{creds:?}");
    let distinct: std::collections::HashSet<&String> = creds.iter().collect();
    assert_eq!(distinct.len(), creds.len(), "{creds:?}");
    // D107: a send at 1 sat/vB or more never asks a server for its relay fee.
    for c in [&chain_a, &chain_b] {
        assert!(!c.lock().unwrap().requests.iter().any(|m| m == "blockchain.relayfee"), "an ordinary send asks nothing new");
    }
}

/// The D107 opening: pool {A, B} through the fake proxy, reads from A, one coin planned on a
/// manual 0.2–0.3 sat/vB range (a sub-1 market) and signed. Returns (rig, ids, txid, urls).
async fn sub_one_sat_pool_plan(chain_a: &SharedChain, port_a: u16, port_b: u16, tag: u8) -> (Rig, i64, String, String, String) {
    let socks = spawn_fake_socks5();
    let (url_a, url_b) = (format!("tcp://127.0.0.1:{port_a}"), format!("tcp://127.0.0.1:{port_b}"));
    let pool = format!("{url_a},{url_b}");
    let rig = start_rig(Network::Regtest, port_a, Transport { socks: Some(&socks), control: None, auth_kind: "none", broadcast: Some(&pool) }).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    let funding = fund(chain_a, &old_address(0), 500_000, tag);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2, "fee_range_sat_per_vb": [0.2, 0.3]})).await;
    assert_eq!(st, 200, "a sub-1 manual range is accepted (D107): {v}");
    let ids = plan_tx_ids(&rig.state);
    assert_eq!(ids.len(), 1, "{v}");
    let (txid, _) = seed_signed_with_real_tx(&rig.state, ids[0], &funding);
    (rig, ids[0], txid, url_a, url_b)
}

/// D107: a sub-1 sat/vB transaction is not handed to a pool server whose node would refuse
/// it. B answers `blockchain.relayfee` = 1 sat/vB (one in five bundled servers, measured
/// 2026-10-08); A answers 0.1. With A as the previous server, B is tried first: the
/// transaction is HELD — nothing sent to B, no strike, the row still `signed`, one
/// `chain.broadcast_server_relay_floor` note naming both rates — and the next beat sends it
/// through A.
#[tokio::test]
async fn sub_one_sat_send_is_held_from_a_server_that_would_not_relay_it() {
    let chain_a = shared(HostileChain::new());
    let port_a = spawn_hostile_chain(chain_a.clone());
    let chain_b = shared(HostileChain::new());
    let port_b = spawn_hostile_chain(chain_b.clone());
    chain_a.lock().unwrap().relay_fee = Some(0.000_001); // 0.1 sat/vB
    chain_b.lock().unwrap().relay_fee = Some(0.000_01); // 1 sat/vB
    let (rig, id, txid, url_a, _url_b) = sub_one_sat_pool_plan(&chain_a, port_a, port_b, 81).await;
    rig.state.record_broadcast_server(&url_a); // the previous server goes last → B first

    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([]), "held, not sent: {v}");
    assert!(chain_b.lock().unwrap().sent.is_empty(), "B never received the transaction");
    assert!(chain_b.lock().unwrap().requests.iter().any(|m| m == "blockchain.relayfee"), "B was asked");
    assert_eq!(events_of(&rig.state, "chain.broadcast_server_relay_floor"), 1);
    let note = event_details(&rig.state, "chain.broadcast_server_relay_floor").remove(0);
    assert!(note.contains(&format!("server=127.0.0.1:{port_b}")) && note.contains("relay_floor=1 ") && note.contains("holds=1/3") && note.contains("NOT sent"), "{note}");
    assert_eq!(events_of(&rig.state, "tx.broadcast_attempt_failed"), 0, "no strike");
    assert_eq!(tx_row(&rig.state, id).0, "signed", "due again, nothing exposed");

    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    assert_eq!(chain_a.lock().unwrap().sent, vec![txid.clone()], "A carried it");
    assert!(chain_b.lock().unwrap().sent.is_empty());
    assert_eq!(events_of(&rig.state, "chain.broadcast_server_relay_floor"), 1, "A's 0.1 floor is no reason to hold");
    assert_eq!(events_of(&rig.state, "tx.broadcast_attempt_failed"), 0);
    assert_eq!(tx_row(&rig.state, id).0, "broadcasting");
}

/// D107, the bound: when every pool server answers a relay fee above the transaction's rate,
/// the transaction is held at most `RELAY_FLOOR_HOLDS_PER_TX` (3) times, then sent anyway —
/// a refusal would strike as before; a pool that cannot relay the rate never holds it forever.
/// A server that cannot say (`relayfee` unknown) is used as before.
#[tokio::test]
async fn relay_floor_holds_are_bounded_then_the_send_goes_ahead() {
    let chain_a = shared(HostileChain::new());
    let port_a = spawn_hostile_chain(chain_a.clone());
    let chain_b = shared(HostileChain::new());
    let port_b = spawn_hostile_chain(chain_b.clone());
    chain_a.lock().unwrap().relay_fee = Some(0.000_01);
    chain_b.lock().unwrap().relay_fee = Some(0.000_01);
    let (rig, id, txid, _a, _b) = sub_one_sat_pool_plan(&chain_a, port_a, port_b, 82).await;
    for n in 1..=3 {
        let (st, v) = tick(&rig).await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["broadcasted"], serde_json::json!([]), "hold {n}: {v}");
        assert_eq!(events_of(&rig.state, "chain.broadcast_server_relay_floor"), n);
    }
    let asked = |c: &SharedChain| c.lock().unwrap().requests.iter().filter(|m| *m == "blockchain.relayfee").count();
    assert_eq!(asked(&chain_a) + asked(&chain_b), 3);
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "past the bound the send goes ahead: {v}");
    assert_eq!(asked(&chain_a) + asked(&chain_b), 3, "and nobody is asked again");
    assert_eq!(tx_row(&rig.state, id).0, "broadcasting");

    // A server that does not know the method is simply used.
    let chain_c = shared(HostileChain::new());
    let port_c = spawn_hostile_chain(chain_c.clone());
    let chain_d = shared(HostileChain::new());
    let port_d = spawn_hostile_chain(chain_d.clone());
    let (rig, _id, txid, _c, _d) = sub_one_sat_pool_plan(&chain_c, port_c, port_d, 83).await;
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "relayfee unknown → sent as before: {v}");
    assert_eq!(events_of(&rig.state, "chain.broadcast_server_relay_floor"), 0);
}

/// D108 (audit H-9): a transaction is shown to at most three pool servers, ever. Four pool
/// servers; the transaction is evicted everywhere before every look, so every look re-sends
/// it. Without the cap the shuffled order would hand it to all four within a few rounds;
/// with it, its send, re-sends and looks name three servers at most, and after the third
/// time the network takes it back it is reported stuck — once.
#[tokio::test]
async fn resends_stay_within_three_servers_and_a_tx_that_keeps_leaving_is_reported_stuck() {
    let chains: Vec<SharedChain> = (0..4).map(|_| shared(HostileChain::new())).collect();
    let ports: Vec<u16> = chains.iter().map(|c| spawn_hostile_chain(c.clone())).collect();
    let socks = spawn_fake_socks5();
    let pool = ports.iter().map(|p| format!("tcp://127.0.0.1:{p}")).collect::<Vec<_>>().join(",");
    let rig = start_rig(Network::Regtest, ports[0], Transport { socks: Some(&socks), control: None, auth_kind: "none", broadcast: Some(&pool) }).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    let funding = fund(&chains[0], &old_address(0), 500_000, 91);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let ids = plan_tx_ids(&rig.state);
    assert_eq!(ids.len(), 1);
    let (txid, _) = seed_signed_with_real_tx(&rig.state, ids[0], &funding);
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");

    // Right after the send nothing is asked: the first look is 30 min–3 h away.
    let (st, _) = tick(&rig).await;
    assert_eq!(st, 200);
    assert_eq!(events_of(&rig.state, "tx.mempool_check") + events_of(&rig.state, "tx.rebroadcast"), 0, "no look within minutes of the send");

    let age = || {
        let aged = now_unix() - 37 * 3600;
        rig.state.set_last_broadcast_at(Some(aged as u64));
        let s = rig.state.store_guard().unwrap();
        s.set_setting("broadcast.last_at", &aged.to_string()).unwrap();
        s.conn().execute("UPDATE planned_txs SET last_rebroadcast_ts = ?1, updated_at = ?1 WHERE id = ?2",
            rusqlite::params![aged, ids[0]]).unwrap();
    };
    for round in 0..8 {
        for c in &chains {
            let mut g = c.lock().unwrap();
            g.txs.remove(&txid);
            g.mempool.remove(&txid);
        }
        age();
        let (st, v) = tick(&rig).await;
        assert_eq!(st, 200, "round {round}: {v}");
    }
    let resends = events_of(&rig.state, "tx.rebroadcast");
    assert!(resends >= 6, "most rounds re-sent it ({resends})");
    // Every contact about this tx — send, re-sends, looks — names at most three servers.
    let mut servers = std::collections::BTreeSet::new();
    for kind in ["tx.broadcast", "tx.rebroadcast", "tx.rebroadcast_failed", "tx.mempool_check"] {
        for d in event_details(&rig.state, kind) {
            if let Some(via) = d.split_whitespace().find_map(|t| t.strip_prefix("via=")) {
                servers.insert(via.to_string());
            }
        }
    }
    assert!(!servers.is_empty() && servers.len() <= 3, "shown to at most three servers: {servers:?}");
    let shown: usize = chains.iter().filter(|c| !c.lock().unwrap().sent.is_empty()).count();
    assert!(shown <= 3, "at most three servers ever received it ({shown})");
    // Stuck after the third return, once.
    assert_eq!(events_of(&rig.state, "tx.stuck"), 1);
    let stuck = event_details(&rig.state, "tx.stuck").remove(0);
    assert!(stuck.contains(&format!("txid={txid}")) && stuck.contains("resends=3"), "{stuck}");
    // The status a reader sees: a problem, with the reason.
    let report = api_get(&rig, "events/sends").await;
    assert!(report["attention"]["items"].as_array().unwrap().iter()
        .any(|i| i["kind"] == "tx.stuck" && i["level"] == "problem"), "{}", report["attention"]);
}

/// D112, from the 2026-10-06 mainnet run (send #13): a mempool look between two sends must
/// not make the second send forget which server the first one used. Pool {A, B}: tx 1 goes
/// to one of them; a look then asks the OTHER (the tx is known there, nothing is re-sent);
/// tx 2 must go to the look's server — the one that did not carry tx 1. Before D112 the look
/// overwrote "the previous server" and tx 2 went back to tx 1's server, every time.
#[tokio::test]
async fn a_mempool_look_between_two_sends_never_sends_them_to_the_same_server() {
    let chain_a = shared(HostileChain::new());
    let port_a = spawn_hostile_chain(chain_a.clone());
    let chain_b = shared(HostileChain::new());
    let port_b = spawn_hostile_chain(chain_b.clone());
    let socks = spawn_fake_socks5();
    let pool = format!("tcp://127.0.0.1:{port_a},tcp://127.0.0.1:{port_b}");
    let rig = start_rig(Network::Regtest, port_a, Transport { socks: Some(&socks), control: None, auth_kind: "none", broadcast: Some(&pool) }).await;
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    let f0 = fund(&chain_a, &old_address(0), 500_000, 95);
    let f1 = fund(&chain_a, &old_address(1), 400_000, 96);
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2})).await;
    assert_eq!(st, 200, "{v}");
    let ids = plan_tx_ids(&rig.state);
    assert_eq!(ids.len(), 2, "{v}");
    let funding_of = |id: i64| -> String {
        let s = rig.state.store_guard().unwrap();
        let spec: String = s.conn().query_row("SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
        let input = serde_json::from_str::<serde_json::Value>(&spec).unwrap()["inputs"][0].as_str().unwrap().to_string();
        if input.starts_with(&f0) { f0.clone() } else { f1.clone() }
    };

    // Send 1 (only tx 1 is signed).
    let (txid1, raw1) = seed_signed_with_real_tx(&rig.state, ids[0], &funding_of(ids[0]));
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid1]), "{v}");
    let first = rig.state.last_broadcast_server().expect("the send's server is remembered");

    // Both servers hold tx 1, so the look finds it and re-sends nothing.
    for c in [&chain_a, &chain_b] {
        c.lock().unwrap().add_tx(&raw1);
    }
    let aged = now_unix() - 37 * 3600;
    rig.state.set_last_broadcast_at(Some(aged as u64));
    {
        let s = rig.state.store_guard().unwrap();
        s.set_setting("broadcast.last_at", &aged.to_string()).unwrap();
        s.conn().execute("UPDATE planned_txs SET last_rebroadcast_ts = ?1, updated_at = ?1 WHERE id = ?2",
            rusqlite::params![aged, ids[0]]).unwrap();
    }
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(events_of(&rig.state, "tx.mempool_check"), 1, "one look");
    assert_eq!(events_of(&rig.state, "tx.rebroadcast"), 0, "nothing re-sent");
    let look = event_details(&rig.state, "tx.mempool_check").remove(0);
    let look_via = look.split_whitespace().find_map(|t| t.strip_prefix("via=")).unwrap().to_string();
    assert!(!first.ends_with(&look_via), "the look asked the other server: {look}");
    assert_eq!(rig.state.last_broadcast_server().as_deref(), Some(first.as_str()), "a look is not a send");

    // Send 2 must avoid send 1's server.
    let (txid2, _) = seed_signed_with_real_tx(&rig.state, ids[1], &funding_of(ids[1]));
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid2]), "{v}");
    let second = rig.state.last_broadcast_server().unwrap();
    assert_ne!(first, second, "the send after a look does not go back to the previous send's server");
    let report = api_get(&rig, "events/sends").await;
    assert_eq!(report["checks"]["same_server_twice_in_a_row"], 0, "{}", report["checks"]);
    let sent = |c: &SharedChain| c.lock().unwrap().sent.clone();
    assert_eq!(sent(&chain_a).len() + sent(&chain_b).len(), 2, "each transaction was handed over once");
    assert_eq!(sent(&chain_a).len(), 1, "one each: {:?} / {:?}", sent(&chain_a), sent(&chain_b));
}

// =======================================================================================
// Decision #12: a mempool competitor reported alongside ours is warned, never silent
// =======================================================================================

/// Decision #12: the server reports OUR broadcast tx AND a competing unconfirmed spend of
/// its input, with ours the one bdk's canonical view lists (the competitor hidden — the
/// shape that used to be silent). The beat must WARN — `tx.contested` once, surfaced by
/// the tick's `confirm_pass.contested`, its `warnings`, and `/engine/status.contested` —
/// and change nothing: the row stays `broadcasting`, its claim and signed hex survive, no
/// `tx.conflicted`/`tx.conflict_lost`, and the acknowledged release is still refused. Once
/// the competitor is actually mined the existing path takes over (`conflicted`), and the
/// status count drops with it.
#[tokio::test]
async fn mempool_competitor_hidden_behind_ours_is_warned_not_conflicted() {
    use bdk_wallet::bitcoin::Txid;
    use std::str::FromStr;
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (funding, id, txid) = funded_signed_plan(&rig, &chain, 12).await;
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcasted"], serde_json::json!([txid]), "{v}");
    assert_eq!(tx_row(&rig.state, id).0, "broadcasting");

    // bdk orders equal-`seen_at` mempool txs by txid and lists the greater one as canonical;
    // craft a competitor whose txid sorts BELOW ours so ours stays canonical and the
    // competitor is the hidden one.
    let ours = Txid::from_str(&txid).unwrap();
    let (foreign, foreign_hex) = (0..256u64)
        .map(|k| make_raw_tx(&[(&funding, 0)], &[("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_string(), 490_000 - k)]))
        .find(|(t, _)| Txid::from_str(t).unwrap() < ours)
        .expect("a competitor txid below ours within 256 tries");
    chain.lock().unwrap().add_tx(&foreign_hex);
    assert!(chain.lock().unwrap().mempool.contains(&txid) && chain.lock().unwrap().mempool.contains(&foreign), "both spends sit in the server's mempool");

    for beat in 1..=2 {
        let (st, v) = tick(&rig).await;
        assert_eq!(st, 200, "beat {beat}: {v}");
        assert_eq!(v["confirm_pass"]["contested"], 1, "beat {beat}: {v}");
        assert_eq!(v["confirm_pass"]["conflicted"], 0, "beat {beat}: {v}");
        let warns = v["warnings"].as_array().unwrap();
        assert!(warns.iter().any(|w| w.as_str().unwrap().contains("contested") && w.as_str().unwrap().contains("tx.contested")), "beat {beat}: {v}");
        assert_eq!(tx_row(&rig.state, id).0, "broadcasting", "beat {beat}: warning only — no state change");
        assert_eq!(events_of(&rig.state, "tx.contested"), 1, "beat {beat}: logged once");
        assert_eq!(events_of(&rig.state, "tx.conflicted"), 0, "beat {beat}");
        assert_eq!(events_of(&rig.state, "tx.conflict_lost"), 0, "beat {beat}");
        let detail = event_details(&rig.state, "tx.contested").remove(0);
        assert!(detail.contains(&format!("id={id} our={txid}")) && detail.contains(&foreign) && detail.contains(&format!("{funding}:0")), "{detail}");
        let status = api_get(&rig, "engine/status").await;
        assert_eq!(status["contested"], 1, "beat {beat}: {status}");
        assert_eq!(status["conflicted"], 0, "beat {beat}: {status}");
    }
    // The release gate is untouched: a broadcast row is network-exposed, so reset is
    // refused exactly as before, and nothing is archived or released on the warning.
    let (st, v) = api_post(&rig, "plan/reset", serde_json::json!({"acknowledge_dead_conflicts": true})).await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(tx_row(&rig.state, id).0, "broadcasting");
    assert_eq!(signed_blobs(&rig.state, id), 1, "the signed hex survives");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM utxos WHERE spent_in_plan=1"), 1, "input still claimed");
    assert_eq!(count(&rig.state, "SELECT count(*) FROM plans"), 1);
    assert_eq!(events_of(&rig.state, "tx.conflict_released"), 0);

    // The competitor is mined: the existing path flags the row conflicted, the warning is
    // not repeated, and the status count follows the row out of `broadcasting`.
    chain.lock().unwrap().mine(Some(&foreign));
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["confirm_pass"]["conflicted"], 1, "{v}");
    assert_eq!(v["confirm_pass"]["contested"], 0, "{v}");
    assert_eq!(tx_row(&rig.state, id).0, "conflicted");
    assert_eq!(events_of(&rig.state, "tx.conflicted"), 1);
    assert_eq!(events_of(&rig.state, "tx.contested"), 1);
    let status = api_get(&rig, "engine/status").await;
    assert_eq!((status["contested"].as_u64(), status["conflicted"].as_u64()), (Some(0), Some(1)), "{status}");
}

// =======================================================================================
// Audit 2026-09-07 F02/F04 — the broadcast pass's slow phases vs. a pause / a vault switch
// =======================================================================================

/// F04: a Pause acknowledged while the pass is still in connection setup (the broadcast
/// connection's `server.ping` held behind the gate, nothing leased yet) means NOTHING is
/// sent when setup finishes — the admission check reads the live flag, not the snapshot
/// taken before the slow phases. The row stays `signed` and un-exposed; Resume + tick
/// sends it, proving the pause — not a broken pass — held it.
#[tokio::test]
async fn pause_acknowledged_during_connection_setup_prevents_the_send() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (_funding, id, txid) = funded_signed_plan(&rig, &chain, 61).await;
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    { let mut c = chain.lock().unwrap(); c.ping_gate = Some(gate.clone()); c.ping_entered = false; }

    let base = rig.base.clone();
    let tok = rig.tok.clone();
    let inflight = tokio::spawn(async move {
        let r = client().post(format!("{base}/api/engine/tick")).header("x-longship-token", &tok).send().await.unwrap();
        let st = r.status().as_u16();
        let v: serde_json::Value = r.json().await.unwrap();
        (st, v)
    });
    wait_until("broadcast connection blocked in its ping, before any lease", 20, || chain.lock().unwrap().ping_entered).await;
    assert_eq!(tx_row(&rig.state, id).2, 0, "nothing leased while the connection is being set up");
    let (st, v) = api_post(&rig, "engine/pause", serde_json::json!({})).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["broadcast_in_flight"], true, "the acknowledgement names the pass in flight: {v}");
    assert!(chain.lock().unwrap().sent.is_empty());

    { let (open, cv) = &*gate; *open.lock().unwrap() = true; cv.notify_all(); }
    let (st, v) = inflight.await.unwrap();
    assert_eq!(st, 200, "{v}");
    assert!(chain.lock().unwrap().sent.is_empty(), "nothing may leave after a pause was acknowledged: {v}");
    let (row_state, _txid, leases) = tx_row(&rig.state, id);
    assert_eq!((row_state.as_str(), leases), ("signed", 0), "never leased, never exposed");
    assert_eq!(events_of(&rig.state, "tx.broadcast"), 0);

    chain.lock().unwrap().ping_gate = None;
    assert_eq!(api_post(&rig, "engine/resume", serde_json::json!({})).await.0, 200);
    let (st, v) = tick(&rig).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(chain.lock().unwrap().sent, vec![txid], "resumed: the held tx goes out");
}

/// F02: a vault switch while the pass is in connection setup must not send the REPLACEMENT
/// vault's rows over the connection opened for the ORIGINAL vault (same numeric plan id,
/// different backend — the audit's shape). The pass abandons itself; neither backend
/// receives anything; the next tick, in the replacement's own context, sends through the
/// replacement's backend. D124: on the user's own node (regtest here) the first connection a
/// pass opens is the address check's (step 0a), so that is where the switch lands; its
/// record phase re-checks the generation and abandons the pass the same way step 0d does.
#[tokio::test]
async fn vault_switch_during_connection_setup_sends_nothing_through_the_old_connection() {
    let chain_a = shared(HostileChain::new());
    let port_a = spawn_hostile_chain(chain_a.clone());
    let a = start_rig(Network::Regtest, port_a, DIRECT).await;
    let (_, _a_id, _a_txid) = funded_signed_plan(&a, &chain_a, 62).await;
    let chain_b = shared(HostileChain::new());
    let port_b = spawn_hostile_chain(chain_b.clone());
    let b = start_rig(Network::Regtest, port_b, DIRECT).await;
    let (_, b_id, b_txid) = funded_signed_plan(&b, &chain_b, 63).await;
    // B's vault remembers its own backend: installed into A's process it rebinds the
    // chain settings to B's server (what a real vault switch does).
    { let s = b.state.store_guard().unwrap(); s.set_setting("chain.electrum_url", &format!("tcp://127.0.0.1:{port_b}")).unwrap(); }
    b.state.lock();
    let replacement = Store::open(&b.db_path, "pw").unwrap();

    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    { let mut c = chain_a.lock().unwrap(); c.ping_gate = Some(gate.clone()); c.ping_entered = false; }
    let base = a.base.clone();
    let tok = a.tok.clone();
    let inflight = tokio::spawn(async move {
        let r = client().post(format!("{base}/api/engine/tick")).header("x-longship-token", &tok).send().await.unwrap();
        let st = r.status().as_u16();
        let v: serde_json::Value = r.json().await.unwrap();
        (st, v)
    });
    wait_until("A's broadcast connection blocked in its ping", 20, || chain_a.lock().unwrap().ping_entered).await;
    a.state.install_store(replacement, &b.db_path);
    assert_eq!(a.state.electrum_url(), Some(format!("tcp://127.0.0.1:{port_b}")), "B's backend is now configured");

    { let (open, cv) = &*gate; *open.lock().unwrap() = true; cv.notify_all(); }
    let (st, v) = inflight.await.unwrap();
    assert_eq!(st, 200, "{v}");
    let note = v["broadcast"]["circuit_note"].as_str().or(v["circuit_note"].as_str()).unwrap_or("");
    assert!(note.contains("changed during connection setup"), "the pass must say why it abandoned: {v}");
    assert!(chain_a.lock().unwrap().sent.is_empty(), "A's connection carried nothing of B's");
    assert!(chain_b.lock().unwrap().sent.is_empty(), "and B's backend was not used by the stale pass");
    let (row_state, _txid, leases) = tx_row(&a.state, b_id);
    assert_eq!((row_state.as_str(), leases), ("signed", 0), "B's row untouched: no lease, no exposure");

    // In B's own context the send goes through B's backend.
    chain_a.lock().unwrap().ping_gate = None;
    let (st, v) = tick(&a).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(chain_b.lock().unwrap().sent, vec![b_txid]);
    assert!(chain_a.lock().unwrap().sent.is_empty());
}

// =======================================================================================
// 13. first-box-run 05 — the connection test reports each check as it finishes
// =======================================================================================

/// A gate a mock waits behind until the test opens it.
type Gate = Arc<(Mutex<bool>, Condvar)>;
fn gate() -> Gate {
    Arc::new((Mutex::new(false), Condvar::new()))
}
fn open_gate(g: &Gate) {
    *g.0.lock().unwrap() = true;
    g.1.notify_all();
}
fn wait_gate(g: &Gate) {
    let mut open = g.0.lock().unwrap();
    while !*open {
        open = g.1.wait(open).unwrap();
    }
}

/// A regtest Electrum server that answers a probe (ping, genesis header, tip) with the tip
/// height given; with a gate, it answers nothing until the test opens it.
fn spawn_probe_electrum(tip: u64, hold: Option<Gate>) -> u16 {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let genesis = bdk_wallet::bitcoin::consensus::encode::serialize_hex(
        &bdk_wallet::bitcoin::constants::genesis_block(Network::Regtest).header);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { break };
            let (genesis, hold) = (genesis.clone(), hold.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut conn = conn;
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    if let Some(g) = &hold { wait_gate(g); }
                    let Ok(req) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                    let result = match req["method"].as_str().unwrap_or("") {
                        "server.version" => serde_json::json!(["probe-mock 1.0", "1.4"]),
                        "blockchain.block.header" => serde_json::json!(genesis),
                        "blockchain.headers.subscribe" => serde_json::json!({"height": tip, "hex": genesis}),
                        _ => serde_json::Value::Null,
                    };
                    let resp = serde_json::json!({"jsonrpc": "2.0", "id": req["id"], "result": result});
                    if conn.write_all(format!("{resp}\n").as_bytes()).is_err() { break; }
                }
            });
        }
    });
    port
}

/// A listener that accepts a connection and never answers it.
fn spawn_tarpit() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for conn in listener.incoming() {
            let Ok(conn) = conn else { break };
            held.push(conn);
        }
    });
    port
}

/// A fake SOCKS5 proxy that never leaves this machine: a loopback target is forwarded; any
/// other host (the Tor proof's check.torproject.org) waits for the gate and is then refused.
fn spawn_local_only_socks5(outside: Gate) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut c) = conn else { break };
            let outside = outside.clone();
            std::thread::spawn(move || {
                let mut g = [0u8; 2];
                if c.read_exact(&mut g).is_err() { return; }
                let mut methods = vec![0u8; g[1] as usize];
                if c.read_exact(&mut methods).is_err() { return; }
                if methods.contains(&0x02) {
                    if c.write_all(&[0x05, 0x02]).is_err() { return; }
                    let mut v = [0u8; 2];
                    if c.read_exact(&mut v).is_err() { return; }
                    let mut user = vec![0u8; v[1] as usize];
                    if c.read_exact(&mut user).is_err() { return; }
                    let mut pl = [0u8; 1];
                    if c.read_exact(&mut pl).is_err() { return; }
                    let mut pass = vec![0u8; pl[0] as usize];
                    if c.read_exact(&mut pass).is_err() { return; }
                    if c.write_all(&[0x01, 0x00]).is_err() { return; }
                } else if c.write_all(&[0x05, 0x00]).is_err() {
                    return;
                }
                let mut head = [0u8; 4];
                if c.read_exact(&mut head).is_err() { return; }
                let host = match head[3] {
                    0x01 => { let mut b = [0u8; 4]; if c.read_exact(&mut b).is_err() { return; } std::net::Ipv4Addr::from(b).to_string() }
                    0x03 => {
                        let mut l = [0u8; 1];
                        if c.read_exact(&mut l).is_err() { return; }
                        let mut b = vec![0u8; l[0] as usize];
                        if c.read_exact(&mut b).is_err() { return; }
                        String::from_utf8_lossy(&b).to_string()
                    }
                    _ => return,
                };
                let mut pb = [0u8; 2];
                if c.read_exact(&mut pb).is_err() { return; }
                let port = u16::from_be_bytes(pb);
                let refuse = [0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
                if host != "127.0.0.1" {
                    wait_gate(&outside);
                    let _ = c.write_all(&refuse);
                    return;
                }
                let Ok(upstream) = std::net::TcpStream::connect((host.as_str(), port)) else {
                    let _ = c.write_all(&refuse);
                    return;
                };
                if c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).is_err() { return; }
                let mut a = c.try_clone().unwrap();
                let mut b = upstream.try_clone().unwrap();
                std::thread::spawn(move || { let _ = std::io::copy(&mut a, &mut b); });
                let mut c2 = c;
                let mut up2 = upstream;
                let _ = std::io::copy(&mut up2, &mut c2);
            });
        }
    });
    addr
}

/// Poll the progress of a connection test until `ready` holds (30 s at most).
async fn progress_when(rig: &Rig, test: &str, what: &str, ready: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
    let mut last = serde_json::Value::Null;
    for _ in 0..600 {
        last = api_get(rig, &format!("chain/status/progress?test={test}")).await;
        if ready(&last) { return last; }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("progress never showed {what}: {last}");
}

fn server_of<'a>(progress: &'a serde_json::Value, url: &str) -> &'a serde_json::Value {
    progress["servers"].as_array().unwrap().iter().find(|s| s["url"] == url)
        .unwrap_or_else(|| panic!("{url} is not in {progress}"))
}

/// A pool of three — one answering at once, one that never answers, one refusing — with the
/// read server and the Tor proof held back: the progress shows each check as it finishes,
/// ends agreeing with the status response, and is not touched by a request without an id.
#[tokio::test]
async fn connection_test_progress_shows_each_check_as_it_finishes() {
    let (read_gate, tor_gate) = (gate(), gate());
    let read_port = spawn_probe_electrum(811, Some(read_gate.clone()));
    let fast = format!("tcp://127.0.0.1:{}", spawn_probe_electrum(812, None));
    let tarpit = format!("tcp://127.0.0.1:{}", spawn_tarpit());
    // Port 1: nothing listens there.
    let refusing = "tcp://127.0.0.1:1".to_string();
    let socks = spawn_local_only_socks5(tor_gate.clone());
    let pool = format!("{fast},{tarpit},{refusing}");
    let rig = start_rig(Network::Regtest, read_port, Transport { socks: Some(&socks), control: None, auth_kind: "none", broadcast: Some(&pool) }).await;

    // Nothing tested yet.
    let none = api_get(&rig, "chain/status/progress?test=pagetest7f3a").await;
    assert_eq!(none, serde_json::json!({"running": false, "read": null, "tor": null, "servers": []}));

    let (base, tok) = (rig.base.clone(), rig.tok.clone());
    let status = tokio::spawn(async move {
        client().get(format!("{base}/api/chain/status?pool=true&test=pagetest7f3a")).header("x-longship-token", &tok)
            .send().await.unwrap().json::<serde_json::Value>().await.unwrap()
    });

    // Mid-test: the fast server has answered while the tarpit is still being asked, and
    // the read server and the Tor proof are still out.
    let mid = progress_when(&rig, "pagetest7f3a", "the fast server answered and the tarpit asked", |p| {
        p["servers"].as_array().is_some_and(|s| s.len() == 3)
            && server_of(p, &fast)["state"] == "answered" && server_of(p, &tarpit)["state"] == "asking"
            && server_of(p, &refusing)["state"] == "failed"
    }).await;
    assert_eq!(mid["running"], true, "{mid}");
    assert_eq!(mid["read"], "pending", "{mid}");
    assert_eq!(mid["tor"], "pending", "{mid}");
    assert_eq!(server_of(&mid, &fast)["tip_height"], 812, "{mid}");
    assert!(server_of(&mid, &fast)["ms"].is_u64(), "{mid}");
    assert!(server_of(&mid, &tarpit)["tip_height"].is_null() && server_of(&mid, &tarpit)["ms"].is_null(), "{mid}");

    // The read server answers; the Tor proof is still out.
    open_gate(&read_gate);
    let read_done = progress_when(&rig, "pagetest7f3a", "the read server's result", |p| p["read"].is_object()).await;
    assert_eq!(read_done["read"]["ok"], true, "{read_done}");
    assert_eq!(read_done["read"]["detail"], "server responding · tip 811 · network check ok", "{read_done}");
    assert!(read_done["read"]["ms"].is_u64(), "{read_done}");
    assert_eq!(read_done["tor"], "pending", "{read_done}");

    // The Tor proof ends (refused: this proxy never leaves the machine).
    open_gate(&tor_gate);
    let tor_done = progress_when(&rig, "pagetest7f3a", "the Tor proof's result", |p| p["tor"].is_object()).await;
    assert_eq!(tor_done["tor"]["ok"], false, "{tor_done}");
    assert_eq!(tor_done["tor"]["verified"], false, "{tor_done}");
    assert!(tor_done["tor"]["detail"].as_str().unwrap().starts_with(&format!("Tor probe failed via {socks}: ")), "{tor_done}");
    assert!(tor_done["tor"]["ms"].is_u64(), "{tor_done}");
    assert_eq!(tor_done["running"], true, "the tarpit is still out: {tor_done}");

    // A request without an id (the StartOS health check's) and one with another test's id
    // leave this test's progress as it was.
    let before = api_get(&rig, "chain/status/progress?test=pagetest7f3a").await;
    let hc = api_get(&rig, "chain/status?probe=true&tor_proof=false&send_probe=false").await;
    assert_eq!(hc["electrum"]["ok"], true, "{hc}");
    assert_eq!(api_get(&rig, "chain/status/progress?test=pagetest7f3a").await, before);
    assert_eq!(api_get(&rig, "chain/status/progress?test=someone-else").await,
        serde_json::json!({"running": false, "read": null, "tor": null, "servers": []}));

    // The test ends when the tarpit's probe times out; the final progress is the status
    // response's server list, server by server.
    let status = status.await.unwrap();
    let done = api_get(&rig, "chain/status/progress?test=pagetest7f3a").await;
    assert_eq!(done["running"], false, "{done}");
    assert_eq!(server_of(&done, &fast)["state"], "answered", "{done}");
    assert_eq!(server_of(&done, &tarpit)["state"], "failed", "{done}");
    assert_eq!(server_of(&done, &refusing)["state"], "failed", "{done}");
    let listed = status["broadcast"]["servers"].as_array().unwrap();
    assert_eq!(listed.len(), 3, "{status}");
    for (asked, shown) in listed.iter().zip(done["servers"].as_array().unwrap()) {
        assert_eq!(shown["url"], asked["url"], "the same order: {done} {status}");
        assert_eq!(shown["state"] == "answered", asked["ok"] == true && asked["genesis_ok"] == true, "{shown} {asked}");
        assert_eq!(shown["tip_height"], asked["tip_height"], "{shown} {asked}");
        assert_eq!(shown["detail"], asked["detail"], "{shown} {asked}");
    }
    assert_eq!(status["broadcast"]["electrum"]["detail"], "1 of 3 pool servers responding", "{status}");
    assert_eq!(done["read"]["detail"], status["electrum"]["detail"], "{done} {status}");
    // Nothing about the progress, its polls or its id is in the journal or the diagnostic log.
    for export in ["events/export", "events/export/diagnostic"] {
        let text = client().get(format!("{}/api/{export}", rig.base)).header("x-longship-token", &rig.tok)
            .send().await.unwrap().text().await.unwrap();
        assert!(text.contains("chain.probe"), "{export} holds the trail: {text}");
        assert!(!text.contains("status/progress") && !text.contains("pagetest7f3a"), "{export}: {text}");
    }
}

// =======================================================================================
// A beat does not download again what cannot change (D176)
// =======================================================================================

/// Fund `addr` with a mined payment from someone else's transaction, as a real wallet is
/// funded: bdk downloads that previous transaction too. Returns (funding txid, previous txid).
fn fund_by_payment(chain: &SharedChain, addr: &str, sats: u64, tag: u8) -> (String, String) {
    let stranger = new_address(900 + tag as u32);
    let (prev, prev_hex) = coinbase_to(&stranger, sats + 1_000, tag);
    let (txid, hex) = make_raw_tx(&[(&prev, 0)], &[(addr.to_string(), sats)]);
    let mut c = chain.lock().unwrap();
    c.add_tx(&prev_hex);
    c.mine(Some(&prev));
    c.add_tx(&hex);
    c.mine(Some(&txid));
    (txid, prev)
}

/// Run one manual beat; what it asked for on `transaction.get` and `transaction.get_merkle`.
async fn downloads_of_a_beat(rig: &Rig, chain: &SharedChain) -> (Vec<String>, Vec<String>) {
    {
        let mut c = chain.lock().unwrap();
        c.tx_queries.clear();
        c.merkle_queries.clear();
    }
    let (st, v) = tick(rig).await;
    assert_eq!(st, 200, "{v}");
    let mut c = chain.lock().unwrap();
    (std::mem::take(&mut c.tx_queries), std::mem::take(&mut c.merkle_queries))
}

/// The slow-electrs report (2026-12-24): while a send is watched, every beat scanned the
/// source wallet from nothing and downloaded each transaction, each previous transaction and
/// each inclusion proof again, one at a time, so a busy server stretched a beat to minutes.
/// A transaction whose bytes hash to its id and a proof tied to a block hash cannot change:
/// they are asked for once. What can change is still asked for on every beat.
#[tokio::test]
async fn a_watched_send_does_not_download_the_same_transactions_every_beat() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    { rig.state.store_guard().unwrap().set_setting("confirm.depth", "6").unwrap(); }
    import_wallets(&rig, TPUB_OLD, TPUB_NEW).await;
    let funded: Vec<(String, String)> =
        (0..12).map(|i| fund_by_payment(&chain, &old_address(i), 500_000 + i as u64, i as u8 + 1)).collect();
    let (st, v) = api_post(&rig, "wallets/old/sync", serde_json::json!({})).await;
    assert_eq!((st, v["utxos"].as_u64()), (200, Some(12)), "{v}");
    let coin = &funded[0].0;
    let (st, v) = api_post(&rig, "plan/generate", serde_json::json!({"dial": 2, "selected_outpoints": [format!("{coin}:0")]})).await;
    assert_eq!(st, 200, "{v}");
    let id = plan_tx_ids(&rig.state)[0];
    let (txid, _) = seed_signed_with_real_tx(&rig.state, id, coin);
    downloads_of_a_beat(&rig, &chain).await; // sends it
    downloads_of_a_beat(&rig, &chain).await; // the first beat that watches it
    assert_eq!(tx_row(&rig.state, id).0, "broadcasting");

    // Nothing changed on the chain: nothing is downloaded again, everything is still asked.
    { chain.lock().unwrap().history_queries.clear(); }
    let (txs, proofs) = downloads_of_a_beat(&rig, &chain).await;
    assert!(txs.is_empty() && proofs.is_empty(),
        "the beat downloaded {} transactions and {} proofs it already had", txs.len(), proofs.len());
    assert!(chain.lock().unwrap().history_queries.len() >= 50, "every address is still asked about on every beat");

    // It is mined: one new proof, no download, and the beat sees it.
    { chain.lock().unwrap().mine(Some(&txid)); }
    let (txs, proofs) = downloads_of_a_beat(&rig, &chain).await;
    assert_eq!((txs, proofs), (vec![], vec![txid.clone()]));
    let (state, confirmations, height) = tx_watch(&rig.state, id);
    assert_eq!((state.as_str(), confirmations), ("confirming", 1));

    // A reorg puts it in another block: the old proof says nothing about the new one.
    {
        let mut c = chain.lock().unwrap();
        c.reorg(1);
        c.mine(None);
        c.mine(Some(&txid));
    }
    let (txs, proofs) = downloads_of_a_beat(&rig, &chain).await;
    assert_eq!((txs, proofs), (vec![], vec![txid.clone()]), "a new block needs its own proof");
    assert_eq!(tx_watch(&rig.state, id).2, height.map(|h| h + 1), "anchored in the new block");

    // The server lies about the height: our transaction's real block and proof, one block too
    // low. Nothing is confirmed from it, and it is not believed once the server is honest.
    {
        let mut c = chain.lock().unwrap();
        let h = c.height_of(&txid).unwrap();
        let block = c.headers[h];
        c.anchor_header_override.insert(h - 1, block);
        c.claimed_heights.insert(txid.clone(), h - 1);
    }
    downloads_of_a_beat(&rig, &chain).await;
    {
        let mut c = chain.lock().unwrap();
        c.clear_forgeries();
        c.mine(None);
    }
    downloads_of_a_beat(&rig, &chain).await;
    let (state, confirmations, at) = tx_watch(&rig.state, id);
    assert_eq!((state.as_str(), confirmations, at), ("confirming", 2, height.map(|h| h + 1)), "the lie is gone with the scan it was told to");

    // Closing the vault drops what its scans remembered: the next session asks again.
    rig.state.close_vault("test");
    rig.state.install_store(Store::open(&rig.db_path, "pw").unwrap(), &rig.db_path);
    let (txs, _) = downloads_of_a_beat(&rig, &chain).await;
    assert!(txs.len() >= 24, "a new session starts with nothing remembered: {}", txs.len());
}

/// A scan the server breaks off keeps what it had read: the next beat goes on from there
/// instead of starting over, so a server that answers for a short while still gets one
/// through. And bytes that are not the transaction asked for are never remembered.
#[tokio::test]
async fn a_beat_goes_on_where_the_failed_one_stopped_and_never_remembers_wrong_bytes() {
    let chain = shared(HostileChain::new());
    let port = spawn_hostile_chain(chain.clone());
    let rig = start_rig(Network::Regtest, port, DIRECT).await;
    let (funding, id, _) = funded_signed_plan(&rig, &chain, 1).await;
    downloads_of_a_beat(&rig, &chain).await;
    downloads_of_a_beat(&rig, &chain).await;
    assert_eq!(tx_row(&rig.state, id).0, "broadcasting");

    // Two more coins arrive; the second one's transaction cannot be read.
    let (first, first_prev) = fund_by_payment(&chain, &old_address(2), 300_000, 20);
    let (second, second_prev) = fund_by_payment(&chain, &old_address(3), 300_000, 21);
    chain.lock().unwrap().unknown_txids.insert(second.clone());
    let (txs, _) = downloads_of_a_beat(&rig, &chain).await;
    assert!(txs.contains(&first) && txs.contains(&second), "{txs:?}");
    assert!(!utxo_rows(&rig.state).iter().any(|(o, _)| o == &format!("{first}:0")), "a failed scan records nothing");

    chain.lock().unwrap().unknown_txids.clear();
    let (mut txs, _) = downloads_of_a_beat(&rig, &chain).await;
    txs.sort();
    let mut missing = vec![second.clone(), first_prev, second_prev];
    missing.sort();
    assert_eq!(txs, missing, "only what the broken-off scan had not read");
    assert!(utxo_rows(&rig.state).iter().any(|(o, _)| o == &format!("{first}:0")));

    // The server answers with another transaction's bytes, then honestly.
    let (third, _) = fund_by_payment(&chain, &old_address(4), 300_000, 22);
    chain.lock().unwrap().swapped_txs.insert(third.clone(), funding);
    downloads_of_a_beat(&rig, &chain).await;
    assert!(!utxo_rows(&rig.state).iter().any(|(o, _)| o == &format!("{third}:0")));
    chain.lock().unwrap().swapped_txs.clear();
    let (txs, _) = downloads_of_a_beat(&rig, &chain).await;
    assert!(txs.contains(&third), "the wrong bytes were not kept: {txs:?}");
    assert!(utxo_rows(&rig.state).iter().any(|(o, _)| o == &format!("{third}:0")));
}
