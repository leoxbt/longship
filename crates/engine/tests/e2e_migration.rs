//! M8 verification gate: a full end-to-end migration on regtest, asserting the privacy
//! invariants hold across the whole pipeline (wallet → chain → planner → engine).
//!
//! Drives: build watch-only old+new wallets from test xpubs → fund the old wallet → sync via
//! electrs → generate+commit a plan → for each planned tx, build the PSBT (wallet), "sign"
//! (test-only, since the old wallet is a watch-only fixture we can't sign with — see note) →
//! broadcast → mine → confirm. Asserts the privacy invariants on the resulting plan + chain.
//!
//! Gated behind `LONGSHIP_REGTEST=1` (needs bitcoind + electrs up — docs/runbooks/regtest-e2e.md).
//!
//! NOTE on signing: the old wallet here is a watch-only BDK wallet from a test xpub, so it
//! CAN produce signatures (BDK has the descriptor; for the *test* we add the signer). In
//! production the Trezor signs. This test asserts the *migration + privacy* behavior, not the
//! Trezor path (which is validated separately on hardware in M8).

use bdk_wallet::bitcoin::Network;
use chain::{ChainBackend, ChainService};
use engine::{Engine, TxState};
use planner::{Dial, FeeContext, InputUtxo, ScriptType, VecAddressSource};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use store::Store;
use wallet::{descriptor_for, WatchWallet};

const ELECTRUM: &str = "tcp://127.0.0.1:60401";

fn regtest_enabled() -> bool {
    std::env::var("LONGSHIP_REGTEST").ok().as_deref() == Some("1")
}

fn bitcoin_cli(args: &[&str]) -> String {
    // Apple Silicon brew first, Intel/Rosetta brew second (the path this harness was
    // written against), then PATH.
    let bin = ["/opt/homebrew/bin/bitcoin-cli", "/usr/local/opt/bitcoin/bin/bitcoin-cli"]
        .iter()
        .find(|p| std::path::Path::new(p).exists())
        .map(|s| s.to_string())
        .unwrap_or_else(|| "bitcoin-cli".into());
    let datadir = format!("{}/.bitcoin-regtest", std::env::var("HOME").unwrap());
    let out = std::process::Command::new(bin)
        .arg("-regtest")
        .arg(format!("-datadir={datadir}"))
        .arg("-rpcwallet=miner")
        .args(args)
        .output()
        .expect("run bitcoin-cli");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn mine(n: u32) {
    let addr = bitcoin_cli(&["getnewaddress"]);
    bitcoin_cli(&["generatetoaddress", &n.to_string(), &addr]);
    // Give electrs a moment to index the new block(s) before the next scan.
    std::thread::sleep(std::time::Duration::from_millis(1500));
}

/// The full migration E2E. This is the M8 gate.
#[test]
fn full_migration_end_to_end() {
    if !regtest_enabled() {
        // Straight to fd 2 (not `eprintln!`) so libtest's capture cannot hide the skip
        // from a CI log (readiness H4).
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED full_migration_end_to_end: set LONGSHIP_REGTEST=1 and bring up the regtest stack (docs/runbooks/regtest-e2e.md)"
        );
        return;
    }

    // --- 1. Wallets: old (funded) + new (destination), from test xpubs ---
    // Fresh, distinct seeds per run: the regtest chain is persistent, so fixed seeds
    // accumulated every earlier run's history and "new wallet ≈ old minus fees" could never
    // hold again (audit E2-F3). Same recipe as the other live tests' `fresh_seed`.
    let old_seed = testutil::fresh_seed(0x02);
    let new_seed = testutil::fresh_seed(0x03);
    let old_xpub = testutil::account_xpub(old_seed);
    let new_xpub = testutil::account_xpub(new_seed);
    let old_desc = descriptor_for(wallet::ScriptType::Wpkh, &old_xpub, Network::Regtest).unwrap();
    let new_desc = descriptor_for(wallet::ScriptType::Wpkh, &new_xpub, Network::Regtest).unwrap();
    let mut old_w = WatchWallet::from_descriptor(&old_desc, Network::Regtest).unwrap();
    let mut new_w = WatchWallet::from_descriptor(&new_desc, Network::Regtest).unwrap();

    let svc = ChainService::new(ChainBackend::regtest(ELECTRUM), Network::Regtest).unwrap();

    // --- 2. Fund the old wallet with 3 uneven UTXOs ---
    let fund_addrs: Vec<String> = (0..3).map(|_| old_w.reveal_next_address().unwrap()).collect();
    let amounts = ["0.30000000", "0.55000000", "0.12000000"];
    for (a, amt) in fund_addrs.iter().zip(amounts) {
        bitcoin_cli(&["sendtoaddress", a, amt]);
    }
    mine(1);
    let utxos = svc.full_scan_wallet(&mut old_w).expect("scan old");
    // Funding produces payment outputs AND change outputs back to the old wallet, so there are
    // more than 3 UTXOs. That's realistic — the migration moves them all.
    assert!(utxos.len() >= 3, "at least 3 funded UTXOs, got {utxos:?}");
    let n_utxos = utxos.len();

    // --- 3. Store + plan ---
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("e2e.db"), "pw").unwrap();
    // Persist old wallet + its UTXOs (simulating the app after import+sync).
    store.conn().execute(
        "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old', ?1, 'wpkh', 'xpub')",
        [&old_desc],
    ).unwrap();
    store.conn().execute(
        "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('new', ?1, 'wpkh', 'xpub')",
        [&new_desc],
    ).unwrap();
    for u in &utxos {
        store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
             VALUES (?1, 1, ?2, 'wpkh', ?3, 1)",
            rusqlite::params![u.outpoint, u.address, u.amount_sats],
        ).unwrap();
    }

    let planner_utxos: Vec<InputUtxo> = utxos
        .iter()
        .map(|u| InputUtxo {
            address: None,
            outpoint: u.outpoint.clone(),
            amount_sats: u.amount_sats,
            script_type: ScriptType::Wpkh,
            confirmations: 1,
            key_exposure: Default::default(),
        })
        .collect();

    // Destination addresses from the new wallet.
    let dest_addrs: Vec<String> = (0..planner_utxos.len() * 6 + 8)
        .map(|_| new_w.reveal_next_address().unwrap())
        .collect();
    let mut addr_source = VecAddressSource::new(dest_addrs.clone());

    let mut rng = ChaCha8Rng::seed_from_u64(0xE2E8);
    let fee = FeeContext { market_sat_per_vb: 2.0, now_unix: now_unix() };
    let engine = Engine::new(&store);
    let plan_id = engine::generate_and_commit(
        &engine, &planner_utxos, &mut addr_source, Dial::new(5).unwrap(), &fee, &mut rng,
    ).expect("commit plan");

    // --- 4. Drive each planned tx: build PSBT, sign (test), broadcast, confirm ---
    let queued = engine.txs_in_state(plan_id, TxState::Queued).unwrap();
    assert_eq!(queued.len(), n_utxos, "one tx per UTXO (no co-spend)");

    let mut broadcast_txids = Vec::new();
    let mut planned_outputs: Vec<(String, u64)> = Vec::new(); // this run's destination outputs
    for id in queued {
        // Read the planned spec to build the PSBT exactly as planned.
        let spec: String = store.conn().query_row(
            "SELECT spec FROM planned_txs WHERE id = ?1", [id], |r| r.get(0)).unwrap();
        let spec: serde_json::Value = serde_json::from_str(&spec).unwrap();
        let inputs: Vec<String> = spec["inputs"].as_array().unwrap()
            .iter().map(|v| v.as_str().unwrap().to_string()).collect();
        let recipients: Vec<(String, u64)> = spec["outputs"].as_array().unwrap().iter()
            .map(|o| (o["to_address"].as_str().unwrap().to_string(), o["amount_sats"].as_u64().unwrap()))
            .collect();
        let input_total: u64 = utxos.iter().filter(|u| inputs.contains(&u.outpoint)).map(|u| u.amount_sats).sum();
        let output_total: u64 = recipients.iter().map(|(_, a)| a).sum();
        let fee_sats = input_total - output_total;
        planned_outputs.extend(recipients.iter().cloned());

        // Move queued → building. Builds don't need an open window (Fix A); the broadcast
        // window is compressed explicitly below, as shift_windows does for real recoveries.
        engine.begin_build(id).unwrap_or_else(|e| panic!("tx {id} fails to start building: {e}"));
        let psbt = old_w.build_spend_psbt(&inputs, &recipients, fee_sats).expect("build psbt");
        engine.record_psbt_built(id, &psbt).unwrap();
        assert_eq!(engine.tx_state(id).unwrap(), TxState::AwaitingSignature);

        // Sign: for the E2E we sign with the test xpriv (production: Trezor). See testutil.
        let signed_raw = testutil::sign_psbt_with_test_key(&psbt, old_seed);
        let txid = testutil::txid_of(&signed_raw);

        // Record signed + broadcast.
        store.conn().execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', ?2)",
            rusqlite::params![id, signed_raw],
        ).unwrap();
        engine.transition(id, TxState::Signed).unwrap();
        // Send through the path production runs: lease, exposure stamp, network, record
        // under the lease. (Windows are the scheduler's job; this e2e sends each tx as soon
        // as it is signed.)
        let ident = engine.tx_identity(id).unwrap();
        let vault = store.vault_uuid().unwrap();
        assert!(engine.acquire_broadcast_lease(id, &ident, &vault, &txid).unwrap());
        assert!(engine.mark_exposed(id, &ident, now_unix()).unwrap());
        let btxid = svc.broadcast(&testutil::tx_from_hex(&signed_raw)).expect("broadcast");
        assert_eq!(btxid, txid);
        assert!(engine.record_broadcast_leased(id, &btxid, &ident, &vault).unwrap());
        broadcast_txids.push(btxid);
        mine(1);
        engine.mark_confirmed(id).unwrap();
    }

    // --- 5. Assert migration completed + privacy invariants ---
    let (confirmed, total) = engine.progress(plan_id).unwrap();
    assert_eq!((confirmed, total), (n_utxos, n_utxos), "all txs confirmed");

    // New wallet received the funds (minus fees) — and, the seed being fresh, EXACTLY this
    // run's planned outputs from this run's broadcasts, nothing inherited from the chain.
    let new_utxos = svc.full_scan_wallet(&mut new_w).expect("scan new");
    assert!(!new_utxos.is_empty(), "new wallet has UTXOs");
    let new_total: u64 = new_utxos.iter().map(|u| u.amount_sats).sum();
    let old_total: u64 = utxos.iter().map(|u| u.amount_sats).sum();
    assert!(new_total < old_total && new_total > old_total - 200_000,
        "new total {new_total} ≈ old {old_total} minus fees");
    let planned_total: u64 = planned_outputs.iter().map(|(_, a)| a).sum();
    assert_eq!(new_total, planned_total, "new wallet holds exactly this run's planned outputs");
    assert_eq!(new_utxos.len(), planned_outputs.len(), "one UTXO per planned output");
    for u in &new_utxos {
        let txid = u.outpoint.split(':').next().unwrap();
        assert!(broadcast_txids.iter().any(|t| t == txid), "UTXO {} from this run's broadcasts", u.outpoint);
        assert!(planned_outputs.iter().any(|(a, amt)| a == &u.address && *amt == u.amount_sats),
            "UTXO {} matches a planned (address, amount)", u.outpoint);
    }

    // Privacy invariant: every destination address is unique (fresh per output).
    let mut seen = std::collections::HashSet::new();
    for u in &new_utxos {
        assert!(seen.insert(u.address.clone()), "no address reuse on new seed");
    }
    // Privacy invariant: no two planned txs shared an input (checked at plan level: 3 txs, 3 UTXOs).
    // Privacy invariant: amounts are decorrelated (no output equals a round number).
    for u in &new_utxos {
        assert_ne!(u.amount_sats % 100_000, 0, "no round output amount: {}", u.amount_sats);
    }

    eprintln!("E2E OK: {} txs broadcast ({:?}), new wallet total {} sats across {} UTXOs",
        broadcast_txids.len(), broadcast_txids, new_total, new_utxos.len());
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// Test-only helpers: manufacture regtest xpubs and sign PSBTs with the test xpriv.
/// This module is compiled only for tests; the keys are fixed/public regtest fixtures.
pub mod testutil {
    use bdk_wallet::bitcoin::bip32::{ChildNumber, Xpriv, Xpub};
    use bdk_wallet::bitcoin::secp256k1::Secp256k1;
    use bdk_wallet::bitcoin::{Network, Transaction};

    /// Fresh keys per run (no fixed regtest seed can collide with an earlier run's history).
    pub fn fresh_seed(tag: u8) -> [u8; 32] {
        use bdk_wallet::bitcoin::hashes::{sha256, Hash};
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        sha256::Hash::hash(format!("longship-e2e-migration-{tag}-{nanos}-{}", std::process::id()).as_bytes())
            .to_byte_array()
    }

    pub fn account_xpub(seed: [u8; 32]) -> String {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Regtest, &seed).unwrap();
        let path = [
            ChildNumber::from_hardened_idx(84).unwrap(),
            ChildNumber::from_hardened_idx(1).unwrap(),
            ChildNumber::from_hardened_idx(0).unwrap(),
        ];
        let account = master.derive_priv(&secp, &path).unwrap();
        Xpub::from_priv(&secp, &account).to_string()
    }

    /// Sign a PSBT using the test xpriv (stands in for the Trezor in the E2E). Returns the
    /// raw signed transaction hex. Uses BDK's signer on a wallet built from the account xpriv
    /// (external + change descriptors, matching the xpub layout the watch wallet uses).
    pub fn sign_psbt_with_test_key(psbt_base64: &str, seed: [u8; 32]) -> String {
        use bdk_wallet::bitcoin::psbt::Psbt;
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Regtest, &seed).unwrap();
        let path = [
            ChildNumber::from_hardened_idx(84).unwrap(),
            ChildNumber::from_hardened_idx(1).unwrap(),
            ChildNumber::from_hardened_idx(0).unwrap(),
        ];
        let account = master.derive_priv(&secp, &path).unwrap();
        let axprv = account.to_string();
        // External (/0/*) and change (/1/*) descriptors, matching the <0;1>/* xpub layout.
        let external = format!("wpkh({axprv}/0/*)");
        let change = format!("wpkh({axprv}/1/*)");
        let w = bdk_wallet::Wallet::create(external, change)
            .network(Network::Regtest)
            .create_wallet_no_persist()
            .unwrap();
        let mut psbt: Psbt = psbt_base64.parse().unwrap();
        let finalized = w.sign(&mut psbt, bdk_wallet::SignOptions::default()).expect("sign");
        assert!(finalized, "psbt fully signed");
        let tx = psbt.extract_tx().expect("extract");
        bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx)
    }

    pub fn txid_of(raw_hex: &str) -> String {
        let tx = tx_from_hex(raw_hex);
        tx.compute_txid().to_string()
    }

    pub fn tx_from_hex(raw_hex: &str) -> Transaction {
        let bytes = hex::decode(raw_hex).expect("hex");
        bdk_wallet::bitcoin::consensus::encode::deserialize(&bytes).expect("tx")
    }
}
