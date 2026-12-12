//! Regtest integration test: the M3 verification gate (and the deferred M2 regtest half).
//!
//! Exercises the real `ChainService` against a live regtest stack (bitcoind + electrs on
//! `127.0.0.1:60401`). Gated behind `LONGSHIP_REGTEST=1` so it only runs when a node is up —
//! see `docs/runbooks/regtest-e2e.md` for how to bring the stack up.
//!
//! Run with:
//!   LONGSHIP_REGTEST=1 cargo test -p chain --test regtest_sync -- --nocapture
//!
//! Privacy note: this is the *only* place a private key appears, and it is a fixed, public,
//! test-only regtest fixture manufactured solely to fund a watch-only wallet. It is never
//! part of production code — the tool is xpub-only by design.

use bdk_wallet::bitcoin::bip32::{ChildNumber, Xpriv, Xpub};
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::Network;
use chain::{ChainBackend, ChainService};
use wallet::{descriptor_for, ScriptType, WatchWallet};

/// Electrum URL the regtest runbook brings up.
const ELECTRUM: &str = "tcp://127.0.0.1:60401";

/// Derive a regtest **account xpub** (m/84'/1'/0') from a fixed test seed.
///
/// Test-only fixture. The xpriv exists only in this function's scope to produce the xpub we
/// hand to the watch-only wallet; it is never stored or used to sign here.
fn test_account_xpub() -> String {
    let secp = Secp256k1::new();
    // Fixed, public, regtest-only seed (32 bytes of 0x01). Never real funds.
    let seed = [0x01u8; 32];
    let master = Xpriv::new_master(Network::Regtest, &seed).expect("master");
    let path = [
        ChildNumber::from_hardened_idx(84).unwrap(),
        ChildNumber::from_hardened_idx(1).unwrap(), // coin type 1 = test networks
        ChildNumber::from_hardened_idx(0).unwrap(), // account 0
    ];
    let account = master.derive_priv(&secp, &path).expect("derive account");
    Xpub::from_priv(&secp, &account).to_string()
}

fn regtest_enabled() -> bool {
    std::env::var("LONGSHIP_REGTEST").ok().as_deref() == Some("1")
}

/// Written straight to fd 2 rather than via `eprintln!`, so the line survives libtest's
/// output capture and a CI log can tell "ran" from "skipped" (readiness H4).
fn skipped(test: &str) {
    use std::io::Write;
    let _ = writeln!(
        std::io::stderr(),
        "SKIPPED {test}: set LONGSHIP_REGTEST=1 and bring up the regtest stack (docs/runbooks/regtest-e2e.md)"
    );
}

/// The M3 gate: full-scan a funded watch-only wallet on regtest and list its UTXOs.
#[test]
fn full_scan_lists_funded_utxos() {
    if !regtest_enabled() {
        skipped("full_scan_lists_funded_utxos");
        return;
    }

    // 1. Build a watch-only wallet from a test account xpub (native segwit).
    let xpub = test_account_xpub();
    let desc = descriptor_for(ScriptType::Wpkh, &xpub, Network::Regtest).unwrap();
    let mut w = WatchWallet::from_descriptor(&desc, Network::Regtest).unwrap();

    // 2. Reveal two receive addresses and fund them from the miner wallet (uneven amounts).
    let addr1 = w.reveal_next_address().unwrap();
    let addr2 = w.reveal_next_address().unwrap();
    fund_regtest_address(&addr1, "0.50000000");
    fund_regtest_address(&addr2, "0.30000000");
    mine_blocks(1);

    // 3. Full-scan via the real chain service.
    let svc = ChainService::new(ChainBackend::regtest(ELECTRUM), Network::Regtest).unwrap();
    let utxos = svc.full_scan_wallet(&mut w).expect("full scan");

    // 4. Assert the funded UTXOs are found. The regtest chain accumulates state across
    //    sessions (this test re-funds the same fixed-seed wallet every run), so we assert
    //    PRESENCE of what we just funded by address+amount — not exclusive totals.
    assert!(
        utxos.iter().any(|u| u.address == addr1 && u.amount_sats == 50_000_000),
        "funded addr1 (0.5 BTC) present: {utxos:?}"
    );
    assert!(
        utxos.iter().any(|u| u.address == addr2 && u.amount_sats == 30_000_000),
        "funded addr2 (0.3 BTC) present: {utxos:?}"
    );
    assert!(utxos.iter().all(|u| !u.is_change), "receive, not change");
    assert!(w.balance_sats() >= 80_000_000, "balance covers the funding");
}

/// Verifies the Trezor's regtest wpkh account (fixed tpub + fp from the physical device) is
/// funded and full-scans correctly through the real `ChainService` — same path the app uses.
#[test]
fn trezor_regtest_wallet_scans_funded_utxos() {
    if !regtest_enabled() {
        skipped("trezor_regtest_wallet_scans_funded_utxos");
        return;
    }
    // Trezor regtest account xpub (m/84'/1'/0') + master fingerprint fetched from the device.
    let tpub = "tpubDDKt73GkzH3uet2VMDrbFDhsc6QsFFvL9UhyVvve7TXwLuwHfw2Dd1kF8se2mxnrFBXH19s8Mb4FLFCe8sbF9yHPiy1rzp9zjBzbquNmLbs";
    let fp = "f9dcf399";
    let desc = wallet::descriptor_for_with_origin(ScriptType::Wpkh, tpub, Network::Regtest, Some(fp))
        .unwrap();
    // The Trezor regtest wallet itself is the thing under test: multi-address scan through
    // the real device account. The chain accumulates state across sessions (earlier runs
    // spent part of the original 5-UTXO fixture), so this test funds five fresh revealed
    // addresses and asserts PRESENCE of exactly those — idempotent across sessions.
    let mut w = WatchWallet::from_descriptor(&desc, Network::Regtest).unwrap();
    let funded: Vec<(String, &str)> = (0..5)
        .map(|i| {
            let addr = w.reveal_next_address().unwrap();
            let amt = ["1.0", "0.5", "0.25", "0.1", "0.05"][i];
            (addr, amt)
        })
        .collect();
    for (addr, amt) in &funded {
        fund_regtest_address(addr, amt);
    }
    mine_blocks(1);

    let svc = ChainService::new(ChainBackend::regtest(ELECTRUM), Network::Regtest).unwrap();
    let utxos = svc.full_scan_wallet(&mut w).expect("full scan");
    let total: u64 = utxos.iter().map(|u| u.amount_sats).sum();
    eprintln!("found {} UTXOs, total {total} sats", utxos.len());
    for (addr, amt) in &funded {
        let want: u64 = (amt.parse::<f64>().unwrap() * 100_000_000.0).round() as u64;
        assert!(
            utxos.iter().any(|u| &u.address == addr && u.amount_sats == want),
            "funded {addr} ({amt} BTC) present: {utxos:?}"
        );
    }
    assert!(total >= 190_000_000, "balance covers the 1.9 BTC funding");
    assert!(utxos.iter().all(|u| !u.is_change), "all receive-side");
}

/// Fee estimation works against the regtest node (fallbackfee is set).
#[test]
fn estimate_fee_returns_positive_rate() {
    if !regtest_enabled() {
        skipped("estimate_fee_returns_positive_rate");
        return;
    }
    let svc = ChainService::new(ChainBackend::regtest(ELECTRUM), Network::Regtest).unwrap();
    let fee = svc.estimate_fee(1).expect("fee estimate");
    assert!(fee > 0.0, "fee rate should be positive, got {fee}");
}

// --- regtest helpers (shell out to bitcoin-cli against the miner wallet) ---

fn bitcoin_cli(args: &[&str]) -> String {
    // Apple Silicon brew first, Intel/Rosetta brew second, then PATH — the same list as
    // `server/tests/api.rs::regtest_cli` and `longship/tests/live_crash_resume.rs` (this
    // file hardcoded the Intel path and the gate was red on arm64 — audit E2-F2).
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
    assert!(out.status.success(), "bitcoin-cli {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn fund_regtest_address(address: &str, amount_btc: &str) {
    let txid = bitcoin_cli(&["sendtoaddress", address, amount_btc]);
    assert!(!txid.is_empty(), "funding tx for {address} failed");
    eprintln!("funded {address} with {amount_btc} BTC (txid {txid})");
}

fn mine_blocks(n: u32) {
    // Generate to a miner address.
    let addr = bitcoin_cli(&["getnewaddress"]);
    bitcoin_cli(&["generatetoaddress", &n.to_string(), &addr]);
}
