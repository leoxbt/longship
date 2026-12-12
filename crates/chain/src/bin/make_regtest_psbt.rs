//! `make_regtest_psbt` — produce a real unsigned regtest PSBT for Trezor validation (M6).
//!
//! Builds a watch-only wallet from a fixed **test-only** regtest xpub, syncs it against the
//! local electrs, self-funds it from the miner wallet if empty, then constructs an unsigned
//! PSBT spending a UTXO to a fresh address. Print the PSBT (base64); sign it with
//! `trezor_check sign regtest <psbt>`.
//!
//! The xpub's xpriv exists only to manufacture the test fixture — never used to sign here; the
//! whole point is to hand the *unsigned* PSBT to the device. Requires the regtest stack
//! (docs/runbooks/regtest-e2e.md): bitcoind + electrs on 127.0.0.1:60401.

use bdk_wallet::bitcoin::bip32::{ChildNumber, Xpriv, Xpub};
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::Network;
use chain::{ChainBackend, ChainService};
use wallet::{descriptor_for, ScriptType, WatchWallet};

const ELECTRUM: &str = "tcp://127.0.0.1:60401";

fn test_account_xpub() -> String {
    let secp = Secp256k1::new();
    let seed = [0x01u8; 32]; // fixed, public, regtest-only
    let master = Xpriv::new_master(Network::Regtest, &seed).unwrap();
    let path = [
        ChildNumber::from_hardened_idx(84).unwrap(),
        ChildNumber::from_hardened_idx(1).unwrap(),
        ChildNumber::from_hardened_idx(0).unwrap(),
    ];
    let account = master.derive_priv(&secp, &path).unwrap();
    Xpub::from_priv(&secp, &account).to_string()
}

fn bitcoin_cli(args: &[&str]) -> String {
    let datadir = format!("{}/.bitcoin-regtest", std::env::var("HOME").unwrap());
    let out = std::process::Command::new("/usr/local/opt/bitcoin/bin/bitcoin-cli")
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
}

fn main() {
    let xpub = test_account_xpub();
    let desc = descriptor_for(ScriptType::Wpkh, &xpub, Network::Regtest).unwrap();
    let mut w = WatchWallet::from_descriptor(&desc, Network::Regtest).unwrap();
    let svc = ChainService::new(ChainBackend::regtest(ELECTRUM), Network::Regtest).unwrap();

    let a1 = w.reveal_next_address().unwrap();
    let _a2 = w.reveal_next_address().unwrap();
    let utxos = svc.full_scan_wallet(&mut w).expect("full scan");

    let utxos = if utxos.is_empty() {
        eprintln!("no UTXOs; funding {a1} with 0.4 BTC from miner...");
        bitcoin_cli(&["sendtoaddress", &a1, "0.40000000"]);
        mine(1);
        svc.full_scan_wallet(&mut w).expect("rescan")
    } else {
        utxos
    };

    if utxos.is_empty() {
        eprintln!("still no UTXOs after funding — is the regtest stack up?");
        std::process::exit(1);
    }

    let utxo = &utxos[0];
    let dest = w.reveal_next_address().unwrap();
    let fee_sats = 500u64;
    let send_sats = utxo.amount_sats - fee_sats;

    let psbt = w
        .build_spend_psbt(
            std::slice::from_ref(&utxo.outpoint),
            &[(dest.clone(), send_sats)],
            fee_sats,
        )
        .expect("build psbt");

    println!("spending {} ({} sats) -> {} ({} sats, fee {} sats)",
        utxo.outpoint, utxo.amount_sats, dest, send_sats, fee_sats);
    println!("\nPSBT (base64):\n{psbt}");
    println!("\nSign it with:\n  cargo run -p trezor --bin trezor_check -- sign regtest '{psbt}'");
}
