//! `trezor_check` — a manual validation tool for the Trezor integration (M6).
//!
//! Run this with a **physical Trezor** connected, on a **test network** (signet/testnet),
//! never mainnet with real funds. It exercises the exact code paths the tool uses:
//! connect → fetch account xpub → (optionally) sign a PSBT.
//!
//! Usage:
//!   cargo run -p trezor --bin trezor_check -- xpub <network> <derivation-path>
//!   cargo run -p trezor --bin trezor_check -- sign <network> <psbt-base64>
//!
//! Examples:
//!   cargo run -p trezor --bin trezor_check -- xpub testnet "m/84'/1'/0'"
//!   cargo run -p trezor --bin trezor_check -- sign testnet "cHNidP8BAFIBAAAA..."

use std::str::FromStr;

use bitcoin::bip32::DerivationPath;
use bitcoin::Network;
use trezor::{sign_psbt_to_tx, InteractionHandler, TrezorService, PassphraseEntry};
use trezor::Error;

/// Interactive handler: prompt on the terminal for PIN/passphrase when the device asks.
struct CliInteraction;

impl InteractionHandler for CliInteraction {
    fn on_pin_request(&mut self) -> trezor::Result<String> {
        eprint!("Device asks for PIN (enter digits, look at device for positions): ");
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).map_err(|e| Error::Psbt(e.to_string()))?;
        Ok(s.trim().to_string())
    }
    fn on_passphrase_request(&mut self) -> trezor::Result<PassphraseEntry> {
        eprint!("Device asks for passphrase — press Enter to type it on the device, or type it here: ");
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).map_err(|e| Error::Psbt(e.to_string()))?;
        // Strip only the line ending: a BIP39 passphrase is used byte for byte, so leading
        // or trailing spaces are part of it (the same rule as the page's dialog).
        let s = s.trim_end_matches(['\n', '\r']).to_string();
        Ok(if s.is_empty() { PassphraseEntry::OnDevice } else { PassphraseEntry::Host(s) })
    }
}

fn parse_network(s: &str) -> Network {
    match s {
        "bitcoin" | "mainnet" => Network::Bitcoin,
        "testnet" => Network::Testnet,
        "signet" => Network::Signet,
        "regtest" => Network::Regtest,
        other => {
            eprintln!("unknown network '{other}' (use bitcoin|testnet|signet|regtest)");
            std::process::exit(2);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage:\n  trezor_check xpub <network> <path>\n  trezor_check sign <network> <psbt-base64>\n  trezor_check passphrase <network> [on|off]   (no argument = show the setting)");
        std::process::exit(2);
    }
    let cmd = args[1].as_str();
    let network = parse_network(&args[2]);
    let service = TrezorService::new();
    let mut handler = CliInteraction;

    match cmd {
        "xpub" => {
            let path_str = args.get(3).map(String::as_str).unwrap_or("m/84'/1'/0'");
            let path = DerivationPath::from_str(path_str).expect("valid derivation path");
            println!("Connecting to Trezor... (confirm on device if asked)");
            // Same call the app's import uses — xpub AND master fingerprint (P2.1): the
            // fingerprint must match what Trezor Suite displays for the device, or every
            // descriptor origin we embed is wrong.
            match service.get_xpub_with_fingerprint(&path, network, true, &mut handler) {
                Ok((xpub, fp)) => {
                    println!("xpub at {path_str} ({network:?}):\n{xpub}");
                    println!("master fingerprint: {fp}");
                    println!("VERIFY: this fingerprint must equal what Trezor Suite shows for the device.");
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "sign" => {
            let psbt = args.get(3).unwrap_or_else(|| {
                eprintln!("missing psbt-base64");
                std::process::exit(2);
            });
            println!("Signing PSBT on device — REVIEW the outputs on the Trezor screen...");
            match sign_psbt_to_tx(&service, psbt, network, &mut handler) {
                Ok(signed) => {
                    println!("signed txid: {}", signed.txid);
                    println!("raw hex:\n{}", signed.raw_hex);
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "passphrase" => {
            // Hidden-wallet protection lives in the device (D64): read it, or set it and
            // read it back — the device asks for confirmation on its screen.
            let result = match args.get(3).map(String::as_str) {
                None => service.passphrase_protection(),
                Some("on") => service.set_passphrase_protection(true, &mut handler),
                Some("off") => service.set_passphrase_protection(false, &mut handler),
                Some(other) => {
                    eprintln!("expected 'on' or 'off', got '{other}'");
                    std::process::exit(2);
                }
            };
            match result {
                Ok(s) => println!(
                    "passphrase protection: {} (Trezor {}{})",
                    if s.passphrase_protection { "ON" } else { "OFF" },
                    s.model,
                    s.label.as_deref().map(|l| format!(", \"{l}\"")).unwrap_or_default()
                ),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        other => {
            eprintln!("unknown command '{other}' (use xpub|sign|passphrase)");
            std::process::exit(2);
        }
    }
}
