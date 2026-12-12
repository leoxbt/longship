//! Unit tests for the trezor crate's device-independent parts: the export/import-PSBT
//! fallback and the interaction-handler stubs. Live signing is covered by the emulator /
//! real-device checklist (docs/runbooks/trezor-signet.md), not here.

use bitcoin::absolute::LockTime;
use bitcoin::psbt::Psbt;
use bitcoin::transaction::Version;
use bitcoin::{OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use trezor::{export_psbt, import_psbt, is_fully_signed, parse_psbt_base64, InteractionHandler, NoInteraction, Error};

/// Build a minimal unsigned PSBT (1 in, 1 out) for round-trip testing.
fn sample_psbt() -> Psbt {
    let tx = Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: "0000000000000000000000000000000000000000000000000000000000000001"
                    .parse::<Txid>()
                    .unwrap(),
                vout: 0,
            },
            ..Default::default()
        }],
        output: vec![TxOut {
            value: bitcoin::Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    Psbt::from_unsigned_tx(tx).unwrap()
}

#[test]
fn psbt_base64_round_trip() {
    let psbt = sample_psbt();
    let b64 = psbt.to_string();
    let parsed = parse_psbt_base64(&b64).unwrap();
    assert_eq!(parsed, psbt);
}

#[test]
fn export_then_import_psbt_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tx.psbt");
    let psbt = sample_psbt();
    export_psbt(&psbt, &path).unwrap();
    let back = import_psbt(&path).unwrap();
    assert_eq!(back, psbt);
}

#[test]
fn invalid_base64_psbt_is_rejected() {
    assert!(parse_psbt_base64("not-a-psbt!!!").is_err());
}

#[test]
fn unsigned_psbt_is_not_fully_signed() {
    let psbt = sample_psbt();
    assert!(!is_fully_signed(&psbt), "unsigned psbt has no final witness");
}

#[test]
fn sh_wpkh_needs_both_final_script_sig_and_witness() {
    use bitcoin::script::PushBytesBuf;
    use bitcoin::Witness;

    let mut psbt = sample_psbt();
    // Input spends a p2sh (sh-wpkh) output.
    let redeem = ScriptBuf::from_hex("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: bitcoin::Amount::from_sat(50_000),
        script_pubkey: ScriptBuf::new_p2sh(&redeem.script_hash()),
    });

    // Witness alone (Trezor Suite half-finalization shape): NOT fully signed.
    psbt.inputs[0].final_script_witness = Some(Witness::from(vec![vec![0x30u8; 71], vec![0x02u8; 33]]));
    assert!(!is_fully_signed(&psbt), "sh-wpkh with witness but no redeem push is half-finalized");

    // scriptSig alone: still not fully signed.
    let redeem_push = ScriptBuf::builder()
        .push_slice(PushBytesBuf::try_from(redeem.as_bytes().to_vec()).unwrap())
        .into_script();
    psbt.inputs[0].final_script_witness = None;
    psbt.inputs[0].final_script_sig = Some(redeem_push.clone());
    assert!(!is_fully_signed(&psbt), "sh-wpkh with redeem push but no witness is half-finalized");

    // Both present: fully signed.
    psbt.inputs[0].final_script_witness = Some(Witness::from(vec![vec![0x30u8; 71], vec![0x02u8; 33]]));
    assert!(is_fully_signed(&psbt), "sh-wpkh with both is fully signed");
}

#[test]
fn p2wpkh_needs_final_witness_not_script_sig() {
    let mut psbt = sample_psbt();
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: bitcoin::Amount::from_sat(50_000),
        script_pubkey: ScriptBuf::from_hex("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
    });
    // A stray final_script_sig alone must not count as signed for p2wpkh.
    psbt.inputs[0].final_script_sig = Some(ScriptBuf::from_hex("51").unwrap());
    assert!(!is_fully_signed(&psbt), "p2wpkh without a final witness is not signed");
    psbt.inputs[0].final_script_witness = Some(bitcoin::Witness::from(vec![vec![0x30u8; 71], vec![0x02u8; 33]]));
    assert!(is_fully_signed(&psbt));
}

#[test]
fn no_interaction_errors_on_pin_and_passphrase() {
    let mut h = NoInteraction;
    assert!(matches!(h.on_pin_request(), Err(Error::InteractionRequired("PIN"))));
    assert!(matches!(h.on_passphrase_request(), Err(Error::InteractionRequired("passphrase"))));
}

/// The server-side handler: the passphrase goes on the device's own screen (never through
/// the server), a host PIN matrix is still refused.
#[test]
fn on_device_takes_the_passphrase_on_the_device_and_refuses_a_host_pin() {
    let mut h = trezor::OnDevice;
    assert!(matches!(h.on_pin_request(), Err(Error::InteractionRequired("PIN"))));
    assert_eq!(h.on_passphrase_request().unwrap(), trezor::PassphraseEntry::OnDevice);
}
