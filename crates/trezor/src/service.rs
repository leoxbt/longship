//! The Trezor service: enumerate/connect over USB, fetch xpubs, and sign PSBTs.
//!
//! Wraps `trezor-client`. The delicate part is the signing flow (spec §4.4): `sign_tx` returns
//! a `TrezorResponse` that may demand interaction (button/PIN/passphrase), then yields a
//! `SignTxProgress` the caller drives with `ack_psbt` until finished, collecting per-input
//! signatures. User interaction is abstracted behind [`InteractionHandler`] so the UI (M7)
//! supplies PIN/passphrase and tests can stub it.

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::psbt::Psbt;
use bitcoin::Network;
use trezor_client::client::{Trezor, TrezorResponse};
use trezor_client::protos::failure::FailureType;
use trezor_client::{protos, InputScriptType};
use trezor_client::{find_devices, AvailableDevice};

use crate::error::{Error, Result};

/// Reject PSBT inputs the direct-USB path cannot sign, BEFORE any device interaction.
///
/// trezor-client 0.1.6 maps sh-wpkh (BIP49) and p2tr (BIP86) inputs to
/// `InputScriptType::EXTERNAL` (its sign_tx.rs only picks SPENDP2SHWITNESS when
/// `witness_script` is set — which BDK doesn't do for sh(wpkh) — and has no SPENDTAPROOT
/// branch), so the device fails mid-signing with an unexplained error. Failing here keeps
/// the message actionable and the device untouched. Inputs without utxo info are left for
/// the device flow, which already reports them precisely ("no utxo for PSBT input").
pub(crate) fn check_usb_signable(psbt: &Psbt) -> Result<()> {
    for (i, input) in psbt.inputs.iter().enumerate() {
        let spk = if let Some(wu) = &input.witness_utxo {
            wu.script_pubkey.clone()
        } else if let Some(prev) = &input.non_witness_utxo {
            let vout = psbt.unsigned_tx.input[i].previous_output.vout as usize;
            match prev.output.get(vout) {
                Some(out) => out.script_pubkey.clone(),
                None => continue,
            }
        } else {
            continue;
        };
        let unsupported = if spk.is_p2sh() {
            Some("nested segwit (BIP49)")
        } else if spk.is_p2tr() {
            Some("taproot (BIP86)")
        } else if spk.is_p2pkh() || spk.is_p2wpkh() {
            None
        } else {
            Some("an unrecognized script type")
        };
        if let Some(kind) = unsupported {
            return Err(Error::Unsupported(format!(
                "input {i} spends {kind}: the USB signing path supports legacy (BIP44) and \
                 native segwit (BIP84) inputs only — sign this transaction with the \
                 export-PSBT fallback instead"
            )));
        }
    }
    Ok(())
}

/// Translate a bitcoin network to the coin name the DEVICE firmware knows.
///
/// Trezor firmware has no "Signet" coin: signet is handled under "Testnet" (same SLIP-44
/// coin type 1', same `tb1` bech32 HRP). trezor-client sends coin_name "Signet" for
/// `Network::Signet`, which the device rejects with `Failure_DataError "Invalid coin name"`
/// (found live during the D5 signet round-trip). The translation is signature-safe: the
/// sighash commits only to the tx bytes + scriptPubKey, never to the coin name, and the
/// device's address validation sees the same tb1 prefixes either way.
/// A connect failure worth retrying for a few seconds: no device yet (a replug still
/// enumerating) or libusb's `Access denied` (the previous session's interface not yet
/// released, or the same enumeration window).
pub(crate) fn is_transient_connect_error(e: &Error) -> bool {
    match e {
        Error::NoDevice => true,
        Error::Client(_) => e.to_string().contains("Access denied"),
        _ => false,
    }
}

/// Why `Initialize` failed, in the one case with a way forward: a Trezor Safe 7 speaks only
/// THP (Trezor Host Protocol) and answers this path's codec v1 with
/// `Failure_InvalidProtocol`. The browser path (WebUSB, D91) speaks THP.
pub(crate) fn explain_init_failure(e: trezor_client::error::Error) -> Error {
    match &e {
        trezor_client::error::Error::FailureResponse(f)
            if f.code() == FailureType::Failure_InvalidProtocol =>
        {
            Error::Unsupported(
                "this Trezor (Safe 7) cannot be used from the computer running longship: it \
                 speaks a newer protocol that only the browser path supports. Plug it into \
                 the computer you are browsing from and open this page in Chrome, Chromium, \
                 Brave or Edge, over HTTPS or localhost"
                    .into(),
            )
        }
        _ => e.into(),
    }
}

pub(crate) fn device_network(network: Network) -> Network {
    match network {
        Network::Signet => Network::Testnet,
        n => n,
    }
}

/// The script type a BIP44-style path's purpose implies — what the device checks the path
/// against when it shows the key: 44' legacy, 49' nested SegWit, 84' native SegWit, 86'
/// Taproot. Anything else (the old-firmware `m/0'` fingerprint fallback) is sent as legacy,
/// the device's own default.
pub(crate) fn script_type_for(path: &DerivationPath) -> InputScriptType {
    match path.as_ref().first() {
        Some(ChildNumber::Hardened { index: 49 }) => InputScriptType::SPENDP2SHWITNESS,
        Some(ChildNumber::Hardened { index: 84 }) => InputScriptType::SPENDWITNESS,
        Some(ChildNumber::Hardened { index: 86 }) => InputScriptType::SPENDTAPROOT,
        // BIP48 multisig: the fourth level names the script type — 2' is native P2WSH,
        // the only branch this tool uses (decision #16). Electrum sends SPENDWITNESS for
        // a `…/2'` cosigner xpub, which is what keeps the device's path check quiet.
        Some(ChildNumber::Hardened { index: 48 }) => match path.as_ref().get(3) {
            Some(ChildNumber::Hardened { index: 1 }) => InputScriptType::SPENDP2SHWITNESS,
            Some(ChildNumber::Hardened { index: 2 }) => InputScriptType::SPENDWITNESS,
            _ => InputScriptType::SPENDMULTISIG,
        },
        _ => InputScriptType::SPENDADDRESS,
    }
}

/// The cosigner set of a `wsh(sortedmulti(k, …))` destination, as the device needs it to
/// display one of its addresses (decision #16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigDisplay {
    /// Signatures required (`k`).
    pub threshold: u32,
    /// Every cosigner's BIP48 account key, in the policy's canonical (stored) order. The
    /// device finds its own key among them by value; one of them MUST be the device's, or
    /// the firmware refuses ("Pubkey not found in multisig script").
    pub cosigner_xpubs: Vec<Xpub>,
    /// Indices into `cosigner_xpubs` ordered by their DERIVED public key at the address
    /// index being shown — what `sortedmulti` puts in the witness script. Used for the
    /// `PRESERVED` fallback on firmware that cannot sort keys itself.
    pub sorted_order: Vec<usize>,
}

/// How the cosigner keys were ordered in the request the device answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PubkeyOrdering {
    /// `MultisigPubkeysOrder::LEXICOGRAPHIC`: the firmware sorted the derived keys itself
    /// (core ≥ 2.8.7, the `sortedmulti` semantics as a first-class flag).
    Lexicographic,
    /// `MultisigPubkeysOrder::PRESERVED` with the nodes pre-sorted on this host by derived
    /// key — the same script, on any firmware. Used below core 2.8.7 and on a Model One.
    HostSorted,
}

/// What the device answered for a multisig address request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigAddress {
    /// The address the DEVICE derived and (when asked) showed on its screen.
    pub address: String,
    /// Which ordering the request used.
    pub ordering: PubkeyOrdering,
    /// The firmware version the ordering was chosen for, `major.minor.patch`.
    pub firmware: String,
}

/// Where the device's cosigner key was found, and the address it showed
/// ([`TrezorService::locate_cosigner_and_get_multisig_address`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedMultisigAddress {
    /// The BIP48 account path the cosigner key sits at on this device.
    pub own_path: DerivationPath,
    /// That key.
    pub own_xpub: Xpub,
    /// The device's derivation of the requested address.
    pub address: MultisigAddress,
}

/// Core firmware from which `MultisigPubkeysOrder` is honoured (trezor-firmware #4351,
/// core changelog 2.8.7, January 2025). Older firmware ignores the field — `PRESERVED`.
const LEXICOGRAPHIC_MIN_CORE: (u32, u32, u32) = (2, 8, 7);

/// Whether firmware `major.minor.patch` honours `MultisigPubkeysOrder::LEXICOGRAPHIC`. A
/// Model One (1.x) never does; core does from 2.8.7.
pub(crate) fn firmware_sorts_pubkeys(major: u32, minor: u32, patch: u32) -> bool {
    major >= 2 && (major, minor, patch) >= LEXICOGRAPHIC_MIN_CORE
}

/// The `HDNodeType` protobuf for an extended public key: what the firmware needs to
/// re-derive the cosigner's child key at the address index (depth, parent fingerprint,
/// child number with the hardened bit, chain code, compressed public key).
pub(crate) fn hd_node_type(xpub: &Xpub) -> protos::HDNodeType {
    let mut node = protos::HDNodeType::new();
    node.set_depth(u32::from(xpub.depth));
    node.set_fingerprint(u32::from_be_bytes(xpub.parent_fingerprint.to_bytes()));
    node.set_child_num(u32::from(xpub.child_number));
    node.set_chain_code(xpub.chain_code.to_bytes().to_vec());
    node.set_public_key(xpub.public_key.serialize().to_vec());
    node
}

/// Build the `GetAddress` request for one multisig receive address (external chain,
/// `index`), signed for by the device's own cosigner key at `own_account_path`
/// (`m/48'/coin'/account'/2'`). Pure: no device involved, so the exact message is testable.
pub(crate) fn multisig_get_address(
    own_account_path: &DerivationPath,
    index: u32,
    display: &MultisigDisplay,
    ordering: PubkeyOrdering,
    network: Network,
    show_display: bool,
) -> Result<protos::GetAddress> {
    let n = display.cosigner_xpubs.len();
    if n < 2 || display.threshold == 0 || display.threshold as usize > n {
        return Err(Error::Unsupported(format!(
            "malformed multisig policy: {}-of-{n}",
            display.threshold
        )));
    }
    let mut seen = vec![false; n];
    for &i in &display.sorted_order {
        if i >= n || seen[i] {
            return Err(Error::Unsupported("sorted_order is not a permutation of the cosigners".into()));
        }
        seen[i] = true;
    }
    if display.sorted_order.len() != n {
        return Err(Error::Unsupported("sorted_order is not a permutation of the cosigners".into()));
    }
    let chain = ChildNumber::from_normal_idx(0).expect("0 is a normal index");
    let leaf = ChildNumber::from_normal_idx(index)
        .map_err(|e| Error::Unsupported(format!("address index {index}: {e}")))?;
    let full_path = own_account_path.child(chain).child(leaf);

    let mut ms = protos::MultisigRedeemScriptType::new();
    let (nodes, order): (Vec<&Xpub>, protos::MultisigPubkeysOrder) = match ordering {
        PubkeyOrdering::Lexicographic => (
            display.cosigner_xpubs.iter().collect(),
            protos::MultisigPubkeysOrder::LEXICOGRAPHIC,
        ),
        PubkeyOrdering::HostSorted => (
            display.sorted_order.iter().map(|&i| &display.cosigner_xpubs[i]).collect(),
            protos::MultisigPubkeysOrder::PRESERVED,
        ),
    };
    ms.nodes = nodes.into_iter().map(hd_node_type).collect();
    ms.address_n = vec![0, index];
    ms.signatures = vec![Vec::new(); n];
    ms.set_m(display.threshold);
    ms.set_pubkeys_order(order);

    let mut req = protos::GetAddress::new();
    req.address_n = trezor_client::utils::convert_path(&full_path);
    req.set_coin_name(trezor_client::utils::coin_name(device_network(network))?);
    req.set_show_display(show_display);
    req.set_script_type(InputScriptType::SPENDWITNESS);
    req.multisig = Some(ms).into();
    Ok(req)
}

/// What this crate reads from a device's `PublicKey` answer: the key at the path asked for,
/// and the master fingerprint the device sends along with a key at any path
/// (`root_fingerprint`; `None` from firmware too old to send it).
#[derive(Debug, Clone)]
pub(crate) struct KeyAnswer {
    pub(crate) xpub: Xpub,
    pub(crate) root_fingerprint: Option<u32>,
}

/// One `GetPublicKey` round trip: the path, and whether the device shows the key.
pub(crate) type AskKey<'a> = dyn FnMut(&DerivationPath, bool) -> Result<KeyAnswer> + 'a;

/// The account path asked for when only the master fingerprint is wanted and no account
/// key has been asked for yet: `m/84'/coin'/0'` of the network in use, the first native
/// segwit account. Three hardened levels, so firmware 2.13.1's warning on a key export
/// (paths shorter than two levels, outside its allowed purposes) does not apply.
pub(crate) fn fingerprint_account_path(network: Network) -> DerivationPath {
    let coin = if matches!(device_network(network), Network::Bitcoin) { 0 } else { 1 };
    DerivationPath::from(vec![
        ChildNumber::Hardened { index: 84 },
        ChildNumber::Hardened { index: coin },
        ChildNumber::Hardened { index: 0 },
    ])
}

/// The **master key fingerprint**, as 8 lowercase hex characters.
///
/// Read from the `root_fingerprint` of `seen`, an answer the caller already has; with no
/// answer yet, from one request at [`fingerprint_account_path`]. Only when the device sent
/// no `root_fingerprint` (old firmware) is the depth-1 key at `m/0'` asked for and its
/// `parent_fingerprint` read, which is the master's (pinned by
/// `master_fingerprint_is_parent_of_depth1`). It is never `fingerprint()` of a derived
/// key: that is the child's own identifier.
pub(crate) fn master_fingerprint(seen: Option<&KeyAnswer>, network: Network, ask: &mut AskKey) -> Result<String> {
    let root_fingerprint = match seen {
        Some(answer) => answer.root_fingerprint,
        None => ask(&fingerprint_account_path(network), false)?.root_fingerprint,
    };
    if let Some(root) = root_fingerprint {
        // The fingerprint's four bytes as one big-endian number.
        return Ok(Fingerprint::from(root.to_be_bytes()).to_string());
    }
    let depth1 = DerivationPath::from(vec![ChildNumber::Hardened { index: 0 }]);
    Ok(ask(&depth1, false)?.xpub.parent_fingerprint.to_string())
}

/// The account key at `path` and the master fingerprint, from that one answer where the
/// device sends `root_fingerprint`.
pub(crate) fn xpub_with_fingerprint(
    path: &DerivationPath,
    network: Network,
    show_display: bool,
    ask: &mut AskKey,
) -> Result<(Xpub, String)> {
    let account = ask(path, show_display)?;
    // A fallback request skips the display prompt: the user confirmed the account key above.
    let fingerprint = master_fingerprint(Some(&account), network, ask)?;
    Ok((account.xpub, fingerprint))
}

/// Probe `candidates` in order until `is_cosigner` accepts the key at one of them. Returns
/// the master fingerprint (from the first candidate's answer) and the path and key that
/// matched, if any.
pub(crate) fn locate_cosigner(
    candidates: &[DerivationPath],
    is_cosigner: &dyn Fn(&Xpub) -> bool,
    network: Network,
    ask: &mut AskKey,
) -> Result<(String, Option<(DerivationPath, Xpub)>)> {
    let mut first: Option<KeyAnswer> = None;
    let mut found: Option<(DerivationPath, Xpub)> = None;
    for path in candidates {
        let answer = ask(path, false)?;
        let xpub = answer.xpub;
        first.get_or_insert(answer);
        if is_cosigner(&xpub) {
            found = Some((path.clone(), xpub));
            break;
        }
    }
    let fingerprint = master_fingerprint(first.as_ref(), network, ask)?;
    Ok((fingerprint, found))
}

/// `GetPublicKey` with the script type the path implies, so the device's on-screen check
/// agrees with the path instead of warning "Wrong derivation path for selected account"
/// (`trezor-client`'s own `get_public_key` sends no script type, i.e. legacy, for every
/// path). `ignore_xpub_magic` keeps the plain xpub/tpub encoding for every type.
fn get_public_key<'a>(
    device: &'a mut Trezor,
    path: &DerivationPath,
    network: Network,
    show_display: bool,
) -> Result<TrezorResponse<'a, KeyAnswer, protos::PublicKey>> {
    let mut req = protos::GetPublicKey::new();
    req.address_n = trezor_client::utils::convert_path(path);
    req.set_show_display(show_display);
    req.set_coin_name(trezor_client::utils::coin_name(device_network(network))?);
    req.set_script_type(script_type_for(path));
    req.set_ignore_xpub_magic(true);
    Ok(device.call(
        req,
        // The field itself, not `root_fingerprint()`: that accessor answers 0 for a missing
        // value, which would read as the fingerprint 00000000.
        Box::new(|_, m: protos::PublicKey| {
            Ok(KeyAnswer { xpub: m.xpub().parse()?, root_fingerprint: m.root_fingerprint })
        }),
    )?)
}

/// How the service resolves device interactions (PIN, passphrase, button confirms).
///
/// The UI implements this to prompt the user; tests stub it. Button confirms happen on the
/// device itself (the user presses the button), so the handler is only consulted for PIN and
/// passphrase.
/// Device-level settings the passphrase-protection tool reads and changes (D64).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DeviceSettings {
    /// Hidden-wallet (BIP39 passphrase) protection enabled on the device.
    pub passphrase_protection: bool,
    /// The device's label, when it has one.
    pub label: Option<String>,
    /// The model string the device reports (`"T"`, `"1"`, `"Safe 3"`, …).
    pub model: String,
}

pub trait InteractionHandler {
    /// Called when the device requests its PIN. Return the PIN digits.
    fn on_pin_request(&mut self) -> Result<String>;
    /// Called when the device requests a passphrase (hidden wallet): have the device take it
    /// on its own screen, or supply the text from here.
    fn on_passphrase_request(&mut self) -> Result<PassphraseEntry>;
}

/// How a passphrase request is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassphraseEntry {
    /// `PassphraseAck{on_device: true}`: a Model T / Safe shows its own keyboard; the text
    /// never exists on this host. A device that cannot (a Model One) answers with a Failure.
    OnDevice,
    /// The passphrase typed on this host (may be empty = the standard wallet).
    Host(String),
}

/// An interaction handler that always fails — used when no PIN/passphrase is expected.
/// If the device asks for one, this surfaces a clear `InteractionRequired` error.
pub struct NoInteraction;

impl InteractionHandler for NoInteraction {
    fn on_pin_request(&mut self) -> Result<String> {
        Err(Error::InteractionRequired("PIN"))
    }
    fn on_passphrase_request(&mut self) -> Result<PassphraseEntry> {
        Err(Error::InteractionRequired("passphrase"))
    }
}

/// The server-side default (D64): the passphrase is entered on the device's own screen —
/// the server never sees it — while a host PIN matrix (a Model One) is still refused with
/// `InteractionRequired("PIN")`, as the web UI has no way to show the matrix.
pub struct OnDevice;

impl InteractionHandler for OnDevice {
    fn on_pin_request(&mut self) -> Result<String> {
        Err(Error::InteractionRequired("PIN"))
    }
    fn on_passphrase_request(&mut self) -> Result<PassphraseEntry> {
        Ok(PassphraseEntry::OnDevice)
    }
}

/// The result of a completed device signing operation.
pub struct SignOutcome {
    /// Per-input signatures as `(input_index, signature_bytes)` (raw sig + sighash byte).
    pub signatures: Vec<(usize, Vec<u8>)>,
    /// The device's own serialized signed transaction, if it streamed one (concatenated
    /// `serialized_tx` parts). For our single-sig wallets this is the preferred signed tx.
    pub serialized_tx: Option<Vec<u8>>,
}

/// Whether this machine can use USB at all, asked once per process with a fallible libusb
/// context. trezor-client enumerates through rusb's global context, whose first use
/// panics when libusb cannot start (no USB in a StartOS container: "Can't init Global usb
/// context") and poisons it — every later device call then panics too, until a restart.
/// Asking here first turns that into [`Error::UsbUnavailable`] and never touches the
/// global context on such a machine. Only a success is remembered: USB that appears later
/// (a passthrough added, udev ready) is seen on the next call.
pub fn usb_ready() -> Result<()> {
    static USB_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    use std::sync::atomic::Ordering;
    if USB_OK.load(Ordering::Acquire) {
        return Ok(());
    }
    rusb::Context::new().map_err(|e| Error::UsbUnavailable(e.to_string()))?;
    USB_OK.store(true, Ordering::Release);
    Ok(())
}

/// The Trezor service. Connects to a single device on demand.
pub struct TrezorService {
    _private: (),
}

impl TrezorService {
    /// Create a service (no device held yet).
    pub fn new() -> Self {
        Self { _private: () }
    }

    /// Enumerate connected Trezors (none on a machine without USB — see [`usb_ready`]).
    pub fn devices(&self) -> Vec<AvailableDevice> {
        if usb_ready().is_err() {
            return Vec::new();
        }
        find_devices(false)
    }

    /// Connect to the single connected Trezor, initializing a fresh session.
    ///
    /// A Trezor serves exactly one session at a time. `connect()` only opens the transport; we
    /// must call `init_device(None)` to establish a session, or the device answers the first
    /// real call with `Failure_InvalidSession`. Passing `None` starts a *new* session, which
    /// also displaces any stale session held by another app (e.g. Trezor Suite). Errors if zero
    /// or multiple devices are present.
    pub fn connect(&self) -> Result<Trezor> {
        // libusb answers "Access denied" for a moment while the previous session's interface
        // is still being released, and a just-replugged device is briefly absent or denied
        // while macOS enumerates it (seen on every back-to-back call in the signet run). Retry
        // for a few seconds; a device genuinely held by another program stays denied and the
        // same error surfaces after the last attempt.
        usb_ready()?;
        const ATTEMPTS: usize = 6;
        let mut last = None;
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            let devices = find_devices(false);
            let connected = match devices.len() {
                0 => Err(Error::NoDevice),
                1 => devices.into_iter().next().unwrap().connect().map_err(Error::from),
                n => Err(Error::MultipleDevices(n)),
            };
            match connected {
                Ok(mut device) => {
                    device.init_device(None).map_err(explain_init_failure)?;
                    return Ok(device);
                }
                Err(e) if is_transient_connect_error(&e) => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.expect("at least one attempt was made"))
    }

    /// What the device says about itself for the passphrase-protection tool: whether
    /// hidden-wallet (BIP39 passphrase) protection is on, its label, its model — from the
    /// `Features` the `Initialize` on connect returns.
    pub fn passphrase_protection(&self) -> Result<DeviceSettings> {
        let device = self.connect()?;
        Self::settings_of(&device)
    }

    /// Turn hidden-wallet protection on or off on the device (`ApplySettings`, D64). The
    /// device asks the user to confirm on its own screen — and for the PIN first when it is
    /// locked; a host PIN matrix goes through `handler`. The setting is then re-read on a
    /// fresh session (`Initialize` without a session id), so the answer is the device's,
    /// not this side's assumption — the caller compares it with what it asked for.
    pub fn set_passphrase_protection(
        &self,
        enabled: bool,
        handler: &mut dyn InteractionHandler,
    ) -> Result<DeviceSettings> {
        let mut device = self.connect()?;
        let resp = device.apply_settings(None, Some(enabled), None, None)?;
        self.resolve(resp, handler)?;
        device.init_device(None).map_err(explain_init_failure)?;
        Self::settings_of(&device)
    }

    fn settings_of(device: &Trezor) -> Result<DeviceSettings> {
        let f = device
            .features()
            .ok_or_else(|| Error::Unsupported("the device reported no features".into()))?;
        Ok(DeviceSettings {
            passphrase_protection: f.passphrase_protection(),
            label: f.has_label().then(|| f.label().to_string()).filter(|l| !l.is_empty()),
            model: f.model().to_string(),
        })
    }

    /// Fetch the account xpub at `path` (e.g. m/84'/0'/0') for `network`.
    ///
    /// `show_display` asks the device to show the xpub on its screen for out-of-band
    /// verification (recommended on first import).
    pub fn get_xpub(
        &self,
        path: &DerivationPath,
        network: Network,
        show_display: bool,
        handler: &mut dyn InteractionHandler,
    ) -> Result<String> {
        let mut device = self.connect()?;
        let resp = get_public_key(&mut device, path, network, show_display)?;
        let answer = self.resolve(resp, handler)?;
        Ok(answer.xpub.to_string())
    }

    /// Fetch the account xpub at `path` together with the **master key fingerprint**.
    ///
    /// The master fingerprint is the BIP32 identifier of the key at `m/` — what descriptor
    /// origins `[fingerprint/path]` and every external tool (Sparrow, Specter) expect.
    /// Import embeds it so the device later recognizes its own keys in PSBTs ("Forbidden
    /// key path" otherwise). It comes with the account key's own answer, one request; see
    /// [`master_fingerprint`] for the rule and the old-firmware fallback.
    pub fn get_xpub_with_fingerprint(
        &self,
        path: &DerivationPath,
        network: Network,
        show_display: bool,
        handler: &mut dyn InteractionHandler,
    ) -> Result<(String, String)> {
        let mut device = self.connect()?;
        let mut ask = |path: &DerivationPath, show: bool| {
            let resp = get_public_key(&mut device, path, network, show)?;
            self.resolve(resp, handler)
        };
        let (xpub, fingerprint) = xpub_with_fingerprint(path, network, show_display, &mut ask)?;
        Ok((xpub.to_string(), fingerprint))
    }

    /// Ask the device to derive — and with `show_display`, show on its own screen — the
    /// multisig receive address at external `index` of a `wsh(sortedmulti)` policy the
    /// device is a cosigner of, signing for it with its key at `own_account_path`
    /// (`m/48'/coin'/account'/2'`). The firmware checks that key against the cosigner
    /// set and refuses when it is not one of them.
    ///
    /// The returned address is the DEVICE's derivation; the caller compares it with its
    /// own. The key ordering is chosen from the firmware version: `LEXICOGRAPHIC` where
    /// the firmware honours it (core ≥ 2.8.7), else the nodes are sent pre-sorted by
    /// derived key with `PRESERVED` — the same script either way.
    pub fn get_multisig_address(
        &self,
        own_account_path: &DerivationPath,
        index: u32,
        display: &MultisigDisplay,
        network: Network,
        show_display: bool,
        handler: &mut dyn InteractionHandler,
    ) -> Result<MultisigAddress> {
        let mut device = self.connect()?;
        let (major, minor, patch) = device
            .features()
            .map(|f| (f.major_version(), f.minor_version(), f.patch_version()))
            .ok_or_else(|| Error::Unsupported("the device reported no firmware version".into()))?;
        let ordering = if firmware_sorts_pubkeys(major, minor, patch) {
            PubkeyOrdering::Lexicographic
        } else {
            PubkeyOrdering::HostSorted
        };
        let req = multisig_get_address(own_account_path, index, display, ordering, network, show_display)?;
        let resp = device.call(req, Box::new(|_, m: protos::Address| Ok(m.address().to_string())))?;
        let address = self.resolve(resp, handler)?;
        Ok(MultisigAddress { address, ordering, firmware: format!("{major}.{minor}.{patch}") })
    }

    /// The whole multisig verification on ONE device session (one PIN/passphrase prompt):
    /// probe `candidates` (BIP48 account paths, in order) until the key at one of them
    /// satisfies `is_cosigner`, then ask for — and with `show_display`, show — the
    /// multisig address at `index` signed for by that key. Returns the device's master
    /// fingerprint (read from the first candidate's answer) and, when a cosigner key was found, the
    /// located path/key and the device's address; `None` when no candidate matched, so
    /// the caller can say which seed the device holds.
    #[allow(clippy::too_many_arguments)]
    pub fn locate_cosigner_and_get_multisig_address(
        &self,
        candidates: &[DerivationPath],
        is_cosigner: &dyn Fn(&Xpub) -> bool,
        index: u32,
        display: &MultisigDisplay,
        network: Network,
        show_display: bool,
        handler: &mut dyn InteractionHandler,
    ) -> Result<(String, Option<LocatedMultisigAddress>)> {
        let mut device = self.connect()?;
        let (major, minor, patch) = device
            .features()
            .map(|f| (f.major_version(), f.minor_version(), f.patch_version()))
            .ok_or_else(|| Error::Unsupported("the device reported no firmware version".into()))?;
        let (fingerprint, found) = {
            let mut ask = |path: &DerivationPath, show: bool| {
                let resp = get_public_key(&mut device, path, network, show)?;
                self.resolve(resp, handler)
            };
            locate_cosigner(candidates, is_cosigner, network, &mut ask)?
        };
        let Some((own_path, own_xpub)) = found else {
            return Ok((fingerprint, None));
        };
        let ordering = if firmware_sorts_pubkeys(major, minor, patch) {
            PubkeyOrdering::Lexicographic
        } else {
            PubkeyOrdering::HostSorted
        };
        let req = multisig_get_address(&own_path, index, display, ordering, network, show_display)?;
        let resp = device.call(req, Box::new(|_, m: protos::Address| Ok(m.address().to_string())))?;
        let address = self.resolve(resp, handler)?;
        Ok((
            fingerprint,
            Some(LocatedMultisigAddress {
                own_path,
                own_xpub,
                address: MultisigAddress { address, ordering, firmware: format!("{major}.{minor}.{patch}") },
            }),
        ))
    }

    /// Sign a PSBT on the device, driving the full `SignTx` loop and collecting both the
    /// per-input signatures and the device's serialized signed transaction.
    ///
    /// Resolves interactions via `handler`. Returns a [`SignOutcome`]; the caller prefers
    /// `serialized_tx` (the device finalizes correctly for every script type) and falls back to
    /// applying `signatures` to the PSBT only if the device didn't stream a tx.
    pub fn sign_psbt(
        &self,
        psbt: &Psbt,
        network: Network,
        handler: &mut dyn InteractionHandler,
    ) -> Result<SignOutcome> {
        check_usb_signable(psbt)?;
        let mut device = self.connect()?;
        let resp = device.sign_tx(psbt, device_network(network))?;
        let mut progress = self.resolve(resp, handler)?;

        let mut signatures: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut serialized_tx: Vec<u8> = Vec::new();
        loop {
            if progress.finished() {
                break;
            }
            if let Some((idx, sig)) = progress.get_signature() {
                signatures.push((idx, sig.to_vec()));
            }
            if let Some(part) = progress.get_serialized_tx_part() {
                serialized_tx.extend_from_slice(part);
            }
            let next = progress.ack_psbt(psbt, network)?;
            progress = self.resolve(next, handler)?;
        }
        // Drain anything delivered with the final message.
        if let Some((idx, sig)) = progress.get_signature() {
            signatures.push((idx, sig.to_vec()));
        }
        if let Some(part) = progress.get_serialized_tx_part() {
            serialized_tx.extend_from_slice(part);
        }

        let expected = psbt.unsigned_tx.input.len();
        if signatures.len() < expected && serialized_tx.is_empty() {
            return Err(Error::IncompleteSigning {
                expected,
                got: signatures.len(),
            });
        }
        Ok(SignOutcome {
            signatures,
            serialized_tx: if serialized_tx.is_empty() {
                None
            } else {
                Some(serialized_tx)
            },
        })
    }

    /// Resolve a `TrezorResponse`, transparently handling button/PIN/passphrase requests.
    ///
    /// Button requests are acknowledged (the user confirms on the device). PIN/passphrase
    /// requests are delegated to `handler`. Failures map to `Error::Rejected`/client errors.
    fn resolve<T, R>(&self, resp: TrezorResponse<T, R>, handler: &mut dyn InteractionHandler) -> Result<T>
    where
        R: trezor_client::TrezorMessage,
    {
        match resp {
            TrezorResponse::Ok(v) => Ok(v),
            TrezorResponse::Failure(f) => {
                // A user cancel/reject carries a typed failure code; match on that. The
                // message-string heuristic remains only for firmware that omits the code
                // (`f.code()` then defaults to Failure_UnexpectedMessage).
                let typed_cancel = matches!(
                    f.code(),
                    FailureType::Failure_ActionCancelled | FailureType::Failure_PinCancelled
                );
                let msg = format!("{:?}", f);
                if typed_cancel || msg.contains("Cancelled") || msg.contains("cancel") {
                    Err(Error::Rejected)
                } else {
                    Err(Error::Client(trezor_client::error::Error::FailureResponse(f)))
                }
            }
            TrezorResponse::ButtonRequest(req) => {
                // User must press the button on the device; we just ack and continue.
                let next = req.ack()?;
                self.resolve(next, handler)
            }
            TrezorResponse::PinMatrixRequest(req) => {
                let pin = handler.on_pin_request()?;
                let next = req.ack_pin(pin)?;
                self.resolve(next, handler)
            }
            TrezorResponse::PassphraseRequest(req) => {
                let next = match handler.on_passphrase_request()? {
                    PassphraseEntry::OnDevice => req.ack(true)?,
                    PassphraseEntry::Host(pp) => req.ack_passphrase(pp)?,
                };
                self.resolve(next, handler)
            }
        }
    }
}

impl Default for TrezorService {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The script type sent with `GetPublicKey` follows the path's purpose, so the device
    /// does not warn "Wrong derivation path" when it shows the key.
    /// Which connect failures the service retries briefly (a replug still enumerating, the
    /// previous session's interface not yet released) and which surface at once.
    #[test]
    fn transient_connect_errors_are_the_replug_and_access_denied_ones() {
        assert!(is_transient_connect_error(&Error::NoDevice));
        assert!(!is_transient_connect_error(&Error::MultipleDevices(2)));
        assert!(!is_transient_connect_error(&Error::Rejected));
        assert!(!is_transient_connect_error(&Error::InteractionRequired("PIN")));
    }

    /// A Safe 7's answer to codec v1 becomes directions to the browser path; any other
    /// failure of `Initialize` stays what it was.
    #[test]
    fn a_thp_only_device_is_sent_to_the_browser_path() {
        let failure = |code: FailureType| {
            let mut f = protos::Failure::new();
            f.set_code(code);
            trezor_client::error::Error::FailureResponse(f)
        };
        let explained = explain_init_failure(failure(FailureType::Failure_InvalidProtocol));
        assert!(matches!(&explained, Error::Unsupported(m) if m.contains("Safe 7") && m.contains("Chrome")), "{explained}");
        assert!(matches!(
            explain_init_failure(failure(FailureType::Failure_NotInitialized)),
            Error::Client(trezor_client::error::Error::FailureResponse(_))
        ));
    }

    #[test]
    fn script_type_follows_the_purpose() {
        let p = |s: &str| s.parse::<DerivationPath>().unwrap();
        assert_eq!(script_type_for(&p("m/44'/1'/0'")), InputScriptType::SPENDADDRESS);
        assert_eq!(script_type_for(&p("m/49'/1'/0'")), InputScriptType::SPENDP2SHWITNESS);
        assert_eq!(script_type_for(&p("m/84'/0'/0'")), InputScriptType::SPENDWITNESS);
        assert_eq!(script_type_for(&p("m/86'/1'/2'")), InputScriptType::SPENDTAPROOT);
        assert_eq!(script_type_for(&p("m/0'")), InputScriptType::SPENDADDRESS);
        // BIP48: the fourth level names the script type.
        assert_eq!(script_type_for(&p("m/48'/1'/0'/2'")), InputScriptType::SPENDWITNESS);
        assert_eq!(script_type_for(&p("m/48'/0'/3'/1'")), InputScriptType::SPENDP2SHWITNESS);
        assert_eq!(script_type_for(&p("m/48'/0'/0'")), InputScriptType::SPENDMULTISIG);
    }

    /// Three BIP48 cosigner keys derived in-test from documented seeds, so the fixtures
    /// cannot drift.
    fn cosigner_xpub(seed_byte: u8, account: u32) -> Xpub {
        use bitcoin::bip32::Xpriv;
        use bitcoin::secp256k1::Secp256k1;
        let secp = Secp256k1::new();
        let seed: Vec<u8> = (0u8..16).map(|i| i.wrapping_add(seed_byte)).collect();
        let master = Xpriv::new_master(bitcoin::NetworkKind::Test, &seed).unwrap();
        let path: DerivationPath = format!("m/48'/1'/{account}'/2'").parse().unwrap();
        Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap())
    }

    /// `HDNodeType` carries exactly the five fields the firmware re-derives from, in the
    /// encodings it expects (big-endian parent fingerprint, hardened bit in child_num).
    #[test]
    fn hd_node_type_mirrors_the_xpub() {
        let x = cosigner_xpub(0, 0);
        let node = hd_node_type(&x);
        assert_eq!(node.depth(), 4);
        assert_eq!(node.child_num(), 2 | 0x8000_0000);
        assert_eq!(node.fingerprint(), u32::from_be_bytes(x.parent_fingerprint.to_bytes()));
        assert_eq!(node.chain_code(), x.chain_code.to_bytes());
        assert_eq!(node.public_key(), x.public_key.serialize());
        assert_eq!(node.public_key().len(), 33);
        assert!(!node.has_private_key());
    }

    /// The `GetAddress` request names the device's own full path, the shared chain suffix,
    /// `k`, one empty signature slot per cosigner, SPENDWITNESS, and the ordering flag —
    /// with the nodes in canonical order for LEXICOGRAPHIC and pre-sorted for HostSorted.
    #[test]
    fn multisig_get_address_request_is_exact() {
        let xpubs = vec![cosigner_xpub(0, 0), cosigner_xpub(7, 0), cosigner_xpub(42, 3)];
        let display = MultisigDisplay { threshold: 2, cosigner_xpubs: xpubs.clone(), sorted_order: vec![2, 0, 1] };
        let own: DerivationPath = "m/48'/1'/0'/2'".parse().unwrap();

        let req = multisig_get_address(&own, 5, &display, PubkeyOrdering::Lexicographic, Network::Signet, true).unwrap();
        assert_eq!(req.address_n, vec![48 | 0x8000_0000, 1 | 0x8000_0000, 0x8000_0000, 2 | 0x8000_0000, 0, 5]);
        assert_eq!(req.coin_name(), "Testnet", "signet is the device's Testnet");
        assert!(req.show_display());
        assert_eq!(req.script_type(), InputScriptType::SPENDWITNESS);
        let ms = req.multisig.as_ref().expect("multisig set");
        assert_eq!(ms.m(), 2);
        assert_eq!(ms.address_n, vec![0, 5]);
        assert_eq!(ms.signatures, vec![Vec::<u8>::new(); 3]);
        assert_eq!(ms.pubkeys_order(), protos::MultisigPubkeysOrder::LEXICOGRAPHIC);
        assert!(ms.pubkeys.is_empty(), "the shared-suffix form, not per-node paths");
        let keys: Vec<Vec<u8>> = ms.nodes.iter().map(|n| n.public_key().to_vec()).collect();
        assert_eq!(keys, xpubs.iter().map(|x| x.public_key.serialize().to_vec()).collect::<Vec<_>>());

        let req = multisig_get_address(&own, 5, &display, PubkeyOrdering::HostSorted, Network::Bitcoin, false).unwrap();
        assert_eq!(req.coin_name(), "Bitcoin");
        assert!(!req.show_display());
        let ms = req.multisig.as_ref().unwrap();
        assert_eq!(ms.pubkeys_order(), protos::MultisigPubkeysOrder::PRESERVED);
        let keys: Vec<Vec<u8>> = ms.nodes.iter().map(|n| n.public_key().to_vec()).collect();
        let want: Vec<Vec<u8>> = [2usize, 0, 1].iter().map(|&i| xpubs[i].public_key.serialize().to_vec()).collect();
        assert_eq!(keys, want, "nodes follow sorted_order");

        // Malformed policies never reach the device.
        let bad = MultisigDisplay { threshold: 4, ..display.clone() };
        assert!(multisig_get_address(&own, 0, &bad, PubkeyOrdering::Lexicographic, Network::Bitcoin, true).is_err());
        let bad = MultisigDisplay { sorted_order: vec![0, 0, 1], ..display.clone() };
        assert!(multisig_get_address(&own, 0, &bad, PubkeyOrdering::HostSorted, Network::Bitcoin, true).is_err());
        let bad = MultisigDisplay { sorted_order: vec![0, 1], ..display };
        assert!(multisig_get_address(&own, 0, &bad, PubkeyOrdering::HostSorted, Network::Bitcoin, true).is_err());
    }

    /// The ordering flag is honoured from core 2.8.7; a Model One never sorts.
    #[test]
    fn lexicographic_ordering_needs_core_2_8_7() {
        assert!(firmware_sorts_pubkeys(2, 8, 7));
        assert!(firmware_sorts_pubkeys(2, 9, 0));
        assert!(firmware_sorts_pubkeys(3, 0, 0));
        assert!(!firmware_sorts_pubkeys(2, 8, 6));
        assert!(!firmware_sorts_pubkeys(2, 7, 9));
        assert!(!firmware_sorts_pubkeys(1, 12, 1));
    }
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
    use std::str::FromStr;

    /// A 1-in/1-out unsigned PSBT whose input spends `spent_spk` (via witness_utxo).
    fn psbt_spending(spent_spk: Option<ScriptBuf>) -> Psbt {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_str(
                        "0000000000000000000000000000000000000000000000000000000000000001",
                    )
                    .unwrap(),
                    vout: 0,
                },
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: ScriptBuf::from_hex("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = spent_spk.map(|spk| TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: spk,
        });
        psbt
    }

    #[test]
    fn usb_precheck_accepts_bip44_and_bip84_inputs() {
        let p2wpkh = ScriptBuf::from_hex("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        check_usb_signable(&psbt_spending(Some(p2wpkh))).unwrap();
        let p2pkh = ScriptBuf::from_hex("76a914bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb88ac").unwrap();
        check_usb_signable(&psbt_spending(Some(p2pkh))).unwrap();
    }

    #[test]
    fn usb_precheck_rejects_sh_wpkh_and_taproot_inputs() {
        let p2sh = ScriptBuf::from_hex("a914cccccccccccccccccccccccccccccccccccccccc87").unwrap();
        let err = check_usb_signable(&psbt_spending(Some(p2sh))).unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{err}");
        assert!(err.to_string().contains("BIP49"), "{err}");
        assert!(err.to_string().contains("export-PSBT fallback"), "{err}");

        let p2tr = ScriptBuf::from_hex(
            "5120dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        )
        .unwrap();
        let err = check_usb_signable(&psbt_spending(Some(p2tr))).unwrap_err();
        assert!(err.to_string().contains("BIP86"), "{err}");
    }

    #[test]
    fn usb_precheck_reads_non_witness_utxo_too() {
        let mut psbt = psbt_spending(None);
        psbt.inputs[0].non_witness_utxo = Some(Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_hex("a914cccccccccccccccccccccccccccccccccccccccc87").unwrap(),
            }],
        });
        assert!(check_usb_signable(&psbt).is_err(), "sh-wpkh via non_witness_utxo rejected");
    }

    #[test]
    fn usb_precheck_leaves_utxo_less_inputs_to_the_device_flow() {
        check_usb_signable(&psbt_spending(None)).unwrap();
    }

    /// A pretend device for the fingerprint rules: answers a key request at any path from
    /// one seed, with or without `root_fingerprint`, and keeps the requests it was sent.
    struct PretendDevice {
        master: bitcoin::bip32::Xpriv,
        root_fingerprint: Option<u32>,
        asked: Vec<(String, bool)>,
    }

    impl PretendDevice {
        /// BIP32 test vector 1 (seed `000102…0f`), whose master fingerprint is `3442193e`.
        fn test_vector_1(root_fingerprint: Option<u32>) -> Self {
            let seed: Vec<u8> = (0u8..16).collect();
            Self::from_seed(&seed, root_fingerprint)
        }

        fn from_seed(seed: &[u8], root_fingerprint: Option<u32>) -> Self {
            let master = bitcoin::bip32::Xpriv::new_master(Network::Testnet, seed).unwrap();
            Self { master, root_fingerprint, asked: Vec::new() }
        }

        fn answer(&mut self, path: &DerivationPath, show_display: bool) -> Result<KeyAnswer> {
            self.asked.push((format!("m/{path}"), show_display));
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let xpub = Xpub::from_priv(&secp, &self.master.derive_priv(&secp, path).unwrap());
            Ok(KeyAnswer { xpub, root_fingerprint: self.root_fingerprint })
        }
    }

    fn asked(paths: &[(&str, bool)]) -> Vec<(String, bool)> {
        paths.iter().map(|(p, show)| (p.to_string(), *show)).collect()
    }

    fn path(s: &str) -> DerivationPath {
        s.parse().unwrap()
    }

    #[test]
    fn an_import_reads_the_fingerprint_from_the_account_answer_and_asks_nothing_else() {
        let mut device = PretendDevice::test_vector_1(Some(0x3442_193e));
        let (xpub, fingerprint) =
            xpub_with_fingerprint(&path("m/84'/1'/0'"), Network::Testnet, true, &mut |p, show| device.answer(p, show))
                .unwrap();
        assert_eq!(fingerprint, "3442193e");
        assert_eq!(xpub.depth, 3, "the key returned is the account key");
        assert_eq!(device.asked, asked(&[("m/84'/1'/0'", true)]));
    }

    #[test]
    fn an_import_from_old_firmware_falls_back_to_the_depth_1_key() {
        let mut device = PretendDevice::test_vector_1(None);
        let (_, fingerprint) =
            xpub_with_fingerprint(&path("m/84'/1'/0'"), Network::Testnet, true, &mut |p, show| device.answer(p, show))
                .unwrap();
        assert_eq!(fingerprint, "3442193e", "the parent of m/0' is the master key");
        assert_eq!(device.asked, asked(&[("m/84'/1'/0'", true), ("m/0'", false)]));
    }

    #[test]
    fn a_cosigner_search_reads_the_fingerprint_from_its_first_candidate() {
        let mut device = PretendDevice::test_vector_1(Some(0x3442_193e));
        let candidates = [path("m/48'/1'/0'/2'"), path("m/48'/1'/1'/2'"), path("m/48'/1'/2'/2'")];
        let (fingerprint, found) = locate_cosigner(
            &candidates,
            &|_: &Xpub| false,
            Network::Testnet,
            &mut |p, show| device.answer(p, show),
        )
        .unwrap();
        assert_eq!(fingerprint, "3442193e");
        assert!(found.is_none(), "no candidate matched, the fingerprint is still returned");
        assert_eq!(
            device.asked,
            asked(&[("m/48'/1'/0'/2'", false), ("m/48'/1'/1'/2'", false), ("m/48'/1'/2'/2'", false)])
        );
    }

    #[test]
    fn a_cosigner_search_stops_at_the_matching_candidate() {
        let mut device = PretendDevice::test_vector_1(Some(0x3442_193e));
        let candidates = [path("m/48'/1'/0'/2'"), path("m/48'/1'/1'/2'"), path("m/48'/1'/2'/2'")];
        let second = {
            let secp = bitcoin::secp256k1::Secp256k1::new();
            Xpub::from_priv(&secp, &device.master.derive_priv(&secp, &candidates[1]).unwrap())
        };
        let (fingerprint, found) =
            locate_cosigner(&candidates, &|x: &Xpub| *x == second, Network::Testnet, &mut |p, show| {
                device.answer(p, show)
            })
            .unwrap();
        assert_eq!(fingerprint, "3442193e");
        assert_eq!(found, Some((candidates[1].clone(), second)));
        assert_eq!(device.asked, asked(&[("m/48'/1'/0'/2'", false), ("m/48'/1'/1'/2'", false)]));
    }

    #[test]
    fn a_cosigner_search_on_old_firmware_falls_back_to_the_depth_1_key() {
        let mut device = PretendDevice::test_vector_1(None);
        let candidates = [path("m/48'/1'/0'/2'")];
        let (fingerprint, found) =
            locate_cosigner(&candidates, &|_: &Xpub| false, Network::Testnet, &mut |p, show| device.answer(p, show))
                .unwrap();
        assert_eq!(fingerprint, "3442193e");
        assert!(found.is_none());
        assert_eq!(device.asked, asked(&[("m/48'/1'/0'/2'", false), ("m/0'", false)]));
    }

    /// With no candidate to read it from, the fingerprint costs one request, at an account
    /// path of the network in use: coin 0' on mainnet, 1' on the test networks (signet is
    /// the device's "Testnet").
    #[test]
    fn with_no_answer_yet_the_fingerprint_is_asked_for_at_an_account_path_of_the_network() {
        for (network, expected) in [
            (Network::Bitcoin, "m/84'/0'/0'"),
            (Network::Testnet, "m/84'/1'/0'"),
            (Network::Signet, "m/84'/1'/0'"),
            (Network::Regtest, "m/84'/1'/0'"),
        ] {
            let mut device = PretendDevice::test_vector_1(Some(0x3442_193e));
            let (fingerprint, found) =
                locate_cosigner(&[], &|_: &Xpub| true, network, &mut |p, show| device.answer(p, show)).unwrap();
            assert_eq!(fingerprint, "3442193e");
            assert!(found.is_none());
            assert_eq!(device.asked, asked(&[(expected, false)]), "{network:?}");
        }
    }

    /// `root_fingerprint` is the fingerprint's four bytes read as one big-endian number,
    /// and the text keeps its leading zero.
    #[test]
    fn the_fingerprint_text_is_eight_hex_characters_most_significant_byte_first() {
        let mut device = PretendDevice::test_vector_1(Some(0x0a2b_3c4d));
        let (_, fingerprint) =
            xpub_with_fingerprint(&path("m/84'/1'/0'"), Network::Testnet, false, &mut |p, show| device.answer(p, show))
                .unwrap();
        assert_eq!(fingerprint, "0a2b3c4d");
    }

    /// The seed `crates/trezor/tests/fingerprint.rs` uses, whose master fingerprint is
    /// `e2867bb6`: a device that sends `root_fingerprint` and one that does not give that
    /// same fingerprint.
    #[test]
    fn the_fingerprint_is_the_same_with_and_without_root_fingerprint() {
        let seed = [7u8; 32];
        let mut new = PretendDevice::from_seed(&seed, Some(0xe286_7bb6));
        let mut old = PretendDevice::from_seed(&seed, None);
        let account = path("m/84'/1'/0'");
        let (_, from_root) =
            xpub_with_fingerprint(&account, Network::Testnet, false, &mut |p, show| new.answer(p, show)).unwrap();
        let (_, from_depth_1) =
            xpub_with_fingerprint(&account, Network::Testnet, false, &mut |p, show| old.answer(p, show)).unwrap();
        assert_eq!(from_root, "e2867bb6");
        assert_eq!(from_depth_1, "e2867bb6");
    }
}
