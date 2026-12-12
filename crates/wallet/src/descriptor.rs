//! Output descriptors for watch-only wallets, across the script types a Trezor can hold.
//!
//! The tool is xpub-only (see `docs/planning/decisions.md` #3): we never see a private key.
//! Descriptors are built from an extended public key + a Trezor-standard BIP44/49/84/86
//! derivation path, using `<0;1>/*` multipath so a single descriptor covers receive (external)
//! and change (internal) chains.
//!
//! Import-path keys are validated as **account-level** (depth 3, hardened account index, right
//! network) before they are ever embedded in a descriptor — see [`descriptor_for_with_origin`]
//! and audit N1 (`docs/audits/2026-08-24-pre-mainnet-review.md`): a master- or purpose-level
//! key builds a perfectly working wallet whose funds no standard seed restore can find.

use crate::error::{Error, Result};

/// The script types a long-lived Trezor wallet may span, per the spec (§4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScriptType {
    /// Legacy P2PKH (BIP44, m/44').
    Pkh,
    /// Nested SegWit P2SH-P2WPKH (BIP49, m/49').
    ShWpkh,
    /// Native SegWit P2WPKH (BIP84, m/84').
    Wpkh,
    /// Taproot P2TR (BIP86, m/86').
    Tr,
    /// Native SegWit P2WSH **multisig** (BIP48, m/48'/coin'/account'/2') — `wsh(sortedmulti(k, …))`.
    /// Destination only (decision #16): the tool never signs multisig inputs, and a policy
    /// is imported from its descriptor or cosigner set (`crate::MultisigPolicy`), never from
    /// one xpub — so every single-key builder below refuses it.
    Wsh,
}

impl ScriptType {
    /// All **single-signature** script types, in a stable order (legacy → newest) — what a
    /// whole-wallet source scan covers. `Wsh` is deliberately absent: the source is never
    /// multisig, and a multisig destination is one row imported by policy.
    pub const ALL: [ScriptType; 4] = [
        ScriptType::Pkh,
        ScriptType::ShWpkh,
        ScriptType::Wpkh,
        ScriptType::Tr,
    ];

    /// The BIP purpose number for this script type (44/49/84/86, and 48 for multisig).
    pub fn purpose(self) -> u32 {
        match self {
            ScriptType::Pkh => 44,
            ScriptType::ShWpkh => 49,
            ScriptType::Wpkh => 84,
            ScriptType::Tr => 86,
            ScriptType::Wsh => 48,
        }
    }

    /// Whether this is the multisig policy type (`wsh(sortedmulti)`), which no single-key
    /// builder in this module can produce.
    pub fn is_multisig(self) -> bool {
        matches!(self, ScriptType::Wsh)
    }

    /// The Trezor-standard account derivation path for this script type on `network`,
    /// e.g. `m/84'/0'/0'`. Used for display/audit and by the Trezor fetch (M6), which must
    /// request the xpub at exactly this path. Not embedded in the descriptor itself (an
    /// account xpub already encodes it).
    pub fn derivation_path(self, network: Network) -> String {
        self.derivation_path_for_account(network, 0)
    }

    /// [`Self::derivation_path`] for an arbitrary hardened account index, e.g. `m/84'/0'/3'`.
    /// The path every device fetch and every stamped key origin uses (decision #14 / D74:
    /// the import covers every account, discovered from the device or named explicitly).
    pub fn derivation_path_for_account(self, network: Network, account: u32) -> String {
        match self {
            // BIP48 adds a fourth hardened level naming the script type: 2' = P2WSH.
            ScriptType::Wsh => format!("m/48'/{}'/{}'/2'", coin_type(network), account),
            _ => format!("m/{}'/{}'/{}'", self.purpose(), coin_type(network), account),
        }
    }

    /// A user-facing name for this script type, e.g. `Native SegWit (BIP84)`. Used in
    /// validation errors so a rejected import tells the user which key to go export.
    pub fn human_name(self) -> &'static str {
        match self {
            ScriptType::Pkh => "Legacy (BIP44)",
            ScriptType::ShWpkh => "Nested SegWit (BIP49)",
            ScriptType::Wpkh => "Native SegWit (BIP84)",
            ScriptType::Tr => "Taproot (BIP86)",
            ScriptType::Wsh => "Native SegWit multisig (BIP48 P2WSH)",
        }
    }

    /// The `script_type` string stored in the DB (matches migrations v1).
    pub fn db_str(self) -> &'static str {
        match self {
            ScriptType::Pkh => "pkh",
            ScriptType::ShWpkh => "sh-wpkh",
            ScriptType::Wpkh => "wpkh",
            ScriptType::Tr => "tr",
            ScriptType::Wsh => "wsh",
        }
    }
}

impl std::fmt::Display for ScriptType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.db_str())
    }
}

/// A network as BDK understands it. Re-exported so callers don't depend on bdk directly.
pub use bdk_wallet::bitcoin::Network;

/// The BIP coin type: 0 for mainnet, 1 for all test networks (testnet/signet/regtest).
fn coin_type(network: Network) -> u32 {
    match network {
        Network::Bitcoin => 0,
        _ => 1,
    }
}

/// Build a watch-only multipath descriptor for ANY parseable extended public key, with **no
/// account-level validation** — the probe path for the read-only xpub explorer, whose whole
/// purpose is deriving below nonstandard keys (master-, purpose- or chain-level) when hunting
/// for lost coins. It still refuses private key material and SLIP-132 encodings, with the
/// same guidance as the import path, because neither can ever appear in a descriptor.
///
/// **Never build an imported wallet from this.** Import paths go through
/// [`descriptor_for_with_origin`] (pass `fingerprint: None` when unknown), which additionally
/// requires the key to be account-level. A wallet imported from e.g. a master xpub receives
/// funds at paths no standard seed restore (BIP44/49/84/86 discovery) ever scans: the
/// migration "succeeds", the restored seed shows an empty balance, and erasing the vault
/// destroys the only record of the nonstandard path (audit N1).
///
/// The descriptor carries no key-origin bracket: an account xpub already embeds its derivation
/// path, and a bare `[m/84'/0'/0']` origin is invalid (miniscript requires an 8-hex fingerprint
/// in the bracket, e.g. `[fingerprint/84'/0'/0']`). Since the master fingerprint is unknown for
/// a pasted xpub — and unnecessary for watch-only operation — we omit the origin entirely.
///
/// `<0;1>/*` covers external (receive) and internal (change) chains with one descriptor.
///
/// Example (wpkh): `wpkh(xpub.../<0;1>/*)`.
pub fn descriptor_for(script_type: ScriptType, xpub: &str, network: Network) -> Result<String> {
    build_descriptor(script_type, xpub, network, None, KeyValidation::AnyDepth)
}

/// Like [`descriptor_for`], but for the **import path**: the key must be an account-level
/// xpub — depth 3, hardened account index, standard xpub/tpub encoding, right network — and
/// a key-origin `[fingerprint/path]` is embedded when the master fingerprint is known (e.g.
/// from a Trezor).
///
/// **Why the strictness (audit N1):** BDK happily hands out addresses below a key at any
/// depth, but wallet restores only ever scan `m/purpose'/coin'/account'/{0,1}/*` below the
/// seed. Funds migrated below a master- or purpose-level key are invisible to every restore:
/// the migration completes, the freshly restored seed shows ZERO balance, and once the vault
/// is secure-erased nothing records the nonstandard path. Rejecting non-account keys at
/// import closes that loss scenario at the door.
///
/// **Why the origin matters:** a signer (Trezor, or any PSBT signer) matches PSBT inputs to
/// its own keys via the BIP32 derivation path + master fingerprint. Without an origin, BDK
/// emits bare relative paths (`0/0`) that the device cannot recognize — the Trezor rejects
/// them with "Forbidden key path". With the origin `[fingerprint/84'/1'/0']`, BDK emits the
/// full path (`m/84'/1'/0'/0/0`) and the device can confirm the key is its own and sign.
///
/// `fingerprint` is the 4-byte MASTER fingerprint as 8 lowercase hex chars (e.g.
/// `"976d1a60"`) — the id of the key tree's root, NOT the fingerprint of the pasted key
/// itself or of its parent (both mix-ups are detected and refused). The derivation path is
/// the script type's standard path for `network` at **the key's own account index** (its
/// hardened depth-3 child number — decision #14 / D74): an account-1 key is stamped
/// `[fp/84'/0'/1']`, never a constant account 0. Use [`descriptor_for_account`] when the
/// caller already knows which account it asked for, so a key from a different account is
/// refused instead of silently stamped with its own.
pub fn descriptor_for_with_origin(
    script_type: ScriptType,
    xpub: &str,
    network: Network,
    fingerprint: Option<&str>,
) -> Result<String> {
    build_descriptor(script_type, xpub, network, fingerprint, KeyValidation::AccountLevel { requested: None })
}

/// [`descriptor_for_with_origin`] for a key the caller requested at a specific `account`
/// (a device fetch at `m/purpose'/coin'/account'`, or a paste labelled with its account):
/// the key's own account index must be exactly `account`, or the import is refused naming
/// both — the origin stamped for signers would otherwise mis-state the key's path, and the
/// device would refuse at signing time ("Forbidden key path") weeks after the import.
pub fn descriptor_for_account(
    script_type: ScriptType,
    xpub: &str,
    network: Network,
    fingerprint: Option<&str>,
    account: u32,
) -> Result<String> {
    build_descriptor(script_type, xpub, network, fingerprint, KeyValidation::AccountLevel { requested: Some(account) })
}

/// The hardened account index an **account-level** key sits at (`m/purpose'/coin'/N'` →
/// `N`), with the same import-grade validation as [`descriptor_for_with_origin`] (a
/// master-, purpose- or chain-level key is refused with the same guidance). This is what a
/// wallet row records as its `account` for a pasted key.
pub fn account_index(script_type: ScriptType, xpub: &str, network: Network) -> Result<u32> {
    let xpub = xpub.trim();
    if xpub.is_empty() {
        return Err(Error::Xpub("empty xpub".into()));
    }
    reject_unsupported_encodings(xpub)?;
    Ok(account_of(&parse_account_xpub(script_type, xpub, network)?))
}

/// The child index of a depth-3 key — its account number (`parse_account_xpub` has already
/// required it to be hardened).
fn account_of(key: &bdk_wallet::bitcoin::bip32::Xpub) -> u32 {
    use bdk_wallet::bitcoin::bip32::ChildNumber;
    match key.child_number {
        ChildNumber::Hardened { index } | ChildNumber::Normal { index } => index,
    }
}

/// How strictly [`build_descriptor`] vets a key before interpolating it (audit N1).
enum KeyValidation {
    /// Import-grade: an account-level key only (depth 3, hardened account index, right
    /// network). Anything else builds a wallet whose funds no seed restore will find.
    /// `requested`: the account the caller asked for, which the key must sit at.
    AccountLevel { requested: Option<u32> },
    /// Probe-grade: any parseable extended public key. Only for the read-only xpub
    /// explorer; never for a wallet that will receive migrated funds.
    AnyDepth,
}

/// Shared body of [`descriptor_for`] / [`descriptor_for_with_origin`].
fn build_descriptor(
    script_type: ScriptType,
    xpub: &str,
    network: Network,
    fingerprint: Option<&str>,
    validation: KeyValidation,
) -> Result<String> {
    let xpub = xpub.trim();
    if xpub.is_empty() {
        return Err(Error::Xpub("empty xpub".into()));
    }
    if script_type.is_multisig() {
        return Err(Error::Xpub(NOT_SINGLE_KEY.into()));
    }
    reject_unsupported_encodings(xpub)?;
    let parsed = match validation {
        KeyValidation::AccountLevel { requested } => {
            let key = parse_account_xpub(script_type, xpub, network)?;
            let account = account_of(&key);
            // The account the caller asked for and the account the key was derived at
            // must agree (decision #14): a mismatch stamps an origin that provably
            // mis-states the key's path, and the signing device refuses it — weeks after
            // the import, at the first signature. Checkable now, while the user looks at
            // the form, so it is refused now — with or without a fingerprint, because the
            // wallet row would record the wrong account either way.
            if let Some(want) = requested {
                if want != account {
                    return Err(Error::Xpub(format!(
                        "this key was derived at account index {account}' ({}), but account \
                         #{want} was requested ({}) — the key origin written for signers \
                         would mis-state its path and the signing device would refuse to \
                         sign ('Forbidden key path'). Import it as account #{account}, or \
                         export the account #{want} xpub for this seed",
                        script_type.derivation_path_for_account(network, account),
                        script_type.derivation_path_for_account(network, want),
                    )));
                }
            }
            Some(key)
        }
        KeyValidation::AnyDepth => None,
    };

    let key = format!("{xpub}/<0;1>/*");
    // An unparseable fingerprint must fail loudly: silently dropping the origin produces a
    // descriptor the signing device later rejects ("Forbidden key path"), weeks after import.
    let key_expr = match fingerprint {
        Some(fp) => {
            if fp.len() != 8 || !fp.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(Error::Descriptor(format!(
                    "invalid master fingerprint '{fp}': expected 8 hex characters"
                )));
            }
            // The origin path is the key's OWN account (decision #14): an account-1 key
            // is stamped `[fp/84'/1'/1']`. `parsed` is always Some on the import path;
            // the probe path (AnyDepth) never carries a fingerprint, so account 0 there
            // is unreachable in practice and only a formality.
            let account = parsed.as_ref().map(account_of).unwrap_or(0);
            if let Some(parsed) = &parsed {
                check_origin_consistency(fp, parsed)?;
            }
            let path = script_type.derivation_path_for_account(network, account); // e.g. m/84'/1'/1'
            let path_no_m = path.strip_prefix("m/").unwrap_or(&path);
            format!("[{fp}/{path_no_m}]{key}")
        }
        None => key, // no origin (watch-only without fingerprint)
    };
    let desc = match script_type {
        ScriptType::Pkh => format!("pkh({key_expr})"),
        ScriptType::ShWpkh => format!("sh(wpkh({key_expr}))"),
        ScriptType::Wpkh => format!("wpkh({key_expr})"),
        ScriptType::Tr => format!("tr({key_expr})"),
        ScriptType::Wsh => return Err(Error::Xpub(NOT_SINGLE_KEY.into())),
    };
    Ok(desc)
}

/// The answer every single-key builder gives for [`ScriptType::Wsh`]. Worded for both
/// roles: it is reached from a destination paste AND from a source device import that
/// names `wsh` (decision #16).
pub(crate) const NOT_SINGLE_KEY: &str =
    "a P2WSH multisig wallet is imported from its descriptor or cosigner set, not from one \
     xpub — and only as the destination (the source wallet is always single-signature)";

/// Refuse key encodings that can never go in a descriptor: private keys and SLIP-132.
///
/// Runs on BOTH the import and the explorer path, so a paste that can never work gets the
/// same plain-language answer everywhere. SLIP-132 keys (ypub/zpub/…) are the same key data
/// re-encoded with the intended script type in the version bytes; miniscript rejects them
/// regardless, but a bare parse error would push users toward web-based converters — which
/// leak the key's entire account history to a third party, and are exactly how nonstandard
/// keys end up pasted here (audit §7 note 5).
fn reject_unsupported_encodings(xpub: &str) -> Result<()> {
    // Private-key markers first: the message must say "watch-only", not "cannot parse".
    for marker in ["xprv", "tprv", "yprv", "zprv", "uprv", "vprv"] {
        if xpub.starts_with(marker) {
            return Err(Error::Xpub(format!(
                "'{marker}…' is a PRIVATE extended key — this tool is watch-only and must \
                 never see one. Paste the account-level extended PUBLIC key (xpub/tpub) \
                 instead"
            )));
        }
    }
    // SLIP-132 single-sig prefixes: (prefix, what it encodes, the standard form of the key).
    let slip132 = [
        ("ypub", "Nested SegWit (BIP49) account key (mainnet)", "xpub"),
        ("zpub", "Native SegWit (BIP84) account key (mainnet)", "xpub"),
        ("upub", "Nested SegWit (BIP49) account key (test networks)", "tpub"),
        ("vpub", "Native SegWit (BIP84) account key (test networks)", "tpub"),
    ];
    for (prefix, encodes, std_prefix) in slip132 {
        if xpub.starts_with(prefix) {
            return Err(Error::Xpub(format!(
                "'{prefix}…' is the SLIP-132 encoding of a {encodes}. This tool takes the \
                 standard '{std_prefix}…' encoding of the SAME key: look for an option in \
                 your wallet software to show or export the account key as \
                 '{std_prefix}', or use the Trezor import, which reads it straight from \
                 the device. Avoid web-based key converters — an extended public key \
                 reveals the account's entire transaction history to whoever sees it"
            )));
        }
    }
    // SLIP-132 multisig prefixes (P2WSH / P2SH-P2WSH): never a single-sig wallet key. A
    // P2WSH cosigner key (Zpub/Vpub) IS accepted — by the multisig import, which converts
    // it (`crate::multisig::slip132_to_bip32`), never here.
    for prefix in ["Ypub", "Zpub", "Upub", "Vpub"] {
        if xpub.starts_with(prefix) {
            return Err(Error::Xpub(format!(
                "'{prefix}…' is a SLIP-132 MULTISIG key encoding — a single-signature wallet \
                 never has one. To migrate INTO a multisig wallet, import it as the \
                 destination with the multisig import (paste its descriptor, or enter the \
                 cosigners)"
            )));
        }
    }
    Ok(())
}

/// Parse a pasted extended public key and require it to be **account-level**: depth 3 with a
/// hardened account index, on the right network. This is the import gate (audit N1) — see
/// [`descriptor_for_with_origin`] for why anything else is a loss-of-access scenario. Every
/// rejection says what the pasted key IS and which key to go get, because a bare "invalid
/// xpub" pushes users toward web converters and guesswork.
fn parse_account_xpub(
    script_type: ScriptType,
    xpub: &str,
    network: Network,
) -> Result<bdk_wallet::bitcoin::bip32::Xpub> {
    use bdk_wallet::bitcoin::bip32::Xpub;
    use bdk_wallet::bitcoin::NetworkKind;
    use std::str::FromStr;

    let key = Xpub::from_str(xpub).map_err(|e| {
        Error::Xpub(format!(
            "not a valid extended public key ({e}) — paste the account-level xpub \
             (mainnet) or tpub (test networks) exactly as your wallet software shows it"
        ))
    })?;

    let want: NetworkKind = network.into();
    if key.network != want {
        let (expected, found) = if want == NetworkKind::Main {
            (
                "a mainnet key (xpub…)".to_string(),
                "a test-network key (tpub…) — this vault is for mainnet: use a vault \
                 created for the key's network, or export the mainnet account xpub"
                    .to_string(),
            )
        } else {
            (
                format!("a test-network key (tpub…) for {network:?}"),
                "a mainnet key (xpub…) — this vault is for a test network: use a \
                 mainnet vault, or export the test-network account tpub"
                    .to_string(),
            )
        };
        return Err(Error::NetworkMismatch { expected, found });
    }

    // The account gate. `fix` tells the user exactly which key to go get instead.
    let account_path = script_type.derivation_path(network); // e.g. m/84'/0'/0'
    let fix = format!(
        "Export the ACCOUNT-level xpub — the key your wallet shows for one account, at \
         {account_path} for {} — or use the Trezor import, which reads the correct key \
         straight from the device",
        script_type.human_name(),
    );
    match (key.depth, key.child_number.is_hardened()) {
        (3, true) => Ok(key),
        (0, _) => Err(Error::Xpub(format!(
            "this is a MASTER key (depth 0), not an account key. A wallet built from it \
             receives funds at derivation paths that no standard restore of the seed \
             (BIP44/49/84/86 discovery) ever scans — restoring the seed elsewhere would \
             show an EMPTY balance. {fix}"
        ))),
        (depth @ 1..=2, _) => Err(Error::Xpub(format!(
            "this key sits at depth {depth} of the BIP32 tree (a purpose- or coin-level \
             key), not at the account level (depth 3). Funds below it would sit where no \
             standard restore of the seed looks. {fix}"
        ))),
        (3, false) => Err(Error::Xpub(format!(
            "this key is at account depth (3) but was derived at UNhardened index {} — \
             account keys use a hardened index ({account_path} ends in 0'), and a \
             standard restore of the seed would never scan below this key. {fix}",
            key.child_number,
        ))),
        (depth, _) => Err(Error::Xpub(format!(
            "this key sits at depth {depth} of the BIP32 tree, below the account level \
             (depth 3) — it looks like a chain- or address-level key. Funds below it \
             would sit where no standard restore of the seed looks. {fix}"
        ))),
    }
}

/// Refuse a key-origin that is provably inconsistent with the pasted account key. The origin
/// we stamp is `[master_fp/<purpose>'/<coin>'/<account>']`; the signing device trusts it to
/// locate its own key, and a wrong value surfaces weeks later as Trezor "Forbidden key path"
/// on the first signature. Everything checked here is checkable at import time, while the
/// user is still looking at the form. (The account index itself is checked against the
/// caller's request in [`build_descriptor`] — it is stamped from the key, so it can never
/// disagree with the key.)
fn check_origin_consistency(fp: &str, key: &bdk_wallet::bitcoin::bip32::Xpub) -> Result<()> {
    // A depth-3 key's own fingerprint and its parent's are NOT the master fingerprint (each
    // hashes a different key), yet both are values wallet UIs put in front of users.
    let fp_lc = fp.to_ascii_lowercase();
    if fp_lc == key.fingerprint().to_string() {
        return Err(Error::Descriptor(format!(
            "fingerprint {fp} is the fingerprint of the pasted xpub itself, not of the \
             seed. Enter the MASTER fingerprint — the 8-hex id wallet software shows for \
             the root of the key tree, usually labelled 'master fingerprint' — or leave \
             the field empty"
        )));
    }
    if fp_lc == key.parent_fingerprint.to_string() {
        return Err(Error::Descriptor(format!(
            "fingerprint {fp} is the fingerprint of the pasted xpub's PARENT node, not of \
             the seed. Enter the MASTER fingerprint — the 8-hex id wallet software shows \
             for the root of the key tree, usually labelled 'master fingerprint' — or \
             leave the field empty"
        )));
    }
    Ok(())
}

/// Derive `count` addresses below an extended public key, starting at child index `start`,
/// along the **unhardened** `sub_path` (e.g. `[0]` = the receive chain, `[1]` = change).
///
/// Built for the xpub-explorer tool: the descriptor `<wrapper>(xpub/<sub_path>/*)` is
/// constructed in memory and evaluated per index — nothing is persisted, and the address
/// computation is miniscript's own (identical to what a BDK wallet on the same descriptor
/// would produce). An empty `sub_path` derives `xpub/i` directly (a chain-level key).
///
/// Only unhardened steps are possible here by construction (`u32` indices are rendered as
/// plain numbers): an xpub cannot derive hardened children. Callers validate/refuse hardened
/// input before mapping to indices. Network validation is NOT done here — validate the xpub
/// against the active network first (e.g. via [`crate::WatchWallet::from_descriptor`]),
/// because miniscript will happily render any-network addresses from any key.
pub fn derive_addresses(
    script_type: ScriptType,
    xpub: &str,
    network: Network,
    sub_path: &[u32],
    start: u32,
    count: u32,
) -> Result<Vec<String>> {
    use bdk_wallet::miniscript::{Descriptor, DescriptorPublicKey};
    use std::str::FromStr;

    let xpub = xpub.trim();
    if xpub.is_empty() {
        return Err(Error::Xpub("empty xpub".into()));
    }
    let mut key = String::from(xpub);
    for step in sub_path {
        key.push_str(&format!("/{step}"));
    }
    key.push_str("/*");
    let desc_str = match script_type {
        ScriptType::Pkh => format!("pkh({key})"),
        ScriptType::ShWpkh => format!("sh(wpkh({key}))"),
        ScriptType::Wpkh => format!("wpkh({key})"),
        ScriptType::Tr => format!("tr({key})"),
        ScriptType::Wsh => return Err(Error::Xpub(NOT_SINGLE_KEY.into())),
    };
    let desc = Descriptor::<DescriptorPublicKey>::from_str(&desc_str)
        .map_err(|e| Error::Descriptor(format!("cannot derive from this key: {e}")))?;
    let end = start
        .checked_add(count)
        .ok_or_else(|| Error::Descriptor("derivation index overflow".into()))?;
    let mut out = Vec::with_capacity(count as usize);
    for i in start..end {
        let concrete = desc
            .at_derivation_index(i)
            .map_err(|e| Error::Descriptor(format!("derive index {i}: {e}")))?;
        let addr = concrete
            .address(network)
            .map_err(|e| Error::Descriptor(format!("address at index {i}: {e}")))?;
        out.push(addr.to_string());
    }
    Ok(out)
}

/// A full set of descriptors (one per script type) for a wallet, as fetched from a Trezor.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DescriptorSet {
    /// One descriptor per script type.
    pub entries: Vec<DescriptorEntry>,
}

/// A single (script_type, descriptor) pair.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DescriptorEntry {
    /// Which script type this descriptor is for.
    pub script_type: ScriptType,
    /// The watch-only output descriptor.
    pub descriptor: String,
}

impl DescriptorSet {
    /// Build a descriptor set for every supported script type from a single **account-level**
    /// xpub (validated as such — see [`descriptor_for_with_origin`], audit N1).
    ///
    /// Note: a real Trezor has a *different* xpub per script type (different derivation path).
    /// This helper is for the pasted-xpub path and tests; the Trezor fetch (M6) provides the
    /// per-path xpub and calls [`descriptor_for_with_origin`] per type.
    pub fn from_single_xpub(xpub: &str, network: Network) -> Result<Self> {
        let entries = ScriptType::ALL
            .iter()
            .map(|&st| {
                Ok(DescriptorEntry {
                    script_type: st,
                    descriptor: descriptor_for_with_origin(st, xpub, network, None)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { entries })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ACCOUNT-level test key (depth 3, hardened): m/84'/0'/0' below the BIP32 test-vector-1
    // seed (000102030405060708090a0b0c0d0e0f). Public test material, never real funds.
    // `constants_match_their_derivations` below re-derives every constant here from that
    // seed, so none of them can drift from their documented paths.
    const XPUB: &str = "xpub6C1HVMz946r433QEjZGpYYWYcspxXXBPys5PBGkmQboRXE6RLfFiStEkKbWKCZaPgDrzZh9nUEunxuiuy6MNdw23du2Ek7GoKYMJVH8eK5E";
    // Fingerprints around XPUB: the seed's master fingerprint (the only correct value for a
    // key-origin), XPUB's own, and its parent's (the m/84'/0' node).
    const MASTER_FP: &str = "3442193e";
    const OWN_FP: &str = "e889b6af";
    const PARENT_FP: &str = "302007eb";
    // The BIP32 test-vector-1 MASTER xpub (depth 0) — the key imports must refuse. It was
    // this module's test constant once, which is how depth-0 acceptance became systemic
    // (audit N1).
    const MASTER_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    // m/84' below the same seed — a purpose-level key (depth 1).
    const PURPOSE_XPUB: &str = "xpub68Gmy5Edvgif87MQL48rymUgBUe6bQvFcDiQeYwmoW5R4aCSLwG57bP5inQifckdPWJxcm35i3qWqropewLPL7vsbxss7S9eSybTci7a3Uo";
    // m/84/0/0 (all UNhardened, public derivation below the master) — depth 3 but not an
    // account key.
    const UNHARDENED_D3_XPUB: &str = "xpub6DK2vPf9kkBE5PCPzt8R47i4X1k7tFQZx5nh4E35FcEghGfV8VpZpWCeLW2udDdBvzU7PtqmChNfKMYgRtBmcnZAGGNmuStsii3KtqDkCFL";
    // m/84'/0'/1' below the same seed — a real account key, but account #1.
    const ACCOUNT1_XPUB: &str = "xpub6C1HVMz946r45SLqXksZWuaVdbpznU1s5peogGPTXqkHcXChkh7TN9vC2mgcSFkdA5YpX94xfAPWZTPoDJhGbUdVwF13RfkY9ioGHSLEuUE";
    // m/84'/1'/0' below the SAME seed material with testnet version bytes — the test-network
    // twin of XPUB (same master fingerprint).
    const TPUB: &str = "tpubDDNRbZGvdA33cgpY5uy2mmphT7sK4uciRjcQScSd64S5KRyZDxHcPuzs24or84Hywugb2JbEEt2jWH8fduiN9cmZzkSj8sSSx6txXkhXyZs";

    /// Every constant above really is what its comment says: re-derive each from the BIP32
    /// test-vector-1 seed. The master xpub is asserted against the PUBLISHED BIP32 vector,
    /// anchoring the whole lineage — the vectors are derived, never invented.
    #[test]
    fn constants_match_their_derivations() {
        use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
        use bdk_wallet::bitcoin::secp256k1::Secp256k1;
        use bdk_wallet::bitcoin::NetworkKind;
        use std::str::FromStr;

        let secp = Secp256k1::new();
        let seed: Vec<u8> = (0u8..16).collect(); // 000102…0f
        let master = Xpriv::new_master(NetworkKind::Main, &seed).unwrap();
        let master_pub = Xpub::from_priv(&secp, &master);
        assert_eq!(master_pub.to_string(), MASTER_XPUB, "BIP32 test vector 1 anchor");
        assert_eq!(master_pub.fingerprint().to_string(), MASTER_FP);

        let derive = |path: &str| {
            let p = DerivationPath::from_str(path).unwrap();
            Xpub::from_priv(&secp, &master.derive_priv(&secp, &p).unwrap())
        };
        let account = derive("84'/0'/0'");
        assert_eq!(account.to_string(), XPUB);
        assert_eq!(account.fingerprint().to_string(), OWN_FP);
        assert_eq!(account.parent_fingerprint.to_string(), PARENT_FP);
        assert_eq!(derive("84'").to_string(), PURPOSE_XPUB);
        assert_eq!(derive("84'/0'/1'").to_string(), ACCOUNT1_XPUB);
        // Unhardened public derivation below the master xpub.
        let unh = master_pub
            .derive_pub(&secp, &DerivationPath::from_str("84/0/0").unwrap())
            .unwrap();
        assert_eq!(unh.to_string(), UNHARDENED_D3_XPUB);
        // Test-network twin: same seed, testnet version bytes.
        let tmaster = Xpriv::new_master(NetworkKind::Test, &seed).unwrap();
        let tacct = tmaster
            .derive_priv(&secp, &DerivationPath::from_str("84'/1'/0'").unwrap())
            .unwrap();
        assert_eq!(Xpub::from_priv(&secp, &tacct).to_string(), TPUB);
    }

    /// Re-encode an extended key with different version bytes (to fabricate SLIP-132
    /// forms of the test key in-test, instead of hardcoding unverifiable strings).
    fn reencode(key: &str, version: [u8; 4]) -> String {
        use bdk_wallet::bitcoin::base58;
        let mut data = base58::decode_check(key).unwrap();
        assert_eq!(data.len(), 78);
        data[0..4].copy_from_slice(&version);
        base58::encode_check(&data)
    }

    #[test]
    fn builds_wpkh_descriptor_with_multipath() {
        let d = descriptor_for(ScriptType::Wpkh, XPUB, Network::Bitcoin).unwrap();
        assert!(d.starts_with("wpkh(xpub"), "{d}");
        assert!(d.ends_with("/<0;1>/*)"), "{d}");
        assert!(d.contains(XPUB), "{d}");
        // No bare-fingerprint-less origin bracket (invalid per miniscript).
        assert!(!d.contains('['), "{d}");
    }

    #[test]
    fn origin_descriptor_embeds_fingerprint_and_path() {
        let d = descriptor_for_with_origin(ScriptType::Wpkh, XPUB, Network::Bitcoin, Some(MASTER_FP)).unwrap();
        assert!(d.starts_with("wpkh([3442193e/84'/0'/0']xpub"), "{d}");
        assert!(d.ends_with("/<0;1>/*)"), "{d}");
        // Invalid fingerprint is an error, never a silent origin-less descriptor.
        let bad = descriptor_for_with_origin(ScriptType::Wpkh, XPUB, Network::Bitcoin, Some("xyz")).unwrap_err();
        assert!(bad.to_string().contains("invalid master fingerprint"), "{bad}");
        // Regtest uses coin type 1 (and a test-network key).
        let reg = descriptor_for_with_origin(ScriptType::Wpkh, TPUB, Network::Regtest, Some(MASTER_FP)).unwrap();
        assert!(reg.contains("[3442193e/84'/1'/0']"), "{reg}");
    }

    #[test]
    fn derivation_path_reflects_network_and_purpose() {
        assert_eq!(
            ScriptType::Wpkh.derivation_path(Network::Bitcoin),
            "m/84'/0'/0'"
        );
        assert_eq!(
            ScriptType::Wpkh.derivation_path(Network::Regtest),
            "m/84'/1'/0'"
        );
        assert_eq!(ScriptType::Tr.derivation_path(Network::Bitcoin), "m/86'/0'/0'");
    }

    #[test]
    fn correct_wrapper_per_script_type() {
        assert!(descriptor_for(ScriptType::Pkh, XPUB, Network::Bitcoin)
            .unwrap()
            .starts_with("pkh("));
        assert!(descriptor_for(ScriptType::ShWpkh, XPUB, Network::Bitcoin)
            .unwrap()
            .starts_with("sh(wpkh("));
        assert!(descriptor_for(ScriptType::Tr, XPUB, Network::Bitcoin)
            .unwrap()
            .starts_with("tr("));
    }

    #[test]
    fn rejects_empty_xpub() {
        assert!(descriptor_for(ScriptType::Wpkh, "  ", Network::Bitcoin).is_err());
    }

    #[test]
    fn descriptor_set_covers_all_script_types() {
        let set = DescriptorSet::from_single_xpub(XPUB, Network::Bitcoin).unwrap();
        assert_eq!(set.entries.len(), 4);
        assert!(!ScriptType::ALL.contains(&ScriptType::Wsh), "ALL is the single-sig set");
    }

    /// The multisig type has BIP48's four-level path and every single-key builder refuses
    /// it with the same answer (decision #16).
    #[test]
    fn wsh_is_bip48_and_never_built_from_one_key() {
        assert_eq!(ScriptType::Wsh.purpose(), 48);
        assert!(ScriptType::Wsh.is_multisig());
        assert_eq!(ScriptType::Wsh.derivation_path(Network::Bitcoin), "m/48'/0'/0'/2'");
        assert_eq!(ScriptType::Wsh.derivation_path_for_account(Network::Signet, 3), "m/48'/1'/3'/2'");
        assert_eq!(ScriptType::Wsh.db_str(), "wsh");
        assert_eq!(ScriptType::Wpkh.derivation_path_for_account(Network::Bitcoin, 1), "m/84'/0'/1'");
        for err in [
            descriptor_for(ScriptType::Wsh, XPUB, Network::Bitcoin).unwrap_err(),
            descriptor_for_with_origin(ScriptType::Wsh, XPUB, Network::Bitcoin, Some(MASTER_FP)).unwrap_err(),
            descriptor_for_account(ScriptType::Wsh, XPUB, Network::Bitcoin, None, 0).unwrap_err(),
            derive_addresses(ScriptType::Wsh, XPUB, Network::Bitcoin, &[0], 0, 1).unwrap_err(),
        ] {
            let e = err.to_string();
            assert!(e.contains("descriptor or cosigner set"), "{e}");
        }
    }

    /// derive_addresses on the receive branch must produce exactly what a BDK wallet built
    /// from the standard multipath descriptor reveals — same math, same addresses.
    #[test]
    fn derive_addresses_matches_bdk_wallet_receive_chain() {
        let d = descriptor_for(ScriptType::Wpkh, XPUB, Network::Bitcoin).unwrap();
        let mut w = crate::WatchWallet::from_descriptor(&d, Network::Bitcoin).unwrap();
        let revealed: Vec<String> = (0..3).map(|_| w.reveal_next_address().unwrap()).collect();
        let derived = derive_addresses(ScriptType::Wpkh, XPUB, Network::Bitcoin, &[0], 0, 3).unwrap();
        assert_eq!(derived, revealed);
    }

    #[test]
    fn derive_addresses_supports_custom_subpaths_and_start() {
        // Change branch differs from receive branch.
        let recv = derive_addresses(ScriptType::Wpkh, XPUB, Network::Bitcoin, &[0], 0, 2).unwrap();
        let change = derive_addresses(ScriptType::Wpkh, XPUB, Network::Bitcoin, &[1], 0, 2).unwrap();
        assert_ne!(recv[0], change[0]);
        // `start` offsets into the same branch: [0..4][2..] == derive(start=2).
        let four = derive_addresses(ScriptType::Wpkh, XPUB, Network::Bitcoin, &[0], 0, 4).unwrap();
        let tail = derive_addresses(ScriptType::Wpkh, XPUB, Network::Bitcoin, &[0], 2, 2).unwrap();
        assert_eq!(&four[2..], &tail[..]);
        // Deep custom sub-path and the empty (chain-level) sub-path both derive.
        assert_eq!(derive_addresses(ScriptType::Wpkh, XPUB, Network::Bitcoin, &[0, 5], 0, 1).unwrap().len(), 1);
        assert_eq!(derive_addresses(ScriptType::Wpkh, XPUB, Network::Bitcoin, &[], 0, 1).unwrap().len(), 1);
        // Script type shapes the address.
        assert!(derive_addresses(ScriptType::Tr, XPUB, Network::Bitcoin, &[0], 0, 1).unwrap()[0].starts_with("bc1p"));
        assert!(derive_addresses(ScriptType::Pkh, XPUB, Network::Bitcoin, &[0], 0, 1).unwrap()[0].starts_with('1'));
    }

    #[test]
    fn derive_addresses_rejects_garbage_keys() {
        assert!(derive_addresses(ScriptType::Wpkh, "", Network::Bitcoin, &[0], 0, 1).is_err());
        assert!(derive_addresses(ScriptType::Wpkh, "notakey", Network::Bitcoin, &[0], 0, 1).is_err());
    }

    // ---------- account-level import gate (audit N1) ----------

    /// A master (depth-0) xpub must be refused by the import path, with a message that says
    /// what the key is and which key to export instead — this exact acceptance was the N1
    /// total-loss scenario (funds at `master/0/*`, invisible to every seed restore).
    #[test]
    fn import_rejects_master_key_with_guidance() {
        let err = descriptor_for_with_origin(ScriptType::Wpkh, MASTER_XPUB, Network::Bitcoin, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("MASTER key (depth 0)"), "{err}");
        assert!(err.contains("m/84'/0'/0'"), "names the key to go get: {err}");
        assert!(err.contains("EMPTY balance"), "explains the consequence: {err}");
        // The all-script-types helper is an import surface too.
        assert!(DescriptorSet::from_single_xpub(MASTER_XPUB, Network::Bitcoin).is_err());
    }

    /// Purpose-level (depth 1), unhardened-depth-3 and deeper-than-account keys are all
    /// refused: none of them sit where BIP44/49/84/86 discovery scans.
    #[test]
    fn import_rejects_non_account_depths() {
        let err = descriptor_for_with_origin(ScriptType::Wpkh, PURPOSE_XPUB, Network::Bitcoin, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("depth 1"), "{err}");
        assert!(err.contains("account level (depth 3)"), "{err}");

        let err = descriptor_for_with_origin(ScriptType::Wpkh, UNHARDENED_D3_XPUB, Network::Bitcoin, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("UNhardened"), "{err}");

        // One step below the unhardened depth-3 key: depth 4, "deeper than account".
        {
            use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpub};
            use bdk_wallet::bitcoin::secp256k1::Secp256k1;
            use std::str::FromStr;
            let secp = Secp256k1::new();
            let d4 = Xpub::from_str(UNHARDENED_D3_XPUB)
                .unwrap()
                .derive_pub(&secp, &DerivationPath::from_str("0").unwrap())
                .unwrap();
            let err = descriptor_for_with_origin(
                ScriptType::Wpkh,
                &d4.to_string(),
                Network::Bitcoin,
                None,
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("depth 4"), "{err}");
            assert!(err.contains("chain- or address-level"), "{err}");
        }
    }

    /// Wrong-network keys are refused at parse with a message naming both sides — before
    /// BDK's later network check, and with better wording than it.
    #[test]
    fn import_rejects_wrong_network_key() {
        let err = descriptor_for_with_origin(ScriptType::Wpkh, TPUB, Network::Bitcoin, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("network mismatch"), "{err}");
        assert!(err.contains("test-network key"), "{err}");
        let err = descriptor_for_with_origin(ScriptType::Wpkh, XPUB, Network::Regtest, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("network mismatch"), "{err}");
        assert!(err.contains("mainnet key"), "{err}");
    }

    /// SLIP-132 encodings are refused with the specific story: what the prefix encodes,
    /// that the standard encoding of the SAME key is wanted, and a warning away from web
    /// converters (audit §7 note 5). Applies to the probe path too — the encoding can
    /// never appear in a descriptor.
    #[test]
    fn slip132_encodings_are_refused_with_guidance() {
        let zpub = reencode(XPUB, [0x04, 0xb2, 0x47, 0x46]);
        assert!(zpub.starts_with("zpub"), "{zpub}");
        for build in [descriptor_for, |st, x: &str, n| {
            descriptor_for_with_origin(st, x, n, None)
        }] {
            let err = build(ScriptType::Wpkh, &zpub, Network::Bitcoin).unwrap_err().to_string();
            assert!(err.contains("SLIP-132"), "{err}");
            assert!(err.contains("Native SegWit (BIP84)"), "{err}");
            assert!(err.contains("'xpub…'"), "points at the standard encoding: {err}");
            assert!(err.contains("converter"), "warns off web converters: {err}");
        }
        let ypub = reencode(XPUB, [0x04, 0x9d, 0x7c, 0xb2]);
        assert!(ypub.starts_with("ypub"), "{ypub}");
        let err = descriptor_for_with_origin(ScriptType::ShWpkh, &ypub, Network::Bitcoin, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Nested SegWit (BIP49)"), "{err}");
        // Testnet twin: vpub.
        let vpub = reencode(TPUB, [0x04, 0x5f, 0x1c, 0xf6]);
        assert!(vpub.starts_with("vpub"), "{vpub}");
        assert!(descriptor_for_with_origin(ScriptType::Wpkh, &vpub, Network::Regtest, None).is_err());
        // Multisig SLIP-132 (capitalized prefixes) get the single-sig-only answer.
        let cap_zpub = reencode(XPUB, [0x02, 0xaa, 0x7e, 0xd3]);
        assert!(cap_zpub.starts_with("Zpub"), "{cap_zpub}");
        let err = descriptor_for(ScriptType::Wpkh, &cap_zpub, Network::Bitcoin)
            .unwrap_err()
            .to_string();
        assert!(err.contains("MULTISIG"), "{err}");
    }

    /// A pasted PRIVATE key gets the watch-only answer, not a parse error — on both paths.
    #[test]
    fn private_keys_are_refused_as_watch_only_violation() {
        // BIP32 test-vector xprv (public test material, never real funds).
        let xprv = "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu";
        for build in [descriptor_for, |st, x: &str, n| {
            descriptor_for_with_origin(st, x, n, None)
        }] {
            let err = build(ScriptType::Wpkh, xprv, Network::Bitcoin).unwrap_err().to_string();
            assert!(err.contains("PRIVATE extended key"), "{err}");
            assert!(err.contains("watch-only"), "{err}");
        }
    }

    /// The two fingerprints a wallet UI shows near the xpub — the key's own and its
    /// parent's — are provably NOT the master fingerprint for a depth-3 key. Stamping
    /// either into the origin fails at signing time ("Forbidden key path"), so refuse at
    /// import, case-insensitively. The true master fingerprint passes.
    #[test]
    fn origin_rejects_own_and_parent_fingerprints() {
        for wrong in [OWN_FP, "E889B6AF", PARENT_FP] {
            let err = descriptor_for_with_origin(ScriptType::Wpkh, XPUB, Network::Bitcoin, Some(wrong))
                .unwrap_err()
                .to_string();
            assert!(err.contains("MASTER fingerprint"), "fp {wrong}: {err}");
        }
        assert!(descriptor_for_with_origin(ScriptType::Wpkh, XPUB, Network::Bitcoin, Some(MASTER_FP)).is_ok());
    }

    /// Decision #14 / D74: the origin is stamped from the key's OWN account index — an
    /// account-1 key gets `[fp/84'/0'/1']` (it used to be refused outright as "account #0
    /// only"); without a fingerprint it stays watch-only exactly as before; and the row's
    /// account is read from the key.
    #[test]
    fn origin_is_stamped_with_the_keys_own_account_index() {
        assert_eq!(
            descriptor_for_with_origin(ScriptType::Wpkh, ACCOUNT1_XPUB, Network::Bitcoin, None).unwrap(),
            format!("wpkh({ACCOUNT1_XPUB}/<0;1>/*)"),
            "account #1 without an origin is watchable, no origin bracket"
        );
        let d = descriptor_for_with_origin(ScriptType::Wpkh, ACCOUNT1_XPUB, Network::Bitcoin, Some(MASTER_FP)).unwrap();
        assert_eq!(d, format!("wpkh([{MASTER_FP}/84'/0'/1']{ACCOUNT1_XPUB}/<0;1>/*)"));
        let d0 = descriptor_for_with_origin(ScriptType::Wpkh, XPUB, Network::Bitcoin, Some(MASTER_FP)).unwrap();
        assert!(d0.contains("/84'/0'/0']"), "{d0}");
        assert_eq!(account_index(ScriptType::Wpkh, ACCOUNT1_XPUB, Network::Bitcoin).unwrap(), 1);
        assert_eq!(account_index(ScriptType::Wpkh, XPUB, Network::Bitcoin).unwrap(), 0);
        assert!(account_index(ScriptType::Wpkh, MASTER_XPUB, Network::Bitcoin).is_err(), "the account gate still applies");
        // The requested account matches the key: same descriptor as the key-derived one.
        assert_eq!(
            descriptor_for_account(ScriptType::Wpkh, ACCOUNT1_XPUB, Network::Bitcoin, Some(MASTER_FP), 1).unwrap(),
            d
        );
    }

    /// Decision #14: a key from a different account than the one requested is refused
    /// naming both accounts — with or without a fingerprint — and the old "this tool
    /// migrates account #0 only" refusal is gone.
    #[test]
    fn requested_account_must_match_the_keys_account() {
        use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
        use bdk_wallet::bitcoin::secp256k1::Secp256k1;
        use bdk_wallet::bitcoin::NetworkKind;
        use std::str::FromStr;
        let secp = Secp256k1::new();
        let seed: Vec<u8> = (0u8..16).collect();
        let master = Xpriv::new_master(NetworkKind::Main, &seed).unwrap();
        let account2 = Xpub::from_priv(
            &secp,
            &master.derive_priv(&secp, &DerivationPath::from_str("84'/0'/2'").unwrap()).unwrap(),
        )
        .to_string();
        for fp in [Some(MASTER_FP), None] {
            let err = descriptor_for_account(ScriptType::Wpkh, &account2, Network::Bitcoin, fp, 1)
                .unwrap_err()
                .to_string();
            assert!(err.contains("account index 2'"), "fp {fp:?}: {err}");
            assert!(err.contains("account #1 was requested"), "fp {fp:?}: {err}");
            assert!(err.contains("m/84'/0'/2'") && err.contains("m/84'/0'/1'"), "names both paths: {err}");
            assert!(!err.contains("account #0 only"), "the account-0 contract is gone: {err}");
        }
        let d = descriptor_for_account(ScriptType::Wpkh, &account2, Network::Bitcoin, Some(MASTER_FP), 2).unwrap();
        assert!(d.contains("/84'/0'/2']"), "{d}");
        assert_eq!(account_index(ScriptType::Wpkh, &account2, Network::Bitcoin).unwrap(), 2);
    }

    /// The probe path ([`descriptor_for`]) stays deliberately lenient: the read-only xpub
    /// explorer exists to scan nonstandard keys (that is how funds lost to N1-style
    /// mistakes are FOUND). routes.rs relies on this — do not add the account gate here.
    #[test]
    fn probe_path_still_accepts_nonstandard_depths() {
        for key in [MASTER_XPUB, PURPOSE_XPUB, UNHARDENED_D3_XPUB] {
            let d = descriptor_for(ScriptType::Wpkh, key, Network::Bitcoin).unwrap();
            // And the descriptor is genuinely usable: a watch wallet builds from it.
            crate::WatchWallet::from_descriptor(&d, Network::Bitcoin).unwrap();
        }
    }
}
