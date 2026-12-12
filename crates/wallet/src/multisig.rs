//! A P2WSH multisig policy: `wsh(sortedmulti(k, cosigner₁, …, cosignerₙ))` at BIP48
//! (`m/48'/coin'/account'/2'`). Two roles share the type:
//!
//! - **Destination** (decision #16): imported from a pasted output descriptor or from a
//!   cosigner set entered by hand. This is about **receiving** correctly: the policy the
//!   coordinator software (Sparrow, Specter, Nunchuk, …) shows must be exactly the policy
//!   the tool pays.
//! - **Source** (decision #20 / D118): imported from the descriptor the coordinator
//!   exports, every cosigner with its `[fingerprint/path]` origin because the signers need
//!   it. The tool still signs nothing — the multisig is signed in the coordinator and the
//!   signatures are combined here ([`crate::merge_signed_psbt`]) — so the source role adds
//!   only the change chain ([`MultisigPolicy::derive_change_addresses`]) and stricter
//!   import rules: native P2WSH `sortedmulti` only, for now, every other multisig form
//!   refused by name.
//!
//! Every parse path ends in one canonical descriptor (cosigners sorted by key, origins
//! kept, checksum appended), which is what the wallet row stores and what the address
//! derivation, the identity check and the Trezor display all start from.
//!
//! Why BIP48 is required, not merely preferred: the audit-N1 argument for single-sig
//! (funds below a nonstandard key are invisible to a standard restore) applies with more
//! force to multisig — a restore needs every cosigner's key *and* their paths, and every
//! major coordinator writes BIP48 into its backup. A cosigner at another depth is refused
//! at the door with the path to go export.

use std::str::FromStr;

use bdk_wallet::bitcoin::base58;
use bdk_wallet::bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bdk_wallet::bitcoin::secp256k1::{PublicKey, Secp256k1};
use bdk_wallet::bitcoin::{Address, Network, NetworkKind};
use bdk_wallet::miniscript::descriptor::{DescriptorPublicKey, Wildcard, WshInner};
use bdk_wallet::miniscript::{Descriptor, ForEachKey};

use crate::error::{Error, Result};

/// Bounds a policy must sit in. 15 is the P2WSH `OP_CHECKMULTISIG` key limit.
pub const MAX_COSIGNERS: usize = 15;

/// One cosigner of a policy: the account-level BIP48 key, plus its origin when known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cosigner {
    /// The MASTER fingerprint of the cosigner's seed, when the descriptor or form named it.
    pub fingerprint: Option<Fingerprint>,
    /// The full derivation path of `xpub` below that master (`m/48'/coin'/account'/2'`),
    /// when named. Always 4 hardened levels when present (checked at parse).
    pub path: Option<DerivationPath>,
    /// The cosigner's account-level key (depth 4, child `2'`).
    pub xpub: Xpub,
}

impl Cosigner {
    /// The hardened account index this cosigner's key sits at, when its origin path names
    /// it (`m/48'/coin'/N'/2'` → `N`). Unknown without an origin: a depth-4 key's own
    /// child number is the script-type level (`2'`), not the account.
    pub fn account(&self) -> Option<u32> {
        let path = self.path.as_ref()?;
        match path.as_ref().get(2)? {
            ChildNumber::Hardened { index } | ChildNumber::Normal { index } => Some(*index),
        }
    }

    /// The origin path in the `m/48'/coin'/account'/2'` form wallet software shows
    /// (`DerivationPath`'s own `Display` omits the `m/`).
    pub fn path_string(&self) -> Option<String> {
        self.path.as_ref().map(|p| {
            let p = p.to_string();
            if p.starts_with("m/") { p } else { format!("m/{p}") }
        })
    }

    /// The key expression this cosigner contributes to the canonical descriptor:
    /// `[fp/48'/c'/a'/2']xpub/<0;1>/*`, or without the origin bracket when unknown.
    fn key_expr(&self) -> String {
        match (&self.fingerprint, &self.path) {
            (Some(fp), Some(path)) => {
                let p = path.to_string();
                let p = p.strip_prefix("m/").unwrap_or(&p);
                format!("[{fp}/{p}]{}/<0;1>/*", self.xpub)
            }
            _ => format!("{}/<0;1>/*", self.xpub),
        }
    }
}

/// A `k`-of-`n` sorted-multisig P2WSH policy, cosigners in canonical (key-sorted) order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigPolicy {
    /// Signatures required (`k`).
    pub threshold: usize,
    /// The cosigners, sorted by the string form of their xpub. Order is a canonical
    /// convention for storage and identity only — `sortedmulti` sorts the *derived*
    /// pubkeys per address, so the script does not depend on this order.
    pub cosigners: Vec<Cosigner>,
    /// The network every cosigner key is encoded for.
    pub network: Network,
}

/// What a SLIP-132 (or standard) extended-key prefix says the key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slip132Kind {
    /// `xpub` / `tpub` — the standard BIP32 encoding, no script-type claim.
    Standard,
    /// `Zpub` / `Vpub` — P2WSH multisig (what this policy takes).
    P2wshMultisig,
    /// `zpub` / `vpub` — single-sig P2WPKH intent; same key data, accepted.
    P2wpkh,
    /// `Ypub` / `Upub` — P2SH-P2WSH multisig; refused (P2WSH only).
    ShWshMultisig,
    /// `ypub` / `upub` — single-sig nested SegWit intent; refused.
    ShWpkh,
}

/// Re-encode a SLIP-132 extended public key as the standard `xpub`/`tpub` form of the same
/// key, reporting which encoding it was. Accepts `xpub`/`tpub` unchanged. Private keys of
/// any encoding are refused (watch-only), as are the nested-SegWit encodings (this tool
/// pays P2WSH only).
pub fn slip132_to_bip32(key: &str) -> Result<(String, Slip132Kind)> {
    const XPUB: [u8; 4] = [0x04, 0x88, 0xb2, 0x1e];
    const TPUB: [u8; 4] = [0x04, 0x35, 0x87, 0xcf];
    let key = key.trim();
    if key.is_empty() {
        return Err(Error::Xpub("empty cosigner key".into()));
    }
    // Char-based, never byte-indexed: a smart quote or zero-width space pasted in front of
    // a key is user text, and slicing into it would panic the request instead of a 400.
    let head: String = key.chars().take(4).collect();
    if key.chars().count() > 4 && key.chars().skip(1).take(3).collect::<String>() == "prv" {
        return Err(Error::Xpub(format!(
            "'{head}…' is a PRIVATE extended key — this tool is watch-only and must never see \
             one. Enter the cosigner's extended PUBLIC key (xpub/tpub or Zpub/Vpub)"
        )));
    }
    let mut data = base58::decode_check(key).map_err(|e| {
        Error::Xpub(format!("not a valid extended public key ({e}) — paste it exactly as the cosigner's wallet software shows it"))
    })?;
    if data.len() != 78 {
        return Err(Error::Xpub("not a valid extended public key (wrong length)".into()));
    }
    let version = [data[0], data[1], data[2], data[3]];
    let (std_version, kind) = match version {
        XPUB => (XPUB, Slip132Kind::Standard),
        TPUB => (TPUB, Slip132Kind::Standard),
        // SLIP-132 multisig P2WSH: Zpub (mainnet), Vpub (test networks).
        [0x02, 0xaa, 0x7e, 0xd3] => (XPUB, Slip132Kind::P2wshMultisig),
        [0x02, 0x57, 0x54, 0x83] => (TPUB, Slip132Kind::P2wshMultisig),
        // SLIP-132 single-sig P2WPKH: zpub / vpub — same key data, harmless here.
        [0x04, 0xb2, 0x47, 0x46] => (XPUB, Slip132Kind::P2wpkh),
        [0x04, 0x5f, 0x1c, 0xf6] => (TPUB, Slip132Kind::P2wpkh),
        // Nested SegWit encodings: the wallet that exported them is P2SH-wrapped.
        [0x02, 0x95, 0xb4, 0x3f] | [0x02, 0x42, 0x89, 0xef] => {
            return Err(Error::Xpub(format!(
                "'{}…' is the SLIP-132 encoding of a P2SH-P2WSH (nested SegWit) multisig \
                 key — this tool pays native P2WSH multisig only (BIP48 …/2'). Export the \
                 wallet as native SegWit, or choose a native SegWit multisig destination",
                head
            )))
        }
        [0x04, 0x9d, 0x7c, 0xb2] | [0x04, 0x4a, 0x52, 0x62] => {
            return Err(Error::Xpub(format!(
                "'{}…' is the SLIP-132 encoding of a nested SegWit (BIP49) single-sig key, \
                 not a multisig cosigner key. Enter the cosigner's BIP48 key (xpub/tpub, \
                 or Zpub/Vpub)",
                head
            )))
        }
        other => {
            return Err(Error::Xpub(format!(
                "unrecognised extended-key version bytes {:02x}{:02x}{:02x}{:02x} — expected \
                 xpub/tpub or the SLIP-132 Zpub/Vpub multisig form",
                other[0], other[1], other[2], other[3]
            )))
        }
    };
    data[0..4].copy_from_slice(&std_version);
    Ok((base58::encode_check(&data), kind))
}

/// One cosigner row as entered in the form: the key (xpub/tpub/Zpub/Vpub), and optionally
/// the master fingerprint (8 hex) and the derivation path (`m/48'/…/2'`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CosignerInput<'a> {
    /// The extended public key, any accepted encoding.
    pub key: &'a str,
    /// The MASTER fingerprint of the cosigner's seed, if known.
    pub fingerprint: Option<&'a str>,
    /// The key's derivation path below the master, if known.
    pub path: Option<&'a str>,
}

/// Which side of the migration a policy is imported for. It picks the refusal wording and,
/// for a source, adds the rules a signer needs (decision #20 / D118).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// The multisig the migration pays (decision #16).
    Destination,
    /// The multisig the migration spends from (decision #20).
    Source,
}

impl Role {
    /// The verb the refusals use: "this tool pays …" / "longship migrates from …".
    fn verb(self) -> &'static str {
        match self {
            Role::Destination => "this tool pays",
            Role::Source => "longship migrates from",
        }
    }
}

impl MultisigPolicy {
    /// Parse a pasted output descriptor. Accepts `wsh(sortedmulti(k, KEY, …))` with an
    /// optional `#checksum` (validated when present), keys with or without an
    /// `[fp/path]` origin, and the key suffix `/<0;1>/*` (canonical) or `/0/*` (a
    /// receive-chain-only export — normalised, but only when EVERY key uses it).
    pub fn parse_descriptor(descriptor: &str, network: Network) -> Result<Self> {
        Self::parse_as(descriptor, network, Role::Destination)
    }

    /// Parse the descriptor of a multisig being migrated FROM (decision #20 / D118), as
    /// Sparrow exports it (Wallet → Settings → Export → Output Descriptor). The same
    /// grammar as [`Self::parse_descriptor`] — `<0;1>/*` or a receive-only `/0/*`, whose
    /// change chain is then `/1/*`, the BIP48 rule — with two source rules on top:
    ///
    /// - every cosigner must carry its `[fingerprint/48'/coin'/account'/2']` origin: the
    ///   signers find their key by it, and a PSBT without it cannot be signed;
    /// - only native P2WSH `sortedmulti` is supported, for now (Leo, 2026-10-31: "clear
    ///   error handling for other descriptors"). Every other form is refused naming what
    ///   was pasted: nested `sh(wsh(…))`, legacy `sh(multi/sortedmulti(…))`, unsorted
    ///   `wsh(multi(…))`, Taproot multisig (`multi_a` / `sortedmulti_a`), a single-sig
    ///   descriptor (pointed to the single-sig import), private keys of any encoding.
    pub fn parse_source_descriptor(descriptor: &str, network: Network) -> Result<Self> {
        Self::parse_as(descriptor, network, Role::Source)
    }

    fn parse_as(descriptor: &str, network: Network, role: Role) -> Result<Self> {
        let s = descriptor.trim();
        if s.is_empty() {
            return Err(Error::Descriptor("empty descriptor".into()));
        }
        if role == Role::Source {
            // Before the family check: a private key is the first thing to say, whatever
            // else the pasted descriptor is.
            refuse_secret_keys(s)?;
        }
        pre_check_descriptor_text(s, role)?;
        // A checksum that does not match the text, checked here rather than by miniscript:
        // its error quotes the pasted checksum and the expected one, and that pasted value
        // is the exported wallet's own checksum — an id anyone holding the descriptor could
        // match in the diagnostic log (the refusal text is logged as `api.refused`).
        if let Some((body, given)) = s.split_once('#') {
            if let Ok(expected) = bdk_wallet::miniscript::descriptor::checksum::desc_checksum(body) {
                if expected != given {
                    return Err(Error::Descriptor(
                        "the descriptor's checksum (after '#') does not match its text — it was \
                         changed after export. Export it again from the coordinator and paste it \
                         unchanged"
                            .into(),
                    ));
                }
            }
        }
        let desc = Descriptor::<DescriptorPublicKey>::from_str(s).map_err(|e| {
            Error::Descriptor(format!(
                "cannot parse this descriptor ({e}) — paste the wallet's output descriptor \
                 exactly as the coordinator exported it, e.g. \
                 wsh(sortedmulti(2,[fp/48'/0'/0'/2']xpub…/<0;1>/*,…))#checksum"
            ))
        })?;
        let (threshold, keys): (usize, Vec<DescriptorPublicKey>) = match &desc {
            Descriptor::Wsh(wsh) => match wsh.as_inner() {
                WshInner::SortedMulti(smv) => (smv.k(), smv.pks().to_vec()),
                WshInner::Ms(_) => {
                    return Err(Error::Descriptor(
                        "this wsh() descriptor is not a sortedmulti() policy — an unsorted \
                         multi() or a miniscript policy is not supported. Every major \
                         coordinator exports P2WSH multisig as sortedmulti"
                            .into(),
                    ))
                }
            },
            Descriptor::Sh(_) => {
                return Err(Error::Descriptor(
                    "this is a P2SH (nested) descriptor — this tool pays native P2WSH \
                     multisig only, wsh(sortedmulti(…)) at BIP48 …/2'"
                        .into(),
                ))
            }
            Descriptor::Tr(_) => {
                return Err(Error::Descriptor(
                    "this is a taproot descriptor — taproot multisig is not supported; \
                     this tool pays native P2WSH multisig only, wsh(sortedmulti(…))"
                        .into(),
                ))
            }
            _ => {
                return Err(Error::Descriptor(
                    "this is a single-signature descriptor — import it with the single-sig \
                     xpub import. The multisig import takes wsh(sortedmulti(…))"
                        .into(),
                ))
            }
        };

        // Normalise every key to the <0;1>/* form and refuse a mix: bdk counts multipath
        // from the FIRST key only and clones a single-path key into both chains unchanged,
        // which would silently derive change addresses no coordinator has.
        let mut single_path = 0usize;
        let mut multi_path = 0usize;
        let mut cosigners = Vec::with_capacity(keys.len());
        for key in &keys {
            let (origin, xkey, chains): (
                Option<(Fingerprint, DerivationPath)>,
                Xpub,
                Vec<DerivationPath>,
            ) = match key {
                DescriptorPublicKey::XPub(x) => {
                    if x.wildcard != Wildcard::Unhardened {
                        return Err(Error::Descriptor(
                            "every cosigner key must end in /<0;1>/* (or /0/*): a key \
                             without a wildcard, or with a hardened wildcard, cannot derive \
                             receive addresses"
                                .into(),
                        ));
                    }
                    single_path += 1;
                    (x.origin.clone(), x.xkey, vec![x.derivation_path.clone()])
                }
                DescriptorPublicKey::MultiXPub(x) => {
                    if x.wildcard != Wildcard::Unhardened {
                        return Err(Error::Descriptor(
                            "every cosigner key must end in /<0;1>/*".into(),
                        ));
                    }
                    multi_path += 1;
                    (x.origin.clone(), x.xkey, x.derivation_paths.paths().clone())
                }
                DescriptorPublicKey::Single(_) => {
                    return Err(Error::Descriptor(
                        "a cosigner is a bare public key, not an extended key — this tool \
                         needs every cosigner as an xpub so it can derive fresh addresses"
                            .into(),
                    ))
                }
            };
            check_chains(&chains)?;
            let (fingerprint, path) = match origin {
                Some((fp, p)) => (Some(fp), Some(p)),
                None => (None, None),
            };
            // A source's signers find their key by its origin: without it the PSBT this
            // tool hands out names no key a device recognises (counted in pasted order,
            // before the canonical sort).
            if role == Role::Source && !path.as_ref().is_some_and(|p| !p.as_ref().is_empty()) {
                return Err(Error::Descriptor(format!(
                    "cosigner {} (in the order pasted) has no [fingerprint/path] origin — \
                     each signer needs it to find its key. Export the descriptor again from \
                     the coordinator (Sparrow: Wallet → Settings → Export → Output \
                     Descriptor); it writes every cosigner as \
                     [fingerprint/48'/coin'/account'/2']xpub…",
                    cosigners.len() + 1
                )));
            }
            cosigners.push(Cosigner { fingerprint, path, xpub: xkey });
        }
        if single_path > 0 && multi_path > 0 {
            return Err(Error::Descriptor(
                "the cosigner keys mix /<0;1>/* and /0/* forms — export the descriptor \
                 again so every key uses the same form (the tool would otherwise derive \
                 change addresses the coordinator does not have)"
                    .into(),
            ));
        }
        Self::build(threshold, cosigners, network, role)
    }

    /// Build a policy from the cosigner form: `threshold` and one row per cosigner.
    pub fn from_form(threshold: usize, rows: &[CosignerInput<'_>], network: Network) -> Result<Self> {
        let mut cosigners = Vec::with_capacity(rows.len());
        for (i, row) in rows.iter().enumerate() {
            let n = i + 1;
            let (std_key, _kind) =
                slip132_to_bip32(row.key).map_err(|e| Error::Xpub(format!("cosigner {n}: {e}")))?;
            let xpub = Xpub::from_str(&std_key)
                .map_err(|e| Error::Xpub(format!("cosigner {n}: not a valid extended public key ({e})")))?;
            let fingerprint = match row.fingerprint.map(str::trim).filter(|s| !s.is_empty()) {
                Some(fp) => Some(Fingerprint::from_str(fp).map_err(|_| {
                    Error::Descriptor(format!(
                        "cosigner {n}: master fingerprint must be exactly 8 hex characters \
                         (e.g. '976d1a60'), got '{fp}'"
                    ))
                })?),
                None => None,
            };
            let path = match row.path.map(str::trim).filter(|s| !s.is_empty()) {
                Some(p) => Some(DerivationPath::from_str(p).map_err(|e| {
                    Error::Descriptor(format!("cosigner {n}: cannot parse derivation path '{p}' ({e})"))
                })?),
                None => None,
            };
            if path.is_some() && fingerprint.is_none() {
                return Err(Error::Descriptor(format!(
                    "cosigner {n}: a derivation path needs the master fingerprint next to \
                     it (the origin is written as [fingerprint/path]) — enter both, or \
                     neither"
                )));
            }
            // The other half of "both, or neither": a fingerprint alone has no place in the
            // descriptor (`key_expr` writes an origin only with both) and would be dropped
            // without a word while the import still showed it.
            if fingerprint.is_some() && path.is_none() {
                return Err(Error::Descriptor(format!(
                    "cosigner {n}: a master fingerprint needs the derivation path next to \
                     it (the origin is written as [fingerprint/path], e.g. m/48'/0'/0'/2') \
                     — enter both, or neither"
                )));
            }
            cosigners.push(Cosigner { fingerprint, path, xpub });
        }
        Self::build(threshold, cosigners, network, Role::Destination)
    }

    /// Shared validation + canonicalisation behind both constructors.
    fn build(threshold: usize, mut cosigners: Vec<Cosigner>, network: Network, role: Role) -> Result<Self> {
        let n = cosigners.len();
        if n < 2 {
            return Err(Error::Descriptor(
                "a multisig policy needs at least 2 cosigners".into(),
            ));
        }
        if n > MAX_COSIGNERS {
            return Err(Error::Descriptor(format!(
                "a P2WSH multisig can have at most {MAX_COSIGNERS} cosigners, got {n}"
            )));
        }
        if threshold == 0 || threshold > n {
            return Err(Error::Descriptor(format!(
                "threshold must be between 1 and the number of cosigners ({n}), got {threshold}"
            )));
        }
        let want: NetworkKind = network.into();
        for (i, c) in cosigners.iter().enumerate() {
            let n = i + 1;
            if c.xpub.network != want {
                let (expected, found) = if want == NetworkKind::Main {
                    ("a mainnet key (xpub…/Zpub…)".to_string(),
                     format!("cosigner {n} is a test-network key (tpub…/Vpub…) — this vault is for mainnet: use a vault created for the key's network, or export the mainnet keys"))
                } else {
                    (format!("a test-network key (tpub…/Vpub…) for {network:?}"),
                     format!("cosigner {n} is a mainnet key (xpub…/Zpub…) — this vault is for a test network: use a mainnet vault, or export the test-network keys"))
                };
                return Err(Error::NetworkMismatch { expected, found });
            }
            check_bip48_account_key(n, c, network, role)?;
        }
        for i in 0..n {
            for j in (i + 1)..n {
                if cosigners[i].xpub == cosigners[j].xpub {
                    return Err(Error::Descriptor(format!(
                        "cosigners {} and {} are the same key — every cosigner must be a \
                         different key",
                        i + 1,
                        j + 1
                    )));
                }
            }
        }
        cosigners.sort_by_key(|c| c.xpub.to_string());
        let policy = Self { threshold, cosigners, network };
        // The canonical descriptor must round-trip through miniscript: this is the one
        // place a bad origin path or an odd key would still surface.
        policy.canonical()?;
        Ok(policy)
    }

    /// The number of cosigners (`n`).
    pub fn n(&self) -> usize {
        self.cosigners.len()
    }

    /// `k-of-n`, for labels and event lines.
    pub fn label(&self) -> String {
        format!("{}-of-{}", self.threshold, self.n())
    }

    /// The canonical multipath descriptor with checksum — the stored form.
    pub fn to_descriptor(&self) -> String {
        // `build` proved this round-trips; an error here is a programming error.
        self.canonical().map(|d| d.to_string()).expect("canonical descriptor round-trips")
    }

    fn canonical(&self) -> Result<Descriptor<DescriptorPublicKey>> {
        let keys: Vec<String> = self.cosigners.iter().map(Cosigner::key_expr).collect();
        let s = format!("wsh(sortedmulti({},{}))", self.threshold, keys.join(","));
        Descriptor::<DescriptorPublicKey>::from_str(&s)
            .map_err(|e| Error::Descriptor(format!("cannot build the policy descriptor: {e}")))
    }

    /// The external (receive) chain as a single-path descriptor (`…/0/*`).
    fn external(&self) -> Result<Descriptor<DescriptorPublicKey>> {
        // miniscript refuses `at_derivation_index` on a multipath descriptor
        // (ConversionError::MultiKey): split first, external is [0].
        let mut singles = self
            .canonical()?
            .into_single_descriptors()
            .map_err(|e| Error::Descriptor(format!("cannot split the policy descriptor: {e}")))?;
        if singles.is_empty() {
            return Err(Error::Descriptor("policy descriptor has no chains".into()));
        }
        Ok(singles.swap_remove(0))
    }

    /// The receive address at external `index`, derived offline — identical to what the
    /// BDK wallet built from [`Self::to_descriptor`] reveals at that index (pinned by test).
    pub fn derive_address(&self, index: u32) -> Result<Address> {
        let ext = self.external()?;
        let concrete = ext
            .at_derivation_index(index)
            .map_err(|e| Error::Descriptor(format!("derive index {index}: {e}")))?;
        concrete
            .address(self.network)
            .map_err(|e| Error::Descriptor(format!("address at index {index}: {e}")))
    }

    /// `count` receive addresses from `start`, as strings.
    pub fn derive_addresses(&self, start: u32, count: u32) -> Result<Vec<String>> {
        let end = start
            .checked_add(count)
            .ok_or_else(|| Error::Descriptor("derivation index overflow".into()))?;
        (start..end).map(|i| self.derive_address(i).map(|a| a.to_string())).collect()
    }

    /// The internal (change) chain as a single-path descriptor (`…/1/*`). A receive-only
    /// import was normalised to `<0;1>/*` at parse, so this is the BIP48 change chain
    /// either way (decision #20: the source's change coins are coins to migrate too).
    fn internal(&self) -> Result<Descriptor<DescriptorPublicKey>> {
        let mut singles = self
            .canonical()?
            .into_single_descriptors()
            .map_err(|e| Error::Descriptor(format!("cannot split the policy descriptor: {e}")))?;
        if singles.len() < 2 {
            return Err(Error::Descriptor("policy descriptor has no change chain".into()));
        }
        Ok(singles.swap_remove(1))
    }

    /// The change address at internal `index`, derived offline — identical to what the
    /// BDK wallet built from [`Self::to_descriptor`] has on its internal keychain (pinned
    /// by test).
    pub fn derive_change_address(&self, index: u32) -> Result<Address> {
        self.internal()?
            .at_derivation_index(index)
            .map_err(|e| Error::Descriptor(format!("derive change index {index}: {e}")))?
            .address(self.network)
            .map_err(|e| Error::Descriptor(format!("change address at index {index}: {e}")))
    }

    /// `count` change addresses from `start`, as strings — shown at a source import next
    /// to the receive addresses, to compare with the coordinator's.
    pub fn derive_change_addresses(&self, start: u32, count: u32) -> Result<Vec<String>> {
        let end = start
            .checked_add(count)
            .ok_or_else(|| Error::Descriptor("derivation index overflow".into()))?;
        (start..end).map(|i| self.derive_change_address(i).map(|a| a.to_string())).collect()
    }

    /// The cosigner indices ordered by their **derived** public key at external `index`
    /// — the order `sortedmulti` puts them in the witness script. Used for the Trezor
    /// display fallback on firmware that cannot sort keys itself.
    pub fn sorted_cosigner_order(&self, index: u32) -> Result<Vec<usize>> {
        let secp = Secp256k1::verification_only();
        let chain = [ChildNumber::from_normal_idx(0).expect("0 is normal"),
                     ChildNumber::from_normal_idx(index).map_err(|e| Error::Descriptor(format!("index {index}: {e}")))?];
        let mut keyed: Vec<(PublicKey, usize)> = self
            .cosigners
            .iter()
            .enumerate()
            .map(|(i, c)| {
                c.xpub
                    .derive_pub(&secp, &chain)
                    .map(|k| (k.public_key, i))
                    .map_err(|e| Error::Descriptor(format!("derive cosigner {}: {e}", i + 1)))
            })
            .collect::<Result<_>>()?;
        keyed.sort_by_key(|(k, _)| k.serialize());
        Ok(keyed.into_iter().map(|(_, i)| i).collect())
    }

    /// The identity string used for "same wallet?" comparisons (re-import, cross-role):
    /// `sortedmulti:{k}:{xpub₁},{xpub₂},…` over the sorted keys. Origins do not count —
    /// adding a fingerprint changes no address.
    pub fn identity(&self) -> String {
        policy_identity(self.threshold, self.cosigners.iter().map(|c| c.xpub.to_string()))
    }

    /// The cosigner whose key equals `xpub`, if any.
    pub fn cosigner_with_xpub(&self, xpub: &Xpub) -> Option<(usize, &Cosigner)> {
        self.cosigners.iter().enumerate().find(|(_, c)| &c.xpub == xpub)
    }

    /// The cosigners whose origin names master fingerprint `fp`.
    pub fn cosigners_with_fingerprint(&self, fp: Fingerprint) -> Vec<(usize, &Cosigner)> {
        self.cosigners
            .iter()
            .enumerate()
            .filter(|(_, c)| c.fingerprint == Some(fp))
            .collect()
    }

    /// Every cosigner key as a string (canonical order), for cross-role checks.
    pub fn xpub_strings(&self) -> Vec<String> {
        self.cosigners.iter().map(|c| c.xpub.to_string()).collect()
    }
}

/// `count` receive-chain addresses from external index `start` for ANY stored wallet
/// descriptor (single-sig or `wsh(sortedmulti)`), derived offline. Nothing is recorded and
/// nothing is queried: this is the "compare with your wallet software" view.
pub fn derive_receive_addresses(descriptor: &str, network: Network, start: u32, count: u32) -> Result<Vec<String>> {
    let desc = Descriptor::<DescriptorPublicKey>::from_str(descriptor.trim())
        .map_err(|e| Error::Descriptor(format!("cannot parse stored descriptor: {e}")))?;
    let mut singles = desc
        .into_single_descriptors()
        .map_err(|e| Error::Descriptor(format!("cannot split descriptor: {e}")))?;
    if singles.is_empty() {
        return Err(Error::Descriptor("descriptor has no chains".into()));
    }
    let ext = singles.swap_remove(0);
    let end = start
        .checked_add(count)
        .ok_or_else(|| Error::Descriptor("derivation index overflow".into()))?;
    (start..end)
        .map(|i| {
            ext.at_derivation_index(i)
                .map_err(|e| Error::Descriptor(format!("derive index {i}: {e}")))?
                .address(network)
                .map(|a| a.to_string())
                .map_err(|e| Error::Descriptor(format!("address at index {i}: {e}")))
        })
        .collect()
}

fn policy_identity(threshold: usize, xpubs: impl Iterator<Item = String>) -> String {
    let mut keys: Vec<String> = xpubs.collect();
    keys.sort();
    format!("sortedmulti:{threshold}:{}", keys.join(","))
}

/// `(k, n)` of a stored `wsh(sortedmulti(k, …))` descriptor, parsed as a descriptor (no
/// network needed: the row was checked in full when it was imported); `None` for any other
/// shape. The one reader of a stored policy's size (review 2026-11-01: it was read from
/// the text by splitting on commas).
pub fn sortedmulti_k_n(descriptor: &str) -> Option<(usize, usize)> {
    let desc = Descriptor::<DescriptorPublicKey>::from_str(descriptor.trim()).ok()?;
    match &desc {
        Descriptor::Wsh(wsh) => match wsh.as_inner() {
            WshInner::SortedMulti(smv) => Some((smv.k(), smv.pks().len())),
            _ => None,
        },
        _ => None,
    }
}

/// The identity of ANY stored wallet descriptor — the value two rows are compared on to
/// decide whether they are the same wallet. A single-key descriptor's identity is its
/// extended key string (exactly what the substring checks compared before decision #16);
/// a `wsh(sortedmulti)` descriptor's identity is [`MultisigPolicy::identity`]. Origins and
/// checksums do not count.
pub fn descriptor_identity(descriptor: &str) -> Result<String> {
    let desc = Descriptor::<DescriptorPublicKey>::from_str(descriptor.trim())
        .map_err(|e| Error::Descriptor(format!("cannot parse stored descriptor: {e}")))?;
    let mut keys: Vec<String> = Vec::new();
    desc.for_each_key(|k| {
        keys.push(match k {
            DescriptorPublicKey::XPub(x) => x.xkey.to_string(),
            DescriptorPublicKey::MultiXPub(x) => x.xkey.to_string(),
            DescriptorPublicKey::Single(_) => k.to_string(),
        });
        true
    });
    if let Descriptor::Wsh(wsh) = &desc {
        if let WshInner::SortedMulti(smv) = wsh.as_inner() {
            return Ok(policy_identity(smv.k(), keys.into_iter()));
        }
    }
    match keys.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(Error::Descriptor("descriptor names no key".into())),
        many => Err(Error::Descriptor(format!(
            "descriptor names {} keys but is not a sortedmulti policy",
            many.len()
        ))),
    }
}

/// The words of a descriptor a key can be: its alphanumeric runs, each line's `#checksum`
/// left out. A key prefix counts only at the START of one — a base58 key holds any
/// four-letter run somewhere inside by chance (about 1 key in 5 000 holds one of the
/// markers below), and a correct descriptor must not be refused for it.
fn key_words(s: &str) -> impl Iterator<Item = &str> {
    s.lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .flat_map(|l| l.split(|c: char| !c.is_ascii_alphanumeric()))
        .filter(|w| !w.is_empty())
}

/// Plain-language refusals for things miniscript would only report as a parse error.
fn pre_check_descriptor_text(s: &str, role: Role) -> Result<()> {
    for marker in ["xprv", "tprv", "yprv", "zprv", "Yprv", "Zprv", "uprv", "vprv", "Uprv", "Vprv"] {
        if key_words(s).any(|w| w.starts_with(marker)) {
            return Err(Error::Descriptor(format!(
                "the descriptor contains PRIVATE key material ('{marker}…') — this tool is \
                 watch-only and must never see one. Export the wallet's PUBLIC descriptor"
            )));
        }
    }
    if s.contains('\n') && s.trim().lines().filter(|l| !l.trim().is_empty()).count() > 1 {
        return Err(Error::Descriptor(
            "paste ONE descriptor — the multipath form wsh(sortedmulti(…/<0;1>/*…)) or the \
             receive descriptor (…/0/*), not a receive + change pair on two lines"
                .into(),
        ));
    }
    // A source names the family before anything about its keys: "this is a nested
    // multisig" is the answer, whatever encoding the keys inside it use.
    if role == Role::Source {
        check_source_family(s)?;
    }
    let fix = match role {
        Role::Destination => "Export the descriptor again from the coordinator, or enter the cosigners one by \
                              one in the form (which converts Zpub/Vpub keys)",
        Role::Source => "Export the descriptor again from the coordinator (Sparrow: Wallet → Settings → \
                         Export → Output Descriptor)",
    };
    // SLIP-132 keys inside a descriptor: miniscript cannot parse them, and the answer
    // "use the standard encoding" is the one the user needs.
    for (prefix, what) in [
        ("Zpub", "P2WSH multisig (mainnet)"),
        ("Vpub", "P2WSH multisig (test networks)"),
        ("Ypub", "P2SH-P2WSH multisig (mainnet)"),
        ("Upub", "P2SH-P2WSH multisig (test networks)"),
        ("zpub", "single-sig P2WPKH"),
        ("vpub", "single-sig P2WPKH (test networks)"),
        ("ypub", "single-sig nested SegWit"),
        ("upub", "single-sig nested SegWit (test networks)"),
    ] {
        if key_words(s).any(|w| w.starts_with(prefix)) {
            return Err(Error::Descriptor(format!(
                "the descriptor contains a SLIP-132 '{prefix}…' key ({what}) — descriptors \
                 always carry keys in the standard xpub/tpub encoding. {fix}"
            )));
        }
    }
    Ok(())
}

/// The source gate on the descriptor's FAMILY (decision #20 / D118): native P2WSH
/// `sortedmulti` only, for now. Read from the text, not the parse — a family this tool
/// does not take may not parse at all, and the user needs to hear what they pasted, not
/// a parser error. Function names are lower-case in every descriptor, so the match is
/// on a lower-cased, whitespace-free copy.
fn check_source_family(s: &str) -> Result<()> {
    const SUPPORTED: &str = "longship migrates from native SegWit P2WSH multisig only, for now: \
                             wsh(sortedmulti(k,[fingerprint/48'/coin'/account'/2']xpub…/<0;1>/*,…))";
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
    let what = if t.starts_with("wsh(sortedmulti(") {
        return Ok(());
    } else if t.starts_with("sh(wsh(") {
        "a nested SegWit multisig, sh(wsh(…)) (P2SH-P2WSH, BIP48 …/1')"
    } else if t.starts_with("sh(sortedmulti(") || t.starts_with("sh(multi(") {
        "a legacy P2SH multisig, sh(multi(…)) / sh(sortedmulti(…))"
    } else if t.starts_with("wsh(multi(") {
        "an unsorted P2WSH multisig, wsh(multi(…)) — its keys keep the written order, \
         where sortedmulti sorts them per address"
    } else if t.contains("multi_a(") {
        // sortedmulti_a( contains multi_a( too.
        "a Taproot multisig, multi_a(…) / sortedmulti_a(…)"
    } else if t.starts_with("wsh(") {
        "a P2WSH miniscript policy other than sortedmulti (e.g. one with timelocks)"
    } else if t.starts_with("sh(wpkh(")
        || t.starts_with("wpkh(")
        || t.starts_with("pkh(")
        || t.starts_with("pk(")
        || t.starts_with("combo(")
        || (t.starts_with("tr(") && !t.contains(','))
    {
        return Err(Error::Descriptor(format!(
            "this is a single-signature descriptor ({}…) — import it with the single-sig \
             import instead. The multisig source import takes {}",
            t.split('(').next().unwrap_or(""),
            "wsh(sortedmulti(k,[fingerprint/48'/coin'/account'/2']xpub…/<0;1>/*,…))"
        )));
    } else if t.starts_with("tr(") {
        "a Taproot script-path policy"
    } else if t.starts_with("sh(") {
        "a P2SH script that is not a multisig this tool knows"
    } else if t.starts_with("sortedmulti(") || t.starts_with("multi(") {
        "a bare multisig without a P2WSH wrapper"
    } else if t.starts_with("addr(") || t.starts_with("raw(") {
        "a single address or script, not a wallet descriptor"
    } else {
        return Err(Error::Descriptor(format!(
            "this is not an output descriptor this tool recognises. {SUPPORTED}"
        )));
    };
    Err(Error::Descriptor(format!("this is {what}. {SUPPORTED}")))
}

/// Private keys a descriptor can carry beyond the extended-key markers the text check
/// catches (a WIF or hex secret key): miniscript parses them into its key map. A source
/// import is watch-only like every other (decision #3).
fn refuse_secret_keys(s: &str) -> Result<()> {
    let secp = Secp256k1::signing_only();
    if let Ok((_, keys)) = Descriptor::<DescriptorPublicKey>::parse_descriptor(&secp, s) {
        if !keys.is_empty() {
            return Err(Error::Descriptor(
                "the descriptor contains PRIVATE key material — this tool is watch-only and \
                 must never see one. Export the wallet's PUBLIC descriptor"
                    .into(),
            ));
        }
    }
    Ok(())
}

/// The chain paths a cosigner key derives along: `<0;1>` (both chains) or `0` (receive
/// only, normalised). Anything else — `1` alone, `<0;1;2>`, a deeper sub-path — is refused.
fn check_chains(chains: &[DerivationPath]) -> Result<()> {
    let idx = |p: &DerivationPath| -> Option<u32> {
        match p.as_ref() {
            [ChildNumber::Normal { index }] => Some(*index),
            _ => None,
        }
    };
    let got: Vec<Option<u32>> = chains.iter().map(idx).collect();
    match got.as_slice() {
        [Some(0), Some(1)] | [Some(0)] => Ok(()),
        _ => Err(Error::Descriptor(
            "every cosigner key must derive along /<0;1>/* (receive and change) or /0/* \
             (receive) directly below the account key — any other sub-path derives \
             addresses the coordinator does not have"
                .into(),
        )),
    }
}

/// The BIP48 gate: the cosigner key sits at depth 4 with hardened child `2'` (P2WSH), and
/// when an origin path is given it says exactly that (`m/48'/coin'/account'/2'`, 4 hardened
/// levels) for the right coin type.
fn check_bip48_account_key(n: usize, c: &Cosigner, network: Network, role: Role) -> Result<()> {
    let coin = match network {
        Network::Bitcoin => 0,
        _ => 1,
    };
    let fix = match role {
        Role::Destination => format!(
            "Export the cosigner's BIP48 P2WSH account key — the key at m/48'/{coin}'/<account>'/2' \
             — or fetch it from the Trezor with the cosigner's 'Fetch from Trezor' button"
        ),
        Role::Source => format!(
            "Export the multisig wallet's descriptor again from the coordinator — every \
             cosigner key at m/48'/{coin}'/<account>'/2'"
        ),
    };
    let verb = role.verb();
    match (c.xpub.depth, c.xpub.child_number) {
        (4, ChildNumber::Hardened { index: 2 }) => {}
        (4, ChildNumber::Hardened { index: 1 }) => {
            return Err(Error::Xpub(format!(
                "cosigner {n}: this key sits at BIP48 …/1' — the P2SH-P2WSH (nested) \
                 multisig branch, and {verb} native P2WSH only (…/2'). {fix}"
            )))
        }
        (3, ChildNumber::Hardened { .. }) => {
            return Err(Error::Xpub(format!(
                "cosigner {n}: this is a single-sig account key (depth 3, m/purpose'/coin'/account'), \
                 not a BIP48 multisig cosigner key (depth 4). A multisig built on it would \
                 receive funds where no coordinator's restore looks. {fix}"
            )))
        }
        (0, _) => {
            return Err(Error::Xpub(format!(
                "cosigner {n}: this is a MASTER key (depth 0), not an account key. {fix}"
            )))
        }
        (depth, child) => {
            return Err(Error::Xpub(format!(
                "cosigner {n}: this key sits at depth {depth} (child {child}), not at the \
                 BIP48 P2WSH account level (depth 4, child 2'). {fix}"
            )))
        }
    }
    if let Some(path) = &c.path {
        let levels = path.as_ref();
        let ok = levels.len() == 4
            && levels.iter().all(|l| l.is_hardened())
            && matches!(levels[0], ChildNumber::Hardened { index: 48 })
            && matches!(levels[1], ChildNumber::Hardened { index } if index == coin)
            && matches!(levels[3], ChildNumber::Hardened { index: 2 });
        if !ok {
            return Err(Error::Descriptor(format!(
                "cosigner {n}: origin path {path} is not the BIP48 P2WSH path for this \
                 network (m/48'/{coin}'/<account>'/2') — a signer trusting this origin would \
                 look for the key in the wrong place. Fix the path, or leave the origin out"
            )));
        }
        if let ChildNumber::Hardened { index } = levels[3] {
            debug_assert_eq!(index, 2);
        }
        // The path's script-type level must agree with the key's own child number (it
        // does by construction above), and the fingerprint must not be the key's own.
        if let Some(fp) = c.fingerprint {
            if fp == c.xpub.fingerprint() {
                return Err(Error::Descriptor(format!(
                    "cosigner {n}: fingerprint {fp} is the fingerprint of the key itself, \
                     not of its seed. Enter the MASTER fingerprint (the 8-hex id of the \
                     seed's root key), or leave the origin out"
                )));
            }
            if fp == c.xpub.parent_fingerprint {
                return Err(Error::Descriptor(format!(
                    "cosigner {n}: fingerprint {fp} is the fingerprint of the key's PARENT \
                     node, not of its seed. Enter the MASTER fingerprint, or leave the \
                     origin out"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WatchWallet;
    use bdk_wallet::bitcoin::bip32::Xpriv;

    /// Three cosigner seeds (public BIP32-vector-style material, never real funds):
    /// the BIP32 test-vector-1 seed and two trivially different ones. Keys are derived
    /// here, so the fixtures cannot drift from their documented paths.
    fn seed(byte: u8) -> Vec<u8> {
        (0u8..16).map(|i| i.wrapping_add(byte)).collect()
    }

    struct Fixture {
        master_fp: String,
        xpub: String,
    }

    fn cosigner(byte: u8, network: Network, account: u32) -> Fixture {
        let secp = Secp256k1::new();
        let kind: NetworkKind = network.into();
        let master = Xpriv::new_master(kind, &seed(byte)).unwrap();
        let coin = if network == Network::Bitcoin { 0 } else { 1 };
        let path = DerivationPath::from_str(&format!("m/48'/{coin}'/{account}'/2'")).unwrap();
        let acct = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap());
        Fixture {
            master_fp: Xpub::from_priv(&secp, &master).fingerprint().to_string(),
            xpub: acct.to_string(),
        }
    }

    fn three(network: Network) -> [Fixture; 3] {
        [cosigner(0, network, 0), cosigner(7, network, 0), cosigner(42, network, 3)]
    }

    fn coin(network: Network) -> u32 {
        if network == Network::Bitcoin { 0 } else { 1 }
    }

    fn descriptor_text(network: Network, suffix: &str, with_origin: bool) -> String {
        let c = coin(network);
        let keys: Vec<String> = three(network)
            .iter()
            .zip([0u32, 0, 3])
            .map(|(f, acct)| {
                if with_origin {
                    format!("[{}/48'/{c}'/{acct}'/2']{}{suffix}", f.master_fp, f.xpub)
                } else {
                    format!("{}{suffix}", f.xpub)
                }
            })
            .collect();
        format!("wsh(sortedmulti(2,{}))", keys.join(","))
    }

    #[test]
    fn parses_multipath_descriptor_with_origins_and_checksum() {
        let text = descriptor_text(Network::Testnet, "/<0;1>/*", true);
        let p = MultisigPolicy::parse_descriptor(&text, Network::Testnet).unwrap();
        assert_eq!(p.threshold, 2);
        assert_eq!(p.n(), 3);
        assert_eq!(p.label(), "2-of-3");
        assert!(p.cosigners.iter().all(|c| c.fingerprint.is_some() && c.path.is_some()));
        let canonical = p.to_descriptor();
        assert!(canonical.contains('#'), "checksum appended: {canonical}");
        // With the checksum — accepted, same policy.
        let again = MultisigPolicy::parse_descriptor(&canonical, Network::Testnet).unwrap();
        assert_eq!(again, p);
        // A wrong checksum is refused, not silently ignored — and the refusal quotes
        // neither the pasted checksum nor the expected one (the wallet's own checksum is an
        // id; the refusal text reaches the diagnostic log as `api.refused`).
        let (body, sum) = canonical.split_once('#').unwrap();
        let wrong: String = sum.chars().rev().collect();
        assert_ne!(wrong, sum);
        let bad = format!("{body}#{wrong}");
        for role in [Role::Destination, Role::Source] {
            let err = MultisigPolicy::parse_as(&bad, Network::Testnet, role).unwrap_err().to_string();
            assert!(err.contains("checksum") && err.contains("does not match"), "{err}");
            assert!(!err.contains(sum) && !err.contains(&wrong), "no checksum echoed: {err}");
        }
        // A changed body under the original checksum: the same refusal.
        let edited = canonical.replacen("sortedmulti(2,", "sortedmulti(3,", 1);
        let err = MultisigPolicy::parse_descriptor(&edited, Network::Testnet).unwrap_err().to_string();
        assert!(err.contains("does not match") && !err.contains(sum), "{err}");
    }

    #[test]
    fn canonical_order_is_independent_of_input_order() {
        let network = Network::Bitcoin;
        let fx = three(network);
        let a = format!("wsh(sortedmulti(2,{}/<0;1>/*,{}/<0;1>/*,{}/<0;1>/*))", fx[0].xpub, fx[1].xpub, fx[2].xpub);
        let b = format!("wsh(sortedmulti(2,{}/<0;1>/*,{}/<0;1>/*,{}/<0;1>/*))", fx[2].xpub, fx[0].xpub, fx[1].xpub);
        let pa = MultisigPolicy::parse_descriptor(&a, network).unwrap();
        let pb = MultisigPolicy::parse_descriptor(&b, network).unwrap();
        assert_eq!(pa.to_descriptor(), pb.to_descriptor());
        assert_eq!(pa.identity(), pb.identity());
        assert_eq!(pa.derive_address(0).unwrap(), pb.derive_address(0).unwrap());
        assert!(pa.identity().starts_with("sortedmulti:2:"));
    }

    #[test]
    fn receive_only_export_is_normalised_but_a_mix_is_refused() {
        let network = Network::Testnet;
        let single = descriptor_text(network, "/0/*", false);
        let multi = descriptor_text(network, "/<0;1>/*", false);
        let ps = MultisigPolicy::parse_descriptor(&single, network).unwrap();
        let pm = MultisigPolicy::parse_descriptor(&multi, network).unwrap();
        assert_eq!(ps.to_descriptor(), pm.to_descriptor());
        assert!(pm.to_descriptor().contains("/<0;1>/*"));

        let fx = three(network);
        let mixed = format!("wsh(sortedmulti(2,{}/<0;1>/*,{}/0/*,{}/<0;1>/*))", fx[0].xpub, fx[1].xpub, fx[2].xpub);
        let err = MultisigPolicy::parse_descriptor(&mixed, network).unwrap_err().to_string();
        assert!(err.contains("mix"), "{err}");
        // Change-only, or a deeper sub-path, is not a receive descriptor.
        let change = descriptor_text(network, "/1/*", false);
        let err = MultisigPolicy::parse_descriptor(&change, network).unwrap_err().to_string();
        assert!(err.contains("/<0;1>/*"), "{err}");
    }

    #[test]
    fn derive_address_matches_the_bdk_wallet_on_the_canonical_descriptor() {
        for network in [Network::Bitcoin, Network::Testnet, Network::Signet, Network::Regtest] {
            let text = descriptor_text(network, "/<0;1>/*", true);
            let p = MultisigPolicy::parse_descriptor(&text, network).unwrap();
            let mut w = WatchWallet::from_descriptor(&p.to_descriptor(), network).unwrap();
            for i in 0..5u32 {
                let (addr, idx) = w.reveal_next_address_indexed().unwrap();
                assert_eq!(idx, i);
                assert_eq!(p.derive_address(i).unwrap().to_string(), addr, "{network} index {i}");
            }
            let a0 = p.derive_address(0).unwrap().to_string();
            let hrp = match network {
                Network::Bitcoin => "bc1q",
                Network::Regtest => "bcrt1q",
                _ => "tb1q",
            };
            assert!(a0.starts_with(hrp), "{a0}");
            // P2WSH: 32-byte program → 62 chars on bc1/tb1 (64 on bcrt1).
            let expect_len = if network == Network::Regtest { 64 } else { 62 };
            assert_eq!(a0.len(), expect_len, "{a0}");
            assert_eq!(p.derive_addresses(0, 3).unwrap().len(), 3);
        }
    }

    #[test]
    fn sorted_cosigner_order_follows_derived_pubkeys() {
        let network = Network::Bitcoin;
        let p = MultisigPolicy::parse_descriptor(&descriptor_text(network, "/<0;1>/*", false), network).unwrap();
        let secp = Secp256k1::new();
        let mut seen = std::collections::HashSet::new();
        for i in 0..20u32 {
            let order = p.sorted_cosigner_order(i).unwrap();
            assert_eq!(order.len(), 3);
            let chain = [ChildNumber::from_normal_idx(0).unwrap(), ChildNumber::from_normal_idx(i).unwrap()];
            let keys: Vec<Vec<u8>> = order
                .iter()
                .map(|&ci| p.cosigners[ci].xpub.derive_pub(&secp, &chain).unwrap().public_key.serialize().to_vec())
                .collect();
            assert!(keys.windows(2).all(|w| w[0] < w[1]), "sorted at index {i}");
            seen.insert(order);
        }
        assert!(seen.len() > 1, "the sorted order varies per index — sortedmulti is per-address");
    }

    #[test]
    fn form_accepts_zpub_and_converts_it() {
        let network = Network::Bitcoin;
        let fx = three(network);
        // Fabricate the SLIP-132 Zpub form of cosigner 0 in-test (version bytes 02aa7ed3).
        let zpub = {
            let mut data = base58::decode_check(&fx[0].xpub).unwrap();
            data[0..4].copy_from_slice(&[0x02, 0xaa, 0x7e, 0xd3]);
            base58::encode_check(&data)
        };
        assert!(zpub.starts_with("Zpub"));
        let (std, kind) = slip132_to_bip32(&zpub).unwrap();
        assert_eq!(std, fx[0].xpub);
        assert_eq!(kind, Slip132Kind::P2wshMultisig);

        let rows = [
            CosignerInput { key: &zpub, fingerprint: Some(&fx[0].master_fp), path: Some("m/48'/0'/0'/2'") },
            CosignerInput { key: &fx[1].xpub, fingerprint: None, path: None },
            CosignerInput { key: &fx[2].xpub, fingerprint: Some(&fx[2].master_fp), path: Some("m/48h/0h/3h/2h") },
        ];
        let p = MultisigPolicy::from_form(2, &rows, network).unwrap();
        let by_desc = MultisigPolicy::parse_descriptor(
            &format!(
                "wsh(sortedmulti(2,[{}/48'/0'/0'/2']{}/<0;1>/*,{}/<0;1>/*,[{}/48'/0'/3'/2']{}/<0;1>/*))",
                fx[0].master_fp, fx[0].xpub, fx[1].xpub, fx[2].master_fp, fx[2].xpub
            ),
            network,
        )
        .unwrap();
        assert_eq!(p, by_desc);
        assert_eq!(p.to_descriptor(), by_desc.to_descriptor());
        // Account comes from the origin; unknown without one.
        let acct: Vec<Option<u32>> = p.cosigners.iter().map(Cosigner::account).collect();
        assert!(acct.contains(&Some(3)) && acct.contains(&Some(0)) && acct.contains(&None));
        let paths: Vec<Option<String>> = p.cosigners.iter().map(Cosigner::path_string).collect();
        assert!(paths.contains(&Some("m/48'/0'/3'/2'".to_string())) && paths.contains(&None), "{paths:?}");
    }

    #[test]
    fn form_refusals_name_the_cosigner_and_the_fix() {
        let network = Network::Bitcoin;
        let fx = three(network);
        fn ok(k: &str) -> CosignerInput<'_> {
            CosignerInput { key: k, fingerprint: None, path: None }
        }

        // Threshold bounds.
        let rows = [ok(&fx[0].xpub), ok(&fx[1].xpub)];
        for k in [0usize, 3] {
            let err = MultisigPolicy::from_form(k, &rows, network).unwrap_err().to_string();
            assert!(err.contains("threshold"), "{err}");
        }
        // Too few cosigners.
        let err = MultisigPolicy::from_form(1, &rows[..1], network).unwrap_err().to_string();
        assert!(err.contains("at least 2"), "{err}");
        // Duplicate key.
        let err = MultisigPolicy::from_form(1, &[ok(&fx[0].xpub), ok(&fx[0].xpub)], network).unwrap_err().to_string();
        assert!(err.contains("same key"), "{err}");
        // Wrong network.
        let t = cosigner(0, Network::Testnet, 0);
        let err = MultisigPolicy::from_form(1, &[ok(&t.xpub), ok(&fx[1].xpub)], network).unwrap_err().to_string();
        assert!(err.contains("test-network key"), "{err}");
        // A single-sig (depth 3) key is not a cosigner key.
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(NetworkKind::Main, &seed(0)).unwrap();
        let d3 = Xpub::from_priv(&secp, &master.derive_priv(&secp, &DerivationPath::from_str("m/84'/0'/0'").unwrap()).unwrap()).to_string();
        let err = MultisigPolicy::from_form(1, &[ok(&d3), ok(&fx[1].xpub)], network).unwrap_err().to_string();
        assert!(err.contains("cosigner 1") && err.contains("depth 3"), "{err}");
        // The nested branch (…/1') is refused by name.
        let d1 = Xpub::from_priv(&secp, &master.derive_priv(&secp, &DerivationPath::from_str("m/48'/0'/0'/1'").unwrap()).unwrap()).to_string();
        let err = MultisigPolicy::from_form(1, &[ok(&d1), ok(&fx[1].xpub)], network).unwrap_err().to_string();
        assert!(err.contains("…/1'"), "{err}");
        // Private key.
        let err = slip132_to_bip32("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi").unwrap_err().to_string();
        assert!(err.contains("PRIVATE"), "{err}");
        // Pasted text with multi-byte characters at the front is a refusal, never a panic.
        for junk in ["\u{201c}xpub6abc", "xp\u{20ac}ub", "\u{200b}xpub6abc", "\u{201c}"] {
            let err = slip132_to_bip32(junk).unwrap_err().to_string();
            assert!(err.contains("not a valid extended public key"), "{junk:?}: {err}");
        }
        // Nested-SegWit SLIP-132 forms are refused with the P2WSH-only answer.
        let ypub = {
            let mut data = base58::decode_check(&fx[0].xpub).unwrap();
            data[0..4].copy_from_slice(&[0x02, 0x95, 0xb4, 0x3f]);
            base58::encode_check(&data)
        };
        let err = slip132_to_bip32(&ypub).unwrap_err().to_string();
        assert!(err.contains("P2SH-P2WSH"), "{err}");
        // Path without fingerprint.
        let err = MultisigPolicy::from_form(1, &[CosignerInput { key: &fx[0].xpub, fingerprint: None, path: Some("m/48'/0'/0'/2'") }, ok(&fx[1].xpub)], network).unwrap_err().to_string();
        assert!(err.contains("master fingerprint next to it"), "{err}");
        // Wrong origin path for the network / branch.
        let err = MultisigPolicy::from_form(1, &[CosignerInput { key: &fx[0].xpub, fingerprint: Some(&fx[0].master_fp), path: Some("m/48'/1'/0'/2'") }, ok(&fx[1].xpub)], network).unwrap_err().to_string();
        assert!(err.contains("not the BIP48 P2WSH path"), "{err}");
        // The key's own fingerprint is not the master's.
        let own = Xpub::from_str(&fx[0].xpub).unwrap().fingerprint().to_string();
        let err = MultisigPolicy::from_form(1, &[CosignerInput { key: &fx[0].xpub, fingerprint: Some(&own), path: Some("m/48'/0'/0'/2'") }, ok(&fx[1].xpub)], network).unwrap_err().to_string();
        assert!(err.contains("key itself"), "{err}");
    }

    #[test]
    fn descriptor_refusals_are_specific() {
        let network = Network::Bitcoin;
        let fx = three(network);
        let k = |i: usize| format!("{}/<0;1>/*", fx[i].xpub);
        let zpub = {
            let mut data = base58::decode_check(&fx[1].xpub).unwrap();
            data[0..4].copy_from_slice(&[0x02, 0xaa, 0x7e, 0xd3]);
            base58::encode_check(&data)
        };
        let cases: Vec<(String, &str)> = vec![
            (format!("wsh(multi(2,{},{}))", k(0), k(1)), "sortedmulti"),
            (format!("sh(wsh(sortedmulti(2,{},{})))", k(0), k(1)), "P2SH"),
            (format!("wpkh({})", k(0)), "single-signature"),
            (format!("wsh(sortedmulti(2,{},{zpub}/<0;1>/*))", k(0)), "SLIP-132"),
            (format!("wsh(sortedmulti(2,{},{}))\nwsh(sortedmulti(2,{},{}))", k(0), k(1), k(0), k(1)), "ONE descriptor"),
            (format!("wsh(sortedmulti(2,{},xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi/<0;1>/*))", k(0)), "PRIVATE"),
            (format!("wsh(sortedmulti(3,{},{}))", k(0), k(1)), "cannot parse"),
        ];
        for (text, needle) in cases {
            let err = MultisigPolicy::parse_descriptor(&text, network).unwrap_err().to_string();
            assert!(err.contains(needle), "for {text}: {err}");
        }
        let err = MultisigPolicy::parse_descriptor("", network).unwrap_err().to_string();
        assert!(err.contains("empty"), "{err}");
    }

    /// A key prefix counts only at the start of a key: these two valid account keys hold
    /// 'Vprv' and 'ypub' INSIDE their base58 text (accounts found by search), and a correct
    /// descriptor with them is accepted, with or without origins and checksum (review
    /// 2026-10-30, PR #2).
    #[test]
    fn a_marker_inside_a_key_is_not_a_private_or_slip132_key() {
        let network = Network::Bitcoin;
        let (a, b, c) = (cosigner(0, network, 2757), cosigner(0, network, 10084), cosigner(7, network, 0));
        assert!(a.xpub[4..].contains("Vprv") && b.xpub[4..].contains("ypub"), "fixtures drifted");
        let bare = format!("wsh(sortedmulti(2,{}/<0;1>/*,{}/<0;1>/*,{}/<0;1>/*))", a.xpub, b.xpub, c.xpub);
        let p = MultisigPolicy::parse_descriptor(&bare, network).unwrap();
        assert_eq!(p.label(), "2-of-3");
        let with_origins = format!(
            "wsh(sortedmulti(2,[{}/48'/0'/2757'/2']{}/<0;1>/*,[{}/48'/0'/10084'/2']{}/<0;1>/*,[{}/48'/0'/0'/2']{}/<0;1>/*))",
            a.master_fp, a.xpub, b.master_fp, b.xpub, c.master_fp, c.xpub
        );
        let canonical = MultisigPolicy::parse_descriptor(&with_origins, network).unwrap().to_descriptor();
        assert_eq!(MultisigPolicy::parse_descriptor(&canonical, network).unwrap().identity(), p.identity());
    }

    /// "Enter both, or neither" in both directions: a fingerprint without its path is
    /// refused, not silently left out of the stored descriptor (review 2026-10-30, PR #2).
    #[test]
    fn a_fingerprint_without_its_path_is_refused() {
        let network = Network::Bitcoin;
        let fx = three(network);
        let err = MultisigPolicy::from_form(
            1,
            &[
                CosignerInput { key: &fx[0].xpub, fingerprint: Some(&fx[0].master_fp), path: None },
                CosignerInput { key: &fx[1].xpub, fingerprint: None, path: None },
            ],
            network,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("cosigner 1") && err.contains("needs the derivation path"), "{err}");
    }

    #[test]
    fn descriptor_identity_is_the_xpub_for_single_sig_and_the_policy_for_multisig() {
        let network = Network::Testnet;
        let fx = three(network);
        // A single-sig account key (depth 3) from the vector-1 seed, testnet version bytes.
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(NetworkKind::Test, &seed(0)).unwrap();
        let tpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &DerivationPath::from_str("m/84'/1'/0'").unwrap()).unwrap()).to_string();
        let master_fp = Xpub::from_priv(&secp, &master).fingerprint().to_string();
        let single = crate::descriptor_for_with_origin(crate::ScriptType::Wpkh, &tpub, network, Some(&master_fp)).unwrap();
        assert_eq!(descriptor_identity(&single).unwrap(), tpub);
        let bare = crate::descriptor_for(crate::ScriptType::Tr, &tpub, network).unwrap();
        assert_eq!(descriptor_identity(&bare).unwrap(), tpub);

        let p = MultisigPolicy::parse_descriptor(&descriptor_text(network, "/<0;1>/*", true), network).unwrap();
        assert_eq!(descriptor_identity(&p.to_descriptor()).unwrap(), p.identity());
        // Origins and checksum do not change the identity.
        let plain = MultisigPolicy::parse_descriptor(&descriptor_text(network, "/<0;1>/*", false), network).unwrap();
        assert_eq!(plain.identity(), p.identity());
        assert_eq!(descriptor_identity(&descriptor_text(network, "/<0;1>/*", false)).unwrap(), p.identity());
        assert!(p.identity().contains(&fx[0].xpub));
    }

    #[test]
    fn derive_receive_addresses_works_for_both_kinds() {
        let network = Network::Regtest;
        let p = MultisigPolicy::parse_descriptor(&descriptor_text(network, "/<0;1>/*", false), network).unwrap();
        assert_eq!(derive_receive_addresses(&p.to_descriptor(), network, 2, 3).unwrap(), p.derive_addresses(2, 3).unwrap());
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(NetworkKind::Test, &seed(0)).unwrap();
        let tpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &DerivationPath::from_str("m/84'/1'/0'").unwrap()).unwrap()).to_string();
        let single = crate::descriptor_for(crate::ScriptType::Wpkh, &tpub, network).unwrap();
        assert_eq!(
            derive_receive_addresses(&single, network, 0, 2).unwrap(),
            crate::derive_addresses(crate::ScriptType::Wpkh, &tpub, network, &[0], 0, 2).unwrap()
        );
    }

    #[test]
    fn cosigner_lookups() {
        let network = Network::Bitcoin;
        let fx = three(network);
        let p = MultisigPolicy::parse_descriptor(&descriptor_text(network, "/<0;1>/*", true), network).unwrap();
        let x = Xpub::from_str(&fx[2].xpub).unwrap();
        let (i, c) = p.cosigner_with_xpub(&x).unwrap();
        assert_eq!(c.account(), Some(3));
        assert_eq!(p.cosigners[i].xpub, x);
        let fp = Fingerprint::from_str(&fx[2].master_fp).unwrap();
        assert_eq!(p.cosigners_with_fingerprint(fp).len(), 1);
        assert_eq!(p.xpub_strings().len(), 3);
        assert!(p.cosigner_with_xpub(&Xpub::from_str(&cosigner(99, network, 0).xpub).unwrap()).is_none());
    }

    // ---- source role (decision #20 / D118) ----

    #[test]
    fn source_multipath_and_receive_only_forms_give_the_same_canonical_descriptor() {
        use crate::merge::fixtures::{descriptor_text, NETWORK};
        let multi = MultisigPolicy::parse_source_descriptor(&descriptor_text("/<0;1>/*"), NETWORK).unwrap();
        let receive_only = MultisigPolicy::parse_source_descriptor(&descriptor_text("/0/*"), NETWORK).unwrap();
        assert_eq!(multi.to_descriptor(), receive_only.to_descriptor());
        assert_eq!(multi.label(), "2-of-3");
        assert!(multi.to_descriptor().contains("/<0;1>/*"));
        assert!(multi.cosigners.iter().all(|c| c.fingerprint.is_some() && c.account() == Some(0)));
        // The canonical form (checksum included) parses back to the same policy, and the
        // destination parser agrees on it.
        let again = MultisigPolicy::parse_source_descriptor(&multi.to_descriptor(), NETWORK).unwrap();
        assert_eq!(again, multi);
        assert_eq!(MultisigPolicy::parse_descriptor(&descriptor_text("/0/*"), NETWORK).unwrap(), multi);
        // The change chain of a receive-only import is the BIP48 /1/* one.
        assert_eq!(receive_only.derive_change_addresses(0, 3).unwrap(), multi.derive_change_addresses(0, 3).unwrap());
    }

    #[test]
    fn change_addresses_match_the_bdk_internal_keychain() {
        use bdk_wallet::KeychainKind;
        for network in [Network::Bitcoin, Network::Testnet, Network::Signet, Network::Regtest] {
            let p = MultisigPolicy::parse_source_descriptor(&descriptor_text(network, "/<0;1>/*", true), network).unwrap();
            let mut w = WatchWallet::from_descriptor(&p.to_descriptor(), network).unwrap();
            let change = p.derive_change_addresses(0, 5).unwrap();
            for (i, addr) in change.iter().enumerate() {
                let bdk = w.bdk_mut().peek_address(KeychainKind::Internal, i as u32).address.to_string();
                assert_eq!(&bdk, addr, "{network} change index {i}");
            }
            assert_eq!(p.derive_change_addresses(2, 2).unwrap(), change[2..4].to_vec());
            let receive = p.derive_addresses(0, 5).unwrap();
            assert!(receive.iter().all(|r| !change.contains(r)), "change and receive chains differ");
        }
    }

    #[test]
    fn source_refusals_name_what_was_pasted() {
        use crate::merge::fixtures::{cosigners, NETWORK};
        use bdk_wallet::bitcoin::secp256k1::SecretKey;
        let [a, b, c] = cosigners();
        let (ka, kb, kc) = (a.key_expr("/<0;1>/*"), b.key_expr("/<0;1>/*"), c.key_expr("/<0;1>/*"));
        let (ra, rb) = (a.key_expr("/0/*"), b.key_expr("/0/*"));
        let wif = bdk_wallet::bitcoin::PrivateKey::new(SecretKey::from_slice(&[5u8; 32]).unwrap(), NETWORK).to_wif();
        let bare = |k: &str| k.split(']').nth(1).unwrap().to_string();
        let vpub = {
            let xpub = bare(&ka).trim_end_matches("/<0;1>/*").to_string();
            let mut data = base58::decode_check(&xpub).unwrap();
            data[0..4].copy_from_slice(&[0x02, 0x57, 0x54, 0x83]);
            base58::encode_check(&data)
        };
        let cases: Vec<(String, &[&str])> = vec![
            (format!("sh(wsh(sortedmulti(2,{ka},{kb},{kc})))"), &["nested SegWit multisig", "sh(wsh(…))", "native SegWit P2WSH multisig only"]),
            (format!("sh(sortedmulti(2,{ka},{kb},{kc}))"), &["legacy P2SH multisig"]),
            (format!("sh(multi(2,{ka},{kb},{kc}))"), &["legacy P2SH multisig"]),
            (format!("wsh(multi(2,{ka},{kb},{kc}))"), &["unsorted P2WSH multisig", "wsh(sortedmulti("]),
            (format!(" WSH(MULTI(2,{ka},{kb},{kc}))"), &["unsorted"]),
            (format!("tr({ka},sortedmulti_a(2,{kb},{kc}))"), &["Taproot multisig"]),
            (format!("tr({ka},{{multi_a(2,{kb},{kc}),pk({ka})}})"), &["Taproot multisig"]),
            (format!("tr({ka},pk({kb}))"), &["Taproot script-path"]),
            (format!("wsh(and_v(v:pk({ka}),pk({kb})))"), &["miniscript policy"]),
            (format!("wpkh({ka})"), &["single-signature descriptor (wpkh…)", "single-sig import"]),
            (format!("sh(wpkh({ka}))"), &["single-signature", "single-sig import"]),
            (format!("pkh({ka})"), &["single-signature"]),
            (format!("tr({ka})"), &["single-signature descriptor (tr…)"]),
            (format!("sortedmulti(2,{ka},{kb})"), &["bare multisig"]),
            ("addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)".to_string(), &["single address"]),
            ("hello".to_string(), &["not an output descriptor"]),
            (format!("wsh(sortedmulti(2,{ka},{kb},tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK/<0;1>/*))"), &["PRIVATE"]),
            (format!("wsh(sortedmulti(2,{wif},{ra},{rb}))"), &["PRIVATE"]),
            (format!("sh(wsh(sortedmulti(2,{wif},{ra},{rb})))"), &["PRIVATE"]),
            (format!("wsh(sortedmulti(2,{},{kb},{kc}))", bare(&ka)), &["cosigner 1 (in the order pasted) has no [fingerprint/path] origin"]),
            (format!("wsh(sortedmulti(2,{kb},{kc},{vpub}/<0;1>/*))"), &["SLIP-132", "Sparrow"]),
        ];
        for (text, needles) in cases {
            let err = MultisigPolicy::parse_source_descriptor(&text, NETWORK).unwrap_err().to_string();
            for needle in needles {
                assert!(err.contains(needle), "for {text}:\n  {err}\n  wanted: {needle}");
            }
            // Names what was pasted; never echoes a key back.
            assert!(!err.contains(&bare(&kb)[..20]), "key echoed: {err}");
        }
        // The destination import keeps its own wording.
        let err = MultisigPolicy::parse_descriptor(&format!("sh(wsh(sortedmulti(2,{ka},{kb})))"), NETWORK).unwrap_err().to_string();
        assert!(err.contains("this tool pays"), "{err}");
    }

}
