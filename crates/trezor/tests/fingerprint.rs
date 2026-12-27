//! Pins the master-fingerprint derivation rule (P2.1) without a device: for a depth-1
//! xpub (m/0'), `parent_fingerprint` IS the master fingerprint; `fingerprint()` is the
//! child's own identifier — the confusion behind the original bug. The service reads the
//! fingerprint from the device's `root_fingerprint` and uses this rule only as the fallback
//! for firmware that does not send it (`master_fingerprint` in `service.rs`, whose own tests
//! check both ways give the same value for the seed used here).

use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv, Xpub};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::Network;

#[test]
fn master_fingerprint_is_parent_of_depth1() {
    let secp = Secp256k1::new();
    let master = Xpriv::new_master(Network::Testnet, &[7u8; 32]).unwrap();

    // Ground truth: the master xpub's OWN fingerprint.
    let master_xpub = Xpub::from_priv(&secp, &master);
    let master_fp = master_xpub.fingerprint().to_string();

    // The depth-1 key at m/0' — what the device returns for the fingerprint query.
    let depth1: Xpriv = master
        .derive_priv(&secp, &[ChildNumber::from_hardened_idx(0).unwrap()])
        .unwrap();
    let depth1_xpub = Xpub::from_priv(&secp, &depth1);

    // parent_fingerprint of the depth-1 key == master fingerprint (the rule the service uses).
    assert_eq!(
        depth1_xpub.parent_fingerprint.to_string(),
        master_fp,
        "depth-1 parent_fingerprint must equal the master fingerprint"
    );
    // And the child's own fingerprint is a DIFFERENT value — the bug we fixed returned this.
    assert_ne!(
        depth1_xpub.fingerprint().to_string(),
        master_fp,
        "fingerprint() of the depth-1 key is the child's id, NOT the master's"
    );
}

/// The full path shape used at import (m/84'/1'/0') has a parent chain that climbs to the
/// master: the account's parent_fingerprint is the m/84'/1' key's fingerprint, whose own
/// parent_fingerprint is the m/84' key's — each level's stored parent id matches the actual
/// parent key's fingerprint. This is why the depth-1 key's parent_fingerprint is THE master fp.
#[test]
fn account_path_parent_chain_climbs_to_master() {
    let secp = Secp256k1::new();
    let master = Xpriv::new_master(Network::Testnet, &[7u8; 32]).unwrap();
    let master_fp = Xpub::from_priv(&secp, &master).fingerprint();

    let m84 = master.derive_priv(&secp, &"m/84h".parse::<DerivationPath>().unwrap()).unwrap();
    let m84_1 = master.derive_priv(&secp, &"m/84h/1h".parse::<DerivationPath>().unwrap()).unwrap();
    let account = master.derive_priv(&secp, &"m/84h/1h/0h".parse::<DerivationPath>().unwrap()).unwrap();

    let fp = |k: &Xpriv| Xpub::from_priv(&secp, k).fingerprint();
    assert_eq!(account.parent_fingerprint, fp(&m84_1), "account's parent is m/84'/1'");
    assert_eq!(m84_1.parent_fingerprint, fp(&m84), "m/84'/1' parent is m/84'");
    assert_eq!(m84.parent_fingerprint, master_fp, "m/84' parent is the master — chain reaches it");
}
