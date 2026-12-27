//! `chain` — the chain service for the seed-migration tool.
//!
//! Syncs watch-only wallets from Electrum, estimates fees, and broadcasts signed transactions.
//! Transport is **Tor-by-default for mainnet** (spec §4.5); the only non-Tor mainnet paths are
//! an explicitly acknowledged clearnet custom node and a structurally-local node (private-IP
//! literal, or one of the two names of `own_host`, D58 and D179), and the regtest backend stays hard-refused on
//! mainnet. See `docs/planning/decisions.md` #4.

mod backend;
mod discover;
mod error;
pub mod ledger;
mod own_host;
mod pool;
mod pool_defaults;
pub mod price;
mod scan_memory;
mod service;
mod tor;

pub use backend::{
    check_broadcast_electrum_url, check_broadcast_electrum_url_for, check_local_electrum_url, check_node_place, is_onion_url,
    ChainBackend, TorAuth, TorControlConfig,
};
pub use error::{Error, Result};
pub use ledger::{peek_contacts, restore_contacts, server_label, take_contacts, Contact, Ledger};
pub use discover::{discover, DiscoverOptions, DiscoveredServer, Discovery, Progress, TIP_SLACK_BLOCKS};
pub use own_host::{is_loopback_host, is_startos_host, own_node_addr, HostName, Place, DOCKER_HOST, STARTOS_HOST};
pub use pool::{
    default_pool, default_pool_source, default_pool_verified_at, discovery_seeds, host_of as pool_host, parse_pool, send_order,
    MAX_POOL,
};
pub use scan_memory::ScanMemory;
pub use service::{
    check_tip_monotonic, confirmation_depth, probe_electrum, stale_tip_limit_secs, tip_is_stale, validate_header_chain, AddressStatus,
    ChainService, ElectrumProbe, HeaderCheck, IdentityInfo, TxInclusion, MIN_MAINNET_DIFFICULTY, REQUEST_TIMEOUT_SECS,
    TIP_REGRESSION_TOLERANCE,
};
pub use tor::{
    default_cookie_path as probe_tor_cookie_path, probe_tor, rotate_identity, NewnymOutcome,
    ProofState, TorControl, TorProof, DEFAULT_CONTROL_ADDR,
};

pub use wallet::Network;
