//! The broadcast-server pool (D62): several public Electrum servers over Tor, a different
//! one per send.
//!
//! One broadcast server sees every transaction of a migration arrive, in order, from the
//! same client — separate Tor circuits do not hide that. With a pool, each send goes to a
//! server drawn in a fresh shuffled order, never the one used for the previous send when
//! there is a choice, and a server that fails to accept is skipped for the next in the
//! order. No single server sees the whole set; a server that quietly drops a transaction is
//! bypassed by the re-broadcast. Honest limits: each server still sees what it receives,
//! and none of this changes the on-chain picture or the Tor guard.
//!
//! The built-in default ([`default_pool`]) is generated from the Electrum project's own
//! server lists at a pinned commit (`pool_defaults.rs`, `scripts/refresh-broadcast-pool.sh`);
//! the user can replace it with any list of public servers.

use crate::backend::check_broadcast_electrum_url_for;
use crate::error::{Error, Result};
use crate::pool_defaults;

/// Most servers a pool may hold — enough for any realistic list, small enough that a
/// "Save & test" probe of the whole pool stays bounded.
pub const MAX_POOL: usize = 64;

/// The built-in pool for `network`: the `.onion` entries of Electrum's list for that chain.
/// Empty for regtest (no public servers) and for chains Electrum lists no onion for.
pub fn default_pool(network: wallet::Network) -> Vec<String> {
    use wallet::Network;
    let src: &[(&str, &str)] = match network {
        Network::Bitcoin => pool_defaults::MAINNET,
        Network::Testnet => pool_defaults::TESTNET,
        Network::Signet => pool_defaults::SIGNET,
        _ => &[],
    };
    src.iter().map(|(url, _)| url.to_string()).collect()
}

/// The commit of `spesmilo/electrum` the built-in pool was seeded from.
pub fn default_pool_source() -> &'static str {
    pool_defaults::ELECTRUM_SERVERS_COMMIT
}

/// The day the built-in mainnet pool was discovered and verified over Tor (D98).
pub fn default_pool_verified_at() -> &'static str {
    pool_defaults::VERIFIED_AT
}

/// Where a discovery for `network` starts (D99): the built-in pool, every onion the last
/// bake-time discovery heard of (verified or not — a server down that day may be up
/// today), and the clearnet servers that answered that crawl (asked for their peers
/// through a Tor exit; nothing is ever sent to them). Mainnet only has the last two;
/// the test chains start from their bundled onions.
pub fn discovery_seeds(network: wallet::Network) -> Vec<String> {
    let mut seeds = default_pool(network);
    if network == wallet::Network::Bitcoin {
        seeds.extend(pool_defaults::MAINNET_HEARD_OF.iter().map(|u| u.to_string()));
        seeds.extend(pool_defaults::MAINNET_CRAWL_SEEDS.iter().map(|u| u.to_string()));
    }
    seeds.sort();
    seeds.dedup();
    seeds
}

/// Parse a user-supplied pool: one URL per line (commas and whitespace also separate),
/// each validated by [`check_broadcast_electrum_url_for`] for `network` (on mainnet: onions
/// only, R7a), duplicates dropped, order kept. An empty result is a valid "no pool".
pub fn parse_pool(text: &str, network: wallet::Network) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.split(|c: char| c.is_whitespace() || c == ',') {
        let url = raw.trim();
        if url.is_empty() {
            continue;
        }
        if url.len() > 200 || url.chars().any(|c| matches!(c, '<' | '>' | '"' | '\'' | '`' | '=')) {
            return Err(Error::NetworkMismatch(format!("broadcast server URL looks malformed: '{url}'")));
        }
        check_broadcast_electrum_url_for(url, network)?;
        if !out.iter().any(|u| u == url) {
            out.push(url.to_string());
        }
        if out.len() > MAX_POOL {
            return Err(Error::NetworkMismatch(format!("a broadcast pool holds at most {MAX_POOL} servers")));
        }
    }
    Ok(out)
}

/// The order in which one send tries the pool: a fresh shuffle, with `avoid` (the server
/// used for the previous send) moved to the end when the pool has more than one entry —
/// so consecutive sends use different servers whenever they can, and a pool of one still
/// works.
pub fn send_order(pool: &[String], avoid: Option<&str>) -> Vec<String> {
    use rand::seq::SliceRandom;
    let mut order: Vec<String> = pool.to_vec();
    order.shuffle(&mut rand::thread_rng());
    if order.len() > 1 {
        if let Some(avoid) = avoid {
            if let Some(pos) = order.iter().position(|u| u == avoid) {
                let last = order.remove(pos);
                order.push(last);
            }
        }
    }
    order
}

/// The host of a pool URL, for logs and the UI (never the whole URL in a toast).
pub fn host_of(url: &str) -> &str {
    let rest = url.strip_prefix("tcp://").or_else(|| url.strip_prefix("ssl://")).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(bracketed) = authority.strip_prefix('[') {
        return bracketed.split(']').next().unwrap_or(authority);
    }
    authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::check_broadcast_electrum_url;
    use wallet::Network;

    #[test]
    fn builtin_pool_is_onions_only_and_valid() {
        let main = default_pool(Network::Bitcoin);
        assert!(main.len() >= 10, "{main:?}");
        for url in &main {
            assert!(url.contains(".onion:"), "{url}");
            check_broadcast_electrum_url(url).unwrap();
            check_broadcast_electrum_url_for(url, Network::Bitcoin).unwrap();
        }
        assert!(default_pool(Network::Regtest).is_empty());
        assert_eq!(default_pool_source().len(), 40);
        // No duplicates.
        let mut sorted = main.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), main.len());
    }

    #[test]
    fn discovery_seeds_hold_the_pool_the_unverified_onions_and_the_crawl_seeds() {
        let seeds = discovery_seeds(Network::Bitcoin);
        let main = default_pool(Network::Bitcoin);
        assert!(seeds.len() > main.len(), "{} seeds, {} in the pool", seeds.len(), main.len());
        for url in &main {
            assert!(seeds.contains(url), "{url}");
        }
        for url in &seeds {
            assert!(url.starts_with("tcp://") || url.starts_with("ssl://"), "{url}");
            check_broadcast_electrum_url(url).unwrap_or_else(|e| panic!("{url}: {e}"));
        }
        let mut sorted = seeds.clone();
        sorted.dedup();
        assert_eq!(sorted.len(), seeds.len(), "no duplicates");
        // Test chains: the bundled onions only.
        assert_eq!(discovery_seeds(Network::Signet).len(), default_pool(Network::Signet).len());
        assert!(discovery_seeds(Network::Regtest).is_empty());
    }

    #[test]
    fn parse_pool_splits_validates_and_dedupes() {
        let text = "ssl://a.onion:50002\n tcp://b.example.org:50001 , ssl://a.onion:50002\n\n";
        let pool = parse_pool(text, Network::Signet).unwrap();
        assert_eq!(pool, vec!["ssl://a.onion:50002".to_string(), "tcp://b.example.org:50001".to_string()]);
        // R7a: the same list is refused on mainnet — the clearnet entry is named.
        let err = parse_pool(text, Network::Bitcoin).unwrap_err().to_string();
        assert!(err.contains("b.example.org") && err.contains(".onion"), "{err}");
        assert_eq!(parse_pool("ssl://a.onion:50002\ntcp://b.onion:50001", Network::Bitcoin).unwrap().len(), 2);
        assert!(parse_pool("", Network::Bitcoin).unwrap().is_empty());
        assert!(parse_pool("   \n", Network::Bitcoin).unwrap().is_empty());
        let err = parse_pool("ssl://a.onion:50002\ntcp://10.0.3.1:50001", Network::Signet).unwrap_err().to_string();
        assert!(err.contains("private"), "{err}");
        assert!(parse_pool("http://a.onion:1", Network::Signet).is_err());
        assert!(parse_pool("ssl://a<b.onion:1", Network::Signet).is_err());
        let many = (0..(MAX_POOL + 1)).map(|i| format!("tcp://s{i}.example.org:1")).collect::<Vec<_>>().join("\n");
        assert!(parse_pool(&many, Network::Signet).unwrap_err().to_string().contains("at most"));
    }

    #[test]
    fn send_order_avoids_the_previous_server_and_keeps_every_entry() {
        let pool: Vec<String> = ["tcp://a.onion:1", "tcp://b.onion:1", "tcp://c.onion:1"].iter().map(|s| s.to_string()).collect();
        for _ in 0..50 {
            let order = send_order(&pool, Some("tcp://b.onion:1"));
            assert_eq!(order.len(), 3);
            assert_ne!(order[0], "tcp://b.onion:1", "never first when there is a choice");
            assert_eq!(order.last().unwrap(), "tcp://b.onion:1");
            let mut s = order.clone(); s.sort();
            let mut p = pool.clone(); p.sort();
            assert_eq!(s, p);
        }
        // A pool of one still sends.
        let one = vec!["tcp://a.onion:1".to_string()];
        assert_eq!(send_order(&one, Some("tcp://a.onion:1")), one);
        assert!(send_order(&[], None).is_empty());
    }

    #[test]
    fn host_of_strips_scheme_and_port() {
        assert_eq!(host_of("ssl://abc.onion:50002"), "abc.onion");
        assert_eq!(host_of("tcp://[2001:db8::1]:50001"), "2001:db8::1");
        assert_eq!(host_of("tcp://host"), "host");
    }
}
