//! Finding `.onion` Electrum servers for the broadcast pool (D98, D99).
//!
//! The Electrum project's own list names only 14 onions for mainnet, and the first mainnet
//! run found 8 of them dead. Electrum servers know each other: every one answers
//! `server.peers.subscribe` with the peers it has heard from, and `server.features` names
//! its own hosts, onion included. A discovery starts from a set of seeds (the built-in pool,
//! every onion ever heard of, and clearnet servers — a clearnet seed is asked for its
//! peers through a Tor exit; nothing is ever sent to it), asks each reachable server for
//! its peers for a few rounds, keeps every `.onion` it hears of, and then verifies each
//! one the way the app's Connect step does ([`crate::probe_electrum`]: Electrum ping, the
//! genesis hash of THIS network, the tip). An onion that did not answer is asked once more
//! when `retry` is set — a Tor circuit that failed to build is not a dead server.
//!
//! Everything goes through the SOCKS proxy; no wallet data is involved and no connection
//! asks Tor for a circuit of its own (the same shared-circuit rule as a probe, D93 — these
//! contacts carry nothing worth isolating). Every connection is counted in the
//! [`crate::ledger`] like any other. This is the engine behind the `discover_onion_pool`
//! binary (which bakes the built-in pool) and the app's own "Find more servers" (D99).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use electrum_client::{Client, ConfigBuilder, ElectrumApi, Socks5Config};

use crate::backend::ChainBackend;
use crate::service::probe_electrum;

/// Per-connection timeout of a crawl step (the peers question). Longer than a probe's: a
/// clearnet seed behind a slow Tor exit is still worth hearing from.
const CRAWL_TIMEOUT_SECS: u64 = 25;

/// A server more than this many blocks behind the best tip a discovery saw is left out of
/// the pool it feeds: it "answers", but rejects or delays broadcasts (the first mainnet run
/// met one).
pub const TIP_SLACK_BLOCKS: u64 = 6;

/// Most onions taken from one server's answer, and in all, per discovery; and the longest a
/// discovery may run. A server can announce anything — thousands of made-up onions would
/// otherwise be crawled, verified and retried for hours through the user's Tor while every
/// directory check waits (D117, review 2026-10-30 PR #4).
pub const MAX_ONIONS_PER_SERVER: usize = 64;
pub const MAX_CANDIDATES: usize = 256;
pub const DISCOVERY_DEADLINE: Duration = Duration::from_secs(30 * 60);

/// What a discovery is asked to do.
#[derive(Debug, Clone)]
pub struct DiscoverOptions {
    /// The Tor SOCKS5 proxy, `host:port`. Every connection goes through it.
    pub socks: String,
    pub network: wallet::Network,
    /// Servers to ask first (`tcp://` / `ssl://` URLs; clearnet is fine as a seed).
    pub seeds: Vec<String>,
    /// How many times to ask the newly heard-of onions for THEIR peers.
    pub rounds: usize,
    /// Connections in flight at once (clamped to 1–64).
    pub concurrency: usize,
    /// Ask the onions that did not answer the verification once more.
    pub retry: bool,
}

/// One onion server a discovery verified — or tried to.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiscoveredServer {
    pub url: String,
    /// Where it was first heard of (`seed`, `peers of …`, `features of …`).
    pub from: String,
    /// `true` only when it answered Electrum RPC end to end AND its genesis header proved
    /// it is on this network ([`crate::ElectrumProbe::usable`]).
    pub usable: bool,
    pub version: Option<String>,
    pub tip_height: Option<u64>,
    pub genesis_ok: Option<bool>,
    pub detail: String,
    /// How many times it was asked before this answer (1 = first try).
    pub attempts: u32,
}

/// Everything one discovery found.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Discovery {
    pub network: String,
    /// Unix time the discovery finished.
    pub discovered_at: u64,
    pub seeds: usize,
    /// Distinct servers asked for their peers.
    pub servers_asked: usize,
    /// Every server asked (the audit trail names each one the app contacted).
    pub crawl_asked: Vec<String>,
    /// The ones that answered the question — kept so the next discovery can start from
    /// servers known to answer.
    pub crawl_answered: Vec<String>,
    pub onions_heard_of: usize,
    /// The reference tip: the lower median of the verified servers' tips (D117 — the
    /// highest was used, so one server reporting a made-up height pushed every honest one
    /// out of [`Discovery::within_tip`]).
    pub best_tip: u64,
    /// Verified onion servers, by URL.
    pub verified: Vec<DiscoveredServer>,
    /// The rest, with why.
    pub not_verified: Vec<DiscoveredServer>,
    pub took_secs: u64,
}

impl Discovery {
    /// The verified servers within [`TIP_SLACK_BLOCKS`] of the best tip seen — the ones a
    /// pool should be built from.
    /// A server more than [`TIP_SLACK_BLOCKS`] AHEAD of the reference is left out too: no
    /// honest server is that far ahead of the others.
    pub fn within_tip(&self) -> Vec<&DiscoveredServer> {
        self.verified
            .iter()
            .filter(|s| s.tip_height.is_some_and(|t| {
                t.saturating_add(TIP_SLACK_BLOCKS) >= self.best_tip && t <= self.best_tip.saturating_add(TIP_SLACK_BLOCKS)
            }))
            .collect()
    }
}

/// The lower median of the reported tips (0 when none): one or a few servers reporting a
/// made-up height cannot move it while most report the real one.
pub fn reference_tip(servers: &[DiscoveredServer]) -> u64 {
    let mut tips: Vec<u64> = servers.iter().filter_map(|s| s.tip_height).collect();
    tips.sort_unstable();
    tips.get(tips.len().saturating_sub(1) / 2).copied().unwrap_or(0)
}

/// Where a running discovery is, for a progress line.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Progress {
    Crawling { round: usize, rounds: usize, asking: usize, heard_of: usize },
    Verifying { total: usize, done: usize, retry: bool },
}

#[derive(Debug, Clone, Default)]
struct Candidate {
    tcp: Option<u16>,
    ssl: Option<u16>,
    /// Where it was first heard of.
    from: String,
}

impl Candidate {
    /// Plain TCP on an onion first (the rendezvous is already encrypted and authenticated
    /// by the address), TLS only when that is all the server offers.
    fn url(&self, host: &str) -> Option<String> {
        match (self.tcp, self.ssl) {
            (Some(p), _) => Some(format!("tcp://{host}:{p}")),
            (None, Some(p)) => Some(format!("ssl://{host}:{p}")),
            _ => None,
        }
    }
}

/// `host` of a `tcp://` / `ssl://` URL, lower-cased.
fn host_of(url: &str) -> Option<String> {
    let rest = url.strip_prefix("tcp://").or_else(|| url.strip_prefix("ssl://"))?;
    Some(rest.rsplit_once(':').map(|(h, _)| h).unwrap_or(rest).to_ascii_lowercase())
}

/// One crawl step: what `url` says about other servers and about itself.
fn crawl(url: &str, socks: &str, network: wallet::Network) -> Result<Vec<(String, Candidate)>, String> {
    let mut builder = ConfigBuilder::new()
        .timeout(Some(Duration::from_secs(CRAWL_TIMEOUT_SECS)))
        .socks5(Some(Socks5Config::new(socks.to_string())));
    if url.starts_with("ssl://") {
        // Discovery only: a seed's certificate is not what is being verified here.
        builder = builder.validate_domain(false);
    }
    let client = match Client::from_config(url, builder.build()) {
        Ok(c) => c,
        Err(e) => {
            crate::ledger::note(url, true, false, false);
            return Err(format!("connect: {e}"));
        }
    };
    let answered = client.ping();
    crate::ledger::note(url, true, false, answered.is_ok());
    answered.map_err(|e| format!("ping: {e}"))?;
    let mut found: Vec<(String, Candidate)> = Vec::new();
    // Peers: [[ip, host, ["v1.4", "s50002", "t50001", ...]], ...]
    if let Ok(peers) = client.raw_call("server.peers.subscribe", []) {
        for peer in peers.as_array().cloned().unwrap_or_default() {
            if let Some(hc) = peer_candidate(&peer, url, network) {
                found.push(hc);
            }
        }
    }
    // The server's own hosts: {"hosts": {"xyz.onion": {"tcp_port": 50001, "ssl_port": 50002}}}
    if let Ok(features) = client.raw_call("server.features", []) {
        if let Some(hosts) = features.get("hosts").and_then(|h| h.as_object()) {
            for (host, ports) in hosts {
                let host = host.to_ascii_lowercase();
                if is_onion_host(&host) {
                    let port = |k: &str| ports.get(k).and_then(|p| p.as_u64()).map(|p| p as u16).filter(|p| *p > 0);
                    found.push((host, Candidate { tcp: port("tcp_port"), ssl: port("ssl_port"), from: format!("features of {url}") }));
                }
            }
        }
    }
    // One server's answer is worth at most this many onions (D117).
    found.truncate(MAX_ONIONS_PER_SERVER);
    Ok(found)
}

/// One `server.peers.subscribe` entry, `[ip, host, ["v1.4", "s50002", "t50001", …]]`, as an
/// onion candidate. A bare `t` / `s` means the network's default port (ElectrumX leaves the
/// port out when it is the default — D117: such peers were dropped); known on mainnet
/// (50001 / 50002) only, so on a test network a bare entry still says nothing.
fn peer_candidate(peer: &serde_json::Value, url: &str, network: wallet::Network) -> Option<(String, Candidate)> {
    let host = peer.get(1).and_then(|h| h.as_str()).unwrap_or("").to_ascii_lowercase();
    if !is_onion_host(&host) {
        return None;
    }
    let defaults = (network == wallet::Network::Bitcoin).then_some((50001u16, 50002u16));
    let mut c = Candidate { from: format!("peers of {url}"), ..Default::default() };
    for f in peer.get(2).and_then(|f| f.as_array()).cloned().unwrap_or_default() {
        let f = f.as_str().unwrap_or("");
        let port = |rest: &str, default: Option<u16>| if rest.is_empty() { default } else { rest.parse().ok() };
        if let Some(rest) = f.strip_prefix('t') {
            c.tcp = c.tcp.or(port(rest, defaults.map(|d| d.0)));
        } else if let Some(rest) = f.strip_prefix('s') {
            c.ssl = c.ssl.or(port(rest, defaults.map(|d| d.1)));
        }
    }
    Some((host, c))
}

/// A v3 onion hostname and nothing else: 56 base32 characters and `.onion`. Peers lists
/// carry whatever a server announced; a name that is not an onion address cannot be
/// rendezvoused with and must not enter a pool.
fn is_onion_host(host: &str) -> bool {
    match host.strip_suffix(".onion") {
        Some(label) => label.len() == 56 && label.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)),
        None => false,
    }
}

/// Run `work` over `items` on `concurrency` threads; results in no particular order.
/// `done` is called after each item with the count finished so far (progress).
fn parallel<T: Send, R: Send>(
    items: Vec<T>,
    concurrency: usize,
    work: impl Fn(T) -> R + Sync,
    done: &(dyn Fn(usize) + Sync),
) -> Vec<R> {
    let queue = Mutex::new(items);
    let results = Mutex::new(Vec::new());
    let finished = Mutex::new(0usize);
    std::thread::scope(|scope| {
        for _ in 0..concurrency.clamp(1, 64) {
            scope.spawn(|| loop {
                let next = queue.lock().unwrap().pop();
                let Some(item) = next else { break };
                let r = work(item);
                results.lock().unwrap().push(r);
                let n = {
                    let mut f = finished.lock().unwrap();
                    *f += 1;
                    *f
                };
                done(n);
            });
        }
    });
    results.into_inner().unwrap_or_default()
}

/// Run one discovery (blocking; a few minutes over Tor). `progress` is called as phases
/// advance — the app shows it, the binary prints it.
pub fn discover(opts: &DiscoverOptions, progress: &(dyn Fn(Progress) + Sync)) -> Discovery {
    let started = Instant::now();
    let deadline = started + DISCOVERY_DEADLINE;
    let late = || Instant::now() >= deadline;
    let socks = opts.socks.clone();
    let network = opts.network;
    let concurrency = opts.concurrency.clamp(1, 64);

    let mut to_crawl: BTreeSet<String> = opts.seeds.iter().cloned().collect();
    let mut known: BTreeMap<String, Candidate> = BTreeMap::new();
    for url in &to_crawl {
        if let Some(host) = host_of(url) {
            if is_onion_host(&host) {
                let port: Option<u16> = url.rsplit_once(':').and_then(|(_, p)| p.parse().ok());
                let c = known.entry(host).or_insert_with(|| Candidate { from: "seed".into(), ..Default::default() });
                if url.starts_with("ssl://") { c.ssl = c.ssl.or(port) } else { c.tcp = c.tcp.or(port) }
            }
        }
    }
    let seeds = to_crawl.len();
    let mut crawled: BTreeSet<String> = BTreeSet::new();
    let mut crawl_answered: BTreeSet<String> = BTreeSet::new();
    let rounds = opts.rounds.max(1);
    for round in 1..=rounds {
        let batch: Vec<String> = to_crawl.iter().filter(|u| !crawled.contains(*u)).cloned().collect();
        if batch.is_empty() {
            break;
        }
        progress(Progress::Crawling { round, rounds, asking: batch.len(), heard_of: known.len() });
        let socks_c = &socks;
        let results = parallel(batch.clone(), concurrency, |url: String| {
            if late() {
                return (url, Err("not asked: the discovery reached its time limit".to_string()));
            }
            (url.clone(), crawl(&url, socks_c, network))
        }, &|_| {});
        crawled.extend(batch);
        for (url, result) in results {
            if let Ok(found) = result {
                crawl_answered.insert(url);
                for (host, c) in found {
                    // A cap on everything heard of (D117): what is already known can still
                    // gain a port, nothing new is taken past it.
                    if !known.contains_key(&host) && known.len() >= MAX_CANDIDATES {
                        continue;
                    }
                    let entry = known.entry(host.clone()).or_insert_with(|| Candidate { from: c.from.clone(), ..Default::default() });
                    entry.tcp = entry.tcp.or(c.tcp);
                    entry.ssl = entry.ssl.or(c.ssl);
                    if let Some(u) = entry.url(&host) {
                        to_crawl.insert(u);
                    }
                }
            }
        }
    }

    // Verify every onion the way the Connect step does; ask the silent ones once more.
    let candidates: Vec<(String, String)> = known
        .iter()
        .filter_map(|(host, c)| c.url(host).map(|u| (u, c.from.clone())))
        .collect();
    let total = candidates.len();
    let verify = |batch: Vec<(String, String)>, attempt: u32, retry: bool| -> Vec<DiscoveredServer> {
        let n = batch.len();
        progress(Progress::Verifying { total: n, done: 0, retry });
        parallel(
            batch,
            concurrency,
            |(url, from): (String, String)| {
                if late() {
                    return DiscoveredServer {
                        url, from, usable: false, version: None, tip_height: None, genesis_ok: Some(false),
                        detail: "not asked: the discovery reached its time limit".into(), attempts: attempt,
                    };
                }
                let backend = ChainBackend::tor_default(url.clone()).with_socks5(socks.clone());
                let p = probe_electrum(&backend, network);
                DiscoveredServer {
                    url, from, usable: p.usable(), version: p.server_version, tip_height: p.tip_height,
                    genesis_ok: p.genesis_ok, detail: p.detail, attempts: attempt,
                }
            },
            &|done| progress(Progress::Verifying { total: n, done, retry }),
        )
    };
    let mut results = verify(candidates, 1, false);
    if opts.retry && !late() {
        // A second try only for servers that gave NO network evidence — a wrong-network
        // answer is final.
        let silent: Vec<(String, String)> = results
            .iter()
            .filter(|s| !s.usable && s.genesis_ok.is_none())
            .map(|s| (s.url.clone(), s.from.clone()))
            .collect();
        if !silent.is_empty() {
            let again = verify(silent, 2, true);
            for s in again {
                if let Some(slot) = results.iter_mut().find(|r| r.url == s.url) {
                    *slot = s;
                }
            }
        }
    }
    let (mut verified, mut not_verified): (Vec<_>, Vec<_>) = results.into_iter().partition(|s| s.usable);
    verified.sort_by(|a, b| a.url.cmp(&b.url));
    not_verified.sort_by(|a, b| a.url.cmp(&b.url));
    let best_tip = reference_tip(&verified);
    debug_assert_eq!(verified.len() + not_verified.len(), total);
    Discovery {
        network: format!("{network:?}").to_lowercase(),
        discovered_at: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        seeds,
        servers_asked: crawled.len(),
        crawl_asked: crawled.into_iter().collect(),
        crawl_answered: crawl_answered.into_iter().collect(),
        onions_heard_of: known.len(),
        best_tip,
        verified,
        not_verified,
        took_secs: started.elapsed().as_secs(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_v3_onion_names_count() {
        let v3 = format!("{}.onion", "a".repeat(56));
        assert!(is_onion_host(&v3));
        assert!(is_onion_host(&format!("{}.onion", "abcdefghijklmnopqrstuvwxyz234567".repeat(2).chars().take(56).collect::<String>())));
        assert!(!is_onion_host("electrums3lojbuj.onion"), "a v2 onion cannot be reached any more");
        assert!(!is_onion_host(&format!("{}.onion", "A".repeat(56))), "upper case is not base32 here");
        assert!(!is_onion_host(&format!("{}.onion", "1".repeat(56))), "0, 1, 8, 9 are not base32");
        assert!(!is_onion_host("example.org"));
        assert!(!is_onion_host(""));
    }

    #[test]
    fn candidates_prefer_plain_tcp_and_need_a_port() {
        let both = Candidate { tcp: Some(50001), ssl: Some(50002), from: String::new() };
        assert_eq!(both.url("x.onion").as_deref(), Some("tcp://x.onion:50001"));
        let ssl_only = Candidate { tcp: None, ssl: Some(50002), from: String::new() };
        assert_eq!(ssl_only.url("x.onion").as_deref(), Some("ssl://x.onion:50002"));
        assert_eq!(Candidate::default().url("x.onion"), None);
        assert_eq!(host_of("ssl://ABC.onion:50002").as_deref(), Some("abc.onion"));
        assert_eq!(host_of("http://abc.onion:1"), None);
    }

    #[test]
    fn within_tip_keeps_servers_near_the_best_tip() {
        let row = |url: &str, tip: Option<u64>| DiscoveredServer {
            url: url.into(), from: "seed".into(), usable: true, version: None, tip_height: tip,
            genesis_ok: Some(true), detail: String::new(), attempts: 1,
        };
        let d = Discovery {
            network: "bitcoin".into(), discovered_at: 0, seeds: 0, servers_asked: 0, crawl_asked: vec![], crawl_answered: vec![],
            onions_heard_of: 3, best_tip: 900_000,
            verified: vec![row("tcp://a.onion:1", Some(900_000)), row("tcp://b.onion:1", Some(899_994)), row("tcp://c.onion:1", Some(899_993)), row("tcp://d.onion:1", None)],
            not_verified: vec![], took_secs: 0,
        };
        let kept: Vec<&str> = d.within_tip().iter().map(|s| s.url.as_str()).collect();
        assert_eq!(kept, vec!["tcp://a.onion:1", "tcp://b.onion:1"], "6 behind stays, 7 behind and no tip go");
    }

    /// D117: one server reporting a made-up height neither moves the reference nor pushes
    /// the honest servers out; it is left out itself (review 2026-10-30, PR #4).
    #[test]
    fn a_made_up_tip_does_not_push_honest_servers_out() {
        let row = |url: &str, tip: Option<u64>| DiscoveredServer {
            url: url.into(), from: "seed".into(), usable: true, version: None, tip_height: tip,
            genesis_ok: Some(true), detail: String::new(), attempts: 1,
        };
        let verified = vec![
            row("tcp://a.onion:1", Some(900_000)), row("tcp://b.onion:1", Some(900_001)),
            row("tcp://c.onion:1", Some(899_999)), row("tcp://liar.onion:1", Some(u64::MAX)),
        ];
        let best_tip = reference_tip(&verified);
        assert_eq!(best_tip, 900_000);
        let d = Discovery {
            network: "bitcoin".into(), discovered_at: 0, seeds: 0, servers_asked: 0, crawl_asked: vec![], crawl_answered: vec![],
            onions_heard_of: 4, best_tip, verified, not_verified: vec![], took_secs: 0,
        };
        let kept: Vec<&str> = d.within_tip().iter().map(|s| s.url.as_str()).collect();
        assert_eq!(kept, vec!["tcp://a.onion:1", "tcp://b.onion:1", "tcp://c.onion:1"]);
        assert_eq!(reference_tip(&[]), 0);
    }

    /// D117: a bare `t` / `s` is the default port on mainnet; elsewhere it says nothing; a
    /// name that is not a v3 onion is never a candidate (review 2026-10-30, PR #4).
    #[test]
    fn a_peer_on_the_default_port_is_kept() {
        let onion = format!("{}.onion", "a".repeat(56));
        let peer = serde_json::json!(["1.2.3.4", onion, ["v1.4", "s", "t"]]);
        let (host, c) = peer_candidate(&peer, "tcp://seed:1", wallet::Network::Bitcoin).unwrap();
        assert_eq!((host.as_str(), c.tcp, c.ssl), (onion.as_str(), Some(50001), Some(50002)));
        let explicit = serde_json::json!(["1.2.3.4", onion, ["t50011"]]);
        assert_eq!(peer_candidate(&explicit, "u", wallet::Network::Bitcoin).unwrap().1.tcp, Some(50011));
        assert_eq!(peer_candidate(&peer, "u", wallet::Network::Testnet).unwrap().1.url(&onion), None);
        assert!(peer_candidate(&serde_json::json!(["1.2.3.4", "example.org", ["t"]]), "u", wallet::Network::Bitcoin).is_none());
    }

    #[test]
    fn parallel_runs_every_item_and_reports_progress() {
        let seen = Mutex::new(Vec::new());
        let out = parallel((0..20).collect(), 4, |i: i32| i * 2, &|n| seen.lock().unwrap().push(n));
        let mut out = out;
        out.sort();
        assert_eq!(out, (0..20).map(|i| i * 2).collect::<Vec<_>>());
        let mut progress = seen.into_inner().unwrap();
        progress.sort();
        assert_eq!(progress, (1..=20).collect::<Vec<_>>());
    }

    #[test]
    fn a_discovery_with_no_seeds_and_no_proxy_finishes_empty() {
        // Nothing to ask, nothing to verify: no connection is attempted at all.
        let d = discover(
            &DiscoverOptions { socks: "127.0.0.1:1".into(), network: wallet::Network::Regtest, seeds: vec![], rounds: 3, concurrency: 4, retry: true },
            &|_| {},
        );
        assert_eq!((d.seeds, d.servers_asked, d.onions_heard_of), (0, 0, 0));
        assert!(d.verified.is_empty() && d.not_verified.is_empty() && d.crawl_answered.is_empty());
        assert_eq!(d.network, "regtest");
    }
}
