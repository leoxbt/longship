//! Explicit, local/LAN-only node detection (`POST /api/chain/detect`).
//!
//! Never runs automatically on boot or vault open. Every candidate host is verified
//! post-DNS to resolve exclusively to loopback, RFC 1918 private, IPv6 ULA (`fc00::/7`),
//! or link-local (`fe80::/10`, `169.254.0.0/16`) addresses before any socket connect.
//! Public IPs and `.onion` hosts are rejected unconditionally. Probes send zero wallet
//! data (`server.version` for Electrum, `GET /api/blocks/tip/height` for Mempool/Esplora)
//! and never mutate saved vault settings.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

/// Default per-target probe timeout (~800 ms; total wall-clock budget < 2 s).
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(800);

/// What kind of local service a candidate represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CandidateKind {
    Electrum,
    Explorer,
}

/// Which UI setup preset a candidate corresponds to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CandidatePreset {
    Startos,
    Umbrel,
    Localhost,
    Lan,
}

/// One target to probe during local/LAN node detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectTarget {
    pub kind: CandidateKind,
    pub preset: CandidatePreset,
    pub label: String,
    pub host: String,
    pub port: u16,
}

/// One reachable local/LAN candidate returned by detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectedCandidate {
    pub kind: CandidateKind,
    pub preset: CandidatePreset,
    pub label: String,
    pub url: String,
    pub local: bool,
    pub note: String,
    /// The address a browser opens for this explorer. Equals `url` except where only the
    /// server can use that one: the StartOS Mempool, whose `url` is the container bridge, has
    /// `--startos-mempool-link` here, or null when the wrapper gave none; a Mempool on the
    /// computer the Docker version runs on has a `localhost` address. Null for a node.
    pub link_url: Option<String>,
}

/// One local/LAN target that detection tried to reach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TriedTarget {
    pub kind: CandidateKind,
    pub preset: CandidatePreset,
    pub label: String,
    pub address: String,
    pub answered: bool,
}

/// Detection result payload for `POST /api/chain/detect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectReport {
    pub candidates: Vec<DetectedCandidate>,
    pub tried: Vec<TriedTarget>,
    pub probed_ms: u64,
    /// The process runs as a StartOS service (`--startos`).
    pub startos: bool,
}

/// Inputs for building the candidate target list.
#[derive(Debug, Clone)]
pub struct DetectConfig {
    pub network: wallet::Network,
    pub electrum_local: bool,
    pub electrum_url: Option<String>,
    /// The box's node at the address it has now, when the vault saved another port of it
    /// (`AppState::offered_node`); tried beside the saved one.
    pub offered_url: Option<String>,
    pub host_hint: Option<String>,
    pub timeout: Duration,
    /// `Some` when the process runs as a StartOS service (`--startos`): only the saved own
    /// node, the one offered and the Mempool the wrapper named are tried, none of the fixed targets.
    pub startos: Option<crate::state::StartosBoot>,
    /// In the Docker version the user's computer is tried by its Docker name.
    pub place: chain::Place,
}

/// True iff `ip` is strictly local or private:
/// - IPv4 loopback (`127.0.0.0/8`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`),
///   or link-local (`169.254.0.0/16`).
/// - IPv6 loopback (`::1`), ULA (`fc00::/7`), link-local (`fe80::/10`), or an IPv4-mapped
///   IPv6 address whose IPv4 address satisfies the rule above.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || v4.is_private() || v4.is_link_local();
            }
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

fn is_onion_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    trimmed == "onion" || trimmed.ends_with(".onion")
}

/// Post-DNS guard: unconditionally rejects `.onion` hosts, empty address lists, and any
/// resolution containing a non-private/public IP. Returns the verified socket addresses
/// safe to connect to directly (without re-resolving DNS).
pub fn verify_resolved_private_addrs(
    host: &str,
    addrs: &[SocketAddr],
) -> Result<Vec<SocketAddr>, &'static str> {
    if is_onion_host(host) {
        return Err("onion hosts are never probed");
    }
    if addrs.is_empty() {
        return Err("host resolved to no addresses");
    }
    if !addrs.iter().all(|a| is_private_ip(a.ip())) {
        return Err("host resolved to a non-private address");
    }
    Ok(addrs.to_vec())
}

/// Parse one newline-terminated Electrum `server.version` JSON-RPC response line into the
/// server software string (e.g. `"electrs/0.10.0"`).
pub fn parse_electrum_version_response(line: &str) -> Result<String, &'static str> {
    let val: serde_json::Value =
        serde_json::from_str(line.trim()).map_err(|_| "invalid JSON-RPC response")?;
    let obj = val.as_object().ok_or("JSON-RPC response is not an object")?;
    if obj.get("error").is_some_and(|e| !e.is_null()) {
        return Err("Electrum returned an error");
    }
    let result = obj.get("result").ok_or("missing result field")?;
    let raw = match result {
        serde_json::Value::Array(items) => items
            .first()
            .and_then(|v| v.as_str())
            .ok_or("empty or non-string server.version result")?,
        serde_json::Value::String(s) => s.as_str(),
        _ => return Err("unexpected server.version result type"),
    };
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect::<String>()
        .trim()
        .to_string();
    if clean.is_empty() {
        return Err("empty Electrum version banner");
    }
    Ok(clean)
}

/// Parse an HTTP response to `GET /api/blocks/tip/height` and return the tip height if the
/// status is HTTP 200 and the body is a valid non-negative integer.
pub fn parse_mempool_tip_height(response: &str) -> Result<u64, &'static str> {
    let (head, body) = response
        .split_once("\r\n\r\n")
        .or_else(|| response.split_once("\n\n"))
        .ok_or("missing HTTP header terminator")?;
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("missing HTTP status line")?;
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().ok_or("missing HTTP version")?;
    if !(proto == "HTTP/1.0" || proto == "HTTP/1.1") {
        return Err("unexpected HTTP version");
    }
    let code = parts.next().ok_or("missing HTTP status code")?;
    if code != "200" {
        return Err("non-200 HTTP status");
    }
    let chunked = lines.any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let payload = if chunked {
        decode_first_chunk(body).ok_or("invalid chunked body")?
    } else {
        body
    };
    let trimmed = payload.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err("tip height body is not a non-negative integer");
    }
    trimmed.parse::<u64>().map_err(|_| "tip height overflow")
}

fn decode_first_chunk(body: &str) -> Option<&str> {
    let (size_line, rest) = body.split_once("\r\n").or_else(|| body.split_once('\n'))?;
    let size_hex = size_line.split(';').next()?.trim();
    let len = usize::from_str_radix(size_hex, 16).ok()?;
    rest.get(..len)
}

/// Maximum bytes read from a single Electrum or HTTP probe response.
const MAX_PROBE_BYTES: usize = 4096;

/// Electrum `server.version` handshake — carries zero wallet data.
const ELECTRUM_VERSION_REQ: &[u8] =
    b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.version\",\"params\":[\"longship\",\"1.4\"]}\n";

fn default_localhost_electrum_port(network: wallet::Network) -> u16 {
    match network {
        wallet::Network::Signet => 60601,
        wallet::Network::Regtest => 60401,
        wallet::Network::Bitcoin | wallet::Network::Testnet => 50001,
        _ => 50001,
    }
}

fn parse_tcp_electrum_host_port(url: &str) -> Option<(String, u16)> {
    let rest = url.trim().strip_prefix("tcp://")?;
    let authority = rest.split('/').next()?;
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed.split_once(']')?;
        let port: u16 = after.strip_prefix(':')?.parse().ok()?;
        let host = sanitize_host(host)?;
        return Some((host, port));
    }
    let (host, port_str) = authority.rsplit_once(':')?;
    let port: u16 = port_str.parse().ok()?;
    let host = sanitize_host(host)?;
    Some((host, port))
}

fn sanitize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if is_onion_host(unbracketed) {
        return None;
    }
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if !is_private_ip(ip) {
            return None;
        }
        return Some(ip.to_string());
    }
    let lower = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 253 || is_onion_host(&lower) {
        return None;
    }
    let valid = lower.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    valid.then_some(lower)
}

/// `--startos-mempool`: where the server reaches the StartOS Mempool service over the
/// container bridge. Plain `http://` to a private or loopback IP literal, or to
/// `startos.internal:<port>` (its addresses are checked at each connection), the instance root
/// only. Returns the normalised address (`http://host:port`, no trailing slash).
pub fn check_startos_mempool_url(raw: &str) -> Result<String, String> {
    let (host, port) = parse_startos_mempool_url(raw)?;
    Ok(format!("http://{}", format_host_port(&host, port)))
}

/// The one reading of a `--startos-mempool` value: its host and port, or why it is refused.
fn parse_startos_mempool_url(raw: &str) -> Result<(String, u16), String> {
    let url = raw.trim();
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("'{url}' must start with http:// (the StartOS bridge is plain HTTP, e.g. http://10.0.3.1:49720)"))?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) || authority.chars().any(char::is_whitespace) {
        return Err(format!("'{url}' must be just http://ip[:port], with no path, credentials, query or fragment"));
    }
    if let Some(port) = chain::HostName::StartOs.port(authority) {
        return Ok((chain::STARTOS_HOST.to_string(), port));
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed.split_once(']').ok_or_else(|| format!("'{url}' has an unclosed '['"))?;
        let port = match after.strip_prefix(':') {
            Some(port) => Some(port),
            None if after.is_empty() => None,
            None => return Err(format!("'{url}' has text after ']' that is not a port")),
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host == chain::STARTOS_HOST {
        return Err(format!("'{url}' must be http://{}:port, with the port StartOS assigned", chain::STARTOS_HOST));
    }
    let port: u16 = match port {
        Some(p) => p.parse().map_err(|_| format!("'{url}' has a port that is not a number"))?,
        None => 80,
    };
    let ip: IpAddr = host
        .parse()
        .map_err(|_| format!("'{host}' is neither an IP address nor {}: use the address StartOS gives the service (e.g. http://10.0.3.1:49720)", chain::STARTOS_HOST))?;
    if !is_private_ip(ip) {
        return Err(format!("'{host}' is a public address: only a private or loopback IP is accepted"));
    }
    Ok((ip.to_string(), port))
}

/// Build the ordered, deduplicated list of local/LAN probe targets for `config`.
pub fn build_targets(config: &DetectConfig) -> Vec<DetectTarget> {
    let mut targets = Vec::new();
    let mut seen: HashSet<(CandidateKind, String, u16)> = HashSet::new();

    let docker = config.place == chain::Place::DockerVersion;
    let mut push = |kind: CandidateKind, preset: CandidatePreset, label: &str, host: String, port: u16| {
        // In the Docker version loopback is the container's own.
        if docker && chain::is_loopback_host(&host) {
            return;
        }
        if seen.insert((kind, host.to_ascii_lowercase(), port)) {
            targets.push(DetectTarget {
                kind,
                preset,
                label: label.to_string(),
                host,
                port,
            });
        }
    };

    // 1. The saved own node, when `electrum_local` is active, and the address the box's node
    //    has now when that one is offered.
    let saved = config.electrum_url.as_deref().filter(|_| config.electrum_local);
    for url in saved.into_iter().chain(config.offered_url.as_deref()) {
        if let Some((host, port)) = parse_tcp_electrum_host_port(url) {
            let (preset, label) = if chain::is_startos_host(&host) {
                (CandidatePreset::Startos, "StartOS")
            } else {
                (CandidatePreset::Localhost, "Your node")
            };
            push(CandidateKind::Electrum, preset, label, host, port);
        }
    }

    // On StartOS nothing else can answer from inside the container: the Mempool the wrapper
    // named, and none of the fixed targets.
    if let Some(startos) = config.startos.as_ref() {
        if let Some((host, port)) = startos.mempool.as_deref().and_then(|url| parse_startos_mempool_url(url).ok()) {
            // The same service the price setting names: one label, owned by the price source.
            push(CandidateKind::Explorer, CandidatePreset::Startos, &chain::price::PriceSource::StartosMempool.label(), host, port);
        }
        return targets;
    }

    // Distinct private/LAN host hint (ignoring public IPs, `.onion`, and built-in hosts).
    let distinct_hint = config
        .host_hint
        .as_deref()
        .and_then(sanitize_host)
        .filter(|h| h != "127.0.0.1" && h != "localhost" && h != "umbrel.local");
    let hint_is_loopback = distinct_hint
        .as_deref()
        .and_then(|h| h.parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    let hint_preset = if hint_is_loopback {
        CandidatePreset::Localhost
    } else {
        CandidatePreset::Lan
    };

    // 2. Electrum TCP targets: network-matched localhost, umbrel.local, and distinct host_hint.
    //    The Docker version reaches its computer by name, for a node and for a Mempool, and
    //    `umbrel.local` may not resolve there.
    if docker {
        push(
            CandidateKind::Electrum,
            CandidatePreset::Localhost,
            "This computer",
            chain::DOCKER_HOST.into(),
            default_localhost_electrum_port(config.network),
        );
        for port in [3006, 4080] {
            push(
                CandidateKind::Explorer,
                CandidatePreset::Localhost,
                "Mempool on this computer",
                chain::DOCKER_HOST.into(),
                port,
            );
        }
        return targets;
    }
    push(
        CandidateKind::Electrum,
        CandidatePreset::Localhost,
        "This machine",
        "127.0.0.1".into(),
        default_localhost_electrum_port(config.network),
    );
    push(
        CandidateKind::Electrum,
        CandidatePreset::Umbrel,
        "Umbrel",
        "umbrel.local".into(),
        50001,
    );
    if let Some(hint) = distinct_hint.as_ref() {
        push(
            CandidateKind::Electrum,
            hint_preset,
            "This machine",
            hint.clone(),
            50001,
        );
    }

    // 3. Mempool / Esplora HTTP targets: umbrel.local:3006, localhost:3006/4080, host_hint:3006/4080.
    push(
        CandidateKind::Explorer,
        CandidatePreset::Umbrel,
        "Umbrel mempool",
        "umbrel.local".into(),
        3006,
    );
    push(
        CandidateKind::Explorer,
        CandidatePreset::Localhost,
        "Local mempool",
        "127.0.0.1".into(),
        3006,
    );
    push(
        CandidateKind::Explorer,
        CandidatePreset::Localhost,
        "Local mempool",
        "127.0.0.1".into(),
        4080,
    );
    if let Some(hint) = distinct_hint {
        push(
            CandidateKind::Explorer,
            hint_preset,
            "Local mempool",
            hint.clone(),
            3006,
        );
        push(
            CandidateKind::Explorer,
            hint_preset,
            "Local mempool",
            hint,
            4080,
        );
    }

    targets
}

enum ResolveError {
    /// Refused before any connection (`.onion`, public IP literal, or DNS returned a non-private IP).
    Refused,
    /// Name did not resolve (DNS error or empty resolution).
    Unresolved,
}

fn unbracket_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_refused_before_dns(host: &str) -> bool {
    if is_onion_host(host) {
        return true;
    }
    if let Ok(ip) = unbracket_host(host).parse::<IpAddr>() {
        return !is_private_ip(ip);
    }
    false
}

async fn resolve_verified_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, ResolveError> {
    if is_refused_before_dns(host) {
        return Err(ResolveError::Refused);
    }
    if let Ok(ip) = unbracket_host(host).parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| ResolveError::Unresolved)?
        .collect();
    if resolved.is_empty() {
        return Err(ResolveError::Unresolved);
    }
    let mut verified =
        verify_resolved_private_addrs(host, &resolved).map_err(|_| ResolveError::Refused)?;
    // Prefer IPv4 first when a host resolves to both IPv4 and IPv6 (e.g. `localhost`).
    verified.sort_by_key(|a| !a.is_ipv4());
    Ok(verified)
}

async fn connect_first_verified(addrs: &[SocketAddr]) -> Option<(TcpStream, SocketAddr)> {
    for &addr in addrs {
        if let Ok(stream) = TcpStream::connect(addr).await {
            return Some((stream, addr));
        }
    }
    None
}

async fn read_line_capped(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.contains(&b'\n') || buf.len() >= MAX_PROBE_BYTES {
            break;
        }
    }
    let line_end = buf.iter().position(|&b| b == b'\n').unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..line_end]).into_owned())
}

async fn read_http_capped(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        let remaining = MAX_PROBE_BYTES.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..n.min(remaining)]);
        if buf.len() >= MAX_PROBE_BYTES {
            break;
        }
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The address a found node is offered at: the one that was connected to, except an accepted
/// name (`chain::HostName`), which is offered as the vault saves it.
pub fn electrum_candidate_url(target_host: &str, addr: SocketAddr) -> String {
    if chain::HostName::of(target_host).is_some() {
        return format!("tcp://{target_host}:{}", addr.port());
    }
    match addr.ip() {
        IpAddr::V4(v4) => format!("tcp://{v4}:{}", addr.port()),
        IpAddr::V6(v6) => format!("tcp://[{v6}]:{}", addr.port()),
    }
}

/// The two addresses of a found explorer: the one longship asks and the one a browser opens.
/// They differ for the computer the Docker version runs on, whose name only containers know.
pub fn explorer_candidate_urls(target_host: &str, connected: SocketAddr) -> (String, String) {
    if chain::HostName::of(target_host) == Some(chain::HostName::Docker) {
        let port = connected.port();
        return (format!("http://{target_host}:{port}"), format!("http://localhost:{port}"));
    }
    let url = format_explorer_url(target_host, connected);
    (url.clone(), url)
}

fn format_explorer_url(target_host: &str, connected: SocketAddr) -> String {
    let lower = target_host.to_ascii_lowercase();
    let keep_host = lower == "localhost"
        || lower.ends_with(".local")
        || target_host.parse::<IpAddr>().is_ok();
    if keep_host {
        format!("http://{}", format_host_port(target_host, connected.port()))
    } else {
        let ip_str = connected.ip().to_string();
        format!("http://{}", format_host_port(&ip_str, connected.port()))
    }
}

fn format_thousands(n: u64) -> String {
    let digits = n.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len.saturating_sub(1) / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (len - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

enum ProbeOutcome {
    Refused,
    NoAnswer,
    Answered(DetectedCandidate),
}

async fn probe_one(target: DetectTarget) -> ProbeOutcome {
    let addrs = match resolve_verified_addrs(&target.host, target.port).await {
        Ok(addrs) => addrs,
        Err(ResolveError::Refused) => return ProbeOutcome::Refused,
        Err(ResolveError::Unresolved) => return ProbeOutcome::NoAnswer,
    };
    let Some((mut stream, connected)) = connect_first_verified(&addrs).await else {
        return ProbeOutcome::NoAnswer;
    };
    match target.kind {
        CandidateKind::Electrum => {
            if stream.write_all(ELECTRUM_VERSION_REQ).await.is_err() {
                return ProbeOutcome::NoAnswer;
            }
            let Some(line) = read_line_capped(&mut stream).await else {
                return ProbeOutcome::NoAnswer;
            };
            let Ok(banner) = parse_electrum_version_response(&line) else {
                return ProbeOutcome::NoAnswer;
            };
            let url = electrum_candidate_url(&target.host, connected);
            let ip_text = connected.ip().to_string();
            let note = if unbracket_host(&target.host).eq_ignore_ascii_case(&ip_text)
                || target.host.eq_ignore_ascii_case("localhost")
                || chain::is_startos_host(&target.host)
                || chain::HostName::of(&target.host).is_some()
            {
                banner
            } else {
                format!("{banner} · {}", target.host)
            };
            ProbeOutcome::Answered(DetectedCandidate {
                kind: CandidateKind::Electrum,
                preset: target.preset,
                label: target.label,
                url,
                local: true,
                note,
                link_url: None,
            })
        }
        CandidateKind::Explorer => {
            let host_header = format_host_port(&target.host, target.port);
            let req = format!(
                "GET /api/blocks/tip/height HTTP/1.0\r\nHost: {host_header}\r\nAccept: text/plain\r\nConnection: close\r\n\r\n"
            );
            if stream.write_all(req.as_bytes()).await.is_err() {
                return ProbeOutcome::NoAnswer;
            }
            let Some(resp) = read_http_capped(&mut stream).await else {
                return ProbeOutcome::NoAnswer;
            };
            let Ok(height) = parse_mempool_tip_height(&resp) else {
                return ProbeOutcome::NoAnswer;
            };
            let (url, link) = explorer_candidate_urls(&target.host, connected);
            ProbeOutcome::Answered(DetectedCandidate {
                kind: CandidateKind::Explorer,
                preset: target.preset,
                label: target.label,
                link_url: Some(link),
                url,
                local: true,
                note: format!("block {}", format_thousands(height)),
            })
        }
    }
}

/// Probe `targets` concurrently with `timeout` per target, enforcing the post-DNS private
/// IP guard on every target, recording every tried target in order, and deduplicating
/// reachable candidates by URL.
pub async fn detect_targets(targets: Vec<DetectTarget>, timeout: Duration) -> DetectReport {
    let started = Instant::now();
    let mut set = JoinSet::new();
    for (idx, target) in targets.into_iter().enumerate() {
        if is_refused_before_dns(&target.host) {
            continue;
        }
        set.spawn(async move {
            let tried_meta = TriedTarget {
                kind: target.kind,
                preset: target.preset,
                label: target.label.clone(),
                address: format_host_port(&target.host, target.port),
                answered: false,
            };
            let outcome = tokio::time::timeout(timeout, probe_one(target))
                .await
                .unwrap_or(ProbeOutcome::NoAnswer);
            (idx, tried_meta, outcome)
        });
    }

    let mut ordered: Vec<(usize, TriedTarget, ProbeOutcome)> = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(item) = res {
            ordered.push(item);
        }
    }
    ordered.sort_by_key(|(idx, _, _)| *idx);

    let mut seen_urls = HashSet::new();
    let mut candidates = Vec::new();
    let mut tried = Vec::new();
    for (_, mut entry, outcome) in ordered {
        match outcome {
            ProbeOutcome::Refused => {}
            ProbeOutcome::NoAnswer => {
                entry.answered = false;
                tried.push(entry);
            }
            ProbeOutcome::Answered(cand) => {
                entry.answered = true;
                tried.push(entry);
                if seen_urls.insert(cand.url.clone()) {
                    candidates.push(cand);
                }
            }
        }
    }

    DetectReport {
        candidates,
        tried,
        probed_ms: started.elapsed().as_millis() as u64,
        startos: false,
    }
}

/// Build targets from `config` and run concurrent local/LAN probes.
pub async fn detect_local_nodes(config: &DetectConfig) -> DetectReport {
    let targets = build_targets(config);
    let mut report = detect_targets(targets, config.timeout).await;
    if let Some(startos) = config.startos.as_ref() {
        report.startos = true;
        // The only explorer tried on StartOS is its Mempool, probed over the bridge: a
        // browser cannot open that address, so the link is the one the wrapper named.
        for candidate in &mut report.candidates {
            if candidate.kind == CandidateKind::Explorer {
                candidate.link_url = startos.mempool_link.clone();
            }
        }
    }
    report
}
