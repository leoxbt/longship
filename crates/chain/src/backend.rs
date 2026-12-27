//! How the chain service reaches an Electrum server: over Tor (production), over an explicitly
//! acknowledged clearnet custom node, or directly (regtest/local testing only).
//!
//! Privacy rule (spec §4.5): mainnet operation is **Tor-by-default** — the only non-Tor mainnet
//! paths are a custom node the user explicitly acknowledged is not private
//! ([`ChainBackend::direct_mainnet_acknowledged`]) and a **local node** on this host / private
//! network whose locality is checked structurally ([`ChainBackend::local`] — the StartOS
//! same-box electrs case). `Regtest` stays gated so it can never serve mainnet.

use std::net::IpAddr;
use std::path::PathBuf;

use crate::error::{Error, Result};
use crate::own_host::{is_loopback_host, HostName, Place, DOCKER_HOST};
use crate::tor;

/// How to authenticate to the Tor control port (for NEWNYM identity rotation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorAuth {
    /// Cookie-file auth (default `~/.tor/control_auth_cookie`, with a Tor Browser fallback).
    CookieFile(PathBuf),
    /// Hashed-password auth (`AUTHENTICATE "<pwd>"`).
    Password(String),
    /// No auth (a control port open without cookie/password — unusual; supported for completeness).
    None,
}

/// Configuration for reaching the Tor control port (identity rotation between broadcast
/// batches). `None` on the `Tor` backend means "no rotation" — the default constructor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorControlConfig {
    /// Control port address (default `127.0.0.1:9051`).
    pub control_addr: String,
    /// How to authenticate.
    pub auth: TorAuth,
}

impl Default for TorControlConfig {
    fn default() -> Self {
        Self {
            control_addr: tor::DEFAULT_CONTROL_ADDR.to_string(),
            auth: TorAuth::CookieFile(tor::default_cookie_path()),
        }
    }
}

/// A chain backend: where to find Electrum and how to reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainBackend {
    /// Connect to an Electrum server through a local Tor SOCKS5 proxy.
    ///
    /// `electrum_url` is typically a `.onion` (e.g. `ssl://….onion:50002`) or your own node's
    /// electrum address. `socks5` is the local Tor proxy (default `127.0.0.1:9050`). `control`,
    /// when set, enables NEWNYM identity rotation between broadcast batches.
    Tor {
        /// Electrum server URL (`tcp://` or `ssl://`, often a `.onion`).
        electrum_url: String,
        /// Local Tor SOCKS5 proxy address.
        socks5: String,
        /// Optional control-port config for identity rotation (None = no rotation).
        control: Option<TorControlConfig>,
    },

    /// Connect directly (clearnet) to a custom node — e.g. the user's own electrs on their LAN.
    ///
    /// **This trades privacy for trust in your own node.** On mainnet, `mainnet_ack` must be
    /// true — set ONLY by [`ChainBackend::direct_mainnet_acknowledged`] (the UI's explicit
    /// "I understand clearnet is not private" checkbox). `enforce_tor_for_mainnet` verifies
    /// the ack **structurally** (it's carried in the type, not asserted by convention), so
    /// no future refactor can construct an unacknowledged mainnet clearnet path that passes
    /// the guard. Distinct from `Regtest`, which is the dev-only direct path and never valid
    /// on mainnet.
    Direct {
        /// Electrum server URL (`tcp://` or `ssl://`).
        electrum_url: String,
        /// The explicit clearnet acknowledgment (mainnet only). Constructed via the gated
        /// constructors; never hand-built with `true`.
        mainnet_ack: bool,
    },

    /// Connect directly to a **trusted Electrum server on this host or its private network** —
    /// the StartOS case: the box's own electrs reached over the container bridge
    /// (`tcp://10.0.3.1:<port>`), or a node on the LAN.
    ///
    /// Allowed on mainnet WITHOUT the clearnet acknowledgment: the traffic never leaves the
    /// machine / private network, so there is no ISP hop to observe it, and the node is the
    /// user's own. The locality is **structural**, not asserted — the only constructor,
    /// [`ChainBackend::local`], refuses any URL whose host is not a loopback / RFC 1918 /
    /// link-local / IPv6-ULA **IP literal** (a hostname cannot be verified as local) or one
    /// of the two names of [`crate::own_host`], looked up and checked at each connection instead, so this
    /// variant can never reach a public server. Never routed through Tor SOCKS (stock Tor
    /// refuses RFC 1918 CONNECT targets anyway). Transport label: `local node`.
    Local {
        /// Electrum server URL (`tcp://` or `ssl://`) with a private-IP host.
        electrum_url: String,
        /// Where longship runs: an address that is wrong there is refused at each connection.
        place: Place,
    },

    /// Connect directly to a local Electrum server (e.g. electrs on regtest). **Testing only.**
    Regtest {
        /// Electrum server URL, e.g. `tcp://127.0.0.1:60401`.
        electrum_url: String,
    },
}

/// The host part of an electrum URL (`tcp://host:port`, `ssl://[v6]:port`), if the scheme is
/// one the chain service accepts.
fn electrum_url_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("tcp://")
        .or_else(|| url.strip_prefix("ssl://"))?;
    let authority = rest.split('/').next()?;
    // The host read here must be the host the dialler gets, which is handed the whole string:
    // nothing may follow a bracketed literal but `:port`, and a bare host holds only letters,
    // digits, `.`, `-` and `_`. Anything else is no host at all (audit 2026-12-18).
    let port_ok = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (inside, after) = bracketed.split_once(']')?;
        let tail_ok = after.is_empty() || after.strip_prefix(':').is_some_and(port_ok);
        return (tail_ok && !inside.is_empty() && inside.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')).then_some(inside);
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    let host_ok = !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    (host_ok && port.map_or(true, port_ok)).then_some(host)
}

/// Is the URL's host a Tor onion service? Over an onion the rendezvous is already encrypted
/// and the address itself authenticates the server, so a TLS certificate adds nothing — and
/// onion servers commonly present certificates no public CA would sign (D62: several of the
/// Electrum project's onion entries are `ssl://` only).
pub fn is_onion_url(url: &str) -> bool {
    electrum_url_host(url).is_some_and(|h| h.to_ascii_lowercase().ends_with(".onion"))
}

/// True for an address that cannot be a public server: loopback, RFC 1918, IPv4 link-local,
/// IPv6 loopback / unique-local (fc00::/7) / link-local (fe80::/10).
pub(crate) fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

/// The locality rule behind [`ChainBackend::Local`]: the URL's host must be a private-range
/// IP literal, or `tcp://<name>:<port>` for one of the two names of [`crate::own_host`], whose
/// addresses are checked at each connection; nothing is looked up here. `place` decides the
/// rest: Docker's name is accepted in the Docker version only, and loopback is refused there
/// ([`check_node_place`]). Shared with the CLI (`--electrum-local`) and the `/api/chain/node` route.
pub fn check_local_electrum_url(url: &str, place: Place) -> Result<()> {
    check_node_place(url, place)?;
    let host = electrum_url_host(url).ok_or_else(|| {
        Error::NetworkMismatch(format!(
            "a local node URL must look like tcp://IP:port or ssl://IP:port, got '{url}'"
        ))
    })?;
    match HostName::of(host) {
        Some(HostName::Docker) if place != Place::DockerVersion => {}
        Some(name) => return named_electrum_port(name, url).map(|_| ()),
        None => {}
    }
    let ip: IpAddr = host.parse().map_err(|_| {
        Error::NetworkMismatch(format!(
            "a local node must be given as a private IP literal (loopback, 10/8, 172.16/12, \
             192.168/16, link-local, or an IPv6 ULA) — '{host}' is a hostname, which cannot be \
             verified as local; reach it over Tor, or acknowledge clearnet for it"
        ))
    })?;
    if is_private_ip(ip) {
        Ok(())
    } else {
        Err(Error::NetworkMismatch(format!(
            "'{host}' is a public address — a local node must be a private IP (loopback, 10/8, \
             172.16/12, 192.168/16, link-local, or an IPv6 ULA); reach a public server over Tor, \
             or acknowledge clearnet for it"
        )))
    }
}

/// Refuses a loopback read server in the Docker version, whatever the transport: there it is
/// the container's own loopback, where no node listens. The text names what to type instead.
pub fn check_node_place(url: &str, place: Place) -> Result<()> {
    let Some(host) = electrum_url_host(url).filter(|h| place == Place::DockerVersion && is_loopback_host(h)) else {
        return Ok(());
    };
    // The user's own port, unless it is the TLS one: the name takes no `ssl://`.
    let port = url
        .strip_prefix("tcp://")
        .and_then(|rest| rest.split('/').next()?.rsplit_once(':')?.1.parse::<u16>().ok())
        .unwrap_or(50001);
    Err(Error::WrongPlace(format!(
        "In the Docker version, {host} is not this computer. For a node on this computer, choose \
         Own node and type tcp://{DOCKER_HOST}:{port}"
    )))
}

/// The port of `tcp://<name>:<port>`, which may hold nothing more. No `ssl://`: the connection
/// goes to the address the name led to when it was checked, and a certificate names the host,
/// not that address.
fn named_electrum_port(name: HostName, url: &str) -> Result<u16> {
    url.strip_prefix("tcp://").and_then(|authority| name.port(authority)).ok_or_else(|| {
        Error::NetworkMismatch(format!("{} must be just tcp://{}:port, got '{url}'", name.meaning(), name.name()))
    })
}

/// The rule behind a **broadcast server** (D60): a public Electrum server reached over Tor
/// for `transaction.broadcast` only, so that on a box whose reads come from its own node the
/// transactions do not leave from that node's IP. `tcp://` or `ssl://`, a non-empty host, and
/// NOT a private-range IP literal — a server on this host / LAN would be reached directly and
/// defeat the point; that one belongs in the node setting, not here. A `.onion` is the
/// natural choice (no exit involved); a clearnet host is reached through a Tor exit.
pub fn check_broadcast_electrum_url(url: &str) -> Result<()> {
    let host = electrum_url_host(url).ok_or_else(|| {
        Error::NetworkMismatch(format!(
            "a broadcast server URL must look like tcp://host:port or ssl://host:port, got '{url}'"
        ))
    })?;
    if let Some(name) = HostName::of(host) {
        return Err(Error::NetworkMismatch(format!(
            "'{host}' is {} — the broadcast server is a PUBLIC Electrum server reached \
             over Tor (a .onion, ideally); your own node is the node setting",
            name.meaning()
        )));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_ip(ip) {
            return Err(Error::NetworkMismatch(format!(
                "'{host}' is a private address — the broadcast server is a PUBLIC Electrum server \
                 reached over Tor (a .onion, ideally); a node on this device / private network \
                 is the node setting, not the broadcast server"
            )));
        }
    }
    Ok(())
}

/// The broadcast-server rule for a given network (remediation R7a): everything
/// [`check_broadcast_electrum_url`] requires, and on **mainnet** the host must be a Tor onion
/// service. A clearnet broadcast target is reached through a Tor *exit*, which then holds the
/// full `transaction.broadcast <raw hex>` and can read, delay, drop or replay it — the one
/// party in the path with no reason to be there. Onions have no exit. Test networks keep the
/// any-host rule: the Electrum project lists no signet onions, so a rehearsal needs a
/// clearnet server (rehearsals prove flows, not the privacy of real coins).
pub fn check_broadcast_electrum_url_for(url: &str, network: wallet::Network) -> Result<()> {
    check_broadcast_electrum_url(url)?;
    if matches!(network, wallet::Network::Bitcoin) && !is_onion_url(url) {
        let host = electrum_url_host(url).unwrap_or(url);
        return Err(Error::NetworkMismatch(format!(
            "'{host}' is not a .onion — on mainnet a broadcast server must be a Tor onion service: \
             a clearnet host is reached through a Tor exit, which would hold your signed \
             transaction and could read, delay, drop or replay it (the built-in list is onion-only)"
        )));
    }
    Ok(())
}

impl ChainBackend {
    /// The default local Tor SOCKS5 proxy address.
    pub const DEFAULT_TOR_SOCKS5: &'static str = "127.0.0.1:9050";

    /// A Tor backend to the given electrum URL using the default local Tor proxy. No control
    /// config (no identity rotation) — use [`Self::tor_with_control`] to enable rotation.
    pub fn tor_default(electrum_url: impl Into<String>) -> Self {
        ChainBackend::Tor {
            electrum_url: electrum_url.into(),
            socks5: Self::DEFAULT_TOR_SOCKS5.to_string(),
            control: None,
        }
    }

    /// A Tor backend with identity rotation via the control port.
    pub fn tor_with_control(electrum_url: impl Into<String>, control: TorControlConfig) -> Self {
        ChainBackend::Tor {
            electrum_url: electrum_url.into(),
            socks5: Self::DEFAULT_TOR_SOCKS5.to_string(),
            control: Some(control),
        }
    }

    /// A direct regtest backend (testing only).
    pub fn regtest(electrum_url: impl Into<String>) -> Self {
        ChainBackend::Regtest {
            electrum_url: electrum_url.into(),
        }
    }

    /// A direct (clearnet) custom-node backend for mainnet, gated behind an explicit user
    /// acknowledgment. This is the *only* way to get a non-Tor mainnet path: `ack` must be
    /// `true` (the UI's "I understand clearnet is not private" checkbox).
    pub fn direct_mainnet_acknowledged(
        electrum_url: impl Into<String>,
        ack: bool,
    ) -> Result<Self> {
        if !ack {
            return Err(Error::NetworkMismatch(
                "a clearnet (non-Tor) node on mainnet requires the explicit \
                 'I understand clearnet is not private' acknowledgment"
                    .into(),
            ));
        }
        Ok(ChainBackend::Direct {
            electrum_url: electrum_url.into(),
            mainnet_ack: true,
        })
    }

    /// A direct (clearnet) custom-node backend for non-mainnet networks (no ack needed; only
    /// mainnet enforces the Tor-by-default rule). Carries `mainnet_ack: false`, so if this
    /// backend is ever handed to mainnet, `enforce_tor_for_mainnet` rejects it.
    pub fn direct_non_mainnet(electrum_url: impl Into<String>) -> Self {
        ChainBackend::Direct {
            electrum_url: electrum_url.into(),
            mainnet_ack: false,
        }
    }

    /// A direct backend to a **trusted node on this host / private network** — refused unless
    /// the URL can be an own node somewhere ([`check_local_electrum_url`]), so the variant
    /// carries its own proof of locality (an accepted name is proved at each connection). No
    /// Tor, no clearnet acknowledgment, allowed on mainnet.
    ///
    /// An address that is only wrong in this `place` still builds: a vault can come from another
    /// installation, and its status page needs a backend to say what is wrong. Connecting
    /// refuses it ([`Self::dial_url`]).
    pub fn local(electrum_url: impl Into<String>, place: Place) -> Result<Self> {
        let electrum_url = electrum_url.into();
        check_local_electrum_url(&electrum_url, Place::Elsewhere)
            .or_else(|_| check_local_electrum_url(&electrum_url, Place::DockerVersion))?;
        Ok(ChainBackend::Local { electrum_url, place })
    }

    /// Attach (or replace) the Tor control-port config. No-op on non-Tor backends.
    pub fn with_control(mut self, control: Option<TorControlConfig>) -> Self {
        if let ChainBackend::Tor { control: c, .. } = &mut self {
            *c = control;
        }
        self
    }

    /// Set the SOCKS5 proxy address (Tor backends only). No-op on non-Tor backends.
    pub fn with_socks5(mut self, socks5: impl Into<String>) -> Self {
        if let ChainBackend::Tor { socks5: s, .. } = &mut self {
            *s = socks5.into();
        }
        self
    }

    /// The electrum URL, regardless of transport.
    pub fn electrum_url(&self) -> &str {
        match self {
            ChainBackend::Tor { electrum_url, .. } => electrum_url,
            ChainBackend::Direct { electrum_url, .. } => electrum_url,
            ChainBackend::Local { electrum_url, .. } => electrum_url,
            ChainBackend::Regtest { electrum_url } => electrum_url,
        }
    }

    /// The URL to hand to an Electrum client: [`Self::electrum_url`], except that a direct
    /// connection to a name of [`crate::own_host`] gets the address it leads to right now, checked to be
    /// private. The client looks up whatever host it is given, again
    /// on every reconnect, so it is never given the name.
    pub(crate) fn dial_url(&self) -> Result<String> {
        let url = self.electrum_url();
        if let ChainBackend::Local { place, .. } = self {
            check_local_electrum_url(url, *place)?;
        }
        let name = electrum_url_host(url).filter(|_| !self.is_tor()).and_then(HostName::of);
        let Some(name) = name else { return Ok(url.to_string()) };
        let addrs = name.addrs(named_electrum_port(name, url)?).map_err(Error::Electrum)?;
        Ok(format!("tcp://{}", addrs[0]))
    }

    /// Is this a Tor (SOCKS5) backend?
    pub fn is_tor(&self) -> bool {
        matches!(self, ChainBackend::Tor { .. })
    }

    /// The SOCKS5 proxy to route through, if any.
    pub fn socks5(&self) -> Option<&str> {
        match self {
            ChainBackend::Tor { socks5, .. } => Some(socks5),
            ChainBackend::Direct { .. } | ChainBackend::Local { .. } | ChainBackend::Regtest { .. } => None,
        }
    }

    /// The Tor control config, if this is a Tor backend with rotation enabled.
    pub fn control(&self) -> Option<&TorControlConfig> {
        match self {
            ChainBackend::Tor { control, .. } => control.as_ref(),
            _ => None,
        }
    }

    /// A short human label for the transport, for the status endpoint/UI badge.
    pub fn transport_label(&self) -> &'static str {
        match self {
            ChainBackend::Tor { .. } => "tor",
            ChainBackend::Direct { .. } => "clearnet (override)",
            ChainBackend::Local { .. } => "local node",
            ChainBackend::Regtest { .. } => "regtest direct",
        }
    }

    /// Guard: refuse to construct a non-Tor backend for mainnet use.
    ///
    /// `network` is the BDK network the tool is configured for. `Regtest` never serves
    /// mainnet. `Direct` serves mainnet ONLY with the structural `mainnet_ack` flag (set
    /// solely by [`ChainBackend::direct_mainnet_acknowledged`]) — the ack travels in the
    /// type, so this check needs no trust in call-site discipline. `Local` serves mainnet
    /// because its only constructor already proved the host is a private-range IP.
    pub fn enforce_tor_for_mainnet(&self, network: wallet::Network) -> Result<()> {
        use wallet::Network;
        match (self, network) {
            (ChainBackend::Regtest { .. }, Network::Bitcoin) => Err(Error::NetworkMismatch(
                "refusing a regtest (non-Tor) chain backend on mainnet; Tor is required".into(),
            )),
            (ChainBackend::Direct { mainnet_ack: false, .. }, Network::Bitcoin) => {
                Err(Error::NetworkMismatch(
                    "refusing an UNACKNOWLEDGED clearnet chain backend on mainnet; Tor is \
                     required (acknowledge via the custom-node flow, or use Tor)"
                        .into(),
                ))
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wallet::Network;

    #[test]
    fn regtest_backend_is_rejected_on_mainnet() {
        let b = ChainBackend::regtest("tcp://127.0.0.1:60401");
        assert!(b.enforce_tor_for_mainnet(Network::Bitcoin).is_err());
    }

    #[test]
    fn tor_backend_allowed_on_mainnet() {
        let b = ChainBackend::tor_default("ssl://example.onion:50002");
        assert!(b.enforce_tor_for_mainnet(Network::Bitcoin).is_ok());
    }

    #[test]
    fn regtest_backend_allowed_on_regtest() {
        let b = ChainBackend::regtest("tcp://127.0.0.1:60401");
        assert!(b.enforce_tor_for_mainnet(Network::Regtest).is_ok());
    }

    #[test]
    fn tor_uses_socks5_direct_and_regtest_do_not() {
        assert!(ChainBackend::tor_default("ssl://x.onion:50002").socks5().is_some());
        assert!(ChainBackend::regtest("tcp://127.0.0.1:60401").socks5().is_none());
        let d = ChainBackend::direct_mainnet_acknowledged("tcp://192.168.1.5:50001", true).unwrap();
        assert!(d.socks5().is_none());
    }

    #[test]
    fn direct_mainnet_requires_ack() {
        assert!(ChainBackend::direct_mainnet_acknowledged("tcp://node:50001", false).is_err());
        assert!(ChainBackend::direct_mainnet_acknowledged("tcp://node:50001", true).is_ok());
    }

    #[test]
    fn direct_acknowledged_is_allowed_on_mainnet_by_enforce() {
        let d = ChainBackend::direct_mainnet_acknowledged("tcp://node:50001", true).unwrap();
        assert!(d.enforce_tor_for_mainnet(Network::Bitcoin).is_ok());
    }

    /// P3.7: the ack is carried IN THE TYPE — a structurally unacknowledged Direct backend
    /// (what `direct_non_mainnet` produces) is refused on mainnet by the guard itself, with
    /// zero trust in call-site discipline.
    #[test]
    fn unacknowledged_direct_is_refused_on_mainnet_by_enforce() {
        let d = ChainBackend::direct_non_mainnet("tcp://node:50001");
        assert!(d.enforce_tor_for_mainnet(Network::Bitcoin).is_err());
        // ...and passes on non-mainnet as designed.
        assert!(d.enforce_tor_for_mainnet(Network::Testnet).is_ok());
    }

    #[test]
    fn direct_plain_is_not_constructible_for_mainnet_without_ack_path() {
        // There is no public plain `Direct` constructor for mainnet: the only ways to a `Direct`
        // are direct_mainnet_acknowledged (gated) and direct_non_mainnet (documented non-mainnet).
        // Verify the transport label + url accessors work for both.
        let d = ChainBackend::direct_non_mainnet("tcp://127.0.0.1:50001");
        assert_eq!(d.electrum_url(), "tcp://127.0.0.1:50001");
        assert_eq!(d.transport_label(), "clearnet (override)");
    }

    /// StartOS same-box electrs: a `Local` backend is allowed on mainnet without the clearnet
    /// ack, uses no SOCKS proxy, and reads "local node" — never "tor".
    #[test]
    fn local_backend_is_direct_and_allowed_on_mainnet() {
        let l = ChainBackend::local("tcp://10.0.3.1:50001", Place::Elsewhere).unwrap();
        assert!(l.enforce_tor_for_mainnet(Network::Bitcoin).is_ok());
        assert!(l.enforce_tor_for_mainnet(Network::Signet).is_ok());
        assert!(l.socks5().is_none());
        assert!(l.control().is_none());
        assert_eq!(l.transport_label(), "local node");
        assert_eq!(l.electrum_url(), "tcp://10.0.3.1:50001");
        // control config never attaches to a non-Tor backend
        assert!(l.with_control(Some(TorControlConfig::default())).control().is_none());
    }

    /// The locality is structural: only private-range IP literals build a `Local` backend.
    /// A hostname (even `localhost`) or a public IP is refused — those go over Tor or through
    /// the clearnet acknowledgment, never through this side door.
    #[test]
    fn local_backend_refuses_public_and_named_hosts() {
        for ok in [
            "tcp://127.0.0.1:60401",
            "tcp://10.0.3.1:50001",
            "ssl://192.168.1.50:50002",
            "tcp://172.16.0.9:50001",
            "tcp://172.31.255.254:50001",
            "tcp://169.254.1.1:50001",
            "tcp://[::1]:50001",
            "ssl://[fd12:3456::1]:50002",
            "tcp://[fe80::1]:50001",
        ] {
            assert!(check_local_electrum_url(ok, Place::Elsewhere).is_ok(), "{ok} should be local");
        }
        for bad in [
            "tcp://8.8.8.8:50001",
            "ssl://203.0.113.5:50002",
            "tcp://172.32.0.1:50001",
            "tcp://11.0.0.1:50001",
            "ssl://[2001:db8::1]:50002",
            "tcp://localhost:50001",
            "ssl://electrum.example.onion:50002",
            "ssl://my.node.example:50002",
            "http://10.0.3.1:50001",
            "tcp://:50001",
            "10.0.3.1:50001",
        ] {
            assert!(check_local_electrum_url(bad, Place::Elsewhere).is_err(), "{bad} must be refused");
            assert!(ChainBackend::local(bad, Place::Elsewhere).is_err(), "{bad} must not build a Local backend");
        }
    }

    /// `host.docker.internal` is the user's computer in the Docker version only, and there in
    /// this one spelling, as `tcp://` with a port.
    #[test]
    fn the_docker_name_is_an_own_node_in_the_docker_version_only() {
        let good = "tcp://host.docker.internal:50001";
        check_local_electrum_url(good, Place::DockerVersion).unwrap();
        assert_eq!(ChainBackend::local(good, Place::DockerVersion).unwrap().transport_label(), "local node");
        assert!(check_local_electrum_url(good, Place::Elsewhere).unwrap_err().to_string().contains("is a hostname"));
        for bad in [
            "tcp://HOST.DOCKER.INTERNAL:50001",
            "tcp://host.docker.internal.:50001",
            "tcp://node.host.docker.internal:50001",
            "tcp://host.docker.internal.example.com:50001",
            "tcp://docker.internal:50001",
            "tcp://user@host.docker.internal:50001",
            "tcp://host.docker.internal@example.com:50001",
            "tcp://host.docker.internal:1@example.com:50001",
            "tcp://host.docker.internal:50001/x",
            "tcp://host.docker.internal:+50001",
            "tcp://host.docker.internal:0",
            "tcp://host.docker.internal",
            "ssl://host.docker.internal:50001",
        ] {
            assert!(check_local_electrum_url(bad, Place::DockerVersion).is_err(), "{bad} must be refused");
        }
        for ok in ["tcp://192.168.1.9:50001", "ssl://10.0.3.1:50002", "tcp://startos.internal:50001"] {
            check_local_electrum_url(ok, Place::DockerVersion).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
    }

    /// Loopback in the Docker version is the container's own, however it is written.
    #[test]
    fn the_docker_version_refuses_loopback_and_names_what_to_type() {
        for (url, said, instead) in [
            ("tcp://127.0.0.1:50001", "127.0.0.1", "tcp://host.docker.internal:50001"),
            ("tcp://127.8.9.1:60601", "127.8.9.1", "tcp://host.docker.internal:60601"),
            ("tcp://localhost:50001", "localhost", "tcp://host.docker.internal:50001"),
            ("tcp://LocalHost:50001/", "LocalHost", "tcp://host.docker.internal:50001"),
            ("tcp://[::1]:50001", "::1", "tcp://host.docker.internal:50001"),
            ("tcp://[::ffff:127.0.0.1]:50001", "::ffff:127.0.0.1", "tcp://host.docker.internal:50001"),
            // Its port is the TLS one, and the name takes no ssl://.
            ("ssl://127.0.0.1:50002", "127.0.0.1", "tcp://host.docker.internal:50001"),
            ("tcp://127.0.0.1", "127.0.0.1", "tcp://host.docker.internal:50001"),
        ] {
            let words = format!("In the Docker version, {said} is not this computer. For a node on this computer, choose Own node and type {instead}");
            assert_eq!(check_local_electrum_url(url, Place::DockerVersion).unwrap_err().to_string(), words);
            assert_eq!(check_node_place(url, Place::DockerVersion).unwrap_err().to_string(), words);
            check_node_place(url, Place::Elsewhere).unwrap();
        }
        for url in ["tcp://192.168.1.9:50001", "tcp://abc.onion:50001", "tcp://host.docker.internal:50001"] {
            check_node_place(url, Place::DockerVersion).unwrap();
        }
    }

    #[test]
    fn broadcast_server_rule_refuses_private_hosts_and_bad_urls() {
        for ok in [
            "ssl://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion:50002",
            "tcp://electrum.example.org:50001",
            "ssl://203.0.113.9:50002",
            "tcp://[2001:db8::1]:50001",
        ] {
            check_broadcast_electrum_url(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "tcp://127.0.0.1:50001",
            "tcp://10.0.3.1:50001",
            "ssl://192.168.1.50:50002",
            "tcp://[fd00::1]:50001",
            "tcp://host.docker.internal:50001",
            "http://example.org:50001",
            "tcp://:50001",
            "electrum.example.org:50001",
        ] {
            let err = check_broadcast_electrum_url(bad).expect_err(bad).to_string();
            assert!(err.contains("broadcast server") || err.contains("private"), "{bad}: {err}");
        }
    }

    /// R7a: on mainnet a broadcast server must be an onion — a clearnet host would hand the
    /// signed transaction to a Tor exit. Test networks keep the any-host rule (no signet
    /// onions exist to rehearse against).
    #[test]
    fn mainnet_broadcast_servers_must_be_onions() {
        let onion = "ssl://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion:50002";
        check_broadcast_electrum_url_for(onion, Network::Bitcoin).unwrap();
        check_broadcast_electrum_url_for("tcp://ABC.ONION:50001", Network::Bitcoin).expect("case-insensitive");
        for clearnet in ["tcp://electrum.example.org:50001", "ssl://203.0.113.9:50002", "tcp://[2001:db8::1]:50001"] {
            let err = check_broadcast_electrum_url_for(clearnet, Network::Bitcoin).expect_err(clearnet).to_string();
            assert!(err.contains(".onion") && err.contains("exit"), "{clearnet}: {err}");
            for net in [Network::Signet, Network::Testnet, Network::Regtest] {
                check_broadcast_electrum_url_for(clearnet, net).unwrap_or_else(|e| panic!("{clearnet} on {net:?}: {e}"));
            }
        }
        // The network-agnostic refusals still come first, on every network.
        let err = check_broadcast_electrum_url_for("tcp://10.0.3.1:50001", Network::Bitcoin).unwrap_err().to_string();
        assert!(err.contains("private"), "{err}");
        assert!(check_broadcast_electrum_url_for("http://x.onion:1", Network::Signet).is_err());
    }

    /// Audit 2026-12-18: the host the rules read must be the host the dialler gets. Text after
    /// a bracketed literal, or characters no host name holds, made the two differ.
    #[test]
    fn a_host_the_dialler_would_read_differently_is_refused() {
        for bad in [
            "tcp://[10.0.0.1].evil.example:50001",
            "tcp://[fd00::1]evil.example:50001",
            "tcp://[fd00::1]:50001x",
            "tcp://[fd00::1]:",
            "tcp://[fd00::1",
            "tcp://10.0.0.1\\.evil.example:50001",
            "tcp://10.0.0.1#.evil.example:50001",
            "tcp://10.0.0.1@evil.example:50001",
        ] {
            assert!(check_local_electrum_url(bad, Place::Elsewhere).is_err(), "{bad} must not count as local");
        }
        for bad in [
            "ssl://[abc.onion]evil.example:50002",
            "ssl://[abc.onion].evil.example:50002",
            "tcp://evil.example#.onion:50001",
            "tcp://evil.example\\.onion:50001",
            "tcp://evil.example?.onion:50001",
        ] {
            assert!(!is_onion_url(bad), "{bad} must not count as an onion");
            assert!(check_broadcast_electrum_url_for(bad, Network::Bitcoin).is_err(), "{bad}");
        }
        check_local_electrum_url("tcp://[fd00::1]:50001", Place::Elsewhere).unwrap();
        check_local_electrum_url("tcp://[::1]", Place::Elsewhere).unwrap();
        check_local_electrum_url("tcp://127.0.0.1:60401", Place::Elsewhere).unwrap();
        assert!(is_onion_url("ssl://abc.onion:50002"));
        assert!(is_onion_url("tcp://abc.onion"));
    }

    #[test]
    fn control_config_only_on_tor() {
        let t = ChainBackend::tor_default("ssl://x.onion:50002")
            .with_control(Some(TorControlConfig::default()));
        assert!(t.control().is_some());
        let r = ChainBackend::regtest("tcp://127.0.0.1:60401").with_control(Some(TorControlConfig::default()));
        assert!(r.control().is_none(), "control config must not apply to non-Tor backends");
    }

    #[test]
    fn tor_with_control_carries_defaults() {
        let t = ChainBackend::tor_with_control("ssl://x.onion:50002", TorControlConfig::default());
        let c = t.control().unwrap();
        assert_eq!(c.control_addr, "127.0.0.1:9051");
    }
}
