//! D110: the BTC/USD price behind the page's dollar values — fetched ONLY when the user turned
//! dollar values on and chose "fetch" (off by default; a typed price needs no network at all).
//!
//! A price request carries no wallet data: one HTTP GET for a public ticker. It still is a
//! contact the spec's "no external calls except the configured node / vetted onions" did not
//! foresee, so it is opt-in, goes over Tor on mainnet (`socks` = the app's Tor proxy) unless
//! the source is the user's own server on their network, and is counted in the contact ledger
//! like every other connection (the Activity servers table names it "price").
//!
//! Sources, checked over Tor from this machine on 2026-10-10: Kraken and Coinbase answer
//! through a Tor exit in about a second; mempool.space did not (its exit route timed out and
//! its onion — the `onion-location` its site advertises — answered empty), so it is offered
//! only as "your own mempool instance" (any `/api/v1/prices`-compatible base URL).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::own_host::{is_loopback_host, Place, DOCKER_HOST};

/// Where the price comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PriceSource {
    /// `GET https://api.kraken.com/0/public/Ticker?pair=XBTUSD` → `result.XXBTZUSD.c[0]`.
    Kraken,
    /// `GET https://api.coinbase.com/v2/prices/BTC-USD/spot` → `data.amount`.
    Coinbase,
    /// A mempool instance (`http(s)://host[:port]/`): `GET <base>api/v1/prices` → `USD`.
    Mempool(String),
    /// The Mempool service on the same StartOS box, by name. It has no address of its own:
    /// StartOS assigns the port at run time, so [`Self::resolve`] turns it into a
    /// [`Self::Mempool`] from the boot flag at each fetch.
    StartosMempool,
}

/// The stored name of [`PriceSource::StartosMempool`].
const STARTOS_MEMPOOL: &str = "startos-mempool";
const STARTOS_MEMPOOL_MISSING: &str =
    "the StartOS Mempool is not available: this app was not started with --startos-mempool";

impl PriceSource {
    /// Parse the stored setting: `kraken`, `coinbase`, `startos-mempool`, or a mempool base URL.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        match s {
            "kraken" => Ok(Self::Kraken),
            "coinbase" => Ok(Self::Coinbase),
            STARTOS_MEMPOOL => Ok(Self::StartosMempool),
            _ => {
                let (_, host, _, _) = split_url(s)?;
                if host.is_empty() {
                    return Err("price server URL has no host".into());
                }
                Ok(Self::Mempool(format!("{}/", s.trim_end_matches('/'))))
            }
        }
    }

    /// The stored form ([`Self::parse`] reads it back).
    pub fn as_setting(&self) -> String {
        match self {
            Self::Kraken => "kraken".into(),
            Self::Coinbase => "coinbase".into(),
            Self::Mempool(base) => base.clone(),
            Self::StartosMempool => STARTOS_MEMPOOL.into(),
        }
    }

    /// The source a fetch contacts: itself, except the StartOS Mempool, which becomes the
    /// mempool at `startos_mempool` (the `--startos-mempool` address) or an error when the
    /// app was started without one.
    pub fn resolve(&self, startos_mempool: Option<&str>) -> Result<Self, String> {
        match self {
            Self::StartosMempool => {
                let base = startos_mempool.ok_or(STARTOS_MEMPOOL_MISSING)?;
                split_url(base)?;
                Ok(Self::Mempool(format!("{}/", base.trim_end_matches('/'))))
            }
            other => Ok(other.clone()),
        }
    }

    /// Refuse a loopback address in the Docker version, where it is the container's own, with
    /// the address to type instead. Everything else passes.
    pub fn check_place(&self, place: Place) -> Result<(), String> {
        let Self::Mempool(base) = self else { return Ok(()) };
        let (tls, host, port, _) = split_url(base)?;
        let host = host.trim_matches(['[', ']']);
        if place != Place::DockerVersion || !is_loopback_host(host) {
            return Ok(());
        }
        // The user's own port, unless it is the TLS one: no certificate names this host.
        let port = if tls { 3006 } else { port };
        Err(format!(
            "In the Docker version, {host} is not this computer. For a Mempool on this computer, type http://{DOCKER_HOST}:{port}/"
        ))
    }

    /// A short name for the page ("Kraken", "Coinbase", "your mempool at host").
    pub fn label(&self) -> String {
        match self {
            Self::Kraken => "Kraken".into(),
            Self::Coinbase => "Coinbase".into(),
            Self::Mempool(base) => split_url(base).map(|(_, h, _, _)| format!("mempool at {h}")).unwrap_or_else(|_| "mempool".into()),
            Self::StartosMempool => "StartOS mempool".into(),
        }
    }

    /// (tls, host, port, path) of the request this source makes.
    fn request(&self) -> Result<(bool, String, u16, String), String> {
        match self {
            Self::Kraken => Ok((true, "api.kraken.com".into(), 443, "/0/public/Ticker?pair=XBTUSD".into())),
            Self::Coinbase => Ok((true, "api.coinbase.com".into(), 443, "/v2/prices/BTC-USD/spot".into())),
            Self::Mempool(base) => {
                let (tls, host, port, path) = split_url(base)?;
                Ok((tls, host, port, format!("{}api/v1/prices", if path.ends_with('/') { path } else { format!("{path}/") })))
            }
            Self::StartosMempool => Err(STARTOS_MEMPOOL_MISSING.into()),
        }
    }

    /// The host this source contacts (for the ledger and the Tor decision).
    pub fn host(&self) -> Result<String, String> {
        self.request().map(|(_, h, _, _)| h)
    }

    /// `host:port` the way the contact ledger names this source's server.
    pub fn server(&self) -> Result<String, String> {
        self.request().map(|(_, h, p, _)| format!("{h}:{p}"))
    }
}

/// `http(s)://host[:port][/path]` → (tls, host, port, path).
fn split_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("price server URL must start with http:// or https://".into());
    };
    if rest.contains('@') || rest.contains('?') || rest.contains('#') || rest.chars().any(char::is_whitespace) {
        return Err("price server URL must be scheme://host[:port]/ — no credentials, query or fragment".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "price server port is not a number".to_string())?),
        None => (authority.to_string(), if tls { 443 } else { 80 }),
    };
    Ok((tls, host.to_ascii_lowercase(), port, path))
}

/// Fetch the BTC/USD price from `source`. `socks` = the Tor proxy to go through (mainnet:
/// always, except the caller's own-network source), on a circuit no other connection of the
/// app shares (fresh SOCKS credentials, D60); `None` = a direct connection. Bounded:
/// 30 s per read, a 64 KiB response cap, an answer that is not a positive finite price is an
/// error. The contact is noted in the ledger.
pub fn fetch_usd(source: &PriceSource, socks: Option<&str>) -> Result<f64, String> {
    let (tls, host, port, path) = source.request()?;
    let label = format!("{host}:{port}");
    let result = (|| {
        let stream = match socks {
            Some(proxy) => crate::tor::socks5_connect_isolated(proxy, &host, port)?,
            // By name only to the addresses that were checked (`own_host`).
            None => match crate::HostName::of(&host) {
                Some(name) => TcpStream::connect(&name.addrs(port)?[..]),
                None => TcpStream::connect((host.as_str(), port)),
            }
            .map_err(|e| format!("connect {label}: {e}"))?,
        };
        stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(30))).ok();
        let req = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n");
        let resp = if tls {
            let connector = native_tls::TlsConnector::new().map_err(|e| format!("tls init: {e}"))?;
            let mut s = connector.connect(&host, stream).map_err(|e| format!("tls handshake with {host}: {e}"))?;
            s.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
            read_capped(&mut s)?
        } else {
            let mut s = stream;
            s.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
            read_capped(&mut s)?
        };
        parse_price(source, &resp)
    })();
    crate::ledger::note(&label, socks.is_some(), socks.is_some(), result.is_ok());
    result
}

fn read_capped<R: Read>(r: &mut R) -> Result<String, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = r.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() > 64 * 1024 {
            return Err("price response too large".into());
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Parse an HTTP/1.x response from `source` into a USD price.
pub(crate) fn parse_price(source: &PriceSource, resp: &str) -> Result<f64, String> {
    let status = resp.lines().next().unwrap_or("");
    if !status.starts_with("HTTP/") || !status.split_whitespace().nth(1).is_some_and(|c| c == "200") {
        return Err(format!("price server answered '{}'", status.chars().take(60).collect::<String>()));
    }
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
    let v: serde_json::Value = serde_json::from_str(body.trim()).map_err(|e| format!("price is not JSON: {e}"))?;
    let num = |x: &serde_json::Value| x.as_f64().or_else(|| x.as_str().and_then(|s| s.trim().parse::<f64>().ok()));
    let price = match source {
        PriceSource::Kraken => v["result"]["XXBTZUSD"]["c"][0].as_str().and_then(|s| s.parse::<f64>().ok()),
        PriceSource::Coinbase => num(&v["data"]["amount"]),
        PriceSource::Mempool(_) | PriceSource::StartosMempool => num(&v["USD"]),
    };
    match price {
        Some(p) if p.is_finite() && p > 0.0 && p < 100_000_000.0 => Ok(p),
        Some(p) => Err(format!("implausible price {p}")),
        None => Err("no USD price in the answer".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(body: &str) -> String {
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}")
    }

    #[test]
    fn parses_each_source_and_refuses_nonsense() {
        // Shapes as served on 2026-10-10.
        let kraken = ok(r#"{"error":[],"result":{"XXBTZUSD":{"a":["82563.8","1","1.000"],"c":["82563.80000","0.00024104"]}}}"#);
        assert_eq!(parse_price(&PriceSource::Kraken, &kraken).unwrap(), 82563.8);
        let coinbase = ok(r#"{"data":{"amount":"82567.535","base":"BTC","currency":"USD"}}"#);
        assert_eq!(parse_price(&PriceSource::Coinbase, &coinbase).unwrap(), 82567.535);
        let mempool = ok(r#"{"time":1791594304,"USD":82522,"EUR":73724}"#);
        assert_eq!(parse_price(&PriceSource::Mempool("http://x.onion/".into()), &mempool).unwrap(), 82522.0);
        // Not 200, not JSON, no price, an absurd price.
        assert!(parse_price(&PriceSource::Kraken, "HTTP/1.1 302 Found\r\n\r\n<html>").unwrap_err().contains("302"));
        assert!(parse_price(&PriceSource::Coinbase, &ok("<html>Loading</html>")).unwrap_err().contains("not JSON"));
        assert!(parse_price(&PriceSource::Coinbase, &ok(r#"{"data":{}}"#)).unwrap_err().contains("no USD price"));
        assert!(parse_price(&PriceSource::Mempool("http://x/".into()), &ok(r#"{"USD":-5}"#)).unwrap_err().contains("implausible"));
        assert!(parse_price(&PriceSource::Mempool("http://x/".into()), &ok(r#"{"USD":1e12}"#)).is_err());
    }

    /// Live, by hand: `LONGSHIP_PRICE_SOCKS=127.0.0.1:9050 cargo test -p chain --lib price -- --ignored`
    /// fetches from Kraken and Coinbase through a real Tor proxy.
    #[test]
    #[ignore]
    fn live_fetch_over_tor() {
        let socks = std::env::var("LONGSHIP_PRICE_SOCKS").expect("set LONGSHIP_PRICE_SOCKS");
        for source in [PriceSource::Kraken, PriceSource::Coinbase] {
            let p = fetch_usd(&source, Some(&socks)).unwrap_or_else(|e| panic!("{source:?}: {e}"));
            eprintln!("{source:?}: {p}");
            assert!(p > 1_000.0);
        }
    }

    /// The StartOS Mempool is a name: it has no request of its own, and resolves to the
    /// mempool at the boot flag's address.
    #[test]
    fn the_startos_mempool_is_a_name_resolved_to_the_flag_address() {
        let named = PriceSource::parse("startos-mempool").unwrap();
        assert_eq!(named, PriceSource::StartosMempool);
        assert_eq!(named.as_setting(), "startos-mempool");
        assert_eq!(named.label(), "StartOS mempool");
        let missing = "the StartOS Mempool is not available: this app was not started with --startos-mempool";
        assert_eq!(named.request().unwrap_err(), missing);
        assert_eq!(named.resolve(None).unwrap_err(), missing);
        let resolved = named.resolve(Some("http://10.0.3.1:49720")).unwrap();
        assert_eq!(resolved, PriceSource::Mempool("http://10.0.3.1:49720/".into()));
        assert_eq!(resolved.request().unwrap(), (false, "10.0.3.1".into(), 49720, "/api/v1/prices".into()));
        // Every other source resolves to itself, whatever the flag says.
        assert_eq!(PriceSource::Kraken.resolve(Some("http://10.0.3.1:49720")).unwrap(), PriceSource::Kraken);
        assert_eq!(PriceSource::Mempool("http://x.onion/".into()).resolve(None).unwrap(), PriceSource::Mempool("http://x.onion/".into()));
    }

    /// Dollar values from an accepted name connect only to an address that was checked.
    #[test]
    fn a_price_from_an_accepted_name_needs_every_address_private() {
        use crate::own_host::fake_dns;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let n = conn.read(&mut buf).unwrap();
            conn.write_all(ok(r#"{"USD":82522}"#).as_bytes()).unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let source = PriceSource::StartosMempool.resolve(Some(&format!("http://startos.internal:{port}"))).unwrap();
        fake_dns::answers(&[&["127.0.0.1", "8.8.8.8"], &["127.0.0.1"]]);
        let refused = fetch_usd(&source, None).unwrap_err();
        assert!(refused.contains("startos.internal leads to a public address (8.8.8.8)"), "{refused}");
        assert_eq!(fetch_usd(&source, None), Ok(82522.0));
        // The refused fetch never reached the server: the one it served is the second.
        let request = server.join().unwrap();
        assert!(request.starts_with("GET /api/v1/prices HTTP/1.0\r\nHost: startos.internal\r\n"), "{request}");
        // The other accepted name keeps the same rule.
        let source = PriceSource::Mempool(format!("http://host.docker.internal:{port}/"));
        fake_dns::answers(&[&["192.168.65.254", "8.8.8.8"]]);
        let refused = fetch_usd(&source, None).unwrap_err();
        assert!(refused.contains("host.docker.internal leads to a public address (8.8.8.8)"), "{refused}");
    }

    #[test]
    fn source_settings_round_trip_and_build_requests() {
        assert_eq!(PriceSource::parse("kraken").unwrap(), PriceSource::Kraken);
        assert_eq!(PriceSource::parse("coinbase").unwrap().as_setting(), "coinbase");
        let m = PriceSource::parse("http://abcdef.onion").unwrap();
        assert_eq!(m.as_setting(), "http://abcdef.onion/");
        assert_eq!(m.request().unwrap(), (false, "abcdef.onion".into(), 80, "/api/v1/prices".into()));
        let lan = PriceSource::parse("https://192.168.1.50:4080/mempool/").unwrap();
        assert_eq!(lan.request().unwrap(), (true, "192.168.1.50".into(), 4080, "/mempool/api/v1/prices".into()));
        assert_eq!(lan.label(), "mempool at 192.168.1.50");
        for bad in ["ftp://x", "https://user:pw@x/", "http://x/?q=1", "x.onion", "http://x:notaport/"] {
            assert!(PriceSource::parse(bad).is_err(), "{bad}");
        }
    }
}
