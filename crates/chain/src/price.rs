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

/// Where the price comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PriceSource {
    /// `GET https://api.kraken.com/0/public/Ticker?pair=XBTUSD` → `result.XXBTZUSD.c[0]`.
    Kraken,
    /// `GET https://api.coinbase.com/v2/prices/BTC-USD/spot` → `data.amount`.
    Coinbase,
    /// A mempool instance (`http(s)://host[:port]/`): `GET <base>api/v1/prices` → `USD`.
    Mempool(String),
}

impl PriceSource {
    /// Parse the stored setting: `kraken`, `coinbase`, or a mempool base URL.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        match s {
            "kraken" => Ok(Self::Kraken),
            "coinbase" => Ok(Self::Coinbase),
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
        }
    }

    /// A short name for the page ("Kraken", "Coinbase", "your mempool at host").
    pub fn label(&self) -> String {
        match self {
            Self::Kraken => "Kraken".into(),
            Self::Coinbase => "Coinbase".into(),
            Self::Mempool(base) => split_url(base).map(|(_, h, _, _)| format!("mempool at {h}")).unwrap_or_else(|_| "mempool".into()),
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
            None => TcpStream::connect((host.as_str(), port)).map_err(|e| format!("connect {label}: {e}"))?,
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
        PriceSource::Mempool(_) => num(&v["USD"]),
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
