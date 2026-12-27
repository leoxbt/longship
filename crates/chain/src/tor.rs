//! Tor control-port client (identity rotation) and the live Tor proof probe.
//!
//! Two pieces, both dependency-light:
//!
//! - [`TorControl`] — a minimal blocking Tor control-protocol client over `std::net::TcpStream`.
//!   Authenticates (cookie hex or password) and sends `SIGNAL NEWNYM` to request a new exit
//!   identity before a broadcast batch. Honors Tor's ~10s NEWNYM rate limit by tracking the
//!   last request per control address and reporting "reused" instead of erroring.
//!
//! - [`rotate_identity`] — the one entry point the broadcast paths use: connect, authenticate,
//!   NEWNYM. Every failure is an `Err` the caller must surface (audit §7 note 56: a control-port
//!   failure must never silently degrade to un-rotated broadcasts). An unreadable cookie path
//!   falls back to the path Tor itself reports via `PROTOCOLINFO`, and an EMPTY control
//!   password (an unset `LONGSHIP_TOR_CONTROL_PASSWORD`) is refused up front as a permanent
//!   misconfiguration instead of failing on every beat with a generic auth error.
//!
//! - [`probe_tor`] — an on-demand proof that the configured route really exits over Tor: a raw
//!   SOCKS5 CONNECT (implemented inline — small, avoids an HTTP/TLS dep) to
//!   `check.torproject.org:443`, a plain `GET /api/ip`, and a parse for `"IsTor":true`. Called
//!   only from the user-initiated status route — never polled in the background (spec §2: no
//!   surprise external calls; check.torproject.org is the canonical Tor verifier). When a
//!   control port is configured the probe also asks that Tor for its SOCKS listeners
//!   (`GETINFO net/listeners/socks`) and reports whether the configured SOCKS endpoint is one
//!   of them (audit §7 note 54: anything listening on 9050 used to be *assumed* to be Tor —
//!   the badge now stays "unverified" until a probe proves the route).
//!
//! Honesty note (mirrored in the UI + privacy-model): NEWNYM rotates the **exit**; the guard
//! node typically persists by Tor's design, so one guard could still correlate broadcasts over
//! a migration. Rotation raises cost — it is not per-tx unlinkability.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::backend::{ChainBackend, TorAuth, TorControlConfig};
use crate::error::{Error, Result};

/// Tor refuses NEWNYM more often than about once per 10 seconds (it replies
/// `550 Rate limited NEWNYM request`). We track the last request per control address and reuse
/// the current circuit inside the window instead of erroring.
const NEWNYM_MIN_INTERVAL: Duration = Duration::from_secs(10);

/// Default Tor control port.
pub const DEFAULT_CONTROL_ADDR: &str = "127.0.0.1:9051";

/// Last NEWNYM time per control address (process-local; a restart simply re-NEWNYMs, which is
/// always safe). Keyed by address so tests with distinct addresses don't interfere.
static LAST_NEWNYM: OnceLock<Mutex<std::collections::HashMap<String, Instant>>> = OnceLock::new();

fn last_newnym_map() -> &'static Mutex<std::collections::HashMap<String, Instant>> {
    LAST_NEWNYM.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// Reject CR/LF in a value that ends up on (or near) the control-protocol wire — a stray
/// newline would let the value inject a second command line.
fn reject_crlf(what: &str, s: &str) -> Result<()> {
    if s.contains(['\r', '\n']) {
        return Err(Error::TorControl(format!("{what} must not contain CR/LF")));
    }
    Ok(())
}

/// Quote a value per the control-spec QuotedString rules: `\` and `"` are backslash-escaped,
/// the whole thing wrapped in double quotes. CR/LF cannot appear in a command line at all.
fn quoted_string(what: &str, s: &str) -> Result<String> {
    reject_crlf(what, s)?;
    Ok(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// How Tor control authentication is performed (mirrors `backend::TorAuth`; kept here so the
/// wire logic lives next to the client).
fn auth_line(auth: &TorAuth) -> Result<String> {
    match auth {
        TorAuth::CookieFile(path) => {
            let bytes = std::fs::read(path).map_err(|e| {
                Error::TorControl(format!("read cookie {}: {e}", path.display()))
            })?;
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            Ok(format!("AUTHENTICATE {hex}"))
        }
        TorAuth::Password(pwd) => {
            // `--tor-auth password` reads LONGSHIP_TOR_CONTROL_PASSWORD at connect time; unset
            // it and every rotation would fail with Tor's generic "authentication failed"
            // (audit §7 note 56) — name the actual cause instead.
            if pwd.is_empty() {
                return Err(Error::TorControl(
                    "control password is EMPTY — set LONGSHIP_TOR_CONTROL_PASSWORD in the \
                     environment of the longship process (or use --tor-auth cookie)"
                        .into(),
                ));
            }
            Ok(format!(
                "AUTHENTICATE {}",
                quoted_string("control password", pwd)?
            ))
        }
        TorAuth::None => Ok("AUTHENTICATE".to_string()),
    }
}

/// The default cookie path: the first EXISTING candidate among the common daemon locations
/// (a `~/.tor` daemon, `run.sh`'s `~/.tor-longship` data directory, Homebrew's and Debian's
/// system daemons, then Tor Browser on macOS); when none exists, the `~/.tor` path (the
/// error then names it). Whatever path is chosen, [`TorControl::connect`] still falls back
/// to the path Tor itself reports via `PROTOCOLINFO` when this one is unreadable. `$HOME`
/// unset skips the home-relative candidates instead of yielding a relative path (§7 note 60).
pub fn default_cookie_path() -> PathBuf {
    let home = std::env::var("HOME").ok().filter(|h| !h.is_empty());
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(home) = &home {
        candidates.push(PathBuf::from(home).join(".tor/control_auth_cookie"));
        candidates.push(PathBuf::from(home).join(".tor-longship/control_auth_cookie")); // run.sh
    }
    candidates.push(PathBuf::from("/opt/homebrew/var/lib/tor/control_auth_cookie")); // brew (arm64)
    candidates.push(PathBuf::from("/usr/local/var/lib/tor/control_auth_cookie")); // brew (x86_64)
    candidates.push(PathBuf::from("/run/tor/control.authcookie")); // Debian/Ubuntu systemd
    candidates.push(PathBuf::from("/var/lib/tor/control_auth_cookie")); // Debian/Ubuntu data dir
    if let Some(home) = &home {
        // Tor Browser (macOS) — common on this platform.
        candidates.push(
            PathBuf::from(home).join("Library/Application Support/TorBrowser-Data/Tor/control_auth_cookie"),
        );
    }
    candidates
        .iter()
        .find(|p| p.exists())
        .cloned()
        .unwrap_or_else(|| candidates[0].clone())
}

/// A blocking Tor control-port client. One connection per use; the protocol is simple
/// request/response lines.
pub struct TorControl {
    stream: TcpStream,
}

/// What a NEWNYM attempt did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewnymOutcome {
    /// A new identity was requested (250 OK).
    Rotated,
    /// Inside Tor's ~10s rate-limit window; the current circuit is reused (not an error).
    ReusedRateLimited,
}

impl TorControl {
    /// Connect to the control port and authenticate.
    pub fn connect(addr: &str, auth: &TorAuth) -> Result<Self> {
        reject_crlf("control address", addr)?;
        // A provably misconfigured password/none auth is refused BEFORE any I/O, so a dead
        // control port cannot mask the real (permanent) cause.
        let pre_auth = match auth {
            TorAuth::CookieFile(_) => None,
            other => Some(auth_line(other)?),
        };
        let mut stream = TcpStream::connect(addr)
            .map_err(|e| Error::TorControl(format!("connect {addr}: {e}")))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .ok();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .ok();
        let line = match pre_auth.map(Ok).unwrap_or_else(|| auth_line(auth)) {
            Ok(line) => line,
            Err(cookie_err) if matches!(auth, TorAuth::CookieFile(_)) => {
                // The configured cookie path is unreadable (a daemon with a different
                // DataDirectory — e.g. run.sh's `~/.tor-longship`). Tor tells an
                // unauthenticated client where its cookie lives; PROTOCOLINFO is allowed
                // exactly once before AUTHENTICATE, so ask and read THAT file.
                let reply = send_line(&mut stream, "PROTOCOLINFO 1")?;
                let reported = protocolinfo_cookie_path(&reply).ok_or_else(|| {
                    Error::TorControl(format!(
                        "{cookie_err}; PROTOCOLINFO did not name a cookie file (reply: {})",
                        reply.trim()
                    ))
                })?;
                auth_line(&TorAuth::CookieFile(reported.clone())).map_err(|e| {
                    Error::TorControl(format!(
                        "{cookie_err}; Tor reports its cookie at {} but: {e}",
                        reported.display()
                    ))
                })?
            }
            Err(e) => return Err(e),
        };
        let reply = send_line(&mut stream, &line)?;
        if !reply_ok(&reply) {
            return Err(Error::TorControl(format!(
                "authenticate rejected: {}",
                reply.trim()
            )));
        }
        Ok(Self { stream })
    }

    /// `GETINFO <key>` — the value Tor reports for one info key (the text after `key=` on
    /// the `250-` line; multi-value keys like `net/listeners/socks` come back as one
    /// space-separated line of QuotedStrings — see [`Self::socks_listeners`]).
    pub fn get_info(&mut self, key: &str) -> Result<String> {
        reject_crlf("GETINFO key", key)?;
        let reply = send_line(&mut self.stream, &format!("GETINFO {key}"))?;
        if !reply_ok(&reply) {
            return Err(Error::TorControl(format!("GETINFO {key} rejected: {}", reply.trim())));
        }
        let prefix = format!("{key}=");
        reply
            .lines()
            .filter_map(|l| l.get(4..))
            .find_map(|l| l.strip_prefix(&prefix))
            .map(|v| v.to_string())
            .ok_or_else(|| Error::TorControl(format!("GETINFO {key}: no value in reply")))
    }

    /// The SOCKS listeners of the Tor instance behind this control port (`GETINFO
    /// net/listeners/socks`), as `host:port` strings. Lets the probe prove that the SOCKS
    /// endpoint the chain service uses belongs to the SAME Tor the rotation talks to.
    pub fn socks_listeners(&mut self) -> Result<Vec<String>> {
        let raw = self.get_info("net/listeners/socks")?;
        Ok(parse_quoted_list(&raw))
    }

    /// Request a new identity (`SIGNAL NEWNYM`). Rate-limit aware: within ~10s of the last
    /// NEWNYM for this control address this returns [`NewnymOutcome::ReusedRateLimited`]
    /// without touching the socket.
    pub fn new_identity(&mut self, control_addr: &str) -> Result<NewnymOutcome> {
        // Honor Tor's rate limit ourselves so a fast scheduler beat never surfaces a 550.
        {
            let map = last_newnym_map().lock().map_err(|_| Error::TorControl("lock".into()))?;
            if let Some(last) = map.get(control_addr) {
                if last.elapsed() < NEWNYM_MIN_INTERVAL {
                    return Ok(NewnymOutcome::ReusedRateLimited);
                }
            }
        }
        let reply = send_line(&mut self.stream, "SIGNAL NEWNYM")?;
        if !reply_ok(&reply) {
            return Err(Error::TorControl(format!("NEWNYM rejected: {}", reply.trim())));
        }
        let mut map = last_newnym_map().lock().map_err(|_| Error::TorControl("lock".into()))?;
        map.insert(control_addr.to_string(), Instant::now());
        Ok(NewnymOutcome::Rotated)
    }
}

/// Send one command line and read the (possibly multi-line) reply. Multi-line replies use
/// `250-…` continuation lines terminated by a final `250 …` (space) line.
fn send_line(stream: &mut TcpStream, line: &str) -> Result<String> {
    stream
        .write_all(line.as_bytes())
        .and_then(|_| stream.write_all(b"\r\n"))
        .and_then(|_| stream.flush())
        .map_err(|e| Error::TorControl(format!("send: {e}")))?;
    read_reply(stream)
}

/// Read a control reply: lines until a final `NNN ` (code + space) line. `NNN-` lines are
/// continuations. Returns the full reply text.
fn read_reply(stream: &mut TcpStream) -> Result<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    let mut out = String::new();
    loop {
        buf.clear();
        loop {
            let n = stream
                .read(&mut byte)
                .map_err(|e| Error::TorControl(format!("read: {e}")))?;
            if n == 0 {
                return Err(Error::TorControl("connection closed".into()));
            }
            if byte[0] == b'\n' {
                break;
            }
            buf.push(byte[0]);
        }
        let line = String::from_utf8_lossy(&buf).trim_end_matches('\r').to_string();
        let final_line = line.len() >= 4 && line.as_bytes()[3] == b' ';
        out.push_str(&line);
        out.push('\n');
        if final_line {
            return Ok(out);
        }
        // Safety valve: a continuation that never ends would hang the beat; cap reply size.
        if out.len() > 64 * 1024 {
            return Err(Error::TorControl("reply too large".into()));
        }
    }
}

/// A reply is success when every status line's code is 2xx (Tor uses 250 for OK).
/// Byte-sliced like `read_reply` — a `&str[..3]` would panic if byte 3 split a multibyte
/// character in a hostile/garbled reply.
fn reply_ok(reply: &str) -> bool {
    reply.lines().filter(|l| l.len() >= 3).all(|l| {
        let b = l.as_bytes();
        b[..3].iter().all(u8::is_ascii_digit) && b[0] == b'2'
    })
}

/// The cookie path a `PROTOCOLINFO` reply names (`250-AUTH METHODS=COOKIE,SAFECOOKIE
/// COOKIEFILE="/path"`), unescaped per the QuotedString rules. `None` when the reply carries
/// no `COOKIEFILE` (password-only or open control ports).
fn protocolinfo_cookie_path(reply: &str) -> Option<PathBuf> {
    let line = reply.lines().find(|l| l.contains("COOKIEFILE="))?;
    let start = line.find("COOKIEFILE=\"")? + "COOKIEFILE=\"".len();
    let mut out = String::new();
    let mut chars = line[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            }
            '"' => break,
            c => out.push(c),
        }
    }
    (!out.is_empty()).then(|| PathBuf::from(out))
}

/// Parse a control-protocol list of QuotedStrings (`"a" "b"`) into plain values. Unquoted
/// tokens are accepted too (older Tor versions print `net/listeners/*` values bare).
fn parse_quoted_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match (c, in_quote) {
            ('"', false) => in_quote = true,
            ('"', true) => {
                in_quote = false;
                out.push(std::mem::take(&mut cur));
            }
            ('\\', true) => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            (c, false) if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            (c, _) => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Rotate the Tor identity for the next broadcast: connect to the control port, authenticate,
/// `SIGNAL NEWNYM`. **Every failure is an error the caller must act on** — the broadcast paths
/// decide (per network) whether to hold the send or proceed un-rotated, and they surface the
/// outcome in the audit trail and the UI (audit §7 note 56). `ReusedRateLimited` is not a
/// failure: Tor refuses NEWNYM more often than ~10 s, and the current circuit is still a
/// rotated one.
pub fn rotate_identity(control: &TorControlConfig) -> Result<NewnymOutcome> {
    let mut c = TorControl::connect(&control.control_addr, &control.auth)?;
    c.new_identity(&control.control_addr)
}

/// Does `socks5` (the endpoint the chain service dials) appear among `listeners` (what the
/// control port's Tor reports as its SOCKS listeners)? A wildcard-bound listener
/// (`0.0.0.0:P` / `[::]:P`) matches any host on that port.
fn socks_endpoint_is_listener(socks5: &str, listeners: &[String]) -> bool {
    let port_of = |s: &str| s.rsplit(':').next().map(|p| p.to_string());
    let want_port = port_of(socks5);
    listeners.iter().any(|l| {
        if l == socks5 {
            return true;
        }
        let wildcard = l.starts_with("0.0.0.0:") || l.starts_with("[::]:");
        wildcard && want_port.is_some() && port_of(l) == want_port
    })
}

/// Cross-check the configured SOCKS endpoint against the control port's own listener list.
/// Returns `(matches, note)`; `matches` is `None` when the control port could not answer.
fn control_socks_cross_check(control: &TorControlConfig, socks5: &str) -> (Option<bool>, String) {
    let listeners = TorControl::connect(&control.control_addr, &control.auth)
        .and_then(|mut c| c.socks_listeners());
    match listeners {
        Ok(list) if socks_endpoint_is_listener(socks5, &list) => (
            Some(true),
            format!("control port {} confirms {socks5} is its SOCKS listener", control.control_addr),
        ),
        Ok(list) => (
            Some(false),
            format!(
                "control port {} is a DIFFERENT Tor instance: its SOCKS listeners are [{}], not \
                 {socks5} — identity rotation would not affect the circuits this app uses",
                control.control_addr,
                list.join(", ")
            ),
        ),
        Err(e) => (None, format!("control port cross-check unavailable: {e}")),
    }
}

// ---------------------------------------------------------------------------
// Live Tor proof: SOCKS5 CONNECT to check.torproject.org, GET /api/ip, parse IsTor.
// ---------------------------------------------------------------------------

/// The verdict of a live Tor probe.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProofState {
    /// The probe exited over Tor (IsTor:true). `detail` carries the exit IP.
    Green,
    /// Non-Tor by design (regtest direct, or an acknowledged clearnet custom node).
    Amber,
    /// Tor was expected but the probe failed or reported IsTor:false.
    Red,
}

/// The result of probing the configured route against check.torproject.org.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TorProof {
    pub state: ProofState,
    /// Human-readable explanation (shown in the badge tooltip).
    pub detail: String,
    /// The observed exit IP, when the probe succeeded.
    pub exit_ip: Option<String>,
    /// True only when THIS probe proved the SOCKS route exits over Tor (`IsTor:true`). The
    /// UI reads the transport as "unverified" until a proof with this set exists — a
    /// configured `127.0.0.1:9050` is an assumption, not evidence (audit §7 note 54).
    pub verified: bool,
    /// Control-port cross-check, when rotation is configured: `Some(true)` = the configured
    /// SOCKS endpoint is a listener of the Tor the control port reaches (rotation affects
    /// the circuits this app uses); `Some(false)` = a different Tor instance (rotation is
    /// ineffective); `None` = no control port configured, or it could not answer.
    pub socks_owned_by_control: Option<bool>,
    /// The cross-check's explanation, when one ran.
    pub control_note: Option<String>,
}

impl TorProof {
    fn unverified(state: ProofState, detail: String) -> Self {
        TorProof { state, detail, exit_ip: None, verified: false, socks_owned_by_control: None, control_note: None }
    }
}

/// Probe the configured backend and report whether traffic exits over Tor.
///
/// - `Regtest` → Amber (direct connection, dev only — nothing to prove).
/// - `Direct`  → Amber (custom node over clearnet — the user acknowledged the trade-off).
/// - `Local`   → Amber (trusted node on this host / private network — Tor is not used; no
///   network I/O at all, so this arm is safe to call from a periodic health check).
/// - `Tor`     → live SOCKS5 probe; Green only when check.torproject.org says `IsTor:true`.
///
/// This is **on-demand** (user-initiated "verify over Tor" in the UI), never a background poll.
pub fn probe_tor(backend: &ChainBackend) -> TorProof {
    match backend {
        ChainBackend::Regtest { .. } => TorProof::unverified(
            ProofState::Amber,
            "regtest: direct connection (dev only)".into(),
        ),
        ChainBackend::Direct { .. } => TorProof::unverified(
            ProofState::Amber,
            "custom node over clearnet (explicit override — not private)".into(),
        ),
        ChainBackend::Local { electrum_url, .. } => TorProof::unverified(
            ProofState::Amber,
            format!(
                "local node: direct connection to a trusted Electrum server on this device / \
                 private network ({electrum_url}) — Tor is not used for chain access"
            ),
        ),
        ChainBackend::Tor { socks5, control, .. } => {
            let probed = probe_via_socks5(socks5);
            // The proof is a contact with a third party over Tor — counted like the rest (D93).
            crate::ledger::note("check.torproject.org:443", true, false, probed.is_ok());
            let mut proof = match probed {
                Ok(ip) => TorProof {
                    state: ProofState::Green,
                    detail: format!("Tor verified — {socks5} exits over Tor (exit IP {ip})"),
                    exit_ip: Some(ip),
                    verified: true,
                    socks_owned_by_control: None,
                    control_note: None,
                },
                Err(e) => TorProof::unverified(
                    ProofState::Red,
                    format!("Tor probe failed via {socks5}: {e}"),
                ),
            };
            if let Some(control) = control {
                let (owned, note) = control_socks_cross_check(control, socks5);
                proof.socks_owned_by_control = owned;
                proof.detail = format!("{} · {note}", proof.detail);
                proof.control_note = Some(note);
            }
            proof
        }
    }
}

/// Open a SOCKS5 connection through `socks5_addr` to check.torproject.org:443, **upgrade to TLS**
/// (the :443 endpoint is TLS-only; plain HTTP there returns 400 and would falsely report red),
/// GET /api/ip, and return the exit IP if (and only if) the response says "IsTor":true.
fn probe_via_socks5(socks5_addr: &str) -> std::result::Result<String, String> {
    let stream = socks5_connect(socks5_addr, "check.torproject.org", 443)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .ok();
    // TLS over the SOCKS tunnel to the real host. The system's native TLS (SecureTransport on
    // macOS, OpenSSL elsewhere) handles the handshake + cert verify against the OS trust store.
    let connector = native_tls::TlsConnector::new().map_err(|e| format!("tls init: {e}"))?;
    let mut stream = connector
        .connect("check.torproject.org", stream)
        .map_err(|e| format!("tls handshake: {e}"))?;
    let req = "GET /api/ip HTTP/1.0\r\nHost: check.torproject.org\r\nUser-Agent: longship-torcheck\r\nConnection: close\r\n\r\n";
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut resp = String::new();
    // Cap the read: /api/ip is tiny; a runaway response is an error, not a download.
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        resp.push_str(&String::from_utf8_lossy(&buf[..n]));
        if resp.len() > 64 * 1024 {
            return Err("response too large".into());
        }
    }
    parse_api_ip(&resp)
}

/// Extract the body of an HTTP/1.x response (everything after the blank line).
fn http_body(resp: &str) -> &str {
    resp.split("\r\n\r\n").nth(1).unwrap_or("")
}

/// Parse a check.torproject.org `/api/ip` HTTP response. Returns the exit IP only when the
/// JSON says `"IsTor":true` (modulo whitespace); otherwise an error explaining why.
fn parse_api_ip(resp: &str) -> std::result::Result<String, String> {
    if !resp.starts_with("HTTP/") {
        return Err("no HTTP response (proxy refused or TLS-less endpoint)".into());
    }
    let body = http_body(resp);
    // The payload is a tiny flat object: {"IsTor":true,"IP":"a.b.c.d"}. String-matching the
    // two fields is sufficient and avoids pulling a JSON value for a two-field doc.
    let is_tor = body
        .replace(char::is_whitespace, "")
        .contains("\"IsTor\":true");
    let ip = extract_json_string(body, "IP");
    if is_tor {
        ip.ok_or_else(|| "IsTor:true but no IP field".to_string())
    } else {
        Err(format!(
        "route is NOT over Tor (IsTor:false{})",
            ip.map(|i| format!(", IP {i}")).unwrap_or_default()
        ))
    }
}

/// Pull the string value of a flat `"key":"value"` JSON field (no nesting — /api/ip is flat).
fn extract_json_string(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let start = body.find(&pat)? + pat.len();
    let rest = body[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Minimal SOCKS5 CONNECT (no-auth) to `host:port` via the proxy at `proxy_addr`.
/// Implements RFC 1928 for the domain-name address type only — enough for .onion and DNS names.
pub(crate) fn socks5_connect(proxy_addr: &str, host: &str, port: u16) -> std::result::Result<TcpStream, String> {
    socks5_connect_as(proxy_addr, host, port, None)
}

/// [`socks5_connect`] on a circuit of its own (D110, the D60 way): the handshake carries
/// fresh random username/password credentials (RFC 1929), and Tor's default
/// `IsolateSOCKSAuth` keeps the stream off every circuit another connection uses.
pub(crate) fn socks5_connect_isolated(proxy_addr: &str, host: &str, port: u16) -> std::result::Result<TcpStream, String> {
    let (user, pass) = crate::service::isolation_credentials();
    socks5_connect_as(proxy_addr, host, port, Some((&user, &pass)))
}

fn socks5_connect_as(proxy_addr: &str, host: &str, port: u16, creds: Option<(&str, &str)>) -> std::result::Result<TcpStream, String> {
    let mut stream = TcpStream::connect(proxy_addr).map_err(|e| format!("proxy connect {proxy_addr}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok();
    // Greeting: version 5, one method (no-auth, or username/password with credentials).
    let offered = if creds.is_some() { 0x02 } else { 0x00 };
    stream
        .write_all(&[0x05, 0x01, offered])
        .map_err(|e| format!("greeting: {e}"))?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).map_err(|e| format!("greeting read: {e}"))?;
    if method != [0x05, offered] {
        return Err(format!("proxy rejected {} (got {method:02x?})", if creds.is_some() { "username/password" } else { "no-auth" }));
    }
    if let Some((user, pass)) = creds {
        // RFC 1929: ver 1, ulen, user, plen, pass → ver 1, status 0 on success.
        let mut auth = vec![0x01, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        stream.write_all(&auth).map_err(|e| format!("auth: {e}"))?;
        let mut status = [0u8; 2];
        stream.read_exact(&mut status).map_err(|e| format!("auth read: {e}"))?;
        if status[1] != 0x00 {
            return Err(format!("proxy refused the credentials (status 0x{:02x})", status[1]));
        }
    }
    // CONNECT request: ver 5, cmd connect, rsv 0, atyp domain, addr, port.
    let host_bytes = host.as_bytes();
    if host_bytes.len() > 255 {
        return Err("host name too long".into());
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8];
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).map_err(|e| format!("connect req: {e}"))?;

    // Reply: ver, rep, rsv, atyp, bound-addr (skipped), bound-port.
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).map_err(|e| format!("connect reply: {e}"))?;
    if head[0] != 0x05 {
        return Err("bad SOCKS version in reply".into());
    }
    if head[1] != 0x00 {
        return Err(format!("proxy CONNECT failed (reply code 0x{:02x})", head[1]));
    }
    let skip = match head[3] {
        0x01 => 4 + 2,           // IPv4 + port
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).map_err(|e| format!("reply: {e}"))?;
            len[0] as usize + 2
        }
        0x04 => 16 + 2,          // IPv6 + port
        other => return Err(format!("bad atyp 0x{other:02x} in reply")),
    };
    let mut sink = vec![0u8; skip];
    stream.read_exact(&mut sink).map_err(|e| format!("reply drain: {e}"))?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- control-protocol parsing ---

    #[test]
    fn reply_ok_accepts_250_single_and_multiline() {
        assert!(reply_ok("250 OK\n"));
        assert!(reply_ok("250-PROTOCOLINFO\n250 OK\n"));
        assert!(!reply_ok("515 Authentication failed\n"));
        assert!(!reply_ok("550 Rate limited NEWNYM request\n"));
    }

    #[test]
    fn reply_ok_survives_multibyte_garbage() {
        // A reply whose byte 3 splits a UTF-8 char used to panic on `l[..3]`; garbled or
        // hostile replies must simply read as not-ok.
        assert!(!reply_ok("25€ bogus\n"));
        assert!(!reply_ok("€€€\n"));
        // Multibyte AFTER the code is fine and stays ok.
        assert!(reply_ok("250 œk\n"));
    }

    #[test]
    fn auth_line_formats_cookie_password_and_none() {
        let dir = tempfile::tempdir().unwrap();
        let cookie = dir.path().join("control_auth_cookie");
        std::fs::write(&cookie, [0xde, 0xad, 0xbe, 0xef]).unwrap();
        let line = auth_line(&TorAuth::CookieFile(cookie)).unwrap();
        assert_eq!(line, "AUTHENTICATE deadbeef");

        let line = auth_line(&TorAuth::Password("sekret".into())).unwrap();
        assert_eq!(line, "AUTHENTICATE \"sekret\"");

        let line = auth_line(&TorAuth::None).unwrap();
        assert_eq!(line, "AUTHENTICATE");
    }

    #[test]
    fn auth_line_escapes_password_per_quoted_string_rules() {
        // Quotes and backslashes are escaped, not interpolated raw (a raw `"` would end the
        // QuotedString early and the remainder would parse as protocol text).
        let line = auth_line(&TorAuth::Password(r#"pa"ss\word"#.into())).unwrap();
        assert_eq!(line, r#"AUTHENTICATE "pa\"ss\\word""#);
        // CR/LF cannot be escaped into a command line — hard reject, clear error.
        for pwd in ["inject\r\nSIGNAL NEWNYM", "line\nfeed", "car\rreturn"] {
            let err = auth_line(&TorAuth::Password(pwd.into())).unwrap_err();
            assert!(err.to_string().contains("CR/LF"), "got: {err}");
        }
    }

    #[test]
    fn connect_rejects_crlf_in_control_addr() {
        let Err(err) = TorControl::connect("127.0.0.1:9051\r\nEVIL", &TorAuth::None) else {
            panic!("CR/LF control addr must be rejected");
        };
        assert!(err.to_string().contains("CR/LF"), "got: {err}");
    }

    #[test]
    fn newnym_is_rate_limited_within_window() {
        // Simulate: record a NEWNYM "now" for a test-only address, then a client asking again
        // immediately must report ReusedRateLimited WITHOUT a socket (we can't open one here, so
        // exercise the check directly through the map).
        let addr = "test-rate-limit:1";
        {
            let mut map = last_newnym_map().lock().unwrap();
            map.insert(addr.to_string(), Instant::now());
        }
        // A second check within the window must short-circuit before any I/O. We verify the
        // rate-limit branch by calling the map logic the same way new_identity does.
        let map = last_newnym_map().lock().unwrap();
        let limited = map
            .get(addr)
            .map(|last| last.elapsed() < NEWNYM_MIN_INTERVAL)
            .unwrap_or(false);
        assert!(limited);
    }

    // --- /api/ip parsing ---

    #[test]
    fn parse_api_ip_accepts_tor_response() {
        let resp = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"IsTor\":true,\"IP\":\"198.51.100.7\"}";
        assert_eq!(parse_api_ip(resp).unwrap(), "198.51.100.7");
    }

    #[test]
    fn parse_api_ip_rejects_non_tor() {
        let resp = "HTTP/1.0 200 OK\r\n\r\n{\"IsTor\":false,\"IP\":\"203.0.113.9\"}";
        let err = parse_api_ip(resp).unwrap_err();
        assert!(err.contains("NOT over Tor"), "got: {err}");
    }

    #[test]
    fn parse_api_ip_tolerates_whitespace() {
        let resp = "HTTP/1.0 200 OK\r\n\r\n{\n  \"IsTor\": true,\n  \"IP\": \"192.0.2.44\"\n}";
        assert_eq!(parse_api_ip(resp).unwrap(), "192.0.2.44");
    }

    #[test]
    fn parse_api_ip_rejects_non_http() {
        assert!(parse_api_ip("garbage").is_err());
    }

    #[test]
    fn extract_json_string_reads_flat_field() {
        let body = "{\"IsTor\":true,\"IP\":\"198.51.100.7\"}";
        assert_eq!(extract_json_string(body, "IP").as_deref(), Some("198.51.100.7"));
        assert_eq!(extract_json_string(body, "missing"), None);
    }

    // --- SOCKS5 handshake against a canned byte stream ---

    /// A fake SOCKS5 proxy: expects the no-auth greeting + a CONNECT to the right host:port and
    /// replies success. This exercises the SOCKS handshake (the part we implement by hand). The
    /// JSON parse is covered by the `parse_api_ip_*` tests; the TLS upgrade is verified by the
    /// live boot against real Tor (it needs a real cert, so it can't be faked in-process).
    #[test]
    fn socks5_connect_handshake_against_fake_proxy() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // Greeting.
            let mut g = [0u8; 3];
            s.read_exact(&mut g).unwrap();
            assert_eq!(g, [0x05, 0x01, 0x00]);
            s.write_all(&[0x05, 0x00]).unwrap();
            // CONNECT request.
            let mut head = [0u8; 5];
            s.read_exact(&mut head).unwrap();
            assert_eq!(&head[..4], &[0x05, 0x01, 0x00, 0x03]);
            let len = head[4] as usize;
            let mut host = vec![0u8; len + 2];
            s.read_exact(&mut host).unwrap();
            assert_eq!(&host[..len], b"check.torproject.org");
            assert_eq!(&host[len..], &443u16.to_be_bytes());
            // Success reply (IPv4 bound addr 0.0.0.0:0).
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).unwrap();
            // Wait for the client to close (it drops right after the handshake), so the thread
            // exits instead of hanging the join. A read returns 0/Err once the client drops.
            let mut sink = [0u8; 16];
            let _ = s.read(&mut sink);
        });
        // The SOCKS connect succeeds against the fake proxy. (The TLS upgrade that follows in the
        // real probe isn't exercised here — the fake proxy isn't a TLS server.)
        let res = socks5_connect(&addr, "check.torproject.org", 443);
        assert!(res.is_ok(), "SOCKS connect should succeed: {:?}", res.err());
        drop(res); // closing the client side lets the fake server finish without hanging
        let _ = handle.join();
    }

    /// D110: the isolated variant offers username/password and sends fresh credentials
    /// (RFC 1929) before the CONNECT — the same handshake Tor isolates circuits by.
    #[test]
    fn socks5_connect_isolated_sends_fresh_credentials() {
        use std::net::TcpListener;
        let run = || {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let handle = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let mut g = [0u8; 3];
                s.read_exact(&mut g).unwrap();
                assert_eq!(g, [0x05, 0x01, 0x02], "offers username/password only");
                s.write_all(&[0x05, 0x02]).unwrap();
                let mut ver_ulen = [0u8; 2];
                s.read_exact(&mut ver_ulen).unwrap();
                assert_eq!(ver_ulen[0], 0x01);
                let mut user = vec![0u8; ver_ulen[1] as usize];
                s.read_exact(&mut user).unwrap();
                let mut plen = [0u8; 1];
                s.read_exact(&mut plen).unwrap();
                let mut pass = vec![0u8; plen[0] as usize];
                s.read_exact(&mut pass).unwrap();
                s.write_all(&[0x01, 0x00]).unwrap();
                let mut head = [0u8; 5];
                s.read_exact(&mut head).unwrap();
                assert_eq!(&head[..4], &[0x05, 0x01, 0x00, 0x03]);
                let mut rest = vec![0u8; head[4] as usize + 2];
                s.read_exact(&mut rest).unwrap();
                assert_eq!(&rest[..head[4] as usize], b"api.kraken.com");
                s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).unwrap();
                let _ = s.read(&mut [0u8; 16]);
                (String::from_utf8(user).unwrap(), String::from_utf8(pass).unwrap())
            });
            let res = socks5_connect_isolated(&addr, "api.kraken.com", 443);
            assert!(res.is_ok(), "isolated SOCKS connect should succeed: {:?}", res.err());
            drop(res);
            handle.join().unwrap()
        };
        let (first, second) = (run(), run());
        assert_eq!(first.0.len(), 16);
        assert_eq!(first.1.len(), 16);
        assert_ne!(first, second, "every connection gets its own credentials, so its own circuit");
    }

    #[test]
    fn socks5_connect_reports_proxy_refusal() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut g = [0u8; 3];
            s.read_exact(&mut g).unwrap();
            // Reject all methods.
            s.write_all(&[0x05, 0xff]).unwrap();
        });
        let err = socks5_connect(&addr, "example.onion", 50002).unwrap_err();
        assert!(err.contains("rejected"), "got: {err}");
        handle.join().unwrap();
    }

    // --- PROTOCOLINFO / GETINFO parsing ---

    #[test]
    fn protocolinfo_cookie_path_is_unescaped() {
        let reply = "250-PROTOCOLINFO 1\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"/Users/x/.tor-longship/control_auth_cookie\"\n250-VERSION Tor=\"0.4.8.10\"\n250 OK\n";
        assert_eq!(
            protocolinfo_cookie_path(reply).unwrap(),
            PathBuf::from("/Users/x/.tor-longship/control_auth_cookie")
        );
        let escaped = "250-AUTH METHODS=COOKIE COOKIEFILE=\"C:\\\\tor\\\\co\\\"okie\"\n250 OK\n";
        assert_eq!(protocolinfo_cookie_path(escaped).unwrap(), PathBuf::from("C:\\tor\\co\"okie"));
        assert!(protocolinfo_cookie_path("250-AUTH METHODS=HASHEDPASSWORD\n250 OK\n").is_none());
    }

    #[test]
    fn quoted_list_and_listener_match() {
        assert_eq!(parse_quoted_list("\"127.0.0.1:9050\" \"[::1]:9050\""), vec!["127.0.0.1:9050", "[::1]:9050"]);
        assert_eq!(parse_quoted_list("127.0.0.1:9050"), vec!["127.0.0.1:9050"]);
        assert!(parse_quoted_list("").is_empty());
        let l = vec!["127.0.0.1:9150".to_string()];
        assert!(socks_endpoint_is_listener("127.0.0.1:9150", &l));
        assert!(!socks_endpoint_is_listener("127.0.0.1:9050", &l), "a different Tor instance");
        let wild = vec!["0.0.0.0:9050".to_string()];
        assert!(socks_endpoint_is_listener("10.0.3.1:9050", &wild), "wildcard bind matches any host");
        assert!(!socks_endpoint_is_listener("10.0.3.1:9051", &wild));
    }

    /// §7 note 56: an unset LONGSHIP_TOR_CONTROL_PASSWORD used to reach Tor as `AUTHENTICATE ""`
    /// and fail generically forever — it is now refused before any I/O with the real cause.
    #[test]
    fn empty_control_password_is_a_named_misconfiguration() {
        let err = auth_line(&TorAuth::Password(String::new())).unwrap_err();
        assert!(err.to_string().contains("LONGSHIP_TOR_CONTROL_PASSWORD"), "got: {err}");
        let err = rotate_identity(&TorControlConfig {
            control_addr: "127.0.0.1:1".into(),
            auth: TorAuth::Password(String::new()),
        })
        .unwrap_err();
        // Refused on the auth line, i.e. even before the (dead) control port matters.
        assert!(err.to_string().contains("EMPTY"), "got: {err}");
    }

    /// A scripted fake control port: answers each command line per `script` (first match by
    /// prefix), records every line it received. Returns (addr, received-lines).
    fn spawn_fake_control(
        script: Vec<(&'static str, String)>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(conn) = conn else { break };
                let script = script.clone();
                let seen = seen2.clone();
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(conn.try_clone().unwrap());
                    let mut conn = conn;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        let l = line.trim_end().to_string();
                        seen.lock().unwrap().push(l.clone());
                        let reply = script
                            .iter()
                            .find(|(k, _)| l.starts_with(k))
                            .map(|(_, r)| r.clone())
                            .unwrap_or_else(|| "510 Unrecognized command\r\n".into());
                        if conn.write_all(reply.as_bytes()).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, seen)
    }

    #[test]
    fn rotate_identity_sends_newnym_after_auth() {
        let (addr, seen) = spawn_fake_control(vec![
            ("AUTHENTICATE", "250 OK\r\n".into()),
            ("SIGNAL NEWNYM", "250 OK\r\n".into()),
        ]);
        let cfg = TorControlConfig { control_addr: addr, auth: TorAuth::Password("pw".into()) };
        assert_eq!(rotate_identity(&cfg).unwrap(), NewnymOutcome::Rotated);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen, vec!["AUTHENTICATE \"pw\"", "SIGNAL NEWNYM"]);
    }

    #[test]
    fn rotate_identity_reports_auth_rejection_and_newnym_refusal() {
        let (addr, _) = spawn_fake_control(vec![("AUTHENTICATE", "515 Authentication failed\r\n".into())]);
        let cfg = TorControlConfig { control_addr: addr, auth: TorAuth::None };
        let err = rotate_identity(&cfg).unwrap_err();
        assert!(err.to_string().contains("authenticate rejected"), "got: {err}");

        let (addr, _) = spawn_fake_control(vec![
            ("AUTHENTICATE", "250 OK\r\n".into()),
            ("SIGNAL NEWNYM", "551 Tor is shutting down\r\n".into()),
        ]);
        let cfg = TorControlConfig { control_addr: addr, auth: TorAuth::None };
        let err = rotate_identity(&cfg).unwrap_err();
        assert!(err.to_string().contains("NEWNYM rejected"), "got: {err}");
    }

    /// A configured cookie path that does not exist (a daemon with another DataDirectory)
    /// falls back to the cookie Tor names in PROTOCOLINFO — run.sh's `~/.tor-longship` case,
    /// which previously failed rotation permanently.
    #[test]
    fn connect_falls_back_to_protocolinfo_cookie_path() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("control_auth_cookie");
        std::fs::write(&real, [0xab, 0xcd]).unwrap();
        let (addr, seen) = spawn_fake_control(vec![
            ("PROTOCOLINFO", format!(
                "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"{}\"\r\n250-VERSION Tor=\"0.4.8\"\r\n250 OK\r\n",
                real.display())),
            ("AUTHENTICATE abcd", "250 OK\r\n".into()),
            ("AUTHENTICATE", "515 Authentication failed\r\n".into()),
            ("GETINFO net/listeners/socks", "250-net/listeners/socks=\"127.0.0.1:9050\" \"[::1]:9050\"\r\n250 OK\r\n".into()),
        ]);
        let missing = dir.path().join("nope/control_auth_cookie");
        let mut c = TorControl::connect(&addr, &TorAuth::CookieFile(missing)).unwrap();
        assert_eq!(c.socks_listeners().unwrap(), vec!["127.0.0.1:9050", "[::1]:9050"]);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[0], "PROTOCOLINFO 1");
        assert_eq!(seen[1], "AUTHENTICATE abcd");
    }

    #[test]
    fn control_cross_check_distinguishes_own_tor_from_a_different_instance() {
        let (addr, _) = spawn_fake_control(vec![
            ("AUTHENTICATE", "250 OK\r\n".into()),
            ("GETINFO net/listeners/socks", "250-net/listeners/socks=\"127.0.0.1:9050\"\r\n250 OK\r\n".into()),
        ]);
        let cfg = TorControlConfig { control_addr: addr, auth: TorAuth::None };
        let (owned, note) = control_socks_cross_check(&cfg, "127.0.0.1:9050");
        assert_eq!(owned, Some(true), "{note}");
        let (owned, note) = control_socks_cross_check(&cfg, "127.0.0.1:9150");
        assert_eq!(owned, Some(false), "{note}");
        assert!(note.contains("DIFFERENT Tor instance"), "{note}");
        let (owned, note) = control_socks_cross_check(
            &TorControlConfig { control_addr: "127.0.0.1:1".into(), auth: TorAuth::None },
            "127.0.0.1:9050",
        );
        assert_eq!(owned, None, "{note}");
    }

    /// The probe never claims "verified" without a green IsTor:true; non-Tor backends are
    /// amber AND unverified (audit §7 note 54).
    #[test]
    fn probe_is_unverified_unless_green() {
        let p = probe_tor(&ChainBackend::regtest("tcp://127.0.0.1:60401"));
        assert_eq!(p.state, ProofState::Amber);
        assert!(!p.verified);
        // A Tor backend whose SOCKS endpoint is dead: red, unverified, and the control
        // cross-check reports unavailable rather than pretending.
        let b = ChainBackend::tor_default("ssl://x.onion:50002")
            .with_socks5("127.0.0.1:1")
            .with_control(Some(TorControlConfig { control_addr: "127.0.0.1:1".into(), auth: TorAuth::None }));
        let p = probe_tor(&b);
        assert_eq!(p.state, ProofState::Red);
        assert!(!p.verified);
        assert_eq!(p.socks_owned_by_control, None);
        assert!(p.control_note.unwrap().contains("unavailable"));
    }
}
