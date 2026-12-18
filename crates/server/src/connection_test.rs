//! The progress of the page's connection test (first-box-run 05).
//!
//! `GET /chain/status?pool=true` probes the read server, the Tor route and every sending
//! server and answers once, at the end. A test the page started carries an id it made up;
//! its probes write here as each one finishes, and `GET /chain/status/progress` reads it
//! back for that id alone. One test at a time: a newer id replaces an older one, and what
//! the older test's probes still write is dropped. In memory only, cleared with the vault.

use std::sync::{Arc, Mutex};
use std::time::Instant;

/// The longest test id accepted.
const MAX_ID_LEN: usize = 64;

/// A test id the page sent that is not 1 to 64 letters, digits, `-` or `_`. Its text is
/// what the route answers.
#[derive(Debug)]
pub(crate) struct BadId;

impl std::fmt::Display for BadId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "test: 1 to {MAX_ID_LEN} letters, digits, '-' or '_'")
    }
}

/// Accept a test id as the page may send it, or say why not.
pub(crate) fn check_id(id: &str) -> Result<(), BadId> {
    let ok = !id.is_empty() && id.len() <= MAX_ID_LEN && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok { Ok(()) } else { Err(BadId) }
}

/// One finished check: the read server's probe or the Tor proof.
#[derive(Debug, Clone)]
struct Check {
    ok: bool,
    /// Set for the Tor proof only: this probe proved the route exits over Tor.
    verified: Option<bool>,
    detail: String,
    ms: u64,
}

impl Check {
    fn report(&self) -> serde_json::Value {
        let mut v = serde_json::json!({ "ok": self.ok, "detail": self.detail, "ms": self.ms });
        if let Some(verified) = self.verified {
            v["verified"] = verified.into();
        }
        v
    }
}

#[derive(Debug, Clone)]
enum Tor {
    NotNeeded,
    Pending,
    Done(Check),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum ServerState {
    Waiting,
    Asking,
    Answered,
    Failed,
}

impl ServerState {
    fn word(self) -> &'static str {
        match self {
            ServerState::Waiting => "waiting",
            ServerState::Asking => "asking",
            ServerState::Answered => "answered",
            ServerState::Failed => "failed",
        }
    }
}

/// One sending server asked in this test.
#[derive(Debug, Clone)]
struct Server {
    url: String,
    state: ServerState,
    asked_at: Option<Instant>,
    tip_height: Option<u64>,
    detail: Option<String>,
    ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct Test {
    id: String,
    running: bool,
    started: Instant,
    read: Option<Check>,
    tor: Tor,
    servers: Vec<Server>,
}

/// The test in flight, or the last one that finished.
#[derive(Debug, Default)]
pub(crate) struct Progress(Mutex<Option<Test>>);

impl Progress {
    /// Start the record of test `id`, replacing any other test's. `servers` are the sending
    /// servers this test asks, in the order asked. The record is marked finished when the
    /// returned handle (the last clone of it) is dropped.
    pub(crate) fn begin(self: &Arc<Self>, id: &str, tor_needed: bool, servers: &[String]) -> Arc<Recorder> {
        let test = Test {
            id: id.to_string(),
            running: true,
            started: Instant::now(),
            read: None,
            tor: if tor_needed { Tor::Pending } else { Tor::NotNeeded },
            servers: servers
                .iter()
                .map(|url| Server { url: url.clone(), state: ServerState::Waiting, asked_at: None, tip_height: None, detail: None, ms: None })
                .collect(),
        };
        if let Ok(mut g) = self.0.lock() {
            *g = Some(test);
        }
        Arc::new(Recorder { progress: self.clone(), id: id.to_string() })
    }

    /// Forget the record: it belongs to the vault session that just ended.
    pub(crate) fn clear(&self) {
        if let Ok(mut g) = self.0.lock() {
            *g = None;
        }
    }

    /// What `GET /chain/status/progress` answers for test `id`: its record, or the empty
    /// one when this is not the test on record.
    pub(crate) fn report(&self, id: &str) -> serde_json::Value {
        let g = self.0.lock().ok();
        let Some(t) = g.as_ref().and_then(|g| g.as_ref()).filter(|t| t.id == id) else {
            return serde_json::json!({ "running": false, "read": null, "tor": null, "servers": [] });
        };
        serde_json::json!({
            "running": t.running,
            "read": t.read.as_ref().map(Check::report).unwrap_or_else(|| "pending".into()),
            "tor": match &t.tor {
                Tor::NotNeeded => "not_needed".into(),
                Tor::Pending => "pending".into(),
                Tor::Done(c) => c.report(),
            },
            "servers": t.servers.iter().map(|s| serde_json::json!({
                "url": s.url, "state": s.state.word(), "tip_height": s.tip_height, "detail": s.detail, "ms": s.ms,
            })).collect::<Vec<_>>(),
        })
    }

    fn write(&self, id: &str, f: impl FnOnce(&mut Test)) {
        if let Ok(mut g) = self.0.lock() {
            if let Some(t) = g.as_mut().filter(|t| t.id == id) {
                f(t);
            }
        }
    }
}

/// The writing side of one test. Each write lands only while this test is the one on record.
#[derive(Debug)]
pub(crate) struct Recorder {
    progress: Arc<Progress>,
    id: String,
}

impl Recorder {
    pub(crate) fn read_done(&self, probe: &chain::ElectrumProbe) {
        self.progress.write(&self.id, |t| {
            t.read = Some(Check { ok: probe.ok, verified: None, detail: probe.detail.clone(), ms: ms_since(t.started) });
        });
    }

    /// The Tor proof ended. Not recorded for a route that has no Tor to prove.
    pub(crate) fn tor_done(&self, proof: &chain::TorProof) {
        self.progress.write(&self.id, |t| {
            if matches!(t.tor, Tor::NotNeeded) {
                return;
            }
            t.tor = Tor::Done(Check {
                ok: !matches!(proof.state, chain::ProofState::Red),
                verified: Some(proof.verified),
                detail: proof.detail.clone(),
                ms: ms_since(t.started),
            });
        });
    }

    /// Sending server `index` (its place in the order asked) got its turn in the wave.
    pub(crate) fn server_asking(&self, index: usize) {
        self.progress.write(&self.id, |t| {
            if let Some(s) = t.servers.get_mut(index) {
                s.state = ServerState::Asking;
                s.asked_at = Some(Instant::now());
            }
        });
    }

    /// Sending server `index` finished: `answered` at the bar the pool count uses
    /// ([`chain::ElectrumProbe::usable`]), `failed` otherwise.
    pub(crate) fn server_done(&self, index: usize, probe: &chain::ElectrumProbe) {
        self.progress.write(&self.id, |t| {
            if let Some(s) = t.servers.get_mut(index) {
                s.state = if probe.usable() { ServerState::Answered } else { ServerState::Failed };
                s.tip_height = probe.tip_height;
                s.detail = Some(probe.detail.clone());
                s.ms = Some(ms_since(s.asked_at.unwrap_or(t.started)));
            }
        });
    }
}

impl Drop for Recorder {
    /// The test is over, however it ended (answered, failed, or the page went away).
    fn drop(&mut self) {
        self.progress.write(&self.id, |t| t.running = false);
    }
}

fn ms_since(at: Instant) -> u64 {
    u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(ok: bool, tip: Option<u64>, detail: &str) -> chain::ElectrumProbe {
        chain::ElectrumProbe { ok, detail: detail.into(), server_version: None, tip_height: tip, genesis_ok: ok.then_some(true) }
    }

    /// A newer test replaces the older one, and what the older test's probes write after
    /// that, its end included, does not reach the newer record.
    #[test]
    fn a_newer_test_replaces_the_older_and_drops_its_late_writes() {
        let progress = Arc::new(Progress::default());
        let old = progress.begin("old", true, &["tcp://a:1".to_string()]);
        let new = progress.begin("new", false, &["tcp://b:2".to_string()]);
        old.server_asking(0);
        old.server_done(0, &probe(true, Some(700), "late"));
        old.read_done(&probe(true, Some(700), "late"));
        drop(old);
        assert_eq!(progress.report("old"), serde_json::json!({"running": false, "read": null, "tor": null, "servers": []}));
        assert_eq!(progress.report("new"), serde_json::json!({
            "running": true, "read": "pending", "tor": "not_needed",
            "servers": [{"url": "tcp://b:2", "state": "waiting", "tip_height": null, "detail": null, "ms": null}],
        }));
        drop(new);
        assert_eq!(progress.report("new")["running"], false);
    }

    /// A server that answered Electrum but did not prove its network is not `answered`:
    /// the same bar as the pool's "n of m responding".
    #[test]
    fn a_server_that_did_not_prove_its_network_is_failed() {
        let progress = Arc::new(Progress::default());
        let test = progress.begin("t", false, &["tcp://a:1".to_string()]);
        let unproven = chain::ElectrumProbe { ok: true, detail: "no genesis".into(), server_version: None, tip_height: Some(9), genesis_ok: None };
        test.server_done(0, &unproven);
        let s = &progress.report("t")["servers"][0];
        assert_eq!((&s["state"], &s["tip_height"], &s["detail"]), (&serde_json::json!("failed"), &serde_json::json!(9), &serde_json::json!("no genesis")));
    }
}
