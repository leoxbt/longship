//! A process-wide count of every outbound connection this crate attempts (D93).
//!
//! Every Electrum connection the app makes — reads, sends, probes, the wallet tools — is
//! built in this crate, and so is the Tor proof. Counting them here, at the one place they
//! are dialled, means the audit trail can account for *every* server the app talked to and
//! how (over Tor on its own circuit, over Tor on a shared one, or directly), whichever
//! route or beat asked for the connection. The server crate drains the counts into the
//! open vault's log; nothing here is persisted and nothing here touches the network.

use std::collections::BTreeMap;
use std::sync::Mutex;

/// How a connection reached its server.
pub const TRANSPORT_TOR_ISOLATED: &str = "tor+own_circuit";
pub const TRANSPORT_TOR_SHARED: &str = "tor";
pub const TRANSPORT_DIRECT: &str = "direct";

/// The connections made to one server over one kind of transport since the last drain.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Contact {
    /// `host:port` that was dialled.
    pub server: String,
    /// [`TRANSPORT_TOR_ISOLATED`], [`TRANSPORT_TOR_SHARED`] or [`TRANSPORT_DIRECT`].
    pub transport: &'static str,
    /// Connections whose server answered.
    pub ok: u64,
    /// Connections that failed before the server answered.
    pub failed: u64,
}

/// `host:port` of an electrum URL — the form the audit trail names a server in.
pub fn server_label(url: &str) -> String {
    url.strip_prefix("tcp://").or_else(|| url.strip_prefix("ssl://")).unwrap_or(url).to_string()
}

/// The counters behind [`note`] / [`take_contacts`]; a type of its own so tests can count
/// on a private instance instead of the process-wide one.
#[derive(Debug, Default)]
pub struct Ledger(Mutex<Counts>);

/// `(server, transport)` → `(answered, failed)`.
type Counts = BTreeMap<(String, &'static str), (u64, u64)>;

impl Ledger {
    pub const fn new() -> Self {
        Ledger(Mutex::new(BTreeMap::new()))
    }

    /// Count one connection attempt to `server` (`host:port` or an electrum URL).
    pub fn note(&self, server: &str, tor: bool, isolated: bool, ok: bool) {
        let transport = match (tor, isolated) {
            (true, true) => TRANSPORT_TOR_ISOLATED,
            (true, false) => TRANSPORT_TOR_SHARED,
            (false, _) => TRANSPORT_DIRECT,
        };
        if let Ok(mut map) = self.0.lock() {
            let entry = map.entry((server_label(server), transport)).or_insert((0, 0));
            if ok {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
        }
    }

    /// Everything counted since the last call, ordered by server; the counters start over.
    pub fn take(&self) -> Vec<Contact> {
        let map = match self.0.lock() {
            Ok(mut map) => std::mem::take(&mut *map),
            Err(_) => return Vec::new(),
        };
        Self::contacts(map)
    }

    /// Put drained counts back (D117): a caller that could not store what [`Self::take`]
    /// gave it returns them, so the next drain still accounts for those contacts.
    pub fn restore(&self, contacts: Vec<Contact>) {
        if let Ok(mut map) = self.0.lock() {
            for c in contacts {
                let entry = map.entry((c.server, c.transport)).or_insert((0, 0));
                entry.0 += c.ok;
                entry.1 += c.failed;
            }
        }
    }

    /// What has been counted since the last [`Self::take`], without starting over.
    pub fn peek(&self) -> Vec<Contact> {
        self.0.lock().map(|map| Self::contacts(map.clone())).unwrap_or_default()
    }

    fn contacts(map: Counts) -> Vec<Contact> {
        map.into_iter()
            .map(|((server, transport), (ok, failed))| Contact { server, transport, ok, failed })
            .collect()
    }
}

static GLOBAL: Ledger = Ledger::new();

/// Count one connection attempt in the process-wide ledger.
pub(crate) fn note(server: &str, tor: bool, isolated: bool, ok: bool) {
    GLOBAL.note(server, tor, isolated, ok);
}

/// Drain the process-wide ledger: every server contacted since the last drain.
pub fn take_contacts() -> Vec<Contact> {
    GLOBAL.take()
}

/// Put drained contacts back into the process-wide ledger ([`Ledger::restore`]).
pub fn restore_contacts(contacts: Vec<Contact>) {
    GLOBAL.restore(contacts);
}

/// The process-wide ledger as it stands, without draining it.
pub fn peek_contacts() -> Vec<Contact> {
    GLOBAL.peek()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contacts_are_counted_per_server_and_transport_and_drained_once() {
        let ledger = Ledger::new();
        ledger.note("tcp://127.0.0.1:50001", false, false, true);
        ledger.note("tcp://127.0.0.1:50001", false, false, true);
        ledger.note("ssl://abc.onion:50002", true, true, true);
        ledger.note("ssl://abc.onion:50002", true, true, false);
        // A probe of the same server on a shared circuit is a different line.
        ledger.note("ssl://abc.onion:50002", true, false, true);
        // "Isolated" means nothing without Tor.
        ledger.note("check.example:443", false, true, false);
        assert_eq!(ledger.take(), vec![
            Contact { server: "127.0.0.1:50001".into(), transport: TRANSPORT_DIRECT, ok: 2, failed: 0 },
            Contact { server: "abc.onion:50002".into(), transport: TRANSPORT_TOR_SHARED, ok: 1, failed: 0 },
            Contact { server: "abc.onion:50002".into(), transport: TRANSPORT_TOR_ISOLATED, ok: 1, failed: 1 },
            Contact { server: "check.example:443".into(), transport: TRANSPORT_DIRECT, ok: 0, failed: 1 },
        ]);
        assert!(ledger.take().is_empty(), "a drain starts the counters over");
        ledger.note("tcp://127.0.0.1:50001", false, false, true);
        assert_eq!(ledger.peek().len(), 1);
        assert_eq!(ledger.peek(), ledger.take(), "a peek does not drain");
    }

    /// D117: counts given back after a failed write are counted again, added to what came
    /// in meanwhile (review 2026-10-30, PR #4).
    #[test]
    fn restored_contacts_are_drained_again() {
        let ledger = Ledger::new();
        ledger.note("tcp://127.0.0.1:50001", false, false, true);
        let taken = ledger.take();
        ledger.note("tcp://127.0.0.1:50001", false, false, false);
        ledger.restore(taken);
        assert_eq!(ledger.take(), vec![Contact { server: "127.0.0.1:50001".into(), transport: TRANSPORT_DIRECT, ok: 1, failed: 1 }]);
    }

    #[test]
    fn server_label_strips_the_scheme_only() {
        assert_eq!(server_label("ssl://abc.onion:50002"), "abc.onion:50002");
        assert_eq!(server_label("tcp://[::1]:50001"), "[::1]:50001");
        assert_eq!(server_label("check.torproject.org:443"), "check.torproject.org:443");
    }
}
