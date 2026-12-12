//! The in-memory pretend network (tests only): the [`BroadcastPort`] adapter that send
//! tests run on instead of a fake Electrum server on a socket.
//!
//! One shared mempool (a set of txids) behind any number of pretend servers, keyed by the
//! electrum URL a send connects to. Every server answers from the default script unless the
//! test scripted that server with [`PretendNetwork::server`]. A script says how the server
//! behaves: refusals (sticky or one-shot), a refusal for a transaction it nevertheless
//! takes, lookups that get no answer, the tip it reports, its relay floor and fee estimate,
//! and whether it answers a dial at all. The network records every dial and every accepted
//! send, in order.
//!
//! Install it with [`crate::state::AppState::use_pretend_network`]: the scheduler's send
//! route then dials it instead of opening a connection.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use bdk_wallet::bitcoin::Transaction;

use crate::broadcast_port::BroadcastPort;

/// Bitcoin Core's RPC_IN_WARMUP refusal text — what a node still starting up answers.
pub(crate) const WARMING_UP: &str = "Loading block index…";
/// A refusal for a fee below the node's mempool floor.
pub(crate) const MIN_FEE_NOT_MET: &str = "mempool min fee not met, 300 < 600";

/// How one pretend server behaves.
#[derive(Debug, Clone, Default)]
struct Script {
    /// Refuse every broadcast with this text.
    refuse: Option<String>,
    /// Refuse the next broadcasts with these texts, one each (before `refuse`).
    refuse_next: VecDeque<String>,
    /// Refuse every broadcast, but take the transaction into the mempool anyway (a server
    /// that errors on a transaction it accepted).
    refuse_but_take: bool,
    /// `known` / `exists` get no answer (a transport failure, not "unknown").
    lookups_fail: bool,
    /// The tip `(height, block time)`; `None` = the tip cannot be read.
    tip: Option<(u32, u32)>,
    /// The minimum relay fee in sat/vB; `None` = the server does not say.
    relay_fee: Option<f64>,
    /// The fee estimate in sat/vB; `None` = no estimate.
    estimate: Option<f64>,
    /// The server does not answer a dial.
    unreachable: bool,
}

#[derive(Debug, Default)]
struct Inner {
    mempool: HashSet<String>,
    /// Accepted sends in order: `(server url, txid)`.
    sent: Vec<(String, String)>,
    /// Every dial in order (the server url), answered or not.
    dials: Vec<String>,
    default: Script,
    servers: HashMap<String, Script>,
}

impl Inner {
    fn script(&mut self, url: &str) -> &mut Script {
        match self.servers.contains_key(url) {
            true => self.servers.get_mut(url).expect("present"),
            false => &mut self.default,
        }
    }
}

/// The pretend network. Cheap to clone: every clone is the same network, so a test keeps a
/// handle to script and inspect it after installing it.
#[derive(Debug, Clone, Default)]
pub(crate) struct PretendNetwork {
    inner: Arc<Mutex<Inner>>,
    /// `Some(url)` = this handle scripts that one server; `None` = the default script.
    server: Option<String>,
}

impl PretendNetwork {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// A handle that scripts the server at `url` alone (it starts as a well-behaved server,
    /// not as a copy of the default script). Shares the mempool and the records.
    pub(crate) fn server(&self, url: &str) -> Self {
        self.inner.lock().unwrap().servers.entry(url.to_string()).or_default();
        Self { inner: self.inner.clone(), server: Some(url.to_string()) }
    }

    fn edit(&self, f: impl FnOnce(&mut Script)) {
        let mut inner = self.inner.lock().unwrap();
        let script = match &self.server {
            Some(url) => inner.servers.entry(url.clone()).or_default(),
            None => &mut inner.default,
        };
        f(script);
    }

    // ---- the mempool ----

    /// Put a transaction in the mempool (it was sent before, or someone else sent it).
    pub(crate) fn hold(&self, txid: &str) {
        self.inner.lock().unwrap().mempool.insert(txid.to_string());
    }
    /// Is this txid in the mempool?
    pub(crate) fn holds(&self, txid: &str) -> bool {
        self.inner.lock().unwrap().mempool.contains(txid)
    }
    /// Every transaction leaves the mempool (evicted).
    pub(crate) fn evict_all(&self) {
        self.inner.lock().unwrap().mempool.clear();
    }

    // ---- the script of this handle's server (or the default) ----

    /// Refuse every broadcast with `reason` (`None` = accept again).
    pub(crate) fn refuse(&self, reason: Option<&str>) {
        self.edit(|s| s.refuse = reason.map(str::to_string));
    }
    /// Refuse the next broadcast with `reason`, once (queued after earlier one-shot refusals).
    pub(crate) fn refuse_next(&self, reason: &str) {
        self.edit(|s| s.refuse_next.push_back(reason.to_string()));
    }
    /// The node is warming up: every broadcast is refused with [`WARMING_UP`] (`false` = ready).
    pub(crate) fn warming_up(&self, on: bool) {
        self.refuse(on.then_some(WARMING_UP));
    }
    /// Refuse every broadcast but take the transaction anyway (it counts as sent).
    pub(crate) fn refuse_but_take(&self, on: bool) {
        self.edit(|s| s.refuse_but_take = on);
    }
    /// Lookups (`known`, `exists`) get no answer.
    pub(crate) fn lookups_fail(&self, on: bool) {
        self.edit(|s| s.lookups_fail = on);
    }
    /// The tip the server reports: its newest block at `time` (`None` = no answer).
    pub(crate) fn tip(&self, tip: Option<(u32, u32)>) {
        self.edit(|s| s.tip = tip);
    }
    /// A tip whose newest block is `age` seconds older than `now` (catching up when that is
    /// past the network's limit).
    pub(crate) fn tip_behind(&self, now: u64, age: u64) {
        self.tip(Some((500, now.saturating_sub(age) as u32)));
    }
    /// The server's minimum relay fee in sat/vB (`None` = it does not say).
    #[allow(dead_code)] // for D107 relay-floor and fee-staleness tests; no pretend-network test scripts it yet
    pub(crate) fn relay_fee(&self, rate: Option<f64>) {
        self.edit(|s| s.relay_fee = rate);
    }
    /// The fee estimate in sat/vB (`None` = no estimate).
    #[allow(dead_code)] // for D107 relay-floor and fee-staleness tests; no pretend-network test scripts it yet
    pub(crate) fn estimate(&self, rate: Option<f64>) {
        self.edit(|s| s.estimate = rate);
    }
    /// The server does not answer a dial.
    pub(crate) fn unreachable(&self, on: bool) {
        self.edit(|s| s.unreachable = on);
    }

    // ---- the records ----

    /// The txids of every accepted send, in order (this handle's server only, when it has one).
    pub(crate) fn sent(&self) -> Vec<String> {
        let inner = self.inner.lock().unwrap();
        inner.sent.iter()
            .filter(|(url, _)| self.server.as_ref().is_none_or(|s| s == url))
            .map(|(_, txid)| txid.clone())
            .collect()
    }
    /// How many times a send connection was dialled (this handle's server only, when it has one).
    pub(crate) fn dials(&self) -> usize {
        let inner = self.inner.lock().unwrap();
        inner.dials.iter().filter(|url| self.server.as_ref().is_none_or(|s| s == *url)).count()
    }

    /// A send connection to the server at `url` — what the send route's dial gets.
    pub(crate) fn dial(&self, url: &str) -> chain::Result<PretendConnection> {
        let mut inner = self.inner.lock().unwrap();
        inner.dials.push(url.to_string());
        if inner.script(url).unreachable {
            return Err(chain::Error::Unreachable(format!("{url}: connection refused")));
        }
        Ok(PretendConnection { inner: self.inner.clone(), url: url.to_string() })
    }
}

/// One connection to one pretend server.
pub(crate) struct PretendConnection {
    inner: Arc<Mutex<Inner>>,
    url: String,
}

impl PretendConnection {
    fn lookup(&self, txid: &str) -> chain::Result<bool> {
        let mut inner = self.inner.lock().unwrap();
        if inner.script(&self.url).lookups_fail {
            return Err(chain::Error::Unreachable("the server hung up on the lookup".into()));
        }
        Ok(inner.mempool.contains(txid))
    }
}

impl BroadcastPort for PretendConnection {
    fn broadcast(&self, tx: &Transaction) -> chain::Result<String> {
        let txid = tx.compute_txid().to_string();
        let mut inner = self.inner.lock().unwrap();
        let script = inner.script(&self.url);
        let refusal = script.refuse_next.pop_front().or_else(|| script.refuse.clone());
        let take = script.refuse_but_take;
        if take {
            inner.mempool.insert(txid.clone());
            inner.sent.push((self.url.clone(), txid.clone()));
            return Err(chain::Error::Broadcast("the server answered with an error".into()));
        }
        if let Some(reason) = refusal {
            return Err(chain::Error::Broadcast(reason));
        }
        inner.mempool.insert(txid.clone());
        inner.sent.push((self.url.clone(), txid.clone()));
        Ok(txid)
    }
    fn known(&self, tx: &Transaction) -> chain::Result<bool> {
        self.lookup(&tx.compute_txid().to_string())
    }
    fn exists(&self, txid: &str) -> chain::Result<bool> {
        self.lookup(txid)
    }
    fn relay_fee(&self) -> chain::Result<f64> {
        let mut inner = self.inner.lock().unwrap();
        inner.script(&self.url).relay_fee.ok_or_else(|| chain::Error::FeeEstimation("relayfee: not answered".into()))
    }
    fn estimate_fee(&self, _blocks: usize) -> chain::Result<f64> {
        let mut inner = self.inner.lock().unwrap();
        inner.script(&self.url).estimate.ok_or_else(|| chain::Error::FeeEstimation("no estimate".into()))
    }
    fn tip(&self) -> chain::Result<(u32, u32)> {
        let mut inner = self.inner.lock().unwrap();
        inner.script(&self.url).tip.ok_or_else(|| chain::Error::Electrum("headers.subscribe: no answer".into()))
    }
}
