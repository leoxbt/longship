//! The broadcast port: the narrow slice of a chain connection that sending uses — hand a
//! transaction over, ask whether the network knows it, read the server's relay floor, the
//! market estimate and its tip, and from the tip whether it is still catching up.
//!
//! Two adapters: [`chain::ChainService`] in production (the real Electrum connection, opened
//! per send by the scheduler's broadcast route), and the in-memory pretend network in tests
//! (`crate::pretend_network`), so the send rules are tested without sockets. Everything else
//! a chain connection does (wallet sync, header checks, address history) is not part of it.

use bdk_wallet::bitcoin::Transaction;

/// What a send needs from the server it is handed to. Errors are the chain crate's: their
/// text is what the trail records and what [`crate::scheduler::node_not_ready`] reads.
pub(crate) trait BroadcastPort {
    /// Hand a signed transaction over; `Ok` carries the **locally computed** txid.
    fn broadcast(&self, tx: &Transaction) -> chain::Result<String>;
    /// Does the server know this transaction (mempool or block)? `Ok(false)` only when it
    /// answered "unknown"; a transport failure is an `Err` (it proves nothing).
    fn known(&self, tx: &Transaction) -> chain::Result<bool>;
    /// [`Self::known`] by txid alone, for a lease whose signed bytes are gone.
    fn exists(&self, txid: &str) -> chain::Result<bool>;
    /// The server's minimum relay fee in sat/vB (D107). `Err` = it does not say.
    fn relay_fee(&self) -> chain::Result<f64>;
    /// The market fee estimate in sat/vB for confirmation within `blocks`.
    fn estimate_fee(&self, blocks: usize) -> chain::Result<f64>;
    /// The server's tip as `(height, block time)` (D122).
    fn tip(&self) -> chain::Result<(u32, u32)>;

    /// D122: is the server still catching up — its newest block far older than the clock
    /// ([`chain::tip_is_stale`])? `Some((tip height, tip age secs))` when it is. A tip that
    /// cannot be read is NOT "catching up": the send's own errors decide that case.
    fn catching_up(&self, network: wallet::Network, now: u64) -> Option<(u32, u64)> {
        let (height, time) = self.tip().ok()?;
        chain::tip_is_stale(network, time, now).map(|age| (height, age))
    }
}

impl BroadcastPort for chain::ChainService {
    fn broadcast(&self, tx: &Transaction) -> chain::Result<String> {
        chain::ChainService::broadcast(self, tx)
    }
    fn known(&self, tx: &Transaction) -> chain::Result<bool> {
        self.transaction_known(tx)
    }
    fn exists(&self, txid: &str) -> chain::Result<bool> {
        self.transaction_exists(txid)
    }
    fn relay_fee(&self) -> chain::Result<f64> {
        chain::ChainService::relay_fee(self)
    }
    fn estimate_fee(&self, blocks: usize) -> chain::Result<f64> {
        chain::ChainService::estimate_fee(self, blocks)
    }
    fn tip(&self) -> chain::Result<(u32, u32)> {
        chain::ChainService::tip(self)
    }
}

/// Open the send connection to one server: a stream-isolated connection in production.
/// Returns the port and the one-way tag of the connection's isolation credentials (`None`
/// = not isolated). In tests with a pretend network installed on the state, the pretend
/// network answers instead (no socket is opened).
pub(crate) fn dial(
    state: &crate::state::AppState,
    backend: chain::ChainBackend,
    network: wallet::Network,
) -> chain::Result<(Box<dyn BroadcastPort>, Option<String>)> {
    #[cfg(test)]
    if let Some(net) = state.pretend_network() {
        return net.dial(backend.electrum_url()).map(|c| (Box::new(c) as Box<dyn BroadcastPort>, None));
    }
    #[cfg(not(test))]
    let _ = state;
    let (svc, _isolated) = chain::ChainService::new_isolated(backend, network)?;
    let tag = svc.isolation_tag().map(str::to_string);
    Ok((Box::new(svc), tag))
}
