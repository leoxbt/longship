//! The chain service: syncs watch-only wallets from Electrum, estimates fees, broadcasts.
//!
//! Built on `bdk_electrum::BdkElectrumClient`. Transport is chosen by [`ChainBackend`]
//! (Tor for production, direct for regtest). Sync results are applied to the in-memory BDK
//! wallet and folded into the `store` (the persistent source of truth for the UTXO set).

use bdk_electrum::BdkElectrumClient;
use electrum_client::{Client, ConfigBuilder, Socks5Config};
use wallet::{LocalUtxo, WatchWallet};

use crate::backend::ChainBackend;
use crate::error::{Error, Result};
use crate::scan_memory::ScanMemory;
use crate::tor::{NewnymOutcome, TorControl};

/// Fresh random SOCKS5 credentials for one stream-isolated connection (D60). The values
/// carry no meaning — Tor only compares them — so they are never logged or stored (the
/// audit trail gets [`isolation_tag`], a one-way tag of them). 16
/// alphanumeric characters each: well inside RFC 1929's 255-byte fields, and 96 bits of
/// entropy is far beyond what "distinct from every other stream" needs.
pub(crate) fn isolation_credentials() -> (String, String) {
    use rand::distributions::Alphanumeric;
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let mut token = || (&mut rng).sample_iter(Alphanumeric).take(16).map(char::from).collect::<String>();
    (token(), token())
}

/// A short one-way tag of one connection's isolation credentials (D92): the first four
/// bytes of their SHA-256, as hex. It is what a send's audit event records, so two sends
/// can be told apart afterwards — two different tags mean Tor was handed two different
/// credential pairs, i.e. was asked for two separate circuits. It says nothing about which
/// relays Tor then chose; only a control port could.
pub(crate) fn isolation_tag(user: &str, pass: &str) -> String {
    use bdk_wallet::bitcoin::hashes::{sha256, Hash};
    let digest = sha256::Hash::hash(format!("{user}:{pass}").as_bytes());
    digest.to_byte_array()[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Full-scan stop gap: how many consecutive unused addresses before we stop scanning a
/// keychain. 50, deliberately above the common wallet default of 20: for a MIGRATION tool a
/// too-small gap means silently leaving coins behind in the old wallet (the scan just stops
/// early and the balance looks complete). Costs a few extra batched electrum queries.
const STOP_GAP: usize = 50;
/// Electrum batch size for script-history requests.
const BATCH_SIZE: usize = 10;
/// We need previous txouts to compute fees on spends of wallet inputs.
const FETCH_PREV_TXOUTS: bool = true;

/// How long a [`ChainService`] connection waits for the server: to connect, and for each
/// answer. Generous: a Tor circuit to a .onion electrum can take 10-20s to establish.
pub const REQUEST_TIMEOUT_SECS: u64 = 60;

/// The chain service. Owns the electrum client; applies updates to wallets.
pub struct ChainService {
    client: BdkElectrumClient<Client>,
    backend: ChainBackend,
    network: wallet::Network,
    /// [`isolation_tag`] of this connection's SOCKS5 credentials; `None` when the
    /// connection is not stream-isolated.
    isolation_tag: Option<String>,
    /// How long this connection waits for one answer, in seconds: the timeout its client
    /// was built with, and the number a timed-out scan names.
    request_timeout_secs: u64,
}

/// One address's on-chain status as electrum reports it (see
/// [`ChainService::address_statuses`] for the exact semantics).
#[derive(Debug, Clone, serde::Serialize)]
pub struct AddressStatus {
    /// Confirmed balance in sats.
    pub confirmed_sats: u64,
    /// Unconfirmed mempool delta in sats (negative while a spend is pending).
    pub unconfirmed_sats: i64,
    /// Distinct transactions touching this address (funding + spending, mempool included).
    pub tx_count: u32,
}

/// What happened when a [`ChainService`] was built with identity rotation: did we NEWNYM, and
/// a short note for logging/status. Privacy honesty lives in the note: a rotated circuit is a
/// new *exit*, not a new guard.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IdentityInfo {
    /// True when a fresh `SIGNAL NEWNYM` succeeded for this construction.
    pub rotated: bool,
    /// Human-readable circuit note, e.g. "newnym ok (new exit)" / "reused (rate-limited)" /
    /// "no control port configured".
    pub circuit_note: String,
}

impl ChainService {
    /// Build a chain service for `network` over `backend`.
    ///
    /// Enforces the Tor-for-mainnet rule before connecting (see [`ChainBackend`]).
    pub fn new(backend: ChainBackend, network: wallet::Network) -> Result<Self> {
        Self::connect(backend, network, false, REQUEST_TIMEOUT_SECS)
    }

    /// [`Self::new`], waiting `request_timeout_secs` for each answer instead of
    /// [`REQUEST_TIMEOUT_SECS`]. The source scan a user starts builds every one of its
    /// connections with this, the second try's included, and passes the timeout its server
    /// state holds: [`REQUEST_TIMEOUT_SECS`] unless a test shortened it, so that a server
    /// that never answers is given up on in seconds, not minutes.
    pub fn with_request_timeout(
        backend: ChainBackend,
        network: wallet::Network,
        request_timeout_secs: u64,
    ) -> Result<Self> {
        Self::connect(backend, network, false, request_timeout_secs)
    }

    /// Build a chain service whose Tor connection is **stream-isolated** (D60): the SOCKS5
    /// handshake carries fresh random credentials, and Tor's default `IsolateSOCKSAuth`
    /// gives streams with different credentials their own circuit. Every broadcast therefore
    /// rides a circuit no other connection of this app shares — with no control port, so
    /// it works where NEWNYM cannot (a StartOS box). Same honest limit as NEWNYM: a new
    /// circuit, not a new guard. Returns whether isolation applied (false for a direct
    /// backend, where there is nothing to isolate).
    pub fn new_isolated(backend: ChainBackend, network: wallet::Network) -> Result<(Self, bool)> {
        let isolated = backend.socks5().is_some();
        Ok((Self::connect(backend, network, isolated, REQUEST_TIMEOUT_SECS)?, isolated))
    }

    fn connect(
        backend: ChainBackend,
        network: wallet::Network,
        isolate: bool,
        request_timeout_secs: u64,
    ) -> Result<Self> {
        // Refused before anything is dialled — not a contact.
        backend.enforce_tor_for_mainnet(network)?;
        // Every connection the app makes to an Electrum server is counted here, whoever
        // asked for it (D93): the audit trail accounts for each server contacted and how.
        let (url, tor) = (backend.electrum_url().to_string(), backend.socks5().is_some());
        let connected = Self::dial(backend, network, isolate, request_timeout_secs);
        crate::ledger::note(&url, tor, isolate && tor, connected.is_ok());
        connected
    }

    fn dial(
        backend: ChainBackend,
        network: wallet::Network,
        isolate: bool,
        request_timeout_secs: u64,
    ) -> Result<Self> {
        let mut builder = ConfigBuilder::new();
        builder = builder.timeout(Some(std::time::Duration::from_secs(request_timeout_secs)));
        // An onion's address authenticates the server; its TLS certificate (if `ssl://`) is
        // typically self-signed or odd, so domain/CA validation is switched off for onions
        // only — never for a clearnet `ssl://` host.
        if crate::backend::is_onion_url(backend.electrum_url()) {
            builder = builder.validate_domain(false);
        }
        let mut tag = None;
        if let Some(socks5) = backend.socks5() {
            // electrum-client wants a ToSocketAddrs; Socks5Config accepts &str of host:port.
            let config = if isolate {
                let (user, pass) = isolation_credentials();
                tag = Some(isolation_tag(&user, &pass));
                Socks5Config::with_credentials(socks5.to_string(), user, pass)
            } else {
                Socks5Config::new(socks5.to_string())
            };
            builder = builder.socks5(Some(config));
        }
        let config = builder.build();
        let raw = Client::from_config(&backend.dial_url()?, config).map_err(|e| {
            // Only a timeout is put in words: every other reason keeps its own, which the
            // scheduler reads (a refused connection is a node that is not ready).
            let reason = if timed_out(&e) {
                // Not a warning: every caller reports the error this becomes.
                tracing::info!(error = %e, timeout_secs = request_timeout_secs, "connecting got no answer from the server");
                format!("it did not answer within {request_timeout_secs} s ({})", silent_because(backend.socks5().is_some()))
            } else {
                e.to_string()
            };
            Error::Electrum(format!("connect {}: {reason}", backend.electrum_url()))
        })?;

        // A successful TCP connect proves nothing about the server: a port-forward (Docker,
        // SSH, socat) accepts connections even when the process behind it is dead. One ping
        // makes "connected" mean the Electrum protocol actually answered.
        {
            use electrum_client::ElectrumApi;
            raw.ping().map_err(|e| {
                // The same words as a scan that timed out; the raw error goes to the log.
                let reason = if timed_out(&e) {
                    tracing::warn!(error = %e, timeout_secs = request_timeout_secs, "ping got no answer from the read server");
                    no_answer_within(request_timeout_secs)
                } else {
                    e.to_string()
                };
                Error::Electrum(format!(
                    "{} accepted the connection but did not answer Electrum RPC — is the \
                     server behind the port actually running? ({reason})",
                    backend.electrum_url()
                ))
            })?;
        }

        tracing::info!(
            url = backend.electrum_url(),
            tor = backend.socks5().is_some(),
            isolated = isolate,
            ?network,
            "chain service connected"
        );
        Ok(Self {
            client: BdkElectrumClient::new(raw),
            backend,
            network,
            isolation_tag: tag,
            request_timeout_secs,
        })
    }

    /// The one-way tag of this connection's stream-isolation credentials (D92), for the
    /// audit trail; `None` when the connection is not isolated (a direct backend, or a
    /// read connection).
    pub fn isolation_tag(&self) -> Option<&str> {
        self.isolation_tag.as_deref()
    }

    /// Build a chain service, rotating the Tor identity first when the backend carries a
    /// control-port config. Rotation = `SIGNAL NEWNYM` (rate-limited) *then* the same fresh
    /// client [`Self::new`] builds — the new TCP connection rides the new circuit.
    ///
    /// Returns the service plus an [`IdentityInfo`] describing what happened, for logging and
    /// the status surface. When there's no control config this is exactly `new` +
    /// `rotated: false`.
    pub fn new_with_identity(
        backend: ChainBackend,
        network: wallet::Network,
    ) -> Result<(Self, IdentityInfo)> {
        let identity = match backend.control() {
            Some(control) => {
                match TorControl::connect(&control.control_addr, &control.auth)
                    .and_then(|mut c| c.new_identity(&control.control_addr))
                {
                    Ok(NewnymOutcome::Rotated) => IdentityInfo {
                        rotated: true,
                        circuit_note: "newnym ok (new exit)".into(),
                    },
                    Ok(NewnymOutcome::ReusedRateLimited) => IdentityInfo {
                        rotated: false,
                        circuit_note: "reused circuit (NEWNYM rate-limited)".into(),
                    },
                    Err(e) => {
                        // A control-port failure must NOT silently degrade to no rotation —
                        // surface it in the note, but still connect (a working single circuit is
                        // better than a refused broadcast; the note keeps it honest in the log).
                        tracing::warn!(error = %e, "tor identity rotation failed; connecting without rotation");
                        IdentityInfo {
                            rotated: false,
                            circuit_note: format!("rotation failed: {e}"),
                        }
                    }
                }
            }
            None => IdentityInfo {
                rotated: false,
                circuit_note: "no control port configured".into(),
            },
        };
        let svc = Self::new(backend, network)?;
        Ok((svc, identity))
    }

    /// The backend in use.
    pub fn backend(&self) -> &ChainBackend {
        &self.backend
    }

    /// The network this service is bound to.
    pub fn network(&self) -> wallet::Network {
        self.network
    }

    /// Full-scan a watch-only wallet and apply the update, returning its UTXOs.
    ///
    /// Use this on first import (unknown which addresses are used). For subsequent refreshes
    /// prefer [`Self::sync_wallet`], which only re-scans revealed scripts.
    pub fn full_scan_wallet(&self, wallet: &mut WatchWallet) -> Result<Vec<LocalUtxo>> {
        self.full_scan_wallet_counted(wallet, || ())
    }

    /// [`Self::full_scan_wallet`], calling `on_checked` once for each address the scan
    /// asks the server about, as it goes. The callback gets nothing: which address it was
    /// stays inside this crate; a caller can only count.
    pub fn full_scan_wallet_counted(
        &self,
        wallet: &mut WatchWallet,
        on_checked: impl FnMut() + Send + 'static,
    ) -> Result<Vec<LocalUtxo>> {
        self.full_scan_with(&self.client, wallet, on_checked)
    }

    /// [`Self::full_scan_wallet_counted`] for a wallet that is scanned again and again
    /// (D176): what `memory` holds is not downloaded again, and what this scan reads is
    /// added to it, also when the scan fails. Only a scan reads the memory; "does the server know this transaction?"
    /// is always asked of the server.
    pub fn full_scan_wallet_remembering(
        &self,
        wallet: &mut WatchWallet,
        memory: &ScanMemory,
        on_checked: impl FnMut() + Send + 'static,
    ) -> Result<Vec<LocalUtxo>> {
        self.full_scan_with(&memory.client(&self.client.inner), wallet, on_checked)
    }

    fn full_scan_with<E: electrum_client::ElectrumApi>(
        &self,
        client: &BdkElectrumClient<E>,
        wallet: &mut WatchWallet,
        mut on_checked: impl FnMut() + Send + 'static,
    ) -> Result<Vec<LocalUtxo>> {
        let request = wallet.bdk().start_full_scan().inspect(move |_, _, _| on_checked()).build();
        let update = client
            .full_scan(request, STOP_GAP, BATCH_SIZE, FETCH_PREV_TXOUTS)
            .map_err(|e| scan_error("full_scan", &e, self.request_timeout_secs))?;
        wallet
            .bdk_mut()
            .apply_update(update)
            .map_err(|e| Error::Wallet(wallet::Error::Bdk(e.to_string())))?;
        Ok(wallet.list_utxos())
    }

    /// Incremental sync of a wallet's already-revealed scripts.
    pub fn sync_wallet(&self, wallet: &mut WatchWallet) -> Result<Vec<LocalUtxo>> {
        let request = wallet.bdk().start_sync_with_revealed_spks().build();
        let update = self
            .client
            .sync(request, BATCH_SIZE, FETCH_PREV_TXOUTS)
            .map_err(|e| scan_error("sync", &e, self.request_timeout_secs))?;
        wallet
            .bdk_mut()
            .apply_update(update)
            .map_err(|e| Error::Wallet(wallet::Error::Bdk(e.to_string())))?;
        Ok(wallet.list_utxos())
    }

    /// Broadcast a fully-signed transaction, returning the **locally computed** txid —
    /// never the server-reported one. Confirmation tracking is by txid, so a lying server
    /// returning a bogus txid must not be able to poison it; the tx we hold in hand is the
    /// authority on its own id.
    pub fn broadcast(&self, tx: &bdk_wallet::bitcoin::Transaction) -> Result<String> {
        let local = tx.compute_txid();
        let reported = self
            .client
            .transaction_broadcast(tx)
            .map_err(|e| Error::Broadcast(e.to_string()))?;
        if reported != local {
            tracing::warn!(local = %local, reported = %reported,
                "electrum server reported a different txid than locally computed — using local");
        }
        Ok(local.to_string())
    }

    /// Does the server know this transaction (mempool or block)? Used to VERIFY the
    /// "already in mempool" case after a broadcast error instead of string-matching error
    /// text — a re-broadcast after a crash-between-send-and-write lands here and must count
    /// as success, or the tx would rack up failure strikes for already being out.
    ///
    /// `Ok(false)` only when the server genuinely answered "unknown tx" (a protocol-level
    /// error). A transport failure propagates as `Err` — an unreachable server proves
    /// nothing about the tx's absence, and treating it as absent lets a broadcast tx be
    /// struck failed.
    pub fn transaction_exists(&self, txid: &str) -> Result<bool> {
        let txid: bdk_wallet::bitcoin::Txid = txid
            .parse()
            .map_err(|e| Error::Broadcast(format!("bad txid {txid}: {e}")))?;
        match self.client.fetch_tx(txid) {
            Ok(_) => Ok(true),
            Err(e) => fetch_absence(e),
        }
    }

    /// Fetch a full transaction by txid. `Ok(None)` only when the server genuinely
    /// answered "unknown tx"; a transport failure propagates as `Err` (same absence
    /// semantics as [`Self::transaction_exists`]). Used by the conflict-release check
    /// (audit N5) to read a spent input's funding script and to prove a competing
    /// spender really consumes the same outpoint.
    pub fn fetch_transaction(
        &self,
        txid: &str,
    ) -> Result<Option<bdk_wallet::bitcoin::Transaction>> {
        let txid: bdk_wallet::bitcoin::Txid = txid
            .parse()
            .map_err(|e| Error::Broadcast(format!("bad txid {txid}: {e}")))?;
        match self.client.fetch_tx(txid) {
            Ok(tx) => Ok(Some((*tx).clone())),
            Err(e) => fetch_absence(e).map(|_| None),
        }
    }

    /// The electrum history of one script: `(txid, height)` per transaction touching it —
    /// funding AND spending, in server order. Electrum reports mempool entries with
    /// height <= 0 (0 = all inputs confirmed, -1 = unconfirmed parent), so `height > 0`
    /// is the "confirmed" test. Any failure is an `Err`; callers that gate destructive
    /// actions on this data must fail CLOSED on it.
    pub fn script_history(
        &self,
        script: &bdk_wallet::bitcoin::Script,
    ) -> Result<Vec<(String, i32)>> {
        use electrum_client::ElectrumApi;
        let entries = self
            .client
            .inner
            .script_get_history(script)
            .map_err(|e| Error::Electrum(format!("get_history: {e}")))?;
        Ok(entries
            .into_iter()
            .map(|h| (h.tx_hash.to_string(), h.height))
            .collect())
    }

    /// Full on-chain usage count per address, via electrum `get_history` — batched in one
    /// round-trip (`blockchain.scripthash.get_history` per script).
    ///
    /// **Count semantics (the honest one electrum can give cheaply):** the number of
    /// distinct transactions touching the address's script — funding AND spending, mempool
    /// included. Electrum's history is tx-level with no direction, so counting "funding
    /// events" would need fetching every listed tx and inspecting its outputs; we don't.
    /// A plain receive-then-spend address therefore counts 2, and any count > 1 means the
    /// address links multiple transactions together on-chain. Mempool entries count too:
    /// linkability doesn't wait for confirmation.
    ///
    /// Callers pass ONLY addresses that matter (e.g. those holding synced UTXOs), never a
    /// whole scan range. Returns `(address, count)` pairs in input order. Any failure —
    /// transport, a server without history support, an unparsable address — is an `Err` the
    /// caller must degrade on (mark history unknown), never a reason to fail a sync.
    pub fn address_history_counts(&self, addresses: &[String]) -> Result<Vec<(String, u32)>> {
        use electrum_client::ElectrumApi;
        use std::str::FromStr;
        let scripts: Vec<bdk_wallet::bitcoin::ScriptBuf> = addresses
            .iter()
            .map(|a| {
                bdk_wallet::bitcoin::Address::from_str(a)
                    .map_err(|e| Error::Electrum(format!("bad address '{a}': {e}")))?
                    .require_network(self.network)
                    .map_err(|_| Error::Electrum(format!("address '{a}' is not for {:?}", self.network)))
                    .map(|a| a.script_pubkey())
            })
            .collect::<Result<_>>()?;
        let script_refs: Vec<&bdk_wallet::bitcoin::Script> =
            scripts.iter().map(|s| s.as_script()).collect();
        let histories = self
            .client
            .inner
            .batch_script_get_history(&script_refs)
            .map_err(|e| Error::Electrum(format!("get_history: {e}")))?;
        if histories.len() != addresses.len() {
            return Err(Error::Electrum(format!(
                "get_history returned {} results for {} addresses",
                histories.len(),
                addresses.len()
            )));
        }
        Ok(addresses
            .iter()
            .zip(histories)
            .map(|(a, h)| (a.clone(), h.len() as u32))
            .collect())
    }

    /// Balance + usage per address, batched over electrum — one round-trip for
    /// `blockchain.scripthash.get_balance` and one for `get_history`.
    ///
    /// Balance semantics are electrum's: `confirmed` sats plus an `unconfirmed` mempool
    /// delta (negative while a spend of the address is pending). Usage reuses the
    /// [`Self::address_history_counts`] semantics — distinct transactions touching the
    /// script, funding AND spending, mempool included — so `tx_count > 0` with a zero
    /// balance is a spent-through ("used, empty") address. Results come back in input
    /// order, one per address.
    pub fn address_statuses(&self, addresses: &[String]) -> Result<Vec<AddressStatus>> {
        use electrum_client::ElectrumApi;
        use std::str::FromStr;
        let scripts: Vec<bdk_wallet::bitcoin::ScriptBuf> = addresses
            .iter()
            .map(|a| {
                bdk_wallet::bitcoin::Address::from_str(a)
                    .map_err(|e| Error::Electrum(format!("bad address '{a}': {e}")))?
                    .require_network(self.network)
                    .map_err(|_| Error::Electrum(format!("address '{a}' is not for {:?}", self.network)))
                    .map(|a| a.script_pubkey())
            })
            .collect::<Result<_>>()?;
        let script_refs: Vec<&bdk_wallet::bitcoin::Script> =
            scripts.iter().map(|s| s.as_script()).collect();
        let balances = self
            .client
            .inner
            .batch_script_get_balance(&script_refs)
            .map_err(|e| Error::Electrum(format!("get_balance: {e}")))?;
        let histories = self
            .client
            .inner
            .batch_script_get_history(&script_refs)
            .map_err(|e| Error::Electrum(format!("get_history: {e}")))?;
        if balances.len() != addresses.len() || histories.len() != addresses.len() {
            return Err(Error::Electrum(format!(
                "balance/history returned {}/{} results for {} addresses",
                balances.len(),
                histories.len(),
                addresses.len()
            )));
        }
        Ok(balances
            .into_iter()
            .zip(histories)
            .map(|(b, h)| AddressStatus {
                confirmed_sats: b.confirmed,
                unconfirmed_sats: b.unconfirmed,
                tx_count: h.len() as u32,
            })
            .collect())
    }

    /// Estimate the fee rate (sat/vB) targeting confirmation within `blocks`. Errs when the
    /// server has no estimate (electrum reports that as a -1 sentinel, not an error).
    pub fn estimate_fee(&self, blocks: usize) -> Result<f64> {
        use electrum_client::ElectrumApi;
        let feerate = self
            .client
            .inner
            .estimate_fee(blocks, None)
            .map_err(|e| Error::FeeEstimation(e.to_string()))?;
        feerate_sat_per_vb(feerate)
    }

    /// The server's chain tip as `(height, block time)` from `blockchain.headers.subscribe`
    /// (D122). The block time is the header's own timestamp — what [`tip_is_stale`] reads
    /// to tell a node that is still catching up after a restart from one at the live tip.
    /// Not verified against proof-of-work: it only ever HOLDS a send, never records one.
    pub fn tip(&self) -> Result<(u32, u32)> {
        use electrum_client::ElectrumApi;
        let sub = self
            .client
            .inner
            .block_headers_subscribe()
            .map_err(|e| Error::Electrum(format!("headers.subscribe: {e}")))?;
        let height = u32::try_from(sub.height)
            .map_err(|_| Error::Electrum(format!("headers.subscribe reports an absurd tip height {}", sub.height)))?;
        Ok((height, sub.header.time))
    }

    /// The server's minimum relay fee in sat/vB (`blockchain.relayfee`): the lowest rate
    /// its node accepts into its mempool and relays. D107: a sub-1 sat/vB transaction is
    /// not handed to a pool server whose node would refuse it — about one in five bundled
    /// servers still runs a 1 sat/vB floor (measured 2026-10-08). `Err` when the server does
    /// not answer the method (it is deprecated in Electrum protocol 1.6, and two bundled
    /// servers refuse it) — the caller treats that as unknown, not as a refusal.
    pub fn relay_fee(&self) -> Result<f64> {
        use electrum_client::ElectrumApi;
        let feerate = self
            .client
            .inner
            .relay_fee()
            .map_err(|e| Error::FeeEstimation(e.to_string()))?;
        feerate_sat_per_vb(feerate)
    }

    /// Is this transaction known to the server — by `transaction.get` OR by appearing in
    /// the history of any of its own output scripts? (§7 note 58: a server can answer
    /// "unknown tx" for a tx it accepted; the history index is a second, independent
    /// answer, so one lying/lagging `transaction.get` can no longer strike a genuinely
    /// broadcast tx.) `Ok(false)` only when BOTH say unknown; any transport failure is an
    /// `Err` (an unreachable server proves nothing about absence).
    pub fn transaction_known(&self, tx: &bdk_wallet::bitcoin::Transaction) -> Result<bool> {
        let txid = tx.compute_txid();
        match self.client.fetch_tx(txid) {
            Ok(_) => return Ok(true),
            Err(e) => {
                fetch_absence(e)?; // transport → Err; answered-unknown → fall through
            }
        }
        let txid = txid.to_string();
        for out in &tx.output {
            if self
                .script_history(&out.script_pubkey)?
                .iter()
                .any(|(id, _)| *id == txid)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Verify the last `count` headers the server serves (audit F4 — header authenticity):
    /// the tip from `headers.subscribe`, then `block.headers` for the `count` headers ending
    /// at the tip, checked for chain linkage (each `prev_blockhash` is the previous header's
    /// hash), proof-of-work (every header meets its own declared target), a difficulty
    /// floor on mainnet (a fabricated easy chain declares easy `bits`), agreement between
    /// the batch's last header and the subscribed tip, and tip monotonicity across calls
    /// in this process (a server whose chain later gets SHORTER than what it served
    /// before, by more than a plausible reorg, is refused — see
    /// [`TIP_REGRESSION_TOLERANCE`]).
    ///
    /// What this does NOT prove: that the headers are the heaviest chain in existence.
    /// A server with real hashpower (mainnet: hundreds of EH/s to beat the floor for
    /// even a few blocks) or one that serves a stale-but-valid branch is not caught here;
    /// the README states this plainly. It DOES make a cheap lie — a made-up header with
    /// no work, a chain that does not link, a tip that jumps backwards — a refused beat
    /// instead of a recorded confirmation.
    ///
    /// The result carries every verified `(height → hash)` so a caller can tie a block
    /// anchor it got elsewhere (bdk's merkle-checked `block.header` fetch) to THIS chain —
    /// see [`Self::verify_headers_back_to`] when the anchor may be deeper than `count`.
    pub fn verify_recent_headers(&self, count: usize) -> Result<HeaderCheck> {
        self.verify_headers_back_to(count, None)
    }

    /// [`Self::verify_recent_headers`] whose window is extended DOWN to `back_to` (a block
    /// height) when that is deeper than `min_count` headers below the tip — the caller
    /// names the lowest block anchor it needs to tie to the verified chain (post-remediation
    /// H1: bdk's anchor header is fetched by `block.header(h)` and checked only by merkle
    /// proof; a server honest on `block.headers` and forging that one header could mint a
    /// confirmation at depth). The window is fetched in server-sized batches and capped at
    /// [`MAX_VERIFIED_HEADERS`]; an anchor deeper than the cap simply falls outside the
    /// window and [`HeaderCheck::hash_at`] answers `None` for it — the caller refuses to
    /// count it, never guesses.
    pub fn verify_headers_back_to(&self, min_count: usize, back_to: Option<u32>) -> Result<HeaderCheck> {
        use electrum_client::ElectrumApi;
        let sub = self
            .client
            .inner
            .block_headers_subscribe()
            .map_err(|e| header_fetch_error(format!("headers.subscribe: {e}"), &e))?;
        if sub.height > u32::MAX as usize {
            return Err(Error::Electrum(format!(
                "headers.subscribe reports an absurd tip height {} — not a Bitcoin chain",
                sub.height
            )));
        }
        let tip_height = sub.height as u32;
        let wanted = back_to
            .map(|h| tip_height.saturating_sub(h) as usize + 1)
            .unwrap_or(0)
            .max(min_count);
        let count = wanted.clamp(1, MAX_VERIFIED_HEADERS).min(sub.height + 1);
        let start = sub.height + 1 - count;
        let mut headers: Vec<bdk_wallet::bitcoin::block::Header> = Vec::with_capacity(count);
        let mut pos = start;
        while headers.len() < count {
            let n = (count - headers.len()).min(HEADER_BATCH_MAX);
            let batch = self
                .client
                .inner
                .block_headers(pos, n)
                .map_err(|e| header_fetch_error(format!("block.headers({pos},{n}): {e}"), &e))?;
            if batch.headers.is_empty() {
                break; // the count check below names the shortfall
            }
            let got = batch.headers.len();
            headers.extend(batch.headers);
            pos += got;
            if got < n {
                break;
            }
        }
        validate_header_chain(&headers, start as u32, &sub.header, tip_height, self.network)
            .map_err(Error::Electrum)?;
        let tip_hash = sub.header.block_hash();
        let regression_note = check_tip_monotonic(
            &format!("{:?}@{}", self.network, self.backend.electrum_url()),
            tip_height,
            tip_hash,
        )
        .map_err(Error::Electrum)?;
        Ok(HeaderCheck {
            tip_height,
            tip_hash,
            verified_headers: headers.len(),
            note: regression_note,
            start_height: start as u32,
            hashes: headers.iter().map(|h| h.block_hash()).collect(),
            merkle_roots: headers.iter().map(|h| h.merkle_root).collect(),
        })
    }

    /// Prove `txid` sits in the VERIFIED chain's block at `height` (R2 — the bar a
    /// confirmation must clear before it gates a destructive action): the server's
    /// `transaction.get_merkle` branch must hash to the merkle root of the header the
    /// linkage/PoW check vouched for at that height — the root comes from `headers`, never
    /// from a header fetched for the occasion — and the depth is measured against the
    /// verified tip. This is the same tie the confirm pass gets from bdk's proof plus
    /// `anchor_check`, for a transaction that is not ours. A server can still HIDE a
    /// transaction (answer "no proof" for one that is mined); it cannot mint one.
    ///
    /// `Err` only on transport failure; every answer the server actually gave is an
    /// [`TxInclusion`] variant, so a caller that gates a release on this can fail closed on
    /// both.
    pub fn verify_tx_in_verified_block(
        &self,
        txid: &str,
        height: u32,
        headers: &HeaderCheck,
    ) -> Result<TxInclusion> {
        use electrum_client::ElectrumApi;
        let parsed: bdk_wallet::bitcoin::Txid = txid
            .parse()
            .map_err(|e| Error::Electrum(format!("bad txid {txid}: {e}")))?;
        let Some(root) = headers.merkle_root_at(height) else {
            return Ok(TxInclusion::OutsideWindow { height });
        };
        let proof = match self.client.inner.transaction_get_merkle(&parsed, height as usize) {
            Ok(p) => p,
            // The server answered, and the answer is "no such proof": not in that block.
            Err(electrum_client::Error::Protocol(e)) => {
                return Ok(TxInclusion::Refused {
                    height,
                    reason: format!("the server has no inclusion proof for it at height {height} ({e})"),
                })
            }
            Err(other) => return Err(Error::Electrum(format!("get_merkle: {other}"))),
        };
        if proof.block_height != height as usize {
            return Ok(TxInclusion::Refused {
                height,
                reason: format!(
                    "the server's inclusion proof names height {} instead of {height}",
                    proof.block_height
                ),
            });
        }
        if !electrum_client::utils::validate_merkle_proof(&parsed, &root, &proof) {
            return Ok(TxInclusion::Refused {
                height,
                reason: format!(
                    "the server's merkle branch does not hash to the verified block's root at height {height} — a fabricated confirmation"
                ),
            });
        }
        Ok(TxInclusion::Verified {
            height,
            confirmations: headers.tip_height.saturating_sub(height) + 1,
        })
    }
}

/// Where a transaction stands against the verified chain's block at a claimed height —
/// the answer of [`ChainService::verify_tx_in_verified_block`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxInclusion {
    /// The inclusion proof validates against the verified header at `height`, which sits
    /// `confirmations` blocks below the verified tip (tip − height + 1).
    Verified { height: u32, confirmations: u32 },
    /// `height` lies outside the verified header window: nothing can be said about it —
    /// never counted, never treated as a lie.
    OutsideWindow { height: u32 },
    /// The server answered but did not prove it: no proof for that (txid, height), a proof
    /// for a different height, or a branch that does not hash to the verified root.
    Refused { height: u32, reason: String },
}

/// Upper bound on the verified header window (H1): 4032 blocks = four weeks on mainnet,
/// 80 bytes each — a one-off ~320 KB fetch when a watched tx confirmed while the app was
/// away for that long. A block anchor deeper than this cannot be tied to the verified
/// chain and is refused as unverifiable (loudly, never silently counted).
pub const MAX_VERIFIED_HEADERS: usize = 4032;
/// Electrum servers cap one `block.headers` reply at 2016 headers.
const HEADER_BATCH_MAX: usize = 2016;
// The window spans several server batches — the chunked fetch is exercised, not dead code.
const _: () = assert!(MAX_VERIFIED_HEADERS >= 2 * HEADER_BATCH_MAX);

/// The network's required confirmation depth before a planned tx counts as `confirmed`:
/// **one block, on every network** (D96, Leo's decision after the mainnet canary — "1 conf
/// is enough"). Until 2026-10-06 this was 6 on mainnet and 3 on the test networks (audit
/// F4): the point where the app stops watching a transaction, releases its inputs, lets
/// the plan complete and the vault be erased was placed past any plausible reorg. That
/// bar now rests on one block: a one-block reorg is rare and almost always re-includes the
/// transaction, but a transaction confirmed and then dropped after the plan completed is
/// no longer watched by the app. A vault may RAISE the depth (the scheduler's
/// `confirmation_depth_for`, `confirm.depth`), never lower it.
pub fn confirmation_depth(network: wallet::Network) -> u32 {
    let _ = network;
    1
}

/// How old a server's tip block may be before the server counts as still catching up
/// (D122): two hours on Bitcoin and signet — a real two-hour gap between blocks happens
/// with probability about e^-12 at any given moment — six on testnet, whose blocks come
/// erratically. `None` on regtest, where blocks are mined on demand and an old tip is
/// normal.
pub fn stale_tip_limit_secs(network: wallet::Network) -> Option<u64> {
    match network {
        wallet::Network::Regtest => None,
        wallet::Network::Bitcoin | wallet::Network::Signet => Some(2 * 3600),
        _ => Some(6 * 3600),
    }
}

/// The age of the tip in seconds when it is older than [`stale_tip_limit_secs`] — a node
/// that came back from a restart or a power cut and has not caught up with the network
/// yet. `None` when the tip is current (or the network has no limit). A tip time AHEAD of
/// `now` is current: the header timestamp may run up to two hours ahead by consensus.
pub fn tip_is_stale(network: wallet::Network, tip_time: u32, now: u64) -> Option<u64> {
    let limit = stale_tip_limit_secs(network)?;
    let age = now.saturating_sub(u64::from(tip_time));
    (age > limit).then_some(age)
}

/// Result of a successful [`ChainService::verify_recent_headers`] /
/// [`ChainService::verify_headers_back_to`].
#[derive(Debug, Clone)]
pub struct HeaderCheck {
    /// The verified tip height (from `headers.subscribe`, matched against the batch).
    pub tip_height: u32,
    /// The verified tip hash.
    pub tip_hash: bdk_wallet::bitcoin::BlockHash,
    /// How many headers were linkage/PoW-checked (ending at the tip).
    pub verified_headers: usize,
    /// A non-fatal observation (e.g. a same-height tip change = a shallow reorg).
    pub note: Option<String>,
    /// Height of the first verified header; the window is `start_height..=tip_height`.
    pub start_height: u32,
    /// The verified block hashes, `hashes[i]` = the header at `start_height + i`.
    pub hashes: Vec<bdk_wallet::bitcoin::BlockHash>,
    /// The verified headers' merkle roots, same indexing as `hashes` (R2): what a
    /// transaction's inclusion proof must hash to for that block to count.
    pub merkle_roots: Vec<bdk_wallet::bitcoin::TxMerkleNode>,
}

impl HeaderCheck {
    /// The verified block hash at `height`, or `None` when the height lies outside the
    /// verified window (deeper than what was fetched, or above the tip). A block anchor
    /// whose hash is not EQUAL to this must never count as a confirmation (H1).
    pub fn hash_at(&self, height: u32) -> Option<bdk_wallet::bitcoin::BlockHash> {
        let i = height.checked_sub(self.start_height)? as usize;
        self.hashes.get(i).copied()
    }

    /// The verified header's merkle root at `height` (same window rule as [`Self::hash_at`]).
    pub fn merkle_root_at(&self, height: u32) -> Option<bdk_wallet::bitcoin::TxMerkleNode> {
        let i = height.checked_sub(self.start_height)? as usize;
        self.merkle_roots.get(i).copied()
    }

    /// Whether `height` lies inside the verified window.
    pub fn covers(&self, height: u32) -> bool {
        self.hash_at(height).is_some()
    }
}

/// How far the server's tip may sit BELOW the highest tip this process has verified from
/// the same (network, server) before the header check refuses it. Real reorgs deeper
/// than a couple of blocks are historically rare on mainnet; a server whose chain shrinks
/// by more than this is either broken (reindexing) or lying about the chain — either way
/// no confirmation may be recorded against it until it catches back up.
pub const TIP_REGRESSION_TOLERANCE: u32 = 3;

/// Difficulty floor for mainnet headers (audit F4 — PoW target plausibility). A lying
/// server can mint a linking, PoW-valid header chain only by declaring an easy target;
/// mainnet difficulty has been above 10^13 since 2020 and above 10^14 since 2024, so
/// anything under 10^12 is not the Bitcoin chain. Deliberately far below the current
/// value so a future difficulty crash cannot false-positive.
pub const MIN_MAINNET_DIFFICULTY: f64 = 1e12;

/// Pure header-chain validation for [`ChainService::verify_recent_headers`]:
/// `headers` are the server's headers for heights `start_height..`, `tip` is the
/// subscribed tip header at `tip_height`. Checks count, linkage, PoW against each
/// header's own target, the mainnet difficulty floor, and that the batch ends at the tip.
pub fn validate_header_chain(
    headers: &[bdk_wallet::bitcoin::block::Header],
    start_height: u32,
    tip: &bdk_wallet::bitcoin::block::Header,
    tip_height: u32,
    network: wallet::Network,
) -> std::result::Result<(), String> {
    if headers.is_empty() {
        return Err("server returned no headers".into());
    }
    let expected = (tip_height - start_height + 1) as usize;
    if headers.len() != expected {
        return Err(format!(
            "server returned {} headers for heights {start_height}..={tip_height} (expected {expected})",
            headers.len()
        ));
    }
    for (i, h) in headers.iter().enumerate() {
        let height = start_height + i as u32;
        if h.validate_pow(h.target()).is_err() {
            return Err(format!(
                "header at height {height} does not meet its own proof-of-work target — not a real block"
            ));
        }
        if matches!(network, wallet::Network::Bitcoin) && h.difficulty_float() < MIN_MAINNET_DIFFICULTY {
            return Err(format!(
                "header at height {height} declares difficulty {:.3e}, below the mainnet floor {MIN_MAINNET_DIFFICULTY:.0e} — this is not the Bitcoin chain",
                h.difficulty_float()
            ));
        }
        if i > 0 && h.prev_blockhash != headers[i - 1].block_hash() {
            return Err(format!(
                "header at height {height} does not link to the header at height {} — the served chain is not contiguous",
                height - 1
            ));
        }
    }
    let last = headers[headers.len() - 1];
    if last.block_hash() != tip.block_hash() {
        return Err(format!(
            "the header batch ends at {} but the subscribed tip at height {tip_height} is {} — inconsistent server view",
            last.block_hash(),
            tip.block_hash()
        ));
    }
    Ok(())
}

/// Process-wide memory of the highest verified tip per (network, server), for the
/// monotonicity check. Keyed per server on purpose: switching to a different node that is
/// a few blocks behind is not the same event as one server's chain shrinking.
static LAST_VERIFIED_TIP: std::sync::Mutex<Option<std::collections::HashMap<String, (u32, bdk_wallet::bitcoin::BlockHash)>>> =
    std::sync::Mutex::new(None);

/// Tip monotonicity: refuse a tip more than [`TIP_REGRESSION_TOLERANCE`] below the highest
/// tip previously verified from `key`; note (but accept) a same-height hash change or a
/// shallow regression. Records the new tip when it is at least as high as the last.
pub fn check_tip_monotonic(
    key: &str,
    height: u32,
    hash: bdk_wallet::bitcoin::BlockHash,
) -> std::result::Result<Option<String>, String> {
    let mut guard = LAST_VERIFIED_TIP.lock().map_err(|_| "tip memory poisoned".to_string())?;
    let map = guard.get_or_insert_with(Default::default);
    let mut note = None;
    if let Some(&(last_h, last_hash)) = map.get(key) {
        if height + TIP_REGRESSION_TOLERANCE < last_h {
            return Err(format!(
                "server tip went BACKWARDS: height {height} now, {last_h} verified earlier — more than {TIP_REGRESSION_TOLERANCE} blocks; refusing to trust this chain view until it catches up"
            ));
        }
        if height < last_h {
            note = Some(format!(
                "tip regressed from {last_h} to {height} (within reorg tolerance) — no confirmation is recorded above the current tip"
            ));
            return Ok(note); // keep the higher tip on record
        }
        if height == last_h && hash != last_hash {
            note = Some(format!(
                "tip at height {height} changed hash ({last_hash} → {hash}) — a shallow reorg; depth is re-measured from scratch"
            ));
        }
    }
    map.insert(key.to_string(), (height, hash));
    Ok(note)
}

/// Timeout for [`probe_electrum`] connections — deliberately shorter than the service's 60s
/// because the status endpoint (and the user staring at it) wait on the probe synchronously,
/// but still long enough for a Tor circuit to a .onion to come up.
const PROBE_TIMEOUT_SECS: u64 = 20;

/// What can be behind a server that does not answer a connection. Tor is named only when
/// the connection goes through it (D176).
fn silent_because(tor: bool) -> &'static str {
    if tor { "offline, busy, or a slow Tor circuit" } else { "offline, busy, or still indexing" }
}

/// The connect error a user reads: a socket timeout surfaces from the OS as "Resource
/// temporarily unavailable (os error 11)" / "timed out", which says nothing — name the
/// timeout; Tor's SOCKS replies are already readable ("host unreachable" = the onion is
/// offline or unknown). `tor`: the connection goes through Tor, which can be the slow part.
fn friendly_connect_error(e: &str, tor: bool) -> String {
    // Whole errno tokens: "os error 11" as a substring also matches ECONNREFUSED (111) and
    // EHOSTUNREACH (113) on Linux, which would relabel a refused proxy as a timeout.
    let errno = |n: u32| e.contains(&format!("(os error {n})"));
    if errno(11) || errno(35) || e.contains("timed out") || e.contains("WouldBlock") {
        format!("no answer within {PROBE_TIMEOUT_SECS} s ({})", silent_because(tor))
    } else if errno(61) || errno(111) || e.contains("Connection refused") {
        "connection refused — nothing is listening there (over Tor: the SOCKS proxy itself is down)".into()
    } else if e.contains("host unreachable") {
        "host unreachable (the onion service is offline or no longer published)".into()
    } else {
        e.to_string()
    }
}

/// Result of one live [`probe_electrum`] run against the configured electrum server.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ElectrumProbe {
    /// True only when the server answered Electrum RPC end to end (ping + header
    /// subscription) and no wrong-network evidence surfaced.
    pub ok: bool,
    /// One human-readable line for the UI: a success summary or the failure reason.
    pub detail: String,
    /// Server software as reported by `server.features` (None when unsupported).
    pub server_version: Option<String>,
    /// Current chain tip height from the header subscription.
    pub tip_height: Option<u64>,
    /// `Some(true)` = genesis hash matches this network; `Some(false)` = the server is on a
    /// DIFFERENT network; `None` = server doesn't expose `server.features`, check couldn't run.
    pub genesis_ok: Option<bool>,
}

impl ElectrumProbe {
    /// The ONE bar for "this server can be used": it answered Electrum RPC end to end AND
    /// its genesis header proved it is on this network. Shared by the Connect step's
    /// pool test and its server directory so the two never disagree about a server.
    pub fn usable(&self) -> bool {
        self.ok && self.genesis_ok == Some(true)
    }
}

/// Live health probe of the configured electrum server, for the status surface.
///
/// Goes beyond a TCP connect on purpose: `ping` proves the protocol answers (a Docker/SSH
/// port-forward accepts TCP with nothing alive behind it), `server.features` checks the
/// server is on *this* network via its genesis hash, and the header subscription — the call
/// every sync builds on — yields the tip height. Runs on the same transport rules as the
/// real service (Tor-for-mainnet enforced, SOCKS when configured).
pub fn probe_electrum(backend: &ChainBackend, network: wallet::Network) -> ElectrumProbe {
    use electrum_client::ElectrumApi;
    let fail = |detail: String| ElectrumProbe {
        ok: false,
        detail,
        server_version: None,
        tip_height: None,
        genesis_ok: None,
    };
    if let Err(e) = backend.enforce_tor_for_mainnet(network) {
        return fail(e.to_string());
    }
    let mut builder =
        ConfigBuilder::new().timeout(Some(std::time::Duration::from_secs(PROBE_TIMEOUT_SECS)));
    if crate::backend::is_onion_url(backend.electrum_url()) {
        builder = builder.validate_domain(false);
    }
    if let Some(socks5) = backend.socks5() {
        builder = builder.socks5(Some(Socks5Config::new(socks5.to_string())));
    }
    // A probe is a contact like any other (D93) — on a shared Tor circuit: probes carry
    // no wallet data and do not ask for a circuit of their own.
    let tor = backend.socks5().is_some();
    let connected = backend
        .dial_url()
        .map_err(|e| e.to_string())
        .and_then(|url| Client::from_config(&url, builder.build()).map_err(|e| friendly_connect_error(&e.to_string(), tor)));
    let client = match connected {
        Ok(c) => c,
        Err(e) => {
            crate::ledger::note(backend.electrum_url(), tor, false, false);
            return fail(format!("cannot reach {}: {e}", backend.electrum_url()));
        }
    };
    let answered = client.ping();
    crate::ledger::note(backend.electrum_url(), tor, false, answered.is_ok());
    if let Err(e) = answered {
        return fail(format!(
            "{} accepted the connection but did not answer Electrum RPC — is the server \
             behind the port actually running? ({e})",
            backend.electrum_url()
        ));
    }
    // `server.features` is optional in the wild (mempool-electrs lacks it) — it only feeds
    // the cosmetic version string here.
    let server_version = client.server_features().ok().map(|f| f.server_version);
    // Network check: hash the server's own genesis header (height 0) — supported by every
    // electrum implementation, and comparing full BlockHash values sidesteps the byte-order
    // ambiguity `server.features` genesis fields suffer from.
    let genesis_ok = client
        .block_header(0)
        .ok()
        .map(|h| h.block_hash() == expected_genesis_hash(network));
    if genesis_ok == Some(false) {
        return ElectrumProbe {
            ok: false,
            detail: format!(
                "WRONG NETWORK: {} is not serving {network:?} (genesis hash mismatch) — \
                 every scan against it would come back empty",
                backend.electrum_url()
            ),
            server_version,
            tip_height: None,
            genesis_ok,
        };
    }
    match client.block_headers_subscribe() {
        Ok(h) => {
            let ver = server_version.as_deref().unwrap_or("server");
            let net_note = if genesis_ok == Some(true) {
                "network check ok"
            } else {
                "network check unavailable (genesis header not served)"
            };
            ElectrumProbe {
                ok: true,
                detail: format!("{ver} responding · tip {} · {net_note}", h.height),
                server_version,
                tip_height: Some(h.height as u64),
                genesis_ok,
            }
        }
        Err(e) => ElectrumProbe {
            ok: false,
            detail: format!(
                "server answered ping but failed the header subscription syncs depend on: {e}"
            ),
            server_version,
            tip_height: None,
            genesis_ok,
        },
    }
}

/// The genesis block hash this network must serve at height 0.
fn expected_genesis_hash(network: wallet::Network) -> bdk_wallet::bitcoin::BlockHash {
    bdk_wallet::bitcoin::constants::genesis_block(network).block_hash()
}

/// Classify a `fetch_tx` error for [`ChainService::transaction_exists`]: a `Protocol` error
/// is the server answering the request (unknown tx / refused) → the tx is absent as far as
/// this server knows; every other variant is transport trouble and must propagate.
fn fetch_absence(e: electrum_client::Error) -> Result<bool> {
    match e {
        electrum_client::Error::Protocol(_) => Ok(false),
        other => Err(Error::Electrum(format!("transaction lookup: {other}"))),
    }
}

/// Did the server answer at all? The same line [`fetch_absence`] draws: an answer the
/// client could read and that says no (`Protocol`), or one it could not make sense of, came
/// from the server; everything else is the connection.
fn server_answered(e: &electrum_client::Error) -> bool {
    use electrum_client::Error as E;
    match e {
        E::Protocol(_) | E::InvalidResponse(_) | E::JSON(_) | E::Hex(_) | E::Bitcoin(_) => true,
        E::AllAttemptsErrored(all) => all.iter().any(server_answered),
        _ => false,
    }
}

/// Did the request run into the client's timeout? Read from the error value, not its text:
/// the OS reports a socket read that timed out as `WouldBlock` ("Resource temporarily
/// unavailable", errno 11 on Linux and 35 on macOS) or `TimedOut`. A client that gave up
/// after its attempts timed out only when every attempt it lists did; a refusal or a
/// protocol error among them is the better reason, and stays.
fn timed_out(e: &electrum_client::Error) -> bool {
    use electrum_client::Error as E;
    use std::io::ErrorKind::{TimedOut, WouldBlock};
    match e {
        E::IOError(io) => matches!(io.kind(), WouldBlock | TimedOut),
        E::SharedIOError(io) => matches!(io.kind(), WouldBlock | TimedOut),
        E::AllAttemptsErrored(all) => !all.is_empty() && all.iter().all(timed_out),
        _ => false,
    }
}

/// Did the connection drop while the request was out? Read from the error value: the server
/// closed it (`UnexpectedEof`, what the client reports for a read that ended), or the OS
/// says it was reset, aborted or no longer there to write to. A refused connection is not
/// one that dropped: nothing was connected. A client that gave up after its attempts was
/// interrupted only when every attempt it lists timed out or dropped.
fn connection_dropped(e: &electrum_client::Error) -> bool {
    use electrum_client::Error as E;
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    let dropped = |io: &std::io::Error| matches!(io.kind(), UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe);
    match e {
        E::IOError(io) => dropped(io),
        E::SharedIOError(io) => dropped(io),
        E::AllAttemptsErrored(all) => !all.is_empty() && all.iter().all(|a| timed_out(a) || connection_dropped(a)),
        _ => false,
    }
}

/// What a user reads when a request ran into the timeout of `timeout_secs`.
fn no_answer_within(timeout_secs: u64) -> String {
    format!("the read server did not answer within {timeout_secs} s (busy, still indexing, or unreachable)")
}

/// A full scan or sync (`what`) that failed, as the user reads it: a timeout in words
/// that name the timeout of that connection, every other failure with its own reason. The
/// error as the client gave it goes to the log either way, for a bug report. A timeout and
/// a dropped connection are [`Error::ScanInterrupted`]: they can pass by themselves.
fn scan_error(what: &str, e: &electrum_client::Error, timeout_secs: u64) -> Error {
    if timed_out(e) {
        tracing::warn!(error = %e, timeout_secs, "{what} got no answer from the read server");
        Error::ScanInterrupted(no_answer_within(timeout_secs))
    } else if connection_dropped(e) {
        Error::ScanInterrupted(format!("{what}: {e}"))
    } else {
        Error::Electrum(format!("{what}: {e}"))
    }
}

/// A header fetch that failed (D112): [`Error::Unreachable`] when the server did not answer
/// — an outage, not a failed check — and [`Error::Electrum`] when it answered badly.
fn header_fetch_error(message: String, e: &electrum_client::Error) -> Error {
    if server_answered(e) { Error::Electrum(message) } else { Error::Unreachable(message) }
}

/// Convert electrum's `estimatefee` result (BTC/kvB) to sat/vB. The protocol reports "no
/// estimate available" as a -1 sentinel *value*, not an error; passing it through would
/// yield a nonsense negative rate, so any non-positive/non-finite result is an error.
fn feerate_sat_per_vb(btc_per_kvb: f64) -> Result<f64> {
    if !btc_per_kvb.is_finite() || btc_per_kvb <= 0.0 {
        return Err(Error::FeeEstimation(format!(
            "server has no estimate (returned {btc_per_kvb})"
        )));
    }
    Ok(btc_per_kvb * 100_000.0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn isolation_credentials_are_fresh_and_well_formed() {
        let (u1, p1) = super::isolation_credentials();
        let (u2, p2) = super::isolation_credentials();
        assert_eq!(u1.len(), 16);
        assert_eq!(p1.len(), 16);
        assert!(u1.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!((u1, p1), (u2, p2), "two connections never share credentials");
    }

    /// D92: the audit tag is a short one-way function of the credentials — stable for one
    /// pair, different for another, and never the credentials themselves.
    #[test]
    fn isolation_tag_is_a_short_one_way_tag_of_the_credentials() {
        let tag = super::isolation_tag("userAAAAAAAAAAAA", "passBBBBBBBBBBBB");
        assert_eq!(tag.len(), 8);
        assert!(tag.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()), "{tag}");
        assert_eq!(tag, super::isolation_tag("userAAAAAAAAAAAA", "passBBBBBBBBBBBB"));
        assert_ne!(tag, super::isolation_tag("userAAAAAAAAAAAA", "passCCCCCCCCCCCC"));
        assert_ne!(tag, super::isolation_tag("userAAAAAAAAAAAAp", "assBBBBBBBBBBBB"), "the separator is part of the input");
        assert!(!"userAAAAAAAAAAAApassBBBBBBBBBBBB".contains(&tag));
    }

    use super::*;
    use crate::own_host::{fake_dns, Place};

    /// D176: a server that takes the connection and then says nothing is named as that, with
    /// the wait: never the OS's "Resource temporarily unavailable". Tor is only blamed when
    /// the connection goes through it.
    #[test]
    fn a_silent_server_is_named_in_words_when_connecting() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let backend = ChainBackend::regtest(format!("tcp://{}", listener.local_addr().unwrap()));
        let said = ChainService::with_request_timeout(backend, wallet::Network::Regtest, 1).err().expect("no answer").to_string();
        assert!(said.contains("did not answer within 1 s") && !said.contains("os error"), "{said}");
        for raw in ["Resource temporarily unavailable (os error 11)", "connection timed out"] {
            assert_eq!(friendly_connect_error(raw, false), "no answer within 20 s (offline, busy, or still indexing)");
            assert_eq!(friendly_connect_error(raw, true), "no answer within 20 s (offline, busy, or a slow Tor circuit)");
        }
    }

    /// The mainnet genesis block's header, mined at 1231006505.
    const GENESIS_HEADER: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";

    /// An Electrum server on loopback whose chain is the mainnet genesis block. It hangs up after
    /// answering one `server.ping` (what opening a service sends), so the next call has to
    /// connect again. Returns its port and how often it was connected to.
    fn spawn_one_ping_electrum() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = connections.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut conn) = conn else { break };
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                for line in BufReader::new(conn.try_clone().unwrap()).lines().map_while(std::result::Result::ok) {
                    let Ok(req) = serde_json::from_str::<serde_json::Value>(&line) else { break };
                    let ping = req["method"] == "server.ping";
                    let result = match req["method"].as_str() {
                        Some("server.ping") => serde_json::Value::Null,
                        Some("blockchain.headers.subscribe") => serde_json::json!({"height": 0, "hex": GENESIS_HEADER}),
                        _ => serde_json::json!(["pretend/1.0", "1.4"]),
                    };
                    let _ = writeln!(conn, "{}", serde_json::json!({"jsonrpc": "2.0", "id": req["id"], "result": result}));
                    if ping {
                        break;
                    }
                }
                let _ = conn.shutdown(std::net::Shutdown::Both);
            }
        });
        (port, connections)
    }

    /// The two accepted names, each where it is accepted.
    const ACCEPTED: [(&str, Place); 2] = [("startos.internal", Place::Elsewhere), ("host.docker.internal", Place::DockerVersion)];

    /// An accepted name is looked up once per service and the checked address is what is
    /// dialled, also when the connection drops: an answer that turns public later is not followed.
    #[test]
    fn an_accepted_name_connects_to_the_address_that_was_checked() {
        for (name, place) in ACCEPTED {
            let (port, connections) = spawn_one_ping_electrum();
            let backend = || ChainBackend::local(format!("tcp://{name}:{port}"), place).unwrap();
            fake_dns::answers(&[&["127.0.0.1"], &["8.8.8.8"]]);
            let svc = ChainService::new(backend(), wallet::Network::Bitcoin).unwrap();
            assert_eq!(svc.backend().electrum_url(), format!("tcp://{name}:{port}"), "it is still named as configured");
            assert_eq!(svc.tip().expect("the reconnect goes to the checked address"), (0, 1_231_006_505));
            assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 2);
            assert_eq!(fake_dns::left(), 1, "the reconnect looks nothing up");
            // The next connection looks again, and refuses what it now finds.
            let err = ChainService::new(backend(), wallet::Network::Bitcoin).err().expect("refused").to_string();
            assert!(err.contains(&format!("{name} leads to a public address (8.8.8.8)")), "{err}");
        }
    }

    /// One public address among private ones, no address or a failed lookup: nothing is dialled,
    /// by the service or by the probe, on mainnet or on a direct regtest backend.
    #[test]
    fn an_accepted_name_is_refused_unless_every_address_is_private() {
        for (name, place) in ACCEPTED {
            let (port, connections) = spawn_one_ping_electrum();
            let url = format!("tcp://{name}:{port}");
            for (answers, why) in [
                (&[&["127.0.0.1", "8.8.8.8"][..]][..], " leads to a public address (8.8.8.8)"),
                (&[&["2001:db8::1", "127.0.0.1"][..]][..], " leads to a public address (2001:db8::1)"),
                (&[&["::ffff:8.8.8.8"][..]][..], " leads to a public address (::ffff:8.8.8.8)"),
                (&[&[][..]][..], " has no address"),
                (&[][..], " could not be looked up: no such host"),
            ] {
                for (backend, network) in [
                    (ChainBackend::local(url.clone(), place).unwrap(), wallet::Network::Bitcoin),
                    (ChainBackend::regtest(url.clone()), wallet::Network::Regtest),
                    (ChainBackend::direct_mainnet_acknowledged(url.clone(), true).unwrap(), wallet::Network::Bitcoin),
                ] {
                    fake_dns::answers(answers);
                    let why = format!("{name}{why}");
                    let err = ChainService::new(backend.clone(), network).err().expect(&why).to_string();
                    assert!(err.contains(&why), "{err}");
                    fake_dns::answers(answers);
                    let probe = probe_electrum(&backend, network);
                    assert!(!probe.ok && probe.detail.contains(&why), "{}", probe.detail);
                }
            }
            assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
    }

    /// A vault can come from another installation. An address that is wrong here is refused
    /// when connecting, before any lookup: Docker's name outside the Docker version, and
    /// loopback, which there is the container's own, inside it.
    #[test]
    fn a_saved_address_that_is_wrong_here_is_never_dialled() {
        let (port, connections) = spawn_one_ping_electrum();
        for (url, place, why) in [
            (format!("tcp://127.0.0.1:{port}"), Place::DockerVersion, "127.0.0.1 is not this computer"),
            (format!("tcp://host.docker.internal:{port}"), Place::Elsewhere, "'host.docker.internal' is a hostname"),
        ] {
            fake_dns::answers(&[&["127.0.0.1"], &["127.0.0.1"]]);
            let backend = ChainBackend::local(url, place).expect("the status page still needs a backend");
            let err = ChainService::new(backend.clone(), wallet::Network::Bitcoin).err().expect("refused").to_string();
            assert!(err.contains(why), "{err}");
            let probe = probe_electrum(&backend, wallet::Network::Bitcoin);
            assert!(!probe.ok && probe.detail.contains(why), "{}", probe.detail);
            assert_eq!(fake_dns::left(), 2, "nothing was looked up");
        }
        assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn refuses_non_tor_backend_on_mainnet() {
        let backend = ChainBackend::regtest("tcp://127.0.0.1:60401");
        let res = ChainService::new(backend, wallet::Network::Bitcoin);
        assert!(matches!(res, Err(Error::NetworkMismatch(_))));
    }

    #[test]
    fn fetch_absence_distinguishes_answered_from_transport() {
        // Server answered with a protocol error (unknown tx) → genuinely absent.
        let protocol = electrum_client::Error::Protocol(serde_json::json!({
            "code": 2, "message": "No such mempool or blockchain transaction"
        }));
        assert!(!fetch_absence(protocol).unwrap());
        // Transport failure → propagate; an unreachable server proves nothing.
        let io = electrum_client::Error::IOError(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset",
        ));
        assert!(matches!(fetch_absence(io), Err(Error::Electrum(_))));
        let msg = electrum_client::Error::Message("timeout".into());
        assert!(matches!(fetch_absence(msg), Err(Error::Electrum(_))));
    }

    #[test]
    fn a_header_fetch_the_server_never_answered_is_unreachable_not_a_failed_check() {
        let timeout = || electrum_client::Error::IOError(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        // The 2026-10-11 mainnet outage: every attempt timed out.
        let all = electrum_client::Error::AllAttemptsErrored(vec![timeout(), timeout()]);
        assert!(matches!(header_fetch_error("headers.subscribe".into(), &all), Error::Unreachable(_)));
        assert!(matches!(header_fetch_error("x".into(), &timeout()), Error::Unreachable(_)));
        // An answer — a refusal, or bytes that are not a header — is the server's doing.
        let refused = electrum_client::Error::Protocol(serde_json::json!({"code": 1, "message": "no"}));
        assert!(matches!(header_fetch_error("x".into(), &refused), Error::Electrum(_)));
        let garbage = electrum_client::Error::InvalidResponse(serde_json::json!("zz"));
        assert!(matches!(header_fetch_error("x".into(), &garbage), Error::Electrum(_)));
        let mixed = electrum_client::Error::AllAttemptsErrored(vec![timeout(), refused]);
        assert!(matches!(header_fetch_error("x".into(), &mixed), Error::Electrum(_)));
    }

    /// A socket read that ran into its timeout, as the OS reports it: "Resource temporarily
    /// unavailable (os error 11)" on Linux, the same words with 35 on macOS.
    fn read_timed_out() -> electrum_client::Error {
        let eagain = if cfg!(target_os = "linux") { 11 } else { 35 };
        electrum_client::Error::IOError(std::io::Error::from_raw_os_error(eagain))
    }

    #[test]
    fn a_full_scan_that_timed_out_says_so_in_words() {
        // What Leo read on his box (2026-12-18): the client gave up and listed the attempt.
        let gave_up = electrum_client::Error::AllAttemptsErrored(vec![read_timed_out()]);
        assert!(gave_up.to_string().contains("Resource temporarily unavailable (os error"), "{gave_up}");
        let said = scan_error("full_scan", &gave_up, 60).to_string();
        assert_eq!(
            said,
            "electrum backend error: the read server did not answer within 60 s (busy, still indexing, or unreachable)"
        );
    }

    #[test]
    fn a_sync_that_timed_out_says_so_in_words() {
        // The reader thread hands a timed-out read on as a shared error; Windows and some
        // TLS stacks say TimedOut where Linux says WouldBlock.
        let shared = electrum_client::Error::SharedIOError(std::sync::Arc::new(std::io::Error::from(
            std::io::ErrorKind::TimedOut,
        )));
        for e in [read_timed_out(), shared, electrum_client::Error::AllAttemptsErrored(vec![read_timed_out(), read_timed_out()])] {
            let said = scan_error("sync", &e, 60).to_string();
            assert!(said.contains("did not answer within 60 s"), "{said}");
            assert!(!said.contains("Resource temporarily unavailable") && !said.contains("os error"), "{said}");
        }
        // The seconds are the connection's own, not a number written twice.
        assert!(scan_error("sync", &read_timed_out(), 20).to_string().contains("did not answer within 20 s"));
    }

    #[test]
    fn a_scan_that_failed_for_another_reason_keeps_that_reason() {
        let refused = || {
            electrum_client::Error::IOError(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "Connection refused (os error 111)",
            ))
        };
        let protocol = || electrum_client::Error::Protocol(serde_json::json!({"code": 1, "message": "history too large"}));
        assert_eq!(
            scan_error("full_scan", &refused(), 60).to_string(),
            "electrum backend error: full_scan: Connection refused (os error 111)"
        );
        let said = scan_error("sync", &protocol(), 60).to_string();
        assert!(said.starts_with("electrum backend error: sync: ") && said.contains("history too large"), "{said}");
        // Attempts that did not all time out: the other reason is the one worth reading.
        for other in [refused(), protocol()] {
            let mixed = electrum_client::Error::AllAttemptsErrored(vec![read_timed_out(), other]);
            assert!(!scan_error("full_scan", &mixed, 60).to_string().contains("did not answer within"));
        }
        // A client that lists no attempt at all has not shown a timeout.
        let none = electrum_client::Error::AllAttemptsErrored(vec![]);
        assert!(!scan_error("full_scan", &none, 60).to_string().contains("did not answer within"));
    }

    /// Which scan failures can pass by themselves (paste-key-account 06): a timeout and a
    /// connection that dropped mid-scan. Every other failure is final at once.
    #[test]
    fn only_a_timeout_or_a_dropped_connection_is_a_scan_that_was_interrupted() {
        use std::io::ErrorKind;
        let io = |kind: ErrorKind| electrum_client::Error::IOError(std::io::Error::from(kind));
        // What the client reports when the server closes the connection mid-request, as
        // the route test saw it: "unexpected EOF", listed as the one attempt.
        let hung_up = electrum_client::Error::AllAttemptsErrored(vec![io(ErrorKind::UnexpectedEof)]);
        let said = scan_error("full_scan", &hung_up, 60);
        assert!(matches!(said, Error::ScanInterrupted(_)), "{said:?}");
        assert!(said.to_string().starts_with("electrum backend error: full_scan: "), "its own reason stays: {said}");
        let shared_reset = electrum_client::Error::SharedIOError(std::sync::Arc::new(std::io::Error::from(ErrorKind::ConnectionReset)));
        let dropped_then_silent = electrum_client::Error::AllAttemptsErrored(vec![io(ErrorKind::BrokenPipe), read_timed_out()]);
        for e in [io(ErrorKind::UnexpectedEof), io(ErrorKind::ConnectionReset), io(ErrorKind::ConnectionAborted),
                  io(ErrorKind::BrokenPipe), shared_reset, dropped_then_silent, read_timed_out(),
                  electrum_client::Error::AllAttemptsErrored(vec![read_timed_out()])] {
            let said = scan_error("sync", &e, 60);
            assert!(matches!(said, Error::ScanInterrupted(_)), "{e:?} → {said:?}");
        }
        let protocol = || electrum_client::Error::Protocol(serde_json::json!({"code": 1, "message": "history too large"}));
        for e in [io(ErrorKind::ConnectionRefused), io(ErrorKind::HostUnreachable), protocol(),
                  electrum_client::Error::InvalidResponse(serde_json::json!("zz")),
                  electrum_client::Error::Message("wrong network".into()),
                  electrum_client::Error::AllAttemptsErrored(vec![io(ErrorKind::UnexpectedEof), io(ErrorKind::ConnectionRefused)]),
                  electrum_client::Error::AllAttemptsErrored(vec![read_timed_out(), protocol()]),
                  electrum_client::Error::AllAttemptsErrored(vec![])] {
            let said = scan_error("full_scan", &e, 60);
            assert!(matches!(said, Error::Electrum(_)), "{e:?} → {said:?}");
        }
    }

    #[test]
    fn feerate_conversion_rejects_the_no_estimate_sentinel() {
        // Electrum's "no estimate" sentinel (-1 BTC/kvB) and other nonsense are errors, not
        // rates (the old passthrough produced -100000 sat/vB).
        assert!(matches!(feerate_sat_per_vb(-1.0), Err(Error::FeeEstimation(_))));
        assert!(matches!(feerate_sat_per_vb(0.0), Err(Error::FeeEstimation(_))));
        assert!(matches!(feerate_sat_per_vb(f64::NAN), Err(Error::FeeEstimation(_))));
        // A real estimate converts BTC/kvB → sat/vB.
        assert_eq!(feerate_sat_per_vb(0.0001).unwrap(), 10.0);
    }

    #[test]
    fn expected_genesis_hashes_are_the_canonical_ones() {
        // The well-known hashes, so a wired-wrong constants call can't slip through.
        assert_eq!(
            expected_genesis_hash(wallet::Network::Bitcoin).to_string(),
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
        assert_eq!(
            expected_genesis_hash(wallet::Network::Regtest).to_string(),
            "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
        );
        // Distinct networks must never share a genesis.
        assert_ne!(
            expected_genesis_hash(wallet::Network::Bitcoin),
            expected_genesis_hash(wallet::Network::Signet)
        );
    }

    #[test]
    fn probe_reports_unreachable_server_as_not_ok() {
        // Nothing listens on this port; the probe must come back ok=false with a connect
        // error, not panic or hang (connect timeout applies).
        let backend = ChainBackend::regtest("tcp://127.0.0.1:1");
        let probe = probe_electrum(&backend, wallet::Network::Regtest);
        assert!(!probe.ok);
        assert!(probe.tip_height.is_none());
    }

    #[test]
    fn probe_enforces_tor_for_mainnet_before_any_network_io() {
        let backend = ChainBackend::regtest("tcp://127.0.0.1:60401");
        let probe = probe_electrum(&backend, wallet::Network::Bitcoin);
        assert!(!probe.ok);
    }

    // Note: live sync/broadcast against an actual electrs-regtest node is covered by the
    // end-to-end regtest runbook (docs/runbooks/regtest-e2e.md), not a unit test, since it
    // needs bitcoind + electrs running. These unit tests cover the construction guards.

    use bdk_wallet::bitcoin::block::{Header, Version};
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::{BlockHash, CompactTarget, TxMerkleNode};

    /// Regtest's maximum target as consensus bits.
    const REGTEST_BITS: u32 = 0x207f_ffff;

    /// Grind `n` linked regtest headers (real PoW against the regtest target) on top of
    /// `prev`, returning them in height order.
    fn mine_chain(prev: BlockHash, n: usize, bits: u32) -> Vec<Header> {
        let mut out = Vec::with_capacity(n);
        let mut prev = prev;
        for i in 0..n {
            let mut h = Header {
                version: Version::TWO,
                prev_blockhash: prev,
                merkle_root: TxMerkleNode::all_zeros(),
                time: 1_700_000_000 + i as u32,
                bits: CompactTarget::from_consensus(bits),
                nonce: 0,
            };
            while h.validate_pow(h.target()).is_err() {
                h.nonce += 1;
            }
            prev = h.block_hash();
            out.push(h);
        }
        out
    }

    #[test]
    fn header_chain_validation_accepts_a_linked_pow_chain() {
        let genesis = expected_genesis_hash(wallet::Network::Regtest);
        let chain = mine_chain(genesis, 5, REGTEST_BITS);
        let tip = chain[4];
        assert!(validate_header_chain(&chain, 1, &tip, 5, wallet::Network::Regtest).is_ok());
        // A suffix of the chain validates too (what the beat actually fetches).
        assert!(validate_header_chain(&chain[2..], 3, &tip, 5, wallet::Network::Regtest).is_ok());
    }

    #[test]
    fn header_chain_validation_rejects_broken_linkage() {
        let genesis = expected_genesis_hash(wallet::Network::Regtest);
        let mut chain = mine_chain(genesis, 4, REGTEST_BITS);
        // Splice in a header that has real work but hangs off the wrong parent.
        let orphan = mine_chain(BlockHash::all_zeros(), 1, REGTEST_BITS)[0];
        chain[2] = orphan;
        let tip = chain[3];
        let err = validate_header_chain(&chain, 1, &tip, 4, wallet::Network::Regtest).unwrap_err();
        assert!(err.contains("does not link"), "{err}");
    }

    #[test]
    fn header_chain_validation_rejects_headers_without_work() {
        let genesis = expected_genesis_hash(wallet::Network::Regtest);
        let mut chain = mine_chain(genesis, 3, REGTEST_BITS);
        // Declare a hard (mainnet-genesis) target without doing the work.
        chain[1].bits = CompactTarget::from_consensus(0x1d00_ffff);
        let tip = chain[2];
        let err = validate_header_chain(&chain, 1, &tip, 3, wallet::Network::Regtest).unwrap_err();
        assert!(err.contains("proof-of-work"), "{err}");
    }

    #[test]
    fn header_chain_validation_enforces_the_mainnet_difficulty_floor() {
        // A linking, PoW-valid chain at regtest difficulty is exactly the cheap forgery a
        // lying mainnet server could mint: refused on mainnet, fine on regtest.
        let genesis = expected_genesis_hash(wallet::Network::Bitcoin);
        let chain = mine_chain(genesis, 3, REGTEST_BITS);
        let tip = chain[2];
        assert!(validate_header_chain(&chain, 1, &tip, 3, wallet::Network::Regtest).is_ok());
        let err = validate_header_chain(&chain, 1, &tip, 3, wallet::Network::Bitcoin).unwrap_err();
        assert!(err.contains("below the mainnet floor"), "{err}");
    }

    #[test]
    fn header_chain_validation_rejects_tip_and_count_mismatch() {
        let genesis = expected_genesis_hash(wallet::Network::Regtest);
        let chain = mine_chain(genesis, 3, REGTEST_BITS);
        let other_tip = mine_chain(chain[1].block_hash(), 1, REGTEST_BITS)[0];
        let err = validate_header_chain(&chain, 1, &other_tip, 3, wallet::Network::Regtest).unwrap_err();
        assert!(err.contains("inconsistent server view"), "{err}");
        let err = validate_header_chain(&chain, 2, &chain[2], 3, wallet::Network::Regtest).unwrap_err();
        assert!(err.contains("expected 2"), "{err}");
        assert!(validate_header_chain(&[], 1, &chain[2], 3, wallet::Network::Regtest).is_err());
    }

    #[test]
    fn tip_monotonicity_refuses_deep_regression_but_tolerates_shallow_reorgs() {
        let key = format!("test-{}", rand_key());
        let h = |b: u8| BlockHash::from_byte_array([b; 32]);
        assert_eq!(check_tip_monotonic(&key, 100, h(1)).unwrap(), None);
        assert_eq!(check_tip_monotonic(&key, 101, h(2)).unwrap(), None);
        // Same height, new hash: a shallow reorg — noted, accepted.
        assert!(check_tip_monotonic(&key, 101, h(3)).unwrap().unwrap().contains("shallow reorg"));
        // Within tolerance: noted, accepted, the higher tip stays on record.
        assert!(check_tip_monotonic(&key, 99, h(4)).unwrap().unwrap().contains("within reorg tolerance"));
        assert_eq!(check_tip_monotonic(&key, 101, h(3)).unwrap(), None, "record kept at 101");
        // Beyond tolerance: refused.
        let err = check_tip_monotonic(&key, 101 - TIP_REGRESSION_TOLERANCE - 1, h(5)).unwrap_err();
        assert!(err.contains("BACKWARDS"), "{err}");
        // A different server key is independent.
        assert_eq!(check_tip_monotonic(&format!("{key}-other"), 10, h(6)).unwrap(), None);
    }

    fn rand_key() -> String {
        format!("{:?}", std::time::SystemTime::now())
    }

    /// H1: the verified window exposes exactly the hashes it checked, by height; anything
    /// outside answers `None` (never a guess), and a forged hash at a covered height is
    /// distinguishable from the verified one.
    #[test]
    fn header_check_maps_verified_hashes_by_height() {
        let genesis = expected_genesis_hash(wallet::Network::Regtest);
        let chain = mine_chain(genesis, 5, REGTEST_BITS);
        let check = HeaderCheck {
            tip_height: 5,
            tip_hash: chain[4].block_hash(),
            verified_headers: 3,
            note: None,
            start_height: 3,
            hashes: chain[2..].iter().map(|h| h.block_hash()).collect(),
            merkle_roots: chain[2..].iter().map(|h| h.merkle_root).collect(),
        };
        assert_eq!(check.hash_at(3), Some(chain[2].block_hash()));
        assert_eq!(check.merkle_root_at(4), Some(chain[3].merkle_root));
        assert_eq!(check.merkle_root_at(2), None, "below the window: no root to prove against");
        assert_eq!(check.hash_at(5), Some(chain[4].block_hash()));
        assert!(check.covers(4));
        assert_eq!(check.hash_at(2), None, "below the window: unverifiable");
        assert_eq!(check.hash_at(6), None, "above the tip: unverifiable");
        assert_eq!(check.hash_at(0), None);
        let forged = mine_chain(chain[2].block_hash(), 1, REGTEST_BITS)[0];
        assert_ne!(check.hash_at(4), Some(forged.block_hash()), "a same-height forgery does not match");
    }

    /// D96: one confirmation everywhere (a vault may raise it, never lower it).
    #[test]
    fn confirmation_depth_policy() {
        for network in [wallet::Network::Regtest, wallet::Network::Signet, wallet::Network::Testnet, wallet::Network::Bitcoin] {
            assert_eq!(confirmation_depth(network), 1, "{network:?}");
        }
    }
}
