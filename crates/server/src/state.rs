//! Shared server state, injected into handlers.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chain::{ChainBackend, TorAuth, TorControlConfig};
use store::Store;

use crate::error::{ApiError, ApiResult};

/// The network the tool is operating on (from config).
pub use wallet::Network;

/// The read server without `--electrum` and without one saved: a developer's own electrs. Never in
/// the Docker version ([`AppState::electrum_url`]).
pub const DEFAULT_ELECTRUM_URL: &str = "tcp://127.0.0.1:60401";

/// What a read, a scan or a send answers in a vault that has no server yet.
const NO_SERVER_CHOSEN: &str = "No server chosen yet. Choose the server to read from under Connection, then try again.";

/// Chain/electrum settings as persisted in the vault (the source of truth at runtime).
///
/// Lives in the encrypted `settings` table because the node URL can identify the user's own
/// node. CLI flags seed the *defaults*; a saved vault setting wins once the vault is open
/// (loaded via [`AppState::load_chain_settings`]).
#[derive(Debug, Clone, Default)]
pub struct ChainSettings {
    /// The electrum URL the user chose (None = use the CLI/boot default).
    pub electrum_url: Option<String>,
    /// Tor on (true) or off (custom clearnet node). None = use the CLI/boot `--tor` default.
    pub tor_enabled: Option<bool>,
    /// The user explicitly acknowledged clearnet is not private (required for tor_enabled=false
    /// on mainnet).
    pub clearnet_ack: bool,
    /// Tor control-port address for identity rotation (None = rotation off).
    pub tor_control_addr: Option<String>,
    /// Control auth: "cookie" (default paths), "password", or "none".
    pub tor_auth_kind: Option<String>,
    /// The Tor SOCKS5 proxy to route through (None = auto-detect 9050 then Tor Browser 9150).
    pub tor_socks5: Option<String>,
    /// The electrum server is a trusted **local node** on this host / private network (the
    /// StartOS same-box electrs over the container bridge): direct connection, no Tor, no
    /// clearnet ack — allowed on mainnet because `chain::ChainBackend::local` proves the host
    /// is a private-range IP literal (or `startos.internal`, checked when it connects). Seeded by `--electrum-local`; persisted per vault like
    /// the other node settings. Tor, when enabled, always wins over this flag (D58).
    pub electrum_local: bool,
    /// The **broadcast pool** (D60/D62): public Electrum servers reached over Tor for
    /// `transaction.broadcast` only — a different one per send, in a fresh shuffled order,
    /// the next one on failure — while every read (sync, confirm, headers, fees) stays on
    /// the node above. For a box whose node is its own electrs: the transactions then leave
    /// from a Tor circuit, not from the node's IP, and no single server sees them all.
    /// Empty = broadcast through the node (the original behaviour). Seeded by
    /// `--broadcast-electrum` / `--broadcast-pool`; persisted per vault as a JSON array.
    pub broadcast_pool: Vec<String>,
    /// D119: the user DECLARED that their own node sends with Bitcoin Core's private
    /// broadcast (31.1+, `-privatebroadcast`): each transaction it is handed over
    /// `sendrawtransaction` leaves on its own short-lived Tor or I2P connection, never from
    /// the node's IP. Only meaningful with a local node and no pool (sends through the
    /// node); the app cannot see Core's settings, so it is recorded as declared, never as
    /// verified.
    pub node_private_broadcast: bool,
}

/// `--startos`: this process runs as a StartOS service, with what the wrapper told it about
/// the other services on the box. Boot flags only, never persisted: StartOS assigns ports at
/// run time, so a saved address would go stale when a service is reinstalled.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartosBoot {
    /// `--startos-mempool`: where the server reaches Mempool over the container bridge
    /// (`http://10.0.3.1:<port>` or `http://startos.internal:<port>`), for the detect probe and for dollar values.
    pub mempool: Option<String>,
    /// `--startos-mempool-link`: the Mempool address a browser can open, for explorer links.
    pub mempool_link: Option<String>,
}

/// The box's own node at the address this process was started with, offered to a vault that
/// saved another port of the same host ([`AppState::offered_node`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct OfferedNode {
    pub electrum_url: String,
    /// The local flag the boot default carries; saved together with the address.
    pub electrum_local: bool,
}

/// Setting keys (single place; stored in the vault's `settings` table).
pub mod setting_keys {
    pub const ELECTRUM_URL: &str = "chain.electrum_url";
    pub const TOR_ENABLED: &str = "chain.tor_enabled";
    pub const CLEARNET_ACK: &str = "chain.clearnet_ack";
    /// "true" when the persisted node is a trusted local node (private IP, direct — D58).
    pub const ELECTRUM_LOCAL: &str = "chain.electrum_local";
    pub const TOR_CONTROL_ADDR: &str = "chain.tor_control_addr";
    /// The broadcast pool (D62) as a JSON array of URLs; `[]` = explicitly none (a vault can
    /// switch a boot-level `--broadcast-electrum` / `--broadcast-pool` off).
    pub const BROADCAST_POOL: &str = "chain.broadcast_pool";
    /// D119: "true" when the user declared their node uses Core's private broadcast.
    pub const NODE_PRIVATE_BROADCAST: &str = "chain.node_private_broadcast";
    /// Pre-D62 single broadcast server; read as a one-entry pool when no pool key exists.
    pub const BROADCAST_ELECTRUM_URL: &str = "chain.broadcast_electrum_url";
    /// The onion servers the app's own discoveries found and verified (D99), as JSON
    /// (`{"network", "servers": [{"url", "version", "tip_height", "verified_at"}]}`). Per
    /// vault; read only for the vault's own network. The directory lists them next to
    /// the bundled pool; nothing sends through one until the user puts it in the pool.
    pub const DISCOVERED_POOL: &str = "chain.discovered_pool";
    /// The pool's memory across restarts (D100): the server the last send used (so the
    /// next send's order puts it last) and what each pool server last did
    /// (`url → {ok, at}`, D63). Per vault; written at the end of a beat, a connection
    /// test, a discovery and a lock; read on open.
    pub const POOL_LAST_SERVER: &str = "chain.pool_last_server";
    pub const POOL_HEALTH: &str = "chain.pool_health";
    /// D117: every price server a fetch went to (`host:port`, JSON list) — the run report
    /// judges an old contact by the server it was, not by today's price setting.
    pub const PRICE_SERVERS_USED: &str = "price.servers_used";
    pub const TOR_AUTH_KIND: &str = "chain.tor_auth_kind";
    /// The network this vault was created for (stamped once at creation; never changed).
    pub const VAULT_NETWORK: &str = "vault.network";
    /// The user's OWN block-explorer base URL (D88): where the UI's "Local mempool" links
    /// point. Absent/empty = no links at all (the default). Per vault, like the node.
    pub const EXPLORER_BASE: &str = "ui.explorer_base";
    /// D110: dollar values on the page — "off" (absent = off, the default), "manual" (a price
    /// the user typed, no network) or "fetch" (a public price over Tor). Per vault.
    pub const PRICE_MODE: &str = "ui.price_mode";
    /// D110: the typed price as "usd|unix" (when it was typed).
    pub const PRICE_MANUAL: &str = "ui.price_manual";
    /// D110: where a fetched price comes from: "kraken", "coinbase" or a mempool base URL.
    pub const PRICE_SOURCE: &str = "ui.price_source";
    /// Vault-scoped first-run onboarding completion flag ("1" once finished). Absent on
    /// fresh vaults; vaults that already hold a wallet or plan evaluate as completed even
    /// without this key.
    pub const ONBOARDING_COMPLETED: &str = "onboarding.completed";
    /// Highest plan id whose verified-completion landfall scene has played (plan id as
    /// decimal text; absent means none shown; no timestamp stored).
    pub const LANDFALL_SHOWN_PLAN: &str = "ui.landfall_shown_plan";
    /// Engine pause kill switch, persisted PER VAULT (N4): "true" while paused. A paused
    /// vault stays paused across lock/reopen and process restarts until explicitly resumed;
    /// pausing one vault never affects another.
    pub const ENGINE_PAUSED: &str = "engine.paused";
    /// Unix time this vault last handed a transaction to the network (any broadcast path).
    /// Persisted so the one-broadcast-per-interval floor (post-remediation M4) survives a
    /// restart; the in-memory copy on [`super::AppState`] is the process-wide half.
    pub const LAST_BROADCAST_AT: &str = "broadcast.last_at";
}

/// Shared application state.
///
/// The `Store` is an `Option` behind a `Mutex`: the server can boot *without* a vault open
/// (the welcome-screen path), in which case `store` is `None` until the user opens or creates
/// one via the `/vault/*` routes. Every other route goes through [`AppState::with_store`],
/// which returns a clean "no vault open" error when locked.
///
/// The mutex is held only for the duration of a DB operation; rusqlite connections are not
/// `Sync`. Wallet/engine operations are short-lived and built per-request from the store's
/// descriptors, so they don't need to live here.
pub struct AppState {
    /// The encrypted store (xpubs, plans, state machine, PSBTs, events). `None` when no vault
    /// is open (welcome-screen state). Swappable at runtime via `/vault/open|create|lock`.
    store: Mutex<Option<Store>>,
    /// The network in effect: the OPEN vault's network, or [`Self::boot_network`] while no
    /// vault is open. A vault is bound to one network and carries it (the stamp inside the
    /// encrypted file), so the network is never chosen separately from the vault: it moves
    /// with the store, under the store mutex, on every install and lock. Read via
    /// [`Self::network`].
    network: Mutex<Network>,
    /// The network the process was started with (`--network`), frozen at construction. It is
    /// what a locked app reports, what a vault with no stamp runs on, and what decides
    /// whether regtest — the dev path — is served at all.
    boot_network: Network,
    /// The per-run auth token required in the `X-Longship-Token` header.
    pub auth_token: String,
    /// The live chain/electrum settings. The CLI/boot values are the defaults; a persisted
    /// vault setting overrides them once the vault is open and `/api/chain/node` updates them at
    /// runtime. Mutex because the custom node can change while the server is running.
    chain: Mutex<ChainSettings>,
    /// The CLI/boot-derived chain settings, frozen at construction. Locking a vault resets
    /// the live settings to THIS — the previous vault's node URL and clearnet ack must never
    /// bleed into the next vault's session.
    boot_chain: ChainSettings,
    /// Filesystem path of the currently-open vault, if any (surfaced for the "this file is
    /// your backup" affordance).
    vault_path: Mutex<Option<String>>,
    /// The app-managed directory that holds vault files. Created on boot if missing; the app
    /// lists/reads ONLY inside this directory (never the user's own folders). Resolved from
    /// `--vault-dir` (default: `vaults/` under the launch directory).
    vault_dir: std::path::PathBuf,
    /// Engine kill switch, shared across the API routes and the background scheduler. When set,
    /// no builds, broadcasts, or confirmations happen. Persists across requests (unlike the
    /// per-Engine in-memory flag), which is what makes the scheduler's pause real.
    ///
    /// This atomic is the live cache of the OPEN vault's persisted [`setting_keys::ENGINE_PAUSED`]
    /// setting: [`Self::set_paused`] writes through to the vault, and installing a store adopts
    /// that vault's flag. Pause is per-vault and durable (N4) — the old process-global flag let
    /// `/vault/create` silently disarm a pause belonging to a different vault.
    paused: AtomicBool,
    /// Set true by the scheduler heartbeat's first beat (`--tick-secs N` active). The UI's
    /// activation step reads this to warn when signed txs can never broadcast on their own.
    scheduler_live: AtomicBool,
    /// Unix-secs timestamp of the last completed scheduler beat (P2.4). Freshness of this
    /// value — not the `scheduler_live` flag — is what `/setup/status` reports, so a
    /// dead/stuck loop becomes visible instead of silently claiming liveness.
    last_beat: Mutex<Option<u64>>,
    /// When the heartbeat's beat that is running now began (unix secs); `None` between beats.
    /// The process's own, for liveness; the trail counts the beat for its vault session.
    beat_running_since: Mutex<Option<u64>>,
    /// What this vault session's scans of the source wallet have read that cannot change
    /// (D176). Replaced by an empty one when a vault is installed or closed.
    scan_memory: Mutex<Arc<chain::ScanMemory>>,
    /// Consecutive beats whose network phases failed on the chain backend (Electrum
    /// unreachable, Tor down): `(since_unix, failed_beats)`. Cleared by the first beat whose
    /// network phases ran clean. The catch-up event reads it to say WHY a window lapsed —
    /// "the backend was down" is a different story from "the heartbeat was asleep".
    backend_outage: Mutex<Option<(u64, u32)>>,
    /// The configured heartbeat interval (set when the scheduler spawns) — the MEAN of the
    /// per-beat randomized gap (`scheduler::beat_gap`, R5). Freshness and the broadcast
    /// pacing floor are derived from the gap's bounds, never from the mean alone.
    scheduler_interval: Mutex<Option<std::time::Duration>>,
    /// The most recent identity-rotation attempt by a broadcast path (scheduler beat, manual
    /// tick, re-broadcast) — including "not configured" and "failed → held". The UI badge and
    /// `/chain/status?probe=false` read it without touching the network (audit §7 notes
    /// 55/56: rotation state must be visible, not buried in `--help` and the log).
    rotation: Mutex<Option<RotationAttempt>>,
    /// The most recent on-demand Tor proof (the `/chain/status` probe). `None` until a probe
    /// has run since boot / the last transport change — the transport reads "unverified"
    /// until a proof here says `verified` (audit §7 note 54).
    tor_proof: Mutex<Option<TorProofRecord>>,
    /// Unix time a broadcast path (heartbeat, manual tick, re-broadcast) last handed a
    /// transaction to the network — process-wide, whichever caller it was (post-remediation
    /// M4: the heartbeat and a manual click used to pace only against themselves, so a
    /// click within one interval of a beat put two transactions on one Tor identity).
    /// Combined with the per-vault [`setting_keys::LAST_BROADCAST_AT`] at check time.
    last_broadcast_at: Mutex<Option<u64>>,
    /// The pool server the previous send used (D62), so the next send's order puts it last.
    last_broadcast_server: Mutex<Option<String>>,
    /// The pool server of the latest connection that handed over nothing (D112) — a mempool
    /// look, or a send held back or abandoned — and whether it refused our fee rate. In
    /// memory only.
    last_idle_contact: Mutex<Option<(String, bool)>>,
    /// What the pool servers last did (D63): `url → (answered, unix time)` from the Connect
    /// step's probes and from real sends. A server that FAILED within
    /// [`POOL_FAILURE_MEMORY_SECS`] is tried last; every other server keeps rotating
    /// (a server that answered once must not outrank one never tried, or consecutive sends
    /// would stick to it).
    pool_health: Mutex<std::collections::HashMap<String, (bool, u64)>>,
    /// D107: how many times each planned tx (by id) was held back from a pool server whose
    /// minimum relay fee is above the tx's own rate. Bounded per tx by the scheduler; in
    /// memory only — a restart starts the count again, which costs at most a few more holds.
    relay_floor_skips: Mutex<std::collections::HashMap<i64, u32>>,
    /// D127: the schedules each open Change pace card has shown, so Apply writes exactly
    /// the one shown. In memory only — a restart forgets every card.
    pace_cards: Mutex<crate::pace_card::PaceCards>,
    /// D127: how far ahead of the real clock the Change pace card's clock runs (0 outside
    /// tests; see [`AppState::move_pace_card_clock_ahead`]).
    pace_card_clock_ahead: std::sync::atomic::AtomicU64,
    /// How long a source scan waits for one answer from the read server, in seconds:
    /// [`chain::REQUEST_TIMEOUT_SECS`], shortened only by a test
    /// ([`AppState::set_scan_request_timeout_secs`]).
    scan_request_timeout_secs: std::sync::atomic::AtomicU64,
    /// D127: a seeded generator for the Change pace card's draws, set only by a test (see
    /// [`AppState::seed_pace_card_generator`]); `None` = the OS generator.
    pace_card_seeded: Mutex<Option<rand::rngs::StdRng>>,
    /// D110: the last fetched BTC/USD price: (source setting, usd, unix). In memory only —
    /// a fetched price is never written to the vault, an event or an export (a typed one is
    /// the vault setting `ui.price_manual`, and never in an event or an export either).
    price_cache: Mutex<Option<(String, f64, u64)>>,
    /// True while a broadcast pass is between its "anything to do?" check and its final
    /// record write — the process-wide in-flight gate that makes two concurrent callers
    /// (two clicks, a click during a beat) mutually exclusive instead of merely picking
    /// different transactions.
    broadcast_pass_active: AtomicBool,
    /// The vault-lifecycle generation (audit 2026-09-07 F02/F03/F04/F05): bumped on every
    /// install, lock and erase — which is also every change of network, since the network
    /// only moves with the vault. A slow operation — a KDF, a device prompt,
    /// a broadcast connection — captures it before it lets go of the store and must find it
    /// unchanged before it writes into, sends from, or installs into the active context.
    /// Otherwise the operation finished in a world that no longer exists: a signet vault
    /// installed into a Bitcoin process, B's transaction sent over A's connection, A's
    /// device import written into B.
    lifecycle: std::sync::atomic::AtomicU64,
    /// The open vault session's audit-trail accounting (D93): beats, refused requests and
    /// the warnings already written, between two digests. Lock order: store → trail.
    pub(crate) trail: Mutex<crate::trail::TrailState>,
    /// Vault opens that were refused since the last successful one (a wrong password
    /// cannot be written into the vault it failed to open) — reported by the next
    /// `vault.opened`.
    pub(crate) failed_opens: std::sync::atomic::AtomicU64,
    /// The server discovery in flight and the last one that finished (D99). Process-wide:
    /// a discovery is network-tagged and its result is written only into the vault that
    /// started it (lifecycle generation unchanged).
    pub(crate) discovery: Mutex<DiscoveryState>,
    /// The page's connection test in flight, or the last one that finished (first-box-run
    /// 05). Cleared when the vault is locked or switched.
    pub(crate) connection_test: Arc<crate::connection_test::Progress>,
    /// The source scans in flight and how the last one ended (first-box-run 04,
    /// vault-and-scan-follow-ups 02): see [`Self::join_or_begin_scan`]. A count per scan
    /// and the outcome's words, nothing else: no address, script or index is kept here.
    scans: Mutex<SourceScans>,
    /// The order of writes to each vault's source coin list (D155): every scan's result
    /// is written through it and nowhere else.
    pub(crate) coin_list: crate::source_coins::CoinList,
    /// Servers contacted by the directory check or a discovery (`host:port`), so the
    /// audit trail's contact table can name their role: neither reads nor sends.
    pub(crate) directory_contacts: Mutex<std::collections::BTreeSet<String>>,
    /// Set by every change to the pool's memory (last server, health); cleared by
    /// [`Self::persist_pool_memory`] (D100).
    pool_memory_dirty: AtomicBool,
    /// The "Prepare transactions" batch in flight, or the last one that finished (D121).
    /// Process-wide, one at a time; tagged with the vault, lifecycle generation and plan
    /// that started it, and shown only while all three are still the open ones. Never
    /// held while taking the store lock (lock order: store → build_batch).
    pub(crate) build_batch: Mutex<Option<crate::prepare::BuildBatch>>,
    /// Ids for [`Self::build_batch`], so the page can tell one batch from the next.
    pub(crate) build_batch_seq: AtomicU64,
    /// D122: the open vault's SCREEN is locked while its plan keeps sending in the
    /// background. The store stays installed (the scheduler drives it as before); the API
    /// gate (`lib.rs`) refuses every vault route until the password is given again. Never
    /// true without an installed store; cleared by every install and every full close.
    screen_locked: AtomicBool,
    /// D122: why the last vault sending in the background closed itself, kept in memory
    /// only (a restart forgets it — nothing about a plan is written outside the vault).
    background_note: Mutex<Option<BackgroundNote>>,
    /// D122: per planned tx (by id), how many sends were refused because the node behind
    /// the server was not ready yet (warming up after a restart) — such a refusal is not a
    /// strike while the hold lasts. In memory only.
    /// D123: each entry is (refusals so far, unix time of the first refusal of this spell) —
    /// the hold is bounded by time ([`crate::scheduler::NODE_NOT_READY_HOLD_SECS`]), not by
    /// a count of beats, so a slow node start after a power cut is waited out whatever the
    /// beat interval.
    node_not_ready_holds: Mutex<std::collections::HashMap<i64, (u32, u64)>>,
    /// D123: the open vault's raw SQLCipher key, wiped on drop — kept only so it can be saved
    /// beside the vault while its plan sends ([`Self::sync_resume_key`]). Set with the store
    /// under the same mutex hold, cleared by every full close. `None` for the `--db` boot
    /// path (that vault never keeps sending after a restart).
    vault_key: Mutex<Option<store::VaultKey>>,
    /// D123: keep sending after a restart — while the open vault's plan sends, its key is
    /// saved beside it (`<db>.resume`) and the next boot opens it by itself, screen-locked.
    /// Off by default; the StartOS package turns it on (`--keep-sending-after-restart`).
    keep_sending_after_restart: AtomicBool,
    /// `--startos` and what the wrapper named with it; `None` off StartOS. Set once at boot.
    startos: Mutex<Option<StartosBoot>>,
    /// `--docker`: this process runs as the Docker version. Set once at boot.
    docker: AtomicBool,
    /// D122: since when (unix) the server a send would go to has been found catching up
    /// (its tip far behind the clock) — the audit trail gets one line when it starts and
    /// one when it ends, never one per held beat.
    send_server_catching_up: Mutex<Option<u64>>,
    /// D124: since when (unix) the check before each send — that the new addresses it pays
    /// were never used — has been unable to run. One trail line when it starts, one when it
    /// ends.
    address_check_unavailable: Mutex<Option<u64>>,
    /// D124: how many of the open vault's transactions are stopped because a new address
    /// they pay was already used — refreshed after every beat and every route that changes
    /// it, read by the vault-free status (the StartOS Migration check) without the store.
    address_used_stops: std::sync::atomic::AtomicUsize,
    /// Tests only: the pretend network the send route dials instead of a server.
    #[cfg(test)]
    pretend_network: Mutex<Option<crate::pretend_network::PretendNetwork>>,
}

/// D122: why a vault that was sending in the background closed itself.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BackgroundNote {
    /// The vault's name (the list's name, not a path).
    pub vault: String,
    /// `"settled"` (complete, every transaction six blocks deep) or `"needs_you"`.
    pub reason: String,
    /// What is left for the user, in plain words (empty when settled).
    pub detail: String,
    pub at: u64,
}

/// What a source scan answers: the sync route's answer, or its refusal as status and words.
/// Every request that waited for the scan gets a copy.
pub type ScanAnswer = Result<crate::routes::SyncResp, (axum::http::StatusCode, String)>;

/// The source scans in flight, oldest first, and the outcome kept for the open vault.
#[derive(Default)]
struct SourceScans {
    running: Vec<RunningScan>,
    /// Scans begun so far in this process: each scan's number, so a later one is known.
    begun: u64,
    last: Option<KeptScan>,
}

/// One source scan in flight: whose it is, when it began, how far it is.
struct RunningScan {
    vault_uuid: String,
    /// The vault session it began in ([`AppState::generation`]).
    generation: u64,
    /// The active source wallet rows it scans.
    source: Vec<i64>,
    number: u64,
    started_at: u64,
    checked: Arc<std::sync::atomic::AtomicUsize>,
    second_try: Arc<AtomicBool>,
    answer: tokio::sync::watch::Receiver<Option<ScanAnswer>>,
    /// Requests that found it running and wait for its answer.
    waiting: usize,
}

/// How the last source scan of a vault session ended.
struct KeptScan {
    vault_uuid: String,
    generation: u64,
    number: u64,
    outcome: ScanOutcome,
}

/// How a source scan ended, as the progress route gives it once no scan runs. Kept in
/// memory for the open vault's session only; never written to disk.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ScanOutcome {
    pub ok: bool,
    pub ended_at: u64,
    /// The coins the scan found, when it succeeded.
    pub utxos: Option<usize>,
    /// When it failed: the words the request that started it got.
    pub error: Option<String>,
}

/// A request's place at a source scan: it runs the scan, or one runs already.
pub enum ScanSeat {
    Runs(ScanTicket),
    Waits(ScanWait),
}

/// The wait for a running source scan's answer.
pub struct ScanWait(tokio::sync::watch::Receiver<Option<ScanAnswer>>);

impl ScanWait {
    /// The scan's answer, once it has ended. The same for every request that waits.
    pub async fn answer(mut self) -> ScanAnswer {
        match self.0.wait_for(|a| a.is_some()).await {
            Ok(a) => a.clone().expect("checked by wait_for"),
            // Cannot happen: a ticket answers before it goes. Fail closed all the same.
            Err(_) => Err(scan_stopped()),
        }
    }
}

fn scan_stopped() -> (axum::http::StatusCode, String) {
    (axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "the source scan stopped before it could answer — nothing more is known about it; scan again".to_string())
}

/// A running source scan's place among the scans in flight, held by the scan itself (not
/// by a request: a request the browser dropped leaves the scan running). The scan counts
/// through [`Self::counter`] and ends with [`Self::finish`]; a ticket dropped without it
/// ends the scan as failed, so nothing waits for ever.
pub struct ScanTicket {
    state: Arc<AppState>,
    number: u64,
    checked: Arc<std::sync::atomic::AtomicUsize>,
    second_try: Arc<AtomicBool>,
    answer: tokio::sync::watch::Sender<Option<ScanAnswer>>,
}

impl ScanTicket {
    /// Say whether the scan is on the second try of a descriptor whose first try got no
    /// answer or lost its connection (paste-key-account 06).
    pub fn set_second_try(&self, running: bool) {
        self.second_try.store(running, Ordering::Relaxed);
    }

    /// The scan's own count of addresses asked about; the scan adds to it.
    pub fn counter(&self) -> Arc<std::sync::atomic::AtomicUsize> {
        self.checked.clone()
    }

    /// Addresses asked about so far.
    pub fn checked(&self) -> usize {
        self.checked.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The wait for this scan's answer, for the request that started it.
    pub fn wait(&self) -> ScanWait {
        ScanWait(self.answer.subscribe())
    }

    /// End the scan with its answer. In one step: the scan is no longer in flight, its
    /// outcome is the kept one, and every waiting request is answered. The outcome is not
    /// kept when the vault session the scan began in is over (the vault was closed since),
    /// or when a later scan of the vault runs or has ended (this one scanned a source that
    /// was replaced meanwhile).
    pub fn finish(&self, answer: ScanAnswer) {
        // A poisoned list is still a list: the entry must go either way.
        let mut scans = self.state.scans.lock().unwrap_or_else(|e| e.into_inner());
        let Some(at) = scans.running.iter().position(|s| s.number == self.number) else { return };
        let run = scans.running.remove(at);
        let later_scan = scans.running.iter().any(|s| s.vault_uuid == run.vault_uuid && s.number > run.number)
            || scans.last.as_ref().is_some_and(|k| k.vault_uuid == run.vault_uuid && k.number > run.number);
        if run.generation == self.state.generation() && !later_scan {
            let outcome = ScanOutcome {
                ok: answer.is_ok(),
                ended_at: unix_now(),
                utxos: answer.as_ref().ok().map(|r| r.utxos),
                error: answer.as_ref().err().map(|(_, words)| words.clone()),
            };
            scans.last = Some(KeptScan { vault_uuid: run.vault_uuid, generation: run.generation, number: run.number, outcome });
        }
        self.answer.send_replace(Some(answer));
    }
}

impl Drop for ScanTicket {
    fn drop(&mut self) {
        // Nothing to do after `finish`; without it (the scan's task died) it failed.
        self.finish(Err(scan_stopped()));
    }
}

/// How far the open vault's source scan is, as `GET /wallets/old/sync/progress` answers.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize)]
pub struct ScanProgress {
    pub running: bool,
    /// Addresses asked about so far, across every active source descriptor.
    pub checked: usize,
    pub started_at: Option<u64>,
    /// The scan is trying a descriptor once more, on a new connection, after its first try
    /// got no answer or lost its connection.
    pub second_try: bool,
    /// While none runs: how the last scan of this vault session ended, if one has.
    pub last: Option<ScanOutcome>,
}

/// A server discovery (D99) as the status surface reports it.
#[derive(Debug, Default)]
pub struct DiscoveryState {
    pub running: Option<RunningDiscovery>,
    pub last: Option<FinishedDiscovery>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RunningDiscovery {
    pub network: String,
    pub started_at: u64,
    pub seeds: usize,
    pub progress: Option<chain::Progress>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FinishedDiscovery {
    pub network: String,
    pub discovery: chain::Discovery,
    /// Verified servers (within tip) that were neither bundled nor found before.
    pub new_servers: usize,
    /// Those servers' addresses, so the directory can mark exactly what this search added.
    pub new_urls: Vec<String>,
    /// Verified servers within tip that the directory now lists (bundled or found).
    pub listed: usize,
    /// `false` when the vault was locked or switched before the result could be written:
    /// the result is shown but not kept.
    pub persisted: bool,
}

/// One server the app's discovery found and verified, as persisted (D99).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FoundServer {
    pub url: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub tip_height: Option<u64>,
    /// Unix time of the discovery that last verified it.
    pub verified_at: u64,
}

/// A found server not verified by a discovery for this long is dropped from the list — a
/// dead onion must not stay listed forever, and the user's next discovery re-verifies the
/// rest.
pub const FOUND_SERVER_MEMORY_SECS: u64 = 90 * 86_400;
/// Most found servers kept per vault (the directory shows them all; the pool holds at
/// most `chain::MAX_POOL` of them).
pub const MAX_FOUND_SERVERS: usize = 128;

/// Merge a finished discovery into the vault's found list (D99): every verified server
/// within tip that is not bundled is added or refreshed (`verified_at = now`), an entry not
/// seen for [`FOUND_SERVER_MEMORY_SECS`] is dropped, and the newest
/// [`MAX_FOUND_SERVERS`] are kept. Returns the merged list and the addresses that were new.
pub fn merge_found_servers(existing: &[FoundServer], discovery: &chain::Discovery, bundled: &[String], now: u64) -> (Vec<FoundServer>, Vec<String>) {
    let mut merged: Vec<FoundServer> = existing
        .iter()
        .filter(|f| f.verified_at + FOUND_SERVER_MEMORY_SECS >= now)
        .cloned()
        .collect();
    let mut new = Vec::new();
    for s in discovery.within_tip() {
        if bundled.iter().any(|b| b == &s.url) {
            continue;
        }
        match merged.iter_mut().find(|f| f.url == s.url) {
            Some(f) => {
                f.version = s.version.clone();
                f.tip_height = s.tip_height;
                f.verified_at = now;
            }
            None => {
                new.push(s.url.clone());
                merged.push(FoundServer { url: s.url.clone(), version: s.version.clone(), tip_height: s.tip_height, verified_at: now });
            }
        }
    }
    merged.sort_by(|a, b| b.verified_at.cmp(&a.verified_at).then_with(|| a.url.cmp(&b.url)));
    merged.truncate(MAX_FOUND_SERVERS);
    merged.sort_by(|a, b| a.url.cmp(&b.url));
    (merged, new)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The commit the running build was made from, when the host records one: the StartOS
/// image writes `/etc/longship-release` (`start9/Dockerfile`). `None` everywhere else — a
/// development build has no stamp and the audit trail says `unknown` rather than guess.
pub fn build_stamp() -> Option<String> {
    let text = std::fs::read_to_string("/etc/longship-release").ok()?;
    let commit = text.lines().find_map(|l| l.strip_prefix("commit "))?.trim();
    (!commit.is_empty() && commit.len() <= 64 && commit.chars().all(|c| c.is_ascii_alphanumeric()))
        .then(|| commit.to_string())
}

/// How long a pool server's failure keeps it at the end of the send order (D63). After
/// that it is an ordinary candidate again, so a list that was briefly unreachable heals
/// without a manual re-test.
pub const POOL_FAILURE_MEMORY_SECS: u64 = 3600;

/// One identity-rotation attempt as the broadcast paths record it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RotationAttempt {
    /// Unix seconds of the attempt.
    pub at: u64,
    /// A control port is configured at all (`--tor-control` / vault setting).
    pub configured: bool,
    /// `SIGNAL NEWNYM` succeeded — the next connection rides a fresh exit circuit.
    pub rotated: bool,
    /// The control port could not rotate (unreachable, auth rejected, misconfigured).
    pub failed: bool,
    /// The broadcast was HELD instead of sent un-rotated (mainnet policy on failure).
    pub held: bool,
    /// The broadcast connection is stream-isolated (D60): fresh SOCKS5 credentials, so Tor
    /// gives it a circuit no other connection of this app shares — with or without NEWNYM.
    #[serde(default)]
    pub isolated: bool,
    /// Human-readable outcome (the circuit note).
    pub note: String,
}

/// A recorded Tor proof with the time it was taken.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TorProofRecord {
    pub at: u64,
    #[serde(flatten)]
    pub proof: chain::TorProof,
}

impl AppState {
    /// Construct state with a vault already open (the dev/test boot path: `--db` + passphrase,
    /// and integration tests). `auth_token` should be a fresh random value per run.
    ///
    /// `network` is the boot network AND the network `store` runs on: the caller has already
    /// checked the vault's stamp against it ([`Self::open_and_check`]).
    ///
    /// `chain` carries the boot-time defaults (electrum URL, Tor on/off, control config); a
    /// persisted vault setting overrides it once [`Self::load_chain_settings`] runs.
    pub fn new(store: Store, network: Network, auth_token: String, chain: ChainSettings) -> Self {
        let s = Self {
            store: Mutex::new(Some(store)),
            network: Mutex::new(network),
            boot_network: network,
            auth_token,
            chain: Mutex::new(chain.clone()),
            boot_chain: chain,
            vault_path: Mutex::new(None),
            vault_dir: default_vault_dir(),
            paused: AtomicBool::new(false),
            scheduler_live: AtomicBool::new(false),
            last_beat: Mutex::new(None),
            beat_running_since: Mutex::new(None),
            scan_memory: Default::default(),
            backend_outage: Mutex::new(None),
            scheduler_interval: Mutex::new(None),
            rotation: Mutex::new(None),
            tor_proof: Mutex::new(None),
            last_broadcast_at: Mutex::new(None),
            last_broadcast_server: Mutex::new(None),
            last_idle_contact: Mutex::new(None),
            pool_health: Mutex::new(std::collections::HashMap::new()),
            relay_floor_skips: Mutex::new(std::collections::HashMap::new()),
            pace_cards: Mutex::new(crate::pace_card::PaceCards::new()),
            pace_card_clock_ahead: std::sync::atomic::AtomicU64::new(0),
            scan_request_timeout_secs: std::sync::atomic::AtomicU64::new(chain::REQUEST_TIMEOUT_SECS),
            pace_card_seeded: Mutex::new(None),
            price_cache: Mutex::new(None),
            broadcast_pass_active: AtomicBool::new(false),
            lifecycle: std::sync::atomic::AtomicU64::new(1),
            trail: Mutex::new(crate::trail::TrailState::starting(unix_now())),
            failed_opens: std::sync::atomic::AtomicU64::new(0),
            discovery: Mutex::new(DiscoveryState::default()),
            connection_test: Arc::default(),
            scans: Mutex::default(),
            coin_list: Default::default(),
            directory_contacts: Mutex::new(std::collections::BTreeSet::new()),
            pool_memory_dirty: AtomicBool::new(false),
            build_batch: Mutex::new(None),
            build_batch_seq: AtomicU64::new(0),
            screen_locked: AtomicBool::new(false),
            background_note: Mutex::new(None),
            node_not_ready_holds: Mutex::new(std::collections::HashMap::new()),
            vault_key: Mutex::new(None),
            keep_sending_after_restart: AtomicBool::new(false),
            startos: Mutex::new(None),
            docker: AtomicBool::new(false),
            send_server_catching_up: Mutex::new(None),
            address_check_unavailable: Mutex::new(None),
            address_used_stops: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            pretend_network: Mutex::new(None),
        };
        // The dev/test boot path already has a vault open — apply its persisted node/Tor choice
        // over the CLI defaults, same as the welcome-screen unlock path does, and run the same
        // crash recovery a vault open runs. Also do the other two things `install_store` does:
        // adopt the vault's persisted pause flag (per-vault pause, N4) and record the vault's
        // filesystem path (rusqlite knows it). The path used to stay `None` on this boot path,
        // so `/vault/erase`'s "is this the open vault?" check could never match and the wipe
        // ran under a live connection (audit §7 note 16).
        s.load_chain_settings();
        s.recover_stuck_building();
        s.prune_confirmed_inputs();
        if let Ok(store) = s.store_guard() {
            s.adopt_persisted_pause(&store);
            let boot_path = store.conn().path().map(|p| p.to_string());
            drop(store);
            if let Ok(mut p) = s.vault_path.lock() {
                *p = boot_path;
            }
        }
        s
    }

    /// Same as [`Self::new`] but with an explicit vault directory — used by the `--db` boot
    /// path so `--vault-dir` is honored there too (locking the opened vault returns the
    /// user to the welcome screen, which must list the same dir the CLI named).
    pub fn new_with_vault_dir(
        store: Store,
        network: Network,
        auth_token: String,
        chain: ChainSettings,
        vault_dir: std::path::PathBuf,
    ) -> Self {
        let mut s = Self::new(store, network, auth_token, chain);
        s.vault_dir = vault_dir;
        s
    }

    /// Construct state with NO vault open (the welcome-screen path). The user opens or creates
    /// a vault via `/vault/*`, which swaps the store in. Ensures `vault_dir` exists.
    pub fn locked(network: Network, auth_token: String, chain: ChainSettings, vault_dir: std::path::PathBuf) -> Self {
        std::fs::create_dir_all(&vault_dir).ok(); // app-managed dir; create if missing
        Self {
            store: Mutex::new(None),
            network: Mutex::new(network),
            boot_network: network,
            auth_token,
            chain: Mutex::new(chain.clone()),
            boot_chain: chain,
            vault_path: Mutex::new(None),
            vault_dir,
            paused: AtomicBool::new(false),
            scheduler_live: AtomicBool::new(false),
            last_beat: Mutex::new(None),
            beat_running_since: Mutex::new(None),
            scan_memory: Default::default(),
            backend_outage: Mutex::new(None),
            scheduler_interval: Mutex::new(None),
            rotation: Mutex::new(None),
            tor_proof: Mutex::new(None),
            last_broadcast_at: Mutex::new(None),
            last_broadcast_server: Mutex::new(None),
            last_idle_contact: Mutex::new(None),
            pool_health: Mutex::new(std::collections::HashMap::new()),
            relay_floor_skips: Mutex::new(std::collections::HashMap::new()),
            pace_cards: Mutex::new(crate::pace_card::PaceCards::new()),
            pace_card_clock_ahead: std::sync::atomic::AtomicU64::new(0),
            scan_request_timeout_secs: std::sync::atomic::AtomicU64::new(chain::REQUEST_TIMEOUT_SECS),
            pace_card_seeded: Mutex::new(None),
            price_cache: Mutex::new(None),
            broadcast_pass_active: AtomicBool::new(false),
            lifecycle: std::sync::atomic::AtomicU64::new(1),
            trail: Mutex::new(crate::trail::TrailState::starting(unix_now())),
            failed_opens: std::sync::atomic::AtomicU64::new(0),
            discovery: Mutex::new(DiscoveryState::default()),
            connection_test: Arc::default(),
            scans: Mutex::default(),
            coin_list: Default::default(),
            directory_contacts: Mutex::new(std::collections::BTreeSet::new()),
            pool_memory_dirty: AtomicBool::new(false),
            build_batch: Mutex::new(None),
            build_batch_seq: AtomicU64::new(0),
            screen_locked: AtomicBool::new(false),
            background_note: Mutex::new(None),
            node_not_ready_holds: Mutex::new(std::collections::HashMap::new()),
            vault_key: Mutex::new(None),
            keep_sending_after_restart: AtomicBool::new(false),
            startos: Mutex::new(None),
            docker: AtomicBool::new(false),
            send_server_catching_up: Mutex::new(None),
            address_check_unavailable: Mutex::new(None),
            address_used_stops: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            pretend_network: Mutex::new(None),
        }
    }

    /// The current lifecycle generation (see the field). Capture it before slow work; pass
    /// it back to [`Self::check_generation`] / [`Self::install_store_if_current`].
    pub fn generation(&self) -> u64 {
        self.lifecycle.load(Ordering::SeqCst)
    }

    /// Invalidate every in-flight operation that captured the previous generation. Called
    /// under the store mutex by the install/lock paths so a check made under that mutex is
    /// atomic with respect to them.
    fn bump_generation(&self) {
        self.lifecycle.fetch_add(1, Ordering::SeqCst);
        // A connection test's progress (server addresses, results) ends with the session.
        self.connection_test.clear();
        // So does how the last source scan ended (its words can name the read server). A
        // scan still running keeps its place and, ending later, leaves no outcome.
        // Lock order: store → scans.
        self.scans.lock().unwrap_or_else(|e| e.into_inner()).last = None;
        // D121: a finished Prepare batch's record (coin names, reasons) belongs to the
        // session that just ended. A running one keeps its slot — only one batch may run —
        // and drops its record itself when it ends. Lock order: store → build_batch.
        if let Ok(mut slot) = self.build_batch.lock() {
            if slot.as_ref().is_some_and(|b| !b.running()) {
                *slot = None;
            }
        }
    }

    /// `Err(409)` when the lifecycle moved on since `expected` was captured — the caller's
    /// context (vault, network, settings) is no longer the active one and it must not
    /// write or send. Call it while holding the store guard the write will use.
    pub fn check_generation(&self, expected: u64) -> ApiResult<()> {
        if self.generation() != expected {
            return Err(ApiError::conflict(
                "the open vault or network changed while this operation was running — nothing \
                 was written; repeat it in the vault that is open now",
            ));
        }
        Ok(())
    }

    /// The network currently in effect: the open vault's, or the boot network while locked.
    /// A poisoned mutex (a panic while holding it) PROPAGATES as an error rather than
    /// silently defaulting to Regtest — a mainnet app quietly turning into a regtest app
    /// (direct local electrum) is the dangerous failure.
    pub fn network(&self) -> Network {
        match self.network.lock() {
            Ok(n) => *n,
            Err(_) => panic!("network mutex poisoned — aborting rather than guessing the network"),
        }
    }

    /// The network the process was started with (`--network`).
    pub fn boot_network(&self) -> Network {
        self.boot_network
    }

    /// May this process open or create a vault for `network`? Regtest is the dev path
    /// (direct local electrum, no Tor): it is served only by a process started with
    /// `--network regtest`, never reached from a production boot by opening a file.
    pub fn serves_network(&self, network: Network) -> bool {
        !matches!(network, Network::Regtest) || matches!(self.boot_network, Network::Regtest)
    }

    /// The networks a new vault may be created for, in the order the UI offers them.
    pub fn creatable_networks(&self) -> Vec<Network> {
        [Network::Bitcoin, Network::Signet, Network::Testnet, Network::Regtest]
            .into_iter()
            .filter(|n| self.serves_network(*n))
            .collect()
    }

    /// The network `store` runs on: its stamp. A vault from before stamps existed has none
    /// and runs on the boot network, as it always did — it is never retroactively bound
    /// (D9). A stamp this build does not know, or a regtest vault on a non-regtest boot, is
    /// refused: the vault is not opened under a guessed network.
    fn network_of(&self, store: &Store) -> ApiResult<Network> {
        let Some(stamp) = store.get_setting(setting_keys::VAULT_NETWORK)? else {
            tracing::warn!(
                boot = ?self.boot_network,
                "vault has no network stamp (created before stamps existed) — running it on the boot network"
            );
            return Ok(self.boot_network);
        };
        let network = parse_network(&stamp).ok_or_else(|| {
            ApiError::conflict(format!(
                "this vault is stamped for a network this version does not know ('{stamp}') — \
                 it was not opened"
            ))
        })?;
        if !self.serves_network(network) {
            return Err(ApiError::conflict(
                "this vault is for Regtest (local development) — start the app with \
                 --network regtest to open it",
            ));
        }
        Ok(network)
    }

    /// The current chain settings.
    pub fn chain_settings(&self) -> ChainSettings {
        self.chain.lock().map(|c| c.clone()).unwrap_or_default()
    }

    /// Replace the chain settings (runtime custom-node change). Does not persist — persistence
    /// is the route's job (it writes the vault, then calls this).
    pub fn set_chain_settings(&self, chain: ChainSettings) {
        if let Ok(mut c) = self.chain.lock() {
            *c = chain;
        }
        // A transport/node change invalidates whatever the last probe proved — the badge
        // must fall back to "unverified" until a new probe runs against the new settings.
        if let Ok(mut p) = self.tor_proof.lock() {
            *p = None;
        }
    }

    /// Record the outcome of an identity-rotation attempt (see [`RotationAttempt`]).
    /// Returns the previous record, so callers can log only state *transitions*
    /// (failed → restored, ok → failed) instead of one event per beat.
    pub fn record_rotation(&self, attempt: RotationAttempt) -> Option<RotationAttempt> {
        match self.rotation.lock() {
            Ok(mut g) => g.replace(attempt),
            Err(_) => None,
        }
    }

    /// The most recent rotation attempt, if any broadcast path ran since boot.
    pub fn last_rotation(&self) -> Option<RotationAttempt> {
        self.rotation.lock().ok().and_then(|g| g.clone())
    }

    /// Whether identity rotation is configured for the BROADCAST backend (a Tor backend with
    /// a control port). False for regtest/clearnet/local backends even if a control address
    /// is set.
    pub fn rotation_configured(&self) -> bool {
        self.broadcast_backend().map(|b| b.control().is_some()).unwrap_or(false)
    }

    /// The Tor control-port config from the settings (None = no rotation).
    fn tor_control_config(&self, cs: &ChainSettings) -> Option<TorControlConfig> {
        cs.tor_control_addr.clone().map(|control_addr| {
            let auth = match cs.tor_auth_kind.as_deref() {
                Some("password") => TorAuth::Password(
                    std::env::var("LONGSHIP_TOR_CONTROL_PASSWORD").unwrap_or_default(),
                ),
                Some("none") => TorAuth::None,
                // default: cookie file at the standard location (Tor Browser fallback inside)
                _ => TorAuth::CookieFile(chain::probe_tor_cookie_path()),
            };
            TorControlConfig { control_addr, auth }
        })
    }

    /// Is a broadcast pool configured (D60/D62)?
    pub fn broadcast_split(&self) -> bool {
        !self.chain_settings().broadcast_pool.is_empty()
    }

    /// Does the open vault hold a send route of its own? What `load_chain_settings` reads as
    /// one: the pool key, also `[]` (sends go where reads go), or the pre-D62 single server.
    /// False for the boot default and while no vault is open.
    pub fn send_route_saved(&self) -> bool {
        let Ok(store) = self.store_guard() else { return false };
        [setting_keys::BROADCAST_POOL, setting_keys::BROADCAST_ELECTRUM_URL]
            .iter()
            .any(|k| matches!(store.get_setting(k), Ok(Some(_))))
    }

    /// D119: sends go through the user's own node and the user declared it uses Core's
    /// private broadcast (a local node, no pool, the flag set).
    pub fn node_private_broadcast(&self) -> bool {
        let cs = self.chain_settings();
        cs.node_private_broadcast && cs.electrum_local && cs.broadcast_pool.is_empty()
    }

    /// The pool, as persisted (empty = sends go through the node).
    pub fn broadcast_pool(&self) -> Vec<String> {
        self.chain_settings().broadcast_pool
    }

    /// The server the previous send used, if any (process-wide).
    pub fn last_broadcast_server(&self) -> Option<String> {
        self.last_broadcast_server.lock().ok().and_then(|g| g.clone())
    }

    /// Remember which pool server a transaction was handed to (D62): the next order puts it
    /// last. Called where the bytes leave, never where the connection opens (D112): a mempool
    /// look, or a send that was held back, used to overwrite this, and the send after it
    /// could then land on the server of the send before it.
    pub fn record_broadcast_server(&self, url: &str) {
        if let Ok(mut g) = self.last_broadcast_server.lock() {
            *g = Some(url.to_string());
        }
        self.pool_memory_dirty.store(true, Ordering::SeqCst);
    }

    /// The pool server of the latest connection that handed over nothing, and whether it
    /// refused our fee rate (D112).
    pub fn last_idle_contact(&self) -> Option<(String, bool)> {
        self.last_idle_contact.lock().ok().and_then(|g| g.clone())
    }

    /// Remember the pool server a connection was opened to (D112). Until a transaction is
    /// handed to it, the next order keeps it behind every other choice except the previous
    /// send's server: a server asked about one transaction is not the first choice for the
    /// next send.
    pub fn record_pool_contact(&self, url: &str) {
        if let Ok(mut g) = self.last_idle_contact.lock() {
            *g = Some((url.to_string(), false));
        }
    }

    /// Remember that this pool server's node would not relay our fee rate (D107): the next
    /// order puts it last of all, behind even the previous send's server.
    pub fn record_refusing_server(&self, url: &str) {
        if let Ok(mut g) = self.last_idle_contact.lock() {
            *g = Some((url.to_string(), true));
        }
    }

    /// D127: the Change pace cards' schedules. Lock order: store, then this.
    pub(crate) fn pace_cards(&self) -> ApiResult<std::sync::MutexGuard<'_, crate::pace_card::PaceCards>> {
        self.pace_cards.lock().map_err(|_| ApiError::internal("pace cards lock poisoned"))
    }

    /// D127: the clock the Change pace card's schedules are drawn, held and run out by
    /// ([`crate::pace_card`]): the real one, moved ahead only by a test.
    pub(crate) fn pace_card_now(&self) -> u64 {
        unix_now() + self.pace_card_clock_ahead.load(Ordering::SeqCst)
    }

    /// For tests: move the Change pace card's clock `secs` further ahead, so a shown
    /// schedule runs out without waiting 15 minutes. Nothing else reads this clock.
    #[doc(hidden)]
    pub fn move_pace_card_clock_ahead(&self, secs: u64) {
        self.pace_card_clock_ahead.fetch_add(secs, Ordering::SeqCst);
    }

    /// How long a source scan waits for one answer from the read server, in seconds.
    pub(crate) fn scan_request_timeout_secs(&self) -> u64 {
        self.scan_request_timeout_secs.load(Ordering::SeqCst)
    }

    /// For tests: make this state's source scans give up on an unanswered request after
    /// `secs` instead of [`chain::REQUEST_TIMEOUT_SECS`], so a test of a server that never
    /// answers does not wait minutes. Nothing else reads it.
    #[doc(hidden)]
    pub fn set_scan_request_timeout_secs(&self, secs: u64) {
        self.scan_request_timeout_secs.store(secs, Ordering::SeqCst);
    }

    /// D127: run `f` with the generator the Change pace card's ids and draws come from: the
    /// OS generator, or the seeded one a test set.
    pub(crate) fn with_pace_card_generator<T>(&self, f: impl FnOnce(&mut dyn rand::RngCore) -> T) -> T {
        let mut seeded = self.pace_card_seeded.lock().unwrap_or_else(|e| e.into_inner());
        match seeded.as_mut() {
            Some(g) => f(g),
            None => f(&mut rand::rngs::OsRng),
        }
    }

    /// For tests: draw the Change pace card's ids and schedules from a generator seeded
    /// with `seed` from now on, so a test knows which schedule a card shows.
    #[doc(hidden)]
    pub fn seed_pace_card_generator(&self, seed: u64) {
        use rand::SeedableRng;
        *self.pace_card_seeded.lock().unwrap_or_else(|e| e.into_inner()) = Some(rand::rngs::StdRng::seed_from_u64(seed));
    }

    /// D107: how many times this planned tx was already held back from a pool server whose
    /// minimum relay fee is above its rate.
    pub fn relay_floor_skips(&self, tx_id: i64) -> u32 {
        self.relay_floor_skips.lock().map(|g| g.get(&tx_id).copied().unwrap_or(0)).unwrap_or(0)
    }

    /// D107: count one more hold of this tx; returns the new count.
    pub fn note_relay_floor_skip(&self, tx_id: i64) -> u32 {
        match self.relay_floor_skips.lock() {
            Ok(mut g) => {
                let n = g.entry(tx_id).or_insert(0);
                *n += 1;
                *n
            }
            Err(_) => u32::MAX,
        }
    }

    /// D110: the cached price for `source`, if any.
    pub fn cached_price(&self, source: &str) -> Option<(f64, u64)> {
        self.price_cache.lock().ok().and_then(|g| g.as_ref().filter(|(s, _, _)| s == source).map(|(_, p, t)| (*p, *t)))
    }

    /// D110: remember a fetched price (or forget it: `None`).
    pub fn set_cached_price(&self, entry: Option<(String, f64, u64)>) {
        if let Ok(mut g) = self.price_cache.lock() {
            *g = entry;
        }
    }

    /// D108: a send of this tx landed — its next hand-off (a re-send) gets its own holds.
    pub fn clear_relay_floor_skips(&self, tx_id: i64) {
        if let Ok(mut g) = self.relay_floor_skips.lock() {
            g.remove(&tx_id);
        }
    }

    /// Remember whether a pool server answered (a probe or a real connection attempt).
    pub fn record_pool_health(&self, url: &str, ok: bool) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut g) = self.pool_health.lock() {
            g.insert(url.to_string(), (ok, now));
        }
        self.pool_memory_dirty.store(true, Ordering::SeqCst);
    }

    /// Write the pool's memory into the vault when it changed since the last write
    /// (D100). Called with the store already in hand — at the end of a beat, after a
    /// connection test, after a discovery, at a lock — never from the recorders
    /// themselves, which run in network phases that hold no lock. Health entries for
    /// servers no longer in the pool are not kept.
    pub(crate) fn persist_pool_memory(&self, store: &Store) {
        if !self.pool_memory_dirty.swap(false, Ordering::SeqCst) {
            return;
        }
        let pool = self.broadcast_pool();
        let last = self.last_broadcast_server().unwrap_or_default();
        let health: serde_json::Map<String, serde_json::Value> = self
            .pool_health()
            .into_iter()
            .filter(|(url, _)| pool.contains(url))
            .map(|(url, (ok, at))| (url, serde_json::json!({ "ok": ok, "at": at })))
            .collect();
        let written = store
            .set_setting(setting_keys::POOL_LAST_SERVER, &last)
            .and_then(|_| store.set_setting(setting_keys::POOL_HEALTH, &serde_json::Value::Object(health).to_string()));
        if let Err(e) = written {
            // Try again at the next opportunity rather than lose the change.
            self.pool_memory_dirty.store(true, Ordering::SeqCst);
            tracing::warn!(target: "server::state", "pool memory not saved: {e}");
        }
    }

    /// Read the pool's memory back from the vault (D100) — the vault's record replaces
    /// whatever this process remembered, so a reopened vault continues its own rotation
    /// and a different vault never inherits this one's. Entries for servers not in the
    /// pool are dropped.
    fn load_pool_memory(&self, store: &Store) {
        let pool = self.chain_settings().broadcast_pool;
        let last = store.get_setting(setting_keys::POOL_LAST_SERVER).ok().flatten().filter(|s| !s.is_empty() && pool.contains(s));
        let health: std::collections::HashMap<String, (bool, u64)> = store
            .get_setting(setting_keys::POOL_HEALTH)
            .ok()
            .flatten()
            .and_then(|json| serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&json).ok())
            .map(|m| {
                m.into_iter()
                    .filter(|(url, _)| pool.contains(url))
                    .filter_map(|(url, v)| Some((url, (v["ok"].as_bool()?, v["at"].as_u64()?))))
                    .collect()
            })
            .unwrap_or_default();
        if let Ok(mut g) = self.last_broadcast_server.lock() {
            *g = last;
        }
        if let Ok(mut g) = self.last_idle_contact.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.pool_health.lock() {
            *g = health;
        }
        self.pool_memory_dirty.store(false, Ordering::SeqCst);
    }

    /// The remembered pool health, `url → (answered, unix time)`.
    pub fn pool_health(&self) -> std::collections::HashMap<String, (bool, u64)> {
        self.pool_health.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// The servers the app's own discoveries found for the open vault's network (D99),
    /// by URL. Empty without a vault, or when the persisted list is for another network.
    pub fn found_servers(&self) -> Vec<FoundServer> {
        let Ok(store) = self.store_guard() else { return Vec::new() };
        let Ok(Some(text)) = store.get_setting(setting_keys::DISCOVERED_POOL) else { return Vec::new() };
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) else { return Vec::new() };
        if doc["network"].as_str() != Some(&format!("{:?}", self.network()).to_lowercase()) {
            return Vec::new();
        }
        let mut list: Vec<FoundServer> = serde_json::from_value(doc["servers"].clone()).unwrap_or_default();
        list.sort_by(|a, b| a.url.cmp(&b.url));
        list
    }

    /// Note servers a directory check or a discovery contacted (`host:port` labels).
    pub fn note_directory_contacts<'a>(&self, urls: impl IntoIterator<Item = &'a str>) {
        if let Ok(mut set) = self.directory_contacts.lock() {
            set.extend(urls.into_iter().map(chain::server_label));
        }
    }

    pub fn directory_contacts(&self) -> std::collections::BTreeSet<String> {
        self.directory_contacts.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// The backends a **send** tries, in order (D60/D62): with a pool, a Tor backend per
    /// server in a fresh shuffled order with the previously used server last (the SOCKS5
    /// proxy from `--tor-socks5` / auto-detect, the node's control config) — whatever the
    /// read backend is; a local node stays local for reads, and a send never falls back to
    /// it. Without a pool: exactly `[chain_backend()]`, so nothing changes for old setups.
    /// Refused while no read server is chosen, pool or not: a send is watched and confirmed there.
    pub fn broadcast_backends(&self) -> ApiResult<Vec<ChainBackend>> {
        self.chosen_server()?;
        let cs = self.chain_settings();
        if cs.broadcast_pool.is_empty() {
            return Ok(vec![self.chain_backend()?]);
        }
        // R7a, structural: whatever a persisted setting or boot flag says, a mainnet send
        // never leaves for a clearnet broadcast host (a Tor exit would hold the signed tx).
        // The Connect step and the CLI refuse such an entry up front; this is the belt for a
        // pool saved before the rule existed — the send is held with the reason, not routed.
        if matches!(self.network(), Network::Bitcoin) {
            if let Some(bad) = cs.broadcast_pool.iter().find(|u| !chain::is_onion_url(u)) {
                return Err(ApiError::bad_request(format!(
                    "broadcast pool entry '{}' is not a .onion — refused on mainnet: a clearnet \
                     broadcast server is reached through a Tor exit that would hold your signed \
                     transaction. Replace it in the Connect step (the built-in list is onion-only)",
                    chain::pool_host(bad)
                )));
            }
        }
        let socks = self.tor_socks5();
        let control = self.tor_control_config(&cs);
        let last = self.last_broadcast_server();
        // Fresh shuffle, previous server last — then a stable partition: servers that failed
        // recently go last (still retried when everything before them fails; health is only
        // an ordering hint), everything else keeps its shuffled place so rotation holds.
        let health = self.pool_health();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut order = chain::send_order(&cs.broadcast_pool, last.as_deref());
        // D112: the latest server that was contacted without a send goes behind every other
        // choice — ahead of the previous send's server, or behind it too when it refused
        // our fee rate.
        if let Some((idle, refused)) = self.last_idle_contact().filter(|(u, _)| Some(u) != last.as_ref()) {
            let previous_is_last = last.as_ref().is_some_and(|l| order.last() == Some(l));
            if let (true, Some(pos)) = (refused || order.len() > 2, order.iter().position(|u| *u == idle)) {
                let moved = order.remove(pos);
                let at = order.len() - usize::from(previous_is_last && !refused);
                order.insert(at, moved);
            }
        }
        let rank = |url: &String| match health.get(url) {
            Some((false, at)) if now.saturating_sub(*at) < POOL_FAILURE_MEMORY_SECS => 1u8,
            _ => 0,
        };
        let mut ranked: Vec<(u8, String)> = order.into_iter().map(|u| (rank(&u), u)).collect();
        ranked.sort_by_key(|(r, _)| *r); // stable: keeps the shuffle inside each group
        Ok(ranked
            .into_iter()
            .map(|(_, url)| ChainBackend::tor_default(url).with_socks5(socks.clone()).with_control(control.clone()))
            .collect())
    }

    /// The backend the NEXT send would try first (for status, rotation config, probes).
    pub fn broadcast_backend(&self) -> ApiResult<ChainBackend> {
        Ok(self.broadcast_backends()?.remove(0))
    }

    /// Record an on-demand Tor proof (the `/chain/status` probe result).
    pub fn record_tor_proof(&self, proof: chain::TorProof) {
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut g) = self.tor_proof.lock() {
            *g = Some(TorProofRecord { at, proof });
        }
    }

    /// The last recorded Tor proof, if a probe ran since boot / the last transport change.
    pub fn tor_proof(&self) -> Option<TorProofRecord> {
        self.tor_proof.lock().ok().and_then(|g| g.clone())
    }

    /// True only when a probe since the last transport change proved the SOCKS route exits
    /// over Tor. Configuration alone never counts (audit §7 note 54).
    pub fn tor_verified(&self) -> bool {
        self.tor_proof().map(|r| r.proof.verified).unwrap_or(false)
    }

    /// Load persisted chain settings from the open vault into memory. The frozen BOOT
    /// defaults (not the live values — those may still carry a previous vault's node URL or
    /// clearnet ack) fill any field the vault doesn't have set. Call after unlock/create so
    /// a returning user's node choice wins over the CLI default.
    pub fn load_chain_settings(&self) {
        let Ok(store) = self.store_guard() else { return };
        let get = |k: &str| store.get_setting(k).ok().flatten();
        let boot = self.boot_chain.clone();
        let vault_url = get(setting_keys::ELECTRUM_URL);
        // The local-node flag belongs to the URL it was saved with: a vault that persisted a
        // node URL but no flag (written before D58, or by hand) is NOT local, whatever the
        // boot default says — a stale `--electrum-local` must never widen a persisted public
        // URL into a direct connection. Only a vault with no node choice at all inherits the
        // boot flag (and then the boot URL it was validated against).
        let electrum_local = get(setting_keys::ELECTRUM_LOCAL)
            .and_then(|v| v.parse::<bool>().ok())
            .unwrap_or(if vault_url.is_some() { false } else { boot.electrum_local });
        let merged = ChainSettings {
            electrum_url: vault_url.or(boot.electrum_url),
            tor_enabled: get(setting_keys::TOR_ENABLED)
                .and_then(|v| v.parse::<bool>().ok())
                .or(boot.tor_enabled),
            clearnet_ack: get(setting_keys::CLEARNET_ACK)
                .and_then(|v| v.parse::<bool>().ok())
                .unwrap_or(boot.clearnet_ack),
            tor_control_addr: get(setting_keys::TOR_CONTROL_ADDR).or(boot.tor_control_addr),
            tor_auth_kind: get(setting_keys::TOR_AUTH_KIND).or(boot.tor_auth_kind),
            tor_socks5: boot.tor_socks5,
            electrum_local,
            // A persisted pool (even `[]` = explicitly none) beats the boot flag; a pre-D62
            // single-server key is a one-entry pool; nothing persisted = inherit boot.
            broadcast_pool: match get(setting_keys::BROADCAST_POOL) {
                Some(json) => serde_json::from_str::<Vec<String>>(&json).unwrap_or_default(),
                None => match get(setting_keys::BROADCAST_ELECTRUM_URL) {
                    Some(s) if s.trim().is_empty() => Vec::new(),
                    Some(s) => vec![s],
                    None => boot.broadcast_pool,
                },
            },
            node_private_broadcast: get(setting_keys::NODE_PRIVATE_BROADCAST)
                .and_then(|v| v.parse::<bool>().ok())
                .unwrap_or(false),
        };
        self.set_chain_settings(merged);
        self.load_pool_memory(&store);
    }

    /// The Tor SOCKS5 proxy to use: a pinned setting if set, else auto-detect — a local tor
    /// daemon on 9050 wins, otherwise Tor Browser on 9150.
    pub fn tor_socks5(&self) -> String {
        if let Some(s) = self.chain_settings().tor_socks5 {
            return s;
        }
        if std::net::TcpStream::connect("127.0.0.1:9050").is_ok() {
            "127.0.0.1:9050".to_string()
        } else {
            "127.0.0.1:9150".to_string() // Tor Browser
        }
    }

    /// The read server in effect right now: the vault's own, else the boot one, else the
    /// developer default. `None` = no server is chosen yet, which only the Docker version knows
    /// (there the default would be an address inside the container). Every backend is built from
    /// this answer, so without a server nothing can be dialled.
    pub fn electrum_url(&self) -> Option<String> {
        self.chain_settings()
            .electrum_url
            .or_else(|| (!self.is_docker()).then(|| DEFAULT_ELECTRUM_URL.to_string()))
    }

    /// [`Self::electrum_url`], or the refusal every read and send gives without one.
    fn chosen_server(&self) -> ApiResult<String> {
        self.electrum_url().ok_or_else(|| ApiError::conflict(NO_SERVER_CHOSEN))
    }

    /// How a server would be reached before one is chosen, for the chain status: its transport,
    /// and the Tor route a proof can test. It names no server and is never dialled for Electrum.
    pub fn route_without_server(&self) -> ChainBackend {
        if self.use_tor() && !matches!(self.network(), Network::Regtest) {
            ChainBackend::tor_default("")
                .with_socks5(self.tor_socks5())
                .with_control(self.tor_control_config(&self.chain_settings()))
        } else {
            ChainBackend::direct_non_mainnet("")
        }
    }

    /// The box's own node at the boot address, when this vault reads from another port of the
    /// same host: StartOS gives a reinstalled electrs a new port, and the vault keeps the one
    /// it saved. An offer only. The vault does not record which boot address it was saved
    /// against, so a node that moved cannot be told from another server on the same box chosen
    /// on purpose, and only the user can say which it is.
    ///
    /// `None` off StartOS, for a saved server on another host, over Tor or not marked local,
    /// when the boot node is not a local one, and for a vault of another network than the boot
    /// address serves.
    pub fn offered_node(&self) -> Option<OfferedNode> {
        self.startos()?;
        let boot = &self.boot_chain;
        if !boot.electrum_local || self.network() != self.boot_network {
            return None;
        }
        if self.use_tor() || !self.chain_settings().electrum_local {
            return None;
        }
        // A local node is an IP literal with a port, or StartOS's name for its bridge
        // (`chain::check_local_electrum_url`). That name and the bridge's IP are the same box:
        // a vault saved before StartOS used the name is offered the new port too.
        let addr = |url: &str| {
            chain::own_node_addr(url.strip_prefix("tcp://").or_else(|| url.strip_prefix("ssl://"))?.trim_end_matches('/'))
        };
        let boot_url = boot.electrum_url.as_deref()?;
        let (offered, saved) = (addr(boot_url)?, addr(&self.electrum_url()?)?);
        (offered.ip() == saved.ip() && offered.port() != saved.port())
            .then(|| OfferedNode { electrum_url: boot_url.to_string(), electrum_local: true })
    }

    /// Whether Tor is in effect right now (persisted override, else the boot default).
    pub fn use_tor(&self) -> bool {
        // Default true for mainnet (Tor-by-default), false elsewhere (regtest direct). The boot
        // --tor flag / persisted setting overrides.
        self.chain_settings()
            .tor_enabled
            .unwrap_or(matches!(self.network(), Network::Bitcoin))
    }

    /// Build the [`ChainBackend`] for the current settings: the single source of the
    /// Tor/Direct/Regtest decision + control config, used by the API sync routes and the
    /// scheduler alike.
    ///
    /// Policy:
    /// - Regtest network → `Regtest` (direct local electrs; never Tor, dev-only).
    /// - Other networks: Tor unless `use_tor()` is false. Tor is checked FIRST — if anything
    ///   says Tor, it is Tor; the local-node flag never overrides it.
    /// - Tor off + `electrum_local` → `Local` (re-validated here: the URL's host must be a
    ///   private-range IP literal or `startos.internal`, else the call fails closed — no
    ///   fall-through to a clearnet path the user never acknowledged).
    /// - Tor off otherwise → a custom clearnet node via `direct_mainnet_acknowledged`
    ///   (mainnet: requires the stored ack; enforced again here so a stale/partial write can't
    ///   bypass it).
    pub fn chain_backend(&self) -> ApiResult<ChainBackend> {
        let url = self.chosen_server()?;
        if matches!(self.network(), Network::Regtest) {
            return Ok(ChainBackend::regtest(url));
        }
        let cs = self.chain_settings();
        if !self.use_tor() && cs.electrum_local {
            return ChainBackend::local(url, self.place()).map_err(|e| ApiError::conflict(e.to_string()));
        }
        if self.use_tor() {
            let control = self.tor_control_config(&cs);
            Ok(ChainBackend::tor_default(url)
                .with_socks5(self.tor_socks5())
                .with_control(control))
        } else if matches!(self.network(), Network::Bitcoin) {
            // Mainnet clearnet requires the explicit ack (structural — carried in the type).
            ChainBackend::direct_mainnet_acknowledged(url, cs.clearnet_ack)
                .map_err(|e| ApiError::conflict(e.to_string()))
        } else {
            // Testnet/signet clearnet needs no ack (only mainnet enforces Tor-by-default) —
            // routing it through the mainnet-ack constructor made every chain call on a
            // non-Tor signet/testnet setup fail with a demand for an ack the UI never asks
            // for off-mainnet. `direct_non_mainnet` carries mainnet_ack=false, so if this
            // backend ever reaches mainnet the enforce guard still rejects it.
            Ok(ChainBackend::direct_non_mainnet(url))
        }
    }

    /// The app-managed vault directory.
    pub fn vault_dir(&self) -> &std::path::Path {
        &self.vault_dir
    }

    /// List vault names from the vault dir. Only SAFE names are returned: a hostile local
    /// process could drop `x"><img src=x onerror=…>.db` into `vaults/`, and the welcome
    /// screen renders names as HTML — the same charset gate as `resolve_vault` applies at
    /// listing time (skip + warn on anything else).
    pub fn list_vaults(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&self.vault_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("db") {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        if store::is_safe_vault_name(stem) {
                            out.push(stem.to_string());
                        } else {
                            tracing::warn!(name = %stem, "skipping vault file with unsafe name");
                        }
                    }
                }
            }
        }
        out.sort();
        out
    }

    /// Resolve a vault NAME to its path inside the vault directory. Rejects anything that
    /// isn't a plain safe name (blocks path traversal like `../` or absolute paths).
    pub fn resolve_vault(&self, name: &str) -> ApiResult<std::path::PathBuf> {
        if !store::is_safe_vault_name(name) {
            return Err(ApiError::bad_request(
                "vault name may only contain letters, numbers, spaces, and - _ . (max 64 chars), \
                 and may not start with a dot or contain a path separator",
            ));
        }
        Ok(self.vault_dir.join(format!("{name}.db")))
    }

    /// Run `f` with the open store, or fail with a clear "no vault open" error. Centralizes the
    /// lock + presence check so handlers don't repeat it (and never unwrap a `None`).
    pub fn with_store<T>(&self, f: impl FnOnce(&Store) -> ApiResult<T>) -> ApiResult<T> {
        let guard = self.store.lock().map_err(|_| ApiError::internal("store lock"))?;
        let store = guard.as_ref().ok_or_else(no_vault_error)?;
        f(store)
    }

    /// Lock the store and return a guard that derefs to `&Store`, or a "no vault open" error.
    /// This is the handler-facing accessor: `let store = state.store_guard()?;` then use
    /// `store.conn()` etc. exactly as before — the guard holds the mutex for its lifetime.
    pub fn store_guard(&self) -> ApiResult<StoreGuard<'_>> {
        let guard = self.store.lock().map_err(|_| ApiError::internal("store lock"))?;
        if guard.is_none() {
            return Err(no_vault_error());
        }
        Ok(StoreGuard { guard })
    }

    /// One source scan at a time per vault (vault-and-scan-follow-ups 02). When a scan of
    /// the vault `vault_uuid` over the same active source rows `source` runs, the caller
    /// is seated at it and gets its answer; otherwise a scan is registered as in flight
    /// from now and the caller runs it. Finding and registering are one step, so two
    /// requests at the same moment cannot both start one. A scan that began before the
    /// vault was closed and opened again is joined too: it still writes into that vault.
    ///
    /// Call it under the store guard the vault and the source rows were read with: the
    /// session the scan is registered in is then the one they belong to. A scan of other
    /// source rows (the source was replaced while it ran) is not joined: it can only be
    /// refused when it ends.
    pub fn join_or_begin_scan(self: &Arc<Self>, vault_uuid: &str, source: &[i64]) -> ScanSeat {
        let generation = self.generation();
        let mut scans = self.scans.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(run) = scans.running.iter_mut().rev()
            .find(|s| s.vault_uuid == vault_uuid && s.source == source)
        {
            run.waiting += 1;
            return ScanSeat::Waits(ScanWait(run.answer.clone()));
        }
        scans.begun += 1;
        let number = scans.begun;
        let checked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let second_try = Arc::new(AtomicBool::new(false));
        let (answer, waiters) = tokio::sync::watch::channel(None);
        scans.running.push(RunningScan {
            vault_uuid: vault_uuid.to_string(),
            generation,
            source: source.to_vec(),
            number,
            started_at: unix_now(),
            checked: checked.clone(),
            second_try: second_try.clone(),
            answer: waiters,
            waiting: 0,
        });
        ScanSeat::Runs(ScanTicket { state: self.clone(), number, checked, second_try, answer })
    }

    /// The progress of the vault's source scan: the one started last when several run;
    /// when none does, the idle answer with how the last one of this vault session ended.
    /// A scan or an outcome of another vault is never reported, nor is an outcome of this
    /// vault from before it was last closed.
    pub fn scan_progress(&self, vault_uuid: &str) -> ScanProgress {
        let generation = self.generation();
        let scans = self.scans.lock().unwrap_or_else(|e| e.into_inner());
        match scans.running.iter().rev().find(|s| s.vault_uuid == vault_uuid) {
            Some(s) => ScanProgress {
                running: true,
                checked: s.checked.load(std::sync::atomic::Ordering::Relaxed),
                started_at: Some(s.started_at),
                second_try: s.second_try.load(Ordering::Relaxed),
                last: None,
            },
            None => ScanProgress {
                last: scans.last.as_ref()
                    .filter(|k| k.vault_uuid == vault_uuid && k.generation == generation)
                    .map(|k| k.outcome.clone()),
                ..ScanProgress::default()
            },
        }
    }

    /// For tests: how many requests wait for a source scan another request started.
    pub fn scan_requests_waiting(&self) -> usize {
        self.scans.lock().unwrap_or_else(|e| e.into_inner()).running.iter().map(|s| s.waiting).sum()
    }

    /// Whether a vault is currently open.
    pub fn is_unlocked(&self) -> bool {
        self.store.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    /// Engine kill switch (shared by API routes + scheduler).
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// Set the kill switch, writing it through to the open vault's settings so a pause
    /// survives lock/reopen and process restarts (per-vault durable pause, N4). The in-memory
    /// flag is set FIRST — the scheduler must see the pause even if the persist fails (the
    /// failure is warned, and the failure direction is safe: an unpersisted resume comes back
    /// as paused on reopen). With no vault open only the in-memory flag is set — a pause with
    /// no vault has no target, and whichever vault opens next adopts its own persisted flag.
    /// Audit-logging the change (`engine.paused` / `engine.resumed`) stays with the callers.
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::SeqCst);
        if let Ok(store) = self.store_guard() {
            if let Err(e) = store.set_setting(setting_keys::ENGINE_PAUSED, if paused { "true" } else { "false" }) {
                tracing::warn!(error = %e, "failed to persist pause flag to the vault");
            }
        }
    }

    /// Adopt `store`'s persisted pause flag as the live in-memory flag (per-vault pause, N4).
    /// The flag follows the vault: a vault that was paused when locked comes back paused, and
    /// a vault that was never paused starts running — no bleed in either direction. Restoring
    /// a pause is audit-logged (`engine.pause_restored`); opening an unpaused vault is not a
    /// state change to any vault (the previously open vault's persisted flag is untouched).
    fn adopt_persisted_pause(&self, store: &Store) {
        let paused = match store.get_setting(setting_keys::ENGINE_PAUSED) {
            Ok(v) => v.as_deref() == Some("true"),
            Err(e) => {
                // Fail toward the kill switch: an unreadable flag on a vault that just opened
                // is near-impossible, but guessing "running" would be the dangerous guess.
                tracing::warn!(error = %e, "could not read persisted pause flag — treating vault as paused");
                true
            }
        };
        self.paused.store(paused, Ordering::SeqCst);
        if paused {
            let _ = store.conn().execute(
                "INSERT INTO events (kind, detail) VALUES ('engine.pause_restored', 'vault opened while paused — engine stays paused until resumed')",
                [],
            );
            tracing::info!("vault was paused when last locked — pause restored");
        }
    }

    /// Whether the background scheduler heartbeat is running (server started with
    /// `--tick-secs N` and the first beat has fired). Read by `/api/setup/status`.
    pub fn is_scheduler_live(&self) -> bool {
        self.scheduler_live.load(Ordering::SeqCst)
    }
    pub fn set_scheduler_live(&self) {
        self.scheduler_live.store(true, Ordering::SeqCst);
    }

    /// Record a completed scheduler beat (called by the loop wrapper after a beat that ran
    /// to completion, whether it succeeded or returned an error — but NOT after a caught
    /// panic, so a persistently panicking loop goes stale instead of claiming liveness).
    pub fn record_beat(&self) {
        if let Ok(mut g) = self.last_beat.lock() {
            *g = Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            );
        }
    }

    /// A beat's network phase could not reach the chain backend (recorded per beat, so the
    /// count is "how many beats ran blind", not "how many calls failed").
    pub fn note_backend_failure(&self, now: u64) {
        if let Ok(mut g) = self.backend_outage.lock() {
            *g = Some(match *g {
                Some((since, n)) => (since, n.saturating_add(1)),
                None => (now, 1),
            });
        }
    }

    /// A beat's network phases ran clean: the backend answers again.
    pub fn clear_backend_failure(&self) {
        if let Ok(mut g) = self.backend_outage.lock() {
            *g = None;
        }
    }

    /// The open vault session's scan memory. Take it under the store guard the source
    /// wallet's rows are read with, so both belong to one vault; a scan that outlives the
    /// session writes into the memory it took, which is gone with it.
    pub(crate) fn scan_memory(&self) -> Arc<chain::ScanMemory> {
        self.scan_memory.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn forget_scans(&self) {
        *self.scan_memory.lock().unwrap_or_else(|e| e.into_inner()) = Default::default();
    }

    /// `(since_unix, failed_beats)` while the chain backend has been unreachable across
    /// consecutive beats; `None` once a beat reached it.
    pub fn backend_outage(&self) -> Option<(u64, u32)> {
        self.backend_outage.lock().ok().and_then(|g| *g)
    }

    /// Set the heartbeat interval (the randomized gap's mean) when the scheduler spawns.
    pub fn set_scheduler_interval(&self, interval: std::time::Duration) {
        if let Ok(mut g) = self.scheduler_interval.lock() {
            *g = Some(interval);
        }
    }

    /// The configured heartbeat interval in seconds (`None` = the scheduler is off).
    pub fn scheduler_interval_secs(&self) -> Option<u64> {
        self.scheduler_interval.lock().ok().and_then(|g| *g).map(|d| d.as_secs())
    }

    /// The scheduler loop starts a beat, or its beat ended (however it ended).
    pub(crate) fn set_beat_running(&self, running: bool) {
        if let Ok(mut g) = self.beat_running_since.lock() {
            *g = running.then(unix_now);
        }
    }

    /// How long the beat that is running now has been running, in seconds. `None` between beats.
    pub fn scheduler_beat_running_secs(&self) -> Option<u64> {
        let since = *self.beat_running_since.lock().ok()?;
        Some(unix_now().saturating_sub(since?))
    }

    /// How stale the last heartbeat is, in seconds. `None` when no beat ever fired.
    pub fn scheduler_last_beat_age(&self) -> Option<u64> {
        let last = *self.last_beat.lock().ok()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Some(now.saturating_sub(last?))
    }

    /// Liveness by FRESHNESS: a beat within the LONGEST randomized gap plus one interval
    /// (2.5 intervals — the gap the loop may legitimately be sleeping, plus a whole beat's
    /// worth of Tor I/O). A loop that died (or was never started) reports false even though
    /// the first-beat flag may be set — this is the honest signal `/setup/status` surfaces.
    ///
    /// D176: a beat that is running now is the scheduler at work, however slowly the node
    /// answers it, up to [`crate::scheduler::BEAT_STUCK_SECS`]; past that it counts as stuck.
    pub fn scheduler_fresh(&self) -> bool {
        if !self.is_scheduler_live() {
            return false;
        }
        let interval = self.scheduler_interval.lock().ok().and_then(|g| *g);
        let Some(interval) = interval else { return true };
        if self.scheduler_beat_running_secs().is_some_and(|secs| secs <= crate::scheduler::BEAT_STUCK_SECS) {
            return true;
        }
        let margin = (crate::scheduler::max_beat_gap(interval) + interval).as_secs().max(2);
        match self.scheduler_last_beat_age() {
            None => false, // flag set but no beat timestamp yet — the first beat records it
            Some(age) => age <= margin,
        }
    }

    // --- broadcast pacing across callers (post-remediation M4) ---------------

    /// The hard floor, in seconds, between two broadcasts by ANY caller: the SHORTEST gap the
    /// randomized heartbeat can draw (half the configured interval, rounded up, at least
    /// 1 s) when the scheduler is armed — the heartbeat alone never sends two closer than
    /// that, so neither may a click or a re-send. With the scheduler off (`--tick-secs 0`)
    /// there is no beat to collide with and the operator paces by hand — 0 (only the
    /// in-flight gate applies, so two concurrent clicks still cannot both send).
    pub fn broadcast_pace_secs(&self) -> u64 {
        self.scheduler_interval
            .lock()
            .ok()
            .and_then(|g| *g)
            .map(|d| (crate::scheduler::min_beat_gap(d).as_secs_f64().ceil() as u64).max(1))
            .unwrap_or(0)
    }

    /// The process-wide "last handed a tx to the network" time (see the field).
    pub fn last_broadcast_at(&self) -> Option<u64> {
        self.last_broadcast_at.lock().ok().and_then(|g| *g)
    }

    /// Record that a broadcast path is handing a tx to the network at `at` (monotonic:
    /// never moves backwards).
    pub fn record_broadcast_attempt(&self, at: u64) {
        if let Ok(mut g) = self.last_broadcast_at.lock() {
            *g = Some(g.map_or(at, |prev| prev.max(at)));
        }
    }

    /// Test hook: override the last-broadcast time (e.g. to age it past the floor).
    pub fn set_last_broadcast_at(&self, at: Option<u64>) {
        if let Ok(mut g) = self.last_broadcast_at.lock() {
            *g = at;
        }
    }

    /// Claim the process-wide broadcast-pass slot. `false` = another pass (a beat, another
    /// click, a re-broadcast) is already between its check and its record — the caller
    /// must not lease or send anything. Callers release with
    /// [`Self::end_broadcast_pass`] (the scheduler wraps it in a drop guard).
    pub fn try_begin_broadcast_pass(&self) -> bool {
        self.broadcast_pass_active
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Release the broadcast-pass slot.
    pub fn end_broadcast_pass(&self) {
        self.broadcast_pass_active.store(false, Ordering::SeqCst);
    }

    /// Is a broadcast pass between its check and its record right now? Read by the pause
    /// route so its acknowledgement can say whether a send may already be past admission.
    pub fn broadcast_pass_in_flight(&self) -> bool {
        self.broadcast_pass_active.load(Ordering::SeqCst)
    }

    /// Open (or create) the vault at `path` with `passphrase` and hold it to ONE named
    /// network — everything up to, but not including, installing it as the active store.
    /// This is the `--db` boot path's check: there the operator named the network on the
    /// command line (`--network`), the boot flags were validated against it, and a vault
    /// stamped for another one is refused rather than followed. (The welcome-screen open
    /// names no network — the vault's stamp decides, see [`Self::install_store_if_current`].)
    /// `fresh` must be true ONLY when the vault file did not exist before this call (the
    /// create path); it decides whether a missing network stamp means "stamp the new vault"
    /// or "legacy vault from before stamps existed — leave it, warn" (stamping a legacy
    /// vault with whatever network the server happens to run would permanently bind it
    /// wrongly — the D9 note's auto-stamp bug).
    /// This is the CPU-heavy half (Argon2id KDF): callers run it inside `spawn_blocking`
    /// so the memory-hard derivation never pins an async worker (P2.2). Finish with
    /// [`Self::install_store`].
    pub fn open_and_check(path: &Path, passphrase: &str, server_net: &str, fresh: bool) -> Result<Store, store::Error> {
        Self::open_and_check_keyed(path, passphrase, server_net, fresh).map(|(store, _key)| store)
    }

    /// [`Self::open_and_check`], also returning the vault's key (D123).
    pub fn open_and_check_keyed(path: &Path, passphrase: &str, server_net: &str, fresh: bool) -> Result<(Store, store::VaultKey), store::Error> {
        // `fresh` is a CONTRACT, not a hint (F01): a create must be exactly one winner even
        // when two callers both saw the name absent — `Store::create` reserves the file
        // first and the loser gets `AlreadyExists` having touched nothing. An open never
        // creates: a 0-byte reservation left by a creation in flight is refused, not
        // adopted under whatever passphrase was typed.
        let (store, key) = if fresh { Store::create_keyed(path, passphrase)? } else { Store::open_existing_keyed(path, passphrase)? };
        // Vault-network binding: a fresh vault is stamped with the current network; an existing
        // vault must match it. A vault is cryptographically bound to one network (xpub≠tpub,
        // different derivation paths), so a mismatch is a hard refusal, not a warning.
        match store.get_setting(setting_keys::VAULT_NETWORK)? {
            None if fresh => {
                // Created just now: stamp it.
                store.set_setting(setting_keys::VAULT_NETWORK, server_net)?;
            }
            None => {
                // Pre-existing vault from before stamps existed: leave unstamped (works on
                // any network, like it always did); do NOT bind it to today's server network.
                tracing::warn!(
                    ?path,
                    "legacy vault has no network stamp — left unstamped (not retroactively bound)"
                );
            }
            Some(vault_net) if vault_net != server_net => {
                return Err(store::Error::NetworkMismatch {
                    vault: vault_net,
                    server: server_net.to_string(),
                });
            }
            Some(_) => {} // match — proceed
        }
        Ok((store, key))
    }

    /// Create a NEW vault at `path`, stamped for `network` (the welcome-screen create: the
    /// user picks the network in the form). Exactly one creator wins a name (F01). CPU-heavy
    /// (Argon2id): run it inside `spawn_blocking`, then [`Self::install_store_if_current`].
    pub fn create_stamped(path: &Path, passphrase: &str, network: Network) -> Result<Store, store::Error> {
        Self::open_and_check(path, passphrase, &format!("{network:?}"), true)
    }

    /// [`Self::create_stamped`], also returning the new vault's key (D123).
    pub fn create_stamped_keyed(path: &Path, passphrase: &str, network: Network) -> Result<(Store, store::VaultKey), store::Error> {
        Self::open_and_check_keyed(path, passphrase, &format!("{network:?}"), true)
    }

    /// Install an already-opened store as the active vault (the cheap half of
    /// [`Self::unlock`]). Swaps the connection in, adopts the vault's network, applies its
    /// persisted chain settings, records the path.
    pub fn install_store(&self, store: Store, path: &Path) {
        // Unconditional: the caller did not capture a generation (boot path, tests).
        if let Err(e) = self.install_store_checked(store, path, None, None, false) {
            tracing::warn!(?path, error = %e.message, "vault not installed");
        }
    }

    /// [`Self::install_store`] for an open/create that started earlier: installs ONLY if
    /// the lifecycle generation is still the one captured before the KDF ran (F05).
    /// Otherwise the store is dropped and the caller gets a 409 — a lock, another open or
    /// an erase happened meanwhile and must win.
    pub fn install_store_if_current(&self, store: Store, path: &Path, expected_generation: u64) -> ApiResult<()> {
        self.install_store_checked(store, path, Some(expected_generation), None, false)
    }

    /// [`Self::install_store_if_current`] keeping the vault's key in memory (D123), so it can
    /// be saved beside the vault while its plan sends. The welcome-screen open and create.
    pub fn install_store_if_current_keyed(&self, store: Store, path: &Path, expected_generation: u64, key: store::VaultKey) -> ApiResult<()> {
        self.install_store_checked(store, path, Some(expected_generation), Some(key), false)
    }

    /// D123: install a vault the boot path opened with its saved key — already
    /// screen-locked, under the same store-mutex hold as the install itself, so there is no
    /// moment in which the API serves it unlocked.
    pub(crate) fn install_store_resumed(&self, store: Store, path: &Path, key: store::VaultKey) -> ApiResult<()> {
        self.install_store_checked(store, path, None, Some(key), true)
    }

    fn install_store_checked(&self, store: Store, path: &Path, expected_generation: Option<u64>,
                             key: Option<store::VaultKey>, screen_locked: bool) -> ApiResult<()> {
        // The vault says which network it runs on. Resolved before anything is swapped: a
        // vault this process must not serve is refused with the previous state intact.
        let network = self.network_of(&store)?;
        {
            let mut guard = self.store.lock().map_err(|_| ApiError::internal("store lock"))?;
            // Checked under the store mutex: lock and install bump the generation under
            // this same mutex, so the comparison and the install are one step.
            if let Some(generation) = expected_generation {
                if self.generation() != generation {
                    drop(store);
                    return Err(ApiError::conflict(
                        "the app's state changed while this vault was opening (a lock or \
                         another open) — open it again",
                    ));
                }
            }
            // Whatever was collected for the audit trail before this point belongs to no
            // vault: this one's session starts clean (D93). Only once the open has won the
            // generation check (D116): an open refused here must not wipe what the vault
            // that DID open has collected (lock order store → trail, as in `trail::flush`).
            crate::trail::begin_session(self);
            // The network moves WITH the store, under the same store-mutex hold (lock order:
            // store → network): nothing that takes the store can find this vault under the
            // previous vault's network (F05 — a signet vault live in a Bitcoin process).
            let mut active = self.network.lock().map_err(|_| ApiError::internal("network lock"))?;
            // Adopt THIS vault's persisted pause flag while the store mutex is held, so
            // nothing that acquires the store can see the new vault under the previous
            // vault's in-memory flag (the N4 leak, in either direction).
            self.adopt_persisted_pause(&store);
            *guard = Some(store);
            self.forget_scans();
            // D122: a freshly installed vault is shown, never screen-locked — except the one
            // the boot path opened by itself with its saved key (D123): locked from the
            // first instant, in this same hold.
            self.screen_locked.store(screen_locked, Ordering::SeqCst);
            if let Ok(mut k) = self.vault_key.lock() {
                *k = key;
            }
            *active = network;
            drop(active);
            // `vault_path` is updated under the SAME store-mutex hold (lock order: store →
            // vault_path, everywhere): two interleaved opens could otherwise leave `store`
            // and `vault_path` naming different vaults, after which `/vault/erase`'s
            // "is this the open vault?" check wipes files under a live connection
            // (audit §7 note 10).
            if let Ok(mut p) = self.vault_path.lock() {
                *p = Some(path.display().to_string());
            }
            self.bump_generation();
        }
        // A returning user's persisted node/Tor choice overrides the CLI boot defaults.
        // (These re-acquire the store mutex themselves, so they stay outside the block.)
        self.load_chain_settings();
        self.log_vault_opened();
        self.recover_stuck_building();
        self.prune_confirmed_inputs();
        Ok(())
    }

    /// The first line of every session in the audit trail (D92): which build opened the
    /// vault and under which sending configuration — what a reader of an exported log needs
    /// before any send event makes sense. A `vault.opened` with no `vault.locked` or
    /// `app.stopped` ([`Self::log_stopped`]) before it means the previous session was cut off. Called on
    /// every install, and by [`crate::run`] for a vault the process booted with (`--db`).
    pub(crate) fn log_vault_opened(&self) {
        let cs = self.chain_settings();
        let scheduler = match self.scheduler_interval.lock().ok().and_then(|g| *g) {
            Some(d) => format!("on mean_gap_secs={} min_gap_secs={}", d.as_secs(), self.broadcast_pace_secs()),
            None => "off".to_string(),
        };
        let (tor, newnym) = match self.broadcast_backend() {
            Ok(b) => (
                if b.socks5().is_some() { "yes" } else { "no" },
                if b.control().is_some() { "configured" } else { "off" },
            ),
            Err(_) => ("unknown", "unknown"),
        };
        // Where balances are read from, and how — the other half of "who does this app
        // talk to" (D93).
        let reads = match self.chain_backend() {
            Ok(b) => format!("{} read_transport={}", chain::server_label(b.electrum_url()),
                if b.socks5().is_some() { "tor" } else { "direct" }),
            Err(_) => "unknown read_transport=unknown".to_string(),
        };
        let detail = format!(
            "app={} build={} network={} scheduler={scheduler} send_via={} send_over_tor={tor} newnym={newnym} \
             read_via={reads} failed_opens_before={} stops=logged",
            env!("CARGO_PKG_VERSION"),
            build_stamp().unwrap_or_else(|| "unknown".into()),
            format!("{:?}", self.network()).to_lowercase(),
            if !cs.broadcast_pool.is_empty() { format!("pool pool={}", cs.broadcast_pool.len()) }
            // Same rule as `node_private_broadcast()`, from the one snapshot this line uses.
            else if cs.node_private_broadcast && cs.electrum_local { "node private_broadcast=declared".to_string() }
            else { "node".to_string() },
            self.failed_opens.swap(0, Ordering::SeqCst),
        );
        if let Ok(store) = self.store_guard() {
            let _ = store.conn().execute(
                "INSERT INTO events (kind, detail) VALUES ('vault.opened', ?1)",
                [detail],
            );
        }
    }

    /// The process was asked to stop (D194): the open vault's last line says so, so a later
    /// reader can tell a stop from a crash. The vault is not locked: its saved key stays, and
    /// a plan that was sending goes on after the restart (D123).
    pub(crate) fn log_stopped(&self) {
        let Ok(store) = self.store_guard() else { return };
        crate::trail::flush_into(self, &store, unix_now(), true);
        let _ = store.conn().execute(
            "INSERT INTO events (kind, detail) VALUES ('app.stopped', ?1)",
            ["the app was asked to stop (by the system, StartOS, Docker or Ctrl-C)"],
        );
    }

    /// Crash recovery, run every time a store becomes live (audit §7 note 18): a crash right
    /// after `mark_confirmed` left the confirmed tx's input rows claimed forever, because
    /// the live-set prune only ran on a beat where a confirmation landed. Confirmed inputs
    /// are provably spent, so releasing them needs no network; the scheduler repeats this
    /// every beat, and doing it here too covers vaults that never see another beat.
    fn prune_confirmed_inputs(&self) {
        let Ok(store) = self.store_guard() else { return };
        if crate::scheduler::prune_confirmed_inputs(&store) > 0 {
            // A scan from before the vault was closed can still be reading (D155).
            if let Ok(vault_uuid) = store.vault_uuid() {
                self.coin_list.changed_outside_a_scan(&vault_uuid);
            }
        }
    }

    /// Crash recovery, run every time a store becomes live (vault open/create AND the `--db`
    /// boot path): a crash between `begin_build` and `record_psbt_built` leaves txs stuck in
    /// `building`, a state nothing drives once the process that owned it is gone. Re-queue
    /// them (idempotent CAS in the engine) and leave an audit trail.
    fn recover_stuck_building(&self) {
        let Ok(store) = self.store_guard() else { return };
        match engine::Engine::new(&store).recover_stuck_building() {
            Ok(ids) if !ids.is_empty() => {
                let _ = store.conn().execute(
                    "INSERT INTO events (kind, detail) VALUES ('engine.recovered_building', ?1)",
                    [format!("ids={ids:?}")],
                );
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "recover_stuck_building failed"),
        }
    }

    /// Open the vault at `path` with `passphrase` — or create it, stamped for the boot
    /// network, when no file exists — and swap it in on the vault's own network. If another
    /// vault is open it is closed first (the old `Store` drops its connection here).
    /// Passphrase is used only to derive the key inside `Store` and is dropped there.
    ///
    /// Blocking (Argon2id): async callers run the open/create inside `spawn_blocking` and
    /// finish with [`Self::install_store_if_current`] instead.
    pub fn unlock(&self, path: &Path, passphrase: &str) -> ApiResult<()> {
        let (store, key) = if path.exists() {
            Store::open_existing_keyed(path, passphrase)?
        } else {
            Self::create_stamped_keyed(path, passphrase, self.boot_network)?
        };
        self.install_store_checked(store, path, None, Some(key), false)
    }

    /// Close the current vault (drops the connection; the SQLCipher file stays encrypted on
    /// disk). After this, `with_store` routes return "no vault open" until another is opened.
    /// The app returns to its boot state: the network is the boot network again and the
    /// live chain settings are the boot defaults — the closed vault's network, electrum URL
    /// and clearnet ack must not carry over to whichever vault opens next.
    pub fn lock(&self) {
        self.close_vault("the vault was locked — nothing is sent, confirmed or signed until it is opened again");
    }

    /// [`Self::lock`] with the `vault.locked` line saying why the vault closed (D122: a
    /// pause-and-close from the vault list, a plan that settled or needs the user while the
    /// screen was locked). Every full close goes through here: the key leaves memory.
    pub fn close_vault(&self, why: &str) {
        self.close_vault_checked(why, false);
    }

    /// D122: [`Self::close_vault`] only while the screen is still locked — decided under the
    /// store mutex, the same hold [`Self::unlock_screen`] takes, so a reopen that lands
    /// between the beat's verdict and this close wins and the vault stays open. Returns
    /// whether it closed.
    pub fn close_vault_if_screen_locked(&self, why: &str) -> bool {
        self.close_vault_checked(why, true)
    }

    fn close_vault_checked(&self, why: &str, only_if_screen_locked: bool) -> bool {
        if let Ok(mut guard) = self.store.lock() {
            if only_if_screen_locked && !self.screen_locked.load(Ordering::SeqCst) {
                return false;
            }
            // The session's last line in the audit trail (D92), written while the vault is
            // still open — the counterpart of `vault.opened`.
            if let Some(store) = guard.as_ref() {
                // What the session collected goes in first, digest included (D93).
                crate::trail::flush_into(self, store, unix_now(), true);
                // D123: a closed vault never opens by itself — its saved key goes first,
                // whatever the reason for the close (and whether or not this run keeps
                // sending after restarts: a key left by an earlier run goes too).
                if let Some(path) = self.vault_path() {
                    if store::remove_resume_key(Path::new(&path)) {
                        let _ = store.conn().execute(
                            "INSERT INTO events (kind, detail) VALUES ('vault.resume_key_removed', ?1)",
                            ["the key saved on this box for sending after a restart was removed — the vault closed (old copies of it may remain elsewhere on the disk)"],
                        );
                    }
                }
                let _ = store.conn().execute(
                    "INSERT INTO events (kind, detail) VALUES ('vault.locked', ?1)",
                    [why],
                );
            }
            *guard = None;
            self.forget_scans();
            if let Ok(mut k) = self.vault_key.lock() {
                *k = None;
            }
            // D122: no store, no locked screen — same hold as the store itself.
            self.screen_locked.store(false, Ordering::SeqCst);
            if let Ok(mut m) = self.node_not_ready_holds.lock() {
                m.clear();
            }
            if let Ok(mut c) = self.send_server_catching_up.lock() {
                *c = None;
            }
            if let Ok(mut c) = self.address_check_unavailable.lock() {
                *c = None;
            }
            self.address_used_stops.store(0, Ordering::SeqCst);
            // Cleared under the same store-mutex hold as the store itself — the pair must
            // never name different vaults (see `install_store`, audit §7 note 10).
            if let Ok(mut p) = self.vault_path.lock() {
                *p = None;
            }
            // Same hold (lock order: store → network), same reason as the install.
            match self.network.lock() {
                Ok(mut n) => *n = self.boot_network,
                Err(_) => panic!("network mutex poisoned — aborting rather than guessing the network"),
            }
            // Anything slow that started in the closed vault must not finish into the next.
            self.bump_generation();
        }
        self.set_chain_settings(self.boot_chain.clone());
        true
    }

    /// D122: is the open vault's screen locked while its plan sends in the background?
    pub fn is_screen_locked(&self) -> bool {
        self.screen_locked.load(Ordering::SeqCst)
    }

    /// D122: lock the SCREEN, not the vault. The store stays installed and the scheduler
    /// keeps driving its plan — sends, confirmations, the reorg watch, completion, the audit
    /// trail; every vault route is refused (`lib.rs`'s gate) until `/vault/open` checks the
    /// password again. The network, the chain settings, the pause flag and the lifecycle
    /// generation are left alone on purpose: the send pass abandons its record when the
    /// generation moves (`scheduler.rs`, step 0d), and a screen lock must never look like
    /// "the vault changed" to a send that is in flight. Returns `false` when no vault is
    /// open (nothing to lock).
    pub fn lock_screen(&self) -> bool {
        let Ok(guard) = self.store.lock() else { return false };
        let Some(store) = guard.as_ref() else { return false };
        // A connection test's progress is the page's; the page is gone until the password.
        self.connection_test.clear();
        if !self.screen_locked.swap(true, Ordering::SeqCst) {
            let _ = store.conn().execute(
                "INSERT INTO events (kind, detail) VALUES ('vault.screen_locked', 'the screen was locked — the plan keeps sending, confirming and completing in the background; the vault opens again with its password')",
                [],
            );
        }
        true
    }

    /// D122: the password was checked again — the vault is shown. Returns whether a locked
    /// screen was unlocked: `false` when the screen was not locked or no vault is open (D137:
    /// a background vault that closed itself since the caller's check — decided under the
    /// store mutex, the same hold [`Self::close_vault_if_screen_locked`] takes).
    pub fn unlock_screen(&self) -> bool {
        let Ok(guard) = self.store.lock() else { return false };
        let Some(store) = guard.as_ref() else { return false };
        if !self.screen_locked.swap(false, Ordering::SeqCst) {
            return false;
        }
        let _ = store.conn().execute(
            "INSERT INTO events (kind, detail) VALUES ('vault.screen_unlocked', 'the vault was opened again with its password')",
            [],
        );
        true
    }

    /// D123: does this server keep sending after a restart (saved key beside the vault)?
    pub fn keep_sending_after_restart(&self) -> bool {
        self.keep_sending_after_restart.load(Ordering::SeqCst)
    }

    /// D123: turn keeping sending after a restart on or off (the binary's
    /// `--keep-sending-after-restart`; the StartOS package passes it).
    pub fn set_keep_sending_after_restart(&self, on: bool) {
        self.keep_sending_after_restart.store(on, Ordering::SeqCst);
    }

    /// The StartOS boot flags, or `None` when the process does not run as a StartOS service.
    pub fn startos(&self) -> Option<StartosBoot> {
        self.startos.lock().ok().and_then(|s| s.clone())
    }

    /// `--startos-mempool`: where the server reaches the StartOS Mempool, when it was named.
    pub fn startos_mempool(&self) -> Option<String> {
        self.startos().and_then(|s| s.mempool)
    }

    /// The source a price fetch contacts for the saved `source`: itself, except the StartOS
    /// Mempool, which is saved by name and becomes the `--startos-mempool` address here (an
    /// error when the app was started without one). Refused where that address cannot be the
    /// user's own computer ([`chain::price::PriceSource::check_place`]).
    pub fn price_fetch_source(&self, source: &chain::price::PriceSource) -> Result<chain::price::PriceSource, String> {
        let resolved = source.resolve(self.startos_mempool().as_deref())?;
        resolved.check_place(self.place())?;
        Ok(resolved)
    }

    /// Boot only (`--startos`, `--startos-mempool`, `--startos-mempool-link`).
    pub fn set_startos(&self, startos: Option<StartosBoot>) {
        if let Ok(mut s) = self.startos.lock() {
            *s = startos;
        }
    }

    /// Whether this is the Docker version (`--docker`).
    pub fn is_docker(&self) -> bool {
        self.docker.load(Ordering::SeqCst)
    }

    /// Where longship runs, for the rules on own-node addresses.
    pub fn place(&self) -> chain::Place {
        if self.is_docker() { chain::Place::DockerVersion } else { chain::Place::Elsewhere }
    }

    /// Boot only (`--docker`).
    pub fn set_docker(&self, on: bool) {
        self.docker.store(on, Ordering::SeqCst);
    }

    /// D123: make the saved key beside the open vault match what its plan needs. While the
    /// plan sends (the D122 rule: started, not paused, something the scheduler can still do
    /// alone) and this server keeps sending after a restart, the vault's key is saved as
    /// `<db>.resume`; otherwise no key is left there. Called after every beat and right after
    /// each step that can change the answer (open, lock, start, pause, resume), all under the
    /// store mutex — the same hold every close takes to remove the key — so a close can never
    /// be followed by a save for the vault it closed. Only one vault keeps a key: saving one
    /// removes any other left in the vault directory.
    pub(crate) fn sync_resume_key(&self) {
        let scheduler_on = self.scheduler_interval_secs().is_some();
        let keep = self.keep_sending_after_restart();
        let Ok(guard) = self.store.lock() else { return };
        let Some(store) = guard.as_ref() else { return };
        let Some(path) = self.vault_path() else { return };
        let path = std::path::PathBuf::from(path);
        let sending = scheduler_on
            && crate::scheduler::background_work(store, self.is_paused()) == crate::scheduler::BackgroundWork::Sending;
        if keep && sending {
            let Ok(key_guard) = self.vault_key.lock() else { return };
            let Some(key) = key_guard.as_ref() else { return };
            let on_disk = store::read_resume_key(&path).ok().flatten();
            if on_disk.as_deref() == Some(&**key) {
                return;
            }
            match store::write_resume_key(&path, key) {
                Ok(()) => {
                    if on_disk.is_none() {
                        let _ = store.conn().execute(
                            "INSERT INTO events (kind, detail) VALUES ('vault.resume_key_saved', ?1)",
                            ["the plan is sending: this vault's key is saved on this box so the plan keeps sending after a restart — it is removed when the plan settles, is paused, or the vault is closed or erased"],
                        );
                    }
                    tracing::info!("vault key saved beside the vault — the plan keeps sending after a restart");
                }
                Err(e) => tracing::warn!(error = %e, "could not save the vault key — a restart will stop the plan until the vault is opened"),
            }
            drop(key_guard);
            self.remove_other_resume_keys(&path);
        } else if store::remove_resume_key(&path) {
            let why = if !keep {
                "this server does not keep sending after a restart"
            } else if self.is_paused() {
                crate::scheduler::PLAN_PAUSED
            } else {
                "the plan has nothing left to send by itself"
            };
            let _ = store.conn().execute(
                "INSERT INTO events (kind, detail) VALUES ('vault.resume_key_removed', ?1)",
                [format!("the key saved on this box for sending after a restart was removed — {why} (old copies of it may remain elsewhere on the disk)")],
            );
            tracing::info!(why, "saved vault key removed");
        }
    }

    /// D123: one vault at a time keeps a saved key — remove any other in the vault dir.
    fn remove_other_resume_keys(&self, keep: &Path) {
        for name in self.list_vaults() {
            if let Ok(other) = self.resolve_vault(&name) {
                if other != keep && store::remove_resume_key(&other) {
                    tracing::info!(vault = %name, "removed another vault's saved key — one vault keeps sending at a time");
                }
            }
        }
    }

    /// D122: the open vault's name — the file stem of its path, as the vault list names it.
    pub fn open_vault_name(&self) -> Option<String> {
        let path = self.vault_path()?;
        std::path::Path::new(&path).file_stem().map(|s| s.to_string_lossy().into_owned())
    }

    /// D122: why the last vault sending in the background closed itself (until a restart).
    pub fn background_note(&self) -> Option<BackgroundNote> {
        self.background_note.lock().ok().and_then(|g| g.clone())
    }

    /// D122: remember (or clear) why a background vault closed itself.
    pub fn set_background_note(&self, note: Option<BackgroundNote>) {
        if let Ok(mut g) = self.background_note.lock() {
            *g = note;
        }
    }

    /// D122/D123: count one more "node not ready" refusal of this tx at `now`; returns how
    /// long (seconds) this spell of refusals has lasted since its first one.
    pub fn note_node_not_ready(&self, tx_id: i64, now: u64) -> u64 {
        match self.node_not_ready_holds.lock() {
            Ok(mut g) => {
                let entry = g.entry(tx_id).or_insert((0, now));
                entry.0 += 1;
                now.saturating_sub(entry.1)
            }
            Err(_) => u64::MAX,
        }
    }

    /// D122: how many "node not ready" refusals this tx has had in a row.
    pub fn node_not_ready_count(&self, tx_id: i64) -> u32 {
        self.node_not_ready_holds.lock().map(|g| g.get(&tx_id).map(|e| e.0).unwrap_or(0)).unwrap_or(0)
    }

    /// D122/D134: this tx got an answer other than "node not ready" — its spell ends.
    pub fn clear_node_not_ready(&self, tx_id: i64) {
        if let Ok(mut g) = self.node_not_ready_holds.lock() {
            g.remove(&tx_id);
        }
    }

    /// D122: the send server was found catching up at `now`. Returns `true` when this starts
    /// a new spell (the caller writes one line into the trail), `false` while it goes on.
    pub fn note_send_server_catching_up(&self, now: u64) -> bool {
        match self.send_server_catching_up.lock() {
            Ok(mut g) if g.is_none() => {
                *g = Some(now);
                true
            }
            _ => false,
        }
    }

    /// D122: the send server is at the live tip again. Returns when the spell began, if one
    /// was running (the caller writes the closing line).
    pub fn clear_send_server_catching_up(&self) -> Option<u64> {
        self.send_server_catching_up.lock().ok().and_then(|mut g| g.take())
    }

    /// D124: the address check before a send could not run at `now`. `true` when this starts
    /// a new spell (the caller writes one trail line).
    pub fn note_address_check_unavailable(&self, now: u64) -> bool {
        match self.address_check_unavailable.lock() {
            Ok(mut g) if g.is_none() => {
                *g = Some(now);
                true
            }
            _ => false,
        }
    }

    /// D124: the address check runs again. Returns when the spell began, if one was running.
    pub fn clear_address_check_unavailable(&self) -> Option<u64> {
        self.address_check_unavailable.lock().ok().and_then(|mut g| g.take())
    }

    /// Tests only: every send connection from now on goes to `net` instead of a server.
    #[cfg(test)]
    pub(crate) fn use_pretend_network(&self, net: crate::pretend_network::PretendNetwork) {
        *self.pretend_network.lock().unwrap() = Some(net);
    }

    /// Tests only: the pretend network installed with [`Self::use_pretend_network`].
    #[cfg(test)]
    pub(crate) fn pretend_network(&self) -> Option<crate::pretend_network::PretendNetwork> {
        self.pretend_network.lock().unwrap().clone()
    }

    /// D124: recount the open vault's stopped transactions (call with the store guard's
    /// store, after anything that can change them).
    pub(crate) fn refresh_address_used_stops(&self, store: &store::Store) {
        let n = engine::Engine::new(store).address_used_stops().map(|v| v.len()).unwrap_or(0);
        self.address_used_stops.store(n, Ordering::SeqCst);
    }

    /// D124: how many of the open vault's transactions are stopped (as last refreshed).
    pub fn address_used_stop_count(&self) -> usize {
        self.address_used_stops.load(Ordering::SeqCst)
    }

    /// The path of the currently-open vault, for the backup affordance.
    pub fn vault_path(&self) -> Option<String> {
        self.vault_path.lock().ok().and_then(|p| p.clone())
    }

    /// Generate a fresh per-run auth token (32 hex chars from OS rng).
    pub fn fresh_token() -> String {
        use rand::RngCore;
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// The network a name stands for: a vault's stamp (the `Debug` form of [`Network`]) or the
/// network field of a create request. `None` for anything else — never a default.
pub fn parse_network(name: &str) -> Option<Network> {
    match name.to_ascii_lowercase().as_str() {
        "bitcoin" | "mainnet" => Some(Network::Bitcoin),
        "testnet" => Some(Network::Testnet),
        "signet" => Some(Network::Signet),
        "regtest" => Some(Network::Regtest),
        _ => None,
    }
}

fn no_vault_error() -> ApiError {
    ApiError::conflict("no vault open — open or create a vault first")
}

/// Default vault directory: `vaults/` under the process launch (project) directory.
fn default_vault_dir() -> std::path::PathBuf {
    std::path::PathBuf::from("vaults")
}

/// RAII guard that holds the store mutex and derefs to `&Store`. Guaranteed non-`None` because
/// [`AppState::store_guard`] errors out when no vault is open.
pub struct StoreGuard<'a> {
    guard: std::sync::MutexGuard<'a, Option<Store>>,
}

impl std::ops::Deref for StoreGuard<'_> {
    type Target = Store;
    fn deref(&self) -> &Store {
        // Safe: store_guard() only yields this guard when the Option is Some.
        self.guard.as_ref().expect("StoreGuard: store is Some")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// D137: the reopen's unlock answers whether it opened anything. A background vault
    /// that closed itself after the reopen's check has no screen to unlock: the unlock says
    /// no (the route then answers 409), never "unlocked" with no vault open.
    #[test]
    fn unlocking_a_vault_that_closed_meanwhile_opens_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(store::Store::open(&dir.path().join("a.db"), "pw").unwrap(),
            Network::Regtest, "tok".into(), ChainSettings::default());
        assert!(state.lock_screen());
        assert!(state.close_vault_if_screen_locked("the vault closed itself"));
        assert!(!state.unlock_screen(), "nothing to unlock");
        assert!(!state.is_unlocked());
        // A vault that is still open with its screen locked unlocks.
        let other = AppState::new(store::Store::open(&dir.path().join("b.db"), "pw").unwrap(),
            Network::Regtest, "tok".into(), ChainSettings::default());
        assert!(other.lock_screen());
        assert!(other.unlock_screen());
        assert!(other.is_unlocked() && !other.is_screen_locked());
    }

    /// D176: a beat that waits for a slow node is the scheduler at work, not a scheduler that
    /// is off; one that runs past the limit is stuck. Between beats nothing changed.
    #[test]
    fn a_slow_beat_is_a_live_scheduler_and_a_stuck_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(store::Store::open(&dir.path().join("a.db"), "pw").unwrap(),
            Network::Regtest, "tok".into(), ChainSettings::default());
        state.set_scheduler_interval(std::time::Duration::from_secs(60));
        state.set_beat_running(true);
        assert!(!state.scheduler_fresh(), "a loop that was never started");
        state.set_beat_running(false);
        state.set_scheduler_live();
        *state.last_beat.lock().unwrap() = Some(unix_now() - 600);
        assert!(!state.scheduler_fresh(), "ten minutes with no beat and none running");
        *state.beat_running_since.lock().unwrap() = Some(unix_now() - 540);
        assert!(state.scheduler_fresh());
        assert!(state.scheduler_beat_running_secs().unwrap() >= 540);
        *state.beat_running_since.lock().unwrap() = Some(unix_now() - crate::scheduler::BEAT_STUCK_SECS - 60);
        assert!(!state.scheduler_fresh());
        state.set_beat_running(false);
        state.record_beat();
        assert!(state.scheduler_fresh() && state.scheduler_beat_running_secs().is_none());
    }

    /// D116: an open that loses the generation race is refused WITHOUT wiping the trail the
    /// vault that did open has collected (review 2026-10-30, PR #3).
    #[test]
    fn a_refused_open_keeps_the_open_vaults_trail() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(store::Store::open(&dir.path().join("a.db"), "pw").unwrap(),
            Network::Regtest, "tok".into(), ChainSettings::default());
        state.trail_beat(true);
        state.trail_beat(true);
        let b = dir.path().join("b.db");
        let stale = state.generation().wrapping_add(1);
        assert!(state.install_store_checked(store::Store::open(&b, "pw").unwrap(), &b, Some(stale), None, false).is_err());
        assert_eq!(state.trail.lock().unwrap().beats(), 2, "the open vault's counts survive a refused open");
    }

    /// D112: the order a send tries the pool in. The previous send's server is last; a
    /// server that was only asked (a mempool look) sits just ahead of it; a server that
    /// refused our fee rate sits behind both. Being asked never replaces "the previous
    /// send's server".
    #[test]
    fn send_order_keeps_the_previous_send_last_whatever_was_contacted_since() {
        let url = |c: char| format!("tcp://{c}.onion:50001");
        let dir = tempfile::tempdir().unwrap();
        let state = |pool: &str| {
            let boot = ChainSettings {
                electrum_url: Some("tcp://10.0.3.1:50001".into()),
                tor_enabled: Some(false),
                electrum_local: true,
                tor_socks5: Some("10.0.3.2:9050".into()),
                broadcast_pool: pool.chars().map(url).collect(),
                ..Default::default()
            };
            AppState::new(store::Store::open(&dir.path().join(format!("{pool}.db")), "pw").unwrap(), Network::Bitcoin, "tok".into(), boot)
        };
        let order = |s: &AppState| -> Vec<String> { s.broadcast_backends().unwrap().iter().map(|b| b.electrum_url().to_string()).collect() };

        let s = state("abcd");
        s.record_broadcast_server(&url('b'));
        s.record_pool_contact(&url('c')); // a look
        assert_eq!(s.last_broadcast_server(), Some(url('b')), "a look is not a send");
        for _ in 0..40 {
            let o = order(&s);
            assert_eq!(o.len(), 4);
            assert_eq!((&o[2], &o[3]), (&url('c'), &url('b')), "{o:?}");
        }
        s.record_refusing_server(&url('c'));
        for _ in 0..40 {
            let o = order(&s);
            assert_eq!((&o[2], &o[3]), (&url('b'), &url('c')), "a refusing server goes behind even the previous send's: {o:?}");
        }
        // The send's own connection is a contact too; it changes nothing.
        s.record_pool_contact(&url('b'));
        for _ in 0..40 {
            assert_eq!(order(&s)[3], url('b'));
        }

        // A pool of two: the send after a look goes to the look's server, never back to
        // the previous send's; a refusing server still yields to the other one.
        let two = state("ab");
        two.record_broadcast_server(&url('a'));
        two.record_pool_contact(&url('b'));
        for _ in 0..40 {
            assert_eq!(order(&two), vec![url('b'), url('a')]);
        }
        two.record_refusing_server(&url('b'));
        for _ in 0..40 {
            assert_eq!(order(&two), vec![url('a'), url('b')]);
        }
    }

    /// D100: the pool's memory survives a lock and a restart — in the vault, per vault.
    #[test]
    fn pool_memory_is_written_at_a_lock_and_read_back_on_open() {
        let boot = ChainSettings {
            electrum_url: Some("tcp://10.0.3.1:50001".into()),
            tor_enabled: Some(false),
            electrum_local: true,
            tor_socks5: Some("10.0.3.2:9050".into()),
            broadcast_pool: vec!["tcp://a.onion:50001".into(), "tcp://b.onion:50001".into(), "tcp://c.onion:50001".into()],
            ..Default::default()
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let s = AppState::new(store::Store::open(&path, "pw").unwrap(), Network::Bitcoin, "tok".into(), boot.clone());
        assert!(s.last_broadcast_server().is_none() && s.pool_health().is_empty(), "a fresh vault remembers nothing");
        s.record_broadcast_server("tcp://b.onion:50001");
        s.record_pool_health("tcp://a.onion:50001", false);
        s.record_pool_health("tcp://b.onion:50001", true);
        s.record_pool_health("tcp://gone.onion:50001", true);
        {
            let store = s.store_guard().unwrap();
            assert!(store.get_setting(setting_keys::POOL_LAST_SERVER).unwrap().is_none(), "a recorder writes nothing itself (it runs without the store)");
        }
        // The lock flushes; the next process reads the vault back.
        s.lock();
        let s = AppState::new(store::Store::open(&path, "pw").unwrap(), Network::Bitcoin, "tok".into(), boot.clone());
        assert_eq!(s.last_broadcast_server().as_deref(), Some("tcp://b.onion:50001"));
        let health = s.pool_health();
        assert_eq!(health.get("tcp://a.onion:50001").map(|h| h.0), Some(false));
        assert_eq!(health.get("tcp://b.onion:50001").map(|h| h.0), Some(true));
        assert!(!health.contains_key("tcp://gone.onion:50001"), "a server not in the pool is not remembered");
        // The remembered previous server goes last, the remembered failure behind the rest.
        for _ in 0..30 {
            let order: Vec<String> = s.broadcast_backends().unwrap().iter().map(|b| b.electrum_url().to_string()).collect();
            assert_eq!(order[0], "tcp://c.onion:50001", "{order:?}");
        }
        // Another vault over the same boot settings starts clean: memory is per vault.
        let other = AppState::new(store::Store::open(&dir.path().join("b.db"), "pw").unwrap(), Network::Bitcoin, "tok".into(), boot);
        assert!(other.last_broadcast_server().is_none() && other.pool_health().is_empty());
        // Nothing to write → nothing written (the flag, not a compare).
        {
            let store = other.store_guard().unwrap();
            other.persist_pool_memory(&store);
            assert!(store.get_setting(setting_keys::POOL_LAST_SERVER).unwrap().is_none());
        }
    }

    #[test]
    fn found_servers_merge_refresh_expire_and_skip_the_bundled() {
        let row = |url: &str, tip: Option<u64>| chain::DiscoveredServer {
            url: url.into(), from: "seed".into(), usable: true, version: Some("Fulcrum 2.0".into()), tip_height: tip,
            genesis_ok: Some(true), detail: String::new(), attempts: 1,
        };
        let d = chain::Discovery {
            network: "bitcoin".into(), discovered_at: 1000, seeds: 0, servers_asked: 0, crawl_asked: vec![], crawl_answered: vec![],
            onions_heard_of: 4, best_tip: 900_000,
            verified: vec![row("tcp://a.onion:1", Some(900_000)), row("tcp://b.onion:1", Some(899_999)), row("tcp://lag.onion:1", Some(899_000)), row("tcp://bundled.onion:1", Some(900_000))],
            not_verified: vec![], took_secs: 0,
        };
        let now = 10_000_000;
        let existing = vec![
            FoundServer { url: "tcp://a.onion:1".into(), version: None, tip_height: None, verified_at: now - 10 },
            FoundServer { url: "tcp://old.onion:1".into(), version: None, tip_height: None, verified_at: now - FOUND_SERVER_MEMORY_SECS - 1 },
            FoundServer { url: "tcp://kept.onion:1".into(), version: None, tip_height: None, verified_at: now - 86_400 },
        ];
        let (merged, new) = merge_found_servers(&existing, &d, &["tcp://bundled.onion:1".to_string()], now);
        let urls: Vec<&str> = merged.iter().map(|f| f.url.as_str()).collect();
        assert_eq!(urls, vec!["tcp://a.onion:1", "tcp://b.onion:1", "tcp://kept.onion:1"], "lagging, bundled and expired entries are out");
        assert_eq!(new, vec!["tcp://b.onion:1".to_string()], "only b is new: a was refreshed");
        let a = merged.iter().find(|f| f.url == "tcp://a.onion:1").unwrap();
        assert_eq!((a.verified_at, a.tip_height, a.version.as_deref()), (now, Some(900_000), Some("Fulcrum 2.0")));
        assert_eq!(merged.iter().find(|f| f.url == "tcp://kept.onion:1").unwrap().verified_at, now - 86_400, "not re-verified, not touched");
        // The cap keeps the newest.
        let many: Vec<FoundServer> = (0..(MAX_FOUND_SERVERS + 5))
            .map(|i| FoundServer { url: format!("tcp://s{i:03}.onion:1"), version: None, tip_height: None, verified_at: now - i as u64 })
            .collect();
        let empty = chain::Discovery { verified: vec![], onions_heard_of: 0, ..d.clone() };
        let (capped, new) = merge_found_servers(&many, &empty, &[], now);
        assert_eq!((capped.len(), new.len()), (MAX_FOUND_SERVERS, 0));
        assert!(capped.iter().all(|f| f.verified_at > now - MAX_FOUND_SERVERS as u64), "the oldest five went");
    }

    fn locked_state() -> AppState {
        AppState::locked(
            Network::Regtest,
            "tok".into(),
            ChainSettings {
                electrum_url: Some("tcp://127.0.0.1:60401".into()),
                tor_enabled: Some(false),
                ..Default::default()
            },
            std::path::PathBuf::from("vaults"),
        )
    }

    #[test]
    fn resolve_vault_accepts_plain_names() {
        let s = locked_state();
        assert!(s.resolve_vault("my-vault").is_ok());
        assert!(s.resolve_vault("Migration 1").is_ok());
        assert_eq!(s.resolve_vault("a").unwrap(), std::path::PathBuf::from("vaults/a.db"));
    }

    #[test]
    fn resolve_vault_rejects_traversal_and_dots() {
        let s = locked_state();
        assert!(s.resolve_vault("../etc/passwd").is_err());
        assert!(s.resolve_vault("..").is_err());
        assert!(s.resolve_vault(".").is_err());
        assert!(s.resolve_vault("/abs/path").is_err());
        assert!(s.resolve_vault("a/b").is_err());
        assert!(s.resolve_vault("a\\b").is_err());
        assert!(s.resolve_vault(".hidden").is_err());
        assert!(s.resolve_vault("").is_err());
    }

    /// Fix E: a hostile local process dropping a payload-named `.db` file into `vaults/`
    /// must not reach the welcome screen's HTML. The listing filter and the resolver share
    /// the same gate.
    #[test]
    fn list_vaults_skips_hostile_filenames() {
        let dir = tempfile::tempdir().unwrap();
        let s = AppState::locked(
            Network::Regtest,
            "tok".into(),
            ChainSettings::default(),
            dir.path().to_path_buf(),
        );
        std::fs::write(dir.path().join("good.db"), b"x").unwrap();
        std::fs::write(dir.path().join("x\"><img src=x onerror=alert(1)>.db"), b"x").unwrap();
        std::fs::write(dir.path().join("eval'(1).db"), b"x").unwrap();
        let listed = s.list_vaults();
        assert_eq!(listed, vec!["good".to_string()], "only safe names listed: {listed:?}");
    }

    /// A vault carries its network (D90): created for testnet, it runs on testnet in any
    /// process that opens it — whatever network that process was started with — and locking
    /// returns the process to its boot network. Nobody has to name the network to open it.
    #[test]
    fn a_vault_opens_on_its_own_network_and_lock_returns_to_boot() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("net.db");
        drop(AppState::create_stamped(&db, "pw", Network::Testnet).unwrap());

        let mainnet = AppState::locked(
            Network::Bitcoin,
            "tok".into(),
            ChainSettings::default(),
            dir.path().to_path_buf(),
        );
        assert_eq!(mainnet.network(), Network::Bitcoin, "locked: the boot network");
        let before = mainnet.generation();
        mainnet.unlock(&db, "pw").unwrap();
        assert_eq!(mainnet.network(), Network::Testnet, "the vault's stamp is the network in effect");
        assert_eq!(mainnet.boot_network(), Network::Bitcoin);
        assert!(mainnet.generation() > before, "a network change is a lifecycle change");
        // The stamp is never rewritten by an open.
        assert_eq!(
            mainnet.store_guard().unwrap().get_setting(setting_keys::VAULT_NETWORK).unwrap().as_deref(),
            Some("Testnet")
        );

        mainnet.lock();
        assert_eq!(mainnet.network(), Network::Bitcoin, "lock returns to the boot network");

        // A vault created through `unlock` (no file yet) is stamped for the boot network.
        mainnet.unlock(&dir.path().join("fresh.db"), "pw").unwrap();
        assert_eq!(mainnet.network(), Network::Bitcoin);
        assert_eq!(
            mainnet.store_guard().unwrap().get_setting(setting_keys::VAULT_NETWORK).unwrap().as_deref(),
            Some("Bitcoin")
        );
    }

    /// The `--db` boot path names its network on the command line, and there a vault
    /// stamped for another network is still refused, not followed.
    #[test]
    fn the_boot_path_check_refuses_a_vault_stamped_for_another_network() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("net.db");
        drop(AppState::open_and_check(&db, "pw", "Testnet", true).unwrap());
        assert!(AppState::open_and_check(&db, "pw", "Testnet", false).is_ok());
        match AppState::open_and_check(&db, "pw", "Bitcoin", false) {
            Err(store::Error::NetworkMismatch { vault, server }) => {
                assert_eq!(vault, "Testnet");
                assert_eq!(server, "Bitcoin");
            }
            Err(other) => panic!("expected NetworkMismatch, got {other:?}"),
            Ok(_) => panic!("a vault stamped for another network must not open on the boot path"),
        }
    }

    /// Regtest is the dev path: a regtest vault is served only by a process started with
    /// `--network regtest`. Anywhere else the open is refused and nothing changes.
    #[test]
    fn a_regtest_vault_is_served_only_by_a_regtest_boot() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("dev.db");
        drop(AppState::create_stamped(&db, "pw", Network::Regtest).unwrap());

        let mainnet = AppState::locked(
            Network::Bitcoin,
            "tok".into(),
            ChainSettings::default(),
            dir.path().to_path_buf(),
        );
        assert!(!mainnet.serves_network(Network::Regtest));
        assert_eq!(mainnet.creatable_networks(), vec![Network::Bitcoin, Network::Signet, Network::Testnet]);
        let err = mainnet.unlock(&db, "pw").unwrap_err();
        assert_eq!(err.status.as_u16(), 409, "{}", err.message);
        assert!(err.message.contains("--network regtest"), "{}", err.message);
        assert!(!mainnet.is_unlocked(), "the refused vault is not installed");
        assert_eq!(mainnet.network(), Network::Bitcoin);

        let dev = AppState::locked(
            Network::Regtest,
            "tok".into(),
            ChainSettings::default(),
            dir.path().to_path_buf(),
        );
        assert!(dev.creatable_networks().contains(&Network::Regtest));
        dev.unlock(&db, "pw").unwrap();
        assert_eq!(dev.network(), Network::Regtest);
        // A regtest boot also serves the other networks, and comes back to regtest on lock.
        dev.lock();
        let signet = dir.path().join("signet.db");
        drop(AppState::create_stamped(&signet, "pw", Network::Signet).unwrap());
        dev.unlock(&signet, "pw").unwrap();
        assert_eq!(dev.network(), Network::Signet);
        dev.lock();
        assert_eq!(dev.network(), Network::Regtest);
    }

    /// A vault from before stamps existed has none: it runs on the boot network, as it
    /// always did, and is NOT stamped by being opened (D9). A stamp this build does not
    /// know is refused rather than guessed at.
    #[test]
    fn an_unstamped_vault_runs_on_the_boot_network_and_an_unknown_stamp_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("legacy.db");
        drop(Store::open(&legacy, "pw").unwrap()); // store-level create: no stamp
        let s = AppState::locked(
            Network::Signet,
            "tok".into(),
            ChainSettings::default(),
            dir.path().to_path_buf(),
        );
        s.unlock(&legacy, "pw").unwrap();
        assert_eq!(s.network(), Network::Signet);
        assert_eq!(
            s.store_guard().unwrap().get_setting(setting_keys::VAULT_NETWORK).unwrap(),
            None,
            "an open never stamps a legacy vault"
        );
        s.lock();

        let odd = dir.path().join("odd.db");
        Store::open(&odd, "pw").unwrap().set_setting(setting_keys::VAULT_NETWORK, "Liquid").unwrap();
        let err = s.unlock(&odd, "pw").unwrap_err();
        assert_eq!(err.status.as_u16(), 409, "{}", err.message);
        assert!(err.message.contains("'Liquid'"), "{}", err.message);
        assert!(!s.is_unlocked());
        assert_eq!(s.network(), Network::Signet);
    }

    #[test]
    fn network_names_parse_strictly() {
        for (name, want) in [
            ("Bitcoin", Network::Bitcoin),
            ("bitcoin", Network::Bitcoin),
            ("mainnet", Network::Bitcoin),
            ("Testnet", Network::Testnet),
            ("Signet", Network::Signet),
            ("regtest", Network::Regtest),
        ] {
            assert_eq!(parse_network(name), Some(want), "{name}");
            // Every stamp the app writes parses back to the same network.
            assert_eq!(parse_network(&format!("{want:?}")), Some(want));
        }
        for bad in ["", "Testnet4", "liquid", " bitcoin"] {
            assert_eq!(parse_network(bad), None, "{bad:?}");
        }
    }

    /// §7 note 54: the transport is "unverified" until a probe proves it, and any settings
    /// change drops the proof again. Rotation state starts unknown and records transitions.
    #[test]
    fn tor_proof_and_rotation_records() {
        let s = locked_state();
        assert!(!s.tor_verified());
        assert!(s.tor_proof().is_none());
        s.record_tor_proof(chain::TorProof {
            state: chain::ProofState::Green,
            detail: "ok".into(),
            exit_ip: Some("198.51.100.7".into()),
            verified: true,
            socks_owned_by_control: None,
            control_note: None,
        });
        assert!(s.tor_verified());
        // Changing the node/transport invalidates the proof.
        s.set_chain_settings(s.chain_settings());
        assert!(!s.tor_verified(), "a settings change must drop the proof");

        assert!(s.last_rotation().is_none());
        let prev = s.record_rotation(RotationAttempt {
            at: 1, configured: true, rotated: false, failed: true, held: true, isolated: false, note: "x".into(),
        });
        assert!(prev.is_none());
        let prev = s.record_rotation(RotationAttempt {
            at: 2, configured: true, rotated: true, failed: false, held: false, isolated: false, note: "ok".into(),
        });
        assert!(prev.unwrap().failed, "the previous attempt is handed back for transition logging");
        assert!(s.last_rotation().unwrap().rotated);
    }

    /// D60: with a broadcast server configured, SENDS get a Tor backend to that server —
    /// whatever the read backend is (a mainnet local node stays local for reads) — with the
    /// pinned SOCKS proxy and the node's control config; without one the broadcast backend
    /// IS the read backend. Rotation is judged on the broadcast backend.
    #[test]
    fn broadcast_backend_is_tor_to_the_broadcast_server_and_reads_stay_put() {
        let mk = |broadcast: Option<&str>, control: Option<&str>| {
            AppState::locked(
                Network::Bitcoin,
                "tok".into(),
                ChainSettings {
                    electrum_url: Some("tcp://10.0.3.1:50001".into()),
                    tor_enabled: Some(false),
                    electrum_local: true,
                    tor_socks5: Some("10.0.3.2:9050".into()),
                    tor_control_addr: control.map(String::from),
                    tor_auth_kind: Some("none".into()),
                    broadcast_pool: broadcast.map(|b| vec![b.to_string()]).unwrap_or_default(),
                    ..Default::default()
                },
                std::path::PathBuf::from("vaults"),
            )
        };
        let split = mk(Some("ssl://public.onion:50002"), None);
        assert!(split.broadcast_split());
        let reads = split.chain_backend().unwrap();
        assert_eq!(reads.transport_label(), "local node", "reads stay on the local node");
        let sends = split.broadcast_backend().unwrap();
        assert!(sends.is_tor(), "{sends:?}");
        assert_eq!(sends.electrum_url(), "ssl://public.onion:50002");
        assert_eq!(sends.socks5(), Some("10.0.3.2:9050"), "the pinned SOCKS proxy");
        assert!(sends.control().is_none());
        assert!(!split.rotation_configured());
        assert!(sends.enforce_tor_for_mainnet(Network::Bitcoin).is_ok());

        // A control port configured for the node applies to the broadcast route too.
        let with_control = mk(Some("ssl://public.onion:50002"), Some("10.0.3.2:9051"));
        assert_eq!(with_control.broadcast_backend().unwrap().control().map(|c| c.control_addr.as_str()), Some("10.0.3.2:9051"));
        assert!(with_control.rotation_configured());

        // No broadcast server → sends go where reads go.
        let plain = mk(None, None);
        assert!(!plain.broadcast_split());
        assert_eq!(plain.broadcast_backend().unwrap(), plain.chain_backend().unwrap());
        // R7a belt: a persisted clearnet broadcast host is refused on mainnet, named — never
        // routed through an exit; the same setting is fine on signet.
        let clearnet = mk(Some("ssl://electrum.example.org:50002"), None);
        let err = clearnet.broadcast_backends().unwrap_err().message;
        assert!(err.contains("electrum.example.org") && err.contains(".onion"), "{err}");
        assert!(clearnet.broadcast_backend().is_err());
        let signet = AppState::locked(
            Network::Signet,
            "tok".into(),
            ChainSettings {
                electrum_url: Some("tcp://10.0.3.1:50001".into()),
                tor_enabled: Some(false),
                electrum_local: true,
                tor_socks5: Some("10.0.3.2:9050".into()),
                broadcast_pool: vec!["ssl://electrum.example.org:50002".into()],
                ..Default::default()
            },
            std::path::PathBuf::from("vaults"),
        );
        assert_eq!(signet.broadcast_backends().unwrap().len(), 1);
        // D62: a pool — the next send tries every server, a fresh order each time, the
        // previous server last.
        let pooled = AppState::locked(
            Network::Bitcoin,
            "tok".into(),
            ChainSettings {
                electrum_url: Some("tcp://10.0.3.1:50001".into()),
                tor_enabled: Some(false),
                electrum_local: true,
                tor_socks5: Some("10.0.3.2:9050".into()),
                broadcast_pool: vec!["ssl://a.onion:50002".into(), "ssl://b.onion:50002".into(), "ssl://c.onion:50002".into()],
                ..Default::default()
            },
            std::path::PathBuf::from("vaults"),
        );
        assert!(pooled.broadcast_split());
        pooled.record_broadcast_server("ssl://b.onion:50002");
        for _ in 0..20 {
            let order = pooled.broadcast_backends().unwrap();
            assert_eq!(order.len(), 3);
            assert!(order.iter().all(|b| b.is_tor() && b.socks5() == Some("10.0.3.2:9050")));
            assert_ne!(order[0].electrum_url(), "ssl://b.onion:50002", "the previous server is never first");
            assert_eq!(order[2].electrum_url(), "ssl://b.onion:50002");
        }
        assert_ne!(pooled.broadcast_backend().unwrap().electrum_url(), "ssl://b.onion:50002");
        // Health: a server that failed recently goes last; a server that answered is NOT
        // promoted over one never tried (rotation must hold), and the previous server still
        // sits behind the never-tried one.
        pooled.record_pool_health("ssl://a.onion:50002", false);
        pooled.record_pool_health("ssl://b.onion:50002", true);
        for _ in 0..20 {
            let order = pooled.broadcast_backends().unwrap();
            assert_eq!(order[0].electrum_url(), "ssl://c.onion:50002", "never tried, not the previous one → first");
            assert_eq!(order[1].electrum_url(), "ssl://b.onion:50002", "previous server → behind it");
            assert_eq!(order[2].electrum_url(), "ssl://a.onion:50002", "failed recently → last");
        }
    }

    /// Clearnet (tor off) needs the ack ONLY on mainnet: signet/testnet builds a Direct
    /// backend without one, while mainnet still refuses until the ack is set.
    #[test]
    fn clearnet_backend_needs_ack_only_on_mainnet() {
        let mk = |net: Network| {
            AppState::locked(
                net,
                "tok".into(),
                ChainSettings {
                    electrum_url: Some("tcp://192.168.1.5:50001".into()),
                    tor_enabled: Some(false),
                    clearnet_ack: false,
                    ..Default::default()
                },
                std::path::PathBuf::from("vaults"),
            )
        };
        let signet = mk(Network::Signet);
        let b = signet.chain_backend().expect("signet clearnet needs no ack");
        assert_eq!(b.transport_label(), "clearnet (override)");
        assert!(b.enforce_tor_for_mainnet(Network::Signet).is_ok());
        // …but that same unacknowledged backend is still refused on mainnet by the guard.
        assert!(b.enforce_tor_for_mainnet(Network::Bitcoin).is_err());

        let mainnet = mk(Network::Bitcoin);
        assert!(mainnet.chain_backend().is_err(), "mainnet clearnet without ack refused");

        let mut acked = mk(Network::Bitcoin).chain_settings();
        acked.clearnet_ack = true;
        let mainnet_acked = mk(Network::Bitcoin);
        mainnet_acked.set_chain_settings(acked);
        assert!(mainnet_acked.chain_backend().is_ok(), "mainnet clearnet WITH ack allowed");
    }

    /// D58 (StartOS same-box electrs): a local node — private-IP literal, Tor off — is a
    /// `Local` backend on mainnet with NO clearnet ack; the label is "local node", never
    /// "tor"; a public or named host under the same flag fails closed (never silently a
    /// clearnet Direct); and Tor, when enabled, wins over the flag.
    #[test]
    fn local_node_backend_is_direct_on_mainnet_and_never_widens_to_public_hosts() {
        let mk = |url: &str, tor: bool| {
            AppState::locked(
                Network::Bitcoin,
                "tok".into(),
                ChainSettings {
                    electrum_url: Some(url.into()),
                    tor_enabled: Some(tor),
                    clearnet_ack: false,
                    electrum_local: true,
                    ..Default::default()
                },
                std::path::PathBuf::from("vaults"),
            )
        };
        let local = mk("tcp://10.0.3.1:50001", false);
        let b = local.chain_backend().expect("local node needs no ack on mainnet");
        assert_eq!(b.transport_label(), "local node");
        assert!(b.socks5().is_none());
        assert!(b.enforce_tor_for_mainnet(Network::Bitcoin).is_ok());
        assert!(!local.rotation_configured());

        // Same flag, public host: fails closed (an error, not an unacknowledged Direct).
        let public = mk("ssl://203.0.113.5:50002", false);
        let err = public.chain_backend().unwrap_err();
        assert!(err.message.contains("public address"), "{}", err.message);
        let named = mk("ssl://node.example:50002", false);
        assert!(named.chain_backend().is_err());

        // Tor on + local flag: Tor wins.
        let tor = mk("tcp://10.0.3.1:50001", true);
        assert_eq!(tor.chain_backend().unwrap().transport_label(), "tor");
    }

    /// The persisted local flag travels with the persisted URL: a vault that saved a node URL
    /// without the flag is NOT local even under `--electrum-local`, while a vault with no node
    /// choice inherits the boot default.
    #[test]
    fn persisted_url_without_local_flag_is_not_local() {
        let boot = ChainSettings {
            electrum_url: Some("tcp://10.0.3.1:50001".into()),
            tor_enabled: Some(false),
            electrum_local: true,
            ..Default::default()
        };
        let dir = tempfile::tempdir().unwrap();
        // Vault A: no node choice persisted → inherits the boot local flag + URL.
        let a = store::Store::open(&dir.path().join("a.db"), "pw").unwrap();
        let s = AppState::new(a, Network::Bitcoin, "tok".into(), boot.clone());
        assert!(s.chain_settings().electrum_local);
        assert_eq!(s.chain_backend().unwrap().transport_label(), "local node");
        // Vault B: a persisted public onion (pre-D58 shape: URL + tor flag, no local key).
        let b = store::Store::open(&dir.path().join("b.db"), "pw").unwrap();
        b.set_setting(setting_keys::ELECTRUM_URL, "ssl://x.onion:50002").unwrap();
        b.set_setting(setting_keys::TOR_ENABLED, "false").unwrap();
        let s = AppState::new(b, Network::Bitcoin, "tok".into(), boot.clone());
        assert!(!s.chain_settings().electrum_local, "a persisted URL never inherits the boot flag");
        assert!(s.chain_backend().is_err(), "tor off, no ack, not local → refused on mainnet");
        // Vault C: explicitly persisted local node.
        let c = store::Store::open(&dir.path().join("c.db"), "pw").unwrap();
        c.set_setting(setting_keys::ELECTRUM_URL, "tcp://192.168.1.9:50001").unwrap();
        c.set_setting(setting_keys::TOR_ENABLED, "false").unwrap();
        c.set_setting(setting_keys::ELECTRUM_LOCAL, "true").unwrap();
        let s = AppState::new(c, Network::Bitcoin, "tok".into(), boot);
        assert_eq!(s.chain_backend().unwrap().electrum_url(), "tcp://192.168.1.9:50001");
        assert_eq!(s.chain_backend().unwrap().transport_label(), "local node");
    }

    /// On StartOS a vault that saved the box's node at a port it no longer has is offered the
    /// boot address; it keeps reading from the saved one until it is told otherwise. Every
    /// other saved server is left alone, with no offer.
    #[test]
    fn a_vault_on_another_port_of_the_box_is_offered_the_boot_address() {
        let dir = tempfile::tempdir().unwrap();
        let boot = ChainSettings {
            electrum_url: Some("tcp://10.0.3.1:50011".into()),
            tor_enabled: Some(false),
            electrum_local: true,
            ..Default::default()
        };
        // A vault with `saved` = (url, tor, local), or nothing saved, on the given boot.
        let open = |name: &str, saved: Option<(&str, bool, bool)>, boot: &ChainSettings, startos: bool| {
            let store = store::Store::open(&dir.path().join(name), "pw").unwrap();
            if let Some((url, tor, local)) = saved {
                store.set_setting(setting_keys::ELECTRUM_URL, url).unwrap();
                store.set_setting(setting_keys::TOR_ENABLED, &tor.to_string()).unwrap();
                store.set_setting(setting_keys::ELECTRUM_LOCAL, &local.to_string()).unwrap();
            }
            let s = AppState::new(store, Network::Bitcoin, "tok".into(), boot.clone());
            s.set_startos(startos.then(StartosBoot::default));
            s
        };

        let moved = open("moved.db", Some(("tcp://10.0.3.1:50001", false, true)), &boot, true);
        assert_eq!(
            moved.offered_node(),
            Some(OfferedNode { electrum_url: "tcp://10.0.3.1:50011".into(), electrum_local: true })
        );
        assert_eq!(moved.chain_backend().unwrap().electrum_url(), "tcp://10.0.3.1:50001", "the vault wins");

        for (name, saved) in [
            ("nothing-saved.db", None),
            ("same.db", Some(("tcp://10.0.3.1:50011", false, true))),
            ("same-port-tls.db", Some(("ssl://10.0.3.1:50011", false, true))),
            ("same-by-name.db", Some(("tcp://startos.internal:50011", false, true))),
            ("other-host.db", Some(("tcp://192.168.1.9:50001", false, true))),
            ("longer-host.db", Some(("tcp://10.0.3.10:50001", false, true))),
            ("onion.db", Some(("tcp://abc.onion:50001", true, false))),
            ("box-over-tor.db", Some(("tcp://10.0.3.1:50001", true, true))),
            ("not-local.db", Some(("tcp://10.0.3.1:50001", false, false))),
        ] {
            assert_eq!(open(name, saved, &boot, true).offered_node(), None, "{name}");
        }

        // A newer StartOS names its bridge. The name and 10.0.3.1 are the same box, so a vault
        // saved under either is offered the boot address when the port moved, and only then.
        let by_name = ChainSettings { electrum_url: Some("tcp://startos.internal:50011".into()), ..boot.clone() };
        for (name, saved, boot, offered) in [
            ("ip-then-name.db", "tcp://10.0.3.1:50001", &by_name, Some("tcp://startos.internal:50011")),
            ("name-then-name.db", "tcp://startos.internal:50001", &by_name, Some("tcp://startos.internal:50011")),
            ("name-then-ip.db", "tcp://startos.internal:50001", &boot, Some("tcp://10.0.3.1:50011")),
            ("same-ip-then-name.db", "tcp://10.0.3.1:50011", &by_name, None),
            ("same-name.db", "tcp://startos.internal:50011", &by_name, None),
            ("lan-then-name.db", "tcp://192.168.1.9:50001", &by_name, None),
        ] {
            let s = open(name, Some((saved, false, true)), boot, true);
            assert_eq!(s.offered_node().map(|o| o.electrum_url).as_deref(), offered, "{name}");
            assert_eq!(s.chain_backend().unwrap().electrum_url(), saved, "{name}: the vault wins");
        }

        let old = Some(("tcp://10.0.3.1:50001", false, true));
        assert_eq!(open("off-startos.db", old, &boot, false).offered_node(), None, "not on StartOS");
        let not_local = ChainSettings { electrum_local: false, ..boot.clone() };
        assert_eq!(open("boot-not-local.db", old, &not_local, true).offered_node(), None, "the boot node is not the box's own");
    }

    /// The boot address is a server of the boot network: a vault of another network is never
    /// offered it, and a locked app offers nothing.
    #[test]
    fn the_boot_address_is_offered_on_its_own_network_only() {
        let dir = tempfile::tempdir().unwrap();
        let boot = ChainSettings {
            electrum_url: Some("tcp://10.0.3.1:50011".into()),
            tor_enabled: Some(false),
            electrum_local: true,
            ..Default::default()
        };
        let s = AppState::locked(Network::Bitcoin, "tok".into(), boot, dir.path().to_path_buf());
        s.set_startos(Some(StartosBoot::default()));
        for (name, network, offered) in [
            ("main.db", Network::Bitcoin, Some("tcp://10.0.3.1:50011")),
            ("signet.db", Network::Signet, None),
        ] {
            let path = dir.path().join(name);
            let store = AppState::create_stamped(&path, "pw", network).unwrap();
            store.set_setting(setting_keys::ELECTRUM_URL, "tcp://10.0.3.1:60601").unwrap();
            store.set_setting(setting_keys::TOR_ENABLED, "false").unwrap();
            store.set_setting(setting_keys::ELECTRUM_LOCAL, "true").unwrap();
            drop(store);
            s.unlock(&path, "pw").unwrap();
            assert_eq!(s.offered_node().map(|o| o.electrum_url).as_deref(), offered, "{name}");
            s.lock();
            assert_eq!(s.offered_node(), None, "{name}, locked");
        }
    }

    /// Locking a vault must reset the live chain settings to the BOOT defaults: vault A's custom node URL and clearnet ack must never
    /// bleed into vault B's session (`load_chain_settings` merges `.or(boot)`, and "boot"
    /// used to be the stale live values).
    #[test]
    fn lock_resets_chain_settings_to_boot_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let boot_url = "tcp://boot-default:60401";
        let s = AppState::locked(
            Network::Testnet,
            "tok".into(),
            ChainSettings {
                electrum_url: Some(boot_url.into()),
                tor_enabled: Some(true),
                clearnet_ack: false,
                ..Default::default()
            },
            dir.path().to_path_buf(),
        );

        // Vault A: user sets a custom clearnet node + ack (persisted AND live, like the route).
        s.unlock(&dir.path().join("a.db"), "pw").unwrap();
        {
            let store = s.store_guard().unwrap();
            store.set_setting(setting_keys::ELECTRUM_URL, "tcp://vault-a-node:50001").unwrap();
            store.set_setting(setting_keys::TOR_ENABLED, "false").unwrap();
            store.set_setting(setting_keys::CLEARNET_ACK, "true").unwrap();
        }
        s.load_chain_settings();
        assert_eq!(s.electrum_url().as_deref(), Some("tcp://vault-a-node:50001"));
        assert!(s.chain_settings().clearnet_ack, "vault A's ack is live");

        // Lock: live settings return to the boot defaults, not vault A's.
        s.lock();
        assert_eq!(s.electrum_url().as_deref(), Some(boot_url), "URL reset to boot default");
        assert!(!s.chain_settings().clearnet_ack, "ack does not survive the lock");
        assert_eq!(s.chain_settings().tor_enabled, Some(true));

        // Vault B (no persisted settings): starts from the boot defaults, not vault A's.
        s.unlock(&dir.path().join("b.db"), "pw").unwrap();
        assert_eq!(s.electrum_url().as_deref(), Some(boot_url), "vault B sees boot defaults");
        assert!(!s.chain_settings().clearnet_ack, "vault B never inherits vault A's ack");

        // A vault for ANOTHER network: its node setting is live while it is open, and the
        // lock takes the URL and the network back to boot together.
        s.lock();
        let c = dir.path().join("c.db");
        drop(AppState::create_stamped(&c, "pw", Network::Signet).unwrap());
        s.unlock(&c, "pw").unwrap();
        assert_eq!(s.network(), Network::Signet);
        {
            let store = s.store_guard().unwrap();
            store.set_setting(setting_keys::ELECTRUM_URL, "tcp://vault-c-node:50001").unwrap();
        }
        s.load_chain_settings();
        assert_eq!(s.electrum_url().as_deref(), Some("tcp://vault-c-node:50001"));
        s.lock();
        assert_eq!(s.electrum_url().as_deref(), Some(boot_url), "lock resets to boot default");
        assert_eq!(s.network(), Network::Testnet, "and to the boot network");
    }

    /// N4: pause is PER VAULT and durable. Pausing vault A, opening another vault, and
    /// reopening A must find A still paused (the old process-global flag let `/vault/create`
    /// silently disarm it — the next heartbeat then broadcast exactly the txs the pause had
    /// halted). Restoring a pause on reopen leaves an `engine.pause_restored` audit event;
    /// an explicit resume durably disarms.
    #[test]
    fn pause_is_per_vault_durable_and_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let s = AppState::locked(
            Network::Regtest,
            "tok".into(),
            ChainSettings::default(),
            dir.path().to_path_buf(),
        );
        let restored_events = |s: &AppState| -> i64 {
            let store = s.store_guard().unwrap();
            store
                .conn()
                .query_row(
                    "SELECT count(*) FROM events WHERE kind = 'engine.pause_restored'",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        };

        // Vault A: pause, then lock (the operator halting broadcasts, then stepping away).
        s.unlock(&dir.path().join("a.db"), "pw").unwrap();
        assert!(!s.is_paused(), "fresh vault starts running");
        s.set_paused(true);
        assert!(s.is_paused());
        s.lock();

        // Vault B, created fresh (the "start over cleanly" step of the N4 scenario): B is
        // NOT paused — A's pause is A's, not the process's — and A's flag is untouched.
        s.unlock(&dir.path().join("b.db"), "pw").unwrap();
        assert!(!s.is_paused(), "a new vault must not inherit another vault's pause");
        assert_eq!(restored_events(&s), 0, "no restore event on an unpaused vault");
        s.lock();

        // Reopen A: the pause is restored, with an audit event saying so.
        s.unlock(&dir.path().join("a.db"), "pw").unwrap();
        assert!(s.is_paused(), "reopening a paused vault must restore the pause");
        assert_eq!(restored_events(&s), 1, "pause restore is audit-logged");

        // Explicit resume durably disarms: reopening A afterwards stays running.
        s.set_paused(false);
        s.lock();
        s.unlock(&dir.path().join("a.db"), "pw").unwrap();
        assert!(!s.is_paused(), "an explicit resume must survive lock/reopen");
        assert_eq!(restored_events(&s), 1, "no new restore event after a real resume");
    }

    /// D92: every session is bracketed in the audit trail — `vault.opened` (build + the
    /// sending setup in force) when a vault is installed, `vault.locked` written into the
    /// vault before it closes. A session that ended without a lock shows as two opens in a
    /// row.
    #[test]
    fn vault_open_and_lock_are_in_the_audit_trail() {
        let dir = tempfile::tempdir().unwrap();
        let s = AppState::locked(Network::Signet, "tok".into(), ChainSettings::default(), dir.path().to_path_buf());
        let kinds = |s: &AppState| -> Vec<String> {
            let g = s.store_guard().unwrap();
            let mut stmt = g.conn().prepare("SELECT kind FROM events WHERE kind LIKE 'vault.%' ORDER BY id").unwrap();
            let v: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
            v
        };
        s.unlock(&dir.path().join("a.db"), "pw").unwrap();
        assert_eq!(kinds(&s), vec!["vault.opened"]);
        let detail: String = s.store_guard().unwrap().conn()
            .query_row("SELECT detail FROM events WHERE kind='vault.opened'", [], |r| r.get(0)).unwrap();
        assert!(detail.starts_with(&format!("app={} build=", env!("CARGO_PKG_VERSION"))), "{detail}");
        assert!(detail.contains("network=signet") && detail.contains("scheduler=off") && detail.contains("send_via=node"), "{detail}");
        s.lock();
        s.unlock(&dir.path().join("a.db"), "pw").unwrap();
        assert_eq!(kinds(&s), vec!["vault.opened", "vault.locked", "vault.opened"]);
    }

    /// Audit §7 note 16: the `--db` boot path must record the opened vault's filesystem path.
    /// It used to leave `vault_path` as `None`, so `/vault/erase`'s "is this the open vault?"
    /// check could never match and the wipe proceeded under a live connection.
    #[test]
    fn boot_path_records_vault_path() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("boot.db");
        let s = AppState::new(
            Store::open(&db, "pw").unwrap(),
            Network::Regtest,
            "tok".into(),
            ChainSettings::default(),
        );
        let recorded = s.vault_path().expect("boot path records the vault path");
        assert!(
            std::path::Path::new(&recorded).file_name() == db.file_name(),
            "recorded path names the booted vault: {recorded}"
        );
    }
}
