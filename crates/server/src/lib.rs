//! `server` — the local Axum API + browser UI for the seed-migration tool.
//!
//! Binds to `127.0.0.1` only. Every API route (except `/health` and the UI assets) requires a
//! per-run auth token in the `X-Longship-Token` header (spec §5). The UI is a single-page app
//! served inline; it reads the token from the URL fragment the CLI prints at startup.

mod address_check;
mod auth;
mod broadcast_port;
mod connection_test;
pub mod detect;
mod diagnostics;
mod error;
mod key_visible_result;
mod pace_card;
mod password;
mod prepare;
#[cfg(test)]
mod pretend_network;
mod resume;
mod routes;
#[cfg(test)]
mod scan_ticket_tests;
mod send_attempt;
pub mod scheduler;
mod source_coins;
mod state;
pub mod trail;
mod ui;
mod vault;
/// Re-exported for the CLI `secure-erase` guard (D51): is a migration in flight in this vault?
pub use resume::resume_after_restart;
pub use vault::migration_in_flight;

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, post};
use axum::Router;

pub use state::{AppState, ChainSettings, FoundServer, StartosBoot, DEFAULT_ELECTRUM_URL};
/// The local-node locality rule (D58), re-exported so the binary can refuse `--electrum-local`
/// for a public or named host at parse time without a direct `chain` dependency.
pub use chain::{
    check_broadcast_electrum_url, check_broadcast_electrum_url_for, check_local_electrum_url,
    default_pool as default_broadcast_pool, parse_pool as parse_broadcast_pool, Place,
};
/// The Trezor explorer scan with its device boundary injectable (tests stub the device).
pub use routes::{
    check_startos_mempool_link, cosigner_key_with, import_wallet_trezor_with, trezor_passphrase_get_with,
    trezor_passphrase_set_with, verify_multisig_address_with, xpub_scan_trezor_with,
    AccountDiscovery, CapturedDescriptor, CosignerKeyReq, CosignerKeyResp, CosignerReq,
    CosignerSummary, DeviceAccount, DevicePassphraseReq, DevicePassphraseResp,
    DevicePassphraseSetting, DeviceXpubSource, ImportMultisigReq, ImportResp, ImportXpubReq,
    MultisigSummary, VerifyAddressReq, VerifyAddressResp, XpubScanTrezorReq, XpubScanTrezorResp,
    ACCOUNT_CAP,
};
pub use error::ApiError;

/// The largest body the two routes that take a signed result accept; every other route keeps
/// axum's 2 MB. A signed PSBT holds the whole transaction that paid each of its coins: the
/// largest single send (1,467 single-sig or 950 multisig 2-of-3 coins) of coins that came in
/// exchange payouts paying 100 addresses is about 6.5 MB. This leaves room for five of those.
const SIGNED_RESULT_LIMIT: usize = 32 * 1024 * 1024;

/// Build the application router.
pub fn build_router(state: Arc<AppState>) -> Router {
    // Authenticated API routes.
    let api = Router::new()
        .route("/wallets/{role}/import", post(routes::import_wallet))
        .route("/wallets/{role}/import-trezor", post(routes::import_wallet_trezor))
        // D59: the same import with the device driven from the browser (/hw/ module).
        .route("/wallets/{role}/import-device", post(routes::import_wallet_device))
        .route("/wallets/{role}/discover", post(routes::discover_accounts))
        // Decision #16: a P2WSH multisig destination — imported by descriptor or cosigner
        // form, its cosigner key fetched from a Trezor, its addresses shown on the device
        // and listed offline for comparison with the coordinator.
        .route("/wallets/new/import-multisig", post(routes::import_multisig))
        // Decision #20 (D118): a P2WSH multisig SOURCE, signed in the coordinator.
        .route("/wallets/old/import-multisig", post(routes::import_multisig_source))
        .route("/wallets/cosigner-key", post(routes::cosigner_key))
        .route("/wallets/new/verify-address", post(routes::verify_multisig_address))
        .route("/wallets/new/addresses", get(routes::destination_addresses))
        .route("/wallets", get(routes::list_wallets))
        .route("/wallets/old/utxos", get(routes::list_old_utxos))
        .route("/wallets/old/sync", post(routes::sync_old_wallet))
        .route("/wallets/old/sync/progress", get(routes::sync_old_wallet_progress))
        .route("/plan/generate", post(routes::generate_plan))
        .route("/plan", get(routes::get_plan))
        .route("/plan/detail", get(routes::plan_detail))
        // D104: the Timeline page — the plan, each transaction's lifecycle, the sends.
        .route("/plan/journey", get(routes::plan_journey))
        // D66: BIP-329 labels for the destination wallet (one opaque tag per old coin).
        .route("/plan/labels", get(routes::plan_labels))
        // D98: the Review step records that it was read; approval is on the device.
        .route("/plan/review", post(routes::review_plan))
        .route("/plan/reset", post(routes::reset_plan))
        .route("/plan/regenerate", post(routes::regenerate_plan))
        .route("/plan/complete", post(routes::complete_plan))
        .route("/plan/reschedule", post(routes::reschedule_plan))
        // D126: change the pace of a started plan (preview writes nothing).
        .route("/plan/pace", get(routes::pace_preview).post(routes::pace_change))
        // D55: the dial preview (pure planner dry run, no side effects) and explicit Start.
        .route("/plan/preview", post(routes::plan_preview))
        .route("/plan/start", post(routes::plan_start))
        .route("/txs", get(routes::list_txs))
        .route("/txs/{id}/build", post(routes::build_tx))
        .route("/txs/{id}/psbt", get(routes::get_psbt))
        .route("/txs/{id}/sign-trezor", post(routes::sign_tx_trezor))
        .route("/txs/{id}/submit-signed", post(routes::submit_signed).layer(DefaultBodyLimit::max(SIGNED_RESULT_LIMIT)))
        .route("/txs/{id}/confirm", post(routes::confirm_tx))
        .route("/txs/{id}/retry", post(routes::retry_tx))
        .route("/txs/{id}/send-anyway", post(routes::send_anyway))
        .route("/txs/{id}/dont-send", post(routes::dont_send))
        // D121: POST runs one batch (a second caller joins it); GET is its progress, no I/O.
        .route("/txs/build-all", get(routes::build_all_status).post(routes::build_all))
        .route("/txs/awaiting", get(routes::list_awaiting))
        .route("/txs/submit-batch", post(routes::submit_batch).layer(DefaultBodyLimit::max(SIGNED_RESULT_LIMIT)))
        .route("/engine/tick", post(routes::engine_tick))
        .route("/engine/status", get(routes::engine_status))
        .route("/setup/status", get(routes::setup_status))
        .route("/events", get(routes::list_events))
        // D92: the per-send route report and the full-log download.
        .route("/events/sends", get(routes::list_sends))
        .route("/events/export", get(routes::export_events))
        .route("/events/export/diagnostic", get(routes::export_diagnostics))
        // D93: what went wrong on the page itself (a device error, a script error).
        .route("/events/client", post(routes::client_event))
        .route("/engine/pause", post(routes::engine_pause))
        .route("/engine/resume", post(routes::engine_resume))
        // Chain node + Tor status (custom node, live Tor proof on demand).
        .route("/chain/status", get(routes::chain_status))
        // The page's connection test as it runs (no I/O; the page polls it).
        .route("/chain/status/progress", get(routes::chain_status_progress))
        .route("/chain/detect", post(routes::chain_detect))
        .route("/chain/fee", get(routes::chain_fee))
        .route("/chain/node", post(routes::set_chain_node))
        .route("/chain/pool-defaults", get(routes::chain_pool_defaults))
        .route("/chain/pool-discover", get(routes::pool_discover_status).post(routes::pool_discover_start))
        .route("/settings/explorer", get(routes::get_explorer_setting).post(routes::set_explorer_setting))
        .route("/settings/onboarding", get(routes::get_onboarding_setting).post(routes::set_onboarding_setting))
        .route("/settings/landfall", get(routes::get_landfall_setting).post(routes::set_landfall_setting))
        // D110: dollar values (off by default; a typed price, or a public price over Tor).
        .route("/settings/price", get(routes::get_price_setting).post(routes::set_price_setting))
        .route("/price", get(routes::get_price))
        // Tools (read-only utilities; nothing persisted). Xpub explorer: derive + balance-scan.
        .route("/tools/xpub-scan", post(routes::xpub_scan))
        .route("/tools/xpub-scan/trezor", post(routes::xpub_scan_trezor))
        .route("/tools/xpub-scan/device", post(routes::xpub_scan_device))
        .route(
            "/tools/trezor/passphrase-protection",
            get(routes::trezor_passphrase_get).post(routes::trezor_passphrase_set),
        )
        // Vault lifecycle: reachable while NO vault is open (welcome-screen path), unlike the
        // routes above which return "no vault open" via with_store/store_guard when locked.
        .route("/vault/status", get(vault::status))
        .route("/vault/list", get(vault::list))
        .route("/vault/open", post(vault::open))
        .route("/vault/create", post(vault::create))
        .route("/vault/lock", post(vault::lock))
        .route("/vault/erase", post(vault::erase))
        // D181: the open vault as one encrypted file. Bound to its session, unlike the rest here.
        .route("/vault/backup", get(vault::backup))
        // D122: pause the vault sending in the background and close it (no password).
        .route("/vault/pause-close", post(vault::pause_close))
        // D93: the request log. Added BEFORE the token gate, so it sits inside it — only a
        // request that carried the token can leave a row in the vault.
        .route_layer(middleware::from_fn_with_state(state.clone(), audit_api))
        // D122: the locked screen. Between the token check (outside) and the request log
        // (inside): a refused request from a stale tab never reaches the vault's trail.
        .route_layer(middleware::from_fn_with_state(state.clone(), screen_gate))
        // Ticket 06 (D156): a request acts only on the vault session it names. After the token
        // check (a bad token is still a 401) and before the locked screen and the request
        // log: a request of another vault's page leaves no row in the vault that is open.
        .route_layer(middleware::from_fn_with_state(state.clone(), vault_session_gate))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_token,
        ))
        // Outermost layer so EVERY /api response (auth rejections included) carries it:
        // API bodies hold xpubs, PSBTs, and plan linkage — none of it may land in a
        // browser or proxy cache.
        .layer(middleware::from_fn(no_store));

    Router::new()
        .route("/health", get(routes::health))
        .route("/", get(ui::index))
        // D59: the browser hardware-wallet module, same origin (CSP stays 'self'). No token:
        // it is static code, like the SPA itself.
        .route("/hw/bhwi_wasm.js", get(ui::hw_js))
        .route("/hw/bhwi_wasm_bg.wasm", get(ui::hw_wasm))
        // Bundled typefaces served from this origin with no-store (CSP font-src 'self').
        .route("/fonts/space-grotesk-500.woff2", get(ui::font_space_grotesk_500))
        .route("/fonts/dm-sans.woff2", get(ui::font_dm_sans))
        .route("/fonts/ibm-plex-mono-400.woff2", get(ui::font_ibm_plex_mono_400))
        // Brand favicon served from this origin with no-store (CSP img-src 'self').
        .route("/brand/favicon.svg", get(ui::brand_favicon_svg))
        .route("/favicon.svg", get(ui::brand_favicon_svg))
        .nest("/api", api)
        .with_state(state)
}

/// Middleware: record what the API answered to every request that changes something, and
/// to any request the server failed (D93, [`trail::note_api`]).
async fn audit_api(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let (method, path) = (req.method().clone(), req.uri().path().to_string());
    let started = std::time::Instant::now();
    let res = next.run(req).await;
    trail::note_api(&state, &method, &path, &res, started.elapsed());
    res
}

/// The API routes a locked screen still answers (D122): the vault list and its lifecycle —
/// `/vault/open` checks the password of the vault sending in the background, `/vault/create`
/// and `/vault/erase` refuse with a reason — the new pause-and-close, and `/chain/status`,
/// which the StartOS health check reads every minute (node status only). Everything else —
/// the plan, its transactions, wallets, exports, the device — waits for the password.
fn open_while_screen_locked(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    let path = path.strip_prefix("/api").unwrap_or(path);
    matches!(
        (method, path),
        (&Method::GET, "/vault/status")
            | (&Method::GET, "/vault/list")
            | (&Method::POST, "/vault/open")
            | (&Method::POST, "/vault/create")
            | (&Method::POST, "/vault/lock")
            | (&Method::POST, "/vault/erase")
            | (&Method::POST, "/vault/pause-close")
            | (&Method::GET, "/chain/status")
    )
}

/// What a vault route answers behind the locked screen.
pub(crate) const SCREEN_LOCKED: &str =
    "the vault is locked — its plan keeps sending in the background; open it with its password to see it";

/// Middleware (D122): while the open vault's screen is locked — its plan sending in the
/// background — every vault route answers 423 until the password is given again. The
/// scheduler is not behind this gate (it never goes through the router), so sending,
/// confirming and completing carry on.
async fn screen_gate(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if state.is_screen_locked() && !open_while_screen_locked(req.method(), req.uri().path()) {
        return (
            axum::http::StatusCode::LOCKED,
            axum::Json(serde_json::json!({
                "error": SCREEN_LOCKED,
                "screen_locked": true,
            })),
        )
            .into_response();
    }
    next.run(req).await
}

/// The header a request names its vault session with: the `generation` that
/// `GET /api/vault/status` (and the answer of an open or a create) gives.
pub const VAULT_HEADER: &str = "x-longship-vault";

/// The API routes that belong to no open vault, each with its reason. EVERY other route
/// under `/api` is refused unless the request names the vault session that is open now
/// ([`vault_session_gate`]): a route added to the table is bound without a line here.
fn belongs_to_no_vault(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    let path = path.strip_prefix("/api").unwrap_or(path);
    matches!(
        (method, path),
        // How a page learns which vault session is open; the box's Migration health check
        // reads it with the token alone.
        (&Method::GET, "/vault/status")
            // The vault list: asked by a page that has no vault open.
            | (&Method::GET, "/vault/list")
            // Opening and creating start a session; both refuse while a vault is open.
            | (&Method::POST, "/vault/open")
            | (&Method::POST, "/vault/create")
            // Erase names its vault and repeats the name: it cannot land in another.
            | (&Method::POST, "/vault/erase")
            // Pressed in the vault list, by a page that has no vault open.
            | (&Method::POST, "/vault/pause-close")
            // The box's node health check reads it every minute with the token alone.
            | (&Method::GET, "/chain/status")
    )
}

/// Middleware (ticket 06, D156): the server holds one open vault and the token is the same
/// for every page, so a page names the vault session it opened (the lifecycle generation,
/// [`VAULT_HEADER`]) with every request, and a request that names another session, or
/// none, is refused before it reaches a handler. Without it a page left showing vault A,
/// after another tab locked A and opened B, started B's plan with A's Start button.
///
/// The generation moves on every open, create and full close, and not on a screen lock
/// (D122), so a page whose vault was locked and opened again from another tab while it
/// sends in the background is still that vault's page.
///
/// It is checked as the request arrives, not under the store lock the handler takes
/// later. A request that arrives under its own vault and then waits (a scan, a device, a
/// key derivation) is covered by the per-route checks, which stay
/// ([`AppState::check_generation`]). The scheduler and the server's own tasks send no
/// request and are not behind this gate.
async fn vault_session_gate(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if belongs_to_no_vault(req.method(), req.uri().path()) {
        return next.run(req).await;
    }
    let named = req.headers().get(VAULT_HEADER).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    let error = match named {
        Some(generation) if generation == state.generation() => return next.run(req).await,
        Some(_) => "this page was opened under a vault that is no longer the open one — nothing was done; open your vault again from the vault list",
        None => "this request does not say which open vault it is for (the X-Longship-Vault header, the generation /api/vault/status gives) — nothing was done",
    };
    (
        axum::http::StatusCode::PRECONDITION_FAILED,
        axum::Json(serde_json::json!({ "error": error, "vault_changed": true })),
    )
        .into_response()
}

/// Middleware: stamp `Cache-Control: no-store` on every /api response.
async fn no_store(
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let mut res = next.run(req).await;
    res.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    res
}

/// What a user of the Docker version types, in the folder of the compose file, to get the
/// page's private link.
pub const DOCKER_LINK_COMMAND: &str = "docker compose exec longship longship link";

/// What a user of the Docker version types there to put a backup back, with the backup's own
/// name for `BACKUP.zip`. `docker/compose.yaml` and the guide name the same command.
pub const DOCKER_RESTORE_COMMAND: &str = "docker compose run --rm --no-deps -v \"./BACKUP.zip:/backup.zip:ro\" longship restore /backup.zip";

// What the vault list and Help both say in the Docker version. One line each: the browser tests
// read them from here (`scripts/fixtures/page.cjs`).
pub(crate) const DOCKER_RESTORE_TEXT: &str = "To put a backup back, copy the file into the folder of <code>compose.yaml</code> and run this there, with the file’s own name in place of <code>BACKUP.zip</code>. On Linux, first let longship read it: <code>chmod a+r BACKUP.zip</code>.";
pub(crate) const DOCKER_NEW_LINK_TEXT: &str = "Every restart of longship makes a new link, and the old one stops working. To print the current one, run this in the folder of <code>compose.yaml</code>:";
pub(crate) const DOCKER_CONTINUE_OFF_TEXT: &str = "Automatic continue is off: after a restart of longship or of this computer, nothing is sent until you open the vault again with its password. Sends that came due meanwhile move forward together, with the gaps between them kept. To let a plan go on by itself, see the line for it, and its risk, in <code>compose.yaml</code>.";
pub(crate) const DOCKER_CONTINUE_ON_TEXT: &str = "Automatic continue is on: after a restart of longship or of this computer, a vault whose plan was sending opens again by itself, locked, and the plan goes on. The cost: while a plan sends, the vault’s key is saved beside the vault, so whoever takes this computer or its disk can open that vault, read it, and send the signed transactions that still wait, all at once. They cannot move your coins anywhere else. The key is removed when the plan finishes, when it is paused, or when the vault is closed or erased, and a downloaded backup never holds it.";

/// How long a stop waits for its line in the vault's log. Docker kills after 10 s.
const STOP_LINE_WAIT: Duration = Duration::from_secs(5);

/// Resolves when the process is asked to stop: SIGTERM (StartOS, Docker, the system) or
/// Ctrl-C. A signal that cannot be listened for keeps its default, which ends the process.
/// It listens from the call on, not from the first wait: a stop asked for in between is not lost.
fn asked_to_stop() -> impl std::future::Future<Output = ()> {
    #[cfg(unix)]
    let signals = {
        use tokio::signal::unix::{signal, SignalKind};
        signal(SignalKind::terminate()).and_then(|term| Ok((term, signal(SignalKind::interrupt())?)))
    };
    async move {
        #[cfg(unix)]
        match signals {
            Ok((mut term, mut int)) => tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} },
            Err(_) => std::future::pending().await,
        }
        #[cfg(not(unix))]
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Run the server on `bind:port`. Returns when the process is asked to stop: the caller then
/// ends it at once. A beat in the middle of its work is cut as by a kill, and the durable
/// leases resolve it on the next start (crates/engine).
///
/// The token URL is printed ONLY when stdout is a terminal. Redirected stdout (a launcher's
/// log file, a process manager's journal) persists with the capturer's permissions and
/// outlives the run the token was minted for — the audit's N9/§7.43 leak. Headless runs get
/// the token from `--token-file` (created 0600) instead; `run.sh` uses exactly that.
///
/// `bind` is `127.0.0.1` in every interactive setup. A non-loopback bind exists ONLY for
/// running behind a trusted TLS/Tor reverse proxy (e.g. StartOS, which terminates HTTPS/Tor
/// in front of the container) — the warning below is printed because raw LAN HTTP would
/// expose the token and every API call in cleartext. The Docker version (`--docker`) binds
/// every address of its container on purpose, and its compose file publishes the page on
/// this computer's `127.0.0.1` only: it gets no warning. Docker keeps its output, terminal or
/// not, so there the token is never printed, and [`DOCKER_LINK_COMMAND`] stands in its place.
///
/// If `tick` is `Some(interval)`, also spawn the scheduler heartbeat — the background loop that
/// broadcasts due signed txs, confirms landed ones, and prunes spent UTXOs. `interval` is the
/// MEAN beat gap: every gap is a fresh draw in `[0.5·B, 1.5·B]` (R5, `scheduler::beat_gap`),
/// so send instants never sit on a grid. The CLI arms it by default (`--tick-secs 60`, D44);
/// `None` (`--tick-secs 0`) disarms it, in which case the tool never broadcasts on its own.
pub async fn run(
    state: Arc<AppState>,
    bind: std::net::IpAddr,
    port: u16,
    tick: Option<Duration>,
) -> std::io::Result<()> {
    // Both before a session starts in the vault's log (D194): a port that is taken must not
    // leave one behind, and a stop during the start must end it with its line.
    let addr = SocketAddr::from((bind, port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let stop = asked_to_stop();
    if let Some(interval) = tick {
        scheduler::spawn(state.clone(), interval);
        println!(
            "  scheduler: ON (a beat every {:.0}–{:.0}s, randomized around {}s)",
            scheduler::min_beat_gap(interval).as_secs_f64(),
            scheduler::max_beat_gap(interval).as_secs_f64(),
            interval.as_secs()
        );
    } else {
        println!("  scheduler: OFF (--tick-secs 0; pass --tick-secs N to arm the broadcast scheduler)");
    }
    // The `--db` boot path already has a vault open: its session starts here, once the
    // scheduler setup it reports is known (D92). A vault opened from the welcome screen
    // logs the same line when it is installed.
    if state.is_unlocked() {
        state.log_vault_opened();
    }
    // D123: the vault whose plan was sending when the process last stopped opens by itself,
    // screen-locked, BEFORE a request is answered — none ever sees it unlocked.
    resume::resume_after_restart(&state).await;
    let app = build_router(state.clone());
    if !bind.is_loopback() && !state.is_docker() {
        eprintln!(
            "\n  ⚠ WARNING: binding {bind} (not localhost). Do this ONLY behind a TLS/Tor \
             reverse proxy (e.g. StartOS) — raw LAN HTTP exposes the auth token and every \
             API call in cleartext.\n"
        );
    }
    let host = if bind.is_loopback() { "127.0.0.1".to_string() } else { bind.to_string() };
    tracing::info!(%addr, "longship server listening");
    // The fragment token is the ONLY gate on this API — print it only where a human is
    // watching. A non-terminal stdout is being captured to a file that outlives the run
    // and bypasses the 0600 discipline of --token-file (audit N9 / §7 note 43).
    if state.is_docker() {
        println!("\n  longship is running. For the link that opens it, run this in the folder of compose.yaml:\n");
        println!("    {DOCKER_LINK_COMMAND}\n");
    } else if std::io::stdout().is_terminal() {
        let url = format!("http://{host}:{port}/#token={}", state.auth_token);
        println!("\n  longship is running. Open this URL in your browser:\n\n    {url}\n");
        println!("  (The URL carries your per-run auth token in the fragment. Keep it private.)\n");
    } else {
        println!("\n  longship is running on http://{host}:{port}/");
        println!(
            "  (stdout is not a terminal, so the auth token is NOT printed here — pass \
             --token-file PATH to get it, or run from a terminal.)\n"
        );
    }
    tokio::select! {
        served = axum::serve(listener, app) => served,
        () = stop => {
            // In its own thread and with a limit: a beat can hold the store, and whoever asked
            // kills the process when it takes long. The line is then missing, nothing else.
            let (done, written) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || {
                state.log_stopped();
                let _ = done.send(());
            });
            let _ = tokio::time::timeout(STOP_LINE_WAIT, written).await;
            tracing::info!("longship was asked to stop");
            Ok(())
        }
    }
}
