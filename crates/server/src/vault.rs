//! Vault lifecycle routes: list / open / create / lock / status. These are reachable while NO
//! vault is open (unlike most API routes) so the welcome screen can unlock or create one. They
//! still require the per-run auth token.
//!
//! Vaults live in the app-managed `vaults/` directory (created on boot). The app lists and
//! reads ONLY inside that directory — never the user's own folders. The user references a
//! vault by NAME; the server resolves it to `vaults/<name>.db`.
//!
//! The network belongs to the vault (D90). Opening one needs its name and password and
//! nothing else: the app runs on the network stamped inside it. Creating one names the
//! network in the request. There is no separate network switch — the lifecycle is
//! locked → open/create → lock, and a second vault is opened only after the first is locked.

use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use serde::Deserialize;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct OpenReq {
    /// Vault name (no path, no extension) — resolved to `vaults/<name>.db`.
    pub name: String,
    /// Zeroized on drop: the passphrase must not linger in heap copies after open.
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: zeroize::Zeroizing<String>,
}

#[derive(Deserialize)]
pub struct CreateReq {
    /// New vault name (no path, no extension).
    pub name: String,
    #[serde(deserialize_with = "zeroizing_string")]
    pub password: zeroize::Zeroizing<String>,
    /// The network this vault is for: "bitcoin" | "signet" | "testnet" (and "regtest" on a
    /// regtest boot). Stamped into the vault and never changed. Absent = the boot network.
    #[serde(default)]
    pub network: Option<String>,
}

/// Deserialize a JSON string straight into a Zeroizing<String> (no intermediate plain
/// copy owned by us; serde's transient buffer is unavoidable).
fn zeroizing_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<zeroize::Zeroizing<String>, D::Error> {
    let s: String = serde::Deserialize::deserialize(d)?;
    Ok(zeroize::Zeroizing::new(s))
}

/// GET /vault/status — whether a vault is open, its path, the network in effect (the open
/// vault's, or the boot network while locked), and what the welcome screen needs to offer:
/// the boot network and the networks a new vault may be created for.
pub async fn status(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let vault_network = if state.is_unlocked() {
        state
            .store_guard()
            .ok()
            .and_then(|s| s.get_setting(crate::state::setting_keys::VAULT_NETWORK).ok().flatten())
    } else {
        None
    };
    // D122: a vault whose screen is locked is still open in the server (its plan sends in the
    // background) but is NOT unlocked to the page — the page shows the vault list.
    let screen_locked = state.is_screen_locked();
    Json(serde_json::json!({
        "unlocked": state.is_unlocked() && !screen_locked,
        "screen_locked": screen_locked,
        "background": background_json(&state),
        // D122: what the StartOS Migration health check shows — vault-free, no event.
        "migration": migration_state(&state),
        // D123: whether a plan that is sending keeps sending after a restart (the vault's key
        // is then saved on this machine while it sends) — the Lock dialog says so.
        "keep_sending_after_restart": state.keep_sending_after_restart(),
        "vault_path": if screen_locked { None } else { state.vault_path() },
        // The lifecycle generation the page may hand back with a browser-device import, so
        // a result gathered in one vault is refused by another (F03).
        "generation": state.generation(),
        "network": format!("{:?}", state.network()),
        "vault_network": vault_network,
        "boot_network": format!("{:?}", state.boot_network()),
        "create_networks": state.creatable_networks().iter().map(|n| format!("{n:?}")).collect::<Vec<_>>(),
        "vault_dir": state.vault_dir().display().to_string(),
    }))
}

/// GET /vault/list — the vaults in the app-managed vault directory, each with what its
/// plaintext list hint says: the network it is for and when it was last opened.
///
/// `network` is `null` when the hint is missing (a vault not opened since the hint existed,
/// or restored from a two-file backup) and when the vault has no stamp (`unstamped: true`).
/// The hint is untrusted input — any local process can write the vault directory — so only
/// a network name this build knows is passed on, in its canonical spelling.
pub async fn list(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let vaults: Vec<serde_json::Value> = state
        .list_vaults()
        .into_iter()
        .map(|name| {
            let hint = state.resolve_vault(&name).ok().and_then(|path| store::read_hint(&path));
            let network = hint
                .as_ref()
                .and_then(|h| h.network.as_deref())
                .and_then(crate::state::parse_network)
                .map(|n| format!("{n:?}"));
            // D122: the vault sending in the background, and one that closed itself because
            // its plan needs you (in memory until a restart). No progress, no times: the
            // schedule is the privacy mechanism and this list is readable with the token.
            let sending = state.is_screen_locked() && state.open_vault_name().as_deref() == Some(name.as_str());
            // D124: a transaction of the sending vault stopped (a new address already used)
            // needs you while the rest keeps sending.
            let needs_you = state.background_note()
                .filter(|n| n.vault == name && n.reason == "needs_you")
                .map(|n| n.detail)
                .or_else(|| (sending && state.address_used_stop_count() > 0).then(|| format!(
                    "{} transaction(s) stopped: a new address already used — open the vault to choose",
                    state.address_used_stop_count())));
            serde_json::json!({
                "name": name,
                "network": network,
                "unstamped": hint.as_ref().is_some_and(|h| h.network.is_none()),
                "last_opened_at": hint.and_then(|h| h.last_opened_at),
                "sending_in_background": sending,
                "needs_you": needs_you,
            })
        })
        .collect();
    Json(serde_json::json!({ "vaults": vaults }))
}

/// Refresh the vault's list hint: the stamp read from the vault itself (`None` = it has
/// none) and the time. Best-effort — the hint is a label for the list, so a write that
/// fails is logged and the open stands.
fn refresh_hint(path: &std::path::Path, network: Option<String>) {
    let last_opened_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    if let Err(e) = store::write_hint(path, &store::VaultHint { network, last_opened_at }) {
        tracing::warn!(?path, error = %e, "could not write the vault list hint");
    }
}

/// The lifecycle is locked → open/create → lock: a vault is opened only into a locked app.
/// Replacing an open vault in one step would stop its scheduled work without the Lock
/// confirmation, and would move the network under requests already in progress.
fn refuse_while_open(state: &AppState) -> ApiResult<()> {
    if state.is_screen_locked() {
        // D122 decision 5: one vault at a time, also while it sends in the background.
        return Err(ApiError::conflict(format!(
            "vault '{}' is sending in the background — pause and close it first (or wait for its plan to finish), then open or create another",
            state.open_vault_name().unwrap_or_default())));
    }
    if state.is_unlocked() {
        return Err(ApiError::conflict(
            "a vault is already open — lock it first, then open or create another",
        ));
    }
    Ok(())
}

/// POST /vault/open — open an existing vault by name. Wrong password / corrupt → 401.
///
/// The request names no network: the vault's stamp decides, and the app runs on it from
/// the moment the vault is installed (a vault with no stamp runs on the boot network).
///
/// The Argon2id KDF inside `Store::open_existing` is memory-hard and takes real CPU time —
/// run in `spawn_blocking` so it can't pin async workers (P2.2; a hostile or impatient
/// caller spamming /vault/open used to tie up the runtime).
pub async fn open(State(state): State<Arc<AppState>>, Json(req): Json<OpenReq>) -> ApiResult<Json<serde_json::Value>> {
    // D122: the vault sending in the background opens again with its password — checked
    // beside the live store, which is then shown (no second store, no re-install).
    if state.is_screen_locked() && state.open_vault_name().as_deref() == Some(req.name.as_str()) {
        return reopen_background(state, req).await;
    }
    refuse_while_open(&state)?;
    let path = state.resolve_vault(&req.name)?;
    if !path.exists() {
        return Err(ApiError::not_found(format!("no vault named '{}'", req.name)));
    }
    // Captured BEFORE the KDF: the install below happens only if it has not moved on (F05 —
    // an open that outlived a Lock or another open used to install anyway).
    let generation = state.generation();
    let pw = req.password;
    let kdf_path = path.clone();
    let open_result = tokio::task::spawn_blocking(move || {
        store::Store::open_existing_keyed(&kdf_path, &pw) // existing vault only — never creates
    })
    .await
    .map_err(|e| ApiError::internal(format!("open task: {e}")))?;
    let (store, key) = open_result.map_err(|e| match e {
        // Open failure is deliberately ambiguous (wrong passphrase vs corrupt — no oracle).
        store::Error::Open(_) => {
            // A refused open cannot be written into the vault it failed to open: it is
            // counted, and the next `vault.opened` says how many came before it (D93).
            state.failed_opens.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ApiError::unauthorized("could not open vault (wrong password or corrupt file)")
        }
        // A missing `.salt` sidecar is almost always a partial backup (only the .db was
        // copied) — actionable, not a generic 500, and not a passphrase oracle (file
        // presence is observable anyway). The store error names the file and the fix.
        e @ store::Error::SaltSidecarMissing { .. } => ApiError::conflict(e.to_string()),
        // A 0-byte database: a creation still in flight or one that crashed before writing
        // (F01) — never opened under a guessed passphrase; the message says what to do.
        e @ store::Error::VaultIncomplete { .. } => ApiError::conflict(e.to_string()),
        other => ApiError::internal(other.to_string()),
    })?;
    // Read from THIS store before it is handed over: the hint must carry this vault's
    // stamp, not that of whatever is open by the time the hint is written.
    let stamp = store.get_setting(crate::state::setting_keys::VAULT_NETWORK)?;
    state.install_store_if_current_keyed(store, &path, generation, key)?;
    refresh_hint(&path, stamp);
    clear_note_for(&state, &req.name);
    // D123: a vault opened with its plan sending gets its saved key now (or a stale one
    // replaced); one with nothing sending has any left-over key removed.
    state.sync_resume_key();
    tracing::info!(vault = %req.name, network = ?state.network(), "vault opened");
    Ok(Json(serde_json::json!({
        "unlocked": true,
        "name": req.name,
        "vault_path": state.vault_path(),
        "generation": state.generation(),
        "network": format!("{:?}", state.network()),
    })))
}

/// POST /vault/create — create a NEW vault by name in the vault directory, for the network
/// the request names. Fails if a vault of that name already exists. Password must clear
/// the entropy floor. (Argon2 in `spawn_blocking`, same as `/vault/open`.)
pub async fn create(State(state): State<Arc<AppState>>, Json(req): Json<CreateReq>) -> ApiResult<Json<serde_json::Value>> {
    refuse_while_open(&state)?;
    let network = match req.network.as_deref() {
        None => state.boot_network(),
        Some(name) => crate::state::parse_network(name)
            .ok_or_else(|| ApiError::bad_request(format!("unknown network '{name}'")))?,
    };
    if !state.serves_network(network) {
        return Err(ApiError::bad_request(
            "regtest is the dev path — launch with --network regtest instead",
        ));
    }
    crate::password::enforce_strength(&req.password)?;
    let path = state.resolve_vault(&req.name)?;
    if path.exists() {
        return Err(ApiError::conflict(format!(
            "a vault named '{}' already exists — open it instead, or pick another name.",
            req.name
        )));
    }
    let generation = state.generation();
    let pw = req.password;
    let kdf_path = path.clone();
    let created = tokio::task::spawn_blocking(move || {
        AppState::create_stamped_keyed(&kdf_path, &pw, network) // path verified absent above
    })
    .await
    .map_err(|e| ApiError::internal(format!("create task: {e}")))?
    .map_err(|e| match e {
        // Lost the race for the name (F01): another create reserved it after our
        // `exists()` check. The winner's vault is intact; this request wrote nothing.
        store::Error::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists => ApiError::conflict(format!(
            "a vault named '{}' was created a moment ago — open it instead, or pick another name.",
            req.name
        )),
        e @ store::Error::VaultIncomplete { .. } => ApiError::conflict(e.to_string()),
        other => ApiError::internal(format!("failed to create vault '{}': {other}", req.name)),
    })?;
    // Same rule as open (F05): the files exist now, but they become the ACTIVE vault only
    // if nothing locked or opened while the KDF ran.
    let (created, key) = created;
    state.install_store_if_current_keyed(created, &path, generation, key)?;
    refresh_hint(&path, Some(format!("{network:?}")));
    // Pause is per-vault and adopted from the vault inside `install_store` (N4): a brand-new
    // vault has no persisted flag, so it starts RUNNING — the same anti-bleed outcome the old
    // unconditional `set_paused(false)` here bought, WITHOUT disarming a pause that belongs
    // to a different vault (that clear meant "pause A, create B, reopen A" silently released
    // A's halted txs on the next heartbeat).
    tracing::info!(vault = %req.name, ?network, "vault created");
    Ok(Json(serde_json::json!({
        "unlocked": true,
        "name": req.name,
        "vault_path": state.vault_path(),
        "generation": state.generation(),
        "network": format!("{:?}", state.network()),
        "backup_note": if state.is_docker() {
            "Download backup saves it as one encrypted file (here, or in Settings under This vault)."
        } else {
            "Download backup saves it as one encrypted file (here, or in Settings under This vault). By hand, a backup is TWO files in vaults/: the .db vault and its .db.salt sidecar, without which it cannot be opened."
        }
    })))
}

/// GET /vault/backup — the open vault as one zip: its `.db` and `.db.salt`, still encrypted
/// (D181; the format is [`store::Store::backup`]'s). Works while the plan sends.
///
/// The store is held from the first byte read to the last, so the scheduler cannot write in
/// between; the checks are made under the same hold, so a Lock that came first wins.
pub async fn backup(State(state): State<Arc<AppState>>) -> ApiResult<impl axum::response::IntoResponse> {
    use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
    let generation = state.generation();
    let (name, zip) = tokio::task::spawn_blocking(move || {
        let store = state.store_guard()?;
        state.check_generation(generation)?;
        if state.is_screen_locked() {
            return Err(ApiError::new(axum::http::StatusCode::LOCKED, crate::SCREEN_LOCKED));
        }
        let path = state.vault_path().ok_or_else(|| ApiError::internal("the open vault has no file"))?;
        let zip = store.backup(std::path::Path::new(&path)).map_err(|e| match e {
            e @ (store::Error::BackupTooLarge { .. } | store::Error::SaltSidecarMissing { .. }) => ApiError::conflict(e.to_string()),
            e => ApiError::internal(format!("could not read the vault's files: {e}")),
        })?;
        // After the copy, and best-effort: a full disk is no reason to withhold a backup.
        if let Err(e) = store.conn().execute(
            "INSERT INTO events (kind, detail) VALUES ('vault.backup_downloaded', ?1)",
            ["a backup of this vault was downloaded: still encrypted, it opens with the vault's password"],
        ) {
            tracing::warn!(error = %e, "could not record that a backup was downloaded");
        }
        Ok((crate::routes::export_filename(&state, "backup", "zip"), zip))
    })
    .await
    .map_err(|e| ApiError::internal(format!("backup task: {e}")))??;
    Ok((
        [
            (CONTENT_TYPE, "application/zip".to_string()),
            (CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
            (X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        zip,
    ))
}

/// POST /vault/lock — close the current vault (drops the connection; file stays encrypted).
/// The app is back in its boot state, boot network included.
pub async fn lock(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    // D122 decision 1: with a plan the scheduler can still move on by itself, Lock locks
    // the SCREEN — the vault stays open in the server and keeps sending in the background.
    // With nothing sending (no started plan, paused, settled, waiting for you) — or with
    // the scheduler off (`--tick-secs 0`), when nothing would send anyway — it closes the
    // vault as before and the key leaves memory.
    let background = !state.is_screen_locked()
        && state.scheduler_interval_secs().is_some()
        && state.store_guard().is_ok_and(|s| {
            crate::scheduler::background_work(&s, state.is_paused()) == crate::scheduler::BackgroundWork::Sending
        });
    if state.is_screen_locked() || (background && state.lock_screen()) {
        tracing::info!("screen locked — the plan keeps sending in the background");
        // D123: and after a restart too — the key is on disk before this answer goes back.
        state.sync_resume_key();
        return Json(serde_json::json!({
            "unlocked": false,
            "screen_locked": true,
            "name": state.open_vault_name(),
            "network": format!("{:?}", state.network()),
        }));
    }
    state.lock();
    Json(serde_json::json!({ "unlocked": false, "screen_locked": false, "network": format!("{:?}", state.network()) }))
}

#[derive(Deserialize, Default)]
pub struct PauseCloseReq {
    /// The vault to pause and close: the name on the row of the vault list that was pressed.
    #[serde(default)]
    pub name: Option<String>,
}

/// POST /vault/pause-close — D122 decision 2: pause the plan of the vault sending in the
/// background and close it, from the vault list, without the password (the safe
/// direction; token-gated like Lock and Erase). The pause is written into the vault (N4),
/// so it opens paused; resuming needs the vault opened with its password.
///
/// The request names its vault, as erase does (the route belongs to no vault session: it
/// is pressed by a page that has none open). A vault list can be older than the server:
/// another tab may have closed the vault it shows as sending, and a different vault may
/// have gone to the background since. Only the vault that is named is paused and closed;
/// for another name, or none, nothing is done and the answer says so.
pub async fn pause_close(
    State(state): State<Arc<AppState>>,
    body: Option<Json<PauseCloseReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    if !state.is_screen_locked() {
        return Err(ApiError::conflict(
            "no vault is sending in the background — pause the plan from the Overview, then lock",
        ));
    }
    let Some(wanted) = body.and_then(|Json(b)| b.name) else {
        return Err(ApiError::bad_request(
            "nothing was paused or closed: the request does not name the vault to pause and close.",
        ));
    };
    if state.open_vault_name().as_deref() != Some(wanted.as_str()) {
        return Err(ApiError::conflict(format!(
            "nothing was paused or closed: \"{wanted}\" is not the vault that is sending in the background. \
             Look at the vault list again."
        )));
    }
    let name = state.open_vault_name();
    state.set_paused(true);
    let in_flight = state.broadcast_pass_in_flight();
    if let Ok(store) = state.store_guard() {
        let _ = store.conn().execute(
            "INSERT INTO events (kind, detail) VALUES ('engine.paused', ?1)",
            [format!("from the vault list (pause and close){}", if in_flight { " broadcast_in_flight=true" } else { "" })],
        );
    }
    state.close_vault(
        "the vault was paused and closed from the vault list — nothing is sent until it is opened and resumed",
    );
    tracing::info!("vault sending in the background was paused and closed from the vault list");
    Ok(Json(serde_json::json!({
        "closed": true, "paused": true, "name": name, "broadcast_in_flight": in_flight,
    })))
}

/// D122: the open path of [`open`] for the vault sending in the background. The password
/// is checked by [`store::Store::verify_passphrase`] (read-only, writes nothing) in
/// `spawn_blocking` (Argon2id); right → the live store is shown. Wrong → the same
/// deliberately ambiguous 401 as a normal open, counted for the next `vault.opened`.
async fn reopen_background(state: Arc<AppState>, req: OpenReq) -> ApiResult<Json<serde_json::Value>> {
    let path = state.resolve_vault(&req.name)?;
    let generation = state.generation();
    let pw = req.password;
    let kdf_path = path.clone();
    tokio::task::spawn_blocking(move || store::Store::verify_passphrase(&kdf_path, &pw))
        .await
        .map_err(|e| ApiError::internal(format!("open task: {e}")))?
        .map_err(|e| match e {
            store::Error::Open(_) => {
                state.failed_opens.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                ApiError::unauthorized("could not open vault (wrong password or corrupt file)")
            }
            e @ store::Error::SaltSidecarMissing { .. } => ApiError::conflict(e.to_string()),
            other => ApiError::internal(other.to_string()),
        })?;
    // The vault may have closed itself (settled / needs you) or been paused-and-closed
    // while the KDF ran: then there is no live store to show — open it the normal way.
    // The unlock decides under the store mutex (D137): no open vault or no locked screen
    // leaves nothing to unlock, and the answer is the same 409.
    if state.generation() != generation || !state.unlock_screen() {
        return Err(ApiError::conflict(
            "the vault closed while its password was being checked (its plan finished or needs you) — open it again",
        ));
    }
    state.sync_resume_key();
    let stamp = state.store_guard().ok()
        .and_then(|s| s.get_setting(crate::state::setting_keys::VAULT_NETWORK).ok().flatten());
    refresh_hint(&path, stamp);
    clear_note_for(&state, &req.name);
    tracing::info!(vault = %req.name, "vault sending in the background opened again");
    Ok(Json(serde_json::json!({
        "unlocked": true,
        "name": req.name,
        "vault_path": state.vault_path(),
        "generation": state.generation(),
        "network": format!("{:?}", state.network()),
        "was_sending_in_background": true,
    })))
}

/// D122: the vault sending in the background, for `/vault/status` (name only — no
/// progress, no times), or the note of the last one that closed itself.
fn background_json(state: &AppState) -> serde_json::Value {
    if state.is_screen_locked() {
        return serde_json::json!({ "name": state.open_vault_name(), "state": "sending",
            "stopped": state.address_used_stop_count() });
    }
    match state.background_note() {
        Some(n) => serde_json::json!({ "name": n.vault, "state": n.reason, "detail": n.detail }),
        None => serde_json::Value::Null,
    }
}

/// D122: one word for the StartOS Migration health check: `sending_background`,
/// `sending_needs_you` (D124: it still sends, but a transaction is stopped because a new
/// address it pays was already used), `vault_open`, `needs_you` (a background vault closed
/// itself and is waiting for you — remembered until a restart) or `nothing` (no vault open:
/// after a restart this is what shows, true whether a plan was running or not, so it says
/// nothing about one).
fn migration_state(state: &AppState) -> &'static str {
    if state.is_screen_locked() {
        if state.address_used_stop_count() > 0 { "sending_needs_you" } else { "sending_background" }
    } else if state.is_unlocked() {
        "vault_open"
    } else if state.background_note().is_some_and(|n| n.reason == "needs_you") {
        "needs_you"
    } else {
        "nothing"
    }
}

/// D122: a vault opened again takes its "closed itself" note with it.
fn clear_note_for(state: &AppState, name: &str) {
    if state.background_note().is_some_and(|n| n.vault == name) {
        state.set_background_note(None);
    }
}

#[derive(Deserialize)]
pub struct EraseReq {
    /// Vault name to erase (resolved inside the app-managed vault dir, never outside).
    pub name: String,
    /// Typed confirmation: must equal `name` exactly. Destruction gate — the UI collects
    /// this via a type-the-name dialog; the server enforces it independently.
    pub confirm_name: String,
    /// Erase even though a migration may be in flight (D51). Without it the route refuses
    /// when the target vault holds a non-completed plan or a live broadcast lease — or
    /// cannot be inspected because it is not the open vault. The UI collects this through
    /// a second, differently-worded confirmation.
    #[serde(default)]
    pub force: bool,
}

/// Why erasing this vault right now would destroy the record of a migration that is not
/// finished — `None` when nothing is in flight (no plan, or the latest plan `completed`).
/// Read-only. Shared by `/vault/erase` and the CLI `secure-erase` (D51): the one path left
/// to audit F2's "sent tx with zero record" was a typed-name erase mid-broadcast.
///
/// "In flight" = the latest plan is not `completed` (a fully-confirmed plan awaiting its
/// chain verification included — D43's completion card says "do not erase" for a reason),
/// or any broadcast lease exists (a tx may be on the wire this very second).
pub fn migration_in_flight(store: &store::Store) -> Result<Option<String>, rusqlite::Error> {
    let conn = store.conn();
    let leases: i64 = conn.query_row("SELECT count(*) FROM broadcast_leases", [], |r| r.get(0))?;
    let plan: Option<(i64, String)> = conn
        .query_row("SELECT id, status FROM plans ORDER BY id DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .ok();
    let active = plan.as_ref().filter(|(_, status)| status != "completed");
    if leases == 0 && active.is_none() {
        // Complete — but its last transactions must also be past the reorg watch: one block
        // counts as confirmed (D96), and an orphaned block whose transaction is not mined
        // again needs the signed bytes only this vault holds (D117).
        if let Some((plan_id, _)) = plan {
            let settling = crate::scheduler::settling_count(store, plan_id);
            if settling > 0 {
                return Ok(Some(format!(
                    "plan #{plan_id} is complete, but {settling} of its transaction(s) are less than {} blocks deep — \
                     a block can still be orphaned, and this vault holds the only copy of the signed transactions. \
                     Erase once every transaction is {} blocks deep (about an hour after the last confirmation)",
                    crate::scheduler::SETTLED_WATCH_BLOCKS, crate::scheduler::SETTLED_WATCH_BLOCKS)));
            }
        }
        return Ok(None);
    }
    let (plan_id, status) = match active {
        Some((id, status)) => (*id, status.as_str()),
        None => return Ok(Some(format!(
            "{leases} broadcast(s) are in flight (a transaction may be on the wire right now)"))),
    };
    let (total, not_confirmed, exposed): (i64, i64, i64) = conn.query_row(
        "SELECT count(*),
                sum(state != 'confirmed'),
                sum(state IN ('broadcasting','confirming','conflicted'))
         FROM planned_txs WHERE plan_id = ?1",
        [plan_id], |r| Ok((r.get(0)?, r.get::<_, Option<i64>>(1)?.unwrap_or(0), r.get::<_, Option<i64>>(2)?.unwrap_or(0))))?;
    let mut why = if total > 0 && not_confirmed == 0 {
        format!(
            "plan #{plan_id} ({status}): all {total} transaction(s) are confirmed, but the \
             migration has NOT been verified against the chain / completed yet")
    } else {
        format!(
            "plan #{plan_id} ({status}): {not_confirmed} of {total} transaction(s) not yet \
             confirmed, {exposed} already on the network")
    };
    if leases > 0 {
        why.push_str(&format!(", {leases} broadcast(s) in flight right now"));
    }
    Ok(Some(why))
}

/// POST /vault/erase — securely erase a vault from disk: the encrypted DB, its `.salt`
/// sidecar, its `.meta` list hint, journal siblings, and the `psbt-exports/` convention dir. If the named vault is
/// the one currently open, it is locked first so the connection is closed before the wipe.
/// The server keeps running; the UI returns to the welcome screen.
///
/// No passphrase needed (deletion, not reading) — the typed-name confirmation + per-run auth
/// token are the gates. Random-overwrite then delete (same wipe as the CLI `secure-erase`).
///
/// Guard (D51): erasing a vault whose migration is not finished destroys the only record
/// of transactions that may be live on the network — audit F2's exact outcome. When the
/// target is the OPEN vault it is inspected first ([`migration_in_flight`]) and the erase
/// is refused with a 409 naming the plan status / in-flight counts unless `force` is set.
/// A vault that is NOT open cannot be inspected (it is encrypted, and this route takes no
/// passphrase by design), so it too needs `force` — the refusal says to open it first.
pub async fn erase(
    State(state): State<Arc<AppState>>,
    Json(req): Json<EraseReq>,
) -> ApiResult<Json<serde_json::Value>> {
    if req.name != req.confirm_name {
        return Err(ApiError::bad_request(
            "confirmation doesn't match the vault name — type the exact name to erase",
        ));
    }
    let path = state.resolve_vault(&req.name)?;
    if !path.exists() {
        return Err(ApiError::not_found(format!("no vault named '{}'", req.name)));
    }
    // Close the connection first if this vault is the open one (a live SQLite handle must
    // not outlive the file it points at). Compare canonicalized paths, not just the recorded
    // strings: the open vault may be recorded under a different spelling of the same file —
    // the `--db` boot path records the CLI-given path (audit §7 note 16), which can be
    // relative or routed through symlinks. String equality stays as the fast path (and the
    // fallback if canonicalization fails).
    let open_is_target = state.vault_path().is_some_and(|open| {
        open == path.display().to_string()
            || match (std::fs::canonicalize(&open), std::fs::canonicalize(&path)) {
                (Ok(a), Ok(b)) => a == b,
                _ => false,
            }
    });
    // D122: the vault sending in the background is never erased in one step, `force`
    // included — its plan is live on the network. Pause and close it first (both steps
    // need only the token, as today: a speed bump, not a lock).
    if open_is_target && state.is_screen_locked() {
        return Err(ApiError::conflict(format!(
            "vault '{}' is sending in the background — pause and close it from the vault list first, then erase",
            req.name)));
    }
    if !req.force {
        // The inspection and the lock below happen under separate store-lock holds; a
        // broadcast that starts in between is exactly what `force` exists to acknowledge
        // — the guard narrows the window to nothing a user can hit by accident.
        let refusal = if open_is_target {
            let store = state.store_guard()?;
            migration_in_flight(&store)?.map(|why| format!(
                "vault '{}' has a migration in flight — {why}. Erasing it now would destroy \
                 the only record of transactions that may be live on the network. Wait for the \
                 plan to complete (or reset it), or erase anyway by confirming again with \
                 \"force\": true",
                req.name))
        } else {
            Some(format!(
                "vault '{}' is not the open vault, so the tool cannot check whether a migration \
                 is still in flight inside it. Open it first to let the tool check, or erase \
                 anyway by confirming again with \"force\": true",
                req.name))
        };
        if let Some(why) = refusal {
            return Err(ApiError::conflict(why));
        }
    }
    if open_is_target {
        state.lock();
    }
    let p = path.clone();
    let name = req.name.clone();
    let report = tokio::task::spawn_blocking(move || store::secure_erase_files(&p))
        .await
        .map_err(|e| ApiError::internal(format!("erase task: {e}")))?
        .map_err(|e| ApiError::internal(format!("secure-erase failed: {e}")))?;
    // No events-table write on purpose: the vault (and its audit log) is what got destroyed.
    tracing::warn!(vault = %name, forced = req.force, "vault secure-erased via UI");
    // The wipe report goes to the caller verbatim: a file that was deleted but could not be
    // overwritten first (e.g. chmod-0400) may leave recoverable content on disk — claiming
    // a full wipe there would be a lie, so the UI surfaces exactly which files those were.
    Ok(Json(serde_json::json!({
        "erased": true,
        "name": name,
        "fully_overwritten": report.fully_overwritten(),
        "deleted_without_overwrite": report
            .deleted_without_overwrite
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>(),
        // R7: anything under psbt-exports/ the wipe could not remove — plaintext linkage
        // that is STILL on disk, not merely un-overwritten.
        "left_behind": report
            .left_behind
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>(),
    })))
}
