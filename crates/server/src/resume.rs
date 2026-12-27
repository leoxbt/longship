//! D123 — the plan keeps sending after a restart.
//!
//! While a vault's plan sends, its key is saved beside it (`<db>.resume`, see
//! [`crate::state::AppState::sync_resume_key`]). On boot, before the API serves anything,
//! [`resume_after_restart`] opens that vault with the saved key and installs it already
//! screen-locked: the scheduler carries on exactly as after a D122 Lock, and every vault
//! route is refused until the password is given again.
//!
//! Everything that goes wrong fails closed: the vault stays closed and the in-memory note
//! says it needs you (the vault list and the StartOS Migration check show it). The saved key
//! is left in place on a failure, so a later restart can try again; it is replaced the
//! moment the vault is opened with its password while its plan sends, and removed by any
//! close. A server that does not keep sending after a restart removes it at boot (D186).
//!
//! What resumes is safe by construction, because it is the same scheduler on the same
//! vault: missed windows are re-anchored with their spacing kept (`catch_up_schedule`, every
//! beat), a send cut off by the restart is learned from the chain and never sent twice
//! (the exposure marker and lease, D122 scenario B), a node still catching up gets nothing
//! (step 0e), and a node's warm-up refusals hold for up to 12 hours with no strike.

use std::sync::Arc;

use crate::state::{AppState, BackgroundNote};

/// Open, by itself, the vault whose plan was sending when the process last stopped. A no-op
/// unless this server keeps sending after a restart, the scheduler is on, and no vault is
/// open yet. Exactly one saved key may be present; more than one opens none (the vault dir
/// was changed by hand — nothing is guessed).
pub async fn resume_after_restart(state: &Arc<AppState>) {
    // D136: a crash between writing a saved key and renaming it into place leaves it under
    // its temporary name. Nothing reads that file, so it is wiped beside every vault at every
    // boot, whether that vault resumes or not — never left on the drive.
    // D186: with this turned off, the finished key goes too. Whoever turned it off no longer
    // wants a key on the disk, and the next open could be far away or never come.
    let keeps_sending = state.keep_sending_after_restart();
    for name in state.list_vaults() {
        if let Ok(path) = state.resolve_vault(&name) {
            if !keeps_sending && store::remove_resume_key(&path) {
                tracing::info!(vault = %name, "removed a saved key: this server does not keep sending after a restart");
            }
            if store::remove_unfinished_resume_key(&path) {
                tracing::info!(vault = %name, "removed a saved key left half-written by a crash");
            }
        }
    }
    if !keeps_sending || state.scheduler_interval_secs().is_none() || state.is_unlocked() {
        return;
    }
    let candidates: Vec<(String, std::path::PathBuf)> = state
        .list_vaults()
        .into_iter()
        .filter_map(|name| state.resolve_vault(&name).ok().map(|p| (name, p)))
        .filter(|(_, p)| std::fs::symlink_metadata(store::resume_key_path(p)).is_ok())
        .collect();
    let (name, path) = match candidates.as_slice() {
        [] => return,
        [one] => one.clone(),
        many => {
            tracing::warn!(vaults = ?many.iter().map(|(n, _)| n).collect::<Vec<_>>(),
                "more than one vault has a saved key — none is opened by itself; open the one to continue with its password");
            return;
        }
    };
    let fail = |why: String| {
        tracing::warn!(vault = %name, %why, "the vault could not open by itself after the restart — it stays closed");
        state.set_background_note(Some(BackgroundNote {
            vault: name.clone(),
            reason: "needs_you".into(),
            detail: format!("it could not open by itself after the restart ({why}) — open it with its password to continue"),
            at: crate::scheduler::now_unix(),
        }));
    };
    let key = match store::read_resume_key(&path) {
        Ok(Some(k)) => k,
        Ok(None) => return,
        Err(e) => return fail(format!("its saved key is unreadable: {e}")),
    };
    let open_path = path.clone();
    let opened = tokio::task::spawn_blocking(move || {
        let store = store::Store::open_with_key(&open_path, &key)?;
        Ok::<_, store::Error>((store, key))
    })
    .await;
    let (store, key) = match opened {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => return fail(match e {
            store::Error::Open(_) => "its saved key does not open it".to_string(),
            other => other.to_string(),
        }),
        Err(e) => return fail(format!("open task: {e}")),
    };
    if let Err(e) = state.install_store_resumed(store, &path, key) {
        return fail(e.message);
    }
    if let Ok(store) = state.store_guard() {
        let _ = store.conn().execute(
            "INSERT INTO events (kind, detail) VALUES ('vault.resumed_after_restart', ?1)",
            ["the app restarted and opened this vault by itself with the key saved on this box — the plan keeps sending in the background; the vault opens again with its password"],
        );
    }
    tracing::info!(vault = %name, "vault opened by itself after the restart — its plan keeps sending in the background");
    // A plan with nothing left to do by itself (paused, settled, waiting for you) closes at
    // once and takes its key with it — the same rule as after every beat.
    let st = state.clone();
    let _ = tokio::task::spawn_blocking(move || {
        crate::scheduler::close_background_if_done(&st);
        st.sync_resume_key();
    })
    .await;
}
