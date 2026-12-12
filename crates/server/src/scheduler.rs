//! The scheduler: a background "heartbeat" that drives the open vault's plan without manual
//! ticks. Spawned at server startup when a tick interval is set; runs until the process exits.
//!
//! Design contract (the reliability model):
//! - **The DB is the brain.** Nothing important is held only in memory. Each beat reads the
//!   current truth from the store, does one small thing, writes the result, sleeps. A crash or
//!   shutdown loses nothing — on restart the next beat just continues from the DB state.
//! - **Engine ops are crash-safe.** A send takes a durable lease (txid persisted) before the
//!   network I/O and records state + txid under that lease in one transaction after it, and
//!   re-broadcasting an already-broadcast tx is idempotent on the network, so a crash
//!   mid-broadcast is safe (worst case: the network ignores a duplicate).
//! - **Pause is a real pause.** The shared pause flag is checked before every action; when set,
//!   the beat does nothing (no broadcasts, no confirmations).
//! - **Catch-up re-anchors, it never drains (audit F6, §5 gap 2).** Windows are wall-clock
//!   while the heartbeat is not (a laptop asleep, a stopped process, a plan signed days after
//!   it was approved — the planner's clock starts at generation), so a gap leaves several
//!   windows already opened, or fully lapsed, at once. Draining them one per beat would
//!   collapse the planned stagger to the beat interval — a burst by another name. Instead,
//!   when a beat finds the schedule behind (two or more opened windows unsent, or any window
//!   fully lapsed), it moves the WHOLE remaining signed schedule forward so its earliest
//!   window opens now (+ a short exponential wake jitter): every planned gap — the Poisson
//!   draws the user approved — is preserved exactly, order included; the migration simply
//!   takes the downtime longer. A beat still sends AT MOST ONE tx, and missed ticks are
//!   delayed, never burst, so the interval is a hard floor between two broadcasts. The
//!   manual `/engine/tick` is the same beat run by hand — every phase of it: one tx,
//!   rotated, re-anchored, then the confirm pass, the re-broadcast step, prunes and the
//!   completion verification (post-remediation M5).
//! - **A late send keeps the planned gap behind it (D133).** A send that goes out more than
//!   the catch-up's grace after its window opened (an interrupted send sent after a
//!   restart, a window still open at boot, a hold that ended) moves every waiting send later
//!   by its lateness, so the next one opens no sooner than the planned gap after the moment
//!   the late one went out. No window is drawn again. Another interrupted send moves with them
//!   and is sent only once its moved window opens, so it keeps the gap too.
//! - **One broadcast per interval, whoever asks (post-remediation M4).** The heartbeat, the
//!   manual tick and the re-broadcast step share one process-wide pace: a send within one
//!   interval of the previous send (by any of them) is refused — the beat skips, the tick
//!   answers 409 — and a pass that is already between its check and its record excludes
//!   every other pass, so two concurrent clicks cannot both send.
//! - **Expired txs are re-anchored, not dumped, and never silently.** A lapsed window is the
//!   schedule having fallen behind; the re-anchor above handles it and logs
//!   `scheduler.catch_up` (the UI shows it). The re-schedule card remains the way to pick a
//!   DIFFERENT spacing.
//! - **Identity rotation is checked before any lease.** With `--tor-control`, a broadcast
//!   is NEWNYM'd first; on mainnet a rotation failure HOLDS the send (the user asked for
//!   rotation — silently sending un-rotated is the one thing it must not do); test networks
//!   proceed un-rotated with the failure recorded. Without a control port every broadcast
//!   shares one Tor identity — recorded and surfaced, not hidden (audit §7 notes 55/56).
//! - **Exposure is a durable fact, not a state.** Right before a signed tx's bytes leave
//!   this machine the row is stamped `exposed_at` (post-remediation M1/M2); every gate that
//!   asks "was this on the wire?" reads that stamp as well as the state, so no answer a
//!   server gives afterwards can make the record erasable.
//! - **Scoped to the open vault.** When no vault is open the beat is a no-op. Only ever drives
//!   the latest plan of the currently-open vault.
//! - **Everything is logged.** Each action writes to the `events` table (the audit trail).
//!   The process log (journal) gets counts and reasons only — never addresses, never raw
//!   transaction bytes a server may echo back in an error (post-remediation M7).

use std::sync::Arc;
use std::time::Duration;

use engine::{Behind, Engine, TxState, WindowMove};

use crate::broadcast_port::BroadcastPort;
use crate::send_attempt::{send_attempt, AfterRefusal, SendContext, SendResult};
use crate::state::AppState;

/// Spawn the scheduler heartbeat. `interval` is the *mean* beat-to-beat gap: every gap is a
/// fresh random draw around it (see [`beat_gap`]). The task runs for the life of the process;
/// there's deliberately no shutdown handle — it does nothing harmful when the process is
/// exiting (each beat is short and the DB is the source of truth).
///
/// Reliability (P2.4): each beat runs on a **blocking** thread (electrum/Tor/NEWNYM are
/// blocking calls — never on the async workers), wrapped in `catch_unwind` so a panicking
/// beat can never silently kill the loop while the UI still claims the scheduler is live.
/// Every completed non-panicking beat refreshes the heartbeat timestamp; `/setup/status`
/// derives `scheduler_live` from its freshness, so a dead, stuck, or perpetually panicking
/// loop becomes visible instead of reporting healthy.
pub fn spawn(state: Arc<AppState>, interval: Duration) {
    state.set_scheduler_interval(interval);
    tokio::spawn(async move {
        // Skip an immediate first beat so boot output isn't noisy; the first real beat is
        // one (randomized) gap in.
        tokio::time::sleep(draw_beat_gap(interval)).await;
        // The first real beat proves the heartbeat is alive — the UI's activation step reads
        // this to tell "scheduler running" from "you must tick manually".
        state.set_scheduler_live();
        // Wall-clock of the previous beat's END: tokio timers do not advance while the
        // machine sleeps, so an idle gap far above the interval means the loop was not
        // running (§5 gap 2). The beat's own duration is excluded — a slow Tor beat is not
        // downtime.
        let mut last_beat_end = now_unix();
        loop {
            let idle_gap = now_unix().saturating_sub(last_beat_end);
            let downtime = (idle_gap > downtime_threshold_secs(interval)).then_some(idle_gap);
            let st = state.clone();
            let beat_result = tokio::task::spawn_blocking(move || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| beat(&st, interval, downtime)))
            })
            .await;
            last_beat_end = now_unix();
            // D122: a vault sending in the background closes itself once its plan has
            // nothing left that the scheduler can do alone (settled, or waiting for you).
            // D123: then the saved key beside the open vault is made to match its plan.
            {
                let st = state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    close_background_if_done(&st);
                    st.sync_resume_key();
                }).await;
            }
            match beat_result {
                Ok(Ok(Ok(()))) => state.record_beat(),
                Ok(Ok(Err(e))) => {
                    state.record_beat(); // the loop ran; the beat itself failed (logged below)
                    tracing::warn!(error = %e, "scheduler beat failed");
                }
                Ok(Err(panic)) => {
                    // Deliberately NO record_beat: a persistently panicking beat completes no
                    // work, and a fresh heartbeat would keep `scheduler_live` green while
                    // nothing happens. Freshness goes stale and surfaces in /setup/status.
                    let msg = panic
                        .downcast_ref::<&str>().map(|s| s.to_string())
                        .or_else(|| panic.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "unknown panic".into());
                    tracing::error!(panic = %msg, "scheduler beat PANICKED (caught; loop continues; heartbeat NOT refreshed)");
                    state.trail_beat(false);
                }
                Err(e) => {
                    // JoinError: the blocking task itself failed to run — do NOT record a
                    // beat; staleness will surface via /setup/status.
                    tracing::error!(error = %e, "scheduler beat task join failed");
                    state.trail_beat(false);
                }
            }
            // The next gap starts when this beat ENDS, drawn afresh — never a burst (a beat
            // that overran simply pushes the next one out; nothing is owed), never a grid.
            tokio::time::sleep(draw_beat_gap(interval)).await;
        }
    });
    let (lo, hi) = (min_beat_gap(interval), max_beat_gap(interval));
    tracing::info!(
        mean_secs = interval.as_secs(),
        min_gap_secs = lo.as_secs_f64(),
        max_gap_secs = hi.as_secs_f64(),
        "scheduler heartbeat started (per-beat randomized gap)"
    );
}

/// The beat-to-beat gap — a fresh draw per beat, uniform on `[0.5·B, 1.5·B]` around the
/// configured interval `B` (remediation R5, privacy C-2 / H-4 / H-10).
///
/// **Why not a fixed interval.** Window-open times are Poisson-random, but a transaction only
/// ever left inside a *beat*, so with a fixed 60 s ticker every observable send sat at one
/// constant phase mod 60: ten to fifteen public mempool timestamps rejected "organic human
/// activity" (circular uniformity, p ≈ 5·10⁻⁴ under good Tor). Re-broadcasts, stale-lease
/// re-sends after a crash and the H-4 scan volume all shared the lattice. A per-*process*
/// random interval would only move the lattice from mod-60 to mod-B (a periodogram still
/// finds B); a per-*tx* random hold before the send (the privacy audit's fix) re-grids crash
/// recovery, bypasses the pause check, starves the beat inside the pass guard and is capped
/// by the stale-lease timeout — see the remediation plan, R5. A fresh draw per gap makes the
/// beat instants a renewal process: the k-th beat's phase has variance k·B²/12, so a dozen
/// beats after boot no phase survives, and the cover applies structurally to **every** send
/// class — fresh sends, stale-lease re-sends, re-broadcast rungs and the scan metronome —
/// with no change to leases, recovery, pause or pacing.
///
/// **Why uniform with a floor, not exponential.** The gap doubles as the hard pacing floor
/// between two broadcasts by any caller (`AppState::broadcast_pace_secs` = the minimum gap)
/// and as the liveness margin (`scheduler_fresh` = the maximum gap plus one interval); an
/// exponential draw has no floor and a heavy tail, so both would degrade to guesses.
///
/// Uses `rand`'s `gen_range` over `f64` seconds, so sub-second intervals (dev/test beats)
/// still jitter instead of collapsing to whole seconds.
pub(crate) fn beat_gap<R: rand::Rng>(interval: Duration, rng: &mut R) -> Duration {
    let (lo, hi) = (min_beat_gap(interval).as_secs_f64(), max_beat_gap(interval).as_secs_f64());
    if hi <= lo {
        return interval;
    }
    Duration::from_secs_f64(rng.gen_range(lo..hi))
}

/// One [`beat_gap`] draw from the OS-seeded thread RNG (kept out of the async loop's await
/// points: `ThreadRng` is `!Send`).
fn draw_beat_gap(interval: Duration) -> Duration {
    beat_gap(interval, &mut rand::thread_rng())
}

/// The shortest gap [`beat_gap`] can draw: half the configured interval. This is the pacing
/// floor between two broadcasts by any caller.
pub(crate) fn min_beat_gap(interval: Duration) -> Duration {
    interval.mul_f64(0.5)
}

/// The longest gap [`beat_gap`] can draw: one and a half times the configured interval.
/// Liveness (`scheduler_fresh`) and the catch-up grace are measured against this.
pub(crate) fn max_beat_gap(interval: Duration) -> Duration {
    interval.mul_f64(1.5)
}

/// Idle gap (beat end → next beat) above which the loop evidently was not running: twice the
/// longest gap [`beat_gap`] can draw (three intervals), floored at two minutes so a short
/// interval on a busy machine cannot trip it.
pub(crate) fn downtime_threshold_secs(interval: Duration) -> u64 {
    max_beat_gap(interval).mul_f64(2.0).as_secs().max(120)
}

/// Who is running the beat: the heartbeat loop (grace + wake jitter scale with its
/// interval; downtime is measured) or the manual tick (fixed grace, no jitter — the click
/// must send something; post-remediation M5: it runs every phase the heartbeat runs).
#[derive(Debug, Clone, Copy)]
pub(crate) enum BeatMode {
    Heartbeat { interval: Duration, downtime: Option<u64> },
    Manual,
}

/// What one beat (heartbeat or manual) did — the manual tick reports it; the heartbeat logs
/// it. Every phase runs even when an earlier one failed on the network: a failed confirm
/// pass must not stop the completion re-check, and a failed broadcast must not stop the
/// confirm pass; failures are collected in `problems` instead.
#[derive(Debug, Default)]
pub(crate) struct BeatOutcome {
    /// The latest plan the beat drove (None = no plan / no vault).
    pub plan_id: Option<i64>,
    /// The beat was a no-op because the engine is paused.
    pub paused: bool,
    /// Result of the broadcast pass, when anything was due or a lease needed resolving.
    pub broadcast: Option<BroadcastSummary>,
    /// The schedule re-anchor this beat performed, if any.
    pub catch_up: Option<CatchUp>,
    /// Result of the confirm pass, when anything was watched.
    pub confirm: Option<ConfirmSummary>,
    /// The completion verification ran this beat: `Some(true)` = verified (and the plan is
    /// now completed), `Some(false)` = the verdict is `failed` (recorded on the plan).
    pub verification: Option<bool>,
    /// Phase failures (network, store) — the beat continued past them.
    pub problems: Vec<String>,
}

/// One heartbeat: broadcast due txs, confirm landed txs, prune spent UTXOs.
/// Synchronous (the engine + store are sync); the async wrapper just schedules it.
/// `interval` is the heartbeat (the catch-up's "missed" grace and jitter scale with it);
/// `downtime` is the idle gap the loop measured when it is far above the interval (system
/// sleep) — surfaced in the audit trail and folded into the catch-up event.
fn beat(state: &Arc<AppState>, interval: Duration, downtime: Option<u64>) -> Result<(), String> {
    let generation = state.generation();
    let result = run_beat(state, BeatMode::Heartbeat { interval, downtime });
    if let Ok(out) = &result {
        for p in &out.problems {
            tracing::warn!(problem = %p, "scheduler beat phase failed (the other phases ran)");
        }
    }
    // D93: the beat is counted for the hourly digest, and what the process collected
    // since the last one (warnings, connection counts) is written into the open vault.
    end_beat_trail(state, generation, Some(result.is_ok()));
    result.map(|_| ())
}

/// The trail's part of a beat's end, bound to the vault the beat started in (D116): when a
/// lock or another open moved the lifecycle on meanwhile, what the beat collected belongs
/// to the vault it ran for — it is dropped, never written into the vault open now.
fn end_beat_trail(state: &Arc<AppState>, generation: u64, beat_ok: Option<bool>) {
    if state.generation() != generation {
        crate::trail::discard_pending();
        return;
    }
    if let Some(ok) = beat_ok {
        state.trail_beat(ok);
    }
    crate::trail::flush(state, false);
}

/// The manual tick (`POST /engine/tick`): the whole beat run by hand (post-remediation M5 —
/// it used to run the broadcast pass alone, so a `--tick-secs 0` migration could never
/// reach `confirmed`/`completed`). Same one-send cap, same rotation, same catch-up (fixed
/// grace, no jitter), same confirm pass, re-broadcast step, prunes and completion check.
pub(crate) fn manual_beat(state: &Arc<AppState>) -> Result<BeatOutcome, String> {
    let generation = state.generation();
    let out = run_beat(state, BeatMode::Manual);
    end_beat_trail(state, generation, None);
    out
}

/// The beat core behind both entry points. `mode` decides the catch-up policy, the downtime
/// bookkeeping and the audit-event shape; everything else is identical.
fn run_beat(state: &Arc<AppState>, mode: BeatMode) -> Result<BeatOutcome, String> {
    let mut out = BeatOutcome::default();
    // Pause is checked first and foremost — a paused engine does nothing.
    if state.is_paused() {
        out.paused = true;
        return Ok(out);
    }
    // No vault open → nothing to drive.
    if !state.is_unlocked() {
        return Ok(out);
    }

    let now = now_unix();
    if let BeatMode::Heartbeat { downtime: Some(gap), .. } = mode {
        let store = state.store_guard().map_err(|e| e.message)?;
        log(&store, "scheduler.downtime", &format!(
            "the heartbeat was not running for {} (system sleep or a stalled process); windows \
             that opened meanwhile are re-anchored with their spacing preserved, not drained",
            human_duration(gap)));
        tracing::warn!(gap_secs = gap, "scheduler downtime detected (sleep/stall)");
    }
    let (catch_up_mode, downtime) = match mode {
        BeatMode::Heartbeat { interval, downtime } => (CatchUpMode::beat(interval), downtime),
        BeatMode::Manual => (CatchUpMode::MANUAL, None),
    };

    // --- gather what needs doing (short read; release store before any network I/O) ---
    // The vault the watch lists came from (R1 / audit F2): every deferred write this beat
    // makes after a lock release is bound to it — a vault switch landing between a phase's
    // network I/O and its re-lock must abort that phase, never settle vault A's results
    // onto vault B's colliding row ids.
    let (vault_uuid, due_to_broadcast, watch, stale_leases, plan_id, plan_completed) = {
        let store = state.store_guard().map_err(|e| e.message)?;
        let vault_uuid = store.vault_uuid().map_err(|e| e.to_string())?;
        let engine = Engine::new(&store);
        let plan = latest_plan(&store);
        if let Some((pid, status)) = plan {
            // D101: confirmed rows not yet six blocks deep stay watched, completed plan
            // or not — the last transaction confirms and the plan completes on the same
            // beat (depth 1), so the watch outlives the plan by about an hour.
            let settled = settled_rows_to_watch(&store, pid);
            if status == "completed" {
                // A completed plan is archived history: nothing to broadcast, watch, or
                // re-send. Housekeeping below still runs (claim release, audit prune).
                (vault_uuid, Vec::new(), WatchLists { settled, ..Default::default() }, 0, Some(pid), true)
            } else {
                let watch = WatchLists {
                    settled,
                    broadcasting: engine
                        .txs_in_state(pid, TxState::Broadcasting)
                        .map_err(|e| e.to_string())?,
                    // Confirming txs (seen in a block, below the required depth — audit F4)
                    // are re-checked every beat: depth grows to `confirmed`; a reorg that drops
                    // their block sends them back to `broadcasting` (or to `conflicted` if an
                    // input was spent elsewhere in the new chain).
                    confirming: engine.confirming(pid).map_err(|e| e.to_string())?,
                    // Conflicted txs stay watched (audit N5): they were broadcast, and the race
                    // can still resolve our way — if OUR txid gains a block they are promoted to
                    // confirming/confirmed; if the competitor confirms, that fact is surfaced so
                    // the user knows the acknowledged release is now available.
                    conflicted: engine
                        .txs_in_state(pid, TxState::Conflicted)
                        .map_err(|e| e.to_string())?,
                    // Rows whose signed bytes were handed to a server (M1) but whose state
                    // is not network-exposed — `signed` between strikes, `failed` after the
                    // strike-out, queued/building/awaiting_signature after a retry (audit
                    // F06): the strike policy trusts a server-answered failure, and a server
                    // can relay a tx while claiming failure on every channel — OUR txid in a
                    // verified block promotes them whatever the workflow did to the row.
                    // Listed by the exposure MARKER, never by state.
                    exposed: engine.exposed_unsettled(pid).map_err(|e| e.to_string())?,
                };
                // Unresolved leases from a crash/interrupted pass (audit F2): the broadcast
                // pass resolves them against the network even when nothing new is due.
                let stale_leases = engine
                    .interrupted_sends(STALE_LEASE_SECS, now)
                    .map_err(|e| e.to_string())?
                    .len();
                // F6 / §5 gap 2: if the schedule has fallen behind, re-anchor it BEFORE
                // deciding what is due — a backlog is never drained at beat cadence.
                out.catch_up = catch_up_schedule(&store, pid, now, catch_up_mode, downtime, state.backend_outage());
                // Waiting sends whose window is open right now. An un-started plan (D55) has
                // none: its windows are placeholders until Start. Sends going out or stopped
                // never count (D131): a pass for them alone would reach no server, yet mark
                // the network as reached below.
                let due: Vec<i64> = engine.waiting_with_open_window(pid, now).map_err(|e| e.to_string())?;
                (vault_uuid, due, watch, stale_leases, Some(pid), false)
            }
        } else {
            (vault_uuid, Vec::new(), WatchLists::default(), 0, None, false)
        }
    };
    let Some(plan_id) = plan_id else { return Ok(out) };
    out.plan_id = Some(plan_id);

    // --- 1. broadcast what's due + resolve stale leases (network I/O; no store lock) ---
    let mut sent_this_beat = false;
    if !due_to_broadcast.is_empty() || stale_leases > 0 {
        let pass = match mode {
            BeatMode::Heartbeat { .. } => broadcast_batch(state, plan_id, now),
            BeatMode::Manual => broadcast_pass(state, plan_id, now, true, Some(1), "manual"),
        };
        match pass {
            Ok(summary) => {
                sent_this_beat = !summary.broadcasted.is_empty();
                out.broadcast = Some(summary);
            }
            Err(e) => out.problems.push(format!("broadcast pass: {e}")),
        }
    }

    // --- 2. confirm what's landed (to depth), re-check confirming txs for depth/reorg,
    // re-check live conflicts, and watch exposed pre-broadcast rows (network I/O; no lock) ---
    if !watch.is_empty() {
        match confirm_landed(state, &watch, &vault_uuid) {
            Ok(summary) => out.confirm = Some(summary),
            Err(e) => out.problems.push(format!("confirm pass: {e}")),
        }
    }

    // Backend liveness across beats (R9 finding): a beat whose network phases all failed on
    // the backend is one more "ran blind" beat; one that reached it clears the streak. The
    // catch-up event above reads the streak to say why a window lapsed. Nothing ran → no
    // opinion (an idle plan keeps the last verdict until a phase runs).
    let ran_network = !due_to_broadcast.is_empty() || stale_leases > 0 || !watch.is_empty();
    if ran_network {
        let backend_failed = out.problems.iter().any(|p| p.starts_with("broadcast pass:") || p.starts_with("confirm pass:"));
        // D137: only a phase that got an answer clears the streak — a send pass held before
        // its connection answered (address check, tip check, pace) sent nothing and says
        // nothing about the backend.
        let reached = out.broadcast.as_ref().is_some_and(|b| b.reached_network) || out.confirm.is_some();
        // D92: the streak's two ends are in the audit trail (they used to reach only the
        // process log) — one event when a beat first cannot reach the backend, one when a
        // beat reaches it again; never one per blind beat. Bound to the vault this beat
        // read (R1): a vault opened meanwhile must not receive another vault's outage.
        let outage = state.backend_outage();
        let note = |kind: &str, detail: &str| {
            if let Ok(store) = state.store_guard() {
                if store.vault_uuid().ok().as_deref() == Some(vault_uuid.as_str()) {
                    log(&store, kind, detail);
                }
            }
        };
        if backend_failed {
            if outage.is_none() {
                note("scheduler.backend_unreachable", &format!(
                    "a beat could not reach the network — nothing was sent or confirmed by the \
                     failed phase(s); every beat retries, and scheduler.backend_restored marks \
                     the first one that gets through. {}",
                    out.problems.join(" | ")));
            }
            state.note_backend_failure(now);
        } else if reached {
            if let Some((since, beats)) = outage {
                note("scheduler.backend_restored", &format!(
                    "the network answers again after {beats} failed beat(s) over {}",
                    human_duration(now.saturating_sub(since))));
            }
            state.clear_backend_failure();
        }
    }

    // --- 2.5 re-send an evicted broadcasting tx (audit F3): a tx that left the mempool
    // (eviction under pressure, a node that never propagated it) had no path back onto the
    // network — its input stayed claimed and the plan could never finish. The SAME signed
    // hex is re-sent (never a fee replacement — that would contradict the privacy model)
    // with capped exponential backoff, at most one per beat, and only on a beat that sent
    // no new tx (the one-broadcast-per-beat privacy cadence covers re-sends too).
    if !plan_completed && !sent_this_beat && !watch.broadcasting.is_empty() {
        if let Err(e) = rebroadcast_evicted(state, plan_id, now) {
            out.problems.push(format!("re-broadcast step: {e}"));
        }
    }

    // --- 2.75 plan completion (happy path): every tx confirmed AT DEPTH → verify the
    // outcome against the chain (audit F5: a fresh source re-scan must show the migrated
    // coins gone and every txid anchored at depth in the verified chain, its stored signed
    // bytes paying exactly the planned outputs — D75) → only then mark the
    // plan completed so it reads as archived history everywhere (the generate gate, this
    // beat's gather, the UI's "funds are on the destination" claim). The completion flip
    // itself happens INSIDE `verify_plan_completion`'s vault-checked write phase (R1):
    // flipping it here, under a fresh guard by bare plan id, could archive a different
    // vault's plan if the vault switched while the verification's network phase ran.
    if !plan_completed {
        let all_confirmed = {
            let store = state.store_guard().map_err(|e| e.message)?;
            plan_all_confirmed(&store, plan_id)
        };
        if all_confirmed {
            match verify_plan_completion(state, plan_id) {
                Ok(true) => out.verification = Some(true),
                Ok(false) => out.verification = Some(false), // recorded on the plan row + event; re-checked next beat
                Err(e) => {
                    tracing::warn!(plan_id, error = %redact_for_log(&e), "completion verification could not run this beat");
                    out.problems.push(format!("completion verification: {e}"));
                }
            }
        }
    }

    // --- 3. flag expired signed txs (window lapsed, never broadcast) ---
    // After the catch-up above this only ever finds rows the re-anchor could not touch (a
    // lease still resolving, or a row that changed under the beat); surface them so a
    // stalled migration is visible in the audit trail instead of looking like healthy idle.
    let store = state.store_guard().map_err(|e| e.message)?;
    let engine = Engine::new(&store);
    let expired = engine
        .expired_signed(plan_id, now)
        .map_err(|e| e.to_string())?;
    if !expired.is_empty() {
        let detail = format!("ids={expired:?}");
        let already = store
            .conn()
            .query_row(
                "SELECT count(*) FROM events WHERE kind='scheduler.expired_signed' AND detail=?1",
                [&detail],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0);
        if already == 0 {
            log(&store, "scheduler.expired_signed", &detail);
        }
        tracing::warn!(ids = ?expired, "signed txs past their broadcast window — the next beat re-anchors them (or re-schedule from the UI)");
    }

    // --- 3.5 release claims the confirm-pass prune missed (audit §7 note 18): a crash
    // right after mark_confirmed left the confirmed tx's input rows claimed forever,
    // because the live-set prune only ran on a beat where a confirmation landed. This
    // reconcile needs NO network — a confirmed tx (txid matched to a block) has consumed
    // its inputs by definition — and is idempotent, so re-running it every beat makes the
    // release crash-safe by construction.
    prune_confirmed_inputs(&store);

    // --- 4. prune the audit trail (unbounded growth otherwise; encrypted at rest, so this
    // is hygiene not confidentiality): keep the newest EVENTS_KEEP events; drop PSBT blobs
    // of txs confirmed more than PSBT_GRACE_SECS ago (the tx itself is on-chain forever).
    prune_audit_trail(&store);

    Ok(out)
}

/// The rows one confirm pass watches, by the state they were read in.
#[derive(Debug, Default)]
pub(crate) struct WatchLists {
    pub broadcasting: Vec<i64>,
    pub confirming: Vec<i64>,
    pub conflicted: Vec<i64>,
    /// Rows in a pre-broadcast state that carry the exposure marker (M1 / F06), with the
    /// state each was read in — watched for OUR txid in a block.
    pub exposed: Vec<(i64, TxState)>,
    /// D101: CONFIRMED rows fewer than [`SETTLED_WATCH_BLOCKS`] blocks deep —
    /// `(id, txid, confirmed_height, confirmed_block_hash)` — re-checked against the
    /// verified chain until they are. Confirmed at one block (D96) is final for the
    /// state machine (the plan completes, inputs are pruned, labels export on it); this
    /// watch REPORTS a block that left the chain (`tx.reorg_suspected`) and a
    /// transaction seen again in a new one (`tx.reconfirmed`) — it changes no state.
    pub settled: Vec<(i64, String, u32, String)>,
}

/// How many blocks a confirmed transaction stays watched for a reorg (D101) — the depth
/// the network default was before D96.
pub(crate) const SETTLED_WATCH_BLOCKS: u32 = 6;

impl WatchLists {
    fn is_empty(&self) -> bool {
        self.broadcasting.is_empty()
            && self.confirming.is_empty()
            && self.conflicted.is_empty()
            && self.exposed.is_empty()
            && self.settled.is_empty()
    }
    /// Every watched id with the state it was read in.
    fn iter(&self) -> impl Iterator<Item = (i64, TxState)> + '_ {
        self.broadcasting
            .iter()
            .map(|&id| (id, TxState::Broadcasting))
            .chain(self.confirming.iter().map(|&id| (id, TxState::Confirming)))
            .chain(self.conflicted.iter().map(|&id| (id, TxState::Conflicted)))
            .chain(self.exposed.iter().copied())
    }
}

/// How the catch-up is being run: the heartbeat (grace + wake jitter scale with the
/// interval) or the manual tick (a fixed grace, no jitter — the click must send something).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct CatchUpMode {
    /// A window that opened within this many seconds is merely DUE, not missed: with the
    /// heartbeat running it would be sent on this very beat. Only windows older than the
    /// grace (opened before the previous beat could have seen them) count as a backlog.
    pub grace_secs: u64,
    /// `Some((mean, cap))` = exponential wake jitter before the first re-anchored window.
    pub wake_jitter: Option<(f64, i64)>,
}

impl CatchUpMode {
    /// The heartbeat: grace = the longest gap the randomized beat can draw (1.5 intervals —
    /// a window that opened within it may simply have been waiting for this beat); jitter
    /// mean = 5 intervals (10 s … 5 min), cap = 30 intervals (1 … 30 min) — at the default
    /// 60 s beat that is mean 5 min / cap 30 min, a modest decoupling of the first send from
    /// the wake/boot instant (the ISP/guard see Tor traffic resume regardless); a 2 s dev
    /// beat re-anchors within seconds.
    pub fn beat(interval: Duration) -> Self {
        let secs = interval.as_secs().max(1);
        CatchUpMode {
            grace_secs: max_beat_gap(Duration::from_secs(secs)).as_secs().max(1),
            wake_jitter: Some((
                (5 * secs).clamp(10, 300) as f64,
                (30 * secs).clamp(60, 1800) as i64,
            )),
        }
    }
    /// The manual tick: the default heartbeat's longest gap (90 s) of grace, no jitter.
    pub const MANUAL: CatchUpMode = CatchUpMode { grace_secs: 90, wake_jitter: None };
}

/// One exponential draw (`-ln(U) * mean`): the same Poisson-process approximation the planner
/// uses for inter-tx gaps — uniform draws would be a cadence fingerprint of their own.
pub(crate) fn exp_draw<R: rand::Rng>(mean: f64, rng: &mut R) -> f64 {
    let u: f64 = rng.gen_range(0.0001..1.0);
    -u.ln() * mean
}

/// What one schedule re-anchor did (audit F6 / §5 gap 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CatchUp {
    /// Signed rows whose windows were moved.
    pub shifted: usize,
    /// Rows whose window had opened unsent (before the shift).
    pub overdue: usize,
    /// Rows whose window had fully lapsed (before the shift).
    pub expired: usize,
    /// Seconds every window moved forward.
    pub delta_secs: i64,
    /// Unix time the earliest re-anchored window now opens.
    pub first_opens_at: i64,
}

/// Re-anchor the remaining signed schedule when it has fallen behind, preserving spacing.
///
/// Trigger: two or more signed (un-leased) windows opened unsent more than `mode.grace_secs`
/// ago (a window that opened within the current beat interval is simply due — the beat
/// sends it), or at least one window has fully lapsed. Both mean nothing could be sent when
/// the windows opened — the heartbeat was not there (sleep, a stopped process, late signing)
/// or it was there and its chain backend was unreachable (`backend`, from the beats' own
/// failed network phases) — and draining them at beat cadence would burst. The whole remaining `signed` set of the plan moves forward by
/// ONE delta so that its earliest window opens at `now` (+ the mode's exponential wake
/// jitter; the manual tick has none so the click sends one) — every inter-window gap and the
/// plan order survive unchanged; not-yet-due windows move too, so the gap between the last
/// overdue and the first future window is preserved rather than compressed. Leased rows (an
/// in-flight or crash-resolving send) are left alone, and while the plan has one the catch-up
/// waits: once it goes out, [`keep_gap_after_late_send`] moves the waiting sends from that
/// moment (D133). One all-or-nothing write, each row CASed on its
/// old bounds. Returns `None` when the schedule is not behind (or a row changed under it). Logs `scheduler.catch_up`.
pub(crate) fn catch_up_schedule(
    store: &store::Store,
    plan_id: i64,
    now: u64,
    mode: CatchUpMode,
    downtime: Option<u64>,
    backend: Option<(u64, u32)>,
) -> Option<CatchUp> {
    let engine = Engine::new(store);
    // The waiting-sends module decides: never for an un-started plan (D55: Start anchors
    // it), never counting a send going out or a stopped one; the rows are every waiting
    // send, earliest window first (the same rows Start shifts).
    let Behind { rows, overdue, expired } = match engine.behind(plan_id, now, mode.grace_secs) {
        Ok(behind) => behind?,
        Err(e) => {
            tracing::warn!(plan_id, error = %e, "catch-up skipped: could not read whether the plan is behind");
            return None;
        }
    };
    let now_i = now as i64;
    let t0 = rows.first()?.not_before;
    let jitter = match mode.wake_jitter {
        Some((mean, cap)) => (exp_draw(mean, &mut rand::thread_rng()) as i64).clamp(0, cap),
        None => 0,
    };
    let delta = now_i + jitter - t0;
    if delta <= 0 {
        return None;
    }
    // The waiting-sends module's one window write: each row CASed on identity + `signed` +
    // its old bounds, all or nothing (a row that changed under the beat moves nothing).
    let moves: Vec<WindowMove> = rows.iter().map(|r| WindowMove::shift(r, delta)).collect();
    let shifted = match engine.move_windows(plan_id, &moves) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(plan_id, error = %e, "catch-up skipped: the windows were not moved (nothing written)");
            return None;
        }
    };
    let first_opens_at = t0 + delta;
    let cu = CatchUp { shifted, overdue, expired, delta_secs: delta, first_opens_at };
    // Name the real cause: the loop's own sleep/stall measurement first; then the beats
    // that ran but could not reach the chain backend (an electrs restart on the box looks
    // exactly like this, and blaming the heartbeat for it misleads the operator); only
    // then the generic "nobody was here" (restart, or signing after the clock started).
    let why = match (downtime, backend) {
        (Some(gap), _) => format!("the app was not running for {}", human_duration(gap)),
        (None, Some((since, beats))) => format!(
            "the heartbeat kept running but the chain backend was unreachable — {beats} beat(s) \
             over {} could not broadcast (the Electrum server or Tor was down)",
            human_duration((now_i - since as i64).max(0) as u64)),
        (None, None) => "the heartbeat was not there when they opened (sleep, restart, or signing \
                 after the plan's clock started)".to_string(),
    };
    log(store, "scheduler.catch_up", &format!(
        "plan_id={plan_id} re-anchored {shifted} signed window(s): {overdue} had opened unsent \
         ({expired} fully lapsed) — {why}. Instead of draining them one per beat, the whole \
         remaining schedule moved forward by {} (spacing and order preserved); the first \
         window now opens at {first_opens_at} (in {})",
        human_duration(delta as u64), human_duration((first_opens_at - now_i).max(0) as u64)));
    tracing::info!(plan_id, shifted, overdue, expired, delta_secs = delta,
        "schedule re-anchored after a gap — spacing preserved, no burst");
    Some(cu)
}

/// D133: how long after its send window opened a send may go out and still be on time — the
/// catch-up's grace: the heartbeat's when it runs, else the manual tick's.
fn late_send_grace_secs(state: &AppState) -> u64 {
    match state.scheduler_interval_secs() {
        Some(secs) => CatchUpMode::beat(Duration::from_secs(secs)).grace_secs,
        None => CatchUpMode::MANUAL.grace_secs,
    }
}

/// D133: after send `id` went out at `sent_at`, keep the planned gap behind it — a late send
/// moves every waiting send later by its lateness ([`Engine::keep_gap_after_send`]); no
/// window is drawn again. Logs `scheduler.late_send_gap_kept` with the count and the delta,
/// never a send time.
fn keep_gap_after_late_send(store: &store::Store, engine: &Engine, plan_id: i64, id: i64, sent_at: u64, grace_secs: u64) {
    match engine.keep_gap_after_send(plan_id, id, sent_at, grace_secs, STALE_LEASE_SECS) {
        Ok(Some(engine::GapKept { shifted, late_secs })) => {
            let late = human_duration(late_secs as u64);
            log(store, "scheduler.late_send_gap_kept", &format!(
                "plan_id={plan_id} id={id} went out {late} after its send window opened; {shifted} send(s) still to \
                 go out moved later by the same {late}, so the next one keeps its planned gap after this send (no \
                 window drawn again)"));
            tracing::info!(plan_id, id, shifted, late_secs, "late send: waiting sends moved later by its lateness — planned gap kept");
        }
        Ok(None) => {}
        Err(e) => tracing::warn!(plan_id, id, error = %e, "late send: the waiting sends were not moved (nothing written)"),
    }
}

/// `3h 12m` / `45s` — for event text.
pub(crate) fn human_duration(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86_400, (secs % 86_400) / 3600, (secs % 3600) / 60, secs % 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, _) => format!("{m}m {s}s"),
        (0, _, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h"),
    }
}

/// Redact a network/server error before it reaches the process log (post-remediation
/// M7): the vault's events table keeps the full text (encrypted at rest); the journal —
/// persistent and world-readable on some hosts — gets any hex run of 40+ characters
/// collapsed (an Electrum rejection can echo the raw transaction back), any bech32 address
/// (`bc1…`/`tb1…`/`bcrt1…`) and any base58 address-shaped token collapsed (R7: an error
/// that names a destination address used to pass through every redacted site untouched),
/// and the rest cut to a bounded length. Never fed back into decisions; logging only.
pub(crate) fn redact_for_log(s: &str) -> String {
    const MAX: usize = 160;
    const HEX_RUN: usize = 40;
    let mut out = String::with_capacity(s.len().min(MAX + 24));
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= HEX_RUN && run.chars().all(|c| c.is_ascii_hexdigit()) {
            out.push_str(&format!("<hex:{} chars>", run.len()));
        } else if looks_like_bech32_address(run) || looks_like_base58_address(run) {
            out.push_str("<address>");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    if out.chars().count() > MAX {
        let cut: String = out.chars().take(MAX).collect();
        format!("{cut}…")
    } else {
        out
    }
}

/// A bech32/bech32m address of any network this tool runs on: a known human-readable part,
/// the `1` separator, then ≥ 6 data characters from the bech32 alphabet (real addresses are
/// 42–62 characters; the floor only has to exclude ordinary words).
pub(crate) fn looks_like_bech32_address(token: &str) -> bool {
    const HRPS: [&str; 3] = ["bc1", "tb1", "bcrt1"];
    let lower = token.to_ascii_lowercase();
    let Some(hrp) = HRPS.iter().find(|h| lower.starts_with(*h)) else { return false };
    let data = &lower[hrp.len()..];
    data.len() >= 26 && data.chars().all(|c| "qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(c))
}

/// A legacy (base58check) address shape: 26–35 characters from the base58 alphabet starting
/// with `1`/`3` (mainnet) or `m`/`n`/`2` (test networks). Over-matching an odd token is the
/// conservative direction for a log line.
pub(crate) fn looks_like_base58_address(token: &str) -> bool {
    const ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    (26..=35).contains(&token.len())
        && token.starts_with(['1', '3', 'm', 'n', '2'])
        && token.chars().all(|c| ALPHABET.contains(c))
}

/// The identity decision a broadcast path takes BEFORE it leases anything.
pub(crate) enum Rotation {
    /// Go ahead and connect (the note says whether/why a rotation happened).
    Proceed(chain::IdentityInfo),
    /// Do not send: rotation was configured, failed, and the network policy is to hold.
    Held(String),
}

/// Rotate the Tor identity for a broadcast, apply the per-network failure policy, and record
/// the outcome for the UI (audit §7 notes 55/56).
///
/// - No control port (regtest/clearnet backends, or a Tor backend without `--tor-control`):
///   proceed, but the note states plainly that this broadcast shares one Tor identity with
///   every other one. Surfaced — never refused: rotation is a strict improvement, not the
///   core mechanism (the guard persists anyway, see privacy-model.md), and StartOS cannot
///   offer a control port at all.
/// - NEWNYM ok / rate-limited: proceed.
/// - Failure: **mainnet holds the send** (the user configured rotation; a silent downgrade
///   is the one outcome the comment in the old code promised would not happen and did) —
///   the leases are never taken, the tx stays due, the next beat retries. Test networks
///   proceed un-rotated. Both record the failure and log `chain.rotation_failed` on the
///   transition into failure (and `chain.rotation_restored` on the way out), not per beat.
fn rotate_for_broadcast(state: &Arc<AppState>) -> Result<Rotation, String> {
    // The BROADCAST backend (D60): the separate broadcast server when one is configured,
    // else the node — rotation and isolation are properties of the connection that sends.
    let backend = state.broadcast_backend().map_err(|e| e.message)?;
    let network = state.network();
    let now = now_unix();
    // Every Tor broadcast connection is stream-isolated (fresh SOCKS5 credentials → its own
    // circuit), whether or not a control port adds a NEWNYM on top.
    let isolated = backend.socks5().is_some();
    let Some(control) = backend.control() else {
        let note = if isolated {
            "identity rotation OFF (no --tor-control): each broadcast still opens its own Tor \
             circuit (SOCKS stream isolation — a new circuit, the same guard), but no NEWNYM \
             is signalled"
        } else {
            "no rotation (not a Tor backend)"
        };
        state.record_rotation(crate::state::RotationAttempt {
            at: now, configured: false, rotated: false, failed: false, held: false, isolated, note: note.into(),
        });
        return Ok(Rotation::Proceed(chain::IdentityInfo { rotated: false, circuit_note: note.into() }));
    };
    let prev = state.last_rotation();
    let (attempt, decision) = match chain::rotate_identity(control) {
        Ok(chain::NewnymOutcome::Rotated) => {
            let note = "newnym ok (new exit) + isolated stream".to_string();
            (crate::state::RotationAttempt {
                at: now, configured: true, rotated: true, failed: false, held: false, isolated, note: note.clone(),
            }, Rotation::Proceed(chain::IdentityInfo { rotated: true, circuit_note: note }))
        }
        Ok(chain::NewnymOutcome::ReusedRateLimited) => {
            let note = "NEWNYM rate-limited (no new exit this beat); the stream is still isolated".to_string();
            (crate::state::RotationAttempt {
                at: now, configured: true, rotated: false, failed: false, held: false, isolated, note: note.clone(),
            }, Rotation::Proceed(chain::IdentityInfo { rotated: false, circuit_note: note }))
        }
        Err(e) => {
            let hold = matches!(network, wallet::Network::Bitcoin);
            let note = if hold {
                format!(
                    "identity rotation FAILED ({e}) — mainnet broadcast HELD, nothing was sent \
                     un-rotated. Fix the Tor control port at {}, or restart without \
                     --tor-control to accept broadcasts that share one Tor identity",
                    control.control_addr)
            } else {
                format!(
                    "identity rotation FAILED ({e}) — proceeding WITHOUT rotation because \
                     {network:?} is not mainnet; on mainnet this broadcast would be held")
            };
            tracing::error!(error = %e, held = hold, "tor identity rotation failed");
            (crate::state::RotationAttempt {
                at: now, configured: true, rotated: false, failed: true, held: hold, isolated, note: note.clone(),
            }, if hold { Rotation::Held(note) } else {
                Rotation::Proceed(chain::IdentityInfo { rotated: false, circuit_note: note })
            })
        }
    };
    // Log transitions only (a persistent failure would otherwise write one event per beat).
    let was_failed = prev.as_ref().map(|p| p.failed).unwrap_or(false);
    if attempt.failed && (!was_failed || prev.as_ref().map(|p| p.note != attempt.note).unwrap_or(true)) {
        if let Ok(store) = state.store_guard() {
            log(&store, "chain.rotation_failed", &attempt.note);
        }
    } else if !attempt.failed && was_failed {
        if let Ok(store) = state.store_guard() {
            log(&store, "chain.rotation_restored", &format!("identity rotation works again: {}", attempt.note));
        }
    }
    state.record_rotation(attempt);
    Ok(decision)
}

/// Seconds before an unresolved broadcast lease counts as STALE (a crash or interrupted
/// pass left it): long enough that a live Tor send can finish, short enough that a crashed
/// send does not block its tx — or a plan reset — for long. Younger leases are simply
/// in-flight: their tx is not due, and reset refuses while they exist.
pub(crate) const STALE_LEASE_SECS: u64 = 600;

/// D108: the re-send look — asking a server whether it still holds a broadcasting tx, and
/// re-sending the SAME signed bytes when it does not — comes after a random delay, never on
/// a ladder (audit H-9: the old 600·2^k s rungs, capped at a day, were a product fingerprint
/// readable from the first send, and a stuck tx reached every pool server). After a HAND-OFF
/// to one server (the send, a re-send, a failed re-send, a look no server answered) the next
/// look is SHORT — 30 min to 3 h (D116: LONG after two refused re-sends in a row) — because one server may have taken the tx without relaying
/// it (Bitcoin Core relays its own transactions to many peers; longship hands each to one).
/// After a look that found the tx still held it is LONG — 12 to 36 h, Core's resubmission
/// interval.
pub(crate) const RESEND_SHORT_SECS: (i64, i64) = (30 * 60, 3 * 3600);
pub(crate) const RESEND_LONG_SECS: (i64, i64) = (12 * 3600, 36 * 3600);
/// D108: the most distinct pool servers one transaction is ever shown to — its send, its
/// re-sends and the looks asking about it. Once three have seen it, every later look and
/// re-send stays within those three.
pub(crate) const RESEND_MAX_SERVERS: usize = 3;
/// D108: after this many re-sends that the network took back (the tx left the mempool and
/// came back, each time) — or refused (D116: a refusal is the plainest "fee below what nodes
/// keep") — the tx is reported stuck — once.
pub(crate) const RESEND_STUCK_AFTER: i64 = 3;
/// D116: after this many refused re-sends IN A ROW the next look waits the LONG window: a
/// refusal means the server did not take the tx, so the short "maybe it took it without
/// relaying" wait has no reason, and repeating it every few hours for weeks is itself a
/// fingerprint.
pub(crate) const RESEND_REFUSED_LONG_AFTER: i64 = 2;
/// D116: capped looks in a row that none of the tx's servers answered before
/// `tx.resend_blocked` is reported (at once when they are gone from the pool).
pub(crate) const RESEND_BLOCKED_AFTER: i64 = 3;
/// D116: report `tx.resend_blocked` for this failed capped look? Once; at once when the
/// capped servers are gone from the pool, after [`RESEND_BLOCKED_AFTER`] silent looks in a
/// row when they are only not answering.
fn resend_blocked(capped: bool, history: &ResendHistory, connect_error: &str) -> bool {
    capped
        && !history.blocked_reported
        && (connect_error.starts_with(NONE_OF_THE_CAPPED_IN_POOL)
            || history.unreachable_in_a_row + 1 >= RESEND_BLOCKED_AFTER)
}

/// The start of [`broadcast_service`]'s error when the cap leaves no server in the pool.
const NONE_OF_THE_CAPPED_IN_POOL: &str = "none of the server(s) this transaction was already shown to is in the pool";

/// D108: the delay before the next re-send look, drawn uniformly from the short or the long
/// window. Keyed by the vault's secret (`vault_uuid`, never public), the txid and the basis
/// (the time of the last contact): the same on every beat and across restarts, so the look
/// is a fixed random moment rather than a hazard re-rolled per beat, and unpredictable to
/// anyone without the vault — they see the txid and the times, not the key.
pub(crate) fn resend_delay_secs(secret: &str, key: &str, basis: i64, short: bool) -> i64 {
    use bdk_wallet::bitcoin::hashes::{sha256, Hash};
    // Kept as `seedmig-resend:` on purpose: this hash is recomputed across restarts from
    // persisted `vault_uuid`, `txid`, and `basis`, so changing the prefix would shift the
    // next re-send look time for any transaction already broadcasting across an upgrade.
    let h = sha256::Hash::hash(format!("seedmig-resend:{secret}:{key}:{basis}:{short}").as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&h.as_byte_array()[..8]);
    let x = u64::from_le_bytes(first);
    let (lo, hi) = if short { RESEND_SHORT_SECS } else { RESEND_LONG_SECS };
    lo + (x % ((hi - lo + 1) as u64)) as i64
}

/// D108: what the trail says about one tx's re-send process: the kind of the latest
/// contact (`tx.broadcast` included — a fresh send restarts the cycle), every server its
/// sends, re-sends and looks went to, how many re-sends the network took, and whether the
/// stuck report was already written. Read from the events, where the route of every
/// contact is already recorded (`via=`); the trail keeps the newest `EVENTS_KEEP` rows, so
/// a very long, chatty run can forget an old contact and let the server set grow past the
/// cap — a documented limit, not a fund risk.
pub(crate) struct ResendHistory {
    pub(crate) last_kind: Option<String>,
    pub(crate) servers: std::collections::BTreeSet<String>,
    pub(crate) resends_taken: i64,
    /// D116: re-sends a server refused, in all and since the last send / re-send / look.
    pub(crate) resends_refused: i64,
    pub(crate) refused_in_a_row: i64,
    /// D116: looks no server answered since the last answered contact.
    pub(crate) unreachable_in_a_row: i64,
    pub(crate) stuck_reported: bool,
    /// D116: `tx.resend_blocked` already written (the capped servers are all gone).
    pub(crate) blocked_reported: bool,
}

impl ResendHistory {
    /// Short after a hand-off (or nothing since the send); long after "still held", and
    /// after [`RESEND_REFUSED_LONG_AFTER`] refusals in a row (D116).
    pub(crate) fn next_look_is_short(&self) -> bool {
        self.last_kind.as_deref() != Some("tx.mempool_check") && self.refused_in_a_row < RESEND_REFUSED_LONG_AFTER
    }

    /// What counts toward the one-time stuck report: re-sends the network took back, and
    /// re-sends it refused (D116).
    pub(crate) fn stuck_count(&self) -> i64 {
        self.resends_taken + self.resends_refused
    }
}

pub(crate) fn resend_history(store: &store::Store, id: i64) -> ResendHistory {
    let mut h = ResendHistory {
        last_kind: None, servers: Default::default(), resends_taken: 0, resends_refused: 0,
        refused_in_a_row: 0, unreachable_in_a_row: 0, stuck_reported: false, blocked_reported: false,
    };
    // Every contact that showed a server this tx counts toward the cap — the relay-floor
    // hold and a look that failed after the request went out included (D116: they used to
    // be left out, so a tx could be shown to more servers than the cap allows).
    let Ok(mut stmt) = store.conn().prepare(
        "SELECT kind, detail FROM events
         WHERE kind IN ('tx.broadcast', 'tx.rebroadcast', 'tx.rebroadcast_failed', 'tx.mempool_check',
                        'tx.resend_unreachable', 'tx.stuck', 'tx.resend_blocked',
                        'chain.broadcast_server_relay_floor')
           AND detail LIKE 'id=' || ?1 || ' %'
         ORDER BY id",
    ) else {
        return h;
    };
    let rows = stmt.query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)));
    for (kind, detail) in rows.into_iter().flatten().flatten() {
        if kind == "tx.stuck" {
            h.stuck_reported = true;
            continue;
        }
        if kind == "tx.resend_blocked" {
            h.blocked_reported = true;
            continue;
        }
        if let Some(via) = detail.split_whitespace().find_map(|t| t.strip_prefix("via=")) {
            h.servers.insert(via.to_string());
        }
        match kind.as_str() {
            "tx.rebroadcast" => {
                h.resends_taken += 1;
                h.refused_in_a_row = 0;
            }
            "tx.rebroadcast_failed" => {
                h.resends_refused += 1;
                h.refused_in_a_row += 1;
            }
            "tx.broadcast" | "tx.mempool_check" => h.refused_in_a_row = 0,
            _ => {}
        }
        if kind == "tx.resend_unreachable" {
            h.unreachable_in_a_row += 1;
        } else {
            h.unreachable_in_a_row = 0;
        }
        h.last_kind = Some(kind);
    }
    h
}

/// Mark `plan_id` completed when every one of its txs is confirmed (and it has at least
/// one). Idempotent; logs `plan.completed` exactly when the flip happens. Completion is
/// what lets the generate gate treat the plan as history (audit F3's mid-migration
/// deadlock exit — the partial-outcome variant goes through `/plan/complete`). Called
/// ONLY from [`verify_plan_completion`]'s vault-checked write phase, after the verdict
/// passed (audit F5; R1: the flip must land on the vault the verdict was computed for) —
/// this is the pure DB flip, not the verdict.
pub(crate) fn mark_plan_completed_if_done(store: &store::Store, plan_id: i64) {
    let changed = store
        .conn()
        .execute(
            "UPDATE plans SET status = 'completed'
             WHERE id = ?1 AND status != 'completed'
               AND EXISTS (SELECT 1 FROM planned_txs WHERE plan_id = ?1)
               AND NOT EXISTS (SELECT 1 FROM planned_txs WHERE plan_id = ?1 AND state != 'confirmed')",
            [plan_id],
        )
        .unwrap_or(0);
    if changed > 0 {
        log(store, "plan.completed", &format!("plan_id={plan_id} — every transaction confirmed"));
        tracing::info!(plan_id, "plan completed: every transaction confirmed");
    }
}

/// Release UTXO rows consumed by CONFIRMED planned txs (audit §7 note 18). No network, no
/// heuristics: a confirmed tx's inputs are provably spent, so their rows (claimed or not)
/// are stale. Runs every beat and at vault open; returns how many rows it deleted.
pub(crate) fn prune_confirmed_inputs(store: &store::Store) -> usize {
    // Cheap trigger: only sweep while some row is still claimed — the crash window this
    // heals always leaves the confirmed tx's inputs with spent_in_plan = 1.
    let claimed: i64 = store
        .conn()
        .query_row("SELECT count(*) FROM utxos WHERE spent_in_plan = 1", [], |r| r.get(0))
        .unwrap_or(0);
    if claimed == 0 {
        return 0;
    }
    let specs: Vec<String> = store
        .conn()
        .prepare("SELECT spec FROM planned_txs WHERE state = 'confirmed'")
        .and_then(|mut s| {
            s.query_map([], |r| r.get(0)).map(|rows| rows.filter_map(|r| r.ok()).collect())
        })
        .unwrap_or_default();
    let mut deleted = 0usize;
    for spec in &specs {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(spec) else { continue };
        for op in v["inputs"].as_array().cloned().unwrap_or_default() {
            let Some(op) = op.as_str() else { continue };
            deleted += store
                .conn()
                .execute("DELETE FROM utxos WHERE outpoint = ?1", [op])
                .unwrap_or(0);
        }
    }
    if deleted > 0 {
        log(store, "engine.spent_inputs_pruned",
            &format!("released {deleted} utxo row(s) consumed by confirmed txs"));
        tracing::info!(deleted, "released utxo rows consumed by confirmed txs");
    }
    deleted
}

/// Process-wide broadcast pacing (post-remediation M4). Under the store lock — so the check
/// and the in-flight claim are atomic with respect to every other pass — decide whether a
/// send may be attempted `now`: not within one pace interval of the last attempt by ANY
/// caller (heartbeat, manual tick, re-broadcast; the in-memory time and the vault's
/// persisted one, whichever is later), and not while another pass is between its check
/// and its record. On success the in-flight slot is CLAIMED and the returned guard releases
/// it on drop. `Err((wait_secs, reason))` names why not (`wait_secs == 0` = another pass is
/// running right now).
fn claim_broadcast_slot<'a>(
    state: &'a Arc<AppState>,
    store: &store::Store,
    now: u64,
) -> std::result::Result<PassGuard<'a>, (u64, String)> {
    // Exclusion first: a pass already between its check and its record is the more
    // precise answer than "wait N s" (its send may be what set the clock).
    if !state.try_begin_broadcast_pass() {
        return Err((0, "another broadcast pass is already running (a heartbeat or a manual \
                        tick is between its check and its record) — wait for it to finish".into()));
    }
    let guard = PassGuard(state);
    let pace = state.broadcast_pace_secs();
    if pace > 0 {
        if let Some(last) = last_send_at(state, store) {
            if now < last.saturating_add(pace) {
                let wait = last.saturating_add(pace) - now;
                drop(guard); // releases the slot: nothing was attempted
                return Err((wait, format!(
                    "wait {wait} s — one broadcast per {pace} s (the shortest heartbeat gap), \
                     whoever sends (the heartbeat, a manual tick or a re-broadcast); the last \
                     one went out {} s ago",
                    now.saturating_sub(last))));
            }
        }
    }
    Ok(guard)
}

/// When a broadcast path last handed a transaction to the network: the later of the
/// process-wide clock and the vault's persisted one (M4). Read BEFORE a pass's own
/// send attempt (its pace gate), it is the previous send — what the pace is measured against and
/// what a send's audit event reports as `since_prev_send` (D92).
fn last_send_at(state: &AppState, store: &store::Store) -> Option<u64> {
    let persisted = store
        .get_setting(crate::state::setting_keys::LAST_BROADCAST_AT)
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<u64>().ok());
    match (state.last_broadcast_at(), persisted) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

/// The part of a send's audit event that is not the route (D92): how long after the
/// previous send (by any caller) it went, the window it was scheduled in, what triggered
/// the pass and how many attempts had failed before. `key=value` tokens like the route's.
fn send_context_fields(store: &store::Store, id: i64, now: u64, prev_send_at: Option<u64>, trigger: &str) -> String {
    let row = store.conn().query_row(
        "SELECT not_before, not_after, broadcast_failures FROM planned_txs WHERE id = ?1",
        [id],
        |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, i64>(2)?)),
    );
    let (window, failures) = match row {
        Ok((Some(nb), Some(na), f)) => (format!("{nb}..{na}"), f),
        Ok((_, _, f)) => ("none".to_string(), f),
        Err(_) => ("none".to_string(), 0),
    };
    let gap = prev_send_at
        .map(|t| now.saturating_sub(t).to_string())
        .unwrap_or_else(|| "none".into());
    format!("sent_at={now} since_prev_send={gap} window={window} trigger={trigger} failures_before={failures}")
}

/// Releases the process-wide broadcast-pass slot on drop (every exit of a pass, including
/// `?` and panics caught by the loop).
struct PassGuard<'a>(&'a Arc<AppState>);

impl Drop for PassGuard<'_> {
    fn drop(&mut self) {
        self.0.end_broadcast_pass();
    }
}

/// One re-broadcast attempt (audit F3): pick the single most-overdue `broadcasting` tx of
/// the plan whose backoff has elapsed, ask the server whether its txid is still known, and
/// if it is NOT (evicted / never propagated) re-send the SAME signed raw hex on a fresh
/// circuit. Also heals a legacy NULL-txid `broadcasting` row by recomputing the txid from
/// its signed blob. All writes CAS on identity + vault UUID (audit N3/F2). Paced like every
/// other send (M4).
fn rebroadcast_evicted(state: &Arc<AppState>, plan_id: i64, now: u64) -> Result<(), String> {
    struct Candidate {
        id: i64,
        txid: Option<String>,
        raw: String,
        identity: String,
        attempts: i64,
        history: ResendHistory,
        fee_sats: Option<u64>,
    }
    // Read phase (short lock): the first broadcasting row with a signed blob whose look is
    // due (D108: a random moment after its last contact — short after a hand-off, long after
    // a look that found it held), and the process-wide send slot (a re-send is a broadcast:
    // same pace, same exclusion).
    let (vault_uuid, generation, cand, prev_send_at, _slot) = {
        let store = state.store_guard().map_err(|e| e.message)?;
        let vault_uuid = store.vault_uuid().map_err(|e| e.to_string())?;
        let generation = state.generation();
        let prev_send_at = last_send_at(state, &store);
        let mut stmt = store
            .conn()
            .prepare(
                "SELECT p.id, p.txid, p.identity, p.rebroadcast_count,
                        COALESCE(p.last_rebroadcast_ts, p.updated_at),
                        (SELECT psbt_base64 FROM psbts WHERE planned_tx_id = p.id
                          AND kind='signed' ORDER BY id DESC LIMIT 1)
                 FROM planned_txs p WHERE p.plan_id = ?1 AND p.state = 'broadcasting'
                 ORDER BY COALESCE(p.last_rebroadcast_ts, p.updated_at)",
            )
            .map_err(|e| e.to_string())?;
        type Row = (i64, Option<String>, String, i64, i64, Option<String>);
        let rows: Vec<Row> = stmt
            .query_map([plan_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok())
            .collect();
        let cand = rows.into_iter().find_map(|(id, txid, identity, attempts, basis, raw)| {
            let raw = raw?;
            let history = resend_history(&store, id);
            // Short after a hand-off (or nothing since the send), long after "still held"
            // and after refusals in a row (D116).
            let short = history.next_look_is_short();
            let key = txid.clone().unwrap_or_else(|| id.to_string());
            let due = now as i64 >= basis.saturating_add(resend_delay_secs(&vault_uuid, &key, basis, short));
            due.then(|| Candidate { id, txid, raw, identity, attempts, history, fee_sats: planned_fee_sats(&store, id) })
        });
        if cand.is_none() {
            return Ok(());
        }
        let slot = match claim_broadcast_slot(state, &store, now) {
            Ok(g) => g,
            Err((wait, why)) => {
                tracing::debug!(wait_secs = wait, why = %why, "re-broadcast step deferred by the pace floor");
                return Ok(());
            }
        };
        (vault_uuid, generation, cand, prev_send_at, slot)
    };
    let Some(cand) = cand else { return Ok(()) };

    // The tx in hand is the authority on its own id — this also HEALS a legacy row whose
    // txid was lost to the pre-v8 non-atomic record (it was skipped by every pass forever).
    let tx: bdk_wallet::bitcoin::Transaction = hex::decode(&cand.raw)
        .map_err(|e| e.to_string())
        .and_then(|b| {
            bdk_wallet::bitcoin::consensus::encode::deserialize(&b).map_err(|e| e.to_string())
        })
        .map_err(|e| format!("rebroadcast tx {}: undecodable signed blob: {e}", cand.id))?;
    let txid = tx.compute_txid().to_string();
    if let Some(stored) = &cand.txid {
        if *stored != txid {
            tracing::warn!(tx = cand.id, stored = %stored, computed = %txid,
                "rebroadcast skipped: stored txid does not match the signed blob — investigate");
            return Ok(());
        }
    }

    // D108: once three pool servers have seen this tx, its looks and re-sends stay within
    // those three.
    let capped = state.broadcast_split() && cand.history.servers.len() >= RESEND_MAX_SERVERS;
    let only = capped.then_some(&cand.history.servers);

    // Network phase (no lock): is it still known to the server? Cross-checked against the
    // history of its own outputs (§7 note 58): one "unknown tx" answer alone never
    // triggers a re-send of something the server actually holds.
    // Rotate first (the mainnet hold applies here too — a re-send is a broadcast).
    let connected = match rotate_for_broadcast(state)? {
        Rotation::Proceed(_) => broadcast_service(state, only),
        Rotation::Held(note) => {
            tracing::warn!(tx = cand.id, note = %note, "re-broadcast held: identity rotation failed");
            return Ok(());
        }
    };
    let (svc, route) = match connected {
        Ok(c) => c,
        Err(e) => {
            // D108: no server to ask (the pool, or the three this tx was shown to, did not
            // answer). Not a beat failure and not a sign of a stuck tx: one note, and the
            // next look is a SHORT random delay away — never a retry every beat.
            let store = state.store_guard().map_err(|e| e.message)?;
            if store.vault_uuid().map_err(|e| e.to_string())? != vault_uuid {
                return Ok(());
            }
            let _ = store.conn().execute(
                "UPDATE planned_txs SET last_rebroadcast_ts = ?2
                 WHERE id = ?1 AND state = 'broadcasting' AND identity = ?3",
                rusqlite::params![cand.id, now as i64, cand.identity],
            );
            log(&store, "tx.resend_unreachable", &format!(
                "id={} txid={txid} {} — nothing asked, nothing sent; the next look is 30 min to 3 h away. {}",
                cand.id,
                if capped { format!("none of the {} servers this transaction was shown to answered", cand.history.servers.len()) }
                else { "no broadcast server answered".to_string() },
                redact_for_log(&e)));
            // D116: with the cap reached and none of its servers in the pool, the app has no
            // server it may use — say so once, as a problem, instead of only looping quietly.
            // Gone from the pool: at once. Not answering: after RESEND_BLOCKED_AFTER looks in
            // a row, so one bad hour of Tor is not reported as a problem.
            if resend_blocked(capped, &cand.history, &e) {
                log(&store, "tx.resend_blocked", &format!(
                    "id={} txid={txid} servers={} — this transaction was already shown to {} broadcast servers, the most \
                     one transaction is ever shown to, and none of them is in the pool or answers. The app will not \
                     show it to another server. If it stays unconfirmed: put one of those servers back in the pool \
                     (Connect → broadcast servers), or send the signed transaction yourself through a node you trust \
                     (Help → \"A transaction is stuck\")",
                    cand.id, cand.history.servers.len(), cand.history.servers.len()));
            }
            return Ok(());
        }
    };
    // D122: a server still catching up after a restart cannot say whether it holds the
    // transaction (it may not have seen the block it is in yet) — no look, no re-send, no
    // basis move; the next beat checks again.
    if let Some(behind) = svc.catching_up(state.network(), now) {
        note_catching_up(state, &vault_uuid, &route, now, Some(behind));
        if route.pool.is_some() {
            state.record_pool_health(&route.url, false);
            state.record_refusing_server(&route.url);
        }
        // Nothing was asked (only the tip), so nothing counts toward the D108 cap — but the
        // basis moves, as for an unreachable server (D116): the next look is a short random
        // delay away, never a new dial every beat.
        let store = state.store_guard().map_err(|e| e.message)?;
        if store.vault_uuid().map_err(|e| e.to_string())? == vault_uuid {
            let _ = store.conn().execute(
                "UPDATE planned_txs SET last_rebroadcast_ts = ?2
                 WHERE id = ?1 AND state = 'broadcasting' AND identity = ?3",
                rusqlite::params![cand.id, now as i64, cand.identity],
            );
        }
        return Ok(());
    }
    let newnym = newnym_token(state);
    let attempted;
    let outcome = match svc.known(&tx) {
        Ok(true) => {
            attempted = false;
            Ok(()) // still in mempool (or mined and the confirm pass will see it)
        }
        Ok(false) => {
            // D107/D108: a re-send is a send — a sub-1 sat/vB tx is not handed to a pool
            // server whose node would refuse it. Held: nothing marked, nothing written; the
            // next beat tries another server (this one goes last). Bounded per tx.
            if route.pool.is_some() {
                if let Some(rate) = cand.fee_sats.and_then(|fee| tx_feerate_sat_vb(fee, tx.vsize())) {
                    if rate < planner::FeeContext::LOW_MARKET_SAT_PER_VB && state.relay_floor_skips(cand.id) < RELAY_FLOOR_HOLDS_PER_TX {
                        if let Ok(floor) = svc.relay_fee() {
                            if floor > rate + planner::FeeContext::RATE_EPSILON_SAT_PER_VB {
                                let holds = state.note_relay_floor_skip(cand.id);
                                state.record_refusing_server(&route.url);
                                if let Ok(store) = state.store_guard() {
                                    if store.vault_uuid().ok().as_deref() == Some(vault_uuid.as_str()) {
                                        // `via=`: the look showed this server the txid — it
                                        // counts toward the D108 cap (D116).
                                        log(&store, "chain.broadcast_server_relay_floor", &format!(
                                            "id={} txid={txid} via={} relay_floor={} tx_rate={} holds={holds}/{RELAY_FLOOR_HOLDS_PER_TX} trigger=resend — NOT re-sent: this \
                                             server's node does not relay below {} sat/vB; nothing was exposed and the re-send goes \
                                             through another server",
                                            cand.id, route.server, fmt_sat_vb(floor), fmt_sat_vb(rate), fmt_sat_vb(floor)));
                                    }
                                }
                                return Ok(());
                            }
                        }
                    }
                }
            }
            attempted = true;
            // The pace clock ticks on the attempt, bound to the origin vault (M4). The look
            // above was the presence check: a refusal is taken as it is (no second look, no
            // warm-up hold — it counts toward the stuck report, D116).
            let cx = SendContext { state, vault_uuid: &vault_uuid, generation, now };
            match send_attempt(&cx, &route, svc.as_ref(), &tx, None, AfterRefusal::TakeAsRefused)? {
                None => return Ok(()),
                Some(SendResult::Sent) => Ok(()),
                Some(SendResult::Refused(e) | SendResult::NotReady(e) | SendResult::Unknown { send_error: e, .. }) => Err(e),
                // Never with TakeAsRefused (nothing is looked up after a refusal).
                Some(SendResult::AlreadyKnown) => Ok(()),
            }
        }
        Err(e) => {
            // Unknown — a transport failure proves nothing about the tx, so nothing is
            // re-sent (audit §7 note 26). But the request went out on a connected session,
            // so the server may have seen the txid: the contact is recorded with its route
            // (it counts toward the D108 cap) and the basis moves, so the next look is a
            // short random delay away — never a new server every beat (D116).
            let store = state.store_guard().map_err(|e| e.message)?;
            if store.vault_uuid().map_err(|e| e.to_string())? != vault_uuid {
                return Ok(());
            }
            let _ = store.conn().execute(
                "UPDATE planned_txs SET last_rebroadcast_ts = ?2
                 WHERE id = ?1 AND state = 'broadcasting' AND identity = ?3",
                rusqlite::params![cand.id, now as i64, cand.identity],
            );
            log(&store, "tx.resend_unreachable", &format!(
                "id={} txid={txid} {} — the server did not answer the look (it may have seen the txid); \
                 nothing sent; the next look is 30 min to 3 h away. {}",
                cand.id, route.fields(newnym), redact_for_log(&e.to_string())));
            return Ok(());
        }
    };

    // Write phase (short lock): CAS on identity + still-broadcasting, bound to the vault
    // the read came from.
    let store = state.store_guard().map_err(|e| e.message)?;
    if store.vault_uuid().map_err(|e| e.to_string())? != vault_uuid {
        tracing::error!(tx = cand.id, "rebroadcast result dropped: the open vault changed mid-pass");
        return Ok(());
    }
    // D108: `rebroadcast_count` counts re-send ATTEMPTS only — a look that finds the tx held
    // no longer resets it (it used to, which also wiped the Timeline's "re-sent N×"); the
    // basis moves to now either way.
    let write = |count: i64| {
        store.conn().execute(
            "UPDATE planned_txs SET rebroadcast_count = ?2, last_rebroadcast_ts = ?3, txid = ?4,
                    updated_at = strftime('%s','now')
             WHERE id = ?1 AND state = 'broadcasting' AND identity = ?5",
            rusqlite::params![cand.id, count, now as i64, txid, cand.identity],
        )
    };
    // D92: a re-send is a send — its event carries the same route and pace fields.
    let sent_fields = format!("{} {}", route.fields(newnym),
        send_context_fields(&store, cand.id, now, prev_send_at, "heartbeat_resend"));
    match (attempted, outcome) {
        (false, _) => {
            let _ = write(cand.attempts);
            // D93: asking a server about one of our transactions is a contact worth a
            // line of its own — it is the one thing a pool server learns besides a send.
            log(&store, "tx.mempool_check", &format!(
                "id={} txid={txid} result=still_known {} — asked whether the server still holds \
                 the transaction (it does; nothing was re-sent). The next look is 12 to 36 h \
                 away, until the transaction is in a block",
                cand.id, route.fields(newnym)));
        }
        (true, Ok(())) => {
            if write(cand.attempts + 1).unwrap_or(0) == 1 {
                state.clear_relay_floor_skips(cand.id);
                log(&store, "tx.rebroadcast", &format!(
                    "id={} txid={txid} attempt={} {sent_fields} — the transaction was no longer in the \
                     mempool (evicted or never propagated); the SAME signed transaction was \
                     re-sent on a fresh circuit. Fees are never changed; if it keeps being \
                     evicted the market rate has moved above its fee — see Help, \
                     \"A transaction is stuck\"",
                    cand.id, cand.attempts + 1));
                tracing::info!(tx = cand.id, txid = %txid, attempt = cand.attempts + 1,
                    "re-broadcast an evicted tx (same signed hex)");
                // D108: the network took it back again — after RESEND_STUCK_AFTER such
                // returns (or refusals, D116) the tx is reported stuck, once.
                report_stuck_once(&store, (cand.id, &cand.history, cand.fee_sats), &txid, &tx, "keeps leaving the mempool", route.private_broadcast);
            }
        }
        (true, Err(e)) => {
            let _ = write(cand.attempts + 1);
            log(&store, "tx.rebroadcast_failed", &format!(
                "id={} txid={txid} attempt={} {sent_fields} error={e}", cand.id, cand.attempts + 1));
            tracing::warn!(tx = cand.id, error = %redact_for_log(&e), "re-broadcast attempt failed (full text in the events table)");
            // D116: a refused re-send is the plainest sign the fee is below what nodes
            // keep — it counts toward the stuck report like a return does.
            report_stuck_once(&store, (cand.id, &cand.history, cand.fee_sats), &txid, &tx, "keeps being refused by the servers", route.private_broadcast);
        }
    }
    Ok(())
}

/// D108/D116: write `tx.stuck` once, when this re-send (a return or a refusal) brings the
/// tx's count to [`RESEND_STUCK_AFTER`].
fn report_stuck_once(
    store: &store::Store,
    (id, history, fee_sats): (i64, &ResendHistory, Option<u64>),
    txid: &str,
    tx: &bdk_wallet::bitcoin::Transaction,
    what: &str,
    private_broadcast: bool,
) {
    let count = history.stuck_count() + 1;
    if count < RESEND_STUCK_AFTER || history.stuck_reported {
        return;
    }
    let rate = fee_sats.and_then(|fee| tx_feerate_sat_vb(fee, tx.vsize()));
    let head = format!("id={} txid={txid} resends={count}{} — this transaction {what}",
        id, rate.map(|r| format!(" fee_rate={}", fmt_sat_vb(r))).unwrap_or_default());
    // D119: through a node declared to use private broadcast, "not in its mempool" most
    // likely means Core has not reached a Tor or I2P peer — it keeps a privately sent
    // transaction out of its own mempool until the network sends it back. That cause comes
    // first: a fee bump on a transaction that never left the node only wastes money.
    let note = if private_broadcast {
        format!("{head}: it was sent through your node with private broadcast, so check the node \
            first — if Bitcoin Core cannot reach Tor or I2P, the transaction waits in its \
            private-broadcast queue (`getprivatebroadcastinfo`) and never reaches any mempool; \
            fix Core's Tor or I2P, do NOT pay to speed it up. If it is not in that queue, its fee \
            is likely below what nodes keep right now: no fee is ever raised after signing, and the \
            app keeps re-sending the same bytes every 12 to 36 h. Once your node's mempool holds \
            it (`getrawmempool`) you can speed it up from the new wallet: spend ONE output of this \
            transaction, alone, with a high fee (Help → \"A transaction is stuck\"). Never spend \
            it together with outputs of any other migration transaction")
    } else {
        format!("{head}: its fee is \
         below what nodes keep right now, and no fee is ever raised after signing. The app keeps \
         re-sending the same bytes every 12 to 36 h through the same few servers (at most {}). While it is in \
         the mempool you can speed it up from the new wallet: spend ONE output of this transaction, \
         alone, with a high fee (Help → \"A transaction is stuck\"). Never spend it together with \
         outputs of any other migration transaction", RESEND_MAX_SERVERS)
    };
    log(store, "tx.stuck", &note);
}

/// Bounds on the audit trail: real events, and the collectors' rows in a window of their own.
pub(crate) const EVENTS_KEEP: i64 = 5_000;
pub(crate) const COLLECTED_KEEP: i64 = 3_000;
/// The kinds the trail's collectors write (`trail.rs`): pruned on [`COLLECTED_KEEP`].
const COLLECTOR_KINDS_SQL: &str =
    "kind LIKE 'log.%' OR kind LIKE 'ui.%' OR kind LIKE 'api.%' OR kind IN ('chain.probe', 'app.digest')";
const PSBT_GRACE_SECS: i64 = 30 * 24 * 3600;

fn prune_audit_trail(store: &store::Store) {
    // Archive events ([`engine::ARCHIVE_EVENT_KINDS`]: the conflict-release archive, audit
    // N5, and the exposed-failure archive, post-remediation M1 — a struck tx whose bytes a
    // server may have relayed, archived by `/plan/complete`) are exempt: they carry the ONLY
    // surviving copy of a released (broadcast-then-conflicted, or struck-after-exposure)
    // transaction's signed raw hex after its plan is reset or completed — if such a tx ever surprise-confirms (reorg,
    // late relay), this archive is what makes the funds findable. They are rare (one per
    // released tx) and must outlive the rolling event window.
    // The collectors' rows (D93: mirrored warnings, page and API reports, probes, the hourly
    // digest) have a window of their own, so a recurring error can never push real events —
    // a tx's sends and looks, which D108's server cap reads — out of theirs (D116; they
    // shared one window, and a script error repeating on the status poll filled it in days).
    // A pace change (D126, [`engine::PACE_EVENT_KIND`]) is exempt too: it is the only record of the pace
    // a running plan was moved to (the plan row keeps the dial it was created at) — a few
    // rows per plan at most.
    let pruned_real: u64 = store
        .conn()
        .execute(
            &format!("DELETE FROM events WHERE kind NOT IN (?1, ?2, ?4) AND NOT ({COLLECTOR_KINDS_SQL}) AND id NOT IN (
                 SELECT id FROM events WHERE kind NOT IN (?1, ?2, ?4) AND NOT ({COLLECTOR_KINDS_SQL})
                 ORDER BY id DESC LIMIT ?3)"),
            rusqlite::params![engine::ARCHIVE_EVENT_KINDS[0], engine::ARCHIVE_EVENT_KINDS[1], EVENTS_KEEP, engine::PACE_EVENT_KIND],
        )
        .map(|n| n as u64)
        .unwrap_or(0);
    let pruned_collected: u64 = store
        .conn()
        .execute(
            &format!("DELETE FROM events WHERE ({COLLECTOR_KINDS_SQL}) AND id NOT IN (
                 SELECT id FROM events WHERE ({COLLECTOR_KINDS_SQL}) ORDER BY id DESC LIMIT ?1)"),
            [COLLECTED_KEEP],
        )
        .map(|n| n as u64)
        .unwrap_or(0);
    let pruned = pruned_real + pruned_collected;
    // Only UNSIGNED blobs are ever pruned, and only for txs confirmed AT DEPTH more than
    // the grace period ago. The SIGNED raw hex is kept for the life of the vault (audit F4
    // / §7 note 17): it is the only re-broadcastable copy of a transaction, and a
    // confirmation that later turns out to be wrong (deep reorg, a lying server) would
    // otherwise have destroyed the one artifact that can put the funds back on the wire.
    // Cost: a few hundred bytes per tx in an encrypted file that is erased at the end of
    // the migration anyway.
    let psbts: u64 = store
        .conn()
        .execute(
            "DELETE FROM psbts WHERE kind = 'unsigned' AND planned_tx_id IN (
                 SELECT id FROM planned_txs
                 WHERE state = 'confirmed' AND updated_at < strftime('%s','now') - ?1
             )",
            [PSBT_GRACE_SECS],
        )
        .map(|n| n as u64)
        .unwrap_or(0);
    if pruned > 0 || psbts > 0 {
        tracing::info!(events = pruned, psbts, "pruned audit trail");
    }
}

/// After this many consecutive failed broadcast attempts a signed tx is marked `failed`
/// (isolation: one poison tx — below min-relay, conflicting spend — must not stall the
/// queue forever; the rest of the migration keeps flowing). A struck row keeps its
/// `exposed_at` marker: the reset gate still treats it as possibly live (M1).
pub(crate) const BROADCAST_STRIKE_LIMIT: u32 = 3;

/// D107: how many times one sub-1 sat/vB transaction may be held back from a pool server
/// whose minimum relay fee is above its rate before it is sent anyway (and a refusal then
/// strikes as before). With one in five servers at 1 sat/vB, three holds in a row is rare;
/// the bound keeps a pool that cannot relay the rate at all from holding the tx forever.
pub(crate) const RELAY_FLOOR_HOLDS_PER_TX: u32 = 3;

/// D122/D123: how long (seconds) the sends of one transaction may keep being refused as "the
/// node is not ready" before a refusal strikes again — 12 hours, counted from the first
/// refusal of the spell. After a power cut Bitcoin Core can spend a long time loading and
/// checking its blocks, and with the plan resuming by itself (D123) nobody is there to
/// retry; a bound by time (not by a count of beats) holds the same whatever the beat
/// interval. The bound keeps a refusal that only LOOKS like a warm-up from holding the
/// queue forever.
pub(crate) const NODE_NOT_READY_HOLD_SECS: u64 = 12 * 3600;

/// D122: does this send error say the node behind the server is not ready, rather than that
/// the transaction is bad? Bitcoin Core answers RPC_IN_WARMUP (-28) with one of its start-up
/// steps while it loads; an Electrum server whose own node is down passes on the refused
/// connection. Only ever used to AVOID a strike, only for a send to the NODE (a pool server's
/// refusal strikes as before), and bounded by [`NODE_NOT_READY_HOLD_SECS`], so a misread
/// costs a delay, never a lost transaction.
pub(crate) fn node_not_ready(err: &str) -> bool {
    const MARKERS: &[&str] = &[
        "loading block index", "verifying blocks", "rewinding blocks", "loading wallet",
        "loading banlist", "loading p2p addresses", "starting network threads",
        "pruning blockstore", "warmup", "warming up", "initial block download",
        "connection refused", "os error 111",
    ];
    let e = err.to_ascii_lowercase();
    MARKERS.iter().any(|m| e.contains(m))
}

/// D122: one trail line when a spell of "the send server is catching up" begins and one
/// when it ends — never one per held beat. Bound to the vault the pass started in (R1).
fn note_catching_up(state: &AppState, origin_uuid: &str, route: &SendRoute, now: u64, behind: Option<(u32, u64)>) {
    let which = if route.pool.is_some() { "a pool server" } else { "the node" };
    let line = match behind {
        Some((_, age)) => state.note_send_server_catching_up(now).then(|| ("chain.send_server_catching_up", format!(
            "route={} — the server a send would go to ({which}) is still catching up: its newest block is {} old. \
             Nothing is sent until it reaches the live tip; nothing strikes, and windows that lapse meanwhile \
             are re-anchored with their spacing kept",
            if route.pool.is_some() { "pool" } else { "node" }, human_duration(age)))),
        None => state.clear_send_server_catching_up().map(|since| ("chain.send_server_caught_up", format!(
            "route={} — the send server ({which}) is at the live tip again after {}; sending resumes",
            if route.pool.is_some() { "pool" } else { "node" }, human_duration(now.saturating_sub(since))))),
    };
    if let Some((kind, detail)) = line {
        tracing::info!(kind, "send server tip check");
        if let Ok(store) = state.store_guard() {
            if store.vault_uuid().ok().as_deref() == Some(origin_uuid) {
                log(&store, kind, &detail);
            }
        }
    }
}

/// Why a plan needs the user while it is paused: the `NeedsYou` reason and the line written
/// when the saved vault key is removed for it (one wording).
pub(crate) const PLAN_PAUSED: &str = "the plan is paused";

/// D122: what a vault's latest plan still holds for the scheduler — decided from the store
/// alone, so the lock route and every beat agree. It decides whether Lock locks only the
/// screen (the plan keeps sending) or closes the vault, and when a vault sending in the
/// background closes itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BackgroundWork {
    /// The scheduler can still move the plan on by itself: a signed transaction waits for
    /// its window, one on the network waits to confirm, a lease is unresolved, completion is
    /// still to verify, or a transaction is less than six blocks deep.
    Sending,
    /// Complete, and every transaction six blocks deep: nothing is left at all.
    Settled,
    /// Only the user can move it on; the text says what is left, in plain words.
    NeedsYou(String),
    /// No plan, or a plan that was never started: nothing to send.
    Idle,
}

pub(crate) fn background_work(store: &store::Store, paused: bool) -> BackgroundWork {
    let Some((pid, status)) = latest_plan(store) else { return BackgroundWork::Idle };
    if status == "completed" {
        // D135: a send under six blocks deep is still watched — paused, the plan needs the
        // user like an unfinished paused plan; it is never "settled" before six deep.
        return match (settling_count(store, pid) > 0, paused) {
            (false, _) => BackgroundWork::Settled,
            (true, false) => BackgroundWork::Sending,
            (true, true) => BackgroundWork::NeedsYou(PLAN_PAUSED.into()),
        };
    }
    let started: bool = store.conn()
        .query_row("SELECT started_at IS NOT NULL FROM plans WHERE id = ?1", [pid], |r| r.get(0))
        .unwrap_or(false);
    if !started {
        return BackgroundWork::Idle;
    }
    if paused {
        return BackgroundWork::NeedsYou(PLAN_PAUSED.into());
    }
    let leases: i64 = store.conn()
        .query_row("SELECT count(*) FROM broadcast_leases", [], |r| r.get(0))
        .unwrap_or(0);
    let count = |states: &str| -> i64 {
        store.conn().query_row(
            &format!("SELECT count(*) FROM planned_txs WHERE plan_id = ?1 AND state IN ({states})"),
            [pid], |r| r.get(0)).unwrap_or(0)
    };
    // D124: a transaction stopped because a new address it pays was already used is `signed`
    // but waits for the user, not for its window — it is not moving.
    let stopped = Engine::new(store).address_used_stops().map(|v| v.into_iter().filter(|s| {
        store.conn().query_row("SELECT plan_id FROM planned_txs WHERE id = ?1", [s.id], |r| r.get::<_, i64>(0)).ok() == Some(pid)
    }).count() as i64).unwrap_or(0);
    let moving = count("'signed','broadcasting','confirming'") - stopped;
    let total = count("'queued','building','awaiting_signature','signed','broadcasting','confirming','confirmed','conflicted','failed'");
    let confirmed = count("'confirmed'");
    if leases > 0 || moving > 0 || (total > 0 && confirmed == total) {
        return BackgroundWork::Sending;
    }
    let unsigned = count("'queued','building','awaiting_signature'");
    let failed = count("'failed'");
    let conflicted = count("'conflicted'");
    let mut left = Vec::new();
    if stopped > 0 { left.push(format!("{stopped} stopped (a new address already used)")); }
    if unsigned > 0 { left.push(format!("{unsigned} to sign")); }
    if failed > 0 { left.push(format!("{failed} failed")); }
    if conflicted > 0 { left.push(format!("{conflicted} conflicted")); }
    if left.is_empty() {
        return BackgroundWork::Idle;
    }
    BackgroundWork::NeedsYou(format!("{} transaction(s) left: {}", stopped + unsigned + failed + conflicted, left.join(", ")))
}

/// D122: after a beat, close a vault whose screen is locked once its plan has nothing left
/// that the scheduler can do alone — settled, or waiting for the user. The key leaves memory,
/// the `vault.locked` line says why, and the reason stays in memory (until a restart) for
/// the vault list and the StartOS Migration check. A vault whose screen is open is never
/// closed here: whoever is looking at it decides.
pub(crate) fn close_background_if_done(state: &AppState) {
    // D124: refresh the stopped count the vault-free status (the StartOS Migration check)
    // shows — after every beat, whether the screen is locked or not.
    if let Ok(store) = state.store_guard() {
        state.refresh_address_used_stops(&store);
    }
    if !state.is_screen_locked() {
        return;
    }
    let work = match state.store_guard() {
        Ok(store) => background_work(&store, state.is_paused()),
        Err(_) => return,
    };
    let name = state.open_vault_name().unwrap_or_default();
    let (reason, detail, why) = match work {
        BackgroundWork::Sending => return,
        BackgroundWork::Settled => ("settled", String::new(),
            "the vault closed itself: its plan is complete and every transaction is six blocks deep — nothing is left to send or watch".to_string()),
        // The counts stay in the in-memory note (the vault list) — never in the trail line:
        // `vault.locked` is kept by the shareable diagnostic log, which leaves the migration
        // (and how many transactions it has) out.
        BackgroundWork::NeedsYou(left) => ("needs_you", left,
            "the vault closed itself: its plan needs you — nothing more can be sent without you; open the vault to continue".to_string()),
        BackgroundWork::Idle => ("needs_you", "nothing is left to send".to_string(),
            "the vault closed itself: its plan has nothing left to send".to_string()),
    };
    // Re-checked under the store mutex: a reopen landing since the verdict above wins.
    if !state.close_vault_if_screen_locked(&why) {
        return;
    }
    tracing::info!(reason, "vault sending in the background closed itself");
    state.set_background_note(Some(crate::state::BackgroundNote {
        vault: name, reason: reason.into(), detail, at: now_unix(),
    }));
}

/// A sat/vB rate for an event: three decimals, trailing zeros trimmed ("0.1", "0.382", "1").
fn fmt_sat_vb(rate: f64) -> String {
    let s = format!("{rate:.3}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Summary of one isolated broadcast pass (drives both the scheduler beat and the manual
/// tick route). `broadcasted` carries the txids that went out this pass.
#[derive(Debug, Default)]
pub(crate) struct BroadcastSummary {
    pub broadcasted: Vec<String>,
    /// (planned_tx_id, strike count, error) for each failed attempt this pass.
    pub strikes: Vec<(i64, u32, String)>,
    /// Txs that hit the strike limit and were moved to `failed` this pass.
    pub marked_failed: Vec<i64>,
    /// Due txs NOT attempted this pass — every pass (beat AND manual tick) caps sends at
    /// one, so a backlog goes out one window apart, never as a burst.
    pub deferred: usize,
    pub rotated: bool,
    pub circuit_note: String,
    /// Nothing was sent because identity rotation failed and the network policy holds
    /// (mainnet). No lease was taken; the due txs stay due.
    pub held: bool,
    /// Nothing was attempted because of the process-wide pace (M4): `Some(wait_secs)` until
    /// the next send is allowed (0 = another pass is running right now). No lease was
    /// taken, no rotation happened; the due txs stay due.
    pub paced: Option<u64>,
    /// The pass's send connection answered and its tip check passed (D137). A pass held
    /// before that — by the pace, the address check, the rotation, the tip check — reached
    /// no network, so the beat takes no view of the backend from it.
    pub reached_network: bool,
}

/// One due tx the pass will attempt: its raw signed hex plus the fee baked in at plan time
/// (input total from the utxos table minus spec output total), when derivable — used for
/// the broadcast-time fee-staleness warning.
struct SendJob {
    id: i64,
    raw: String,
    fee_sats: Option<u64>,
}

/// Read one pass's due jobs under a short lock: earliest window first (the engine orders
/// them), capped at `limit` (`None` = full drain, the manual-tick contract). Returns the
/// jobs plus how many due txs were deferred to later beats.
fn plan_broadcast_pass(
    store: &store::Store,
    paused: bool,
    plan_id: i64,
    now: u64,
    limit: Option<usize>,
) -> Result<(Vec<SendJob>, usize), String> {
    let engine = Engine::with_paused(store, paused);
    let due = engine.due_broadcasts(plan_id, now).map_err(|e| e.to_string())?;
    let total = due.len();
    let keep = limit.unwrap_or(total).min(total);
    let jobs = due
        .into_iter()
        .take(keep)
        .map(|(id, raw)| SendJob { id, fee_sats: planned_fee_sats(store, id), raw })
        .collect();
    Ok((jobs, total - keep))
}

/// The fee a planned tx committed to at plan/sign time: sum of its input amounts (utxos
/// table — rows persist until the spend confirms and prunes) minus its spec output total.
/// `None` when any piece is unavailable — the staleness check is skipped, never guessed.
fn planned_fee_sats(store: &store::Store, id: i64) -> Option<u64> {
    let spec: String = store
        .conn()
        .query_row("SELECT spec FROM planned_txs WHERE id = ?1", [id], |r| r.get(0))
        .ok()?;
    let v: serde_json::Value = serde_json::from_str(&spec).ok()?;
    let mut input_total: u64 = 0;
    for op in v["inputs"].as_array()? {
        let amt: i64 = store
            .conn()
            .query_row("SELECT amount_sats FROM utxos WHERE outpoint = ?1", [op.as_str()?], |r| r.get(0))
            .ok()?;
        input_total = input_total.checked_add(u64::try_from(amt).ok()?)?;
    }
    let mut output_total: u64 = 0;
    for out in v["outputs"].as_array()? {
        output_total = output_total.checked_add(out["amount_sats"].as_u64()?)?;
    }
    input_total.checked_sub(output_total)
}

/// The tx's actual fee rate in sat/vB. `None` for a degenerate vsize (pure-function
/// totality; a decoded tx is never 0 vbytes).
fn tx_feerate_sat_vb(fee_sats: u64, vsize: usize) -> Option<f64> {
    if vsize == 0 {
        return None;
    }
    Some(fee_sats as f64 / vsize as f64)
}

/// Is a baked-in fee rate stale against the current market? True below
/// `max(0.1 sat/vB, half the market estimate)` — fees are set at plan time and broadcasts
/// happen days later with no bump path, so this is the honesty threshold for the
/// `tx.fee_below_market` event. The tx still broadcasts either way. (D107: the floor was
/// 1 sat/vB, which flagged every sub-1 plan the moment it was sent.)
fn fee_below_market(tx_rate: f64, market_rate: f64) -> bool {
    tx_rate < (0.5 * market_rate).max(planner::FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB)
}

/// The broadcast half of the manual tick, isolated: the SAME one-tx cap and the SAME
/// identity rotation as a beat (audit F6: it used to drain every due tx over one Electrum
/// session on one un-rotated circuit). The route runs the whole beat through
/// [`manual_beat`] (M5); this entry point is what the scheduler unit tests drive.
#[cfg(test)]
pub(crate) fn manual_tick_pass(
    state: &Arc<AppState>,
    plan_id: i64,
    now: u64,
) -> Result<BroadcastSummary, String> {
    broadcast_pass(state, plan_id, now, true, Some(1), "manual")
}

/// One leased send job: the decoded tx, its locally computed txid, and the identity nonce
/// the lease was written against (audit N3/F2 — every post-I/O write CASes on both).
struct LeasedJob {
    id: i64,
    tx: bdk_wallet::bitcoin::Transaction,
    txid: String,
    identity: String,
    fee_sats: Option<u64>,
}

/// A stale lease with the signed tx it names (decoded from the row's signed blob, when
/// that blob still matches the lease's txid — a rebuilt row is resolved by txid only and
/// never re-sent).
struct StaleJob {
    lease: engine::BroadcastLease,
    tx: Option<bdk_wallet::bitcoin::Transaction>,
}

/// What the network said about one stale lease's txid — after this pass did what it could.
enum LeaseFate {
    /// The server knows the tx (`transaction.get` OR its outputs' history): the interrupted
    /// pass DID send it — record the broadcast.
    WentOut,
    /// The server knew nothing of it, so THIS pass sent it (M2: the lease is kept and
    /// consumed by the record — the tx is never un-leased while it may be in a mempool).
    SentNow,
    /// This pass sent it and the server answered a definitive failure (error AND still
    /// unknown on both channels): release the lease and strike, like a due-job failure.
    Failed(String),
    /// D123: this pass re-sent it to the NODE and the node refused it as not ready yet —
    /// the usual case right after a power cut cut a send off mid-way. Released like a
    /// failure (the row is due again, `exposed_at` stays) but no strike, under the same
    /// 12-hour bound as a due job's warm-up hold.
    NotReady(String),
    /// D132: the network did not know it, and D124's check found a new address it pays
    /// already used (the addresses): not sent — the lease is released and the row stopped,
    /// exactly like D124's stop.
    AddressUsed(Vec<String>),
    /// Transport failure, or a re-send this pass could not afford (one send per pass):
    /// proves nothing; keep the lease and retry next beat (§7 note 26).
    Unknown,
}

/// The isolated broadcast pass behind both entry points. `limit` caps how many due txs are
/// attempted (`Some(1)` for both the beat and the manual tick; `None` exists for tests);
/// `trigger` names the caller in each send's audit event (D92).
///
/// F2 shape: every send is bracketed by a durable lease. Phase 0 decides whether there is
/// anything to do, claims the process-wide send slot (M4 — pace + mutual exclusion, under
/// the store lock) and, if so, rotates the Tor identity FIRST (a mainnet rotation failure
/// returns `held` here, before any lease exists — audit §7 note 56). Phase 1 persists — in one
/// transaction per tx — the locally computed txid and a lease row (tx identity + vault
/// UUID) BEFORE any network I/O; phase 2 stamps each row's exposure marker under a short
/// lock and then sends lock-free; phase 3 commits each result only under a still-valid lease
/// and only into the same vault the lease came from. A crash at ANY point leaves a durable
/// record (`signed` + lease + txid, plus `exposed_at` once the bytes left) that the next pass
/// resolves via `transaction_known` — and a lease whose tx the network denies is re-sent
/// under the same lease, never released un-sent (M2) — so no branch can leave a sent
/// mainnet tx with zero record or an erasable one.
///
/// Stale leases take precedence over new sends: a pass that has any to resolve defers the
/// due jobs to the next pass (they are reported as deferred), so the one-send-per-pass
/// cadence holds whether the send is a fresh one or a re-send under a recovered lease.
fn broadcast_pass(
    state: &Arc<AppState>,
    plan_id: i64,
    now: u64,
    rotate: bool,
    limit: Option<usize>,
    trigger: &'static str,
) -> Result<BroadcastSummary, String> {
    let paused = state.is_paused();
    let nothing = |note: &str| BroadcastSummary { circuit_note: note.into(), ..Default::default() };
    // 0. Anything to do at all? (short read lock, no writes.) Nothing due AND no stale lease
    // → no NEWNYM, no connection: a manual tick used to build a full Tor circuit to send
    // zero transactions. Something to do → claim the process-wide send slot under the
    // same lock (M4), so two callers can never both proceed.
    //
    // The context this pass belongs to — lifecycle generation and vault UUID — is captured
    // HERE, before the slow phases (NEWNYM, Tor connection, ping). It is re-checked after
    // them and again right before every send (F02/F04): a vault switch during connection
    // setup used to send the replacement vault's rows over the previous vault's
    // connection, and a Pause acknowledged during setup used to be followed by the send.
    let (n_due, n_stale, generation, origin_uuid, prev_send_at, _slot) = {
        let store = state.store_guard().map_err(|e| e.message)?;
        let generation = state.generation();
        let origin_uuid = store.vault_uuid().map_err(|e| e.to_string())?;
        // The previous send by any caller, read before this pass moves the clock (D92).
        let prev_send_at = last_send_at(state, &store);
        let engine = Engine::with_paused(&store, paused);
        let n_stale = if paused {
            0
        } else {
            engine.interrupted_sends(STALE_LEASE_SECS, now).map_err(|e| e.to_string())?.len()
        };
        let n_due = engine.due_broadcasts(plan_id, now).map_err(|e| e.to_string())?.len();
        if n_due == 0 && n_stale == 0 {
            return Ok(nothing(if paused { "engine is paused — nothing is sent while paused" } else { "nothing due" }));
        }
        let slot = match claim_broadcast_slot(state, &store, now) {
            Ok(g) => g,
            Err((wait, why)) => {
                tracing::info!(wait_secs = wait, due = n_due, "broadcast pass deferred by the pace floor");
                return Ok(BroadcastSummary { deferred: n_due, paced: Some(wait), circuit_note: why, ..Default::default() });
            }
        };
        (n_due, n_stale, generation, origin_uuid, prev_send_at, slot)
    };
    // 0a. D124: the last check before a send from the queue — has a new address the transaction pays
    // already got a transaction from outside this vault's plans? Asked only of the user's own
    // node (a `Local` or regtest read connection — never through Tor), so it can run BEFORE
    // the rotation and the broadcast connection without touching D60's "the broadcast
    // connection is the first after the NEWNYM": a pass the check holds or stops then rotates
    // nothing and dials no broadcast server (a long hold after a power cut would otherwise
    // dial a pool server every beat for nothing). Before any lease: a stop or a hold leaves
    // nothing in flight and strikes nothing. D132: every pass runs it, a pass with a stale
    // lease too — the interrupted send is checked before it is sent (its stop waits for
    // the network's answer, 2a), and only what this check cleared is ever leased or sent,
    // whatever phase 1 reads later. A check that could not run holds every send, but a pass
    // with an interrupted send still asks the network about it first (2a): one the network
    // has is recorded as sent while the read node catches up; one it lacks waits, leased.
    let mut check_held: Option<String> = None;
    let (cleared, interrupted_reused) = match crate::address_check::check_before_send(state, plan_id, now, limit, &origin_uuid, generation)? {
        crate::address_check::Verdict::Cleared { sends, interrupted_reused } => {
            if sends.is_empty() && interrupted_reused.is_empty() && n_stale == 0 {
                return Ok(BroadcastSummary { deferred: n_due,
                    ..nothing("nothing cleared to send: the transaction that was due is stopped — a new address it pays was already used (open the vault to choose)") });
            }
            (sends, interrupted_reused)
        }
        crate::address_check::Verdict::Unavailable(note) if n_stale > 0 => {
            check_held = Some(note);
            (Default::default(), Default::default())
        }
        crate::address_check::Verdict::Hold(note) | crate::address_check::Verdict::Unavailable(note) => {
            return Ok(BroadcastSummary { deferred: n_due, circuit_note: note, ..Default::default() });
        }
    };
    // 0b. Identity BEFORE any lease: the NEWNYM (or its failure) is known before a row is
    // marked in flight, so a held broadcast leaves the store exactly as it was.
    let identity_info = if rotate {
        match rotate_for_broadcast(state)? {
            Rotation::Proceed(info) => info,
            Rotation::Held(note) => {
                return Ok(BroadcastSummary { deferred: n_due, held: true, circuit_note: note, ..Default::default() });
            }
        }
    } else {
        chain::IdentityInfo { rotated: false, circuit_note: "no rotation requested".into() }
    };
    // 0c. The broadcast connection, BEFORE any lease (D60): it is the first connection after
    // the NEWNYM above (so it rides the fresh circuit), it is stream-isolated, and it goes to
    // the broadcast server when one is configured. An unreachable server therefore leases
    // nothing — the due txs stay due, the beat reports the reason, the next beat retries; a
    // send never falls back to the node.
    let newnym = if rotate { newnym_token(state) } else { "not_requested" };
    let (svc, route) = broadcast_service(state, None)?;
    let identity_info = match route.pool {
        Some(pool) => chain::IdentityInfo {
            rotated: identity_info.rotated,
            circuit_note: format!(
                "{} · sent via the broadcast server {} over Tor (pool of {pool}), not the node",
                identity_info.circuit_note, route.url),
        },
        None => identity_info,
    };
    // 0d. The slow phases are over: is this still the world the pass started in? A changed
    // generation means a lock, another open, an erase or a network/transport switch — the
    // connection in hand belongs to the OLD context and must not carry the new one's rows
    // (F02). A pause flagged meanwhile was acknowledged to the user with nothing sent, and
    // that must stay true (F04). Nothing is leased yet, so there is nothing to undo.
    if state.generation() != generation {
        tracing::warn!("broadcast pass abandoned: the open vault or network changed during connection setup");
        return Ok(BroadcastSummary { rotated: identity_info.rotated,
            ..nothing("the open vault or network changed during connection setup — nothing sent") });
    }
    if state.is_paused() {
        return Ok(BroadcastSummary { rotated: identity_info.rotated,
            ..nothing("engine paused during connection setup — nothing sent") });
    }
    // 0e. D122: never hand a transaction to a server that is still catching up. After a
    // restart or a power cut the box's node (and the electrs over it) can answer before it
    // has the latest blocks; a refusal from it would be a strike, and three strikes mark
    // the transaction failed. Held here, before anything is leased or marked: nothing is
    // exposed, nothing strikes, the windows wait (the catch-up re-anchors any that lapse).
    if let Some((height, age)) = svc.catching_up(state.network(), now) {
        note_catching_up(state, &origin_uuid, &route, now, Some((height, age)));
        // A pool server that lags is someone else's: it goes last for the next order (and
        // is remembered as failed for POOL_FAILURE_MEMORY_SECS), so the next beat asks
        // another server instead of dialing this one over Tor again and again.
        if route.pool.is_some() {
            state.record_pool_health(&route.url, false);
            state.record_refusing_server(&route.url);
        }
        return Ok(BroadcastSummary {
            rotated: identity_info.rotated,
            deferred: n_due,
            circuit_note: format!(
                "the send server is still catching up (its newest block is {} old) — nothing sent; the next beat checks again",
                human_duration(age)),
            ..Default::default()
        });
    }
    note_catching_up(state, &origin_uuid, &route, now, None);

    // 1. Under ONE short lock: stale leases, due jobs, txid persist + lease acquisition.
    let mut strikes: Vec<(i64, u32, String)> = Vec::new();
    let (vault_uuid, stale, jobs, deferred) = {
        let store = state.store_guard().map_err(|e| e.message)?;
        let vault_uuid = store.vault_uuid().map_err(|e| e.to_string())?;
        if vault_uuid != origin_uuid {
            // Belt and braces under the generation check above: never lease another vault's
            // rows against this connection.
            return Ok(nothing("the open vault changed during connection setup — nothing sent"));
        }
        let engine = Engine::with_paused(&store, paused);
        // Unresolved leases from a crashed/interrupted pass. Skipped while paused: resolving
        // them is network chatter, and a paused vault holds everything as-is. Each comes
        // with its signed tx (for the dual-channel check and a same-pass re-send).
        let stale: Vec<StaleJob> = if paused {
            Vec::new()
        } else {
            engine
                .interrupted_sends(STALE_LEASE_SECS, now)
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|lease| {
                    let tx = signed_tx_of(&store, lease.planned_tx_id)
                        .filter(|tx| tx.compute_txid().to_string() == lease.txid);
                    StaleJob { lease, tx }
                })
                .collect()
        };
        // Stale leases first: a pass with any to resolve sends nothing NEW (one send per
        // pass; the recovered lease may need it).
        let limit = if stale.is_empty() { limit } else { Some(0) };
        let (raw_jobs, deferred) = plan_broadcast_pass(&store, paused, plan_id, now, limit)?;
        let mut jobs: Vec<LeasedJob> = Vec::new();
        for job in raw_jobs {
            // Decode BEFORE leasing: the locally computed txid is part of the lease (the tx
            // in hand is the authority on its own id — never the server's word).
            let tx: bdk_wallet::bitcoin::Transaction = match hex::decode(&job.raw)
                .map_err(|e| e.to_string())
                .and_then(|b| {
                    bdk_wallet::bitcoin::consensus::encode::deserialize(&b).map_err(|e| e.to_string())
                }) {
                Ok(tx) => tx,
                Err(e) => {
                    tracing::warn!(tx = job.id, error = %redact_for_log(&e), "broadcast failed (undecodable signed tx; isolated)");
                    strikes.push((job.id, 0, e));
                    continue;
                }
            };
            let txid = tx.compute_txid().to_string();
            // D124: only what the address check cleared this pass (a row that became due
            // since, or one it stopped, waits for the next pass and its own check).
            if !cleared.contains(&(job.id, txid.clone())) {
                tracing::info!(tx = job.id, "broadcast skipped: not cleared by this pass's address check");
                continue;
            }
            let identity = match engine.tx_identity(job.id) {
                Ok(i) => i,
                Err(e) => {
                    tracing::warn!(tx = job.id, error = %e, "broadcast skipped: row unreadable");
                    continue;
                }
            };
            // Durable lease + txid, one transaction, before any network I/O (audit F2).
            // `false` = the row moved on or another pass owns it — not ours to send.
            match engine.acquire_broadcast_lease(job.id, &identity, &vault_uuid, &txid) {
                Ok(true) => jobs.push(LeasedJob { id: job.id, tx, txid, identity, fee_sats: job.fee_sats }),
                Ok(false) => tracing::info!(tx = job.id, "broadcast skipped: lease not acquired (concurrent pass or state change)"),
                Err(e) => tracing::warn!(tx = job.id, error = %e, "broadcast skipped: lease acquisition failed"),
            }
        }
        (vault_uuid, stale, jobs, deferred)
    };
    // Nothing to send OR resolve (the due set changed between phase 0 and the lease) → don't
    // open an electrum connection.
    if jobs.is_empty() && stale.is_empty() && strikes.is_empty() {
        return Ok(BroadcastSummary { rotated: identity_info.rotated, reached_network: true, ..nothing("nothing due") });
    }
    if deferred > 0 {
        tracing::info!(
            due = jobs.len() + deferred,
            sending = jobs.len(),
            deferred,
            "broadcast backlog: {} txs due; sending {} per beat (stagger preserved after catch-up)",
            jobs.len() + deferred,
            jobs.len(),
        );
    }

    // 2. Network phase, no store lock, over the connection opened in 0c.
    let svc = if !jobs.is_empty() || !stale.is_empty() { Some(svc) } else { None };

    // 2a. Resolve stale leases against the network: did the crashed pass's send land?
    // Dual-channel presence check (`transaction.get` OR the tx's own output history — §7
    // note 58): a server that answers "unknown" for a tx it holds cannot make us treat it
    // as never sent. A lease the network genuinely denies is RE-SENT under the same lease
    // right here (M2) — never released un-sent, so the row is un-leased only by a record,
    // a definitive failure (which leaves `exposed_at` behind), or a store-level resolution.
    let cx = SendContext { state, vault_uuid: &vault_uuid, generation, now };
    let mut stale_fates: Vec<(engine::BroadcastLease, LeaseFate)> = Vec::new();
    let mut sent_stale = false;
    if let Some(svc) = &svc {
        for StaleJob { lease, tx } in stale {
            let known = match &tx {
                Some(tx) => svc.known(tx),
                None => svc.exists(&lease.txid),
            };
            let pair = (lease.planned_tx_id, lease.txid.clone());
            let fate = match known {
                Ok(true) => LeaseFate::WentOut,
                // D132: the network does not know it, and a new address it pays was used
                // meanwhile: stopped instead of sent (phase 3).
                Ok(false) if interrupted_reused.contains_key(&pair) => {
                    LeaseFate::AddressUsed(interrupted_reused[&pair].clone())
                }
                Ok(false) => match &tx {
                    // Sent only when this pass's address check cleared it (a lease that
                    // went stale after the check waits for the next pass and its check).
                    Some(tx) if !sent_stale && cleared.contains(&pair) => {
                        match send_attempt(&cx, &route, svc.as_ref(), tx, Some((lease.planned_tx_id, &lease.identity)), AfterRefusal::CheckAndHold)? {
                            None => LeaseFate::Unknown,
                            Some(result) => {
                                sent_stale = true;
                                match result {
                                    SendResult::Sent | SendResult::AlreadyKnown => LeaseFate::SentNow,
                                    // D123: the same no-strike hold as a due job's (node route
                                    // only, bounded by time) — a send cut off by a power cut is
                                    // re-sent first after the boot, while the node still warms up.
                                    SendResult::NotReady(e) => {
                                        tracing::info!(tx = lease.planned_tx_id, error = %redact_for_log(&e),
                                            "recovered-lease re-send refused: the node is not ready yet — no strike, due again");
                                        LeaseFate::NotReady(e)
                                    }
                                    SendResult::Refused(e) => LeaseFate::Failed(e),
                                    SendResult::Unknown { send_error, check_error } => {
                                        tracing::warn!(tx = lease.planned_tx_id,
                                            send_error = %redact_for_log(&send_error),
                                            check_error = %redact_for_log(&check_error),
                                            "recovered-lease re-send errored and the existence check failed — outcome unknown; lease kept");
                                        LeaseFate::Unknown
                                    }
                                }
                            }
                        }
                    }
                    // No decodable tx for this lease (row rebuilt), or this pass already
                    // spent its one send: keep the lease; the next pass gets it.
                    _ => LeaseFate::Unknown,
                },
                Err(e) => {
                    tracing::warn!(tx = lease.planned_tx_id, txid = %lease.txid, error = %redact_for_log(&e.to_string()),
                        "stale-lease check failed — outcome unknown; lease kept for the next beat");
                    LeaseFate::Unknown
                }
            };
            stale_fates.push((lease, fate));
        }
    }

    // 2b. Send the leased jobs.
    // One market read per pass, only when a job can use it — never per-beat idle chatter.
    let market = match &svc {
        Some(svc) if jobs.iter().any(|j| j.fee_sats.is_some()) => match svc.estimate_fee(6) {
            Ok(rate) => Some(rate),
            Err(e) => {
                tracing::debug!(error = %redact_for_log(&e.to_string()), "fee-staleness check skipped: no market estimate");
                None
            }
        },
        _ => None,
    };
    let mut ok: Vec<&LeasedJob> = Vec::new();
    let mut failed: Vec<(&LeasedJob, String)> = Vec::new();
    // D122: refused because the node behind the server was not ready — released, no strike.
    let mut not_ready: Vec<(&LeasedJob, String)> = Vec::new();
    let mut dropped: Vec<&LeasedJob> = Vec::new();
    // (job, send error, check error): the send errored and the server could not be asked.
    let mut unknown: Vec<(&LeasedJob, String, String)> = Vec::new();
    // (id, txid, tx_rate, market_rate) for txs sent below the honesty threshold.
    let mut below_market: Vec<(i64, String, f64, f64)> = Vec::new();
    // D107: (job, the server's minimum relay, the tx's rate, holds so far) — held back from
    // a pool server whose node would refuse the tx; nothing sent, no strike.
    let mut relay_held: Vec<(&LeasedJob, f64, f64, u32)> = Vec::new();
    if let Some(svc) = &svc {
        for job in &jobs {
            // D107: a sub-1 sat/vB transaction is not handed to a pool server whose node's
            // minimum relay fee is above it — about one in five bundled servers still runs
            // a 1 sat/vB floor (measured 2026-10-08), and its refusal would be a strike.
            // Asked on this send's own connection, before anything is marked or sent: the
            // lease is released, nothing is exposed, and the next beat's order puts this
            // server last. Bounded per tx (`RELAY_FLOOR_HOLDS_PER_TX`): past it the tx is
            // sent and a refusal strikes as before. A server that cannot say (the method is
            // deprecated in Electrum protocol 1.6) is used as before. Only for pool sends at
            // a rate under 1 sat/vB — every other send is unchanged.
            if route.pool.is_some() {
                if let Some(rate) = job.fee_sats.and_then(|fee| tx_feerate_sat_vb(fee, job.tx.vsize())) {
                    if rate < planner::FeeContext::LOW_MARKET_SAT_PER_VB && state.relay_floor_skips(job.id) < RELAY_FLOOR_HOLDS_PER_TX {
                        if let Ok(floor) = svc.relay_fee() {
                            if floor > rate + planner::FeeContext::RATE_EPSILON_SAT_PER_VB {
                                let holds = state.note_relay_floor_skip(job.id);
                                state.record_refusing_server(&route.url);
                                tracing::info!(tx = job.id, txid = %job.txid, server = %route.server, relay_floor = floor, tx_rate = rate,
                                    "broadcast server's minimum relay fee is above this transaction's rate — held for another server");
                                relay_held.push((job, floor, rate, holds));
                                continue;
                            }
                        }
                    }
                }
            }
            // Fee honesty before sending: fees were baked days ago; warn loudly when the
            // market moved away, then broadcast anyway (holding would create new stuck states).
            if let (Some(fee), Some(market)) = (job.fee_sats, market) {
                if let Some(rate) = tx_feerate_sat_vb(fee, job.tx.vsize()) {
                    if fee_below_market(rate, market) {
                        tracing::warn!(tx = job.id, txid = %job.txid, tx_rate = rate, market_rate = market,
                            "planned fee is below market — broadcasting anyway; watch for a stuck tx and re-plan if it never confirms");
                        below_market.push((job.id, job.txid.clone(), rate, market));
                    }
                }
            }
            // The send attempt: the durable exposure marker + pace clock land BEFORE the
            // bytes leave (M1/M4); a vault switch or a moved row aborts the send instead.
            match send_attempt(&cx, &route, svc.as_ref(), &job.tx, Some((job.id, &job.identity)), AfterRefusal::CheckAndHold)? {
                None => dropped.push(job),
                // Already known on the server counts as sent: a server that answers
                // "unknown" for a tx it accepted cannot strike a genuinely broadcast tx.
                Some(SendResult::Sent | SendResult::AlreadyKnown) => ok.push(job),
                // D122: the node behind the server is not ready yet: no strike, due again.
                Some(SendResult::NotReady(e)) => {
                    tracing::info!(tx = job.id, error = %redact_for_log(&e),
                        "broadcast refused: the node behind the server is not ready yet — no strike, due again");
                    not_ready.push((job, e));
                }
                Some(SendResult::Refused(e)) => {
                    tracing::warn!(tx = job.id, error = %redact_for_log(&e),
                        "broadcast failed (isolated; other txs continue; full server text in the events table)");
                    failed.push((job, e));
                }
                // The existence check itself failed: the tx may already be out there,
                // and a strike could flip an actually-broadcast tx to failed. Keep the
                // LEASE (blocks re-sends and resets) and touch nothing else — the next
                // beat's stale-lease resolution retries with real info (§7 note 26).
                Some(SendResult::Unknown { send_error, check_error }) => {
                    tracing::warn!(tx = job.id,
                        send_error = %redact_for_log(&send_error),
                        check_error = %redact_for_log(&check_error),
                        "broadcast errored and the existence check failed — outcome unknown; lease kept, no strike this beat");
                    unknown.push((job, send_error, check_error));
                }
            }
        }
    }

    // 3. Record under a short lock — only under a still-valid lease, only into the vault
    // the leases were written in (audit F2: a vault switched mid-pass must never receive
    // another vault's results; the origin vault keeps its leases and resolves them on its
    // next open).
    let mut broadcasted = Vec::new();
    let mut marked_failed = Vec::new();
    let mut recovered = 0usize;
    {
        let store = state.store_guard().map_err(|e| e.message)?;
        if store.vault_uuid().map_err(|e| e.to_string())? != vault_uuid {
            tracing::error!(
                "broadcast pass results dropped: the open vault changed mid-pass — the \
                 origin vault keeps its leases and resolves them on its next open"
            );
            return Ok(BroadcastSummary {
                broadcasted,
                strikes,
                marked_failed,
                deferred,
                rotated: identity_info.rotated,
                circuit_note: format!("{} (results dropped: vault changed)", identity_info.circuit_note),
                held: false,
                paced: None,
                reached_network: true,
            });
        }
        let engine = Engine::new(&store);
        // D133: a send that went out later than this after its window opened was late.
        let late_grace = late_send_grace_secs(state);
        // D92: every send event carries the route it took and its place in the schedule.
        // Read BEFORE the record — recording resets the row's failure counter.
        let sent_fields = |id: i64| -> String {
            format!("{} {}", route.fields(newnym), send_context_fields(&store, id, now, prev_send_at, trigger))
        };
        // Ids whose signed bytes THIS pass handed to the server (a strike event says so).
        let mut handed: std::collections::HashSet<i64> = std::collections::HashSet::new();
        if !route.skipped.is_empty() {
            log(&store, "chain.broadcast_server_skipped", &format!(
                "count={} used={} — tried first and did not answer: {}",
                route.skipped.len(), route.server,
                route.skipped.iter().map(|(server, err)| format!("{server} ({err})")).collect::<Vec<_>>().join("; ")));
        }
        for (lease, fate) in stale_fates {
            match fate {
                LeaseFate::WentOut | LeaseFate::SentNow => {
                    // D134: found on the network (or sent now) ends the row's warm-up spell.
                    state.clear_node_not_ready(lease.planned_tx_id);
                    let sent_now = matches!(fate, LeaseFate::SentNow);
                    let fields = sent_fields(lease.planned_tx_id);
                    if engine
                        .record_broadcast_leased(lease.planned_tx_id, &lease.txid, &lease.identity, &vault_uuid)
                        .unwrap_or(false)
                    {
                        recovered += 1;
                        broadcasted.push(lease.txid.clone());
                        if sent_now {
                            log(&store, "tx.broadcast", &format!(
                                "id={} txid={} {fields} — sent under a lease an interrupted pass left behind: the \
                                 network did not know the tx, so this pass sent it (the lease was never \
                                 released un-sent)",
                                lease.planned_tx_id, lease.txid));
                            keep_gap_after_late_send(&store, &engine, plan_id, lease.planned_tx_id, now, late_grace);
                        } else {
                            log(&store, "tx.broadcast_recovered", &format!(
                                "id={} txid={} — an interrupted pass HAD sent this tx; the durable \
                                 lease let the crash be resolved by asking the network",
                                lease.planned_tx_id, lease.txid));
                        }
                    } else {
                        // The lease no longer binds anything (row moved/rebuilt) — drop it;
                        // the row's own state is the truth now.
                        let _ = engine.release_broadcast_lease(lease.planned_tx_id);
                    }
                }
                LeaseFate::Failed(err) => {
                    // A definitive failure on a re-send: same treatment as a due job's —
                    // release + strike. The row keeps its `exposed_at` (the bytes left
                    // this machine), so it stays under the reset gate whatever happens next.
                    let _ = engine.release_broadcast_lease(lease.planned_tx_id);
                    handed.insert(lease.planned_tx_id);
                    strikes.push((lease.planned_tx_id, 0, err));
                }
                LeaseFate::NotReady(err) => {
                    let _ = engine.release_broadcast_lease(lease.planned_tx_id);
                    log(&store, "tx.send_node_not_ready", &format!(
                        "id={} txid={} holds={} hold_limit={}h handed_to_server=yes resend_of_interrupted_send=yes {} \
                         error={err} — NOT a strike: the node behind the server is not ready yet (starting up or \
                         catching up after a restart); the transaction is due again on a later beat",
                        lease.planned_tx_id, lease.txid, state.node_not_ready_count(lease.planned_tx_id),
                        NODE_NOT_READY_HOLD_SECS / 3600, sent_fields(lease.planned_tx_id)));
                }
                LeaseFate::AddressUsed(addresses) => {
                    // Released first (the engine never stops a leased row); the network
                    // denied the tx on both channels, as for `Failed`. A crash in between
                    // leaves an unleased `signed` row: the next pass checks it as a due send.
                    let _ = engine.release_broadcast_lease(lease.planned_tx_id);
                    crate::address_check::record_stop(state, &store, lease.planned_tx_id, &lease.identity, &lease.txid, &addresses, now);
                }
                LeaseFate::Unknown => {}
            }
        }
        for job in ok {
            let fields = sent_fields(job.id);
            match engine.record_broadcast_leased(job.id, &job.txid, &job.identity, &vault_uuid) {
                Ok(true) => {
                    broadcasted.push(job.txid.clone());
                    state.clear_relay_floor_skips(job.id); // D108: a re-send gets its own holds
                    state.clear_node_not_ready(job.id); // D122: counted per spell of refusals
                    log(&store, "tx.broadcast", &format!("id={} txid={} {fields}", job.id, job.txid));
                    keep_gap_after_late_send(&store, &engine, plan_id, job.id, now, late_grace);
                }
                Ok(false) => tracing::warn!(tx = job.id, txid = %job.txid,
                    "broadcast result dropped: lease no longer valid (row changed mid-pass); \
                     the network send is idempotent and the next pass reconciles"),
                Err(e) => tracing::warn!(tx = job.id, error = %e, "recording leased broadcast"),
            }
        }
        for (job, floor, rate, holds) in &relay_held {
            // D107: never sent — the server's node would refuse this rate. Released so the
            // row is due again; nothing was exposed, no strike; the next beat tries another
            // server (this one goes last).
            let _ = engine.release_broadcast_lease(job.id);
            log(&store, "chain.broadcast_server_relay_floor", &format!(
                "id={} txid={} server={} relay_floor={} tx_rate={} holds={holds}/{RELAY_FLOOR_HOLDS_PER_TX} — NOT sent: this \
                 server's node does not relay below {} sat/vB; nothing was exposed and the transaction is due \
                 again through another server",
                job.id, job.txid, route.server, fmt_sat_vb(*floor), fmt_sat_vb(*rate), fmt_sat_vb(*floor)));
        }
        for job in dropped {
            // Never sent (the pre-send marker refused): the lease is released so the row
            // is due again; nothing was exposed.
            let _ = engine.release_broadcast_lease(job.id);
            log(&store, "tx.send_aborted", &format!(
                "id={} txid={} trigger={trigger} — NOT sent: the engine was paused or the row moved on \
                 right before the bytes would have left; nothing was exposed and the transaction \
                 is due again",
                job.id, job.txid));
        }
        for (job, send_error, check_error) in unknown {
            log(&store, "tx.broadcast_unknown", &format!(
                "id={} txid={} {} — the send errored and the server could not be asked whether \
                 it holds the transaction, so the outcome is unknown: the lease is kept (no \
                 re-send, no reset) and a later pass asks the network again. send_error={send_error} \
                 check_error={check_error}",
                job.id, job.txid, sent_fields(job.id)));
        }
        for (id, txid, tx_rate, market_rate) in &below_market {
            log(&store, "tx.fee_below_market",
                &format!("id={id} txid={txid} tx_rate={tx_rate:.2} market_rate={market_rate:.2} — fee was baked at plan time; the tx was still broadcast; re-plan if it never confirms"));
        }
        for (job, err) in &not_ready {
            // D122: the bytes WERE handed to the server (the exposure marker stays, so the
            // reset gate still treats the row as possibly live), but its node refused them
            // as not ready. Released: the row is due again on a later beat; no strike.
            let _ = engine.release_broadcast_lease(job.id);
            log(&store, "tx.send_node_not_ready", &format!(
                "id={} txid={} holds={} hold_limit={}h handed_to_server=yes {} error={err} — NOT a strike: \
                 the node behind the server is not ready yet (starting up or catching up after a restart); \
                 the transaction is due again on a later beat",
                job.id, job.txid,
                state.node_not_ready_count(job.id),
                NODE_NOT_READY_HOLD_SECS / 3600,
                sent_fields(job.id)));
        }
        for (job, err) in failed {
            let _ = engine.release_broadcast_lease(job.id);
            handed.insert(job.id);
            strikes.push((job.id, 0, err));
        }
        for (id, strike_n, err) in strikes.iter_mut() {
            // Before the counter moves: `failures_before` is what it was for this attempt.
            let fields = if handed.contains(id) {
                format!("handed_to_server=yes {}", sent_fields(*id))
            } else {
                format!("handed_to_server=no trigger={trigger}")
            };
            match engine.record_broadcast_failure(*id) {
                Ok(n) => {
                    *strike_n = n;
                    // D92: every failed attempt is in the trail, not only the last one.
                    log(&store, "tx.broadcast_attempt_failed", &format!(
                        "id={id} strike={n}/{BROADCAST_STRIKE_LIMIT} {fields} error={err}"));
                    if n >= BROADCAST_STRIKE_LIMIT && engine.mark_failed(*id).unwrap_or(false) {
                        marked_failed.push(*id);
                        log(&store, "tx.broadcast_failed",
                            &format!("id={id} strikes={n} last_error={} — isolated so the rest of the plan continues. Its signed bytes WERE handed to the server: the row stays under the reset gate (a server can claim failure for a tx it relayed); retry it, wait for the scheduler to notice it in a block, or archive the plan with POST /plan/complete", err));
                    }
                }
                Err(e) => tracing::warn!(tx = id, error = %e, "recording broadcast failure"),
            }
        }
        if deferred > 0 {
            log(&store, "scheduler.backlog",
                &format!("{} txs due; sending {} per beat — catch-up paced to preserve the stagger", jobs.len() + deferred, jobs.len()));
        }
    }
    if recovered > 0 {
        tracing::info!(recovered, "resolved interrupted broadcasts via durable leases");
    }
    Ok(BroadcastSummary {
        broadcasted,
        strikes,
        marked_failed,
        deferred,
        rotated: identity_info.rotated,
        // D132: a pass the address check held still asked the send server about its
        // interrupted sends (it answered, so the network was reached); the note says why
        // nothing else went out.
        circuit_note: check_held.unwrap_or(identity_info.circuit_note),
        held: false,
        paced: None,
        reached_network: true,
    })
}

/// The newest signed raw tx of a planned tx row, decoded. `None` when there is no blob or
/// it does not decode.
pub(crate) fn signed_tx_of(store: &store::Store, id: i64) -> Option<bdk_wallet::bitcoin::Transaction> {
    let raw: String = store
        .conn()
        .query_row(
            "SELECT psbt_base64 FROM psbts WHERE planned_tx_id = ?1 AND kind='signed' ORDER BY id DESC LIMIT 1",
            [id],
            |r| r.get(0),
        )
        .ok()?;
    let bytes = hex::decode(raw).ok()?;
    bdk_wallet::bitcoin::consensus::encode::deserialize(&bytes).ok()
}

/// Broadcast what's due (scheduler path): isolated pass WITH identity rotation, paced to
/// AT MOST ONE tx per beat (the catch-up rule — see the module contract), plus the
/// audit-trail events. Kept as the beat's entry point so the event shape stays stable.
fn broadcast_batch(state: &Arc<AppState>, plan_id: i64, now: u64) -> Result<BroadcastSummary, String> {
    let out = broadcast_pass(state, plan_id, now, true, Some(1), "heartbeat")?;
    if !out.broadcasted.is_empty() {
        let store = state.store_guard().map_err(|e| e.message)?;
        log(
            &store,
            "scheduler.broadcast",
            &format!("count={} deferred={} rotated={} circuit=\"{}\"", out.broadcasted.len(), out.deferred, out.rotated, out.circuit_note),
        );
        tracing::info!(
            count = out.broadcasted.len(),
            deferred = out.deferred,
            strikes = out.strikes.len(),
            marked_failed = out.marked_failed.len(),
            rotated = out.rotated,
            circuit = %out.circuit_note,
            "scheduler broadcast due txs"
        );
    } else {
        let store = state.store_guard().map_err(|e| e.message)?;
        if out.held {
            // Not per beat: the transition into failure is logged by `rotate_for_broadcast`;
            // here just keep the operator log honest about WHY nothing went out.
            tracing::warn!(due = out.deferred, note = %out.circuit_note, "broadcast held: identity rotation failed (mainnet policy)");
        }
        if let Some(wait) = out.paced {
            // Rare by construction (a beat only lands inside the pace floor after a manual
            // tick or a re-send), so one event per occurrence cannot flood the trail (D92).
            log(&store, "scheduler.broadcast_paced",
                &format!("due={} wait_secs={wait} — nothing sent this beat: {}", out.deferred, out.circuit_note));
        }
        if out.rotated {
            // Rotation happened even if nothing went out this beat — still auditable.
            log(&store, "chain.identity_rotated", &out.circuit_note);
        }
        if !out.marked_failed.is_empty() {
            log(&store, "scheduler.broadcast_failures",
                &format!("marked_failed={:?} strikes={}", out.marked_failed, out.strikes.len()));
        }
    }
    Ok(out)
}

/// Pure decision for one watched tx, given the synced wallet's view (Fix D).
/// Unit-testable without network or a real wallet.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConfirmDecision {
    /// Our stored txid sits in block `height` (`block_hash`), with `confirmations` blocks
    /// on top of it as measured against the VERIFIED tip (audit F4). Whether that meets
    /// the required depth is decided when the observation is recorded.
    InBlock { height: u32, block_hash: String, confirmations: u32 },
    /// Seen only in mempool (or not at all) and no competing spend — keep waiting; for a
    /// `confirming` tx this means its block dropped out of the chain (reorg).
    Pending,
    /// A DIFFERENT tx spent at least one planned input — ours can never land unless that
    /// competitor is evicted.
    Conflicted(String),
}

/// Decide a watched tx's fate from sync data: the block anchor of OUR txid (None =
/// mempool/absent), the verified chain tip (None = the header check failed — the caller
/// then records nothing), and, per planned input, the list of txids seen spending it.
pub(crate) fn confirm_decision(
    our_txid: &str,
    our_anchor: Option<(u32, String)>,
    tip: Option<u32>,
    input_spenders: &[Vec<String>],
) -> ConfirmDecision {
    if let Some((height, block_hash)) = our_anchor {
        // Depth is measured against the verified tip only: an anchor ABOVE the tip (the
        // server's view regressed within tolerance) counts as zero confirmations rather
        // than as a made-up depth.
        let confirmations = match tip {
            Some(t) if t >= height => t - height + 1,
            _ => 0,
        };
        return ConfirmDecision::InBlock { height, block_hash, confirmations };
    }
    // Not in a block: any input spent by a tx that isn't ours = conflict (external spend /
    // RBF competitor). Our own mempool tx legitimately appears as a spender of its inputs.
    for spenders in input_spenders {
        if let Some(foreign) = spenders.iter().find(|s| s.as_str() != our_txid) {
            return ConfirmDecision::Conflicted(foreign.clone());
        }
    }
    ConfirmDecision::Pending
}

/// Where a block anchor stands against the verified header chain (post-remediation H1).
/// bdk records an anchor after a merkle proof against a header it fetched itself with
/// `block.header(h)` — a header nobody has checked for work or linkage. Only an anchor
/// whose hash IS the verified chain's header at that height may count.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AnchorCheck {
    /// No anchor (mempool / unseen).
    Absent,
    /// The anchor's hash equals the verified header at its height.
    Verified { height: u32, block_hash: String },
    /// The anchor's height lies outside the verified window (deeper than the fetch cap,
    /// above the tip) or no verified chain exists this beat: cannot be judged — never
    /// counted, never demoted.
    Unverifiable { height: u32 },
    /// The anchor's hash differs from the verified header at that height: the server
    /// served a forged block header for our transaction's inclusion proof.
    Forged { height: u32, served: String, verified: String },
}

/// Tie a bdk block anchor to the verified chain: see [`AnchorCheck`].
pub(crate) fn anchor_check(
    anchor: Option<(u32, String)>,
    headers: Option<&chain::HeaderCheck>,
) -> AnchorCheck {
    let Some((height, served)) = anchor else { return AnchorCheck::Absent };
    let Some(headers) = headers else { return AnchorCheck::Unverifiable { height } };
    match headers.hash_at(height) {
        None => AnchorCheck::Unverifiable { height },
        Some(v) if v.to_string() == served => AnchorCheck::Verified { height, block_hash: served },
        Some(v) => AnchorCheck::Forged { height, served, verified: v.to_string() },
    }
}

/// May a `confirming` tx whose anchor vanished be demoted (reorg) on this beat's evidence?
/// (post-remediation M8.) Only a VERIFIED chain that no longer contains the anchor AND
/// coherently shows what became of the tx may: every descriptor scan succeeded, the
/// headers verified, and the scan either still shows our tx (unconfirmed — back in the
/// mempool) or shows at least one of its inputs as unspent again (the chain released
/// them). A scan that shows neither — no tx, no inputs, no spender — is what a blank or
/// lying server looks like, not a reorg: the tx stays `confirming` and is re-checked.
pub(crate) fn reorg_demotion_allowed(
    all_scans_ok: bool,
    headers_ok: bool,
    tx_still_seen: bool,
    any_input_live: bool,
) -> bool {
    all_scans_ok && headers_ok && (tx_still_seen || any_input_live)
}

/// What the confirm pass did with one watched tx. Factored out of [`confirm_landed`] so the
/// decision application (state writes + audit events) is unit-testable without a network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WatchOutcome {
    /// A tx reached the required depth and is now `confirmed`.
    Confirmed,
    /// A tx was seen in a block below the required depth: now `confirming` (or still
    /// confirming with a fresh depth measurement).
    Confirming,
    /// A `confirming` tx's block dropped out of the chain and no input of ours is spent
    /// elsewhere: back to `broadcasting`, where the re-broadcast step re-sends the SAME
    /// signed hex if the mempool lost it (audit F4; the design's "reorg → re-queued").
    Reorged,
    /// A CONFLICTED tx's own txid gained a block — the race resolved our way and the tx
    /// was promoted to confirming/confirmed (audit N5: without this, a conflicted winner
    /// was never noticed because the confirm pass inspected only `broadcasting` rows).
    ConflictWon,
    /// A broadcasting or confirming tx was newly flagged conflicted (foreign spender seen).
    NewConflict,
    /// A conflicted tx's COMPETITOR confirmed: ours is now provably dead, and the
    /// acknowledged plan-reset release is available. Logged once per (tx, foreign, height).
    ConflictLost,
    /// Nothing changed this beat.
    Pending,
}

/// Apply one watched tx's [`ConfirmDecision`] to the store: state transition + audit
/// events. `prior` is the state the row was read in (which watch list it came from);
/// `depth` is the network's required confirmation depth; `foreign_height` resolves a
/// competing spender's block height (None = still unconfirmed / unknown). Every write
/// goes through the engine, so a paused engine records nothing (§7 note 33). An `InBlock`
/// decision MUST already be tied to the verified chain by the caller ([`anchor_check`]).
// Eight explicit inputs on purpose: this is the one network-free seam the unit tests
// drive every (prior state × decision) pair through; bundling them into a struct would
// hide exactly what each case is made of.
#[allow(clippy::too_many_arguments)]
pub(crate) fn settle_watched_tx(
    store: &store::Store,
    engine: &Engine,
    id: i64,
    prior: TxState,
    our_txid: &str,
    decision: ConfirmDecision,
    depth: u32,
    foreign_height: &dyn Fn(&str) -> Option<u32>,
) -> WatchOutcome {
    match decision {
        ConfirmDecision::InBlock { height, block_hash, confirmations } => {
            match engine.record_confirmation(id, height, &block_hash, confirmations, depth) {
                Ok(TxState::Confirmed) => {
                    log(store, "tx.confirmed", &format!(
                        "id={id} txid={our_txid} height={height} confirmations={confirmations} depth={depth}"));
                    if prior == TxState::Conflicted {
                        log(store, "tx.conflict_won", &format!(
                            "id={id} txid={our_txid} height={height} — the competing spend was evicted and OUR tx confirmed at depth; nothing to do"));
                        WatchOutcome::ConflictWon
                    } else {
                        if !prior.is_network_exposed() {
                            log_exposed_but_mined(store, id, prior, our_txid, height);
                        }
                        WatchOutcome::Confirmed
                    }
                }
                Ok(TxState::Confirming) => {
                    if prior != TxState::Confirming {
                        log(store, "tx.confirming", &format!(
                            "id={id} txid={our_txid} height={height} confirmations={confirmations}/{depth} — seen in a block; held as confirming until it reaches depth {depth} (a reorg before then sends it back to broadcasting)"));
                    }
                    if prior == TxState::Conflicted {
                        log(store, "tx.conflict_won", &format!(
                            "id={id} txid={our_txid} height={height} — the competing spend was evicted and OUR tx is in a block ({confirmations}/{depth} confirmations); confirmed once it reaches depth"));
                        WatchOutcome::ConflictWon
                    } else {
                        if !prior.is_network_exposed() {
                            log_exposed_but_mined(store, id, prior, our_txid, height);
                        }
                        WatchOutcome::Confirming
                    }
                }
                Ok(_) => WatchOutcome::Pending,
                Err(_) => WatchOutcome::Pending, // paused, or the row changed under us
            }
        }
        ConfirmDecision::Conflicted(foreign) => {
            if prior == TxState::Conflicted {
                // Already flagged. The only news worth surfacing is the competitor
                // CONFIRMING — that makes ours provably dead and unlocks the release.
                if let Some(h) = foreign_height(&foreign) {
                    let detail = format!(
                        "id={id} our={our_txid} competing spend {foreign} confirmed at height {h} — our tx is provably dead; release it via plan reset (acknowledge) — the signed tx is archived first");
                    let already = store.conn().query_row(
                        "SELECT count(*) FROM events WHERE kind='tx.conflict_lost' AND detail=?1",
                        [&detail], |r| r.get::<_, i64>(0)).unwrap_or(0);
                    if already == 0 {
                        log(store, "tx.conflict_lost", &detail);
                    }
                    WatchOutcome::ConflictLost
                } else {
                    WatchOutcome::Pending // race still live — keep watching
                }
            } else if !prior.is_network_exposed() {
                // An exposed pre-broadcast row's input is being spent elsewhere. The row
                // keeps its state (a `failed` row the strike policy gave up on, or the
                // state a retry/rebuild left it in — F06); once that spender confirms the
                // row is provably dead and the acknowledged release proves it on-chain.
                let state = prior.db_str();
                let detail = match foreign_height(&foreign) {
                    Some(h) => format!(
                        "id={id} our={our_txid} state={state} — this tx's signed bytes were handed to the network earlier, and its input was spent by {foreign}, confirmed at height {h}: ours is provably dead; release it via plan reset (acknowledge_dead_conflicts) or archive the plan with /plan/complete"),
                    None => format!(
                        "id={id} our={our_txid} state={state} — this tx's signed bytes were handed to the network earlier, and its input is being spent by unconfirmed tx {foreign}; if that confirms the row is provably dead and releasable via plan reset (acknowledge_dead_conflicts)"),
                };
                log_once(store, "tx.failed_input_spent_elsewhere", &detail);
                WatchOutcome::Pending
            } else if engine.mark_conflicted(id).is_ok() {
                let reorg_note = if prior == TxState::Confirming {
                    " (a REORG dropped the block that held ours, and the new chain spends the input elsewhere)"
                } else {
                    ""
                };
                log(store, "tx.conflicted", &format!(
                    "id={id} our={our_txid} input also spent by unconfirmed tx {foreign}{reorg_note} — ours was ALREADY BROADCAST and can still confirm if the competitor is evicted. Do NOT reset or re-plan yet: wait (the tool promotes ours automatically if it wins); if {foreign} confirms instead, release via plan reset (acknowledge)"));
                WatchOutcome::NewConflict
            } else {
                WatchOutcome::Pending
            }
        }
        ConfirmDecision::Pending => {
            if prior == TxState::Confirming {
                // REORG: the block that held our tx is gone from the server's chain and no
                // input of ours is spent elsewhere. The signature is still valid — back to
                // the watched broadcasting state; the re-broadcast step re-sends the same
                // hex if the mempool lost it. Its inputs stay claimed throughout.
                if engine.record_reorg(id).is_ok() {
                    log(store, "tx.reorged", &format!(
                        "id={id} txid={our_txid} — the block that held this tx is no longer in the chain (reorg); back to broadcasting. The SAME signed transaction is re-sent if it left the mempool; nothing is re-signed and its inputs stay claimed"));
                    WatchOutcome::Reorged
                } else {
                    WatchOutcome::Pending
                }
            } else {
                WatchOutcome::Pending
            }
        }
    }
}

/// The M1 / F06 promotion event: a row whose signed bytes were handed to a server, and
/// which the workflow then carried on without (a strike-out, or a strike-out followed by a
/// retry or a rebuild), turned out to be in a block under the txid it was sent as.
fn log_exposed_but_mined(store: &store::Store, id: i64, prior: TxState, our_txid: &str, height: u32) {
    let since = match prior {
        TxState::Failed => "this tx had been marked failed after the server answered failure to every send".to_string(),
        TxState::Signed => "this tx was still signed (awaiting a re-send) after the server answered failure to a send".to_string(),
        other => format!(
            "this tx had been marked failed after the server answered failure to every send, and was then retried (state: {})",
            other.db_str()),
    };
    log(store, "tx.failed_but_mined", &format!(
        "id={id} txid={our_txid} height={height} — {since}, yet OUR txid is in a verified block: the server relayed \
         it (late, or while lying). Promoted; nothing is re-signed, and its record was never \
         erasable because its bytes had left this machine"));
}

/// The confirmed rows of `plan_id` still inside the reorg watch (D101): those whose
/// recorded depth is below [`SETTLED_WATCH_BLOCKS`]. Each beat writes the depth it
/// verified back into `confirmations`, so a row leaves the watch by itself once it is six
/// blocks deep — and a row confirmed long ago by an earlier build (depth recorded as 1,
/// anchor far below the header window) is written up and leaves it at the first beat
/// that knows the tip.
fn settled_rows_to_watch(store: &store::Store, plan_id: i64) -> Vec<(i64, String, u32, String)> {
    let Ok(mut stmt) = store.conn().prepare(
        "SELECT id, txid, confirmed_height, confirmed_block_hash FROM planned_txs
         WHERE plan_id = ?1 AND state = 'confirmed' AND txid IS NOT NULL
           AND confirmed_height IS NOT NULL AND confirmed_block_hash IS NOT NULL
           AND confirmations < ?2
         ORDER BY id",
    ) else { return Vec::new() };
    stmt.query_map(rusqlite::params![plan_id, SETTLED_WATCH_BLOCKS], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)? as u32, r.get::<_, String>(3)?))
        })
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default()
}

/// How many confirmed rows of `plan_id` are still under [`SETTLED_WATCH_BLOCKS`] blocks deep
/// (the reorg watch's rows, counted). While any is, the vault is not safe to erase (D117 —
/// review 2026-10-30, PR #4: one block counts as confirmed (D96), but a block can still be
/// orphaned, and an erased vault holds the only copy of the signed bytes).
///
/// The same rows [`settled_rows_to_watch`] picks — anchored (txid, height, block hash): a
/// row confirmed by a build that recorded no anchor is never watched, so its depth never
/// moves, and counting it would refuse the erase forever.
pub(crate) fn settling_count(store: &store::Store, plan_id: i64) -> i64 {
    store.conn().query_row(
        "SELECT count(*) FROM planned_txs WHERE plan_id = ?1 AND state = 'confirmed' AND confirmations < ?2
           AND txid IS NOT NULL AND confirmed_height IS NOT NULL AND confirmed_block_hash IS NOT NULL",
        rusqlite::params![plan_id, SETTLED_WATCH_BLOCKS], |r| r.get(0),
    ).unwrap_or(0)
}

/// What the reorg watch found for one confirmed row (D101).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SettledVerdict {
    /// The block is still the verified chain's header at its height; `depth` blocks deep.
    Still { depth: u32 },
    /// The height is below the verified window: too deep to judge, and past the watch.
    Beyond { depth: u32 },
    /// No verified chain this beat: nothing to say.
    Unknown,
    /// The recorded block is NOT the verified chain's header at that height, and the
    /// transaction now sits in another verified block.
    Moved { height: u32, block_hash: String, depth: u32 },
    /// The recorded block is NOT the verified chain's header at that height, and the
    /// transaction is in no verified block now.
    Gone { chain_hash: String },
}

/// Judge one confirmed row against this beat's verified chain (D101). Pure: the
/// recorded anchor, the verified headers, and bdk's current anchor for the txid.
pub(crate) fn settled_verdict(
    height: u32,
    block_hash: &str,
    headers: Option<&chain::HeaderCheck>,
    current_anchor: Option<(u32, String)>,
) -> SettledVerdict {
    let Some(h) = headers else { return SettledVerdict::Unknown };
    let depth_of = |at: u32| h.tip_height.saturating_sub(at) + 1;
    match h.hash_at(height) {
        None if height < h.start_height => SettledVerdict::Beyond { depth: depth_of(height) },
        None => SettledVerdict::Unknown,
        Some(v) if v.to_string() == block_hash => SettledVerdict::Still { depth: depth_of(height) },
        Some(v) => match current_anchor {
            Some((nh, nhash)) if h.hash_at(nh).is_some_and(|c| c.to_string() == nhash) && (nh, nhash.as_str()) != (height, block_hash) => {
                SettledVerdict::Moved { height: nh, block_hash: nhash, depth: depth_of(nh) }
            }
            _ => SettledVerdict::Gone { chain_hash: v.to_string() },
        },
    }
}

/// Apply the reorg watch to the confirmed rows (D101): write the verified depth back,
/// report a block that left the chain once per (row, block), report a transaction seen
/// again in a new block once per (row, block) and record the new anchor. The state
/// column is never touched.
fn watch_settled_rows(store: &store::Store, settled: &[(i64, String, u32, String)], headers: Option<&chain::HeaderCheck>, wallets: &[wallet::WatchWallet]) -> usize {
    let mut suspected = 0usize;
    for (id, txid, height, block_hash) in settled {
        match settled_verdict(*height, block_hash, headers, tx_anchor(wallets, txid)) {
            SettledVerdict::Unknown => {}
            SettledVerdict::Still { depth } | SettledVerdict::Beyond { depth } => {
                let _ = store.conn().execute(
                    "UPDATE planned_txs SET confirmations = ?2 WHERE id = ?1 AND state = 'confirmed' AND confirmations < ?2",
                    rusqlite::params![id, depth]);
            }
            SettledVerdict::Moved { height: nh, block_hash: nhash, depth } => {
                log_once(store, "tx.reconfirmed", &format!(
                    "id={id} txid={txid} was_height={height} was_block={block_hash} height={nh} block={nhash} confirmations={depth} — the block this confirmed transaction was recorded in left the chain; the transaction is in a new verified block. Its record now points at that block; nothing else changed"));
                let _ = store.conn().execute(
                    "UPDATE planned_txs SET confirmed_height = ?2, confirmed_block_hash = ?3, confirmations = ?4 WHERE id = ?1 AND state = 'confirmed'",
                    rusqlite::params![id, nh, nhash, depth]);
            }
            SettledVerdict::Gone { chain_hash } => {
                suspected += 1;
                log_once(store, "tx.reorg_suspected", &format!(
                    "id={id} txid={txid} height={height} block={block_hash} chain_block_at_height={chain_hash} — the block this CONFIRMED transaction was recorded in is no longer the verified chain's block at that height, and the transaction is in no verified block right now. The record stays confirmed (the plan, its coins and its labels were settled on it); the watch continues for six blocks. If the transaction is not seen again, its outputs do not exist on the chain: check the destination wallet and the server before trusting this migration's result"));
            }
        }
    }
    suspected
}

/// The required confirmation depth for this vault: the network's policy
/// ([`chain::confirmation_depth`] — one block since D96) or the vault's `confirm.depth`
/// setting when that is HIGHER. A vault can raise the bar, never lower it. Capped at 100
/// so a typo cannot make a plan unfinishable.
pub(crate) fn confirmation_depth_for(store: &store::Store, network: crate::state::Network) -> u32 {
    let base = chain::confirmation_depth(network);
    let raised = store
        .get_setting(CONFIRM_DEPTH_SETTING)
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(0);
    base.max(raised).min(100)
}

/// Vault setting that RAISES the confirmation depth above the network default.
pub(crate) const CONFIRM_DEPTH_SETTING: &str = "confirm.depth";

/// How many recent headers the beat verifies (linkage + PoW + tip agreement) at minimum
/// before any confirmation is recorded: covers mainnet's depth of 6 with margin. The
/// window extends DOWN to the deepest watched anchor (H1), capped at the chain crate's
/// `MAX_VERIFIED_HEADERS`. The conflict-release proof (R2) verifies the same
/// window before it believes a competitor's confirmation.
pub(crate) const HEADER_CHECK_COUNT: usize = 12;

/// What one confirm pass did, in counts (the manual tick reports it).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ConfirmSummary {
    pub confirmed: usize,
    pub confirming: usize,
    pub reorged: usize,
    pub conflicted: usize,
    /// Watched rows left untouched: header check failed, anchor unverifiable/forged, scan
    /// incomplete or incoherent.
    pub skipped: usize,
    /// Rows (not yet conflicted) whose input the server ALSO reports spent by an unconfirmed
    /// tx that bdk's canonical view hides behind ours — a `tx.contested` warning; no state
    /// change, nothing released (decision #12).
    pub contested: usize,
    /// D101: confirmed rows whose block left the verified chain this beat (reported, not
    /// changed).
    pub reorg_suspected: usize,
}

/// Mark watched txs confirmed once they're on-chain AT DEPTH — BY TXID, not by inference —
/// re-check `confirming` txs for depth growth or a reorg, keep watching CONFLICTED txs
/// until their race actually resolves (audit N5), and watch every EXPOSED row still in a
/// pre-broadcast state for a late/lying relay (M1; by marker, not by state — audit F06).
///
/// Fix D: the old heuristic ("inputs no longer live UTXOs ⇒ confirmed") had two false
/// positives: (a) an input spent by a DIFFERENT tx (external spend / RBF) vanished from the
/// live set and we'd wrongly report success; (b) our own mempool tx can remove inputs from
/// the unspent set before any block exists. Now: our stored txid must have a block anchor
/// to count at all, and a foreign spender flags the tx CONFLICTED (loud, user-facing).
///
/// F4 / H1: one confirmation is no longer terminal. A tx first seen in a block becomes
/// `confirming`; its depth (verified tip − height + 1) is re-measured every beat, and it is
/// `confirmed` only at the network's required depth. Before ANY confirmation is recorded the
/// beat verifies the server's headers (chain linkage, proof-of-work, mainnet difficulty
/// floor, tip monotonicity — [`chain::ChainService::verify_headers_back_to`]) over a window
/// that reaches down to the deepest watched anchor, and the anchor bdk recorded for OUR
/// txid must be THE header of that verified chain at its height ([`anchor_check`]): a
/// header the server served only for the inclusion proof (`block.header`), forged while its
/// `block.headers` batch stays honest, is refused with `chain.header_check_failed` naming
/// the height. A failed header check records nothing this beat.
///
/// M8: a `confirming` tx whose anchor vanished is demoted to `broadcasting` (reorg) only
/// on a beat whose descriptor scans all succeeded, whose headers verified, AND whose scan
/// coherently shows what became of the tx ([`reorg_demotion_allowed`]) — a blank scan
/// looks exactly like "our tx vanished" and is refused as authoritative, as the prune
/// already refuses it.
///
/// N5: `conflicted` is not a dead end — the foreign spender may itself be evicted. Each
/// beat re-runs the same txid-matched decision over conflicted rows: ours in a block →
/// promoted (`tx.conflict_won`); competitor confirmed → `tx.conflict_lost` logged once so
/// the UI can honestly offer the acknowledged release; otherwise keep waiting.
fn confirm_landed(state: &Arc<AppState>, watch: &WatchLists, vault_uuid: &str) -> Result<ConfirmSummary, String> {
    // The watched txids (short lock) — the header window must reach their anchors. The
    // settled rows (D101) are not among them: while they matter they sit inside the
    // standard window, and a row older than it leaves the watch at this beat.
    let watched_txids: Vec<String> = {
        let store = state.store_guard().map_err(|e| e.message)?;
        watch
            .iter()
            .filter_map(|(id, _)| {
                store
                    .conn()
                    .query_row("SELECT txid FROM planned_txs WHERE id = ?1", [id], |r| r.get::<_, Option<String>>(0))
                    .ok()
                    .flatten()
            })
            .collect()
    };
    // Sync every old-wallet descriptor once + verify headers (network I/O before the lock).
    let sync = sync_old_wallet(state, &watched_txids)?;
    settle_confirm_pass(state, watch, vault_uuid, &sync)
}

/// The write half of [`confirm_landed`]: re-acquire the store and settle every watched row
/// from `sync`. Split out so the seam between the lock-free sync and the re-lock is
/// testable without a network (R1 / re-audit §4 item 1). `vault_uuid` is the vault the
/// watch lists were gathered from: the settlement is refused outright when the vault open
/// NOW is a different one — `sync_old_wallet` re-checks the UUID for its own upsert, but a
/// switch landing between its return and this re-lock would otherwise write vault A's
/// verdicts onto vault B's rows of the same ids (every vault counts ids from 1).
fn settle_confirm_pass(
    state: &Arc<AppState>,
    watch: &WatchLists,
    vault_uuid: &str,
    sync: &OldWalletSync,
) -> Result<ConfirmSummary, String> {
    let store = state.store_guard().map_err(|e| e.message)?;
    if store.vault_uuid().map_err(|e| e.to_string())? != vault_uuid {
        tracing::error!("confirm pass aborted: the open vault changed between the scan and the settlement — nothing recorded");
        return Err("the open vault changed during the confirm pass — nothing was recorded".into());
    }
    // The pause flag gates every confirmation write (§7 note 33) — checked here, at write
    // time, not only at the top of the beat.
    let engine = Engine::with_paused(&store, state.is_paused());
    let depth = confirmation_depth_for(&store, state.network());
    let headers = match &sync.headers {
        Ok(h) => {
            if let Some(note) = &h.note {
                log_once(&store, "chain.header_note", note);
            }
            Some(h)
        }
        // D112: a server that did not answer has failed no check — a note, like any outage.
        Err(e) if sync.headers_unreachable => {
            log_once(&store, "chain.headers_unreachable", &format!(
                "{e} — the server did not answer the block-header request; no confirmation is recorded this beat and the next beat asks again"));
            tracing::warn!(error = %redact_for_log(e), "headers not fetched; recording no confirmations this beat");
            None
        }
        Err(e) => {
            log_once(&store, "chain.header_check_failed", &format!(
                "{e} — no confirmation is recorded until the server's headers verify (chain linkage, proof-of-work, tip monotonicity)"));
            tracing::warn!(error = %redact_for_log(e), "header check failed; recording no confirmations this beat");
            None
        }
    };
    let tip = headers.map(|h| h.tip_height);
    let mut summary = ConfirmSummary::default();
    for (id, prior) in watch.iter() {
        let our_txid: String = match store.conn().query_row(
            "SELECT txid FROM planned_txs WHERE id = ?1", [id], |r| r.get(0),
        ) {
            Ok(t) => t,
            Err(_) => continue, // no txid recorded (shouldn't happen) — leave as-is
        };
        let inputs = planned_input_outpoints(&store, id);
        if inputs.is_empty() {
            continue;
        }
        // Lookups span every synced wallet (per script type). The anchor counts ONLY when
        // it is the verified chain's own header at that height (H1).
        let anchor = match anchor_check(tx_anchor(&sync.wallets, &our_txid), headers) {
            AnchorCheck::Absent => None,
            AnchorCheck::Verified { height, block_hash } => Some((height, block_hash)),
            AnchorCheck::Unverifiable { height } => {
                if headers.is_some() {
                    log_once(&store, "chain.header_check_failed", &format!(
                        "id={id} txid={our_txid} — the block anchor at height {height} lies outside the verified header window (the server's chain could be verified only down to height {}); no confirmation is recorded from it",
                        headers.map(|h| h.start_height).unwrap_or(0)));
                }
                summary.skipped += 1;
                continue;
            }
            AnchorCheck::Forged { height, served, verified } => {
                log_once(&store, "chain.header_check_failed", &format!(
                    "id={id} txid={our_txid} — the header the server served for OUR transaction's block at height {height} ({served}) is NOT the header at height {height} in its own verified chain ({verified}): a forged inclusion proof; no confirmation is recorded"));
                tracing::warn!(tx = id, height, "forged block anchor refused (served header differs from the verified chain)");
                summary.skipped += 1;
                continue;
            }
        };
        let spenders: Vec<Vec<String>> = inputs
            .iter()
            .map(|op| {
                let mut all: Vec<String> = Vec::new();
                for w in &sync.wallets {
                    all.extend(w.spending_txs_of(op));
                }
                all
            })
            .collect();
        let decision = confirm_decision(&our_txid, anchor, tip, &spenders);
        // Fail closed (F4 / M8): no confirmation on a beat whose header check failed; no
        // reorg demotion unless a VERIFIED, complete, coherent chain view lost the anchor.
        let decision = match decision {
            ConfirmDecision::InBlock { .. } if tip.is_none() => {
                summary.skipped += 1;
                continue;
            }
            ConfirmDecision::Pending if prior == TxState::Confirming => {
                let tx_still_seen = tx_seen(&sync.wallets, &our_txid);
                let any_input_live = inputs.iter().any(|op| sync.live.contains(op));
                if !reorg_demotion_allowed(sync.all_scans_ok, tip.is_some(), tx_still_seen, any_input_live) {
                    log_once(&store, "chain.scan_suspicious", &format!(
                        "id={id} txid={our_txid} — the server's view no longer shows the block that held this confirming tx, but the view is not authoritative (scans complete: {}, headers verified: {}, tx still visible: {tx_still_seen}, an input back as unspent: {any_input_live}) — a blank, incomplete or lying scan looks exactly like a reorg; the tx stays confirming and is re-checked next beat",
                        sync.all_scans_ok, tip.is_some()));
                    summary.skipped += 1;
                    continue;
                }
                ConfirmDecision::Pending
            }
            d => d,
        };
        // Decision #12 — a competitor the canonical view hides. `spending_txs_of` reads
        // bdk's canonical listing, which names exactly one of two conflicting unconfirmed
        // spends; when the server reports OUR tx alongside a competitor and ours is the one
        // listed, the decision above is `Pending` and the row would sit silently
        // `broadcasting`. Read the raw graph and WARN — `tx.contested`, once per (tx,
        // competitor, input) — without touching state, claim or the release gate: a read
        // server's mempool claim proves nothing and the race is open (ours is promoted if
        // it lands; a competitor that is mined turns the row `conflicted` through the path
        // above, exactly as a competitor that displaces ours from the mempool does today).
        if decision == ConfirmDecision::Pending && prior != TxState::Conflicted {
            let hidden: std::collections::BTreeSet<(String, String)> = inputs
                .iter()
                .flat_map(|op| {
                    sync.wallets
                        .iter()
                        .flat_map(|w| w.all_spenders_of(op))
                        .filter(|t| t != &our_txid)
                        .map(|t| (op.clone(), t))
                        .collect::<Vec<_>>()
                })
                .collect();
            if !hidden.is_empty() {
                for (op, foreign) in &hidden {
                    log_once(&store, "tx.contested", &format!(
                        "id={id} our={our_txid} — the server reports an unconfirmed tx {foreign} spending input {op} alongside ours: a competing spend is in its mempool. WARNING ONLY — nothing is changed: the race is open and ours can still confirm (the tool promotes it automatically); if {foreign} is mined instead this tx becomes conflicted, and once {foreign} is proven at depth it is releasable via plan reset (acknowledge). A read server's mempool claim is unproven"));
                }
                tracing::warn!(tx = id, competitors = hidden.len(), "a competing unconfirmed spend is reported alongside our broadcast tx (contested — warning only)");
                summary.contested += 1;
            }
        }
        // A competitor's block counts only under the same tie as our own (R2): bdk's
        // anchor for it, verified against the header chain — never a raw height from a
        // header nobody checked. The "provably dead — release it" prompt this feeds must
        // not be raised by a forged anchor (the release itself re-proves it at depth).
        let foreign_height = |txid: &str| match anchor_check(tx_anchor(&sync.wallets, txid), headers) {
            AnchorCheck::Verified { height, .. } => Some(height),
            _ => None,
        };
        match settle_watched_tx(&store, &engine, id, prior, &our_txid, decision, depth, &foreign_height) {
            WatchOutcome::Confirmed => summary.confirmed += 1,
            WatchOutcome::Confirming | WatchOutcome::ConflictWon => summary.confirming += 1,
            WatchOutcome::Reorged => summary.reorged += 1,
            WatchOutcome::NewConflict => summary.conflicted += 1,
            WatchOutcome::ConflictLost | WatchOutcome::Pending => {}
        }
    }
    // D101: the confirmed rows still under the reorg watch.
    summary.reorg_suspected = watch_settled_rows(&store, &watch.settled, headers, &sync.wallets);
    if summary.reorg_suspected > 0 {
        tracing::warn!(rows = summary.reorg_suspected, "a confirmed transaction's block is no longer in the verified chain (reorg suspected) — state unchanged, see tx.reorg_suspected");
    }
    if summary.confirmed > 0 {
        log(&store, "scheduler.confirmed", &format!("count={} depth={depth}", summary.confirmed));
        tracing::info!(confirmed = summary.confirmed, depth, "scheduler confirmed txs at depth");
    }
    if summary.confirming > 0 {
        tracing::info!(confirming = summary.confirming, depth, "scheduler observed txs in blocks below depth");
    }
    if summary.reorged > 0 {
        tracing::warn!(reorged = summary.reorged, "scheduler demoted reorged txs back to broadcasting");
    }
    if summary.conflicted > 0 {
        tracing::warn!(conflicted = summary.conflicted, "scheduler flagged conflicted txs (inputs spent by foreign txs)");
    }
    if summary.skipped > 0 {
        tracing::warn!(skipped = summary.skipped, "watched txs left untouched this beat (header check failed, anchor unverifiable, or scans incomplete/incoherent)");
    }
    if summary.contested > 0 {
        tracing::warn!(contested = summary.contested, "broadcast txs with a competing unconfirmed spend visible in the server's mempool (warning only — no state changed)");
    }
    Ok(summary)
}

/// The block anchor (height, block hash) of `txid` in any of the synced wallets; `None` when
/// unconfirmed or unseen. Read from BDK's anchor, which `bdk_electrum` only records after a
/// merkle-inclusion proof against the header it fetched with `block.header(h)` — a header
/// NOBODY has checked for work or linkage. It counts only once [`anchor_check`] has tied
/// its hash to the chain [`chain::ChainService::verify_headers_back_to`] vouches for (H1).
fn tx_anchor(wallets: &[wallet::WatchWallet], txid: &str) -> Option<(u32, String)> {
    use bdk_wallet::chain::ChainPosition;
    let txid: bdk_wallet::bitcoin::Txid = txid.parse().ok()?;
    wallets.iter().find_map(|w| {
        w.bdk().transactions().find(|t| t.tx_node.txid == txid).and_then(|t| match t.chain_position {
            ChainPosition::Confirmed { anchor, .. } => {
                Some((anchor.block_id.height, anchor.block_id.hash.to_string()))
            }
            ChainPosition::Unconfirmed { .. } => None,
        })
    })
}

/// Is `txid` present at all in any synced wallet's graph (block or mempool)?
fn tx_seen(wallets: &[wallet::WatchWallet], txid: &str) -> bool {
    let Ok(txid) = txid.parse::<bdk_wallet::bitcoin::Txid>() else { return false };
    wallets.iter().any(|w| w.bdk().transactions().any(|t| t.tx_node.txid == txid))
}

/// Result of one old-wallet sync pass (network) — what the confirm pass and the completion
/// verification decide from.
struct OldWalletSync {
    /// The live (unspent) outpoint set across every descriptor that scanned successfully.
    live: std::collections::HashSet<String>,
    /// The synced wallets, for txid/anchor/spend lookups across script types.
    wallets: Vec<wallet::WatchWallet>,
    /// Whether EVERY descriptor scan succeeded — the live set is only complete then.
    all_scans_ok: bool,
    /// Which descriptors failed (`script_type: error`), for honest reporting.
    failed: Vec<String>,
    /// The verified chain (tip + per-height hashes down to the deepest watched anchor), or
    /// why the header check failed.
    headers: Result<chain::HeaderCheck, String>,
    /// The header fetch failed because the server did not answer (D112) — an outage, not
    /// a failed check.
    headers_unreachable: bool,
}

/// Full-scan EVERY old-wallet descriptor (P2.5: funds at legacy/PSH/taproot addresses are
/// visible, not just wpkh), verify the server's headers — over a window reaching down to
/// the deepest block anchor among `watched_txids` (H1) — upsert the found UTXOs into the
/// store with their REAL script type, and — when every scan succeeded — prune rows that
/// left the live set under the note-12/57 safety rules ([`prune_spent_utxos`]).
/// Network I/O — call WITHOUT the store lock held.
fn sync_old_wallet(state: &Arc<AppState>, watched_txids: &[String]) -> Result<OldWalletSync, String> {
    let (descriptors, vault_uuid): (Vec<(String, String, i64)>, String) = {
        let store = state.store_guard().map_err(|e| e.message)?;
        let vault_uuid = store.vault_uuid().map_err(|e| e.to_string())?;
        // Only the ACTIVE old-wallet set is a scan target (F1: superseded imports are
        // history — scanning them would resurrect a replaced wallet's coins).
        let mut stmt = store.conn()
            .prepare("SELECT descriptor, script_type, id FROM wallets WHERE role='old' AND active=1 ORDER BY id")
            .map_err(|e| e.to_string())?;
        let rows: Vec<(String, String, i64)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok()).collect();
        (rows, vault_uuid)
    };
    let network = state.network();
    let svc = chain_service(state)?;
    let mut wallets = Vec::new();
    let mut utxo_rows: Vec<(i64, String, wallet::LocalUtxo)> = Vec::new();
    let mut failed = Vec::new();
    for (desc, script_type, wallet_id) in descriptors {
        let mut w = wallet::WatchWallet::from_descriptor(&desc, network).map_err(|e| e.to_string())?;
        match svc.full_scan_wallet(&mut w) {
            Ok(utxos) => {
                utxo_rows.extend(utxos.into_iter().map(|u| (wallet_id, script_type.clone(), u)));
                wallets.push(w);
            }
            Err(e) => {
                tracing::warn!(script_type = %script_type, error = %redact_for_log(&e.to_string()), "scheduler: old-wallet descriptor scan failed (others continue)");
                failed.push(format!("{script_type}: {e}"));
                wallets.push(w); // keep the wallet for spend lookups even if its scan hiccuped
            }
        }
    }
    let all_scans_ok = failed.is_empty();
    // Header authenticity (F4/H1): verified on the same connection the scans used, over a
    // window that reaches the deepest anchor the caller needs to tie to the chain.
    let deepest_anchor = watched_txids
        .iter()
        .filter_map(|t| tx_anchor(&wallets, t).map(|(h, _)| h))
        .min();
    let headers = svc.verify_headers_back_to(HEADER_CHECK_COUNT, deepest_anchor);
    let headers_unreachable = matches!(headers, Err(chain::Error::Unreachable(_)));
    let headers = headers.map_err(|e| e.to_string());
    let live: std::collections::HashSet<String> = utxo_rows.iter().map(|(_, _, u)| u.outpoint.clone()).collect();

    // Upsert into the store (short lock) so the UI's UTXO list is fresh. Enrichment fields
    // (is_change, confirmation height/time) ride along; address_history_count does NOT —
    // that's an extra electrum round-trip per beat (chatter over Tor for data that only
    // changes when the address is touched), so it refreshes on the explicit sync route only.
    let store = state.store_guard().map_err(|e| e.message)?;
    // Audit F2 / §7 note 8: the scan ran lock-free; the vault open NOW must be the one the
    // descriptors came from, or these coins belong to a different vault. The confirm pass
    // that called us aborts too (its watch lists were read from the origin vault).
    if store.vault_uuid().map_err(|e| e.to_string())? != vault_uuid {
        return Err("the open vault changed during the scheduler's scan — results dropped".into());
    }
    upsert_utxos(&store, &utxo_rows);
    // Prune what left the live set — ONLY against a complete live set (§7 note 30 unified
    // with the route sync; the note-12/57 rules live in prune_spent_utxos).
    if all_scans_ok {
        let spender_seen = |op: &str| wallets.iter().any(|w| !w.spending_txs_of(op).is_empty());
        prune_spent_utxos(&store, &live, &spender_seen);
    } else {
        tracing::warn!("skipping spent-UTXO prune: at least one descriptor scan failed this beat");
    }
    Ok(OldWalletSync { live, wallets, all_scans_ok, failed, headers, headers_unreachable })
}

/// Upsert scanned UTXOs (`(wallet_id, script_type, utxo)`) with their enrichment fields.
/// Shared by the scheduler's sync and the route sync so both record the same shape.
pub(crate) fn upsert_utxos(store: &store::Store, rows: &[(i64, String, wallet::LocalUtxo)]) {
    // D50 (diff-review M2) defense in depth: a row may only hang off an ACTIVE wallet. A
    // scan that outlived a source replace (route or beat) must not resurrect the
    // superseded key's coins — nor re-anchor a same-key coin back onto its retired id.
    // Fails closed: an unreadable wallet table refuses every row.
    let active: std::collections::HashSet<i64> = store.conn()
        .prepare("SELECT id FROM wallets WHERE active = 1")
        .and_then(|mut s| s.query_map([], |r| r.get(0)).map(|it| it.filter_map(|r| r.ok()).collect()))
        .unwrap_or_default();
    for (wallet_id, script_type, u) in rows {
        if !active.contains(wallet_id) {
            tracing::warn!(wallet_id, "upsert refused: wallet no longer active (source replaced during the scan)");
            continue;
        }
        let _ = store.conn().execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations,
                                is_change, confirmed_height, confirmed_at_ts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(outpoint) DO UPDATE SET wallet_id=excluded.wallet_id, amount_sats=excluded.amount_sats, confirmations=excluded.confirmations, script_type=excluded.script_type,
                 is_change=excluded.is_change, confirmed_height=excluded.confirmed_height, confirmed_at_ts=excluded.confirmed_at_ts",
            rusqlite::params![u.outpoint, wallet_id, u.address, script_type, u.amount_sats, u.confirmations,
                              u.is_change, u.confirmed_height, u.confirmed_at_ts],
        );
    }
}

/// What a prune pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PruneOutcome {
    /// Unclaimed rows deleted because the scan SAW a spender of their outpoint.
    pub deleted: usize,
    /// Claimed rows that left the live set but were KEPT (their planned tx is not
    /// confirmed at depth — the row is released by the confirmed-input prune, a reset, or
    /// the completion archive, never by a scan).
    pub kept_claimed: usize,
    /// The scan was refused as authoritative for at least one coin: an unclaimed coin
    /// vanished from the live set with NO spending transaction in the scanned history,
    /// which is what a lying, lagging, or wrong-network server looks like. Nothing was
    /// deleted for those coins; `chain.scan_suspicious` names them.
    pub suspicious: bool,
}

/// Delete store UTXO rows that are no longer live on-chain, under the safety rules from
/// audit §7 notes 12/30/57 — shared by the scheduler's sync and the manual sync route.
/// `spender_seen(outpoint)` answers whether the scan observed a transaction spending it.
///
/// - a row CLAIMED by a planned tx (`spent_in_plan = 1`) is never deleted by a scan. Its
///   spending tx may merely be in the mempool (note 12 — the retry path still needs the
///   amount row), or the scan may be lying (note 57 — deleting the row would also drop
///   the claim and let the coin be planned twice). Claimed rows are released only by
///   [`prune_confirmed_inputs`] (txid-matched confirmation at depth), a plan reset, or
///   the completion archive;
/// - an UNCLAIMED row that left the live set is deleted only when the scan can EXPLAIN
///   why — it saw a transaction spending that outpoint (a coin spent elsewhere, note 30).
///   A coin that simply vanished — no spender in the history — is a server that hid
///   history (an empty-but-"successful" scan, note 57), not a spend: the row is kept and
///   `chain.scan_suspicious` says so.
pub(crate) fn prune_spent_utxos(
    store: &store::Store,
    live: &std::collections::HashSet<String>,
    spender_seen: &dyn Fn(&str) -> bool,
) -> PruneOutcome {
    let rows: Vec<(String, i64)> = store
        .conn()
        .prepare("SELECT outpoint, spent_in_plan FROM utxos")
        .and_then(|mut s| s.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map(|rows| rows.filter_map(|r| r.ok()).collect()))
        .unwrap_or_default();
    let kept_claimed = rows.iter().filter(|(op, c)| *c == 1 && !live.contains(op)).count();
    let (explained, unexplained): (Vec<&String>, Vec<&String>) = rows
        .iter()
        .filter(|(op, c)| *c == 0 && !live.contains(op))
        .map(|(op, _)| op)
        .partition(|op| spender_seen(op));
    let mut deleted = 0usize;
    for op in &explained {
        deleted += store
            .conn()
            .execute("DELETE FROM utxos WHERE outpoint = ?1 AND spent_in_plan = 0", rusqlite::params![op])
            .unwrap_or(0);
    }
    if deleted > 0 {
        log(store, "wallet.utxos_pruned", &format!(
            "{deleted} unclaimed coin(s) were spent elsewhere (a spending transaction is in the scanned history) and were removed: {}",
            explained.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
        tracing::info!(deleted, kept_claimed, "pruned spent unclaimed utxo rows");
    }
    let suspicious = !unexplained.is_empty();
    if suspicious {
        log_once(store, "chain.scan_suspicious", &format!(
            "a successful scan no longer shows {} previously known unclaimed coin(s) on the source wallet but shows NO transaction spending them: {} — treated as NOT authoritative (a lying, lagging, or wrong-network server looks exactly like this); the rows were kept. If the coins really were spent elsewhere, the spend appears in the next honest scan and the rows are removed then",
            unexplained.len(), unexplained.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
        tracing::warn!(unexplained = unexplained.len(), "scan hid known coins without a spender — refusing to prune them (suspicious)");
    }
    PruneOutcome { deleted, kept_claimed, suspicious }
}

/// Every tx of `plan_id` is `confirmed` (at depth) and there is at least one.
pub(crate) fn plan_all_confirmed(store: &store::Store, plan_id: i64) -> bool {
    store
        .conn()
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM planned_txs WHERE plan_id = ?1)
                AND NOT EXISTS (SELECT 1 FROM planned_txs WHERE plan_id = ?1 AND state != 'confirmed')",
            [plan_id],
            |r| r.get::<_, bool>(0),
        )
        .unwrap_or(false)
}

/// Verify a fully-confirmed plan's outcome against the chain (audit F5) and persist the
/// result on the plan row (`plans.verification`, JSON) — the ONLY basis for the UI's
/// "your funds are on the destination wallet" claim. Passes when:
///
/// 1. every source descriptor re-scanned successfully and the headers verified (down to
///    the deepest anchor among the plan's txs);
/// 2. none of the plan's input outpoints is still unspent on the source wallet;
/// 3. every tx's block anchor is THE verified chain's header at its height (H1 — the same
///    tie the confirm pass requires), at the required depth against the verified tip;
/// 4. the stored signed bytes of every tx hash to that anchored txid and pay exactly the
///    plan's destination outputs ([`local_output_proof`], offline).
///
/// 3 + 4 are the destination proof (decision #15 / D75): a txid commits to its outputs, and
/// bdk records an anchor only after a merkle-inclusion proof, so a txid at verified depth
/// puts its outputs at verified depth — cryptographically, from the SOURCE-side scan alone.
/// The server is never asked about a destination address here: the per-address
/// `script_history` sweep this used to run added only the same server's unproven word (a
/// strictly weaker channel than the anchor it had to agree with) at the price of handing
/// the read server one query per destination address.
///
/// Anything else is `failed` with every unverified item named; the plan stays
/// un-completed and the check re-runs next beat (a transient node hiccup heals itself).
/// A passing verdict also flips the plan to `completed` in the same vault-checked write
/// phase ([`mark_plan_completed_if_done`]) — the verdict and the flip can never land on
/// different vaults (R1). Also reports `source_residual_sats`: coins on the source wallet
/// that were never part of this plan (arrived later, or excluded as dust) — not a failure,
/// but the user must know.
///
/// A plan that is already `completed` is never re-verified (D57): its stored verdict
/// stands — the answer is whether that verdict is `verified` — and nothing is queried,
/// written or logged. The beat's gather already skips a completed plan; this is the
/// function's own guard for any other caller.
pub(crate) fn verify_plan_completion(state: &Arc<AppState>, plan_id: i64) -> Result<bool, String> {
    // Phase 1 (short lock): the plan's rows and, once they all read confirmed, each row's
    // newest stored signed bytes (the offline half of the proof reads them, never the net).
    type Row = (i64, Option<String>, String, String);
    let (rows, signed, vault_uuid, depth) = {
        let store = state.store_guard().map_err(|e| e.message)?;
        let (status, stored): (String, Option<String>) = store.conn()
            .query_row("SELECT status, verification FROM plans WHERE id = ?1", [plan_id],
                |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| format!("plan {plan_id}: {e}"))?;
        if status == "completed" {
            let verified = stored
                .and_then(|v| serde_json::from_str::<serde_json::Value>(&v).ok())
                .map(|v| v["status"] == "verified")
                .unwrap_or(false);
            tracing::debug!(plan_id, verified, "plan already completed: not re-verified");
            return Ok(verified);
        }
        let mut stmt = store.conn()
            .prepare("SELECT id, txid, state, spec FROM planned_txs WHERE plan_id = ?1 ORDER BY seq")
            .map_err(|e| e.to_string())?;
        let rows: Vec<Row> = stmt
            .query_map([plan_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok())
            .collect();
        if rows.is_empty() || rows.iter().any(|(_, _, st, _)| st != "confirmed") {
            return Ok(false);
        }
        let signed: Vec<Option<bdk_wallet::bitcoin::Transaction>> =
            rows.iter().map(|(id, ..)| signed_tx_of(&store, *id)).collect();
        (rows, signed, store.vault_uuid().map_err(|e| e.to_string())?, confirmation_depth_for(&store, state.network()))
    };
    let network = state.network();
    let mut plan_inputs: Vec<String> = Vec::new();
    let mut txids: Vec<String> = Vec::new();
    // Per tx: (row id, txid, the plan's outputs as (address, sats)) — what its signed
    // bytes must pay.
    type PlannedRow = (i64, String, Vec<(String, u64)>);
    let mut planned: Vec<PlannedRow> = Vec::new();
    for (id, txid, _, spec) in &rows {
        let Some(txid) = txid else {
            return Err(format!("confirmed tx {id} has no txid recorded — cannot verify"));
        };
        txids.push(txid.clone());
        let v: serde_json::Value = serde_json::from_str(spec).map_err(|e| e.to_string())?;
        for op in v["inputs"].as_array().cloned().unwrap_or_default() {
            if let Some(op) = op.as_str() {
                plan_inputs.push(op.to_string());
            }
        }
        let outputs: Vec<(String, u64)> = v["outputs"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|o| Some((o["to_address"].as_str()?.to_string(), o["amount_sats"].as_u64()?)))
            .collect();
        planned.push((*id, txid.clone(), outputs));
    }
    let outputs_total: usize = planned.iter().map(|(_, _, o)| o.len()).sum();

    // Phase 2 (network, no lock): a FRESH source scan. The destination side is never
    // asked of the server — the outputs are proven by the txid (D75).
    let sync = sync_old_wallet(state, &txids)?;
    let mut problems: Vec<String> = Vec::new();
    if !sync.all_scans_ok {
        problems.push(format!("source re-scan incomplete: {}", sync.failed.join("; ")));
    }
    let headers = match &sync.headers {
        Ok(h) => Some(h),
        Err(e) => {
            problems.push(format!("header check failed: {e}"));
            None
        }
    };
    let tip = headers.map(|h| h.tip_height);
    let still_live: Vec<String> = plan_inputs.iter().filter(|op| sync.live.contains(*op)).cloned().collect();
    if !still_live.is_empty() {
        problems.push(format!(
            "{} migrated input(s) are STILL UNSPENT on the source wallet: {}",
            still_live.len(), still_live.join(", ")));
    }
    let source_residual_sats: u64 = sync
        .wallets
        .iter()
        .flat_map(|w| w.list_utxos())
        .filter(|u| !plan_inputs.contains(&u.outpoint))
        .map(|u| u.amount_sats)
        .sum();
    // Each tx's anchor, tied to the verified chain (H1): `Ok(height)` when it is the
    // verified header at that height and at depth; `Err(reason)` otherwise.
    let anchor_verdicts: std::collections::HashMap<String, std::result::Result<u32, String>> = txids
        .iter()
        .map(|txid| {
            let verdict = match anchor_check(tx_anchor(&sync.wallets, txid), headers) {
                AnchorCheck::Absent => Err("our txid has no block anchor in the source scan".to_string()),
                AnchorCheck::Unverifiable { height } => Err(format!(
                    "block anchor at height {height} is outside the verified header window")),
                AnchorCheck::Forged { height, served, verified } => Err(format!(
                    "the server's header for our block at height {height} ({served}) is not its verified chain's header there ({verified})")),
                AnchorCheck::Verified { height, .. } => {
                    let confs = tip.map(|t| t.saturating_sub(height) + 1).unwrap_or(0);
                    if confs < depth {
                        Err(format!("{confs}/{depth} confirmations at the verified anchor"))
                    } else {
                        Ok(height)
                    }
                }
            };
            (txid.clone(), verdict)
        })
        .collect();
    // The offline half: each tx's stored signed bytes must hash to the anchored txid and pay
    // exactly the planned outputs. An output is unverified when either half fails — the
    // record names both reasons when both do.
    let mut unverified_outputs: Vec<serde_json::Value> = Vec::new();
    for ((id, txid, outputs), signed) in planned.iter().zip(signed.iter()) {
        let anchor = anchor_verdicts
            .get(txid)
            .cloned()
            .unwrap_or_else(|| Err("no anchor verdict for this txid".into()));
        let local = local_output_proof(network, txid, signed.as_ref(), outputs);
        for problem in local.problems {
            problems.push(format!("tx {id}: {problem}"));
        }
        for (address, local_reason) in local.per_output {
            let reason = match (local_reason, &anchor) {
                (None, Ok(_)) => None,
                (Some(l), Ok(_)) => Some(l),
                (None, Err(a)) => Some(a.clone()),
                (Some(l), Err(a)) => Some(format!("{l}; {a}")),
            };
            if let Some(reason) = reason {
                unverified_outputs.push(serde_json::json!({
                    "planned_tx_id": id, "txid": txid, "address": address, "reason": reason,
                }));
            }
        }
    }

    // Phase 3 (short lock): persist on the SAME vault the rows came from.
    let verified = problems.is_empty() && unverified_outputs.is_empty();
    let store = state.store_guard().map_err(|e| e.message)?;
    if store.vault_uuid().map_err(|e| e.to_string())? != vault_uuid {
        return Err("the open vault changed during completion verification — result dropped".into());
    }
    let now = now_unix() as i64;
    let record = serde_json::json!({
        "status": if verified { "verified" } else { "failed" },
        "checked_at": now,
        "tip": tip,
        "depth": depth,
        "txs": rows.len(),
        "outputs_checked": outputs_total,
        "proof": "txid-inclusion",
        "source_residual_sats": source_residual_sats,
        "migrated_inputs_still_live": still_live,
        "unverified_outputs": unverified_outputs,
        "problems": problems,
    });
    let _ = store.conn().execute(
        "UPDATE plans SET verification = ?2, verified_at = ?3 WHERE id = ?1",
        rusqlite::params![plan_id, record.to_string(), now],
    );
    if verified {
        log_once(&store, "plan.verified", &format!(
            "plan_id={plan_id} — fresh source re-scan: every migrated input is spent; each of the {} txid(s) is at depth {depth} (tip {}) in a block the verified header chain contains, and its stored signed bytes hash to that txid and pay exactly the {outputs_total} planned destination output(s) (proof: txid inclusion — no destination address was queried); source residual outside this plan: {source_residual_sats} sats",
            rows.len(), tip.unwrap_or(0)));
        // The completion flip lands under THIS guard, on the vault the verdict was
        // computed for (R1). Flipping it from the beat under a fresh guard by bare plan id
        // would let a vault switch during phase 2 archive a different vault's plan —
        // permanently, since a completed plan is never re-verified (D57).
        mark_plan_completed_if_done(&store, plan_id);
    } else {
        let names: Vec<String> = record["unverified_outputs"].as_array().cloned().unwrap_or_default()
            .iter().map(|o| format!("{} ({})", o["address"].as_str().unwrap_or("?"), o["reason"].as_str().unwrap_or("?"))).collect();
        log_once(&store, "plan.verification_failed", &format!(
            "plan_id={plan_id} — every tx reads confirmed, but the completion check did NOT pass: {}{} — the plan is NOT marked completed; do not erase the vault. Re-checked every beat",
            record["problems"].as_array().map(|p| p.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("; ")).unwrap_or_default(),
            if names.is_empty() { String::new() } else { format!("; unverified outputs: {}", names.join(", ")) }));
        // The journal gets counts only (M7): the addresses and reasons live in the vault.
        tracing::warn!(
            plan_id,
            problems = record["problems"].as_array().map(|p| p.len()).unwrap_or(0),
            inputs_still_live = record["migrated_inputs_still_live"].as_array().map(|p| p.len()).unwrap_or(0),
            unverified_outputs = record["unverified_outputs"].as_array().map(|p| p.len()).unwrap_or(0),
            "completion verification failed (details in the plan.verification_failed event)"
        );
    }
    Ok(verified)
}

/// The offline half of the completion proof, per tx (decision #15 / D75).
struct LocalProof {
    /// One entry per planned output, in plan order: `None` = the signed bytes pay it.
    per_output: Vec<(String, Option<String>)>,
    /// Row-level findings that belong to no single output (outputs the plan never named).
    problems: Vec<String>,
}

/// Re-derive a confirmed tx's destination outputs from its stored signed bytes, offline.
///
/// The anchor verdict says "txid T sits in a block the verified header chain contains, at
/// depth". A txid commits to the transaction's outputs, so T at depth ⟹ T's outputs at
/// depth — provided the bytes behind T are the ones the plan signed. This checks exactly
/// that: the stored signed transaction must hash to T and carry every planned output
/// (script + amount; order is free, BDK shuffles) and nothing else. No network; no
/// destination address leaves the process. A missing blob or a hash mismatch fails every
/// output of the row (a store-corruption bug cannot pass by accident).
fn local_output_proof(
    network: wallet::Network,
    txid: &str,
    signed: Option<&bdk_wallet::bitcoin::Transaction>,
    planned: &[(String, u64)],
) -> LocalProof {
    use bdk_wallet::bitcoin::{Address, Amount};
    use std::str::FromStr;
    let all = |reason: String| LocalProof {
        per_output: planned.iter().map(|(a, _)| (a.clone(), Some(reason.clone()))).collect(),
        problems: Vec::new(),
    };
    let Some(tx) = signed else {
        return all("no signed transaction is stored for this row — its outputs cannot be re-derived".into());
    };
    let actual = tx.compute_txid().to_string();
    if actual != txid {
        return all(format!("the stored signed transaction hashes to {actual}, not the confirmed txid {txid}"));
    }
    let mut remaining: Vec<Option<&bdk_wallet::bitcoin::TxOut>> = tx.output.iter().map(Some).collect();
    let per_output = planned
        .iter()
        .map(|(address, sats)| {
            let script = Address::from_str(address)
                .map_err(|e| e.to_string())
                .and_then(|a| a.require_network(network).map_err(|e| e.to_string()))
                .map(|a| a.script_pubkey());
            let reason = match script {
                Err(e) => Some(format!("unparsable address: {e}")),
                Ok(script) => {
                    let hit = remaining.iter().position(|o| {
                        o.is_some_and(|o| o.script_pubkey == script && o.value == Amount::from_sat(*sats))
                    });
                    match hit {
                        Some(i) => {
                            remaining[i] = None;
                            None
                        }
                        None => Some(format!("the confirmed transaction pays no {sats}-sat output to this address")),
                    }
                }
            };
            (address.clone(), reason)
        })
        .collect();
    let extra = remaining.iter().filter(|o| o.is_some()).count();
    let problems = if extra > 0 {
        vec![format!("the confirmed transaction {txid} carries {extra} output(s) the plan never named")]
    } else {
        Vec::new()
    };
    LocalProof { per_output, problems }
}

/// Log an event once per distinct (kind, detail) — for observations that recur every beat.
fn log_once(store: &store::Store, kind: &str, detail: &str) {
    let already = store
        .conn()
        .query_row(
            "SELECT count(*) FROM events WHERE kind = ?1 AND detail = ?2",
            rusqlite::params![kind, detail],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0);
    if already == 0 {
        log(store, kind, detail);
    }
}

/// Read the planned input outpoints for a tx from its spec JSON.
fn planned_input_outpoints(store: &store::Store, id: i64) -> Vec<String> {
    let spec: Option<String> = store
        .conn()
        .query_row("SELECT spec FROM planned_txs WHERE id = ?1", [id], |r| r.get(0))
        .ok();
    spec.and_then(|s| {
        let v: serde_json::Value = serde_json::from_str(&s).ok()?;
        Some(
            v["inputs"]
                .as_array()?
                .iter()
                .filter_map(|i| i.as_str().map(String::from))
                .collect(),
        )
    })
    .unwrap_or_default()
}

/// The latest plan with its status. The beat drives only a NON-completed latest plan; a
/// completed one is archived history (its conflicted-released rows are no longer watched —
/// their signed hex lives in the prune-exempt `tx.conflict_released` archive).
fn latest_plan(store: &store::Store) -> Option<(i64, String)> {
    store
        .conn()
        .query_row("SELECT id, status FROM plans ORDER BY id DESC LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .ok()
}



/// Build a chain service over the current (possibly custom) node — used for reads (confirm,
/// sync). Read paths reuse whatever circuit is current; rotation matters most for broadcasts.
fn chain_service(state: &Arc<AppState>) -> Result<chain::ChainService, String> {
    let backend = state.chain_backend().map_err(|e| e.message)?;
    chain::ChainService::new(backend, state.network()).map_err(|e| e.to_string())
}

/// How one send reached the network (D92) — recorded on the transaction's own audit event,
/// so the trail answers "which server, on which circuit" per transaction instead of per
/// beat (and, for a manual tick, at all). Everything here is what this process did or saw;
/// which relays Tor chose is not visible without a control port and is never claimed.
#[derive(Debug, Clone, Default)]
pub(crate) struct SendRoute {
    /// The electrum URL the send connected to (the pool server; the node without a pool).
    pub url: String,
    /// The same server as `host:port` — the form the audit fields carry.
    pub server: String,
    /// Pool size when the server is a broadcast-pool entry; `None` = the node.
    pub pool: Option<usize>,
    /// The connection went through the Tor SOCKS proxy.
    pub tor: bool,
    /// One-way tag of the connection's fresh SOCKS credentials (`None` = not isolated).
    pub circuit_tag: Option<String>,
    /// The pool server the previous send of this process used (`host:port`).
    pub previous: Option<String>,
    /// Pool servers tried first that did not answer: `(host:port, error)`.
    pub skipped: Vec<(String, String)>,
    /// Milliseconds from dialling this server to its first Electrum answer.
    pub connect_ms: u128,
    /// D119: a node send, and the user declared the node uses Core's private broadcast.
    pub private_broadcast: bool,
}

/// D119: the route token a private-broadcast node send carries. Written by
/// [`SendRoute::fields`]; read back with [`SendRoute::declared_private_broadcast`].
const PRIVATE_BROADCAST_TOKEN: (&str, &str) = ("private_broadcast", "declared");

impl SendRoute {
    /// D119: whether a send's route tokens (as `routes::event_fields` reads them) say it
    /// went out by the node's declared private broadcast — the one reader of the token.
    pub(crate) fn declared_private_broadcast(fields: &std::collections::BTreeMap<&str, &str>) -> bool {
        fields.get(PRIVATE_BROADCAST_TOKEN.0) == Some(&PRIVATE_BROADCAST_TOKEN.1)
    }

    /// The route as `key=value` tokens — no value holds a space, so the Activity export
    /// reads them back without guessing. `newnym` is the rotation outcome of this pass
    /// ([`newnym_token`]).
    pub(crate) fn fields(&self, newnym: &str) -> String {
        let mut out = format!("via={} via_kind={}", self.server, if self.pool.is_some() { "pool" } else { "node" });
        if let Some(n) = self.pool {
            out.push_str(&format!(" pool={n}"));
        }
        if self.private_broadcast {
            out.push_str(&format!(" {}={}", PRIVATE_BROADCAST_TOKEN.0, PRIVATE_BROADCAST_TOKEN.1));
        }
        out.push_str(&format!(" tor={}", if self.tor { "yes" } else { "no" }));
        match &self.circuit_tag {
            Some(tag) => out.push_str(&format!(" own_circuit=yes circuit_tag={tag}")),
            None => out.push_str(" own_circuit=no"),
        }
        out.push_str(&format!(" newnym={newnym}"));
        if self.pool.is_some() {
            out.push_str(&format!(" prev_via={}", self.previous.as_deref().unwrap_or("none")));
        }
        out.push_str(&format!(" skipped={} connect_ms={}", self.skipped.len(), self.connect_ms));
        out
    }
}

/// `host:port` of an electrum URL — the form a route is recorded in.
pub(crate) use chain::server_label;

/// The rotation outcome of the latest pass as one token for a send's audit fields:
/// `ok` (NEWNYM accepted), `rate_limited` (Tor refused a second NEWNYM inside ~10 s),
/// `failed` (control port error — the send went out un-rotated, test networks only),
/// `off` (no control port: StartOS, or `--tor-control` not given).
pub(crate) fn newnym_token(state: &AppState) -> &'static str {
    match state.last_rotation() {
        Some(r) if r.failed => "failed",
        Some(r) if r.rotated => "ok",
        Some(r) if r.configured => "rate_limited",
        _ => "off",
    }
}

/// The connection every SEND uses (D60/D62): the pool servers in this send's order — a
/// fresh shuffle, the previously used server last — each on a stream-isolated Tor
/// connection, the first that answers wins and is remembered; without a pool, the node.
/// Returns the route taken (D92) for the audit trail.
/// When no pool server answers the error says so and the node is NEVER tried instead.
/// `only` (D108) limits a pool send to the servers named (by `server_label`) — a re-send
/// look for a transaction three servers have already seen stays within those three.
/// Opening the connection does not make this "the previous send's server" (D112): the
/// caller records that where it hands a transaction over (the send attempt).
fn broadcast_service(
    state: &Arc<AppState>,
    only: Option<&std::collections::BTreeSet<String>>,
) -> Result<(Box<dyn BroadcastPort>, SendRoute), String> {
    let mut backends = state.broadcast_backends().map_err(|e| e.message)?;
    let split = state.broadcast_split();
    let n = backends.len();
    if let (true, Some(only)) = (split, only) {
        backends.retain(|b| only.contains(&server_label(b.electrum_url())));
        if backends.is_empty() {
            return Err(format!("{NONE_OF_THE_CAPPED_IN_POOL} ({} of them) — nothing sent", only.len()));
        }
    }
    let network = state.network();
    let previous = state.last_broadcast_server().map(|u| server_label(&u));
    let mut skipped: Vec<(String, String)> = Vec::new();
    let mut last_err = String::new();
    for backend in backends {
        let url = backend.electrum_url().to_string();
        let tor = backend.socks5().is_some();
        let dialled = std::time::Instant::now();
        match crate::broadcast_port::dial(state, backend, network) {
            Ok((svc, circuit_tag)) => {
                if split {
                    state.record_pool_contact(&url);
                    state.record_pool_health(&url, true);
                }
                let route = SendRoute {
                    server: server_label(&url),
                    url: url.clone(),
                    pool: split.then_some(n),
                    tor,
                    circuit_tag,
                    previous,
                    skipped,
                    connect_ms: dialled.elapsed().as_millis(),
                    private_broadcast: state.node_private_broadcast(),
                };
                return Ok((svc, route));
            }
            Err(e) => {
                if split {
                    state.record_pool_health(&url, false);
                    tracing::warn!(server = %chain::pool_host(&url), error = %redact_for_log(&e.to_string()), "broadcast server did not answer — trying the next in the pool");
                    skipped.push((server_label(&url), e.to_string()));
                }
                last_err = e.to_string();
            }
        }
    }
    Err(if split {
        format!(
            "none of the {n} broadcast server{} answered over Tor — nothing sent, nothing leased; \
             the node was NOT used as a fallback (last: {last_err})",
            if n == 1 { "" } else { "s" }
        )
    } else {
        last_err
    })
}

fn log(store: &store::Store, kind: &str, detail: &str) {
    let _ = store.conn().execute(
        "INSERT INTO events (kind, detail) VALUES (?1, ?2)",
        rusqlite::params![kind, detail],
    );
}

/// The scheduler's trail writer, for its helper modules (D124's address check).
pub(crate) fn log_event(store: &store::Store, kind: &str, detail: &str) {
    log(store, kind, detail);
}

/// The scheduler's clock, for integration tests.
#[doc(hidden)]
pub fn now_unix_for_tests() -> u64 {
    now_unix()
}

pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::confirm_decision;
    use super::ConfirmDecision;
    use super::{fee_below_market, plan_broadcast_pass, planned_fee_sats, tx_feerate_sat_vb};
    use super::{settle_watched_tx, WatchOutcome};
    use engine::Engine;

    const OUR: &str = "aaaa1111";

    fn test_store() -> (tempfile::TempDir, store::Store) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("t.db");
        let s = store::Store::open(&db, "pw").unwrap();
        (dir, s)
    }

    /// Seed a plan with `n` SIGNED txs whose windows are all open at `now` but start at
    /// distinct times (overlapping windows — the catch-up scenario), plus their utxos so
    /// the baked-in fee is derivable. Returns the planned tx ids in insertion order.
    fn seed_signed_overlapping(store: &store::Store, now: u64, n: usize) -> Vec<i64> {
        store.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')",
            [],
        ).unwrap();
        // Started (D55): the beat drives only a started plan — these rigs model a plan
        // whose Start was pressed (or a pre-v11 plan the migration backfilled).
        store.conn().execute(
            "INSERT INTO plans (dial, privacy_score, notes, status, started_at) VALUES (5, 0.5, '', 'approved', strftime('%s','now'))",
            [],
        ).unwrap();
        let mut ids = Vec::new();
        for i in 0..n {
            let outpoint = format!("seed{i}:0");
            store.conn().execute(
                "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations, spent_in_plan)
                 VALUES (?1, 1, 'addr', 'wpkh', 100000, 10, 1)",
                [&outpoint],
            ).unwrap();
            let spec = format!(
                r#"{{"inputs":["{outpoint}"],"outputs":[{{"amount_sats":90000,"to_address":"bc1qx{i}"}}]}}"#
            );
            // Overlapping open windows with distinct starts: due order is start order.
            let nb = now as i64 - 300 + 100 * i as i64;
            store.conn().execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, not_before, not_after)
                 VALUES (1, ?1, ?2, 'signed', ?3, ?4)",
                rusqlite::params![i as i64, spec, nb, now as i64 + 3600],
            ).unwrap();
            let id = store.conn().last_insert_rowid();
            store.conn().execute(
                "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', ?2)",
                rusqlite::params![id, format!("beef{i}")],
            ).unwrap();
            ids.push(id);
        }
        ids
    }

    /// The catch-up rule: 3 overlapping open windows → three consecutive beats plan exactly
    /// one send each, earliest window first; the manual tick (no limit) drains everything.
    #[test]
    fn paced_beats_send_one_each_in_due_order() {
        let (_dir, store) = test_store();
        let now = 1_700_000_000u64;
        let ids = seed_signed_overlapping(&store, now, 3);
        let engine = Engine::new(&store);

        let mut sent = Vec::new();
        for expected_deferred in [2usize, 1, 0] {
            let (jobs, deferred) = plan_broadcast_pass(&store, false, 1, now, Some(1)).unwrap();
            assert_eq!(jobs.len(), 1, "exactly one due tx per beat");
            assert_eq!(deferred, expected_deferred, "the rest wait for later beats");
            let job = &jobs[0];
            // The beat "sends" it: record success so the next beat sees fresh state.
            engine.record_broadcast(job.id, &format!("txid{}", job.id)).unwrap();
            sent.push(job.id);
        }
        assert_eq!(sent, ids, "beats drain the backlog in due (earliest-window) order");
        let (jobs, deferred) = plan_broadcast_pass(&store, false, 1, now, Some(1)).unwrap();
        assert!(jobs.is_empty() && deferred == 0, "backlog fully drained");
    }

    #[test]
    fn unlimited_pass_drains_everything_due() {
        // `limit = None` still means "everything due" — but NO production path passes it
        // any more: the manual tick is capped at one like a beat (audit F6).
        let (_dir, store) = test_store();
        let now = 1_700_000_000u64;
        let ids = seed_signed_overlapping(&store, now, 3);
        let (jobs, deferred) = plan_broadcast_pass(&store, false, 1, now, None).unwrap();
        assert_eq!(jobs.iter().map(|j| j.id).collect::<Vec<_>>(), ids);
        assert_eq!(deferred, 0);
    }

    #[test]
    fn planned_fee_is_inputs_minus_outputs() {
        let (_dir, store) = test_store();
        let now = 1_700_000_000u64;
        let ids = seed_signed_overlapping(&store, now, 1);
        // 100000 in, 90000 out → 10000 sats baked-in fee.
        assert_eq!(planned_fee_sats(&store, ids[0]), Some(10_000));
        // A pruned/unknown input row means "can't derive" — never a guess.
        store.conn().execute("DELETE FROM utxos WHERE outpoint = 'seed0:0'", []).unwrap();
        assert_eq!(planned_fee_sats(&store, ids[0]), None);
    }

    #[test]
    fn fee_staleness_threshold() {
        // Threshold is max(1 sat/vB, half the market rate).
        assert!(fee_below_market(4.9, 10.0), "below half of market");
        assert!(!fee_below_market(5.0, 10.0), "at half of market is fine");
        // D107: a sub-1 plan in a sub-1 market is not "below market"; under the 0.1 sat/vB
        // minimum relay always is.
        assert!(!fee_below_market(0.9, 1.0), "0.9 in a 1 sat/vB market is fine");
        assert!(!fee_below_market(0.3, 0.4));
        assert!(fee_below_market(0.15, 0.4), "below half of a sub-1 market");
        assert!(fee_below_market(0.09, 0.1), "never below the minimum relay");
        assert!(!fee_below_market(1.0, 1.0));
        // Degenerate vsize can't produce a rate; real txs always can.
        assert_eq!(tx_feerate_sat_vb(1000, 0), None);
        assert_eq!(tx_feerate_sat_vb(1000, 250), Some(4.0));
    }

    fn anchor(h: u32) -> Option<(u32, String)> {
        Some((h, format!("hash{h}")))
    }

    #[test]
    fn our_txid_in_a_block_measures_depth_against_the_verified_tip() {
        // Anchor on our txid = in a block, regardless of spender noise; depth is
        // tip - height + 1 against the VERIFIED tip.
        assert_eq!(
            confirm_decision(OUR, anchor(5), Some(10), &[vec![OUR.to_string()], vec![]]),
            ConfirmDecision::InBlock { height: 5, block_hash: "hash5".into(), confirmations: 6 }
        );
        assert_eq!(
            confirm_decision(OUR, anchor(10), Some(10), &[]),
            ConfirmDecision::InBlock { height: 10, block_hash: "hash10".into(), confirmations: 1 }
        );
        // An anchor above the tip (server view regressed) or no verified tip = 0 confs,
        // never a made-up depth.
        assert_eq!(
            confirm_decision(OUR, anchor(12), Some(10), &[]),
            ConfirmDecision::InBlock { height: 12, block_hash: "hash12".into(), confirmations: 0 }
        );
        assert_eq!(
            confirm_decision(OUR, anchor(5), None, &[]),
            ConfirmDecision::InBlock { height: 5, block_hash: "hash5".into(), confirmations: 0 }
        );
    }

    #[test]
    fn mempool_only_stays_pending() {
        // Our own tx seen spending its inputs, no anchor, no foreign spender.
        assert_eq!(
            confirm_decision(OUR, None, Some(10), &[vec![OUR.to_string()]]),
            ConfirmDecision::Pending
        );
        // Nothing seen at all.
        assert_eq!(confirm_decision(OUR, None, Some(10), &[vec![], vec![]]), ConfirmDecision::Pending);
    }

    #[test]
    fn foreign_spender_flags_conflicted() {
        // The old false-positive: input gone from the live set — but it was spent by a
        // DIFFERENT tx (external spend / RBF competitor). Must NOT confirm.
        assert_eq!(
            confirm_decision(OUR, None, Some(10), &[vec!["deadbeef99".to_string()]]),
            ConfirmDecision::Conflicted("deadbeef99".into())
        );
        // Foreign spender on ANY input flags it, even if others are clean.
        assert_eq!(
            confirm_decision(OUR, None, Some(10), &[vec![OUR.to_string()], vec!["cccc2222".to_string()]]),
            ConfirmDecision::Conflicted("cccc2222".into())
        );
        // Competing spend where ours is also present.
        assert_eq!(
            confirm_decision(OUR, None, Some(10), &[vec![OUR.to_string(), "rbf0001".to_string()]]),
            ConfirmDecision::Conflicted("rbf0001".into())
        );
    }

    fn in_block(height: u32, confirmations: u32) -> ConfirmDecision {
        ConfirmDecision::InBlock { height, block_hash: format!("hash{height}"), confirmations }
    }

    /// F4: below the required depth a tx is `confirming` (watched, event logged once);
    /// each beat re-measures depth; at depth it is `confirmed`. A depth-1 network
    /// (regtest) confirms on first sight.
    #[test]
    fn confirming_below_depth_then_confirmed_at_depth() {
        let (_dir, store) = test_store();
        let engine = Engine::new(&store);
        let id = seed_one_in_state(&store, "broadcasting");
        let settle = |decision, prior| settle_watched_tx(&store, &engine, id, prior, OUR, decision, 3, &|_| None);

        assert_eq!(settle(in_block(100, 1), engine::TxState::Broadcasting), WatchOutcome::Confirming);
        assert_eq!(engine.tx_state(id).unwrap(), engine::TxState::Confirming);
        assert_eq!(engine.confirmation_observation(id).unwrap(), Some((100, "hash100".into(), 1)));
        assert_eq!(event_count(&store, "tx.confirming"), 1);
        assert_eq!(event_count(&store, "tx.confirmed"), 0);

        // Next beat: one more block. Still confirming; observation updated; no new event.
        assert_eq!(settle(in_block(100, 2), engine::TxState::Confirming), WatchOutcome::Confirming);
        assert_eq!(engine.confirmation_observation(id).unwrap(), Some((100, "hash100".into(), 2)));
        assert_eq!(event_count(&store, "tx.confirming"), 1, "entry event only");

        // Depth reached.
        assert_eq!(settle(in_block(100, 3), engine::TxState::Confirming), WatchOutcome::Confirmed);
        assert_eq!(engine.tx_state(id).unwrap(), engine::TxState::Confirmed);
        assert_eq!(event_count(&store, "tx.confirmed"), 1);
        let detail: String = store.conn().query_row(
            "SELECT detail FROM events WHERE kind='tx.confirmed'", [], |r| r.get(0)).unwrap();
        assert!(detail.contains("confirmations=3 depth=3"), "{detail}");

        // Depth 1 (regtest): first sight is enough.
        let id2 = {
            store.conn().execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, txid, not_before, not_after)
                 VALUES (1, 9, '{\"inputs\":[\"seed0:0\"],\"outputs\":[]}', 'broadcasting', 'bbbb', 0, 0)",
                [],
            ).unwrap();
            store.conn().last_insert_rowid()
        };
        let out = settle_watched_tx(&store, &engine, id2, engine::TxState::Broadcasting, "bbbb", in_block(101, 1), 1, &|_| None);
        assert_eq!(out, WatchOutcome::Confirmed);
    }

    /// F4 reorg: a confirming tx whose block vanished goes back to `broadcasting` (same
    /// signed tx, inputs still claimed, `tx.reorged` logged); if the new chain spends an
    /// input elsewhere it goes to `conflicted` instead. Neither ever reaches an erasable
    /// state, and a tx that re-enters a block starts its depth count from scratch.
    #[test]
    fn reorged_confirming_tx_returns_to_broadcasting_or_conflicts() {
        let (_dir, store) = test_store();
        let engine = Engine::new(&store);
        let id = seed_one_in_state(&store, "broadcasting");
        let settle = |decision, prior| settle_watched_tx(&store, &engine, id, prior, OUR, decision, 3, &|_| None);
        assert_eq!(settle(in_block(100, 2), engine::TxState::Broadcasting), WatchOutcome::Confirming);

        // The block is gone; our tx is back in the mempool (or nowhere) and no foreign
        // spender: reorg → broadcasting, observation cleared, claim untouched.
        assert_eq!(settle(ConfirmDecision::Pending, engine::TxState::Confirming), WatchOutcome::Reorged);
        assert_eq!(engine.tx_state(id).unwrap(), engine::TxState::Broadcasting);
        assert_eq!(engine.confirmation_observation(id).unwrap(), None);
        assert_eq!(event_count(&store, "tx.reorged"), 1);
        let claimed: i64 = store.conn().query_row(
            "SELECT spent_in_plan FROM utxos WHERE outpoint='seed0:0'", [], |r| r.get(0)).unwrap();
        assert_eq!(claimed, 1, "inputs stay claimed across a reorg");
        // The signed blob is still there for the re-broadcast step.
        let blobs: i64 = store.conn().query_row(
            "SELECT count(*) FROM psbts WHERE planned_tx_id=?1 AND kind='signed'", [id], |r| r.get(0)).unwrap();
        assert_eq!(blobs, 1);

        // Re-mined in a different block: confirming again, depth from scratch.
        assert_eq!(settle(in_block(100, 1), engine::TxState::Broadcasting), WatchOutcome::Confirming);
        assert_eq!(engine.confirmation_observation(id).unwrap(), Some((100, "hash100".into(), 1)));

        // Reorg where the new chain spends our input elsewhere: conflicted, with the
        // reorg named in the event.
        assert_eq!(settle(ConfirmDecision::Conflicted("f00d".into()), engine::TxState::Confirming), WatchOutcome::NewConflict);
        assert_eq!(engine.tx_state(id).unwrap(), engine::TxState::Conflicted);
        let detail: String = store.conn().query_row(
            "SELECT detail FROM events WHERE kind='tx.conflicted'", [], |r| r.get(0)).unwrap();
        assert!(detail.contains("REORG"), "{detail}");
        // And a conflicted tx that gets back into a block is promoted (won) — confirming
        // below depth, confirmed at depth.
        assert_eq!(settle(in_block(102, 1), engine::TxState::Conflicted), WatchOutcome::ConflictWon);
        assert_eq!(engine.tx_state(id).unwrap(), engine::TxState::Confirming);
        assert_eq!(settle(in_block(102, 3), engine::TxState::Confirming), WatchOutcome::Confirmed);
    }

    /// §7 note 33: a paused engine records NO confirmation, reorg, or conflict — the
    /// settle step is a no-op and the rows are untouched.
    #[test]
    fn paused_engine_records_no_confirmation() {
        let (_dir, store) = test_store();
        let paused = Engine::with_paused(&store, true);
        let id = seed_one_in_state(&store, "broadcasting");
        assert_eq!(
            settle_watched_tx(&store, &paused, id, engine::TxState::Broadcasting, OUR, in_block(1, 9), 1, &|_| None),
            WatchOutcome::Pending
        );
        assert_eq!(paused.tx_state(id).unwrap(), engine::TxState::Broadcasting);
        assert!(matches!(paused.mark_confirmed(id), Err(engine::Error::Paused)));
        assert!(matches!(paused.record_reorg(id), Err(engine::Error::Paused)));
        assert_eq!(event_count(&store, "tx.confirmed"), 0);
        // Resumed: the same observation lands.
        let live = Engine::with_paused(&store, false);
        assert_eq!(
            settle_watched_tx(&store, &live, id, engine::TxState::Broadcasting, OUR, in_block(1, 9), 1, &|_| None),
            WatchOutcome::Confirmed
        );
    }

    /// §7 notes 12/30/57: a scan prune never deletes a CLAIMED row (its tx may be merely
    /// in the mempool, or the scan may be lying); prunes an unclaimed row that left the
    /// live set only when the scan SAW its spender (spent elsewhere); and keeps — flagging
    /// as suspicious — an unclaimed coin that vanished with no spender in the history
    /// (an empty-but-"successful" scan).
    #[test]
    fn prune_keeps_claimed_rows_and_refuses_unexplained_disappearances() {
        use std::collections::HashSet;
        let (_dir, store) = test_store();
        seed_signed_overlapping(&store, 1_700_000_000, 1); // seed0:0 claimed by a signed tx
        for op in ["free1:0", "free2:0"] {
            store.conn().execute(
                "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations)
                 VALUES (?1, 1, 'a', 'wpkh', 1000, 5)", [op]).unwrap();
        }
        let rows = || -> i64 { store.conn().query_row("SELECT count(*) FROM utxos", [], |r| r.get(0)).unwrap() };
        let no_spender = |_: &str| false;

        // Malicious/empty scan: every coin vanished, no spender seen → nothing deleted.
        let out = super::prune_spent_utxos(&store, &HashSet::new(), &no_spender);
        assert_eq!(out, super::PruneOutcome { deleted: 0, kept_claimed: 1, suspicious: true });
        assert_eq!(rows(), 3);
        assert_eq!(event_count(&store, "chain.scan_suspicious"), 1);
        super::prune_spent_utxos(&store, &HashSet::new(), &no_spender);
        assert_eq!(event_count(&store, "chain.scan_suspicious"), 1, "logged once per detail");

        // free2 spent elsewhere WITH its spender in the history → pruned; the claimed row
        // whose outpoint is ALSO absent (its tx is in the mempool) is kept, claim intact —
        // even though the scan saw a spender for it (ours).
        let live: HashSet<String> = ["free1:0".to_string()].into();
        let out = super::prune_spent_utxos(&store, &live, &|_| true);
        assert_eq!(out, super::PruneOutcome { deleted: 1, kept_claimed: 1, suspicious: false });
        assert_eq!(rows(), 2);
        let claimed: i64 = store.conn().query_row(
            "SELECT spent_in_plan FROM utxos WHERE outpoint='seed0:0'", [], |r| r.get(0)).unwrap();
        assert_eq!(claimed, 1, "claimed row survives with its claim");
        assert_eq!(event_count(&store, "wallet.utxos_pruned"), 1);

        // free1 vanishes without a spender → kept + suspicious; the same scan explaining
        // it later (spender seen) → pruned.
        let out = super::prune_spent_utxos(&store, &HashSet::new(), &no_spender);
        assert_eq!(out, super::PruneOutcome { deleted: 0, kept_claimed: 1, suspicious: true });
        assert_eq!(rows(), 2);
        let out = super::prune_spent_utxos(&store, &HashSet::new(), &|op| op == "free1:0");
        assert_eq!(out, super::PruneOutcome { deleted: 1, kept_claimed: 1, suspicious: false });
        assert_eq!(rows(), 1, "only the claimed row remains");
    }

    /// §7 note 17: the audit-trail prune never deletes a SIGNED blob — only unsigned
    /// PSBTs of txs confirmed at depth past the grace period.
    #[test]
    fn audit_prune_keeps_signed_blobs_forever() {
        let (_dir, store) = test_store();
        let ids = seed_signed_overlapping(&store, 1_700_000_000, 1);
        store.conn().execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'unsigned', 'u')", [ids[0]]).unwrap();
        store.conn().execute(
            "UPDATE planned_txs SET state='confirmed', updated_at = strftime('%s','now') - ?2 WHERE id=?1",
            rusqlite::params![ids[0], super::PSBT_GRACE_SECS + 10]).unwrap();
        super::prune_audit_trail(&store);
        let kinds: Vec<String> = store.conn().prepare("SELECT kind FROM psbts WHERE planned_tx_id=?1").unwrap()
            .query_map([ids[0]], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        assert_eq!(kinds, vec!["signed".to_string()], "unsigned pruned, signed kept");
    }

    /// The completion helper: only an all-confirmed, non-empty plan qualifies.
    #[test]
    fn plan_all_confirmed_requires_every_row_at_depth() {
        let (_dir, store) = test_store();
        let ids = seed_signed_overlapping(&store, 1_700_000_000, 2);
        assert!(!super::plan_all_confirmed(&store, 1));
        store.conn().execute("UPDATE planned_txs SET state='confirmed' WHERE id=?1", [ids[0]]).unwrap();
        store.conn().execute("UPDATE planned_txs SET state='confirming' WHERE id=?1", [ids[1]]).unwrap();
        assert!(!super::plan_all_confirmed(&store, 1), "confirming is not confirmed");
        store.conn().execute("UPDATE planned_txs SET state='confirmed' WHERE id=?1", [ids[1]]).unwrap();
        assert!(super::plan_all_confirmed(&store, 1));
        assert!(!super::plan_all_confirmed(&store, 99), "empty plan never qualifies");
    }

    /// The depth policy (one block everywhere, D96), and the raise-only vault override.
    #[test]
    fn confirmation_depth_override_can_only_raise() {
        let (_dir, store) = test_store();
        use crate::state::Network;
        assert_eq!(super::confirmation_depth_for(&store, Network::Regtest), 1);
        assert_eq!(super::confirmation_depth_for(&store, Network::Bitcoin), 1);
        store.set_setting(super::CONFIRM_DEPTH_SETTING, "3").unwrap();
        assert_eq!(super::confirmation_depth_for(&store, Network::Regtest), 3, "raised");
        assert_eq!(super::confirmation_depth_for(&store, Network::Bitcoin), 3, "raised");
        store.set_setting(super::CONFIRM_DEPTH_SETTING, "0").unwrap();
        assert_eq!(super::confirmation_depth_for(&store, Network::Bitcoin), 1, "never below one block");
        store.set_setting(super::CONFIRM_DEPTH_SETTING, "garbage").unwrap();
        assert_eq!(super::confirmation_depth_for(&store, Network::Bitcoin), 1);
        store.set_setting(super::CONFIRM_DEPTH_SETTING, "100000").unwrap();
        assert_eq!(super::confirmation_depth_for(&store, Network::Bitcoin), 100, "capped");
    }

    /// Seed one tx directly into a given state (with txid + signed blob) for the
    /// settle tests. Reuses the overlapping-seed rig and mutates the row.
    fn seed_one_in_state(store: &store::Store, state: &str) -> i64 {
        let now = 1_700_000_000u64;
        let id = seed_signed_overlapping(store, now, 1)[0];
        store.conn().execute(
            "UPDATE planned_txs SET state = ?1, txid = ?2 WHERE id = ?3",
            rusqlite::params![state, OUR, id],
        ).unwrap();
        id
    }

    fn event_count(store: &store::Store, kind: &str) -> i64 {
        store.conn().query_row(
            "SELECT count(*) FROM events WHERE kind = ?1", [kind], |r| r.get(0)).unwrap()
    }

    /// D101: a confirmed row is judged against the verified chain — still there (depth
    /// written back), moved to a new block, gone, beyond the window, or unknowable.
    #[test]
    fn settled_verdict_reads_the_verified_chain() {
        use super::{settled_verdict, SettledVerdict};
        use bdk_wallet::bitcoin::hashes::Hash;
        let h = |b: u8| bdk_wallet::bitcoin::BlockHash::from_byte_array([b; 32]);
        let headers = chain::HeaderCheck {
            tip_height: 112, tip_hash: h(112), verified_headers: 12, note: None, start_height: 101,
            hashes: (101..=112).map(|i| h(i as u8)).collect(),
            merkle_roots: vec![bdk_wallet::bitcoin::TxMerkleNode::all_zeros(); 12],
        };
        assert_eq!(settled_verdict(110, &h(110).to_string(), Some(&headers), None), SettledVerdict::Still { depth: 3 });
        assert_eq!(settled_verdict(112, &h(112).to_string(), Some(&headers), Some((112, h(112).to_string()))), SettledVerdict::Still { depth: 1 });
        assert_eq!(settled_verdict(90, &h(90).to_string(), Some(&headers), None), SettledVerdict::Beyond { depth: 23 }, "below the window: past the watch");
        assert_eq!(settled_verdict(110, &h(110).to_string(), None, None), SettledVerdict::Unknown, "no verified chain, no opinion");
        assert_eq!(settled_verdict(200, &h(200).to_string(), Some(&headers), None), SettledVerdict::Unknown, "above the tip: the server's view moved back; nothing to say");
        // The recorded block is not the chain's block at that height any more.
        assert_eq!(settled_verdict(110, &h(0).to_string(), Some(&headers), None), SettledVerdict::Gone { chain_hash: h(110).to_string() });
        assert_eq!(settled_verdict(110, &h(0).to_string(), Some(&headers), Some((111, h(111).to_string()))), SettledVerdict::Moved { height: 111, block_hash: h(111).to_string(), depth: 2 });
        assert_eq!(settled_verdict(110, &h(0).to_string(), Some(&headers), Some((111, h(1).to_string()))), SettledVerdict::Gone { chain_hash: h(110).to_string() }, "a new anchor counts only when it is the verified chain's header");
    }

    /// D101: the watch writes the depth back (so a row leaves the watch at six), reports a
    /// vanished block ONCE and never touches the state; a plan that completed stays
    /// completed.
    #[test]
    fn reorg_watch_reports_a_vanished_block_once_and_changes_no_state() {
        use super::{settled_rows_to_watch, watch_settled_rows, SETTLED_WATCH_BLOCKS};
        use bdk_wallet::bitcoin::hashes::Hash;
        let h = |b: u8| bdk_wallet::bitcoin::BlockHash::from_byte_array([b; 32]);
        let (_dir, store) = test_store();
        let id = seed_one_in_state(&store, "confirmed");
        store.conn().execute(
            "UPDATE planned_txs SET confirmed_height = 110, confirmed_block_hash = ?2, confirmations = 1 WHERE id = ?1",
            rusqlite::params![id, h(110).to_string()]).unwrap();
        store.conn().execute("UPDATE plans SET status = 'completed'", []).unwrap();
        let headers_at = |tip: u32| chain::HeaderCheck {
            tip_height: tip, tip_hash: h(tip as u8), verified_headers: 12, note: None, start_height: tip - 11,
            hashes: ((tip - 11)..=tip).map(|i| h(i as u8)).collect(),
            merkle_roots: vec![bdk_wallet::bitcoin::TxMerkleNode::all_zeros(); 12],
        };
        let depth = |id: i64| -> i64 { store.conn().query_row("SELECT confirmations FROM planned_txs WHERE id = ?1", [id], |r| r.get(0)).unwrap() };
        // Watched while shallow; the verified depth is written back each beat.
        assert_eq!(settled_rows_to_watch(&store, 1).len(), 1);
        assert_eq!(watch_settled_rows(&store, &settled_rows_to_watch(&store, 1), Some(&headers_at(112)), &[]), 0);
        assert_eq!(depth(id), 3);
        assert_eq!(event_count(&store, "tx.reorg_suspected"), 0);
        // Six deep: written up, and out of the watch.
        watch_settled_rows(&store, &settled_rows_to_watch(&store, 1), Some(&headers_at(115)), &[]);
        assert_eq!(depth(id), SETTLED_WATCH_BLOCKS as i64);
        assert!(settled_rows_to_watch(&store, 1).is_empty(), "a row six blocks deep is no longer watched");
        // A row confirmed long ago by an earlier build: below the window, written up, out.
        store.conn().execute("UPDATE planned_txs SET confirmations = 1 WHERE id = ?1", [id]).unwrap();
        watch_settled_rows(&store, &settled_rows_to_watch(&store, 1), Some(&headers_at(300)), &[]);
        assert_eq!(depth(id), 191);
        assert!(settled_rows_to_watch(&store, 1).is_empty());
        // The block vanishes while shallow: one report per (row, block), state untouched.
        store.conn().execute("UPDATE planned_txs SET confirmations = 2 WHERE id = ?1", [id]).unwrap();
        let mut reorged = headers_at(113);
        reorged.hashes[(110 - reorged.start_height) as usize] = h(0); // height 110 is now a different block
        assert_eq!(watch_settled_rows(&store, &settled_rows_to_watch(&store, 1), Some(&reorged), &[]), 1);
        assert_eq!(watch_settled_rows(&store, &settled_rows_to_watch(&store, 1), Some(&reorged), &[]), 1, "still suspected on the next beat");
        assert_eq!(event_count(&store, "tx.reorg_suspected"), 1, "reported once");
        let (state, plan): (String, String) = store.conn().query_row(
            "SELECT t.state, p.status FROM planned_txs t JOIN plans p ON p.id = t.plan_id WHERE t.id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!((state.as_str(), plan.as_str()), ("confirmed", "completed"), "a report, never a state change");
        assert_eq!(depth(id), 2, "a vanished block earns no depth");
        // No verified chain this beat: silence.
        assert_eq!(watch_settled_rows(&store, &settled_rows_to_watch(&store, 1), None, &[]), 0);
        let detail: String = store.conn().query_row("SELECT detail FROM events WHERE kind = 'tx.reorg_suspected'", [], |r| r.get(0)).unwrap();
        assert!(detail.contains(&format!("id={id} txid={OUR} height=110 block={}", h(110))) && detail.contains("stays confirmed"), "{detail}");
    }

    /// N5 regression: a CONFLICTED tx whose own txid gains a block is promoted to
    /// confirmed (the race resolved our way) — before the fix the confirm pass inspected
    /// only `broadcasting` rows and a conflicted winner was never noticed.
    #[test]
    fn conflicted_winner_is_promoted_to_confirmed() {
        let (_dir, store) = test_store();
        let engine = Engine::new(&store);
        let id = seed_one_in_state(&store, "conflicted");
        let out = settle_watched_tx(
            &store, &engine, id, engine::TxState::Conflicted, OUR,
            in_block(102, 1), 1, &|_| None,
        );
        assert_eq!(out, WatchOutcome::ConflictWon);
        assert_eq!(engine.tx_state(id).unwrap(), engine::TxState::Confirmed);
        assert_eq!(event_count(&store, "tx.confirmed"), 1);
        assert_eq!(event_count(&store, "tx.conflict_won"), 1);
    }

    /// N5: while the competing spend is UNCONFIRMED the conflicted tx just keeps being
    /// watched — no state change, no "dead" event; once the competitor confirms,
    /// `tx.conflict_lost` is logged exactly once (idempotent across beats) and the row
    /// stays conflicted (the exit is the acknowledged reset, not a silent transition).
    #[test]
    fn conflict_lost_is_surfaced_once_and_only_after_foreign_confirms() {
        let (_dir, store) = test_store();
        let engine = Engine::new(&store);
        let id = seed_one_in_state(&store, "conflicted");

        // Competitor still in mempool: race live, nothing happens.
        let out = settle_watched_tx(
            &store, &engine, id, engine::TxState::Conflicted, OUR,
            ConfirmDecision::Conflicted("f0e1".into()), 1, &|_| None,
        );
        assert_eq!(out, WatchOutcome::Pending);
        assert_eq!(engine.tx_state(id).unwrap(), engine::TxState::Conflicted);
        assert_eq!(event_count(&store, "tx.conflict_lost"), 0);

        // Competitor confirmed: surfaced once, then deduped on later beats.
        for _ in 0..3 {
            let out = settle_watched_tx(
                &store, &engine, id, engine::TxState::Conflicted, OUR,
                ConfirmDecision::Conflicted("f0e1".into()), 1, &|_| Some(103),
            );
            assert_eq!(out, WatchOutcome::ConflictLost);
        }
        assert_eq!(engine.tx_state(id).unwrap(), engine::TxState::Conflicted,
            "release happens via the acknowledged reset, never silently here");
        assert_eq!(event_count(&store, "tx.conflict_lost"), 1, "logged once");
    }

    /// A broadcasting tx that gains a foreign spender is flagged conflicted with the
    /// honest wait-vs-release guidance — the old copy steered users straight into the
    /// destructive "re-plan this UTXO" while the race was still live (audit N5).
    #[test]
    fn new_conflict_copy_does_not_steer_into_replan() {
        let (_dir, store) = test_store();
        let engine = Engine::new(&store);
        let id = seed_one_in_state(&store, "broadcasting");
        let out = settle_watched_tx(
            &store, &engine, id, engine::TxState::Broadcasting, OUR,
            ConfirmDecision::Conflicted("beef".into()), 1, &|_| None,
        );
        assert_eq!(out, WatchOutcome::NewConflict);
        assert_eq!(engine.tx_state(id).unwrap(), engine::TxState::Conflicted);
        let detail: String = store.conn().query_row(
            "SELECT detail FROM events WHERE kind='tx.conflicted'", [], |r| r.get(0)).unwrap();
        assert!(!detail.contains("re-plan this UTXO"), "{detail}");
        assert!(detail.contains("can still confirm"), "{detail}");
        assert!(detail.contains("wait"), "{detail}");
    }

    #[test]
    fn a_node_send_declared_private_broadcast_says_so_in_its_route() {
        // D119: the token sits among the route fields (no spaces), so the Activity export and
        // the send records read it back; a pool send never carries it.
        let node = super::SendRoute { server: "10.0.3.1:50001".into(), private_broadcast: true, ..Default::default() };
        let f = node.fields("off");
        assert!(f.starts_with("via=10.0.3.1:50001 via_kind=node private_broadcast=declared tor=no "), "{f}");
        let pool = super::SendRoute { server: "a.onion:1".into(), pool: Some(3), tor: true, ..Default::default() };
        assert!(!pool.fields("ok").contains("private_broadcast"));
        let plain = super::SendRoute { server: "10.0.3.1:50001".into(), ..Default::default() };
        assert!(!plain.fields("off").contains("private_broadcast"));
        // The one reader of the token reads back what `fields` wrote.
        assert!(super::SendRoute::declared_private_broadcast(&crate::routes::event_fields(&f)));
        assert!(!super::SendRoute::declared_private_broadcast(&crate::routes::event_fields(&plain.fields("off"))));
    }

    /// D119 (review 2026-10-31): a private-broadcast send that keeps leaving the mempool most
    /// likely never left the node (Core cannot reach Tor or I2P) — the stuck report says so
    /// FIRST and warns against paying for a speed-up; a plain send keeps the fee wording.
    #[test]
    fn a_stuck_private_broadcast_send_points_at_the_node_before_the_fee() {
        let dir = tempfile::tempdir().unwrap();
        let store = store::Store::open(&dir.path().join("t.db"), "pw").unwrap();
        let history = super::ResendHistory {
            last_kind: None, servers: Default::default(), resends_taken: 2, resends_refused: 0,
            refused_in_a_row: 0, unreachable_in_a_row: 0, stuck_reported: false, blocked_reported: false,
        };
        let tx = tx_paying(&[(bdk_wallet::bitcoin::ScriptBuf::new(), 10_000)]);
        super::report_stuck_once(&store, (1, &history, Some(500)), "aa", &tx, "keeps leaving the mempool", true);
        super::report_stuck_once(&store, (2, &history, Some(500)), "bb", &tx, "keeps leaving the mempool", false);
        let details: Vec<String> = store.conn().prepare("SELECT detail FROM events WHERE kind='tx.stuck' ORDER BY id").unwrap()
            .query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
        let (pb, plain) = (&details[0], &details[1]);
        let note = pb.split(" — ").nth(1).unwrap();
        assert!(note.starts_with("this transaction keeps leaving the mempool: it was sent through your node with private broadcast"), "{pb}");
        assert!(pb.contains("getprivatebroadcastinfo") && pb.contains("do NOT pay to speed it up"), "{pb}");
        assert!(pb.find("getprivatebroadcastinfo").unwrap() < pb.find("ONE output").unwrap(), "the node first, the fee bump last: {pb}");
        assert!(plain.contains(": its fee is below what nodes keep") && !plain.contains("private broadcast"), "{plain}");
        assert!(plain.contains("at most 3"), "{plain}");
    }

    /// D108 (audit H-9): the re-send look is a fixed random moment — short (30 min–3 h)
    /// after a hand-off, long (12–36 h) after a look that found the tx held — the same on
    /// every call for the same (secret, txid, basis), different under another vault's secret,
    /// and spread across the whole window rather than on a few rungs.
    #[test]
    fn resend_delay_is_random_bounded_stable_and_keyed() {
        use super::{resend_delay_secs, RESEND_LONG_SECS, RESEND_SHORT_SECS};
        let t0 = 1_700_000_000i64;
        let mut shorts = std::collections::BTreeSet::new();
        let mut longs = std::collections::BTreeSet::new();
        for i in 0..2_000i64 {
            let txid = format!("{i:064x}");
            let s = resend_delay_secs("vault-a", &txid, t0 + i, true);
            let l = resend_delay_secs("vault-a", &txid, t0 + i, false);
            assert!((RESEND_SHORT_SECS.0..=RESEND_SHORT_SECS.1).contains(&s), "short {s}");
            assert!((RESEND_LONG_SECS.0..=RESEND_LONG_SECS.1).contains(&l), "long {l}");
            assert_eq!(s, resend_delay_secs("vault-a", &txid, t0 + i, true), "stable across beats");
            shorts.insert(s / 600);
            longs.insert(l / 3600);
        }
        // Spread over the windows, not a ladder: every 10-minute slice of 30 min–3 h and
        // every hour of 12–36 h is hit.
        assert!(shorts.len() >= 15, "{shorts:?}");
        assert!(longs.len() >= 24, "{longs:?}");
        // Another vault's secret gives other moments for the same txid and basis.
        let differ = (0..200i64).filter(|i| {
            let txid = format!("{i:064x}");
            resend_delay_secs("vault-a", &txid, t0, false) != resend_delay_secs("vault-b", &txid, t0, false)
        }).count();
        assert!(differ > 190, "keyed by the secret: {differ} of 200 differ");
    }

    /// §7 note 18: a crash right after mark_confirmed left the confirmed tx's inputs
    /// claimed forever. The reconcile releases exactly the rows consumed by CONFIRMED txs,
    /// needs no network, and is idempotent; a claimed row of a still-signed tx is kept.
    #[test]
    fn prune_confirmed_inputs_releases_only_confirmed_txs_inputs() {
        let (_dir, store) = test_store();
        let now = 1_700_000_000u64;
        let ids = seed_signed_overlapping(&store, now, 2);
        // Simulate: tx 0 confirmed, crash before the live-set prune ran.
        store.conn().execute(
            "UPDATE planned_txs SET state='confirmed', txid='c0' WHERE id=?1", [ids[0]]).unwrap();
        let claimed = |op: &str| -> Option<i64> {
            store.conn().query_row(
                "SELECT spent_in_plan FROM utxos WHERE outpoint=?1", [op], |r| r.get(0)).ok()
        };
        assert_eq!(claimed("seed0:0"), Some(1));
        assert_eq!(claimed("seed1:0"), Some(1));
        assert_eq!(super::prune_confirmed_inputs(&store), 1);
        assert_eq!(claimed("seed0:0"), None, "the confirmed tx's input row is gone");
        assert_eq!(claimed("seed1:0"), Some(1), "the still-signed tx keeps its claim");
        assert_eq!(super::prune_confirmed_inputs(&store), 0, "idempotent");
        assert_eq!(event_count(&store, "engine.spent_inputs_pruned"), 1);
    }

    /// Happy-path completion: the plan flips to `completed` exactly once, only when every
    /// tx is confirmed, and an empty plan never completes.
    #[test]
    fn plan_completes_when_every_tx_is_confirmed() {
        let (_dir, store) = test_store();
        let now = 1_700_000_000u64;
        let ids = seed_signed_overlapping(&store, now, 2);
        let status = || -> String {
            store.conn().query_row("SELECT status FROM plans WHERE id=1", [], |r| r.get(0)).unwrap()
        };
        super::mark_plan_completed_if_done(&store, 1);
        assert_eq!(status(), "approved", "signed rows: not done");
        store.conn().execute("UPDATE planned_txs SET state='confirmed' WHERE id=?1", [ids[0]]).unwrap();
        super::mark_plan_completed_if_done(&store, 1);
        assert_eq!(status(), "approved", "one still signed");
        store.conn().execute("UPDATE planned_txs SET state='confirmed' WHERE id=?1", [ids[1]]).unwrap();
        super::mark_plan_completed_if_done(&store, 1);
        super::mark_plan_completed_if_done(&store, 1);
        assert_eq!(status(), "completed");
        assert_eq!(event_count(&store, "plan.completed"), 1, "logged once");
    }

    /// R1 (re-audit §4 item 1): the confirm pass gathers its watch list under one guard,
    /// syncs lock-free, then settles under a NEW guard. A vault switch landing between the
    /// sync's return and that re-lock must abort the settlement — never settle vault A's
    /// verdicts onto vault B's rows of the same ids (each vault's ids count from 1, so the
    /// collision is the normal case, not an exotic one). The sync is hand-built so the seam
    /// itself is what is exercised: on the vault it was gathered from, the same sync data
    /// demotes a `confirming` row (reorg: verified chain, no anchor, its input live again);
    /// after the swap, an identical row on the other vault must be left exactly as it was.
    #[test]
    fn confirm_settlement_aborts_when_the_vault_changed_between_sync_and_relock() {
        use bdk_wallet::bitcoin::hashes::Hash;
        use std::sync::Arc;
        let now = 1_700_000_000u64;
        let seed_confirming = |s: &store::Store| -> i64 {
            let id = seed_signed_overlapping(s, now, 1)[0];
            s.conn().execute(
                "UPDATE planned_txs SET state='confirming', txid='c0', confirmed_height=5,
                        confirmed_block_hash='h5', confirmations=1 WHERE id=?1",
                [id]).unwrap();
            id
        };
        let row = |s: &store::Store, id: i64| -> (String, i64) {
            s.conn().query_row(
                "SELECT state, confirmations FROM planned_txs WHERE id=?1", [id],
                |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
        };
        let dir_a = tempfile::tempdir().unwrap();
        let store_a = store::Store::open(&dir_a.path().join("a.db"), "pw").unwrap();
        let state = Arc::new(crate::state::AppState::new(
            store_a,
            crate::state::Network::Regtest,
            "tok".into(),
            crate::state::ChainSettings {
                electrum_url: Some("tcp://127.0.0.1:1".into()),
                tor_enabled: Some(false),
                ..Default::default()
            },
        ));
        let (id, uuid_a) = {
            let s = state.store_guard().unwrap();
            (seed_confirming(&s), s.vault_uuid().unwrap())
        };
        let watch = super::WatchLists { confirming: vec![id], ..Default::default() };
        // A verified chain (tip 10) that no longer holds our anchor, with our input back in
        // the live set: exactly what `reorg_demotion_allowed` accepts as a reorg.
        let sync = super::OldWalletSync {
            live: ["seed0:0".to_string()].into_iter().collect(),
            wallets: Vec::new(),
            all_scans_ok: true,
            failed: Vec::new(),
            headers: Ok(chain::HeaderCheck {
                tip_height: 10,
                tip_hash: bdk_wallet::bitcoin::BlockHash::all_zeros(),
                verified_headers: 11,
                note: None,
                start_height: 0,
                hashes: vec![bdk_wallet::bitcoin::BlockHash::all_zeros(); 11],
                merkle_roots: vec![bdk_wallet::bitcoin::TxMerkleNode::all_zeros(); 11],
            }),
            headers_unreachable: false,
        };

        // Positive control: on the vault the watch list came from, the settlement writes.
        let summary = super::settle_confirm_pass(&state, &watch, &uuid_a, &sync).unwrap();
        assert_eq!(summary.reorged, 1, "the hand-built sync is a real reorg verdict");
        {
            let s = state.store_guard().unwrap();
            assert_eq!(row(&s, id), ("broadcasting".into(), 0));
            assert_eq!(event_count(&s, "tx.reorged"), 1);
        }

        // The vault switches between the sync's return and the re-lock: vault B holds a
        // row of the SAME id in the same state. The settlement must refuse, not demote it.
        let dir_b = tempfile::tempdir().unwrap();
        let path_b = dir_b.path().join("b.db");
        let store_b = store::Store::open(&path_b, "pw").unwrap();
        let id_b = seed_confirming(&store_b);
        assert_eq!(id_b, id, "colliding ids across vaults are the normal case");
        let uuid_b = store_b.vault_uuid().unwrap();
        assert_ne!(uuid_a, uuid_b);
        state.install_store(store_b, &path_b);
        let err = super::settle_confirm_pass(&state, &watch, &uuid_a, &sync).unwrap_err();
        assert!(err.contains("vault changed"), "{err}");
        {
            let s = state.store_guard().unwrap();
            assert_eq!(s.vault_uuid().unwrap(), uuid_b);
            assert_eq!(row(&s, id), ("confirming".into(), 1), "vault B's row is untouched");
            assert_eq!(event_count(&s, "tx.reorged"), 0, "nothing logged on vault B");
        }
        // And the pass bound to vault B's own UUID settles vault B normally.
        let summary = super::settle_confirm_pass(&state, &watch, &uuid_b, &sync).unwrap();
        assert_eq!(summary.reorged, 1);
        assert_eq!(row(&state.store_guard().unwrap(), id), ("broadcasting".into(), 0));
    }

    /// Decision #12: a competing unconfirmed spend the server reports ALONGSIDE ours is
    /// hidden by bdk's canonical view whenever ours is the canonical one — the row must not
    /// sit silently `broadcasting`. The confirm pass logs `tx.contested` once (a warning:
    /// state, claim and events otherwise untouched, counted every beat), and the mirror
    /// case — the competitor canonical, ours hidden — still takes the existing
    /// `conflicted` path, so a visible competitor is never silent either way.
    #[test]
    fn hidden_mempool_competitor_is_warned_once_and_never_conflicts() {
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
        use std::sync::Arc;
        const XPUB: &str = "xpub6C1HVMz946r433QEjZGpYYWYcspxXXBPys5PBGkmQboRXE6RLfFiStEkKbWKCZaPgDrzZh9nUEunxuiuy6MNdw23du2Ek7GoKYMJVH8eK5E";
        let desc = format!("wpkh({XPUB}/<0;1>/*)");
        let spend = |prev: OutPoint, pay_to: ScriptBuf, sats: u64| -> Transaction {
            Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn { previous_output: prev, script_sig: ScriptBuf::new(), sequence: Sequence::ENABLE_RBF_NO_LOCKTIME, witness: Witness::new() }],
                output: vec![TxOut { value: Amount::from_sat(sats), script_pubkey: pay_to }],
            }
        };
        // The funding coin pays the wallet's first address; ours and a competitor both
        // spend it. `seen_at` decides bdk's canonical pick among equal-height (mempool) txs.
        let wallet_with = |ours_seen: u64, foreign_seen: u64| -> (wallet::WatchWallet, String, String, String) {
            let mut w = wallet::WatchWallet::from_descriptor(&desc, wallet::Network::Bitcoin).unwrap();
            let addr0: bdk_wallet::bitcoin::Address = w.peek_next_address().unwrap().parse::<bdk_wallet::bitcoin::Address<_>>().unwrap().assume_checked();
            let funding = spend(OutPoint::new(Txid::from_byte_array([7u8; 32]), 0), addr0.script_pubkey(), 500_000);
            let fund_op = OutPoint::new(funding.compute_txid(), 0);
            let ours = spend(fund_op, ScriptBuf::new_p2wpkh(&bdk_wallet::bitcoin::WPubkeyHash::from_byte_array([1u8; 20])), 400_000);
            let foreign = spend(fund_op, ScriptBuf::new_p2wpkh(&bdk_wallet::bitcoin::WPubkeyHash::from_byte_array([2u8; 20])), 390_000);
            let (our_txid, foreign_txid) = (ours.compute_txid(), foreign.compute_txid());
            let mut tx_update = bdk_wallet::chain::TxUpdate::default();
            tx_update.txs = vec![Arc::new(funding.clone()), Arc::new(ours), Arc::new(foreign)];
            tx_update.seen_ats = [(funding.compute_txid(), 50u64), (our_txid, ours_seen), (foreign_txid, foreign_seen)].into_iter().collect();
            w.bdk_mut().apply_update(bdk_wallet::Update { last_active_indices: Default::default(), tx_update, chain: None }).unwrap();
            (w, fund_op.to_string(), our_txid.to_string(), foreign_txid.to_string())
        };
        // Wallet-level fact the warning rests on: the canonical listing names ONE spender,
        // the raw graph names both.
        let (w, op, ours, foreign) = wallet_with(200, 100);
        assert_eq!(w.spending_txs_of(&op), vec![ours.clone()], "ours is canonical (seen later)");
        let mut both = vec![ours.clone(), foreign.clone()];
        both.sort();
        assert_eq!(w.all_spenders_of(&op), both, "the raw graph still holds the competitor");

        let dir = tempfile::tempdir().unwrap();
        let store = store::Store::open(&dir.path().join("t.db"), "pw").unwrap();
        let state = Arc::new(crate::state::AppState::new(
            store,
            crate::state::Network::Regtest,
            "tok".into(),
            crate::state::ChainSettings {
                electrum_url: Some("tcp://127.0.0.1:1".into()),
                tor_enabled: Some(false),
                ..Default::default()
            },
        ));
        let (id, uuid) = {
            let s = state.store_guard().unwrap();
            let id = seed_one_in_state(&s, "broadcasting");
            s.conn().execute(
                "UPDATE planned_txs SET txid = ?1, spec = ?2 WHERE id = ?3",
                rusqlite::params![ours, format!("{{\"inputs\":[\"{op}\"],\"outputs\":[]}}"), id],
            ).unwrap();
            (id, s.vault_uuid().unwrap())
        };
        let headers = || Ok(chain::HeaderCheck {
            tip_height: 10,
            tip_hash: bdk_wallet::bitcoin::BlockHash::all_zeros(),
            verified_headers: 11,
            note: None,
            start_height: 0,
            hashes: vec![bdk_wallet::bitcoin::BlockHash::all_zeros(); 11],
            merkle_roots: vec![bdk_wallet::bitcoin::TxMerkleNode::all_zeros(); 11],
        });
        let watch = super::WatchLists { broadcasting: vec![id], ..Default::default() };
        let row = |s: &store::Store| -> String {
            s.conn().query_row("SELECT state FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap()
        };

        // Ours canonical, competitor hidden: warned, not conflicted — and only once.
        let sync = super::OldWalletSync { live: Default::default(), wallets: vec![w], all_scans_ok: true, failed: Vec::new(), headers: headers(), headers_unreachable: false };
        for beat in 1..=2 {
            let summary = super::settle_confirm_pass(&state, &watch, &uuid, &sync).unwrap();
            assert_eq!(summary.contested, 1, "beat {beat}: counted every beat");
            assert_eq!(summary.conflicted, 0, "beat {beat}");
            let s = state.store_guard().unwrap();
            assert_eq!(row(&s), "broadcasting", "beat {beat}: no state change");
            assert_eq!(event_count(&s, "tx.contested"), 1, "beat {beat}: logged once");
            assert_eq!(event_count(&s, "tx.conflicted"), 0, "beat {beat}");
            let detail: String = s.conn().query_row("SELECT detail FROM events WHERE kind='tx.contested'", [], |r| r.get(0)).unwrap();
            assert!(detail.contains(&format!("id={id} our={ours}")) && detail.contains(&foreign) && detail.contains(&op) && detail.contains("WARNING ONLY"), "{detail}");
        }

        // Mirror: the competitor canonical, ours hidden — the existing conflict path.
        let (w2, _, _, _) = wallet_with(100, 200);
        assert_eq!(w2.spending_txs_of(&op), vec![foreign.clone()], "the competitor is canonical now");
        let sync2 = super::OldWalletSync { live: Default::default(), wallets: vec![w2], all_scans_ok: true, failed: Vec::new(), headers: headers(), headers_unreachable: false };
        let summary = super::settle_confirm_pass(&state, &watch, &uuid, &sync2).unwrap();
        assert_eq!((summary.contested, summary.conflicted), (0, 1));
        let s = state.store_guard().unwrap();
        assert_eq!(row(&s), "conflicted");
        assert_eq!(event_count(&s, "tx.conflicted"), 1);
        assert_eq!(event_count(&s, "tx.contested"), 1, "no second warning once the row is conflicted");
        assert_eq!(event_count(&s, "tx.conflict_lost"), 0, "an unconfirmed competitor proves nothing");
    }

    /// D57: a COMPLETED plan is never re-verified or re-completed. `verify_plan_completion`
    /// answers from the stored verdict without touching the network (the rig's electrum is
    /// a refused port — a real attempt would be an `Err`), writes nothing and logs nothing;
    /// `mark_plan_completed_if_done` stays a no-op. The same rows under a NON-completed
    /// plan DO reach the network (the guard is the status, not the row shape).
    #[test]
    fn completed_plan_is_never_reverified_or_recompleted() {
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let store = store::Store::open(&dir.path().join("t.db"), "pw").unwrap();
        let state = Arc::new(crate::state::AppState::new(
            store,
            crate::state::Network::Regtest,
            "tok".into(),
            crate::state::ChainSettings {
                electrum_url: Some("tcp://127.0.0.1:1".into()),
                tor_enabled: Some(false),
                ..Default::default()
            },
        ));
        let now = 1_700_000_000u64;
        {
            let s = state.store_guard().unwrap();
            let ids = seed_signed_overlapping(&s, now, 1);
            s.conn().execute(
                "UPDATE planned_txs SET state='confirmed', txid='c0', confirmations=1 WHERE id=?1",
                [ids[0]]).unwrap();
            s.conn().execute(
                "UPDATE plans SET status='completed', verification=?1, verified_at=?2 WHERE id=1",
                rusqlite::params![r#"{"status":"verified","depth":1}"#, now as i64]).unwrap();
            s.conn().execute(
                "INSERT INTO events (kind, detail) VALUES ('plan.verified', 'plan_id=1 — tip 100'), ('plan.completed', 'plan_id=1')",
                []).unwrap();
        }
        let snapshot = || {
            let s = state.store_guard().unwrap();
            let row: (String, Option<String>, Option<i64>) = s.conn().query_row(
                "SELECT status, verification, verified_at FROM plans WHERE id=1", [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
            let events: i64 = s.conn().query_row("SELECT count(*) FROM events", [], |r| r.get(0)).unwrap();
            (row, events)
        };
        let before = snapshot();

        // Completed + verified → true, nothing touched, no network.
        assert_eq!(super::verify_plan_completion(&state, 1), Ok(true));
        assert_eq!(snapshot(), before, "a completed plan is not re-verified");
        {
            let s = state.store_guard().unwrap();
            super::mark_plan_completed_if_done(&s, 1);
            super::mark_plan_completed_if_done(&s, 1);
            assert_eq!(event_count(&s, "plan.completed"), 1, "never re-completed");
            assert_eq!(event_count(&s, "plan.verified"), 1, "never re-verified");
        }
        // Completed but archived (the /plan/complete partial outcome) → false, still untouched.
        {
            let s = state.store_guard().unwrap();
            s.conn().execute(
                "UPDATE plans SET verification='{\"status\":\"archived\"}' WHERE id=1", []).unwrap();
        }
        let archived = snapshot();
        assert_eq!(super::verify_plan_completion(&state, 1), Ok(false));
        assert_eq!(snapshot(), archived);

        // The SAME rows under a NON-completed plan reach the network — and fail on the
        // refused port: the skip above was the status guard, not the row shape.
        {
            let s = state.store_guard().unwrap();
            s.conn().execute("UPDATE plans SET status='approved' WHERE id=1", []).unwrap();
        }
        let r = super::verify_plan_completion(&state, 1);
        assert!(r.is_err(), "an approved all-confirmed plan is verified for real: {r:?}");
        let s = state.store_guard().unwrap();
        assert_eq!(event_count(&s, "plan.verified"), 1);
        assert_eq!(event_count(&s, "plan.completed"), 1);
    }

    // ---- the offline half of the completion proof (D75) ----

    fn regtest_out(byte: u8) -> (String, bdk_wallet::bitcoin::ScriptBuf) {
        use bdk_wallet::bitcoin::{Address, ScriptBuf};
        let spk = ScriptBuf::from_hex(&format!("0014{}", hex::encode([byte; 20]))).unwrap();
        (Address::from_script(&spk, wallet::Network::Regtest).unwrap().to_string(), spk)
    }

    fn tx_paying(outs: &[(bdk_wallet::bitcoin::ScriptBuf, u64)]) -> bdk_wallet::bitcoin::Transaction {
        use bdk_wallet::bitcoin::{absolute::LockTime, transaction::Version, Amount, OutPoint, Sequence, Transaction, TxIn, TxOut};
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: Default::default(),
                sequence: Sequence::MAX,
                witness: Default::default(),
            }],
            output: outs.iter().map(|(s, v)| TxOut { value: Amount::from_sat(*v), script_pubkey: s.clone() }).collect(),
        }
    }

    /// The signed bytes hash to the confirmed txid and pay every planned output — in any
    /// order (BDK shuffles) — and nothing else: every output proven, no problems.
    #[test]
    fn local_proof_accepts_the_signed_bytes_in_any_output_order() {
        let (a1, s1) = regtest_out(0x11);
        let (a2, s2) = regtest_out(0x22);
        let tx = tx_paying(&[(s2, 10_000), (s1, 90_000)]);
        let txid = tx.compute_txid().to_string();
        let proof = super::local_output_proof(
            wallet::Network::Regtest, &txid, Some(&tx), &[(a1.clone(), 90_000), (a2.clone(), 10_000)]);
        assert_eq!(proof.per_output, vec![(a1, None), (a2, None)]);
        assert!(proof.problems.is_empty(), "{:?}", proof.problems);
    }

    /// A P2WSH (multisig) destination output is proven exactly like a P2WPKH one — the
    /// proof compares scriptPubKeys, so the destination's script type never matters
    /// (decision #16). A P2WSH output paying a DIFFERENT 32-byte program is not it.
    #[test]
    fn local_proof_handles_p2wsh_destination_outputs() {
        use bdk_wallet::bitcoin::{Address, ScriptBuf};
        let p2wsh = |byte: u8| {
            let spk = ScriptBuf::from_hex(&format!("0020{}", hex::encode([byte; 32]))).unwrap();
            (Address::from_script(&spk, wallet::Network::Regtest).unwrap().to_string(), spk)
        };
        let (a1, s1) = p2wsh(0x11);
        let (a2, s2) = regtest_out(0x22);
        assert_eq!(a1.len(), 64, "P2WSH on regtest: {a1}");
        let tx = tx_paying(&[(s2, 10_000), (s1, 90_000)]);
        let txid = tx.compute_txid().to_string();
        let proof = super::local_output_proof(
            wallet::Network::Regtest, &txid, Some(&tx), &[(a1.clone(), 90_000), (a2.clone(), 10_000)]);
        assert_eq!(proof.per_output, vec![(a1, None), (a2.clone(), None)]);
        assert!(proof.problems.is_empty(), "{:?}", proof.problems);
        let (a_other, _) = p2wsh(0x99);
        let proof = super::local_output_proof(
            wallet::Network::Regtest, &txid, Some(&tx), &[(a_other, 90_000), (a2, 10_000)]);
        assert!(proof.per_output[0].1.as_deref().unwrap().contains("pays no 90000-sat output"), "{:?}", proof.per_output);
    }

    /// Bytes that hash to another txid prove nothing: every output is named with the
    /// mismatch, whatever they pay.
    #[test]
    fn local_proof_names_every_output_when_the_bytes_hash_to_another_txid() {
        let (a1, s1) = regtest_out(0x11);
        let tx = tx_paying(&[(s1, 90_000)]);
        let other = "00".repeat(32);
        let proof = super::local_output_proof(wallet::Network::Regtest, &other, Some(&tx), &[(a1.clone(), 90_000)]);
        let reason = proof.per_output[0].1.as_deref().unwrap();
        assert!(reason.contains("hashes to") && reason.contains(&tx.compute_txid().to_string()), "{reason}");
        assert!(proof.problems.is_empty());
    }

    /// One planned output the bytes do not pay (wrong amount) is named alone; the others
    /// stay proven. Two identical planned outputs need two matching tx outputs.
    #[test]
    fn local_proof_names_the_output_the_bytes_do_not_pay() {
        let (a1, s1) = regtest_out(0x11);
        let (a2, s2) = regtest_out(0x22);
        let tx = tx_paying(&[(s1.clone(), 90_000), (s2, 9_000)]);
        let txid = tx.compute_txid().to_string();
        let proof = super::local_output_proof(
            wallet::Network::Regtest, &txid, Some(&tx), &[(a1.clone(), 90_000), (a2.clone(), 10_000)]);
        assert_eq!(proof.per_output[0], (a1.clone(), None));
        assert!(proof.per_output[1].1.as_deref().unwrap().contains("pays no 10000-sat output"), "{:?}", proof.per_output);
        // A duplicate planned output cannot be satisfied twice by one tx output.
        let tx = tx_paying(&[(s1, 90_000)]);
        let txid = tx.compute_txid().to_string();
        let proof = super::local_output_proof(
            wallet::Network::Regtest, &txid, Some(&tx), &[(a1.clone(), 90_000), (a1.clone(), 90_000)]);
        assert_eq!(proof.per_output[0].1, None);
        assert!(proof.per_output[1].1.is_some(), "{:?}", proof.per_output);
    }

    /// An output the plan never named is a row-level problem (the bytes pay someone else
    /// too), even when every planned output is paid.
    #[test]
    fn local_proof_flags_outputs_the_plan_never_named() {
        let (a1, s1) = regtest_out(0x11);
        let (_a2, s2) = regtest_out(0x22);
        let tx = tx_paying(&[(s1, 90_000), (s2, 5_000)]);
        let txid = tx.compute_txid().to_string();
        let proof = super::local_output_proof(wallet::Network::Regtest, &txid, Some(&tx), &[(a1.clone(), 90_000)]);
        assert_eq!(proof.per_output, vec![(a1, None)]);
        assert_eq!(proof.problems.len(), 1, "{:?}", proof.problems);
        assert!(proof.problems[0].contains("1 output(s) the plan never named"), "{:?}", proof.problems);
    }

    /// No stored bytes = nothing to re-derive from: fails closed on every output.
    #[test]
    fn local_proof_fails_closed_without_stored_bytes() {
        let (a1, _) = regtest_out(0x11);
        let (a2, _) = regtest_out(0x22);
        let proof = super::local_output_proof(
            wallet::Network::Regtest, &"aa".repeat(32), None, &[(a1, 90_000), (a2, 10_000)]);
        assert_eq!(proof.per_output.len(), 2);
        assert!(proof.per_output.iter().all(|(_, r)| r.as_deref().unwrap().contains("no signed transaction is stored")), "{:?}", proof.per_output);
    }

    /// Minimal fake Electrum on a socket, for what the pretend network cannot stand in for:
    /// the read node the address check asks (D124) and the Tor route tests (SOCKS, circuit
    /// tags, NEWNYM). Serves `transaction.get` from a shared map (unknown = protocol error,
    /// like a real server) and records every `transaction.broadcast` (adding the tx to the
    /// map, like a real mempool). Send outcomes are tested on the pretend network.
    fn spawn_fake_electrum(
        known: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>,
        sent: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) -> u16 {
        spawn_fake_electrum_with(known, sent, Default::default())
    }

    /// The fake's `transaction.get` answers, by txid (what the network holds).
    type FakeKnown = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>;

    /// D124: the fake's `get_history` answers, per scripthash.
    type FakeHistory = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<(String, i64)>>>>;

    /// D132: a one-shot hook the fake runs on a request.
    type FakeHook = std::sync::Arc<std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>>;

    /// [`spawn_fake_electrum`] with the read node's switches (D124).
    #[derive(Default, Clone)]
    struct FakeMode {
        /// D124: answer `headers.subscribe` with a tip block of this time (0 = no answer).
        tip_time: std::sync::Arc<std::sync::atomic::AtomicU64>,
        /// D124: `get_history` answers per scripthash (absent = no history).
        history: FakeHistory,
        /// D124: answer every `get_history` with an error.
        history_fails: std::sync::Arc<std::sync::atomic::AtomicBool>,
        /// D124: every scripthash `get_history` was asked about.
        history_asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        /// D132: run once, on the first `headers.subscribe` (the send connection's
        /// catching-up check, between a pass's first read and its leases).
        on_tip: FakeHook,
    }

    fn spawn_fake_electrum_with(
        known: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>,
        sent: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        mode: FakeMode,
    ) -> u16 {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::atomic::Ordering;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(conn) = conn else { break };
                let (known, sent, mode) = (known.clone(), sent.clone(), mode.clone());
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
                        let Ok(req) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                        if req["method"] == "blockchain.headers.subscribe" {
                            let hook = mode.on_tip.lock().unwrap().take();
                            if let Some(hook) = hook { hook(); }
                        }
                        let result = match req["method"].as_str().unwrap_or("") {
                            "server.version" => serde_json::json!(["fake-electrs 0.0", "1.4"]),
                            "blockchain.headers.subscribe" if mode.tip_time.load(Ordering::SeqCst) > 0 => {
                                use bdk_wallet::bitcoin::hashes::Hash;
                                let header = bdk_wallet::bitcoin::block::Header {
                                    version: bdk_wallet::bitcoin::block::Version::TWO,
                                    prev_blockhash: bdk_wallet::bitcoin::BlockHash::all_zeros(),
                                    merkle_root: bdk_wallet::bitcoin::TxMerkleNode::all_zeros(),
                                    time: mode.tip_time.load(Ordering::SeqCst) as u32,
                                    bits: bdk_wallet::bitcoin::CompactTarget::from_consensus(0x207fffff),
                                    nonce: 0,
                                };
                                serde_json::json!({"height": 500,
                                    "hex": bdk_wallet::bitcoin::consensus::encode::serialize_hex(&header)})
                            }
                            "blockchain.transaction.get" => {
                                let txid = req["params"][0].as_str().unwrap_or("");
                                match known.lock().unwrap().get(txid) {
                                    Some(hex) => serde_json::json!(hex),
                                    None => {
                                        let resp = serde_json::json!({"jsonrpc": "2.0", "id": req["id"],
                                            "error": {"code": 2, "message": "No such mempool or blockchain transaction"}});
                                        if conn.write_all(format!("{resp}\n").as_bytes()).is_err() { break; }
                                        continue;
                                    }
                                }
                            }
                            "blockchain.transaction.broadcast" => {
                                let hex = req["params"][0].as_str().unwrap_or("").to_string();
                                let tx: bdk_wallet::bitcoin::Transaction =
                                    bdk_wallet::bitcoin::consensus::encode::deserialize(&hex::decode(&hex).unwrap()).unwrap();
                                let txid = tx.compute_txid().to_string();
                                known.lock().unwrap().insert(txid.clone(), hex);
                                sent.lock().unwrap().push(txid.clone());
                                serde_json::json!(txid)
                            }
                            "blockchain.estimatefee" => serde_json::json!(-1.0),
                            // D124: the address check before a send.
                            "blockchain.scripthash.get_history" if mode.history_fails.load(Ordering::SeqCst) => {
                                let resp = serde_json::json!({"jsonrpc": "2.0", "id": req["id"],
                                    "error": {"code": -32603, "message": "history unavailable"}});
                                if conn.write_all(format!("{resp}\n").as_bytes()).is_err() { break; }
                                continue;
                            }
                            // The note-58 cross-check asks for the history of the tx's own
                            // outputs when `transaction.get` says unknown: an evicted tx has
                            // none (a real server that dropped it answers the same).
                            "blockchain.scripthash.get_history" => {
                                let sh = req["params"][0].as_str().unwrap_or("").to_string();
                                mode.history_asked.lock().unwrap().push(sh.clone());
                                let entries = mode.history.lock().unwrap().get(&sh).cloned().unwrap_or_default();
                                serde_json::json!(entries.iter().map(|(t, h)| serde_json::json!({"tx_hash": t, "height": h})).collect::<Vec<_>>())
                            }
                            _ => serde_json::json!(null),
                        };
                        let resp = serde_json::json!({"jsonrpc": "2.0", "id": req["id"], "result": result});
                        if conn.write_all(format!("{resp}\n").as_bytes()).is_err() { break; }
                    }
                });
            }
        });
        port
    }

    // ---------- D124: the address check before a send ----------

    /// The output script of [`tiny_tx`]`(tag)`.
    fn tiny_out(tag: u8) -> bdk_wallet::bitcoin::ScriptBuf {
        use bdk_wallet::bitcoin::hashes::Hash;
        bdk_wallet::bitcoin::ScriptBuf::new_p2wpkh(&bdk_wallet::bitcoin::WPubkeyHash::from_byte_array([tag; 20]))
    }

    /// Electrum's scripthash: sha256 of the script, byte-reversed, hex.
    fn scripthash(script: &bdk_wallet::bitcoin::Script) -> String {
        use bdk_wallet::bitcoin::hashes::{sha256, Hash};
        let mut h = sha256::Hash::hash(script.as_bytes()).to_byte_array();
        h.reverse();
        hex::encode(h)
    }

    /// Another version of [`tiny_tx`]`(tag)`: the same input, a different output — what a
    /// rebuilt form of the same planned transaction looks like on the network.
    fn tiny_tx_variant(tag: u8) -> (String, String) {
        use bdk_wallet::bitcoin::{absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, WPubkeyHash};
        use bdk_wallet::bitcoin::hashes::Hash;
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(bdk_wallet::bitcoin::Txid::from_byte_array([tag; 32]), 0),
                script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness: Witness::default(),
            }],
            output: vec![TxOut { value: Amount::from_sat(80_000), script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20])) }],
        };
        (tx.compute_txid().to_string(), bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx))
    }

    /// A state over the fake server on `network`, Tor off (regtest = the user's own node).
    fn check_rig(network: crate::state::Network, port: u16) -> (tempfile::TempDir, std::sync::Arc<crate::state::AppState>) {
        let dir = tempfile::tempdir().unwrap();
        let state = std::sync::Arc::new(crate::state::AppState::new(
            store::Store::open(&dir.path().join("c.db"), "pw").unwrap(), network, "tok".into(),
            crate::state::ChainSettings { electrum_url: Some(format!("tcp://127.0.0.1:{port}")), tor_enabled: Some(false), ..Default::default() },
        ));
        (dir, state)
    }

    fn row_facts(state: &crate::state::AppState, id: i64) -> (String, Option<i64>, i64) {
        let s = state.store_guard().unwrap();
        s.conn().query_row("SELECT state, exposed_at, broadcast_failures FROM planned_txs WHERE id=?1", [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
    }

    /// D124: a payment from outside the plan to an address the next transaction pays stops
    /// that transaction — no lease, no exposure, no strike, one trail line — and the next one
    /// goes out in the same pass. The stop binds a legacy row with no stored txid too (it
    /// takes the txid of its own signed bytes). The next pass finds nothing due.
    #[test]
    fn a_reused_address_stops_that_send_and_the_next_one_goes() {
        use std::sync::{Arc, Mutex};
        let known = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mode = FakeMode::default();
        let port = spawn_fake_electrum_with(known.clone(), sent.clone(), mode.clone());
        let (_d, state) = check_rig(crate::state::Network::Regtest, port);
        let now = super::now_unix();
        let ids = { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &[(now as i64 - 200, now as i64 + 3600), (now as i64 - 100, now as i64 + 3600)]) };
        let (foreign, foreign_hex) = tiny_tx(99);
        known.lock().unwrap().insert(foreign.clone(), foreign_hex);
        mode.history.lock().unwrap().insert(scripthash(&tiny_out(1)), vec![(foreign, 0)]);
        state.note_node_not_ready(ids[0], now - 3_600);

        let out = super::broadcast_pass(&state, 1, now, false, Some(1), "test").unwrap();
        assert_eq!(state.node_not_ready_count(ids[0]), 0, "D134: the stop ends its warm-up spell");
        let (second, _) = tiny_tx(2);
        assert_eq!(out.broadcasted, vec![second.clone()], "{}", out.circuit_note);
        assert_eq!(*sent.lock().unwrap(), vec![second], "only the second reached the server");
        assert_eq!(row_facts(&state, ids[0]), ("signed".into(), None, 0), "not leased, not exposed, not struck");
        {
            let s = state.store_guard().unwrap();
            let stops = Engine::new(&s).address_used_stops().unwrap();
            assert_eq!(stops.len(), 1);
            assert_eq!((stops[0].id, stops[0].txid.clone()), (ids[0], tiny_tx(1).0), "bound to its own bytes' txid");
            assert_eq!(stops[0].addresses.len(), 1);
            assert_eq!(event_count(&s, "tx.send_stopped_address_used"), 1);
        }
        assert_eq!(lease_count(&state), 0);
        let again = super::broadcast_pass(&state, 1, now + 5, false, Some(1), "test").unwrap();
        assert!(again.broadcasted.is_empty(), "{}", again.circuit_note);
        let s = state.store_guard().unwrap();
        assert_eq!(event_count(&s, "tx.send_stopped_address_used"), 1, "one line per stop, not per pass");
    }

    /// D124: a transaction a server refused once (its bytes left, it went back to `signed`
    /// for a re-send — or a retry days later) is checked again before the re-send: a payment
    /// from outside to one of its addresses since then stops it too.
    #[test]
    fn a_re_send_after_a_refusal_is_checked_too() {
        use std::sync::{Arc, Mutex};
        let known = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mode = FakeMode::default();
        let port = spawn_fake_electrum_with(known.clone(), sent.clone(), mode.clone());
        let (_d, state) = check_rig(crate::state::Network::Regtest, port);
        let now = super::now_unix();
        let ids = { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &[(now as i64 - 200, now as i64 + 3600)]) };
        { let s = state.store_guard().unwrap(); s.conn().execute("UPDATE planned_txs SET exposed_at=?1, broadcast_failures=1 WHERE id=?2", rusqlite::params![now as i64 - 600, ids[0]]).unwrap(); }
        let (foreign, foreign_hex) = tiny_tx(98);
        known.lock().unwrap().insert(foreign.clone(), foreign_hex);
        mode.history.lock().unwrap().insert(scripthash(&tiny_out(1)), vec![(foreign, 0)]);
        let out = super::broadcast_pass(&state, 1, now, false, Some(1), "test").unwrap();
        assert!(out.broadcasted.is_empty(), "{}", out.circuit_note);
        assert!(sent.lock().unwrap().is_empty());
        let s = state.store_guard().unwrap();
        assert_eq!(Engine::new(&s).address_used_stopped_ids().unwrap().len(), 1, "stopped");
        let (st, failures): (String, i64) = s.conn().query_row("SELECT state, broadcast_failures FROM planned_txs WHERE id=?1", [ids[0]], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!((st.as_str(), failures), ("signed", 1), "no new strike");
    }

    /// Lease a row as a pass that a crash interrupted would leave it: txid persisted, lease
    /// aged past the stale-lease timeout, bytes never sent.
    fn lease_as_interrupted(state: &crate::state::AppState, id: i64) {
        let s = state.store_guard().unwrap();
        let e = Engine::new(&s);
        let ident = e.tx_identity(id).unwrap();
        let txid = super::signed_tx_of(&s, id).unwrap().compute_txid().to_string();
        assert!(e.acquire_broadcast_lease(id, &ident, &s.vault_uuid().unwrap(), &txid).unwrap());
        s.conn().execute("UPDATE broadcast_leases SET created_at = strftime('%s','now') - 700 WHERE planned_tx_id=?1", [id]).unwrap();
    }

    /// The plan's broadcast leases (in flight or left by a crash).
    fn lease_count(state: &crate::state::AppState) -> usize {
        Engine::new(&state.store_guard().unwrap()).live_lease_count(1).unwrap()
    }

    /// D132: the fake read node (regtest, so the user's own node, asked by the address
    /// check) and the sends seeded at `windows` (seconds from now), the first one leased as a
    /// crash left it.
    struct InterruptedRig {
        _dir: tempfile::TempDir,
        state: std::sync::Arc<crate::state::AppState>,
        known: FakeKnown,
        sent: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        mode: FakeMode,
        now: u64,
        ids: Vec<i64>,
    }

    fn interrupted_rig(windows: &[(i64, i64)]) -> InterruptedRig {
        let known = FakeKnown::default();
        let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mode = FakeMode::default();
        let port = spawn_fake_electrum_with(known.clone(), sent.clone(), mode.clone());
        let (_dir, state) = check_rig(crate::state::Network::Regtest, port);
        let now = super::now_unix();
        let windows: Vec<(i64, i64)> = windows.iter().map(|&(nb, na)| (now as i64 + nb, now as i64 + na)).collect();
        let ids = { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &windows) };
        lease_as_interrupted(&state, ids[0]);
        InterruptedRig { _dir, state, known, sent, mode, now, ids }
    }

    /// D132 (review finding 1): a send a crash interrupted before its bytes left, which the
    /// network does not know, passes D124's check before it is sent. A payment from
    /// outside to one of its new addresses stops it exactly like D124's stop: nothing sent,
    /// the lease gone, still `signed`, no strike, one trail line; the user decides.
    #[test]
    fn an_interrupted_send_is_checked_before_it_is_sent() {
        let InterruptedRig { _dir, state, known, sent, mode, now, ids } = interrupted_rig(&[(-200, 3600)]);
        let (foreign, foreign_hex) = tiny_tx(97);
        known.lock().unwrap().insert(foreign.clone(), foreign_hex);
        mode.history.lock().unwrap().insert(scripthash(&tiny_out(1)), vec![(foreign, 0)]);
        state.note_node_not_ready(ids[0], now - 3_600);

        let out = super::broadcast_pass(&state, 1, now, false, Some(1), "test").unwrap();
        assert!(out.broadcasted.is_empty(), "{}", out.circuit_note);
        assert!(sent.lock().unwrap().is_empty(), "nothing reached the server");
        assert_eq!(state.node_not_ready_count(ids[0]), 0, "D134: the stop ends its warm-up spell");
        assert_eq!(row_facts(&state, ids[0]), ("signed".into(), None, 0), "still signed, not exposed, not struck");
        assert_eq!(lease_count(&state), 0, "the lease is gone: the row waits for the user, not for a send");
        {
            let s = state.store_guard().unwrap();
            let stops = Engine::new(&s).address_used_stops().unwrap();
            assert_eq!(stops.len(), 1);
            assert_eq!((stops[0].id, stops[0].txid.clone()), (ids[0], tiny_tx(1).0));
            assert_eq!(event_count(&s, "tx.send_stopped_address_used"), 1);
        }
        let again = super::broadcast_pass(&state, 1, now + 5, false, Some(1), "test").unwrap();
        assert!(again.broadcasted.is_empty(), "{}", again.circuit_note);
        assert!(sent.lock().unwrap().is_empty());
    }

    /// D132: an interrupted send the network does not know, with no outside payment to its
    /// addresses, is sent once under its lease, as before the check covered it.
    #[test]
    fn an_interrupted_send_that_passes_the_check_is_sent_once() {
        let InterruptedRig { _dir, state, sent, mode, now, ids, .. } = interrupted_rig(&[(-200, 3600)]);

        let out = super::broadcast_pass(&state, 1, now, false, Some(1), "test").unwrap();
        assert_eq!(out.broadcasted, vec![tiny_tx(1).0], "{}", out.circuit_note);
        assert_eq!(*sent.lock().unwrap(), vec![tiny_tx(1).0]);
        assert_eq!(row_facts(&state, ids[0]).0, "broadcasting");
        assert_eq!(lease_count(&state), 0);
        assert!(mode.history_asked.lock().unwrap().contains(&scripthash(&tiny_out(1))), "its address was checked");
        let again = super::broadcast_pass(&state, 1, now + 5, false, Some(1), "test").unwrap();
        assert!(again.broadcasted.is_empty(), "{}", again.circuit_note);
        assert_eq!(sent.lock().unwrap().len(), 1, "sent once");
    }

    /// D132: an interrupted send the network already has is recorded as sent — a payment
    /// from outside to its address since then changes nothing (the send already happened).
    #[test]
    fn an_interrupted_send_the_network_has_is_recorded_as_sent() {
        let InterruptedRig { _dir, state, known, sent, mode, now, ids } = interrupted_rig(&[(-200, 3600)]);
        let (mine, mine_hex) = tiny_tx(1);
        known.lock().unwrap().insert(mine.clone(), mine_hex);
        let (foreign, foreign_hex) = tiny_tx(96);
        known.lock().unwrap().insert(foreign.clone(), foreign_hex);
        mode.history.lock().unwrap().insert(scripthash(&tiny_out(1)), vec![(mine.clone(), 0), (foreign, 0)]);

        let out = super::broadcast_pass(&state, 1, now, false, Some(1), "test").unwrap();
        assert_eq!(out.broadcasted, vec![mine], "{}", out.circuit_note);
        assert!(sent.lock().unwrap().is_empty(), "not sent again");
        assert_eq!(row_facts(&state, ids[0]).0, "broadcasting");
        assert_eq!(lease_count(&state), 0);
        let s = state.store_guard().unwrap();
        assert_eq!(event_count(&s, "tx.broadcast_recovered"), 1);
        assert!(Engine::new(&s).address_used_stops().unwrap().is_empty(), "not stopped");
        assert_eq!(event_count(&s, "tx.send_stopped_address_used"), 0);
    }

    /// D132: a read node that cannot answer holds an interrupted send like any other: nothing
    /// sent, the lease kept for the next beat, no strike, no stop.
    #[test]
    fn a_hold_holds_an_interrupted_send_and_strikes_nothing() {
        let InterruptedRig { _dir, state, sent, mode, now, ids, .. } = interrupted_rig(&[(-200, 3600)]);
        mode.history_fails.store(true, std::sync::atomic::Ordering::SeqCst);

        let out = super::broadcast_pass(&state, 1, now, false, Some(1), "test").unwrap();
        assert!(out.broadcasted.is_empty() && out.circuit_note.contains("could not run"), "{}", out.circuit_note);
        assert!(out.strikes.is_empty());
        assert!(sent.lock().unwrap().is_empty());
        assert_eq!(row_facts(&state, ids[0]), ("signed".into(), None, 0));
        assert_eq!(lease_count(&state), 1, "the lease is kept: the next beat resolves it");
        let s = state.store_guard().unwrap();
        assert!(Engine::new(&s).address_used_stops().unwrap().is_empty());
    }

    /// D132 (review finding 1, second half): whether a pass checks addresses no longer rests
    /// on its first read. Here the pass starts with an interrupted send, which is resolved
    /// elsewhere while the pass sets up its connection; the due send behind it pays an address
    /// with an outside payment — it is stopped, not sent.
    #[test]
    fn an_interrupted_send_resolved_mid_pass_lets_no_due_send_through_unchecked() {
        let InterruptedRig { _dir, state, known, sent, mode, now, ids } = interrupted_rig(&[(-300, 3600), (-200, 3600)]);
        let (foreign, foreign_hex) = tiny_tx(95);
        known.lock().unwrap().insert(foreign.clone(), foreign_hex);
        mode.history.lock().unwrap().insert(scripthash(&tiny_out(2)), vec![(foreign, 0)]);
        let resolver = state.clone();
        let a = ids[0];
        *mode.on_tip.lock().unwrap() = Some(Box::new(move || {
            let s = resolver.store_guard().unwrap();
            let e = Engine::new(&s);
            let ident = e.tx_identity(a).unwrap();
            assert!(e.record_broadcast_leased(a, &tiny_tx(1).0, &ident, &s.vault_uuid().unwrap()).unwrap());
        }));

        let out = super::broadcast_pass(&state, 1, now, false, Some(1), "test").unwrap();
        assert!(mode.on_tip.lock().unwrap().is_none(), "the interrupted send was resolved mid-pass");
        assert!(out.broadcasted.is_empty(), "{}", out.circuit_note);
        assert!(sent.lock().unwrap().is_empty(), "the due send did not go out");
        assert_eq!(row_facts(&state, ids[1]), ("signed".into(), None, 0));
        let s = state.store_guard().unwrap();
        assert_eq!(Engine::new(&s).address_used_stopped_ids().unwrap(), [ids[1]].into_iter().collect());
    }

    /// D124: history holding only the transaction itself, another version of it (same
    /// input), or a transaction this vault planned is not reuse — it sends.
    #[test]
    fn own_history_is_not_reuse() {
        use std::sync::{Arc, Mutex};
        let known = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mode = FakeMode::default();
        let port = spawn_fake_electrum_with(known.clone(), sent.clone(), mode.clone());
        let (_d, state) = check_rig(crate::state::Network::Regtest, port);
        let now = super::now_unix();
        let ids = { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &[(now as i64 - 200, now as i64 + 3600), (now as i64 + 600, now as i64 + 3600)]) };
        let vault_txid = "cd".repeat(32);
        { let s = state.store_guard().unwrap(); s.conn().execute("UPDATE planned_txs SET txid=?1 WHERE id=?2", rusqlite::params![vault_txid, ids[1]]).unwrap(); }
        let (variant, variant_hex) = tiny_tx_variant(1);
        known.lock().unwrap().insert(variant.clone(), variant_hex);
        mode.history.lock().unwrap().insert(scripthash(&tiny_out(1)), vec![(tiny_tx(1).0, 0), (variant, 0), (vault_txid, 0)]);
        let out = super::broadcast_pass(&state, 1, now, false, Some(1), "test").unwrap();
        assert_eq!(out.broadcasted, vec![tiny_tx(1).0], "{}", out.circuit_note);
        let s = state.store_guard().unwrap();
        assert!(Engine::new(&s).address_used_stops().unwrap().is_empty());
    }

    /// D124 (Leo's answer 4): a read connection that cannot answer holds every send — no
    /// lease, no strike, no stop — with one trail line for the spell and one when it ends.
    #[test]
    fn a_read_node_that_cannot_answer_holds_every_send_without_a_strike() {
        use std::sync::atomic::Ordering;
        use std::sync::{Arc, Mutex};
        let known = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mode = FakeMode::default();
        mode.history_fails.store(true, Ordering::SeqCst);
        let port = spawn_fake_electrum_with(known, sent.clone(), mode.clone());
        let (_d, state) = check_rig(crate::state::Network::Regtest, port);
        let now = super::now_unix();
        let ids = { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &[(now as i64 - 200, now as i64 + 3600)]) };
        for i in 0..2 {
            let out = super::broadcast_pass(&state, 1, now + i, false, Some(1), "test").unwrap();
            assert!(out.broadcasted.is_empty() && out.circuit_note.contains("could not run"), "{}", out.circuit_note);
        }
        assert!(sent.lock().unwrap().is_empty());
        assert_eq!(row_facts(&state, ids[0]), ("signed".into(), None, 0));
        {
            let s = state.store_guard().unwrap();
            assert_eq!(event_count(&s, "chain.address_check_unavailable"), 1, "one line per spell");
            assert!(Engine::new(&s).address_used_stops().unwrap().is_empty(), "not answering is not reuse");
        }
        mode.history_fails.store(false, Ordering::SeqCst);
        let out = super::broadcast_pass(&state, 1, now + 10, false, Some(1), "test").unwrap();
        assert_eq!(out.broadcasted.len(), 1, "{}", out.circuit_note);
        let s = state.store_guard().unwrap();
        assert_eq!(event_count(&s, "chain.address_check_restored"), 1);
    }

    /// D124: someone else's server is never asked about the addresses a transaction pays
    /// (privacy C-1 (b)); the check is skipped and the trail says so once per plan.
    #[test]
    fn someone_elses_server_is_never_asked() {
        use std::sync::{Arc, Mutex};
        let known = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mode = FakeMode::default();
        let port = spawn_fake_electrum_with(known.clone(), sent.clone(), mode.clone());
        let (_d, state) = check_rig(crate::state::Network::Signet, port);
        let now = super::now_unix();
        // Both windows opened within the grace: on time, so the first send moves nothing (D133).
        { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &[(now as i64 - 60, now as i64 + 3600), (now as i64 - 50, now as i64 + 3600)]); }
        let (foreign, foreign_hex) = tiny_tx(99);
        known.lock().unwrap().insert(foreign.clone(), foreign_hex);
        mode.history.lock().unwrap().insert(scripthash(&tiny_out(1)), vec![(foreign, 0)]);
        for i in 0..2 {
            let out = super::broadcast_pass(&state, 1, now + i, false, Some(1), "test").unwrap();
            assert_eq!(out.broadcasted.len(), 1, "{}", out.circuit_note);
        }
        let asked = mode.history_asked.lock().unwrap().clone();
        assert!(!asked.contains(&scripthash(&tiny_out(1))) && !asked.contains(&scripthash(&tiny_out(2))), "never asked: {asked:?}");
        let s = state.store_guard().unwrap();
        assert_eq!(event_count(&s, "chain.address_check_skipped"), 1, "once per plan");
        assert_eq!(event_count(&s, "scheduler.late_send_gap_kept"), 0, "D133: sends on time write no line");
        assert!(Engine::new(&s).address_used_stops().unwrap().is_empty());
    }

    /// D124: a stopped row whose window lapsed never re-anchors the others; while another
    /// transaction still moves the plan is sending, and once only stopped rows are left the
    /// plan needs you (a background vault then closes itself and takes its saved key).
    #[test]
    fn a_stopped_row_never_reanchors_the_rest_and_alone_it_needs_you() {
        let (_dir, store) = test_store();
        let now = 1_700_000_000i64;
        let ids = seed_signed_windows(&store, &[(now - 7_200, now - 3_600), (now + 600, now + 1_200)]);
        let ident = Engine::new(&store).tx_identity(ids[0]).unwrap();
        assert!(Engine::new(&store).stop_for_address_used(ids[0], &ident, &tiny_tx(1).0, &["x".into()], now as u64).unwrap());
        let before = windows_of(&store, &ids);
        let cu = super::catch_up_schedule(&store, 1, now as u64, super::CatchUpMode::beat(std::time::Duration::from_secs(60)), None, None);
        assert!(cu.is_none(), "{cu:?}");
        assert_eq!(windows_of(&store, &ids), before, "nothing moved");
        assert_eq!(super::background_work(&store, false), super::BackgroundWork::Sending);
        store.conn().execute("UPDATE planned_txs SET state='confirmed' WHERE id=?1", [ids[1]]).unwrap();
        match super::background_work(&store, false) {
            super::BackgroundWork::NeedsYou(left) => assert!(left.contains("1 stopped"), "{left}"),
            other => panic!("expected NeedsYou, got {other:?}"),
        }
    }

    /// D131: a beat whose only send with an open window is stopped runs no send pass, so it
    /// never claims to have reached the network: the backend outage streak is kept and no
    /// `scheduler.backend_restored` is logged.
    #[test]
    fn a_stopped_send_in_its_window_is_no_reason_to_call_the_backend_restored() {
        let (_dir, state, _net) = pretend_rig(crate::state::Network::Signet);
        let now = super::now_unix() as i64;
        {
            let s = state.store_guard().unwrap();
            let ids = seed_signed_windows(&s, &[(now - 300, now + 3_600)]);
            let ident = Engine::new(&s).tx_identity(ids[0]).unwrap();
            assert!(Engine::new(&s).stop_for_address_used(ids[0], &ident, &tiny_tx(1).0, &["x".into()], now as u64).unwrap());
        }
        state.note_backend_failure(now as u64 - 900);
        let out = super::manual_beat(&state).unwrap();
        assert!(out.broadcast.is_none(), "no send pass: {:?}", out.broadcast);
        assert_eq!(state.backend_outage(), Some((now as u64 - 900, 1)), "the outage streak is kept");
        assert_eq!(event_count(&state.store_guard().unwrap(), "scheduler.backend_restored"), 0);
    }

    /// D137: a pass the address check holds (its read node does not answer) sent nothing and
    /// dialled no send server, so it is no reason to call the backend restored.
    #[test]
    fn a_pass_the_address_check_holds_keeps_the_outage_streak() {
        // Regtest: the check asks the read node, and nothing listens on its URL.
        let (_dir, state, net) = pretend_rig(crate::state::Network::Regtest);
        let now = super::now_unix() as i64;
        { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &[(now - 300, now + 3_600)]); }
        state.note_backend_failure(now as u64 - 900);
        let out = super::manual_beat(&state).unwrap();
        let pass = out.broadcast.expect("a send pass ran");
        assert!(pass.broadcasted.is_empty() && pass.circuit_note.contains("address check"), "{}", pass.circuit_note);
        assert_eq!(net.dials(), 0, "no send server dialled");
        assert_eq!(state.backend_outage(), Some((now as u64 - 900, 1)), "the outage streak is kept");
        assert_eq!(event_count(&state.store_guard().unwrap(), "scheduler.backend_restored"), 0);
    }

    /// D137: a pass the tip check holds (the send server is still catching up) sent nothing,
    /// so it is no reason to call the backend restored.
    #[test]
    fn a_pass_the_tip_check_holds_keeps_the_outage_streak() {
        let (_dir, state, net) = pretend_rig(crate::state::Network::Signet);
        let now = super::now_unix() as i64;
        { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &[(now - 300, now + 3_600)]); }
        net.tip_behind(now as u64, 3 * 3600);
        state.note_backend_failure(now as u64 - 900);
        let out = super::manual_beat(&state).unwrap();
        let pass = out.broadcast.expect("a send pass ran");
        assert!(pass.broadcasted.is_empty() && pass.circuit_note.contains("still catching up"), "{}", pass.circuit_note);
        assert!(net.sent().is_empty());
        assert_eq!(state.backend_outage(), Some((now as u64 - 900, 1)), "the outage streak is kept");
        assert_eq!(event_count(&state.store_guard().unwrap(), "scheduler.backend_restored"), 0);
    }

    /// D137: a pass whose send connection answered and sent reached the network: the streak
    /// clears and `scheduler.backend_restored` is logged once.
    #[test]
    fn a_pass_that_sent_clears_the_outage_streak() {
        let (_dir, state, net) = pretend_rig(crate::state::Network::Signet);
        let now = super::now_unix() as i64;
        { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &[(now - 300, now + 3_600)]); }
        state.note_backend_failure(now as u64 - 900);
        let out = super::manual_beat(&state).unwrap();
        assert_eq!(out.broadcast.expect("a send pass ran").broadcasted.len(), 1);
        assert_eq!(net.sent().len(), 1);
        assert_eq!(state.backend_outage(), None, "the outage streak is cleared");
        assert_eq!(event_count(&state.store_guard().unwrap(), "scheduler.backend_restored"), 1);
    }

    /// Leo's box, in a test: reads from the box's own electrs (`Local`), sends to a pool
    /// server through the Tor SOCKS proxy (here a counting fake), signet. Returns the state,
    /// the read node's switches and the proxy's connection count.
    #[allow(clippy::type_complexity)]
    fn box_rig(now: u64) -> (std::sync::Arc<crate::state::AppState>, FakeMode, std::sync::Arc<std::sync::Mutex<usize>>, std::sync::Arc<std::sync::Mutex<Vec<String>>>, FakeKnown) {
        use std::sync::{Arc, Mutex};
        let known = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mode = FakeMode::default();
        let read_port = spawn_fake_electrum_with(known.clone(), sent.clone(), mode.clone());
        let pool_port = spawn_fake_electrum(known.clone(), sent.clone());
        let socks_conns = Arc::new(Mutex::new(0usize));
        let socks = spawn_fake_socks5(socks_conns.clone());
        let state = tor_state(crate::state::Network::Signet, read_port, &socks, "unused");
        let mut cs = state.chain_settings();
        cs.tor_enabled = Some(false);
        cs.electrum_local = true;
        cs.tor_control_addr = None;
        cs.broadcast_pool = vec![format!("tcp://127.0.0.1:{pool_port}")];
        state.set_chain_settings(cs);
        assert!(matches!(state.chain_backend(), Ok(chain::ChainBackend::Local { .. })), "reads from the box's own node");
        { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &[(now as i64 - 60, now as i64 + 3600)]); }
        (state, mode, socks_conns, sent, known)
    }

    /// D124: the check runs before the rotation and the broadcast connection, so a pass it
    /// holds — hours of them after a power cut, on the box — dials no pool server (the
    /// counting proxy sees nothing) and writes one trail line, not one per beat. Once the
    /// node answers, the same rig sends through the pool as before.
    #[test]
    fn a_held_check_dials_no_broadcast_server() {
        use std::sync::atomic::Ordering;
        let now = super::now_unix();
        let (state, mode, socks_conns, sent, _known) = box_rig(now);
        mode.history_fails.store(true, Ordering::SeqCst);
        for i in 0..3 {
            let out = super::broadcast_pass(&state, 1, now + i, true, Some(1), "test").unwrap();
            assert!(out.broadcasted.is_empty() && !out.rotated && out.circuit_note.contains("could not run"), "{}", out.circuit_note);
        }
        assert_eq!(*socks_conns.lock().unwrap(), 0, "no broadcast server dialled while held");
        {
            let s = state.store_guard().unwrap();
            assert_eq!(event_count(&s, "chain.address_check_unavailable"), 1);
            assert_eq!(event_count(&s, "chain.broadcast_server_skipped"), 0);
        }
        mode.history_fails.store(false, Ordering::SeqCst);
        let out = super::broadcast_pass(&state, 1, now + 10, true, Some(1), "test").unwrap();
        assert_eq!(out.broadcasted.len(), 1, "{}", out.circuit_note);
        assert!(*socks_conns.lock().unwrap() >= 1, "the send went through the pool proxy");
        assert_eq!(sent.lock().unwrap().len(), 1);
    }

    /// D124: a read node still catching up (its tip three hours old, after a power cut)
    /// cannot vouch for a payment made while it was down: the send is held, not checked
    /// against stale history, and nothing is dialled.
    #[test]
    fn a_read_node_still_catching_up_holds_the_send() {
        use std::sync::atomic::Ordering;
        let now = super::now_unix();
        let (state, mode, socks_conns, sent, _known) = box_rig(now);
        mode.tip_time.store(now - 3 * 3600, Ordering::SeqCst);
        let out = super::broadcast_pass(&state, 1, now, true, Some(1), "test").unwrap();
        assert!(out.broadcasted.is_empty() && out.circuit_note.contains("still catching up"), "{}", out.circuit_note);
        assert!(sent.lock().unwrap().is_empty());
        assert_eq!(*socks_conns.lock().unwrap(), 0);
        let s = state.store_guard().unwrap();
        assert_eq!(event_count(&s, "chain.address_check_unavailable"), 1);
        assert!(Engine::new(&s).address_used_stops().unwrap().is_empty(), "a stale node is not evidence of reuse");
    }

    /// D132: the network is asked about an interrupted send before the address check can hold
    /// it. Read node still catching up after the power cut, the send server holds the tx: it
    /// is recorded as sent on the first pass, not held beat after beat.
    #[test]
    fn an_interrupted_send_the_network_has_is_recorded_while_the_read_node_catches_up() {
        use std::sync::atomic::Ordering;
        let now = super::now_unix();
        let (state, mode, _socks_conns, sent, known) = box_rig(now);
        let id = { let s = state.store_guard().unwrap(); Engine::new(&s).waiting_send_ids(1).unwrap()[0] };
        lease_as_interrupted(&state, id);
        mode.tip_time.store(now - 3 * 3600, Ordering::SeqCst);
        let (mine, mine_hex) = tiny_tx(1);
        known.lock().unwrap().insert(mine.clone(), mine_hex);

        let out = super::broadcast_pass(&state, 1, now, true, Some(1), "test").unwrap();
        assert_eq!(out.broadcasted, vec![mine], "{}", out.circuit_note);
        assert!(sent.lock().unwrap().is_empty(), "not sent again");
        assert_eq!(row_facts(&state, id).0, "broadcasting");
        assert_eq!(lease_count(&state), 0);
    }

    /// D132: the same, but the network does not know the interrupted send. While the read
    /// node catches up it is not sent (the address check has not cleared it): every pass
    /// keeps its lease, strikes nothing and says why. Each pass still asks the send server
    /// about it, so each one rotates and dials it (the price of asking first).
    #[test]
    fn an_interrupted_send_the_network_lacks_waits_while_the_read_node_catches_up() {
        use std::sync::atomic::Ordering;
        let now = super::now_unix();
        let (state, mode, socks_conns, sent, _known) = box_rig(now);
        let id = { let s = state.store_guard().unwrap(); Engine::new(&s).waiting_send_ids(1).unwrap()[0] };
        lease_as_interrupted(&state, id);
        mode.tip_time.store(now - 3 * 3600, Ordering::SeqCst);
        for i in 0..3 {
            let out = super::broadcast_pass(&state, 1, now + i * 100, true, Some(1), "test").unwrap();
            assert!(out.broadcasted.is_empty() && out.circuit_note.contains("still catching up"), "{}", out.circuit_note);
            assert!(out.strikes.is_empty());
            assert!(out.reached_network, "the send server answered about the interrupted send");
        }
        assert!(sent.lock().unwrap().is_empty(), "not sent unchecked");
        assert_eq!(row_facts(&state, id), ("signed".into(), None, 0));
        assert_eq!(lease_count(&state), 1, "the lease is kept");
        assert_eq!(*socks_conns.lock().unwrap(), 6, "the send server is dialled on every pass while the hold lasts (two connections each)");
    }

    /// The node's electrum URL in a pretend-network rig, and the `host:port` a route names.
    const PRETEND_NODE: &str = "tcp://127.0.0.1:50001";
    const PRETEND_NODE_LABEL: &str = "127.0.0.1:50001";

    /// A state whose sends go to the in-memory pretend network (nothing listens on the
    /// node's URL), Tor off: the node route. On Signet the address check before a send is
    /// off (the read connection is not the user's own node), so a pass needs no read node.
    fn pretend_rig(network: crate::state::Network) -> (tempfile::TempDir, std::sync::Arc<crate::state::AppState>, crate::pretend_network::PretendNetwork) {
        let dir = tempfile::tempdir().unwrap();
        let state = std::sync::Arc::new(crate::state::AppState::new(
            store::Store::open(&dir.path().join("p.db"), "pw").unwrap(), network, "tok".into(),
            crate::state::ChainSettings { electrum_url: Some(PRETEND_NODE.into()), tor_enabled: Some(false), ..Default::default() },
        ));
        let net = crate::pretend_network::PretendNetwork::new();
        state.use_pretend_network(net.clone());
        (dir, state, net)
    }

    /// A minimal real transaction (one input, one P2WPKH output) as (txid, hex).
    fn tiny_tx(tag: u8) -> (String, String) {
        use bdk_wallet::bitcoin::{absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, WPubkeyHash};
        use bdk_wallet::bitcoin::hashes::Hash;
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(bdk_wallet::bitcoin::Txid::from_byte_array([tag; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::default(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20])),
            }],
        };
        (tx.compute_txid().to_string(), bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx))
    }

    /// Audit F3 + D108: an evicted broadcasting tx is re-sent with the SAME signed hex, at a
    /// random moment: the first look comes 30 min–3 h after the send; a re-send is another
    /// hand-off, so the next look is short again; a look that finds the tx held moves the
    /// next one 12–36 h away and no longer resets the re-send count. The third time the
    /// network takes it back the tx is reported stuck — once. A legacy NULL-txid row is
    /// healed from its signed blob on the way; a confirmed row is never a candidate.
    #[test]
    fn evicted_broadcasting_tx_is_resent_at_random_moments() {
        use super::{resend_delay_secs, RESEND_LONG_SECS};
        let (_dir, state, net) = pretend_rig(crate::state::Network::Regtest);
        let now = 1_700_000_000i64;
        let (txid, hex) = tiny_tx(7);
        let (id, secret) = {
            let s = state.store_guard().unwrap();
            let ids = seed_signed_overlapping(&s, now as u64, 1);
            // Broadcasting, legacy NULL txid (the pre-v8 non-atomic record), real signed hex.
            s.conn().execute(
                "UPDATE planned_txs SET state='broadcasting', txid=NULL, updated_at=?2 WHERE id=?1",
                rusqlite::params![ids[0], now]).unwrap();
            s.conn().execute("UPDATE psbts SET psbt_base64=?1 WHERE planned_tx_id=?2",
                rusqlite::params![hex, ids[0]]).unwrap();
            (ids[0], s.vault_uuid().unwrap())
        };
        let row = || -> (Option<String>, i64, Option<i64>) {
            let s = state.store_guard().unwrap();
            s.conn().query_row(
                "SELECT txid, rebroadcast_count, last_rebroadcast_ts FROM planned_txs WHERE id=?1",
                [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
        };
        let events = |k: &str| -> i64 {
            let s = state.store_guard().unwrap();
            event_count(&s, k)
        };
        let step = |t: i64| super::rebroadcast_evicted(&state, 1, t as u64).unwrap();

        // First look: short after the send, keyed on the row id while its txid is unknown.
        let d0 = resend_delay_secs(&secret, &id.to_string(), now, true);
        assert!((1_800..=10_800).contains(&d0), "{d0}");
        step(now + d0 - 1);
        assert!(net.sent().is_empty(), "not yet");
        assert_eq!(row(), (None, 0, None));
        let t1 = now + d0;
        step(t1);
        assert_eq!(net.sent(), vec![txid.clone()], "the same signed tx re-sent");
        assert_eq!(row(), (Some(txid.clone()), 1, Some(t1)), "txid healed, attempt persisted");
        assert_eq!(events("tx.rebroadcast"), 1);

        // A re-send is a hand-off: the next look is short again. The server now holds it →
        // a look, nothing re-sent, the count KEPT (D108), the basis moved.
        let d1 = resend_delay_secs(&secret, &txid, t1, true);
        step(t1 + d1 - 1);
        assert_eq!(events("tx.mempool_check"), 0, "not yet");
        let t2 = t1 + d1;
        step(t2);
        assert_eq!(net.sent().len(), 1, "held by the server: not re-sent");
        assert_eq!(row(), (Some(txid.clone()), 1, Some(t2)), "count kept, basis moved");
        assert_eq!(events("tx.mempool_check"), 1);
        {
            let s = state.store_guard().unwrap();
            let asked = event_detail(&s, "tx.mempool_check");
            assert!(asked.starts_with(&format!("id={id} txid={txid} result=still_known via={PRETEND_NODE_LABEL} via_kind=node tor=no ")), "{asked}");
            assert!(asked.contains("12 to 36 h"), "{asked}");
        }

        // After "still held" the next look is LONG.
        let d2 = resend_delay_secs(&secret, &txid, t2, false);
        assert!((RESEND_LONG_SECS.0..=RESEND_LONG_SECS.1).contains(&d2), "{d2}");
        net.evict_all(); // evicted meanwhile
        step(t2 + d2 - 1);
        assert_eq!(net.sent().len(), 1, "a long wait after a look");
        let t3 = t2 + d2;
        step(t3);
        assert_eq!(net.sent().len(), 2);
        assert_eq!(row().1, 2);
        assert_eq!(events("tx.stuck"), 0, "two returns are not stuck yet");

        // The third return → stuck, reported once; a fourth does not repeat it.
        net.evict_all();
        let t4 = t3 + resend_delay_secs(&secret, &txid, t3, true);
        step(t4);
        assert_eq!(net.sent().len(), 3);
        assert_eq!(events("tx.stuck"), 1);
        {
            let s = state.store_guard().unwrap();
            let stuck = event_detail(&s, "tx.stuck");
            assert!(stuck.starts_with(&format!("id={id} txid={txid} resends=3")) && stuck.contains("ONE output") && stuck.contains("Never spend it together"), "{stuck}");
        }
        net.evict_all();
        let t5 = t4 + resend_delay_secs(&secret, &txid, t4, true);
        step(t5);
        assert_eq!(net.sent().len(), 4);
        assert_eq!(events("tx.stuck"), 1, "reported once");

        // A confirmed row is never a candidate.
        {
            let s = state.store_guard().unwrap();
            s.conn().execute("UPDATE planned_txs SET state='confirmed' WHERE id=?1", [id]).unwrap();
        }
        net.evict_all();
        step(t5 + RESEND_LONG_SECS.1 + 1);
        assert_eq!(net.sent().len(), 4, "confirmed rows are not re-sent");
    }

    /// D116: refused re-sends count toward the stuck report, and after two refusals in a row
    /// the next look waits the LONG window — a refusal means the server did not take the tx,
    /// so repeating the short wait for weeks has no reason (review 2026-10-30, PR #3).
    #[test]
    fn refused_resends_wait_long_and_report_stuck_once() {
        use super::{resend_delay_secs, resend_history};
        let (_dir, state, net) = pretend_rig(crate::state::Network::Regtest);
        net.refuse(Some(crate::pretend_network::MIN_FEE_NOT_MET));
        let now = 1_700_000_000i64;
        let (txid, hex) = tiny_tx(11);
        let (id, secret) = {
            let s = state.store_guard().unwrap();
            let ids = seed_signed_overlapping(&s, now as u64, 1);
            s.conn().execute(
                "UPDATE planned_txs SET state='broadcasting', txid=?2, updated_at=?3 WHERE id=?1",
                rusqlite::params![ids[0], txid, now]).unwrap();
            s.conn().execute("UPDATE psbts SET psbt_base64=?1 WHERE planned_tx_id=?2",
                rusqlite::params![hex, ids[0]]).unwrap();
            (ids[0], s.vault_uuid().unwrap())
        };
        let history = || resend_history(&state.store_guard().unwrap(), id);
        let events = |k: &str| event_count(&state.store_guard().unwrap(), k);
        let step = |t: i64| super::rebroadcast_evicted(&state, 1, t as u64).unwrap();

        let t1 = now + resend_delay_secs(&secret, &txid, now, true);
        step(t1);
        assert_eq!(events("tx.rebroadcast_failed"), 1);
        assert!(history().next_look_is_short(), "one refusal: still short");
        let t2 = t1 + resend_delay_secs(&secret, &txid, t1, true);
        step(t2);
        assert_eq!(events("tx.rebroadcast_failed"), 2);
        assert!(!history().next_look_is_short(), "two refusals in a row: long");
        assert_eq!(events("tx.stuck"), 0);
        // The short delay from t2 is not enough any more.
        step(t2 + resend_delay_secs(&secret, &txid, t2, true));
        assert_eq!(events("tx.rebroadcast_failed"), 2, "no look on the short delay after two refusals");
        let t3 = t2 + resend_delay_secs(&secret, &txid, t2, false);
        step(t3);
        assert_eq!(events("tx.rebroadcast_failed"), 3);
        assert_eq!(events("tx.stuck"), 1, "the third refusal reports stuck");
        assert!(event_detail(&state.store_guard().unwrap(), "tx.stuck").contains("keeps being refused"));
        step(t3 + resend_delay_secs(&secret, &txid, t3, false));
        assert_eq!(events("tx.rebroadcast_failed"), 4);
        assert_eq!(events("tx.stuck"), 1, "reported once");
        assert!(net.sent().is_empty());
    }

    /// D116: a look whose request went out but got no answer is a contact: recorded with its
    /// route (it counts toward the cap) and the basis moved — never a fresh server every beat
    /// (review 2026-10-30, PR #3).
    #[test]
    fn a_look_that_gets_no_answer_is_recorded_and_waits() {
        use super::{resend_delay_secs, resend_history};
        let (_dir, state, net) = pretend_rig(crate::state::Network::Regtest);
        net.lookups_fail(true);
        let now = 1_700_000_000i64;
        let (txid, hex) = tiny_tx(12);
        let (id, secret) = {
            let s = state.store_guard().unwrap();
            let ids = seed_signed_overlapping(&s, now as u64, 1);
            s.conn().execute(
                "UPDATE planned_txs SET state='broadcasting', txid=?2, updated_at=?3 WHERE id=?1",
                rusqlite::params![ids[0], txid, now]).unwrap();
            s.conn().execute("UPDATE psbts SET psbt_base64=?1 WHERE planned_tx_id=?2",
                rusqlite::params![hex, ids[0]]).unwrap();
            (ids[0], s.vault_uuid().unwrap())
        };
        let t1 = now + resend_delay_secs(&secret, &txid, now, true);
        super::rebroadcast_evicted(&state, 1, t1 as u64).unwrap();
        {
            let s = state.store_guard().unwrap();
            assert_eq!(event_count(&s, "tx.resend_unreachable"), 1);
            let d = event_detail(&s, "tx.resend_unreachable");
            assert!(d.contains(&format!("via={PRETEND_NODE_LABEL}")) && d.contains("may have seen the txid"), "{d}");
            let basis: i64 = s.conn().query_row("SELECT last_rebroadcast_ts FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
            assert_eq!(basis, t1, "basis moved");
        }
        assert!(resend_history(&state.store_guard().unwrap(), id).servers.contains(PRETEND_NODE_LABEL), "counted toward the cap");
        super::rebroadcast_evicted(&state, 1, (t1 + 60) as u64).unwrap();
        assert_eq!(event_count(&state.store_guard().unwrap(), "tx.resend_unreachable"), 1, "no retry every beat");
    }

    /// D116: every contact that showed a server the tx counts toward the 3-server cap — the
    /// relay-floor hold included; and "blocked" is reported once: at once when the capped
    /// servers are gone from the pool, after three silent looks when they only do not answer
    /// (review 2026-10-30, PR #3).
    #[test]
    fn the_cap_counts_every_contact_and_blocked_is_reported_once() {
        use super::{resend_blocked, resend_history, NONE_OF_THE_CAPPED_IN_POOL};
        let dir = tempfile::tempdir().unwrap();
        let s = store::Store::open(&dir.path().join("t.db"), "pw").unwrap();
        for (kind, detail) in [
            ("tx.broadcast", "id=5 txid=ab via=a.onion:1 via_kind=pool"),
            ("chain.broadcast_server_relay_floor", "id=5 txid=ab via=b.onion:1 relay_floor=1"),
            ("tx.resend_unreachable", "id=5 txid=ab via=c.onion:1 via_kind=pool — the server did not answer the look"),
            ("tx.broadcast", "id=6 txid=cd via=d.onion:1"),
        ] {
            super::log(&s, kind, detail);
        }
        let h = resend_history(&s, 5);
        assert_eq!(h.servers.iter().map(String::as_str).collect::<Vec<_>>(), ["a.onion:1", "b.onion:1", "c.onion:1"]);
        assert_eq!(h.unreachable_in_a_row, 1);
        let gone = format!("{NONE_OF_THE_CAPPED_IN_POOL} (3 of them) — nothing sent");
        assert!(resend_blocked(true, &h, &gone), "gone from the pool: at once");
        assert!(!resend_blocked(false, &h, &gone), "not capped: never");
        assert!(!resend_blocked(true, &h, "connect failed"), "one silent look is not blocked");
        super::log(&s, "tx.resend_unreachable", "id=5 txid=ab no broadcast server answered");
        assert!(resend_blocked(true, &resend_history(&s, 5), "connect failed"), "the third silent look in a row is");
        super::log(&s, "tx.resend_blocked", "id=5 txid=ab servers=3");
        assert!(!resend_blocked(true, &resend_history(&s, 5), &gone), "reported once");
    }

    /// D108: when no server answers a re-send look, it is not a beat failure and not a sign
    /// of a stuck tx: one `tx.resend_unreachable` note, the count untouched, and the next
    /// look a SHORT random delay away — never a retry every beat.
    #[test]
    fn a_resend_look_no_server_answers_waits_a_short_random_delay() {
        use super::resend_delay_secs;
        let (_dir, state, net) = pretend_rig(crate::state::Network::Regtest);
        net.unreachable(true);
        let now = 1_700_000_000i64;
        let (txid, hex) = tiny_tx(9);
        let (id, secret) = {
            let s = state.store_guard().unwrap();
            let ids = seed_signed_overlapping(&s, now as u64, 1);
            s.conn().execute(
                "UPDATE planned_txs SET state='broadcasting', txid=?2, updated_at=?3 WHERE id=?1",
                rusqlite::params![ids[0], txid, now]).unwrap();
            s.conn().execute("UPDATE psbts SET psbt_base64=?1 WHERE planned_tx_id=?2",
                rusqlite::params![hex, ids[0]]).unwrap();
            (ids[0], s.vault_uuid().unwrap())
        };
        let t1 = now + resend_delay_secs(&secret, &txid, now, true);
        super::rebroadcast_evicted(&state, 1, t1 as u64).unwrap();
        let s = state.store_guard().unwrap();
        assert_eq!(event_count(&s, "tx.resend_unreachable"), 1);
        assert!(event_detail(&s, "tx.resend_unreachable").starts_with(&format!("id={id} txid={txid} no broadcast server answered")), "{}", event_detail(&s, "tx.resend_unreachable"));
        let (count, basis): (i64, i64) = s.conn().query_row(
            "SELECT rebroadcast_count, last_rebroadcast_ts FROM planned_txs WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!((count, basis), (0, t1), "count untouched, basis moved");
        drop(s);
        // The next beat does not try again: the next look is a short delay away.
        super::rebroadcast_evicted(&state, 1, (t1 + 60) as u64).unwrap();
        let s = state.store_guard().unwrap();
        assert_eq!(event_count(&s, "tx.resend_unreachable"), 1, "no retry every beat");
        assert_eq!(net.dials(), 1, "the next beat dials nothing");
        let d = resend_delay_secs(&secret, &txid, t1, true);
        assert!((1_800..=10_800).contains(&d));
    }

    /// The audit-trail prune never evicts `tx.conflict_released` or `tx.exposed_archived`
    /// archives — after a release/archive they hold the only copy of the tx's signed raw hex.
    #[test]
    fn prune_keeps_conflict_release_archives() {
        let (_dir, store) = test_store();
        store.conn().execute(
            "INSERT INTO events (kind, detail) VALUES ('tx.conflict_released', 'raw_hex=deadbeef')",
            [],
        ).unwrap();
        store.conn().execute(
            "INSERT INTO events (kind, detail) VALUES ('tx.exposed_archived', 'raw_hex=cafebabe')",
            [],
        ).unwrap();
        for i in 0..(super::EVENTS_KEEP + 50) {
            store.conn().execute(
                "INSERT INTO events (kind, detail) VALUES ('noise', ?1)",
                [format!("n{i}")],
            ).unwrap();
        }
        super::prune_audit_trail(&store);
        assert_eq!(event_count(&store, "tx.conflict_released"), 1,
            "the archive survives even though it is the OLDEST event");
        assert_eq!(event_count(&store, "tx.exposed_archived"), 1, "the M1 archive survives too");
        let total: i64 = store.conn().query_row(
            "SELECT count(*) FROM events", [], |r| r.get(0)).unwrap();
        assert_eq!(total, super::EVENTS_KEEP + 2, "noise pruned to the cap + the archives");
    }

    /// D126: the record of a pace change is never pruned — it is the only record of the
    /// pace a running plan was moved to, so the plan keeps reading its current pace.
    #[test]
    fn prune_keeps_the_pace_record() {
        let (_dir, store) = test_store();
        let now = 1_700_000_000u64;
        seed_signed_overlapping(&store, now, 2);
        let engine = Engine::new(&store);
        let sends = engine.waiting_send_ids(1).unwrap();
        let windows = vec![(now as i64 + 60, now as i64 + 120); sends.len()];
        engine.repace_plan(1, now, 3, &engine::DrawForSends { sends, windows }, |_| "moved=2 paused=false".into()).unwrap();
        for i in 0..(super::EVENTS_KEEP + 50) {
            store.conn().execute(
                "INSERT INTO events (kind, detail) VALUES ('noise', ?1)",
                [format!("n{i}")],
            ).unwrap();
        }
        super::prune_audit_trail(&store);
        let pace = engine.current_pace(1).unwrap();
        assert_eq!((pace.original, pace.current), (5, 3),
            "the pace record survives even though it is the OLDEST event");
        let total: i64 = store.conn().query_row(
            "SELECT count(*) FROM events", [], |r| r.get(0)).unwrap();
        assert_eq!(total, super::EVENTS_KEEP + 1, "noise pruned to the cap + the pace record");
    }

    /// D116: a beat that outlived its vault (locked, another opened meanwhile) writes
    /// nothing into the vault open now — not its count, not what it collected (review
    /// 2026-10-30, PR #3).
    #[test]
    fn a_beat_that_outlived_its_vault_writes_nothing_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let state = std::sync::Arc::new(crate::state::AppState::new(
            store::Store::open(&dir.path().join("a.db"), "pw").unwrap(),
            crate::state::Network::Regtest, "tok".into(), Default::default()));
        let generation = state.generation();
        state.lock();
        super::end_beat_trail(&state, generation, Some(true));
        assert_eq!(state.trail.lock().unwrap().beats(), 0, "not counted for the next vault");
        let now = state.generation();
        super::end_beat_trail(&state, now, Some(true));
        assert_eq!(state.trail.lock().unwrap().beats(), 1, "a beat of the current lifecycle counts");
    }

    /// D117: the erase gate counts exactly the rows the reorg watch can move — an anchored
    /// confirmed row under six blocks; a legacy row with no anchor is never watched, so it
    /// never blocks erase.
    #[test]
    fn settling_counts_only_rows_the_watch_can_move() {
        let (_dir, store) = test_store();
        let ids = seed_signed_overlapping(&store, 1_700_000_000, 3);
        store.conn().execute("UPDATE planned_txs SET state='confirmed', confirmations=1", []).unwrap();
        store.conn().execute("UPDATE planned_txs SET txid=?2, confirmed_height=100, confirmed_block_hash='bb' WHERE id=?1",
            rusqlite::params![ids[0], "aa".repeat(32)]).unwrap();
        store.conn().execute("UPDATE planned_txs SET txid=?2, confirmed_height=100, confirmed_block_hash='bb', confirmations=6 WHERE id=?1",
            rusqlite::params![ids[1], "cc".repeat(32)]).unwrap();
        assert_eq!(super::settling_count(&store, 1), 1, "one anchored row under six; the deep one and the unanchored one do not count");
    }

    /// D116: a flood of collector rows (a script error repeating on the status poll) never
    /// pushes a tx's send history out — the collectors are pruned in a window of their own
    /// (review 2026-10-30, PR #3).
    #[test]
    fn collector_rows_never_push_real_events_out() {
        let (_dir, store) = test_store();
        store.conn().execute("INSERT INTO events (kind, detail) VALUES ('tx.broadcast', 'id=1 via=a.onion:1')", []).unwrap();
        for i in 0..(super::EVENTS_KEEP + super::COLLECTED_KEEP) {
            let kind = ["ui.error", "log.warn", "api.failed", "app.digest", "chain.probe"][(i % 5) as usize];
            store.conn().execute("INSERT INTO events (kind, detail) VALUES (?1, ?2)", rusqlite::params![kind, format!("n{i}")]).unwrap();
        }
        super::prune_audit_trail(&store);
        assert_eq!(event_count(&store, "tx.broadcast"), 1, "the oldest real event survives the flood");
        let total: i64 = store.conn().query_row("SELECT count(*) FROM events", [], |r| r.get(0)).unwrap();
        assert_eq!(total, super::COLLECTED_KEEP + 1, "collectors pruned to their own cap");
    }

    // ------------------------------------------------------------------------------------
    // Post-remediation H1 / M1 / M2 / M4 / M7 / M8 regression tests
    // ------------------------------------------------------------------------------------

    /// M7: server-controlled text reaching the process log has hex runs (a raw tx a server
    /// echoes back) collapsed and is bounded; short hex (a txid) survives; the events table
    /// is not touched by this helper.
    #[test]
    fn redaction_strips_hex_runs_and_bounds_length() {
        let raw = "ab".repeat(120);
        let out = super::redact_for_log(&format!("bad-txns-inputs-missingorspent {raw} tail"));
        assert!(!out.contains(&raw), "{out}");
        assert!(out.contains("<hex:240 chars>"), "{out}");
        assert!(out.starts_with("bad-txns-inputs-missingorspent"), "{out}");
        let txid = "f".repeat(39); // below the run threshold: kept (reads like an id)
        assert_eq!(super::redact_for_log(&txid), txid);
        let long = "x".repeat(500);
        let out = super::redact_for_log(&long);
        assert!(out.chars().count() <= 161 && out.ends_with('…'), "{}", out.len());
        assert_eq!(super::redact_for_log("plain text"), "plain text");
    }

    /// R7: destination addresses are not hex, so they used to pass through every redacted
    /// log site. Bech32 (any network, either case), bech32m and legacy base58 shapes are
    /// collapsed; ordinary words, short ids and error codes are kept.
    #[test]
    fn redaction_collapses_addresses_of_every_shape() {
        for addr in [
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",                       // p2wpkh mainnet
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",                       // upper case
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",   // p2tr
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",                       // testnet/signet
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",                     // regtest
            "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",                               // p2pkh
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",                               // p2sh
            "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",                               // testnet p2pkh
        ] {
            let out = super::redact_for_log(&format!("output to {addr} rejected: dust"));
            assert_eq!(out, "output to <address> rejected: dust", "{addr}");
        }
        // Two addresses in one line, both gone; punctuation around them kept.
        let out = super::redact_for_log("conflict: bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4, 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2.");
        assert_eq!(out, "conflict: <address>, <address>.");
        // Not addresses: kept verbatim.
        for keep in ["bad-txns-inputs-missingorspent", "tcp://node.example:50001", "plan 3 window 1700000000", "1 output", "bc1 short", "missing prevout 3"] {
            assert_eq!(super::redact_for_log(keep), keep);
        }
    }

    /// H1: an anchor counts only when its hash IS the verified chain's header at that
    /// height; a served header that differs is a forgery; a height outside the window (or
    /// no verified chain at all) is unverifiable; no anchor is absent.
    #[test]
    fn anchor_check_ties_bdk_anchors_to_the_verified_chain() {
        use super::{anchor_check, AnchorCheck};
        use bdk_wallet::bitcoin::hashes::Hash;
        let h = |b: u8| bdk_wallet::bitcoin::BlockHash::from_byte_array([b; 32]);
        let headers = chain::HeaderCheck {
            tip_height: 12,
            tip_hash: h(12),
            verified_headers: 3,
            note: None,
            start_height: 10,
            hashes: vec![h(10), h(11), h(12)],
            merkle_roots: vec![bdk_wallet::bitcoin::TxMerkleNode::all_zeros(); 3],
        };
        assert_eq!(anchor_check(None, Some(&headers)), AnchorCheck::Absent);
        assert_eq!(
            anchor_check(Some((11, h(11).to_string())), Some(&headers)),
            AnchorCheck::Verified { height: 11, block_hash: h(11).to_string() }
        );
        assert_eq!(
            anchor_check(Some((11, h(99).to_string())), Some(&headers)),
            AnchorCheck::Forged { height: 11, served: h(99).to_string(), verified: h(11).to_string() }
        );
        assert_eq!(anchor_check(Some((9, h(9).to_string())), Some(&headers)), AnchorCheck::Unverifiable { height: 9 });
        assert_eq!(anchor_check(Some((13, h(13).to_string())), Some(&headers)), AnchorCheck::Unverifiable { height: 13 });
        assert_eq!(anchor_check(Some((11, h(11).to_string())), None), AnchorCheck::Unverifiable { height: 11 });
    }

    /// M8: only a complete, header-verified scan that still shows our tx (back in the
    /// mempool) or one of its inputs as unspent again may demote a confirming tx; a blank
    /// or incomplete view never does.
    #[test]
    fn reorg_demotion_needs_a_verified_coherent_view() {
        use super::reorg_demotion_allowed as ok;
        assert!(ok(true, true, true, false), "tx visible again in the mempool");
        assert!(ok(true, true, false, true), "an input is unspent again");
        assert!(!ok(true, true, false, false), "blank view: no tx, no inputs");
        assert!(!ok(false, true, true, true), "a descriptor scan failed");
        assert!(!ok(true, false, true, true), "headers did not verify");
    }

    /// M1: an exposed `failed` row watched by the confirm pass is promoted when OUR txid
    /// sits in a (verified) block — confirming below depth, confirmed at depth — with the
    /// `tx.failed_but_mined` event; a foreign spender of its input is surfaced once and
    /// leaves the row `failed` (the release proof path handles it).
    #[test]
    fn exposed_failed_row_is_promoted_by_a_block_and_kept_on_a_foreign_spend() {
        let (_dir, store) = test_store();
        let engine = Engine::new(&store);
        let id = seed_one_in_state(&store, "failed");
        store.conn().execute("UPDATE planned_txs SET exposed_at = 1, broadcast_failures = 3 WHERE id = ?1", [id]).unwrap();
        assert_eq!(engine.exposed_unsettled(1).unwrap(), vec![(id, engine::TxState::Failed)]);
        let out = settle_watched_tx(
            &store, &engine, id, engine::TxState::Failed, OUR,
            ConfirmDecision::Conflicted("f00d".into()), 3, &|_| None,
        );
        assert_eq!(out, WatchOutcome::Pending);
        assert_eq!(engine.tx_state(id).unwrap(), engine::TxState::Failed, "a foreign spender does not move a failed row");
        assert_eq!(event_count(&store, "tx.failed_input_spent_elsewhere"), 1);
        settle_watched_tx(&store, &engine, id, engine::TxState::Failed, OUR,
            ConfirmDecision::Conflicted("f00d".into()), 3, &|_| None);
        assert_eq!(event_count(&store, "tx.failed_input_spent_elsewhere"), 1, "once per detail");

        assert_eq!(settle_watched_tx(&store, &engine, id, engine::TxState::Failed, OUR, in_block(100, 1), 3, &|_| None), WatchOutcome::Confirming);
        assert_eq!(engine.tx_state(id).unwrap(), engine::TxState::Confirming);
        assert_eq!(event_count(&store, "tx.failed_but_mined"), 1);
        assert_eq!(engine.exposed_unsettled(1).unwrap(), Vec::new(), "now watched by state, not by marker");
        assert_eq!(settle_watched_tx(&store, &engine, id, engine::TxState::Confirming, OUR, in_block(100, 3), 3, &|_| None), WatchOutcome::Confirmed);
        // Straight to confirmed at depth from failed, too.
        let id2 = {
            store.conn().execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, txid, not_before, not_after, exposed_at)
                 VALUES (1, 9, '{\"inputs\":[\"seed0:0\"],\"outputs\":[]}', 'failed', 'bbbb', 0, 0, 5)",
                [],
            ).unwrap();
            store.conn().last_insert_rowid()
        };
        assert_eq!(settle_watched_tx(&store, &engine, id2, engine::TxState::Failed, "bbbb", in_block(101, 1), 1, &|_| None), WatchOutcome::Confirmed);
        assert_eq!(event_count(&store, "tx.failed_but_mined"), 2);
    }

    /// Audit F06: the exposure watch is keyed by the MARKER, not by the `failed` state. A
    /// row a pre-fix retry moved to `queued` (and a rebuild to `awaiting_signature`), and a
    /// `signed` row between strikes, stay listed and are promoted by a block observation
    /// under the txid they were sent as; a foreign spender leaves them where they are and
    /// is surfaced once; a row in the same state WITHOUT the marker is neither listed nor
    /// promotable (nobody has its bytes — Fix D).
    #[test]
    fn exposed_rows_are_watched_and_promoted_whatever_their_workflow_state() {
        let (_dir, store) = test_store();
        let engine = Engine::new(&store);
        let seed = |seq: i64, state: &str, txid: &str, exposed: Option<i64>| -> i64 {
            store.conn().execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, txid, not_before, not_after, exposed_at)
                 VALUES (1, ?1, '{\"inputs\":[\"seed0:0\"],\"outputs\":[]}', ?2, ?3, 0, 0, ?4)",
                rusqlite::params![seq, state, txid, exposed],
            ).unwrap();
            store.conn().last_insert_rowid()
        };
        // The plan row + wallet the seeding helper creates; its own signed row is unexposed.
        let signed_unexposed = seed_one_in_state(&store, "signed");
        let queued = seed(2, "queued", "q111", Some(10));
        let awaiting = seed(3, "awaiting_signature", "a222", Some(11));
        let signed = seed(4, "signed", "s333", Some(12));
        let queued_unexposed = seed(5, "queued", "u444", None);
        let no_txid = seed(6, "failed", "", Some(13));
        store.conn().execute("UPDATE planned_txs SET txid = NULL WHERE id = ?1", [no_txid]).unwrap();
        assert_eq!(
            engine.exposed_unsettled(1).unwrap(),
            vec![
                (queued, engine::TxState::Queued),
                (awaiting, engine::TxState::AwaitingSignature),
                (signed, engine::TxState::Signed),
            ],
            "every exposed pre-broadcast row with a txid, by seq; never an unexposed or txid-less one"
        );

        // A foreign spender: surfaced once, state untouched (release proof path later).
        assert_eq!(settle_watched_tx(&store, &engine, queued, engine::TxState::Queued, "q111",
            ConfirmDecision::Conflicted("f00d".into()), 3, &|_| None), WatchOutcome::Pending);
        assert_eq!(engine.tx_state(queued).unwrap(), engine::TxState::Queued);
        assert_eq!(event_count(&store, "tx.failed_input_spent_elsewhere"), 1);
        assert!(event_detail(&store, "tx.failed_input_spent_elsewhere").contains("state=queued"));

        // Promotion from each state, under the stored txid; the marker survives.
        assert_eq!(settle_watched_tx(&store, &engine, queued, engine::TxState::Queued, "q111", in_block(100, 1), 3, &|_| None), WatchOutcome::Confirming);
        assert_eq!(engine.tx_state(queued).unwrap(), engine::TxState::Confirming);
        assert_eq!(settle_watched_tx(&store, &engine, awaiting, engine::TxState::AwaitingSignature, "a222", in_block(100, 3), 3, &|_| None), WatchOutcome::Confirmed);
        assert_eq!(engine.tx_state(awaiting).unwrap(), engine::TxState::Confirmed);
        assert_eq!(settle_watched_tx(&store, &engine, signed, engine::TxState::Signed, "s333", in_block(100, 3), 3, &|_| None), WatchOutcome::Confirmed);
        assert_eq!(engine.tx_state(signed).unwrap(), engine::TxState::Confirmed);
        assert_eq!(event_count(&store, "tx.failed_but_mined"), 3);
        assert!(event_detail(&store, "tx.failed_but_mined").contains("retried (state: queued)"));
        assert_eq!(engine.exposure(queued).unwrap(), Some(10));
        assert_eq!(engine.exposure(awaiting).unwrap(), Some(11));
        assert_eq!(engine.exposed_unsettled(1).unwrap(), Vec::new());

        // No marker → no promotion, whatever the "observation" claims.
        for (id, prior) in [(queued_unexposed, engine::TxState::Queued), (signed_unexposed, engine::TxState::Signed)] {
            assert_eq!(settle_watched_tx(&store, &engine, id, prior, OUR, in_block(100, 3), 3, &|_| None), WatchOutcome::Pending);
            assert_eq!(engine.tx_state(id).unwrap(), prior, "an unexposed {prior:?} row is never confirmed by inference");
        }
        assert_eq!(event_count(&store, "tx.failed_but_mined"), 3);
    }

    /// The first stored detail of an event kind.
    fn event_detail(store: &store::Store, kind: &str) -> String {
        store.conn().query_row(
            "SELECT detail FROM events WHERE kind = ?1 ORDER BY id LIMIT 1", [kind], |r| r.get(0)).unwrap()
    }

    /// M2 + M1 through the isolated pass on the pretend network: a stale lease for a tx
    /// the server never saw is RE-SENT under the same lease in the same pass (lease
    /// consumed by the record, `exposed_at` stamped before the send, `tx.broadcast` names
    /// the interrupted pass); a stale lease the server does know is recorded without a
    /// re-send. Due jobs are deferred
    /// on a pass that resolves a stale lease (one send per pass).
    #[test]
    fn stale_lease_is_resent_under_the_same_lease_and_never_released_unsent() {
        let (_dir, state, net) = pretend_rig(crate::state::Network::Signet);
        let now = 1_700_000_000u64;
        // Both windows opened within the grace: A's send under its lease is on time and moves nothing (D133).
        let ids = {
            let s = state.store_guard().unwrap();
            seed_signed_windows(&s, &[(now as i64 - 60, now as i64 + 3600), (now as i64 - 50, now as i64 + 3600)])
        };
        let (a, b) = (ids[0], ids[1]);
        let row = |id: i64| -> (String, Option<i64>, i64, i64) {
            let s = state.store_guard().unwrap();
            s.conn().query_row(
                "SELECT state, exposed_at, broadcast_failures,
                        (SELECT count(*) FROM broadcast_leases WHERE planned_tx_id = ?1)
                 FROM planned_txs WHERE id = ?1",
                [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap()
        };
        // Lease A as an interrupted pass would leave it: aged, txid persisted, never sent.
        let txid_a = {
            let s = state.store_guard().unwrap();
            let e = Engine::new(&s);
            let ident = e.tx_identity(a).unwrap();
            let tx = super::signed_tx_of(&s, a).unwrap();
            let txid = tx.compute_txid().to_string();
            assert!(e.acquire_broadcast_lease(a, &ident, &s.vault_uuid().unwrap(), &txid).unwrap());
            s.conn().execute("UPDATE broadcast_leases SET created_at = strftime('%s','now') - 700 WHERE planned_tx_id=?1", [a]).unwrap();
            txid
        };
        assert_eq!(row(a).1, None, "a lease alone never marks exposure");
        let out = super::manual_tick_pass(&state, 1, now).unwrap();
        assert_eq!(out.broadcasted, vec![txid_a.clone()], "{}", out.circuit_note);
        assert_eq!(out.deferred, 1, "the due job B waits: one send per pass");
        assert_eq!(net.sent(), vec![txid_a.clone()], "sent NOW, under the recovered lease");
        let (st, exposed, strikes, leases) = row(a);
        assert_eq!((st.as_str(), strikes, leases), ("broadcasting", 0, 0));
        assert_eq!(exposed, Some(now as i64), "stamped with the send time");
        assert_eq!(row(b).0, "signed");
        {
            let s = state.store_guard().unwrap();
            let detail: String = s.conn().query_row(
                "SELECT detail FROM events WHERE kind='tx.broadcast' ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
            assert!(detail.contains("interrupted pass") && detail.contains("never released un-sent"), "{detail}");
            assert_eq!(event_count(&s, "tx.broadcast_recovered"), 0);
            assert_eq!(state.last_broadcast_at(), Some(now));
            assert_eq!(s.get_setting(crate::state::setting_keys::LAST_BROADCAST_AT).unwrap().as_deref(), Some(now.to_string().as_str()));
        }

        // B goes out normally on the next pass (nothing stale any more).
        let out = super::manual_tick_pass(&state, 1, now + 1).unwrap();
        assert_eq!(out.broadcasted.len(), 1);
        assert_eq!(net.sent().len(), 2);
        assert_eq!(row(b).1, Some(now as i64 + 1));

        // Crash AFTER the send: the server knows B → recovered, not re-sent.
        {
            let s = state.store_guard().unwrap();
            let e = Engine::new(&s);
            let ident = e.tx_identity(b).unwrap();
            let txid = super::signed_tx_of(&s, b).unwrap().compute_txid().to_string();
            s.conn().execute("UPDATE planned_txs SET state='signed' WHERE id=?1", [b]).unwrap();
            assert!(e.acquire_broadcast_lease(b, &ident, &s.vault_uuid().unwrap(), &txid).unwrap());
            s.conn().execute("UPDATE broadcast_leases SET created_at = strftime('%s','now') - 700 WHERE planned_tx_id=?1", [b]).unwrap();
        }
        let out = super::manual_tick_pass(&state, 1, now + 2).unwrap();
        assert_eq!(out.broadcasted.len(), 1);
        assert_eq!(net.sent().len(), 2, "known to the server: NOT re-sent");
        assert_eq!(row(b).0, "broadcasting");
        {
            let s = state.store_guard().unwrap();
            assert_eq!(event_count(&s, "tx.broadcast_recovered"), 1);
        }
    }

    /// M4: with a heartbeat interval armed, a second send within the interval is refused
    /// (`paced`, nothing leased, no rotation) — whoever asks — and the persisted per-vault
    /// clock is honored across a fresh in-memory state; once the interval has elapsed the
    /// next send goes out. A pass that is between its check and its record excludes any
    /// other pass.
    #[test]
    fn broadcasts_are_paced_across_callers_by_the_heartbeat_interval() {
        use std::sync::{Arc, Mutex};
        let known = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let port = spawn_fake_electrum(known, sent.clone());
        let conns = Arc::new(Mutex::new(0usize));
        let socks = spawn_fake_socks5(conns.clone());
        let (control, seen) = spawn_fake_control("250 OK\r\n");
        let state = tor_state(crate::state::Network::Signet, port, &socks, &control);
        state.set_scheduler_interval(std::time::Duration::from_secs(600));
        assert_eq!(state.broadcast_pace_secs(), 300, "the floor is the SHORTEST beat gap (R5)");
        let now = 1_700_000_000u64;
        {
            let s = state.store_guard().unwrap();
            seed_signed_windows(&s, &[
                (now as i64 - 300, now as i64 + 3600),
                (now as i64 - 200, now as i64 + 3600),
                (now as i64 - 100, now as i64 + 3600),
            ]);
        }
        let out = super::manual_tick_pass(&state, 1, now).unwrap();
        assert_eq!(out.broadcasted.len(), 1, "{}", out.circuit_note);
        assert_eq!(out.deferred, 2);
        // Within the shortest gap: refused before any rotation or lease.
        let newnyms = || seen.lock().unwrap().iter().filter(|l| l.as_str() == "SIGNAL NEWNYM").count();
        assert_eq!(newnyms(), 1);
        let out = super::manual_tick_pass(&state, 1, now + 30).unwrap();
        assert!(out.broadcasted.is_empty());
        assert_eq!(out.paced, Some(270), "{}", out.circuit_note);
        assert_eq!(out.deferred, 2, "the due txs stay due");
        assert!(out.circuit_note.contains("one broadcast per 300 s"), "{}", out.circuit_note);
        assert!(!out.rotated && !out.held);
        assert_eq!(newnyms(), 1, "no rotation for a refused pass");
        assert_eq!(sent.lock().unwrap().len(), 1);
        {
            let s = state.store_guard().unwrap();
            let leases: i64 = s.conn().query_row("SELECT count(*) FROM broadcast_leases", [], |r| r.get(0)).unwrap();
            assert_eq!(leases, 0, "no lease taken by a refused pass");
        }
        // The in-memory clock forgotten (a restart): the vault's persisted clock still paces.
        state.set_last_broadcast_at(None);
        let out = super::manual_tick_pass(&state, 1, now + 30).unwrap();
        assert_eq!(out.paced, Some(270), "persisted per vault: {}", out.circuit_note);
        // The floor elapsed → the next one goes out.
        let out = super::manual_tick_pass(&state, 1, now + 300).unwrap();
        assert_eq!(out.broadcasted.len(), 1, "{}", out.circuit_note);
        assert_eq!(out.paced, None);
        assert_eq!(sent.lock().unwrap().len(), 2);
        // A pass in flight excludes every other pass (0 s = "running now").
        assert!(state.try_begin_broadcast_pass());
        let out = super::manual_tick_pass(&state, 1, now + 600).unwrap();
        assert_eq!(out.paced, Some(0), "{}", out.circuit_note);
        assert!(out.circuit_note.contains("already running"), "{}", out.circuit_note);
        state.end_broadcast_pass();
        let out = super::manual_tick_pass(&state, 1, now + 600).unwrap();
        assert_eq!(out.broadcasted.len(), 1, "{}", out.circuit_note);
        assert_eq!(sent.lock().unwrap().len(), 3);
        // With the scheduler off there is no interval floor: only the in-flight gate.
        let off = tor_state(crate::state::Network::Signet, port, &socks, &control);
        assert_eq!(off.broadcast_pace_secs(), 0);
    }

    // ------------------------------------------------------------------------------------
    // Audit F6 / §5 gap 2 / §7 notes 55-56 regression tests
    // ------------------------------------------------------------------------------------

    /// R5 (privacy C-2): the beat-to-beat gap is a fresh draw per beat inside
    /// `[0.5·B, 1.5·B]` — never the constant `B` a fixed ticker gave, and never outside the
    /// band the pacing floor and the liveness margin are derived from. Cumulative beat
    /// instants leave no phase mod B: after 200 beats the phases fill every one of twelve
    /// bins (a fixed ticker would fill exactly one), so a circular-uniformity test on send
    /// times has nothing to reject.
    #[test]
    fn beat_gaps_are_randomized_per_beat_and_bounded() {
        use rand::SeedableRng;
        let b = std::time::Duration::from_secs(60);
        assert_eq!(super::min_beat_gap(b), std::time::Duration::from_secs(30));
        assert_eq!(super::max_beat_gap(b), std::time::Duration::from_secs(90));
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let gaps: Vec<f64> = (0..2000).map(|_| super::beat_gap(b, &mut rng).as_secs_f64()).collect();
        assert!(gaps.iter().all(|g| (30.0..90.0).contains(g)), "every gap inside the band");
        assert!(gaps.iter().any(|g| *g < 45.0) && gaps.iter().any(|g| *g > 75.0), "the band is used");
        let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
        assert!((mean - 60.0).abs() < 2.0, "mean ≈ B: {mean}");
        assert!(gaps.windows(2).any(|w| (w[0] - w[1]).abs() > 1.0), "gaps differ beat to beat");
        // Phase mod B of the cumulative beat instants: spread, not a lattice.
        let mut t = 0.0;
        let mut bins = [0usize; 12];
        for g in gaps.iter().take(200) {
            t += g;
            bins[((t % 60.0) / 5.0) as usize % 12] += 1;
        }
        assert!(bins.iter().all(|n| *n > 0), "every phase bin is hit: {bins:?}");
        // Sub-second dev beats still jitter (no collapse to whole seconds).
        let tiny = std::time::Duration::from_millis(1000);
        let g: Vec<f64> = (0..50).map(|_| super::beat_gap(tiny, &mut rng).as_secs_f64()).collect();
        assert!(g.iter().all(|x| (0.5..1.5).contains(x)) && g.iter().any(|x| (x - 1.0).abs() > 0.1), "{g:?}");
        // Scalar consumers derive from the band, not from B alone.
        assert_eq!(super::downtime_threshold_secs(b), 180, "twice the longest gap");
        assert_eq!(super::downtime_threshold_secs(std::time::Duration::from_secs(5)), 120, "floored at 2 min");
        assert_eq!(super::human_duration(28_800), "8h 0m");
        assert_eq!(super::human_duration(45), "45s");
        assert_eq!(super::human_duration(90_000), "1d 1h");
    }

    /// Seed `windows` as SIGNED rows (with a decodable signed blob) on plan 1; returns ids.
    fn seed_signed_windows(store: &store::Store, windows: &[(i64, i64)]) -> Vec<i64> {
        store.conn().execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')", []).unwrap();
        store.conn().execute(
            "INSERT INTO plans (dial, privacy_score, notes, status, started_at) VALUES (5, 0.5, '', 'approved', strftime('%s','now'))", []).unwrap();
        let mut ids = Vec::new();
        for (i, (nb, na)) in windows.iter().enumerate() {
            let outpoint = format!("seed{i}:0");
            store.conn().execute(
                "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats, confirmations, spent_in_plan)
                 VALUES (?1, 1, 'addr', 'wpkh', 100000, 10, 1)", [&outpoint]).unwrap();
            let spec = format!(r#"{{"inputs":["{outpoint}"],"outputs":[{{"amount_sats":90000,"to_address":"bc1qx{i}"}}]}}"#);
            store.conn().execute(
                "INSERT INTO planned_txs (plan_id, seq, spec, state, not_before, not_after)
                 VALUES (1, ?1, ?2, 'signed', ?3, ?4)",
                rusqlite::params![i as i64, spec, nb, na]).unwrap();
            let id = store.conn().last_insert_rowid();
            let (_, hex) = tiny_tx(i as u8 + 1);
            store.conn().execute(
                "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (?1, 'signed', ?2)",
                rusqlite::params![id, hex]).unwrap();
            ids.push(id);
        }
        ids
    }

    fn windows_of(store: &store::Store, ids: &[i64]) -> Vec<(i64, i64)> {
        ids.iter().map(|id| store.conn().query_row(
            "SELECT not_before, not_after FROM planned_txs WHERE id=?1", [id],
            |r| Ok((r.get(0)?, r.get(1)?))).unwrap()).collect()
    }

    /// §5 gap 2: after a simulated 8 h sleep, a schedule with one lapsed window, one opened
    /// window and two future windows is moved forward AS A WHOLE — every gap and the plan
    /// order preserved, the earliest window opening now — instead of the two overdue txs
    /// draining one per beat. Idempotent: a healthy schedule is left alone.
    #[test]
    fn catch_up_reanchors_a_fallen_behind_schedule_preserving_gaps() {
        let (_dir, store) = test_store();
        let now = 1_700_000_000i64;
        let before = [
            (now - 7_200, now - 3_600), // lapsed during the sleep
            (now - 3_000, now + 600),   // opened during the sleep, still open
            (now + 1_800, now + 5_400), // future
            (now + 9_000, now + 12_000),
        ];
        let ids = seed_signed_windows(&store, &before);
        let cu = super::catch_up_schedule(&store, 1, now as u64, super::CatchUpMode::MANUAL, Some(28_800), None).expect("behind");
        assert_eq!(cu, super::CatchUp { shifted: 4, overdue: 2, expired: 1, delta_secs: 7_200, first_opens_at: now });
        let after = windows_of(&store, &ids);
        for (b, a) in before.iter().zip(&after) {
            assert_eq!((a.0 - b.0, a.1 - b.1), (7_200, 7_200), "every bound moved by the same delta");
        }
        assert_eq!(after[0].0, now, "earliest window opens now");
        assert!(after[1].0 > now && after[2].0 > after[1].0 && after[3].0 > after[2].0, "order preserved");
        // Exactly one window is open now → the beat will send exactly one.
        let open = after.iter().filter(|(nb, na)| *nb <= now && now <= *na).count();
        assert_eq!(open, 1);
        let n: i64 = store.conn().query_row(
            "SELECT count(*) FROM events WHERE kind='scheduler.catch_up' AND detail LIKE '%8h 0m%'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "the event names the downtime");
        // Healthy now: nothing to do, nothing logged.
        assert!(super::catch_up_schedule(&store, 1, now as u64, super::CatchUpMode::MANUAL, None, None).is_none());
        assert_eq!(event_count(&store, "scheduler.catch_up"), 1);
        // A later heartbeat with wake jitter: the anchor lands within the jitter cap.
        store.conn().execute("UPDATE planned_txs SET not_before = not_before - 20000, not_after = not_after - 20000", []).unwrap();
        let mode = super::CatchUpMode::beat(std::time::Duration::from_secs(60));
        assert_eq!(mode.wake_jitter, Some((300.0, 1800)));
        let cu = super::catch_up_schedule(&store, 1, now as u64, mode, None, None).unwrap();
        assert!(cu.first_opens_at >= now && cu.first_opens_at <= now + 1800, "{cu:?}");
        // Dev intervals scale the jitter down (a 2 s beat re-anchors within seconds); the
        // grace is the longest randomized gap (1.5 intervals), not the interval itself.
        assert_eq!(super::CatchUpMode::beat(std::time::Duration::from_secs(2)), super::CatchUpMode { grace_secs: 3, wake_jitter: Some((10.0, 60)) });
        assert_eq!(super::CatchUpMode::beat(std::time::Duration::from_secs(60)).grace_secs, 90);
    }

    /// D123: a box that was off for six hours comes back with the plan resumed by itself. The
    /// new process's first beat has no downtime measurement (its loop just started), and the
    /// re-anchor must not need one: five windows that opened while it was off move forward
    /// together, and at most one window is open right after — no burst of missed sends.
    #[test]
    fn a_fresh_process_reanchors_an_overdue_schedule_without_a_downtime_measurement() {
        let (_dir, store) = test_store();
        let now = 1_700_000_000i64;
        let before: Vec<(i64, i64)> = (0..6).map(|i| (now - 21_600 + i * 3_600, now - 21_600 + i * 3_600 + 7_200)).collect();
        let ids = seed_signed_windows(&store, &before);
        let mode = super::CatchUpMode::beat(std::time::Duration::from_secs(60));
        let cu = super::catch_up_schedule(&store, 1, now as u64, mode, None, None).expect("behind after the outage");
        assert_eq!(cu.shifted, 6);
        assert!(cu.overdue >= 5, "{cu:?}");
        let after = windows_of(&store, &ids);
        for (b, a) in before.iter().zip(&after) {
            assert_eq!(a.0 - b.0, cu.delta_secs, "spacing kept");
        }
        let open = after.iter().filter(|(nb, na)| *nb <= now && now <= *na).count();
        assert!(open <= 1, "at most one window open right after the restart: {open}");
        let why: String = store.conn().query_row(
            "SELECT detail FROM events WHERE kind='scheduler.catch_up'", [], |r| r.get(0)).unwrap();
        assert!(why.contains("restart"), "{why}");
    }

    /// R9 finding: when the heartbeat ran but its chain backend was unreachable (an electrs
    /// restart), the re-anchor names THAT — not "the heartbeat was not there". The loop's
    /// own downtime measurement still wins when both are known.
    #[test]
    fn catch_up_names_a_backend_outage_instead_of_blaming_the_heartbeat() {
        let (_dir, store) = test_store();
        let now = 1_700_000_000i64;
        seed_signed_windows(&store, &[(now - 1_200, now - 600), (now + 600, now + 1_200)]);
        let cu = super::catch_up_schedule(
            &store, 1, now as u64, super::CatchUpMode::MANUAL, None, Some((now as u64 - 900, 7))).expect("behind");
        assert_eq!((cu.shifted, cu.expired), (2, 1));
        let detail: String = store.conn().query_row(
            "SELECT detail FROM events WHERE kind='scheduler.catch_up' ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
        assert!(detail.contains("chain backend was unreachable") && detail.contains("7 beat(s)") && detail.contains("15m 0s"), "{detail}");
        assert!(!detail.contains("heartbeat was not there"), "{detail}");
        // Downtime known → the sleep/stall story wins even with a backend streak.
        store.conn().execute("UPDATE planned_txs SET not_before = not_before - 5000, not_after = not_after - 5000", []).unwrap();
        super::catch_up_schedule(&store, 1, now as u64, super::CatchUpMode::MANUAL, Some(3_600), Some((now as u64 - 900, 7))).expect("behind");
        let detail: String = store.conn().query_row(
            "SELECT detail FROM events WHERE kind='scheduler.catch_up' ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
        assert!(detail.contains("the app was not running for 1h 0m"), "{detail}");
    }

    /// A minimal SOCKS5 CONNECT proxy (RFC 1928, no auth) that forwards to whatever target
    /// the client names. Counts accepted connections so a test can prove the chain service
    /// really went through it.
    fn spawn_fake_socks5(conns: std::sync::Arc<std::sync::Mutex<usize>>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut c) = conn else { break };
                let conns = conns.clone();
                std::thread::spawn(move || {
                    let mut g = [0u8; 2];
                    if c.read_exact(&mut g).is_err() { return; }
                    let mut methods = vec![0u8; g[1] as usize];
                    if c.read_exact(&mut methods).is_err() { return; }
                    if c.write_all(&[0x05, 0x00]).is_err() { return; }
                    let mut head = [0u8; 4];
                    if c.read_exact(&mut head).is_err() { return; }
                    let host = match head[3] {
                        0x01 => { let mut b = [0u8; 4]; c.read_exact(&mut b).unwrap(); std::net::Ipv4Addr::from(b).to_string() }
                        0x03 => { let mut l = [0u8; 1]; c.read_exact(&mut l).unwrap(); let mut b = vec![0u8; l[0] as usize]; c.read_exact(&mut b).unwrap(); String::from_utf8_lossy(&b).to_string() }
                        0x04 => { let mut b = [0u8; 16]; c.read_exact(&mut b).unwrap(); std::net::Ipv6Addr::from(b).to_string() }
                        _ => return,
                    };
                    let mut pb = [0u8; 2];
                    c.read_exact(&mut pb).unwrap();
                    let port = u16::from_be_bytes(pb);
                    let Ok(upstream) = std::net::TcpStream::connect((host.as_str(), port)) else {
                        let _ = c.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                        return;
                    };
                    if c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).is_err() { return; }
                    *conns.lock().unwrap() += 1;
                    let mut a = c.try_clone().unwrap();
                    let mut b = upstream.try_clone().unwrap();
                    std::thread::spawn(move || { let _ = std::io::copy(&mut a, &mut b); });
                    let mut c2 = c;
                    let mut up2 = upstream;
                    let _ = std::io::copy(&mut up2, &mut c2);
                });
            }
        });
        addr
    }

    /// A scripted Tor control port: `auth_reply` to AUTHENTICATE, `250 OK` to NEWNYM,
    /// records every command line.
    fn spawn_fake_control(auth_reply: &'static str) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(conn) = conn else { break };
                let seen = seen2.clone();
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(conn.try_clone().unwrap());
                    let mut conn = conn;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) { Ok(0) | Err(_) => break, Ok(_) => {} }
                        let l = line.trim_end().to_string();
                        let reply = if l.starts_with("AUTHENTICATE") { auth_reply }
                            else if l.starts_with("SIGNAL NEWNYM") { "250 OK\r\n" }
                            else { "510 Unrecognized command\r\n" };
                        seen.lock().unwrap().push(l);
                        if conn.write_all(reply.as_bytes()).is_err() { break; }
                    }
                });
            }
        });
        (addr, seen)
    }

    /// A state on `network` whose chain backend is Tor-over-`socks` with rotation via
    /// `control` — every fake in-process, nothing external.
    fn tor_state(network: crate::state::Network, electrum_port: u16, socks: &str, control: &str) -> std::sync::Arc<crate::state::AppState> {
        let dir = tempfile::tempdir().unwrap();
        let store = store::Store::open(&dir.path().join("t.db"), "pw").unwrap();
        std::mem::forget(dir); // keep the temp dir alive for the process (test-only)
        std::sync::Arc::new(crate::state::AppState::new(
            store, network, "tok".into(),
            crate::state::ChainSettings {
                electrum_url: Some(format!("tcp://127.0.0.1:{electrum_port}")),
                tor_enabled: Some(true),
                clearnet_ack: false,
                tor_control_addr: Some(control.to_string()),
                tor_auth_kind: Some("none".into()),
                tor_socks5: Some(socks.to_string()),
                broadcast_pool: Vec::new(),
                node_private_broadcast: false,
                electrum_local: false,
            },
        ))
    }

    /// F6: the manual tick sends AT MOST ONE of three due txs, over the SOCKS proxy, after a
    /// `SIGNAL NEWNYM` on the control port; the rest are reported as deferred. A second tick
    /// inside NEWNYM's rate-limit window reuses the circuit (reported, not an error) and
    /// still sends only one.
    #[test]
    fn manual_tick_sends_one_rotated_and_defers_the_rest() {
        use std::sync::{Arc, Mutex};
        let known = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let port = spawn_fake_electrum(known, sent.clone());
        let conns = Arc::new(Mutex::new(0usize));
        let socks = spawn_fake_socks5(conns.clone());
        let (control, seen) = spawn_fake_control("250 OK\r\n");
        let state = tor_state(crate::state::Network::Signet, port, &socks, &control);
        let now = 1_700_000_000u64;
        let ids = {
            let s = state.store_guard().unwrap();
            // Opened within the grace: on time, so a send moves nothing (D133).
            seed_signed_windows(&s, &[
                (now as i64 - 60, now as i64 + 3600),
                (now as i64 - 50, now as i64 + 3600),
                (now as i64 - 40, now as i64 + 3600),
            ])
        };
        let out = super::manual_tick_pass(&state, 1, now).unwrap();
        assert_eq!(out.broadcasted.len(), 1, "{}", out.circuit_note);
        assert_eq!(out.deferred, 2);
        assert!(out.rotated && !out.held, "{}", out.circuit_note);
        assert_eq!(sent.lock().unwrap().len(), 1, "exactly one tx reached the server");
        assert!(*conns.lock().unwrap() >= 1, "the send went through the SOCKS proxy");
        assert_eq!(*seen.lock().unwrap(), vec!["AUTHENTICATE", "SIGNAL NEWNYM"], "rotated BEFORE the send");
        let rot = state.last_rotation().unwrap();
        assert!(rot.configured && rot.rotated && !rot.failed && !rot.held);
        let state_of = |id: i64| -> String {
            let s = state.store_guard().unwrap();
            s.conn().query_row("SELECT state FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap()
        };
        assert_eq!(state_of(ids[0]), "broadcasting", "earliest window first");
        assert_eq!(state_of(ids[1]), "signed");
        assert_eq!(state_of(ids[2]), "signed");

        // Second tick right away: NEWNYM is rate-limited (reused circuit, not a failure),
        // and STILL only one tx goes out.
        let out = super::manual_tick_pass(&state, 1, now).unwrap();
        assert_eq!(out.broadcasted.len(), 1);
        assert_eq!(out.deferred, 1);
        assert!(!out.rotated && !out.held);
        assert!(out.circuit_note.contains("rate-limited"), "{}", out.circuit_note);
        assert_eq!(sent.lock().unwrap().len(), 2);
        let newnyms = seen.lock().unwrap().iter().filter(|l| l.as_str() == "SIGNAL NEWNYM").count();
        assert_eq!(newnyms, 1, "no second NEWNYM inside the rate-limit window");
    }

    /// §7 note 56: a control-port failure is never a silent downgrade. On MAINNET the
    /// broadcast is HELD (nothing sent, no lease, tx still due, `chain.rotation_failed`
    /// logged once per transition); on a test network it proceeds un-rotated with the same
    /// event; fixing the control port logs `chain.rotation_restored`.
    #[test]
    fn rotation_failure_holds_mainnet_sends_and_proceeds_elsewhere() {
        use std::sync::{Arc, Mutex};
        let now = 1_700_000_000u64;
        let known = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let port = spawn_fake_electrum(known, sent.clone());
        let socks = spawn_fake_socks5(Arc::new(Mutex::new(0)));
        let (bad_control, _) = spawn_fake_control("515 Authentication failed\r\n");

        // Mainnet: held.
        let main = tor_state(crate::state::Network::Bitcoin, port, &socks, &bad_control);
        let ids = { let s = main.store_guard().unwrap(); seed_signed_windows(&s, &[(now as i64 - 60, now as i64 + 3600)]) };
        for _ in 0..2 {
            let out = super::manual_tick_pass(&main, 1, now).unwrap();
            assert!(out.held, "{}", out.circuit_note);
            assert!(out.broadcasted.is_empty() && out.deferred == 1);
            assert!(out.circuit_note.contains("HELD"), "{}", out.circuit_note);
        }
        assert!(sent.lock().unwrap().is_empty(), "nothing was sent un-rotated");
        {
            let s = main.store_guard().unwrap();
            let leases: i64 = s.conn().query_row("SELECT count(*) FROM broadcast_leases", [], |r| r.get(0)).unwrap();
            assert_eq!(leases, 0, "held BEFORE any lease");
            let st: String = s.conn().query_row("SELECT state FROM planned_txs WHERE id=?1", [ids[0]], |r| r.get(0)).unwrap();
            assert_eq!(st, "signed");
            assert_eq!(event_count(&s, "chain.rotation_failed"), 1, "logged on the transition, not per attempt");
        }
        let rot = main.last_rotation().unwrap();
        assert!(rot.configured && rot.failed && rot.held && !rot.rotated);

        // Signet: proceeds un-rotated, loudly.
        let (bad_control2, _) = spawn_fake_control("515 Authentication failed\r\n");
        let test = tor_state(crate::state::Network::Signet, port, &socks, &bad_control2);
        { let s = test.store_guard().unwrap(); seed_signed_windows(&s, &[(now as i64 - 60, now as i64 + 3600)]); }
        let out = super::manual_tick_pass(&test, 1, now).unwrap();
        assert!(!out.held && !out.rotated && out.broadcasted.len() == 1, "{}", out.circuit_note);
        assert!(out.circuit_note.contains("WITHOUT rotation"), "{}", out.circuit_note);
        assert_eq!(sent.lock().unwrap().len(), 1);
        let rot = test.last_rotation().unwrap();
        assert!(rot.failed && !rot.held);
        {
            let s = test.store_guard().unwrap();
            assert_eq!(event_count(&s, "chain.rotation_failed"), 1);
        }
        // The control port is fixed → next rotation succeeds and the recovery is logged.
        let (good_control, _) = spawn_fake_control("250 OK\r\n");
        let mut cs = test.chain_settings();
        cs.tor_control_addr = Some(good_control);
        test.set_chain_settings(cs);
        { let s = test.store_guard().unwrap();
          s.conn().execute("UPDATE planned_txs SET state='signed'", []).unwrap();
          s.conn().execute("DELETE FROM broadcast_leases", []).unwrap(); }
        let out = super::manual_tick_pass(&test, 1, now).unwrap();
        assert!(out.rotated, "{}", out.circuit_note);
        let s = test.store_guard().unwrap();
        assert_eq!(event_count(&s, "chain.rotation_restored"), 1);
    }

    /// The `tx.broadcast` details of a vault, oldest first.
    fn broadcast_details(store: &store::Store) -> Vec<String> {
        let mut stmt = store.conn().prepare("SELECT detail FROM events WHERE kind='tx.broadcast' ORDER BY id").unwrap();
        let v: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().filter_map(|r| r.ok()).collect();
        v
    }

    /// A Tor-over-fake-SOCKS state on signet with `pool` as its broadcast pool and no
    /// control port (the StartOS shape).
    fn pool_state(electrum_port: u16, socks: &str, pool: Vec<String>) -> std::sync::Arc<crate::state::AppState> {
        let state = tor_state(crate::state::Network::Signet, electrum_port, socks, "unused");
        let mut cs = state.chain_settings();
        cs.tor_control_addr = None;
        cs.broadcast_pool = pool;
        state.set_chain_settings(cs);
        state
    }

    /// D92: each send's own event says where it went and how — the pool server, the
    /// circuit request (a fresh tag per connection), the server before it, the pace and
    /// the window — and the report built from those events alone confirms the rotation:
    /// with a pool of two, three sends alternate, never the same server twice in a row.
    #[test]
    fn every_send_event_carries_its_route_and_the_report_confirms_the_rotation() {
        use std::sync::{Arc, Mutex};
        let known = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let port_a = spawn_fake_electrum(known.clone(), sent.clone());
        let port_b = spawn_fake_electrum(known, sent.clone());
        let socks = spawn_fake_socks5(Arc::new(Mutex::new(0)));
        let servers = [format!("127.0.0.1:{port_a}"), format!("127.0.0.1:{port_b}")];
        let state = pool_state(port_a, &socks, servers.iter().map(|s| format!("tcp://{s}")).collect());
        let now = 1_700_000_000u64;
        // Opened within the grace: on time, so a send moves nothing (D133).
        let windows = [
            (now as i64 - 60, now as i64 + 3600),
            (now as i64 - 50, now as i64 + 3600),
            (now as i64 - 40, now as i64 + 3600),
        ];
        { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &windows); }
        for i in 0..3u64 {
            let out = super::manual_tick_pass(&state, 1, now + 10 * i).unwrap();
            assert_eq!(out.broadcasted.len(), 1, "{}", out.circuit_note);
        }
        assert_eq!(sent.lock().unwrap().len(), 3);

        let s = state.store_guard().unwrap();
        let details = broadcast_details(&s);
        assert_eq!(details.len(), 3, "{details:?}");
        let fields: Vec<_> = details.iter().map(|d| crate::routes::event_fields(d)).collect();
        for (i, f) in fields.iter().enumerate() {
            assert!(servers.iter().any(|s| s == f["via"]), "{}", details[i]);
            assert_eq!((f["via_kind"], f["pool"], f["tor"], f["own_circuit"], f["newnym"]), ("pool", "2", "yes", "yes", "off"), "{}", details[i]);
            assert!(f["circuit_tag"].len() == 8 && f["circuit_tag"].chars().all(|c| c.is_ascii_hexdigit()), "{}", details[i]);
            assert_eq!(f["sent_at"], (now + 10 * i as u64).to_string());
            assert_eq!(f["window"], format!("{}..{}", windows[i].0, windows[i].1));
            assert_eq!((f["trigger"], f["failures_before"], f["skipped"]), ("manual", "0", "0"), "{}", details[i]);
            assert!(f["connect_ms"].parse::<u64>().is_ok());
        }
        // The rotation, as each event tells it.
        assert_eq!((fields[0]["prev_via"], fields[0]["since_prev_send"]), ("none", "none"));
        for i in 1..3 {
            assert_eq!(fields[i]["prev_via"], fields[i - 1]["via"], "the event names the server before it");
            assert_ne!(fields[i]["via"], fields[i - 1]["via"], "never the same server twice in a row");
            assert_eq!(fields[i]["since_prev_send"], "10");
        }
        let tags: std::collections::HashSet<_> = fields.iter().map(|f| f["circuit_tag"]).collect();
        assert_eq!(tags.len(), 3, "a fresh circuit request per send");

        // The report reads the same story back from the events alone.
        let (sends, checks) = crate::routes::send_report(&s, true).unwrap();
        assert_eq!(sends.len(), 3);
        assert_eq!(sends[1]["same_server_as_previous_send"], false);
        assert_eq!(sends[2]["sent_inside_window"], true);
        assert_eq!(checks["all_good"], true, "{checks}");
        assert_eq!(checks["different_servers_used"], 2);
        assert_eq!(checks["different_circuit_tags"], 3);
        assert_eq!(checks["first_sends_inside_window"], 3);
        assert_eq!(checks["shortest_gap_between_sends_secs"], 10);
    }

    /// D92: a pool server that does not answer is no longer only a line in the process
    /// log — the send that went elsewhere says how many were skipped, and one event names
    /// them with the reason.
    #[test]
    fn pool_servers_that_do_not_answer_are_in_the_trail() {
        use std::sync::{Arc, Mutex};
        let known = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let live_port = spawn_fake_electrum(known, sent.clone());
        // A port nothing listens on: bound, read, released.
        let dead_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let socks = spawn_fake_socks5(Arc::new(Mutex::new(0)));
        let (live, dead) = (format!("tcp://127.0.0.1:{live_port}"), format!("tcp://127.0.0.1:{dead_port}"));
        let state = pool_state(live_port, &socks, vec![live.clone(), dead]);
        // The previous server goes last in the order, so the dead one is dialled first.
        state.record_broadcast_server(&live);
        let now = 1_700_000_000u64;
        { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &[(now as i64 - 60, now as i64 + 3600)]); }
        let out = super::manual_tick_pass(&state, 1, now).unwrap();
        assert_eq!(out.broadcasted.len(), 1, "{}", out.circuit_note);

        let s = state.store_guard().unwrap();
        let details = broadcast_details(&s);
        let f = crate::routes::event_fields(&details[0]);
        assert_eq!((f["via"], f["skipped"]), (format!("127.0.0.1:{live_port}").as_str(), "1"), "{}", details[0]);
        assert_eq!(f["prev_via"], format!("127.0.0.1:{live_port}"));
        assert_eq!(event_count(&s, "chain.broadcast_server_skipped"), 1);
        let skipped = event_detail(&s, "chain.broadcast_server_skipped");
        assert!(skipped.starts_with(&format!("count=1 used=127.0.0.1:{live_port} ")), "{skipped}");
        assert!(skipped.contains(&format!("127.0.0.1:{dead_port} (")), "names the server and the reason: {skipped}");
        // The same server as the one before it — because nothing else answered — is what
        // the report shows for the next comparison, not hidden.
        let (sends, _) = crate::routes::send_report(&s, true).unwrap();
        assert_eq!(sends[0]["servers_skipped_first"], 1);
    }

    /// §7 note 55: with no control port a broadcast still goes out, but the recorded
    /// rotation state says so in plain words (the UI shows it; nothing is hidden).
    #[test]
    fn rotation_off_is_recorded_not_hidden() {
        use std::sync::{Arc, Mutex};
        let known = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let port = spawn_fake_electrum(known, sent.clone());
        let socks = spawn_fake_socks5(Arc::new(Mutex::new(0)));
        let state = tor_state(crate::state::Network::Signet, port, &socks, "unused");
        let mut cs = state.chain_settings();
        cs.tor_control_addr = None;
        state.set_chain_settings(cs);
        assert!(!state.rotation_configured());
        let now = 1_700_000_000u64;
        { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &[(now as i64 - 60, now as i64 + 3600)]); }
        let out = super::manual_tick_pass(&state, 1, now).unwrap();
        assert_eq!(out.broadcasted.len(), 1);
        assert!(!out.rotated && !out.held);
        assert!(out.circuit_note.contains("own Tor"), "{}", out.circuit_note);
        let rot = state.last_rotation().unwrap();
        assert!(!rot.configured && !rot.failed && !rot.held);
    }

    /// D122: a node still starting up is told apart from a bad transaction — and only the
    /// start-up texts count, so a real refusal still strikes.
    #[test]
    fn node_not_ready_reads_warmup_and_refused_connections_only() {
        for e in [
            "Broadcast(\"Protocol(Object {\\\"code\\\": Number(-28), \\\"message\\\": String(\\\"Loading block index…\\\")})\")",
            "daemon error: Verifying blocks…",
            "Rewinding blocks...",
            "Bitcoin Core is in warmup",
            "failed to connect to bitcoind: Connection refused (os error 111)",
        ] {
            assert!(super::node_not_ready(e), "{e}");
        }
        for e in [
            "bad-txns-inputs-missingorspent",
            "min relay fee not met, 100 < 141",
            "txn-mempool-conflict",
            "non-mandatory-script-verify-flag (Signature must be zero for failed CHECK(MULTI)SIG operation)",
        ] {
            assert!(!super::node_not_ready(e), "{e}");
        }
    }

    /// D122: a tip far behind the clock is "catching up" on Bitcoin and signet (two hours),
    /// later on testnet (six), never on regtest; a tip ahead of the clock is current.
    #[test]
    fn stale_tip_rule_per_network() {
        use wallet::Network;
        let now = 1_800_000_000u64;
        let t = |age: u64| (now - age) as u32;
        assert_eq!(chain::tip_is_stale(Network::Bitcoin, t(30 * 60), now), None);
        assert_eq!(chain::tip_is_stale(Network::Bitcoin, t(2 * 3600), now), None, "exactly the limit is current");
        assert_eq!(chain::tip_is_stale(Network::Bitcoin, t(2 * 3600 + 1), now), Some(2 * 3600 + 1));
        assert_eq!(chain::tip_is_stale(Network::Signet, t(3 * 3600), now), Some(3 * 3600));
        assert_eq!(chain::tip_is_stale(Network::Testnet, t(3 * 3600), now), None);
        assert_eq!(chain::tip_is_stale(Network::Testnet, t(7 * 3600), now), Some(7 * 3600));
        assert_eq!(chain::tip_is_stale(Network::Regtest, 0, now), None, "regtest mines on demand");
        assert_eq!(chain::tip_is_stale(Network::Bitcoin, (now + 3600) as u32, now), None, "a tip ahead of the clock is current");
    }

    /// D122: what the plan still holds for the scheduler decides Lock (screen only, or a
    /// full close) and when a background vault closes itself.
    #[test]
    fn background_work_follows_the_plan() {
        use super::BackgroundWork;
        let (_d, store) = test_store();
        assert_eq!(super::background_work(&store, false), BackgroundWork::Idle, "no plan");
        let now = super::now_unix();
        let ids = seed_signed_overlapping(&store, now, 2);
        assert_eq!(super::background_work(&store, false), BackgroundWork::Sending, "signed rows wait for their windows");
        assert!(matches!(super::background_work(&store, true), BackgroundWork::NeedsYou(ref w) if w.contains("paused")));
        store.conn().execute("UPDATE plans SET started_at = NULL", []).unwrap();
        assert_eq!(super::background_work(&store, false), BackgroundWork::Idle, "never started");
        store.conn().execute("UPDATE plans SET started_at = strftime('%s','now')", []).unwrap();
        store.conn().execute("UPDATE planned_txs SET state='confirmed' WHERE id=?1", [ids[0]]).unwrap();
        store.conn().execute("UPDATE planned_txs SET state='awaiting_signature' WHERE id=?1", [ids[1]]).unwrap();
        assert!(matches!(super::background_work(&store, false), BackgroundWork::NeedsYou(ref w) if w.contains("1 to sign")));
        store.conn().execute("UPDATE planned_txs SET state='failed' WHERE id=?1", [ids[1]]).unwrap();
        assert!(matches!(super::background_work(&store, false), BackgroundWork::NeedsYou(ref w) if w.contains("1 failed")));
        store.conn().execute("UPDATE planned_txs SET state='confirmed'", []).unwrap();
        assert_eq!(super::background_work(&store, false), BackgroundWork::Sending, "all confirmed: completion still to verify");
        store.conn().execute("UPDATE plans SET status='completed'", []).unwrap();
        store.conn().execute(
            "UPDATE planned_txs SET confirmations=1, txid=printf('%064x', id), confirmed_height=100, confirmed_block_hash='bb'", []).unwrap();
        assert_eq!(super::background_work(&store, false), BackgroundWork::Sending, "under six blocks: the reorg watch runs");
        store.conn().execute("UPDATE planned_txs SET confirmations=6", []).unwrap();
        assert_eq!(super::background_work(&store, false), BackgroundWork::Settled);
    }

    /// D135 (review finding 5): a completed plan that is paused with a send under six
    /// blocks deep is not settled — it needs the user, as an unfinished paused plan does, so
    /// the vault never closes as "every transaction is six blocks deep". Once every send is
    /// six deep it settles, paused or not.
    #[test]
    fn a_paused_completed_plan_settles_only_when_six_deep() {
        use super::BackgroundWork;
        let (_d, store) = test_store();
        let now = super::now_unix();
        let ids = seed_signed_overlapping(&store, now, 2);
        complete_at_depths(&store, &[(ids[0], 6), (ids[1], 2)]);
        assert_eq!(super::background_work(&store, true), BackgroundWork::NeedsYou("the plan is paused".into()),
            "a send two blocks deep: paused, not settled");
        complete_at_depths(&store, &[(ids[0], 6), (ids[1], 6)]);
        assert_eq!(super::background_work(&store, true), BackgroundWork::Settled, "all six deep: settled though paused");
    }

    /// The plan completed, each send confirmed in a block at its depth: `(id, confirmations)`.
    fn complete_at_depths(store: &store::Store, depths: &[(i64, i64)]) {
        store.conn().execute("UPDATE plans SET status='completed'", []).unwrap();
        for (id, depth) in depths {
            store.conn().execute(
                "UPDATE planned_txs SET state='confirmed', confirmations=?1, txid=printf('%064x', id), confirmed_height=100,
                 confirmed_block_hash='bb' WHERE id=?2", rusqlite::params![depth, id]).unwrap();
        }
    }

    /// D122: a vault whose screen is locked closes itself once its plan needs the user —
    /// never while it still sends, and never while someone is looking at it.
    #[test]
    fn background_vault_closes_itself_only_when_locked_and_done() {
        let dir = tempfile::tempdir().unwrap();
        let st = store::Store::open(&dir.path().join("bg.db"), "pw").unwrap();
        let now = super::now_unix();
        seed_signed_overlapping(&st, now, 1);
        let state = std::sync::Arc::new(crate::state::AppState::new(
            st,
            crate::state::Network::Regtest,
            "tok".into(),
            crate::state::ChainSettings { electrum_url: Some("tcp://127.0.0.1:1".into()), tor_enabled: Some(false), ..Default::default() },
        ));
        // Still sending, screen locked → stays open.
        assert!(state.lock_screen());
        super::close_background_if_done(&state);
        assert!(state.is_unlocked() && state.is_screen_locked());
        // Needs the user, but the screen is open → stays open.
        state.unlock_screen();
        assert!(!state.close_vault_if_screen_locked("x"), "a reopen that lands first wins");
        assert!(state.is_unlocked());
        state.store_guard().unwrap().conn().execute("UPDATE planned_txs SET state='failed'", []).unwrap();
        super::close_background_if_done(&state);
        assert!(state.is_unlocked(), "a vault someone is looking at never closes itself");
        // Needs the user and the screen is locked → closes, the key leaves memory, a note stays.
        assert!(state.lock_screen());
        super::close_background_if_done(&state);
        assert!(!state.is_unlocked() && !state.is_screen_locked());
        let note = state.background_note().expect("a note for the vault list");
        assert_eq!(note.reason, "needs_you");
        assert!(note.detail.contains("1 failed"), "{}", note.detail);
        // The vault's own trail says why it closed.
        let reopened = store::Store::open_existing(&dir.path().join("bg.db"), "pw").unwrap();
        let why: String = reopened.conn().query_row(
            "SELECT detail FROM events WHERE kind='vault.locked' ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
        assert!(why.contains("closed itself") && why.contains("needs you"), "{why}");
        let kinds: Vec<String> = reopened.conn().prepare("SELECT kind FROM events ORDER BY id").unwrap()
            .query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
        assert!(kinds.contains(&"vault.screen_locked".to_string()) && kinds.contains(&"vault.screen_unlocked".to_string()), "{kinds:?}");
    }

    /// D122 (the gap): a send refused because the node behind the server is still warming
    /// up after a restart is NOT a strike — the row stays `signed`, its failure count stays
    /// at zero, the trail says why, and the next pass sends it once the node is ready.
    #[test]
    fn a_warming_up_node_never_strikes_a_send() {
        let (_dir, state, net) = pretend_rig(crate::state::Network::Signet);
        net.warming_up(true);
        let now = super::now_unix();
        let (txid, hex) = tiny_tx(9);
        let id = {
            let s = state.store_guard().unwrap();
            let ids = seed_signed_overlapping(&s, now, 1);
            s.conn().execute("UPDATE psbts SET psbt_base64=?1 WHERE planned_tx_id=?2", rusqlite::params![hex, ids[0]]).unwrap();
            ids[0]
        };
        let row = || -> (String, i64) {
            let s = state.store_guard().unwrap();
            s.conn().query_row("SELECT state, broadcast_failures FROM planned_txs WHERE id=?1", [id],
                |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
        };
        // Each pass a pace floor later (a refused attempt still ticks the pace clock).
        let pace = state.broadcast_pace_secs() + 1;
        let mut t = now;
        for _ in 0..(super::BROADCAST_STRIKE_LIMIT + 1) {
            let _ = super::broadcast_pass(&state, 1, t, false, Some(1), "test");
            t += pace;
        }
        assert_eq!(row(), ("signed".to_string(), 0), "more refusals than the strike limit, and no strike");
        {
            let s = state.store_guard().unwrap();
            assert_eq!(event_count(&s, "tx.send_node_not_ready"), (super::BROADCAST_STRIKE_LIMIT + 1) as i64,
                "every pass reached the server and was refused");
            assert_eq!(event_count(&s, "tx.broadcast_attempt_failed"), 0);
            assert!(event_detail(&s, "tx.send_node_not_ready").contains("NOT a strike"));
        }
        // The node is ready: the same transaction goes out.
        net.warming_up(false);
        let _ = super::broadcast_pass(&state, 1, t, false, Some(1), "test");
        assert_eq!(net.sent(), vec![txid]);
        assert_eq!(row().0, "broadcasting");
    }

    /// D123: a send cut off mid-way by a power cut leaves its lease; after the boot the
    /// interrupted send is re-sent FIRST, while the node still warms up. That refusal is the
    /// same no-strike hold as a due job's: the lease is released (the row is due again, its
    /// exposure marker kept), nothing strikes, and it goes out once the node is ready.
    #[test]
    fn an_interrupted_send_refused_by_a_warming_node_does_not_strike() {
        let (_dir, state, net) = pretend_rig(crate::state::Network::Signet);
        net.warming_up(true);
        let now = super::now_unix();
        let (txid, hex) = tiny_tx(11);
        let id = {
            let s = state.store_guard().unwrap();
            let ids = seed_signed_overlapping(&s, now, 1);
            s.conn().execute("UPDATE psbts SET psbt_base64=?1 WHERE planned_tx_id=?2", rusqlite::params![hex, ids[0]]).unwrap();
            // The interrupted pass: lease + txid persisted, the bytes marked as leaving, then the cut.
            let e = Engine::new(&s);
            let ident = e.tx_identity(ids[0]).unwrap();
            assert!(e.acquire_broadcast_lease(ids[0], &ident, &s.vault_uuid().unwrap(), &txid).unwrap());
            s.conn().execute("UPDATE broadcast_leases SET created_at = strftime('%s','now') - 700 WHERE planned_tx_id=?1", [ids[0]]).unwrap();
            ids[0]
        };
        let row = || -> (String, i64, i64) {
            let s = state.store_guard().unwrap();
            s.conn().query_row(
                "SELECT state, broadcast_failures, (SELECT count(*) FROM broadcast_leases WHERE planned_tx_id = ?1)
                 FROM planned_txs WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
        };
        let pace = state.broadcast_pace_secs() + 1;
        let _ = super::broadcast_pass(&state, 1, now, false, Some(1), "test");
        assert_eq!(row(), ("signed".to_string(), 0, 0), "the re-send was refused as warming up: released, no strike");
        {
            let s = state.store_guard().unwrap();
            let detail = event_detail(&s, "tx.send_node_not_ready");
            assert!(detail.contains("NOT a strike") && detail.contains("resend_of_interrupted_send=yes"), "{detail}");
            assert_eq!(event_count(&s, "tx.broadcast_attempt_failed"), 0);
        }
        // Still warming up on the next pass: the due-job hold, again no strike.
        let _ = super::broadcast_pass(&state, 1, now + pace, false, Some(1), "test");
        assert_eq!(row().1, 0);
        // Ready: it goes out.
        net.warming_up(false);
        let _ = super::broadcast_pass(&state, 1, now + 2 * pace, false, Some(1), "test");
        assert_eq!(net.sent(), vec![txid]);
        assert_eq!(row().0, "broadcasting");
    }

    /// D133 (review finding 2): windows planned 3 h apart; a power cut interrupts the first
    /// send mid-way and the box is off for 5 h. On the boot the catch-up waits for the
    /// interrupted send, the pass sends it now, and the next send opens 3 h after that —
    /// not minutes later. The windows behind keep their planned gaps.
    #[test]
    fn an_interrupted_send_sent_after_a_restart_keeps_the_planned_gap() {
        let (_dir, state, net) = pretend_rig(crate::state::Network::Signet);
        assert!(net.sent().is_empty());
        let now = super::now_unix() as i64;
        let cut = now - 5 * 3600;
        let ids = {
            let s = state.store_guard().unwrap();
            seed_signed_windows(&s, &[(cut, cut + 3600), (cut + 3 * 3600, cut + 4 * 3600), (cut + 6 * 3600, cut + 7 * 3600)])
        };
        lease_as_interrupted(&state, ids[0]);
        {
            let s = state.store_guard().unwrap();
            let cu = super::catch_up_schedule(&s, 1, now as u64, super::CatchUpMode::MANUAL, None, None);
            assert_eq!(cu, None, "the catch-up waits for the interrupted send");
        }
        let out = super::broadcast_pass(&state, 1, now as u64, false, Some(1), "test").unwrap();
        assert_eq!(out.broadcasted, vec![tiny_tx(1).0], "{}", out.circuit_note);
        let s = state.store_guard().unwrap();
        assert_eq!(windows_of(&s, &ids[1..]), vec![(now + 3 * 3600, now + 4 * 3600), (now + 6 * 3600, now + 7 * 3600)]);
        assert_eq!(event_count(&s, "scheduler.late_send_gap_kept"), 1);
    }

    /// D133 with two interrupted sends: windows 3 h apart, a power cut leaves the first two
    /// leased mid-send, the box is off for 5 h. The first goes out on the boot; the second
    /// waits the planned 3 h after it (a beat later nothing is sent and no server is dialled)
    /// and then goes, and the third keeps its 3 h gap behind that, moved once, not twice.
    #[test]
    fn two_interrupted_sends_keep_the_planned_gap_between_them() {
        let (_dir, state, net) = pretend_rig(crate::state::Network::Signet);
        let now = super::now_unix() as i64;
        let cut = now - 5 * 3600;
        let ids = {
            let s = state.store_guard().unwrap();
            seed_signed_windows(&s, &[(cut, cut + 3600), (cut + 3 * 3600, cut + 4 * 3600), (cut + 6 * 3600, cut + 7 * 3600)])
        };
        lease_as_interrupted(&state, ids[0]);
        lease_as_interrupted(&state, ids[1]);

        let first = super::broadcast_pass(&state, 1, now as u64, false, Some(1), "test").unwrap();
        assert_eq!(first.broadcasted, vec![tiny_tx(1).0], "{}", first.circuit_note);
        {
            let s = state.store_guard().unwrap();
            assert_eq!(windows_of(&s, &ids[1..]), vec![(now + 3 * 3600, now + 4 * 3600), (now + 6 * 3600, now + 7 * 3600)]);
        }
        let dials = net.dials();
        let beat_later = super::broadcast_pass(&state, 1, now as u64 + state.broadcast_pace_secs() + 1, false, Some(1), "test").unwrap();
        assert!(beat_later.broadcasted.is_empty(), "{}", beat_later.circuit_note);
        assert_eq!(net.dials(), dials, "no server is asked about it before its window");

        let second = super::broadcast_pass(&state, 1, now as u64 + 3 * 3600, false, Some(1), "test").unwrap();
        assert_eq!(second.broadcasted, vec![tiny_tx(2).0], "{}", second.circuit_note);
        assert_eq!(net.sent(), vec![tiny_tx(1).0, tiny_tx(2).0]);
        let s = state.store_guard().unwrap();
        assert_eq!(windows_of(&s, &ids[2..]), vec![(now + 6 * 3600, now + 7 * 3600)], "moved once");
        assert_eq!(event_count(&s, "scheduler.late_send_gap_kept"), 1);
    }

    /// D133 (review finding 4): windows 4 h long and 3 h apart; the box is off for 3 h and
    /// comes back with the first window still open. It goes out at once, and the next one
    /// opens 3 h after it — not on the next beat.
    #[test]
    fn a_send_late_in_its_open_window_keeps_the_planned_gap() {
        let (_dir, state, net) = pretend_rig(crate::state::Network::Signet);
        let now = super::now_unix() as i64;
        let opened = now - 3 * 3600;
        let ids = {
            let s = state.store_guard().unwrap();
            seed_signed_windows(&s, &[(opened, opened + 4 * 3600), (opened + 3 * 3600, opened + 7 * 3600), (opened + 6 * 3600, opened + 10 * 3600)])
        };
        {
            let s = state.store_guard().unwrap();
            assert_eq!(super::catch_up_schedule(&s, 1, now as u64, super::CatchUpMode::MANUAL, None, None), None, "one open window is not behind");
        }
        let out = super::broadcast_pass(&state, 1, now as u64, false, Some(1), "test").unwrap();
        assert_eq!(out.broadcasted, vec![tiny_tx(1).0], "{}", out.circuit_note);
        assert_eq!(net.sent(), vec![tiny_tx(1).0]);
        let s = state.store_guard().unwrap();
        assert_eq!(windows_of(&s, &ids[1..]), vec![(now + 3 * 3600, now + 7 * 3600), (now + 6 * 3600, now + 10 * 3600)]);
        let detail = event_detail(&s, "scheduler.late_send_gap_kept");
        assert!(detail.contains("3h 0m") && detail.contains("2 send(s) still to go out"), "{detail}");
    }

    /// D134: an interrupted send the network turns out to hold ends the row's warm-up spell,
    /// like any other answer that is not "not ready".
    #[test]
    fn an_interrupted_send_found_on_the_network_ends_the_warm_up_spell() {
        let (_dir, state, net) = pretend_rig(crate::state::Network::Signet);
        net.warming_up(true);
        let now = super::now_unix();
        let id = { let s = state.store_guard().unwrap(); seed_signed_windows(&s, &[(now as i64 - 60, now as i64 + 3600)])[0] };
        let _ = super::broadcast_pass(&state, 1, now, false, Some(1), "test");
        assert_eq!(state.node_not_ready_count(id), 1, "held once: a spell is open");
        // A later pass leased and sent it, then the power was cut before the record.
        lease_as_interrupted(&state, id);
        net.warming_up(false);
        net.hold(&tiny_tx(1).0);
        let _ = super::broadcast_pass(&state, 1, now + state.broadcast_pace_secs() + 1, false, Some(1), "test");
        {
            let s = state.store_guard().unwrap();
            assert_eq!(event_count(&s, "tx.broadcast_recovered"), 1, "found on the network");
        }
        assert_eq!(state.node_not_ready_count(id), 0, "the spell ended");
    }

    /// D122 (the gap): after a power cut the box's node can answer before it has the latest
    /// blocks. A server whose newest block is far behind the clock gets nothing: no lease,
    /// no exposure, no strike; one trail line when it starts and one when it ends.
    #[test]
    fn a_server_still_catching_up_is_never_handed_a_send() {
        let (_dir, state, net) = pretend_rig(crate::state::Network::Signet);
        let now = super::now_unix();
        net.tip_behind(now, 3 * 3600);
        let (txid, hex) = tiny_tx(10);
        let id = {
            let s = state.store_guard().unwrap();
            let ids = seed_signed_overlapping(&s, now, 1);
            s.conn().execute("UPDATE psbts SET psbt_base64=?1 WHERE planned_tx_id=?2", rusqlite::params![hex, ids[0]]).unwrap();
            ids[0]
        };
        for _ in 0..2 {
            let out = super::broadcast_pass(&state, 1, now, false, Some(1), "test").unwrap();
            assert_eq!(out.deferred, 1, "{}", out.circuit_note);
            assert!(out.circuit_note.contains("catching up"), "{}", out.circuit_note);
        }
        assert!(net.sent().is_empty(), "nothing handed over");
        {
            let s = state.store_guard().unwrap();
            let (st, exposed, failures): (String, Option<i64>, i64) = s.conn().query_row(
                "SELECT state, exposed_at, broadcast_failures FROM planned_txs WHERE id=?1", [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
            assert_eq!((st.as_str(), exposed, failures), ("signed", None, 0), "not leased, not exposed, not struck");
            assert_eq!(event_count(&s, "chain.send_server_catching_up"), 1, "one line per spell, not one per pass");
            assert_eq!(s.conn().query_row("SELECT count(*) FROM broadcast_leases", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        }
        // Caught up: the send goes out, and the spell's end is written once.
        net.tip_behind(now, 60);
        let _ = super::broadcast_pass(&state, 1, now, false, Some(1), "test").unwrap();
        assert_eq!(net.sent(), vec![txid]);
        let s = state.store_guard().unwrap();
        assert_eq!(event_count(&s, "chain.send_server_caught_up"), 1);
    }

    /// D122 on the POOL route: a pool server that is still catching up gets nothing and goes
    /// last; the next pass sends through another server. The lagging server never sees the
    /// transaction.
    #[test]
    fn a_lagging_pool_server_goes_last_and_another_sends() {
        let now = super::now_unix();
        let (stale_url, fresh_url) = ("tcp://127.0.0.1:50002", "tcp://127.0.0.1:50003");
        let net = crate::pretend_network::PretendNetwork::new();
        let (stale, fresh) = (net.server(stale_url), net.server(fresh_url));
        stale.tip_behind(now, 5 * 3600);
        fresh.tip_behind(now, 120);
        let state = tor_state(crate::state::Network::Signet, 50001, "127.0.0.1:9", "127.0.0.1:9");
        state.use_pretend_network(net);
        let mut cs = state.chain_settings();
        cs.broadcast_pool = vec![stale_url.to_string(), fresh_url.to_string()];
        state.set_chain_settings(cs);
        let (txid, hex) = tiny_tx(11);
        {
            let s = state.store_guard().unwrap();
            let ids = seed_signed_overlapping(&s, now, 1);
            s.conn().execute("UPDATE psbts SET psbt_base64=?1 WHERE planned_tx_id=?2", rusqlite::params![hex, ids[0]]).unwrap();
        }
        let mut held = 0;
        for _ in 0..2 {
            let out = super::broadcast_pass(&state, 1, now, false, Some(1), "test").unwrap();
            if out.circuit_note.contains("catching up") { held += 1; } else { break; }
        }
        assert!(held <= 1, "a lagging pool server is asked at most once before another one sends");
        assert!(stale.sent().is_empty(), "the lagging server never sees the transaction");
        assert_eq!(fresh.sent(), vec![txid], "sent through the server at the live tip");
    }

    /// D122 on the POOL route: a "warming up" refusal from a PUBLIC server strikes as before —
    /// the transaction was shown to that server, so the no-strike rule is the node's alone.
    #[test]
    fn a_pool_server_warming_up_still_strikes() {
        let now = super::now_unix();
        let pool_url = "tcp://127.0.0.1:50002";
        let net = crate::pretend_network::PretendNetwork::new();
        net.warming_up(true);
        net.tip_behind(now, 120);
        let state = tor_state(crate::state::Network::Signet, 50001, "127.0.0.1:9", "127.0.0.1:9");
        state.use_pretend_network(net);
        let mut cs = state.chain_settings();
        cs.broadcast_pool = vec![pool_url.to_string()];
        state.set_chain_settings(cs);
        let (_txid, hex) = tiny_tx(12);
        let id = {
            let s = state.store_guard().unwrap();
            let ids = seed_signed_overlapping(&s, now, 1);
            s.conn().execute("UPDATE psbts SET psbt_base64=?1 WHERE planned_tx_id=?2", rusqlite::params![hex, ids[0]]).unwrap();
            ids[0]
        };
        let _ = super::broadcast_pass(&state, 1, now, false, Some(1), "test");
        let s = state.store_guard().unwrap();
        let failures: i64 = s.conn().query_row("SELECT broadcast_failures FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).unwrap();
        assert_eq!(failures, 1, "a pool server's refusal is a strike");
        assert_eq!(event_count(&s, "tx.send_node_not_ready"), 0);
    }
}
