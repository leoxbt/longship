//! The audit trail's collectors (D93): what nobody wrote an event for.
//!
//! The events table records what the code decided was worth an event. A real run can also
//! go wrong in ways nobody anticipated, so three things are collected in memory, wherever
//! they happen, and written into the open vault at safe points (each beat's end, a lock,
//! an export, a look at the Activity tab):
//!
//! - **Every warning and error the process raises.** The binary's tracing layer hands each
//!   WARN/ERROR record to [`mirror`]; it becomes a `log.warn` / `log.error` event. A record
//!   is often raised while the store lock is held, so it is only queued here — never
//!   written from inside the logging call.
//! - **Every server the app connected to** (`chain::take_contacts`) and **how many beats
//!   ran**, as one `app.digest` event per hour: proof the heartbeat was alive between
//!   sends, and an account of every contact — reads, sends, probes — with its transport.
//! - **What the API answered** to every request that changes something (`api.done` /
//!   `api.refused` / `api.failed`), and what the page reported going wrong on its side
//!   (`ui.error` / `ui.error_shown`).
//!
//! Flood rule: none of this may push real events out of the vault's rolling window. A
//! warning that repeats updates its first row (a count and a last-seen time) instead of
//! adding one; new rows of each collected kind are budgeted per hour and the overflow is
//! counted in the digest.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::state::AppState;

/// How often a digest is written while a vault is open.
pub(crate) const DIGEST_PERIOD_SECS: u64 = 3600;
/// New `log.*` rows per digest period; a repeat of a row already written does not count.
const LOG_ROWS_PER_PERIOD: u64 = 100;
/// `ui.*` rows per digest period.
const UI_ROWS_PER_PERIOD: u64 = 60;
/// Distinct warnings remembered for collapsing repeats.
const RECENT_KEYS: usize = 64;
/// Records held between two flushes; beyond it they are counted, not kept.
const MIRROR_QUEUE_CAP: usize = 512;
/// Longest text kept from one record or one page report.
const TEXT_CAP: usize = 800;

/// One WARN/ERROR record waiting to be written into the open vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mirrored {
    /// Unix seconds the record was raised.
    pub at: u64,
    /// `"warn"` or `"error"`.
    pub level: &'static str,
    /// The module that raised it.
    pub target: String,
    /// Message and fields, as the process log shows them.
    pub text: String,
}

/// The queue behind [`mirror`]: a type of its own so tests use a private instance.
#[derive(Debug)]
pub struct MirrorQueue {
    entries: Mutex<VecDeque<Mirrored>>,
    dropped: AtomicU64,
}

impl Default for MirrorQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl MirrorQueue {
    pub const fn new() -> Self {
        MirrorQueue { entries: Mutex::new(VecDeque::new()), dropped: AtomicU64::new(0) }
    }

    /// Queue one record. Never blocks on anything but this queue's own lock.
    pub fn push(&self, record: Mirrored) {
        match self.entries.lock() {
            Ok(mut q) if q.len() < MIRROR_QUEUE_CAP => q.push_back(record),
            _ => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Everything queued since the last call, oldest first, and how many were dropped.
    pub fn take(&self) -> (Vec<Mirrored>, u64) {
        let records = self.entries.lock().map(|mut q| q.drain(..).collect()).unwrap_or_default();
        (records, self.dropped.swap(0, Ordering::Relaxed))
    }
}

static MIRROR: MirrorQueue = MirrorQueue::new();

/// Hand one WARN/ERROR record to the audit trail. Called by the binary's tracing layer for
/// every such record, from any thread, possibly while the store lock is held — so this
/// only queues; [`flush`] writes.
pub fn mirror(level: &'static str, target: &str, text: String) {
    MIRROR.push(Mirrored { at: now_unix(), level, target: target.to_string(), text });
}

/// What is queued and not yet written, taken out of the queue — for the binary's test of
/// its tracing layer (the queue itself is private to this module).
#[doc(hidden)]
pub fn drain_pending() -> Vec<Mirrored> {
    MIRROR.take().0
}

/// A tracing field visitor that rebuilds a record the way the process log prints it:
/// the message, then `name=value` for every other field.
///
/// A record bridged from the `log` crate (a dependency's warning — `electrum_client`'s
/// retries are the common one) arrives with the target `log` and four fields describing
/// where in the dependency's source it was raised. The real target is kept
/// ([`Self::target`]); the module path, file and line are dropped — they said nothing
/// about the run and filled half of every such row in the Activity log.
#[derive(Debug, Default)]
pub struct FieldText {
    message: String,
    fields: String,
    log_target: Option<String>,
}

impl FieldText {
    pub fn finish(self) -> String {
        format!("{}{}", self.message, self.fields)
    }

    /// The target to file this record under: the bridged record's own (`log.target`) when
    /// there is one, else the tracing target the caller has.
    pub fn target<'a>(&'a self, fallback: &'a str) -> &'a str {
        self.log_target.as_deref().unwrap_or(fallback)
    }

    /// `true` when the field was one of the `log` bridge's own and has been dealt with.
    fn bridge_field(&mut self, name: &str, value: &str) -> bool {
        match name {
            "log.target" => {
                self.log_target = Some(value.trim_matches('"').to_string());
                true
            }
            "log.module_path" | "log.file" | "log.line" => true,
            _ => false,
        }
    }
}

impl tracing::field::Visit for FieldText {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else if !self.bridge_field(field.name(), &format!("{value:?}")) {
            let _ = write!(self.fields, " {}={:?}", field.name(), value);
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else if !self.bridge_field(field.name(), value) {
            let _ = write!(self.fields, " {}={}", field.name(), value);
        }
    }
}

/// A warning already written this session, kept so its repeats update that row.
#[derive(Debug)]
struct Recent {
    key: String,
    row: i64,
    first: String,
    count: u64,
}

/// One vault session's accounting. Starts over when a vault is installed.
#[derive(Debug, Default)]
pub struct TrailState {
    /// Unix seconds the current digest period began.
    period_start: u64,
    beats: u64,
    beats_failed: u64,
    /// When the beat that is running now began (D176): this session's accounting, gone with
    /// it; liveness has its own (`AppState::beat_running_since`).
    beat_started: Option<u64>,
    /// Seconds of this period spent inside beats that ended, and the longest of those beats.
    beat_secs: u64,
    slowest_beat_secs: u64,
    unauthorized: u64,
    log_rows: u64,
    log_suppressed: u64,
    ui_rows: u64,
    recent: Vec<Recent>,
    /// The last connection-test outcome written this session: reads answered, and what
    /// the last test that probed the send side / checked Tor found.
    last_probe: Option<(bool, Option<bool>, Option<&'static str>)>,
}

impl TrailState {
    /// Beats counted in the current digest period (tests).
    #[cfg(test)]
    pub(crate) fn beats(&self) -> u64 {
        self.beats
    }

    pub(crate) fn starting(now: u64) -> Self {
        TrailState { period_start: now, ..Default::default() }
    }

    /// A digest was written: the period's counters start over. What the session
    /// remembers — the warnings already written, the last test outcome — stays.
    fn next_period(&mut self, now: u64) {
        *self = TrailState {
            recent: std::mem::take(&mut self.recent),
            last_probe: self.last_probe,
            beat_started: self.beat_started,
            ..TrailState::starting(now)
        };
    }

    /// Seconds of this period spent inside beats, and the longest beat, up to `now`: the beat
    /// that is still running counts for the part of it that has passed.
    fn time_in_beats(&self, now: u64) -> (u64, u64) {
        match self.beat_started {
            Some(began) => (
                self.beat_secs + now.saturating_sub(began.max(self.period_start)),
                self.slowest_beat_secs.max(now.saturating_sub(began)),
            ),
            None => (self.beat_secs, self.slowest_beat_secs),
        }
    }

    fn end_beat(&mut self, now: u64) {
        (self.beat_secs, self.slowest_beat_secs) = self.time_in_beats(now);
        self.beat_started = None;
    }
}

impl AppState {
    /// One scheduler beat begins: the digest counts how long beats take (D176).
    pub(crate) fn trail_beat_started(&self) {
        if let Ok(mut t) = self.trail.lock() {
            t.beat_started = Some(now_unix());
        }
    }

    /// One scheduler beat finished (`ok` = it ran to completion without an error).
    pub(crate) fn trail_beat(&self, ok: bool) {
        if let Ok(mut t) = self.trail.lock() {
            t.end_beat(now_unix());
            if ok {
                t.beats += 1;
            } else {
                t.beats_failed += 1;
            }
        }
    }

    /// A request arrived without the token. Counted, never written per request: whoever
    /// can reach the port must not be able to fill the vault's log.
    pub(crate) fn trail_unauthorized(&self) {
        if let Ok(mut t) = self.trail.lock() {
            t.unauthorized += 1;
        }
    }

    /// Is this connection-test outcome news? The same test runs every minute as the
    /// StartOS health check, so `chain.probe` is written when the outcome differs from
    /// the last one written this session — never per test. `sends_ok` / `tor` are `None`
    /// when the test did not probe the send side / check Tor (the health check does
    /// neither): the last known answer stands.
    pub(crate) fn trail_probe_changed(&self, reads_ok: bool, sends_ok: Option<bool>, tor: Option<&'static str>) -> bool {
        let Ok(mut t) = self.trail.lock() else { return false };
        let sends_ok = sends_ok.or(t.last_probe.and_then(|p| p.1));
        let tor = tor.or(t.last_probe.and_then(|p| p.2));
        let outcome = (reads_ok, sends_ok, tor);
        if t.last_probe == Some(outcome) {
            return false;
        }
        t.last_probe = Some(outcome);
        true
    }

    /// May the page record one more report this period?
    pub(crate) fn trail_allow_ui_report(&self) -> bool {
        match self.trail.lock() {
            Ok(mut t) if t.ui_rows < UI_ROWS_PER_PERIOD => {
                t.ui_rows += 1;
                true
            }
            _ => false,
        }
    }
}

/// A vault is about to be installed: whatever was collected before belongs to no vault
/// (the previous one was flushed when it locked), so the session starts clean.
pub(crate) fn begin_session(state: &AppState) {
    let _ = MIRROR.take();
    let _ = chain::take_contacts();
    if let Ok(mut t) = state.trail.lock() {
        *t = TrailState::starting(now_unix());
    }
}

/// Drop what was collected without writing it anywhere: it belongs to a vault that is no
/// longer the open one (a beat that outlived its vault, D116).
pub(crate) fn discard_pending() {
    let _ = MIRROR.take();
    let _ = chain::take_contacts();
}

/// Write what was collected into the open vault, if one is open. `force_digest` closes the
/// digest period now (a lock, an export) instead of at the hour.
pub(crate) fn flush(state: &AppState, force_digest: bool) {
    if let Ok(store) = state.store_guard() {
        flush_into(state, &store, now_unix(), force_digest);
    }
}

/// [`flush`] for a caller that already holds the store.
pub(crate) fn flush_into(state: &AppState, store: &store::Store, now: u64, force_digest: bool) {
    // The pool's memory (last server, health) rides the same write (D100): a beat that
    // sent, a lock — the vault keeps what the process learned.
    state.persist_pool_memory(store);
    // Taken out before anything else is locked or logged: a record raised from here on
    // lands in the queue again and is written by the next flush.
    let (records, dropped) = MIRROR.take();
    let Ok(mut t) = state.trail.lock() else { return };
    t.log_suppressed += dropped;
    for record in records {
        write_mirrored(store, &mut t, record);
    }
    let elapsed = now.saturating_sub(t.period_start) >= DIGEST_PERIOD_SECS;
    if force_digest || elapsed {
        let contacts = chain::take_contacts();
        let quiet = t.beats == 0 && t.beats_failed == 0 && t.unauthorized == 0
            && t.log_suppressed == 0 && contacts.is_empty();
        if !quiet && insert(store, "app.digest", &digest_detail(&t, now, &contacts), now).is_none() {
            // The write failed (disk full, an I/O error): the contacts go back into the
            // ledger and the period stays open, so the next flush accounts for them (D117 —
            // they used to be lost with the drain).
            chain::restore_contacts(contacts);
            return;
        }
        if !quiet || elapsed {
            t.next_period(now);
        }
    }
}

/// The digest line: the period, the beats that ran in it and how long they took, what was counted instead of
/// written, and one ` | server transport ok=N failed=N` segment per server contacted.
fn digest_detail(t: &TrailState, now: u64, contacts: &[chain::Contact]) -> String {
    let (beat_secs, slowest) = t.time_in_beats(now);
    let mut out = format!(
        "since={} until={now} beats={} beats_failed={} beat_secs={beat_secs} slowest_beat_secs={slowest} unauthorized_requests={} log_rows_suppressed={} contacts={}",
        t.period_start, t.beats, t.beats_failed, t.unauthorized, t.log_suppressed, contacts.len());
    for c in contacts {
        let _ = write!(out, " | {} {} ok={} failed={}", c.server, c.transport, c.ok, c.failed);
    }
    out
}

/// The contact segments of a digest line: `(server, transport, ok, failed)`.
pub(crate) fn digest_contacts(detail: &str) -> Vec<(String, String, u64, u64)> {
    detail
        .split(" | ")
        .skip(1)
        .filter_map(|segment| {
            let mut parts = segment.split_whitespace();
            let (server, transport) = (parts.next()?, parts.next()?);
            let ok = parts.next()?.strip_prefix("ok=")?.parse().ok()?;
            let failed = parts.next()?.strip_prefix("failed=")?.parse().ok()?;
            Some((server.to_string(), transport.to_string(), ok, failed))
        })
        .collect()
}

/// One mirrored record → a `log.*` row, or one more sighting on the row it repeats.
fn write_mirrored(store: &store::Store, t: &mut TrailState, record: Mirrored) {
    let kind = if record.level == "error" { "log.error" } else { "log.warn" };
    let text = format!("[{}] {}", record.target, clamp(&record.text));
    let key = format!("{kind}|{}", repeat_key(&text));
    if let Some(pos) = t.recent.iter().position(|r| r.key == key) {
        t.recent[pos].count += 1;
        let seen = &t.recent[pos];
        let updated = store
            .conn()
            .execute(
                "UPDATE events SET detail = ?1 || ' · seen ' || ?2 || ' times, last at '
                        || strftime('%Y-%m-%d %H:%M:%S', ?3, 'unixepoch') || ' UTC'
                 WHERE id = ?4 AND kind = ?5",
                rusqlite::params![seen.first, seen.count as i64, record.at as i64, seen.row, kind],
            )
            .unwrap_or(0);
        if updated == 1 {
            return;
        }
        // The first row was pruned from the vault: this sighting starts a new one.
        t.recent.remove(pos);
    }
    if t.log_rows >= LOG_ROWS_PER_PERIOD {
        t.log_suppressed += 1;
        return;
    }
    if let Some(row) = insert(store, kind, &text, record.at) {
        t.log_rows += 1;
        t.recent.push(Recent { key, row, first: text, count: 1 });
        if t.recent.len() > RECENT_KEYS {
            t.recent.remove(0);
        }
    }
}

/// Two records are the same warning when they differ only in their numbers (a wait time,
/// a count, a height): every run of digits is one placeholder.
fn repeat_key(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_digits = false;
    for c in text.chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                out.push('#');
            }
            in_digits = true;
        } else {
            in_digits = false;
            out.push(c);
        }
    }
    out
}

/// Bound a collected text: control characters out (one record, one line), length capped.
pub(crate) fn clamp(text: &str) -> String {
    let mut out: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(TEXT_CAP)
        .collect();
    if text.chars().count() > TEXT_CAP {
        out.push('…');
    }
    out
}

fn insert(store: &store::Store, kind: &str, detail: &str, at: u64) -> Option<i64> {
    store
        .conn()
        .execute(
            "INSERT INTO events (kind, detail, created_at) VALUES (?1, ?2, ?3)",
            rusqlite::params![kind, detail, at as i64],
        )
        .ok()
        .map(|_| store.conn().last_insert_rowid())
}

/// The message an [`crate::error::ApiError`] answered with, carried on the response so the
/// request log can quote it without reading the body.
#[derive(Debug, Clone)]
pub(crate) struct ApiErrorText(pub String);

/// Requests that leave no row unless the server itself failed: the dial preview is a dry
/// run fired on every slider move, and "a preview writes nothing — no plan rows, no
/// addresses, no events" is a promise it already made (D55). A refused preview is an
/// input the form rejected, not something that happened to the vault.
fn quiet_unless_failed(path: &str) -> bool {
    path == "/plan/preview"
}

/// Record what the API answered (D93): every request that changes something, and any
/// request the server failed (5xx). Method, path, status and the error text — never a
/// request body (passwords, PSBTs).
pub(crate) fn note_api(
    state: &AppState,
    method: &axum::http::Method,
    path: &str,
    response: &axum::response::Response,
    elapsed: std::time::Duration,
) {
    use axum::http::Method;
    let status = response.status();
    if path == "/events/client" {
        return;
    }
    let reads = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    if !status.is_server_error() && (reads || quiet_unless_failed(path)) {
        return;
    }
    let kind = if status.is_server_error() {
        "api.failed"
    } else if status.is_client_error() {
        "api.refused"
    } else {
        "api.done"
    };
    let mut detail = format!("{method} /api{path} status={} ms={}", status.as_u16(), elapsed.as_millis());
    if let Some(error) = response.extensions().get::<ApiErrorText>() {
        let _ = write!(detail, " error={}", clamp(&error.0));
    }
    // After a lock or a refused open there is no vault to write into — by nature.
    if let Ok(store) = state.store_guard() {
        insert(&store, kind, &detail, now_unix());
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> (tempfile::TempDir, AppState) {
        let dir = tempfile::tempdir().unwrap();
        let store = store::Store::open(&dir.path().join("t.db"), "pw").unwrap();
        let state = AppState::new(store, crate::state::Network::Regtest, "tok".into(), Default::default());
        (dir, state)
    }

    fn rows(state: &AppState, kind: &str) -> Vec<(String, i64)> {
        let s = state.store_guard().unwrap();
        let mut stmt = s.conn().prepare("SELECT detail, created_at FROM events WHERE kind = ?1 ORDER BY id").unwrap();
        let v: Vec<(String, i64)> = stmt.query_map([kind], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().filter_map(|r| r.ok()).collect();
        v
    }

    fn warn(at: u64, text: &str) -> Mirrored {
        Mirrored { at, level: "warn", target: "server::scheduler".into(), text: text.into() }
    }

    /// A warning that repeats every beat is one row with a count and a last-seen time, not
    /// one row per beat; a different warning, and an error, get rows of their own, stamped
    /// with the time they were raised.
    #[test]
    fn repeated_warnings_update_their_first_row() {
        let (_dir, state) = test_state();
        let s = state.store_guard().unwrap();
        let mut t = TrailState::starting(1_700_000_000);
        write_mirrored(&s, &mut t, warn(1_700_000_010, "broadcast pass deferred wait_secs=270"));
        write_mirrored(&s, &mut t, warn(1_700_000_070, "broadcast pass deferred wait_secs=210"));
        write_mirrored(&s, &mut t, warn(1_700_000_130, "broadcast pass deferred wait_secs=150"));
        write_mirrored(&s, &mut t, warn(1_700_000_140, "stale-lease check failed"));
        write_mirrored(&s, &mut t, Mirrored { level: "error", ..warn(1_700_000_150, "scheduler beat PANICKED") });
        drop(s);
        let warns = rows(&state, "log.warn");
        assert_eq!(warns.len(), 2, "{warns:?}");
        assert_eq!(warns[0], (
            "[server::scheduler] broadcast pass deferred wait_secs=270 · seen 3 times, last at 2023-11-14 22:15:30 UTC".to_string(),
            1_700_000_010), "the first text, the first time, the count and the last time");
        assert_eq!(warns[1].0, "[server::scheduler] stale-lease check failed");
        assert_eq!(rows(&state, "log.error"), vec![("[server::scheduler] scheduler beat PANICKED".to_string(), 1_700_000_150)]);
        assert_eq!((t.log_rows, t.log_suppressed), (3, 0));
    }

    /// The budget: a flood of distinct warnings stops adding rows and is counted instead;
    /// a repeat of a row already written still lands on that row.
    #[test]
    fn a_flood_of_distinct_warnings_is_counted_not_written() {
        let (_dir, state) = test_state();
        let s = state.store_guard().unwrap();
        let mut t = TrailState::starting(0);
        let word = |i: u64| -> String { (0..8).map(|b| if (i >> b) & 1 == 1 { 'x' } else { 'o' }).collect() };
        for i in 0..(LOG_ROWS_PER_PERIOD + 25) {
            write_mirrored(&s, &mut t, warn(i, &format!("distinct {}", word(i))));
        }
        write_mirrored(&s, &mut t, warn(999, &format!("distinct {}", word(LOG_ROWS_PER_PERIOD - 1))));
        drop(s);
        assert_eq!(rows(&state, "log.warn").len() as u64, LOG_ROWS_PER_PERIOD);
        assert_eq!(t.log_suppressed, 25);
        assert!(rows(&state, "log.warn").last().unwrap().0.contains("seen 2 times"));
    }

    /// The digest carries the period, the beats, what was counted instead of written, and
    /// every server contacted with its transport — and reads back exactly.
    #[test]
    fn digest_line_reads_back() {
        let t = TrailState { period_start: 100, beats: 58, beats_failed: 1, beat_secs: 240, slowest_beat_secs: 31, unauthorized: 2, log_suppressed: 3, ..Default::default() };
        let contacts = vec![
            chain::Contact { server: "127.0.0.1:50001".into(), transport: "direct", ok: 58, failed: 0 },
            chain::Contact { server: "abc.onion:50002".into(), transport: "tor+own_circuit", ok: 1, failed: 2 },
        ];
        let line = digest_detail(&t, 3700, &contacts);
        assert_eq!(line, "since=100 until=3700 beats=58 beats_failed=1 beat_secs=240 slowest_beat_secs=31 unauthorized_requests=2 log_rows_suppressed=3 contacts=2 \
                          | 127.0.0.1:50001 direct ok=58 failed=0 | abc.onion:50002 tor+own_circuit ok=1 failed=2");
        assert_eq!(digest_contacts(&line), vec![
            ("127.0.0.1:50001".to_string(), "direct".to_string(), 58, 0),
            ("abc.onion:50002".to_string(), "tor+own_circuit".to_string(), 1, 2),
        ]);
        assert!(digest_contacts("since=1 until=2 beats=0 contacts=0").is_empty());
    }

    /// D176: the time inside beats is counted for the hour it falls in, also for a beat that
    /// is still running when the hour is closed; the longest beat keeps its whole length.
    #[test]
    fn a_beat_across_two_periods_counts_in_both() {
        let mut t = TrailState { beat_started: Some(3_000), ..TrailState::starting(0) };
        assert_eq!(t.time_in_beats(3_600), (600, 600));
        t.next_period(3_600);
        t.end_beat(4_000);
        assert_eq!((t.beat_secs, t.slowest_beat_secs, t.beat_started), (400, 1_000, None));
        t.beat_started = Some(5_000);
        t.end_beat(5_010);
        assert_eq!(t.time_in_beats(7_200), (410, 1_000));
    }

    /// A flush writes a digest when the hour is up or when forced, never an empty one, and
    /// starts the next period; beats counted meanwhile are in it.
    #[test]
    fn digest_is_written_hourly_or_when_forced_and_never_empty() {
        let (_dir, state) = test_state();
        let start = state.trail.lock().unwrap().period_start;
        {
            let s = state.store_guard().unwrap();
            flush_into(&state, &s, start + 10, true);
        }
        assert!(rows(&state, "app.digest").iter().all(|(d, _)| !d.contains(" beats=0 beats_failed=0 beat_secs=0 slowest_beat_secs=0 unauthorized_requests=0 log_rows_suppressed=0 contacts=0")),
            "a forced flush with nothing to say writes nothing");
        let before = rows(&state, "app.digest").len();
        // The contact ledger is process-wide: a test running alongside may have noted a
        // contact, which made that forced flush write a digest and start a new period —
        // the hour below counts from wherever the period now starts.
        let start = state.trail.lock().unwrap().period_start;
        state.trail_beat(true);
        state.trail_beat(true);
        state.trail_beat(false);
        state.trail_unauthorized();
        {
            let s = state.store_guard().unwrap();
            flush_into(&state, &s, start + 60, false);
        }
        assert_eq!(rows(&state, "app.digest").len(), before, "not yet: the hour is not up");
        {
            let s = state.store_guard().unwrap();
            flush_into(&state, &s, start + DIGEST_PERIOD_SECS, false);
        }
        let digests = rows(&state, "app.digest");
        assert_eq!(digests.len(), before + 1);
        let last = &digests.last().unwrap().0;
        assert!(last.contains(" beats=2 beats_failed=1 beat_secs=0 slowest_beat_secs=0 unauthorized_requests=1 "), "{last}");
        let t = state.trail.lock().unwrap();
        assert_eq!((t.period_start, t.beats, t.beats_failed, t.unauthorized), (start + DIGEST_PERIOD_SECS, 0, 0, 0));
    }

    /// A connection test is news only when its outcome changes: the StartOS health check
    /// runs one every minute, and a row per test would push the run out of the log. A
    /// test that did not check Tor does not undo what the last check found; the hourly
    /// digest does not make the next identical test news again.
    #[test]
    fn a_connection_test_is_written_only_when_its_outcome_changes() {
        let (_dir, state) = test_state();
        // The page's full test, then the health check — which probes neither the send
        // side nor Tor — every minute.
        assert!(state.trail_probe_changed(true, Some(true), Some("verified")), "the first one of a session");
        for _ in 0..3 {
            assert!(!state.trail_probe_changed(true, None, None), "what was not tested keeps its last answer");
        }
        assert!(!state.trail_probe_changed(true, Some(true), Some("verified")));
        {
            let s = state.store_guard().unwrap();
            let start = state.trail.lock().unwrap().period_start;
            state.trail_beat(true);
            flush_into(&state, &s, start + DIGEST_PERIOD_SECS, false);
        }
        assert!(!state.trail_probe_changed(true, None, None), "a new digest period is not a new outcome");
        assert!(state.trail_probe_changed(false, None, None), "the read server stopped answering");
        assert!(state.trail_probe_changed(true, None, None), "and came back");
        assert!(state.trail_probe_changed(true, Some(false), None), "the pool stopped answering a full test");
        assert!(!state.trail_probe_changed(true, None, None), "the health check does not undo that");
        assert!(state.trail_probe_changed(true, Some(true), Some("not_verified")), "Tor no longer proven");
    }

    /// The visitor rebuilds a record as the process log prints it.
    #[test]
    fn field_text_is_message_then_fields() {
        use tracing::field::Visit;
        let fields = tracing::field::FieldSet::new(&["message", "tx", "error"], tracing::callsite::Identifier(&CALLSITE));
        let mut text = FieldText::default();
        let mut names = fields.iter();
        text.record_debug(&names.next().unwrap(), &format_args!("broadcast failed"));
        text.record_debug(&names.next().unwrap(), &7);
        text.record_str(&names.next().unwrap(), "server said no");
        assert_eq!(text.finish(), "broadcast failed tx=7 error=server said no");
    }

    /// A record bridged from the `log` crate keeps its real target and loses the fields
    /// that only say where in the dependency's source it was raised.
    #[test]
    fn field_text_names_a_bridged_record_by_its_own_target() {
        use tracing::field::Visit;
        let fields = tracing::field::FieldSet::new(
            &["message", "log.target", "log.module_path", "log.file", "log.line", "retry"],
            tracing::callsite::Identifier(&CALLSITE),
        );
        let mut text = FieldText::default();
        let mut names = fields.iter();
        text.record_debug(&names.next().unwrap(), &format_args!("call 'ping' failed"));
        text.record_str(&names.next().unwrap(), "electrum_client::client");
        text.record_str(&names.next().unwrap(), "electrum_client::client");
        text.record_str(&names.next().unwrap(), "/usr/local/cargo/registry/src/x/client.rs");
        text.record_debug(&names.next().unwrap(), &77u64);
        text.record_debug(&names.next().unwrap(), &1);
        assert_eq!(text.target("log"), "electrum_client::client");
        assert_eq!(text.finish(), "call 'ping' failed retry=1");
        assert_eq!(FieldText::default().target("server::scheduler"), "server::scheduler");
    }

    struct TestCallsite;
    static CALLSITE: TestCallsite = TestCallsite;
    impl tracing::callsite::Callsite for TestCallsite {
        fn set_interest(&self, _: tracing::subscriber::Interest) {}
        fn metadata(&self) -> &tracing::Metadata<'_> {
            unreachable!("the test only needs the callsite's identity")
        }
    }

    #[test]
    fn collected_text_is_one_bounded_line() {
        assert_eq!(clamp("a\nb\tc"), "a b c");
        let long = "x".repeat(TEXT_CAP + 5);
        let out = clamp(&long);
        assert_eq!(out.chars().count(), TEXT_CAP + 1);
        assert!(out.ends_with('…'));
        assert_eq!(repeat_key("wait 270 s, tx 12 of 3"), "wait # s, tx # of #");
    }
}
