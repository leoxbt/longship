//! `shift_windows` — maintenance tool: re-schedule the broadcast windows of all `signed`
//! planned txs to fresh, staggered times.
//!
//! Use case (regtest/demo, and the expired-window open item): txs whose `[not_before,
//! not_after]` window has fully passed while still `signed` are skipped by the scheduler
//! (`engine.expired_signed`). Rather than regenerate the whole plan, this shifts each signed
//! tx to a new window starting `START_OFFSET_SECS` from now and spaced `SPACING_SECS` apart,
//! preserving the plan's relative ordering (by `seq`).
//!
//! Usage:
//!   LONGSHIP_PASSPHRASE=… cargo run -p store --bin shift_windows -- \
//!       --db data/longship.db [--start-offset-secs 60] [--spacing-secs 90] [--window-secs 90] \
//!       [--state signed]
//!
//! `--state` selects which txs to shift (default `signed`; use `awaiting_signature` to compress
//! a plan's schedule *before* batch-signing, or `any` for both).
//!
//! Deliberately DETERMINISTIC (fixed spacing, plan order) — this is the regtest/maintenance
//! knob with explicit values. The production path is `POST /plan/reschedule` (random
//! exponential gaps, shuffled order — audit F6), and a running scheduler re-anchors a
//! fallen-behind schedule on its own (D44); do not point real-network users here.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, Transaction, TransactionBehavior};

/// One tx after the shift, for reporting.
struct Shifted {
    id: i64,
    seq: i64,
    not_before: i64,
    not_after: i64,
}

/// All three timing knobs must be strictly positive: zero/negative values would produce an
/// inverted (`not_after < not_before`) or already-expired window, recreating the exact
/// stuck state this tool exists to fix.
fn validate_timing(start_offset: i64, spacing: i64, window: i64) -> Result<(), String> {
    for (name, v) in [
        ("--start-offset-secs", start_offset),
        ("--spacing-secs", spacing),
        ("--window-secs", window),
    ] {
        if v <= 0 {
            return Err(format!("{name} must be a positive number of seconds, got {v}"));
        }
    }
    Ok(())
}

/// Select the matching txs of the latest plan and rewrite their windows, all inside one
/// IMMEDIATE transaction: the write lock is taken at BEGIN, so no other connection can
/// transition a tx between the SELECT and the UPDATE, and a crash mid-shift can't leave
/// half-shifted windows. The UPDATE still repeats the state filter (and touches
/// `updated_at`) so a row is only ever rewritten in the state it was selected in.
fn shift_windows(
    conn: &Connection,
    state_filter: &str,
    first_start: i64,
    spacing: i64,
    window: i64,
) -> rusqlite::Result<Vec<Shifted>> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let sql = format!(
        "SELECT id, seq FROM planned_txs
         WHERE plan_id = (SELECT id FROM plans ORDER BY id DESC LIMIT 1)
           {state_filter}
         ORDER BY seq ASC"
    );
    let rows: Vec<(i64, i64)> = tx
        .prepare(&sql)?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;

    let update = format!(
        "UPDATE planned_txs
         SET not_before = ?1, not_after = ?2, updated_at = strftime('%s','now')
         WHERE id = ?3 {state_filter}"
    );
    let mut shifted = Vec::with_capacity(rows.len());
    for (i, (id, seq)) in rows.iter().enumerate() {
        let nb = first_start + i as i64 * spacing;
        let na = nb + window;
        let changed = tx.execute(&update, rusqlite::params![nb, na, id])?;
        if changed == 1 {
            shifted.push(Shifted { id: *id, seq: *seq, not_before: nb, not_after: na });
        }
    }
    tx.commit()?;
    Ok(shifted)
}

fn main() {
    let mut db = PathBuf::from("data/longship.db");
    let mut start_offset: i64 = 60;
    let mut spacing: i64 = 90;
    let mut window: i64 = 90;
    let mut state = "signed".to_string();

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--db" => db = PathBuf::from(args.next().expect("--db value")),
            "--start-offset-secs" => {
                start_offset = args.next().expect("--start-offset-secs value").parse().unwrap()
            }
            "--spacing-secs" => spacing = args.next().expect("--spacing-secs value").parse().unwrap(),
            "--window-secs" => window = args.next().expect("--window-secs value").parse().unwrap(),
            "--state" => state = args.next().expect("--state value"),
            other => {
                eprintln!("unknown arg: {other}");
                std::process::exit(2);
            }
        }
    }
    if let Err(e) = validate_timing(start_offset, spacing, window) {
        eprintln!("{e}");
        std::process::exit(2);
    }
    let state_filter = match state.as_str() {
        "signed" => "AND state = 'signed'".to_string(),
        "awaiting_signature" => "AND state = 'awaiting_signature'".to_string(),
        "any" => "AND state IN ('signed','awaiting_signature')".to_string(),
        other => {
            eprintln!("--state must be signed|awaiting_signature|any, got '{other}'");
            std::process::exit(2);
        }
    };

    // Passphrase: env var if set, else prompt on the terminal — NEVER a silent empty
    // default (an empty passphrase "open" is really a wrong-key error against a real vault,
    // and would silently create an empty vault if the path were wrong).
    let passphrase = match std::env::var("LONGSHIP_PASSPHRASE") {
        Ok(p) => p,
        Err(_) => {
            eprint!("vault passphrase: ");
            let mut line = String::new();
            std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line)
                .expect("read passphrase");
            line.trim_end().to_string()
        }
    };
    if passphrase.is_empty() {
        eprintln!("empty passphrase refused (set LONGSHIP_PASSPHRASE or type one at the prompt)");
        std::process::exit(2);
    }
    // Select + update run in one IMMEDIATE transaction (atomic batch — a crash mid-shift
    // can't leave half-shifted windows, and no other writer can slip between the SELECT and
    // the UPDATE). Engine *state* races with the server are blocked at the engine itself
    // (CAS transitions); there is deliberately no "server is running" file check because
    // SQLite's locks only show active transactions, not idle holders — a check would be
    // theater. Stop the server for planned maintenance.
    let store = match store::Store::open(&db, &passphrase) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("open {}: {e}", db.display());
            std::process::exit(1);
        }
    };

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let first_start = now + start_offset;

    let shifted = shift_windows(store.conn(), &state_filter, first_start, spacing, window)
        .expect("shift windows");

    if shifted.is_empty() {
        println!("no '{state}' txs on the latest plan — nothing to shift");
        return;
    }

    println!(
        "shifted {} '{state}' txs: first window opens in {}s, spacing {}s, window {}s",
        shifted.len(),
        start_offset,
        spacing,
        window
    );
    for s in &shifted {
        println!(
            "  tx #{} (seq {}): window {}..{} (opens at {})",
            s.id,
            s.seq,
            s.not_before,
            s.not_after,
            chrono_like(s.not_before)
        );
    }
    println!("done. A running scheduler broadcasts each as its window opens (or POST /api/engine/tick sends one due tx per call).");
}

/// Minimal unix→HH:MM:SS local render without pulling in a time crate (regtest tool only).
fn chrono_like(ts: i64) -> String {
    let secs = ts % 86400;
    format!("{:02}:{:02}:{:02} UTC", secs / 3600, (secs % 3600) / 60, secs % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timing_rejects_zero_and_negative() {
        assert!(validate_timing(60, 90, 90).is_ok());
        assert!(validate_timing(0, 90, 90).is_err());
        assert!(validate_timing(60, -1, 90).is_err());
        assert!(validate_timing(60, 90, 0).is_err(), "zero window inverts to not_after == not_before");
        assert!(validate_timing(1, 1, 1).is_ok());
    }

    /// The shift rewrites only txs in the selected state, staggers windows in seq order,
    /// and touches `updated_at`; rows in other states keep their old window untouched.
    #[test]
    fn shift_respects_state_filter_and_touches_updated_at() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("shift.db");
        let store = store::Store::open(&db, "pw").unwrap();
        let conn = store.conn();
        conn.execute("INSERT INTO plans (id, dial) VALUES (1, 5)", []).unwrap();
        for (id, seq, state) in [(1, 0, "signed"), (2, 1, "confirmed"), (3, 2, "signed")] {
            conn.execute(
                "INSERT INTO planned_txs (id, plan_id, seq, spec, state,
                                          not_before, not_after, updated_at)
                 VALUES (?1, 1, ?2, '{}', ?3, 100, 200, 1000)",
                rusqlite::params![id, seq, state],
            )
            .unwrap();
        }

        let shifted =
            shift_windows(conn, "AND state = 'signed'", 5_000, 90, 60).unwrap();
        assert_eq!(shifted.len(), 2);
        assert_eq!((shifted[0].id, shifted[0].not_before, shifted[0].not_after), (1, 5_000, 5_060));
        assert_eq!((shifted[1].id, shifted[1].not_before, shifted[1].not_after), (3, 5_090, 5_150));

        let (nb, na, up): (i64, i64, i64) = conn
            .query_row(
                "SELECT not_before, not_after, updated_at FROM planned_txs WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((nb, na), (5_000, 5_060));
        assert!(up > 1000, "updated_at must be touched by the shift (got {up})");

        // The confirmed tx keeps its original window and timestamp.
        let (nb, na, up): (i64, i64, i64) = conn
            .query_row(
                "SELECT not_before, not_after, updated_at FROM planned_txs WHERE id = 2",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((nb, na, up), (100, 200, 1000));
    }
}
