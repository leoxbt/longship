//! A source scan whose task dies (vault-and-scan-follow-ups review 6). A ticket that goes
//! without `finish` ends the scan as failed. Tested at the scan registry (`AppState`), which
//! is what the scan route asks; the route itself is covered in `tests/api.rs`.
//!
//! What each half guards, seen by taking `ScanTicket`'s `Drop` out: the requests are still
//! answered with the same words (the wait ends when the ticket's sender goes), but the dead
//! scan stays on the list of running scans. The progress route then says "running" for good
//! and every later request is seated at it and refused: no scan of that vault until restart.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;

use crate::state::{AppState, ChainSettings, ScanSeat};

const STOPPED: &str =
    "the source scan stopped before it could answer — nothing more is known about it; scan again";

#[tokio::test]
async fn a_scan_whose_task_died_answers_every_request_and_leaves_no_scan_running() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(AppState::new(
        store::Store::open(&dir.path().join("a.db"), "pw").unwrap(),
        wallet::Network::Regtest, "tok".into(), ChainSettings::default()));

    let ScanSeat::Runs(ticket) = state.join_or_begin_scan("vault-a", &[1]) else {
        panic!("the first request runs the scan")
    };
    let starter = ticket.wait();
    let ScanSeat::Waits(joined) = state.join_or_begin_scan("vault-a", &[1]) else {
        panic!("a second request while the scan runs waits for it")
    };
    assert!(state.scan_progress("vault-a").running, "the scan is reported as running");

    // The scan's task died: its ticket goes and `finish` was never called.
    drop(ticket);

    // A broken fallback fails here after five seconds; it does not hang the test run.
    for (who, wait) in [("the request that started the scan", starter), ("the request that waited", joined)] {
        let answer = tokio::time::timeout(Duration::from_secs(5), wait.answer()).await
            .unwrap_or_else(|_| panic!("{who} is still waiting"));
        assert_eq!(answer.err(), Some((StatusCode::INTERNAL_SERVER_ERROR, STOPPED.to_string())), "{who}");
    }

    let after = state.scan_progress("vault-a");
    assert!(!after.running, "no scan is left running");
    let last = after.last.expect("how the scan ended is kept");
    assert!(!last.ok, "it ended as failed");
    assert_eq!(last.error.as_deref(), Some(STOPPED));
    assert_eq!(last.utxos, None);
    assert!(matches!(state.join_or_begin_scan("vault-a", &[1]), ScanSeat::Runs(_)),
        "the next request runs a new scan, it is not seated at the dead one");
}
