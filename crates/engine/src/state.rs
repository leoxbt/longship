//! The per-UTXO state machine (spec §4.2) — the safety-critical core of the engine.
//!
//! Every planned transaction moves through these states. Transitions are validated centrally
//! so an illegal move (e.g. broadcast before sign) is impossible. The machine is pure: it
//! decides *whether* a transition is legal; the engine performs the side effects (build PSBT,
//! sign, broadcast) and persists the new state.

use serde::{Deserialize, Serialize};

/// The lifecycle states of a planned transaction. Mirrors the `planned_txs.state` CHECK
/// constraint in the DB (store migrations v9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxState {
    /// Planned, not yet built.
    Queued,
    /// PSBT is being constructed.
    Building,
    /// PSBT built, waiting for the user to sign on the Trezor.
    AwaitingSignature,
    /// Signed; waiting for its scheduled broadcast time.
    Signed,
    /// Broadcast to the network; waiting for its txid to appear in a block.
    Broadcasting,
    /// OUR txid has been seen in a block but has not yet reached the network's required
    /// confirmation depth (audit F4: one confirmation used to be terminal). Still watched
    /// every beat: the depth grows to `confirmed`; a reorg that drops its block moves it
    /// back to `broadcasting` (the signed tx is still valid and is re-sent if it left the
    /// mempool) or to `conflicted` (an input was spent by a different tx in the new chain).
    Confirming,
    /// Confirmed on-chain AT DEPTH. Terminal.
    Confirmed,
    /// A planned input was spent by a DIFFERENT transaction (external spend / RBF
    /// competitor). Our tx WAS broadcast and the competitor may still be unconfirmed,
    /// so the race can resolve either way (audit N5). Loud, user-facing; never silently
    /// treated as confirmed by inference (Fix D). Exits: `confirming`/`confirmed` when OUR
    /// txid gains a block (the scheduler keeps watching conflicted txs and promotes
    /// winners), or deletion via `/plan/reset` with explicit acknowledgment once the
    /// competing spend has confirmed (provably dead; the signed tx is archived first).
    /// There is no path back to `queued`: re-queuing a network-exposed tx would let a
    /// reset erase a transaction that can still win.
    Conflicted,
    /// Something failed (build/broadcast). Can retry or be handled manually.
    Failed,
}

impl TxState {
    /// Every state, for gates that must consider the whole machine (e.g. building a SQL
    /// `IN` list from [`Self::is_network_exposed`]). Adding a state without extending this
    /// array is caught by the `db_round_trip` test; the exhaustive matches in `db_str` and
    /// `is_network_exposed` break the compile first.
    pub const ALL: [TxState; 9] = [
        TxState::Queued,
        TxState::Building,
        TxState::AwaitingSignature,
        TxState::Signed,
        TxState::Broadcasting,
        TxState::Confirming,
        TxState::Confirmed,
        TxState::Conflicted,
        TxState::Failed,
    ];

    /// The DB string for this state (matches the migrations v9 CHECK constraint).
    pub fn db_str(self) -> &'static str {
        match self {
            TxState::Queued => "queued",
            TxState::Building => "building",
            TxState::AwaitingSignature => "awaiting_signature",
            TxState::Signed => "signed",
            TxState::Broadcasting => "broadcasting",
            TxState::Confirming => "confirming",
            TxState::Confirmed => "confirmed",
            TxState::Conflicted => "conflicted",
            TxState::Failed => "failed",
        }
    }

    /// Parse a DB string back into a state.
    pub fn from_db(s: &str) -> Option<Self> {
        Some(match s {
            "queued" => TxState::Queued,
            "building" => TxState::Building,
            "awaiting_signature" => TxState::AwaitingSignature,
            "signed" => TxState::Signed,
            "broadcasting" => TxState::Broadcasting,
            "confirming" => TxState::Confirming,
            "confirmed" => TxState::Confirmed,
            "conflicted" => TxState::Conflicted,
            "failed" => TxState::Failed,
            _ => return None,
        })
    }

    /// Is this a terminal state (no further transitions)?
    pub fn is_terminal(self) -> bool {
        matches!(self, TxState::Confirmed)
    }

    /// Does this STATE imply the transaction was accepted by the network — i.e. did a node
    /// answer "ok" (or a block show it) for its signed form? `broadcasting`, `confirming`,
    /// and `confirmed` obviously; `conflicted` too: it is reachable ONLY from network-exposed
    /// states, so a conflicted tx was sent and can still confirm if its competitor is
    /// evicted (audit N5 — the old reset gate enumerated `broadcasting`/`confirmed` and
    /// silently let `conflicted` fall through, erasing the only copy of a signed tx that
    /// could still win).
    ///
    /// This is the STATE-level half of the exposure question. The ROW-level half is the
    /// durable `planned_txs.exposed_at` marker (post-remediation M1): a row whose signed
    /// bytes were ever handed to a server carries it whatever its state — a server can
    /// accept a tx while answering "error", "unknown" and empty histories, walking the row
    /// `signed → failed` through the strike policy. Route gates that mean "is anything on
    /// the wire?" MUST ask both (`Engine::exposure`), never enumerate states, so the next
    /// state added cannot fall through the same crack. The match is deliberately
    /// exhaustive: a new state forces an explicit decision here.
    pub fn is_network_exposed(self) -> bool {
        match self {
            TxState::Broadcasting
            | TxState::Confirming
            | TxState::Confirmed
            | TxState::Conflicted => true,
            // `failed` is reached ONLY from pre-broadcast states: build/sign errors, or
            // the broadcast-strike path (which CAS-marks rows still `signed` — every
            // accepted send moves to `broadcasting` first, and broadcasting has no
            // failed edge). A `failed` row's signed form was never ACKNOWLEDGED by a node —
            // but it may have been handed over: that is what `exposed_at` records.
            TxState::Queued
            | TxState::Building
            | TxState::AwaitingSignature
            | TxState::Signed
            | TxState::Failed => false,
        }
    }

    /// Is `next` a legal transition from `self`?
    ///
    /// The transition graph (spec §4.2):
    /// ```text
    /// queued → building → awaiting_signature → signed → broadcasting → confirming → confirmed
    ///   ^          │              │                     │                  │
    ///   │          └── failed ────┴── (retry) ──────────┘                  │
    ///   └── (on-device reject / rebuild) ◄── awaiting_signature            │
    /// building → queued (crash-orphaned build recovery — a build never broadcasts)
    /// failed → queued (retry of a never-sent failure: build/sign error)
    /// failed → signed (retry of an EXPOSED failure: the same signed bytes are re-sent —
    ///                  a row-level edge, see below)
    /// broadcasting → confirmed (first sighting already at the required depth)
    /// broadcasting → conflicted (foreign spender seen) → confirming/confirmed (OUR txid won)
    /// confirming → broadcasting (REORG: its block dropped out; the signed tx is still valid)
    /// confirming → conflicted (REORG + an input spent by a different tx in the new chain)
    /// any PRE-BROADCAST active state → failed (error); confirmed is terminal.
    ///
    /// A network-exposed state (broadcasting/confirming/conflicted) NEVER leaves the
    /// exposed set except by confirming or conflicting: the signed tx was accepted by a
    /// node and can still confirm, so no edge may demote its record back to an erasable
    /// state (audit N5/N7 — `broadcasting → failed` was legal but had no production caller,
    /// and was exactly the demotion the N7 build-error path abused).
    /// ```
    ///
    /// **Row-level edges** (not in this graph — gated on the row's `exposed_at` marker, see
    /// [`Self::is_network_exposed`], and taken only by the named engine methods):
    ///
    /// ```text
    /// any pre-broadcast state → confirming/confirmed   (Engine::record_confirmation)
    /// failed → signed                                   (Engine::retry)
    /// ```
    ///
    /// A row whose signed bytes were handed to a server can sit in ANY pre-broadcast state
    /// afterwards — `signed` between strikes, `failed` after the strike-out, and before
    /// audit F06 `queued`/`building`/`awaiting_signature` after a retry — while the server
    /// relays those bytes. OUR txid in a verified block is the truth whatever the row says,
    /// so the promotion is legal from every one of those states, but ONLY for a row that
    /// carries the marker: the pure machine never admits `queued → confirmed`, because for
    /// a never-sent row that edge would be the Fix-D false positive (a confirmation nobody
    /// matched to our bytes). `failed → signed` is likewise the retry of an exposed failure
    /// (F06): the bytes are on the wire, so the retry re-sends THEM rather than rebuilding
    /// and re-signing over a transaction the network may still hold.
    pub fn can_transition_to(self, next: TxState) -> bool {
        use TxState::*;
        matches!(
            (self, next),
            // Happy path forward.
            (Queued, Building)
                | (Building, AwaitingSignature)
                | (AwaitingSignature, Signed)
                | (Signed, Broadcasting)
                | (Broadcasting, Confirming)
                | (Confirming, Confirmed)
            // First sighting already at (or beyond) the required depth — regtest's depth of
            // 1, or a tx first noticed after several blocks — skips the intermediate state.
                | (Broadcasting, Confirmed)
            // Double-spend detected while broadcasting: input consumed by a foreign tx.
                | (Broadcasting, Conflicted)
            // REORG (audit F4, design §5 "reorg → re-queued"): the block that held our tx is
            // no longer in the chain. The signature is still valid — the tx goes back to the
            // watched `broadcasting` state, where the scheduler re-sends the SAME signed hex
            // if it left the mempool. Never to `queued`: a rebuild would re-sign over a tx
            // the network may still hold, and reset could then erase it.
                | (Confirming, Broadcasting)
            // REORG where the new chain (or mempool) spends one of our inputs elsewhere.
                | (Confirming, Conflicted)
            // On-device reject: back to queued (re-plan its window).
                | (AwaitingSignature, Queued)
            // Crash-orphaned build: a build never broadcasts, so reverting is always safe.
                | (Building, Queued)
            // Failures from PRE-BROADCAST active states only. Broadcasting has no failed
            // edge: an accepted tx can still confirm, and demoting its record to an
            // erasable state is how signatures and broadcast history get destroyed.
            // (The broadcast-strike path fails `signed` rows via mark_failed's CAS —
            // a strike means the send was never accepted.)
                | (Building, Failed)
                | (AwaitingSignature, Failed)
                | (Signed, Failed)
            // Retry from failed: re-enter the queue (a never-sent failure). An EXPOSED
            // failure's retry (`failed → signed`) and the promotion of an exposed row the
            // strike policy gave up on (`failed → confirming/confirmed`, post-remediation
            // M1 — and since audit F06 from every pre-broadcast state) are row-level edges
            // gated on `exposed_at`, documented above; they are deliberately NOT state
            // edges, so nothing but the marker-checking engine methods can take them.
                | (Failed, Queued)
            // Conflict won: OUR stored txid gained a block after all (competitor evicted).
            // Only the txid-matched confirm pass takes these edges — never inference from
            // the input set (Fix D), and never the manual confirm route. There is NO
            // conflicted → queued edge: a conflicted tx is network-exposed and can still
            // confirm, so re-queuing it would hand its identity (and its inputs, and its
            // destination addresses) to a rebuild while the original is live (audit N5).
            // Exit for a LOST race (competitor confirmed): /plan/reset with explicit
            // acknowledgment, which archives the signed tx before deleting the row.
                | (Conflicted, Confirming)
                | (Conflicted, Confirmed)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path_is_legal() {
        let path = [
            TxState::Queued,
            TxState::Building,
            TxState::AwaitingSignature,
            TxState::Signed,
            TxState::Broadcasting,
            TxState::Confirming,
            TxState::Confirmed,
        ];
        for w in path.windows(2) {
            assert!(w[0].can_transition_to(w[1]), "{:?} -> {:?} should be legal", w[0], w[1]);
        }
        // Depth reached on the first sighting (regtest, or a late first look) skips ahead.
        assert!(TxState::Broadcasting.can_transition_to(TxState::Confirmed));
    }

    #[test]
    fn cannot_skip_states() {
        assert!(!TxState::Queued.can_transition_to(TxState::Broadcasting));
        assert!(!TxState::Queued.can_transition_to(TxState::Signed));
        assert!(!TxState::AwaitingSignature.can_transition_to(TxState::Broadcasting));
        assert!(!TxState::Signed.can_transition_to(TxState::Confirmed));
        assert!(!TxState::Signed.can_transition_to(TxState::Confirming));
    }

    #[test]
    fn confirmed_is_terminal() {
        assert!(TxState::Confirmed.is_terminal());
        for &s in &[TxState::Queued, TxState::Broadcasting, TxState::Confirming, TxState::Failed] {
            assert!(!TxState::Confirmed.can_transition_to(s), "confirmed is terminal");
        }
    }

    #[test]
    fn reject_and_retry_paths() {
        assert!(TxState::AwaitingSignature.can_transition_to(TxState::Queued)); // on-device reject
        assert!(TxState::Failed.can_transition_to(TxState::Queued));            // retry
        assert!(TxState::Building.can_transition_to(TxState::Queued));          // crash-orphaned build
        // Once ACCEPTED by the network there is no way back to an erasable state: an
        // exposed tx can only confirm or conflict (audit N5/N7 — the old
        // broadcasting → failed edge was the demotion the build-error path abused).
        assert!(!TxState::Broadcasting.can_transition_to(TxState::Failed));
        assert!(!TxState::Broadcasting.can_transition_to(TxState::Queued));
        assert!(!TxState::Broadcasting.can_transition_to(TxState::Signed));
    }

    #[test]
    fn db_round_trip() {
        for s in TxState::ALL {
            assert_eq!(TxState::from_db(s.db_str()), Some(s));
        }
        assert_eq!(TxState::from_db("bogus"), None);
        // ALL really is all: every state that parses from the DB is in ALL.
        for s in ["queued", "building", "awaiting_signature", "signed", "broadcasting",
                  "confirming", "confirmed", "conflicted", "failed"] {
            assert!(TxState::ALL.contains(&TxState::from_db(s).unwrap()));
        }
    }

    /// Post-remediation M1 / audit F06: a `failed` row is not necessarily un-sent — its
    /// signed bytes may have been relayed by a server that claimed failure — and neither is
    /// any other pre-broadcast state a row can reach afterwards. The promotion of such a
    /// row by a verified block, and the re-send retry of an exposed failure, are ROW-level
    /// edges gated on `exposed_at` (`Engine::record_confirmation` / `Engine::retry`), not
    /// state edges: the pure machine admits no edge from a pre-broadcast state into the
    /// exposed set except `signed → broadcasting`, so a never-sent row can never be
    /// "confirmed" by inference (Fix D).
    #[test]
    fn pre_broadcast_states_enter_the_exposed_set_only_by_broadcasting() {
        for s in [TxState::Queued, TxState::Building, TxState::AwaitingSignature,
                  TxState::Signed, TxState::Failed] {
            assert!(!s.can_transition_to(TxState::Confirming), "{s:?} -> confirming is a row-level edge, not a state edge");
            assert!(!s.can_transition_to(TxState::Confirmed), "{s:?} -> confirmed is a row-level edge, not a state edge");
            assert!(!s.can_transition_to(TxState::Conflicted), "{s:?} -> conflicted must be illegal");
            assert!(!s.is_network_exposed(), "state-level: the row marker decides");
        }
        assert!(TxState::Signed.can_transition_to(TxState::Broadcasting), "the one state edge into the exposed set");
        assert!(TxState::Failed.can_transition_to(TxState::Queued), "retry of a never-sent failure stays legal");
        assert!(!TxState::Failed.can_transition_to(TxState::Broadcasting));
        assert!(!TxState::Failed.can_transition_to(TxState::Signed), "the exposed re-send retry is a row-level edge");
    }

    #[test]
    fn conflicted_paths() {
        // Detected while broadcasting; still watched — OUR txid confirming wins the race,
        // landing in confirming (below depth) or confirmed (at depth).
        assert!(TxState::Broadcasting.can_transition_to(TxState::Conflicted));
        assert!(TxState::Conflicted.can_transition_to(TxState::Confirming));
        assert!(TxState::Conflicted.can_transition_to(TxState::Confirmed));
        assert!(!TxState::Conflicted.is_terminal());
        // NO path back into the pipeline: the tx was broadcast and can still confirm, so
        // re-queuing (then resetting) would erase a transaction the network still holds
        // (audit N5). The only exit for a lost race is the acknowledged reset/release.
        assert!(!TxState::Conflicted.can_transition_to(TxState::Queued));
        assert!(!TxState::Conflicted.can_transition_to(TxState::Failed));
        assert!(!TxState::Conflicted.can_transition_to(TxState::Signed));
        assert!(!TxState::Conflicted.can_transition_to(TxState::Broadcasting));
    }

    /// Audit F4: a tx below the required depth is `confirming` — watched, network-exposed,
    /// and NOT terminal. A reorg sends it back to `broadcasting` (re-broadcastable, still
    /// signed) or to `conflicted`; never to an erasable pre-broadcast state.
    #[test]
    fn confirming_is_watched_reorgable_and_never_erasable() {
        assert!(TxState::Broadcasting.can_transition_to(TxState::Confirming));
        assert!(TxState::Confirming.can_transition_to(TxState::Confirmed));
        assert!(TxState::Confirming.can_transition_to(TxState::Broadcasting), "reorg: still valid");
        assert!(TxState::Confirming.can_transition_to(TxState::Conflicted), "reorg: input spent elsewhere");
        assert!(!TxState::Confirming.is_terminal());
        assert!(TxState::Confirming.is_network_exposed());
        for s in [TxState::Queued, TxState::Building, TxState::AwaitingSignature,
                  TxState::Signed, TxState::Failed] {
            assert!(!TxState::Confirming.can_transition_to(s), "confirming -> {s:?} must be illegal");
        }
    }

    #[test]
    fn network_exposure_is_a_predicate_not_an_enumeration() {
        // The question route gates mean: "was this tx's signed form ever on the wire?"
        // Everything reachable only after a successful broadcast answers yes — including
        // conflicted, the state the old reset gate forgot (audit N5), and confirming.
        let exposed: Vec<TxState> = TxState::ALL
            .into_iter()
            .filter(|s| s.is_network_exposed())
            .collect();
        assert_eq!(
            exposed,
            vec![TxState::Broadcasting, TxState::Confirming, TxState::Confirmed, TxState::Conflicted]
        );
        // Pre-broadcast states are resettable.
        for s in [TxState::Queued, TxState::Building, TxState::AwaitingSignature,
                  TxState::Signed, TxState::Failed] {
            assert!(!s.is_network_exposed(), "{s:?} never had an accepted broadcast");
        }
    }
}
