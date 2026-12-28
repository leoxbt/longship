//! API route handlers (spec §4.6). Each handler is thin: it validates input, calls the
//! appropriate crate(s), and returns JSON. Business logic lives in the crates, not here.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};

use engine::Engine;
use planner::{Dial, FeeContext};
use wallet::{DescriptorSet, ScriptType, WatchWallet};

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

// ---------- shared JSON types ----------

#[derive(Serialize)]
pub struct Health {
    pub status: &'static str,
    pub network: String,
    /// `--docker`: a page whose token no longer works then names the command for a new link.
    pub docker: bool,
}

#[derive(Deserialize)]
pub struct ImportXpubReq {
    pub xpub: String,
    /// Required: which script type this wallet uses — `wpkh` (Native SegWit), `pkh` (Legacy),
    /// `sh-wpkh` (Nested SegWit), `tr` (Taproot) — or `all` (source only) to create every
    /// type so funds on an old wallet's other script types aren't silently missed.
    /// Missing/empty → 400; `all` for the destination → 400 (outputs derive from one type).
    pub script_type: Option<String>,
    pub label: Option<String>,
    /// Optional: the master key fingerprint (8 hex chars, e.g. from the signer). When provided,
    /// descriptors embed the `[fingerprint/path]` origin so PSBTs carry full derivation paths —
    /// required for hardware signers (Trezor) to recognize and sign for their own keys.
    pub fingerprint: Option<String>,
    /// Decision #14 (D74): the hardened account index (`m/purpose'/coin'/ACCOUNT'`). Paste:
    /// the key's own account is recorded; when given, it must match the key (refused naming
    /// both otherwise). Server-USB: the account to fetch from the device (default 0).
    pub account: Option<u32>,
    /// Decision #14, server-USB source import only: discover EVERY account per script type
    /// from the device — account 0, 1, 2 … until the first with no history (BIP44 account
    /// discovery, gap 1) or [`ACCOUNT_CAP`] — instead of the one `account`. The whole-wallet
    /// import. Default false, so the pre-R10 request shape still means account 0.
    #[serde(default)]
    pub discover_accounts: bool,
}

/// Decision #14: the hard ceiling of the whole-wallet account discovery, per script type.
/// The stop rule (first account with no history) is what ends a scan in practice; the cap
/// bounds a lying server that reports history everywhere. Gapped accounts created by other
/// software (never by Trezor Suite) are reached through the *specific* import instead.
pub const ACCOUNT_CAP: u32 = 20;

/// The address gap the discovery probe scans each account with (both chains): the BIP44
/// standard of 20, the same the xpub explorer defaults to. "No history within the gap" is
/// what "an unused account" means to every restore, so it is what the stop rule means here.
const DISCOVERY_ADDRESS_GAP: u32 = 20;

/// What the whole-wallet discovery did for one script type (decision #14): the accounts
/// it imported, where it stopped, and the cap — the result line says exactly this.
#[derive(Serialize, Clone, Debug)]
pub struct AccountDiscovery {
    pub script_type: String,
    /// Account indices imported, ascending (empty = no history on account 0).
    pub imported: Vec<u32>,
    /// The first account with no history — where the scan stopped. `None` = the cap was
    /// reached with every account used (nothing above it was looked at).
    pub stopped_at: Option<u32>,
    pub cap: u32,
    /// No script type had history on ANY account: account 0 of every requested type was
    /// imported instead (the pre-R10 shape), so the Sync step can re-scan a server that
    /// answered nothing — the result says so rather than importing an empty wallet set.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub empty_fallback: bool,
}

#[derive(Serialize)]
pub struct ImportResp {
    pub wallet_id: i64,
    pub role: String,
    pub descriptors: usize,
    /// How many previously-active wallet rows this import superseded (F1: an import
    /// REPLACES the role's wallet — only one active set per role exists at a time).
    /// 0 on a first import.
    pub replaced: usize,
    /// The descriptors actually captured (Trezor path only): script type, account xpub, and the
    /// master fingerprint used for the key-origin. Lets the UI fill its fields and the user
    /// verify what was imported. Empty for the pasted-xpub path.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub captured: Vec<CapturedDescriptor>,
    /// The pasted key's own account (pasted-xpub path only), read from the key, never from
    /// the request: the page shows it back instead of asking for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<u32>,
    /// The derivation path of that account (pasted-xpub path only). With `script_type: "all"`
    /// it is the first type's path; each stored row keeps its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Set when source and destination share a master fingerprint (another account of one
    /// seed, or a shared cosigner's seed) — allowed, but it does NOT escape a compromised
    /// seed, so the UI must warn.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    /// Set when the imported DESTINATION is Taproot (key exposure, decision 19): accepted,
    /// with what Taproot shows. Apart from `warning` because the page asks with these words
    /// before it imports and does not say them twice; another caller reads them here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub taproot_warning: Option<&'static str>,
    /// Decision #14: per script type, what the server-side whole-wallet account discovery
    /// found and where it stopped (server-USB `discover_accounts` only; the browser path
    /// composes the same line from its own rounds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery: Option<Vec<AccountDiscovery>>,
    /// Decision #16: what a multisig destination import persisted — the canonical policy,
    /// its cosigners, and the first receive addresses to compare with the coordinator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub multisig: Option<MultisigSummary>,
}

/// The multisig destination as imported (decision #16).
#[derive(Serialize, Clone, Debug)]
pub struct MultisigSummary {
    /// `k` and `n`, and the `k-of-n` label.
    pub threshold: usize,
    pub n: usize,
    pub label: String,
    /// The canonical stored descriptor (cosigners sorted, origins kept, checksum).
    pub descriptor: String,
    pub cosigners: Vec<CosignerSummary>,
    /// Receive addresses at external index 0, 1, 2 — derived offline, never queried, not
    /// handed out: the user compares them with the coordinator's receive tab and (via
    /// the verify route) with the Trezor screen.
    pub first_addresses: Vec<String>,
}

/// One cosigner of an imported policy, as the UI lists it.
#[derive(Serialize, Clone, Debug)]
pub struct CosignerSummary {
    /// Position in the canonical (sorted) order, 1-based.
    pub position: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<u32>,
    /// The full cosigner xpub — watch-only material the user pasted or the device showed.
    pub xpub: String,
}

/// One descriptor captured from the device, returned so the UI can show/verify it.
#[derive(Serialize, Clone, Debug)]
pub struct CapturedDescriptor {
    pub script_type: String,
    /// The hardened account index (decision #14) and the full path the key was fetched at.
    pub account: u32,
    pub path: String,
    pub xpub: String,
    pub fingerprint: String,
    pub descriptor: String,
}

/// A persisted wallet row, as listed by `GET /wallets`.
#[derive(Serialize)]
pub struct WalletRow {
    pub id: i64,
    pub role: String,
    pub label: Option<String>,
    pub descriptor: String,
    pub script_type: String,
    /// Decision #14: the hardened account index this row's key sits at, and its full
    /// derivation path (`m/purpose'/coin'/account'`) for display and audit.
    pub account: u32,
    pub path: String,
    pub source: String,
    /// The device family it was imported from, one of [`DEVICE_FAMILIES`]. `None` = a pasted
    /// key, a multisig descriptor, or an import from before the vault recorded it.
    pub device: Option<String>,
    /// Whether this row belongs to the role's ACTIVE set (F1). Superseded imports stay in
    /// the vault as history (`active = false`) but are never scanned, planned, or paid.
    pub active: bool,
}

#[derive(Serialize)]
pub struct UtxoJson {
    pub outpoint: String,
    pub amount_sats: u64,
    pub address: String,
    pub is_change: bool,
    pub confirmations: u32,
    /// Whether the active plan has claimed this UTXO (still unspent on-chain until broadcast).
    pub planned: bool,
    /// Height of the block that confirmed this output. `None` = unconfirmed.
    pub confirmed_height: Option<i64>,
    /// Unix time of the confirming block's header — the ON-CHAIN received time (never the
    /// store row's created_at, which is insertion time). `None` = unconfirmed.
    pub confirmed_at_ts: Option<i64>,
    /// Distinct on-chain transactions touching this UTXO's address (funding AND spending,
    /// mempool included), from electrum `get_history` at the last sync. `None` = history
    /// unknown (query failed or never ran) — the UI degrades to the live-coin count.
    pub address_history_count: Option<i64>,
    /// How many currently-live synced UTXOs sit on this same address (this one included).
    /// The coins of one address that a plan moves leave together in one send (ADR 0001).
    pub coins_on_address: i64,
    /// Key exposure: `true` = Key visible, `false` = Key hidden, `None` = Not known (no scan
    /// has checked this coin; the next one does).
    pub key_visible: Option<bool>,
    /// Decision #14: the source wallet ROW this coin belongs to — its id (what
    /// `plan/generate`'s `source_wallet_ids` scopes on), script type and account index.
    pub wallet_id: i64,
    pub script_type: String,
    pub account: u32,
}

#[derive(Deserialize)]
pub struct PlanReq {
    pub dial: u8,
    /// Optional fee budget cap. Accepted for forward-compat; enforced by the planner in a
    /// later pass (currently the planner estimates fees from the market rate).
    #[allow(dead_code)]
    pub fee_budget_sats: Option<u64>,
    /// Optional: plan over ONLY these source-wallet outpoints. When absent, all unspent UTXOs
    /// are planned. A selection that splits an address is planned as given: no coin is added,
    /// and the plan's notes name the ones left on it (key-exposure decision 12). Privacy note: hand-picking inputs can re-link clusters — the UI shows a
    /// warning when a selection is active.
    pub selected_outpoints: Option<Vec<String>>,
    /// Optional manual fee-rate range (sat/vB); overrides the live market estimate center.
    /// The planner still applies its ±25% jitter INSIDE the band around the range midpoint.
    pub fee_range_sat_per_vb: Option<(f64, f64)>,
    /// Decision #14: plan over ONLY the coins of these ACTIVE source wallet rows (ids from
    /// `GET /wallets`) — one plan for the whole wallet (absent = every active row), or a
    /// single account, completed before the next account's plan. A superseded or
    /// destination id is a 400. Combines with `selected_outpoints` (intersection).
    pub source_wallet_ids: Option<Vec<i64>>,
    /// Decision #13: move coins WHOLE — one output per transaction to one fresh address
    /// (minus its fee), no amount splitting. Default false (the 1–4 output split).
    #[serde(default)]
    pub whole_coins: bool,
    /// D109 (decision #18): the smallest output of a split coin, in sats — a coin under
    /// twice it moves whole. Absent = `FeeContext::DEFAULT_MIN_OUTPUT_SATS` (0.0005 BTC);
    /// 546 (the dust limit) to 10 000 000 (0.1 BTC).
    pub min_output_sats: Option<u64>,
    /// "Send key-visible coins first" (key-exposure decisions 13 and 14): the sends that hold a
    /// Key visible or Not known coin leave before the rest. Default false: one full shuffle.
    #[serde(default)]
    pub key_visible_first: bool,
}

/// D109: the smallest output a request asked for, or the default; outside 546 sats–0.1 BTC
/// it is a 400.
fn resolve_min_output(asked: Option<u64>) -> ApiResult<u64> {
    let (lo, hi) = FeeContext::MIN_OUTPUT_SATS_RANGE;
    match asked {
        None => Ok(FeeContext::DEFAULT_MIN_OUTPUT_SATS),
        Some(v) if (lo..=hi).contains(&v) => Ok(v),
        Some(v) => Err(ApiError::bad_request(format!(
            "min_output_sats must be from {lo} (the dust limit) to {hi} sats (0.1 BTC); got {v}"))),
    }
}

/// D65/D68: the skipped-coin summary on a generate response / a preview entry — the totals
/// plus the per-reason breakdown with outpoints, so a caller never has to guess why a coin
/// stayed behind.
#[derive(Serialize)]
pub struct SkippedCoinsResp {
    /// Every coin the planner skipped, for either reason below. `not_selected` is apart: those
    /// coins were never asked for.
    pub count: usize,
    pub sats: u64,
    /// D65: too small to keep 80% of themselves at this fee rate.
    pub uneconomical: SkippedReasonResp,
    /// D68: zero confirmations — set aside, plannable once mined.
    pub unconfirmed: SkippedReasonResp,
    /// Coins outside the request that sit on an address this plan spends from. Absent when
    /// there are none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_selected: Option<SkippedReasonResp>,
}

/// One reason's share of the skipped coins.
#[derive(Serialize)]
pub struct SkippedReasonResp {
    pub count: usize,
    pub sats: u64,
    pub outpoints: Vec<String>,
    /// Those that sit on an address this plan spends from.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub on_planned_address: Vec<String>,
}

impl From<store::SkippedCoins> for SkippedCoinsResp {
    fn from(skipped: store::SkippedCoins) -> Self {
        let reason = |g: store::SkippedGroup| SkippedReasonResp {
            count: g.outpoints.len(), sats: g.sats, outpoints: g.outpoints, on_planned_address: g.on_planned_address,
        };
        let (uneconomical, unconfirmed) = (reason(skipped.uneconomical), reason(skipped.unconfirmed));
        SkippedCoinsResp {
            count: uneconomical.count + unconfirmed.count,
            sats: uneconomical.sats + unconfirmed.sats,
            uneconomical,
            unconfirmed,
            not_selected: Some(reason(skipped.not_selected)).filter(|g| g.count > 0),
        }
    }
}

/// The coins a plan leaves behind, by reason, and which of them sit on an address it spends
/// from. `utxos` are the coins the planner was given, `others` the unspent ones it was not.
fn coins_left_behind(
    plan: &planner::MigrationPlan,
    skipped: &planner::SkippedCoins,
    utxos: &[planner::InputUtxo],
    others: &[planner::InputUtxo],
) -> store::SkippedCoins {
    let address_of: std::collections::HashMap<&str, &str> = utxos.iter().chain(others)
        .filter_map(|u| Some((u.outpoint.as_str(), u.address.as_deref()?))).collect();
    let spent_from: std::collections::HashSet<&str> = plan.txs.iter().flat_map(|t| &t.inputs)
        .filter_map(|o| address_of.get(o.as_str()).copied()).collect();
    let on_planned = |o: &str| address_of.get(o).is_some_and(|a| spent_from.contains(a));
    let group = |r: planner::SkipReason| {
        let s = skipped.with_reason(r);
        store::SkippedGroup {
            sats: s.sats(),
            on_planned_address: s.outpoints().into_iter().filter(|o| on_planned(o)).collect(),
            outpoints: s.outpoints(),
        }
    };
    let not_selected: Vec<&planner::InputUtxo> = others.iter().filter(|u| on_planned(&u.outpoint)).collect();
    store::SkippedCoins {
        uneconomical: group(planner::SkipReason::Uneconomical),
        unconfirmed: group(planner::SkipReason::Unconfirmed),
        not_selected: store::SkippedGroup {
            sats: not_selected.iter().map(|u| u.amount_sats).sum(),
            outpoints: not_selected.iter().map(|u| u.outpoint.clone()).collect(),
            on_planned_address: Vec::new(),
        },
    }
}

/// The facts behind "Notes on this plan" ([`store::PlanNotes`]) as the plan endpoints answer
/// them. A plan made before v17 has none: its sources are "unknown" and the rest is empty.
#[derive(Serialize)]
pub struct PlanNotesResp {
    /// P2.5: where the fee center came from — "live" (node estimate), "live-clamped" (node
    /// estimate exceeded the automatic ceiling and was capped there — a hostile or broken
    /// server may be inflating rates; audit N10), "override" (the user's manual range), or
    /// "fallback" (5 sat/vB default because the node had nothing; regtest/testnet only —
    /// mainnet errors instead). A fallback plan risks stuck txs inside bounded windows;
    /// the UI warns. "unknown" for a plan made before v17.
    pub fee_source: String,
    /// The sat/vB center actually used (context for the fee_source warning).
    pub fee_sat_per_vb: f64,
    /// Why the plan did NOT use a live estimate, when `fee_source` is "fallback": the
    /// server answered a rate below the 0.1 sat/vB minimum relay (D107), or the estimate
    /// call failed (named).
    /// Honesty for the UI (regtest e2e F7: "unavailable" when the server actually answered).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_note: Option<String>,
    /// Outpoints excluded from the plan because they were too small to cover their own fee
    /// (dust griefing guard) — the UI lists them so exclusion is never silent.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_dust: Vec<String>,
    /// D65: how many coins the plan left behind as uneconomical at this rate, and their
    /// value — zero when none, so a caller can trust it; absent only for a plan made before
    /// the notes were kept (v17).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_coins: Option<SkippedCoinsResp>,
    /// D65: set when the plan's fees exceed `FeeContext::MAX_PLAN_FEE_PERCENT` of the
    /// amount moved and the plan was allowed anyway because the fee range was set by hand.
    /// Without a manual range such a plan is refused (400) and nothing is written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee_warning: Option<String>,
    /// Whether the drawn destination addresses were verified UNUSED against the chain
    /// before committing (audit N2): "checked", "unchecked" (the verification could not
    /// run — test networks only; mainnet refuses to plan instead), or "unknown" (a plan
    /// made before v17).
    pub address_freshness: String,
    /// Destination addresses skipped because the chain shows history on them (a previous
    /// tranche in an erased vault, or the destination wallet in concurrent use) — the plan
    /// advanced past them instead of reusing (audit N2). Never silent.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stale_addresses_skipped: Vec<String>,
}

impl From<Option<store::PlanNotes>> for PlanNotesResp {
    fn from(notes: Option<store::PlanNotes>) -> Self {
        let Some(n) = notes else {
            return PlanNotesResp {
                fee_source: "unknown".into(),
                fee_sat_per_vb: 0.0,
                fee_note: None,
                skipped_dust: Vec::new(),
                skipped_coins: None,
                fee_warning: None,
                address_freshness: "unknown".into(),
                stale_addresses_skipped: Vec::new(),
            };
        };
        PlanNotesResp {
            fee_source: n.fee_source,
            fee_sat_per_vb: n.fee_sat_per_vb,
            fee_note: n.fee_note,
            skipped_dust: n.skipped_coins.uneconomical.outpoints.clone(),
            skipped_coins: Some(n.skipped_coins.into()),
            fee_warning: n.fee_warning,
            address_freshness: n.address_freshness,
            stale_addresses_skipped: n.stale_addresses_skipped,
        }
    }
}

#[derive(Serialize)]
pub struct PlanResp {
    pub plan_id: i64,
    /// The plan row's status (`approved` at commit, `completed` once verified/archived).
    pub status: String,
    /// D57: the plan is the CURRENT one (not `completed`). `/plan` answers the latest
    /// plan even when it is the finished previous migration; this says which it is.
    pub is_current: bool,
    pub tx_count: usize,
    /// Sum of the KNOWN txs' input totals (D56: persisted at build time / read from the
    /// PSBT / the still-present utxo rows of a never-built tx — never the pruned rows).
    pub total_input_sats: u64,
    /// Sum of the KNOWN txs' fees (same sources).
    pub total_fee_sats: u64,
    /// Every tx's amounts are known. When false the two totals cover only the known txs
    /// and `unknown_amount_txs` says how many are missing — never a fabricated 0.
    pub amounts_complete: bool,
    pub unknown_amount_txs: usize,
    pub completion_unix: u64,
    pub privacy_score: f64,
    pub privacy_notes: String,
    /// What making the plan had to say, kept with it: the same on the response that made
    /// the plan and on every later `GET /plan`.
    #[serde(flatten)]
    pub notes: PlanNotesResp,
    /// Decision #13: `"split"` (the 1–4 output default) or `"whole"` (one output per
    /// transaction).
    pub output_shape: String,
    /// D109: the plan's smallest output in sats; `None` for a plan made before it existed
    /// (no floor beyond the dust limit).
    pub min_output_sats: Option<u64>,
    /// The plan was made with "Send key-visible coins first".
    pub key_visible_first: bool,
}

#[derive(Serialize)]
pub struct TxJson {
    pub id: i64,
    pub seq: i64,
    pub state: String,
    pub txid: Option<String>,
    pub not_before: i64,
    pub not_after: i64,
    /// Depth observed at the last beat (tip − height + 1); 0 = not in a block (audit F4).
    pub confirmations: i64,
    /// The block our txid was last seen in; null = not in a block.
    pub confirmed_height: Option<i64>,
    /// Unix time the signed bytes first left this machine (D48); null = never sent.
    pub exposed_at: Option<i64>,
    /// Unix time of the row's last state/window change.
    pub updated_at: i64,
    /// Decision #20 (D118): how this tx is signed — `coordinator` (it spends a multisig
    /// coin: signed in Sparrow, combined here) or `device` (single-sig, as before).
    pub signing: &'static str,
    /// The multisig signatures held and needed (`{"have": 1, "need": 2}`); null for a
    /// single-sig tx.
    pub signatures: Option<Signatures>,
    /// D124: stopped before it was sent because a new address it pays already had a
    /// transaction from outside this plan — which addresses, and when it was found. Null
    /// when the transaction is not stopped.
    pub address_used: Option<AddressUsedJson>,
    /// D124: failed because the user chose Don't send on it (a Retry would sign it again for
    /// the same addresses, and it would stop again).
    pub address_used_given_up: bool,
}

/// D124: why a transaction is stopped, for the page.
#[derive(Serialize, Clone)]
pub struct AddressUsedJson {
    pub addresses: Vec<String>,
    pub found_at: u64,
}

/// D124: the stopped transactions of the open vault, by planned tx id.
fn address_used_by_id(store: &store::Store) -> std::collections::HashMap<i64, AddressUsedJson> {
    Engine::new(store).address_used_stops().unwrap_or_default().into_iter()
        .map(|s| (s.id, AddressUsedJson { addresses: s.addresses, found_at: s.found_at }))
        .collect()
}

/// D124: ` AND id NOT IN (…)` for the stopped rows (integers only), or nothing.
fn not_stopped_sql(store: &store::Store) -> String {
    let ids = Engine::new(store).address_used_stopped_ids().unwrap_or_default();
    if ids.is_empty() {
        return String::new();
    }
    let list: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
    format!(" AND id NOT IN ({})", list.join(","))
}

#[derive(Deserialize)]
pub struct TxsQuery {
    pub state: Option<String>,
    pub plan_id: Option<i64>,
}

#[derive(Serialize)]
pub struct EngineStatus {
    pub paused: bool,
    /// Txs confirmed AT the required depth (audit F4).
    pub confirmed: usize,
    /// Txs seen in a block but still below the required depth — watched every beat.
    pub confirming: usize,
    /// The required confirmation depth for this vault/network.
    pub confirmation_depth: u32,
    pub total: usize,
    /// Signed txs whose broadcast window has fully lapsed (never broadcast). These need
    /// re-scheduling (`shift_windows`) or manual attention — they never go out on their own.
    pub expired_signed: usize,
    /// Txs whose planned input was seen spent by a DIFFERENT transaction (external spend /
    /// RBF competitor). A race, not a verdict (N5): ours was broadcast and is promoted if
    /// it lands; the release needs the competitor proven at depth.
    pub conflicted: usize,
    /// Broadcasting txs for which a competing unconfirmed spend was reported alongside ours
    /// since they were last sent (`tx.contested`, decision #12): a warning — the row's
    /// state, claim and release gate are untouched.
    pub contested: usize,
    /// Txs that struck out (build/sign errors, or the broadcast strike limit) — retryable.
    pub failed: usize,
    /// Txs the scheduler can still drive (queued … broadcasting, confirming). Zero with
    /// any failed/conflicted rows left means the plan cannot progress on its own: the exit
    /// is `/plan/complete`, which the UI offers only from this census (D52 / M12).
    pub drivable: usize,
    // --- D55: Start gate + live schedule glance (one small GET feeds the header chip) ---
    /// The latest plan's id (0 = none).
    pub plan_id: i64,
    /// Unix time Start was pressed; null while the plan waits for Start.
    pub started_at: Option<i64>,
    /// Start is possible right now: not started, every tx signed, no live lease.
    pub can_start: bool,
    /// Txs still on the way to a signature — `queued` / `building` / `awaiting_signature`
    /// — and 0 once the plan is started or completed (D56: a confirmed tx is not
    /// "unsigned"). The same predicate feeds `can_start` and the Start card's copy.
    pub unsigned_count: i64,
    /// Signed txs held for their windows (stopped ones included — see `address_used_stopped`).
    pub signed_held: usize,
    /// D124: signed txs stopped before they were sent because a new address they pay was
    /// already used — they wait for the user (Send anyway / Don't send), not for a window.
    pub address_used_stopped: usize,
    /// D124: whether the check before each send runs (only on the user's own node),
    /// and why, in plain words.
    pub address_check: serde_json::Value,
    /// Txs handed to the network and not yet seen in a block.
    pub broadcasting: usize,
    /// The earliest signed window that has not lapsed (absolute unix time) — the client
    /// ticks "next broadcast in …" from this. Null when not started / nothing signed left.
    pub next_window_opens_at: Option<i64>,
    /// The latest signed window's close (absolute unix time).
    pub last_window_closes_at: Option<i64>,
    /// The heartbeat is armed and its last beat is fresh (D28-style liveness).
    pub scheduler_live: bool,
    /// Seconds since the last completed beat; null when none ever ran.
    pub scheduler_last_beat_age_secs: Option<u64>,
    /// How long the beat that is running now has been running; null between beats (D176).
    pub scheduler_beat_running_secs: Option<u64>,
    /// The plan's status (`approved` / `completed` / …), empty when no plan.
    pub plan_status: String,
}

// ---------- health ----------

/// GET /health — unauthenticated liveness, network, and whether this is the Docker version.
pub async fn health(State(state): State<Arc<AppState>>) -> Json<Health> {
    Json(Health {
        status: "ok",
        network: format!("{:?}", state.network()),
        docker: state.is_docker(),
    })
}

// ---------- wallet import ----------

/// POST /wallets/:role/import — import a watch-only wallet from a pasted xpub.
/// `role` is `old` or `new`. (Trezor-USB import is a separate route added when the device
/// flow is wired into the UI; xpub import is the always-available path.)
pub async fn import_wallet(
    State(state): State<Arc<AppState>>,
    Path(role): Path<String>,
    Json(req): Json<ImportXpubReq>,
) -> ApiResult<Json<ImportResp>> {
    if role != "old" && role != "new" {
        return Err(ApiError::bad_request("role must be 'old' or 'new'"));
    }
    let network = state.network();

    // Build descriptor set (all script types, or one if specified).
    // A malformed fingerprint must be a hard error, not silently dropped: descriptor_for_
    // with_origin falls back to a no-origin descriptor on bad input, and a descriptor
    // without `[fp/path]` fails later on the Trezor with "Forbidden key path" — a typo here
    // would surface as a confusing signing failure weeks later. Empty means "not provided".
    let fp = match req.fingerprint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(fp) if fp.len() == 8 && fp.chars().all(|c| c.is_ascii_hexdigit()) => Some(fp),
        Some(bad) => {
            return Err(ApiError::bad_request(format!(
                "fingerprint must be exactly 8 hex characters (e.g. '976d1a60'), got '{bad}'"
            )))
        }
        None => None,
    };
    let types = parse_import_script_types(&role, req.script_type.as_deref())?;
    // Decision #14: the row records the key's OWN account index; a stated `account` must
    // match it (refused naming both otherwise); the origin — when a fingerprint is given —
    // is stamped at that index, never at a constant 0.
    let requested = check_account_index(req.account)?;
    let set = DescriptorSet {
        entries: types
            .iter()
            .map(|&st| {
                Ok(wallet::DescriptorEntry {
                    script_type: st,
                    descriptor: match requested {
                        Some(a) => wallet::descriptor_for_account(st, &req.xpub, network, fp, a)?,
                        None => wallet::descriptor_for_with_origin(st, &req.xpub, network, fp)?,
                    },
                })
            })
            .collect::<Result<Vec<_>, wallet::Error>>()?,
    };
    let account = wallet::account_index(types[0], &req.xpub, network)?;

    // Validate each descriptor by constructing a watch wallet (rejects xprv / bad input).
    for e in &set.entries {
        WatchWallet::from_descriptor(&e.descriptor, network)?;
    }

    // Persist as the role's ACTIVE wallet set (one row per script type), atomically
    // superseding any previous import of this role (F1).
    let store = state.store_guard()?;
    let warning = check_cross_role_identity(
        &store,
        &role,
        &[req.xpub.trim()],
        &fp.map(|f| vec![f]).unwrap_or_default(),
        &set.entries.iter().map(|e| e.descriptor.as_str()).collect::<Vec<_>>(),
    )?;
    let xpub = req.xpub.trim();
    let import_entries: Vec<ImportEntry> = set
        .entries
        .iter()
        .map(|e| ImportEntry { script_type: e.script_type, account, descriptor: &e.descriptor, identity: xpub })
        .collect();
    let outcome = persist_wallet_import(&store, &role, req.label.as_deref(), "xpub", None, &import_entries)?;
    let warning = merge_warning(warning, &role, &outcome.dropped);
    log_event(&store, "wallet.imported", &format!(
        "role={role} descriptors={} accounts={} replaced={}",
        set.entries.len(), describe_entries(&import_entries, network), outcome.replaced));

    Ok(Json(ImportResp {
        wallet_id: outcome.first_id,
        taproot_warning: taproot_destination_warning(&role, &types),
        role,
        descriptors: set.entries.len(),
        replaced: outcome.replaced,
        captured: Vec::new(),
        account: Some(account),
        path: Some(types[0].derivation_path_for_account(network, account)),
        warning,
        discovery: None,
        multisig: None,
    }))
}

/// The `(type, account, path)` list an import event records (decision #14), e.g.
/// `wpkh@0(m/84'/1'/0'),wpkh@1(m/84'/1'/1')` — never the xpubs.
fn describe_entries(entries: &[ImportEntry<'_>], network: wallet::Network) -> String {
    entries
        .iter()
        .map(|e| format!("{}@{}({})", e.script_type.db_str(), e.account, e.script_type.derivation_path_for_account(network, e.account)))
        .collect::<Vec<_>>()
        .join(",")
}

/// Cross-role identity guard for imports: the SAME xpub (or an identical descriptor) under
/// both roles would "migrate" a wallet to itself — every fee burned, every output linked, no
/// key rotation. Hard 400. A shared master fingerprint with a DIFFERENT xpub is a same-seed
/// different-account setup: allowed (the regtest/e2e fixtures rely on it), but returned as a
/// warning + logged: it gets coins off visible keys and does not escape a compromised seed.
fn check_cross_role_identity(
    store: &store::Store,
    role: &str,
    xpubs: &[&str],
    fingerprints: &[&str],
    descriptors: &[&str],
) -> ApiResult<Option<String>> {
    let other = if role == "old" { "new" } else { "old" };
    // A DESTINATION may never be a key the Trezor itself attested as the SOURCE seed —
    // active or superseded (diff-review L2 / D50). The whole point of a migration away from
    // a compromised seed is that its coins never flow back to it; a device-attested source
    // import is the strongest evidence a key IS that seed, and the D34 active-only rule
    // below (kept for pasted rows) would otherwise let "import compromised X as source,
    // replace it with Y, paste X as destination" through. The honest-correction case D34
    // protects (a device plugged in on the wrong step) is a fresh-vault fix, and the
    // refusal says so.
    if role == "new" {
        let mut stmt = store.conn().prepare(
            "SELECT descriptor FROM wallets WHERE role = 'old' AND source IN ('trezor-usb', 'trezor-browser')")?;
        let attested: Vec<String> = stmt
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        if attested.iter().any(|d| {
            xpubs.iter().any(|x| !x.is_empty() && d.contains(x)) || descriptors.contains(&d.as_str())
        }) {
            return Err(ApiError::bad_request(
                "this xpub was imported from a Trezor as the SOURCE (old seed) wallet in this \
                 vault — a device-attested source key can never be the destination, even after \
                 that import was replaced. If the device import as source was itself the \
                 mistake, start a fresh vault",
            ));
        }
    }
    // Otherwise only the other role's ACTIVE set counts: a wallet the user already
    // superseded is no longer "the other wallet", and blocking on it would make an honest
    // correction (pasted under the wrong role, then replaced) impossible.
    let mut stmt = store
        .conn()
        .prepare("SELECT descriptor FROM wallets WHERE role = ?1 AND active = 1")?;
    let existing: Vec<String> = stmt
        .query_map([other], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    if existing.is_empty() {
        return Ok(None);
    }
    // Decision #20 (D118): with a multisig on either side, "the same wallet" is the same
    // POLICY (threshold + key set) — refused like an identical single-sig import. A key
    // that is a cosigner on both sides is the same-seed case (decision #20 item 6): saved
    // with the warning below, because the other cosigners make it a different wallet.
    let incoming_multisig = descriptors.iter().any(|d| is_multisig_descriptor(d));
    let mut shared_key = false;
    for d in &existing {
        if incoming_multisig || is_multisig_descriptor(d) {
            let identity = wallet::descriptor_identity(d).ok();
            if descriptors.iter().any(|x| identity.is_some() && wallet::descriptor_identity(x).ok() == identity) {
                return Err(ApiError::bad_request(format!(
                    "source and destination must be different wallets — this multisig policy \
                     (the same threshold and the same cosigner keys) is already imported as the \
                     {other} wallet"
                )));
            }
            shared_key |= xpubs.iter().any(|x| !x.is_empty() && d.contains(x));
            continue;
        }
        // The account xpub appears verbatim inside every descriptor built from it, so a
        // substring check catches both "same xpub, different origin" and identical imports.
        if xpubs.iter().any(|x| !x.is_empty() && d.contains(x))
            || descriptors.contains(&d.as_str())
        {
            return Err(ApiError::bad_request(format!(
                "source and destination must be different wallets — this xpub is already imported as the {other} wallet"
            )));
        }
    }
    let shares_seed_with = |d: &String| {
        let theirs = origin_fingerprints(d);
        fingerprints.iter().any(|fp| theirs.contains(&fp.to_ascii_lowercase()))
    };
    if shared_key || existing.iter().any(shares_seed_with) {
        // Said as a saved-with-a-caveat, not as a refusal: on the mainnet canary the old
        // wording ("… this does NOT escape a compromised seed") read as the import having
        // been rejected (D97).
        // An identical key (a cosigner on both sides, or a single-sig key that is a cosigner
        // of the other side's multisig) is said as such — "a different account" would be
        // wrong for it (review 2026-11-01).
        // Two single-sig accounts of one seed (key exposure, decision 20) are said as what
        // they are: a way off visible keys, not a way out of a compromised seed. A Taproot
        // destination shows its keys on arrival, so nothing is said to get off them (D162).
        let another_account = !incoming_multisig
            && existing.iter().any(|d| !is_multisig_descriptor(d) && shares_seed_with(d));
        let to_taproot = if role == "new" {
            descriptors.iter().any(|d| d.starts_with("tr("))
        } else {
            existing.iter().any(|d| d.starts_with("tr("))
        };
        let warning = if shared_key {
            "Saved — but note: this wallet and the other one share an IDENTICAL cosigner key, \
             so the SAME seed signs for both. Moving coins this way does not escape that seed \
             if it is compromised — only the other cosigners protect the new wallet. Fine for \
             a test, or when you keep a cosigner on purpose."
        } else if another_account && to_taproot {
            "Saved. This wallet is another account of the same seed. It does not help if the \
             seed itself was seen or stolen: use a new seed for that."
        } else if another_account {
            "Saved. This wallet is another account of the same seed. It gets your coins off \
             visible keys. It does not help if the seed itself was seen or stolen: use a new \
             seed for that."
        } else {
            "Saved — but note: this wallet comes from the SAME seed as the other one \
             (same master fingerprint, a different account). Moving coins between \
             accounts of one seed does not escape a compromised seed. Fine for a \
             test; for a real migration, use a wallet from a different seed."
        };
        log_event(store, "wallet.same_fingerprint", &format!(
            "role={role} other={other} identical_key={}", if shared_key { "yes" } else { "no" }));
        return Ok(Some(warning.to_string()));
    }
    Ok(None)
}

/// Whether a stored or built descriptor is a `wsh(…)` multisig policy (decision #16/#20).
fn is_multisig_descriptor(desc: &str) -> bool {
    desc.trim_start().starts_with("wsh(")
}

/// Every 8-hex master fingerprint in a descriptor's `[fp/path]` key-origins — one for a
/// single-key descriptor, one per cosigner with an origin for a `wsh(sortedmulti)` policy
/// (decision #16: a same-seed cosigner in ANY position must be seen).
fn origin_fingerprints(desc: &str) -> Vec<String> {
    desc.split('[')
        .skip(1)
        .filter_map(|rest| {
            let fp: String = rest.chars().take(8).collect();
            (fp.len() == 8 && fp.chars().all(|c| c.is_ascii_hexdigit()) && rest[fp.len()..].starts_with('/'))
                .then(|| fp.to_ascii_lowercase())
        })
        .collect()
}

/// One descriptor an import wants to persist: its script type, the built descriptor, and
/// its identity — the value same-wallet comparisons use (`wallet::descriptor_identity`):
/// the account xpub for a single-key descriptor, the `k`+sorted-keys policy identity for a
/// `wsh(sortedmulti)` destination (decision #16). Origins and checksums never count.
struct ImportEntry<'a> {
    script_type: ScriptType,
    /// The hardened account index of the key (decision #14) — with the script type, the
    /// row's slot in the role's active set. A multisig destination row records 0 (its
    /// cosigners' accounts live in the descriptor's origins); a multisig SOURCE row records
    /// the BIP48 account all its cosigners share (decision #20).
    account: u32,
    descriptor: &'a str,
    identity: &'a str,
}

/// Whether a stored descriptor is the same wallet as `identity` (see [`ImportEntry`]).
/// A row whose descriptor cannot be parsed is simply "not the same" — a legacy oddity
/// must never abort an import.
fn same_identity(stored_descriptor: &str, identity: &str) -> bool {
    wallet::descriptor_identity(stored_descriptor).ok().as_deref() == Some(identity)
}

/// What [`persist_wallet_import`] did. (Re-anchored cursor-row counts are logged in the
/// `wallet.replaced` event rather than carried here.)
struct ImportOutcome {
    /// Id of the first inserted (active) wallet row.
    first_id: i64,
    /// Previously-active rows this import superseded (0 on a first import).
    replaced: usize,
    /// Superseded rows whose (script type, account) the new set does NOT cover — e.g. a
    /// specific-mode import of account 1 after a whole-wallet import: `wpkh·0`, `tr·0`.
    /// Their coins leave the scanned/planned set silently unless someone says so.
    dropped: Vec<String>,
}

/// What a Taproot destination does to the new coins' keys (key exposure, decision 19). The
/// page asks with this sentence before it imports: [`crate::ui::index`] writes it in.
pub(crate) const TAPROOT_DESTINATION_WARNING: &str =
    "Taproot shows the public key as soon as coins arrive. Native SegWit keeps it hidden until you spend.";

/// [`TAPROOT_DESTINATION_WARNING`] for an import that makes a Taproot destination.
fn taproot_destination_warning(role: &str, types: &[ScriptType]) -> Option<&'static str> {
    (role == "new" && types.contains(&ScriptType::Tr)).then_some(TAPROOT_DESTINATION_WARNING)
}

/// `wpkh·0` — the (type, account) label the import warnings and events use.
fn account_label(script_type: &str, account: u32) -> String {
    format!("{script_type}·{account}")
}

/// Fold the narrowing warning into an import response's `warning` (which may already
/// carry the cross-role identity note).
fn merge_warning(existing: Option<String>, role: &str, dropped: &[String]) -> Option<String> {
    if dropped.is_empty() {
        return existing;
    }
    let mine = dropped_accounts_warning(role, dropped);
    Some(match existing {
        Some(w) => format!("{w} · {mine}"),
        None => mine,
    })
}

/// The warning text for a replacing import that narrowed the active set.
fn dropped_accounts_warning(role: &str, dropped: &[String]) -> String {
    let side = if role == "old" { "source" } else { "destination" };
    format!(
        "this import replaced the {side} set and dropped {}: coins on {} are no longer \
         scanned or planned until imported again (whole-wallet import, or specific mode per account)",
        dropped.join(", "),
        if dropped.len() == 1 { "that account" } else { "those accounts" })
}

/// Is the LATEST plan still active — i.e. NOT `completed`? The single gate behind plan
/// generation and the wallet-replace refusals: the scheduler drives only the latest plan,
/// so "active" means its work is not done. A plan is marked `completed` only once the
/// scheduler has VERIFIED it against the chain (every tx confirmed at depth, a fresh source
/// re-scan, every txid anchored at depth with its signed bytes paying the planned outputs
/// — D43/D75), or by the acknowledged
/// `/plan/complete` archive of a partial outcome; either way it is history and never
/// blocks. A fully-confirmed plan whose verification has not run yet is still active
/// (diff-review L9 / D50): letting a new plan supersede it made it non-latest, so its
/// verification never ran and "completion is a verified claim" silently did not hold.
fn latest_plan_is_active(store: &store::Store) -> ApiResult<bool> {
    match latest_plan_id(store) {
        Some(pid) => {
            let status: String = store.conn().query_row(
                "SELECT status FROM plans WHERE id = ?1", [pid], |r| r.get(0))?;
            Ok(plan_is_current(&status))
        }
        None => Ok(false),
    }
}

/// THE "current plan" rule (D57): a plan is current unless it is `completed`. A completed
/// plan — verified by the scheduler (D43) or archived through `/plan/complete` (D41) — is
/// history: it is shown (Dashboard, Review, `/plan*`), but it is never the plan that
/// approve, build, retry, sign or Start act on, and the scheduler never re-verifies it.
/// The UI's `planIsCurrent(p)` is the same predicate; `/setup/status`, `/plan` and
/// `/plan/detail` expose it as `is_current`.
pub(crate) fn plan_is_current(status: &str) -> bool {
    status != "completed"
}

/// The plan a write route may act on: the latest plan, provided it is current. No plan at
/// all is a 404; a completed latest plan is a 409 naming the way forward (generate a new
/// plan) — never a silent no-op on history, and never a write to it (the pre-D57
/// `/plan/approve` flipped a completed plan back to `approved`, which made the beat
/// re-verify and re-complete it).
fn require_current_plan(store: &store::Store) -> ApiResult<i64> {
    let pid = latest_plan_id(store).ok_or_else(|| ApiError::not_found("no plan"))?;
    let status: String = store.conn().query_row(
        "SELECT status FROM plans WHERE id = ?1", [pid], |r| r.get(0))?;
    if plan_is_current(&status) {
        Ok(pid)
    } else {
        Err(ApiError::conflict(format!(
            "plan {pid} is completed — it is the previous migration, not the current plan, \
             and cannot be approved, built or started again; generate a new plan \
             (Wizard → Dial step / POST /plan/generate)")))
    }
}

/// The generate gate's refusal, naming the right exit for the plan's actual shape: when
/// every remaining non-confirmed tx is terminal (conflicted or failed) the plan cannot be
/// driven further and `/plan/complete` is the way out (audit F3's mid-migration deadlock —
/// reset is rightly blocked by the confirmed rows, and before this exit existed such a
/// vault could never plan again).
fn active_plan_refusal(store: &store::Store) -> ApiError {
    let base = "the current plan is still active — reset it (Edit plan) or wait for it to \
                complete before generating a new one";
    let Some(pid) = latest_plan_id(store) else { return ApiError::conflict(base) };
    let (drivable, terminal, total): (i64, i64, i64) = store.conn().query_row(
        "SELECT
            (SELECT count(*) FROM planned_txs WHERE plan_id = ?1
              AND state NOT IN ('confirmed','conflicted','failed')),
            (SELECT count(*) FROM planned_txs WHERE plan_id = ?1
              AND state IN ('conflicted','failed')),
            (SELECT count(*) FROM planned_txs WHERE plan_id = ?1)",
        [pid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).unwrap_or((1, 0, 1));
    if drivable == 0 && terminal > 0 {
        ApiError::conflict(format!(
            "the current plan cannot be driven further: {terminal} transaction(s) are \
             conflicted or failed and the rest are confirmed. Retry the failed ones, or \
             archive the plan with POST /plan/complete (Wizard step 8 / Dashboard → \
             Complete plan; dead conflicts are acknowledged and verified on-chain) to \
             unblock a new plan"))
    } else if drivable == 0 && total > 0 {
        // Every tx confirmed, verification pending (L9): the scheduler completes the plan
        // on its next beat once the chain check passes; nothing here needs a reset.
        ApiError::conflict(
            "every transaction of the current plan is confirmed, but the plan is not \
             completed yet: the scheduler verifies it against the chain on its next beat \
             (fresh source re-scan + every txid at depth in the verified chain, its signed \
             bytes paying the planned outputs) before marking it \
             complete. Wait for the completion card, or — with the scheduler off — archive \
             it with POST /plan/complete (recorded as a partial, unverified outcome)")
    } else {
        ApiError::conflict(base)
    }
}

/// Persist an import as the role's ACTIVE wallet set, atomically superseding any previous
/// import of the role (audit F1: nothing may ever leave two candidate rows for "the"
/// source/destination — planning reads descriptor and cursor from the single active row).
///
/// Replace rules, in order:
/// - First import of the role: plain insert.
/// - Re-import that would strand committed state is REFUSED with a 409 naming the way out:
///   - a still-active plan pays the current destination / claims the current source's
///     coins → reset the plan first (destination: unless the re-import is the SAME key +
///     script type — adding a fingerprint mid-plan changes no address);
///   - a COMPLETED migration already paid the current destination and a different key is
///     pasted → keep the destination, or secure-erase and start fresh (its handout rows
///     are that migration's on-chain history — grafting a new key onto them is a lie).
/// - Otherwise the previous set is deactivated and the new set inserted in one
///   transaction. A same-key destination re-import re-anchors the `addresses` cursor rows
///   onto the new row (the no-reuse high-water survives — §7 note 1); a source re-import
///   re-anchors same-key UTXO rows and deletes unclaimed rows whose descriptor is gone
///   (they belonged to the superseded wallet and would plan unspendable coins).
fn persist_wallet_import(
    store: &store::Store,
    role: &str,
    label: Option<&str>,
    source: &str,
    device: Option<&str>,
    entries: &[ImportEntry<'_>],
) -> ApiResult<ImportOutcome> {
    // (id, script_type, account, descriptor) of the role's currently-active set — on the
    // source side, only the part of it this import replaces (decision #20 / D118: a plan
    // may mix single-sig and multisig sources, so the two kinds are separate sets). A
    // single-sig import replaces the single-sig rows as before and leaves an active
    // multisig source alone; a multisig source import replaces the multisig row at its
    // BIP48 account and leaves the single-sig rows alone. With no `wsh` source row the
    // set is the whole role, exactly as before.
    let active: Vec<(i64, String, u32, String)> = {
        let mut stmt = store.conn().prepare(
            "SELECT id, script_type, account, descriptor FROM wallets WHERE role = ?1 AND active = 1")?;
        let rows = stmt
            .query_map([role], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<std::result::Result<Vec<(i64, String, u32, String)>, _>>()?;
        if role == "old" {
            let multisig_import = entries.iter().any(|e| e.script_type == ScriptType::Wsh);
            rows.into_iter()
                .filter(|(_, st, account, _)| {
                    if multisig_import {
                        st == "wsh" && entries.iter().any(|e| e.account == *account)
                    } else {
                        st != "wsh"
                    }
                })
                .collect()
        } else {
            rows
        }
    };
    // The active row a new entry RE-imports — same script type, same account xpub — if
    // any. The xpub is the identity: two accounts of one type never share a key
    // (decision #14), so a same-type row with a different xpub is a different account or
    // a different seed, never "the same wallet".
    let same_key_row = |e: &ImportEntry| -> Option<i64> {
        active
            .iter()
            .find(|(_, st, _, d)| st == e.script_type.db_str() && same_identity(d, e.identity))
            .map(|(id, ..)| *id)
    };

    if !active.is_empty() {
        let plan_active = latest_plan_is_active(store)?;
        if role == "new" {
            // Destination is single-typed (enforced by parse_import_script_types).
            let entry = &entries[0];
            if same_key_row(entry).is_none() {
                if plan_active {
                    return Err(ApiError::conflict(
                        "a plan is active and its outputs pay the current destination \
                         wallet — reset the plan (Edit plan) to reclaim its addresses \
                         before changing the destination",
                    ));
                }
                let ids = active.iter().map(|(id, ..)| id.to_string())
                    .collect::<Vec<_>>().join(",");
                let handout: i64 = store.conn().query_row(
                    &format!("SELECT count(*) FROM addresses WHERE wallet_id IN ({ids})"),
                    [], |r| r.get(0))?;
                if handout > 0 {
                    return Err(ApiError::conflict(
                        "a completed migration in this vault already paid the current \
                         destination wallet — its handed-out addresses are on-chain \
                         history that cannot be carried over to a different key. Keep \
                         the same destination for further coins, or secure-erase the \
                         vault and start fresh",
                    ));
                }
            }
        } else if plan_active {
            // Source: every wallet ROW the active plan claims coins from must remain
            // coverable by the SAME key, or its txs can no longer be built. Per row, not
            // per script type (decision #14): two accounts of one type are two rows with
            // two keys, and dropping account 1 while the plan claims its coins is exactly
            // the strand this guard exists for.
            // Only rows this import replaces can be stranded by it (decision #20: a
            // claimed multisig row is untouched by a single-sig re-import, and back).
            let claimed: Vec<i64> = {
                let mut stmt = store.conn().prepare(
                    "SELECT DISTINCT wallet_id FROM utxos WHERE spent_in_plan = 1")?;
                let rows = stmt.query_map([], |r| r.get(0))?
                    .collect::<std::result::Result<Vec<i64>, _>>()?;
                rows.into_iter().filter(|wid| active.iter().any(|(id, ..)| id == wid)).collect()
            };
            for wid in &claimed {
                let covered = entries.iter().any(|e| same_key_row(e) == Some(*wid));
                if !covered {
                    let (st, account) = active
                        .iter()
                        .find(|(id, ..)| id == wid)
                        .map(|(_, st, a, _)| (st.as_str(), *a))
                        .unwrap_or(("?", 0));
                    return Err(ApiError::conflict(format!(
                        "a plan is active and claims {st} coins from account {account} of the \
                         current source wallet — reset the plan (Edit plan) before changing \
                         the source",
                    )));
                }
            }
        }
    }

    let tx = store.conn().unchecked_transaction()?;
    let replaced = if active.is_empty() {
        0
    } else {
        let ids = active.iter().map(|(id, ..)| id.to_string()).collect::<Vec<_>>().join(",");
        tx.execute(&format!("UPDATE wallets SET active = 0 WHERE id IN ({ids}) AND active = 1"), [])?
    };
    // "Dropped accounts" is source vocabulary (coins no longer scanned or planned); a
    // destination is one row, and replacing e.g. `wpkh·0` with a `wsh·0` policy drops
    // nothing that was being scanned.
    let dropped: Vec<String> = if role == "old" {
        active
            .iter()
            .filter(|(_, st, acct, _)| !entries.iter().any(|e| e.script_type.db_str() == st && e.account == *acct))
            .map(|(_, st, acct, _)| account_label(st, *acct))
            .collect()
    } else {
        Vec::new()
    };
    let mut first_id = 0i64;
    let mut inserted: Vec<i64> = Vec::with_capacity(entries.len());
    for e in entries {
        tx.execute(
            "INSERT INTO wallets (role, label, descriptor, script_type, account, source, device, active)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1)",
            rusqlite::params![role, label, e.descriptor, e.script_type.db_str(), e.account, source, device],
        )?;
        let id = tx.last_insert_rowid();
        if first_id == 0 {
            first_id = id;
        }
        inserted.push(id);
    }

    let mut reanchored = 0usize;
    if role == "new" {
        // Cursor continuity (§7 note 1): handout rows recorded under ANY earlier same-key
        // row of the same script type — the just-superseded import, or a pre-v7 duplicate —
        // move to the new row, so the high-water mark keeps counting from where it was and
        // the next plan can never re-draw an address the addresses UNIQUE guard would kill.
        for (id, e) in inserted.iter().zip(entries) {
            let prior: Vec<i64> = {
                let mut stmt = store.conn().prepare(
                    "SELECT id, descriptor FROM wallets
                     WHERE role = 'new' AND script_type = ?1 AND id != ?2")?;
                let rows = stmt
                    .query_map(rusqlite::params![e.script_type.db_str(), id], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                    })?
                    .filter_map(|r| r.ok())
                    .filter(|(_, d)| same_identity(d, e.identity))
                    .map(|(pid, _)| pid)
                    .collect();
                rows
            };
            for pid in prior {
                reanchored += tx.execute(
                    "UPDATE addresses SET wallet_id = ?1 WHERE wallet_id = ?2",
                    rusqlite::params![id, pid],
                )?;
            }
        }
    } else if !active.is_empty() {
        // Source, per ROW (decision #14): a coin follows its key. Every superseded row
        // whose key is re-imported hands its coins to the new row of that key; a superseded
        // row whose key is gone has its UNCLAIMED coins deleted (they would plan
        // unspendable coins) — a claimed row is never touched (spent_in_plan = 1 is a
        // plan's double-spend guard).
        for (old_id, ..) in &active {
            let successor = inserted
                .iter()
                .zip(entries)
                .find(|(_, e)| same_key_row(e) == Some(*old_id))
                .map(|(id, _)| *id);
            match successor {
                Some(new_id) => {
                    tx.execute(
                        "UPDATE utxos SET wallet_id = ?1 WHERE wallet_id = ?2",
                        rusqlite::params![new_id, old_id],
                    )?;
                }
                None => {
                    tx.execute(
                        "DELETE FROM utxos WHERE wallet_id = ?1 AND spent_in_plan = 0",
                        [old_id],
                    )?;
                }
            }
        }
    }
    tx.commit()?;
    if replaced > 0 {
        log_event(store, "wallet.replaced", &format!(
            "role={role} superseded={replaced} cursor_rows_reanchored={reanchored}{}",
            if dropped.is_empty() { String::new() } else { format!(" dropped={}", dropped.join(",")) }));
    }
    Ok(ImportOutcome { first_id, replaced, dropped })
}

/// GET /wallets — list imported wallets (both roles) so the UI can render them and populate
/// the import fields. Watch-only data only (descriptors/xpubs), never any key material.
pub async fn list_wallets(
    State(state): State<Arc<AppState>>,
) -> ApiResult<Json<Vec<WalletRow>>> {
    let network = state.network();
    let store = state.store_guard()?;
    let mut stmt = store.conn().prepare(
        "SELECT id, role, label, descriptor, script_type, source, active, account, device
         FROM wallets ORDER BY role, active DESC, id",
    )?;
    let rows = stmt
        .query_map([], |r| {
            let active: i64 = r.get(6)?;
            let script_type: String = r.get(4)?;
            let account: u32 = r.get(7)?;
            let descriptor: String = r.get(3)?;
            // A multisig row's nominal BIP48 path is no cosigner's: name the policy instead.
            let path = if script_type == "wsh" {
                wallet::MultisigPolicy::parse_descriptor(&descriptor, network)
                    .map(|p| format!("{} P2WSH (BIP48)", p.label()))
                    .unwrap_or_else(|_| "P2WSH multisig (BIP48)".to_string())
            } else {
                parse_stored_script_type(&script_type)
                    .map(|st| st.derivation_path_for_account(network, account))
                    .unwrap_or_default()
            };
            Ok(WalletRow {
                id: r.get(0)?,
                role: r.get(1)?,
                label: r.get(2)?,
                descriptor,
                script_type,
                account,
                path,
                source: r.get(5)?,
                device: r.get(8)?,
                active: active == 1,
            })
        })?
        .collect::<std::result::Result<Vec<_>, rusqlite::Error>>()?;
    Ok(Json(rows))
}

/// POST /wallets/:role/import-trezor — fetch the account xpub(s) directly from a connected
/// Trezor and import as a watch-only wallet. This is the production import path: the xpub never
/// touches a textbox, and the device can show it on-screen for verification.
///
/// Fetches each requested script type at `m/purpose'/coin'/account'` — the request's
/// `account` (default 0), or, with `discover_accounts` on a source import, EVERY account the
/// seed uses (decision #14: BIP44 account discovery, gap 1, cap [`ACCOUNT_CAP`]).
/// NOTE: the passphrase (hidden wallet) is entered on the device's own screen (`OnDevice`,
/// D64) — the server never sees it; a host PIN matrix (a Model One) is not surfaced through
/// the web UI and returns an error pointing at a channel that supports it (the trezor_check
/// CLI). A Model T / Safe enters its PIN on the device, so it works directly.
pub async fn import_wallet_trezor(
    State(state): State<Arc<AppState>>,
    Path(role): Path<String>,
    Json(req): Json<ImportXpubReq>,
) -> ApiResult<Json<ImportResp>> {
    import_wallet_trezor_with(state, role, req, Box::new(TrezorXpubSource)).await
}

/// [`import_wallet_trezor`] with its device boundary injected (tests stub the device; the
/// route passes [`TrezorXpubSource`]). Device I/O — and, for discovery, the per-account
/// chain probe — run on a blocking thread with no store lock held.
pub async fn import_wallet_trezor_with(
    state: Arc<AppState>,
    role: String,
    req: ImportXpubReq,
    mut source: Box<dyn DeviceXpubSource>,
) -> ApiResult<Json<ImportResp>> {
    if role != "old" && role != "new" {
        return Err(ApiError::bad_request("role must be 'old' or 'new'"));
    }
    let network = state.network();

    // Which script types to fetch from the device (same required contract as the xpub path:
    // one concrete type, or "all" for the source only).
    let types = parse_import_script_types(&role, req.script_type.as_deref())?;
    let account = check_account_index(req.account)?.unwrap_or(0);
    if req.discover_accounts && role == "new" {
        return Err(ApiError::bad_request(
            "the destination wallet takes one account — name it with `account` (default 0); \
             account discovery is for the source wallet",
        ));
    }
    // Open-vault check, dropped before anything slow — but the vault's lifecycle generation
    // is remembered: the result is written only into THIS vault (F03 — a device prompt
    // answered after a vault switch used to land in the replacement vault).
    let generation = {
        let _open = state.store_guard()?;
        state.generation()
    };

    // N8: the DESTINATION xpub is shown on the device's own screen (`show_display`) — the
    // one channel a compromised host cannot draw on. The user compares what the Trezor
    // shows against what the app then displays; a mismatch means the host lied. The source
    // role skips the prompt: a substituted source xpub can only mis-scan (visible failure,
    // no funds move to it), and the signing device independently verifies its own inputs
    // at signing time — while an "all types" source import would cost four confirmations.
    let show_display = role == "new";
    let (captured, discovery) = if req.discover_accounts {
        // Whole wallet (decision #14): the device answers account k for every type, the
        // chain says whether it was ever used, and the loop stops per type at the first
        // unused account. Chain access needs the configured backend; device first.
        let backend = state.chain_backend()?;
        tokio::task::spawn_blocking(move || -> ApiResult<(Vec<CapturedDescriptor>, Option<Vec<AccountDiscovery>>)> {
            let svc = chain::ChainService::new(backend, network)?;
            let (captured, summary) = discover_accounts_on_device(source.as_mut(), &svc, network, &types)?;
            Ok((captured, Some(summary)))
        })
        .await
        .map_err(|e| ApiError::internal(format!("discovery task: {e}")))??
    } else {
        tokio::task::spawn_blocking(move || -> ApiResult<(Vec<CapturedDescriptor>, Option<Vec<AccountDiscovery>>)> {
            let mut captured = Vec::with_capacity(types.len());
            for st in &types {
                // Each descriptor is built WITH its `[fingerprint/path]` key-origin at the
                // requested account so the device later recognizes and signs its own PSBT
                // inputs ("Forbidden key path" without it); a key from another account
                // than the one asked for is refused by `descriptor_for_account`.
                let path = st.derivation_path_for_account(network, account);
                let (xpub, fingerprint) = source
                    .account_xpub(&path, network, show_display)
                    .map_err(ApiError::internal)?;
                let descriptor =
                    wallet::descriptor_for_account(*st, &xpub, network, Some(&fingerprint), account)?;
                captured.push(CapturedDescriptor {
                    script_type: st.db_str().to_string(),
                    account,
                    path,
                    xpub,
                    fingerprint,
                    descriptor,
                });
            }
            Ok((captured, None))
        })
        .await
        .map_err(|e| ApiError::internal(format!("device task: {e}")))??
    };
    finish_device_import(
        &state,
        Some(generation),
        &role,
        req.label.as_deref(),
        "trezor-usb",
        Some("trezor"),
        captured,
        discovery,
        &format!(
            "path=server-usb display_verified={show_display} discover={}",
            req.discover_accounts
        ),
    )
}

/// One account's chain footprint as the discovery rule sees it: the xpub explorer's scan
/// (both chains, the standard address gap) reduced to "any history?" plus the counts the
/// result line shows.
struct AccountFootprint {
    /// Addresses with any electrum history (funding or spending, mempool included).
    used: usize,
    /// Addresses holding a balance right now.
    funded: usize,
    balance_sats: i64,
}

fn account_footprint(
    svc: &chain::ChainService,
    network: wallet::Network,
    st: ScriptType,
    xpub: &str,
) -> ApiResult<AccountFootprint> {
    let branches: Vec<Vec<u32>> = vec![vec![0], vec![1]];
    let (rows, _truncated) = scan_xpub_branches(svc, network, st, xpub, &branches, DISCOVERY_ADDRESS_GAP)?;
    Ok(AccountFootprint {
        used: rows.iter().filter(|r| r.used).count(),
        funded: rows.iter().filter(|r| r.balance_sats != 0).count(),
        balance_sats: rows.iter().map(|r| r.balance_sats).sum(),
    })
}

/// Decision #14 — BIP44 account discovery from a device the SERVER drives. Per script
/// type: fetch the account key at index 0, 1, 2 … and stop at the **first account with no
/// transaction history** (account gap 1 — Trezor Suite's own rule: Suite never creates
/// account N+1 before N is used, so a Trezor seed cannot have a gap) or at
/// [`ACCOUNT_CAP`]. Every used account is captured with its own origin. If NO type has
/// history on any account, account 0 of every requested type is captured instead (the
/// pre-R10 shape) and the summary says so — an import that writes no source wallet at all
/// would leave the wizard nowhere to re-scan from when a server answered nothing.
/// The page-driven browser path runs the same loop in the browser against
/// [`discover_accounts`]; this is its server-USB twin. Fails closed: any device or chain
/// error aborts the whole import (a partial account list presented as complete is how a
/// migration silently leaves funds behind).
fn discover_accounts_on_device(
    source: &mut dyn DeviceXpubSource,
    svc: &chain::ChainService,
    network: wallet::Network,
    types: &[ScriptType],
) -> ApiResult<(Vec<CapturedDescriptor>, Vec<AccountDiscovery>)> {
    let mut captured: Vec<CapturedDescriptor> = Vec::new();
    let mut account_zero: Vec<CapturedDescriptor> = Vec::with_capacity(types.len());
    let mut summary: Vec<AccountDiscovery> = Vec::with_capacity(types.len());
    for st in types {
        let mut imported = Vec::new();
        let mut stopped_at = None;
        for account in 0..ACCOUNT_CAP {
            let path = st.derivation_path_for_account(network, account);
            let (xpub, fingerprint) = source
                .account_xpub(&path, network, false)
                .map_err(ApiError::internal)?;
            let descriptor =
                wallet::descriptor_for_account(*st, &xpub, network, Some(&fingerprint), account)?;
            let footprint = account_footprint(svc, network, *st, &xpub)?;
            let cap = CapturedDescriptor {
                script_type: st.db_str().to_string(),
                account,
                path,
                xpub,
                fingerprint,
                descriptor,
            };
            if account == 0 {
                account_zero.push(cap.clone());
            }
            if footprint.used == 0 {
                stopped_at = Some(account);
                break;
            }
            imported.push(account);
            captured.push(cap);
        }
        summary.push(AccountDiscovery {
            script_type: st.db_str().to_string(),
            imported,
            stopped_at,
            cap: ACCOUNT_CAP,
            empty_fallback: false,
        });
    }
    if captured.is_empty() {
        for d in &mut summary {
            d.imported = vec![0];
            d.empty_fallback = true;
        }
        captured = account_zero;
    }
    Ok((captured, summary))
}

/// The shared tail of the two device imports (server USB above, browser below — D59):
/// validate every captured descriptor as a watch wallet, run the cross-role identity guard,
/// persist the set as the role's ACTIVE wallet (F1 replace semantics), log, answer.
#[allow(clippy::too_many_arguments)] // two call sites, every argument distinct; a struct would only rename them
fn finish_device_import(
    state: &AppState,
    generation: Option<u64>,
    role: &str,
    label: Option<&str>,
    source: &str,
    device: Option<&str>,
    captured: Vec<CapturedDescriptor>,
    discovery: Option<Vec<AccountDiscovery>>,
    audit: &str,
) -> ApiResult<Json<ImportResp>> {
    let network = state.network();
    let types: Vec<ScriptType> = captured
        .iter()
        .map(|c| parse_script_type(&c.script_type))
        .collect::<ApiResult<_>>()?;
    let set = DescriptorSet {
        entries: types
            .iter()
            .zip(&captured)
            .map(|(st, c)| wallet::DescriptorEntry { script_type: *st, descriptor: c.descriptor.clone() })
            .collect(),
    };
    for e in &set.entries {
        WatchWallet::from_descriptor(&e.descriptor, network)?;
    }
    let store = state.store_guard()?;
    // Under the store guard the write will use: the vault the device work started in must
    // still be the open one (F03). `None` = a caller that did not capture one.
    if let Some(generation) = generation {
        state.check_generation(generation)?;
    }
    let warning = check_cross_role_identity(
        &store,
        role,
        &captured.iter().map(|c| c.xpub.as_str()).collect::<Vec<_>>(),
        &captured.iter().map(|c| c.fingerprint.as_str()).collect::<Vec<_>>(),
        &set.entries.iter().map(|e| e.descriptor.as_str()).collect::<Vec<_>>(),
    )?;
    let import_entries: Vec<ImportEntry> = set
        .entries
        .iter()
        .zip(&captured)
        .map(|(e, c)| ImportEntry { script_type: e.script_type, account: c.account, descriptor: &e.descriptor, identity: &c.xpub })
        .collect();
    let outcome = persist_wallet_import(&store, role, label, source, device, &import_entries)?;
    let warning = merge_warning(warning, role, &outcome.dropped);
    let discovery_line = discovery
        .as_ref()
        .map(|d| format!(" discovery={}", describe_discovery(d)))
        .unwrap_or_default();
    log_event(&store, "wallet.imported_trezor", &format!(
        "role={role} descriptors={} accounts={} replaced={} {audit}{discovery_line}",
        set.entries.len(), describe_entries(&import_entries, network), outcome.replaced));
    Ok(Json(ImportResp {
        wallet_id: outcome.first_id,
        role: role.to_string(),
        descriptors: set.entries.len(),
        replaced: outcome.replaced,
        captured,
        account: None,
        path: None,
        warning,
        taproot_warning: taproot_destination_warning(role, &types),
        discovery,
        multisig: None,
    }))
}

/// The per-type discovery summary as one audit token, e.g.
/// `wpkh:0-2/stop@3,tr:0/stop@1,pkh:-/stop@0` (`cap` = the ceiling was reached).
fn describe_discovery(d: &[AccountDiscovery]) -> String {
    d.iter()
        .map(|a| {
            let imported = match (a.imported.first(), a.imported.last()) {
                (Some(f), Some(l)) if f == l => f.to_string(),
                (Some(f), Some(l)) => format!("{f}-{l}"),
                _ => "-".into(),
            };
            let stop = match a.stopped_at {
                Some(n) => format!("stop@{n}"),
                None => "cap".into(),
            };
            format!("{}:{imported}/{stop}{}", a.script_type, if a.empty_fallback { "/fallback0" } else { "" })
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// POST body for `/wallets/{role}/import-device` (D59): what a hardware wallet driven from
/// the BROWSER returned.
#[derive(Deserialize)]
pub struct ImportDeviceReq {
    pub label: Option<String>,
    /// The master key fingerprint the device reported (8 hex chars).
    pub fingerprint: String,
    /// One entry per (script type, account): the account xpub the device returned at
    /// `m/purpose'/coin'/account'`. Destination = exactly one; source = any number of
    /// distinct (type, account) pairs — the page's whole-wallet discovery hands over every
    /// used account (decision #14).
    pub accounts: Vec<DeviceAccountReq>,
    /// Whether the page asked the device to SHOW the xpub on its own screen. The page's
    /// claim — logged for the audit trail, never trusted for anything.
    #[serde(default)]
    pub display_verified: bool,
    /// The vault lifecycle generation the page read (`/vault/status`) BEFORE it talked to
    /// the device: when present, the import is refused (409) if a lock or another open
    /// happened meanwhile — the keys were gathered for a different vault (F03).
    #[serde(default)]
    pub vault_generation: Option<u64>,
    /// Transport label for the audit line (`webusb`).
    pub transport: Option<String>,
    /// The device family the page drove, one of [`DEVICE_FAMILIES`]: stored on the wallet row
    /// so the page can name and ask that device for the address check later. The page's claim:
    /// nothing else reads it. Absent = not recorded.
    pub device: Option<String>,
}

/// The device families a wallet row can name: the ids of the page's `HW_DEVICES`.
const DEVICE_FAMILIES: [&str; 5] = ["trezor", "ledger", "bitbox", "coldcard", "jade"];

/// One of [`DEVICE_FAMILIES`] (or none), or a 400.
fn check_device_family(device: Option<&str>) -> ApiResult<Option<&str>> {
    match device {
        Some(d) if !DEVICE_FAMILIES.contains(&d) => Err(ApiError::bad_request(format!(
            "device must be one of {}", DEVICE_FAMILIES.join(", ")
        ))),
        other => Ok(other),
    }
}

/// One account xpub the page fetched from the device.
#[derive(Deserialize)]
pub struct DeviceAccountReq {
    pub script_type: String,
    pub xpub: String,
    /// Decision #14: the hardened account index the page fetched this key at (default 0,
    /// so the pre-R10 request shape still works). The key must sit at exactly this index.
    pub account: Option<u32>,
}

/// An account index below the hardened range, or a 400.
fn check_account_index(account: Option<u32>) -> ApiResult<Option<u32>> {
    match account {
        Some(a) if a >= 0x8000_0000 => Err(ApiError::bad_request("account must be below 2147483648")),
        other => Ok(other),
    }
}

/// An 8-hex-char master fingerprint, or a 400 naming the problem.
fn parse_fingerprint(fp: &str) -> ApiResult<&str> {
    let fp = fp.trim();
    if fp.len() == 8 && fp.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(fp)
    } else {
        Err(ApiError::bad_request(format!(
            "fingerprint must be exactly 8 hex characters (e.g. '976d1a60'), got '{fp}'"
        )))
    }
}

/// POST /wallets/:role/import-device — import the account xpubs a hardware wallet driven
/// from the BROWSER returned (the `/hw/` module: bhwi WASM over WebUSB, D59). The server
/// drives USB only on the machine it runs on; on a StartOS box there is no device, so the
/// page drives the Trezor plugged into the user's computer and hands the results here.
///
/// Same contract and persistence as `import-trezor`, with the device I/O moved to the page.
/// The server never sees the device, so it validates what it is handed exactly as it
/// validates a paste — account-level key on the right network sitting at the account it is
/// labelled with, well-formed origin fingerprint, one entry for the destination, no
/// duplicate (type, account) — and records the source as `trezor-browser` (a
/// device-attested source key, for the cross-role guard) whatever the device was; the
/// family the page names goes in its own column. Whether the destination xpub was
/// shown on the device screen is the page's claim: logged, not trusted. The user's
/// comparison of the page against the device screen is the verification, as on the
/// server-USB path (N8).
pub async fn import_wallet_device(
    State(state): State<Arc<AppState>>,
    Path(role): Path<String>,
    Json(req): Json<ImportDeviceReq>,
) -> ApiResult<Json<ImportResp>> {
    if role != "old" && role != "new" {
        return Err(ApiError::bad_request("role must be 'old' or 'new'"));
    }
    let network = state.network();
    let fp = parse_fingerprint(&req.fingerprint)?;
    let device = check_device_family(req.device.as_deref())?;
    if req.accounts.is_empty() {
        return Err(ApiError::bad_request(
            "accounts must list at least one script type with its account xpub",
        ));
    }
    if role == "new" && req.accounts.len() != 1 {
        return Err(ApiError::bad_request(
            "the destination wallet takes exactly one script type and one account — every \
             output derives from one descriptor",
        ));
    }
    let mut seen: Vec<(ScriptType, u32)> = Vec::with_capacity(req.accounts.len());
    let mut captured = Vec::with_capacity(req.accounts.len());
    for a in &req.accounts {
        let st = parse_script_type(a.script_type.trim())?;
        let account = check_account_index(a.account)?.unwrap_or(0);
        if seen.contains(&(st, account)) {
            return Err(ApiError::bad_request(format!(
                "script type '{}' account {account} is listed twice", st.db_str()
            )));
        }
        let xpub = a.xpub.trim();
        let descriptor = wallet::descriptor_for_account(st, xpub, network, Some(fp), account)?;
        seen.push((st, account));
        captured.push(CapturedDescriptor {
            script_type: st.db_str().to_string(),
            account,
            path: st.derivation_path_for_account(network, account),
            xpub: xpub.to_string(),
            fingerprint: fp.to_string(),
            descriptor,
        });
    }
    let transport = req.transport.as_deref().unwrap_or("browser");
    finish_device_import(
        &state,
        req.vault_generation,
        &role,
        req.label.as_deref(),
        "trezor-browser",
        device,
        captured,
        None,
        &format!("path=browser transport={transport} display_verified={}", req.display_verified),
    )
}

/// POST body for `/wallets/{role}/discover` (decision #14): one round of the page-driven
/// whole-wallet account discovery — the account keys the page just fetched from the device.
#[derive(Deserialize)]
pub struct DiscoverReq {
    /// The master key fingerprint the device reported (8 hex chars).
    pub fingerprint: String,
    /// The (script type, account, xpub) probes of this round.
    pub accounts: Vec<DeviceAccountReq>,
}

/// One probe's answer: whether the account was ever used, and the counts the page's
/// progress line shows.
#[derive(Serialize, Clone, Debug)]
pub struct DiscoverEntry {
    pub script_type: String,
    pub account: u32,
    pub path: String,
    /// Any electrum history on the account's first [`DISCOVERY_ADDRESS_GAP`] addresses of
    /// either chain — the discovery stop rule's input.
    pub has_history: bool,
    pub used_addresses: usize,
    pub funded_addresses: usize,
    pub balance_sats: i64,
}

#[derive(Serialize)]
pub struct DiscoverResp {
    pub network: String,
    pub address_gap: u32,
    /// The per-type ceiling the page must stop at.
    pub account_cap: u32,
    pub entries: Vec<DiscoverEntry>,
}

/// POST /wallets/:role/discover — the chain half of the page-driven BIP44 account discovery
/// (decision #14). The device is reachable only from the page (WebUSB), so the page runs
/// the loop: round k, it fetches account k for every script type still alive, posts the
/// keys here, and drops each type whose account k has no history; it stops per type at
/// the first empty account or at `account_cap`, then imports the used accounts through
/// `import-device`. Read-only and stateless: no wallet rows, no address rows, one audit
/// line without the xpubs. Every probe is validated to import grade first (account key,
/// right network, at the account it is labelled with) so a key that would later fail the
/// import is refused before any chain traffic.
pub async fn discover_accounts(
    State(state): State<Arc<AppState>>,
    Path(role): Path<String>,
    Json(req): Json<DiscoverReq>,
) -> ApiResult<Json<DiscoverResp>> {
    if role != "old" && role != "new" {
        return Err(ApiError::bad_request("role must be 'old' or 'new'"));
    }
    let network = state.network();
    let fp = parse_fingerprint(&req.fingerprint)?;
    if req.accounts.is_empty() {
        return Err(ApiError::bad_request("accounts must list at least one (script_type, account, xpub) probe"));
    }
    let mut seen: Vec<(ScriptType, u32)> = Vec::with_capacity(req.accounts.len());
    let mut probes: Vec<(ScriptType, u32, String)> = Vec::with_capacity(req.accounts.len());
    for a in &req.accounts {
        let st = parse_script_type(a.script_type.trim())?;
        let account = check_account_index(a.account)?.unwrap_or(0);
        if seen.contains(&(st, account)) {
            return Err(ApiError::bad_request(format!(
                "script type '{}' account {account} is listed twice", st.db_str()
            )));
        }
        let xpub = a.xpub.trim();
        wallet::descriptor_for_account(st, xpub, network, Some(fp), account)?;
        seen.push((st, account));
        probes.push((st, account, xpub.to_string()));
    }
    drop(state.store_guard()?); // open-vault check, dropped before anything slow
    let backend = state.chain_backend()?;
    let entries = tokio::task::spawn_blocking(move || -> ApiResult<Vec<DiscoverEntry>> {
        let svc = chain::ChainService::new(backend, network)?;
        probes
            .into_iter()
            .map(|(st, account, xpub)| {
                let f = account_footprint(&svc, network, st, &xpub)?;
                Ok(DiscoverEntry {
                    script_type: st.db_str().to_string(),
                    account,
                    path: st.derivation_path_for_account(network, account),
                    has_history: f.used > 0,
                    used_addresses: f.used,
                    funded_addresses: f.funded,
                    balance_sats: f.balance_sats,
                })
            })
            .collect()
    })
    .await
    .map_err(|e| ApiError::internal(format!("discovery task: {e}")))??;
    {
        let store = state.store_guard()?;
        log_event(&store, "wallet.discover", &format!(
            "role={role} probed={} history={}",
            entries.iter().map(|e| format!("{}@{}", e.script_type, e.account)).collect::<Vec<_>>().join(","),
            entries.iter().filter(|e| e.has_history).map(|e| format!("{}@{}", e.script_type, e.account)).collect::<Vec<_>>().join(","),
        ));
    }
    Ok(Json(DiscoverResp {
        network: format!("{network:?}"),
        address_gap: DISCOVERY_ADDRESS_GAP,
        account_cap: ACCOUNT_CAP,
        entries,
    }))
}

/// POST /txs/:id/sign-trezor — sign a built (awaiting_signature) tx directly on the connected
/// Trezor. Returns the signed tx (the caller then broadcasts, or uses submit flow).
///
/// NOTE: like import-trezor, the passphrase is entered on the device's screen and a host PIN
/// matrix isn't surfaced through the web UI. If the device streams a serialized signed tx,
/// we return it; otherwise we error to the export-PSBT fallback.
pub async fn sign_tx_trezor(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    let network = state.network();
    // State precheck (audit §7 note 38) + fetch the unsigned PSBT. Refuse BEFORE any
    // device interaction unless the tx is actually awaiting a signature: without this the
    // route drove the user through a full on-device confirmation for e.g. an
    // already-confirmed tx, failing only at the final transition — after the human had
    // already approved a spend on the device screen. The state can still change while the
    // device session runs; the transition at the end remains the authoritative gate.
    let (psbt, identity, vault_uuid) = {
        let store = state.store_guard()?;
        let engine = Engine::new(&store);
        let st = engine.tx_state(id)?;
        // Decision #20 item 4: a multisig coin is never signed on the device from here —
        // refused in any state, before any USB I/O.
        if tx_multisig_signatures(&store, id).is_some() {
            return Err(ApiError::conflict(MULTISIG_DEVICE_REFUSAL));
        }
        if st != engine::TxState::AwaitingSignature {
            return Err(ApiError::conflict(format!(
                "cannot sign tx {id}: state is '{}', not 'awaiting_signature'{}",
                st.db_str(),
                match st {
                    engine::TxState::Signed => " — it is already signed",
                    engine::TxState::Queued => " — build it first",
                    _ => "",
                }
            )));
        }
        // The identity nonce is read WITH the PSBT (audit N3): the device session below can
        // take minutes, during which the plan can be reset and regenerated — the write at
        // the end must land on this exact build or not at all. Same for the vault UUID: the
        // open vault can be switched while the device blocks (audit F2's sign-path variant).
        let psbt = store.conn().query_row(
            "SELECT psbt_base64 FROM psbts WHERE planned_tx_id=?1 AND kind='unsigned' ORDER BY id DESC LIMIT 1",
            [id], |r| r.get::<_, String>(0))
            .map_err(|_| ApiError::not_found("no unsigned PSBT — build the tx first"))?;
        (psbt, engine.tx_identity(id)?, store.vault_uuid()?)
    };

    // USB HID I/O is blocking and can take seconds (device prompts, timeouts) — run it on a
    // blocking thread; only strings cross the boundary (P2.2).
    let psbt_for_task = psbt.clone();
    let signed = tokio::task::spawn_blocking(move || {
        let service = trezor::TrezorService::new();
        let mut handler = trezor::OnDevice;
        trezor::sign_psbt_to_tx(&service, &psbt_for_task, network, &mut handler)
    })
    .await
    .map_err(|e| format!("trezor task: {e}"))
    .and_then(|r| r.map_err(|e| format!("trezor sign: {e}")));
    let signed = match signed {
        Ok(s) => s,
        Err(e) => {
            // The refusal belongs in the audit trail (R9 finding): a reject on the device,
            // an unplug mid-sign, a wrong passphrase, or an input type this path cannot
            // sign all end here — and until now left no trace but the HTTP error.
            if let Ok(store) = state.store_guard() {
                log_event(&store, "tx.sign_failed", &format!("id={id} {}", crate::scheduler::redact_for_log(&e)));
            }
            return Err(ApiError::internal(e));
        }
    };

    // Fix B: the device-serialized tx must match the planned PSBT exactly (inputs, outputs,
    // locktime). A faulty/compromised device returning a different tx is rejected here —
    // never recorded, never broadcast — and logged like the browser path's rejection.
    if let Err(e) = check_signed_result(&psbt, &signed.raw_hex) {
        if let Ok(store) = state.store_guard() {
            log_event(&store, "tx.sign_verification_failed", &format!("id={id} {e}"));
        }
        return Err(ApiError::bad_request(format!("signed tx does not match the plan — REJECTED: {e}")));
    }

    // Record signed: blob + txid + transition in ONE transaction, CASed on the identity
    // captured with the PSBT (audit N3 / §7 notes 20+37) and refused outright if the open
    // vault changed during the device session (audit F2). A stale device result can no
    // longer rebind to a different transaction on a reused id, and a refused transition
    // leaves no orphaned signed blob behind.
    let store = state.store_guard()?;
    if store.vault_uuid()? != vault_uuid {
        return Err(ApiError::conflict(
            "the open vault changed while the device session was in progress — nothing was \
             recorded; reopen the original vault and sign again"));
    }
    let engine = Engine::new(&store);
    engine.record_signed(id, &signed.raw_hex, &signed.txid, &identity, now_unix()).map_err(|e| match e {
        engine::Error::IllegalTransition { ref from, .. } => ApiError::conflict(format!(
            "the transaction changed while the device session was in progress (state now \
             '{from}') — nothing was recorded; re-check the plan and sign again")),
        other => other.into(),
    })?;
    log_event(&store, "tx.signed_trezor", &format!("id={id} txid={}", signed.txid));
    Ok(Json(serde_json::json!({ "id": id, "txid": signed.txid, "raw_hex": signed.raw_hex, "state": "signed" })))
}

/// Every signed single-sig result, before it is recorded: it is the transaction that was
/// built, signed with SIGHASH_ALL ([`wallet::verify_signed_blob`]). For a send with several
/// coins every signature is proven too ([`wallet::prove_signed_tx`]): one bad signature
/// among them would hold all the coins until the send window and only then fail. A one-coin
/// send leaves that to the network, as before. (A multisig result is proven by the merge.)
fn check_signed_result(unsigned_psbt_b64: &str, signed_tx_hex: &str) -> wallet::Result<()> {
    wallet::verify_signed_blob(unsigned_psbt_b64, signed_tx_hex)?;
    let several = trezor::parse_psbt_base64(unsigned_psbt_b64).map_or(true, |p| p.inputs.len() > 1);
    if several { wallet::prove_signed_tx(unsigned_psbt_b64, signed_tx_hex) } else { Ok(()) }
}

/// GET /wallets/old/utxos — list the old wallet's UTXOs, with plan-claim status.
/// Shows ALL on-chain UTXOs (spent_in_plan just marks whether the active plan claimed them);
/// the UI displays the status so the user sees what's available vs. already planned.
pub async fn list_old_utxos(State(state): State<Arc<AppState>>) -> ApiResult<Json<Vec<UtxoJson>>> {
    let store = state.store_guard()?;
    // Only coins of an ACTIVE source wallet exist as far as the UI is concerned (D50): a row
    // left under a superseded wallet id is a phantom the current key cannot spend.
    let mut stmt = store.conn().prepare(
        "SELECT u.outpoint, u.amount_sats, u.address, u.confirmations, u.spent_in_plan,
                u.is_change, u.confirmed_height, u.confirmed_at_ts, u.address_history_count,
                (SELECT COUNT(*) FROM utxos u2 WHERE u2.address = u.address) AS coins_on_address,
                u.wallet_id, u.script_type, w.account, u.key_visible
         FROM utxos u JOIN wallets w ON w.id = u.wallet_id AND w.active = 1
         ORDER BY u.amount_sats DESC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            let spent: i64 = r.get(4)?;
            let is_change: i64 = r.get(5)?;
            Ok(UtxoJson {
                outpoint: r.get(0)?,
                amount_sats: r.get(1)?,
                address: r.get(2)?,
                is_change: is_change == 1,
                confirmations: r.get(3)?,
                planned: spent == 1,
                confirmed_height: r.get(6)?,
                confirmed_at_ts: r.get(7)?,
                address_history_count: r.get(8)?,
                coins_on_address: r.get(9)?,
                wallet_id: r.get(10)?,
                script_type: r.get(11)?,
                account: r.get(12)?,
                key_visible: r.get(13)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(rows))
}

// ---------- plan ----------

/// The freshness-checked destination address pool for one plan generation (audit N2).
struct DestinationPool {
    /// Addresses cleared to enter the plan, with their derivation indices, ascending.
    /// When `checked`, every one was verified to have NO on-chain history.
    fresh: Vec<(String, i64)>,
    /// Drawn addresses REJECTED because the chain shows history on them (previous tranche
    /// through an erased vault, or concurrent use of the destination wallet).
    skipped_used: Vec<(String, i64)>,
    /// Whether the chain check actually ran (false = test-network degradation only).
    checked: bool,
}

/// Refill rounds before concluding the destination is in active use elsewhere: each round
/// draws replacements for used addresses, so 10 rounds tolerate up to ~10× the pool size
/// of consecutively used indices (a large earlier tranche) without looping forever.
const MAX_FRESHNESS_ROUNDS: usize = 10;

/// Draw `need` destination addresses above the persisted cursor and verify each against
/// the chain before it may enter a plan (audit N2): "fresh address per output" was
/// enforced purely from the local DB's high-water mark, which cannot see a previous
/// tranche funded through a since-erased vault or the same wallet handing out addresses
/// in other software. Used addresses are skipped and replaced by higher indices.
///
/// Failure policy: on MAINNET a check that cannot run refuses to plan (fail-closed —
/// committing possibly-used addresses is the exact clustering this tool exists to avoid);
/// test networks proceed with `checked: false` so dev flows without a reachable node keep
/// working, and the caller surfaces the degradation.
///
/// Network I/O — call on a blocking thread WITHOUT the store lock held.
fn draw_fresh_destination_pool(
    desc: &str,
    network: wallet::Network,
    high_water: i64,
    need: usize,
    backend: chain::ChainBackend,
) -> ApiResult<DestinationPool> {
    fn draw(w: &mut WatchWallet, n: usize) -> ApiResult<Vec<(String, i64)>> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let (a, idx) = w.reveal_next_address_indexed()?;
            out.push((a, idx as i64));
        }
        Ok(out)
    }
    let mut wallet = WatchWallet::from_descriptor(desc, network)?;
    for _ in 0..(high_water + 1) {
        // Skip indices 0..=high_water (already handed out).
        wallet.reveal_next_address()?;
    }
    let mut candidates = draw(&mut wallet, need)?;

    let mainnet = matches!(network, wallet::Network::Bitcoin);
    let refuse = |e: &dyn std::fmt::Display| {
        ApiError::internal(format!(
            "could not verify the destination addresses are unused against the chain ({e}) — \
             refusing to commit a mainnet plan whose addresses might already have history; \
             check the node connection and regenerate"
        ))
    };
    let svc = match chain::ChainService::new(backend, network) {
        Ok(svc) => svc,
        Err(e) if mainnet => return Err(refuse(&e)),
        Err(e) => {
            tracing::warn!(error = %e, "destination freshness check unavailable — proceeding UNCHECKED (test network)");
            return Ok(DestinationPool { fresh: candidates, skipped_used: Vec::new(), checked: false });
        }
    };

    let mut fresh: Vec<(String, i64)> = Vec::with_capacity(need);
    let mut skipped: Vec<(String, i64)> = Vec::new();
    let mut rounds = 0usize;
    while fresh.len() < need {
        rounds += 1;
        if rounds > MAX_FRESHNESS_ROUNDS {
            return Err(ApiError::conflict(format!(
                "the destination wallet shows on-chain history on {} consecutive drawn \
                 addresses — it looks actively in use elsewhere. Verify the destination \
                 xpub is the fresh wallet you intend (or pause its use in other software), \
                 then regenerate",
                skipped.len(),
            )));
        }
        let batch: Vec<String> = candidates.iter().map(|(a, _)| a.clone()).collect();
        let statuses = match svc.address_statuses(&batch) {
            Ok(s) => s,
            Err(e) if mainnet => return Err(refuse(&e)),
            Err(e) => {
                tracing::warn!(error = %e, "destination freshness check failed mid-draw — proceeding UNCHECKED (test network)");
                fresh.extend(candidates);
                return Ok(DestinationPool { fresh, skipped_used: skipped, checked: false });
            }
        };
        for (cand, status) in candidates.into_iter().zip(statuses) {
            if status.tx_count > 0 {
                skipped.push(cand);
            } else {
                fresh.push(cand);
            }
        }
        candidates = if fresh.len() < need { draw(&mut wallet, need - fresh.len())? } else { Vec::new() };
    }
    Ok(DestinationPool { fresh, skipped_used: skipped, checked: true })
}

/// POST /plan/generate — build a migration plan from the source wallet's UTXOs + dial.
///
/// Fee rate: live electrum estimate (6-block target) is the market center; the planner applies
/// its ±25% jitter band around it. The estimate comes from an UNTRUSTED server, so it is
/// clamped to `FeeContext::MAX_AUTO_SAT_PER_VB`, surfaced as `fee_source: "live-clamped"`
/// (audit N10). Regtest's mempool/electrs returns no fee data → we fall back to 5 sat/vB
/// there; on MAINNET a missing estimate errors instead of silently planning at 5 sat/vB
/// (stuck-tx risk, audit §7#59). A manual `fee_range_sat_per_vb` overrides the center with
/// its midpoint (jitter still applies inside).
///
/// D65: coins that would lose more than `FeeContext::MAX_COIN_FEE_PERCENT` of themselves
/// are skipped and reported (`skipped_coins`, the notes, an event); a plan whose fees
/// exceed `FeeContext::MAX_PLAN_FEE_PERCENT` of the amount moved is refused with the
/// numbers unless the range is manual (then `fee_warning`). Both bound what a fee spike
/// or a lying server under the automatic ceiling can cost.
pub async fn generate_plan(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PlanReq>,
) -> ApiResult<Json<PlanResp>> {
    let dial = Dial::new(req.dial)?;
    let shape = if req.whole_coins { planner::OutputShape::Whole } else { planner::OutputShape::Split };
    let min_output = resolve_min_output(req.min_output_sats)?;
    let order = planner::SendOrder::from_switch(req.key_visible_first);

    // Manual fee range: both ends bounded — an unbounded `hi` let a fat-fingered
    // 100000 sat/vB range burn the whole balance as fees (the midpoint is what's used).
    // The bound IS the planner's own ceiling, so the two cannot drift apart (audit N10).
    if let Some((lo, hi)) = req.fee_range_sat_per_vb {
        let max = FeeContext::MAX_SAT_PER_VB;
        // D107: down to the 0.1 sat/vB minimum relay — no node accepts less.
        let min = FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB;
        if !(lo.is_finite() && hi.is_finite() && lo >= min - FeeContext::RATE_EPSILON_SAT_PER_VB && hi >= lo && lo <= max && hi <= max) {
            return Err(ApiError::bad_request(format!(
                "fee_range must be sat/vB from {min} (the minimum relay fee) with hi >= lo (both at most {max})",
            )));
        }
    }

    // Phase 1 (short lock): gather UTXOs + the destination wallet and its handout cursor.
    let (utxos, others, (new_wallet_id, new_desc), high_water, vault_uuid, scope_line) = {
        let store = state.store_guard()?;

        // A latest plan with ANY non-confirmed tx is still active: the scheduler drives only
        // the latest plan, so a new one would silently strand the old plan's in-flight
        // (signed/broadcasting) txs. A fully-confirmed or completed latest plan never
        // blocks — completed migrations must not gate new ones (D21 #6). Re-checked in
        // phase 3 under the commit's own lock (audit §7 note 23).
        if latest_plan_is_active(&store)? {
            return Err(active_plan_refusal(&store));
        }
        // Decision #14: the plan's scope — every active source row, or the named ones.
        let scope = resolve_source_scope(&store, req.source_wallet_ids.as_deref())?;
        let scope_ids: Option<Vec<i64>> = scope.as_ref().map(|s| s.iter().map(|(id, ..)| *id).collect());
        let scope_line = describe_scope(&store, scope.as_deref())?;
        let (utxos, others) = select_coins(load_planner_utxos(&store, scope_ids.as_deref())?, req.selected_outpoints.as_deref());
        if let Some(sel) = &req.selected_outpoints {
            if utxos.is_empty() {
                return Err(ApiError::bad_request("selection matched no unspent UTXOs"));
            }
            let asked: std::collections::HashSet<&String> = sel.iter().collect();
            log_event(&store, "plan.selection", &format!("selected={}", asked.len()));
        }
        if utxos.is_empty() {
            return Err(ApiError::bad_request(match &scope_line {
                Some(s) => format!("no unspent UTXOs in the selected source accounts ({s})"),
                None => "no unspent UTXOs in the source wallet".to_string(),
            }));
        }
        let dest = active_destination(&store)?;
        // The handout cursor is that row's persisted high-water derivation index (Fix C):
        // BDK wallets are in-memory (D2), so without it every plan would re-derive from
        // index 0 and reuse addresses.
        let high_water: i64 = store.conn().query_row(
            "SELECT COALESCE(MAX(derivation_index), -1) FROM addresses WHERE wallet_id = ?1",
            [dest.0], |r| r.get(0),
        ).unwrap_or(-1); // empty table on old vaults = start at 0
        (utxos, others, dest, high_water, store.vault_uuid()?, scope_line)
    };

    // Phases 1.5 and 2 (NO store lock): the destination address pool and the fee.
    let inputs = draw_plan_inputs(&state, &new_desc, high_water, utxos.len(), req.fee_range_sat_per_vb).await?;
    let made = make_plan(&utxos, &others, &inputs, dial, shape, min_output, order, req.fee_range_sat_per_vb.is_some(), scope_line.as_deref())?;

    // Phase 3 (short lock): re-validate everything phase 1 read, THEN persist + claim inputs
    // (double-spend guard) + record the address handout (no-reuse cursor) via the engine —
    // one transaction. The re-checks run under the same lock hold as the commit, so they
    // are atomic with respect to every other route:
    //   - vault UUID and destination row ([`recheck_vault_and_destination`]);
    //   - the active-plan gate (audit §7 note 23): two concurrent generates with disjoint
    //     selections both passed phase 1; only the first may commit, or the earlier plan's
    //     signed txs strand (the scheduler drives only the latest plan).
    let plan_id = {
        let store = state.store_guard()?;
        recheck_vault_and_destination(&store, &vault_uuid, new_wallet_id, &new_desc)?;
        if latest_plan_is_active(&store)? {
            return Err(active_plan_refusal(&store));
        }
        let engine = Engine::new(&store);
        let plan_id = engine.commit_plan(&made.plan, dial, Some(new_wallet_id), &made.handed_out, Some(&made.notes))?;
        // Decision #13: the shape is a property of the plan, shown on every later visit.
        store.conn().execute(
            "UPDATE plans SET output_shape = ?1, min_output_sats = ?3, key_visible_first = ?4 WHERE id = ?2",
            rusqlite::params![shape.as_str(), plan_id, min_output as i64, order.is_key_visible_first()],
        )?;
        log_plan_made(&store, plan_id, dial, shape, min_output, order, scope_line.as_deref(), &inputs, &made);
        plan_id
    };
    plan_resp(&state, plan_id, made, shape, min_output, order)
}

/// The destination a plan pays: descriptor AND wallet id from the SAME (single active)
/// row — never two queries that can disagree (audit F1: the old code read the oldest
/// matching descriptor but recorded the cursor under the newest id, so a corrected import
/// could still pay the previous wallet).
fn active_destination(store: &store::Store) -> ApiResult<(i64, String)> {
    store.conn().query_row(
        "SELECT id, descriptor FROM wallets WHERE role='new' AND active=1 ORDER BY id DESC LIMIT 1",
        [], |r| Ok((r.get(0)?, r.get(1)?)),
    ).map_err(|_| ApiError::bad_request("import the destination wallet first"))
}

/// The commit-time re-checks of what the read phase saw, under the commit's own lock:
///   - vault UUID (audit F2): a vault switched during the network phases must never
///     receive a plan derived from another vault's coins;
///   - the destination row (audit F1 family): an import that replaced the destination
///     mid-generate would leave a plan paying the OLD wallet's addresses recorded under
///     the NEW wallet's cursor.
fn recheck_vault_and_destination(store: &store::Store, vault_uuid: &str, new_wallet_id: i64, new_desc: &str) -> ApiResult<()> {
    if store.vault_uuid()? != vault_uuid {
        return Err(ApiError::conflict(
            "the open vault changed while the plan was being prepared — nothing was \
             committed; regenerate in the vault you intend"));
    }
    let current_dest: Option<(i64, String)> = store.conn().query_row(
        "SELECT id, descriptor FROM wallets WHERE role='new' AND active=1 ORDER BY id DESC LIMIT 1",
        [], |r| Ok((r.get(0)?, r.get(1)?)),
    ).ok();
    if current_dest.as_ref() != Some(&(new_wallet_id, new_desc.to_string())) {
        return Err(ApiError::conflict(
            "the destination wallet changed while the plan was being prepared — nothing \
             was committed; regenerate against the current destination"));
    }
    Ok(())
}

/// What a plan is made with from outside the store: the destination address pool and the
/// fee (phases 1.5 and 2 of `/plan/generate`, shared with Redraw).
struct PlanInputs {
    network: wallet::Network,
    addrs: Vec<String>,
    handed_out: Vec<(String, i64)>,
    stale_skipped: Vec<(String, i64)>,
    freshness_checked: bool,
    fee: LiveFee,
}

/// Network work — run WITHOUT the store lock: draw the destination pool above `high_water`
/// for `coins` coins and choose the fee (the manual range's midpoint, or the live estimate).
async fn draw_plan_inputs(
    state: &Arc<AppState>,
    new_desc: &str,
    high_water: i64,
    coins: usize,
    fee_range: Option<(f64, f64)>,
) -> ApiResult<PlanInputs> {
    let network = state.network();
    // Phase 1.5 (NO store lock; blocking thread): draw the destination address pool above
    // the cursor and verify each drawn address has NO on-chain history before it can enter
    // a plan (audit N2). The local high-water alone cannot see a previous tranche funded
    // through an erased vault, or the destination wallet concurrently handing out the same
    // indices in other software — the chain can. Used addresses are skipped (never drawn
    // into the plan) and surfaced; on MAINNET a failed check refuses to plan (fail-closed),
    // test networks proceed with `address_freshness: "unchecked"` so dev flows without a
    // reachable node keep working.
    let need = coins * 6 + 8;
    let (addrs, handed_out, stale_skipped, freshness_checked) = {
        let backend = state.chain_backend()?;
        let desc = new_desc.to_string();
        let pool = tokio::task::spawn_blocking(move || {
            draw_fresh_destination_pool(&desc, network, high_water, need, backend)
        })
        .await
        .map_err(|e| ApiError::internal(format!("address pool task: {e}")))??;
        let addrs: Vec<String> = pool.fresh.iter().map(|(a, _)| a.clone()).collect();
        (addrs, pool.fresh, pool.skipped_used, pool.checked)
    };

    // Phase 2 (NO store lock): fee context. Live estimate from the configured node (blocking
    // electrum call — spawn_blocking, P2.2); manual override wins. The live number comes from
    // an UNTRUSTED server (Tor-by-default steers users toward public onions), so it is capped
    // at the automatic ceiling — far below the manual cap: 1000 sat/vB is a plausible EXPLICIT
    // override in an extreme market, but an automatic path silently paying a hostile server's
    // rate is not — and the clamp is surfaced as `fee_source: "live-clamped"` + an event, not
    // applied silently (audit N10; the planner re-clamps after jitter as defense in depth).
    // No usable estimate: regtest/testnet fall back to a conservative 5 sat/vB, surfaced as
    // `fee_source: "fallback"` so the UI can warn; MAINNET errors instead — a silent
    // min-relay plan risks stuck txs inside bounded windows (audit §7#59).
    // The BAND cap handed to the planner (post-remediation fee-band LOW / D52): the
    // ceiling above applied to the jitter CENTER only, so a hostile estimate clamped to
    // 500 still planned bands up to 500 × 1.25 × 1.1 = 687.5 sat/vB. Every path now
    // names its effective ceiling — the automatic one for anything the server said (live,
    // live-clamped, or the fallback), the user's own `hi` for a manual range — and the
    // planner clamps each band to it after jitter.
    let fee = if let Some((lo, hi)) = fee_range {
        LiveFee { market_sat_per_vb: (lo + hi) / 2.0, source: "override", band_cap: hi, clamped_from: None, note: None }
    } else {
        let backend = state.chain_backend()?;
        let est = tokio::task::spawn_blocking(move || {
            chain::ChainService::new(backend, network).and_then(|svc| svc.estimate_fee(6))
        })
        .await
        .map_err(|e| ApiError::internal(format!("fee task: {e}")))?;
        classify_live_fee(est, matches!(network, wallet::Network::Bitcoin))?
    };
    Ok(PlanInputs { network, addrs, handed_out, stale_skipped, freshness_checked, fee })
}

/// A plan made from coins and [`PlanInputs`], with what it skipped and why — not yet
/// written. Pure (no store, no network): `/plan/generate` makes it before its commit,
/// Redraw inside its one engine step.
struct MadePlan {
    plan: planner::MigrationPlan,
    /// The addresses the plan consumed (only these are recorded as handed out).
    handed_out: Vec<(String, i64)>,
    /// What making it had to say: kept with the plan and answered by every plan endpoint.
    notes: store::PlanNotes,
}

/// `others`: the unspent source coins that are not asked for, only to name the ones that stay
/// on an address the plan spends from.
#[allow(clippy::too_many_arguments)]
fn make_plan(
    utxos: &[planner::InputUtxo],
    others: &[planner::InputUtxo],
    inputs: &PlanInputs,
    dial: Dial,
    shape: planner::OutputShape,
    min_output: u64,
    order: planner::SendOrder,
    manual_fee: bool,
    scope_line: Option<&str>,
) -> ApiResult<MadePlan> {
    let market_sat_per_vb = inputs.fee.market_sat_per_vb;
    let fee_source = inputs.fee.source;
    let fee = FeeContext {
        market_sat_per_vb,
        now_unix: now_unix(),
    };

    // Coins not worth moving — a dust grief (anyone can send 600 sats to a public old
    // address) or a coin that would lose more than its share to fees at this rate (D65) —
    // must not block the whole plan: skipped and reported (see `plan_skipping_uneconomical`).
    let mut rng = rand::rngs::OsRng;
    let planner::PlanOutcome { mut plan, addresses_consumed: consumed, skipped } =
        plan_skipping_uneconomical(utxos, &inputs.addrs, dial, &fee, inputs.fee.band_cap, shape, min_output, order, fee_source, &mut rng)?;
    // D65 plan-level fee guard: a plan that would burn more than 10% of what it moves is
    // refused unless the user set the fee range by hand (then planned with a warning that
    // is kept with the plan and logged). Nothing has been written yet — a refusal
    // here leaves no trace.
    let fee_warning = plan_fee_guard(&plan, market_sat_per_vb, fee_source, manual_fee)?;
    // Decision #14: a scoped plan says so in its own record — the rest of the wallet is
    // for a later plan, and each account's coins never share a transaction with another's.
    if let Some(s) = scope_line {
        plan.privacy_notes.push_str(&format!(
            " Scope: {s} — the other accounts' coins stay on the old seed for a later plan."));
    }

    // Record ONLY the addresses the planner actually consumed. The pool above is
    // over-provisioned (6/utxo + 8); recording the unused tail as handed out burned a
    // large derivation-index gap per plan — across plans (or a reset + regenerate) the
    // on-chain gap in the destination wallet exceeded the standard BIP-44 gap limit of
    // 20, so a normal restore of the new seed could MISS migrated funds.
    let mut handed_out = inputs.handed_out.clone();
    handed_out.truncate(consumed);
    let notes = store::PlanNotes {
        fee_source: fee_source.into(),
        fee_sat_per_vb: market_sat_per_vb,
        fee_note: inputs.fee.note.clone(),
        fee_warning,
        // Two reasons, reported separately everywhere (D65 uneconomical, D68 unconfirmed).
        skipped_coins: coins_left_behind(&plan, &skipped, utxos, others),
        address_freshness: if inputs.freshness_checked { "checked" } else { "unchecked" }.into(),
        stale_addresses_skipped: inputs.stale_skipped.iter().map(|(a, _)| a.clone()).collect(),
    };
    Ok(MadePlan { plan, handed_out, notes })
}

/// The events a newly written plan logs: `plan.generated` (its fee source is read back by
/// the plan gate's redraw answer) and every note on how it was made.
#[allow(clippy::too_many_arguments)]
fn log_plan_made(
    store: &store::Store,
    plan_id: i64,
    dial: Dial,
    shape: planner::OutputShape,
    min_output: u64,
    order: planner::SendOrder,
    scope_line: Option<&str>,
    inputs: &PlanInputs,
    made: &MadePlan,
) {
    let fee_source = inputs.fee.source;
    let market_sat_per_vb = inputs.fee.market_sat_per_vb;
    log_event(store, "plan.generated", &format!(
        "plan_id={plan_id} dial={} txs={} fee_source={fee_source} fee_sat_per_vb={market_sat_per_vb} shape={} min_output_sats={min_output} key_visible_first={} scope={}",
        dial.value(), made.plan.tx_count, shape.as_str(), order.is_key_visible_first(), scope_line.unwrap_or("all")));
    if shape == planner::OutputShape::Whole {
        log_event(store, "plan.whole_coins", &format!(
            "plan_id={plan_id} — planned as WHOLE COINS by request (decision #13): one output per \
             transaction, no amount splitting; old coins are pairable with new ones by amount"));
    }
    if fee_source == "fallback" {
        log_event(store, "plan.fee_fallback", &format!(
            "{} — planned at the 5 sat/vB default; consider a manual fee range",
            inputs.fee.note.as_deref().unwrap_or("electrum fee estimate unavailable")));
    }
    if let Some(raw) = inputs.fee.clamped_from {
        log_event(store, "plan.fee_clamped", &format!(
            "electrum fee estimate {raw:.1} sat/vB exceeds the automatic ceiling of {} — \
             planned with every fee band capped at the ceiling; a hostile or broken server \
             may be feeding inflated rates. A manual fee range (up to {}) can override \
             deliberately.",
            FeeContext::MAX_AUTO_SAT_PER_VB, FeeContext::MAX_SAT_PER_VB));
    }
    let store::SkippedCoins { uneconomical, unconfirmed, not_selected } = &made.notes.skipped_coins;
    if !uneconomical.outpoints.is_empty() {
        log_event(store, "plan.dust_skipped", &format!(
            "excluded {} coin(s) ({} sats) uneconomical at {} sat/vB ({fee_source}) — \
             each would lose more than {}% of its value to fees: {}",
            uneconomical.outpoints.len(), uneconomical.sats, fmt_rate(market_sat_per_vb),
            FeeContext::MAX_COIN_FEE_PERCENT, uneconomical.outpoints.join(",")));
    }
    if !unconfirmed.outpoints.is_empty() {
        log_event(store, "plan.unconfirmed_skipped", &format!(
            "set aside {} coin(s) ({} sats) with zero confirmations (D68) — never planned \
             until mined; they enter the next plan once a block includes them: {}",
            unconfirmed.outpoints.len(), unconfirmed.sats, unconfirmed.outpoints.join(",")));
    }
    let stay_on_planned: Vec<&str> = [&uneconomical.on_planned_address, &unconfirmed.on_planned_address, &not_selected.outpoints]
        .into_iter().flatten().map(String::as_str).collect();
    if !stay_on_planned.is_empty() {
        log_event(store, "plan.address_split", &format!(
            "{} coin(s) stay on an address this plan spends from: {}",
            stay_on_planned.len(), stay_on_planned.join(",")));
    }
    if let Some(w) = &made.notes.fee_warning {
        log_event(store, "plan.fee_warning", w);
    }
    if !inputs.stale_skipped.is_empty() {
        log_event(store, "plan.stale_addresses_skipped", &format!(
            "{} destination address(es) already have on-chain history — skipped, plan \
             advanced past them (previous tranche or concurrent wallet use): {}",
            inputs.stale_skipped.len(),
            inputs.stale_skipped.iter().map(|(a, i)| format!("{a}@{i}")).collect::<Vec<_>>().join(",")));
    }
    if !inputs.freshness_checked {
        log_event(store, "plan.freshness_unchecked", &format!(
            "destination address freshness could NOT be verified against the chain \
             ({:?} — mainnet would refuse); addresses committed on the local cursor alone",
            inputs.network));
    }
}

/// The answer to a plan just written by `/plan/generate` or a Redraw.
fn plan_resp(
    state: &Arc<AppState>,
    plan_id: i64,
    made: MadePlan,
    shape: planner::OutputShape,
    min_output: u64,
    order: planner::SendOrder,
) -> ApiResult<Json<PlanResp>> {
    let status: String = {
        let store = state.store_guard()?;
        store.conn().query_row("SELECT status FROM plans WHERE id = ?1", [plan_id], |r| r.get(0))?
    };
    let plan = made.plan;
    Ok(Json(PlanResp {
        plan_id,
        is_current: plan_is_current(&status),
        status,
        tx_count: plan.tx_count,
        total_input_sats: plan.total_input_sats,
        total_fee_sats: plan.total_fee_sats,
        amounts_complete: true,
        unknown_amount_txs: 0,
        completion_unix: plan.completion_unix,
        privacy_score: plan.privacy_score,
        privacy_notes: plan.privacy_notes,
        notes: Some(made.notes).into(),
        output_shape: shape.as_str().into(),
        min_output_sats: Some(min_output),
        key_visible_first: order.is_key_visible_first(),
    }))
}

/// A fee center taken from the live Electrum estimate, classified the one way every path
/// classifies it (the plan route, the fee probe the preview uses): clamped to the automatic
/// ceiling (`live-clamped`), or the 5 sat/vB fallback with the reason named. `Err` only on
/// MAINNET without a usable estimate — a silent min-relay mainnet plan risks stuck txs
/// inside bounded windows (audit §7#59); the caller decides how to surface it.
struct LiveFee {
    market_sat_per_vb: f64,
    source: &'static str,
    band_cap: f64,
    clamped_from: Option<f64>,
    note: Option<String>,
}

fn classify_live_fee(est: Result<f64, chain::Error>, mainnet: bool) -> ApiResult<LiveFee> {
    // D107 (decision #17): every real market down to the 0.1 sat/vB minimum relay is taken
    // as it is — D97 planned a sub-1 market at a 1 sat/vB floor, above every ordinary wallet
    // around it. Servers report that minimum as 0.09999999999999999 sat/vB: snap within a
    // micro-sat first, or the quietest real market would read as noise (and mainnet would
    // refuse to plan).
    let est = est.map(|rate| {
        if (rate - FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB).abs() < FeeContext::RATE_EPSILON_SAT_PER_VB {
            FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB
        } else {
            rate
        }
    });
    match est {
        Ok(rate) if rate.is_finite() && rate >= FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB => {
            if rate > FeeContext::MAX_AUTO_SAT_PER_VB {
                Ok(LiveFee {
                    market_sat_per_vb: FeeContext::MAX_AUTO_SAT_PER_VB,
                    source: "live-clamped",
                    band_cap: FeeContext::MAX_AUTO_SAT_PER_VB,
                    clamped_from: Some(rate),
                    note: None,
                })
            } else {
                Ok(LiveFee {
                    market_sat_per_vb: rate,
                    source: "live",
                    band_cap: FeeContext::MAX_AUTO_SAT_PER_VB,
                    clamped_from: None,
                    note: None,
                })
            }
        }
        other => {
            // Say what actually happened (regtest e2e F7): a server that ANSWERED a rate
            // below the 0.1 sat/vB minimum relay is not "unavailable".
            let why = match &other {
                Ok(rate) => format!(
                    "the electrum server answered {rate} sat/vB, which is not a fee market (nothing \
                     relays under {} sat/vB) — no usable estimate",
                    FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB),
                Err(e) => format!("electrum fee estimate unavailable ({e})"),
            };
            if mainnet {
                // A refusal, not a failure (D97: it used to answer 500, which the Health
                // list filed under "the server failed a request").
                return Err(ApiError::conflict(format!(
                    "no usable fee estimate from the electrum server — {why}; refusing to \
                     silently plan a mainnet migration at the 5 sat/vB default (stuck-tx \
                     risk): set a manual fee range and regenerate")));
            }
            Ok(LiveFee {
                market_sat_per_vb: 5.0,
                source: "fallback",
                band_cap: FeeContext::MAX_AUTO_SAT_PER_VB,
                clamped_from: None,
                note: Some(why),
            })
        }
    }
}

/// A fee rate for a message: two decimals, trailing zeros trimmed ("5", "12.5", "234.85")
/// — a live estimate is a float product, so `{}` could print 234.85000000000002.
fn fmt_rate(rate: f64) -> String {
    let s = format!("{rate:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// The two ways out of a fee the tool will not plan (D65), named in every refusal.
const FEE_REMEDIES: &str =
    "Set a manual fee range in the Dial step to override this deliberately, or wait for lower fees.";

/// The planner's skip loop (`Planner::plan_skipping_uneconomical`, D65): coins too small
/// to move — a dust grief, or a coin that would keep less than 80% of itself at this rate —
/// are dropped one at a time and reported instead of failing the plan. Shared by the real
/// plan and its side-effect-free preview (D55), so the two can never disagree on what gets
/// planned. When NOTHING is plannable the planner's own error becomes a 400 that names the
/// fee source and the remedies.
// Nine explicit inputs on purpose: the real plan and its preview must call the planner
// the same way, and a struct here would hide exactly which knobs the two share.
#[allow(clippy::too_many_arguments)]
fn plan_skipping_uneconomical<R: rand::Rng>(
    utxos: &[planner::InputUtxo],
    addrs: &[String],
    dial: Dial,
    fee: &FeeContext,
    band_cap: f64,
    shape: planner::OutputShape,
    min_output_sats: u64,
    order: planner::SendOrder,
    fee_source: &str,
    rng: &mut R,
) -> ApiResult<planner::PlanOutcome> {
    planner::Planner::plan_skipping_uneconomical_ordered(utxos, addrs, dial, fee, band_cap, shape, min_output_sats, order, rng).map_err(|e| match e {
        planner::Error::NothingEconomical { .. } => {
            ApiError::bad_request(format!("{e} (fee source: {fee_source}). {FEE_REMEDIES}"))
        }
        other => other.into(),
    })
}

/// D65 plan-level fee guard. `Ok(None)`: fees within `FeeContext::MAX_PLAN_FEE_PERCENT`
/// of the amount moved. Above it: a 400 carrying the numbers (fee, amount, percentage, the
/// rate and its source) and the remedies — unless the user set the fee range by hand, in
/// which case the plan is allowed and the same facts come back as a warning. The signet
/// finding this closes: 234.85 sat/vB from the node's estimator planned 43% and then 85% of
/// the amount as fees and nothing said a word.
fn plan_fee_guard(
    plan: &planner::MigrationPlan,
    rate: f64,
    source: &str,
    manual_range: bool,
) -> ApiResult<Option<String>> {
    if !plan.fee_exceeds_plan_limit() {
        return Ok(None);
    }
    let facts = format!(
        "fees of {} sats are {:.1}% of the {} sats this plan moves — above the {}% guard \
         (fee rate {} sat/vB, source: {source})",
        plan.total_fee_sats,
        plan.fee_percent(),
        plan.total_input_sats,
        FeeContext::MAX_PLAN_FEE_PERCENT,
        fmt_rate(rate)
    );
    if manual_range {
        Ok(Some(format!("{facts}; planned anyway because the fee range was set by hand")))
    } else {
        Err(ApiError::bad_request(format!("refusing to plan: {facts}. {FEE_REMEDIES}")))
    }
}

/// GET /chain/fee — ONE on-demand live fee estimate (6-block target) from the configured
/// node, classified exactly as `/plan/generate` classifies it (`live` / `live-clamped` /
/// `fallback`, plus the reason). The dial preview (D55) takes this number as input so
/// sliding the dial never touches the network: the UI asks once when the step opens.
/// Mainnet without a usable estimate answers `fee_source: "unavailable"` with the reason
/// (a 200 — the preview can still run on a manual range) rather than the plan route's 500.
pub async fn chain_fee(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let network = state.network();
    let backend = state.chain_backend()?;
    let est = tokio::task::spawn_blocking(move || {
        chain::ChainService::new(backend, network).and_then(|svc| svc.estimate_fee(6))
    })
    .await
    .map_err(|e| ApiError::internal(format!("fee task: {e}")))?;
    match classify_live_fee(est, matches!(network, wallet::Network::Bitcoin)) {
        Ok(f) => Ok(Json(serde_json::json!({
            "fee_sat_per_vb": f.market_sat_per_vb,
            "fee_source": f.source,
            "band_cap_sat_per_vb": f.band_cap,
            "clamped_from": f.clamped_from,
            "fee_note": f.note,
            "at": now_unix(),
        }))),
        Err(e) => Ok(Json(serde_json::json!({
            "fee_sat_per_vb": serde_json::Value::Null,
            "fee_source": "unavailable",
            "band_cap_sat_per_vb": FeeContext::MAX_AUTO_SAT_PER_VB,
            "clamped_from": serde_json::Value::Null,
            "fee_note": e.message,
            "at": now_unix(),
        }))),
    }
}

/// POST body for /api/plan/preview.
#[derive(Deserialize)]
pub struct PreviewReq {
    /// One dial to preview (1..=10). Ignored when `dials` is `"all"`.
    pub dial: Option<u8>,
    /// `"all"` = every dial 1..=10 in one call (the UI slides through the cached set).
    pub dials: Option<String>,
    /// Same semantics as `PlanReq`: plan over ONLY these source outpoints.
    pub selected_outpoints: Option<Vec<String>>,
    /// Same semantics as `PlanReq`: a manual fee range (midpoint is the center, `hi` the cap).
    pub fee_range_sat_per_vb: Option<(f64, f64)>,
    /// The live estimate the UI fetched from `/chain/fee` — the preview itself never asks the
    /// network. Absent (and no range): the 5 sat/vB fallback, labelled as such.
    pub fee_sat_per_vb: Option<f64>,
    /// Same semantics as `PlanReq`: preview the whole-coin shape (decision #13).
    #[serde(default)]
    pub whole_coins: bool,
    /// Same semantics as `PlanReq`: preview over these source wallet rows only (decision #14).
    pub source_wallet_ids: Option<Vec<i64>>,
    /// Same semantics as `PlanReq`: the smallest output (D109); absent = the default.
    pub min_output_sats: Option<u64>,
    /// Same semantics as `PlanReq`: key-visible coins first.
    #[serde(default)]
    pub key_visible_first: bool,
}

/// POST /plan/preview — the pure planner as a DRY RUN for one dial (or all ten), against
/// the current selected UTXO set, with ZERO side effects: no plan rows, no address rows,
/// no events, no chain calls, no destination-freshness check. Exists so the dial step can
/// show what LEFT and RIGHT actually trade (transactions, outputs, fees, span) from the
/// real planner on the real coins, not from hardcoded copy (D55).
///
/// Destination addresses for size estimation are derived from the active destination
/// descriptor in memory (BDK no-persist, from index 0 — the cursor is not consulted and
/// nothing is recorded), so a taproot destination is sized as taproot. They are never
/// returned. Fee center: the manual range's midpoint, else `fee_sat_per_vb` (the UI's
/// `/chain/fee` answer, re-clamped to the automatic ceiling here), else the 5 sat/vB
/// fallback. Same skip loop and band cap as `/plan/generate`; each entry reports the
/// coins that loop would leave behind and whether the plan-level fee guard would refuse
/// the plan (D65) — the guard itself never fires here, a preview commits nothing.
pub async fn plan_preview(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PreviewReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let network = state.network();
    let shape = if req.whole_coins { planner::OutputShape::Whole } else { planner::OutputShape::Split };
    let min_output = resolve_min_output(req.min_output_sats)?;
    let order = planner::SendOrder::from_switch(req.key_visible_first);
    let dials: Vec<Dial> = if req.dials.as_deref() == Some("all") {
        (Dial::MIN..=Dial::MAX).map(|d| Dial::new(d).expect("in range")).collect()
    } else {
        vec![Dial::new(req.dial.ok_or_else(|| ApiError::bad_request("dial (1..=10) or dials=all required"))?)?]
    };
    if let Some((lo, hi)) = req.fee_range_sat_per_vb {
        let max = FeeContext::MAX_SAT_PER_VB;
        // D107: down to the 0.1 sat/vB minimum relay — no node accepts less.
        let min = FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB;
        if !(lo.is_finite() && hi.is_finite() && lo >= min - FeeContext::RATE_EPSILON_SAT_PER_VB && hi >= lo && lo <= max && hi <= max) {
            return Err(ApiError::bad_request(format!(
                "fee_range must be sat/vB from {min} (the minimum relay fee) with hi >= lo (both at most {max})",
            )));
        }
    }
    // Short lock: the coins and the destination descriptor. Nothing is written.
    let (utxos, others, new_desc) = {
        let store = state.store_guard()?;
        let scope = resolve_source_scope(&store, req.source_wallet_ids.as_deref())?;
        let scope_ids: Option<Vec<i64>> = scope.as_ref().map(|s| s.iter().map(|(id, ..)| *id).collect());
        let (utxos, others) = select_coins(load_planner_utxos(&store, scope_ids.as_deref())?, req.selected_outpoints.as_deref());
        if req.selected_outpoints.is_some() && utxos.is_empty() {
            return Err(ApiError::bad_request("selection matched no unspent UTXOs"));
        }
        if utxos.is_empty() {
            return Err(ApiError::bad_request("no unspent UTXOs in the source wallet"));
        }
        let new_desc: String = store.conn().query_row(
            "SELECT descriptor FROM wallets WHERE role='new' AND active=1 ORDER BY id DESC LIMIT 1",
            [], |r| r.get(0),
        ).map_err(|_| ApiError::bad_request("import the destination wallet first"))?;
        (utxos, others, new_desc)
    };
    let (market, fee_source, band_cap) = match (req.fee_range_sat_per_vb, req.fee_sat_per_vb) {
        (Some((lo, hi)), _) => ((lo + hi) / 2.0, "override", hi),
        // D107: the UI passes the classified estimate back; anything down to the minimum
        // relay (with float slack) is a market.
        (None, Some(r)) if r.is_finite() && r >= FeeContext::LOWEST_BELIEVABLE_SAT_PER_VB - FeeContext::RATE_EPSILON_SAT_PER_VB => {
            (r.min(FeeContext::MAX_AUTO_SAT_PER_VB), "provided", FeeContext::MAX_AUTO_SAT_PER_VB)
        }
        _ => (5.0, "fallback", FeeContext::MAX_AUTO_SAT_PER_VB),
    };
    let now = now_unix();
    let fee = FeeContext { market_sat_per_vb: market, now_unix: now };
    let need = utxos.len() * 6 + 8;
    // CPU only (descriptor derivation + up to ten planner runs) — off the async workers.
    let out = tokio::task::spawn_blocking(move || -> ApiResult<serde_json::Value> {
        let mut w = WatchWallet::from_descriptor(&new_desc, network)?;
        let mut addrs: Vec<String> = Vec::with_capacity(need);
        for _ in 0..need {
            addrs.push(w.reveal_next_address()?); // in-memory wallet; discarded below
        }
        let extra_output_vbytes = addrs.first().map(|a| planner::estimate_output_vbytes(a)).unwrap_or(31);
        let total_input: u64 = utxos.iter().map(|u| u.amount_sats).sum();
        let smallest = utxos.iter().map(|u| u.amount_sats).min().unwrap_or(0);
        let largest = utxos.iter().map(|u| u.amount_sats).max().unwrap_or(0);
        let amount_of: std::collections::HashMap<&str, u64> = utxos.iter().map(|u| (u.outpoint.as_str(), u.amount_sats)).collect();
        let mut per_dial = Vec::with_capacity(dials.len());
        for dial in dials {
            // The usual ranges' fixed seed: the same coins at the same pace always preview
            // the same (the real plan is drawn from the OS generator).
            let mut rng = planner::draw::preview_rng();
            let planner::PlanOutcome { plan, skipped, .. } =
                plan_skipping_uneconomical(&utxos, &addrs, dial, &fee, band_cap, shape, min_output, order, fee_source, &mut rng)?;
            let planned_input: u64 = plan.total_input_sats;
            let mut opens: Vec<u64> = plan.txs.iter().map(|t| t.not_before).collect();
            opens.sort_unstable();
            let first = opens.first().copied().unwrap_or(now);
            let last = opens.last().copied().unwrap_or(now);
            let n = plan.txs.len();
            let spread = planner::draw::usual_range(n, dial);
            let exposures: Vec<_> = plan.txs.iter().map(|t| t.key_exposure).collect();
            let mean_gap = if n > 1 { (last - first) / (n as u64 - 1) } else { 0 };
            let total_outputs: usize = plan.txs.iter().map(|t| t.outputs.len()).sum();
            // Per send: the coins of one address are one amount to lay out (ADR 0001).
            let sends: Vec<u64> = plan.txs.iter().map(|t| t.inputs.iter().filter_map(|o| amount_of.get(o.as_str())).sum()).collect();
            let (lo, hi) = sends.iter().fold((usize::MAX, 0usize), |(lo, hi), &sats| {
                let (a, b) = planner::output_count_range_min(sats, shape, min_output);
                (lo.min(a), hi.max(b))
            });
            let fee_pct = if planned_input > 0 { plan.total_fee_sats as f64 * 100.0 / planned_input as f64 } else { 0.0 };
            per_dial.push(serde_json::json!({
                "dial": dial.value(),
                "tx_count": n,
                "total_outputs": total_outputs,
                "smallest_send_sats": sends.iter().min(),
                "outputs_per_tx_range": [if lo == usize::MAX { 1 } else { lo }, hi],
                "total_input_sats": planned_input,
                "total_fee_sats": plan.total_fee_sats,
                "fee_pct": (fee_pct * 1000.0).round() / 1000.0,
                "first_window_offset_secs": first.saturating_sub(now),
                "last_window_offset_secs": last.saturating_sub(now),
                "schedule_span_secs": last.saturating_sub(first),
                "completion_offset_secs": plan.completion_unix.saturating_sub(now),
                // D125: the dry run above is ONE random schedule — at a handful of coins
                // it can sit 2× from what a real plan gets. What the dial sets is the
                // range: typical (median) and the middle 80% of plans this size and pace.
                "completion_typical_secs": spread.completion[1],
                "completion_range_secs": [spread.completion[0], spread.completion[2]],
                // When the last Key visible coin usually leaves, from Start; null without one.
                "last_key_visible_secs": planner::draw::usual_last_key_visible(&exposures, order, dial),
                "first_window_typical_secs": spread.first_window[1],
                "first_window_range_secs": [spread.first_window[0], spread.first_window[2]],
                "mean_gap_secs": mean_gap,
                "expected_gap_secs": planner::expected_gap_secs(dial),
                "privacy_score": plan.privacy_score,
                "skipped_dust": skipped.with_reason(planner::SkipReason::Uneconomical).count(),
                "skipped_coins": SkippedCoinsResp::from(coins_left_behind(&plan, &skipped, &utxos, &others)),
                "fee_over_limit": plan.fee_exceeds_plan_limit(),
            }));
        }
        Ok(serde_json::json!({
            "utxo_count": utxos.len(),
            "total_input_sats": total_input,
            "smallest_utxo_sats": smallest,
            "largest_utxo_sats": largest,
            "fee_sat_per_vb": market,
            "fee_source": fee_source,
            "band_cap_sat_per_vb": band_cap,
            "fee_limit_pct": FeeContext::MAX_PLAN_FEE_PERCENT,
            "coin_fee_limit_pct": FeeContext::MAX_COIN_FEE_PERCENT,
            "extra_output_cost_sats": (extra_output_vbytes as f64 * market).ceil() as u64,
            "seed": "fixed",
            "now_unix": now,
            "output_shape": shape.as_str(),
            "min_output_sats": min_output,
            "key_visible_first": order.is_key_visible_first(),
            "dials": per_dial,
        }))
    })
    .await
    .map_err(|e| ApiError::internal(format!("preview task: {e}")))??;
    Ok(Json(out))
}

/// POST /plan/start — press Start on the latest plan (D55): the schedule's clock starts
/// now. Under the store lock the engine re-anchors every window by `now − created_at`
/// (gaps and order preserved, each row CASed on identity), stamps `started_at`, and only
/// then the scheduler treats the plan's signed txs as due. Refused with a 409 while any
/// transaction is unsigned ("N transaction(s) still need a signature"), while a broadcast
/// lease is live, and on a plan that is already started (idempotency = a clear 409, never
/// a second shift). Logs `plan.started` with the first/last window.
pub async fn plan_start(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let plan_id = latest_plan_id(&store).ok_or_else(|| ApiError::not_found("no plan"))?;
    let now = now_unix();
    let out = Engine::new(&store).start_plan(plan_id, now)?;
    log_event(
        &store,
        "plan.started",
        &format!(
            "plan_id={plan_id} started_at={now} shifted={} delta={}s first_window={} (in {}) last_window_closes={} (in {})",
            out.shifted,
            out.delta_secs,
            out.first_opens_at,
            crate::scheduler::human_duration((out.first_opens_at - now as i64).max(0) as u64),
            out.last_closes_at,
            crate::scheduler::human_duration((out.last_closes_at - now as i64).max(0) as u64),
        ),
    );
    // D123: a started plan is sending — its key is saved now, not one beat later, so a
    // restart in the next minute already resumes it.
    drop(store);
    state.sync_resume_key();
    Ok(Json(serde_json::json!({
        "plan_id": plan_id,
        "started_at": out.started_at,
        "shifted": out.shifted,
        "delta_secs": out.delta_secs,
        "first_window_opens_at": out.first_opens_at,
        "last_window_closes_at": out.last_closes_at,
    })))
}

/// The plan's live schedule at a glance, for the header chip and the Dashboard (D55):
/// `next_window_opens_at` = the earliest `signed`, un-leased window that has not lapsed
/// (absolute unix time — the client ticks the countdown itself), `last_window_closes_at`
/// = the latest signed window's close. Both `None` while the plan is not started (its
/// windows are placeholders) and when nothing signed is left.
fn schedule_glance(store: &store::Store, plan_id: i64, now: u64) -> (Option<i64>, Option<i64>) {
    let started = Engine::new(store).plan_started(plan_id).unwrap_or(false);
    if !started {
        return (None, None);
    }
    // D124: a stopped transaction waits for the user, not for a window.
    let not_stopped = not_stopped_sql(store);
    let next: Option<i64> = store
        .conn()
        .query_row(
            &format!("SELECT MIN(not_before) FROM planned_txs
             WHERE plan_id = ?1 AND state = 'signed' AND not_after >= ?2
               AND id NOT IN (SELECT planned_tx_id FROM broadcast_leases){not_stopped}"),
            rusqlite::params![plan_id, now as i64],
            |r| r.get(0),
        )
        .ok()
        .flatten();
    let last: Option<i64> = store
        .conn()
        .query_row(
            &format!("SELECT MAX(not_after) FROM planned_txs WHERE plan_id = ?1 AND state = 'signed'{not_stopped}"),
            [plan_id],
            |r| r.get(0),
        )
        .ok()
        .flatten();
    (next, last)
}

/// Start readiness for a plan (D55): `(started_at, can_start, unsigned_count)`.
/// `can_start` formats the plan gate's start answer ([`Engine::plan_gate`]) — the same gate
/// Start runs first, so a Start that reads ready always starts; a plan the gate cannot read
/// is not ready. `started_at` and `unsigned_count` are plan facts beside it.
/// `unsigned_count` (D56) counts ONLY txs still on the way to a signature — `queued`,
/// `building`, `awaiting_signature` — and is 0 once the plan is started or completed:
/// the pre-fix `state != 'signed'` counted a completed plan's three confirmed txs as
/// "3 unsigned". One predicate feeds every status surface and the Start card. A `failed`
/// row of an un-started plan blocks Start (the gate's refusal names it) without being
/// "unsigned" — the card says so from `engine.failed`.
fn start_gate(store: &store::Store, plan_id: i64) -> (Option<i64>, bool, i64) {
    let (status, started_at): (String, Option<i64>) = store
        .conn()
        .query_row("SELECT status, started_at FROM plans WHERE id = ?1", [plan_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap_or(("draft".into(), None));
    let unsigned: i64 = store
        .conn()
        .query_row(
            "SELECT SUM(CASE WHEN state IN ('queued','building','awaiting_signature') THEN 1 ELSE 0 END)
               FROM planned_txs WHERE plan_id = ?1",
            [plan_id],
            |r| r.get::<_, Option<i64>>(0),
        )
        .ok()
        .flatten()
        .unwrap_or(0);
    let settled = started_at.is_some() || status == "completed";
    let unsigned = if settled { 0 } else { unsigned };
    let can_start = Engine::new(store)
        .plan_gate(plan_id)
        .is_ok_and(|gate| gate.start() == engine::Verdict::Allowed);
    (started_at, can_start, unsigned)
}

/// GET /plan — the latest plan summary.
pub async fn get_plan(State(state): State<Arc<AppState>>) -> ApiResult<Json<PlanResp>> {
    let store = state.store_guard()?;
    let row = store.conn().query_row(
        "SELECT id, dial, privacy_score, notes, status, output_shape, min_output_sats, key_visible_first FROM plans ORDER BY id DESC LIMIT 1",
        [],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, u8>(1)?, r.get::<_, f64>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?,
                r.get::<_, Option<i64>>(6)?, r.get::<_, bool>(7)?)),
    ).map_err(|_| ApiError::not_found("no plan yet"));
    let (plan_id, _dial, score, notes, status, output_shape, min_output_sats, key_visible_first) = match row {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let (confirmed, total) = Engine::new(&store).progress(plan_id)?;
    let (total_input, total_fee, completion, unknown) = plan_aggregates(&store, state.network(), plan_id)?;
    Ok(Json(PlanResp {
        plan_id,
        is_current: plan_is_current(&status),
        status,
        tx_count: total,
        total_input_sats: total_input,
        total_fee_sats: total_fee,
        amounts_complete: unknown == 0,
        unknown_amount_txs: unknown,
        completion_unix: completion,
        privacy_score: score,
        privacy_notes: format!("{notes} (progress: {confirmed}/{total} confirmed)"),
        notes: store.plan_notes(plan_id)?.into(),
        output_shape,
        min_output_sats: min_output_sats.map(|v| v as u64),
        key_visible_first,
    }))
}

/// POST /plan/review — record that the latest plan was reviewed on screen
/// (`plan.reviewed` event; until D98 this was `/plan/approve` and a button of its own).
/// Plans are committed as `approved` already (audit §7 notes 15/35): nothing server-side
/// is gated on this call, and there is no separate approval gate — **signing each
/// transaction on the device is the human gate**; nothing is ever broadcast without it.
/// Idempotent on the CURRENT plan; a completed latest plan is refused (409, D57) — the
/// old approve used to flip the archived plan back to `approved`, and the beat then
/// re-verified and re-completed it.
pub async fn review_plan(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let plan_id = require_current_plan(&store)?;
    store.conn().execute(
        "UPDATE plans SET status = 'approved' WHERE id = ?1 AND status != 'completed'",
        [plan_id],
    )?;
    // D98: the Review step is a reading, not a gate — the mainnet canary went from the
    // plan to signing without ever calling the old "Approve" (nothing required it), so
    // the trail had no sign the review happened. The wizard calls this when the user
    // leaves the Review step with the stored plan on screen; approval of each transaction
    // is given on the signing device.
    log_event(&store, "plan.reviewed", &format!(
        "plan_id={plan_id} — the plan was on screen and the user continued to signing; each transaction is approved on the signing device"));
    Ok(Json(serde_json::json!({ "reviewed": true, "plan_id": plan_id })))
}

/// GET /plan/detail — the full structured plan for visualization: every tx with its inputs,
/// outputs, fee, and schedule window, plus plan-level timing (start/end/duration).
pub async fn plan_detail(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    Ok(Json(plan_detail_value(&state, &store)?))
}

/// The body of `GET /plan/detail`, shared with `GET /plan/journey` (D104) so the two never
/// disagree about a plan's amounts, windows or timing.
fn plan_detail_value(state: &AppState, store: &store::Store) -> ApiResult<serde_json::Value> {
    let plan_id = latest_plan_id(store).ok_or_else(|| ApiError::not_found("no plan"))?;

    // (id, seq, state, txid, spec, not_before, not_after, key_exposure)
    type TxRow = (i64, i64, String, Option<String>, String, i64, i64, Option<String>);
    let mut stmt = store.conn().prepare(
        "SELECT id, seq, state, txid, spec, not_before, not_after, key_exposure FROM planned_txs WHERE plan_id=?1 ORDER BY seq")?;
    let rows: Vec<TxRow> = stmt
        .query_map([plan_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)))?
        .collect::<Result<_, _>>()?;

    let mut txs = Vec::new();
    // Track schedule extent using *planned* windows; ignore windows that were force-opened to
    // 0 by the manual/test build flow (they'd skew the timeline to the epoch).
    let mut min_start = i64::MAX;
    let mut max_end = 0i64;
    let mut total_fee = 0u64;
    let mut total_input = 0u64;
    let mut unknown = 0usize;
    let network = state.network();
    for (id, seq, state, txid, spec, not_before, not_after, key_exposure) in rows {
        let v: serde_json::Value = serde_json::from_str(&spec).unwrap_or(serde_json::json!({}));
        // D56: amounts from the row / its PSBT — never 0 because a utxo row was pruned.
        let amounts = tx_amounts(store, network, id, &v);
        let outputs: Vec<serde_json::Value> = v["outputs"].as_array().cloned().unwrap_or_default();
        match (amounts.input_sats, amounts.fee_sats) {
            (Some(i), Some(f)) => {
                total_input += i;
                total_fee += f;
            }
            _ => unknown += 1,
        }
        // Only count genuine scheduled windows (not_before > 0) for the timeline extent.
        if not_before > 0 {
            min_start = min_start.min(not_before);
        }
        max_end = max_end.max(not_after);
        let signatures = tx_multisig_signatures(store, id);
        txs.push(serde_json::json!({
            "id": id, "seq": seq, "state": state, "txid": txid,
            // Decision #20 (D118): the signing route follows the coin.
            "signing": signing_route(signatures), "signatures": signatures,
            "inputs": amounts.inputs_json(), "outputs": outputs,
            "input_sats": amounts.input_sats, "fee_sats": amounts.fee_sats,
            "amounts_known": amounts.known(), "amounts_source": amounts.source,
            "fee_band_sat_per_vb": v["fee_band_sat_per_vb"],
            "not_before": not_before, "not_after": not_after,
            // "visible", "hidden" or "not_known" when the plan was made; null: made before
            // the vault kept it (v19).
            "key_exposure": key_exposure,
        }));
    }

    let now = now_unix() as i64;
    // If every window was force-opened (min_start never set), fall back to now.
    let start = if min_start == i64::MAX { now } else { min_start };
    // D55: before Start the windows are placeholders laid against the plan's creation
    // time; the UI shows them as offsets from Start, not as wall-clock dates.
    let (created_at, started_at, plan_status, output_shape, min_output_sats, key_visible_first): (i64, Option<i64>, String, String, Option<i64>, bool) = store.conn().query_row(
        "SELECT created_at, started_at, status, output_shape, min_output_sats, key_visible_first FROM plans WHERE id = ?1", [plan_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))).unwrap_or((now, None, "approved".into(), "split".into(), None, false));
    Ok(serde_json::json!({
        "plan_id": plan_id,
        // D57: a completed plan is the previous migration — history, not current.
        "plan_status": plan_status,
        // Decision #13: "split" (1–4 outputs per transaction) or "whole" (one).
        "output_shape": output_shape,
        // D109: the plan's smallest output in sats (null: a plan made before it existed).
        "min_output_sats": min_output_sats,
        // "Send key-visible coins first" (false also for a plan made before the switch).
        "key_visible_first": key_visible_first,
        "is_current": plan_is_current(&plan_status),
        "tx_count": txs.len(),
        // D56: totals over the txs whose amounts are known; the flags say when that is
        // not all of them (the UI then labels the totals as partial, never as exact).
        "total_fee_sats": total_fee,
        "total_input_sats": total_input,
        "amounts_complete": unknown == 0,
        "unknown_amount_txs": unknown,
        // D65: the plan-level fee guard's limit, so the Review step can say when a plan
        // sits above it (only a manual fee range gets one there).
        "fee_limit_pct": FeeContext::MAX_PLAN_FEE_PERCENT,
        "start_unix": start,
        "end_unix": max_end,
        "duration_secs": (max_end - start).max(0),
        "now_unix": now,
        "plan_created_at": created_at,
        "started_at": started_at,
        // D125: before Start, this plan's length against the range plans of its size and
        // pace usually get (the dial screen's own numbers), so a draw far outside it is
        // visible while a new draw still costs nothing but a re-sign. Null once started
        // (the schedule is running; a catch-up re-anchor changes its length) or history.
        "pace_spread": if started_at.is_none() && plan_is_current(&plan_status) && !txs.is_empty() {
            let dial: u8 = store.conn().query_row("SELECT dial FROM plans WHERE id = ?1", [plan_id], |r| r.get(0))?;
            let spread = planner::draw::usual_range(txs.len(), Dial::new(dial)?);
            let exposures: Vec<_> = txs.iter()
                .map(|t| t["key_exposure"].as_str().and_then(planner::KeyExposure::from_record)).collect();
            serde_json::json!({
                "dial": dial,
                "tx_count": txs.len(),
                // Start → the last window's close: what Start re-anchors (every window
                // shifts by now − created_at), the same measure as the range.
                "from_start_secs": (max_end - created_at).max(0),
                "completion_secs": spread.completion,
                // The estimate's own number for these sends (null without a Key visible one).
                "last_key_visible_secs": planner::draw::usual_last_key_visible(
                    &exposures, planner::SendOrder::from_switch(key_visible_first), Dial::new(dial)?),
                "first_window_secs": spread.first_window,
                // The plan gate's redraw answer. A manual fee range is not saved with the
                // plan: a new draw would plan at the live estimate instead, so those plans
                // redraw through Edit plan. Started and finished plans never reach here, and
                // a plan with transactions always spends a coin.
                "redraw": match Engine::new(store).plan_gate(plan_id)?.redraw() {
                    engine::Verdict::Refused(engine::RedrawRefusal::ManualFeeRange) => "manual_fee",
                    _ => "available",
                },
            })
        } else {
            serde_json::Value::Null
        },
        // ADR 0001: before Start, whether this plan (one an older version made) sends the coins
        // of one address apart, so the page can suggest a Redraw. Never for a started plan:
        // nothing about it can or should change.
        "address_apart": started_at.is_none() && plan_is_current(&plan_status) && sends_an_address_apart(store, &txs)?,
        "txs": txs,
    }))
}

/// Whether the plan whose `/plan/detail` rows are `txs` sends one address's coins in more
/// transactions than they need. A coin no longer in the coin list is not counted.
fn sends_an_address_apart(store: &store::Store, txs: &[serde_json::Value]) -> ApiResult<bool> {
    let coins: std::collections::HashMap<String, planner::InputUtxo> =
        load_source_coins(store, "1 = 1")?.into_iter().map(|c| (c.outpoint.clone(), c)).collect();
    let sends: Vec<Vec<planner::InputUtxo>> = txs.iter()
        .map(|t| t["inputs"].as_array().into_iter().flatten()
            .filter_map(|i| coins.get(i["outpoint"].as_str()?).cloned())
            .collect())
        .collect();
    Ok(planner::sends_an_address_apart(&sends))
}

/// POST /plan/regenerate — Redraw (D125, D130): a new plan for the saved plan's coins (its
/// inputs, not the page's selection), pace, output shape, smallest output and order, at the
/// current fee estimate, in place of the current plan before Start. Built from the saved
/// plan, never from the page's form, so a reload or another tab cannot change which coins
/// move. The engine's plan gate answers first (409, nothing changed: finished, started,
/// made with a manual fee range — not saved with the plan, redraw it through Edit plan —
/// or no coins). The new plan is made BEFORE the old one is discarded, and the engine
/// discards the old plan and writes the new one in one transaction: any failure (the fee
/// estimate, the destination, the node, the fee guard, a plan that changed meanwhile)
/// leaves the current plan, its coins, its addresses and its signatures as they were.
/// The new plan pays the old plan's destination indices again (drawn above the cursor the
/// discard leaves), so the destination wallet's scan sees no gap.
pub async fn regenerate_plan(State(state): State<Arc<AppState>>) -> ApiResult<Json<PlanResp>> {
    // Read (short lock): the plan gate and the saved plan, its coins, the destination and
    // the cursor the discard will leave.
    let (basis, utxos, others, (new_wallet_id, new_desc), cursor, vault_uuid) = {
        let store = state.store_guard()?;
        let plan_id = latest_plan_id(&store).ok_or_else(|| ApiError::not_found("no plan"))?;
        let engine = Engine::new(&store);
        let basis = engine.redraw_basis(plan_id)?;
        let wanted: std::collections::HashSet<&str> = basis.coins.iter().map(String::as_str).collect();
        let (utxos, others): (Vec<_>, Vec<_>) = load_source_coins(&store, "1 = 1")?.into_iter()
            .partition(|u| wanted.contains(u.outpoint.as_str()));
        if utxos.is_empty() {
            return Err(ApiError::bad_request("selection matched no unspent UTXOs"));
        }
        let dest = active_destination(&store)?;
        let cursor = engine.address_cursor_after_discard(plan_id, dest.0)?;
        (basis, utxos, others, dest, cursor, store.vault_uuid()?)
    };
    let shape = basis.shape;
    let min_output = resolve_min_output(basis.min_output_sats)?;

    // Network work (NO store lock), the same as `/plan/generate`'s.
    let inputs = draw_plan_inputs(&state, &new_desc, cursor, utxos.len(), None).await?;

    // Write (short lock): the commit-time re-checks, then one engine step — the plan gate
    // again, the same plan, the make step, and discard + write in one transaction.
    let store = state.store_guard()?;
    recheck_vault_and_destination(&store, &vault_uuid, new_wallet_id, &new_desc)?;
    if latest_plan_id(&store) != Some(basis.plan_id) {
        return Err(ApiError::conflict(
            "the plan changed while the new plan was being made — try again"));
    }
    let mut made_plan = None;
    let redrawn = Engine::new(&store).redraw_plan(&basis, || -> ApiResult<engine::NewPlan> {
        let made = make_plan(&utxos, &others, &inputs, basis.pace, shape, min_output, basis.order, false, None)?;
        let new = engine::NewPlan {
            plan: made.plan.clone(),
            handout: Some(engine::Handout { wallet_id: new_wallet_id, drawn_above: cursor, addresses: made.handed_out.clone() }),
            notes: Some(made.notes.clone()),
        };
        made_plan = Some(made);
        Ok(new)
    })?;
    let made = made_plan.ok_or_else(|| ApiError::internal("the new plan was written but not made"))?;
    let d = redrawn.discarded;
    log_event(&store, "plan.reset", &format!(
        "plan_id={} released_inputs={} addresses_reclaimed={} conflicts_released=0 addresses_kept={}",
        basis.plan_id, d.inputs_released, d.addresses_reclaimed, d.addresses_kept));
    log_event(&store, "plan.redraw", &format!(
        "plan_id={} dial={} coins={} new_plan_id={} — replaced before Start by a new plan from the same coins, \
         pace and outputs, in one step (D130)",
        basis.plan_id, basis.pace.value(), basis.coins.len(), redrawn.plan_id));
    log_event(&store, "plan.selection", &format!("selected={}", basis.coins.len()));
    log_plan_made(&store, redrawn.plan_id, basis.pace, shape, min_output, basis.order, None, &inputs, &made);
    drop(store);
    plan_resp(&state, redrawn.plan_id, made, shape, min_output, basis.order)
}

/// GET /plan/journey — everything the Timeline page shows, in one call (D104): the plan
/// exactly as `GET /plan/detail` reports it, plus per transaction the lifecycle read back
/// from the audit trail (the `tx.*` events whose detail carries `id=<planned tx id>`),
/// the plan's sends as `GET /events/sends` lists them, and that report's checks.
///
/// ```json
/// { ...every field of GET /plan/detail...,
///   "confirmation_depth": 1,          // blocks a transaction needs to count as confirmed
///   "watch_blocks": 6,                // blocks a confirmed one stays watched for a reorg (D101)
///   "txs": [{
///     "id", "seq", "state", "txid", "input_sats", "fee_sats", "inputs", "outputs",
///     "amounts_known", "amounts_source", "fee_band_sat_per_vb", "not_before", "not_after",
///     "window": {"open", "close"},                       // the planned send window
///     "built_at", "signed_at",                           // tx.built · tx.signed_trezor / tx.held
///     "sent_at", "sent_via", "sent_via_kind", "sent_over_tor", "own_circuit", "circuit_tag",
///     "mempool_at",                                      // the server accepted it (= the send)
///     "mempool_checked_at", "mempool_check",             // the last tx.mempool_check and its result
///     "block": {"height", "at"} | null,                  // the row's recorded block; `at` from the trail
///     "confirmed_at", "confirmations", "depth",          // confirmations = the row's last verified depth
///     "watched": {"done", "blocks_seen", "blocks"} | null, // confirmed rows only (D101)
///     "attempts_failed", "failed_at", "last_error",      // the row's strike count; the trail's last error
///     "resends", "last_resent_at",                       // re-sends of the same signed bytes
///     "reorgs", "reorg_suspected_at",
///     "conflict": {"kind", "at"} | null,                 // the last tx.conflict* / tx.contested event
///     "retries"                                          // tx.retried — each one starts the lifecycle over
///   }],
///   "sends": [ GET /events/sends rows whose `tx` is in this plan, oldest first ],
///   "checks": { GET /events/sends checks — over the whole vault's sends } }
/// ```
/// Times are unix seconds; `null` where the trail holds no such event (pruned, or written
/// before that event existed). The row's own columns win over the trail where both speak
/// (state, txid, block height, confirmations, strikes, re-sends).
pub async fn plan_journey(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let mut doc = plan_detail_value(&state, &store)?;
    let depth = crate::scheduler::confirmation_depth_for(&store, state.network());
    let watch = crate::scheduler::SETTLED_WATCH_BLOCKS;

    let txs = doc["txs"].as_array().cloned().unwrap_or_default();
    let ids: std::collections::HashSet<i64> = txs.iter().filter_map(|t| t["id"].as_i64()).collect();

    // The trail, folded per transaction, oldest event first.
    let mut journeys: std::collections::HashMap<i64, TxJourney> = std::collections::HashMap::new();
    let mut stmt = store.conn().prepare(
        "SELECT kind, detail, created_at FROM events WHERE kind LIKE 'tx.%' ORDER BY id")?;
    let events = stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default(), r.get::<_, i64>(2)?))
    })?;
    for row in events {
        let (kind, detail, at) = row?;
        let Some(id) = event_fields(&detail).get("id").and_then(|v| v.parse::<i64>().ok()) else { continue };
        if !ids.contains(&id) {
            continue;
        }
        journeys.entry(id).or_default().apply(&kind, &detail, at);
    }

    // (confirmed_height, confirmations, broadcast_failures, rebroadcast_count, last_rebroadcast_ts)
    type RowFacts = (Option<i64>, i64, i64, i64, Option<i64>);
    // D124: the Timeline labels a transaction stopped because a new address it pays was
    // already used.
    let stopped = address_used_by_id(&store);
    let mut out = Vec::with_capacity(txs.len());
    for mut tx in txs {
        let id = tx["id"].as_i64().unwrap_or(0);
        let state_s = tx["state"].as_str().unwrap_or("").to_string();
        let facts: RowFacts = store.conn().query_row(
            "SELECT confirmed_height, confirmations, broadcast_failures, rebroadcast_count, last_rebroadcast_ts
             FROM planned_txs WHERE id = ?1", [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).unwrap_or((None, 0, 0, 0, None));
        let (height, confirmations, strikes, resends, last_resent) = facts;
        let j = journeys.remove(&id).unwrap_or_default();
        let in_block = matches!(state_s.as_str(), "confirming" | "confirmed");
        let block = match (in_block, height) {
            (true, Some(h)) if h > 0 => serde_json::json!({
                "height": h,
                // The trail's time only when it speaks of the same block.
                "at": j.block.filter(|(bh, _)| *bh as i64 == h).map(|(_, at)| at),
            }),
            _ => serde_json::Value::Null,
        };
        let watched = if state_s == "confirmed" {
            serde_json::json!({ "done": confirmations >= watch as i64, "blocks_seen": confirmations, "blocks": watch })
        } else {
            serde_json::Value::Null
        };
        let window = serde_json::json!({ "open": tx["not_before"].as_i64(), "close": tx["not_after"].as_i64() });
        let o = tx.as_object_mut().expect("plan_detail emits objects");
        o.insert("address_used".into(), serde_json::to_value(stopped.get(&id)).unwrap_or(serde_json::Value::Null));
        o.insert("window".into(), window);
        o.insert("built_at".into(), serde_json::json!(j.built_at));
        o.insert("signed_at".into(), serde_json::json!(j.signed_at));
        o.insert("sent_at".into(), serde_json::json!(j.sent_at));
        o.insert("sent_via".into(), serde_json::json!(j.sent_via));
        o.insert("sent_via_kind".into(), serde_json::json!(j.sent_via_kind));
        o.insert("sent_private_broadcast".into(), serde_json::json!(j.sent_private_broadcast));
        o.insert("sent_over_tor".into(), serde_json::json!(j.sent_over_tor));
        o.insert("own_circuit".into(), serde_json::json!(j.own_circuit));
        o.insert("circuit_tag".into(), serde_json::json!(j.circuit_tag));
        o.insert("mempool_at".into(), serde_json::json!(j.sent_at));
        o.insert("mempool_checked_at".into(), serde_json::json!(j.mempool_checked_at));
        o.insert("mempool_check".into(), serde_json::json!(j.mempool_check));
        o.insert("block".into(), block);
        o.insert("confirmed_at".into(), serde_json::json!(if state_s == "confirmed" { j.confirmed_at } else { None }));
        o.insert("confirmations".into(), serde_json::json!(if in_block { Some(confirmations) } else { None }));
        o.insert("depth".into(), serde_json::json!(depth));
        o.insert("watched".into(), watched);
        o.insert("attempts_failed".into(), serde_json::json!(strikes));
        o.insert("failed_at".into(), serde_json::json!(j.failed_at));
        o.insert("last_error".into(), serde_json::json!(j.last_error));
        o.insert("resends".into(), serde_json::json!(resends));
        o.insert("last_resent_at".into(), serde_json::json!(last_resent));
        o.insert("reorgs".into(), serde_json::json!(j.reorgs));
        o.insert("reorg_suspected_at".into(), serde_json::json!(j.reorg_suspected_at));
        o.insert("conflict".into(), j.conflict.map(|(kind, at)| serde_json::json!({ "kind": kind, "at": at })).unwrap_or(serde_json::Value::Null));
        o.insert("retries".into(), serde_json::json!(j.retries));
        out.push(tx);
    }

    let (sends, checks) = send_report(&store, state.network() == wallet::Network::Bitcoin)?;
    let sends: Vec<serde_json::Value> = sends.into_iter().filter(|s| s["tx"].as_i64().is_some_and(|t| ids.contains(&t))).collect();
    let d = doc.as_object_mut().expect("plan_detail emits an object");
    d.insert("confirmation_depth".into(), serde_json::json!(depth));
    d.insert("watch_blocks".into(), serde_json::json!(watch));
    d.insert("txs".into(), serde_json::Value::Array(out));
    d.insert("sends".into(), serde_json::Value::Array(sends));
    d.insert("checks".into(), checks);
    Ok(Json(doc))
}

/// One transaction's lifecycle as the audit trail tells it (D104), folded oldest event
/// first. Only what the Timeline shows; the row's own columns stay the authority for the
/// current state.
#[derive(Default)]
struct TxJourney {
    built_at: Option<i64>,
    signed_at: Option<i64>,
    sent_at: Option<i64>,
    sent_via: Option<String>,
    sent_via_kind: Option<String>,
    /// D119: sent through the node, declared to use Core's private broadcast.
    sent_private_broadcast: bool,
    sent_over_tor: Option<bool>,
    own_circuit: Option<bool>,
    circuit_tag: Option<String>,
    mempool_checked_at: Option<i64>,
    mempool_check: Option<String>,
    /// (height, when the trail first saw it there).
    block: Option<(u64, i64)>,
    confirmed_at: Option<i64>,
    failed_at: Option<i64>,
    last_error: Option<String>,
    reorgs: u32,
    reorg_suspected_at: Option<i64>,
    conflict: Option<(String, i64)>,
    retries: u32,
}

impl TxJourney {
    fn apply(&mut self, kind: &str, detail: &str, at: i64) {
        let f = event_fields(detail);
        let num = |key: &str| f.get(key).and_then(|v| v.parse::<i64>().ok());
        let yes = |key: &str| f.get(key).map(|v| *v == "yes");
        match kind {
            "tx.built" => self.built_at = Some(at),
            "tx.signed_trezor" | "tx.signed" | "tx.held" => self.signed_at = Some(at),
            "tx.broadcast" => {
                self.sent_at = Some(num("sent_at").unwrap_or(at));
                self.sent_via = f.get("via").map(|s| s.to_string());
                self.sent_via_kind = f.get("via_kind").map(|s| s.to_string());
                self.sent_private_broadcast = crate::scheduler::SendRoute::declared_private_broadcast(&f);
                self.sent_over_tor = yes("tor");
                self.own_circuit = yes("own_circuit");
                self.circuit_tag = f.get("circuit_tag").map(|s| s.to_string());
            }
            // An interrupted pass had sent it; the exact moment is not on record.
            "tx.broadcast_recovered" => self.sent_at = self.sent_at.or(Some(at)),
            "tx.mempool_check" => {
                self.mempool_checked_at = Some(at);
                self.mempool_check = f.get("result").map(|s| s.to_string());
            }
            "tx.confirming" => {
                if let Some(h) = num("height") {
                    self.block = Some((h.max(0) as u64, at));
                }
            }
            "tx.confirmed" => {
                self.confirmed_at = Some(at);
                if let Some(h) = num("height") {
                    // Straight to depth without a confirming beat: the block's time is this one.
                    let seen = self.block.filter(|(bh, _)| *bh as i64 == h).map(|(_, t)| t).unwrap_or(at);
                    self.block = Some((h.max(0) as u64, seen));
                }
            }
            "tx.failed_but_mined" => {
                if let Some(h) = num("height") {
                    self.block = Some((h.max(0) as u64, at));
                }
                self.failed_at = None;
            }
            "tx.reconfirmed" => {
                if let Some(h) = num("height") {
                    self.block = Some((h.max(0) as u64, at));
                }
                self.reorgs += 1;
            }
            "tx.reorg_suspected" => self.reorg_suspected_at = Some(at),
            "tx.reorged" => {
                self.block = None;
                self.confirmed_at = None;
                self.reorgs += 1;
            }
            "tx.broadcast_attempt_failed" | "tx.rebroadcast_failed" => {
                self.last_error = text_after(detail, " error=");
            }
            "tx.broadcast_failed" => {
                self.failed_at = Some(at);
                self.last_error = text_after(detail, " last_error=").or(self.last_error.take());
            }
            "tx.build_failed" => self.last_error = text_after(detail, " err="),
            "tx.sign_failed" => {
                self.last_error = detail.split_once(' ').map(|(_, rest)| cap(rest.trim(), 240)).filter(|s| !s.is_empty());
            }
            "tx.conflicted" | "tx.contested" | "tx.conflict_lost" | "tx.conflict_won" => {
                self.conflict = Some((kind.trim_start_matches("tx.").to_string(), at));
            }
            // Back to the queue by hand: the next build, signature and send are a new attempt.
            "tx.retried" => {
                let retries = self.retries + 1;
                *self = TxJourney { retries, ..TxJourney::default() };
            }
            _ => {}
        }
    }
}

/// The free text after `key` in an event detail, up to the ` — ` note, capped.
fn text_after(detail: &str, key: &str) -> Option<String> {
    let i = detail.find(key)?;
    let rest = detail[i + key.len()..].split(" — ").next().unwrap_or("").trim();
    (!rest.is_empty()).then(|| cap(rest, 240))
}

fn cap(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { s.chars().take(n).collect::<String>() + "…" }
}

/// GET /plan/labels — the destination side of the latest plan as a BIP-329 label file
/// (D66, D114): every signed-or-later tx, its addresses and outputs, labelled
/// `<source wallet> · <old coin> · <part>`, so the user's wallet shows which outputs may be
/// spent together without re-linking two old coins (and the new wallet) in one transaction.
/// 409 until at least one tx is signed (no txid, no refs).
pub async fn plan_labels(
    State(state): State<Arc<AppState>>,
) -> ApiResult<([(axum::http::HeaderName, String); 3], String)> {
    use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
    let filename = export_filename(&state, "labels", "jsonl");
    let store = state.store_guard()?;
    let plan_id = latest_plan_id(&store).ok_or_else(|| ApiError::not_found("no plan"))?;
    let entries = store.plan_labels(plan_id)?;
    if entries.is_empty() {
        return Err(ApiError::conflict(
            "labels_not_ready: no transaction in this plan is signed yet — labels can be exported once transactions have txids",
        ));
    }
    let mut body = String::with_capacity(entries.len() * 96);
    for e in &entries {
        body.push_str(&serde_json::to_string(e).map_err(|e| ApiError::internal(e.to_string()))?);
        body.push('\n');
    }
    Ok((
        [
            (CONTENT_TYPE, "application/jsonl; charset=utf-8".to_string()),
            (CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\"")),
            (X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        body,
    ))
}

/// The name a downloaded file gets (review 2026-10-06, Leo: the label file "exports with a
/// very generic name"): `longship-<kind>-<vault>-<network>-<UTC stamp>.<ext>` — which vault,
/// which network and when, so two migrations' files can be told apart on disk. The vault
/// is the open vault file's stem, kept to the characters a vault name may hold.
pub(crate) fn export_filename(state: &AppState, kind: &str, ext: &str) -> String {
    let vault: String = state
        .vault_path()
        .and_then(|p| std::path::Path::new(&p).file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "vault".into())
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' { c } else { '_' })
        .take(40)
        .collect();
    let network = format!("{:?}", state.network()).to_lowercase();
    format!("longship-{kind}-{vault}-{network}-{}.{ext}", utc_stamp(now_unix()))
}

/// `YYYYMMDD-HHMMSS` in UTC for a unix time (the civil-date algorithm of Howard Hinnant —
/// no clock library in the tree).
fn utc_stamp(unix: u64) -> String {
    let (days, secs) = (unix / 86_400, unix % 86_400);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    format!("{year:04}{month:02}{day:02}-{:02}{:02}{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
}

// ---------- txs ----------

/// GET /txs?state=…&plan_id=… — list planned txs, optionally filtered.
pub async fn list_txs(
    State(state): State<Arc<AppState>>,
    Query(q): Query<TxsQuery>,
) -> ApiResult<Json<Vec<TxJson>>> {
    let store = state.store_guard()?;
    let plan_id = q.plan_id.unwrap_or_else(|| latest_plan_id(&store).unwrap_or(0));
    let mut sql = String::from(
        "SELECT id, seq, state, txid, not_before, not_after, confirmations, confirmed_height,
                exposed_at, updated_at
         FROM planned_txs WHERE plan_id = ?1",
    );
    if q.state.is_some() {
        sql.push_str(" AND state = ?2");
    }
    sql.push_str(" ORDER BY seq");
    let mut stmt = store.conn().prepare(&sql)?;
    let map_row = |r: &rusqlite::Row| {
        Ok(TxJson {
            id: r.get(0)?,
            seq: r.get(1)?,
            state: r.get(2)?,
            txid: r.get(3)?,
            not_before: r.get(4)?,
            not_after: r.get(5)?,
            confirmations: r.get(6)?,
            confirmed_height: r.get(7)?,
            exposed_at: r.get(8)?,
            updated_at: r.get(9)?,
            signing: "device",
            signatures: None,
            address_used: None,
            address_used_given_up: false,
        })
    };
    let mut rows: Vec<TxJson> = if let Some(st) = q.state {
        stmt.query_map(rusqlite::params![plan_id, st], map_row)?
            .collect::<Result<_, _>>()?
    } else {
        stmt.query_map(rusqlite::params![plan_id], map_row)?
            .collect::<Result<_, _>>()?
    };
    let stopped = address_used_by_id(&store);
    let given_up = Engine::new(&store).address_used_given_up_ids().unwrap_or_default();
    for row in &mut rows {
        row.signatures = tx_multisig_signatures(&store, row.id);
        row.signing = signing_route(row.signatures);
        row.address_used = stopped.get(&row.id).cloned();
        row.address_used_given_up = given_up.contains(&row.id);
    }
    Ok(Json(rows))
}

// ---------- engine ----------

/// GET /engine/status — paused flag + progress + count of expired (window-lapsed) signed txs.
pub async fn engine_status(State(state): State<Arc<AppState>>) -> ApiResult<Json<EngineStatus>> {
    let store = state.store_guard()?;
    let plan_id = latest_plan_id(&store).unwrap_or(0);
    let now = now_unix();
    let (confirmed, confirming, total, expired, conflicted, failed, signed_held, broadcasting) = if plan_id > 0 {
        let engine = Engine::new(&store);
        let (c, t) = engine.progress(plan_id)?;
        let count = |st: &str| -> ApiResult<usize> {
            Ok(store.conn().query_row(
                "SELECT count(*) FROM planned_txs WHERE plan_id = ?1 AND state = ?2",
                rusqlite::params![plan_id, st], |r| r.get::<_, i64>(0))? as usize)
        };
        (c, engine.confirming(plan_id)?.len(), t, engine.expired_signed(plan_id, now)?.len(),
         engine.conflicted(plan_id)?.len(), count("failed")?, count("signed")?, count("broadcasting")?)
    } else {
        (0, 0, 0, 0, 0, 0, 0, 0)
    };
    // Decision #12: derived from the audit log, not from row state — a `tx.contested`
    // warning logged since the row was last handed to a server (`exposed_at`).
    let contested: usize = if plan_id > 0 {
        store.conn().query_row(
            "SELECT count(*) FROM planned_txs p
             WHERE p.plan_id = ?1 AND p.state = 'broadcasting'
               AND EXISTS (SELECT 1 FROM events e
                           WHERE e.kind = 'tx.contested'
                             AND e.detail LIKE 'id=' || p.id || ' %'
                             AND e.created_at >= COALESCE(p.exposed_at, 0))",
            [plan_id], |r| r.get::<_, i64>(0))? as usize
    } else {
        0
    };
    let (started_at, can_start, unsigned_count) = if plan_id > 0 { start_gate(&store, plan_id) } else { (None, false, 0) };
    let (next_window_opens_at, last_window_closes_at) = if plan_id > 0 { schedule_glance(&store, plan_id, now) } else { (None, None) };
    let address_used_stopped = if plan_id > 0 {
        Engine::new(&store).address_used_stops()?.iter().filter(|s| {
            store.conn().query_row("SELECT plan_id FROM planned_txs WHERE id = ?1", [s.id], |r| r.get::<_, i64>(0)).ok() == Some(plan_id)
        }).count()
    } else {
        0
    };
    let plan_status: String = if plan_id > 0 {
        store.conn().query_row("SELECT status FROM plans WHERE id = ?1", [plan_id], |r| r.get(0)).unwrap_or_default()
    } else {
        String::new()
    };
    Ok(Json(EngineStatus {
        paused: state.is_paused(),
        confirmed,
        confirming,
        confirmation_depth: crate::scheduler::confirmation_depth_for(&store, state.network()),
        total,
        expired_signed: expired,
        conflicted,
        contested,
        failed,
        drivable: total.saturating_sub(confirmed + conflicted + failed),
        plan_id,
        started_at,
        can_start,
        unsigned_count,
        signed_held,
        address_used_stopped,
        address_check: {
            let (on, why) = crate::address_check::mode(&state);
            serde_json::json!({ "on": on, "why": why })
        },
        broadcasting,
        next_window_opens_at,
        last_window_closes_at,
        scheduler_live: state.scheduler_fresh(),
        scheduler_last_beat_age_secs: state.scheduler_last_beat_age(),
        scheduler_beat_running_secs: state.scheduler_beat_running_secs(),
        plan_status,
    }))
}

// ---------- setup wizard status ----------

/// GET /setup/status — one aggregate call for the setup wizard's resume logic, so the UI
/// doesn't fire five requests: wallets present, UTXO stats, latest plan + status, per-state
/// tx counts, engine progress, scheduler liveness.
pub async fn setup_status(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let wallet_present = |role: &str| -> ApiResult<bool> {
        let n: i64 = store.conn().query_row(
            "SELECT COUNT(*) FROM wallets WHERE role=?1 AND active=1", [role], |r| r.get(0))?;
        Ok(n > 0)
    };
    // Only coins of the ACTIVE source wallet count (D50 — the same filter planning uses).
    let (utxo_count, utxo_total_sats): (i64, i64) = store.conn().query_row(
        "SELECT COUNT(*), COALESCE(SUM(u.amount_sats),0)
         FROM utxos u JOIN wallets w ON w.id = u.wallet_id AND w.active = 1
         WHERE u.spent_in_plan = 0",
        [], |r| Ok((r.get(0)?, r.get(1)?)))?;

    let plan = latest_plan_id(&store).and_then(|pid| {
        let (status, dial, verification): (String, u8, Option<String>) = store.conn().query_row(
            "SELECT status, dial, verification FROM plans WHERE id=?1", [pid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok()?;
        let (confirmed, total) = Engine::new(&store).progress(pid).ok()?;
        let confirming = Engine::new(&store).confirming(pid).ok()?.len();
        // F5: the completion verdict (fresh source re-scan + every txid at depth in the
        // verified chain, D75), as the scheduler recorded it — null until the plan is fully confirmed
        // and checked; the UI's "funds are on the destination" claim reads ONLY this.
        let verification = verification
            .and_then(|v| serde_json::from_str::<serde_json::Value>(&v).ok())
            .unwrap_or(serde_json::Value::Null);
        // D55: the Start gate, on the plan object the wizard keys on. `start_preview` is
        // what Start WOULD do right now (the windows re-anchored to this instant): the
        // offsets of the first window and the last window's close from the plan's own
        // anchor — present only while the plan waits for Start.
        let (started_at, can_start, unsigned_count) = start_gate(&store, pid);
        let created_at: i64 = store.conn().query_row(
            "SELECT created_at FROM plans WHERE id=?1", [pid], |r| r.get(0)).unwrap_or(0);
        let start_preview = if started_at.is_none() {
            let (first, last): (Option<i64>, Option<i64>) = store.conn().query_row(
                "SELECT MIN(not_before), MAX(not_after) FROM planned_txs WHERE plan_id=?1", [pid],
                |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((None, None));
            match (first, last) {
                (Some(f), Some(l)) => serde_json::json!({
                    "first_window_offset_secs": (f - created_at).max(0),
                    "last_window_closes_offset_secs": (l - created_at).max(0),
                }),
                _ => serde_json::Value::Null,
            }
        } else {
            serde_json::Value::Null
        };
        Some(serde_json::json!({
            "id": pid, "status": status, "dial": dial, "created_at": created_at,
            // D57: false once the plan is completed — it is then the PREVIOUS migration,
            // shown as history; the wizard's Review/Sign/Start steps act only on a
            // current plan.
            "is_current": plan_is_current(&status),
            "tx_count": total, "confirmed": confirmed, "confirming": confirming,
            "verification": verification,
            "started_at": started_at, "can_start": can_start, "unsigned_count": unsigned_count,
            "start_preview": start_preview,
            // D126: the pace it runs at now, the one it was created at, when it changed.
            "pace": pace_json(&store, pid),
            // D153: the gap limit the destination wallet's software needs to find every
            // coin of this plan (its highest destination address index, plus one); null
            // when the usual 20 covers it or an index is not known. The page prints it.
            "destination_gap_limit": Engine::new(&store).destination_gap_limit(pid).ok().flatten(),
        }))
    });
    let (next_window_opens_at, last_window_closes_at) = match latest_plan_id(&store) {
        Some(pid) => schedule_glance(&store, pid, now_unix()),
        None => (None, None),
    };
    let confirmation_depth = crate::scheduler::confirmation_depth_for(&store, state.network());
    let tx_count_by_state = |st: &str| -> i64 {
        match latest_plan_id(&store) {
            Some(pid) => store.conn().query_row(
                "SELECT COUNT(*) FROM planned_txs WHERE plan_id=?1 AND state=?2",
                rusqlite::params![pid, st], |r| r.get(0)).unwrap_or(0),
            None => 0,
        }
    };
    let expired = match latest_plan_id(&store) {
        Some(pid) => Engine::new(&store).expired_signed(pid, now_unix()).map(|v| v.len()).unwrap_or(0),
        None => 0,
    };
    // The completion census the UI's "Complete plan" affordance keys on (D52 / M12): the
    // same partition `/plan/complete` uses — confirmed / dead (conflicted, failed) /
    // drivable (everything the scheduler can still move).
    let (eng_confirmed, eng_total) = (
        plan.as_ref().and_then(|p| p["confirmed"].as_u64()).unwrap_or(0),
        plan.as_ref().and_then(|p| p["tx_count"].as_u64()).unwrap_or(0),
    );
    let (eng_conflicted, eng_failed) = (tx_count_by_state("conflicted") as u64, tx_count_by_state("failed") as u64);
    // Decision #20 (D118): the active multisig source rows, for the Source and Sign steps.
    let source_multisig: Vec<serde_json::Value> = {
        let mut stmt = store.conn().prepare(
            "SELECT id, label, account, descriptor FROM wallets
             WHERE role = 'old' AND active = 1 AND script_type = 'wsh' ORDER BY id")?;
        let rows: Vec<(i64, Option<String>, u32, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<_, _>>()?;
        rows.into_iter()
            .filter_map(|(id, label, account, descriptor)| {
                let p = wallet::MultisigPolicy::parse_descriptor(&descriptor, state.network()).ok()?;
                Some(serde_json::json!({
                    "wallet_id": id, "label": label, "account": account,
                    "threshold": p.threshold, "n": p.n(),
                }))
            })
            .collect()
    };
    let source_single_sig: i64 = store.conn().query_row(
        "SELECT COUNT(*) FROM wallets WHERE role='old' AND active=1 AND script_type != 'wsh'", [], |r| r.get(0))?;
    Ok(Json(serde_json::json!({
        "source_wallet": wallet_present("old")?,
        "source_multisig": source_multisig,
        "source_single_sig": source_single_sig > 0,
        "destination_wallet": wallet_present("new")?,
        "utxo_count": utxo_count,
        "utxo_total_sats": utxo_total_sats,
        "plan": plan,
        "awaiting_signature": tx_count_by_state("awaiting_signature"),
        "signed_held": tx_count_by_state("signed"),
        "engine": {
            "paused": state.is_paused(),
            "confirmed": eng_confirmed,
            "confirming": tx_count_by_state("confirming"),
            "confirmation_depth": confirmation_depth,
            "total": eng_total,
            "expired_signed": expired,
            "conflicted": eng_conflicted,
            "failed": eng_failed,
            "drivable": eng_total.saturating_sub(eng_confirmed + eng_conflicted + eng_failed),
            // D117: confirmed rows not yet past the reorg watch — erase waits for 0.
            "settling": latest_plan_id(&store).map(|pid| crate::scheduler::settling_count(&store, pid)).unwrap_or(0),
            "settled_depth": crate::scheduler::SETTLED_WATCH_BLOCKS,
        },
        "scheduler_live": state.scheduler_fresh(),
        "scheduler_last_beat_age_secs": state.scheduler_last_beat_age(),
        "scheduler_beat_running_secs": state.scheduler_beat_running_secs(),
        "network": format!("{:?}", state.network()),
        // D55: mirrored at the top level so the chip and the wizard read one shape.
        "started_at": plan.as_ref().and_then(|p| p["started_at"].as_i64()),
        "can_start": plan.as_ref().and_then(|p| p["can_start"].as_bool()).unwrap_or(false),
        "unsigned_count": plan.as_ref().and_then(|p| p["unsigned_count"].as_i64()).unwrap_or(0),
        "next_window_opens_at": next_window_opens_at,
        "last_window_closes_at": last_window_closes_at,
    })))
}

// ---------- events (audit log) ----------

#[derive(Deserialize)]
pub struct EventsQuery {
    pub limit: Option<u32>,
    pub kind: Option<String>,
    /// `attention` = only events the run report marks (problems and notes); `problem` =
    /// only its problems. Absent or `all` = every event.
    pub level: Option<String>,
    /// `true` = each row carries the run report's verdict on it (`level`, `why`), and the
    /// response its counts. Implied by `level`.
    pub annotate: Option<bool>,
}

/// Most rows one `GET /events` returns (the Activity console's largest "lines" choice).
const EVENTS_MAX: u32 = 5000;

/// GET /events?limit=&kind=&level=&annotate= — the audit log (newest first). `kind`
/// filters by exact event kind prefix match (e.g. `?kind=tx.` matches tx.broadcast,
/// tx.signed_trezor, …).
///
/// D103: with `annotate=true` (or a `level`) every row says how the run report (D93,
/// [`attention_report`]) reads it — `level` is `problem`, `note` or null, `why` the reason
/// in plain words — so the console colours a line by the same verdict the report gives,
/// and `level` asks for the newest N rows *of that level* rather than the marked ones
/// among the newest N. `unplaced` holds the report's items that belong to no single event.
/// A plain call (no `annotate`, no `level`) reads nothing but the rows it returns.
pub async fn list_events(
    State(state): State<Arc<AppState>>,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    // D93: what the process collected since the last beat is part of what is listed.
    crate::trail::flush(&state, false);
    let only_problems = match q.level.as_deref().map(str::trim) {
        None | Some("") | Some("all") => None,
        Some("attention") => Some(false),
        Some("problem") => Some(true),
        Some(_) => return Err(ApiError::bad_request("level must be all, attention or problem")),
    };
    let annotate = q.annotate.unwrap_or(false) || only_problems.is_some();
    let ctx = annotate.then(|| ReportContext::of(&state));
    let store = state.store_guard()?;
    let limit = q.limit.unwrap_or(100).clamp(1, EVENTS_MAX) as usize;
    // event id → (is a problem, the reasons): one event can carry several items.
    let mut marks: std::collections::HashMap<i64, (bool, Vec<String>)> = std::collections::HashMap::new();
    let mut report = serde_json::Map::new();
    if let Some(ctx) = &ctx {
        let (sends, _) = send_report(&store, ctx.tor_required)?;
        let (attention, _) = attention_report(&store, &sends, ctx)?;
        let mut unplaced = Vec::new();
        for item in attention["items"].as_array().into_iter().flatten() {
            let problem = item["level"] == "problem";
            match item["event_id"].as_i64().filter(|id| *id > 0) {
                Some(id) => {
                    let mark = marks.entry(id).or_insert((false, Vec::new()));
                    mark.0 |= problem;
                    mark.1.push(item["why"].as_str().unwrap_or_default().to_string());
                }
                None => unplaced.push(item.clone()),
            }
        }
        report.insert("problems".into(), attention["problems"].clone());
        report.insert("notes".into(), attention["notes"].clone());
        report.insert("unplaced".into(), unplaced.into());
        let total: i64 = store.conn().query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        report.insert("total".into(), total.into());
    }
    let sql = match &q.kind {
        Some(_) => "SELECT id, kind, detail, created_at FROM events WHERE kind LIKE ?1 || '%' ORDER BY id DESC",
        None => "SELECT id, kind, detail, created_at FROM events ORDER BY id DESC",
    };
    let mut stmt = store.conn().prepare(sql)?;
    let mut rows = match &q.kind {
        Some(kind) => stmt.query([kind.as_str()])?,
        None => stmt.query([])?,
    };
    let mut events: Vec<serde_json::Value> = Vec::new();
    // Stepped one row at a time: the walk stops at `limit` kept rows.
    while let Some(r) = rows.next()? {
        let id: i64 = r.get(0)?;
        let mark = marks.get(&id);
        if let Some(only_problems) = only_problems {
            if !mark.is_some_and(|(problem, _)| *problem || !only_problems) {
                continue;
            }
        }
        let mut row = serde_json::json!({
            "id": id, "kind": r.get::<_, String>(1)?,
            "detail": r.get::<_, Option<String>>(2)?, "created_at": r.get::<_, i64>(3)?,
        });
        if annotate {
            row["level"] = mark.map(|(problem, _)| if *problem { "problem" } else { "note" }).into();
            row["why"] = mark.map(|(_, why)| why.join(" · ")).into();
        }
        events.push(row);
        if events.len() >= limit {
            break;
        }
    }
    report.insert("events".into(), events.into());
    Ok(Json(serde_json::Value::Object(report)))
}

// ---------- events: the send report and the export (D92) ----------

/// The `key=value` tokens at the head of an event detail: everything before the first
/// ` — ` note, split on whitespace. The send events write their route and schedule facts
/// this way (`scheduler::SendRoute::fields`), with no space inside any value, so reading
/// them back is exact — free text (notes, server errors) only ever comes after.
pub(crate) fn event_fields(detail: &str) -> std::collections::BTreeMap<&str, &str> {
    let head = detail.split(" — ").next().unwrap_or("");
    head.split_whitespace().filter_map(|tok| tok.split_once('=')).collect()
}

/// Collapse every run of more than 64 hex digits in an exported event (D92). Such a run is
/// a raw signed transaction — the conflict / exposure archives keep one (`raw_hex=`), and
/// an Electrum rejection can echo one back. Those bytes stay in the encrypted vault; a
/// plaintext file should not carry a broadcastable transaction. Txids (64) are untouched.
fn collapse_long_hex(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() > 64 {
            out.push_str(&format!("<{} hex characters, kept in the vault>", run.len()));
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in text.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// One row per send this vault's audit trail holds, oldest first, plus the checks a
/// reader would otherwise do by hand (D92): did consecutive sends use different broadcast
/// servers, was each over Tor on its own circuit, did each go out inside its window.
///
/// Built from the events alone (`tx.broadcast`, `tx.rebroadcast`, `tx.broadcast_recovered`)
/// — the same rows the export carries, so the table on screen and the file never disagree.
/// A send recorded before D92 has no route fields: it is listed with `route_recorded:
/// false` and left out of the route checks rather than counted as a pass or a failure.
pub(crate) fn send_report(store: &store::Store, tor_required: bool) -> rusqlite::Result<(Vec<serde_json::Value>, serde_json::Value)> {
    let mut stmt = store.conn().prepare(
        "SELECT id, kind, detail, created_at, strftime('%Y-%m-%dT%H:%M:%SZ', created_at, 'unixepoch')
         FROM events WHERE kind IN ('tx.broadcast', 'tx.rebroadcast', 'tx.broadcast_recovered')
         ORDER BY id",
    )?;
    let rows: Vec<(i64, String, String, i64, String)> = stmt
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<String>>(2)?.unwrap_or_default(), r.get(3)?, r.get(4)?))
        })?
        .collect::<Result<_, _>>()?;

    let mut sends = Vec::with_capacity(rows.len());
    let (mut recorded, mut over_tor, mut own_circuit, mut repeats) = (0usize, 0usize, 0usize, 0usize);
    let (mut inside, mut outside) = (0usize, 0usize);
    let mut servers = std::collections::BTreeSet::new();
    let mut tags = std::collections::BTreeSet::new();
    let mut shortest_gap: Option<u64> = None;
    let mut previous_server: Option<String> = None;
    let (mut network_sends, mut through_node) = (0usize, 0usize);
    // D119: node sends the user declared go out by Core's private broadcast. Their Tor or
    // I2P hop is Core's, which this app cannot see — counted apart and left out of the Tor
    // checks, never judged as a send without Tor.
    let mut by_private_broadcast = 0usize;
    for (event_id, kind, detail, at, at_utc) in rows {
        let f = event_fields(&detail);
        let what = match kind.as_str() {
            "tx.broadcast" => "send",
            "tx.rebroadcast" => "re-send",
            _ => "recovered",
        };
        let server = f.get("via").map(|s| s.to_string());
        let private_broadcast = crate::scheduler::SendRoute::declared_private_broadcast(&f);
        let yes = |key: &str| f.get(key).map(|v| *v == "yes");
        let num = |key: &str| f.get(key).and_then(|v| v.parse::<u64>().ok());
        let window = f.get("window").and_then(|w| w.split_once("..")).and_then(|(a, b)| {
            Some((a.parse::<i64>().ok()?, b.parse::<i64>().ok()?))
        });
        // The schedule window binds the FIRST send only; a re-send of an evicted
        // transaction happens whenever the mempool dropped it.
        let in_window = match (what, window, num("sent_at")) {
            ("send", Some((opens, closes)), Some(sent_at)) => {
                Some(opens <= sent_at as i64 && sent_at as i64 <= closes)
            }
            _ => None,
        };
        let mut same_as_previous = None;
        if what != "recovered" {
            network_sends += 1;
            if let Some(server) = &server {
                recorded += 1;
                servers.insert(server.clone());
                same_as_previous = previous_server.as_ref().map(|p| p == server);
                // Without a broadcast pool every send goes through the node by design:
                // that is not a rotation that failed, so it is counted apart.
                if f.get("via_kind") == Some(&"node") {
                    through_node += 1;
                } else if same_as_previous == Some(true) {
                    repeats += 1;
                }
                if private_broadcast {
                    by_private_broadcast += 1;
                } else {
                    if yes("tor") == Some(true) {
                        over_tor += 1;
                    }
                    if yes("own_circuit") == Some(true) {
                        own_circuit += 1;
                    }
                }
                if let Some(tag) = f.get("circuit_tag") {
                    tags.insert(tag.to_string());
                }
                if let Some(gap) = num("since_prev_send") {
                    shortest_gap = Some(shortest_gap.map_or(gap, |g| g.min(gap)));
                }
                match in_window {
                    Some(true) => inside += 1,
                    Some(false) => outside += 1,
                    None => {}
                }
            }
            // A send whose route was not recorded breaks the chain: the next row is not
            // compared against a server nobody wrote down.
            previous_server = server.clone();
        }
        sends.push(serde_json::json!({
            "event_id": event_id,
            "at": at,
            "at_utc": at_utc,
            "what": what,
            "tx": f.get("id").and_then(|v| v.parse::<i64>().ok()),
            "txid": f.get("txid"),
            "route_recorded": server.is_some(),
            "server": server,
            "server_kind": f.get("via_kind"),
            // D119: a node send the user declared goes out by Core's private broadcast.
            "private_broadcast": private_broadcast,
            "pool_size": num("pool"),
            "over_tor": yes("tor"),
            "own_circuit": yes("own_circuit"),
            "circuit_tag": f.get("circuit_tag"),
            "newnym": f.get("newnym"),
            "same_server_as_previous_send": same_as_previous,
            "servers_skipped_first": num("skipped"),
            "connect_ms": num("connect_ms"),
            "seconds_since_previous_send": num("since_prev_send"),
            "window_opens": window.map(|w| w.0),
            "window_closes": window.map(|w| w.1),
            "sent_inside_window": in_window,
            "trigger": f.get("trigger"),
            "failed_attempts_before": num("failures_before"),
        }));
    }

    // The sends the Tor checks judge: every recorded send but the private-broadcast ones.
    let tor_judged = recorded - by_private_broadcast;
    let summary = if network_sends == 0 {
        "No transaction has been sent from this vault yet.".to_string()
    } else if recorded == 0 {
        format!(
            "{network_sends} send(s), all recorded before routes were logged — nothing to check."
        )
    } else {
        let plural = |n: usize, one: &str, many: &str| if n == 1 { one.to_string() } else { many.to_string() };
        let mut parts = Vec::new();
        if through_node == recorded && by_private_broadcast == recorded {
            parts.push(format!(
                "{recorded} {}, all through your node's private broadcast (declared: Bitcoin Core picks a new Tor or I2P peer for each, which this app cannot see)",
                plural(recorded, "send", "sends")));
        } else if through_node == recorded {
            parts.push(format!(
                "{recorded} {}, all through your node (no broadcast pool is set, so there is no server rotation to check)",
                plural(recorded, "send", "sends")));
        } else {
            parts.push(format!(
                "{recorded} {} over {} different {}",
                plural(recorded, "send", "sends"),
                servers.len(),
                plural(servers.len(), "server", "servers"),
            ));
            parts.push(if repeats == 0 {
                "never the same broadcast server twice in a row".to_string()
            } else {
                format!("the same broadcast server twice in a row {repeats} time(s)")
            });
            if through_node > 0 {
                parts.push(format!("{through_node} through your node"));
            }
        }
        if by_private_broadcast > 0 && by_private_broadcast < recorded {
            parts.push(format!("{by_private_broadcast} by your node's private broadcast (declared)"));
        }
        if tor_judged > 0 {
            // "every send" only when no private-broadcast send is mixed in.
            let of = if by_private_broadcast > 0 { format!(" of the other {tor_judged}") } else { String::new() };
            parts.push(if over_tor == tor_judged && own_circuit == tor_judged {
                if of.is_empty() { "every send over Tor, each asking for its own circuit".to_string() }
                else { format!("all{of} over Tor, each asking for its own circuit") }
            } else if !tor_required {
                // D107: Tor is enforced on mainnet only; elsewhere the route is reported, not judged.
                format!("{over_tor} of {tor_judged} over Tor (Tor is required on mainnet only)")
            } else {
                format!("{over_tor} of {tor_judged} over Tor, {own_circuit} of {tor_judged} asking for their own circuit")
            });
        }
        if inside + outside > 0 {
            parts.push(if outside == 0 {
                "every first send inside its window".to_string()
            } else {
                format!("{outside} first send(s) OUTSIDE the window")
            });
        }
        if recorded < network_sends {
            parts.push(format!("{} earlier send(s) have no route on record", network_sends - recorded));
        }
        parts.join(" · ")
    };
    let checks = serde_json::json!({
        "sends": network_sends,
        "sends_with_route_recorded": recorded,
        "different_servers_used": servers.len(),
        "same_server_twice_in_a_row": repeats,
        "sends_through_the_node": through_node,
        "sends_over_tor": over_tor,
        "sends_on_own_circuit_request": own_circuit,
        // D119: left out of the two Tor counts above and of the Tor verdicts below.
        "sends_by_private_broadcast": by_private_broadcast,
        // D107: whether the Tor checks count toward the verdict — mainnet only.
        "tor_required": tor_required,
        "different_circuit_tags": tags.len(),
        "first_sends_inside_window": inside,
        "first_sends_outside_window": outside,
        "shortest_gap_between_sends_secs": shortest_gap,
        // Every send has a route on record, went to a pool server other than the one
        // before it, over Tor (mainnet), asking for its own circuit, inside its window.
        "all_good": network_sends > 0 && recorded == network_sends && through_node == 0
            && repeats == 0 && (!tor_required || (over_tor == tor_judged && own_circuit == tor_judged)) && outside == 0,
        // Something a reader should look at (as opposed to merely "nothing to check").
        "needs_attention": repeats > 0 || outside > 0 || (tor_required && (over_tor < tor_judged || own_circuit < tor_judged)),
        "summary": summary,
    });
    Ok((sends, checks))
}

/// Event kinds a reader of a run should look at (D93), with the reason in plain words.
/// `problem` = something went wrong or was not what the design promises; `note` =
/// something unusual that the app handled. A kind that is not here is ordinary operation.
const ATTENTION: &[(&str, &str, &str)] = &[
    ("log.error", "problem", "the app logged an internal error"),
    ("api.failed", "problem", "the server failed a request"),
    ("ui.error", "problem", "the page hit a script error"),
    ("tx.broadcast_failed", "problem", "a transaction was given up on after repeated failed sends"),
    ("tx.broadcast_unknown", "problem", "the outcome of a send could not be determined"),
    ("tx.conflicted", "problem", "an input of a broadcast transaction was spent by another transaction"),
    ("tx.contested", "problem", "a competing spend of a broadcast transaction's input was reported"),
    ("tx.conflict_lost", "problem", "a competing spend confirmed instead of ours"),
    ("tx.failed_but_mined", "problem", "a transaction recorded as not sent was found in a block"),
    ("tx.failed_input_spent_elsewhere", "problem", "an input of an exposed transaction was spent elsewhere"),
    ("tx.reorged", "problem", "a transaction's block left the chain"),
    ("tx.reorg_suspected", "problem", "a confirmed transaction's block left the chain and it is in no block now"),
    ("tx.sign_verification_failed", "problem", "a signed transaction did not match its plan"),
    ("tx.conflict_released", "problem", "a broadcast transaction was released after losing a conflict"),
    ("tx.exposed_archived", "problem", "a transaction whose bytes had left the app was archived unsent"),
    ("plan.verification_failed", "problem", "the completed plan did not verify against the chain"),
    ("chain.rotation_failed", "problem", "the Tor identity could not be rotated"),
    ("chain.header_check_failed", "problem", "the server's block headers did not check out"),
    ("chain.scan_suspicious", "problem", "a balance scan came back inconsistent"),
    ("scheduler.expired_signed", "problem", "signed transactions passed their window unsent"),
    ("scheduler.broadcast_failures", "problem", "a beat ended with failed sends"),
    ("log.warn", "note", "the app logged a warning"),
    ("ui.error_shown", "note", "the page showed an error message"),
    ("api.refused", "note", "the app refused a request"),
    ("tx.broadcast_attempt_failed", "note", "a send attempt failed"),
    ("tx.send_aborted", "note", "a send was called off right before the bytes left"),
    ("tx.rebroadcast", "note", "a transaction left the mempool and was sent again"),
    ("tx.reconfirmed", "note", "a confirmed transaction moved to a new block after a reorg"),
    ("tx.rebroadcast_failed", "note", "re-sending a transaction failed"),
    ("tx.broadcast_recovered", "note", "an interrupted send was resolved by asking the network"),
    ("tx.fee_below_market", "note", "a transaction was sent with a fee below the market rate"),
    ("tx.resend_blocked", "problem", "a transaction cannot be re-sent: every server it may be shown to is gone or silent"),
    ("tx.stuck", "problem", "a transaction keeps leaving the mempool — its fee is below what nodes keep (see Help: a transaction is stuck)"),
    ("tx.resend_unreachable", "note", "no server answered a re-send check — the next one is a few hours away"),
    ("tx.send_stopped_address_used", "problem", "a send was stopped: a new address it pays already had a transaction from outside the plan (Send anyway or Don't send)"),
    ("tx.sent_anyway_address_used", "note", "a stopped send was released by hand — its address reuse was accepted"),
    ("tx.not_sent_address_used", "note", "a stopped send was given up by hand — its coin stays in the old wallet"),
    ("chain.address_check_unavailable", "note", "the check before a send that its addresses were never used could not run — nothing was sent meanwhile"),
    ("chain.address_check_skipped", "note", "the check before a send that its addresses were never used is skipped: the read connection is not your own node"),
    ("tx.sign_failed", "note", "signing a transaction failed"),
    ("tx.build_failed", "note", "building a transaction failed"),
    ("tx.conflict_won", "note", "a competing spend disappeared and ours confirmed"),
    ("tx.retried", "note", "a transaction was put back in the queue by hand"),
    ("chain.broadcast_server_skipped", "note", "broadcast servers did not answer and were skipped"),
    ("chain.broadcast_server_relay_floor", "note", "a broadcast server does not relay a fee this low — the transaction waits for another server"),
    ("chain.header_note", "note", "the header check left a remark"),
    ("chain.headers_unreachable", "note", "the server did not answer the block-header check — no confirmation was recorded that beat"),
    ("scheduler.backend_unreachable", "note", "a beat could not reach the network"),
    ("scheduler.downtime", "note", "the heartbeat was not running for a while"),
    ("scheduler.catch_up", "note", "the schedule fell behind and was moved forward"),
    ("scheduler.backlog", "note", "several transactions were due at once"),
    ("scheduler.broadcast_paced", "note", "a beat held a send back to keep the pace"),
    ("engine.tick_refused", "note", "a manual tick was refused"),
    ("engine.recovered_building", "note", "transactions stuck mid-build were recovered after a restart"),
    ("engine.pause_restored", "note", "the vault opened in the paused state it was locked in"),
    ("wallet.sync_failed", "note", "a wallet sync failed"),
    ("wallet.sync_second_try", "note", "a source scan got no answer or lost its connection and was tried once more"),
    ("wallet.scan_not_recorded", "note", "a scan ended after the coin list had changed and was not recorded"),
    ("plan.fee_fallback", "note", "no usable fee estimate — the plan used the default rate"),
    ("plan.fee_warning", "note", "the plan carries a fee warning"),
    ("plan.fee_clamped", "note", "the fee estimate was capped"),
    // Not emitted since D107 (sub-1 sat/vB markets are planned as they are); kept so a vault
    // written by an older build still labels its events.
    ("plan.fee_floored", "note", "the fee estimate was below the floor — the plan used the floor"),
    ("plan.freshness_unchecked", "note", "destination addresses could not be checked for prior use"),
    ("plan.reset", "note", "the plan was reset"),
];

/// Mirrored warnings (`log.warn`) raised by code that also writes an event for the same
/// moment: the event is the item, the warning would list it twice (the mainnet canary's
/// Health showed every skipped pool server two times). Still in the log, not in the list.
const WARNINGS_WITH_THEIR_OWN_EVENT: &[&str] = &[
    "broadcast server did not answer — trying the next in the pool", // chain.broadcast_server_skipped
    "broadcast failed (isolated; other txs continue",                 // tx.broadcast_attempt_failed
    "tor identity rotation failed",                                    // chain.rotation_failed
    "planned fee is below market",                                     // tx.fee_below_market
    "re-broadcast an evicted tx",                                      // tx.rebroadcast
    "re-broadcast attempt failed",                                     // tx.rebroadcast_failed
    "old-wallet descriptor scan was interrupted",                      // wallet.sync_second_try
];

/// What the report needs to know about the running app that the events do not say: where
/// balances are read from right now, the broadcast pool, and the connections counted
/// since the last digest.
#[derive(Debug, Default)]
pub(crate) struct ReportContext {
    pub read_server: Option<String>,
    pub pool: Vec<String>,
    pub live_contacts: Vec<chain::Contact>,
    /// Servers a directory check or a discovery contacted this process (D99): asked
    /// whether they answer and whom they know, never for a balance, never for a send.
    pub directory: std::collections::BTreeSet<String>,
    /// Tor is required on mainnet only (`enforce_tor_for_mainnet`). On regtest (plain TCP by
    /// design, D4), signet and testnet a send or a contact without Tor is the configured
    /// path, not a problem — and neither is a send that did not ask Tor for its own circuit
    /// (D107: the D105 regtest exception still let that second check flag every plain-TCP
    /// send, and it never covered signet or testnet).
    pub tor_required: bool,
    /// D110: the price server (`host:port`) when dollar values are fetched — its contact is
    /// labelled "price", and a direct contact with the user's own mempool is not flagged.
    pub price_server: Option<String>,
    /// D117: every price server a fetch went to, whatever the setting says now.
    pub price_used: Vec<String>,
}

impl ReportContext {
    fn of(state: &AppState) -> Self {
        ReportContext {
            read_server: state.chain_backend().ok().map(|b| chain::server_label(b.electrum_url())),
            pool: state.broadcast_pool().iter().map(|u| chain::server_label(u)).collect(),
            live_contacts: chain::peek_contacts(),
            directory: state.directory_contacts(),
            tor_required: state.network() == wallet::Network::Bitcoin,
            price_used: state.store_guard().map(|s| price_servers_used(&s)).unwrap_or_default(),
            price_server: state.store_guard().ok().and_then(|s| price_settings(&s).ok())
                .filter(|p| p.mode == "fetch")
                .and_then(|PriceSettings { source, .. }| {
                    let source = state.price_fetch_source(&source).ok()?;
                    let host = source.host().ok()?;
                    let port = match &source {
                        chain::price::PriceSource::Mempool(base) => {
                            let tls = base.starts_with("https://");
                            base.split("://").nth(1)?.split('/').next()?.rsplit_once(':')
                                .and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(if tls { 443 } else { 80 })
                        }
                        _ => 443,
                    };
                    Some(format!("{host}:{port}"))
                }),
        }
    }
}

/// Why a digest period of `span` seconds had far fewer beats than the longest gap between two
/// beats (1.5 × `mean`) allows for, as `(level, why)`; `None` when it had enough (D176).
/// `in_beats` is the time the beats themselves took; a digest of a version before D176 has
/// none. When the rest of the period had room for no more than the beats that ran, the
/// scheduler ran and its beats were slow.
fn few_beats(mean: u64, span: u64, ran: u64, in_beats: Option<u64>, slowest: u64) -> Option<(&'static str, String)> {
    use crate::scheduler::{human_duration, BEAT_STUCK_SECS};
    let due_in = |secs: u64| secs / (mean * 3 / 2).max(1);
    let least = due_in(span);
    if mean == 0 || span < 4 * mean || ran * 2 >= least {
        return None;
    }
    let period = human_duration(span);
    Some(match in_beats {
        Some(busy) if ran * 2 >= due_in(span.saturating_sub(busy)) => (
            if slowest > BEAT_STUCK_SECS { "problem" } else { "note" },
            // No duration: this text is in the diagnostic file too, where the beats' times are
            // removed. The digest beside it has them in the full log.
            format!("the scheduler ran slowly: {ran} beat(s) in {period}, because each beat took long. Most likely \
                     the server balances are read from answered slowly or not at all"),
        ),
        Some(_) => ("problem", format!("the scheduler stood still for part of the time: {ran} beat(s) in {period} \
            where at least {least} were due")),
        None => ("problem", format!("few scheduler beats: {ran} in {period} where at least {least} were due. Either \
            the server balances are read from answered slowly or the scheduler stood still; this version did not \
            record which")),
    })
}

/// The times the read server stopped answering connection tests, gathered over the events
/// into one item (D176): a node that is indexing does so dozens of times in a run, and one
/// item for each hid everything else. The events stay in the log.
#[derive(Default)]
struct ReadOutages {
    count: u64,
    /// The longest outage whose end was seen, in seconds.
    longest: Option<i64>,
    /// When the outage that has not ended yet began.
    open: Option<i64>,
    /// The event the newest outage began with: `(id, at, at_utc, detail)`.
    newest: Option<(i64, i64, String, String)>,
}

impl ReadOutages {
    fn began(&mut self, id: i64, at: i64, at_utc: &str, detail: &str) {
        if self.open.is_none() {
            self.count += 1;
            self.open = Some(at);
            self.newest = Some((id, at, at_utc.to_string(), detail.to_string()));
        }
    }

    fn ended(&mut self, at: i64) {
        if let Some(began) = self.open.take() {
            self.longest = self.longest.max(Some(at - began));
        }
    }

    /// The vault closed or opened: nobody was testing meanwhile, so the end is not known.
    fn cut(&mut self) {
        self.open = None;
    }

    fn why(&self) -> String {
        let mut why = "the server balances are read from stopped answering".to_string();
        let longest = self.longest.map(|secs| crate::scheduler::human_duration(secs.max(0) as u64));
        match (self.count, longest) {
            (0 | 1, None) => {}
            (0 | 1, Some(took)) => why += &format!(" for {took}"),
            (n, None) => why += &format!(" {n} times"),
            (n, Some(took)) => why += &format!(" {n} times, the longest for {took}"),
        }
        if self.open.is_some() {
            why += " and has not answered a test since";
        }
        why
    }
}

/// An event's text as an attention item shows it.
fn attention_detail(detail: &str) -> String {
    collapse_long_hex(&detail.chars().take(240).collect::<String>())
}

/// The two things a reader wants before any detail (D93): **what needs a look** — every
/// event of a kind in [`ATTENTION`], every send that failed one of its checks, every
/// session that ended without a lock, every hour with too few beats or a
/// contact that was not over Tor — and **every server the app connected to**, summed over
/// the hourly digests (plus `ctx.live_contacts`, not yet in one), with how.
///
/// Returns `(attention, contacts)`. Attention items are newest first.
pub(crate) fn attention_report(
    store: &store::Store,
    sends: &[serde_json::Value],
    ctx: &ReportContext,
) -> rusqlite::Result<(serde_json::Value, Vec<serde_json::Value>)> {
    let mut stmt = store.conn().prepare(
        "SELECT id, kind, detail, created_at, strftime('%Y-%m-%dT%H:%M:%SZ', created_at, 'unixepoch')
         FROM events ORDER BY id",
    )?;
    let rows: Vec<(i64, String, String, i64, String)> = stmt
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<String>>(2)?.unwrap_or_default(), r.get(3)?, r.get(4)?))
        })?
        .collect::<Result<_, _>>()?;

    let mut items: Vec<serde_json::Value> = Vec::new();
    let mut item = |level: &str, event_id: i64, at: i64, at_utc: &str, kind: &str, why: String, detail: &str| {
        items.push(serde_json::json!({
            "level": level, "event_id": event_id, "at": at, "at_utc": at_utc, "kind": kind,
            "why": why, "detail": attention_detail(detail),
        }));
    };
    // Servers balances are (or were) read from: a direct connection to one of them is
    // the configured read path, not a leak.
    let mut read_servers: std::collections::BTreeSet<String> = ctx.read_server.iter().cloned().collect();
    let mut contacts: std::collections::BTreeMap<(String, String), (u64, u64)> = std::collections::BTreeMap::new();
    let mut session_open = false;
    // D194: whether the version that opened the session writes `app.stopped`.
    let mut records_stops = false;
    let mut mean_gap: Option<u64> = None;
    let mut outages = ReadOutages::default();
    for (id, kind, detail, at, at_utc) in &rows {
        let twice = kind == "log.warn" && WARNINGS_WITH_THEIR_OWN_EVENT.iter().any(|w| detail.contains(w));
        if let Some((_, level, why)) = ATTENTION.iter().find(|(k, _, _)| k == kind).filter(|_| !twice) {
            item(level, *id, *at, at_utc, kind, why.to_string(), detail);
        }
        match kind.as_str() {
            // The read server stopped answering a connection test (the StartOS health
            // check runs one a minute; the row is written when the outcome changes) — the
            // mainnet canary's electrs did this three times without any other trace while
            // nothing was being watched. All of them are one item (D176), added below.
            "chain.probe" if detail.starts_with("reads=failed") => outages.began(*id, *at, at_utc, detail),
            "chain.probe" => outages.ended(*at),
            "vault.opened" => {
                outages.cut();
                let f = event_fields(detail);
                if session_open {
                    item("note", *id, *at, at_utc, kind, if records_stops {
                        "the session before this one was cut off: the app crashed or was killed, or the machine lost power"
                    } else {
                        "the session before this one ended without a lock (the app or the machine stopped; that version did not record why)"
                    }.into(), detail);
                }
                session_open = true;
                records_stops = f.get("stops").is_some_and(|v| *v == "logged");
                if let Some(server) = f.get("read_via") {
                    read_servers.insert(server.to_string());
                }
                mean_gap = f.get("mean_gap_secs").and_then(|v| v.parse().ok());
                if let Some(n) = f.get("failed_opens_before").and_then(|v| v.parse::<u64>().ok()).filter(|n| *n > 0) {
                    item("note", *id, *at, at_utc, kind,
                        format!("{n} refused attempt(s) to open a vault came before this one"), detail);
                }
            }
            "vault.locked" | "app.stopped" => {
                session_open = false;
                outages.cut();
            }
            "app.digest" => {
                let f = event_fields(detail);
                let num = |key: &str| f.get(key).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
                let (beats, failed, span) = (num("beats"), num("beats_failed"), num("until").saturating_sub(num("since")));
                if failed > 0 {
                    item("note", *id, *at, at_utc, kind, format!("{failed} scheduler beat(s) ended in an error"), detail);
                }
                if num("unauthorized_requests") > 0 {
                    item("note", *id, *at, at_utc, kind,
                        format!("{} request(s) arrived without the access token", num("unauthorized_requests")), detail);
                }
                if num("log_rows_suppressed") > 0 {
                    item("note", *id, *at, at_utc, kind,
                        format!("{} warning(s) were counted instead of written (the hourly budget was used up)", num("log_rows_suppressed")), detail);
                }
                if let Some((level, why)) = mean_gap.and_then(|mean| few_beats(
                    mean, span, beats + failed, f.get("beat_secs").and_then(|v| v.parse().ok()), num("slowest_beat_secs")))
                {
                    item(level, *id, *at, at_utc, kind, why, detail);
                }
                for (server, transport, ok, bad) in crate::trail::digest_contacts(detail) {
                    let entry = contacts.entry((server, transport)).or_insert((0, 0));
                    entry.0 += ok;
                    entry.1 += bad;
                }
            }
            _ => {}
        }
    }
    if let Some((id, at, at_utc, detail)) = outages.newest.clone() {
        item("note", id, at, &at_utc, "chain.probe", outages.why(), &detail);
    }
    for c in &ctx.live_contacts {
        let entry = contacts.entry((c.server.clone(), c.transport.to_string())).or_insert((0, 0));
        entry.0 += c.ok;
        entry.1 += c.failed;
    }
    // The checks each send row already carries, as items.
    for s in sends.iter().filter(|s| s["route_recorded"] == true) {
        let mut flag = |why: &str| {
            item("problem", s["event_id"].as_i64().unwrap_or(0), s["at"].as_i64().unwrap_or(0),
                s["at_utc"].as_str().unwrap_or(""), "tx.broadcast",
                format!("transaction #{} {why}", s["tx"]), s["server"].as_str().unwrap_or(""));
        };
        if s["server_kind"] == "pool" && s["same_server_as_previous_send"] == true {
            flag("went to the same broadcast server as the send before it");
        }
        if s["sent_inside_window"] == false {
            flag("was sent outside its window");
        }
        // D119: a private-broadcast send's Tor or I2P hop is Core's — not judged here.
        if ctx.tor_required && s["private_broadcast"] != true {
            if s["over_tor"] == false {
                flag("was not sent over Tor");
            } else if s["own_circuit"] == false {
                flag("did not ask Tor for a circuit of its own");
            }
        }
    }
    let sent_to: std::collections::BTreeSet<&str> = sends.iter().filter_map(|s| s["server"].as_str()).collect();
    let mut contact_rows = Vec::with_capacity(contacts.len());
    for ((server, transport), (ok, bad)) in &contacts {
        let role = if read_servers.contains(server) {
            "reads"
        } else if ctx.pool.contains(server) || sent_to.contains(server.as_str()) {
            "broadcast pool"
        } else if server.starts_with("check.torproject.org") {
            "Tor check"
        } else if ctx.directory.contains(server) {
            "server directory"
        } else if ctx.price_server.as_deref() == Some(server.as_str()) || ctx.price_used.contains(server) {
            "price"
        } else {
            "other"
        };
        let over_tor = transport.starts_with("tor");
        // D110: a direct "price" contact is the user's own mempool on their network.
        if !over_tor && role != "reads" && role != "price" && ctx.tor_required {
            item("problem", 0, 0, "", "app.digest",
                format!("connected to {server} without Tor ({} time(s)) and it is not the server balances are read from", ok + bad), "");
        }
        contact_rows.push(serde_json::json!({
            "server": server, "role": role, "transport": transport, "over_tor": over_tor,
            "connections_ok": ok, "connections_failed": bad,
        }));
    }
    items.sort_by_key(|i| std::cmp::Reverse((i["at"].as_i64().unwrap_or(0), i["event_id"].as_i64().unwrap_or(0))));
    let problems = items.iter().filter(|i| i["level"] == "problem").count();
    let notes = items.len() - problems;
    let summary = match (problems, notes) {
        (0, 0) => "Nothing needs a look.".to_string(),
        (0, n) => format!("No problems · {n} note(s) to skim."),
        (p, 0) => format!("{p} problem(s) need a look."),
        (p, n) => format!("{p} problem(s) need a look · {n} note(s) to skim."),
    };
    let attention = serde_json::json!({ "problems": problems, "notes": notes, "summary": summary, "items": items });
    Ok((attention, contact_rows))
}

/// GET /events/sends — the run report (D92/D93): which broadcast server each transaction
/// went to and on what kind of connection, the checks across them, what needs a look, and
/// every server the app connected to. The Activity tab's cards; the export carries the
/// same rows.
pub async fn list_sends(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    crate::trail::flush(&state, false);
    let ctx = ReportContext::of(&state);
    let store = state.store_guard()?;
    let (sends, checks) = send_report(&store, ctx.tor_required)?;
    let (mut attention, contacts) = attention_report(&store, &sends, &ctx)?;
    // The page shows the newest hundred; the export has them all.
    if let Some(items) = attention["items"].as_array_mut() {
        items.truncate(100);
    }
    Ok(Json(serde_json::json!({
        "sends": sends, "checks": checks, "attention": attention, "network_contacts": contacts,
    })))
}

#[derive(Deserialize)]
pub struct ClientReport {
    /// `"error"` (a script error on the page) or `"toast"` (an error message shown).
    pub kind: String,
    pub text: String,
}

/// POST /events/client — what went wrong on the page itself (D93): a script error, or an
/// error message the page showed (a device that refused, a request that failed). The
/// browser half of a run — the hardware wallet talks to the page, not to this server — is
/// otherwise invisible to the audit trail. Text only, bounded, budgeted per hour.
pub async fn client_event(
    State(state): State<Arc<AppState>>,
    Json(report): Json<ClientReport>,
) -> ApiResult<Json<serde_json::Value>> {
    let kind = match report.kind.as_str() {
        "error" => "ui.error",
        "toast" => "ui.error_shown",
        other => return Err(ApiError::bad_request(format!("unknown report kind '{other}'"))),
    };
    let text = crate::trail::clamp(report.text.trim());
    if text.is_empty() {
        return Err(ApiError::bad_request("empty report"));
    }
    let store = state.store_guard()?;
    let recorded = state.trail_allow_ui_report();
    if recorded {
        log_event(&store, kind, &text);
    }
    Ok(Json(serde_json::json!({ "recorded": recorded })))
}

/// What an exported log can and cannot show — carried in the file itself so it is read
/// with the right expectations wherever it ends up (never overstate privacy).
const EXPORT_READING_GUIDE: [&str; 12] = [
    "Start with 'attention': every event of a kind worth a look, every send that failed a check, every session that ended without a lock, every hour with too few scheduler beats, every connection that was not over Tor. 'problem' = something went wrong or was not what the design promises; 'note' = something unusual the app handled. An empty list means the app saw nothing unusual — not that nothing unusual can have happened outside it.",
    "network_contacts: every server this app connected to while the vault was open, summed from the hourly app.digest events — reads, sends, probes, mempool checks — with the transport ('tor+own_circuit' = fresh credentials, a circuit of its own; 'tor' = Tor on a shared circuit, used by probes that carry no wallet data; 'direct' = no Tor, expected only for the server balances are read from when that is your own node). Role 'price' (D110): the BTC/USD price source, contacted only when dollar values are set to fetch — a public ticker over Tor, or your own mempool directly; it carries no wallet data.",
    "log.warn / log.error: every warning and error the app's own code raised, as the service log shows it (addresses and raw transactions are already blanked there). A warning that repeats is one row with a count and the last time it was seen.",
    "api.done / api.refused / api.failed: what the app answered to every request that changes something — method, path, status, the refusal text; never a request body. ui.error / ui.error_shown: a script error on the page, or an error message the page showed (this is where a hardware-wallet failure in the browser appears).",
    "What this file cannot contain: what the hardware wallet displayed or what was confirmed on it; which Tor relays carried a connection; what a broadcast server did with a transaction or what it logs; anything that happened while the app was not running. app.digest shows the scheduler ran each hour (beats = its checks, about one a minute; beat_secs = the seconds they took together; slowest_beat_secs = the longest one); a missing hour is a gap in the record, not proof of calm.",
    "server (via): the server this app connected to and handed the signed transaction to. Observed by the app.",
    "own_circuit / circuit_tag: the connection used fresh one-time SOCKS credentials, which is how Tor is asked for a circuit no other connection shares. The tag is a one-way fingerprint of those credentials: two different tags are two separate requests. The app sees that it asked; it cannot see which relays Tor then chose — that needs a Tor control port, and StartOS offers none.",
    "Two different .onion servers are always reached over two different rendezvous circuits. Tor keeps the entry side (your guard) the same on purpose.",
    "newnym: 'ok' = Tor accepted a new-identity signal before the send; 'rate_limited' = Tor refuses a second one within about 10 s; 'off' = no control port is configured (always the case on StartOS).",
    "since_prev_send / window / sent_at: seconds since the previous send by any path, the window the transaction was scheduled in, and the clock reading when its bytes were released. All times are this machine's clock, in UTC.",
    "A session ends with vault.locked or app.stopped (the app was asked to stop: by the system, StartOS, Docker or Ctrl-C). A vault.opened with neither before it means the previous session was cut off: the app crashed or was killed, or the machine lost power. Versions before 0.2.1 did not write app.stopped; a vault.opened of a version that does says stops=logged.",
    "Raw signed transactions are not in this file: any run of more than 64 hex characters was replaced by its length. They remain in the encrypted vault.",
];

/// GET /events/export — the whole audit trail as one downloadable JSON document (D92):
/// every event the vault still holds, oldest first, with the send report and its checks on
/// top, the state of each planned transaction, and what was pruned.
///
/// The file is plaintext outside the encrypted vault, and secure-erase cannot reach a
/// download — so this is an explicit action (the UI asks first) and it leaves its own
/// event behind (`vault.log_exported`, written before the read so the file ends with it).
pub async fn export_events(
    State(state): State<Arc<AppState>>,
) -> ApiResult<([(axum::http::HeaderName, String); 3], String)> {
    use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
    let now = now_unix();
    let network = format!("{:?}", state.network()).to_lowercase();
    let scheduler_secs = state.scheduler_interval_secs();
    let pool_size = state.broadcast_pool().len();
    let newnym_configured = state.rotation_configured();
    let read_backend = state.chain_backend().ok();
    let tor_proof = state.tor_proof();
    let tor_socks = state.tor_socks5();
    let mut ctx = ReportContext::of(&state);
    let store = state.store_guard()?;
    // D93: everything collected in memory goes into the vault first, digest included, so
    // the file stands on its own (the live counts are then already in an event).
    crate::trail::flush_into(&state, &store, now, true);
    ctx.live_contacts.clear();
    let conn = store.conn();
    let held: i64 = conn.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
    log_event(&store, "vault.log_exported", &format!(
        "events={} — the activity log was downloaded as an unencrypted file; that copy is \
         outside the vault and secure-erase cannot reach it",
        held + 1));

    let mut stmt = conn.prepare(
        "SELECT id, kind, detail, created_at, strftime('%Y-%m-%dT%H:%M:%SZ', created_at, 'unixepoch')
         FROM events ORDER BY id",
    )?;
    let events: Vec<serde_json::Value> = stmt
        .query_map([], |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?,
                "at": r.get::<_, i64>(3)?,
                "at_utc": r.get::<_, String>(4)?,
                "kind": r.get::<_, String>(1)?,
                "detail": r.get::<_, Option<String>>(2)?.map(|d| collapse_long_hex(&d)),
            }))
        })?
        .collect::<Result<_, _>>()?;
    let first_id = events.first().and_then(|e| e["id"].as_i64());
    let last_id = events.last().and_then(|e| e["id"].as_i64());
    // Row ids only ever grow (the prune removes the oldest rows, never the newest), so
    // the newest id is how many events this vault ever wrote.
    let pruned = last_id.map(|last| last - events.len() as i64).unwrap_or(0).max(0);

    let mut stmt = conn.prepare(
        "SELECT id, plan_id, seq, state, txid, not_before, not_after, exposed_at,
                broadcast_failures, rebroadcast_count, confirmations, updated_at,
                spec, input_sats, fee_sats
         FROM planned_txs ORDER BY plan_id, seq",
    )?;
    let transactions: Vec<serde_json::Value> = stmt
        .query_map([], |r| {
            let released: Option<i64> = r.get(7)?;
            let spec: serde_json::Value = serde_json::from_str(&r.get::<_, String>(12)?).unwrap_or_default();
            let count = |key: &str| spec[key].as_array().map(|a| a.len());
            // What a transaction spends and pays is on the wire once its bytes were
            // released — anyone holding its txid can read it there — so the file shows it
            // too. For a transaction still held, only the shape: its addresses are not
            // public yet and a plaintext file should not be where they first appear.
            let (inputs, outputs) = if released.is_some() {
                (spec["inputs"].clone(), spec["outputs"].clone())
            } else {
                (serde_json::Value::Null, serde_json::Value::Null)
            };
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?,
                "plan_id": r.get::<_, i64>(1)?,
                "seq": r.get::<_, i64>(2)?,
                "state": r.get::<_, String>(3)?,
                "txid": r.get::<_, Option<String>>(4)?,
                "window_opens": r.get::<_, Option<i64>>(5)?,
                "window_closes": r.get::<_, Option<i64>>(6)?,
                "bytes_released_at": released,
                "failed_attempts": r.get::<_, i64>(8)?,
                "re_sends": r.get::<_, i64>(9)?,
                "confirmations": r.get::<_, i64>(10)?,
                "updated_at": r.get::<_, i64>(11)?,
                "input_count": count("inputs"),
                "output_count": count("outputs"),
                "input_sats": r.get::<_, Option<i64>>(13)?,
                "fee_sats": r.get::<_, Option<i64>>(14)?,
                "inputs": inputs,
                "outputs": outputs,
            }))
        })?
        .collect::<Result<_, _>>()?;

    let (sends, checks) = send_report(&store, ctx.tor_required)?;
    let (attention, network_contacts) = attention_report(&store, &sends, &ctx)?;
    let exported_at_utc: String = conn.query_row(
        "SELECT strftime('%Y-%m-%dT%H:%M:%SZ', ?1, 'unixepoch')", [now as i64], |r| r.get(0))?;
    let doc = serde_json::json!({
        "format": "longship-activity-log",
        "format_version": 1,
        "exported_at": now,
        "exported_at_utc": exported_at_utc,
        "warning": "NOT ENCRYPTED. This file ties your old and new wallets together (transaction ids, addresses, amounts, timing, the servers used). Keep it offline and delete it when you are done with it.",
        "app": {
            "version": env!("CARGO_PKG_VERSION"),
            "build": crate::state::build_stamp(),
        },
        "network": network,
        "sending_setup": {
            "scheduler_mean_gap_secs": scheduler_secs,
            "broadcast_pool_size": pool_size,
            "broadcast_pool": ctx.pool,
            "sends_go_to": if pool_size > 0 { "broadcast pool" } else { "the node" },
            "newnym_configured": newnym_configured,
            "balances_read_from": read_backend.as_ref().map(|b| chain::server_label(b.electrum_url())),
            "balances_read_over": read_backend.as_ref().map(|b| if b.socks5().is_some() { "tor" } else { "direct" }),
            "tor_socks_proxy": tor_socks,
            "tor_last_verified_at": tor_proof.as_ref().filter(|p| p.proof.verified).map(|p| p.at),
            "tor_last_check": tor_proof.as_ref().map(|p| p.proof.detail.clone()),
        },
        "completeness": {
            "events_in_this_file": events.len(),
            "first_event_id": first_id,
            "last_event_id": last_id,
            "events_pruned_before_this_export": pruned,
            "complete": pruned == 0,
            "note": format!(
                "The vault keeps its newest {} events (plus the archive events, forever) and prunes older ones. 'complete: true' means nothing was pruned: this file is every event the vault ever wrote.",
                crate::scheduler::EVENTS_KEEP),
        },
        "how_to_read": EXPORT_READING_GUIDE,
        "attention": attention,
        "checks": checks,
        "sends": sends,
        "network_contacts": network_contacts,
        "transactions": transactions,
        "events": events,
    });
    let body = serde_json::to_string_pretty(&doc).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((
        [
            (CONTENT_TYPE, "application/json; charset=utf-8".to_string()),
            (CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", export_filename(&state, "activity", "json"))),
            (X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        body,
    ))
}

/// What the diagnostic log can and cannot show — carried in the file, like the full log's.
const DIAGNOSTIC_READING_GUIDE: &[&str] = &[
    "This is the diagnostic log: the activity log with the migration left out, made to be shared when something goes wrong. It is still not encrypted.",
    "Left out: every transaction (ids, amounts, fees, addresses, how many and when), the plan, the wallets and their keys, the vault's name, the price, and every successful send and confirmation. Kept: the app's errors and warnings, what it refused or failed to answer, errors the page showed, the heartbeat, connections to the node, Tor and the broadcast servers, and every failed or held send — without saying which transaction it was.",
    "t: time since this vault's first event (+days hours:minutes). There is no date and no time of day in this file, so it cannot be lined up with the network's records of when transactions appeared — or with the box's own logs. For that, use the full log, and keep it to yourself.",
    "Servers are named by kind and number — 'node' is where balances are read from, 'onion-03' a Tor server, 'lan-01' an address on your network, 'host-02' any other — the same name for the same server throughout this file. <removed> marks a field whose value was taken out; <n> a number, <hex> an id, <address> an address, <time> a date or clock time.",
    "attention: what needs a look, newest first ('problem' = something went wrong; 'note' = something unusual the app handled). checks: the send checks, each for none, some or all of the sends, never how many. tor_required is whether this network asks for Tor (mainnet); a send by the node's own private broadcast, which the user declared and this app cannot see, is not counted as one without Tor. network_contacts: every server contacted, with how and how often; for a broadcast server only the failures, because its successes would count the sends.",
];

/// GET /events/export/diagnostic — the activity log with the migration left out (D113):
/// the kinds in [`crate::diagnostics::KEEP`], each detail scrubbed, servers pseudonymous,
/// times relative to the vault's first event. Meant to be shared to diagnose a problem; the
/// full export stays the record of a run.
pub async fn export_diagnostics(
    State(state): State<Arc<AppState>>,
) -> ApiResult<([(axum::http::HeaderName, String); 3], String)> {
    use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
    let now = now_unix();
    let network = format!("{:?}", state.network()).to_lowercase();
    let pool_size = state.broadcast_pool().len();
    let read_backend = state.chain_backend().ok();
    let tor_verified = state.tor_proof().is_some_and(|p| p.proof.verified);
    let mut ctx = ReportContext::of(&state);
    let vault_name = state
        .vault_path()
        .and_then(|p| std::path::Path::new(&p).file_stem().map(|s| s.to_string_lossy().into_owned()));
    let store = state.store_guard()?;
    crate::trail::flush_into(&state, &store, now, true);
    ctx.live_contacts.clear();
    log_event(&store, "vault.log_exported",
        "mode=diagnostic — a diagnostic copy of the activity log was downloaded: no transactions, \
         amounts, addresses, server names or dates in it; still not encrypted");
    // The uuid, the open vault's name and every other vault's (an erase refusal names
    // another vault); the Scrubber decides where each may be replaced.
    let uuid: Vec<String> = store.vault_uuid().ok().into_iter().collect();
    let mut secrets: Vec<String> = uuid.iter().cloned().chain(vault_name).collect();
    secrets.extend(state.list_vaults());
    secrets.sort();
    secrets.dedup();

    let conn = store.conn();
    let mut stmt = conn.prepare("SELECT kind, detail, created_at, id FROM events ORDER BY id")?;
    let rows: Vec<(String, String, i64, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default(), r.get(2)?, r.get(3)?)))?
        .collect::<Result<_, _>>()?;
    let origin = rows.iter().map(|r| r.2).min().unwrap_or(now as i64);
    let detail_of: std::collections::HashMap<i64, &str> = rows.iter().map(|r| (r.3, r.1.as_str())).collect();
    // Every server balances were read from is `node`, whichever came first in the text.
    let mut read_servers: Vec<String> = ctx.read_server.iter().cloned().collect();
    read_servers.extend(rows.iter().filter(|r| r.0 == "vault.opened")
        .filter_map(|r| event_fields(&r.1).get("read_via").map(|s| s.to_string())));
    let secrets_for_check = secrets.clone();
    let mut scrub = crate::diagnostics::Scrubber::new(&read_servers, secrets);

    let events: Vec<serde_json::Value> = rows.iter()
        .filter(|(kind, ..)| crate::diagnostics::keeps(kind))
        .map(|(kind, detail, at, _)| serde_json::json!({
            "t": crate::diagnostics::offset(*at, origin),
            "kind": kind,
            "detail": scrub.event(kind, detail),
        }))
        .collect();

    let (sends, checks) = send_report(&store, ctx.tor_required)?;
    let (attention, contacts) = attention_report(&store, &sends, &ctx)?;
    // Only the kinds this file keeps — plus the send checks (`tx.broadcast`), which say a
    // send broke a rule without saying which transaction it was. Each broken rule is one item
    // with no time: one for every send would count them (D192).
    let mut said = std::collections::BTreeSet::new();
    let items: Vec<serde_json::Value> = attention["items"].as_array().into_iter().flatten()
        .filter(|i| i["kind"].as_str().is_some_and(|k| k == "tx.broadcast" || crate::diagnostics::keeps(k)))
        .filter_map(|i| {
            let kind = i["kind"].as_str().unwrap_or("");
            let why = i["why"].as_str().unwrap_or("");
            if let Some(rest) = why.strip_prefix("transaction #") {
                let why = format!("at least one send {}", rest.split_once(' ').map(|(_, r)| r).unwrap_or(""));
                return said.insert(why.clone()).then(|| serde_json::json!({
                    "level": i["level"], "kind": kind, "t": null, "why": why, "detail": "",
                }));
            }
            let at = i["at"].as_i64().filter(|a| *a > 0);
            // Scrubbed whole and cut after: where a cut falls would tell how long a list was.
            let short = i["detail"].as_str().unwrap_or("");
            let whole = i["event_id"].as_i64().and_then(|id| detail_of.get(&id).copied())
                .filter(|whole| attention_detail(whole) == short).unwrap_or(short);
            Some(serde_json::json!({
                "level": i["level"], "kind": kind,
                "t": at.map(|a| crate::diagnostics::offset(a, origin)),
                "why": scrub.text(why),
                "detail": attention_detail(&scrub.event(kind, whole)),
            }))
        })
        .collect();
    let problems = items.iter().filter(|i| i["level"] == "problem").count();
    let notes = items.len() - problems;
    let network_contacts: Vec<serde_json::Value> = contacts.iter().map(|c| {
        let server = c["server"].as_str().unwrap_or("");
        serde_json::json!({
            "server": scrub.server(server).unwrap_or_else(|| scrub.text(server)),
            "role": c["role"], "transport": c["transport"], "over_tor": c["over_tor"],
            // One send is one connection to a broadcast server (D192).
            "connections_ok": if c["role"] == "broadcast pool" { serde_json::Value::Null } else { c["connections_ok"].clone() },
            "connections_failed": c["connections_failed"],
        })
    }).collect();
    let n = |key: &str| checks[key].as_u64().unwrap_or(0);
    // How many of the sends, without the number (D192).
    let share = |part: u64, of: u64| if part == 0 { "none" } else if part < of { "some" } else { "all" };
    let (sent, recorded, private) = (n("sends"), n("sends_with_route_recorded"), n("sends_by_private_broadcast"));
    // D119: the node's private broadcast has a Tor or I2P hop of its own, which is not judged.
    let tor_judged = recorded.saturating_sub(private);
    let build: Option<String> = crate::state::build_stamp().map(|b| b.chars().take(7).collect());
    let doc = serde_json::json!({
        "format": "longship-diagnostic-log",
        "format_version": 2,
        "warning": "NOT ENCRYPTED, but made to be shared: no transaction ids, addresses, amounts, keys, server names, dates or times of day. It still shows the app version, the network, how the app connects, and the text of its errors.",
        "app": { "version": env!("CARGO_PKG_VERSION"), "build": build },
        "network": network,
        "setup": {
            "sends_go_to": if pool_size > 0 { "broadcast pool" } else { "the node" },
            "broadcast_pool_size": pool_size,
            "balances_read_over": read_backend.as_ref().map(|b| if b.socks5().is_some() { "tor" } else { "direct" }),
            "tor_verified": tor_verified,
            "newnym_configured": state.rotation_configured(),
            "scheduler_mean_gap_secs": state.scheduler_interval_secs(),
        },
        "how_to_read": DIAGNOSTIC_READING_GUIDE,
        "attention": {
            "problems": problems, "notes": notes,
            "summary": match (problems, notes) {
                (0, 0) => "Nothing needs a look.".to_string(),
                (0, n) => format!("No problems · {n} note(s) to skim."),
                (p, 0) => format!("{p} problem(s) need a look."),
                (p, n) => format!("{p} problem(s) need a look · {n} note(s) to skim."),
            },
            "items": items,
        },
        "checks": {
            "tor_required": checks["tor_required"],
            "same_server_twice_in_a_row": share(n("same_server_twice_in_a_row"), recorded),
            "sends_without_route_recorded": share(sent.saturating_sub(recorded), sent),
            "sends_by_private_broadcast": share(private, recorded),
            "sends_not_over_tor": share(tor_judged.saturating_sub(n("sends_over_tor")), tor_judged),
            "sends_without_own_circuit_request": share(tor_judged.saturating_sub(n("sends_on_own_circuit_request")), tor_judged),
            "first_sends_outside_window": share(n("first_sends_outside_window"),
                n("first_sends_inside_window") + n("first_sends_outside_window")),
            "needs_attention": checks["needs_attention"],
        },
        "network_contacts": network_contacts,
        "events": events,
    });
    let body = serde_json::to_string_pretty(&doc).map_err(|e| ApiError::internal(e.to_string()))?;
    // The last line of defence: a scrubbing rule that missed something is a refused
    // download, not a leak.
    if let Some(what) = crate::diagnostics::leaks(&body, &secrets_for_check) {
        return Err(ApiError::internal(format!(
            "the diagnostic log was not created: {what} survived the scrubbing. Nothing was downloaded. Please report this (without the full log)."
        )));
    }
    Ok((
        [
            (CONTENT_TYPE, "application/json; charset=utf-8".to_string()),
            (CONTENT_DISPOSITION, format!("attachment; filename=\"longship-diagnostic-{network}.json\"")),
            (X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        body,
    ))
}

/// POST /engine/pause and /engine/resume — kill switch, shared by the API routes and the
/// background scheduler (reads the same flag). When paused: no builds, broadcasts, or confirms.
pub async fn engine_pause(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    state.set_paused(true);
    // Honest acknowledgement (F04): every send path re-reads the flag at its admission
    // boundary, so nothing is ADMITTED after this point — but a pass already past that
    // boundary may still be handing bytes to the network. Say so rather than imply a
    // frozen world; the Overview re-renders from status.
    let in_flight = state.broadcast_pass_in_flight();
    if let Ok(store) = state.store_guard() {
        log_event(&store, "engine.paused", if in_flight { "broadcast_in_flight=true" } else { "" });
    }
    // D123: a paused plan sends nothing — its saved key goes now.
    state.sync_resume_key();
    Ok(Json(serde_json::json!({ "paused": true, "broadcast_in_flight": in_flight })))
}
pub async fn engine_resume(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    state.set_paused(false);
    if let Ok(store) = state.store_guard() {
        log_event(&store, "engine.resumed", "");
    }
    // D123: sending again — the key is saved again.
    state.sync_resume_key();
    Ok(Json(serde_json::json!({ "paused": false })))
}

// ---------- sync ----------

#[derive(Debug, Clone, Serialize)]
pub struct SyncResp {
    pub utxos: usize,
    pub total_sats: u64,
    /// Unclaimed coin rows removed because they left the live set (spent elsewhere —
    /// §7 note 30). Claimed rows are never removed by a scan.
    pub pruned: usize,
    /// The scan showed NONE of the previously known unclaimed coins and was refused as
    /// authoritative (nothing removed; `chain.scan_suspicious` logged — §7 note 57).
    pub suspicious: bool,
    /// How many addresses the scan asked the server about, across every active source
    /// descriptor. The count only: which addresses is never reported.
    pub checked: usize,
    /// Set when what this scan found was NOT written, because the coin list was brought
    /// up to date while the scan was reading (D155): the reason, in words for the user.
    /// `utxos` and `total_sats` are then the recorded list's, not this scan's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_recorded: Option<String>,
}

/// The trail line of a scan the user started whose list was not recorded (D155).
const USER_SCAN_NOT_RECORDED: &str =
    "a scan the user started ended after the coin list had changed — its list was not recorded";

/// How long a source scan waits after a try that was interrupted before it opens a new
/// connection for the second one.
const SCAN_SECOND_TRY_PAUSE: std::time::Duration = std::time::Duration::from_secs(2);

/// POST /wallets/old/sync — sync the old wallet from the chain and populate `store.utxos`.
///
/// P2.5: scans **every** old-wallet descriptor (one per script type — a wallet whose funds
/// sit at legacy/PSH/taproot addresses is not invisible anymore) and tags each UTXO with
/// the script type of the descriptor that actually found it. Network phase runs on a
/// blocking thread, store lock only for the read/write phases.
///
/// Fails CLOSED (audit F5): if ANY descriptor scan fails the route returns 502 naming the
/// failed script types and records NOTHING — a partial coin list returned as "success" is
/// how a migration silently leaves funds behind. A descriptor whose scan got no answer in
/// time or lost its connection ([`chain::Error::ScanInterrupted`]) is tried once more
/// first, on a new connection, after [`SCAN_SECOND_TRY_PAUSE`]: two tries, never a loop,
/// inside this one request (paste-key-account 06). Once one descriptor has failed for good
/// (twice, or on an error that gets no second try) the request can only fail, so the
/// descriptors after it are still scanned once, and counted in the failure, but get no
/// second try. On success it upserts the found coins and
/// prunes unclaimed rows that left the live set under the same rules as the scheduler's
/// sync ([`crate::source_coins::CoinList::record`] — notes 12/30/57 unified).
///
/// One scan at a time per vault (vault-and-scan-follow-ups 02): a request that arrives
/// while a scan of the same source runs starts none. It waits for the running one and
/// answers what that one answers, success or the same refusal. Two scans side by side
/// were twice the load on the read server, and when the chain moved between them the one
/// that read first and wrote last put its older view back. The scan is not tied to the
/// request that started it: it runs to its end, records what it found and leaves its
/// outcome for the progress route, also when the browser has stopped waiting.
///
/// The beat's own scan is not one of those and can overlap this one. The write is ordered
/// (D155): when the coin list was brought up to date while this scan read (a beat's scan was
/// recorded, or a confirmed transaction's coins were removed), this scan's list is not
/// written. That is no failure: the answer is 200 with the recorded list's numbers and
/// `not_recorded` set to the reason.
pub async fn sync_old_wallet(State(state): State<Arc<AppState>>) -> ApiResult<Json<SyncResp>> {
    let wait = {
        let store = state.store_guard()?;
        let vault_uuid = store.vault_uuid()?;
        // (descriptor, script_type, wallet row id) for every ACTIVE old-wallet descriptor
        // (superseded imports are history, not scan targets — F1).
        let mut stmt = store.conn().prepare(
            "SELECT descriptor, script_type, id FROM wallets WHERE role='old' AND active=1 ORDER BY id")?;
        let descriptors: Vec<(String, String, i64)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .filter_map(|r| r.ok()).collect();
        let source: Vec<i64> = descriptors.iter().map(|(_, _, id)| *id).collect();
        // Seated under the store guard the rows were read with: the vault session the
        // scan is registered in is the one they belong to.
        let memory = state.scan_memory();
        match state.join_or_begin_scan(&vault_uuid, &source) {
            crate::state::ScanSeat::Waits(wait) => wait,
            crate::state::ScanSeat::Runs(ticket) => {
                let wait = ticket.wait();
                let scan_state = state.clone();
                tokio::spawn(async move {
                    let ticket = Arc::new(ticket);
                    let answer = run_source_scan(&scan_state, &ticket, descriptors, vault_uuid, memory).await;
                    ticket.finish(answer.map_err(|e| (e.status, e.message)));
                });
                wait
            }
        }
    };
    wait.answer().await.map(Json).map_err(|(status, words)| ApiError::new(status, words))
}

/// One source scan, from its first connection to its last write: what `POST
/// /wallets/old/sync` answers. `descriptors` are the active source rows as read when the
/// scan was registered, `memory` what this vault session's scans have read before (D176): a
/// second try, or the next sync after a failed one, goes on where the last one stopped.
async fn run_source_scan(
    state: &Arc<AppState>,
    ticket: &Arc<crate::state::ScanTicket>,
    descriptors: Vec<(String, String, i64)>,
    vault_uuid: String,
    memory: Arc<chain::ScanMemory>,
) -> ApiResult<SyncResp> {
    let network = state.network();
    // The scan takes seconds with no lock held; every write below re-checks the vault
    // UUID (audit F2 / §7 note 8): coins found for one vault must never be upserted into
    // whichever vault happens to be open afterwards.
    let vault_changed = || ApiError::conflict(
        "the open vault changed during the scan — nothing was recorded; re-run the sync in \
         the vault you intend");
    // …and the ACTIVE source-wallet id set the descriptors came from (D50 / diff-review
    // M2): a source import that lands during the scan deactivates these rows and deletes
    // their unclaimed coins; writing the late results would resurrect the superseded key's
    // coins under inactive wallet ids — phantoms no later scan may delete (note 57), which
    // the planner would plan and every build would fail on. Same-key re-imports change the
    // id set too (rows re-anchor to the new id), so they are refused the same way: the
    // remedy is identical and cheap — sync again.
    // Both checks, and the order of writes (D155), are made where the result is written:
    // `CoinList::record`.
    let active_ids: Vec<i64> = descriptors.iter().map(|(_, _, id)| *id).collect();

    // Network phase: one connection, every descriptor (a new one from a descriptor's
    // second try on); failures are COLLECTED, never hidden behind the successes.
    let backend = state.chain_backend()?;
    let descriptor_count = descriptors.len();
    type Found = Vec<(i64, String, wallet::LocalUtxo)>; // (wallet_id, script_type, utxo)
    type Scanned = (Found, Vec<String>, Vec<WatchWallet>, crate::source_coins::ScanReading);
    let scan_backend = backend.clone();
    // In flight since it was registered, until `finish`. The blocking scan holds the
    // ticket too: should this task die, the scan stays on the progress route for as long
    // as it is still contacting the server.
    let scan_checked = ticket.counter();
    let scan_ticket = ticket.clone();
    let request_timeout_secs = state.scan_request_timeout_secs();
    let (scan_state, scan_vault) = (state.clone(), vault_uuid.clone());
    let (found, failed, wallets, reading): Scanned = tokio::task::spawn_blocking(move || -> ApiResult<Scanned> {
        use std::sync::atomic::Ordering::Relaxed;
        let connect = || chain::ChainService::with_request_timeout(scan_backend.clone(), network, request_timeout_secs);
        let mut svc = connect()?;
        // The scan's place in the order of writes (D155), taken as it begins to read.
        let mut reading = scan_state.coin_list.begin_reading(&scan_vault, &active_ids);
        let mut found: Found = Vec::new();
        let mut failed: Vec<String> = Vec::new();
        let mut wallets: Vec<WatchWallet> = Vec::new();
        for (desc, script_type, wallet_id) in descriptors {
            let mut w = WatchWallet::from_descriptor(&desc, network)?;
            let before = scan_checked.load(Relaxed);
            let count = scan_checked.clone();
            let mut counted = svc.full_scan_wallet_remembering(&mut w, &memory, move || {
                count.fetch_add(1, Relaxed);
            });
            let mut tries = "";
            // A second try only while the sync can still succeed: after any descriptor has
            // failed for good it would add minutes of waiting to a failure already certain.
            let can_still_succeed = failed.is_empty();
            if let (true, Err(first @ chain::Error::ScanInterrupted(_))) = (can_still_succeed, &counted) {
                tries = ", tried twice";
                tracing::warn!(script_type = %script_type, error = %first, "old-wallet descriptor scan was interrupted — trying once more on a new connection");
                if let Ok(store) = scan_state.store_guard() {
                    if store.vault_uuid().ok().as_deref() == Some(scan_vault.as_str()) {
                        log_event(&store, "wallet.sync_second_try",
                            &format!("{script_type}: {first} — trying once more on a new connection"));
                    }
                }
                scan_ticket.set_second_try(true);
                std::thread::sleep(SCAN_SECOND_TRY_PAUSE);
                // The second try asks about the same addresses again: the count stands
                // still until it is past what the first try asked about, so it never goes
                // down and never counts an address twice.
                let asked = scan_checked.load(Relaxed) - before;
                w = WatchWallet::from_descriptor(&desc, network)?;
                // Nothing read so far is kept when this is the first descriptor: the scan
                // begins to read again, and is as new as this second try.
                let reads_again = wallets.is_empty();
                counted = connect().and_then(|fresh| {
                    svc = fresh; // the descriptors after this one use the new connection too
                    if reads_again {
                        reading = scan_state.coin_list.begin_reading(&scan_vault, &active_ids);
                    }
                    let (count, mut again) = (scan_checked.clone(), 0usize);
                    svc.full_scan_wallet_remembering(&mut w, &memory, move || {
                        again += 1;
                        if again > asked {
                            count.fetch_add(1, Relaxed);
                        }
                    })
                });
                scan_ticket.set_second_try(false);
            }
            match counted {
                Ok(utxos) => found.extend(utxos.into_iter().map(|u| (wallet_id, script_type.clone(), u))),
                Err(e) => {
                    tracing::warn!(script_type = %script_type, error = %e, "old-wallet descriptor scan failed{tries}");
                    failed.push(format!("{script_type}: {e}{tries}"));
                }
            }
            wallets.push(w); // the synced view: which outpoints the scan SAW being spent
        }
        Ok((found, failed, wallets, reading))
    })
    .await
    .map_err(|e| ApiError::internal(format!("sync task: {e}")))??;
    if !failed.is_empty() {
        if let Ok(store) = state.store_guard() {
            if store.vault_uuid().ok().as_deref() == Some(vault_uuid.as_str()) {
                log_event(&store, "wallet.sync_failed", &format!(
                    "{} of {descriptor_count} descriptor scan(s) failed — nothing recorded: {}",
                    failed.len(), failed.join("; ")));
            }
        }
        return Err(ApiError::new(
            axum::http::StatusCode::BAD_GATEWAY,
            format!(
                "source scan INCOMPLETE: {} of {descriptor_count} descriptor scan(s) failed ({}) — nothing \
                 was recorded, because a partial coin list presented as complete is how a migration \
                 silently leaves funds behind. Fix the node connection and sync again",
                failed.len(), failed.join("; ")),
        ));
    }

    // Write phase: upsert with the REAL script type per UTXO, plus the enrichment fields
    // (change/receive keychain + on-chain confirmation height/time) — every sync repopulates
    // them idempotently. address_history_count is deliberately NOT in this upsert: it's
    // filled by the separate history phase below, so a failed history query degrades to
    // "unknown" (fresh rows) or last-known-good (existing rows) instead of erasing data.
    // Then prune what left the live set — the scan was complete, so it may be authoritative
    // (subject to the note-57 suspicion rule; claimed rows are never touched, note 12).
    let total: u64 = found.iter().map(|(_, _, u)| u.amount_sats).sum();
    let n = found.len();
    let spent = crate::source_coins::spent_coins(&wallets);
    let prune = {
        use crate::source_coins::NotRecorded;
        let store = state.store_guard()?;
        // §7 note 21: each row hangs off the wallet row whose descriptor actually FOUND
        // the coin (the same write as the scheduler's scan) — not the first old row.
        match state.coin_list.record(&store, &reading, &found, Some(&spent)) {
            Ok(prune) => {
                let prune = prune.unwrap_or_default();
                log_event(&store, "wallet.synced", &format!(
                    "utxos={n} total_sats={total} pruned={} suspicious={}", prune.deleted, prune.suspicious));
                prune
            }
            Err(NotRecorded::VaultChanged) => return Err(vault_changed()),
            Err(NotRecorded::SourceChanged) => {
                log_event(&store, "wallet.sync_failed",
                    "the source wallet was replaced while its scan was in flight — nothing recorded \
                     (the scan's results belong to the superseded wallet); re-run the sync");
                return Err(ApiError::conflict(
                    "the source wallet changed during the scan — nothing was recorded, because the \
                     results belong to the wallet that was just replaced; re-run the sync"));
            }
            Err(why @ NotRecorded::ListChanged) => {
                // Not a failed scan: the list changed while this scan read, and neither is
                // known to be the newer. The answer gives the recorded list's numbers, says
                // so, and says what to do.
                log_event(&store, "wallet.scan_not_recorded", USER_SCAN_NOT_RECORDED);
                let (utxos, total_sats): (usize, u64) = store.conn().query_row(
                    "SELECT count(*), COALESCE(sum(u.amount_sats), 0)
                     FROM utxos u JOIN wallets w ON w.id = u.wallet_id AND w.active = 1",
                    [], |r| Ok((r.get(0)?, r.get(1)?)))?;
                return Ok(SyncResp {
                    utxos, total_sats, pruned: 0, suspicious: false,
                    checked: ticket.checked(),
                    not_recorded: Some(why.to_string()),
                });
            }
            Err(NotRecorded::Unreadable(e)) => return Err(ApiError::internal(e)),
        }
    }; // store lock dropped before the history network phase

    // History phase (address-usage indicator): full on-chain history via electrum
    // get_history — batched, and ONLY for addresses that actually hold synced UTXOs (never
    // the whole scan range). Count semantics live on ChainService::address_history_counts:
    // distinct transactions touching the address, funding and spending alike. Network I/O
    // on a blocking thread with no store lock held; ANY failure degrades to leaving the
    // counts as they were (NULL = unknown for fresh rows) — a history hiccup must never
    // fail the sync itself.
    let addresses: Vec<String> = {
        let mut a: Vec<String> = found.iter().map(|(_, _, u)| u.address.clone()).collect();
        a.sort();
        a.dedup();
        a
    };
    if !addresses.is_empty() {
        let backend = backend.clone();
        let addrs = addresses.clone();
        let counts = tokio::task::spawn_blocking(move || {
            let svc = chain::ChainService::new(backend, network)?;
            svc.address_history_counts(&addrs)
        })
        .await
        .map_err(|e| ApiError::internal(format!("history task: {e}")))?;
        match counts {
            Ok(counts) => {
                let store = state.store_guard()?;
                if store.vault_uuid()? != vault_uuid {
                    return Err(vault_changed());
                }
                for (address, count) in &counts {
                    store.conn().execute(
                        "UPDATE utxos SET address_history_count = ?1 WHERE address = ?2",
                        rusqlite::params![count, address],
                    )?;
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "address history query failed; usage counts stay unknown (sync still succeeds)");
            }
        }
    }
    Ok(SyncResp {
        utxos: n,
        total_sats: total,
        pruned: prune.deleted,
        suspicious: prune.suspicious,
        checked: ticket.checked(),
        not_recorded: None,
    })
}

/// GET /wallets/old/sync/progress — how far the open vault's source scan is: whether one
/// runs, how many addresses it has asked about, when it began; and when none runs, how the
/// last one of this vault session ended (`last`: ok with the coin count, or failed with the
/// words its request got), so a page that only watched a scan can say what happened. No
/// network I/O: the page polls this while `POST /wallets/old/sync` is in flight. The count
/// only; which addresses were asked about is never reported.
pub async fn sync_old_wallet_progress(State(state): State<Arc<AppState>>) -> ApiResult<Json<crate::state::ScanProgress>> {
    let vault_uuid = state.store_guard()?.vault_uuid()?;
    Ok(Json(state.scan_progress(&vault_uuid)))
}

// ---------- sign flow (export-PSBT fallback, spec §4.4) ----------

#[derive(Serialize)]
pub struct BuildResp {
    pub id: i64,
    pub state: String,
    pub psbt: String,
}

/// Map a `begin_build` deny to its user-facing 409 (audit N7). The engine refuses to
/// build any tx that is not `queued`; the `IllegalTransition` it returns carries the tx's
/// actual state — name the consequence in operator terms so a stale tab's user
/// understands why the click was refused.
fn build_deny(id: i64, e: engine::Error) -> ApiError {
    match e {
        engine::Error::IllegalTransition { ref from, .. } => {
            let why = match from.as_str() {
                "building" => "a build is already in progress",
                "awaiting_signature" => "already built and awaiting signature — fetch its PSBT instead of rebuilding",
                "signed" => "already signed — rebuilding would destroy the recorded signature",
                "broadcasting" => "already broadcast — cannot rebuild a transaction that is live on the network",
                "confirming" => "already in a block (below the required confirmation depth) — cannot rebuild a transaction that is on-chain",
                "confirmed" => "already confirmed",
                "conflicted" => "conflicted — it was already broadcast and can still confirm; wait (it is promoted automatically if it wins) or release it via plan reset once the competing spend confirms",
                "failed" => "failed — use retry to re-queue it first",
                _ => "not in the queued state",
            };
            ApiError::conflict(format!("cannot build tx {id}: {why} (state: {from})"))
        }
        other => other.into(),
    }
}

/// What a build's first phase claimed and read (P2.2): everything the lock-free second
/// phase needs, and the identity and vault the third phase compare-and-sets on (audit
/// N3/F2). Shared by `/txs/{id}/build` and the batch (D121), so both keep one copy of the
/// lock discipline.
struct BuildClaim {
    id: i64,
    spec: BuildSpec,
    /// The descriptor of the source wallet row that owns the first input — the batch's
    /// scan-cache key.
    descriptor: String,
    backend: chain::ChainBackend,
    network: wallet::Network,
    paused: bool,
    identity: String,
    vault_uuid: String,
}

/// The plan's spend for one transaction: exactly these inputs, these outputs, this fee.
#[derive(Clone)]
struct BuildSpec {
    inputs: Vec<String>,
    recipients: Vec<(String, u64)>,
    fee_sats: u64,
}

/// The vault and lifecycle generation a batch started in (D121). A batch claims and records
/// rows only while both are still the open ones: a planned-tx id names a row of ONE vault.
#[derive(Clone)]
struct BatchScope {
    vault_uuid: String,
    generation: u64,
}

fn batch_vault_moved() -> ApiError {
    ApiError::conflict(
        "the vault was locked, switched or reopened while the transactions were being \
         prepared — nothing more was prepared; press Prepare transactions again")
}

/// Phase 1, under one short store lock: `queued` → `building`, then read the spec, the fee
/// and the owning descriptor. Any refusal after the claim reverts the row before the lock
/// is released (a replaced source wallet or a broken spec used to leave it `building`
/// until the next vault open).
fn build_claim(state: &AppState, id: i64, scope: Option<&BatchScope>) -> ApiResult<BuildClaim> {
    let store = state.store_guard()?;
    if let Some(scope) = scope {
        if state.check_generation(scope.generation).is_err() || store.vault_uuid()? != scope.vault_uuid {
            return Err(batch_vault_moved());
        }
    }
    let paused = state.is_paused();
    let engine = Engine::with_paused(&store, paused);
    // queued → building. Builds are local (no timing signal): gated on the plan being
    // committed (the tx exists as `queued`), not on the broadcast window — the window
    // belongs to the scheduler alone. There is no separate approval gate (§7 notes
    // 15/35): signing on the device is the human gate.
    // A deny is an error carrying the tx's actual state (audit N7): any state but
    // `queued` is refused up front, because rebuilding a `signed` tx would discard a
    // hardware-wallet signature and rebuilding a `broadcasting` one would demote a
    // mempool-live transaction the confirm pass then never watches.
    engine.begin_build(id).map_err(|e| build_deny(id, e))?;
    let read = || -> ApiResult<BuildClaim> {
        // Identity + vault UUID captured under the same lock (audit N3/F2): the network
        // scan takes seconds and every phase-3 write CASes on both — a stale build result
        // must never land on a row that was reset/rebuilt (or a different vault) in the
        // meantime.
        let identity = engine.tx_identity(id)?;
        let vault_uuid = store.vault_uuid()?;
        let spec: String = store.conn().query_row(
            "SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0))?;
        let spec: serde_json::Value = serde_json::from_str(&spec)
            .map_err(|e| ApiError::internal(format!("bad spec json: {e}")))?;
        let inputs: Vec<String> = spec["inputs"].as_array().unwrap_or(&vec![])
            .iter().filter_map(|v| v.as_str().map(String::from)).collect();
        let recipients: Vec<(String, u64)> = spec["outputs"].as_array().unwrap_or(&vec![])
            .iter().filter_map(|o| Some((
                o["to_address"].as_str()?.to_string(),
                o["amount_sats"].as_u64()?,
            ))).collect();
        if inputs.is_empty() || recipients.is_empty() {
            return Err(ApiError::internal("planned spec has no inputs/outputs"));
        }
        // Fee = inputs − outputs (input amounts from store.utxos).
        let mut input_total = 0u64;
        for op in &inputs {
            let amt: i64 = store.conn().query_row(
                "SELECT amount_sats FROM utxos WHERE outpoint=?1", [op], |r| r.get(0))?;
            input_total += amt as u64;
        }
        let output_total: u64 = recipients.iter().map(|(_, a)| a).sum();
        // Spend with the descriptor that OWNS the coins (legacy → pkh, etc.). A send's coins
        // share one address (ADR 0001), so one source wallet owns them all; anything else is
        // not a send this tool makes.
        let descriptor = descriptor_for_outpoint(&store, &inputs[0])?;
        for op in &inputs[1..] {
            if descriptor_for_outpoint(&store, op)? != descriptor {
                return Err(ApiError::conflict(
                    "the coins of this transaction belong to different source wallets — nothing was \
                     built. Reset the plan and plan again"));
            }
        }
        Ok(BuildClaim {
            id,
            spec: BuildSpec { inputs, recipients, fee_sats: input_total.saturating_sub(output_total) },
            descriptor,
            backend: state.chain_backend()?,
            network: state.network(),
            paused,
            identity,
            vault_uuid,
        })
    };
    let claim = read();
    if claim.is_err() {
        // Still under the lock that claimed it: a state-only CAS names exactly our claim.
        if let Err(e) = engine.abort_build(id) {
            tracing::warn!(tx_id = id, error = %e, "abort_build after a refused claim failed");
        }
    }
    claim
}

/// A full scan of one source descriptor: blocking network I/O, run on a blocking thread
/// with no store lock. Returns the synced wallet and its UTXO count.
fn scan_source(backend: chain::ChainBackend, network: wallet::Network, descriptor: &str) -> ApiResult<(WatchWallet, usize)> {
    // The wallet must be synced so BDK knows the UTXOs it's spending (a fresh
    // descriptor-only wallet has an empty internal UTXO set).
    let mut wallet = WatchWallet::from_descriptor(descriptor, network)?;
    let svc = chain::ChainService::new(backend, network)?;
    let utxos = svc.full_scan_wallet(&mut wallet)?;
    Ok((wallet, utxos.len()))
}

/// Phase 2's PSBT build on a synced wallet: CPU only. The wallet is not changed in any way
/// a later build reads (no transaction is inserted; BDK only marks an unused change index,
/// and a plan's spend has no change output), so a batch builds every transaction of one
/// descriptor from one scan (D121).
fn build_psbt_on(wallet: &mut WatchWallet, id: i64, spec: &BuildSpec) -> Result<String, BuildFail> {
    // The source outpoints are `trace`-only: the persistent journal must not carry them
    // (audit note 42 / post-remediation M7).
    tracing::trace!(tx_id = id, needed = ?spec.inputs, "build_tx: input outpoints");
    wallet.build_spend_psbt(&spec.inputs, &spec.recipients, spec.fee_sats).map_err(|e| {
        let library = e.to_string();
        match e {
            wallet::Error::InputSpent { outpoint, spent_by, .. } => BuildFail::CoinSpent { outpoint, spent_by, library },
            other => BuildFail::Other(other.into()),
        }
    })
}

/// Why phases 1 and 2 of a build gave no PSBT.
enum BuildFail {
    /// A coin the plan claims is spent (D157): the scan this build ran, moments before,
    /// holds a transaction spending it. Carried as a type from the wallet crate
    /// (`wallet::Error::InputSpent`), never read out of the library's sentence. `library`
    /// is that error's own words, as every other caller prints them.
    CoinSpent { outpoint: String, spent_by: Vec<String>, library: String },
    /// Anything else, with its own status and words: a scan that failed, a refused claim,
    /// a coin the wallet does not know and saw no spender of.
    Other(ApiError),
}

impl From<ApiError> for BuildFail {
    fn from(e: ApiError) -> Self {
        BuildFail::Other(e)
    }
}

/// A build's refusal as its caller gets it: the answer, and the cause when it is one the
/// page acts on. The single route answers `api`; the batch puts `cause` on the line too.
struct BuildError {
    api: ApiError,
    cause: Option<&'static str>,
}

impl From<ApiError> for BuildError {
    fn from(api: ApiError) -> Self {
        BuildError { api, cause: None }
    }
}

/// [`BuildError::cause`] and the batch line's `cause` for a plan over a spent coin (D157).
const CAUSE_COIN_SPENT: &str = "coin_spent";

/// The answer for a build over a coin that was spent after the last scan (D157). One line,
/// the answer first, the coin last: `tx.build_failed` carries it after ` err=`, and the
/// journey reads that up to the first " — " and 240 characters, so it has neither.
fn coin_spent_words(outpoint: &str) -> String {
    format!("This coin was spent outside this migration after the last scan: reset the plan \
             (Edit plan…), scan the source, plan again. Coin {outpoint}")
}

/// Is one of these transactions the vault's own (a planned transaction of any plan that was
/// sent)? Then the coin was not spent outside the migration, and the hint would be wrong.
fn spent_by_this_vault(store: &store::Store, spent_by: &[String]) -> bool {
    spent_by.iter().any(|txid| {
        store.conn().query_row("SELECT count(*) FROM planned_txs WHERE txid = ?1", [txid], |r| r.get::<_, i64>(0)).unwrap_or(0) > 0
    })
}

/// Phase 3, under a short lock: record the PSBT, or revert building → queued (retryable,
/// never stuck). Every write CASes on the identity captured in phase 1 and refuses a
/// swapped vault outright (audit N3/F2): a reset + regenerate during the network scan
/// must never receive this build's stale PSBT as its newest blob. A batch also refuses a
/// vault that was locked and reopened meanwhile (F03: nothing is written into a session
/// the build did not start in; the reopen already re-queued the row).
fn build_record(state: &AppState, claim: &BuildClaim, result: Result<String, BuildFail>, scope: Option<&BatchScope>) -> Result<String, BuildError> {
    let id = claim.id;
    let store = state.store_guard()?;
    if store.vault_uuid().map_err(ApiError::from)? != claim.vault_uuid {
        return Err(ApiError::conflict(
            "the open vault changed while the transaction was being built — nothing was \
             recorded; reopen the original vault and build again").into());
    }
    if let Some(scope) = scope {
        if state.check_generation(scope.generation).is_err() {
            return Err(batch_vault_moved().into());
        }
    }
    let engine = Engine::with_paused(&store, claim.paused);
    match result {
        Ok(psbt) => {
            engine.record_psbt_built_identified(id, &psbt, &claim.identity).map_err(|e| match e {
                engine::Error::IllegalTransition { ref from, .. } => ApiError::conflict(format!(
                    "the transaction changed while it was being built (state now '{from}') — \
                     nothing was recorded; re-check the plan and build again")),
                other => ApiError::from(other),
            })?;
            log_event(&store, "tx.built", &format!("id={id}"));
            Ok(psbt)
        }
        Err(fail) => {
            // State-aware revert (audit N7): CAS building → queued in one statement, bound
            // to THIS build's identity (audit N3). The pre-fix path ran transition(Failed)
            // then transition(Queued) — edges also legal from `signed`/`broadcasting`, so a
            // build error against a live tx demoted it. The identity CAS additionally
            // refuses to revert a DIFFERENT build that claimed the row after a crash
            // recovery re-queued it mid-scan.
            match engine.abort_build_identified(id, &claim.identity) {
                Ok(true) => {}
                Ok(false) => tracing::warn!(
                    tx_id = id,
                    "build failed but the row is no longer this build's `building` — leaving it untouched"
                ),
                Err(abort_err) => tracing::warn!(tx_id = id, error = %abort_err, "abort_build failed"),
            }
            // D157: a coin the build's own scan saw spent by a transaction that is not this
            // vault's gets plain words and the way out; the library's words stay in the log
            // entry, in a field of their own, before ` err=` (what the page reads).
            let (e, cause) = match fail {
                BuildFail::CoinSpent { outpoint, spent_by, library } if !spent_by_this_vault(&store, &spent_by) => {
                    let e = ApiError::bad_request(coin_spent_words(&outpoint));
                    log_event(&store, "tx.build_failed", &format!("id={id} cause={CAUSE_COIN_SPENT} lib={library} err={}", e.message));
                    (e, Some(CAUSE_COIN_SPENT))
                }
                other => {
                    let e = match other {
                        BuildFail::CoinSpent { library, .. } => ApiError::bad_request(library),
                        BuildFail::Other(e) => e,
                    };
                    log_event(&store, "tx.build_failed", &format!("id={id} err={}", e.message));
                    (e, None)
                }
            };
            Err(BuildError { api: e, cause })
        }
    }
}

/// POST /txs/:id/build — build the unsigned PSBT for a planned tx and move it to
/// `awaiting_signature`. Returns the PSBT (base64) for the user to sign externally (Sparrow).
///
/// P2.2: three phases — spec read under a short lock, wallet scan + PSBT build on a
/// blocking thread with NO store lock (the scan is seconds over Tor; holding the global
/// store mutex across it froze every other route, including the pause kill-switch),
/// then a short lock to record the built PSBT. One transaction, one scan of its account.
pub async fn build_tx(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<BuildResp>> {
    let claim = build_claim(&state, id, None)?;
    let result = {
        let (backend, network, descriptor, spec) =
            (claim.backend.clone(), claim.network, claim.descriptor.clone(), claim.spec.clone());
        tokio::task::spawn_blocking(move || -> Result<String, BuildFail> {
            let t_scan = std::time::Instant::now();
            let (mut wallet, scanned) = scan_source(backend, network, &descriptor)?;
            let scan_ms = t_scan.elapsed().as_millis() as u64;
            let t_build = std::time::Instant::now();
            let psbt = build_psbt_on(&mut wallet, id, &spec)?;
            let build_ms = t_build.elapsed().as_millis() as u64;
            // Counts and durations only at `info` (M7).
            tracing::info!(tx_id = id, scanned, needed = spec.inputs.len(), scan_ms, build_ms, "build_tx: scanned old wallet");
            Ok(psbt)
        })
        .await
        // A panicked build is a failed build: phase 3 still reverts the row.
        .unwrap_or_else(|e| Err(ApiError::internal(format!("build task: {e}")).into()))
    };
    let psbt = build_record(&state, &claim, result, None).map_err(|e| e.api)?;
    Ok(Json(BuildResp { id, state: "awaiting_signature".into(), psbt }))
}

/// GET /txs/:id/psbt — fetch the unsigned PSBT (base64) plus the human-readable details
/// (inputs, outputs, fee) so the user can verify them on the signing device / in Sparrow.
pub async fn get_psbt(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let psbt: String = store.conn().query_row(
        "SELECT psbt_base64 FROM psbts WHERE planned_tx_id=?1 AND kind='unsigned' ORDER BY id DESC LIMIT 1",
        [id], |r| r.get(0)).map_err(|_| ApiError::not_found("no unsigned PSBT for tx"))?;
    let details = tx_details_json(&store, state.network(), id)?;
    let mut v = details;
    v["id"] = serde_json::json!(id);
    // Decision #20 (D118): for a multisig tx this is the combined partial so far — what the
    // next cosigner signs — and the count says how far it is.
    let signatures = tx_multisig_signatures(&store, id);
    v["signing"] = serde_json::json!(signing_route(signatures));
    v["signatures"] = serde_json::json!(signatures);
    v["signing_view"] = signing_view(&psbt, state.network(), &v["outputs"]);
    v["psbt"] = serde_json::json!(psbt);
    Ok(Json(v))
}

/// The transaction as the signing device will show it (D95): the unsigned PSBT's own inputs
/// and outputs, in the PSBT's order — the wallet does not keep the plan's output order, and
/// a device walks the transaction's — each with its amount and the address its script pays,
/// the fee they imply, and whether the outputs are exactly the plan's (`spec_outputs`).
/// Read from the very blob that is handed to the device, so the page shows what is being
/// signed rather than what was planned. `null` when the blob does not parse or an input
/// carries no amount: the page then says so instead of drawing a guess.
fn signing_view(psbt_base64: &str, network: wallet::Network, spec_outputs: &serde_json::Value) -> serde_json::Value {
    use bdk_wallet::bitcoin::{Address, Script};
    let address_of = |script: &Script| Address::from_script(script, network).ok().map(|a| a.to_string());
    let Some(amounts) = store::psbt_amounts(psbt_base64) else { return serde_json::Value::Null };
    let Ok(psbt) = trezor::parse_psbt_base64(psbt_base64) else { return serde_json::Value::Null };
    let inputs: Vec<serde_json::Value> = amounts
        .inputs
        .iter()
        .map(|i| serde_json::json!({
            "outpoint": i.outpoint,
            "amount_sats": i.amount_sats,
            "address": address_of(Script::from_bytes(&i.script_pubkey)),
        }))
        .collect();
    let outputs: Vec<(Option<String>, u64)> = psbt
        .unsigned_tx
        .output
        .iter()
        .map(|o| (address_of(&o.script_pubkey), o.value.to_sat()))
        .collect();
    // Same outputs as the plan, whatever the order: every (address, amount) pair, once.
    let mut signed: Vec<(String, u64)> = outputs.iter().map(|(a, v)| (a.clone().unwrap_or_default(), *v)).collect();
    let mut planned: Vec<(String, u64)> = spec_outputs
        .as_array()
        .map(|a| a.iter().map(|o| (o["to_address"].as_str().unwrap_or("").to_string(), o["amount_sats"].as_u64().unwrap_or(0))).collect())
        .unwrap_or_default();
    signed.sort();
    planned.sort();
    serde_json::json!({
        "inputs": inputs,
        "outputs": outputs.iter().map(|(a, v)| serde_json::json!({"to_address": a, "amount_sats": v})).collect::<Vec<_>>(),
        "input_sats": amounts.input_sats,
        "output_sats": amounts.output_sats,
        "fee_sats": amounts.fee_sats,
        "matches_plan": !planned.is_empty() && signed == planned,
    })
}

/// A planned tx's amounts resolved WITHOUT depending on the `utxos` rows (D56 — the confirm
/// pass prunes them, and every reader used to show 0 afterwards; audit §7 notes 31/36).
/// Sources, in order: the row's persisted `input_sats` / `fee_sats` (written from the PSBT
/// when it was built, or by the v12 backfill); else its newest parseable PSBT; else — a
/// never-built row — the claimed utxo rows, all of them or none; else unknown. Per-input
/// values come from the PSBT when there is one (exactly what the signer displays), else
/// the utxo row; the address from the utxo row, else derived from the PSBT's scriptPubKey.
/// Unknown is `None`, never 0.
pub(crate) struct TxAmounts {
    pub(crate) input_sats: Option<u64>,
    fee_sats: Option<u64>,
    /// Spec order: (outpoint, amount, address).
    inputs: Vec<(String, Option<u64>, Option<String>)>,
    /// `persisted` | `psbt` | `utxo_rows` | `unknown` — for the UI and the tests.
    source: &'static str,
}

impl TxAmounts {
    fn known(&self) -> bool {
        self.input_sats.is_some() && self.fee_sats.is_some()
    }
    fn inputs_json(&self) -> Vec<serde_json::Value> {
        self.inputs
            .iter()
            .map(|(op, amt, addr)| serde_json::json!({"outpoint": op, "amount_sats": amt, "address": addr}))
            .collect()
    }
}

pub(crate) fn tx_amounts(store: &store::Store, network: wallet::Network, id: i64, spec: &serde_json::Value) -> TxAmounts {
    let persisted: (Option<i64>, Option<i64>) = store
        .conn()
        .query_row("SELECT input_sats, fee_sats FROM planned_txs WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap_or((None, None));
    let psbt = store.tx_psbt_amounts(id);
    let outpoints: Vec<String> = spec["inputs"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|i| i.as_str().map(String::from))
        .collect();
    let out_sum: u64 = spec["outputs"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|o| o["amount_sats"].as_u64().unwrap_or(0))
        .sum();
    let mut inputs = Vec::with_capacity(outpoints.len());
    let mut every_row_present = !outpoints.is_empty();
    let mut rows_sum = 0u64;
    for op in &outpoints {
        let row: Option<(i64, String)> = store
            .conn()
            .query_row("SELECT amount_sats, address FROM utxos WHERE outpoint = ?1", [op], |r| Ok((r.get(0)?, r.get(1)?)))
            .ok();
        let from_psbt = psbt.as_ref().and_then(|a| a.inputs.iter().find(|i| &i.outpoint == op));
        let amount = from_psbt.map(|i| i.amount_sats).or_else(|| row.as_ref().map(|(a, _)| (*a).max(0) as u64));
        let address = row.as_ref().map(|(_, addr)| addr.clone()).or_else(|| {
            from_psbt.and_then(|i| {
                bdk_wallet::bitcoin::Address::from_script(bdk_wallet::bitcoin::Script::from_bytes(&i.script_pubkey), network)
                    .ok()
                    .map(|a| a.to_string())
            })
        });
        match row {
            Some((a, _)) => rows_sum += a.max(0) as u64,
            None => every_row_present = false,
        }
        inputs.push((op.clone(), amount, address));
    }
    let (input_sats, fee_sats, source) = match (persisted, &psbt) {
        ((Some(i), Some(f)), _) => (Some(i.max(0) as u64), Some(f.max(0) as u64), "persisted"),
        (_, Some(a)) => (Some(a.input_sats), Some(a.fee_sats), "psbt"),
        _ if every_row_present => (Some(rows_sum), Some(rows_sum.saturating_sub(out_sum)), "utxo_rows"),
        _ => (None, None, "unknown"),
    };
    TxAmounts { input_sats, fee_sats, inputs, source }
}

/// Build the human-readable details JSON for a planned tx (inputs with amounts, outputs,
/// fee) — the pre-sign "VERIFY these" table. Amounts via [`tx_amounts`]: unknown is null,
/// never 0 (audit §7 note 36).
fn tx_details_json(store: &store::Store, network: wallet::Network, id: i64) -> ApiResult<serde_json::Value> {
    let spec: String = store.conn().query_row(
        "SELECT spec FROM planned_txs WHERE id=?1", [id], |r| r.get(0))?;
    let v: serde_json::Value = serde_json::from_str(&spec).unwrap_or(serde_json::json!({}));
    let amounts = tx_amounts(store, network, id, &v);
    let outputs: Vec<serde_json::Value> = v["outputs"].as_array().cloned().unwrap_or_default();
    Ok(serde_json::json!({
        "inputs": amounts.inputs_json(), "outputs": outputs,
        "input_sats": amounts.input_sats, "fee_sats": amounts.fee_sats,
        "amounts_known": amounts.known(), "amounts_source": amounts.source,
    }))
}

#[derive(Deserialize)]
pub struct SubmitSignedReq {
    pub psbt: String,
}

/// Parse a submitted base64 PSBT into a FINALIZED one (D59). Accepts both what Sparrow /
/// Electrum export (final witness present) and what a device driven from the browser hands
/// back — bhwi's Trezor path returns signatures in `partial_sigs` / `tap_key_sig` and
/// nothing finalized. The latter is finalized here, which also verifies every signature
/// against the spent script; Fix B's content check against the plan follows in the caller.
/// Errors are user-facing strings.
fn signed_psbt_from_base64(submitted: &str) -> std::result::Result<bdk_wallet::bitcoin::psbt::Psbt, String> {
    let mut psbt = trezor::parse_psbt_base64(submitted).map_err(|e| format!("invalid PSBT: {e}"))?;
    if trezor::is_fully_signed(&psbt) {
        return Ok(psbt);
    }
    if !wallet::has_unfinalized_signatures(&psbt) {
        return Err("PSBT is not signed (no signatures, no final witness/scriptSig)".into());
    }
    wallet::finalize_psbt(&mut psbt).map_err(|e| e.to_string())?;
    if !trezor::is_fully_signed(&psbt) {
        return Err("PSBT is not fully signed after finalization (an input is still missing its \
                    final witness/scriptSig)".into());
    }
    Ok(psbt)
}

/// Heuristic: is `s` a raw transaction (hex) rather than a base64 PSBT?
/// PSBTs in base64 start with "cHNid" (the ASCII "psbt" magic). Anything all-hex is a raw tx.
fn is_hex_tx(s: &str) -> bool {
    !s.starts_with("cHNid")
        && s.len() >= 20
        && s.len() % 2 == 0
        && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// POST /txs/:id/submit-signed — accept an externally-signed PSBT, validate it's fully signed,
/// record it as `signed` and HOLD it: the scheduler broadcasts at the tx's scheduled window.
/// Signing never broadcasts (matches the batch path) — this preserves the staggered-broadcast
/// privacy mechanism.
pub async fn submit_signed(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<SubmitSignedReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let engine = Engine::with_paused(&store, state.is_paused());

    // Accept EITHER a signed PSBT (base64, "cHNidP8…") OR a finalized raw transaction (hex,
    // "020000…"). Sparrow can export either depending on the flow; both are valid signed forms.
    let submitted = req.psbt.trim();
    let held_msg = if state.is_paused() { "paused" } else { "its scheduled window" };

    // Decision #20 (D118): a tx spending a multisig coin takes a PSBT with 1..k signatures,
    // one the coordinator finalized, or the final raw transaction, and combines it with
    // what it holds — every signature verified. Single-sig takes the path below.
    if tx_multisig_signatures(&store, id).is_some() {
        return Ok(Json(match submit_multisig_psbt(&store, &engine, id, submitted)? {
            MultisigSubmit::Partial(sigs) => serde_json::json!({
                "id": id, "state": "awaiting_signature", "signatures": sigs,
            }),
            MultisigSubmit::Signed { txid, sigs } => serde_json::json!({
                "id": id, "expected_txid": txid, "state": "signed", "signatures": sigs,
                "held": format!("signed & held — broadcasts at {held_msg} when the scheduler runs"),
            }),
        }));
    }
    let raw_hex = if is_hex_tx(submitted) {
        // Raw transaction hex — validate it parses and has a witness (signed).
        let bytes = hex::decode(submitted)
            .map_err(|e| ApiError::bad_request(format!("invalid hex transaction: {e}")))?;
        let tx: bdk_wallet::bitcoin::Transaction = bdk_wallet::bitcoin::consensus::encode::deserialize(&bytes)
            .map_err(|e| ApiError::bad_request(format!("invalid transaction: {e}")))?;
        if tx.input.iter().all(|i| i.witness.is_empty() && i.script_sig.is_empty()) {
            return Err(ApiError::bad_request("transaction has no signatures (empty witness)"));
        }
        submitted.to_string()
    } else {
        // Assume base64 PSBT (finalized, or device-signed and finalized here — D59).
        let psbt = signed_psbt_from_base64(submitted).map_err(ApiError::bad_request)?;
        let tx = psbt.extract_tx().map_err(|e| ApiError::bad_request(format!("extract tx: {e}")))?;
        bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx)
    };
    let tx: bdk_wallet::bitcoin::Transaction = bdk_wallet::bitcoin::consensus::encode::deserialize(
        &hex::decode(&raw_hex).map_err(|e| ApiError::bad_request(e.to_string()))?,
    ).map_err(|e| ApiError::bad_request(format!("decode tx: {e}")))?;
    let txid = tx.compute_txid().to_string();

    // Fix B: the submitted tx must match THIS tx's planned PSBT exactly (inputs, outputs,
    // locktime). Blocks pasting a wrong/foreign signed result onto an arbitrary plan entry.
    let unsigned_psbt: String = store.conn().query_row(
        "SELECT psbt_base64 FROM psbts WHERE planned_tx_id=?1 AND kind='unsigned' ORDER BY id DESC LIMIT 1",
        [id], |r| r.get(0),
    ).map_err(|_| ApiError::bad_request(
        "no unsigned PSBT for this tx — wrong id, or build it first"))?;
    if let Err(e) = check_signed_result(&unsigned_psbt, &raw_hex) {
        log_event(&store, "tx.sign_verification_failed", &format!("id={id} {e}"));
        return Err(ApiError::bad_request(format!(
            "signed tx does not match the planned tx {id} — REJECTED: {e}")));
    }

    // Record signed: blob + txid + transition in ONE transaction (audit F3 / §7 notes 20+37).
    // The pre-fix order inserted the blob and THEN transitioned, so a refused transition
    // left an orphaned signed blob as the newest row the broadcaster would send. The store
    // lock is held from the PSBT read to here, so the identity read now is the one the
    // verification above was performed against.
    let identity = engine.tx_identity(id)?;
    engine.record_signed(id, &raw_hex, &txid, &identity, now_unix())?;

    // Always hold for the scheduled window: signing NEVER broadcasts — only the scheduler
    // (or a manual tick) sends, each tx inside its own [not_before, not_after]. Broadcast
    // windows are never mutated here; force-opening them would collapse the staggered
    // broadcast (the tool's core privacy mechanism) into one burst from one circuit.
    log_event(&store, "tx.held", &format!("id={id} txid={txid}"));
    Ok(Json(serde_json::json!({
        "id": id, "expected_txid": txid, "state": "signed",
        "held": format!("signed & held — broadcasts at {held_msg} when the scheduler runs"),
    })))
}

#[derive(Deserialize, Default)]
pub struct ResetReq {
    /// Acknowledge that every CONFLICTED tx on this plan lost its race — i.e. a competing
    /// spend of its inputs has CONFIRMED — and release them with the plan. The claim is
    /// verified against the chain before anything is deleted (fail closed), each released
    /// tx's txid + signed raw hex are archived to a permanent `tx.conflict_released`
    /// event, and its destination-address rows are kept so a surprise confirm (reorg)
    /// still lands on tracked, never-rehanded addresses.
    #[serde(default)]
    pub acknowledge_dead_conflicts: bool,
}

/// Why a row needs on-chain proof of death before the plan can be reset/completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReleaseKind {
    /// A `conflicted` row: broadcast, a foreign spender seen (audit N5).
    Conflicted,
    /// A `failed` row carrying the exposure marker (post-remediation M1): its signed bytes
    /// were handed to a server that then claimed failure — it may have been relayed.
    ExposedFailed,
}

/// A row gathered by the reset/completion gates that must be PROVEN dead on-chain before
/// it may be released: everything the release check and the archival need. `raw_hex` is
/// the signed transaction as it was handed to the network.
struct ConflictedRow {
    id: i64,
    txid: String,
    raw_hex: String,
    outputs: Vec<String>,
    /// The plan-spec input outpoints (what the vault's utxo rows are keyed by).
    inputs: Vec<String>,
    kind: ReleaseKind,
}

/// Reset gate (audit N5 + post-remediation M1): asks "was anything exposed to the
/// network?" via the state machine's predicate AND the row's durable exposure marker —
/// never by enumerating states, so a future state cannot fall through. Broadcast /
/// confirming / confirmed txs block a reset outright; conflicted txs (broadcast, race
/// possibly still live) and `failed` txs whose signed bytes were handed to a server (a
/// server can claim failure for a tx it relayed) are returned for the acknowledged,
/// on-chain-proven release path; any other row that carries the marker (a retried one
/// being driven again) blocks the reset until the scheduler settles it.
fn reset_gate(store: &store::Store, plan_id: i64) -> ApiResult<Vec<ConflictedRow>> {
    // Durable-lease gate (audit F2): a leased tx is in flight — or was, when a pass
    // crashed — and may already be on the wire even though its state still reads
    // `signed`. The pre-fix reset window was exactly this gap: reset erased the only copy
    // of a tx the network already held. Leases resolve within one beat (the scheduler asks
    // the network; a crashed lease is resolved once it is STALE_LEASE_SECS old).
    let leased = Engine::new(store).live_lease_count(plan_id)?;
    if leased > 0 {
        return Err(ApiError::conflict(format!(
            "{leased} transaction(s) have a broadcast in flight (or one left unresolved by \
             an interrupted pass) — they may already be on the network. Wait for the \
             scheduler to settle them (about a minute; up to {} minutes after a crash), \
             then retry", crate::scheduler::STALE_LEASE_SECS / 60)));
    }
    let rows: Vec<(i64, String, Option<String>, Option<i64>)> = {
        let mut stmt = store.conn().prepare(
            "SELECT id, state, txid, exposed_at FROM planned_txs WHERE plan_id = ?1 ORDER BY seq")?;
        let rows = stmt.query_map([plan_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    let mut hard = 0usize;
    let mut exposed_pending = 0usize;
    let mut conflicted = Vec::new();
    for (id, state_str, txid, exposed_at) in rows {
        let Some(st) = engine::TxState::from_db(&state_str) else {
            // Unknown state string = corrupt row; fail closed, never delete blind.
            return Err(ApiError::internal(format!(
                "planned tx {id} has unknown state '{state_str}' — refusing to reset")));
        };
        match (st.is_network_exposed(), st, exposed_at) {
            (true, engine::TxState::Conflicted, _) => {
                conflicted.push(conflicted_row(store, id, txid, ReleaseKind::Conflicted)?);
            }
            (true, _, _) => hard += 1,
            // Struck to `failed` AFTER its bytes were handed to a server (M1): the server's
            // word is all that says it never went out. Releasable only with proof.
            (false, engine::TxState::Failed, Some(_)) => {
                conflicted.push(conflicted_row(store, id, txid, ReleaseKind::ExposedFailed)?);
            }
            // Handed over earlier, now being driven again (retried, or a lease resolving):
            // not erasable until the scheduler settles what became of it.
            (false, _, Some(_)) => exposed_pending += 1,
            (false, _, None) => {}
        }
    }
    if hard > 0 {
        return Err(ApiError::conflict(format!(
            "{hard} transaction(s) already broadcast or confirmed; cannot reset a plan that's partially on-chain. Finish or wait it out.")));
    }
    if exposed_pending > 0 {
        return Err(ApiError::conflict(format!(
            "{exposed_pending} transaction(s) had their signed bytes handed to the network earlier \
             and are being driven again — they may already be relayed. Wait for the scheduler to \
             settle them (a broadcast record, a strike-out, or a block), or archive the plan with \
             POST /plan/complete")));
    }
    Ok(conflicted)
}

/// Everything the release check and the archive need for one row that must be proven dead.
/// Fails closed on any missing piece (no txid, no signed blob, unparsable spec): a release
/// without the broadcast artifact in hand cannot be verified or archived.
fn conflicted_row(store: &store::Store, id: i64, txid: Option<String>, kind: ReleaseKind) -> ApiResult<ConflictedRow> {
    let what = match kind {
        ReleaseKind::Conflicted => "conflicted",
        ReleaseKind::ExposedFailed => "exposed failed",
    };
    let txid = txid.ok_or_else(|| ApiError::internal(format!(
        "{what} tx {id} has no txid recorded — refusing to release")))?;
    let raw_hex: String = store.conn().query_row(
        "SELECT psbt_base64 FROM psbts WHERE planned_tx_id = ?1 AND kind='signed'
         ORDER BY id DESC LIMIT 1",
        [id], |r| r.get(0),
    ).map_err(|_| ApiError::internal(format!(
        "{what} tx {id} has no signed blob recorded — refusing to release")))?;
    let spec: String = store.conn().query_row(
        "SELECT spec FROM planned_txs WHERE id = ?1", [id], |r| r.get(0))?;
    let v: serde_json::Value = serde_json::from_str(&spec).map_err(|e| {
        ApiError::internal(format!("{what} tx {id} has unparsable spec: {e}"))
    })?;
    let outputs = v["outputs"].as_array().cloned().unwrap_or_default().iter()
        .filter_map(|o| o["to_address"].as_str().map(String::from)).collect();
    let inputs = v["inputs"].as_array().cloned().unwrap_or_default().iter()
        .filter_map(|i| i.as_str().map(String::from)).collect();
    Ok(ConflictedRow { id, txid, raw_hex, outputs, inputs, kind })
}

/// The no-acknowledgment refusal for a plan whose only exposed rows need on-chain proof:
/// names each kind so the operator knows what the acknowledgment asserts. `route` is the
/// endpoint the caller should retry with `acknowledge_dead_conflicts`.
fn release_refusal(rows: &[ConflictedRow], route: &str, verb: &str) -> ApiError {
    let conflicted = rows.iter().filter(|c| c.kind == ReleaseKind::Conflicted).count();
    let exposed = rows.iter().filter(|c| c.kind == ReleaseKind::ExposedFailed).count();
    let mut parts = Vec::new();
    if conflicted > 0 {
        parts.push(format!(
            "{conflicted} transaction(s) on this plan were BROADCAST and are in a detected conflict — each can still confirm if its competing spend is evicted, and the scheduler promotes it automatically if it wins"));
    }
    if exposed > 0 {
        parts.push(format!(
            "{exposed} transaction(s) were marked failed AFTER their signed bytes were handed to the server, which then claimed failure — a server can say that for a transaction it relayed, so they may be live (the scheduler keeps watching for them in a block)"));
    }
    ApiError::conflict(format!(
        "{}. Wait it out; or, once a competing spend of each one's inputs has CONFIRMED (see the tx.conflict_lost / tx.failed_input_spent_elsewhere events), {verb} again with {{\"acknowledge_dead_conflicts\": true}} on {route} to archive the dead transaction(s). Nothing changes until that on-chain proof checks out{}",
        parts.join("; "),
        if exposed > 0 { " — a failed-after-exposure transaction with no such spend cannot be reset (spend its inputs elsewhere first, or archive the plan with POST /plan/complete {\"acknowledge_exposed_failures\": true})" } else { "" }))
}

/// The shape of a plan as seen by the completion gate.
struct CompletionCensus {
    confirmed: usize,
    /// Still drivable (queued/building/awaiting_signature/signed/broadcasting/confirming, or
    /// any of those carrying the exposure marker): completion is refused — finish,
    /// reschedule, retry, or reset instead.
    drivable: usize,
    /// Conflicted rows: must each be PROVEN dead on-chain before the plan can complete.
    conflicted: Vec<ConflictedRow>,
    /// Failed rows and their claimed input outpoints (never network-exposed; released).
    failed: Vec<(i64, Vec<String>)>,
    /// Failed rows carrying the exposure marker (M1): archived with their signed hex under
    /// an explicit acknowledgment; their inputs are un-claimed (not deleted — nothing
    /// proves them spent), their addresses stay burned.
    exposed_failed: Vec<ConflictedRow>,
}

/// Completion gate (audit F3 "no exit" + D37's undone partial-plan brick): classify every
/// row of the plan. Refuses while anything is still drivable or a broadcast lease is live;
/// returns the conflicted rows (to be proven dead) and the failed rows (to be released).
fn completion_census(store: &store::Store, plan_id: i64) -> ApiResult<CompletionCensus> {
    let leased = Engine::new(store).live_lease_count(plan_id)?;
    if leased > 0 {
        return Err(ApiError::conflict(format!(
            "{leased} transaction(s) have a broadcast in flight — wait for the scheduler to \
             settle them, then retry")));
    }
    /// (id, state, txid, spec, exposed_at)
    type CensusRow = (i64, String, Option<String>, String, Option<i64>);
    let rows: Vec<CensusRow> = {
        let mut stmt = store.conn().prepare(
            "SELECT id, state, txid, spec, exposed_at FROM planned_txs WHERE plan_id = ?1 ORDER BY seq")?;
        let rows = stmt.query_map([plan_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    let mut census = CompletionCensus {
        confirmed: 0, drivable: 0, conflicted: Vec::new(), failed: Vec::new(), exposed_failed: Vec::new(),
    };
    for (id, state_str, txid, spec, exposed_at) in rows {
        let Some(st) = engine::TxState::from_db(&state_str) else {
            return Err(ApiError::internal(format!(
                "planned tx {id} has unknown state '{state_str}' — refusing to complete")));
        };
        match st {
            engine::TxState::Confirmed => census.confirmed += 1,
            engine::TxState::Conflicted => census.conflicted.push(conflicted_row(store, id, txid, ReleaseKind::Conflicted)?),
            // Struck after its bytes left this machine (M1): archived under acknowledgment,
            // never silently "released".
            engine::TxState::Failed if exposed_at.is_some() => {
                census.exposed_failed.push(conflicted_row(store, id, txid, ReleaseKind::ExposedFailed)?);
            }
            engine::TxState::Failed => {
                let inputs = serde_json::from_str::<serde_json::Value>(&spec).ok()
                    .and_then(|v| v["inputs"].as_array().cloned())
                    .unwrap_or_default().iter()
                    .filter_map(|i| i.as_str().map(String::from)).collect();
                census.failed.push((id, inputs));
            }
            // A confirming tx is still being driven by the scheduler (depth growing, or a
            // reorg still possible) — completion must wait for depth (audit F4).
            engine::TxState::Queued
            | engine::TxState::Building
            | engine::TxState::AwaitingSignature
            | engine::TxState::Signed
            | engine::TxState::Broadcasting
            | engine::TxState::Confirming => census.drivable += 1,
        }
    }
    Ok(census)
}

#[derive(Deserialize, Default)]
pub struct CompleteReq {
    /// Same meaning as on `/plan/reset`: every CONFLICTED tx on this plan lost its race —
    /// a competing spend of its inputs has CONFIRMED. Verified on-chain before anything
    /// changes; each dead tx's txid + signed raw hex are archived in a permanent
    /// `tx.conflict_released` event and its destination-address rows are kept.
    #[serde(default)]
    pub acknowledge_dead_conflicts: bool,
    /// Post-remediation M1: every FAILED tx on this plan whose signed bytes were handed to
    /// a server (which then claimed failure) is acknowledged as "given up on": its txid +
    /// signed raw hex + outputs are archived in a permanent `tx.exposed_archived` event, its
    /// claimed inputs are released for re-planning (NOT deleted — nothing proves them
    /// spent), and its destination addresses stay burned. If such a tx was in fact relayed,
    /// a successor plan spending the same input is flagged conflicted and proven dead by
    /// the usual on-chain path — the record is never lost.
    #[serde(default)]
    pub acknowledge_exposed_failures: bool,
}

/// POST /plan/complete — archive the LATEST plan once every transaction is terminal, so a
/// successor plan can be generated. The exit for the partially-confirmed plan that holds a
/// conflict-lost or failed tx (audit F3's mid-migration deadlock; noted undone in D37):
/// `/plan/reset` is rightly blocked by the confirmed rows, and the generate gate counted
/// every non-confirmed row, so such a vault could never plan again.
///
/// Rules:
/// - refused while any tx is still drivable (queued/building/awaiting/signed/broadcasting)
///   or a broadcast lease is live — finish, reschedule, retry, or reset those instead;
/// - CONFLICTED rows must be acknowledged AND proven dead on-chain (the same fail-closed
///   proof as the reset release); they are archived exactly like a reset release, their
///   provably-spent input rows deleted, their destination rows KEPT (indices stay burned);
/// - FAILED rows that never left this machine simply have their claimed inputs released —
///   their handed-out addresses stay recorded (conservative: an index is only ever
///   reclaimed by reset, which proves the whole plan unexposed);
/// - FAILED rows whose signed bytes WERE handed to a server (`exposed_at`, M1) need
///   `acknowledge_exposed_failures`: archived (txid + hex + outputs) in a permanent
///   `tx.exposed_archived` event, inputs un-claimed, addresses kept;
/// - nothing is deleted from `planned_txs`: a partially-confirmed plan is on-chain history.
///   The plan is marked `completed`; the scheduler stops driving it and the generate gate
///   treats it as history.
pub async fn complete_plan(
    State(state): State<Arc<AppState>>,
    body: Option<Json<CompleteReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let (ack, ack_exposed) = body
        .map(|Json(b)| (b.acknowledge_dead_conflicts, b.acknowledge_exposed_failures))
        .unwrap_or((false, false));

    // Phase 1 (short lock): the gate + everything the proof needs.
    let (plan_id, census, vault_uuid, depth) = {
        let store = state.store_guard()?;
        let plan_id = latest_plan_id(&store).ok_or_else(|| ApiError::not_found("no plan to complete"))?;
        let status: String = store.conn().query_row(
            "SELECT status FROM plans WHERE id = ?1", [plan_id], |r| r.get(0))?;
        if status == "completed" {
            return Err(ApiError::conflict("the latest plan is already completed"));
        }
        let census = completion_census(&store, plan_id)?;
        if census.drivable > 0 {
            return Err(ApiError::conflict(format!(
                "{} transaction(s) can still be driven (queued, building, awaiting signature, \
                 signed, broadcasting, or confirming) — finish them, re-schedule, retry, or reset the plan; \
                 completion is for a plan whose every transaction is confirmed, dead, or failed",
                census.drivable)));
        }
        if census.confirmed + census.conflicted.len() + census.failed.len() + census.exposed_failed.len() == 0 {
            return Err(ApiError::conflict("the plan has no transactions — reset it instead"));
        }
        if !census.exposed_failed.is_empty() && !ack_exposed {
            return Err(ApiError::conflict(format!(
                "{n} failed transaction(s) had their signed bytes handed to the server, which then \
                 claimed failure — a server can say that for a transaction it relayed, so they may be \
                 live. Completing archives each one (txid + signed hex + outputs, in a permanent \
                 tx.exposed_archived event), releases its inputs for re-planning and keeps its \
                 addresses burned; if one was in fact relayed, the successor plan's spend of that \
                 input is flagged conflicted and proven dead on-chain. Check the destination wallet \
                 (ideally with your own node) first, then complete again with \
                 {{\"acknowledge_exposed_failures\": true}}",
                n = census.exposed_failed.len())));
        }
        let depth = crate::scheduler::confirmation_depth_for(&store, state.network());
        (plan_id, census, store.vault_uuid()?, depth)
    };

    // Phase 2 (NO store lock; blocking thread): prove every conflicted tx dead.
    let mut release_proofs: Vec<DeadProof> = Vec::new();
    if !census.conflicted.is_empty() {
        if !ack {
            return Err(release_refusal(&census.conflicted, "POST /plan/complete", "complete"));
        }
        let rows: Vec<(i64, String, String)> = census.conflicted.iter()
            .map(|c| (c.id, c.txid.clone(), c.raw_hex.clone())).collect();
        let backend = state.chain_backend()?;
        let network = state.network();
        release_proofs = tokio::task::spawn_blocking(move || {
            let svc = chain::ChainService::new(backend, network).map_err(|e| e.to_string())?;
            verify_conflicts_dead(&svc, &rows, depth)
        })
        .await
        .map_err(|e| ApiError::internal(format!("release verification task failed: {e}")))?
        .map_err(|e| ApiError::conflict(format!(
            "refusing to complete: {e}. Completing without on-chain proof could archive a \
             transaction that still confirms — check the node connection and retry.")))?;
    }

    // Phase 3 (short lock): same vault, same plan, same shape — then mutate atomically.
    let store = state.store_guard()?;
    if store.vault_uuid()? != vault_uuid {
        return Err(ApiError::conflict(
            "the open vault changed while verifying — nothing was completed; re-check and retry"));
    }
    if latest_plan_id(&store) != Some(plan_id) {
        return Err(ApiError::conflict("the plan changed while verifying — re-check and retry"));
    }
    let now = completion_census(&store, plan_id)?;
    let same_shape = now.drivable == 0
        && now.confirmed == census.confirmed
        && now.conflicted.iter().map(|c| c.id).collect::<Vec<_>>()
            == census.conflicted.iter().map(|c| c.id).collect::<Vec<_>>()
        && now.failed.iter().map(|(id, _)| *id).collect::<Vec<_>>()
            == census.failed.iter().map(|(id, _)| *id).collect::<Vec<_>>()
        && now.exposed_failed.iter().map(|c| c.id).collect::<Vec<_>>()
            == census.exposed_failed.iter().map(|c| c.id).collect::<Vec<_>>();
    if !same_shape {
        return Err(ApiError::conflict(
            "transaction states changed while verifying — re-check the plan and retry"));
    }

    let released = with_proofs(&census.conflicted, &release_proofs, "complete")?;

    let tx = store.conn().unchecked_transaction()?;
    let mut conflicted_inputs_deleted = 0;
    for (c, proof) in &released {
        // Same archive shape as the reset release: the reclaim-protection reader parses
        // `outputs`, and the raw hex is what makes a reorg surprise-confirm findable.
        let detail = serde_json::json!({
            "planned_tx_id": c.id,
            "plan_id": plan_id,
            "txid": c.txid,
            "raw_hex": c.raw_hex,
            "foreign_txid": proof.foreign_txid,
            "foreign_height": proof.foreign_height,
            "outputs": c.outputs,
            "released_via": "plan.complete",
            "released_kind": "conflicted",
        });
        tx.execute(
            "INSERT INTO events (kind, detail) VALUES ('tx.conflict_released', ?1)",
            [detail.to_string()],
        )?;
        // Provably spent by the confirmed competitor — never re-plannable (same evidence
        // and same treatment as the reset release). A coin of the send the competitor did
        // not spend is only un-claimed: ours is dead, so it can be planned again.
        for input in &c.inputs {
            if proof.unspent.contains(input) {
                tx.execute("UPDATE utxos SET spent_in_plan = 0 WHERE outpoint = ?1", [input])?;
            } else {
                conflicted_inputs_deleted += tx.execute("DELETE FROM utxos WHERE outpoint = ?1", [input])?;
            }
        }
    }
    let mut failed_inputs = 0usize;
    for (_, inputs) in &census.failed {
        for op in inputs {
            failed_inputs += tx.execute(
                "UPDATE utxos SET spent_in_plan = 0 WHERE outpoint = ?1 AND spent_in_plan = 1",
                [op],
            )?;
        }
    }
    // M1: an exposed failed row is archived, never silently released — its signed hex,
    // txid and outputs survive in a prune-exempt event (the same reader that protects
    // released outputs from reclaim parses `outputs`), its inputs are merely un-claimed
    // (nothing proves them spent), its address rows stay.
    for c in &census.exposed_failed {
        let strikes: i64 = store.conn().query_row(
            "SELECT broadcast_failures FROM planned_txs WHERE id = ?1", [c.id], |r| r.get(0)).unwrap_or(0);
        let detail = serde_json::json!({
            "planned_tx_id": c.id,
            "plan_id": plan_id,
            "txid": c.txid,
            "raw_hex": c.raw_hex,
            "outputs": c.outputs,
            "inputs": c.inputs,
            "strikes": strikes,
            "released_via": "plan.complete",
            "note": "marked failed after its signed bytes were handed to a server that claimed failure; may have been relayed — if it confirms later, its outputs are on these (never re-handed) addresses",
        });
        tx.execute(
            "INSERT INTO events (kind, detail) VALUES ('tx.exposed_archived', ?1)",
            [detail.to_string()],
        )?;
        for op in &c.inputs {
            failed_inputs += tx.execute(
                "UPDATE utxos SET spent_in_plan = 0 WHERE outpoint = ?1 AND spent_in_plan = 1",
                [op],
            )?;
        }
    }
    // F5: an archived partial outcome is NOT a verified migration — record that on the
    // plan row so the UI never says "your funds are on the destination" for it.
    let verification = serde_json::json!({
        "status": "archived",
        "checked_at": now_unix(),
        "note": "partial outcome archived via /plan/complete — not a full-migration verification",
        "confirmed": census.confirmed,
        "conflicts_released": census.conflicted.len(),
        "failed": census.failed.len(),
        "exposed_failures_archived": census.exposed_failed.len(),
        // After the releases above, so that a coin given back is counted.
        "key_visible": crate::key_visible_result::of_finished_plan(&store, state.network(), plan_id)?,
    });
    tx.execute(
        "UPDATE plans SET status = 'completed', verification = ?2, verified_at = ?3 WHERE id = ?1",
        rusqlite::params![plan_id, verification.to_string(), now_unix() as i64],
    )?;
    tx.execute(
        "INSERT INTO events (kind, detail) VALUES ('plan.completed', ?1)",
        [format!(
            "plan_id={plan_id} confirmed={} conflicts_released={} failed={} exposed_failures_archived={} \
             failed_inputs_released={failed_inputs} — archived via /plan/complete; a new plan can be generated",
            census.confirmed, census.conflicted.len(), census.failed.len(), census.exposed_failed.len())],
    )?;
    tx.commit()?;
    coin_rows_removed_outside_a_scan(&state, &store, conflicted_inputs_deleted);
    Ok(Json(serde_json::json!({
        "completed": true,
        "plan_id": plan_id,
        "confirmed": census.confirmed,
        "failed": census.failed.len(),
        "exposed_failures_archived": census.exposed_failed.iter().map(|c| serde_json::json!({
            "id": c.id, "txid": c.txid,
            "note": "signed tx archived in the tx.exposed_archived event; inputs released for re-planning; its destination addresses stay tracked",
        })).collect::<Vec<_>>(),
        "failed_inputs_released": failed_inputs,
        "released": released.iter().map(|(c, proof)| {
            serde_json::json!({
                "id": c.id, "txid": c.txid,
                "foreign_txid": proof.foreign_txid, "foreign_height": proof.foreign_height,
                "note": "signed tx archived in the tx.conflict_released event; its destination addresses stay tracked",
            })
        }).collect::<Vec<_>>(),
    })))
}



/// The proof that a released transaction is dead, from [`verify_conflicts_dead`].
struct DeadProof {
    /// The planned tx.
    id: i64,
    /// The confirmed competing transaction.
    foreign_txid: String,
    /// Its proven block height.
    foreign_height: u32,
    /// The inputs of ours that no proven competitor spends (only a send with several coins can
    /// have one). Every other coin of the send counts as spent.
    unspent: Vec<String>,
}

/// Each released tx with the proof that it is dead. `action` is what the caller refuses to do
/// when one has none.
fn with_proofs<'a>(
    released: &'a [ConflictedRow],
    proofs: &'a [DeadProof],
    action: &str,
) -> ApiResult<Vec<(&'a ConflictedRow, &'a DeadProof)>> {
    released.iter().map(|c| {
        let proof = proofs.iter().find(|p| p.id == c.id).ok_or_else(|| ApiError::internal(format!(
            "no release proof for conflicted tx {} — refusing to {action}", c.id)))?;
        Ok((c, proof))
    }).collect()
}

/// Verify each conflicted tx is provably DEAD: some input of the tx (read from its own
/// signed raw hex — the artifact that was actually broadcast) has a CONFIRMED spender that
/// is not us. Fail closed: any tx without such proof, or any chain error, refuses the
/// release. Returns one [`DeadProof`] per tx.
///
/// "Confirmed" clears the same bar the confirm pass applies to OUR txids (R2): the
/// competitor's `script_history` height is only a claim, so its inclusion is proven by
/// the server's merkle branch against the merkle root of the header the linkage/PoW check
/// verified at that height ([`chain::ChainService::verify_tx_in_verified_block`]), and it
/// must sit `depth` blocks below the verified tip. Before this, a hostile read server could
/// invent a competitor (`transaction.get`) and stamp it confirmed (`height > 0`), and the
/// acknowledged release — plan rows and utxo rows deleted — would proceed on that word
/// alone while the real transaction was still live in the mempool. Bounded even then (the
/// signed hex is archived first, the outputs are our own tracked addresses, an unspent
/// input is re-found by the next scan), but the proof the release rests on was not a proof.
fn verify_conflicts_dead(
    svc: &chain::ChainService,
    rows: &[(i64, String, String)], // (id, our txid, raw hex)
    depth: u32,
) -> Result<Vec<DeadProof>, String> {
    use bdk_wallet::bitcoin::{consensus::encode::deserialize, OutPoint, ScriptBuf};
    use std::collections::{HashMap, HashSet};
    // Pass 1 (server claims): every confirmed competing spend the history names, per tx.
    struct Competitor {
        txid: String,
        height: u32,
        /// The inputs of ours it spends.
        spends: HashSet<String>,
    }
    let mut candidates: Vec<(i64, Vec<String>, Vec<Competitor>)> = Vec::new();
    // The coins of one send share an address, and so do the sends of an address split for
    // size: each script's history is asked for once, and walked once per tx.
    let mut histories: HashMap<ScriptBuf, Vec<(String, i32)>> = HashMap::new();
    for (id, our_txid, raw_hex) in rows {
        let bytes = hex::decode(raw_hex)
            .map_err(|e| format!("tx {id}: signed blob is not hex: {e}"))?;
        let tx: bdk_wallet::bitcoin::Transaction = deserialize(&bytes)
            .map_err(|e| format!("tx {id}: signed blob does not decode: {e}"))?;
        let ours: HashSet<OutPoint> = tx.input.iter().map(|i| i.previous_output).collect();
        let mut scripts: Vec<ScriptBuf> = Vec::new();
        for input in &tx.input {
            let prev = input.previous_output;
            // The funding tx tells us the spent output's script — the key electrum
            // indexes history by. It is confirmed history, so it must exist.
            let Some(funding) = svc.fetch_transaction(&prev.txid.to_string())
                .map_err(|e| format!("tx {id}: funding tx lookup failed: {e}"))?
            else { continue };
            let Some(spent_out) = funding.output.get(prev.vout as usize) else { continue };
            if !scripts.contains(&spent_out.script_pubkey) {
                scripts.push(spent_out.script_pubkey.clone());
            }
        }
        let mut claimed: Vec<Competitor> = Vec::new();
        for script in scripts {
            if !histories.contains_key(&script) {
                let history = svc.script_history(&script)
                    .map_err(|e| format!("tx {id}: script history failed: {e}"))?;
                histories.insert(script.clone(), history);
            }
            for (hist_txid, height) in &histories[&script] {
                // Only a CONFIRMED tx that is not ours can prove ours dead — and only if it
                // really consumes a coin of ours (an unrelated tx merely touching the
                // script, the funding tx included, proves nothing).
                if *height <= 0 || hist_txid == our_txid || claimed.iter().any(|c| c.txid == *hist_txid) {
                    continue;
                }
                let Some(spender) = svc.fetch_transaction(hist_txid)
                    .map_err(|e| format!("tx {id}: spender lookup failed: {e}"))?
                else { continue };
                let spends: HashSet<String> = spender.input.iter().map(|i| i.previous_output)
                    .filter(|op| ours.contains(op)).map(|op| op.to_string()).collect();
                if !spends.is_empty() {
                    claimed.push(Competitor { txid: hist_txid.clone(), height: *height as u32, spends });
                }
            }
        }
        if claimed.is_empty() {
            return Err(format!(
                "conflict on tx {id} is unresolved: no CONFIRMED competing spend of its \
                 inputs was found — our transaction can still confirm. Wait for the race \
                 to resolve (the scheduler promotes it automatically if it wins)"));
        }
        candidates.push((*id, tx.input.iter().map(|i| i.previous_output.to_string()).collect(), claimed));
    }
    // Pass 2 (proof): one verified header window reaching down to the deepest claim, then
    // every claimed competitor must prove its inclusion against it, at depth.
    let deepest = candidates.iter().flat_map(|(_, _, c)| c.iter().map(|c| c.height)).min();
    let headers = svc
        .verify_headers_back_to(crate::scheduler::HEADER_CHECK_COUNT, deepest)
        .map_err(|e| format!("header check failed: {e}"))?;
    let mut proofs = Vec::new();
    for (id, inputs, claimed) in candidates {
        let mut proof: Option<DeadProof> = None;
        let mut refusals: Vec<String> = Vec::new();
        for Competitor { txid: foreign, height, spends } in claimed {
            // One proven competitor makes ours dead. Another one is asked about only for a
            // coin of ours the first did not spend, and its failure to prove takes nothing back.
            if proof.as_ref().is_some_and(|p| p.unspent.is_empty()) {
                break;
            }
            let inclusion = match svc.verify_tx_in_verified_block(&foreign, height, &headers) {
                Ok(inclusion) => inclusion,
                Err(_) if proof.is_some() => continue,
                Err(e) => return Err(format!("tx {id}: inclusion proof for {foreign} failed: {e}")),
            };
            match inclusion {
                chain::TxInclusion::Verified { confirmations, .. } if confirmations >= depth.max(1) => {
                    let p = proof.get_or_insert_with(|| DeadProof {
                        id, foreign_txid: foreign, foreign_height: height, unspent: inputs.clone(),
                    });
                    p.unspent.retain(|ours| !spends.contains(ours));
                }
                chain::TxInclusion::Verified { confirmations, .. } => refusals.push(format!(
                    "{foreign} is in the verified chain at height {height} but has only {confirmations}/{depth} confirmations")),
                chain::TxInclusion::OutsideWindow { .. } => refusals.push(format!(
                    "{foreign} is reported at height {height}, outside the verified header window (tip {}, window from {})",
                    headers.tip_height, headers.start_height)),
                chain::TxInclusion::Refused { reason, .. } => refusals.push(format!(
                    "{foreign} is reported at height {height} but is NOT proven in the verified chain: {reason}")),
            }
        }
        match proof {
            Some(p) => proofs.push(p),
            None => {
                return Err(format!(
                    "conflict on tx {id} is unresolved: the competing spend the server reports \
                     does not clear the confirmation bar ({}) — our transaction may still \
                     confirm, or the server is fabricating the competitor. Nothing is released \
                     until the competitor is proven in the verified chain at depth {depth}",
                    refusals.join("; ")));
            }
        }
    }
    Ok(proofs)
}

/// POST /plan/reset — discard the LATEST plan and release the UTXOs it claimed, so a fresh
/// plan can be generated. Earlier (completed) plans are untouched — their history stays in
/// the vault, and a completed migration no longer blocks resetting a new draft plan.
///
/// Gate (audit N5 + post-remediation M1): reset is refused while ANY tx is network-exposed
/// ([`engine::TxState::is_network_exposed`] — broadcasting, confirming, confirmed, AND
/// conflicted; every conflicted tx was already sent and can still win its race) or carries
/// the durable exposure marker (`exposed_at`: its signed bytes were handed to a server —
/// a `failed` row struck by a server that claimed failure may have been relayed). A plan
/// whose only exposed txs are conflicted or failed-after-exposure can be reset with
/// `acknowledge_dead_conflicts: true`, which first PROVES each one dead (a competing spend
/// of its inputs is confirmed on-chain — fail closed on any doubt), then archives each
/// released tx's txid + signed raw hex to a permanent `tx.conflict_released` event and
/// KEEPS its destination-address rows, so a surprise confirm after a reorg still lands on
/// tracked, never-rehanded addresses.
///
/// Address reclaim (audit §7 note 3): the reclaim no longer assumes the plan's first drawn
/// address appears in an output (true only by accident of dust folding). Rows are
/// reclaimed per wallet ABOVE the highest index any SURVIVING plan's outputs reference —
/// exactly the discarded plan's recorded handout (draws resume above the prior high-water,
/// so all of its rows sit above every surviving plan's) plus any never-exposed folded
/// draws orphaned by earlier resets — minus every address ever archived by a release.
pub async fn reset_plan(
    State(state): State<Arc<AppState>>,
    body: Option<Json<ResetReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let ack = body.map(|Json(b)| b.acknowledge_dead_conflicts).unwrap_or(false);

    // Phase 1 (short lock): the gate, plus everything the release check needs.
    let (plan_id, conflicted, vault_uuid, depth) = {
        let store = state.store_guard()?;
        let plan_id = latest_plan_id(&store).ok_or_else(|| ApiError::not_found("no plan to reset"))?;
        let conflicted = reset_gate(&store, plan_id)?;
        let depth = crate::scheduler::confirmation_depth_for(&store, state.network());
        (plan_id, conflicted, store.vault_uuid()?, depth)
    };

    // Phase 2 (NO store lock; blocking thread): prove every conflicted tx dead before
    // touching anything. Without the acknowledgment, name the honest options instead.
    let mut release_proofs: Vec<DeadProof> = Vec::new();
    if !conflicted.is_empty() {
        if !ack {
            return Err(release_refusal(&conflicted, "POST /plan/reset", "reset"));
        }
        let rows: Vec<(i64, String, String)> = conflicted.iter()
            .map(|c| (c.id, c.txid.clone(), c.raw_hex.clone())).collect();
        let backend = state.chain_backend()?;
        let network = state.network();
        release_proofs = tokio::task::spawn_blocking(move || {
            let svc = chain::ChainService::new(backend, network).map_err(|e| e.to_string())?;
            verify_conflicts_dead(&svc, &rows, depth)
        })
        .await
        .map_err(|e| ApiError::internal(format!("release verification task failed: {e}")))?
        .map_err(|e| ApiError::conflict(format!(
            "refusing to release: {e}. A release without on-chain proof could erase a \
             transaction that still confirms — check the node connection and retry.")))?;
    }

    // Phase 3 (short lock): re-run the gate — states may have moved during the network
    // check (a conflicted tx may have been PROMOTED to confirmed by the scheduler, which
    // must block the reset) — then mutate atomically.
    let store = state.store_guard()?;
    if store.vault_uuid()? != vault_uuid {
        return Err(ApiError::conflict(
            "the open vault changed while verifying — nothing was reset; re-check and retry"));
    }
    if latest_plan_id(&store) != Some(plan_id) {
        return Err(ApiError::conflict("the plan changed while verifying — re-check and retry"));
    }
    let now_conflicted = reset_gate(&store, plan_id)?;
    {
        let before: Vec<i64> = conflicted.iter().map(|c| c.id).collect();
        let after: Vec<i64> = now_conflicted.iter().map(|c| c.id).collect();
        if before != after {
            return Err(ApiError::conflict(
                "transaction states changed while verifying the release — re-check the plan and retry"));
        }
    }
    let released = with_proofs(&conflicted, &release_proofs, "reset")?;

    let tx = store.conn().unchecked_transaction()?;
    // Archive each released tx BEFORE anything is deleted: txid + signed raw hex +
    // destination addresses, self-contained JSON in a prune-exempt event. If the released
    // tx ever confirms after a reorg, this is what makes the funds findable.
    for (c, proof) in &released {
        let detail = serde_json::json!({
            "planned_tx_id": c.id,
            "plan_id": plan_id,
            "txid": c.txid,
            "raw_hex": c.raw_hex,
            "foreign_txid": proof.foreign_txid,
            "foreign_height": proof.foreign_height,
            "outputs": c.outputs,
            "released_kind": match c.kind {
                ReleaseKind::Conflicted => "conflicted",
                ReleaseKind::ExposedFailed => "failed_after_exposure",
            },
        });
        tx.execute(
            "INSERT INTO events (kind, detail) VALUES ('tx.conflict_released', ?1)",
            [detail.to_string()],
        )?;
    }
    // Release the claims, reclaim the handout and delete the plan — the engine's one
    // discard rule (Redraw uses it too): a released tx's inputs the competitor spent are
    // deleted, its outputs' addresses stay burned and tracked.
    let discarded = Engine::new(&store).discard_plan_within_transaction(
        plan_id,
        &released.iter().map(|(c, proof)| engine::ReleasedTx {
            id: c.id,
            outputs: c.outputs.clone(),
            unspent_inputs: proof.unspent.clone(),
        }).collect::<Vec<_>>(),
    )?;
    tx.commit()?;
    coin_rows_removed_outside_a_scan(&state, &store, discarded.inputs_deleted);
    log_event(&store, "plan.reset", &format!(
        "plan_id={plan_id} released_inputs={} addresses_reclaimed={} \
         conflicts_released={} addresses_kept={}",
        discarded.inputs_released, discarded.addresses_reclaimed, released.len(), discarded.addresses_kept));
    Ok(Json(serde_json::json!({
        "reset": true,
        "plan_id": plan_id,
        "addresses_reclaimed": discarded.addresses_reclaimed,
        "addresses_kept": discarded.addresses_kept,
        "released": released.iter().map(|(c, proof)| {
            serde_json::json!({
                "id": c.id, "txid": c.txid,
                "foreign_txid": proof.foreign_txid, "foreign_height": proof.foreign_height,
                "note": "signed tx archived in the tx.conflict_released event; its destination addresses stay tracked",
            })
        }).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct RescheduleReq {
    /// Seconds from now until the first window opens (default 600 = 10 min).
    pub start_offset_secs: Option<i64>,
    /// MEAN seconds between consecutive window opens (default 1800 = 30 min). The actual
    /// gaps are exponential draws around it — never a fixed cadence (audit F6).
    pub spacing_secs: Option<i64>,
    /// Window length, not_before → not_after (default 1800 = 30 min).
    pub window_secs: Option<i64>,
    /// Only "signed" (the default) is accepted (D129): re-schedule moves only waiting sends.
    /// The older "awaiting_signature" / "any" are refused with a 400.
    pub state: Option<String>,
}

/// POST /plan/reschedule — re-schedule the windows of the waiting sends on the latest plan:
/// first window opens `start_offset_secs` from now, later ones follow at Poisson-random gaps
/// with mean `spacing_secs`, each `window_secs` long, assigned in a shuffled order (audit F6:
/// the old fixed spacing in plan order was a cadence fingerprint that also replayed the
/// planner's largest-first order); a plan that sends key-visible coins first keeps them first
/// ([`Engine::waiting_order`]), and `order` in the answer says which it was. The remedy for
/// choosing a DIFFERENT spacing; the scheduler's own catch-up re-anchors a fallen-behind schedule automatically with the
/// original gaps. States and broadcast-failure counters untouched.
///
/// D129: the write is the engine's one send-window write: a send going out right now and a
/// stopped send keep their windows, and a send that changed under the read refuses the whole
/// re-schedule (409, nothing moved). Nothing waiting is a 400.
pub async fn reschedule_plan(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RescheduleReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let start = req.start_offset_secs.unwrap_or(600).clamp(1, 7 * 86400);
    let spacing = req.spacing_secs.unwrap_or(1800).clamp(1, 86400);
    let window = req.window_secs.unwrap_or(1800).clamp(1, 86400);
    match req.state.as_deref().unwrap_or("signed") {
        "signed" => {}
        other => {
            return Err(ApiError::bad_request(format!(
                "re-schedule moves only waiting sends (signed, not going out right now, not \
                 stopped): state must be signed, got '{other}'"
            )))
        }
    }

    let store = state.store_guard()?;
    let plan_id = latest_plan_id(&store).ok_or_else(|| ApiError::not_found("no plan"))?;
    // D55: before Start the windows are placeholders that Start itself anchors to the
    // moment of the press; laying fresh windows now would be re-anchored again by Start.
    if !Engine::new(&store).plan_started(plan_id)? {
        return Err(ApiError::conflict(
            "the migration has not been started — press Start first (it anchors the schedule \
             to that moment), then re-schedule if you want a different spacing",
        ));
    }
    let now = now_unix() as i64;
    let geometry = planner::draw::RescheduleGeometry { start_secs: start, mean_gap_secs: spacing, window_secs: window };
    let out = Engine::new(&store)
        .reschedule_waiting_sends(plan_id, |n| planner::draw::Draw::reschedule(n, now, geometry))?;
    if out.shifted == 0 {
        return Err(ApiError::bad_request(
            "no matching txs on the latest plan — nothing to re-schedule",
        ));
    }
    let first = out.first_opens_at.unwrap_or(now + start);
    let last = out.last_closes_at.unwrap_or(now + start + window);
    log_event(
        &store,
        "plan.rescheduled",
        &format!(
            "plan_id={plan_id} shifted={n} start_offset={start}s mean_spacing={spacing}s (exponential gaps) order={order} window={window}s filter=AND state = 'signed' first={first} last={last}",
            n = out.shifted,
            order = order_word(out.key_visible_first)
        ),
    );
    Ok(Json(serde_json::json!({
        "shifted": out.shifted,
        "first_not_before": first,
        "last_not_after": last,
        "order": order_word(out.key_visible_first),
        "spacing": format!("random (exponential gaps, mean {spacing}s)"),
    })))
}

// ---------- changing the pace of a started plan (D126) ----------

/// How a new schedule for the waiting sends is ordered: key-visible coins first, each part
/// shuffled, or one shuffle ([`engine::WaitingSend::has_two_parts`]).
fn order_word(key_visible_first: bool) -> &'static str {
    if key_visible_first { "key_visible_first" } else { "shuffled" }
}

/// The `pace` object a status payload carries for the plan (D126).
fn pace_json(store: &store::Store, plan_id: i64) -> serde_json::Value {
    match Engine::new(store).current_pace(plan_id) {
        Ok(engine::CurrentPace { original, current, changed_at }) => serde_json::json!({
            "dial": current, "original_dial": original, "changed_at": changed_at,
        }),
        Err(_) => serde_json::Value::Null,
    }
}

#[derive(Deserialize)]
pub struct PaceQuery {
    /// The pace to preview (1–10); omitted = the facts only.
    pub dial: Option<u8>,
    /// The open card's id (D127); omitted or unknown = a new card.
    pub card: Option<String>,
    /// Draw again (D127): `1` = a new schedule in place of the one held for `dial`, only
    /// when that one lands outside the usual range (409 otherwise).
    pub draw_again: Option<u8>,
}

#[derive(Deserialize)]
pub struct PaceReq {
    /// The new pace, 1–10.
    pub dial: u8,
    /// The card that showed the schedule to apply (D127).
    pub card: Option<String>,
    /// Which schedule the card showed (`draw.id`), so Apply writes only that one.
    pub draw_id: Option<u64>,
}

/// D127: what a Change pace card is bound to now — the session's lifecycle generation and
/// the plan's id and creation time. Read under the store lock.
fn pace_card_binding(state: &AppState, engine: &Engine, plan_id: i64) -> ApiResult<crate::pace_card::Binding> {
    let plan_created_at = engine.plan_created_at(plan_id)?;
    Ok(crate::pace_card::Binding { generation: state.generation(), plan_id, plan_created_at })
}

/// The `draw` a Change pace card shows (D127): its times, every window sorted by opening,
/// where it lands against the usual range, whether Draw again is offered, and why it
/// replaced the schedule held before, if it did.
fn pace_draw_json(shown: &crate::pace_card::Shown) -> serde_json::Value {
    let s = &shown.schedule;
    serde_json::json!({
        "id": s.id,
        "dial": s.dial.value(),
        "drawn_at": s.drawn_at,
        "expires_at": s.expires_at(),
        "first_send_at": s.draw().first_opens_at(),
        "last_send_at": s.draw().last_opens_at(),
        "last_window_closes_at": s.draw().last_closes_at(),
        "sends": s.windows_by_opening().iter()
            .map(|(id, opens_at, closes_at)| serde_json::json!({"id": id, "opens_at": opens_at, "closes_at": closes_at}))
            .collect::<Vec<_>>(),
        "position": s.position.as_str(),
        "can_draw_again": s.can_draw_again(),
        "replaced": shown.replaced.map(crate::pace_card::Replaced::as_str),
    })
}

/// GET /plan/pace?dial=N — what changing the pace of the running plan would do (D126).
/// Writes nothing. The facts: the current pace and the one the plan was created at, how
/// many signed sends wait (they all move), how many keep their times (unsigned, failed),
/// whether a send is going out right now (the change waits for it) and whether the engine
/// is paused (it stays paused). With `dial`, the usual range the new schedule's sends go out
/// in — offsets from now, from the same draws the change makes, on the usual ranges' fixed
/// seed so the screen does not flicker ([`planner::draw::usual_send_range`]). With `dial`,
/// `can_change` and `why_not` are the plan gate's answer for that pace, the one Apply gets
/// ([`engine::PlanGate::change_pace_to`]): the current pace is refused here too.
/// D127: with `dial` (and `card`, the open card's id), `card` and `draw` — the real schedule
/// for that pace, the one Apply writes ([`crate::pace_card::PaceCards::show`]): held per card
/// and pace, so the same card and pace show the same schedule until it runs out at
/// `draw.expires_at` (15 minutes, or 2 minutes before its first send); then a new one, with
/// `draw.replaced` saying why. An unknown card gets a new card. No `draw` (and no card
/// opened) when the plan gate refuses that pace or nothing waits.
/// `order` says how those sends are ordered: `key_visible_first` (key-exposure decision 16) or
/// `shuffled`; each of `draw.sends` names the send (`id`) its window goes to.
/// With `draw_again=1`, Draw again ([`crate::pace_card::PaceCards::draw_again`]): a new schedule in
/// place of the held one when that lands earlier or later than usual; inside the usual range
/// a 409 with the refusal's words, and nothing changed.
pub async fn pace_preview(
    State(state): State<Arc<AppState>>,
    Query(q): Query<PaceQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let preview_dial = match q.dial {
        Some(d) => Some(Dial::new(d).map_err(|e| ApiError::bad_request(e.to_string()))?),
        None => None,
    };
    // The facts under one short store lock; the range is drawn after it is released (a
    // few thousand simulated schedules must not hold up the scheduler's beat).
    let (plan_id, gate, engine::CurrentPace { original, current, changed_at }, waiting_sends, binding, in_flight, need_signature, failed) = {
        let store = state.store_guard()?;
        let plan_id = latest_plan_id(&store).ok_or_else(|| ApiError::not_found("no plan"))?;
        let engine = Engine::new(&store);
        let gate = engine.plan_gate(plan_id)?;
        let pace = engine.current_pace(plan_id)?;
        let waiting_sends = engine.waiting_order(plan_id)?;
        let binding = pace_card_binding(&state, &engine, plan_id)?;
        let in_flight = engine.live_lease_count(plan_id)?;
        let (need_signature, failed): (i64, i64) = store.conn().query_row(
            "SELECT SUM(CASE WHEN state IN ('queued','building','awaiting_signature') THEN 1 ELSE 0 END),
                    SUM(CASE WHEN state = 'failed' THEN 1 ELSE 0 END)
               FROM planned_txs WHERE plan_id = ?1",
            [plan_id],
            |r| Ok((r.get::<_, Option<i64>>(0)?.unwrap_or(0), r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
        )?;
        (plan_id, gate, pace, waiting_sends, binding, in_flight, need_signature, failed)
    };
    let waiting = waiting_sends.len();
    // The plan gate's answer — the one Apply runs first: for the pace asked about, the same
    // question Apply asks (so the current pace is refused here too); without one, whether
    // the pace may change to another.
    let verdict = match preview_dial {
        Some(dial) => gate.change_pace_to(dial.value()),
        None => gate.change_pace(),
    };
    let why_not = verdict.refusal().map(ToString::to_string);
    let spread = match preview_dial {
        Some(dial) if waiting > 0 => {
            let s = planner::draw::usual_send_range(waiting, dial);
            serde_json::json!({
                "dial": dial.value(),
                "first_send_secs": s.first_send,
                "last_send_secs": s.last_send,
                "mean_gap_secs": planner::expected_gap_secs(dial),
            })
        }
        _ => serde_json::Value::Null,
    };
    // D127: the real schedule for that pace, held on the card.
    let shown = match preview_dial {
        Some(dial) if why_not.is_none() && waiting > 0 => {
            let mut cards = state.pace_cards()?;
            let (card, now) = (q.card.as_deref(), state.pace_card_now());
            Some(state.with_pace_card_generator(|mut rng| match q.draw_again {
                Some(1) => cards.draw_again(card, binding, dial, &waiting_sends, now, &mut rng)
                    .map_err(|r| ApiError::conflict(r.to_string())),
                _ => Ok(cards.show(card, binding, dial, &waiting_sends, now, &mut rng)),
            })?)
        }
        _ => None,
    };
    let (card, draw) = match &shown {
        Some(shown) => (Some(shown.card.clone()), pace_draw_json(shown)),
        None => (q.card.clone(), serde_json::Value::Null),
    };
    Ok(Json(serde_json::json!({
        "plan_id": plan_id,
        "now": now_unix(),
        "dial": current,
        "original_dial": original,
        "changed_at": changed_at,
        "waiting": waiting,
        "order": order_word(engine::WaitingSend::has_two_parts(&waiting_sends)),
        "in_flight": in_flight,
        "keep_times": { "need_signature": need_signature, "failed": failed },
        "paused": state.is_paused(),
        "can_change": why_not.is_none(),
        "why_not": why_not,
        "spread": spread,
        "card": card,
        "draw": draw,
    })))
}

/// POST /plan/pace `{dial, card, draw_id}` — change the pace of the running plan (D126) to
/// exactly the schedule the card showed for that pace (D127, `draw_id` = its `draw.id`,
/// [`crate::pace_card::PaceCards::apply`]): the same windows on the same waiting sends,
/// applied once. The engine writes only the windows, each row CASed, in one transaction
/// ([`Engine::repace_plan`]). Signed transactions, amounts, fees, addresses and states are
/// untouched; a paused engine stays paused. 400 for a dial outside 1–10, no card or no
/// `draw_id`. Refused (409, nothing written) on a completed plan, then by the plan gate
/// ([`Engine::plan_gate`]; the same words as the card's `why_not`), then by the card
/// ([`crate::pace_card::Refusal`]: unknown card, session or plan changed, no schedule for
/// that pace, another schedule held for it than the one shown, the waiting sends changed,
/// the schedule ran out by either rule).
/// Logs `plan.repaced` — the durable record of the current pace (exempt from the prune).
pub async fn pace_change(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PaceReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let dial = Dial::new(req.dial).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let card = req.card.ok_or_else(|| ApiError::bad_request(
        "no card: open Change pace and apply the schedule it shows"))?;
    let draw_id = req.draw_id.ok_or_else(|| ApiError::bad_request(
        "no draw_id: apply names the schedule the card shows (its draw.id)"))?;
    let store = state.store_guard()?;
    let plan_id = require_current_plan(&store)?;
    let now = now_unix();
    let engine = Engine::new(&store);
    // The plan gate first, so its refusal reads as on the card (a refused pace shows no
    // schedule, so the card would only say "no schedule").
    if let Some(reason) = engine.plan_gate(plan_id)?.change_pace_to(dial.value()).refusal() {
        return Err(engine::Error::PaceRefused { plan_id, reason: reason.clone() }.into());
    }
    let binding = pace_card_binding(&state, &engine, plan_id)?;
    let waiting = engine.waiting_order(plan_id)?;
    let order = order_word(engine::WaitingSend::has_two_parts(&waiting));
    // The change records itself (`plan.repaced`, the only record of the pace) in the same
    // transaction as the windows; this is the account that follows the record's prefix.
    let paused = state.is_paused();
    let now_i = now as i64;
    let out = state.pace_cards()?.apply(&card, binding, dial, draw_id, &waiting, state.pace_card_now(), |schedule| engine.repace_plan(
        plan_id,
        now,
        dial.value(),
        schedule,
        |out| {
            format!(
                "moved={} order={order} first_window={} (in {}) last_send={} (in {}) last_window_closes={} paused={paused}",
                out.moved,
                out.first_opens_at,
                crate::scheduler::human_duration((out.first_opens_at - now_i).max(0) as u64),
                out.last_opens_at,
                crate::scheduler::human_duration((out.last_opens_at - now_i).max(0) as u64),
                out.last_closes_at,
            )
        },
    )).map_err(|e| match e {
        crate::pace_card::ApplyError::Refused(r) => ApiError::conflict(r.to_string()),
        crate::pace_card::ApplyError::Write(e) => ApiError::from(e),
    })?;
    Ok(Json(serde_json::json!({
        "plan_id": plan_id,
        "from_dial": out.from_pace,
        "dial": dial.value(),
        "moved": out.moved,
        "first_window_opens_at": out.first_opens_at,
        "last_window_opens_at": out.last_opens_at,
        "last_window_closes_at": out.last_closes_at,
        "paused": paused,
    })))
}

/// POST /txs/:id/retry — re-queue a `failed` tx (strike counter reset; any other state
/// maps to 409 via IllegalTransition, a missing id to 404). Deliberately allowed while
/// paused: retry is a local state repair that broadcasts nothing itself — the pause gate
/// stays on the build/broadcast paths that would act on the re-queued tx.
///
/// `conflicted` is NOT retryable (audit N5): a conflicted tx was broadcast and can still
/// confirm, so re-queuing would rebuild/re-sign over a live network-exposed tx — and let
/// a subsequent reset erase it. Conflicts resolve by waiting (the scheduler promotes OUR
/// txid if it wins) or, once the competing spend has confirmed, by the acknowledged
/// release in `/plan/reset`.
pub async fn retry_tx(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    // D57: a failed row of a COMPLETED plan (an archived partial outcome — its coins are
    // released and may already be claimed by the successor plan) is history; re-queuing it
    // would drive the previous migration again.
    let plan_status: Option<String> = store.conn().query_row(
        "SELECT p.status FROM planned_txs t JOIN plans p ON p.id = t.plan_id WHERE t.id = ?1",
        [id], |r| r.get(0)).ok();
    if let Some(st) = plan_status.as_deref() {
        if !plan_is_current(st) {
            return Err(ApiError::conflict(format!(
                "tx {id} belongs to a completed plan — the previous migration is history and \
                 its transactions are not retried; generate a new plan for the remaining coins")));
        }
    }
    let engine = Engine::with_paused(&store, state.is_paused());
    // F06: a failure whose bytes already reached the network goes back to `signed` — the
    // SAME transaction is re-sent at the next window and stays watched under its txid; only
    // a never-sent failure (build/sign error) is re-queued for a rebuild.
    let next = engine.retry(id, now_unix())?;
    log_event(&store, "tx.retried", &format!("id={id} to={}", next.db_str()));
    Ok(Json(serde_json::json!({ "id": id, "state": next.db_str(), "retried": true })))
}

/// D124: the two choices on a stopped transaction.
#[derive(Debug, Clone, Copy)]
enum StopChoice {
    SendAnyway,
    DontSend,
}

/// D124: why Send anyway or Don't send refuses a transaction (409). The words live here.
#[derive(Debug, Clone, Copy)]
enum StopChoiceRefusal {
    /// The transaction is not stopped for a used address.
    NotStopped { id: i64, choice: StopChoice },
    /// The row moved on between the read and the write.
    ChangedMeanwhile { id: i64 },
}

impl std::fmt::Display for StopChoiceRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StopChoiceRefusal::NotStopped { id, choice } => write!(f,
                "transaction {id} is not stopped — only a transaction stopped because a new address it pays was already used can {}",
                match choice { StopChoice::SendAnyway => "be sent anyway", StopChoice::DontSend => "be given up here" }),
            StopChoiceRefusal::ChangedMeanwhile { id } => write!(f, "transaction {id} changed meanwhile — reload and look again"),
        }
    }
}

impl From<StopChoiceRefusal> for ApiError {
    fn from(r: StopChoiceRefusal) -> Self {
        ApiError::conflict(r.to_string())
    }
}

/// POST /txs/:id/send-anyway — D124: release a transaction stopped because a new address it
/// pays was already used. The user accepts the reuse; the choice is bound to this exact
/// transaction (its identity and txid), so the check does not stop it again. A window that
/// has already opened moves to open now, its length kept — the next beat sends it, and no
/// other transaction's window moves. Allowed while paused (it sends nothing itself).
pub async fn send_anyway(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    let outcome = {
        let store = state.store_guard()?;
        let engine = Engine::new(&store);
        let stop = engine.address_used_stop(id)?
            .ok_or(StopChoiceRefusal::NotStopped { id, choice: StopChoice::SendAnyway })?;
        let outcome = engine.send_anyway(id, now_unix())?.ok_or(StopChoiceRefusal::ChangedMeanwhile { id })?;
        let when = match outcome {
            engine::SendAnyway::WindowMoved { .. } => "its window had passed, so it now opens at once (no other transaction moves)",
            engine::SendAnyway::WindowKept { .. } => "it goes out in its own window",
        };
        log_event(&store, "tx.sent_anyway_address_used", &format!(
            "id={id} — released by hand: it will be sent although {} of the new addresses it pays already had a \
             transaction from outside this plan (address reuse, accepted); {when}",
            stop.addresses.len()));
        state.refresh_address_used_stops(&store);
        outcome
    };
    // D123: a released transaction is something to send again — the saved key follows.
    state.sync_resume_key();
    let (not_before, moved) = match outcome {
        engine::SendAnyway::WindowMoved { not_before, .. } => (not_before, true),
        engine::SendAnyway::WindowKept { not_before } => (not_before, false),
    };
    Ok(Json(serde_json::json!({ "id": id, "released": true, "not_before": not_before, "window_moved": moved })))
}

/// POST /txs/:id/dont-send — D124: give up a transaction stopped because a new address it
/// pays was already used. It becomes `failed` without ever having left this machine: its
/// coin stays in the old wallet, and once nothing else is moving the plan can be archived
/// as a partial outcome (`/plan/complete` releases the coin; its addresses stay burned).
pub async fn dont_send(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    {
        let store = state.store_guard()?;
        let engine = Engine::new(&store);
        if engine.address_used_stop(id)?.is_none() {
            return Err(StopChoiceRefusal::NotStopped { id, choice: StopChoice::DontSend }.into());
        }
        let exposed = engine.exposure(id)?.is_some();
        if !engine.dont_send(id)? {
            return Err(StopChoiceRefusal::ChangedMeanwhile { id }.into());
        }
        log_event(&store, "tx.not_sent_address_used", &format!(
            "id={id} — given up by hand: it will not be sent again (a new address it pays had already been used). {} \
             Its coin stays in the old wallet. Once nothing else is moving, archive the plan as a partial outcome to \
             plan that coin again",
            if exposed {
                "A server was handed it once before and refused it; if it shows up in a block anyway, the app records it."
            } else {
                "It never left this machine."
            }));
        state.refresh_address_used_stops(&store);
    }
    state.sync_resume_key();
    Ok(Json(serde_json::json!({ "id": id, "state": "failed", "sent": false })))
}

/// POST /txs/:id/confirm — REGTEST ONLY: mark a broadcasting/confirming tx confirmed by
/// hand (the dev-loop shortcut after mining a block). On every other network the route
/// does not exist (404): a confirmation with zero chain access is exactly the false
/// "done" the product must never produce (audit F4) — there, only the scheduler's
/// txid-matched, header-verified, depth-gated pass records confirmations. Refused while
/// paused on any network (§7 note 33 — the engine gates it).
///
/// A `conflicted` tx is refused here even though the state machine allows the edge: that
/// edge exists for the scheduler's TXID-MATCHED promotion only (our stored txid gained a
/// block). Confirming a conflicted tx by hand would re-create the Fix-D false positive —
/// declaring success while a competing spend may be what actually confirmed.
pub async fn confirm_tx(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    if !matches!(state.network(), crate::state::Network::Regtest) {
        return Err(ApiError::not_found(
            "manual confirmation exists only on regtest — on this network a transaction is \
             confirmed solely by the scheduler seeing its txid in a verified block at the \
             required depth",
        ));
    }
    let store = state.store_guard()?;
    let engine = Engine::with_paused(&store, state.is_paused());
    if engine.tx_state(id)? == engine::TxState::Conflicted {
        return Err(ApiError::conflict(
            "this tx is CONFLICTED — it is promoted automatically if OUR txid confirms; \
             confirming it by hand cannot distinguish our tx from the competing spend. \
             Wait, or release it via plan reset once the competitor has confirmed."));
    }
    engine.mark_confirmed(id)?;
    log_event(&store, "tx.confirmed", &format!("id={id} — MANUAL (regtest dev route; no chain access)"));
    Ok(Json(serde_json::json!({ "id": id, "state": "confirmed" })))
}

// ---------- batch sign + scheduled broadcast (the privacy mechanism) ----------

/// GET /txs/awaiting — every tx in `awaiting_signature` with its unsigned PSBT + details, so the
/// batch area can show what needs signing even if they were built earlier (or the page reloaded).
pub async fn list_awaiting(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let plan_id = latest_plan_id(&store).ok_or_else(|| ApiError::not_found("no plan"))?;
    let ids = Engine::new(&store).txs_in_state(plan_id, engine::TxState::AwaitingSignature)?;
    let mut items = Vec::new();
    for id in &ids {
        let psbt: Option<String> = store.conn().query_row(
            "SELECT psbt_base64 FROM psbts WHERE planned_tx_id=?1 AND kind='unsigned' ORDER BY id DESC LIMIT 1",
            [id], |r| r.get(0)).ok();
        if let Some(psbt) = psbt {
            let details = tx_details_json(&store, state.network(), *id)?;
            let signatures = tx_multisig_signatures(&store, *id);
            items.push(serde_json::json!({
                "id": id, "psbt": psbt, "details": details,
                "signing": signing_route(signatures), "signatures": signatures,
                // D173: what a Ledger needs besides the PSBT, the wallet the coin belongs to.
                "source": tx_source_wallet(&store, *id),
            }));
        }
    }
    Ok(Json(serde_json::json!({ "items": items, "count": items.len() })))
}


#[derive(Deserialize, Default)]
pub struct BuildAllReq {
    /// `false`: start the batch (or join the one running) and answer at once with its
    /// progress — the page then polls `GET /txs/build-all`. Default `true`: answer when the
    /// batch has ended, with its PSBTs (the API's original contract).
    #[serde(default)]
    pub wait: Option<bool>,
}

/// POST /txs/build-all — build an unsigned PSBT for every `queued` tx in the active plan,
/// moving them to `awaiting_signature`. Returns the count + the list of {id, psbt}, the
/// skipped and failed ones, and the batch's final progress record. This is step 1 of
/// batch-signing: prepare everything so the user can sign in one sitting.
///
/// D121: the batch runs as a background task (one at a time; a second caller — another
/// tab, a double click — joins the running one and gets its answer), so a page reload no
/// longer cancels it between a scan and its record, and `GET /txs/build-all` reports its
/// progress. Each source descriptor is scanned once per batch, the first time one of its
/// transactions needs it, and its synced wallet builds every later transaction of that
/// descriptor; per transaction the three phases of [`build_tx`] are unchanged.
///
/// The queued-id list is a SNAPSHOT and every iteration awaits network I/O, so a tx can
/// leave `queued` mid-loop (another tab, a concurrent sign). Each iteration re-validates
/// atomically — `begin_build` refuses any non-`queued` tx (audit N7 / §7 note 11) — and
/// that refusal (409) is reported as `skipped`, not `failed`: the tx wasn't lost, it simply
/// is no longer this loop's to build. 404: the row is GONE — a reset mid-loop deleted the
/// plan, and with v8's AUTOINCREMENT the id can never name a successor plan's tx.
pub async fn build_all(
    State(state): State<Arc<AppState>>,
    body: Option<Json<BuildAllReq>>,
) -> ApiResult<Json<serde_json::Value>> {
    let wait = body.and_then(|Json(b)| b.wait).unwrap_or(true);
    let generation = state.generation();
    let (plan, vault_uuid, items, sources) = {
        let store = state.store_guard()?;
        state.check_generation(generation)?;
        // D57: only the CURRENT plan is built; a completed latest plan is history (409),
        // never a silent `built=0` on the previous migration.
        let plan_id = require_current_plan(&store)?;
        let queued = Engine::new(&store).txs_in_state(plan_id, engine::TxState::Queued)?;
        let (items, sources) = batch_items(&store, &queued)?;
        (plan_identity(&store, plan_id), store.vault_uuid()?, items, sources)
    };
    let vault = vault_uuid.clone();
    let (mut done, started, snapshot) = {
        let mut slot = state.build_batch.lock().map_err(|_| ApiError::internal("build batch lock"))?;
        match slot.as_ref() {
            Some(b) if b.running() && b.generation == generation && b.vault_uuid == vault_uuid && b.plan == plan => {
                (b.done.clone(), false, b.snapshot())
            }
            // A batch of another session, another vault, or a plan that was discarded while
            // it ran (its number may be this plan's: the identity is not). It is never
            // joined, and no second batch runs beside it.
            Some(b) if b.running() => {
                return Err(ApiError::conflict(
                    "the preparation started for the vault or plan open before is still stopping \
                     (it ends after its current transaction) — press Prepare transactions again in a moment"));
            }
            _ => {
                let batch_id = state.build_batch_seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                let (tx, rx) = tokio::sync::watch::channel(None);
                let batch = crate::prepare::BuildBatch {
                    batch_id,
                    generation,
                    vault_uuid: vault_uuid.clone(),
                    plan,
                    started_at: now_unix(),
                    finished_at: None,
                    phase: crate::prepare::Phase::Starting,
                    items,
                    sources,
                    scans: 0,
                    scan_ms: 0,
                    build_ms: 0,
                    elapsed_ms: None,
                    started: std::time::Instant::now(),
                    done: rx.clone(),
                };
                let snapshot = batch.snapshot();
                *slot = Some(batch);
                spawn_build_batch(state.clone(), BatchScope { vault_uuid: vault_uuid.clone(), generation }, batch_id, tx);
                (rx, true, snapshot)
            }
        }
    };
    if !wait {
        return Ok(Json(serde_json::json!({ "started": started, "batch": snapshot })));
    }
    let answer = done
        .wait_for(|a| a.is_some())
        .await
        .map_err(|_| ApiError::internal("the preparation ended without an answer"))?
        .clone()
        .ok_or_else(|| ApiError::internal("the preparation ended without an answer"))?;
    let mut answer = (*answer).clone();
    answer["joined"] = serde_json::json!(!started);
    // The PSBTs are read back from the vault, never kept in the process: the batch's record
    // outlives a lock. Only from the vault the batch ran in.
    if let Ok(store) = state.store_guard() {
        if store.vault_uuid().ok().as_deref() == Some(vault.as_str()) {
            if let Some(built) = answer["built"].as_array_mut() {
                for b in built {
                    let id = b["id"].as_i64().unwrap_or(0);
                    b["psbt"] = serde_json::json!(store.conn().query_row(
                        "SELECT psbt_base64 FROM psbts WHERE planned_tx_id = ?1 AND kind = 'unsigned' ORDER BY id DESC LIMIT 1",
                        [id], |r| r.get::<_, String>(0)).ok());
                }
            }
        }
    }
    Ok(Json(answer))
}

/// GET /txs/build-all — the batch of the open vault and its current plan, running or the
/// last one finished (`{"batch": null}` when there is none, the vault is locked, or the
/// batch belongs to another vault, an earlier session of this one, or another plan: an
/// older one, or one discarded by a reset or a redraw, whatever number the plan after it
/// got). No network I/O and nothing written: the page polls it while a batch runs (D121).
pub async fn build_all_status(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let open = state.store_guard().ok().and_then(|store| {
        Some((store.vault_uuid().ok()?, latest_plan_id(&store).map(|id| plan_identity(&store, id))))
    });
    let generation = state.generation();
    let slot = state.build_batch.lock().map_err(|_| ApiError::internal("build batch lock"))?;
    let batch = match (open, slot.as_ref()) {
        (Some((vault, plan)), Some(b))
            if b.generation == generation && b.vault_uuid == vault && plan == Some(b.plan) => Some(b.snapshot()),
        _ => None,
    };
    Ok(Json(serde_json::json!({ "batch": batch })))
}

/// Coin rows of the open vault `store` were deleted by something other than a scan (the
/// inputs of a transaction that lost to a confirmed competitor, on a reset or a completion
/// with the acknowledgement). A scan that read those coins as unspent before the
/// competitor was mined may still be reading: it must not write them back (D155), so the
/// removal counts as a change of the coin list. Call it after the commit, under the store
/// guard the rows were deleted with.
fn coin_rows_removed_outside_a_scan(state: &AppState, store: &store::Store, deleted: usize) {
    if deleted == 0 {
        return;
    }
    if let Ok(vault_uuid) = store.vault_uuid() {
        state.coin_list.changed_outside_a_scan(&vault_uuid);
    }
}

/// The plan `plan_id` names right now ([`crate::prepare::PlanIdentity`]): its number and
/// its first transaction's id. A plan made after a reset or a redraw can have the number of
/// the plan before it, never its transactions' ids.
fn plan_identity(store: &store::Store, plan_id: i64) -> crate::prepare::PlanIdentity {
    let first_tx = store
        .conn()
        .query_row("SELECT min(id) FROM planned_txs WHERE plan_id = ?1", [plan_id], |r| r.get::<_, Option<i64>>(0))
        .ok()
        .flatten();
    crate::prepare::PlanIdentity { plan_id, first_tx }
}

/// The readout's rows for a batch, in the plan's order, and how many distinct source
/// descriptors they spend from (no network: the store's own rows).
fn batch_items(store: &store::Store, ids: &[i64]) -> ApiResult<(Vec<crate::prepare::BatchItem>, usize)> {
    use crate::prepare::{short_coins, source_label, BatchItem, ItemStatus};
    let mut items = Vec::with_capacity(ids.len());
    let mut descriptors = std::collections::HashSet::new();
    for &id in ids {
        let (seq, spec): (i64, String) = store.conn().query_row(
            "SELECT seq, spec FROM planned_txs WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let spec: serde_json::Value = serde_json::from_str(&spec).unwrap_or(serde_json::Value::Null);
        let inputs: Vec<&str> = spec["inputs"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default();
        let outputs = spec["outputs"].as_array().map(Vec::len).unwrap_or(0);
        let owner: Option<(Option<String>, String, u32, String)> = inputs.first().and_then(|op| {
            store.conn().query_row(
                "SELECT w.label, w.script_type, w.account, w.descriptor FROM utxos u JOIN wallets w ON w.id = u.wallet_id
                 WHERE u.outpoint = ?1",
                [op], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).ok()
        });
        let source = owner.map(|(name, st, account, descriptor)| {
            let label = source_label(name.as_deref(), &st, account, &descriptor);
            descriptors.insert(descriptor);
            label
        });
        items.push(BatchItem {
            id,
            seq,
            coin: short_coins(&inputs),
            inputs: inputs.len(),
            outputs,
            source,
            status: ItemStatus::Pending,
            reason: None,
            ms: None,
            scan: None,
            cause: None,
        });
    }
    Ok((items, descriptors.len()))
}

/// Change the batch `batch_id`'s progress record (a no-op once another batch replaced it).
fn batch_update(state: &AppState, batch_id: u64, f: impl FnOnce(&mut crate::prepare::BuildBatch)) {
    if let Ok(mut slot) = state.build_batch.lock() {
        if let Some(b) = slot.as_mut().filter(|b| b.batch_id == batch_id) {
            f(b);
        }
    }
}

/// Run the batch on its own task and publish its end: the answer for the waiting callers,
/// `finished_at` for the readout. A task that panicked still ends the batch (the slot is
/// never left "running"); a row it left `building` is recovered at the next vault open.
fn spawn_build_batch(state: Arc<AppState>, scope: BatchScope, batch_id: u64, done: tokio::sync::watch::Sender<crate::prepare::BatchAnswer>) {
    use crate::prepare::{ItemStatus, Phase};
    tokio::spawn(async move {
        let generation = scope.generation;
        let answer = match tokio::spawn(run_build_batch(state.clone(), scope, batch_id)).await {
            Ok(answer) => answer,
            Err(_) => {
                tracing::warn!("build_all: the batch task ended unexpectedly; unfinished transactions were not prepared");
                let reason = "the preparation stopped unexpectedly — press Prepare transactions again".to_string();
                let mut failed = Vec::new();
                batch_update(&state, batch_id, |b| {
                    for item in b.items.iter_mut().filter(|i| !i.status.finished()) {
                        item.status = ItemStatus::Failed;
                        item.reason = Some(reason.clone());
                        failed.push(serde_json::json!({"id": item.id, "error": reason}));
                    }
                    b.phase = Phase::Stopped { reason: reason.clone() };
                });
                serde_json::json!({"built": [], "skipped": [], "failed": failed, "count": 0})
            }
        };
        let mut answer = answer;
        batch_update(&state, batch_id, |b| {
            b.finished_at = Some(now_unix());
            b.elapsed_ms = Some(b.started.elapsed().as_millis() as u64);
            if !matches!(b.phase, Phase::Stopped { .. }) {
                b.phase = Phase::Done;
            }
            answer["batch"] = b.snapshot();
        });
        let _ = done.send(Some(Arc::new(answer)));
        // A batch that outlived its session (locked, switched, reopened) leaves no record:
        // its coin names and reasons belong to a vault that is no longer open. The callers
        // waiting on it already hold their answer.
        if state.generation() != generation {
            if let Ok(mut slot) = state.build_batch.lock() {
                if slot.as_ref().is_some_and(|b| b.batch_id == batch_id) {
                    *slot = None;
                }
            }
        }
    });
}

/// The batch itself (D121): the queued snapshot in plan order, each transaction through the
/// three build phases, each source descriptor scanned once ([`crate::prepare::ScanCache`]).
/// Returns the POST answer without the final progress record (its caller adds it).
async fn run_build_batch(state: Arc<AppState>, scope: BatchScope, batch_id: u64) -> serde_json::Value {
    use crate::prepare::{ItemStatus, Lookup, Phase, ScanCache, ScanUse};
    let items: Vec<crate::prepare::BatchItem> = state
        .build_batch
        .lock()
        .ok()
        .and_then(|slot| slot.as_ref().filter(|b| b.batch_id == batch_id).map(|b| b.items.clone()))
        .unwrap_or_default();
    let started = std::time::Instant::now();
    let mut cache = ScanCache::default();
    let (mut built, mut skipped, mut failed) = (Vec::new(), Vec::new(), Vec::new());
    let mut stopped = false;
    for (idx, item) in items.iter().enumerate() {
        let id = item.id;
        if state.check_generation(scope.generation).is_err() {
            stopped = true;
            break;
        }
        let preparing = Phase::Preparing { id, seq: item.seq, coin: item.coin.clone(), outputs: item.outputs };
        batch_update(&state, batch_id, |b| {
            b.items[idx].status = ItemStatus::Preparing;
            b.phase = preparing.clone();
        });
        let t_item = std::time::Instant::now();
        let mut scan_use = None;
        let result: Result<String, BuildError> = match build_claim(&state, id, Some(&scope)) {
            Err(e) => Err(e.into()),
            Ok(claim) => {
                let wallet = match cache.lookup(&claim.descriptor) {
                    Lookup::Ready(w) => {
                        scan_use = Some(ScanUse::Reused);
                        Ok(w)
                    }
                    Lookup::GaveUp(reason) => Err(reason),
                    Lookup::Scan => {
                        scan_use = Some(ScanUse::Ran);
                        let source = item.source.clone().unwrap_or_else(|| "of this transaction".to_string());
                        batch_update(&state, batch_id, |b| {
                            b.items[idx].status = ItemStatus::Scanning;
                            b.phase = Phase::Scanning { source, id, seq: item.seq };
                        });
                        let t_scan = std::time::Instant::now();
                        let (backend, network, descriptor) = (claim.backend.clone(), claim.network, claim.descriptor.clone());
                        let scanned = tokio::task::spawn_blocking(move || scan_source(backend, network, &descriptor))
                            .await
                            .unwrap_or_else(|e| Err(ApiError::internal(format!("scan task: {e}"))));
                        let scan_ms = t_scan.elapsed().as_millis() as u64;
                        let ok = scanned.is_ok();
                        // Counts, durations and the outcome only (M7): no account name, no outpoint.
                        tracing::info!(tx_id = id, ok, utxos = scanned.as_ref().map(|(_, n)| *n).unwrap_or(0), scan_ms, "build_all: scanned a source account");
                        batch_update(&state, batch_id, |b| {
                            b.scans += 1;
                            b.scan_ms += scan_ms;
                            b.items[idx].status = ItemStatus::Preparing;
                            b.phase = preparing.clone();
                        });
                        cache.record_scan(&claim.descriptor, scanned.map(|(w, _)| w).map_err(|e| e.message))
                    }
                };
                let t_build = std::time::Instant::now();
                let result: Result<String, BuildFail> = match wallet {
                    Err(reason) => Err(ApiError::internal(reason).into()),
                    Ok(mut wallet) => {
                        let spec = claim.spec.clone();
                        match tokio::task::spawn_blocking(move || {
                            let r = build_psbt_on(&mut wallet, id, &spec);
                            (wallet, r)
                        })
                        .await
                        {
                            Ok((wallet, r)) => {
                                cache.put_back(&claim.descriptor, wallet);
                                r
                            }
                            Err(e) => Err(ApiError::internal(format!("build task: {e}")).into()),
                        }
                    }
                };
                let build_ms = t_build.elapsed().as_millis() as u64;
                batch_update(&state, batch_id, |b| b.build_ms += build_ms);
                build_record(&state, &claim, result, Some(&scope))
            }
        };
        let ms = t_item.elapsed().as_millis() as u64;
        let (status, reason, cause) = match result {
            // The PSBT is in the vault now; the POST answer reads it from there.
            Ok(_) => {
                built.push(serde_json::json!({"id": id}));
                (ItemStatus::Built, None, None)
            }
            Err(BuildError { api: e, .. }) if e.status == axum::http::StatusCode::CONFLICT || e.status == axum::http::StatusCode::NOT_FOUND => {
                skipped.push(serde_json::json!({"id": id, "reason": e.message}));
                (ItemStatus::Skipped, Some(e.message), None)
            }
            Err(BuildError { api: e, cause }) => {
                let mut entry = serde_json::json!({"id": id, "error": e.message});
                if let Some(cause) = cause {
                    entry["cause"] = serde_json::json!(cause);
                }
                failed.push(entry);
                (ItemStatus::Failed, Some(e.message), cause)
            }
        };
        batch_update(&state, batch_id, |b| {
            let it = &mut b.items[idx];
            it.status = status;
            it.reason = reason;
            it.cause = cause;
            it.ms = Some(ms);
            it.scan = scan_use;
        });
    }
    if stopped {
        let reason = batch_vault_moved().message;
        batch_update(&state, batch_id, |b| {
            for item in b.items.iter_mut().filter(|i| !i.status.finished()) {
                item.status = ItemStatus::Skipped;
                item.reason = Some(reason.clone());
                skipped.push(serde_json::json!({"id": item.id, "reason": reason}));
            }
            b.phase = Phase::Stopped { reason: reason.clone() };
        });
    }
    let ms = started.elapsed().as_millis() as u64;
    let sources = items.iter().filter_map(|i| i.source.as_ref()).collect::<std::collections::HashSet<_>>().len();
    // The one audit row (F03): written only into the vault and session the batch ran in.
    if let Ok(store) = state.store_guard() {
        if state.check_generation(scope.generation).is_ok() && store.vault_uuid().ok().as_deref() == Some(scope.vault_uuid.as_str()) {
            log_event(&store, "tx.build_all", &format!(
                "built={} skipped={} failed={} scans={} ms={ms}", built.len(), skipped.len(), failed.len(), cache.scans));
        }
    }
    tracing::info!(built = built.len(), skipped = skipped.len(), failed = failed.len(), scans = cache.scans, sources, ms, stopped, "build_all: batch finished");
    let count = built.len();
    serde_json::json!({ "built": built, "skipped": skipped, "failed": failed, "count": count })
}

/// POST /txs/submit-batch — accept externally-signed results at once. Accepts a list of signed
/// results (PSBT or raw tx hex), each optionally `id|result` or just bare `result` — the tool
/// auto-matches each to its planned tx by the spent input outpoints (unique per tx). Validates
/// + records each as `signed` (does NOT broadcast — the scheduler broadcasts at each window).
pub async fn submit_batch(
    State(state): State<Arc<AppState>>,
    Json(req): Json<serde_json::Value>,
) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let engine = Engine::new(&store);
    let items = req["items"].as_array().cloned().unwrap_or_default();
    let mut ok = 0usize;
    let mut already = 0usize;
    let mut partial = 0usize;
    let mut results = Vec::new();
    for item in items {
        // Accept {id, result} or a bare string (auto-match). Strip an optional "id|" prefix.
        let raw = item["result"].as_str().unwrap_or("").trim().to_string();
        let raw = match raw.split_once('|') {
            Some((maybe_id, rest)) if maybe_id.trim().chars().all(|c| c.is_ascii_digit()) => rest.trim().to_string(),
            _ => raw,
        };
        // Decision #20 (D118): a multisig tx's line is combined with the signatures it
        // holds — partial lines are kept and counted, the k-th completes it.
        if let Some(id) = matched_multisig_tx(&store, &raw) {
            let st = engine.tx_state(id).map_err(ApiError::from)?;
            // "Already" is for a tx that is signed or further on — a queued, building or
            // failed one falls through to `submit_multisig_psbt`, whose refusal says what to
            // do; reporting it "already signed" would drop the user's cosigner signature
            // (review 2026-11-01).
            let past_signing = matches!(st,
                engine::TxState::Signed | engine::TxState::Broadcasting | engine::TxState::Confirming
                | engine::TxState::Confirmed);
            if past_signing {
                let txid: Option<String> = store.conn().query_row(
                    "SELECT txid FROM planned_txs WHERE id=?1", [id], |r| r.get(0)).ok().flatten();
                already += 1;
                results.push(serde_json::json!({
                    "line": raw, "ok": true, "id": id, "already": true,
                    "txid": format!("already {} (state {})", txid.unwrap_or_default(), st.db_str()),
                    "signatures": tx_multisig_signatures(&store, id),
                }));
                continue;
            }
            match submit_multisig_psbt(&store, &engine, id, &raw) {
                Ok(MultisigSubmit::Partial(sigs)) => {
                    partial += 1;
                    results.push(serde_json::json!({
                        "line": raw, "ok": true, "id": id, "already": false, "partial": true,
                        "txid": null, "signatures": sigs,
                    }));
                }
                Ok(MultisigSubmit::Signed { txid, sigs }) => {
                    ok += 1;
                    results.push(serde_json::json!({
                        "line": raw, "ok": true, "id": id, "already": false,
                        "txid": txid, "signatures": sigs,
                    }));
                }
                Err(e) => results.push(serde_json::json!({ "line": raw, "ok": false, "id": id, "error": e.message })),
            }
            continue;
        }
        // Auto-match by input outpoint. Per-line result so the UI can give immediate feedback
        // and clear exactly the lines that matched (vs. a bare summary count).
        match match_and_record(&store, &engine, &raw) {
            Ok((id, txid_or_status)) => {
                // match_and_record returns "already <txid> (state …)" for a re-submitted tx.
                let is_already = txid_or_status.starts_with("already ");
                if is_already {
                    already += 1;
                } else {
                    ok += 1;
                }
                results.push(serde_json::json!({
                    "line": raw, "ok": true, "id": id, "already": is_already,
                    "txid": txid_or_status,
                }));
            }
            Err(e) => {
                results.push(serde_json::json!({ "line": raw, "ok": false, "error": e }));
            }
        }
    }
    let partial_note = if partial > 0 { format!(" partial={partial}") } else { String::new() };
    log_event(&store, "tx.submit_batch", &format!("ok={ok} already={already} err={}{partial_note}", results.iter().filter(|r| r["ok"] == false).count()));
    let mut resp = serde_json::json!({
        "signed": ok, "already": already, "results": results,
    });
    if partial > 0 {
        resp["partially_signed"] = serde_json::json!(partial);
    }
    Ok(Json(resp))
}

/// The planned tx a batch line belongs to when that tx spends a MULTISIG coin (decision
/// #20), matched like [`match_and_record`] by the outpoints it spends — read from the
/// PSBT's unsigned transaction (a partial PSBT cannot be finalized to read them) or the
/// raw transaction. `None` for anything else, which then takes the single-sig path
/// unchanged.
fn matched_multisig_tx(store: &store::Store, submitted: &str) -> Option<i64> {
    let tx: bdk_wallet::bitcoin::Transaction = if is_hex_tx(submitted) {
        bdk_wallet::bitcoin::consensus::encode::deserialize_hex(submitted).ok()?
    } else {
        trezor::parse_psbt_base64(submitted).ok()?.unsigned_tx
    };
    let mut spent: Vec<String> = tx.input.iter().map(|i| i.previous_output.to_string()).collect();
    spent.sort();
    let mut stmt = store.conn().prepare("SELECT id, spec FROM planned_txs").ok()?;
    let rows: Vec<(i64, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .ok()?
        .filter_map(|r| r.ok())
        .collect();
    let id = rows.into_iter().find_map(|(id, spec)| {
        let v: serde_json::Value = serde_json::from_str(&spec).ok()?;
        let mut planned: Vec<String> =
            v["inputs"].as_array()?.iter().filter_map(|i| i.as_str().map(String::from)).collect();
        planned.sort();
        (planned == spent).then_some(id)
    })?;
    tx_multisig_signatures(store, id).map(|_| id)
}

/// Identify which planned tx a signed result belongs to (by its spent input outpoints), then
/// record it as signed. Returns (planned_tx_id, txid).
fn match_and_record(
    store: &store::Store,
    engine: &Engine,
    submitted: &str,
) -> std::result::Result<(i64, String), String> {
    // Decode to a transaction to read its input outpoints.
    let tx_bytes = if is_hex_tx(submitted) {
        hex::decode(submitted).map_err(|e| e.to_string())?
    } else {
        let psbt = signed_psbt_from_base64(submitted)?;
        let tx = psbt.extract_tx().map_err(|e| e.to_string())?;
        hex::decode(bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx)).map_err(|e| e.to_string())?
    };
    let tx: bdk_wallet::bitcoin::Transaction =
        bdk_wallet::bitcoin::consensus::encode::deserialize(&tx_bytes).map_err(|e| e.to_string())?;
    let in_outpoints: Vec<String> = tx.input.iter().map(|i| i.previous_output.to_string()).collect();

    // Find the planned tx whose inputs match (awaiting_signature = ready to record; already
    // signed/broadcasting/confirmed = idempotent no-op so a re-submit doesn't error).
    let mut stmt = store.conn().prepare(
        "SELECT id, state, txid FROM planned_txs").map_err(|e| e.to_string())?;
    let rows: Vec<(i64, String, Option<String>)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
    let mut specs = store.conn().prepare(
        "SELECT spec FROM planned_txs WHERE id=?1").map_err(|e| e.to_string())?;
    for (id, _state, existing_txid) in rows {
        let spec: String = specs.query_row([id], |r| r.get(0)).map_err(|e| e.to_string())?;
        let v: serde_json::Value = serde_json::from_str(&spec).unwrap_or(serde_json::json!({}));
        let planned_inputs: Vec<String> = v["inputs"].as_array().cloned().unwrap_or_default()
            .iter().filter_map(|i| i.as_str().map(String::from)).collect();
        let mut a = planned_inputs.clone(); a.sort();
        let mut b = in_outpoints.clone(); b.sort();
        if a != b {
            continue;
        }
        // Matched. If already past awaiting_signature, treat as already-recorded (idempotent).
        let st = engine.tx_state(id).map_err(|e| e.to_string())?;
        if st != engine::TxState::AwaitingSignature {
            let txid = existing_txid.unwrap_or_else(|| tx.compute_txid().to_string());
            return Ok((id, format!("already {txid} (state {})", st.db_str())));
        }
        // Fix B: inputs matching is necessary but NOT sufficient — outputs/locktime must
        // equal the planned PSBT too, or a tampered "signed" result (output swap) is
        // broadcast as part of the migration.
        let unsigned_psbt: String = store.conn().query_row(
            "SELECT psbt_base64 FROM psbts WHERE planned_tx_id=?1 AND kind='unsigned' ORDER BY id DESC LIMIT 1",
            [id], |r| r.get(0),
        ).map_err(|e| e.to_string())?;
        let signed_hex = bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx);
        check_signed_result(&unsigned_psbt, &signed_hex)
            .map_err(|e| format!("tx {id}: signed result does not match the plan — REJECTED: {e}"))?;
        let txid = record_signed_raw(engine, id, submitted)?;
        return Ok((id, txid));
    }
    Err(format!("no planned tx matches these inputs ({})", in_outpoints.join(",")))
}

/// Validate + record a signed result (PSBT base64 or raw tx hex) for a planned tx, moving it to
/// `signed`. Does not broadcast. Returns the txid.
fn record_signed_raw(
    engine: &Engine,
    id: i64,
    submitted: &str,
) -> std::result::Result<String, String> {
    let raw_hex = if is_hex_tx(submitted) {
        let bytes = hex::decode(submitted).map_err(|e| e.to_string())?;
        let tx: bdk_wallet::bitcoin::Transaction =
            bdk_wallet::bitcoin::consensus::encode::deserialize(&bytes).map_err(|e| e.to_string())?;
        if tx.input.iter().all(|i| i.witness.is_empty() && i.script_sig.is_empty()) {
            return Err("transaction has no signatures".into());
        }
        submitted.to_string()
    } else {
        let psbt = signed_psbt_from_base64(submitted)?;
        let tx = psbt.extract_tx().map_err(|e| e.to_string())?;
        bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx)
    };
    let tx: bdk_wallet::bitcoin::Transaction = bdk_wallet::bitcoin::consensus::encode::deserialize(
        &hex::decode(&raw_hex).map_err(|e| e.to_string())?,
    ).map_err(|e| e.to_string())?;
    let txid = tx.compute_txid().to_string();
    // Blob + txid + transition atomically (audit F3 / §7 notes 20+37) — no orphaned signed
    // blob on a refused transition, and the txid is persisted at sign time.
    let identity = engine.tx_identity(id).map_err(|e| e.to_string())?;
    engine.record_signed(id, &raw_hex, &txid, &identity, now_unix()).map_err(|e| e.to_string())?;
    Ok(txid)
}

/// POST /engine/tick — run one scheduler beat by hand (audit F6; post-remediation M4/M5).
///
/// The manual tick used to drain EVERY due tx over one Electrum session on one un-rotated
/// circuit — in the default configuration, since the scheduler was off by default — and,
/// after that fix, still ran the broadcast pass ALONE, so a `--tick-secs 0` migration could
/// never reach `confirmed`/`completed`. It is now exactly a beat, every phase of it: the
/// schedule is re-anchored first if it has fallen behind (spacing preserved, no jitter so
/// the click sends something), AT MOST ONE due tx goes out after an identity rotation when
/// a control port is configured, then the confirm pass (depth, reorgs, conflicts), the
/// re-broadcast step, the prunes and the completion verification run as they would on a
/// heartbeat. On mainnet a rotation failure holds the send and this route answers 409 with
/// the reason; a click within one heartbeat interval of the previous send (by any caller),
/// or while another pass is running, answers 409 "wait N s" — one broadcast per interval,
/// whoever asks. The response says how many more are due, when the next window opens,
/// what the confirm pass did, and warns instead of inviting a click-storm.
///
/// P2.2/P2.3: delegates to the scheduler's beat on a blocking thread — due list read under
/// a short lock, network I/O with NO store lock held, results written back under a short
/// lock. The store mutex is never held across network I/O.
pub async fn engine_tick(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let now = now_unix();
    let plan_id = {
        let store = state.store_guard()?;
        latest_plan_id(&store).ok_or_else(|| ApiError::not_found("no plan"))?
    };
    let st = state.clone();
    let out = tokio::task::spawn_blocking(move || crate::scheduler::manual_beat(&st))
        .await
        .map_err(|e| ApiError::internal(format!("tick task: {e}")))?
        .map_err(ApiError::internal)?;
    if let Some(b) = &out.broadcast {
        if b.held || b.paced.is_some() {
            // D92: a click that was refused is in the trail too, with the reason.
            let store = state.store_guard()?;
            log_event(&store, "engine.tick_refused", &format!(
                "due={} reason={} — nothing sent: {}",
                b.deferred, if b.held { "rotation_failed" } else { "paced" }, b.circuit_note));
            return Err(ApiError::conflict(b.circuit_note.clone()));
        }
    }
    let summary = out.broadcast.unwrap_or_default();

    let (expired, next_window_opens_at, started) = {
        let store = state.store_guard()?;
        let engine = Engine::new(&store);
        let expired = engine.expired_signed(plan_id, now_unix())?;
        let started = engine.plan_started(plan_id)?;
        // The NEXT window: strictly after now, so a click reports what is still to come
        // (an open window this tick did not send is "due", not "next").
        let next: Option<i64> = if started {
            store
                .conn()
                .query_row(
                    &format!("SELECT MIN(not_before) FROM planned_txs
                     WHERE plan_id = ?1 AND state = 'signed' AND not_before > ?2{}", not_stopped_sql(&store)),
                    rusqlite::params![plan_id, now as i64],
                    |r| r.get(0),
                )
                .ok()
                .flatten()
        } else {
            None
        };
        (expired, next, started)
    };
    if !summary.broadcasted.is_empty() {
        let store = state.store_guard()?;
        log_event(&store, "engine.tick", &format!(
            "broadcasted={} deferred={} rotated={} circuit=\"{}\"",
            summary.broadcasted.len(), summary.deferred, summary.rotated, summary.circuit_note));
    }
    let mut warnings: Vec<String> = Vec::new();
    if out.paused {
        warnings.push("the engine is paused — nothing is sent or confirmed while paused".into());
    }
    if !started {
        warnings.push(
            "the migration has not been started — its windows are placeholders until you press \
             Start (after every transaction is signed); nothing is sent before that".into());
    }
    if summary.deferred > 0 {
        warnings.push(format!(
            "{} more transaction(s) are due; this tick sent one. Each click sends ONE — the \
             spacing between broadcasts is the privacy mechanism, so wait for the next window \
             instead of clicking again",
            summary.deferred));
    }
    let rotation = state.last_rotation();
    if matches!(state.network(), wallet::Network::Bitcoin)
        && !summary.broadcasted.is_empty()
        && rotation.as_ref().map(|r| !r.configured).unwrap_or(false)
    {
        warnings.push(
            "identity rotation is OFF: this broadcast opened its own Tor circuit (stream \
             isolation) but no NEWNYM was signalled — start with --tor-control to rotate the \
             exit as well".into());
    }
    for p in &out.problems {
        warnings.push(format!("a beat phase failed and will be retried on the next tick/beat: {p}"));
    }
    let confirm = out.confirm.unwrap_or_default();
    if confirm.contested > 0 {
        warnings.push(format!(
            "{} broadcast transaction(s) contested — a competing unconfirmed spend of their input \
             is visible in the server's mempool alongside ours; nothing changed (ours can still \
             win; a mined competitor turns the row conflicted) — see Activity: tx.contested",
            confirm.contested));
    }
    let circuit_note = if out.paused && summary.circuit_note.is_empty() {
        "engine is paused".to_string()
    } else if !started && summary.circuit_note.is_empty() {
        "not started".to_string()
    } else if summary.circuit_note.is_empty() {
        "nothing due".to_string()
    } else {
        summary.circuit_note.clone()
    };
    Ok(Json(serde_json::json!({
        "broadcasted": summary.broadcasted,
        "expired_signed": expired,
        "strikes": summary.strikes.iter().map(|(id, n, e)| format!("tx {id}: strike {n} ({e})")).collect::<Vec<_>>(),
        "marked_failed": summary.marked_failed,
        "deferred": summary.deferred,
        "rotated": summary.rotated,
        "circuit_note": circuit_note,
        "reanchored": out.catch_up.as_ref().map(|c| c.shifted).unwrap_or(0),
        "next_window_opens_at": next_window_opens_at,
        "paused": out.paused,
        // M5: the rest of the beat, so a scheduler-off migration can see it progress.
        "confirm_pass": {
            "confirmed": confirm.confirmed,
            "confirming": confirm.confirming,
            "reorged": confirm.reorged,
            "conflicted": confirm.conflicted,
            "skipped": confirm.skipped,
            "contested": confirm.contested,
        },
        "verification": out.verification,
        "warnings": warnings,
    })))
}

// ---------- chain: node + Tor status ----------

/// Query for `GET /api/chain/status`.
#[derive(Deserialize, Default)]
pub struct ChainStatusQuery {
    /// `false` = report configuration + the LAST recorded proof/rotation state without any
    /// network I/O (the UI's periodic status line). Default `true` runs both probes.
    pub probe: Option<bool>,
    /// With `probe=true`: `false` skips the Tor proof (the one probe that dials a third
    /// party, check.torproject.org) and runs only the Electrum probes — node and, when
    /// split, the broadcast server. For a periodic health check (StartOS) that must never
    /// make external calls (spec §2). Default `true`.
    pub tor_proof: Option<bool>,
    /// With `probe=true` and a pool: `true` probes EVERY pool server (the Connect step's
    /// "Save & test"); default `false` probes only the one the next send would try.
    pub pool: Option<bool>,
    /// With `probe=true` and a pool: `false` contacts NO pool server at all — the send side
    /// is reported from configuration and the last recorded health only (D94). For a
    /// periodic health check (StartOS, every 60 s): a probe of "only the next server" each
    /// minute is still about 1 440 contacts a day with servers the user does not run, and
    /// an app that is waiting for a window has nothing to say to them. Default `true`.
    pub send_probe: Option<bool>,
    /// An id the page made up for its own test. With `probe=true`, the probes of a request
    /// that carries one write their progress as each finishes, for
    /// `GET /chain/status/progress` to read back. A request without one writes nothing.
    pub test: Option<String>,
}

/// GET /api/chain/status — the current transport, electrum URL, a live Tor proof, and a live
/// electrum server probe.
///
/// Both probes are **on-demand** — they run when this endpoint is called with the default
/// `probe=true` (UI init, saving a node, the "Test connection" button), never on a background
/// poll (spec §2); `?probe=false` answers from state alone so the UI can show rotation and
/// verification status continuously without external calls. The Tor proof opens one SOCKS5
/// connection to check.torproject.org; the electrum probe talks only to the
/// already-configured server and goes past TCP to a real RPC ping + genesis-hash network
/// check — a bare TCP connect looks "up" even when only a port-forward is alive.
///
/// Honesty (audit §7 notes 54/55/56): `transport_verified` is true ONLY when a probe since the
/// last transport change proved the SOCKS route exits over Tor — a configured `:9050` is an
/// assumption, and the label says "unverified" until then. `rotation` reports whether a
/// control port is configured, the last attempt's outcome (from the broadcast paths, no
/// network here), whether broadcasts are currently HELD by a failure, and — when the probe
/// ran with a control port — whether the SOCKS endpoint even belongs to that Tor.
///
/// Before a server is chosen (`server_chosen: false`, the Docker version only) there is no
/// connection to test: the page's own test (`test=<id>`) contacts nothing. Another caller that
/// asks for the Tor proof still gets it, since that needs no server.
pub async fn chain_status(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ChainStatusQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let electrum_url = state.electrum_url();
    let chosen = electrum_url.is_some();
    let backend = if chosen { state.chain_backend()? } else { state.route_without_server() };
    let cs = state.chain_settings();
    let network = state.network();
    // D60/D62: the broadcast backends are the node unless a pool is configured; then Tor
    // backends to the pool servers, the first being the one the next send tries — and the
    // one whose Tor route the proof must cover.
    let split = state.broadcast_split();
    let broadcast_backends = if chosen { state.broadcast_backends()? } else { vec![backend.clone()] };
    let broadcast_backend = broadcast_backends[0].clone();
    if let Some(id) = q.test.as_deref() {
        crate::connection_test::check_id(id).map_err(|e| ApiError::bad_request(e.to_string()))?;
    }
    let (electrum, broadcast_electrum, pool_probes) = if !chosen {
        if q.probe.unwrap_or(true) && q.tor_proof.unwrap_or(true) && q.test.is_none() {
            let route = backend.clone();
            let proof = tokio::task::spawn_blocking(move || chain::probe_tor(&route))
                .await
                .map_err(|e| ApiError::internal(format!("probe join: {e}")))?;
            state.record_tor_proof(proof);
        }
        (None, None, Vec::new())
    } else if q.probe.unwrap_or(true) {
        // The probes do real network I/O (blocking); run them off the async executor, in
        // parallel — each can take up to its own timeout.
        let tor_backend = if split { broadcast_backend.clone() } else { backend.clone() };
        let electrum_backend = backend.clone();
        let want_tor_proof = q.tor_proof.unwrap_or(true);
        // The pool probes: every server (Save & test), just the next one, or — for a
        // periodic caller (`send_probe=false`, D94) — none; in parallel, each bounded by the
        // probe timeout.
        let probe_all = q.pool.unwrap_or(false);
        let probe_sends = split && q.send_probe.unwrap_or(true);
        let targets: Vec<chain::ChainBackend> = match (probe_sends, probe_all) {
            (false, _) => Vec::new(),
            (true, true) => broadcast_backends.clone(),
            (true, false) => vec![broadcast_backend.clone()],
        };
        // The page's own test (it sent an id) records each check as it finishes; any other
        // caller, and a vault behind a locked screen, records nothing. The record is marked
        // finished when the last probe and this request have let go of it.
        let progress = q.test.as_deref().filter(|_| state.is_unlocked() && !state.is_screen_locked()).map(|id| {
            let asked: Vec<String> = targets.iter().map(|b| b.electrum_url().to_string()).collect();
            state.connection_test.begin(id, want_tor_proof && tor_backend.socks5().is_some(), &asked)
        });
        let tor_progress = progress.clone();
        let tor_task = want_tor_proof.then(|| tokio::task::spawn_blocking(move || {
            let proof = chain::probe_tor(&tor_backend);
            if let Some(p) = &tor_progress { p.tor_done(&proof); }
            proof
        }));
        let read_progress = progress.clone();
        let electrum_task = tokio::task::spawn_blocking(move || {
            let probe = chain::probe_electrum(&electrum_backend, network);
            if let Some(p) = &read_progress { p.read_done(&probe); }
            probe
        });
        let pool_tasks: Vec<(String, tokio::task::JoinHandle<chain::ElectrumProbe>)> = if probe_sends {
            // In waves, like the directory check (D117): a whole 64-server pool opened at once
            // strains the user's Tor, healthy servers time out and get marked unhealthy.
            let wave = Arc::new(tokio::sync::Semaphore::new(DIRECTORY_PROBE_CONCURRENCY));
            let rt = tokio::runtime::Handle::current();
            targets.into_iter().enumerate().map(|(i, b)| {
                let url = b.electrum_url().to_string();
                let (wave, rt, progress) = (wave.clone(), rt.clone(), progress.clone());
                (url, tokio::task::spawn_blocking(move || {
                    let _turn = rt.block_on(wave.acquire_owned());
                    if let Some(p) = &progress { p.server_asking(i); }
                    let probe = chain::probe_electrum(&b, network);
                    if let Some(p) = &progress { p.server_done(i, &probe); }
                    probe
                }))
            }).collect()
        } else {
            Vec::new()
        };
        let proof = match tor_task {
            Some(t) => Some(t.await.map_err(|e| ApiError::internal(format!("probe join: {e}")))?),
            None => None,
        };
        let electrum = electrum_task
            .await
            .map_err(|e| ApiError::internal(format!("probe join: {e}")))?;
        let mut pool_probes: Vec<serde_json::Value> = Vec::with_capacity(pool_tasks.len());
        let mut ok_count = 0usize;
        let mut first: Option<chain::ElectrumProbe> = None;
        for (url, task) in pool_tasks {
            let p = task.await.map_err(|e| ApiError::internal(format!("probe join: {e}")))?;
            // The same bar as the Connect step's directory (`ElectrumProbe::usable`): a
            // server counts only once its genesis header proved it is on this network.
            state.record_pool_health(&url, p.usable());
            if p.usable() { ok_count += 1; }
            pool_probes.push(serde_json::json!({
                "url": url, "ok": p.ok, "detail": p.detail, "tip_height": p.tip_height, "genesis_ok": p.genesis_ok,
            }));
            if first.is_none() { first = Some(p); }
        }
        // The summary a caller reads as "can sends go out": any pool server answering.
        // `None` when the pool was not probed — unknown is not reported as a failure.
        let broadcast_electrum = if probe_sends {
            let total = pool_probes.len();
            Some(chain::ElectrumProbe {
                ok: ok_count > 0,
                detail: if probe_all {
                    format!("{ok_count} of {total} pool server{} responding", if total == 1 { "" } else { "s" })
                } else {
                    first.as_ref().map(|p| p.detail.clone()).unwrap_or_default()
                },
                server_version: None,
                tip_height: first.as_ref().and_then(|p| p.tip_height),
                genesis_ok: first.as_ref().and_then(|p| p.genesis_ok),
            })
        } else {
            None
        };
        // D93: a connection test is in the trail with what it found — when Tor was last
        // proven, and whether reads and sends answered, is part of what a run is judged
        // by. Written when the outcome CHANGES, never per test: the StartOS health check
        // runs this same test every minute.
        if let Ok(store) = state.store_guard() {
            state.persist_pool_memory(&store);
            let tor = proof.as_ref().map(|p| if p.verified { "verified" } else { "not_verified" });
            // Sends go through the node without a pool; with one, they were probed or not.
            let sends_ok = match (&broadcast_electrum, split) {
                (Some(b), _) => Some(b.ok),
                (None, false) => Some(electrum.ok),
                (None, true) => None,
            };
            if state.trail_probe_changed(electrum.ok, sends_ok, tor) {
                let sends = match (&broadcast_electrum, split) {
                    (Some(_), _) => format!("{}/{}", pool_probes.iter().filter(|p| p["ok"] == true).count(), pool_probes.len()),
                    (None, false) => "node".to_string(),
                    (None, true) => "not_checked".to_string(),
                };
                log_event(&store, "chain.probe", &format!(
                    "reads={} sends_answering={sends} tor={} — {}{} (written when the outcome of a connection test changes, not for every test)",
                    if electrum.ok { "ok" } else { "failed" },
                    tor.unwrap_or("not_checked"),
                    electrum.detail,
                    proof.as_ref().map(|p| format!(" · {}", p.detail)).unwrap_or_default()));
            }
        }
        if let Some(proof) = proof {
            state.record_tor_proof(proof);
        }
        (Some(electrum), broadcast_electrum, pool_probes)
    } else {
        (None, None, Vec::new())
    };
    let proof = state.tor_proof();
    let verified = state.tor_verified();
    let is_tor = backend.socks5().is_some();
    let transport_label = match (is_tor, verified) {
        (true, true) => "tor (verified)".to_string(),
        (true, false) => "tor (unverified)".to_string(),
        (false, _) => backend.transport_label().to_string(),
    };
    let control = broadcast_backend.control();
    let last_rotation = state.last_rotation();
    let broadcast_is_tor = broadcast_backend.socks5().is_some();
    Ok(Json(serde_json::json!({
        "network": format!("{:?}", network),
        "electrum_url": electrum_url,
        // False only in the Docker version, until a server is saved or `--electrum` names one.
        "server_chosen": chosen,
        // `--startos`: the app runs as a StartOS service; the page does not infer it.
        "startos": state.startos().is_some(),
        // `--docker`: the app runs as the Docker version; the page does not infer it either.
        "docker": state.is_docker(),
        // The box's node at its boot address, for a vault that saved another port of the same
        // host; null otherwise. Nothing changes until the page saves it (`POST /chain/node`).
        "offered_node": state.offered_node(),
        // D60: where SENDS go. `split` = a separate broadcast server over Tor; reads stay on
        // the node. `isolated` = every broadcast connection gets its own Tor circuit (SOCKS
        // stream isolation), with or without NEWNYM.
        "broadcast": {
            "split": split,
            // Does the vault hold this route itself, or is it the boot default? Vault setup
            // selects a saved route after a refresh, and nothing for a vault without one.
            "saved": state.send_route_saved(),
            // The server the NEXT send would try first (a fresh order each time).
            "electrum_url": if split && chosen { Some(broadcast_backend.electrum_url().to_string()) } else { None },
            "pool": state.broadcast_pool(),
            "last_server": state.last_broadcast_server(),
            "servers": pool_probes,
            // What each server last did (probe or real send): url → {ok, at}. The send order
            // tries servers that answered first.
            "health": state.pool_health().into_iter().map(|(u, (ok, at))| (u, serde_json::json!({"ok": ok, "at": at}))).collect::<serde_json::Map<String, serde_json::Value>>(),
            "transport": broadcast_backend.transport_label(),
            "transport_label": match (broadcast_is_tor, verified) {
                (true, true) => "tor (verified)",
                (true, false) => "tor (unverified)",
                (false, _) => broadcast_backend.transport_label(),
            },
            "isolated": broadcast_is_tor,
            // D119: sends go through the own node, declared to use Core's private broadcast.
            "private_broadcast": state.node_private_broadcast(),
            "electrum": broadcast_electrum,
        },
        "tor_enabled": state.use_tor(),
        // D58: the node is a trusted local node (private IP, direct, no Tor) — the StartOS
        // same-box electrs. Reported so the UI can label the transport honestly.
        "electrum_local": matches!(backend, chain::ChainBackend::Local { .. }),
        "transport": backend.transport_label(),
        "transport_label": transport_label,
        "transport_verified": verified,
        "proof_at": proof.as_ref().map(|p| p.at),
        "ack_set": cs.clearnet_ack,
        "proof": proof.as_ref().map(|p| &p.proof),
        "electrum": electrum,
        "rotation": {
            "configured": control.is_some(),
            "control_addr": control.map(|c| c.control_addr.clone()),
            "auth": cs.tor_auth_kind,
            // What a rotation FAILURE does to a broadcast on this network.
            "policy": if matches!(network, wallet::Network::Bitcoin) { "hold" } else { "proceed-unrotated" },
            "held": last_rotation.as_ref().map(|r| r.held).unwrap_or(false),
            "last": last_rotation,
            "socks_owned_by_control": proof.as_ref().and_then(|p| p.proof.socks_owned_by_control),
        },
    })))
}

/// Query for `GET /api/chain/status/progress`.
#[derive(Deserialize)]
pub struct ChainStatusProgressQuery {
    /// The id the page gave its test (`GET /chain/status?test=<id>`).
    pub test: String,
}

/// GET /chain/status/progress?test=<id> — the page's connection test as it runs: the read
/// server, the Tor route and each sending server, each written as its probe finishes. After
/// the test, its results stay until the next test or a lock. Any other id, or none on
/// record, answers `running: false` with empty parts. No network I/O: the page polls this
/// while its status request is out. It adds no data the status response does not carry.
pub async fn chain_status_progress(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ChainStatusProgressQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    // A vault must be open: the record belongs to its session.
    state.store_guard()?;
    Ok(Json(state.connection_test.report(&q.test)))
}

/// Optional body for `POST /api/chain/detect`.
#[derive(Deserialize, Default)]
pub struct ChainDetectReq {
    pub host_hint: Option<String>,
}

/// POST /api/chain/detect — explicit, user-triggered local/LAN node probe.
/// Never called automatically on boot or vault open; enforces post-DNS private/loopback
/// filtering before any socket connect, sends zero wallet data, and never mutates saved
/// vault settings.
pub async fn chain_detect(
    State(state): State<Arc<AppState>>,
    body: Option<Json<ChainDetectReq>>,
) -> ApiResult<Json<crate::detect::DetectReport>> {
    // Require an unlocked vault, releasing the store guard before any network I/O.
    {
        let _store = state.store_guard()?;
    }
    let cs = state.chain_settings();
    let host_hint = body.and_then(|Json(req)| req.host_hint);
    let report = crate::detect::detect_local_nodes(&crate::detect::DetectConfig {
        network: state.network(),
        electrum_local: cs.electrum_local,
        electrum_url: cs.electrum_url,
        offered_url: state.offered_node().map(|o| o.electrum_url),
        host_hint,
        timeout: crate::detect::DEFAULT_PROBE_TIMEOUT,
        startos: state.startos(),
        place: state.place(),
    })
    .await;
    Ok(Json(report))
}

/// POST body for /api/chain/node.
#[derive(Deserialize)]
pub struct SetNodeReq {
    pub electrum_url: String,
    /// Use Tor (SOCKS5) to reach the node. Default true.
    pub tor_enabled: Option<bool>,
    /// Explicit "I understand clearnet is not private" — required when tor_enabled=false on
    /// mainnet.
    pub clearnet_ack: Option<bool>,
    /// The server is a trusted **local node** on this device / private network (D58): direct
    /// connection, Tor off, no clearnet ack. Refused unless the URL's host is a private-range
    /// IP literal or an accepted name (`chain::check_local_electrum_url`). Default false.
    pub local: Option<bool>,
    /// D60: a single **broadcast server** (kept for compatibility: a one-entry pool). `""`
    /// clears the pool; absent leaves it.
    pub broadcast_electrum_url: Option<String>,
    /// D62: the **broadcast pool** — public Electrum servers reached over Tor for
    /// `transaction.broadcast` only, a different one per send (`chain::parse_pool`: tcp/ssl,
    /// never a private IP, on mainnet `.onion` only — R7a, at most `MAX_POOL`). `[]` clears
    /// it; absent leaves it. Wins over `broadcast_electrum_url` when both are given.
    pub broadcast_electrum_urls: Option<Vec<String>>,
    /// D119: the user declares their own node sends with Bitcoin Core's private broadcast
    /// (31.1+). Kept only with `local` and an empty pool (sends through the node); absent
    /// leaves it, `false` clears it.
    pub node_private_broadcast: Option<bool>,
}

/// POST /api/chain/node — set a custom electrum node (and Tor on/off), persisted in the vault.
///
/// Validation: URL must be `tcp://` or `ssl://`. On mainnet, `tor_enabled=false` requires
/// `clearnet_ack=true` — the same gate `ChainBackend::direct_mainnet_acknowledged` enforces;
/// rejecting here gives the user a clean error instead of a later connect failure. `local=true`
/// is the one exception: it forces Tor off, needs no ack, and is accepted only for a
/// private-range IP host (the same structural check the backend runs). On success:
/// persists to the vault's (encrypted) settings, updates live state, logs `chain.node_changed`.
pub async fn set_chain_node(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SetNodeReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let url = req.electrum_url.trim();
    if !(url.starts_with("tcp://") || url.starts_with("ssl://")) {
        return Err(ApiError::bad_request(
            "electrum URL must start with tcp:// or ssl:// (e.g. ssl://your.node:50002)",
        ));
    }
    if url.len() > 200 || url.chars().any(|c| c.is_whitespace()) {
        return Err(ApiError::bad_request("electrum URL looks malformed"));
    }
    // HTML/JS metacharacters have no business in a host:port URL — reject them outright so
    // the value can never break out of an attribute when the UI renders it (belt to escaping).
    if url.chars().any(|c| matches!(c, '<' | '>' | '"' | '\'' | '`' | '=')) {
        return Err(ApiError::bad_request("electrum URL contains characters that are never valid in a URL"));
    }
    let local = req.local.unwrap_or(false);
    // In the Docker version a loopback address is the container's own, over any transport.
    chain::check_node_place(url, state.place()).map_err(|e| ApiError::bad_request(e.to_string()))?;
    // A local node is direct by definition: Tor off, no ack — but ONLY for a private-IP
    // literal. A public or named host under `local` is a 400, never a silent clearnet save.
    if local {
        chain::check_local_electrum_url(url, state.place()).map_err(|e| ApiError::bad_request(e.to_string()))?;
    }
    let tor_enabled = if local { false } else { req.tor_enabled.unwrap_or(true) };
    let ack = if local { false } else { req.clearnet_ack.unwrap_or(false) };

    // Mainnet clearnet rule: Tor off requires the explicit ack (same gate as the backend).
    if !local && !tor_enabled && matches!(state.network(), wallet::Network::Bitcoin) && !ack {
        return Err(ApiError::bad_request(
            "clearnet on mainnet requires checking 'I understand clearnet is not private'",
        ));
    }

    // D60/D62: the broadcast pool. Each URL: tcp/ssl, no metacharacters, a PUBLIC host — and
    // on mainnet a .onion (R7a: a clearnet target hands the signed tx to a Tor exit);
    // `[]`/"" = switch it off for this vault (persisted as `[]`, which beats a boot flag).
    let pool_text: Option<String> = match (&req.broadcast_electrum_urls, req.broadcast_electrum_url.as_deref()) {
        (Some(list), _) => Some(list.join("\n")),
        (None, Some(one)) => Some(one.to_string()),
        (None, None) => None,
    };
    let broadcast: Vec<String> = match pool_text {
        None => state.broadcast_pool(),
        Some(text) => {
            if text.contains("http://") || text.contains("https://") {
                return Err(ApiError::bad_request(
                    "broadcast server URLs must start with tcp:// or ssl:// (e.g. ssl://….onion:50002)",
                ));
            }
            chain::parse_pool(&text, state.network()).map_err(|e| ApiError::bad_request(e.to_string()))?
        }
    };

    // D119: the private-broadcast declaration describes sends THROUGH the own node — kept
    // only while that is where sends go, so it never outlives the route it describes. A save
    // that leaves the field out keeps it only for the same node: it was declared about that
    // node's Bitcoin Core, not about whichever node the URL points at next.
    let private_broadcast = local
        && broadcast.is_empty()
        && req.node_private_broadcast.unwrap_or_else(|| {
            let cs = state.chain_settings();
            cs.node_private_broadcast && cs.electrum_url.as_deref() == Some(url)
        });

    // Persist to the vault + update live state. The keys are always written together so
    // a persisted URL never carries a stale local flag from an earlier save (see
    // `AppState::load_chain_settings`).
    let store = state.store_guard()?;
    store.set_setting(crate::state::setting_keys::ELECTRUM_URL, url)?;
    store.set_setting(crate::state::setting_keys::TOR_ENABLED, &tor_enabled.to_string())?;
    store.set_setting(crate::state::setting_keys::CLEARNET_ACK, &ack.to_string())?;
    store.set_setting(crate::state::setting_keys::ELECTRUM_LOCAL, &local.to_string())?;
    store.set_setting(
        crate::state::setting_keys::BROADCAST_POOL,
        &serde_json::to_string(&broadcast).unwrap_or_else(|_| "[]".into()),
    )?;
    store.set_setting(crate::state::setting_keys::NODE_PRIVATE_BROADCAST, &private_broadcast.to_string())?;
    let mut cs = state.chain_settings();
    cs.electrum_url = Some(url.to_string());
    cs.tor_enabled = Some(tor_enabled);
    cs.clearnet_ack = ack;
    cs.electrum_local = local;
    cs.broadcast_pool = broadcast.clone();
    cs.node_private_broadcast = private_broadcast;
    state.set_chain_settings(cs);

    log_event(
        &store,
        "chain.node_changed",
        &format!(
            "url={url} tor={tor_enabled} ack={ack} local={local} broadcast={}",
            if !broadcast.is_empty() { format!("pool of {}", broadcast.len()) }
            else if private_broadcast { "node private_broadcast=declared".to_string() }
            else { "node".to_string() }
        ),
    );
    drop(store);
    Ok(Json(serde_json::json!({
        "ok": true,
        "electrum_url": url,
        "tor_enabled": tor_enabled,
        "electrum_local": local,
        "transport": state.chain_backend()?.transport_label(),
        // D60/D62: where sends go now.
        "broadcast_electrum_url": broadcast.first().cloned(),
        "broadcast_pool": broadcast,
        "node_private_broadcast": private_broadcast,
        "broadcast_transport": state.broadcast_backend()?.transport_label(),
    })))
}

#[derive(Deserialize, Default)]
pub struct PoolDefaultsQuery {
    /// Browse another chain's public directory without changing the app or vault network.
    pub network: Option<String>,
    /// Explicit opt-in only: check the bundled endpoints over Tor, never wallet histories.
    pub probe: Option<bool>,
}

#[derive(Deserialize)]
pub struct ExplorerSettingReq {
    /// `https://host[:port]/` of the user's own explorer; empty string clears the setting.
    pub explorer_base: String,
}

/// The explorer base a vault may link to (D88). Links reveal the clicked address/txid to
/// whoever runs the explorer, so only something the user plausibly owns is accepted: a
/// private-range IP literal, loopback, `localhost`, a `.local` LAN name or a `.onion`.
/// A public explorer is refused — that is exactly the lookup the migration's privacy
/// model exists to avoid. Returns the normalised base (trailing slash) or `None` to clear.
fn check_explorer_base(raw: &str) -> ApiResult<Option<String>> {
    let url = raw.trim();
    if url.is_empty() {
        return Ok(None);
    }
    if url.len() > 200 || url.chars().any(|c| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`')) {
        return Err(ApiError::bad_request("explorer URL looks malformed"));
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| ApiError::bad_request("explorer URL must start with http:// or https:// (e.g. https://192.168.1.10:4080/)"))?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || rest.contains('?') || rest.contains('#') {
        return Err(ApiError::bad_request("explorer URL must be just scheme://host[:port]/ — no credentials, query or fragment"));
    }
    if rest.trim_end_matches('/').contains('/') {
        return Err(ApiError::bad_request("explorer URL must be the instance root (https://host[:port]/), not a page inside it"));
    }
    // host[:port], with a bracketed IPv6 literal allowed. The host read here must be the host
    // a browser reads: nothing may follow a bracketed literal but `:port`, and a bare host
    // holds only letters, digits, `.` and `-` (a browser takes `\` for `/`).
    let malformed = || ApiError::bad_request("explorer URL must be just scheme://host[:port]/ with a plain host name or IP address");
    let port_ok = |p: &str| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit());
    let host = if let Some(h) = authority.strip_prefix('[') {
        let (inside, after) = h.split_once(']').ok_or_else(malformed)?;
        if !(after.is_empty() || after.strip_prefix(':').is_some_and(port_ok)) || inside.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(malformed());
        }
        inside
    } else {
        let (h, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if h.is_empty() || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') || port.is_some_and(|p| !port_ok(p)) {
            return Err(malformed());
        }
        h
    };
    let lower = host.to_ascii_lowercase();
    let own = lower == "localhost"
        || lower.ends_with(".local")
        || lower.ends_with(".onion")
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| {
            // A bracketed literal for IPv6, or the local rule cannot read it (it never could:
            // a private IPv6 explorer was refused until the audit of 2026-12-18).
            let url = if ip.is_ipv6() { format!("tcp://[{ip}]:1") } else { format!("tcp://{ip}:1") };
            chain::check_local_electrum_url(&url, chain::Place::Elsewhere).is_ok()
        });
    if !own {
        return Err(ApiError::bad_request(format!(
            "'{host}' is not your own explorer: use a private IP (10/8, 172.16/12, 192.168/16), localhost, a .local LAN name \
             or a .onion — a public explorer learns every address and transaction you click"
        )));
    }
    Ok(Some(format!("{}/", url.trim_end_matches('/'))))
}

/// `--startos-mempool-link`: the address a browser opens for the StartOS Mempool. The same
/// rule as a saved explorer ([`check_explorer_base`]); returns the normalised base.
pub fn check_startos_mempool_link(raw: &str) -> Result<String, String> {
    check_explorer_base(raw)
        .map_err(|e| e.message)?
        .ok_or_else(|| "the address is empty".to_string())
}

/// GET /settings/explorer — the vault's explorer base, or null (no links).
pub async fn get_explorer_setting(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let base = store.get_setting(crate::state::setting_keys::EXPLORER_BASE)?.filter(|s| !s.is_empty());
    Ok(Json(serde_json::json!({ "explorer_base": base })))
}

/// POST /settings/explorer — set or clear it (empty string = clear). Validated by
/// [`check_explorer_base`]; persisted in the vault like the node settings.
pub async fn set_explorer_setting(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ExplorerSettingReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let base = check_explorer_base(&req.explorer_base)?;
    let store = state.store_guard()?;
    store.set_setting(crate::state::setting_keys::EXPLORER_BASE, base.as_deref().unwrap_or(""))?;
    log_event(&store, "ui.explorer_changed", if base.is_some() { "set" } else { "cleared" });
    Ok(Json(serde_json::json!({ "explorer_base": base })))
}

#[derive(Deserialize)]
pub struct OnboardingSettingReq {
    pub completed: bool,
}

fn vault_onboarding_completed(store: &store::Store) -> ApiResult<bool> {
    if let Some(raw) = store.get_setting(crate::state::setting_keys::ONBOARDING_COMPLETED)? {
        if raw == "1" || raw.eq_ignore_ascii_case("true") {
            return Ok(true);
        }
    }
    let has_wallet_or_plan: bool = store.conn().query_row(
        "SELECT EXISTS(SELECT 1 FROM wallets) OR EXISTS(SELECT 1 FROM plans)",
        [],
        |r| r.get(0),
    )?;
    Ok(has_wallet_or_plan)
}

/// GET /settings/onboarding — whether this vault has completed first-run onboarding.
/// Returns `true` automatically for any vault that already holds a wallet or plan.
pub async fn get_onboarding_setting(
    State(state): State<Arc<AppState>>,
) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let completed = vault_onboarding_completed(&store)?;
    Ok(Json(serde_json::json!({ "completed": completed })))
}

/// POST /settings/onboarding — persist onboarding completion (`{ "completed": true }`)
/// into the vault's encrypted SQLCipher `settings` table.
pub async fn set_onboarding_setting(
    State(state): State<Arc<AppState>>,
    Json(req): Json<OnboardingSettingReq>,
) -> ApiResult<Json<serde_json::Value>> {
    if !req.completed {
        return Err(ApiError::bad_request("onboarding completion can only be set to true"));
    }
    let store = state.store_guard()?;
    store.set_setting(crate::state::setting_keys::ONBOARDING_COMPLETED, "1")?;
    log_event(&store, "onboarding.completed", "completed=true");
    Ok(Json(serde_json::json!({ "completed": true })))
}

#[derive(Deserialize)]
pub struct LandfallSettingReq {
    pub plan_id: i64,
}

fn landfall_shown_plan(store: &store::Store) -> ApiResult<Option<i64>> {
    let raw = store.get_setting(crate::state::setting_keys::LANDFALL_SHOWN_PLAN)?;
    Ok(raw.and_then(|s| s.trim().parse::<i64>().ok()).filter(|&id| id > 0))
}

/// GET /settings/landfall — highest plan id for which the landfall scene was shown, or null.
pub async fn get_landfall_setting(
    State(state): State<Arc<AppState>>,
) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let shown_plan_id = landfall_shown_plan(&store)?;
    Ok(Json(serde_json::json!({ "shown_plan_id": shown_plan_id })))
}

/// POST /settings/landfall — remember that landfall was shown for `plan_id`.
/// Stores the larger of the stored id and `plan_id` as decimal text (no time stored, no
/// event logged). Refuses any `plan_id` that is not a plan in this vault with HTTP 400.
pub async fn set_landfall_setting(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LandfallSettingReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let plan_exists: bool = store.conn().query_row(
        "SELECT EXISTS(SELECT 1 FROM plans WHERE id = ?1)",
        [req.plan_id],
        |r| r.get(0),
    )?;
    if !plan_exists {
        return Err(ApiError::bad_request("plan not found in this vault"));
    }
    let current = landfall_shown_plan(&store)?;
    let next = current.map_or(req.plan_id, |cur| cur.max(req.plan_id));
    if current != Some(next) {
        store.set_setting(crate::state::setting_keys::LANDFALL_SHOWN_PLAN, &next.to_string())?;
    }
    Ok(Json(serde_json::json!({ "shown_plan_id": next })))
}

// ---------------------------------------------------------------------------------------
// D110: dollar values. Off by default; "manual" = a price the user typed (no network);
// "fetch" = a public BTC/USD price over Tor (or straight from the user's own mempool on
// their network). Shown on mainnet only. Presentation only: no price is ever written to an
// event, an export or the plan — the page multiplies, the server just answers the price.
// ---------------------------------------------------------------------------------------

/// How long a fetched price is reused before the next request fetches again.
const PRICE_TTL_SECS: u64 = 600;

#[derive(Deserialize)]
pub struct PriceSettingReq {
    /// "off", "manual" or "fetch".
    pub mode: String,
    /// With "manual": the BTC/USD price the user typed.
    pub manual_usd: Option<f64>,
    /// With "fetch": "kraken", "coinbase", "startos-mempool" (the box's Mempool, by name) or a
    /// mempool base URL (`http(s)://host[:port]/`).
    pub source: Option<String>,
}

/// A host that is the user's own (the explorer rule, D88): loopback, `localhost`, a `.local`
/// name or a private IP literal, and in the Docker version the name of the computer it runs
/// on — reached directly. Anything else is reached over Tor.
fn own_network_host(host: &str, place: chain::Place) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "localhost"
        || (place == chain::Place::DockerVersion && chain::HostName::of(host) == Some(chain::HostName::Docker))
        || lower.ends_with(".local")
        || host.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>()
            .is_ok_and(|ip| chain::check_local_electrum_url(&format!("tcp://{ip}:1"), chain::Place::Elsewhere).is_ok())
}

/// The vault's price settings.
struct PriceSettings {
    /// "off", "manual" or "fetch".
    mode: String,
    /// The typed price and when it was typed: (usd, unix).
    manual: Option<(f64, u64)>,
    source: chain::price::PriceSource,
}

fn price_settings(store: &store::Store) -> ApiResult<PriceSettings> {
    use crate::state::setting_keys as k;
    let mode = store.get_setting(k::PRICE_MODE)?.filter(|m| m == "manual" || m == "fetch").unwrap_or_else(|| "off".into());
    let manual = store.get_setting(k::PRICE_MANUAL)?.and_then(|v| {
        let (usd, at) = v.split_once('|')?;
        Some((usd.parse::<f64>().ok()?, at.parse::<u64>().ok()?))
    });
    let source = store.get_setting(k::PRICE_SOURCE)?
        .and_then(|v| chain::price::PriceSource::parse(&v).ok())
        .unwrap_or(chain::price::PriceSource::Kraken);
    Ok(PriceSettings { mode, manual, source })
}

/// GET /settings/price — the vault's dollar-value setting.
pub async fn get_price_setting(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let store = state.store_guard()?;
    let PriceSettings { mode, manual, source } = price_settings(&store)?;
    Ok(Json(serde_json::json!({
        "mode": mode,
        "manual_usd": manual.map(|m| m.0),
        "manual_at": manual.map(|m| m.1),
        "source": source.as_setting(),
        "source_label": source.label(),
        "mainnet": state.network() == wallet::Network::Bitcoin,
    })))
}

/// POST /settings/price — turn dollar values off, set a typed price, or choose a source to
/// fetch from. A typed price must be a positive number under 100 000 000; a source must be
/// "kraken", "coinbase", "startos-mempool" (refused unless the app was started with
/// `--startos-mempool`) or a `http(s)://host[:port]/` mempool base.
pub async fn set_price_setting(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PriceSettingReq>,
) -> ApiResult<Json<serde_json::Value>> {
    use crate::state::setting_keys as k;
    {
        let store = state.store_guard()?;
        match req.mode.as_str() {
            "off" => {}
            "manual" => {
                let usd = req.manual_usd.filter(|v| v.is_finite() && *v > 0.0 && *v < 100_000_000.0)
                    .ok_or_else(|| ApiError::bad_request("a typed price must be a positive number of dollars per bitcoin"))?;
                store.set_setting(k::PRICE_MANUAL, &format!("{usd}|{}", now_unix()))?;
            }
            "fetch" => {
                let source = chain::price::PriceSource::parse(req.source.as_deref().unwrap_or("kraken"))
                    .map_err(ApiError::bad_request)?;
                // By name: refused unless the boot flag says where the StartOS Mempool is. In
                // the Docker version a loopback address is refused too.
                state.price_fetch_source(&source).map_err(ApiError::bad_request)?;
                store.set_setting(k::PRICE_SOURCE, &source.as_setting())?;
            }
            other => return Err(ApiError::bad_request(format!("mode must be off, manual or fetch, not '{other}'"))),
        }
        store.set_setting(k::PRICE_MODE, &req.mode)?;
        state.set_cached_price(None);
        let PriceSettings { mode, source, .. } = price_settings(&store)?;
        log_event(&store, "ui.price_changed", &format!("mode={mode}{}",
            if mode == "fetch" { format!(" source={}", source.label()) } else { String::new() }));
    }
    get_price_setting(State(state)).await
}

/// GET /price — the BTC/USD price for the page's dollar values: `{usd, at, source, mode}`,
/// or `usd: null` with the reason (off, not mainnet, the fetch failed). A fetched price is
/// reused for 10 minutes; when a fetch fails the last price is returned with its age and the
/// error, never a made-up number.
pub async fn get_price(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let PriceSettings { mode, manual, source } = {
        let store = state.store_guard()?;
        price_settings(&store)?
    };
    if mode == "off" {
        return Ok(Json(serde_json::json!({ "usd": null, "mode": "off" })));
    }
    if state.network() != wallet::Network::Bitcoin {
        return Ok(Json(serde_json::json!({ "usd": null, "mode": mode,
            "reason": "dollar values are shown on mainnet only — test coins have no value" })));
    }
    if mode == "manual" {
        return Ok(Json(match manual {
            Some((usd, at)) => serde_json::json!({ "usd": usd, "at": at, "source": "typed by you", "mode": mode }),
            None => serde_json::json!({ "usd": null, "mode": mode, "reason": "no price typed yet" }),
        }));
    }
    // The StartOS Mempool is saved by name; its address is the boot flag's, taken now. The
    // fetched source is also the cache key, so a new address is never answered from the old one.
    let fetch_source = match state.price_fetch_source(&source) {
        Ok(s) => s,
        Err(e) => return Ok(Json(serde_json::json!({ "usd": null, "mode": mode, "source": source.label(), "error": e }))),
    };
    let key = fetch_source.as_setting();
    let now = now_unix();
    let host = fetch_source.host().map_err(ApiError::bad_request)?;
    // The StartOS Mempool is on this box whatever its address is called.
    let over_tor = source != chain::price::PriceSource::StartosMempool && !own_network_host(&host, state.place());
    if let Some((usd, at)) = state.cached_price(&key) {
        if now.saturating_sub(at) < PRICE_TTL_SECS {
            return Ok(Json(serde_json::json!({ "usd": usd, "at": at, "source": source.label(), "mode": mode, "over_tor": over_tor })));
        }
    }
    let socks = over_tor.then(|| state.tor_socks5());
    let server = fetch_source.server();
    let fetched = tokio::task::spawn_blocking(move || chain::price::fetch_usd(&fetch_source, socks.as_deref()))
        .await
        .map_err(|e| ApiError::internal(format!("price task: {e}")))?;
    if let (Ok(server), Ok(store)) = (server, state.store_guard()) {
        remember_price_server(&store, &server);
    }
    Ok(Json(match fetched {
        Ok(usd) => {
            state.set_cached_price(Some((key, usd, now)));
            serde_json::json!({ "usd": usd, "at": now, "source": source.label(), "mode": mode, "over_tor": over_tor })
        }
        Err(e) => match state.cached_price(&key) {
            Some((usd, at)) => serde_json::json!({ "usd": usd, "at": at, "source": source.label(), "mode": mode, "over_tor": over_tor, "stale": true, "error": e }),
            None => serde_json::json!({ "usd": null, "mode": mode, "source": source.label(), "error": e }),
        },
    }))
}

/// D117: add `server` to the vault's list of price servers ever fetched from (bounded), so
/// the run report knows a past direct contact was the price even after the setting changed.
fn remember_price_server(store: &store::Store, server: &str) {
    let mut used = price_servers_used(store);
    if used.iter().any(|s| s == server) {
        return;
    }
    used.push(server.to_string());
    if used.len() > 16 {
        used.remove(0);
    }
    if let Err(e) = store.set_setting(crate::state::setting_keys::PRICE_SERVERS_USED, &serde_json::json!(used).to_string()) {
        tracing::warn!("could not record the price server: {e}");
    }
}

fn price_servers_used(store: &store::Store) -> Vec<String> {
    store.get_setting(crate::state::setting_keys::PRICE_SERVERS_USED).ok().flatten()
        .and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

/// One directory check OR discovery at a time: a second click while Tor rendezvous are in
/// flight would stack another batch of blocking probes, and `spawn_blocking` work cannot
/// be cancelled. A discovery (D99) holds the slot from its background task until it ends.
fn directory_probe_slot() -> Arc<tokio::sync::Semaphore> {
    static SLOT: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SLOT.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(1))).clone()
}
/// Per-server deadline for a directory probe, counted from the moment its turn comes. A
/// server that answers `ping` and then stalls costs the probe timeout per RPC plus the
/// client's own reconnect-and-retry; without a deadline one such server holds the whole
/// response for minutes.
const DIRECTORY_PROBE_DEADLINE_SECS: u64 = 60;
/// Directory probes in flight at once. The list is bundled plus found servers (up to
/// 36 + 128); opening that many Tor rendezvous in one burst strains the user's Tor for
/// nothing — in waves the whole check still ends in a few minutes.
const DIRECTORY_PROBE_CONCURRENCY: usize = 16;
/// Crawl rounds and connections in flight of the app's own discovery (D99): bounded so
/// one click is a few minutes over Tor, not an open-ended crawl.
const DISCOVERY_ROUNDS: usize = 3;
const DISCOVERY_CONCURRENCY: usize = 16;
/// How long to wait for the SOCKS proxy to accept a TCP connection before declaring it down.
const PROXY_CHECK_TIMEOUT_SECS: u64 = 3;

/// Is anything listening at the SOCKS address? Checked before a directory fan-out: with
/// Tor down, every server would otherwise read "unreachable" and the UI would present
/// that as a dated measurement of the servers.
fn socks_listening(addr: &str) -> Result<(), String> {
    use std::net::{TcpStream, ToSocketAddrs};
    let target = addr.to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or_else(|| "no address".to_string())?;
    TcpStream::connect_timeout(&target, std::time::Duration::from_secs(PROXY_CHECK_TIMEOUT_SECS))
        .map(drop)
        .map_err(|e| e.to_string())
}

/// A local directory by default: the bundled pool plus the servers the vault's own
/// discoveries found and verified (D99). An explicit probe checks these onion endpoints
/// over the configured Tor SOCKS proxy; no custom target, clearnet fallback, wallet query,
/// settings write or background refresh is involved. With the proxy itself unreachable
/// nothing is probed: `proxy_error` says so and `checked_at` stays null. A second probe
/// while one (or a discovery) runs is refused (409). Without a probe, the last finished
/// discovery's verification of these servers is reported as the check, dated.
pub async fn chain_pool_defaults(
    State(state): State<Arc<AppState>>,
    Query(q): Query<PoolDefaultsQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let network = match q.network.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None => state.network(),
        Some("bitcoin" | "mainnet") => wallet::Network::Bitcoin,
        Some("testnet") => wallet::Network::Testnet,
        Some("signet") => wallet::Network::Signet,
        Some("regtest") => wallet::Network::Regtest,
        Some(_) => return Err(ApiError::bad_request("unknown server-directory network")),
    };
    let bundled = chain::default_pool(network);
    // Found servers belong to the open vault and its network only.
    let found: Vec<crate::state::FoundServer> = if network == state.network() { state.found_servers() } else { Vec::new() };
    let mut urls = bundled.clone();
    urls.extend(found.iter().filter(|f| !bundled.contains(&f.url)).map(|f| f.url.clone()));
    let mut servers = Vec::new();
    let mut usable_count = 0usize;
    let mut checked_at: Option<u64> = None;
    let mut checked_by: Option<&str> = None;
    let mut proxy_error: Option<String> = None;
    if q.probe.unwrap_or(false) && !urls.is_empty() {
        // Shared with every probe thread (D117): released when the LAST one ends, not when
        // this request does — a reload mid-check used to let a second batch stack on the
        // first, whose blocking probes kept running.
        let slot = Arc::new(directory_probe_slot()
            .try_acquire_owned()
            .map_err(|_| ApiError::conflict("a directory check or a server discovery is already running — wait for it to finish"))?);
        let socks = state.tor_socks5();
        let proxy = socks.clone();
        let listening = tokio::task::spawn_blocking(move || socks_listening(&proxy))
            .await
            .map_err(|e| ApiError::internal(format!("proxy check: {e}")))?;
        match listening {
            Err(detail) => {
                proxy_error = Some(format!(
                    "Tor proxy {socks} is not reachable ({detail}) — the servers were not checked. Start Tor, then check again."
                ));
            }
            Ok(()) => {
                // A fixed, bounded list, captured with its network and proxy before any await.
                // Results are returned to the caller only, never installed into a later vault.
                // Probed in waves of DIRECTORY_PROBE_CONCURRENCY; each server's deadline runs
                // from its turn.
                let wave = Arc::new(tokio::sync::Semaphore::new(DIRECTORY_PROBE_CONCURRENCY));
                let deadline = std::time::Duration::from_secs(DIRECTORY_PROBE_DEADLINE_SECS);
                let tasks: Vec<_> = urls.iter().take(chain::MAX_POOL + crate::state::MAX_FOUND_SERVERS).map(|url| {
                    let backend = chain::ChainBackend::tor_default(url.clone()).with_socks5(socks.clone());
                    let (wave, slot) = (wave.clone(), slot.clone());
                    (url.clone(), tokio::spawn(async move {
                        let turn = wave.acquire_owned().await;
                        // The wave turn and the slot live in the blocking thread: a probe the
                        // deadline gave up on still holds its turn until it really ends (D117).
                        tokio::time::timeout(deadline, tokio::task::spawn_blocking(move || {
                            let _held = (turn, slot);
                            chain::probe_electrum(&backend, network)
                        })).await
                    }))
                }).collect();
                for (url, task) in tasks {
                    let result = match task.await.map_err(|e| ApiError::internal(format!("directory probe: {e}")))? {
                        Ok(joined) => joined.map_err(|e| ApiError::internal(format!("directory probe: {e}")))?,
                        // The blocking thread finishes on its own; its late answer is dropped.
                        Err(_elapsed) => chain::ElectrumProbe {
                            ok: false,
                            detail: format!("no answer within {DIRECTORY_PROBE_DEADLINE_SECS} s — the check gave up on this server"),
                            server_version: None,
                            tip_height: None,
                            genesis_ok: None,
                        },
                    };
                    let usable = result.usable();
                    usable_count += usize::from(usable);
                    servers.push(serde_json::json!({"url": url, "usable": usable, "probe": result}));
                }
                state.note_directory_contacts(urls.iter().map(String::as_str));
                checked_at = Some(now_unix());
                checked_by = Some("check");
            }
        }
    } else if !urls.is_empty() {
        // The last discovery verified every listed server it knew: report that as the
        // check it was, with its date.
        if let Some(last) = state.discovery.lock().ok().and_then(|d| d.last.clone()) {
            if last.network == format!("{network:?}").to_lowercase() {
                let rows: std::collections::HashMap<&str, &chain::DiscoveredServer> =
                    last.discovery.verified.iter().chain(last.discovery.not_verified.iter()).map(|s| (s.url.as_str(), s)).collect();
                for url in &urls {
                    if let Some(s) = rows.get(url.as_str()) {
                        usable_count += usize::from(s.usable);
                        servers.push(serde_json::json!({"url": url, "usable": s.usable, "probe": {
                            "ok": s.usable || s.genesis_ok.is_some(), "detail": s.detail, "server_version": s.version,
                            "tip_height": s.tip_height, "genesis_ok": s.genesis_ok,
                        }}));
                    }
                }
                if !servers.is_empty() {
                    checked_at = Some(last.discovery.discovered_at);
                    checked_by = Some("discovery");
                }
            }
        }
    }
    let empty_reason = if urls.is_empty() {
        Some(if network == wallet::Network::Regtest {
            "Regtest is a private test chain and has no public servers. Use your local regtest node."
        } else {
            "The bundled list has no onion servers for this network. Supply your own server on this network."
        })
    } else { None };
    Ok(Json(serde_json::json!({
        "network": format!("{network:?}"),
        "source": "mainnet: onion servers found by asking live Electrum servers for their peers and verified over Tor (D98), plus the servers this vault's own discoveries found (D99); testnet/signet: the onion entries of spesmilo/electrum electrum/chains/<chain>/servers.json",
        "source_commit": chain::default_pool_source(),
        "verified_at": chain::default_pool_verified_at(),
        "urls": urls,
        "bundled_count": bundled.len(),
        // The vault's own finds: url → when a discovery last verified it.
        "found": found,
        "max": chain::MAX_POOL,
        "empty_reason": empty_reason,
        "checked_at": checked_at,
        "checked_by": checked_by,
        "proxy_error": proxy_error,
        "usable_count": usable_count,
        "servers": servers,
    })))
}

/// POST /chain/pool-discover — start a server discovery (D99): ask the known servers for
/// their peers over Tor, verify every onion heard of, and add the verified ones to this
/// vault's directory. Returns at once; `GET /chain/pool-discover` reports progress.
///
/// Explicit user action only, one at a time, a few minutes over Tor. Nothing is sent to any
/// server and no wallet data is involved; every contact is counted in the audit trail like
/// any other. The result is written into the vault that started it (and only if it is still
/// the open one); nothing sends through a found server until the user puts it in the pool.
pub async fn pool_discover_start(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let network = state.network();
    let network_name = format!("{network:?}").to_lowercase();
    let seeds = chain::discovery_seeds(network);
    if seeds.is_empty() {
        return Err(ApiError::bad_request(if network == wallet::Network::Regtest {
            "regtest is a private test chain: there are no public servers to discover"
        } else {
            "no public servers to start a discovery from on this network"
        }));
    }
    let generation = state.generation();
    // A vault must be open: the result is written into it, and the trail records the run.
    state.store_guard()?;
    let socks = state.tor_socks5();
    let proxy = socks.clone();
    let listening = tokio::task::spawn_blocking(move || socks_listening(&proxy))
        .await
        .map_err(|e| ApiError::internal(format!("proxy check: {e}")))?;
    if let Err(detail) = listening {
        return Err(ApiError::conflict(format!(
            "Tor proxy {socks} is not reachable ({detail}) — nothing was searched. Start Tor, then try again."
        )));
    }
    let permit = directory_probe_slot()
        .try_acquire_owned()
        .map_err(|_| ApiError::conflict("a directory check or a server discovery is already running — wait for it to finish"))?;
    let started_at = now_unix();
    {
        let mut d = state.discovery.lock().map_err(|_| ApiError::internal("discovery lock"))?;
        d.running = Some(crate::state::RunningDiscovery { network: network_name.clone(), started_at, seeds: seeds.len(), progress: None });
    }
    if let Ok(store) = state.store_guard() {
        log_event(&store, "pool.discovery_started", &format!(
            "network={network_name} seeds={} rounds={DISCOVERY_ROUNDS} socks={socks} — asking known servers for their peers over Tor; no wallet data involved",
            seeds.len()));
    }
    let seeds_count = seeds.len();
    let opts = chain::DiscoverOptions { socks, network, seeds, rounds: DISCOVERY_ROUNDS, concurrency: DISCOVERY_CONCURRENCY, retry: true };
    let st = state.clone();
    tokio::spawn(async move {
        let _slot = permit;
        let progress_state = st.clone();
        let result = tokio::task::spawn_blocking(move || {
            chain::discover(&opts, &|p| {
                if let Ok(mut d) = progress_state.discovery.lock() {
                    if let Some(r) = d.running.as_mut() {
                        r.progress = Some(p);
                    }
                }
            })
        })
        .await;
        finish_discovery(&st, result, generation, &network_name);
    });
    Ok(Json(serde_json::json!({ "started": true, "seeds": seeds_count, "started_at": started_at })))
}

/// The end of a discovery: merge into the vault's found list (if that vault is still the
/// open one), record the run, publish the result to the status surface.
fn finish_discovery(state: &AppState, result: Result<chain::Discovery, tokio::task::JoinError>, generation: u64, network_name: &str) {
    let d = match result {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(target: "server::routes", "server discovery failed before it could report: {e}");
            if let Ok(mut s) = state.discovery.lock() {
                s.running = None;
            }
            return;
        }
    };
    state.note_directory_contacts(
        d.crawl_asked.iter().chain(d.verified.iter().map(|s| &s.url)).chain(d.not_verified.iter().map(|s| &s.url)).map(String::as_str),
    );
    // What a pool server did is health the send order uses (D63) — for the ones in the pool.
    let pool = state.broadcast_pool();
    for s in d.verified.iter().chain(d.not_verified.iter()) {
        if pool.contains(&s.url) {
            state.record_pool_health(&s.url, s.usable);
        }
    }
    let bundled = chain::default_pool(state.network());
    let within_tip = d.within_tip().len();
    let mut new_urls: Vec<String> = Vec::new();
    let mut persisted = false;
    let same_vault = state.generation() == generation && format!("{:?}", state.network()).to_lowercase() == network_name;
    if same_vault {
        let existing = state.found_servers();
        let now = now_unix();
        let (merged, new) = crate::state::merge_found_servers(&existing, &d, &bundled, now);
        new_urls = new;
        let new_servers = new_urls.len();
        // F03 rule (D117): the generation is re-checked while holding the guard the write
        // uses — lock and open bump it under this same mutex, so an unchanged generation
        // here means `existing` above came from this vault too.
        let guard = state.store_guard().ok().filter(|_| {
            state.check_generation(generation).is_ok() && format!("{:?}", state.network()).to_lowercase() == network_name
        });
        if guard.is_none() {
            tracing::warn!(target: "server::routes", "server discovery finished as the vault that started it was locked or switched: result shown, not saved");
        }
        if let Some(store) = guard {
            state.persist_pool_memory(&store);
            let doc = serde_json::json!({ "network": network_name, "at": now, "servers": merged });
            match store.set_setting(crate::state::setting_keys::DISCOVERED_POOL, &doc.to_string()) {
                Ok(()) => persisted = true,
                Err(e) => tracing::warn!(target: "server::routes", "discovery result not saved: {e}"),
            }
            let found_total = merged.len();
            log_event(&store, "pool.discovered", &format!(
                "network={network_name} seeds={} asked={} answered={} heard_of={} verified={} within_tip={within_tip} new={new_servers} found_total={found_total} bundled={} best_tip={} retry=true took_secs={} — onion servers found by asking live servers for their peers and verified over Tor; nothing sends through one until it is in the pool",
                d.seeds, d.servers_asked, d.crawl_answered.len(), d.onions_heard_of, d.verified.len(), bundled.len(), d.best_tip, d.took_secs));
        }
    } else {
        tracing::warn!(target: "server::routes", "server discovery finished after the vault that started it was locked or switched: result shown, not saved");
    }
    let listed = d.within_tip().iter().filter(|s| bundled.contains(&s.url)).count() + if same_vault { state.found_servers().len() } else { 0 };
    if let Ok(mut s) = state.discovery.lock() {
        s.running = None;
        s.last = Some(crate::state::FinishedDiscovery { network: network_name.to_string(), discovery: d, new_servers: new_urls.len(), new_urls, listed, persisted });
    }
}

/// GET /chain/pool-discover — the discovery in flight (with its progress) and the last one
/// that finished. No network I/O: the page polls this while a discovery runs.
pub async fn pool_discover_status(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let s = state.discovery.lock().map_err(|_| ApiError::internal("discovery lock"))?;
    let running = s.running.as_ref().map(|r| serde_json::json!({
        "network": r.network, "started_at": r.started_at, "seeds": r.seeds, "progress": r.progress,
        "elapsed_secs": now_unix().saturating_sub(r.started_at),
    }));
    let last = s.last.as_ref().map(|l| {
        let d = &l.discovery;
        let within: std::collections::HashSet<&str> = d.within_tip().iter().map(|s| s.url.as_str()).collect();
        let servers: Vec<serde_json::Value> = d.verified.iter().chain(d.not_verified.iter()).map(|s| serde_json::json!({
            "url": s.url, "usable": s.usable, "within_tip": within.contains(s.url.as_str()), "from": s.from, "attempts": s.attempts,
            "probe": { "ok": s.usable || s.genesis_ok.is_some(), "detail": s.detail, "server_version": s.version, "tip_height": s.tip_height, "genesis_ok": s.genesis_ok },
        })).collect();
        serde_json::json!({
            "network": l.network, "at": d.discovered_at, "seeds": d.seeds, "servers_asked": d.servers_asked,
            "answered": d.crawl_answered.len(), "onions_heard_of": d.onions_heard_of, "verified": d.verified.len(),
            "within_tip": within.len(), "listed": l.listed, "new_servers": l.new_servers, "new_urls": l.new_urls, "best_tip": d.best_tip,
            "took_secs": d.took_secs, "persisted": l.persisted, "servers": servers,
        })
    });
    Ok(Json(serde_json::json!({ "running": running, "last": last })))
}

// ---------- tools: xpub explorer ----------

/// Gap-limit ceiling for the xpub explorer (default 20; a restore-style scan rarely needs
/// more, and every unused address still costs an electrum round-trip share).
const MAX_SCAN_GAP: u32 = 200;
/// Hard per-branch ceiling on scanned addresses, so a densely-used branch with a huge gap
/// limit can't spin the scan forever. Hitting it sets `truncated` in the response.
const MAX_SCAN_ADDRS_PER_BRANCH: u32 = 10_000;

#[derive(Deserialize)]
pub struct XpubScanReq {
    /// The extended public key to explore (xpub on mainnet, tpub on test networks —
    /// validated against the active network exactly like wallet import).
    pub xpub: String,
    /// Required: `wpkh` | `pkh` | `sh-wpkh` | `tr` (the import forms' vocabulary). No `all`:
    /// the explorer scans one address type per run.
    pub script_type: Option<String>,
    /// Optional: `both` (default — scan receive `0/*` AND change `1/*`), `0`, `1`, or a
    /// custom unhardened sub-path below the xpub like `0/5` (trailing `/*` accepted).
    pub sub_path: Option<String>,
    /// Optional: stop a branch after this many consecutive never-used addresses
    /// (default 20, max [`MAX_SCAN_GAP`]).
    pub gap_limit: Option<u32>,
}

/// One derived address with its on-chain status.
#[derive(Serialize)]
pub struct XpubScanRow {
    /// Derivation path below the xpub, e.g. `0/3` (receive index 3).
    pub path: String,
    pub address: String,
    pub confirmed_sats: u64,
    /// Mempool delta (negative while a spend of this address is pending).
    pub unconfirmed_sats: i64,
    /// `confirmed + unconfirmed` — what the address holds right now.
    pub balance_sats: i64,
    /// Any electrum history seen for this script (funding or spending, mempool included).
    /// `used` with a zero balance = a spent-through address.
    pub used: bool,
    pub tx_count: u32,
}

#[derive(Serialize)]
pub struct XpubScanResp {
    pub network: String,
    pub script_type: String,
    /// The branch(es) scanned, as path prefixes (e.g. `["0","1"]`; `[""]` = the xpub's own level).
    pub sub_paths: Vec<String>,
    pub gap_limit: u32,
    pub addresses: Vec<XpubScanRow>,
    pub total_balance_sats: i64,
    pub scanned: usize,
    pub used: usize,
    pub funded: usize,
    /// True when a branch hit the hard scan cap before reaching the unused gap.
    pub truncated: bool,
}

/// Parse the explorer's `sub_path` into the branch list to scan.
///
/// `both`/missing → the two standard chains (receive `0/*`, change `1/*`). Anything else is
/// ONE custom branch below the xpub: `/`-separated unhardened indices (`0`, `1`, `0/5`), an
/// optional leading `m/` and/or trailing `/*` (both stripped — the wildcard index is what
/// the scan iterates), and `*` alone for the xpub's own level. Hardened markers are refused
/// in plain language: an xpub cannot derive hardened children, full stop.
fn parse_scan_sub_paths(sub_path: Option<&str>) -> ApiResult<Vec<Vec<u32>>> {
    let s = sub_path.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("both");
    if s.eq_ignore_ascii_case("both") {
        return Ok(vec![vec![0], vec![1]]);
    }
    let bare = if s == "*" { "" } else { s.strip_suffix("/*").unwrap_or(s) };
    let bare = bare.strip_prefix("m/").or_else(|| bare.strip_prefix("M/")).unwrap_or(bare);
    if bare.contains('\'') || bare.contains('h') || bare.contains('H') {
        return Err(ApiError::bad_request(
            "hardened steps (like 84' or 0h) cannot be scanned here: an xpub can only derive \
             unhardened children. Use an xpub exported at the account level and plain numbers \
             below it (e.g. 0, 1, or 0/5).",
        ));
    }
    if bare.is_empty() {
        return Ok(vec![Vec::new()]);
    }
    let mut branch = Vec::new();
    for seg in bare.split('/') {
        let n: u32 = seg.parse().map_err(|_| {
            ApiError::bad_request(format!(
                "sub-path segment '{seg}' is not a number — use unhardened indices separated \
                 by '/', e.g. 0 or 0/5"
            ))
        })?;
        if n >= 0x8000_0000 {
            return Err(ApiError::bad_request(format!(
                "sub-path segment {n} is in the hardened range — an xpub can only derive \
                 children below 2147483648"
            )));
        }
        branch.push(n);
    }
    if branch.len() > 6 {
        return Err(ApiError::bad_request(
            "sub-path too deep — at most 6 levels below the xpub",
        ));
    }
    Ok(vec![branch])
}

/// POST /api/tools/xpub-scan — the xpub explorer: derive addresses below any xpub/tpub and
/// report each one's balance + usage from the configured electrum node.
///
/// Read-only by design: the descriptor is built in memory, queried, and dropped — nothing is
/// persisted to the vault except one audit-log line (which never contains the xpub). Requires
/// an open vault (chain settings live in it): locked → the standard 409, no/bad token → 401
/// via the auth middleware. Lookups go wherever the vault's chain settings point (Tor,
/// custom node, or regtest electrs) — like every chain access in this tool, the queried
/// server sees which addresses you ask about.
///
/// P2.2 lock discipline: the store lock is held only for the open-vault check up front and
/// the audit log at the end — never across the network scan (spawn_blocking).
pub async fn xpub_scan(
    State(state): State<Arc<AppState>>,
    Json(req): Json<XpubScanReq>,
) -> ApiResult<Json<XpubScanResp>> {
    let network = state.network();

    // Vault must be open (chain settings live in it) — same locked → 409 contract as every
    // data route. Short lock, dropped before anything slow.
    drop(state.store_guard()?);

    // ---- validate (local, no lock) ----
    let st = match req.script_type.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => {
            return Err(ApiError::bad_request(
                "script_type is required — 'wpkh' (Native SegWit), 'pkh' (Legacy), \
                 'sh-wpkh' (Nested SegWit), or 'tr' (Taproot)",
            ))
        }
        Some("all") => {
            return Err(ApiError::bad_request(
                "the explorer scans one address type per run — pick 'wpkh', 'pkh', \
                 'sh-wpkh', or 'tr'",
            ))
        }
        Some(s) => parse_script_type(s)?,
    };
    let gap_limit = req.gap_limit.unwrap_or(20);
    if !(1..=MAX_SCAN_GAP).contains(&gap_limit) {
        return Err(ApiError::bad_request(format!(
            "gap_limit must be between 1 and {MAX_SCAN_GAP}"
        )));
    }
    let branches = parse_scan_sub_paths(req.sub_path.as_deref())?;
    let xpub = req.xpub.trim().to_string();

    // Wrong-network or malformed keys are rejected exactly the way wallet import rejects
    // them: build the standard descriptor and construct a watch wallet against the active
    // network (this also refuses private-key material). wallet::Error → 400.
    let probe = wallet::descriptor_for(st, &xpub, network)?;
    WatchWallet::from_descriptor(&probe, network)?;

    // ---- network phase: derive + query per branch on a blocking thread, NO store lock ----
    let backend = state.chain_backend()?;
    let (rows, truncated) = {
        let branches = branches.clone();
        let xpub = xpub.clone();
        tokio::task::spawn_blocking(move || -> ApiResult<(Vec<XpubScanRow>, bool)> {
            let svc = chain::ChainService::new(backend, network)?;
            scan_xpub_branches(&svc, network, st, &xpub, &branches, gap_limit)
        })
        .await
        .map_err(|e| ApiError::internal(format!("scan task: {e}")))??
    };

    let used = rows.iter().filter(|r| r.used).count();
    let funded = rows.iter().filter(|r| r.balance_sats != 0).count();
    let total_balance_sats: i64 = rows.iter().map(|r| r.balance_sats).sum();
    let sub_paths: Vec<String> = branches
        .iter()
        .map(|b| b.iter().map(u32::to_string).collect::<Vec<_>>().join("/"))
        .collect();

    // ---- short lock: audit trail (never the xpub itself) ----
    {
        let store = state.store_guard()?;
        log_event(
            &store,
            "tools.xpub_scan",
            &format!(
                "script_type={} sub_paths={} gap={gap_limit} scanned={} used={used} funded={funded} total_sats={total_balance_sats}",
                st.db_str(),
                sub_paths.join(","),
                rows.len(),
            ),
        );
    }

    Ok(Json(XpubScanResp {
        network: format!("{network:?}"),
        script_type: st.db_str().to_string(),
        sub_paths,
        gap_limit,
        scanned: rows.len(),
        used,
        funded,
        total_balance_sats,
        addresses: rows,
        truncated,
    }))
}

/// The explorer's scan loop, shared by the pasted-xpub and the Trezor-sourced variants so
/// the two can never report differently for the same key: derive each branch in
/// gap-limit-sized batches, ask the node for every address's status, stop a branch after
/// `gap_limit` consecutive never-used addresses (or the hard cap → `truncated`).
/// Read-only: nothing is persisted.
fn scan_xpub_branches(
    svc: &chain::ChainService,
    network: wallet::Network,
    st: ScriptType,
    xpub: &str,
    branches: &[Vec<u32>],
    gap_limit: u32,
) -> ApiResult<(Vec<XpubScanRow>, bool)> {
    let mut rows: Vec<XpubScanRow> = Vec::new();
    let mut truncated = false;
    for branch in branches {
        let label = branch.iter().map(u32::to_string).collect::<Vec<_>>().join("/");
        let mut unused_run = 0u32;
        let mut index = 0u32;
        while unused_run < gap_limit && index < MAX_SCAN_ADDRS_PER_BRANCH {
            // One gap-limit-sized batch per round trip: enough to finish an unused
            // branch in a single query, and a used batch just extends the loop.
            let n = gap_limit.min(MAX_SCAN_ADDRS_PER_BRANCH - index);
            let addrs = wallet::derive_addresses(st, xpub, network, branch, index, n)?;
            let statuses = svc.address_statuses(&addrs)?;
            for (addr, s) in addrs.into_iter().zip(statuses) {
                let used = s.tx_count > 0;
                if used {
                    unused_run = 0;
                } else {
                    unused_run += 1;
                }
                rows.push(XpubScanRow {
                    path: if label.is_empty() {
                        index.to_string()
                    } else {
                        format!("{label}/{index}")
                    },
                    address: addr,
                    confirmed_sats: s.confirmed_sats,
                    unconfirmed_sats: s.unconfirmed_sats,
                    balance_sats: s.confirmed_sats as i64 + s.unconfirmed_sats,
                    used,
                    tx_count: s.tx_count,
                });
                index += 1;
                if unused_run >= gap_limit {
                    break; // gap reached mid-batch — branch done
                }
            }
        }
        if index >= MAX_SCAN_ADDRS_PER_BRANCH && unused_run < gap_limit {
            truncated = true;
        }
    }
    Ok((rows, truncated))
}

/// POST body for /api/tools/xpub-scan/trezor.
#[derive(Deserialize)]
pub struct XpubScanTrezorReq {
    /// `wpkh` | `pkh` | `sh-wpkh` | `tr` | `all` (every standard type — the device prompts
    /// once per type). Required.
    pub script_type: Option<String>,
    /// Hardened account index below `m/purpose'/coin'` (default 0). Explorer-only: the
    /// wallet import stays on account 0 by contract.
    pub account: Option<u32>,
    /// As the pasted variant: stop a branch after this many never-used addresses (default
    /// 20, max [`MAX_SCAN_GAP`]).
    pub gap_limit: Option<u32>,
    /// Ask the device to show each account xpub on its own screen (default false — this is
    /// a read-only lookup, not an import the user has to verify).
    pub show_display: Option<bool>,
}

/// One account the device (or a test double) answered for the explorer.
#[derive(Serialize, Clone, Debug)]
pub struct DeviceAccount {
    pub script_type: String,
    /// `m/purpose'/coin'/account'` — the path the xpub was fetched at.
    pub path: String,
    pub xpub: String,
    /// The master key fingerprint (what descriptor origins carry).
    pub fingerprint: String,
}

/// The device boundary of the Trezor explorer scan: everything below it is the same
/// read-only scan the pasted-xpub explorer runs, so tests stub this one call (a real
/// device is a USB session the test rig cannot own).
pub trait DeviceXpubSource: Send {
    /// The account xpub + master fingerprint at `path` for `network`. `show_display`
    /// asks the device to show the xpub on its screen.
    fn account_xpub(
        &mut self,
        path: &str,
        network: wallet::Network,
        show_display: bool,
    ) -> Result<(String, String), String>;

    /// Decision #16: the multisig receive address at external `index` as the DEVICE
    /// derives it for `display`, signing for its own cosigner key at `own_account_path`
    /// (`m/48'/coin'/account'/2'`); `show_display` puts it on the device screen.
    /// Only the server-USB source can do this; a page-driven source has no such channel.
    fn multisig_address(
        &mut self,
        _own_account_path: &str,
        _index: u32,
        _display: &trezor::MultisigDisplay,
        _network: wallet::Network,
        _show_display: bool,
    ) -> Result<trezor::MultisigAddress, String> {
        Err("this device transport cannot display a multisig address".into())
    }

    /// The verify flow as one unit: probe `candidates` (BIP48 account paths, in order)
    /// until `is_cosigner` accepts the key found there, then show the multisig address at
    /// `index` signed for by that key. Returns the device's master fingerprint and, when a
    /// key matched, `(path, device address)`. The real transport does this on ONE device
    /// session (one PIN/passphrase prompt); this default composes the two primitives, one
    /// session per call, and is what the stubs use.
    fn locate_and_show_multisig(
        &mut self,
        candidates: &[String],
        is_cosigner: &dyn Fn(&str) -> bool,
        index: u32,
        display: &trezor::MultisigDisplay,
        network: wallet::Network,
    ) -> Result<(String, Option<(String, trezor::MultisigAddress)>), String> {
        let mut fingerprint: Option<String> = None;
        let mut found: Option<String> = None;
        for path in candidates {
            let (xpub, fp) = self.account_xpub(path, network, false)?;
            fingerprint.get_or_insert(fp);
            if is_cosigner(&xpub) {
                found = Some(path.clone());
                break;
            }
        }
        let fingerprint = fingerprint.unwrap_or_default();
        let Some(path) = found else { return Ok((fingerprint, None)) };
        let addr = self.multisig_address(&path, index, display, network, true)?;
        Ok((fingerprint, Some((path, addr))))
    }
}

/// The production source: the same `TrezorService` session, coin-name translation
/// (signet → the device's "Testnet"), and `OnDevice` handler the wizard's Trezor
/// import uses — so a locked or absent device produces the same errors there and here.
pub struct TrezorXpubSource;

impl DeviceXpubSource for TrezorXpubSource {
    fn account_xpub(&mut self, path: &str, network: wallet::Network, show_display: bool) -> Result<(String, String), String> {
        let parsed = path
            .parse::<bdk_wallet::bitcoin::bip32::DerivationPath>()
            .map_err(|e| format!("bad path {path}: {e}"))?;
        let mut handler = trezor::OnDevice;
        trezor::TrezorService::new()
            .get_xpub_with_fingerprint(&parsed, network, show_display, &mut handler)
            .map_err(|e| format!("trezor get_xpub {path}: {e}"))
    }

    fn multisig_address(
        &mut self,
        own_account_path: &str,
        index: u32,
        display: &trezor::MultisigDisplay,
        network: wallet::Network,
        show_display: bool,
    ) -> Result<trezor::MultisigAddress, String> {
        let parsed = own_account_path
            .parse::<bdk_wallet::bitcoin::bip32::DerivationPath>()
            .map_err(|e| format!("bad path {own_account_path}: {e}"))?;
        let mut handler = trezor::OnDevice;
        trezor::TrezorService::new()
            .get_multisig_address(&parsed, index, display, network, show_display, &mut handler)
            .map_err(|e| format!("trezor get_address (multisig) {own_account_path}/0/{index}: {e}"))
    }

    fn locate_and_show_multisig(
        &mut self,
        candidates: &[String],
        is_cosigner: &dyn Fn(&str) -> bool,
        index: u32,
        display: &trezor::MultisigDisplay,
        network: wallet::Network,
    ) -> Result<(String, Option<(String, trezor::MultisigAddress)>), String> {
        let paths: Vec<bdk_wallet::bitcoin::bip32::DerivationPath> = candidates
            .iter()
            .map(|p| p.parse().map_err(|e| format!("bad path {p}: {e}")))
            .collect::<Result<_, String>>()?;
        let accept = |x: &bdk_wallet::bitcoin::bip32::Xpub| is_cosigner(&x.to_string());
        let mut handler = trezor::OnDevice;
        let (fp, located) = trezor::TrezorService::new()
            .locate_cosigner_and_get_multisig_address(&paths, &accept, index, display, network, true, &mut handler)
            .map_err(|e| format!("trezor multisig verify (index {index}): {e}"))?;
        Ok((fp, located.map(|l| (format!("m/{}", l.own_path), l.address))))
    }
}

/// Per-script-type result of the Trezor explorer scan.
#[derive(Serialize)]
pub struct XpubScanTrezorAccount {
    pub script_type: String,
    pub path: String,
    pub xpub: String,
    pub fingerprint: String,
    /// Always `["0","1"]`: receive and change chains.
    pub sub_paths: Vec<String>,
    pub addresses: Vec<XpubScanRow>,
    pub total_balance_sats: i64,
    pub scanned: usize,
    pub used: usize,
    pub funded: usize,
    pub truncated: bool,
}

#[derive(Serialize)]
pub struct XpubScanTrezorResp {
    pub network: String,
    pub account: u32,
    pub gap_limit: u32,
    pub accounts: Vec<XpubScanTrezorAccount>,
}

/// POST /api/tools/xpub-scan/trezor — the xpub explorer fed straight from a connected
/// Trezor: fetch the account xpub + master fingerprint for each requested script type at
/// `m/purpose'/coin'/account'` (the wizard's device path, any account), then run EXACTLY
/// the pasted-xpub scan on both chains (receive `0/*` and change `1/*`). Read-only: no
/// wallet rows, no address rows, no vault state — one audit line without the xpub.
pub async fn xpub_scan_trezor(
    State(state): State<Arc<AppState>>,
    Json(req): Json<XpubScanTrezorReq>,
) -> ApiResult<Json<XpubScanTrezorResp>> {
    Ok(Json(xpub_scan_trezor_with(state, req, Box::new(TrezorXpubSource)).await?))
}

/// POST body for `/api/tools/xpub-scan/device` (D59): the explorer fed by a device the
/// BROWSER drove — the page fetched the account xpubs itself and supplies them here.
#[derive(Deserialize)]
pub struct XpubScanDeviceReq {
    pub script_type: Option<String>,
    pub account: Option<u32>,
    pub gap_limit: Option<u32>,
    pub fingerprint: String,
    /// One entry per script type the page fetched at `m/purpose'/coin'/account'`.
    pub accounts: Vec<DeviceAccountReq>,
}

/// A [`DeviceXpubSource`] answering from xpubs the page already fetched, keyed by the
/// account path the scan asks for.
struct SuppliedXpubSource {
    by_path: std::collections::HashMap<String, (String, String)>,
}

impl DeviceXpubSource for SuppliedXpubSource {
    fn account_xpub(&mut self, path: &str, _network: wallet::Network, _show_display: bool) -> Result<(String, String), String> {
        self.by_path
            .get(path)
            .cloned()
            .ok_or_else(|| format!("the page supplied no xpub for {path}"))
    }
}

/// POST /api/tools/xpub-scan/device — the Trezor explorer with the device I/O done by the
/// page (`/hw/` module over WebUSB, D59): exactly [`xpub_scan_trezor`]'s scan over the
/// supplied xpubs. Every requested type must be supplied — a gap is the page's bug, a 400,
/// not a device failure.
pub async fn xpub_scan_device(
    State(state): State<Arc<AppState>>,
    Json(req): Json<XpubScanDeviceReq>,
) -> ApiResult<Json<XpubScanTrezorResp>> {
    let network = state.network();
    let fp = parse_fingerprint(&req.fingerprint)?;
    let account = req.account.unwrap_or(0);
    let mut by_path = std::collections::HashMap::new();
    for a in &req.accounts {
        let st = parse_script_type(a.script_type.trim())?;
        by_path.insert(
            st.derivation_path_for_account(network, account),
            (a.xpub.trim().to_string(), fp.to_string()),
        );
    }
    let requested: Vec<ScriptType> = match req.script_type.as_deref().map(str::trim) {
        Some("all") => ScriptType::ALL.to_vec(),
        Some(s) if !s.is_empty() => vec![parse_script_type(s)?],
        _ => Vec::new(), // the scan below answers the "script_type is required" 400
    };
    for st in &requested {
        let path = st.derivation_path_for_account(network, account);
        if !by_path.contains_key(&path) {
            return Err(ApiError::bad_request(format!(
                "no xpub supplied for {} ({path})", st.db_str()
            )));
        }
    }
    let inner = XpubScanTrezorReq {
        script_type: req.script_type,
        account: req.account,
        gap_limit: req.gap_limit,
        show_display: None,
    };
    Ok(Json(xpub_scan_trezor_with(state, inner, Box::new(SuppliedXpubSource { by_path })).await?))
}

// ---------- D64: hidden-wallet (passphrase) protection, set on the device from the tool ----------

/// What the device says about itself for the passphrase-protection tool.
#[derive(Serialize)]
pub struct DevicePassphraseResp {
    /// Hidden-wallet (BIP39 passphrase) protection enabled on the device.
    pub enabled: bool,
    /// The device's label, when it has one.
    pub label: Option<String>,
    /// The model string the device reports (`"T"`, `"1"`, `"Safe 3"`, …).
    pub model: String,
}

/// POST body for `/tools/trezor/passphrase-protection`: the setting wanted.
#[derive(Deserialize)]
pub struct DevicePassphraseReq {
    pub enabled: bool,
}

/// The device boundary of the passphrase-protection tool: read the setting, or set it and
/// read it back. Stubbed by tests — the rig must never touch the machine's real Trezor.
pub trait DevicePassphraseSetting: Send {
    fn get(&mut self) -> Result<trezor::DeviceSettings, String>;
    fn set(&mut self, enabled: bool) -> Result<trezor::DeviceSettings, String>;
}

/// The real device on the server's USB.
struct TrezorPassphraseSetting;
impl DevicePassphraseSetting for TrezorPassphraseSetting {
    fn get(&mut self) -> Result<trezor::DeviceSettings, String> {
        trezor::TrezorService::new()
            .passphrase_protection()
            .map_err(|e| format!("trezor passphrase-protection: {e}"))
    }
    fn set(&mut self, enabled: bool) -> Result<trezor::DeviceSettings, String> {
        let mut handler = trezor::OnDevice;
        trezor::TrezorService::new()
            .set_passphrase_protection(enabled, &mut handler)
            .map_err(|e| format!("trezor passphrase-protection: {e}"))
    }
}

/// GET /tools/trezor/passphrase-protection — whether hidden-wallet protection is on, read
/// from the Trezor on the server's USB. The browser path (D59) reads it from the device
/// directly (`get_info().passphrase_protection`) and never calls this.
pub async fn trezor_passphrase_get(
    State(state): State<Arc<AppState>>,
) -> ApiResult<Json<DevicePassphraseResp>> {
    Ok(Json(trezor_passphrase_get_with(state, Box::new(TrezorPassphraseSetting)).await?))
}

/// POST /tools/trezor/passphrase-protection `{enabled}` — turn hidden-wallet protection on
/// or off on the Trezor on the server's USB; the user confirms on the device's screen.
/// Answers the setting re-read from the device, and refuses to claim a change the device
/// does not report.
pub async fn trezor_passphrase_set(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DevicePassphraseReq>,
) -> ApiResult<Json<DevicePassphraseResp>> {
    Ok(Json(trezor_passphrase_set_with(state, req, Box::new(TrezorPassphraseSetting)).await?))
}

/// The read with its device boundary injected. Needs no vault: the setting lives in the
/// device, and nothing is stored.
pub async fn trezor_passphrase_get_with(
    _state: Arc<AppState>,
    mut device: Box<dyn DevicePassphraseSetting>,
) -> ApiResult<DevicePassphraseResp> {
    let s = tokio::task::spawn_blocking(move || device.get())
        .await
        .map_err(|e| ApiError::internal(format!("device task: {e}")))?
        .map_err(ApiError::internal)?;
    Ok(device_passphrase_resp(s))
}

/// The change with its device boundary injected. Device I/O runs on a blocking thread with
/// no store lock held; an audit line is written when a vault is open (the setting itself
/// lives in the device, not here).
pub async fn trezor_passphrase_set_with(
    state: Arc<AppState>,
    req: DevicePassphraseReq,
    mut device: Box<dyn DevicePassphraseSetting>,
) -> ApiResult<DevicePassphraseResp> {
    let want = req.enabled;
    let s = tokio::task::spawn_blocking(move || device.set(want))
        .await
        .map_err(|e| ApiError::internal(format!("device task: {e}")))?
        .map_err(ApiError::internal)?;
    if s.passphrase_protection != want {
        return Err(ApiError::internal(format!(
            "the device reports passphrase protection {} after the change — expected {}; check the device and try again",
            on_off(s.passphrase_protection),
            on_off(want)
        )));
    }
    if let Ok(store) = state.store_guard() {
        log_event(
            &store,
            "device.passphrase_protection",
            &format!("enabled={want} path=server-usb model={}", s.model),
        );
    }
    Ok(device_passphrase_resp(s))
}

fn device_passphrase_resp(s: trezor::DeviceSettings) -> DevicePassphraseResp {
    DevicePassphraseResp { enabled: s.passphrase_protection, label: s.label, model: s.model }
}

fn on_off(b: bool) -> &'static str {
    if b { "ON" } else { "OFF" }
}

/// The Trezor explorer with its device boundary injected (tests stub it; the route passes
/// [`TrezorXpubSource`]). Device I/O and the chain scan both run on a blocking thread with
/// no store lock held; the vault must be open (chain settings live in it).
pub async fn xpub_scan_trezor_with(
    state: Arc<AppState>,
    req: XpubScanTrezorReq,
    mut source: Box<dyn DeviceXpubSource>,
) -> ApiResult<XpubScanTrezorResp> {
    let network = state.network();
    drop(state.store_guard()?); // open-vault check, dropped before anything slow
    let types: Vec<ScriptType> = match req.script_type.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => {
            return Err(ApiError::bad_request(
                "script_type is required — 'wpkh' (Native SegWit), 'pkh' (Legacy), \
                 'sh-wpkh' (Nested SegWit), 'tr' (Taproot), or 'all' (every type; the device \
                 prompts once per type)",
            ))
        }
        Some("all") => ScriptType::ALL.to_vec(),
        Some(s) => vec![parse_script_type(s)?],
    };
    let account = req.account.unwrap_or(0);
    if account >= 0x8000_0000 {
        return Err(ApiError::bad_request("account must be below 2147483648"));
    }
    let gap_limit = req.gap_limit.unwrap_or(20);
    if !(1..=MAX_SCAN_GAP).contains(&gap_limit) {
        return Err(ApiError::bad_request(format!("gap_limit must be between 1 and {MAX_SCAN_GAP}")));
    }
    let show_display = req.show_display.unwrap_or(false);
    let backend = state.chain_backend()?;
    let branches: Vec<Vec<u32>> = vec![vec![0], vec![1]];
    let accounts = tokio::task::spawn_blocking(move || -> ApiResult<Vec<XpubScanTrezorAccount>> {
        // Device first (fail before any chain traffic if it is absent/locked), then the scan.
        let mut fetched: Vec<DeviceAccount> = Vec::with_capacity(types.len());
        for st in &types {
            let path = st.derivation_path_for_account(network, account);
            let (xpub, fingerprint) = source
                .account_xpub(&path, network, show_display)
                .map_err(ApiError::internal)?;
            // The same probe-grade validation the pasted explorer applies (right network,
            // parseable, public) — a device answer is not trusted blindly either.
            let probe = wallet::descriptor_for(*st, &xpub, network)?;
            WatchWallet::from_descriptor(&probe, network)?;
            fetched.push(DeviceAccount { script_type: st.db_str().to_string(), path, xpub, fingerprint });
        }
        let svc = chain::ChainService::new(backend, network)?;
        let mut out = Vec::with_capacity(fetched.len());
        for (st, acct) in types.iter().zip(fetched) {
            let (rows, truncated) = scan_xpub_branches(&svc, network, *st, &acct.xpub, &branches, gap_limit)?;
            let used = rows.iter().filter(|r| r.used).count();
            let funded = rows.iter().filter(|r| r.balance_sats != 0).count();
            let total_balance_sats: i64 = rows.iter().map(|r| r.balance_sats).sum();
            out.push(XpubScanTrezorAccount {
                script_type: acct.script_type,
                path: acct.path,
                xpub: acct.xpub,
                fingerprint: acct.fingerprint,
                sub_paths: vec!["0".into(), "1".into()],
                scanned: rows.len(),
                used,
                funded,
                total_balance_sats,
                truncated,
                addresses: rows,
            });
        }
        Ok(out)
    })
    .await
    .map_err(|e| ApiError::internal(format!("scan task: {e}")))??;

    {
        let store = state.store_guard()?;
        log_event(
            &store,
            "tools.xpub_scan_trezor",
            &format!(
                "account={account} gap={gap_limit} types={} scanned={} used={} funded={} total_sats={}",
                accounts.iter().map(|a| a.script_type.as_str()).collect::<Vec<_>>().join(","),
                accounts.iter().map(|a| a.scanned).sum::<usize>(),
                accounts.iter().map(|a| a.used).sum::<usize>(),
                accounts.iter().map(|a| a.funded).sum::<usize>(),
                accounts.iter().map(|a| a.total_balance_sats).sum::<i64>(),
            ),
        );
    }
    Ok(XpubScanTrezorResp { network: format!("{network:?}"), account, gap_limit, accounts })
}

// ---------- helpers ----------

/// The required `script_type` of an import, resolved to the descriptor types to create.
/// One concrete type, or `"all"` — the multi-script safety net for an old wallet whose funds
/// may sit on legacy/nested/taproot addresses (P2.5) — which is source-only: the destination
/// derives every output address from a single descriptor, so it must pick exactly one type.
/// Missing/empty is a hard 400: silently defaulting to four descriptors is what confused
/// users ("imported … 4 descriptors"), and silently defaulting to one would hide funds.
fn parse_import_script_types(role: &str, script_type: Option<&str>) -> ApiResult<Vec<ScriptType>> {
    let st = script_type.map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
        ApiError::bad_request(
            "script_type is required — 'wpkh' (Native SegWit), 'pkh' (Legacy), \
             'sh-wpkh' (Nested SegWit), 'tr' (Taproot), or 'all' (source only: scan every type)",
        )
    })?;
    if st == "all" {
        if role == "new" {
            return Err(ApiError::bad_request(
                "the destination wallet uses a single script type — choose one \
                 (e.g. 'wpkh' for Native SegWit)",
            ));
        }
        return Ok(ScriptType::ALL.to_vec());
    }
    if st == "wsh" {
        return Err(ApiError::bad_request(if role == "old" {
            "this import takes one single-signature xpub — a P2WSH multisig source is \
             imported with the multisig import (paste its descriptor from the coordinator)"
        } else {
            "a multisig destination is imported with the multisig import (paste its \
             descriptor, or enter the cosigners), not from one xpub"
        }));
    }
    Ok(vec![parse_script_type(st)?])
}

/// A script type named in a REQUEST: single-signature only. `wsh` is refused here so no
/// xpub/device/explorer route ever tries to build a multisig from one key (the Trezor
/// explorer would prompt the device before failing) — the multisig import has its own
/// route (decision #16). Rows read back from the DB go through [`parse_stored_script_type`].
fn parse_script_type(s: &str) -> ApiResult<ScriptType> {
    Ok(match s {
        "pkh" => ScriptType::Pkh,
        "sh-wpkh" | "shwpkh" => ScriptType::ShWpkh,
        "wpkh" => ScriptType::Wpkh,
        "tr" => ScriptType::Tr,
        "wsh" => {
            return Err(ApiError::bad_request(
                "'wsh' (P2WSH multisig) is imported with the multisig import (paste the \
                 descriptor) — this field takes a single-signature type: pkh, sh-wpkh, wpkh, tr",
            ))
        }
        other => return Err(ApiError::bad_request(format!("unknown script_type '{other}'"))),
    })
}

/// A script type as STORED in a wallet row — every request type plus the multisig
/// destination's `wsh`.
fn parse_stored_script_type(s: &str) -> ApiResult<ScriptType> {
    if s == "wsh" {
        return Ok(ScriptType::Wsh);
    }
    parse_script_type(s)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn log_event(store: &store::Store, kind: &str, detail: &str) {
    let _ = store.conn().execute(
        "INSERT INTO events (kind, detail) VALUES (?1, ?2)",
        rusqlite::params![kind, detail],
    );
}

fn latest_plan_id(store: &store::Store) -> Option<i64> {
    store
        .conn()
        .query_row("SELECT id FROM plans ORDER BY id DESC LIMIT 1", [], |r| r.get(0))
        .ok()
}

/// The descriptor of the source wallet ROW that owns a specific coin — by `wallet_id`,
/// never by script type (decision #14 / R10: two accounts of one type are two rows with
/// two origins; an account-1 input built under account 0's descriptor is either not found
/// by BDK or refused by the device at signing with "Forbidden key path"). A coin recorded
/// under a SUPERSEDED source wallet cannot be spent with the current key (D50) and says
/// so; an outpoint the store never synced is refused rather than guessed from "whichever
/// active descriptor holds funds" — the P2.5-era fallback that R10 removed.
fn descriptor_for_outpoint(store: &store::Store, outpoint: &str) -> ApiResult<String> {
    let row: Option<(String, i64)> = store.conn().query_row(
        "SELECT w.descriptor, w.active FROM utxos u JOIN wallets w ON w.id = u.wallet_id
         WHERE u.outpoint = ?1",
        [outpoint], |r| Ok((r.get(0)?, r.get(1)?))).ok();
    match row {
        Some((_, 0)) => Err(ApiError::conflict(format!(
            "input {outpoint} belongs to a source wallet that has since been replaced — \
             the current source key cannot spend it. Reset the plan and re-sync the \
             source wallet"))),
        Some((descriptor, _)) => Ok(descriptor),
        None => Err(ApiError::conflict(format!(
            "input {outpoint} is not a synced coin of the source wallet — sync the source \
             wallet, then build again"))),
    }
}

/// Decision #14: the ACTIVE source wallet rows a plan may draw from, resolved from the
/// caller's `source_wallet_ids` — every id must be an active source row (a superseded or
/// destination id is a 400, never a silently empty scope). `None` = every active row.
/// Returns `(id, script_type, account)` per row for the plan's notes and events.
fn resolve_source_scope(
    store: &store::Store,
    ids: Option<&[i64]>,
) -> ApiResult<Option<Vec<(i64, String, u32)>>> {
    let Some(ids) = ids else { return Ok(None) };
    if ids.is_empty() {
        return Err(ApiError::bad_request(
            "source_wallet_ids must name at least one source wallet row (omit it to plan over every account)",
        ));
    }
    let mut rows = Vec::with_capacity(ids.len());
    for id in ids {
        if rows.iter().any(|(r, _, _)| r == id) {
            continue;
        }
        let row: Option<(String, u32)> = store.conn().query_row(
            "SELECT script_type, account FROM wallets WHERE id = ?1 AND role = 'old' AND active = 1",
            [id], |r| Ok((r.get(0)?, r.get(1)?))).ok();
        match row {
            Some((st, account)) => rows.push((*id, st, account)),
            None => return Err(ApiError::bad_request(format!(
                "source wallet id {id} is not an active source wallet row — pick ids from \
                 GET /wallets (role old, active)"))),
        }
    }
    Ok(Some(rows))
}

/// The scope line a plan's notes and `plan.generated` event carry (decision #14), e.g.
/// `2 of 3 source accounts (wpkh·0, tr·0)`. `None` when the plan spans every active row
/// (the default); the notes then say nothing extra.
fn describe_scope(store: &store::Store, scope: Option<&[(i64, String, u32)]>) -> ApiResult<Option<String>> {
    let Some(scope) = scope else { return Ok(None) };
    let total: i64 = store.conn().query_row(
        "SELECT count(*) FROM wallets WHERE role = 'old' AND active = 1", [], |r| r.get(0))?;
    let names = scope
        .iter()
        .map(|(_, st, account)| format!("{st}·{account}"))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(Some(format!("{} of {total} source accounts ({names})", scope.len())))
}

/// The unclaimed coins a plan may spend: only rows of an ACTIVE source wallet (D50 —
/// defense in depth behind the sync route's set check: a row under a superseded wallet id
/// would be planned, then fail every build because the active key cannot spend it), and —
/// decision #14 — only those of the wallet rows in `scope` when one is given (ids already
/// validated by [`resolve_source_scope`]).
fn load_planner_utxos(store: &store::Store, scope: Option<&[i64]>) -> ApiResult<Vec<planner::InputUtxo>> {
    let scope_sql = match scope {
        Some(ids) => format!(
            " AND u.wallet_id IN ({})",
            ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",")
        ),
        None => String::new(),
    };
    load_source_coins(store, &format!("u.spent_in_plan = 0{scope_sql}"))
}

/// The coins a plan is asked to move and the rest of `coins`: everything and nothing without a
/// selection.
fn select_coins(coins: Vec<planner::InputUtxo>, selected: Option<&[String]>) -> (Vec<planner::InputUtxo>, Vec<planner::InputUtxo>) {
    let Some(selected) = selected else { return (coins, Vec::new()) };
    let selected: std::collections::HashSet<&str> = selected.iter().map(String::as_str).collect();
    coins.into_iter().partition(|u| selected.contains(u.outpoint.as_str()))
}

/// The coins of ACTIVE source wallet rows matching `filter` (SQL over `u` = utxos), as the
/// planner reads them. [`load_planner_utxos`] asks for the unclaimed ones; Redraw for the
/// ones its plan claims.
fn load_source_coins(store: &store::Store, filter: &str) -> ApiResult<Vec<planner::InputUtxo>> {
    let mut stmt = store.conn().prepare(&format!(
        "SELECT u.outpoint, u.amount_sats, u.script_type, u.confirmations, w.descriptor, u.address, u.key_visible
         FROM utxos u JOIN wallets w ON w.id = u.wallet_id AND w.active = 1 AND w.role = 'old'
         WHERE {filter}",
    ))?;
    let rows = stmt
        .query_map([], |r| {
            let st: String = r.get(2)?;
            let descriptor: String = r.get(4)?;
            let corrupt = |why: String| rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, why.into());
            Ok(planner::InputUtxo {
                address: r.get(5)?,
                outpoint: r.get(0)?,
                amount_sats: r.get(1)?,
                script_type: match st.as_str() {
                    "pkh" => planner::ScriptType::Pkh,
                    "sh-wpkh" => planner::ScriptType::ShWpkh,
                    "wpkh" => planner::ScriptType::Wpkh,
                    "tr" => planner::ScriptType::Tr,
                    // Decision #20 (D118): a multisig source coin, sized from its policy's
                    // k and n (a 2-of-3 input is ~105 vB, not 68) — the fee, the fee
                    // guard and the smallest-output rule all read this.
                    "wsh" => {
                        let (k, n) = wallet::sortedmulti_k_n(&descriptor)
                            .and_then(|(k, n)| Some((u8::try_from(k).ok()?, u8::try_from(n).ok()?)))
                            .ok_or_else(|| corrupt("multisig source coin whose wallet row is not a sortedmulti policy".into()))?;
                        planner::ScriptType::WshMulti { k, n }
                    }
                    // Anything else is a corrupt row, never silently "taproot".
                    other => return Err(corrupt(format!("source coin with unknown script type '{other}'"))),
                },
                confirmations: r.get(3)?,
                key_exposure: match r.get(6)? {
                    Some(true) => planner::KeyExposure::Visible,
                    Some(false) => planner::KeyExposure::Hidden,
                    None => planner::KeyExposure::NotKnown,
                },
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}


/// `(total_input_sats, total_fee_sats, completion_unix, unknown_amount_txs)` of a plan,
/// per tx through [`tx_amounts`] — the same resolution `/plan/detail` and the pre-sign
/// table use (D56), so the three cannot disagree and none depends on the `utxos` rows the
/// confirm pass prunes. The totals cover the txs whose amounts are known; the fourth value
/// counts the rest (regtest e2e F5: this used to answer the OUTPUT sum as the input total
/// and a flat `total_fee_sats: 0`; audit §7 note 31: 0 after pruning).
fn plan_aggregates(store: &store::Store, network: wallet::Network, plan_id: i64) -> ApiResult<(u64, u64, u64, usize)> {
    let mut stmt = store
        .conn()
        .prepare("SELECT id, spec FROM planned_txs WHERE plan_id = ?1")?;
    let rows: Vec<(i64, String)> = stmt
        .query_map([plan_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut total_in = 0u64;
    let mut total_fee = 0u64;
    let mut completion = 0u64;
    let mut unknown = 0usize;
    for (id, s) in rows {
        let v: serde_json::Value = serde_json::from_str(&s).unwrap_or(serde_json::json!({}));
        let a = tx_amounts(store, network, id, &v);
        match (a.input_sats, a.fee_sats) {
            (Some(i), Some(f)) => {
                total_in += i;
                total_fee += f;
            }
            _ => unknown += 1,
        }
        completion = completion.max(v["not_after"].as_u64().unwrap_or(0));
    }
    Ok((total_in, total_fee, completion, unknown))
}


// ---------- multisig destination (decision #16) ----------

/// One cosigner row of the multisig form.
#[derive(Deserialize, Clone, Debug)]
pub struct CosignerReq {
    /// The cosigner's BIP48 account key: `xpub`/`tpub`, or the SLIP-132 `Zpub`/`Vpub`
    /// form (converted).
    pub key: String,
    /// The MASTER fingerprint of the cosigner's seed (8 hex), if known.
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// The key's derivation path (`m/48'/coin'/account'/2'`), if known. Needs the
    /// fingerprint next to it.
    #[serde(default)]
    pub path: Option<String>,
}

/// `POST /wallets/new/import-multisig` — exactly one of `descriptor` or
/// (`threshold` + `cosigners`).
#[derive(Deserialize, Clone, Debug)]
pub struct ImportMultisigReq {
    /// The coordinator's output descriptor: `wsh(sortedmulti(k, …))`, checksum optional.
    #[serde(default)]
    pub descriptor: Option<String>,
    /// Signatures required, with `cosigners`.
    #[serde(default)]
    pub threshold: Option<usize>,
    #[serde(default)]
    pub cosigners: Option<Vec<CosignerReq>>,
    #[serde(default)]
    pub label: Option<String>,
}

/// POST /wallets/new/import-multisig — import a P2WSH `sortedmulti` policy as the
/// destination wallet (decision #16), from the coordinator's descriptor or from the
/// cosigner form. Persisted through the same active-set / replace / cursor-continuity
/// rules as every other import (`persist_wallet_import`), as one `wsh` row whose
/// descriptor is the canonical policy and whose identity is the sorted cosigner set.
///
/// The response carries the canonical descriptor and the first three receive addresses
/// (derived offline, nothing recorded or queried) so the user can compare them with the
/// coordinator's receive tab; `POST /wallets/new/verify-address` adds the device screen.
pub async fn import_multisig(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ImportMultisigReq>,
) -> ApiResult<Json<ImportResp>> {
    let network = state.network();
    let policy = policy_from_request(&req, network)?;
    let descriptor = policy.to_descriptor();
    // The same construction the planner does: refuses anything BDK cannot derive from.
    WatchWallet::from_descriptor(&descriptor, network)?;
    let identity = policy.identity();
    let xpubs = policy.xpub_strings();
    let fingerprints: Vec<String> = policy
        .cosigners
        .iter()
        .filter_map(|c| c.fingerprint.map(|f| f.to_string()))
        .collect();

    let store = state.store_guard()?;
    let warning = check_cross_role_identity(
        &store,
        "new",
        &xpubs.iter().map(String::as_str).collect::<Vec<_>>(),
        &fingerprints.iter().map(String::as_str).collect::<Vec<_>>(),
        &[descriptor.as_str()],
    )?
    .map(|w| {
        // The single-sig wording ("same seed, different account") is right in substance
        // — one cosigner's seed is the source seed — but name the cosigner.
        format!("{w} — one cosigner of the destination multisig is the source seed; \
                 the other cosigners do not make a compromised source seed safe")
    });
    let entries = [ImportEntry {
        script_type: ScriptType::Wsh,
        account: 0,
        descriptor: &descriptor,
        identity: &identity,
    }];
    let outcome = persist_wallet_import(&store, "new", req.label.as_deref(), "multisig", None, &entries)?;
    log_event(&store, "wallet.imported", &format!(
        "role=new descriptors=1 accounts=wsh@0(policy) kind=sortedmulti policy={} origins={} replaced={}",
        policy.label(), fingerprints.len(), outcome.replaced));

    Ok(Json(ImportResp {
        wallet_id: outcome.first_id,
        role: "new".to_string(),
        descriptors: 1,
        replaced: outcome.replaced,
        captured: Vec::new(),
        account: None,
        path: None,
        warning,
        taproot_warning: None,
        discovery: None,
        multisig: Some(multisig_summary(&policy)?),
    }))
}

/// The policy a multisig import request describes — descriptor OR form, never both.
fn policy_from_request(req: &ImportMultisigReq, network: wallet::Network) -> ApiResult<wallet::MultisigPolicy> {
    let descriptor = req.descriptor.as_deref().map(str::trim).filter(|d| !d.is_empty());
    let form = req.cosigners.as_ref().filter(|c| !c.is_empty());
    match (descriptor, form) {
        (Some(_), Some(_)) => Err(ApiError::bad_request(
            "give the descriptor OR the cosigner rows, not both",
        )),
        (Some(d), None) => Ok(wallet::MultisigPolicy::parse_descriptor(d, network)?),
        (None, Some(rows)) => {
            let threshold = req.threshold.ok_or_else(|| {
                ApiError::bad_request("threshold is required with the cosigner rows (e.g. 2 for a 2-of-3)")
            })?;
            let inputs: Vec<wallet::CosignerInput> = rows
                .iter()
                .map(|r| wallet::CosignerInput {
                    key: r.key.as_str(),
                    fingerprint: r.fingerprint.as_deref(),
                    path: r.path.as_deref(),
                })
                .collect();
            Ok(wallet::MultisigPolicy::from_form(threshold, &inputs, network)?)
        }
        (None, None) => Err(ApiError::bad_request(
            "paste the wallet's output descriptor (wsh(sortedmulti(…))) or enter the \
             threshold and the cosigner rows",
        )),
    }
}

fn multisig_summary(policy: &wallet::MultisigPolicy) -> ApiResult<MultisigSummary> {
    Ok(MultisigSummary {
        threshold: policy.threshold,
        n: policy.n(),
        label: policy.label(),
        descriptor: policy.to_descriptor(),
        cosigners: policy
            .cosigners
            .iter()
            .enumerate()
            .map(|(i, c)| CosignerSummary {
                position: i + 1,
                fingerprint: c.fingerprint.map(|f| f.to_string()),
                path: c.path_string(),
                account: c.account(),
                xpub: c.xpub.to_string(),
            })
            .collect(),
        first_addresses: policy.derive_addresses(0, 3)?,
    })
}

// ---------- multisig source (decision #20 / D118) ----------

/// `POST /wallets/old/import-multisig` — the coordinator's output descriptor of the
/// multisig being migrated FROM.
#[derive(Deserialize, Clone, Debug)]
pub struct ImportMultisigSourceReq {
    /// `wsh(sortedmulti(k, …))` as Sparrow exports it (Wallet → Settings → Export →
    /// Output Descriptor): both chains `<0;1>/*` or the receive chain `/0/*`, every
    /// cosigner with its `[fingerprint/48'/coin'/account'/2']` origin.
    #[serde(default)]
    pub descriptor: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
}

/// One cosigner of an imported multisig source, as the import result lists it.
#[derive(Serialize, Clone, Debug)]
pub struct SourceCosigner {
    pub fingerprint: String,
    /// `m/48'/coin'/account'/2'`.
    pub path: String,
    pub xpub: String,
}

/// What a multisig source import persisted: the policy, its cosigners, and the first
/// receive AND change addresses (derived offline) to compare with the coordinator — a
/// source's change coins are coins to migrate too, so both chains must match.
#[derive(Serialize, Clone, Debug)]
pub struct ImportMultisigSourceResp {
    pub wallet_id: i64,
    pub label: Option<String>,
    pub threshold: usize,
    pub n: usize,
    pub cosigners: Vec<SourceCosigner>,
    pub first_receive: Vec<String>,
    pub first_change: Vec<String>,
    /// Saved-with-a-caveat notes: the same-seed warning (a cosigner shares its seed with
    /// the destination), and the replaced-row note when the multisig this import replaced
    /// at its BIP48 account was a DIFFERENT policy. Empty when there is nothing to say.
    pub warnings: Vec<String>,
    /// Active rows this import superseded (the previous multisig source at this BIP48
    /// account — the same policy re-imported, or a different one), 0 for a first import.
    pub replaced: usize,
}

/// POST /wallets/old/import-multisig — import a P2WSH `sortedmulti` policy as a SOURCE
/// wallet (decision #20 / D118). Signing stays in the coordinator: longship hands out each
/// transaction's PSBT and combines what comes back (`submit-signed`). No device is needed.
///
/// Stored as one `wsh` row of role `old` (source `descriptor`, the canonical `<0;1>/*`
/// descriptor, the cosigners' BIP48 account), BESIDE any single-sig source rows: a plan
/// may mix both kinds, each transaction signed the way its coin needs. One multisig source
/// is kept per BIP48 account (the vault's one-active-row-per-account index): importing a
/// policy at the same account replaces that row under the usual rules
/// (`persist_wallet_import`) — and when the replaced row was a DIFFERENT policy (Sparrow
/// files every multisig at account 0), the answer warns, naming it: its coins are no
/// longer part of the migration. Only native P2WSH `sortedmulti` is accepted for now; every
/// other descriptor is refused naming what was pasted (`parse_source_descriptor`).
pub async fn import_multisig_source(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ImportMultisigSourceReq>,
) -> ApiResult<Json<ImportMultisigSourceResp>> {
    let network = state.network();
    let pasted = req.descriptor.as_deref().map(str::trim).filter(|d| !d.is_empty()).ok_or_else(|| {
        ApiError::bad_request(
            "paste the multisig wallet's output descriptor from your coordinator \
             (Sparrow: Wallet → Settings → Export → Output Descriptor) — wsh(sortedmulti(…))",
        )
    })?;
    let policy = wallet::MultisigPolicy::parse_source_descriptor(pasted, network)?;
    // The row's account (decision #14's slot): the BIP48 account every cosigner sits at.
    // Cosigners at different accounts are refused rather than filed under one of them.
    let accounts: Vec<Option<u32>> = policy.cosigners.iter().map(|c| c.account()).collect();
    let account = match accounts.first().copied().flatten() {
        Some(a) if accounts.iter().all(|x| *x == Some(a)) => a,
        _ => {
            let mut named: Vec<String> =
                accounts.iter().map(|a| a.map(|a| a.to_string()).unwrap_or_else(|| "?".into())).collect();
            named.sort();
            named.dedup();
            return Err(ApiError::bad_request(format!(
                "the cosigners sit at different BIP48 accounts ({}) — this import files a \
                 multisig source under one account, so every cosigner key must come from \
                 the same account m/48'/coin'/N'/2'",
                named.join(", ")
            )));
        }
    };
    let descriptor = policy.to_descriptor();
    // The same construction sync and build do: refuses anything BDK cannot derive from.
    WatchWallet::from_descriptor(&descriptor, network)?;
    let identity = policy.identity();
    let xpubs = policy.xpub_strings();
    let fingerprints: Vec<String> =
        policy.cosigners.iter().filter_map(|c| c.fingerprint.map(|f| f.to_string())).collect();
    let first_receive = policy.derive_addresses(0, 3)?;
    let first_change = policy.derive_change_addresses(0, 3)?;

    let store = state.store_guard()?;
    let same_seed = check_cross_role_identity(
        &store,
        "old",
        &xpubs.iter().map(String::as_str).collect::<Vec<_>>(),
        &fingerprints.iter().map(String::as_str).collect::<Vec<_>>(),
        &[descriptor.as_str()],
    )?
    .map(|w| {
        format!("{w} — a cosigner of this source multisig shares its seed with the \
                 destination; the destination does not escape that seed")
    });
    // The multisig source this import replaces, when it is a DIFFERENT policy at the same
    // BIP48 account: read before the import deactivates it. Its coins stop being scanned
    // and planned, and `dropped` cannot say so (wsh·N is still covered), so it is named here.
    use rusqlite::OptionalExtension;
    let other_policy: Option<wallet::MultisigPolicy> = store
        .conn()
        .query_row(
            "SELECT descriptor FROM wallets WHERE role = 'old' AND script_type = 'wsh' AND account = ?1 AND active = 1",
            [account],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|d| wallet::MultisigPolicy::parse_descriptor(&d, network).ok())
        .filter(|p| p.identity() != identity);
    let entries = [ImportEntry { script_type: ScriptType::Wsh, account, descriptor: &descriptor, identity: &identity }];
    let label = req.label.as_deref().map(str::trim).filter(|l| !l.is_empty());
    let outcome = persist_wallet_import(&store, "old", label, "descriptor", None, &entries)?;
    let mut warnings: Vec<String> = same_seed.into_iter().collect();
    if !outcome.dropped.is_empty() {
        warnings.push(dropped_accounts_warning("old", &outcome.dropped));
    }
    if let Some(p) = other_policy.filter(|_| outcome.replaced > 0) {
        let fps: Vec<String> =
            p.cosigners.iter().filter_map(|c| c.fingerprint.map(|f| f.to_string())).collect();
        warnings.push(format!(
            "this import REPLACED a different multisig source: the {} multisig (fingerprints {}) \
             at BIP48 account {account}. One multisig source is kept per BIP48 account, so that \
             multisig's coins are no longer scanned or migrated. To move both, finish \
             migrating this one, then import that descriptor again",
            p.label(),
            if fps.is_empty() { "none".to_string() } else { fps.join(", ") },
        ));
    }
    // threshold / n only: the diagnostic log keeps this event (no key, no address).
    log_event(&store, "wallet.imported_multisig_source", &format!(
        "threshold={} n={}", policy.threshold, policy.n()));

    Ok(Json(ImportMultisigSourceResp {
        wallet_id: outcome.first_id,
        label: label.map(String::from),
        threshold: policy.threshold,
        n: policy.n(),
        cosigners: policy
            .cosigners
            .iter()
            .map(|c| SourceCosigner {
                fingerprint: c.fingerprint.map(|f| f.to_string()).unwrap_or_default(),
                path: c.path_string().unwrap_or_default(),
                xpub: c.xpub.to_string(),
            })
            .collect(),
        first_receive,
        first_change,
        warnings,
        replaced: outcome.replaced,
    }))
}

// ---------- multisig source: signing through the coordinator (decision #20 / D118) ----------

/// How a planned tx is signed (decision #20): `Some` for a tx spending a multisig coin —
/// signed in the coordinator, combined here — with the signatures it needs (`k`) and
/// holds; `None` for a single-sig coin (the device, or a pasted signed PSBT, as before).
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signatures {
    pub have: usize,
    pub need: usize,
}

/// `(k, n)` of a `k`-of-`n` CHECKMULTISIG witness script (`OP_k <key>… OP_n
/// OP_CHECKMULTISIG`); `None` for anything else.
fn multisig_script_kn(script: &bdk_wallet::bitcoin::Script) -> Option<(usize, usize)> {
    // The one parser of the shape, shared with the signature checks (review 2026-11-01).
    wallet::parse_multisig_script(script).map(|(k, keys)| (k, keys.len()))
}

/// The signatures of a multisig tx, read from what the vault holds for it — the newest
/// blob first, because the coin rows are pruned at confirmation and the unsigned PSBTs
/// later, while the signed bytes are kept for good:
/// - signed raw hex: the witness script is the last witness item → `have = need = k`;
/// - a PSBT (unsigned, or a merged partial): its witness script gives `k`; `have` is the
///   smallest number of signatures over its inputs (each one was verified when it was
///   merged), or `k` once finalized;
/// - nothing built yet: the coin's wallet row — a `wsh` source row's policy gives `k`.
///
/// `None` = a single-sig tx.
fn tx_multisig_signatures(store: &store::Store, id: i64) -> Option<Signatures> {
    use bdk_wallet::bitcoin::psbt::Psbt;
    use bdk_wallet::bitcoin::Transaction;
    // A vault that never held a multisig source has no multisig tx: one indexed look
    // instead of a PSBT parse per row on the polled lists (review 2026-11-01).
    let any_multisig_source: bool = store
        .conn()
        .query_row("SELECT EXISTS(SELECT 1 FROM wallets WHERE role = 'old' AND script_type = 'wsh')", [], |r| r.get(0))
        .unwrap_or(true);
    if !any_multisig_source {
        return None;
    }
    let newest: Option<(String, String)> = store
        .conn()
        .query_row(
            "SELECT kind, psbt_base64 FROM psbts WHERE planned_tx_id = ?1 ORDER BY id DESC LIMIT 1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    match newest {
        Some((kind, blob)) if kind == "signed" => {
            let tx: Transaction = bdk_wallet::bitcoin::consensus::encode::deserialize_hex(blob.trim()).ok()?;
            let script = tx.input.first()?.witness.last()?;
            let (k, _) = multisig_script_kn(bdk_wallet::bitcoin::Script::from_bytes(script))?;
            Some(Signatures { have: k, need: k })
        }
        Some((_, blob)) => {
            let psbt: Psbt = blob.trim().parse().ok()?;
            let k = psbt.inputs.iter().find_map(|i| {
                i.witness_script.as_ref().and_then(|s| multisig_script_kn(s)).or_else(|| {
                    let w = i.final_script_witness.as_ref()?;
                    multisig_script_kn(bdk_wallet::bitcoin::Script::from_bytes(w.last()?))
                })
            })?.0;
            let have = psbt
                .inputs
                .iter()
                .map(|i| if i.final_script_witness.is_some() { k } else { i.partial_sigs.len().min(k) })
                .min()
                .unwrap_or(0);
            Some(Signatures { have, need: k })
        }
        None => {
            let SourceWallet { script_type, descriptor } = tx_source_wallet(store, id)?;
            if script_type != "wsh" {
                return None;
            }
            let (k, _) = wallet::sortedmulti_k_n(&descriptor)?;
            Some(Signatures { have: 0, need: k })
        }
    }
}

/// The source wallet a planned tx spends from (`source` of `GET /txs/awaiting`).
#[derive(Serialize)]
struct SourceWallet {
    script_type: String,
    descriptor: String,
}

/// The source wallet of planned tx `id`: the wallet row of its first coin. The coins of one tx share an address, so they share the wallet. `None`
/// when the vault no longer lists that coin.
fn tx_source_wallet(store: &store::Store, id: i64) -> Option<SourceWallet> {
    let spec: String = store
        .conn()
        .query_row("SELECT spec FROM planned_txs WHERE id = ?1", [id], |r| r.get(0))
        .ok()?;
    let spec: serde_json::Value = serde_json::from_str(&spec).ok()?;
    let outpoint = spec["inputs"].as_array()?.first()?.as_str()?;
    store
        .conn()
        .query_row(
            "SELECT w.script_type, w.descriptor FROM utxos u JOIN wallets w ON w.id = u.wallet_id
             WHERE u.outpoint = ?1",
            [outpoint],
            |r| Ok(SourceWallet { script_type: r.get(0)?, descriptor: r.get(1)? }),
        )
        .ok()
}

/// `"coordinator"` (a multisig coin: signed in Sparrow, combined here) or `"device"` (a
/// single-sig coin: the Trezor, or a pasted signed PSBT) — the `signing` field.
fn signing_route(sigs: Option<Signatures>) -> &'static str {
    if sigs.is_some() { "coordinator" } else { "device" }
}

/// The refusal every in-app device signing path gives a multisig tx (decision #20 item 4).
const MULTISIG_DEVICE_REFUSAL: &str =
    "this transaction spends a multisig coin — sign it in your coordinator (Sparrow) and paste it back";

/// What combining a pasted PSBT into a multisig tx did.
enum MultisigSubmit {
    /// Fewer than `k` signatures: the merged PSBT is stored (or the paste added nothing).
    Partial(Signatures),
    /// Complete: finalized, checked against the plan, recorded `signed` and held.
    Signed { txid: String, sigs: Signatures },
}

/// Combine a pasted PSBT into multisig tx `id` (decision #20 / D118), with the store lock
/// held by the caller from the read to the write. The tx must be `awaiting_signature`.
/// `wallet::merge_signed_psbt` verifies every signature against the PSBT this tool built
/// (one bad signature refuses the whole paste, nothing merged). Partial → the merged PSBT
/// becomes the tx's newest `unsigned` row (the same unsigned transaction), so the next
/// cosigner downloads it, plus a `tx.partially_signed` event — none when the paste added no
/// signature. Complete → the final transaction is checked against the plan (Fix B, as every
/// signed result is) and recorded `signed`, exactly as a single-sig result.
fn submit_multisig_psbt(
    store: &store::Store,
    engine: &Engine,
    id: i64,
    pasted: &str,
) -> std::result::Result<MultisigSubmit, ApiError> {
    let st = engine.tx_state(id)?;
    if st != engine::TxState::AwaitingSignature {
        return Err(ApiError::conflict(format!(
            "cannot add signatures to tx {id}: state is '{}', not 'awaiting_signature'{}",
            st.db_str(),
            match st {
                engine::TxState::Signed => " — it is already signed",
                engine::TxState::Queued => " — build it first",
                _ => "",
            }
        )));
    }
    let current: String = store
        .conn()
        .query_row(
            "SELECT psbt_base64 FROM psbts WHERE planned_tx_id=?1 AND kind='unsigned' ORDER BY id DESC LIMIT 1",
            [id],
            |r| r.get(0),
        )
        .map_err(|_| ApiError::bad_request("no unsigned PSBT for this tx — wrong id, or build it first"))?;
    let identity = engine.tx_identity(id)?;
    // A final raw transaction goes through the same proof as a coordinator-finalized PSBT
    // (shape (c)): its witnesses are set as the stored PSBT's final fields, so the merge
    // checks them against the spent script — not only their shape.
    let pasted = if is_hex_tx(pasted) { finalized_psbt_from_hex(&current, pasted)? } else { pasted.to_string() };
    let merged = match wallet::merge_signed_psbt(&current, &pasted) {
        Ok(m) => m,
        Err(e) => {
            log_event(store, "tx.sign_verification_failed", &format!("id={id} {e}"));
            return Err(ApiError::bad_request(format!(
                "the pasted PSBT was not accepted for tx {id} — REJECTED, nothing merged: {e}")));
        }
    };
    let sigs = Signatures { have: merged.have, need: merged.need };
    let Some(raw_hex) = merged.final_tx_hex else {
        // `added`, not a higher count: with several coins the count is the smallest over
        // them, and a paste that signs only some leaves it unchanged.
        if merged.added {
            engine.record_partial_signatures(id, &merged.psbt_b64, &identity)?;
            log_event(store, "tx.partially_signed", &format!("id={id} have={} need={}", merged.have, merged.need));
        }
        return Ok(MultisigSubmit::Partial(sigs));
    };
    if let Err(e) = wallet::verify_signed_blob(&current, &raw_hex) {
        log_event(store, "tx.sign_verification_failed", &format!("id={id} {e}"));
        return Err(ApiError::bad_request(format!(
            "signed tx does not match the planned tx {id} — REJECTED: {e}")));
    }
    let tx: bdk_wallet::bitcoin::Transaction = bdk_wallet::bitcoin::consensus::encode::deserialize_hex(&raw_hex)
        .map_err(|e| ApiError::bad_request(format!("decode tx: {e}")))?;
    let txid = tx.compute_txid().to_string();
    engine.record_signed(id, &raw_hex, &txid, &identity, now_unix())?;
    log_event(store, "tx.held", &format!("id={id} txid={txid}"));
    Ok(MultisigSubmit::Signed { txid, sigs })
}

/// A signed raw transaction as a finalized PSBT over `current_b64` (the PSBT this tool
/// built): each input's witness and scriptSig become its final fields. A transaction that
/// is not the stored one is caught by the merge ("a different transaction").
fn finalized_psbt_from_hex(current_b64: &str, raw_hex: &str) -> std::result::Result<String, ApiError> {
    use bdk_wallet::bitcoin::psbt::Psbt;
    let tx: bdk_wallet::bitcoin::Transaction = bdk_wallet::bitcoin::consensus::encode::deserialize_hex(raw_hex)
        .map_err(|e| ApiError::bad_request(format!("invalid transaction: {e}")))?;
    if tx.input.iter().all(|i| i.witness.is_empty() && i.script_sig.is_empty()) {
        return Err(ApiError::bad_request("transaction has no signatures (empty witness)"));
    }
    // A raw transaction is final or it is nothing: an unsigned coin beside signed ones is not
    // a partial result (a PSBT is).
    if let Some(i) = tx.input.iter().position(|i| i.witness.is_empty() && i.script_sig.is_empty()) {
        return Err(ApiError::bad_request(format!(
            "input {i} of the pasted transaction is not signed — REJECTED, nothing recorded")));
    }
    let mut psbt: Psbt = current_b64
        .trim()
        .parse()
        .map_err(|e| ApiError::internal(format!("the stored PSBT does not parse: {e}")))?;
    let mut unsigned = tx.clone();
    for i in unsigned.input.iter_mut() {
        i.witness = Default::default();
        i.script_sig = Default::default();
    }
    if unsigned != psbt.unsigned_tx {
        return Err(ApiError::bad_request(
            "the pasted transaction is not the one built for this coin (its inputs, outputs, \
             fee or locktime differ) — REJECTED, nothing recorded",
        ));
    }
    for (pin, txin) in psbt.inputs.iter_mut().zip(&tx.input) {
        pin.final_script_witness = (!txin.witness.is_empty()).then(|| txin.witness.clone());
        pin.final_script_sig = (!txin.script_sig.is_empty()).then(|| txin.script_sig.clone());
        pin.partial_sigs.clear();
    }
    Ok(psbt.to_string())
}

/// `POST /wallets/cosigner-key`: which BIP48 account to fetch from the Trezor.
#[derive(Deserialize, Clone, Debug, Default)]
pub struct CosignerKeyReq {
    #[serde(default)]
    pub account: Option<u32>,
}

/// What the device gave for a cosigner row.
#[derive(Serialize, Clone, Debug)]
pub struct CosignerKeyResp {
    pub xpub: String,
    pub fingerprint: String,
    pub path: String,
    pub account: u32,
}

/// POST /wallets/cosigner-key — fetch this Trezor's BIP48 P2WSH cosigner key
/// (`m/48'/coin'/account'/2'`) with its master fingerprint, shown on the device screen,
/// to fill one row of the multisig form. Server-USB only: the WebUSB page fetches the
/// same key in-page. No vault write.
pub async fn cosigner_key(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CosignerKeyReq>,
) -> ApiResult<Json<CosignerKeyResp>> {
    cosigner_key_with(state, req, Box::new(TrezorXpubSource)).await
}

/// [`cosigner_key`] with the device boundary injected.
pub async fn cosigner_key_with(
    state: Arc<AppState>,
    req: CosignerKeyReq,
    mut source: Box<dyn DeviceXpubSource>,
) -> ApiResult<Json<CosignerKeyResp>> {
    let network = state.network();
    let account = check_account_index(req.account)?.unwrap_or(0);
    drop(state.store_guard()?); // open-vault check, dropped before the device work
    let path = ScriptType::Wsh.derivation_path_for_account(network, account);
    let path_for_task = path.clone();
    let (xpub, fingerprint) = tokio::task::spawn_blocking(move || {
        source.account_xpub(&path_for_task, network, true).map_err(ApiError::internal)
    })
    .await
    .map_err(|e| ApiError::internal(format!("device task: {e}")))??;
    // The device must have answered with a BIP48 account key for this network; anything
    // else is a transport lie or the wrong network on the device.
    let (std_key, _) = wallet::slip132_to_bip32(&xpub)?;
    check_device_cosigner_key(&std_key, network)?;
    Ok(Json(CosignerKeyResp { xpub: std_key, fingerprint, path, account }))
}

/// The facts a device-fetched cosigner key must satisfy on its own (there is no second
/// cosigner yet to build a policy with): parses, right network, BIP48 depth-4 child `2'`.
fn check_device_cosigner_key(std_key: &str, network: wallet::Network) -> ApiResult<()> {
    use bdk_wallet::bitcoin::bip32::{ChildNumber, Xpub};
    use std::str::FromStr;
    let x = Xpub::from_str(std_key).map_err(|e| ApiError::bad_request(format!("not a valid extended public key ({e})")))?;
    let want: bdk_wallet::bitcoin::NetworkKind = network.into();
    if x.network != want {
        return Err(ApiError::bad_request(format!(
            "the device answered with a key for another network ({:?}, this vault is on {network:?})",
            x.network
        )));
    }
    if !(x.depth == 4 && x.child_number == ChildNumber::Hardened { index: 2 }) {
        return Err(ApiError::bad_request(format!(
            "the device answered with a key at depth {} child {}, not a BIP48 P2WSH account key",
            x.depth, x.child_number
        )));
    }
    Ok(())
}

/// `POST /wallets/new/verify-address`: which receive index to show on the device.
#[derive(Deserialize, Clone, Debug, Default)]
pub struct VerifyAddressReq {
    #[serde(default)]
    pub index: u32,
}

/// What the device showed against what the app derived.
#[derive(Serialize, Clone, Debug)]
pub struct VerifyAddressResp {
    pub index: u32,
    /// The app's own derivation from the stored policy.
    pub expected: String,
    /// The DEVICE's derivation — what its screen showed.
    pub device: String,
    pub matches: bool,
    /// The cosigner the device holds: its master fingerprint and account path.
    pub cosigner_fingerprint: String,
    pub cosigner_path: String,
    /// Which key ordering the request used (`lexicographic` on core ≥ 2.8.7, else
    /// `host-sorted`), and the firmware that decided it.
    pub ordering: trezor::PubkeyOrdering,
    pub firmware: String,
}

/// Receive addresses the verify route accepts to show: the pool is drawn from index 0
/// upward, so a handful of early indices is what the user will ever compare.
const VERIFY_INDEX_CAP: u32 = 1_000;

/// POST /wallets/new/verify-address — the multisig destination's receive address at
/// `index` on the Trezor's own screen (decision #16): the device re-derives it from the
/// full cosigner set and its own key, the app derives it from the stored policy, and the
/// two are compared. A mismatch is a 409 — the user must not send to this wallet.
///
/// Server-USB only. The device is located among the cosigners by its key: with an origin
/// naming this device's fingerprint, its key is fetched at that path and compared; without
/// one, BIP48 accounts 0..=`ACCOUNT_CAP` are fetched until one equals a cosigner key. A
/// device holding no cosigner key is a 400. The outcome is logged as a badge (`matches`),
/// never a gate — the same stance as the page's `display_verified`.
pub async fn verify_multisig_address(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VerifyAddressReq>,
) -> ApiResult<Json<VerifyAddressResp>> {
    verify_multisig_address_with(state, req, Box::new(TrezorXpubSource)).await
}

/// [`verify_multisig_address`] with the device boundary injected.
pub async fn verify_multisig_address_with(
    state: Arc<AppState>,
    req: VerifyAddressReq,
    mut source: Box<dyn DeviceXpubSource>,
) -> ApiResult<Json<VerifyAddressResp>> {
    use rusqlite::OptionalExtension;

    let network = state.network();
    let index = req.index;
    if index > VERIFY_INDEX_CAP {
        return Err(ApiError::bad_request(format!("index must be at most {VERIFY_INDEX_CAP}")));
    }
    // The active destination, read under a short lock; the vault identity is re-checked
    // after the device work before anything is written (audit F03).
    let (descriptor, vault_uuid) = {
        let store = state.store_guard()?;
        let row: Option<(String, String)> = store
            .conn()
            .query_row(
                "SELECT descriptor, script_type FROM wallets WHERE role='new' AND active=1 ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (descriptor, script_type) = row.ok_or_else(|| ApiError::bad_request("import the destination wallet first"))?;
        if script_type != "wsh" {
            return Err(ApiError::bad_request(
                "the destination is a single-signature wallet — on-device verification of a \
                 multisig address applies to a multisig destination",
            ));
        }
        (descriptor, store.vault_uuid()?)
    };
    let policy = wallet::MultisigPolicy::parse_descriptor(&descriptor, network)?;
    let expected = policy.derive_address(index)?.to_string();
    let display = trezor::MultisigDisplay {
        threshold: policy.threshold as u32,
        cosigner_xpubs: policy.cosigners.iter().map(|c| c.xpub).collect(),
        sorted_order: policy.sorted_cosigner_order(index)?,
    };

    // Where the device's key may be, most likely first: BIP48 account 0, every origin
    // path the policy names, then accounts 1..=ACCOUNT_CAP. One device session probes them
    // in order and stops at the first key that is a cosigner (matched by VALUE, so an
    // origin that lies about its account cannot mislead it).
    let mut candidates: Vec<String> = vec![ScriptType::Wsh.derivation_path_for_account(network, 0)];
    for c in &policy.cosigners {
        if let Some(p) = c.path_string() {
            if !candidates.contains(&p) {
                candidates.push(p);
            }
        }
    }
    for account in 1..=ACCOUNT_CAP {
        let p = ScriptType::Wsh.derivation_path_for_account(network, account);
        if !candidates.contains(&p) {
            candidates.push(p);
        }
    }
    let policy_for_task = policy.clone();
    let (device, own_fp, own_path) = tokio::task::spawn_blocking(move || -> ApiResult<(trezor::MultisigAddress, String, String)> {
        let is_cosigner = |xpub: &str| -> bool {
            use bdk_wallet::bitcoin::bip32::Xpub;
            use std::str::FromStr;
            wallet::slip132_to_bip32(xpub)
                .ok()
                .and_then(|(std, _)| Xpub::from_str(&std).ok())
                .map(|x| policy_for_task.cosigner_with_xpub(&x).is_some())
                .unwrap_or(false)
        };
        // A device that could not be reached is a 400 (nothing was checked), kept apart from
        // the 409 a disagreeing device gets — the page warns "do not migrate" on 409 only.
        let (fp, located) = source
            .locate_and_show_multisig(&candidates, &is_cosigner, index, &display, network)
            .map_err(|e| if trezor::Error::is_unreachable_text(&e) { ApiError::bad_request(e) } else { ApiError::internal(e) })?;
        let (own_path, device) = located.ok_or_else(|| {
            ApiError::bad_request(format!(
                "this Trezor (fingerprint {fp}) holds none of the {} cosigner keys of the \
                 destination policy (checked BIP48 accounts 0..={ACCOUNT_CAP}) — plug in a \
                 device that is a cosigner, or verify the address in the coordinator software",
                policy_for_task.n()
            ))
        })?;
        Ok((device, fp, own_path))
    })
    .await
    .map_err(|e| ApiError::internal(format!("device task: {e}")))??;

    let matches = device.address == expected;
    {
        let store = state.store_guard()?;
        if store.vault_uuid()? != vault_uuid {
            return Err(ApiError::conflict(
                "the vault changed while the device was busy — nothing recorded; open the \
                 vault the destination was imported into and verify again",
            ));
        }
        log_event(&store, "wallet.multisig_verified", &format!(
            "index={index} matches={matches} ordering={:?} firmware={} cosigner_path={own_path}",
            device.ordering, device.firmware));
    }
    if !matches {
        return Err(ApiError::conflict(format!(
            "the device derived a DIFFERENT address for index {index} ({} vs the app's {}): \
             the cosigner set or threshold differs from the wallet the device knows, or the \
             firmware ({}) could not order the keys as sortedmulti does — do NOT send to \
             this destination until the two agree",
            device.address, expected, device.firmware
        )));
    }
    Ok(Json(VerifyAddressResp {
        index,
        expected,
        device: device.address,
        matches,
        cosigner_fingerprint: own_fp,
        cosigner_path: own_path,
        ordering: device.ordering,
        firmware: device.firmware,
    }))
}

/// `GET /wallets/new/addresses?start=&count=`.
#[derive(Deserialize, Clone, Debug, Default)]
pub struct AddressesQuery {
    #[serde(default)]
    pub start: u32,
    #[serde(default)]
    pub count: Option<u32>,
}

/// The offline address list of the active destination.
#[derive(Serialize, Clone, Debug)]
pub struct AddressesResp {
    pub script_type: String,
    pub start: u32,
    pub addresses: Vec<String>,
}

/// Most addresses one call derives.
const ADDRESSES_MAX_COUNT: u32 = 20;

/// GET /wallets/new/addresses — receive addresses of the active destination (single-sig
/// or multisig) from external `start`, derived offline for comparison with the wallet
/// software that will hold the coins (spec §4.6). Nothing is recorded — the plan's own
/// handout still starts at the cursor — and nothing is queried.
pub async fn destination_addresses(
    State(state): State<Arc<AppState>>,
    Query(q): Query<AddressesQuery>,
) -> ApiResult<Json<AddressesResp>> {
    use rusqlite::OptionalExtension;
    let network = state.network();
    let count = q.count.unwrap_or(5);
    if count == 0 || count > ADDRESSES_MAX_COUNT {
        return Err(ApiError::bad_request(format!("count must be 1..={ADDRESSES_MAX_COUNT}")));
    }
    let (descriptor, script_type): (String, String) = {
        let store = state.store_guard()?;
        store
            .conn()
            .query_row(
                "SELECT descriptor, script_type FROM wallets WHERE role='new' AND active=1 ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ApiError::bad_request("import the destination wallet first"))?
    };
    let addresses = wallet::derive_receive_addresses(&descriptor, network, q.start, count)?;
    Ok(Json(AddressesResp { script_type, start: q.start, addresses }))
}

#[cfg(test)]
mod tests {
    use super::parse_scan_sub_paths;
    use super::{attention_report, collapse_long_hex, event_fields, send_report, signing_view, ReportContext};

    /// D95: what the page shows next to the signing device is the PSBT itself — its inputs
    /// and outputs in ITS order (the wallet shuffles outputs; the plan's order is not the
    /// device's), each with amount and address, the fee they imply — and it says whether
    /// those outputs are exactly the plan's. A blob it cannot read is `null`, never a guess.
    /// Audit 2026-12-18: a browser reads `\` as `/`, and text after a bracketed literal is
    /// part of the host for a browser; neither may pass as the user's own host.
    #[test]
    fn explorer_base_refuses_a_host_a_browser_reads_differently() {
        for bad in [
            "http://evil.example\\.local",
            "http://evil.example\\@mempool.local",
            "https://[fd00::1].evil.example/",
            "https://[fd00::1]evil.example",
            "http://[::1]:80x/",
            "http://evil.example%2f.local",
            "http://evil.example;.local",
        ] {
            assert!(crate::routes::check_explorer_base(bad).is_err(), "{bad} must be refused");
        }
        assert_eq!(crate::routes::check_explorer_base("https://mempool.local").unwrap().as_deref(), Some("https://mempool.local/"));
        assert_eq!(crate::routes::check_explorer_base("http://192.168.1.10:4080/").unwrap().as_deref(), Some("http://192.168.1.10:4080/"));
        assert_eq!(crate::routes::check_explorer_base("http://[fd00::1]:4080").unwrap().as_deref(), Some("http://[fd00::1]:4080/"));
        assert!(crate::routes::check_explorer_base("http://abcdefghijklmnop.onion/").unwrap().is_some());
    }

    #[test]
    fn signing_view_is_the_psbt_in_its_own_order_checked_against_the_plan() {
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::psbt::Psbt;
        use bdk_wallet::bitcoin::{absolute, transaction, Address, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
        let net = wallet::Network::Regtest;
        let p2wpkh = |b: u8| {
            let mut v = vec![0x00, 0x14];
            v.extend_from_slice(&[b; 20]);
            ScriptBuf::from_bytes(v)
        };
        let addr = |b: u8| Address::from_script(&p2wpkh(b), net).unwrap().to_string();
        let txid = Txid::from_byte_array([7; 32]);
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: OutPoint { txid, vout: 1 }, script_sig: ScriptBuf::new(), sequence: Sequence::ENABLE_RBF_NO_LOCKTIME, witness: Witness::new() }],
            output: vec![
                TxOut { value: Amount::from_sat(30_000), script_pubkey: p2wpkh(3) },
                TxOut { value: Amount::from_sat(69_000), script_pubkey: p2wpkh(2) },
            ],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        // No amount on the input yet: nothing to show.
        assert!(signing_view(&psbt.to_string(), net, &serde_json::json!([])).is_null());
        psbt.inputs[0].witness_utxo = Some(TxOut { value: Amount::from_sat(100_000), script_pubkey: p2wpkh(1) });
        let blob = psbt.to_string();

        // The plan lists the same two outputs the other way round.
        let plan = serde_json::json!([
            {"to_address": addr(2), "amount_sats": 69_000},
            {"to_address": addr(3), "amount_sats": 30_000},
        ]);
        let v = signing_view(&blob, net, &plan);
        assert_eq!(v["inputs"], serde_json::json!([{"outpoint": format!("{txid}:1"), "amount_sats": 100_000, "address": addr(1)}]));
        assert_eq!(v["outputs"], serde_json::json!([
            {"to_address": addr(3), "amount_sats": 30_000},
            {"to_address": addr(2), "amount_sats": 69_000},
        ]), "the PSBT's order — what the device walks — not the plan's");
        assert_eq!((v["input_sats"].as_u64(), v["output_sats"].as_u64(), v["fee_sats"].as_u64()), (Some(100_000), Some(99_000), Some(1_000)));
        assert_eq!(v["matches_plan"], true);

        // An amount moved between the outputs, an address swapped, an output missing, or no
        // plan at all: not the plan.
        for other in [
            serde_json::json!([{"to_address": addr(2), "amount_sats": 68_000}, {"to_address": addr(3), "amount_sats": 31_000}]),
            serde_json::json!([{"to_address": addr(9), "amount_sats": 69_000}, {"to_address": addr(3), "amount_sats": 30_000}]),
            serde_json::json!([{"to_address": addr(2), "amount_sats": 69_000}]),
            serde_json::json!([]),
        ] {
            assert_eq!(signing_view(&blob, net, &other)["matches_plan"], false, "{other}");
        }
        assert!(signing_view("not a psbt", net, &plan).is_null());
    }

    /// A download's name says which vault, which network and when; the stamp is UTC and
    /// agrees with SQLite's reading of the same instant.
    #[test]
    fn utc_stamp_matches_the_calendar() {
        use super::utc_stamp;
        assert_eq!(utc_stamp(0), "19700101-000000");
        assert_eq!(utc_stamp(951_782_400), "20000229-000000", "a leap day in a century year");
        assert_eq!(utc_stamp(1_791_212_817), "20261005-150657");
        assert_eq!(utc_stamp(4_102_444_799), "20991231-235959");
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        for t in [1_700_000_000u64, 1_791_212_817, 2_000_000_000] {
            let sql: String = conn.query_row("SELECT strftime('%Y%m%d-%H%M%S', ?1, 'unixepoch')", [t as i64], |r| r.get(0)).unwrap();
            assert_eq!(utc_stamp(t), sql);
        }
    }

    /// D92: the tokens before the first note are read back exactly; free text after it
    /// (which may itself contain `=`) is never mistaken for a field.
    #[test]
    fn event_fields_reads_the_tokens_before_the_note() {
        let f = event_fields("id=3 txid=ab12 via=x.onion:50002 window=10..20 — sent under a lease; error=boom via=evil");
        assert_eq!(f.get("id"), Some(&"3"));
        assert_eq!(f.get("via"), Some(&"x.onion:50002"));
        assert_eq!(f.get("window"), Some(&"10..20"));
        assert_eq!(f.get("error"), None);
        assert!(event_fields("").is_empty());
        assert!(event_fields("plain words, no fields").is_empty());
    }

    /// D92: a raw transaction never leaves in an export; a txid always does.
    #[test]
    fn export_collapses_raw_transactions_and_keeps_txids() {
        let txid = "a".repeat(64);
        let raw = "0200000001".to_string() + &"cd".repeat(100);
        let out = collapse_long_hex(&format!("id=1 txid={txid} raw_hex={raw} — archived"));
        assert!(out.contains(&txid), "{out}");
        assert!(!out.contains(&raw), "{out}");
        assert!(out.contains("raw_hex=<210 hex characters, kept in the vault> — archived"), "{out}");
        assert_eq!(collapse_long_hex("no hex here — décidé"), "no hex here — décidé");
        assert_eq!(collapse_long_hex(&"f".repeat(65)), "<65 hex characters, kept in the vault>");
    }

    fn report_store(events: &[(&str, &str)]) -> (tempfile::TempDir, store::Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = store::Store::open(&dir.path().join("t.db"), "pw").unwrap();
        for (kind, detail) in events {
            s.conn().execute("INSERT INTO events (kind, detail) VALUES (?1, ?2)", [kind, detail]).unwrap();
        }
        (dir, s)
    }

    fn send(id: i64, server: &str, tag: &str, sent_at: i64, window: (i64, i64)) -> String {
        format!("id={id} txid={id:064x} via={server} via_kind=pool pool=3 tor=yes own_circuit=yes circuit_tag={tag} \
                 newnym=off prev_via=none skipped=0 connect_ms=1200 sent_at={sent_at} since_prev_send=3600 \
                 window={}..{} trigger=heartbeat failures_before=0",
            window.0, window.1)
    }

    /// D92: the report's checks are the reader's questions — a different server than the
    /// send before, over Tor asking for its own circuit, inside the window — and each one
    /// that fails is counted and named.
    #[test]
    fn send_report_checks_rotation_tor_and_windows() {
        // Healthy: three sends, three servers.
        let (_d, s) = report_store(&[
            ("tx.broadcast", &send(1, "aaa.onion:50002", "11111111", 150, (100, 200))),
            ("wallet.synced", "noise"),
            ("tx.broadcast", &send(2, "bbb.onion:50002", "22222222", 350, (300, 400))),
            ("tx.rebroadcast", &send(1, "ccc.onion:50002", "33333333", 900, (100, 200))),
        ]);
        let (sends, checks) = send_report(&s, true).unwrap();
        assert_eq!(sends.len(), 3);
        assert_eq!(sends[0]["same_server_as_previous_send"], serde_json::Value::Null);
        assert_eq!(sends[1]["same_server_as_previous_send"], false);
        assert_eq!(sends[2]["what"], "re-send");
        assert_eq!(sends[2]["sent_inside_window"], serde_json::Value::Null, "the window binds the first send only");
        assert_eq!(checks["sends"], 3);
        assert_eq!(checks["different_servers_used"], 3);
        assert_eq!(checks["different_circuit_tags"], 3);
        assert_eq!(checks["first_sends_inside_window"], 2);
        assert_eq!(checks["shortest_gap_between_sends_secs"], 3600);
        assert_eq!(checks["all_good"], true, "{checks}");
        assert_eq!(checks["needs_attention"], false);
        let summary = checks["summary"].as_str().unwrap();
        assert!(summary.contains("3 sends over 3 different servers") && summary.contains("never the same broadcast server twice in a row"), "{summary}");

        // A repeat, a send outside its window, one not over Tor.
        let direct = send(3, "bbb.onion:50002", "44444444", 950, (500, 600)).replace("tor=yes own_circuit=yes circuit_tag=44444444", "tor=no own_circuit=no");
        let (_d, s) = report_store(&[
            ("tx.broadcast", &send(1, "aaa.onion:50002", "11111111", 150, (100, 200))),
            ("tx.broadcast", &send(2, "aaa.onion:50002", "22222222", 350, (300, 400))),
            ("tx.broadcast", &direct),
        ]);
        let (sends, checks) = send_report(&s, true).unwrap();
        assert_eq!(sends[1]["same_server_as_previous_send"], true);
        assert_eq!(sends[2]["sent_inside_window"], false);
        assert_eq!(checks["same_server_twice_in_a_row"], 1);
        assert_eq!(checks["first_sends_outside_window"], 1);
        assert_eq!(checks["sends_over_tor"], 2);
        assert_eq!(checks["all_good"], false);
        assert_eq!(checks["needs_attention"], true);
        let summary = checks["summary"].as_str().unwrap();
        assert!(summary.contains("twice in a row 1 time") && summary.contains("OUTSIDE") && summary.contains("2 of 3 over Tor"), "{summary}");
    }

    /// D107: Tor is required on mainnet only. Off mainnet (regtest, signet, testnet) a send
    /// that went out without Tor — and so without a circuit of its own — is the configured
    /// path: reported in the rows and the summary, never a problem and never "needs
    /// attention", and a direct contact with a server other than the read server is not
    /// flagged either. On mainnet the same run is flagged exactly as before: one problem per
    /// send (not over Tor — never also "no circuit of its own") and the direct contact.
    #[test]
    fn tor_is_judged_on_mainnet_only() {
        let direct = |id: i64, at: i64, window: (i64, i64)| {
            send(id, "127.0.0.1:60401", "x", at, window)
                .replace("via_kind=pool pool=3", "via_kind=node")
                .replace("tor=yes own_circuit=yes circuit_tag=x", "tor=no own_circuit=no")
        };
        let (_d, s) = report_store(&[
            ("tx.broadcast", &direct(1, 150, (100, 200))),
            ("tx.broadcast", &direct(2, 350, (300, 400))),
            ("app.digest", "since=0 until=3600 beats=58 beats_failed=0 unauthorized_requests=0 log_rows_suppressed=0 contacts=2 \
                            | 127.0.0.1:60401 direct ok=58 failed=0 | 203.0.113.9:50001 direct ok=1 failed=0"),
        ]);
        for tor_required in [false, true] {
            let (sends, checks) = send_report(&s, tor_required).unwrap();
            assert_eq!(sends.len(), 2);
            assert!(sends.iter().all(|r| r["over_tor"] == false && r["own_circuit"] == false), "the rows keep the facts: {sends:?}");
            assert_eq!(checks["sends_over_tor"], 0, "the counts stay raw");
            assert_eq!(checks["tor_required"], tor_required);
            let ctx = ReportContext {
                read_server: Some("127.0.0.1:60401".into()),
                pool: vec![],
                live_contacts: vec![],
                directory: Default::default(),
                tor_required,
                price_server: None,
                price_used: vec![],
            };
            let (attention, _) = attention_report(&s, &sends, &ctx).unwrap();
            let mut problems: Vec<String> = attention["items"].as_array().unwrap().iter()
                .filter(|i| i["level"] == "problem").map(|i| i["why"].as_str().unwrap().to_string()).collect();
            problems.sort();
            let summary = checks["summary"].as_str().unwrap();
            if tor_required {
                assert_eq!(checks["needs_attention"], true, "{checks}");
                assert_eq!(problems, vec![
                    "connected to 203.0.113.9:50001 without Tor (1 time(s)) and it is not the server balances are read from".to_string(),
                    "transaction #1 was not sent over Tor".to_string(),
                    "transaction #2 was not sent over Tor".to_string(),
                ]);
                assert!(summary.contains("0 of 2 over Tor, 0 of 2 asking for their own circuit"), "{summary}");
            } else {
                assert_eq!(checks["needs_attention"], false, "{checks}");
                assert!(problems.is_empty(), "nothing about Tor is a problem off mainnet: {problems:?}");
                assert!(summary.contains("0 of 2 over Tor (Tor is required on mainnet only)"), "{summary}");
            }
        }
    }

    /// D119 (review 2026-10-31): a node send declared to go out by Core's private broadcast
    /// is counted apart — never "not sent over Tor", never "needs attention" — while a plain
    /// node send in the same history on mainnet still is.
    #[test]
    fn private_broadcast_sends_are_counted_apart_from_the_tor_checks() {
        let node = |id: i64, sent_at: i64, window: (i64, i64), pb: bool| {
            let route = if pb { "via_kind=node private_broadcast=declared" } else { "via_kind=node" };
            format!("id={id} txid={id:064x} via=10.0.3.1:50001 {route} tor=no own_circuit=no newnym=off prev_via=none \
                     skipped=0 connect_ms=5 sent_at={sent_at} since_prev_send=3600 window={}..{} trigger=heartbeat failures_before=0",
                window.0, window.1)
        };
        let ctx = |tor_required| ReportContext {
            read_server: Some("10.0.3.1:50001".into()),
            pool: vec![],
            live_contacts: vec![],
            directory: Default::default(),
            tor_required,
            price_server: None,
            price_used: vec![],
        };
        let problems = |s: &store::Store, sends: &[serde_json::Value]| -> Vec<String> {
            let (attention, _) = attention_report(s, sends, &ctx(true)).unwrap();
            attention["items"].as_array().unwrap().iter()
                .filter(|i| i["level"] == "problem").map(|i| i["why"].as_str().unwrap().to_string()).collect()
        };

        // All by private broadcast, mainnet: nothing to flag.
        let (_d, s) = report_store(&[
            ("tx.broadcast", &node(1, 150, (100, 200), true)),
            ("tx.broadcast", &node(2, 350, (300, 400), true)),
        ]);
        let (sends, checks) = send_report(&s, true).unwrap();
        assert!(sends.iter().all(|r| r["private_broadcast"] == true), "{sends:?}");
        assert_eq!(checks["sends_by_private_broadcast"], 2);
        assert_eq!(checks["needs_attention"], false, "{checks}");
        assert!(problems(&s, &sends).is_empty());
        let summary = checks["summary"].as_str().unwrap();
        assert!(summary.contains("all through your node's private broadcast") && !summary.contains("over Tor"), "{summary}");

        // Mixed: two plain node sends, then two by private broadcast, then one pool send.
        let (_d, s) = report_store(&[
            ("tx.broadcast", &node(1, 150, (100, 200), false)),
            ("tx.broadcast", &node(2, 350, (300, 400), false)),
            ("tx.broadcast", &node(3, 550, (500, 600), true)),
            ("tx.broadcast", &node(4, 750, (700, 800), true)),
            ("tx.broadcast", &send(5, "aaa.onion:50002", "55555555", 950, (900, 1000))),
        ]);
        let (sends, checks) = send_report(&s, true).unwrap();
        assert_eq!(checks["sends_by_private_broadcast"], 2);
        assert_eq!(checks["sends_over_tor"], 1);
        assert_eq!(checks["needs_attention"], true, "the two plain node sends still count: {checks}");
        let mut flagged = problems(&s, &sends);
        flagged.sort();
        assert_eq!(flagged, vec![
            "transaction #1 was not sent over Tor".to_string(),
            "transaction #2 was not sent over Tor".to_string(),
        ]);
        let summary = checks["summary"].as_str().unwrap();
        assert!(summary.contains("2 by your node's private broadcast (declared)") && summary.contains("1 of 3 over Tor"), "{summary}");
    }

    /// D117: a past direct fetch from the user's own price server stays "price" after the
    /// price setting changed — judged by the server it was, not by today's setting (review
    /// 2026-10-30, PR #4).
    #[test]
    fn a_past_price_contact_is_not_a_problem_after_the_setting_changed() {
        let (_d, s) = report_store(&[
            ("app.digest", "since=0 until=3600 beats=60 beats_failed=0 unauthorized_requests=0 log_rows_suppressed=0 contacts=1 \
                            | 192.168.1.20:4080 direct ok=1 failed=0"),
        ]);
        let ctx = |used: Vec<String>| ReportContext {
            read_server: Some("10.0.3.1:50001".into()), pool: vec![], live_contacts: vec![], directory: Default::default(),
            tor_required: true, price_server: None, price_used: used,
        };
        let problems = |ctx: &ReportContext| attention_report(&s, &[], ctx).unwrap().0["problems"].as_u64().unwrap();
        assert_eq!(problems(&ctx(vec![])), 1, "without the record it reads as a direct contact to an unknown server");
        assert_eq!(problems(&ctx(vec!["192.168.1.20:4080".into()])), 0, "the vault remembers it was the price server");
    }

    /// D176: an hour with few beats says why. The digest counts the time the beats took: when
    /// they filled the hour, the scheduler ran and the node was slow (a note); when they did
    /// not, it stood still (a problem). A digest of an older version cannot tell.
    #[test]
    fn few_beats_are_a_slow_node_or_a_scheduler_that_stood_still() {
        let digest = |beats: &str| format!("since=0 until=3600 {beats} beats_failed=0 unauthorized_requests=0 log_rows_suppressed=0 contacts=0");
        let item = |beats: &str| -> Option<(String, String)> {
            let (_d, s) = report_store(&[("vault.opened", "mean_gap_secs=60"), ("app.digest", &digest(beats)), ("vault.locked", "")]);
            let (attention, _) = attention_report(&s, &[], &ReportContext::default()).unwrap();
            let items = attention["items"].as_array().unwrap();
            assert!(items.len() <= 1, "{items:?}");
            items.first().map(|i| (i["level"].as_str().unwrap().to_string(), i["why"].as_str().unwrap().to_string()))
        };
        let (level, why) = item("beats=6 beat_secs=3240 slowest_beat_secs=660").unwrap();
        assert_eq!(level, "note", "{why}");
        assert_eq!(why, "the scheduler ran slowly: 6 beat(s) in 1h 0m, because each beat took long. Most likely the server balances are read from answered slowly or not at all");
        let (level, why) = item("beats=6 beat_secs=30 slowest_beat_secs=8").unwrap();
        assert_eq!(level, "problem", "{why}");
        assert_eq!(why, "the scheduler stood still for part of the time: 6 beat(s) in 1h 0m where at least 40 were due");
        let (level, why) = item("beats=6").unwrap();
        assert_eq!(level, "problem", "{why}");
        assert_eq!(why, "few scheduler beats: 6 in 1h 0m where at least 40 were due. Either the server balances are read from answered slowly or the scheduler stood still; this version did not record which");
        assert_eq!(item("beats=55 beat_secs=300 slowest_beat_secs=20"), None);
        let (level, why) = item("beats=0 beat_secs=3600 slowest_beat_secs=7200").unwrap();
        assert_eq!(level, "problem", "a beat of two hours is stuck, not slow: {why}");
    }

    /// D176: a node that stops answering many times is one item with the count and the longest
    /// time, not one item for each; a single one says how long it was.
    #[test]
    fn outages_of_the_read_server_are_one_item() {
        let (_d, s) = report_store(&[]);
        let probe = |at: i64, outcome: &str| {
            s.conn().execute("INSERT INTO events (kind, detail, created_at) VALUES ('chain.probe', ?1, ?2)",
                rusqlite::params![format!("reads={outcome} tor=not_checked"), at]).unwrap();
        };
        let items = || {
            let (attention, _) = attention_report(&s, &[], &ReportContext::default()).unwrap();
            attention["items"].as_array().unwrap().clone()
        };
        probe(1_000, "ok");
        probe(2_000, "failed");
        assert_eq!(items()[0]["why"], "the server balances are read from stopped answering and has not answered a test since");
        probe(2_120, "ok");
        assert_eq!(items()[0]["why"], "the server balances are read from stopped answering for 2m 0s");
        probe(5_000, "failed");
        probe(6_080, "ok");
        probe(9_000, "failed");
        probe(9_060, "ok");
        let all = items();
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0]["why"], "the server balances are read from stopped answering 3 times, the longest for 18m 0s");
        assert_eq!((all[0]["level"].as_str(), all[0]["at"].as_i64()), (Some("note"), Some(9_000)), "dated by the newest");
    }

    /// D194: a session that stopped on request is nothing to look at. One with no stop on
    /// record was cut off, when its version records stops; an older one cannot tell.
    #[test]
    fn a_session_that_was_cut_off_is_told_from_one_that_was_stopped() {
        let whys = |events: &[(&str, &str)]| -> Vec<String> {
            let (_d, s) = report_store(events);
            let (attention, _) = attention_report(&s, &[], &ReportContext::default()).unwrap();
            attention["items"].as_array().unwrap().iter().map(|i| i["why"].as_str().unwrap().to_string()).collect()
        };
        let (new, old) = (("vault.opened", "app=0.2.1 stops=logged"), ("vault.opened", "app=0.2.0"));
        assert_eq!(whys(&[new, ("app.stopped", "the app was asked to stop"), new]), Vec::<String>::new());
        assert_eq!(whys(&[new, ("vault.locked", ""), new]), Vec::<String>::new());
        assert_eq!(whys(&[new, new]),
            ["the session before this one was cut off: the app crashed or was killed, or the machine lost power"]);
        assert_eq!(whys(&[old, new]),
            ["the session before this one ended without a lock (the app or the machine stopped; that version did not record why)"]);
    }

    /// D93: the attention list is what a reader looks at first — events of the kinds worth
    /// a look, by level; a session that ended without a lock; refused opens; a digest that
    /// shows failed beats, tokenless requests or a stalled heartbeat; and a connection
    /// that was not over Tor to anything but the server balances are read from. Ordinary
    /// events are not in it. The contact table sums the digests and the live counts.
    #[test]
    fn attention_lists_what_needs_a_look_and_every_server_contacted() {
        let opened = "app=0.1.0 build=unknown network=bitcoin scheduler=on mean_gap_secs=60 min_gap_secs=30 \
                      send_via=pool pool=3 send_over_tor=yes newnym=off read_via=10.0.3.1:50001 read_transport=direct failed_opens_before=2";
        let (_d, s) = report_store(&[
            ("vault.opened", opened),
            ("plan.generated", "plan_id=1"),
            ("log.warn", "[server::scheduler] stale-lease check failed"),
            // A skipped pool server is one item (its event), not two (D97).
            ("log.warn", "[server::scheduler] broadcast server did not answer — trying the next in the pool server=x.onion error=host unreachable"),
            ("chain.broadcast_server_skipped", "count=1 used=y.onion:50002 — tried first and did not answer: x.onion:50002 (host unreachable)"),
            ("chain.probe", "reads=failed sends_answering=not_checked tor=not_checked — cannot reach tcp://10.0.3.1:50001: no answer within 20 s"),
            ("chain.probe", "reads=ok sends_answering=not_checked tor=not_checked — electrs responding"),
            ("api.failed", "POST /api/txs/build-all status=500 ms=3 error=boom"),
            ("app.digest", "since=0 until=3600 beats=58 beats_failed=1 unauthorized_requests=2 log_rows_suppressed=0 contacts=3 \
                            | 10.0.3.1:50001 direct ok=58 failed=0 | aaa.onion:50002 tor+own_circuit ok=1 failed=0 | 93.184.216.34:50001 direct ok=1 failed=0"),
            ("app.digest", "since=3600 until=7200 beats=3 beats_failed=0 unauthorized_requests=0 log_rows_suppressed=0 contacts=0"),
            ("vault.opened", &opened.replace("failed_opens_before=2", "failed_opens_before=0")),
        ]);
        let ctx = ReportContext {
            read_server: Some("10.0.3.1:50001".into()),
            pool: vec!["aaa.onion:50002".into()],
            live_contacts: vec![chain::Contact { server: "aaa.onion:50002".into(), transport: "tor+own_circuit", ok: 2, failed: 1 }],
            directory: Default::default(),
            tor_required: true,
            price_server: None,
            price_used: vec![],
        };
        let (attention, contacts) = attention_report(&s, &[], &ctx).unwrap();
        let whys = |level: &str| -> Vec<String> {
            attention["items"].as_array().unwrap().iter().filter(|i| i["level"] == level)
                .map(|i| i["why"].as_str().unwrap().to_string()).collect()
        };
        let (problems, notes) = (whys("problem"), whys("note"));
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(problems.iter().any(|w| w == "the server failed a request"));
        assert!(problems.iter().any(|w| w.contains("few scheduler beats: 3 in 1h 0m where at least 40 were due")), "{problems:?}");
        assert!(problems.iter().any(|w| w.contains("connected to 93.184.216.34:50001 without Tor")), "{problems:?}");
        assert_eq!(notes.len(), 7, "{notes:?}");
        for expected in ["2 refused attempt(s) to open a vault", "the app logged a warning", "1 scheduler beat(s) ended in an error",
                         "2 request(s) arrived without the access token", "ended without a lock",
                         "broadcast servers did not answer and were skipped", "the server balances are read from stopped answering"] {
            assert!(notes.iter().any(|w| w.contains(expected)), "{expected}: {notes:?}");
        }
        assert_eq!(notes.iter().filter(|w| *w == "the app logged a warning").count(), 1, "the mirrored skip warning is not a second item: {notes:?}");
        assert_eq!((attention["problems"].as_u64(), attention["notes"].as_u64()), (Some(3), Some(7)));
        assert_eq!(attention["summary"], "3 problem(s) need a look · 7 note(s) to skim.");
        let items = attention["items"].as_array().unwrap();
        assert!(items.windows(2).all(|w| w[0]["at"].as_i64() >= w[1]["at"].as_i64()), "newest first");
        assert!(!items.iter().any(|i| i["kind"] == "plan.generated"), "ordinary operation is not in the list");

        assert_eq!(contacts, vec![
            serde_json::json!({"server": "10.0.3.1:50001", "role": "reads", "transport": "direct", "over_tor": false, "connections_ok": 58, "connections_failed": 0}),
            serde_json::json!({"server": "93.184.216.34:50001", "role": "other", "transport": "direct", "over_tor": false, "connections_ok": 1, "connections_failed": 0}),
            serde_json::json!({"server": "aaa.onion:50002", "role": "broadcast pool", "transport": "tor+own_circuit", "over_tor": true, "connections_ok": 3, "connections_failed": 1}),
        ]);

        // A clean run: opened, locked, a healthy digest, a send that passes its checks.
        let (_d, s) = report_store(&[
            ("vault.opened", &opened.replace("failed_opens_before=2", "failed_opens_before=0")),
            ("tx.broadcast", &send(1, "aaa.onion:50002", "11111111", 150, (100, 200))),
            ("app.digest", "since=0 until=3600 beats=60 beats_failed=0 unauthorized_requests=0 log_rows_suppressed=0 contacts=2 \
                            | 10.0.3.1:50001 direct ok=60 failed=0 | aaa.onion:50002 tor+own_circuit ok=1 failed=0"),
            ("vault.locked", "the vault was locked"),
        ]);
        let (sends, _) = send_report(&s, true).unwrap();
        let (attention, _) = attention_report(&s, &sends, &ReportContext::default()).unwrap();
        assert_eq!(attention["summary"], "Nothing needs a look.", "{attention}");

        // A send that failed its checks is a problem in the list, by transaction.
        let (_d, s) = report_store(&[
            ("tx.broadcast", &send(1, "aaa.onion:50002", "11111111", 150, (100, 200))),
            ("tx.broadcast", &send(2, "aaa.onion:50002", "22222222", 950, (300, 400))),
        ]);
        let (sends, _) = send_report(&s, true).unwrap();
        let (attention, _) = attention_report(&s, &sends, &ReportContext::default()).unwrap();
        let whys: Vec<&str> = attention["items"].as_array().unwrap().iter().map(|i| i["why"].as_str().unwrap()).collect();
        assert_eq!(attention["problems"], 2, "{whys:?}");
        assert!(whys.contains(&"transaction #2 went to the same broadcast server as the send before it"), "{whys:?}");
        assert!(whys.contains(&"transaction #2 was sent outside its window"), "{whys:?}");
    }

    /// D92: what the report must not claim — a send recorded before routes existed is
    /// listed but not judged, a recovered send has no route, and a vault without a pool is
    /// described as such rather than flagged for not rotating.
    #[test]
    fn send_report_does_not_judge_what_was_not_recorded() {
        let (_d, s) = report_store(&[]);
        let (sends, checks) = send_report(&s, true).unwrap();
        assert!(sends.is_empty());
        assert_eq!(checks["all_good"], false, "nothing sent is not a pass");
        assert!(checks["summary"].as_str().unwrap().contains("No transaction has been sent"));

        let legacy = format!("id=1 txid={}", "b".repeat(64));
        let recovered = format!("id=2 txid={} — an interrupted pass HAD sent this tx", "c".repeat(64));
        let (_d, s) = report_store(&[
            ("tx.broadcast", &legacy),
            ("tx.broadcast_recovered", &recovered),
            ("tx.broadcast", &send(3, "aaa.onion:50002", "11111111", 150, (100, 200))),
        ]);
        let (sends, checks) = send_report(&s, true).unwrap();
        assert_eq!(sends[0]["route_recorded"], false);
        assert_eq!(sends[1]["what"], "recovered");
        assert_eq!(sends[2]["same_server_as_previous_send"], serde_json::Value::Null, "not compared against an unrecorded send");
        assert_eq!(checks["sends"], 2, "a recovered row is not a send by this pass");
        assert_eq!(checks["sends_with_route_recorded"], 1);
        assert_eq!(checks["all_good"], false);
        assert_eq!(checks["needs_attention"], false);
        assert!(checks["summary"].as_str().unwrap().contains("1 earlier send(s) have no route on record"));

        let node = |id: i64| send(id, "mynode.onion:50001", "55555555", 150, (100, 200)).replace("via_kind=pool pool=3", "via_kind=node");
        let (_d, s) = report_store(&[("tx.broadcast", &node(1)), ("tx.broadcast", &node(2))]);
        let (_, checks) = send_report(&s, true).unwrap();
        assert_eq!(checks["same_server_twice_in_a_row"], 0, "the node is not a rotation that failed");
        assert_eq!(checks["sends_through_the_node"], 2);
        assert_eq!(checks["needs_attention"], false);
        assert_eq!(checks["all_good"], false);
        assert!(checks["summary"].as_str().unwrap().contains("all through your node"));
    }

    #[test]
    fn scan_sub_path_default_and_both_scan_receive_and_change() {
        assert_eq!(parse_scan_sub_paths(None).unwrap(), vec![vec![0], vec![1]]);
        assert_eq!(parse_scan_sub_paths(Some(" both ")).unwrap(), vec![vec![0], vec![1]]);
        assert_eq!(parse_scan_sub_paths(Some("")).unwrap(), vec![vec![0], vec![1]]);
    }

    #[test]
    fn scan_sub_path_accepts_single_branches_and_customs() {
        assert_eq!(parse_scan_sub_paths(Some("0")).unwrap(), vec![vec![0]]);
        assert_eq!(parse_scan_sub_paths(Some("1")).unwrap(), vec![vec![1]]);
        assert_eq!(parse_scan_sub_paths(Some("0/5")).unwrap(), vec![vec![0, 5]]);
        // Trailing /* and leading m/ are cosmetic; * alone = the xpub's own level.
        assert_eq!(parse_scan_sub_paths(Some("0/*")).unwrap(), vec![vec![0]]);
        assert_eq!(parse_scan_sub_paths(Some("m/0/5")).unwrap(), vec![vec![0, 5]]);
        assert_eq!(parse_scan_sub_paths(Some("*")).unwrap(), vec![Vec::<u32>::new()]);
    }

    #[test]
    fn scan_sub_path_rejects_hardened_and_garbage() {
        for bad in ["0'", "0h/1", "84'/0'/0'", "0H"] {
            let e = parse_scan_sub_paths(Some(bad)).unwrap_err();
            assert!(e.message.contains("hardened"), "{bad}: {}", e.message);
        }
        assert!(parse_scan_sub_paths(Some("abc")).is_err());
        assert!(parse_scan_sub_paths(Some("0//1")).is_err());
        // Hardened-range index (≥ 2^31) is refused even without a marker.
        assert!(parse_scan_sub_paths(Some("2147483648")).is_err());
        assert!(parse_scan_sub_paths(Some("1/2/3/4/5/6/7")).is_err(), "too deep");
    }
}
