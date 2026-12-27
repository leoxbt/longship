//! What a finished plan did for **Key visible** coins (key-exposure stories 41 to 43): how much
//! left visible keys and which such coins stay in the old wallet. Worked out once, when the
//! plan finishes, and kept in its completion record: later the coin rows are gone, and what
//! arrives then is no longer this plan's result.

use serde::Serialize;

use crate::error::ApiResult;

/// The result, as the completion record keeps it.
#[derive(Debug, Serialize)]
pub(crate) struct KeyVisibleResult {
    /// The total of the confirmed sends whose address showed its key when the plan was made.
    /// `None` when an amount is not known.
    moved_sats: Option<u64>,
    /// The new coins are on Taproot, so their keys are visible too.
    destination_taproot: bool,
    /// The key-visible coins still in the old wallet, largest first.
    remaining: Vec<RemainingCoin>,
}

#[derive(Debug, Serialize)]
struct RemainingCoin {
    outpoint: String,
    amount_sats: u64,
    reason: Remains,
}

/// Why a coin is still in the old wallet.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Remains {
    /// The plan held it, and its send did not go through.
    NotSent,
    /// Too small for its fee when the plan was made (D65).
    Uneconomical,
    /// In no block yet when the plan was made (D68).
    Unconfirmed,
    /// Not selected, or arrived later: the vault does not record which.
    NotInPlan,
}

/// The result of finished plan `plan_id`; `None` when no send was recorded as Key visible (no
/// such coin, or a plan made before the record). Not known is not counted. Call it once the
/// coin list holds what the finish leaves: after the last scan, and after a release.
pub(crate) fn of_finished_plan(
    store: &store::Store,
    network: wallet::Network,
    plan_id: i64,
) -> ApiResult<Option<KeyVisibleResult>> {
    type Send = (i64, String, String, Option<String>);
    let sends: Vec<Send> = store.conn()
        .prepare("SELECT id, state, spec, key_exposure FROM planned_txs WHERE plan_id = ?1 ORDER BY seq")?
        .query_map([plan_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<Result<_, _>>()?;
    let visible = planner::KeyExposure::Visible.as_str();
    if !sends.iter().any(|(.., exposure)| exposure.as_deref() == Some(visible)) {
        return Ok(None);
    }
    let mut moved_sats = Some(0u64);
    let mut destination_taproot = false;
    let mut planned = std::collections::HashSet::new();
    for (id, state, spec, exposure) in &sends {
        let spec: serde_json::Value = serde_json::from_str(spec).unwrap_or_default();
        planned.extend(spec["inputs"].as_array().into_iter().flatten().filter_map(|i| i.as_str().map(String::from)));
        destination_taproot |= spec["outputs"].as_array().into_iter().flatten()
            .filter_map(|o| o["to_address"].as_str()).any(is_taproot);
        if state == "confirmed" && exposure.as_deref() == Some(visible) {
            let sats = crate::routes::tx_amounts(store, network, *id, &spec).input_sats;
            moved_sats = moved_sats.zip(sats).map(|(a, b)| a + b);
        }
    }
    let skipped = store.plan_notes(plan_id)?.map(|n| n.skipped_coins).unwrap_or_default();
    let remaining = store.conn()
        .prepare(
            "SELECT u.outpoint, u.amount_sats FROM utxos u
               JOIN wallets w ON w.id = u.wallet_id AND w.active = 1 AND w.role = 'old'
              WHERE u.spent_in_plan = 0 AND u.key_visible = 1
              ORDER BY u.amount_sats DESC, u.outpoint")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)))?
        .map(|row| row.map(|(outpoint, amount_sats)| {
            let reason = if planned.contains(&outpoint) {
                Remains::NotSent
            } else if skipped.uneconomical.outpoints.contains(&outpoint) {
                Remains::Uneconomical
            } else if skipped.unconfirmed.outpoints.contains(&outpoint) {
                Remains::Unconfirmed
            } else {
                Remains::NotInPlan
            };
            RemainingCoin { outpoint, amount_sats, reason }
        }))
        .collect::<Result<_, _>>()?;
    Ok(Some(KeyVisibleResult { moved_sats, destination_taproot, remaining }))
}

fn is_taproot(address: &str) -> bool {
    address.parse::<bdk_wallet::bitcoin::Address<bdk_wallet::bitcoin::address::NetworkUnchecked>>()
        .is_ok_and(|a| a.assume_checked().script_pubkey().is_p2tr())
}
