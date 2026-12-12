//! Error type for the planner crate.

/// Result alias for planner operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors the planner can produce.
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum Error {
    /// The UTXO set is empty — nothing to migrate.
    #[error("no UTXOs to migrate")]
    EmptyUtxoSet,

    /// The dial is outside the allowed 1..=10 range.
    #[error("dial {0} out of range (1..=10)")]
    DialOutOfRange(u8),

    /// The planner could not allocate enough destination addresses.
    #[error("insufficient destination addresses: needed {needed} for the current tx, source exhausted after {drawn}")]
    InsufficientAddresses {
        /// Addresses required by the tx being planned when the source ran dry.
        needed: usize,
        /// Addresses already drawn for that tx — NOT the source's stock, which is zero.
        drawn: usize,
    },

    /// A UTXO is too small to split/spend after fees (dust).
    #[error("utxo {outpoint} of {amount_sats} sats is too small to migrate after fees")]
    DustUtxo {
        /// The outpoint that is uneconomical to move.
        outpoint: String,
        /// Its value in sats.
        amount_sats: u64,
    },

    /// A UTXO would lose more than [`crate::FeeContext::MAX_COIN_FEE_PERCENT`] of its
    /// value to fees even as a single-output transaction (D65) — uneconomical to migrate.
    #[error("utxo {outpoint} of {amount_sats} sats would pay {fee_sats} sats in fees ({pct}%) — more than {max}% of its value, uneconomical to migrate", pct = .fee_sats * 100 / (*.amount_sats).max(1), max = crate::FeeContext::MAX_COIN_FEE_PERCENT)]
    UneconomicalUtxo {
        /// The outpoint that is uneconomical to move.
        outpoint: String,
        /// Its value in sats.
        amount_sats: u64,
        /// The cheapest fee the planner could give it, sats.
        fee_sats: u64,
    },

    /// Every confirmed coin was skipped as uneconomical (D65): nothing can be planned at
    /// this rate. `unconfirmed_coins` were never considered (D68) and are named so the
    /// refusal does not hide them.
    #[error("none of the {coins} coin(s) ({sats} sats) can be moved at {market_sat_per_vb:.2} sat/vB: each would lose more than {max}% of its value to fees{extra}", max = crate::FeeContext::MAX_COIN_FEE_PERCENT, extra = unconfirmed_suffix(*.unconfirmed_coins))]
    NothingEconomical {
        /// How many confirmed coins were considered.
        coins: usize,
        /// Their total value, sats.
        sats: u64,
        /// The fee-rate center they were planned against.
        market_sat_per_vb: f64,
        /// Coins set aside as unconfirmed before planning (not counted in `coins`/`sats`).
        unconfirmed_coins: usize,
    },

    /// Every coin is unconfirmed (D68): nothing is plannable until at least one is mined.
    #[error("none of the {coins} coin(s) ({sats} sats) is confirmed yet — an unconfirmed deposit is never planned (it can vanish before it mines); sync again once a block includes them")]
    NothingConfirmed {
        /// How many coins were set aside.
        coins: usize,
        /// Their total value, sats.
        sats: u64,
    },

    /// The fee budget is insufficient for the required transactions.
    #[error("fee budget {budget_sats} sats insufficient for {tx_count} txs at ~{per_tx_sats} sats each")]
    FeeBudgetTooLow {
        /// The budget provided.
        budget_sats: u64,
        /// Number of transactions required.
        tx_count: usize,
        /// Approximate fee per transaction.
        per_tx_sats: u64,
    },
}

/// The clause `NothingEconomical` appends when unconfirmed coins were set aside (D68).
fn unconfirmed_suffix(n: usize) -> String {
    if n == 0 {
        String::new()
    } else {
        format!("; {n} further coin(s) are unconfirmed and were not considered — plannable once mined")
    }
}
