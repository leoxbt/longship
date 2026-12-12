//! Error type for the chain crate.

/// Result alias for chain operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors the chain service can produce.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Could not reach or use the electrum backend (connection, protocol, or Tor).
    #[error("electrum backend error: {0}")]
    Electrum(String),

    /// The electrum backend did not answer (connection or transport trouble): nothing was
    /// learned from it — unlike [`Error::Electrum`] from an answer that failed a check (D112).
    #[error("electrum backend error: {0}")]
    Unreachable(String),

    /// A broadcast was rejected by the network/mempool.
    #[error("broadcast failed: {0}")]
    Broadcast(String),

    /// Fee estimation was unavailable or failed.
    #[error("fee estimation failed: {0}")]
    FeeEstimation(String),

    /// A wallet error surfaced while syncing.
    #[error("wallet error: {0}")]
    Wallet(#[from] wallet::Error),

    /// A persistence error from the store.
    #[error("store error: {0}")]
    Store(#[from] store::Error),

    /// The requested operation needs a network different from the configured one.
    #[error("network mismatch: {0}")]
    NetworkMismatch(String),

    /// The Tor control port (NEWNYM identity rotation) failed or replied unexpectedly.
    #[error("tor control error: {0}")]
    TorControl(String),
}
