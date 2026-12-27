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

    /// A scan that got no answer in time, or whose connection dropped while it ran: trouble
    /// that can pass by itself, so the caller may try once more on a new connection
    /// (paste-key-account 06). Reads like [`Error::Electrum`].
    #[error("electrum backend error: {0}")]
    ScanInterrupted(String),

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

    /// An own-node address that is wrong where longship runs; the text says what to use.
    #[error("{0}")]
    WrongPlace(String),

    /// The Tor control port (NEWNYM identity rotation) failed or replied unexpectedly.
    #[error("tor control error: {0}")]
    TorControl(String),
}
