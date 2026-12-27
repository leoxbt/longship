//! Error type for the wallet crate.

/// Result alias for wallet operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors the wallet service can produce.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A descriptor string failed to parse or is not valid for the network.
    #[error("invalid descriptor: {0}")]
    Descriptor(String),

    /// BDK rejected wallet construction or an operation.
    #[error("bdk wallet error: {0}")]
    Bdk(String),

    /// A coin a spend was to be built over is not unspent in the synced wallet, and the
    /// same sync saw a transaction spending it. The words are the ones [`Error::Bdk`] gives
    /// for a coin the wallet does not know, so a caller that only prints them changes nothing.
    #[error("bdk wallet error: add_utxo {outpoint}: {library}")]
    InputSpent {
        /// The coin, `txid:vout`.
        outpoint: String,
        /// The transactions the sync saw spending it (the wallet's canonical view).
        spent_by: Vec<String>,
        /// The wallet library's own words for the refusal.
        library: String,
    },

    /// The extended public key could not be parsed or is invalid for the network.
    #[error("invalid xpub: {0}")]
    Xpub(String),

    /// An operation required a network different from the one the wallet was created for.
    #[error("network mismatch: expected {expected}, got {found}")]
    NetworkMismatch {
        /// The network the wallet/tool is configured for.
        expected: String,
        /// The network implied by the provided descriptor/xpub/address.
        found: String,
    },

    /// A signed transaction did not match the planned PSBT (inputs/outputs/locktime differ).
    /// Nothing about it is recorded or broadcast (Fix B).
    #[error("signed tx verification failed: {0}")]
    Verify(String),

    /// A persistence error from the store.
    #[error("store error: {0}")]
    Store(#[from] store::Error),
}
