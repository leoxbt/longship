//! Error type for the trezor crate.

/// Result alias for trezor operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors the trezor service can produce.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No Trezor device was found over USB.
    #[error("no Trezor device found")]
    NoDevice,

    /// This machine has no USB access at all (a StartOS box's container has none): libusb
    /// could not start. Checked before any device call — trezor-client's own global libusb
    /// context panics instead, and every later call then fails until a restart.
    #[error("this machine has no USB access, so no Trezor can be reached from the server (libusb: {0}) — on a StartOS box that is expected: use the Trezor from your browser, or compare the address with your coordinator")]
    UsbUnavailable(String),

    /// More than one Trezor is connected; the operation is ambiguous.
    #[error("multiple Trezor devices found ({0}); connect exactly one")]
    MultipleDevices(usize),

    /// An error from the trezor-client library (transport, protocol, device failure).
    #[error("trezor client error: {0}")]
    Client(#[from] trezor_client::error::Error),

    /// The device requested an interaction (PIN/passphrase) that was not provided.
    #[error("device requires {0} but none was provided")]
    InteractionRequired(&'static str),

    /// The user rejected the operation on the device.
    #[error("operation rejected on device")]
    Rejected,

    /// The device did not finish signing (returned without all signatures).
    #[error("signing incomplete: expected {expected} signatures, got {got}")]
    IncompleteSigning {
        /// Signatures expected (one per input).
        expected: usize,
        /// Signatures actually returned.
        got: usize,
    },

    /// A PSBT could not be parsed or is malformed for signing.
    #[error("psbt error: {0}")]
    Psbt(String),

    /// The connected device's model/capabilities don't support the requested operation.
    #[error("unsupported device/feature: {0}")]
    Unsupported(String),
}

impl Error {
    /// Whether an error's text (as it reaches callers that carry device errors as strings)
    /// says no device could be reached at all — no USB on this machine, or no Trezor
    /// plugged in — as opposed to a device that answered and failed. Kept next to the
    /// messages it reads, and tied to them by a test.
    pub fn is_unreachable_text(text: &str) -> bool {
        text.contains(UNREACHABLE_NO_USB) || text.contains(UNREACHABLE_NO_DEVICE)
    }
}

const UNREACHABLE_NO_USB: &str = "no USB access";
const UNREACHABLE_NO_DEVICE: &str = "no Trezor device found";

#[cfg(test)]
mod tests {
    use super::Error;

    #[test]
    fn the_unreachable_errors_are_recognised_from_their_text() {
        for e in [Error::UsbUnavailable("Other".into()), Error::NoDevice] {
            assert!(Error::is_unreachable_text(&format!("trezor get_xpub m/48'/0'/0'/2': {e}")), "{e}");
        }
        for e in [Error::MultipleDevices(2), Error::Rejected, Error::InteractionRequired("PIN")] {
            assert!(!Error::is_unreachable_text(&e.to_string()), "{e}");
        }
    }
}
