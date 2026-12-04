//! Error surface of the core. All variants carry a human-readable message; the Kotlin
//! bindings turn them into `CoreError.*` exceptions.

/// Everything that can go wrong while opening or sealing a vault or kit file.
#[derive(Debug, uniffi::Error)]
#[uniffi(flat_error)]
pub enum CoreError {
    /// The file is not a vault we can parse (damaged, not JSON, missing fields).
    InvalidFile(String),
    /// The file parses but asks for absurd KDF parameters (m/t/p out of range).
    UnsupportedParams(String),
    /// The file is valid but its JSON content is broken (only reachable for data
    /// that already passed the GCM integrity check).
    Json(String),
    /// A cryptographic operation failed unexpectedly (not "wrong password" - that
    /// is reported as `false`, not as an error).
    Crypto(String),
    /// A caller argument is invalid.
    InvalidInput(String),
    /// The operation needs an unlocked vault.
    Locked(String),
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidFile(m)
            | Self::UnsupportedParams(m)
            | Self::Json(m)
            | Self::Crypto(m)
            | Self::InvalidInput(m)
            | Self::Locked(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for CoreError {}
