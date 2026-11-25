use std::fmt;

/// Unified error type for `clipcrypt-core`.
#[derive(Debug)]
pub enum ClipCryptError {
    /// Encryption, key derivation, or cryptographic authentication failure.
    Crypto(String),
    /// Malformed or unsupported `.ccrypt` vault format.
    InvalidVault(String),
    /// Passphrase failed AEAD authentication tag verification.
    WrongPassphrase,
    /// Clipboard source application is on the privacy blocklist.
    BlockedSourceApp(String),
    /// Requested clip entry ID could not be found.
    NotFound(String),
    /// Filesystem or OS I/O error.
    Io(std::io::Error),
    /// JSON encoding/decoding error.
    Serialization(String),
    /// Platform clipboard command execution failure.
    Clipboard(String),
    /// Plugin manifest validation error.
    PluginValidation(String),
}

impl fmt::Display for ClipCryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(msg) => write!(f, "cryptographic error: {msg}"),
            Self::InvalidVault(msg) => write!(f, "invalid vault format: {msg}"),
            Self::WrongPassphrase => {
                write!(f, "vault authentication failed (wrong passphrase or tampered file)")
            }
            Self::BlockedSourceApp(app) => {
                write!(f, "clipboard capture blocked for protected source app: {app}")
            }
            Self::NotFound(id) => write!(f, "clip entry not found: {id}"),
            Self::Io(err) => write!(f, "io error: {err}"),
            Self::Serialization(msg) => write!(f, "serialization error: {msg}"),
            Self::Clipboard(msg) => write!(f, "clipboard adapter error: {msg}"),
            Self::PluginValidation(msg) => write!(f, "plugin validation error: {msg}"),
        }
    }
}

impl std::error::Error for ClipCryptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ClipCryptError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for ClipCryptError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serialization(value.to_string())
    }
}
