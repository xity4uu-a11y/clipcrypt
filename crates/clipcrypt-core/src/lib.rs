//! Pure-Rust core library for ClipCrypt: Argon2id + AES-256-GCM authenticated `.ccrypt`
//! vaults, Sensitive-Clip Auto-Shield, SHA-256 deduplicated history, instant fuzzy search,
//! cross-platform clipboard adapters, and validated plugin execution.

pub mod clipboard;
pub mod crypto;
pub mod error;
pub mod guard;
pub mod plugins;
pub mod store;

/// Semantic version of `clipcrypt-core`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
