use std::sync::atomic::{compiler_fence, Ordering};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::error::ClipCryptError;

/// File magic prefix identifying an encrypted `.ccrypt` vault envelope.
pub const VAULT_MAGIC: &[u8; 8] = b"CCRYPT01";
/// Current vault envelope schema version.
pub const VAULT_VERSION: u32 = 1;
/// Argon2id salt length in bytes.
pub const SALT_LEN: usize = 16;
/// AES-256-GCM nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// Symmetric master key length in bytes (256 bits).
pub const KEY_LEN: usize = 32;

/// Overwrites every byte in `buf` with zeroes using volatile writes and a
/// sequential consistency compiler fence to prevent dead-store elimination.
pub fn zero_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, mutable reference to an owned `u8`.
        unsafe {
            std::ptr::write_volatile(byte as *mut u8, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Fixed-size 256-bit key wrapper that automatically wipes its RAM bytes on drop.
pub struct SecretKey([u8; KEY_LEN]);

impl SecretKey {
    /// Returns a shared slice reference to the raw key bytes.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        zero_bytes(&mut self.0);
    }
}

/// Configurable Argon2id key derivation parameters persisted in the authenticated header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Number of iterations (time cost).
    pub t_cost: u32,
    /// Parallelism lanes.
    pub p_cost: u32,
}

impl KdfParams {
    /// OWASP recommended interactive desktop Argon2id profile (19 MiB, 2 iterations, 1 lane).
    pub const fn standard() -> Self {
        Self {
            m_cost: 19_456,
            t_cost: 2,
            p_cost: 1,
        }
    }

    /// Higher memory profile (64 MiB, 3 iterations, 1 lane) for archival vaults.
    pub const fn high_security() -> Self {
        Self {
            m_cost: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }

    /// Lightweight parameters strictly for automated tests and local benchmarks.
    pub const fn fast_for_test() -> Self {
        Self {
            m_cost: 256,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn validate(self) -> Result<(), ClipCryptError> {
        if self.m_cost < 64 || self.t_cost == 0 || self.p_cost == 0 {
            return Err(ClipCryptError::InvalidVault(
                "invalid Argon2id KDF parameters".to_string(),
            ));
        }
        Ok(())
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::standard()
    }
}

/// Serialized `.ccrypt` envelope payload stored after the `CCRYPT01\n` magic header.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEnvelope {
    pub version: u32,
    pub kdf: KdfParams,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Constructs canonical Additional Authenticated Data (AAD) binding header metadata
/// directly into AES-256-GCM authentication.
fn build_aad(
    version: u32,
    kdf: KdfParams,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + 4 + 12 + SALT_LEN + NONCE_LEN);
    aad.extend_from_slice(VAULT_MAGIC);
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(&kdf.m_cost.to_be_bytes());
    aad.extend_from_slice(&kdf.t_cost.to_be_bytes());
    aad.extend_from_slice(&kdf.p_cost.to_be_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(nonce);
    aad
}

/// Derives a 256-bit encryption key from `passphrase` and `salt` via Argon2id v1.3.
pub fn derive_key(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
) -> Result<SecretKey, ClipCryptError> {
    if passphrase.is_empty() {
        return Err(ClipCryptError::Crypto(
            "vault passphrase must not be empty".to_string(),
        ));
    }
    kdf.validate()?;

    let params = Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(KEY_LEN))
        .map_err(|err| ClipCryptError::Crypto(format!("argon2 params rejected: {err}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key_bytes = [0u8; KEY_LEN];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key_bytes)
        .map_err(|err| ClipCryptError::Crypto(format!("argon2id derivation failed: {err}")))?;

    Ok(SecretKey(key_bytes))
}

/// Encrypts `plaintext` into a `.ccrypt` authenticated byte stream using Argon2id + AES-256-GCM AAD.
pub fn encrypt_vault_bytes(
    plaintext: &[u8],
    passphrase: &str,
    kdf: KdfParams,
) -> Result<Vec<u8>, ClipCryptError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(passphrase, &salt, kdf)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|err| ClipCryptError::Crypto(format!("aes-256-gcm init failed: {err}")))?;

    let aad = build_aad(VAULT_VERSION, kdf, &salt, &nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| ClipCryptError::Crypto("aes-256-gcm encryption failed".to_string()))?;

    // Explicitly drop key immediately after encryption so RAM key bytes are wiped.
    drop(key);

    let envelope = VaultEnvelope {
        version: VAULT_VERSION,
        kdf,
        salt_b64: BASE64.encode(salt),
        nonce_b64: BASE64.encode(nonce_bytes),
        ciphertext_b64: BASE64.encode(ciphertext),
    };

    let json = serde_json::to_vec_pretty(&envelope)?;
    let mut out = Vec::with_capacity(VAULT_MAGIC.len() + 1 + json.len());
    out.extend_from_slice(VAULT_MAGIC);
    out.push(b'\n');
    out.extend_from_slice(&json);
    Ok(out)
}

/// Parses and authenticates a `.ccrypt` byte stream, returning the decrypted plaintext bytes.
pub fn decrypt_vault_bytes(raw: &[u8], passphrase: &str) -> Result<Vec<u8>, ClipCryptError> {
    let prefix_len = VAULT_MAGIC.len() + 1;
    if raw.len() <= prefix_len || &raw[..VAULT_MAGIC.len()] != VAULT_MAGIC || raw[VAULT_MAGIC.len()] != b'\n' {
        return Err(ClipCryptError::InvalidVault(
            "missing CCRYPT01 magic header".to_string(),
        ));
    }

    let envelope: VaultEnvelope = serde_json::from_slice(&raw[prefix_len..])
        .map_err(|err| ClipCryptError::InvalidVault(format!("corrupt envelope json: {err}")))?;

    if envelope.version != VAULT_VERSION {
        return Err(ClipCryptError::InvalidVault(format!(
            "unsupported vault version {}",
            envelope.version
        )));
    }
    envelope.kdf.validate()?;

    let salt_vec = BASE64
        .decode(&envelope.salt_b64)
        .map_err(|_| ClipCryptError::InvalidVault("invalid base64 salt".to_string()))?;
    let nonce_vec = BASE64
        .decode(&envelope.nonce_b64)
        .map_err(|_| ClipCryptError::InvalidVault("invalid base64 nonce".to_string()))?;
    let ciphertext = BASE64
        .decode(&envelope.ciphertext_b64)
        .map_err(|_| ClipCryptError::InvalidVault("invalid base64 ciphertext".to_string()))?;

    let salt: [u8; SALT_LEN] = salt_vec
        .try_into()
        .map_err(|_| ClipCryptError::InvalidVault("salt length mismatch".to_string()))?;
    let nonce_bytes: [u8; NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| ClipCryptError::InvalidVault("nonce length mismatch".to_string()))?;

    let key = derive_key(passphrase, &salt, envelope.kdf)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|err| ClipCryptError::Crypto(format!("aes-256-gcm init failed: {err}")))?;

    let aad = build_aad(envelope.version, envelope.kdf, &salt, &nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| ClipCryptError::WrongPassphrase)?;

    drop(key);
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_standard_kdf_encrypt_decrypt() {
        let secret = b"{\"clips\":[\"hello world\"]}";
        let encrypted =
            encrypt_vault_bytes(secret, "correct-horse-battery-staple", KdfParams::standard())
                .expect("encryption must succeed");

        assert!(encrypted.starts_with(b"CCRYPT01\n"));
        assert!(!encrypted.windows(secret.len()).any(|w| w == secret));

        let decrypted =
            decrypt_vault_bytes(&encrypted, "correct-horse-battery-staple")
                .expect("decryption must succeed");
        assert_eq!(decrypted, secret);
    }

    #[test]
    fn wrong_passphrase_rejected() {
        let encrypted = encrypt_vault_bytes(
            b"sensitive payload",
            "passphrase-one",
            KdfParams::fast_for_test(),
        )
        .expect("encrypt");

        let err = decrypt_vault_bytes(&encrypted, "passphrase-two").unwrap_err();
        assert!(matches!(err, ClipCryptError::WrongPassphrase));
    }

    #[test]
    fn tampered_aad_header_rejected() {
        let encrypted = encrypt_vault_bytes(
            b"authenticated header test",
            "vault-pass",
            KdfParams::fast_for_test(),
        )
        .expect("encrypt");

        // Tamper with KDF time cost inside the JSON header without touching ciphertext.
        let mut envelope: VaultEnvelope =
            serde_json::from_slice(&encrypted[VAULT_MAGIC.len() + 1..]).expect("parse");
        envelope.kdf.t_cost += 1;
        let mut tampered = Vec::new();
        tampered.extend_from_slice(VAULT_MAGIC);
        tampered.push(b'\n');
        tampered.extend_from_slice(&serde_json::to_vec(&envelope).expect("serialize"));

        let err = decrypt_vault_bytes(&tampered, "vault-pass").unwrap_err();
        assert!(matches!(err, ClipCryptError::WrongPassphrase));
    }

    #[test]
    fn zero_bytes_clears_buffer() {
        let mut buf = [0x5Au8; 64];
        zero_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
    }
}
