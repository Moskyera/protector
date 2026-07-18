//! Symmetric crypto for Protector vaults.
//!
//! Quantum-resistance notes:
//! - AES-256-GCM remains the recommended bulk cipher post-quantum (Grover ≈ half classical bits).
//! - Argon2id is memory-hard; not broken by known quantum algorithms in a meaningful way.
//! - No RSA/ECC is used for vault confidentiality.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{ProtectorError, Result};

pub const MAGIC: &[u8; 9] = b"PROTECTOR";
pub const VAULT_VERSION: u32 = 1;
pub const FILE_EXTENSION: &str = "protector";

/// Default Argon2id parameters (tune for ~0.5–1s on typical hardware).
pub const DEFAULT_M_COST_KIB: u32 = 64 * 1024; // 64 MiB
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 4;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    bytes: [u8; KEY_LEN],
}

impl SecretKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_LEN];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self { bytes }
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct KdfParams {
    pub algorithm: String,
    pub salt_b64: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    pub fn new_default() -> Self {
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        Self {
            algorithm: "argon2id".to_string(),
            salt_b64: b64_encode(&salt),
            m_cost: DEFAULT_M_COST_KIB,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
        }
    }

    pub fn salt_bytes(&self) -> Result<Vec<u8>> {
        b64_decode(&self.salt_b64)
    }
}

/// Derive a 32-byte KEK from master password using Argon2id.
pub fn derive_kek(password: &str, params: &KdfParams) -> Result<SecretKey> {
    if params.algorithm != "argon2id" {
        return Err(ProtectorError::Crypto(format!(
            "unsupported kdf: {}",
            params.algorithm
        )));
    }

    let salt_bytes = params.salt_bytes()?;
    if salt_bytes.len() < 8 {
        return Err(ProtectorError::Crypto("salt too short".into()));
    }

    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|e| ProtectorError::Crypto(format!("argon2 params: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password.as_bytes(), &salt_bytes, &mut key)
        .map_err(|e| ProtectorError::Crypto(format!("argon2: {e}")))?;

    Ok(SecretKey::from_bytes(key))
}

/// Encrypt plaintext with AES-256-GCM. Returns nonce || ciphertext+tag.
pub fn encrypt(key: &SecretKey, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|e| ProtectorError::Crypto(format!("aes key: {e}")))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| ProtectorError::Crypto("encryption failed".into()))?;

    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt nonce || ciphertext+tag with AES-256-GCM.
pub fn decrypt(key: &SecretKey, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(ProtectorError::Crypto("ciphertext too short".into()));
    }

    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|e| ProtectorError::Crypto(format!("aes key: {e}")))?;

    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let nonce = Nonce::from_slice(nonce_bytes);

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ct,
                aad,
            },
        )
        .map_err(|_| ProtectorError::InvalidPassword)
}

pub fn b64_encode(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn b64_decode(data: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|e| ProtectorError::InvalidVault(format!("base64: {e}")))
}

/// Minimum master password policy (entropy-ish length + charset diversity).
pub fn validate_master_password(password: &str) -> Result<()> {
    if password.len() < 12 {
        return Err(ProtectorError::WeakPassword(
            "must be at least 12 characters".into(),
        ));
    }
    if password.chars().count() < 12 {
        return Err(ProtectorError::WeakPassword(
            "must be at least 12 characters".into(),
        ));
    }
    // Discourage obviously weak passwords
    let lower = password.to_lowercase();
    for bad in ["password", "123456", "qwerty", "protector"] {
        if lower.contains(bad) {
            return Err(ProtectorError::WeakPassword(format!(
                "must not contain common pattern '{bad}'"
            )));
        }
    }
    Ok(())
}

/// Estimate relative strength for UI (0.0–1.0).
pub fn password_strength(password: &str) -> f32 {
    let len = password.chars().count() as f32;
    let mut score = (len / 20.0).min(0.5);

    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_sym = password.chars().any(|c| !c.is_ascii_alphanumeric());

    if has_lower {
        score += 0.1;
    }
    if has_upper {
        score += 0.1;
    }
    if has_digit {
        score += 0.1;
    }
    if has_sym {
        score += 0.15;
    }
    if len >= 16.0 {
        score += 0.05;
    }
    score.min(1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encrypt() {
        let key = SecretKey::generate();
        let pt = b"hello quantum world";
        let blob = encrypt(&key, pt, b"aad").unwrap();
        let out = decrypt(&key, &blob, b"aad").unwrap();
        assert_eq!(out, pt);
    }

    #[test]
    fn wrong_password_fails() {
        let key = SecretKey::generate();
        let blob = encrypt(&key, b"secret", b"").unwrap();
        let other = SecretKey::generate();
        assert!(decrypt(&other, &blob, b"").is_err());
    }

    #[test]
    fn kdf_deterministic() {
        let params = KdfParams {
            algorithm: "argon2id".into(),
            salt_b64: b64_encode(b"0123456789abcdef"),
            m_cost: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        };
        let a = derive_kek("test-password-123", &params).unwrap();
        let b = derive_kek("test-password-123", &params).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
    }
}
