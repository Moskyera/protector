//! Secret entry types stored inside an unlocked vault payload.

use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{ProtectorError, Result};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Password {
        username: String,
        password: String,
        url: String,
        notes: String,
    },
    SecureNote {
        body: String,
    },
    ApiKey {
        service: String,
        key: String,
        notes: String,
    },
    Totp {
        secret: String,
        issuer: String,
        account: String,
        period: u32,
        digits: u32,
    },
    RecoveryCodes {
        service: String,
        codes: Vec<String>,
        notes: String,
    },
    /// BIP39 mnemonic (space-separated words). Optional wallet passphrase.
    SeedPhrase {
        mnemonic: String,
        passphrase: String,
        network: String,
        notes: String,
    },
    Custom {
        label: String,
        value: String,
        notes: String,
    },
}

impl EntryKind {
    pub fn type_name(&self) -> &'static str {
        match self {
            EntryKind::Password { .. } => "password",
            EntryKind::SecureNote { .. } => "secure_note",
            EntryKind::ApiKey { .. } => "api_key",
            EntryKind::Totp { .. } => "totp",
            EntryKind::RecoveryCodes { .. } => "recovery_codes",
            EntryKind::SeedPhrase { .. } => "seed_phrase",
            EntryKind::Custom { .. } => "custom",
        }
    }

    /// Zeroize sensitive fields in memory (best-effort for owned Strings).
    pub fn zeroize_secrets(&mut self) {
        match self {
            EntryKind::Password {
                username,
                password,
                url,
                notes,
            } => {
                username.zeroize();
                password.zeroize();
                url.zeroize();
                notes.zeroize();
            }
            EntryKind::SecureNote { body } => body.zeroize(),
            EntryKind::ApiKey {
                service,
                key,
                notes,
            } => {
                service.zeroize();
                key.zeroize();
                notes.zeroize();
            }
            EntryKind::Totp {
                secret,
                issuer,
                account,
                ..
            } => {
                secret.zeroize();
                issuer.zeroize();
                account.zeroize();
            }
            EntryKind::RecoveryCodes {
                service,
                codes,
                notes,
            } => {
                service.zeroize();
                for c in codes.iter_mut() {
                    c.zeroize();
                }
                notes.zeroize();
            }
            EntryKind::SeedPhrase {
                mnemonic,
                passphrase,
                network,
                notes,
            } => {
                mnemonic.zeroize();
                passphrase.zeroize();
                network.zeroize();
                notes.zeroize();
            }
            EntryKind::Custom {
                label,
                value,
                notes,
            } => {
                label.zeroize();
                value.zeroize();
                notes.zeroize();
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub id: Uuid,
    pub title: String,
    pub kind: EntryKind,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Entry {
    pub fn new(title: impl Into<String>, kind: EntryKind) -> Self {
        let now = Utc::now().timestamp();
        Self {
            id: Uuid::new_v4(),
            title: title.into(),
            kind,
            tags: Vec::new(),
            favorite: false,
            created_at: now,
            updated_at: now,
        }
    }

    pub fn touch(&mut self) {
        self.updated_at = Utc::now().timestamp();
    }

    pub fn created_display(&self) -> String {
        format_ts(self.created_at)
    }

    pub fn updated_display(&self) -> String {
        format_ts(self.updated_at)
    }
}

fn format_ts(ts: i64) -> String {
    Utc.timestamp_opt(ts, 0)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

/// Validate BIP39 mnemonic (English wordlist). Accepts 12/15/18/21/24 words.
pub fn validate_bip39_mnemonic(mnemonic: &str) -> Result<()> {
    use bip39::{Language, Mnemonic};

    let cleaned = mnemonic.split_whitespace().collect::<Vec<_>>().join(" ");
    Mnemonic::parse_in_normalized(Language::English, &cleaned).map_err(|e| {
        ProtectorError::InvalidSeedPhrase(format!("{e}"))
    })?;
    Ok(())
}

/// Generate a new BIP39 mnemonic with the given word count (12, 15, 18, 21, 24).
pub fn generate_bip39(word_count: u8) -> Result<String> {
    use bip39::{Language, Mnemonic};
    use rand::RngCore;

    let entropy_len = match word_count {
        12 => 16,
        15 => 20,
        18 => 24,
        21 => 28,
        24 => 32,
        _ => {
            return Err(ProtectorError::InvalidSeedPhrase(
                "word count must be 12, 15, 18, 21, or 24".into(),
            ))
        }
    };

    let mut entropy = vec![0u8; entropy_len];
    rand::thread_rng().fill_bytes(&mut entropy);
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
        .map_err(|e| ProtectorError::InvalidSeedPhrase(format!("{e}")))?;
    Ok(mnemonic.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip39_generate_and_validate() {
        let m = generate_bip39(12).unwrap();
        assert_eq!(m.split_whitespace().count(), 12);
        validate_bip39_mnemonic(&m).unwrap();
    }
}
