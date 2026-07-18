use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtectorError {
    #[error("invalid master password or corrupted vault")]
    InvalidPassword,

    #[error("vault is locked")]
    VaultLocked,

    #[error("vault is already unlocked")]
    VaultAlreadyUnlocked,

    #[error("entry not found: {0}")]
    EntryNotFound(String),

    #[error("invalid vault file: {0}")]
    InvalidVault(String),

    #[error("unsupported vault version: {0}")]
    UnsupportedVersion(u32),

    #[error("invalid seed phrase: {0}")]
    InvalidSeedPhrase(String),

    #[error("shamir error: {0}")]
    Shamir(String),

    #[error("weak master password: {0}")]
    WeakPassword(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("crypto error: {0}")]
    Crypto(String),
}

pub type Result<T> = std::result::Result<T, ProtectorError>;
