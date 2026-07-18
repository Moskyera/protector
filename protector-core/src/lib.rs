//! # Protector Core
//!
//! Quantum-resistant encrypted secret vault.
//!
//! ## Security model
//! - AES-256-GCM for data at rest (post-quantum bulk encryption)
//! - Argon2id for master-password KDF
//! - Optional Shamir Secret Sharing for DEK recovery (no vendor backdoor)
//! - Without master password **or** threshold Shamir shares, the `.protector` file is useless
//!
//! ## File format
//! Portable JSON envelope (`*.protector`) with encrypted DEK + encrypted payload.

pub mod crypto;
pub mod entry;
pub mod error;
pub mod password_gen;
pub mod paths;
pub mod shamir;
pub mod totp;
pub mod vault;

pub use crypto::{
    password_strength, validate_master_password, FILE_EXTENSION, VAULT_VERSION,
};
pub use entry::{generate_bip39, validate_bip39_mnemonic, Entry, EntryKind};
pub use error::{ProtectorError, Result};
pub use password_gen::{generate_passphrase, generate_password, PasswordPolicy};
pub use paths::{default_config_dir, default_vault_dir, default_vault_path};
pub use shamir::Share;
pub use totp::{generate_totp, generate_totp_at, TotpCode};
pub use vault::{inspect_vault, Vault, VaultFile, VaultSettings};
