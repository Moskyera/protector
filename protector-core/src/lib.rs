//! # Protector Core
//!
//! Encrypted secret vault with session-based unlock.
//!
//! ## Security model
//! - AES-256-GCM for data at rest
//! - Argon2id for master-password KDF
//! - Session KEK held after unlock: `Vault::save()` needs no password argument
//! - Optional Shamir Secret Sharing for DEK recovery (no vendor backdoor)
//!
//! ## File format
//! Portable JSON envelope (`*.protector`) with encrypted DEK + encrypted payload.

pub mod atomic_fs;
pub mod crypto;
pub mod entry;
pub mod entry_draft;
pub mod error;
pub mod health;
pub mod import;
pub mod panic_guard;
pub mod password_gen;
pub mod paths;
pub mod process_hardening;
pub mod shamir;
pub mod totp;
pub mod vault;
#[cfg(windows)]
pub mod win_acl;

pub use crypto::{
    calibrate_kdf, keyfile_is_beside_vault, password_entropy_bits, password_strength,
    password_strength_label, validate_master_password, write_new_keyfile, KdfParams, KeyFileDigest,
    FILE_EXTENSION, MIN_PASSWORD_BITS, MIN_PASSWORD_PATTERN_BITS, TARGET_PASSWORD_BITS,
    VAULT_VERSION,
};
pub use entry::{
    generate_bip39, validate_bip39_mnemonic, CustomField, Entry, EntryKind, EntryRevision,
    MAX_HISTORY_REVISIONS,
};
pub use entry_draft::{DraftCommon, EntryDraft};
pub use error::{ProtectorError, Result};
pub use health::{report as health_report, HealthIssue, HealthReport, IssueKind, Severity};
pub use import::{import_file, shred_source, ImportFormat, ImportResult};
pub use password_gen::{
    generate_passphrase, generate_password, passphrase_bits, PasswordPolicy,
    DEFAULT_PASSPHRASE_WORDS, MAX_PASSPHRASE_WORDS, MIN_PASSPHRASE_WORDS,
};
pub use paths::{default_config_dir, default_vault_dir, default_vault_path};
pub use shamir::Share;
pub use totp::{generate_totp, generate_totp_at, TotpCode};
pub use vault::{
    export_vault_file, inspect_vault, ShamirConfig, Vault, VaultFile, VaultMeta, VaultSettings,
};
