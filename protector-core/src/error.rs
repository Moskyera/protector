use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtectorError {
    #[error("That master password is not right. Check for caps lock, and remember it is case sensitive.")]
    InvalidPassword,

    /// Both factors are in play and either could be wrong; the vault cannot
    /// tell which, and guessing would send the user down the wrong path.
    #[error("That master password or key file is not right. This vault needs both, and either one could be the problem.")]
    InvalidPasswordOrKeyFile,

    #[error("This vault also needs its key file to open. Choose the file you set up as your second factor.
({0})")]
    KeyFileRequired(String),

    #[error("This vault opens with the master password alone, so no key file is needed.")]
    KeyFileNotUsed,

    /// AEAD decryption failed. The caller decides whether that means a wrong
    /// password (no/failed commitment) or a tampered file (commitment matched).
    #[error("Could not decrypt. The password or the file is not what was expected.")]
    DecryptFailed,

    /// The KEK commitment matched (password verified) but the payload failed to
    /// authenticate: the file was modified or corrupted after it was written.
    #[error("Your password was correct, but the vault file itself has been damaged or altered. Do not save over it. Restore your most recent backup.
({0})")]
    VaultTampered(String),

    /// A save would overwrite changes written by another session.
    #[error("Another copy of Protector changed this vault while it was open here. Close the other one, then reopen the vault so you do not lose either set of changes.
({0})")]
    ConcurrentModification(String),

    /// Provided password does not match the unlocked vault; save aborted to prevent lockout.
    #[error(
        "The current password you entered does not match. Nothing was changed.
({0})"
    )]
    PasswordMismatch(String),

    #[error("The vault is locked. Enter your master password to continue.")]
    VaultLocked,

    /// Another Protector session holds this vault open.
    #[error("This vault is already open in another Protector window. Close it there first, so the two cannot overwrite each other.
({0})")]
    VaultBusy(String),

    /// Refused a destructive or meaningless export.
    #[error(
        "That backup was not made, because it would have destroyed the original.
({0})"
    )]
    ExportRefused(String),

    #[error("This vault is already open.")]
    VaultAlreadyUnlocked,

    #[error(
        "That item is no longer in the vault. It may have been deleted.
({0})"
    )]
    EntryNotFound(String),

    #[error(
        "That file is not a Protector vault, or it has been damaged.
({0})"
    )]
    InvalidVault(String),

    #[error("This vault was made by a newer version of Protector (format {0}). Update Protector to open it.")]
    UnsupportedVersion(u32),

    #[error("{0}")]
    InvalidSeedPhrase(String),

    #[error("Recovery shares: {0}")]
    Shamir(String),

    #[error("{0}")]
    WeakPassword(String),

    #[error("Could not read or write that file: {0}")]
    Io(#[from] std::io::Error),

    #[error("The vault contents could not be read: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("{0}")]
    Crypto(String),
}

pub type Result<T> = std::result::Result<T, ProtectorError>;
