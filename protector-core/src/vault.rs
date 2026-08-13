//! Encrypted vault with **session KEK**: `save()` needs no password argument.
//!
//! Portable artifact: `*.protector`
//! - Unlock derives KEK once and holds it for the session.
//! - Without master password (or Shamir threshold shares): cryptographically useless.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::atomic_fs;
use crate::crypto::{
    self, decrypt, derive_kek, encrypt, validate_kdf_params, validate_master_password, KdfParams,
    KeyFileDigest, SecretKey, MAGIC, MIN_SUPPORTED_VERSION, VAULT_VERSION,
};
use crate::entry::{Entry, EntryKind};
use crate::entry_draft::EntryDraft;
use crate::error::{ProtectorError, Result};
use crate::shamir::{self, Share};

// --- Wire format (on-disk JSON) ---

/// On-disk envelope.
///
/// Version 3 adds three fields, all covered by the AAD:
/// - `vault_id`: random identity fixed at creation. Blobs from one vault do not
///   authenticate in another, even with identical KDF parameters.
/// - `epoch`: increments on every save. A payload from save N does not
///   authenticate in the header of save M, which kills cross-save splicing, and
///   lets `save()` detect that another writer got there first.
/// - `kek_commitment_b64`: HMAC tag binding the header to exactly one KEK
///   (AES-GCM alone is not key-committing). Also the honest-error hinge: tag
///   mismatch = wrong password; AEAD failure after a matching tag = tampering.
///
/// The v3 fields are `serde(default)` so version-2 files still parse; they are
/// migrated to v3 on their next save.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultFile {
    pub magic: String,
    pub version: u32,
    pub cipher: String,
    pub quantum_profile: String,
    #[serde(default)]
    pub vault_id: Option<Uuid>,
    #[serde(default)]
    pub epoch: u64,
    #[serde(default)]
    pub kek_commitment_b64: String,
    /// Whether unlocking also requires a key file.
    ///
    /// Plaintext and authenticated: a thief learns that a second factor exists
    /// (they would find that out on the first failed unlock anyway), and cannot
    /// strip the requirement, because flipping this flag breaks the AAD.
    #[serde(default)]
    pub keyfile_required: bool,
    pub kdf: KdfParams,
    pub wrapped_dek_b64: String,
    pub payload_b64: String,
    pub shamir_configured: bool,
    pub shamir_threshold: Option<u8>,
    pub shamir_total: Option<u8>,
}

// --- Canonical in-memory metadata ---

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShamirConfig {
    pub threshold: u8,
    pub total: u8,
}

/// Single source of truth for KDF, key-file and Shamir policy.
#[derive(Clone, Debug)]
pub struct VaultMeta {
    pub kdf: KdfParams,
    pub shamir: Option<ShamirConfig>,
    pub keyfile_required: bool,
}

impl VaultMeta {
    fn from_file(file: &VaultFile) -> Self {
        let shamir = if file.shamir_configured {
            match (file.shamir_threshold, file.shamir_total) {
                (Some(threshold), Some(total)) => Some(ShamirConfig { threshold, total }),
                _ => None,
            }
        } else {
            None
        };
        Self {
            kdf: file.kdf.clone(),
            shamir,
            keyfile_required: file.keyfile_required,
        }
    }

    fn apply_to_header(&self, header: &mut VaultFile) {
        header.kdf = self.kdf.clone();
        header.keyfile_required = self.keyfile_required;
        match &self.shamir {
            Some(s) => {
                header.shamir_configured = true;
                header.shamir_threshold = Some(s.threshold);
                header.shamir_total = Some(s.total);
            }
            None => {
                header.shamir_configured = false;
                header.shamir_threshold = None;
                header.shamir_total = None;
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultSettings {
    pub name: String,
    pub auto_lock_secs: u64,
    pub clipboard_clear_secs: u64,
    /// Days a trashed entry survives before it is purged at unlock.
    /// `0` disables automatic purging.
    #[serde(default = "default_trash_retention_days")]
    pub trash_retention_days: u64,
}

fn default_trash_retention_days() -> u64 {
    30
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            name: String::new(),
            auto_lock_secs: 300,
            clipboard_clear_secs: 45,
            trash_retention_days: default_trash_retention_days(),
        }
    }
}

/// True when a live entry matches `query` on any non-secret field.
fn entry_matches(entry: &Entry, query: &str) -> bool {
    let hit = |s: &str| s.to_lowercase().contains(query);

    if hit(&entry.title)
        || entry.folder.as_deref().is_some_and(hit)
        || entry.tags.iter().any(|t| hit(t))
        || entry.fields.iter().any(|f| hit(&f.name))
    {
        return true;
    }
    // Identifying fields only, matching on passwords or seeds would let a
    // search box confirm a guess about the contents.
    match &entry.kind {
        EntryKind::Password { username, url, .. } => hit(username) || hit(url),
        EntryKind::ApiKey { service, .. } => hit(service),
        EntryKind::Totp {
            issuer, account, ..
        } => hit(issuer) || hit(account),
        EntryKind::RecoveryCodes { service, .. } => hit(service),
        EntryKind::SeedPhrase { network, .. } => hit(network),
        EntryKind::Custom { label, .. } => hit(label),
        EntryKind::SecureNote { .. } => false,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct VaultPayload {
    pub settings: VaultSettings,
    pub entries: Vec<Entry>,
}

/// Sidecar path holding the advisory lock for `vault_path`.
pub fn lock_path_for(vault_path: &Path) -> PathBuf {
    let mut p = vault_path.as_os_str().to_os_string();
    p.push(".lock");
    PathBuf::from(p)
}

/// Advisory exclusive lock on a vault, held for the whole session.
///
/// The lock lives on a sidecar `<vault>.lock` file, not on the vault itself:
/// `save()` replaces the vault via rename, so a lock taken on the vault would
/// follow the old inode and protect nothing after the first save.
///
/// Released automatically when the `File` is dropped along with the `Vault`.
/// The sidecar file is intentionally left behind, deleting it would race with
/// another process that is about to lock it. It holds no data and is safe to
/// remove by hand.
struct VaultLock {
    _file: fs::File,
}

impl VaultLock {
    fn acquire(vault_path: &Path) -> Result<Self> {
        // The parent must already exist: `create` makes it, `open` requires it.
        // Locking is not the place to create or re-permission directories.
        let lock_path = lock_path_for(vault_path);
        let file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;

        file.try_lock().map_err(|e| match e {
            fs::TryLockError::WouldBlock => {
                ProtectorError::VaultBusy(vault_path.display().to_string())
            }
            fs::TryLockError::Error(io) => ProtectorError::Io(io),
        })?;

        Ok(Self { _file: file })
    }
}

/// Unlocked vault session. Holds DEK + session KEK; drop wipes entry secrets.
pub struct Vault {
    path: PathBuf,
    meta: VaultMeta,
    dek: SecretKey,
    /// Key-encryption key for this session (derived at unlock / create / recover).
    kek: SecretKey,
    payload: VaultPayload,
    dirty: bool,
    /// Key file for this session, when the vault requires one. Needed to
    /// re-derive the KEK on a password change; `save()` does not use it.
    keyfile: Option<KeyFileDigest>,
    /// Identity fixed at creation; part of the AAD from v3 on.
    vault_id: Uuid,
    /// Epoch of the state this session loaded. Each save writes `epoch + 1`.
    epoch: u64,
    /// Largest serialized payload seen this session, so the save buffer is
    /// allocated once instead of growing by doubling and abandoning copies of
    /// the decrypted vault along the way. `Cell` because it is a pure
    /// optimisation that `&self` paths may also update.
    payload_hwm: std::cell::Cell<usize>,
    /// Held for the whole open→mutate→save window. Without it, two sessions on
    /// one vault silently clobber each other: `save()` rebuilds the header from
    /// session state, so a stale session can restore a rotated-away KEK, undo a
    /// password change, or write back a pre-rotation DEK that kills live Shamir
    /// shares. Released on drop.
    _lock: VaultLock,
}

impl Drop for Vault {
    fn drop(&mut self) {
        // zeroize_all covers custom fields, tags, folder and every kept
        // revision, not just the current secret.
        for e in self.payload.entries.iter_mut() {
            e.zeroize_all();
        }
        self.payload.settings.name.zeroize();
    }
}

impl Vault {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn settings(&self) -> &VaultSettings {
        &self.payload.settings
    }

    pub fn settings_mut(&mut self) -> &mut VaultSettings {
        self.dirty = true;
        &mut self.payload.settings
    }

    pub fn entries(&self) -> &[Entry] {
        &self.payload.entries
    }

    pub fn meta(&self) -> &VaultMeta {
        &self.meta
    }

    pub fn shamir_info(&self) -> (bool, Option<u8>, Option<u8>) {
        match &self.meta.shamir {
            Some(s) => (true, Some(s.threshold), Some(s.total)),
            None => (false, None, None),
        }
    }

    /// Create a new vault with default KDF costs and persist it.
    pub fn create(path: impl Into<PathBuf>, master_password: &str, name: &str) -> Result<Self> {
        Self::create_with_kdf(path, master_password, name, KdfParams::new_default())
    }

    /// Create a new vault with explicit KDF parameters (e.g. from
    /// [`crypto::calibrate_kdf`]) and persist it.
    pub fn create_with_kdf(
        path: impl Into<PathBuf>,
        master_password: &str,
        name: &str,
        kdf: KdfParams,
    ) -> Result<Self> {
        Self::create_full(path, master_password, name, kdf, None)
    }

    /// Create a vault, optionally requiring a key file to unlock it.
    ///
    /// With a key file, **both** factors are needed forever after: losing the
    /// file is exactly as fatal as forgetting the password. Shamir shares are
    /// the only recovery path, and they bypass both.
    pub fn create_full(
        path: impl Into<PathBuf>,
        master_password: &str,
        name: &str,
        kdf: KdfParams,
        keyfile: Option<KeyFileDigest>,
    ) -> Result<Self> {
        validate_kdf_params(&kdf)?;
        validate_master_password(master_password)?;
        let path = path.into();
        if path.exists() {
            return Err(ProtectorError::InvalidVault(format!(
                "file already exists: {}",
                path.display()
            )));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                atomic_fs::create_dir_secure(parent)?;
            }
        }
        let lock = VaultLock::acquire(&path)?;

        let meta = VaultMeta {
            kdf,
            shamir: None,
            keyfile_required: keyfile.is_some(),
        };
        let kek = crypto::derive_kek_with_keyfile(master_password, &meta.kdf, keyfile.as_ref())?;
        let dek = SecretKey::generate();
        let payload = VaultPayload {
            settings: VaultSettings {
                name: name.to_string(),
                ..VaultSettings::default()
            },
            entries: Vec::new(),
        };

        let mut vault = Self {
            path,
            meta,
            dek,
            kek,
            payload,
            dirty: true,
            keyfile,
            vault_id: Uuid::new_v4(),
            epoch: 0,
            payload_hwm: std::cell::Cell::new(0),
            _lock: lock,
        };
        vault.save()?;
        Ok(vault)
    }

    /// Unlock an existing vault; KEK is held for the session.
    ///
    /// Error semantics on v3 files:
    /// - commitment tag does not match → [`ProtectorError::InvalidPassword`]
    /// - commitment matches but a blob fails to authenticate →
    ///   [`ProtectorError::VaultTampered`]. The password was right, the file
    ///   was modified. The user must not be told to "try retyping it".
    ///
    /// v2 files carry no commitment, so there every failure necessarily reads as
    /// a wrong password.
    pub fn open(path: impl Into<PathBuf>, master_password: &str) -> Result<Self> {
        Self::open_with_keyfile(path, master_password, None)
    }

    /// Unlock a vault that may require a key file as a second factor.
    ///
    /// Supplying a key file for a vault that does not use one, or omitting the
    /// one it needs. Is reported as a distinct error rather than as a wrong
    /// password, because "you used the wrong file" and "you typed the wrong
    /// password" call for completely different actions from the user.
    pub fn open_with_keyfile(
        path: impl Into<PathBuf>,
        master_password: &str,
        keyfile: Option<KeyFileDigest>,
    ) -> Result<Self> {
        let path = path.into();
        let lock = VaultLock::acquire(&path)?;
        let file = load_vault_file(&path)?;
        validate_header(&file)?;
        let meta = VaultMeta::from_file(&file);

        match (meta.keyfile_required, keyfile.is_some()) {
            (true, false) => {
                return Err(ProtectorError::KeyFileRequired(path.display().to_string()))
            }
            (false, true) => return Err(ProtectorError::KeyFileNotUsed),
            _ => {}
        }

        let kek = crypto::derive_kek_with_keyfile(master_password, &meta.kdf, keyfile.as_ref())?;

        // Password verdict first, from the commitment (v3+).
        let password_verified = if file.version >= 3 {
            let stored = crypto::b64_decode(&file.kek_commitment_b64)?;
            if !crypto::verify_commitment(&kek, &meta.kdf, &stored) {
                // With a key file in play, either factor could be at fault and
                // we cannot tell which: say so instead of blaming the password.
                return Err(if meta.keyfile_required {
                    ProtectorError::InvalidPasswordOrKeyFile
                } else {
                    ProtectorError::InvalidPassword
                });
            }
            true
        } else {
            false
        };
        let wrap_failure = || {
            if password_verified {
                ProtectorError::VaultTampered("encrypted key blob failed to authenticate".into())
            } else {
                ProtectorError::InvalidPassword
            }
        };

        let wrapped = crypto::b64_decode(&file.wrapped_dek_b64)?;
        let aad = aad_for(&file);
        let mut dek_bytes = decrypt(&kek, &wrapped, &aad).map_err(|_| wrap_failure())?;
        if dek_bytes.len() != 32 {
            dek_bytes.zeroize();
            return Err(wrap_failure());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&dek_bytes);
        dek_bytes.zeroize();
        let dek = SecretKey::from_bytes(arr);

        // The DEK unwrapped, so the KEK (and therefore the password) was
        // right. From here on, any failure is corruption or tampering.
        let payload_blob = crypto::b64_decode(&file.payload_b64)?;
        let mut payload_pt = decrypt(&dek, &payload_blob, &aad)
            .map_err(|_| ProtectorError::VaultTampered("payload failed to authenticate".into()))?;
        let payload: VaultPayload = serde_json::from_slice(&payload_pt)?;
        payload_pt.zeroize();

        let mut vault = Self {
            path,
            meta,
            dek,
            kek,
            payload,
            dirty: false,
            keyfile,
            // v2 files have no identity; assign one, written on first v3 save.
            vault_id: file.vault_id.unwrap_or_else(Uuid::new_v4),
            epoch: file.epoch,
            payload_hwm: std::cell::Cell::new(0),
            _lock: lock,
        };
        // Expired trash is destroyed at unlock and marked dirty, so it leaves the
        // file on the next save rather than lingering indefinitely.
        vault.purge_expired_trash();
        Ok(vault)
    }

    /// Recover with Shamir shares, set new password, **rotate DEK**, clear Shamir.
    pub fn recover_with_shares(
        path: impl Into<PathBuf>,
        shares: &[Share],
        new_master_password: &str,
    ) -> Result<Self> {
        Self::recover_with_shares_kdf(path, shares, new_master_password, KdfParams::new_default())
    }

    /// [`recover_with_shares`](Self::recover_with_shares) with explicit KDF costs.
    pub fn recover_with_shares_kdf(
        path: impl Into<PathBuf>,
        shares: &[Share],
        new_master_password: &str,
        new_kdf: KdfParams,
    ) -> Result<Self> {
        validate_kdf_params(&new_kdf)?;
        validate_master_password(new_master_password)?;
        let path = path.into();
        let lock = VaultLock::acquire(&path)?;
        let file = load_vault_file(&path)?;
        validate_header(&file)?;
        let meta = VaultMeta::from_file(&file);
        let Some(cfg) = &meta.shamir else {
            return Err(ProtectorError::Shamir(
                "this vault has no Shamir recovery configured".into(),
            ));
        };
        if shares.len() < cfg.threshold as usize {
            return Err(ProtectorError::Shamir(format!(
                "need at least {} shares, got {}",
                cfg.threshold,
                shares.len()
            )));
        }

        let mut dek_bytes = shamir::combine(shares)?;
        if dek_bytes.len() != 32 {
            dek_bytes.zeroize();
            return Err(ProtectorError::Shamir(
                "reconstructed secret is not a 32-byte DEK".into(),
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&dek_bytes);
        dek_bytes.zeroize();
        let old_dek = SecretKey::from_bytes(arr);

        let aad = aad_for(&file);
        let payload_blob = crypto::b64_decode(&file.payload_b64)?;
        let mut payload_pt = decrypt(&old_dek, &payload_blob, &aad).map_err(|_| {
            ProtectorError::Shamir(
                "shares did not reconstruct the correct DEK (wrong shares?)".into(),
            )
        })?;
        let payload: VaultPayload = serde_json::from_slice(&payload_pt)?;
        payload_pt.zeroize();

        // Same identity, same epoch chain: recovery is an update to this
        // vault, not a new one. No shamir after recovery.
        // Recovery clears the key-file requirement along with Shamir: shares
        // reconstruct the DEK directly, below both factors, so a key file never
        // protected this path. Pretending otherwise would be theatre. The user
        // sets up whichever factors they want again afterwards.
        let new_meta = VaultMeta {
            kdf: new_kdf,
            shamir: None,
            keyfile_required: false,
        };
        let kek = derive_kek(new_master_password, &new_meta.kdf)?;
        let new_dek = SecretKey::generate();

        let mut vault = Self {
            path,
            meta: new_meta,
            dek: new_dek,
            kek,
            payload,
            dirty: true,
            keyfile: None,
            vault_id: file.vault_id.unwrap_or_else(Uuid::new_v4),
            epoch: file.epoch,
            payload_hwm: std::cell::Cell::new(0),
            _lock: lock,
        };
        vault.save()?;
        Ok(vault)
    }

    /// Refuse to save over changes this session never loaded.
    ///
    /// The advisory lock prevents two *live* sessions; this catches what the
    /// lock cannot. A crashed lock holder's stale sidecar being bypassed, a
    /// network filesystem where the lock is unreliable, or the file being
    /// swapped underneath us. Best-effort by design: an unreadable on-disk file
    /// is not an error, because our save may be what restores it.
    fn check_not_stale(&self) -> Result<()> {
        let Ok(on_disk) = load_vault_file(&self.path) else {
            return Ok(());
        };
        if on_disk.version < 3 {
            return Ok(());
        }
        match on_disk.vault_id {
            Some(id) if id != self.vault_id => Err(ProtectorError::ConcurrentModification(
                "the file on disk is a different vault".into(),
            )),
            _ if on_disk.epoch != self.epoch => {
                Err(ProtectorError::ConcurrentModification(format!(
                    "on-disk epoch {} does not match loaded epoch {}; reopen the vault",
                    on_disk.epoch, self.epoch
                )))
            }
            _ => Ok(()),
        }
    }

    /// Encrypt and atomically persist `(meta, kek, dek)` + the session payload.
    ///
    /// Mutates nothing on failure. Callers that change keys or metadata build
    /// the new state, call this, and commit to `self` only afterwards, so a
    /// failed save can never leave the session silently diverged from disk
    /// (ready to "complete" a half-done password change on a later save).
    fn write_state(&mut self, meta: &VaultMeta, kek: &SecretKey, dek: &SecretKey) -> Result<()> {
        self.check_not_stale()?;

        let next_epoch = self.epoch + 1;
        let mut header = VaultFile {
            magic: "PROTECTOR".into(),
            version: VAULT_VERSION,
            cipher: "AES-256-GCM".into(),
            quantum_profile: QUANTUM_PROFILE.into(),
            vault_id: Some(self.vault_id),
            epoch: next_epoch,
            kek_commitment_b64: String::new(),
            keyfile_required: meta.keyfile_required,
            kdf: meta.kdf.clone(),
            wrapped_dek_b64: String::new(),
            payload_b64: String::new(),
            shamir_configured: false,
            shamir_threshold: None,
            shamir_total: None,
        };
        meta.apply_to_header(&mut header);
        header.kek_commitment_b64 = crypto::b64_encode(&crypto::kek_commitment(kek, &meta.kdf)?);
        let aad = aad_for(&header);

        let wrapped_dek = encrypt(kek, dek.as_bytes(), &aad)?;

        // `serde_json::to_vec` grows a Vec by doubling, and every intermediate
        // allocation it abandons holds a prefix of the decrypted vault that
        // `zeroize` on the final buffer never reaches. For a modest vault that is
        // a handful of freed blocks containing every password in it.
        //
        // Serialising into a buffer sized up front means there is exactly one
        // allocation to wipe. The high-water mark is remembered so the second
        // save onward never reallocates at all.
        let mut payload_json: Vec<u8> = Vec::with_capacity(self.payload_capacity_hint());
        serde_json::to_writer(&mut payload_json, &self.payload)?;
        self.remember_payload_size(payload_json.len());

        let payload_blob = encrypt(dek, &payload_json, &aad)?;
        payload_json.zeroize();

        header.wrapped_dek_b64 = crypto::b64_encode(&wrapped_dek);
        header.payload_b64 = crypto::b64_encode(&payload_blob);

        let json = serde_json::to_vec_pretty(&header)?;
        atomic_fs::atomic_write_private(&self.path, &json)?;
        self.epoch = next_epoch;
        Ok(())
    }

    /// Persist using the session KEK. No password argument.
    pub fn save(&mut self) -> Result<()> {
        let meta = self.meta.clone();
        let kek = self.kek.clone();
        let dek = self.dek.clone();
        self.write_state(&meta, &kek, &dek)?;
        self.dirty = false;
        Ok(())
    }

    pub fn export_copy(&self, dest: impl AsRef<Path>) -> Result<()> {
        atomic_fs::copy_private(&self.path, dest.as_ref())
    }

    /// Verify `old_password`, install a new password, save: atomically.
    ///
    /// Keeps the vault's (possibly calibrated) KDF costs and rotates only the
    /// salt. The session adopts the new KEK strictly after the save succeeds: a
    /// failed save leaves both session and disk exactly as they were.
    pub fn change_password(&mut self, old_password: &str, new_password: &str) -> Result<()> {
        let old_kek =
            crypto::derive_kek_with_keyfile(old_password, &self.meta.kdf, self.keyfile.as_ref())?;
        if !old_kek.ct_eq(&self.kek) {
            return Err(ProtectorError::PasswordMismatch(
                "current password does not match this session".into(),
            ));
        }
        validate_master_password(new_password)?;

        let new_meta = VaultMeta {
            kdf: self.meta.kdf.rotate_salt(),
            shamir: self.meta.shamir.clone(),
            keyfile_required: self.meta.keyfile_required,
        };
        // The key file is unchanged: rotating the password must not silently
        // drop the second factor.
        let new_kek =
            crypto::derive_kek_with_keyfile(new_password, &new_meta.kdf, self.keyfile.as_ref())?;
        let dek = self.dek.clone();
        self.write_state(&new_meta, &new_kek, &dek)?;

        self.meta = new_meta;
        self.kek = new_kek;
        self.dirty = false;
        Ok(())
    }

    /// Whether this vault needs a key file to unlock.
    pub fn requires_keyfile(&self) -> bool {
        self.meta.keyfile_required
    }

    /// Add, replace, or remove the key-file factor. Requires the current
    /// password, and saves atomically.
    ///
    /// Passing `None` removes the requirement, which is a **downgrade**: the
    /// vault becomes openable with the password alone from the next save on.
    pub fn set_keyfile(&mut self, password: &str, keyfile: Option<KeyFileDigest>) -> Result<()> {
        let current =
            crypto::derive_kek_with_keyfile(password, &self.meta.kdf, self.keyfile.as_ref())?;
        if !current.ct_eq(&self.kek) {
            return Err(ProtectorError::PasswordMismatch(
                "current password does not match this session".into(),
            ));
        }

        // New salt as well: the KEK changes meaning, so it gets a fresh one.
        let new_meta = VaultMeta {
            kdf: self.meta.kdf.rotate_salt(),
            shamir: self.meta.shamir.clone(),
            keyfile_required: keyfile.is_some(),
        };
        let new_kek = crypto::derive_kek_with_keyfile(password, &new_meta.kdf, keyfile.as_ref())?;
        let dek = self.dek.clone();
        self.write_state(&new_meta, &new_kek, &dek)?;

        self.meta = new_meta;
        self.kek = new_kek;
        self.keyfile = keyfile;
        self.dirty = false;
        Ok(())
    }

    /// Capacity to allocate for the next payload serialization.
    ///
    /// A 25% margin over the largest seen so far, floored at 64 KiB, so ordinary
    /// growth does not trigger a realloc that would leave a plaintext copy in
    /// freed heap.
    fn payload_capacity_hint(&self) -> usize {
        const FLOOR: usize = 64 * 1024;
        let hwm = self.payload_hwm.get();
        FLOOR.max(hwm + hwm / 4)
    }

    fn remember_payload_size(&self, len: usize) {
        if len > self.payload_hwm.get() {
            self.payload_hwm.set(len);
        }
    }

    /// Rotate the DEK, issue new Shamir shares, and **save**: atomically.
    ///
    /// Returns shares only after the rotation is on disk, so shares the caller
    /// shows the user are always shares of a committed DEK. Previous shares are
    /// invalid from that same moment (for this file, not for older copies of
    /// it; see the README's recovery notes).
    /// Requires the master password. A share is DEK-equivalent: `k` of them open
    /// the vault with no password at all. Minting them from an unattended
    /// unlocked session would turn seconds of physical access into permanent,
    /// password-independent access, so this re-authenticates exactly as
    /// [`Self::change_password`] and [`Self::set_keyfile`] do.
    pub fn configure_shamir(&mut self, password: &str, k: u8, n: u8) -> Result<Vec<Share>> {
        let current =
            crypto::derive_kek_with_keyfile(password, &self.meta.kdf, self.keyfile.as_ref())?;
        if !current.ct_eq(&self.kek) {
            return Err(ProtectorError::PasswordMismatch(
                "the master password does not match this session".into(),
            ));
        }

        let new_dek = SecretKey::generate();
        // Validates k/n before anything is committed anywhere.
        let shares = shamir::split(new_dek.as_bytes(), k, n)?;

        let new_meta = VaultMeta {
            kdf: self.meta.kdf.clone(),
            shamir: Some(ShamirConfig {
                threshold: k,
                total: n,
            }),
            keyfile_required: self.meta.keyfile_required,
        };
        let kek = self.kek.clone();
        self.write_state(&new_meta, &kek, &new_dek)?;

        self.meta = new_meta;
        self.dek = new_dek;
        self.dirty = false;
        Ok(shares)
    }

    /// Disable Shamir recovery and **rotate the DEK**, so every outstanding
    /// share genuinely stops working. Saves atomically.
    ///
    /// (Merely clearing the flag would leave issued shares able to decrypt the
    /// vault forever: revocation that does not revoke.)
    pub fn disable_shamir(&mut self) -> Result<()> {
        let new_dek = SecretKey::generate();
        let new_meta = VaultMeta {
            kdf: self.meta.kdf.clone(),
            shamir: None,
            keyfile_required: self.meta.keyfile_required,
        };
        let kek = self.kek.clone();
        self.write_state(&new_meta, &kek, &new_dek)?;

        self.meta = new_meta;
        self.dek = new_dek;
        self.dirty = false;
        Ok(())
    }

    // --- Entry CRUD ---
    //
    // `entries()` and every lookup below see only *live* entries. Trashed ones
    // are reached exclusively through `trashed()` / `restore_entry` / `purge_*`,
    // so no existing caller can accidentally surface a deleted secret.

    pub fn add_entry(&mut self, entry: Entry) -> Uuid {
        let id = entry.id;
        self.payload.entries.push(entry);
        self.dirty = true;
        id
    }

    pub fn get_entry(&self, id: &Uuid) -> Option<&Entry> {
        self.payload
            .entries
            .iter()
            .find(|e| e.id == *id && !e.is_deleted())
    }

    pub fn get_entry_mut(&mut self, id: &Uuid) -> Option<&mut Entry> {
        self.dirty = true;
        self.payload
            .entries
            .iter_mut()
            .find(|e| e.id == *id && !e.is_deleted())
    }

    /// Apply an edit to an existing entry.
    ///
    /// The draft validates and snapshots the previous state before mutating, so
    /// a rejected edit changes nothing and an accepted one is undoable through
    /// [`Entry::restore_revision`].
    pub fn update_entry(&mut self, id: &Uuid, draft: EntryDraft) -> Result<()> {
        let entry = self
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == *id && !e.is_deleted())
            .ok_or_else(|| ProtectorError::EntryNotFound(id.to_string()))?;
        draft.apply_to(entry)?;
        self.dirty = true;
        Ok(())
    }

    /// Move an entry to the trash. Returns its title.
    ///
    /// Returns the title rather than the `Entry` so callers cannot end up
    /// holding (and dropping unwiped) a plaintext copy just to print a name.
    pub fn trash_entry(&mut self, id: &Uuid) -> Result<String> {
        let entry = self
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == *id && !e.is_deleted())
            .ok_or_else(|| ProtectorError::EntryNotFound(id.to_string()))?;
        entry.deleted_at = Some(Utc::now().timestamp());
        self.dirty = true;
        Ok(entry.title.clone())
    }

    pub fn restore_entry(&mut self, id: &Uuid) -> Result<String> {
        let entry = self
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == *id && e.is_deleted())
            .ok_or_else(|| ProtectorError::EntryNotFound(id.to_string()))?;
        entry.deleted_at = None;
        entry.touch();
        self.dirty = true;
        Ok(entry.title.clone())
    }

    /// Permanently destroy one entry, wiping its secrets first. Irreversible.
    pub fn purge_entry(&mut self, id: &Uuid) -> Result<()> {
        let pos = self
            .payload
            .entries
            .iter()
            .position(|e| e.id == *id)
            .ok_or_else(|| ProtectorError::EntryNotFound(id.to_string()))?;
        let mut removed = self.payload.entries.remove(pos);
        removed.zeroize_all();
        self.dirty = true;
        Ok(())
    }

    /// Permanently destroy everything in the trash. Returns how many went.
    pub fn empty_trash(&mut self) -> usize {
        let mut purged = Vec::new();
        self.payload.entries.retain_mut(|e| {
            if e.is_deleted() {
                e.zeroize_all();
                purged.push(());
                false
            } else {
                true
            }
        });
        if !purged.is_empty() {
            self.dirty = true;
        }
        purged.len()
    }

    /// Purge trashed entries older than the retention window.
    ///
    /// A deleted secret that lingers in the file is still a secret in the file,
    /// so the trash is a grace period, not an archive.
    pub fn purge_expired_trash(&mut self) -> usize {
        let days = self.payload.settings.trash_retention_days;
        if days == 0 {
            return 0;
        }
        let cutoff = Utc::now().timestamp() - (days as i64 * 86_400);
        let mut purged = 0usize;
        self.payload.entries.retain_mut(|e| match e.deleted_at {
            Some(at) if at < cutoff => {
                e.zeroize_all();
                purged += 1;
                false
            }
            _ => true,
        });
        if purged > 0 {
            self.dirty = true;
        }
        purged
    }

    /// Entries currently in the trash, most recently deleted first.
    pub fn trashed(&self) -> Vec<&Entry> {
        let mut v: Vec<&Entry> = self
            .payload
            .entries
            .iter()
            .filter(|e| e.is_deleted())
            .collect();
        v.sort_by_key(|e| std::cmp::Reverse(e.deleted_at));
        v
    }

    /// Search live entries across title, folder, tags, and the identifying
    /// (non-secret) parts of each kind. Never matches on secret material.
    pub fn search(&self, query: &str) -> Vec<&Entry> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return self.list_sorted();
        }
        let mut hits: Vec<&Entry> = self
            .payload
            .entries
            .iter()
            .filter(|e| !e.is_deleted() && entry_matches(e, &q))
            .collect();
        hits.sort_by(|a, b| {
            // Exact-ish title matches first, then the usual ordering.
            let rank = |e: &Entry| {
                let t = e.title.to_lowercase();
                if t == q {
                    0
                } else if t.starts_with(&q) {
                    1
                } else if t.contains(&q) {
                    2
                } else {
                    3
                }
            };
            rank(a)
                .cmp(&rank(b))
                .then(b.favorite.cmp(&a.favorite))
                .then(a.title.to_lowercase().cmp(&b.title.to_lowercase()))
        });
        hits
    }

    pub fn find_by_title(&self, query: &str) -> Vec<&Entry> {
        let q = query.to_lowercase();
        self.payload
            .entries
            .iter()
            .filter(|e| !e.is_deleted() && e.title.to_lowercase().contains(&q))
            .collect()
    }

    pub fn list_sorted(&self) -> Vec<&Entry> {
        let mut v: Vec<&Entry> = self
            .payload
            .entries
            .iter()
            .filter(|e| !e.is_deleted())
            .collect();
        v.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then(a.title.to_lowercase().cmp(&b.title.to_lowercase()))
        });
        v
    }

    /// Distinct folders in use, sorted.
    pub fn folders(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self
            .payload
            .entries
            .iter()
            .filter(|e| !e.is_deleted())
            .filter_map(|e| e.folder.as_deref())
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }
}

/// Honest description of the crypto profile, written to the header.
const QUANTUM_PROFILE: &str = "AES-256-GCM + Argon2id; no Shor-vulnerable primitives";

/// Refuse to parse anything implausibly large before touching JSON.
/// A vault is entries + base64 overhead; far below this. DoS guard only.
const MAX_VAULT_FILE_BYTES: u64 = 256 * 1024 * 1024;

fn validate_header(file: &VaultFile) -> Result<()> {
    if file.magic.as_bytes() != MAGIC && file.magic != "PROTECTOR" {
        return Err(ProtectorError::InvalidVault("bad magic".into()));
    }
    if !(MIN_SUPPORTED_VERSION..=VAULT_VERSION).contains(&file.version) {
        return Err(ProtectorError::UnsupportedVersion(file.version));
    }
    if file.version >= 3 {
        if file.vault_id.is_none() {
            return Err(ProtectorError::InvalidVault(
                "v3 file missing vault_id".into(),
            ));
        }
        if file.kek_commitment_b64.is_empty() {
            return Err(ProtectorError::InvalidVault(
                "v3 file missing key commitment".into(),
            ));
        }
    }
    Ok(())
}

fn load_vault_file(path: &Path) -> Result<VaultFile> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_VAULT_FILE_BYTES {
        return Err(ProtectorError::InvalidVault(format!(
            "file is {} bytes; refusing to parse anything over {}",
            meta.len(),
            MAX_VAULT_FILE_BYTES
        )));
    }
    let data = fs::read(path)?;
    let file: VaultFile = serde_json::from_slice(&data)
        .map_err(|e| ProtectorError::InvalidVault(format!("parse: {e}")))?;
    Ok(file)
}

/// AAD for the file's declared version.
///
/// v2 files must keep the exact v2 layout or nothing ever decrypts again. v3
/// extends it with `quantum_profile` (previously the only unauthenticated header
/// field), the vault identity and the save epoch.
fn aad_for(file: &VaultFile) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(file.magic.as_bytes());
    aad.extend_from_slice(&file.version.to_le_bytes());
    aad.extend_from_slice(file.cipher.as_bytes());
    aad.extend_from_slice(file.kdf.algorithm.as_bytes());
    aad.extend_from_slice(file.kdf.salt_b64.as_bytes());
    aad.extend_from_slice(&file.kdf.m_cost.to_le_bytes());
    aad.extend_from_slice(&file.kdf.t_cost.to_le_bytes());
    aad.extend_from_slice(&file.kdf.p_cost.to_le_bytes());
    aad.push(file.shamir_configured as u8);
    aad.push(file.shamir_threshold.unwrap_or(0));
    aad.push(file.shamir_total.unwrap_or(0));
    if file.version >= 3 {
        aad.extend_from_slice(file.quantum_profile.as_bytes());
        aad.extend_from_slice(file.vault_id.expect("validated").as_bytes());
        aad.extend_from_slice(&file.epoch.to_le_bytes());
        aad.push(file.keyfile_required as u8);
    }
    aad
}

pub fn inspect_vault(path: impl AsRef<Path>) -> Result<VaultFile> {
    load_vault_file(path.as_ref())
}

/// Copy a vault file to `dest` without unlocking it.
///
/// Validates the header first so a mistyped source cannot be silently "exported",
/// and refuses a same-file export, which would truncate the vault to zero bytes.
pub fn export_vault_file(src: impl AsRef<Path>, dest: impl AsRef<Path>) -> Result<()> {
    let file = load_vault_file(src.as_ref())?;
    validate_header(&file)?;
    atomic_fs::copy_private(src.as_ref(), dest.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MIN_M_COST_KIB;
    use crate::entry::{CustomField, Entry, EntryKind};
    use tempfile::tempdir;

    // Strong enough to clear the zxcvbn floor, without being a famous phrase
    // that the estimator would penalise.
    const PW: &str = "brisk-antler-vacuum-pillar-tundra-oxide-mellow";
    const PW2: &str = "copper-lantern-marsh-fabric-static-violet-hinge";
    const PW3: &str = "gravel-monsoon-ledger-cobalt-thistle-rumor-parcel";

    /// Cheap KDF so the suite does not spend 256 MiB per derivation.
    fn cheap_kdf() -> KdfParams {
        KdfParams::with_costs(MIN_M_COST_KIB, 1, 1)
    }

    fn create(path: &Path, pw: &str, name: &str) -> Vault {
        Vault::create_with_kdf(path, pw, name, cheap_kdf()).unwrap()
    }

    fn recover(path: &Path, shares: &[Share], pw: &str) -> Result<Vault> {
        Vault::recover_with_shares_kdf(path, shares, pw, cheap_kdf())
    }

    #[test]
    fn create_open_roundtrip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");

        {
            let mut v = create(&path, PW, "Test");
            v.add_entry(Entry::new(
                "GitHub",
                EntryKind::Password {
                    username: "alice".into(),
                    password: "s3cret!".into(),
                    url: "https://github.com".into(),
                    notes: String::new(),
                    totp: String::new(),
                },
            ));
            v.save().unwrap();
        }

        let v = Vault::open(&path, PW).unwrap();
        assert_eq!(v.entries().len(), 1);
        assert_eq!(v.entries()[0].title, "GitHub");
    }

    #[test]
    fn wrong_password_reports_invalid_password_not_tampering() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        create(&path, PW, "Test");
        match Vault::open(&path, "definitely-not-the-password-xyz") {
            Err(ProtectorError::InvalidPassword) => {}
            Err(e) => panic!("expected InvalidPassword, got {e:?}"),
            Ok(_) => panic!("expected InvalidPassword, but the vault opened"),
        }
    }

    #[test]
    fn tampered_payload_is_distinguished_from_a_wrong_password() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        create(&path, PW, "Test");

        // Flip a byte inside the encrypted payload but keep valid JSON + base64.
        let mut file = load_vault_file(&path).unwrap();
        let mut blob = crypto::b64_decode(&file.payload_b64).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        file.payload_b64 = crypto::b64_encode(&blob);
        let json = serde_json::to_vec_pretty(&file).unwrap();
        fs::write(&path, json).unwrap();

        // Correct password → the commitment matches, so this is tampering, not
        // a typo. The user must not be told to retype their password.
        match Vault::open(&path, PW) {
            Err(ProtectorError::VaultTampered(_)) => {}
            Err(e) => panic!("expected VaultTampered, got {e:?}"),
            Ok(_) => panic!("expected VaultTampered, but the vault opened"),
        }
    }

    #[test]
    fn session_save_without_password_arg() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        v.add_entry(Entry::new("x", EntryKind::SecureNote { body: "n".into() }));
        v.save().unwrap();
        drop(v);
        let v2 = Vault::open(&path, PW).unwrap();
        assert_eq!(v2.entries().len(), 1);
    }

    #[test]
    fn epoch_advances_on_every_save() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        assert_eq!(inspect_vault(&path).unwrap().epoch, 1); // create() saved once
        v.settings_mut().name = "renamed".into();
        v.save().unwrap();
        assert_eq!(inspect_vault(&path).unwrap().epoch, 2);
    }

    #[test]
    fn second_session_on_the_same_vault_is_refused() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let v = create(&path, PW, "Test");
        match Vault::open(&path, PW) {
            Err(ProtectorError::VaultBusy(_)) => {}
            Err(e) => panic!("expected VaultBusy, got {e}"),
            Ok(_) => panic!("expected VaultBusy, but the second session opened"),
        }
        drop(v);
        assert!(Vault::open(&path, PW).is_ok());
    }

    #[test]
    fn lock_does_not_leak_across_distinct_vaults() {
        let dir = tempdir().unwrap();
        let a = dir.path().join("a.protector");
        let b = dir.path().join("b.protector");
        let _va = create(&a, PW, "A");
        assert!(Vault::create_with_kdf(&b, PW, "B", cheap_kdf()).is_ok());
    }

    #[test]
    fn change_password_rejects_wrong_old() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        let err = v.change_password("wrong-old-secret-xx", PW2).unwrap_err();
        assert!(matches!(err, ProtectorError::PasswordMismatch(_)));
    }

    #[test]
    fn change_password_installs_the_new_password_and_keeps_costs() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        v.add_entry(Entry::new("x", EntryKind::SecureNote { body: "n".into() }));
        v.save().unwrap();

        v.change_password(PW, PW2).unwrap();
        // KDF costs survive a password change; only the salt rotates.
        let (m, t, p) = {
            let k = &v.meta().kdf;
            (k.m_cost, k.t_cost, k.p_cost)
        };
        assert_eq!((m, t, p), (MIN_M_COST_KIB, 1, 1));
        drop(v);

        assert!(Vault::open(&path, PW).is_err());
        assert_eq!(Vault::open(&path, PW2).unwrap().entries().len(), 1);
    }

    #[test]
    fn export_onto_the_vault_itself_is_refused() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        v.add_entry(Entry::new("x", EntryKind::SecureNote { body: "n".into() }));
        v.save().unwrap();

        assert!(matches!(
            v.export_copy(&path).unwrap_err(),
            ProtectorError::ExportRefused(_)
        ));
        assert!(export_vault_file(&path, &path).is_err());
        drop(v);
        assert_eq!(Vault::open(&path, PW).unwrap().entries().len(), 1);
    }

    #[test]
    fn export_to_a_distinct_path_round_trips() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let dest = dir.path().join("backup.protector");
        let mut v = create(&path, PW, "Test");
        v.add_entry(Entry::new("x", EntryKind::SecureNote { body: "n".into() }));
        v.save().unwrap();
        v.export_copy(&dest).unwrap();
        drop(v);
        assert_eq!(Vault::open(&dest, PW).unwrap().entries().len(), 1);
    }

    #[test]
    fn shamir_recovery_rotates_dek() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");

        let mut v = create(&path, PW, "Test");
        v.add_entry(Entry::new(
            "seed",
            EntryKind::SeedPhrase {
                mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".into(),
                passphrase: String::new(),
                network: "bitcoin".into(),
                notes: String::new(),
            },
        ));
        let shares = v.configure_shamir(PW, 3, 5).unwrap();
        drop(v);

        let recovered = recover(&path, &shares[0..3], PW2).unwrap();
        assert_eq!(recovered.entries().len(), 1);
        assert!(!recovered.shamir_info().0);
        drop(recovered);

        assert!(Vault::open(&path, PW).is_err());
        assert!(Vault::open(&path, PW2).is_ok());
        assert!(recover(&path, &shares[0..3], PW3).is_err());
    }

    #[test]
    fn reissue_shamir_invalidates_old_shares() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        let _old = v.configure_shamir(PW, 2, 3).unwrap();
        let new_shares = v.configure_shamir(PW, 2, 3).unwrap();
        drop(v);
        assert!(recover(&path, &new_shares[0..2], PW2).is_ok());

        let path2 = dir.path().join("test2.protector");
        let mut v2 = create(&path2, PW, "T2");
        let old2 = v2.configure_shamir(PW, 2, 3).unwrap();
        let _ = v2.configure_shamir(PW, 2, 3).unwrap();
        drop(v2);
        assert!(recover(&path2, &old2[0..2], PW2).is_err());
    }

    #[test]
    fn disable_shamir_actually_revokes_shares() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        let shares = v.configure_shamir(PW, 2, 3).unwrap();
        assert!(v.shamir_info().0);

        v.disable_shamir().unwrap();
        assert!(!v.shamir_info().0);
        drop(v);

        // The old shares must no longer reconstruct a working DEK.
        assert!(recover(&path, &shares[0..2], PW2).is_err());
        assert!(Vault::open(&path, PW).is_ok());
    }

    #[test]
    fn configure_shamir_saves_atomically() {
        // Shares are returned only after they are committed to disk.
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        let shares = v.configure_shamir(PW, 2, 3).unwrap();
        assert!(!v.is_dirty(), "configure_shamir must leave a clean session");
        drop(v);
        assert!(recover(&path, &shares[0..2], PW2).is_ok());
    }

    fn note(title: &str, body: &str) -> Entry {
        Entry::new(title, EntryKind::SecureNote { body: body.into() })
    }

    #[test]
    fn editing_an_entry_keeps_its_id_and_records_history() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");

        let id = v.add_entry(Entry::new(
            "GitHub",
            EntryKind::Password {
                username: "alice".into(),
                password: "old".into(),
                url: "https://github.com".into(),
                notes: String::new(),
                totp: String::new(),
            },
        ));

        let mut draft = EntryDraft::from_entry(v.get_entry(&id).unwrap());
        if let EntryDraft::Password { password, .. } = &mut draft {
            *password = "rotated".into();
        }
        v.update_entry(&id, draft).unwrap();
        v.save().unwrap();
        drop(v);

        let v = Vault::open(&path, PW).unwrap();
        let e = v.get_entry(&id).expect("id must survive an edit");
        match &e.kind {
            EntryKind::Password { password, .. } => assert_eq!(password, "rotated"),
            _ => unreachable!(),
        }
        assert_eq!(e.history.len(), 1);
        match &e.history[0].kind {
            EntryKind::Password { password, .. } => assert_eq!(password, "old"),
            _ => unreachable!(),
        }
    }

    #[test]
    fn trashed_entries_disappear_from_listings_but_survive_a_reload() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        let keep = v.add_entry(note("keep", "a"));
        let toss = v.add_entry(note("toss", "b"));

        assert_eq!(v.trash_entry(&toss).unwrap(), "toss");
        assert_eq!(v.entries().len(), 2, "storage still holds both");
        assert_eq!(v.list_sorted().len(), 1, "listing shows only live entries");
        assert!(
            v.get_entry(&toss).is_none(),
            "trashed must not be reachable"
        );
        assert!(v.get_entry(&keep).is_some());
        assert_eq!(v.trashed().len(), 1);
        assert!(v.search("toss").is_empty());

        v.save().unwrap();
        drop(v);

        let mut v = Vault::open(&path, PW).unwrap();
        assert_eq!(v.trashed().len(), 1, "trash survives a reload");
        assert_eq!(v.restore_entry(&toss).unwrap(), "toss");
        assert!(v.get_entry(&toss).is_some());
        assert!(v.trashed().is_empty());
    }

    #[test]
    fn purging_is_permanent_and_empty_trash_only_takes_the_trash() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        let live = v.add_entry(note("live", "a"));
        let a = v.add_entry(note("a", "b"));
        let b = v.add_entry(note("b", "c"));

        v.trash_entry(&a).unwrap();
        v.trash_entry(&b).unwrap();
        assert_eq!(v.empty_trash(), 2);
        assert!(v.trashed().is_empty());
        assert!(v.get_entry(&live).is_some(), "live entries are untouched");

        v.trash_entry(&live).unwrap();
        v.purge_entry(&live).unwrap();
        assert!(v.get_entry(&live).is_none());
        assert!(v.purge_entry(&live).is_err(), "already gone");
    }

    #[test]
    fn expired_trash_is_purged_at_unlock_but_recent_trash_is_not() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        let old = v.add_entry(note("old", "a"));
        let recent = v.add_entry(note("recent", "b"));
        v.trash_entry(&old).unwrap();
        v.trash_entry(&recent).unwrap();

        // Backdate one deletion past the 30-day retention window.
        let cutoff = chrono::Utc::now().timestamp() - 31 * 86_400;
        v.payload
            .entries
            .iter_mut()
            .find(|e| e.id == old)
            .unwrap()
            .deleted_at = Some(cutoff);
        v.save().unwrap();
        drop(v);

        let v = Vault::open(&path, PW).unwrap();
        let trashed = v.trashed();
        assert_eq!(trashed.len(), 1, "only the expired one should be gone");
        assert_eq!(trashed[0].id, recent);
        assert!(v.is_dirty(), "the purge must be persisted on next save");
    }

    #[test]
    fn retention_of_zero_disables_automatic_purging() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        v.settings_mut().trash_retention_days = 0;
        let id = v.add_entry(note("ancient", "a"));
        v.trash_entry(&id).unwrap();
        v.payload
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .unwrap()
            .deleted_at = Some(0); // 1970
        v.save().unwrap();
        drop(v);

        assert_eq!(Vault::open(&path, PW).unwrap().trashed().len(), 1);
    }

    #[test]
    fn search_covers_metadata_but_never_secret_material() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");

        let mut login = Entry::new(
            "GitHub",
            EntryKind::Password {
                username: "alice@example.com".into(),
                password: "unguessable-secret-value".into(),
                url: "https://github.com".into(),
                notes: String::new(),
                totp: String::new(),
            },
        );
        login.folder = Some("Work".into());
        login.tags = vec!["dev".into()];
        login
            .fields
            .push(CustomField::new("Recovery email", "x", false));
        v.add_entry(login);
        v.add_entry(note("Bank note", "account 12345"));

        assert_eq!(v.search("github").len(), 1, "title");
        assert_eq!(v.search("alice").len(), 1, "username");
        assert_eq!(v.search("work").len(), 1, "folder");
        assert_eq!(v.search("dev").len(), 1, "tag");
        assert_eq!(v.search("recovery email").len(), 1, "custom field name");

        // Secrets must not be searchable: otherwise the search box becomes an
        // oracle for confirming a guess about the contents.
        assert!(v.search("unguessable").is_empty(), "password");
        assert!(v.search("12345").is_empty(), "note body");

        assert_eq!(v.search("").len(), 2, "empty query lists everything");
    }

    #[test]
    fn folders_are_deduplicated_and_exclude_trash() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");

        for (title, folder) in [("a", "Work"), ("b", "Work"), ("c", "Personal")] {
            let mut e = note(title, "x");
            e.folder = Some(folder.into());
            v.add_entry(e);
        }
        let gone = {
            let mut e = note("d", "x");
            e.folder = Some("Archive".into());
            v.add_entry(e)
        };
        v.trash_entry(&gone).unwrap();

        assert_eq!(v.folders(), vec!["Personal", "Work"]);
    }

    #[test]
    fn minting_recovery_shares_requires_the_master_password() {
        // A share opens the vault with no password at all, so this is the one
        // operation where an unattended unlocked session would otherwise buy an
        // attacker permanent, password-independent access.
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        v.add_entry(note("secret", "x"));

        match v.configure_shamir("not-the-master-password-xyz", 2, 3) {
            Err(ProtectorError::PasswordMismatch(_)) => {}
            Err(e) => panic!("expected PasswordMismatch, got {e:?}"),
            Ok(_) => panic!("minted shares without the password"),
        }
        assert!(
            !v.shamir_info().0,
            "a rejected attempt must not configure anything"
        );

        let shares = v.configure_shamir(PW, 2, 3).unwrap();
        assert_eq!(shares.len(), 3);
        drop(v);
        assert!(recover(&path, &shares[0..2], PW2).is_ok());
    }

    #[test]
    fn a_stolen_vault_resists_the_correct_password_alone() {
        // The property that makes a key file worth the lockout risk, stated as a
        // test: an attacker who has the file AND guesses the password correctly
        // still gets nothing, because 512 bits of the key never existed in that
        // copy. This is what takes the stolen-file case out of reach of offline
        // guessing entirely, rather than merely making it expensive.
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = Vault::create_full(&path, PW, "Test", cheap_kdf(), Some(keyfile(42))).unwrap();
        v.add_entry(note("bank", "secret"));
        v.save().unwrap();
        drop(v);

        // The attacker copies the vault to their own machine.
        let stolen = dir.path().join("stolen.protector");
        std::fs::copy(&path, &stolen).unwrap();

        // They know the password exactly. It is not enough.
        match Vault::open(&stolen, PW) {
            Err(ProtectorError::KeyFileRequired(_)) => {}
            Err(e) => panic!("expected KeyFileRequired, got {e:?}"),
            Ok(_) => panic!("the stolen copy opened with the password alone"),
        }

        // Guessing at the second factor does not help either.
        for guess in [0u8, 1, 41, 43, 255] {
            assert!(
                Vault::open_with_keyfile(&stolen, PW, Some(keyfile(guess))).is_err(),
                "a wrong key file must not open the vault"
            );
        }

        // Both factors, and it opens.
        let opened = Vault::open_with_keyfile(&stolen, PW, Some(keyfile(42))).unwrap();
        assert_eq!(opened.entries().len(), 1);
    }

    #[test]
    fn a_keyfile_stored_beside_the_vault_is_reported_as_pointless() {
        // It would still work cryptographically, which is exactly why it needs
        // flagging: whoever copies the vault copies the key file with it.
        let dir = tempdir().unwrap();
        let vault = dir.path().join("vault.protector");
        assert!(crypto::keyfile_is_beside_vault(
            &dir.path().join("protector.key"),
            &vault
        ));

        let elsewhere = tempdir().unwrap();
        assert!(!crypto::keyfile_is_beside_vault(
            &elsewhere.path().join("protector.key"),
            &vault
        ));
    }

    fn keyfile(byte: u8) -> KeyFileDigest {
        KeyFileDigest::from_bytes(&[byte; 64])
    }

    #[test]
    fn a_keyfile_vault_needs_both_factors() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");

        let mut v = Vault::create_full(&path, PW, "Test", cheap_kdf(), Some(keyfile(1))).unwrap();
        assert!(v.requires_keyfile());
        v.add_entry(note("secret", "x"));
        v.save().unwrap();
        drop(v);

        // Password alone is not enough, and the error says why.
        match Vault::open(&path, PW) {
            Err(ProtectorError::KeyFileRequired(_)) => {}
            Err(e) => panic!("expected KeyFileRequired, got {e:?}"),
            Ok(_) => panic!("opened without the key file"),
        }

        // Right key file, wrong password.
        match Vault::open_with_keyfile(
            &path,
            "brisk-antler-vacuum-pillar-tundra-oxide-WRONG",
            Some(keyfile(1)),
        ) {
            Err(ProtectorError::InvalidPasswordOrKeyFile) => {}
            Err(e) => panic!("expected InvalidPasswordOrKeyFile, got {e:?}"),
            Ok(_) => panic!("opened with the wrong password"),
        }

        // Right password, wrong key file: indistinguishable, and correctly so.
        match Vault::open_with_keyfile(&path, PW, Some(keyfile(2))) {
            Err(ProtectorError::InvalidPasswordOrKeyFile) => {}
            Err(e) => panic!("expected InvalidPasswordOrKeyFile, got {e:?}"),
            Ok(_) => panic!("opened with the wrong key file"),
        }

        // Both correct.
        let v = Vault::open_with_keyfile(&path, PW, Some(keyfile(1))).unwrap();
        assert_eq!(v.entries().len(), 1);
    }

    #[test]
    fn a_keyfile_on_a_vault_that_does_not_use_one_is_reported_not_ignored() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let v = create(&path, PW, "Test");
        drop(v);

        match Vault::open_with_keyfile(&path, PW, Some(keyfile(1))) {
            Err(ProtectorError::KeyFileNotUsed) => {}
            Err(e) => panic!("expected KeyFileNotUsed, got {e:?}"),
            Ok(_) => panic!("silently ignored the key file"),
        }
    }

    #[test]
    fn changing_the_password_keeps_the_keyfile_requirement() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = Vault::create_full(&path, PW, "Test", cheap_kdf(), Some(keyfile(1))).unwrap();
        v.change_password(PW, PW2).unwrap();
        assert!(v.requires_keyfile());
        drop(v);

        assert!(Vault::open(&path, PW2).is_err(), "still needs the key file");
        assert!(Vault::open_with_keyfile(&path, PW2, Some(keyfile(1))).is_ok());
    }

    #[test]
    fn a_keyfile_can_be_added_and_removed_later() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");

        let mut v = create(&path, PW, "Test");
        v.add_entry(note("x", "y"));
        v.set_keyfile(PW, Some(keyfile(7))).unwrap();
        assert!(v.requires_keyfile());
        drop(v);

        assert!(Vault::open(&path, PW).is_err());
        let mut v = Vault::open_with_keyfile(&path, PW, Some(keyfile(7))).unwrap();
        assert_eq!(v.entries().len(), 1, "content survives adding a factor");

        // Removing it is a downgrade, and must actually take effect.
        v.set_keyfile(PW, None).unwrap();
        assert!(!v.requires_keyfile());
        drop(v);
        assert_eq!(Vault::open(&path, PW).unwrap().entries().len(), 1);
    }

    #[test]
    fn set_keyfile_rejects_a_wrong_password() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let mut v = create(&path, PW, "Test");
        assert!(matches!(
            v.set_keyfile("not-the-password-at-all-xyz", Some(keyfile(1))),
            Err(ProtectorError::PasswordMismatch(_))
        ));
        assert!(!v.requires_keyfile(), "a rejected change must not apply");
    }

    #[test]
    fn stripping_the_keyfile_flag_on_disk_does_not_bypass_it() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let v = Vault::create_full(&path, PW, "Test", cheap_kdf(), Some(keyfile(1))).unwrap();
        drop(v);

        // Attacker flips the flag hoping the vault opens on the password alone.
        let mut file = load_vault_file(&path).unwrap();
        file.keyfile_required = false;
        fs::write(&path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();

        // The flag is in the AAD and the commitment, so this fails either way.
        assert!(Vault::open(&path, PW).is_err());
    }

    #[test]
    fn shamir_recovery_clears_the_keyfile_requirement() {
        // Shares reconstruct the DEK below both factors; recovery therefore
        // hands back a password-only vault rather than pretending otherwise.
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");

        let mut v = Vault::create_full(&path, PW, "Test", cheap_kdf(), Some(keyfile(1))).unwrap();
        v.add_entry(note("x", "y"));
        let shares = v.configure_shamir(PW, 2, 3).unwrap();
        drop(v);

        let recovered = recover(&path, &shares[0..2], PW2).unwrap();
        assert!(!recovered.requires_keyfile());
        assert_eq!(recovered.entries().len(), 1);
        drop(recovered);
        assert!(Vault::open(&path, PW2).is_ok());
    }

    #[test]
    fn ciphertext_cannot_be_spliced_between_saves() {
        // An old payload must not authenticate against a newer header: the epoch
        // is in the AAD, so a rolled-back payload fails to decrypt.
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");

        let mut v = create(&path, PW, "Test");
        v.add_entry(Entry::new(
            "first",
            EntryKind::SecureNote { body: "one".into() },
        ));
        v.save().unwrap();
        let old_payload = load_vault_file(&path).unwrap().payload_b64;

        v.add_entry(Entry::new(
            "second",
            EntryKind::SecureNote { body: "two".into() },
        ));
        v.save().unwrap();
        drop(v);

        // Graft the stale payload into the current (higher-epoch) header.
        let mut file = load_vault_file(&path).unwrap();
        file.payload_b64 = old_payload;
        fs::write(&path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();

        match Vault::open(&path, PW) {
            Err(ProtectorError::VaultTampered(_)) => {}
            Err(e) => panic!("spliced payload should fail as tampering, got {e:?}"),
            Ok(_) => panic!("spliced payload should fail, but the vault opened"),
        }
    }

    #[test]
    fn blobs_do_not_transplant_between_two_vaults() {
        // Same password, same cheap KDF salt forced equal: only vault_id differs.
        let dir = tempdir().unwrap();
        let pa = dir.path().join("a.protector");
        let pb = dir.path().join("b.protector");

        let kdf = cheap_kdf();
        let mut a = Vault::create_with_kdf(&pa, PW, "A", kdf.clone()).unwrap();
        a.add_entry(Entry::new(
            "secret-a",
            EntryKind::SecureNote { body: "a".into() },
        ));
        a.save().unwrap();
        drop(a);

        // Force B to share A's salt so the KDF path is identical.
        let mut b = Vault::create_with_kdf(&pb, PW, "B", kdf).unwrap();
        b.save().unwrap();
        let b_file = load_vault_file(&pb).unwrap();
        drop(b);

        // Transplant A's payload+dek into B's header.
        let a_file = load_vault_file(&pa).unwrap();
        let mut forged = b_file;
        forged.wrapped_dek_b64 = a_file.wrapped_dek_b64;
        forged.payload_b64 = a_file.payload_b64;
        fs::write(&pb, serde_json::to_vec_pretty(&forged).unwrap()).unwrap();

        // B's vault_id is in the AAD, so A's blobs will not authenticate under it.
        assert!(Vault::open(&pb, PW).is_err());
    }

    #[test]
    fn version_2_file_still_opens_and_migrates_to_v3_on_save() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("legacy.protector");
        write_legacy_v2_vault(&path, PW);

        // Opens as v2 (no commitment, no vault_id).
        let mut v = Vault::open(&path, PW).unwrap();
        assert_eq!(v.entries().len(), 1);
        v.settings_mut().name = "migrated".into();
        v.save().unwrap();
        drop(v);

        // Now a full v3 file: version bumped, identity + commitment present.
        let file = inspect_vault(&path).unwrap();
        assert_eq!(file.version, VAULT_VERSION);
        assert!(file.vault_id.is_some());
        assert!(!file.kek_commitment_b64.is_empty());
        assert_eq!(Vault::open(&path, PW).unwrap().settings().name, "migrated");
    }

    #[test]
    fn shamir_shares_from_a_v2_vault_still_work_after_migration_to_v3() {
        // The migration path that matters for real data: a v2 vault that already
        // had Shamir configured. Opening it and saving rewrites the header as v3,
        // which changes the AAD, so this proves the shares issued under v2 still
        // reconstruct the vault afterwards. A plain save must not rotate the DEK.
        let dir = tempdir().unwrap();
        let path = dir.path().join("legacy.protector");
        let shares = write_legacy_v2_vault_with_shamir(&path, PW, 3, 6);

        assert_eq!(inspect_vault(&path).unwrap().version, 2);

        // Open and save: this is the migration.
        {
            let mut v = Vault::open(&path, PW).unwrap();
            assert_eq!(v.entries().len(), 1);
            assert_eq!(v.shamir_info(), (true, Some(3), Some(6)));
            v.add_entry(note("added after migration", "x"));
            v.save().unwrap();
        }

        let file = inspect_vault(&path).unwrap();
        assert_eq!(file.version, VAULT_VERSION, "should be v3 now");
        assert!(file.vault_id.is_some());
        assert!(!file.kek_commitment_b64.is_empty());
        assert!(file.shamir_configured, "Shamir policy must survive");
        assert_eq!(
            (file.shamir_threshold, file.shamir_total),
            (Some(3), Some(6))
        );

        // The original password still works.
        assert_eq!(Vault::open(&path, PW).unwrap().entries().len(), 2);

        // And so do the shares that were printed under v2, in any subset of 3.
        let recovered = recover(
            &path,
            &[shares[1].clone(), shares[3].clone(), shares[5].clone()],
            PW2,
        )
        .expect("v2-era shares must still recover a migrated vault");
        assert_eq!(recovered.entries().len(), 2);
    }

    /// A **version 2** vault with Shamir already configured, returning the shares
    /// that the old code would have handed the user.
    fn write_legacy_v2_vault_with_shamir(path: &Path, password: &str, k: u8, n: u8) -> Vec<Share> {
        let kdf = KdfParams::with_costs(MIN_M_COST_KIB, 1, 1);
        let kek = derive_kek(password, &kdf).unwrap();
        let dek = SecretKey::generate();
        let shares = shamir::split(dek.as_bytes(), k, n).unwrap();

        let mut header = VaultFile {
            magic: "PROTECTOR".into(),
            version: 2,
            cipher: "AES-256-GCM".into(),
            quantum_profile: "AES-256 + Argon2id (PQC-ready symmetric vault)".into(),
            vault_id: None,
            epoch: 0,
            kek_commitment_b64: String::new(),
            keyfile_required: false,
            kdf,
            wrapped_dek_b64: String::new(),
            payload_b64: String::new(),
            shamir_configured: true,
            shamir_threshold: Some(k),
            shamir_total: Some(n),
        };
        let aad = aad_for(&header);

        let payload = VaultPayload {
            settings: VaultSettings {
                name: "legacy with shamir".into(),
                ..VaultSettings::default()
            },
            entries: vec![Entry::new(
                "old secret",
                EntryKind::SecureNote {
                    body: "kept".into(),
                },
            )],
        };
        header.wrapped_dek_b64 = crypto::b64_encode(&encrypt(&kek, dek.as_bytes(), &aad).unwrap());
        header.payload_b64 = crypto::b64_encode(
            &encrypt(&dek, &serde_json::to_vec(&payload).unwrap(), &aad).unwrap(),
        );

        fs::write(path, serde_json::to_vec_pretty(&header).unwrap()).unwrap();
        shares
    }

    /// Write a minimal, valid **version 2** vault the way the old code did:
    /// no vault_id, no epoch, no commitment, and the v2 AAD.
    fn write_legacy_v2_vault(path: &Path, password: &str) {
        let kdf = KdfParams::with_costs(MIN_M_COST_KIB, 1, 1);
        let kek = derive_kek(password, &kdf).unwrap();
        let dek = SecretKey::generate();

        let mut header = VaultFile {
            magic: "PROTECTOR".into(),
            version: 2,
            cipher: "AES-256-GCM".into(),
            quantum_profile: "AES-256 + Argon2id (PQC-ready symmetric vault)".into(),
            vault_id: None,
            epoch: 0,
            kek_commitment_b64: String::new(),
            keyfile_required: false,
            kdf,
            wrapped_dek_b64: String::new(),
            payload_b64: String::new(),
            shamir_configured: false,
            shamir_threshold: None,
            shamir_total: None,
        };
        // v2 AAD: version < 3, so aad_for stops before the new fields.
        let aad = aad_for(&header);

        let payload = VaultPayload {
            settings: VaultSettings {
                name: "legacy".into(),
                ..VaultSettings::default()
            },
            entries: vec![Entry::new(
                "old",
                EntryKind::SecureNote {
                    body: "kept".into(),
                },
            )],
        };
        let wrapped = encrypt(&kek, dek.as_bytes(), &aad).unwrap();
        let blob = encrypt(&dek, &serde_json::to_vec(&payload).unwrap(), &aad).unwrap();
        header.wrapped_dek_b64 = crypto::b64_encode(&wrapped);
        header.payload_b64 = crypto::b64_encode(&blob);

        fs::write(path, serde_json::to_vec_pretty(&header).unwrap()).unwrap();
    }
}
