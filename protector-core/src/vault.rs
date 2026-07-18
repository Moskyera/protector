//! Encrypted vault file format and lifecycle.
//!
//! Portable artifact: `*.protector`
//! - Without master password (or Shamir threshold shares): cryptographically useless.
//! - No backdoor / no recovery email / no vendor key.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::crypto::{
    self, derive_kek, encrypt, decrypt, validate_master_password, KdfParams, SecretKey,
    MAGIC, VAULT_VERSION,
};
use crate::entry::Entry;
use crate::error::{ProtectorError, Result};
use crate::shamir::{self, Share};

/// On-disk envelope (headers are not secret; payload is AEAD-encrypted).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultFile {
    pub magic: String,
    pub version: u32,
    /// Human-readable cipher description for auditors.
    pub cipher: String,
    /// Quantum-resistance note embedded in file for transparency.
    pub quantum_profile: String,
    pub kdf: KdfParams,
    /// Base64(nonce || ct) of DEK under KEK.
    pub wrapped_dek_b64: String,
    /// Base64(nonce || ct) of JSON VaultPayload under DEK.
    pub payload_b64: String,
    /// If true, Shamir shares of DEK were issued (shares are NOT stored in file).
    pub shamir_configured: bool,
    pub shamir_threshold: Option<u8>,
    pub shamir_total: Option<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct VaultSettings {
    pub name: String,
    pub auto_lock_secs: u64,
    pub clipboard_clear_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct VaultPayload {
    pub settings: VaultSettings,
    pub entries: Vec<Entry>,
}

/// Opened vault session held in memory.
pub struct Vault {
    path: PathBuf,
    kdf: KdfParams,
    dek: SecretKey,
    payload: VaultPayload,
    dirty: bool,
    shamir_configured: bool,
    shamir_threshold: Option<u8>,
    shamir_total: Option<u8>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        // Best-effort wipe of entry secrets
        for e in self.payload.entries.iter_mut() {
            e.kind.zeroize_secrets();
            e.title.zeroize();
        }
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

    pub fn shamir_info(&self) -> (bool, Option<u8>, Option<u8>) {
        (
            self.shamir_configured,
            self.shamir_threshold,
            self.shamir_total,
        )
    }

    /// Create a new vault file at `path` with master password.
    pub fn create(path: impl Into<PathBuf>, master_password: &str, name: &str) -> Result<Self> {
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
                fs::create_dir_all(parent)?;
            }
        }

        let kdf = KdfParams::new_default();
        let dek = SecretKey::generate();
        let payload = VaultPayload {
            settings: VaultSettings {
                name: name.to_string(),
                auto_lock_secs: 300,
                clipboard_clear_secs: 45,
            },
            entries: Vec::new(),
        };

        let mut vault = Self {
            path,
            kdf,
            dek,
            payload,
            dirty: true,
            shamir_configured: false,
            shamir_threshold: None,
            shamir_total: None,
        };
        vault.save(master_password)?;
        Ok(vault)
    }

    /// Unlock an existing vault with master password.
    pub fn open(path: impl Into<PathBuf>, master_password: &str) -> Result<Self> {
        let path = path.into();
        let file = load_vault_file(&path)?;
        if file.magic.as_bytes() != MAGIC && file.magic != "PROTECTOR" {
            return Err(ProtectorError::InvalidVault("bad magic".into()));
        }
        if file.version != VAULT_VERSION {
            return Err(ProtectorError::UnsupportedVersion(file.version));
        }

        let kek = derive_kek(master_password, &file.kdf)?;
        let wrapped = crypto::b64_decode(&file.wrapped_dek_b64)?;
        let aad = aad_for(&file);
        let dek_bytes = decrypt(&kek, &wrapped, &aad)?;
        if dek_bytes.len() != 32 {
            return Err(ProtectorError::InvalidPassword);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&dek_bytes);
        let dek = SecretKey::from_bytes(arr);

        let payload_blob = crypto::b64_decode(&file.payload_b64)?;
        let payload_pt = decrypt(&dek, &payload_blob, &aad)?;
        let payload: VaultPayload = serde_json::from_slice(&payload_pt)?;

        Ok(Self {
            path,
            kdf: file.kdf,
            dek,
            payload,
            dirty: false,
            shamir_configured: file.shamir_configured,
            shamir_threshold: file.shamir_threshold,
            shamir_total: file.shamir_total,
        })
    }

    /// Recover vault DEK from Shamir shares, then set a new master password.
    pub fn recover_with_shares(
        path: impl Into<PathBuf>,
        shares: &[Share],
        new_master_password: &str,
    ) -> Result<Self> {
        validate_master_password(new_master_password)?;
        let path = path.into();
        let file = load_vault_file(&path)?;
        if !file.shamir_configured {
            return Err(ProtectorError::Shamir(
                "this vault has no Shamir recovery configured".into(),
            ));
        }
        if let Some(k) = file.shamir_threshold {
            if shares.len() < k as usize {
                return Err(ProtectorError::Shamir(format!(
                    "need at least {k} shares, got {}",
                    shares.len()
                )));
            }
        }

        let dek_bytes = shamir::combine(shares)?;
        if dek_bytes.len() != 32 {
            return Err(ProtectorError::Shamir(
                "reconstructed secret is not a 32-byte DEK".into(),
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&dek_bytes);
        let dek = SecretKey::from_bytes(arr);

        let aad = aad_for(&file);
        let payload_blob = crypto::b64_decode(&file.payload_b64)?;
        let payload_pt = decrypt(&dek, &payload_blob, &aad).map_err(|_| {
            ProtectorError::Shamir(
                "shares did not reconstruct the correct DEK (wrong shares?)".into(),
            )
        })?;
        let payload: VaultPayload = serde_json::from_slice(&payload_pt)?;

        // Rotate KDF salt and re-wrap DEK under new password
        let kdf = KdfParams::new_default();
        let mut vault = Self {
            path,
            kdf,
            dek,
            payload,
            dirty: true,
            shamir_configured: file.shamir_configured,
            shamir_threshold: file.shamir_threshold,
            shamir_total: file.shamir_total,
        };
        vault.save(new_master_password)?;
        Ok(vault)
    }

    /// Persist vault to disk (re-wrap DEK with current master password).
    pub fn save(&mut self, master_password: &str) -> Result<()> {
        validate_master_password(master_password)?;
        let kek = derive_kek(master_password, &self.kdf)?;

        // Build AAD from stable header fields (without wrapped blobs)
        let mut header = VaultFile {
            magic: "PROTECTOR".into(),
            version: VAULT_VERSION,
            cipher: "AES-256-GCM".into(),
            quantum_profile: "AES-256 + Argon2id (PQC-ready symmetric vault)".into(),
            kdf: self.kdf.clone(),
            wrapped_dek_b64: String::new(),
            payload_b64: String::new(),
            shamir_configured: self.shamir_configured,
            shamir_threshold: self.shamir_threshold,
            shamir_total: self.shamir_total,
        };
        let aad = aad_for(&header);

        let wrapped_dek = encrypt(&kek, self.dek.as_bytes(), &aad)?;
        let payload_json = serde_json::to_vec(&self.payload)?;
        let payload_blob = encrypt(&self.dek, &payload_json, &aad)?;

        header.wrapped_dek_b64 = crypto::b64_encode(&wrapped_dek);
        header.payload_b64 = crypto::b64_encode(&payload_blob);

        let json = serde_json::to_vec_pretty(&header)?;
        // Atomic-ish write (same directory so rename stays on one filesystem)
        let tmp = {
            let mut t = self.path.as_os_str().to_os_string();
            t.push(".tmp");
            PathBuf::from(t)
        };
        fs::write(&tmp, &json)?;
        // On Unix, rename overwrites atomically. On Windows, remove first if needed.
        #[cfg(windows)]
        {
            if self.path.exists() {
                let _ = fs::remove_file(&self.path);
            }
        }
        fs::rename(&tmp, &self.path)?;
        // Best-effort restrictive permissions on Unix (owner read/write only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
        }
        self.dirty = false;
        Ok(())
    }

    /// Export a portable copy to another path (same encryption, same password required).
    pub fn export_copy(&self, dest: impl AsRef<Path>) -> Result<()> {
        fs::copy(&self.path, dest.as_ref())?;
        Ok(())
    }

    /// Change master password (same DEK, new KDF salt + wrap).
    pub fn change_password(&mut self, old_password: &str, new_password: &str) -> Result<()> {
        // Verify old password by re-opening logic
        let kek = derive_kek(old_password, &self.kdf)?;
        let file = load_vault_file(&self.path)?;
        let aad = aad_for(&file);
        let wrapped = crypto::b64_decode(&file.wrapped_dek_b64)?;
        let _ = decrypt(&kek, &wrapped, &aad)?; // validates old password

        validate_master_password(new_password)?;
        self.kdf = KdfParams::new_default();
        self.dirty = true;
        self.save(new_password)
    }

    /// Split DEK into Shamir shares for offline recovery. Marks vault as shamir-configured.
    /// Caller must `save(master_password)` afterwards.
    pub fn configure_shamir(&mut self, k: u8, n: u8) -> Result<Vec<Share>> {
        let shares = shamir::split(self.dek.as_bytes(), k, n)?;
        self.shamir_configured = true;
        self.shamir_threshold = Some(k);
        self.shamir_total = Some(n);
        self.dirty = true;
        Ok(shares)
    }

    /// Clear Shamir configuration flag (shares already issued remain valid until DEK rotates).
    pub fn clear_shamir_flag(&mut self) {
        self.shamir_configured = false;
        self.shamir_threshold = None;
        self.shamir_total = None;
        self.dirty = true;
    }

    // --- Entry CRUD ---

    pub fn add_entry(&mut self, entry: Entry) -> Uuid {
        let id = entry.id;
        self.payload.entries.push(entry);
        self.dirty = true;
        id
    }

    pub fn get_entry(&self, id: &Uuid) -> Option<&Entry> {
        self.payload.entries.iter().find(|e| e.id == *id)
    }

    pub fn get_entry_mut(&mut self, id: &Uuid) -> Option<&mut Entry> {
        self.dirty = true;
        self.payload.entries.iter_mut().find(|e| e.id == *id)
    }

    pub fn remove_entry(&mut self, id: &Uuid) -> Result<Entry> {
        let pos = self
            .payload
            .entries
            .iter()
            .position(|e| e.id == *id)
            .ok_or_else(|| ProtectorError::EntryNotFound(id.to_string()))?;
        self.dirty = true;
        Ok(self.payload.entries.remove(pos))
    }

    pub fn find_by_title(&self, query: &str) -> Vec<&Entry> {
        let q = query.to_lowercase();
        self.payload
            .entries
            .iter()
            .filter(|e| e.title.to_lowercase().contains(&q))
            .collect()
    }

    pub fn list_sorted(&self) -> Vec<&Entry> {
        let mut v: Vec<&Entry> = self.payload.entries.iter().collect();
        v.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then(a.title.to_lowercase().cmp(&b.title.to_lowercase()))
        });
        v
    }
}

fn load_vault_file(path: &Path) -> Result<VaultFile> {
    let data = fs::read(path)?;
    let file: VaultFile = serde_json::from_slice(&data)
        .map_err(|e| ProtectorError::InvalidVault(format!("parse: {e}")))?;
    Ok(file)
}

/// Associated data binds ciphertext to header metadata (anti-swap).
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
    aad
}

/// Inspect vault header without unlocking (safe metadata only).
pub fn inspect_vault(path: impl AsRef<Path>) -> Result<VaultFile> {
    load_vault_file(path.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{Entry, EntryKind};
    use tempfile::tempdir;

    #[test]
    fn create_open_roundtrip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let pw = "correct-horse-battery-staple-99";

        {
            let mut v = Vault::create(&path, pw, "Test").unwrap();
            v.add_entry(Entry::new(
                "GitHub",
                EntryKind::Password {
                    username: "alice".into(),
                    password: "s3cret!".into(),
                    url: "https://github.com".into(),
                    notes: String::new(),
                },
            ));
            v.save(pw).unwrap();
        }

        let v = Vault::open(&path, pw).unwrap();
        assert_eq!(v.entries().len(), 1);
        assert_eq!(v.entries()[0].title, "GitHub");
    }

    #[test]
    fn wrong_password() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let pw = "correct-horse-battery-staple-99";
        Vault::create(&path, pw, "Test").unwrap();
        assert!(Vault::open(&path, "wrong-password-xx").is_err());
    }

    #[test]
    fn shamir_recovery() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("test.protector");
        let pw = "correct-horse-battery-staple-99";

        let mut v = Vault::create(&path, pw, "Test").unwrap();
        v.add_entry(Entry::new(
            "seed",
            EntryKind::SeedPhrase {
                mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".into(),
                passphrase: String::new(),
                network: "bitcoin".into(),
                notes: String::new(),
            },
        ));
        let shares = v.configure_shamir(3, 5).unwrap();
        v.save(pw).unwrap();
        drop(v);

        let new_pw = "brand-new-master-secret-phrase-42";
        let recovered =
            Vault::recover_with_shares(&path, &shares[0..3], new_pw).unwrap();
        assert_eq!(recovered.entries().len(), 1);
        assert_eq!(recovered.entries()[0].title, "seed");

        // Old password no longer works after recover (new KDF + wrap)
        // Actually recover_with_shares saves with new password - old should fail
        assert!(Vault::open(&path, pw).is_err());
        assert!(Vault::open(&path, new_pw).is_ok());
    }
}
