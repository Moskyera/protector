//! Secret entry types stored inside an unlocked vault payload.

use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{ProtectorError, Result};

/// Longest revision chain kept per entry.
///
/// History is a security trade-off: every kept revision is an old secret that
/// stays inside the vault. Ten is enough to undo a mistake and short enough that
/// a rotated credential leaves the file after a handful of changes.
pub const MAX_HISTORY_REVISIONS: usize = 10;

/// A user-defined field on any entry: account numbers, PINs, security answers,
/// recovery contacts: the things that do not fit a fixed schema.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    /// Masked in the UI and withheld from plain listings.
    pub secret: bool,
}

impl CustomField {
    pub fn new(name: impl Into<String>, value: impl Into<String>, secret: bool) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            secret,
        }
    }

    fn zeroize_secrets(&mut self) {
        self.name.zeroize();
        self.value.zeroize();
    }
}

/// A previous state of an entry, kept so an edit can be undone.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntryRevision {
    pub title: String,
    pub kind: EntryKind,
    #[serde(default)]
    pub fields: Vec<CustomField>,
    /// When this state was replaced.
    pub replaced_at: i64,
}

impl EntryRevision {
    pub fn replaced_display(&self) -> String {
        format_ts(self.replaced_at)
    }

    fn zeroize_secrets(&mut self) {
        self.title.zeroize();
        self.kind.zeroize_secrets();
        for f in self.fields.iter_mut() {
            f.zeroize_secrets();
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Password {
        username: String,
        password: String,
        url: String,
        notes: String,
        /// Base32 TOTP seed for this login, if it has one.
        ///
        /// A second factor belongs *on* the account it protects, not in a
        /// separate entry the user has to find. Empty means no TOTP.
        #[serde(default)]
        totp: String,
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
    /// What to call this type in the interface.
    ///
    /// [`type_name`](Self::type_name) is the stable machine identifier that goes
    /// into the file and into command-line arguments; it must never change.
    /// This one is for humans and can be reworded freely. "TOTP" and
    /// "secure_note" mean nothing to someone who just wants their bank login.
    pub fn display_name(&self) -> &'static str {
        match self {
            EntryKind::Password { .. } => "Login",
            EntryKind::SecureNote { .. } => "Note",
            EntryKind::ApiKey { .. } => "API key",
            EntryKind::Totp { .. } => "Two-factor code",
            EntryKind::RecoveryCodes { .. } => "Backup codes",
            EntryKind::SeedPhrase { .. } => "Crypto recovery phrase",
            EntryKind::Custom { .. } => "Other",
        }
    }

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
                totp,
            } => {
                username.zeroize();
                password.zeroize();
                url.zeroize();
                notes.zeroize();
                totp.zeroize();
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
    /// Optional grouping path, e.g. `"Work/Infrastructure"`.
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub fields: Vec<CustomField>,
    /// Previous states, newest first, capped at [`MAX_HISTORY_REVISIONS`].
    #[serde(default)]
    pub history: Vec<EntryRevision>,
    /// Set when the entry is in the trash. `None` means live.
    ///
    /// Soft delete rather than removal: deleting the wrong credential is a
    /// far more common accident than needing it gone this second, and a
    /// hard delete of the only copy is unrecoverable by design here.
    #[serde(default)]
    pub deleted_at: Option<i64>,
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
            folder: None,
            fields: Vec::new(),
            history: Vec::new(),
            deleted_at: None,
        }
    }

    pub fn touch(&mut self) {
        self.updated_at = Utc::now().timestamp();
    }

    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }

    pub fn created_display(&self) -> String {
        format_ts(self.created_at)
    }

    pub fn updated_display(&self) -> String {
        format_ts(self.updated_at)
    }

    pub fn deleted_display(&self) -> Option<String> {
        self.deleted_at.map(format_ts)
    }

    /// Snapshot the current state onto the history stack, dropping the oldest
    /// revision past the cap (and wiping its secrets on the way out).
    pub fn push_revision(&mut self) {
        self.history.insert(
            0,
            EntryRevision {
                title: self.title.clone(),
                kind: self.kind.clone(),
                fields: self.fields.clone(),
                replaced_at: Utc::now().timestamp(),
            },
        );
        while self.history.len() > MAX_HISTORY_REVISIONS {
            if let Some(mut dropped) = self.history.pop() {
                dropped.zeroize_secrets();
            }
        }
    }

    /// Restore revision `index`, pushing the current state onto history first so
    /// the restore is itself undoable.
    pub fn restore_revision(&mut self, index: usize) -> Result<()> {
        let revision = self
            .history
            .get(index)
            .cloned()
            .ok_or_else(|| ProtectorError::EntryNotFound(format!("revision {index}")))?;
        self.push_revision();
        self.title = revision.title;
        self.kind = revision.kind;
        self.fields = revision.fields;
        self.touch();
        Ok(())
    }

    /// Wipe every secret this entry holds, including custom fields and history.
    pub fn zeroize_all(&mut self) {
        self.title.zeroize();
        self.kind.zeroize_secrets();
        for f in self.fields.iter_mut() {
            f.zeroize_secrets();
        }
        for r in self.history.iter_mut() {
            r.zeroize_secrets();
        }
        for t in self.tags.iter_mut() {
            t.zeroize();
        }
        if let Some(folder) = self.folder.as_mut() {
            folder.zeroize();
        }
    }

    /// The entry's TOTP seed, wherever it lives.
    pub fn totp_secret(&self) -> Option<&str> {
        match &self.kind {
            EntryKind::Totp { secret, .. } if !secret.is_empty() => Some(secret),
            EntryKind::Password { totp, .. } if !totp.is_empty() => Some(totp),
            _ => None,
        }
    }
}

fn format_ts(ts: i64) -> String {
    Utc.timestamp_opt(ts, 0)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

/// Validate BIP39 mnemonic (English wordlist). Accepts 12/15/18/21/24 words.
///
/// The failure messages matter more here than almost anywhere else in the app.
/// Someone typing a wallet recovery phrase is holding the only copy of real
/// money, and the underlying library says things like "invalid checksum", which
/// tells them nothing about which word to look at or whether their typing is
/// about to be thrown away.
pub fn validate_bip39_mnemonic(mnemonic: &str) -> Result<()> {
    use bip39::{Language, Mnemonic};

    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    let count = words.len();

    if count == 0 {
        return Err(ProtectorError::InvalidSeedPhrase(
            "Enter your recovery phrase first.".into(),
        ));
    }
    if !matches!(count, 12 | 15 | 18 | 21 | 24) {
        return Err(ProtectorError::InvalidSeedPhrase(format!(
            "A recovery phrase has 12, 15, 18, 21 or 24 words. This one has {count}. \
             Nothing has been saved, your typing is still here."
        )));
    }

    let cleaned = words.join(" ");
    Mnemonic::parse_in_normalized(Language::English, &cleaned).map_err(|e| {
        // Point at the specific word when we can. A wrong word is nearly always
        // a typo or a lookalike, and "check word 7" is actionable where
        // "invalid checksum" is not.
        let list = Language::English.word_list();
        let unknown: Vec<String> = words
            .iter()
            .enumerate()
            .filter(|(_, w)| !list.contains(&w.to_lowercase().as_str()))
            .map(|(i, w)| format!("#{} \"{}\"", i + 1, w))
            .collect();

        let detail = if unknown.is_empty() {
            // Every word is real, so the order or the final checksum word is
            // wrong. Say that, rather than blaming the spelling.
            format!(
                "Every word is a valid one, but the phrase does not check out ({e}). \
                 Check the order, especially the last word."
            )
        } else if unknown.len() == 1 {
            format!(
                "Word {} is not in the recovery-phrase word list.",
                unknown[0]
            )
        } else {
            format!(
                "These words are not in the recovery-phrase word list: {}.",
                unknown.join(", ")
            )
        };

        ProtectorError::InvalidSeedPhrase(format!(
            "{detail} Nothing has been saved, your typing is still here."
        ))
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

    fn login(password: &str) -> Entry {
        Entry::new(
            "GitHub",
            EntryKind::Password {
                username: "alice".into(),
                password: password.into(),
                url: "https://github.com".into(),
                notes: String::new(),
                totp: String::new(),
            },
        )
    }

    #[test]
    fn history_is_capped_and_newest_first() {
        let mut e = login("v0");
        for i in 1..=MAX_HISTORY_REVISIONS + 5 {
            e.push_revision();
            if let EntryKind::Password { password, .. } = &mut e.kind {
                *password = format!("v{i}");
            }
        }
        assert_eq!(e.history.len(), MAX_HISTORY_REVISIONS);

        // Newest revision first: it should hold the value from just before the
        // last edit, not the original.
        let newest = match &e.history[0].kind {
            EntryKind::Password { password, .. } => password.clone(),
            _ => unreachable!(),
        };
        assert_eq!(newest, format!("v{}", MAX_HISTORY_REVISIONS + 4));
    }

    #[test]
    fn restoring_a_revision_is_itself_undoable() {
        let mut e = login("original");
        e.push_revision();
        if let EntryKind::Password { password, .. } = &mut e.kind {
            *password = "replacement".into();
        }

        e.restore_revision(0).unwrap();
        match &e.kind {
            EntryKind::Password { password, .. } => assert_eq!(password, "original"),
            _ => unreachable!(),
        }
        // The replacement is now itself on the stack.
        match &e.history[0].kind {
            EntryKind::Password { password, .. } => assert_eq!(password, "replacement"),
            _ => unreachable!(),
        }
    }

    #[test]
    fn restoring_a_missing_revision_errors() {
        let mut e = login("x");
        assert!(e.restore_revision(0).is_err());
    }

    #[test]
    fn totp_secret_is_found_on_both_shapes() {
        let mut standalone = Entry::new(
            "2FA",
            EntryKind::Totp {
                secret: "JBSWY3DPEHPK3PXP".into(),
                issuer: "GitHub".into(),
                account: "alice".into(),
                period: 30,
                digits: 6,
            },
        );
        assert_eq!(standalone.totp_secret(), Some("JBSWY3DPEHPK3PXP"));

        let mut on_login = login("pw");
        assert_eq!(on_login.totp_secret(), None);
        if let EntryKind::Password { totp, .. } = &mut on_login.kind {
            *totp = "JBSWY3DPEHPK3PXP".into();
        }
        assert_eq!(on_login.totp_secret(), Some("JBSWY3DPEHPK3PXP"));

        standalone.zeroize_all();
        on_login.zeroize_all();
    }

    #[test]
    fn zeroize_all_reaches_fields_and_history() {
        let mut e = login("secret");
        e.fields.push(CustomField::new("PIN", "1234", true));
        e.push_revision();

        e.zeroize_all();

        assert!(e.title.is_empty());
        assert!(e.fields[0].value.is_empty());
        assert!(e.fields[0].name.is_empty());
        match &e.history[0].kind {
            EntryKind::Password { password, .. } => assert!(password.is_empty()),
            _ => unreachable!(),
        }
        assert!(e.history[0].fields[0].value.is_empty());
    }

    #[test]
    fn legacy_password_entries_without_totp_still_parse() {
        // Payloads written before TOTP-on-login existed must keep loading.
        let json = r#"{
            "id": "0f8fad5b-d9cb-469f-a165-70867728950e",
            "title": "Legacy",
            "kind": { "password": {
                "username": "bob", "password": "hunter2",
                "url": "https://example.com", "notes": ""
            }},
            "tags": [], "favorite": false,
            "created_at": 1700000000, "updated_at": 1700000000
        }"#;
        let e: Entry = serde_json::from_str(json).unwrap();
        assert_eq!(e.totp_secret(), None);
        assert!(e.folder.is_none());
        assert!(e.fields.is_empty());
        assert!(e.history.is_empty());
        assert!(!e.is_deleted());
    }
}
