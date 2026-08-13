//! Single form model for creating **and editing** entries.
//!
//! A draft carries the type-specific fields plus the parts every entry shares
//! (folder, tags, custom fields) and, when editing, the id of the entry it came
//! from. [`EntryDraft::from_entry`] and [`EntryDraft::apply_to`] are the two
//! halves of the edit round-trip; [`EntryDraft::into_entry`] is the create path.

use uuid::Uuid;
use zeroize::Zeroize;

use crate::entry::{validate_bip39_mnemonic, CustomField, Entry, EntryKind};
use crate::error::{ProtectorError, Result};

/// Fields shared by every entry type, carried alongside the type-specific ones.
#[derive(Clone, Debug, Default)]
pub struct DraftCommon {
    /// `Some` when editing an existing entry, `None` when creating a new one.
    pub editing: Option<Uuid>,
    pub folder: String,
    /// Comma-separated while editing.
    pub tags: String,
    pub favorite: bool,
    pub fields: Vec<CustomField>,
}

impl DraftCommon {
    fn zeroize_secrets(&mut self) {
        self.folder.zeroize();
        self.tags.zeroize();
        for f in self.fields.iter_mut() {
            f.name.zeroize();
            f.value.zeroize();
        }
        self.fields.clear();
    }

    fn from_entry(entry: &Entry) -> Self {
        Self {
            editing: Some(entry.id),
            folder: entry.folder.clone().unwrap_or_default(),
            tags: entry.tags.join(", "),
            favorite: entry.favorite,
            fields: entry.fields.clone(),
        }
    }

    fn parsed_tags(&self) -> Vec<String> {
        self.tags
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect()
    }

    fn parsed_folder(&self) -> Option<String> {
        let f = self.folder.trim();
        (!f.is_empty()).then(|| f.to_string())
    }

    /// Drop blank rows the user left behind in the custom-field editor.
    fn cleaned_fields(&self) -> Vec<CustomField> {
        self.fields
            .iter()
            .filter(|f| !f.name.trim().is_empty() || !f.value.trim().is_empty())
            .cloned()
            .collect()
    }
}

/// Draft entry before it is committed to the vault.
#[derive(Clone, Debug)]
pub enum EntryDraft {
    Password {
        common: DraftCommon,
        title: String,
        username: String,
        password: String,
        url: String,
        notes: String,
        /// Base32 TOTP seed for this login. Empty means none.
        totp: String,
    },
    SecureNote {
        common: DraftCommon,
        title: String,
        body: String,
    },
    ApiKey {
        common: DraftCommon,
        title: String,
        service: String,
        key: String,
        notes: String,
    },
    Totp {
        common: DraftCommon,
        title: String,
        issuer: String,
        account: String,
        secret: String,
        period: u32,
        digits: u32,
    },
    RecoveryCodes {
        common: DraftCommon,
        title: String,
        service: String,
        /// One per line while editing.
        codes: String,
        notes: String,
    },
    SeedPhrase {
        common: DraftCommon,
        title: String,
        mnemonic: String,
        network: String,
        notes: String,
        word_count: u8,
    },
    Custom {
        common: DraftCommon,
        title: String,
        label: String,
        value: String,
        notes: String,
    },
}

impl Default for EntryDraft {
    fn default() -> Self {
        Self::Password {
            common: DraftCommon::default(),
            title: String::new(),
            username: String::new(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            totp: String::new(),
        }
    }
}

/// Expand to a match over every variant, binding one shared field.
macro_rules! for_all {
    ($self:ident, $field:ident) => {
        match $self {
            Self::Password { $field, .. }
            | Self::SecureNote { $field, .. }
            | Self::ApiKey { $field, .. }
            | Self::Totp { $field, .. }
            | Self::RecoveryCodes { $field, .. }
            | Self::SeedPhrase { $field, .. }
            | Self::Custom { $field, .. } => $field,
        }
    };
}

impl EntryDraft {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Password { .. } => "password",
            Self::SecureNote { .. } => "secure_note",
            Self::ApiKey { .. } => "api_key",
            Self::Totp { .. } => "totp",
            Self::RecoveryCodes { .. } => "recovery_codes",
            Self::SeedPhrase { .. } => "seed_phrase",
            Self::Custom { .. } => "custom",
        }
    }

    pub fn title(&self) -> &str {
        for_all!(self, title)
    }

    pub fn title_mut(&mut self) -> &mut String {
        for_all!(self, title)
    }

    pub fn common(&self) -> &DraftCommon {
        for_all!(self, common)
    }

    pub fn common_mut(&mut self) -> &mut DraftCommon {
        for_all!(self, common)
    }

    /// The entry being edited, if any.
    pub fn editing(&self) -> Option<Uuid> {
        self.common().editing
    }

    /// Switch kind, preserving the title and everything type-independent.
    ///
    /// Type-specific secrets are *not* carried across. They have no meaning in
    /// the new shape, but they are zeroized rather than merely dropped.
    pub fn switch_kind(&mut self, kind: &'static str) {
        let title = self.title().to_string();
        let common = self.common().clone();
        self.zeroize_secrets();
        *self = match kind {
            "secure_note" => Self::SecureNote {
                common,
                title,
                body: String::new(),
            },
            "api_key" => Self::ApiKey {
                common,
                title,
                service: String::new(),
                key: String::new(),
                notes: String::new(),
            },
            "totp" => Self::Totp {
                common,
                title,
                issuer: String::new(),
                account: String::new(),
                secret: String::new(),
                period: 30,
                digits: 6,
            },
            "recovery_codes" => Self::RecoveryCodes {
                common,
                title,
                service: String::new(),
                codes: String::new(),
                notes: String::new(),
            },
            "seed_phrase" => Self::SeedPhrase {
                common,
                title,
                mnemonic: String::new(),
                network: String::new(),
                notes: String::new(),
                word_count: 12,
            },
            "custom" => Self::Custom {
                common,
                title,
                label: String::new(),
                value: String::new(),
                notes: String::new(),
            },
            _ => Self::Password {
                common,
                title,
                username: String::new(),
                password: String::new(),
                url: String::new(),
                notes: String::new(),
                totp: String::new(),
            },
        };
    }

    pub fn zeroize_secrets(&mut self) {
        match self {
            Self::Password {
                common,
                password,
                notes,
                totp,
                ..
            } => {
                password.zeroize();
                notes.zeroize();
                totp.zeroize();
                common.zeroize_secrets();
            }
            Self::SecureNote { common, body, .. } => {
                body.zeroize();
                common.zeroize_secrets();
            }
            Self::ApiKey {
                common, key, notes, ..
            } => {
                key.zeroize();
                notes.zeroize();
                common.zeroize_secrets();
            }
            Self::Totp { common, secret, .. } => {
                secret.zeroize();
                common.zeroize_secrets();
            }
            Self::RecoveryCodes {
                common,
                codes,
                notes,
                ..
            } => {
                codes.zeroize();
                notes.zeroize();
                common.zeroize_secrets();
            }
            Self::SeedPhrase {
                common,
                mnemonic,
                notes,
                ..
            } => {
                mnemonic.zeroize();
                notes.zeroize();
                common.zeroize_secrets();
            }
            Self::Custom {
                common,
                value,
                notes,
                ..
            } => {
                value.zeroize();
                notes.zeroize();
                common.zeroize_secrets();
            }
        }
    }

    /// Load an existing entry into an editable draft.
    pub fn from_entry(entry: &Entry) -> Self {
        let common = DraftCommon::from_entry(entry);
        let title = entry.title.clone();
        match &entry.kind {
            EntryKind::Password {
                username,
                password,
                url,
                notes,
                totp,
            } => Self::Password {
                common,
                title,
                username: username.clone(),
                password: password.clone(),
                url: url.clone(),
                notes: notes.clone(),
                totp: totp.clone(),
            },
            EntryKind::SecureNote { body } => Self::SecureNote {
                common,
                title,
                body: body.clone(),
            },
            EntryKind::ApiKey {
                service,
                key,
                notes,
            } => Self::ApiKey {
                common,
                title,
                service: service.clone(),
                key: key.clone(),
                notes: notes.clone(),
            },
            EntryKind::Totp {
                secret,
                issuer,
                account,
                period,
                digits,
            } => Self::Totp {
                common,
                title,
                issuer: issuer.clone(),
                account: account.clone(),
                secret: secret.clone(),
                period: *period,
                digits: *digits,
            },
            EntryKind::RecoveryCodes {
                service,
                codes,
                notes,
            } => Self::RecoveryCodes {
                common,
                title,
                service: service.clone(),
                codes: codes.join("\n"),
                notes: notes.clone(),
            },
            EntryKind::SeedPhrase {
                mnemonic,
                network,
                notes,
                ..
            } => Self::SeedPhrase {
                common,
                title,
                word_count: mnemonic.split_whitespace().count() as u8,
                mnemonic: mnemonic.clone(),
                network: network.clone(),
                notes: notes.clone(),
            },
            EntryKind::Custom {
                label,
                value,
                notes,
            } => Self::Custom {
                common,
                title,
                label: label.clone(),
                value: value.clone(),
                notes: notes.clone(),
            },
        }
    }

    /// Validate the draft and produce the `EntryKind` it describes.
    fn build_kind(self) -> Result<EntryKind> {
        Ok(match self {
            Self::Password {
                username,
                password,
                url,
                notes,
                totp,
                ..
            } => {
                let totp = totp.split_whitespace().collect::<String>();
                if !totp.is_empty() {
                    // Fail here rather than at "show me the code" time.
                    crate::totp::validate_totp_secret(&totp)?;
                }
                EntryKind::Password {
                    username,
                    password,
                    url,
                    notes,
                    totp,
                }
            }
            Self::SecureNote { body, .. } => EntryKind::SecureNote { body },
            Self::ApiKey {
                service,
                key,
                notes,
                ..
            } => EntryKind::ApiKey {
                service,
                key,
                notes,
            },
            Self::Totp {
                issuer,
                account,
                secret,
                period,
                digits,
                ..
            } => {
                let secret = secret.split_whitespace().collect::<String>();
                crate::totp::validate_totp_secret(&secret)?;
                if !(15..=300).contains(&period) {
                    return Err(ProtectorError::InvalidVault(
                        "TOTP period must be between 15 and 300 seconds".into(),
                    ));
                }
                if !(6..=8).contains(&digits) {
                    return Err(ProtectorError::InvalidVault(
                        "TOTP digits must be 6, 7 or 8".into(),
                    ));
                }
                EntryKind::Totp {
                    secret,
                    issuer,
                    account,
                    period,
                    digits,
                }
            }
            Self::RecoveryCodes {
                service,
                codes,
                notes,
                ..
            } => EntryKind::RecoveryCodes {
                service,
                codes: codes
                    .lines()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                notes,
            },
            Self::SeedPhrase {
                mnemonic,
                network,
                notes,
                ..
            } => {
                let mnemonic = mnemonic.split_whitespace().collect::<Vec<_>>().join(" ");
                validate_bip39_mnemonic(&mnemonic)?;
                EntryKind::SeedPhrase {
                    mnemonic,
                    passphrase: String::new(),
                    network,
                    notes,
                }
            }
            Self::Custom {
                label,
                value,
                notes,
                ..
            } => EntryKind::Custom {
                label,
                value,
                notes,
            },
        })
    }

    /// Build a brand-new entry from this draft.
    pub fn into_entry(self) -> Result<Entry> {
        let title = self.title().trim().to_string();
        if title.is_empty() {
            return Err(ProtectorError::InvalidVault("title required".into()));
        }
        let common = self.common().clone();
        let kind = self.build_kind()?;

        let mut entry = Entry::new(title, kind);
        entry.folder = common.parsed_folder();
        entry.tags = common.parsed_tags();
        entry.favorite = common.favorite;
        entry.fields = common.cleaned_fields();
        Ok(entry)
    }

    /// Apply this draft over an existing entry, snapshotting the old state first.
    ///
    /// Validation runs *before* anything is mutated, so a rejected edit leaves
    /// the stored entry exactly as it was.
    pub fn apply_to(self, entry: &mut Entry) -> Result<()> {
        let title = self.title().trim().to_string();
        if title.is_empty() {
            return Err(ProtectorError::InvalidVault("title required".into()));
        }
        let common = self.common().clone();
        let kind = self.build_kind()?;

        entry.push_revision();
        entry.title = title;
        entry.kind = kind;
        entry.folder = common.parsed_folder();
        entry.tags = common.parsed_tags();
        entry.favorite = common.favorite;
        entry.fields = common.cleaned_fields();
        entry.touch();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_login() -> Entry {
        let mut e = Entry::new(
            "GitHub",
            EntryKind::Password {
                username: "alice".into(),
                password: "s3cret".into(),
                url: "https://github.com".into(),
                notes: "work".into(),
                totp: String::new(),
            },
        );
        e.folder = Some("Work".into());
        e.tags = vec!["dev".into(), "critical".into()];
        e.favorite = true;
        e.fields.push(CustomField::new("PIN", "1234", true));
        e
    }

    #[test]
    fn edit_round_trip_preserves_everything() {
        let original = sample_login();
        let draft = EntryDraft::from_entry(&original);
        assert_eq!(draft.editing(), Some(original.id));

        let mut edited = original.clone();
        draft.apply_to(&mut edited).unwrap();

        assert_eq!(edited.title, original.title);
        assert_eq!(edited.kind, original.kind);
        assert_eq!(edited.folder, original.folder);
        assert_eq!(edited.tags, original.tags);
        assert_eq!(edited.favorite, original.favorite);
        assert_eq!(edited.fields, original.fields);
        assert_eq!(edited.id, original.id, "editing must not change the id");
    }

    #[test]
    fn applying_an_edit_snapshots_the_previous_state() {
        let mut entry = sample_login();
        let mut draft = EntryDraft::from_entry(&entry);
        if let EntryDraft::Password { password, .. } = &mut draft {
            *password = "rotated".into();
        }
        draft.apply_to(&mut entry).unwrap();

        match &entry.kind {
            EntryKind::Password { password, .. } => assert_eq!(password, "rotated"),
            _ => unreachable!(),
        }
        assert_eq!(entry.history.len(), 1);
        match &entry.history[0].kind {
            EntryKind::Password { password, .. } => assert_eq!(password, "s3cret"),
            _ => unreachable!(),
        }
    }

    #[test]
    fn a_rejected_edit_leaves_the_entry_untouched() {
        let mut entry = sample_login();
        let before = entry.clone();

        let mut draft = EntryDraft::from_entry(&entry);
        *draft.title_mut() = "   ".into();
        assert!(draft.apply_to(&mut entry).is_err());
        assert_eq!(entry, before, "failed validation must not mutate");

        let mut draft = EntryDraft::from_entry(&entry);
        if let EntryDraft::Password { totp, .. } = &mut draft {
            *totp = "not-valid-base32!!".into();
        }
        assert!(draft.apply_to(&mut entry).is_err());
        assert_eq!(entry, before, "failed TOTP validation must not mutate");
    }

    #[test]
    fn blank_custom_field_rows_are_dropped() {
        let mut draft = EntryDraft::default();
        *draft.title_mut() = "x".into();
        draft.common_mut().fields = vec![
            CustomField::new("real", "value", false),
            CustomField::new("  ", "  ", false),
            CustomField::new("", "", true),
        ];
        let entry = draft.into_entry().unwrap();
        assert_eq!(entry.fields.len(), 1);
        assert_eq!(entry.fields[0].name, "real");
    }

    #[test]
    fn tags_and_folder_are_parsed_and_trimmed() {
        let mut draft = EntryDraft::default();
        *draft.title_mut() = "x".into();
        draft.common_mut().tags = " dev , , critical ,".into();
        draft.common_mut().folder = "  Work/Infra  ".into();
        let entry = draft.into_entry().unwrap();
        assert_eq!(entry.tags, vec!["dev", "critical"]);
        assert_eq!(entry.folder.as_deref(), Some("Work/Infra"));

        let mut draft = EntryDraft::default();
        *draft.title_mut() = "y".into();
        draft.common_mut().folder = "   ".into();
        assert_eq!(draft.into_entry().unwrap().folder, None);
    }

    #[test]
    fn switching_kind_keeps_shared_fields_and_drops_secrets() {
        let entry = sample_login();
        let mut draft = EntryDraft::from_entry(&entry);
        draft.switch_kind("api_key");

        assert_eq!(draft.type_name(), "api_key");
        assert_eq!(draft.title(), "GitHub");
        assert_eq!(draft.common().folder, "Work");
        assert_eq!(draft.editing(), Some(entry.id));
        // The password had no meaning in the new shape and is gone.
        match &draft {
            EntryDraft::ApiKey { key, .. } => assert!(key.is_empty()),
            _ => unreachable!(),
        }
    }

    #[test]
    fn totp_on_a_login_is_validated_and_normalised() {
        let mut draft = EntryDraft::default();
        *draft.title_mut() = "x".into();
        if let EntryDraft::Password { totp, .. } = &mut draft {
            *totp = "JBSW Y3DP EHPK 3PXP".into(); // as printed on a setup page
        }
        let entry = draft.into_entry().unwrap();
        assert_eq!(entry.totp_secret(), Some("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn invalid_totp_period_and_digits_are_rejected() {
        for (period, digits) in [(5, 6), (600, 6), (30, 4), (30, 12)] {
            let mut draft = EntryDraft::default();
            draft.switch_kind("totp");
            *draft.title_mut() = "x".into();
            if let EntryDraft::Totp {
                secret,
                period: p,
                digits: d,
                ..
            } = &mut draft
            {
                *secret = "JBSWY3DPEHPK3PXP".into();
                *p = period;
                *d = digits;
            }
            assert!(
                draft.into_entry().is_err(),
                "period {period} digits {digits} should be rejected"
            );
        }
    }
}
