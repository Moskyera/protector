//! Import from other password managers.
//!
//! # The uncomfortable part
//!
//! Every format here is **plaintext**. To move credentials out of Chrome,
//! Bitwarden or 1Password the user must first export them unencrypted to disk,
//! at which point the export file is the least protected copy of their entire
//! password history that has ever existed: readable by any process running as
//! them, and likely to be picked up by a backup or sync client within minutes.
//!
//! This module therefore does two things beyond parsing: it reports what it
//! parsed so nothing is silently dropped, and it offers [`shred_source`] so the
//! caller can prompt the user to destroy the export immediately. Neither is
//! optional in the UI. See the CLI's `import` command.
//!
//! Not supported, deliberately:
//! - **1PUX / KDBX**. Both are container formats (zip, custom binary) that would
//!   pull in new dependencies and a parser for attacker-supplied files. The CSV
//!   path covers the same data for both tools.

use std::path::Path;

use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::entry::{CustomField, Entry, EntryKind};
use crate::error::{ProtectorError, Result};

/// Largest import file accepted, before parsing. Guards against a hostile or
/// corrupt file exhausting memory; a real export is orders of magnitude smaller.
const MAX_IMPORT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFormat {
    /// Generic CSV with a header row. Covers Chrome, Firefox, Edge, Safari,
    /// Bitwarden CSV, 1Password CSV and KeePass CSV. They differ only in
    /// column names, which [`CsvMapping::detect`] resolves.
    Csv,
    /// Bitwarden unencrypted `.json` export.
    BitwardenJson,
}

impl ImportFormat {
    /// Guess from the file extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        match path
            .extension()
            .and_then(|e| e.to_str())?
            .to_ascii_lowercase()
            .as_str()
        {
            "csv" => Some(Self::Csv),
            "json" => Some(Self::BitwardenJson),
            _ => None,
        }
    }
}

/// What an import produced. Entries are **not** yet in the vault.
pub struct ImportResult {
    pub entries: Vec<Entry>,
    /// Rows that could not be turned into an entry, with the reason.
    pub skipped: Vec<String>,
}

impl ImportResult {
    pub fn summary(&self) -> String {
        format!(
            "{} entr{} imported, {} skipped",
            self.entries.len(),
            if self.entries.len() == 1 { "y" } else { "ies" },
            self.skipped.len()
        )
    }
}

impl Drop for ImportResult {
    fn drop(&mut self) {
        for e in self.entries.iter_mut() {
            e.zeroize_all();
        }
    }
}

impl std::fmt::Debug for ImportResult {
    /// Redacted on purpose. A derived `Debug` here would put every imported
    /// password into any log line, error message or panic that formats it,
    /// and `{:?}` is exactly what gets reached for while debugging an import.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportResult")
            .field("entries", &self.entries.len())
            .field("skipped", &self.skipped.len())
            .finish_non_exhaustive()
    }
}

/// Read `path` and parse it as `format`.
pub fn import_file(path: &Path, format: ImportFormat) -> Result<ImportResult> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_IMPORT_BYTES {
        return Err(ProtectorError::InvalidVault(format!(
            "import file is {} bytes; refusing anything over {MAX_IMPORT_BYTES}",
            meta.len()
        )));
    }
    // Zeroizing: this string is every password the user has ever had.
    let text = Zeroizing::new(std::fs::read_to_string(path)?);
    match format {
        ImportFormat::Csv => import_csv(&text),
        ImportFormat::BitwardenJson => import_bitwarden_json(&text),
    }
}

/// Best-effort destruction of a plaintext export file.
///
/// Overwrites the contents before unlinking. This is **not** a guarantee: on
/// SSDs, copy-on-write filesystems, and anything with snapshots or a journal,
/// the original blocks may survive. It removes the casual copy; it does not
/// defeat forensics. Say so to the user rather than implying otherwise.
pub fn shred_source(path: &Path) -> Result<()> {
    use std::io::Write;

    let len = std::fs::metadata(path)?.len();
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
        let zeros = vec![0u8; 64 * 1024];
        let mut remaining = len;
        while remaining > 0 {
            let n = remaining.min(zeros.len() as u64) as usize;
            f.write_all(&zeros[..n])?;
            remaining -= n as u64;
        }
        f.sync_all()?;
    }
    std::fs::remove_file(path)?;
    Ok(())
}

// --- CSV ---

/// Which column holds what, resolved from the header row.
#[derive(Debug, Default)]
struct CsvMapping {
    title: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    url: Option<usize>,
    notes: Option<usize>,
    totp: Option<usize>,
    folder: Option<usize>,
}

impl CsvMapping {
    /// Map a header row, accepting the column names the major exporters use.
    fn detect(header: &[String]) -> Self {
        let mut m = Self::default();
        for (i, raw) in header.iter().enumerate() {
            let key = raw.trim().trim_start_matches('\u{feff}').to_lowercase();
            let slot = match key.as_str() {
                "name" | "title" | "account" | "display name" => &mut m.title,
                "username" | "login_username" | "user" | "login name" | "email" => &mut m.username,
                "password" | "login_password" | "pass" => &mut m.password,
                "url" | "login_uri" | "uri" | "website" | "web site" | "login url" => &mut m.url,
                "notes" | "note" | "comment" | "comments" => &mut m.notes,
                "totp" | "login_totp" | "otpauth" | "two-factor" => &mut m.totp,
                "folder" | "group" | "grouping" | "category" | "collection" => &mut m.folder,
                _ => continue,
            };
            // First matching column wins; exports sometimes repeat names.
            slot.get_or_insert(i);
        }
        m
    }

    fn get(&self, row: &[String], idx: Option<usize>) -> String {
        idx.and_then(|i| row.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }
}

fn import_csv(text: &str) -> Result<ImportResult> {
    let rows = parse_csv(text)?;
    let mut rows = rows.into_iter();
    let header = rows
        .next()
        .ok_or_else(|| ProtectorError::InvalidVault("That file has no rows in it.".into()))?;
    let expected_columns = header.len();
    let map = CsvMapping::detect(&header);

    if map.password.is_none() && map.notes.is_none() {
        return Err(ProtectorError::InvalidVault(format!(
            "could not find a password or notes column in the header: {}",
            header.join(", ")
        )));
    }

    let mut entries = Vec::new();
    let mut skipped = Vec::new();

    for (n, row) in rows.enumerate() {
        let line = n + 2; // 1-based, plus the header
        if row.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        // A row whose shape does not match the header means the columns have
        // shifted, so every value read from it would land in the wrong field.
        // Report it rather than importing a password into a "notes" box.
        if row.len() != expected_columns {
            skipped.push(format!(
                "line {line}: has {} values but the header has {expected_columns}",
                row.len()
            ));
            continue;
        }
        let title = map.get(&row, map.title);
        let username = map.get(&row, map.username);
        let password = map.get(&row, map.password);
        let url = map.get(&row, map.url);
        let notes = map.get(&row, map.notes);
        let folder = map.get(&row, map.folder);
        let totp = normalise_totp(&map.get(&row, map.totp));

        let title = if title.is_empty() {
            // Chrome exports occasionally have a blank name; the host is the
            // most useful fallback the user will recognise.
            host_of(&url).unwrap_or_else(|| format!("Imported row {line}"))
        } else {
            title
        };

        let kind = if password.is_empty() && !notes.is_empty() {
            EntryKind::SecureNote { body: notes }
        } else if password.is_empty() {
            skipped.push(format!("line {line}: no password and no notes"));
            continue;
        } else {
            EntryKind::Password {
                username,
                password,
                url,
                notes,
                totp,
            }
        };

        let mut entry = Entry::new(title, kind);
        if !folder.is_empty() {
            entry.folder = Some(folder);
        }
        entries.push(entry);
    }

    Ok(ImportResult { entries, skipped })
}

/// Minimal RFC 4180 reader: quoted fields, `""` escapes, embedded newlines.
///
/// A dedicated crate would be one more dependency parsing attacker-supplied
/// input inside the process that holds the master key. This is ~40 lines.
/// RFC 4180 is specific about this and the specificity matters: a `"` is only an
/// opening quote at the *start* of a field. Treating one as significant anywhere
/// meant that a password containing a bare quote (`pa"ss`) swallowed the rest of
/// the file into a single field, so three credentials silently became one and
/// entry A ended up holding entries B and C's passwords. Silent corruption of an
/// import is worse than a refused import: the user deletes the source file and
/// only discovers the damage when a login fails.
fn parse_csv(text: &str) -> Result<Vec<Vec<String>>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    // `None` until the field starts; then Quoted or Bare for the rest of it.
    let mut quoted = false;
    let mut field_started = false;
    let mut chars = text.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '"' if quoted => {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                    // Anything other than a separator after the closing quote is
                    // malformed. Refuse rather than guess.
                    match chars.peek() {
                        None | Some(',') | Some('\n') | Some('\r') => {}
                        Some(other) => {
                            return Err(ProtectorError::InvalidVault(format!(
                                "malformed CSV: unexpected '{other}' after a closing quote. \
                                 Re-export the file, or open it in a spreadsheet and save it again."
                            )))
                        }
                    }
                }
            }
            // Only significant at the very start of a field.
            '"' if !field_started => {
                quoted = true;
                field_started = true;
            }
            ',' if !quoted => {
                row.push(std::mem::take(&mut field));
                field_started = false;
            }
            '\r' if !quoted => {} // handled by the \n case
            '\n' if !quoted => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
                field_started = false;
            }
            _ => {
                field.push(c);
                field_started = true;
            }
        }
    }

    if quoted {
        return Err(ProtectorError::InvalidVault(
            "malformed CSV: a quoted value is never closed, so the end of the file \
             was read as part of one entry. Re-export the file."
                .into(),
        ));
    }

    if field_started || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows.retain(|r| !r.is_empty());
    Ok(rows)
}

/// Accept either a bare base32 seed or a full `otpauth://` URI.
fn normalise_totp(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    if let Some(rest) = raw.strip_prefix("otpauth://") {
        if let Some(query) = rest.split_once('?').map(|(_, q)| q) {
            for pair in query.split('&') {
                if let Some(secret) = pair.strip_prefix("secret=") {
                    return secret.trim().to_string();
                }
            }
        }
        return String::new();
    }
    raw.split_whitespace().collect()
}

fn host_of(url: &str) -> Option<String> {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or(url.trim());
    let host = rest.split(['/', '?', '#']).next()?.trim();
    (!host.is_empty()).then(|| host.to_string())
}

// --- Bitwarden JSON ---

#[derive(Deserialize)]
struct BwExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<BwFolder>,
    #[serde(default)]
    items: Vec<BwItem>,
}

#[derive(Deserialize)]
struct BwFolder {
    id: Option<String>,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct BwItem {
    #[serde(default)]
    name: String,
    #[serde(default)]
    notes: Option<String>,
    #[serde(rename = "folderId", default)]
    folder_id: Option<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    login: Option<BwLogin>,
    #[serde(default)]
    fields: Vec<BwField>,
    /// 1 = login, 2 = secure note, 3 = card, 4 = identity.
    #[serde(default)]
    r#type: u8,
}

#[derive(Deserialize)]
struct BwLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BwUri>,
}

#[derive(Deserialize)]
struct BwUri {
    #[serde(default)]
    uri: Option<String>,
}

#[derive(Deserialize)]
struct BwField {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
    /// 0 = text, 1 = hidden, 2 = boolean.
    #[serde(default)]
    r#type: u8,
}

fn import_bitwarden_json(text: &str) -> Result<ImportResult> {
    let export: BwExport = serde_json::from_str(text)
        .map_err(|e| ProtectorError::InvalidVault(format!("not a Bitwarden JSON export: {e}")))?;

    if export.encrypted {
        return Err(ProtectorError::InvalidVault(
            "this is an encrypted Bitwarden export; re-export without encryption \
             (and delete the file straight after importing)"
                .into(),
        ));
    }

    let folder_name = |id: &Option<String>| -> Option<String> {
        let id = id.as_ref()?;
        export
            .folders
            .iter()
            .find(|f| f.id.as_ref() == Some(id))
            .map(|f| f.name.clone())
            .filter(|n| !n.is_empty())
    };

    let mut entries = Vec::new();
    let mut skipped = Vec::new();

    for (n, item) in export.items.iter().enumerate() {
        let title = if item.name.is_empty() {
            format!("Imported item {}", n + 1)
        } else {
            item.name.clone()
        };
        let notes = item.notes.clone().unwrap_or_default();

        let kind = match (item.r#type, &item.login) {
            (1, Some(login)) => EntryKind::Password {
                username: login.username.clone().unwrap_or_default(),
                password: login.password.clone().unwrap_or_default(),
                url: login
                    .uris
                    .first()
                    .and_then(|u| u.uri.clone())
                    .unwrap_or_default(),
                notes,
                totp: normalise_totp(login.totp.as_deref().unwrap_or("")),
            },
            (2, _) => EntryKind::SecureNote { body: notes },
            (t, _) => {
                // Cards and identities have no faithful representation here, and
                // silently flattening them into notes would lose structure the
                // user expects back.
                skipped.push(format!(
                    "{title}: unsupported Bitwarden item type {t} (only logins and secure notes)"
                ));
                continue;
            }
        };

        let mut entry = Entry::new(title, kind);
        entry.favorite = item.favorite;
        entry.folder = folder_name(&item.folder_id);
        entry.fields = item
            .fields
            .iter()
            .filter_map(|f| {
                let name = f.name.clone()?;
                Some(CustomField::new(
                    name,
                    f.value.clone().unwrap_or_default(),
                    f.r#type == 1,
                ))
            })
            .collect();
        entries.push(entry);
    }

    Ok(ImportResult { entries, skipped })
}

/// Wipe a `String` that held import material.
pub fn wipe(mut s: String) {
    s.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(r: &ImportResult) -> Vec<&'static str> {
        r.entries.iter().map(|e| e.kind.type_name()).collect()
    }

    #[test]
    fn chrome_csv_maps_to_logins() {
        let csv = "name,url,username,password,note\n\
                   GitHub,https://github.com,alice,s3cret,work account\n\
                   Bank,https://bank.example,bob,hunter2,\n";
        let r = import_csv(csv).unwrap();
        assert_eq!(r.entries.len(), 2);
        assert_eq!(kinds(&r), vec!["password", "password"]);
        assert_eq!(r.entries[0].title, "GitHub");
        match &r.entries[0].kind {
            EntryKind::Password {
                username,
                password,
                url,
                notes,
                ..
            } => {
                assert_eq!(username, "alice");
                assert_eq!(password, "s3cret");
                assert_eq!(url, "https://github.com");
                assert_eq!(notes, "work account");
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn bitwarden_csv_column_names_are_understood() {
        let csv = "folder,favorite,type,name,notes,fields,login_uri,login_username,login_password,login_totp\n\
                   Work,,login,GitHub,,,https://github.com,alice,s3cret,JBSWY3DPEHPK3PXP\n";
        let r = import_csv(csv).unwrap();
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].folder.as_deref(), Some("Work"));
        assert_eq!(r.entries[0].totp_secret(), Some("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn quoted_fields_commas_and_embedded_newlines_survive() {
        let csv = "name,username,password,note\n\
                   \"Acme, Inc\",alice,\"pa,ss\"\"word\",\"line one\nline two\"\n";
        let r = import_csv(csv).unwrap();
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].title, "Acme, Inc");
        match &r.entries[0].kind {
            EntryKind::Password {
                password, notes, ..
            } => {
                assert_eq!(password, "pa,ss\"word");
                assert_eq!(notes, "line one\nline two");
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn rows_without_a_password_become_notes_or_are_skipped() {
        let csv = "name,username,password,note\n\
                   Just a note,,,remember this\n\
                   Nothing useful,,,\n";
        let r = import_csv(csv).unwrap();
        assert_eq!(kinds(&r), vec!["secure_note"]);
        assert_eq!(r.skipped.len(), 1);
        assert!(r.skipped[0].contains("line 3"));
    }

    #[test]
    fn a_blank_title_falls_back_to_the_host() {
        let csv = "name,url,username,password\n\
                   ,https://login.example.com/path,alice,s3cret\n";
        let r = import_csv(csv).unwrap();
        assert_eq!(r.entries[0].title, "login.example.com");
    }

    #[test]
    fn otpauth_uris_are_reduced_to_the_seed() {
        assert_eq!(
            normalise_totp("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"),
            "JBSWY3DPEHPK3PXP"
        );
        assert_eq!(normalise_totp("JBSW Y3DP EHPK 3PXP"), "JBSWY3DPEHPK3PXP");
        assert_eq!(normalise_totp(""), "");
    }

    #[test]
    fn a_bare_quote_inside_a_value_does_not_swallow_the_rest_of_the_file() {
        // The bug this guards: `"` was treated as an opening quote anywhere, so
        // pa"ss merged rows B and C into row A's password field. Three logins
        // silently became one, and A ended up holding B and C's passwords.
        let csv = "name,url,username,password,note\n\
                   A,https://a.example,alice,pa\"ss,n1\n\
                   B,https://b.example,bob,hunter2,n2\n\
                   C,https://c.example,carol,s3cret,n3\n";
        let r = import_csv(csv).unwrap();

        assert_eq!(r.entries.len(), 3, "every row must survive");
        assert_eq!(r.entries[0].title, "A");
        assert_eq!(r.entries[1].title, "B");
        assert_eq!(r.entries[2].title, "C");
        match &r.entries[0].kind {
            EntryKind::Password { password, .. } => {
                assert_eq!(password, "pa\"ss");
                assert!(!password.contains("hunter2"), "row B leaked into row A");
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn an_unclosed_quote_is_refused_rather_than_guessed() {
        let csv = "name,username,password\nA,alice,\"never closed\n";
        let err = import_csv(csv).unwrap_err();
        assert!(format!("{err}").contains("never closed"));
    }

    #[test]
    fn junk_after_a_closing_quote_is_refused() {
        let csv = "name,username,password\nA,alice,\"quoted\"junk\n";
        assert!(import_csv(csv).is_err());
    }

    #[test]
    fn a_row_with_the_wrong_column_count_is_skipped_not_misread() {
        let csv = "name,username,password,note\n\
                   Good,alice,s3cret,fine\n\
                   Short,bob\n";
        let r = import_csv(csv).unwrap();
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].title, "Good");
        assert_eq!(r.skipped.len(), 1);
        assert!(r.skipped[0].contains("line 3"));
    }

    #[test]
    fn a_header_with_no_recognisable_columns_is_an_error_not_silent_garbage() {
        let csv = "col1,col2\nfoo,bar\n";
        let err = import_csv(csv).unwrap_err();
        assert!(format!("{err}").contains("could not find"));
    }

    #[test]
    fn bitwarden_json_logins_notes_folders_and_fields() {
        let json = r#"{
            "encrypted": false,
            "folders": [{"id": "f1", "name": "Work"}],
            "items": [
                {"type": 1, "name": "GitHub", "folderId": "f1", "favorite": true,
                 "notes": "work",
                 "login": {"username": "alice", "password": "s3cret",
                           "totp": "JBSWY3DPEHPK3PXP",
                           "uris": [{"uri": "https://github.com"}]},
                 "fields": [{"name": "PIN", "value": "1234", "type": 1}]},
                {"type": 2, "name": "Recovery", "notes": "codes here"},
                {"type": 3, "name": "Visa"}
            ]
        }"#;
        let r = import_bitwarden_json(json).unwrap();
        assert_eq!(kinds(&r), vec!["password", "secure_note"]);
        assert_eq!(r.entries[0].folder.as_deref(), Some("Work"));
        assert!(r.entries[0].favorite);
        assert_eq!(r.entries[0].fields.len(), 1);
        assert!(r.entries[0].fields[0].secret, "hidden field stays secret");
        assert_eq!(r.entries[0].totp_secret(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(r.skipped.len(), 1, "the card is reported, not dropped");
        assert!(r.skipped[0].contains("Visa"));
    }

    #[test]
    fn an_encrypted_bitwarden_export_is_rejected_with_advice() {
        let json = r#"{"encrypted": true, "items": []}"#;
        let err = import_bitwarden_json(json).unwrap_err();
        assert!(format!("{err}").contains("re-export without encryption"));
    }

    #[test]
    fn shredding_overwrites_and_removes_the_source() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("export.csv");
        std::fs::write(&path, b"name,password\nGitHub,s3cret\n").unwrap();

        shred_source(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn format_is_guessed_from_the_extension() {
        assert_eq!(
            ImportFormat::from_path(Path::new("x/export.CSV")),
            Some(ImportFormat::Csv)
        );
        assert_eq!(
            ImportFormat::from_path(Path::new("bitwarden.json")),
            Some(ImportFormat::BitwardenJson)
        );
        assert_eq!(ImportFormat::from_path(Path::new("vault.1pux")), None);
    }
}
