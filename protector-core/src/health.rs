//! Offline vault health report.
//!
//! Everything here is computed from the unlocked vault in memory. There is no
//! network call, no hash prefix sent anywhere, no telemetry, which is the whole
//! point: a breach-check service like HIBP is genuinely privacy-preserving via
//! k-anonymity, but it is still the first packet this application would ever
//! send, and that is a decision for the user to opt into, not a default.
//!
//! So this checks what can be checked locally, and says nothing about whether a
//! password has appeared in a public breach.

use std::collections::HashMap;

use chrono::Utc;
use uuid::Uuid;

use crate::crypto::password_entropy_bits;
use crate::entry::{Entry, EntryKind};
use crate::vault::Vault;

/// Passwords weaker than this are reported. Deliberately below the *master*
/// password floor: a site login is protected by the site's own rate limiting
/// too, and flagging every 60-bit password would bury the real problems.
pub const WEAK_PASSWORD_BITS: f64 = 50.0;

/// Age at which a credential is reported as stale.
pub const STALE_AFTER_DAYS: i64 = 365;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Fix this.
    High,
    /// Worth fixing.
    Medium,
    /// Informational.
    Low,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueKind {
    /// Password is guessable.
    Weak,
    /// The same password is used by more than one entry.
    Reused,
    /// Not changed in a long time.
    Stale,
    /// Credentials sent over a URL that is not HTTPS.
    InsecureUrl,
    /// A login with no second factor stored.
    NoTotp,
    /// A TOTP seed that will not produce codes.
    BrokenTotp,
}

impl IssueKind {
    pub fn severity(self) -> Severity {
        match self {
            Self::Weak | Self::Reused | Self::BrokenTotp => Severity::High,
            Self::InsecureUrl | Self::Stale => Severity::Medium,
            Self::NoTotp => Severity::Low,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Weak => "easy to guess",
            Self::Reused => "used more than once",
            Self::Stale => "not changed in over a year",
            Self::InsecureUrl => "unencrypted website",
            Self::NoTotp => "no two-factor code saved",
            Self::BrokenTotp => "two-factor code will not work",
        }
    }
}

#[derive(Clone, Debug)]
pub struct HealthIssue {
    pub entry_id: Uuid,
    pub title: String,
    pub kind: IssueKind,
    /// Human-readable specifics. **Never contains the secret itself.**
    pub detail: String,
}

impl HealthIssue {
    pub fn severity(&self) -> Severity {
        self.kind.severity()
    }
}

#[derive(Clone, Debug, Default)]
pub struct HealthReport {
    pub issues: Vec<HealthIssue>,
    /// Live entries looked at.
    pub examined: usize,
    /// Of those, how many were logins, the only kind whose password strength and
    /// reuse are actually analysed.
    pub analysed: usize,
}

impl HealthReport {
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty()
    }

    pub fn count(&self, kind: IssueKind) -> usize {
        self.issues.iter().filter(|i| i.kind == kind).count()
    }

    pub fn count_severity(&self, severity: Severity) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity() == severity)
            .count()
    }
}

/// The password an entry stores, if it has one worth judging.
fn password_of(entry: &Entry) -> Option<&str> {
    match &entry.kind {
        EntryKind::Password { password, .. } if !password.is_empty() => Some(password),
        _ => None,
    }
}

/// Audit every live entry in `vault`.
pub fn report(vault: &Vault) -> HealthReport {
    let live = vault.list_sorted();
    let mut issues = Vec::new();

    // --- reuse: group by password without ever storing one in the report ---
    let mut by_password: HashMap<&str, Vec<&Entry>> = HashMap::new();
    for entry in &live {
        if let Some(pw) = password_of(entry) {
            by_password.entry(pw).or_default().push(entry);
        }
    }

    let now = Utc::now().timestamp();
    let stale_cutoff = now - STALE_AFTER_DAYS * 86_400;

    for entry in &live {
        let push = |issues: &mut Vec<HealthIssue>, kind, detail: String| {
            issues.push(HealthIssue {
                entry_id: entry.id,
                title: entry.title.clone(),
                kind,
                detail,
            });
        };

        if let Some(password) = password_of(entry) {
            let bits = password_entropy_bits(password);
            if bits < WEAK_PASSWORD_BITS {
                push(
                    &mut issues,
                    IssueKind::Weak,
                    "Change this one. It is short or predictable enough to be guessed.".to_string(),
                );
            }

            let shared = by_password.get(password).map(Vec::len).unwrap_or(1);
            if shared > 1 {
                // Name the count, not the password, and not the other entries,
                // a report that lists "these 4 accounts share a password" is a
                // shopping list if the report is ever left on screen.
                push(
                    &mut issues,
                    IssueKind::Reused,
                    format!(
                        "Also used by {} other item{}. If one site is breached, all of them are.",
                        shared - 1,
                        if shared == 2 { "" } else { "s" }
                    ),
                );
            }

            if entry.updated_at < stale_cutoff {
                let days = (now - entry.updated_at) / 86_400;
                push(
                    &mut issues,
                    IssueKind::Stale,
                    format!("Last changed {} months ago.", days / 30),
                );
            }
        }

        if let EntryKind::Password { url, totp, .. } = &entry.kind {
            let u = url.trim();
            if u.to_lowercase().starts_with("http://") {
                push(
                    &mut issues,
                    IssueKind::InsecureUrl,
                    "This site's address starts with http://, so anything you send it travels unprotected. Check for an https:// version."
                        .into(),
                );
            }
            if totp.is_empty() {
                push(
                    &mut issues,
                    IssueKind::NoTotp,
                    "If this site offers two-factor login, turning it on is the single biggest improvement you can make here."
                        .into(),
                );
            }
        }

        // A seed that cannot produce a code is worse than no seed: the user
        // believes they have a working second factor.
        if let Some(secret) = entry.totp_secret() {
            if let Err(e) = crate::totp::validate_totp_secret(secret) {
                push(&mut issues, IssueKind::BrokenTotp, e.to_string());
            }
        }
    }

    issues.sort_by(|a, b| {
        a.severity()
            .cmp(&b.severity())
            .then(a.title.to_lowercase().cmp(&b.title.to_lowercase()))
    });

    // Strength and reuse are only meaningful for logins; the other kinds hold
    // secrets that were issued, not chosen. Reporting the split stops the clean
    // verdict from implying more than was actually checked.
    let analysed = live.iter().filter(|e| password_of(e).is_some()).count();

    HealthReport {
        issues,
        examined: live.len(),
        analysed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KdfParams, MIN_M_COST_KIB};
    use crate::entry::Entry;
    use tempfile::tempdir;

    const PW: &str = "brisk-antler-vacuum-pillar-tundra-oxide-mellow";

    fn vault(dir: &tempfile::TempDir) -> Vault {
        Vault::create_with_kdf(
            dir.path().join("v.protector"),
            PW,
            "Test",
            KdfParams::with_costs(MIN_M_COST_KIB, 1, 1),
        )
        .unwrap()
    }

    fn login(title: &str, password: &str, url: &str, totp: &str) -> Entry {
        Entry::new(
            title,
            EntryKind::Password {
                username: "alice".into(),
                password: password.into(),
                url: url.into(),
                notes: String::new(),
                totp: totp.into(),
            },
        )
    }

    #[test]
    fn flags_weak_reused_insecure_and_missing_second_factor() {
        let dir = tempdir().unwrap();
        let mut v = vault(&dir);
        v.add_entry(login("Weak", "password1", "https://a.example", ""));
        v.add_entry(login("Shared A", "hunter2hunter2", "https://b.example", ""));
        v.add_entry(login("Shared B", "hunter2hunter2", "http://c.example", ""));

        let r = report(&v);
        assert_eq!(r.examined, 3);
        assert!(r.count(IssueKind::Weak) >= 1);
        assert_eq!(r.count(IssueKind::Reused), 2, "both sides of the reuse");
        assert_eq!(r.count(IssueKind::InsecureUrl), 1);
        assert_eq!(r.count(IssueKind::NoTotp), 3);
        assert!(r.count_severity(Severity::High) > 0);
    }

    #[test]
    fn a_strong_unique_login_with_totp_is_clean() {
        let dir = tempdir().unwrap();
        let mut v = vault(&dir);
        v.add_entry(login(
            "Good",
            "brisk-antler-vacuum-pillar-tundra-oxide",
            "https://good.example",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        ));
        let r = report(&v);
        assert!(r.is_clean(), "unexpected issues: {:?}", r.issues);
    }

    #[test]
    fn a_broken_totp_seed_is_reported() {
        let dir = tempdir().unwrap();
        let mut v = vault(&dir);
        // Short enough to be a truncated paste, stored, but it will never work.
        let mut e = login(
            "Half pasted",
            "brisk-antler-vacuum-pillar-tundra",
            "https://x.example",
            "",
        );
        if let EntryKind::Password { totp, .. } = &mut e.kind {
            *totp = "JBSWY3DP".into();
        }
        v.add_entry(e);

        let r = report(&v);
        assert_eq!(r.count(IssueKind::BrokenTotp), 1);
        assert_eq!(
            r.count(IssueKind::NoTotp),
            0,
            "it has a seed, just a bad one"
        );
    }

    #[test]
    fn stale_credentials_are_reported() {
        let dir = tempdir().unwrap();
        let mut v = vault(&dir);
        let id = v.add_entry(login(
            "Ancient",
            "brisk-antler-vacuum-pillar-tundra-oxide",
            "https://x.example",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        ));
        v.get_entry_mut(&id).unwrap().updated_at =
            Utc::now().timestamp() - (STALE_AFTER_DAYS + 30) * 86_400;

        let r = report(&v);
        assert_eq!(r.count(IssueKind::Stale), 1);
    }

    #[test]
    fn the_report_never_contains_the_password_itself() {
        let dir = tempdir().unwrap();
        let mut v = vault(&dir);
        v.add_entry(login("A", "reused-weak-pw", "http://a.example", ""));
        v.add_entry(login("B", "reused-weak-pw", "http://b.example", ""));

        let r = report(&v);
        assert!(!r.issues.is_empty());
        for issue in &r.issues {
            assert!(
                !issue.detail.contains("reused-weak-pw"),
                "detail leaked the password: {}",
                issue.detail
            );
        }
    }

    #[test]
    fn trashed_entries_are_not_audited() {
        let dir = tempdir().unwrap();
        let mut v = vault(&dir);
        let id = v.add_entry(login("Weak", "password1", "http://x.example", ""));
        assert!(!report(&v).is_clean());

        v.trash_entry(&id).unwrap();
        let r = report(&v);
        assert_eq!(r.examined, 0);
        assert!(r.is_clean());
    }

    #[test]
    fn non_password_entries_are_not_judged_on_strength() {
        let dir = tempdir().unwrap();
        let mut v = vault(&dir);
        v.add_entry(Entry::new(
            "Note",
            EntryKind::SecureNote { body: "abc".into() },
        ));
        assert!(report(&v).is_clean());
    }
}
