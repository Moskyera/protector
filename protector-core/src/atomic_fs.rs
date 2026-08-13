//! Durable, permission-aware filesystem helpers for vault I/O.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::{ProtectorError, Result};

/// Restrict `path` to its owner: mode `0700`/`0600` on Unix, an explicit
/// owner-only DACL on Windows.
///
/// Best-effort. A filesystem that cannot express this (FAT32, some network
/// shares) must not stop the user saving their vault. Use
/// [`permission_summary`] to report what actually took effect.
fn restrict_to_owner(path: &Path, dir: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if dir { 0o700 } else { 0o600 };
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(windows)]
    {
        let _ = dir; // same explicit DACL either way
        let _ = crate::win_acl::restrict_to_current_user(path);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, dir);
    }
}

/// How owner-only permissions are enforced on this platform, for the UI.
pub fn permission_summary() -> &'static str {
    #[cfg(unix)]
    {
        "Unix mode 0600 (files) / 0700 (directory)"
    }
    #[cfg(windows)]
    {
        "Windows owner-only DACL, inheritance disabled"
    }
    #[cfg(not(any(unix, windows)))]
    {
        "not enforced on this platform"
    }
}

/// Create a directory tree, restricting the leaf to its owner **only if we
/// created it**.
///
/// A vault may legitimately live in a directory the user already owns and shares
/// for other reasons: `Documents`, a synced folder, a USB stick. Replacing that
/// directory's ACL because a vault happened to be saved into it would be a
/// surprising and destructive side effect. We harden what we create; we do not
/// re-permission the user's filesystem.
pub fn create_dir_secure(path: &Path) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(path)?;
    restrict_to_owner(path, true);
    Ok(())
}

/// Write `data` to `path` without destroying the only good copy on failure.
///
/// Strategy: write sibling `.tmp` (mode 0600 on Unix) → rename existing to `.bak`
/// → rename `.tmp` to final → remove `.bak`. On failure, restore `.bak` if present.
pub fn atomic_write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = sibling_suffix(path, ".tmp");
    let bak = sibling_suffix(path, ".bak");

    write_private_file(&tmp, data)?;

    if path.exists() {
        let _ = fs::remove_file(&bak);
        fs::rename(path, &bak).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            ProtectorError::Io(e)
        })?;
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::rename(&bak, path);
            let _ = fs::remove_file(&tmp);
            return Err(ProtectorError::Io(e));
        }
        let _ = fs::remove_file(&bak);
    } else if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(ProtectorError::Io(e));
    }

    restrict_to_owner(path, false);
    Ok(())
}

/// True when both paths resolve to the same existing file.
///
/// Resolves symlinks and `..` components. If either path cannot be canonicalized
/// (typically because it does not exist yet. The harmless case) this falls back
/// to a literal comparison.
pub fn is_same_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// Copy a file and best-effort set owner-only permissions on the destination.
///
/// Refuses a same-file copy: `fs::copy` truncates the destination before reading
/// the source, so copying a vault onto itself would destroy it.
pub fn copy_private(src: &Path, dest: &Path) -> Result<()> {
    if is_same_file(src, dest) {
        return Err(ProtectorError::ExportRefused(format!(
            "source and destination are the same file: {}",
            src.display()
        )));
    }
    fs::copy(src, dest)?;
    restrict_to_owner(dest, false);
    Ok(())
}

/// Create a brand-new owner-only file. Fails if it already exists.
///
/// Used for key files, where clobbering an existing one would destroy the only
/// copy of a factor the vault cannot be opened without.
pub fn write_new_private(path: &Path, data: &[u8]) -> Result<()> {
    if path.exists() {
        return Err(ProtectorError::ExportRefused(format!(
            "file already exists: {}",
            path.display()
        )));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            create_dir_secure(parent)?;
        }
    }
    write_private_file(path, data)?;
    restrict_to_owner(path, false);
    Ok(())
}

fn sibling_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut t = path.as_os_str().to_os_string();
    t.push(suffix);
    PathBuf::from(t)
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
        f.sync_all()?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        // Windows cannot express the DACL at creation time through `std`, so the
        // file is created empty, locked down, and only then written. The exposure
        // window holds no ciphertext.
        let mut f = fs::File::create(path)?;
        restrict_to_owner(path, false);
        f.write_all(data)?;
        f.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn copy_onto_self_is_refused_and_nondestructive() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("vault.protector");
        fs::write(&src, b"important ciphertext").unwrap();

        let err = copy_private(&src, &src).unwrap_err();
        assert!(matches!(err, ProtectorError::ExportRefused(_)));
        assert_eq!(fs::read(&src).unwrap(), b"important ciphertext");
    }

    #[test]
    fn copy_onto_self_via_indirect_path_is_refused() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("vault.protector");
        fs::write(&src, b"important ciphertext").unwrap();
        // Same file reached through a `.` component: canonicalization must catch it.
        let indirect = dir.path().join(".").join("vault.protector");

        assert!(copy_private(&src, &indirect).is_err());
        assert_eq!(fs::read(&src).unwrap(), b"important ciphertext");
    }

    #[test]
    #[cfg(windows)]
    fn atomically_written_files_get_an_owner_only_dacl() {
        // End-to-end: the hardening must reach the file the vault actually
        // writes, not just the win_acl unit test's own scratch file.
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.protector");

        atomic_write_private(&path, b"ciphertext").unwrap();
        atomic_write_private(&path, b"ciphertext v2").unwrap(); // exercise the rename path

        let out = std::process::Command::new("icacls")
            .arg(&path)
            .output()
            .unwrap();
        let acl = String::from_utf8_lossy(&out.stdout);
        assert!(
            !acl.contains("(I)"),
            "vault file must not inherit parent ACEs, got:\n{acl}"
        );
        assert_eq!(fs::read(&path).unwrap(), b"ciphertext v2");
    }

    #[test]
    #[cfg(unix)]
    fn atomically_written_files_are_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.protector");
        atomic_write_private(&path, b"ciphertext").unwrap();
        atomic_write_private(&path, b"ciphertext v2").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "got {mode:o}");
    }

    #[test]
    fn copy_to_distinct_destination_still_works() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("vault.protector");
        let dest = dir.path().join("backup.protector");
        fs::write(&src, b"important ciphertext").unwrap();

        copy_private(&src, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"important ciphertext");
    }
}
