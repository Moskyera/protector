//! Owner-only file permissions on Windows.
//!
//! Every permission call in [`crate::atomic_fs`] used to be `#[cfg(unix)]`, so on
//! Windows a vault simply inherited whatever ACL its parent directory had,
//! typically `Users: Read` under a shared or relocated profile folder. There is no
//! Windows equivalent of `chmod 0600`; the file has to be given an explicit DACL.
//!
//! What this does, per object:
//! 1. Look up the current process user's SID.
//! 2. Build a one-entry ACL: that SID, full control, no inheritance.
//! 3. Apply it with `PROTECTED_DACL_SECURITY_INFORMATION`, which detaches the
//!    object from its parent's inheritable ACEs instead of merging with them.
//!
//! Best-effort by design: on a filesystem without ACL support (FAT32, some network
//! shares) this fails, and failing to *tighten* permissions must not stop a user
//! from saving their vault. Callers ignore the error; [`describe`] exists so the
//! UI can tell the user what actually happened.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS,
    SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE,
    PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// `FILE_ALL_ACCESS`. The full standard + specific rights for a file object.
const FILE_ALL_ACCESS: u32 = 0x001F_01FF;

/// Owned process-token handle.
struct TokenHandle(HANDLE);

impl Drop for TokenHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

/// Owned `TOKEN_USER` buffer; the SID inside it points into this allocation.
pub(crate) struct TokenUserBuf(Vec<u8>);

impl TokenUserBuf {
    pub(crate) fn sid(&self) -> *mut c_void {
        // SAFETY: the buffer was filled by GetTokenInformation(TokenUser), so it
        // starts with a TOKEN_USER whose User.Sid points inside this allocation.
        unsafe { (*(self.0.as_ptr() as *const TOKEN_USER)).User.Sid }
    }
}

pub(crate) fn current_user_sid() -> std::io::Result<TokenUserBuf> {
    unsafe {
        let mut raw: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let token = TokenHandle(raw);

        // First call sizes the buffer; it is expected to fail.
        let mut needed: u32 = 0;
        GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            return Err(std::io::Error::last_os_error());
        }

        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(TokenUserBuf(buf))
    }
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Replace `path`'s DACL with a single full-control entry for the current user,
/// and stop it inheriting anything from its parent.
///
/// Works for both files and directories.
pub fn restrict_to_current_user(path: &Path) -> std::io::Result<()> {
    let user = current_user_sid()?;

    let access = EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_ALL_ACCESS,
        grfAccessMode: SET_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: user.sid() as *mut u16,
        },
    };

    unsafe {
        let mut acl: *mut ACL = ptr::null_mut();
        let status = SetEntriesInAclW(1, &access, ptr::null_mut(), &mut acl);
        if status != ERROR_SUCCESS {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }

        let mut wide_path = wide(path);
        let status = SetNamedSecurityInfoW(
            wide_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            // PROTECTED_* is the part that matters: without it the explicit ACE
            // is merged with the parent's inheritable ACEs rather than replacing
            // them, and "Users: Read" survives.
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(), // owner unchanged
            ptr::null_mut(), // group unchanged
            acl,
            ptr::null_mut(), // SACL unchanged
        );

        if !acl.is_null() {
            LocalFree(acl as *mut c_void);
        }

        if status != ERROR_SUCCESS {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
    }

    Ok(())
}

/// One-line description of the outcome, for the UI and `protector info`.
pub fn describe(path: &Path) -> String {
    match restrict_to_current_user(path) {
        Ok(()) => "owner-only (explicit DACL, inheritance disabled)".into(),
        Err(e) => format!("could not restrict permissions: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::tempdir;

    #[test]
    fn restricting_a_file_removes_inherited_entries() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.protector");
        std::fs::write(&path, b"ciphertext").unwrap();

        restrict_to_current_user(&path).unwrap();

        // icacls is the ground truth here, reimplementing the read path in the
        // test would just re-assert our own assumptions.
        let out = Command::new("icacls").arg(&path).output().unwrap();
        let acl = String::from_utf8_lossy(&out.stdout);

        assert!(
            !acl.contains("(I)"),
            "inherited ACEs must be gone, got:\n{acl}"
        );
        let username = std::env::var("USERNAME").unwrap_or_default();
        assert!(
            username.is_empty() || acl.contains(&username),
            "current user should hold an explicit ACE, got:\n{acl}"
        );
        // The file must still be readable by us afterwards.
        assert_eq!(std::fs::read(&path).unwrap(), b"ciphertext");
    }

    #[test]
    fn restricting_a_directory_works_and_keeps_it_usable() {
        let dir = tempdir().unwrap();
        let sub = dir.path().join("protector");
        std::fs::create_dir(&sub).unwrap();

        restrict_to_current_user(&sub).unwrap();

        let inner = sub.join("vault.protector");
        std::fs::write(&inner, b"x").unwrap();
        assert_eq!(std::fs::read(&inner).unwrap(), b"x");
    }
}
