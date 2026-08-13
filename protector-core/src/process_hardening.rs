//! Deny the easy readers of this process's memory.
//!
//! Every zeroize call, every locked page and every careful `Drop` in this crate
//! is defence in depth *behind* one question: can another process running as the
//! same user simply read our heap? On a default Windows or Linux desktop the
//! answer is yes, and no amount of wiping freed buffers helps, because the
//! attacker reads the live plaintext rather than the leftovers.
//!
//! This is the control KeePassXC applies in `Bootstrap::createWindowsDACL` and
//! Bitwarden applies via `secmem_proc::harden_process`. Protector already had
//! the machinery to do it: [`crate::win_acl`] builds an owner-only DACL for
//! files, and the same call with `SE_KERNEL_OBJECT` applies one to the process.
//!
//! # What this stops, and what it does not
//!
//! Stops: a same-user, non-elevated process calling `OpenProcess` with
//! `PROCESS_VM_READ` and scraping the unlocked vault, and a same-user debugger
//! attaching on Linux. This is the realistic, non-targeted attack.
//!
//! Does **not** stop: an administrator or root. `SeDebugPrivilege` re-opens the
//! process regardless of its DACL, and root ignores `PR_SET_DUMPABLE`. Nor does
//! it stop anything once an attacker has code running *inside* this process.
//! Hibernation still writes all of RAM to disk. These are not fixable in user
//! space and are documented as such in SECURITY.md.
//!
//! Best-effort throughout: a failure here must never stop someone opening their
//! vault, so every path reports rather than aborts.

/// Outcome of hardening, for logging and for the security summary in the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hardening {
    /// Every control this platform offers was applied.
    Applied(&'static str),
    /// Nothing went wrong, but this platform offers nothing to apply.
    Unsupported,
    /// A control failed. The process still runs, with less protection.
    Failed(String),
}

impl Hardening {
    pub fn describe(&self) -> String {
        match self {
            Self::Applied(what) => format!("process hardened: {what}"),
            Self::Unsupported => "process hardening unavailable on this platform".into(),
            Self::Failed(e) => format!("process hardening failed: {e}"),
        }
    }
}

/// Apply every available process-level protection. Call once, at startup,
/// before any secret is loaded.
pub fn harden() -> Hardening {
    imp::harden()
}

#[cfg(windows)]
mod imp {
    use super::Hardening;
    use std::ffi::c_void;
    use std::ptr;

    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{
        SetEntriesInAclW, SetSecurityInfo, EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS,
        SE_KERNEL_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // The rights we keep for ourselves. Deliberately NOT included:
    //   PROCESS_VM_READ       - reading our heap
    //   PROCESS_VM_WRITE      - patching our code or data
    //   PROCESS_VM_OPERATION  - changing our page protection
    //   PROCESS_DUP_HANDLE    - stealing our handles
    //   PROCESS_CREATE_THREAD - injecting a thread
    //
    // PROCESS_QUERY_INFORMATION is kept, and that is a deliberate call. Without
    // it `taskkill /F` and PowerShell's Stop-Process both fail with access
    // denied, because they open with TERMINATE|QUERY_INFORMATION rather than the
    // limited variant. A vault the user cannot close when it hangs is a real
    // problem, and this right does not reopen the one that matters: reading
    // another process's memory strictly requires PROCESS_VM_READ, which stays
    // denied. Verified by a test that probes both masks.
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const KEPT_RIGHTS: u32 = SYNCHRONIZE
        | PROCESS_QUERY_INFORMATION
        | PROCESS_QUERY_LIMITED_INFORMATION
        | PROCESS_TERMINATE;

    pub(super) fn harden() -> Hardening {
        let user = match crate::win_acl::current_user_sid() {
            Ok(u) => u,
            Err(e) => return Hardening::Failed(format!("could not read process token: {e}")),
        };

        let access = EXPLICIT_ACCESS_W {
            grfAccessPermissions: KEPT_RIGHTS,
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
                return Hardening::Failed(format!("SetEntriesInAclW failed: {status}"));
            }

            // PROTECTED_* detaches from inherited ACEs rather than merging, which
            // is what stops a permissive parent from granting VM_READ back.
            let status = SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                acl,
                ptr::null_mut(),
            );

            if !acl.is_null() {
                LocalFree(acl as *mut c_void);
            }

            if status != ERROR_SUCCESS {
                return Hardening::Failed(format!("SetSecurityInfo failed: {status}"));
            }
        }

        Hardening::Applied("same-user memory reads and handle duplication denied")
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::Hardening;

    pub(super) fn harden() -> Hardening {
        let mut applied = Vec::new();

        // PR_SET_DUMPABLE 0 does two jobs: no core dump, and the ptrace access
        // check reads the same flag, so a same-user debugger can no longer
        // attach either.
        const PR_SET_DUMPABLE: i32 = 4;
        // SAFETY: prctl with a constant option and no pointer arguments.
        if unsafe { libc::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0 {
            applied.push("core dumps and same-user ptrace denied");
        } else {
            return Hardening::Failed(format!(
                "prctl(PR_SET_DUMPABLE): {}",
                std::io::Error::last_os_error()
            ));
        }

        // Belt and braces: even with PR_SET_DUMPABLE cleared, a zero core limit
        // means a misconfigured pipe handler cannot receive anything either.
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: RLIMIT_CORE with a valid, fully initialised rlimit.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } == 0 {
            applied.push("core size limited to zero");
        }

        Hardening::Applied(Box::leak(applied.join(", ").into_boxed_str()))
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use super::Hardening;

    pub(super) fn harden() -> Hardening {
        Hardening::Unsupported
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardening_reports_a_definite_outcome_and_does_not_break_the_process() {
        let outcome = harden();
        // Whatever happens, the process must keep working: this runs before any
        // vault is opened, and a failure here must never block a user.
        assert!(!outcome.describe().is_empty());

        // Applying twice must be safe; the GUI and CLI both call it at startup
        // and a future change could call it again.
        let again = harden();
        assert!(!again.describe().is_empty());

        if cfg!(any(windows, target_os = "linux")) {
            assert_ne!(
                outcome,
                Hardening::Unsupported,
                "both supported platforms should attempt hardening"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn hardening_denies_memory_access_but_still_allows_the_user_to_end_the_process() {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{GetCurrentProcessId, OpenProcess};

        assert!(matches!(harden(), Hardening::Applied(_)));

        let granted = |mask: u32| -> bool {
            // SAFETY: OpenProcess against our own pid; any handle is closed.
            let h = unsafe { OpenProcess(mask, 0, GetCurrentProcessId()) };
            if h.is_null() {
                false
            } else {
                unsafe { CloseHandle(h) };
                true
            }
        };

        // The whole point: a scraper cannot read or patch us.
        for (name, mask) in [
            ("PROCESS_VM_READ", 0x0010u32),
            ("PROCESS_VM_WRITE", 0x0020),
            ("PROCESS_VM_OPERATION", 0x0008),
            ("PROCESS_DUP_HANDLE", 0x0040),
            ("PROCESS_CREATE_THREAD", 0x0002),
            ("PROCESS_ALL_ACCESS", 0x001F_0FFF),
        ] {
            assert!(!granted(mask), "{name} was still granted after hardening");
        }

        // ...but the user is not locked out of their own task manager. This is
        // the mask taskkill /F and Stop-Process actually request.
        assert!(
            granted(0x0001 | 0x0400),
            "TERMINATE|QUERY_INFORMATION must stay granted, or a hung vault \
             cannot be closed"
        );
    }
}
