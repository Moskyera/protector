//! Keep the window out of screen captures, on Windows.
//!
//! `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` makes the desktop
//! compositor render the window as solid black to anything that captures the
//! screen: Teams and Zoom shares, OBS, remote-support sessions, PrintScreen,
//! and Windows Recall. The window looks normal to the person in front of it.
//!
//! # This is not a security boundary and Microsoft says so
//!
//! The API reference states there is no guarantee, and it is trivially defeated
//! by anything running inside this process or with a debugger on it. What it
//! stops is the boring, common accident: a revealed password or a live
//! two-factor code appearing in a meeting recording or a Recall snapshot. That
//! class of exposure is far more likely in practice than a targeted attack.
//!
//! There is no equivalent on Linux. X11 lets any client read any window, so the
//! concept does not exist there; Wayland isolates clients and routes capture
//! through a portal with user consent, which is a different and better model,
//! but offers no per-window opt-out. Documented in SECURITY.md.

/// Applied once, on the first frame, because the window does not exist before then.
#[derive(Default)]
pub struct CaptureGuard {
    attempted: bool,
    pub outcome: Option<&'static str>,
}

impl CaptureGuard {
    /// Best-effort. Failure changes nothing except the reported outcome.
    pub fn apply_once(&mut self, _frame: &eframe::Frame) {
        if self.attempted {
            return;
        }
        self.attempted = true;
        self.outcome = Some(imp::exclude_from_capture(_frame));
    }
}

#[cfg(windows)]
mod imp {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    // Win32 constant: excluded from capture entirely, rather than merely
    // WDA_MONITOR which only blocks some paths.
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;

    pub(super) fn exclude_from_capture(frame: &eframe::Frame) -> &'static str {
        let Ok(handle) = frame.window_handle() else {
            return "screen-capture exclusion unavailable (no window handle)";
        };
        let RawWindowHandle::Win32(win32) = handle.as_ref() else {
            return "screen-capture exclusion unavailable (not a Win32 window)";
        };

        // SAFETY: hwnd comes from the live window we are rendering into.
        let ok = unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::SetWindowDisplayAffinity(
                win32.hwnd.get() as *mut core::ffi::c_void,
                WDA_EXCLUDEFROMCAPTURE,
            )
        };

        if ok != 0 {
            "hidden from screen capture and Windows Recall"
        } else {
            "screen-capture exclusion refused by the system"
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub(super) fn exclude_from_capture(_frame: &eframe::Frame) -> &'static str {
        "screen-capture exclusion is not available on this platform"
    }
}
