//! Clipboard write + timed clear (only if content unchanged).
//!
//! Three things matter here beyond the timer:
//!
//! 1. **Clipboard history.** On Windows, a plain `set_text` opts *into* Clipboard
//!    History and Cloud Clipboard, which persist the secret past our timer and, with
//!    roaming enabled, off the machine entirely. We set the exclusion formats so the
//!    OS never records the copy. arboard exposes no equivalent on Linux/macOS, so
//!    there the timed clear is all we have: see `README` security notes.
//! 2. **What we retain.** We never keep the copied secret in order to recognise it
//!    later; a SHA-256 fingerprint answers "is the clipboard still ours?" just as
//!    well without a second plaintext copy living in the heap for 45 seconds.
//! 3. **Exit.** `Drop` flushes, so closing the window mid-window does not leave the
//!    secret on the clipboard forever.

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// SHA-256 of the text we put on the clipboard. Not the text itself.
type Fingerprint = [u8; 32];

fn fingerprint(text: &str) -> Fingerprint {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hasher.finalize().into()
}

struct ClipboardWatch {
    fingerprint: Fingerprint,
    set_at: Instant,
    clear_after: Duration,
}

impl Drop for ClipboardWatch {
    fn drop(&mut self) {
        self.fingerprint.zeroize();
    }
}

pub struct ClipboardService {
    watch: Option<ClipboardWatch>,
    clear_secs: u64,
}

impl Default for ClipboardService {
    fn default() -> Self {
        Self {
            watch: None,
            clear_secs: 45,
        }
    }
}

impl Drop for ClipboardService {
    fn drop(&mut self) {
        // Closing the app inside the auto-clear window must not strand the secret.
        self.flush_if_ours();
    }
}

impl ClipboardService {
    pub fn set_clear_secs(&mut self, secs: u64) {
        self.clear_secs = secs.max(5);
    }

    pub fn copy(&mut self, text: &str) -> Result<u64, String> {
        let mut cb =
            arboard::Clipboard::new().map_err(|e| format!("Clipboard unavailable: {e}"))?;

        #[cfg(windows)]
        {
            use arboard::SetExtWindows;
            // Keeps the secret out of Clipboard History (Win+V) and Cloud Clipboard.
            cb.set()
                .exclude_from_history()
                .exclude_from_cloud()
                .text(text.to_string())
                .map_err(|e| format!("Clipboard error: {e}"))?;
        }
        #[cfg(not(windows))]
        {
            cb.set_text(text.to_string())
                .map_err(|e| format!("Clipboard error: {e}"))?;
        }

        let secs = self.clear_secs;
        self.watch = Some(ClipboardWatch {
            fingerprint: fingerprint(text),
            set_at: Instant::now(),
            clear_after: Duration::from_secs(secs),
        });
        Ok(secs)
    }

    pub fn tick(&mut self) -> Option<&'static str> {
        let watch = self.watch.as_ref()?;
        if watch.set_at.elapsed() < watch.clear_after {
            return None;
        }
        let ours = watch.fingerprint;
        self.watch = None;

        let Ok(mut cb) = arboard::Clipboard::new() else {
            return None;
        };
        match cb.get_text() {
            Ok(cur) if fingerprint(&cur) == ours => {
                let _ = cb.clear();
                Some("Clipboard cleared.")
            }
            _ => Some("Clipboard auto-clear skipped (content changed)."),
        }
    }

    pub fn remaining_secs(&self) -> Option<u64> {
        self.watch.as_ref().map(|w| {
            let elapsed = w.set_at.elapsed();
            if elapsed >= w.clear_after {
                0
            } else {
                (w.clear_after - elapsed).as_secs() + 1
            }
        })
    }

    /// Clear the clipboard if it still holds what we put there.
    pub fn flush_if_ours(&mut self) {
        let Some(watch) = self.watch.take() else {
            return;
        };
        let Ok(mut cb) = arboard::Clipboard::new() else {
            return;
        };
        if let Ok(cur) = cb.get_text() {
            if fingerprint(&cur) == watch.fingerprint {
                let _ = cb.clear();
            }
        }
    }

    pub fn is_active(&self) -> bool {
        self.watch.is_some()
    }
}
