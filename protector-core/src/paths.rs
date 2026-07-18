//! Cross-platform default paths for vault storage.
//!
//! | Platform | Default vault directory |
//! |----------|-------------------------|
//! | Linux    | `$XDG_DATA_HOME/protector` or `~/.local/share/protector` |
//! | macOS    | `~/Library/Application Support/Protector` |
//! | Windows  | `%USERPROFILE%\Protector` |

use std::path::PathBuf;

use crate::crypto::FILE_EXTENSION;

/// Directory where the user is encouraged to store vault files.
pub fn default_vault_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(|h| PathBuf::from(h).join("Protector"))
    }

    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| {
            PathBuf::from(h)
                .join("Library")
                .join("Application Support")
                .join("Protector")
        })
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return Some(PathBuf::from(xdg).join("protector"));
            }
        }
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share/protector"))
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", unix)))]
    {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("protector"))
    }
}

/// Default full path to `vault.protector` under [`default_vault_dir`].
pub fn default_vault_path() -> PathBuf {
    default_vault_dir()
        .map(|d| d.join(format!("vault.{FILE_EXTENSION}")))
        .unwrap_or_else(|| PathBuf::from(format!("vault.{FILE_EXTENSION}")))
}

/// User config directory (for future settings files, not secrets).
pub fn default_config_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .map(|p| PathBuf::from(p).join("Protector"))
            .or_else(default_vault_dir)
    }

    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| {
            PathBuf::from(h)
                .join("Library")
                .join("Preferences")
                .join("Protector")
        })
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return Some(PathBuf::from(xdg).join("protector"));
            }
        }
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/protector"))
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", unix)))]
    {
        default_vault_dir()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_path_ends_with_extension() {
        let p = default_vault_path();
        assert!(p
            .to_string_lossy()
            .ends_with(&format!("vault.{FILE_EXTENSION}")));
    }
}
