//! The app's own settings, in its folder (`%LOCALAPPDATA%\6529 Validator`
//! on Windows, `~/Library/Application Support/6529 Validator` on macOS):
//! only whether it has already turned Start at login on once. After that
//! first time, Start at login is the holder's choice, kept by the system
//! (the Run value or the LaunchAgent), never turned back on by the app.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// `app.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Start at login was turned on by the app's first run.
    #[serde(default)]
    pub autostart_set_once: bool,
    /// The holder's Light or Dark, as the page's Settings last said it
    /// ("light", "dark"), for the app's own screens while the page is
    /// down; none to follow the system.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<String>,
}

/// `app.json` in `dir`.
pub fn file(dir: &Path) -> PathBuf {
    dir.join("app.json")
}

/// The settings, or the defaults when there are none (or they do not read).
pub fn load(dir: &Path) -> Settings {
    std::fs::read(file(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Writes the settings.
///
/// # Errors
///
/// The folder or the file could not be written.
pub fn save(dir: &Path, s: &Settings) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join("app.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(s).map_err(std::io::Error::other)?)?;
    std::fs::rename(tmp, file(dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_defaults() {
        let d = std::env::temp_dir().join(format!("validator-app-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(load(&d), Settings::default());
        save(&d, &Settings { autostart_set_once: true, theme: Some("light".into()) }).unwrap();
        assert!(load(&d).autostart_set_once);
        assert_eq!(load(&d).theme.as_deref(), Some("light"));
        std::fs::write(file(&d), b"not json").unwrap();
        assert_eq!(load(&d), Settings::default());
        std::fs::write(file(&d), b"{}").unwrap();
        assert_eq!(load(&d), Settings::default());
        let _ = std::fs::remove_dir_all(&d);
    }
}
