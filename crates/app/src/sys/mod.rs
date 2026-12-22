//! What the app asks of the operating system: the service's state, running
//! the start and stop commands, Start at login, opening a link in the
//! default browser, one app per user. Windows and macOS only.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(windows)]
pub use windows::*;

/// A failed `prepare` (macOS's first run): the window's words, and a line
/// for the log before them, when there is more to tell than the words say
/// (who owns the LaunchAgents folder and the agent's file, when a write
/// there was refused).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotPrepared {
    pub words: String,
    pub log: Option<String>,
}

impl From<String> for NotPrepared {
    fn from(words: String) -> Self {
        Self { words, log: None }
    }
}

impl From<&str> for NotPrepared {
    fn from(words: &str) -> Self {
        words.to_string().into()
    }
}

impl From<crate::agentfile::NotWritten> for NotPrepared {
    fn from(e: crate::agentfile::NotWritten) -> Self {
        // A log line that only repeats the words isn't logged twice.
        let log = (e.log != e.words).then_some(e.log);
        Self { words: e.words, log }
    }
}

/// Whether `url` may open in the default browser: web links only.
pub fn is_web_link(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://")) && !url.contains(char::is_whitespace)
}

/// The settings folder (`app.json`, the web view's working folder).
pub fn app_dir() -> std::path::PathBuf {
    app_dir_impl()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agentfile::NotWritten;

    /// A refused write of the agent's file: the words for the window, and
    /// the owners and modes for the log once. Any other failure: the words.
    #[test]
    fn a_failed_preparation_logs_what_the_words_leave_out_once() {
        let refused = NotWritten { words: "Your LaunchAgents folder ...".into(), log: "p: denied; folder ...".into() };
        assert_eq!(
            NotPrepared::from(refused),
            NotPrepared { words: "Your LaunchAgents folder ...".into(), log: Some("p: denied; folder ...".into()) }
        );
        let full = NotWritten { words: "p: No space left on device".into(), log: "p: No space left on device".into() };
        assert_eq!(NotPrepared::from(full).log, None);
        assert_eq!(
            NotPrepared::from("the template is missing"),
            NotPrepared::from(String::from("the template is missing"))
        );
        assert_eq!(NotPrepared::from("x").log, None);
    }
}
