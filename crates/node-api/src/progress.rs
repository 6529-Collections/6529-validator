//! `run/progress.json`: where a running validator is in its start, what it
//! is doing now, how the run before it ended, and its last events in plain
//! words (B117). crates/validator's `progress.rs` writes it; the desktop app
//! (crates/app) and the page read it, so both say the same thing before the
//! page is up and while Tor and the Ethereum servers are not.
//!
//! The file holds no secret and no address of any kind: no IP, onion,
//! account, URL or server name. Servers are counted ("2 of 4 tried").
//! Every field a later release adds is optional, so an older reader still
//! parses it.

use serde::{Deserialize, Serialize};

/// The file's format.
pub const VERSION: u32 = 1;

/// The most events the file keeps, oldest first.
pub const MAX_EVENTS: usize = 40;

/// The longest event text, in characters.
pub const MAX_TEXT: usize = 200;

/// The whole file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    /// [`VERSION`].
    pub version: u32,
    /// The process that writes it.
    pub pid: u32,
    /// The release (`0.1.0-rc.7`).
    #[serde(default)]
    pub release: String,
    /// This program's software ID (P53 §7.5), `0x` and 64 hex digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
    /// Why this program counts as a development build, when it does
    /// ("release.json lists another binary": a mixed install).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub development: Option<String>,
    /// `RELEASE`, `DEVELOPMENT` or `MIXED` (a release's folder whose
    /// manifest doesn't vouch for this program): what the page and the app
    /// read in place of `development`'s words. Absent before rc.13.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_kind: Option<String>,
    /// When this run started.
    pub started_unix_ms: u64,
    /// When the file was last written.
    pub written_unix_ms: u64,
    /// Started by a service manager (the Windows service, systemd, launchd),
    /// which starts it again after a failure.
    #[serde(default)]
    pub under_service: bool,
    /// The steps, in the order this run takes them. A step this run skips
    /// (Tor off, no page) is not listed.
    #[serde(default)]
    pub steps: Vec<StepRow>,
    /// How many runs in a row before this one ended without a clean stop.
    #[serde(default)]
    pub restarts: u32,
    /// How the run just before this one ended, when it did not stop cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Ending>,
    /// This run's end, when it failed (the file stays for the next run and
    /// for the app).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<Ending>,
    /// The last [`MAX_EVENTS`] events, oldest first.
    #[serde(default)]
    pub events: Vec<Event>,
}

/// One step of the start.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepRow {
    /// `data`, `tor`, `peers`, `ethereum`, `page`; a reader shows `label`
    /// for one it does not know.
    pub step: String,
    /// The step in a list: "Connect to Tor".
    pub label: String,
    /// The step while it runs: "Connecting to Tor".
    pub doing: String,
    /// Where it is.
    pub state: StepState,
    /// When it began (running, done, failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_unix_ms: Option<u64>,
    /// How long it took (done).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub took_ms: Option<u64>,
    /// Its live measure, ready to show: "40%", "2 of 4 tried".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A step's state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepState {
    /// Not begun.
    #[default]
    Waiting,
    /// Under way.
    Running,
    /// Finished.
    Done,
    /// The run ended in this step with an error.
    Failed,
}

/// How a run ended.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ending {
    /// `failed` (it stopped with an error) or `unclean` (it was killed, or
    /// the computer lost power, with no word).
    pub ended: String,
    /// When.
    pub unix_ms: u64,
    /// The step it was in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    /// Why, in plain words: "No Ethereum server answered through Tor."
    pub text: String,
}

/// One event, in plain words.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// When.
    pub unix_ms: u64,
    /// `validator`, `tor`, `peers`, `ethereum`, `updates`.
    pub part: String,
    /// `info`, `warn`, `error`.
    pub level: String,
    /// At most [`MAX_TEXT`] characters.
    pub text: String,
}

/// [`Ending::ended`] of a run stopped on purpose (B145): Stop, an update,
/// the service manager, the computer shutting down. Such a run removes
/// `progress.json` and leaves [`Stopped`] in `run/stopped.json`, so the next
/// run says it was stopped and started again rather than looking like a
/// first start.
pub const ENDED_STOPPED: &str = "stopped";

/// `run/stopped.json`: when the run before stopped on purpose.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stopped {
    /// When.
    pub unix_ms: u64,
    /// Who stopped it, as words that follow "Stopped at 14:02 UTC", when
    /// known ("by Windows"); empty otherwise.
    #[serde(default)]
    pub text: String,
}

/// `run/stopped.json`, beside `progress` (`run/progress.json`).
pub fn stopped_path(progress: &std::path::Path) -> std::path::PathBuf {
    progress.with_file_name("stopped.json")
}

/// Records that the run stopped on purpose at `unix_ms` ([`Stopped`]).
pub fn write_stopped(progress: &std::path::Path, unix_ms: u64, text: &str) {
    let body = serde_json::to_string(&Stopped { unix_ms, text: text.to_string() }).unwrap_or_default();
    let _ = std::fs::write(stopped_path(progress), body);
}

impl Progress {
    /// The step that began last and still runs: what the validator is
    /// doing now.
    pub fn now_step(&self) -> Option<&StepRow> {
        self.steps.iter().filter(|s| s.state == StepState::Running).max_by_key(|s| s.since_unix_ms.unwrap_or(0))
    }

    /// The step `id`.
    pub fn step(&self, id: &str) -> Option<&StepRow> {
        self.steps.iter().find(|s| s.step == id)
    }
}

/// "41 s", "3 min", "1 h 5 min": a time on a screen.
pub fn elapsed_words(ms: u64) -> String {
    let s = ms / 1000;
    match s {
        0..=59 => format!("{s} s"),
        60..=3599 => format!("{} min", s / 60),
        _ => match (s / 3600, s % 3600 / 60) {
            (h, 0) => format!("{h} h"),
            (h, m) => format!("{h} h {m} min"),
        },
    }
}

/// The line both readers show for what the validator is doing now and for
/// how long: "Connecting to Tor: 3 min", "Asking Ethereum servers through
/// Tor: 2 of 4 tried, 1 min".
pub fn now_line(step: &StepRow, now_unix_ms: u64) -> String {
    let took = elapsed_words(now_unix_ms.saturating_sub(step.since_unix_ms.unwrap_or(now_unix_ms)));
    match &step.detail {
        Some(d) if !d.is_empty() => format!("{}: {d}, {took}", step.doing),
        _ => format!("{}: {took}", step.doing),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_the_now_line() {
        assert_eq!(elapsed_words(41_900), "41 s");
        assert_eq!(elapsed_words(180_000), "3 min");
        assert_eq!(elapsed_words(3_900_000), "1 h 5 min");
        assert_eq!(elapsed_words(7_200_000), "2 h");
        let tor = StepRow {
            step: "tor".into(),
            label: "Connect to Tor".into(),
            doing: "Connecting to Tor".into(),
            state: StepState::Running,
            since_unix_ms: Some(1_000),
            ..StepRow::default()
        };
        assert_eq!(now_line(&tor, 181_000), "Connecting to Tor: 3 min");
        let eth = StepRow {
            doing: "Asking Ethereum servers through Tor".into(),
            detail: Some("2 of 4 tried".into()),
            since_unix_ms: Some(2_000),
            ..tor.clone()
        };
        assert_eq!(now_line(&eth, 62_000), "Asking Ethereum servers through Tor: 2 of 4 tried, 1 min");
        let p = Progress { steps: vec![tor, eth], ..Progress::default() };
        assert_eq!(p.now_step().map(|s| s.since_unix_ms), Some(Some(2_000)), "the one that began last");
    }

    #[test]
    fn an_older_or_newer_file_still_parses() {
        let p: Progress = serde_json::from_str(
            r#"{"version":1,"pid":7,"started_unix_ms":1,"written_unix_ms":2,"steps":[{"step":"x","label":"A new step","doing":"Doing it","state":"running","since_unix_ms":1,"new_field":3}],"later":true}"#,
        )
        .unwrap();
        assert_eq!(p.steps[0].label, "A new step");
        assert!(p.events.is_empty() && p.previous.is_none());
    }
}
