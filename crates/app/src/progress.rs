//! The validator's `run/progress.json` as the app reads it (node-api's
//! `progress`, written by crates/validator's `progress.rs`; B117): its start
//! step by step, what it does now, how the run before it ended, and its last
//! events. The app reads it every few seconds while the page does not
//! answer, and shows it on its Starting, stuck and not-answering screens.
//!
//! The structs mirror node-api's (a test reads node-api's own output with
//! them), so the app keeps its small dependency graph. Every field is
//! optional: a newer or older validator's file still reads.

use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// `<data>/run/progress.json`.
pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join("run").join("progress.json")
}

/// The file.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Progress {
    /// The validator's process.
    pub pid: u32,
    /// The release (`0.1.0-rc.7`).
    pub release: String,
    /// This program's software ID.
    pub software_id: Option<String>,
    /// Why it counts as a development build, when it does.
    pub development: Option<String>,
    /// When this run started.
    pub started_unix_ms: u64,
    /// When the file was last written.
    pub written_unix_ms: u64,
    /// Started by the service manager, which starts it again after a
    /// failure.
    pub under_service: bool,
    /// The steps, in the run's order.
    pub steps: Vec<Step>,
    /// Runs in a row before this one that ended without a clean stop.
    pub restarts: u32,
    /// How the run before this one ended.
    pub previous: Option<Ending>,
    /// This run's end, when it failed.
    pub failed: Option<Ending>,
    /// The last events, oldest first.
    pub events: Vec<Event>,
}

/// A step.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Step {
    /// `data`, `tor`, `peers`, `ethereum`, `page`, or one a later release adds.
    pub step: String,
    /// "Connect to Tor".
    pub label: String,
    /// "Connecting to Tor".
    pub doing: String,
    /// `waiting`, `running`, `done`, `failed`.
    pub state: String,
    /// When it began.
    pub since_unix_ms: Option<u64>,
    /// How long it took.
    pub took_ms: Option<u64>,
    /// Its live measure: "40%", "2 of 4 tried".
    pub detail: Option<String>,
}

/// How a run ended.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Ending {
    /// `failed`, `unclean`, or `stopped` (a stop on purpose: its text names
    /// who stopped it, "by Windows", or is empty).
    pub ended: String,
    /// When.
    pub unix_ms: u64,
    /// The step it was in.
    pub step: Option<String>,
    /// Why, in plain words.
    pub text: String,
}

/// An event.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Event {
    /// When.
    pub unix_ms: u64,
    /// `validator`, `tor`, `peers`, `ethereum`, `updates`.
    pub part: String,
    /// `info`, `warn`, `error`.
    pub level: String,
    /// The words.
    pub text: String,
}

/// Reads the file; none when it is missing, unreadable or not one.
pub fn read(data_dir: &Path) -> Option<Progress> {
    let text = std::fs::read_to_string(path(data_dir)).ok()?;
    serde_json::from_str(&text).ok()
}

/// How long a step may run before the app says it is taking too long and
/// offers Restart. Tor and the Ethereum servers get the most: over Tor a
/// server may take a minute to answer, and the data source asks several.
pub fn patience(step: &str) -> Duration {
    Duration::from_secs(match step {
        "data" => 120,
        "page" => 60,
        _ => 300,
    })
}

impl Progress {
    /// The step under way that began last: what it does now.
    pub fn now_step(&self) -> Option<&Step> {
        self.steps.iter().filter(|s| s.state == "running").max_by_key(|s| s.since_unix_ms.unwrap_or(0))
    }

    /// Whether the page is up (its step is done).
    pub fn page_up(&self) -> bool {
        self.steps.iter().any(|s| s.step == "page" && s.state == "done")
    }

    /// The step that has run longer than its [`patience`], the one that
    /// began first when there are several (Tor, before the servers asked
    /// through it).
    pub fn stuck(&self, now_unix_ms: u64) -> Option<&Step> {
        self.steps
            .iter()
            .filter(|s| s.state == "running")
            .filter(|s| {
                let ran = now_unix_ms.saturating_sub(s.since_unix_ms.unwrap_or(now_unix_ms));
                Duration::from_millis(ran) > patience(&s.step)
            })
            .min_by_key(|s| s.since_unix_ms.unwrap_or(u64::MAX))
    }

    /// The step `id`.
    pub fn step(&self, id: &str) -> Option<&Step> {
        self.steps.iter().find(|s| s.step == id)
    }
}

/// "41 s", "3 min", "1 h 5 min" (node-api's `elapsed_words`; the screens'
/// script counts the same way).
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

/// "1st", "2nd", "3rd", "4th", ... "11th", "12th", "13th", "21st".
pub fn ordinal(n: u32) -> String {
    let suffix = match (n % 10, n % 100) {
        (_, 11..=13) => "th",
        (1, _) => "st",
        (2, _) => "nd",
        (3, _) => "rd",
        _ => "th",
    };
    format!("{n}{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::progress as np;

    fn row(step: &str, state: np::StepState, since: Option<u64>) -> np::StepRow {
        np::StepRow {
            step: step.into(),
            label: format!("{step} label"),
            doing: format!("{step} doing"),
            state,
            since_unix_ms: since,
            ..np::StepRow::default()
        }
    }

    /// The validator's own structs, serialized as it writes them, read
    /// with the app's.
    #[test]
    fn the_validators_file_reads_here() {
        let written = np::Progress {
            version: np::VERSION,
            pid: 9,
            release: "0.1.0-rc.7".into(),
            software_id: Some("0x12ab".into()),
            development: Some("release.json lists another binary".into()),
            build_kind: Some("MIXED".into()),
            started_unix_ms: 1_000,
            written_unix_ms: 2_000,
            under_service: true,
            steps: vec![
                np::StepRow { took_ms: Some(800), ..row("data", np::StepState::Done, Some(1_000)) },
                np::StepRow { detail: Some("40%".into()), ..row("tor", np::StepState::Running, Some(1_100)) },
                row("ethereum", np::StepState::Running, Some(1_900)),
                row("page", np::StepState::Waiting, None),
            ],
            restarts: 2,
            previous: Some(np::Ending {
                ended: "failed".into(),
                unix_ms: 500,
                step: Some("ethereum".into()),
                text: "No Ethereum server answered through Tor.".into(),
            }),
            failed: None,
            events: vec![np::Event {
                unix_ms: 1_000,
                part: "validator".into(),
                level: "info".into(),
                text: "Started again.".into(),
            }],
        };
        let p: Progress = serde_json::from_str(&serde_json::to_string_pretty(&written).unwrap()).unwrap();
        assert_eq!(p.pid, 9);
        assert_eq!(
            (p.software_id.as_deref(), p.development.as_deref()),
            (Some("0x12ab"), Some("release.json lists another binary"))
        );
        assert!(p.under_service);
        assert_eq!(p.steps.len(), 4);
        assert_eq!(p.steps[1].detail.as_deref(), Some("40%"));
        assert_eq!(p.steps[0].took_ms, Some(800));
        assert_eq!(p.now_step().unwrap().step, "ethereum");
        assert_eq!(p.previous.as_ref().unwrap().text, "No Ethereum server answered through Tor.");
        assert_eq!(p.events[0].text, "Started again.");
        assert!(!p.page_up());
        // The app counts time as node-api does.
        for ms in [0, 41_900, 60_000, 180_000, 3_900_000, 7_200_000] {
            assert_eq!(elapsed_words(ms), np::elapsed_words(ms));
        }
    }

    #[test]
    fn a_step_past_its_patience_is_stuck() {
        let p = Progress {
            steps: vec![
                Step { step: "data".into(), state: "done".into(), since_unix_ms: Some(0), ..Step::default() },
                Step { step: "tor".into(), state: "running".into(), since_unix_ms: Some(1_000), ..Step::default() },
                Step {
                    step: "ethereum".into(),
                    state: "running".into(),
                    since_unix_ms: Some(2_000),
                    ..Step::default()
                },
                Step { step: "page".into(), state: "waiting".into(), ..Step::default() },
            ],
            ..Progress::default()
        };
        assert!(p.stuck(200_000).is_none(), "Tor and the servers may take minutes");
        assert_eq!(p.stuck(302_000).unwrap().step, "tor", "Tor first: the servers are asked through it");
        let data = Progress {
            steps: vec![Step {
                step: "data".into(),
                state: "running".into(),
                since_unix_ms: Some(0),
                ..Step::default()
            }],
            ..Progress::default()
        };
        assert!(data.stuck(119_000).is_none());
        assert_eq!(data.stuck(121_000).unwrap().step, "data");
        assert!(!data.page_up());
        assert_eq!(ordinal(1), "1st");
        assert_eq!(ordinal(2), "2nd");
        assert_eq!(ordinal(3), "3rd");
        assert_eq!(ordinal(4), "4th");
        assert_eq!(ordinal(11), "11th");
        assert_eq!(ordinal(22), "22nd");
    }

    #[test]
    fn a_missing_or_broken_file_is_none() {
        let dir = std::env::temp_dir().join(format!("app-progress-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(read(&dir).is_none());
        std::fs::create_dir_all(dir.join("run")).unwrap();
        std::fs::write(path(&dir), "{ half").unwrap();
        assert!(read(&dir).is_none());
        std::fs::write(path(&dir), r#"{"pid":3,"steps":[{"step":"tor","state":"running"}],"new":1}"#).unwrap();
        assert_eq!(read(&dir).unwrap().steps[0].step, "tor");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
