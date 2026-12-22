//! `logs/transitions.jsonl`: the state machines' transition log, one JSON
//! object per line, as [`node_api::sm::transition`] and
//! [`node_api::sm::config_line`] write them (DEBUG on target `sm`). Each
//! line is the event's message as it is, with no time or level before it,
//! so a checker can replay every line through its machine's `step`.
//!
//! Bounded like `validator.log` ([`crate::logfile`]): past [`CAP`] it
//! becomes [`OLD_FILE`] and a new [`FILE`] starts. It is written whenever
//! `validator.log` is (`[log] file`); only steps that change a state or
//! have an effect are written, so it stays small. Its lines never reach
//! `validator.log`, whatever the log level.

use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::logfile::LogFile;

/// The current file.
pub const FILE: &str = "transitions.jsonl";
/// The file before it.
pub const OLD_FILE: &str = "transitions.old.jsonl";
/// The size past which a new file starts.
pub const CAP: u64 = 8 * 1024 * 1024;

/// Whether an event is a line of the transition log: DEBUG on target `sm`.
/// The WARN lines of illegal moves on the same target are not; they go to
/// `validator.log`.
pub fn is_transition(m: &tracing::Metadata<'_>) -> bool {
    m.target() == node_api::sm::TARGET && *m.level() == tracing::Level::DEBUG
}

/// The layer that writes the transition log. Give it only the events
/// [`is_transition`] keeps.
pub struct Layer {
    file: Arc<Mutex<LogFile>>,
}

impl Layer {
    /// The transition log in `dir` (the data folder's `logs/`).
    ///
    /// # Errors
    ///
    /// The file cannot be made.
    pub fn open(dir: &Path) -> std::io::Result<Layer> {
        Ok(Layer { file: Arc::new(Mutex::new(LogFile::open_named(dir, CAP, FILE, OLD_FILE)?)) })
    }
}

/// The event's message, as it was formatted.
struct Message(String);

impl tracing::field::Visit for Message {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0 = value.to_owned();
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Layer {
    fn on_event(&self, e: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        let mut m = Message(String::new());
        e.record(&mut m);
        if m.0.is_empty() {
            return;
        }
        m.0.push('\n');
        self.file.lock().unwrap_or_else(|p| p.into_inner()).write_line(m.0.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::Layer as _;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("validator-smlog-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[derive(serde::Serialize)]
    enum Phase {
        Seeking,
        Held,
    }

    #[test]
    fn the_log_holds_the_transition_lines_and_nothing_else() {
        let d = dir("lines");
        let layer = Layer::open(&d).unwrap().with_filter(tracing_subscriber::filter::filter_fn(is_transition));
        let sub = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(sub, || {
            node_api::sm::config_line("join", 1, &serde_json::json!({"network_mode": true}));
            node_api::sm::transition("join", 1, 1000, &Phase::Seeking, &"Pass", &Phase::Held, &[] as &[u8]);
            // A step that changed nothing writes nothing.
            node_api::sm::transition("join", 1, 1001, &Phase::Held, &"Pass", &Phase::Held, &[] as &[u8]);
            node_api::sm::illegal("join", "Held", "WalkLost");
            tracing::info!(target: "sm", "an info line on the same target");
            tracing::trace!(target: "sm", "a trace line on the same target");
            tracing::debug!("a debug line on another target");
        });
        let text = std::fs::read_to_string(d.join(FILE)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert_eq!(lines[0], r#"{"sm":"join","v":1,"cfg":{"network_mode":true}}"#);
        let step: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(step["sm"], "join");
        assert_eq!(step["from"], "Seeking");
        assert_eq!(step["to"], "Held");
        assert_eq!(step["now"], 1000);
        let _ = std::fs::remove_dir_all(&d);
    }
}
