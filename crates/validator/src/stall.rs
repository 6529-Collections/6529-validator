//! A watch on the process itself: a thread that waits a second at a time
//! and logs a wait that took much longer, when the process didn't run
//! meanwhile (paging while memory is short, a system too busy to give it
//! a turn, or a computer that slept, which some systems count). The
//! desktop app says the service isn't answering after 30 seconds of failed
//! checks; this line says whether the process ran then.

use std::time::{Duration, Instant};

/// The wait.
pub const TICK: Duration = Duration::from_secs(1);

/// A wait this much longer than [`TICK`] is logged.
pub const STALL: Duration = Duration::from_secs(5);

/// At most one line this often; the stalls between are counted into the
/// next.
pub const QUIET: Duration = Duration::from_secs(60);

/// Starts the watch, once per process.
pub fn start() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let spawned = std::thread::Builder::new().name("validator-stall-watch".into()).spawn(|| {
            let mut w = Watch::default();
            loop {
                let before = Instant::now();
                std::thread::sleep(TICK);
                let now = Instant::now();
                if let Some(line) = w.look(now.saturating_duration_since(before), now) {
                    tracing::warn!("{line}");
                }
            }
        });
        if let Err(e) = spawned {
            tracing::warn!("the process's own stalls are not watched in this run: {e}");
        }
    });
}

/// What the watch has seen since its last line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Watch {
    /// The last line.
    said: Option<Instant>,
    /// Stalls not logged since.
    held: u32,
    /// The longest of them.
    longest: Duration,
}

impl Watch {
    /// One wait of [`TICK`] that took `took`, ending at `now`: the line to
    /// log, if any.
    pub fn look(&mut self, took: Duration, now: Instant) -> Option<String> {
        let lost = took.saturating_sub(TICK);
        let quiet = self.said.is_some_and(|t| now.saturating_duration_since(t) < QUIET);
        if lost >= STALL && quiet {
            self.held += 1;
            self.longest = self.longest.max(lost);
            return None;
        }
        if lost < STALL && (quiet || self.held == 0) {
            return None;
        }
        let held = match (self.held, self.longest.as_secs()) {
            (0, _) => None,
            (1, s) => Some(format!("1 more stall since the last such line, of {s} s")),
            (n, s) => Some(format!("{n} more stalls since the last such line, the longest {s} s")),
        };
        self.said = Some(now);
        self.held = 0;
        self.longest = Duration::ZERO;
        if lost < STALL {
            return held.map(|h| format!("this process didn't run at times: {h}"));
        }
        let mut line = format!(
            "this process didn't run for {} s: a wait of 1 s took {:.1} s (a computer that slept can show the same)",
            lost.as_secs(),
            took.as_secs_f64()
        );
        if let Some(h) = held {
            line.push_str(&format!("; {h}"));
        }
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wait_that_took_much_longer_is_logged_at_most_once_a_minute() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut w = Watch::default();
        // Waits of a second or a few: nothing.
        assert_eq!(w.look(TICK, at(1)), None);
        assert_eq!(w.look(Duration::from_millis(5_900), at(7)), None);
        // 42 s for a wait of 1 s.
        assert_eq!(
            w.look(Duration::from_secs(42), at(49)).as_deref(),
            Some(
                "this process didn't run for 41 s: a wait of 1 s took 42.0 s (a computer that slept can show the same)"
            )
        );
        // Two more within the minute are held, and said with the next line.
        assert_eq!(w.look(Duration::from_secs(8), at(58)), None);
        assert_eq!(w.look(Duration::from_secs(13), at(72)), None);
        assert_eq!(w.look(TICK, at(80)), None, "the minute isn't over");
        assert_eq!(
            w.look(TICK, at(110)).as_deref(),
            Some("this process didn't run at times: 2 more stalls since the last such line, the longest 12 s")
        );
        assert_eq!(w.look(TICK, at(111)), None, "nothing held now");
        // A stall after the quiet minute is said at once, with what was held.
        assert_eq!(w.look(Duration::from_secs(7), at(130)), None, "within a minute of the last line");
        let line = w.look(Duration::from_secs(20), at(200)).unwrap();
        assert_eq!(
            line,
            "this process didn't run for 19 s: a wait of 1 s took 20.0 s (a computer that slept can show the same); 1 \
             more stall since the last such line, of 6 s"
        );
    }
}
