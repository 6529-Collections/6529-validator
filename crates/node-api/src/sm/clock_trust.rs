//! Whether this node trusts its clock enough for its own steps that can't
//! be undone: the end of its own signing time (and the close after it),
//! the daily prune, and the day evidence is taken to arrive. The day's
//! result on the network never waits for it: finals, freezing, new days
//! and certificates run on any clock. The clock's own judgement
//! (references, offset, health) is [`crate::clock`]'s; this machine only
//! remembers since when the clock has not been trusted, so a wait is never
//! silent: after [`Cfg::alert_after_secs`] the node raises the CLOCK alert.

use serde::{Deserialize, Serialize};

/// The machine's name in vectors and in the transition log.
pub const MACHINE: &str = "clock_trust";

/// What the machine is configured with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// How long the clock may go untrusted before the node says so.
    pub alert_after_secs: u64,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg { alert_after_secs: 30 * 60 }
    }
}

/// The state. Not persisted: a process starts with no reference yet.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Since when the clock has not been trusted, protocol time.
    pub untrusted_since: Option<u64>,
}

/// What moves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A pass read the clock's health.
    Reading {
        /// `ClockHealth::may_sign()`: references put the clock within the
        /// allowed offset.
        trusted: bool,
    },
}

/// It asks nothing of the node: the CLOCK alert reads its view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {}

/// What it shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct View {
    /// The last reading trusted the clock.
    pub trusted: bool,
    /// Since when the steps that need a trusted clock have been held.
    pub held_since: Option<u64>,
    /// They have been held long enough to say so.
    pub hold_alert_due: bool,
}

/// One step. Every event is allowed.
pub fn step(_cfg: &Cfg, s: State, e: Event, now: u64) -> (State, Vec<Effect>) {
    let Event::Reading { trusted } = e;
    let untrusted_since = if trusted { None } else { Some(s.untrusted_since.unwrap_or(now)) };
    (State { untrusted_since }, Vec::new())
}

/// What the state shows at `now`.
pub fn view(cfg: &Cfg, s: &State, now: u64) -> View {
    View {
        trusted: s.untrusted_since.is_none(),
        held_since: s.untrusted_since,
        hold_alert_due: s.untrusted_since.is_some_and(|t| now >= t.saturating_add(cfg.alert_after_secs)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_since_the_first_reading_and_said_after_half_an_hour() {
        let cfg = Cfg::default();
        let s = State::default();
        assert!(view(&cfg, &s, 0).trusted);
        let (s, fx) = step(&cfg, s, Event::Reading { trusted: false }, 100);
        assert!(fx.is_empty());
        let (s, _) = step(&cfg, s, Event::Reading { trusted: false }, 200);
        assert_eq!(s.untrusted_since, Some(100));
        assert!(!view(&cfg, &s, 100 + 1799).hold_alert_due);
        let v = view(&cfg, &s, 100 + 1800);
        assert_eq!((v.trusted, v.held_since, v.hold_alert_due), (false, Some(100), true));
        let (s, _) = step(&cfg, s, Event::Reading { trusted: true }, 5000);
        assert_eq!(view(&cfg, &s, 5000), View { trusted: true, held_since: None, hold_alert_due: false });
        assert_eq!(
            serde_json::to_value(Event::Reading { trusted: false }).unwrap(),
            serde_json::json!({"Reading": {"trusted": false}})
        );
    }
}
