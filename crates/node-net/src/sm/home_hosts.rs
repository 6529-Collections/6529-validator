//! The onion host as a machine (the peer-to-peer release, step 1): whether
//! a home with Tor runs its second host.
//!
//! A home with Tor runs two p2p hosts (`docs/node/ARCHITECTURE.md` 3.5):
//! the **session host**, today's home host, which carries the home's own
//! messages and requests, and the **onion host**, which holds the stable
//! identity and the onion service, takes connections from other validators
//! and relays their messages. The session host always runs; this machine
//! says when the onion host starts and stops.
//!
//! - It runs while it is wanted (a home with Tor, "Accept connections
//!   through Tor" on, the connect machine's host through Tor) and Tor does
//!   not go through Snowflake: an onion service over Snowflake would spend
//!   volunteers' bandwidth on other validators' connections.
//! - It stops at once when it is no longer wanted or Tor moves onto
//!   Snowflake.
//! - After a stop for Snowflake, or a host that failed to start or ended by
//!   itself, it starts again only once it is wanted and Tor has been off
//!   Snowflake and ready for [`START_AFTER`]: a bridge round tries several
//!   ways in turn, and the host should not start and stop with each.
//! - At the node's start, or when it is wanted again after the setting or
//!   the host kind changed, it starts at once: its service waits for Tor's
//!   first READY by itself.
//!
//! Not kept across a restart.

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// The version of this machine in the transition log and the vectors.
pub const VERSION: u32 = 1;

/// How long Tor must be off Snowflake and ready before a held onion host
/// starts again.
pub const START_AFTER: Duration = Duration::from_secs(120);

/// How often the network looks ([`Event::Look`]).
pub const LOOK_EVERY: Duration = Duration::from_secs(5);

/// The machine's settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// [`START_AFTER`] in ms.
    pub start_after: u64,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg { start_after: START_AFTER.as_millis() as u64 }
    }
}

/// Where the onion host stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OnionHost {
    /// Not running, and free to start as soon as it is wanted.
    #[default]
    Off,
    /// Not running, held back: it starts once it is wanted and Tor has been
    /// off Snowflake and ready for [`Cfg::start_after`], counted from
    /// `clear_since` (ms), unset while it isn't.
    Held {
        /// Since when it could start.
        clear_since: Option<u64>,
    },
    /// Asked to start ([`Effect::Start`]); waiting for [`Event::Started`].
    Starting,
    /// Running.
    Running,
    /// Asked to stop ([`Effect::Stop`]); waiting for [`Event::Stopped`].
    /// `held`: held back afterwards ([`OnionHost::Held`]), after a stop for
    /// Snowflake.
    Stopping {
        /// Held back after the stop.
        held: bool,
    },
}

/// What the network sees, every [`LOOK_EVERY`] and after each rebuild of
/// the session host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Look {
    /// A home with Tor, "Accept connections through Tor" on, and the
    /// session host running through Tor (not without Tor, not through the
    /// relays).
    pub wanted: bool,
    /// Tor goes through Snowflake now (`hosts::over_snowflake`).
    pub over_snowflake: bool,
    /// Tor is connected.
    pub tor_ready: bool,
}

/// What happens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A look ([`Look`]).
    Look(Look),
    /// The start [`Effect::Start`] asked for ended: `ok` if the host runs.
    Started {
        /// Whether the host was built and runs.
        ok: bool,
    },
    /// The host stopped: as [`Effect::Stop`] asked, or by itself.
    Stopped,
}

/// What the network does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Build and start the onion host, then send [`Event::Started`].
    Start,
    /// Stop the onion host (its service closes with it), then send
    /// [`Event::Stopped`].
    Stop,
    /// An event this state has no row for: the state is unchanged, and the
    /// shell reports it ([`node_api::sm::illegal`]).
    Illegal {
        /// The state, by name.
        from: String,
        /// The event, by name.
        event: String,
    },
}

/// The state's name, for the log.
pub fn state_name(s: &OnionHost) -> String {
    match s {
        OnionHost::Off => "Off",
        OnionHost::Held { .. } => "Held",
        OnionHost::Starting => "Starting",
        OnionHost::Running => "Running",
        OnionHost::Stopping { .. } => "Stopping",
    }
    .to_string()
}

fn event_name(e: &Event) -> &'static str {
    match e {
        Event::Look(_) => "Look",
        Event::Started { ok: true } => "Started",
        Event::Started { ok: false } => "StartFailed",
        Event::Stopped => "Stopped",
    }
}

/// One step of the machine: `event` at `now` (ms).
pub fn step(cfg: &Cfg, s: OnionHost, event: Event, now: u64) -> (OnionHost, Vec<Effect>) {
    match (s, event) {
        (OnionHost::Off, Event::Look(l)) => match (l.wanted, l.over_snowflake) {
            (true, false) => (OnionHost::Starting, vec![Effect::Start]),
            // Started over Snowflake: held until Tor has been off it for a
            // while.
            (true, true) => (OnionHost::Held { clear_since: None }, vec![]),
            (false, _) => (OnionHost::Off, vec![]),
        },
        (OnionHost::Held { clear_since }, Event::Look(l)) => {
            if !l.wanted {
                // The setting or the host kind changed: the next time it is
                // wanted, it starts at once.
                return (OnionHost::Off, vec![]);
            }
            if l.over_snowflake || !l.tor_ready {
                return (OnionHost::Held { clear_since: None }, vec![]);
            }
            let since = clear_since.unwrap_or(now);
            if now.saturating_sub(since) >= cfg.start_after {
                (OnionHost::Starting, vec![Effect::Start])
            } else {
                (OnionHost::Held { clear_since: Some(since) }, vec![])
            }
        }
        (OnionHost::Running, Event::Look(l)) => {
            if !l.wanted {
                (OnionHost::Stopping { held: false }, vec![Effect::Stop])
            } else if l.over_snowflake {
                (OnionHost::Stopping { held: true }, vec![Effect::Stop])
            } else {
                (OnionHost::Running, vec![])
            }
        }
        // A look while a start or a stop is under way changes nothing: the
        // next look after it decides.
        (OnionHost::Starting | OnionHost::Stopping { .. }, Event::Look(_)) => (s, vec![]),
        (OnionHost::Starting, Event::Started { ok: true }) => (OnionHost::Running, vec![]),
        // It could not be built (an unreadable identity, Tor gone): held
        // back, so a lasting fault isn't retried every few seconds.
        (OnionHost::Starting, Event::Started { ok: false }) => (OnionHost::Held { clear_since: None }, vec![]),
        (OnionHost::Stopping { held: true }, Event::Stopped) => (OnionHost::Held { clear_since: None }, vec![]),
        (OnionHost::Stopping { held: false }, Event::Stopped) => (OnionHost::Off, vec![]),
        // The host ended by itself: held back, as a failed start is.
        (OnionHost::Running, Event::Stopped) => (OnionHost::Held { clear_since: None }, vec![]),
        (s, e) => (s, vec![Effect::Illegal { from: state_name(&s), event: event_name(&e).to_string() }]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1000;

    fn look(wanted: bool, over_snowflake: bool, tor_ready: bool) -> Event {
        Event::Look(Look { wanted, over_snowflake, tor_ready })
    }

    /// Steps `events` from `s`, at the times given, keeping the effects.
    fn run(mut s: OnionHost, events: &[(Event, u64)]) -> (OnionHost, Vec<Effect>) {
        let cfg = Cfg::default();
        let mut all = Vec::new();
        for (e, now) in events {
            let (next, fx) = step(&cfg, s, *e, *now);
            s = next;
            all.extend(fx);
        }
        (s, all)
    }

    #[test]
    fn at_the_start_it_starts_at_once_when_wanted() {
        let cfg = Cfg::default();
        // Tor isn't ready yet: the service waits for READY by itself.
        assert_eq!(step(&cfg, OnionHost::Off, look(true, false, false), 0), (OnionHost::Starting, vec![Effect::Start]));
        assert_eq!(step(&cfg, OnionHost::Starting, Event::Started { ok: true }, S), (OnionHost::Running, vec![]));
        // Not wanted: nothing.
        assert_eq!(step(&cfg, OnionHost::Off, look(false, false, true), 0), (OnionHost::Off, vec![]));
    }

    /// The rule the in-process test checks too: onto Snowflake, the host
    /// stops at once.
    #[test]
    fn onto_snowflake_it_stops_at_once_and_is_held() {
        let (s, fx) = run(
            OnionHost::Running,
            &[(look(true, true, true), 10 * S), (Event::Stopped, 11 * S), (look(true, true, true), 15 * S)],
        );
        assert_eq!(fx, vec![Effect::Stop]);
        assert_eq!(s, OnionHost::Held { clear_since: None });
    }

    #[test]
    fn off_snowflake_it_starts_again_after_two_minutes_clear_and_ready() {
        let held = OnionHost::Held { clear_since: None };
        let (s, fx) = run(held, &[(look(true, false, true), 100 * S), (look(true, false, true), 219 * S)]);
        assert!(fx.is_empty());
        assert_eq!(s, OnionHost::Held { clear_since: Some(100 * S) });
        let (s, fx) = run(s, &[(look(true, false, true), 220 * S)]);
        assert_eq!((s, fx), (OnionHost::Starting, vec![Effect::Start]));
    }

    /// A bridge round that goes back to Snowflake, or Tor not ready, starts
    /// the two minutes over.
    #[test]
    fn a_way_that_flaps_never_starts_it() {
        let mut events = Vec::new();
        for i in 0..60u64 {
            // Off Snowflake for 90 s, on it for 10 s, again and again.
            let on = i % 10 == 9;
            events.push((look(true, on, true), i * 10 * S));
        }
        let (s, fx) = run(OnionHost::Held { clear_since: None }, &events);
        assert!(fx.is_empty(), "{fx:?}");
        assert!(matches!(s, OnionHost::Held { .. }));
        let (_, fx) = run(OnionHost::Held { clear_since: Some(0) }, &[(look(true, false, false), 500 * S)]);
        assert!(fx.is_empty());
    }

    #[test]
    fn not_wanted_stops_it_and_wanted_again_starts_it_at_once() {
        // "Accept connections through Tor" turned off, or the session host
        // rebuilt without Tor or through the relays.
        let (s, fx) = run(OnionHost::Running, &[(look(false, false, true), 0), (Event::Stopped, S)]);
        assert_eq!((s, fx), (OnionHost::Off, vec![Effect::Stop]));
        let (s, fx) = run(s, &[(look(true, false, true), 2 * S)]);
        assert_eq!((s, fx), (OnionHost::Starting, vec![Effect::Start]));
        // A held host that stops being wanted loses its hold.
        let (s, _) = run(OnionHost::Held { clear_since: Some(0) }, &[(look(false, false, true), S)]);
        assert_eq!(s, OnionHost::Off);
    }

    #[test]
    fn a_failed_start_or_an_ended_host_is_held_back() {
        let (s, fx) = run(OnionHost::Starting, &[(Event::Started { ok: false }, 0), (look(true, false, true), S)]);
        assert!(fx.is_empty());
        assert_eq!(s, OnionHost::Held { clear_since: Some(S) });
        let (s, _) = run(OnionHost::Running, &[(Event::Stopped, 0)]);
        assert_eq!(s, OnionHost::Held { clear_since: None });
    }

    #[test]
    fn a_start_started_over_snowflake_is_held() {
        let (s, fx) = run(OnionHost::Off, &[(look(true, true, true), 0)]);
        assert_eq!((s, fx), (OnionHost::Held { clear_since: None }, vec![]));
    }

    #[test]
    fn looks_wait_for_a_start_or_a_stop_under_way() {
        let (s, fx) = run(OnionHost::Starting, &[(look(true, true, true), 0), (look(false, false, true), S)]);
        assert_eq!((s, fx), (OnionHost::Starting, vec![]));
        // Then the next look stops it.
        let (s, fx) = run(s, &[(Event::Started { ok: true }, 2 * S), (look(true, true, true), 3 * S)]);
        assert_eq!((s, fx), (OnionHost::Stopping { held: true }, vec![Effect::Stop]));
        let (s, fx) = run(s, &[(look(true, false, true), 4 * S)]);
        assert_eq!((s, fx), (OnionHost::Stopping { held: true }, vec![]));
    }

    #[test]
    fn events_out_of_turn_are_illegal_and_change_nothing() {
        let cfg = Cfg::default();
        for (s, e) in [
            (OnionHost::Off, Event::Started { ok: true }),
            (OnionHost::Off, Event::Stopped),
            (OnionHost::Held { clear_since: None }, Event::Stopped),
            (OnionHost::Running, Event::Started { ok: true }),
            (OnionHost::Stopping { held: false }, Event::Started { ok: false }),
            (OnionHost::Starting, Event::Stopped),
        ] {
            let (after, fx) = step(&cfg, s, e, 0);
            assert_eq!(after, s);
            assert!(matches!(&fx[..], [Effect::Illegal { .. }]), "{s:?} {e:?}: {fx:?}");
        }
    }

    /// Every state and event, in any order: the host is never asked to
    /// start while it runs or is starting, nor to stop unless it runs; it
    /// never runs over Snowflake past the next look; and a start always
    /// follows a look that wanted it, off Snowflake.
    #[test]
    fn property_starts_and_stops_alternate_and_snowflake_always_stops_it() {
        let cfg = Cfg { start_after: 20 * S };
        let mut seed = 0x6529_u64;
        let mut next = || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            seed >> 33
        };
        for _ in 0..200 {
            let mut s = OnionHost::Off;
            // What runs: the shell's view.
            let mut host_up = false;
            let mut starting = false;
            let mut now = 0;
            for _ in 0..400 {
                now += (next() % 10) * S;
                let e = match next() % 6 {
                    0..=3 => look(next() % 5 != 0, next() % 4 == 0, next() % 6 != 0),
                    4 => Event::Started { ok: next() % 5 != 0 },
                    _ => Event::Stopped,
                };
                let (after, fx) = step(&cfg, s, e, now);
                for f in &fx {
                    match f {
                        Effect::Start => {
                            assert!(!host_up && !starting, "a start while it runs or starts: {s:?} {e:?}");
                            assert!(matches!(e, Event::Look(Look { wanted: true, over_snowflake: false, .. })));
                            starting = true;
                        }
                        Effect::Stop => assert!(host_up && s == OnionHost::Running, "{s:?} {e:?}"),
                        Effect::Illegal { .. } => assert_eq!(after, s),
                    }
                }
                // The shell's side of each effect.
                match (s, &e, after) {
                    (OnionHost::Starting, Event::Started { ok }, _) => {
                        starting = false;
                        host_up = *ok;
                    }
                    (_, Event::Stopped, a) if a != s => host_up = false,
                    _ => {}
                }
                // The machine's state and the shell's agree.
                assert_eq!(starting, after == OnionHost::Starting, "{s:?} {e:?} {after:?}");
                assert_eq!(host_up, matches!(after, OnionHost::Running | OnionHost::Stopping { .. }), "{s:?} {e:?}");
                if let (OnionHost::Running, Event::Look(l)) = (s, &e) {
                    if l.over_snowflake {
                        // Held back afterwards unless no longer wanted at
                        // all: then it starts at once when wanted again,
                        // which a look over Snowflake turns into a hold.
                        assert_eq!(after, OnionHost::Stopping { held: l.wanted });
                    }
                }
                s = after;
            }
        }
    }
}
