//! `NO_PEERS` as a machine: no other validator connected for a while, and
//! why.
//!
//! A peer counts once it has identified on this network (the network's
//! table of connections), so a connection a Bootstrap refuses as it opens
//! never clears the alert. The alert is raised after [`Cfg::after`]
//! seconds with no peer, cleared as soon as one is connected, and its words
//! say what the node's dials met ([`AloneCause`]); they change when that
//! does. While Tor is this computer's way out and isn't getting through
//! (`tor.use` offline, a sign-in page, lost, blocked or failed), the alert
//! is down: Tor's state speaks for the node, and adding a peer can't help.
//! Its count starts once Tor is out of those. Not kept across a restart:
//! the count starts again.

use node_api::ports::AloneCause;
use serde::{Deserialize, Serialize};

/// The version of this machine in the transition log and the vectors.
pub const VERSION: u32 = 2;

/// The machine's settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// Protocol seconds with no peer before the alert.
    pub after: u64,
}

/// Where it stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NoPeers {
    /// A peer is connected.
    #[default]
    Quiet,
    /// No peer since `since`.
    Alone {
        /// Since when (protocol seconds).
        since: u64,
    },
    /// The alert is raised, naming `cause`.
    Raised {
        /// Since when no peer is connected.
        since: u64,
        /// The cause its words name.
        cause: Option<AloneCause>,
    },
}

/// What it sees.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// At each pass of the node: the peers connected, and while there are
    /// none, what the dials met.
    Tick {
        /// Peers connected.
        peers: usize,
        /// The cause, while none is.
        cause: Option<AloneCause>,
        /// Tor is stuck (`tor.use` one of `node_api::display::STUCK`).
        #[serde(default)]
        tor_stuck: bool,
    },
}

/// What the node does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Raise `NO_PEERS` with these words, or change its words.
    Raise(String),
    /// Clear it.
    Clear,
}

/// Whether `cause` is a state of the node (Tor, a sleep) rather than what
/// its dials met.
fn is_state(cause: AloneCause) -> bool {
    matches!(cause, AloneCause::TorNotReady | AloneCause::Asleep { .. })
}

/// The alert's words for `cause`.
pub fn words(cause: Option<AloneCause>) -> String {
    let why = match cause {
        Some(AloneCause::TorNotReady) => {
            " Tor isn't connected, so no peer can be reached; the Tor part of the status says why.".to_string()
        }
        Some(AloneCause::Asleep { minutes: 1 }) => {
            " This computer was asleep for a minute; the validator is connecting again.".to_string()
        }
        Some(AloneCause::Asleep { minutes }) => {
            format!(" This computer was asleep for {minutes} minutes; the validator is connecting again.")
        }
        Some(AloneCause::NotFound) => " The Bootstraps' onion addresses can't be reached right now: their onion \
                                       services don't answer. The validator keeps trying."
            .to_string(),
        Some(AloneCause::Refused) => " Each Bootstrap closed the connection as it opened: it may be full or \
                                      limiting new peers, or the connection failed on the way. The validator \
                                      tries again every few minutes."
            .to_string(),
        Some(AloneCause::OtherNetwork) => " The peers it reaches are on another network: this release may be \
                                           out of date. Check for an update."
            .to_string(),
        Some(AloneCause::Timeout) => " Connections to the Bootstraps time out. The validator keeps trying.".to_string(),
        Some(AloneCause::OnionsOnly) => " Tor is working, but none of the validators it knows can be reached through \
                                         it from this computer. The validator restarts its Tor connection and keeps \
                                         trying."
            .to_string(),
        None => String::new(),
    };
    format!(
        "No other validator is connected, so this one can't send its signature.{why} If this lasts an hour, add a \
         validator's address in Settings › Peers, or with validator peers add."
    )
}

/// One step: `event` at `now` (protocol seconds).
pub fn step(cfg: &Cfg, s: NoPeers, event: Event, now: u64) -> (NoPeers, Vec<Effect>) {
    let Event::Tick { peers, cause, tor_stuck } = event;
    if peers > 0 || tor_stuck {
        let fx = if matches!(s, NoPeers::Raised { .. }) { vec![Effect::Clear] } else { vec![] };
        return (NoPeers::Quiet, fx);
    }
    match s {
        NoPeers::Quiet => (NoPeers::Alone { since: now }, vec![]),
        NoPeers::Alone { since } if now.saturating_sub(since) >= cfg.after => {
            (NoPeers::Raised { since, cause }, vec![Effect::Raise(words(cause))])
        }
        NoPeers::Alone { .. } => (s, vec![]),
        // New words for a new cause. A cause found from the dials that goes
        // unknown keeps its words; one that was a state (Tor not connected,
        // the sleep) no longer holds, and goes.
        NoPeers::Raised { since, cause: before }
            if before != cause && (cause.is_some() || before.is_some_and(is_state)) =>
        {
            (NoPeers::Raised { since, cause }, vec![Effect::Raise(words(cause))])
        }
        NoPeers::Raised { .. } => (s, vec![]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: Cfg = Cfg { after: 600 };

    fn tick(s: NoPeers, peers: usize, cause: Option<AloneCause>, now: u64) -> (NoPeers, Vec<Effect>) {
        step(&CFG, s, Event::Tick { peers, cause, tor_stuck: false }, now)
    }

    /// While Tor is stuck the alert is down, whatever the time alone: an
    /// offline computer is told so by Tor's part of the status, not asked
    /// to add a peer. Its ten minutes start again once Tor is out of it.
    #[test]
    fn down_while_tor_is_stuck_and_counted_again_after() {
        let stuck = |s, now| {
            step(&CFG, s, Event::Tick { peers: 0, cause: Some(AloneCause::TorNotReady), tor_stuck: true }, now)
        };
        let (s, _) = tick(NoPeers::Quiet, 0, None, 0);
        let (s, fx) = tick(s, 0, Some(AloneCause::NotFound), 600);
        assert!(matches!(s, NoPeers::Raised { .. }) && fx.len() == 1);
        let (mut s, fx) = stuck(s, 700);
        assert_eq!((s, fx), (NoPeers::Quiet, vec![Effect::Clear]));
        // Two hours offline: nothing raised.
        for t in (760..7_900).step_by(60) {
            let (next, fx) = stuck(s, t);
            assert!(fx.is_empty() && next == NoPeers::Quiet, "{t}: {next:?} {fx:?}");
            s = next;
        }
        // Tor carries again: ten minutes from then.
        let (s, fx) = tick(s, 0, None, 8_000);
        assert_eq!((s, fx), (NoPeers::Alone { since: 8_000 }, vec![]));
        assert!(tick(s, 0, None, 8_599).1.is_empty());
        assert!(matches!(tick(s, 0, None, 8_600).0, NoPeers::Raised { since: 8_000, .. }));
        // Stuck from the start: never raised.
        let (s, fx) = stuck(NoPeers::Quiet, 0);
        assert_eq!((s, fx), (NoPeers::Quiet, vec![]));
    }

    #[test]
    fn raised_after_ten_minutes_alone_and_cleared_by_a_peer() {
        let (s, fx) = tick(NoPeers::Quiet, 0, None, 100);
        assert_eq!((s, fx), (NoPeers::Alone { since: 100 }, vec![]));
        let (s, fx) = tick(s, 0, None, 699);
        assert!(fx.is_empty());
        let (s, fx) = tick(s, 0, Some(AloneCause::NotFound), 700);
        assert_eq!(s, NoPeers::Raised { since: 100, cause: Some(AloneCause::NotFound) });
        assert!(matches!(&fx[..], [Effect::Raise(w)] if w.contains("onion addresses can't be reached")));
        let (s, fx) = tick(s, 0, Some(AloneCause::NotFound), 800);
        assert!(fx.is_empty(), "raised once");
        let (s, fx) = tick(s, 1, None, 900);
        assert_eq!((s, fx), (NoPeers::Quiet, vec![Effect::Clear]));
        // A peer before ten minutes: nothing to clear.
        let (s, _) = tick(NoPeers::Quiet, 0, None, 0);
        assert_eq!(tick(s, 2, None, 300), (NoPeers::Quiet, vec![]));
    }

    #[test]
    fn its_words_follow_the_cause() {
        let s = NoPeers::Raised { since: 0, cause: Some(AloneCause::NotFound) };
        let (s, fx) = tick(s, 0, Some(AloneCause::Asleep { minutes: 42 }), 1000);
        assert_eq!(s, NoPeers::Raised { since: 0, cause: Some(AloneCause::Asleep { minutes: 42 }) });
        assert!(matches!(&fx[..], [Effect::Raise(w)] if w.contains("asleep for 42 minutes")));
        // The sleep is over and the dials met nothing clear: plain words.
        let (s2, fx) = tick(s, 0, None, 1100);
        assert!(matches!(&fx[..], [Effect::Raise(w)] if !w.contains("asleep")), "{fx:?}");
        // A cause from the dials that goes unknown keeps its words.
        let s3 = NoPeers::Raised { since: 0, cause: Some(AloneCause::NotFound) };
        assert_eq!(tick(s3, 0, None, 1200), (s3, vec![]));
        let _ = s2;
        for (c, says) in [
            (Some(AloneCause::TorNotReady), "Tor isn't connected"),
            (Some(AloneCause::Refused), "closed the connection as it opened"),
            (Some(AloneCause::Timeout), "time out"),
            (Some(AloneCause::OtherNetwork), "another network"),
            (None, "can't send its signature. If this lasts an hour"),
        ] {
            assert!(words(c).contains(says), "{c:?}: {}", words(c));
        }
    }

    #[test]
    fn the_machine_goes_through_json() {
        for s in [
            NoPeers::Quiet,
            NoPeers::Alone { since: 5 },
            NoPeers::Raised { since: 5, cause: Some(AloneCause::Asleep { minutes: 3 }) },
            NoPeers::Raised { since: 5, cause: None },
        ] {
            let back: NoPeers = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
            assert_eq!(back, s);
        }
        let e = Event::Tick { peers: 0, cause: Some(AloneCause::OtherNetwork), tor_stuck: true };
        let back: Event = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(back, e);
        // A tick logged before `tor_stuck` reads as not stuck.
        let old: Event = serde_json::from_str(r#"{"Tick":{"peers":0,"cause":null}}"#).unwrap();
        assert_eq!(old, Event::Tick { peers: 0, cause: None, tor_stuck: false });
        let f = Effect::Raise(words(Some(AloneCause::Refused)));
        let back: Effect = serde_json::from_str(&serde_json::to_string(&f).unwrap()).unwrap();
        assert_eq!(back, f);
    }

    /// Random runs: raised only after `after` seconds alone with Tor not
    /// stuck, cleared only from raised, never raised with a peer connected
    /// or Tor stuck.
    #[test]
    fn random_runs_keep_the_rules() {
        let mut seed = 0x1234_5678_9abc_def1u64;
        let mut rnd = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let causes = [None, Some(AloneCause::NotFound), Some(AloneCause::Refused), Some(AloneCause::TorNotReady)];
        for _ in 0..500 {
            let mut s = NoPeers::Quiet;
            let mut now = 0;
            let mut alone_since: Option<u64> = None;
            for _ in 0..200 {
                now += rnd(120);
                let peers = if rnd(4) == 0 { rnd(3) as usize } else { 0 };
                let cause = causes[rnd(4) as usize];
                let tor_stuck = rnd(6) == 0;
                let (next, fx) = step(&CFG, s, Event::Tick { peers, cause, tor_stuck }, now);
                if peers > 0 || tor_stuck {
                    alone_since = None;
                } else {
                    alone_since.get_or_insert(now);
                }
                for f in &fx {
                    match f {
                        Effect::Raise(_) => {
                            assert!(peers == 0 && !tor_stuck);
                            assert!(now - alone_since.unwrap() >= CFG.after);
                        }
                        Effect::Clear => assert!(matches!(s, NoPeers::Raised { .. })),
                    }
                }
                // And raised once the ten minutes have passed.
                if alone_since.is_some_and(|t| now - t >= CFG.after) {
                    assert!(
                        matches!(next, NoPeers::Raised { .. }),
                        "not raised after {} s",
                        now - alone_since.unwrap()
                    );
                }
                s = next;
            }
        }
    }
}
