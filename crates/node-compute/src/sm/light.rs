//! The light client's life in this run, as a machine: before the first
//! round, rounds over the beacon servers with a growing pause between them,
//! following finality, and the way back to a new start when the light
//! client's store expires, a panic loses it, or the fork horizon in force
//! moves.
//!
//! [`crate::source::EthSource`] is the shell. It feeds [`Event`]s from
//! `start`, `poll`, each beacon request and the end of each round, and
//! performs the [`Effect`]s after the machine's lock is released. Nothing
//! here asks a server or reads a clock: `now` is the shell's monotonic
//! seconds, and events carry protocol time where the status shows it.
//!
//! The table, row by row (the arms of [`step`] carry these numbers):
//!
//! | # | From | Event | Guard | To | Effects |
//! |---|---|---|---|---|---|
//! | 1 | NotStarted | Start | | Due | |
//! | 2 | any other | Start | | same | |
//! | 3 | Due | Poll | | Round | RunRound |
//! | 4 | Paused | Poll | before its pause ends | same | |
//! | 5 | Paused | Poll | its pause ended | Round | RunRound |
//! | 6 | Following | Poll | | same | |
//! | 7 | Round | Poll | (a panic ended the round) | Paused, why Lost | DropLight |
//! | 8 | Round | Asked | | Round, the server counted | |
//! | 9 | any other | Asked | | same | |
//! | 10 | Round | RoundEnded(Ok) | not a server's own root while renewing | Following | |
//! | 11 | Round | RoundEnded(Err) | | Paused | |
//! | 12 | Following | SyncFailed | expired | Due, renewing | DropLight |
//! | 13 | Following | SyncFailed | not expired | same | |
//! | 14 | Following | Lost | | Paused, why Lost | DropLight |
//! | 15 | Round | Lost | | Paused, why Lost | DropLight |
//! | 16 | Due, Paused | Lost | | same | DropLight |
//! | 17 | NotStarted | Poll, Lost, RoundEnded, SyncFailed | | same | Illegal |
//! | 18 | Due, Paused, Following | RoundEnded | | same | Illegal |
//! | 19 | Due, Round, Paused | SyncFailed | | same | Illegal |
//! | 20 | Following | Restart | | Due | DropLight |
//! | 21 | any other | Restart | | same | Illegal |
//!
//! A renewing round that ends on the first server's own root is illegal
//! too: after an expiry the light client never starts from a root a server
//! supplies alone.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// The machine's name in the transition log and in vectors.
pub const MACHINE: &str = "eth-light";

/// The words of a round a panic ended, or a light client a panic lost.
pub const LOST_WORDS: &str = "the light client starts again after an error";

/// The rules of the rounds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// The pauses after the first, second, third and later failed rounds,
    /// seconds.
    pub pauses: Vec<u64>,
    /// The beacon servers a round can ask.
    pub servers: u32,
}

/// The pauses after the first, second, third and later failed rounds:
/// 30 s, 1 min, 2 min, then 5 min each time.
pub const PAUSES_SECS: [u64; 4] = [30, 60, 120, 300];

impl Cfg {
    /// [`PAUSES_SECS`], over `servers`.
    pub fn new(servers: u32) -> Cfg {
        Cfg { pauses: PAUSES_SECS.to_vec(), servers }
    }
}

/// The pause after `rounds` rounds that failed: the last of
/// [`Cfg::pauses`] from then on.
pub fn pause(cfg: &Cfg, rounds: u32) -> u64 {
    let i = (rounds.max(1) as usize - 1).min(cfg.pauses.len().saturating_sub(1));
    cfg.pauses.get(i).copied().unwrap_or(300)
}

/// Where the light client's trusted root came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Root {
    /// This node's own earlier result, `eth/light-client.txt`.
    Saved,
    /// `[ethereum] checkpoint`.
    Configured,
    /// The checkpoint this build carries.
    Release,
    /// The signed release list's, newer than the build's.
    ReleaseList,
    /// The first beacon server's finality, confirmed by two others (a build
    /// that carries none).
    FirstServer,
}

/// Why a round ended without a start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Why {
    /// It asked no server.
    NotAsked,
    /// No server replied.
    NoAnswer,
    /// Servers replied, but no answer started it.
    Refused,
    /// The checkpoint no longer starts it: a newer one, or an update.
    CheckpointTooOld,
    /// The store it followed passed its weak-subjectivity period.
    Expired,
    /// A panic ended the round, or lost the light client.
    Lost,
}

impl Why {
    /// `SourceConnecting::why`'s code.
    pub fn code(self) -> &'static str {
        match self {
            Why::NotAsked => "NOT_ASKED",
            Why::NoAnswer => "NO_ANSWER",
            Why::Refused | Why::Lost => "REFUSED",
            Why::CheckpointTooOld | Why::Expired => "CHECKPOINT",
        }
    }
}

/// How a round ended, or why the light client stopped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ended {
    /// What ended it.
    pub why: Why,
    /// Servers the round asked.
    pub tried: u32,
    /// In the client's words.
    pub words: String,
}

/// The machine's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Light {
    /// The source has not started.
    NotStarted,
    /// Started; the next poll begins a round. `renew`: the light client
    /// starts again after its store expired, never from a root a server
    /// supplies alone.
    Due {
        /// When this run first asked, protocol time.
        since: u64,
        /// Rounds that ended without a start.
        rounds: u32,
        /// From a signed checkpoint only.
        renew: bool,
        /// How the last round ended.
        last: Option<Ended>,
    },
    /// A round over the beacon servers runs.
    Round {
        /// When this run first asked, protocol time.
        since: u64,
        /// Rounds that ended without a start.
        rounds: u32,
        /// From a signed checkpoint only.
        renew: bool,
        /// Servers this round asked.
        asked: BTreeSet<String>,
        /// Servers that replied in this round.
        reached: BTreeSet<String>,
        /// How the round before ended.
        last: Option<Ended>,
    },
    /// The last round failed; the next begins at `next`.
    Paused {
        /// When this run first asked, protocol time.
        since: u64,
        /// Rounds that ended without a start.
        rounds: u32,
        /// From a signed checkpoint only.
        renew: bool,
        /// When the next round may begin, monotonic seconds.
        next: u64,
        /// The same in protocol time, for the status.
        next_unix: u64,
        /// How the last round ended.
        last: Ended,
    },
    /// The light client follows finality.
    Following {
        /// Where its root came from.
        root: Root,
        /// When it started, protocol time.
        since: u64,
    },
}

impl Light {
    /// The variant's name, for the log.
    pub fn name(&self) -> &'static str {
        match self {
            Light::NotStarted => "NotStarted",
            Light::Due { .. } => "Due",
            Light::Round { .. } => "Round",
            Light::Paused { .. } => "Paused",
            Light::Following { .. } => "Following",
        }
    }
}

/// Why a round ended without a start, as the shell says it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundError {
    /// The checkpoint no longer starts the light client.
    pub too_old: bool,
    /// In the client's words.
    pub words: String,
}

/// What happens to the light client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// The source started (`DataSource::start`).
    Start {
        /// Protocol time.
        unix: u64,
    },
    /// A poll begins.
    Poll {
        /// Protocol time.
        unix: u64,
    },
    /// A beacon request went to `server`; `reached`: a reply came back,
    /// whatever its status.
    Asked {
        /// The server's name.
        server: String,
        /// A reply came back.
        reached: bool,
    },
    /// The round ended.
    RoundEnded {
        /// Protocol time.
        unix: u64,
        /// The root it started from, or why it did not.
        result: Result<Root, RoundError>,
    },
    /// A sync of the light client failed while it followed finality.
    SyncFailed {
        /// Protocol time.
        unix: u64,
        /// Its store is past the weak-subjectivity period.
        expired: bool,
        /// In the client's words.
        words: String,
    },
    /// The light client's lock was found poisoned by a panic.
    Lost {
        /// Protocol time.
        unix: u64,
    },
    /// The fork horizon in force moved: the light client, which keeps the
    /// fork schedule it started on, starts again on the forks in force.
    Restart {
        /// Protocol time.
        unix: u64,
    },
}

impl Event {
    /// The variant's name, for the log.
    pub fn name(&self) -> &'static str {
        match self {
            Event::Start { .. } => "Start",
            Event::Poll { .. } => "Poll",
            Event::Asked { .. } => "Asked",
            Event::RoundEnded { .. } => "RoundEnded",
            Event::SyncFailed { .. } => "SyncFailed",
            Event::Lost { .. } => "Lost",
            Event::Restart { .. } => "Restart",
        }
    }
}

/// What the shell does after a step, in order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Run a round over the beacon servers now; with `renew`, never from a
    /// root a server supplies alone: from this node's own saved state while
    /// it is recent enough, else from a checkpoint the build or the signed
    /// release list carries, or the holder's own.
    RunRound {
        /// From a signed checkpoint only.
        renew: bool,
    },
    /// Drop the light client (and the poison of its lock): the next round
    /// starts it from the saved state or the checkpoint.
    DropLight,
    /// A move the table has no row for: the state is unchanged.
    Illegal {
        /// The state's name.
        from: String,
        /// The event's name.
        event: String,
    },
}

fn illegal(s: Light, e: &Event) -> (Light, Vec<Effect>) {
    let fx = vec![Effect::Illegal { from: s.name().into(), event: e.name().into() }];
    (s, fx)
}

fn count(set: &BTreeSet<String>) -> u32 {
    u32::try_from(set.len()).unwrap_or(u32::MAX)
}

/// The round that ends with `ended` and leaves the machine waiting.
fn paused(cfg: &Cfg, since: u64, rounds: u32, renew: bool, unix: u64, now: u64, last: Ended) -> Light {
    let rounds = rounds.saturating_add(1);
    let p = pause(cfg, rounds);
    Light::Paused { since, rounds, renew, next: now.saturating_add(p), next_unix: unix.saturating_add(p), last }
}

/// One step. No I/O and no clock: `now` is the shell's monotonic seconds.
/// Each arm is one row of the table; the comments number them.
pub fn step(cfg: &Cfg, s: Light, e: Event, now: u64) -> (Light, Vec<Effect>) {
    use Light::{Due, Following, NotStarted, Paused, Round};
    match (s, e) {
        // 1-2: the start is resumable.
        (NotStarted, Event::Start { unix }) => (Due { since: unix, rounds: 0, renew: false, last: None }, vec![]),
        (s, Event::Start { .. }) if !matches!(s, NotStarted) => (s, vec![]),
        // 3-6: a poll begins a round when one is due.
        (Due { since, rounds, renew, last }, Event::Poll { .. }) => (
            Round { since, rounds, renew, asked: BTreeSet::new(), reached: BTreeSet::new(), last },
            vec![Effect::RunRound { renew }],
        ),
        (s @ Paused { next, .. }, Event::Poll { .. }) if now < next => (s, vec![]),
        (Paused { since, rounds, renew, last, .. }, Event::Poll { .. }) => (
            Round { since, rounds, renew, asked: BTreeSet::new(), reached: BTreeSet::new(), last: Some(last) },
            vec![Effect::RunRound { renew }],
        ),
        (s @ Following { .. }, Event::Poll { .. }) => (s, vec![]),
        // 7: polls run in one lane; a round still running at the next poll
        // never ended (a panic unwound past its end).
        (Round { since, rounds, renew, asked, .. }, Event::Poll { unix }) => {
            let last = Ended { why: Why::Lost, tried: count(&asked), words: LOST_WORDS.into() };
            (paused(cfg, since, rounds, renew, unix, now, last), vec![Effect::DropLight])
        }
        // 8-9: the round's servers; the other requests count for nothing.
        (Round { since, rounds, renew, mut asked, mut reached, last }, Event::Asked { server, reached: r }) => {
            if r {
                reached.insert(server.clone());
            }
            asked.insert(server);
            (Round { since, rounds, renew, asked, reached, last }, vec![])
        }
        (s, Event::Asked { .. }) => (s, vec![]),
        // 10-11: the end of a round.
        (s @ Round { renew: true, .. }, e @ Event::RoundEnded { result: Ok(Root::FirstServer), .. }) => illegal(s, &e),
        (Round { .. }, Event::RoundEnded { unix, result: Ok(root) }) => (Following { root, since: unix }, vec![]),
        (Round { since, rounds, renew, asked, reached, .. }, Event::RoundEnded { unix, result: Err(e) }) => {
            let why = if e.too_old {
                Why::CheckpointTooOld
            } else if asked.is_empty() {
                Why::NotAsked
            } else if reached.is_empty() {
                Why::NoAnswer
            } else {
                Why::Refused
            };
            let last = Ended { why, tried: count(&asked), words: e.words };
            (paused(cfg, since, rounds, renew, unix, now, last), vec![])
        }
        // 12-13: a sync that failed while following.
        (Following { .. }, Event::SyncFailed { unix, expired: true, words }) => (
            Due { since: unix, rounds: 0, renew: true, last: Some(Ended { why: Why::Expired, tried: 0, words }) },
            vec![Effect::DropLight],
        ),
        (s @ Following { .. }, Event::SyncFailed { expired: false, .. }) => (s, vec![]),
        // 14-16: a light client a panic lost.
        // A server's answer that broke a parser mid-sync is not asked for
        // again at once: the restart waits a pause, as row 7's does.
        (Following { .. }, Event::Lost { unix }) => {
            let last = Ended { why: Why::Lost, tried: 0, words: LOST_WORDS.into() };
            (paused(cfg, unix, 0, false, unix, now, last), vec![Effect::DropLight])
        }
        (Round { since, rounds, renew, asked, .. }, Event::Lost { unix }) => {
            let last = Ended { why: Why::Lost, tried: count(&asked), words: LOST_WORDS.into() };
            (paused(cfg, since, rounds, renew, unix, now, last), vec![Effect::DropLight])
        }
        (s @ (Due { .. } | Paused { .. }), Event::Lost { .. }) => (s, vec![Effect::DropLight]),
        // 20: a new start on the forks in force at the next poll, as at a
        // node's restart: from the saved state, else the checkpoint.
        (Following { .. }, Event::Restart { unix }) => {
            (Due { since: unix, rounds: 0, renew: false, last: None }, vec![Effect::DropLight])
        }
        // 17-19 and 21: no row.
        (s, e) => illegal(s, &e),
    }
}

/// `DataSource::connecting`'s fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connecting {
    /// When this run first asked, protocol time.
    pub since_unix: u64,
    /// Servers asked in this round; while waiting, in the round that ended.
    pub tried: u32,
    /// Servers a round can ask.
    pub of: u32,
    /// Rounds that ended without a start.
    pub rounds: u32,
    /// When the next round starts, protocol time, while it waits.
    pub next_try_unix: Option<u64>,
    /// How the last round ended, in the client's words.
    pub last_error: Option<String>,
    /// [`Why::code`] of the last round; `None` before the first ended.
    pub why: Option<String>,
}

/// What the machine shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightView {
    /// `None` before the start and while following.
    pub connecting: Option<Connecting>,
    /// What `poll` answers while it waits for the next round.
    pub wait: Option<String>,
    /// The light client follows finality.
    pub following: bool,
}

/// What the machine shows at `now` (monotonic seconds).
pub fn view(cfg: &Cfg, s: &Light, now: u64) -> LightView {
    let of = cfg.servers;
    let shown = |since: u64, tried: u32, rounds: u32, next: Option<u64>, last: Option<&Ended>| Connecting {
        since_unix: since,
        tried: tried.min(of),
        of,
        rounds,
        next_try_unix: next,
        last_error: last.map(|l| l.words.clone()),
        why: last.map(|l| l.why.code().to_string()),
    };
    match s {
        Light::NotStarted => LightView { connecting: None, wait: None, following: false },
        Light::Following { .. } => LightView { connecting: None, wait: None, following: true },
        // A light client a panic lost while it followed: no round has ended
        // since, so there is no round's reason to show.
        Light::Due { since, rounds, last, .. } => LightView {
            connecting: Some(shown(*since, 0, *rounds, None, last.as_ref().filter(|l| l.why != Why::Lost))),
            wait: None,
            following: false,
        },
        Light::Round { since, rounds, asked, last, .. } => LightView {
            connecting: Some(shown(*since, count(asked), *rounds, None, last.as_ref())),
            wait: None,
            following: false,
        },
        Light::Paused { since, rounds, next, next_unix, last, .. } => LightView {
            connecting: Some(shown(*since, last.tried, *rounds, Some(*next_unix), Some(last))),
            wait: Some(format!(
                "no beacon server has started the light client yet; asking again in {} s ({})",
                next.saturating_sub(now).max(1),
                last.words
            )),
            following: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn cfg() -> Cfg {
        Cfg::new(4)
    }

    fn due() -> Light {
        Light::Due { since: 1_000, rounds: 0, renew: false, last: None }
    }

    fn round(rounds: u32, renew: bool, asked: &[&str], reached: &[&str]) -> Light {
        Light::Round {
            since: 1_000,
            rounds,
            renew,
            asked: asked.iter().map(|s| s.to_string()).collect(),
            reached: reached.iter().map(|s| s.to_string()).collect(),
            last: None,
        }
    }

    fn failed(too_old: bool) -> Event {
        Event::RoundEnded { unix: 2_000, result: Err(RoundError { too_old, words: "w".into() }) }
    }

    fn ended(why: Why, tried: u32) -> Ended {
        Ended { why, tried, words: "w".into() }
    }

    /// Row 20: a moved fork horizon drops the light client the machine
    /// follows with, and the next poll runs a round at once, not renewing,
    /// as at a node's restart. Row 21: no other state takes it.
    #[test]
    fn a_moved_horizon_starts_a_round_at_the_next_poll() {
        let c = Cfg::new(3);
        let (s, fx) = step(&c, Light::Following { root: Root::Release, since: 1 }, Event::Restart { unix: 50 }, 0);
        assert_eq!(s, Light::Due { since: 50, rounds: 0, renew: false, last: None });
        assert_eq!(fx, vec![Effect::DropLight]);
        let (s, fx) = step(&c, s, Event::Poll { unix: 51 }, 1);
        assert!(matches!(s, Light::Round { renew: false, .. }));
        assert_eq!(fx, vec![Effect::RunRound { renew: false }]);
        let (s, fx) = step(&c, s, Event::Restart { unix: 52 }, 2);
        assert!(matches!(s, Light::Round { .. }));
        assert_eq!(fx, illegal_fx("Round", "Restart"));
    }

    fn illegal_fx(from: &str, event: &str) -> Vec<Effect> {
        vec![Effect::Illegal { from: from.into(), event: event.into() }]
    }

    /// The Lean model's vectors (`vectors/sm/eth-light/*.json`), when there
    /// are any: each `step`, `view` and `restart` case must give exactly the
    /// expected JSON.
    #[test]
    fn the_lean_models_vectors_pass() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm/eth-light");
        let Ok(files) = std::fs::read_dir(&dir) else { return };
        for f in files {
            let path = f.unwrap().path();
            let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(v["machine"], MACHINE, "{}", path.display());
            for case in v["cases"].as_array().unwrap() {
                let id = &case["id"];
                let cfg: Cfg = serde_json::from_value(case["cfg"].clone()).unwrap();
                let s: Light = serde_json::from_value(case["state"].clone()).unwrap();
                let now = || case["now"].as_u64().expect("a step and a view need `now`");
                let got = match case["kind"].as_str().unwrap() {
                    "step" => {
                        let e: Event = serde_json::from_value(case["event"].clone()).unwrap();
                        let (s, fx) = step(&cfg, s, e, now());
                        serde_json::json!({"state": s, "effects": fx})
                    }
                    "view" => serde_json::json!({"view": view(&cfg, &s, now())}),
                    "restart" => serde_json::json!({"state": Light::NotStarted}),
                    other => panic!("{id}: kind {other}"),
                };
                assert_eq!(got, case["expect"], "{} {id}", path.display());
            }
        }
    }

    // Rows 1-2.
    #[test]
    fn the_start_is_resumable() {
        assert_eq!(step(&cfg(), Light::NotStarted, Event::Start { unix: 1_000 }, 5), (due(), vec![]));
        for s in [due(), round(0, false, &[], &[]), Light::Following { root: Root::Release, since: 9 }] {
            assert_eq!(step(&cfg(), s.clone(), Event::Start { unix: 1 }, 5), (s, vec![]));
        }
    }

    // Rows 3-7.
    #[test]
    fn a_poll_begins_a_round_only_when_one_is_due() {
        let (s, fx) = step(&cfg(), due(), Event::Poll { unix: 1_000 }, 5);
        assert_eq!((s, fx), (round(0, false, &[], &[]), vec![Effect::RunRound { renew: false }]));
        let p = Light::Paused {
            since: 1_000,
            rounds: 1,
            renew: true,
            next: 100,
            next_unix: 1_100,
            last: ended(Why::NoAnswer, 4),
        };
        assert_eq!(step(&cfg(), p.clone(), Event::Poll { unix: 1_099 }, 99), (p.clone(), vec![]), "row 4");
        let (s, fx) = step(&cfg(), p, Event::Poll { unix: 1_100 }, 100);
        assert_eq!(fx, vec![Effect::RunRound { renew: true }], "row 5");
        assert!(matches!(s, Light::Round { rounds: 1, renew: true, last: Some(Ended { why: Why::NoAnswer, .. }), .. }));
        let f = Light::Following { root: Root::Saved, since: 1 };
        assert_eq!(step(&cfg(), f.clone(), Event::Poll { unix: 5 }, 5), (f, vec![]), "row 6");
    }

    /// Row 7: a round a panic ended (no
    /// `RoundEnded` came) waits a pause and drops the light client, where it
    /// would have stayed a round for good.
    #[test]
    fn a_round_still_running_at_the_next_poll_ended_in_a_panic() {
        let (s, fx) = step(&cfg(), round(2, false, &["a", "b"], &["a"]), Event::Poll { unix: 1_500 }, 50);
        assert_eq!(fx, vec![Effect::DropLight]);
        assert_eq!(
            s,
            Light::Paused {
                since: 1_000,
                rounds: 3,
                renew: false,
                next: 50 + 120,
                next_unix: 1_500 + 120,
                last: Ended { why: Why::Lost, tried: 2, words: LOST_WORDS.into() },
            }
        );
    }

    /// Rows 8-9: `tried` counts this round's servers only, not the whole
    /// run's.
    #[test]
    fn tried_counts_this_rounds_servers_only() {
        let mut s = round(1, false, &[], &[]);
        for (server, reached) in [("a", false), ("b", true), ("a", false)] {
            s = step(&cfg(), s, Event::Asked { server: server.into(), reached }, 5).0;
        }
        assert_eq!(s, round(1, false, &["a", "b"], &["b"]));
        assert_eq!(view(&cfg(), &s, 5).connecting.unwrap().tried, 2);
        let s = step(&cfg(), s, failed(false), 5).0;
        assert_eq!(view(&cfg(), &s, 5).connecting.unwrap().tried, 2, "while it waits, the round that ended");
        let s = step(&cfg(), s, Event::Poll { unix: 3_000 }, 100).0;
        assert_eq!(view(&cfg(), &s, 100).connecting.unwrap().tried, 0, "a new round starts from none");
        // Requests outside a round (the clock's feed, finality) change nothing.
        let f = Light::Following { root: Root::Release, since: 1 };
        assert_eq!(step(&cfg(), f.clone(), Event::Asked { server: "a".into(), reached: true }, 5), (f, vec![]));
    }

    /// Rows 10-11: why a round ended, from what it asked and heard.
    #[test]
    fn a_round_says_why_it_ended() {
        let cases = [
            (round(0, false, &[], &[]), false, Why::NotAsked),
            (round(0, false, &["a"], &[]), false, Why::NoAnswer),
            (round(0, false, &["a"], &["a"]), false, Why::Refused),
            (round(0, false, &["a"], &["a"]), true, Why::CheckpointTooOld),
            (round(0, false, &["a"], &[]), true, Why::CheckpointTooOld),
            (round(0, false, &[], &[]), true, Why::CheckpointTooOld),
        ];
        for (s, too_old, why) in cases {
            let (s, fx) = step(&cfg(), s, failed(too_old), 7);
            assert!(fx.is_empty());
            let Light::Paused { rounds: 1, next: 37, next_unix: 2_030, last, .. } = &s else { panic!("{s:?}") };
            assert_eq!(last.why, why);
            assert_eq!(view(&cfg(), &s, 7).connecting.unwrap().why.as_deref(), Some(why.code()));
        }
        let (s, fx) =
            step(&cfg(), round(0, false, &["a"], &["a"]), Event::RoundEnded { unix: 9, result: Ok(Root::Saved) }, 7);
        assert_eq!((s, fx), (Light::Following { root: Root::Saved, since: 9 }, vec![]));
    }

    /// Rows 12-13: a light client past its weak-subjectivity period starts
    /// again, never from a root a server supplies alone; any other failure
    /// of a sync leaves it following.
    #[test]
    fn an_expired_light_client_starts_again_never_from_a_servers_root() {
        let f = Light::Following { root: Root::Saved, since: 1 };
        let e = Event::SyncFailed { unix: 50, expired: false, words: "unavailable".into() };
        assert_eq!(step(&cfg(), f.clone(), e, 5), (f.clone(), vec![]));
        let e = Event::SyncFailed { unix: 50, expired: true, words: "weak subjectivity".into() };
        let (s, fx) = step(&cfg(), f, e, 5);
        assert_eq!(fx, vec![Effect::DropLight]);
        assert!(matches!(
            &s,
            Light::Due { since: 50, rounds: 0, renew: true, last: Some(Ended { why: Why::Expired, .. }) }
        ));
        assert_eq!(view(&cfg(), &s, 5).connecting.unwrap().why.as_deref(), Some("CHECKPOINT"));
        let (s, fx) = step(&cfg(), s, Event::Poll { unix: 60 }, 6);
        assert_eq!(fx, vec![Effect::RunRound { renew: true }]);
        let e = Event::RoundEnded { unix: 70, result: Ok(Root::FirstServer) };
        assert_eq!(step(&cfg(), s.clone(), e, 7), (s.clone(), illegal_fx("Round", "RoundEnded")));
        for root in [Root::Saved, Root::Configured, Root::Release, Root::ReleaseList] {
            let e = Event::RoundEnded { unix: 70, result: Ok(root) };
            assert_eq!(step(&cfg(), s.clone(), e, 7).0, Light::Following { root, since: 70 });
        }
    }

    // Rows 14-16.
    #[test]
    fn a_lost_light_client_is_dropped_and_started_again() {
        let (s, fx) = step(&cfg(), Light::Following { root: Root::Release, since: 1 }, Event::Lost { unix: 40 }, 5);
        assert_eq!(fx, vec![Effect::DropLight]);
        assert!(matches!(
            s,
            Light::Paused {
                since: 40,
                rounds: 1,
                renew: false,
                next: 35,
                next_unix: 70,
                last: Ended { why: Why::Lost, .. }
            }
        ));
        let (s, fx) = step(&cfg(), round(0, true, &["a"], &[]), Event::Lost { unix: 40 }, 5);
        assert_eq!(fx, vec![Effect::DropLight]);
        assert!(matches!(s, Light::Paused { rounds: 1, renew: true, next: 35, .. }));
        for s in [
            due(),
            Light::Paused { since: 1, rounds: 1, renew: false, next: 9, next_unix: 9, last: ended(Why::Lost, 0) },
        ] {
            assert_eq!(step(&cfg(), s.clone(), Event::Lost { unix: 40 }, 5), (s, vec![Effect::DropLight]));
        }
    }

    // Rows 17-19.
    #[test]
    fn moves_with_no_row_are_illegal_and_change_nothing() {
        let f = Light::Following { root: Root::Release, since: 1 };
        let p =
            Light::Paused { since: 1, rounds: 1, renew: false, next: 9, next_unix: 9, last: ended(Why::NoAnswer, 1) };
        let sync = || Event::SyncFailed { unix: 1, expired: true, words: String::new() };
        let cases = [
            (Light::NotStarted, Event::Poll { unix: 1 }),
            (Light::NotStarted, Event::Lost { unix: 1 }),
            (Light::NotStarted, failed(false)),
            (Light::NotStarted, sync()),
            (due(), failed(false)),
            (p.clone(), failed(false)),
            (f.clone(), failed(false)),
            (due(), sync()),
            (round(0, false, &[], &[]), sync()),
            (p, sync()),
        ];
        for (s, e) in cases {
            let names = (s.name().to_string(), e.name().to_string());
            let (to, fx) = step(&cfg(), s.clone(), e, 5);
            assert_eq!(to, s);
            assert_eq!(fx, illegal_fx(&names.0, &names.1));
        }
    }

    #[test]
    fn the_pauses_grow_to_five_minutes() {
        let c = cfg();
        assert_eq!([0, 1, 2, 3, 4, 99].map(|r| pause(&c, r)), [30, 30, 60, 120, 300, 300]);
    }

    #[test]
    fn the_view_keeps_the_status_fields() {
        let c = cfg();
        assert_eq!(view(&c, &Light::NotStarted, 0).connecting, None);
        assert!(view(&c, &Light::Following { root: Root::Release, since: 1 }, 0).following);
        let v = view(&c, &due(), 0);
        assert_eq!(
            v.connecting,
            Some(Connecting {
                since_unix: 1_000,
                tried: 0,
                of: 4,
                rounds: 0,
                next_try_unix: None,
                last_error: None,
                why: None
            })
        );
        let p = Light::Paused {
            since: 1_000,
            rounds: 2,
            renew: false,
            next: 160,
            next_unix: 1_160,
            last: ended(Why::NoAnswer, 4),
        };
        let v = view(&c, &p, 100);
        assert_eq!(v.connecting.unwrap().next_try_unix, Some(1_160));
        assert_eq!(
            v.wait.as_deref(),
            Some("no beacon server has started the light client yet; asking again in 60 s (w)")
        );
    }

    #[test]
    fn the_encoding_is_the_interfaces() {
        fn j<T: Serialize>(v: &T) -> String {
            serde_json::to_string(v).unwrap()
        }
        assert_eq!(j(&Light::NotStarted), r#""NotStarted""#);
        assert_eq!(j(&due()), r#"{"Due":{"since":1000,"rounds":0,"renew":false,"last":null}}"#);
        assert_eq!(
            j(&Event::RoundEnded { unix: 5, result: Ok(Root::Saved) }),
            r#"{"RoundEnded":{"unix":5,"result":{"Ok":"Saved"}}}"#
        );
        assert_eq!(j(&Effect::RunRound { renew: true }), r#"{"RunRound":{"renew":true}}"#);
        assert_eq!(j(&Effect::DropLight), r#""DropLight""#);
    }

    fn event() -> impl Strategy<Value = (u8, u8, bool, u64)> {
        // (kind, server, flag, seconds to advance)
        (0u8..7, 0u8..5, any::<bool>(), 0u64..400)
    }

    fn root(i: u8) -> Root {
        [Root::Saved, Root::Configured, Root::Release, Root::ReleaseList, Root::FirstServer][usize::from(i % 5)]
    }

    proptest! {
        /// Over any events, in any order: an illegal move changes nothing;
        /// a round starts only from Due or Paused, and from Paused only once
        /// its pause ended; each pause is the one for its round count and
        /// never shrinks as rounds grow; following ends only with the light
        /// client dropped; a renewed start never follows a root a server
        /// supplied alone.
        #[test]
        fn the_machine_keeps_its_rules(events in prop::collection::vec(event(), 1..80)) {
            let c = cfg();
            let mut s = Light::NotStarted;
            let mut now = 0u64;
            let mut unix = 1_000u64;
            let mut last_pause = 0u64;
            for (kind, server, flag, advance) in events {
                now += advance;
                unix += advance;
                let e = match kind {
                    0 => Event::Start { unix },
                    1 | 2 => Event::Poll { unix },
                    3 => Event::Asked { server: format!("s{server}"), reached: flag },
                    4 => Event::RoundEnded {
                        unix,
                        result: if flag { Ok(root(server)) } else { Err(RoundError { too_old: server % 2 == 0, words: String::new() }) },
                    },
                    5 => Event::SyncFailed { unix, expired: flag, words: String::new() },
                    _ => Event::Lost { unix },
                };
                let before = s.clone();
                let (after, fx) = step(&c, s, e, now);
                if fx.iter().any(|f| matches!(f, Effect::Illegal { .. })) {
                    prop_assert_eq!(&after, &before);
                    prop_assert_eq!(fx.len(), 1);
                }
                if fx.iter().any(|f| matches!(f, Effect::RunRound { .. })) {
                    let due = matches!(before, Light::Due { .. } | Light::Paused { .. });
                    prop_assert!(due);
                    if let Light::Paused { next, .. } = before {
                        prop_assert!(now >= next);
                    }
                }
                if let Light::Paused { rounds, next, .. } = &after {
                    if !matches!(before, Light::Paused { .. }) {
                        let p = next - now;
                        prop_assert_eq!(p, [30, 60, 120, 300][(*rounds as usize).clamp(1, 4) - 1]);
                        if *rounds > 1 { prop_assert!(p >= last_pause); }
                        last_pause = p;
                    }
                }
                if matches!(before, Light::Following { .. }) && !matches!(after, Light::Following { .. }) {
                    prop_assert!(fx.contains(&Effect::DropLight));
                }
                if let (Light::Round { renew: true, .. }, Light::Following { root, .. }) = (&before, &after) {
                    prop_assert!(!matches!(root, Root::FirstServer));
                }
                if matches!(after, Light::Due { rounds: 0, .. } | Light::Following { .. } | Light::NotStarted) {
                    last_pause = 0;
                }
                s = after;
            }
        }

        /// Events as the shell sends them: a start, then polls; within a
        /// round, requests and then its end, or a panic (the round never
        /// ends and the next poll comes); while following, requests, failed
        /// syncs and lost light clients. No such sequence is ever an
        /// illegal move, and `tried` is exactly the servers this round
        /// asked.
        #[test]
        fn the_shells_sequences_are_never_illegal(choices in prop::collection::vec(event(), 1..120)) {
            let c = Cfg::new(5);
            let (mut s, mut fx) = step(&c, Light::NotStarted, Event::Start { unix: 1_000 }, 0);
            prop_assert!(fx.is_empty());
            let mut now = 0u64;
            let mut asked = std::collections::BTreeSet::new();
            for (kind, server, flag, advance) in choices {
                now += advance;
                let unix = 1_000 + now;
                let e = match &s {
                    Light::Round { renew, .. } => match kind {
                        0..=2 => Event::Asked { server: format!("s{server}"), reached: flag },
                        3 => Event::Poll { unix },
                        4 if !(*renew && server % 5 == 4) => Event::RoundEnded { unix, result: Ok(root(server)) },
                        _ => Event::RoundEnded { unix, result: Err(RoundError { too_old: flag, words: String::new() }) },
                    },
                    Light::Following { .. } => match kind {
                        0 | 1 => Event::Poll { unix },
                        2 | 3 => Event::Asked { server: format!("s{server}"), reached: flag },
                        4 | 5 => Event::SyncFailed { unix, expired: flag, words: String::new() },
                        _ => Event::Lost { unix },
                    },
                    _ => match kind {
                        0 => Event::Lost { unix },
                        1 => Event::Start { unix },
                        _ => Event::Poll { unix },
                    },
                };
                if let Event::Asked { server, .. } = &e {
                    if matches!(s, Light::Round { .. }) {
                        asked.insert(server.clone());
                    }
                }
                (s, fx) = step(&c, s, e, now);
                prop_assert!(!fx.iter().any(|f| matches!(f, Effect::Illegal { .. })), "{:?}", fx);
                if fx.iter().any(|f| matches!(f, Effect::RunRound { .. })) {
                    asked.clear();
                }
                if let Light::Round { .. } = s {
                    let tried = view(&c, &s, now).connecting.map(|c| c.tried);
                    prop_assert_eq!(tried, Some(u32::try_from(asked.len()).unwrap()));
                }
            }
        }
    }
}
