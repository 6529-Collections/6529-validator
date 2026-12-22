//! What the data source's polls found, and whether its store is open, as a
//! machine: the status shows the last final block a sync gave and keeps it
//! when a later poll fails; each failure is said; a store that won't open,
//! or that an error left unusable, is opened again at each poll.
//!
//! [`crate::source::EthSource`] is the shell: it feeds the events from
//! `start` and `poll`, and opens the store when the machine says so. `now`
//! is protocol time.
//!
//! The table:
//!
//! | # | From | Event | To | Effects |
//! |---|---|---|---|---|
//! | 1 | Unopened, Broken | Opened | Open | |
//! | 2 | Open | Opened | Open (opened again after a bundle was dropped) | |
//! | 3 | any | OpenFailed | Broken, cannot open (since kept while it stays broken) | |
//! | 4 | Unopened, Broken | PollStarted | same | Reopen |
//! | 5 | Open | PollStarted | same | |
//! | 6 | Open | StoreLost | Broken, that fault | |
//! | 7 | Unopened, Broken | StoreLost | same | |
//! | 8 | any | Synced | the anchor; first seen when its number is new | |
//! | 9 | any | OwnNodeChecked | the own node's check | |
//! | 10 | Open | PollAnswered | no failure | |
//! | 11 | Unopened, Broken | PollAnswered | same | Illegal |
//! | 12 | any | PollFailed | failing since the first of the run | |

use serde::{Deserialize, Serialize};

/// The machine's name in the transition log and in vectors.
pub const MACHINE: &str = "eth-poll";

/// Why the store is not usable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoreFault {
    /// It could not be opened: another program holds it, a disk error, an
    /// older format, a damaged file.
    Open,
    /// It refused every write after a write it could not undo.
    Poisoned,
    /// A panic left its lock poisoned.
    LockPoisoned,
}

/// The store's handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoreSlot {
    /// Not opened yet.
    Unopened,
    /// Open.
    Open,
    /// Not usable since `since`; opened again at each poll.
    Broken {
        /// Why.
        fault: StoreFault,
        /// Since when, protocol time.
        since: u64,
    },
}

/// Where a poll failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stage {
    /// Following finality: no newer final block that checks out.
    Sync,
    /// The store could not be read or written.
    Store,
    /// Checking the blocks up to the final one.
    Scan,
}

/// The last final block a sync gave.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    /// Its number.
    pub number: u64,
    /// Its hash (`0x` hex in JSON).
    #[serde(with = "hex32")]
    pub hash: [u8; 32],
    /// Its own time, from its beacon slot, when the light client gave it.
    pub block_unix: Option<u64>,
    /// When this node first saw a final block of this number.
    pub first_seen_unix: u64,
}

/// The own node's last check: a vote's class and source text come from it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnNode {
    /// Every condition held.
    pub ok: bool,
    /// The own node's clients, as a vote names them
    /// (`reth/2.7.0+lighthouse/8.2.3`).
    pub source_text: String,
    /// What failed, when one did.
    pub note: Option<String>,
}

/// Since when the polls have failed in a row, and where the last one did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failing {
    /// The first failure of the run, protocol time.
    pub since: u64,
    /// Where the last one failed.
    pub stage: Stage,
}

/// The machine's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Poll {
    /// The store's handle.
    pub store: StoreSlot,
    /// The last final block a sync gave.
    pub anchor: Option<Seen>,
    /// The own node's last check, when one is configured.
    pub own_node: Option<OwnNode>,
    /// When a poll last answered.
    pub answered: Option<u64>,
    /// While polls fail.
    pub failing: Option<Failing>,
}

impl Poll {
    /// A process's start: nothing opened, nothing seen.
    pub fn start() -> Poll {
        Poll { store: StoreSlot::Unopened, anchor: None, own_node: None, answered: None, failing: None }
    }
}

/// What happens to the source's polls and store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// The store opened.
    Opened,
    /// The store did not open.
    OpenFailed,
    /// A poll begins.
    PollStarted,
    /// A sync gave a final block.
    Synced {
        /// Its number.
        number: u64,
        /// Its hash (`0x` hex in JSON).
        #[serde(with = "hex32")]
        hash: [u8; 32],
        /// Its own time.
        block_unix: Option<u64>,
    },
    /// The own node was checked.
    OwnNodeChecked {
        /// Every condition held.
        ok: bool,
        /// The own node's clients, as a vote names them.
        source_text: String,
        /// What failed.
        note: Option<String>,
    },
    /// A poll finished.
    PollAnswered,
    /// A poll failed.
    PollFailed {
        /// Where.
        stage: Stage,
    },
    /// The store was found unusable.
    StoreLost {
        /// Why.
        fault: StoreFault,
    },
}

impl Event {
    /// The variant's name, for the log.
    pub fn name(&self) -> &'static str {
        match self {
            Event::Opened => "Opened",
            Event::OpenFailed => "OpenFailed",
            Event::PollStarted => "PollStarted",
            Event::Synced { .. } => "Synced",
            Event::OwnNodeChecked { .. } => "OwnNodeChecked",
            Event::PollAnswered => "PollAnswered",
            Event::PollFailed { .. } => "PollFailed",
            Event::StoreLost { .. } => "StoreLost",
        }
    }
}

/// What the shell does after a step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Open the store now (dropping what is left of the old handle first).
    Reopen,
    /// A move the table has no row for: the state is unchanged.
    Illegal {
        /// The store slot's name.
        from: String,
        /// The event's name.
        event: String,
    },
}

fn slot_name(s: &StoreSlot) -> &'static str {
    match s {
        StoreSlot::Unopened => "Unopened",
        StoreSlot::Open => "Open",
        StoreSlot::Broken { .. } => "Broken",
    }
}

/// One step. No I/O and no clock: `now` is protocol time.
pub fn step(mut s: Poll, e: Event, now: u64) -> (Poll, Vec<Effect>) {
    use StoreSlot::{Broken, Open, Unopened};
    let mut fx = Vec::new();
    match e {
        // 1-2
        Event::Opened => s.store = Open,
        // 3
        Event::OpenFailed => {
            let since = match s.store {
                Broken { since, .. } => since,
                _ => now,
            };
            s.store = Broken { fault: StoreFault::Open, since };
        }
        // 4-5
        Event::PollStarted => {
            if matches!(s.store, Unopened | Broken { .. }) {
                fx.push(Effect::Reopen);
            }
        }
        // 6-7
        Event::StoreLost { fault } => {
            if s.store == Open {
                s.store = Broken { fault, since: now };
            }
        }
        // 8
        Event::Synced { number, hash, block_unix } => {
            let first_seen_unix = match &s.anchor {
                Some(a) if a.number == number => a.first_seen_unix,
                _ => now,
            };
            s.anchor = Some(Seen { number, hash, block_unix, first_seen_unix });
        }
        // 9
        Event::OwnNodeChecked { ok, source_text, note } => s.own_node = Some(OwnNode { ok, source_text, note }),
        // 10-11
        Event::PollAnswered => {
            if s.store != Open {
                let from = slot_name(&s.store).to_string();
                return (s, vec![Effect::Illegal { from, event: "PollAnswered".into() }]);
            }
            s.answered = Some(now);
            s.failing = None;
        }
        // 12
        Event::PollFailed { stage } => {
            let since = s.failing.map_or(now, |f| f.since);
            s.failing = Some(Failing { since, stage });
        }
    }
    (s, fx)
}

/// The words of a failure, for the status (fixed, plain, under 20 words:
/// never a server's own error text).
pub fn failing_words(stage: Stage) -> &'static str {
    match stage {
        Stage::Sync => "Ethereum's servers haven't given a newer final block that checks out yet.",
        Stage::Store => "The validator can't read or write its Ethereum data.",
        Stage::Scan => "Checking Ethereum's newest blocks failed. It tries again at the next check.",
    }
}

/// The DATA_STORE alert's words while the store won't open. The node polls
/// every 30 seconds (a test in `crates/node`'s driver holds the two
/// together).
pub const STORE_TROUBLE_WORDS: &str = "The validator can't open its Ethereum data. Another program may be using \
     its folder, or its files may be damaged; the log says which. It tries again every 30 seconds.";

/// Where the data a vote is computed from came from: the class it carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Class {
    /// The own node's check held.
    OwnNode,
    /// Checked servers.
    Verified,
}

/// What the machine shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollView {
    /// The last final block: number and hash.
    pub anchor: Option<(u64, [u8; 32])>,
    /// When this node first saw it.
    pub anchor_unix: Option<u64>,
    /// Its own time.
    pub anchor_block_unix: Option<u64>,
    /// The own node when its check held, else checked servers; none before
    /// a final block.
    pub class: Option<Class>,
    /// What the own node's check found wrong.
    pub own_node_note: Option<String>,
    /// Since when the polls fail, and why, in words.
    pub failing: Option<(u64, String)>,
    /// A lasting problem that needs its holder: the DATA_STORE alert.
    pub trouble: Option<String>,
    /// The store is open.
    pub store_ready: bool,
}

/// What the machine shows.
pub fn view(s: &Poll) -> PollView {
    PollView {
        anchor: s.anchor.as_ref().map(|a| (a.number, a.hash)),
        anchor_unix: s.anchor.as_ref().map(|a| a.first_seen_unix),
        anchor_block_unix: s.anchor.as_ref().and_then(|a| a.block_unix),
        class: s.anchor.as_ref().map(|_| {
            if s.own_node.as_ref().is_some_and(|o| o.ok) {
                Class::OwnNode
            } else {
                Class::Verified
            }
        }),
        own_node_note: s.own_node.as_ref().and_then(|o| o.note.clone()),
        failing: s.failing.map(|f| (f.since, failing_words(f.stage).to_string())),
        trouble: matches!(s.store, StoreSlot::Broken { fault: StoreFault::Open, .. })
            .then(|| STORE_TROUBLE_WORDS.to_string()),
        store_ready: s.store == StoreSlot::Open,
    }
}

/// A 32-byte hash as `0x` hex in JSON.
mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(h: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&node_api::hex::h32(h))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        node_api::hex::parse32(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn open() -> Poll {
        Poll { store: StoreSlot::Open, ..Poll::start() }
    }

    fn synced(n: u64) -> Event {
        let mut hash = [0u8; 32];
        hash[24..].copy_from_slice(&n.to_be_bytes());
        Event::Synced { number: n, hash, block_unix: Some(1_000 + n) }
    }

    // Rows 1-7: the store's handle.
    #[test]
    fn a_store_that_wont_open_is_opened_again_at_each_poll() {
        let (s, fx) = step(Poll::start(), Event::PollStarted, 10);
        assert_eq!((s.store, fx), (StoreSlot::Unopened, vec![Effect::Reopen]), "row 4");
        let (s, _) = step(s, Event::OpenFailed, 10);
        assert_eq!(s.store, StoreSlot::Broken { fault: StoreFault::Open, since: 10 }, "row 3");
        assert_eq!(view(&s).trouble.as_deref(), Some(STORE_TROUBLE_WORDS));
        assert!(!view(&s).store_ready);
        let (s, fx) = step(s, Event::PollStarted, 40);
        assert_eq!(fx, vec![Effect::Reopen], "row 4, again");
        let (s, _) = step(s, Event::OpenFailed, 40);
        assert_eq!(s.store, StoreSlot::Broken { fault: StoreFault::Open, since: 10 }, "since kept");
        let (s, _) = step(s, Event::Opened, 70);
        assert_eq!(s.store, StoreSlot::Open, "row 1");
        assert_eq!(view(&s).trouble, None);
        assert!(view(&s).store_ready);
        let (s, fx) = step(s, Event::PollStarted, 100);
        assert_eq!((s.store, fx), (StoreSlot::Open, vec![]), "row 5");
        let (s, _) = step(s, Event::Opened, 100);
        assert_eq!(s.store, StoreSlot::Open, "row 2");
    }

    /// A store a failed write left refusing every write, or whose lock a
    /// panic poisoned, is opened again at the next poll.
    #[test]
    fn a_lost_store_is_opened_again() {
        for fault in [StoreFault::Poisoned, StoreFault::LockPoisoned] {
            let (s, _) = step(open(), Event::StoreLost { fault }, 50);
            assert_eq!(s.store, StoreSlot::Broken { fault, since: 50 }, "row 6");
            assert_eq!(view(&s).trouble, None, "a lost store is no holder's problem yet");
            let (s, fx) = step(s, Event::PollStarted, 80);
            assert_eq!(fx, vec![Effect::Reopen]);
            let (s, _) = step(s, Event::StoreLost { fault: StoreFault::LockPoisoned }, 81);
            assert_eq!(s.store, StoreSlot::Broken { fault, since: 50 }, "row 7");
            assert_eq!(step(s, Event::Opened, 82).0.store, StoreSlot::Open);
        }
    }

    /// A failed poll keeps the last final block, its class and its time,
    /// where the status lost them all; it says since when, and why.
    #[test]
    fn a_failed_poll_keeps_what_the_last_sync_gave() {
        let (s, _) = step(open(), synced(100), 1_000);
        let (s, _) = step(
            s,
            Event::OwnNodeChecked { ok: true, source_text: "reth/2.7.0+lighthouse/8.2.3".into(), note: None },
            1_000,
        );
        let (s, _) = step(s, Event::PollAnswered, 1_000);
        let before = view(&s);
        assert_eq!(before.class, Some(Class::OwnNode));
        let (s, _) = step(s, Event::PollFailed { stage: Stage::Scan }, 1_030);
        let (s, _) = step(s, Event::PollFailed { stage: Stage::Sync }, 1_060);
        let after = view(&s);
        assert_eq!((after.anchor, after.anchor_unix, after.class), (before.anchor, before.anchor_unix, before.class));
        assert_eq!(after.failing, Some((1_030, failing_words(Stage::Sync).to_string())), "since the first");
        let (s, _) = step(s, Event::PollAnswered, 1_090);
        assert_eq!(view(&s).failing, None, "row 10");
        assert_eq!(s.answered, Some(1_090));
    }

    // Row 8: first seen only when the number is new.
    #[test]
    fn a_final_block_is_first_seen_once() {
        let (s, _) = step(open(), synced(100), 1_000);
        let (s, _) = step(s, synced(100), 1_030);
        assert_eq!(view(&s).anchor_unix, Some(1_000));
        assert_eq!(view(&s).anchor_block_unix, Some(1_100));
        let (s, _) = step(s, synced(101), 1_060);
        assert_eq!(view(&s).anchor_unix, Some(1_060));
        assert_eq!(view(&s).class, Some(Class::Verified));
    }

    // Row 11.
    #[test]
    fn a_poll_cannot_answer_without_a_store() {
        for s in
            [Poll::start(), Poll { store: StoreSlot::Broken { fault: StoreFault::Open, since: 1 }, ..Poll::start() }]
        {
            let name = slot_name(&s.store).to_string();
            let (to, fx) = step(s.clone(), Event::PollAnswered, 5);
            assert_eq!(to, s);
            assert_eq!(fx, vec![Effect::Illegal { from: name, event: "PollAnswered".into() }]);
        }
    }

    #[test]
    fn every_failure_has_short_plain_words() {
        for stage in [Stage::Sync, Stage::Store, Stage::Scan] {
            let w = failing_words(stage);
            assert!(w.split_whitespace().count() < 20 && !w.contains("http") && !w.contains("://"), "{w}");
        }
        assert_eq!(
            serde_json::to_string(&Poll::start()).unwrap(),
            r#"{"store":"Unopened","anchor":null,"own_node":null,"answered":null,"failing":null}"#
        );
    }

    proptest! {
        /// Events as the shell sends them, a poll at a time: a poll starts,
        /// the store opens or not when the machine asks, a sync gives a
        /// block or fails, the store is found lost, the poll answers only
        /// with a store open. Never an illegal move; a failed poll never
        /// takes away a final block; a broken store is always asked to open
        /// at the next poll.
        #[test]
        fn the_shells_polls_keep_the_rules(polls in prop::collection::vec((any::<bool>(), 0u8..4, 0u8..4, 1u64..100), 1..60)) {
            let mut s = Poll::start();
            let mut now = 0u64;
            for (opens, sync, end, advance) in polls {
                now += advance;
                let broken = matches!(s.store, StoreSlot::Unopened | StoreSlot::Broken { .. });
                let (t, fx) = step(s, Event::PollStarted, now);
                prop_assert_eq!(fx.contains(&Effect::Reopen), broken);
                s = t;
                if broken {
                    s = step(s, if opens { Event::Opened } else { Event::OpenFailed }, now).0;
                }
                let mut evs = Vec::new();
                match sync {
                    0 => evs.push(Event::PollFailed { stage: Stage::Sync }),
                    _ => evs.push(synced(u64::from(sync))),
                }
                if sync > 0 {
                    match (s.store, end) {
                        (StoreSlot::Open, 0) => evs.push(Event::PollAnswered),
                        (StoreSlot::Open, 1) => {
                            evs.push(Event::StoreLost { fault: StoreFault::Poisoned });
                            evs.push(Event::PollFailed { stage: Stage::Store });
                        }
                        (StoreSlot::Open, _) => evs.push(Event::PollFailed { stage: Stage::Scan }),
                        _ => evs.push(Event::PollFailed { stage: Stage::Store }),
                    }
                }
                for e in evs {
                    let failed = matches!(e, Event::PollFailed { .. });
                    let anchor_before = s.anchor.clone();
                    let (t, fx) = step(s, e, now);
                    let illegal = fx.iter().any(|f| matches!(f, Effect::Illegal { .. }));
                    prop_assert!(!illegal);
                    if failed {
                        prop_assert_eq!(&t.anchor, &anchor_before, "a failed poll takes nothing away");
                        prop_assert!(t.failing.is_some_and(|f| f.since <= now));
                    }
                    let v = view(&t);
                    let cannot_open = matches!(t.store, StoreSlot::Broken { fault: StoreFault::Open, .. });
                    prop_assert_eq!(v.trouble.is_some(), cannot_open);
                    prop_assert_eq!(v.store_ready, t.store == StoreSlot::Open);
                    s = t;
                }
                // Opened while open changes nothing but the handle's word.
                if s.store == StoreSlot::Open {
                    let (t, fx) = step(s.clone(), Event::Opened, now);
                    prop_assert!(fx.is_empty());
                    prop_assert_eq!(t, s.clone());
                }
            }
        }
    }
}
