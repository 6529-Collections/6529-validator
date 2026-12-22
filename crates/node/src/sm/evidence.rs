//! Double-vote evidence this node holds and has not yet recorded in the
//! exclusion book (P53 §13.1), as one value with a pure step.
//!
//! A piece of evidence names a key and a cycle. Once it is in the pool and
//! the store, it waits here until its cycle's window has closed (votes
//! received by `close + 5 min` still count), then the node records it in
//! the exclusion book with the cycle it arrived in, its *arrival*. The
//! arrival decides when the account's exclusion starts, so it is kept
//! across restarts, and it is set only on a trusted clock.
//!
//! The node writes this list before it stores the piece: a crash in between
//! leaves an entry with no piece (dropped at the next start: the piece
//! comes again), never a piece with no entry. A stored piece that is in
//! neither this list nor the book (a crash in an older release) is taken
//! back at the start as an *orphan*, arriving on its own cycle: double votes
//! are seen and gossiped in their own day's window, so that is when the
//! network proved it.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The machine's name in vectors and in the transition log.
pub const MACHINE: &str = "evidence";

/// Orphans are taken back only for cycles this recent. The exclusion book
/// refuses an arrival before its last daily prune, which runs on the first
/// pass of each day, so a piece named yesterday is the oldest that can
/// still be recorded at a start (on its first pass, before the prune).
pub const ORPHAN_CYCLES: u32 = 1;

/// The state: the pieces waiting, by [`crate::books::pending_evidence_key`]
/// (`0x<keyId>:<cycle>`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// The pieces.
    pub pieces: BTreeMap<String, Piece>,
    /// The latest arrival given: an arrival never goes back, so a clock set
    /// back across midnight does not re-time an incident (at a start, the
    /// latest of the arrivals kept).
    #[serde(default)]
    pub latest: u32,
}

/// One piece waiting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Piece {
    /// The cycle it names.
    pub named: u32,
    /// The cycle it arrived in; `None` until the clock is trusted.
    pub arrival: Option<u32>,
    /// Taken back at a start, not seen arriving: not listed in the settings,
    /// so every start finds it again until it is recorded.
    pub orphan: bool,
}

/// Why a piece leaves without being recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Drop {
    /// This node holds no roster of the cycle it names, and won't.
    NoRoster,
    /// The roster does not place it: no account's key, a bad signature.
    NotAttributable,
    /// The book refused it as too old.
    TooOld,
}

/// What moves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A new piece went into the pool. `today`: the cycle now, on a trusted
    /// clock; `None` on one that isn't.
    Received {
        /// The piece's key ([`crate::books::pending_evidence_key`]).
        key: String,
        /// The cycle it names.
        named: u32,
        /// The cycle now, if the clock is trusted.
        today: Option<u32>,
    },
    /// The clock is trusted: pieces that came on one that wasn't arrive now.
    Trusted {
        /// The cycle now.
        today: u32,
    },
    /// The book recorded it, or already held it.
    Attributed {
        /// The piece's key.
        key: String,
    },
    /// It leaves unrecorded.
    Dropped {
        /// The piece's key.
        key: String,
        /// Why.
        why: Drop,
    },
    /// The daily prune: pieces naming a cycle before `floor` leave.
    Pruned {
        /// The first cycle kept.
        floor: u32,
    },
}

/// What a step asks of the node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Write the list now, before the piece is stored.
    Persist,
    /// The table has no row for `event` in `from`; nothing changed.
    Illegal {
        /// The state it was in.
        from: State,
        /// The event refused.
        event: Event,
    },
}

/// One step.
pub fn step(s: State, e: Event, _now: u64) -> (State, Vec<Effect>) {
    let mut next = s.clone();
    let fx = match &e {
        Event::Received { key, named, today } => {
            if next.pieces.contains_key(key) {
                None
            } else {
                // Never before the cycle it names, never back.
                let arrival = today.map(|t| t.max(next.latest).max(*named));
                if let Some(a) = arrival {
                    next.latest = a;
                }
                next.pieces.insert(key.clone(), Piece { named: *named, arrival, orphan: false });
                Some(vec![Effect::Persist])
            }
        }
        Event::Trusted { today } => {
            let mut changed = false;
            let today = (*today).max(next.latest);
            for p in next.pieces.values_mut().filter(|p| p.arrival.is_none()) {
                p.arrival = Some(today.max(p.named));
                changed = true;
            }
            if changed {
                next.latest = today;
            }
            Some(if changed { vec![Effect::Persist] } else { vec![] })
        }
        Event::Attributed { key } | Event::Dropped { key, .. } => next.pieces.remove(key).map(|_| vec![]),
        Event::Pruned { floor } => {
            next.pieces.retain(|_, p| p.named >= *floor);
            Some(vec![])
        }
    };
    match fx {
        Some(fx) => (next, fx),
        None => (s.clone(), vec![Effect::Illegal { from: s, event: e }]),
    }
}

/// The pieces to attribute now: an arrival known and the named cycle past
/// its close and tolerance (`closed`). None while the exclusion timeline is
/// owed: the walk sets the book from the network's certificates, and a
/// fault recorded first would keep it from doing so.
pub fn due<'a>(
    s: &'a State,
    closed: impl Fn(u32) -> bool + 'a,
    timeline_owed: bool,
) -> impl Iterator<Item = (&'a String, &'a Piece)> + 'a {
    s.pieces.iter().filter(move |(_, p)| !timeline_owed && p.arrival.is_some() && closed(p.named))
}

/// The list as the settings keep it: the arrivals known, and the keys of
/// the pieces whose arrival waits for the clock. Orphans are left out: each
/// start finds them again in the store, as orphans.
pub fn persist(s: &State) -> (BTreeMap<String, u32>, BTreeSet<String>) {
    let listed = || s.pieces.iter().filter(|(_, p)| !p.orphan);
    let known = listed().filter_map(|(k, p)| p.arrival.map(|a| (k.clone(), a))).collect();
    let unknown = listed().filter(|(_, p)| p.arrival.is_none()).map(|(k, _)| k.clone()).collect();
    (known, unknown)
}

/// The cycle a piece's key (`0x<keyId>:<cycle>`) names.
pub fn named(key: &str) -> Option<u32> {
    key.rsplit_once(':')?.1.parse().ok()
}

/// A piece's key (`0x<keyId>:<cycle>`) in a log line's words: the key's
/// short form and the cycle.
pub fn piece_words(key: &str) -> String {
    match key.split_once(':') {
        Some((id, day)) => match node_api::hex::parse32(id) {
            Ok(k) => format!("of key {} for cycle {day}", node_api::hex::short_key(&k)),
            Err(_) => format!("for cycle {day}"),
        },
        None => String::new(),
    }
}

/// What a start found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Restored {
    /// The list.
    pub state: State,
    /// Entries with no stored piece, dropped: the piece comes again.
    pub unstored: Vec<String>,
    /// Stored pieces taken back as orphans.
    pub orphans: Vec<String>,
}

/// The list at a start, from the settings (`known`, `unknown`) and the
/// pieces the store holds and the exclusion book does not (`stored`, key to
/// the cycle it names). `today` is the cycle now. A kept arrival is never
/// before the cycle its piece names, as `Received` gives it: settings an
/// older release wrote on a clock that was behind could hold an earlier
/// one, and a piece is never recorded before its own cycle.
pub fn restore(
    known: &BTreeMap<String, u32>,
    unknown: &BTreeSet<String>,
    stored: &BTreeMap<String, u32>,
    today: u32,
) -> Restored {
    let mut r = Restored::default();
    for (k, named) in stored {
        let piece = match (known.get(k), unknown.contains(k)) {
            (Some(a), _) => Piece { named: *named, arrival: Some((*a).max(*named)), orphan: false },
            (None, true) => Piece { named: *named, arrival: None, orphan: false },
            (None, false) if named.saturating_add(ORPHAN_CYCLES) >= today => {
                r.orphans.push(k.clone());
                Piece { named: *named, arrival: Some(*named), orphan: true }
            }
            (None, false) => continue,
        };
        r.state.pieces.insert(k.clone(), piece);
    }
    r.unstored = known.keys().chain(unknown).filter(|k| !stored.contains_key(*k)).cloned().collect();
    // The latest arrival given, floors included: arrivals never go back.
    let floored = r.state.pieces.values().filter_map(|p| p.arrival.filter(|_| !p.orphan)).max();
    r.state.latest = known.values().copied().max().into_iter().chain(floored).max().unwrap_or(0);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn received(key: &str, named: u32, today: Option<u32>) -> Event {
        Event::Received { key: key.into(), named, today }
    }

    #[test]
    fn a_piece_waits_is_persisted_first_and_leaves_once() {
        let (s, fx) = step(State::default(), received("0xaa:10", 10, Some(10)), 0);
        assert_eq!(fx, vec![Effect::Persist]);
        assert_eq!(s.pieces["0xaa:10"], Piece { named: 10, arrival: Some(10), orphan: false });
        // The same piece again is a shell error: the pool keeps the first.
        let (s2, fx) = step(s.clone(), received("0xaa:10", 10, Some(11)), 0);
        assert_eq!(s2, s);
        assert!(matches!(fx[..], [Effect::Illegal { .. }]));
        let (s, fx) = step(s, Event::Attributed { key: "0xaa:10".into() }, 0);
        assert!(fx.is_empty() && s.pieces.is_empty());
        let (_, fx) = step(s, Event::Dropped { key: "0xaa:10".into(), why: Drop::NoRoster }, 0);
        assert!(matches!(fx[..], [Effect::Illegal { .. }]));
    }

    #[test]
    fn an_arrival_on_an_untrusted_clock_waits_for_a_trusted_one() {
        let (s, _) = step(State::default(), received("0xaa:10", 10, None), 0);
        assert_eq!(due(&s, |_| true, false).count(), 0, "no arrival, no record");
        let (known, unknown) = persist(&s);
        assert!(known.is_empty() && unknown.contains("0xaa:10"));
        let (s, fx) = step(s, Event::Trusted { today: 12 }, 0);
        assert_eq!(fx, vec![Effect::Persist]);
        assert_eq!(s.pieces["0xaa:10"].arrival, Some(12));
        let (s, fx) = step(s, Event::Trusted { today: 13 }, 0);
        assert!(fx.is_empty());
        assert_eq!(s.pieces["0xaa:10"].arrival, Some(12), "an arrival never moves");
        // A clock read before the named cycle never dates it earlier.
        let (s, _) = step(State::default(), received("0xbb:20", 20, None), 0);
        let (s, _) = step(s, Event::Trusted { today: 19 }, 0);
        assert_eq!(s.pieces["0xbb:20"].arrival, Some(20));
    }

    #[test]
    fn an_arrival_never_goes_back() {
        let (s, _) = step(State::default(), received("0xaa:10", 10, Some(11)), 0);
        // The clock is set back across midnight.
        let (s, _) = step(s, received("0xbb:10", 10, Some(10)), 0);
        assert_eq!(s.pieces["0xbb:10"].arrival, Some(11));
        let (s, _) = step(s, received("0xcc:10", 10, None), 0);
        let (s, _) = step(s, Event::Trusted { today: 10 }, 0);
        assert_eq!(s.pieces["0xcc:10"].arrival, Some(11));
        let (k, u) = persist(&s);
        assert_eq!(restore(&k, &u, &BTreeMap::from([("0xaa:10".into(), 10)]), 12).state.latest, 11);
    }

    /// Settings an older release wrote on a clock that was behind hold an
    /// arrival before the cycle its piece names: restored, it is the named
    /// cycle, as `Received` would have given it, and the latest arrival
    /// follows (Lean's arrivals_after_named, across a restart).
    #[test]
    fn a_restored_arrival_is_never_before_its_named_cycle() {
        let known = BTreeMap::from([("0xaa:10".into(), 8), ("0xbb:6".into(), 7)]);
        let stored = BTreeMap::from([("0xaa:10".into(), 10), ("0xbb:6".into(), 6)]);
        let r = restore(&known, &BTreeSet::new(), &stored, 12);
        assert_eq!(r.state.pieces["0xaa:10"].arrival, Some(10));
        assert_eq!(r.state.pieces["0xbb:6"].arrival, Some(7), "a later arrival stays");
        assert_eq!(r.state.latest, 10);
        // A piece received afterwards never arrives before it.
        let (s, _) = step(r.state, received("0xcc:9", 9, Some(9)), 0);
        assert_eq!(s.pieces["0xcc:9"].arrival, Some(10));
    }

    #[test]
    fn due_once_the_named_cycle_closed_and_orphans_after_the_timeline() {
        let mut s = State::default();
        s.pieces.insert("0xaa:10".into(), Piece { named: 10, arrival: Some(10), orphan: false });
        s.pieces.insert("0xbb:11".into(), Piece { named: 11, arrival: Some(11), orphan: true });
        let closed = |d: u32| d <= 11;
        assert_eq!(due(&s, closed, false).count(), 2);
        assert_eq!(due(&s, closed, true).count(), 0, "nothing while the timeline is owed");
        assert_eq!(due(&s, |d| d < 11, false).count(), 1);
        let (s, _) = step(s, Event::Pruned { floor: 11 }, 0);
        assert_eq!(s.pieces.len(), 1);
    }

    #[test]
    fn a_start_keeps_every_stored_piece_pending_or_drops_the_unstored() {
        let known = BTreeMap::from([("0xaa:10".to_string(), 10), ("0xcc:9".to_string(), 9)]);
        let unknown = BTreeSet::from(["0xdd:10".to_string()]);
        // 0xcc:9's piece never reached the store (a crash between the two
        // writes); 0xbb:10 is in the store only (an older release's crash);
        // 0xee:1 is an old piece from before (the book had it, or will
        // never take it).
        let stored = BTreeMap::from([
            ("0xaa:10".to_string(), 10),
            ("0xbb:10".to_string(), 10),
            ("0xdd:10".to_string(), 10),
            ("0xee:1".to_string(), 1),
        ]);
        // A start the day after: a piece named yesterday can still be taken
        // back, one named the day before cannot (the book refuses it).
        let r = restore(&known, &unknown, &stored, 11);
        assert_eq!(r.unstored, vec!["0xcc:9".to_string()]);
        assert_eq!(r.orphans, vec!["0xbb:10".to_string()]);
        assert_eq!(r.state.pieces["0xbb:10"], Piece { named: 10, arrival: Some(10), orphan: true });
        assert_eq!(r.state.pieces["0xdd:10"].arrival, None);
        assert!(!r.state.pieces.contains_key("0xee:1"));
        // What a start reads back is what the run before kept, the orphan
        // found again as an orphan.
        let (k, u) = persist(&r.state);
        assert!(!k.contains_key("0xbb:10"));
        let again = restore(&k, &u, &stored, 11);
        assert_eq!(again.state, r.state);
    }

    #[test]
    fn random_runs_never_lose_a_stored_piece() {
        let mut seed = 0x6529u64;
        let mut next = |n: u64| {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) % n
        };
        for _ in 0..2_000 {
            let mut s = State::default();
            // What the store holds, and what left on purpose.
            let mut stored: BTreeMap<String, u32> = BTreeMap::new();
            let mut gone: BTreeSet<String> = BTreeSet::new();
            let mut today = 100u32;
            for _ in 0..40 {
                let named = today - next(3) as u32;
                let key = format!("0x{:02x}:{named}", next(6));
                let trusted = next(4) != 0;
                let e = match next(6) {
                    0 | 1 => received(&key, named, trusted.then_some(today)),
                    2 => Event::Trusted { today },
                    3 => Event::Attributed { key: key.clone() },
                    4 => Event::Dropped { key: key.clone(), why: Drop::NotAttributable },
                    _ => {
                        today += 1;
                        Event::Trusted { today }
                    }
                };
                let (n, fx) = step(s.clone(), e.clone(), 0);
                if fx.iter().any(|f| matches!(f, Effect::Illegal { .. })) {
                    assert_eq!(n, s);
                }
                if let Event::Received { key, named, .. } = &e {
                    if !fx.iter().any(|f| matches!(f, Effect::Illegal { .. })) {
                        // Persisted first, then stored.
                        assert_eq!(fx, vec![Effect::Persist]);
                        stored.insert(key.clone(), *named);
                        gone.remove(key);
                    }
                }
                if let Event::Attributed { key } | Event::Dropped { key, .. } = &e {
                    if s.pieces.contains_key(key) {
                        gone.insert(key.clone());
                    }
                }
                // Arrivals never move once set, and never come before the
                // cycle a piece names.
                for (k, p) in &s.pieces {
                    if let (Some(a), Some(q)) = (p.arrival, n.pieces.get(k)) {
                        assert_eq!(q.arrival, Some(a));
                    }
                }
                for p in n.pieces.values() {
                    assert!(p.arrival.is_none_or(|a| a >= p.named), "{p:?}");
                }
                s = n;
                // A restart at any point: every stored piece that did not
                // leave on purpose is still waiting.
                let (k, u) = persist(&s);
                let r = restore(&k, &u, &stored, today);
                for (key, named) in &stored {
                    if !gone.contains(key) && named + ORPHAN_CYCLES >= today {
                        assert!(r.state.pieces.contains_key(key), "{key} lost by a restart");
                    }
                }
                for (key, p) in &s.pieces {
                    assert_eq!(r.state.pieces.get(key), Some(p), "{key} changed by a restart");
                }
            }
        }
    }

    #[test]
    fn the_json_is_plain() {
        assert_eq!(
            serde_json::to_value(received("0xaa:10", 10, None)).unwrap(),
            serde_json::json!({"Received": {"key": "0xaa:10", "named": 10, "today": null}})
        );
        assert_eq!(
            serde_json::to_value(Event::Dropped { key: "k".into(), why: Drop::NoRoster }).unwrap(),
            serde_json::json!({"Dropped": {"key": "k", "why": "NoRoster"}})
        );
    }
}
