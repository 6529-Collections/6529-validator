//! Who may write the lease (P53 §6.2), and what each entry changes.
//!
//! [`protocol::lease::LeaseBook`] is the lease: per account, the cycles it
//! cast a valid in-window vote in. An account is live for N if one is in
//! `[N - 7, N]`. This machine names where an entry comes from, so every
//! writer goes through one rule, and says which cycles' rosters an entry
//! changes, in place of the loops that marked every roster stale.
//!
//! Sources: a vote, the signers of this node's FINAL certificate, the
//! signers of a peer's FINAL certificate that verified here, the lease
//! peers' certificates gave (a join, the catch-up), and a new chain's seed.
//! `PeerFinal` carries whether this node's own clock says the cycle is
//! final, so a later rule (at a set day) can need it; it records either
//! way. A prune on a clock this node doesn't trust is refused: a clock
//! stepped forward would prune the lease for good.
//!
//! Pure. The state is the book; [`Book`] is its form in the vectors.

use protocol::lease::LeaseBook;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The machine's name in the transition log and the illegal-move report.
pub const MACHINE: &str = "lease";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// An entry for cycle m makes its account live for m to m + this: the
    /// rosters an entry changes. The book itself counts with the
    /// protocol's `LEASE_CYCLES`, which this must equal.
    pub lease_cycles: u32,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg { lease_cycles: keys::provisional::LEASE_CYCLES }
    }
}

/// The lease in the vectors' form: account ID (`0x` hex) to cycles.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Book {
    pub voted: BTreeMap<String, BTreeSet<u32>>,
}

impl Book {
    pub fn of(l: &LeaseBook) -> Book {
        Book { voted: l.iter().map(|(c, s)| (node_api::hex::h32(c), s.clone())).collect() }
    }

    /// The book; an account ID that is not 32 bytes of hex is left out.
    pub fn to_lease(&self) -> LeaseBook {
        let mut l = LeaseBook::new();
        for (c, cycles) in &self.voted {
            if let Ok(cid) = node_api::hex::parse32(c) {
                for d in cycles {
                    l.record(cid, *d);
                }
            }
        }
        l
    }
}

/// Where an entry comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A valid in-window vote of `cid` for `cycle`.
    Vote { cid: String, cycle: u32 },
    /// The signers' accounts of this node's FINAL certificate.
    OwnFinal { cids: Vec<String>, cycle: u32 },
    /// The signers' accounts of a peer's FINAL certificate that verified
    /// here; `final_here`: this node's clock says the cycle is final.
    PeerFinal { cids: Vec<String>, cycle: u32, final_here: bool },
    /// What peers' certificates gave: a join's walk, the catch-up.
    FromPeers { entries: Vec<(String, u32)> },
    /// A new chain's seed: the accounts of its first checkpoint's roster.
    Seed { cids: Vec<String>, cycle: u32 },
    /// Forget cycles below `floor`; `trusted`: the clock is trusted.
    Prune { floor: u32, trusted: bool },
}

/// Why an event changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    /// A prune on a clock this node doesn't trust.
    Untrusted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// The rosters of cycles `from` to `to` may change: built again unless
    /// certified.
    RostersStale {
        from: u32,
        to: u32,
    },
    Refused {
        why: Refusal,
    },
    /// Never produced (no event is out of place); the shared shape.
    Illegal {
        from: String,
        event: String,
    },
}

/// An event on the book itself, as the node keeps it.
pub fn apply(cfg: &Cfg, book: &mut LeaseBook, e: &Event) -> Vec<Effect> {
    let entries: Vec<(String, u32)> = match e {
        Event::Vote { cid, cycle } => vec![(cid.clone(), *cycle)],
        Event::OwnFinal { cids, cycle } | Event::PeerFinal { cids, cycle, .. } | Event::Seed { cids, cycle } => {
            cids.iter().map(|c| (c.clone(), *cycle)).collect()
        }
        Event::FromPeers { entries } => entries.clone(),
        Event::Prune { floor, trusted } => {
            if !trusted {
                return vec![Effect::Refused { why: Refusal::Untrusted }];
            }
            // `LeaseBook::prune(n)` keeps the entries from `n` less the
            // protocol's lease: this keeps every entry from `floor`.
            book.prune(floor.saturating_add(keys::provisional::LEASE_CYCLES));
            return vec![];
        }
    };
    let mut new: Option<(u32, u32)> = None;
    for (c, d) in entries {
        let Ok(cid) = node_api::hex::parse32(&c) else { continue };
        if book.last_vote(&cid, d) != Some(d) {
            book.record(cid, d);
            new = Some(new.map_or((d, d), |(lo, hi)| (lo.min(d), hi.max(d))));
        }
    }
    match new {
        Some((lo, hi)) => vec![Effect::RostersStale { from: lo, to: hi.saturating_add(cfg.lease_cycles) }],
        None => vec![],
    }
}

/// One event. Pure: `now` is not read (the prune carries its own trust).
pub fn step(cfg: &Cfg, s: Book, e: Event, _now: u64) -> (Book, Vec<Effect>) {
    let mut book = s.to_lease();
    let fx = apply(cfg, &mut book, &e);
    (Book::of(&book), fx)
}

/// The lease half of live for cycle `n` (P53 §6.2).
pub fn is_live(book: &LeaseBook, cid: &[u8; 32], n: u32) -> bool {
    book.is_live(cid, n)
}

/// Whether this node holds a lease of its own for the eight cycles before
/// `today` (any account recorded live in one of them): a node that was
/// live then asks peers for no lease and no exclusion timeline (security
/// re-review N1).
pub fn holds_own_lease(book: &LeaseBook, today: u32) -> bool {
    let from = today.saturating_sub(keys::provisional::LEASE_CYCLES + 1);
    book.iter().any(|(_, cycles)| cycles.range(from..today).next().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(n: u8) -> String {
        format!("0x{:064x}", n)
    }

    #[test]
    fn each_source_records_and_says_which_rosters_change() {
        let cfg = Cfg::default();
        let (b, fx) = step(&cfg, Book::default(), Event::Vote { cid: cid(1), cycle: 20765 }, 0);
        assert_eq!(fx, vec![Effect::RostersStale { from: 20765, to: 20772 }]);
        assert_eq!(b.voted[&cid(1)], BTreeSet::from([20765]));
        // The same entry again changes nothing.
        let (b2, fx) = step(&cfg, b.clone(), Event::OwnFinal { cids: vec![cid(1)], cycle: 20765 }, 0);
        assert!(fx.is_empty());
        assert_eq!(b2, b);
        // A peer's FINAL records whatever this node's clock says.
        for final_here in [false, true] {
            let (_, fx) = step(&cfg, b.clone(), Event::PeerFinal { cids: vec![cid(2)], cycle: 20764, final_here }, 0);
            assert_eq!(fx, vec![Effect::RostersStale { from: 20764, to: 20771 }]);
        }
        let e = Event::FromPeers { entries: vec![(cid(3), 20758), (cid(4), 20760)] };
        let (b, fx) = step(&cfg, b, e, 0);
        assert_eq!(fx, vec![Effect::RostersStale { from: 20758, to: 20767 }]);
        let (b, fx) = step(&cfg, b, Event::Seed { cids: vec![cid(5)], cycle: 20764 }, 0);
        assert_eq!(fx.len(), 1);
        assert_eq!(b.voted.len(), 4);
        // A malformed account ID is left out.
        let (b2, fx) = step(&cfg, b.clone(), Event::Vote { cid: "0x12".into(), cycle: 20765 }, 0);
        assert!(fx.is_empty());
        assert_eq!(b2, b);
    }

    #[test]
    fn a_prune_needs_a_trusted_clock_and_keeps_who_is_live() {
        let cfg = Cfg::default();
        let mut l = LeaseBook::new();
        let a = [1u8; 32];
        l.record(a, 100);
        l.record(a, 110);
        let s = Book::of(&l);
        let (s2, fx) = step(&cfg, s.clone(), Event::Prune { floor: 105, trusted: false }, 0);
        assert_eq!(fx, vec![Effect::Refused { why: Refusal::Untrusted }]);
        assert_eq!(s2, s);
        // Cycles below 105 go: who is live at 105 + 7 or later is not
        // changed.
        let (s3, fx) = step(&cfg, s, Event::Prune { floor: 105, trusted: true }, 0);
        assert!(fx.is_empty());
        let l3 = s3.to_lease();
        for n in 112..=118 {
            assert_eq!(l3.is_live(&a, n), l.is_live(&a, n), "n = {n}");
        }
        assert_eq!(l3.last_vote(&a, 200), Some(110));
        assert_eq!(l3.last_vote(&a, 109), None, "100 went");
    }

    #[test]
    fn holds_its_own_lease_only_inside_the_window_before_today() {
        let mut l = LeaseBook::new();
        let today = 20765;
        assert!(!holds_own_lease(&l, today), "a new node");
        l.record([1; 32], today);
        assert!(!holds_own_lease(&l, today), "today's votes are not the window");
        l.record([1; 32], today - 9);
        assert!(!holds_own_lease(&l, today), "back after more than eight cycles away");
        l.record([1; 32], today - 8);
        assert!(holds_own_lease(&l, today), "live within the window");
    }

    #[test]
    fn the_book_round_trips() {
        let mut l = LeaseBook::new();
        l.record([7; 32], 5);
        l.record([7; 32], 9);
        l.record([8; 32], 1);
        assert_eq!(Book::of(&Book::of(&l).to_lease()), Book::of(&l));
        let j = serde_json::to_value(Book::of(&l)).unwrap();
        assert_eq!(j["voted"][node_api::hex::h32(&[7; 32])], serde_json::json!([5, 9]));
    }
}
