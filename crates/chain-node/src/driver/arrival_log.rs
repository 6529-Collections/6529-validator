//! The arrival log: what this node did with each block that reached it,
//! one line for each new block root, at its first copy's outcome, on every
//! node that runs the chain, relays and validators alike. It says the
//! block's slot, root and proposer's key code, the peer and the way it came
//! (gossip, sync, this computer's own), when it came against its slot's
//! start (negative before it), whether it was held (for its slot, or to
//! its backup floor), the verdict and why, and whether and when it was
//! forwarded:
//!
//! `chain: block 5a17c0de at slot 4317, key d4d4d4d4, first copy by gossip
//! from 12D3KooW..., came at -912 ms; held for its slot; valid: accepted
//! at +35 ms, forwarded at +35 ms`
//!
//! A block forwarded is one accepted while the network still waited for
//! its verdict: the hosts then pass it to their meshes.
//!
//! Later copies of a root, and the copies the network answered without the
//! driver (a later copy given the verdict it kept from an earlier copy of
//! the same message, or a copy ignored because the blocks inbox was full),
//! are counted, and so are the lines past the minute's bounds: at most
//! [`LINES_PASSED`] a minute for blocks that passed the copy check and
//! [`LINES_OTHER`] for the rest. The counts go in one line a minute at
//! most, when there is anything to count, so a flood of copies can't fill
//! the log, and every copy is in a line or a count. The minute is real
//! time: a devnet's clock runs some 120 times faster. The times against
//! the slot's start are protocol milliseconds, real ones on mainnet.
//!
//! A root whose first copy wasn't forwarded (a forged copy that came first,
//! one that waited for its parent) gets a second line when a later copy of
//! it is: `a later copy by gossip from P, ... forwarded at T (its first copy
//! wasn't forwarded)`. A copy a home's second host delivers while the first
//! host's copy of the same message waits for its verdict joins that copy's
//! ticket in the bridge and reaches neither the driver nor these counts.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use chain_tx::hash::B32;

use super::chain::{DropWhy, Gossip};
use super::inbox::{Peer, Ticket};
use super::ports::Answered;

/// The most first-copy lines a minute for blocks that passed the copy
/// check: a slot has one block, its backup's at most beside it, so this
/// leaves room for many double proposals.
pub const LINES_PASSED: usize = 60;
/// The most first-copy lines a minute for the other copies.
pub const LINES_OTHER: usize = 20;
/// How often, at most, the counts are said.
pub const COUNT_EVERY: Duration = Duration::from_secs(60);
/// The roots remembered as seen, the oldest forgotten first.
pub const ROOTS_KEPT: usize = 4_096;
/// The tickets remembered with their roots, for the network's answers.
pub const TICKETS_KEPT: usize = 4_096;
/// The last lines kept for a reader (the tests, a status page).
pub const RECENT_KEPT: usize = 64;
/// The roots the count line names with their kept-verdict answers.
const ROOTS_NAMED: usize = 8;

/// How a copy came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Gossip,
    Sync,
    /// This computer's own block, from its proposer duty.
    Own,
    /// Another port's import: the API, the vote check or the mempool's.
    Port,
}

/// Why a first copy was held before it was judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// The engine held it for its slot, which hadn't begun, and its gossip
    /// verdict waited for the slot's start.
    Slot,
    /// A backup's copy held to its slot's boost floor (8.2).
    Floor,
}

/// A copy as the log reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arrival {
    pub slot: u64,
    pub root: B32,
    /// The key field 6 names.
    pub key: B32,
    pub from: Peer,
    pub via: Via,
    /// When it came, from its slot's start.
    pub at_ms: i64,
}

/// A gossip verdict given on a copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Given {
    pub verdict: Gossip,
    /// When, from the copy's slot's start.
    pub at_ms: i64,
    /// Whether the network still waited for it: an Accept then forwards.
    pub in_time: bool,
}

/// What became of a copy, as the engine said it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    Valid,
    /// Invalid by execution, past the copy check.
    Invalid(String),
    BadCopy,
    WaitsForParent,
    WaitsForSlot,
    WaitsForDay(u64),
    BelowSwitch,
    Dropped(DropWhy),
    /// The engine said nothing of it yet.
    Unsaid,
    /// Its verdict was held for its slot and its time ran out first.
    TimeRanOut,
    /// Held for its slot, and the engine let it go for its buffer's bound.
    LetGo,
    /// Held to its floor and dropped there for the slot's proposer's valid
    /// block.
    DroppedAtFloor,
    /// Held for its slot, its place given to a copy of the slot's
    /// proposer's block on the head.
    GaveWay,
    /// A backup's copy held for its slot whose floor comes after its
    /// verdict time: not forwarded before its floor.
    FloorPastTime,
}

impl What {
    /// Whether the copy passed the copy check.
    fn passed(&self) -> bool {
        matches!(self, What::Valid | What::Invalid(_) | What::WaitsForDay(_) | What::BelowSwitch)
    }

    fn words(&self) -> String {
        match self {
            What::Valid => "valid".into(),
            What::Invalid(why) => format!("invalid ({why})"),
            What::BadCopy => "a bad copy".into(),
            What::WaitsForParent => "waits for its parent".into(),
            What::WaitsForSlot => "held for its slot".into(),
            What::WaitsForDay(d) => format!("waits for TDH day {d}"),
            What::BelowSwitch => "below the switch slot, waits".into(),
            What::Dropped(why) => format!("dropped: {}", dropped_words(*why)),
            What::Unsaid => "not judged yet".into(),
            What::TimeRanOut => "its verdict time ran out before its slot began".into(),
            What::LetGo => "let go for the buffer's bound".into(),
            What::DroppedAtFloor => "dropped at its floor for the slot's proposer's valid block".into(),
            What::GaveWay => "its place given to the slot's proposer's copy".into(),
            What::FloorPastTime => "a backup's copy, its floor past its verdict time".into(),
        }
    }
}

fn dropped_words(why: DropWhy) -> &'static str {
    match why {
        DropWhy::Duplicate => "a copy of a block held",
        DropWhy::ParentInvalid => "its parent is invalid",
        DropWhy::ParentNotHeld => "its parent is let go",
        DropWhy::Full => "the buffer is full",
        DropWhy::Evicted => "let go for another copy",
        DropWhy::Finalized => "at or below the finalized slot",
        DropWhy::NotInForce => "a rule version not in force",
        DropWhy::Unjudged => "not judged, an input missing",
        DropWhy::OffRelease => "off the release chain",
    }
}

/// A root's key code, as the node's other lines give it: its first four
/// bytes.
fn short(b: &B32) -> String {
    b[..4].iter().map(|x| format!("{x:02x}")).collect()
}

/// `n` and its noun.
fn counted(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn signed(ms: i64) -> String {
    if ms < 0 {
        format!("{ms} ms")
    } else {
        format!("+{ms} ms")
    }
}

fn peer_words(p: &Peer) -> String {
    match p {
        Peer::Net(id) => id.clone(),
        Peer::Own => "this computer".into(),
    }
}

/// A first copy's line.
pub fn line(a: &Arrival, held: Option<Hold>, what: &What, given: Option<Given>, ticket: bool) -> String {
    let source = match a.via {
        Via::Gossip => format!("first copy by gossip from {}", peer_words(&a.from)),
        Via::Sync => format!("first copy by sync from {}", peer_words(&a.from)),
        Via::Own => "this computer's own".into(),
        Via::Port => format!("first copy from {} through a port", peer_words(&a.from)),
    };
    let mut s = format!(
        "chain: block {} at slot {}, key {}, {source}, came at {}",
        short(&a.root),
        a.slot,
        short(&a.key),
        signed(a.at_ms)
    );
    match held {
        Some(Hold::Slot) => s.push_str("; held for its slot"),
        Some(Hold::Floor) => s.push_str("; held to its floor"),
        None => {}
    }
    s.push_str("; ");
    s.push_str(&what.words());
    if let Some(g) = given {
        let v = match g.verdict {
            Gossip::Accept => "accepted",
            Gossip::Ignore => "ignored",
            Gossip::Reject => "rejected",
        };
        s.push_str(&format!(": {v} at {}", signed(g.at_ms)));
    }
    let fwd = match (a.via, given) {
        (Via::Own, _) => String::new(),
        (Via::Sync, _) => ", not forwarded (a copy by sync)".into(),
        (_, Some(Given { verdict: Gossip::Accept, at_ms, in_time: true })) => {
            format!(", forwarded at {}", signed(at_ms))
        }
        (_, Some(Given { verdict: Gossip::Accept, .. })) => ", not forwarded (accepted after its verdict time)".into(),
        (_, Some(_)) => ", not forwarded".into(),
        (Via::Gossip, None) if ticket => ", not forwarded (no verdict yet)".into(),
        (Via::Gossip, None) => ", not forwarded (its verdict time ran out before it was judged)".into(),
        (Via::Port, None) => String::new(),
    };
    s.push_str(&fwd);
    s
}

/// A later copy's line, for a root whose first copy wasn't forwarded, when
/// this one is.
pub fn later_line(a: &Arrival, given: Given) -> String {
    format!(
        "chain: block {} at slot {}, key {}, a later copy by gossip from {}, came at {}; accepted at {}, forwarded \
         at {} (its first copy wasn't forwarded)",
        short(&a.root),
        a.slot,
        short(&a.key),
        peer_words(&a.from),
        signed(a.at_ms),
        signed(given.at_ms),
        signed(given.at_ms)
    )
}

/// Whether `given` forwarded its copy: an Accept the network still waited
/// for.
fn forwards(given: Option<Given>) -> bool {
    matches!(given, Some(Given { verdict: Gossip::Accept, in_time: true, .. }))
}

/// What was counted in the minute, not said one by one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Counted {
    later: u64,
    later_roots: HashSet<B32>,
    /// Kept-verdict answers by root, each [accepted, ignored, rejected].
    kept: BTreeMap<B32, [u64; 3]>,
    /// Kept-verdict answers whose ticket the log doesn't know.
    kept_unknown: [u64; 3],
    kept_unlisted: u64,
    inbox_full: u64,
    unsaid_passed: u64,
    unsaid_other: u64,
    no_header: u64,
}

impl Counted {
    fn is_empty(&self) -> bool {
        *self == Counted::default()
    }
}

fn index(g: Gossip) -> usize {
    match g {
        Gossip::Accept => 0,
        Gossip::Ignore => 1,
        Gossip::Reject => 2,
    }
}

/// A first copy held: the copy, why, what the engine said of its root
/// meanwhile, and its ticket.
type Pending = (Arrival, Hold, Option<What>, Option<Ticket>);

/// The log's state: the roots seen, each with whether a copy of it was
/// forwarded, the first copies whose line waits for their outcome, the
/// minute's bounds and counts.
#[derive(Debug, Default)]
pub struct ArrivalLog {
    seen: HashMap<B32, bool>,
    seen_order: VecDeque<B32>,
    tickets: HashMap<Ticket, B32>,
    ticket_order: VecDeque<Ticket>,
    /// First copies held, their line waiting for the outcome.
    pending: BTreeMap<B32, Pending>,
    minute: Option<Instant>,
    said: [usize; 2],
    counted: Counted,
    recent: VecDeque<String>,
}

impl ArrivalLog {
    pub fn new() -> ArrivalLog {
        ArrivalLog::default()
    }

    /// A copy came, `a`, under `ticket` when it has one: whether it is its
    /// root's first. A later copy is counted.
    pub fn came(&mut self, a: &Arrival, ticket: Option<Ticket>) -> bool {
        if let Some(t) = ticket {
            if self.tickets.insert(t, a.root).is_none() {
                self.ticket_order.push_back(t);
                if self.ticket_order.len() > TICKETS_KEPT {
                    if let Some(old) = self.ticket_order.pop_front() {
                        self.tickets.remove(&old);
                    }
                }
            }
        }
        if self.seen.contains_key(&a.root) {
            self.counted.later += 1;
            self.counted.later_roots.insert(a.root);
            return false;
        }
        self.seen.insert(a.root, false);
        self.seen_order.push_back(a.root);
        if self.seen_order.len() > ROOTS_KEPT {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }

    /// A copy whose header doesn't read, so no root names it: counted.
    pub fn no_header(&mut self) {
        self.counted.no_header += 1;
    }

    /// The first copy `a`, under `ticket` when it has one, is held before it
    /// is judged: its line waits for [`ArrivalLog::outcome`].
    pub fn held(&mut self, a: Arrival, hold: Hold, ticket: Option<Ticket>) {
        self.pending.insert(a.root, (a, hold, None, ticket));
    }

    /// Whether the first copy of `root` is held, its line waiting.
    pub fn is_held(&self, root: &B32) -> bool {
        self.pending.contains_key(root)
    }

    /// The engine said `what` of `root`: kept for a first copy held, whose
    /// line says it once its verdict goes out. The first word stands.
    pub fn engine_said(&mut self, root: &B32, what: What) {
        if let Some((_, _, w, _)) = self.pending.get_mut(root) {
            w.get_or_insert(what);
        }
    }

    /// The outcome of a copy of `root` held under `ticket`: when it is the
    /// root's first copy, its line, with what the engine said of it, or
    /// `what` when it said nothing; else a later copy, said when it is
    /// forwarded and no copy of its root was ([`ArrivalLog::later`]), `copy`
    /// naming it.
    pub fn outcome(
        &mut self,
        root: &B32,
        ticket: Option<Ticket>,
        what: What,
        given: Option<Given>,
        copy: Option<&Arrival>,
        now: Instant,
    ) {
        if self.pending.get(root).is_some_and(|p| p.3 == ticket) {
            let Some((a, hold, said, _)) = self.pending.remove(root) else { return };
            let what = match what {
                What::Unsaid => said.unwrap_or(What::Unsaid),
                w => w,
            };
            self.say(&a, Some(hold), &what, given, ticket.is_some() || given.is_some(), now);
        } else if let Some(a) = copy {
            self.later(a, given, now);
        }
    }

    /// A later copy `a` and its verdict: said when it is forwarded and no
    /// copy of its root was before, within the minute's bounds for blocks
    /// that passed the copy check.
    pub fn later(&mut self, a: &Arrival, given: Option<Given>, now: Instant) {
        let Some(g) = given.filter(|_| forwards(given)) else { return };
        let Some(sent) = self.seen.get_mut(&a.root) else { return };
        if *sent {
            return;
        }
        *sent = true;
        self.roll(now);
        if self.said[0] >= LINES_PASSED {
            self.counted.unsaid_passed += 1;
            return;
        }
        self.said[0] += 1;
        let l = later_line(a, g);
        tracing::info!("{l}");
        self.keep(l);
    }

    /// A first copy's line, within the minute's bounds; past them counted.
    pub fn say(
        &mut self,
        a: &Arrival,
        held: Option<Hold>,
        what: &What,
        given: Option<Given>,
        ticket: bool,
        now: Instant,
    ) {
        if forwards(given) {
            if let Some(sent) = self.seen.get_mut(&a.root) {
                *sent = true;
            }
        }
        self.roll(now);
        let passed = what.passed();
        let (i, bound) = if passed { (0, LINES_PASSED) } else { (1, LINES_OTHER) };
        if self.said[i] >= bound {
            if passed {
                self.counted.unsaid_passed += 1;
            } else {
                self.counted.unsaid_other += 1;
            }
            return;
        }
        self.said[i] += 1;
        let l = line(a, held, what, given, ticket);
        tracing::info!("{l}");
        self.keep(l);
    }

    /// What the network answered without the driver since its last call.
    pub fn answered(&mut self, a: Answered) {
        for (t, g) in a.kept {
            match self.tickets.get(&t) {
                Some(root) => self.counted.kept.entry(*root).or_default()[index(g)] += 1,
                None => self.counted.kept_unknown[index(g)] += 1,
            }
        }
        self.counted.kept_unlisted += a.unlisted;
        self.counted.inbox_full += a.inbox_full;
    }

    /// The minute's counts, at most once [`COUNT_EVERY`]: said when there
    /// is anything to count.
    pub fn tick(&mut self, now: Instant) {
        let Some(start) = self.minute else {
            self.minute = Some(now);
            return;
        };
        if now.saturating_duration_since(start) < COUNT_EVERY {
            return;
        }
        if let Some(l) = self.counts() {
            tracing::info!("{l}");
            self.keep(l);
        }
        self.counted = Counted::default();
        self.said = [0, 0];
        self.minute = Some(now);
    }

    /// A new minute for the bounds, when one has gone by: what was counted
    /// is said first.
    fn roll(&mut self, now: Instant) {
        if self.minute.is_none_or(|m| now.saturating_duration_since(m) >= COUNT_EVERY) {
            self.tick(now);
        }
    }

    /// The count line, or `None` with nothing counted.
    fn counts(&self) -> Option<String> {
        let c = &self.counted;
        if c.is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        if c.later > 0 {
            parts.push(format!(
                "{} of {} reached the engine",
                counted(c.later, "later copy", "later copies"),
                counted(c.later_roots.len() as u64, "block", "blocks")
            ));
        }
        let kept: [u64; 3] = c.kept.values().chain(std::iter::once(&c.kept_unknown)).fold([0; 3], |mut t, k| {
            for (t, k) in t.iter_mut().zip(k) {
                *t += k;
            }
            t
        });
        let kept_all = kept.iter().sum::<u64>() + c.kept_unlisted;
        if kept_all > 0 {
            let mut s = format!(
                "the network answered {kept_all} more from the verdict it kept, without the engine ({} accepted, {} \
                 ignored, {} rejected",
                kept[0], kept[1], kept[2]
            );
            if c.kept_unlisted > 0 {
                s.push_str(&format!(", {} not listed", c.kept_unlisted));
            }
            s.push(')');
            let named: Vec<String> = c
                .kept
                .iter()
                .filter(|(_, k)| k[1] > 0)
                .take(ROOTS_NAMED)
                .map(|(r, k)| format!("{} x{}", short(r), k[1]))
                .collect();
            if !named.is_empty() {
                s.push_str(&format!(", ignored for blocks {}", named.join(", ")));
            }
            parts.push(s);
        }
        if c.inbox_full > 0 {
            parts.push(format!("{} ignored with the blocks inbox full", c.inbox_full));
        }
        if c.unsaid_passed + c.unsaid_other > 0 {
            parts.push(format!(
                "{} first copies past the minute's lines ({} that passed the copy check, {} others)",
                c.unsaid_passed + c.unsaid_other,
                c.unsaid_passed,
                c.unsaid_other
            ));
        }
        if c.no_header > 0 {
            parts.push(format!("{} copies with no block header", c.no_header));
        }
        Some(format!("chain: block copies in the last minute: {}", parts.join("; ")))
    }

    fn keep(&mut self, l: String) {
        if self.recent.len() == RECENT_KEPT {
            self.recent.pop_front();
        }
        self.recent.push_back(l);
    }

    /// The last lines said, oldest first.
    pub fn recent(&self) -> impl Iterator<Item = &str> + '_ {
        self.recent.iter().map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(n: u8) -> B32 {
        let mut r = [0u8; 32];
        r[0] = n;
        r[1] = 0xab;
        r
    }

    fn arrival(n: u8, via: Via, at_ms: i64) -> Arrival {
        Arrival { slot: 40, root: root(n), key: [0xd4; 32], from: Peer::Net("12D3KooWpeer".into()), via, at_ms }
    }

    fn given(verdict: Gossip, at_ms: i64, in_time: bool) -> Option<Given> {
        Some(Given { verdict, at_ms, in_time })
    }

    /// Each way a first copy can go, in its own words.
    #[test]
    fn a_first_copys_line_says_how_it_came_and_what_became_of_it() {
        let a = arrival(1, Via::Gossip, -912);
        assert_eq!(
            line(&a, Some(Hold::Slot), &What::Valid, given(Gossip::Accept, 35, true), true),
            "chain: block 01ab0000 at slot 40, key d4d4d4d4, first copy by gossip from 12D3KooWpeer, came at -912 ms; \
             held for its slot; valid: accepted at +35 ms, forwarded at +35 ms"
        );
        let a = arrival(1, Via::Gossip, 240);
        assert_eq!(
            line(&a, None, &What::WaitsForParent, given(Gossip::Ignore, 241, true), true),
            "chain: block 01ab0000 at slot 40, key d4d4d4d4, first copy by gossip from 12D3KooWpeer, came at +240 ms; \
             waits for its parent: ignored at +241 ms, not forwarded"
        );
        let l = line(&a, None, &What::Valid, given(Gossip::Accept, 2_300, false), true);
        assert!(l.ends_with("valid: accepted at +2300 ms, not forwarded (accepted after its verdict time)"), "{l}");
        let l = line(&a, None, &What::BadCopy, given(Gossip::Reject, 241, true), true);
        assert!(l.ends_with("a bad copy: rejected at +241 ms, not forwarded"), "{l}");
        let l = line(&a, None, &What::Invalid("0x0401".into()), given(Gossip::Accept, 241, true), true);
        assert!(l.ends_with("invalid (0x0401): accepted at +241 ms, forwarded at +241 ms"), "{l}");
        let l = line(&a, Some(Hold::Slot), &What::TimeRanOut, given(Gossip::Ignore, 1_200, false), true);
        assert!(
            l.ends_with(
                "held for its slot; its verdict time ran out before its slot began: ignored at +1200 ms, not forwarded"
            ),
            "{l}"
        );
        let l = line(&a, None, &What::Valid, None, false);
        assert!(l.ends_with("valid, not forwarded (its verdict time ran out before it was judged)"), "{l}");
        let l = line(&arrival(2, Via::Sync, 5_210), None, &What::Valid, None, false);
        assert!(
            l.contains("first copy by sync from 12D3KooWpeer, came at +5210 ms; valid, not forwarded (a copy by sync)"),
            "{l}"
        );
        let l = line(&Arrival { from: Peer::Own, ..arrival(3, Via::Own, 3) }, None, &What::Valid, None, false);
        assert!(l.ends_with("key d4d4d4d4, this computer's own, came at +3 ms; valid"), "{l}");
        let l = line(&a, Some(Hold::Floor), &What::DroppedAtFloor, given(Gossip::Ignore, 14_600, true), true);
        assert!(
            l.contains("held to its floor; dropped at its floor for the slot's proposer's valid block: ignored"),
            "{l}"
        );
    }

    /// One line for each root, at its first copy; a later copy is counted,
    /// in the minute's line, once a minute at most and only with something
    /// to count.
    #[test]
    fn one_line_a_root_and_later_copies_counted_once_a_minute() {
        let mut log = ArrivalLog::new();
        let t0 = Instant::now();
        log.tick(t0);
        let a = arrival(1, Via::Gossip, 10);
        assert!(log.came(&a, Some(1)));
        log.say(&a, None, &What::Valid, given(Gossip::Accept, 11, true), true, t0);
        assert!(!log.came(&a, Some(2)), "a later copy");
        assert!(!log.came(&a, Some(3)));
        assert!(log.came(&arrival(2, Via::Gossip, 10), Some(4)));
        log.tick(t0 + Duration::from_secs(30));
        assert_eq!(log.recent().count(), 1, "no count line within the minute");
        log.tick(t0 + Duration::from_secs(61));
        let last = log.recent().last().unwrap().to_string();
        assert_eq!(last, "chain: block copies in the last minute: 2 later copies of 1 block reached the engine");
        log.tick(t0 + Duration::from_secs(200));
        assert_eq!(log.recent().count(), 2, "nothing counted, nothing said");
    }

    /// Past the minute's bounds a first copy is counted, by whether it
    /// passed the copy check; the next minute says lines again.
    #[test]
    fn a_flood_of_first_copies_is_bounded_and_counted() {
        let mut log = ArrivalLog::new();
        let t0 = Instant::now();
        log.tick(t0);
        for i in 0..(LINES_OTHER + 5) {
            let a = Arrival { root: [i as u8; 32], ..arrival(0, Via::Gossip, 1) };
            assert!(log.came(&a, None));
            log.say(&a, None, &What::BadCopy, given(Gossip::Reject, 2, true), true, t0);
        }
        let a = Arrival { root: [200; 32], ..arrival(0, Via::Gossip, 1) };
        log.say(&a, None, &What::Valid, given(Gossip::Accept, 2, true), true, t0);
        assert_eq!(log.recent().count(), LINES_OTHER + 1, "the valid block still has its line");
        log.tick(t0 + Duration::from_secs(60));
        assert_eq!(
            log.recent().last().unwrap(),
            "chain: block copies in the last minute: 5 first copies past the minute's lines (0 that passed the copy \
             check, 5 others)"
        );
        let b = Arrival { root: [201; 32], ..arrival(0, Via::Gossip, 1) };
        log.say(&b, None, &What::BadCopy, given(Gossip::Reject, 2, true), true, t0 + Duration::from_secs(61));
        assert!(log.recent().last().unwrap().contains("a bad copy"), "a new minute");
    }

    /// A held first copy's line waits for its outcome, and says what the
    /// engine said of the root meanwhile.
    #[test]
    fn a_held_first_copy_is_said_at_its_outcome() {
        let mut log = ArrivalLog::new();
        let t0 = Instant::now();
        let a = arrival(1, Via::Gossip, -900);
        assert!(log.came(&a, Some(1)));
        log.held(a.clone(), Hold::Slot, Some(1));
        assert!(log.is_held(&a.root));
        assert_eq!(log.recent().count(), 0);
        log.engine_said(&a.root, What::Valid);
        log.engine_said(&a.root, What::Dropped(DropWhy::Duplicate));
        log.outcome(&a.root, Some(1), What::Unsaid, given(Gossip::Accept, 5, true), None, t0);
        let l = log.recent().last().unwrap();
        assert!(l.ends_with("came at -900 ms; held for its slot; valid: accepted at +5 ms, forwarded at +5 ms"), "{l}");
        assert!(!log.is_held(&a.root));
    }

    /// The network's answers without the driver are counted by root, from
    /// the ticket of the copy whose verdict they repeat, and the roots
    /// answered Ignore are named.
    #[test]
    fn the_networks_answers_are_counted_by_root() {
        let mut log = ArrivalLog::new();
        let t0 = Instant::now();
        log.tick(t0);
        let a = arrival(1, Via::Gossip, -3_000);
        log.came(&a, Some(7));
        log.answered(Answered {
            kept: vec![(7, Gossip::Ignore), (7, Gossip::Ignore), (9, Gossip::Accept)],
            unlisted: 1,
            inbox_full: 2,
        });
        log.tick(t0 + Duration::from_secs(60));
        assert_eq!(
            log.recent().last().unwrap(),
            format!(
                "chain: block copies in the last minute: the network answered 4 more from the verdict it kept, \
                 without the engine (1 accepted, 2 ignored, 0 rejected, 1 not listed), ignored for blocks {} x2; 2 \
                 ignored with the blocks inbox full",
                short(&root(1))
            )
        );
    }

    /// A forged copy that came first has the root's line, rejected; the
    /// genuine copy, held under another ticket and forwarded later, gets a
    /// line of its own, once. A later copy forwarded after one that was says
    /// nothing.
    #[test]
    fn a_later_copy_forwarded_after_a_first_that_wasnt_is_said() {
        let mut log = ArrivalLog::new();
        let t0 = Instant::now();
        let forged = Arrival { from: Peer::Net("forger".into()), ..arrival(1, Via::Gossip, -900) };
        let genuine = Arrival { from: Peer::Net("proposer".into()), ..arrival(1, Via::Gossip, -850) };
        assert!(log.came(&forged, Some(2)));
        log.held(forged.clone(), Hold::Slot, Some(2));
        assert!(!log.came(&genuine, Some(1)));
        log.engine_said(&forged.root, What::BadCopy);
        log.outcome(&forged.root, Some(2), What::Unsaid, given(Gossip::Reject, 5, true), Some(&forged), t0);
        log.outcome(&forged.root, Some(1), What::Unsaid, given(Gossip::Accept, 5, true), Some(&genuine), t0);
        log.outcome(&forged.root, Some(1), What::Unsaid, given(Gossip::Accept, 6, true), Some(&genuine), t0);
        let lines: Vec<&str> = log.recent().collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].ends_with(
                "first copy by gossip from forger, came at -900 ms; held for its slot; a bad copy: rejected at +5 ms, \
                 not forwarded"
            ),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].ends_with(
                "a later copy by gossip from proposer, came at -850 ms; accepted at +5 ms, forwarded at +5 ms (its \
                 first copy wasn't forwarded)"
            ),
            "{}",
            lines[1]
        );
        let mut log = ArrivalLog::new();
        assert!(log.came(&forged, Some(2)));
        log.say(&forged, None, &What::BadCopy, given(Gossip::Reject, -900, true), true, t0);
        assert!(!log.came(&genuine, Some(1)));
        log.later(&genuine, given(Gossip::Accept, -849, true), t0);
        log.later(&genuine, given(Gossip::Accept, -848, true), t0);
        let lines: Vec<&str> = log.recent().collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(
            lines[1],
            "chain: block 01ab0000 at slot 40, key d4d4d4d4, a later copy by gossip from proposer, came at -850 ms; \
             accepted at -849 ms, forwarded at -849 ms (its first copy wasn't forwarded)"
        );
    }

    /// The roots and tickets kept are bounded: the oldest go first.
    #[test]
    fn the_roots_and_tickets_kept_are_bounded() {
        let mut log = ArrivalLog::new();
        for i in 0..(ROOTS_KEPT + 10) as u32 {
            let mut r = [0u8; 32];
            r[..4].copy_from_slice(&i.to_be_bytes());
            log.came(&Arrival { root: r, ..arrival(0, Via::Gossip, 0) }, Some(u64::from(i)));
        }
        assert_eq!(log.seen.len(), ROOTS_KEPT);
        assert_eq!(log.tickets.len(), TICKETS_KEPT);
        assert!(!log.seen.contains_key(&[0; 32]), "the first root forgotten");
    }
}
