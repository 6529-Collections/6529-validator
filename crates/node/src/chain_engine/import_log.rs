//! What the engine holds back or refuses, said. The engine logs nothing
//! itself; its snapshot carries the blocks waiting for one of this node's
//! TDH days, the lowest of them that can hold the chain back, and the
//! latest blocks it refused ([`chain_node::driver::snapshot`]). Before, a node
//! whose chain stopped at a block waiting for a day it never computed said
//! nothing about it (the join devnet of 15 Nov, node-3 at height 23). This
//! says them:
//!
//! - **The log.** Each block waiting for a TDH day is said at info when it
//!   starts to wait, with its proposer's key, slot, root and day, and again
//!   when it no longer waits, so a reader can count them. A hold that lasts
//!   an hour is said at warn, and its end after that at info. Refused
//!   blocks, each once, at most [`LINES_A_MINUTE`] a minute: at warn when
//!   invalid, a copy that failed its check, on an invalid parent, or naming
//!   a rule version this release doesn't run; at info when its parent is
//!   one this node no longer holds, as a branch finality let go leaves its
//!   copies. Blocks let go because a bound was full or a later copy took
//!   their place, which a catch-up meets all the time, are only counted,
//!   and the count, with the refusals past the minute's bound, goes in a
//!   line a minute, at the highest level of what it counts.
//!   A block that applies an old day (2.8 step 7) waits for the day's lists,
//!   fetched from the chain: its lines say "is fetching TDH day N from the
//!   chain".
//! - **The alert.** CHAIN_DAY_MISSING ([`node_api::chain_off::day_missing`])
//!   once the chain here has been held back [`ALERT_AFTER_MS`] of real time
//!   at a block that applies a TDH day this node hasn't worked out, or, for
//!   an old day, one it is still fetching
//!   ([`node_api::chain_off::day_fetching`]). A hold
//!   is one of two things the whole hour: other validators (two keys or
//!   more) built on one waiting block, wherever this node's own blocks move
//!   its head; or the head hasn't moved, with a block waiting for the day
//!   built on it. The first comes first when both are there. A head that
//!   moves starts the second again. The same block holding on keeps its
//!   hour when its kind changes (others' copies come, or go with a new
//!   engine); a built-on hold on another block starts an hour of its own,
//!   in place of one running on the head. A waiting block off the head that
//!   nobody built on never counts (16 Nov, the live chain: a side block
//!   applying day 20770 raised rc.19's alert on every node while the head
//!   moved on). The blocks built on a waiting block are copies not judged
//!   yet, so a peer could fake a hold of the first kind, but only for as
//!   long as the waiting block stays, which is until finality passes its
//!   parent; and it raises an alert, nothing else. Counting the peers they
//!   came from wouldn't help: a validator behind its sentries takes most
//!   copies from one of two peers. When the wait is full of side
//!   blocks, which a finality stall can leave there, a new block for the
//!   day is turned away and can't start a hold until they go.
//!   A block can come before its day on any node slower than the two
//!   thirds whose certificate let the day onto the chain; once the day is
//!   written the engine is woken and the block goes in, so a wait of
//!   minutes, even most of an hour, is a slow day, not a missing one.
//!
//! **Real time, not the chain's.** The daily path works a day out in real
//! time, while a devnet runs the chain's clock some 120 to 150 times
//! faster: an hour of it there was under half a real minute, and every
//! slow devnet day would have raised the alert. The hour and the minute's
//! count are real time ([`Watch::read`]'s clock, started with the watch).
//!
//! The daily driver reads it each pass, beside the own turns' alerts
//! ([`super::run::ChainRun::turn_alerts_fn`]); a read that finds the
//! snapshot busy keeps what the last one found. It changes nothing in the
//! engine.

use std::collections::BTreeMap;
use std::sync::Mutex;

use chain_node::driver::chain::DropWhy;
use chain_node::driver::inbox::Peer;
use chain_node::driver::snapshot::{Refusal, Refused, Snapshot, TdhHeld};
use chain_tx::hash::B32;
use node_api::chain_off::{
    day_fetching, day_missing, day_missing_past_horizon, missing_date, OwnDay, CHAIN_DAY_MISSING,
};
use node_api::types::{AlertLevel, CycleState};

/// The most refused blocks said one by one in a minute; the rest are
/// counted in the minute's line, so a peer that floods bad blocks can't
/// flood the log.
pub const LINES_A_MINUTE: usize = 8;

/// How often the count of what wasn't said one by one goes in the log.
pub const COUNT_EVERY_MS: u64 = 60_000;

/// How long, in real time, a block waiting for a TDH day holds the chain
/// back before CHAIN_DAY_MISSING: an hour.
pub const ALERT_AFTER_MS: u64 = 3_600_000;

/// A line for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// At warn, else info.
    pub warn: bool,
    pub text: String,
}

/// What the log has said, and what holds the chain back at a TDH day.
#[derive(Debug, Default)]
pub struct Said {
    /// The last snapshot's pass count: a lower one is a new engine, whose
    /// refusals are numbered from 1 again.
    passes: u64,
    /// The last refusal said or counted.
    seq: u64,
    /// The minute's start, the refusals said one by one in it, those only
    /// counted (and whether one of them is a warn), and the blocks let go
    /// for a bound.
    minute_ms: Option<u64>,
    listed: usize,
    unlisted: u64,
    unlisted_warn: bool,
    bounded: u64,
    /// The waiting blocks said, by root: each is said once when it starts
    /// to wait and once when it no longer does.
    named: BTreeMap<B32, TdhHeld>,
    /// The last step-7 comparison with a day worked out again said.
    compared: u64,
    /// The last block kept said, and the blocks taken by sync since the
    /// last sync line: how many, their first and last slots, and when the
    /// first came (ms, real time).
    arrived: u64,
    synced: Option<(u64, u64, u64, u64)>,
    waiting: Option<Waiting>,
}

/// What an hour of CHAIN_DAY_MISSING runs on: a block other validators
/// built on, wherever this node's head goes (its own blocks move it), or a
/// head that hasn't moved with a block waiting for the day built on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hold {
    Head { head: B32, day: u32 },
    BuiltOn { root: B32 },
}

fn hold_of(b: &TdhHeld) -> Hold {
    if b.built_on {
        Hold::BuiltOn { root: b.root }
    } else {
        Hold::Head { head: b.head, day: b.day }
    }
}

/// The chain held back at a block waiting for a TDH day: the block
/// (`chain_node::driver::snapshot::holding`), for the words; what holds it;
/// since when; and whether its hour was said.
#[derive(Clone, Copy, Debug)]
struct Waiting {
    block: TdhHeld,
    hold: Hold,
    since_ms: u64,
    late: bool,
}

/// The block's place in a line: its slot and its short root.
fn at_words(h: &TdhHeld) -> String {
    format!("the block at slot {} ({})", h.slot, short(&h.root))
}

/// A TDH day in a line: its number and its date.
fn day_words(day: u32) -> String {
    format!("TDH day {day} ({})", node_api::updates::date_words(day))
}

/// A step-7 comparison with a day this node worked out again from its own
/// Ethereum data (the backfill), said once: a match is evidence that the
/// day is the network's; a block that differs isn't taken and isn't marked
/// invalid. Below the switch slot the comparison is said, never counted
/// for the day's gate.
fn compared_line(c: &chain_node::engine::import::Compared) -> Line {
    let (key, at) = (short(&c.proposer), format!("block at slot {} ({})", c.slot, short(&c.root)));
    if c.matched {
        return Line {
            warn: false,
            text: format!(
                "chain: key {key}'s {at} applies {} exactly as this validator worked it out again (item {})",
                day_words(c.day),
                short(&c.ours)
            ),
        };
    }
    Line {
        warn: true,
        text: format!(
            "chain: key {key}'s {at} applies {} with item {}, unlike the item {} this validator worked out again \
             from its own Ethereum data; this node doesn't take the block, and doesn't mark it invalid",
            day_words(c.day),
            short(&c.theirs),
            short(&c.ours)
        ),
    }
}

/// A waiting block's line when it starts to wait: who made it and the day
/// it applies, and what holds while it waits, which is true wherever the
/// head goes.
/// A block kept, as it arrived: its slot, height, proposer and how long
/// after its slot began, by gossip or this node's own.
fn arrival_line(a: &chain_node::driver::snapshot::Arrival) -> Line {
    let how = match a.via {
        chain_node::driver::snapshot::Via::Own => "this computer's own",
        _ => "by gossip",
    };
    let when = if a.after_ms >= 0 {
        format!("{} ms after its slot began", a.after_ms)
    } else {
        format!("{} ms before its slot began", -a.after_ms)
    };
    Line {
        warn: false,
        text: format!(
            "chain: block at slot {} (height {}) from key {}, {how}, arrived {when}",
            a.slot,
            a.height,
            short(&a.proposer)
        ),
    }
}

fn waiting_line(h: &TdhHeld) -> Line {
    if h.old {
        return Line {
            warn: false,
            text: format!(
                "chain: key {}'s block at slot {} ({}) waits while this node is fetching TDH day {} from the chain \
                 ({})",
                short(&h.proposer),
                h.slot,
                short(&h.root),
                h.day,
                node_api::updates::date_words(h.day)
            ),
        };
    }
    Line {
        warn: false,
        text: format!(
            "chain: key {}'s block at slot {} ({}) applies {}, which this validator hasn't worked out yet; this \
             node takes neither it nor any block built on it until it has that day",
            short(&h.proposer),
            h.slot,
            short(&h.root),
            day_words(h.day)
        ),
    }
}

/// A named block's line once it no longer waits: it went in, or was let go.
fn gone_line(h: &TdhHeld) -> Line {
    Line { warn: false, text: format!("chain: {} no longer waits for TDH day {}", at_words(h), h.day) }
}

/// The hour's line, at warn.
fn hour_line(h: &TdhHeld) -> Line {
    if h.old {
        return Line {
            warn: true,
            text: format!(
                "chain: {} waits while this node is fetching TDH day {} from the chain ({}); it has waited an hour \
                 for other validators to send it",
                at_words(h),
                h.day,
                node_api::updates::date_words(h.day)
            ),
        };
    }
    let why = if h.built_on {
        "for an hour other validators have built on it"
    } else {
        "for an hour this node's head hasn't moved, with this block built on it"
    };
    Line {
        warn: true,
        text: format!(
            "chain: {} applies {}, which this validator hasn't worked out; {why}. The chain here can't apply that \
             day until this validator has it",
            at_words(h),
            day_words(h.day)
        ),
    }
}

/// The line once a hold that lasted an hour ends.
fn ended_line(h: &TdhHeld) -> Line {
    Line {
        warn: false,
        text: format!(
            "chain: TDH day {} no longer holds the chain here back (the hour began at {})",
            h.day,
            at_words(h)
        ),
    }
}

fn short(b: &B32) -> String {
    b[..4].iter().map(|x| format!("{x:02x}")).collect()
}

fn who(p: &Peer) -> String {
    match p {
        Peer::Own => "this computer".into(),
        Peer::Net(id) => format!("peer {id}"),
    }
}

/// The block's name in a line: its short root, or what it is without one.
fn block(root: Option<&B32>) -> String {
    root.map_or_else(|| "a block copy with no root".into(), |r| format!("block {}", short(r)))
}

/// A refusal let go for a bound: only counted.
fn bounded(r: &Refusal) -> bool {
    matches!(r.why, Refused::Dropped(DropWhy::Full | DropWhy::Evicted))
}

/// A refusal's line.
fn refusal(r: &Refusal) -> Line {
    let b = block(r.root.as_ref());
    let (warn, text) = match &r.why {
        Refused::Invalid { why, from } => (true, format!("chain: {b} is invalid ({why}); it came from {}", who(from))),
        Refused::BadCopy { from } => (true, format!("chain: {b} from {} failed the copy check", who(from))),
        Refused::Dropped(why) => match why {
            DropWhy::ParentInvalid => (true, format!("chain: {b} was let go: its parent is invalid")),
            DropWhy::NotInForce => {
                (true, format!("chain: {b} was let go: it names a rule version this release doesn't run"))
            }
            DropWhy::ParentNotHeld => {
                (false, format!("chain: {b} was let go: its parent is a block this node no longer holds"))
            }
            // The engine says why at warn itself, with the block's slot.
            DropWhy::Unjudged => (false, format!("chain: {b} was let go: this node can't judge it")),
            DropWhy::OffRelease => {
                (false, format!("chain: {b} was let go: it isn't on the chain the release's checkpoint vouches for"))
            }
            DropWhy::Full | DropWhy::Evicted | DropWhy::Duplicate | DropWhy::Finalized => {
                (false, format!("chain: {b} was let go"))
            }
        },
    };
    Line { warn, text }
}

impl Said {
    /// The lines snapshot `s` gives at `now_ms`, real time, since the last
    /// read: refusals past the last said, the minute's count once a minute
    /// has passed, the blocks that started or stopped waiting for a TDH day,
    /// then the hold's hour once it is reached, and its end after that.
    pub fn lines(&mut self, s: &Snapshot, now_ms: u64) -> Vec<Line> {
        let mut out = Vec::new();
        if s.passes < self.passes {
            self.seq = 0;
        }
        self.passes = s.passes;
        // The last minute's count first, then this read's refusals in the
        // minute that starts.
        let minute = *self.minute_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(minute) >= COUNT_EVERY_MS {
            if self.bounded > 0 {
                out.push(Line {
                    warn: false,
                    text: format!(
                        "chain: {} blocks let go in the last minute: the blocks waiting here were at their bound, or \
                         a later copy took their place",
                        self.bounded
                    ),
                });
            }
            if self.unlisted > 0 {
                out.push(Line {
                    warn: self.unlisted_warn,
                    text: format!(
                        "chain: {} more blocks refused or let go in the last minute, not listed",
                        self.unlisted
                    ),
                });
            }
            (self.minute_ms, self.listed, self.unlisted, self.unlisted_warn, self.bounded) =
                (Some(now_ms), 0, 0, false, 0);
        }
        let new: Vec<&Refusal> = s.refusals.iter().filter(|r| r.seq > self.seq).collect();
        if let Some(last) = s.refusals.last() {
            // Those the ring let go before this read are counted, unread.
            let first = new.first().map_or(last.seq + 1, |r| r.seq);
            self.unlisted += first.saturating_sub(self.seq.saturating_add(1));
            for r in new {
                if bounded(r) {
                    self.bounded += 1;
                } else if self.listed < LINES_A_MINUTE {
                    self.listed += 1;
                    out.push(refusal(r));
                } else {
                    self.unlisted += 1;
                    self.unlisted_warn |= refusal(r).warn;
                }
            }
            self.seq = self.seq.max(last.seq);
        }
        // Each waiting block once when it starts to wait, by slot, and once
        // when it no longer does (a snapshot that names the held block
        // alone still names it).
        let mut now_waiting: BTreeMap<B32, TdhHeld> = BTreeMap::new();
        // A block held for an item unlike a day worked out again waits for
        // no day: its comparison says it, below.
        for b in s.tdh_waiting.iter().chain(s.tdh_held.iter()).filter(|b| !b.differs) {
            if now_waiting.insert(b.root, *b).is_none() && !self.named.contains_key(&b.root) {
                out.push(waiting_line(b));
            }
        }
        // Each block kept once, by its number: a block by gossip or of this
        // node's own at info, one line a block (one a slot at most); blocks
        // taken by sync, counted, one line a minute.
        if s.arrivals.last().is_some_and(|a| a.seq < self.arrived) {
            self.arrived = 0;
        }
        let from = self.arrived;
        for a in s.arrivals.iter().filter(|a| a.seq > from) {
            if a.via == chain_node::driver::snapshot::Via::Sync {
                let (n, first, _, since) = self.synced.unwrap_or((0, a.slot, a.slot, now_ms));
                self.synced = Some((n + 1, first.min(a.slot), a.slot, since));
            } else {
                out.push(arrival_line(a));
            }
        }
        if let Some(a) = s.arrivals.last().filter(|a| a.seq > from) {
            self.arrived = a.seq;
        }
        if let Some((n, first, last, since)) = self.synced.filter(|x| now_ms >= x.3.saturating_add(60_000)) {
            let _ = since;
            let blocks = if n == 1 { "1 block".to_string() } else { format!("{n} blocks") };
            out.push(Line {
                warn: false,
                text: format!("chain: took {blocks} by sync in the last minute, slots {first} to {last}"),
            });
            self.synced = None;
        }
        // Each comparison once, by its number; a new engine numbers from 1.
        if s.tdh_compared.last().is_some_and(|c| c.seq < self.compared) {
            self.compared = 0;
        }
        let said = self.compared;
        for c in s.tdh_compared.iter().filter(|c| c.seq > said) {
            out.push(compared_line(c));
        }
        if let Some(c) = s.tdh_compared.last().filter(|c| c.seq > said) {
            self.compared = c.seq;
        }
        let mut gone: Vec<&TdhHeld> = self.named.values().filter(|b| !now_waiting.contains_key(&b.root)).collect();
        gone.sort_by_key(|b| (b.slot, b.root));
        out.extend(gone.into_iter().map(gone_line));
        self.named = now_waiting;
        match (self.waiting.as_mut(), s.tdh_held) {
            // The same hold: the same block is still built on, or the head
            // hasn't moved with a block for the same day on it; or the same
            // block still holds, its kind changed (others' copies came or
            // went). Its hour runs on.
            (Some(w), Some(b)) if hold_of(&b) == w.hold || b.root == w.block.root => {
                w.block = b;
                w.hold = hold_of(&b);
                if !w.late && now_ms.saturating_sub(w.since_ms) >= ALERT_AFTER_MS {
                    w.late = true;
                    out.push(hour_line(&b));
                }
            }
            // A new hold: the hour starts. The block was named above.
            (last, Some(b)) => {
                if let Some(w) = last.filter(|w| w.late) {
                    out.push(ended_line(&w.block));
                }
                self.waiting = Some(Waiting { block: b, hold: hold_of(&b), since_ms: now_ms, late: false });
            }
            (Some(w), None) => {
                if w.late {
                    out.push(ended_line(&w.block));
                }
                self.waiting = None;
            }
            (None, None) => {}
        }
        out
    }

    /// CHAIN_DAY_MISSING's level and words at `now_ms`, real time: once a
    /// hold has lasted [`ALERT_AFTER_MS`]. Its words name the day alone, so
    /// another block in the same hold keeps the alert as it is.
    pub fn alert(&self, now_ms: u64) -> Option<(AlertLevel, String)> {
        let w = self.waiting?;
        if now_ms.saturating_sub(w.since_ms) < ALERT_AFTER_MS {
            return None;
        }
        let date = node_api::updates::date_words(w.block.day);
        // What this node's daily path does for the day is the daily
        // driver's to say (with_own_day): the chain's read can't tell.
        let words = if w.block.old { day_fetching(w.block.day, &date) } else { day_missing(&date, OwnDay::Unknown) };
        Some((AlertLevel::AL2, words))
    }
}

/// What this node's own daily path does for TDH day `day`, from its cycle
/// record:
/// - it has worked the day out, or is working it out or signed it
///   ([`OwnDay::Going`]);
/// - the day waits, for the history, Ethereum, the day before or the clock
///   (a store refusal and the fork horizon leave it waiting), and may still
///   sign inside its window ([`OwnDay::Waiting`]);
/// - no key signed it, with a reason and no result of its own: NotSigned,
///   or a day that went on to Certified (peers' certificate) or Frozen (7
///   days) that way ([`OwnDay::Stuck`]);
/// - no record of the day, its window not closed, or a Certified or Frozen
///   record that says neither ([`OwnDay::Unknown`]).
pub(crate) fn own_day(cycles: &BTreeMap<u32, crate::core::CycleMem>, day: u32) -> OwnDay {
    let Some(m) = cycles.get(&day) else { return OwnDay::Unknown };
    if m.own.is_some() || m.record.cycle_root.is_some() {
        return OwnDay::Going;
    }
    match m.record.state {
        CycleState::Computing | CycleState::Signed => OwnDay::Going,
        CycleState::Closed => OwnDay::Waiting,
        CycleState::NotSigned => OwnDay::Stuck,
        CycleState::Certified | CycleState::Frozen if m.record.not_signed.is_some() => OwnDay::Stuck,
        CycleState::Certified | CycleState::Frozen | CycleState::Open => OwnDay::Unknown,
    }
}

/// CHAIN_DAY_MISSING's words as the daily driver raises them: the chain's
/// read makes no claim about the daily path, and the driver, which holds
/// the day's record, says it ([`own_day`]). An old day's fetch keeps its
/// words.
///
/// `horizon`, this release's fork horizon on mainnet (`None` on a test
/// network): a day whose cutoff (day × 86,400) is at or past it is one this
/// release can't work out at all, so the words say to update
/// ([`OwnDay::PastHorizon`]), found by its date when no record holds it;
/// `newer` is the release to update to, when the list names one.
pub(crate) fn with_own_day(
    cycles: &BTreeMap<u32, crate::core::CycleMem>,
    words: &str,
    horizon: Option<u64>,
    newer: Option<&str>,
) -> String {
    let Some(date) = missing_date(words) else { return words.to_string() };
    let named = |d: &u32| node_api::updates::date_words(*d) == date;
    if let Some(h) = horizon {
        // The horizon's day and the year after it, by date.
        let first = u32::try_from(h.div_ceil(86_400)).unwrap_or(u32::MAX);
        if (first..first.saturating_add(366)).any(|d| named(&d)) {
            return day_missing_past_horizon(date, newer);
        }
    }
    let day = cycles.keys().copied().find(named);
    day_missing(date, day.map_or(OwnDay::Unknown, |d| own_day(cycles, d)))
}

/// [`Said`] behind a lock, for the daily driver's read each pass, with the
/// real-time clock it is read at: a monotonic clock started with the watch,
/// so every read of one watch measures from the same start.
#[derive(Debug)]
pub struct Watch {
    said: Mutex<Said>,
    started: std::time::Instant,
}

impl Default for Watch {
    fn default() -> Watch {
        Watch { said: Mutex::default(), started: std::time::Instant::now() }
    }
}

impl Watch {
    /// [`Watch::read_at`] at the watch's own clock: real time since it was
    /// made.
    pub fn read(&self, s: Option<&Snapshot>) -> Vec<(&'static str, AlertLevel, String)> {
        let now_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.read_at(s, now_ms)
    }

    /// Says what snapshot `s` gives since the last read, in the log, and
    /// gives CHAIN_DAY_MISSING at `now_ms` (real time, from any fixed start)
    /// while it stands. With no snapshot (none yet, or a pass holds it)
    /// nothing is said, and the hold stands as the last snapshot left it: a
    /// busy read never clears the alert, and can raise it once that hold's
    /// hour is up, its warn line coming with the next snapshot read.
    pub fn read_at(&self, s: Option<&Snapshot>, now_ms: u64) -> Vec<(&'static str, AlertLevel, String)> {
        let mut said = self.said.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(s) = s {
            for l in said.lines(s, now_ms) {
                if l.warn {
                    tracing::warn!("{}", l.text);
                } else {
                    tracing::info!("{}", l.text);
                }
            }
        }
        said.alert(now_ms).map(|(level, words)| vec![(CHAIN_DAY_MISSING, level, words)]).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::CycleMem;
    use node_api::status::{CycleRecord, WindowView};
    use node_api::types::WaitReason;

    /// A cycle record of day 20,746 (Tue 20 Oct 2026) in `state`.
    fn day_in(state: CycleState) -> CycleRecord {
        let w = WindowView { opens: 0, closes: 68_400, final_at: 70_200, frozen_at: 604_800, late: false };
        CycleRecord::new(20_746, state, w, 7)
    }

    /// CHAIN_DAY_MISSING says "Daily TDH signing goes on" only when this
    /// node's daily path works the day out; when the day waits (for the
    /// history, as after a store refusal, for Ethereum, as past the fork
    /// horizon) or no key signed it, it says this computer makes no daily
    /// signature for it; with no record of the day, it says neither.
    #[test]
    fn the_missing_days_words_say_what_this_nodes_daily_path_does() {
        let chain = day_missing("Tue 20 Oct 2026", OwnDay::Unknown);
        let with = |r: Option<CycleRecord>| {
            // The record as the node shows it (from_record keeps it in step
            // with a state made from these bare fields).
            let cycles: BTreeMap<u32, CycleMem> = r
                .into_iter()
                .map(|r| {
                    let mut m = CycleMem::from_record(r.clone());
                    m.record = r;
                    (m.record.day, m)
                })
                .collect();
            with_own_day(&cycles, &chain, Some(1_799_971_200), None)
        };
        // No record of the day: no claim.
        assert_eq!(with(None), chain);
        let mut open = day_in(CycleState::Open);
        open.day = 20_747;
        assert_eq!(with(Some(open)), chain, "another day's record says nothing of this one");
        assert_eq!(with(Some(day_in(CycleState::Open))), chain);
        // Waiting, whatever for: its signature waits too.
        for why in [
            WaitReason::WaitingHistory,
            WaitReason::WaitingFinality,
            WaitReason::WaitingSource,
            WaitReason::WaitingWeights,
            WaitReason::Clock,
        ] {
            let mut r = day_in(CycleState::Closed);
            r.waiting = Some(why);
            assert_eq!(with(Some(r)), day_missing("Tue 20 Oct 2026", OwnDay::Waiting), "{why:?}");
        }
        let mut refused = day_in(CycleState::NotSigned);
        refused.not_signed = Some("INPUT_INVALID".into());
        let stuck = with(Some(refused));
        assert_eq!(stuck, day_missing("Tue 20 Oct 2026", OwnDay::Stuck));
        assert!(!stuck.contains("Daily TDH signing goes on"), "{stuck}");
        // A day never worked out that went on to peers' certificate, or
        // froze after 7 days, with its reason: still no signature of its
        // own (review of draft A).
        for s in [CycleState::Certified, CycleState::Frozen] {
            for reason in ["UNKNOWN_FORMAT", "INPUT_INVALID", "BEFORE_HISTORY"] {
                let mut r = day_in(s);
                r.not_signed = Some(reason.into());
                assert_eq!(with(Some(r)), day_missing("Tue 20 Oct 2026", OwnDay::Stuck), "{s:?} {reason}");
            }
            // With neither a result nor a reason: no claim.
            assert_eq!(with(Some(day_in(s))), chain, "{s:?}");
        }
        // Working it out, or signed: signing goes on.
        for s in [CycleState::Computing, CycleState::Signed] {
            assert_eq!(with(Some(day_in(s))), day_missing("Tue 20 Oct 2026", OwnDay::Going), "{s:?}");
        }
        let mut frozen = day_in(CycleState::Frozen);
        frozen.cycle_root = Some(format!("0x{}", "cd".repeat(32)));
        assert_eq!(with(Some(frozen)), day_missing("Tue 20 Oct 2026", OwnDay::Going));
        let mut computed = day_in(CycleState::NotSigned);
        computed.cycle_root = Some(format!("0x{}", "ab".repeat(32)));
        assert!(with(Some(computed)).contains("Daily TDH signing goes on."));
        // An old day's fetch keeps its words.
        let fetching = day_fetching(20_746, "Tue 20 Oct 2026");
        assert_eq!(with_own_day(&BTreeMap::new(), &fetching, None, None), fetching);
        // A day at or past this release's horizon (15 Jan 2027), with or
        // without a record of it: update, never "report it".
        let h = 1_799_971_200;
        for date in ["Fri 15 Jan 2027", "Sat 16 Jan 2027", "Mon 1 Mar 2027"] {
            let w = with_own_day(&BTreeMap::new(), &day_missing(date, OwnDay::Unknown), Some(h), None);
            assert_eq!(w, day_missing(date, OwnDay::PastHorizon), "{date}");
            assert!(!w.contains("report") && w.ends_with("Install the next release once it's out."), "{w}");
            // With a newer release listed, it is named.
            let w = with_own_day(&BTreeMap::new(), &day_missing(date, OwnDay::Unknown), Some(h), Some("0.1.1"));
            assert_eq!(w, day_missing_past_horizon(date, Some("0.1.1")), "{date}");
            assert!(w.ends_with("Update to 0.1.1."), "{w}");
        }
        // The day before it, or a test network: as before.
        let before = day_missing("Thu 14 Jan 2027", OwnDay::Unknown);
        assert_eq!(with_own_day(&BTreeMap::new(), &before, Some(h), Some("0.1.1")), before);
        let after = day_missing("Fri 15 Jan 2027", OwnDay::Unknown);
        assert_eq!(with_own_day(&BTreeMap::new(), &after, None, None), after);
    }

    fn r(n: u8) -> B32 {
        [n; 32]
    }

    fn snap(passes: u64, held: Option<TdhHeld>, refusals: Vec<Refusal>) -> Snapshot {
        Snapshot { passes, tdh_held: held, refusals, ..Snapshot::default() }
    }

    fn dropped(seq: u64, why: DropWhy) -> Refusal {
        Refusal { seq, root: Some(r(seq as u8)), why: Refused::Dropped(why) }
    }

    /// A block a store behind the release drops off the walked chain says
    /// so, at info: not "at or below finalized", which it isn't.
    #[test]
    fn a_block_off_the_release_chain_says_so() {
        let l = refusal(&dropped(7, DropWhy::OffRelease));
        assert!(!l.warn);
        assert!(
            l.text.ends_with("was let go: it isn't on the chain the release's checkpoint vouches for"),
            "{}",
            l.text
        );
    }

    /// Each block kept is said once, as it arrived: by gossip or this
    /// computer's own, a line each, how long after its slot began; by sync,
    /// counted, one line a minute with the slots.
    #[test]
    fn each_block_kept_is_said_once_and_sync_is_counted_a_minute() {
        use chain_node::driver::snapshot::{Arrival, Via};
        let a = |seq: u64, slot: u64, after_ms: i64, via: Via| Arrival {
            seq,
            slot,
            height: slot - 1,
            proposer: r(0xd4),
            after_ms,
            via,
        };
        let mut said = Said::default();
        let s = |passes, arrivals| Snapshot { passes, arrivals, ..Snapshot::default() };
        let first =
            vec![a(1, 40, 1_250, Via::Gossip), a(2, 41, -20, Via::Own), a(3, 42, 0, Via::Sync), a(4, 43, 9, Via::Sync)];
        assert_eq!(
            said.lines(&s(1, first.clone()), 0),
            vec![
                Line {
                    warn: false,
                    text: "chain: block at slot 40 (height 39) from key d4d4d4d4, by gossip, arrived 1250 ms after its slot began".into(),
                },
                Line {
                    warn: false,
                    text: "chain: block at slot 41 (height 40) from key d4d4d4d4, this computer's own, arrived 20 ms before its slot began".into(),
                },
            ]
        );
        assert!(said.lines(&s(2, first.clone()), 30_000).is_empty(), "said once; sync's minute not over");
        let mut more = first;
        more.push(a(5, 44, 5, Via::Sync));
        assert_eq!(
            said.lines(&s(3, more), 60_000),
            vec![Line { warn: false, text: "chain: took 3 blocks by sync in the last minute, slots 42 to 44".into() }]
        );
    }

    /// Each step-7 comparison with a day worked out again is said once, by
    /// its number: a match at info, a difference at warn naming both items;
    /// a new engine, numbering from 1 again, is said from its first.
    #[test]
    fn each_comparison_with_a_day_worked_out_again_is_said_once() {
        let c = |seq: u64, matched: bool| chain_node::engine::import::Compared {
            seq,
            day: 20_771,
            slot: 40 + seq,
            root: r(seq as u8),
            proposer: r(0xa1),
            matched,
            theirs: r(0xb1),
            ours: if matched { r(0xb1) } else { r(0xc1) },
        };
        let mut said = Said::default();
        let s = Snapshot { passes: 1, tdh_compared: vec![c(1, true), c(2, false)], ..Snapshot::default() };
        let lines = said.lines(&s, 0);
        let day = format!("TDH day 20771 ({})", node_api::updates::date_words(20_771));
        assert_eq!(
            lines,
            vec![
                Line {
                    warn: false,
                    text: format!(
                        "chain: key a1a1a1a1's block at slot 41 (01010101) applies {day} exactly as this validator worked it out again (item b1b1b1b1)"
                    ),
                },
                Line {
                    warn: true,
                    text: format!(
                        "chain: key a1a1a1a1's block at slot 42 (02020202) applies {day} with item b1b1b1b1, unlike the item c1c1c1c1 this validator worked out again from its own Ethereum data; this node doesn't take the block, and doesn't mark it invalid"
                    ),
                },
            ]
        );
        assert!(said.lines(&Snapshot { passes: 2, ..s.clone() }, 1_000).is_empty(), "said once");
        let restarted = Snapshot { passes: 3, tdh_compared: vec![c(1, false)], ..Snapshot::default() };
        assert_eq!(said.lines(&restarted, 2_000).len(), 1, "a new engine's first comparison");
    }

    /// Each refusal is said once, at warn or info by its reason; past the
    /// minute's bound they are counted, and the count goes in the minute's
    /// line at the highest level of what it counts, with the ring's lost
    /// ones.
    #[test]
    fn each_refusal_is_said_once_and_a_flood_is_counted_a_minute() {
        let mut said = Said::default();
        let invalid = Refusal {
            seq: 1,
            root: Some(r(1)),
            why: Refused::Invalid { why: "a bad state root".into(), from: Peer::Net("12D3x".into()) },
        };
        let bad = Refusal { seq: 2, root: None, why: Refused::BadCopy { from: Peer::Net("12D3y".into()) } };
        let s = snap(1, None, vec![invalid, bad, dropped(3, DropWhy::ParentNotHeld)]);
        assert_eq!(
            said.lines(&s, 0),
            vec![
                Line {
                    warn: true,
                    text: "chain: block 01010101 is invalid (a bad state root); it came from peer 12D3x".into()
                },
                Line {
                    warn: true,
                    text: "chain: a block copy with no root from peer 12D3y failed the copy check".into()
                },
                Line {
                    warn: false,
                    text: "chain: block 03030303 was let go: its parent is a block this node no longer holds".into()
                },
            ]
        );
        assert!(said.lines(&s, 1_000).is_empty(), "said once");
        // 20 more in the same minute, of which the ring kept the last 16:
        // 5 said one by one (8 a minute), 11 counted with the 4 lost.
        let ring: Vec<Refusal> = (8..=23).map(|n| dropped(n, DropWhy::ParentInvalid)).collect();
        let lines = said.lines(&snap(2, None, ring.clone()), 2_000);
        assert_eq!(lines.len(), LINES_A_MINUTE - 3);
        assert!(lines.iter().all(|l| l.warn && l.text.ends_with("its parent is invalid")));
        assert!(said.lines(&snap(3, None, ring.clone()), 59_999).is_empty(), "no count before the minute");
        let lines = said.lines(&snap(4, None, ring), COUNT_EVERY_MS);
        assert_eq!(
            lines,
            vec![Line {
                warn: true,
                text: "chain: 15 more blocks refused or let go in the last minute, not listed".into()
            }],
            "at warn: what it counts includes warns"
        );
    }

    /// A catch-up's stream of blocks let go for a bound says nothing one
    /// by one: one info line a minute counts them.
    #[test]
    fn a_catch_ups_bound_drops_are_one_info_line_a_minute() {
        let mut said = Said::default();
        let mut lines = Vec::new();
        for (i, n) in (1..=300u64).enumerate() {
            let why = if n % 3 == 0 { DropWhy::Evicted } else { DropWhy::Full };
            let ring = vec![dropped(n, why)];
            lines.extend(said.lines(&snap(n, None, ring), i as u64 * 1_000));
        }
        assert_eq!(lines.len(), 4, "{lines:?}");
        let want = Line {
            warn: false,
            text:
                "chain: 60 blocks let go in the last minute: the blocks waiting here were at their bound, or a later \
                   copy took their place"
                    .into(),
        };
        assert!(lines.iter().all(|l| *l == want), "{lines:?}");
    }

    /// A new engine numbers its refusals from 1: its first ones are said,
    /// though the last engine's numbers went higher.
    #[test]
    fn a_new_engines_refusals_are_said_from_its_first() {
        let mut said = Said::default();
        let ring: Vec<Refusal> = (1..=30).map(|n| dropped(n, DropWhy::ParentInvalid)).skip(14).collect();
        said.lines(&snap(500, None, ring), 0);
        let fresh = vec![dropped(1, DropWhy::NotInForce)];
        let lines = said.lines(&snap(3, None, fresh), COUNT_EVERY_MS);
        assert_eq!(lines.len(), 2, "the last minute's count, then the new engine's first: {lines:?}");
        assert!(lines[1].text.ends_with("it names a rule version this release doesn't run"), "{}", lines[1].text);
    }

    /// A block waiting for `day`, built on `parent`, which is the head, by
    /// key 5a5a5a5a.
    fn waits(slot: u64, root: u8, parent: u8, day: u32) -> TdhHeld {
        TdhHeld {
            slot,
            root: r(root),
            parent: r(parent),
            proposer: r(0x5a),
            day,
            head: r(parent),
            on_head: true,
            built_on: false,
            differs: false,
            old: false,
        }
    }

    fn snap_all(passes: u64, held: Option<TdhHeld>, waiting: Vec<TdhHeld>) -> Snapshot {
        Snapshot { passes, tdh_held: held, tdh_waiting: waiting, ..Snapshot::default() }
    }

    /// A head that stands an hour with a waiting block on it: each block
    /// said once when it starts to wait and once when it no longer does,
    /// the hour at warn, its end at info; CHAIN_DAY_MISSING once the hour
    /// is reached, gone with the hold. Another waiting block on the same
    /// head starts nothing over.
    #[test]
    fn a_head_that_stands_an_hour_with_a_waiting_block_on_it_is_said_and_alerted() {
        let mut said = Said::default();
        let h = waits(24, 0xab, 0x01, 20_746);
        assert_eq!(
            said.lines(&snap(1, Some(h), vec![]), 1_000),
            vec![Line {
                warn: false,
                text: "chain: key 5a5a5a5a's block at slot 24 (abababab) applies TDH day 20746 (Tue 20 Oct 2026), \
                       which this validator hasn't worked out yet; this node takes neither it nor any block built \
                       on it until it has that day"
                    .into()
            }]
        );
        let sibling = waits(25, 0xcd, 0x01, 20_746);
        let both = snap_all(2, Some(h), vec![h, sibling]);
        assert_eq!(said.lines(&both, 2_000).len(), 1, "the sibling named, the hour runs on");
        assert_eq!(said.alert(1_000 + ALERT_AFTER_MS - 1), None, "a day still being worked out");
        assert_eq!(
            said.lines(&snap_all(3, Some(sibling), vec![sibling]), 1_000 + ALERT_AFTER_MS),
            vec![
                Line {
                    warn: false,
                    text: "chain: the block at slot 24 (abababab) no longer waits for TDH day 20746".into()
                },
                Line {
                    warn: true,
                    text: "chain: the block at slot 25 (cdcdcdcd) applies TDH day 20746 (Tue 20 Oct 2026), which this \
                           validator hasn't worked out; for an hour this node's head hasn't moved, with this block \
                           built on it. The chain here can't apply that day until this validator has it"
                        .into()
                },
            ],
            "the hour runs on the head, not on the block"
        );
        assert!(said.lines(&snap_all(4, Some(sibling), vec![sibling]), 2 * ALERT_AFTER_MS).is_empty(), "said once");
        let (level, words) = said.alert(1_000 + ALERT_AFTER_MS).expect("an hour on");
        assert_eq!(level, AlertLevel::AL2);
        assert_eq!(words, day_missing("Tue 20 Oct 2026", OwnDay::Unknown));
        assert!(!words.contains("Daily TDH signing goes on") && !words.contains("finality"), "{words}");
        assert_eq!(
            said.lines(&snap(5, None, vec![]), 2 * ALERT_AFTER_MS + 1),
            vec![
                Line {
                    warn: false,
                    text: "chain: the block at slot 25 (cdcdcdcd) no longer waits for TDH day 20746".into()
                },
                Line {
                    warn: false,
                    text: "chain: TDH day 20746 no longer holds the chain here back (the hour began at the block at \
                           slot 25 (cdcdcdcd))"
                        .into()
                },
            ]
        );
        assert_eq!(said.alert(9 * ALERT_AFTER_MS), None, "gone with it");
    }

    /// Must-fail for the 16 Nov alert: a head that moves raises nothing an
    /// hour on, though a block for the same day waits on each head; and a
    /// block off the head that nobody built on never starts an hour.
    #[test]
    fn a_head_that_moves_on_raises_nothing_after_an_hour() {
        let mut said = Said::default();
        said.lines(&snap(1, Some(waits(8137, 0x11, 0x01, 20_770)), vec![]), 0);
        // Another block took the head, and a block for the same day waits
        // on the new head.
        said.lines(&snap(2, Some(waits(8140, 0x12, 0x02, 20_770)), vec![]), ALERT_AFTER_MS / 2);
        assert_eq!(said.alert(ALERT_AFTER_MS), None, "an hour since the first, half an hour since the head moved");
        assert!(said.alert(ALERT_AFTER_MS / 2 + ALERT_AFTER_MS).is_some(), "an hour on one head");
        let mut side = Said::default();
        let off = TdhHeld { on_head: false, head: r(0x03), ..waits(8137, 0x11, 0x01, 20_770) };
        let only = snap_all(1, None, vec![off]);
        assert_eq!(side.lines(&only, 0).len(), 1, "named");
        assert!(side.lines(&Snapshot { passes: 2, ..only.clone() }, 2 * ALERT_AFTER_MS).is_empty(), "said once");
        assert_eq!(side.alert(2 * ALERT_AFTER_MS), None, "a side block holds nothing back");
    }

    /// A block waiting for an old day's fetched lists is said plainly as
    /// fetching the day from the chain, in its line, its hour's line and
    /// CHAIN_DAY_MISSING's words, never as a day this validator hasn't
    /// worked out.
    #[test]
    fn a_block_waiting_for_an_old_days_lists_is_said_as_fetching_it() {
        let mut said = Said::default();
        let w = TdhHeld { old: true, ..waits(8137, 0x11, 0x01, 20_770) };
        let lines = said.lines(&snap(1, Some(w), vec![]), 0);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].text.contains("this node is fetching TDH day 20770 from the chain"), "{}", lines[0].text);
        assert!(!lines[0].text.contains("hasn't worked out"), "{}", lines[0].text);
        let hour = said.lines(&snap(2, Some(w), vec![]), ALERT_AFTER_MS);
        assert!(hour.iter().any(|l| l.warn && l.text.contains("is fetching TDH day 20770 from the chain")), "{hour:?}");
        let (level, words) = said.alert(ALERT_AFTER_MS).expect("an hour");
        assert_eq!(level, AlertLevel::AL2);
        assert_eq!(words, day_fetching(20_770, &node_api::updates::date_words(20_770)));
        assert!(words.contains("is fetching TDH day 20770") && !words.contains('\n'), "{words}");
    }

    /// Must-fail for a network that went through a day this node lacks:
    /// other validators built on the waiting block, and this node's own
    /// blocks move its head every half hour. The hour runs on the block,
    /// not the head.
    #[test]
    fn a_block_others_built_on_raises_the_alert_though_the_head_moves() {
        let mut said = Said::default();
        let w = TdhHeld { built_on: true, ..waits(8137, 0x11, 0x01, 20_770) };
        said.lines(&snap(1, Some(w), vec![]), 0);
        let moved = |head: u8| TdhHeld { head: r(head), on_head: false, ..w };
        said.lines(&snap(2, Some(moved(0x02)), vec![]), ALERT_AFTER_MS / 2);
        let lines = said.lines(&snap(3, Some(moved(0x03)), vec![]), ALERT_AFTER_MS);
        assert_eq!(
            lines,
            vec![Line {
                warn: true,
                text: "chain: the block at slot 8137 (11111111) applies TDH day 20770 (Fri 13 Nov 2026), which this \
                       validator hasn't worked out; for an hour other validators have built on it. The chain here \
                       can't apply that day until this validator has it"
                    .into()
            }]
        );
        assert!(said.alert(ALERT_AFTER_MS).is_some());
    }

    /// The same block holding on keeps its hour when the kind of its hold
    /// changes: a head that stood an hour with it on the head, then other
    /// validators' copies built on it, and the head moving. The alert
    /// stays, and no end line is said.
    #[test]
    fn a_hold_that_changes_kind_on_the_same_block_keeps_its_hour() {
        let mut said = Said::default();
        let w = waits(8137, 0x11, 0x01, 20_770);
        said.lines(&snap(1, Some(w), vec![]), 0);
        assert_eq!(said.lines(&snap(2, Some(w), vec![]), ALERT_AFTER_MS).len(), 1, "the hour");
        let built = TdhHeld { built_on: true, on_head: false, head: r(0x02), ..w };
        assert!(said.lines(&snap(3, Some(built), vec![]), ALERT_AFTER_MS + 1_000).is_empty(), "no end, no new hour");
        assert!(said.alert(ALERT_AFTER_MS + 1_000).is_some(), "the alert stays");
        let other = TdhHeld { root: r(0x13), slot: 8150, ..built };
        said.lines(&snap(4, Some(other), vec![]), ALERT_AFTER_MS + 2_000);
        assert_eq!(said.alert(ALERT_AFTER_MS + 2_000), None, "another block's hold starts its own hour");
    }

    /// The watch gives the alert under its code, and a read that finds no
    /// snapshot keeps it: a busy read clears nothing.
    #[test]
    fn the_watch_keeps_chain_day_missing_through_a_busy_read() {
        let w = Watch::default();
        assert!(w.read_at(None, 0).is_empty());
        let h = waits(24, 1, 2, 20_746);
        assert!(w.read_at(Some(&snap(1, Some(h), vec![])), 0).is_empty());
        let got = w.read_at(Some(&snap(2, Some(h), vec![])), ALERT_AFTER_MS);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].0, got[0].1), (CHAIN_DAY_MISSING, AlertLevel::AL2));
        assert_eq!(w.read_at(None, ALERT_AFTER_MS + 1_000), got, "no snapshot this pass: the alert stands");
        assert!(
            w.read_at(Some(&snap(3, None, vec![])), ALERT_AFTER_MS + 2_000).is_empty(),
            "the next snapshot clears it"
        );
    }
}
