//! ChainSighting: what a home's two kept racks did with its blocks, for
//! P53 8.7's field check of the shared stall.
//!
//! For each block a kept rack announces before the home has it, the host
//! notes, in memory, when that rack announced it (IHAVE), when the home
//! asked it (IWANT; under (e) the second rack's exempted request too), and
//! when its copy came; and when the block first came from anyone. A block
//! a kept rack sends without announcing it (a rack in the home's mesh
//! pushes it) doesn't count for that slot: the slot has no announcement to
//! time it from.
//!
//! A block is judged once the chain's message cache lets it go (30 s), so
//! everything about it is in. The counts are kept by slot, the peers lane's
//! kept-rack slots 0 and 1 (`HostHandle::set_kept_racks`), and by pair:
//! - **Per slot**, since its rack was kept, reset when the slot's rack
//!   changes: blocks announced, copies delivered, copies censored, stalls,
//!   and the quantiles of announcement to copy, announcement to ask, and ask
//!   to copy, over its last [`QUANTILE_SAMPLES`] blocks. A slot stalls on a
//!   block when its rack's copy is not in hand [`SIGHTING_STALL`] after its
//!   own rack's announcement.
//! - **Per pair**, while both slots are kept, over the blocks both racks
//!   announced: those either stalled on, those both stalled on, each slot's
//!   stalls, and those where a slot was censored. Here both slots are timed
//!   from the block's first announcement by either rack, so a stall at the
//!   home itself (its client, guard or uplink), which holds the second
//!   rack's announcement back as well as the first rack's copy, counts as
//!   both stalled. These counts are the home's own, not the pair of
//!   racks', so they don't reset when a rack changes: since the process
//!   started, and over the last 24 hours in hourly buckets.
//!
//! **Censored.** When the other rack's copy came first, the home's
//! IDONTWANT stops this one, and this slot's time is unknown. It counts as
//! a stall only if its stall line had already passed when the block came,
//! and as censored otherwise: never as a stall it may not have been.
//!
//! **The test's rho** ([`PairCounts::shared_stall`]). P53 8.7's tables and
//! its trigger are in the delivery test's rho: the share of blocks on which
//! a home's second link replays its first, so both stall together. With
//! each slot's stall share p_a and p_c over the N pair blocks and their
//! mean p, both stall on a share rho p + (1 - rho) p_a p_c, so rho is
//! (both / N - p_a p_c) / (p - p_a p_c). With p_a = p_c = p that is
//! (both / N - p^2) / (p - p^2). It is not the share of the blocks either
//! stalled on that both stalled on, which the evidence's field tables give.
//!
//! Censoring makes it a range. Both stalled is seen whole: when neither
//! copy came within the line, none was stopped. A single stall is not:
//! the fast copy's IDONTWANT stops the slow one, which is then censored.
//! Counted as they are, p_a and p_c read low and rho high
//! ([`PairCounts::shared_stall_high`]): 0.22 at the delivery test's rho
//! of 0.12. Counting each censored slot as a stall gives the other end,
//! the home's estimate ([`PairCounts::shared_stall`], which P53 8.7's
//! trigger compares with 0.2): 0.13 at 0.12 and 0.20 at 0.2 for full
//! vanguards, lower for lite ones, whose copies are stopped more often
//! (the delivery test of 11 November, part 4). The two figures bracket
//! what censoring hides; neither is a bound on rho itself, which also
//! carries the counts' noise: about 0.06 at 1,000 pair blocks, falling as
//! one over the root of the blocks. The bracket holds only for blocks
//! whose first copy came from a kept rack: a copy from another peer
//! first can censor both slots, and then neither end is a bracket.
//!
//! The mean p in the formula is a symmetric choice. With p_a and p_c
//! apart, the two one-sided forms, (both / N - p_a p_c) / (p_a (1 - p_a))
//! and the same with p_c, bracket it.
//!
//! **Bounds.** The book keeps at most [`BLOCKS_KEPT`] records. Only a kept
//! rack's announcement starts one, so only a kept rack can push records
//! out, by announcing made-up IDs; a record pushed out is dropped
//! uncounted (`ChainSightings::records_dropped`), never judged early.
//!
//! **Privacy.** The per-block, per-peer times stay in this host's memory,
//! in a map of the last [`BLOCKS_KEPT`] blocks that ages out with the
//! message cache. Nothing here is logged, written or sent. The snapshot,
//! [`ChainSightings`], holds counts and quantiles by slot: no peer ID and
//! no block's time. None of these types can be serialised (the crate has no
//! serde), and a test holds the snapshot to that.

use std::collections::VecDeque;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use libp2p::gossipsub::{MessageId, Sighting};
use libp2p::PeerId;

/// The stall line: a kept rack's copy not in hand this long after its
/// announcement. It is the evidence's absolute 3 s threshold (the network
/// onion round trips, the shared-stall pairs), which P53 8.7 quotes.
pub const SIGHTING_STALL: Duration = Duration::from_secs(3);
/// The kept-rack slots a home has.
pub const KEPT_SLOTS: usize = 2;
/// The blocks a host keeps a record of at once, at most; past it the
/// oldest is judged early.
pub const BLOCKS_KEPT: usize = 64;
/// The samples each quantile is taken over: a slot's last this many.
pub const QUANTILE_SAMPLES: usize = 1_024;
/// The hours the rolling pair counts cover.
const PAIR_HOURS: u64 = 24;

/// The quantiles of a slot's times, in ms.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Quantiles {
    /// The median.
    pub p50: u32,
    /// The 90th percentile.
    pub p90: u32,
    /// The 99th percentile.
    pub p99: u32,
    /// The largest.
    pub max: u32,
    /// The samples they are taken over.
    pub samples: u32,
}

/// One slot's counts, since its rack was kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlotSightings {
    /// When the slot's current rack was kept, in seconds since the Unix
    /// epoch; `None` while the slot is empty.
    pub kept_since_unix: Option<u64>,
    /// Blocks its rack announced before the home had them.
    pub announced: u64,
    /// Copies that came from it.
    pub delivered: u64,
    /// Copies the home's IDONTWANT stopped, the other rack's having come
    /// first, before this one's stall line.
    pub censored: u64,
    /// Blocks it stalled on.
    pub stalled: u64,
    /// Announcement to copy in hand.
    pub announce_to_copy_ms: Option<Quantiles>,
    /// Announcement to the home's ask: a slow announcement leg.
    pub announce_to_ask_ms: Option<Quantiles>,
    /// The home's ask to copy in hand: a slow delivery leg.
    pub ask_to_copy_ms: Option<Quantiles>,
}

/// The pair's counts over some span: blocks both kept racks announced
/// while both were kept, and of them those either and both stalled on,
/// each slot timed from the block's first announcement by either rack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PairCounts {
    /// Blocks both kept racks announced while both were kept.
    pub blocks_both: u64,
    /// Of those, the blocks at least one of them stalled on.
    pub either_stalled: u64,
    /// Of those, the blocks both stalled on.
    pub both_stalled: u64,
    /// Of those, each slot's stalls.
    pub slot_stalled: [u64; KEPT_SLOTS],
    /// Of those, the blocks with a censored slot: how much the counts
    /// can't see.
    pub censored: u64,
    /// Of those, each slot's censored copies.
    pub slot_censored: [u64; KEPT_SLOTS],
}

impl PairCounts {
    fn add(&mut self, other: &PairCounts) {
        self.blocks_both += other.blocks_both;
        self.either_stalled += other.either_stalled;
        self.both_stalled += other.both_stalled;
        for (a, b) in self.slot_stalled.iter_mut().zip(other.slot_stalled) {
            *a += b;
        }
        self.censored += other.censored;
        for (a, b) in self.slot_censored.iter_mut().zip(other.slot_censored) {
            *a += b;
        }
    }

    /// The counts since `earlier`, a snapshot of the same span taken before.
    pub fn since(&self, earlier: &PairCounts) -> PairCounts {
        PairCounts {
            blocks_both: self.blocks_both.saturating_sub(earlier.blocks_both),
            either_stalled: self.either_stalled.saturating_sub(earlier.either_stalled),
            both_stalled: self.both_stalled.saturating_sub(earlier.both_stalled),
            slot_stalled: [0, 1].map(|i| self.slot_stalled[i].saturating_sub(earlier.slot_stalled[i])),
            censored: self.censored.saturating_sub(earlier.censored),
            slot_censored: [0, 1].map(|i| self.slot_censored[i].saturating_sub(earlier.slot_censored[i])),
        }
    }

    /// The home's estimate of the delivery test's rho (the module
    /// documentation), the figure P53 8.7's trigger compares with 0.2:
    /// (both / N - p_a p_c) / (p - p_a p_c), with N the pair blocks, p_a and
    /// p_c each slot's share of stalls and censored copies, and p their
    /// mean, a symmetric choice that the one-sided forms (p_a (1 - p_a), or
    /// p_c's, in place of p - p_a p_c) bracket. With
    /// [`Self::shared_stall_high`] it brackets what censoring hides, for
    /// blocks whose first copy came from a kept rack; neither is a bound on
    /// rho. `None` with no pair block, or when no slot stalled or both
    /// stalled on every block, where it says nothing. Not clamped: noise
    /// can take it below 0 or above 1.
    pub fn shared_stall(&self) -> Option<f64> {
        let shares = [0, 1].map(|i| self.slot_stalled[i] + self.slot_censored[i]);
        self.rho_from(shares)
    }

    /// The high end of the range: the same with each slot's stalls as
    /// counted, a censored copy counted as no stall.
    pub fn shared_stall_high(&self) -> Option<f64> {
        self.rho_from(self.slot_stalled)
    }

    fn rho_from(&self, stalls: [u64; KEPT_SLOTS]) -> Option<f64> {
        let n = self.blocks_both as f64;
        if n == 0.0 {
            return None;
        }
        let (pa, pc) = (stalls[0] as f64 / n, stalls[1] as f64 / n);
        let independent = pa * pc;
        let span = (pa + pc) / 2.0 - independent;
        (span > 0.0).then(|| (self.both_stalled as f64 / n - independent) / span)
    }
}

/// The snapshot (`HostHandle::chain_sightings`): counts and quantiles by
/// slot, and the pair's counts since the process started and over the
/// last 24 hours. No peer ID and no block's time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSightings {
    /// Each kept-rack slot's counts, since its rack was kept.
    pub slots: [SlotSightings; KEPT_SLOTS],
    /// The pair's counts since the process started.
    pub pair_total: PairCounts,
    /// The pair's counts over the last 24 hours, by the hour.
    pub pair_24h: PairCounts,
    /// Blocks whose record waits to be judged: those announced in the last
    /// message cache window.
    pub waiting: u64,
    /// Records pushed out of the book uncounted since the process started:
    /// more than [`BLOCKS_KEPT`] blocks announced within a window.
    pub records_dropped: u64,
}

/// A slot's last samples, newest last.
#[derive(Debug, Default)]
struct Samples(VecDeque<u32>);

impl Samples {
    fn push(&mut self, d: Duration) {
        if self.0.len() >= QUANTILE_SAMPLES {
            self.0.pop_front();
        }
        self.0.push_back(u32::try_from(d.as_millis()).unwrap_or(u32::MAX));
    }

    /// Nearest-rank quantiles.
    fn quantiles(&self) -> Option<Quantiles> {
        if self.0.is_empty() {
            return None;
        }
        let mut xs: Vec<u32> = self.0.iter().copied().collect();
        xs.sort_unstable();
        let at = |q: f64| xs[((q * xs.len() as f64).ceil() as usize).clamp(1, xs.len()) - 1];
        Some(Quantiles { p50: at(0.5), p90: at(0.9), p99: at(0.99), max: xs[xs.len() - 1], samples: xs.len() as u32 })
    }
}

/// One slot: its rack and what it did since it was kept.
#[derive(Debug)]
struct Slot {
    peer: PeerId,
    kept_since_unix: u64,
    announced: u64,
    delivered: u64,
    censored: u64,
    stalled: u64,
    announce_to_copy: Samples,
    announce_to_ask: Samples,
    ask_to_copy: Samples,
}

/// One slot's times for one block.
#[derive(Clone, Copy, Debug, Default)]
struct SlotTimes {
    announced: Option<Instant>,
    asked: Option<Instant>,
    copy: Option<Instant>,
}

/// One block's record, until it is judged.
#[derive(Debug)]
struct Block {
    id: MessageId,
    first: Instant,
    came: Option<Instant>,
    slots: [SlotTimes; KEPT_SLOTS],
}

/// The host's book of sightings (see the module documentation).
#[derive(Debug)]
pub(crate) struct SightingBook {
    slots: [Option<Slot>; KEPT_SLOTS],
    blocks: VecDeque<Block>,
    /// How long a block's record waits before it is judged: the message
    /// cache's span.
    window: Duration,
    start: Instant,
    pair_total: PairCounts,
    /// The pair counts by hour since `start`, the last 24 hours'.
    pair_hours: VecDeque<(u64, PairCounts)>,
    /// Records pushed out uncounted.
    dropped: u64,
}

impl SightingBook {
    pub(crate) fn new(window: Duration, now: Instant) -> Self {
        Self {
            slots: [None, None],
            blocks: VecDeque::new(),
            window,
            start: now,
            pair_total: PairCounts::default(),
            pair_hours: VecDeque::new(),
            dropped: 0,
        }
    }

    /// The kept racks by slot. A slot whose rack changes starts its counts
    /// again, and the blocks in flight forget it; the pair counts stay.
    pub(crate) fn set_slots(&mut self, slots: [Option<PeerId>; KEPT_SLOTS], now_unix: u64) {
        for (i, peer) in slots.into_iter().enumerate() {
            if self.slots[i].as_ref().map(|s| s.peer) == peer {
                continue;
            }
            self.slots[i] = peer.map(|peer| Slot {
                peer,
                kept_since_unix: now_unix,
                announced: 0,
                delivered: 0,
                censored: 0,
                stalled: 0,
                announce_to_copy: Samples::default(),
                announce_to_ask: Samples::default(),
                ask_to_copy: Samples::default(),
            });
            for b in &mut self.blocks {
                b.slots[i] = SlotTimes::default();
            }
        }
    }

    /// The kept racks, any slot.
    pub(crate) fn kept(&self) -> impl Iterator<Item = PeerId> + '_ {
        self.slots.iter().flatten().map(|s| s.peer)
    }

    fn slot_of(&self, peer: &PeerId) -> Option<usize> {
        self.slots.iter().position(|s| s.as_ref().is_some_and(|s| s.peer == *peer))
    }

    fn block(&mut self, id: &MessageId) -> Option<&mut Block> {
        self.blocks.iter_mut().find(|b| b.id == *id)
    }

    /// One event; blocks past their window are judged first.
    pub(crate) fn record(&mut self, seen: Sighting, now: Instant) {
        self.judge_old(now);
        match seen {
            Sighting::Announced { peer, id, at } => {
                let Some(i) = self.slot_of(&peer) else { return };
                if self.block(&id).is_none() {
                    // Full: the oldest record goes uncounted, as judging it
                    // early could count a stall that wasn't.
                    if self.blocks.len() >= BLOCKS_KEPT && self.blocks.pop_front().is_some() {
                        self.dropped += 1;
                    }
                    self.blocks.push_back(Block { id: id.clone(), first: at, came: None, slots: Default::default() });
                }
                let b = self.block(&id).expect("just added");
                b.slots[i].announced.get_or_insert(at);
            }
            Sighting::Asked { peer, id, at } => {
                let Some(i) = self.slot_of(&peer) else { return };
                if let Some(b) = self.block(&id) {
                    b.slots[i].asked.get_or_insert(at);
                }
            }
            Sighting::Delivered { peer, id, at } => {
                let Some(i) = self.slot_of(&peer) else { return };
                if let Some(b) = self.block(&id) {
                    b.slots[i].copy.get_or_insert(at);
                }
            }
            Sighting::Came { id, at } => {
                if let Some(b) = self.block(&id) {
                    b.came.get_or_insert(at);
                }
            }
        }
    }

    /// Judge every block whose window has passed.
    pub(crate) fn judge_old(&mut self, now: Instant) {
        while self.blocks.front().is_some_and(|b| now.saturating_duration_since(b.first) >= self.window) {
            let b = self.blocks.pop_front().expect("a block");
            self.judge(b);
        }
    }

    /// Count one block: each slot's outcome, timed from its own rack's
    /// announcement, and the pair's, timed from the first announcement.
    fn judge(&mut self, b: Block) {
        // Each kept slot's stall from `from`: `None` if it didn't announce,
        // `Some(None)` if censored.
        let came = b.came;
        let stall_from = |t: &SlotTimes, from: Instant| -> Option<bool> {
            match t.copy {
                Some(copy) => Some(copy.saturating_duration_since(from) > SIGHTING_STALL),
                // Stopped by the home's IDONTWANT before its line: unknown.
                None if came.is_some_and(|c| c.saturating_duration_since(from) <= SIGHTING_STALL) => None,
                None => Some(true),
            }
        };
        let kept = [0, 1].map(|i| self.slots[i].is_some() && b.slots[i].announced.is_some());
        let first = b.slots.iter().zip(kept).filter(|(_, k)| *k).filter_map(|(t, _)| t.announced).min();
        for (i, t) in b.slots.iter().enumerate() {
            let (Some(slot), Some(announced)) = (self.slots[i].as_mut(), t.announced) else { continue };
            slot.announced += 1;
            if let Some(copy) = t.copy {
                slot.delivered += 1;
                slot.announce_to_copy.push(copy.saturating_duration_since(announced));
                if let Some(asked) = t.asked {
                    slot.announce_to_ask.push(asked.saturating_duration_since(announced));
                    slot.ask_to_copy.push(copy.saturating_duration_since(asked));
                }
            }
            match stall_from(t, announced) {
                Some(stall) => slot.stalled += u64::from(stall),
                None => slot.censored += 1,
            }
        }
        if let (true, true, Some(first)) = (kept[0], kept[1], first) {
            let [a, c] = [0, 1].map(|i| stall_from(&b.slots[i], first));
            let (sa, sc) = (a == Some(true), c == Some(true));
            let counts = PairCounts {
                blocks_both: 1,
                either_stalled: u64::from(sa || sc),
                both_stalled: u64::from(sa && sc),
                slot_stalled: [u64::from(sa), u64::from(sc)],
                censored: u64::from(a.is_none() || c.is_none()),
                slot_censored: [u64::from(a.is_none()), u64::from(c.is_none())],
            };
            self.pair_total.add(&counts);
            let hour = b.first.saturating_duration_since(self.start).as_secs() / 3_600;
            match self.pair_hours.back_mut() {
                Some((h, c)) if *h == hour => c.add(&counts),
                _ => self.pair_hours.push_back((hour, counts)),
            }
            while self.pair_hours.front().is_some_and(|(h, _)| *h + PAIR_HOURS <= hour) {
                self.pair_hours.pop_front();
            }
        }
    }

    /// The snapshot at `now`: blocks past their window judged first.
    pub(crate) fn snapshot(&mut self, now: Instant) -> ChainSightings {
        self.judge_old(now);
        let hour = now.saturating_duration_since(self.start).as_secs() / 3_600;
        let mut pair_24h = PairCounts::default();
        for (h, c) in &self.pair_hours {
            if h + PAIR_HOURS > hour {
                pair_24h.add(c);
            }
        }
        let slot = |s: &Option<Slot>| match s {
            None => SlotSightings::default(),
            Some(s) => SlotSightings {
                kept_since_unix: Some(s.kept_since_unix),
                announced: s.announced,
                delivered: s.delivered,
                censored: s.censored,
                stalled: s.stalled,
                announce_to_copy_ms: s.announce_to_copy.quantiles(),
                announce_to_ask_ms: s.announce_to_ask.quantiles(),
                ask_to_copy_ms: s.ask_to_copy.quantiles(),
            },
        };
        ChainSightings {
            slots: [slot(&self.slots[0]), slot(&self.slots[1])],
            pair_total: self.pair_total,
            pair_24h,
            waiting: self.blocks.len() as u64,
            records_dropped: self.dropped,
        }
    }
}

/// Seconds since the Unix epoch, now.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: Duration = Duration::from_secs(30);

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn id(n: u8) -> MessageId {
        MessageId(vec![n; 20])
    }

    fn pair(blocks_both: u64, either: u64, both: u64, slot_stalled: [u64; 2], censored: u64) -> PairCounts {
        PairCounts {
            blocks_both,
            either_stalled: either,
            both_stalled: both,
            slot_stalled,
            censored,
            slot_censored: [0, censored],
        }
    }

    /// One block on a scripted pair: each slot's announcement, ask and copy
    /// after `t`, in ms (`None`: no copy), and when the block came.
    fn block(
        b: &mut SightingBook,
        n: u8,
        t: Instant,
        peers: [PeerId; 2],
        times: [(u64, u64, Option<u64>); 2],
        came: Option<u64>,
    ) {
        for (peer, (ann, ask, copy)) in peers.iter().zip(times) {
            b.record(Sighting::Announced { peer: *peer, id: id(n), at: t + ms(ann) }, t);
            b.record(Sighting::Asked { peer: *peer, id: id(n), at: t + ms(ask) }, t);
            if let Some(c) = copy {
                b.record(Sighting::Delivered { peer: *peer, id: id(n), at: t + ms(c) }, t);
            }
        }
        if let Some(c) = came {
            b.record(Sighting::Came { id: id(n), at: t + ms(c) }, t);
        }
    }

    /// The counts on a scripted pair of racks: a block neither stalls on,
    /// one both stall on, one only the first stalls on, judged once the
    /// cache's 30 s have passed; the quantiles of each leg.
    #[test]
    fn a_pair_of_racks_counts_its_stalls_and_its_times() {
        let t = Instant::now();
        let (a, c) = (PeerId::random(), PeerId::random());
        let mut b = SightingBook::new(W, t);
        b.set_slots([Some(a), Some(c)], 1_000);
        block(&mut b, 1, t, [a, c], [(0, 200, Some(1_000)), (300, 400, Some(1_200))], Some(1_000));
        block(&mut b, 2, t, [a, c], [(0, 100, Some(3_500)), (100, 200, Some(3_800))], Some(3_500));
        block(&mut b, 3, t, [a, c], [(0, 100, Some(4_000)), (100, 200, Some(1_100))], Some(1_100));
        // Not judged until the window has passed.
        assert_eq!(b.snapshot(t + ms(29_000)).pair_total, PairCounts::default());
        let s = b.snapshot(t + W);
        assert_eq!(s.pair_total, pair(3, 2, 1, [2, 1], 0));
        assert_eq!(s.pair_24h, s.pair_total);
        let first = &s.slots[0];
        assert_eq!(
            (first.kept_since_unix, first.announced, first.delivered, first.censored, first.stalled),
            (Some(1_000), 3, 3, 0, 2)
        );
        assert_eq!(
            first.announce_to_copy_ms,
            Some(Quantiles { p50: 3_500, p90: 4_000, p99: 4_000, max: 4_000, samples: 3 })
        );
        assert_eq!(first.announce_to_ask_ms.map(|q| q.max), Some(200));
        assert_eq!(first.ask_to_copy_ms.map(|q| (q.p50, q.max)), Some((3_400, 3_900)));
        assert_eq!((s.slots[1].stalled, s.slots[1].delivered), (1, 3));
    }

    /// A slot's copy stopped by the home's IDONTWANT is censored when the
    /// block came before its stall line, and a stall when it came after;
    /// a block that never came is a stall for every slot that announced it.
    #[test]
    fn a_copy_stopped_by_the_other_first_is_censored_before_the_line() {
        let t = Instant::now();
        let (a, c) = (PeerId::random(), PeerId::random());
        let mut b = SightingBook::new(W, t);
        b.set_slots([Some(a), Some(c)], 0);
        // The first slot's copy at 1 s; the second's stopped, its line not
        // passed: censored, no stall.
        block(&mut b, 1, t, [a, c], [(0, 100, Some(1_000)), (500, 600, None)], Some(1_000));
        // The first slot's copy at 3.6 s, the second's stopped after its
        // line (announced at 0.4 s): both stalled.
        block(&mut b, 2, t, [a, c], [(0, 100, Some(3_600)), (400, 500, None)], Some(3_600));
        // Never came: both stalled.
        block(&mut b, 3, t, [a, c], [(0, 100, None), (100, 200, None)], None);
        let s = b.snapshot(t + W);
        assert_eq!((s.slots[1].censored, s.slots[1].stalled, s.slots[1].delivered), (1, 2, 0));
        assert_eq!(s.pair_total, pair(3, 2, 2, [2, 2], 1));
    }

    /// A slot whose rack changes starts its counts again and forgets the
    /// blocks in flight; the other slot's counts and the pair's stay. A
    /// block one slot alone announced counts for that slot, not the pair.
    #[test]
    fn a_slot_whose_rack_changes_starts_again_and_the_pair_counts_stay() {
        let t = Instant::now();
        let (a, c, d) = (PeerId::random(), PeerId::random(), PeerId::random());
        let mut b = SightingBook::new(W, t);
        b.set_slots([Some(a), Some(c)], 0);
        block(&mut b, 1, t, [a, c], [(0, 100, Some(3_500)), (0, 100, Some(3_600))], Some(3_500));
        assert_eq!(b.snapshot(t + W).pair_total.both_stalled, 1);
        // A block in flight when the second rack is replaced.
        let t2 = t + W;
        block(&mut b, 2, t2, [a, c], [(0, 100, Some(500)), (0, 100, Some(600))], Some(500));
        b.set_slots([Some(a), Some(d)], 77);
        let s = b.snapshot(t2 + W);
        assert_eq!(s.slots[1], SlotSightings { kept_since_unix: Some(77), ..Default::default() });
        assert_eq!((s.slots[0].announced, s.slots[0].stalled), (2, 1));
        assert_eq!(s.pair_total, pair(1, 1, 1, [1, 1], 0));
        // The same rack again in its slot changes nothing.
        b.set_slots([Some(a), Some(d)], 99);
        assert_eq!(b.snapshot(t2 + W).slots[1].kept_since_unix, Some(77));
        // An empty slot shows as none.
        b.set_slots([Some(a), None], 100);
        assert_eq!(b.snapshot(t2 + W).slots[1], SlotSightings::default());
    }

    /// The pair counts over 24 hours roll by the hour; the total keeps
    /// everything since the start.
    #[test]
    fn the_pair_counts_roll_over_24_hours() {
        let t = Instant::now();
        let (a, c) = (PeerId::random(), PeerId::random());
        let mut b = SightingBook::new(W, t);
        b.set_slots([Some(a), Some(c)], 0);
        let hour = Duration::from_secs(3_600);
        block(&mut b, 1, t, [a, c], [(0, 100, Some(3_500)), (0, 100, Some(3_600))], Some(3_500));
        let at = t + hour * 10;
        block(&mut b, 2, at, [a, c], [(0, 100, Some(500)), (0, 100, Some(3_600))], Some(500));
        let s = b.snapshot(at + W);
        assert_eq!(s.pair_24h, pair(2, 2, 1, [1, 2], 0));
        // 25 hours in: the first block's hour has rolled off.
        let late = t + hour * 25;
        block(&mut b, 3, late, [a, c], [(0, 100, Some(500)), (0, 100, Some(600))], Some(500));
        let s = b.snapshot(late + W);
        assert_eq!(s.pair_24h, pair(2, 1, 0, [0, 1], 0));
        assert_eq!(s.pair_total, pair(3, 2, 1, [1, 2], 0));
    }

    /// The book holds at most 64 blocks: the oldest goes uncounted, never
    /// judged early (a kept rack announcing made-up IDs can push records
    /// out, and an early judgement would count their copies as stalls).
    #[test]
    fn the_book_holds_at_most_64_blocks() {
        let t = Instant::now();
        let (a, c) = (PeerId::random(), PeerId::random());
        let mut b = SightingBook::new(W, t);
        b.set_slots([Some(a), Some(c)], 0);
        for n in 0..=BLOCKS_KEPT as u8 {
            b.record(Sighting::Announced { peer: a, id: id(n), at: t }, t);
        }
        assert_eq!(b.blocks.len(), BLOCKS_KEPT);
        let s = b.snapshot(t);
        assert_eq!((s.slots[0].announced, s.slots[0].stalled), (0, 0), "nothing judged early");
        assert_eq!((s.waiting, s.records_dropped), (BLOCKS_KEPT as u64, 1));
        // An announcement by a peer that isn't kept starts no record.
        b.record(Sighting::Announced { peer: PeerId::random(), id: id(200), at: t }, t);
        assert_eq!(b.snapshot(t).records_dropped, 1);
    }

    /// Review MAJOR 1 (the reviewer's probe): a 4 s stall at the home's own
    /// guard or uplink, just after the first rack's announcement, holds
    /// both links: the first rack's copy and the second's announcement
    /// land together after it, and the home's IDONTWANT stops the second's
    /// copy. Timed from the first announcement, both stalled. Each slot's
    /// own counts still time it from its own announcement: the second was
    /// censored.
    #[test]
    fn a_stall_at_the_home_counts_as_both_stalled() {
        let t = Instant::now();
        let (a, c) = (PeerId::random(), PeerId::random());
        let mut b = SightingBook::new(W, t);
        b.set_slots([Some(a), Some(c)], 0);
        block(&mut b, 1, t, [a, c], [(0, 50, Some(4_100)), (4_000, 4_000, None)], Some(4_100));
        let s = b.snapshot(t + W);
        assert_eq!(s.pair_total, pair(1, 1, 1, [1, 1], 0));
        assert_eq!((s.slots[0].stalled, s.slots[1].stalled, s.slots[1].censored), (1, 0, 1));
        // A second rack's copy stopped within 3 s of the first
        // announcement: censored for the pair too, counted as such.
        block(&mut b, 2, t + W, [a, c], [(0, 50, Some(1_000)), (400, 450, None)], Some(1_000));
        assert_eq!(b.snapshot(t + W + W).pair_total.since(&s.pair_total), pair(1, 0, 0, [0, 0], 1));
    }

    /// Review MAJOR 2: the test's rho from the pair counts. With each slot
    /// stalling on 10 of 100 blocks and both on 5, rho is
    /// (0.05 - 0.01) / (0.1 - 0.01) = 0.444; on 1 both, as independent
    /// links give, 0; on 10, every stall shared, 1. Uneven slots use their
    /// own shares. No pair block, or no stall, gives none.
    #[test]
    fn the_pair_counts_give_the_tests_rho() {
        let rho = |both, sa, sc| pair(100, sa + sc - both, both, [sa, sc], 0).shared_stall_high().unwrap();
        assert!((rho(5, 10, 10) - 0.04 / 0.09).abs() < 1e-12);
        assert!(rho(1, 10, 10).abs() < 1e-12);
        assert!((rho(10, 10, 10) - 1.0).abs() < 1e-12);
        // Uneven: p_a 0.2, p_c 0.1, both 0.06: (0.06 - 0.02) / (0.15 - 0.02).
        assert!((rho(6, 20, 10) - 0.04 / 0.13).abs() < 1e-12);
        // The same as the even formula with p = (either + both) / 2N.
        let c = pair(400, 70, 10, [40, 40], 0);
        let p = (c.either_stalled + c.both_stalled) as f64 / 800.0;
        let even = (10.0 / 400.0 - p * p) / (p - p * p);
        assert!((c.shared_stall_high().unwrap() - even).abs() < 1e-12);
        // With nothing censored the two ends meet.
        assert_eq!(c.shared_stall(), c.shared_stall_high());
        assert_eq!(PairCounts::default().shared_stall(), None);
        assert_eq!(pair(50, 0, 0, [0, 0], 0).shared_stall_high(), None);
        assert_eq!(pair(50, 50, 50, [50, 50], 0).shared_stall_high(), None);
    }

    /// The range censoring leaves, on the delivery test's real homes at its
    /// rho of 0.12 (full vanguards, 11 November, part 4): as counted 0.22;
    /// with each censored slot a stall, the estimate, 0.13. Censored copies
    /// count toward the estimate's shares and no other count.
    #[test]
    fn censored_copies_take_the_estimate_to_the_low_end() {
        let c = PairCounts {
            blocks_both: 2_860,
            either_stalled: 628,
            both_stalled: 121,
            slot_stalled: [367, 382],
            censored: 160,
            slot_censored: [80, 80],
        };
        let (low, high) = (c.shared_stall().unwrap(), c.shared_stall_high().unwrap());
        assert!((high - 0.221).abs() < 0.001, "{high}");
        assert!((low - 0.128).abs() < 0.001, "{low}");
        // The scripted pair: a censored second slot shows in both counts.
        let t = Instant::now();
        let (a, k) = (PeerId::random(), PeerId::random());
        let mut b = SightingBook::new(W, t);
        b.set_slots([Some(a), Some(k)], 0);
        block(&mut b, 1, t, [a, k], [(0, 50, Some(1_000)), (400, 450, None)], Some(1_000));
        let s = b.snapshot(t + W).pair_total;
        assert_eq!((s.censored, s.slot_censored), (1, [0, 1]));
    }

    /// Privacy: the snapshot carries no peer ID and no block's time. Its
    /// Debug form, the only rendering the crate gives it (it has no serde),
    /// names neither rack.
    #[test]
    fn the_snapshot_names_no_rack() {
        let t = Instant::now();
        let (a, c) = (PeerId::random(), PeerId::random());
        let mut b = SightingBook::new(W, t);
        b.set_slots([Some(a), Some(c)], 0);
        block(&mut b, 1, t, [a, c], [(0, 100, Some(1_000)), (0, 100, Some(1_100))], Some(1_000));
        let text = format!("{:?}", b.snapshot(t + W));
        assert!(!text.contains(&a.to_string()) && !text.contains(&c.to_string()), "{text}");
        assert!(!text.contains("Instant"), "{text}");
    }
}
