//! The shell's side of an old TDH day's lists fetch, around
//! [`crate::sm::lists`]: the 41-byte requests through [`SyncNet`], each
//! answer checked against its list's root ([`chunks::check`]), the checked
//! chunks kept, and a day's four lists put together once every chunk is
//! in, for [`crate::driver::Cx::store_lists`] under the item's key
//! ([`lists_key`]).
//!
//! A fetch is a day and its lists key, so two items for one day, on two
//! forks, are fetched apart. A chunk is kept only once its check passed,
//! so a day put together is each list whole, in order, under the roots
//! and counts of the item that waits on it.
//!
//! **The engine's wish is kept.** The engine asks for an item once. One
//! the machine has no room for waits here and is offered again when a
//! fetch ends; one that no peer holds ([`Effect::Unavailable`]) is parked
//! for [`PARK_MS`] and offered again then. At most [`KEPT_WISHES`] wait
//! or are parked; past them a wish is dropped and counted.

use std::collections::BTreeMap;

use chain_exec::daily::TdhDailyApply;
use chain_exec::tdh::Lists;
use chain_tx::hash::B32;

use super::SyncNet;
use crate::driver::inbox::{Peer, SyncResult};
use crate::engine::daily::chunks::{self, BadAnswer, Entries, List, Request};
use crate::engine::daily::lists_key;
use crate::sm::lists::{Answer, Cfg, Effect, Event, ListNeed, Lists as Machine};

/// The four lists, in the request's `list` byte order.
const LISTS: [List; 4] = [List::Wallets, List::Changes, List::Pairs, List::Actors];

/// The chunk sizes the machine counts by: the ones the server and the
/// store lay a list out by.
pub fn chunk_entries() -> [u64; 4] {
    LISTS.map(|l| u64::from(l.chunk_size()))
}

/// Days put together, each with its key and lists, for
/// [`crate::driver::Cx::store_lists`].
pub type Stored = Vec<(u32, B32, Lists)>;

/// A fetch: a day and its lists key.
pub type Fetch = (u32, B32);

/// Wishes that wait for room or are parked, at most.
pub const KEPT_WISHES: usize = 16;

/// How long a fetch no peer held is parked before it is offered again.
pub const PARK_MS: u64 = 600_000;

/// What this side counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListsCounts {
    pub requests: u64,
    pub good: u64,
    pub not_held: u64,
    pub bad: u64,
    pub penalties: u64,
    pub illegal: u64,
    /// Days put together.
    pub days: u64,
    /// Fetches the machine had no room for.
    pub refused: u64,
    /// Fetches no peer held, parked.
    pub parked: u64,
    /// Wishes past [`KEPT_WISHES`], dropped.
    pub dropped: u64,
}

/// A fetch under way: the item that waits on it, the applying block's
/// slot, and the chunks in so far.
struct Day {
    apply: TdhDailyApply,
    slot: u64,
    chunks: BTreeMap<(u8, u32), Entries>,
}

/// A wish kept: its item, its block's slot, and when it may be offered.
#[derive(Clone, Copy)]
struct Wish {
    apply: TdhDailyApply,
    slot: u64,
    from_ms: u64,
}

/// A request sent: the machine's id, the fetch, the request, and the
/// list's count.
struct Asked {
    id: u64,
    fetch: Fetch,
    req: Request,
    count: u32,
    at_ms: u64,
}

/// The lists machine and what its requests carry.
pub struct ListsFetch {
    m: Machine<String>,
    request_ms: u64,
    max_days: usize,
    days: BTreeMap<Fetch, Day>,
    /// Wishes refused for room or parked, by fetch.
    kept: BTreeMap<Fetch, Wish>,
    /// By the network's id.
    asked: BTreeMap<u64, Asked>,
    counts: ListsCounts,
}

impl ListsFetch {
    pub fn new(cfg: Cfg) -> ListsFetch {
        ListsFetch {
            m: Machine::new(cfg),
            request_ms: cfg.request_ms,
            max_days: cfg.max_days,
            days: BTreeMap::new(),
            kept: BTreeMap::new(),
            asked: BTreeMap::new(),
            counts: ListsCounts::default(),
        }
    }

    pub fn up(&mut self, now_ms: u64, peer: &str, rack: bool, net: &dyn SyncNet, done: &mut Stored) {
        self.step(now_ms, Event::Up { peer: peer.to_string(), rack }, net, done);
    }

    pub fn down(&mut self, now_ms: u64, peer: &str, net: &dyn SyncNet, done: &mut Stored) {
        self.step(now_ms, Event::Down { peer: peer.to_string() }, net, done);
    }

    /// A peer's status: the oldest slot whose body it serves.
    pub fn status(&mut self, now_ms: u64, peer: &str, oldest: u64, net: &dyn SyncNet, done: &mut Stored) {
        self.step(now_ms, Event::Status { peer: peer.to_string(), oldest_body_slot: oldest }, net, done);
    }

    /// Day `day`'s lists, which the block at `slot` applying `apply`
    /// waits on, fetched under the item's key. A fetch under way is left;
    /// one the machine has no room for is kept and offered again.
    pub fn need(
        &mut self,
        now_ms: u64,
        day: u32,
        apply: TdhDailyApply,
        slot: u64,
        net: &dyn SyncNet,
        done: &mut Stored,
    ) {
        let key = lists_key(&apply);
        if self.days.contains_key(&(day, key)) {
            return;
        }
        self.kept.remove(&(day, key));
        let lists = LISTS
            .iter()
            .map(|l| {
                let (root, count) = l.in_header(&apply);
                ListNeed { list: *l as u8, root, count: u64::from(count) }
            })
            .collect();
        self.days.insert((day, key), Day { apply, slot, chunks: BTreeMap::new() });
        self.step(now_ms, Event::Need { day, key, slot, lists }, net, done);
    }

    /// The kept wishes whose time has come, offered while there is room,
    /// oldest first.
    fn offer_kept(&mut self, now_ms: u64, net: &dyn SyncNet, done: &mut Stored) {
        while self.m.days().len() < self.max_days {
            let next = self.kept.iter().filter(|(_, w)| w.from_ms <= now_ms).min_by_key(|(f, w)| (w.from_ms, **f));
            let Some((&f, &w)) = next else { return };
            self.kept.remove(&f);
            self.need(now_ms, f.0, w.apply, w.slot, net, done);
        }
    }

    fn keep(&mut self, f: Fetch, w: Wish) {
        if self.kept.len() < KEPT_WISHES || self.kept.contains_key(&f) {
            self.kept.insert(f, w);
        } else {
            self.counts.dropped += 1;
        }
    }

    /// The wishes kept to offer again, by fetch.
    pub fn kept(&self) -> Vec<Fetch> {
        self.kept.keys().copied().collect()
    }

    /// An answer to request `id`, if it is one of this side's: checked,
    /// its chunk kept when good. False when the id isn't this side's.
    pub fn answer(
        &mut self,
        now_ms: u64,
        peer: &str,
        id: u64,
        result: &SyncResult,
        net: &dyn SyncNet,
        done: &mut Stored,
    ) -> bool {
        let Some(a) = self.asked.remove(&id) else { return false };
        let answer = match result {
            SyncResult::Chunk(bytes) => match chunks::check(&a.req, a.count, bytes) {
                Ok(chunks::Answer::Chunk(entries)) => {
                    if let Some(d) = self.days.get_mut(&a.fetch) {
                        d.chunks.insert((a.req.list as u8, a.req.chunk), entries);
                    }
                    self.counts.good += 1;
                    Answer::Good
                }
                Ok(chunks::Answer::NotHeld) => {
                    self.counts.not_held += 1;
                    Answer::NotHeld
                }
                Err(bad) => {
                    self.counts.bad += 1;
                    Answer::Bad(why(&bad))
                }
            },
            SyncResult::Failed(_) => Answer::Failed,
            SyncResult::Blocks(_) | SyncResult::Status(_) => {
                self.counts.bad += 1;
                Answer::Bad("an answer that isn't a chunk")
            }
        };
        self.step(now_ms, Event::Answer { peer: peer.to_string(), id: a.id, answer }, net, done);
        true
    }

    /// Time passed: the machine's deadlines; the requests whose answer
    /// never came forgotten after twice the machine's wait; parked wishes
    /// whose time has come offered again.
    pub fn tick(&mut self, now_ms: u64, net: &dyn SyncNet, done: &mut Stored) {
        self.step(now_ms, Event::Tick, net, done);
        let keep = self.request_ms.saturating_mul(2);
        self.asked.retain(|_, a| a.at_ms.saturating_add(keep) > now_ms);
        self.offer_kept(now_ms, net, done);
    }

    /// The fetches under way.
    pub fn days(&self) -> Vec<Fetch> {
        self.m.days()
    }

    /// The requests open.
    pub fn open(&self) -> usize {
        self.m.open()
    }

    /// Whether the machine tracks `peer`: an up past its table is ignored.
    pub fn tracks(&self, peer: &str) -> bool {
        self.m.tracks(peer)
    }

    /// Whether the peers the machine tracks fill its table.
    pub fn full(&self) -> bool {
        self.m.full()
    }

    pub fn counts(&self) -> ListsCounts {
        self.counts
    }

    fn step(&mut self, now_ms: u64, e: Event<String>, net: &dyn SyncNet, done: &mut Stored) {
        let mut ended = false;
        for f in self.m.apply(now_ms, e) {
            match f {
                Effect::Ask { peer, id, day, key, list, root, chunk } => {
                    let (Some(list), Ok(chunk)) = (List::from_byte(list), u32::try_from(chunk)) else {
                        // The machine asks only lists 1 to 4, and a list's
                        // count is a uint32.
                        self.counts.illegal += 1;
                        continue;
                    };
                    let count = self.days.get(&(day, key)).map_or(0, |d| list.in_header(&d.apply).1);
                    let req = Request { cycle_day: day, list, root, chunk };
                    let n = net.tdh_chunk(&Peer::Net(peer), req.encode());
                    self.asked.insert(n, Asked { id, fetch: (day, key), req, count, at_ms: now_ms });
                    self.counts.requests += 1;
                }
                Effect::Penalize { peer, why } => {
                    net.penalize(&Peer::Net(peer), why);
                    self.counts.penalties += 1;
                }
                Effect::Complete { day, key } => {
                    ended = true;
                    if let Some(d) = self.days.remove(&(day, key)) {
                        match whole(&d) {
                            Some(lists) => {
                                done.push((day, key, lists));
                                self.counts.days += 1;
                            }
                            None => self.counts.illegal += 1,
                        }
                    }
                }
                Effect::NoRoom { day, key } => {
                    self.counts.refused += 1;
                    if let Some(d) = self.days.remove(&(day, key)) {
                        self.keep((day, key), Wish { apply: d.apply, slot: d.slot, from_ms: now_ms });
                    }
                }
                Effect::Unavailable { day, key } => {
                    ended = true;
                    self.counts.parked += 1;
                    if let Some(d) = self.days.remove(&(day, key)) {
                        let from_ms = now_ms.saturating_add(PARK_MS);
                        self.keep((day, key), Wish { apply: d.apply, slot: d.slot, from_ms });
                    }
                }
                Effect::Illegal(_) => self.counts.illegal += 1,
            }
        }
        if ended && !self.kept.is_empty() {
            self.offer_kept(now_ms, net, done);
        }
    }
}

/// A day's four lists from its chunks, in order; `None` when a list's
/// length isn't its count, a bug here.
fn whole(d: &Day) -> Option<Lists> {
    let mut lists = Lists::default();
    for e in d.chunks.values() {
        match e {
            Entries::Wallets(v) => lists.leaves.extend_from_slice(v),
            Entries::Changes(v) => lists.changes.extend_from_slice(v),
            Entries::Pairs(v) => lists.pairs.extend_from_slice(v),
            Entries::Actors(v) => lists.actors.extend_from_slice(v),
        }
    }
    let lens = [lists.leaves.len(), lists.changes.len(), lists.pairs.len(), lists.actors.len()];
    let counts = LISTS.map(|l| l.in_header(&d.apply).1 as usize);
    (lens == counts).then_some(lists)
}

/// A bad chunk's charge.
fn why(bad: &BadAnswer) -> &'static str {
    match bad {
        BadAnswer::NoChunk => "a chunk past its list's end",
        BadAnswer::Length => "a chunk of the wrong length",
        BadAnswer::Entries { .. } => "a chunk with the wrong entry count",
        BadAnswer::Siblings(_) => "a chunk with too many sibling hashes",
        BadAnswer::ActorList(_) => "an actor list over 16 addresses",
        BadAnswer::Root => "a chunk that doesn't prove its list's root",
    }
}
