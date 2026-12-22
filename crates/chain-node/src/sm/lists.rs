//! The requesting side of CHAIN-SPEC 3.5's `chain-tdh-lists` (P61 at
//! the reference), as a pure state machine. A block that applies an old
//! TDH day this node hasn't computed needs that day's lists to execute (2.8
//! step 7, 5.2, 5.3), and the node fetches them from its peers, chunk by
//! chunk.
//!
//! - **What is needed** ([`Event::Need`]): the day and its lists key (the
//!   keccak256 of the TDH_DAILY_APPLY item, which binds the four lists'
//!   roots and counts), the slot of the block that applies it, and each
//!   list's root and entry count, from the item. A fetch is a (day, key):
//!   two items for one day, on two forks, are two fetches. A list of no
//!   entries needs no fetch. A list of `count` entries has `ceil(count /
//!   size)` chunks, `size` its list's chunk ([`Cfg::chunk_entries`]: 256
//!   entries, 32 for actors).
//! - **Whom to ask.** A peer keeps a day's lists as long as the body of the
//!   block that applies it (5.2), and its status says the oldest slot whose
//!   body it serves ([`Event::Status`]). So a peer is asked a day's chunk
//!   only when that slot is at or before the applying block's. Racks first:
//!   while some rack may be asked, only racks are; then homes, rotated by
//!   [`Cfg::seed`] and a count of picks.
//! - **One request outstanding a peer** (3.5).
//! - **Answers** ([`Event::Answer`]), as the shell's check of each against
//!   the list's root reads them:
//!   - a good chunk is kept, by the shell;
//!   - 0x00, the peer doesn't hold it, charges nothing, and that peer isn't
//!     asked for the fetch again for [`Cfg::retry_ms`]. When every peer
//!     that may serve it (its oldest body at or before the block, not
//!     resting) has said so at once, that is a round; after
//!     [`Cfg::unavailable_rounds`] rounds the fetch ends
//!     ([`Effect::Unavailable`]), and the shell keeps the item to offer it
//!     again later;
//!   - a bad chunk (its length, its entry count, a sibling missing or left
//!     over, or a root that differs) charges the peer once and rests it for
//!     [`Cfg::rest_ms`]; another peer is asked;
//!   - a transport failure, or no answer within [`Cfg::request_ms`],
//!     charges nothing and drops nothing (3.5's missed answer time).
//! - **Done** ([`Effect::Complete`]): every chunk of every list of the day
//!   is in. The shell keeps the lists beside the state, under the item's
//!   key, and the waiting block goes on.
//!
//! **What is held, at most:** [`Cfg::max_days`] fetches at once (one past
//! them is refused, [`Effect::NoRoom`]), each its
//! lists' chunks, one bit of state a chunk; [`Cfg::max_peers`] peers, each
//! with one open request. The entries are the shell's.
//!
//! Pure: time is an input, maps are ordered and every pick is a stated
//! rotation. An event the machine can't take is reported
//! ([`Effect::Illegal`]) and changes nothing.

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::hash::B32;

/// The machine's name in the transition log and the illegal-move report.
pub const MACHINE: &str = "lists";

/// The bounds and the timing. [`Cfg::default`] is the lane's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cfg {
    /// Entries a chunk of lists 1 to 4: wallets, changes, pairs and actors.
    /// The shell sets them from the one constant the server and the store
    /// use too.
    pub chunk_entries: [u64; 4],
    /// Days fetched at once.
    pub max_days: usize,
    pub max_peers: usize,
    /// A request with no answer this long has failed.
    pub request_ms: u64,
    /// A peer that doesn't hold a day is asked for it again after this.
    pub retry_ms: u64,
    /// A peer that sent a bad chunk isn't asked for this long.
    pub rest_ms: u64,
    /// Rounds of 0x00 from every peer that may serve a fetch before it ends.
    pub unavailable_rounds: u32,
    /// A fetch with no chunk in this long ends too, as one no peer holds:
    /// its peers time out or are gone.
    pub stall_ms: u64,
    pub seed: u64,
}

impl Default for Cfg {
    fn default() -> Cfg {
        Cfg {
            chunk_entries: [256, 256, 256, 32],
            max_days: 4,
            max_peers: 256,
            request_ms: 60_000,
            retry_ms: 60_000,
            rest_ms: 600_000,
            unavailable_rounds: 3,
            stall_ms: 1_800_000,
            seed: 0,
        }
    }
}

/// One list a day needs: its kind (1 wallets, 2 changes, 3 pairs, 4
/// actors), root and entry count, as the TDH_DAILY_APPLY item gives them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListNeed {
    pub list: u8,
    pub root: B32,
    pub count: u64,
}

/// What the shell's check made of an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The chunk proves itself under the list's root: kept.
    Good,
    /// 0x00: the peer doesn't hold it.
    NotHeld,
    /// A bad chunk: why.
    Bad(&'static str),
    /// No answer: a timeout, a refusal or a dropped connection.
    Failed,
}

/// What moves the machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<P> {
    /// A peer this node can ask, and whether it is a rack.
    Up {
        peer: P,
        rack: bool,
    },
    Down {
        peer: P,
    },
    /// A peer's status: the oldest slot whose body it serves.
    Status {
        peer: P,
        oldest_body_slot: u64,
    },
    /// A block at `slot` applies `day`, whose lists, kept under `key`,
    /// this node lacks.
    Need {
        day: u32,
        key: B32,
        slot: u64,
        lists: Vec<ListNeed>,
    },
    /// The fetch is no longer needed: computed here, or its block let go.
    Forget {
        day: u32,
        key: B32,
    },
    /// The answer to request `id`.
    Answer {
        peer: P,
        id: u64,
        answer: Answer,
    },
    Tick,
}

/// An event the machine cannot take. It changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Illegal {
    ClockBack {
        now_ms: u64,
        was_ms: u64,
    },
    /// An answer from another peer than the one asked.
    WrongPeer {
        id: u64,
    },
    /// A list kind outside 1 to 4, or a list twice in one day.
    BadList {
        day: u32,
        list: u8,
    },
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect<P> {
    /// Ask `peer` for chunk `chunk` of `day`'s list `list` of root `root`,
    /// for the fetch of (`day`, `key`): the 41-byte request.
    Ask {
        peer: P,
        id: u64,
        day: u32,
        key: B32,
        list: u8,
        root: B32,
        chunk: u64,
    },
    /// One bad-message input to `peer`'s score.
    Penalize {
        peer: P,
        why: &'static str,
    },
    /// Every chunk of the fetch is in.
    Complete {
        day: u32,
        key: B32,
    },
    /// The fetch isn't taken: [`Cfg::max_days`] are under way. The engine
    /// asks for an item once, so the shell keeps it and offers it again
    /// when a fetch ends.
    NoRoom {
        day: u32,
        key: B32,
    },
    /// The fetch ended: every peer that may serve it said 0x00,
    /// [`Cfg::unavailable_rounds`] rounds running, or no chunk came in
    /// [`Cfg::stall_ms`]. The shell keeps the item and offers it again
    /// later.
    Unavailable {
        day: u32,
        key: B32,
    },
    Illegal(Illegal),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Peer {
    rack: bool,
    oldest_body_slot: Option<u64>,
    open: Option<u64>,
    rest_until: u64,
}

/// A fetch: a day and its lists key.
type Fetch = (u32, B32);

/// A chunk: its fetch, list and index.
type Chunk = (Fetch, u8, u64);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Day<P: Ord> {
    slot: u64,
    lists: Vec<ListNeed>,
    /// The chunks not in yet.
    left: BTreeSet<(u8, u64)>,
    /// The chunks asked now.
    asked: BTreeSet<(u8, u64)>,
    /// Peers that don't hold the day, until when.
    not_held: BTreeMap<P, u64>,
    /// Rounds in which every peer that may serve it said 0x00.
    rounds: u32,
    /// When it began, or its last chunk came.
    progress_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Req<P> {
    peer: P,
    chunk: Chunk,
    deadline_ms: u64,
}

/// The machine's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lists<P: Ord> {
    cfg: Cfg,
    now_ms: u64,
    peers: BTreeMap<P, Peer>,
    days: BTreeMap<Fetch, Day<P>>,
    reqs: BTreeMap<u64, Req<P>>,
    next_id: u64,
    turn: u64,
}

impl<P: Ord + Clone> Lists<P> {
    pub fn new(cfg: Cfg) -> Lists<P> {
        Lists {
            cfg,
            now_ms: 0,
            peers: BTreeMap::new(),
            days: BTreeMap::new(),
            reqs: BTreeMap::new(),
            next_id: 1,
            turn: 0,
        }
    }

    /// One event at `now_ms`.
    pub fn step(mut self, now_ms: u64, e: Event<P>) -> (Lists<P>, Vec<Effect<P>>) {
        let fx = self.apply(now_ms, e);
        (self, fx)
    }

    /// One event at `now_ms`, in place. After it the machine asks every
    /// free peer for a chunk it may serve.
    pub fn apply(&mut self, now_ms: u64, e: Event<P>) -> Vec<Effect<P>> {
        if now_ms < self.now_ms {
            return vec![Effect::Illegal(Illegal::ClockBack { now_ms, was_ms: self.now_ms })];
        }
        if let Some(i) = self.illegal(&e) {
            return vec![Effect::Illegal(i)];
        }
        self.now_ms = now_ms;
        let mut fx = Vec::new();
        match e {
            Event::Up { peer, rack } => {
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.rack = rack;
                } else if self.peers.len() < self.cfg.max_peers {
                    self.peers.insert(peer, Peer { rack, oldest_body_slot: None, open: None, rest_until: 0 });
                }
            }
            Event::Down { peer } => {
                self.peers.remove(&peer);
                let ids: Vec<u64> = self.reqs.iter().filter(|(_, r)| r.peer == peer).map(|(i, _)| *i).collect();
                for id in ids {
                    if let Some(r) = self.reqs.remove(&id) {
                        self.unask(r.chunk);
                    }
                }
            }
            Event::Status { peer, oldest_body_slot } => {
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.oldest_body_slot = Some(oldest_body_slot);
                }
            }
            Event::Need { day, key, slot, lists } => self.need((day, key), slot, lists, &mut fx),
            Event::Forget { day, key } => {
                self.days.remove(&(day, key));
            }
            Event::Answer { peer, id, answer } => self.answer(peer, id, answer, &mut fx),
            Event::Tick => self.expire(&mut fx),
        }
        self.ask_all(&mut fx);
        fx
    }

    fn illegal(&self, e: &Event<P>) -> Option<Illegal> {
        match e {
            Event::Answer { peer, id, .. } => match self.reqs.get(id) {
                Some(r) if r.peer != *peer => Some(Illegal::WrongPeer { id: *id }),
                _ => None,
            },
            Event::Need { day, lists, .. } => {
                let mut seen = BTreeSet::new();
                lists
                    .iter()
                    .find(|l| !(1..=4).contains(&l.list) || !seen.insert(l.list))
                    .map(|l| Illegal::BadList { day: *day, list: l.list })
            }
            _ => None,
        }
    }

    /// The chunks of `l`: `ceil(count / size)`.
    fn chunks(&self, l: &ListNeed) -> u64 {
        let size = self.cfg.chunk_entries[usize::from(l.list - 1)].max(1);
        l.count.div_ceil(size)
    }

    fn need(&mut self, f: Fetch, slot: u64, lists: Vec<ListNeed>, fx: &mut Vec<Effect<P>>) {
        let (day, key) = f;
        if self.days.contains_key(&f) {
            return;
        }
        if self.days.len() >= self.cfg.max_days {
            fx.push(Effect::NoRoom { day, key });
            return;
        }
        let left: BTreeSet<(u8, u64)> =
            lists.iter().flat_map(|l| (0..self.chunks(l)).map(move |c| (l.list, c))).collect();
        if left.is_empty() {
            // Every list empty: nothing to fetch.
            fx.push(Effect::Complete { day, key });
            return;
        }
        let d = Day {
            slot,
            lists,
            left,
            asked: BTreeSet::new(),
            not_held: BTreeMap::new(),
            rounds: 0,
            progress_ms: self.now_ms,
        };
        self.days.insert(f, d);
    }

    /// A request ended with no chunk: it can be asked again.
    fn unask(&mut self, (f, list, chunk): Chunk) {
        if let Some(d) = self.days.get_mut(&f) {
            d.asked.remove(&(list, chunk));
        }
    }

    /// Whether every peer that may serve `d`, its oldest body at or before
    /// the block and not resting, has said 0x00, and there is one.
    fn none_holds(&self, d: &Day<P>) -> bool {
        let mut serving = self
            .peers
            .iter()
            .filter(|(_, p)| p.rest_until <= self.now_ms && p.oldest_body_slot.is_some_and(|o| o <= d.slot))
            .peekable();
        serving.peek().is_some() && serving.all(|(q, _)| d.not_held.get(q).is_some_and(|u| *u > self.now_ms))
    }

    fn answer(&mut self, peer: P, id: u64, answer: Answer, fx: &mut Vec<Effect<P>>) {
        // A late answer to a request already ended is dropped.
        let Some(r) = self.reqs.remove(&id) else { return };
        if let Some(p) = self.peers.get_mut(&peer) {
            p.open = None;
        }
        let (f, list, chunk) = r.chunk;
        let (day, key) = f;
        self.unask(r.chunk);
        match answer {
            Answer::Good => {
                let Some(d) = self.days.get_mut(&f) else { return };
                d.left.remove(&(list, chunk));
                d.progress_ms = self.now_ms;
                if d.left.is_empty() {
                    self.days.remove(&f);
                    fx.push(Effect::Complete { day, key });
                }
            }
            Answer::NotHeld => {
                let until = self.now_ms.saturating_add(self.cfg.retry_ms);
                let Some(d) = self.days.get_mut(&f) else { return };
                d.not_held.insert(peer, until);
                let round = self.days.get(&f).is_some_and(|d| self.none_holds(d));
                if round {
                    let rounds = self.days.get_mut(&f).map_or(0, |d| {
                        d.rounds += 1;
                        d.rounds
                    });
                    if rounds >= self.cfg.unavailable_rounds {
                        self.days.remove(&f);
                        fx.push(Effect::Unavailable { day, key });
                    }
                }
            }
            Answer::Bad(why) => {
                fx.push(Effect::Penalize { peer: peer.clone(), why });
                let until = self.now_ms.saturating_add(self.cfg.rest_ms);
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.rest_until = until;
                }
            }
            Answer::Failed => {}
        }
    }

    fn expire(&mut self, fx: &mut Vec<Effect<P>>) {
        let now = self.now_ms;
        let stalled: Vec<Fetch> = self
            .days
            .iter()
            .filter(|(_, d)| d.progress_ms.saturating_add(self.cfg.stall_ms) <= now)
            .map(|(f, _)| *f)
            .collect();
        for (day, key) in stalled {
            self.days.remove(&(day, key));
            fx.push(Effect::Unavailable { day, key });
        }
        let late: Vec<u64> = self.reqs.iter().filter(|(_, r)| r.deadline_ms <= now).map(|(i, _)| *i).collect();
        for id in late {
            if let Some(r) = self.reqs.remove(&id) {
                if let Some(p) = self.peers.get_mut(&r.peer) {
                    p.open = None;
                }
                self.unask(r.chunk);
            }
        }
        for d in self.days.values_mut() {
            d.not_held.retain(|_, until| *until > now);
        }
    }

    /// Whether `peer` may be asked for a chunk of `day` now.
    fn may_ask(&self, q: &P, p: &Peer, day: &Day<P>) -> bool {
        p.open.is_none()
            && p.rest_until <= self.now_ms
            && p.oldest_body_slot.is_some_and(|o| o <= day.slot)
            && day.not_held.get(q).is_none_or(|until| *until <= self.now_ms)
    }

    /// Gives each free peer the first chunk not asked that it may serve:
    /// racks first, then homes, rotated.
    fn ask_all(&mut self, fx: &mut Vec<Effect<P>>) {
        let wanted: Vec<Chunk> = self
            .days
            .iter()
            .flat_map(|(f, d)| d.left.iter().filter(|c| !d.asked.contains(c)).map(move |(l, c)| (*f, *l, *c)))
            .collect();
        for (f, list, chunk) in wanted {
            let Some(d) = self.days.get(&f) else { continue };
            let eligible: Vec<(P, bool)> =
                self.peers.iter().filter(|(q, p)| self.may_ask(q, p, d)).map(|(q, p)| (q.clone(), p.rack)).collect();
            let racks: Vec<P> = eligible.iter().filter(|(_, r)| *r).map(|(q, _)| q.clone()).collect();
            let from = if racks.is_empty() { eligible.into_iter().map(|(q, _)| q).collect() } else { racks };
            if from.is_empty() {
                continue;
            }
            let i = self.cfg.seed.wrapping_add(self.turn) % from.len() as u64;
            self.turn = self.turn.wrapping_add(1);
            let Some(peer) = from.into_iter().nth(usize::try_from(i).unwrap_or(0)) else { continue };
            let root = d.lists.iter().find(|l| l.list == list).map_or([0; 32], |l| l.root);
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1).max(1);
            if let Some(p) = self.peers.get_mut(&peer) {
                p.open = Some(id);
            }
            if let Some(d) = self.days.get_mut(&f) {
                d.asked.insert((list, chunk));
            }
            let deadline_ms = self.now_ms.saturating_add(self.cfg.request_ms);
            self.reqs.insert(id, Req { peer: peer.clone(), chunk: (f, list, chunk), deadline_ms });
            let (day, key) = f;
            fx.push(Effect::Ask { peer, id, day, key, list, root, chunk });
        }
    }

    /// The fetches under way: each day with its lists key.
    pub fn days(&self) -> Vec<(u32, B32)> {
        self.days.keys().copied().collect()
    }

    /// The chunks of a fetch not in yet.
    pub fn left(&self, day: u32, key: B32) -> usize {
        self.days.get(&(day, key)).map_or(0, |d| d.left.len())
    }

    /// The requests open.
    pub fn open(&self) -> usize {
        self.reqs.len()
    }

    /// Whether `peer` is tracked: an [`Event::Up`] past
    /// [`Cfg::max_peers`] is ignored.
    pub fn tracks<Q: Ord + ?Sized>(&self, peer: &Q) -> bool
    where
        P: std::borrow::Borrow<Q>,
    {
        self.peers.contains_key(peer)
    }

    /// Whether the peers tracked fill [`Cfg::max_peers`].
    pub fn full(&self) -> bool {
        self.peers.len() >= self.cfg.max_peers
    }
}
