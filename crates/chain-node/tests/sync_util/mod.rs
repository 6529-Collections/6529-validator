//! A test network for the sync machine: peers that each hold a chain and
//! answer requests by a chosen behaviour, and an engine stand-in that
//! holds blocks whose parent it holds. The harness runs the machine's
//! effects against them and records every step, for the rules' tests and
//! for the vectors.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use chain_node::sm::follow::{self, Follow};
use chain_node::sm::sync::{Answer, Block, Cfg, Effect, Event, Local, Outcome, Release, Start, Status, Sync};
use chain_tx::hash::B32;

pub mod json;

/// The anchor's root.
pub const ANCHOR: B32 = [0xAA; 32];

/// The root of the block at `slot` of chain `tag`.
pub fn root(tag: u8, slot: u64) -> B32 {
    let mut r = [0u8; 32];
    r[0] = tag;
    r[24..].copy_from_slice(&slot.to_be_bytes());
    r
}

/// A chain of tag `tag` with a block at each of `slots`, ascending, from
/// the anchor or from `from` (a block of another chain).
pub fn chain(tag: u8, slots: impl IntoIterator<Item = u64>, from: Option<&Block>) -> Vec<Block> {
    let mut parent = from.map_or(ANCHOR, |b| b.root);
    let mut out = Vec::new();
    for s in slots {
        let b = Block { root: root(tag, s), parent, slot: s, raw: vec![tag; 8] };
        parent = b.root;
        out.push(b);
    }
    out
}

/// How a test peer answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Honest,
    /// Every blocks answer is empty.
    Empty,
    /// Every request fails.
    Silent,
    /// Every request is refused, as by a node whose chain is still opening.
    Refusing,
    /// Every answer is garbled.
    Garbled,
    /// A range answer carries one block more than asked, past the range.
    Outside,
    /// A range answer's blocks don't link: the second's parent is wrong.
    NoLink,
    /// A range answer has 65 blocks.
    TooMany,
    /// No answer comes at all.
    Never,
    /// Statuses are answered; block requests never are.
    Talker,
    /// Statuses and by-root requests are answered; ranges never are.
    RootsOnly,
    /// Statuses and by-root requests are answered; every range fails at once.
    FailRanges,
    /// Honest, but each status comes with `held` false, whatever this node
    /// holds.
    Unheld,
    /// Honest, but a range with no block it reveals is never answered.
    Withhold,
}

/// A block's bytes for a timed link: about 4 KB (DESIGN-sync-claims 2).
pub const BLOCK_BYTES: u64 = 4_096;
/// A home cuts its answer to what it writes in this long.
pub const CUT_MS: u64 = 45_000;
/// A round trip, for each answer of a timed link.
pub const RTT_MS: u64 = 100;
/// The bridge ends a chain request after this long.
pub const BRIDGE_TIMEOUT_MS: u64 = 65_000;

#[derive(Clone, Debug)]
pub struct NetPeer {
    /// Its head chain, by slot.
    pub chain: BTreeMap<u64, Block>,
    /// Blocks it holds by root, the head chain's and others.
    pub held: BTreeMap<B32, Block>,
    pub status: Status,
    pub mode: Mode,
    pub outbound: bool,
    /// Its uplink in bytes a second: a blocks answer comes after a round
    /// trip and its bytes at this rate, one answer at a time, cut to what
    /// fits in [`CUT_MS`]. None: at once.
    pub rate: Option<u64>,
    /// Every blocks answer comes this much later.
    pub delay_ms: u64,
    /// It serves its head chain only up to this slot.
    pub reveal: Option<u64>,
    /// Its link is busy until then.
    pub busy_until: u64,
    /// An answer holding a block at or past this slot comes 60 s late
    /// with that one block alone: quick with what this node holds, slow
    /// with what it lacks.
    pub slow_from: Option<u64>,
}

impl NetPeer {
    pub fn new(blocks: &[Block], finalized: (u64, u64), outbound: bool) -> NetPeer {
        let chain: BTreeMap<u64, Block> = blocks.iter().map(|b| (b.slot, b.clone())).collect();
        let held = blocks.iter().map(|b| (b.root, b.clone())).collect();
        let head = blocks.last();
        let fin = blocks.iter().rev().find(|b| b.slot <= finalized.1);
        let status = Status {
            finalized_epoch: finalized.0,
            finalized_root: fin.map_or(ANCHOR, |b| b.root),
            finalized_slot: fin.map_or(0, |b| b.slot),
            head_root: head.map_or(ANCHOR, |b| b.root),
            head_slot: head.map_or(0, |b| b.slot),
            oldest_body_slot: 0,
        };
        NetPeer {
            chain,
            held,
            status,
            mode: Mode::Honest,
            outbound,
            rate: None,
            delay_ms: 0,
            reveal: None,
            busy_until: 0,
            slow_from: None,
        }
    }

    pub fn range(&self, from: u64, count: u16) -> Vec<Block> {
        let end = (from + u64::from(count)).min(self.reveal.map_or(u64::MAX, |r| r + 1));
        if end <= from {
            return Vec::new();
        }
        self.chain.range(from..end).map(|(_, b)| b.clone()).take(64).collect()
    }
}

/// The engine stand-in.
#[derive(Clone, Debug, Default)]
pub struct Engine {
    pub known: BTreeMap<B32, u64>,
    pub invalid: BTreeSet<B32>,
    pub bad_copy: BTreeSet<B32>,
    /// Blocks it took, in order.
    pub taken: Vec<B32>,
}

impl Engine {
    pub fn new() -> Engine {
        let mut e = Engine::default();
        e.known.insert(ANCHOR, 0);
        e
    }

    pub fn import(&mut self, b: &Block) -> Outcome {
        if self.invalid.contains(&b.root) {
            return Outcome::Invalid;
        }
        if self.bad_copy.contains(&b.root) {
            return Outcome::BadCopy;
        }
        if self.known.contains_key(&b.root) {
            return Outcome::Known;
        }
        if !self.known.contains_key(&b.parent) {
            return Outcome::UnknownParent;
        }
        self.known.insert(b.root, b.slot);
        self.taken.push(b.root);
        Outcome::Held
    }

    pub fn head_slot(&self) -> u64 {
        self.known.values().copied().max().unwrap_or(0)
    }
}

/// One recorded step.
#[derive(Clone, Debug)]
pub struct Step {
    pub now_ms: u64,
    pub event: Event<String>,
    pub effects: Vec<Effect<String>>,
    /// The machine's reads after the step.
    pub view: serde_json::Value,
}

pub const SLOT_MS: u64 = 30_000;
/// The test clock's epoch: 32 slots.
pub const SLOTS_PER_EPOCH: u64 = 32;

pub struct Net {
    pub cfg: Cfg,
    pub start: Start,
    pub m: Sync<String>,
    pub peers: BTreeMap<String, NetPeer>,
    pub engine: Engine,
    pub now_ms: u64,
    pub fin: (u64, u64, B32),
    pub queue: VecDeque<Event<String>>,
    pub steps: Vec<Step>,
    /// Requests left unanswered by peers in `Mode::Never`.
    pub pending: Vec<u64>,
    /// Engine outcomes are given back to the machine.
    pub outcomes: bool,
    /// Roots whose next outcomes, this many, are never given back: a block
    /// the engine dropped.
    pub silence: BTreeMap<B32, u32>,
    /// Local updates follow the engine's head.
    pub follow_local: bool,
    /// Answers on their way: when each comes.
    pub later: Vec<(u64, Event<String>)>,
    /// A request a `Never`, `Talker` or `RootsOnly` peer leaves unanswered
    /// fails after this long, as the bridge ends it; None: it waits in
    /// `pending`.
    pub timeout_ms: Option<u64>,
    /// The follow machine, fed sync's word as the shell feeds it.
    pub follow: Follow,
}

impl Net {
    pub fn new(cfg: Cfg, release: Option<Release>, now_ms: u64) -> Net {
        let local = Local {
            finalized_epoch: 0,
            finalized_slot: 0,
            finalized_root: ANCHOR,
            head_slot: 0,
            head_root: ANCHOR,
            now_slot: now_ms / SLOT_MS,
            next_epoch: (now_ms / SLOT_MS + 1) / SLOTS_PER_EPOCH,
        };
        let start = Start { anchor: ANCHOR, release, local };
        let m = Sync::new(cfg, start.clone());
        Net {
            cfg,
            start,
            m,
            peers: BTreeMap::new(),
            engine: Engine::new(),
            now_ms,
            fin: (0, 0, ANCHOR),
            queue: VecDeque::new(),
            steps: Vec::new(),
            pending: Vec::new(),
            outcomes: true,
            silence: BTreeMap::new(),
            follow_local: true,
            later: Vec::new(),
            timeout_ms: None,
            follow: Follow::new(follow::Cfg::default(), now_ms),
        }
    }

    /// Sync's word to the follow machine, as the shell gives it, and the
    /// clock.
    pub fn feed_follow(&mut self) {
        let word = self.m.follow_word();
        let now = self.now_ms;
        self.follow.apply(now, word);
        self.follow.apply(now, follow::Event::Tick);
    }

    /// Whether duties pause now: the follow machine's word.
    pub fn paused(&mut self) -> bool {
        self.feed_follow();
        !self.follow.may_sign()
    }

    /// Moves the clock `ms`, the answers on their way coming at their time,
    /// then ticks. Follow is fed after each.
    pub fn advance(&mut self, ms: u64) -> Vec<Effect<String>> {
        let end = self.now_ms + ms;
        let mut fx = Vec::new();
        loop {
            let next = self
                .later
                .iter()
                .enumerate()
                .filter(|(_, (t, _))| *t <= end)
                .min_by_key(|(i, (t, _))| (*t, *i))
                .map(|(i, _)| i);
            let Some(i) = next else { break };
            let (t, e) = self.later.remove(i);
            self.now_ms = self.now_ms.max(t);
            self.queue.push_back(e);
            fx.extend(self.run(100_000));
            self.feed_follow();
        }
        self.now_ms = end;
        fx.extend(self.tick(0));
        self.feed_follow();
        fx
    }

    /// A blocks answer from `peer`: at once, or on its link's time.
    fn deliver(&mut self, peer: &str, id: u64, answer: Answer) {
        let now = self.now_ms;
        let Some(p) = self.peers.get_mut(peer) else { return };
        let e = |answer| Event::Answer { peer: peer.to_string(), id, answer };
        if let (Some(from), Answer::Blocks(blocks)) = (p.slow_from, &answer) {
            if let Some(b) = blocks.iter().find(|b| b.slot >= from) {
                let late = e(Answer::Blocks(vec![b.clone()]));
                self.later.push((now + 60_000, late));
                return;
            }
        }
        match (p.rate, answer) {
            (Some(rate), Answer::Blocks(mut blocks)) => {
                let fits = (CUT_MS * rate / 1000 / BLOCK_BYTES).max(1) as usize;
                blocks.truncate(fits);
                let send = blocks.len() as u64 * BLOCK_BYTES * 1000 / rate;
                let at = now.max(p.busy_until) + RTT_MS + send + p.delay_ms;
                p.busy_until = at;
                // The bridge ends a request after 65 s.
                if at - now > BRIDGE_TIMEOUT_MS {
                    self.later.push((now + BRIDGE_TIMEOUT_MS, e(Answer::Failed)));
                } else {
                    self.later.push((at, e(Answer::Blocks(blocks))));
                }
            }
            (_, _) if p.delay_ms > BRIDGE_TIMEOUT_MS => self.later.push((now + BRIDGE_TIMEOUT_MS, e(Answer::Failed))),
            (_, answer) if p.delay_ms > 0 => self.later.push((now + p.delay_ms, e(answer))),
            (_, answer) => self.queue.push_back(e(answer)),
        }
    }

    /// A request left unanswered: it fails at the bridge's time, or waits.
    fn unanswered(&mut self, peer: &str, id: u64) {
        match self.timeout_ms {
            Some(ms) => {
                let e = Event::Answer { peer: peer.to_string(), id, answer: Answer::Failed };
                self.later.push((self.now_ms + ms, e));
            }
            None => self.pending.push(id),
        }
    }

    /// Whether the engine holds `root`: what the shell tells the machine
    /// with each status.
    pub fn holds(&self, root: &B32) -> bool {
        *root == ANCHOR || self.engine.known.contains_key(root)
    }

    pub fn local(&self) -> Local {
        let head_slot = self.engine.head_slot();
        let head_root =
            self.engine.known.iter().filter(|(_, s)| **s == head_slot).map(|(r, _)| *r).next().unwrap_or(ANCHOR);
        Local {
            finalized_epoch: self.fin.0,
            finalized_slot: self.fin.1,
            finalized_root: self.fin.2,
            head_slot,
            head_root,
            now_slot: self.now_ms / SLOT_MS,
            next_epoch: (self.now_ms / SLOT_MS + 1) / SLOTS_PER_EPOCH,
        }
    }

    pub fn add_peer(&mut self, name: &str, p: NetPeer) {
        let outbound = p.outbound;
        self.peers.insert(name.to_string(), p);
        self.queue.push_back(Event::Up { peer: name.to_string(), outbound });
    }

    /// Applies one event and records it.
    pub fn step(&mut self, e: Event<String>) -> Vec<Effect<String>> {
        let fx = self.m.apply(self.now_ms, e.clone());
        let view = json::view(&self.m);
        self.steps.push(Step { now_ms: self.now_ms, event: e, effects: fx.clone(), view });
        fx
    }

    /// Runs queued events and every answer they bring until nothing is
    /// left, at most `limit` steps. Returns every effect seen.
    pub fn run(&mut self, limit: usize) -> Vec<Effect<String>> {
        let mut all = Vec::new();
        let mut n = 0;
        while let Some(e) = self.queue.pop_front() {
            n += 1;
            assert!(n <= limit, "the run didn't settle in {limit} steps");
            let fx = self.step(e);
            for f in &fx {
                self.serve(f);
            }
            all.extend(fx);
        }
        all
    }

    /// Answers one effect: requests from the peers, imports from the engine.
    fn serve(&mut self, f: &Effect<String>) {
        match f {
            Effect::Status { peer, id } => {
                let Some(p) = self.peers.get(peer) else { return };
                let answer = match p.mode {
                    Mode::Silent => Answer::Failed,
                    Mode::Refusing => Answer::Refused,
                    Mode::Garbled => Answer::Garbled,
                    Mode::Never => {
                        self.unanswered(peer, *id);
                        return;
                    }
                    Mode::Unheld => Answer::Status { status: p.status, held: false, head_held: false },
                    _ => Answer::Status {
                        status: p.status,
                        held: self.holds(&p.status.finalized_root),
                        head_held: self.holds(&p.status.head_root),
                    },
                };
                self.queue.push_back(Event::Answer { peer: peer.clone(), id: *id, answer });
            }
            Effect::Range { peer, id, from_slot, count } => {
                let Some(p) = self.peers.get(peer) else { return };
                // The bridge refuses a range over 64 slots at once.
                if *count > 64 {
                    self.queue.push_back(Event::Answer { peer: peer.clone(), id: *id, answer: Answer::Failed });
                    return;
                }
                let mut blocks = p.range(*from_slot, *count);
                let answer = match p.mode {
                    Mode::Withhold if blocks.is_empty() => {
                        self.unanswered(peer, *id);
                        return;
                    }
                    Mode::Honest | Mode::Unheld | Mode::Withhold => Answer::Blocks(blocks),
                    Mode::FailRanges => Answer::Failed,
                    Mode::Empty => Answer::Blocks(Vec::new()),
                    Mode::Silent => Answer::Failed,
                    Mode::Refusing => Answer::Refused,
                    Mode::Garbled => Answer::Garbled,
                    Mode::Never | Mode::Talker | Mode::RootsOnly => {
                        self.unanswered(peer, *id);
                        return;
                    }
                    Mode::Outside => {
                        let last = blocks.last().cloned();
                        let end = from_slot + u64::from(*count);
                        blocks.push(Block {
                            root: root(0xEE, end),
                            parent: last.map_or(ANCHOR, |b| b.root),
                            slot: end,
                            raw: vec![1],
                        });
                        Answer::Blocks(blocks)
                    }
                    Mode::NoLink => {
                        if blocks.len() >= 2 {
                            blocks[1].parent = root(0xEE, 0);
                        }
                        Answer::Blocks(blocks)
                    }
                    Mode::TooMany => {
                        let first = blocks.first().map_or(*from_slot, |b| b.slot);
                        Answer::Blocks(chain(0xEF, first..first + 65, None))
                    }
                };
                self.deliver(peer, *id, answer);
            }
            Effect::ByRoot { peer, id, roots } => {
                let Some(p) = self.peers.get(peer) else { return };
                let answer = match p.mode {
                    Mode::Silent => Answer::Failed,
                    Mode::Refusing => Answer::Refused,
                    Mode::Garbled => Answer::Garbled,
                    Mode::Never | Mode::Talker => {
                        self.unanswered(peer, *id);
                        return;
                    }
                    Mode::Empty => Answer::Blocks(Vec::new()),
                    _ => Answer::Blocks(roots.iter().filter_map(|r| p.held.get(r).cloned()).collect()),
                };
                self.deliver(peer, *id, answer);
            }
            Effect::Import { blocks } => {
                for b in blocks {
                    let outcome = self.engine.import(b);
                    let quiet = self.silence.get_mut(&b.root).filter(|n| **n > 0).map(|n| *n -= 1).is_some();
                    if self.outcomes && !quiet {
                        self.queue.push_back(Event::Outcome { root: b.root, outcome });
                    }
                }
                if self.follow_local {
                    let l = self.local();
                    self.queue.push_back(Event::Local(l));
                }
            }
            _ => {}
        }
    }

    /// Moves the clock and ticks.
    pub fn tick(&mut self, ms: u64) -> Vec<Effect<String>> {
        self.now_ms += ms;
        let l = self.local();
        self.queue.push_back(Event::Local(l));
        self.queue.push_back(Event::Tick);
        self.run(100_000)
    }
}

pub fn penalized(fx: &[Effect<String>]) -> Vec<(String, &'static str)> {
    fx.iter()
        .filter_map(|f| match f {
            Effect::Penalize { peer, why } => Some((peer.clone(), *why)),
            _ => None,
        })
        .collect()
}

pub fn ranges(fx: &[Effect<String>]) -> Vec<(String, u64, u16)> {
    fx.iter()
        .filter_map(|f| match f {
            Effect::Range { peer, from_slot, count, .. } => Some((peer.clone(), *from_slot, *count)),
            _ => None,
        })
        .collect()
}

pub fn by_roots(fx: &[Effect<String>]) -> Vec<(String, Vec<B32>)> {
    fx.iter()
        .filter_map(|f| match f {
            Effect::ByRoot { peer, roots, .. } => Some((peer.clone(), roots.clone())),
            _ => None,
        })
        .collect()
}

pub fn imports(fx: &[Effect<String>]) -> Vec<B32> {
    fx.iter()
        .flat_map(|f| match f {
            Effect::Import { blocks } => blocks.iter().map(|b| b.root).collect(),
            _ => Vec::new(),
        })
        .collect()
}
