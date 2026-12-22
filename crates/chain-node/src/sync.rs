//! Sync's shell (ENGINE.md 7): the driver's [`SyncPort`] around three of
//! the engine's machines. [`crate::sm::sync`] fetches blocks: the release
//! chain, missing parents and catch-up by range. [`crate::sm::lists`]
//! fetches an old TDH day's lists ([`lists`]). [`crate::sm::follow`] says
//! whether the node follows the chain, and so whether its duties sign
//! ([`Cx::set_following`]).
//!
//! The network is [`SyncNet`]: each request goes to one peer, its id comes
//! back at once, and its answer, a timeout included, comes to the driver's
//! sync inbox under that id. The driver calls [`SyncPort::answers`] every
//! pass, with or without answers, and the shell does a pass's work there:
//!
//! 1. the peers [`SyncNet::peers`] gives, compared with the last pass's:
//!    up, gone, outbound, rack;
//! 2. this node's chain from fork choice and the store: the finalized
//!    checkpoint and its block's slot, the head and its slot, the clock's
//!    slot; when it changed, first the peers' status heads the store now
//!    holds, whatever brought them, gossip included
//!    ([`crate::sm::sync::Event::Held`]);
//! 3. the outcomes of the shell's own imports, from [`Cx::outcomes`];
//! 4. the roots and the days the engine asked for since
//!    ([`SyncPort::want`], [`SyncPort::want_lists`]);
//! 5. the answers: a block list decoded block by block, a status by
//!    [`wire::Status::decode`], a chunk by [`chunks::check`];
//! 6. the machines' clocks, then whether the node follows.
//!
//! Every effect is carried out as the machine gives it: a request through
//! [`SyncNet`], a charge through [`SyncNet::penalize`], blocks to
//! [`Cx::import`], a day's lists to [`Cx::store_lists`], the release
//! chain to [`Cx::release`] in the call that hands over its first block,
//! and the follow state to [`Cx::set_following`] whenever it changes.
//!
//! [`SyncHandle`] is the shell's side for the rest of the node: the view
//! of the last pass for the API, and 8.7's inputs, a target that votes pass
//! the threshold for (from the vote check) and the release list's answer.
//!
//! **The rules' start** ([`rules`], [`SyncShell::with_rule_starts`]): the
//! release list held names when each of this chain's rule versions
//! starts. At the first slot of one this release can't run, the node stops
//! as 8.7's stop stops it, the same state, words and kept file, whether or
//! not a block exists there: the driver puts the stop in force at that
//! slot's first pass, before its duties ([`Cx::stop_from`]), and the follow
//! machine takes it in the same pass. A node that starts after that slot
//! starts stopped.
//!
//! **What an import came to**, for the sync machine
//! ([`crate::sm::sync::Outcome`]):
//! - added, or held already: held;
//! - waiting for its slot, this node's TDH day, or a parent the engine
//!   holds on its way: held, since the engine holds it until then;
//! - waiting for a parent the engine asks for: its parent is unknown;
//! - invalid (executed and found so, on a parent marked invalid, or a
//!   copy of a root judged invalid), refused by fork choice, or off a
//!   walked release chain (the engine's reason 6 for a store behind the
//!   release): invalid;
//! - a bad copy: a bad copy;
//! - dropped (a bound full, or its parent at or below finality): nothing,
//!   and the machine hands it over again after its request time.
//!
//! **Charges.** A block is imported as its serving peer's copy, so the
//! engine asks that peer first for a missing parent and counts its copies
//! against that peer's bound. When the engine executes a block, finds it
//! invalid, and the driver charges its sender through the network port,
//! the outcome says so ([`crate::driver::ports::Outcome::charged`]), and
//! the shell leaves that one charge to the driver; every other charge is
//! the machine's.
//!
//! **What is held, at most:** the machines' own bounds; one entry for each
//! request open and each import not yet settled, each forgotten after
//! twice the machine's request time; the serving peer of the last
//! [`SERVED_ROOTS`] roots answered; the engine's wishes between two passes, at most
//! the sync machine's `max_wants` roots and the lists machine's `max_days`
//! days.

pub mod lists;
pub mod rules;

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chain_block::codec::Block as BlockBytes;
use chain_exec::daily::TdhDailyApply;
use chain_tx::hash::B32;

use crate::driver::chain::{BlockCopy, Chain};
use crate::driver::inbox::{Peer, SyncAnswer, SyncFailure, SyncResult};
use crate::driver::ports::{Cx, Follow as Gate, ImportId, Imported, SyncPort};
use crate::engine::daily::chunks;
use crate::sm::follow::{self, Follow, Target};
use crate::sm::forkchoice::{self as fc, Head, SlotClock};
use crate::sm::sync::{self as machine, Answer, Block, Local, Outcome, Release, Start, Sync as BlockFetch};
use crate::store::{Known, Store};
use crate::wire;

pub use lists::{Fetch, ListsCounts, ListsFetch, Stored};

/// The roots whose serving peer the shell keeps, for the engine's copy.
pub const SERVED_ROOTS: usize = 16_384;

/// The 8.7 targets queued between two passes, at most.
const UNFOLLOWABLE_QUEUE: usize = 16;

/// How often the shell reads the release list held for its rule starts
/// ([`SyncShell::with_rule_starts`]), at most: once a second. A list that
/// came is read within a second; the stop itself goes by the slot.
pub const RULE_STARTS_READ_MS: u64 = 1_000;

/// 8.7's first step (P61 3.3): fetches the newest release list now and
/// says whether it names a release newer than this one. It may take as
/// long as the fetch; the shell runs it on a thread of its own and hands
/// the answer to the follow machine at its next pass.
pub type Releases = Arc<dyn Fn() -> bool + Send + Sync>;

/// The network side sync asks through: P61 3.5's chain requests, each to
/// one peer, as the node's request bridge sends them.
///
/// Each call returns the request's id at once, unique across the four
/// request calls. Its answer comes to the driver's sync inbox as a
/// [`SyncAnswer`] under that id, exactly once: the
/// blocks, the status's bytes, the chunk's bytes
/// ([`SyncResult::Chunk`]), or a failure. A bad argument, or
/// [`Peer::Own`], answers [`SyncResult::Failed`] at once.
pub trait SyncNet: Send + Sync {
    /// chain-status.
    fn status(&self, peer: &Peer) -> u64;
    /// chain-blocks by range: `count` slots from `from_slot`, 1 to 64.
    fn blocks_by_range(&self, peer: &Peer, from_slot: u64, count: u16) -> u64;
    /// chain-blocks by root: 1 to 64 roots.
    fn blocks_by_root(&self, peer: &Peer, roots: Vec<B32>) -> u64;
    /// chain-tdh-lists: the 41-byte request as it goes on the wire.
    fn tdh_chunk(&self, peer: &Peer, request: [u8; chunks::REQUEST_LEN]) -> u64;
    /// One bad answer from `peer`, charged as a late Reject on every host
    /// that carries the chain.
    fn penalize(&self, peer: &Peer, why: &str);
    /// Sync rests `peer`: it asks it nothing for `minutes`, for `why`. For
    /// the node's log, which this crate doesn't write.
    fn rested(&self, peer: &Peer, minutes: u64, why: &str) {
        let _ = (peer, minutes, why);
    }
    /// Sync asks `peer` again after its rest. For the node's log.
    fn asked_again(&self, peer: &Peer) {
        let _ = peer;
    }
    /// The peers up on the hosts that carry the chain: only peers sync can
    /// ask.
    fn peers(&self) -> Vec<SyncPeer>;
}

/// A peer sync can ask.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncPeer {
    pub peer: Peer,
    /// This node opened the connection.
    pub outbound: bool,
    /// It listens on a clearnet address: a rack, asked first for lists.
    pub rack: bool,
}

/// The three machines' bounds and timing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cfg {
    pub sync: machine::Cfg,
    pub lists: crate::sm::lists::Cfg,
    pub follow: follow::Cfg,
}

/// How long a lists request waits for its answer before its chunk goes to
/// another peer: 30 s. Under rule version 5 a node in the list wait neither
/// votes nor proposes until its lists are in, so it asks a different peer
/// every 30 seconds (design 2.4, step 6).
pub const LISTS_REQUEST_MS: u64 = 30_000;

impl Default for Cfg {
    /// Each machine's defaults, with the lists' chunk sizes the server's
    /// and [`LISTS_REQUEST_MS`].
    fn default() -> Cfg {
        let lists = crate::sm::lists::Cfg {
            chunk_entries: lists::chunk_entries(),
            request_ms: LISTS_REQUEST_MS,
            ..Default::default()
        };
        Cfg { sync: machine::Cfg::default(), lists, follow: follow::Cfg::default() }
    }
}

/// What the shell counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Block and status requests sent.
    pub requests: u64,
    /// Answers taken, of every kind.
    pub answers: u64,
    /// Answers to no open request: late, or never asked.
    pub stale: u64,
    /// Answers whose blocks or status didn't decode.
    pub garbled: u64,
    pub imports: u64,
    pub penalties: u64,
    /// Charges for a block execution found invalid, which the driver made.
    pub left_to_driver: u64,
    /// Blocks dropped since their parent couldn't be had.
    pub gave_up: u64,
    /// The engine's wishes past the queue's bound, left for its next ask.
    pub wishes_dropped: u64,
    /// Events a machine couldn't take: a bug here, counted.
    pub illegal: u64,
    /// Old days' lists handed to the driver.
    pub lists_stored: u64,
}

/// What sync says after a pass, for the duties' gate and the API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncView {
    /// Whether the node follows the chain.
    pub state: follow::State,
    pub catching_up: bool,
    pub peers: usize,
    /// Peers resting: not asked, for failing or wrong answers.
    pub rested: usize,
    /// Block and status requests open.
    pub open: usize,
    pub wants: usize,
    /// The catch-up ranges, by start slot.
    pub batches: Vec<u64>,
    /// The release checkpoint block's slot, once its chain is whole.
    pub release_slot: Option<u64>,
    /// The old days whose lists are being fetched.
    pub days: Vec<u32>,
    pub counts: Counts,
    pub lists: ListsCounts,
}

impl Default for SyncView {
    fn default() -> SyncView {
        SyncView {
            state: follow::State::CatchingUp,
            catching_up: false,
            peers: 0,
            rested: 0,
            open: 0,
            wants: 0,
            batches: Vec::new(),
            release_slot: None,
            days: Vec::new(),
            counts: Counts::default(),
            lists: ListsCounts::default(),
        }
    }
}

/// Display only. A retry or a status reply must never renew this timer.
#[derive(Debug)]
struct WalkProgress {
    blocks: u64,
    target: u64,
    advanced: Instant,
    logged: Instant,
    timeout: Duration,
}

impl WalkProgress {
    fn new(now: Instant, timeout: Duration) -> Self {
        Self { blocks: 0, target: 0, advanced: now, logged: now, timeout }
    }

    fn recent(&self, now: Instant) -> Option<(u64, u64)> {
        (now.saturating_duration_since(self.advanced) < self.timeout).then_some((self.blocks, self.target))
    }

    fn observe(&mut self, now: Instant, blocks: u64, lowest: Option<u64>, floor: u64) -> bool {
        if blocks > self.blocks {
            self.advanced = now;
            self.blocks = blocks;
            // One block at most per remaining slot. Empty slots narrow the
            // estimate as the walk descends. No estimate before the first block.
            let remaining = lowest.unwrap_or_default().saturating_sub(floor.max(1)).max(1);
            self.target = blocks.saturating_add(remaining);
        }
        if now.saturating_duration_since(self.logged) < Duration::from_secs(60) {
            return false;
        }
        self.logged = now;
        true
    }
}

#[derive(Debug, Default)]
struct Shared {
    view: SyncView,
    walk: Option<WalkProgress>,
    unfollowable: Vec<Target>,
    release_list: Option<bool>,
    fetch_releases: bool,
}

/// The shell's side for the rest of the node, shared with it: the view of
/// the last pass, and 8.7's inputs, a target that votes pass the threshold
/// for and the release list's answer. Whether duties sign is the driver's
/// gate ([`Cx::following`]), which the shell sets.
#[derive(Clone, Debug, Default)]
pub struct SyncHandle(Arc<Mutex<Shared>>);

impl SyncHandle {
    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Resting peers and the release walk's recent block count and estimate.
    /// Check the age on read too, in case there has been no new pass.
    pub fn api_progress(&self) -> (usize, Option<(u64, u64)>) {
        let shared = self.lock();
        (shared.view.rested, shared.walk.as_ref().and_then(|p| p.recent(Instant::now())))
    }

    /// The last pass's view.
    pub fn view(&self) -> SyncView {
        self.lock().view.clone()
    }

    /// 8.7: votes for `target` pass the threshold and this node doesn't
    /// hold its block as valid. Taken at the next pass.
    pub fn unfollowable(&self, target: Target) {
        let mut s = self.lock();
        if s.unfollowable.len() < UNFOLLOWABLE_QUEUE {
            s.unfollowable.push(target);
        }
    }

    /// The newest release list came: whether it names a newer release.
    pub fn release_list(&self, newer: bool) {
        self.lock().release_list = Some(newer);
    }

    /// Whether the follow machine asked for the newest release list since
    /// the last call.
    pub fn take_fetch_releases(&self) -> bool {
        std::mem::take(&mut self.lock().fetch_releases)
    }
}

/// A map that keeps its latest `cap` keys.
struct Recent<V> {
    map: BTreeMap<B32, V>,
    order: VecDeque<B32>,
    cap: usize,
}

impl<V> Recent<V> {
    fn new(cap: usize) -> Recent<V> {
        Recent { map: BTreeMap::new(), order: VecDeque::new(), cap }
    }

    fn insert(&mut self, k: B32, v: V) {
        if self.map.insert(k, v).is_none() {
            self.order.push_back(k);
            while self.order.len() > self.cap {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
        }
    }

    fn get(&self, k: &B32) -> Option<&V> {
        self.map.get(k)
    }
}

/// A block or status request sent: the machine's id.
struct Asked {
    id: u64,
    at_ms: u64,
}

/// A block handed to the engine.
struct Import {
    root: B32,
    /// Its serving peer, when known.
    from: Option<String>,
    at_ms: u64,
}

/// The machines, from the first pass, when fork choice gives the anchor and
/// this node's chain.
struct Run {
    sync: BlockFetch<String>,
    follow: Follow,
}

/// The shell: the driver's sync port.
pub struct SyncShell {
    net: Arc<dyn SyncNet>,
    cfg: Cfg,
    release: Option<Release>,
    /// The release list's fetch for 8.7 ([`SyncShell::with_releases`]).
    releases: Option<Releases>,
    /// The release list held, for its rule starts
    /// ([`SyncShell::with_rule_starts`]), what it gave when last read and
    /// when, and the starts already said in the log as stopping nothing.
    rule_starts: Option<rules::RuleStarts>,
    listed: Option<rules::Listed>,
    listed_ms: Option<u64>,
    told: std::collections::BTreeSet<(u32, u32)>,
    /// The start to come last said in the log.
    announced: Option<rules::Start>,
    /// The stops the kept file holds, as last written or read.
    kept_stops: Vec<(follow::Stop, follow::Why)>,
    /// Where 8.7's stop is kept across a restart, the release that keeps
    /// it and its schedule's entry count ([`SyncShell::with_kept_stop`]).
    kept: Option<(std::path::PathBuf, String, usize)>,
    handle: SyncHandle,
    run: Option<Run>,
    lists: ListsFetch,
    /// Block and status requests, by the network's id.
    asked: BTreeMap<u64, Asked>,
    imports: BTreeMap<ImportId, Import>,
    served: Recent<String>,
    /// The peers as the last pass saw them: outbound, rack.
    peers: BTreeMap<String, (bool, bool)>,
    /// The peers resting at the last pass, and until when: the log says
    /// each new rest once.
    rested: BTreeMap<String, u64>,
    wants: Vec<(B32, Option<Peer>)>,
    /// The peers whose blocks say this node may be behind
    /// ([`SyncPort::behind`]), each once, for the next pass.
    behind: std::collections::BTreeSet<String>,
    days: Vec<(u32, TdhDailyApply, u64)>,
    local: Option<Local>,
    now_ms: u64,
    counts: Counts,
}

impl SyncShell {
    /// A shell over `net`. `release` is the release's recent finalized
    /// checkpoint (2.7, hook 9), with its chain when the store has it;
    /// `None` on a chain whose release names none, as a devnet's.
    pub fn new(net: Arc<dyn SyncNet>, cfg: Cfg, release: Option<Release>) -> SyncShell {
        SyncShell {
            net,
            cfg,
            release,
            releases: None,
            rule_starts: None,
            listed: None,
            listed_ms: None,
            told: std::collections::BTreeSet::new(),
            announced: None,
            kept_stops: Vec::new(),
            kept: None,
            handle: SyncHandle::default(),
            run: None,
            lists: ListsFetch::new(cfg.lists),
            asked: BTreeMap::new(),
            imports: BTreeMap::new(),
            served: Recent::new(SERVED_ROOTS),
            peers: BTreeMap::new(),
            rested: BTreeMap::new(),
            wants: Vec::new(),
            behind: Default::default(),
            days: Vec::new(),
            local: None,
            now_ms: 0,
            counts: Counts::default(),
        }
    }

    /// The handle the API and the vote check use.
    pub fn handle(&self) -> SyncHandle {
        self.handle.clone()
    }

    /// The shell with 8.7's release list fetched by `releases` when the
    /// follow machine asks for it (P61 3.3): its answer settles whether the
    /// stop says an update is coming. Without one, the machine waits out
    /// its bound and says the release may need an update.
    pub fn with_releases(mut self, releases: Releases) -> SyncShell {
        self.releases = Some(releases);
        self
    }

    /// The shell with the release list held read for its rule starts
    /// ([`rules`]), at most every [`RULE_STARTS_READ_MS`]: from the first
    /// slot of a rule version this release can't run, it stops following,
    /// as 8.7's stop does. Without it, only 8.7 stops it.
    pub fn with_rule_starts(mut self, starts: rules::RuleStarts) -> SyncShell {
        self.rule_starts = Some(starts);
        self
    }

    /// The shell with 8.7's stop kept in the file `path` (the chain's
    /// folder's `follow-stop`) by release `release`, whose schedule has
    /// `entries` entries: written when the node stops, removed when the
    /// stop ends, and read at the start, so a restart starts stopped, until
    /// it holds the target's block as valid. Without it, a restart would
    /// follow the dead fork again, since the votes that stopped it no
    /// longer count against its state (8.7's lookahead), and 8.7 might
    /// never stop it again. Another release whose schedule carries more
    /// entries, an update with the rules the stop asked for, starts as any
    /// start does, catching up. Another release with no more entries keeps
    /// the stop: it ends as soon as that release holds the block as valid.
    /// A file that doesn't read is no stop. The rules' stop is kept in the
    /// same file, the same way, and both when both hold
    /// ([`SyncShell::keep`]).
    pub fn with_kept_stop(mut self, path: std::path::PathBuf, release: &str, entries: usize) -> SyncShell {
        self.kept = Some((path, release.to_string(), entries));
        self
    }

    /// The stops the kept file holds, if it reads and this release keeps
    /// them ([`kept_stops`]); none otherwise.
    fn read_kept(&self) -> Vec<(follow::Stop, follow::Why)> {
        let Some((path, release, entries)) = self.kept.as_ref() else { return Vec::new() };
        let text = std::fs::read_to_string(path).unwrap_or_default();
        kept_stops(&text, release, *entries).unwrap_or_default()
    }

    /// Keeps the follow machine's stops, both when both hold
    /// ([`kept_text`]), or removes the kept file when none does. Best
    /// effort: a write that fails leaves the stops in memory.
    fn keep(&self, stops: &[(follow::Stop, follow::Why)], sched: &chain_tx::schedule::Schedule) {
        let Some((path, release, entries)) = &self.kept else { return };
        if stops.is_empty() {
            let _ = std::fs::remove_file(path);
            return;
        }
        let rules_epoch = stops.iter().find_map(|(s, _)| match s {
            follow::Stop::Rules { slot, .. } => Some(sched.epoch(*slot).unwrap_or(0)),
            follow::Stop::Votes(_) => None,
        });
        let text = kept_text(stops, rules_epoch.unwrap_or(0), release, *entries);
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }

    /// Runs the release list's fetch on its own thread, its answer to the
    /// follow machine at the next pass. A fetch that panics answers that
    /// no newer release is named; a thread that doesn't start leaves the
    /// machine to its bound.
    fn fetch_releases(&self) {
        let Some(f) = self.releases.clone() else { return };
        let handle = self.handle.clone();
        // A thread that doesn't start: the machine's bound settles it.
        let _ = std::thread::Builder::new().name("chain-releases".into()).spawn(move || {
            let newer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f())).unwrap_or(false);
            handle.release_list(newer);
        });
    }

    /// The release chain once whole: the checkpoint block's slot and the
    /// roots above the anchor, for fork choice and the store.
    pub fn release_chain(&self) -> Option<(u64, Vec<B32>)> {
        let (slot, chain) = self.run.as_ref()?.sync.release_chain()?;
        Some((slot, chain.iter().copied().collect()))
    }

    fn pass<C: Chain>(&mut self, cx: &mut Cx<'_, C>, answers: Vec<(Peer, SyncAnswer)>) {
        // The machines refuse a clock that falls; the shell's never does.
        self.now_ms = self.now_ms.max(cx.now.ms);
        let local = local_of(cx);
        if self.run.is_none() {
            let start = Start { anchor: cx.choice.fc().anchor(), release: self.release.clone(), local };
            if let Some(Release { epoch, root, known: None }) = &start.release {
                tracing::info!(
                    "chain: fetching blocks from release checkpoint {} (epoch {epoch}) back toward anchor {}",
                    chain_tx::hash::hex(root),
                    chain_tx::hash::hex(&start.anchor),
                );
            }
            let sync = BlockFetch::new(self.cfg.sync, start);
            // Stops kept from before a restart start the machine stopped. A
            // file this release doesn't keep (another release's with fewer
            // entries, or one that doesn't read) goes.
            let kept = self.read_kept();
            if kept.is_empty() {
                if let Some((path, _, _)) = &self.kept {
                    let _ = std::fs::remove_file(path);
                }
            }
            let follow = Follow::new_stopped(self.cfg.follow, self.now_ms, &kept);
            self.kept_stops = kept;
            self.run = Some(Run { sync, follow });
            self.local = Some(local);
        }
        let mut done = Vec::new();
        self.peers(cx, &mut done);
        if self.local != Some(local) {
            self.local = Some(local);
            // The peers' heads this node holds now, whatever brought them
            // (gossip included), before the change: a head held by gossip
            // after its status came is no other branch to fetch (rc.27).
            let heads = self.run.as_ref().map(|r| r.sync.unheld_heads()).unwrap_or_default();
            let held: Vec<B32> = heads.into_iter().filter(|r| holds(&*cx, r)).collect();
            for root in held {
                self.sync_event(cx, machine::Event::Held { root }, None);
            }
            self.sync_event(cx, machine::Event::Local(local), None);
        }
        self.outcomes(cx);
        for (root, from) in std::mem::take(&mut self.wants) {
            let from = match from {
                Some(Peer::Net(p)) => Some(p),
                _ => None,
            };
            self.sync_event(cx, machine::Event::Want { root, from }, None);
        }
        for peer in std::mem::take(&mut self.behind) {
            self.sync_event(cx, machine::Event::Behind { peer }, None);
        }
        let net = self.net.clone();
        for (day, apply, slot) in std::mem::take(&mut self.days) {
            self.lists.need(self.now_ms, day, apply, slot, &*net, &mut done);
        }
        for (peer, a) in answers {
            self.answer(cx, peer, a, &mut done);
        }
        self.sync_event(cx, machine::Event::Tick, None);
        self.lists.tick(self.now_ms, &*net, &mut done);
        self.follow(cx, local);
        let keep = self.cfg.sync.request_ms.saturating_mul(2);
        let now = self.now_ms;
        self.asked.retain(|_, a| a.at_ms.saturating_add(keep) > now);
        self.imports.retain(|_, i| i.at_ms.saturating_add(keep) > now);
        for (day, key, lists) in done {
            cx.store_lists(day, key, lists);
            self.counts.lists_stored += 1;
        }
        self.say_rests();
        self.publish();
    }

    /// Says in the log each peer that starts a rest, with why and for how
    /// long, and each peer sync tracks asked again after one. A rest kept
    /// over a reconnect, or while sync's table had no place for the peer,
    /// isn't said again.
    fn say_rests(&mut self) {
        let Some(run) = self.run.as_ref() else { return };
        let now: BTreeMap<String, (u64, &'static str)> =
            run.sync.rests().into_iter().map(|(p, until, why)| (p, (until, why))).collect();
        for (peer, (until, why)) in &now {
            if self.rested.get(peer).is_none_or(|u| until > u) {
                let minutes = until.saturating_sub(self.now_ms).div_ceil(60_000);
                self.net.rested(&Peer::Net(peer.clone()), minutes, why);
            }
        }
        for peer in self.rested.keys().filter(|p| !now.contains_key(*p) && run.sync.tracks(p.as_str())) {
            self.net.asked_again(&Peer::Net(peer.clone()));
        }
        let mut next: BTreeMap<String, u64> = now.into_iter().map(|(p, (u, _))| (p, u)).collect();
        for (p, u) in &self.rested {
            if !run.sync.tracks(p.as_str()) && *u > self.now_ms {
                next.entry(p.clone()).or_insert(*u);
            }
        }
        self.rested = next;
    }

    /// The peers now, against the last pass's. A machine whose table is
    /// full ignores a peer that comes up; while the peer stays connected it
    /// is named to that machine again once the machine has room, the peers
    /// this node dialed first.
    fn peers<C: Chain>(&mut self, cx: &mut Cx<'_, C>, done: &mut Stored) {
        let now: BTreeMap<String, (bool, bool)> = self
            .net
            .peers()
            .into_iter()
            .filter_map(|p| match p.peer {
                Peer::Net(name) => Some((name, (p.outbound, p.rack))),
                Peer::Own => None,
            })
            .collect();
        let net = self.net.clone();
        let gone: Vec<String> = self.peers.keys().filter(|q| !now.contains_key(*q)).cloned().collect();
        for q in gone {
            self.sync_event(cx, machine::Event::Down { peer: q.clone() }, None);
            self.lists.down(self.now_ms, &q, &*net, done);
        }
        for (q, flags) in &now {
            if self.peers.get(q) != Some(flags) {
                self.sync_event(cx, machine::Event::Up { peer: q.clone(), outbound: flags.0 }, None);
                self.lists.up(self.now_ms, q, flags.1, &*net, done);
            }
        }
        // The peers a machine left out, while it has room: those this node
        // dialed first, as an inbound peer picks its own ID and with it its
        // place in the order.
        for outbound in [true, false] {
            for (q, flags) in now.iter().filter(|(_, f)| f.0 == outbound) {
                if self.run.as_ref().is_some_and(|r| !r.sync.full() && !r.sync.tracks(q)) {
                    self.sync_event(cx, machine::Event::Up { peer: q.clone(), outbound }, None);
                }
                if !self.lists.full() && !self.lists.tracks(q) {
                    self.lists.up(self.now_ms, q, flags.1, &*net, done);
                }
            }
        }
        self.peers = now;
    }

    /// The outcomes of this shell's imports, for the sync machine and for
    /// follow's stop.
    fn outcomes<C: Chain>(&mut self, cx: &mut Cx<'_, C>) {
        let outcomes = cx.outcomes().to_vec();
        for o in outcomes {
            let Some(imp) = self.imports.remove(&o.id) else { continue };
            let Some(c) = came(o.imported, o.charged) else { continue };
            let charged = imp.from.filter(|_| c.charged_by_driver);
            self.sync_event(cx, machine::Event::Outcome { root: imp.root, outcome: c.outcome }, charged.as_deref());
            if matches!(c.outcome, Outcome::Held | Outcome::Known) {
                self.follow_event(cx, follow::Event::Held { root: imp.root });
            }
        }
    }

    fn answer<C: Chain>(&mut self, cx: &mut Cx<'_, C>, peer: Peer, a: SyncAnswer, done: &mut Stored) {
        self.counts.answers += 1;
        let Peer::Net(name) = peer else {
            self.counts.stale += 1;
            return;
        };
        let Some(asked) = self.asked.remove(&a.id) else {
            let net = self.net.clone();
            if !self.lists.answer(self.now_ms, &name, a.id, &a.result, &*net, done) {
                self.counts.stale += 1;
            }
            return;
        };
        let answer = match a.result {
            SyncResult::Blocks(items) => match decode_blocks(items) {
                Some(blocks) => {
                    for b in &blocks {
                        self.served.insert(b.root, name.clone());
                    }
                    Answer::Blocks(blocks)
                }
                None => Answer::Garbled,
            },
            SyncResult::Status(bytes) => match wire::Status::decode(&bytes) {
                Ok(s) => {
                    let net = self.net.clone();
                    self.lists.status(self.now_ms, &name, s.oldest_body_slot, &*net, done);
                    let status = machine::Status {
                        finalized_epoch: s.finalized_epoch,
                        finalized_root: s.finalized_root,
                        finalized_slot: s.finalized_slot,
                        head_root: s.head_root,
                        head_slot: s.head_slot,
                        oldest_body_slot: s.oldest_body_slot,
                    };
                    Answer::Status { status, held: holds(cx, &s.finalized_root), head_held: holds(cx, &s.head_root) }
                }
                Err(_) => Answer::Garbled,
            },
            SyncResult::Chunk(_) => Answer::Garbled,
            // The peer answered; this node had no room for it.
            SyncResult::Failed(SyncFailure::NoRoom) => Answer::Lost,
            // A node whose chain is still opening refuses: no failure.
            SyncResult::Failed(SyncFailure::Refused) => Answer::Refused,
            // Bytes over this release's caps, or not in their frame: a
            // failure, counted but not charged, as in rc.17. A later release
            // may raise a cap, and every older node charging its peers at
            // once would rest the newer ones across the network. Bytes
            // within the caps that don't decode are charged (above).
            SyncResult::Failed(SyncFailure::BadAnswer) => Answer::Failed,
            SyncResult::Failed(_) => Answer::Failed,
        };
        if answer == Answer::Garbled {
            self.counts.garbled += 1;
        }
        self.sync_event(cx, machine::Event::Answer { peer: name, id: asked.id, answer }, None);
    }

    /// Follow's pass: sync's word, the head against the clock, a stop's
    /// target held, 8.7's inputs, the clock.
    fn follow<C: Chain>(&mut self, cx: &mut Cx<'_, C>, local: Local) {
        let Some(run) = self.run.as_ref() else { return };
        // Sync's word, the same the sync rules' tests feed follow.
        let word = run.sync.follow_word();
        let stopped = match run.follow.state() {
            follow::State::Stopped { stop: follow::Stop::Votes(target), .. } => Some(target.root),
            _ => None,
        };
        self.follow_event(cx, word);
        self.follow_event(cx, follow::Event::Head { head_slot: local.head_slot, now_slot: local.now_slot });
        if let Some(root) = stopped {
            if matches!(cx.chain.store().known(&root), Some(Known::Valid(_))) {
                self.follow_event(cx, follow::Event::Held { root });
            }
        }
        let (targets, list) = {
            let mut s = self.handle.lock();
            (std::mem::take(&mut s.unfollowable), s.release_list.take())
        };
        for target in targets {
            self.follow_event(cx, follow::Event::Unfollowable { target });
        }
        if let Some(newer) = list {
            self.follow_event(cx, follow::Event::ReleaseList { newer });
        }
        self.rules(cx, local.now_slot);
        self.follow_event(cx, follow::Event::Tick);
        if let Some(run) = self.run.as_ref() {
            let gate = gate_of(run.follow.state());
            if *cx.following() != gate {
                cx.set_following(gate);
            }
            let heard = run.sync.heard();
            if cx.peer_heard() != heard {
                cx.set_heard(heard);
            }
        }
    }

    /// The release list's rule starts ([`rules`]), read from the list
    /// held at most every [`RULE_STARTS_READ_MS`]: the first this release
    /// can't run, due at `now_slot` or not, to the follow machine, and a
    /// start still to come to the driver ([`Cx::stop_from`]), so the stop
    /// holds from its slot's first pass. A list with no word on this chain
    /// gives the machine none.
    fn rules<C: Chain>(&mut self, cx: &mut Cx<'_, C>, now_slot: u64) {
        let Some(read) = self.rule_starts.clone() else { return };
        let choice = cx.choice;
        let sched = choice.clock().schedule();
        if self.listed_ms.is_none_or(|t| self.now_ms >= t.saturating_add(RULE_STARTS_READ_MS)) {
            self.listed_ms = Some(self.now_ms);
            let nid = sched.rules(0).map(|r| r.network_id);
            // A read that panics gives no list.
            let got = nid.and_then(|n| std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(&n))).ok());
            self.listed = got.flatten().filter(|l| !l.starts.is_empty());
            self.say_ignored(sched);
        }
        let Some(listed) = self.listed.clone() else { return };
        let why = if listed.newer { follow::Why::UpdateComing } else { follow::Why::ReleaseMayNeedUpdate };
        let sequence = listed.sequence;
        match rules::first_unrun(sched, &listed.starts) {
            Some(s) if now_slot >= s.slot => {
                let (rule_version, slot, newer) = (s.rule_version, s.slot, listed.newer);
                self.follow_event(cx, follow::Event::RulesDue { rule_version, slot, sequence, newer });
            }
            Some(s) => {
                if self.announced != Some(s) {
                    self.announced = Some(s);
                    tracing::warn!(
                        rule_version = s.rule_version,
                        day = s.day,
                        slot = s.slot,
                        "chain: the release list starts a rule version this release can't run; the chain stops \
                         following at that slot unless this release is updated first"
                    );
                }
                let stop = follow::Stop::Rules { rule_version: s.rule_version, slot: s.slot, sequence };
                cx.stop_from(s.slot, gate_of(follow::State::Stopped { stop, why }));
                self.follow_event(cx, follow::Event::RulesLifted { sequence });
            }
            None => self.follow_event(cx, follow::Event::RulesLifted { sequence }),
        }
    }

    /// Says in the log, once each, a start the list held gives this chain
    /// that this release can't place: a later rule version on or before
    /// its own last entry's day, or a day off its clock. A start of rules
    /// it runs is the usual case and isn't said.
    fn say_ignored(&mut self, sched: &chain_tx::schedule::Schedule) {
        let Some(listed) = &self.listed else { return };
        for &(v, d) in &listed.starts {
            let Err(why) = rules::judge(sched, v, d) else { continue };
            if why == rules::Ignored::Runs || !self.told.insert((v, d)) {
                continue;
            }
            tracing::warn!(
                rule_version = v,
                day = d,
                sequence = listed.sequence,
                "chain: the release list starts a rule version on a day this release's schedule can't place \
                 ({why:?}); it stops nothing here"
            );
        }
    }

    fn follow_event<C: Chain>(&mut self, cx: &mut Cx<'_, C>, e: follow::Event) {
        let Some(run) = self.run.as_mut() else { return };
        let choice = cx.choice;
        let sched = choice.clock().schedule();
        let fx = run.follow.apply(self.now_ms, e);
        // The kept file follows the stops, both of them, whether or not
        // the state shown changed (8.7's ends under the rules' unseen).
        let stops = run.follow.stops();
        if stops != self.kept_stops {
            self.keep(&stops, sched);
            self.kept_stops = stops;
        }
        for f in fx {
            match f {
                follow::Effect::State(state) => {
                    if let follow::State::Stopped { stop: follow::Stop::Rules { rule_version, slot, .. }, .. } = state {
                        tracing::warn!(
                            rule_version,
                            slot,
                            "chain: the release list starts a rule version this release can't run from this slot; \
                             the chain stops following here until an update that runs it"
                        );
                    }
                }
                follow::Effect::FetchReleases => {
                    self.handle.lock().fetch_releases = true;
                    self.fetch_releases();
                }
                follow::Effect::Lagging { .. } => self.sync_event(cx, machine::Event::AskStatuses, None),
                follow::Effect::Illegal(_) => self.counts.illegal += 1,
            }
        }
    }

    /// One event to the sync machine, its effects carried out. A charge of
    /// `charged`, the driver made already.
    fn sync_event<C: Chain>(&mut self, cx: &mut Cx<'_, C>, e: machine::Event<String>, charged: Option<&str>) {
        let Some(run) = self.run.as_mut() else { return };
        let fx = run.sync.apply(self.now_ms, e);
        for f in fx {
            match f {
                machine::Effect::Status { peer, id } => {
                    let n = self.net.status(&Peer::Net(peer));
                    self.sent(n, id);
                }
                machine::Effect::Range { peer, id, from_slot, count } => {
                    // One line a range asked, at debug only: whether this
                    // node's head was already at or past the range's last
                    // slot (rc.27: a devnet counts those, none on a node
                    // that follows).
                    let head = self.local.map_or(0, |l| l.head_slot);
                    let last = from_slot.saturating_add(u64::from(count)).saturating_sub(1);
                    let at_head = head >= last;
                    tracing::debug!(
                        target: "chain_node::sync",
                        peer = %peer,
                        from_slot,
                        slots = count,
                        head,
                        at_head,
                        "chain sync asks a range"
                    );
                    let n = self.net.blocks_by_range(&Peer::Net(peer), from_slot, count);
                    self.sent(n, id);
                }
                machine::Effect::ByRoot { peer, id, roots } => {
                    let n = self.net.blocks_by_root(&Peer::Net(peer), roots);
                    self.sent(n, id);
                }
                machine::Effect::Import { blocks } => {
                    for b in blocks {
                        let from = self.served.get(&b.root).cloned();
                        let copy = BlockCopy {
                            bytes: b.raw,
                            from: from.clone().map_or(Peer::Own, Peer::Net),
                            received_ms: self.now_ms,
                        };
                        let id = cx.import(copy);
                        self.imports.insert(id, Import { root: b.root, from, at_ms: self.now_ms });
                        self.counts.imports += 1;
                    }
                }
                machine::Effect::Penalize { peer, why } => {
                    if charged == Some(peer.as_str()) {
                        self.counts.left_to_driver += 1;
                    } else {
                        self.net.penalize(&Peer::Net(peer), why);
                        self.counts.penalties += 1;
                    }
                }
                // In the call that hands over the walk's first block, so
                // fork choice has it before any block (the driver gives it
                // before this call's imports).
                machine::Effect::ReleaseChain { slot, chain } => {
                    if let Some(r) = &self.release {
                        cx.release(fc::Release {
                            epoch: r.epoch,
                            root: r.root,
                            slot,
                            chain: chain.into_iter().collect(),
                        });
                    }
                }
                machine::Effect::GaveUp { .. } => self.counts.gave_up += 1,
                // Follow reads it from the machine each pass.
                machine::Effect::CatchingUp { .. } => {}
                machine::Effect::Illegal(_) => self.counts.illegal += 1,
            }
        }
    }

    fn sent(&mut self, net_id: u64, id: u64) {
        self.asked.insert(net_id, Asked { id, at_ms: self.now_ms });
        self.counts.requests += 1;
    }

    fn publish(&self) {
        let Some(run) = self.run.as_ref() else { return };
        let view = SyncView {
            state: run.follow.state(),
            catching_up: run.sync.catching_up(),
            peers: run.sync.peers(),
            rested: run.sync.rests().len(),
            open: run.sync.open(),
            wants: run.sync.wants(),
            batches: run.sync.batches(),
            release_slot: run.sync.release_chain().map(|(s, _)| s),
            days: self.lists.days().into_iter().map(|(d, _)| d).collect(),
            counts: self.counts,
            lists: self.lists.counts(),
        };
        let mut shared = self.handle.lock();
        shared.view = view;
        let Some((blocks, lowest)) = run.sync.release_walk() else {
            shared.walk = None;
            return;
        };
        let now = Instant::now();
        let walk =
            shared.walk.get_or_insert_with(|| WalkProgress::new(now, Duration::from_millis(self.cfg.sync.request_ms)));
        let floor = self.local.map_or(0, |l| l.finalized_slot);
        if walk.observe(now, blocks, lowest, floor) {
            let idle = now.saturating_duration_since(walk.advanced).as_secs();
            drop(shared);
            if let Some(slot) = lowest {
                tracing::info!(
                    "chain: fetched {blocks} blocks back to slot {slot} from the release checkpoint, \
                     {idle} seconds since the last block"
                );
            } else {
                tracing::info!("chain: waiting {idle} seconds for the release checkpoint block");
            }
        }
    }
}

impl<C: Chain> SyncPort<C> for SyncShell {
    fn want(&mut self, root: B32, from: Option<Peer>) {
        if self.wants.len() < self.cfg.sync.max_wants {
            self.wants.push((root, from));
        } else {
            self.counts.wishes_dropped += 1;
        }
    }

    fn behind(&mut self, from: Peer) {
        if let Peer::Net(p) = from {
            if self.behind.len() < self.cfg.sync.max_peers {
                self.behind.insert(p);
            }
        }
    }

    fn want_lists(&mut self, day: u32, apply: TdhDailyApply, apply_slot: u64) {
        if self.days.iter().any(|(d, a, _)| *d == day && *a == apply) {
            return;
        }
        if self.days.len() < self.cfg.lists.max_days {
            self.days.push((day, apply, apply_slot));
        } else {
            self.counts.wishes_dropped += 1;
        }
    }

    fn answers(&mut self, cx: &mut Cx<'_, C>, answers: Vec<(Peer, SyncAnswer)>) {
        self.pass(cx, answers);
    }
}

/// A why as the kept file writes it.
fn why_word(why: follow::Why) -> &'static str {
    match why {
        follow::Why::UpdateComing => "update_coming",
        follow::Why::ReleaseMayNeedUpdate => "may_need_update",
    }
}

/// A why the kept file wrote.
fn why_of(word: &str) -> Option<follow::Why> {
    match word {
        "update_coming" => Some(follow::Why::UpdateComing),
        "may_need_update" => Some(follow::Why::ReleaseMayNeedUpdate),
        _ => None,
    }
}

/// The kept file's text for `stops` ([`follow::Follow::stops`], 8.7's
/// first), kept by release `release`, whose schedule has `entries` entries;
/// `rules_epoch` the rules' stop's slot's epoch:
/// - 8.7's alone: `epoch root why release entries`, as before 0.31.1;
/// - the rules' alone: `epoch 0x00..00 why release entries rules
///   rule_version slot sequence`, its epoch the slot's and its root zero
///   (no block);
/// - both: 8.7's five fields, then the rules' four and its own why.
///
/// A release before 0.31.1 that reads the file on a go-back reads the first
/// five fields alone: 8.7's stop when there is one, else a stop on the zero
/// root, a block it never holds. Either way it stays stopped too.
fn kept_text(stops: &[(follow::Stop, follow::Why)], rules_epoch: u64, release: &str, entries: usize) -> String {
    let votes = stops.iter().find_map(|(s, w)| match s {
        follow::Stop::Votes(t) => Some((*t, *w)),
        follow::Stop::Rules { .. } => None,
    });
    let rules = stops.iter().find_map(|(s, w)| match s {
        follow::Stop::Rules { rule_version, slot, sequence } => Some((*rule_version, *slot, *sequence, *w)),
        follow::Stop::Votes(_) => None,
    });
    let zero = Target { epoch: rules_epoch, root: chain_tx::hash::ZERO32 };
    let (head, why) = votes.unwrap_or((zero, rules.map_or(follow::Why::ReleaseMayNeedUpdate, |r| r.3)));
    let mut text = format!("{} {} {} {release} {entries}", head.epoch, chain_tx::hash::hex(&head.root), why_word(why));
    if let Some((v, slot, seq, w)) = rules {
        text.push_str(&format!(" rules {v} {slot} {seq}"));
        if votes.is_some() {
            text.push_str(&format!(" {}", why_word(w)));
        }
    }
    text.push('\n');
    text
}

/// The stops [`kept_text`] wrote, if `text` reads and release `release`,
/// whose schedule has `entries` entries, keeps them: the release that wrote
/// it, or one whose schedule has no more entries. A file without `entries`
/// (the lane's first form) binds its own release alone.
fn kept_stops(text: &str, release: &str, entries: usize) -> Option<Vec<(follow::Stop, follow::Why)>> {
    let mut w = text.split_whitespace();
    let epoch = w.next()?.parse().ok()?;
    let root = chain_tx::hash::unhex32(w.next()?)?;
    let why = why_of(w.next()?)?;
    let same = w.next()? == release;
    let no_more = w.next().and_then(|n| n.parse::<usize>().ok()).is_some_and(|n| entries <= n);
    let votes = (follow::Stop::Votes(Target { epoch, root }), why);
    let stops = match w.next() {
        None => vec![votes],
        Some("rules") => {
            let mut n = || w.next().and_then(|x| x.parse::<u64>().ok());
            let (rule_version, slot, sequence) = (u32::try_from(n()?).ok()?, n()?, n()?);
            let rules = follow::Stop::Rules { rule_version, slot, sequence };
            match w.next() {
                None => vec![(rules, why)],
                Some(word) => vec![votes, (rules, why_of(word)?)],
            }
        }
        Some(_) => return None,
    };
    (same || no_more).then_some(stops)
}

/// What an import came to, for the sync machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Came {
    outcome: Outcome,
    /// The driver charged its sender already.
    charged_by_driver: bool,
}

/// The module doc's table, `charged` the driver's word that it charged
/// the sender. `None` for a drop, which the machine hands over again after
/// its request time.
fn came(imported: Imported, charged: bool) -> Option<Came> {
    let outcome = match imported {
        Imported::Added | Imported::Waiting => Outcome::Held,
        // Held before this hand-over: it moved nothing (gate (3)'s credit).
        Imported::AlreadyHeld => Outcome::Known,
        Imported::UnknownParent => Outcome::UnknownParent,
        Imported::Invalid | Imported::Refused => Outcome::Invalid,
        Imported::BadCopy => Outcome::BadCopy,
        Imported::Dropped => return None,
    };
    Some(Came { outcome, charged_by_driver: charged && imported == Imported::Invalid })
}

/// 8.7's stop, in the words the chain's status and the log give: most of
/// the network votes for blocks this release can't hold as valid, as after
/// a rule change it doesn't carry. The holder's alert says what that costs
/// and what to do (node_api::chain_off).
pub const STOPPED: &str = "most of the network follows blocks this release can't follow; it may need an update";

/// [`STOPPED`] when the newest release list names a newer release.
pub const STOPPED_UPDATE_OUT: &str =
    "most of the network follows blocks this release can't follow; a newer release is out";

/// The driver's gate for a follow state.
fn gate_of(s: follow::State) -> Gate {
    match s {
        follow::State::CatchingUp => Gate::CatchingUp,
        follow::State::Following => Gate::Following,
        follow::State::Stopped { why: follow::Why::UpdateComing, .. } => Gate::Stopped(STOPPED_UPDATE_OUT.into()),
        follow::State::Stopped { why: follow::Why::ReleaseMayNeedUpdate, .. } => Gate::Stopped(STOPPED.into()),
    }
}

/// Whether this node holds the block of `root` as valid: the anchor, or a
/// block the store keeps, which every block fork choice holds is once the
/// pass that added it ends.
fn holds<C: Chain>(cx: &Cx<'_, C>, root: &B32) -> bool {
    *root == cx.choice.fc().anchor() || matches!(cx.chain.store().known(root), Some(Known::Valid(_)))
}

/// This node's chain as fork choice and the store have it.
fn local_of<C: Chain>(cx: &Cx<'_, C>) -> Local {
    let fc = cx.choice.fc();
    let fin = fc.finalized();
    let head = match fc.head() {
        Head::Block(r) => r,
        Head::NoWeights(c) => c.root,
    };
    let anchor = fc.anchor();
    let store = cx.chain.store();
    let slot = |root: &B32| -> u64 {
        if *root == anchor {
            return 0;
        }
        match store.known(root) {
            Some(Known::Valid(b)) => b.slot,
            _ => fc.block(root).map_or(0, |b| b.slot),
        }
    };
    Local {
        finalized_epoch: fin.epoch,
        finalized_slot: slot(&fin.root),
        finalized_root: fin.root,
        head_slot: slot(&head),
        head_root: head,
        now_slot: cx.now.slot,
        next_epoch: cx.choice.clock().epoch(cx.now.slot.saturating_add(1)),
    }
}

/// An answer's blocks as sync sees them; `None` when one doesn't decode.
fn decode_blocks(items: Vec<Vec<u8>>) -> Option<Vec<Block>> {
    items
        .into_iter()
        .map(|raw| {
            let h = BlockBytes::decode(&raw).ok()?.header;
            Some(Block { root: h.block_root(), parent: h.parent_root, slot: h.slot, raw })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_updates_expire_even_with_retries_and_resume_on_a_linked_block() {
        let base = Instant::now();
        let at = |seconds| base + Duration::from_secs(seconds);
        let mut walk = WalkProgress::new(base, Duration::from_secs(120));
        assert!(!walk.observe(at(0), 0, None, 0));
        assert_eq!(walk.recent(at(0)), Some((0, 0)));
        assert!(!walk.observe(at(59), 1, Some(100), 0));
        assert_eq!(walk.recent(at(59)), Some((1, 100)));
        assert!(walk.observe(at(60), 1, Some(100), 0));
        assert!(!walk.observe(at(61), 1, Some(100), 0));
        assert!(walk.observe(at(120), 1, Some(100), 0));
        assert!(walk.recent(at(178)).is_some());
        assert_eq!(walk.recent(at(179)), None);
        assert!(walk.observe(at(180), 4, Some(90), 10));
        assert_eq!(walk.recent(at(180)), Some((4, 84)));
        assert!(!walk.observe(at(181), 5, Some(11), 10));
        assert_eq!(walk.recent(at(181)), Some((5, 6)));
    }

    fn came_to(outcome: Outcome, charged_by_driver: bool) -> Option<Came> {
        Some(Came { outcome, charged_by_driver })
    }

    /// The module doc's table, row by row: only an invalid block the
    /// driver says it charged is left to the driver.
    #[test]
    fn what_an_import_came_to() {
        for charged in [false, true] {
            assert_eq!(came(Imported::Added, charged), came_to(Outcome::Held, false));
            assert_eq!(came(Imported::AlreadyHeld, charged), came_to(Outcome::Known, false));
            assert_eq!(came(Imported::Waiting, charged), came_to(Outcome::Held, false));
            assert_eq!(came(Imported::UnknownParent, charged), came_to(Outcome::UnknownParent, false));
            assert_eq!(came(Imported::Refused, charged), came_to(Outcome::Invalid, false));
            assert_eq!(came(Imported::BadCopy, charged), came_to(Outcome::BadCopy, false));
            assert_eq!(came(Imported::Dropped, charged), None);
        }
        assert_eq!(came(Imported::Invalid, true), came_to(Outcome::Invalid, true), "executed and charged");
        assert_eq!(came(Imported::Invalid, false), came_to(Outcome::Invalid, false), "the shell charges");
    }

    /// The kept file as a release before 0.31.1 reads it: the parse of
    /// the line's `read_kept`, its first five fields.
    fn read_before_0_31(text: &str, release: &str, entries: usize) -> Option<(Target, follow::Why)> {
        let mut w = text.split_whitespace();
        let epoch = w.next()?.parse().ok()?;
        let root = chain_tx::hash::unhex32(w.next()?)?;
        let why = match w.next()? {
            "update_coming" => follow::Why::UpdateComing,
            "may_need_update" => follow::Why::ReleaseMayNeedUpdate,
            _ => return None,
        };
        let same = w.next()? == release;
        let no_more = w.next().and_then(|n| n.parse::<usize>().ok()).is_some_and(|n| entries <= n);
        (same || no_more).then_some((Target { epoch, root }, why))
    }

    /// Each stop, and both, round-trip through the kept file for the
    /// release that kept it and for one with no more entries, and not for
    /// one with more (an update that runs the rules). 8.7's text alone is
    /// the line's, byte for byte. Read on a go-back by a release before
    /// 0.31.0 with no more entries: the rules' stop alone is a stop on the
    /// zero root, a block it never holds, and both are 8.7's stop on its
    /// own target; it stays stopped either way. The mutants "the rules'
    /// fields dropped", "8.7's fields left out" and "the shown stop alone
    /// kept" fail here.
    #[test]
    fn the_kept_file_keeps_both_stops() {
        use follow::{Stop, Why};
        let t = Target { epoch: 5_941, root: [0x77; 32] };
        let votes = (Stop::Votes(t), Why::ReleaseMayNeedUpdate);
        let text = kept_text(&[votes], 0, "0.31.0", 7);
        assert_eq!(text, format!("5941 {} may_need_update 0.31.0 7\n", chain_tx::hash::hex(&[0x77; 32])));
        assert_eq!(kept_stops(&text, "0.31.0", 7), Some(vec![votes]));
        let rules = (Stop::Rules { rule_version: 8, slot: 50_400, sequence: 1_796_000_000 }, Why::UpdateComing);
        let alone = kept_text(&[rules], 6_300, "0.31.0", 7);
        let zero = chain_tx::hash::hex(&chain_tx::hash::ZERO32);
        assert_eq!(alone, format!("6300 {zero} update_coming 0.31.0 7 rules 8 50400 1796000000\n"));
        let both = kept_text(&[votes, rules], 6_300, "0.31.0", 7);
        assert!(
            both.starts_with("5941 0x7777") && both.ends_with(" 0.31.0 7 rules 8 50400 1796000000 update_coming\n")
        );
        for (release, entries) in [("0.31.0", 7), ("0.31.0", 9), ("a rebuild", 7), ("an older one", 6)] {
            assert_eq!(kept_stops(&alone, release, entries), Some(vec![rules]), "{release} {entries}");
            assert_eq!(kept_stops(&both, release, entries), Some(vec![votes, rules]), "{release} {entries}");
        }
        assert_eq!(kept_stops(&alone, "0.32.0", 8), None, "an update with more entries starts afresh");
        assert_eq!(kept_stops(&both, "0.32.0", 8), None);
        let zero_t = Target { epoch: 6_300, root: chain_tx::hash::ZERO32 };
        assert_eq!(read_before_0_31(&alone, "0.30.0", 6), Some((zero_t, Why::UpdateComing)));
        assert_eq!(read_before_0_31(&both, "0.30.0", 6), Some((t, Why::ReleaseMayNeedUpdate)));
        // A file this release can't read is no stop.
        for bad in [
            String::new(),
            "5941".into(),
            alone.replace("rules 8", "rules x"),
            alone.replace(" rules ", " later "),
            both.replace(" update_coming\n", " soon\n"),
        ] {
            assert_eq!(kept_stops(&bad, "0.31.0", 7), None, "{bad:?}");
        }
    }
}
