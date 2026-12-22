//! The driver-side halves of API mode: two port wrappers that run on the
//! driver thread, take what API mode reads off the engine, and hand it to
//! the [`Hub`]. Neither writes the engine, and each costs a pass little:
//! two state forks (pointer copies) when the head or the finalized block
//! moved, a filtered copy of each kept block's writes, a TDH day's lists
//! once a day, and a day's list of validators once a day (each state's
//! Roster records read to find it). With API mode's feed, the read tap
//! also makes each block on the head's branch above the finalized one, at
//! most [`HEAD_BLOCKS`], once (a filtered copy of its writes); over a
//! node's own hub, which has no feed, none.

use std::collections::HashMap;
use std::sync::Arc;

use chain_exec::tdh::HeldLists;
use chain_node::driver::choice::Choice;
use chain_node::driver::inbox::Peer;
use chain_node::driver::ports::{IndexPort, Now, ReadPort};
use chain_node::engine::finalize::Finalization;
use chain_node::engine::tree::{Held, Tree};
use chain_node::engine::Engine;
use chain_node::read::RosterRead;
use chain_node::store::Store;
use chain_state::keys::{family, family_of};
use chain_state::{Diff, Prepared, State};
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;

use super::feed::{in_feed, only_vote_time, FeedBlock, FeedMsg, HeadBlock};
use super::{Binding, Hub, Point, Side, TdhHeld, Views, HEAD_BLOCKS};

/// A block's binding of its state roots to its root.
fn binding_of(h: &Held) -> Binding {
    Binding {
        header_version: chain_tx::block::HEADER_VERSION,
        header_fields_hash: chain_tx::block::header_fields_hash(&h.header),
        fields: h.applied.commitment.clone(),
    }
}

/// The read port with API mode's views: after the node's own read port
/// publishes, a fork of the head's and the finalized block's states,
/// whenever either moved.
pub struct ReadTap<S: Store + Send> {
    inner: Box<dyn ReadPort<Engine<S, Peer>>>,
    hub: Arc<Hub>,
    last: Option<(B32, B32)>,
    /// The bindings of the blocks the tree holds, and of its base.
    bindings: HashMap<B32, Binding>,
    schedule: Option<Arc<Schedule>>,
    /// The head feed's blocks the tree holds, made once each.
    above: HashMap<B32, Arc<HeadBlock>>,
    /// Whether the hub has a feed to serve them: none on a node's own hub.
    feed_on: bool,
}

impl<S: Store + Send> ReadTap<S> {
    pub fn new(inner: Box<dyn ReadPort<Engine<S, Peer>>>, hub: Arc<Hub>) -> ReadTap<S> {
        let feed_on = !hub.feed.is_off();
        ReadTap { inner, hub, last: None, bindings: HashMap::new(), schedule: None, above: HashMap::new(), feed_on }
    }
}

impl<S: Store + Send> ReadPort<Engine<S, Peer>> for ReadTap<S> {
    fn publish(&mut self, chain: &Engine<S, Peer>, choice: &Choice, now: Now) {
        self.inner.publish(chain, choice, now);
        self.hub.passed(now.slot);
        publish_views(self, chain, now.ms);
    }
}

/// A read port that publishes nothing: the frozen snapshot's tap has no
/// node port under it.
struct Silent;

impl<S: Store + Send> ReadPort<Engine<S, Peer>> for Silent {
    fn publish(&mut self, _: &Engine<S, Peer>, _: &Choice, _: Now) {}
}

/// The views of `chain` published once to `hub`, with its import plan and
/// its TDH day's lists, as the read tap publishes them on a pass: a frozen
/// snapshot's single publication (`Hub::freeze`), with no driver and no
/// later pass.
pub fn publish_once<S: Store + Send>(hub: Arc<Hub>, chain: &Engine<S, Peer>, now_ms: u64) {
    let mut t = ReadTap::new(Box::new(Silent), hub);
    publish_views(&mut t, chain, now_ms);
}

/// Publishes the views of `chain` when its head or finalized block moved.
pub fn publish_views<S: Store + Send>(t: &mut ReadTap<S>, chain: &Engine<S, Peer>, now_ms: u64) {
    // The identity import's plan (kind 1), copied once.
    if !t.hub.has_plan() {
        let plans = chain.start().imports.plans();
        if let Some(plan) = plans
            .filter_map(|p| chain_exec::import::Plan::as_any(p).downcast_ref::<chain_exec::import::ImportPlan>())
            .next()
        {
            t.hub.set_plan(plan);
        }
    }
    let tree = chain.tree();
    for b in tree.blocks() {
        // a block first seen: its binding, and its held fills' outcomes
        if let std::collections::hash_map::Entry::Vacant(e) = t.bindings.entry(b.record.root) {
            e.insert(binding_of(b));
            t.hub.add_fills(&b.record.root, b.record.height, &b.applied.fills);
        }
    }
    let base = tree.base();
    t.bindings.retain(|r, _| *r == base.root || tree.holds(r));
    let head = tree.head();
    if t.last == Some((head, base.root)) {
        return;
    }
    t.last = Some((head, base.root));
    let sched = chain.sched();
    let point = |root: B32, slot: u64, height: u64| Point {
        height,
        slot,
        root,
        time_ms: sched.slot_start_ms(slot).unwrap_or(0),
    };
    let head_at = match tree.get(&head) {
        Some(h) => point(h.record.root, h.record.slot, h.record.height),
        None => point(base.root, base.slot, base.height),
    };
    let fin_at = point(base.root, base.slot, base.height);
    // The head feed's blocks: the first HEAD_BLOCKS above the finalized one
    // on the head's branch, in height order, each with its parent's root
    // (`record.parent`, the branch's link) and its writes in the feed's
    // families. A block on another branch isn't among them; one no longer
    // above the finalized one (finalized, or pruned) leaves the cache. None
    // over a hub with no feed.
    let mut above = Vec::new();
    let path = if t.feed_on { first_above(tree, &head, HEAD_BLOCKS) } else { Vec::new() };
    for r in path {
        let Some(h) = tree.get(&r) else { break };
        above.push(t.above.entry(r).or_insert_with(|| Arc::new(head_block_of(h, sched))).clone());
    }
    t.above.retain(|r, _| tree.get(r).is_some());
    t.hub.add_block(base.height, base.slot, base.root);
    if t.hub.chain_tag().is_none() {
        if let Some(a) = chain.store().anchor() {
            let mut tag = [0u8; 8];
            tag.copy_from_slice(&a.chain_activation_id[..8]);
            t.hub.set_chain_tag(tag);
        }
    }
    let schedule = t.schedule.get_or_insert_with(|| Arc::new(sched.clone())).clone();
    let network_id = sched.rules_at(head_at.slot).map(|r| r.network_id).unwrap_or_default();
    let views = Views {
        head: Side { state: tree.head_state().fork(), at: head_at, binding: t.bindings.get(&head).cloned() },
        finalized: Side { state: base.state.fork(), at: fin_at, binding: t.bindings.get(&base.root).cloned() },
        above,
        schedule,
        network_id,
        made_ms: now_ms,
    };
    publish_with_lists(&t.hub, chain.tdh(), chain.store(), views);
}

/// [`publish_with_tdh`], with the lists of validators `views`' states name
/// copied off `rosters` first ([`super::validator_days::copy`]). Once one
/// was copied, the lists no held views name go
/// ([`Hub::prune_roster_lists`]), after `views` are held, so the lists
/// they name stay.
pub(super) fn publish_with_lists(hub: &Hub, all: &HeldLists, rosters: &dyn RosterRead, views: Views) {
    let mut copied = false;
    for state in [&views.finalized.state, &views.head.state] {
        copied |= super::validator_days::copy(hub, rosters, state);
    }
    publish_with_tdh(hub, all, views);
    if copied {
        hub.prune_roster_lists();
    }
}

/// The TDH lists and the views of a pass: copies the days `views`' states
/// read off `all`, publishes `views`, then drops the lists no held views
/// read ([`Hub::prune_tdh`]), so a day's lists leave with the last view
/// that reads that day.
pub(super) fn publish_with_tdh(hub: &Hub, all: &HeldLists, views: Views) {
    for state in [&views.finalized.state, &views.head.state] {
        copy_tdh(hub, all, state);
    }
    hub.set_views(views);
    hub.prune_tdh();
}

/// The lists of the TDH days `state` reads ([`super::tdh_days_read`]: its
/// current day and the day before, an identity's TDH change), each copied
/// off `all` once under the root `state` names. The day before goes first,
/// so past [`super::TDH_LISTS_KEPT`] the hub drops the oldest day. After a
/// restart the hub holds both days at once, not one until the next turn.
pub(super) fn copy_tdh(hub: &Hub, all: &HeldLists, state: &State) {
    for d in super::tdh_days_read(state) {
        if !hub.holds_tdh(d.day, &d.wallet_root) {
            if let Some(held) = TdhHeld::of(all, d.day).filter(|h| h.roots.wallet_root == d.wallet_root) {
                hub.add_tdh(held);
            }
        }
    }
}

/// Each of `entries`' last writer when a transaction of the block: the last
/// TXS item whose writes hold its key (transactions run after system work,
/// and the block's end writes none of the feed's families), with its txId
/// and opType; `None` for a key no transaction wrote.
pub fn last_tx_writers(
    applied: &chain_block::frame::Applied,
    entries: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Vec<Option<(B32, u16)>> {
    // A block executed before API mode kept writes, or by a process that
    // keeps none: its writers are unknown, never "system".
    if applied.tx_writes.len() != applied.results.len() {
        return Vec::new();
    }
    let mut last: HashMap<&[u8], usize> = HashMap::new();
    for (i, w) in applied.tx_writes.iter().enumerate() {
        for k in &w.keys {
            last.insert(k.as_slice(), i);
        }
    }
    entries
        .iter()
        .map(|(k, _)| {
            let i = *last.get(k.as_slice())?;
            Some((applied.results.get(i)?.tx_id, applied.tx_writes.get(i)?.op_type))
        })
        .collect()
}

/// The first `max` blocks above the finalized one on the branch to
/// `head`, in height order: walked down from the head by each block's
/// parent, keeping only those within `max` of the finalized height, so a
/// branch thousands of blocks long (a finality stall) is never held whole.
/// Empty when the head is the finalized block, or when the walk meets a
/// root the tree doesn't hold.
fn first_above(tree: &Tree, head: &B32, max: usize) -> Vec<B32> {
    let base = tree.base();
    let top = base.height.saturating_add(max as u64);
    let mut out = Vec::new();
    let mut at = *head;
    while at != base.root {
        let Some(h) = tree.get(&at) else { return Vec::new() };
        if h.record.height <= top {
            out.push(at);
        }
        at = h.record.parent;
    }
    out.reverse();
    out
}

/// A held block's writes in the feed's families, in key order; whether a
/// transaction of it succeeded; and each write's last writer when a
/// transaction ([`last_tx_writers`]).
type Writes = (Vec<(Vec<u8>, Option<Vec<u8>>)>, bool, Vec<Option<(B32, u16)>>);

fn writes_of(h: &Held) -> Writes {
    let entries = feed_entries(&h.applied.prepared);
    let mixed = h.applied.results.iter().any(|r| r.code == chain_tx::codes::OK);
    let writers = last_tx_writers(&h.applied, &entries);
    (entries, mixed, writers)
}

/// A block's writes the feed carries, in key order (`p`, the block's
/// writes over its parent's state): each record of the feed's families
/// ([`in_feed`]) but a ValidatorAuth rewrite whose only change from the
/// parent's record is lastVoteMs ([`only_vote_time`]), a counted vote's.
/// A parent's record that can't be read (a witness's key it doesn't prove)
/// leaves the write in.
pub(super) fn feed_entries(p: &Prepared) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    carried_writes(p.diff(), |k| p.over_get(k))
}

/// [`feed_entries`] of the writes `diff`, `parent` reading the parent's
/// record of a key: an error when it can't, and then the write is carried.
pub(super) fn carried_writes<E>(
    diff: &Diff,
    parent: impl Fn(&[u8]) -> Result<Option<Vec<u8>>, E>,
) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let carried = |k: &[u8], v: Option<&[u8]>| match family_of(k).filter(|&f| in_feed(f)) {
        Some(family::VALIDATOR_AUTH) => !parent(k).is_ok_and(|was| only_vote_time(was.as_deref(), v)),
        Some(_) => true,
        None => false,
    };
    diff.iter().filter(|(k, v)| carried(k.as_slice(), v.as_deref())).map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// A held block as the head feed serves it: as the finalized feed will
/// once it is finalized, with its parent's root.
fn head_block_of(h: &Held, sched: &Schedule) -> HeadBlock {
    let (entries, mixed, writers) = writes_of(h);
    let r = &h.record;
    HeadBlock {
        block: FeedBlock {
            height: r.height,
            slot: r.slot,
            root: r.root,
            time_ms: sched.slot_start_ms(r.slot).unwrap_or(0),
            entries,
            mixed,
            writers,
        },
        parent: r.parent,
    }
}

/// A kept block's writes in the feed's families, kept until it is
/// finalized or pruned.
struct Stashed {
    height: u64,
    slot: u64,
    entries: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// A transaction of the block succeeded.
    mixed: bool,
    /// Each entry's last writer when a transaction: (txId, opType).
    writers: Vec<Option<(B32, u16)>>,
}

/// The index port with API mode's feed: each kept block's writes in the
/// feed's families, handed to the feed's writer once finalized, in height
/// order.
pub struct IndexTap<S: Store + Send> {
    inner: Box<dyn IndexPort<Engine<S, Peer>>>,
    hub: Arc<Hub>,
    stash: HashMap<B32, Stashed>,
    started: bool,
}

impl<S: Store + Send> IndexTap<S> {
    pub fn new(inner: Box<dyn IndexPort<Engine<S, Peer>>>, hub: Arc<Hub>) -> IndexTap<S> {
        IndexTap { inner, hub, stash: HashMap::new(), started: false }
    }

    fn stash_held(&mut self, h: &Held) {
        let (entries, mixed, writers) = writes_of(h);
        self.stash
            .insert(h.record.root, Stashed { height: h.record.height, slot: h.record.slot, entries, mixed, writers });
    }

    /// The first call: every block the tree holds (a start replays them
    /// without a kept call), and the finalized state for the membership's
    /// scan. The driver's first call can be [`IndexPort::finalizing`], when
    /// a start's first step finalizes before it keeps a block.
    fn start(&mut self, chain: &Engine<S, Peer>) {
        self.started = true;
        let tree = chain.tree();
        let held: Vec<&Held> = tree.blocks().collect();
        for h in held {
            self.stash_held(h);
        }
        let base = tree.base();
        self.hub.feed.push(FeedMsg::Start { state: Box::new(base.state.fork()), height: base.height });
    }
}

impl<S: Store + Send> IndexPort<Engine<S, Peer>> for IndexTap<S> {
    /// A block kept: its writes stashed. Once per root: a block finalized
    /// before its kept call came (see [`IndexPort::finalizing`]) is no
    /// longer in the tree and was handed to the feed already, so the late
    /// call stashes nothing.
    fn kept(&mut self, chain: &Engine<S, Peer>, root: &B32) {
        self.inner.kept(chain, root);
        if !self.started {
            self.start(chain);
        } else if let Some(h) = chain.tree().get(root) {
            self.stash_held(h);
        }
    }

    /// Before the finalization to `to`: each block on its way there that
    /// isn't stashed yet, while the tree holds it. That is a block kept in
    /// this same step, whose kept call comes after the finalization (a
    /// release checkpoint's block), or, as the first call after a start,
    /// every held block.
    fn finalizing(&mut self, chain: &Engine<S, Peer>, to: &B32) {
        self.inner.finalizing(chain, to);
        if !self.started {
            self.start(chain);
            return;
        }
        let tree = chain.tree();
        let Ok(path) = tree.branch(to) else { return };
        for r in path {
            if self.stash.contains_key(&r) {
                continue;
            }
            if let Some(h) = tree.get(&r) {
                self.stash_held(h);
            }
        }
    }

    fn finalized(&mut self, chain: &Engine<S, Peer>, f: &Finalization) {
        self.inner.finalized(chain, f);
        if !self.started {
            // Only without a finalizing call first, which the driver always
            // makes: these blocks have left the tree, and the feed goes on
            // from the new finalized block, its ranges showing what it
            // lacks.
            self.start(chain);
            return;
        }
        let base = chain.tree().base();
        let n = f.finalized.len() as u64;
        let sched = chain.sched();
        for (i, r) in f.finalized.iter().enumerate() {
            let height = base.height.saturating_sub(n - 1 - i as u64);
            match self.stash.remove(r) {
                Some(s) => {
                    self.hub.add_block(s.height, s.slot, *r);
                    self.hub.feed.push(FeedMsg::Block(FeedBlock {
                        height: s.height,
                        slot: s.slot,
                        root: *r,
                        time_ms: sched.slot_start_ms(s.slot).unwrap_or(0),
                        entries: s.entries,
                        mixed: s.mixed,
                        writers: s.writers,
                    }))
                }
                None => self.hub.feed.push(FeedMsg::Gap { height }),
            }
        }
        for r in &f.pruned {
            self.stash.remove(r);
        }
        // Nothing at or below the finalized height stays.
        let h = base.height;
        self.stash.retain(|_, s| s.height > h);
    }

    fn ran(&mut self, from_ms: u64, to_ms: u64) {
        self.inner.ran(from_ms, to_ms);
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use chain_block::testing::{genesis, sched, Body, Chain as TestChain, Keyed, Owned};
    use chain_node::engine::daily::{Daily, OwnDay};
    use chain_node::engine::import::Copy;
    use chain_node::engine::Out;
    use chain_node::store::mem::MemStore;

    use super::*;

    type Eng = Engine<MemStore, Peer>;

    struct NoDays;

    impl Daily for NoDays {
        fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
            None
        }
    }

    /// An index under the tap that keeps nothing: the tap's own calls alone.
    struct NoIndex;

    impl IndexPort<Eng> for NoIndex {
        fn kept(&mut self, _: &Eng, _: &B32) {}
        fn finalized(&mut self, _: &Eng, _: &Finalization) {}
        fn ran(&mut self, _: u64, _: u64) {}
    }

    /// An engine and a test chain on one anchor, and a tap over a feed in
    /// its own folder.
    fn setup(name: &str) -> (Eng, TestChain, Arc<Hub>, IndexTap<MemStore>) {
        let s = sched(vec![]);
        let e =
            Engine::from_anchor(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
        let d = std::env::temp_dir().join(format!("api-mode-tap-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let hub = Hub::open(&d).unwrap();
        let tap = IndexTap::new(Box::new(NoIndex), hub.clone());
        let c = TestChain::anchored(s.clone(), genesis(&s));
        (e, c, hub, tap)
    }

    /// The block at `slot` on `c`, applied there, then checked and kept by
    /// the engine as the driver keeps it, without a word to the tap: its
    /// root.
    fn keep(e: &mut Eng, c: &mut TestChain, slot: u64) -> B32 {
        let b: Owned = c.build(slot, Body::default());
        c.apply(&b);
        let copy = Copy { bytes: b.block.encode(), from: Peer::Net("peer".into()), received_ms: 0 };
        let out = e.receive(copy, slot, &mut |_| {}).unwrap();
        let root = out
            .iter()
            .find_map(|o| match o {
                Out::Checked { root, .. } => Some(*root),
                _ => None,
            })
            .unwrap_or_else(|| panic!("block {slot} checked: {out:?}"));
        let kept = e.keep(&root, slot).unwrap();
        assert!(kept.iter().any(|o| matches!(o, Out::Kept { root: r } if *r == root)), "{kept:?}");
        root
    }

    /// The finalization to `to` as the driver makes it: `finalizing`, the
    /// engine's, then `finalized`.
    fn finalize(e: &mut Eng, tap: &mut IndexTap<MemStore>, to: &B32) {
        tap.finalizing(e, to);
        let f = e.finalize(to).unwrap();
        tap.finalized(e, &f);
    }

    fn ranges_become(hub: &Hub, want: &[(u64, u64)]) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if hub.feed.ranges() == want {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    /// A release checkpoint's block: fork choice finalizes it in the step
    /// that adds it, so the driver's finalization comes before the block's
    /// kept call. The feed holds it all the same, with no gap, and the
    /// late kept call stashes nothing: the feed gets the block once, in
    /// height order.
    #[test]
    fn a_block_finalized_in_the_step_that_keeps_it_is_in_the_feed_once() {
        let (mut e, mut c, hub, mut tap) = setup("same-step");
        let r1 = keep(&mut e, &mut c, 1);
        tap.kept(&e, &r1);
        let r2 = keep(&mut e, &mut c, 2);
        finalize(&mut e, &mut tap, &r2);
        tap.kept(&e, &r2);
        assert!(tap.stash.is_empty(), "the late kept call stashes nothing");
        let r3 = keep(&mut e, &mut c, 3);
        tap.kept(&e, &r3);
        assert_eq!(tap.stash.keys().collect::<Vec<_>>(), [&r3]);
        finalize(&mut e, &mut tap, &r3);
        assert!(ranges_become(&hub, &[(1, 3)]), "{:?}", hub.feed.ranges());
    }

    /// A finalization of several blocks at once: each height keeps its
    /// own block's root, the lower ones too, never the newest's
    /// (`/v1/blocks/{height}` gives it).
    #[test]
    fn a_batch_finalization_gives_each_height_its_own_root() {
        let (mut e, mut c, hub, mut tap) = setup("batch-roots");
        let mut roots = Vec::new();
        for slot in 1..=3 {
            let r = keep(&mut e, &mut c, slot);
            tap.kept(&e, &r);
            roots.push(r);
        }
        assert_eq!(hub.block_at(1), None, "not final yet");
        finalize(&mut e, &mut tap, &roots[2]);
        let got: Vec<_> = (1..=3).map(|h| hub.block_at(h)).collect();
        assert_eq!(got, [Some((1, roots[0])), Some((2, roots[1])), Some((3, roots[2]))]);
    }

    /// A start: the engine replays its held blocks with no kept call, and
    /// the driver's first call to the tap is a finalization's. The feed
    /// goes on from what it held, with no gap.
    #[test]
    fn a_starts_first_call_a_finalization_leaves_no_gap() {
        let (mut e, mut c, hub, mut tap) = setup("start");
        let r1 = keep(&mut e, &mut c, 1);
        tap.kept(&e, &r1);
        finalize(&mut e, &mut tap, &r1);
        assert!(ranges_become(&hub, &[(1, 1)]), "{:?}", hub.feed.ranges());
        // A new tap, as after a restart, over the same feed; blocks 2 and 3
        // held, its first call the finalization of block 3.
        drop(tap);
        let mut tap = IndexTap::new(Box::new(NoIndex), hub.clone());
        let _r2 = keep(&mut e, &mut c, 2);
        let r3 = keep(&mut e, &mut c, 3);
        finalize(&mut e, &mut tap, &r3);
        assert!(ranges_become(&hub, &[(1, 3)]), "{:?}", hub.feed.ranges());
    }

    /// The views' blocks above finalized ([`Views::above`]), as the read
    /// tap publishes them for `e`'s tree now.
    fn above_now(hub: &Arc<Hub>, e: &Eng) -> Vec<(u64, B32, B32)> {
        let mut rt = ReadTap::new(Box::new(Silent), hub.clone());
        publish_views(&mut rt, e, 0);
        hub.views().expect("views").above.iter().map(|b| (b.block.height, b.block.root, b.parent)).collect()
    }

    /// The head feed's blocks: those above the finalized one on the head's
    /// branch, in height order, each with its parent's root; a finalization
    /// takes them out as they become final.
    #[test]
    fn the_views_hold_the_blocks_above_finalized_on_the_heads_branch() {
        let (mut e, mut c, hub, mut tap) = setup("above");
        let roots: Vec<B32> = (1..=3).map(|s| keep(&mut e, &mut c, s)).collect();
        assert_eq!(above_now(&hub, &e), Vec::<(u64, B32, B32)>::new(), "the head still the finalized block");
        e.set_head(&roots[2]).unwrap();
        let base = e.tree().base().root;
        assert_eq!(above_now(&hub, &e), vec![(1, roots[0], base), (2, roots[1], roots[0]), (3, roots[2], roots[1])]);
        let v = hub.views().unwrap();
        assert_eq!((v.finalized.at.height, v.head.at.height), (0, 3));
        finalize(&mut e, &mut tap, &roots[1]);
        assert_eq!(above_now(&hub, &e), vec![(3, roots[2], roots[1])], "blocks 1 and 2 final now");
        finalize(&mut e, &mut tap, &roots[2]);
        assert_eq!(above_now(&hub, &e), Vec::<(u64, B32, B32)>::new());
    }

    /// A reorg above finalized: the head moves to another branch, and the
    /// old branch's roots leave the views; a block at the same height now
    /// has the new branch's root.
    #[test]
    fn a_reorg_above_finalized_drops_the_old_branchs_roots() {
        let (mut e, mut c, hub, _tap) = setup("reorg");
        let a1 = keep(&mut e, &mut c, 1);
        let a2 = keep(&mut e, &mut c, 2);
        // another branch from the same anchor: its own block at height 1
        let s = sched(vec![]);
        let mut c2 = TestChain::anchored(s.clone(), genesis(&s));
        let b1 = keep(&mut e, &mut c2, 3);
        let base = e.tree().base().root;
        e.set_head(&a2).unwrap();
        assert_eq!(above_now(&hub, &e), vec![(1, a1, base), (2, a2, a1)]);
        e.set_head(&b1).unwrap();
        let after = above_now(&hub, &e);
        assert_eq!(after, vec![(1, b1, base)]);
        assert!(after.iter().all(|(_, r, _)| *r != a1 && *r != a2), "the old branch is gone");
        // and back: the branch the head is on, whole
        e.set_head(&a2).unwrap();
        assert_eq!(above_now(&hub, &e), vec![(1, a1, base), (2, a2, a1)]);
    }

    /// At most HEAD_BLOCKS: the first that many above finalized, with no
    /// gap from it, however far the head is ahead.
    #[test]
    fn the_blocks_above_finalized_stop_at_the_cap() {
        let (mut e, mut c, hub, _tap) = setup("cap");
        let n = HEAD_BLOCKS as u64 + 3;
        let roots: Vec<B32> = (1..=n).map(|s| keep(&mut e, &mut c, s)).collect();
        e.set_head(roots.last().unwrap()).unwrap();
        let above = above_now(&hub, &e);
        assert_eq!(above.len(), HEAD_BLOCKS);
        assert_eq!(above.iter().map(|b| b.0).collect::<Vec<_>>(), (1..=HEAD_BLOCKS as u64).collect::<Vec<_>>());
        assert_eq!(above.last().unwrap().1, roots[HEAD_BLOCKS - 1]);
        assert_eq!(hub.views().unwrap().head.at.height, n, "the head is further ahead");
    }

    /// A node's own hub has no feed: its read tap makes no head feed block,
    /// and its views hold none.
    #[test]
    fn a_hub_with_no_feed_makes_no_blocks_above_finalized() {
        let (mut e, mut c, _hub, _tap) = setup("no-feed");
        let roots: Vec<B32> = (1..=3).map(|s| keep(&mut e, &mut c, s)).collect();
        e.set_head(&roots[2]).unwrap();
        let local = Hub::local();
        let mut rt = ReadTap::new(Box::new(Silent), local.clone());
        publish_views(&mut rt, &e, 0);
        let v = local.views().expect("views");
        assert_eq!(v.head.at.height, 3);
        assert!(v.above.is_empty() && rt.above.is_empty());
    }

    /// The branch walk keeps the blocks nearest finalized, in height order,
    /// at most `max`, from the head down: a block above them is passed over,
    /// never held.
    #[test]
    fn the_branch_walk_keeps_the_first_blocks_above_finalized() {
        let (mut e, mut c, _hub, _tap) = setup("walk");
        let roots: Vec<B32> = (1..=5).map(|s| keep(&mut e, &mut c, s)).collect();
        assert_eq!(first_above(e.tree(), &roots[4], 2), roots[..2].to_vec());
        assert_eq!(first_above(e.tree(), &roots[4], 10), roots);
        assert_eq!(first_above(e.tree(), &roots[2], 64), roots[..3].to_vec(), "a head below the tip");
        assert_eq!(first_above(e.tree(), &e.tree().base().root, 64), Vec::<B32>::new());
        assert_eq!(first_above(e.tree(), &[0xab; 32], 64), Vec::<B32>::new(), "a root the tree doesn't hold");
    }

    /// One read tap over its publishes: a block above finalized is made
    /// once and reused while it stays above finalized (on the head's branch
    /// or not); one finalized or pruned leaves the cache.
    #[test]
    fn the_head_blocks_are_made_once_and_leave_once_not_above_finalized() {
        let (mut e, mut c, hub, mut tap) = setup("cache");
        let mut rt = ReadTap::new(Box::new(Silent), hub.clone());
        let r1 = keep(&mut e, &mut c, 1);
        let r2 = keep(&mut e, &mut c, 2);
        e.set_head(&r2).unwrap();
        publish_views(&mut rt, &e, 0);
        let first = hub.views().unwrap().above.clone();
        assert_eq!((first.len(), rt.above.len()), (2, 2));
        let r3 = keep(&mut e, &mut c, 3);
        e.set_head(&r3).unwrap();
        publish_views(&mut rt, &e, 0);
        let second = hub.views().unwrap().above.clone();
        assert_eq!(second.len(), 3);
        assert!(Arc::ptr_eq(&first[0], &second[0]) && Arc::ptr_eq(&first[1], &second[1]), "made once, reused");
        // another branch's block as the head: the first branch's stay cached
        let s = sched(vec![]);
        let mut c2 = TestChain::anchored(s.clone(), genesis(&s));
        let b1 = keep(&mut e, &mut c2, 4);
        e.set_head(&b1).unwrap();
        publish_views(&mut rt, &e, 0);
        let mut cached: Vec<B32> = rt.above.keys().copied().collect();
        cached.sort_unstable();
        let mut want = vec![r1, r2, r3, b1];
        want.sort_unstable();
        assert_eq!(cached, want);
        // finalized to 2 on the first branch: 1 and 2 final, b1 pruned
        e.set_head(&r3).unwrap();
        finalize(&mut e, &mut tap, &r2);
        publish_views(&mut rt, &e, 0);
        assert_eq!(rt.above.keys().copied().collect::<Vec<_>>(), vec![r3]);
        assert!(Arc::ptr_eq(&hub.views().unwrap().above[0], &second[2]), "3 still the same block");
    }
}
