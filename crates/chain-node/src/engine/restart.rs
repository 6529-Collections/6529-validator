//! A start (ENGINE.md 3 and 9): the first on a new store from the anchor,
//! or a restart on the store a run left.
//!
//! A restart:
//! 1. checks that the store's anchor is the one this release builds from
//!    its genesis files;
//! 2. takes the finalized state, the finalized block and its Beside from
//!    the store;
//! 3. proves the lists it loads: each roster list its finalized state's
//!    Roster record names, with `roster::verify_list`, and each TDH day
//!    whose `TdhDay` record the state holds, against that record's roots.
//!    A list that fails is dropped and reported; any other roster list is
//!    dropped, and the replay makes again each one a held block's fix
//!    made;
//! 4. replays the stored valid blocks above the finalized one in (slot,
//!    root) order through import, each kept at once, since fork choice's
//!    write for it was durable before it. A block whose header names a rule
//!    version not in force at its slot under this release's schedule, one
//!    an older release kept past an entry it lacked, is left out, known
//!    invalid by its header, and so is every block on it (P61 3.3). The
//!    blocks go depth first by parent, and the tree's head is set to each
//!    block's parent before it is judged and follows it once kept, so its
//!    parent's state is the head's: a chain builds no state, and a fork
//!    one, where the replay goes back to its branch point. Before, the head
//!    stayed at the finalized block and each block built its parent's
//!    state from there, n²/2 block commits for n blocks. A branch point
//!    still costs one build from the finalized block (a state copy and a
//!    commit a block of its depth) until a fork of the state is cheap. The
//!    order changes nothing else: fork choice's restore sorts the blocks
//!    itself, the stores key by day and root, and a double proposal pairs
//!    by root, though past PROPOSALS_PER_SLOT blocks of one key's slot the
//!    ones noted are the first in this order. The replay's end sets the
//!    head back;
//! 5. gives fork choice what its restore reads ([`Opened`]): its last
//!    write and each block's facts, the finalized block's first.
//!
//! The head is the finalized block until fork choice, restored, moves it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use chain_block::anchor::Anchor;
use chain_block::copy::match_bytes;
use chain_exec::consensus::ffg::Finality;
use chain_exec::consensus::{roster, Cx8, NoBls, NoRosters};
use chain_exec::daily::TdhDailyApply;
use chain_exec::tdh::{DayLists, HeldLists};
use chain_exec::typed::{self, BindingScan, TdhDay};
use chain_state::{keys, records, State};
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;

use super::daily::{lists_key, Daily};
use super::finalize::roster_of;
use super::import::{Answer, Pending, Steps, TdhWait, Unread};
use super::tree::{fork_state, Base, Tree};
use super::{Engine, EngineError, NodeBls, Out};
use crate::sm::forkchoice::{NewBlock, Saved, TwoThirds};
use crate::store::{AnchorRecord, BlockInfo, Known, Store};

/// What a start gives fork choice's restore, and what it set aside.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened<P> {
    /// Fork choice's last write; `None` on a first start.
    pub saved: Option<Saved>,
    /// The finalized block's facts, then each replayed block's, in the
    /// order kept. The finalized block's carry no votes: they weigh only
    /// heads at or below it.
    pub blocks: Vec<NewBlock>,
    /// Lists that failed their proof at load or in the replay, dropped:
    /// roster lists by (day, rosterRoot), TDH lists by (day, key).
    pub refused: Vec<(u32, B32)>,
    /// What the replay left other than kept blocks: a block that waits for
    /// this node's TDH day, or one whose parent isn't held.
    pub left: Vec<Out<P>>,
}

fn invariant<E>(why: &'static str) -> impl Fn(E) -> EngineError {
    move |_| EngineError::Invariant(why)
}

/// The start check's part for the imports' files on the node's starting
/// state (P61 1.14): a kind whose scheduled file the release doesn't carry,
/// or carries over its cap (`Imports::unfiled`), must have completed its
/// import in `state`, the anchor's on a new store or the finalized state a
/// restart opens; else the node needs the file and stops, 0x2C27
/// GENESIS_FILES at the kind's first field (4 for `identities`), or its
/// second (5) for a file over the cap. Then the handle corrections' files
/// (P61 "Handle corrections: rule version 13") that
/// state needs at `slot`, its block's: an open run's, then each run an
/// entry activating after `slot` starts, refused 0x2C27 field 8 or 9.
fn imports_started(anchor: &Anchor, state: &dyn chain_state::state::StateView, slot: u64) -> Result<(), EngineError> {
    match chain_exec::import::check_started_at(state, &anchor.start.imports, slot).map_err(|e| EngineError::halt(&e))? {
        None => Ok(()),
        Some(r) => {
            Err(EngineError::Halt { code: chain_tx::codes::GENESIS_FILES, why: format!("field {}: {r}", r.field()) })
        }
    }
}

impl<S: Store, P: Clone + Ord + core::fmt::Debug> Engine<S, P> {
    /// Starts the engine on `store`: from the anchor on a new store, else a
    /// restart (the module doc). `anchor` is the one this release builds
    /// from its genesis files (`anchor::build_pinned`), whose start check
    /// the engine keeps; `own` names this node as the sender of the blocks
    /// it replays.
    pub fn open(
        store: S,
        anchor: &Anchor,
        sched: Schedule,
        bls: Arc<dyn NodeBls + Send + Sync>,
        daily: Arc<dyn Daily + Send + Sync>,
        own: P,
    ) -> Result<(Engine<S, P>, Opened<P>), EngineError> {
        if store.anchor().is_none() {
            // The anchor's state is slot 0's.
            imports_started(anchor, &anchor.state, 0)?;
            let e = Engine::from_anchor(store, anchor, sched, bls, daily)?;
            let first = e.base_block()?;
            return Ok((e, Opened { saved: None, blocks: vec![first], refused: Vec::new(), left: Vec::new() }));
        }
        // The start check's pin on a restart (8.1), first: the chain's
        // genesisMix, which its anchor drew from its genesis files' root,
        // must be the anchor mix of the files this release's anchor was
        // built from. A store of another genesis stops here, 0x2C27 field 2.
        let held = chain_state::randao::state(store.finalized_state())
            .map_err(invariant("a finalized state with no RandaoState"))?;
        if held.genesis_mix != anchor.mix {
            return Err(EngineError::Halt {
                code: chain_tx::codes::GENESIS_FILES,
                why: "field 2: the store's genesisMix is not the anchor mix of this release's genesis files".into(),
            });
        }
        let ours = AnchorRecord {
            chain_activation_id: anchor.chain_activation_id,
            root: anchor.root,
            genesis_files_root: anchor.genesis_files_root,
        };
        if store.anchor() != Some(ours) {
            return Err(EngineError::Invariant("the store holds another anchor than this release's"));
        }
        let network_id = sched.rules_at(0).ok_or(EngineError::Invariant("a schedule with no entry 0"))?.network_id;
        let fin = store.finalized().ok_or(EngineError::Invariant("a store with an anchor and no finalized state"))?;
        let Some(Known::Valid(info)) = store.known(&fin.root) else {
            return Err(EngineError::Invariant("a finalized block the store doesn't hold as valid"));
        };
        let beside = store.beside(&fin.root)?.ok_or(EngineError::Invariant("a finalized block with no Beside"))?;
        imports_started(anchor, store.finalized_state(), info.slot)?;
        let state = fork_state(store.finalized_state());
        let base = Base { root: fin.root, slot: info.slot, height: info.height, beside, state };
        let tdh_from = crate::tdh_from::switch_slot(&network_id, &sched);
        let mut e = Engine {
            store,
            sched,
            network_id,
            start: anchor.start.clone(),
            bls,
            daily,
            tree: Tree::new(base),
            synced: Default::default(),
            tdh: HeldLists::new(),
            ahead: None,
            tdh_from,
            tdh_marks: Default::default(),
            now_slot: 0,
            pool: super::import::Pool::new(),
            steps: Steps::new(),
            tdh_wait: TdhWait::new(),
            tdh_checked: Default::default(),
            checked: Default::default(),
            proposals: Default::default(),
            trusted: 0,
            trusted_roots: Default::default(),
            trust_grew: false,
            release_floor: None,
            off_branch: Default::default(),
            lists_missing_said: Default::default(),
            wanted: Default::default(),
            compared: Default::default(),
            lineage: Default::default(),
            let_go: Default::default(),
            live_wanted: Default::default(),
            lists_said: Default::default(),
            own_checked: Default::default(),
            membership: None,
            lists_asked: Default::default(),
        };
        let mut refused = e.load_rosters()?;
        refused.extend(e.load_tdh()?);
        if let Some(index) = e.daily.profile_history() {
            index.restart(&e.store, &e.sched, &e.tdh);
        }
        let mut blocks = vec![e.base_block()?];
        let left = e.replay(own, &mut blocks, &mut refused)?;
        // The replay leaves the head at the finalized block: the points are
        // the finalized block's set until fork choice's restore sets the
        // head.
        e.sync_points()?;
        let saved = e.store.saved();
        Ok((e, Opened { saved, blocks, refused, left }))
    }

    /// The finalized block's facts for fork choice, from its post-state.
    fn base_block(&self) -> Result<NewBlock, EngineError> {
        let b = self.tree.base();
        let Some(Known::Valid(info)) = self.store.known(&b.root) else {
            return Err(EngineError::Invariant("a finalized block the store doesn't hold as valid"));
        };
        let parent_slot = match self.store.known(&info.parent) {
            Some(Known::Valid(p)) => p.slot,
            _ => 0,
        };
        let f = typed::get::<Finality, _>(&b.state, &keys::finality()).map_err(|e| EngineError::halt(&e))?;
        let cx = Cx8 {
            slot: b.slot,
            parent_slot,
            parent_root: info.parent,
            sched: &self.sched,
            names: &Unread,
            bls: &NoBls,
            rosters: &NoRosters,
        };
        let (uj, uf) =
            chain_exec::consensus::ffg::unrealized(&b.state, &cx, &b.root).map_err(|e| EngineError::halt(&e))?;
        Ok(NewBlock {
            root: b.root,
            slot: b.slot,
            parent: info.parent,
            arrival_ms: 0,
            justified: f.curr_justified,
            finalized: f.finalized,
            unrealized_justified: uj,
            unrealized_finalized: uf,
            faults: Vec::new(),
            votes: Vec::new(),
            two_thirds: TwoThirds::default(),
            // A restart starts with no boost, which alone reads a rank.
            rank: 0,
        })
    }

    /// Keeps each roster list the finalized state's Roster records name
    /// once `verify_list` proves it, and each a NETWORK proposal of that
    /// state names by its day and top (rule version 19, 8.1) once
    /// `verify_kept` proves it against the proposal's snapshot, and drops
    /// every other: the ones a held block's fix made come again from the
    /// replay. Gives the lists that failed their proof.
    fn load_rosters(&mut self) -> Result<Vec<(u32, B32)>, EngineError> {
        let halt = |e: chain_exec::ExecError| EngineError::halt(&e);
        let named = chain_exec::handlers::network::lists_named(&self.tree.base().state).map_err(halt)?;
        let mut refused = Vec::new();
        for (day, root) in self.store.rosters() {
            let proved = list_proof(&self.store, &self.tree.base().state, &named, day, &root)?;
            match proved {
                Some(true) => {}
                Some(false) => {
                    refused.push((day, root));
                    self.store.drop_roster(day, &root)?;
                }
                None => self.store.drop_roster(day, &root)?,
            }
        }
        Ok(refused)
    }

    /// Loads for execution each TDH day the finalized state reads
    /// (`tdh::days_read`), each against the record that names it: a
    /// `TdhDay` record's roots and counts, and the key of the item that
    /// applied it; the binding pass's copied roots and counts while it runs
    /// (`BindingScan`), which outlive `TdhDay[N]`; or a live proposal's
    /// wallet root. The store's lists of the day are found by day. Lists
    /// that fail are dropped and given back. A day above the finalized
    /// state's comes again with the replay, from the block that applies it,
    /// whose step 7 takes the lists the store kept for it.
    fn load_tdh(&mut self) -> Result<Vec<(u32, B32)>, EngineError> {
        let halt = |e: chain_exec::ExecError| EngineError::halt(&e);
        let state = &self.tree.base().state;
        let read = chain_exec::tdh::days_read(state).map_err(halt)?;
        // What each day read must give: its full roots, with the item's key
        // where a TdhDay names it, or a wallet root alone.
        let mut want: BTreeMap<u32, Vec<Want>> = BTreeMap::new();
        for &(day, wallet_root) in &read {
            let k = keys::tdh_day(day);
            let w = if records::exists(state, &k).map_err(invariant("the finalized state's TdhDay"))? {
                let d = typed::get::<TdhDay, _>(state, &k).map_err(halt)?;
                Want::Day(DayLists::of(day, &d), lists_key(&item_of(day, &d)))
            } else {
                Want::Wallet(wallet_root)
            };
            want.entry(day).or_default().push(w);
        }
        let scan = typed::get::<BindingScan, _>(state, &keys::binding_scan()).map_err(halt)?;
        if scan.scan_day != 0 {
            let roots = DayLists {
                day: scan.scan_day,
                wallet_root: scan.wallet_root,
                wallet_count: scan.wallet_count,
                changes_root: scan.changes_root,
                changes_count: scan.changes_count,
                pairs_root: scan.pairs_root,
                pairs_count: scan.pairs_count,
                actors_root: scan.actors_root,
                actors_count: scan.actors_count,
            };
            want.entry(scan.scan_day).or_default().push(Want::Roots(roots));
        }
        let mut refused = Vec::new();
        for (day, key) in self.store.tdh_days() {
            let Some(wants) = want.get(&day) else { continue };
            let Some(lists) = self.store.tdh(day, &key).cloned() else { continue };
            let mut trial = HeldLists::new();
            let roots = trial.insert_lists(day, lists.clone()).ok();
            let good = roots.is_some_and(|r| {
                wants.iter().all(|w| match w {
                    Want::Day(d, k) => r == *d && *k == key,
                    Want::Roots(d) => r == *d,
                    Want::Wallet(w) => r.wallet_root == *w,
                })
            });
            if good {
                if self.tdh.roots(day).is_none() {
                    self.tdh.insert_lists(day, lists).map_err(halt)?;
                }
            } else {
                refused.push((day, key));
                self.store.drop_tdh(day, &key)?;
            }
        }
        Ok(refused)
    }

    /// Replays each stored valid block above the finalized one, depth first
    /// by parent ([`depth_first`]), through import, keeping each at once;
    /// each kept block's facts go to `blocks`. The tree's head is each
    /// block's parent when it is judged (module doc, step 4). Gives what
    /// else the replay left.
    fn replay(
        &mut self,
        own: P,
        blocks: &mut Vec<NewBlock>,
        refused: &mut Vec<(u32, B32)>,
    ) -> Result<Vec<Out<P>>, EngineError> {
        let above = self.store.valid_above(self.tree.base().slot);
        let now_slot = above.iter().map(|b| b.slot).max().unwrap_or(0);
        let mut left = Vec::new();
        for info in depth_first(above) {
            if self.tree.holds(&info.root) {
                continue;
            }
            let bytes = self.store.block_bytes(&info.root)?.ok_or(EngineError::Invariant("a stored block's bytes"))?;
            // A block an older release kept under a schedule that lacked a
            // later entry this release holds: its header's rule version
            // isn't the one in force at its slot here, so it is invalid
            // under this release (3.3), and so is every block on it. It is
            // left out of the replay, known invalid by its header; the
            // chain's own blocks of those slots come again from peers.
            let m = match match_bytes(&bytes, &self.network_id, &self.sched, &*self.bls) {
                Err(chain_block::copy::BadCopy::RuleVersion(_)) => {
                    self.lineage.insert(info.root, true);
                    continue;
                }
                m => m.map_err(invariant("a stored block that is a bad copy"))?,
            };
            if m.root() != info.root {
                return Err(EngineError::Invariant("a stored block's bytes of another root"));
            }
            let h = &m.block().header;
            if self.sched.rules_at(h.slot).map(|r| r.version) != Some(h.rule_version) {
                self.lineage.insert(info.root, true);
                continue;
            }
            // Its parent's state is the head's: on a chain the head is there
            // already; at a fork the replay went back, and builds it once.
            if info.parent != self.tree.head() && self.tree.holds(&info.parent) {
                self.tree.set_head(&info.parent)?;
            }
            let first = Pending { m, bytes, from: own.clone(), received_ms: 0 };
            let mut out = Vec::new();
            self.drain(VecDeque::from([first]), now_slot, &mut Answer(None), &mut out)?;
            let mut queue = VecDeque::from(out);
            while let Some(o) = queue.pop_front() {
                match o {
                    Out::Checked { root, block } => {
                        blocks.push(*block);
                        queue.extend(self.keep(&root, now_slot)?);
                        // On to it, its diff committed in place. A block
                        // that waited in the pool for its parent (one
                        // behind a TDH day's wait) was judged already.
                        if self.tree.holds(&root) {
                            self.tree.follow(&root)?;
                        }
                    }
                    Out::Kept { .. } => {}
                    Out::ListsRefused { day, key } => refused.push((day, key)),
                    Out::Invalid { .. } | Out::BadCopy { .. } => {
                        return Err(EngineError::Invariant("a stored valid block replays as not valid"));
                    }
                    other => left.push(other),
                }
            }
        }
        // The head the start leaves: the finalized block, until fork
        // choice's restore moves it, one walk from the finalized block.
        // Setting it back copies the finalized state once (a fork of the
        // state is a copy today); worth leaving the head where the restore
        // will want it once a fork is cheap.
        let base = self.tree.base().root;
        self.tree.set_head(&base)?;
        Ok(left)
    }
}

/// `blocks` (in (slot, root) order) depth first by parent: each after its
/// parent, a parent's children in (slot, root) order, each branch to its
/// end before the next; a block whose parent isn't among them starts a
/// branch, in (slot, root) order. A parent's slot is below its child's, so
/// each block comes once.
fn depth_first(blocks: Vec<BlockInfo>) -> Vec<BlockInfo> {
    let roots: BTreeSet<B32> = blocks.iter().map(|b| b.root).collect();
    let mut children: BTreeMap<B32, Vec<usize>> = BTreeMap::new();
    let mut starts = Vec::new();
    for (i, b) in blocks.iter().enumerate() {
        if roots.contains(&b.parent) {
            children.entry(b.parent).or_default().push(i);
        } else {
            starts.push(i);
        }
    }
    let mut order = Vec::with_capacity(blocks.len());
    let mut stack: Vec<usize> = starts.into_iter().rev().collect();
    while let Some(i) = stack.pop() {
        order.push(i);
        if let Some(c) = children.get(&blocks[i].root) {
            stack.extend(c.iter().rev());
        }
    }
    debug_assert_eq!(order.len(), blocks.len(), "each block once: a parent's slot is below its child's");
    let mut slots: Vec<Option<BlockInfo>> = blocks.into_iter().map(Some).collect();
    order.into_iter().filter_map(|i| slots.get_mut(i).and_then(Option::take)).collect()
}

/// What a restart makes of day `day`'s roster list kept under `root`:
/// `Some` and whether it proves, against `base`'s Roster record of the day
/// when that names `root` (`verify_list`), else against the snapshot in
/// `named`, a NETWORK proposal's of `base`, whose day and top the store
/// finds it under (`verify_kept`, rule version 19); `None` when neither
/// names it.
pub(super) fn list_proof<S: Store + ?Sized>(
    store: &S,
    base: &State,
    named: &BTreeSet<roster::Snapshot>,
    day: u32,
    root: &B32,
) -> Result<Option<bool>, EngineError> {
    let record = roster_of(base, day)?;
    let snapshot = named.iter().find(|s| s.day == day && store.roster_at(day, &s.top) == Some(*root));
    Ok(match (&record, snapshot, store.roster(day, root)) {
        (Some(r), _, Some(l)) if r.roster_root == *root => Some(roster::verify_list(day, r, l).is_ok()),
        (_, Some(s), Some(l)) => Some(roster::verify_kept(root, s, l).is_ok()),
        _ => None,
    })
}

/// What a TDH day the finalized state reads must give at a restart.
enum Want {
    /// A `TdhDay` record's roots and counts, under its item's key.
    Day(DayLists, B32),
    /// The binding pass's copied roots and counts.
    Roots(DayLists),
    /// A live proposal's snapshot: its wallet root.
    Wallet(B32),
}

/// The TDH_DAILY_APPLY item that applied day `day`, from its `TdhDay`
/// record, which holds every field but the day.
pub(super) fn item_of(day: u32, d: &TdhDay) -> TdhDailyApply {
    TdhDailyApply {
        cycle_day: day,
        boundary: d.boundary,
        tdh_rule_id: d.tdh_rule_id,
        cutoff_number: d.cutoff_number,
        cutoff_hash: d.cutoff_hash,
        cutoff_timestamp: d.cutoff_timestamp,
        wallet_root: d.wallet_root,
        wallet_count: d.wallet_count,
        identity_count: d.identity_count,
        total_tdh: d.total_tdh,
        token_root: d.token_root,
        token_count: d.token_count,
        changes_root: d.changes_root,
        changes_count: d.changes_count,
        pairs_root: d.pairs_root,
        pairs_count: d.pairs_count,
        actors_root: d.actors_root,
        actors_count: d.actors_count,
    }
}

#[cfg(test)]
mod kept_tests {
    //! Rule version 19 (8.1): a NETWORK proposal keeps its snapshot's
    //! roster list past its day's Roster record, to its PROPOSAL_END.
    //! Finalization keeps the list it names by day and top, and a restart
    //! loads it once `verify_kept` proves it against the proposal's
    //! snapshot; a list no snapshot names by its top is dropped.

    use super::*;
    use crate::engine::finalize::unnamed_rosters;
    use crate::store::mem::MemStore;
    use chain_exec::consensus::RosterEntry;
    use chain_exec::handlers::{network, proposal_actions};
    use chain_exec::typed::{Proposal, Proposal2, Roster, WeightSum};

    const D: u32 = 20_480;

    /// `n` keys of weights 10 to 10n, one account each, ascending by keyId:
    /// the key of pubkey byte `first` on its first day, the rest active.
    fn list(n: u8, first: u8) -> Vec<RosterEntry> {
        let mut l: Vec<RosterEntry> = (1..=n)
            .map(|i| RosterEntry {
                key_id: chain_tx::consensus::validator_key_id(&[i; 48]),
                pubkey: [i; 48],
                account: [100 + i; 32],
                weight: 10 * u64::from(i),
                first: i == first,
                active: i != first,
            })
            .collect();
        l.sort_by_key(|e| e.key_id);
        l
    }

    /// Day `day`'s Roster record of list `l`.
    fn record(day: u32, l: &[RosterEntry]) -> Roster {
        let top = roster::top_of(l).unwrap();
        let w: u64 = l.iter().map(|e| e.weight).sum();
        let f: u64 = l.iter().filter(|e| e.first).map(|e| e.weight).sum();
        let x: u64 = l.iter().filter(|e| e.active).map(|e| e.weight).sum();
        let keys = l.len() as u32;
        Roster { roster_root: roster::root(day, keys, &top, w, x, f), top, keys, accounts: keys, w, x, f, flags: 0 }
    }

    /// A NETWORK proposal of day `day` whose snapshot is record `r`'s, in
    /// `s` under id byte `id`.
    fn propose(s: &mut State, id: u8, day: u32, r: &Roster) {
        let p = Proposal2 {
            account: network::account(),
            snapshot_day: day,
            snapshot_root: r.top,
            snapshot_total: r.w - r.f,
            snapshot_keys: r.keys,
            snapshot_active: r.x,
            status: Proposal::OPEN,
            sums: vec![WeightSum::default()],
            ..Proposal2::default()
        };
        proposal_actions::put(s, &[id; 32], &p).unwrap();
    }

    #[test]
    fn finalization_keeps_the_list_a_network_proposal_names() {
        let (a, b) = (list(4, 2), list(3, 0));
        let (ra, rb) = (record(D, &a), record(D + 1, &b));
        let mut store = MemStore::new();
        store.put_roster(D, &ra.roster_root, &a).unwrap();
        store.put_roster(D + 1, &rb.roster_root, &b).unwrap();
        let none = BTreeSet::new();
        // No Roster record names either list, nor any proposal: both go.
        let mut s = State::new();
        assert_eq!(unnamed_rosters(&store, &s, &none).unwrap(), [(D, ra.roster_root), (D + 1, rb.roster_root)]);
        // A NETWORK proposal of day D keeps D's list, its record gone.
        propose(&mut s, 1, D, &ra);
        assert_eq!(unnamed_rosters(&store, &s, &none).unwrap(), [(D + 1, rb.roster_root)]);
        // One of another top, or of another day, names neither.
        let mut t = State::new();
        propose(&mut t, 1, D, &Roster { top: [9; 32], ..ra.clone() });
        assert_eq!(unnamed_rosters(&store, &t, &none).unwrap().len(), 2, "another top");
        let mut u = State::new();
        propose(&mut u, 1, D + 1, &ra);
        assert_eq!(unnamed_rosters(&store, &u, &none).unwrap().len(), 2, "another day");
    }

    #[test]
    fn a_restart_loads_a_kept_list_only_as_its_snapshot_proves_it() {
        let a = list(4, 2);
        let ra = record(D, &a);
        let mut store = MemStore::new();
        store.put_roster(D, &ra.roster_root, &a).unwrap();
        let mut s = State::new();
        propose(&mut s, 1, D, &ra);
        let named = network::lists_named(&s).unwrap();
        assert_eq!(list_proof(&store, &s, &named, D, &ra.roster_root).unwrap(), Some(true));
        // Its record in place, the record proves it, and no proposal is
        // needed.
        let mut r = State::new();
        typed::put(&mut r, &keys::roster(D), &ra).unwrap();
        assert_eq!(list_proof(&store, &r, &BTreeSet::new(), D, &ra.roster_root).unwrap(), Some(true));
        // A snapshot of the list's top whose X is not the list's: refused.
        let mut t = State::new();
        propose(&mut t, 1, D, &Roster { x: ra.x + 1, ..ra.clone() });
        let off = network::lists_named(&t).unwrap();
        assert_eq!(list_proof(&store, &t, &off, D, &ra.roster_root).unwrap(), Some(false));
        // The list under another root: refused by its root.
        let mut moved = MemStore::new();
        moved.put_roster(D, &[7; 32], &a).unwrap();
        assert_eq!(list_proof(&moved, &s, &named, D, &[7; 32]).unwrap(), Some(false));
        // An entry changed: its top is no snapshot's, so no proposal names
        // it and it is not loaded.
        let mut changed = a.clone();
        changed[0].weight += 1;
        let mut other = MemStore::new();
        other.put_roster(D, &ra.roster_root, &changed).unwrap();
        assert_eq!(list_proof(&other, &s, &named, D, &ra.roster_root).unwrap(), None);
        // Nothing names it.
        assert_eq!(list_proof(&store, &State::new(), &BTreeSet::new(), D, &ra.roster_root).unwrap(), None);
    }
}

#[cfg(test)]
mod order_tests {
    use super::*;

    fn b(root: u8, parent: u8, slot: u64) -> BlockInfo {
        BlockInfo { root: [root; 32], parent: [parent; 32], slot, height: 0, day: 0 }
    }

    /// Each branch to its end before the next, children in (slot, root)
    /// order, a block with no parent among them a branch of its own, and
    /// every block once.
    #[test]
    fn the_replay_goes_depth_first_by_parent() {
        // 1 on the finalized block 0; 2 and 3 on 1; 4 on 2; 5 on 3; 6 on
        // 2; 9 on a block not among them (left out by its rule version).
        let blocks = vec![b(1, 0, 1), b(2, 1, 2), b(3, 1, 3), b(4, 2, 4), b(9, 8, 4), b(5, 3, 5), b(6, 2, 6)];
        let order: Vec<u8> = depth_first(blocks).iter().map(|x| x.root[0]).collect();
        assert_eq!(order, [1, 2, 4, 6, 3, 5, 9]);
        assert!(depth_first(Vec::new()).is_empty());
    }
}
