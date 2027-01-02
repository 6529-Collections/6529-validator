//! The tree and import on chain-block's test chain (`chain_block::testing`):
//! blocks built as their proposers build them, sent to the engine as a
//! peer's bytes and judged as any node judges them, beside a chain that
//! applies the same blocks in its own replay. The tests keep each checked
//! block as the driver does once fork choice's write is durable.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use chain_block::copy::BadCopy;
use chain_block::frame::Invalid;
use chain_block::testing::{
    authorization, genesis, holder_of, sched, tdh_day_of, tdh_day_with, tdh_lists, tdh_lists_of, validator,
    validator_wallets, Body, Chain, Keyed, Owned, N0,
};
use chain_block::validity::Invalid as Rule;
use chain_tx::codes::SLOT_NOT_ABOVE_PARENT;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;

use super::daily::{lists_key, Daily, GivenDays, OwnDay};
use super::import::{Copy, LET_GO_KEPT, LET_GO_PER_PEER, POOL_FIRST, POOL_FIRST_PER_PEER, POOL_MAX, POOL_PER_PEER};
use super::tree::Moved;
use super::*;
use crate::sm::forkchoice::{self, ChainCheckpoint, NewBlock};
use crate::store::mem::MemStore;
use crate::store::{Known, Store, StoreError};
use chain_exec::typed::{self, Roster};

/// Days the test gives while the engine runs, the days the engine gave
/// back as the chain's (`Daily::chain_day`), and the days it asked to be
/// made again on the chain's day before (`Daily::follow_applied`), which
/// this makes as the daily path would.
#[derive(Default)]
struct Days(Mutex<GivenDays>, Mutex<Vec<OwnDay>>, Mutex<Vec<u32>>);

impl Daily for Days {
    fn day(&self, day: u32) -> Option<Arc<OwnDay>> {
        self.0.lock().unwrap().day(day)
    }

    fn chain_day(&self, item: &chain_exec::daily::TdhDailyApply, lists: &chain_exec::tdh::Lists) {
        self.1.lock().unwrap().push(OwnDay { item: *item, lists: lists.clone() });
    }

    fn follow_applied(&self, before: &chain_exec::daily::TdhDailyApply, leaves: &[chain_exec::tdh::TdhLeaf]) {
        let next = before.cycle_day + 1;
        self.2.lock().unwrap().push(next);
        if let Some(fresh) = self.day(next).and_then(|own| super::daily::derive::with_changes(&own, leaves).ok()) {
            self.give(next, fresh);
        }
    }
}

impl Days {
    fn give(&self, day: u32, own: OwnDay) {
        self.0.lock().unwrap().give(day, own);
    }

    /// The days given back as the chain's, in order.
    fn chain(&self) -> Vec<OwnDay> {
        self.1.lock().unwrap().clone()
    }
}

type Eng = Engine<MemStore, u8>;

/// An engine on a new store and a chain, each from the anchor of `s`.
fn start(s: Schedule) -> (Eng, Chain, Arc<Days>) {
    let days = Arc::new(Days::default());
    let e = Engine::from_anchor(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), days.clone()).unwrap();
    (e, Chain::anchored(s.clone(), genesis(&s)), days)
}

fn logs() -> (Eng, Chain, Arc<Days>) {
    start(sched(vec![]))
}

/// `b`'s bytes from peer `from` at `now_slot`: what came of them, and the
/// one gossip verdict.
fn send(e: &mut Eng, b: &Owned, from: u8, now_slot: u64) -> (Vec<Out<u8>>, Gossip) {
    let mut given = Vec::new();
    let copy = Copy { bytes: b.block.encode(), from, received_ms: 1_000 };
    let out = e.receive(copy, now_slot, &mut |g| given.push(g)).unwrap();
    assert_eq!(given.len(), 1, "one verdict a copy: {given:?}");
    (out, given[0])
}

/// `out` with each checked block kept, as the driver keeps it, and what
/// keeping it gave in its place.
fn drive(e: &mut Eng, out: Vec<Out<u8>>, now_slot: u64) -> Vec<Out<u8>> {
    let mut all = Vec::new();
    for o in out {
        match o {
            Out::Checked { root, .. } => {
                let more = e.keep(&root, now_slot).unwrap();
                all.extend(drive(e, more, now_slot));
            }
            // The test chain's forks have one proposer sign two blocks of a
            // slot; their own test checks those.
            Out::DoubleProposal { .. } => {}
            other => all.push(other),
        }
    }
    all
}

/// `send`, each checked block kept.
fn sent(e: &mut Eng, b: &Owned, from: u8, now_slot: u64) -> (Vec<Out<u8>>, Gossip) {
    let (out, g) = send(e, b, from, now_slot);
    (drive(e, out, now_slot), g)
}

/// Builds the block at `slot` on `c` and applies it there.
fn next(c: &mut Chain, slot: u64, body: Body) -> Owned {
    let b = c.build(slot, body);
    c.apply(&b);
    b
}

fn kept(roots: &[B32]) -> Vec<Out<u8>> {
    roots.iter().map(|root| Out::Kept { root: *root }).collect()
}

#[test]
fn blocks_in_order_are_kept_and_the_head_is_their_state() {
    let (mut e, mut c, _) = logs();
    let mut roots = Vec::new();
    for slot in 1..=4 {
        let b = next(&mut c, slot, Body::default());
        assert_eq!(sent(&mut e, &b, 1, slot), (kept(&[b.root()]), Gossip::Accept));
        assert_eq!(e.store().block_bytes(&b.root()).unwrap(), Some(b.block.encode()));
        roots.push(b.root());
    }
    assert_eq!(e.tree().len(), 4);
    for r in &roots {
        assert!(matches!(e.store().known(r), Some(Known::Valid(_))));
        assert_eq!(e.tree().get(r).unwrap().arrival_ms, 1_000);
    }
    // The head stays until fork choice moves it.
    assert_eq!(e.tree().head(), e.tree().base().root);
    assert_eq!(e.set_head(&roots[3]).unwrap().moved, Moved::Forward { blocks: 4 });
    assert_eq!(e.tree().head_state().entries().unwrap(), c.state.entries().unwrap());
    assert_eq!(e.set_head(&roots[3]).unwrap().moved, Moved::Stayed);
}

#[test]
fn a_checked_block_writes_nothing_until_it_is_kept() {
    // 8.8: fork choice's write for a block's event is durable no later than
    // the block, so the engine writes the block only when the driver keeps
    // it. Until then it is held: a copy of it is Accept, a block on it
    // waits with no fetch.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    let b2 = next(&mut c, 2, Body::default());
    let (out, g) = send(&mut e, &b1, 1, 1);
    let zero = ChainCheckpoint { epoch: 0, root: [0; 32] };
    let facts = NewBlock {
        root: b1.root(),
        slot: 1,
        parent: e.tree().base().root,
        arrival_ms: 1_000,
        justified: zero,
        finalized: zero,
        unrealized_justified: zero,
        unrealized_finalized: zero,
        ..NewBlock::default()
    };
    assert_eq!((out, g), (vec![Out::Checked { root: b1.root(), block: Box::new(facts) }], Gossip::Accept));
    assert_eq!(e.store().known(&b1.root()), None);
    assert!(!e.tree().holds(&b1.root()));
    let dup = vec![Out::Dropped { root: b1.root(), why: Dropped::Duplicate }];
    assert_eq!(send(&mut e, &b1, 2, 1), (dup, Gossip::Accept));
    assert_eq!(send(&mut e, &b2, 2, 2).0, vec![Out::Waiting { root: b2.root(), wait: Wait::Parent(b1.root()) }]);
    // Kept: the block, then the one that waited on it.
    let more = e.keep(&b1.root(), 2).unwrap();
    assert_eq!(more[0], Out::Kept { root: b1.root() });
    assert!(matches!(more[1], Out::Checked { root, .. } if root == b2.root()));
    assert!(matches!(e.store().known(&b1.root()), Some(Known::Valid(_))));
    assert!(e.keep(&b1.root(), 2).is_err(), "kept once");
    // Fork choice refuses b2: discarded, unmarked, a copy judged again.
    assert_eq!(e.discard(&b2.root()), vec![]);
    assert_eq!(e.store().known(&b2.root()), None);
    assert_eq!(sent(&mut e, &b2, 3, 2).0, kept(&[b2.root()]));
}

#[test]
fn a_blocks_lists_are_written_before_the_block() {
    // A block's roster lists go to the store before the block, so a crash
    // between leaves no block whose lists are gone. A store that refuses
    // the block (its day sealed) shows the order: the fix's list is there.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    let b2 = next(&mut c, 2, Body::default());
    sent(&mut e, &b1, 1, 1);
    let (out, _) = send(&mut e, &b2, 1, 2);
    let lists = e.store().rosters();
    e.store_mut().seal(N0).unwrap();
    assert!(matches!(e.keep(&b2.root(), 2), Err(EngineError::Store(StoreError::Sealed(N0)))), "{out:?}");
    let fixed: Vec<(u32, B32)> = e.store().rosters().into_iter().filter(|k| !lists.contains(k)).collect();
    assert_eq!(fixed.len(), 1, "slot 2's fix, kept before the block");
    assert_eq!(fixed[0].1, c.roster_root(fixed[0].0));
    assert_eq!(e.store().known(&b2.root()), None);
}

#[test]
fn a_block_before_its_parent_waits_and_follows_it() {
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    let b2 = next(&mut c, 2, Body::default());
    let b3 = next(&mut c, 3, Body::default());
    let (out, g) = send(&mut e, &b3, 1, 3);
    assert_eq!(g, Gossip::Ignore, "not forwarded before its copy check");
    assert_eq!(
        out,
        vec![Out::Waiting { root: b3.root(), wait: Wait::Parent(b2.root()) }, Out::Fetch { root: b2.root(), from: 1 }]
    );
    let (out, _) = send(&mut e, &b2, 2, 3);
    assert_eq!(
        out,
        vec![Out::Waiting { root: b2.root(), wait: Wait::Parent(b1.root()) }, Out::Fetch { root: b1.root(), from: 2 }]
    );
    // b1's own parent is the anchor: it goes in, and b2 then b3 after it.
    assert_eq!(sent(&mut e, &b1, 3, 3), (kept(&[b1.root(), b2.root(), b3.root()]), Gossip::Accept));
    assert!(e.pool().is_empty());
    e.set_head(&b3.root()).unwrap();
    assert_eq!(e.tree().head_state().entries().unwrap(), c.state.entries().unwrap());
}

#[test]
fn a_block_whose_slot_hasnt_begun_waits_for_it() {
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    let b2 = next(&mut c, 2, Body::default());
    assert_eq!(send(&mut e, &b1, 1, 0), (vec![Out::Waiting { root: b1.root(), wait: Wait::Slot(1) }], Gossip::Ignore));
    assert_eq!(send(&mut e, &b2, 1, 0), (vec![Out::Waiting { root: b2.root(), wait: Wait::Slot(2) }], Gossip::Ignore));
    assert_eq!(e.steps().computed(), 0, "no slot processing for a slot not begun");
    assert_eq!(e.slot_began(0).unwrap(), vec![]);
    let out = e.slot_began(1).unwrap();
    assert_eq!(drive(&mut e, out, 1), kept(&[b1.root()]));
    let out = e.slot_began(2).unwrap();
    assert_eq!(drive(&mut e, out, 2), kept(&[b2.root()]));
}

/// Give distinct test parents the same initial state.
fn remember_step(steps: &mut Steps, c: &Chain, tag: u8, slot: u64) {
    let root = [tag; 32];
    let parent = chain_block::frame::Parent::new(&c.state, root, c.slot, c.height, &c.beside);
    steps.put(root, chain_block::frame::slot_step(&parent, slot, &c.inputs()).unwrap());
}

fn full_step_cache(c: &Chain) -> Steps {
    let mut steps = Steps::new();
    for tag in 0..u8::try_from(import::STEPS_MAX).unwrap() {
        remember_step(&mut steps, c, tag, 2);
    }
    steps
}

#[test]
fn step_cache_keeps_an_earlier_slot_and_refreshes_hits() {
    let c = Chain::logs();
    let mut steps = full_step_cache(&c);
    let mut other = steps.clone();
    assert!(steps.get(&[0; 32], 2).is_some());
    assert!(steps.get(&[1; 32], 1).is_none());
    remember_step(&mut steps, &c, 0, 1);
    assert_eq!(steps.len(), import::STEPS_MAX);
    assert!(steps.get(&[0; 32], 1).is_some());
    assert!(steps.get(&[0; 32], 2).is_some());
    assert!(steps.get(&[1; 32], 2).is_none());

    // The lookup in the original left the clone's order alone.
    remember_step(&mut other, &c, 0, 1);
    assert!(other.get(&[0; 32], 2).is_none());
    assert!(other.get(&[1; 32], 2).is_some());
}

#[test]
fn step_cache_refreshes_replacements_and_prunes_in_order() {
    let c = Chain::logs();
    let mut steps = full_step_cache(&c);
    remember_step(&mut steps, &c, 0, 2);
    assert_eq!(steps.len(), import::STEPS_MAX);
    steps.retain(|p| *p != [1; 32]);
    assert_eq!(steps.len(), import::STEPS_MAX - 1);
    remember_step(&mut steps, &c, 0, 1);
    remember_step(&mut steps, &c, 1, 1);
    assert_eq!(steps.len(), import::STEPS_MAX);
    assert!(steps.get(&[0; 32], 2).is_some());
    assert!(steps.get(&[1; 32], 2).is_none());
    assert!(steps.get(&[2; 32], 2).is_none());
    assert!(steps.get(&[1; 32], 1).is_some());
    assert_eq!(steps.computed(), 0);
}

#[test]
fn a_bad_copy_never_marks_its_root_and_its_slot_step_is_kept() {
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    // Field 14 by another key: the same root, a bad copy.
    let forged = b1.with(|b| b.signer = [0x99; 48]);
    assert_eq!(forged.root(), b1.root());
    let bad = Out::BadCopy { root: Some(b1.root()), why: BadCopy::Signature, from: 7 };
    assert_eq!(send(&mut e, &forged, 7, 1), (vec![bad.clone()], Gossip::Reject));
    assert_eq!(e.store().known(&b1.root()), None, "a bad copy never marks its root");
    assert_eq!(e.steps().computed(), 1);
    // Another bad copy of the slot reuses the step: no slot processing.
    let forged = b1.with(|b| b.signer = [0x98; 48]);
    assert_eq!(send(&mut e, &forged, 7, 1), (vec![bad], Gossip::Reject));
    assert_eq!(e.steps().computed(), 1);
    // The good copy goes in on the same step.
    assert_eq!(sent(&mut e, &b1, 2, 1), (kept(&[b1.root()]), Gossip::Accept));
    assert_eq!(e.steps().computed(), 1);
    assert!(e.steps().get(&e.tree().base().root, 1).is_some());
}

#[test]
fn an_invalid_block_is_marked_and_its_children_dropped() {
    let (mut e, c, _) = logs();
    let b1 = c.build(1, Body::default());
    // Field 8 not the state commitment: validity step 6.
    let bad = b1.with(|b| b.header().state_commitment = [9; 32]);
    // A child of it, waiting in the pool first.
    let mut on_bad = Chain::anchored(c.sched.clone(), genesis(&c.sched));
    on_bad.apply(&b1);
    on_bad.root = bad.root();
    let child = on_bad.build(2, Body::default());
    let (out, _) = send(&mut e, &child, 3, 2);
    assert_eq!(out[0], Out::Waiting { root: child.root(), wait: Wait::Parent(bad.root()) });
    let (out, g) = send(&mut e, &bad, 4, 2);
    assert_eq!(g, Gossip::Accept, "it passed the copy check, so it was forwarded");
    assert_eq!(
        out,
        vec![
            Out::Invalid { root: bad.root(), why: Why::Block(Invalid::Block(Rule::StateCommitment)), from: 4 },
            Out::Dropped { root: child.root(), why: Dropped::ParentInvalid },
        ]
    );
    let Some(Known::Invalid(r)) = e.store().known(&bad.root()) else { panic!("marked") };
    assert_eq!(r.reject, Rule::StateCommitment.reject());
    // Again: marked, so dropped; a block on it is dropped before slot
    // processing.
    let dup = vec![Out::Dropped { root: bad.root(), why: Dropped::Duplicate }];
    assert_eq!(send(&mut e, &bad, 4, 2), (dup, Gossip::Ignore));
    let computed = e.steps().computed();
    let gone = vec![Out::Dropped { root: child.root(), why: Dropped::ParentInvalid }];
    assert_eq!(send(&mut e, &child, 3, 2), (gone, Gossip::Ignore));
    assert_eq!(e.steps().computed(), computed);
    // The good block of the slot goes in.
    assert_eq!(sent(&mut e, &b1, 5, 2).0, kept(&[b1.root()]));
}

/// P61 3.3's "not held as valid", which 8.7's stop counts
/// (`Engine::not_valid`): a block judged invalid is marked; a copy on it is
/// known invalid by its header, and so is one waiting on that copy, sent
/// first; a copy whose header names a rule version not in force at its
/// slot and fails the copy check is known invalid by its root, its sender
/// not charged, while a bad signature alone, which any relay can make, is
/// nothing. A block the
/// engine holds, or never got, is none of these. The mutant "lineage
/// ignored", the engine forgetting the copies it drops on an invalid
/// parent, fails here.
#[test]
fn a_block_not_held_as_valid_says_why() {
    let (mut e, c, _) = logs();
    let b1 = c.build(1, Body::default());
    let bad = b1.with(|b| b.header().state_commitment = [9; 32]);
    let mut on_bad = Chain::anchored(c.sched.clone(), genesis(&c.sched));
    on_bad.apply(&b1);
    on_bad.root = bad.root();
    let child = on_bad.build(2, Body::default());
    on_bad.apply(&child);
    let grandchild = on_bad.build(3, Body::default());
    assert_eq!(grandchild.block.header.parent_root, child.root());
    let (out, _) = send(&mut e, &grandchild, 3, 3);
    assert_eq!(out[0], Out::Waiting { root: grandchild.root(), wait: Wait::Parent(child.root()) });
    send(&mut e, &bad, 4, 3);
    let (out, _) = send(&mut e, &child, 5, 3);
    assert_eq!(
        out,
        vec![
            Out::Dropped { root: child.root(), why: Dropped::ParentInvalid },
            Out::Dropped { root: grandchild.root(), why: Dropped::ParentInvalid },
        ]
    );
    assert_eq!(e.not_valid(&bad.root()), Some(NotValid::Invalid(Rule::StateCommitment.reject())));
    assert_eq!(e.not_valid(&child.root()), Some(NotValid::Header));
    assert_eq!(e.not_valid(&grandchild.root()), Some(NotValid::Header));
    // Sent again, a block on one that is invalid on its own grounds is
    // dropped on its parent before slot processing, as before: its sender
    // is charged as for any invalid block.
    let computed = e.steps().computed();
    let (out, g) = send(&mut e, &grandchild, 3, 3);
    assert_eq!((out, g), (vec![Out::Dropped { root: grandchild.root(), why: Dropped::ParentInvalid }], Gossip::Ignore));
    assert_eq!(e.steps().computed(), computed);
    // Rule version 2 at a slot where 1 is in force, under another key: a
    // bad copy, its root known invalid. A forged signature alone isn't.
    let mut other = c.build(1, Body::default());
    other.header().rule_version = 2;
    other.signer = [0x99; 48];
    other.seal();
    // Its sender loses nothing: the network may be on rules this release
    // lacks (P61 3.3).
    let (out, g) = send(&mut e, &other, 6, 3);
    assert_eq!((out, g), (vec![Out::Dropped { root: other.root(), why: Dropped::NotInForce }], Gossip::Ignore));
    assert_eq!(e.not_valid(&other.root()), Some(NotValid::Header));
    // Sent again, a rule version's verdict is judged no more and charges
    // no one, and a block on it goes the same way.
    let (out, g) = send(&mut e, &other, 6, 3);
    assert_eq!((out, g), (vec![Out::Dropped { root: other.root(), why: Dropped::NotInForce }], Gossip::Ignore));
    let forged = b1.with(|b| b.signer = [0x98; 48]);
    send(&mut e, &forged, 7, 3);
    assert_eq!(e.not_valid(&b1.root()), None, "a relay's forged signature binds nothing");
    assert_eq!(sent(&mut e, &b1, 2, 3).0, kept(&[b1.root()]));
    assert_eq!(e.not_valid(&b1.root()), None, "held");
    assert_eq!(e.lineage().len(), 3);
}

#[test]
fn a_slot_not_above_its_parents_is_marked_before_slot_processing() {
    // Copy step 4's slot rule: invalid, 0x0415, and no peer forwards it.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).1, Gossip::Accept);
    let again = b1.with(|b| {
        b.header().parent_root = b1.root();
        b.header().height = 2;
    });
    let computed = e.steps().computed();
    let (out, g) = send(&mut e, &again, 2, 1);
    assert_eq!(g, Gossip::Reject);
    let Out::Invalid { why: Why::Block(Invalid::SlotNotAboveParent(r)), .. } = &out[0] else { panic!("{out:?}") };
    assert_eq!(r.code, SLOT_NOT_ABOVE_PARENT);
    assert_eq!(e.steps().computed(), computed);
    assert_eq!(send(&mut e, &again, 3, 1).1, Gossip::Reject, "a copy of it again");
}

#[test]
fn a_held_block_again_is_accepted_whoever_sends_it() {
    // The privacy contract's engine half: a valid block the engine holds,
    // its own included, is Accept on every host.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    sent(&mut e, &b1, 1, 1);
    let dup = vec![Out::Dropped { root: b1.root(), why: Dropped::Duplicate }];
    assert_eq!(send(&mut e, &b1, 2, 1), (dup.clone(), Gossip::Accept));
    assert_eq!(send(&mut e, &b1, 0, 1), (dup, Gossip::Accept), "from itself");
}

#[test]
fn a_fork_and_a_reorg_rebuild_the_head_state_as_a_fresh_replay() {
    let s = sched(vec![]);
    let (mut e, mut a, _) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let b1 = next(&mut a, 1, Body::default());
    b.apply(&b1);
    let vote = a.vote(1, 0, b1.root());
    let a2 = next(&mut a, 2, Body { votes: vec![vote], ..Body::default() });
    let a3 = next(&mut a, 3, Body::default());
    let b3 = next(&mut b, 3, Body::default());
    let b4 = next(&mut b, 4, Body::default());
    for (blk, slot) in [(&b1, 1), (&a2, 2), (&a3, 3)] {
        assert_eq!(sent(&mut e, blk, 1, slot).0, kept(&[blk.root()]));
    }
    assert_eq!(e.set_head(&a3.root()).unwrap().moved, Moved::Forward { blocks: 3 });
    let first_head = e.tree().watch_head();
    // b3's parent b1 is not the head: it runs on b1's state, built.
    for (blk, slot) in [(&b3, 3), (&b4, 4)] {
        assert_eq!(sent(&mut e, blk, 2, slot).0, kept(&[blk.root()]));
    }
    assert_eq!(e.tree().head_state().entries().unwrap(), a.state.entries().unwrap());
    assert!(first_head.current());
    assert_eq!(e.set_head(&b4.root()).unwrap().moved, Moved::Rebuilt { blocks: 3 });
    assert!(!first_head.current());
    let fork = e.tree().watch_head();
    assert_eq!(e.tree().head_state().entries().unwrap(), b.state.entries().unwrap());
    assert_eq!(e.tree().head_state().roots(), b.state.roots());
    assert_eq!(e.set_head(&a3.root()).unwrap().moved, Moved::Rebuilt { blocks: 3 });
    assert!(!fork.current());
    assert!(!first_head.current(), "returning to the same root must not revive a previous duty");
    assert_eq!(e.tree().head_state().entries().unwrap(), a.state.entries().unwrap());
    // Back to an ancestor.
    assert_eq!(e.set_head(&b1.root()).unwrap().moved, Moved::Rebuilt { blocks: 1 });
    let mut one = Chain::anchored(s.clone(), genesis(&s));
    one.apply(&b1);
    assert_eq!(e.tree().head_state().entries().unwrap(), one.state.entries().unwrap());
    let kids: Vec<B32> = e.tree().children(&b1.root()).copied().collect();
    let mut want = vec![a2.root(), b3.root()];
    want.sort();
    assert_eq!(kids, want);
}

#[test]
fn a_block_waits_for_this_nodes_tdh_day_then_goes_in() {
    // 2.8 step 7: the block's TDH_DAILY_APPLY item waits for this node's
    // own day, with its execution kept, and the block after it, whose
    // roster fix reads day N0's list, waits on it.
    let (mut e, mut c, days) = logs();
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    assert_eq!(send(&mut e, &b1, 1, 1), (vec![Out::Waiting { root: b1.root(), wait: Wait::Tdh(N0) }], Gossip::Accept));
    assert!(e.tdh_wait().holds(&b1.root()));
    let w = e.tdh_wait().waiting();
    assert_eq!(
        w.iter().map(|w| (w.slot, w.root, w.day)).collect::<Vec<_>>(),
        vec![(1, b1.root(), N0)],
        "the block held, and its day"
    );
    assert_eq!(send(&mut e, &b1, 2, 1).1, Gossip::Accept, "a copy of a block that waits");
    assert_eq!(send(&mut e, &b2, 1, 2).0, vec![Out::Waiting { root: b2.root(), wait: Wait::Parent(b1.root()) }]);
    assert_eq!(e.tdh_ready().unwrap(), vec![]);
    let computed = e.steps().computed();
    days.give(N0, OwnDay { item, lists: tdh_lists() });
    let out = e.tdh_ready().unwrap();
    assert!(e.tdh_wait().waiting().is_empty(), "nothing waits for a day once it's here");
    assert_eq!(drive(&mut e, out, 2), kept(&[b1.root(), b2.root()]));
    assert_eq!(e.steps().computed(), computed + 1, "b1 isn't executed again; b2's step is new");
    assert_eq!(e.tree().get(&b1.root()).unwrap().arrival_ms, 1_000, "its arrival kept");
    assert_eq!(e.store().tdh(N0, &lists_key(&item)), Some(&tdh_lists()));
    assert!(e.tdh().roots(N0).is_some());
    e.set_head(&b2.root()).unwrap();
    assert_eq!(e.tree().head_state().entries().unwrap(), c.state.entries().unwrap());
}

/// The TDH day bridge as the engine's Daily: a day this node lost (its
/// capture failed, so OwnDays has no file for it) gives nothing, and the
/// block that applies it waits with its execution kept, the block after it
/// too; the day's file, once written (the feed's retry), lets both in.
/// After a restart OwnDays reads the day from its file.
#[test]
fn a_block_waits_while_own_days_lacks_the_day() {
    use super::daily::days::OwnDays;
    let dir = std::env::temp_dir().join(format!("c1-engine-own-days-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let s = sched(vec![]);
    let own = Arc::new(OwnDays::open(dir.clone(), N0).unwrap());
    let mut e =
        Engine::<MemStore, u8>::from_anchor(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), own.clone())
            .unwrap();
    let mut c = Chain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    assert_eq!(send(&mut e, &b1, 1, 1).0, vec![Out::Waiting { root: b1.root(), wait: Wait::Tdh(N0) }]);
    assert_eq!(send(&mut e, &b2, 1, 2).0, vec![Out::Waiting { root: b2.root(), wait: Wait::Parent(b1.root()) }]);
    assert_eq!(e.tdh_ready().unwrap(), vec![], "nothing while the day is lost");
    assert_eq!(own.missing_day(u64::from(N0) * 86_400_000 + 9_000_000, 9_000_000), Some(N0));
    own.put(OwnDay { item, lists: tdh_lists() }).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 2), kept(&[b1.root(), b2.root()]));
    assert_eq!(OwnDays::open(dir.clone(), N0).unwrap().day(N0).map(|d| d.item), Some(item));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn profiles_index_only_the_finalized_apply_block_and_survive_restart() {
    use super::daily::{days::OwnDays, profiles::Snapshot};
    use std::time::{Duration, Instant};
    let dir = std::env::temp_dir().join(format!("c1-engine-profiles-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || {
        let own = Arc::new(OwnDays::open(dir.clone(), N0).unwrap());
        own.keep_profiles(dir.join("index")).unwrap();
        own
    };
    let published = |own: &OwnDays, day| -> Arc<Snapshot> {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(snapshot) = own.profiles(day) {
                return snapshot;
            }
            assert!(Instant::now() < until, "the finalized TDH day should have been indexed");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let s = sched(vec![]);
    let own = open();
    let mut e =
        Engine::<MemStore, u8>::from_anchor(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), own.clone())
            .unwrap();
    let mut c = Chain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut c, N0);
    own.put(OwnDay { item, lists: tdh_lists() }).unwrap();
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let roots = c.state.roots();
    let b2 = next(&mut c, 2, Body::default());
    sent(&mut e, &b1, 1, 1);
    sent(&mut e, &b2, 1, 2);
    e.set_head(&b2.root()).unwrap();
    assert!(own.profiles(N0).is_none(), "neither the local day nor the chosen head is finality");
    e.finalize(&b2.root()).unwrap();
    let first = published(&own, N0);
    let src = first.source;
    assert_eq!((src.height, src.slot, src.root), (1, 1, b1.root()));
    assert_eq!((src.app_state_root, src.registration_root), roots);
    assert_eq!(first.lists.roots(N0), Some(src.roots));
    assert_eq!(src.token_root, item.token_root);
    assert!(first.previous.is_none());
    for (day, slot) in [(N0 + 1, 5), (N0 + 2, 9)] {
        let item = tdh_day_of(&mut c, day);
        own.put(OwnDay { item, lists: tdh_lists() }).unwrap();
        let block = next(&mut c, slot, Body { system: vec![item.system_item()], ..Body::default() });
        assert_eq!(sent(&mut e, &block, 1, slot).0, kept(&[block.root()]));
        e.set_head(&block.root()).unwrap();
        e.finalize(&block.root()).unwrap();
        assert_eq!(published(&own, day).source.root, block.root());
    }
    assert!(own.profiles(N0).is_none());
    let second = published(&own, N0 + 1);
    let third = published(&own, N0 + 2);
    assert_eq!(second.previous, Some(first.source));
    assert_eq!(third.previous, Some(second.source));
    drop(own);
    let other = open();
    assert!(other.profiles(N0 + 2).is_none(), "cache files alone do not establish finality");
    let (node, _) =
        Engine::<MemStore, u8>::open(e.into_store(), &genesis(&s), s.clone(), Arc::new(Keyed), other.clone(), 0)
            .unwrap();
    for expected in [second, third] {
        let again = published(&other, expected.source.day);
        assert_eq!(again.source, expected.source);
        assert_eq!(again.rows, expected.rows);
        assert_eq!(again.previous, expected.previous);
    }
    assert!(other.profiles(N0).is_none(), "the prior baseline is not a third published day");
    // This test clock predates retained journals. A damaged older file
    // must remove only the unavailable comparisons, never manufacture zero.
    let index = dir.join("index");
    let frozen = || super::daily::profiles::frozen(&index, node.store(), &s, node.tdh());
    let file = |day| index.join(format!("profiles-{}.bin", day % 3));
    std::fs::write(file(N0), b"torn").unwrap();
    let reopened = frozen();
    assert_eq!(reopened.len(), 2);
    assert!(reopened[&(N0 + 1)].previous.is_none());
    assert_eq!(reopened[&(N0 + 2)].previous, Some(reopened[&(N0 + 1)].source));
    std::fs::write(file(N0 + 1), b"torn").unwrap();
    let last_only = frozen();
    assert_eq!(last_only.len(), 1);
    assert!(last_only[&(N0 + 2)].previous.is_none());
    assert!(last_only[&(N0 + 2)].rows.iter().all(|r| r.previous_tdh.is_none() && r.change.is_none()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn profiles_resume_after_matching_lists_arrive_on_a_live_day_and_on_restart() {
    use super::daily::days::OwnDays;
    use std::time::Duration;
    agree::set_test_from(0);
    let dir = std::env::temp_dir().join(format!("c1-engine-profiles-late-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || {
        let own = Arc::new(OwnDays::open(dir.clone(), N0).unwrap());
        own.keep_profiles(dir.join("index")).unwrap();
        own
    };
    let s = sched(vec![]);
    let own = open();
    let mut e =
        Engine::<MemStore, u8>::from_anchor(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), own.clone())
            .unwrap();
    let mut c = Chain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut c, N0);
    let key = lists_key(&item);
    let b = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let root = b.root();
    sent(&mut e, &b, 1, 1);
    e.set_head(&root).unwrap();
    e.finalize(&root).unwrap();
    let adopt = |e: &mut Eng, own: &OwnDays| {
        assert!(e.tdh().roots(N0).is_none());
        assert!(own.profiles(N0).is_none());
        e.store_mut().put_tdh(N0, &key, &other_lists()).unwrap();
        assert!(!e.adopt_for(&root).unwrap());
        assert!(own.profiles(N0).is_none(), "a bad list cannot consume a pending application");
        e.store_mut().drop_tdh(N0, &key).unwrap();
        e.store_mut().put_tdh(N0, &key, &tdh_lists()).unwrap();
        assert!(e.adopt_for(&root).unwrap());
        let until = Instant::now() + Duration::from_secs(10);
        while own.profiles(N0).is_none() {
            assert!(Instant::now() < until, "the matching finalized lists must wake the index");
            std::thread::sleep(Duration::from_millis(5));
        }
        let snap = own.profiles(N0).unwrap();
        assert_eq!((snap.source.root, snap.source.height), (root, 1));
        assert_eq!(snap.source.roots.wallet_root, item.wallet_root);
        assert!(!e.adopt_for(&root).unwrap());
        assert!(Arc::ptr_eq(&snap, &own.profiles(N0).unwrap()));
    };
    adopt(&mut e, &own);
    e.store_mut().drop_tdh(N0, &key).unwrap();
    drop(own);
    let reopened = open();
    let (mut e, _) =
        Engine::<MemStore, u8>::open(e.into_store(), &genesis(&s), s.clone(), Arc::new(Keyed), reopened.clone(), 0)
            .unwrap();
    adopt(&mut e, &reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An engine on Peer, as the driver runs it, and `b` sent to it with each
/// checked block kept.
fn peer_engine() -> Engine<MemStore, crate::driver::inbox::Peer> {
    let s = sched(vec![]);
    let days = Arc::new(Days::default());
    Engine::from_anchor(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), days).unwrap()
}

fn taken(e: &mut Engine<MemStore, crate::driver::inbox::Peer>, b: &Owned, now_slot: u64) {
    let copy = Copy { bytes: b.block.encode(), from: crate::driver::inbox::Peer::Own, received_ms: 1_000 };
    let mut out = e.receive(copy, now_slot, &mut |_| {}).unwrap();
    while let Some(o) = out.pop() {
        if let Out::Checked { root, .. } = o {
            out.extend(e.keep(&root, now_slot).unwrap());
        }
    }
}

/// The snapshot names a block waiting for an old day's fetched lists as
/// old: it waits for the chain, not for a day this node works out. One
/// above the trusted slot is not.
#[test]
fn a_block_waiting_for_an_old_days_lists_is_named_old() {
    use crate::driver::chain::Chain as Driven;
    let s = sched(vec![]);
    let mut e = peer_engine();
    let mut c = Chain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    e.trust_through(1);
    taken(&mut e, &b1, 1);
    let held = Driven::tdh_waiting(&e);
    assert_eq!(held.iter().map(|h| (h.root, h.old)).collect::<Vec<_>>(), vec![(b1.root(), true)]);
    let mut f = peer_engine();
    taken(&mut f, &b1, 1);
    let held = Driven::tdh_waiting(&f);
    assert_eq!(held.iter().map(|h| (h.root, h.old)).collect::<Vec<_>>(), vec![(b1.root(), false)]);
}

/// The snapshot's view of a block waiting for its TDH day: whether it is
/// built on the head, and whether other validators built on it. Another
/// block on its parent moves the head off it; blocks from two other keys
/// waiting on it, one on the other, make it built on, wherever the head is
/// (the node's own blocks moving its head must not hide a network that
/// went through a day this node lacks). One other key is not enough.
#[test]
fn a_waiting_block_is_named_on_the_head_and_built_on() {
    use crate::driver::chain::Chain as Driven;
    let s = sched(vec![]);
    let mut e = peer_engine();
    let anchor = e.tree().head();
    let mut net = Chain::anchored(s.clone(), genesis(&s));
    let mut own = Chain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut net, N0);
    let w = next(&mut net, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let c1 = next(&mut net, 2, Body::default());
    let c2 = next(&mut net, 3, Body::default());
    let mine = next(&mut own, 4, Body::default());
    let key = |b: &Owned| b.block.header.proposer_key_id;
    let others: std::collections::BTreeSet<B32> = [key(&c1), key(&c2)].into_iter().filter(|k| *k != key(&w)).collect();
    assert_eq!(others.len(), 2, "two other keys built on it");
    let flags = |e: &Engine<MemStore, crate::driver::inbox::Peer>| {
        Driven::tdh_waiting(e).iter().map(|h| (h.root, h.head, h.on_head, h.built_on)).collect::<Vec<_>>()
    };
    taken(&mut e, &w, 1);
    assert_eq!(flags(&e), vec![(w.root(), anchor, true, false)], "on the head");
    taken(&mut e, &mine, 4);
    e.set_head(&mine.root()).unwrap();
    assert_eq!(flags(&e), vec![(w.root(), mine.root(), false, false)], "the head moved off its parent");
    taken(&mut e, &c1, 2);
    assert_eq!(flags(&e), vec![(w.root(), mine.root(), false, false)], "one other key: not yet");
    taken(&mut e, &c2, 3);
    assert_eq!(flags(&e), vec![(w.root(), mine.root(), false, true)], "two other keys built on it");
    let held = Driven::tdh_waiting(&e)[0];
    assert_eq!((held.slot, held.parent, held.proposer, held.day), (1, anchor, key(&w), N0));
}

/// A waiting block on a branch the head left, that nobody built on, holds
/// nothing back; back on its parent, it is on the head again.
#[test]
fn a_waiting_block_off_the_heads_chain_holds_nothing_back() {
    use crate::driver::chain::Chain as Driven;
    let s = sched(vec![]);
    let mut e = peer_engine();
    let mut side = Chain::anchored(s.clone(), genesis(&s));
    let mut main = Chain::anchored(s.clone(), genesis(&s));
    let s1 = next(&mut side, 1, Body::default());
    let item = tdh_day_of(&mut side, N0);
    let w = next(&mut side, 3, Body { system: vec![item.system_item()], ..Body::default() });
    let m2 = next(&mut main, 2, Body::default());
    taken(&mut e, &s1, 1);
    taken(&mut e, &m2, 2);
    e.set_head(&m2.root()).unwrap();
    taken(&mut e, &w, 3);
    let waiting = Driven::tdh_waiting(&e);
    assert_eq!(waiting.len(), 1);
    assert_eq!((waiting[0].root, waiting[0].on_head, waiting[0].built_on), (w.root(), false, false));
    assert!(!waiting[0].counts(), "a side block holds nothing back");
    e.set_head(&s1.root()).unwrap();
    assert!(Driven::tdh_waiting(&e)[0].counts(), "back on its parent, it is on the head");
}

/// An engine whose own days are a fresh OwnDays with day N0 worked out
/// again (the backfill) as `own`: its mark written, then the day.
fn with_day_worked_out_again(
    name: &str,
    own: chain_exec::daily::TdhDailyApply,
) -> (Eng, Arc<super::daily::days::OwnDays>) {
    use super::daily::days::OwnDays;
    let dir = std::env::temp_dir().join(format!("c1-engine-again-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("again")).unwrap();
    std::fs::write(dir.join("again").join(format!("{N0}.again")), b"").unwrap();
    let days = Arc::new(OwnDays::open(dir, N0).unwrap());
    days.put(OwnDay { item: own, lists: tdh_lists() }).unwrap();
    let s = sched(vec![]);
    let e =
        Engine::<MemStore, u8>::from_anchor(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), days.clone())
            .unwrap();
    (e, days)
}

/// A block whose item differs from a day this node worked out again from
/// its own Ethereum data is held, never marked invalid: that day was
/// checked against what this node signed, its change, pair and actor lists
/// only against the same code. It is never judged again on the day. Only an
/// item with this node's header fields counts against the day, and only
/// two other keys' such blocks with no match stop this node's own blocks
/// carrying it. One that matches goes in as any block does, and lifts that.
#[test]
fn a_block_unlike_a_day_worked_out_again_is_held_not_invalid() {
    let mut c = Chain::anchored(sched(vec![]), genesis(&sched(vec![])));
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let mut unlike = item;
    unlike.total_tdh += 1;
    let (mut e, days) = with_day_worked_out_again("unlike", unlike);
    assert!(days.again(N0));
    assert_eq!(send(&mut e, &b1, 1, 1).0, vec![Out::Waiting { root: b1.root(), wait: Wait::Tdh(N0) }]);
    assert_eq!(e.store().known(&b1.root()), None, "never marked invalid");
    assert!(e.tdh_wait().differs(&b1.root()) && e.tdh_wait().waiting()[0].differs);
    assert_eq!(e.tdh_ready().unwrap(), vec![], "never judged again on the day");
    assert!(days.proposable(N0), "a header unlike this node's is no fair disagreement over the lists");

    // The same header, other actor lists: a fair disagreement, from one key.
    let mut lists = item;
    lists.actors_count += 1;
    let (mut e, days) = with_day_worked_out_again("lists", lists);
    assert_eq!(send(&mut e, &b1, 1, 1).0, vec![Out::Waiting { root: b1.root(), wait: Wait::Tdh(N0) }]);
    assert_eq!(e.store().known(&b1.root()), None, "never marked invalid");
    assert!(days.proposable(N0), "one key alone stops nothing");
    days.compared(N0, false, &[0xEE; 32]);
    assert!(!days.proposable(N0), "two other keys differed, none matched");

    let (mut e, days) = with_day_worked_out_again("like", item);
    days.compared(N0, false, &[0xEE; 32]);
    days.compared(N0, false, &[0xEF; 32]);
    assert!(!days.proposable(N0));
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]), "a block that matches goes in");
    assert!(days.proposable(N0), "a match lifts a mismatch");
}

/// A block held because its item differed from a day worked out again is
/// judged again once that day is remade (its lists' key changed, as when
/// the chain's day before replaced this node's): here the day remade is the
/// chain's own, and the block goes in. While the day stays as it was,
/// nothing changes.
#[test]
fn a_block_held_as_differing_is_judged_again_when_the_day_is_remade() {
    let mut c = Chain::anchored(sched(vec![]), genesis(&sched(vec![])));
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let mut unlike = item;
    unlike.actors_count += 1;
    let (mut e, days) = with_day_worked_out_again("remade", unlike);
    assert_eq!(send(&mut e, &b1, 1, 1).0, vec![Out::Waiting { root: b1.root(), wait: Wait::Tdh(N0) }]);
    assert!(e.tdh_wait().differs(&b1.root()));
    assert_eq!(e.tdh_ready().unwrap(), vec![], "the day as it was: still held");
    days.put(OwnDay { item, lists: tdh_lists() }).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 1), kept(&[b1.root()]), "the day remade: judged again, in");
}

#[test]
fn a_tdh_item_unlike_this_nodes_day_is_invalid() {
    let (mut e, mut c, days) = logs();
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    send(&mut e, &b1, 1, 1);
    send(&mut e, &b2, 1, 2);
    let mut own = item;
    own.total_tdh += 1;
    days.give(N0, OwnDay { item: own, lists: tdh_lists() });
    assert_eq!(
        e.tdh_ready().unwrap(),
        vec![
            Out::Invalid { root: b1.root(), why: Why::Tdh { day: N0 }, from: 1 },
            Out::Dropped { root: b2.root(), why: Dropped::ParentInvalid },
        ]
    );
    assert!(matches!(e.store().known(&b1.root()), Some(Known::Invalid(r)) if r.reject.is_none()));
    assert_eq!(e.store().tdh_days(), vec![], "no lists kept");
}

/// Copies with no parent the engine holds: block 2 on block 1, its
/// header's slot set and its results root `n`, each its own root.
fn orphans(c: &mut Chain) -> impl Fn(u64, u8) -> Owned {
    next(c, 1, Body::default());
    let b2 = c.build(2, Body::default());
    move |slot, n| {
        b2.with(|b| {
            b.header().slot = slot;
            b.header().results_root = [n; 32];
        })
    }
}

#[test]
fn a_peer_past_its_share_of_the_pool_delays_only_its_own_copies() {
    let (mut e, mut c, _) = logs();
    let copy = orphans(&mut c);
    for n in 0..POOL_PER_PEER as u8 {
        let (out, g) = send(&mut e, &copy(5, n), 1, 9);
        assert!(matches!(out[0], Out::Waiting { wait: Wait::Parent(_), .. }) && g == Gossip::Ignore, "{out:?}");
    }
    // The ninth: a later slot goes first, so it is dropped, and so is the
    // newest of the same slot.
    assert_eq!(send(&mut e, &copy(6, 0), 1, 9).0, vec![Out::Dropped { root: copy(6, 0).root(), why: Dropped::Full }]);
    assert_eq!(send(&mut e, &copy(5, 8), 1, 9).0, vec![Out::Dropped { root: copy(5, 8).root(), why: Dropped::Full }]);
    // An earlier slot takes the place of the newest of the latest.
    let (out, _) = send(&mut e, &copy(4, 0), 1, 9);
    assert!(matches!(out[0], Out::Waiting { root, .. } if root == copy(4, 0).root()), "{out:?}");
    assert!(out.contains(&Out::Dropped { root: copy(5, 7).root(), why: Dropped::Evicted }), "{out:?}");
    assert_eq!(e.pool().of_peer(&1), POOL_PER_PEER);
    // Another peer's copies go in.
    assert!(matches!(send(&mut e, &copy(6, 1), 2, 9).0[0], Out::Waiting { .. }));
}

#[test]
fn a_full_pool_drops_the_latest_slot_first() {
    let (mut e, mut c, _) = logs();
    let copy = orphans(&mut c);
    let peers = (POOL_MAX / POOL_PER_PEER) as u8;
    for p in 0..peers {
        for n in 0..POOL_PER_PEER as u8 {
            let slot = 5 + u64::from(p % 2);
            assert!(matches!(send(&mut e, &copy(slot, p * 16 + n), p, 9).0[0], Out::Waiting { .. }));
        }
    }
    assert_eq!(e.pool().len(), POOL_MAX);
    let full = vec![Out::Dropped { root: copy(6, 200).root(), why: Dropped::Full }];
    assert_eq!(send(&mut e, &copy(6, 200), 100, 9).0, full);
    let (out, _) = send(&mut e, &copy(5, 201), 100, 9);
    assert!(matches!(out[0], Out::Waiting { .. }));
    // The newest copy of slot 6: the last odd peer's last.
    let last = (peers - 1) / 2 * 2 + 1;
    let gone = copy(6, last * 16 + POOL_PER_PEER as u8 - 1).root();
    assert!(out.contains(&Out::Dropped { root: gone, why: Dropped::Evicted }), "{out:?}");
    assert_eq!(e.pool().len(), POOL_MAX);
}

#[test]
fn copies_waiting_for_parents_give_way_to_the_heads_next_block() {
    // Live on 1 Dec: copies on parents no node served filled the pool, and
    // the head's next block, come 2 s before its slot, had the latest slot,
    // so it was refused and the node stalled. Now a copy on a block the
    // tree holds, at most a slot ahead, takes the place of the copy that
    // has waited longest for a parent.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    let orphan = |slot: u64, n: u8| c.build(slot, Body::default()).with(|b| b.header().parent_root = [n; 32]);
    let peers = (POOL_MAX / POOL_PER_PEER) as u8;
    let mut first_sent = None;
    for p in 0..peers {
        for n in 0..POOL_PER_PEER as u8 {
            let o = orphan(2 + u64::from(n % 2), 1 + p * 16 + n);
            assert!(matches!(send(&mut e, &o, 10 + p, 3).0[0], Out::Waiting { wait: Wait::Parent(_), .. }));
            first_sent.get_or_insert(o.root());
        }
    }
    assert_eq!(e.pool().len(), POOL_MAX);
    // Block 4 on block 1, its slot not begun: it goes in, and the oldest
    // copy waiting for a parent goes.
    let b4 = c.build(4, Body::default());
    let (out, g) = send(&mut e, &b4, 100, 3);
    assert_eq!(out[0], Out::Waiting { root: b4.root(), wait: Wait::Slot(4) }, "{out:?}");
    assert!(out.contains(&Out::Dropped { root: first_sent.unwrap(), why: Dropped::Evicted }), "{out:?}");
    assert_eq!(g, Gossip::Ignore);
    assert_eq!((e.pool().len(), e.pool().firsts()), (POOL_MAX, 1));
    // A peer at its share gives up its own copy that waited longest, not
    // another peer's: peer 11's first, though peer 10's second is older.
    let forged = b4.with(|b| b.signer = [0x91; 48]);
    let (out, _) = send(&mut e, &forged, 11, 3);
    assert!(matches!(out[0], Out::Waiting { wait: Wait::Slot(4), .. }), "{out:?}");
    let Some(Out::Dropped { root, why: Dropped::Evicted }) = out.get(1) else { panic!("{out:?}") };
    assert_eq!(*root, orphan(2, 17).root(), "peer 11's first");
    assert_eq!(e.pool().of_peer(&11), POOL_PER_PEER);
    // A copy waiting for a parent that comes later, of an earlier slot,
    // takes the place of another such copy, never the head's block's.
    let late = orphan(2, 0xF0);
    let (out, _) = send(&mut e, &late, 102, 3);
    assert!(matches!(out[0], Out::Waiting { wait: Wait::Parent(_), .. }), "{out:?}");
    let Some(Out::Dropped { root, why: Dropped::Evicted }) = out.get(1) else { panic!("{out:?}") };
    assert_ne!(*root, b4.root());
    assert!(e.pool().holds_bytes(&b4.root(), &b4.block.encode()) && e.pool().firsts() == 2);
    // A copy two slots ahead holds no such place: no honest node sends one.
    let b5 = c.build(5, Body::default());
    assert_eq!(send(&mut e, &b5, 101, 3).0, vec![Out::Dropped { root: b5.root(), why: Dropped::Full }]);
    // At most POOL_FIRST such copies at once: past them, the order of the
    // slots again, which refuses the newest of the latest slot.
    for k in 2..POOL_FIRST as u8 {
        let f = b4.with(|b| b.signer = [0x90 - k; 48]);
        assert!(matches!(send(&mut e, &f, 120 + k, 3).0[0], Out::Waiting { wait: Wait::Slot(4), .. }));
    }
    assert_eq!(e.pool().firsts(), POOL_FIRST);
    let past = b4.with(|b| b.signer = [0x50; 48]);
    let refused = vec![Out::Dropped { root: b4.root(), why: Dropped::Full }];
    assert_eq!(send(&mut e, &past, 200, 3).0, refused);
    assert_eq!(e.pool().len(), POOL_MAX);
    // At the slot's start the genuine copy is judged and kept; the forged
    // ones are bad copies.
    let began = e.slot_began(4).unwrap();
    let out = drive(&mut e, began, 4);
    assert!(out.contains(&Out::Kept { root: b4.root() }), "{out:?}");
    assert_eq!(e.pool().firsts(), 0);
}

#[test]
fn copies_a_slot_early_on_made_up_parents_give_way_to_the_heads_next_block() {
    // Copies of the next slot on parents nobody has wait for their slot
    // before any parent check, so none of them waits for a parent. Eight
    // peers send eight each, about 2.5 s early (each slot again: on parents
    // known invalid they vanish at its start); the head's block comes after
    // them. It takes the place of the oldest copy on a parent the tree
    // doesn't hold, whatever that copy waits for.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    let b2 = c.build(2, Body::default());
    let junk = |p: u8, k: u8| {
        b2.with(|b| {
            let mut parent = [0xC3; 32];
            parent[0] = p;
            parent[1] = k;
            b.header().parent_root = parent;
            b.header().results_root = parent;
        })
    };
    let mut oldest = None;
    for p in 0..(POOL_MAX / POOL_PER_PEER) as u8 {
        for k in 0..POOL_PER_PEER as u8 {
            let j = junk(p, k);
            let (out, g) = send(&mut e, &j, 10 + p, 1);
            assert_eq!((out, g), (vec![Out::Waiting { root: j.root(), wait: Wait::Slot(2) }], Gossip::Ignore));
            oldest.get_or_insert(j.root());
        }
    }
    assert_eq!(e.pool().len(), POOL_MAX);
    let (out, g) = send(&mut e, &b2, 100, 1);
    assert_eq!(
        (out, g),
        (
            vec![
                Out::Waiting { root: b2.root(), wait: Wait::Slot(2) },
                Out::Dropped { root: oldest.unwrap(), why: Dropped::Evicted }
            ],
            Gossip::Ignore
        )
    );
    let began = e.slot_began(2).unwrap();
    let out = drive(&mut e, began, 2);
    assert!(out.contains(&Out::Kept { root: b2.root() }), "{out:?}");
}

#[test]
fn one_peer_holds_at_most_four_head_chain_places() {
    // POOL_FIRST places, POOL_FIRST_PER_PEER of them from one peer: two
    // peers at their share can't take them all.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    let b2 = c.build(2, Body::default());
    for n in 1..=POOL_MAX as u8 {
        let o = b2.with(|b| b.header().parent_root = [n; 32]);
        assert!(matches!(send(&mut e, &o, 10 + (n - 1) / POOL_PER_PEER as u8, 1).0[0], Out::Waiting { .. }));
    }
    let forged = |k: u8| b2.with(|b| b.signer = [0x40 + k; 48]);
    for k in 0..POOL_FIRST_PER_PEER as u8 {
        let f = forged(k);
        assert!(matches!(send(&mut e, &f, 50, 1).0[0], Out::Waiting { wait: Wait::Slot(2), .. }));
    }
    assert_eq!(e.pool().firsts_of(&50), POOL_FIRST_PER_PEER);
    // The fifth from the same peer holds no such place: the slots' order,
    // and a copy of the latest slot is refused.
    let fifth = forged(9);
    assert_eq!(send(&mut e, &fifth, 50, 1).0, vec![Out::Dropped { root: b2.root(), why: Dropped::Full }]);
    assert_eq!(e.pool().firsts(), POOL_FIRST_PER_PEER);
    // Another peer's copy still finds a place.
    let (out, _) = send(&mut e, &b2, 100, 1);
    assert!(matches!(out[0], Out::Waiting { wait: Wait::Slot(2), .. }), "{out:?}");
    assert_eq!(e.pool().firsts(), POOL_FIRST_PER_PEER + 1);
}

#[test]
fn a_copy_refused_for_room_asks_for_its_parent_let_go_for_room() {
    // Live on 1 Dec: the head's next block was refused for room, every
    // block after it waited on it and was refused too, and a refused copy
    // asked no peer for anything, so the node stalled until the pool had
    // room. Now a block on the head's chain the pool let go is noted, and a
    // copy on it asks for it even when the pool has no room for that copy.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    let orphans: Vec<Owned> =
        (1..=POOL_MAX as u8).map(|n| c.build(2, Body::default()).with(|b| b.header().parent_root = [n; 32])).collect();
    for (i, o) in orphans.iter().enumerate() {
        assert!(matches!(send(&mut e, o, 10 + (i / POOL_PER_PEER) as u8, 2).0[0], Out::Waiting { .. }));
    }
    assert_eq!(e.pool().len(), POOL_MAX);
    let b4 = next(&mut c, 4, Body::default());
    let b5 = next(&mut c, 5, Body::default());
    let b6 = next(&mut c, 6, Body::default());
    // Block 4 two slots ahead: no place, so refused, and noted.
    assert_eq!(send(&mut e, &b4, 100, 2).0, vec![Out::Dropped { root: b4.root(), why: Dropped::Full }]);
    assert!(e.let_go().contains(&b4.root()));
    // Block 5 on it, come before its slot: refused too, but block 4 is asked
    // for, of its sender.
    let (out, g) = send(&mut e, &b5, 101, 4);
    assert_eq!(
        (out, g),
        (
            vec![Out::Dropped { root: b5.root(), why: Dropped::Full }, Out::Fetch { root: b4.root(), from: 101 }],
            Gossip::Ignore
        )
    );
    // And so on down the chain.
    let (out, _) = send(&mut e, &b6, 102, 5);
    assert_eq!(
        out,
        vec![Out::Dropped { root: b6.root(), why: Dropped::Full }, Out::Fetch { root: b5.root(), from: 102 }]
    );
    // A copy on a parent nobody held or let go, naming the height of the
    // head's next block, asks for nothing, as before.
    let junk = b5.with(|b| {
        b.header().parent_root = [0xEE; 32];
        b.header().height = 1;
    });
    assert_eq!(send(&mut e, &junk, 103, 4).0, vec![Out::Dropped { root: junk.root(), why: Dropped::Full }]);
    assert!(!e.let_go().contains(&junk.root()));
    // Block 4 as sync brings it is kept, and block 5's next copy after it.
    assert_eq!(sent(&mut e, &b4, 101, 5).0, kept(&[b4.root()]));
    assert_eq!(sent(&mut e, &b5, 104, 5).0, kept(&[b5.root()]));
}

#[test]
fn junk_refused_for_room_pushes_out_only_its_own_peers_noted_roots() {
    // Copies refused for room are never judged, so they cost their sender
    // nothing. One peer's junk on the head, more than the noted roots
    // kept, pushes out only the roots its own copies noted: the head's
    // block another peer's copy noted is still asked for by its child.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    for n in 1..=POOL_MAX as u8 {
        let o = c.build(2, Body::default()).with(|b| b.header().parent_root = [n; 32]);
        assert!(matches!(send(&mut e, &o, 10 + (n - 1) / POOL_PER_PEER as u8, 2).0[0], Out::Waiting { .. }));
    }
    let b4 = next(&mut c, 4, Body::default());
    let b5 = next(&mut c, 5, Body::default());
    assert_eq!(send(&mut e, &b4, 100, 2).0, vec![Out::Dropped { root: b4.root(), why: Dropped::Full }]);
    assert!(e.let_go().contains(&b4.root()));
    for k in 0..LET_GO_KEPT as u32 + 40 {
        let junk = b4.with(|b| b.header().results_root[..4].copy_from_slice(&k.to_be_bytes()));
        assert_eq!(send(&mut e, &junk, 66, 2).0, vec![Out::Dropped { root: junk.root(), why: Dropped::Full }]);
    }
    assert_eq!(e.let_go().len(), 1 + LET_GO_PER_PEER, "the junk peer's share, and block 4");
    assert!(e.let_go().contains(&b4.root()));
    let asked = e.let_go().asked();
    let (out, _) = send(&mut e, &b5, 101, 4);
    assert_eq!(
        out,
        vec![Out::Dropped { root: b5.root(), why: Dropped::Full }, Out::Fetch { root: b4.root(), from: 101 }]
    );
    assert_eq!(e.let_go().asked(), asked + 1, "counted");
}

#[test]
fn a_root_noted_by_two_peers_is_not_pushed_out_by_either() {
    // A forger's copy of block 4 (its signature wrong, its root the
    // block's) is refused for room first and noted as the forger's; the
    // honest copy, refused too, notes the same root. The forger's junk
    // then pushes out only roots that are its alone: block 4 stays, and
    // block 5's refused copy still asks for it.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    for n in 1..=POOL_MAX as u8 {
        let o = c.build(2, Body::default()).with(|b| b.header().parent_root = [n; 32]);
        assert!(matches!(send(&mut e, &o, 10 + (n - 1) / POOL_PER_PEER as u8, 2).0[0], Out::Waiting { .. }));
    }
    let b4 = next(&mut c, 4, Body::default());
    let b5 = next(&mut c, 5, Body::default());
    let forged = b4.with(|b| b.signer = [0x77; 48]);
    assert_eq!(send(&mut e, &forged, 66, 2).0, vec![Out::Dropped { root: b4.root(), why: Dropped::Full }]);
    assert_eq!(send(&mut e, &b4, 100, 2).0, vec![Out::Dropped { root: b4.root(), why: Dropped::Full }]);
    for k in 0..LET_GO_PER_PEER as u32 + 8 {
        let junk = b4.with(|b| b.header().results_root[..4].copy_from_slice(&k.to_be_bytes()));
        assert_eq!(send(&mut e, &junk, 66, 2).0, vec![Out::Dropped { root: junk.root(), why: Dropped::Full }]);
    }
    assert!(e.let_go().contains(&b4.root()), "noted by two peers: the forger can't push it out");
    let (out, _) = send(&mut e, &b5, 101, 4);
    assert_eq!(
        out,
        vec![Out::Dropped { root: b5.root(), why: Dropped::Full }, Out::Fetch { root: b4.root(), from: 101 }]
    );
}

#[test]
fn two_peers_noting_the_same_junk_stay_within_their_shares() {
    // Peers 66 and 67 each send copies of the same 300 junk roots on the
    // head (other signatures, so each copy is a message of its own), all
    // refused for room. Each root counts towards both shares, so they note
    // 16 between them and no more: block 4, noted by peer 100, stays, and
    // block 5's refused copy still asks for it.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    for n in 1..=POOL_MAX as u8 {
        let o = c.build(2, Body::default()).with(|b| b.header().parent_root = [n; 32]);
        assert!(matches!(send(&mut e, &o, 10 + (n - 1) / POOL_PER_PEER as u8, 2).0[0], Out::Waiting { .. }));
    }
    let b4 = next(&mut c, 4, Body::default());
    let b5 = next(&mut c, 5, Body::default());
    assert_eq!(send(&mut e, &b4, 100, 2).0, vec![Out::Dropped { root: b4.root(), why: Dropped::Full }]);
    for k in 0..300u32 {
        let junk = b4.with(|b| b.header().results_root[..4].copy_from_slice(&k.to_be_bytes()));
        let again = junk.with(|b| b.signer = [0x55; 48]);
        assert_eq!(send(&mut e, &junk, 66, 2).0, vec![Out::Dropped { root: junk.root(), why: Dropped::Full }]);
        assert_eq!(send(&mut e, &again, 67, 2).0, vec![Out::Dropped { root: junk.root(), why: Dropped::Full }]);
    }
    assert_eq!(e.let_go().len(), 1 + LET_GO_PER_PEER, "block 4, and the 16 roots both peers share");
    assert!(e.let_go().contains(&b4.root()));
    let (out, _) = send(&mut e, &b5, 101, 4);
    assert_eq!(
        out,
        vec![Out::Dropped { root: b5.root(), why: Dropped::Full }, Out::Fetch { root: b4.root(), from: 101 }]
    );
}

#[test]
fn a_recent_copy_past_the_heads_next_block_asks_for_its_parent_or_says_behind() {
    // This node missed the head's next block (block 2), and the pool is
    // full of copies on parents nobody has. Block 3, refused for room,
    // names the height after the missed one: its parent is asked for, of
    // its sender. Block 4, two heights past, names no parent this node can
    // guess: its sender's status is asked (Behind). A copy of a slot before
    // the one begun, an old orphan, asks nothing.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    e.set_head(&b1.root()).unwrap();
    for n in 1..=POOL_MAX as u8 {
        let o = c.build(2, Body::default()).with(|b| b.header().parent_root = [n; 32]);
        assert!(matches!(send(&mut e, &o, 10 + (n - 1) / POOL_PER_PEER as u8, 2).0[0], Out::Waiting { .. }));
    }
    let b2 = next(&mut c, 2, Body::default());
    let b3 = next(&mut c, 3, Body::default());
    let b4 = next(&mut c, 4, Body::default());
    let (out, g) = send(&mut e, &b3, 100, 2);
    assert_eq!(
        (out, g),
        (
            vec![Out::Dropped { root: b3.root(), why: Dropped::Full }, Out::Fetch { root: b2.root(), from: 100 }],
            Gossip::Ignore
        )
    );
    let (out, _) = send(&mut e, &b4, 101, 3);
    assert_eq!(out, vec![Out::Dropped { root: b4.root(), why: Dropped::Full }, Out::Behind { from: 101 }]);
    let old = b3.with(|b| b.header().results_root = [0xAB; 32]);
    assert_eq!(send(&mut e, &old, 102, 4).0, vec![Out::Dropped { root: old.root(), why: Dropped::Full }]);
    // Block 2 as sync brings it is kept, and block 3's next copy after it.
    assert_eq!(sent(&mut e, &b2, 100, 4).0, kept(&[b2.root()]));
    assert_eq!(sent(&mut e, &b3, 103, 4).0, kept(&[b3.root()]));
}

#[test]
fn a_let_go_root_is_forgotten_once_its_block_is_kept_or_known_invalid() {
    // Roots let go for room count towards the shares of the peers that
    // noted them, a shared one towards each. Once the block is kept, or
    // known invalid, its root is asked for no more and takes no place.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    for n in 1..=POOL_MAX as u8 {
        let o = c.build(2, Body::default()).with(|b| b.header().parent_root = [n; 32]);
        assert!(matches!(send(&mut e, &o, 10 + (n - 1) / POOL_PER_PEER as u8, 2).0[0], Out::Waiting { .. }));
    }
    let bad = c.build(5, Body::default()).with(|b| b.header().state_commitment = [9; 32]);
    let b4 = next(&mut c, 4, Body::default());
    let forged = b4.with(|b| b.signer = [0x77; 48]);
    for (copy, from) in [(&forged, 66), (&b4, 100), (&bad, 100)] {
        assert_eq!(send(&mut e, copy, from, 2).0, vec![Out::Dropped { root: copy.root(), why: Dropped::Full }]);
    }
    assert!(e.let_go().contains(&b4.root()) && e.let_go().contains(&bad.root()));
    assert_eq!(sent(&mut e, &b4, 100, 4).0, kept(&[b4.root()]));
    assert!(!e.let_go().contains(&b4.root()), "kept: forgotten");
    let (out, _) = send(&mut e, &bad, 100, 5);
    assert!(matches!(out[0], Out::Invalid { root, .. } if root == bad.root()), "{out:?}");
    assert!(!e.let_go().contains(&bad.root()), "invalid: forgotten");
    assert!(e.let_go().is_empty());
}

#[test]
fn let_go_roots_at_or_below_the_finalized_slot_are_forgotten() {
    // Block 4, refused for room and noted by two peers (a forged copy
    // first), is never kept nor judged: block 5 on block 1 takes the
    // chain. Once block 5 is finalized, block 4's root takes no place.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    for n in 1..=POOL_MAX as u8 {
        let o = c.build(2, Body::default()).with(|b| b.header().parent_root = [n; 32]);
        assert!(matches!(send(&mut e, &o, 10 + (n - 1) / POOL_PER_PEER as u8, 2).0[0], Out::Waiting { .. }));
    }
    let b4 = c.build(4, Body::default());
    let b5 = c.build(5, Body::default());
    let forged = b4.with(|b| b.signer = [0x77; 48]);
    for (copy, from) in [(&forged, 66), (&b4, 100)] {
        assert_eq!(send(&mut e, copy, from, 2).0, vec![Out::Dropped { root: b4.root(), why: Dropped::Full }]);
    }
    assert!(e.let_go().contains(&b4.root()));
    assert_eq!(sent(&mut e, &b5, 1, 5).0, kept(&[b5.root()]));
    assert!(e.let_go().contains(&b4.root()), "not yet");
    e.finalize(&b5.root()).unwrap();
    assert!(!e.let_go().contains(&b4.root()), "at or below the finalized slot: forgotten");
}

#[test]
fn a_let_go_root_dropped_with_its_invalid_parent_is_forgotten() {
    // Peer 66 at its share: its copies of block X (slot 4) and of block C
    // on X (slot 5) are refused and noted. Another peer's copy of C waits
    // in the pool for X. X is judged invalid; C, dropped with it, is known
    // invalid, and its root is forgotten.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    for n in 1..=POOL_PER_PEER as u8 {
        let o = c.build(2, Body::default()).with(|b| b.header().parent_root = [n; 32]);
        assert!(matches!(send(&mut e, &o, 66, 2).0[0], Out::Waiting { .. }));
    }
    let x = c.build(4, Body::default()).with(|b| b.header().state_commitment = [9; 32]);
    let child = c.build(5, Body::default()).with(|b| b.header().parent_root = x.root());
    assert_eq!(send(&mut e, &x, 66, 2).0, vec![Out::Dropped { root: x.root(), why: Dropped::Full }]);
    assert_eq!(
        send(&mut e, &child, 66, 2).0,
        vec![Out::Dropped { root: child.root(), why: Dropped::Full }, Out::Fetch { root: x.root(), from: 66 }]
    );
    assert!(e.let_go().contains(&x.root()) && e.let_go().contains(&child.root()));
    let (out, _) = send(&mut e, &child, 100, 5);
    assert_eq!(out[0], Out::Waiting { root: child.root(), wait: Wait::Parent(x.root()) });
    let (out, _) = send(&mut e, &x, 100, 5);
    assert!(matches!(out[0], Out::Invalid { root, .. } if root == x.root()), "{out:?}");
    assert!(out.contains(&Out::Dropped { root: child.root(), why: Dropped::ParentInvalid }), "{out:?}");
    assert!(!e.let_go().contains(&child.root()), "dropped with its parent: forgotten");
    assert!(e.let_go().is_empty());
}

#[test]
fn a_parent_let_go_for_room_and_known_invalid_is_not_asked_for() {
    // Block X, refused for room, is noted; so is Y on it. X is then judged
    // invalid, and Y, sent again, is known invalid by its parent. A copy
    // on Y that the pool refuses asks no peer for Y.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    for n in 1..=POOL_MAX as u8 {
        let o = c.build(2, Body::default()).with(|b| b.header().parent_root = [n; 32]);
        assert!(matches!(send(&mut e, &o, 10 + (n - 1) / POOL_PER_PEER as u8, 1).0[0], Out::Waiting { .. }));
    }
    let x = c.build(3, Body::default()).with(|b| b.header().state_commitment = [9; 32]);
    let y = c.build(4, Body::default()).with(|b| b.header().parent_root = x.root());
    let z = c.build(5, Body::default()).with(|b| b.header().parent_root = y.root());
    assert_eq!(send(&mut e, &x, 100, 1).0, vec![Out::Dropped { root: x.root(), why: Dropped::Full }]);
    let (out, _) = send(&mut e, &y, 101, 2);
    assert_eq!(
        out,
        vec![Out::Dropped { root: y.root(), why: Dropped::Full }, Out::Fetch { root: x.root(), from: 101 }]
    );
    assert!(e.let_go().contains(&x.root()) && e.let_go().contains(&y.root()));
    let (out, _) = send(&mut e, &x, 100, 3);
    assert!(matches!(out[0], Out::Invalid { root, .. } if root == x.root()), "{out:?}");
    let (out, _) = send(&mut e, &y, 101, 4);
    assert_eq!(out, vec![Out::Dropped { root: y.root(), why: Dropped::ParentInvalid }]);
    assert_eq!(e.not_valid(&y.root()), Some(NotValid::Header));
    assert_eq!(send(&mut e, &z, 102, 4).0, vec![Out::Dropped { root: z.root(), why: Dropped::Full }]);
}

/// The logs' clock with rule version 2 in force from slot 4, the start of
/// N0 + 1, and the chain with blocks 1 to 4 kept: block 4, the head.
fn switched() -> (Eng, Chain, Owned) {
    let v2 = chain_tx::schedule::Entry::new(2, vec![], 4, chain_block::testing::T0 + chain_tx::rules::DAY_MS);
    let (mut e, mut c, _) = start(sched(vec![v2]));
    let mut last = None;
    for slot in 1..=4 {
        let b = next(&mut c, slot, Body::default());
        assert_eq!(sent(&mut e, &b, 1, slot).0, kept(&[b.root()]));
        last = Some(b);
    }
    (e, c, last.unwrap())
}

#[test]
fn at_a_rule_switch_an_early_copy_naming_the_new_version_waits_and_the_old_one_goes() {
    // The first slot of rule version 2 (slot 4), its copies come before it
    // began: the head's block naming version 2 waits for its slot and is
    // kept there; a copy of the same slot naming version 1, the version in
    // force on its parent, is dropped as it comes, its root known invalid.
    let v2 = chain_tx::schedule::Entry::new(2, vec![], 4, chain_block::testing::T0 + chain_tx::rules::DAY_MS);
    let (mut e, mut c, _) = start(sched(vec![v2]));
    for slot in 1..=3 {
        let b = next(&mut c, slot, Body::default());
        assert_eq!(sent(&mut e, &b, 1, slot).0, kept(&[b.root()]));
    }
    let b4 = c.build(4, Body::default());
    assert_eq!(b4.block.header.rule_version, 2);
    let old = b4.with(|b| b.header().rule_version = 1);
    let (out, g) = send(&mut e, &old, 2, 3);
    assert_eq!((out, g), (vec![Out::Dropped { root: old.root(), why: Dropped::NotInForce }], Gossip::Ignore));
    assert_eq!(e.not_valid(&old.root()), Some(NotValid::Header));
    let (out, g) = send(&mut e, &b4, 1, 3);
    assert_eq!((out, g), (vec![Out::Waiting { root: b4.root(), wait: Wait::Slot(4) }], Gossip::Ignore));
    let began = e.slot_began(4).unwrap();
    assert_eq!(drive(&mut e, began, 4), kept(&[b4.root()]));
}

#[test]
fn a_header_not_in_force_on_a_parent_checked_but_not_kept_is_marked() {
    // Block 5 is judged valid and waits for fork choice to keep it (the
    // engine's checked map): a parent this node knows, so a copy on it
    // whose header names rule version 1 is marked, as on a held parent.
    let (mut e, c, _) = switched();
    let b5 = c.build(5, Body::default());
    let (out, _) = send(&mut e, &b5, 1, 5);
    assert!(matches!(out[0], Out::Checked { root, .. } if root == b5.root()), "{out:?}");
    let child = c.build(6, Body::default()).with(|b| {
        b.header().rule_version = 1;
        b.header().parent_root = b5.root();
    });
    let (out, g) = send(&mut e, &child, 2, 6);
    assert_eq!((out, g), (vec![Out::Dropped { root: child.root(), why: Dropped::NotInForce }], Gossip::Ignore));
    assert_eq!(e.not_valid(&child.root()), Some(NotValid::Header));
}

#[test]
fn a_header_not_in_force_is_dropped_before_it_waits_for_anything() {
    // A straggler on an older release builds a block at every slot on its
    // own branch: rule version 1 where 2 is in force, on parents this node
    // never had. Each copy is invalid by its header alone, so it is dropped
    // as it comes, its sender not charged, whether its slot has begun or
    // not: it takes no room in the pool and asks no peer for its parent
    // (P61 2.8 validity step 2, 3.3). On a parent this node never saw its
    // root is not marked, as for a rule version the schedule lacks: no
    // room is taken from the roots 8.7 reads.
    let (mut e, c, b4) = switched();
    let stale = |slot: u64, n: u8| {
        c.build(slot, Body::default()).with(|b| {
            b.header().rule_version = 1;
            b.header().parent_root = [n; 32];
        })
    };
    for (slot, now) in [(5, 5), (6, 5), (7, 5)] {
        let s = stale(slot, 0x40 + slot as u8);
        let (out, g) = send(&mut e, &s, 2, now);
        assert_eq!((out, g), (vec![Out::Dropped { root: s.root(), why: Dropped::NotInForce }], Gossip::Ignore));
        assert_eq!(e.not_valid(&s.root()), None, "not marked on a parent never seen");
    }
    assert!(e.lineage().is_empty());
    assert!(e.pool().is_empty(), "no room taken: {}", e.pool().len());
    // A copy waiting on a parent held in the pool goes the same way.
    let orphan = c.build(5, Body::default()).with(|b| b.header().parent_root = [9; 32]);
    let (out, _) = send(&mut e, &orphan, 3, 5);
    assert_eq!(out[0], Out::Waiting { root: orphan.root(), wait: Wait::Parent([9; 32]) });
    let on_orphan = c.build(6, Body::default()).with(|b| {
        b.header().rule_version = 1;
        b.header().parent_root = orphan.root();
    });
    let (out, g) = send(&mut e, &on_orphan, 2, 6);
    assert_eq!((out, g), (vec![Out::Dropped { root: on_orphan.root(), why: Dropped::NotInForce }], Gossip::Ignore));
    assert_eq!(e.pool().len(), 1, "the orphan alone waits");
    // The verdict is the one the same header gets on a parent this node
    // holds, as before: only the order changed.
    let on_head = c.build(5, Body::default()).with(|b| b.header().rule_version = 1);
    assert_eq!(on_head.block.header.parent_root, b4.root());
    let (out, g) = send(&mut e, &on_head, 2, 5);
    assert_eq!((out, g), (vec![Out::Dropped { root: on_head.root(), why: Dropped::NotInForce }], Gossip::Ignore));
    assert_eq!(e.not_valid(&on_head.root()), Some(NotValid::Header));
    // A header in force on a parent no node holds still waits for it, and
    // the parent is asked for.
    let wanted = c.build(5, Body::default()).with(|b| b.header().parent_root = [8; 32]);
    let (out, g) = send(&mut e, &wanted, 4, 5);
    assert_eq!(
        (out, g),
        (
            vec![
                Out::Waiting { root: wanted.root(), wait: Wait::Parent([8; 32]) },
                Out::Fetch { root: [8; 32], from: 4 }
            ],
            Gossip::Ignore
        )
    );
    // And the head's own next block is kept.
    let b5 = c.build(5, Body::default());
    assert_eq!(sent(&mut e, &b5, 1, 5).0, kept(&[b5.root()]));
}

#[test]
#[ignore = "a measurement: cargo test --release -p chain-node -- --ignored --nocapture"]
fn the_head_state_rebuilt_along_2880_blocks() {
    // ENGINE.md 3: the head's state rebuilt from the finalized one along
    // a branch of 2,880 blocks, a day's at 30-second slots: the time. The
    // test chain's state is small: the rebuild copies the state's key
    // index once, then commits each block's Prepared, whose trees it
    // takes as they are.
    let s = sched(vec![]);
    let (mut e, mut a, _) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let side = next(&mut b, 1, Body::default());
    assert_eq!(sent(&mut e, &side, 1, 1).0, kept(&[side.root()]));
    let mut tip = side.root();
    for slot in 2..=2_881 {
        let blk = next(&mut a, slot, Body::default());
        assert_eq!(sent(&mut e, &blk, 1, slot).0, kept(&[blk.root()]));
        tip = blk.root();
    }
    e.set_head(&side.root()).unwrap();
    let t = Instant::now();
    assert_eq!(e.set_head(&tip).unwrap().moved, Moved::Rebuilt { blocks: 2_880 });
    let took = t.elapsed();
    assert_eq!(e.tree().head_state().roots(), a.state.roots());
    println!("rebuilt along 2,880 blocks in {took:?}, {} records", a.state.entries().unwrap().len());
}

// ------------------------------------------- finalization and restart

/// The engine's store, opened again by a restart on the same release.
fn reopen(e: Eng, s: &Schedule, days: &Arc<Days>) -> (Eng, restart::Opened<u8>) {
    let store = e.into_store();
    Engine::open(store, &genesis(s), s.clone(), Arc::new(Keyed), days.clone(), 0).unwrap()
}

/// What a restart must give back: the finalized state, the lists and the
/// blocks above the finalized one.
fn same_after_restart(a: &Eng, b: &Eng) {
    assert_eq!(a.tree().base().root, b.tree().base().root);
    assert_eq!(a.tree().base().state.entries().unwrap(), b.tree().base().state.entries().unwrap());
    assert_eq!(b.store().finalized_state().entries().unwrap(), b.tree().base().state.entries().unwrap());
    let roots = |e: &Eng| e.tree().blocks().map(|h| h.record.root).collect::<Vec<_>>();
    assert_eq!(roots(a), roots(b));
    assert_eq!(a.store().rosters(), b.store().rosters());
    assert_eq!(a.store().tdh_days(), b.store().tdh_days());
}

#[test]
fn finalization_commits_in_order_prunes_and_seals() {
    let s = sched(vec![]);
    let (mut e, mut a, days) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let b1 = next(&mut a, 1, Body::default());
    b.apply(&b1);
    let a2 = next(&mut a, 2, Body::default());
    let a5 = next(&mut a, 5, Body::default());
    let b3 = next(&mut b, 3, Body::default());
    for (blk, slot) in [(&b1, 1), (&a2, 2), (&a5, 5), (&b3, 3)] {
        sent(&mut e, blk, 1, slot);
    }
    e.set_head(&a5.root()).unwrap();
    let f = e.finalize(&a2.root()).unwrap();
    assert_eq!(f.finalized, vec![b1.root(), a2.root()]);
    assert_eq!(f.pruned, vec![b3.root()]);
    // Day N0's last slot is 3, above a2's: no day sealed yet.
    assert_eq!(f.sealed, Vec::<u32>::new());
    assert_eq!(e.store().finalized().map(|x| x.root), Some(a2.root()));
    let mut at_a2 = Chain::anchored(s.clone(), genesis(&s));
    at_a2.apply(&b1);
    at_a2.apply(&a2);
    assert_eq!(e.store().finalized_state().entries().unwrap(), at_a2.state.entries().unwrap());
    assert_eq!(e.tree().base().state.entries().unwrap(), at_a2.state.entries().unwrap());
    assert!(!e.tree().holds(&b3.root()) && !e.tree().holds(&b1.root()));
    assert!(e.store().block_bytes(&b3.root()).unwrap().is_some(), "every body stays on disk");
    assert_eq!(e.tree().head(), a5.root());
    assert_eq!(e.tree().head_state().entries().unwrap(), a.state.entries().unwrap());
    // A block on the pruned branch is dropped before slot processing.
    let b4 = next(&mut b, 4, Body::default());
    assert_eq!(send(&mut e, &b4, 1, 5).0, vec![Out::Dropped { root: b4.root(), why: Dropped::ParentNotHeld }]);
    // Again: nothing more. Then past day N0's last slot: N0 sealed.
    assert_eq!(e.finalize(&a2.root()).unwrap(), finalize::Finalization::default());
    let f = e.finalize(&a5.root()).unwrap();
    assert_eq!((f.finalized, f.sealed), (vec![a5.root()], vec![N0]));
    assert!(e.store().is_sealed(N0));
    let (r, opened) = reopen(e, &s, &days);
    assert_eq!(opened.blocks.len(), 1, "the finalized block alone: {opened:?}");
    assert_eq!(r.tree().base().state.entries().unwrap(), a.state.entries().unwrap());
}

#[test]
fn a_roster_list_one_fork_dropped_stays_while_another_reads_it() {
    // Dropping lists is per fork (8.1): fork A's gap block runs ten days'
    // fixes, whose retention deletes day N0's Roster record; fork B and the
    // finalized state still hold it, so its list stays. Once A is final,
    // no state holds it, and it goes.
    let s = sched(vec![]);
    let (mut e, mut a, _) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let b1 = next(&mut a, 1, Body::default());
    b.apply(&b1);
    let anchor_list = (N0, a.roster_root(N0));
    let gap = next(&mut a, 41, Body::default());
    let side = next(&mut b, 3, Body::default());
    for (blk, slot) in [(&b1, 1), (&gap, 41), (&side, 41)] {
        sent(&mut e, blk, 1, slot);
    }
    let held = e.tree().get(&gap.root()).unwrap();
    assert!(held.applied.fixes.iter().any(|f| f.dropped.contains(&N0)), "the gap's retention drops day N0");
    let f = e.finalize(&b1.root()).unwrap();
    assert_eq!(f.dropped, vec![]);
    assert!(e.store().roster(anchor_list.0, &anchor_list.1).is_some(), "fork B still reads it");
    let f = e.finalize(&gap.root()).unwrap();
    assert!(f.dropped.contains(&anchor_list), "{f:?}");
    assert!(e.store().roster(anchor_list.0, &anchor_list.1).is_none());
    // Every list left is one the finalized state's Roster records name.
    for (day, root) in e.store().rosters() {
        assert_eq!(a.roster_root(day), root, "day {day}");
    }
}

#[test]
fn a_restart_gives_back_the_same_chain() {
    // After blocks on two forks, a finalization and a TDH day, the store
    // opened again holds the same finalized state, the same lists and the
    // same blocks above the finalized one, and each head's state is a
    // fresh replay's; fork choice gets each block's facts back.
    let s = sched(vec![]);
    let (mut e, mut a, days) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut a, N0);
    b.tdh = a.tdh.clone();
    days.give(N0, OwnDay { item, lists: tdh_lists() });
    let b1 = next(&mut a, 1, Body { system: vec![item.system_item()], ..Body::default() });
    b.apply(&b1);
    let a2 = next(&mut a, 2, Body::default());
    let a3 = next(&mut a, 3, Body::default());
    let b3 = next(&mut b, 3, Body::default());
    let mut facts = Vec::new();
    for (blk, slot) in [(&b1, 1), (&a2, 2), (&a3, 3), (&b3, 3)] {
        let (out, _) = send(&mut e, blk, 1, slot);
        facts.push(super::tests::facts(&out));
        drive(&mut e, out, slot);
    }
    e.finalize(&b1.root()).unwrap();
    let saved = forkchoice::Saved {
        justified: ChainCheckpoint::default(),
        finalized: ChainCheckpoint::default(),
        unrealized_justified: ChainCheckpoint::default(),
        unrealized_finalized: ChainCheckpoint::default(),
        time_ms: 7,
        marks: None,
    };
    e.store_mut().put_saved(&saved).unwrap();
    let before = (e.tree().base().state.entries().unwrap(), e.store().rosters(), e.store().tdh_days());
    let mut shadow =
        Engine::<MemStore, u8>::from_anchor(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), days.clone())
            .unwrap();
    for (blk, slot) in [(&b1, 1), (&a2, 2), (&a3, 3), (&b3, 3)] {
        sent(&mut shadow, blk, 1, slot);
    }
    let before_final = shadow.tree().watch_head();
    shadow.finalize(&b1.root()).unwrap();
    assert!(!before_final.current());
    let before_restart = e.tree().watch_head();
    let (mut r, opened) = reopen(e, &s, &days);
    assert!(!before_restart.current());
    assert!(r.tree().watch_head().current());
    same_after_restart(&shadow, &r);
    assert_eq!((r.tree().base().state.entries().unwrap(), r.store().rosters(), r.store().tdh_days()), before);
    assert_eq!(opened.saved.map(|x| x.time_ms), Some(7));
    assert_eq!(opened.refused, vec![]);
    // The replay finds the forks' two blocks of slot 3 by one key again.
    assert!(opened.left.iter().all(|o| matches!(o, Out::DoubleProposal { slot: 3, .. })), "{:?}", opened.left);
    // The finalized block, then the replay, each with the facts import gave
    // the first time, save the arrival.
    assert_eq!(opened.blocks[0].root, b1.root());
    let mut replayed: Vec<NewBlock> = opened.blocks[1..].to_vec();
    let mut first: Vec<NewBlock> = facts[1..].iter().map(|f| NewBlock { arrival_ms: 0, ..f.clone() }).collect();
    replayed.sort_by_key(|f| f.root);
    first.sort_by_key(|f| f.root);
    assert_eq!(replayed, first);
    assert!(r.tdh().roots(N0).is_some(), "day N0's lists, proved and loaded");
    r.set_head(&a3.root()).unwrap();
    assert_eq!(r.tree().head_state().entries().unwrap(), a.state.entries().unwrap());
    r.set_head(&b3.root()).unwrap();
    assert_eq!(r.tree().head_state().entries().unwrap(), b.state.entries().unwrap());
}

#[test]
fn a_restart_refuses_lists_that_fail_their_proof() {
    // A list replaced while the node was down: a roster list whose entry
    // changed fails verify_list, and TDH lists that don't give their
    // TdhDay's roots are dropped; both are reported.
    let s = sched(vec![]);
    let (mut e, mut c, days) = start(s.clone());
    let item = tdh_day_of(&mut c, N0);
    days.give(N0, OwnDay { item, lists: tdh_lists() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    sent(&mut e, &b1, 1, 1);
    e.finalize(&b1.root()).unwrap();
    let mut store = e.into_store();
    let (day, root) = (N0, c.roster_root(N0));
    let mut list = store.roster(day, &root).unwrap().to_vec();
    list[0].weight += 1;
    store.drop_roster(day, &root).unwrap();
    store.put_roster(day, &root, &list).unwrap();
    let key = lists_key(&item);
    let mut lists = tdh_lists();
    lists.leaves[0].wallet_tdh += 1;
    store.drop_tdh(N0, &key).unwrap();
    store.put_tdh(N0, &key, &lists).unwrap();
    let (r, opened) = Engine::<MemStore, u8>::open(store, &genesis(&s), s.clone(), Arc::new(Keyed), days, 0).unwrap();
    assert_eq!(opened.refused, vec![(day, root), (N0, key)]);
    assert!(r.store().roster(day, &root).is_none());
    assert!(r.store().tdh(N0, &key).is_none());
    assert!(r.tdh().roots(N0).is_none());
}

#[test]
fn a_restart_on_another_anchor_is_refused() {
    let s = sched(vec![]);
    let (e, _, days) = logs();
    let store = e.into_store();
    let mut other = genesis(&s);
    other.genesis_files_root = [1; 32];
    let r = Engine::<MemStore, u8>::open(store, &other, s.clone(), Arc::new(Keyed), days, 0);
    assert!(matches!(r, Err(EngineError::Invariant(_))));
}

#[test]
fn a_restart_holds_the_store_to_this_releases_genesis_mix() {
    // The start check's pin on a restart (8.1): the store's genesisMix,
    // which its anchor drew from its files' root, must be the anchor mix
    // of the files this release's anchor was built from. A store anchored
    // on other genesis files, here a roster signed in another registry
    // domain, stops the start with 0x2C27 GENESIS_FILES field 2 before
    // anything else is read. The same anchor opens, and the engine keeps
    // its start check's token and seats.
    let s = sched(vec![]);
    let days = Arc::new(Days::default());
    let elsewhere = chain_block::testing::genesis_in(&s, &[0x5d; 32]);
    assert_ne!(elsewhere.genesis_files_root, genesis(&s).genesis_files_root);
    let e = Engine::<MemStore, u8>::from_anchor(MemStore::new(), &elsewhere, s.clone(), Arc::new(Keyed), days.clone())
        .unwrap();
    let r = Engine::<MemStore, u8>::open(e.into_store(), &genesis(&s), s.clone(), Arc::new(Keyed), days, 0);
    match r {
        Err(EngineError::Halt { code, why }) => {
            assert_eq!(code, chain_tx::codes::GENESIS_FILES);
            assert!(why.starts_with("field 2:"), "{why}");
        }
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("a store of another genesis opened"),
    }
    let (e, _, days) = logs();
    let a = genesis(&s);
    let (r, _) = Engine::<MemStore, u8>::open(e.into_store(), &a, s.clone(), Arc::new(Keyed), days, 0).unwrap();
    assert_eq!(r.start(), &a.start);
}

#[test]
fn a_first_open_starts_from_the_anchor() {
    let s = sched(vec![]);
    let days = Arc::new(Days::default());
    let (e, opened) =
        Engine::<MemStore, u8>::open(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), days, 0).unwrap();
    assert_eq!(opened.saved, None);
    assert_eq!(opened.blocks.len(), 1);
    assert_eq!(opened.blocks[0].root, genesis(&s).root);
    assert_eq!(e.store().finalized().map(|f| f.height), Some(0));
}

#[test]
fn the_weights_are_the_checkpoint_states_roster() {
    // 8.8: the roster of cp.epoch's day in cp's checkpoint state, its root's
    // post-state advanced to the epoch's first slot. Epoch 2 starts at slot
    // 4, day N0 + 1, whose roster the fix at slot 2 made: on b1 (slot 1)
    // the advance runs that fix; on b3 (slot 3) the state holds it.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    sent(&mut e, &b1, 1, 1);
    let want = |c: &Chain| {
        let day = N0 + 1;
        let record = typed::get::<Roster, _>(&c.state, &chain_state::keys::roster(day)).unwrap();
        let slices = c.list(day).iter().map(|x| (x.key_id, x.weight)).collect();
        forkchoice::Roster { w: record.w, slots_per_epoch: 2, slices }
    };
    let computed = e.steps().computed();
    let got = e.weights(&ChainCheckpoint { epoch: 2, root: b1.root() }).unwrap().unwrap();
    let b2 = next(&mut c, 2, Body::default());
    let b3 = next(&mut c, 3, Body::default());
    assert_eq!(got, want(&c), "through the advance's fix");
    assert!(e.steps().get(&b1.root(), 4).is_some(), "the advance's step kept");
    assert_eq!(e.steps().computed(), computed, "weights' steps aren't a copy's");
    sent(&mut e, &b2, 1, 2);
    sent(&mut e, &b3, 1, 3);
    assert_eq!(e.weights(&ChainCheckpoint { epoch: 2, root: b3.root() }).unwrap(), Some(want(&c)));
    assert_eq!(e.weights(&ChainCheckpoint { epoch: 2, root: [9; 32] }).unwrap(), None);
    let anchor = e.weights(&ChainCheckpoint { epoch: 0, root: [0; 32] }).unwrap().unwrap();
    assert_eq!(anchor.slices.len(), c.list(N0).len(), "a root of zero is the anchor's");
}

/// CUT-GATE(rc.16): the cut runs `cargo test --workspace -- --ignored
/// cut_gate_`, and this fails while the tree's state copies are full ones.
#[test]
#[ignore = "CUT-GATE(rc.16): fails until fork_state is chain-state's State::fork"]
fn cut_gate_tree_forks_states() {
    // Every state copy goes through tree::fork_state, a full copy until
    // chain-state's fork lands; with it the swap is one line.
    if chain_state::FORK_IS_COPY {
        panic!("the tree still copies states in full: fork_state must be State::fork by the rc.16 cut");
    }
}

#[test]
fn a_tdh_leaf_takes_72_bytes() {
    // The figure finalization's doc gives for the TDH lists kept in memory.
    assert_eq!(std::mem::size_of::<chain_exec::tdh::TdhLeaf>(), 72);
}

#[test]
fn a_tdh_days_lists_survive_finalization() {
    // 5.2: a full node keeps a day's lists as long as its blocks' bodies,
    // whatever execution still holds: finalization leaves them in the
    // store.
    let s = sched(vec![]);
    let (mut e, mut c, days) = start(s.clone());
    let item = tdh_day_of(&mut c, N0);
    days.give(N0, OwnDay { item, lists: tdh_lists() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 41, Body::default());
    sent(&mut e, &b1, 1, 1);
    sent(&mut e, &b2, 1, 41);
    e.finalize(&b2.root()).unwrap();
    assert!(e.store().tdh(N0, &lists_key(&item)).is_some());
}

#[test]
#[ignore = "a measurement of the stand-in's full copies: cargo test --release -p chain-node -- --ignored --nocapture"]
fn state_copies_at_a_million_keys() {
    // The core lane's 9.15 s at 64M keys is the first write to a copied
    // state's key index. At a million keys: the first head commit after a
    // start, a finalization then a head commit, and a fork's child import,
    // whose parent's state is built from a copy.
    let s = sched(vec![]);
    let padded = || {
        let mut a = genesis(&s);
        for i in 0..1_000_000u32 {
            let mut w = [0u8; 20];
            w[..4].copy_from_slice(&i.to_be_bytes());
            w[19] = 0xEE;
            let holder = chain_tx::hash::address_word(&w);
            chain_exec::money::credit(
                &mut a.state,
                chain_state::keys::HolderKind::Address,
                &holder,
                &chain_tx::ids::asset_fake6529(),
                1,
            )
            .unwrap();
        }
        a
    };
    let days = Arc::new(Days::default());
    let mut e =
        Engine::<MemStore, u8>::from_anchor(MemStore::new(), &padded(), s.clone(), Arc::new(Keyed), days).unwrap();
    let mut a = Chain::anchored(s.clone(), padded());
    let mut b = Chain::anchored(s.clone(), padded());
    let b1 = next(&mut a, 1, Body::default());
    b.apply(&b1);
    let b2 = next(&mut a, 2, Body::default());
    b.apply(&b2);
    let b3 = next(&mut a, 3, Body::default());
    let side = next(&mut b, 4, Body::default());
    sent(&mut e, &b1, 1, 1);
    let t = Instant::now();
    e.set_head(&b1.root()).unwrap();
    let first_head = t.elapsed();
    sent(&mut e, &b2, 1, 2);
    let t = Instant::now();
    e.finalize(&b1.root()).unwrap();
    let fin = t.elapsed();
    let t = Instant::now();
    e.set_head(&b2.root()).unwrap();
    let head_after = t.elapsed();
    sent(&mut e, &b3, 1, 3);
    e.set_head(&b3.root()).unwrap();
    let t = Instant::now();
    assert_eq!(sent(&mut e, &side, 2, 4).0, kept(&[side.root()]));
    let fork_child = t.elapsed();
    let (app, reg) = e.tree().base().state.len();
    println!(
        "{} keys: first head commit {first_head:?}; finalization {fin:?}, then a head commit {head_after:?}; \
         a fork's child {fork_child:?}",
        app + reg
    );
}

// --------------------------------------------------- review round 1

#[test]
fn a_forged_copy_of_a_held_block_is_rejected_not_forwarded() {
    // The root doesn't bind field 14: other bytes under a held root differ
    // only in the signature, so they are a bad copy, rejected and never
    // forwarded, the root unmarked; the held bytes stay Accept. For a kept
    // block, a checked one and one waiting for this node's TDH day.
    let (mut e, mut c, _) = logs();
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let forged = |b: &Owned| b.with(|x| x.signer = [0x99; 48]);
    let bad =
        |b: &Owned, from| (vec![Out::BadCopy { root: Some(b.root()), why: BadCopy::Signature, from }], Gossip::Reject);
    // Waiting for the TDH day.
    assert_eq!(send(&mut e, &b1, 1, 1).0, vec![Out::Waiting { root: b1.root(), wait: Wait::Tdh(N0) }]);
    assert_eq!(send(&mut e, &forged(&b1), 2, 1), bad(&b1, 2));
    assert_eq!(send(&mut e, &b1, 3, 1).1, Gossip::Accept);
    // Checked.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    assert!(matches!(send(&mut e, &b1, 1, 1).0[0], Out::Checked { .. }));
    assert_eq!(send(&mut e, &forged(&b1), 2, 1), bad(&b1, 2));
    assert_eq!(send(&mut e, &b1, 3, 1).1, Gossip::Accept);
    // Kept.
    e.keep(&b1.root(), 1).unwrap();
    assert_eq!(send(&mut e, &forged(&b1), 2, 1), bad(&b1, 2));
    assert!(matches!(e.store().known(&b1.root()), Some(Known::Valid(_))), "unmarked, still held");
    let dup = vec![Out::Dropped { root: b1.root(), why: Dropped::Duplicate }];
    assert_eq!(send(&mut e, &b1, 0, 1), (dup, Gossip::Accept), "its own bytes, from itself too");
}

#[test]
fn a_bad_copy_on_a_side_branch_with_its_step_kept_builds_no_state() {
    // A copy whose slot step is kept is gated and checked on the step
    // alone; the parent's state, built from a copy for a parent that isn't
    // the head, is built only for execution. So a bad copy on a side
    // branch costs no rebuild.
    let s = sched(vec![]);
    let (mut e, mut a, _) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let b1 = next(&mut a, 1, Body::default());
    b.apply(&b1);
    let a2 = next(&mut a, 2, Body::default());
    let vote = b.vote(1, 0, b1.root());
    let b2 = next(&mut b, 2, Body { votes: vec![vote], ..Body::default() });
    for (blk, slot) in [(&b1, 1), (&a2, 2), (&b2, 2)] {
        sent(&mut e, blk, 1, slot);
    }
    e.set_head(&a2.root()).unwrap();
    // The step of slot 3 on b2, kept as the precompute would keep it.
    let step = chain_block::frame::slot_step(&b.parent(), 3, &b.inputs()).unwrap();
    e.steps_mut().put(b2.root(), step);
    let b3 = b.build(3, Body::default());
    let forged = b3.with(|x| x.signer = [0x99; 48]);
    let (rebuilds, computed) = (e.tree().rebuilds(), e.steps().computed());
    let bad = vec![Out::BadCopy { root: Some(b3.root()), why: BadCopy::Signature, from: 7 }];
    assert_eq!(send(&mut e, &forged, 7, 3), (bad, Gossip::Reject));
    assert_eq!((e.tree().rebuilds(), e.steps().computed()), (rebuilds, computed), "no state, no slot processing");
    // The good copy builds b2's state once, to execute.
    assert_eq!(sent(&mut e, &b3, 2, 3).0, kept(&[b3.root()]));
    assert_eq!(e.tree().rebuilds(), rebuilds + 1);
}

#[test]
fn a_blocks_tdh_lists_are_written_before_the_block() {
    // As its roster lists: a store that refuses the block (its day sealed)
    // holds the TDH day's lists it applies.
    let (mut e, mut c, days) = logs();
    let item = tdh_day_of(&mut c, N0);
    days.give(N0, OwnDay { item, lists: tdh_lists() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    assert!(matches!(send(&mut e, &b1, 1, 1).0[0], Out::Checked { .. }));
    e.store_mut().seal(N0).unwrap();
    assert!(matches!(e.keep(&b1.root(), 1), Err(EngineError::Store(StoreError::Sealed(N0)))));
    assert_eq!(e.store().tdh(N0, &lists_key(&item)), Some(&tdh_lists()));
    assert_eq!(e.store().known(&b1.root()), None);
}

#[test]
fn an_error_from_execution_halts_the_engine_and_marks_nothing() {
    // P61 9.3: chain-exec's error where a verdict is due is the node's own
    // fault: the engine halts with 0xF001 and the error's text, the root
    // unmarked and nothing of the block written. Here the roster list the
    // block's slot processing reads is gone from the store.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    let list = (N0, c.roster_root(N0));
    e.store_mut().drop_roster(list.0, &list.1).unwrap();
    let before = (e.store().rosters(), e.store().tdh_days(), e.tree().len());
    let copy = Copy { bytes: b1.block.encode(), from: 1u8, received_ms: 1_000 };
    let mut given = Vec::new();
    let r = e.receive(copy, 1, &mut |g| given.push(g));
    assert_eq!(given, [Gossip::Ignore], "the copy's verdict before the halt");
    let Err(EngineError::Halt { code, why }) = r else { panic!("{r:?}") };
    assert_eq!(code, chain_tx::codes::INVARIANT);
    assert!(why.contains("roster list"), "{why}");
    assert_eq!(e.store().known(&b1.root()), None);
    assert_eq!((e.store().rosters(), e.store().tdh_days(), e.tree().len()), before);
}

/// What `f` gives, and the lines at warn it logs, through a subscriber of
/// this thread's own while it runs.
fn warned<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Level, Metadata};

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<String>>>);
    struct Message(String);
    impl Visit for Message {
        fn record_debug(&mut self, field: &Field, value: &dyn core::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
    }
    impl tracing::Subscriber for Lines {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, e: &Event<'_>) {
            if *e.metadata().level() == Level::WARN {
                let mut m = Message(String::new());
                e.record(&mut m);
                self.0.lock().unwrap().push(m.0);
            }
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }
    let lines = Lines::default();
    let r = tracing::subscriber::with_default(lines.clone(), f);
    let said = lines.0.lock().unwrap().clone();
    (r, said)
}

/// The authorization at authVersion 2 of the two keys of the genesis
/// account that holds `key`: a kind 1 naming keys, which reaches check 9
/// on a chain whose day gives its wallet TDH.
fn own_keys_again(key: &chain_exec::consensus::RosterEntry) -> chain_tx::consensus::Authorization {
    let w = holder_of(key);
    let i = (0..6u8).find(|&i| validator(i).address() == w.address()).unwrap();
    authorization(&w, 2, &[[0x10 + 2 * i; 48], [0x11 + 2 * i; 48]])
}

/// A chain at day N0 (block 1 applied it, kept here), and day N0 + 1's
/// item and lists on it, not yet given to this node.
fn at_n0() -> (Eng, Chain, Arc<Days>, chain_exec::daily::TdhDailyApply, chain_exec::tdh::Lists) {
    let (mut e, mut c, days) = logs();
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let item = tdh_day_with(&mut c, N0, lists.clone());
    days.give(N0, OwnDay { item, lists: lists.clone() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    assert_eq!(sent(&mut e, &b1, 1, 1), (kept(&[b1.root()]), Gossip::Accept));
    let item = tdh_day_with(&mut c, N0 + 1, lists.clone());
    (e, c, days, item, lists)
}

#[test]
fn a_block_applying_a_day_with_an_auth_item_runs_on_that_days_own_lists() {
    // exec-halt, rc.21's fix: block 5 applies TDH day N0 + 1 and carries
    // its proposer's AUTH item naming keys, whose check 9 reads the weight
    // on the day the block applies. Execution's held lists take a day only
    // when a block applying it is kept; the block's own execution reads the
    // day beside them (engine::ahead), here this node's own day, which the
    // item is. It is valid and kept, and nothing is said.
    let (mut e, c, days, item, lists) = at_n0();
    let day = N0 + 1;
    days.give(day, OwnDay { item, lists });
    let p = c.proposer(5);
    let both = c.build(5, Body { system: vec![item.system_item()], auth: vec![own_keys_again(&p)], ..Body::default() });
    let (got, said) = warned(|| sent(&mut e, &both, 7, 5));
    assert_eq!(got, (kept(&[both.root()]), Gossip::Accept));
    assert_eq!(said, Vec::<String>::new());
    assert_eq!(e.tdh().roots(day), Some(chain_exec::tdh::DayLists::of(day, &item.record())), "kept, and held");
}

#[test]
fn a_block_that_cant_run_for_a_day_this_node_lacks_waits_and_runs_once_the_day_comes() {
    // The same block on a node that hasn't computed day N0 + 1 yet: its
    // run stops at the lists (ExecError::Input). No halt: it waits in the
    // pool for the day, unmarked, said once at warn; a block built on it
    // waits on it with no fetch; a slot beginning doesn't wake it. Once
    // the day is here (the driver's tdh_ready), it runs on the day's lists
    // and is kept, and the block on it after it.
    let (mut e, mut c, days, item, lists) = at_n0();
    let day = N0 + 1;
    let p = c.proposer(5);
    let both = c.build(5, Body { system: vec![item.system_item()], auth: vec![own_keys_again(&p)], ..Body::default() });
    let root = both.root();
    let (sent_once, said) = warned(|| send(&mut e, &both, 7, 5));
    assert_eq!(sent_once, (vec![Out::Waiting { root, wait: Wait::Tdh(day) }], Gossip::Accept));
    let short = |b: &B32| b[..4].iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(said.len(), 1, "{said:?}");
    let parts = ["slot 5,", "height 2 ", &short(&root), &short(&p.key_id), &format!("TDH day {day},"), "doesn't hold"];
    for part in parts {
        assert!(said[0].contains(part), "{part:?} in {}", said[0]);
    }
    assert_eq!(e.store().known(&root), None, "not marked");
    assert_eq!(e.pool().wait_of(&root), Some(Wait::Tdh(day)));
    c.apply(&both);
    let child = next(&mut c, 6, Body::default());
    let waits = vec![Out::Waiting { root: child.root(), wait: Wait::Parent(root) }];
    assert_eq!(send(&mut e, &child, 7, 6), (waits, Gossip::Ignore), "no fetch");
    assert_eq!(e.slot_began(7).unwrap(), vec![]);
    assert_eq!(e.tdh_ready().unwrap(), vec![], "no day yet: it waits on");
    days.give(day, OwnDay { item, lists });
    let woken = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, woken, 7), kept(&[root, child.root()]), "run on the day, then the block on it");
    assert!(matches!(e.store().known(&root), Some(Known::Valid(_))));
}

#[test]
fn a_block_that_cant_run_and_carries_an_item_unlike_this_nodes_day_is_invalid() {
    // 2.8 step 7 decides a block that can't run: an item unlike this
    // node's own day makes it invalid, as it would after a run. On a day
    // worked out again it is compared and let go unmarked instead.
    let (mut e, c, days, item, lists) = at_n0();
    let day = N0 + 1;
    let mut own = item;
    own.actors_count += 1;
    days.give(day, OwnDay { item: own, lists });
    let p = c.proposer(5);
    let both = c.build(5, Body { system: vec![item.system_item()], auth: vec![own_keys_again(&p)], ..Body::default() });
    let (out, _) = send(&mut e, &both, 7, 5);
    assert!(matches!(out.as_slice(), [Out::Invalid { root, .. }] if *root == both.root()), "{out:?}");
    assert!(matches!(e.store().known(&both.root()), Some(Known::Invalid(_))));
}

#[test]
fn a_block_this_node_kept_runs_again_at_a_restart_on_the_lists_it_stored() {
    // The restart path (exec-halt's restart.rs note): a kept block above
    // the finalized one that applies a day and carries an AUTH item is
    // replayed through import before any block of that day is kept again.
    // Its run reads the lists the store kept under the item's key.
    let (mut e, c, days, item, lists) = at_n0();
    let day = N0 + 1;
    days.give(day, OwnDay { item, lists });
    let p = c.proposer(5);
    let both = c.build(5, Body { system: vec![item.system_item()], auth: vec![own_keys_again(&p)], ..Body::default() });
    assert_eq!(sent(&mut e, &both, 7, 5), (kept(&[both.root()]), Gossip::Accept));
    // A node that no longer has its own day (none given): only the store.
    let (r, opened) = reopen(e, &sched(vec![]), &Arc::new(Days::default()));
    assert!(r.tree().holds(&both.root()), "replayed and kept");
    assert!(opened.left.is_empty(), "{:?}", opened.left);
}

/// Below the switch slot a block that differs from a day worked out again
/// is compared and said, the go/no-go's evidence, but never counted for
/// the day's gate: it never runs, so its header's proposer is unchecked.
#[test]
fn below_the_switch_slot_a_comparison_is_said_never_counted() {
    let mut c = Chain::anchored(sched(vec![]), genesis(&sched(vec![])));
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let mut lists = item;
    lists.actors_count += 1;
    let (mut e, days) = with_day_worked_out_again("below-x", lists);
    e.set_tdh_from(5);
    assert_eq!(send(&mut e, &b1, 1, 1).0, vec![Out::Waiting { root: b1.root(), wait: Wait::BeforeX(5) }]);
    let said = e.tdh_compared();
    assert!(said.len() == 1 && !said[0].matched && said[0].root == b1.root(), "{said:?}");
    days.compared(N0, false, &[0xEE; 32]);
    assert!(days.proposable(N0), "one other key: the block below X counted for nothing");
}

#[test]
fn below_the_switch_slot_a_block_that_applies_a_day_waits_unrun() {
    // The switch slot (rc.21's X, crate::tdh_from), checked before any
    // run: a block below it that carries a TDH item waits (Wait::BeforeX),
    // its copy checked, never run and never marked, even with this node's
    // day at hand, and whatever else it carries: here an AUTH item whose
    // check 9 would stop a run on a node without the day. Nothing is said
    // at warn, and neither a slot beginning nor a day's coming wakes it.
    // The same day at X goes in.
    let (mut e, c, days, item, lists) = at_n0();
    e.set_tdh_from(6);
    days.give(N0 + 1, OwnDay { item, lists });
    let p = c.proposer(5);
    let both = c.build(5, Body { system: vec![item.system_item()], auth: vec![own_keys_again(&p)], ..Body::default() });
    let (got, said) = warned(|| send(&mut e, &both, 7, 5));
    assert_eq!(got, (vec![Out::Waiting { root: both.root(), wait: Wait::BeforeX(6) }], Gossip::Accept));
    assert_eq!(said, Vec::<String>::new(), "nothing at warn");
    assert_eq!(e.store().known(&both.root()), None, "not marked");
    assert_eq!(e.slot_began(7).unwrap(), vec![]);
    assert_eq!(e.tdh_ready().unwrap(), vec![]);
    assert_eq!(e.pool().wait_of(&both.root()), Some(Wait::BeforeX(6)));
    let at_x = c.build(6, Body { system: vec![item.system_item()], ..Body::default() });
    assert_eq!(sent(&mut e, &at_x, 7, 6), (kept(&[at_x.root()]), Gossip::Accept));
}

#[test]
fn an_older_releases_step_7_verdict_is_judged_again() {
    // An older release marked block 1 invalid at 2.8 step 7, against an
    // own day of its that was wrong (a verdict with no P61 code). This
    // release judges the block again: valid now, it is kept, and the
    // valid record takes the verdict's place.
    let (mut e, mut c, days) = logs();
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let item = tdh_day_with(&mut c, N0, lists.clone());
    days.give(N0, OwnDay { item, lists });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let verdict = crate::store::InvalidRecord {
        root: b1.root(),
        parent: b1.block.header.parent_root,
        slot: 1,
        day: N0,
        reject: None,
    };
    assert!(verdict.judged_again() && !verdict.is_rule_version());
    e.store_mut().put_invalid(&verdict).unwrap();
    assert!(matches!(e.store().known(&b1.root()), Some(Known::Invalid(_))));
    assert_eq!(sent(&mut e, &b1, 1, 1), (kept(&[b1.root()]), Gossip::Accept));
    assert!(matches!(e.store().known(&b1.root()), Some(Known::Valid(_))), "the valid record in its place");
}

#[test]
fn a_block_marked_against_an_own_day_since_replaced_is_judged_again() {
    // Marked invalid at 2.8 step 7 against this node's own day, which was
    // wrong; the backfill replaces the day (here: the right one given).
    // Its next copy was Ignore while the verdict stood; once the day has
    // changed (tdh_ready), the copy runs again and the block goes in.
    let (mut e, mut c, days) = logs();
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let item = tdh_day_with(&mut c, N0, lists.clone());
    let mut wrong = item;
    wrong.actors_count += 1;
    days.give(N0, OwnDay { item: wrong, lists: lists.clone() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let (out, _) = send(&mut e, &b1, 1, 1);
    assert!(matches!(out.as_slice(), [Out::Invalid { .. }]), "{out:?}");
    let dup = || (vec![Out::Dropped { root: b1.root(), why: Dropped::Duplicate }], Gossip::Ignore);
    assert_eq!(send(&mut e, &b1, 2, 1), dup(), "the verdict stands");
    assert_eq!(e.tdh_ready().unwrap(), vec![], "the day hasn't changed");
    assert_eq!(send(&mut e, &b1, 2, 1), dup());
    days.give(N0, OwnDay { item, lists });
    assert_eq!(e.tdh_ready().unwrap(), vec![]);
    assert_eq!(sent(&mut e, &b1, 3, 1), (kept(&[b1.root()]), Gossip::Accept), "judged again, and in");
}

#[test]
fn a_block_that_cant_run_before_its_copy_check_only_waits() {
    // Its slot processing stops (no wallet list for N0 + 1's roster fix)
    // before the copy check verified its proposer: step 7 doesn't decide
    // it, even with an item unlike this node's day. It waits, unmarked.
    let (mut e, c, days, item, lists) = at_n0();
    let mut own = item;
    own.actors_count += 1;
    days.give(N0 + 1, OwnDay { item: own, lists });
    assert!(e.tdh.remove(N0));
    let b6 = c.build(6, Body { system: vec![item.system_item()], ..Body::default() });
    let (out, g) = send(&mut e, &b6, 7, 6);
    assert_eq!((out, g), (vec![Out::Waiting { root: b6.root(), wait: Wait::Tdh(N0 + 1) }], Gossip::Ignore));
    assert_eq!(e.store().known(&b6.root()), None, "not marked");
}

#[test]
fn a_block_this_node_cant_judge_for_another_input_is_let_go_unmarked() {
    // Any other ExecError::Input, in a block with no TDH item: here this
    // node's execution has lost day N0's lists after keeping block 1,
    // which applied the day. Block 5 carries an AUTH item, whose check 9
    // reads the day; its slot's step on block 1 was computed while the
    // lists were there, so its run stops in execution, past the copy
    // check. Block 6 has no step kept, and its slot processing stops at
    // N0 + 1's roster fix, which reads day N0's wallet list, before the
    // copy check. The engine halts on neither: each copy is let go
    // unmarked and said once at warn, with its slot, height, root,
    // proposer key and the error. With the lists back, a later copy of
    // each is judged, and kept.
    let (mut e, mut c, days) = logs();
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let item = tdh_day_with(&mut c, N0, lists.clone());
    days.give(N0, OwnDay { item, lists: lists.clone() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    assert_eq!(sent(&mut e, &b1, 1, 1), (kept(&[b1.root()]), Gossip::Accept));
    let step = chain_block::frame::slot_step(&c.parent(), 5, &c.inputs()).unwrap();
    e.steps_mut().put(b1.root(), step);
    assert!(e.tdh.remove(N0));
    let p = c.proposer(5);
    let b5 = c.build(5, Body { auth: vec![own_keys_again(&p)], ..Body::default() });
    let b6 = c.build(6, Body::default());
    let short = |b: &B32| b[..4].iter().map(|x| format!("{x:02x}")).collect::<String>();
    for (b, verdict, error) in
        [(&b5, Gossip::Accept, "a TDH day this node doesn't hold"), (&b6, Gossip::Ignore, "committed input: ")]
    {
        let root = b.root();
        let slot = b.block.header.slot;
        let (sent_once, said) = warned(|| send(&mut e, b, 7, slot));
        assert_eq!(sent_once, (vec![Out::Dropped { root, why: Dropped::Unjudged }], verdict), "slot {slot}");
        assert_eq!(said.len(), 1, "{said:?}");
        let key = short(&b.block.header.proposer_key_id);
        for part in [&format!("slot {slot},"), "height 2 ", &short(&root), &key, error] {
            assert!(said[0].contains(part), "{part:?} in {}", said[0]);
        }
        assert_eq!(e.store().known(&root), None, "not marked");
    }
    e.tdh.insert_lists(N0, lists).unwrap();
    for b in [&b5, &b6] {
        let (out, said) = warned(|| sent(&mut e, b, 8, 6));
        assert_eq!((out, said), ((kept(&[b.root()]), Gossip::Accept), vec![]), "a later copy is judged");
    }
}

#[test]
fn a_forged_copy_waiting_first_never_shuts_out_the_genuine_one() {
    // 2.8's buffer: a peer that fills its share delays only its own copies.
    // A forged b2 (field 14 by another key) waits for its parent first; the
    // genuine b2 from another peer waits beside it, not dropped as a
    // duplicate; when b1 comes, the forged one is a bad copy and the
    // genuine one is kept.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    let b2 = next(&mut c, 2, Body::default());
    let forged = b2.with(|x| x.signer = [0x99; 48]);
    let waits = Out::Waiting { root: b2.root(), wait: Wait::Parent(b1.root()) };
    assert_eq!(send(&mut e, &forged, 7, 2).0[0], waits);
    assert_eq!(send(&mut e, &b2, 2, 2).0[0], waits, "another copy of the root, not a duplicate");
    assert_eq!(e.pool().len(), 2);
    assert_eq!((e.pool().of_peer(&7), e.pool().of_peer(&2)), (1, 1), "each in its own peer's share");
    let dup = vec![Out::Dropped { root: b2.root(), why: Dropped::Duplicate }];
    assert_eq!(send(&mut e, &forged, 7, 2), (dup, Gossip::Ignore), "the same bytes again");
    assert_eq!(
        sent(&mut e, &b1, 3, 2).0,
        vec![
            Out::Kept { root: b1.root() },
            Out::BadCopy { root: Some(b2.root()), why: BadCopy::Signature, from: 7 },
            Out::Kept { root: b2.root() },
        ]
    );
    assert!(e.pool().is_empty());
}

// ------------------------------------------------------- core-v2 facts

/// The facts a checked block gives fork choice.
fn facts(out: &[Out<u8>]) -> NewBlock {
    out.iter()
        .find_map(|o| match o {
            Out::Checked { block, .. } => Some((**block).clone()),
            _ => None,
        })
        .expect("a checked block")
}

#[test]
fn fork_choice_gets_each_votes_item_with_its_signers() {
    // NewBlock.votes is VotesRan.items: each VOTES item in block order with
    // its signers of a positive count, an item that first-includes nobody
    // among them. Block 2 carries slot 1's two committees' votes, for two
    // heads; block 3 carries committee 0's again, whose signers block 2
    // first included.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    sent(&mut e, &b1, 1, 1);
    let (va, vb) = (c.vote(1, 0, b1.root()), c.vote(1, 1, [9; 32]));
    let keys_of = |c: &Chain, v: &chain_tx::consensus::VoteItem| -> Vec<B32> {
        let committed = c.committed();
        let cx = c.cx(c.slot + 1, &committed);
        let slot = chain_exec::consensus::committees::of_slot(&c.state, &cx, v.vote.slot).unwrap();
        let members = slot.members.iter().enumerate().filter(|(i, _)| (v.committees >> i) & 1 == 1);
        members.flat_map(|(_, m)| m.clone()).map(|i| c.list(N0)[i as usize].key_id).collect()
    };
    let (ka, kb) = (keys_of(&c, &va), keys_of(&c, &vb));
    assert!(!ka.is_empty() && !kb.is_empty());
    let b2 = next(&mut c, 2, Body { votes: vec![va.clone(), vb.clone()], ..Body::default() });
    let (out, _) = send(&mut e, &b2, 1, 2);
    let got = facts(&out).votes;
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].vote, &got[0].keys), (va.vote, &ka));
    assert_eq!((got[1].vote, &got[1].keys), (vb.vote, &kb));
    drive(&mut e, out, 2);
    let b3 = next(&mut c, 3, Body { votes: vec![va.clone()], ..Body::default() });
    let (out, _) = send(&mut e, &b3, 1, 3);
    assert_eq!(
        facts(&out).votes,
        vec![crate::sm::forkchoice::Vote { vote: va.vote, keys: ka }],
        "first-includes nobody"
    );
}

#[test]
fn fork_choice_gets_each_double_votes_marks() {
    // NewBlock.faults: each kind-1 FAULTS item's marks (8.8's
    // evidence_marks): the key both votes name, and every key of its
    // account in the vote's day's list.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    sent(&mut e, &b1, 1, 1);
    let p = c.proposer(2);
    let list = c.list(N0).to_vec();
    let i = list.iter().position(|x| x.account != p.account).unwrap();
    let item = chain_block::testing::double_vote(i as u32, &list[i], list.len());
    let b2 = next(&mut c, 2, Body { faults: vec![item], ..Body::default() });
    let (out, _) = send(&mut e, &b2, 1, 2);
    let mut want: Vec<B32> = list.iter().filter(|x| x.account == list[i].account).map(|x| x.key_id).collect();
    want.sort();
    assert!(want.len() >= 2, "an account of two keys");
    assert_eq!(facts(&out).faults, vec![want]);
}

#[test]
fn two_signed_blocks_of_one_slot_by_one_key_are_a_double_proposal() {
    // 8.5's kind 2: a second block of slot 2 signed by its proposer goes out
    // as a pair, ordered by root, once; both blocks are still judged.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    sent(&mut e, &b1, 1, 1);
    let x = c.build(2, Body::default());
    let y = c.build(2, Body { votes: vec![c.vote(1, 0, b1.root())], ..Body::default() });
    assert_ne!(x.root(), y.root());
    assert_eq!(sent(&mut e, &x, 1, 2).0, kept(&[x.root()]));
    let (out, g) = send(&mut e, &y, 2, 2);
    assert_eq!(g, Gossip::Accept);
    let (lo, hi) = if x.root() < y.root() { (&x, &y) } else { (&y, &x) };
    let key_id = c.proposer(2).key_id;
    let pair = Out::DoubleProposal {
        slot: 2,
        key_id,
        first: Box::new(lo.block.header.clone()),
        second: Box::new(hi.block.header.clone()),
    };
    assert_eq!(out.len(), 2);
    assert_eq!(out[0], pair);
    assert!(matches!(out[1], Out::Checked { root, .. } if root == y.root()), "y is judged as any block");
    assert_eq!(drive(&mut e, out, 2), kept(&[y.root()]));
    // A bad copy of a third block isn't signed by the key: no pair.
    let z =
        c.build(2, Body { votes: vec![c.vote(1, 1, b1.root())], ..Body::default() }).with(|b| b.signer = [0x99; 48]);
    assert!(!send(&mut e, &z, 3, 2).0.iter().any(|o| matches!(o, Out::DoubleProposal { .. })));
}

#[test]
fn execution_keeps_the_tdh_days_a_held_state_reads() {
    // Days N0 and N0 + 1 applied; finalized at N0's block, the head at
    // N0 + 1's: N0 is the finalized state's TdhDay, N0 + 1 above its
    // tdhCycleCurrent, so execution holds both. Finalized at N0 + 1's, a
    // day no state reads leaves memory, its lists still in the store.
    let (mut e, mut c, days) = logs();
    let mut blocks = Vec::new();
    let mut items = Vec::new();
    for (k, slot) in [1u64, 5, 9].into_iter().enumerate() {
        let day = N0 + k as u32;
        let item = tdh_day_of(&mut c, day);
        days.give(day, OwnDay { item, lists: tdh_lists() });
        let b = next(&mut c, slot, Body { system: vec![item.system_item()], ..Body::default() });
        assert_eq!(sent(&mut e, &b, 1, slot).0, kept(&[b.root()]));
        blocks.push(b);
        items.push(item);
    }
    e.finalize(&blocks[0].root()).unwrap();
    for day in [N0, N0 + 1, N0 + 2] {
        assert!(e.tdh().roots(day).is_some(), "day {day} held");
    }
    e.finalize(&blocks[2].root()).unwrap();
    let read = chain_exec::tdh::days_read(&c.state).unwrap();
    for (k, item) in items.iter().enumerate() {
        let day = N0 + k as u32;
        let wanted = read.contains(&(day, item.wallet_root));
        assert_eq!(e.tdh().roots(day).is_some(), wanted, "day {day}: days_read {read:?}");
        assert!(e.store().tdh(day, &lists_key(item)).is_some(), "day {day} stays in the store");
    }
}

#[test]
fn a_child_of_a_block_past_the_head_runs_on_the_heads_state_moved_forward() {
    // A parent above the head on its own chain (kept before fork choice
    // moved the head to it) gets its state built from the head's, with
    // only the blocks past the head committed.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    let b2 = next(&mut c, 2, Body::default());
    let b3 = next(&mut c, 3, Body::default());
    sent(&mut e, &b1, 1, 1);
    e.set_head(&b1.root()).unwrap();
    sent(&mut e, &b2, 1, 2);
    let rebuilds = e.tree().rebuilds();
    assert_eq!(sent(&mut e, &b3, 1, 3).0, kept(&[b3.root()]));
    assert_eq!(e.tree().rebuilds(), rebuilds + 1, "b2's state built for b3");
    assert_eq!(e.tree().head(), b1.root(), "the head stays");
    e.set_head(&b3.root()).unwrap();
    assert_eq!(e.tree().head_state().entries().unwrap(), c.state.entries().unwrap());
}

// ------------------------------------------------- piece 3 round 1

#[test]
fn a_copy_at_or_below_the_finalized_slot_is_dropped_and_marks_nothing() {
    // Once day N0 is sealed, a copy of slot 1 on the finalized block fails
    // copy step 4's slot rule; it goes before any lookup, with no record
    // in the sealed day, and the engine runs on. One on an unknown parent
    // at or below the finalized slot is dropped too.
    let (mut e, mut c, _) = logs();
    let mut blocks = Vec::new();
    for slot in 1..=5 {
        let b = next(&mut c, slot, Body::default());
        sent(&mut e, &b, 1, slot);
        blocks.push(b);
    }
    let b5 = blocks[4].root();
    assert_eq!(e.finalize(&b5).unwrap().sealed, vec![N0]);
    let low = blocks[1].with(|x| {
        x.header().parent_root = b5;
        x.header().slot = 1;
        x.header().height = 6;
    });
    let gone = vec![Out::Dropped { root: low.root(), why: Dropped::Finalized }];
    assert_eq!(send(&mut e, &low, 7, 6), (gone, Gossip::Reject));
    assert_eq!(e.store().known(&low.root()), None, "no record in the sealed day");
    let orphan = blocks[2].with(|x| x.header().parent_root = [5; 32]);
    let gone = vec![Out::Dropped { root: orphan.root(), why: Dropped::Finalized }];
    assert_eq!(send(&mut e, &orphan, 7, 6), (gone, Gossip::Ignore));
    // The engine runs on.
    let b6 = next(&mut c, 6, Body::default());
    assert_eq!(sent(&mut e, &b6, 1, 6).0, kept(&[b6.root()]));
}

#[test]
fn finalization_lets_go_of_the_copies_it_left_behind() {
    // Copies in the pool at or below the finalized slot, or on a parent
    // that left the tree, and a block waiting for its TDH day on such a
    // parent, go at finalization, so new orphans find room.
    let s = sched(vec![]);
    let (mut e, mut a, _) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let b1 = next(&mut a, 1, Body::default());
    b.apply(&b1);
    sent(&mut e, &b1, 1, 1);
    // On fork B: a block of slot 2 waiting for its TDH day.
    let item = tdh_day_of(&mut b, N0);
    let waits = next(&mut b, 2, Body { system: vec![item.system_item()], ..Body::default() });
    assert_eq!(send(&mut e, &waits, 2, 2).0, vec![Out::Waiting { root: waits.root(), wait: Wait::Tdh(N0) }]);
    // Orphans, on a block 1 the engine doesn't hold: one of slot 3, below
    // the finality to come, one of slot 9.
    let mut o = Chain::anchored(s.clone(), genesis(&s));
    let other = tdh_day_of(&mut o, N0);
    next(&mut o, 1, Body { system: vec![other.system_item()], ..Body::default() });
    let b2 = o.build(2, Body::default());
    let copy = |slot, n| {
        b2.with(|x| {
            x.header().slot = slot;
            x.header().results_root = [n; 32];
        })
    };
    let (old, late) = (copy(3, 1), copy(9, 2));
    send(&mut e, &old, 3, 9);
    send(&mut e, &late, 3, 9);
    assert_eq!((e.pool().len(), e.tdh_wait().len()), (2, 1));
    let a2 = next(&mut a, 2, Body::default());
    let a5 = next(&mut a, 5, Body::default());
    sent(&mut e, &a2, 1, 5);
    sent(&mut e, &a5, 1, 5);
    let f = e.finalize(&a5.root()).unwrap();
    let mut want = vec![old.root(), waits.root()];
    want.sort();
    assert_eq!(f.let_go, want);
    assert_eq!((e.pool().len(), e.tdh_wait().len()), (1, 0), "the orphan of slot 9 stays");
    assert!(e.pool().holds(&late.root()));
}

/// A TDH day of `n` changes beside its one wallet, held by `c`: its item
/// and its lists.
fn tdh_day_with_changes(c: &mut Chain, day: u32, n: u32) -> OwnDay {
    let mut lists = tdh_lists();
    lists.changes = (0..n)
        .map(|i| {
            let mut a = [0u8; 20];
            a[..4].copy_from_slice(&i.to_be_bytes());
            a[19] = 7;
            a
        })
        .collect();
    let d = c.tdh.insert_lists(day, lists.clone()).unwrap();
    let item = chain_exec::daily::TdhDailyApply {
        cycle_day: day,
        wallet_root: d.wallet_root,
        wallet_count: d.wallet_count,
        changes_root: d.changes_root,
        changes_count: d.changes_count,
        pairs_root: d.pairs_root,
        actors_root: d.actors_root,
        total_tdh: 100,
        ..Default::default()
    };
    OwnDay { item, lists }
}

/// A chain on test_clock(30) whose binding pass over day N0 + 1, one change
/// a block, still reads its lists after day N0 + 3's apply has deleted
/// TdhDay[N0 + 1], finalized at the block after: the engine, the chain,
/// the days, the schedule, the last slot and day N0 + 1's own day.
fn binding_pass_chain() -> (Eng, Chain, Arc<Days>, Schedule, u64, OwnDay) {
    let s = chain_block::testing::test_clock(30);
    let (mut e, mut c, days) = start(s.clone());
    let mut last = 0;
    let mut scanned = None;
    for (k, slot) in [1u64, 5, 9, 13].into_iter().enumerate() {
        let day = N0 + k as u32;
        let own = tdh_day_with_changes(&mut c, day, if k == 1 { 50 } else { 0 });
        if k == 1 {
            scanned = Some(own.clone());
        }
        let item = own.item;
        days.give(day, own);
        let b = next(&mut c, slot, Body { system: vec![item.system_item()], ..Body::default() });
        assert_eq!(sent(&mut e, &b, 1, slot).0, kept(&[b.root()]));
        e.set_head(&b.root()).unwrap();
        last = slot;
    }
    let b = next(&mut c, last + 1, Body::default());
    sent(&mut e, &b, 1, last + 1);
    e.finalize(&b.root()).unwrap();
    let scan = typed::get::<chain_exec::typed::BindingScan, _>(&c.state, &chain_state::keys::binding_scan()).unwrap();
    assert_eq!(scan.scan_day, N0 + 1, "the pass over day N0 + 1 runs");
    let gone = !chain_state::records::exists(&c.state, &chain_state::keys::tdh_day(N0 + 1)).unwrap();
    assert!(gone, "TdhDay[N0 + 1] is deleted");
    (e, c, days, s, last, scanned.unwrap())
}

#[test]
fn a_restart_loads_a_day_only_the_binding_pass_still_reads() {
    // 5.2 and 5.3: the binding pass over day N0 + 1, one change a block on
    // a small system budget, still reads its lists once day N0 + 3's apply
    // has deleted TdhDay[N0 + 1]. A restart then loads that day against
    // BindingScan's copied roots, and the next block, whose binding step
    // reads its change list, goes in rather than halting.
    let (e, mut c, days, s, last, _) = binding_pass_chain();
    let (mut r, opened) = reopen(e, &s, &days);
    assert_eq!(opened.refused, vec![]);
    assert!(r.tdh().roots(N0 + 1).is_some(), "loaded against BindingScan's roots");
    let next_block = next(&mut c, last + 2, Body::default());
    assert_eq!(sent(&mut r, &next_block, 1, last + 2).0, kept(&[next_block.root()]));
}

#[test]
fn a_restart_refuses_lists_with_the_binding_passs_wallet_root_and_other_changes() {
    // The binding pass's copied roots are checked whole: lists under day
    // N0 + 1's key with its wallet list but another change list are refused,
    // though the wallet root alone would pass.
    let (e, _, days, s, _, own) = binding_pass_chain();
    let mut store = e.into_store();
    let key = lists_key(&own.item);
    let mut other = own.lists.clone();
    other.changes.pop();
    store.drop_tdh(N0 + 1, &key).unwrap();
    store.put_tdh(N0 + 1, &key, &other).unwrap();
    let (r, opened) = Engine::<MemStore, u8>::open(store, &genesis(&s), s.clone(), Arc::new(Keyed), days, 0).unwrap();
    assert_eq!(opened.refused, vec![(N0 + 1, key)]);
    assert!(r.tdh().roots(N0 + 1).is_none());
}

#[test]
fn a_restart_refuses_a_days_lists_under_another_items_key() {
    // A TdhDay names its item, so the day's lists are loaded only under that
    // item's key; the same lists under another key are refused.
    let s = sched(vec![]);
    let (mut e, mut c, days) = start(s.clone());
    let item = tdh_day_of(&mut c, N0);
    days.give(N0, OwnDay { item, lists: tdh_lists() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    sent(&mut e, &b1, 1, 1);
    e.finalize(&b1.root()).unwrap();
    let mut store = e.into_store();
    store.put_tdh(N0, &[9; 32], &tdh_lists()).unwrap();
    let (r, opened) = Engine::<MemStore, u8>::open(store, &genesis(&s), s.clone(), Arc::new(Keyed), days, 0).unwrap();
    assert_eq!(opened.refused, vec![(N0, [9; 32])]);
    assert!(r.tdh().roots(N0).is_some(), "the day, under its own item's key");
}

#[test]
fn a_replay_takes_a_days_lists_from_the_store_without_the_daily_path() {
    // A restart's replay of blocks above the finalized one that apply a TDH
    // day takes the day's lists the store kept under its item's key: the
    // reopened engine's daily path holds no day, and both blocks are held.
    let s = sched(vec![]);
    let (mut e, mut c, days) = start(s.clone());
    let item = tdh_day_of(&mut c, N0);
    days.give(N0, OwnDay { item, lists: tdh_lists() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    sent(&mut e, &b1, 1, 1);
    sent(&mut e, &b2, 1, 2);
    let (r, opened) = reopen(e, &s, &Arc::new(Days::default()));
    assert_eq!(opened.left, vec![]);
    assert!(r.tree().holds(&b1.root()) && r.tree().holds(&b2.root()));
    assert!(r.tdh().roots(N0).is_some());
}

/// Lists of day N0 that give other roots than `tdh_lists`.
fn other_lists() -> chain_exec::tdh::Lists {
    let mut other = tdh_lists();
    other.leaves[0].wallet_tdh += 1;
    other
}

/// Blocks b1, applying day N0, and b2 kept above the anchor; then the
/// store, its lists under b1's item's key replaced by `other_lists`: the
/// store, the item and both blocks.
fn other_lists_kept(s: &Schedule) -> (MemStore, chain_exec::daily::TdhDailyApply, Owned, Owned) {
    let (mut e, mut c, days) = start(s.clone());
    let item = tdh_day_of(&mut c, N0);
    days.give(N0, OwnDay { item, lists: tdh_lists() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    sent(&mut e, &b1, 1, 1);
    sent(&mut e, &b2, 1, 2);
    let mut store = e.into_store();
    store.drop_tdh(N0, &lists_key(&item)).unwrap();
    store.put_tdh(N0, &lists_key(&item), &other_lists()).unwrap();
    (store, item, b1, b2)
}

#[test]
fn a_replay_refuses_stored_lists_that_dont_give_the_items_roots() {
    // The same, with the store's lists under the item's key replaced by
    // others and no day on the daily path: the lists are refused and
    // dropped, so the block waits for its day as one not computed, and the
    // block after it waits on it. Once the day is computed both go in, its
    // own lists under the key.
    let s = sched(vec![]);
    let (store, item, b1, b2) = other_lists_kept(&s);
    let days = Arc::new(Days::default());
    let (mut r, opened) =
        Engine::<MemStore, u8>::open(store, &genesis(&s), s.clone(), Arc::new(Keyed), days.clone(), 0).unwrap();
    assert_eq!(opened.refused, vec![(N0, lists_key(&item))]);
    assert!(opened.left.contains(&Out::Waiting { root: b1.root(), wait: Wait::Tdh(N0) }), "{:?}", opened.left);
    assert!(!r.tree().holds(&b1.root()) && !r.tree().holds(&b2.root()));
    assert_eq!(r.store().tdh(N0, &lists_key(&item)), None, "dropped");
    days.give(N0, OwnDay { item, lists: tdh_lists() });
    let out = r.tdh_ready().unwrap();
    assert_eq!(drive(&mut r, out, 2), kept(&[b1.root(), b2.root()]));
    assert_eq!(r.store().tdh(N0, &lists_key(&item)), Some(&tdh_lists()));
}

#[test]
fn a_restart_over_refused_lists_keeps_its_own_days_lists() {
    // The same with the day on the reopened daily path: the replay refuses
    // the stored lists and keeps the day's own under the key, so the node
    // starts with both blocks, and starts again the same way.
    let s = sched(vec![]);
    let (store, item, b1, b2) = other_lists_kept(&s);
    let days = Arc::new(Days::default());
    days.give(N0, OwnDay { item, lists: tdh_lists() });
    let (r, opened) =
        Engine::<MemStore, u8>::open(store, &genesis(&s), s.clone(), Arc::new(Keyed), days.clone(), 0).unwrap();
    assert_eq!(opened.refused, vec![(N0, lists_key(&item))]);
    assert_eq!(opened.left, vec![]);
    assert!(r.tree().holds(&b1.root()) && r.tree().holds(&b2.root()));
    assert_eq!(r.store().tdh(N0, &lists_key(&item)), Some(&tdh_lists()));
    let (again, opened) = reopen(r, &s, &days);
    assert_eq!((opened.refused, opened.left), (vec![], vec![]));
    assert!(again.tree().holds(&b2.root()));
}

#[test]
fn finalization_lets_go_of_a_waiting_copy_and_a_checked_block_on_a_pruned_fork() {
    // Above the finalized slot too: a copy waiting for its slot whose parent
    // left the tree, and a checked block not yet kept on such a parent, go.
    let s = sched(vec![]);
    let (mut e, mut a, _) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let b1 = next(&mut a, 1, Body::default());
    b.apply(&b1);
    sent(&mut e, &b1, 1, 1);
    let y = next(&mut b, 3, Body::default());
    sent(&mut e, &y, 2, 3);
    let late = b.build(9, Body::default());
    assert_eq!(send(&mut e, &late, 2, 5).0, vec![Out::Waiting { root: late.root(), wait: Wait::Slot(9) }]);
    let z = b.build(4, Body::default());
    assert!(matches!(send(&mut e, &z, 2, 5).0[0], Out::Checked { .. }));
    let a2 = next(&mut a, 2, Body::default());
    let a5 = next(&mut a, 5, Body::default());
    sent(&mut e, &a2, 1, 5);
    sent(&mut e, &a5, 1, 5);
    let f = e.finalize(&a5.root()).unwrap();
    assert_eq!(f.pruned, vec![y.root()]);
    let mut want = vec![late.root(), z.root()];
    want.sort();
    assert_eq!(f.let_go, want);
    assert!(e.pool().is_empty());
    assert!(e.keep(&z.root(), 5).is_err(), "no longer checked");
}

#[test]
fn an_old_days_block_takes_its_item_as_carried_and_asks_for_its_lists() {
    // 2.8 step 7's old days: a block at or below the trusted slot needs no
    // computation of its day. Its item is taken as carried; the store lacks
    // the lists, so the engine asks for them once, and once they are stored
    // under the item's key the block goes in.
    let (mut e, mut c, _) = logs();
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    e.trust_through(2);
    let want = Out::WantLists { day: N0, item: Box::new(item), slot: 1 };
    let (out, g) = send(&mut e, &b1, 1, 1);
    assert_eq!((out, g), (vec![want, Out::Waiting { root: b1.root(), wait: Wait::Tdh(N0) }], Gossip::Accept));
    assert_eq!(send(&mut e, &b2, 1, 2).0, vec![Out::Waiting { root: b2.root(), wait: Wait::Parent(b1.root()) }]);
    assert_eq!(e.tdh_ready().unwrap(), vec![], "no daily day for an old one, no lists yet");
    e.store_mut().put_tdh(N0, &lists_key(&item), &tdh_lists()).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 2), kept(&[b1.root(), b2.root()]), "b2's fix reads day N0's lists");
}

#[test]
fn an_old_days_stored_lists_that_dont_give_its_roots_are_refused_and_asked_for() {
    // An old day whose lists under the item's key give other roots: they
    // are refused and dropped before the engine asks for the day, so the
    // fetched lists can be stored under the key and the block goes in.
    let (mut e, mut c, _) = logs();
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    e.trust_through(2);
    e.store_mut().put_tdh(N0, &lists_key(&item), &other_lists()).unwrap();
    let (out, _) = send(&mut e, &b1, 1, 1);
    let want = vec![
        Out::ListsRefused { day: N0, key: lists_key(&item) },
        Out::WantLists { day: N0, item: Box::new(item), slot: 1 },
        Out::Waiting { root: b1.root(), wait: Wait::Tdh(N0) },
    ];
    assert_eq!(out, want);
    e.store_mut().put_tdh(N0, &lists_key(&item), &tdh_lists()).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 2), kept(&[b1.root()]));
}

#[test]
fn a_store_behind_the_release_takes_only_the_walked_chains_blocks_as_old_days() {
    // A store behind the release's checkpoint (8.8) held blocks before
    // sync's walk ended, so its fork choice takes the release only at a
    // restart: the engine trusts the walked chain by root. Its block is an
    // old day, its lists asked for; another block at or below the
    // checkpoint's slot, on another fork, isn't, and waits for this node's
    // own day, even once the lists are stored.
    let s = sched(vec![]);
    let (mut e, mut a, _) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut a, N0);
    assert_eq!(tdh_day_of(&mut b, N0), item);
    let a1 = next(&mut a, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut b, 2, Body { system: vec![item.system_item()], ..Body::default() });
    let a3 = next(&mut a, 3, Body::default());
    e.trust_roots((3, a3.root()), [a1.root(), a3.root()]);
    let wait = |root| Out::Waiting { root, wait: Wait::Tdh(N0) };
    let want = Out::WantLists { day: N0, item: Box::new(item), slot: 1 };
    assert_eq!(send(&mut e, &a1, 1, 3).0, vec![want, wait(a1.root())]);
    let off = (vec![Out::Dropped { root: b2.root(), why: Dropped::OffRelease }], Gossip::Ignore);
    assert_eq!(send(&mut e, &b2, 1, 3), off, "off the walked chain below its block: reason 6, not added");
    e.store_mut().put_tdh(N0, &lists_key(&item), &tdh_lists()).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 3), kept(&[a1.root()]));
}

#[test]
fn a_block_held_for_its_day_off_the_walked_chain_is_dropped_once_trusted() {
    // Reason 6 for blocks already held when the floor is set: b2, off the
    // release chain before its block's slot, waits for day N0 (its lists
    // held, the day not this node's). Once the walked chain is trusted, the
    // next tdh_ready drops it, as run() drops any copy of it.
    let s = sched(vec![]);
    let (mut e, mut a, _) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut b, N0);
    let a1 = next(&mut a, 1, Body::default());
    let b2 = next(&mut b, 2, Body { system: vec![item.system_item()], ..Body::default() });
    let a3 = next(&mut a, 3, Body::default());
    e.store_mut().put_tdh(N0, &lists_key(&item), &tdh_lists()).unwrap();
    let (out, _) = send(&mut e, &b2, 1, 3);
    assert_eq!(out, vec![Out::Waiting { root: b2.root(), wait: Wait::Tdh(N0) }], "its day not this node's");
    // b3 on b2 waits in the pool for its parent, held on its way.
    let b3 = next(&mut b, 3, Body::default());
    assert_eq!(send(&mut e, &b3, 1, 3).0, vec![Out::Waiting { root: b3.root(), wait: Wait::Parent(b2.root()) }]);
    e.trust_roots((3, a3.root()), [a1.root(), a3.root()]);
    let out = e.tdh_ready().unwrap();
    assert!(out.contains(&Out::Dropped { root: b2.root(), why: Dropped::OffRelease }), "{out:?}");
    assert!(out.contains(&Out::Dropped { root: b3.root(), why: Dropped::OffRelease }), "its child goes too: {out:?}");
    assert!(!e.tdh_wait().holds(&b2.root()));
    assert_eq!(e.tdh_ready().unwrap(), vec![], "gone");
}

#[test]
fn a_store_behind_the_release_adds_above_its_block_only_what_descends_from_it() {
    // Reason 6 in the engine for the run whose fork choice holds no release
    // (8.8): the release block is a3, its chain a1, a3. At or after its
    // slot a block must descend from it. The store held b2 and b4 on its
    // own branch before the walk ended (a node held at a TDH day builds on
    // its head): b5 on b4 and c4 on b2 aren't added; a4 on the release
    // block, and a6 on that, are, a6 having waited for a4.
    let s = sched(vec![]);
    let (mut e, mut a, _) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let a1 = next(&mut a, 1, Body::default());
    let b2 = next(&mut b, 2, Body::default());
    let a3 = next(&mut a, 3, Body::default());
    let b4 = next(&mut b, 4, Body::default());
    let b5 = next(&mut b, 5, Body::default());
    let c4 = b4.with(|x| x.header().results_root = [4; 32]);
    assert_eq!(sent(&mut e, &b2, 1, 7).0, kept(&[b2.root()]), "held before the walk ended");
    assert_eq!(sent(&mut e, &b4, 1, 7).0, kept(&[b4.root()]), "held before the walk ended");
    e.trust_roots((3, a3.root()), [a1.root(), a3.root()]);
    assert_eq!(sent(&mut e, &a1, 1, 7).0, kept(&[a1.root()]));
    assert_eq!(sent(&mut e, &a3, 1, 7).0, kept(&[a3.root()]));
    let off = |root| (vec![Out::Dropped { root, why: Dropped::OffRelease }], Gossip::Ignore);
    assert_eq!(sent(&mut e, &b5, 1, 7), off(b5.root()), "on b4, held before: not from the release block");
    assert_eq!(sent(&mut e, &c4, 1, 7), off(c4.root()), "on b2, before the release block's slot");
    let a4 = next(&mut a, 4, Body::default());
    let a6 = next(&mut a, 6, Body::default());
    let (out, _) = sent(&mut e, &a6, 1, 7);
    assert!(out.iter().all(|o| !matches!(o, Out::Dropped { .. })), "a6's parent not held yet: it waits: {out:?}");
    let (out, _) = sent(&mut e, &a4, 1, 7);
    assert!(out.contains(&Out::Kept { root: a4.root() }) && out.contains(&Out::Kept { root: a6.root() }), "{out:?}");
}

#[test]
fn a_copy_held_for_a_day_asks_for_its_lists_once_a_walked_release_trusts_it() {
    // A store behind the release holds the chain's apply block for a day it
    // never computed. Once the walk ends and the engine trusts the release
    // chain by root, the held copy asks for the day's lists at the next
    // tdh_ready, once, and goes in when they are stored.
    let (mut e, mut c, _) = logs();
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let (out, _) = send(&mut e, &b1, 1, 1);
    assert_eq!(out, vec![Out::Waiting { root: b1.root(), wait: Wait::Tdh(N0) }], "not old: it waits for its own day");
    e.trust_roots((1, b1.root()), [b1.root()]);
    let out = e.tdh_ready().unwrap();
    assert!(out.contains(&Out::WantLists { day: N0, item: Box::new(item), slot: 1 }), "{out:?}");
    assert!(!e.tdh_ready().unwrap().iter().any(|o| matches!(o, Out::WantLists { .. })), "asked once");
    e.store_mut().put_tdh(N0, &lists_key(&item), &tdh_lists()).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 2), kept(&[b1.root()]));
}

#[test]
fn a_block_marked_against_this_nodes_own_day_is_judged_again_once_trusted() {
    // This node's own day differs from the chain's: step 7 marks the chain's
    // block. A walked release then trusts that block by root: the verdict
    // is judged again in this run, the day's lists asked for, and the block
    // goes in on them, its item taken as carried.
    let (mut e, mut c, days) = logs();
    let item = tdh_day_of(&mut c, N0);
    let mut own = item;
    own.total_tdh += 1;
    days.give(N0, OwnDay { item: own, lists: tdh_lists() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let (out, _) = send(&mut e, &b1, 1, 1);
    assert!(out.iter().any(|o| matches!(o, Out::Invalid { why: Why::Tdh { day: N0 }, .. })), "{out:?}");
    e.trust_roots((1, b1.root()), [b1.root()]);
    let out = e.tdh_ready().unwrap();
    assert!(!out.iter().any(|o| matches!(o, Out::WantLists { .. })), "not held: asked for when it comes again");
    let (out, g) = send(&mut e, &b1, 2, 1);
    assert_ne!(g, Gossip::Ignore, "judged again: {out:?}");
    assert!(out.contains(&Out::WantLists { day: N0, item: Box::new(item), slot: 1 }), "{out:?}");
    e.store_mut().put_tdh(N0, &lists_key(&item), &tdh_lists()).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 2), kept(&[b1.root()]));
}

#[test]
fn an_old_day_is_asked_for_once_and_again_after_its_lists_are_refused() {
    // Two blocks on two forks apply the same old day: the engine asks for
    // its lists once. Lists then stored under the key that give other roots
    // are refused when the blocks are judged again, and the day is asked
    // for once more.
    let s = sched(vec![]);
    let (mut e, mut a, _) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut a, N0);
    assert_eq!(tdh_day_of(&mut b, N0), item);
    let a1 = next(&mut a, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut b, 2, Body { system: vec![item.system_item()], ..Body::default() });
    e.trust_through(2);
    let want = |slot| Out::WantLists { day: N0, item: Box::new(item), slot };
    let wait = |root| Out::Waiting { root, wait: Wait::Tdh(N0) };
    assert_eq!(send(&mut e, &a1, 1, 2).0, vec![want(1), wait(a1.root())]);
    assert_eq!(send(&mut e, &b2, 1, 2).0, vec![wait(b2.root())], "asked once a day");
    assert_eq!(e.tdh_ready().unwrap(), vec![]);
    e.store_mut().put_tdh(N0, &lists_key(&item), &other_lists()).unwrap();
    let out = e.tdh_ready().unwrap();
    let refused = Out::ListsRefused { day: N0, key: lists_key(&item) };
    assert_eq!(out.iter().filter(|o| **o == refused).count(), 1, "{out:?}");
    assert_eq!(out.iter().filter(|o| matches!(o, Out::WantLists { .. })).count(), 1, "{out:?}");
    assert!(out.contains(&wait(a1.root())) && out.contains(&wait(b2.root())), "{out:?}");
    assert_eq!(e.store().tdh(N0, &lists_key(&item)), None);
    e.store_mut().put_tdh(N0, &lists_key(&item), &tdh_lists()).unwrap();
    let out = e.tdh_ready().unwrap();
    let mut got = drive(&mut e, out, 2);
    got.sort_by_key(|o| match o {
        Out::Kept { root } => *root,
        _ => [0; 32],
    });
    let mut both = vec![a1.root(), b2.root()];
    both.sort();
    assert_eq!(got, kept(&both));
}

#[test]
fn a_finalized_old_days_block_gives_its_day_to_the_daily_path_as_the_chains() {
    // rc.22's old days: once a block that applied a TDH day as an old day is
    // final, the day goes to the daily path as the chain's, with the lists
    // the store keeps under its item's key, so the next day's change list
    // can be made. Nothing at keep; nothing for a block of another fork at
    // or below the trusted slot, which finality leaves behind; nothing for
    // a block above it, which matched this node's own day.
    let s = sched(vec![]);
    let (mut e, mut a, days) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let fork_lists = tdh_lists_of(&validator_wallets(), 50);
    let n0 = tdh_day_with(&mut a, N0, lists.clone());
    let fork_n0 = tdh_day_with(&mut b, N0, fork_lists.clone());
    assert_ne!(n0, fork_n0);
    e.trust_through(5);
    let a1 = next(&mut a, 1, Body { system: vec![n0.system_item()], ..Body::default() });
    let b2 = next(&mut b, 2, Body { system: vec![fork_n0.system_item()], ..Body::default() });
    let n1 = tdh_day_with(&mut a, N0 + 1, lists.clone());
    let a5 = next(&mut a, 5, Body { system: vec![n1.system_item()], ..Body::default() });
    let n2 = tdh_day_with(&mut a, N0 + 2, lists.clone());
    days.give(N0 + 2, OwnDay { item: n2, lists: lists.clone() });
    let a9 = next(&mut a, 9, Body { system: vec![n2.system_item()], ..Body::default() });
    // The old days' lists, fetched, under each item's key.
    for item in [n0, n1] {
        e.store_mut().put_tdh(item.cycle_day, &lists_key(&item), &lists).unwrap();
    }
    e.store_mut().put_tdh(N0, &lists_key(&fork_n0), &fork_lists).unwrap();
    // The fork's block first: execution holds one list a day, the last
    // kept block's, which a5's roster fix reads.
    for (blk, slot) in [(&b2, 2), (&a1, 2), (&a5, 5), (&a9, 9)] {
        assert_eq!(sent(&mut e, blk, 1, slot).0, kept(&[blk.root()]), "slot {slot}");
    }
    assert!(days.chain().is_empty(), "nothing at keep");
    let f = e.finalize(&a1.root()).unwrap();
    assert_eq!(f.pruned, vec![b2.root()]);
    assert_eq!(days.chain(), vec![OwnDay { item: n0, lists: lists.clone() }], "a1's day, not the fork's");
    e.finalize(&a5.root()).unwrap();
    e.finalize(&a9.root()).unwrap();
    let given: Vec<_> = days.chain().iter().map(|d| d.item).collect();
    assert_eq!(given, vec![n0, n1], "a5's old day; a9's day is this node's own");
}

#[test]
fn the_applied_wallet_list_is_the_head_or_finalized_chains_never_a_forks() {
    // Two forks apply day N0 with other lists, the fork's kept last, so
    // execution holds its lists for the day. The day's wallet list the
    // daily path reads (`prev_lists`) is the head's chain's, then the
    // finalized chain's, by each state's TdhDay record.
    let s = sched(vec![]);
    let (mut e, mut a, _) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let fork_lists = tdh_lists_of(&validator_wallets(), 50);
    let n0 = tdh_day_with(&mut a, N0, lists.clone());
    let fork_n0 = tdh_day_with(&mut b, N0, fork_lists.clone());
    e.trust_through(2);
    e.store_mut().put_tdh(N0, &lists_key(&n0), &lists).unwrap();
    e.store_mut().put_tdh(N0, &lists_key(&fork_n0), &fork_lists).unwrap();
    let a1 = next(&mut a, 1, Body { system: vec![n0.system_item()], ..Body::default() });
    let b2 = next(&mut b, 2, Body { system: vec![fork_n0.system_item()], ..Body::default() });
    assert_eq!(sent(&mut e, &a1, 1, 1).0, kept(&[a1.root()]));
    assert_eq!(sent(&mut e, &b2, 1, 2).0, kept(&[b2.root()]));
    assert_eq!(e.tdh().leaves(N0), Some(&fork_lists.leaves[..]), "execution holds the fork's");
    e.set_head(&a1.root()).unwrap();
    assert_eq!(e.applied_wallet_list(N0), Some(lists.leaves.clone()), "the head's chain's");
    e.finalize(&a1.root()).unwrap();
    assert_eq!(e.applied_wallet_list(N0), Some(lists.leaves.clone()), "the finalized chain's");
}

/// A daily path that tells its old days' bound and holds the chain's days
/// it was given, but takes none (a disk error) until `writes` is set.
#[derive(Default)]
struct LostHandOff {
    through: Option<u32>,
    writes: std::sync::atomic::AtomicBool,
    held: Mutex<Vec<chain_exec::daily::TdhDailyApply>>,
}

impl Daily for LostHandOff {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        None
    }

    fn chain_day(&self, item: &chain_exec::daily::TdhDailyApply, _: &chain_exec::tdh::Lists) {
        if self.writes.load(std::sync::atomic::Ordering::SeqCst) {
            self.held.lock().unwrap().push(*item);
        }
    }

    fn old_through(&self) -> Option<u32> {
        self.through
    }

    fn holds_chain_day(&self, day: u32) -> bool {
        self.held.lock().unwrap().iter().any(|i| i.cycle_day == day)
    }
}

#[test]
fn a_lost_hand_off_comes_again_while_its_day_is_at_or_below_the_checkpoints() {
    // A day whose hand-off the daily path didn't take (a disk error, or a
    // crash): once finality is past the trusted slots, the finalized
    // state's applied day goes again only while it is at or below the
    // release checkpoint's TDH day, and only until the daily path holds it
    // as the chain's. With no such bound, nothing more.
    // With the bound two days past it, the day isn't one the daily path
    // needs (it passes over a day below the one before the checkpoint's).
    for (through, wanted) in [(None, false), (Some(N0), true), (Some(N0 + 3), false)] {
        let s = sched(vec![]);
        let daily = Arc::new(LostHandOff { through, ..LostHandOff::default() });
        let mut e: Eng =
            Engine::from_anchor(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), daily.clone()).unwrap();
        let mut c = Chain::anchored(s.clone(), genesis(&s));
        let lists = tdh_lists_of(&validator_wallets(), 100);
        e.trust_through(1);
        let n0 = tdh_day_with(&mut c, N0, lists.clone());
        e.store_mut().put_tdh(N0, &lists_key(&n0), &lists).unwrap();
        let a1 = next(&mut c, 1, Body { system: vec![n0.system_item()], ..Body::default() });
        let rest: Vec<Owned> = (2..=4).map(|slot| next(&mut c, slot, Body::default())).collect();
        assert_eq!(sent(&mut e, &a1, 1, 1).0, kept(&[a1.root()]));
        for (b, slot) in rest.iter().zip(2..) {
            assert_eq!(sent(&mut e, b, 1, slot).0, kept(&[b.root()]));
        }
        e.finalize(&a1.root()).unwrap();
        e.finalize(&rest[0].root()).unwrap();
        daily.writes.store(true, std::sync::atomic::Ordering::SeqCst);
        e.finalize(&rest[1].root()).unwrap();
        let want = if wanted { vec![n0] } else { vec![] };
        assert_eq!(*daily.held.lock().unwrap(), want, "{through:?}");
        e.finalize(&rest[2].root()).unwrap();
        assert_eq!(*daily.held.lock().unwrap(), want, "{through:?}: once held, nothing more");
    }
}

#[test]
fn an_old_day_is_given_before_its_finalization_commits() {
    // The hand-off comes before the commit: a commit that fails (here, the
    // store's finalized moved under the engine, so the block is no longer
    // the finalized block's child) leaves the day given, and the engine
    // errs with nothing of the finalization done.
    let (mut e, mut c, days) = logs();
    let lists = tdh_lists_of(&validator_wallets(), 100);
    e.trust_through(2);
    let n0 = tdh_day_with(&mut c, N0, lists.clone());
    e.store_mut().put_tdh(N0, &lists_key(&n0), &lists).unwrap();
    let a1 = next(&mut c, 1, Body { system: vec![n0.system_item()], ..Body::default() });
    assert_eq!(sent(&mut e, &a1, 1, 1).0, kept(&[a1.root()]));
    e.store_mut().commit_finalized(&a1.root(), 1, &Default::default()).unwrap();
    assert!(e.finalize(&a1.root()).is_err(), "a1 isn't the store's finalized block's child now");
    assert_eq!(days.chain(), vec![OwnDay { item: n0, lists }], "given before the commit");
}

#[test]
fn a_catch_up_through_many_old_days_gives_the_last() {
    // Three old days finalized at once, as a node behind the release's
    // checkpoint finalizes its walked chain: only the finalized state's
    // applied day goes to the daily path. No change list reads a day below
    // it.
    let (mut e, mut c, days) = logs();
    let lists = tdh_lists_of(&validator_wallets(), 100);
    e.trust_through(9);
    let mut items = Vec::new();
    let mut last = None;
    for (k, slot) in [1u64, 5, 9].into_iter().enumerate() {
        let item = tdh_day_with(&mut c, N0 + k as u32, lists.clone());
        e.store_mut().put_tdh(item.cycle_day, &lists_key(&item), &lists).unwrap();
        let b = next(&mut c, slot, Body { system: vec![item.system_item()], ..Body::default() });
        assert_eq!(sent(&mut e, &b, 1, slot).0, kept(&[b.root()]), "slot {slot}");
        items.push(item);
        last = Some(b.root());
    }
    e.finalize(&last.unwrap()).unwrap();
    let given: Vec<_> = days.chain().iter().map(|d| d.item).collect();
    assert_eq!(given, vec![items[2]]);
}

#[test]
fn while_finality_is_on_old_days_the_applied_day_is_offered_again() {
    // A hand-off a disk error lost comes again: each finalization from a
    // finalized block that is itself an old day, with no block on its way
    // applying a day, offers that block's state's applied day, rebuilt from
    // the TdhDay record, the same item the block carried. Once finality
    // leaves the trusted slots, nothing more; nor when a block above them
    // applies a day.
    let (mut e, mut c, days) = logs();
    let lists = tdh_lists_of(&validator_wallets(), 100);
    e.trust_through(2);
    let n0 = tdh_day_with(&mut c, N0, lists.clone());
    e.store_mut().put_tdh(N0, &lists_key(&n0), &lists).unwrap();
    let a1 = next(&mut c, 1, Body { system: vec![n0.system_item()], ..Body::default() });
    let a2 = next(&mut c, 2, Body::default());
    let a3 = next(&mut c, 3, Body::default());
    let a4 = next(&mut c, 4, Body::default());
    let n1 = tdh_day_with(&mut c, N0 + 1, lists.clone());
    days.give(N0 + 1, OwnDay { item: n1, lists: lists.clone() });
    let a5 = next(&mut c, 5, Body { system: vec![n1.system_item()], ..Body::default() });
    for (blk, slot) in [(&a1, 1), (&a2, 2), (&a3, 3), (&a4, 4), (&a5, 5)] {
        assert_eq!(sent(&mut e, blk, 1, slot).0, kept(&[blk.root()]), "slot {slot}");
    }
    e.finalize(&a1.root()).unwrap();
    assert_eq!(days.chain().len(), 1, "a1's own day, once");
    e.finalize(&a2.root()).unwrap();
    let given: Vec<_> = days.chain().iter().map(|d| d.item).collect();
    assert_eq!(given, vec![n0, n0], "again from a1's state: an old day");
    assert_eq!(days.chain()[1].lists, lists);
    e.finalize(&a3.root()).unwrap();
    assert_eq!(days.chain().len(), 3, "from a2, an old day, to a3");
    e.finalize(&a4.root()).unwrap();
    assert_eq!(days.chain().len(), 3, "a3 and a4 are above the trusted slot");
    // Trust grown to a4: finality moves from an old day to a5, which applied
    // N0 + 1 above the trusted slot. Nothing for it.
    e.trust_through(4);
    e.finalize(&a5.root()).unwrap();
    assert_eq!(days.chain().len(), 3, "a5, above the trusted slot, applied the day");
}

#[test]
fn the_heads_chain_gives_the_vote_pairs_its_faults_prove() {
    // Held::proven: each kind-1 item's two vote digests, the lower first;
    // set_head gives those of the new head's chain above finalized.
    let (mut e, mut c, _) = logs();
    let b1 = next(&mut c, 1, Body::default());
    sent(&mut e, &b1, 1, 1);
    let p = c.proposer(2);
    let list = c.list(N0).to_vec();
    let i = list.iter().position(|x| x.account != p.account).unwrap();
    let item = chain_block::testing::double_vote(i as u32, &list[i], list.len());
    let Ok(chain_tx::consensus::Evidence::Votes { a, b, .. }) = chain_tx::consensus::decode_fault_item(&item) else {
        panic!("kind 1")
    };
    let (x, y) = (a.vote.digest(&chain_block::testing::NID), b.vote.digest(&chain_block::testing::NID));
    let pair = (x.min(y), x.max(y));
    let b2 = next(&mut c, 2, Body { faults: vec![item], ..Body::default() });
    sent(&mut e, &b2, 1, 2);
    assert_eq!(e.tree().get(&b2.root()).unwrap().proven(), &[pair]);
    assert_eq!(e.set_head(&b1.root()).unwrap().proven, vec![]);
    let moved = e.set_head(&b2.root()).unwrap();
    assert_eq!((moved.moved, moved.proven), (Moved::Forward { blocks: 1 }, vec![pair]));
}

// ------------------------------------------------------- kept points

/// A BLS that keeps points by sync, as the node's does: Keyed's checks,
/// the set the last sync left, and the syncs counted.
#[derive(Default)]
struct Kept {
    held: Mutex<std::collections::BTreeSet<[u8; 48]>>,
    syncs: Mutex<usize>,
}

/// Kept's set as `points::sync` sees it.
struct KeptSet<'a>(&'a mut std::collections::BTreeSet<[u8; 48]>);

impl points::Store for KeptSet<'_> {
    fn holds(&self, key: &[u8; 48]) -> bool {
        self.0.contains(key)
    }
    fn retain(&mut self, keep: &dyn Fn(&[u8; 48]) -> bool) {
        self.0.retain(|k| keep(k));
    }
    fn keep(&mut self, key: &[u8; 48]) -> bool {
        Keyed.decodes_pubkey(key) && self.0.insert(*key)
    }
    /// A set with no bound.
    fn reserve(&mut self, _: usize) {}
}

impl Bls for Kept {
    fn decodes_pubkey(&self, pubkey: &[u8; 48]) -> bool {
        Keyed.decodes_pubkey(pubkey)
    }
    fn decodes_signature(&self, sig: &[u8; 96]) -> bool {
        Keyed.decodes_signature(sig)
    }
    fn verify_pop(&self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> bool {
        Keyed.verify_pop(digest, pubkey, pop)
    }
    fn verify_counted(
        &self,
        digest: &B32,
        keys: &[(&[u8; 48], u16)],
        sig: &[u8; 96],
    ) -> chain_exec::consensus::Counted {
        Keyed.verify_counted(digest, keys, sig)
    }
    fn key_sum(&self, start: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        Keyed.key_sum(start, keys)
    }
    fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> chain_exec::consensus::Counted {
        Keyed.verify_sum(digest, sum, sig)
    }
    fn keep_roster(&self, _: &[[u8; 48]]) {}
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

impl NodeBls for Kept {
    fn sync_points(
        &self,
        head: &dyn StateView,
        rosters: &dyn RosterLists,
        sched: &Schedule,
        slot: u64,
    ) -> Result<points::Synced, ExecError> {
        *self.syncs.lock().unwrap() += 1;
        points::sync_head(&mut KeptSet(&mut self.held.lock().unwrap()), head, rosters, sched, slot)
    }
}

impl Kept {
    fn set(&self) -> std::collections::BTreeSet<[u8; 48]> {
        self.held.lock().unwrap().clone()
    }

    fn syncs(&self) -> usize {
        *self.syncs.lock().unwrap()
    }
}

/// The head's set, from 8.1's predicate read here on its own
/// (`points::kept_keys`): the keys of the head's kept days' rosters and of
/// its live ForeignKeys.
fn head_set(e: &Eng) -> std::collections::BTreeSet<[u8; 48]> {
    let head = e.tree().head();
    let slot = e.tree().get(&head).map_or(e.tree().base().slot, |h| h.record.slot);
    let state = e.tree().head_state();
    let store = lists::Rosters(e.store());
    let rosters = Committed::new(state, &store);
    let day = points::fixed_day(state, e.sched(), slot).unwrap();
    points::kept_keys(state, &rosters, day, |d| points::fault_window_days(e.sched(), d), slot).unwrap()
}

#[test]
fn the_kept_points_follow_the_head() {
    // The engine holds the kept points to the head's set at the start and
    // each time the head moves, never because a block merely executed or
    // was kept; a head that stays syncs nothing.
    let s = sched(vec![]);
    let bls = Arc::new(Kept::default());
    let mut e: Eng =
        Engine::from_anchor(MemStore::new(), &genesis(&s), s.clone(), bls.clone(), Arc::new(Days::default())).unwrap();
    let mut c = Chain::anchored(s.clone(), genesis(&s));
    assert!(!head_set(&e).is_empty(), "the anchor's roster");
    assert_eq!((bls.set(), bls.syncs()), (head_set(&e), 1), "the anchor's set from the start");
    assert_eq!(e.synced().held, head_set(&e).len());
    let mut roots = Vec::new();
    for slot in 1..=4 {
        let b = next(&mut c, slot, Body::default());
        sent(&mut e, &b, 1, slot);
        roots.push(b.root());
    }
    assert_eq!(bls.syncs(), 1, "blocks executed and kept sync nothing");
    // A point no roster names, and one the set names lost: the next move
    // drops the one and keeps the other again.
    let named = *head_set(&e).iter().next().unwrap();
    {
        let mut held = bls.held.lock().unwrap();
        held.insert([7; 48]);
        held.remove(&named);
    }
    let moved = e.set_head(&roots[3]).unwrap();
    assert_eq!(bls.set(), head_set(&e));
    assert_eq!(moved.synced.map(|x| (x.held, x.added)), Some((head_set(&e).len(), 1)));
    assert_eq!(e.set_head(&roots[3]).unwrap().synced, None, "a head that stays");
    assert_eq!(bls.syncs(), 2);
    assert!(e.set_head(&roots[1]).unwrap().synced.is_some(), "a head moved back");
    assert_eq!((bls.set(), bls.syncs()), (head_set(&e), 3));
}

#[test]
fn a_restart_across_a_head_move_keeps_the_same_points() {
    // After a restart the head is the finalized block until fork choice's
    // restore sets it; set to the old head, the kept points are the same.
    let s = sched(vec![]);
    let days = Arc::new(Days::default());
    let first = Arc::new(Kept::default());
    let (mut e, _) = Engine::open(MemStore::new(), &genesis(&s), s.clone(), first.clone(), days.clone(), 0).unwrap();
    let mut c = Chain::anchored(s.clone(), genesis(&s));
    let mut roots = Vec::new();
    for slot in 1..=3 {
        let b = next(&mut c, slot, Body::default());
        sent(&mut e, &b, 1, slot);
        roots.push(b.root());
    }
    e.set_head(&roots[2]).unwrap();
    let before = first.set();
    assert_eq!(before, head_set(&e));
    let again = Arc::new(Kept::default());
    let (mut e, _) = Engine::open(e.into_store(), &genesis(&s), s.clone(), again.clone(), days.clone(), 0).unwrap();
    assert_eq!(e.tree().head(), e.tree().base().root, "the replay moves no head");
    assert_eq!((again.set(), again.syncs()), (head_set(&e), 1), "the finalized block's set");
    e.set_head(&roots[2]).unwrap();
    assert_eq!((again.set(), again.syncs()), (before, 2));
}

/// A replay along a chain builds no state from the finalized block: the
/// tree's head follows it, so each block's parent is the head. Before, each
/// block built its parent's state again from the finalized block, n²/2
/// block commits for n blocks (2,000 blocks took 75 s in the gate harness).
/// Its one build is the head set back to the finalized block, which fork
/// choice's restore then moves in one walk.
#[test]
fn a_replay_along_a_chain_builds_no_state_a_block() {
    for n in [12, 24] {
        let s = sched(vec![]);
        let (mut e, mut c, days) = start(s.clone());
        let mut roots = Vec::new();
        for slot in 1..=n {
            let b = next(&mut c, slot, Body::default());
            sent(&mut e, &b, 1, slot);
            roots.push(b.root());
        }
        let (mut r, opened) = reopen(e, &s, &days);
        assert_eq!(opened.blocks.len() as u64, n + 1, "the finalized block and the {n} replayed");
        assert_eq!(r.tree().rebuilds(), 1, "{n} blocks: the head set back, and no block's parent built");
        assert_eq!(r.tree().head(), r.tree().base().root, "the head a start leaves");
        assert_eq!(r.set_head(roots.last().unwrap()).unwrap().moved, Moved::Forward { blocks: n as usize });
        assert_eq!(r.tree().head_state().entries().unwrap(), c.state.entries().unwrap());
    }
}

/// Two branches that overtake each other slot by slot, as a partition with
/// alternating proposers gives: the replay takes one branch to its end,
/// then goes back to the branch point once. Its builds don't grow with the
/// branches' length (in slot order they did, a build a block).
#[test]
fn a_replay_of_two_leapfrogging_branches_builds_two_states_however_long() {
    for len in [4u64, 8] {
        let s = sched(vec![]);
        let (mut e, mut a, days) = start(s.clone());
        let mut b = Chain::anchored(s.clone(), genesis(&s));
        let a1 = next(&mut a, 1, Body::default());
        b.apply(&a1);
        let mut blocks = vec![(a1, 1)];
        for i in 0..len {
            let slot = 2 + 2 * i;
            blocks.push((next(&mut a, slot, Body::default()), slot));
            blocks.push((next(&mut b, slot + 1, Body::default()), slot + 1));
        }
        for (blk, slot) in &blocks {
            sent(&mut e, blk, 1, *slot);
        }
        let (mut r, opened) = reopen(e, &s, &days);
        assert_eq!(opened.blocks.len() as u64, 2 * len + 2);
        assert_eq!(r.tree().rebuilds(), 2, "{len} a branch: back to the branch point once, and the head set back");
        let tip = |c: &[(Owned, u64)], odd: u64| c.iter().rev().find(|(_, s)| s % 2 == odd).map(|(x, _)| x.root());
        r.set_head(&tip(&blocks, 0).unwrap()).unwrap();
        assert_eq!(r.tree().head_state().entries().unwrap(), a.state.entries().unwrap());
        r.set_head(&tip(&blocks, 1).unwrap()).unwrap();
        assert_eq!(r.tree().head_state().entries().unwrap(), b.state.entries().unwrap());
    }
}

/// `Tree::follow` moves the head on to a child of the head only, its diff
/// committed in place: a block on another branch leaves the head and its
/// state as they were, and a block the tree doesn't hold is an error.
#[test]
fn follow_moves_the_head_on_to_a_child_of_the_head_only() {
    let (mut e, mut a, _) = logs();
    let mut b = Chain::anchored(sched(vec![]), genesis(&sched(vec![])));
    let a1 = next(&mut a, 1, Body::default());
    b.apply(&a1);
    let a2 = next(&mut a, 2, Body::default());
    let b3 = next(&mut b, 3, Body::default());
    for (blk, slot) in [(&a1, 1), (&a2, 2), (&b3, 3)] {
        sent(&mut e, blk, 1, slot);
    }
    let built = e.tree.rebuilds();
    assert_eq!(e.tree.follow(&a1.root()), Ok(true));
    assert_eq!(e.tree.follow(&a2.root()), Ok(true));
    assert_eq!(e.tree.head(), a2.root());
    assert_eq!(e.tree.head_state().entries().unwrap(), a.state.entries().unwrap());
    assert_eq!(e.tree.follow(&b3.root()), Ok(false), "b3's parent is a1, not the head");
    assert_eq!(e.tree.head(), a2.root());
    assert_eq!(e.tree.head_state().entries().unwrap(), a.state.entries().unwrap());
    assert!(e.tree.follow(&[9; 32]).is_err());
    assert_eq!(e.tree.rebuilds(), built, "no state built");
}

/// With a fork, the replay takes a branch to its end, then goes back to the
/// branch point; fork choice's restore may then pick either tip, and each
/// is built as a fresh replay would.
#[test]
fn after_a_replay_fork_choice_may_restore_another_head_than_its_tip() {
    let s = sched(vec![]);
    let (mut e, mut a, days) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let a1 = next(&mut a, 1, Body::default());
    b.apply(&a1);
    let a2 = next(&mut a, 2, Body::default());
    let b3 = next(&mut b, 3, Body::default());
    let b4 = next(&mut b, 4, Body::default());
    let b5 = next(&mut b, 5, Body::default());
    let a6 = next(&mut a, 6, Body::default());
    for (blk, slot) in [(&a1, 1), (&a2, 2), (&b3, 3), (&b4, 4), (&b5, 5), (&a6, 6)] {
        sent(&mut e, blk, 1, slot);
    }
    let (mut r, opened) = reopen(e, &s, &days);
    assert_eq!(opened.blocks.len(), 7);
    // The replay went a1, a2, a6, then back to a1 (one build) for b3, b4
    // and b5, and set the head back (one more). In slot order it built 5.
    assert_eq!(r.tree().rebuilds(), 2);
    assert_eq!(r.tree().head(), r.tree().base().root);
    // Fork choice restores a6, not the replay's tip b5.
    r.set_head(&a6.root()).unwrap();
    assert_eq!(r.tree().head_state().entries().unwrap(), a.state.entries().unwrap());
    r.set_head(&b5.root()).unwrap();
    assert_eq!(r.tree().head_state().entries().unwrap(), b.state.entries().unwrap());
}

/// Fork choice can finalize past the head before it has the weights to
/// pick a new one (Head::NoWeights orders no head): the head is then an
/// ancestor of the new finalized block. The tree's finalize moves it to
/// that block, so the proposer, which builds on the engine's head
/// (`Reads::at_head`), builds on the finalized block, never below it.
#[test]
fn a_finalization_past_an_older_head_moves_the_head_to_the_finalized_block() {
    let s = sched(vec![]);
    let mut e: Eng = Engine::from_anchor(
        MemStore::new(),
        &genesis(&s),
        s.clone(),
        Arc::new(Kept::default()),
        Arc::new(Days::default()),
    )
    .unwrap();
    let mut a = Chain::anchored(s.clone(), genesis(&s));
    let a1 = next(&mut a, 1, Body::default());
    let a2 = next(&mut a, 2, Body::default());
    let a3 = next(&mut a, 3, Body::default());
    for (blk, slot) in [(&a1, 1), (&a2, 2), (&a3, 3)] {
        sent(&mut e, blk, 1, slot);
    }
    e.set_head(&a1.root()).unwrap();
    e.finalize(&a2.root()).unwrap();
    assert_eq!(e.tree().head(), a2.root(), "the head on a1 goes to the finalized a2");
    assert_eq!((e.tree().base().root, e.tree().base().slot), (a2.root(), 2), "the proposer's parent, the base");
}

#[test]
fn a_finalization_that_moves_the_head_syncs_the_points() {
    // A head that doesn't descend from the new finalized block goes to
    // that block (the tree's rule), and the points follow it; a
    // finalization the head descends from moves nothing and syncs nothing.
    let s = sched(vec![]);
    let bls = Arc::new(Kept::default());
    let mut e: Eng =
        Engine::from_anchor(MemStore::new(), &genesis(&s), s.clone(), bls.clone(), Arc::new(Days::default())).unwrap();
    let mut a = Chain::anchored(s.clone(), genesis(&s));
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let b1 = next(&mut a, 1, Body::default());
    b.apply(&b1);
    let a2 = next(&mut a, 2, Body::default());
    let a3 = next(&mut a, 3, Body::default());
    let b3 = next(&mut b, 3, Body::default());
    for (blk, slot) in [(&b1, 1), (&a2, 2), (&a3, 3), (&b3, 3)] {
        sent(&mut e, blk, 1, slot);
    }
    e.set_head(&b3.root()).unwrap();
    assert_eq!(bls.syncs(), 2);
    let f = e.finalize(&a2.root()).unwrap();
    assert_eq!(e.tree().head(), a2.root());
    assert!(f.synced.is_some());
    assert_eq!((bls.set(), bls.syncs()), (head_set(&e), 3));
    e.set_head(&a3.root()).unwrap();
    let f = e.finalize(&a3.root()).unwrap();
    assert_eq!((f.synced, bls.syncs()), (None, 4), "the head is the finalized block");
}

/// A copy of a slot's proposer's block at each stage, as three reads see
/// it: `Engine::holds_maker` (past the copy check), the TDH wait's (8.3's
/// voter, with no verdict yet) and `Engine::maker_blocks`, the valid
/// blocks in the tree on any branch that silence 8.2's backup duty and
/// drop a held early backup copy. In the pool, waiting
/// for its parent or for its slot, and refused for its signature, it
/// counts for none; checked and waiting for fork choice's keep, for
/// holds_maker alone; kept (executed) on the head's chain or off it, for
/// holds_maker and maker_blocks; in the TDH wait, for holds_maker and the
/// voter. A copy still in the driver's inbox never reached the engine.
/// Must fail: the pool or a bad copy counting, so a header naming the
/// proposer without its signature holds a voter; or maker_blocks reading
/// the head's chain alone, so a valid proposer block off it, built on a
/// stale parent, leaves the backup to fire beside it.
#[test]
fn a_proposer_copy_counts_once_past_the_copy_check() {
    let counts = |e: &Eng, b: &Owned| {
        let (slot, key) = (b.block.header.slot, b.block.header.proposer_key_id);
        (e.holds_maker(slot, &key), e.tdh_wait().holds_maker(slot, &key), e.maker_blocks(slot, &key))
    };
    let none = Vec::<B32>::new();
    let s = sched(vec![]);
    let (_, mut c, _) = start(s.clone());
    let b1 = next(&mut c, 1, Body::default());
    let b2 = next(&mut c, 2, Body::default());
    // The pool, waiting for its parent.
    let (mut e, _, _) = start(s.clone());
    assert!(matches!(send(&mut e, &b2, 1, 2).0[0], Out::Waiting { wait: Wait::Parent(_), .. }));
    assert_eq!(counts(&e, &b2), (false, false, none.clone()), "waiting for its parent");
    // The pool, waiting for its slot.
    let (mut e, _, _) = start(s.clone());
    assert_eq!(send(&mut e, &b1, 1, 0).0, vec![Out::Waiting { root: b1.root(), wait: Wait::Slot(1) }]);
    assert_eq!(counts(&e, &b1), (false, false, none.clone()), "waiting for its slot");
    // Refused: field 14 by another key.
    let (mut e, _, _) = start(s.clone());
    let forged = b1.with(|b| b.signer = [0x99; 48]);
    assert!(matches!(send(&mut e, &forged, 7, 1).0[0], Out::BadCopy { .. }));
    assert_eq!(counts(&e, &b1), (false, false, none.clone()), "a bad signature");
    // Checked, waiting for fork choice's keep; then kept, executed.
    assert!(matches!(send(&mut e, &b1, 1, 1).0[0], Out::Checked { .. }));
    assert_eq!(counts(&e, &b1), (true, false, none.clone()), "checked: no verdict of fork choice's keep yet");
    e.keep(&b1.root(), 1).unwrap();
    e.set_head(&b1.root()).unwrap();
    assert_eq!(counts(&e, &b1), (true, false, vec![b1.root()]), "kept, the head");
    // Kept off the head's chain: b2' at slot 2 on b1, the head at a3.
    let (mut e, mut a, _) = start(s.clone());
    let mut b = Chain::anchored(s.clone(), genesis(&s));
    let x1 = next(&mut a, 1, Body::default());
    b.apply(&x1);
    let a3 = next(&mut a, 3, Body::default());
    let b2 = next(&mut b, 2, Body::default());
    for (blk, slot) in [(&x1, 1), (&b2, 2), (&a3, 3)] {
        sent(&mut e, blk, 1, slot);
    }
    e.set_head(&a3.root()).unwrap();
    assert!(e.tree().holds(&b2.root()) && e.tree().head() == a3.root());
    assert_eq!(counts(&e, &b2), (true, false, vec![b2.root()]), "in the tree off the head's chain");
    // Waiting for this node's TDH day: past the copy check, no verdict.
    let (mut e, mut c, _) = logs();
    let item = tdh_day_of(&mut c, N0);
    let t1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    assert_eq!(send(&mut e, &t1, 1, 1).0, vec![Out::Waiting { root: t1.root(), wait: Wait::Tdh(N0) }]);
    assert_eq!(counts(&e, &t1), (true, true, none), "the TDH wait: no verdict");
}

/// The design lane's ruling on the Lean lane's round-4 review: a proposer
/// copy the pool holds for a TDH day after its copy check (the unjudged
/// path, 2.8 step 7, on a node that hasn't computed day N0 + 1: rc.21's
/// verified hold) has no verdict, so it counts as the voter's unjudged
/// copy (`waits_maker`) and is held past its copy check (`holds_maker`);
/// it is no valid block (`maker_blocks`), so it leaves 8.2's backup duty
/// on. A copy waiting in the pool for its parent,
/// never checked, counts for neither. Must fail: the pool's TDH wait left
/// out, so a backup-head voter votes past a proposer copy it can't judge
/// yet.
#[test]
fn a_proposer_copy_the_pool_holds_for_a_day_after_its_copy_check_counts() {
    let (mut e, mut c, _days, item, _lists) = at_n0();
    let day = N0 + 1;
    let p = c.proposer(5);
    let both = c.build(5, Body { system: vec![item.system_item()], auth: vec![own_keys_again(&p)], ..Body::default() });
    let root = both.root();
    assert_eq!(send(&mut e, &both, 7, 5), (vec![Out::Waiting { root, wait: Wait::Tdh(day) }], Gossip::Accept));
    assert_eq!(e.pool().wait_of(&root), Some(Wait::Tdh(day)));
    assert!(!e.tdh_wait().holds_maker(5, &p.key_id), "the pool's wait, not step 7's executed one");
    assert!(e.waits_maker(5, &p.key_id), "the voter's unjudged copy");
    assert!(e.holds_maker(5, &p.key_id), "held past its copy check");
    assert!(e.maker_blocks(5, &p.key_id).is_empty(), "no valid block: the backup duty isn't silenced");
    c.apply(&both);
    let child = next(&mut c, 6, Body::default());
    assert!(matches!(send(&mut e, &child, 7, 6).0[0], Out::Waiting { wait: Wait::Parent(_), .. }));
    let k6 = child.block.header.proposer_key_id;
    assert!(!e.waits_maker(6, &k6) && !e.holds_maker(6, &k6), "waiting for its parent: no copy check");
}

/// The Lean reviewers' round 5 (R1): a copy can reach the pool's TDH wait
/// before its copy check, its slot processing stopped for lists this node
/// lacks (signer none), here with field 14 forged too. It counts for the
/// voter's wait (`waits_maker`) no more than for anything else. Must fail:
/// the copy-check guard dropped where the engine holds it
/// (`signer.is_some()`), or the pool's count of every Wait::Tdh copy
/// (`checked.contains`), so a forged header naming the proposer holds
/// voters.
#[test]
fn a_copy_the_pool_holds_for_a_day_before_its_copy_check_counts_for_nothing() {
    let (mut e, mut c, days) = logs();
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let item = tdh_day_with(&mut c, N0, lists.clone());
    days.give(N0, OwnDay { item, lists: lists.clone() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    assert_eq!(sent(&mut e, &b1, 1, 1), (kept(&[b1.root()]), Gossip::Accept));
    let later = tdh_day_with(&mut c, N0 + 1, lists);
    assert!(e.tdh.remove(N0));
    // Slot 6's step isn't kept: its slot processing stops at N0 + 1's
    // roster fix, which reads day N0's list, before the copy check; its
    // TDH item applies N0 + 1, whose lists this node doesn't hold.
    let b6 = c.build(6, Body { system: vec![later.system_item()], ..Body::default() });
    let forged = b6.with(|b| b.signer = [0x99; 48]);
    let root = forged.root();
    let (out, g) = send(&mut e, &forged, 7, 6);
    assert_eq!((out, g), (vec![Out::Waiting { root, wait: Wait::Tdh(N0 + 1) }], Gossip::Ignore));
    let key = forged.block.header.proposer_key_id;
    assert!(!e.waits_maker(6, &key), "no copy check: the voter doesn't wait on it");
    assert!(!e.holds_maker(6, &key) && e.maker_blocks(6, &key).is_empty());
}

// ------------------------------------------------ rule version 5's agreement

/// An engine and a chain with rule version 5's agreement in force from slot
/// 0 on this test's thread (`agree::set_test_from`): chain-block's test
/// chain carries rule version 1 alone, and chain-exec judges its apply by
/// 5.3's rules there. What these tests read is the engine's side: no step
/// 7, the list wait, and what the signer and the voter read.
fn agreed() -> (Eng, Chain, Arc<Days>) {
    agree::set_test_from(0);
    logs()
}

fn wants(item: &chain_exec::daily::TdhDailyApply, slot: u64) -> Out<u8> {
    Out::WantLists { day: item.cycle_day, item: Box::new(*item), slot }
}

/// Design 2.4 step 6 (devnet A4): the apply block reads no list of the
/// day it applies, so it runs and is kept without them, and they are asked
/// for. The block after it, whose roster fix reads day N0's list, can't
/// run: it waits in the list wait, unmarked and never evicted as a TDH
/// wait, and while it waits on the head the node neither votes nor
/// proposes (`lists_wait`). Fork choice's roster through that fix waits
/// too, with no halt. Once the lists are fetched and stored the block runs,
/// and the head's state is the chain's. Must fail: step 7 holding the
/// apply for this node's day, or the child let go as unjudged.
#[test]
fn under_rule_version_5_an_apply_block_runs_without_its_lists_and_its_child_waits_for_them() {
    let (mut e, mut c, _days) = agreed();
    let item = tdh_day_of(&mut c, N0);
    let key = lists_key(&item);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1), (vec![wants(&item, 1), Out::Kept { root: b1.root() }], Gossip::Accept));
    assert!(e.tdh_wait().is_empty(), "no step 7 wait");
    assert_eq!((e.store().tdh(N0, &key), e.tdh().roots(N0)), (None, None), "kept without the day's lists");
    e.set_head(&b1.root()).unwrap();
    assert_eq!(e.lists_wait(), None, "nothing waits on the head yet: the apply block is everyone's head");
    let (out, g) = sent(&mut e, &b2, 1, 2);
    assert_eq!(out, vec![Out::Waiting { root: b2.root(), wait: Wait::Lists(N0, key) }], "asked for once");
    assert_ne!(g, Gossip::Reject);
    assert_eq!(e.store().known(&b2.root()), None, "unmarked");
    let w = e.lists_wait().expect("a block waits on the head for day N0's lists");
    assert_eq!((w.day, w.item, w.since_ms, w.blocks), (N0, item, 1_000, 1));
    assert_eq!(e.weights(&ChainCheckpoint { epoch: 2, root: b1.root() }).unwrap(), None, "no roster yet, no halt");
    assert_eq!(e.tdh_ready().unwrap(), vec![], "nothing runs before the lists come");
    // Sync fetched the lists, checked them against the item, and the
    // driver stored them under its key.
    e.store_mut().put_tdh(N0, &key, &tdh_lists()).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 2), kept(&[b2.root()]));
    assert_eq!(e.tdh().roots(N0), Some(chain_exec::tdh::DayLists::of(N0, &item.record())));
    assert!(e.weights(&ChainCheckpoint { epoch: 2, root: b1.root() }).unwrap().is_some());
    e.set_head(&b2.root()).unwrap();
    assert_eq!(e.lists_wait(), None);
    assert_eq!(e.tree().head_state().entries().unwrap(), c.state.entries().unwrap());
}

/// Design 2.3 "The node's own computation never makes a block invalid and
/// never holds one" (G2, S4): this node's own day N0 differs from the
/// block's item, which it would mark invalid under rule versions 1 to 4
/// (`a_tdh_item_unlike_this_nodes_day_is_invalid`). Under rule version 5
/// the block is kept, the chain's lists are asked for, and the node follows
/// the chain once they come. Its own day isn't taken for the chain's.
#[test]
fn under_rule_version_5_an_item_unlike_this_nodes_day_is_neither_held_nor_invalid() {
    let (mut e, mut c, days) = agreed();
    let item = tdh_day_of(&mut c, N0);
    let key = lists_key(&item);
    let mut own = item;
    own.total_tdh += 1;
    days.give(N0, OwnDay { item: own, lists: tdh_lists() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, vec![wants(&item, 1), Out::Kept { root: b1.root() }]);
    assert!(matches!(e.store().known(&b1.root()), Some(Known::Valid(_))));
    e.set_head(&b1.root()).unwrap();
    assert_eq!(sent(&mut e, &b2, 1, 2).0, vec![Out::Waiting { root: b2.root(), wait: Wait::Lists(N0, key) }]);
    assert_eq!(e.tdh_ready().unwrap(), vec![], "its own lists are another item's");
    e.store_mut().put_tdh(N0, &key, &tdh_lists()).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 2), kept(&[b2.root()]));
    e.set_head(&b2.root()).unwrap();
    assert_eq!(e.tree().head_state().entries().unwrap(), c.state.entries().unwrap());
    assert_eq!(e.applied_wallet_list(N0), Some(tdh_lists().leaves), "the chain's day, not its own");
}

/// The same chain on a node that computed the day as the chain applied it:
/// nothing is asked for, the lists go with the apply, and the child runs at
/// once. No list wait.
#[test]
fn under_rule_version_5_a_node_with_the_days_lists_follows_with_no_wait() {
    let (mut e, mut c, days) = agreed();
    let item = tdh_day_of(&mut c, N0);
    days.give(N0, OwnDay { item, lists: tdh_lists() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1), (kept(&[b1.root()]), Gossip::Accept));
    e.set_head(&b1.root()).unwrap();
    assert_eq!(sent(&mut e, &b2, 1, 2), (kept(&[b2.root()]), Gossip::Accept));
    assert_eq!(e.lists_wait(), None);
    assert_eq!(e.store().tdh(N0, &lists_key(&item)), Some(&tdh_lists()));
}

/// Design 2.4 step 1: this node's own days past the head's applied one go
/// to the store from the moment they are derived, served on
/// chain-tdh-lists, applied or not; a prefetch asks once for an item whose
/// lists it lacks, never for one it holds.
#[test]
fn under_rule_version_5_own_days_are_served_before_they_apply_and_a_prefetch_asks_once() {
    let (mut e, mut c, days) = agreed();
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let item = tdh_day_with(&mut c, N0, lists.clone());
    days.give(N0, OwnDay { item, lists: lists.clone() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    e.set_head(&b1.root()).unwrap();
    let next_day = tdh_day_with(&mut c, N0 + 1, lists.clone());
    days.give(N0 + 1, OwnDay { item: next_day, lists: lists.clone() });
    assert_eq!(e.tdh_ready().unwrap(), vec![]);
    assert_eq!(e.store().tdh(N0 + 1, &lists_key(&next_day)), Some(&lists), "served before it applies");
    let mut other = next_day;
    other.total_tdh += 1;
    assert_eq!(e.want_lists(&next_day, 3), vec![], "lists the store keeps aren't asked for");
    assert_eq!(e.want_lists(&other, 3), vec![wants(&other, 3)]);
    assert_eq!(e.want_lists(&other, 4), vec![], "once a day and key");
    assert_eq!(e.applied_wallet_list(N0 + 1), None, "a day no chain applied has no applied list");
}

/// Design 2.3 "Signing in order": the signer gets this node's own day
/// N0 + 1 once the head has applied N0 and the day was made on N0's wallet
/// list as the chain applied it. A day made on another N0 is made again on
/// the chain's first (`Daily::follow_applied`, devnet D2).
#[test]
fn under_rule_version_5_the_signer_gets_a_day_made_on_the_applied_day_before() {
    let (mut e, mut c, days) = agreed();
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let item = tdh_day_with(&mut c, N0, lists.clone());
    days.give(N0, OwnDay { item, lists: lists.clone() });
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    assert_eq!(sent(&mut e, &b1, 1, 1).0, kept(&[b1.root()]));
    let good = OwnDay { item: tdh_day_with(&mut c, N0 + 1, lists.clone()), lists: lists.clone() };
    days.give(N0 + 1, good.clone());
    assert_eq!(e.own_result(N0 + 1).unwrap(), (None, vec![]), "the head hasn't applied N0");
    let first = e.own_result(N0).unwrap().0.map(|r| (r.day, r.on));
    assert_eq!(first, Some((N0, None)), "the first day needs no day before");
    e.set_head(&b1.root()).unwrap();
    let want = agree::OwnResult {
        day: N0 + 1,
        item: good.item,
        key: lists_key(&good.item),
        on: Some(lists_key(&item)),
        facts: None,
    };
    assert_eq!(e.own_result(N0 + 1).unwrap(), (Some(want.clone()), vec![]));
    assert_eq!(e.store().tdh(N0 + 1, &want.key), Some(&lists), "its lists served");
    assert_eq!(e.own_result(N0 + 2).unwrap(), (None, vec![]), "no day N0 + 2 of its own");
    // Made on another N0: its change list names a wallet the chain's N0
    // makes no change. It is made again on the chain's N0 before it goes.
    let mut made_elsewhere = good.clone();
    made_elsewhere.lists.changes = vec![[7; 20]];
    made_elsewhere.item.changes_root = chain_exec::tdh::changes_root(&made_elsewhere.lists.changes);
    made_elsewhere.item.changes_count = 1;
    days.give(N0 + 1, made_elsewhere);
    assert_eq!(e.own_result(N0 + 1).unwrap(), (Some(want), vec![]));
    assert_eq!(*days.2.lock().unwrap(), vec![N0 + 1], "made again once");
}

/// Signing in order on a day before that passes in this round but hasn't
/// applied: day N0 + 1 is derived on the passing N0's lists, asked for
/// while this node lacks them. A passing item of another day gives
/// nothing.
#[test]
fn under_rule_version_5_the_signer_gets_a_day_made_on_the_passing_day_before() {
    let (mut e, mut c, days) = agreed();
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let passing = tdh_day_with(&mut c, N0, lists.clone());
    let mine = OwnDay { item: tdh_day_with(&mut c, N0 + 1, lists.clone()), lists: lists.clone() };
    days.give(N0 + 1, mine.clone());
    assert_eq!(e.own_result_on(N0 + 1, Some(&passing)).unwrap(), (None, vec![wants(&passing, 0)]));
    assert_eq!(e.own_result_on(N0 + 2, Some(&passing)).unwrap(), (None, vec![]), "another day's");
    e.store_mut().put_tdh(N0, &lists_key(&passing), &lists).unwrap();
    let got = e.own_result_on(N0 + 1, Some(&passing)).unwrap().0.map(|r| (r.item, r.on));
    assert_eq!(got, Some((mine.item, Some(lists_key(&passing)))));
    assert_eq!(e.own_result(N0 + 1).unwrap(), (None, vec![]), "nothing applied on the head");
}

/// The signer's read on a node that lacks the chain's N0 lists: nothing
/// yet, the lists asked for at the apply already; once they are stored, its
/// day.
#[test]
fn under_rule_version_5_the_signer_waits_for_the_applied_day_befores_lists() {
    let (mut e, mut c, days) = agreed();
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    assert_eq!(sent(&mut e, &b1, 1, 1).0, vec![wants(&item, 1), Out::Kept { root: b1.root() }]);
    e.set_head(&b1.root()).unwrap();
    let mine = tdh_day_with(&mut c, N0 + 1, tdh_lists());
    days.give(N0 + 1, OwnDay { item: mine, lists: tdh_lists() });
    assert_eq!(e.own_result(N0 + 1).unwrap(), (None, vec![]), "asked for at the apply already");
    e.store_mut().put_tdh(N0, &lists_key(&item), &tdh_lists()).unwrap();
    assert!(e.own_result(N0 + 1).unwrap().0.is_some());
}

/// Design 3.1 S10 (restart.rs): a restart whose store kept the apply block
/// and its child but not the day's lists replays the apply, asks for the
/// lists, and holds the child in the list wait: no halt, nothing marked.
/// Once the lists are stored the child runs.
#[test]
fn under_rule_version_5_a_restart_without_a_days_lists_waits_for_them_and_never_halts() {
    let s = sched(vec![]);
    let (mut e, mut c, days) = agreed();
    let item = tdh_day_of(&mut c, N0);
    let key = lists_key(&item);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    sent(&mut e, &b1, 1, 1);
    e.set_head(&b1.root()).unwrap();
    sent(&mut e, &b2, 1, 2);
    e.store_mut().put_tdh(N0, &key, &tdh_lists()).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 2), kept(&[b2.root()]));
    e.store_mut().drop_tdh(N0, &key).unwrap();
    let (mut e, opened) = reopen(e, &s, &days);
    assert!(e.tree().holds(&b1.root()) && !e.tree().holds(&b2.root()));
    assert_eq!(opened.left, vec![wants(&item, 1), Out::Waiting { root: b2.root(), wait: Wait::Lists(N0, key) }]);
    assert!(matches!(e.store().known(&b2.root()), Some(Known::Valid(_))), "kept as it was");
    // The replay's ask came before the engine knew the slot (0): the first
    // slot after the start asks again, and a second pass in it doesn't.
    assert_eq!(e.slot_began(2).unwrap(), vec![wants(&item, 1)]);
    assert_eq!(e.slot_began(2).unwrap(), vec![]);
    e.store_mut().put_tdh(N0, &key, &tdh_lists()).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 2), kept(&[b2.root()]));
}

/// The voter's read follows the head's chain: a block in the list wait on a
/// block past the head holds nothing back until fork choice moves the head
/// there.
#[test]
fn under_rule_version_5_a_list_wait_counts_on_the_heads_chain_alone() {
    let (mut e, mut c, _days) = agreed();
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    sent(&mut e, &b1, 1, 1);
    sent(&mut e, &b2, 1, 2);
    assert_eq!(e.lists_wait(), None, "the head is still the finalized block");
    e.set_head(&b1.root()).unwrap();
    assert!(e.lists_wait().is_some());
}

/// Under rule versions 1 to 4 nothing of this runs: the same chain, with
/// no agreement in force, waits at step 7 for this node's day.
#[test]
fn before_rule_version_5_the_apply_still_waits_for_this_nodes_day() {
    let (mut e, mut c, _days) = logs();
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    assert_eq!(send(&mut e, &b1, 1, 1).0, vec![Out::Waiting { root: b1.root(), wait: Wait::Tdh(N0) }]);
    assert_eq!(e.lists_wait(), None);
    assert!(!e.agree_at(u64::MAX - 1));
}

/// The lists come other ways than a fetch: this node's own day, computed
/// after the apply, is the item, and the child waiting for it runs at the
/// next pass; and lists the store keeps already (fetched for another
/// block, served as its own) go to execution the moment a block needs
/// them, with no wait.
#[test]
fn under_rule_version_5_a_day_computed_after_its_apply_or_stored_before_lets_the_child_run() {
    let (mut e, mut c, days) = agreed();
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, vec![wants(&item, 1), Out::Kept { root: b1.root() }]);
    e.set_head(&b1.root()).unwrap();
    assert!(matches!(sent(&mut e, &b2, 1, 2).0[..], [Out::Waiting { wait: Wait::Lists(..), .. }]));
    days.give(N0, OwnDay { item, lists: tdh_lists() });
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 2), kept(&[b2.root()]));
    assert_eq!(e.store().tdh(N0, &lists_key(&item)), Some(&tdh_lists()), "its own lists, served");

    let (mut f, mut c, _days) = agreed();
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    f.store_mut().put_tdh(N0, &lists_key(&item), &tdh_lists()).unwrap();
    assert_eq!(sent(&mut f, &b1, 1, 1).0, kept(&[b1.root()]), "the store's lists go with the apply");
    f.tdh.remove(N0);
    f.set_head(&b1.root()).unwrap();
    assert_eq!(sent(&mut f, &b2, 1, 2).0, kept(&[b2.root()]), "taken from the store when the block needs them");
}

/// Design 2.4 step 6: while a block waits in the list wait, its lists are
/// asked for again every 30 s of slots, so a fetch sync parked for 10
/// minutes (no peer served it) is taken off the shelf. Not twice in one
/// slot, and not once the lists are in. Must fail: the engine asking once
/// a (day, key) and leaving the rest to sync's park.
#[test]
fn under_rule_version_5_a_list_wait_asks_again_every_30_s_until_the_lists_come() {
    let (mut e, mut c, _days) = agreed();
    let item = tdh_day_of(&mut c, N0);
    let key = lists_key(&item);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    let b2 = next(&mut c, 2, Body::default());
    assert_eq!(sent(&mut e, &b1, 1, 1).0, vec![wants(&item, 1), Out::Kept { root: b1.root() }]);
    e.set_head(&b1.root()).unwrap();
    assert_eq!(sent(&mut e, &b2, 1, 2).0, vec![Out::Waiting { root: b2.root(), wait: Wait::Lists(N0, key) }]);
    let sched = e.sched().clone();
    let ms = |s: u64| sched.slot_start_ms(s).unwrap();
    let due = (2..).find(|s| ms(*s) - ms(1) >= agree::LISTS_RESEND_MS).unwrap();
    for s in 2..due {
        assert_eq!(e.slot_began(s).unwrap(), vec![], "slot {s}: under 30 s since the ask");
    }
    assert_eq!(e.slot_began(due).unwrap(), vec![wants(&item, 1)], "asked again, for the applying block's slot");
    assert_eq!(e.slot_began(due).unwrap(), vec![], "once a 30 s");
    let again = (due + 1..).find(|s| ms(*s) - ms(due) >= agree::LISTS_RESEND_MS).unwrap();
    assert_eq!(e.slot_began(again).unwrap(), vec![wants(&item, 1)]);
    e.store_mut().put_tdh(N0, &key, &tdh_lists()).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, again), kept(&[b2.root()]));
    let later = (again + 1..).find(|s| ms(*s) - ms(again) >= agree::LISTS_RESEND_MS).unwrap();
    assert_eq!(e.slot_began(later).unwrap(), vec![], "nothing waits: nothing asked");
}

/// Before rule version 5 nothing waits in the list wait, and nothing is
/// asked again: a block held for this node's day stays step 7's.
#[test]
fn before_rule_version_5_no_list_is_asked_again() {
    let (mut e, mut c, _days) = logs();
    let item = tdh_day_of(&mut c, N0);
    let b1 = next(&mut c, 1, Body { system: vec![item.system_item()], ..Body::default() });
    assert_eq!(send(&mut e, &b1, 1, 1).0, vec![Out::Waiting { root: b1.root(), wait: Wait::Tdh(N0) }]);
    for s in 2..200 {
        assert_eq!(e.slot_began(s).unwrap(), vec![]);
    }
}

/// P61 "Handle corrections: rule version 13": the start check needs the
/// file of each run an entry activating after the node's starting state
/// starts. From the anchor (a new store, slot 0) both entries' files are
/// needed; a restart reads its finalized block's slot, so an entry at or
/// before it needs none (no run is open in its state) and a later one's
/// missing file stops the open with 0x2C27 field 8.
#[test]
fn a_restart_reads_the_handle_fixes_files_its_finalized_slot_needs() {
    use chain_tx::handle_fix::{encode, file_name, HandleFix};
    let s = sched(vec![]);
    let (mut e, mut c, days) = start(s.clone());
    let mut tip = None;
    for slot in 1..=3 {
        let blk = next(&mut c, slot, Body::default());
        sent(&mut e, &blk, 1, slot);
        tip = Some(blk.root());
    }
    e.finalize(&tip.unwrap()).unwrap();
    let late = encode(&[HandleFix { principal: [0x31; 32], handle: "fix_late".into() }]);
    let (early, later) = ([0x0e; 32], chain_tx::hash::keccak256(&late));
    let r = s.rules(0).unwrap().clone();
    let e0 = s.entries()[0].clone();
    let at = |x: u64, h: &[u8; 32]| {
        let ms = e0.activation_time_ms + x * u64::from(r.slot_ms);
        chain_tx::schedule::Entry::new(r.version, vec![(chain_tx::params::HANDLE_FIX_FILE_HASH, h.to_vec())], x, ms)
    };
    // The early entry activates at slot 2, before the finalized slot 3; the
    // later one at slot 10, after it.
    let named = Schedule::new(vec![e0.clone(), at(2, &early), at(10, &later)], r.network_id);
    let anchor_with = |files: &[(&str, &[u8])]| {
        let mut a = genesis(&s);
        a.start.imports = chain_exec::import::verify_files(&named, files).unwrap();
        a
    };
    let halt = |opened: Result<(Eng, restart::Opened<u8>), EngineError>| match opened {
        Err(EngineError::Halt { code, why }) => {
            assert_eq!(code, chain_tx::codes::GENESIS_FILES);
            why
        }
        Err(other) => panic!("another refusal: {other}"),
        Ok(_) => panic!("opened without a needed file"),
    };
    let late_name = file_name(&later);
    let only_late = anchor_with(&[(late_name.as_str(), &late[..])]);
    // From the anchor, slot 0: the early entry's file is needed.
    let why = halt(Engine::open(MemStore::new(), &only_late, s.clone(), Arc::new(Keyed), days.clone(), 0));
    assert!(why.starts_with("field 8") && why.contains(&chain_tx::hash::hex(&early)), "{why}");
    // A restart at the finalized slot 3 needs the later entry's file alone:
    // with it, it opens; without it, it stops.
    let (reopened, _): (Eng, _) = Engine::open(e.into_store(), &only_late, s.clone(), Arc::new(Keyed), days.clone(), 0)
        .expect("the early entry's file is not needed at slot 3");
    let none = anchor_with(&[]);
    let why = halt(Engine::open(reopened.into_store(), &none, s.clone(), Arc::new(Keyed), days, 0));
    assert!(why.starts_with("field 8") && why.contains(&chain_tx::hash::hex(&later)), "{why}");
}

/// The identity lead's ruling of 22 Nov: a release need not carry the file
/// of an import its starting state shows completed, but a node that starts
/// from a state before it (here the anchor's, a new store) needs it, and
/// stops at the open with 0x2C27 field 4.
#[test]
fn a_release_without_the_file_of_an_import_not_completed_stops_at_the_open() {
    let s = sched(vec![]);
    let mut anchor = genesis(&s);
    let r = s.rules(0).unwrap().clone();
    let e0 = s.entries()[0].clone();
    let x = 10 * u64::from(r.slots_per_epoch);
    let ms = e0.activation_time_ms + x * u64::from(r.slot_ms);
    let e1 =
        chain_tx::schedule::Entry::new(r.version, vec![(chain_exec::import::IMPORT_FILE_HASH, vec![7; 32])], x, ms);
    let named = Schedule::new(vec![e0, e1], r.network_id);
    anchor.start.imports = chain_exec::import::verify_files(&named, &[]).unwrap();
    assert_eq!(anchor.start.imports.unfiled().len(), 1);
    let opened = Engine::<MemStore, i32>::open(
        MemStore::new(),
        &anchor,
        s.clone(),
        Arc::new(Keyed),
        Arc::new(Days::default()),
        0,
    );
    match opened {
        Err(EngineError::Halt { code, why }) => {
            assert_eq!(code, chain_tx::codes::GENESIS_FILES);
            assert!(why.starts_with("field 4"), "{why}");
        }
        Err(e) => panic!("another refusal: {e}"),
        Ok(_) => panic!("opened without the file"),
    }
    // With no import named, the same anchor opens.
    anchor.start.imports = chain_exec::import::Imports::default();
    assert!(Engine::<MemStore, i32>::open(MemStore::new(), &anchor, s, Arc::new(Keyed), Arc::new(Days::default()), 0)
        .is_ok());
}
