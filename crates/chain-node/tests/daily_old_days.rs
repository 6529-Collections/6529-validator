//! The chain's old days in this node's own days (rc.22): a day the chain
//! applied at or below the release's checkpoint comes as an old day, its
//! lists fetched from peers. Once its block is final the engine gives the
//! day to OwnDays as the chain's, so a node that never computed day N makes
//! day N + 1's change list from the chain's N. The backfill wants no day at
//! or below the checkpoint's TDH day, and none of them is missing.

use std::path::PathBuf;
use std::sync::Arc;

use chain_block::testing::{genesis, sched, tdh_day_with, tdh_lists_of, validator_wallets, Body, Chain, Keyed, N0};
use chain_exec::daily::TdhDailyApply;
use chain_exec::tdh;
use chain_node::engine::daily::days::{BridgeError, ChainDay, ComputedInput, OwnDays};
use chain_node::engine::daily::{lists_key, Daily, OwnDay};
use chain_node::engine::import::Copy;
use chain_node::engine::{Engine, Out, Wait};
use chain_node::store::mem::MemStore;
use chain_node::store::Store;
use chain_tx::testing::Wallet;
use commit::tdh::{build_export, rule_id, CycleHeader, Sinks};
use tdh_core::consolidation::{DelegationEvent, EventKind};
use tdh_core::registry::{Registry, ALL_COLLECTIONS};
use tdh_core::snapshot::{compute, CycleInput, CycleOutput};
use tdh_core::types::Address;

/// The test chain's genesis day, the first the chain applies.
const G: u32 = N0;

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("c1-old-days").join(name);
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn w(i: u32) -> [u8; 20] {
    Wallet::from_seed(format!("c1-old-days-{i}").as_bytes()).address()
}

/// Day `day` computed the daily path's way from a TDH vector's cycle, with
/// one more event in its own window, the cutoff moved one day a day.
fn computed(day: u32) -> (CycleHeader, CycleOutput, Registry, Vec<DelegationEvent>, u64) {
    let path = format!("{}/../../vectors/tdh/23-identity-sums.json", env!("CARGO_MANIFEST_DIR"));
    let (reg, mut input): (Registry, CycleInput) =
        tdh_core::vectors::load_cycle(std::path::Path::new(&path)).expect("format").expect("cycle");
    for e in &mut input.delegation_events {
        e.timestamp.get_or_insert(0);
    }
    let shift = u64::from(day + 1 - G) * 7_200;
    input.cutoff_block += shift;
    input.cutoff_timestamp += shift * 12;
    let prev_cutoff = input.cutoff_block - 7_200;
    input.delegation_events.push(DelegationEvent {
        position: (prev_cutoff + 1, 0, 0),
        kind: EventKind::Register,
        w1: Address(w(day)),
        w2: Address(w(day + 1)),
        collection: ALL_COLLECTIONS,
        use_case: reg.consolidation_use_case,
        timestamp: Some(input.cutoff_timestamp - 60),
    });
    let out = compute(&input, &reg).expect("tdh-core");
    let export = build_export(&out, &reg, Sinks::Kept).expect("export");
    let rule = rule_id(tdh_core::RULE_VERSION, &reg.registry_hash());
    let header = CycleHeader::new(day, rule, (input.cutoff_block, [3; 32], input.cutoff_timestamp), &export).unwrap();
    (header, out, reg, input.delegation_events, prev_cutoff)
}

/// The daily path's hand-over of day `day` to `days`.
fn hand_over(days: &OwnDays, day: u32) -> Result<Arc<OwnDay>, BridgeError> {
    let (header, output, registry, events, prev_cutoff) = computed(day);
    days.computed(&ComputedInput {
        header: &header,
        output: &output,
        registry: &registry,
        sinks: Sinks::Kept,
        events: &events,
        prev_cutoff,
    })
}

/// Day `day`'s pending derivation, as the hand-over keeps a day whose day
/// before isn't held.
fn pend(days: &OwnDays, day: u32) {
    let (header, output, registry, events, prev_cutoff) = computed(day);
    let own = days
        .derive_pending(&ComputedInput {
            header: &header,
            output: &output,
            registry: &registry,
            sinks: Sinks::Kept,
            events: &events,
            prev_cutoff,
        })
        .unwrap()
        .unwrap();
    days.put_pending(&own).unwrap();
}

/// `days`' day `day`, its actor list cut, its item's roots made to fit: a
/// day another computation gave.
fn other_day(own: &OwnDay) -> OwnDay {
    let mut lists = own.lists.clone();
    lists.actors.clear();
    let item = TdhDailyApply { actors_root: tdh::actors_root(&lists.actors), actors_count: 0, ..own.item };
    OwnDay { item, lists }
}

type Eng = Engine<MemStore, u8>;

/// `out` with each checked block kept, as the driver keeps it.
fn drive(e: &mut Eng, out: Vec<Out<u8>>, now_slot: u64) -> Vec<Out<u8>> {
    let mut all = Vec::new();
    for o in out {
        match o {
            Out::Checked { root, .. } => {
                let more = e.keep(&root, now_slot).unwrap();
                all.extend(drive(e, more, now_slot));
            }
            Out::DoubleProposal { .. } => {}
            other => all.push(other),
        }
    }
    all
}

fn send(e: &mut Eng, b: &chain_block::testing::Owned, now_slot: u64) -> Vec<Out<u8>> {
    let copy = Copy { bytes: b.block.encode(), from: 1, received_ms: 1_000 };
    let out = e.receive(copy, now_slot, &mut |_| {}).unwrap();
    drive(e, out, now_slot)
}

/// The story of a validator installed after the chain's first TDH day: it
/// never computed days G and G + 1, so its chain held at the first block
/// that applies one. On rc.22 both come as old days, their lists fetched;
/// once their blocks are final OwnDays holds them as the chain's, and day
/// G + 2, which this node computes, makes its change list from the chain's
/// G + 1. Before the finalization it can't (NoPrevDay), and nothing else
/// gives the day before here (no engine reads are wired).
#[test]
fn a_node_that_held_at_the_first_apply_block_builds_the_next_days_change_list_from_the_chains_day() {
    let d = dir("held-then-old");
    let s = sched(vec![]);
    let own = Arc::new(OwnDays::open(d.clone(), G).unwrap());
    let mut c = Chain::anchored(s.clone(), genesis(&s));
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let n0 = tdh_day_with(&mut c, G, lists.clone());
    let b1 = c.build(1, Body { system: vec![n0.system_item()], ..Body::default() });
    c.apply(&b1);
    let n1 = tdh_day_with(&mut c, G + 1, lists.clone());
    let b5 = c.build(5, Body { system: vec![n1.system_item()], ..Body::default() });
    c.apply(&b5);

    // rc.21: no day of its own, no trust; the first apply block holds.
    let mut held: Eng =
        Engine::from_anchor(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), own.clone()).unwrap();
    assert_eq!(send(&mut held, &b1, 1), vec![Out::Waiting { root: b1.root(), wait: Wait::Tdh(G) }]);
    drop(held);

    // rc.22: the release's chain trusted through slot 5; both days old.
    let mut e: Eng =
        Engine::from_anchor(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), own.clone()).unwrap();
    e.trust_through(5);
    let out = send(&mut e, &b1, 1);
    assert!(out.contains(&Out::WantLists { day: G, item: Box::new(n0), slot: 1 }), "{out:?}");
    e.store_mut().put_tdh(G, &lists_key(&n0), &lists).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 1), vec![Out::Kept { root: b1.root() }]);
    let out = send(&mut e, &b5, 5);
    assert!(out.contains(&Out::WantLists { day: G + 1, item: Box::new(n1), slot: 5 }), "{out:?}");
    e.store_mut().put_tdh(G + 1, &lists_key(&n1), &lists).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 5), vec![Out::Kept { root: b5.root() }]);

    // Kept, not final: the days aren't this node's yet.
    assert_eq!(own.day(G + 1), None);
    assert!(own.day_before_held(G), "the genesis day needs no day before");
    assert!(!own.day_before_held(G + 2), "the backfill waits before any work");
    assert!(matches!(hand_over(&own, G + 2), Err(BridgeError::NoPrevDay(d)) if d == G + 1));

    e.finalize(&b5.root()).unwrap();
    assert!(own.day_before_held(G + 2));
    assert_eq!(own.day(G + 1).map(|d| d.item), Some(n1));
    assert!(own.from_chain(G + 1), "marked the chain's");
    assert_eq!(own.day(G), None, "a day below the applied one isn't needed");
    let next = hand_over(&own, G + 2).expect("the chain's G + 1 is the day before");
    let acted: Vec<[u8; 20]> = next.lists.actors.iter().map(|a| a.wallet).collect();
    assert_eq!(next.lists.changes, tdh::changes(&lists.leaves, &next.lists.leaves, &acted));
    assert!(!next.lists.changes.is_empty());

    // After a restart the chain's days read back, still the chain's.
    drop(e);
    drop(own);
    let again = OwnDays::open(d, G).unwrap();
    assert_eq!(again.day(G + 1).map(|d| d.item), Some(n1));
    assert!(again.from_chain(G + 1));
    assert_eq!(again.day(G + 2).as_deref(), Some(&*next));
    assert!(!again.from_chain(G + 2), "this node's own day");
}

/// A day of this node's own that differs from the chain's old day gives way
/// (the stress test's item (a)); the chain's stands against the backfill's
/// check; the same day held is kept as it is, unwritten; a day no change
/// list needs any more, and lists that don't give their item's roots, are
/// passed over.
#[test]
fn the_chains_day_takes_the_place_of_an_own_day_that_differs() {
    let d = dir("replace");
    let days = OwnDays::open(d.clone(), G).unwrap();
    let own = hand_over(&days, G).unwrap();
    let path = d.join(format!("{G}.bin"));
    let written = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert!(!days.from_chain(G));
    assert_eq!(days.take_chain_day(&own.item, &own.lists).unwrap(), ChainDay::Held);
    assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), written, "nothing written");
    assert!(days.from_chain(G), "the same day, marked the chain's");

    let chain = other_day(&own);
    assert_ne!(chain.item, own.item);
    let mut bad = chain.lists.clone();
    bad.leaves.pop();
    assert_eq!(days.take_chain_day(&chain.item, &bad).unwrap(), ChainDay::Refused);
    assert_eq!(days.day(G).as_deref(), Some(&*own));

    assert_eq!(days.take_chain_day(&chain.item, &chain.lists).unwrap(), ChainDay::Replaced);
    assert_eq!(days.day(G).as_deref(), Some(&chain));
    assert!(days.from_chain(G) && days.proposable(G) && !days.again(G));
    // The backfill's check of the day leaves the chain's as it is.
    let (header, output, registry, events, prev_cutoff) = computed(G);
    let input = ComputedInput {
        header: &header,
        output: &output,
        registry: &registry,
        sinks: Sinks::Kept,
        events: &events,
        prev_cutoff,
    };
    assert_eq!(days.verified_again(&input).unwrap(), Some(false));
    assert_eq!(days.day(G).as_deref(), Some(&chain));
    drop(days);
    let days = OwnDays::open(d.clone(), G).unwrap();
    assert_eq!(days.day(G).as_deref(), Some(&chain), "after a restart");

    // Below the day before the chain's applied one: passed over.
    days.set_applied(move || Some(G + 2));
    assert_eq!(days.take_chain_day(&own.item, &own.lists).unwrap(), ChainDay::Passed);
    assert_eq!(days.day(G).as_deref(), Some(&chain));
}

/// Before the switch slot the chain's day goes where no release before
/// rc.21 looks: this node's own file stays byte for byte, the chain's is
/// read first, and the switch moves it over.
#[test]
fn before_the_switch_the_chains_day_waits_apart_then_moves_over() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let d = dir("apart");
    let days = OwnDays::open(d.clone(), G).unwrap();
    let reached = Arc::new(AtomicBool::new(false));
    let r = reached.clone();
    days.set_switch(move || r.load(Ordering::SeqCst));
    let own = hand_over(&days, G).unwrap();
    let path = d.join(format!("{G}.bin"));
    let before = std::fs::read(&path).unwrap();
    let chain = other_day(&own);
    assert_eq!(days.take_chain_day(&chain.item, &chain.lists).unwrap(), ChainDay::Replaced);
    assert_eq!(std::fs::read(&path).unwrap(), before, "an older release reads its own day");
    assert_eq!(days.day(G).as_deref(), Some(&chain));
    let reopened = OwnDays::open(d.clone(), G).unwrap();
    reopened.set_switch(|| false);
    assert_eq!(reopened.day(G).as_deref(), Some(&chain), "read first, after a restart too");
    drop(reopened);
    // A day it never held goes apart too, and is held.
    let next = hand_over(&days, G + 1).unwrap();
    let chain_next = other_day(&next);
    std::fs::remove_file(d.join(format!("{}.bin", G + 1))).unwrap();
    let fresh = OwnDays::open(d.clone(), G).unwrap();
    fresh.set_switch(|| false);
    assert_eq!(fresh.take_chain_day(&chain_next.item, &chain_next.lists).unwrap(), ChainDay::Written);
    assert!(!d.join(format!("{}.bin", G + 1)).exists());
    assert_eq!(fresh.day(G + 1).as_deref(), Some(&chain_next));
    assert!(fresh.wanted(G + 1, 8).is_empty(), "held, apart");
    drop(fresh);
    reached.store(true, Ordering::SeqCst);
    assert_eq!(days.day(G).as_deref(), Some(&chain));
    assert_eq!(std::fs::read(&path).ok().and_then(|b| chain_node::engine::daily::days::decode(&b)), Some(chain));
}

/// The release checkpoint the run uses, at epoch 3 with root [9; 32].
const EPOCH: u64 = 3;
const ROOT: [u8; 32] = [9; 32];

/// The release checkpoint's TDH day, once the engine trusts the checkpoint:
/// the backfill wants no day at or below it, checks none, none is missing,
/// and a pending one is let go; above it, as before. Until the engine trusts
/// that checkpoint (another release, or none yet), nothing changes, and
/// nothing pending goes.
#[test]
fn old_days_are_neither_wanted_nor_checked_nor_missing_once_trusted() {
    const DAY_MS: u64 = 86_400_000;
    let after = 2 * 3_600_000 + 1_800_000;
    let d = dir("old-through");
    let days = OwnDays::open(d.clone(), G).unwrap();
    days.set_applied(|| None);
    let now = u64::from(G + 5) * DAY_MS + after;
    let every = (G..=G + 5).collect::<Vec<_>>();
    assert_eq!(days.wanted(G + 5, 64), every);
    assert_eq!(days.missing_day(now, after), Some(G));
    pend(&days, G + 2);
    pend(&days, G + 3);
    pend(&days, G + 4);
    days.set_checkpoint(EPOCH, ROOT, G + 3);
    assert_eq!(days.old_days(), Some((G + 3, false)));
    // Not trusted yet, or another release trusted: as before.
    days.trusted_release(EPOCH - 1, &ROOT);
    days.trusted_release(EPOCH, &[8; 32]);
    assert_eq!((days.old_days(), days.old_through()), (Some((G + 3, false)), None));
    assert_eq!(days.wanted(G + 5, 64), vec![G, G + 1, G + 5]);
    assert_eq!(days.missing_day(now, after), Some(G));
    assert!(days.finish_pending().dropped.is_empty(), "nothing pending goes");
    assert_eq!(days.pending(), vec![G + 2, G + 3, G + 4]);
    // Trusted.
    days.trusted_release(EPOCH, &ROOT);
    assert_eq!((days.old_days(), days.old_through()), (Some((G + 3, true)), Some(G + 3)));
    assert_eq!(days.wanted(G + 5, 64), vec![G + 5], "G + 4 pending, the rest old");
    assert_eq!(days.missing_day(now, after), Some(G + 4));
    let f = days.finish_pending();
    assert_eq!(f.dropped.iter().map(|(d, _)| *d).collect::<Vec<_>>(), vec![G + 2, G + 3], "{f:?}");
    assert_eq!(days.pending(), vec![G + 4]);
    assert!(!d.join(format!("{}.pending", G + 3)).exists());
    // An older release's day at or below it is never checked.
    let both = OwnDays::open(dir("old-through-held"), G).unwrap();
    for day in G..=G + 4 {
        hand_over(&both, day).unwrap();
    }
    drop(both);
    let older = dir("old-through-older");
    std::fs::create_dir_all(&older).unwrap();
    for day in G..=G + 4 {
        let name = format!("{day}.bin");
        std::fs::copy(dir_of("old-through-held").join(&name), older.join(&name)).unwrap();
    }
    let days = OwnDays::open(older, G).unwrap();
    assert_eq!(days.to_verify(G + 4, 64), (G..=G + 4).collect::<Vec<_>>(), "every older day, unset");
    days.set_checkpoint(EPOCH, ROOT, G + 2);
    assert_eq!(days.to_verify(G + 4, 64), (G..=G + 4).collect::<Vec<_>>(), "not trusted yet");
    days.trusted_release(EPOCH, &ROOT);
    assert_eq!(days.to_verify(G + 4, 64), vec![G + 3, G + 4]);
}

/// Day `own` with its last wallet left out and its item's wallet root and
/// count made to fit: a day whose wallet list differs.
fn other_wallets(own: &OwnDay) -> OwnDay {
    let mut lists = own.lists.clone();
    lists.leaves.pop();
    let item = TdhDailyApply {
        wallet_root: tdh::wallet_root(&lists.leaves),
        wallet_count: lists.leaves.len() as u32,
        ..own.item
    };
    OwnDay { item, lists }
}

/// This node's own next day, made on a day before the chain's came (its own
/// day that differs, or the engine's held lists of another fork), is made
/// again on the chain's: its change list reads the chain's wallet list.
/// One made on the same wallet list stays as it is.
#[test]
fn the_next_day_made_on_another_day_is_made_again_on_the_chains() {
    let days = OwnDays::open(dir("remake"), G).unwrap();
    let own = hand_over(&days, G).unwrap();
    let next = hand_over(&days, G + 1).unwrap();
    let acted: Vec<[u8; 20]> = next.lists.actors.iter().map(|a| a.wallet).collect();
    // The chain's day G differs in its actor list alone: G + 1 stays.
    let same_wallets = other_day(&own);
    assert_eq!(days.take_chain_day(&same_wallets.item, &same_wallets.lists).unwrap(), ChainDay::Replaced);
    assert_eq!(days.day(G + 1).as_deref(), Some(&*next));
    // In its wallet list: G + 1 is made again on it.
    let chain = other_wallets(&own);
    assert_eq!(days.take_chain_day(&chain.item, &chain.lists).unwrap(), ChainDay::Replaced);
    let remade = days.day(G + 1).unwrap();
    assert_eq!(remade.lists.changes, tdh::changes(&chain.lists.leaves, &next.lists.leaves, &acted));
    assert_ne!(remade.lists.changes, next.lists.changes);
    assert_eq!(remade.lists.leaves, next.lists.leaves, "only its change list");
    assert!(!days.from_chain(G + 1));

    // A day G this node never held: G + 1 made on the engine's held lists of
    // a fork's G, then the chain's G written.
    let fork = OwnDays::open(dir("remake-fork"), G).unwrap();
    let fork_leaves = Arc::new(chain.lists.leaves.clone());
    fork.set_prev_lists(move |d| (d == G).then(|| fork_leaves.clone()));
    let made = hand_over(&fork, G + 1).unwrap();
    assert_eq!(made.lists.changes, remade.lists.changes);
    assert_eq!(fork.take_chain_day(&own.item, &own.lists).unwrap(), ChainDay::Written);
    assert_eq!(fork.day(G + 1).as_deref(), Some(&*next), "made again on the chain's G");
}

/// A write of this node's own over the chain's day, as a hand-over derived
/// before the chain's day came makes, is passed over: the chain's stands.
/// Only a chain's day that no longer reads gives way, and is the chain's no
/// more.
#[test]
fn a_write_of_this_nodes_own_over_the_chains_day_is_passed_over() {
    let d = dir("over");
    let reference = OwnDays::open(dir("over-own"), G).unwrap();
    let own = hand_over(&reference, G).unwrap();
    let days = OwnDays::open(d.clone(), G).unwrap();
    let chain = other_day(&own);
    assert_eq!(days.take_chain_day(&chain.item, &chain.lists).unwrap(), ChainDay::Written);
    assert_eq!(days.put((*own).clone()).unwrap().item, chain.item, "the chain's given back");
    assert_eq!(days.day(G).as_deref(), Some(&chain));
    drop(days);
    let days = OwnDays::open(d.clone(), G).unwrap();
    assert_eq!(days.day(G).as_deref(), Some(&chain), "the file is the chain's");
    drop(days);
    // Damaged: this node's own takes its place.
    let path = d.join(format!("{G}.bin"));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[100] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let days = OwnDays::open(d.clone(), G).unwrap();
    assert!(days.from_chain(G));
    assert_eq!(days.day(G), None);
    assert_eq!(days.put((*own).clone()).unwrap().item, own.item);
    assert_eq!(days.day(G).as_deref(), Some(&*own));
    assert!(!days.from_chain(G));
    assert!(!OwnDays::open(d, G).unwrap().from_chain(G), "its mark gone");
}

/// The chain's day is passed over only below the day before the chain's
/// applied one, as the files keep them, and below the day before the
/// release checkpoint's once the engine trusts it.
#[test]
fn the_chains_day_is_passed_over_below_the_day_before_the_applied_one() {
    let reference = OwnDays::open(dir("floor-own"), G).unwrap();
    let a = hand_over(&reference, G).unwrap();
    let b = hand_over(&reference, G + 1).unwrap();
    let c = hand_over(&reference, G + 2).unwrap();
    let days = OwnDays::open(dir("floor"), G).unwrap();
    days.set_applied(|| Some(G + 2));
    assert_eq!(days.take_chain_day(&a.item, &a.lists).unwrap(), ChainDay::Passed);
    assert_eq!(days.take_chain_day(&b.item, &b.lists).unwrap(), ChainDay::Written);
    let old = OwnDays::open(dir("floor-old"), G).unwrap();
    old.set_checkpoint(EPOCH, ROOT, G + 3);
    assert_eq!(old.take_chain_day(&a.item, &a.lists).unwrap(), ChainDay::Written, "not trusted yet");
    old.trusted_release(EPOCH, &ROOT);
    assert_eq!(old.take_chain_day(&b.item, &b.lists).unwrap(), ChainDay::Passed);
    assert_eq!(old.take_chain_day(&c.item, &c.lists).unwrap(), ChainDay::Written);
}

/// A day of this node's own derived on another day before it than the
/// chain's, and written after the chain's came (the hand-over's write a
/// retry held back, or the backfill's), is made on the chain's day.
#[test]
fn a_day_derived_before_the_chains_day_came_is_written_on_it() {
    let reference = OwnDays::open(dir("late-own"), G).unwrap();
    let own = hand_over(&reference, G).unwrap();
    let next = hand_over(&reference, G + 1).unwrap();
    let days = OwnDays::open(dir("late"), G).unwrap();
    let fork = other_wallets(&own);
    let fork_leaves = Arc::new(fork.lists.leaves.clone());
    days.set_prev_lists(move |d| (d == G).then(|| fork_leaves.clone()));
    let (header, output, registry, events, prev_cutoff) = computed(G + 1);
    let input = ComputedInput {
        header: &header,
        output: &output,
        registry: &registry,
        sinks: Sinks::Kept,
        events: &events,
        prev_cutoff,
    };
    let derived = days.derive(&input).unwrap().unwrap();
    assert_ne!(derived, *next, "made on the fork's day");
    assert_eq!(days.take_chain_day(&own.item, &own.lists).unwrap(), ChainDay::Written);
    assert_eq!(*days.put(derived).unwrap(), *next);
    assert_eq!(days.day(G + 1).as_deref(), Some(&*next));
}

/// A crash between the chain's day written and its mark leaves the
/// chain's lists unmarked; the day given again (finality still on old days)
/// marks it.
#[test]
fn the_chains_day_given_again_marks_a_day_held_the_same() {
    let reference = OwnDays::open(dir("unmarked-own"), G).unwrap();
    let own = hand_over(&reference, G).unwrap();
    let chain = other_day(&own);
    let d = dir("unmarked");
    let days = OwnDays::open(d.clone(), G).unwrap();
    days.put(chain.clone()).unwrap();
    assert!(!days.from_chain(G));
    assert_eq!(days.take_chain_day(&chain.item, &chain.lists).unwrap(), ChainDay::Held);
    assert!(days.from_chain(G));
    assert!(OwnDays::open(d, G).unwrap().from_chain(G), "marked on disk");
}

/// Before the switch slot, the chain's day apart damaged: this node's own
/// day written in place takes its place and is read, after a restart too;
/// the damaged copy apart is read first no more.
#[test]
fn a_damaged_chains_day_apart_gives_way_to_this_nodes_own() {
    let d = dir("apart-damaged");
    let days = OwnDays::open(d.clone(), G).unwrap();
    days.set_switch(|| false);
    let own = hand_over(&days, G).unwrap();
    let chain = other_day(&own);
    assert_eq!(days.take_chain_day(&chain.item, &chain.lists).unwrap(), ChainDay::Replaced);
    drop(days);
    let apart = d.join("again").join(format!("{G}.bin"));
    let mut bytes = std::fs::read(&apart).unwrap();
    bytes[100] ^= 1;
    std::fs::write(&apart, &bytes).unwrap();
    let days = OwnDays::open(d.clone(), G).unwrap();
    days.set_switch(|| false);
    assert_eq!(days.day(G), None, "the damaged copy apart is read first");
    assert_eq!(*days.put((*own).clone()).unwrap(), *own);
    drop(days);
    let days = OwnDays::open(d, G).unwrap();
    days.set_switch(|| false);
    assert_eq!(days.day(G).as_deref(), Some(&*own));
    assert!(!days.from_chain(G));
}

/// The day before is at hand from the engine's held lists too, for a day
/// this node never held.
#[test]
fn the_day_before_is_held_from_the_engines_lists_too() {
    let reference = OwnDays::open(dir("before-own"), G).unwrap();
    let a = hand_over(&reference, G).unwrap();
    let days = OwnDays::open(dir("before"), G).unwrap();
    assert!(!days.day_before_held(G + 1));
    let leaves = Arc::new(a.lists.leaves.clone());
    days.set_prev_lists(move |d| (d == G).then(|| leaves.clone()));
    assert!(days.day_before_held(G + 1));
    assert!(!days.day_before_held(G + 2));
}

/// `dir`'s folder without clearing it.
fn dir_of(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("c1-old-days").join(name)
}

/// A chain's day whose write fails (here a folder stands where its file
/// goes, as a disk error would) is kept and written again at the engine's
/// next hand-off, though finality has moved on to another day; and by
/// `retry_chain_days`, which the feed's tick calls, once the disk lets it.
#[test]
fn a_chains_day_a_disk_error_kept_back_is_written_on_a_retry() {
    let reference = OwnDays::open(dir("retry-own"), G).unwrap();
    let a = hand_over(&reference, G).unwrap();
    let b = hand_over(&reference, G + 1).unwrap();
    let c = hand_over(&reference, G + 2).unwrap();
    let d = dir("retry");
    let days = OwnDays::open(d.clone(), G).unwrap();
    let blocked = d.join(format!("{G}.bin"));
    std::fs::create_dir_all(&blocked).unwrap();
    days.chain_day(&a.item, &a.lists);
    assert_eq!(days.day(G), None, "not written");
    assert_eq!(days.unwritten(), vec![G], "kept for a retry");
    // The next hand-off, another day: the kept one is tried again, and
    // fails again while the disk refuses it.
    days.chain_day(&b.item, &b.lists);
    assert_eq!(days.unwritten(), vec![G]);
    std::fs::remove_dir(&blocked).unwrap();
    days.chain_day(&c.item, &c.lists);
    assert_eq!(days.unwritten(), Vec::<u32>::new(), "written at the next hand-off");
    assert_eq!(days.day(G).as_deref(), Some(&*a));
    assert!(days.from_chain(G));
    // The tick's own retry.
    let d2 = dir("retry-tick");
    let ticked = OwnDays::open(d2.clone(), G).unwrap();
    let blocked = d2.join(format!("{G}.bin"));
    std::fs::create_dir_all(&blocked).unwrap();
    ticked.chain_day(&a.item, &a.lists);
    assert_eq!(ticked.retry_chain_days(), Vec::<u32>::new(), "the disk still refuses it");
    std::fs::remove_dir(&blocked).unwrap();
    assert_eq!(ticked.retry_chain_days(), vec![G]);
    assert!(ticked.unwritten().is_empty() && ticked.from_chain(G));
}

/// Days kept for a retry are few, the latest; one the chain needs no more
/// (below the day before its applied one) is let go unwritten.
#[test]
fn days_kept_for_a_retry_are_few_and_let_go_once_not_needed() {
    use chain_node::engine::daily::days::UNWRITTEN_MAX;
    let reference = OwnDays::open(dir("retry-few-own"), G).unwrap();
    let all: Vec<_> = (G..=G + 2).map(|day| hand_over(&reference, day).unwrap()).collect();
    let d = dir("retry-few");
    let days = OwnDays::open(d.clone(), G).unwrap();
    for day in G..=G + 2 {
        std::fs::create_dir_all(d.join(format!("{day}.bin"))).unwrap();
    }
    for own in &all {
        days.chain_day(&own.item, &own.lists);
    }
    assert_eq!(UNWRITTEN_MAX, 2);
    assert_eq!(days.unwritten(), vec![G + 1, G + 2], "the latest two");
    for day in G..=G + 2 {
        std::fs::remove_dir(d.join(format!("{day}.bin"))).unwrap();
    }
    days.set_applied(|| Some(G + 3));
    assert_eq!(days.retry_chain_days(), vec![G + 2]);
    assert!(days.unwritten().is_empty(), "G + 1 let go: the chain needs it no more");
    assert_eq!(days.day(G + 1), None);
    assert_eq!(days.day(G + 2).as_deref(), Some(&*all[2]));
}

/// Before the switch slot, a chain's day whose `.replaces` mark failed to
/// write is marked by the retry, so after a restart the chain's is read
/// first, not this node's own file in place.
#[test]
fn a_retry_writes_the_mark_a_failed_try_left_out() {
    let d = dir("retry-mark");
    let days = OwnDays::open(d.clone(), G).unwrap();
    days.set_switch(|| false);
    let own = hand_over(&days, G).unwrap();
    let chain = other_day(&own);
    let blocked = d.join("again").join(format!("{G}.replaces"));
    std::fs::create_dir_all(&blocked).unwrap();
    days.chain_day(&chain.item, &chain.lists);
    assert_eq!(days.unwritten(), vec![G]);
    std::fs::remove_dir(&blocked).unwrap();
    assert_eq!(days.retry_chain_days(), vec![G]);
    drop(days);
    let days = OwnDays::open(d, G).unwrap();
    days.set_switch(|| false);
    assert_eq!(days.day(G).as_deref(), Some(&chain), "the chain's, read first after a restart");
}

/// A chain's day whose `.chain` mark failed to write, though its file was
/// written: the retry marks it, so after a restart it is still the chain's.
#[test]
fn a_retry_writes_the_chain_mark_a_failed_try_left_out() {
    let reference = OwnDays::open(dir("retry-chain-mark-own"), G).unwrap();
    let a = hand_over(&reference, G).unwrap();
    let d = dir("retry-chain-mark");
    let days = OwnDays::open(d.clone(), G).unwrap();
    let blocked = d.join("again").join(format!("{G}.chain"));
    std::fs::create_dir_all(&blocked).unwrap();
    days.chain_day(&a.item, &a.lists);
    assert_eq!(days.unwritten(), vec![G], "the mark didn't write");
    std::fs::remove_dir(&blocked).unwrap();
    days.retry_chain_days();
    assert!(days.unwritten().is_empty());
    drop(days);
    assert!(OwnDays::open(d, G).unwrap().from_chain(G), "marked on disk");
}

/// A hand-off that wrote nothing tries no kept day again: the disk may still
/// refuse it, and the feed's tick tries.
#[test]
fn only_a_hand_off_that_wrote_tries_kept_days_again() {
    let reference = OwnDays::open(dir("retry-wrote-own"), G).unwrap();
    let a = hand_over(&reference, G).unwrap();
    let b = hand_over(&reference, G + 1).unwrap();
    let d = dir("retry-wrote");
    let days = OwnDays::open(d.clone(), G).unwrap();
    std::fs::create_dir_all(d.join(format!("{G}.bin"))).unwrap();
    days.chain_day(&a.item, &a.lists);
    std::fs::remove_dir(d.join(format!("{G}.bin"))).unwrap();
    std::fs::create_dir_all(d.join(format!("{}.bin", G + 1))).unwrap();
    days.chain_day(&b.item, &b.lists);
    assert_eq!(days.unwritten(), vec![G, G + 1], "G not tried again after a hand-off that failed");
    assert_eq!(days.day(G), None);
}

/// The chain's day N written, but this node's own N + 1 doesn't read just
/// then: N's mark stays off disk and the day is kept, so the retry makes
/// N + 1 again on the chain's N and only then marks N the chain's.
#[test]
fn the_next_day_that_doesnt_read_is_made_again_on_the_retry() {
    let d = dir("retry-next");
    let days = OwnDays::open(d.clone(), G).unwrap();
    let own = hand_over(&days, G).unwrap();
    let next = hand_over(&days, G + 1).unwrap();
    drop(days);
    let next_path = d.join(format!("{}.bin", G + 1));
    let bytes = std::fs::read(&next_path).unwrap();
    std::fs::remove_file(&next_path).unwrap();
    std::fs::create_dir_all(&next_path).unwrap();
    let days = OwnDays::open(d.clone(), G).unwrap();
    let chain = other_wallets(&own);
    days.chain_day(&chain.item, &chain.lists);
    assert_eq!(days.unwritten(), vec![G], "kept: G + 1 didn't read");
    assert!(!d.join("again").join(format!("{G}.chain")).is_file(), "the mark waits");
    std::fs::remove_dir(&next_path).unwrap();
    std::fs::write(&next_path, &bytes).unwrap();
    days.retry_chain_days();
    assert!(days.unwritten().is_empty());
    let acted: Vec<[u8; 20]> = next.lists.actors.iter().map(|a| a.wallet).collect();
    let remade = days.day(G + 1).unwrap();
    assert_eq!(remade.lists.changes, tdh::changes(&chain.lists.leaves, &next.lists.leaves, &acted));
    drop(days);
    assert!(OwnDays::open(d, G).unwrap().from_chain(G), "marked once G + 1 is made on it");
}

/// An own write over the chain's day that doesn't read just now (another
/// program holds its file a moment), neither damaged nor gone, fails for a
/// later try; the chain's day and its mark stay. Once it reads, the chain's
/// day is given back.
#[test]
fn an_own_write_over_a_chains_day_that_doesnt_read_now_waits() {
    let reference = OwnDays::open(dir("busy-own"), G).unwrap();
    let own = hand_over(&reference, G).unwrap();
    let chain = other_day(&own);
    let d = dir("busy");
    let days = OwnDays::open(d.clone(), G).unwrap();
    assert_eq!(days.take_chain_day(&chain.item, &chain.lists).unwrap(), ChainDay::Written);
    drop(days);
    let path = d.join(format!("{G}.bin"));
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir_all(&path).unwrap();
    let days = OwnDays::open(d.clone(), G).unwrap();
    assert!(days.put((*own).clone()).is_err(), "waits for a later try");
    assert!(days.from_chain(G));
    assert!(d.join("again").join(format!("{G}.chain")).is_file(), "its mark stays");
    std::fs::remove_dir(&path).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(*days.put((*own).clone()).unwrap(), chain, "the chain's stands");
}

/// Before the switch slot, a chain's day apart that doesn't read just now
/// gives nothing: never this node's own file in place, which it replaces.
#[test]
fn a_replacing_day_apart_that_doesnt_read_now_gives_nothing() {
    let d = dir("apart-busy");
    let days = OwnDays::open(d.clone(), G).unwrap();
    days.set_switch(|| false);
    let own = hand_over(&days, G).unwrap();
    let chain = other_day(&own);
    assert_eq!(days.take_chain_day(&chain.item, &chain.lists).unwrap(), ChainDay::Replaced);
    drop(days);
    let apart = d.join("again").join(format!("{G}.bin"));
    std::fs::remove_file(&apart).unwrap();
    std::fs::create_dir_all(&apart).unwrap();
    let days = OwnDays::open(d.clone(), G).unwrap();
    days.set_switch(|| false);
    assert_eq!(days.day(G), None, "not the own day it replaces");
    assert!(days.damaged().is_empty(), "nor marked damaged");
}

/// A chain's day found damaged since isn't held as the chain's: the engine
/// gives it again.
#[test]
fn a_damaged_chains_day_isnt_held_as_the_chains() {
    let reference = OwnDays::open(dir("damaged-chain-own"), G).unwrap();
    let a = hand_over(&reference, G).unwrap();
    let d = dir("damaged-chain");
    let days = OwnDays::open(d.clone(), G).unwrap();
    days.chain_day(&a.item, &a.lists);
    assert!(days.holds_chain_day(G));
    drop(days);
    let path = d.join(format!("{G}.bin"));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[100] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let days = OwnDays::open(d, G).unwrap();
    assert_eq!(days.day(G), None);
    assert!(days.from_chain(G) && !days.holds_chain_day(G), "given again");
}

/// The same day held: the next day is made on the held day's lists, which
/// gave its item's roots when read, never on lists that came with it.
#[test]
fn the_same_day_held_makes_the_next_on_its_own_lists() {
    let d = dir("held-own-lists");
    let days = OwnDays::open(d.clone(), G).unwrap();
    let own = hand_over(&days, G).unwrap();
    let next = hand_over(&days, G + 1).unwrap();
    let next_path = d.join(format!("{}.bin", G + 1));
    let written = std::fs::metadata(&next_path).unwrap().modified().unwrap();
    let junk = tdh_lists_of(&validator_wallets(), 100);
    assert_eq!(days.take_chain_day(&own.item, &junk).unwrap(), ChainDay::Held);
    assert_eq!(days.day(G + 1).as_deref(), Some(&*next), "made on the held day, unchanged");
    let now = std::fs::metadata(&next_path).unwrap().modified().unwrap();
    assert_eq!(now, written, "nothing to make again, nothing written");
    assert_eq!(days.day(G).as_deref(), Some(&*own));
}

/// A day kept for a retry is written with its own lists, checked when kept,
/// never lists that came with a later hand-off of the same item.
#[test]
fn a_kept_day_is_written_with_its_kept_lists() {
    let reference = OwnDays::open(dir("kept-lists-own"), G).unwrap();
    let a = hand_over(&reference, G).unwrap();
    let d = dir("kept-lists");
    let days = OwnDays::open(d.clone(), G).unwrap();
    let blocked = d.join(format!("{G}.bin"));
    std::fs::create_dir_all(&blocked).unwrap();
    days.chain_day(&a.item, &a.lists);
    assert_eq!(days.unwritten(), vec![G]);
    std::fs::remove_dir(&blocked).unwrap();
    let junk = other_wallets(&a).lists;
    days.chain_day(&a.item, &junk);
    assert!(days.unwritten().is_empty());
    assert_eq!(days.day(G).as_deref(), Some(&*a), "the kept lists, not the junk");
}
