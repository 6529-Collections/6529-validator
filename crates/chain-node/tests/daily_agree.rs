//! Rule version 5's derive in this node's own days (design 2.1, step 1):
//! day N's change list is made on the chain's applied day N - 1 first, and
//! a day made on this node's own N - 1 before the chain applied another is
//! made again on the chain's when the signer asks for it. A node whose own
//! day differed once then signs the next day the chain can take (devnet
//! D2), instead of differing every day after.

use std::path::PathBuf;
use std::sync::Arc;

use chain_block::testing::{genesis, sched, tdh_day_with, tdh_lists_of, validator_wallets, Body, Chain, Keyed, N0};
use chain_exec::tdh::{self, TdhLeaf};
use chain_node::engine::agree;
use chain_node::engine::daily::days::{ComputedInput, OwnDays};
use chain_node::engine::daily::{lists_key, Daily, DayFacts, OwnDay};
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
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("c1-agree-days").join(name);
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn w(i: u32) -> [u8; 20] {
    Wallet::from_seed(format!("c1-agree-days-{i}").as_bytes()).address()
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
fn hand_over(days: &OwnDays, day: u32) -> Arc<OwnDay> {
    let (header, output, registry, events, prev_cutoff) = computed(day);
    days.computed(&ComputedInput {
        header: &header,
        output: &output,
        registry: &registry,
        sinks: Sinks::Kept,
        events: &events,
        prev_cutoff,
    })
    .unwrap()
}

/// `leaves` with one more wallet, one day G + 1 doesn't hold: the chain's
/// day G as another computation gave it, whose change list for G + 1 names
/// that wallet.
fn with_one_more(leaves: &[TdhLeaf]) -> Vec<TdhLeaf> {
    let mut out = leaves.to_vec();
    out.push(TdhLeaf { wallet: [0xEE; 20], cid: [0xEE; 32], identity_tdh: 5, wallet_tdh: 5, wallet_count: 1 });
    out.sort_by_key(|l| l.wallet);
    out
}

fn changes_on(before: &[TdhLeaf], day: &OwnDay) -> Vec<[u8; 20]> {
    let acted: Vec<[u8; 20]> = day.lists.actors.iter().map(|a| a.wallet).collect();
    tdh::changes(before, &day.lists.leaves, &acted)
}

/// Under rule version 5 the hand-over makes day G + 1's change list on the
/// chain's applied G, which the engine gives, though this node holds its
/// own G. Under rule versions 1 to 4 its own G comes first, as before.
#[test]
fn under_rule_version_5_a_day_is_made_on_the_chains_applied_day_before_its_own() {
    let mine = OwnDays::open(dir("own-first"), G).unwrap();
    let own_g = hand_over(&mine, G);
    let chain_g = with_one_more(&own_g.lists.leaves);
    let given = chain_g.clone();
    mine.set_prev_lists(move |d| (d == G).then(|| Arc::new(given.clone())));
    let made = hand_over(&mine, G + 1);
    assert_eq!(made.lists.changes, changes_on(&own_g.lists.leaves, &made), "rule versions 1 to 4: its own G");

    let chain_first = dir("chain-first");
    let days = OwnDays::open(chain_first.clone(), G).unwrap();
    assert_eq!(*hand_over(&days, G), *own_g);
    let given = chain_g.clone();
    days.set_prev_lists(move |d| (d == G).then(|| Arc::new(given.clone())));
    days.set_follow_chain(|_| true);
    // The facts an attestation signs come with the day, to disk with it.
    let facts = DayFacts { history_root: [5; 32], history_count: 9, source_class: 2 };
    days.note_facts(G + 1, facts);
    let next = hand_over(&days, G + 1);
    assert_eq!(next.lists.changes, changes_on(&chain_g, &next), "the chain's applied G");
    assert!(next.lists.changes.contains(&[0xEE; 20]));
    assert_ne!(next.item, made.item);
    assert_eq!(OwnDays::open(chain_first, G).unwrap().facts(G + 1), Some(facts), "read back after a restart");
    assert_eq!(days.facts(G), None, "none handed over");

    // With no applied G at hand its own G stands in, and the signer's read
    // makes the day again once the chain's comes.
    let later = OwnDays::open(dir("own-then-chain"), G).unwrap();
    hand_over(&later, G);
    later.set_prev_lists(|_| None);
    later.set_follow_chain(|_| true);
    assert_eq!(*hand_over(&later, G + 1), *made);
    let chain_item = chain_exec::daily::TdhDailyApply { cycle_day: G, ..own_g.item };
    later.follow_applied(&chain_item, &chain_g);
    assert_eq!(later.day(G + 1).map(|d| d.item), Some(next.item), "made again on the chain's G");
    later.follow_applied(&chain_item, &chain_g);
    assert_eq!(later.day(G + 1).map(|d| d.item), Some(next.item), "the same day again: nothing changes");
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

/// Devnet D2 on the engine: this node computed day G otherwise than the
/// chain applied it. Under rule version 5 the apply is kept with no
/// comparison, the block after it waits for the chain's lists, which come;
/// then the signer's read of day G + 1, made on this node's own G, makes it
/// again on the chain's G and gives it, its lists served. Must fail: the
/// derive left on this node's own G, so it signs a day the chain can't take.
#[test]
fn under_rule_version_5_a_node_whose_own_day_differs_follows_the_chain_and_signs_the_next_day() {
    agree::set_test_from(0);
    let s = sched(vec![]);
    let own = Arc::new(OwnDays::open(dir("follows"), G).unwrap());
    own.set_follow_chain(|_| true);
    let mut c = Chain::anchored(s.clone(), genesis(&s));
    let mut e: Eng =
        Engine::from_anchor(MemStore::new(), &genesis(&s), s.clone(), Arc::new(Keyed), own.clone()).unwrap();
    let mine = hand_over(&own, G);
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let chain_g = tdh_day_with(&mut c, G, lists.clone());
    assert_ne!(chain_g, mine.item);
    let b1 = c.build(1, Body { system: vec![chain_g.system_item()], ..Body::default() });
    c.apply(&b1);
    let b2 = c.build(2, Body::default());
    c.apply(&b2);
    let key = lists_key(&chain_g);
    assert_eq!(
        send(&mut e, &b1, 1),
        vec![Out::WantLists { day: G, item: Box::new(chain_g), slot: 1 }, Out::Kept { root: b1.root() }]
    );
    e.set_head(&b1.root()).unwrap();
    assert_eq!(send(&mut e, &b2, 2), vec![Out::Waiting { root: b2.root(), wait: Wait::Lists(G, key) }]);
    assert!(e.lists_wait().is_some(), "no vote, no proposal");
    // This node's own G + 1, made on its own G.
    let made = hand_over(&own, G + 1);
    assert_eq!(made.lists.changes, changes_on(&mine.lists.leaves, &made));
    assert_eq!(e.own_result(G + 1).unwrap().0, None, "the chain's G lists aren't here yet");
    e.store_mut().put_tdh(G, &key, &lists).unwrap();
    let out = e.tdh_ready().unwrap();
    assert_eq!(drive(&mut e, out, 2), vec![Out::Kept { root: b2.root() }]);
    e.set_head(&b2.root()).unwrap();
    assert_eq!(e.lists_wait(), None);
    let (got, out) = e.own_result(G + 1).unwrap();
    assert_eq!(out, vec![]);
    let got = got.expect("made again on the chain's G");
    let again = own.day(G + 1).unwrap();
    assert_eq!(again.lists.changes, changes_on(&lists.leaves, &again));
    assert_eq!((got.item, got.on), (again.item, Some(key)));
    assert_eq!(e.store().tdh(G + 1, &got.key), Some(&again.lists), "served");
}
