//! CHAIN-SPEC 8.9's `votes` vectors through the proposer's merge
//! (`chain_block::votes`), with real BLS (the `keys` crate): an extract of
//! the reference's `vectors.json` in `vectors/p61-votes.json`. The
//! log chain after its block 1, as chain-exec's own tests of the vectors
//! build it: the anchor's registration records, block 1's slot
//! processing, which records the anchor's root as Checkpoint[0], and
//! block 1's mix, which epochs 0 to 2 draw from.
//!
//! Replayed here: the vector's piece and item through the merge, and its
//! 15 refusals as the proposer's pieces, none of which reaches an item.
//! `lowBits` and `earlyEpochs` are in the copy too. They are not replayed
//! through the merge: lowBits' item covers both committees under one
//! signature, which no piece gives, and earlyEpochs' world (twelve keys of
//! their own weights, blocks 1 to 5) is chain-exec's test world's
//! (`tests/spec_consensus.rs` and `tests/spec_worlds.rs` replay both).

mod common;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use chain_block::votes::{item_bytes, merge, SigSum, Why, ITEM_PREFIX};
use chain_exec::consensus::{committees, Cx8, RosterEntry, RosterLists};
use chain_exec::typed::{self, RandaoMix, RandaoState, SettleCursorRecord};
use chain_exec::ExecError;
use chain_state::keys;
use chain_state::state::StateWrite;
use chain_state::State;
use chain_tx::codes;
use chain_tx::consensus::{CommitteeAggregate, VoteItem};
use chain_tx::hash::{unhex, B32};
use chain_tx::rules::Rules;
use chain_tx::schedule::{Entry, Schedule};
use serde_json::Value;

use common::KeysBls;

fn v() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| serde_json::from_str(include_str!("../vectors/p61-votes.json")).expect("JSON"))
}

fn bytes(x: &Value) -> Vec<u8> {
    unhex(x.as_str().unwrap()).unwrap()
}

fn b32(x: &Value) -> B32 {
    bytes(x).try_into().unwrap()
}

fn n(x: &Value) -> u64 {
    x.as_u64().unwrap()
}

/// The section's log rules on the vectors' network: 6-hour slots, two an
/// epoch, committees of 3 up to 4 a slot, 24 roster keys, the fix at 12:00.
fn log_rules() -> Rules {
    let r = &v()["8"]["logRules"];
    let mut rules = Rules::with_later_ops(b32(&v()["1"]["network"]["validator2"]["networkId"]));
    rules.slot_ms = n(&r["slotMs"]) as u32;
    rules.slots_per_epoch = n(&r["slotsPerEpoch"]) as u16;
    rules.committee_cap = n(&r["committeeCap"]) as u16;
    rules.max_committees_per_slot = n(&r["maxCommitteesPerSlot"]) as u16;
    rules.max_roster_keys = n(&r["maxRosterKeys"]) as u16;
    rules.roster_fix_ms = n(&r["rosterFixMs"]) as u32;
    rules
}

fn log_sched() -> Schedule {
    let rules = log_rules();
    let t0 = n(&v()["8"]["gapLog"]["schedule"][0]["activationTimeMs"]);
    Schedule::new_l(vec![Entry::new(1, rules.params(), 0, t0)], rules.network_id)
}

/// The roster lists of ffgLog's days, entries ascending by keyId.
struct Lists(BTreeMap<u32, Vec<RosterEntry>>);

impl Lists {
    fn of(rosters: &Value) -> Lists {
        let entry = |e: &Value| RosterEntry {
            key_id: b32(&e["keyId"]),
            pubkey: bytes(&e["pubkey"]).try_into().unwrap(),
            account: b32(&e["account"]),
            weight: n(&e["weight"]),
            first: e.get("first").is_some_and(|f| n(f) == 1),
            active: e.get("active").is_some_and(|f| n(f) == 1),
        };
        let lists = rosters
            .as_object()
            .unwrap()
            .iter()
            .map(|(d, r)| (d.parse().unwrap(), r["entries"].as_array().unwrap().iter().map(entry).collect()))
            .collect();
        Lists(lists)
    }
}

impl RosterLists for Lists {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        self.0.get(&day).map(|l| l.len() as u32).ok_or(ExecError::Invariant("no list of the day"))
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        self.0.get(&day).and_then(|l| l.get(i as usize)).copied().ok_or(ExecError::Invariant("no entry"))
    }
}

fn cx<'a>(slot: u64, parent: (u64, B32), sched: &'a Schedule, lists: &'a Lists) -> Cx8<'a> {
    Cx8 {
        slot,
        parent_slot: parent.0,
        parent_root: parent.1,
        sched,
        names: &chain_exec::settle::EveryHolder,
        bls: &KeysBls,
        rosters: lists,
    }
}

/// The log chain after block 1.
fn after_b1(sched: &Schedule, lists: &Lists) -> State {
    let mut s = State::new();
    for r in v()["8"]["genesis"]["registrationRecords"].as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    let anchor = b32(&v()["8"]["votes"]["vote"]["target"]["root"]);
    let b1 = cx(1, (0, anchor), sched, lists);
    assert_eq!(chain_exec::consensus::ffg::checkpoints(&mut s, &b1).unwrap(), vec![0]);
    let mix = b32(&v()["8"]["certificate"]["certificate"]["seedMix"]);
    let st = typed::get::<RandaoState, _>(&s, &keys::randao_state()).unwrap();
    typed::put(&mut s, &keys::randao_mix(0), &RandaoMix { mix }).unwrap();
    typed::put(&mut s, &keys::randao_state(), &RandaoState { mix, last_epoch: 0, oldest_epoch: 0, ..st }).unwrap();
    s
}

/// The sum of BLS signatures as G2 points, as the node sums them
/// (`keys::bls::aggregate`).
struct KeysSum;

impl SigSum for KeysSum {
    fn sum(&self, sigs: &[&[u8; 96]]) -> Option<[u8; 96]> {
        let parsed: Vec<::keys::bls::Signature> =
            sigs.iter().map(|s| ::keys::bls::Signature::from_bytes(*s)).collect::<Result<_, _>>().ok()?;
        let refs: Vec<&::keys::bls::Signature> = parsed.iter().collect();
        ::keys::bls::aggregate(&refs).ok().map(|s| s.to_bytes())
    }
}

#[test]
fn the_votes_vectors_through_the_merge() {
    // 8.3 on the log chain after block 1, with real BLS. The vector's
    // piece of committee 0 (counts 1, 1, 1) merges at slot 2 into an item
    // over committee 0 alone, its counts widened to 16 bits and its
    // signature the piece's, which the block's own check takes. The same
    // piece and its double (counts 2, 2, 2, signature summed twice), two
    // pieces that add, merge into one item with counts of 3 whose signature
    // is the three-fold sum: it verifies under the counted key sum, as
    // check 7 requires (H1). The vector's item is 254 bytes and 2 a member,
    // and 4 more with its prefix.
    let x = &v()["8"]["votes"];
    let sched = log_sched();
    let lists = Lists::of(&v()["8"]["ffgLog"]["rosters"]);
    let s = after_b1(&sched, &lists);
    let b1 = (1, b32(&v()["8"]["ffgLog"]["log"][0]["root"]));
    let at = cx(2, b1, &sched, &lists);

    let item = VoteItem::decode(&bytes(&x["itemBytes"])).unwrap();
    assert_eq!(bytes(&x["itemBytes"]).len() as u64 + ITEM_PREFIX, item_bytes(item.counts.len()));
    let piece = CommitteeAggregate::decode(&bytes(&x["pieceBytes"])).unwrap();
    let members = committees::of_slot(&s, &at, 1).unwrap().members;
    assert_eq!(usize::from(piece.committee), 0);

    let m = merge(&s, &at, &KeysSum, std::slice::from_ref(&piece), 1 << 20).unwrap();
    assert!(m.left.is_empty(), "{:?}", m.left);
    assert_eq!(m.items.len(), 1);
    let got = &m.items[0];
    assert_eq!((got.vote, got.committees, got.signature), (piece.vote, 1, piece.signature));
    assert_eq!(got.counts, piece.counts.iter().map(|&c| u16::from(c)).collect::<Vec<_>>());
    assert_eq!(m.bytes, item_bytes(members[0].len()));

    let twice = KeysSum.sum(&[&piece.signature, &piece.signature]).unwrap();
    let double = CommitteeAggregate { counts: vec![2; piece.counts.len()], signature: twice, ..piece.clone() };
    let m = merge(&s, &at, &KeysSum, &[double, piece.clone()], 1 << 20).unwrap();
    assert_eq!(m.items.len(), 1, "{:?}", m.left);
    let got = &m.items[0];
    assert_eq!(got.counts, vec![3; piece.counts.len()]);
    assert_eq!(got.signature, KeysSum.sum(&[&piece.signature, &piece.signature, &piece.signature]).unwrap());
    let counted: Vec<(&[u8; 48], u16)> =
        members[0].iter().map(|&i| (&lists.0[&20_769][i as usize].pubkey, 3)).collect();
    let digest = piece.vote.digest(&log_rules().network_id);
    assert_eq!(
        chain_exec::consensus::Bls::verify_counted(&KeysBls, &digest, &counted, &got.signature),
        chain_exec::consensus::Counted::Verifies
    );
}

/// An item as the proposer's piece: one committee, counts at most 255;
/// `None` for an item over no committee or more than one, or a count past
/// a piece's 8 bits.
fn piece_of(item: &VoteItem) -> Option<CommitteeAggregate> {
    if item.committees.count_ones() != 1 {
        return None;
    }
    let counts = item.counts.iter().map(|&c| u8::try_from(c).ok()).collect::<Option<Vec<u8>>>()?;
    let committee = item.committees.trailing_zeros() as u16;
    Some(CommitteeAggregate { vote: item.vote, committee, counts, signature: item.signature })
}

/// The proposer's pieces for refusal `name`, built from its item: the item
/// itself when it is one committee's; else the vector's piece (committee
/// 0, counts 1, 1, 1) with the refusal's change, since a signature over two
/// committees can't be cut into pieces. `None` for an item over no
/// committee, which no piece is.
fn pieces_for(name: &str, items: &[VoteItem], base: &CommitteeAggregate) -> Option<Vec<CommitteeAggregate>> {
    let item = items.last().unwrap();
    if let Some(p) = piece_of(item) {
        return Some(vec![p]);
    }
    let with = |f: &dyn Fn(&mut CommitteeAggregate)| {
        let mut p = base.clone();
        f(&mut p);
        Some(vec![p])
    };
    match name {
        "a vote for slot 0" => with(&|p| p.vote = item.vote),
        // The vote as it is; the block's slot or its state makes the refusal.
        "a vote for the block's own slot"
        | "a vote whose window has closed"
        | "a vote for a day whose settle has started" => Some(vec![base.clone()]),
        "no committee" => None,
        "a committee the slot does not have" => with(&|p| p.committee = 15 - item.committees.leading_zeros() as u16),
        "a count missing" => with(&|p| {
            p.counts.pop();
        }),
        "a covered committee with no signer" => with(&|p| p.counts = vec![0; p.counts.len()]),
        "the same vote message twice" => Some(vec![base.clone(), base.clone()]),
        "a count the signature does not cover" => with(&|p| p.counts[2] = 2),
        "a signature at infinity" => with(&|p| p.signature = item.signature),
        other => panic!("a refusal this replay doesn't know: {other}"),
    }
}

#[test]
fn the_vectors_refusals_never_reach_an_item() {
    // 8.9's 15 refusals, each a block item 8.3 refuses, as the proposer's
    // pieces (`pieces_for`): the merge never makes an item of one, and
    // leaves each out for the reason its refusal names. Checks 1 and 2 are
    // the merge's own (Window, DayClosed); a piece no committee of its slot
    // takes is NotThisSlot; the rest is the block's own check, its refusal
    // carried, or a signature that sums to none. The two items of one
    // message, as pieces, make one item, which the block takes: the merge
    // never repeats a message. An item over no committee is no piece.
    let x = &v()["8"]["votes"];
    let sched = log_sched();
    let lists = Lists::of(&v()["8"]["ffgLog"]["rosters"]);
    let s0 = after_b1(&sched, &lists);
    let b1 = (1, b32(&v()["8"]["ffgLog"]["log"][0]["root"]));
    let base = CommitteeAggregate::decode(&bytes(&x["pieceBytes"])).unwrap();
    let refusals = x["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 15);
    let mut replayed = 0;
    for r in refusals {
        let name = r["name"].as_str().unwrap();
        let items: Vec<VoteItem> =
            r["items"].as_array().unwrap().iter().map(|i| VoteItem::decode(&bytes(i)).unwrap()).collect();
        let Some(pieces) = pieces_for(name, &items, &base) else {
            assert_eq!(name, "no committee");
            continue;
        };
        let mut st = s0.copy_full();
        if name == "a vote for a day whose settle has started" {
            let k = keys::settle_cursor();
            let c = typed::get::<SettleCursorRecord, _>(&st, &k).unwrap();
            typed::put(&mut st, &k, &SettleCursorRecord { finished_day: 20_769, ..c }).unwrap();
        }
        let at = cx(n(&r["atSlot"]), b1, &sched, &lists);
        let m = merge(&st, &at, &KeysSum, &pieces, 1 << 20).unwrap();
        replayed += 1;
        if name == "the same vote message twice" {
            assert_eq!(m.items.len(), 1, "{name}: {:?}", m.left);
            let mut renewals = chain_exec::consensus::lapse::Renewals::default();
            assert!(chain_exec::consensus::votes::apply(&mut st.copy_full(), &at, &m.items, &mut renewals)
                .unwrap()
                .is_ok());
            continue;
        }
        assert!(m.items.is_empty(), "{name}: {:?}", m.items);
        let code = n(&r["refusal"]["code"]) as u16;
        let whys: Vec<Why> = m.left.iter().map(|l| l.why).collect();
        match code {
            codes::VOTE_SLOT_ZERO | codes::VOTE_WINDOW => assert_eq!(whys, [Why::Window], "{name}"),
            codes::VOTE_DAY_CLOSED => assert_eq!(whys, [Why::DayClosed], "{name}"),
            // The piece first; its message, with nothing left, after it.
            codes::VOTE_COUNTS => {
                assert_eq!(whys[0], Why::NotThisSlot, "{name}");
                assert!(whys[1..].iter().all(|w| *w == Why::NothingNew), "{name}: {whys:?}");
            }
            _ => {
                let carried = whys.iter().any(|w| matches!(w, Why::Refused(r) if r.code == code));
                assert!(carried || whys == [Why::NoSum], "{name}: {whys:?}");
            }
        }
    }
    assert_eq!(replayed, 14);
}
