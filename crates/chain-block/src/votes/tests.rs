//! The merge's tests, on the test chain (`crate::testing`): pieces signed
//! by the stand-in BLS, merged in the view `frame::with_votes_view` gives,
//! and the items checked by building and judging the block that carries
//! them, as any node judges it.

use chain_exec::consensus::committees;
use chain_exec::typed::SettleCursorRecord;
use chain_tx::codes;
use chain_tx::consensus::{ChainCheckpoint, ChainVote, CommitteeAggregate};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{Entry as SchedEntry, Schedule};
use proptest::prelude::*;

use super::*;
use crate::frame::{slot_step, with_votes_view, Applied, Verdict};
use crate::testing::*;

/// The stand-in's group law: a signature is its digest and a key sum
/// (`testing::sign`), so a sum of signatures over one digest adds their key
/// sums. A sum of 0 stands for the point at infinity.
pub(crate) struct KeyedSum;

impl SigSum for KeyedSum {
    fn sum(&self, sigs: &[&[u8; 96]]) -> Option<[u8; 96]> {
        let first = sigs.first()?;
        let mut total = 0u128;
        for s in sigs {
            if s[..32] != first[..32] || s[48..] != [0u8; 48] {
                return None;
            }
            total = total.wrapping_add(u128::from_be_bytes(s[32..48].try_into().unwrap()));
        }
        if total == 0 {
            return None;
        }
        let mut out = [0u8; 96];
        out[..32].copy_from_slice(&first[..32]);
        out[32..48].copy_from_slice(&total.to_be_bytes());
        Some(out)
    }
}

/// Slot `slot`'s committees, roster indices, on the chain as it stands.
pub(super) fn members(c: &Chain, slot: u64) -> Vec<Vec<u32>> {
    let committed = c.committed();
    let cx = c.cx(c.slot + 1, &committed);
    committees::of_slot(&c.state, &cx, slot).unwrap().members
}

pub(super) fn day_of(c: &Chain, slot: u64) -> u32 {
    (c.sched.slot_start_ms(slot).unwrap() / DAY_MS) as u32
}

/// An honest vote of `slot` for `head`: the target this chain's checkpoint
/// of its epoch, the source (0, zero), as `Chain::vote` gives it.
pub(super) fn vote_of(c: &Chain, slot: u64, head: B32) -> ChainVote {
    c.vote(slot, 0, head).vote
}

/// A piece of committee `committee` of `vote`'s slot with `counts`, signed
/// by the stand-in over the counted keys.
pub(super) fn piece(c: &Chain, vote: ChainVote, committee: u16, counts: Vec<u8>) -> CommitteeAggregate {
    let m = &members(c, vote.slot)[usize::from(committee)];
    let list = c.list(day_of(c, vote.slot));
    let counted: Vec<(&[u8; 48], u16)> =
        m.iter().zip(&counts).filter(|x| *x.1 > 0).map(|(&i, &n)| (&list[i as usize].pubkey, u16::from(n))).collect();
    CommitteeAggregate { vote, committee, counts, signature: sign(&vote.digest(&NID), &counted) }
}

/// The merge for a block at `slot` on the chain's head, with no SYSTEM
/// items.
pub(super) fn merged(c: &Chain, slot: u64, pieces: &[CommitteeAggregate], room: u64) -> Merged {
    let step = slot_step(&c.parent(), slot, &c.inputs()).unwrap();
    with_votes_view(&c.parent(), &step, &[], &c.inputs(), |view, cx| merge(view, cx, &KeyedSum, pieces, room).unwrap())
        .unwrap()
        .unwrap()
}

/// The block at `slot` carrying `items`, built and judged, or its verdict
/// when it is not valid.
pub(super) fn carried(c: &Chain, slot: u64, items: Vec<VoteItem>) -> Result<Box<Applied>, Verdict> {
    let b = c.draft(slot, Body { votes: items, ..Body::default() });
    match c.run_draft(&b) {
        Verdict::Valid(a) => Ok(a),
        other => Err(other),
    }
}

/// A chain with blocks 1 to `to`, empty, and their roots.
pub(super) fn chain_to(to: u64) -> (Chain, Vec<B32>) {
    let mut c = Chain::logs();
    let mut roots = vec![c.root];
    for slot in 1..=to {
        let b = c.build(slot, Body::default());
        c.apply(&b);
        roots.push(b.root());
    }
    (c, roots)
}

pub(super) const PLENTY: u64 = 1 << 20;

#[test]
fn the_logs_slots_have_two_committees_of_three() {
    // 8.9's logs: twelve keys make two committees of three a slot, which
    // the tests below rely on.
    let (c, _) = chain_to(1);
    let m = members(&c, 1);
    assert_eq!(m.iter().map(Vec::len).collect::<Vec<_>>(), [3, 3]);
}

#[test]
fn pieces_add_into_one_item() {
    // 8.3 "Pieces add": a proposer sums the counts and signatures of the
    // pieces it holds into one item, never dropping a signer (H1). Two
    // pieces of committee 0 that share a member and one of committee 1
    // make one item over both, counts summed member by member, signed by
    // the sum, which verifies under the counted key sum in the block.
    let (c, roots) = chain_to(1);
    let v = vote_of(&c, 1, roots[1]);
    let pieces = [piece(&c, v, 0, vec![1, 1, 0]), piece(&c, v, 0, vec![0, 1, 1]), piece(&c, v, 1, vec![1, 0, 1])];
    let m = merged(&c, 2, &pieces, PLENTY);
    assert_eq!(m.items.len(), 1, "{:?}", m.left);
    let item = &m.items[0];
    assert_eq!((item.committees, item.counts.clone()), (0b11, vec![1, 2, 1, 1, 0, 1]));
    let list = c.list(day_of(&c, 1));
    let all: Vec<u32> = members(&c, 1).concat();
    let counted: Vec<(&[u8; 48], u16)> =
        all.iter().zip(&item.counts).filter(|x| *x.1 > 0).map(|(&i, &n)| (&list[i as usize].pubkey, n)).collect();
    assert_eq!(item.signature, sign(&v.digest(&NID), &counted));
    assert_eq!(m.bytes, item_bytes(6));
    let a = carried(&c, 2, m.items).unwrap();
    assert_eq!(a.votes.first.len(), 5);
    assert!(m.left.is_empty());
}

#[test]
fn the_order_pieces_arrive_in_changes_nothing_and_a_copy_counts_once() {
    // One item a message, its pieces in one order: any arrival order gives
    // the same items. A piece the proposer holds twice is taken once, so
    // its signers' counts are not doubled.
    let (c, roots) = chain_to(1);
    let v = vote_of(&c, 1, roots[1]);
    let a = piece(&c, v, 0, vec![1, 1, 0]);
    let b = piece(&c, v, 0, vec![0, 1, 1]);
    let d = piece(&c, v, 1, vec![1, 0, 1]);
    let first = merged(&c, 2, &[a.clone(), b.clone(), d.clone()], PLENTY);
    for order in [[&d, &b, &a], [&b, &d, &a], [&a, &d, &b]] {
        let p: Vec<_> = order.iter().map(|x| (*x).clone()).collect();
        assert_eq!(merged(&c, 2, &p, PLENTY), first);
    }
    let twice = merged(&c, 2, &[a.clone(), b, d, a], PLENTY);
    assert_eq!(twice, first);
}

#[test]
fn an_item_covers_only_the_committees_that_bring_new_members() {
    // 8.3 first inclusion: a member whose bit is set adds nothing, and
    // covering a committee costs its whole member list. Block 2 carries
    // committee 1 of slot 1's message; at slot 3 the proposer holds pieces
    // of both committees of that message: its item covers committee 0
    // alone, and its signature is the sum of committee 0's pieces only,
    // which the block checks.
    let (mut c, roots) = chain_to(1);
    let item1 = c.vote(1, 1, roots[1]);
    let v = item1.vote;
    let b2 = c.build(2, Body { votes: vec![item1], ..Body::default() });
    c.apply(&b2);
    let pieces = [piece(&c, v, 0, vec![1, 1, 1]), piece(&c, v, 1, vec![1, 1, 1])];
    let m = merged(&c, 3, &pieces, PLENTY);
    assert_eq!(m.items.len(), 1);
    assert_eq!((m.items[0].committees, m.items[0].counts.len()), (0b01, 3));
    assert_eq!(m.items[0].signature, pieces[0].signature);
    let a = carried(&c, 3, m.items).unwrap();
    assert_eq!(a.votes.first.len(), 3);

    // Committee 1's piece alone brings nothing new: no item.
    let m = merged(&c, 3, std::slice::from_ref(&pieces[1]), PLENTY);
    assert!(m.items.is_empty());
    assert_eq!(m.left, [LeftOut { digest: v.digest(&NID), committee: None, why: Why::NothingNew }]);
}

#[test]
fn a_scaled_up_piece_is_the_one_left_out_at_the_16_bit_edge() {
    // 8.3's 16-bit counts: a piece is left out whole only if adding it would
    // pass 65,535 for a member, and pieces go smallest first. Three honest
    // pieces count 1 for one key each; 257 hostile pieces count 255 for
    // member 0, each with another count for member 1 so no two are equal.
    // The honest pieces go in first, then 256 hostile ones reach 65,281 for
    // member 0; the 257th, the largest, would pass 65,535 and is left out.
    // Every honest signer keeps its count, and the block takes the item.
    let (c, roots) = chain_to(1);
    let v = vote_of(&c, 1, roots[1]);
    let mut pieces =
        vec![piece(&c, v, 0, vec![1, 0, 0]), piece(&c, v, 0, vec![0, 1, 0]), piece(&c, v, 0, vec![0, 0, 1])];
    for k in 0..=255u8 {
        pieces.push(piece(&c, v, 0, vec![255, k, 0]));
    }
    pieces.push(piece(&c, v, 0, vec![255, 255, 1]));
    let m = merged(&c, 2, &pieces, PLENTY);
    let largest = Some(0u16);
    assert_eq!(m.left, [LeftOut { digest: v.digest(&NID), committee: largest, why: Why::PastCount }]);
    let item = &m.items[0];
    let member1: u32 = 1 + (0..=255u32).sum::<u32>();
    assert_eq!(item.counts, vec![1 + 256 * 255, member1 as u16, 1]);
    assert!(carried(&c, 2, m.items).is_ok());
}

#[test]
fn a_piece_outside_the_window_or_its_day_is_left_out() {
    // 8.3's check 1: slot 0, the block's own slot and later, and an epoch
    // past voteInclusionEpochs (2 on the logs' clock: a slot-1 vote, epoch
    // 0, is out at slot 4, epoch 2). Check 2 is the next test's.
    let (c, roots) = chain_to(3);
    let v1 = vote_of(&c, 1, roots[1]);
    let p1 = piece(&c, v1, 0, vec![1, 1, 1]);
    let zero = CommitteeAggregate { vote: ChainVote { slot: 0, ..v1 }, ..p1.clone() };
    let own = CommitteeAggregate { vote: ChainVote { slot: 4, ..v1 }, ..p1.clone() };
    let m = merged(&c, 4, &[p1, zero.clone(), own.clone()], PLENTY);
    assert!(m.items.is_empty());
    assert_eq!(m.left.len(), 3);
    assert!(m.left.iter().all(|l| l.why == Why::Window && l.committee.is_none()), "{:?}", m.left);
    // At slot 3 (epoch 1) the slot-1 vote is still in its window.
    let (c, roots) = chain_to(2);
    let p = piece(&c, vote_of(&c, 1, roots[1]), 0, vec![1, 1, 1]);
    assert_eq!(merged(&c, 3, &[p], PLENTY).items.len(), 1);
}

#[test]
fn a_piece_of_a_closed_day_is_left_out() {
    // 8.3's check 2: a vote of a day whose settle is under way or finished
    // gets no item. A day's settle starts once its last votes leave their
    // window (7.5), so on a running chain the window closes first; the view
    // here has day N0's settle finished, as 8.9's `votes` refusal sets it.
    let (c, roots) = chain_to(2);
    let v = vote_of(&c, 1, roots[1]);
    let p = piece(&c, v, 0, vec![1, 1, 1]);
    let step = slot_step(&c.parent(), 3, &c.inputs()).unwrap();
    let m = with_votes_view(&c.parent(), &step, &[], &c.inputs(), |view, cx| {
        let mut o = Overlay::new(view);
        let k = keys::settle_cursor();
        let cur = typed::get::<SettleCursorRecord, _>(&o, &k).unwrap();
        typed::put(&mut o, &k, &SettleCursorRecord { finished_day: N0, ..cur }).unwrap();
        merge(&o, cx, &KeyedSum, std::slice::from_ref(&p), PLENTY).unwrap()
    })
    .unwrap()
    .unwrap();
    assert!(m.items.is_empty());
    assert_eq!(m.left, [LeftOut { digest: v.digest(&NID), committee: None, why: Why::DayClosed }]);
    assert_eq!(merged(&c, 3, &[p], PLENTY).items.len(), 1);
}

#[test]
fn the_room_takes_the_best_committees_that_fit() {
    // 2.4's room: an item takes 254 bytes, 2 a member and its 4-byte
    // prefix. With room for one committee the item covers the one with the
    // more new weight a byte; with less, there is no item.
    let (c, roots) = chain_to(1);
    let v = vote_of(&c, 1, roots[1]);
    let pieces = [piece(&c, v, 0, vec![1, 1, 1]), piece(&c, v, 1, vec![1, 1, 1])];
    let list = c.list(day_of(&c, 1));
    let weight = |m: &[u32]| m.iter().map(|&i| list[i as usize].weight).sum::<u64>();
    let ms = members(&c, 1);
    let best = if weight(&ms[1]) > weight(&ms[0]) { 1 } else { 0 };
    let m = merged(&c, 2, &pieces, item_bytes(3));
    assert_eq!(m.items.len(), 1);
    assert_eq!(m.items[0].committees, 1 << best);
    assert_eq!(m.bytes, item_bytes(3));
    assert!(carried(&c, 2, m.items).is_ok());
    let m = merged(&c, 2, &pieces, item_bytes(3) - 1);
    assert!(m.items.is_empty());
    assert_eq!(m.left, [LeftOut { digest: v.digest(&NID), committee: None, why: Why::Room }]);
}

#[test]
fn votes_that_earn_their_weight_come_first() {
    // 8.3: a first-included vote earns w only when its target is this
    // chain's checkpoint and its source the justified one. At slot 3, a
    // vote of slot 1 for Checkpoint[0] with source prevJustified (0, zero)
    // earns; one of slot 2 for another target does not. Both bring new
    // members; with room for one item the one that earns goes in, and
    // with room for both it goes first.
    let (c, roots) = chain_to(2);
    let good = vote_of(&c, 1, roots[1]);
    let v2 = vote_of(&c, 2, roots[2]);
    let bad = ChainVote { target: ChainCheckpoint { root: [0xEE; 32], ..v2.target }, ..v2 };
    let pieces = [piece(&c, bad, 0, vec![1, 1, 1]), piece(&c, good, 0, vec![1, 1, 1])];
    let one = merged(&c, 3, &pieces, item_bytes(3));
    assert_eq!(one.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [good]);
    assert_eq!(one.left, [LeftOut { digest: bad.digest(&NID), committee: None, why: Why::Room }]);
    let both = merged(&c, 3, &pieces, PLENTY);
    assert_eq!(both.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [good, bad]);
    let a = carried(&c, 3, both.items).unwrap();
    assert!(a.votes.first.iter().any(|f| f.slot == 1));
    assert!(a.votes.first.iter().filter(|f| f.slot == 1).all(|f| f.w > 0));
    assert!(a.votes.first.iter().filter(|f| f.slot == 2).all(|f| f.w == 0));
}

#[test]
fn an_item_the_block_refuses_is_left_out_and_the_rest_kept() {
    // The final check is chain-exec's own `votes::apply`: a piece whose
    // signature is not over its counts (check 7, 0x2C0A) makes an item the
    // block refuses; the merge leaves that message out and keeps the other.
    let (c, roots) = chain_to(2);
    let good = vote_of(&c, 2, roots[2]);
    let other = vote_of(&c, 1, roots[1]);
    let mut forged = piece(&c, other, 0, vec![1, 1, 1]);
    forged.counts = vec![2, 1, 1];
    let m = merged(&c, 3, &[forged, piece(&c, good, 0, vec![1, 1, 1])], PLENTY);
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [good]);
    let refused = Why::Refused(Reject::field(codes::VOTE_SIGNATURE, 4, 0));
    assert_eq!(m.left, [LeftOut { digest: other.digest(&NID), committee: None, why: refused }]);
    assert!(carried(&c, 3, m.items).is_ok());
}

#[test]
fn pieces_whose_sum_is_no_signature_leave_their_message_out() {
    // Two pieces each of which verifies can sum to the point at infinity: a
    // key and its negation on one roster (8.9's fifteenth refusal). The
    // merge leaves that message out (NoSum) and keeps the rest. The
    // stand-in's sum is 0 there.
    let (c, roots) = chain_to(2);
    let good = vote_of(&c, 2, roots[2]);
    let other = vote_of(&c, 1, roots[1]);
    let a = piece(&c, other, 0, vec![1, 0, 0]);
    let k = u128::from_be_bytes(a.signature[32..48].try_into().unwrap());
    let mut neg = a.signature;
    neg[32..48].copy_from_slice(&0u128.wrapping_sub(k).to_be_bytes());
    let b = CommitteeAggregate { counts: vec![0, 1, 0], signature: neg, ..a.clone() };
    let m = merged(&c, 3, &[a, b, piece(&c, good, 0, vec![1, 1, 1])], PLENTY);
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [good]);
    assert_eq!(m.left, [LeftOut { digest: other.digest(&NID), committee: None, why: Why::NoSum }]);
    assert!(carried(&c, 3, m.items).is_ok());
}

#[test]
fn the_reserve_and_the_size_formula() {
    // 2.4: reserve = max(consensusReserveBytes, 2 x a VOTES item over the
    // slot's committees), 254 bytes and 2 a member with its 4-byte prefix,
    // the bytes the block gives it; an item's bytes with its prefix are its
    // encoding's and 4.
    let (c, roots) = chain_to(1);
    let step = slot_step(&c.parent(), 2, &c.inputs()).unwrap();
    let r =
        with_votes_view(&c.parent(), &step, &[], &c.inputs(), |view, cx| reserve(view, cx).unwrap()).unwrap().unwrap();
    let n: usize = members(&c, 2).iter().map(Vec::len).sum();
    assert_eq!(r, reserve_of(&rules(), n));
    assert_eq!(r, u64::from(rules().consensus_reserve_bytes).max(2 * (254 + 2 * n as u64 + 4)));
    // With a small consensusReserveBytes the items' term decides: two
    // items over the slot's committees, each with its prefix.
    let small = Rules { consensus_reserve_bytes: 100, ..rules() };
    assert_eq!(reserve_of(&small, 6), 2 * item_bytes(6));
    assert_eq!(reserve_of(&small, 6), 2 * (254 + 12 + 4));
    let v = vote_of(&c, 1, roots[1]);
    let m = merged(&c, 2, &[piece(&c, v, 0, vec![1, 0, 0]), piece(&c, v, 1, vec![0, 3, 0])], PLENTY);
    for item in &m.items {
        assert_eq!(item.encode().unwrap().len() as u64 + ITEM_PREFIX, item_bytes(item.counts.len()));
    }
}

// --------------------------------------------------------- properties

/// One piece of a property case: the message (slot 1 or 2, head a or b),
/// the committee, and its counts.
type Spec = (u64, bool, u16, [u8; 3]);

fn spec() -> impl Strategy<Value = Spec> {
    (1u64..=2, any::<bool>(), 0u16..2, prop::array::uniform3(0u8..=3))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    #[test]
    fn merged_items_are_valid_complete_and_order_free(specs in prop::collection::vec(spec(), 1..10), seed in any::<u64>()) {
        // (a) with room for all, every signer with a positive count in a
        // piece appears in an item; (b) the block takes the items; (c) any
        // order of the pieces gives the same items; (d) each item's bytes
        // are its encoding's and its prefix.
        let (c, roots) = chain_to(2);
        let heads = [roots[2], [0xB0; 32]];
        let pieces: Vec<CommitteeAggregate> = specs
            .iter()
            .filter(|s| s.3.iter().any(|&n| n > 0))
            .map(|&(slot, h, committee, counts)| piece(&c, vote_of(&c, slot, heads[usize::from(h)]), committee, counts.to_vec()))
            .collect();
        prop_assume!(!pieces.is_empty());
        let m = merged(&c, 3, &pieces, PLENTY);
        // (a)
        let epoch = |slot: u64| c.sched.epoch(slot).unwrap();
        let mut signed = BTreeSet::new();
        for p in &pieces {
            for (&i, &n) in members(&c, p.vote.slot)[usize::from(p.committee)].iter().zip(&p.counts) {
                if n > 0 {
                    signed.insert((epoch(p.vote.slot), i));
                }
            }
        }
        let mut carried_members = BTreeSet::new();
        for item in &m.items {
            let ms = members(&c, item.vote.slot);
            let covered: Vec<u32> = (0..ms.len()).filter(|k| item.committees >> k & 1 == 1).flat_map(|k| ms[k].clone()).collect();
            for (&i, &n) in covered.iter().zip(&item.counts) {
                if n > 0 {
                    carried_members.insert((epoch(item.vote.slot), i));
                }
            }
        }
        prop_assert_eq!(&signed, &carried_members);
        // (b)
        let a = carried(&c, 3, m.items.clone());
        prop_assert!(a.is_ok(), "{:?}", a.err());
        // (c)
        let mut shuffled = pieces.clone();
        let mut s = seed;
        for i in (1..shuffled.len()).rev() {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            shuffled.swap(i, (s >> 33) as usize % (i + 1));
        }
        prop_assert_eq!(merged(&c, 3, &shuffled, PLENTY), m.clone());
        // (d)
        for item in &m.items {
            prop_assert_eq!(item.encode().unwrap().len() as u64 + ITEM_PREFIX, item_bytes(item.counts.len()));
        }
        prop_assert_eq!(m.bytes, m.items.iter().map(|i| item_bytes(i.counts.len())).sum::<u64>());
    }
}

#[test]
fn a_member_may_reach_65_535_exactly() {
    // 8.3's 16-bit counts: 65,535 is a count, so a sum that reaches it is
    // taken. 257 pieces count 255 for member 0 (each a new count for
    // another member, so no two are equal), 65,535 in all, and an honest
    // piece counts member 2; every piece is in the item, and the block
    // takes it.
    let (c, roots) = chain_to(1);
    let v = vote_of(&c, 1, roots[1]);
    let mut pieces = vec![piece(&c, v, 0, vec![0, 0, 1])];
    for k in 0..=255u8 {
        pieces.push(piece(&c, v, 0, vec![255, k, 0]));
    }
    pieces.push(piece(&c, v, 0, vec![255, 0, 2]));
    let m = merged(&c, 2, &pieces, PLENTY);
    assert!(m.left.is_empty(), "{:?}", m.left);
    let member1: u32 = (0..=255u32).sum();
    assert_eq!(m.items[0].counts, vec![65_535, member1 as u16, 3]);
    assert!(carried(&c, 2, m.items).is_ok());
}

#[test]
fn new_weight_comes_before_new_members_and_the_source_counts() {
    // The order is new weight a byte, then new members a byte. A vote of
    // slot 1 for Checkpoint[0] with source prevJustified earns w; the same
    // vote with another source, or another target root, earns none. Each
    // of those counts three new members of committee 1, the earning one a
    // single member of committee 0. With room for one item the earning
    // one goes in: by weight, not by members, and only with its source.
    let (c, roots) = chain_to(1);
    let good = vote_of(&c, 1, roots[1]);
    let source = ChainVote { source: ChainCheckpoint { epoch: 0, root: [0x5A; 32] }, ..good };
    let target = ChainVote { target: ChainCheckpoint { root: [0xEE; 32], ..good.target }, ..good };
    for bad in [source, target] {
        let pieces = [piece(&c, good, 0, vec![1, 0, 0]), piece(&c, bad, 1, vec![1, 1, 1])];
        let one = merged(&c, 2, &pieces, item_bytes(3));
        assert_eq!(one.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [good]);
        assert_eq!(one.left, [LeftOut { digest: bad.digest(&NID), committee: None, why: Why::Room }]);
        // Both are valid: with room for both, both go in, the earning one
        // first, and only it earns.
        let both = merged(&c, 2, &pieces, PLENTY);
        assert_eq!(both.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [good, bad]);
        let a = carried(&c, 2, both.items).unwrap();
        assert_eq!(a.votes.first.iter().filter(|f| f.w > 0).count(), 1);
    }
}

#[test]
fn votes_max_items_bounds_the_items() {
    // VOTES' sectionCap (2.4): with maxItems 1, two messages that both
    // bring new members make one item, the other left out for room; the
    // block takes it.
    let mut r = rules();
    r.section_caps[usize::from(SECTION_VOTES) - 1].max_items = 1;
    let s = Schedule::new(vec![SchedEntry::new(1, r.params(), 0, T0)], NID);
    assert!(s.check().is_empty(), "{:?}", s.check());
    let mut c = Chain::new(s);
    let mut roots = vec![c.root];
    for slot in 1..=2 {
        let b = c.build(slot, Body::default());
        c.apply(&b);
        roots.push(b.root());
    }
    let (v1, v2) = (vote_of(&c, 1, roots[1]), vote_of(&c, 2, roots[2]));
    let pieces = [piece(&c, v1, 0, vec![1, 1, 1]), piece(&c, v2, 0, vec![1, 1, 1])];
    let m = merged(&c, 3, &pieces, PLENTY);
    assert_eq!(m.items.len(), 1);
    assert_eq!(m.left.len(), 1);
    assert_eq!(m.left[0].why, Why::Room);
    assert!(carried(&c, 3, m.items).is_ok());
}

/// The block's BLS with a count of its signature checks.
struct Counting<'a> {
    bls: &'a dyn chain_exec::consensus::Bls,
    checks: std::cell::Cell<usize>,
}

impl chain_exec::consensus::Bls for Counting<'_> {
    fn decodes_pubkey(&self, pubkey: &[u8; 48]) -> bool {
        self.bls.decodes_pubkey(pubkey)
    }
    fn decodes_signature(&self, sig: &[u8; 96]) -> bool {
        self.bls.decodes_signature(sig)
    }
    fn verify_pop(&self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> bool {
        self.bls.verify_pop(digest, pubkey, pop)
    }
    fn verify_counted(
        &self,
        digest: &B32,
        keys: &[(&[u8; 48], u16)],
        sig: &[u8; 96],
    ) -> chain_exec::consensus::Counted {
        self.checks.set(self.checks.get() + 1);
        self.bls.verify_counted(digest, keys, sig)
    }
    fn key_sum(&self, start: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        self.bls.key_sum(start, keys)
    }
    fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> chain_exec::consensus::Counted {
        self.checks.set(self.checks.get() + 1);
        self.bls.verify_sum(digest, sum, sig)
    }
    fn keep_roster(&self, keys: &[[u8; 48]]) {
        self.bls.keep_roster(keys)
    }
    fn keep_foreign(&self, keys: &[[u8; 48]]) {
        self.bls.keep_foreign(keys)
    }
}

/// `merged` within `bounds`, and the signature checks it made, counted on
/// the block's BLS.
fn merged_counting(c: &Chain, slot: u64, pieces: &[CommitteeAggregate], room: u64, bounds: Bounds) -> (Merged, usize) {
    let step = slot_step(&c.parent(), slot, &c.inputs()).unwrap();
    with_votes_view(&c.parent(), &step, &[], &c.inputs(), |view, cx| {
        let counting = Counting { bls: cx.bls, checks: std::cell::Cell::new(0) };
        let cx = Cx8 { bls: &counting, ..*cx };
        let m = merge_within(view, &cx, &KeyedSum, pieces, room, bounds).unwrap();
        (m, counting.checks.get())
    })
    .unwrap()
    .unwrap()
}

/// Two pieces of committee 0 of `vote`'s slot, by members 0 and 1, each
/// verifying alone and summing to the point at infinity: a key and its
/// negation (8.9's fifteenth refusal), which sign any head for nothing.
fn negation_pair(c: &Chain, vote: ChainVote) -> [CommitteeAggregate; 2] {
    let a = piece(c, vote, 0, vec![1, 0, 0]);
    let k = u128::from_be_bytes(a.signature[32..48].try_into().unwrap());
    let mut neg = a.signature;
    neg[32..48].copy_from_slice(&0u128.wrapping_sub(k).to_be_bytes());
    let b = CommitteeAggregate { counts: vec![0, 1, 0], signature: neg, ..a.clone() };
    [a, b]
}

fn whys(m: &Merged, why: Why) -> usize {
    m.left.iter().filter(|l| l.why == why).count()
}

#[test]
fn refusals_cost_one_check_each() {
    // M1: an actor can sign many messages the block refuses. A good vote
    // of slot 1 counting committee 1's three members goes first; 40 more of
    // slot 1, each for another head and counting one member of committee
    // 0 under another member's signature, are refused one by one, each
    // costing its own message only. The good item is checked once, on its
    // first round, though the fill runs 41 times: 41 signature checks in
    // all. The refused item, not the first pick, is the one dropped (V20).
    let (c, roots) = chain_to(1);
    let good = vote_of(&c, 1, roots[1]);
    let mut pieces = vec![piece(&c, good, 1, vec![1, 1, 1])];
    for i in 0..40u8 {
        let v = ChainVote { head: [i; 32], ..good };
        let mut counts = vec![0u8; 3];
        counts[usize::from(i % 3)] = 1;
        let mut by = vec![0u8; 3];
        by[usize::from((i + 1) % 3)] = 1;
        let wrong = piece(&c, v, 0, by).signature;
        pieces.push(CommitteeAggregate { signature: wrong, ..piece(&c, v, 0, counts) });
    }
    let (m, checks) = merged_counting(&c, 2, &pieces, PLENTY, Bounds::MERGE);
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [good]);
    let refused = m.left.iter().filter(|l| matches!(l.why, Why::Refused(_))).count();
    assert_eq!((refused, m.left.len()), (40, 40));
    assert_eq!(checks, 41, "the good item once, each refused item once");
    assert!(carried(&c, 2, m.items).is_ok());
}

#[test]
fn a_refusal_costs_its_own_message_only() {
    // draft A's second High: after a split of two epochs or more the
    // branches' committees differ, so a vote of the other branch passes
    // the shell, checked on its own branch, and is refused here, its
    // counts naming this branch's members. Here: a slot-1 vote whose target
    // isn't this chain's, counting committee 0's three members under
    // committee 1's keys, outranks this chain's slot-1 vote counting
    // committee 0's members 0 and 1. It is refused, and this chain's vote
    // is carried.
    let (c, roots) = chain_to(1);
    let ours = vote_of(&c, 1, roots[1]);
    let theirs = ChainVote { head: [0x77; 32], target: ChainCheckpoint { root: [0x77; 32], ..ours.target }, ..ours };
    let under = piece(&c, theirs, 1, vec![1, 1, 1]).signature;
    let other = CommitteeAggregate { signature: under, ..piece(&c, theirs, 0, vec![1, 1, 1]) };
    let m = merged(&c, 2, &[piece(&c, ours, 0, vec![1, 1, 0]), other], PLENTY);
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [ours]);
    assert_eq!(m.left.len(), 1);
    assert!(matches!(m.left[0].why, Why::Refused(_)), "{:?}", m.left);
    assert!(carried(&c, 2, m.items).is_ok());
}

#[test]
fn an_actors_unsummed_messages_cost_no_honest_vote_its_place() {
    // draft A's first H1: 40 messages of slot 1, each for another head and
    // each a key and its negation, outrank a good vote of slot 2 that counts
    // one member: two members a message against one. The first pick is
    // NoSum, which makes members 0 and 1 the actor's keys, nothing new from
    // then on: the 39 others bring nothing new. The good vote is checked
    // and carried, and so is slot 1's own vote counting member 0 with
    // member 2. Under a bound on misses (32), the good votes were never
    // reached.
    let (c, roots) = chain_to(2);
    let good = vote_of(&c, 2, roots[2]);
    // The good vote's one member is none of the actor's two keys.
    let theirs = &members(&c, 1)[0][..2];
    let (gc, gp) = members(&c, 2)
        .iter()
        .enumerate()
        .flat_map(|(ci, m)| m.iter().enumerate().map(move |(pi, &i)| (ci, pi, i)))
        .find(|x| !theirs.contains(&x.2))
        .map(|(ci, pi, _)| (ci as u16, pi))
        .unwrap();
    let mut one = vec![0u8; 3];
    one[gp] = 1;
    let shared = vote_of(&c, 1, roots[1]);
    let mut pieces = vec![piece(&c, good, gc, one), piece(&c, shared, 0, vec![1, 0, 1])];
    for i in 0..40u8 {
        pieces.extend(negation_pair(&c, ChainVote { head: [i; 32], ..shared }));
    }
    let (m, checks) = merged_counting(&c, 3, &pieces, PLENTY, Bounds::MERGE);
    assert!(m.items.iter().any(|i| i.vote == good) && m.items.iter().any(|i| i.vote == shared));
    assert_eq!(m.items.len(), 2);
    assert_eq!((whys(&m, Why::NoSum), whys(&m, Why::NothingNew), m.left.len()), (1, 39, 40));
    assert_eq!(checks, 2, "a sum that isn't a signature costs no check");
    assert!(carried(&c, 3, m.items).is_ok());
}

#[test]
fn an_actors_keys_bring_nothing_new_once_they_sum_to_nothing() {
    // draft A's Medium: each of 40 messages of slot 1 carries a key and
    // its negation in committee 0 and a piece of a third key in committee
    // 1, already included by a good vote over committee 1, so no rule on
    // messages all of whose signers are culprits ever fires. The first
    // pick sums to nothing, and the pair is nothing new from then on: the
    // other 39 messages bring nothing new, and the merge ends in two fills,
    // its result the same with a bound of two. Before, each message was a
    // NoSum and a fill of its own.
    // The actor's messages don't earn (a source not justified), so the
    // good vote ranks first whatever the keys weigh: by then the third key
    // is included, and each message's pick is the pair alone.
    let (c, roots) = chain_to(1);
    let good = vote_of(&c, 1, roots[1]);
    let mut pieces = vec![piece(&c, good, 1, vec![1, 1, 1])];
    for i in 0..40u8 {
        let v = ChainVote { head: [i; 32], source: ChainCheckpoint { epoch: 0, root: [0x5A; 32] }, ..good };
        pieces.extend(negation_pair(&c, v));
        pieces.push(piece(&c, v, 1, vec![1, 0, 0]));
    }
    let (m, checks) = merged_counting(&c, 2, &pieces, PLENTY, Bounds { checks: MAX_CHECKS, rounds: 2 });
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [good]);
    assert_eq!((whys(&m, Why::NoSum), whys(&m, Why::NothingNew), m.left.len()), (1, 39, 40));
    assert_eq!(checks, 1);
    assert!(carried(&c, 2, m.items).is_ok());
}

#[test]
fn a_sum_to_nothing_on_another_branchs_vote_blames_no_one_here() {
    // A fresh review's P1: the shell checks a piece on its target's
    // checkpoint state, on the vote's own branch, whose committees can
    // differ from this one's. This chain's slot-2 vote, its target block 2
    // (Checkpoint[1]), counts one member m. An actor with a key and its
    // negation signs a slot-1 vote whose target is not this chain's, one
    // piece at the position that holds m here in slot 1, the other at
    // another member's. This chain's vote ranks first and passes; the
    // other sums to nothing. Its positions name this branch's honest
    // members, so it costs its own message only, and this chain's vote is
    // carried. Blaming the members (culprits are per day) dropped it as
    // NothingNew, and the block carried no vote.
    let (c, roots) = chain_to(2);
    let base = vote_of(&c, 2, roots[2]);
    let ours = ChainVote { target: ChainCheckpoint { root: roots[2], ..base.target }, ..base };
    let (m1, m2) = (members(&c, 1), members(&c, 2));
    let at = |i: u32| -> Option<(u16, usize)> {
        m1.iter().enumerate().find_map(|(ci, m)| m.iter().position(|&x| x == i).map(|p| (ci as u16, p)))
    };
    // A member of a slot-2 committee that sits in slot 1's too.
    let (oc, po, (ca, qa)) = m2
        .iter()
        .enumerate()
        .find_map(|(ci, m)| (0..m.len()).find_map(|p| at(m[p]).map(|x| (ci as u16, p, x))))
        .expect("a slot-2 member in slot 1's committees");
    // Another slot-1 position for the negation.
    let (cb, qb) = (0..m1.len())
        .flat_map(|ci| (0..m1[ci].len()).map(move |q| (ci as u16, q)))
        .find(|&(ci, q)| (ci, q) != (ca, qa))
        .unwrap();
    let one = |q: usize, n: usize| (0..n).map(|j| u8::from(j == q)).collect::<Vec<u8>>();
    let ours_piece = piece(&c, ours, oc, one(po, m2[usize::from(oc)].len()));
    let theirs = ChainVote {
        head: [0x77; 32],
        target: ChainCheckpoint { root: [0x77; 32], ..vote_of(&c, 1, roots[1]).target },
        ..vote_of(&c, 1, roots[1])
    };
    let a = piece(&c, theirs, ca, one(qa, m1[usize::from(ca)].len()));
    let k = u128::from_be_bytes(a.signature[32..48].try_into().unwrap());
    let mut neg = a.signature;
    neg[32..48].copy_from_slice(&0u128.wrapping_sub(k).to_be_bytes());
    let b =
        CommitteeAggregate { committee: cb, counts: one(qb, m1[usize::from(cb)].len()), signature: neg, ..a.clone() };
    let m = merged(&c, 3, &[ours_piece, a, b], PLENTY);
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [ours]);
    assert_eq!(m.left, [LeftOut { digest: theirs.digest(&NID), committee: None, why: Why::NoSum }]);
    assert!(carried(&c, 3, m.items).is_ok());
}

#[test]
fn an_unsummed_message_is_shaped_again_without_the_actors_keys() {
    // A message whose committee 0 holds a key and its negation and whose
    // committee 1 holds one member's piece, with room for one committee:
    // committee 0 ranks first (two members) and sums to nothing; the pair
    // becomes the actor's, and the message, kept, is shaped again over
    // committee 1 alone and carried. Only the picked committee's signers
    // are culprits: committee 1's member is not.
    let (c, roots) = chain_to(1);
    let v = vote_of(&c, 1, roots[1]);
    let mut pieces = negation_pair(&c, v).to_vec();
    pieces.push(piece(&c, v, 1, vec![1, 0, 0]));
    let m = merged(&c, 2, &pieces, item_bytes(3));
    assert_eq!(m.items.len(), 1);
    assert_eq!((m.items[0].committees, m.items[0].counts.clone()), (0b10, vec![1, 0, 0]));
    assert!(m.left.is_empty(), "{:?}", m.left);
    assert!(carried(&c, 2, m.items).is_ok());
}

#[test]
fn the_rounds_are_bounded_and_a_passed_item_stands() {
    // MAX_ROUNDS bounds the fills. A good vote of slot 1 over committee 1
    // ranks first and passes; a key and its negation over committee 0's
    // members 0 and 1 rank next and sum to nothing; a vote for another
    // head counting member 2 alone ranks last. With a bound of one round
    // the merge stops at the NoSum: the good item stands and the last vote
    // is left out unchecked. With the merge's own bound the last vote is
    // checked in a second round and carried.
    let (c, roots) = chain_to(1);
    let good = vote_of(&c, 1, roots[1]);
    let low = ChainVote { head: [0x99; 32], ..good };
    let mut pieces = vec![piece(&c, good, 1, vec![1, 1, 1]), piece(&c, low, 0, vec![0, 0, 1])];
    pieces.extend(negation_pair(&c, ChainVote { head: [0x55; 32], ..good }));
    let (m, _) = merged_counting(&c, 2, &pieces, PLENTY, Bounds { checks: MAX_CHECKS, rounds: 1 });
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [good]);
    let mut left: Vec<Why> = m.left.iter().map(|l| l.why).collect();
    left.sort_by_key(|w| format!("{w:?}"));
    assert_eq!(left, [Why::NoSum, Why::Unchecked]);
    assert!(carried(&c, 2, m.items).is_ok());
    let (all, _) = merged_counting(&c, 2, &pieces, PLENTY, Bounds::MERGE);
    assert_eq!(all.items.len(), 2);
    assert_eq!(all.left.iter().map(|l| l.why).collect::<Vec<_>>(), [Why::NoSum]);
}

#[test]
fn an_item_that_passed_stands_at_the_rounds_bound_wherever_it_ranks() {
    // A fresh review's P2: a passed item ranks after the stop once the
    // actor's keys drop its rank. None of the three votes earns (their
    // source isn't justified), so the order is new members a byte, then
    // the digest, and each brings two members of one committee. A, of slot
    // 2, counts K and a2; X, of slot 1, is K's piece and its negation at
    // another member J's position; Y, of slot 1, counts two other members
    // under one's signature. Round 1: A passes, X sums to nothing and K
    // and J are the actor's. Round 2: A brings a2 alone, so Y ranks first
    // and is refused at the bound of two rounds; A, past the stop, stands.
    let (c, roots) = chain_to(2);
    let (m1, m2) = (members(&c, 1), members(&c, 2));
    let in1 = |i: u32| m1.iter().enumerate().find_map(|(ci, m)| m.iter().position(|&x| x == i).map(|p| (ci as u16, p)));
    let one = |q: usize, n: usize| (0..n).map(|j| u8::from(j == q)).collect::<Vec<u8>>();
    // A's committee holds K, which sits in slot 1's committees too, and a2.
    let (ca, pk, pa2) = m2
        .iter()
        .enumerate()
        .find_map(|(ci, m)| {
            let k = (0..m.len()).find(|&p| in1(m[p]).is_some())?;
            Some((ci as u16, k, (0..m.len()).find(|&p| p != k)?))
        })
        .unwrap();
    let (key_k, a2) = (m2[usize::from(ca)][pk], m2[usize::from(ca)][pa2]);
    let (ck, qk) = in1(key_k).unwrap();
    // J: a slot-1 member other than K and a2.
    let (cj, qj) = m1
        .iter()
        .enumerate()
        .flat_map(|(ci, m)| m.iter().enumerate().map(move |(p, &i)| (ci as u16, p, i)))
        .find(|x| x.2 != key_k && x.2 != a2)
        .map(|x| (x.0, x.1))
        .unwrap();
    let key_j = m1[usize::from(cj)][qj];
    // Y: two members of one slot-1 committee, none of K, J and a2.
    let (cy, (y0, y1)) = m1
        .iter()
        .enumerate()
        .find_map(|(ci, m)| {
            let ps: Vec<usize> = (0..m.len()).filter(|&p| ![key_k, key_j, a2].contains(&m[p])).collect();
            (ps.len() >= 2).then(|| (ci as u16, (ps[0], ps[1])))
        })
        .unwrap();
    // The votes, their heads chosen so A's digest is below X's and X's
    // below Y's.
    let src = ChainCheckpoint { epoch: 0, root: [0x5A; 32] };
    let va = ChainVote { source: src, ..vote_of(&c, 2, roots[2]) };
    let after = |slot: u64, below: &ChainVote| {
        (0..=255u8)
            .map(|h| ChainVote { head: [h; 32], source: src, ..vote_of(&c, slot, roots[slot as usize]) })
            .find(|v| v.digest(&NID) > below.digest(&NID))
            .unwrap()
    };
    let vx = after(1, &va);
    let vy = after(1, &vx);
    let mut counts_a = vec![0u8; m2[usize::from(ca)].len()];
    counts_a[pk] = 1;
    counts_a[pa2] = 1;
    let pa = piece(&c, va, ca, counts_a);
    let xa = piece(&c, vx, ck, one(qk, m1[usize::from(ck)].len()));
    let kk = u128::from_be_bytes(xa.signature[32..48].try_into().unwrap());
    let mut neg = xa.signature;
    neg[32..48].copy_from_slice(&0u128.wrapping_sub(kk).to_be_bytes());
    let xb =
        CommitteeAggregate { committee: cj, counts: one(qj, m1[usize::from(cj)].len()), signature: neg, ..xa.clone() };
    let n_y = m1[usize::from(cy)].len();
    let mut counts_y = vec![0u8; n_y];
    counts_y[y0] = 1;
    counts_y[y1] = 1;
    let wrong = piece(&c, vy, cy, one(y0, n_y)).signature;
    let py = CommitteeAggregate { signature: wrong, ..piece(&c, vy, cy, counts_y) };
    let pieces = [pa, xa, xb, py];
    let (m, _) = merged_counting(&c, 3, &pieces, PLENTY, Bounds { checks: MAX_CHECKS, rounds: 2 });
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [va]);
    let mut whys: Vec<String> = m.left.iter().map(|l| format!("{:?}", l.why)).collect();
    whys.sort();
    assert_eq!(whys.len(), 2);
    assert_eq!(whys[0], "NoSum");
    assert!(whys[1].starts_with("Refused"), "{whys:?}");
    assert!(carried(&c, 3, m.items).is_ok());
}

#[test]
fn the_checks_are_bounded() {
    // MAX_CHECKS bounds the work: with a bound of 2, three good messages
    // (slot 1's, and two of slot 2 for two heads) give the two that rank
    // first, checked, and the third left out unchecked; the block takes
    // them. With the merge's own bound all three go in.
    let (c, roots) = chain_to(2);
    let (v1, v2) = (vote_of(&c, 1, roots[1]), vote_of(&c, 2, roots[2]));
    let v3 = ChainVote { head: [0x33; 32], ..v2 };
    let pieces = [piece(&c, v1, 0, vec![1, 1, 1]), piece(&c, v2, 0, vec![1, 1, 1]), piece(&c, v3, 1, vec![1, 1, 1])];
    let (m, checks) = merged_counting(&c, 3, &pieces, PLENTY, Bounds { checks: 2, rounds: MAX_ROUNDS });
    assert_eq!((m.items.len(), checks), (2, 2));
    assert_eq!(m.left.iter().map(|l| l.why).collect::<Vec<_>>(), [Why::Unchecked]);
    assert!(carried(&c, 3, m.items).is_ok());
    let (all, checks) = merged_counting(&c, 3, &pieces, PLENTY, Bounds::MERGE);
    assert_eq!((all.items.len(), checks, all.left.len()), (3, 3, 0));
}

#[test]
fn votes_max_bytes_is_counted_down() {
    // V13: with VOTES' maxBytes 520, slot 1's vote over both committees
    // (254 + 2 x 6 bytes, prefixes not counted) leaves 254, and slot 2's
    // over one committee (260) doesn't fit: two committees in all, and the
    // block takes them.
    let mut r = rules();
    r.section_caps[usize::from(SECTION_VOTES) - 1].max_bytes = 520;
    let s = Schedule::new(vec![SchedEntry::new(1, r.params(), 0, T0)], NID);
    assert!(s.check().is_empty(), "{:?}", s.check());
    let mut c = Chain::new(s);
    let mut roots = vec![c.root];
    for slot in 1..=2 {
        let b = c.build(slot, Body::default());
        c.apply(&b);
        roots.push(b.root());
    }
    let (v1, v2) = (vote_of(&c, 1, roots[1]), vote_of(&c, 2, roots[2]));
    let pieces = [piece(&c, v1, 0, vec![1, 1, 1]), piece(&c, v1, 1, vec![1, 1, 1]), piece(&c, v2, 0, vec![1, 1, 1])];
    let m = merged(&c, 3, &pieces, PLENTY);
    let bytes: u64 = m.items.iter().map(|i| i.encode().unwrap().len() as u64).sum();
    assert!(bytes <= 520, "{bytes}");
    assert_eq!(m.items.iter().map(|i| i.committees.count_ones()).sum::<u32>(), 2);
    assert!(carried(&c, 3, m.items).is_ok());
}

#[test]
fn members_an_earlier_item_includes_are_not_new_again() {
    // V16: two messages of slot 1, for two heads, count committee 0's same
    // three members. The first item includes them; the second brings no
    // member not already included, so it is left out (NothingNew).
    let (c, roots) = chain_to(1);
    let a = vote_of(&c, 1, roots[1]);
    let b = ChainVote { head: [0xBB; 32], ..a };
    let m = merged(&c, 2, &[piece(&c, a, 0, vec![1, 1, 1]), piece(&c, b, 0, vec![1, 1, 1])], PLENTY);
    assert_eq!(m.items.len(), 1);
    assert_eq!(m.left.len(), 1);
    assert_eq!(m.left[0].why, Why::NothingNew);
    assert!(carried(&c, 2, m.items).is_ok());
}

// ------------------------------------------------- the build's work

/// `merged` as one of a build's merges, sharing `work`, and the signature
/// checks it made, counted on the block's BLS.
fn merged_with(c: &Chain, slot: u64, pieces: &[CommitteeAggregate], room: u64, work: &mut Work) -> (Merged, usize) {
    let step = slot_step(&c.parent(), slot, &c.inputs()).unwrap();
    with_votes_view(&c.parent(), &step, &[], &c.inputs(), |view, cx| {
        let counting = Counting { bls: cx.bls, checks: std::cell::Cell::new(0) };
        let cx = Cx8 { bls: &counting, ..*cx };
        let m = merge_with(view, &cx, &KeyedSum, pieces, room, work).unwrap();
        (m, counting.checks.get())
    })
    .unwrap()
    .unwrap()
}

/// draft B's one-shot merge on the same inputs.
fn merged_one_shot(c: &Chain, slot: u64, pieces: &[CommitteeAggregate], room: u64) -> Merged {
    let step = slot_step(&c.parent(), slot, &c.inputs()).unwrap();
    with_votes_view(&c.parent(), &step, &[], &c.inputs(), |view, cx| {
        super::one_shot::merge_one_shot(view, cx, &KeyedSum, pieces, room, Bounds::MERGE).unwrap()
    })
    .unwrap()
    .unwrap()
}

fn sorted_left(m: &Merged) -> Vec<String> {
    let mut l: Vec<String> = m.left.iter().map(|l| format!("{l:?}")).collect();
    l.sort();
    l
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    #[test]
    fn the_incremental_merge_is_the_one_shot_merge(
        specs in prop::collection::vec((spec(), any::<bool>()), 1..12),
        negate in any::<bool>(),
        room in prop_oneof![Just(PLENTY), 300u64..1_200],
    ) {
        // Below the bounds, with every vote's target this chain's (slot 2's
        // Checkpoint[1], block 2), the incremental merge gives draft B's
        // items in its order, the same bytes, and leaves out the same
        // messages for the same reasons: on honest pieces, on forged ones
        // the block refuses (signed over other counts), and with an actor's
        // key and its negation, whose names undo the picks that took them.
        let (c, roots) = chain_to(2);
        let ours = |slot: u64, other_head: bool| {
            let v = vote_of(&c, slot, roots[slot as usize]);
            let v = ChainVote { target: ChainCheckpoint { root: roots[2 * v.target.epoch as usize], ..v.target }, ..v };
            if other_head { ChainVote { head: [0xB0; 32], ..v } } else { v }
        };
        let mut pieces: Vec<CommitteeAggregate> = specs
            .iter()
            .filter(|(s, _)| s.3.iter().any(|&n| n > 0))
            .map(|&((slot, h, committee, counts), forged)| {
                let v = ours(slot, h);
                let p = piece(&c, v, committee, counts.to_vec());
                if forged {
                    let mut by = counts.to_vec();
                    by[0] += 1;
                    CommitteeAggregate { signature: piece(&c, v, committee, by).signature, ..p }
                } else {
                    p
                }
            })
            .collect();
        if negate {
            pieces.extend(negation_pair(&c, ChainVote { head: [0x55; 32], ..vote_of(&c, 1, roots[1]) }));
        }
        prop_assume!(!pieces.is_empty());
        let new = merged(&c, 3, &pieces, room);
        let old = merged_one_shot(&c, 3, &pieces, room);
        prop_assert_eq!(&new.items, &old.items);
        prop_assert_eq!(new.bytes, old.bytes);
        prop_assert_eq!(sorted_left(&new), sorted_left(&old));
    }
}

/// A root that numbers `i`.
fn nth(tag: u8, i: usize) -> B32 {
    let mut r = [tag; 32];
    r[24..].copy_from_slice(&(i as u64).to_be_bytes());
    r
}

/// `n` votes of slot 1 whose target isn't this chain's, the target root
/// `target(i)` and each its own source root, each a piece of committee 0
/// counting its first member under its second's signature, which the block
/// refuses here.
fn other_branch(c: &Chain, roots: &[B32], n: usize, target: impl Fn(usize) -> B32) -> Vec<CommitteeAggregate> {
    let base = vote_of(c, 1, roots[1]);
    (0..n)
        .map(|i| {
            let v = ChainVote {
                target: ChainCheckpoint { root: target(i), ..base.target },
                source: ChainCheckpoint { root: nth(0x5C, i), ..base.source },
                ..base
            };
            let wrong = piece(c, v, 0, vec![0, 1, 0]).signature;
            CommitteeAggregate { signature: wrong, ..piece(c, v, 0, vec![1, 0, 0]) }
        })
        .collect()
}

#[test]
fn a_flood_of_another_branchs_votes_costs_one_check() {
    // The review of draft C, its Medium: after a split the other branch's
    // votes, each passing the shell on that branch, are refused here. One
    // good vote, then 4,096 of the other branch's, one target and each its
    // own source. The first refused leaves its branch's other messages out
    // unchecked: two checks, two sums and three fill steps in all (the
    // good vote, the refusal, the step that finds nothing more), and the
    // good vote carried. draft B's merge ran 64 fills of 3 steps and
    // summed both picks in each, 192 steps and 128 sums: the counts that
    // break this test.
    let (c, roots) = chain_to(1);
    let good = vote_of(&c, 1, roots[1]);
    let mut pieces = vec![piece(&c, good, 1, vec![1, 1, 1])];
    pieces.extend(other_branch(&c, &roots, 4_096, |_| [0x0B; 32]));
    let mut work = Work::new();
    let (m, checks) = merged_with(&c, 2, &pieces, PLENTY, &mut work);
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [good]);
    // The merge reads MAX_MESSAGES of the 4,097, the lowest-ranked one
    // left out unread.
    let refused = m.left.iter().filter(|l| matches!(l.why, Why::Refused(_))).count();
    assert_eq!((refused, whys(&m, Why::OtherBranch), whys(&m, Why::Unchecked)), (1, 4_094, 1));
    assert_eq!((checks, work.checks(), work.sums(), work.steps()), (2, 2, 2, 3));
    assert!(carried(&c, 2, m.items).is_ok());
    // The same flood through draft B's merge: past every count above.
    super::one_shot::reset();
    let old = merged_one_shot(&c, 2, &pieces, PLENTY);
    assert_eq!(old.items, merged(&c, 2, &pieces, PLENTY).items);
    let (steps, sums) = super::one_shot::counts();
    assert!(steps >= 3 * MAX_ROUNDS && sums >= 2 * MAX_ROUNDS, "the one-shot merge: {steps} steps, {sums} sums");
}

#[test]
fn a_flood_of_another_branchs_unsummed_votes_costs_one_sum() {
    // draft D's case: an actor's key and its negation sign 64 votes of a
    // branch whose target isn't this chain's, each its own source. Each
    // sums to nothing here, which costs the message alone, so before the
    // branch's skip each cost a fill. Now the first leaves the branch's
    // other 63 out unchecked: the good vote's check and sum, one more sum,
    // three steps, and the good vote carried.
    let (c, roots) = chain_to(1);
    let good = vote_of(&c, 1, roots[1]);
    let base = vote_of(&c, 1, roots[1]);
    let mut pieces = vec![piece(&c, good, 1, vec![1, 1, 1])];
    for i in 0..64 {
        let v = ChainVote {
            target: ChainCheckpoint { root: [0x0D; 32], ..base.target },
            source: ChainCheckpoint { root: nth(0x5D, i), ..base.source },
            ..base
        };
        pieces.extend(negation_pair(&c, v));
    }
    let mut work = Work::new();
    let (m, checks) = merged_with(&c, 2, &pieces, PLENTY, &mut work);
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [good]);
    assert_eq!((whys(&m, Why::NoSum), whys(&m, Why::OtherBranch)), (1, 63));
    assert_eq!((checks, work.sums(), work.steps()), (1, 2, 3));
    assert!(carried(&c, 2, m.items).is_ok());
}

#[test]
fn a_flood_of_distinct_branches_stops_at_the_misses() {
    // 4,096 refused votes, each of its own branch, so none skips another:
    // the misses bound the work. The 64th miss stops the merge, which then
    // takes only shapes that passed: 65 checks and sums (the good vote and
    // 64 misses), 66 steps, the good vote carried, and the rest left out
    // unchecked.
    let (c, roots) = chain_to(1);
    let good = vote_of(&c, 1, roots[1]);
    let mut pieces = vec![piece(&c, good, 1, vec![1, 1, 1])];
    pieces.extend(other_branch(&c, &roots, 4_096, |i| nth(0x0E, i)));
    let mut work = Work::new();
    let (m, checks) = merged_with(&c, 2, &pieces, PLENTY, &mut work);
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [good]);
    let refused = m.left.iter().filter(|l| matches!(l.why, Why::Refused(_))).count();
    assert_eq!((refused, whys(&m, Why::Unchecked)), (MAX_ROUNDS, 4_096 - MAX_ROUNDS));
    assert_eq!((checks, work.sums(), work.steps()), (MAX_ROUNDS + 1, MAX_ROUNDS + 1, MAX_ROUNDS + 2));
    assert!(carried(&c, 2, m.items).is_ok());
}

#[test]
fn a_builds_merges_share_one_budget() {
    // 2.4: the proposer merges within the reserve, then again with the room
    // transactions leave, over the same pieces. Each shape is summed and
    // checked once in the build: a second merge with the same room checks
    // nothing. After a first merge that spent the build's checks (here a
    // budget of one), the second, with room for all, carries the item that
    // passed and checks nothing new; the rest are left out unchecked.
    let (c, roots) = chain_to(2);
    let (v1, v2) = (vote_of(&c, 1, roots[1]), vote_of(&c, 2, roots[2]));
    let v3 = ChainVote { head: [0x33; 32], ..v2 };
    let pieces = [piece(&c, v1, 0, vec![1, 1, 1]), piece(&c, v2, 0, vec![1, 1, 1]), piece(&c, v3, 1, vec![1, 1, 1])];
    let mut work = Work::new();
    let (a, n1) = merged_with(&c, 3, &pieces, PLENTY, &mut work);
    let (b, n2) = merged_with(&c, 3, &pieces, PLENTY, &mut work);
    assert_eq!((a.items.len(), n1, n2), (3, 3, 0));
    assert_eq!(a, b);
    assert_eq!((work.checks(), work.sums()), (3, 3));
    let mut work = Work::bounded(Bounds { checks: 1, rounds: MAX_ROUNDS });
    let (a, n1) = merged_with(&c, 3, &pieces, item_bytes(3), &mut work);
    assert_eq!((a.items.len(), n1), (1, 1));
    let (b, n2) = merged_with(&c, 3, &pieces, PLENTY, &mut work);
    assert_eq!((b.items.clone(), n2), (a.items.clone(), 0));
    assert_eq!(whys(&b, Why::Unchecked), 2);
    assert!(carried(&c, 3, b.items).is_ok());
}

#[test]
fn past_the_steps_a_merge_takes_only_what_passed() {
    // MAX_STEPS bounds the fill's steps in a build: once it is reached, a
    // merge takes only shapes that passed and checks nothing new. A first
    // merge passes slot 1's vote; with the build's steps then at the bound,
    // a second merge with two more votes carries that one alone.
    let (c, roots) = chain_to(2);
    let (v1, v2) = (vote_of(&c, 1, roots[1]), vote_of(&c, 2, roots[2]));
    let v3 = ChainVote { head: [0x33; 32], ..v2 };
    let first = [piece(&c, v1, 0, vec![1, 1, 1])];
    let mut work = Work::new();
    let (a, _) = merged_with(&c, 3, &first, PLENTY, &mut work);
    assert_eq!(a.items.len(), 1);
    work.steps = MAX_STEPS;
    let all = [first[0].clone(), piece(&c, v2, 0, vec![1, 1, 1]), piece(&c, v3, 1, vec![1, 1, 1])];
    let (b, checks) = merged_with(&c, 3, &all, PLENTY, &mut work);
    assert_eq!((b.items.clone(), checks), (a.items, 0));
    assert_eq!(whys(&b, Why::Unchecked), 2);
}

#[test]
fn past_the_summands_a_merge_takes_only_what_passed() {
    // MAX_SUMMANDS bounds the signatures a build sums: a pick whose sum
    // would pass it is left out unchecked, and the merge takes only shapes
    // that passed. A first merge passes slot 1's vote; with the build's
    // summands then at the bound, a second merge with two more votes
    // carries that one, whose sum is kept, and sums nothing.
    let (c, roots) = chain_to(2);
    let (v1, v2) = (vote_of(&c, 1, roots[1]), vote_of(&c, 2, roots[2]));
    let v3 = ChainVote { head: [0x33; 32], ..v2 };
    let first = [piece(&c, v1, 0, vec![1, 1, 1])];
    let mut work = Work::new();
    let (a, _) = merged_with(&c, 3, &first, PLENTY, &mut work);
    assert_eq!((a.items.len(), work.sums()), (1, 1));
    work.summands = MAX_SUMMANDS;
    let all = [first[0].clone(), piece(&c, v2, 0, vec![1, 1, 1]), piece(&c, v3, 1, vec![1, 1, 1])];
    let (b, checks) = merged_with(&c, 3, &all, PLENTY, &mut work);
    assert_eq!((b.items.clone(), checks, work.sums()), (a.items, 0, 1));
    assert_eq!(whys(&b, Why::Unchecked), 2);
}

#[test]
#[ignore = "a timing at rule values: cargo test --release -p chain-block --lib measure_ -- --ignored --nocapture"]
fn measure_the_merges_work_at_rule_values() {
    // Release timings at rule values: a slot's 9 committees of 192 members.
    // (a) The fill's worst path for a merge: 16 honest messages, each of
    // its own slot, every committee fully signed (1,728 signers); 4,080 of
    // an actor's, one committee and 2 signers of their own, weighted to
    // rank first, so each is a miss: MAX_ROUNDS misses, the 16 items, the
    // step that finds nothing. (b) A pool of 40,976 messages that bring
    // nothing new once an honest item is taken (their signers its own):
    // the merge reads MAX_MESSAGES of them, and they sleep. (c) One
    // counted check of 1,725 real keys at counts of 1, 255 and 8,160,
    // against check_cost_ns. (d) Real BLS sums, each summand decoded with
    // its subgroup check: an honest item of 18 pieces, a hostile one of 288.
    // (e) The grouping of a pool at the vote port's bound (`Pool`).
    use std::time::Instant;
    let (c, roots) = chain_to(1);
    let base = vote_of(&c, 1, roots[1]);
    let comm = |index: u16, members: Vec<u32>, signers: Vec<u32>| Comm {
        index,
        members,
        counts: vec![1; 192],
        signers,
        sigs: vec![[0; 96]],
    };
    let honest = |h: u32| {
        let comms: Vec<Comm> = (0..9u16)
            .map(|k| {
                let ms: Vec<u32> = (0..192).map(|j| 1_728 * h + 192 * u32::from(k) + j).collect();
                comm(k, ms.clone(), ms)
            })
            .collect();
        let vote = ChainVote { head: [h as u8; 32], ..base };
        Message { digest: vote.digest(&NID), vote, epoch: 1, day: 0, earns: true, ours: true, comms }
    };
    let actor = |i: u32, at: u32| {
        let k = (i % 9) as u16;
        let ms: Vec<u32> = (0..192).map(|j| if j < 2 { at + j } else { 2_000_000 + j }).collect();
        let vote = ChainVote { source: ChainCheckpoint { root: nth(0xA0, i as usize), ..base.source }, ..base };
        Message {
            digest: vote.digest(&NID),
            vote,
            epoch: 1,
            day: 0,
            earns: true,
            ours: true,
            comms: vec![comm(k, ms, vec![at, at + 1])],
        }
    };
    let fill_of = |messages: &[Message], actor_weight: u64| {
        let weights = messages
            .iter()
            .map(|m| {
                m.comms
                    .iter()
                    .map(|c| vec![if c.signers.len() == 2 { actor_weight } else { 1 }; c.signers.len()])
                    .collect()
            })
            .collect();
        Fill {
            bits: BTreeMap::from([(1u64, Vec::new())]),
            weights,
            taken: BTreeMap::new(),
            culprits: BTreeMap::new(),
            alive: vec![true; messages.len()],
            asleep: vec![false; messages.len()],
            shaped: Cell::new(0),
            room: 1 << 30,
            items_left: 16,
            bytes_left: 1 << 30,
            history: Vec::new(),
        }
    };
    // (a)
    let mut messages: Vec<Message> = (0..16).map(honest).collect();
    messages.extend((0..4_080u32).map(|i| actor(i, 1_000_000 + 2 * i)));
    let mut fill = fill_of(&messages, 1_000);
    let t = Instant::now();
    let unread = fill.read(&messages, MAX_MESSAGES);
    let (mut steps, mut misses) = (0, 0);
    loop {
        steps += 1;
        let Some(p) = fill.best(&messages) else { break };
        if p.message >= 16 {
            misses += 1;
            fill.drop(p.message);
            if misses == MAX_ROUNDS {
                (16..messages.len()).for_each(|mi| fill.drop(mi));
            }
        } else {
            fill.take(&p, &messages);
        }
    }
    let a_ms = t.elapsed().as_secs_f64() * 1e3;
    println!(
        "measure (a): {} messages, {} left unread, {steps} steps ({misses} misses, {} items) in {a_ms:.1} ms, {:.2} ms a step",
        messages.len(),
        unread.len(),
        fill.history.len(),
        a_ms / steps as f64
    );
    // (b)
    let mut messages: Vec<Message> = (0..16).map(honest).collect();
    messages.extend((0..40_960u32).map(|i| actor(i, (i % 16) * 1_728 + 2 * (i % 800))));
    let mut fill = fill_of(&messages, 0);
    let t = Instant::now();
    let unread = fill.read(&messages, MAX_MESSAGES);
    let mut steps = 0;
    while let Some(p) = {
        steps += 1;
        fill.best(&messages)
    } {
        fill.take(&p, &messages);
    }
    let b_ms = t.elapsed().as_secs_f64() * 1e3;
    let awake = (0..messages.len()).filter(|&mi| fill.alive[mi] && !fill.asleep[mi]).count();
    println!(
        "measure (b): {} messages, {} left unread, {steps} steps and {} items in {b_ms:.1} ms, {awake} awake at the end",
        messages.len(),
        unread.len(),
        fill.history.len()
    );
    // (c)
    let keys: Vec<::keys::bls::PublicKey> = (0..1_725u32)
        .map(|i| {
            let mut ikm = [9u8; 32];
            ikm[..4].copy_from_slice(&i.to_be_bytes());
            ::keys::bls::SecretKey::from_ikm(&ikm).unwrap().public_key()
        })
        .collect();
    let sk = ::keys::bls::SecretKey::from_ikm(&[7; 32]).unwrap();
    let sig = sk.sign_pop(&[1; 32], &::keys::Address([2; 20]));
    // One check first, untimed: the first in a process pays for setup.
    let _ = ::keys::bls::verify_counted(&[3; 32], &keys.iter().map(|k| (k, 1)).collect::<Vec<_>>(), &sig);
    for count in [1u16, 255, 8_160] {
        let counted: Vec<(&::keys::bls::PublicKey, u16)> = keys.iter().map(|k| (k, count)).collect();
        let t = Instant::now();
        let _ = ::keys::bls::verify_counted(&[3; 32], &counted, &sig);
        let ms = t.elapsed().as_secs_f64() * 1e3;
        let est = check_cost_ns(vec![count; 1_725].iter()) as f64 / 1e6;
        println!(
            "measure (c): a check of 1,725 keys at counts of {count}: {ms:.2} ms, estimated {est:.2} ms; {} fit the budget",
            CHECK_BUDGET_NS as f64 as u64 / (est * 1e6) as u64
        );
    }
    // (d)
    let sig = sig.to_bytes();
    let sum = |n: usize| {
        let t = Instant::now();
        let parsed: Vec<::keys::bls::Signature> =
            (0..n).map(|_| ::keys::bls::Signature::from_bytes(&sig).unwrap()).collect();
        let refs: Vec<&::keys::bls::Signature> = parsed.iter().collect();
        ::keys::bls::aggregate(&refs).unwrap();
        t.elapsed().as_secs_f64() * 1e3
    };
    let (h, x) = (sum(18), sum(288));
    println!(
        "measure (d): an honest item's sum (18 pieces) {h:.2} ms, a hostile one's (288) {x:.1} ms; MAX_SUMMANDS {} at {:.3} ms a summand is about {:.0} ms",
        MAX_SUMMANDS,
        x / 288.0,
        MAX_SUMMANDS as f64 * x / 288.0
    );
    // (e) A build's grouping of its pool at the vote port's bound, one new
    // message a key and target epoch, twice 13,796: 27,600 pieces of slot
    // 1, each its own message with one signer, on the test chain's view,
    // whose committees have 3 members.
    let pieces: Vec<CommitteeAggregate> = (0..27_600)
        .map(|i| {
            let vote = ChainVote { source: ChainCheckpoint { root: nth(0xE0, i), ..base.source }, ..base };
            CommitteeAggregate { vote, committee: 0, counts: vec![1, 0, 0], signature: [0; 96] }
        })
        .collect();
    let step = slot_step(&c.parent(), 2, &c.inputs()).unwrap();
    let times: Vec<f64> = (0..5)
        .map(|_| {
            with_votes_view(&c.parent(), &step, &[], &c.inputs(), |view, cx| {
                let t = Instant::now();
                let pool = Pool::group(view, cx, &pieces).unwrap();
                assert_eq!(pool.messages(), 27_600);
                t.elapsed().as_secs_f64() * 1e3
            })
            .unwrap()
            .unwrap()
        })
        .collect();
    println!(
        "measure (e): grouping 27,600 pieces, each its own message: {:.1} ms at best, {:.1} ms at worst of 5",
        times.iter().copied().fold(f64::MAX, f64::min),
        times.iter().copied().fold(0.0, f64::max)
    );
}

#[test]
fn an_actors_negation_undoes_every_pick_before_it() {
    // draft D's P4: A, slot 1's earning vote, counts committee 0's first
    // member alone, K, and is taken first. X, a vote for another head with
    // source root 0x5A, so it earns nothing, holds K's piece and a piece at
    // position 1 signed with K's negation. X sums to nothing, which names K
    // and position 1, and every pick is undone: A then brings nothing new,
    // and no item is carried, as draft B's merge gives. Without the undo,
    // A stays.
    let (c, roots) = chain_to(1);
    let a = vote_of(&c, 1, roots[1]);
    let x = ChainVote { head: [0x55; 32], source: ChainCheckpoint { root: [0x5A; 32], ..a.source }, ..a };
    let mut pieces = vec![piece(&c, a, 0, vec![1, 0, 0])];
    pieces.extend(negation_pair(&c, x));
    let m = merged(&c, 2, &pieces, PLENTY);
    assert!(m.items.is_empty(), "{:?}", m.items);
    assert_eq!(m.items, merged_one_shot(&c, 2, &pieces, PLENTY).items);
    assert_eq!((whys(&m, Why::NoSum), whys(&m, Why::NothingNew)), (1, 1));
}

#[test]
fn a_sleeping_message_wakes_after_an_undo() {
    // A message a step finds nothing new for sleeps until an undo. T,
    // slot 1's earning vote, counts committee 0's members K and H and is
    // taken first; D, an earning vote for another head, counts H alone, so
    // it then brings nothing new and sleeps. X, which earns nothing, sums K
    // and its negation to nothing, naming K and position 1, and every pick
    // is undone. T and D now each bring H alone, and D, whose digest is the
    // lower, ranks first: it must wake to be carried. If it slept on, T
    // would be carried.
    let (c, roots) = chain_to(1);
    let t = vote_of(&c, 1, roots[1]);
    let td = t.digest(&NID);
    let d = (0u8..=255)
        .map(|h| ChainVote { head: [h; 32], ..t })
        .find(|v| v.head != t.head && v.digest(&NID) < td)
        .expect("a head whose vote's digest is below T's");
    let x = ChainVote { head: [0x55; 32], source: ChainCheckpoint { root: [0x5A; 32], ..t.source }, ..t };
    let mut pieces = vec![piece(&c, t, 0, vec![1, 0, 1]), piece(&c, d, 0, vec![0, 0, 1])];
    pieces.extend(negation_pair(&c, x));
    let m = merged(&c, 2, &pieces, PLENTY);
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [d]);
    assert_eq!(m.items, merged_one_shot(&c, 2, &pieces, PLENTY).items);
    assert!(carried(&c, 2, m.items).is_ok());
}

#[test]
fn a_checks_estimate_grows_with_its_counts() {
    // check_cost_ns: 1.05 ms and 0.6 µs a key-sum step, a count of 8 or
    // less that many steps, a larger one its bit length less one and its
    // popcount.
    let est = |c: u16, n: usize| check_cost_ns(vec![c; n].iter());
    assert_eq!(est(1, 1), 1_050_600);
    assert_eq!(est(8, 1), 1_050_000 + 8 * 600);
    assert_eq!(est(9, 1), 1_050_000 + (3 + 2) * 600);
    assert_eq!(est(255, 1), 1_050_000 + (7 + 8) * 600);
    assert_eq!(est(8_160, 1), 1_050_000 + (12 + 8) * 600);
    assert_eq!(est(65_535, 1), 1_050_000 + (15 + 16) * 600);
    assert_eq!(check_cost_ns([0u16, 0].iter()), 1_050_000);
    // A full-slot item, 1,725 signers: about 2.1 ms at counts of 1, 21.75
    // ms at 8,160, so the 100 ms budget allows 4 such checks.
    assert_eq!(est(1, 1_725), 2_085_000);
    assert_eq!(CHECK_BUDGET_NS / est(8_160, 1_725), 4);
}

#[test]
fn a_check_of_high_counts_spends_the_budget() {
    // The budget of check time prices a check by its counts. With room for
    // two checks at counts of 1, two such votes are checked and carried;
    // when the first counts 255, it spends more, and the second, which
    // would pass the budget, is left out unchecked: past the budget the
    // merge checks nothing new.
    let (c, roots) = chain_to(2);
    let (v1, v2) = (vote_of(&c, 1, roots[1]), vote_of(&c, 2, roots[2]));
    let run = |first: Vec<u8>| {
        let mut work = Work::new();
        work.check_budget_ns = 2 * check_cost_ns([1u16, 1, 1].iter());
        let pieces = [piece(&c, v1, 0, first), piece(&c, v2, 0, vec![1, 1, 1])];
        let (m, checks) = merged_with(&c, 3, &pieces, PLENTY, &mut work);
        (m, checks, work.check_ns)
    };
    let (m, checks, spent) = run(vec![1, 1, 1]);
    assert_eq!((m.items.len(), checks, spent), (2, 2, 2 * check_cost_ns([1u16, 1, 1].iter())));
    let (m, checks, spent) = run(vec![255, 255, 255]);
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [v1]);
    assert_eq!((checks, spent), (1, check_cost_ns([255u16, 255, 255].iter())));
    assert_eq!(whys(&m, Why::Unchecked), 1);
    assert!(carried(&c, 3, m.items).is_ok());
}

#[test]
fn a_merge_reads_at_most_max_messages() {
    // A pool past MAX_MESSAGES: the merge reads the MAX_MESSAGES whose first
    // shape ranks highest, and past them only a message with a signer no
    // message read before it has. Here MAX_MESSAGES and 10 more votes of
    // slot 1, each its own source, count the same member, so the 10 bring
    // no new signer and are left out unchecked. Once the best is taken the
    // others bring nothing new and sleep, so the merge takes 2 steps.
    let (c, roots) = chain_to(1);
    let base = vote_of(&c, 1, roots[1]);
    let pieces: Vec<CommitteeAggregate> = (0..MAX_MESSAGES + 10)
        .map(|i| {
            let v = ChainVote { source: ChainCheckpoint { root: nth(0x5E, i), ..base.source }, ..base };
            piece(&c, v, 0, vec![1, 0, 0])
        })
        .collect();
    let mut work = Work::new();
    let (m, checks) = merged_with(&c, 2, &pieces, PLENTY, &mut work);
    assert_eq!((m.items.len(), checks, work.steps()), (1, 1, 2));
    assert_eq!(whys(&m, Why::Unchecked), 10);
    assert_eq!(whys(&m, Why::NothingNew), MAX_MESSAGES - 1);
    // The 10 left out are the ten last by the fill's order: the highest
    // digests, the shapes being equal.
    let mut digests: Vec<B32> = pieces.iter().map(|p| p.vote.digest(&NID)).collect();
    digests.sort();
    let unread: BTreeSet<B32> = m.left.iter().filter(|l| l.why == Why::Unchecked).map(|l| l.digest).collect();
    assert_eq!(unread, digests[MAX_MESSAGES..].iter().copied().collect());
}

#[test]
fn a_flood_past_the_read_cap_leaves_no_honest_vote_out() {
    // Probe P6 of the review of draft E: an honest late signer, slot 1's
    // earning vote counting committee 0's first member, against MAX_MESSAGES
    // valid votes of an actor's two keys, committee 1's first two members,
    // each for its own head. Each of the actor's ranks above the honest
    // vote, so the honest one is read past the cap: it has a signer no
    // message read before it has. The block carries it and one of the
    // actor's; the actor's others bring nothing new once one is taken.
    // Under the old cap the honest vote is left out unchecked.
    let (c, roots) = chain_to(1);
    let base = vote_of(&c, 1, roots[1]);
    let honest = piece(&c, base, 0, vec![1, 0, 0]);
    let mut pieces: Vec<CommitteeAggregate> =
        (0..MAX_MESSAGES).map(|i| piece(&c, ChainVote { head: nth(0x6A, i), ..base }, 1, vec![1, 1, 0])).collect();
    pieces.push(honest.clone());
    let mut work = Work::new();
    let (m, checks) = merged_with(&c, 2, &pieces, PLENTY, &mut work);
    assert_eq!(whys(&m, Why::Unchecked), 0, "{:?}", m.left.iter().find(|l| l.why == Why::Unchecked));
    assert_eq!((m.items.len(), checks), (2, 2));
    assert!(m.items.iter().any(|i| i.vote == base), "the honest vote is carried");
    assert_eq!(whys(&m, Why::NothingNew), MAX_MESSAGES - 1);
    assert!(carried(&c, 2, m.items).is_ok());
    // The honest vote alone ranks last: without the flood it is carried
    // too, beside one of the actor's.
    let (alone, _) = merged_with(&c, 2, &[pieces[0].clone(), honest], PLENTY, &mut Work::new());
    assert_eq!(alone.items.len(), 2);
}

#[test]
fn past_the_read_cap_another_branchs_messages_are_not_read() {
    // Past MAX_MESSAGES only this branch's messages are read: another
    // branch's names this branch's members by its positions, so its
    // signers say nothing about who signed here. MAX_MESSAGES votes of slot
    // 1 counting committee 1's first member, then one of another branch's
    // target counting committee 0's, ranked last: it is left out
    // unchecked, its signer new or not.
    let (c, roots) = chain_to(1);
    let base = vote_of(&c, 1, roots[1]);
    let mut pieces: Vec<CommitteeAggregate> =
        (0..MAX_MESSAGES).map(|i| piece(&c, ChainVote { head: nth(0x6B, i), ..base }, 1, vec![1, 0, 0])).collect();
    let other = ChainVote { target: ChainCheckpoint { root: [0x0B; 32], ..base.target }, ..base };
    pieces.push(piece(&c, other, 0, vec![1, 0, 0]));
    let mut work = Work::new();
    let (m, _) = merged_with(&c, 2, &pieces, PLENTY, &mut work);
    let unread: Vec<B32> = m.left.iter().filter(|l| l.why == Why::Unchecked).map(|l| l.digest).collect();
    assert_eq!(unread, [other.digest(&NID)]);
}

#[test]
fn a_merge_whose_time_is_up_keeps_what_passed() {
    // The caller's clock is a bound: at a step's start, once it says the
    // time is up, the merge checks nothing new and takes only shapes that
    // passed. Three earning votes, slot 2's over committee 0 and two of
    // slot 3, over committee 0 and, for another head, committee 1; the
    // clock is up from its second reading, the second step's: the first
    // step's item stands, the other two are left out unchecked, and the
    // block carrying the one is valid.
    let (c, roots) = chain_to(3);
    let (v2, v3) = (vote_of(&c, 2, roots[2]), vote_of(&c, 3, roots[3]));
    let pieces = [
        piece(&c, v2, 0, vec![1, 1, 1]),
        piece(&c, v3, 0, vec![1, 1, 1]),
        piece(&c, ChainVote { head: [0x3B; 32], ..v3 }, 1, vec![1, 1, 1]),
    ];
    let readings = std::rc::Rc::new(Cell::new(0usize));
    let clock = readings.clone();
    let mut work = Work::new().with_time_up(move || {
        clock.set(clock.get() + 1);
        clock.get() >= 2
    });
    let (m, checks) = merged_with(&c, 4, &pieces, PLENTY, &mut work);
    assert_eq!((m.items.len(), checks), (1, 1));
    assert_eq!(whys(&m, Why::Unchecked), 2, "{:?}", m.left);
    assert!(carried(&c, 4, m.items.clone()).is_ok());
    // A second merge of the build, its time up, carries what passed and
    // checks nothing.
    let (again, more) = merged_with(&c, 4, &pieces, PLENTY, &mut work);
    assert_eq!((again.items, more), (m.items, 0));
    // With no clock, all three are carried.
    let (all, _) = merged_with(&c, 4, &pieces, PLENTY, &mut Work::new());
    assert_eq!(all.items.len(), 3);
}

#[test]
fn a_builds_merges_share_one_grouping() {
    // A build groups its pieces once (`Pool`) and both its merges read the
    // pool: the result is each merge's on the pieces themselves, what the
    // grouping left out included.
    let (c, roots) = chain_to(2);
    let (v1, v2) = (vote_of(&c, 1, roots[1]), vote_of(&c, 2, roots[2]));
    let late = ChainVote { slot: 3, ..v2 };
    let pieces = [
        piece(&c, v1, 0, vec![1, 1, 1]),
        piece(&c, v2, 1, vec![1, 0, 1]),
        CommitteeAggregate { vote: late, ..piece(&c, v2, 0, vec![1, 0, 0]) },
    ];
    let step = slot_step(&c.parent(), 3, &c.inputs()).unwrap();
    let (a, b) = with_votes_view(&c.parent(), &step, &[], &c.inputs(), |view, cx| {
        let pool = Pool::group(view, cx, &pieces).unwrap();
        assert_eq!(pool.messages(), 2);
        let mut work = Work::new();
        let a = merge_pool(view, cx, &KeyedSum, &pool, item_bytes(3), &mut work).unwrap();
        let b = merge_pool(view, cx, &KeyedSum, &pool, PLENTY, &mut work).unwrap();
        (a, b)
    })
    .unwrap()
    .unwrap();
    let (a0, _) = merged_with(&c, 3, &pieces, item_bytes(3), &mut Work::new());
    let (b0, _) = merged_with(&c, 3, &pieces, PLENTY, &mut Work::new());
    assert_eq!((sorted_left(&a), a.items.clone()), (sorted_left(&a0), a0.items));
    assert_eq!((sorted_left(&b), b.items.clone()), (sorted_left(&b0), b0.items));
    assert_eq!(whys(&b, Why::Window), 1);
    assert_eq!(b.items.len(), 2);
}

#[test]
fn messages_with_nothing_new_sleep_from_the_start() {
    // A message with no signer new against Participation and the actor's
    // keys sleeps when the merge first reads it, and no step shapes it
    // again: a pool of 4,096 such messages behind one good vote costs the
    // good vote's two steps and one shape each, read once. Here the
    // actor's keys from a first merge's sum to nothing make them so.
    let (c, roots) = chain_to(1);
    let good = vote_of(&c, 1, roots[1]);
    let x = ChainVote { head: [0x55; 32], ..good };
    let mut pieces = vec![piece(&c, good, 1, vec![1, 1, 1])];
    pieces.extend(negation_pair(&c, x));
    let mut work = Work::new();
    let (first, _) = merged_with(&c, 2, &pieces, PLENTY, &mut work);
    assert_eq!(first.items.len(), 1);
    // 4,096 more of the actor's votes, counting its two named keys.
    for i in 0..4_096 {
        let v = ChainVote { source: ChainCheckpoint { root: nth(0x5F, i), ..good.source }, ..good };
        pieces.push(piece(&c, v, 0, vec![1, 1, 0]));
    }
    let (before, shapes) = (work.steps(), work.shapes());
    let (m, checks) = merged_with(&c, 2, &pieces, PLENTY, &mut work);
    assert_eq!(whys(&m, Why::NothingNew), 4_096);
    // Each of the 4,098 messages is shaped once when read; then the first
    // step shapes the good vote alone, and the second, after it is taken,
    // none.
    assert_eq!(work.shapes() - shapes, 4_098 + 1);
    assert_eq!((m.items, checks, work.steps() - before), (first.items, 0, 2));
}

#[test]
fn a_message_a_step_finds_nothing_new_for_sleeps() {
    // A message a step finds no shape for sleeps, and later steps don't
    // shape it again. A, an earning vote over committee 1, is taken first;
    // 100 votes for other heads counting the same members then bring
    // nothing new and sleep at the second step, which takes B, an earning
    // vote over committee 0; the third step shapes nothing. Read: 102
    // shapes; step 1: 102; step 2: 101; step 3: none. Were they shaped at
    // every step, the third would shape the 100 again.
    let (c, roots) = chain_to(1);
    let a = vote_of(&c, 1, roots[1]);
    let b = ChainVote { head: [0xB1; 32], ..a };
    let mut pieces = vec![piece(&c, a, 1, vec![1, 1, 1]), piece(&c, b, 0, vec![1, 0, 0])];
    for i in 0..100u8 {
        let v = ChainVote { head: [i; 32], source: ChainCheckpoint { root: [0x5B; 32], ..a.source }, ..a };
        pieces.push(piece(&c, v, 1, vec![1, 1, 1]));
    }
    let mut work = Work::new();
    let (m, _) = merged_with(&c, 2, &pieces, PLENTY, &mut work);
    assert_eq!(m.items.iter().map(|i| i.vote).collect::<Vec<_>>(), [a, b]);
    assert_eq!((work.steps(), work.shapes()), (3, 102 + 102 + 101));
}
