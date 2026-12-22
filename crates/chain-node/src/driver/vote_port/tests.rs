//! The vote shell's port with a scripted check: what is held, for how long,
//! the verdicts and what fork choice gets.

use std::cell::RefCell;
use std::sync::{Arc, Mutex};

use chain_tx::codes::{Reject, PENDING_CAP};
use chain_tx::consensus::{ChainVote, CommitteeAggregate};

use super::*;
use crate::driver::vote_shell::Bad;

type Verdicts = Arc<Mutex<Vec<(Ticket, Gossip, bool)>>>;

/// The host as a stub: each verdict, and whether anything was forwarded.
struct Host(Verdicts);

impl VoteHost for Host {
    fn vote_verdict(&mut self, ticket: Ticket, verdict: Gossip, forward: Forward) {
        self.0.lock().unwrap().push((ticket, verdict, forward != Forward::Nothing));
    }
}

/// A sum that takes any signatures.
struct Sum;

impl SigSum for Sum {
    fn sum(&self, sigs: &[&[u8; 96]]) -> Option<[u8; 96]> {
        sigs.first().map(|s| **s)
    }
}

fn shell() -> (VoteShell, Verdicts) {
    shell_with(Box::new(Sum))
}

fn shell_with(sig: Box<dyn SigSum + Send>) -> (VoteShell, Verdicts) {
    let v: Verdicts = Arc::default();
    let s = VoteShell::new(Box::new(Host(v.clone())), SharedSums::new(Sums::new([7; 32])), sig);
    (s, v)
}

/// The double votes waiting for the pool: each key and its two sides.
fn doubles(s: &VoteShell) -> Vec<(B32, Side, Side)> {
    s.doubles.iter().map(|d| (d.key, d.first.clone(), d.second.clone())).collect()
}

fn piece(tag: u8) -> VotePiece {
    VotePiece { bytes: vec![tag], ticket: Some(u64::from(tag)) }
}

fn peer(i: u32) -> Peer {
    Peer::Net(format!("peer {i}"))
}

fn at(ms: u64, slot: u64) -> Now {
    Now { ms, may_sign: true, slot }
}

fn counted(tag: u8) -> Checked {
    let vote = ChainVote { slot: 4, head: [tag; 32], ..ChainVote::default() };
    let p = CommitteeAggregate { vote, committee: 0, counts: vec![1], signature: [tag; 96] };
    Checked::Counted { piece: Box::new(p), signers: vec![(0, 1)], keys: vec![[tag; 32]], roster_len: 4 }
}

/// A piece of slot 4's vote for head `head`, of committee 0, whose two
/// members are roster entries 0 and 1, keyIds `[1; 32]` and `[2; 32]`,
/// with `counts`.
fn voted(head: u8, counts: [u8; 2]) -> Checked {
    let vote = ChainVote { slot: 4, head: [head; 32], ..ChainVote::default() };
    let p = CommitteeAggregate { vote, committee: 0, counts: counts.to_vec(), signature: [head; 96] };
    let signers = vec![(0, counts[0]), (1, counts[1])];
    let keys = (1..=2u8).zip(counts).filter(|x| x.1 > 0).map(|x| [x.0; 32]).collect();
    Checked::Counted { piece: Box::new(p), signers, keys, roster_len: 4 }
}

/// What the check gives each piece's first byte, as the test sets it.
struct Script(RefCell<BTreeMap<u8, Checked>>);

impl Script {
    fn new() -> Script {
        Script(RefCell::new(BTreeMap::new()))
    }

    fn set(&self, tag: u8, c: Checked) {
        self.0.borrow_mut().insert(tag, c);
    }

    fn check(&self, bytes: &[u8]) -> Checked {
        self.0.borrow()[&bytes[0]].clone()
    }
}

#[test]
fn a_piece_for_an_unknown_root_is_held_and_counts_once_the_root_comes() {
    let (mut s, verdicts) = shell();
    let script = Script::new();
    script.set(1, Checked::Unknown { root: [9; 32] });
    let none = s.step(at(1_000, 5), vec![(peer(1), piece(1))], &mut |b| script.check(b), &|_| false);
    assert!(none.is_empty());
    assert_eq!(s.held(), 1);
    assert!(verdicts.lock().unwrap().is_empty(), "no verdict while it can still be placed");
    // The root comes within the verdict window: the piece counts, and its
    // verdict is Accept.
    script.set(1, counted(1));
    let votes = s.step(at(1_500, 5), Vec::new(), &mut |b| script.check(b), &|r| *r == [9; 32]);
    assert_eq!(votes.len(), 1);
    assert_eq!(votes[0].keys, vec![[1; 32]]);
    assert_eq!(*verdicts.lock().unwrap(), [(1, Gossip::Accept, true)]);
    assert_eq!((s.held(), s.counts.placed), (0, 1));
}

#[test]
fn a_held_piece_of_its_own_slot_counts_and_is_placed() {
    // A piece of its vote's own slot passed the check like any other: it is
    // counted, among the ahead, and a held one that passes is placed, so
    // a run whose pieces all arrive within their slots still counts them
    // (the cut gate's late start after the roster fix).
    let (mut s, _) = shell();
    let script = Script::new();
    script.set(1, Checked::Unknown { root: [9; 32] });
    s.step(at(1_000, 5), vec![(peer(1), piece(1))], &mut |b| script.check(b), &|_| false);
    assert_eq!(s.held(), 1);
    script.set(1, ahead(1, 5));
    let votes = s.step(at(1_500, 5), Vec::new(), &mut |b| script.check(b), &|r| *r == [9; 32]);
    assert!(votes.is_empty(), "its effect waits for the slot's end");
    assert_eq!((s.held(), s.counts.counted, s.counts.ahead, s.counts.placed), (0, 1, 1, 1));
    let votes = s.step(at(2_500, 6), Vec::new(), &mut |b| script.check(b), &|_| true);
    assert_eq!(votes.len(), 1, "counted from the next slot");
}

#[test]
fn past_the_verdict_window_a_held_piece_is_ignored_and_still_counts_later() {
    let (mut s, verdicts) = shell();
    let script = Script::new();
    script.set(2, Checked::Unknown { root: [9; 32] });
    s.step(at(1_000, 5), vec![(peer(1), piece(2))], &mut |b| script.check(b), &|_| false);
    s.step(at(3_000, 5), Vec::new(), &mut |b| script.check(b), &|_| false);
    assert_eq!(*verdicts.lock().unwrap(), [(2, Gossip::Ignore, false)], "Ignore at 2 s, nothing forwarded");
    assert_eq!(s.held(), 1, "still held for fork choice");
    script.set(2, counted(2));
    let votes = s.step(at(20_000, 6), Vec::new(), &mut |b| script.check(b), &|_| true);
    assert_eq!(votes.len(), 1, "it counts for fork choice");
    assert_eq!(verdicts.lock().unwrap().len(), 1, "one verdict a piece");
}

#[test]
fn a_piece_whose_slot_is_not_over_waits_for_the_next() {
    let (mut s, _) = shell();
    let script = Script::new();
    script.set(3, Checked::Early { slot: 5 });
    s.step(at(1_000, 5), vec![(peer(1), piece(3))], &mut |b| script.check(b), &|_| false);
    // Still slot 5: not checked again.
    script.set(3, counted(3));
    assert!(s.step(at(1_200, 5), Vec::new(), &mut |b| script.check(b), &|_| false).is_empty());
    assert_eq!(s.step(at(1_400, 6), Vec::new(), &mut |b| script.check(b), &|_| false).len(), 1);
}

#[test]
fn a_held_piece_goes_after_two_slots() {
    let (mut s, verdicts) = shell();
    let script = Script::new();
    script.set(4, Checked::Unknown { root: [9; 32] });
    s.step(at(1_000, 5), vec![(peer(1), piece(4))], &mut |b| script.check(b), &|_| false);
    s.step(at(1_100, 6), Vec::new(), &mut |b| script.check(b), &|_| false);
    assert_eq!(s.held(), 1);
    s.step(at(1_200, 7), Vec::new(), &mut |b| script.check(b), &|_| false);
    assert_eq!((s.held(), s.counts.expired), (0, 1));
    assert_eq!(*verdicts.lock().unwrap(), [(4, Gossip::Ignore, false)], "its verdict, if none was given");
}

#[test]
fn a_peer_holds_at_most_its_share() {
    let (mut s, verdicts) = shell();
    let script = Script::new();
    script.set(5, Checked::Unknown { root: [9; 32] });
    let pieces: Vec<(Peer, VotePiece)> = (0..=PER_PEER).map(|_| (peer(1), piece(5))).collect();
    s.step(at(1_000, 5), pieces, &mut |b| script.check(b), &|_| false);
    s.step(at(1_000, 5), vec![(peer(2), piece(5))], &mut |b| script.check(b), &|_| false);
    assert_eq!(s.held_by(), [(peer(1), PER_PEER), (peer(2), 1)].into());
    assert_eq!(s.counts.over_share, 1);
    assert_eq!(*verdicts.lock().unwrap(), [(5, Gossip::Ignore, false)], "the one past the share, at once");
}

#[test]
fn the_network_holds_at_most_max_held_and_own_pieces_still_fit() {
    let (mut s, verdicts) = shell();
    let script = Script::new();
    script.set(5, Checked::Early { slot: 5 });
    // Sixteen peers at their full share fill the cap with pieces waiting
    // for their slot; one more peer's first piece is past it.
    let peers = (MAX_HELD / PER_PEER) as u32;
    let pieces: Vec<(Peer, VotePiece)> =
        (0..peers).flat_map(|p| (0..PER_PEER).map(move |_| (peer(p), piece(5)))).collect();
    s.step(at(1_000, 5), pieces, &mut |b| script.check(b), &|_| false);
    assert_eq!(s.held(), MAX_HELD);
    s.step(at(1_100, 5), vec![(peer(peers), piece(5))], &mut |b| script.check(b), &|_| false);
    assert_eq!((s.held(), s.counts.over_cap, s.counts.over_share), (MAX_HELD, 1, 0));
    assert_eq!(*verdicts.lock().unwrap(), [(5, Gossip::Ignore, false)], "the one past the cap, at once");
    // This node's own piece waiting for its block is still held.
    let own = VotePiece { bytes: vec![5], ticket: None };
    s.step(at(1_200, 5), vec![(Peer::Own, own)], &mut |b| script.check(b), &|_| false);
    assert_eq!((s.held(), s.held_by()[&Peer::Own], s.counts.over_cap), (MAX_HELD + 1, 1, 1));
    // Once the held pieces go, the network has room again.
    s.step(at(30_000, 7), vec![(peer(peers), piece(5))], &mut |b| script.check(b), &|_| false);
    assert_eq!((s.held(), s.held_by()[&peer(peers)]), (1, 1));
}

#[test]
fn a_held_root_whose_target_state_is_out_of_reach_is_tried_once_a_slot() {
    let (mut s, _) = shell();
    let script = Script::new();
    // The engine holds the target, but slot processing can't make its
    // checkpoint state yet (a TDH day it lacks): the checker says early for
    // the current slot.
    script.set(8, Checked::Early { slot: 5 });
    let tries = std::cell::Cell::new(0);
    let mut check = |b: &[u8]| {
        tries.set(tries.get() + 1);
        script.check(b)
    };
    s.step(at(1_000, 5), vec![(peer(1), piece(8))], &mut check, &|_| true);
    for ms in [1_100, 1_200, 1_300] {
        s.step(at(ms, 5), Vec::new(), &mut check, &|_| true);
    }
    assert_eq!((tries.get(), s.held()), (1, 1), "not tried again within the slot");
    // The day comes; the next slot tries it again and it counts.
    script.set(8, counted(8));
    assert_eq!(s.step(at(1_400, 6), Vec::new(), &mut check, &|_| true).len(), 1);
    assert_eq!(tries.get(), 2);
}

#[test]
fn outside_is_ignored_and_refused_rejected_with_nothing_forwarded() {
    let (mut s, verdicts) = shell();
    let script = Script::new();
    script.set(6, Checked::Outside);
    script.set(7, Checked::Refused(Bad::Check(Reject { code: 1, detail: 0 })));
    let votes =
        s.step(at(1_000, 5), vec![(peer(1), piece(6)), (peer(1), piece(7))], &mut |b| script.check(b), &|_| false);
    assert!(votes.is_empty());
    assert_eq!(*verdicts.lock().unwrap(), [(6, Gossip::Ignore, false), (7, Gossip::Reject, false)]);
    assert_eq!((s.counts.outside, s.counts.refused, s.held()), (1, 1, 0));
}

#[test]
fn a_counted_piece_joins_the_sums_the_proposer_reads() {
    let (mut s, _) = shell();
    let script = Script::new();
    script.set(8, counted(8));
    s.step(at(1_000, 5), vec![(peer(1), piece(8))], &mut |b| script.check(b), &|_| false);
    assert_eq!(s.sums.pieces().len(), 1, "the proposer's HeldPieces");
}

/// The network's side of the voter's out, as a stub.
struct Net(Arc<Mutex<Vec<CommitteeAggregate>>>);

impl VoteOut for Net {
    fn publish(&mut self, piece: CommitteeAggregate) {
        self.0.lock().unwrap().push(piece);
    }
}

#[test]
fn own_pieces_go_to_the_network_and_count_here_too() {
    let (mut s, verdicts) = shell();
    let net = Arc::new(Mutex::new(Vec::new()));
    let mut out = s.own_out(Box::new(Net(net.clone())));
    let Checked::Counted { piece, .. } = counted(9) else { unreachable!() };
    out.publish((*piece).clone());
    assert_eq!(net.lock().unwrap().len(), 1, "published");
    // The next pass takes it first, from this node, and checks it.
    let own = s.take_own();
    assert_eq!(own.len(), 1);
    assert_eq!((own[0].0.clone(), own[0].1.ticket), (Peer::Own, None));
    assert_eq!(CommitteeAggregate::decode(&own[0].1.bytes).unwrap(), *piece);
    let votes = s.step(at(1_000, 5), own, &mut |_| counted(9), &|_| true);
    assert_eq!(votes.len(), 1, "its own fork choice counts it");
    assert_eq!(s.sums.pieces().len(), 1, "and the sums its blocks merge hold it");
    assert!(verdicts.lock().unwrap().is_empty(), "no verdict for an own piece");
    assert!(s.take_own().is_empty(), "taken once");
}

#[test]
fn pieces_naming_unknown_roots_leave_room_for_pieces_waiting_for_their_slot() {
    // Sixteen identities at their full share name roots no one has: only a
    // quarter of the cap waits on roots. An honest piece heard in its own
    // slot is still held, and counts at the next.
    let (mut s, _) = shell();
    let script = Script::new();
    script.set(5, Checked::Unknown { root: [9; 32] });
    script.set(6, Checked::Early { slot: 5 });
    let peers = (MAX_HELD / PER_PEER) as u32;
    let pieces: Vec<(Peer, VotePiece)> =
        (0..peers).flat_map(|p| (0..PER_PEER).map(move |_| (peer(p), piece(5)))).collect();
    s.step(at(1_000, 5), pieces, &mut |b| script.check(b), &|_| false);
    assert_eq!(s.held(), MAX_UNKNOWN);
    assert_eq!(s.counts.over_unknown as usize, MAX_HELD - MAX_UNKNOWN);
    s.step(at(1_100, 5), vec![(peer(peers), piece(6))], &mut |b| script.check(b), &|_| false);
    assert_eq!((s.held(), s.counts.over_cap), (MAX_UNKNOWN + 1, 0), "the honest piece held");
    script.set(6, counted(6));
    let votes = s.step(at(1_200, 6), Vec::new(), &mut |b| script.check(b), &|_| false);
    assert_eq!(votes.len(), 1, "and counted at its next slot");
}

/// The check's answer for a piece of its vote's own slot, as `counted`
/// gives it otherwise.
fn ahead(tag: u8, slot: u64) -> Checked {
    let Checked::Counted { piece, signers, keys, roster_len } = counted(tag) else { unreachable!() };
    Checked::Ahead { piece, signers, keys, roster_len, slot }
}

#[test]
fn a_piece_of_its_own_slot_is_forwarded_at_once_and_counts_from_the_next() {
    // P53 8.8: check 5 delays a vote's effect on fork choice, never its
    // forward. Two pieces of one vote with other keys are one vote.
    let (mut s, verdicts) = shell();
    let script = Script::new();
    script.set(10, ahead(10, 5));
    let votes = s.step(at(1_000, 5), vec![(peer(1), piece(10))], &mut |b| script.check(b), &|_| true);
    assert!(votes.is_empty(), "no fork choice effect in its own slot");
    assert_eq!(*verdicts.lock().unwrap(), [(10, Gossip::Accept, true)], "Accept at once, its sum forwarded");
    assert_eq!((s.held(), s.counts.counted, s.counts.ahead, s.sums.pieces().len()), (0, 1, 1, 1));
    let Checked::Counted { piece: p, signers, .. } = counted(10) else { unreachable!() };
    script.set(11, Checked::Ahead { piece: p, signers, keys: vec![[11; 32]], roster_len: 4, slot: 5 });
    assert!(s.step(at(1_900, 5), vec![(peer(2), piece(11))], &mut |b| script.check(b), &|_| true).is_empty());
    let votes = s.step(at(2_500, 6), Vec::new(), &mut |b| script.check(b), &|_| true);
    assert_eq!(votes.len(), 1, "counted from the next slot, one vote");
    assert_eq!(votes[0].keys, vec![[10; 32], [11; 32]]);
    assert_eq!(verdicts.lock().unwrap().len(), 2, "no second verdict");
}

#[test]
fn one_key_signing_many_votes_takes_one_place_and_an_honest_vote_still_counts() {
    // 8.3 check 3 fixes only the source's epoch, so one roster key can sign
    // as many valid votes for its seat as it likes, the source root aside.
    // Its first vote is forwarded and waits for its slot; the other 1,023
    // are its double votes, not forwarded, with one evidence pair. An
    // honest key's vote after them is forwarded and counts at the next
    // slot (8.8, the spec lane's ruling of 12 Nov 2026).
    let (mut s, verdicts) = shell();
    let mut check = |b: &[u8]| {
        if b == [0xFF, 0xFF] {
            return ahead(2, 5);
        }
        let Checked::Ahead { mut piece, signers, keys, roster_len, slot } = ahead(1, 5) else { unreachable!() };
        piece.vote.source.root[..2].copy_from_slice(b);
        Checked::Ahead { piece, signers, keys, roster_len, slot }
    };
    let mut pieces: Vec<(Peer, VotePiece)> = (0..1_024u16)
        .map(|i| (peer(u32::from(i)), VotePiece { bytes: i.to_be_bytes().to_vec(), ticket: Some(u64::from(i)) }))
        .collect();
    pieces.push((peer(5_000), VotePiece { bytes: vec![0xFF, 0xFF], ticket: Some(5_000) }));
    assert!(s.step(at(1_000, 5), pieces, &mut check, &|_| true).is_empty());
    let got = verdicts.lock().unwrap().clone();
    assert_eq!(got.len(), 1_025, "every piece answered");
    assert_eq!(got[0], (0, Gossip::Accept, true), "the key's first vote forwarded");
    assert!(got[1..1_024].iter().all(|v| (v.1, v.2) == (Gossip::Ignore, false)), "its double votes not forwarded");
    assert_eq!(got[1_024], (5_000, Gossip::Accept, true), "the honest vote forwarded");
    assert_eq!((s.waiting(), s.counts.repeated, s.counts.doubles), (2, 1_023, 1));
    let doubles = doubles(&s);
    assert_eq!(doubles.len(), 1, "one evidence pair a key");
    assert_eq!((doubles[0].0, doubles[0].1.vote.source.root[..2].to_vec()), ([1; 32], vec![0, 0]));
    assert_eq!(doubles[0].2.vote.source.root[..2], [0, 1]);
    let votes = s.step(at(2_000, 6), Vec::new(), &mut check, &|_| true);
    let mut keys: Vec<Vec<B32>> = votes.into_iter().map(|v| v.keys).collect();
    keys.sort();
    assert_eq!(keys, [vec![[1; 32]], vec![[2; 32]]], "both counted at the next slot, one vote a key");
}

#[test]
fn a_piece_with_a_new_key_and_a_double_vote_is_forwarded_for_the_new_key() {
    // Key 1 votes A, then a piece of vote B carries keys 1 and 2: it is
    // forwarded for key 2, fork choice gets key 2 alone, and key 1's two
    // votes are evidence. A piece of vote C by key 2 alone brings no new
    // key: Ignore, nothing forwarded, key 2's evidence. Key 2's vote B
    // again is a repeat: Accept, nothing forwarded.
    let (mut s, verdicts) = shell();
    let script = Script::new();
    script.set(1, voted(1, [1, 0]));
    script.set(2, voted(2, [1, 1]));
    script.set(3, voted(3, [0, 1]));
    script.set(4, voted(2, [0, 1]));
    let pieces: Vec<(Peer, VotePiece)> = (1..=4).map(|t| (peer(1), piece(t))).collect();
    let votes = s.step(at(30_000, 6), pieces, &mut |b| script.check(b), &|_| true);
    assert_eq!(
        *verdicts.lock().unwrap(),
        [(1, Gossip::Accept, true), (2, Gossip::Accept, true), (3, Gossip::Ignore, false), (4, Gossip::Accept, false)]
    );
    let got: Vec<(u8, Vec<B32>)> = votes.iter().map(|v| (v.vote.head[0], v.keys.clone())).collect();
    assert_eq!(got, [(1, vec![[1; 32]]), (2, vec![[2; 32]])], "fork choice gets each key's first vote");
    assert_eq!((s.counts.doubles, s.counts.repeated), (2, 2));
    let doubles = doubles(&s);
    type Pair = (B32, u8, Vec<(u32, u16)>, u8, Vec<(u32, u16)>);
    let pairs: Vec<Pair> = doubles
        .iter()
        .map(|(k, a, b)| (*k, a.vote.head[0], a.signers.clone(), b.vote.head[0], b.signers.clone()))
        .collect();
    assert_eq!(
        pairs,
        [([1; 32], 1, vec![(0, 1)], 2, vec![(0, 1), (1, 1)]), ([2; 32], 2, vec![(0, 1), (1, 1)], 3, vec![(1, 1)])],
        "each key's first vote from the sums' part, and the second piece"
    );
    assert!(doubles.iter().all(|(_, a, b)| (a.roster_len, b.roster_len, a.foreign, b.foreign) == (4, 4, 0, 0)));
}

/// A sum that can't add a signature whose first byte is 0xEE, as a sum at
/// its 32 parts turns a piece away.
struct NoEe;

impl SigSum for NoEe {
    fn sum(&self, sigs: &[&[u8; 96]]) -> Option<[u8; 96]> {
        if sigs.iter().any(|s| s[0] == 0xEE) {
            return None;
        }
        sigs.first().map(|s| **s)
    }
}

#[test]
fn a_repeat_is_offered_to_the_sums_so_a_key_they_turned_away_still_goes_out() {
    // Key 2 starts the sum of vote 1. Key 1's first piece is one the sum
    // can't take: key 1 is recorded, but nothing is forwarded. Key 1's
    // next piece of the same vote is a repeat; the sum takes it, and it is
    // forwarded.
    let (mut s, verdicts) = shell_with(Box::new(NoEe));
    let script = Script::new();
    script.set(1, voted(1, [0, 1]));
    let Checked::Counted { piece: mut p, signers, keys, roster_len } = voted(1, [1, 0]) else { unreachable!() };
    p.signature[0] = 0xEE;
    script.set(2, Checked::Counted { piece: p, signers, keys, roster_len });
    script.set(3, voted(1, [1, 0]));
    let pieces: Vec<(Peer, VotePiece)> = (1..=3).map(|t| (peer(1), piece(t))).collect();
    let votes = s.step(at(30_000, 6), pieces, &mut |b| script.check(b), &|_| true);
    assert_eq!(
        *verdicts.lock().unwrap(),
        [(1, Gossip::Accept, true), (2, Gossip::Accept, false), (3, Gossip::Accept, true)]
    );
    assert_eq!(votes.len(), 2, "key 1 counted once, from its first piece");
    assert_eq!(s.counts.repeated, 1);
}

#[test]
fn a_double_votes_item_waits_for_both_slots_and_a_not_now_is_tried_again() {
    // Key 1 votes two votes of slot 4, with other heads: the pair is due
    // once slot 4 is over. A pool's "not now" keeps it for the next slot,
    // at most EVIDENCE_TRIES slots.
    let (mut s, _) = shell();
    let script = Script::new();
    script.set(1, voted(1, [1, 0]));
    script.set(2, voted(2, [1, 0]));
    s.step(at(1_000, 4), vec![(peer(1), piece(1)), (peer(1), piece(2))], &mut |b| script.check(b), &|_| true);
    assert_eq!(s.doubles.len(), 1);
    assert!(s.due_doubles(4).is_empty(), "not in the votes' own slot");
    let not_now = || Some(Err(Refused { reject: Reject::new(PENDING_CAP), words: "" }));
    let mut tried = Vec::new();
    for slot in 5..20 {
        for d in s.due_doubles(slot) {
            tried.push(slot);
            s.pooled(d, slot, not_now());
        }
        // A pair put back is not offered again in the same slot.
        assert!(s.due_doubles(slot).is_empty(), "once a slot");
    }
    assert_eq!(tried, [5, 6, 7, 8], "EVIDENCE_TRIES slots");
    assert_eq!((s.counts.evidence, s.counts.evidence_unsent), (0, 1));
    // Taken at its second try.
    let (mut s, _) = shell();
    s.step(at(1_000, 4), vec![(peer(1), piece(1)), (peer(1), piece(2))], &mut |b| script.check(b), &|_| true);
    let d = s.due_doubles(5).pop().unwrap();
    s.pooled(d, 5, not_now());
    let d = s.due_doubles(6).pop().unwrap();
    s.pooled(d, 6, Some(Ok(Added { tx_id: [0; 32], eligible_ms: 0 })));
    assert_eq!((s.counts.evidence, s.counts.evidence_unsent, s.doubles.len()), (1, 0, 0));
    // Any other refusal is final.
    let (mut s, _) = shell();
    s.step(at(1_000, 4), vec![(peer(1), piece(1)), (peer(1), piece(2))], &mut |b| script.check(b), &|_| true);
    let d = s.due_doubles(5).pop().unwrap();
    s.pooled(d, 5, Some(Err(Refused { reject: Reject::new(chain_tx::codes::EVIDENCE_TOO_OLD), words: "" })));
    assert_eq!((s.counts.evidence_unsent, s.doubles.len()), (1, 0));
}

/// P6's shape (the VOTES merge review), slot 1's votes. The
/// honest one, `[0xFF, 0xFF]`, counts committee 0's one member, key 1, a
/// late signer alone. The actor's `i`, its bytes, count committee 1's
/// two members, keys 2 and 3, each vote with its own head: each valid,
/// and each after the first a double vote of both keys.
fn p6(b: &[u8]) -> Checked {
    if b == [0xFF, 0xFF] {
        let vote = ChainVote { slot: 1, head: [9; 32], ..ChainVote::default() };
        let p = CommitteeAggregate { vote, committee: 0, counts: vec![1], signature: [9; 96] };
        return Checked::Counted { piece: Box::new(p), signers: vec![(0, 1)], keys: vec![[1; 32]], roster_len: 8 };
    }
    let mut vote = ChainVote { slot: 1, ..ChainVote::default() };
    vote.head[..2].copy_from_slice(b);
    let p = CommitteeAggregate { vote, committee: 1, counts: vec![1, 1], signature: [2; 96] };
    Checked::Counted { piece: Box::new(p), signers: vec![(5, 1), (6, 1)], keys: vec![[2; 32], [3; 32]], roster_len: 8 }
}

#[test]
fn the_sums_the_proposer_reads_hold_no_double_vote() {
    // The merge review's P6: 4,096 valid votes of the actor's two keys, then
    // the honest late signer. The sums, the proposer's HeldPieces, hold the
    // actor's first vote and the honest one: a message whose keys all voted
    // another message of the epoch is never offered, so no flood of one
    // key's votes reaches a block's merge. Each actor key's double vote is
    // kept as kind-1 evidence instead.
    let (mut s, verdicts) = shell();
    let mut pieces: Vec<(Peer, VotePiece)> = (0..4_096u16)
        .map(|i| (peer(u32::from(i)), VotePiece { bytes: i.to_be_bytes().to_vec(), ticket: Some(u64::from(i)) }))
        .collect();
    pieces.push((peer(5_000), VotePiece { bytes: vec![0xFF, 0xFF], ticket: Some(5_000) }));
    let votes = s.step(at(30_000, 3), pieces, &mut |b| p6(b), &|_| true);
    let held: Vec<(u16, [u8; 32])> = s.sums.pieces().iter().map(|p| (p.committee, p.vote.head)).collect();
    assert_eq!(held.len(), 2, "two messages held, not {}", held.len());
    assert!(held.contains(&(1, [0; 32])) && held.contains(&(0, [9; 32])), "the actor's first and the honest vote");
    assert_eq!(s.sums.0.lock().unwrap().len(), 2);
    let forwarded: Vec<u64> = verdicts.lock().unwrap().iter().filter(|v| v.2).map(|v| v.0).collect();
    assert_eq!(forwarded, [0, 5_000]);
    assert_eq!(votes.len(), 2, "fork choice gets each key's first vote");
    let proven: Vec<B32> = doubles(&s).into_iter().map(|d| d.0).collect();
    assert_eq!(proven, [[2; 32], [3; 32]], "one evidence pair a key");
}
