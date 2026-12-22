use chain_exec::consensus::votes as cv;
use chain_tx::consensus::CommitteeAggregate;
use chain_tx::hash::B32;

use super::super::tests::{carried, chain_to, merged, piece, vote_of, KeyedSum, PLENTY};
use super::*;
use crate::testing::*;

/// Offers each piece in turn to the sum of the first, which starts it.
fn offered(pieces: &[CommitteeAggregate]) -> (Running, Vec<Took>) {
    let mut r = Running::new(&pieces[0]).unwrap();
    let took = pieces[1..].iter().map(|p| r.add(p, &KeyedSum)).collect();
    (r, took)
}

/// Whether a piece passes 8.3's checks for a piece at a block of `slot`
/// on the chain's head (`votes::check_piece`): its signature verifies for
/// its own counts.
fn checks(c: &Chain, slot: u64, p: &CommitteeAggregate) -> bool {
    let committed = c.committed();
    let cx = c.cx(slot, &committed);
    cv::check_piece(&c.state, &cx, p).unwrap().is_ok()
}

#[test]
fn the_reviewers_attack_forwards_every_honest_signer() {
    // The P53 review's Medium 3, on committee 0 of slot 1 (members A, B
    // and C). The attacker's scaled copy of A counts 254. Before the
    // ruling it took A to 255, so later honest sums with A couldn't add,
    // and 31 more copies filled the forward bound. Now: when A's honest
    // piece came first, the copy brings no signer the sum lacks and is
    // neither added nor forwarded, and so are its 31 more copies; when the
    // copy came first, it adds A once and honest pieces still add past
    // 255 at 16 bits. Either way every honest piece that brings B or C is
    // added, the sum sent holds every honest signer, each piece sent
    // passes 8.3's checks for its own counts, and the sum's pieces merge
    // into an item the block takes.
    let (c, roots) = chain_to(1);
    let v = vote_of(&c, 1, roots[1]);
    let copy = piece(&c, v, 0, vec![254, 0, 0]);
    let (a, ab, ac) = (piece(&c, v, 0, vec![1, 0, 0]), piece(&c, v, 0, vec![1, 1, 0]), piece(&c, v, 0, vec![1, 0, 1]));

    let mut first_honest = vec![a.clone(), copy.clone()];
    first_honest.extend(std::iter::repeat_n(copy.clone(), 31));
    first_honest.extend([ab.clone(), ac.clone()]);
    let (r, took) = offered(&first_honest);
    assert!(took[..32].iter().all(|t| *t == Took::NothingNew), "{took:?}");
    assert_eq!(took[32..], [Took::Added, Took::Added]);
    assert_eq!(r.counts(), [3, 1, 1]);
    let sent = r.to_send();
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].counts.clone(), sent[0].signature), (vec![3, 1, 1], *r.signature()));
    assert!(checks(&c, 2, &sent[0]));

    let mut first_copy = vec![copy.clone(), ab.clone(), ac.clone()];
    first_copy.extend(std::iter::repeat_n(copy.clone(), 31));
    let (r, took) = offered(&first_copy);
    assert_eq!(took[..2], [Took::Added, Took::Added]);
    assert!(took[2..].iter().all(|t| *t == Took::NothingNew));
    assert_eq!(r.counts(), [256, 1, 1]);
    let sent = r.to_send();
    let counts: Vec<Vec<u8>> = sent.iter().map(|p| p.counts.clone()).collect();
    assert_eq!(counts, [vec![255, 1, 0], vec![1, 0, 1]]);
    assert!(sent.iter().all(|p| checks(&c, 2, p)));
    let m = merged(&c, 2, r.to_send(), PLENTY);
    assert_eq!(m.items[0].counts, vec![256, 1, 1]);
    assert!(carried(&c, 2, m.items).is_ok());
}

#[test]
fn a_copy_or_a_piece_of_another_sum_is_not_added() {
    // An exact copy brings no one new; a piece of another committee or
    // message is the shell's error; a first piece must count someone.
    let (c, roots) = chain_to(2);
    let v = vote_of(&c, 1, roots[1]);
    let p = piece(&c, v, 0, vec![1, 1, 0]);
    let mut r = Running::new(&p).unwrap();
    assert_eq!(r.add(&p, &KeyedSum), Took::NothingNew);
    assert_eq!(r.add(&piece(&c, v, 1, vec![1, 0, 0]), &KeyedSum), Took::Other);
    assert_eq!(r.add(&piece(&c, vote_of(&c, 2, roots[2]), 0, vec![0, 0, 1]), &KeyedSum), Took::Other);
    assert_eq!(r.to_send(), std::slice::from_ref(&p));
    assert!(Running::new(&piece(&c, v, 0, vec![0, 0, 0])).is_none());
}

/// A piece of a 300-member committee with `counts`, signed by the
/// stand-in over made-up keys: the running sum reads no roster.
fn wide(counts: &[(usize, u8)]) -> CommitteeAggregate {
    let digest: B32 = [3; 32];
    let keys: Vec<[u8; 48]> = (0..300u16).map(|i| [i as u8; 48]).collect();
    let mut c = vec![0u8; 300];
    let mut counted = Vec::new();
    for &(i, n) in counts {
        c[i] = n;
        counted.push((&keys[i], u16::from(n)));
    }
    let vote = chain_tx::consensus::ChainVote::default();
    CommitteeAggregate { vote, committee: 0, counts: c, signature: sign(&digest, &counted) }
}

#[test]
fn a_sum_keeps_at_most_32_parts_and_its_parts_add_up_to_it() {
    // Pieces that count 255 for member 0, each with a new member, each need
    // a part of their own: 32 are added, 8,160 for member 0, and the 33rd
    // is not (Full). A piece of new members alone still fits the first
    // part. The parts are 8-bit pieces whose counts add up to the sum's.
    let mut pieces = vec![wide(&[(0, 255)])];
    pieces.extend((1..=31).map(|i| wide(&[(0, 255), (i, 1)])));
    pieces.push(wide(&[(0, 255), (299, 1)]));
    pieces.push(wide(&[(298, 1), (297, 2)]));
    let (r, took) = offered(&pieces);
    assert!(took[..31].iter().all(|t| *t == Took::Added));
    assert_eq!(took[31..], [Took::Full, Took::Added]);
    assert_eq!(r.counts()[0], 32 * 255);
    let sent = r.to_send();
    assert_eq!(sent.len(), MAX_PARTS);
    assert!(sent.iter().all(|p| p.counts[0] == 255));
    assert_eq!((sent[0].counts[298], sent[0].counts[297]), (1, 2));
    let mut total = vec![0u16; 300];
    for p in sent {
        for (t, &n) in total.iter_mut().zip(&p.counts) {
            *t += u16::from(n);
        }
    }
    assert_eq!(total, r.counts());
}

#[test]
fn a_sum_that_is_no_signature_is_not_added() {
    // The stand-in's sum of 0 is the point at infinity: a piece whose key
    // sum cancels the sum's adds to no signature.
    let a = wide(&[(0, 1)]);
    let mut neg = wide(&[(1, 1)]);
    let k = u128::from_be_bytes(a.signature[32..48].try_into().unwrap());
    neg.signature[32..48].copy_from_slice(&0u128.wrapping_sub(k).to_be_bytes());
    let mut r = Running::new(&a).unwrap();
    assert_eq!(r.add(&neg, &KeyedSum), Took::NoSum);
    assert_eq!(r.counts()[..2], [1, 0]);
}
