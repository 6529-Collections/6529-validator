//! Members who cheat: each case is caught and the right seat named.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::hash::tag;
use champion_keys::dkg::{self, Finish};
use champion_keys::encrypt::HEAD_LEN;
use champion_keys::msgkey::MessageKey;
use champion_keys::sign::{self, KeyShare};
use champion_keys::wire::{is_equivocation, Added, Envelope, Inbox, Kind};
use champion_keys::{Error, Seat};

#[test]
fn a_bad_piece_brings_a_complaint_and_a_good_answer_settles_it() {
    let mut rng = common::rng(10);
    let params = common::params(16, 11);
    let mut run = common::deal_all(&params, &mut rng);
    // Dealer 3's piece for seat 5 arrives spoiled.
    common::spoil_piece(run.round2.get_mut(&3).unwrap(), 5);
    match common::finish(&run, 5) {
        Finish::Complain(dealers) => assert_eq!(dealers, vec![3]),
        Finish::Done(_) => panic!("seat 5 took a bad piece"),
    }
    // Seat 5 complains; dealer 3 answers with the piece in the clear.
    let complaint = dkg::complaint_body(&[3]).unwrap();
    assert_eq!(dkg::parse_complaint(&complaint).unwrap(), vec![3]);
    let answer = run.dkg(3).answer(&[5]).unwrap();
    let pieces = dkg::parse_answer(&answer).unwrap();
    let piece = pieces[&5].clone();
    // Anyone checks it against dealer 3's round-1 points: it fits, so
    // nobody is out and seat 5 uses it.
    assert!(dkg::check_answer(&run.round1[&3], 5, &piece).unwrap());
    let answers: BTreeMap<Seat, Vec<u8>> = [(3, piece)].into();
    let created = match run.dkg(5).finish(&run.round2, &run.keys[&5], &answers).unwrap() {
        Finish::Done(created) => created,
        Finish::Complain(dealers) => panic!("still complaining about {dealers:?}"),
    };
    let others = common::finish_all_but(&run, &[5]);
    assert_eq!(created.share.group_key(), others[0].group_key());

    // Seat 5 signs with the others.
    let mut signers: Vec<&KeyShare> = others.iter().take(10).collect();
    signers.push(&created.share);
    signers.sort_by_key(|s| s.seat());
    let tx_id = tag("after a complaint");
    let sig = common::sign_with(&signers, &tx_id, &mut rng).unwrap();
    chain_tx::sig::verify_ed25519(&created.share.group_key(), &tx_id, &sig).unwrap();
}

#[test]
fn a_dealer_whose_answer_does_not_fit_is_out() {
    let mut rng = common::rng(11);
    let params = common::params(16, 11);
    let mut run = common::deal_all(&params, &mut rng);
    common::spoil_piece(run.round2.get_mut(&3).unwrap(), 5);
    assert!(matches!(common::finish(&run, 5), Finish::Complain(d) if d == vec![3]));

    // Dealer 3 answers with seat 6's piece instead of seat 5's, or with
    // bytes that are no piece at all: anyone sees it does not fit.
    let wrong = dkg::parse_answer(&run.dkg(3).answer(&[6]).unwrap()).unwrap()[&6].clone();
    assert!(!dkg::check_answer(&run.round1[&3], 5, &wrong).unwrap());
    assert!(!dkg::check_answer(&run.round1[&3], 5, b"not a piece").unwrap());
    let answers: BTreeMap<Seat, Vec<u8>> = [(3, wrong)].into();
    assert!(matches!(run.dkg(5).finish(&run.round2, &run.keys[&5], &answers), Err(Error::DealerOut { dealer: 3 })));

    // The next attempt goes on without dealer 3, and its key signs.
    let next = params.without(&[3]).unwrap();
    let run = common::deal_all(&next, &mut rng);
    let shares = common::finish_all(&run);
    assert_eq!(shares.len(), 15);
    assert!(shares.iter().all(|s| s.seat() != 3));
    let signers: Vec<&KeyShare> = shares.iter().skip(4).collect();
    let tx_id = tag("without dealer 3");
    let sig = common::sign_with(&signers, &tx_id, &mut rng).unwrap();
    chain_tx::sig::verify_ed25519(&shares[0].group_key(), &tx_id, &sig).unwrap();
}

#[test]
fn a_round_2_that_breaks_the_format_counts_as_missing() {
    let mut rng = common::rng(12);
    let params = common::params(16, 11);
    let none = BTreeMap::new();
    // Dealer 3's fresh point is the identity point: anyone could open its
    // pieces.
    let mut run = common::deal_all(&params, &mut rng);
    run.round2.get_mut(&3).unwrap()[..32].copy_from_slice(&[0; 32]);
    assert!(matches!(run.dkg(5).finish(&run.round2, &run.keys[&5], &none), Err(Error::Missing { seat: 3 })));
    // Dealer 4's body is a byte short.
    let mut run = common::deal_all(&params, &mut rng);
    run.round2.get_mut(&4).unwrap().pop();
    assert!(matches!(run.dkg(5).finish(&run.round2, &run.keys[&5], &none), Err(Error::Missing { seat: 4 })));
}

/// A dealer that copies another dealer's fresh point and its proof into
/// its round 2 counts as missing: its receivers neither open its pieces
/// nor complain, so no shared point of the copied dealer's is published.
#[test]
fn a_round_2_with_a_copied_fresh_point_counts_as_missing() {
    let mut rng = common::rng(13);
    let params = common::params(16, 11);
    let none = BTreeMap::new();
    let mut run = common::deal_all(&params, &mut rng);
    let head = run.round2[&2][..HEAD_LEN - 4].to_vec();
    run.round2.get_mut(&3).unwrap()[..HEAD_LEN - 4].copy_from_slice(&head);
    for receiver in [5, 9] {
        let got = run.dkg(receiver).finish(&run.round2, &run.keys[&receiver], &none);
        assert!(matches!(got, Err(Error::Missing { seat: 3 })), "receiver {receiver}");
    }
}

#[test]
fn a_false_proof_in_round_1_names_its_seat() {
    let mut rng = common::rng(12);
    let params = common::params(16, 11);
    let (mut dkgs, round1) = common::start_all(&params, &mut rng);
    let holder_keys: BTreeMap<Seat, [u8; 32]> =
        params.participants.iter().map(|s| (*s, champion_keys::msgkey::EncKey::generate(&mut rng).public())).collect();

    // Seat 4 publishes seat 9's round 1 as its own: the proof is bound to
    // seat 9's identifier and fails for seat 4.
    let mut copied = round1.clone();
    copied.insert(4, round1[&9].clone());
    assert_eq!(dkgs[0].deal(&copied, &holder_keys, &mut rng), Err(Error::BadRound1 { seat: 4 }));

    // Bytes that do not decode name the seat too.
    let (mut dkgs2, mut junk) = common::start_all(&params, &mut rng);
    junk.insert(7, b"junk".to_vec());
    assert_eq!(dkgs2[0].deal(&junk, &holder_keys, &mut rng), Err(Error::BadRound1 { seat: 7 }));

    // A missing round 1 names the silent seat.
    let (mut dkgs3, mut missing) = common::start_all(&params, &mut rng);
    missing.remove(&11);
    assert_eq!(dkgs3[0].deal(&missing, &holder_keys, &mut rng), Err(Error::Missing { seat: 11 }));
}

#[test]
fn two_versions_of_a_round_1_message_are_signed_evidence() {
    let mut rng = common::rng(13);
    let params = common::params(16, 11);
    let holder = MessageKey::generate(&mut rng);
    // The holder of seat 2 runs round 1 twice and publishes both.
    let (_, one) = champion_keys::dkg::SeatDkg::start(params.clone(), 2, &mut rng).unwrap();
    let (_, two) = champion_keys::dkg::SeatDkg::start(params.clone(), 2, &mut rng).unwrap();
    let a = Envelope::new(params.session, Kind::Round1, 2, one, &holder).unwrap();
    let b = Envelope::new(params.session, Kind::Round1, 2, two, &holder).unwrap();
    assert!(is_equivocation(&a, &b, &holder.public()));
    let mut inbox = Inbox::new(params.session);
    assert_eq!(inbox.add(a), Added::New);
    assert_eq!(inbox.add(b), Added::Equivocation);
    assert_eq!(inbox.cheaters(), vec![2]);
    // The evidence survives the wire and still proves it.
    let (x, y) = inbox.evidence()[0];
    let x = Envelope::decode(&x.encode().unwrap()).unwrap();
    let y = Envelope::decode(&y.encode().unwrap()).unwrap();
    assert!(is_equivocation(&x, &y, &holder.public()));
}

#[test]
fn a_wrong_partial_signature_names_its_seat() {
    let mut rng = common::rng(14);
    let shares = common::create(16, 11, 14);
    let tx_id = tag("a champion's transaction");
    let signers: Vec<&KeyShare> = shares.iter().take(11).collect();
    let mut nonces = Vec::new();
    let mut commitments = BTreeMap::new();
    for share in &signers {
        let (n, body) = sign::commit(share, &tx_id, &mut rng).unwrap();
        commitments.insert(share.seat(), body);
        nonces.push(n);
    }
    let allowed: BTreeSet<Seat> = commitments.keys().copied().collect();
    let package = sign::package(&tx_id, &commitments, 11, &allowed).unwrap();
    let mut parts = BTreeMap::new();
    for (share, n) in signers.iter().zip(nonces) {
        parts.insert(share.seat(), sign::sign(share, n, &package, &tx_id).unwrap());
    }
    let public = shares[0].public();
    assert!(sign::aggregate(public, &package, &parts).is_ok());

    // Seat 2 hands in seat 3's part as its own.
    let mut wrong = parts.clone();
    wrong.insert(2, parts[&3].clone());
    assert_eq!(sign::aggregate(public, &package, &wrong), Err(Error::BadShare { seat: 2 }));
    // Or bytes that are no part at all.
    wrong.insert(2, vec![1, 2, 3]);
    assert_eq!(sign::aggregate(public, &package, &wrong), Err(Error::BadShare { seat: 2 }));

    // The round is done again without seat 2 and signs.
    let again: Vec<&KeyShare> = shares.iter().filter(|s| s.seat() != 2).take(11).collect();
    let sig = common::sign_with(&again, &tx_id, &mut rng).unwrap();
    chain_tx::sig::verify_ed25519(&shares[0].group_key(), &tx_id, &sig).unwrap();
}

#[test]
fn nonces_sign_once_and_only_their_own_message() {
    let mut rng = common::rng(15);
    let shares = common::create(16, 11, 15);
    let tx_id = tag("the message committed to");
    let other = tag("another message");
    let signers: Vec<&KeyShare> = shares.iter().take(11).collect();
    let mut nonces = Vec::new();
    let mut commitments = BTreeMap::new();
    for share in &signers {
        let (n, body) = sign::commit(share, &tx_id, &mut rng).unwrap();
        commitments.insert(share.seat(), body);
        nonces.push(n);
    }
    // A collector can't put commitments for one message in a package for
    // another.
    let allowed: BTreeSet<Seat> = commitments.keys().copied().collect();
    assert!(matches!(sign::package(&other, &commitments, 11, &allowed), Err(Error::BadCommitment { .. })));
    let package = sign::package(&tx_id, &commitments, 11, &allowed).unwrap();
    let mut nonces = nonces.into_iter();
    // Nonces made for this message don't sign another: they are spent.
    let n0 = nonces.next().unwrap();
    assert!(sign::sign(signers[0], n0, &package, &other).is_err());
    // A seat whose commitment is not in the package can't sign it.
    let outsider = &shares[15];
    let (n, _) = sign::commit(outsider, &tx_id, &mut rng).unwrap();
    assert!(sign::sign(outsider, n, &package, &tx_id).is_err());
    // A seat can't sign with another seat's nonces.
    let n1 = nonces.next().unwrap();
    assert!(sign::sign(signers[2], n1, &package, &tx_id).is_err());
}
