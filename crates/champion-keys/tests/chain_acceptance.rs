//! The committee's key and signatures, against the code the chain runs: a
//! key a session-key grant may enroll, and signatures that pass chain-tx's
//! keyType 2 check (ZIP-215 Ed25519 over txId), alone and in a batch.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use chain_tx::hash::tag;
use chain_tx::sig::{
    is_canonical_ed25519, is_enrollable_ed25519_key, verify_ed25519, verify_tx_signature, Ed25519Batch, Native,
    SignerKey, Verifier,
};
use champion_keys::dkg::{Finish, SeatDkg};
use champion_keys::sign::{self, KeyShare};
use champion_keys::wire::{body_cap, Kind};
use champion_keys::{Error, Seat};

/// Every check the chain makes of a keyType 2 signature over `tx_id`.
fn chain_accepts(key: &[u8; 32], tx_id: &[u8; 32], sig: &[u8; 64]) {
    assert!(is_enrollable_ed25519_key(key), "a grant may enroll the key");
    assert!(is_canonical_ed25519(sig), "S below the group order");
    verify_ed25519(key, tx_id, sig).unwrap();
    verify_tx_signature(&Native, tx_id, sig, &[], SignerKey::Ed25519(key)).unwrap();
}

#[test]
fn sixteen_seats_with_threshold_eleven_sign_what_the_chain_accepts() {
    let mut rng = common::rng(1);
    let shares = common::create(16, 11, 1);
    let key = shares[0].group_key();
    assert!(shares.iter().all(|s| s.group_key() == key), "every seat ends with the same key");
    assert!(shares.iter().all(|s| s.threshold() == 11));

    let tx_id = tag("a champion's transaction");
    let first: Vec<&KeyShare> = shares.iter().take(11).collect();
    let sig = common::sign_with(&first, &tx_id, &mut rng).unwrap();
    chain_accepts(&key, &tx_id, &sig);

    // The chain refuses it for another transaction or another key.
    let other_tx = tag("another transaction");
    assert!(verify_tx_signature(&Native, &other_tx, &sig, &[], SignerKey::Ed25519(&key)).is_err());
    let other_key = common::create(16, 11, 2)[0].group_key();
    assert!(verify_tx_signature(&Native, &tx_id, &sig, &[], SignerKey::Ed25519(&other_key)).is_err());

    // Any 11 seats sign; a batch of their signatures passes as the chain
    // checks a block's.
    let mut batch = Ed25519Batch::new();
    batch.push(key, &tx_id, sig);
    let subsets: [Vec<Seat>; 3] =
        [(5..16).collect(), (0..16).step_by(2).chain([1, 3, 5]).collect(), vec![15, 0, 7, 3, 12, 9, 1, 14, 6, 11, 2]];
    for (i, seats) in subsets.iter().enumerate() {
        let signers: Vec<&KeyShare> = shares.iter().filter(|s| seats.contains(&s.seat())).collect();
        assert_eq!(signers.len(), 11);
        let msg = tag(&format!("transaction {i}"));
        let sig = common::sign_with(&signers, &msg, &mut rng).unwrap();
        chain_accepts(&key, &msg, &sig);
        batch.push(key, &msg, sig);
    }
    assert!(batch.verify());
    assert!(Native.verify_ed25519_batch(&batch));
}

#[test]
fn ten_seats_of_sixteen_cannot_sign() {
    let mut rng = common::rng(3);
    let shares = common::create(16, 11, 3);
    let tx_id = tag("a champion's transaction");
    let ten: Vec<&KeyShare> = shares.iter().take(10).collect();
    assert_eq!(common::sign_with(&ten, &tx_id, &mut rng), Err(Error::TooFewSigners));

    // A collector that builds a package of ten anyway: every member refuses
    // to sign it.
    let mut nonces = Vec::new();
    let mut commitments = BTreeMap::new();
    for share in &ten {
        let (n, body) = sign::commit(share, &tx_id, &mut rng).unwrap();
        commitments.insert(share.seat(), body);
        nonces.push(n);
    }
    let allowed: BTreeSet<Seat> = commitments.keys().copied().collect();
    let package = sign::package(&tx_id, &commitments, 10, &allowed).unwrap();
    for (share, n) in ten.iter().zip(nonces) {
        assert_eq!(sign::sign(share, n, &package, &tx_id), Err(Error::TooFewSigners));
    }
}

#[test]
fn every_seat_sees_the_same_transcript_and_endorses_one_digest() {
    let mut rng = common::rng(4);
    let params = common::params(16, 11);
    let run = common::deal_all(&params, &mut rng);
    let mut results = Vec::new();
    for dkg in &run.dkgs {
        match common::finish(&run, dkg.seat()) {
            Finish::Done(created) => {
                assert_eq!(created.outcome.group_key, created.share.group_key());
                results.push(created.outcome);
            }
            Finish::Complain(d) => panic!("complaint {d:?}"),
        }
    }
    // Any node computes the seats' outcome from the round 1s alone, the
    // group key included.
    let outcome = champion_keys::dkg::outcome_of(&params, &run.round1).unwrap();
    assert!(results.iter().all(|r| *r == outcome));
    let (key, transcript) = (outcome.group_key, outcome.transcript);
    assert_eq!(transcript, champion_keys::dkg::transcript_hash(&params, &run.round1).unwrap());
    let digest = champion_keys::dkg::endorsement_digest(&params, &key, &transcript);
    assert_ne!(digest, [0; 32]);
}

/// The size the design draws: 128 seats, threshold 86. Rounds 2 and 3 run
/// on every core; one seat's check is also timed alone. The figures print
/// with `cargo test -- --show-output`.
#[test]
fn a_full_committee_of_128_seats_with_threshold_86() {
    let mut rng = common::rng(5);
    let params = common::params(128, 86);

    let t = Instant::now();
    let (mut dkgs, round1) = common::start_all(&params, &mut rng);
    let round1_time = t.elapsed();
    let keys: BTreeMap<Seat, champion_keys::msgkey::EncKey> =
        params.participants.iter().map(|s| (*s, champion_keys::msgkey::EncKey::generate(&mut rng))).collect();
    let holder_keys: BTreeMap<Seat, [u8; 32]> = keys.iter().map(|(s, k)| (*s, k.public())).collect();

    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).clamp(1, 32);
    let chunk = dkgs.len().div_ceil(threads);
    let t = Instant::now();
    let round2: BTreeMap<Seat, Vec<u8>> = std::thread::scope(|scope| {
        let handles: Vec<_> = dkgs
            .chunks_mut(chunk)
            .enumerate()
            .map(|(i, part)| {
                let (round1, holder_keys) = (&round1, &holder_keys);
                scope.spawn(move || {
                    let mut rng = common::rng(1000 + i as u64);
                    part.iter_mut()
                        .map(|d| (d.seat(), d.deal(round1, holder_keys, &mut rng).unwrap()))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let round2_time = t.elapsed();

    let t = Instant::now();
    let one = dkgs[0].finish(&round2, &keys[&0], &BTreeMap::new()).unwrap();
    let one_seat_check = t.elapsed();
    assert!(matches!(one, Finish::Done(_)));

    let t = Instant::now();
    let shares: Vec<KeyShare> = std::thread::scope(|scope| {
        let handles: Vec<_> = dkgs
            .chunks(chunk)
            .map(|part| {
                let (round2, keys) = (&round2, &keys);
                scope.spawn(move || {
                    part.iter()
                        .map(|d| match d.finish(round2, &keys[&d.seat()], &BTreeMap::new()).unwrap() {
                            Finish::Done(created) => created.share,
                            Finish::Complain(dealers) => panic!("seat {} complains about {dealers:?}", d.seat()),
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let check_time = t.elapsed();

    let key = shares[0].group_key();
    assert_eq!(shares.len(), 128);
    assert!(shares.iter().all(|s| s.group_key() == key));

    // The first 86 sign, the last 86 sign, 85 can't.
    let tx_id = tag("a champion's transaction, 128 seats");
    let t = Instant::now();
    let first: Vec<&KeyShare> = shares.iter().take(86).collect();
    let sig = common::sign_with(&first, &tx_id, &mut rng).unwrap();
    let signing_time = t.elapsed();
    chain_accepts(&key, &tx_id, &sig);
    let last: Vec<&KeyShare> = shares.iter().skip(42).collect();
    let sig = common::sign_with(&last, &tx_id, &mut rng).unwrap();
    chain_accepts(&key, &tx_id, &sig);
    let short: Vec<&KeyShare> = shares.iter().take(85).collect();
    assert_eq!(common::sign_with(&short, &tx_id, &mut rng), Err(Error::TooFewSigners));

    // Every message fits its kind's cap at this size: the node refuses a
    // larger one as it comes.
    let cap = |kind| body_cap(kind, 128, 86);
    assert!(round1.values().all(|b| b.len() <= cap(Kind::Round1)), "round 1");
    assert!(round2.values().all(|b| b.len() <= cap(Kind::Round2)), "round 2");
    let others: Vec<Seat> = (1..128).collect();
    assert!(dkgs[0].answer(&others).unwrap().len() <= cap(Kind::Answer), "answer");
    assert!(champion_keys::dkg::complaint_body(&others).unwrap().len() <= cap(Kind::Complaint), "complaint");
    assert_eq!(champion_keys::dkg::RESULT_LEN, cap(Kind::Result));

    let r1 = round1[&0].len();
    let r2 = round2[&0].len();
    let public = shares[0].public().to_bytes().unwrap().len();
    println!("128 seats, threshold 86, {threads} threads:");
    println!("  round 1: {round1_time:?} for all seats; {r1} bytes a seat");
    println!("  round 2: {round2_time:?} for all seats; {r2} bytes a seat");
    println!("  messages each node receives: about {} KB", (128 * (r1 + r2)) / 1000);
    println!("  check and result: {one_seat_check:?} for one seat alone; {check_time:?} for all seats");
    println!("  public part: {public} bytes");
    println!("  signing, 86 seats in one process: {signing_time:?}");
}

#[test]
fn a_seat_outside_the_participants_cannot_start() {
    let mut rng = common::rng(6);
    let mut params = common::params(16, 11);
    params.participants.retain(|s| *s != 4);
    assert!(SeatDkg::start(params.clone(), 4, &mut rng).is_err());
    assert!(SeatDkg::start(params, 5, &mut rng).is_ok());
}
