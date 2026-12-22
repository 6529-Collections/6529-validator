//! Helpers shared by the tests: a whole committee in one process, each seat
//! with a holder of its own.

#![allow(dead_code)]

mod chain;

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::hash::B32;
use champion_keys::decide::{Draw, Timeline};
use champion_keys::dkg::{DkgParams, Finish, SeatDkg};
use champion_keys::encrypt::{HEAD_LEN, SEALED_LEN};
use champion_keys::lists::{self, ListBody, ListRecords, Step, Taken, Turns};
use champion_keys::msgkey::EncKey;
use champion_keys::schedule;
use champion_keys::seats::{self, DrawInput, RosterEntry};
use champion_keys::service::{ChainClock, Committee, DrawFacts, RosterBls};
use champion_keys::sign::{self, KeyShare};
use champion_keys::wire::{body_cap, Envelope, Kind};
use champion_keys::{Error, Seat, Session, MAX_SEATS};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

#[allow(unused_imports)]
pub use chain::{Chain, Endorsed};

pub fn session() -> Session {
    Session { network_id: [0x65; 32], champion_id: [0x29; 32], term: 1, attempt: 0 }
}

pub fn params(seats: u16, threshold: u16) -> DkgParams {
    DkgParams {
        session: session(),
        roster_day: 20_430,
        seat_table: [7; 32],
        first_list: [8; 32],
        seats,
        participants: (0..seats).collect(),
        threshold,
        // Every seat takes part here; the floor need only clear the
        // threshold.
        floor: (threshold + 1).min(seats),
    }
}

/// Seeded randomness, so a failure can be run again exactly.
pub fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

/// A key creation after round 2: every seat's state, its holder's
/// encryption key and the published bodies.
pub struct Run {
    pub dkgs: Vec<SeatDkg>,
    pub keys: BTreeMap<Seat, EncKey>,
    pub round1: BTreeMap<Seat, Vec<u8>>,
    pub round2: BTreeMap<Seat, Vec<u8>>,
}

impl Run {
    pub fn dkg(&self, seat: Seat) -> &SeatDkg {
        self.dkgs.iter().find(|d| d.seat() == seat).expect("a participant")
    }

    pub fn holder_keys(&self) -> BTreeMap<Seat, [u8; 32]> {
        self.keys.iter().map(|(s, k)| (*s, k.public())).collect()
    }
}

/// Round 1 for every participant.
pub fn start_all(params: &DkgParams, rng: &mut ChaCha20Rng) -> (Vec<SeatDkg>, BTreeMap<Seat, Vec<u8>>) {
    let mut dkgs = Vec::new();
    let mut round1 = BTreeMap::new();
    for &s in &params.participants {
        let (dkg, body) = SeatDkg::start(params.clone(), s, rng).unwrap();
        round1.insert(s, body);
        dkgs.push(dkg);
    }
    (dkgs, round1)
}

/// Rounds 1 and 2 for every participant.
pub fn deal_all(params: &DkgParams, rng: &mut ChaCha20Rng) -> Run {
    let (mut dkgs, round1) = start_all(params, rng);
    let keys: BTreeMap<Seat, EncKey> = params.participants.iter().map(|s| (*s, EncKey::generate(rng))).collect();
    let holder_keys: BTreeMap<Seat, [u8; 32]> = keys.iter().map(|(s, k)| (*s, k.public())).collect();
    let mut round2 = BTreeMap::new();
    for dkg in &mut dkgs {
        round2.insert(dkg.seat(), dkg.deal(&round1, &holder_keys, rng).unwrap());
    }
    Run { dkgs, keys, round1, round2 }
}

/// One seat's result, with no complaint answered.
pub fn finish(run: &Run, seat: Seat) -> Finish {
    run.dkg(seat).finish(&run.round2, &run.keys[&seat], &BTreeMap::new()).unwrap()
}

/// Every seat's share but those of `skip`; panics on a complaint.
pub fn finish_all_but(run: &Run, skip: &[Seat]) -> Vec<KeyShare> {
    let mut shares = Vec::new();
    for dkg in &run.dkgs {
        if skip.contains(&dkg.seat()) {
            continue;
        }
        match finish(run, dkg.seat()) {
            Finish::Done(created) => shares.push(created.share),
            Finish::Complain(dealers) => panic!("seat {} complains about {dealers:?}", dkg.seat()),
        }
    }
    shares
}

pub fn finish_all(run: &Run) -> Vec<KeyShare> {
    finish_all_but(run, &[])
}

/// A committee's key, created in one process.
pub fn create(seats: u16, threshold: u16, seed: u64) -> Vec<KeyShare> {
    let mut rng = rng(seed);
    finish_all(&deal_all(&params(seats, threshold), &mut rng))
}

/// Both signing rounds among `signers`, the collector taking the first
/// `threshold` commitments by seat. Each message fits its kind's cap
/// ([`body_cap`]), which the node holds a peer's to.
pub fn sign_with(signers: &[&KeyShare], message: &[u8; 32], rng: &mut ChaCha20Rng) -> Result<[u8; 64], Error> {
    let first = signers.first().ok_or(Error::TooFewSigners)?;
    let cap = |kind| body_cap(kind, MAX_SEATS, first.threshold());
    let mut nonces = Vec::new();
    let mut commitments = BTreeMap::new();
    for share in signers {
        let (n, body) = sign::commit(share, message, rng)?;
        assert!(body.len() <= cap(Kind::Commit), "commitment of {} bytes", body.len());
        commitments.insert(share.seat(), body);
        nonces.push(n);
    }
    let allowed: BTreeSet<Seat> = signers.iter().map(|s| s.seat()).collect();
    let package = sign::package(message, &commitments, first.threshold(), &allowed)?;
    assert!(package.len() <= cap(Kind::Package), "package of {} bytes", package.len());
    let chosen = sign::package_seats(&package, signers.iter().map(|s| s.seat()))?;
    let mut parts = BTreeMap::new();
    for (share, n) in signers.iter().zip(nonces) {
        if chosen.contains(&share.seat()) {
            let part = sign::sign(share, n, &package, message)?;
            assert!(part.len() <= cap(Kind::Share), "partial signature of {} bytes", part.len());
            parts.insert(share.seat(), part);
        }
    }
    let sig = sign::aggregate(first.public(), &package, &parts)?;
    assert!(sig.len() <= cap(Kind::Signature));
    Ok(sig)
}

/// Flips the last byte of `seat`'s ciphertext in a round-2 body.
pub fn spoil_piece(body: &mut [u8], seat: Seat) {
    let entry = 2 + SEALED_LEN;
    let mut at = HEAD_LEN;
    while at + entry <= body.len() {
        let s = u16::from_be_bytes([body[at], body[at + 1]]);
        if s == seat {
            body[at + entry - 1] ^= 1;
            return;
        }
        at += entry;
    }
    panic!("no piece for seat {seat}");
}
