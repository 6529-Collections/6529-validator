//! The real 32-seat DKG. Holders have separate service keys, each dealer
//! sends an encrypted round, and only a threshold signature enters an ACT.
//! All seeds here are synthetic labels for this isolated calendar.
use super::*;
use champion_keys::{
    dkg::{self, DkgParams, Finish, Outcome, SeatDkg},
    lists::{self, List, Step},
    msgkey::{EncKey, MessageKey},
    service::Record,
    sign::{self as frost, KeyShare},
    wire::{Envelope, Kind},
    Session,
};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use std::collections::BTreeMap;

pub(super) struct Transport {
    pub first: B32,
    pub second: B32,
    pub outcome: Outcome,
    shares: Vec<KeyShare>,
}

impl Transport {
    pub(super) fn new(draw: &First, floor: u16) -> Self {
        let session = Session { network_id: NET, champion_id: ID, term: u64::from(draw.term), attempt: 0 };
        let mut rng = ChaCha20Rng::from_seed(Abi::tagged("6529.SyntheticCommittee.v1").bytes32(&draw.table).hash());
        let mut params = DkgParams {
            session,
            roster_day: draw.draw_day.into(),
            seat_table: draw.table,
            first_list: ZERO32,
            seats: draw.policy.seats,
            threshold: draw.policy.threshold,
            participants: (0..draw.policy.seats).collect(),
            floor,
        };
        let mut first = List {
            step: Step::First,
            turn: 0,
            start: draw.first_attempt_slot,
            first: ZERO32,
            seats: BTreeMap::new(),
            records: BTreeMap::new(),
        };
        let mut keys = BTreeMap::new();
        for h in &draw.holders {
            let m = MessageKey::generate(&mut rng);
            let e = EncKey::generate(&mut rng);
            let mut r = Record {
                network_id: NET,
                key_id: h.key_id,
                message_key: m.public(),
                enc_key: e.public(),
                sig: [0; 96],
            };
            r.sig = sign(owner(&h.pubkey), &r.signed_digest());
            assert!(r.keys_usable());
            assert!(matches!(
                Verifier.verify_sum(&r.signed_digest(), &h.pubkey, &r.sig),
                crate::consensus::Counted::Verifies
            ));
            first.records.insert(r.key_id, lists::record_hash(&r));
            keys.insert(r.key_id, (m, e));
        }
        let mut dealers = Vec::new();
        let mut round1 = BTreeMap::new();
        let mut public = BTreeMap::new();
        let sent = |seat: u16, kind, bytes: Vec<u8>| {
            let (m, _) = &keys[&draw.seat_keys[usize::from(seat)]];
            let envelope = Envelope::new(session, kind, seat, bytes, m).unwrap();
            envelope.verify(&m.public()).unwrap();
            lists::message_hash(&envelope)
        };
        for &seat in &params.participants {
            let (dealer, body) = SeatDkg::start(params.clone(), seat, &mut rng).unwrap();
            first.seats.insert(seat, sent(seat, Kind::Round1, body.clone()));
            round1.insert(seat, body);
            public.insert(seat, keys[&draw.seat_keys[usize::from(seat)]].1.public());
            dealers.push(dealer);
        }
        params.first_list = lists::seats_hash(&session, &first, &draw.seat_keys);
        let mut second = List {
            step: Step::Second,
            turn: 64,
            start: 0,
            first: params.first_list,
            seats: BTreeMap::new(),
            records: BTreeMap::new(),
        };
        let mut round2 = BTreeMap::new();
        let mut seen = None;
        for dealer in &mut dealers {
            dealer.follow(params.clone()).unwrap();
            let body = dealer.deal_with(&round1, &mut seen, &public, &mut rng).unwrap();
            let seat = dealer.seat();
            second.seats.insert(seat, sent(seat, Kind::Round2, body.clone()));
            round2.insert(seat, body);
        }
        let outcome = dkg::outcome_of(&params, &round1).unwrap();
        let mut shares = Vec::new();
        for dealer in dealers {
            let seat = dealer.seat();
            let enc = &keys[&draw.seat_keys[usize::from(seat)]].1;
            let Finish::Done(result) = dealer.finish(&round2, enc, &BTreeMap::new()).unwrap() else {
                panic!("unresolved complaint")
            };
            assert_eq!(result.outcome, outcome);
            sent(seat, Kind::Result, result.outcome.encode());
            shares.push(result.share);
        }
        let second = lists::seats_hash(&session, &second, &draw.seat_keys);
        Self { first: params.first_list, second, outcome, shares }
    }

    pub(super) fn entry(&self, tx_id: &B32) -> chain_tx::header::SigEntry {
        let threshold = self.shares[0].threshold();
        let signers = &self.shares[..usize::from(threshold)];
        let mut rng = ChaCha20Rng::from_seed(
            Abi::tagged("6529.SyntheticSign.v1").bytes32(&self.outcome.transcript).bytes32(tx_id).hash(),
        );
        let mut commitments = BTreeMap::new();
        let mut nonces = Vec::new();
        for share in signers {
            let (nonce, bytes) = frost::commit(share, tx_id, &mut rng).unwrap();
            commitments.insert(share.seat(), bytes);
            nonces.push(nonce);
        }
        let allowed = commitments.keys().copied().collect();
        let package = frost::package(tx_id, &commitments, threshold, &allowed).unwrap();
        let mut parts = BTreeMap::new();
        for (share, nonce) in signers.iter().zip(nonces) {
            parts.insert(share.seat(), frost::sign(share, nonce, &package, tx_id).unwrap());
        }
        let signature = frost::aggregate(signers[0].public(), &package, &parts).unwrap();
        chain_tx::sig::verify_ed25519(&self.outcome.group_key, tx_id, &signature).unwrap();
        chain_tx::header::SigEntry { role: 0, key_type: 2, sig: signature.to_vec(), proof: Vec::new() }
    }
}
