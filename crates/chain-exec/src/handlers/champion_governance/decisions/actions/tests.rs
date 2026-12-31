use super::*;

fn terms() -> Terms {
    Terms {
        term: 3,
        revision: 4,
        now: Price { budget: [2; 32], quote: [3; 32], amount: 123 },
        later: Price { budget: ZERO32, quote: ZERO32, amount: 0 },
        vote: None,
    }
}

fn election(n: u8) -> Terms {
    let mut v = terms();
    v.later = Price { budget: [2; 32], quote: [5; 32], amount: 456 };
    v.vote = Some(Election {
        mode: 2,
        opens: 11,
        closes: 22,
        expires: 33,
        quorum_bps: 10_000,
        voters: (1..=n).map(|i| ([i; 32], u128::from(i))).collect(),
        recused: vec![],
    });
    v
}

#[test]
fn direct_terms_have_one_encoding_and_no_hidden_hold() {
    let v = terms();
    let raw = v.encode().unwrap();
    assert_eq!(raw.len(), 170);
    assert_eq!(&raw[..9], &[1, 0, 0, 0, 3, 0, 0, 0, 4]);
    assert_eq!(&raw[9..41], &[2; 32]);
    assert_eq!(&raw[41..73], &[3; 32]);
    assert_eq!(&raw[73..89], &123u128.to_be_bytes());
    assert_eq!(&raw[89..], &[0; 81]);
    assert_eq!(Terms::decode(&raw).unwrap(), v);
    for i in 0..raw.len() {
        assert!(Terms::decode(&raw[..i]).is_err());
    }
    for i in (89..170).chain([0]) {
        let mut bad = raw.clone();
        bad[i] ^= 1;
        assert!(Terms::decode(&bad).is_err());
    }
    for range in [9..41, 41..73, 73..89] {
        let mut bad = raw.clone();
        bad[range].fill(0);
        assert!(Terms::decode(&bad).is_err());
    }
    let mut surplus = raw;
    surplus.push(0);
    assert!(Terms::decode(&surplus).is_err());
}

#[test]
fn signed_voter_descriptors_are_bounded_ordered_and_canonical() {
    // A successful round trip is only a codec check. Neither the voter
    // list nor its weights establish who may actually vote.
    let mut v = election(64);
    v.vote.as_mut().unwrap().recused = vec![[1; 32], [63; 32]];
    let raw = v.encode().unwrap();
    assert_eq!(raw.len(), 3333);
    assert_eq!(raw[196], 64);
    assert_eq!(Terms::decode(&raw).unwrap(), v);
    assert!(election(65).encode().is_err());
    assert!(election(0).encode().is_err());
    for (i, x) in [(169, 0), (169, 0xff), (196, 0), (196, 65), (245, 2)] {
        let mut bad = raw.clone();
        bad[i] = x;
        assert!(Terms::decode(&bad).is_err());
    }
    for i in [169, 170, 196, 197, 245, 3332] {
        assert!(Terms::decode(&raw[..i]).is_err());
    }
    let mut spare = raw;
    spare.push(0);
    assert!(Terms::decode(&spare).is_err());

    for i in 0..10 {
        let mut v = election(2);
        let b = v.vote.as_mut().unwrap();
        match i {
            0 => b.voters.reverse(),
            1 => b.voters[1].0 = [1; 32],
            2 => b.voters[0].1 = 0,
            3 => b.voters[1].1 = u128::MAX,
            4 => b.recused = vec![[3; 32]],
            5 => b.recused = vec![[1; 32], [2; 32]],
            6 => b.quorum_bps = 10_001,
            7 => b.closes = b.opens,
            8 => b.expires = b.closes,
            _ => v.later.amount = 0,
        }
        assert!(v.encode().is_err());
    }
}

use crate::typed::{self, Champion};
use chain_state::{keys, State};

const NETWORK: B32 = [1; 32];
const OWNER: B32 = [4; 32];
const RECIPIENT: B32 = [6; 32];
const ASSET: B32 = [9; 32];
const ID: B32 = [11; 32];

fn sample() -> (Request, lifecycle::Proof) {
    let act = lifecycle::Act {
        wake: 0,
        index: 2,
        kind: 1,
        recipient: RECIPIENT,
        amount: 200,
        leaf: [20; 32],
        runner: [21; 32],
        auditor: [22; 32],
        expires: 42,
        mandate: 0,
    };
    let r = Request {
        network: NETWORK,
        champion: ID,
        digest: act.digest(&NETWORK, &ASSET, &ID, 1),
        version: 1,
        source: ZERO32,
        at: Point { height: 20, transaction: 2, ordinal: 0 },
        authority_at: Point { height: 15, transaction: 1, ordinal: 0 },
        committee_source: [23; 32],
        term: 3,
        revision: 4,
        roster_root: [24; 32],
        wake: act.wake,
        index: act.index,
        leaf: act.leaf,
        runner: act.runner,
        auditor: act.auditor,
        expires: act.expires,
    };
    // Used only as a verdict body. No fixture signature is accepted.
    (r, lifecycle::Proof { act, runner_key: 1, auditor_key: 2, runner_sig: [8; 64], auditor_sig: [9; 64] })
}

fn proposed(rule: u32, t: &Terms) -> (Action, Option<Proposal>) {
    let (mut r, proof) = sample();
    let proofs = [proof];
    let (a, p) = candidate(r, ASSET, 11, t, &proofs).unwrap();
    r.source = p61::action_source(rule, &a, p.as_ref().map(|v| &v.ballot)).unwrap();
    candidate(r, ASSET, 11, t, &proofs).unwrap()
}

fn charter() -> lifecycle::Charter {
    lifecycle::Charter {
        document: direct_document(&NETWORK, &OWNER, &ASSET, &RECIPIENT, 200, 400).unwrap(),
        constitution: [7; 32],
        kind: 1,
        mutable: true,
        post_limit: 3,
        per_act: 200,
        per_day: 400,
        recipient: RECIPIENT,
        dissolve_at: 10000,
        destination: [8; 32],
        elector: [10; 32],
    }
}

fn key(family: u16) -> Vec<u8> {
    [&family.to_be_bytes()[..], &ID].concat()
}

fn state(c: &lifecycle::Charter, founder: B32, resigned: bool) -> State {
    let mut s = State::new();
    let hash = c.commitment();
    let rec = Champion { founder, charter_hash: hash, daily_out_cap: 1000, ..Default::default() };
    typed::put(&mut s, &keys::champion(&ID), &rec).unwrap();
    amendments::capture(&mut s, &ID, &rec).unwrap();
    let mut life = 1u32.to_be_bytes().to_vec();
    life.extend([u8::from(resigned), 0]);
    life.extend(c.bytes());
    let mut pointer = 1u32.to_be_bytes().to_vec();
    pointer.extend(1u32.to_be_bytes());
    pointer.extend(hash);
    pointer.extend(hash);
    let mut history = key(0xe152);
    history.extend(1u32.to_be_bytes());
    for (k, bytes) in [(key(0xe150), &life), (history, &life), (key(0xe158), &pointer)] {
        s.set(&k, [&k[..2], &[0, 1], bytes].concat()).unwrap();
    }
    s
}

#[test]
fn explicit_payment_document_has_a_fixed_schema_and_separate_caps() {
    for (one, day, hex) in [
        (200, 400, "ba5bd0360d03f2a2279fc728ea564f81e7d7910cc23cc31c3d2208866b0c2c54"),
        (400000, 1000000, "84870b49c13e6a94150812009cda88a384a8ee3e5fdecbafeb29243fc2b4a512"),
    ] {
        let expected = chain_tx::hash::unhex32(hex).unwrap();
        assert_eq!(direct_document(&NETWORK, &OWNER, &ASSET, &RECIPIENT, one, day).unwrap(), expected);
        for i in 0..6 {
            let mut words = [NETWORK, OWNER, ASSET, RECIPIENT];
            if i < 4 {
                words[i][0] ^= 1;
            }
            let actual = direct_document(
                &words[0],
                &words[1],
                &words[2],
                &words[3],
                one + u128::from(i == 4),
                day + u128::from(i == 5),
            )
            .unwrap();
            assert_ne!(actual, expected);
        }
    }
    for (one, day) in [(201, 200), (0, 1), (0, 0)] {
        assert!(direct_document(&NETWORK, &OWNER, &ASSET, &RECIPIENT, one, day).is_err());
    }
}

#[test]
fn none_requires_explicit_prior_and_unchanged_current_permission() {
    let (a, _) = proposed(19, &terms());
    let s = state(&charter(), OWNER, false);
    let before = amendments::Reads(&s, std::cell::Cell::new(0));
    let current = amendments::Reads(&s, std::cell::Cell::new(0));
    // Principal exactly at per-act cap. Fees retain separate approval.
    check_policy(&before, &current, &a, None).unwrap();
    assert_eq!((before.1.get(), current.1.get()), (7, 7));
    for family in [0xe150, 0xe158, 0xe159] {
        let mut missing = s.copy_full();
        missing.delete(&key(family)).unwrap();
        assert!(check_policy(&s, &missing, &a, None).is_err());
        assert!(check_policy(&missing, &s, &a, None).is_err());
    }
    for i in 0..9 {
        let mut c = charter();
        let mut founder = OWNER;
        match i {
            0 => c.document = [44; 32],
            1 => c.per_act += 1,
            2 => c.per_day += 1,
            3 => c.recipient = [45; 32],
            4 => c.kind = 2,
            5 => c.kind = 4,
            6 => founder = [46; 32],
            7 => c.document = direct_document(&NETWORK, &OWNER, &[47; 32], &RECIPIENT, 200, 400).unwrap(),
            _ => {}
        }
        let changed = state(&c, founder, i == 8);
        assert!(check_policy(&s, &changed, &a, None).is_err());
        assert!(check_policy(&changed, &changed, &a, None).is_err());
    }
    for i in 0..8 {
        let mut altered = a.clone();
        match i {
            0 => altered.request.version += 1,
            1 => altered.request.network = [48; 32],
            2 => altered.asset = [49; 32],
            3 => altered.payments[0].amount += 1,
            4 => altered.payments[0].mandate = 1,
            5 => altered.payments[0].recipient = [50; 32],
            6 => altered.request.runner = RECIPIENT,
            _ => altered.request.auditor = RECIPIENT,
        }
        assert!(check_policy(&s, &s, &altered, None).is_err());
    }
}

#[test]
fn direct_source_covers_both_prices_the_prior_appointment_and_exact_verdict() {
    let t = terms();
    let raw = t.encode().unwrap();
    for rule in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let (a, p) = proposed(rule, &t);
        assert!(p.is_none());
        compare(rule, &a, None, &raw).unwrap();
        assert_eq!(preimage(&a, None).unwrap(), raw);
        assert!(compare(39 - rule, &a, None, &raw).is_err());
        for i in 0..raw.len() {
            let mut bad = raw.clone();
            bad[i] ^= 1;
            assert!(compare(rule, &a, None, &bad).is_err());
        }
        for i in 0..17 {
            let mut x = a.clone();
            match i {
                0 => x.request.authority_at.transaction += 1,
                1 => x.request.committee_source[0] ^= 1,
                2 => x.request.roster_root[0] ^= 1,
                3 => x.request.leaf[0] ^= 1,
                4 => x.request.version += 1,
                5 => x.request.network[0] ^= 1,
                6 => x.request.digest[0] ^= 1,
                7 => x.charge.quote[0] ^= 1,
                8 => x.charge.amount += 1,
                9 => x.hold.amount += 1,
                10 => x.hold.op = lifecycle::ACT,
                11 => x.charge.subject[0] ^= 1,
                12 => x.hold.term += 1,
                13 => x.payments[0].amount += 1,
                14 => x.payments[0].mandate += 1,
                15 => x.payments[0].recipient[0] ^= 1,
                _ => x.request.source = ZERO32,
            }
            assert!(compare(rule, &x, None, &raw).is_err());
        }
    }
    let (r, p) = sample();
    assert!(candidate(r, ASSET, 11, &t, &[]).is_err());
    assert!(candidate(r, ASSET, 11, &t, &[p.clone(), p.clone()]).is_err());
    assert!(candidate(r, ASSET, r.expires, &t, std::slice::from_ref(&p)).is_err());
    for i in 0..8 {
        let mut bad = p.clone();
        match i {
            0 => bad.act.index += 1,
            1 => bad.act.runner[0] ^= 1,
            2 => bad.act.auditor[0] ^= 1,
            3 => bad.act.expires += 1,
            4 => bad.act.kind = 2,
            5 => bad.act.mandate += 1,
            6 => bad.act.amount += 1,
            _ => bad.act.recipient[0] ^= 1,
        }
        assert!(candidate(r, ASSET, 11, &t, &[bad]).is_err());
    }
}

#[test]
fn a_bound_ballot_is_never_its_own_authority() {
    let s = state(&charter(), OWNER, false);
    for mode in [1, 2] {
        let mut t = election(3);
        let vote = t.vote.as_mut().unwrap();
        vote.mode = mode;
        vote.recused = vec![[2; 32]];
        let raw = t.encode().unwrap();
        let (a, p) = proposed(19, &t);
        let p = p.unwrap();
        assert_eq!((p.op, p.version, p.source), (lifecycle::ACT, a.request.version, a.request.source));
        let b = &p.ballot;
        compare(19, &a, Some(b), &raw).unwrap();
        assert!(compare(19, &a, None, &raw).is_err());
        assert!(check_policy(&s, &s, &a, Some(b)).is_err());
        for i in 0..10 {
            let mut changed = b.clone();
            match i {
                0 => changed.opens += 1,
                1 => changed.closes += 1,
                2 => changed.expires += 1,
                3 => changed.quorum_bps -= 1,
                4 => changed.voters[1].1 += 1,
                5 => changed.recused.clear(),
                6 => changed.candidates.push([5; 32]),
                7 => changed.mode = 3 - mode,
                8 => changed.champion[0] ^= 1,
                _ => changed.digest[0] ^= 1,
            }
            // Even recomputing the compact payload cannot keep the old
            // approved source after changing a valid snapshot field.
            if let Ok(raw2) = preimage(&a, Some(&changed)) {
                assert!(compare(19, &a, Some(&changed), &raw2).is_err());
            }
            assert!(compare(19, &a, Some(&changed), &raw).is_err());
        }
    }
    let (r, p) = sample();
    let mut weighted = election(2);
    weighted.vote.as_mut().unwrap().mode = 3;
    assert!(candidate(r, ASSET, 11, &weighted, std::slice::from_ref(&p)).is_err());
    let mut wrong = election(2);
    wrong.vote.as_mut().unwrap().opens = 10;
    assert!(candidate(r, ASSET, 11, &wrong, &[p]).is_err());
}

// The private ACT shape is not registered. Use the original nonvariant
// envelope with authRef set, one 64-byte key-type-2 signature and empty
// proof for this size comparison only. No signature is produced.
#[test]
fn packet_bound_is_not_the_sum_of_independent_maxima() {
    let bill = |proofs: usize, voters: Option<u8>, bitmap: usize| {
        let decision = match voters {
            None => terms(),
            Some(n) => {
                let mut ballot = election(n);
                if proofs > 1 {
                    ballot.vote.as_mut().unwrap().mode = 3;
                }
                ballot
            }
        }
        .encode()
        .unwrap();
        use chain_tx::header::{encode_signatures, SigEntry, TxHeader, ROLE_SIGNER};
        let header = TxHeader {
            rule_version: 19,
            principal: ID,
            key_type: 2,
            key_id: [12; 32],
            auth_ref: [13; 32],
            fee_mode: 3,
            expires_at: 42,
            ..TxHeader::default()
        };
        let mut raw = vec![0x40, 1, 0, 1];
        raw.extend(NETWORK);
        header.encode(&mut raw);
        raw.extend(lifecycle::ACT.to_be_bytes());
        raw.extend(2u16.to_be_bytes());
        let begin = raw.len();
        let push = |out: &mut Vec<u8>, b: &[u8]| {
            out.extend((b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
        };
        raw.extend([11; 32]);
        raw.extend((proofs as u32).to_be_bytes());
        let (_, row) = sample();
        for i in 0..proofs {
            let start = raw.len();
            let a = &row.act;
            raw.extend(ID);
            raw.extend(1u32.to_be_bytes());
            raw.extend(a.wake.to_be_bytes());
            raw.extend(a.index.to_be_bytes());
            raw.extend(a.kind.to_be_bytes());
            raw.extend(a.recipient);
            raw.extend((a.amount - i as u128).to_be_bytes());
            raw.extend(a.leaf);
            raw.extend(a.runner);
            raw.extend(a.auditor);
            raw.extend(a.expires.to_be_bytes());
            raw.extend(a.mandate.to_be_bytes());
            raw.extend(row.runner_key.to_be_bytes());
            raw.extend(row.auditor_key.to_be_bytes());
            push(&mut raw, &row.runner_sig);
            push(&mut raw, &row.auditor_sig);
            assert_eq!(raw.len() - start, 344);
        }
        push(&mut raw, &vec![1; bitmap]);
        push(&mut raw, &[2; 96]);
        push(&mut raw, &decision);
        let body = raw.len() - begin;
        encode_signatures(&[SigEntry { role: ROLE_SIGNER, key_type: 2, sig: vec![0; 64], proof: vec![] }], &mut raw);
        assert_eq!(raw.len() - body, 291);
        (body, raw.len())
    };
    assert_eq!(bill(1, None, 1), (659, 950));
    assert_eq!(bill(1, None, 8), (666, 957));
    // Structural ballot limits confer no approval.
    for (n, top, fit, over) in [
        (1, 63, 4071, 4120),
        (2, 56, 4072, 4121),
        (3, 49, 4073, 4122),
        (4, 42, 4074, 4123),
        (5, 35, 4075, 4124),
        (6, 28, 4076, 4125),
        (7, 21, 4077, 4126),
        (8, 14, 4078, 4127),
    ] {
        assert_eq!(bill(n, Some(top), 8).1, fit);
        assert_eq!(bill(n, Some(top + 1), 8).1, over);
        assert!(fit <= 4096 && over > 4096);
    }
    assert_eq!(bill(8, Some(64), 8), (6237, 6528));
}
