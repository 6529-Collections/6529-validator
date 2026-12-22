use super::*;

fn bytes(hex: &str) -> B32 {
    assert_eq!(hex.len(), 64);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

// Synthetic shape only. Group keys are public RFC 8032 examples.
pub(crate) fn sample(next: bool) -> Statement {
    let x = u8::from(next);
    let term = u32::from(x);
    let t = term_start(100, term).unwrap();
    let group_key = bytes(if next {
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    } else {
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    });
    Statement {
        network: [1; 32],
        rule: 19,
        champion: [2; 32],
        release_slot: 40,
        release_ms: 100,
        anchor_height: 200,
        anchor_root: [3; 32],
        policy: [4; 32],
        trigger_slot: 40 + 80 * u64::from(x),
        trigger_epoch: 5 + 10 * u64::from(x),
        draw_epoch: 7 + 10 * u64::from(x),
        draw_day: 19,
        draw_root: [5; 32],
        mix: [6; 32],
        table: [7; 32],
        authority: [8; 32],
        seats: 128,
        threshold: 86,
        attempt: 0,
        first_id: [9; 32],
        first_digest: [10; 32],
        second_id: [11; 32],
        second_digest: [12; 32],
        group_key,
        transcript: [13; 32],
        floor: 124,
        round1s: [14; 32],
        key_id: key_id(2, &group_key),
        grant_id: [15; 32],
        installed_ms: t + 20,
        old_source: [16 * x; 32],
        old_height: 101 * u64::from(x),
        old_tx: 7 * term,
        old_ordinal: 0,
        old_term: 0,
        old_revision: term,
        old_key_id: [17 * x; 32],
        old_grant_id: [18 * x; 32],
        old_transcript: [19 * x; 32],
        old_authority: [20 * x; 32],
        term,
        revision: term + 1,
        day: 22,
        root: [21; 32],
        selected: [22; 32],
        budget: [23; 32],
        quote: [24; 32],
        amount: (1u128 << 100) + 5,
        valid_from_ms: t + 200,
        expires_ms: t + 300,
    }
}

fn frame(s: &Statement) -> Vec<u8> {
    let mut v = s.encode();
    v.push(7);
    v.extend([17; 96]);
    if s.term != 0 {
        v.push(7);
        v.extend([18; 96]);
    }
    v
}

#[test]
fn independently_encoded_terms_and_domains() {
    let s = sample(false);
    assert_eq!(s.key_id, bytes("2a5dd5dcdeb155ddb00d6e9ec5392e2bf843cf1835930f78213e977c2ccfe03e"));
    assert_eq!(keccak256(&s.encode()), bytes("183ec2e42c8ba28a1e0be7ec466bf084d3fd22e5594de2d1642b0c58af072ab8"));
    assert_eq!(s.source().unwrap(), bytes("bb418bb950446b7b4b1636fb82a335bf68807d3392fa5c6b764415f36467ab57"));
    assert_eq!(s.digest(DRAW).unwrap(), bytes("fd597cc53e537c9840a92b994b3b9ba6b7f57c882697ad52cfef61ad703fd8b1"));
    assert!(s.digest(PREVIOUS).is_err());
    let n = sample(true);
    assert_eq!(n.key_id, bytes("2cf86c7aa44d89859b01fa4d8dfbc1a551d4d21dba01c012c584993c8bd0411d"));
    assert_eq!(keccak256(&n.encode()), bytes("f798959e1c294f22162a633ad751bfcc1140d2d7710bb152e76f20d3795b044f"));
    assert_eq!(n.source().unwrap(), bytes("38ab853600a956e1eedc79258ae3b3ee58b0f43e98278f5a5ff2c32d27e5f458"));
    assert_eq!(n.digest(DRAW).unwrap(), bytes("5692a0a0103cec00a773d05a242e3eb583e7ebd8f8dda1ddd6784bfc23b19592"));
    assert_eq!(n.digest(PREVIOUS).unwrap(), bytes("da76d8230e9c8a2e0320dd65a32e4c71584dc79a45411068216bfa8a3674e168"));
    assert!(n.digest(3).is_err());
}

#[test]
fn canonical_frames() {
    for next in [false, true] {
        let s = sample(next);
        let raw = frame(&s);
        let old = next.then_some(3);
        assert_eq!(s.encode().len(), 975);
        let (parsed, proof, prior) = decode(&raw, 3, old).unwrap();
        assert_eq!(parsed, s);
        assert_eq!(proof.bits, [7]);
        assert_eq!(proof.aggregate, [17; 96]);
        assert_eq!(prior.map(|a| a.aggregate), next.then_some([18; 96]));
        assert!(decode(&raw, 3, (!next).then_some(3)).is_err());
        for i in 0..raw.len() {
            assert!(decode(&raw[..i], 3, old).is_err());
        }
        for count in [0, 2, 9, 65] {
            assert!(decode(&raw, count, old).is_err());
        }
        for offset in (975..raw.len()).step_by(97) {
            let mut b = raw.clone();
            b[offset] = 8;
            assert!(decode(&b, 3, old).is_err());
            b[offset] = 0;
            assert!(decode(&b, 3, old).is_err());
            b[offset] = 1;
            b[offset + 1..offset + 97].fill(0);
            assert!(decode(&b, 3, old).is_err());
        }
        let mut b = raw.clone();
        b.push(0);
        assert!(decode(&b, 3, old).is_err());
        let mut b = raw.clone();
        b[0] = 1;
        assert!(decode(&b, 3, old).is_err());
    }
}

#[test]
fn no_proof_or_relay_changes_the_subject() {
    for next in [false, true] {
        let s = sample(next);
        let mut raw = frame(&s);
        let old = next.then_some(3);
        let source = s.source().unwrap();
        for i in 0..975 {
            raw[i] ^= 1;
            if let Ok((changed, _, _)) = decode(&raw, 3, old) {
                assert_ne!(changed.source().unwrap(), source);
                assert!(changed.compare(&s, s.valid_from_ms).is_err());
            }
            raw[i] ^= 1;
        }
        // Different aggregate bytes must be verified independently. They
        // cannot mint another decision or earn a relay a second payment.
        raw[976] ^= 1;
        assert_eq!(decode(&raw, 3, old).unwrap().0.source().unwrap(), source);
    }
}

#[test]
fn consecutive_term_and_switch_window() {
    let a = sample(false);
    let mut n = sample(true);
    n.old_source = a.source().unwrap();
    n.old_transcript = a.transcript;
    n.old_key_id = a.key_id;
    n.old_grant_id = a.grant_id;
    n.old_authority = a.authority;
    n.transcript = [28; 32];
    n.grant_id = [29; 32];
    n.quote = [30; 32];
    n.installed_ms = chain_tx::champion_keys::switch_opens(100, 0).unwrap();
    assert_eq!(n.compare(&n, n.valid_from_ms), n.source());
    assert!(n.source().is_ok());
    for now in [n.installed_ms, n.valid_from_ms - 1, n.expires_ms] {
        assert!(n.compare(&n, now).is_err());
    }
    assert!(a.compare(&n, n.valid_from_ms).is_err());
    for bad in [
        Statement { installed_ms: n.installed_ms - 1, ..n.clone() },
        Statement { key_id: a.key_id, group_key: a.group_key, ..n.clone() },
        Statement { group_key: [0; 32], ..n.clone() },
        Statement { floor: 86, ..n.clone() },
        Statement { threshold: 65, ..n.clone() },
        Statement { old_term: 1, ..n.clone() },
        Statement { old_revision: 0, ..n.clone() },
        Statement { old_authority: ZERO32, ..n.clone() },
        Statement { old_grant_id: n.grant_id, ..n.clone() },
        Statement { trigger_epoch: u64::MAX, ..n.clone() },
        Statement { second_id: n.first_id, ..n.clone() },
        Statement { expires_ms: term_start(100, 2).unwrap() + 1, ..n.clone() },
        Statement { old_height: 1, ..a.clone() },
    ] {
        assert!(bad.source().is_err());
    }
}

use super::super::decisions::{Payment, Point, Request};

// Synthetic ABI vectors only. No transaction, authority or signatures.
pub(crate) fn sample_action() -> (Action, Ballot) {
    let point = Point { height: 100, transaction: 2, ordinal: 0 };
    let request = Request {
        network: [1; 32],
        champion: [2; 32],
        digest: [4; 32],
        version: 9,
        source: bytes("8033cf72c6fa1435d77aa031219b3514ab869d49c9b47c2ac84a4958cb5f549b"),
        at: Point { height: 120, ..point },
        authority_at: point,
        committee_source: [11; 32],
        term: 0,
        revision: 1,
        roster_root: [12; 32],
        wake: 33,
        index: 1,
        leaf: [13; 32],
        runner: [14; 32],
        auditor: [15; 32],
        expires: 1400,
    };
    let charge = Charge {
        champion: [2; 32],
        budget: [3; 32],
        quote: [17; 32],
        op: 0x1103,
        term: 0,
        revision: 1,
        subject: [4; 32],
        amount: 200,
    };
    let hold = Charge { quote: [18; 32], op: 0x0f20, amount: 40, ..charge };
    let payments = vec![
        Payment { recipient: [7; 32], amount: (1u128 << 100) + 5, mandate: 1 },
        Payment { recipient: [8; 32], amount: 90, mandate: 2 },
    ];
    let a = Action { request, asset: [16; 32], charge, hold, payments };
    let b = Ballot {
        champion: [2; 32],
        digest: [4; 32],
        opens: 1100,
        closes: 1200,
        expires: 1300,
        mode: 3,
        quorum_bps: 6000,
        candidates: vec![[4; 32], [5; 32]],
        voters: vec![([40; 32], 500), ([41; 32], 600)],
        recused: vec![[41; 32]],
    };
    (a, b)
}

#[test]
fn every_action_needs_its_own_approval() {
    let (a, b) = sample_action();
    let digest = bytes("9ec413b6072af9c45e73b99159078500af51f835269d16a53af88fa5a6af6708");
    assert_eq!(action_source(19, &a, Some(&b)).unwrap(), a.request.source);
    assert_eq!(action_digest(19, &a, Some(&b)).unwrap(), digest);
    assert!(action_digest(20, &a, Some(&b)).is_err());
    assert!(action_digest(19, &a, None).is_err());
    for i in 0..24 {
        let (mut changed, mut snapshot) = sample_action();
        match i {
            0 => changed.request.authority_at.transaction += 1,
            1 => changed.request.authority_at.height += 1,
            2 => changed.request.committee_source = [22; 32],
            3 => changed.request.roster_root = [23; 32],
            4 => changed.request.digest = [24; 32],
            5 => changed.request.version += 1,
            6 => changed.request.expires += 1,
            7 => changed.request.auditor = [25; 32],
            8 => changed.request.runner = [26; 32],
            9 => changed.request.leaf = [27; 32],
            10 => changed.charge.amount += 1,
            11 => changed.hold.quote = [28; 32],
            12 => changed.payments.swap(0, 1),
            13 => changed.payments[1].amount += 1,
            14 => changed.payments[1].mandate += 1,
            15 => changed.asset = [29; 32],
            16 => snapshot.recused.clear(),
            17 => snapshot.voters[0].1 += 1,
            18 => snapshot.candidates.swap(0, 1),
            19 => snapshot.opens += 1,
            20 => snapshot.quorum_bps += 1,
            21 => changed.request.index += 1,
            22 => changed.request.wake += 1,
            _ => changed.payments[0].recipient = [30; 32],
        }
        assert!(action_digest(19, &changed, Some(&snapshot)).is_err());
    }
    let mut retry = a.clone();
    retry.request.at.height += 1;
    assert_eq!(action_digest(19, &retry, Some(&b)).unwrap(), digest);
    retry.request.source = ZERO32;
    assert_eq!(action_source(19, &retry, Some(&b)).unwrap(), a.request.source);
    assert!(action_digest(19, &retry, Some(&b)).is_err());
}

#[test]
fn live_selection_is_independent_of_draw_seat_count() {
    let mut v: Vec<Member> = (1u8..=3)
        .map(|i| Member { validator: [i; 32], account: [i + 10; 32], operator: [i + 20; 32], weight: u64::from(3 * i) })
        .collect();
    let expected = bytes("ed72c1d34654befdd4457d92b803d599821201be40943b6eca2bc3e86558a653");
    assert_eq!(selection(22, 0, [8; 32], &v).unwrap(), expected);
    v[0].weight += 1;
    assert_ne!(selection(22, 0, [8; 32], &v).unwrap(), expected);
    v[0].operator = [22; 32];
    assert!(selection(22, 0, [8; 32], &v).is_err());
}

#[test]
fn historical_bitmap_bounds_do_not_expand_live_selection() {
    for next in [false, true] {
        let statement = sample(next);
        for count in [64usize, 65, 127, 128] {
            let mut bytes = statement.encode();
            let roles = if next { 2 } else { 1 };
            let len = count.div_ceil(8);
            let old = next.then_some(count);
            for _ in 0..roles {
                let mut bits = vec![0u8; len];
                bits[(count - 1) / 8] = 1 << ((count - 1) % 8);
                bytes.extend(bits);
                bytes.extend([42; 96]);
            }
            assert_eq!(prefix(&bytes).unwrap(), statement);
            let (parsed, first, prior) = decode(&bytes, count, old).unwrap();
            assert_eq!(parsed, statement);
            assert_eq!(first.bits.len(), len);
            assert_eq!(prior.map(|p| p.bits.len()), next.then_some(len));
            assert!(decode(&bytes, 129, old).is_err());
            if next {
                assert!(decode(&bytes, count, Some(129)).is_err());
            }
            if !count.is_multiple_of(8) {
                for i in 0..roles {
                    let mut bad = bytes.clone();
                    bad[975 + i * (len + 96) + len - 1] |= 1 << (count % 8);
                    assert!(decode(&bad, count, old).is_err());
                }
            }
            bytes.push(0);
            assert!(decode(&bytes, count, old).is_err());
            if count == 128 {
                assert!(prefix(&bytes).is_err());
            }
        }
    }
    let live: Vec<_> =
        (1u8..=65).map(|i| Member { validator: [i; 32], account: [i; 32], operator: [i; 32], weight: 1 }).collect();
    assert!(selection(22, 0, [8; 32], &live[..64]).is_ok());
    assert!(selection(22, 0, [8; 32], &live).is_err());
}
