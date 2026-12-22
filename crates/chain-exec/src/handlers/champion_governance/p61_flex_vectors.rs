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
        terms: terms(t + 300),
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

fn terms(expires_at: u64) -> Terms {
    Terms {
        asset: [16; 32],
        max_fee: (1u128 << 100) + 5,
        max_work: 1_000_000,
        expires_at,
        tip_per_ru: 0,
        max_bytes: 4096,
    }
}

pub(crate) fn sample_action() -> (Action, Terms) {
    let (mut a, _) = super::super::p61::vectors::sample_action();
    let t = terms(a.request.expires);
    a.payments.truncate(1);
    a.payments[0].mandate = 0;
    a.charge.amount = t.max_fee;
    a.charge.quote = ZERO32;
    a.charge.budget = ZERO32;
    a.hold.amount = 0;
    a.hold.quote = ZERO32;
    a.hold.budget = ZERO32;
    a.request.source = action_source(19, &a, None, &t).unwrap();
    (a, t)
}

#[test]
fn distinct_payg_approvals() {
    for next in [false, true] {
        let s = sample(next);
        let raw = frame(&s);
        assert_eq!(s.encode().len(), 911);
        let old = next.then_some(3);
        let parsed = decode(&raw, 3, old).unwrap().0;
        assert_eq!(prefix(&raw).unwrap(), s);
        assert_eq!(parsed, s);
        assert!(super::super::p61::decode(&raw, 3, old).is_err());
        let mut altered = raw.clone();
        altered[0] = 2;
        assert!(decode(&altered, 3, old).is_err());
        assert!(prefix(&altered).is_err());
        assert_eq!(s.compare(&parsed, s.valid_from_ms).unwrap(), s.source().unwrap());
        assert!(s.compare(&parsed, s.expires_ms).is_err());
        if next {
            assert_ne!(s.digest(DRAW).unwrap(), s.digest(PREVIOUS).unwrap());
        } else {
            assert!(s.digest(PREVIOUS).is_err());
        }
        let mut changed = s.clone();
        changed.terms.max_fee += 1;
        assert_ne!(changed.source().unwrap(), s.source().unwrap());
        changed.terms.tip_per_ru = 1;
        assert!(changed.source().is_err());
    }
}

#[test]
fn action_binds_caps_without_prepaid_fallback() {
    let (a, t) = sample_action();
    let digest = action_digest(19, &a, None, &t).unwrap();
    let raw = t.encode();
    assert_eq!(raw.len(), 84);
    assert_eq!(Terms::parse(&raw), Ok(t));
    for i in 0..84 {
        assert!(Terms::parse(&raw[..i]).is_err());
        let mut changed = raw.clone();
        changed[i] ^= 1;
        if let Ok(other) = Terms::parse(&changed) {
            assert!(action_digest(19, &a, None, &other).is_err());
        }
    }
    let (_, b) = super::super::p61::vectors::sample_action();
    assert!(action_digest(19, &a, Some(&b), &t).is_err());
    let mut altered = a.clone();
    altered.request.at.height += 1;
    assert_eq!(action_digest(19, &altered, None, &t), Ok(digest));
    altered.charge.quote = [3; 32];
    assert!(action_source(19, &altered, None, &t).is_err());
    altered.charge.quote = ZERO32;
    altered.hold.amount = 1;
    assert!(action_source(19, &altered, None, &t).is_err());
    altered.hold.amount = 0;
    altered.payments[0].amount += 1;
    assert!(action_digest(19, &altered, None, &t).is_err());
}

#[test]
fn caps_match_exact_envelope_limits() {
    let t = terms(900);
    let h = chain_tx::TxHeader {
        rule_version: 19,
        principal: [9; 32],
        key_type: 2,
        key_id: [2; 32],
        auth_ref: [3; 32],
        nonce_lane: 0,
        nonce: 1,
        not_before: 100,
        expires_at: t.expires_at,
        eth_ref_number: 0,
        eth_ref_hash: ZERO32,
        fee_mode: 0,
        sponsor_ref: ZERO32,
        max_fee: t.max_fee,
        max_work: t.max_work,
        tip_per_ru: 0,
    };
    assert!(t.matches(&h, 4096));
    assert!(!t.matches(&h, 4097));
    assert!(!t.matches(&h, 0));
    for changed in [
        Terms { max_work: t.max_work - 1, ..t },
        Terms { max_fee: t.max_fee + 1, ..t },
        Terms { expires_at: t.expires_at - 1, ..t },
        Terms { max_bytes: 4097, ..t },
        Terms { tip_per_ru: 1, ..t },
    ] {
        assert!(!changed.matches(&h, 100));
    }
    let mut high = h;
    high.tip_per_ru = 1;
    assert!(!t.matches(&high, 100));
}
