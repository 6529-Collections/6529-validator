//! The first borrower in a funded round keeps the link to the previous
//! funding receipt. A later transfer cannot replace that link.
use super::*;

fn evidence_key(hold: &B32, round: u32) -> Vec<u8> {
    let mut key = vec![0x1b, 0x4f];
    key.extend(hold);
    key.extend(round.to_be_bytes());
    assert_eq!(key.len(), 38);
    key
}

fn evidence_value(owner: u8) -> Vec<u8> {
    let mut raw = vec![0x1b, 0x4f, 0, 1];
    raw.extend(person(owner));
    assert_eq!(raw.len(), 36);
    raw
}

fn succession(s: &State, id: &B32, current: u8, prior: &[u8]) {
    let clock_key = [b"\x1b\x4d".as_slice(), id].concat();
    let clock = s.get(&clock_key).unwrap().unwrap();
    assert_eq!(clock_key.len(), 34);
    assert_eq!(clock.len(), 84);
    assert_eq!(&clock[..4], b"\x1b\x4d\x00\x01");
    assert_eq!(&clock[20..52], &addr(current));
    assert_eq!(&clock[52..], &person(3));
    let initial = Recorder::new(s);
    assert!(fund::prior_owner(&initial, id, 1, &person(3)).unwrap());
    // The clock prefix cannot also contain a round suffix.
    assert_eq!(s.range_counted(&clock_key, 1).unwrap().len(), 1);
    assert_eq!(initial.keys(), [clock_key].into());
    for round in 0..=3 {
        let key = evidence_key(id, round);
        let expected = match round {
            0 | 1 => None,
            _ => prior.get(round as usize - 2).copied(),
        };
        assert_eq!(s.get(&key).unwrap(), expected.map(evidence_value));
        if round >= 2 {
            let reader = Recorder::new(s);
            for owner in [3, 4, 7, 8, 9] {
                assert_eq!(fund::prior_owner(&reader, id, round, &person(owner)).unwrap(), expected == Some(owner));
            }
            assert_eq!(reader.keys(), [key].into());
        }
    }
}

fn refinance(x: &mut Run, id: B32, lender: u8, next: u8, round: u32) {
    x.now += 30 * DAY;
    x.pay(lender, 0x1454, S(vec![b(id), N(3), N(0), N(0)]));
    // Refinancing at the call time adds no premium.
    x.pay(next, 0x1453, S(vec![b(id), N(2), N(1100), N(0), N(round.into()), b(bind(x)), N(0)]));
}

#[test]
fn three_rounds_keep_distinct_prior_owners_through_repayment_and_claims() {
    let mut x = crate::court::opened();
    let id = offer(&mut x, ZERO32);
    lend(&mut x, id, 5);
    recover(&mut x, 3, 4);
    recover(&mut x, 4, 7);
    succession(&x.s, &id, 7, &[]);
    refinance(&mut x, id, 5, 6, 1);
    recover(&mut x, 7, 8);
    succession(&x.s, &id, 8, &[7]);
    recover(&mut x, 8, 9);
    succession(&x.s, &id, 9, &[7]);
    refinance(&mut x, id, 6, 10, 2);
    recover(&mut x, 9, 4);
    succession(&x.s, &id, 4, &[7, 9]);
    recover(&mut x, 4, 8);
    x.pay(8, 0x1454, S(vec![b(id), N(2), N(1100), N(0)]));
    assert_eq!(unit(&x).flags & 8, 0);
    for f in [0x1740, 0x1753] {
        assert!(x.s.get(&keys::KeyBuilder::new(f).b32(&id).build()).unwrap().is_none());
    }
    succession(&x.s, &id, 8, &[7, 9]);
    for (who, amount) in [(5, 1000), (6, 1100), (10, 1100), (8, 1100)] {
        assert_eq!(x.principal_cash(who), BAL - amount);
    }

    // Claim in reverse order after the loan and its hold are gone.
    for (role, round, who, amount) in [(5, 3, 10, 1100), (4, 2, 6, 1100), (4, 1, 5, 1100), (3, 0, 3, 1000)] {
        let (pid, redirect) = claim(&x, id, role, round, 8);
        x.attempt(8, 0x145b, redirect, 0x1004);
        assert_eq!(x.cash(8), BAL);
        assert_eq!(x.cash(who), BAL);
        assert_eq!(held_money::held(&x.s, &pid, &x.cur()).unwrap(), amount);
        payment(&mut x, id, role, round, who);
        assert_eq!(x.cash(who), BAL + amount);
        assert_eq!(held_money::held(&x.s, &pid, &x.cur()).unwrap(), 0);
        succession(&x.s, &id, 8, &[7, 9]);
    }
    for who in [4, 7, 8, 9] {
        assert_eq!(x.cash(who), BAL);
    }
}

#[test]
fn later_owner_decoder_requires_exact_family_schema_and_width() {
    use chain_state::state::{StateError, StateWrite};
    let mut s = State::new();
    let hold = [19; 32];
    let key = evidence_key(&hold, 2);
    let wrong_family = [b"\x1b\x4d\x00\x01".as_slice(), &person(7)].concat();
    assert_eq!(s.set(&key, wrong_family), Err(StateError::ValueFamily));
    for malformed in [
        [b"\x1b\x4f\x00\x02".as_slice(), &person(7)].concat(),
        evidence_value(7)[..35].to_vec(),
        [evidence_value(7), vec![0]].concat(),
    ] {
        s.set(&key, malformed).unwrap();
        assert!(fund::prior_owner(&s, &hold, 2, &person(7)).is_err());
    }
    let initial = Recorder::new(&s);
    assert!(!fund::prior_owner(&initial, &hold, 0, &person(3)).unwrap());
    assert!(initial.keys().is_empty());
}
