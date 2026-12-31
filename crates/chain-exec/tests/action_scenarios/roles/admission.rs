use super::*;
use chain_tx::codes::Reject;

#[test]
fn malformed_bodies_leave_fee_and_nonce_untouched_for_each_role_action() {
    let mut x = Run::new();
    let reject = |code, field| Reject::field(code, field, 0);
    for (code, body, r) in [
        (0x1801, S(vec![b(W), N(1), b(person(2)), N(0), N(1), empty()]), reject(0x010d, 3)),
        (0x1802, proposal(ZERO32, 1), reject(0x010d, 3)),
        (0x1803, vote(W, 1, 1, &[3]), reject(0x010d, 4)),
        (0x1803, vote(W, 2, 0, &[1, 1]), Reject::field(0x010d, 4, 2)),
        (0x1803, vote(W, 1, 0, &[1, 3, 2]), Reject::field(0x010d, 4, 3)),
        (0x1803, vote(W, 3, 0, &[1]), reject(0x010a, 2)),
        (0x1804, S(vec![b(W), L(vec![])]), reject(0x0109, 2)),
        (0x1805, write(1, 0, 3, empty()), reject(0x010d, 6)),
        (0x1806, S(vec![b(W), N(1), N(0), N(1), empty()]), reject(0x0109, 3)),
        (0x1807, S(vec![b(W), N(1), N(1), N(1), N(1), empty()]), reject(0x010d, 4)),
        (0x1808, S(vec![b(W), N(1), z(), N(1), empty()]), reject(0x010d, 3)),
        (0x1809, S(vec![b(W), N(0), N(1)]), reject(0x010d, 3)),
    ] {
        x.uncharged(1, person(1), (code, 1), body, r);
    }
    x.attempt(1, 0x1802, proposal([1; 32], 0), 0x1002);
}

#[test]
fn every_serial_in_one_vote_has_its_own_hold_and_the_last_failure_rolls_back_the_batch() {
    let mut x = voting(true);
    let count = 16;
    let life = ClassLife { life_flags: 2, term_on_state: 255, seats: count, live_open: count, ..Default::default() };
    issued(&mut x, no::numbering::AT_MINT, count, life);
    for q in 1..=count {
        held(&mut x, 2, q);
        save(&mut x.s, &unit_term(&W, 1, q), &UnitTerm { since_ms: T - DAY, content_state: 255, ..Default::default() })
            .unwrap();
    }
    let id = open(&mut x, [3; 32], 1);
    let mut serials: Vec<_> = (1..=count).collect();
    serials[15] = 17;
    x.attempt(2, 0x1803, vote(id, 1, 0, &serials), 0x1002);
    assert_eq!(result(&x, id).yes, 0);
    for q in 1..=15 {
        assert_eq!(x.unit(W, q).lock_ref, ZERO32);
    }
    serials[15] = 16;
    let tx = x.pay(2, 0x1803, vote(id, 1, 0, &serials));
    assert_eq!((result(&x, id).yes, result(&x, id).base_max), (16, 16));
    for q in serials {
        let lock = ids::object_id(&tx, (q - 1) as u32, 0x1740);
        let h = load::<UnitHold>(&x.s, &keys::unit_hold(&lock)).unwrap().unwrap();
        assert_eq!((x.unit(W, q).lock_ref, h.serial, h.quantity, h.owner), (lock, q, 1, person(2)));
    }
}

#[test]
fn a_full_vote_book_can_be_used_again_as_soon_as_the_old_votes_expire() {
    let mut x = voting(true);
    let mut lock = ZERO32;
    for i in 1..=16 {
        let id = open(&mut x, [i; 32], 1);
        x.pay(2, 0x1803, vote(id, 1, 0, &[1]));
        if i == 1 {
            lock = x.unit(W, 1).lock_ref
        }
        assert_eq!(lock, x.unit(W, 1).lock_ref);
    }
    let blocked = open(&mut x, [17; 32], 1);
    x.attempt(2, 0x1803, vote(blocked, 1, 0, &[1]), 0x3809);
    assert_eq!(result(&x, blocked).yes, 0);
    x.now = T + DAY;
    x.attempt(2, 0x1803, vote(blocked, 1, 0, &[1]), 0x3809);
    let fresh = open(&mut x, [18; 32], 1);
    x.pay(2, 0x1803, vote(fresh, 1, 0, &[1]));
    let h = load::<UnitHold>(&x.s, &keys::unit_hold(&lock)).unwrap().unwrap();
    assert_eq!((x.unit(W, 1).lock_ref, h.until), (lock, T + DAY * 2));
}
