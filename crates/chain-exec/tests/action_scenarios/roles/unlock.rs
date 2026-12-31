use super::*;

fn unlock(x: &mut Run, who: u8, lock: B32, code: u16) {
    x.request(who, person(who), (0x1443, 1), S(vec![b(lock)]), code);
}

#[test]
fn only_the_owner_can_release_a_vote_and_only_after_the_last_ballot_ends() {
    for numbered in [true, false] {
        let mut x = voting(numbered);
        let serial = u64::from(numbered);
        let body = |id| if numbered { vote(id, 1, 0, &[1]) } else { vote(id, 1, 6, &[]) };
        let a = open(&mut x, [10; 32], serial);
        let tx = x.pay(2, 0x1803, body(a));
        let lock = ids::object_id(&tx, 0, 0x1740);
        x.now += 1;
        let b = open(&mut x, [20; 32], serial);
        x.pay(2, 0x1803, body(b));
        x.now = T + DAY;
        unlock(&mut x, 2, lock, 0x3475);
        x.now += 1;
        unlock(&mut x, 3, lock, 0x1004);
        unlock(&mut x, 2, lock, 0);
        if numbered {
            assert_eq!((x.unit(W, 1).lock_ref, x.unit(W, 1).flags & 2048), (ZERO32, 0));
        } else {
            assert_eq!((x.holding(W, 2).locked, x.holding(W, 2).quantity), (0, 10));
            assert!(load::<VoteBook>(&x.s, &vote_book(&W, 1, &addr(2))).unwrap().is_none());
        }
        assert!(load::<UnitHold>(&x.s, &keys::unit_hold(&lock)).unwrap().is_none());
        assert_eq!(result(&x, a).yes, result(&x, b).yes);
        unlock(&mut x, 2, lock, 0x1002);
    }
}

#[test]
fn the_recipient_releases_a_recovered_vote_without_releasing_a_later_ballot() {
    use super::super::court;
    let mut x = court::draft();
    let mut terms = auth::terms(&x.s, &W).unwrap();
    terms.parties.push(Party { kind: 5, class_index: 1, a: 6000, b: 5000, ms: DAY, ..Default::default() });
    auth::put_terms(&mut x.s, &W, &terms).unwrap();
    let l = ClassLife { life_flags: 2, term_on_state: 255, ..Default::default() };
    save(&mut x.s, &class_life(&W, 1), &l).unwrap();
    x.pay(1, 0x1840, court::declare(0, 0));
    let a = typed::get::<Work, _>(&x.s, &keys::work(&W)).unwrap();
    let hash = chain_exec::handlers::beyond::draft_commitment(&x.s, &W).unwrap();
    x.request(1, person(1), (0x1410, 2), S(vec![b(W), b(a.manifest_hash), N(2), N(0), N(1), b(hash)]), 0);
    x.request(1, person(1), (0x1408, 2), court::issue(1, 4), 0);
    let S(mut fields) = court::issue(1, 2) else { unreachable!() };
    fields[2] = L(vec![S(vec![N(2), b(addr(4)), N(2)])]);
    x.request(1, person(1), (0x1408, 2), S(fields), 0);
    let start = |x: &mut Run, who, tag| {
        let tx = x.pay(who, 0x1802, S(vec![b(W), N(2), b([tag; 32]), N(0)]));
        ids::object_id(&tx, 0, 0x1b07)
    };
    let first = start(&mut x, 3, 10);
    let old = x.pay(3, 0x1803, vote(first, 1, 4, &[]));
    let original = ids::object_id(&old, 0, 0x1740);
    x.now += DAY / 2;
    let later = start(&mut x, 4, 20);
    let next = x.pay(4, 0x1803, vote(later, 2, 2, &[]));
    let lock = ids::object_id(&next, 0, 0x1740);
    x.pay(2, 0x1844, court::recover(court::pooled(3), 4));
    x.now += 100;
    let S(mut take) = court::take(0, 3, vec![]) else { unreachable!() };
    take[7] = L(vec![S(vec![N(2), b(original)])]);
    x.pay(4, 0x1845, S(take));
    assert_eq!((result(&x, first).yes, result(&x, later).no), (1, 2));
    assert_eq!((x.holding(W, 3).quantity, x.holding(W, 3).locked), (1, 1));
    assert_eq!((x.holding(W, 4).quantity, x.holding(W, 4).locked), (5, 5));
    let k = vote_book(&W, 1, &addr(4));
    let book = load::<VoteBook>(&x.s, &k).unwrap().unwrap();
    assert_eq!((book.hold_id, book.carried, book.until_ms), (lock, 3, T + DAY));
    x.now = T + DAY - 1;
    unlock(&mut x, 4, lock, 0x3475);
    x.now += 1;
    unlock(&mut x, 4, lock, 0);
    let book = load::<VoteBook>(&x.s, &k).unwrap().unwrap();
    assert_eq!((book.carried, book.quantity, book.ballots), (0, 2, vec![later]));
    assert_eq!((result(&x, later).no, x.holding(W, 4).locked), (2, 2));
    unlock(&mut x, 4, lock, 0x3475);
    x.now += DAY / 2;
    unlock(&mut x, 4, lock, 0);
    assert_eq!((result(&x, later).no, x.holding(W, 4).locked), (2, 0));
}
