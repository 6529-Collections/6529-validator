//! Track paid pooled lots through the two possible exits from transit.
use super::*;

const TRANSIT: [u8; 9] = [1, 0, 0, 0, 0, 0, 0, 0, 1];
const PURCHASES: [(u64, u128); 2] = [(1, 200), (3, 100)];

pub(super) fn list(lots: &[(u64, u128)]) -> Vec<u8> {
    let mut out = (lots.len() as u32).to_be_bytes().to_vec();
    for (quantity, high) in lots {
        out.extend(quantity.to_be_bytes());
        out.extend(high.to_be_bytes());
    }
    out
}

pub(super) fn count(x: &Run, work: B32) -> Option<Vec<u8>> {
    record(x, 0x176a, &[&[1][..], &person(2), &work, &[1]].concat())
}

fn check_holding(x: &Run, work: B32, lots: &[(u64, u128)]) {
    let held = x.holding(work, 2);
    assert_eq!(held.avg_basis, 125);
    assert_eq!(held.quantity, lots.iter().map(|pair| pair.0).sum::<u64>());
    assert_eq!(held.lots.iter().map(|lot| (lot.quantity, lot.high)).collect::<Vec<_>>(), lots);
}

pub(super) fn buy_and_export() -> (Run, B32, OutboxEntry) {
    let mut x = open();
    let terms = no::ResaleTerms { base: no::resale_base::NEW_HIGH, rate_bps: 1000, ..Default::default() };
    let work = publish_to(&mut x, 0, 10, 1, terms);
    for (q, price) in PURCHASES {
        high::primary(&mut x, work, 2, q, price);
        x.now += 30_000;
    }
    check_holding(&x, work, &PURCHASES);
    let send = S(vec![N(1), b(work), N(1), N(0), N(4), b(addr(3))]);
    x.request(2, person(2), (op::EXPORT, 1), send, 0);
    assert_eq!(x.holding(work, 2).quantity, 0);
    let t = record(&x, 0x1762, &TRANSIT).unwrap();
    assert_eq!(&t[118..150], &uint_word(500));
    assert_eq!(&t[256..272], &[0; 16]);
    assert_eq!(&t[296..312], &[0; 16]);
    assert_eq!(&t[328..], list(&PURCHASES));
    let c = count(&x, work).unwrap();
    assert_eq!((word(&c, 4), word(&c, 12)), (4, 0));
    assert_eq!(&c[20..], list(&[]));
    let e = typed::get::<OutboxEntry, _>(&x.s, &keys::outbox_entry(0)).unwrap();
    next_head(&mut x, e.not_before + 1, &[]);
    (x, work, e)
}

#[test]
fn the_highest_lots_return_first_and_the_count_keeps_the_remainder() {
    let (mut x, work, e) = buy_and_export();
    let mint = mint_log(&x, &e);
    next_head(&mut x, e.not_before + 2, &[mint]).unwrap();
    assert!(record(&x, 0x1762, &TRANSIT).is_none());
    let before = count(&x, work).unwrap();
    assert_eq!((word(&before, 4), word(&before, 12)), (0, 4));
    assert_eq!(&before[20..], list(&PURCHASES));
    let id = market::class_id(&work, 1);
    let burn = burn_log(&x, &e, id, 4, 1);
    x.now += 5000;
    next_head(&mut x, e.not_before + 3, &[burn]).unwrap();
    let key = [&[1][..], &id, &[1], &person(2), &addr(3)].concat();
    let S(mut form) = arrival(work, 0, 2, person(2)) else { unreachable!() };
    form[9] = N(126);
    x.request(2, person(2), (op::RETURN, 1), S(form.clone()), 0x34b5);
    assert_eq!(count(&x, work).unwrap(), before);
    assert_eq!(word(&record(&x, 0x1764, &key).unwrap(), 4), 4);

    form[9] = N(125);
    x.request(2, person(2), (op::RETURN, 1), S(form.clone()), 0);
    check_holding(&x, work, &[(1, 200), (1, 100)]);
    let c = count(&x, work).unwrap();
    assert_eq!((word(&c, 4), word(&c, 12)), (0, 2));
    assert_eq!(&c[20..], list(&[(2, 100)]));
    assert_eq!(word(&record(&x, 0x1764, &key).unwrap(), 4), 2);
    x.request(2, person(2), (op::RETURN, 1), S(form), 0);
    assert!(count(&x, work).is_none());
    assert!(record(&x, 0x1764, &key).is_none());
    check_holding(&x, work, &PURCHASES);
}

#[test]
fn the_original_lots_come_back_on_expiry_without_a_mint() {
    let (mut x, work, e) = buy_and_export();
    x.now = e.expires_at * 1000;
    next_head(&mut x, e.expires_at, &[]);
    x.request(2, person(2), (op::RECLAIM, 1), S(vec![N(1), N(1)]), 0);
    check_holding(&x, work, &PURCHASES);
    assert!(record(&x, 0x1762, &TRANSIT).is_none());
    assert!(count(&x, work).is_none());
}
