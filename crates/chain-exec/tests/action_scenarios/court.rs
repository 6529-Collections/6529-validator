//! A court and two classes on the combined test clock. The starting draft
//! names a controller, a separate court party and the powers held by each.
//! Orders, acceptance, issuance and changes of custody use signed requests.
use super::*;
use chain_exec::{
    handlers::beyond::{
        authority::{put_terms, Party, WorkTerms},
        court::{self as rules, records as rr, Leave},
    },
    typed::{Covenant, Power, Unit},
};
use chain_tx::beyond::authority::empty;

const MANIFEST: B32 = [68; 32];
const REASON: B32 = [74; 32];
const COIN: u128 = 1_000_000_000_000_000_000;
pub(super) fn draft() -> Run {
    let mut x = Run::new();
    let item = Work {
        maker: person(1),
        controller: person(1),
        creators: vec![person(1)],
        birth_currency: x.cur(),
        status: Work::DRAFT,
        expires_ms: T + DAY,
        manifest_hash: MANIFEST,
        class_count: 2,
        accepted: 1,
        mutability: 1,
        no_export: 1,
        ..Default::default()
    };
    typed::put(&mut x.s, &keys::work(&W), &item).unwrap();
    let cov = Covenant {
        delay_days: 1,
        powers: [1, 2, 9, 10, 11]
            .into_iter()
            .map(|power| Power { power, holder: if power == 11 { 7 } else { 2 }, ..Default::default() })
            .collect(),
    };
    typed::put(&mut x.s, &keys::covenant(&W), &cov).unwrap();
    let terms = WorkTerms {
        profile: 1,
        features: (1 << 14) - 1,
        parties: vec![Party { kind: 1, reference: person(2), ..Default::default() }],
    };
    put_terms(&mut x.s, &W, &terms).unwrap();
    for which in [no::split::PRIMARY, no::split::RESALE] {
        typed::put(
            &mut x.s,
            &keys::split(&W, which),
            &Split { shares: vec![no::Share { recipient_kind: 2, recipient: addr(1), bps: 10_000 }] },
        )
        .unwrap();
    }
    for c in [1, 2] {
        let class = NftClass {
            role: 7,
            variation: 1,
            supply_rule: 1,
            cap: 100,
            numbering: c,
            binding: 1,
            storage: 1,
            gift_rule: 1,
            ..Default::default()
        };
        typed::put(&mut x.s, &keys::nft_class(&W, c), &class).unwrap();
    }
    x
}

pub(super) fn declare(refund: u128, window: u128) -> Value {
    reach_terms(refund, window, 1)
}
fn reach_terms(refund: u128, window: u128, step: u128) -> Value {
    let scopes = vec![
        S(vec![
            N(9),
            N(0),
            N(0),
            N(0),
            N(u128::from(refund != 0)),
            N(refund),
            N(u128::from(refund != 0)),
            N(0),
            N(window),
            N(0),
            N(0),
            N(0),
            N(0),
        ]),
        S(vec![N(10), N(0), N(0), N(0), N(0), N(0), N(0), N(0), N(0), N(5000 * step), N(1000 * step), N(0), N(0)]),
        S(vec![N(11), N(0), N(0), N(0), N(0), N(0), N(0), N(0), N(0), N(100 * step), N(0), N(2000 * step), N(0)]),
    ];
    S(vec![
        b(W),
        N(1),
        N(31),
        N(1),
        N(10000 * step),
        N(20000 * step),
        N(2000 * step),
        N(10000 * step),
        N(20000 * step),
        N(2000 * step),
        L(scopes),
    ])
}
pub(super) fn issue(c: u128, q: u128) -> Value {
    S(vec![b(W), N(c), L(vec![S(vec![N(2), b(addr(3)), N(q)])]), N(0), N(0), N(0), empty()])
}
fn open(x: &mut Run, refund: u128, window: u128) {
    x.pay(1, 0x1840, declare(refund, window));
    let draft = typed::get::<Work, _>(&x.s, &keys::work(&W)).unwrap();
    assert_eq!(draft.accepted, 0);
    assert_eq!(draft.court, ids::derived_id(&W, 0, rr::REACH));
    assert_eq!(rules::court_of(&x.s, &W).unwrap(), 1);
    let hash = chain_exec::handlers::beyond::draft_commitment(&x.s, &W).unwrap();
    x.request(1, person(1), (0x1410, 2), S(vec![b(W), b(MANIFEST), N(2), N(0), N(1), b(hash)]), 0);
    x.request(1, person(1), (0x1408, 2), issue(1, 10), 0);
    x.request(1, person(1), (0x1408, 2), issue(2, 3), 0);
    assert_eq!(x.holding(W, 3).quantity, 10);
    assert_eq!(unit(x, 1).holder, addr(3));
}
fn unit(x: &Run, serial: u64) -> Unit {
    typed::get::<Unit, _>(&x.s, &keys::unit(&W, 2, serial)).unwrap()
}
pub(super) fn opened() -> Run {
    let mut x = draft();
    open(&mut x, 0, 0);
    x
}
pub(super) fn numbered(serial: u128) -> Value {
    S(vec![N(2), N(serial), b(person(3)), N(1)])
}
pub(super) fn pooled(q: u128) -> Value {
    S(vec![N(1), N(0), b(person(3)), N(q)])
}
pub(super) fn stop(ms: u128, rows: Vec<Value>) -> Value {
    S(vec![b(W), b(REASON), N(ms), L(rows), empty()])
}
fn lift(rows: Vec<Value>, mask: u128) -> Value {
    S(vec![b(W), b(REASON), L(rows), N(mask), N(0), L(vec![]), empty()])
}
fn clear(early: u128) -> Value {
    S(vec![b(W), N(2), N(1), z(), N(early), empty()])
}

#[test]
fn declare_find_and_narrow() {
    let mut x = draft();
    x.attempt(2, 0x1840, declare(0, 0), 0x1004);
    open(&mut x, 0, 0);
    x.attempt(1, 0x1840, declare(0, 0), 0x3410);
    let find = |status, reference| S(vec![b(W), N(2), N(1), N(status), b(REASON), b([reference; 32]), empty()]);
    let start = unit(&x, 1).nonce;
    x.attempt(1, 0x1848, find(1, 41), 0x1004);
    x.pay(2, 0x1848, find(1, 41));
    x.pay(2, 0x1848, find(1, 42));
    assert_eq!(unit(&x, 1).nonce, start + 1);
    let id = x.pay(2, 0x1848, find(2, 43));
    let finding = rr::Finding::load(&x.s, &rr::subject_key(rr::FINDING, &W, 2, 1)).unwrap().unwrap();
    assert_eq!((finding.status, finding.act, finding.count), (2, id, 3));
    assert_eq!(unit(&x, 1).nonce, start + 2);
    let limit = |ms| S(vec![b(W), N(1), N(0), N(2), N(ms), empty()]);
    x.attempt(2, 0x1841, limit(10001), 0x384d);
    x.pay(2, 0x1841, limit(1000));
    x.attempt(2, 0x1841, limit(500), 0x3850);
    let k = rr::term_key(&W, 1, 0);
    let change = rr::Narrowing::load(&x.s, &k).unwrap().unwrap();
    assert_eq!((change.ms, change.by, change.value), (T + DAY, person(2), 1000));
    x.now += DAY - 1;
    x.pay(2, 0x1842, stop(1001, vec![numbered(1)]));
    x.now += 1;
    x.attempt(2, 0x1842, stop(1001, vec![numbered(2)]), 0x3846);
    x.pay(2, 0x1842, stop(1000, vec![numbered(2)]));
    assert_eq!(rules::stop_dormant(&x.s, &W, 2, 1, &addr(3), x.now).unwrap(), 1);
    x.pay(2, 0x1841, limit(500));
    assert_eq!(rr::Reach::get(&x.s, &W).unwrap().unwrap().stop, 1000);
    assert_eq!(rr::Narrowing::load(&x.s, &k).unwrap().unwrap().value, 500);
}

fn halt(x: &Run) -> rr::Stop {
    rr::Stop::load(&x.s, &rr::subject_key(rr::UNIT_STOP, &W, 2, 1)).unwrap().unwrap()
}
fn floor(x: &Run) -> rr::Stop {
    rr::Stop::load(&x.s, &rr::key(rr::HOLDING_STOP, &W).u8(1).b32(&person(3)).build()).unwrap().unwrap()
}

#[test]
fn shared_signers_cannot_clear_early_without_the_power() {
    use crate::identity::shared_works::{check, pair};
    let mut x = opened();
    let id = pair(&mut x, true);
    x.pay(1, 0x184a, stop(500, vec![numbered(1)]));
    check(&mut x, id, 0x184b, clear(1), 0x3412);
    check(&mut x, id, 0x184b, clear(0), 0x384f);
    assert_ne!(unit(&x, 1).flags & 64, 0);
    x.now += 500;
    check(&mut x, id, 0x184b, clear(0), 0);
    assert_eq!(unit(&x, 1).flags & 64, 0);
}

#[test]
fn split_orders_expiry_and_housekeeping() {
    let mut x = opened();
    let start = unit(&x, 1).nonce;
    x.attempt(2, 0x1842, stop(2000, vec![numbered(99)]), 0x384a);
    x.pay(2, 0x1842, stop(2000, vec![pooled(4), numbered(1), numbered(99)]));
    assert_eq!((unit(&x, 1).nonce, halt(&x).c_used), (start + 1, 2000));
    assert!(rules::may_leave(&x.s, &W, 1, 0, &addr(3), 6, x.now, Leave::Send).is_ok());
    assert!(rules::may_leave(&x.s, &W, 1, 0, &addr(3), 7, x.now, Leave::Send).is_err());
    assert!(rules::may_leave(&x.s, &W, 2, 1, &addr(3), 1, x.now, Leave::List).is_err());
    x.attempt(1, 0x184a, stop(5001, vec![numbered(1)]), 0x384a);
    x.pay(1, 0x184a, stop(3000, vec![pooled(6), numbered(1)]));
    assert_eq!(unit(&x, 1).flags & 96, 96);
    assert_eq!(floor(&x).floor(x.now), 6);
    x.attempt(3, 0x184b, clear(0), 0x384f);
    x.attempt(3, 0x184b, clear(1), 0x3412);
    x.now += 500;
    x.attempt(2, 0x1843, lift(vec![pooled(0), numbered(2)], 1), 0x384a);
    assert_eq!(floor(&x).c_until, T + 2000);
    x.pay(2, 0x1843, lift(vec![pooled(0), numbered(1)], 1));
    assert_eq!((halt(&x).c_used, halt(&x).c_again), (500, T + 4000));
    assert_eq!(floor(&x).floor(x.now), 6);
    assert_eq!(unit(&x, 1).flags & 96, 64);
    x.pay(1, 0x184b, clear(1));
    assert_eq!(unit(&x, 1).flags & 96, 0);
    x.attempt(1, 0x184a, stop(500, vec![numbered(1)]), 0x384a);
    x.now = T + 4000;
    x.pay(1, 0x184a, stop(500, vec![numbered(1)]));
    x.now += 500;
    assert_ne!(unit(&x, 1).flags & 64, 0);
    assert!(rules::may_leave(&x.s, &W, 2, 1, &addr(3), 1, x.now, Leave::Send).is_ok());
    x.pay(5, 0x184b, clear(0));
    assert_eq!(unit(&x, 1).flags & 64, 0);
    assert_eq!(halt(&x).f_again, T + 5500);
    x.now += 1000;
    x.pay(5, 0x184b, clear(0));
    assert!(rr::Stop::load(&x.s, &rr::subject_key(rr::UNIT_STOP, &W, 2, 1)).unwrap().is_none());
}

pub(super) fn recover(t: Value, to: u8) -> Value {
    S(vec![b(W), b(REASON), t, L(vec![]), L(vec![]), N(1), b(person(to)), empty(), N(0)])
}
pub(super) fn take(serial: u128, q: u128, cut: Vec<Value>) -> Value {
    let (class, holder) = if serial == 0 { (1, b(person(3))) } else { (2, z()) };
    S(vec![b(W), N(class), N(serial), holder, N(q), L(vec![]), L(cut), L(vec![]), N(0), N(0)])
}
#[test]
fn take_only_during_the_offered_window() {
    let mut x = opened();
    x.attempt(2, 0x1844, recover(numbered(1), 3), 0x3408);
    x.pay(2, 0x1844, recover(numbered(1), 4));
    x.pay(2, 0x1844, recover(numbered(2), 4));
    x.attempt(2, 0x1844, recover(numbered(1), 5), 0x3851);
    x.attempt(2, 0x1842, stop(4000, vec![numbered(1)]), 0x384a);
    assert_eq!((halt(&x).take_from, halt(&x).take_until), (T + 100, T + 2100));
    x.now += 99;
    x.attempt(4, 0x1845, take(1, 1, vec![]), 0x384b);
    x.now += 1;
    x.attempt(5, 0x1845, take(1, 1, vec![]), 0x1004);
    x.attempt(4, 0x1845, take(1, 1, vec![b([33; 32])]), 0x3853);
    assert_eq!(unit(&x, 1).holder, addr(3));
    x.pay(4, 0x1845, take(1, 1, vec![]));
    assert_eq!((unit(&x, 1).holder, unit(&x, 1).acquired_ms), (addr(4), x.now));
    assert_eq!(unit(&x, 1).flags & 96, 0);
    assert_eq!(typed::get::<Holding, _>(&x.s, &keys::holding(&W, 2, &addr(3))).unwrap().quantity, 2);
    assert_eq!(typed::get::<Holding, _>(&x.s, &keys::holding(&W, 2, &addr(4))).unwrap().quantity, 1);
    x.attempt(4, 0x1845, take(1, 1, vec![]), 0x384a);
    x.now = T + 2100;
    x.attempt(4, 0x1845, take(2, 1, vec![]), 0x384a);
    assert_eq!(unit(&x, 2).holder, addr(3));
}

#[test]
fn pooled_take_in_parts_keeps_the_remaining_floor() {
    let mut x = opened();
    x.pay(1, 0x184a, stop(3000, vec![pooled(8)]));
    x.pay(2, 0x1844, recover(pooled(6), 4));
    x.now += 100;
    x.pay(4, 0x1845, take(0, 2, vec![]));
    let h = floor(&x);
    assert_eq!((h.take_qty, h.c_qty, h.f_qty, h.floor(x.now)), (4, 4, 6, 6));
    x.attempt(4, 0x1845, take(0, 5, vec![]), 0x3405);
    x.pay(4, 0x1845, take(0, 4, vec![]));
    assert_eq!((x.holding(W, 3).quantity, x.holding(W, 4).quantity), (4, 6));
    assert_eq!((floor(&x).recipient, floor(&x).floor(x.now)), (ZERO32, 2));
}

fn funded() -> Run {
    funded_with(5 * COIN)
}
fn funded_with(amount: u128) -> Run {
    let mut x = draft();
    open(&mut x, amount, 0);
    fund_account(&mut x, W);
    x
}

fn fund_account(x: &mut Run, w: B32) {
    fund_with_pauses(x, w, 1);
}
fn fund_with_pauses(x: &mut Run, w: B32, step: u128) {
    x.pay(
        1,
        0x1880,
        S(vec![
            b(w),
            N(1),
            N(0),
            N(1),
            b(x.cur()),
            N(80),
            N(0),
            N(0),
            z(),
            N(0),
            N(0),
            N(0),
            N(0),
            N(0),
            N(0),
            N(0),
            N(30000 * step),
            N(90000 * step),
            N(1000 * step),
            N(2),
            N(100 * COIN),
            b([42; 32]),
            empty(),
        ]),
    );
    x.pay(1, 0x1881, S(vec![b(w), N(1), b(x.cur()), N(50 * COIN)]));
    assert_eq!(x.principal_cash(1), BAL - 50 * COIN);
}
#[test]
fn paused_issue_and_capped_account_payment() {
    let mut x = funded();
    let pause = |ms| S(vec![b(W), b(REASON), N(ms), N(1), L(vec![N(1)]), empty()]);
    x.attempt(2, 0x1846, pause(10001), 0x3846);
    x.pay(2, 0x1846, pause(7000));
    assert!(rules::issue_paused(&x.s, &W, x.now).unwrap());
    x.request(1, person(1), (0x1408, 2), issue(1, 1), 0x3844);
    x.now += 70;
    x.pay(2, 0x1843, S(vec![b(W), b(REASON), L(vec![]), N(1), N(1), L(vec![N(1)]), empty()]));
    let r = rr::Reach::get(&x.s, &W).unwrap().unwrap();
    assert_eq!((r.pause_used, r.pause_again), (70, T + 9000));
    assert!(!rules::issue_paused(&x.s, &W, x.now).unwrap());
    x.request(1, person(1), (0x1408, 2), issue(1, 1), 0);
    assert_eq!(x.holding(W, 3).quantity, 11);
    let pay = |n| S(vec![b(W), b(REASON), N(1), N(1), b(person(4)), N(n), empty()]);
    x.attempt(2, 0x1847, pay(101 * COIN), 0x3886);
    x.pay(2, 0x1847, pay(7 * COIN));
    assert_eq!(x.principal_cash(4), BAL + 7 * COIN);
    x.attempt(2, 0x1847, pay(44 * COIN), 0x3884);
    assert_eq!(x.principal_cash(4), BAL + 7 * COIN);
}
fn revoke(rows: Vec<Value>, days: Vec<Value>) -> Value {
    S(vec![b(W), b(REASON), L(rows), L(days), L(vec![]), L(vec![]), N(0), empty()])
}
#[test]
fn refunds_share_one_account_and_commit_together() {
    let mut x = funded();
    x.attempt(1, 0x1849, revoke(vec![pooled(10), numbered(1)], vec![]), 0x3845);
    assert_eq!(x.cash(3), BAL);
    assert_eq!(x.holding(W, 3).quantity, 10);
    assert_eq!(unit(&x, 1).status, Unit::HELD);
    x.pay(1, 0x1849, revoke(vec![pooled(9), numbered(1)], vec![]));
    assert_eq!(x.cash(3), BAL + 50 * COIN);
    assert_eq!(x.holding(W, 3).quantity, 1);
    assert_eq!(unit(&x, 1).status, Unit::BURNED);
    for (c, n) in [(1, 9), (2, 1)] {
        assert_eq!(typed::get::<NftClass, _>(&x.s, &keys::nft_class(&W, c)).unwrap().burned, n);
    }
    x.attempt(1, 0x1849, revoke(vec![pooled(1)], vec![]), 0x3845);
}

#[path = "court/cross.rs"]
mod cross;
pub(super) use cross::{gated_market, loaded_market, numbered_vault, place, stop_at};

#[path = "court/strip.rs"]
mod strip;

#[path = "court/bad.rs"]
mod bad;

#[path = "court/receipts.rs"]
mod receipts;

#[path = "court/wallets.rs"]
mod wallets;
