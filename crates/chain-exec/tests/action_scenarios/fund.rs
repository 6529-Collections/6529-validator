//! Signed operations, fees, compact witnesses and duplicate handling all
//! use the common action harness. Compare net balances after adding fees
//! back exactly once, and inspect locked amounts separately.
use super::*;
use chain_exec::handlers::{beyond::fund, market};
use chain_tx::beyond::authority::empty;
pub(crate) use subscriptions::cleanup::runtime::{change as switch_change, numbered_run, replay_walk};

const COIN: u128 = 1_000_000_000_000_000_000;
const CLASS: u128 = 1;

fn custody(x: &Run, w: B32, i: u8) -> u128 {
    let account = ids::derived_id(&w, i.into(), 0x1b40);
    money::balance(&x.s, HolderKind::Escrow, &account, &x.cur()).unwrap()
}

fn loan(x: &mut Run) -> B32 {
    // An existing edition with a single numbered unit and a ten percent
    // resale right. No debt, hold or listing is part of this opening state.
    let root = x.units(W, 1, 1, true);
    let bind = market::unit_bind(&root, 1, 1, &x.unit(W, 1));
    let terms = S(vec![
        b(W),
        N(1),
        N(1),
        b(x.cur()),
        N(1000),
        N(1100),
        N(1500),
        N((30 * DAY).into()),
        N((T + DAY).into()),
        N((10 * DAY).into()),
        N(2000),
        N(0),
        z(),
        b(bind),
    ]);
    let offer = x.pay(1, 0x1452, terms);
    let id = ids::object_id(&offer, 0, 0x1740);
    x.pay(2, 0x1453, S(vec![b(id), N(1), N(1000), N(0), N(0), b(bind), N(100)]));
    id
}
fn sale(hold: B32, reserve: u128) -> Value {
    let lender = hold != ZERO32;
    S(vec![
        b(W),
        N(1),
        N(1),
        b(hold),
        N(u128::from(lender)),
        N(reserve),
        N(if lender { 0 } else { (T + DAY).into() }),
        N(u128::from(lender)),
    ])
}

#[test]
fn bids_return_and_the_sale_pays_the_debt_once_before_the_borrower() {
    let mut x = Run::new();
    let lien = loan(&mut x);
    let list = |n| sale(ZERO32, n);
    x.attempt(1, 0x188e, list(1200), 0x389b);
    let id = ids::object_id(&x.pay(1, 0x188e, list(1300)), 0, 0x1721);
    x.attempt(1, 0x188e, list(1300), 0x389a);
    let bid = |n| S(vec![b(id), N(n), fee()]);
    x.attempt(1, 0x1423, bid(1400), 0x3407);
    x.pay(3, 0x1423, bid(1400));
    assert_eq!(x.cash(3), BAL - 1400);
    x.pay(4, 0x1423, bid(1500));
    assert_eq!(x.cash(3), BAL);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 1500);
    x.now = T + DAY;
    x.pay(5, 0x1424, S(vec![b(id)]));
    let u = x.unit(W, 1);
    assert_eq!((u.holder, u.flags & 8, u.lock_ref), (addr(4), 0, ZERO32));
    assert_eq!(x.cash(4), BAL - 1500);
    assert_eq!(x.cash(5), BAL + 150);
    assert_eq!(x.principal_cash(2), BAL - 1000 + 1100);
    assert_eq!(x.principal_cash(1), BAL + 250);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    assert!(!fund::sale_exists(&x.s, &id).unwrap());
    assert_eq!(fund::lien_opened(&x.s, &lien).unwrap(), 0);
    x.attempt(5, 0x1424, S(vec![b(id)]), 0x1002);
}

#[test]
fn cure_returns_every_bid_and_removes_the_sale() {
    let mut x = Run::new();
    let lien = loan(&mut x);
    let id = ids::object_id(&x.pay(1, 0x188e, sale(ZERO32, 1300)), 0, 0x1721);
    x.pay(3, 0x1423, S(vec![b(id), N(1300), fee()]));
    x.pay(1, 0x1454, S(vec![b(lien), N(2), N(1100), N(0)]));
    assert_eq!(x.cash(3), BAL);
    assert_eq!(x.principal_cash(1), BAL - 1100);
    assert_eq!(x.unit(W, 1).holder, addr(1));
    assert!(!fund::sale_exists(&x.s, &id).unwrap());
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
}

#[test]
fn lender_must_wait_and_cannot_inflate_the_reserve() {
    let mut x = Run::new();
    let lien = loan(&mut x);
    let call = S(vec![b(lien), N(3), N(0), N(0)]);
    x.now = T + 30 * DAY;
    x.pay(2, 0x1454, call);
    x.attempt(2, 0x188e, sale(lien, 1222), 0x3497);
    x.now += 10 * DAY;
    x.attempt(2, 0x188e, sale(lien, 1223), 0x389b);
    let id = ids::object_id(&x.pay(2, 0x188e, sale(lien, 1222)), 0, 0x1721);
    x.attempt(2, 0x1454, S(vec![b(lien), N(4), N(0), N(100)]), 0x389a);
    x.now += 10 * DAY;
    x.pay(7, 0x1424, S(vec![b(id)]));
    assert!(!fund::sale_exists(&x.s, &id).unwrap());
    assert_eq!(x.unit(W, 1).lock_ref, lien);
}
// Exercise the clock adapter separately from the court's authorization.
// The 1740, 1753 and signed prior claim bytes must stay unchanged across
// both notices. CALL and REFINANCE themselves are signed transactions.
fn shift(x: &mut Run, lien: B32, sign: u8, days: u64) {
    use chain_exec::{consensus::NoRosters, handlers::Cx, meter::Meter, signer::Signer};
    let u = x.unit(W, 1);
    let legacy = |x: &Run| {
        let key = |f: u16| keys::KeyBuilder::new(f).b32(&lien);
        [key(0x1740).build(), key(0x1753).build(), key(0x1756).u8(1).build()].map(|k| x.s.get(&k).unwrap().unwrap())
    };
    let before = legacy(x);
    let cx = Cx {
        header: &TxHeader { principal: person(1), key_id: addr(1), ..Default::default() },
        tx_id: &[68; 32],
        signer: &Signer::Wallet { address: wallet(1).address() },
        block: &Block { height: x.height, time_ms: x.now },
        params: &x.p,
        tdh: &x.lists,
        rosters: &NoRosters,
        meter: &Meter::unlimited(),
        fee: None,
        entry_ordinal: &EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    fund::lien_stop_note(&mut x.s, &cx, &u, sign, days * DAY).unwrap();
    assert_eq!(before, legacy(x));
}
#[test]
fn early_release_moves_only_the_elapsed_days_and_refinance_observes_the_shift() {
    let mut x = Run::new();
    let id = loan(&mut x);
    x.now = T + 29 * DAY;
    shift(&mut x, id, 0, 10);
    x.now += DAY;
    shift(&mut x, id, 1, 9);
    assert_eq!(fund::held_ms(&x.s, &id).unwrap(), DAY);
    let call = || S(vec![b(id), N(3), N(0), N(0)]);
    x.attempt(2, 0x1454, call(), 0x3497);
    x.now = T + 31 * DAY;
    x.pay(2, 0x1454, call());
    shift(&mut x, id, 0, 5);
    x.now += 3 * DAY;
    shift(&mut x, id, 1, 2);
    x.now = T + 43 * DAY;
    let work: Work = typed::get(&x.s, &keys::work(&W)).unwrap();
    let bind = market::unit_bind(&market::work_bind(&W, &work), 1, 1, &x.unit(W, 1));
    x.pay(3, 0x1453, S(vec![b(id), N(2), N(1100), N(0), N(1), b(bind), N(110)]));
    assert_eq!(x.principal_cash(3), BAL - 1100);
    x.now = T + 73 * DAY - 1;
    x.attempt(3, 0x1454, call(), 0x3497);
    x.now += 1;
    x.pay(3, 0x1454, call());
}
#[path = "fund/carry.rs"]
pub(super) mod carry;
#[path = "fund/cash.rs"]
pub(super) mod cash;
#[path = "fund/rank.rs"]
mod rank;
#[path = "fund/receipts.rs"]
mod receipts;
#[path = "fund/subscriptions.rs"]
mod subscriptions;
#[path = "fund/window.rs"]
mod window;
