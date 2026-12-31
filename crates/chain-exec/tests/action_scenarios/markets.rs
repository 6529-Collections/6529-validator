use super::*;
#[path = "markets/capped.rs"]
mod capped;
#[path = "markets/gated.rs"]
mod gated;
#[path = "markets/ownership.rs"]
mod ownership;
#[path = "markets/tariff.rs"]
mod tariff;
use chain_exec::{
    handlers::market,
    typed::{Covenant, Power, Unit},
};

impl Run {
    pub(super) fn units(&mut self, id: B32, owner: u8, q: u64, royalty: bool) -> B32 {
        self.create_lot(id, owner, q);
        let mut w = typed::get::<Work, _>(&self.s, &keys::work(&id)).unwrap();
        w.mutability = no::mutability::FROZEN;
        typed::put(&mut self.s, &keys::work(&id), &w).unwrap();
        let mut c = typed::get::<NftClass, _>(&self.s, &keys::nft_class(&id, 1)).unwrap();
        if !royalty {
            c.resale = Resale::default()
        }
        c.numbering = no::numbering::AT_MINT;
        typed::put(&mut self.s, &keys::nft_class(&id, 1), &c).unwrap();
        for serial in 1..=q {
            typed::put(
                &mut self.s,
                &keys::unit(&id, 1, serial),
                &Unit {
                    holder: addr(owner),
                    status: Unit::HELD,
                    holder_count: 1,
                    acquired_ms: T - 1,
                    ..Default::default()
                },
            )
            .unwrap();
        }
        market::work_bind(&id, &w)
    }
    pub(super) fn unit(&self, id: B32, sn: u64) -> Unit {
        typed::get(&self.s, &keys::unit(&id, 1, sn)).unwrap()
    }
}

#[test]
fn no_sale_unlocks_the_whole_lot() {
    let mut x = Run::new();
    let id = x.listing(1, T + 900_000);
    assert_eq!(x.holding(W, 1).locked, 2);
    x.now += 1;
    x.pay(1, 0x1424, S(vec![b(id)]));
    let holding = x.holding(W, 1);
    assert_eq!((holding.quantity, holding.locked), (2, 0));
    assert_eq!(x.cash(1), BAL);
}

#[test]
fn buyer_pays_for_one_match_and_collects_unused_backing() {
    let mut x = Run::new();
    let bind = x.units(W, 1, 3, false);
    let clauses = L(vec![S(vec![N(1), N(0), N(2), N(3)]), S(vec![N(3), N(0), N(0), N(0)])]);
    let body = S(vec![b(W), N(1), N(2), N(100), b(x.cur()), N((T + 1_000_000).into()), z(), fee(), b(bind), clauses]);
    closed_work(&mut x, 2, 0x142d, &body);
    let offer = x.pay(2, 0x142d, body);
    let id = ids::object_id(&offer, 0, 0x1728);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 200);
    let fill = |sn| S(vec![b(id), N(sn), N(100), fee()]);
    x.now += 10;
    x.attempt(1, 0x142e, fill(1), 0x3445);
    assert_eq!(x.unit(W, 1).holder, addr(1));
    x.pay(1, 0x142e, fill(2));
    assert_eq!(x.unit(W, 2).holder, addr(2));
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 100);
    let ended = x.expiry_branch(0x0f8e);
    assert_eq!(held_money::held(&ended.s, &id, &ended.cur()).unwrap(), 0);
    assert_eq!((ended.cash(1), ended.cash(2)), (BAL + 100, BAL - 100));
    assert_eq!((ended.unit(W, 2).holder, ended.unit(W, 3).holder), (addr(2), addr(1)));
    let cancel = || S(vec![L(vec![S(vec![N(2), b(id)])])]);
    x.attempt(1, 0x142f, cancel(), 0x1004);
    x.pay(2, 0x142f, cancel());
    assert_eq!(x.cash(2), BAL - 100);
    assert_eq!(x.cash(1), BAL + 100);
    assert_eq!(x.unit(W, 3).holder, addr(1));
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
}

#[test]
fn both_directions_of_a_two_unit_basket() {
    for buy in [false, true] {
        let mut x = Run::new();
        let tag = x.units(W, 1, 2, true);
        let mut digest = Abi::tagged("6529.NftLotBind.v1");
        for sn in 1..=2 {
            digest = digest.bytes32(&market::unit_bind(&tag, 1, sn, &x.unit(W, sn)));
        }
        let maker = if buy { 2 } else { 1 };
        let body = S(vec![
            N(maker.into()),
            b(W),
            N(1),
            L(vec![N(1), N(2)]),
            N(2),
            N(100),
            b(x.cur()),
            L(vec![]),
            N((T + 900_000).into()),
            z(),
            fee(),
            b(digest.hash()),
            N(0),
        ]);
        closed_work(&mut x, maker, 0x142b, &body);
        let tx = x.pay(maker, 0x142b, body);
        let id = ids::object_id(&tx, 0, 0x1727);
        assert_eq!(x.unit(W, 2).lock_ref, if buy { ZERO32 } else { id });
        let ended = x.expiry_branch(0x0f8d);
        assert_eq!(held_money::held(&ended.s, &id, &ended.cur()).unwrap(), 0);
        assert_eq!((ended.cash(1), ended.cash(2)), (BAL, BAL));
        for sn in 1..=2 {
            let unit = ended.unit(W, sn);
            assert_eq!((unit.holder, unit.lock_ref), (addr(1), ZERO32));
        }
        let take = |limit| S(vec![b(id), L(vec![]), L(vec![]), L(vec![]), N(limit), fee()]);
        x.now += 10;
        let second = keys::unit(&W, 1, 2);
        let before = x.unit(W, 2);
        typed::put(&mut x.s, &second, &Unit { content_version: 1, ..before.clone() }).unwrap();
        x.attempt(3 - maker, 0x142c, take(200), chain_tx::codes::STALE_VERSION);
        assert_eq!(x.unit(W, 1).holder, addr(1));
        assert_eq!(x.unit(W, 2).holder, addr(1));
        assert_eq!(x.cash(1), BAL);
        typed::put(&mut x.s, &second, &before).unwrap();
        x.pay(3 - maker, 0x142c, take(if buy { 180 } else { 200 }));
        for sn in 1..=2 {
            let u = x.unit(W, sn);
            assert_eq!((u.lock_ref, u.holder), (ZERO32, addr(2)));
        }
        assert_eq!(x.cash(1), BAL + 180);
        assert_eq!(x.cash(2), BAL - 200);
        assert_eq!(x.cash(5), BAL + 20);
        assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    }
}

fn uniform_sale(x: &mut Run, price: u128, cap: u64) {
    let w = Work {
        birth_currency: x.cur(),
        status: Work::OPEN,
        conservation_tier: no::tier::CONSERVATION_WAIVED,
        ..Default::default()
    };
    let c = NftClass {
        binding: no::binding::FREE,
        variation: no::variation::IDENTICAL,
        numbering: no::numbering::AT_MINT,
        supply_rule: no::supply::MARKET,
        sale_handler: no::sale::UNIFORM,
        cap,
        start_ms: T - 1,
        end_ms: T + 200,
        price,
        pay_asset: x.cur(),
        ..Default::default()
    };
    typed::put(&mut x.s, &keys::work(&W), &w).unwrap();
    typed::put(&mut x.s, &keys::nft_class(&W, 1), &c).unwrap();
    let power =
        Power { power: no::power::MINT, holder: no::holder::CREATOR, rule: no::rule::PRIMARY, ..Default::default() };
    typed::put(&mut x.s, &keys::covenant(&W), &Covenant { delay_days: 1, powers: vec![power] }).unwrap();
    let share = no::Share { recipient_kind: no::recipient::ADDRESS, recipient: addr(5), bps: 10_000 };
    typed::put(&mut x.s, &keys::split(&W, no::split::PRIMARY), &Split { shares: vec![share] }).unwrap();
}

#[test]
fn uniform_price_sale_refunds_the_loser_and_surplus() {
    const PRICE: u128 = 1_000_000_000_000_000;
    let mut x = Run::new();
    uniform_sale(&mut x, PRICE, 2);
    let mut bids = vec![];
    for i in 2..=4 {
        let level = u128::from(i == 4);
        let price = PRICE * (100 + 5 * level) / 100;
        let tx = x.pay(i, 0x1425, S(vec![b(W), N(1), N(level), N(1), N(price), fee()]));
        let bid = ids::object_id(&tx, 0, 0x1723);
        assert_eq!(held_money::held(&x.s, &bid, &x.cur()).unwrap(), price);
        bids.push(bid);
    }
    bids.sort();
    let finish = || S(vec![b(W), N(1), L(bids.iter().map(Value::b32).collect())]);
    x.now = T + 199;
    x.attempt(8, 0x1426, finish(), 0x3415);
    assert_eq!(x.cash(5), BAL);
    x.now = T + 200;
    x.attempt(6, 0x1425, S(vec![b(W), N(1), N(0), N(1), N(PRICE), fee()]), 0x3415);
    assert_eq!(x.cash(6), BAL);
    x.pay(8, 0x1426, finish());
    assert_eq!(x.cash(5), BAL + 2 * PRICE);
    assert_eq!(x.cash(4), BAL - PRICE);
    assert_eq!(x.cash(2) + x.cash(3), 2 * BAL - PRICE);
    let high = addr(4);
    let holders = [x.unit(W, 1).holder, x.unit(W, 2).holder];
    assert!(holders.contains(&high));
    assert!(holders.contains(&addr(2)) || holders.contains(&addr(3)));
    for id in bids {
        assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    }
}

fn closed_work(x: &mut Run, maker: u8, code: u16, body: &Value) {
    let key = keys::work(&W);
    let mut work: Work = typed::get(&x.s, &key).unwrap();
    assert_eq!(work.status, Work::OPEN);
    work.status = Work::DRAFT;
    typed::put(&mut x.s, &key, &work).unwrap();
    x.attempt(maker, code, body.clone(), chain_tx::codes::WORK_NOT_OPEN);
    assert_eq!(x.cash(maker), BAL);
    assert_eq!(x.unit(W, 2).lock_ref, ZERO32);
    work.status = Work::OPEN;
    typed::put(&mut x.s, &key, &work).unwrap();
}

#[test]
fn auction_window_is_limited_to_thirty_days() {
    let mut x = Run::new();
    let tag = x.create_lot(W, 1, 2);
    let currency = x.cur();
    let auction =
        |end: u64| S(vec![N(1), b(W), N(1), N(0), N(2), N(100), b(currency), N(0), N(end.into()), fee(), b(tag), N(0)]);
    x.attempt(1, 0x1422, auction(T + 30 * DAY + 1), chain_tx::codes::LIMIT);
    assert_eq!(x.holding(W, 1).locked, 0);
    x.pay(1, 0x1422, auction(T + 30 * DAY));
    assert_eq!(x.holding(W, 1).locked, 2);
}
