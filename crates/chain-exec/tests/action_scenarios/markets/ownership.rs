//! The court fixture opens a work, accepts its declaration and mints both
//! classes. Every subsequent stop, listing and purchase uses a signed request.
use super::*;
use crate::{
    court::{numbered, opened, pooled, stop},
    high::clear,
};
use chain_tx::{
    market_ops::{self as mo, side},
    ops::Op,
};

#[path = "full_book.rs"]
mod full_book;

fn unit(x: &Run, sn: u64) -> Unit {
    typed::get(&x.s, &keys::unit(&W, 2, sn)).unwrap()
}
fn tag(x: &Run) -> B32 {
    market::work_bind(&W, &typed::get(&x.s, &keys::work(&W)).unwrap())
}
fn list(x: &mut Run, sn: u64, qty: u64, code: u16) -> B32 {
    list_in(x, W, sn, qty, code)
}
fn list_in(x: &mut Run, w: B32, sn: u64, qty: u64, code: u16) -> B32 {
    let class_index = if sn == 0 { 1 } else { 2 };
    let work = market::work_bind(&w, &typed::get(&x.s, &keys::work(&w)).unwrap());
    let bind = if sn == 0 {
        work
    } else {
        market::unit_bind(&work, 2, sn, &typed::get(&x.s, &keys::unit(&w, 2, sn)).unwrap())
    };
    let op = Op::OrderCreate(Box::new(mo::OrderCreate {
        side: side::SELL,
        work_id: w,
        class_index,
        serial: sn,
        quantity: qty,
        unit_price: 100,
        end_unit_price: 100,
        pay_asset: x.cur(),
        expires_ms: x.now + DAY,
        bind,
        ..Default::default()
    }));
    let tx = x.request(3, ZERO32, (op.code(), 1), op.to_value(), code);
    ids::object_id(&tx, 0, keys::family::ORDER)
}

fn take(x: &mut Run, id: B32, qty: u64, code: u16) -> B32 {
    let fill = mo::OrderFill { order_ref: id, quantity: qty, limit: 100 * u128::from(qty), ..Default::default() };
    x.request(4, ZERO32, (0x140e, 1), S(fill.to_fields()), code)
}

#[test]
fn sixteen_listings_fit_one_signed_batch_and_roll_back_together() {
    let mut x = opened();
    x.request(1, person(1), (0x1408, 2), crate::court::issue(2, 13), 0);
    let mut rows = vec![];
    for serial in 1..=16 {
        let order_ref = list(&mut x, serial, 1, 0);
        let fill = mo::OrderFill { order_ref, quantity: 1, limit: 100, ..Default::default() };
        rows.push(S(fill.to_fields()));
    }
    let batch = |total| S(vec![N(1), L(rows.clone()), N(total)]);
    let t = x.signed_request(4, person(4), (0x1421, 1), batch(1_600));
    let op = Op::from_value(0x1421, &t.body).unwrap();
    let bound = chain_tx::work::admission_bound(&op, &t.signatures, &x.p.rules, false).unwrap();
    assert!(bound <= t.header.max_work, "{bound}");
    x.request(4, person(4), (0x1421, 1), batch(1_599), chain_tx::codes::FILL_LIMIT);
    assert!(clear(&mut x).is_empty());
    assert_eq!(x.cash(4), BAL);
    for serial in 1..=16 {
        assert_eq!(unit(&x, serial).holder, addr(3));
    }
    x.request(4, person(4), (0x1421, 1), batch(1_600), 0);
    let fills = clear(&mut x);
    assert_eq!(fills.len(), 16);
    assert!(fills.iter().all(|f| f.price == 100 && f.units == 1));
    assert_eq!(x.cash(4), BAL - 1_600);
    for serial in 1..=16 {
        let u = unit(&x, serial);
        assert_eq!((u.holder, u.lock_ref), (addr(4), ZERO32));
    }
}

#[test]
fn listing_and_delivery_each_obey_the_longer_of_the_two_stops() {
    let mut x = opened();
    x.pay(2, 0x1842, stop(1000, vec![numbered(1)]));
    let failed = list(&mut x, 1, 1, 0x3842);
    assert!(!records::exists(&x.s, &keys::order(&failed)).unwrap());
    assert_eq!(unit(&x, 1).lock_ref, ZERO32);
    x.now += 1000;
    let id = list(&mut x, 1, 1, 0);
    x.pay(1, 0x184a, stop(3000, vec![numbered(1)]));
    x.pay(2, 0x1842, stop(1000, vec![numbered(1)]));
    x.now += 2999;
    take(&mut x, id, 1, 0x3842);
    assert_eq!((x.cash(4), unit(&x, 1).lock_ref), (BAL, id));
    x.now += 1;
    take(&mut x, id, 1, 0);
    let rows = clear(&mut x);
    assert_eq!((rows[0].units, rows[0].back), (1, 0));
    let won = unit(&x, 1);
    assert_eq!((won.holder, won.flags & (market::LOCKED | 0x60), won.lock_ref), (addr(4), 0, ZERO32));
    assert_eq!((x.cash(4), x.cash(3)), (BAL - 100, BAL + 100));
}

#[test]
fn a_child_stop_blocks_the_parent_at_delivery_until_it_expires() {
    use crate::court::{loaded_market, stop_at};
    let mut x = Run::new();
    let w = loaded_market(&mut x);
    let part = |x: &Run, n| typed::get::<Unit, _>(&x.s, &keys::unit(&w, 2, n)).unwrap();
    let original = part(&x, 1).vault_hash;
    assert_ne!(original, ZERO32);
    x.pay(2, 0x1842, stop_at(w, 2, 500));
    let child = part(&x, 2);
    assert_eq!(child.lock_ref, market::unit_id(&w, 2, 1));
    // The child stays in the vault. The reservation charges for its
    // walk, but the stop blocks transfer only when the book clears.
    let id = list_in(&mut x, w, 1, 1, 0);
    let tx = take(&mut x, id, 1, 0);
    assert_eq!(held_money::held(&x.s, &market::fill_id(&tx), &x.cur()).unwrap(), 100);
    let rows = clear(&mut x);
    assert_eq!((rows[0].units, rows[0].back, rows[0].from.len()), (0, 100, 0));
    assert_eq!((x.cash(4), part(&x, 1).lock_ref, part(&x, 1).holder), (BAL, id, addr(3)));
    x.now += 500;
    take(&mut x, id, 1, 0);
    assert_eq!(clear(&mut x)[0].units, 1);
    let parent = part(&x, 1);
    assert_eq!((parent.holder, parent.vault_hash, parent.lock_ref), (addr(4), original, ZERO32));
    assert_eq!(part(&x, 2), child);
    assert_eq!(x.cash(4), BAL - 100);
}

#[test]
fn a_stop_after_reservation_returns_the_whole_bid_and_keeps_the_lock() {
    let mut x = opened();
    let id = list(&mut x, 2, 1, 0);
    let tx = take(&mut x, id, 1, 0);
    let escrow = market::fill_id(&tx);
    assert_eq!(held_money::held(&x.s, &escrow, &x.cur()).unwrap(), 100);
    x.pay(2, 0x1842, stop(1000, vec![numbered(2)]));
    let rows = clear(&mut x);
    assert_eq!((rows[0].units, rows[0].back, rows[0].from.len()), (0, 100, 0));
    assert_eq!(held_money::held(&x.s, &escrow, &x.cur()).unwrap(), 0);
    assert_eq!((x.cash(4), x.cash(3), unit(&x, 2).lock_ref), (BAL, BAL, id));
    let cancel = Op::OrderCancel(mo::OrderCancel {
        orders: vec![mo::OrderCancelEntry { form: mo::form::STORED, reference: id, ..Default::default() }],
    });
    x.request(3, ZERO32, (cancel.code(), 1), cancel.to_value(), 0);
    assert_eq!((unit(&x, 2).holder, unit(&x, 2).lock_ref), (addr(3), ZERO32));
    list(&mut x, 2, 1, 0x3842);
}

#[test]
fn pooled_floor_applies_to_delivery_and_does_not_prevent_listing() {
    let mut x = opened();
    x.pay(2, 0x1842, stop(2000, vec![pooled(8)]));
    let id = list(&mut x, 0, 4, 0);
    take(&mut x, id, 3, 0x3842);
    assert_eq!((x.cash(4), x.holding(W, 3).locked), (BAL, 4));
    take(&mut x, id, 2, 0);
    assert_eq!(clear(&mut x)[0].units, 2);
    assert_eq!((x.holding(W, 3).quantity, x.holding(W, 3).locked), (8, 2));
    take(&mut x, id, 1, 0x3842);
    x.now += 2000;
    take(&mut x, id, 2, 0);
    assert_eq!(clear(&mut x)[0].units, 2);
    assert_eq!((x.holding(W, 3).quantity, x.holding(W, 4).quantity), (6, 4));
    assert_eq!((x.cash(4), x.cash(3)), (BAL - 400, BAL + 400));
}

#[test]
fn an_auction_waits_with_its_winning_payment_until_the_floor_expires() {
    let mut x = opened();
    let end = x.now + DAY;
    let create =
        S(vec![N(1), b(W), N(1), N(0), N(3), N(100), b(x.cur()), N(0), N(end.into()), fee(), b(tag(&x)), N(0)]);
    let id = ids::object_id(&x.pay(3, 0x1422, create), 0, 0x1721);
    x.pay(4, 0x1423, S(vec![b(id), N(100), fee()]));
    x.now = end;
    x.pay(2, 0x1842, stop(2000, vec![pooled(8)]));
    x.attempt(5, 0x1424, S(vec![b(id)]), 0x3842);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 300);
    assert_eq!((x.holding(W, 3).locked, x.holding(W, 4).quantity), (3, 0));
    x.now += 2000;
    x.pay(5, 0x1424, S(vec![b(id)]));
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    assert_eq!((x.holding(W, 3).quantity, x.holding(W, 4).quantity), (7, 3));
    assert_eq!((x.cash(4), x.cash(3)), (BAL - 300, BAL + 300));
}

#[test]
fn a_sealed_winner_cannot_take_a_stopped_unit() {
    let mut x = opened();
    let end = x.now + DAY;
    let bind = market::unit_bind(&tag(&x), 2, 1, &unit(&x, 1));
    let sale = S(vec![N(3), b(W), N(2), N(1), N(1), N(100), b(x.cur()), N(0), N(end.into()), fee(), b(bind), N(0)]);
    let id = ids::object_id(&x.pay(3, 0x1422, sale), 0, 0x1725);
    let salt = [7; 32];
    let digest = Abi::tagged("6529.NftSealedBid.v1")
        .bytes32(&id)
        .bytes32(&addr(4))
        .uint(120)
        .bytes32(&ZERO32)
        .uint(0)
        .uint(0)
        .bytes32(&salt)
        .hash();
    x.pay(4, 0x1428, S(vec![b(id), b(digest), N(500)]));
    x.now = end;
    x.pay(4, 0x1429, S(vec![b(id), b(addr(4)), N(120), fee(), b(salt)]));
    x.now = end + DAY;
    x.pay(2, 0x1842, stop(1000, vec![numbered(1)]));
    let settle = || S(vec![b(id), L(vec![])]);
    x.attempt(5, 0x142a, settle(), 0x3842);
    assert_eq!((x.cash(3), x.cash(4), unit(&x, 1).lock_ref), (BAL, BAL - 500, id));
    x.now += 1000;
    x.pay(5, 0x142a, settle());
    assert_eq!((x.cash(3), x.cash(4), unit(&x, 1).holder), (BAL + 120, BAL - 120, addr(4)));
}

#[test]
fn a_swap_respects_the_floor_on_the_other_side() {
    let mut x = opened();
    let purchase = list(&mut x, 1, 1, 0);
    take(&mut x, purchase, 1, 0);
    assert_eq!(clear(&mut x)[0].units, 1);
    let extra = S(vec![b(W), N(1), N(0), N(3), N(0)]);
    let bind = Abi::tagged("6529.NftLotBind.v1")
        .bytes32(&market::unit_bind(&tag(&x), 2, 1, &unit(&x, 1)))
        .bytes32(&tag(&x))
        .hash();
    let offer = S(vec![
        N(1),
        b(W),
        N(2),
        L(vec![N(1)]),
        N(1),
        N(0),
        b(x.cur()),
        L(vec![extra]),
        N((x.now + DAY).into()),
        z(),
        fee(),
        b(bind),
        N(0),
    ]);
    let swap = ids::object_id(&x.pay(4, 0x142b, offer), 0, 0x1727);
    x.pay(2, 0x1842, stop(2000, vec![pooled(8)]));
    let fill = || S(vec![b(swap), L(vec![]), L(vec![]), L(vec![]), N(0), fee()]);
    x.attempt(3, 0x142c, fill(), 0x3842);
    assert_eq!((x.holding(W, 3).quantity, x.holding(W, 4).quantity), (10, 0));
    assert_eq!((unit(&x, 1).holder, unit(&x, 1).lock_ref), (addr(4), swap));
    x.now += 2000;
    x.pay(3, 0x142c, fill());
    assert_eq!((x.holding(W, 3).quantity, x.holding(W, 4).quantity), (7, 3));
    assert_eq!((unit(&x, 1).holder, unit(&x, 1).lock_ref), (addr(3), ZERO32));
    assert_eq!((x.cash(4), x.cash(3)), (BAL - 100, BAL + 100));
}

#[test]
fn a_stop_on_one_named_basket_unit_holds_back_every_leg_and_payment() {
    let mut x = opened();
    let mut bind = Abi::tagged("6529.NftLotBind.v1");
    for sn in [1, 2] {
        bind = bind.bytes32(&market::unit_bind(&tag(&x), 2, sn, &unit(&x, sn)));
    }
    let create = S(vec![
        N(1),
        b(W),
        N(2),
        L(vec![N(1), N(2)]),
        N(2),
        N(100),
        b(x.cur()),
        L(vec![]),
        N((x.now + DAY).into()),
        z(),
        fee(),
        b(bind.hash()),
        N(0),
    ]);
    let id = ids::object_id(&x.pay(3, 0x142b, create), 0, 0x1727);
    let fill = || S(vec![b(id), L(vec![]), L(vec![]), L(vec![]), N(200), fee()]);
    x.pay(2, 0x1842, stop(2000, vec![numbered(2)]));
    x.attempt(4, 0x142c, fill(), 0x3842);
    assert_eq!((x.cash(4), x.cash(3)), (BAL, BAL));
    for sn in [1, 2] {
        assert_eq!((unit(&x, sn).holder, unit(&x, sn).lock_ref), (addr(3), id));
    }
    x.now += 2000;
    x.pay(4, 0x142c, fill());
    assert_eq!((x.cash(4), x.cash(3)), (BAL - 200, BAL + 200));
    for sn in [1, 2] {
        assert_eq!((unit(&x, sn).holder, unit(&x, sn).lock_ref), (addr(4), ZERO32));
    }
}

#[test]
fn a_uniform_sale_counts_its_buyers_once_and_their_later_trades_use_the_same_limits() {
    use crate::{classes::extended, nft_builders as builders};
    const PRICE: u128 = 1_000_000_000_000_000;
    let mut x = Run::new();
    let mut op = builders::work(addr(1));
    let Op::WorkCreate(a) = &mut op else { unreachable!() };
    a.no_export = 1;
    a.mutability = no::mutability::FROZEN;
    let work = ids::object_id(&x.request(1, person(1), (op.code(), 1), op.to_value(), 0), 0, ids::kind::WORK);
    let mut f = extended(builders::terms(work, false, false));
    f[3] = N(no::supply::MARKET.into());
    f[4] = N(4);
    f[5] = N(T.into());
    f[6] = N((T + DAY).into());
    f[11] = N(no::sale::UNIFORM.into());
    f[12] = N(PRICE);
    f[63] = N(2);
    f[64] = N(3);
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    let accept = Op::CreatorAccept(no::CreatorAccept {
        work_id: work,
        manifest_hash: builders::MANIFEST,
        class_count: 1,
        floor: no::floor::ALWAYS_RECORDED,
        accept: no::accept::ACCEPT,
    });
    let S(mut fields) = accept.to_value() else { unreachable!() };
    fields.push(b(chain_exec::handlers::beyond::draft_commitment(&x.s, &work).unwrap()));
    x.request(1, person(1), (accept.code(), 2), S(fields), 0);
    let bid = |n| S(vec![b(work), N(1), N(0), N(n), N(PRICE), fee()]);
    x.attempt(3, 0x1425, bid(4), 0x3894);
    assert_eq!(x.cash(3), BAL);
    let mut bids = [3, 4].map(|i| ids::object_id(&x.pay(i, 0x1425, bid(2)), 0, 0x1723));
    bids.sort();
    x.now += DAY;
    x.pay(5, 0x1426, S(vec![b(work), N(1), L(bids.map(b).into())]));
    assert_eq!((x.holding(work, 3).quantity, x.holding(work, 4).quantity), (2, 2));
    let seller = if x.unit(work, 1).holder == addr(3) { 3 } else { 4 };
    let wb = market::work_bind(&work, &typed::get(&x.s, &keys::work(&work)).unwrap());
    let sale = Op::OrderCreate(Box::new(mo::OrderCreate {
        side: side::SELL,
        work_id: work,
        class_index: 1,
        serial: 1,
        quantity: 1,
        unit_price: 100,
        end_unit_price: 100,
        pay_asset: x.cur(),
        expires_ms: x.now + DAY,
        bind: market::unit_bind(&wb, 1, 1, &x.unit(work, 1)),
        ..Default::default()
    }));
    let order_ref =
        ids::object_id(&x.request(seller, ZERO32, (sale.code(), 1), sale.to_value(), 0), 0, keys::family::ORDER);
    let fill = || S(mo::OrderFill { order_ref, quantity: 1, limit: 100, ..Default::default() }.to_fields());
    x.request(5, ZERO32, (0x140e, 1), fill(), 0x3893);
    assert_eq!(x.cash(5), BAL);
    x.request(7 - seller, ZERO32, (0x140e, 1), fill(), 0);
    assert_eq!(clear(&mut x)[0].units, 1);
    assert_eq!((x.holding(work, seller).quantity, x.holding(work, 7 - seller).quantity), (1, 3));
    assert_eq!(x.unit(work, 1).holder, addr(7 - seller));
}

#[test]
fn a_binding_unit_write_makes_an_existing_listing_stale() {
    use chain_exec::handlers::beyond::{
        authority::{self as auth, Party, WorkTerms},
        roles::{self as nf, records::*},
    };
    // Only the opening class, field definition and writer are fixtures.
    let mut x = Run::new();
    x.units(W, 3, 1, false);
    auth::put_terms(
        &mut x.s,
        &W,
        &WorkTerms {
            profile: 8,
            features: (1 << 11) | (1 << 12),
            parties: vec![Party { kind: 1, reference: person(2), flags: 1, ..Default::default() }],
        },
    )
    .unwrap();
    let fields = vec![Spec {
        scope: 2,
        kind: 1,
        flags: 1,
        min: 0,
        max: 100,
        max_step: 25,
        min_gap_ms: 20,
        writer: 1,
        name_hash: [3; 32],
        ..Default::default()
    }];
    save(&mut x.s, &work_fields(&W), &WorkFields { fields_hash: nf::fields_hash(&fields), fields }).unwrap();
    let mut w: Work = typed::get(&x.s, &keys::work(&W)).unwrap();
    w.state_root = Abi::tagged("6529.NftState.v2").bytes32(&ZERO32).uint(255).uint(0).hash();
    w.born_ms = T - 1_000;
    w.class_count = 1;
    typed::put(&mut x.s, &keys::work(&W), &w).unwrap();
    save(&mut x.s, &machine_terms(&W), &MachineTerms { content_state: 255, ..Default::default() }).unwrap();
    let old = market::unit_bind(&tag(&x), 1, 1, &x.unit(W, 1));
    let bind = Abi::tagged("6529.NftUnitBind.v1")
        .bytes32(&tag(&x))
        .uint(1)
        .uint(1)
        .uint(255)
        .uint(0)
        .bytes32(&ZERO32)
        .bytes32(&ZERO32)
        .uint(0)
        .hash();
    let currency = x.cur();
    let list = |bind| {
        Op::OrderCreate(Box::new(mo::OrderCreate {
            side: side::SELL,
            work_id: W,
            class_index: 1,
            serial: 1,
            quantity: 1,
            unit_price: 100,
            end_unit_price: 100,
            pay_asset: currency,
            expires_ms: T + DAY,
            bind,
            ..Default::default()
        }))
        .to_value()
    };
    x.request(3, ZERO32, (0x140c, 1), list(old), 0x1001);
    let id = ids::object_id(&x.request(3, ZERO32, (0x140c, 1), list(bind), 0), 0, keys::family::ORDER);
    let clause = S(vec![N(3), N(0), N(0), N(0)]);
    let offer =
        S(vec![b(W), N(1), N(1), N(100), b(currency), N((T + DAY).into()), z(), fee(), b(tag(&x)), L(vec![clause])]);
    x.attempt(4, 0x142d, offer, 0x3448);
    x.pay(
        2,
        0x1805,
        S(vec![b(W), N(0), N(1), N(1), N(1), Value::Int(20), b([9; 32]), N(0), chain_tx::beyond::authority::empty()]),
    );
    assert_eq!(load::<UnitTerm>(&x.s, &unit_term(&W, 1, 1)).unwrap().unwrap().bind_count, 1);
    take(&mut x, id, 1, 0x1001);
    assert_eq!((x.cash(4), x.unit(W, 1).holder, x.unit(W, 1).lock_ref), (BAL, addr(3), id));
}
