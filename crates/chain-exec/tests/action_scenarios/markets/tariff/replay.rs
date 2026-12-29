//! Run the first-chain forms at the exact signed admission limit.
use super::*;

#[test]
fn a_full_uniform_sale_assigns_all_units_and_numbers() {
    const FACE: u128 = 1_000_000_000_000_000;
    let mut x = first_chain(18);
    uniform_sale(&mut x, FACE, 16);
    let n = x.p.rules.max_split_recipients;
    let mut expected = vec![];
    split(&mut x, W, no::split::PRIMARY, 3, n, &mut expected);
    for (_, amount) in &mut expected {
        *amount *= 16 * FACE / PRICE;
    }
    let mut bids = vec![];
    for i in 2..=17 {
        let body = S(vec![b(W), N(1), N(0), N(1), N(FACE), fee()]);
        let tx = exact(&mut x, i, 0x1425, body);
        let id = ids::object_id(&tx, 0, 0x1723);
        assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), FACE);
        bids.push(id);
    }
    bids.sort();
    let body = S(vec![b(W), N(1), L(bids.iter().map(Value::b32).collect())]);
    x.now = T + 199;
    x.attempt(18, 0x1426, body.clone(), 0x3415);
    proceeds(&x, &expected, false);
    x.now += 1;
    exact(&mut x, 18, 0x1426, body);
    proceeds(&x, &expected, true);
    for id in bids {
        assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    }
    let mut holders = (1..=16).map(|sn| x.unit(W, sn).holder).collect::<Vec<_>>();
    holders.sort();
    let mut buyers = (2..=17).map(addr).collect::<Vec<_>>();
    buyers.sort();
    assert_eq!(buyers, holders);
    for i in 2..=17 {
        assert_eq!(x.cash(i), BAL - FACE);
    }
}

fn auction(x: &mut Run, kind: u128, end: u64) -> B32 {
    let tag = x.create_lot(W, 1, 2);
    let body = S(vec![N(kind), b(W), N(1), N(0), N(2), N(100), b(x.cur()), N(0), N(end.into()), fee(), b(tag), N(0)]);
    let id = exact(x, 1, 0x1422, body);
    ids::object_id(&id, 0, if kind == 3 { 0x1725 } else { 0x1721 })
}

#[test]
fn both_auction_prices_include_entry_and_release() {
    let mut x = first_chain(18);
    let id = auction(&mut x, 1, T + 900_000);
    x.now += 500;
    exact(&mut x, 2, 0x1423, S(vec![b(id), N(120), fee()]));
    x.now += 1_300_000;
    exact(&mut x, 18, 0x1424, S(vec![b(id)]));
    let cash = |x: &Run| (x.cash(1), x.cash(2), x.cash(5));
    let open = cash(&x);
    assert_eq!(open, (BAL + 216, BAL - 240, BAL + 24));
    let mut x = first_chain(18);
    let end = T + DAY;
    let id = auction(&mut x, 3, end);
    x.now += 500;
    let salt = [4; 32];
    let mut bidders = vec![];
    for i in 2..=17 {
        let digest = Abi::tagged("6529.NftSealedBid.v1")
            .bytes32(&id)
            .bytes32(&addr(i))
            .uint(120)
            .bytes32(&ZERO32)
            .uint(0)
            .uint(0)
            .bytes32(&salt)
            .hash();
        exact(&mut x, i, 0x1428, S(vec![b(id), b(digest), N(500)]));
        bidders.push(addr(i));
    }
    x.now = end;
    exact(&mut x, 2, 0x1429, S(vec![b(id), b(addr(2)), N(120), fee(), b(salt)]));
    bidders.sort();
    let body = S(vec![b(id), L(bidders.iter().map(Value::b32).collect())]);
    x.attempt(18, 0x142a, body.clone(), 0x3441);
    x.now += DAY;
    exact(&mut x, 18, 0x142a, body);
    assert_eq!(cash(&x), open);
    assert_eq!(x.holding(W, 2).quantity, 2);
    for i in 3..=17 {
        assert_eq!(x.cash(i), BAL + if i == 5 { 24 } else { 0 });
    }
}

#[test]
fn matching_charges_all_four_clauses_then_releases_the_unused_price() {
    let mut x = first_chain(18);
    let bind = x.units(W, 1, 2, false);
    let tests = (1..=4).map(|n| S(vec![N(n), N(0), N(0), N(2)])).collect();
    let body = S(vec![b(W), N(1), N(2), N(100), b(x.cur()), N((T + DAY).into()), z(), fee(), b(bind), L(tests)]);
    let id = ids::object_id(&exact(&mut x, 2, 0x142d, body), 0, 0x1728);
    x.now += 1;
    exact(&mut x, 1, 0x142e, S(vec![b(id), N(2), N(100), fee()]));
    assert_eq!(x.unit(W, 2).holder, addr(2));
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 100);
    exact(&mut x, 2, 0x142f, S(vec![L(vec![S(vec![N(2), b(id)])])]));
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    assert_eq!(x.cash(2), BAL - 100);
    assert_eq!(x.cash(1), BAL + 100);
}

#[test]
fn a_full_named_lot_prepays_sixteen_locks_and_moves_eight_pooled_extras() {
    let mut x = first_chain(5);
    let tag = x.units(W, SELL, 16, false);
    let mut digest = Abi::tagged("6529.NftLotBind.v1");
    let mut named = Vec::new();
    for sn in 1..=16 {
        digest = digest.bytes32(&market::unit_bind(&tag, 1, sn, &x.unit(W, sn)));
        named.push(N(sn.into()));
    }
    let mut extras = Vec::new();
    for i in 0..8u8 {
        let w = [50 + i; 32];
        digest = digest.bytes32(&x.create_lot(w, BUY, 1));
        let k = keys::nft_class(&w, 1);
        let mut c = typed::get::<NftClass, _>(&x.s, &k).unwrap();
        c.gift_rule = no::gift::FREE;
        c.resale = Resale::default();
        typed::put(&mut x.s, &k, &c).unwrap();
        extras.push(S(vec![b(w), N(1), N(0), N(1), N(0)]));
    }
    let body = S(vec![
        N(1),
        b(W),
        N(1),
        L(named),
        N(16),
        N(100),
        b(x.cur()),
        L(extras),
        N((T + DAY).into()),
        z(),
        fee(),
        b(digest.hash()),
        N(0),
    ]);
    let id = ids::object_id(&exact(&mut x, SELL, 0x142b, body), 0, 0x1727);
    let expired = x.expiry_branch(0x0f8d);
    for sn in 1..=16 {
        assert_eq!(x.unit(W, sn).lock_ref, id);
        assert_eq!(expired.unit(W, sn).lock_ref, ZERO32);
    }
    let body = S(vec![b(id), L(vec![]), L(vec![]), L(vec![]), N(1_600), fee()]);
    x.now += 10;
    exact(&mut x, BUY, 0x142c, body);
    assert_eq!((x.cash(SELL), x.cash(BUY)), (BAL + 1_600, BAL - 1_600));
    for sn in 1..=16 {
        let u = x.unit(W, sn);
        assert_eq!((u.holder, u.lock_ref), (addr(BUY), ZERO32));
    }
    for i in 0..8u8 {
        assert_eq!(x.holding([50 + i; 32], SELL).quantity, 1);
    }
}

#[test]
fn a_loaded_vault_cannot_enter_a_named_lot_or_extra() {
    let mut x = first_chain(5);
    let w = crate::court::loaded_market(&mut x);
    let before = typed::get::<Unit, _>(&x.s, &keys::unit(&w, 2, 1)).unwrap();
    assert_ne!(before.vault_hash, ZERO32);
    let named = S(vec![
        N(1),
        b(w),
        N(2),
        L(vec![N(1)]),
        N(1),
        N(100),
        b(x.cur()),
        L(vec![]),
        N((x.now + DAY).into()),
        z(),
        fee(),
        b([33; 32]),
        N(0),
    ]);
    x.attempt(3, 0x142b, named, 0x3481);
    assert_eq!(x.last_detail, 4 << 16);
    x.create_lot(W, 1, 1);
    let leg = S(vec![b(w), N(2), N(1), N(1), N(0)]);
    let extra = S(vec![
        N(1),
        b(W),
        N(1),
        L(vec![]),
        N(1),
        N(100),
        b(x.cur()),
        L(vec![leg]),
        N((x.now + DAY).into()),
        z(),
        fee(),
        b([33; 32]),
        N(0),
    ]);
    x.attempt(1, 0x142b, extra, 0x3481);
    assert_eq!(x.last_detail, (8 << 16) | 1);
    assert_eq!(x.holding(W, 1).locked, 0);
    assert_eq!(typed::get::<Unit, _>(&x.s, &keys::unit(&w, 2, 1)).unwrap(), before);
}

fn full_baskets() -> (Run, B32, Vec<B32>) {
    let mut x = first_chain(5);
    let tag = x.units(W, SELL, 256, false);
    let mut ids = Vec::new();
    for index in 0..16 {
        let mut digest = Abi::tagged("6529.NftLotBind.v1");
        let mut named = Vec::new();
        for offset in 1..=16 {
            let sn = 16 * index + offset;
            digest = digest.bytes32(&market::unit_bind(&tag, 1, sn, &x.unit(W, sn)));
            named.push(N(sn.into()));
        }
        let body = S(vec![
            N(1),
            b(W),
            N(1),
            L(named),
            N(16),
            N(100),
            b(x.cur()),
            L(vec![]),
            N((T + DAY).into()),
            z(),
            fee(),
            b(digest.hash()),
            N(0),
        ]);
        let tx = x.pay(SELL, 0x142b, body);
        ids.push(ids::object_id(&tx, 0, 0x1727));
    }
    (x, tag, ids)
}

fn cancel(baskets: &[B32], offers: &[B32]) -> Value {
    let rows = |ids: &[B32], kind| ids.iter().map(|id| S(vec![N(kind), b(*id)])).collect::<Vec<_>>();
    let mut entries = rows(baskets, 1);
    entries.extend(rows(offers, 2));
    S(vec![L(entries)])
}

fn place_offer(x: &mut Run, buyer: u8, bind: B32) -> B32 {
    let tests = vec![S(vec![N(1), N(0), N(0), N(2)])];
    let body = S(vec![b(W), N(1), N(2), N(100), b(x.cur()), N((T + DAY).into()), z(), fee(), b(bind), L(tests)]);
    ids::object_id(&exact(x, buyer, 0x142d, body), 0, 0x1728)
}

#[test]
fn a_live_sixteenth_order_owned_by_someone_else_keeps_all_locks() {
    let (mut x, bind, ids) = full_baskets();
    let mut sorted = ids.clone();
    sorted.sort();
    let offer = place_offer(&mut x, BUY, bind);
    x.attempt(SELL, 0x142f, cancel(&sorted[..15], &[offer]), 0x1004);
    assert_eq!(x.last_detail, (1 << 16) | 16);
    for sn in 1..=256 {
        assert_eq!(x.unit(W, sn).lock_ref, ids[(sn as usize - 1) / 16]);
    }
    assert_eq!(held_money::held(&x.s, &offer, &x.cur()).unwrap(), 200);
    exact(&mut x, SELL, 0x142f, cancel(&sorted, &[]));
    for sn in 1..=256 {
        assert_eq!(x.unit(W, sn).lock_ref, ZERO32);
    }
    exact(&mut x, BUY, 0x142f, cancel(&[], &[offer]));
    assert_eq!(x.cash(BUY), BAL);
}

#[test]
fn missing_baskets_are_skipped_and_each_remaining_lock_is_released_once() {
    let (mut x, _, ids) = full_baskets();
    let mut sorted = ids.clone();
    sorted.sort();
    let last = sorted[15];
    assert!(last < [0xff; 32]);
    sorted[15] = [0xff; 32];
    exact(&mut x, SELL, 0x142f, cancel(&sorted, &[]));
    for sn in 1..=256 {
        let expected = if ids[(sn as usize - 1) / 16] == last { last } else { ZERO32 };
        assert_eq!(x.unit(W, sn).lock_ref, expected);
    }
    sorted[15] = last;
    exact(&mut x, SELL, 0x142f, cancel(&sorted, &[]));
    exact(&mut x, SELL, 0x142f, cancel(&sorted, &[]));
    for sn in 1..=256 {
        let u = x.unit(W, sn);
        assert_eq!((u.lock_ref, u.holder), (ZERO32, addr(SELL)));
    }
    let ended = x.replay_due(T + 2 * DAY, true);
    assert_eq!((ended.ran.len(), ended.work), (16, 16 * 30_500));
}

#[test]
fn a_repeat_cancel_skips_both_kinds_and_never_pays_twice() {
    let mut x = first_chain(5);
    let bind = x.units(W, SELL, 2, false);
    let a = place_offer(&mut x, BUY, bind);
    let b = place_offer(&mut x, BUY, bind);
    assert_eq!(x.cash(BUY), BAL - 400);
    exact(&mut x, BUY, 0x142f, cancel(&[], &[a]));
    assert_eq!(x.cash(BUY), BAL - 200);
    let mut offers = [a, b];
    offers.sort();
    let body = cancel(&[a], &offers);
    for _ in 0..2 {
        exact(&mut x, BUY, 0x142f, body.clone());
        assert_eq!(x.cash(BUY), BAL);
        for id in offers {
            assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
        }
    }
}
