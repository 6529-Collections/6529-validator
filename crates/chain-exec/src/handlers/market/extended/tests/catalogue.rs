//! Apply the ordinary rule entries to an in-memory copy of the earlier
//! schedule. Exercise both sides of the boundary with the same object IDs.
use super::*;
use crate::typed::{Covenant, Holding, Lot, Power};
use chain_tx::schedule::{released_through_eighteen, rule_entry, Schedule};
use std::sync::LazyLock;

static CLOCK: LazyLock<[Params; 2]> = LazyLock::new(|| {
    let mut entries = released_through_eighteen();
    let net = ids::NETWORK_ID_CHAIN_1;
    for version in [19, 20] {
        let prior = Schedule::new(entries.clone(), net);
        let day = entries.last().unwrap().activation_time_ms / sealed::DAY + 1;
        entries.push(rule_entry(&prior, version, Some(day.try_into().unwrap())).unwrap());
    }
    let boundary = entries.last().unwrap().activation_slot;
    let clock = Schedule::new(entries, net);
    assert!(clock.check().is_empty(), "{:?}", clock.check());
    [boundary - 1, boundary].map(|slot| Params::new(clock.rules_at(slot).unwrap().clone()))
});

fn submit(s: &mut State, wallet: u8, tx: u8, ms: u64, op: u16, args: Vec<Value>) -> Result<(), Fail> {
    cx_on(&CLOCK[1], wallet, tx, ms, |cx| run(s, cx, op, &S(args)))
}

fn row(s: &State, family: u16, old: u8, id: &[u8], version: u8, len: usize) -> Vec<u8> {
    let [hi, lo] = family.to_be_bytes();
    assert!(s.get(&[&[0xe1, old][..], id].concat()).unwrap().is_none());
    if hi == 0x17 {
        assert!(s.get(&[&[0x1c, old][..], id].concat()).unwrap().is_none());
    }
    let value = s.get(&[&[hi, lo][..], id].concat()).unwrap().unwrap();
    assert_eq!((value[..4].to_vec(), value.len()), (vec![hi, lo, 0, version], len));
    value
}

fn expire(s: &mut State, kind: u16, id: B32, due_time: u64, data: Vec<u8>) {
    let it = Item { kind, due_time, object_ref: id, data };
    cx_on(&CLOCK[1], 8, 8, due_time, |cx| {
        let env = Env { block: *cx.block, params: cx.params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
        run_item(s, &it, &env).unwrap();
        let settled = s.roots();
        run_item(s, &it, &env).unwrap();
        assert_eq!(s.roots(), settled);
    })
}

#[test]
fn ordinary_auction_never_reads_a_preview_or_mismatched_header() {
    let [prior, active] = &*CLOCK;
    assert!(prior.joint_19() && active.joint_19());
    for code in [0x1422, 0x1425, 0x1428, 0x142b, 0x142d] {
        assert!(!prior.runs(code, 1) && active.runs(code, 1));
    }
    assert_eq!(prior.currency_asset, active.currency_asset);
    let (mut old, id, _) = open();
    let (mut new, same, cur) = listing_on(active, 1, 900_000, 0);
    assert_eq!(same, id);
    let mut bytes = row(&new, 0x1721, 0x11, &id, 3, 420);
    assert_eq!(&bytes[108..112], &[0x17, 0x05, 0, 1]);
    let trial = old.get(&[&[0xe1, 0x11][..], &id].concat()).unwrap().unwrap();
    assert_eq!(&trial[..4], &[0xe1, 0x11, 0, 3]);
    assert!(Auction::read(&old, active, &id).unwrap().is_none());
    assert!(Auction::read(&new, prior, &id).unwrap().is_none());
    let k = key(active, &id);
    assert_eq!(old.set(&k, trial), Err(chain_state::state::StateError::ValueFamily));
    let mut other = bytes.clone();
    other[..2].copy_from_slice(&[0x1c, 0x11]);
    old.set(&[&[0x1c, 0x11][..], &id].concat(), other).unwrap();
    assert!(Auction::read(&old, active, &id).unwrap().is_none());
    let mut wrong_order = bytes.clone();
    wrong_order[109] = 0x21;
    old.set(&k, wrong_order).unwrap();
    assert!(Auction::read(&old, active, &id).is_err());
    bytes[3] = 5;
    old.set(&k, bytes).unwrap();
    assert!(Auction::read(&old, active, &id).is_err());
    submit(&mut new, 2, 12, 700_000, 0x1423, vec![Value::b32(&id), N(100), fee()]).unwrap();
    assert_eq!(Auction::read(&new, active, &id).unwrap().unwrap().buyer, word(2));
    expire(&mut new, END, id, 900_000 + MAX_EXTEND + SETTLE, vec![]);
    assert!(new.get(&k).unwrap().is_none());
    assert_eq!(money::balance(&new, HolderKind::Address, &word(2), &cur), Ok(1000));
}

#[test]
fn sealed_deposit_belongs_to_both_auction_and_wallet() {
    let end = sealed::DAY + 100;
    let (mut s, id, _) = listing_on(&CLOCK[1], 3, end.into(), 0);
    let auction = row(&s, 0x1725, 0x15, &id, 3, 396);
    assert_eq!(&auction[84..88], &[0x17, 0x05, 0, 1]);
    let salt = [4; 32];
    let digest = sealed::opening(&id, &word(2), 120, &Default::default(), &salt);
    submit(&mut s, 2, 32, 500, 0x1428, vec![Value::b32(&id), Value::b32(&digest), N(500)]).unwrap();
    let deposit = |i| [&[0x17, 0x26][..], &id, &word(i)].concat();
    assert!(s.get(&deposit(3)).unwrap().is_none());
    let bytes = row(&s, 0x1726, 0x16, &deposit(2)[2..], 1, 101);
    assert_eq!(bytes[100], 0);
    let reveal = vec![Value::b32(&id), Value::b32(&word(2)), N(120), fee(), Value::b32(&salt)];
    assert_eq!(submit(&mut s, 2, 40, end - 1, 0x1429, reveal.clone()), Err(Fail::field(0x3441, 1)));
    assert_eq!(submit(&mut s, 2, 40, end + sealed::DAY, 0x1429, reveal.clone()), Err(Fail::field(0x3441, 1)));
    submit(&mut s, 2, 40, end, 0x1429, reveal).unwrap();
    assert_eq!(s.get(&deposit(2)).unwrap().unwrap()[100], 1);
    submit(&mut s, 8, 49, end + sealed::DAY, 0x142a, vec![Value::b32(&id), Value::List(vec![])]).unwrap();
    assert!(s.get(&deposit(2)).unwrap().is_none());
    assert!(s.get(&[&[0x17, 0x25][..], &id].concat()).unwrap().is_none());
}

#[test]
fn expired_sealed_bid_refunds_only_the_bidders_derived_escrow() {
    let end = sealed::DAY + 100;
    let due = end + sealed::DAY + SETTLE;
    let (mut s, id, cur) = listing_on(&CLOCK[1], 3, end.into(), 0);
    submit(&mut s, 2, 32, 500, 0x1428, vec![Value::b32(&id), Value::b32(&[4; 32]), N(500)]).unwrap();
    let escrow = ids::derived_id(&id, 0, 0x1726);
    let k = [&[0x17, 0x26][..], &id, &word(2)].concat();
    assert!(s.get(&[&[0x17, 0x26][..], &escrow].concat()).unwrap().is_none());
    expire(&mut s, sealed::END, id, due, vec![]);
    expire(&mut s, sealed::BID_END, id, due, word(3).to_vec());
    assert!(s.get(&k).unwrap().is_some());
    assert_eq!(held_money::held(&s, &escrow, &cur), Ok(500));
    expire(&mut s, sealed::BID_END, id, due, word(2).to_vec());
    assert!(s.get(&k).unwrap().is_none());
    assert_eq!(held_money::held(&s, &escrow, &cur), Ok(0));
    assert_eq!(money::balance(&s, HolderKind::Address, &word(2), &cur), Ok(1000));
}

#[test]
fn fill_guard_and_reserved_lots_end_once_under_their_own_ids() {
    let p = &CLOCK[1];
    let mut s = State::new();
    let id = [3; 32];
    let tx = [7; 32];
    high::remember(&mut s, p, &tx, 150).unwrap();
    assert_eq!(&row(&s, 0x1c19, 0x19, &tx, 1, 20)[4..], &150u128.to_be_bytes());
    assert_eq!(high::forget(&mut s, p, &id), Ok(None));
    assert_eq!(high::forget(&mut s, p, &tx), Ok(Some(150)));
    assert_eq!(high::forget(&mut s, p, &tx), Ok(None));
    let lots = vec![Lot { quantity: 2, high: 180 }, Lot { quantity: 1, high: 135 }];
    let mut h = Holding { quantity: 3, lots: lots.clone(), ..Default::default() };
    high::reserve(&mut s, p, &id, &mut h, 3).unwrap();
    row(&s, 0x1c1a, 0x1a, &id, 1, 52);
    assert!(high::reserved(&s, p, &id, 2).is_err());
    assert_eq!(high::release(&mut s, p, &id, 3), Ok(Some(lots)));
    assert_eq!(high::release(&mut s, p, &id, 3), Ok(None));
}

#[test]
fn funded_basket_and_both_offer_versions_refund_from_the_queue() {
    let mut s = State::new();
    let cur = CLOCK[1].currency_asset;
    let w = Work { birth_currency: cur, status: Work::OPEN, mutability: no::mutability::FROZEN, ..Default::default() };
    let c = NftClass { binding: no::binding::FREE, numbering: no::numbering::AT_MINT, ..Default::default() };
    typed::put(&mut s, &keys::work(&W), &w).unwrap();
    typed::put(&mut s, &keys::nft_class(&W, 1), &c).unwrap();
    money::credit_unbound(&mut s, &[2; 20], &cur, 1000, 1).unwrap();
    let bind = work_bind(&W, &w);
    let lot = Abi::tagged("6529.NftLotBind.v1").bytes32(&bind).hash();
    let basket = vec![
        N(2),
        Value::b32(&W),
        N(1),
        Value::List(vec![]),
        N(2),
        N(100),
        Value::b32(&cur),
        Value::List(vec![]),
        N(900_000),
        Value::b32(&ZERO32),
        fee(),
        Value::b32(&lot),
        N(0),
    ];
    submit(&mut s, 2, 40, 110, 0x142b, basket).unwrap();
    let id = ids::object_id(&[40; 32], 0, 0x1727);
    let basket = row(&s, 0x1727, 0x17, &id, 1, 317);
    assert_eq!(&basket[5..9], &[0x17, 0x05, 0, 1]);
    let mut endings = vec![(baskets::END, id, vec![0])];
    for (tx, field, version, len) in [(41, 1, 1, 334), (42, 5, 2, 335)] {
        let offer = vec![
            Value::b32(&W),
            N(1),
            N(2),
            N(100),
            Value::b32(&cur),
            N(900_000),
            Value::b32(&ZERO32),
            fee(),
            Value::b32(&bind),
            Value::List(vec![S(vec![N(field), N(0), N(2), N(3)])]),
        ];
        submit(&mut s, 2, tx, 120, 0x142d, offer).unwrap();
        let id = ids::object_id(&[tx; 32], 0, 0x1728);
        let offer = row(&s, 0x1728, 0x18, &id, version, len);
        assert_eq!(&offer[len - 312..len - 308], &[0x17, 0x05, 0, 1]);
        endings.push((offers::END, id, vec![]));
    }
    assert_eq!(money::balance(&s, HolderKind::Address, &word(2), &cur), Ok(400));
    for (kind, id, data) in endings {
        assert_eq!(held_money::held(&s, &id, &cur), Ok(200));
        expire(&mut s, kind, id, 900_000, data);
        assert_eq!(held_money::held(&s, &id, &cur), Ok(0));
        let low = if kind == baskets::END { 0x27 } else { 0x28 };
        assert!(s.get(&[&[0x17, low][..], &id].concat()).unwrap().is_none());
    }
    assert_eq!(money::balance(&s, HolderKind::Address, &word(2), &cur), Ok(1000));
}

#[test]
fn partial_market_issue_and_expiry_keep_both_scope_counts_and_the_standing_result() {
    const PRICE: u128 = 1_000_000_000_000_000;
    const COLLECTION: B32 = [15; 32];
    let p = &CLOCK[1];
    let cur = p.currency_asset;
    let mut s = State::new();
    let w = Work { birth_currency: cur, status: Work::OPEN, collection_id: COLLECTION, ..Default::default() };
    let c = NftClass {
        binding: no::binding::FREE,
        variation: no::variation::IDENTICAL,
        numbering: no::numbering::AT_MINT,
        supply_rule: no::supply::MARKET,
        sale_handler: no::sale::UNIFORM,
        cap: 2,
        start_ms: 1,
        end_ms: 200,
        price: PRICE,
        pay_asset: cur,
        ..Default::default()
    };
    let collection =
        crate::typed::Collection { conservation_tier: no::tier::CONSERVATION_WAIVED, ..Default::default() };
    typed::put(&mut s, &keys::collection(&COLLECTION), &collection).unwrap();
    typed::put(&mut s, &keys::work(&W), &w).unwrap();
    typed::put(&mut s, &keys::nft_class(&W, 1), &c).unwrap();
    let power =
        Power { power: no::power::MINT, holder: no::holder::CREATOR, rule: no::rule::PRIMARY, ..Default::default() };
    typed::put(&mut s, &keys::covenant(&W), &Covenant { delay_days: 1, powers: vec![power] }).unwrap();
    let share = no::Share { recipient_kind: no::recipient::ADDRESS, recipient: word(5), bps: 10_000 };
    typed::put(&mut s, &keys::split(&W, split::PRIMARY), &Split { shares: vec![share] }).unwrap();
    let bid = |n| ids::object_id(&[n; 32], 0, 0x1723);
    let sale = keys::sale(&W, 1);
    for n in 2..=3 {
        money::credit_unbound(&mut s, &[n; 20], &cur, 2 * PRICE, 1).unwrap();
        let level = u128::from(n - 2);
        let price = if level == 0 { PRICE } else { PRICE * 105 / 100 };
        let args = vec![Value::b32(&W), N(1), N(level), N(1), N(price), fee()];
        if n == 2 {
            for scope in [W, COLLECTION] {
                let k = keys::open_sales(&scope);
                records::write(&mut s, &k, vec![N(u32::MAX.into())]).unwrap();
                let before = s.roots();
                assert_eq!(submit(&mut s, n, n, 100, 0x1425, args.clone()), Err(Fail::field(codes::ARITHMETIC, 0)));
                assert_eq!(s.roots(), before);
                records::write(&mut s, &k, vec![N(0)]).unwrap();
            }
        }
        submit(&mut s, n, n, 100, 0x1425, args).unwrap();
        row(&s, 0x1723, 0x13, &bid(n), 1, 86);
        assert!(joint::has_sale(&s, &W, 1).unwrap());
        assert!(!joint::has_sale(&s, &W, 2).unwrap());
        for scope in [W, COLLECTION] {
            assert!(joint::has_open_sales(&s, &scope).unwrap());
            assert!(has_open_sales(&s, p, &scope).unwrap());
            assert_eq!(s.get(&keys::open_sales(&scope)).unwrap().unwrap(), [0x17, 0x24, 0, 1, 0, 0, 0, 1]);
            assert!(s.get(&[&[0xe1, 0x14][..], &scope].concat()).unwrap().is_none());
        }
    }
    for family in [0xe112u16, 0x1c12] {
        assert!(s.get(&[&family.to_be_bytes()[..], &class_id(&W, 1)].concat()).unwrap().is_none());
    }
    let bytes = s.get(&sale).unwrap().unwrap();
    assert_eq!((sale.len(), bytes.len()), (35, 1160));
    assert_eq!(bytes[..4], [0x17, 0x22, 0, 1]);
    let f = records::read(&s, &sale).unwrap();
    assert_eq!(
        f[..8],
        [Value::b32(&cur), N(PRICE), N(9000), N(p.max_mint_units.into()), N(2), N(200), N((200 + SETTLE).into()), N(2)]
    );
    let mut levels = vec![N(0); 128];
    levels[0..2].fill(N(1));
    assert_eq!(f[8..], [Value::List(levels), N(0), N(2), N(1), N(PRICE), N(0), N(0), N(500)]);
    let settle = |s: &mut State| {
        submit(s, 7, 7, 200, 0x1426, vec![Value::b32(&W), N(1), Value::List(vec![Value::b32(&bid(3))])])
    };
    for (i, value) in [(8, Value::List(vec![N(1)])), (12, N(PRICE + 1)), (14, N(2)), (15, N(501))] {
        let mut changed = f.clone();
        changed[i] = value;
        records::write(&mut s, &sale, changed).unwrap();
        let before = s.roots();
        assert!(settle(&mut s).is_err());
        assert_eq!(before, s.roots());
    }
    records::write(&mut s, &sale, f.clone()).unwrap();
    settle(&mut s).unwrap();
    let u = typed::get::<Unit, _>(&s, &keys::unit(&W, 1, 1)).unwrap();
    assert_eq!((u.holder, u.mint_ref, u.basis), (word(3), bid(3), PRICE));
    let mut partial = f;
    partial[7] = N(1);
    partial[13] = N(1);
    partial[14] = N(1);
    assert_eq!(records::read(&s, &sale).unwrap(), partial);
    assert!(joint::has_open_sales(&s, &COLLECTION).unwrap());
    assert!(s.get(&Family::SaleBid.key(p, &bid(3))).unwrap().is_none());
    expire(&mut s, sales::END, bid(2), 200 + SETTLE, vec![]);
    assert!(s.get(&Family::SaleBid.key(p, &bid(2))).unwrap().is_none());
    assert!(!joint::has_sale(&s, &W, 1).unwrap());
    for scope in [W, COLLECTION] {
        assert!(!joint::has_open_sales(&s, &scope).unwrap());
    }
    assert_eq!(money::balance(&s, HolderKind::Address, &word(2), &cur), Ok(2 * PRICE));
    assert_eq!(money::balance(&s, HolderKind::Address, &word(5), &cur), Ok(PRICE));
}
