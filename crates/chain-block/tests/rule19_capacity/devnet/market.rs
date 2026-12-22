//! An auction signed by funded test wallets. Both executors start from
//! the same numbered unit, and independently apply the same block bytes.
use super::*;
use chain_exec::{
    handlers::market::{unit_bind, work_bind},
    typed::{Holding, NftClass, Owned as Count, Resale, Split, Unit, Work},
};
use chain_tx::{ids, nft_ops as nft};
use Value::{Struct as S, Uint as N};

pub(super) const ART: B32 = [0x8c; 32];
pub(super) fn fee() -> Value {
    S(vec![Value::b32(&ZERO32), N(0), N(0)])
}
pub(super) fn source(numbering: u8) -> (Chain, B32) {
    let mut c = setup();
    let s = &mut c.state;
    let work = Work {
        status: Work::OPEN,
        birth_currency: asset_fake6529(),
        class_count: 1,
        mutability: nft::mutability::FROZEN,
        ..Default::default()
    };
    let class = NftClass {
        numbering,
        supply_rule: nft::supply::FIXED,
        variation: nft::variation::IDENTICAL,
        minted: 1,
        cap: 1,
        binding: nft::binding::FREE,
        resale: Resale { base: nft::resale_base::PRICE, rate_bps: 1000, ..Default::default() },
        ..Default::default()
    };
    let seller = word(7);
    let unit = Unit { holder: seller, holder_count: 1, status: Unit::HELD, acquired_ms: T0, ..Default::default() };
    let holding = Holding { quantity: 1, last_update_ms: T0, avg_acquired_ms: T0, ..Default::default() };
    let count = Count { quantity: 1, last_update_ms: T0, avg_acquired_ms: T0, ..Default::default() };
    let share = nft::Share { recipient_kind: nft::recipient::ADDRESS, recipient: word(11), bps: 10_000 };
    typed::put(s, &keys::work(&ART), &work).unwrap();
    typed::put(s, &keys::nft_class(&ART, 1), &class).unwrap();
    typed::put(s, &keys::unit(&ART, 1, 1), &unit).unwrap();
    if numbering == nft::numbering::AT_MINT {
        typed::put(s, &keys::holding(&ART, 1, &seller), &holding).unwrap();
    }
    typed::put(s, &keys::owned(Count::WORK, &ART, &seller), &count).unwrap();
    typed::put(s, &keys::split(&ART, nft::split::RESALE), &Split { shares: vec![share] }).unwrap();
    (c, unit_bind(&work_bind(&ART, &work), 1, 1, &unit))
}
fn send(c: &mut Chain, peer: &mut Chain, slot: u64, wallet: u8, code: u16, fields: Vec<Value>) -> B32 {
    send_at(c, peer, slot, wallet, code, fields, 0)
}
fn send_at(c: &mut Chain, peer: &mut Chain, slot: u64, wallet: u8, code: u16, fields: Vec<Value>, nonce: u64) -> B32 {
    let p = if code == 0x1427 { [wallet; 32] } else { ZERO32 };
    let op = Op::from_value(code, &S(fields)).unwrap();
    let rules = Rules::rule19_devnet(NID);
    let work = chain_tx::work::admission_bound_for(
        &op,
        p == ZERO32,
        &[w(wallet).entry(&ZERO32)],
        &rules,
        false,
        &Default::default(),
    )
    .unwrap();
    let (raw, id) = signed_at(wallet, p, op, slot, nonce, work);
    rehearsal_tx(&raw, c.sched.rules_at(slot).unwrap(), id);
    let b = c.build(slot, Body { txs: vec![raw], ..Default::default() });
    let a = c.apply(&b);
    assert_eq!(a.results, peer.apply(&b).results);
    assert_eq!(c.state.roots(), peer.state.roots());
    assert_eq!(a.results.len(), 1);
    assert_eq!(a.results[0].code, 0, "market op {code:04x}");
    eprintln!("market {code:04x} block bytes={} ru={}", b.block.encoded_len(), a.results[0].ru_used);
    id
}
fn balance(c: &Chain, i: u8) -> u128 {
    money::balance(&c.state, HolderKind::Address, &word(i), &asset_fake6529()).unwrap()
}
#[test]
fn listed_bid_outbid_settle() {
    auction(nft::numbering::AT_MINT);
}
#[test]
fn auction_for_an_individuated_unit() {
    auction(nft::numbering::ON_CLAIM);
}
fn auction(numbering: u8) {
    let (mut c, bind) = source(numbering);
    let (mut peer, _) = source(numbering);
    let create = send(
        &mut c,
        &mut peer,
        4,
        7,
        0x1422,
        vec![
            N(1),
            Value::b32(&ART),
            N(1),
            N(1),
            N(1),
            N(10 * ONE),
            Value::b32(&asset_fake6529()),
            N(0),
            N((T0 + 7 * SLOT_MS).into()),
            fee(),
            Value::b32(&bind),
            N(0),
        ],
    );
    let id = ids::object_id(&create, 0, 0x1721);
    let bid = |n| vec![Value::b32(&id), N(n), fee()];
    let held = |c: &Chain| money::balance(&c.state, HolderKind::Escrow, &id, &asset_fake6529()).unwrap();
    let seller = balance(&c, 7);
    send(&mut c, &mut peer, 5, 8, 0x1423, bid(10 * ONE));
    assert_eq!(held(&c), 10 * ONE);
    let first = balance(&c, 8);
    send(&mut c, &mut peer, 6, 9, 0x1423, bid(20 * ONE));
    assert_eq!(held(&c), 20 * ONE);
    assert_eq!(balance(&c, 8), first + 10 * ONE);
    let artist = balance(&c, 11);
    send(&mut c, &mut peer, 7, 10, 0x1424, vec![Value::b32(&id)]);
    assert_eq!(held(&c), 0);
    assert_eq!(balance(&c, 7), seller + 18 * ONE);
    assert_eq!(balance(&c, 11), artist + 2 * ONE);
    let u = typed::get::<Unit, _>(&c.state, &keys::unit(&ART, 1, 1)).unwrap();
    let count = typed::get::<Count, _>(&c.state, &keys::owned(Count::WORK, &ART, &word(9))).unwrap();
    assert_eq!(count.quantity, 1);
    let h = typed::get::<Holding, _>(&c.state, &keys::holding(&ART, 1, &word(9))).unwrap();
    assert_eq!(h.quantity, u64::from(numbering == nft::numbering::AT_MINT));
    assert_eq!((u.holder, u.lock_ref, u.sale_count), (word(9), ZERO32, 1));
}

#[test]
fn encode_before_batching() {
    use chain_tx::market_ops::{OrderFill, MAX_CO_SIGS, MAX_SIGNED_BYTES, SIG_BYTES};
    let rules = Rules::rule19_devnet(NID);
    for (count, dormant) in [(16, false), (1, true)] {
        let mut fills = vec![];
        for i in 1..=count {
            let mut fill = OrderFill { order_ref: [i; 32], quantity: 1, limit: ONE, ..Default::default() };
            if dormant {
                fill.signed = vec![1; MAX_SIGNED_BYTES as usize];
                fill.co_sigs = vec![vec![1; SIG_BYTES]; MAX_CO_SIGS as usize];
            }
            fills.push(S(fill.to_fields()));
        }
        let body = S(vec![N(1), Value::List(fills), N(u128::from(count) * ONE)]);
        let op = Op::from_value(0x1421, &body).unwrap();
        let (raw, id) = signed(1, op, 4, 4_000_000);
        let tx = rehearsal_tx(&raw, &rules, id);
        assert_eq!(tx.encode().unwrap(), raw);
        assert!(raw.len() <= rules.max_tx_bytes);
        assert_eq!(chain_tx::market_ext::check(0x1421, &body, &tx.header, &rules).is_err(), dormant);
        eprintln!("batch entries={count} dormant={dormant} bytes={}", raw.len());
    }
}

#[test]
fn primary_sale_awards_the_capped_lot_and_credits_the_split() {
    use chain_exec::typed::{Covenant, Power};
    let init = || {
        let mut c = setup();
        let work = Work {
            status: Work::OPEN,
            birth_currency: asset_fake6529(),
            class_count: 1,
            conservation_tier: nft::tier::CONSERVATION_WAIVED,
            ..Default::default()
        };
        let class = NftClass {
            numbering: nft::numbering::AT_MINT,
            supply_rule: nft::supply::MARKET,
            sale_handler: nft::sale::UNIFORM,
            variation: nft::variation::IDENTICAL,
            cap: 1,
            binding: nft::binding::FREE,
            start_ms: T0 + 4 * SLOT_MS,
            end_ms: T0 + 6 * SLOT_MS,
            pay_asset: asset_fake6529(),
            price: ONE,
            ..Default::default()
        };
        let share = nft::Share { recipient_kind: nft::recipient::ADDRESS, recipient: word(11), bps: 10_000 };
        let power = Power {
            power: nft::power::MINT,
            holder: nft::holder::CREATOR,
            rule: nft::rule::PRIMARY,
            ..Default::default()
        };
        let s = &mut c.state;
        typed::put(s, &keys::work(&ART), &work).unwrap();
        typed::put(s, &keys::nft_class(&ART, 1), &class).unwrap();
        typed::put(s, &keys::split(&ART, nft::split::PRIMARY), &Split { shares: vec![share] }).unwrap();
        typed::put(s, &keys::covenant(&ART), &Covenant { delay_days: 1, powers: vec![power] }).unwrap();
        c
    };
    let (mut c, mut peer) = (init(), init());
    let mut bids = vec![];
    for i in 4..=5 {
        let tx = send(&mut c, &mut peer, i, i as u8, 0x1425, vec![Value::b32(&ART), N(1), N(0), N(1), N(ONE), fee()]);
        bids.push(ids::object_id(&tx, 0, 0x1723))
    }
    let artist = balance(&c, 11);
    let loser = balance(&c, 5);
    let winner = bids[0];
    bids.sort();
    send(
        &mut c,
        &mut peer,
        6,
        6,
        0x1426,
        vec![Value::b32(&ART), N(1), Value::List(bids.iter().map(Value::b32).collect())],
    );
    let unit = typed::get::<Unit, _>(&c.state, &keys::unit(&ART, 1, 1)).unwrap();
    assert_eq!((unit.holder, unit.mint_ref, unit.basis), (word(4), winner, ONE));
    assert_eq!(balance(&c, 11), artist + ONE);
    assert_eq!(balance(&c, 5), loser + ONE);
    for id in bids {
        assert_eq!(money::balance(&c.state, HolderKind::Escrow, &id, &asset_fake6529()).unwrap(), 0);
    }
}

fn replicas() -> (Chain, Chain, B32) {
    let (c, b) = source(nft::numbering::AT_MINT);
    (c, source(nft::numbering::AT_MINT).0, b)
}
fn buyer(c: &Chain, i: u8) {
    let unit = typed::get::<Unit, _>(&c.state, &keys::unit(&ART, 1, 1)).unwrap();
    assert_eq!((unit.holder, unit.sale_count, unit.lock_ref), (word(i), 1, ZERO32))
}
#[test]
fn numbered_basket_and_matching_offer() {
    for basket in [false, true] {
        let (mut c, mut peer, unit) = replicas();
        let end = N((T0 + 7 * SLOT_MS).into());
        let empty = || Value::List(vec![]);
        let money = Value::b32(&asset_fake6529());
        let artist = balance(&c, 11);
        if basket {
            let lot = Abi::tagged("6529.NftLotBind.v1").bytes32(&unit).hash();
            let tx = send(
                &mut c,
                &mut peer,
                4,
                7,
                0x142b,
                vec![
                    N(1),
                    Value::b32(&ART),
                    N(1),
                    Value::List(vec![N(1)]),
                    N(1),
                    N(10 * ONE),
                    money,
                    empty(),
                    end,
                    Value::b32(&ZERO32),
                    fee(),
                    Value::b32(&lot),
                    N(9 * ONE),
                ],
            );
            let id = ids::object_id(&tx, 0, 0x1727);
            send(&mut c, &mut peer, 5, 8, 0x142c, vec![Value::b32(&id), empty(), empty(), empty(), N(10 * ONE), fee()]);
        } else {
            let w = typed::get::<Work, _>(&c.state, &keys::work(&ART)).unwrap();
            let clauses = Value::List(vec![S(vec![N(1), N(0), N(1), N(1)])]);
            let tx = send(
                &mut c,
                &mut peer,
                4,
                8,
                0x142d,
                vec![
                    Value::b32(&ART),
                    N(1),
                    N(2),
                    N(10 * ONE),
                    money,
                    end,
                    Value::b32(&ZERO32),
                    fee(),
                    Value::b32(&work_bind(&ART, &w)),
                    clauses,
                ],
            );
            let id = ids::object_id(&tx, 0, 0x1728);
            send(&mut c, &mut peer, 5, 7, 0x142e, vec![Value::b32(&id), N(1), N(9 * ONE), fee()]);
            let esc = |c: &Chain| money::balance(&c.state, HolderKind::Escrow, &id, &asset_fake6529()).unwrap();
            assert_eq!(esc(&c), 10 * ONE);
            send_at(&mut c, &mut peer, 6, 8, 0x142f, vec![Value::List(vec![S(vec![N(2), Value::b32(&id)])])], 1);
            assert_eq!(esc(&c), 0);
        }
        buyer(&c, 8);
        assert_eq!(balance(&c, 11), artist + ONE);
    }
}
#[test]
fn sealed_release_refunds_excess() {
    let (mut c, mut peer, unit) = replicas();
    let tx = send(
        &mut c,
        &mut peer,
        4,
        7,
        0x1422,
        vec![
            N(3),
            Value::b32(&ART),
            N(1),
            N(1),
            N(1),
            N(10 * ONE),
            Value::b32(&asset_fake6529()),
            N(0),
            N((T0 + 8 * SLOT_MS).into()),
            fee(),
            Value::b32(&unit),
            N(0),
        ],
    );
    let id = ids::object_id(&tx, 0, 0x1725);
    let salt = [9; 32];
    let hash = Abi::tagged("6529.NftSealedBid.v1")
        .bytes32(&id)
        .bytes32(&word(8))
        .uint(10 * ONE)
        .bytes32(&ZERO32)
        .uint(0)
        .uint(0)
        .bytes32(&salt)
        .hash();
    send(&mut c, &mut peer, 5, 8, 0x1428, vec![Value::b32(&id), Value::b32(&hash), N(12 * ONE)]);
    let before = balance(&c, 8);
    send(
        &mut c,
        &mut peer,
        8,
        9,
        0x1429,
        vec![Value::b32(&id), Value::b32(&word(8)), N(10 * ONE), fee(), Value::b32(&salt)],
    );
    send(&mut c, &mut peer, 12, 10, 0x142a, vec![Value::b32(&id), Value::List(vec![])]);
    buyer(&c, 8);
    assert_eq!(balance(&c, 8), before + 2 * ONE);
}
#[test]
fn signed_cancellation_and_batched_fills() {
    use chain_tx::market_ops::{side, OrderCreate, OrderFill};
    for cancel in [false, true] {
        let (mut c, mut peer, bind) = replicas();
        let order = OrderCreate {
            side: side::SELL,
            work_id: ART,
            class_index: 1,
            serial: 1,
            quantity: 1,
            unit_price: 10 * ONE,
            end_unit_price: 10 * ONE,
            pay_asset: asset_fake6529(),
            expires_ms: T0 + 7 * SLOT_MS,
            bind,
            ..Default::default()
        };
        let tx = send(&mut c, &mut peer, 4, 7, 0x140c, order.to_fields());
        let id = ids::object_id(&tx, 0, keys::family::ORDER);
        if cancel {
            send_at(&mut c, &mut peer, 5, 7, 0x1420, vec![Value::b32(&word(7)), N(0)], 1);
            let m = typed::get::<chain_exec::typed::MakerOrders, _>(&c.state, &keys::maker_orders(&word(7))).unwrap();
            assert_eq!(m.counter, 1);
        } else {
            let fill = OrderFill { order_ref: id, quantity: 1, limit: 10 * ONE, ..Default::default() };
            send(&mut c, &mut peer, 5, 8, 0x1421, vec![N(1), Value::List(vec![S(fill.to_fields())]), N(10 * ONE)]);
            buyer(&c, 8);
        }
    }
}
#[test]
fn creator_lowers_future_resale_terms() {
    use chain_exec::typed::{Covenant, Power};
    let (mut c, mut peer, _) = replicas();
    for chain in [&mut c, &mut peer] {
        let mut work = typed::get::<Work, _>(&chain.state, &keys::work(&ART)).unwrap();
        work.creators = vec![[40; 32]];
        typed::put(&mut chain.state, &keys::work(&ART), &work).unwrap();
        let power = Power {
            power: nft::power::ROYALTY,
            holder: nft::holder::CREATOR,
            rule: nft::rule::PRIMARY,
            ..Default::default()
        };
        typed::put(&mut chain.state, &keys::covenant(&ART), &Covenant { powers: vec![power], delay_days: 1 }).unwrap();
    }
    let terms = nft::ResaleTerms { base: nft::resale_base::PRICE, rate_bps: 500, ..Default::default() };
    send(&mut c, &mut peer, 4, 40, 0x1427, vec![Value::b32(&ART), N(1), S(terms.to_fields())]);
    let class = typed::get::<NftClass, _>(&c.state, &keys::nft_class(&ART, 1)).unwrap();
    assert_eq!((class.resale.rate_bps, class.next_resale.rate_bps), (1000, 500));
}

#[test]
fn signed_bundle_credits_principals_and_commits_both_fee_events() {
    let (mut c, mut peer, unit) = replicas();
    let bind = Abi::tagged("6529.NftLotBind.v1").bytes32(&unit).hash();
    let empty = || Value::List(vec![]);
    let fee = |i, bps, flat| S(vec![Value::b32(&[i; 32]), N(bps), N(flat)]);
    let tx = send(
        &mut c,
        &mut peer,
        4,
        7,
        0x142b,
        vec![
            N(1),
            Value::b32(&ART),
            N(1),
            Value::List(vec![N(1)]),
            N(1),
            N(1000),
            Value::b32(&asset_fake6529()),
            empty(),
            N((T0 + 7 * SLOT_MS).into()),
            Value::b32(&ZERO32),
            fee(40, 500, 20),
            Value::b32(&bind),
            N(830),
        ],
    );
    let id = ids::object_id(&tx, 0, 0x1727);
    let principal =
        |c: &Chain, i| money::balance(&c.state, HolderKind::Principal, &[i; 32], &asset_fake6529()).unwrap();
    let before = (balance(&c, 7), balance(&c, 11), principal(&c, 40), principal(&c, 41));
    let unit = |c: &Chain| typed::get::<Unit, _>(&c.state, &keys::unit(&ART, 1, 1)).unwrap();
    let mut root = unit(&c).history_root;
    let fill = send(
        &mut c,
        &mut peer,
        5,
        8,
        0x142c,
        vec![Value::b32(&id), empty(), empty(), empty(), N(1038), fee(41, 250, 10)],
    );
    buyer(&c, 8);
    assert_eq!(balance(&c, 7) - before.0, 830);
    assert_eq!(balance(&c, 11) - before.1, 103);
    assert_eq!(principal(&c, 40) - before.2, 70);
    assert_eq!(principal(&c, 41) - before.3, 35);
    assert_eq!(unit(&c).basis, 1000);
    assert_eq!(money::balance(&c.state, HolderKind::Escrow, &id, &asset_fake6529()).unwrap(), 0);
    let n = (1u128 << 56) | 1;
    for (kind, a, b, count, v) in [
        (17u128, word(7), id, n, 0u128),
        (18, word(7), word(8), n, 1000),
        (20, word(7), ZERO32, n, 103),
        (21, [40; 32], word(7), 1, 70),
        (21, [41; 32], word(8), 2, 35),
    ] {
        root = Abi::tagged("6529.NftEvent.v1")
            .bytes32(&root)
            .uint(kind)
            .uint((T0 + 5 * SLOT_MS).into())
            .bytes32(&fill)
            .bytes32(&a)
            .bytes32(&b)
            .uint(count)
            .uint(v)
            .hash();
    }
    assert_eq!(unit(&c).history_root, root);
}
