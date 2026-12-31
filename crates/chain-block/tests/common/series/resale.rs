//! Create a work before the rule boundary and trade its pooled units
//! after it. Two sellers list identical pairs of units. The sales fall
//! one slot apart, on either side of the royalty change.
use super::*;
use chain_exec::typed::{MakerOrders, NftClass};
use chain_state::{records, state::StateView};
use chain_tx::{
    codes,
    ids::kind,
    market_ops::{side, OrderCreate, OrderFill},
};

pub(crate) const CASE: Case = Case {
    name: "RESALE",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[0, 2, 6, 12, 14, 20158, 20166, 20168, 20171, 20173, 20178, 20180],
    durable: &[1, 4, 10, 15, 20161, 20167, 20169, 20172, 20174, 20179, 20182],
    blocks: 354,
    requests: run,
};

fn cash(life: &Story<'_>, who: u8) -> u128 {
    money::balance(&life.chain.state, HolderKind::Address, &addr(who), &life.cur()).unwrap()
}

fn edition(life: &Story<'_>, w: B32) -> NftClass {
    typed::get(&life.chain.state, &keys::nft_class(&w, 1)).unwrap()
}

fn current(life: &Story<'_>, w: B32) -> Work {
    typed::get(&life.chain.state, &keys::work(&w)).unwrap()
}

fn holding(life: &Story<'_>, w: B32, who: u8) -> Holding {
    typed::get(&life.chain.state, &keys::holding(&w, 1, &addr(who))).unwrap()
}

fn check_lots(life: &Story<'_>, w: B32, who: u8, locked: u64, expected: &[(u64, u128)]) {
    let h = holding(life, w, who);
    assert_eq!((h.quantity, h.locked, h.lots_out), (expected.iter().map(|l| l.0).sum(), locked, 0));
    assert_eq!(h.lots.iter().map(|l| (l.quantity, l.high)).collect::<Vec<_>>(), expected);
}

fn escrow(life: &Story<'_>, id: &B32) -> u128 {
    held_money::held(&life.chain.state, id, &life.cur()).unwrap()
}

fn open(life: &Story<'_>, maker: u8) -> u32 {
    let m: MakerOrders = typed::get(&life.chain.state, &keys::maker_orders(&addr(maker))).unwrap();
    m.open
}

// The spend cap and minimum produce the same refusal code. Check the
// offending field too, before replaying the unmodified signed request.
fn detail(life: &Story<'_>, order: &Order, field: u32) {
    let draft = life.chain.draft(life.next(), Body { txs: vec![order.bytes.clone()], ..Default::default() });
    let out = verdict(life.chain.run_draft(&draft));
    let [r] = out.results.as_slice() else { panic!("missing receipt") };
    assert_eq!((r.tx_id, r.code, r.detail), (order.id, order.expected, field << 16));
    println!("RESALE_FIELD|{}|{:04X}|{:04X}|{field}", life.next(), order.code, r.code);
}

fn royalty(rate_bps: u16) -> ResaleTerms {
    ResaleTerms { base: resale_base::PRICE, rate_bps, ..Default::default() }
}

fn create(life: &mut Story<'_>) -> B32 {
    let mut op = work(addr(1));
    let Op::WorkCreate(data) = &mut op else { unreachable!() };
    data.mutability = mutability::FROZEN;
    data.powers.push(PowerTerm { power: power::ROYALTY, holder: holder::CREATOR, rule: rule::PRIMARY });
    data.resale_split[0].recipient = addr(5);
    let draft = transaction(&life.chain, life.next(), 1, person(1), (op.code(), 1), op.to_value(), 0);
    let w = object_id(&paid(life, draft), 0, kind::WORK);
    assert_eq!(current(life, w).status, Work::DRAFT);
    w
}

fn issue(life: &mut Story<'_>, w: B32, base: u8, qty: u64) {
    let mut op = class(w, false);
    let Op::ClassAdd(c) = &mut op else { unreachable!() };
    c.numbering = numbering::NONE;
    c.resale = ResaleTerms { base, ..royalty(1000) };
    let accept = Op::CreatorAccept(CreatorAccept {
        work_id: w,
        manifest_hash: MANIFEST,
        class_count: 1,
        floor: floor::ALWAYS_RECORDED,
        accept: accept::ACCEPT,
    });
    for op in [op, accept, mint(w, 1, addr(1), qty)] {
        let order = transaction(&life.chain, life.next(), 1, person(1), (op.code(), 1), op.to_value(), 0);
        life.submit_signed(order, person(1), (0, 0));
    }
    assert_eq!(current(life, w).status, Work::OPEN);
    assert_eq!(edition(life, w).minted, qty);
    assert_eq!(holding(life, w, 1).quantity, qty);
    if base == resale_base::NEW_HIGH {
        check_lots(life, w, 1, 0, &[(qty, 0)]);
    }
}

fn primary(life: &mut Story<'_>, w: B32, buyer: u8, price: u128) {
    let ask = Op::OrderCreate(Box::new(OrderCreate {
        side: side::SELL,
        work_id: w,
        class_index: 1,
        quantity: 1,
        unit_price: price,
        end_unit_price: price,
        pay_asset: life.cur(),
        expires_ms: life.time() + DAY,
        bind: life.binding(w),
        ..Default::default()
    }));
    let item = transaction(&life.chain, life.next(), 1, ZERO32, (ask.code(), 1), ask.to_value(), 0);
    let order_ref = object_id(&life.submit_signed(item, ZERO32, (0, 0)), 0, keys::family::ORDER);
    let fill = Op::OrderFill(Box::new(OrderFill { order_ref, quantity: 1, limit: price, ..Default::default() }));
    let item = transaction(&life.chain, life.next(), buyer, ZERO32, (fill.code(), 1), fill.to_value(), 0);
    let before = (cash(life, 1), cash(life, 5));
    let tx = life.submit_signed(item, ZERO32, (price, 0));
    assert_eq!((cash(life, 1), cash(life, 5)), (before.0 + price, before.1));
    assert_eq!(escrow(life, &market::fill_id(&tx)), 0);
    assert!(!records::exists(&life.chain.state, &keys::fill_list()).unwrap());
    assert_eq!(open(life, 1), 0);
}

fn lower(life: &mut Story<'_>, w: B32, who: u8, rate: u16, code: u16, field: u32) {
    let body = S(vec![b(w), N(1), S(royalty(rate).to_fields())]);
    let tx = transaction(&life.chain, life.next(), who, person(who), (0x1427, 1), body, code);
    detail(life, &tx, field);
    let mut expected = edition(life, w);
    let mut work = current(life, w);
    let now = life.time();
    let cause = life.submit_signed(tx, person(who), (0, 0));
    if code == 0 {
        work.provenance_root = Abi::tagged("6529.NftEvent.v1")
            .bytes32(&work.provenance_root)
            .uint(23)
            .uint(now.into())
            .bytes32(&cause)
            .bytes32(&person(who))
            .bytes32(&ZERO32)
            .uint(1)
            .uint((now + 7 * DAY).into())
            .hash();
        if expected.next_resale_ms != 0 {
            assert!(expected.next_resale_ms <= now);
            expected.resale = expected.next_resale;
        }
        expected.next_resale = typed::Resale { base: resale_base::PRICE, rate_bps: rate, ..Default::default() };
        expected.next_resale_ms = now + 7 * DAY;
        expected.resale_act_by = person(who);
        expected.resale_act_wallet = addr(who);
    }
    assert_eq!(current(life, w), work);
    assert_eq!(edition(life, w), expected);
}

struct Basket {
    work: B32,
    id: B32,
    maker: u8,
}

impl Basket {
    fn entry(&self, life: &Story<'_>) -> Option<Vec<u8>> {
        life.chain.state.get(&[&[0xe1, 0x17][..], &self.id].concat()).unwrap()
    }

    fn create(life: &mut Story<'_>, w: B32, maker: u8, side: u8, qty: u64, price: u128) -> Self {
        let root = Abi::tagged("6529.NftLotBind.v1").bytes32(&life.binding(w)).hash();
        let body = S(vec![
            N(side.into()),
            b(w),
            N(1),
            L(vec![]),
            N(qty.into()),
            N(price),
            b(life.cur()),
            L(vec![]),
            N((life.time() + DAY).into()),
            z(),
            fee(),
            b(root),
            N(0),
        ]);
        let order = transaction(&life.chain, life.next(), maker, ZERO32, (0x142b, 1), body, 0);
        let funding = if side == side::BUY { price * u128::from(qty) } else { 0 };
        assert_eq!(open(life, maker), 0);
        let tx = life.submit_signed(order, ZERO32, (funding, 0));
        let id = object_id(&tx, 0, 0x1727);
        assert_eq!(escrow(life, &id), funding);
        assert_eq!(open(life, maker), 1);
        let basket = Self { work: w, id, maker };
        assert!(basket.entry(life).unwrap().starts_with(&[0xe1, 0x17, 0, 1, 0]));
        basket
    }

    fn fill(&self, life: &Story<'_>, limit: u128, min: u128, code: u16) -> Order {
        let item = S(vec![b(self.id), L(vec![]), L(vec![]), L(vec![]), N(limit), fee(), N(min)]);
        let tx = transaction(&life.chain, life.next(), 3, ZERO32, (0x142c, 2), item, code);
        let cut = life.chain.sched.entries().last().unwrap().activation_slot;
        let old = life.chain.sched.rules_at(cut - 1).unwrap();
        assert!(!old.accepts_op(0x142c, 2));
        assert!(SignedTx::decode_admitted(&tx.bytes, old).is_err());
        tx
    }

    fn refuse(&self, life: &mut Story<'_>, limit: u128, min: u128, code: u16, field: u32) {
        let tx = self.fill(life, limit, min, code);
        detail(life, &tx, field);
        let state = |l: &Story<'_>| {
            (
                current(l, self.work),
                edition(l, self.work),
                holding(l, self.work, self.maker),
                holding(l, self.work, 3),
                open(l, self.maker),
                escrow(l, &self.id),
                self.entry(l),
                cash(l, self.maker),
                cash(l, 5),
            )
        };
        let before = state(life);
        life.submit_signed(tx, ZERO32, (0, 0));
        assert_eq!(state(life), before);
    }

    fn sell(&self, life: &mut Story<'_>, min: u128, royalty: u128) {
        let h = holding(life, self.work, self.maker);
        assert_eq!((h.quantity, h.locked), (2, 2));
        let before = (cash(life, self.maker), cash(life, 5));
        let time = life.time();
        let tx = self.fill(life, 300, min, 0);
        detail(life, &tx, 0);
        life.submit_signed(tx, ZERO32, (300, 0));
        let proceeds = 300 - royalty;
        assert_eq!((cash(life, self.maker), cash(life, 5)), (before.0 + proceeds, before.1 + royalty));
        check_lots(life, self.work, self.maker, 0, &[]);
        assert!(self.entry(life).is_none());
        assert_eq!((open(life, self.maker), escrow(life, &self.id)), (0, 0));
        println!("RESALE_SPLIT|{}|{time}|{}|{proceeds}|{royalty}", life.chain.slot, self.maker);
    }
}

fn bid(life: &mut Story<'_>, w: B32) {
    // When the taker sells, field 5 is the minimum net proceeds.
    // Field 7 applies only to buyers. The seller leaves it above all highs.
    let buy = Basket::create(life, w, 2, side::BUY, 1, 180);
    buy.refuse(life, 181, 1000, codes::FILL_LIMIT, 5);
    assert_eq!(escrow(life, &buy.id), 180);
    let before = (cash(life, 2), cash(life, 5));
    let order = buy.fill(life, 180, 1000, 0);
    detail(life, &order, 0);
    life.submit_signed(order, ZERO32, (0, 180));
    assert_eq!((open(life, 2), escrow(life, &buy.id)), (0, 0));
    assert!(buy.entry(life).is_none());
    assert_eq!((cash(life, 2), cash(life, 5)), before);
    check_lots(life, w, 3, 0, &[(1, 150)]);
    check_lots(life, w, 2, 0, &[(1, 201)]);
    buy.refuse(life, 180, 1000, codes::NOT_FOUND, 1);
}

fn lots(life: &mut Story<'_>) -> B32 {
    let w = create(life);
    issue(life, w, resale_base::NEW_HIGH, 2);

    // A new class accepts NEW_HIGH. A change of terms cannot propose
    // that base. Refusal precedes the charge and leaves the nonce free.
    let next = ResaleTerms { base: resale_base::NEW_HIGH, ..royalty(500) };
    let body = S(vec![b(w), N(1), S(next.to_fields())]);
    let tx = transaction(&life.chain, life.next(), 1, person(1), (0x1427, 1), body, codes::BAD_ENUM);
    life.reject_signed(tx, codes::BAD_ENUM);
    primary(life, w, 2, 201);
    primary(life, w, 2, 100);

    // The price is 300. Only the 100 lot gains value. The incoming
    // high is floor((201 + 150) / 2).
    let listing = Basket::create(life, w, 2, side::SELL, 2, 150);
    check_lots(life, w, 2, 2, &[(1, 201), (1, 100)]);
    listing.refuse(life, 299, 175, codes::FILL_LIMIT, 5);
    listing.refuse(life, 300, 176, codes::FILL_LIMIT, 7);
    listing.sell(life, 175, 5);
    check_lots(life, w, 3, 0, &[(1, 201), (1, 150)]);
    w
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    let w = create(life);
    assert_eq!(life.next(), cut);
    issue(life, w, resale_base::PRICE, 4);
    for owner in [2, 4] {
        primary(life, w, owner, 201);
        primary(life, w, owner, 100);
        assert_eq!(holding(life, w, owner).quantity, 2);
    }

    lower(life, w, 2, 500, codes::POWER_NOT_HELD, 1);
    lower(life, w, 1, 1000, codes::NO_CHANGE, 3);
    lower(life, w, 1, 1100, codes::RESALE_NOT_LOWER, 3);
    lower(life, w, 1, 500, 0, 0);
    let effective = edition(life, w).next_resale_ms;
    let at = life.chain.slot + 7 * 2880;
    assert_eq!(life.chain.sched.slot_start_ms(at).unwrap(), effective);
    lower(life, w, 1, 400, codes::NO_CHANGE, 2);

    life.before(at - 16);
    let indexed = lots(life);
    let earlier = Basket::create(life, w, 2, side::SELL, 2, 150);
    let later = Basket::create(life, w, 4, side::SELL, 2, 150);
    assert_ne!(earlier.id, later.id);
    lower(life, w, 1, 400, codes::NO_CHANGE, 2);

    // Both sellers ask 300. On consecutive slots the first pays 10%
    // of that price. The second pays 5% on a listing opened before the cut.
    assert_eq!(life.time() + 30_000, effective);
    earlier.sell(life, 0, 30);
    assert_eq!(holding(life, w, 3).quantity, 2);
    assert_eq!(life.time(), effective);
    later.sell(life, 0, 15);
    let buyer = holding(life, w, 3);
    assert_eq!((buyer.quantity, buyer.avg_basis), (4, 150));

    // Once the cut takes effect a request to raise it to 600 must fail
    // even though 600 is less than the original rate of 1000.
    lower(life, w, 1, 600, codes::RESALE_NOT_LOWER, 3);
    lower(life, w, 1, 500, codes::NO_CHANGE, 3);
    earlier.refuse(life, 300, 0, codes::NOT_FOUND, 1);
    bid(life, indexed);
    lower(life, w, 1, 400, 0, 0);
    assert_eq!(edition(life, w).resale.rate_bps, 500);
}
