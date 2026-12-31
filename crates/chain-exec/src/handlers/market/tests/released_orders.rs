use super::super::*;
use crate::{
    handlers::{self, testkit},
    meter::{Meter, Metered},
    typed::{AddressBinding, Principal},
};
use chain_state::{
    state::{Entries, StateError},
    Overlay, State,
};
use chain_tx::{
    hash::address_word,
    header::{SigEntry, TxHeader},
    market_ops::{form, OrderCancelEntry},
    market_orders::{BATCH_EMPTY, BATCH_FILL, CANCEL_ALL, ORDER_DEAD},
    ops::Op,
    rules::Rules,
    schedule::{Entry, Schedule},
    schema::Value,
    work,
};
use std::{cell::Cell, sync::LazyLock};

const EXPECT_RELEASE: bool = true;
const BINDING: u8 = if EXPECT_RELEASE { no::binding::IDENTITY } else { no::binding::FREE };
const AVAILABLE: u16 = if EXPECT_RELEASE { MARKS } else { Unit::PRIMARY_PENDING };
const READS: usize = if EXPECT_RELEASE { 1 } else { 0 };
const EXTRA: u64 = if EXPECT_RELEASE { 3700 } else { 0 };
const W: B32 = [42; 32];
const DUE: u64 = 900_000;
const END: u64 = DUE + 3_600_000;
const LIMIT: u128 = 120;
const MARKS: u16 = Unit::UNPLACED | Unit::PRIMARY_PENDING;
const MAKER: u8 = 1;
const BUYER: u8 = 2;
const FILL_TX: u8 = 90;

fn wallet(n: u8) -> B32 {
    address_word(&[n; 20])
}

fn principal(n: u8) -> B32 {
    [n + 64; 32]
}

// Both currencies use the same stored order forms. Add the two entries
// only to the in-memory schedule used to select the test parameters.
static PROFILES: LazyLock<[Params; 2]> = LazyLock::new(|| {
    const DAY: u64 = 86_400_000;
    let mut rows = chain_tx::schedule::released_through_eighteen();
    let net = ids::NETWORK_ID_CHAIN_1;
    let prior = Schedule::new(rows.clone(), net);
    let last = rows.last().unwrap();
    let width = u64::from(prior.rules(rows.len() - 1).unwrap().slot_ms);
    let at = 20806 * DAY;
    let slot = last.activation_slot + (at - last.activation_time_ms) / width;
    rows.push(Entry::new(19, Rules::joint_entry(), slot, at));
    let first = Schedule::new(rows.clone(), net);
    assert!(first.check().is_empty());
    let before = first.rules_at(slot).unwrap();
    let mut after = before.clone();
    after.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    after.issuance_start_day = 20810;
    after.currency_asset = ids::asset_6529();
    let delta = after.params().into_iter().filter(|x| !before.params().contains(x)).collect();
    let earliest = chain_tx::schedule::rows_to_switch(&mut rows, DAY / width).1;
    assert!(earliest <= 20810 * DAY);
    let cut = slot + 4 * DAY / width;
    rows.push(Entry::new(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, delta, cut, 20810 * DAY));
    let second = Schedule::new(rows, net);
    assert!(second.check().is_empty());
    let profiles = [Params::new(before.clone()), Params::new(second.rules_at(cut).unwrap().clone())];
    for p in &profiles {
        assert!(p.joint_19());
        assert_eq!(p.accepts_op(0x1415, 2), EXPECT_RELEASE);
        assert_eq!(p.accepts_op(0x1446, 1), EXPECT_RELEASE);
        assert_eq!(release_enabled(&p.rules), EXPECT_RELEASE);
    }
    profiles
});

fn terms_key() -> Vec<u8> {
    keys::KeyBuilder::new(0x1741).b32(&W).u8(1).build()
}

// Independent bytes catch changes to the version or the position of the
// original transaction. The grant mask remains part of the same record.
fn release_record(due: u64, step: u8) -> Vec<u8> {
    let mut b = vec![0; 196];
    b[..4].copy_from_slice(&[0x17, 0x41, 0, 2]);
    b[6] = 0x3e;
    b[53] = step;
    b[54] = 1;
    b[71..79].copy_from_slice(&due.to_be_bytes());
    b[79..111].copy_from_slice(&principal(MAKER));
    b[111..143].copy_from_slice(&wallet(MAKER));
    b[164..].fill(37);
    b
}

fn bind_wallet(s: &mut State, n: u8) {
    let who = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Default::default() };
    typed::put(s, &keys::principal(&principal(n)), &who).unwrap();
    let link = AddressBinding { principal_id: principal(n), via: AddressBinding::ANCHOR, ..Default::default() };
    typed::put(s, &keys::address_binding(&[n; 20]), &link).unwrap();
}

fn setup(p: &Params, count: u8, binding: u8, flags: u16) -> State {
    let mut s = State::new();
    let work = Work {
        status: Work::OPEN,
        birth_currency: p.currency_asset,
        creators: vec![principal(MAKER)],
        class_count: 1,
        ..Default::default()
    };
    let c = NftClass {
        binding,
        role: no::role::EDITION,
        variation: no::variation::IDENTICAL,
        supply_rule: no::supply::FIXED,
        numbering: no::numbering::AT_MINT,
        gift_rule: no::gift::FREE,
        sale_handler: no::sale::NONE,
        cap: count.into(),
        minted: count.into(),
        resale: Resale { base: no::resale_base::GAIN, rate_bps: 1000, ..Default::default() },
        ..Default::default()
    };
    typed::put(&mut s, &keys::work(&W), &work).unwrap();
    typed::put(&mut s, &keys::nft_class(&W, 1), &c).unwrap();
    if binding == no::binding::IDENTITY {
        s.set(&terms_key(), release_record(DUE, 255)).unwrap();
    }
    let share = |to, bps| no::Share { recipient_kind: no::recipient::ADDRESS, recipient: wallet(to), bps };
    for (kind, shares) in
        [(split::PRIMARY, vec![share(MAKER, 7500), share(3, 2500)]), (split::RESALE, vec![share(4, 10_000)])]
    {
        typed::put(&mut s, &keys::split(&W, kind), &Split { shares }).unwrap();
    }
    bind_wallet(&mut s, MAKER);
    bind_wallet(&mut s, BUYER);
    let basis = if flags & MARKS == 0 { 20 } else { 0 };
    let mut h = Holder::read(&s, &W, 1, &work, &wallet(MAKER)).unwrap();
    h.acquire(count.into(), 1, basis).unwrap();
    h.write(&mut s, &W, 1, &work).unwrap();
    for serial in 1..=count {
        let u = Unit {
            holder: wallet(MAKER),
            status: Unit::HELD,
            flags,
            basis,
            acquired_ms: 1,
            holder_count: 1,
            ..Default::default()
        };
        typed::put(&mut s, &keys::unit(&W, 1, serial.into()), &u).unwrap();
    }
    money::credit_unbound(&mut s, &[BUYER; 20], &p.currency_asset, 10_000, 1).unwrap();
    s
}

fn unit(s: &State, serial: u8) -> Unit {
    typed::get(s, &keys::unit(&W, 1, serial.into())).unwrap()
}

#[cfg(feature = "test-clock")]
#[test]
fn a_lender_and_a_buyer_wait_for_the_binding_release() {
    use chain_tx::actions;
    let p = Params::lone(actions::rules(&Rules::v1(actions::NET)));
    let check = |s: &State, time_ms, send| {
        let meter = Meter::new(p.max_tx_work, 0, p.state_ru_per_byte.into());
        let h = TxHeader { rule_version: p.version, ..Default::default() };
        let signer = Signer::PreIdentity { address: [BUYER; 20] };
        let cx = Cx { block: &Block { height: 2, time_ms }, meter: &meter, ..testkit::cx(&h, &signer, &p) };
        let result = lien_check(s, &cx, &W, 1, &unit(s, 1), &wallet(BUYER), LIMIT, send);
        (result, meter.op_work())
    };
    let bound = setup(&p, 1, no::binding::IDENTITY, 8);
    let free = setup(&p, 1, no::binding::FREE, 8);
    let read = p.prices().read();
    for send in [false, true] {
        let code = if send { 0x3418 } else { 0x348d };
        assert_eq!(check(&bound, DUE - 1, send), (Err(Fail::field(code, 1)), 2 * read));
        assert_eq!(check(&bound, DUE, send), (Ok(()), 2 * read));
        assert_eq!(check(&free, DUE - 1, send), (Ok(()), read));
    }
}

fn funds(s: &State, p: &Params, n: u8) -> u128 {
    money::balance(s, HolderKind::Address, &wallet(n), &p.currency_asset).unwrap()
}

fn order_id(serial: u8) -> B32 {
    ids::object_id(&[serial; 32], 0, keys::family::ORDER)
}

fn listing(s: &State, p: &Params, serial: u8) -> Op {
    let work = typed::get::<Work, _>(s, &keys::work(&W)).unwrap();
    Op::OrderCreate(Box::new(OrderCreate {
        side: side::SELL,
        work_id: W,
        class_index: 1,
        serial: serial.into(),
        quantity: 1,
        unit_price: 100,
        end_unit_price: 100,
        pay_asset: p.currency_asset,
        expires_ms: END,
        bind: unit_bind(&work_bind(&W, &work), 1, serial.into(), &unit(s, serial)),
        ..Default::default()
    }))
}

fn fill(serial: u8) -> OrderFill {
    OrderFill { order_ref: order_id(serial), quantity: 1, limit: LIMIT, ..Default::default() }
}

fn batch(mode: u128, count: u8, total: u128) -> Op {
    let entries = (1..=count).map(|i| Value::Struct(fill(i).to_fields())).collect();
    Op::from_value(BATCH_FILL, &Value::Struct(vec![Value::Uint(mode), Value::List(entries), Value::Uint(total)]))
        .unwrap()
}

fn bump() -> Op {
    Op::from_value(CANCEL_ALL, &Value::Struct(vec![Value::b32(&wallet(MAKER)), Value::Uint(0)])).unwrap()
}

fn header(p: &Params, op: &Op, who: u8) -> TxHeader {
    TxHeader {
        key_type: 1,
        key_id: wallet(who),
        principal: if matches!(op.code(), CANCEL_ALL | BATCH_FILL) { principal(who) } else { ZERO32 },
        fee_mode: 3,
        rule_version: p.version,
        max_work: p.max_tx_work,
        ..Default::default()
    }
}

// Count ClassTerms accesses at the underlying view, including reads made
// by children whose results the parent discards.
struct Reads<'a> {
    state: &'a State,
    terms: Cell<usize>,
}

impl StateView for Reads<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        if key.starts_with(&[0x17, 0x41]) {
            assert_eq!(key, terms_key().as_slice());
            self.terms.set(self.terms.get() + 1);
        }
        self.state.get(key)
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        self.state.range_counted(prefix, count)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Trial {
    result: Result<(), Fail>,
    reads: usize,
    op_work: u64,
    growth: u64,
    ru: u64,
}

// The signer is resolved before this boundary. Charge its work and the
// largest ordinary envelope, then meter the actual handler journal.
fn run(s: &mut State, p: &Params, who: u8, tx: u8, time_ms: u64, op: &Op, cap: u64) -> Trial {
    let h = TxHeader { max_work: cap, ..header(p, op, who) };
    op.check(&h, &p.rules).unwrap();
    let signer = if h.principal == ZERO32 {
        Signer::PreIdentity { address: [who; 20] }
    } else {
        Signer::Wallet { address: [who; 20] }
    };
    let meter = Meter::new(cap, work::sig_work(1).unwrap(), p.state_ru_per_byte.into());
    meter.envelope(work::ENVELOPE_STATE_BYTES).unwrap();
    let cx =
        Cx { tx_id: &[tx; 32], block: &Block { height: 2, time_ms }, meter: &meter, ..testkit::cx(&h, &signer, p) };
    let view = Reads { state: s, terms: Cell::new(0) };
    let mut draft = Overlay::new(&view);
    let result = meter
        .add(work::base_op_work_in(op.code(), p).unwrap())
        .and_then(|_| handlers::run(&mut Metered::new(&mut draft, &view, &meter), &cx, op));
    let result = if meter.out_of_work() {
        Err(Fail::Rule(Reject::new(codes::WORK_EXHAUSTED)))
    } else {
        if result.is_err() {
            assert!(draft.diff().is_empty(), "a refused order wrote to its caller");
        }
        result
    };
    let reads = view.terms.get();
    let diff = draft.into_diff();
    if result.is_ok() {
        s.apply(&diff).unwrap();
    }
    Trial { result, reads, op_work: meter.op_work(), growth: meter.handler_bytes(), ru: meter.ru_used().min(cap) }
}

fn prepaid<T>(s: &mut State, f: impl FnOnce(&mut dyn StateWrite) -> Result<T, ExecError>) -> T {
    let view = Reads { state: s, terms: Cell::new(0) };
    let mut draft = Overlay::new(&view);
    let result = f(&mut draft).unwrap();
    assert_eq!(view.terms.get(), 0);
    let diff = draft.into_diff();
    s.apply(&diff).unwrap();
    result
}

fn settle_book(s: &mut State, p: &Params) -> Vec<FillOutcome> {
    prepaid(s, |d| clear(d, p, &Block { height: 2, time_ms: DUE }, &[55; 32]))
}

fn list(s: &mut State, p: &Params, serial: u8) -> Trial {
    let op = listing(s, p, serial);
    run(s, p, MAKER, serial, DUE, &op, p.max_tx_work)
}

fn take(s: &mut State, p: &Params, op: &Op) -> Trial {
    run(s, p, BUYER, FILL_TX, DUE, op, p.max_tx_work)
}

fn listed(p: &Params, n: u8, binding: u8, flags: u16) -> State {
    let mut s = setup(p, n, binding, flags);
    for serial in 1..=n {
        let a = list(&mut s, p, serial);
        assert_eq!(a.result, Ok(()));
        assert_eq!(a.reads, if binding == no::binding::IDENTITY { 1 } else { 0 });
        let u = unit(&s, serial);
        assert_eq!((u.holder, u.flags, u.lock_ref), (wallet(MAKER), flags | LOCKED, order_id(serial)));
    }
    s
}

fn quote(p: &Params, op: &Op) -> u64 {
    let signatures = [SigEntry { key_type: 1, role: 0, sig: vec![], proof: vec![] }];
    let h = header(p, op, if matches!(op.code(), BATCH_FILL | code::ORDER_FILL) { BUYER } else { MAKER });
    let bound = work::admission_bound_for_header(op, &signatures, p, false, &Default::default(), &h).unwrap();
    assert_eq!(work::check_bound(bound, bound), Ok(()));
    assert_eq!(work::check_bound(bound - 1, bound), Err(Reject::header(codes::WORK_EXHAUSTED, 14)));
    bound
}

#[test]
fn earlier_orders_skip_terms_and_keep_their_unit_checks() {
    let prior = Params::new(Rules::market_preview(ZERO32));
    assert!(!release_enabled(&prior.rules));
    for p in std::iter::once(&prior).chain(PROFILES.iter().filter(|p| !release_enabled(&p.rules))) {
        let mut s = setup(p, 1, no::binding::IDENTITY, MARKS);
        let roots = s.roots();
        let refused = list(&mut s, p, 1);
        assert_eq!((refused.result, refused.reads), (Err(shut(code::ORDER_CREATE)), 0));
        assert_eq!(s.roots(), roots);

        let mut clean = listed(p, 1, no::binding::FREE, 0);
        let bound = typed::get::<NftClass, _>(&s, &keys::nft_class(&W, 1)).unwrap();
        typed::put(&mut clean, &keys::nft_class(&W, 1), &bound).unwrap();
        clean.set(&terms_key(), release_record(DUE, 0)).unwrap();
        let roots = clean.roots();
        let refused = take(&mut clean, p, &Op::OrderFill(Box::new(fill(1))));
        assert_eq!((refused.result, refused.reads), (Err(shut(code::ORDER_FILL)), 0));
        assert_eq!(clean.roots(), roots);
    }
}

#[test]
fn plain_free_never_reads_terms_or_takes_a_returned_unit() {
    for p in PROFILES.iter() {
        let mut s = setup(p, 1, no::binding::FREE, MARKS);
        s.set(&terms_key(), vec![0x17, 0x41, 0, 2]).unwrap();
        let blocked = list(&mut s, p, 1);
        assert_eq!((blocked.result, blocked.reads), (Err(Fail::field(codes::UNIT_STATE, 4)), 0));
        let mut u = unit(&s, 1);
        u.flags = Unit::PRIMARY_PENDING;
        typed::put(&mut s, &keys::unit(&W, 1, 1), &u).unwrap();
        let created = list(&mut s, p, 1);
        assert_eq!((created.result, created.reads, created.op_work), (Ok(()), 0, price::CREATE + price::EVENT));
        let op = Op::OrderFill(Box::new(fill(1)));
        let taken = take(&mut s, p, &op);
        assert_eq!((taken.result, taken.reads), (Ok(()), 0));
        assert_eq!(settle_book(&mut s, p)[0].units, 1);
        assert_eq!(unit(&s, 1).flags, 0);
        assert_eq!((funds(&s, p, MAKER), funds(&s, p, 3)), (75, 25));
    }
}

#[test]
fn listing_charges_before_reading_and_uses_the_exact_deadline() {
    for p in PROFILES.iter() {
        let charged = price::CREATE + price::EVENT + EXTRA;
        assert_eq!(p.prices().read(), 3700);
        let mut s = setup(p, 1, no::binding::IDENTITY, MARKS);
        let ask = listing(&s, p, 1);
        assert_eq!(quote(p, &ask), 592_850 + EXTRA);
        let mut pooled = ask.clone();
        let Op::OrderCreate(o) = &mut pooled else { unreachable!() };
        o.serial = 0;
        assert_eq!(quote(p, &pooled), 592_850 + p.prices().absent() - price::EVENT + EXTRA);
        let blocked = if EXPECT_RELEASE { Fail::field(0x3418, 3) } else { shut(code::ORDER_CREATE) };
        let mut mask = vec![0; 164];
        mask[..4].copy_from_slice(&[0x17, 0x41, 0, 1]);
        mask[6] = 0x3e;
        for terms in [None, Some(mask), Some(release_record(DUE, 0)), Some(release_record(DUE, 255))] {
            match terms {
                None => s.delete(&terms_key()).unwrap(),
                Some(b) => s.set(&terms_key(), b).unwrap(),
            }
            let before = s.roots();
            let r = run(&mut s, p, MAKER, 1, DUE - 1, &ask, p.max_tx_work);
            assert_eq!((r.result, r.op_work, r.reads), (Err(blocked.clone()), charged, READS));
            assert_eq!(s.roots(), before);
        }
        let cap = charged + work::sig_work(1).unwrap() + work::ENVELOPE_STATE_BYTES * u64::from(p.state_ru_per_byte);
        let low = run(&mut s, p, MAKER, 1, DUE, &ask, cap - 1);
        assert_eq!((low.result, low.reads), (Err(Fail::Rule(Reject::new(codes::WORK_EXHAUSTED))), 0));

        for (step, time) in [(0, DUE), (255, DUE), (255, DUE + 1)] {
            let mut ready = s.fork();
            let b = release_record(DUE, step);
            ready.set(&terms_key(), b.clone()).unwrap();
            let r = run(&mut ready, p, MAKER, 1, time, &ask, quote(p, &ask));
            if !EXPECT_RELEASE {
                assert_eq!((r.result, r.op_work, r.reads), (Err(shut(code::ORDER_CREATE)), charged, 0));
                continue;
            }
            assert_eq!((r.result, r.op_work, r.reads), (Ok(()), charged, 1));
            assert_eq!(unit(&ready, 1).flags, MARKS | LOCKED);
            assert_eq!(ready.get(&terms_key()).unwrap(), Some(b));
        }
    }
}

#[test]
fn corrupt_terms_stop_the_operation_before_any_money_moves() {
    let mut old = release_record(DUE, 0);
    old.truncate(164);
    old[3] = 1;
    let mut no_origin = release_record(DUE, 255);
    no_origin[164..].fill(0);
    let mut wrong_version = release_record(DUE, 255);
    wrong_version[3] = 1;
    for p in PROFILES.iter() {
        let mut state = listed(p, 1, BINDING, AVAILABLE);
        let mut class = typed::get::<NftClass, _>(&state, &keys::nft_class(&W, 1)).unwrap();
        class.binding = no::binding::IDENTITY;
        typed::put(&mut state, &keys::nft_class(&W, 1), &class).unwrap();
        let stopped = |outcome: Result<(), Fail>, code: u16| {
            if EXPECT_RELEASE {
                assert!(matches!(outcome, Err(Fail::Stop(ExecError::Invariant(_)))));
            } else {
                assert_eq!(outcome, Err(shut(code)));
            }
        };
        for bad in [&old, &no_origin, &wrong_version] {
            let mut s = setup(p, 1, no::binding::IDENTITY, MARKS);
            s.set(&terms_key(), bad.clone()).unwrap();
            let before = s.roots();
            let r = list(&mut s, p, 1);
            stopped(r.result, code::ORDER_CREATE);
            assert_eq!((r.reads, s.roots()), (READS, before));
            let mut s = state.fork();
            s.set(&terms_key(), bad.clone()).unwrap();
            let before = s.roots();
            for op in [Op::OrderFill(Box::new(fill(1))), batch(2, 1, LIMIT)] {
                let r = take(&mut s, p, &op);
                stopped(r.result, code::ORDER_FILL);
                assert_eq!((r.reads, s.roots()), (READS, before));
            }
        }
    }
}

#[test]
fn listing_and_reservation_keep_the_owner_lock_and_content_checks() {
    for p in PROFILES.iter() {
        let before = setup(p, 1, BINDING, AVAILABLE);
        let after = listed(p, 1, BINDING, AVAILABLE);
        let direct = Op::OrderFill(Box::new(fill(1)));
        for listed in [false, true] {
            let base = if listed { &after } else { &before };
            let field = if listed { 1 } else { 4 };
            let u = unit(base, 1);
            let mut invalid = vec![
                Unit { holder: wallet(5), ..u.clone() },
                Unit { status: Unit::PENDING, ..u.clone() },
                Unit { status: Unit::BURNED, ..u.clone() },
                Unit { flags: u.flags ^ LOCKED, ..u.clone() },
            ];
            if EXPECT_RELEASE || listed {
                invalid.push(Unit { lock_ref: [123; 32], ..u.clone() });
            }
            invalid.extend((3..16).map(|bit| Unit { flags: u.flags | (1 << bit), ..u.clone() }));
            for bad in invalid {
                let mut s = base.fork();
                typed::put(&mut s, &keys::unit(&W, 1, 1), &bad).unwrap();
                let roots = s.roots();
                let r = if listed { take(&mut s, p, &direct) } else { list(&mut s, p, 1) };
                assert_eq!((r.result, r.reads), (Err(Fail::field(codes::UNIT_STATE, field)), READS));
                assert_eq!(s.roots(), roots);
            }
        }
        let mut stale = after.fork();
        let u = Unit { state_index: 1, ..unit(&stale, 1) };
        typed::put(&mut stale, &keys::unit(&W, 1, 1), &u).unwrap();
        let roots = stale.roots();
        assert_eq!(take(&mut stale, p, &direct).result, Err(Fail::field(codes::STALE_VERSION, 1)));
        assert_eq!(stale.roots(), roots);

        if !EXPECT_RELEASE {
            continue;
        }
        let mut s = after.fork();
        s.set(&terms_key(), release_record(DUE + 1, 0)).unwrap();
        let roots = s.roots();
        let r = take(&mut s, p, &direct);
        assert_eq!((r.result, r.reads), (Err(Fail::field(0x3418, 1)), 1));
        assert_eq!(s.roots(), roots);
        let mut order = typed::get::<Order, _>(&after, &keys::order(&order_id(1))).unwrap();
        order.serial = 0;
        s.set(&terms_key(), release_record(DUE, 0)).unwrap();
        typed::put(&mut s, &keys::order(&order_id(1)), &order).unwrap();
        let roots = s.roots();
        assert_eq!(take(&mut s, p, &direct).result, Err(Fail::field(codes::UNIT_STATE, 1)));
        assert_eq!(s.roots(), roots);
    }
}

#[test]
fn only_delivery_clears_the_return_mark_and_the_ordinary_splits_still_apply() {
    for p in PROFILES.iter() {
        let mut cases = vec![(AVAILABLE, false, 75, 25, 0), (AVAILABLE, true, 100, 0, 0), (0, false, 92, 0, 8)];
        if EXPECT_RELEASE {
            cases.push((Unit::UNPLACED, false, 90, 0, 10));
        }
        for (flags, kept, seller, primary, resale) in cases {
            let mut s = listed(p, 1, BINDING, flags);
            let terms = s.get(&terms_key()).unwrap();
            if kept {
                let mut w = typed::get::<Work, _>(&s, &keys::work(&W)).unwrap();
                w.controller = principal(BUYER);
                typed::put(&mut s, &keys::work(&W), &w).unwrap();
            }
            let op = Op::OrderFill(Box::new(fill(1)));
            assert_eq!(quote(p, &op), 960_200 + EXTRA);
            let r = take(&mut s, p, &op);
            assert_eq!((r.result, r.reads), (Ok(()), READS));
            assert_eq!(unit(&s, 1).flags, flags | LOCKED);
            assert_eq!(funds(&s, p, BUYER), 10_000 - LIMIT);
            let results = settle_book(&mut s, p);
            assert_eq!(results.len(), 1);
            let sold = &results[0];
            assert_eq!((sold.units, sold.price, sold.back), (1, 100, 20));
            assert_eq!(sold.from, vec![(order_id(1), wallet(MAKER), 1)]);
            let u = unit(&s, 1);
            assert_eq!((u.holder, u.lock_ref, u.nonce), (wallet(BUYER), ZERO32, 1));
            assert_eq!(u.flags, if kept { Unit::PRIMARY_PENDING } else { 0 });
            assert_eq!(u.basis, if kept { 0 } else { 100 });
            assert_eq!(u.sale_count, if kept { 0 } else { 1 });
            let c = typed::get::<NftClass, _>(&s, &keys::nft_class(&W, 1)).unwrap();
            assert_eq!((c.binding, c.sale_count), (BINDING, u64::from(u.sale_count)));
            assert_eq!(s.get(&terms_key()).unwrap(), terms);
            assert_eq!(funds(&s, p, BUYER), 9900);
            assert_eq!((funds(&s, p, MAKER), funds(&s, p, 3), funds(&s, p, 4)), (seller, primary, resale));
            assert_eq!(held_money::held(&s, &fill_id(&sold.tx_id), &p.currency_asset).unwrap(), 0);
        }
    }
}

#[test]
fn cancellation_and_expiry_keep_the_sellers_marks_and_refund_reservations() {
    for p in PROFILES.iter() {
        let base = listed(p, 1, BINDING, AVAILABLE);
        let direct = Op::OrderFill(Box::new(fill(1)));
        let all = bump();
        assert_eq!(quote(p, &all), 112_100);
        for by_counter in [false, true] {
            let mut s = base.fork();
            let reserved = take(&mut s, p, &direct);
            assert_eq!((reserved.result, reserved.reads), (Ok(()), READS));
            if by_counter {
                let before = s.roots();
                let foreign = run(&mut s, p, BUYER, 51, DUE, &all, p.max_tx_work);
                assert_eq!(foreign.result, Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1)));
                assert_eq!((foreign.reads, s.roots()), (0, before));
                let r = run(&mut s, p, MAKER, 52, DUE, &all, p.max_tx_work);
                assert_eq!((r.result, r.reads), (Ok(()), 0));
                let snapshot = s.roots();
                let stale = take(&mut s, p, &direct);
                assert_eq!((stale.result, stale.reads), (Err(Fail::field(ORDER_DEAD, 1)), 0));
                let stale = take(&mut s, p, &batch(1, 1, LIMIT));
                assert_eq!((stale.result, stale.reads), (Err(rule(ORDER_DEAD, 2, 1)), 0));
                assert_eq!(s.roots(), snapshot);
            } else {
                let cancel = Op::OrderCancel(OrderCancel {
                    orders: vec![OrderCancelEntry { form: form::STORED, reference: order_id(1), ..Default::default() }],
                });
                let r = run(&mut s, p, MAKER, 53, DUE, &cancel, p.max_tx_work);
                assert_eq!((r.result, r.reads), (Ok(()), 0));
            }
            let results = settle_book(&mut s, p);
            assert_eq!(results.len(), 1);
            assert_eq!((results[0].units, results[0].back, funds(&s, p, BUYER)), (0, LIMIT, 10_000));
            assert_eq!(unit(&s, 1).flags, AVAILABLE | if by_counter { LOCKED } else { 0 });
            let end = order_end_item(&order_id(1), END);
            prepaid(&mut s, |d| order_end(d, &end, END));
            let u = unit(&s, 1);
            assert_eq!((u.holder, u.flags, u.lock_ref, u.nonce), (wallet(MAKER), AVAILABLE, ZERO32, 0));
            let m = typed::get::<MakerOrders, _>(&s, &keys::maker_orders(&wallet(MAKER))).unwrap();
            assert_eq!((m.open, m.counter), (0, if by_counter { 1 } else { 0 }));
        }
    }
}

#[test]
fn batch_failure_rolls_back_or_skips_exactly_the_bad_reservation() {
    for p in PROFILES.iter() {
        let mut s = listed(p, 2, BINDING, AVAILABLE);
        let u = Unit { holder: wallet(5), ..unit(&s, 2) };
        typed::put(&mut s, &keys::unit(&W, 1, 2), &u).unwrap();
        let before = s.roots();
        let strict = take(&mut s, p, &batch(1, 2, LIMIT * 2));
        assert_eq!((strict.result, strict.reads), (Err(rule(codes::UNIT_STATE, 2, 2)), 2 * READS));
        assert_eq!(s.roots(), before);
        let best = take(&mut s, p, &batch(2, 2, LIMIT * 2));
        assert_eq!((best.result, best.reads), (Ok(()), 2 * READS));
        assert_eq!(strict.op_work, best.op_work);
        let first = ids::object_id(&[FILL_TX; 32], 0, BATCH_FILL);
        let second = ids::object_id(&[FILL_TX; 32], 1, BATCH_FILL);
        assert_eq!(held_money::held(&s, &fill_id(&first), &p.currency_asset).unwrap(), LIMIT);
        assert_eq!(held_money::held(&s, &fill_id(&second), &p.currency_asset).unwrap(), 0);
        assert_eq!(funds(&s, p, BUYER), 10_000 - LIMIT);
        let results = settle_book(&mut s, p);
        assert_eq!(results.len(), 1);
        assert_eq!((results[0].tx_id, results[0].units), (first, 1));
        assert_eq!((unit(&s, 1).holder, unit(&s, 1).flags), (wallet(BUYER), 0));
        assert_eq!(unit(&s, 2), u);

        let mut s = listed(p, 2, BINDING, AVAILABLE);
        let before = s.roots();
        let over = take(&mut s, p, &batch(1, 2, LIMIT));
        assert_eq!((over.result, over.reads), (Err(Fail::field(codes::FILL_LIMIT, 3)), 2 * READS));
        assert_eq!(s.roots(), before);
        let best = take(&mut s, p, &batch(2, 2, LIMIT));
        assert_eq!((best.result, best.reads), (Ok(()), 2 * READS));
        assert_eq!(settle_book(&mut s, p).len(), 1);
        assert_eq!(unit(&s, 2).flags, AVAILABLE | LOCKED);
    }
}

#[test]
fn batch_charges_each_attempt_and_exhaustion_always_unwinds_the_whole_journal() {
    for p in PROFILES.iter() {
        let base = listed(p, 16, BINDING, AVAILABLE);
        let mut pending = base.fork();
        let mut c = typed::get::<NftClass, _>(&pending, &keys::nft_class(&W, 1)).unwrap();
        c.binding = no::binding::IDENTITY;
        typed::put(&mut pending, &keys::nft_class(&W, 1), &c).unwrap();
        pending.set(&terms_key(), release_record(DUE + 1, 255)).unwrap();
        let roots = pending.roots();
        let read = p.prices().read();
        assert_eq!(read, 3700);
        for mode in [1, 2] {
            let op = batch(mode, 16, 16 * LIMIT);
            let blocked = take(&mut pending, p, &op);
            let (cause, visits) = if !EXPECT_RELEASE {
                (shut(code::ORDER_FILL), 0)
            } else if mode == 1 {
                (rule(0x3418, 2, 1), 1)
            } else {
                (rule(BATCH_EMPTY, 0, 0), 16)
            };
            assert_eq!((blocked.result, blocked.reads), (Err(cause), visits));
            assert_eq!(pending.roots(), roots);

            let mut s = base.fork();
            let completed = take(&mut s, p, &op);
            assert_eq!(completed.result, Ok(()));
            assert_eq!(completed.reads, 16 * READS);
            let per =
                price::FILL + 3 * price::FILL_PER_SHARE + 3 * read + EXTRA + price::holder_prepay(p.state_ru_per_byte);
            assert_eq!(completed.op_work, price::CANCEL_COMPUTE + 16 * per);
            assert_eq!(completed.growth, 8250);
            assert_eq!(completed.ru, 5_995_800 + 16 * EXTRA);
            assert!(completed.ru < p.max_tx_work);
            let mut exact = base.fork();
            let replay = run(&mut exact, p, BUYER, FILL_TX, DUE, &op, completed.ru);
            assert_eq!(replay, completed);
            assert_eq!(exact.roots(), s.roots());

            // At the last attempt there are 15 complete child journals.
            // A work refusal cannot turn into a best-effort partial success.
            let fixed = work::sig_work(1).unwrap() + work::ENVELOPE_STATE_BYTES * u64::from(p.state_ru_per_byte);
            let last_read = fixed + price::CANCEL_COMPUTE + 15 * per + price::FILL_HOLD + read + EXTRA;
            for cap in [quote(p, &op), last_read - 1, completed.ru - 1] {
                let mut low = base.fork();
                let r = run(&mut low, p, BUYER, FILL_TX, DUE, &op, cap);
                assert_eq!((r.result, r.ru), (Err(Fail::Rule(Reject::new(codes::WORK_EXHAUSTED))), cap));
                if cap == last_read - 1 {
                    assert_eq!(r.reads, 15 * READS);
                }
                assert_eq!(low.roots(), base.roots());
            }
            let out = settle_book(&mut s, p);
            assert_eq!(out.len(), 16);
            for serial in 1..=16 {
                let u = unit(&s, serial);
                assert_eq!((u.flags, u.holder, u.lock_ref), (0, wallet(BUYER), ZERO32));
                let child = ids::object_id(&[FILL_TX; 32], u32::from(serial - 1), BATCH_FILL);
                assert!(out.iter().any(|x| x.tx_id == child && x.order == order_id(serial) && x.units == 1));
                assert_eq!(held_money::held(&s, &fill_id(&child), &p.currency_asset).unwrap(), 0);
            }
            assert_eq!((funds(&s, p, BUYER), funds(&s, p, MAKER), funds(&s, p, 3)), (8400, 1200, 400));
        }
        for count in 1..=16 {
            let op = batch(2, count, u128::from(count) * LIMIT);
            assert_eq!(work::handler_bound_bytes_under(&op, p), 585 * u64::from(count));
            assert_eq!(quote(p, &op), 112_100 + u64::from(count) * (175_000 + EXTRA));
        }
    }
}

#[test]
fn full_splits_fit_one_direct_fill_but_never_leave_an_unfunded_partial_batch() {
    for p in PROFILES.iter() {
        let mut s = listed(p, 16, BINDING, AVAILABLE);
        assert_eq!(p.max_split_recipients, 16);
        for kind in [split::PRIMARY, split::RESALE] {
            let shares = (10..26)
                .map(|i| no::Share { recipient_kind: no::recipient::ADDRESS, recipient: wallet(i), bps: 625 })
                .collect();
            typed::put(&mut s, &keys::split(&W, kind), &Split { shares }).unwrap();
        }
        let before = s.roots();
        for mode in [1, 2] {
            let many = batch(mode, 16, 16 * LIMIT);
            let over = take(&mut s, p, &many);
            assert_eq!(over.result, Err(Fail::Rule(Reject::new(codes::WORK_EXHAUSTED))));
            assert_eq!(over.ru, p.max_tx_work);
            assert_eq!(s.roots(), before);
        }

        let one = Op::OrderFill(Box::new(fill(1)));
        let cap = quote(p, &one);
        let low = run(&mut s, p, BUYER, FILL_TX, DUE, &one, cap - 1);
        assert_eq!(low.result, Err(Fail::Rule(Reject::new(codes::WORK_EXHAUSTED))));
        assert_eq!(s.roots(), before);
        let funded = run(&mut s, p, BUYER, FILL_TX, DUE, &one, cap);
        assert_eq!((funded.result, funded.ru, funded.growth, funded.reads), (Ok(()), cap, 585, READS));
        assert_eq!(settle_book(&mut s, p)[0].units, 1);
        assert_eq!((unit(&s, 1).flags, unit(&s, 2).flags), (0, AVAILABLE | LOCKED));
    }
}

#[test]
fn cancel_all_resolves_the_current_owner_of_a_different_maker_wallet() {
    for p in PROFILES.iter() {
        let base = listed(p, 1, BINDING, AVAILABLE);
        let op = bump();
        for owner in [None, Some(MAKER), Some(BUYER)] {
            let mut s = base.fork();
            let k = keys::address_binding(&[MAKER; 20]);
            if let Some(identity) = owner {
                let binding = AddressBinding {
                    principal_id: principal(identity),
                    via: AddressBinding::ANCHOR,
                    ..Default::default()
                };
                typed::put(&mut s, &k, &binding).unwrap();
            } else {
                s.delete(&k).unwrap();
            }
            let before = s.roots();
            let r = run(&mut s, p, BUYER, 60, DUE, &op, p.max_tx_work);
            assert_eq!((r.reads, r.op_work), (0, price::CANCEL_COMPUTE + p.prices().read()));
            if owner == Some(BUYER) {
                assert_eq!(r.result, Ok(()));
                let m = typed::get::<MakerOrders, _>(&s, &keys::maker_orders(&wallet(MAKER))).unwrap();
                assert_eq!((m.open, m.counter), (1, 1));
                let snapshot = s.roots();
                let replay = run(&mut s, p, BUYER, 61, DUE, &op, p.max_tx_work);
                assert_eq!(replay.result, Err(Fail::field(codes::STALE_VERSION, 2)));
                assert_eq!(s.roots(), snapshot);
            } else {
                assert_eq!(r.result, Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1)));
                assert_eq!(s.roots(), before);
            }
            let u = unit(&s, 1);
            assert_eq!((u.flags, u.holder, u.lock_ref), (AVAILABLE | LOCKED, wallet(MAKER), order_id(1)));
        }
    }
}

#[test]
fn a_competing_batch_can_win_the_same_unit_but_only_one_sale_clears() {
    for p in PROFILES.iter() {
        let mut s = listed(p, 1, BINDING, AVAILABLE);
        let other = 6;
        bind_wallet(&mut s, other);
        money::credit_unbound(&mut s, &[other; 20], &p.currency_asset, 10_000, 1).unwrap();

        let reserve = take(&mut s, p, &Op::OrderFill(Box::new(fill(1))));
        assert_eq!((reserve.result, reserve.reads), (Ok(()), READS));
        let bid = OrderFill { limit: 130, ..fill(1) };
        let rival = Op::from_value(
            BATCH_FILL,
            &Value::Struct(vec![Value::Uint(1), Value::List(vec![Value::Struct(bid.to_fields())]), Value::Uint(130)]),
        )
        .unwrap();
        let challenge = run(&mut s, p, other, 91, DUE, &rival, p.max_tx_work);
        assert_eq!((challenge.result, challenge.reads), (Ok(()), READS));
        assert_eq!(unit(&s, 1).flags, AVAILABLE | LOCKED);

        let outcomes = settle_book(&mut s, p);
        assert_eq!(outcomes.len(), 2);
        let lost = outcomes.iter().find(|x| x.buyer == wallet(BUYER)).unwrap();
        assert_eq!((lost.units, lost.back, funds(&s, p, BUYER)), (0, LIMIT, 10_000));
        let won = outcomes.iter().find(|x| x.buyer == wallet(other)).unwrap();
        assert_eq!((won.units, won.price, won.back, funds(&s, p, other)), (1, 120, 10, 9880));
        let u = unit(&s, 1);
        assert_eq!((u.holder, u.flags, u.nonce, u.transfer_count), (wallet(other), 0, 1, 1));
        assert_eq!((funds(&s, p, MAKER), funds(&s, p, 3)), (90, 30));
    }
}
