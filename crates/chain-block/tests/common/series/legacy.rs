//! Issue an asset under the earlier calendar. The next controller and
//! the receiving wallet use that same ledger across the rule change.
use super::*;
use chain_exec::typed::{Asset, AssetMeta, Collection, NftClass};
use chain_tx::{
    asset_ops::{self, AssetBurn, AssetCreate, AssetMint},
    codes,
    ids::{self, kind},
    nft_works as op, ops,
};

#[path = "legacy/fees.rs"]
pub(crate) mod fees;
#[path = "legacy/gated.rs"]
pub(crate) mod gated;
#[path = "legacy/orders.rs"]
mod orders;
#[path = "legacy/pooled.rs"]
pub(crate) mod pooled;
#[path = "legacy/powers.rs"]
mod powers;

pub(crate) const CASE: Case = Case {
    name: "LEGACY",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[1, 4, 13, 23, 28, 41, 53, 20212, 20216, 20231, 20252, 20260],
    durable: &[3, 7, 21, 25, 33, 45, 20219, 20233, 20251, 20257, 20259, 20261],
    blocks: 419,
    requests: run,
};

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    asset(life);
    let first = collection(life, 1);
    let second = collection(life, 2);
    assert_ne!(first, second);
    receipt_claims(life, first);
    orders::stored(life, second);
    delayed_control(life, second);
    let p = powers::join(life);
    orders::resale(life);
    powers::cancel(life, p);
    fixed_issue(life);
    attestors(life);
}

fn attestors(life: &mut Story<'_>) {
    use chain_state::records;
    use chain_tx::nft_rights::SET;
    let members = |other| S(vec![N(2), L(vec![b(person(2)), b(person(other))]), Value::Bytes(vec![])]);
    let key = |id| keys::attestor_set(&object_id(&id, 0, keys::family::ATTESTOR_SET));
    let bad = request(life, 2, SET, members(11), codes::TARGET_INACTIVE);
    assert!(!records::exists(&life.chain.state, &key(bad)).unwrap());
    let at = life.time();
    let good = request(life, 2, SET, members(3), 0);
    assert_eq!(
        records::read(&life.chain.state, &key(good)).unwrap(),
        vec![N(1), N(2), b(person(2)), N(at.into()), L(vec![b(person(2)), b(person(3))]), Value::Bytes(vec![])]
    );
    assert!(!records::exists(&life.chain.state, &key(bad)).unwrap());
}

fn typed_request(life: &mut Story<'_>, i: u8, principal: B32, op: Op, expected: u16) -> B32 {
    let item = transaction(&life.chain, life.next(), i, principal, (op.code(), 1), op.to_value(), expected);
    life.submit_signed(item, principal, (0, 0))
}

fn creator(life: &mut Story<'_>, i: u8, op: Op, expected: u16) -> B32 {
    typed_request(life, i, person(i), op, expected)
}

fn owner(life: &mut Story<'_>, i: u8, op: Op, expected: u16) -> B32 {
    typed_request(life, i, ZERO32, op, expected)
}

fn request(life: &mut Story<'_>, i: u8, code: u16, body: Value, expected: u16) -> B32 {
    let item = sign(&life.chain, life.next(), i, code, body, expected);
    let principal = if chain_tx::devnet::row(code).unwrap().wallet { ZERO32 } else { person(i) };
    life.submit_signed(item, principal, (0, 0))
}

fn asset(life: &mut Story<'_>) {
    let issue = Op::AssetCreate(AssetCreate {
        symbol: "INK".into(),
        decimals: 0,
        cap: 150,
        supply_mode: asset_ops::supply::CAPPED,
        initial_supply: 100,
        metadata_cid: vec![],
    });
    let mut too_many = issue.clone();
    let Op::AssetCreate(a) = &mut too_many else { unreachable!() };
    a.initial_supply = a.cap + 1;
    invalid(life, (too_many.code(), 1), too_many.to_value(), codes::FIELD_RULE);
    let id = object_id(&creator(life, 1, issue, 0), 0, kind::ASSET);
    let supply = |x: &Story<'_>| typed::get::<Asset, _>(&x.chain.state, &keys::asset(&id)).unwrap();
    let meta = |x: &Story<'_>| typed::get::<AssetMeta, _>(&x.chain.state, &keys::asset_meta(&id)).unwrap();
    let balance = |x: &Story<'_>, i| money::balance(&x.chain.state, HolderKind::Address, &addr(i), &id).unwrap();
    assert_eq!((supply(life).controller, meta(life).creator), (person(1), person(1)));
    assert_eq!((supply(life).issued, balance(life, 1)), (100, 100));
    let offer = |cap| S(vec![b(id), b(person(2)), N(cap)]);
    request(life, 1, 0x1404, offer(99), codes::SUPPLY_CAP);
    assert_eq!((supply(life).cap, meta(life).pending_controller), (150, ZERO32));
    request(life, 1, 0x1404, offer(130), 0);
    assert_eq!((supply(life).cap, meta(life).pending_controller), (130, person(2)));
    let mint = |amount| {
        Op::AssetMint(AssetMint { asset_id: id, recipient_kind: recipient::ADDRESS, recipient: addr(3), amount })
    };
    creator(life, 2, mint(30), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!((supply(life).issued, balance(life, 3)), (100, 0));
    request(life, 2, 0x1404, offer(130), 0);
    assert_eq!((supply(life).controller, meta(life).pending_controller), (person(2), ZERO32));
    creator(life, 2, mint(30), 0);
    let burn = |amount| Op::AssetBurn(AssetBurn { asset_id: id, amount });
    owner(life, 3, burn(31), codes::INSUFFICIENT_BALANCE);
    assert_eq!((balance(life, 3), supply(life).burned), (30, 0));
    owner(life, 3, burn(7), 0);
    creator(life, 2, mint(1), codes::SUPPLY_CAP);
    let a = supply(life);
    assert_eq!((balance(life, 3), a.issued, a.burned), (23, 130, 7));
    assert_eq!(balance(life, 1) + balance(life, 3), a.issued - a.burned);
}

// A fixed issue has no controller. Even its creator cannot mint again.
fn fixed_issue(life: &mut Story<'_>) {
    let issue = |initial_supply| {
        Op::AssetCreate(AssetCreate {
            symbol: "DYE".into(),
            decimals: 0,
            cap: 150,
            supply_mode: asset_ops::supply::FIXED,
            initial_supply,
            metadata_cid: vec![],
        })
    };
    invalid(life, (issue(149).code(), 1), issue(149).to_value(), codes::FIELD_RULE);
    let id = object_id(&creator(life, 1, issue(150), 0), 0, kind::ASSET);
    let supply = |x: &Story<'_>| typed::get::<Asset, _>(&x.chain.state, &keys::asset(&id)).unwrap();
    let fixed = supply(life);
    assert_eq!((fixed.controller, fixed.issued, fixed.cap), (ZERO32, 150, 150));
    assert_eq!(fixed.symbol, "DYE");
    let mint =
        Op::AssetMint(AssetMint { asset_id: id, recipient_kind: recipient::ADDRESS, recipient: addr(1), amount: 1 });
    creator(life, 1, mint, codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(supply(life), fixed);
    assert_eq!(money::balance(&life.chain.state, HolderKind::Address, &addr(1), &id).unwrap(), 150);
}

fn invalid(life: &Story<'_>, pair: (u16, u16), body: Value, code: u16) {
    let order = transaction(&life.chain, life.next(), 1, person(1), pair, body, 0);
    let id = order.id;
    life.reject_signed(order, code);
    println!("LEGACY_REFUSAL|{:04X}|{}|{code:04X}|{}", pair.0, pair.1, chain_tx::hash::hex(&id));
}

fn numbered(w: B32) -> Op {
    let mut body = class(w, false);
    let Op::ClassAdd(a) = &mut body else { unreachable!() };
    a.numbering = numbering::AT_MINT;
    body
}

fn accept_work(w: B32, count: u8) -> Op {
    Op::CreatorAccept(CreatorAccept {
        work_id: w,
        manifest_hash: MANIFEST,
        class_count: count,
        floor: floor::ALWAYS_RECORDED,
        accept: accept::ACCEPT,
    })
}

fn class_at(life: &Story<'_>, w: &B32) -> NftClass {
    typed::get(&life.chain.state, &keys::nft_class(w, 1)).unwrap()
}

fn collection(life: &mut Story<'_>, version: u16) -> B32 {
    let mut f = CollectionCreate { conservation_tier: tier::CONSERVATION_WAIVED, delay_days: 7, ..Default::default() }
        .to_fields();
    if version == 2 {
        f.push(N(1));
    }
    let mut invalid_delay = f.clone();
    invalid_delay[1] = N(31);
    invalid(life, (0x1405, version), S(invalid_delay), codes::FIELD_BOUND);
    let order = transaction(&life.chain, life.next(), 1, person(1), (0x1405, version), S(f), 0);
    let id = object_id(&life.submit_signed(order, person(1), (0, 0)), 0, kind::COLLECTION);
    let read = |x: &Story<'_>| typed::get::<Collection, _>(&x.chain.state, &keys::collection(&id)).unwrap();
    assert_eq!(read(life).controller, person(1));
    assert_eq!(chain_exec::handlers::nft_rights::pool::opted(&life.chain.state, &id).unwrap(), version == 2);
    let mut draft = work(addr(1));
    let Op::WorkCreate(data) = &mut draft else { unreachable!() };
    data.mutability = mutability::FROZEN;
    data.collection_id = id;
    data.conservation_tier = tier::UNDECLARED;
    let denied = creator(life, 2, draft.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    let absent = object_id(&denied, 0, kind::WORK);
    assert!(!chain_state::records::exists(&life.chain.state, &keys::work(&absent)).unwrap());
    let w = object_id(&creator(life, 1, draft, 0), 0, kind::WORK);
    let read_work = |x: &Story<'_>| typed::get::<Work, _>(&x.chain.state, &keys::work(&w)).unwrap();
    assert_eq!((read_work(life).status, read_work(life).collection_id), (Work::DRAFT, id));
    creator(life, 2, numbered(w), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(read_work(life).class_count, 0);
    creator(life, 1, numbered(w), 0);
    creator(life, 1, accept_work(w, 2), codes::STALE_VERSION);
    assert_eq!((read_work(life).accepted, read(life).work_count), (0, 0));
    creator(life, 1, accept_work(w, 1), 0);
    assert_eq!((read_work(life).status, read(life).work_count), (Work::OPEN, 1));
    w
}

const OTHER: u8 = 11;

// Fund the new address by a regular held payment after the initial issue.
// Signing the claim proves it can land later sends, without deciding
// either earlier receipt.
fn fund_recipient(life: &mut Story<'_>, sender: u8, recipient: u8) {
    let amount = BAL / 10;
    let asset_id = life.cur();
    let send = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id,
        amount,
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: addr(recipient),
        memo: ZERO32,
    });
    let item = transaction(&life.chain, life.next(), sender, ZERO32, (send.code(), 1), send.to_value(), 0);
    life.submit_signed(item, ZERO32, (amount, 0));
    let id = ids::pending_id(&addr(sender), 0);
    let held = |x: &Story<'_>| money::balance(&x.chain.state, HolderKind::Pending, &id, &asset_id).unwrap();
    assert_eq!(held(life), amount);
    let claim = Op::PendingClaim(ops::PendingClaim { pending_ids: vec![id] });
    let item = transaction(&life.chain, life.next(), recipient, ZERO32, (claim.code(), 1), claim.to_value(), 0);
    life.submit_signed(item, ZERO32, (0, amount));
    assert_eq!(held(life), 0);
    assert!(money::proven(&life.chain.state, &wallet(recipient).address()).unwrap());
}

fn receipt_claims(life: &mut Story<'_>, w: B32) {
    assert!(!money::proven(&life.chain.state, &wallet(OTHER).address()).unwrap());
    creator(life, 2, mint(w, 1, addr(OTHER), 2), codes::POWER_NOT_HELD);
    assert_eq!(class_at(life, &w).minted, 0);
    let issue = creator(life, 1, mint(w, 1, addr(OTHER), 2), 0);
    let first = ids::receipt_id(&issue, 1);
    let second = ids::receipt_id(&issue, 2);
    assert_eq!(class_at(life, &w).pending_qty, 2);
    assert_eq!((life.unit(w, 1, 1).status, life.unit(w, 1, 1).lock_ref), (Unit::PENDING, first));
    fund_recipient(life, 1, OTHER);
    let take = || Op::ReceiptAccept(ReceiptAccept { receipt_id: first, fee: 0 });
    let refuse = || S(vec![L(vec![b(second)])]);
    owner(life, 2, take(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    request(life, 2, op::RECEIPT_REFUSE, refuse(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(class_at(life, &w).pending_qty, 2);
    owner(life, OTHER, take(), 0);
    assert_eq!(life.unit(w, 1, 1).holder, addr(OTHER));
    assert_eq!(class_at(life, &w).pending_qty, 1);
    request(life, OTHER, op::RECEIPT_REFUSE, refuse(), 0);
    assert_eq!((life.unit(w, 1, 2).holder, class_at(life, &w).pending_qty), (addr(1), 0));
    for id in [first, second] {
        assert!(!chain_state::records::exists(&life.chain.state, &keys::receipt(&id)).unwrap());
    }
    let send = || {
        Op::NftTransfer(NftTransfer {
            work_id: w,
            class_index: 1,
            serial: 1,
            quantity: 1,
            recipient_kind: recipient::ADDRESS,
            recipient: addr(3),
            as_receipt: as_receipt::LAND,
            fee: 0,
        })
    };
    owner(life, 1, send(), codes::UNIT_STATE);
    assert_eq!(life.unit(w, 1, 1).holder, addr(OTHER));
    owner(life, OTHER, send(), 0);
    assert_eq!(life.unit(w, 1, 1).holder, addr(3));
    let burn = || Op::NftBurn(NftBurn { work_id: w, class_index: 1, serial: 1, quantity: 1 });
    owner(life, OTHER, burn(), codes::UNIT_STATE);
    assert_eq!(class_at(life, &w).burned, 0);
    owner(life, 3, burn(), 0);
    assert_eq!((life.unit(w, 1, 1).status, life.unit(w, 1, 1).holder), (Unit::BURNED, ZERO32));
    assert_eq!((class_at(life, &w).burned, life.unit(w, 1, 2).holder), (1, addr(1)));
}

// The class closes two slots before the control offer matures. Check
// each end on the last earlier slot and on its exact scheduled slot.
fn delayed_control(life: &mut Story<'_>, listed: B32) {
    let mut draft = work(addr(1));
    let Op::WorkCreate(data) = &mut draft else { unreachable!() };
    data.mutability = mutability::FROZEN;
    let w = object_id(&creator(life, 1, draft, 0), 0, kind::WORK);
    let read = |x: &Story<'_>| typed::get::<Work, _>(&x.chain.state, &keys::work(&w)).unwrap();
    creator(life, 1, numbered(w), 0);
    creator(life, 1, accept_work(w, 1), 0);
    let close = || S(vec![b(w), N(1)]);
    let offer = || S(vec![N(1), b(w), b(person(2))]);
    let take = || S(vec![N(1), b(w)]);
    request(life, 2, op::CLASS_CLOSE, close(), codes::POWER_NOT_HELD);
    assert_eq!(class_at(life, &w).closes_ms, 0);
    let close_slot = life.next() + 7 * 2880;
    let closes = life.time() + 7 * DAY;
    request(life, 1, op::CLASS_CLOSE, close(), 0);
    let c = class_at(life, &w);
    assert_eq!((c.closes_ms, c.close_by), (closes, person(1)));
    request(life, 3, op::CONTROL_OFFER, offer(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(read(life).pending_controller, ZERO32);
    let ready = life.time() + 7 * DAY;
    request(life, 1, op::CONTROL_OFFER, offer(), 0);
    assert_eq!(read(life).pending_controller, person(2));
    life.before(close_slot - 1);
    orders::after_expiry(life, listed);
    assert_eq!(life.time() + 30_000, closes);
    creator(life, 1, mint(w, 1, addr(2), 2), 0);
    assert_eq!(life.time(), closes);
    creator(life, 1, mint(w, 1, addr(2), 1), codes::CLASS_CLOSED);
    assert_eq!(class_at(life, &w).minted, 2);
    assert_eq!(life.time() + 30_000, ready);
    request(life, 2, op::CONTROL_ACCEPT, take(), codes::OFFER_NOT_READY);
    assert_eq!(read(life).controller, person(1));
    assert_eq!(life.time(), ready);
    request(life, 2, op::CONTROL_ACCEPT, take(), 0);
    assert_eq!((read(life).controller, read(life).pending_controller), (person(2), ZERO32));
    assert_eq!((life.unit(w, 1, 1).holder, life.unit(w, 1, 2).holder), (addr(2), addr(2)));
}
