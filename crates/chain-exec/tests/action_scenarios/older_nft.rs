//! Follow issued balances, held sends and changes to published work through signed requests.
use super::{nft_builders as builders, *};
use chain_exec::typed::{Asset, AssetMeta, Collection, ContentVersion, Covenant, Unit};
use chain_tx::{
    asset_ops::{self, AssetBurn, AssetCreate, AssetMint},
    codes,
    content_ops::{self, ContentAccept, ContentSet, PowerRenounce},
    nft_ops::*,
    nft_works as op,
    ops::Op,
};

#[path = "older_nft/custody.rs"]
mod custody;
#[path = "older_nft/orders.rs"]
mod orders;
#[path = "older_nft/rights.rs"]
mod rights;
#[path = "older_nft/works.rs"]
mod works;

fn creator(x: &mut Run, i: u8, op: Op, want: u16) -> B32 {
    x.request(i, person(i), (op.code(), 1), op.to_value(), want)
}

fn owner(x: &mut Run, i: u8, op: Op, want: u16) -> B32 {
    x.request(i, ZERO32, (op.code(), 1), op.to_value(), want)
}

fn asset() -> Op {
    Op::AssetCreate(AssetCreate {
        symbol: "INK".into(),
        decimals: 0,
        cap: 150,
        supply_mode: asset_ops::supply::CAPPED,
        initial_supply: 100,
        metadata_cid: vec![],
    })
}

fn collection(version: u16) -> Value {
    let c = CollectionCreate { conservation_tier: tier::CONSERVATION_WAIVED, delay_days: 7, ..Default::default() };
    let mut fields = c.to_fields();
    if version == 2 {
        fields.push(N(1));
    }
    S(fields)
}

#[test]
fn a_create_fee_above_the_wallet_balance_leaves_no_asset_or_collection() {
    // These two create checks need a nonzero creation fee. The default clock charges only the transaction fee.
    let mut x = Run::new();
    x.now += DAY;
    assert_eq!((x.p.asset_create_fee, x.p.collection_create_fee), (0, 0));
    x.p.rules.asset_create_fee = BAL + 1;
    x.p.rules.collection_create_fee = BAL + 1;
    assert!(actions::active(&x.p.rules));
    assert_eq!(x.p.rules.faults(), Vec::<String>::new());
    let tx = creator(&mut x, 1, asset(), codes::INSUFFICIENT_BALANCE);
    let id = ids::object_id(&tx, 0, ids::kind::ASSET);
    assert!(!records::exists(&x.s, &keys::asset(&id)).unwrap());
    assert!(!records::exists(&x.s, &keys::asset_meta(&id)).unwrap());
    for version in [1, 2] {
        let tx = x.request(1, person(1), (0x1405, version), collection(version), codes::INSUFFICIENT_BALANCE);
        let id = ids::object_id(&tx, 0, ids::kind::COLLECTION);
        assert!(!records::exists(&x.s, &keys::collection(&id)).unwrap());
        assert!(!chain_exec::handlers::nft_rights::pool::opted(&x.s, &id).unwrap());
    }
    assert_eq!((x.cash(1), x.principal_cash(1)), (BAL, BAL));
}

#[test]
fn only_the_current_controller_can_mint_and_burn_does_not_restore_the_cap() {
    let mut x = Run::new();
    let id = ids::object_id(&creator(&mut x, 1, asset(), 0), 0, ids::kind::ASSET);
    let supply = |x: &Run| typed::get::<Asset, _>(&x.s, &keys::asset(&id)).unwrap();
    let meta = |x: &Run| typed::get::<AssetMeta, _>(&x.s, &keys::asset_meta(&id)).unwrap();
    let balance = |x: &Run, i| money::balance(&x.s, HolderKind::Address, &addr(i), &id).unwrap();
    assert_eq!((supply(&x).controller, meta(&x).creator), (person(1), person(1)));
    assert_eq!((supply(&x).issued, balance(&x, 1)), (100, 100));
    let offer = |cap| S(vec![b(id), b(person(2)), N(cap)]);
    x.attempt(1, 0x1404, offer(99), codes::SUPPLY_CAP);
    assert_eq!((supply(&x).cap, meta(&x).pending_controller), (150, ZERO32));
    x.pay(1, 0x1404, offer(130));
    assert_eq!((supply(&x).cap, meta(&x).pending_controller), (130, person(2)));
    let mint = |amount| {
        Op::AssetMint(AssetMint { asset_id: id, recipient_kind: recipient::ADDRESS, recipient: addr(3), amount })
    };
    creator(&mut x, 2, mint(30), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!((supply(&x).issued, balance(&x, 3)), (100, 0));
    x.pay(2, 0x1404, offer(130));
    assert_eq!((supply(&x).controller, meta(&x).pending_controller), (person(2), ZERO32));
    creator(&mut x, 2, mint(30), 0);
    let burn = |amount| Op::AssetBurn(AssetBurn { asset_id: id, amount });
    owner(&mut x, 3, burn(31), codes::INSUFFICIENT_BALANCE);
    assert_eq!((balance(&x, 3), supply(&x).burned), (30, 0));
    owner(&mut x, 3, burn(7), 0);
    creator(&mut x, 2, mint(1), codes::SUPPLY_CAP);
    let a = supply(&x);
    assert_eq!((balance(&x, 3), a.issued, a.burned), (23, 130, 7));
    assert_eq!(balance(&x, 1) + balance(&x, 3), a.issued - a.burned);
}

fn work(x: &Run, id: B32) -> Work {
    typed::get(&x.s, &keys::work(&id)).unwrap()
}

fn class(x: &Run, id: B32) -> NftClass {
    typed::get(&x.s, &keys::nft_class(&id, 1)).unwrap()
}

fn draft(mode: u8, powers: &[u8]) -> Op {
    let mut body = builders::work(addr(1));
    let Op::WorkCreate(data) = &mut body else { unreachable!() };
    data.mutability = mode;
    data.powers.extend(powers.iter().map(|&power| PowerTerm { power, holder: holder::CREATOR, rule: rule::PRIMARY }));
    body
}

fn create_work(x: &mut Run, body: Op) -> B32 {
    ids::object_id(&creator(x, 1, body, 0), 0, ids::kind::WORK)
}

fn new_class(id: B32, numbering: u8) -> Op {
    let mut body = builders::class(id, false);
    let Op::ClassAdd(data) = &mut body else { unreachable!() };
    data.numbering = numbering;
    body
}

fn accept_work(id: B32, count: u8) -> Op {
    Op::CreatorAccept(CreatorAccept {
        work_id: id,
        manifest_hash: builders::MANIFEST,
        class_count: count,
        floor: floor::ALWAYS_RECORDED,
        accept: accept::ACCEPT,
    })
}

fn publish(x: &mut Run, body: Op, numbering: u8) -> B32 {
    let id = create_work(x, body);
    creator(x, 1, new_class(id, numbering), 0);
    creator(x, 1, accept_work(id, 1), 0);
    assert_eq!(work(x, id).status, Work::OPEN);
    id
}

#[test]
fn a_collection_accepts_work_from_its_controller_and_only_opens_the_agreed_classes() {
    for version in [1, 2] {
        let mut x = Run::new();
        let tx = x.request(1, person(1), (0x1405, version), collection(version), 0);
        let id = ids::object_id(&tx, 0, ids::kind::COLLECTION);
        let read = |x: &Run| typed::get::<Collection, _>(&x.s, &keys::collection(&id)).unwrap();
        assert_eq!(read(&x).controller, person(1));
        assert_eq!(chain_exec::handlers::nft_rights::pool::opted(&x.s, &id).unwrap(), version == 2);
        let mut body = draft(mutability::FROZEN, &[]);
        let Op::WorkCreate(data) = &mut body else { unreachable!() };
        data.collection_id = id;
        data.conservation_tier = tier::UNDECLARED;
        let failed = creator(&mut x, 2, body.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
        let absent = ids::object_id(&failed, 0, ids::kind::WORK);
        assert!(!records::exists(&x.s, &keys::work(&absent)).unwrap());
        let piece = create_work(&mut x, body);
        assert_eq!((work(&x, piece).status, work(&x, piece).collection_id), (Work::DRAFT, id));
        creator(&mut x, 2, new_class(piece, numbering::NONE), codes::NOT_AUTHORIZED_FOR_OBJECT);
        assert_eq!(work(&x, piece).class_count, 0);
        creator(&mut x, 1, new_class(piece, numbering::NONE), 0);
        creator(&mut x, 1, accept_work(piece, 2), codes::STALE_VERSION);
        assert_eq!((work(&x, piece).accepted, read(&x).work_count), (0, 0));
        creator(&mut x, 1, accept_work(piece, 1), 0);
        assert_eq!((work(&x, piece).status, read(&x).work_count), (Work::OPEN, 1));
    }
}

#[test]
fn only_the_holder_can_change_the_version_and_an_edit_offer_needs_the_power() {
    let mut x = Run::new();
    let id = publish(&mut x, draft(mutability::PROPOSE, &[power::EDIT]), numbering::AT_MINT);
    creator(&mut x, 1, builders::mint(id, 1, addr(2), 1), 0);
    let offer = || {
        Op::ContentSet(ContentSet {
            work_id: id,
            act: content_ops::act::OFFER,
            manifest_hash: [31; 32],
            content_root: [32; 32],
            ..Default::default()
        })
    };
    creator(&mut x, 1, offer(), 0);
    let version = typed::get::<ContentVersion, _>(&x.s, &keys::content_version(&id, 2)).unwrap();
    assert_eq!((version.manifest_hash, version.offered_by, version.offered_ms), ([31; 32], person(1), T));
    creator(&mut x, 1, offer(), codes::OFFER_EARLY);
    assert!(!records::exists(&x.s, &keys::content_version(&id, 3)).unwrap());
    let take = || Op::ContentAccept(ContentAccept { work_id: id, class_index: 1, serial: 1, version: 2 });
    let held = x.unit(id, 1);
    owner(&mut x, 1, take(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(x.unit(id, 1), held);
    owner(&mut x, 2, take(), 0);
    assert_eq!((x.unit(id, 1).content_version, work(&x, id).content_version), (2, 1));
    owner(&mut x, 2, take(), codes::VERSION_RANGE);
    let renounce = || {
        Op::PowerRenounce(PowerRenounce {
            object_kind: content_ops::object_kind::WORK,
            object_id: id,
            power: power::EDIT,
            creator: content_ops::HOLDER_PATH,
        })
    };
    let edit = |x: &Run| {
        typed::get::<Covenant, _>(&x.s, &keys::covenant(&id))
            .unwrap()
            .powers
            .into_iter()
            .find(|p| p.power == power::EDIT)
            .unwrap()
    };
    creator(&mut x, 2, renounce(), codes::POWER_NOT_HELD);
    assert_eq!(edit(&x).ends_ms, 0);
    creator(&mut x, 1, renounce(), 0);
    assert_eq!((edit(&x).ends_ms, edit(&x).act_wallet), (T + 7 * DAY, addr(1)));
    x.now = T + 7 * DAY;
    creator(&mut x, 1, offer(), codes::POWER_NOT_HELD);
    assert_eq!(x.unit(id, 1).content_version, 2);
}

#[test]
fn recipients_can_return_or_accept_their_first_send_and_only_the_holder_can_burn() {
    let mut x = Run::new();
    let id = publish(&mut x, draft(mutability::FROZEN, &[]), numbering::AT_MINT);
    let currency = x.cur();
    let to = wallet(11).address();
    money::credit_unbound(&mut x.s, &to, &currency, BAL, x.height - 1).unwrap();
    assert!(!money::proven(&x.s, &to).unwrap());
    creator(&mut x, 2, builders::mint(id, 1, addr(11), 2), codes::POWER_NOT_HELD);
    assert_eq!(class(&x, id).minted, 0);
    let tx = creator(&mut x, 1, builders::mint(id, 1, addr(11), 2), 0);
    let first = ids::receipt_id(&tx, 1);
    let second = ids::receipt_id(&tx, 2);
    assert_eq!((class(&x, id).minted, class(&x, id).pending_qty), (2, 2));
    assert_eq!((x.unit(id, 1).status, x.unit(id, 1).lock_ref), (Unit::PENDING, first));
    let take = || Op::ReceiptAccept(ReceiptAccept { receipt_id: first, fee: 0 });
    let refuse = || S(vec![L(vec![b(second)])]);
    owner(&mut x, 2, take(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    x.attempt(2, op::RECEIPT_REFUSE, refuse(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(class(&x, id).pending_qty, 2);
    owner(&mut x, 11, take(), 0);
    assert_eq!((x.unit(id, 1).status, x.unit(id, 1).holder), (Unit::HELD, addr(11)));
    assert_eq!(class(&x, id).pending_qty, 1);
    x.pay(11, op::RECEIPT_REFUSE, refuse());
    assert_eq!((x.unit(id, 2).holder, class(&x, id).pending_qty), (addr(1), 0));
    for receipt in [first, second] {
        assert!(!records::exists(&x.s, &keys::receipt(&receipt)).unwrap());
    }
    let send = || {
        Op::NftTransfer(NftTransfer {
            work_id: id,
            class_index: 1,
            serial: 1,
            quantity: 1,
            recipient_kind: recipient::ADDRESS,
            recipient: addr(3),
            as_receipt: as_receipt::LAND,
            fee: 0,
        })
    };
    owner(&mut x, 1, send(), codes::UNIT_STATE);
    assert_eq!(x.unit(id, 1).holder, addr(11));
    owner(&mut x, 11, send(), 0);
    assert_eq!(x.unit(id, 1).holder, addr(3));
    let burn = || Op::NftBurn(NftBurn { work_id: id, class_index: 1, serial: 1, quantity: 1 });
    owner(&mut x, 11, burn(), codes::UNIT_STATE);
    assert_eq!(class(&x, id).burned, 0);
    owner(&mut x, 3, burn(), 0);
    assert_eq!((x.unit(id, 1).status, x.unit(id, 1).holder), (Unit::BURNED, ZERO32));
    assert_eq!((class(&x, id).burned, x.unit(id, 2).holder), (1, addr(1)));
}
