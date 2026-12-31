//! Trial CAPPED classes. Sign declarations, assignment, refusals, returns
//! and replacements. A returned mint has not been gifted or sold.
use super::*;
use chain_exec::typed::Receipt;
use chain_tx::ops::Op;

fn capped(x: &mut Run, cap: u128, allowed: Option<u128>, price: Option<u128>) -> B32 {
    let w = super::lifecycle::draft(x, 0);
    let mut f = super::super::classes::fixed_cap(w, cap, allowed);
    if let Some(face) = price {
        f[3] = N(no::supply::WINDOW.into());
        f[5] = N((T - DAY).into());
        f[6] = N((T + DAY).into());
        f[11] = N(no::sale::FIXED_PRICE.into());
        f[12] = N(face);
        f[17] = N(2);
        f[20] = N(7_500);
    }
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    accept(x, w);
    let row = typed::get::<NftClass, _>(&x.s, &keys::nft_class(&w, 1)).unwrap();
    assert_eq!(row.pay_asset, ZERO32);
    assert_eq!(row.gift_rule, no::gift::NONE);
    assert_eq!(chain_exec::handlers::nft_rights::identity::fee_cap(&x.s, &w, 1).unwrap(), allowed);
    w
}

fn mint(w: B32, recipient: u8, pay: u128) -> Value {
    let S(mut f) = nft_builders::mint(w, 1, addr(recipient), 1).to_value() else { unreachable!() };
    f[3] = N(pay);
    f.push(wire::empty());
    S(f)
}

fn send(w: B32, i: u8) -> Value {
    Op::NftTransfer(no::NftTransfer {
        work_id: w,
        class_index: 1,
        serial: 1,
        quantity: 1,
        recipient_kind: no::recipient::ADDRESS,
        recipient: addr(i),
        as_receipt: no::as_receipt::LAND,
        fee: 0,
    })
    .to_value()
}

fn checked_mint(x: &Run, w: B32, tx: &B32, to: u8) -> Receipt {
    let id = ids::receipt_id(tx, 1);
    let u = x.unit(w, 1);
    assert_eq!((u.status, u.holder, u.lock_ref), (Unit::PENDING, ZERO32, id));
    let receipt: Receipt = typed::get(&x.s, &keys::receipt(&id)).unwrap();
    assert_eq!((receipt.serial, receipt.origin, receipt.recipient), (1, Receipt::MINT, addr(to)));
    receipt
}

fn returned(cap: u128, allowed: Option<u128>, expire: bool) -> (Run, u8, B32) {
    let mut x = Run::new();
    let w = capped(&mut x, cap, allowed, None);
    let tx = x.request(1, person(1), (0x1408, 2), mint(w, 2, 0), 0);
    let r = checked_mint(&x, w, &tx, 2);
    let rid = ids::receipt_id(&tx, 1);
    if expire {
        x.queue(r.expires_ms);
        x.request(2, ZERO32, (0x1413, 1), S(vec![b(rid), N(0)]), codes::RECEIPT_EXPIRED);
        x.queue((r.expires_ms / DAY + 1) * DAY);
    } else {
        x.request(2, ZERO32, (0x1414, 1), S(vec![L(vec![b(rid)])]), 0);
    }
    assert!(!records::exists(&x.s, &keys::receipt(&rid)).unwrap());
    let u = x.unit(w, 1);
    assert_eq!((u.holder, u.status, u.basis), (addr(1), Unit::HELD, 0));
    assert_ne!(u.flags & Unit::UNPLACED, 0);
    (x, 1, w)
}

pub(crate) fn returned_cap(cap: u128, allowed: Option<u128>) -> (Run, u8, B32) {
    returned(cap, allowed, false)
}

#[test]
fn a_capped_return_uses_a_fresh_mint_receipt_and_cannot_be_gifted_after_placement() {
    for (mut x, creator, w) in [super::returned_cap(100, Some(0)), returned(100, None, true)] {
        let tx = x.request(creator, ZERO32, (0x1409, 1), send(w, 3), 0);
        checked_mint(&x, w, &tx, 3);
        let id = ids::receipt_id(&tx, 1);
        let take = || S(vec![b(id), N(0)]);
        x.request(2, ZERO32, (0x1413, 1), take(), codes::NOT_AUTHORIZED_FOR_OBJECT);
        x.request(3, ZERO32, (0x1413, 1), take(), 0);
        let u = x.unit(w, 1);
        assert_eq!((u.holder, u.flags & Unit::UNPLACED, u.transfer_count), (addr(3), 0, 0));
        x.request(3, ZERO32, (0x1409, 1), send(w, 2), 0x3418);
        assert_eq!(x.unit(w, 1), u);
        x.request(1, person(1), (0x1446, 2), super::lifecycle::release(w), codes::UNKNOWN_VERSION);
    }
}

#[test]
fn a_minter_can_burn_a_returned_cap_without_reassigning_title() {
    let (mut x, creator, w) = super::returned_cap(100, Some(3));
    let burn = Op::NftBurn(no::NftBurn { work_id: w, class_index: 1, serial: 1, quantity: 1 });
    x.request(creator, ZERO32, (burn.code(), 1), burn.to_value(), 0);
    assert_eq!(x.unit(w, 1).status, Unit::BURNED);
}

pub(crate) fn purchased_window(face: u128) -> (Run, u8, B32) {
    let mut x = Run::new();
    let w = capped(&mut x, 0, Some(3), Some(face));
    let before = x.principal_cash(2);
    let creator = x.cash(1);
    x.request(2, person(2), (0x1408, 2), mint(w, 2, face - 1), codes::PRICE_MISMATCH);
    assert_eq!(x.principal_cash(2), before);
    assert_eq!(x.cash(1), creator);
    x.request(2, person(2), (0x1408, 2), mint(w, 2, face), 0);
    assert_eq!(x.principal_cash(2), before - face);
    assert_eq!(x.cash(1), creator + face);
    (x, 2, w)
}

#[test]
fn the_window_collects_native_face_price_and_refuses_a_later_gift() {
    let face = 10_001;
    let (mut x, buyer, w) = super::purchased_window(face);
    let u = x.unit(w, 1);
    assert_eq!((u.holder, u.flags & Unit::UNPLACED, u.basis), (addr(buyer), 0, face));
    x.request(buyer, ZERO32, (0x1409, 1), send(w, 3), 0x3418);
    assert_eq!(x.unit(w, 1), u);
}

#[test]
fn grants_and_locks_under_a_cap_leave_the_mint_mark_for_placement() {
    use chain_exec::handlers::nft_rights::book;
    for (mut x, owner, w) in [returned_cap(100, Some(0)), purchased_window(10_001)] {
        let first = x.unit(w, 1);
        let mark = first.flags & Unit::UNPLACED;
        assert_eq!(mark != 0, owner == 1);
        let item = rights::Item { work: w, class: 1, serial: 1 };
        let grants = |x: &Run| book::snapshot(&x.s, &x.p.rules, item, ZERO32, x.now).unwrap();
        let grant = |mode| {
            let may_end = u128::from(mode == 1);
            S(vec![b(w), N(1), N(1), N(1), N(2), N(0), N(1), b(person(4)), N((T + DAY).into()), N(mode), N(may_end)])
        };
        let lock = || S(vec![b(w), N(1), N(1), N(1), N(0), z(), N((T + 1_000).into()), N(0), z()]);
        let id = x.request(owner, person(owner), (rights::LOCK, 1), lock(), 0);
        let hold = ids::object_id(&id, 0, keys::family::UNIT_HOLD);
        assert_eq!(x.unit(w, 1).lock_ref, hold);
        x.request(owner, person(owner), (rights::GRANT, 1), grant(3), codes::UNIT_STATE);
        x.request(owner, person(owner), (rights::UNLOCK, 1), S(vec![b(hold)]), 0x3475);
        x.now = T + 1_000;
        x.request(owner, person(owner), (rights::UNLOCK, 1), S(vec![b(hold)]), 0);
        assert!(!records::exists(&x.s, &keys::unit_hold(&hold)).unwrap());
        assert_eq!(x.unit(w, 1).flags, first.flags);
        x.request(owner, person(owner), (rights::GRANT, 1), grant(3), 0);
        assert_eq!(x.unit(w, 1).flags & Unit::UNPLACED, mark);
        let g = grants(&x)[0];
        assert!(g.in_force && g.usable);
        let burn = Op::NftBurn(no::NftBurn { work_id: w, class_index: 1, serial: 1, quantity: 1 });
        x.request(owner, ZERO32, (burn.code(), 1), burn.to_value(), codes::UNIT_STATE);
        if mark != 0 {
            x.request(owner, ZERO32, (0x1409, 1), send(w, 3), codes::UNIT_STATE);
        }
        let entry = S(vec![
            N(2),
            N(0),
            N(3),
            N(0),
            b(person(4)),
            N(x.now.into()),
            N((T + DAY).into()),
            N(first.holder_count.into()),
            N(1),
        ]);
        x.request(4, person(4), (rights::END, 1), S(vec![b(w), N(1), N(1), z(), entry]), 0);
        assert!(grants(&x).is_empty());
        assert_eq!(x.unit(w, 1).flags, first.flags);
        x.request(owner, person(owner), (rights::GRANT, 1), grant(1), 0);
        assert!(grants(&x)[0].in_force);
        if mark != 0 {
            let tx = x.request(owner, ZERO32, (0x1409, 1), send(w, 3), 0);
            checked_mint(&x, w, &tx, 3);
            x.request(3, ZERO32, (0x1413, 1), S(vec![b(ids::receipt_id(&tx, 1)), N(0)]), 0);
            assert_eq!(x.unit(w, 1).flags & Unit::UNPLACED, 0);
            assert!(!grants(&x).iter().any(|g| g.in_force));
        }
    }
}
