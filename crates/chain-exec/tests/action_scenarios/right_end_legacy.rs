//! RIGHT_END v1 signs a numbered unit's entire grant. The original owner,
//! the recipient and a bystander each pay for their own requests.
use super::*;
use chain_exec::handlers::{nft, nft_rights::book};
use chain_tx::{
    codes,
    nft_rights::{Grant, Item, END, GRANT},
    ops::Op,
};

const GRANTED: u16 = 1 << 8;

fn issue(x: &mut Run) -> Item {
    let Op::WorkCreate(mut draft) = nft_builders::work(addr(1)) else { unreachable!() };
    draft.mutability = no::mutability::FROZEN;
    let tx = x.previous(1, &Op::WorkCreate(draft), 0);
    let work = ids::object_id(&tx, 0, ids::kind::WORK);
    let Op::ClassAdd(mut class) = nft_builders::class(work, false) else { unreachable!() };
    class.numbering = no::numbering::AT_MINT;
    x.previous(1, &Op::ClassAdd(class), 0);
    let accept = Op::CreatorAccept(no::CreatorAccept {
        work_id: work,
        manifest_hash: nft_builders::MANIFEST,
        class_count: 1,
        floor: no::floor::ALWAYS_RECORDED,
        accept: no::accept::ACCEPT,
    });
    x.previous(1, &accept, 0);
    x.previous(1, &nft_builders::mint(work, 1, addr(2), 1), 0);
    let unit = x.unit(work, 1);
    assert_eq!((unit.holder, unit.holder_count, unit.flags & GRANTED), (addr(2), 1, 0));
    Item { work, class: 1, serial: 1 }
}

fn rows(x: &Run, item: Item) -> Vec<book::Row> {
    book::snapshot(&x.s, &x.p.rules, item, ZERO32, x.now).unwrap()
}

fn grant(x: &mut Run, item: Item, right: u8, to: u8) -> Grant {
    let end = x.now + DAY;
    let body =
        S(vec![b(item.work), N(1), N(1), N(1), N(right.into()), N(0), N(1), b(person(to)), N(end.into()), N(3), N(0)]);
    x.request(2, person(2), (GRANT, 1), body, 0);
    let entry =
        Grant { right, usage: 0, mode: 3, may_end: 0, grantee: person(to), from: x.now, end, epoch: 1, quantity: 1 };
    assert_eq!(rows(x, item).last().unwrap().entry, entry);
    assert_ne!(x.unit(item.work, 1).flags & GRANTED, 0);
    entry
}

fn end(item: Item, g: Grant) -> Value {
    let entry = S(vec![
        N(g.right.into()),
        N(g.usage.into()),
        N(g.mode.into()),
        N(g.may_end.into()),
        b(g.grantee),
        N(g.from.into()),
        N(g.end.into()),
        N(g.epoch.into()),
        N(g.quantity.into()),
    ]);
    S(vec![b(item.work), N(item.class.into()), N(item.serial.into()), z(), entry])
}

fn surrender(x: &mut Run, item: Item, g: Grant, who: u8) {
    let mut expected = x.unit(item.work, 1);
    let tx = x.request(who, person(who), (END, 1), end(item, g), 0);
    expected.history_root = nft::event_root(
        &expected.history_root,
        49,
        x.now,
        &tx,
        &person(who),
        &g.grantee,
        nft::class_quantity(1, 1),
        g.right.into(),
    );
    if rows(x, item).is_empty() {
        expected.flags &= !GRANTED;
    }
    assert_eq!(x.unit(item.work, 1), expected);
}

#[test]
fn the_grantee_ends_only_the_signed_entry_even_after_the_book_compacts() {
    let mut x = Run::new();
    let item = issue(&mut x);
    let a = grant(&mut x, item, 2, 3);
    let b = grant(&mut x, item, 1, 4);
    let locked = x.unit(item.work, 1);
    let before = rows(&x, item);
    assert_eq!(before.len(), 2);
    assert!(before.iter().all(|row| row.in_force && row.usable));
    x.uncharged(3, ZERO32, (END, 1), end(item, a), codes::Reject::header(codes::PRE_IDENTITY_OP, 2));
    x.request(5, person(5), (END, 1), end(item, a), codes::NOT_AUTHORIZED_FOR_OBJECT);
    x.request(2, person(2), (END, 1), end(item, a), codes::GRANT_FIXED);
    x.request(3, person(3), (END, 1), end(item, Grant { epoch: 2, ..a }), codes::NOT_FOUND);
    assert_eq!(rows(&x, item), before);
    assert_eq!(x.unit(item.work, 1), locked);
    surrender(&mut x, item, a, 3);
    let after = x.unit(item.work, 1);
    assert_ne!(after.flags & GRANTED, 0);
    x.request(3, person(3), (END, 1), end(item, a), codes::NOT_FOUND);
    assert_eq!(x.unit(item.work, 1), after);
    assert_eq!(rows(&x, item), &before[1..]);
    surrender(&mut x, item, b, 4);
    assert!(rows(&x, item).is_empty());
    assert_eq!(x.unit(item.work, 1).flags & GRANTED, 0);
}

#[test]
fn a_fixed_grant_expires_at_its_exact_end_but_only_removal_unblocks_title() {
    let mut x = Run::new();
    let item = issue(&mut x);
    let g = grant(&mut x, item, 2, 3);
    x.now = g.end - 1;
    assert!(rows(&x, item)[0].in_force);
    x.request(2, person(2), (END, 1), end(item, g), codes::GRANT_FIXED);
    x.now += 1;
    assert_eq!(rows(&x, item), vec![book::Row { entry: g, in_force: false, usable: false }]);
    assert_ne!(x.unit(item.work, 1).flags & GRANTED, 0);
    let transfer = Op::NftTransfer(no::NftTransfer {
        work_id: item.work,
        class_index: 1,
        serial: 1,
        quantity: 1,
        recipient_kind: no::recipient::ADDRESS,
        recipient: addr(4),
        as_receipt: no::as_receipt::LAND,
        fee: 0,
    });
    x.request(2, ZERO32, (transfer.code(), 1), transfer.to_value(), codes::UNIT_STATE);
    assert_eq!(x.unit(item.work, 1).holder, addr(2));
    x.request(5, person(5), (END, 1), end(item, g), codes::NOT_AUTHORIZED_FOR_OBJECT);
    surrender(&mut x, item, g, 2);
    assert!(rows(&x, item).is_empty());
    x.request(2, person(2), (END, 1), end(item, g), codes::NOT_FOUND);
    x.request(2, ZERO32, (transfer.code(), 1), transfer.to_value(), 0);
    let delivered = x.unit(item.work, 1);
    assert_eq!((delivered.holder, delivered.holder_count), (addr(4), 2));
}
