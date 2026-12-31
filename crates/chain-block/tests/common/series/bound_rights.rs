//! Compare pooled and numbered grants before and after expiry.
//! Every collection, work, grant, lock and stop comes from a signed block.
use super::*;
use chain_exec::handlers::nft_rights::{book, pool};
use chain_tx::{
    beyond::authority as wire,
    codes,
    ids::kind,
    nft_rights::{Grant, Item, END, GRANT, LOCK, UNLOCK},
};

pub(crate) const CASE: Case = Case {
    name: "BOUND_RIGHTS",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[11, 15, 23, 31, 39, 46],
    durable: &[16, 26, 33, 43, 47],
    blocks: 229 + 48,
    requests: run,
};

const GRANTED: u16 = 1 << 8;
const STOPPED: u16 = (1 << 5) | (1 << 6);

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    life.block(cut - 1, None);
    pooled(life);
    let w = court_title(life);
    stop(life, w);
    locks(life, w);
    expiry(life, Item { work: w, class: 1, serial: 2 });
    surrender(life, Item { work: w, class: 1, serial: 3 });
}

fn ask(life: &mut Story<'_>, i: u8, pair: (u16, u16), body: Value, result: u16) -> B32 {
    let order = transaction(&life.chain, life.next(), i, person(i), pair, body, result);
    life.submit_signed(order, person(i), (0, 0))
}

fn after(life: &Story<'_>, slots: u64) -> u64 {
    life.chain.sched.slot_start_ms(life.next() + slots).unwrap()
}

fn grant(life: &mut Story<'_>, item: Item, right: u8, to: u8, duration: u64, result: u16) -> Grant {
    let (version, epoch, quantity) = if item.serial == 0 { (2, 0, 2) } else { (1, 1, 1) };
    let from = life.time();
    let end = after(life, duration);
    let grantee = person(to);
    let body = S(vec![
        b(item.work),
        N(1),
        N(item.serial.into()),
        N(quantity.into()),
        N(right.into()),
        N(0),
        N(1),
        b(grantee),
        N(end.into()),
        N(3),
        N(0),
    ]);
    ask(life, 3, (GRANT, version), body, result);
    Grant { right, usage: 0, mode: 3, may_end: 0, grantee, from, end, epoch, quantity }
}

fn end(item: Item, g: Grant) -> Value {
    let row = S(vec![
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
    let holder = if item.serial == 0 { b(addr(3)) } else { z() };
    S(vec![b(item.work), N(1), N(item.serial.into()), holder, row])
}

fn active(entry: Grant) -> book::Row {
    book::Row { entry, in_force: true, usable: true }
}

fn collection(life: &mut Story<'_>, version: u16) -> Item {
    let mut f = CollectionCreate { conservation_tier: tier::CONSERVATION_WAIVED, delay_days: 7, ..Default::default() }
        .to_fields();
    if version == 2 {
        f.push(N(1));
    }
    let id = object_id(&ask(life, 1, (0x1405, version), S(f), 0), 0, kind::COLLECTION);
    assert_eq!(pool::opted(&life.chain.state, &id).unwrap(), version == 2);
    let Op::WorkCreate(mut draft) = work(addr(1)) else { unreachable!() };
    draft.mutability = mutability::FROZEN;
    draft.collection_id = id;
    draft.conservation_tier = tier::UNDECLARED;
    let w = object_id(&life.old(1, Op::WorkCreate(draft)), 0, kind::WORK);
    let Op::ClassAdd(mut c) = class(w, false) else { unreachable!() };
    c.numbering = numbering::NONE;
    life.old(1, Op::ClassAdd(c));
    life.accept(1, w, 1);
    life.old(1, mint(w, 1, addr(3), 4));
    Item { work: w, class: 1, serial: 0 }
}

fn holding(life: &Story<'_>, item: Item, granted: u64) {
    let h: Holding = typed::get(&life.chain.state, &keys::holding(&item.work, 1, &addr(3))).unwrap();
    assert_eq!((h.quantity, h.locked, h.granted), (4, 0, granted));
}

fn pooled(life: &mut Story<'_>) {
    let plain = collection(life, 1);
    grant(life, plain, 2, 4, 8, codes::RIGHT_NOT_GRANTABLE);
    holding(life, plain, 0);
    let item = collection(life, 2);
    let rows = |s: &Story<'_>| {
        pool::snapshot(&s.chain.state, s.chain.sched.rules_at(s.next()).unwrap(), item, addr(3), s.time()).unwrap()
    };
    let g = grant(life, item, 2, 4, 8, 0);
    holding(life, item, 2);
    ask(life, 3, (END, 2), end(item, g), codes::GRANT_FIXED);
    assert_eq!(rows(life), vec![active(g)]);
    holding(life, item, 2);
    ask(life, 4, (END, 2), end(item, g), 0);
    assert!(rows(life).is_empty());
    ask(life, 4, (END, 2), end(item, g), codes::NOT_FOUND);
    holding(life, item, 0);
    // An expired wallet grant still holds quantity. Another address can
    // pay to remove it, unlike a numbered grant under version one.
    let expired = grant(life, item, 2, 4, 1, 0);
    assert_eq!(life.time(), expired.end);
    assert_eq!(rows(life), vec![book::Row { entry: expired, in_force: false, usable: false }]);
    holding(life, item, 2);
    let provenance =
        |s: &Story<'_>| typed::get::<Work, _>(&s.chain.state, &keys::work(&item.work)).unwrap().provenance_root;
    let prior = provenance(life);
    let order = transaction(&life.chain, life.next(), 5, ZERO32, (END, 2), end(item, expired), 0);
    let tx = life.submit_signed(order, ZERO32, (0, 0));
    let expected = chain_exec::handlers::nft::event_root(
        &prior,
        49,
        expired.end,
        &tx,
        &addr(5),
        &expired.grantee,
        chain_exec::handlers::nft::class_quantity(1, expired.quantity),
        expired.right.into(),
    );
    assert_eq!(provenance(life), expected);
    assert!(rows(life).is_empty());
    holding(life, item, 0);
    holding(life, plain, 0);
}

fn court_title(life: &mut Story<'_>) -> B32 {
    let S(mut draft) = work(addr(1)).to_value() else { unreachable!() };
    draft[7] = N(mutability::FROZEN.into());
    draft[11] = L([1, 2].into_iter().map(|k| S(vec![N(k), N(2), N(0), N(0)])).collect());
    let court = wire::PartyIn { kind: 1, reference: person(2), ..Default::default() };
    draft.extend([N(8), N(0x3fff), L(vec![S(court.to_fields())])]);
    let w = object_id(&ask(life, 1, (0x1407, 2), S(draft), 0), 0, kind::WORK);
    let S(mut f) = terms(w, false, false) else { unreachable!() };
    assert_eq!(f.len(), 41);
    f.resize(75, N(0));
    f[49] = N(255);
    f[54] = S(vec![N(0), z(), N(0), N(0), N(0), N(0)]);
    f[58] = wire::empty();
    f[68] = L(vec![]);
    f[70] = z();
    f[74] = L(vec![]);
    ask(life, 1, (0x1411, 3), S(f), 0);
    let reach =
        S(vec![b(w), N(1), N(31), N(1), N(180_000), N(360_000), N(2_000), N(10_000), N(20_000), N(2_000), L(vec![])]);
    ask(life, 1, (0x1840, 1), reach, 0);
    let digest = chain_exec::handlers::beyond::draft_commitment(&life.chain.state, &w).unwrap();
    let open = S(vec![b(w), b(MANIFEST), N(1), N(floor::ALWAYS_RECORDED.into()), N(1), b(digest)]);
    ask(life, 1, (0x1410, 2), open, 0);
    let S(mut issue) = mint(w, 1, addr(3), 3).to_value() else { unreachable!() };
    issue.push(wire::empty());
    ask(life, 1, (0x1408, 2), S(issue), 0);
    for n in 1..=3 {
        assert_eq!(life.unit(w, 1, n).holder, addr(3));
    }
    w
}

fn lock(life: &mut Story<'_>, w: B32, serial: u64, named: bool, until: u64, result: u16) -> B32 {
    let party = if named { b(person(4)) } else { z() };
    let body = S(vec![b(w), N(1), N(serial.into()), N(1), N(named.into()), party, N(until.into()), N(0), z()]);
    let tx = ask(life, 3, (LOCK, 1), body, result);
    let id = object_id(&tx, 0, keys::family::UNIT_HOLD);
    assert_eq!(chain_state::records::exists(&life.chain.state, &keys::unit_hold(&id)).unwrap(), result == 0);
    assert_eq!(life.unit(w, 1, serial).lock_ref == id, result == 0);
    id
}

fn unlock(life: &mut Story<'_>, i: u8, id: B32, result: u16) {
    ask(life, i, (UNLOCK, 1), S(vec![b(id)]), result);
    let held = chain_state::records::exists(&life.chain.state, &keys::unit_hold(&id)).unwrap();
    assert_eq!(held, result != 0 && result != codes::NOT_FOUND);
}

fn stop(life: &mut Story<'_>, w: B32) {
    let until = after(life, 2);
    let id = lock(life, w, 3, false, until, 0);
    let ends = after(life, 4);
    let targets = (1..=3).map(|n| S(vec![N(1), N(n), b(person(3)), N(1)])).collect();
    let order = S(vec![b(w), b([0x72; 32]), N((ends - life.time()).into()), L(targets), wire::empty()]);
    ask(life, 2, (0x1842, 1), order, 0);
    lock(life, w, 1, false, ends + DAY, 0x3842);
    grant(life, Item { work: w, class: 1, serial: 2 }, 2, 4, 8, 0x3842);
    unlock(life, 3, id, 0);
    let released = life.unit(w, 1, 3);
    assert_eq!(released.lock_ref, ZERO32);
    assert_ne!(released.flags & STOPPED, 0);
    assert_eq!(life.time(), ends);
}

fn locks(life: &mut Story<'_>, w: B32) {
    let until = after(life, 5);
    let id = lock(life, w, 1, false, until, 0);
    let held = life.unit(w, 1, 1);
    assert_eq!(held.flags & STOPPED, 0);
    lock(life, w, 1, false, until, codes::UNIT_STATE);
    grant(life, Item { work: w, class: 1, serial: 1 }, 2, 4, 8, codes::UNIT_STATE);
    unlock(life, 3, id, codes::HOLD_FIXED);
    unlock(life, 5, id, codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(life.unit(w, 1, 1), held);
    assert_eq!(life.time(), until);
    unlock(life, 3, id, 0);
    unlock(life, 3, id, codes::NOT_FOUND);
    assert_eq!(life.unit(w, 1, 1).lock_ref, ZERO32);
    let until = after(life, 5);
    let id = lock(life, w, 3, true, until, 0);
    assert!(life.time() < until);
    unlock(life, 4, id, 0);
    assert_eq!(life.unit(w, 1, 3).lock_ref, ZERO32);
}

fn rows(life: &Story<'_>, item: Item) -> Vec<book::Row> {
    book::snapshot(&life.chain.state, life.chain.sched.rules_at(life.next()).unwrap(), item, ZERO32, life.time())
        .unwrap()
}

fn transfer(life: &mut Story<'_>, item: Item, result: u16) {
    let op = Op::NftTransfer(NftTransfer {
        work_id: item.work,
        class_index: 1,
        serial: item.serial,
        quantity: 1,
        recipient_kind: recipient::ADDRESS,
        recipient: addr(4),
        as_receipt: as_receipt::LAND,
        fee: 0,
    });
    let order = transaction(&life.chain, life.next(), 3, ZERO32, (op.code(), 1), op.to_value(), result);
    life.submit_signed(order, ZERO32, (0, 0));
}

fn expiry(life: &mut Story<'_>, item: Item) {
    let g = grant(life, item, 2, 4, 4, 0);
    let held = life.unit(item.work, 1, item.serial);
    assert_eq!(held.flags & (STOPPED | GRANTED), GRANTED);
    assert_eq!(rows(life, item), vec![active(g)]);
    let order = transaction(&life.chain, life.next(), 4, ZERO32, (END, 1), end(item, g), 0);
    life.reject_signed(order, codes::PRE_IDENTITY_OP);
    ask(life, 5, (END, 1), end(item, g), codes::NOT_AUTHORIZED_FOR_OBJECT);
    ask(life, 3, (END, 1), end(item, g), codes::GRANT_FIXED);
    ask(life, 4, (END, 1), end(item, Grant { epoch: 2, ..g }), codes::NOT_FOUND);
    assert_eq!(life.time(), g.end);
    assert_eq!(rows(life, item), vec![book::Row { entry: g, in_force: false, usable: false }]);
    transfer(life, item, codes::UNIT_STATE);
    assert_eq!(life.unit(item.work, 1, item.serial), held);
    ask(life, 3, (END, 1), end(item, g), 0);
    assert!(rows(life, item).is_empty());
    ask(life, 3, (END, 1), end(item, g), codes::NOT_FOUND);
    transfer(life, item, 0);
    let u = life.unit(item.work, 1, item.serial);
    assert_eq!((u.holder, u.holder_count, u.flags & GRANTED), (addr(4), 2, 0));
}

fn surrender(life: &mut Story<'_>, item: Item) {
    let first = grant(life, item, 2, 4, 8, 0);
    let other = grant(life, item, 1, 5, 8, 0);
    assert_eq!(rows(life, item), vec![active(first), active(other)]);
    ask(life, 4, (END, 1), end(item, first), 0);
    assert_eq!(rows(life, item), vec![active(other)]);
    assert_ne!(life.unit(item.work, 1, item.serial).flags & GRANTED, 0);
    ask(life, 5, (END, 1), end(item, other), 0);
    assert!(rows(life, item).is_empty());
    let u = life.unit(item.work, 1, item.serial);
    assert_eq!((u.holder, u.holder_count, u.flags & GRANTED), (addr(3), 1, 0));
}
