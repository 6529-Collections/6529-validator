//! Exercise the permissions recorded for a held unit, a draft and a published recipe.
use super::*;
use chain_tx::nft_rights::{CITE, COMPOSE, DECLARE, LOCK, RUN, UNLOCK};

#[test]
fn the_locker_can_release_early_but_the_owner_has_to_wait_until_the_deadline() {
    let mut x = Run::new();
    let id = publish(&mut x, draft(mutability::FROZEN, &[]), numbering::AT_MINT);
    creator(&mut x, 1, builders::mint(id, 1, addr(2), 1), 0);
    let lock = || S(vec![b(id), N(1), N(1), N(1), N(2), b(addr(3)), N((T + DAY).into()), N(0), z()]);
    let original = x.unit(id, 1);
    x.request(1, person(1), (LOCK, 1), lock(), codes::UNIT_STATE);
    assert_eq!(x.unit(id, 1), original);
    for early in [true, false] {
        let tx = x.request(2, person(2), (LOCK, 1), lock(), 0);
        let hold = ids::object_id(&tx, 0, keys::family::UNIT_HOLD);
        let release = || S(vec![b(hold)]);
        let locked = x.unit(id, 1);
        assert_eq!((locked.holder, locked.lock_ref), (addr(2), hold));
        assert_ne!(locked.flags & Unit::LOCKS, 0);
        assert_eq!(
            records::read(&x.s, &keys::unit_hold(&hold)).unwrap(),
            vec![
                N(1),
                b(person(2)),
                b(id),
                N(1),
                N(1),
                N(1),
                b(person(3)),
                N(0),
                z(),
                N((T + DAY).into()),
                N(T.into())
            ]
        );
        x.request(4, person(4), (UNLOCK, 1), release(), codes::NOT_AUTHORIZED_FOR_OBJECT);
        x.request(2, person(2), (UNLOCK, 1), release(), codes::HOLD_FIXED);
        assert_eq!(x.unit(id, 1), locked);
        if early {
            x.request(3, person(3), (UNLOCK, 1), release(), 0);
        } else {
            x.now = T + DAY;
            x.request(2, person(2), (UNLOCK, 1), release(), 0);
        }
        assert!(!records::exists(&x.s, &keys::unit_hold(&hold)).unwrap());
        let free = x.unit(id, 1);
        assert_eq!((free.holder, free.lock_ref, free.flags), (addr(2), ZERO32, original.flags));
        assert_ne!(free.history_root, locked.history_root);
    }
}

fn ingredients(x: &mut Run) -> B32 {
    let mut body = draft(mutability::FROZEN, &[]);
    let Op::WorkCreate(data) = &mut body else { unreachable!() };
    data.no_export = 1;
    let id = create_work(x, body);
    x.request(1, person(1), (0x1411, 2), builders::pooled(id, true), 0);
    creator(x, 1, new_class(id, numbering::AT_MINT), 0);
    creator(x, 1, accept_work(id, 2), 0);
    creator(x, 1, builders::mint(id, 1, addr(2), 5), 0);
    creator(x, 1, builders::mint(id, 2, addr(2), 1), 0);
    creator(x, 1, builders::mint(id, 2, addr(3), 1), 0);
    id
}

fn recipe_class(id: B32) -> Value {
    let S(mut terms) = builders::terms(id, false, false) else { unreachable!() };
    terms[3] = N(supply::RECIPE.into());
    terms[11] = N(sale::RECIPE.into());
    S(terms)
}

#[test]
fn the_maker_can_record_slots_and_sources_only_while_the_work_is_a_draft() {
    let mut x = Run::new();
    let src = publish(&mut x, draft(mutability::FROZEN, &[]), numbering::AT_MINT);
    let id = create_work(&mut x, draft(mutability::FROZEN, &[]));
    creator(&mut x, 1, new_class(id, numbering::AT_MINT), 0);
    let slots = |index| S(vec![b(id), L(vec![S(vec![N(3), L(vec![S(vec![b(src), N(index)])])])]), N(0)]);
    let cite = || S(vec![b(id), L(vec![S(vec![N(2), b(src)])])]);
    let before = work(&x, id);
    x.attempt(1, COMPOSE, slots(2), codes::NOT_FOUND);
    x.attempt(2, CITE, cite(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(work(&x, id), before);
    assert!(!records::exists(&x.s, &keys::compose(&id)).unwrap());
    assert!(!records::exists(&x.s, &keys::citations(&id)).unwrap());
    x.pay(1, COMPOSE, slots(1));
    let slot = records::read(&x.s, &keys::compose(&id)).unwrap();
    assert_eq!(slot, vec![N(0), N(0), L(vec![S(vec![N(3), L(vec![S(vec![b(src), N(1)])])])])]);
    let placed = work(&x, id).provenance_root;
    assert_ne!(placed, before.provenance_root);
    x.pay(1, CITE, cite());
    let citation = records::read(&x.s, &keys::citations(&id)).unwrap();
    assert_eq!(citation, vec![L(vec![S(vec![N(2), b(src)])])]);
    assert_ne!(work(&x, id).provenance_root, placed);
    creator(&mut x, 1, accept_work(id, 1), 0);
    x.attempt(1, COMPOSE, slots(1), codes::WORK_NOT_OPEN);
    x.attempt(1, CITE, cite(), codes::WORK_NOT_OPEN);
    assert_eq!(records::read(&x.s, &keys::compose(&id)).unwrap(), slot);
    assert_eq!(records::read(&x.s, &keys::citations(&id)).unwrap(), citation);
}

#[test]
fn a_failed_second_ingredient_returns_the_first_and_a_single_use_recipe_cannot_run_twice() {
    let mut x = Run::new();
    let src = ingredients(&mut x);
    let id = create_work(&mut x, draft(mutability::FROZEN, &[]));
    x.request(1, person(1), (0x1411, 2), recipe_class(id), 0);
    creator(&mut x, 1, accept_work(id, 1), 0);
    let declare = || {
        S(vec![
            b(id),
            L(vec![S(vec![N(1), b(src), N(1), N(0), N(2)]), S(vec![N(1), b(src), N(2), N(0), N(1)])]),
            L(vec![S(vec![N(1), N(1)])]),
            N(0),
            N(0),
            N(1),
            L(vec![]),
        ])
    };
    x.attempt(2, DECLARE, declare(), codes::POWER_NOT_HELD);
    assert!(!records::exists(&x.s, &keys::recipe(&id, 1)).unwrap());
    x.pay(1, DECLARE, declare());
    let spec = |x: &Run| records::read(&x.s, &keys::recipe(&id, 1)).unwrap();
    let unspent = spec(&x);
    assert_eq!(unspent[4..6], [N(1), N(0)]);
    let fire = |serial| S(vec![b(id), N(1), L(vec![N(serial)])]);
    let source_unit = |x: &Run, serial| typed::get::<Unit, _>(&x.s, &keys::unit(&src, 2, serial)).unwrap();
    assert_eq!((source_unit(&x, 1).holder, source_unit(&x, 2).holder), (addr(2), addr(3)));
    x.request(2, person(2), (RUN, 1), fire(2), codes::UNIT_STATE);
    assert_eq!(spec(&x), unspent);
    assert_eq!((x.holding(src, 2).quantity, class(&x, src).burned, class(&x, id).minted), (5, 0, 0));
    x.request(2, person(2), (RUN, 1), fire(1), 0);
    let spent = spec(&x);
    let mut expected = unspent;
    expected[5] = N(1);
    assert_eq!(spent, expected);
    assert_eq!((source_unit(&x, 1).status, source_unit(&x, 2).holder), (Unit::BURNED, addr(3)));
    assert_eq!((x.holding(src, 2).quantity, class(&x, src).burned, class(&x, id).minted), (3, 2, 1));
    assert_eq!((x.unit(id, 1).holder, x.holding(id, 2).quantity), (addr(2), 1));
    x.request(2, person(2), (RUN, 1), fire(1), codes::RECIPE_CLOSED);
    assert_eq!(spec(&x), spent);
    assert_eq!((x.holding(src, 2).quantity, class(&x, id).minted), (3, 1));
}
