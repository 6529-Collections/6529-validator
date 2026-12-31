use super::*;
use builders::{MANIFEST, ROOT};
use chain_exec::typed::Care;
use chain_tx::hash::keccak256;

#[test]
fn the_class_and_control_delays_expire_at_the_agreed_time() {
    let mut x = Run::new();
    let id = publish(&mut x, draft(mutability::FROZEN, &[]), numbering::ON_CLAIM);
    let item = || S(vec![b(id), N(1)]);
    let offer = || S(vec![N(1), b(id), b(person(2))]);
    let confirm = || S(vec![N(1), b(id)]);
    let end = T + 7 * DAY;
    x.attempt(2, op::CLASS_CLOSE, item(), codes::POWER_NOT_HELD);
    assert_eq!(class(&x, id).closes_ms, 0);
    x.pay(1, op::CLASS_CLOSE, item());
    assert_eq!((class(&x, id).closes_ms, class(&x, id).close_by), (end, person(1)));
    x.attempt(3, op::CONTROL_OFFER, offer(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(work(&x, id).pending_controller, ZERO32);
    x.pay(1, op::CONTROL_OFFER, offer());
    assert_eq!(work(&x, id).pending_controller, person(2));
    x.now = end - 1;
    x.attempt(2, op::CONTROL_ACCEPT, confirm(), codes::OFFER_NOT_READY);
    assert_eq!(work(&x, id).controller, person(1));
    creator(&mut x, 1, builders::mint(id, 1, addr(2), 2), 0);
    x.now = end;
    x.pay(2, op::CONTROL_ACCEPT, confirm());
    assert_eq!((work(&x, id).controller, work(&x, id).pending_controller), (person(2), ZERO32));
    creator(&mut x, 1, builders::mint(id, 1, addr(2), 1), codes::CLASS_CLOSED);
    assert_eq!(class(&x, id).minted, 2);

    // Closing stops minting. The holder still owns both copies and can number one.
    x.attempt(1, op::INDIVIDUATE, item(), codes::INSUFFICIENT_HOLDING);
    assert!(!records::exists(&x.s, &keys::unit(&id, 1, 1)).unwrap());
    assert_eq!(x.holding(id, 2).quantity, 2);
    x.pay(2, op::INDIVIDUATE, item());
    assert_eq!((x.unit(id, 1).holder, x.holding(id, 2).quantity), (addr(2), 1));
    assert_eq!(x.unit(id, 1).acquired_ms, end - 1);
    assert_eq!(typed::get::<Owned, _>(&x.s, &keys::owned(Owned::WORK, &id, &addr(2))).unwrap().quantity, 2);
}

#[test]
fn a_complete_script_binds_the_draft_and_its_first_transition_fires_once() {
    let mut x = Run::new();
    let id = create_work(&mut x, draft(mutability::DECLARED, &[]));
    let parts = [vec![0x41; 3072], vec![0x42]];
    let leaf = |n: usize| Abi::tagged("6529.NftBlobLeaf.v1").uint(n as u128).bytes32(&keccak256(&parts[n])).hash();
    let tree = Abi::tagged("6529.NftBlobNode.v1").bytes32(&leaf(0)).bytes32(&leaf(1)).hash();
    let root = Abi::tagged("6529.NftBlob.v1").bytes32(&x.cur()).uint(1).uint(3073).bytes32(&tree).hash();
    let put = |n: usize| {
        S(vec![N(1), N(3073), b(tree), N(n as u128), Value::Bytes(parts[n].clone()), L(vec![b(leaf(1 - n))])])
    };
    let reference = || S(vec![b(id), N(1), b(root), b(ROOT), b(MANIFEST), L(vec![])]);
    x.pay(1, op::BLOB_PUT, put(1));
    let blob = |x: &Run| records::read(&x.s, &keys::blob(&root)).unwrap();
    assert_eq!((blob(&x)[4].clone(), blob(&x)[7].clone()), (N(1), N(0)));
    x.attempt(2, op::BLOB_PUT, put(1), codes::ALREADY_EXISTS);
    x.attempt(1, op::SCRIPT_SET, reference(), codes::BLOB_INCOMPLETE);
    assert_eq!(work(&x, id).script_ref, ZERO32);
    x.now += 1;
    x.pay(2, op::BLOB_PUT, put(0));
    assert_eq!(blob(&x), vec![N(1), N(3073), b(tree), b(x.cur()), N(2), b(person(1)), N(T.into()), N(x.now.into())]);
    for (i, part) in parts.iter().enumerate() {
        assert_eq!(records::read(&x.s, &keys::blob_chunk(&root, i as u16)).unwrap(), vec![Value::Bytes(part.clone())]);
    }
    x.pay(1, op::SCRIPT_SET, reference());
    assert_eq!(records::read(&x.s, &keys::nft_script_set(&id)).unwrap()[1], b(root));
    assert_ne!(work(&x, id).script_ref, ZERO32);
    let at = T + 30_000;
    let state = |m, r| S(vec![b(m), b(r), N(0)]);
    let machine = |start| {
        S(vec![
            b(id),
            N(1),
            L(vec![state(start, ROOT), state([22; 32], [23; 32])]),
            L(vec![S(vec![N(0), N(1), N(1), N(at.into()), z()])]),
        ])
    };
    x.attempt(1, op::MACHINE_SET, machine([3; 32]), codes::MACHINE_RULE);
    assert!(!records::exists(&x.s, &keys::nft_machine(&id)).unwrap());
    x.pay(1, op::MACHINE_SET, machine(MANIFEST));
    let current = |x: &Run| records::read(&x.s, &keys::nft_machine(&id)).unwrap();
    let hash = current(&x)[2].as_b32().unwrap();
    let digest = |index| Abi::tagged("6529.NftState.v1").bytes32(&hash).uint(index).hash();
    assert_eq!(work(&x, id).state_root, digest(0));
    creator(&mut x, 1, new_class(id, numbering::NONE), 0);
    creator(&mut x, 1, accept_work(id, 1), 0);
    let fire = || S(vec![b(id), N(0), N(0), N(0), N(0)]);
    x.now = at - 1;
    x.attempt(2, op::STATE_FIRE, fire(), codes::TRIGGER_UNMET);
    assert_eq!(current(&x)[1], N(0));
    x.now = at;
    x.pay(2, op::STATE_FIRE, fire());
    assert_eq!(current(&x)[1], N(1));
    assert_eq!(work(&x, id).state_root, digest(1));
    x.attempt(2, op::STATE_FIRE, fire(), codes::STATE_MISMATCH);
    assert_eq!(work(&x, id).state_root, digest(1));
}

#[test]
fn a_storage_receipt_limits_total_draws_across_payments() {
    let mut x = Run::new();
    let id = publish(&mut x, draft(mutability::FROZEN, &[]), numbering::NONE);
    let endow = ids::derived_id(&id, 0, 0x1739);
    let held = |x: &Run| held_money::held(&x.s, &endow, &x.cur()).unwrap();
    let care = |x: &Run| typed::get::<Care, _>(&x.s, &keys::care(&id)).unwrap();
    let pay = |n| S(vec![b(id), N(n)]);
    x.attempt(2, op::ENDOW_PAY, pay(BAL + 1), codes::INSUFFICIENT_BALANCE);
    assert_eq!((held(&x), x.cash(2)), (0, BAL));
    x.pay(2, op::ENDOW_PAY, pay(100));
    assert_eq!((held(&x), x.cash(2), care(&x).paid_in), (100, BAL - 100, 100));
    let receipt = [0x45; 32];
    let conserve =
        || S(vec![b(id), N(9), N(0), N(1), z(), b(receipt), Value::Bytes(vec![]), N(2), N(1), N(0), N(0), N(40)]);
    let draw = |n| S(vec![b(id), N(2), N(n), N(1), N(1), z(), b(receipt), N(0), N(0), N(40)]);
    x.pay(1, op::CONSERVE, conserve());
    x.attempt(1, op::CONSERVE, conserve(), codes::ALREADY_EXISTS);
    assert_eq!((care(&x).event_count, care(&x).families), (1, 1));
    x.pay(1, op::ENDOW_DRAW, draw(25));
    assert_eq!((held(&x), x.cash(1)), (75, BAL + 25));
    x.attempt(1, op::ENDOW_DRAW, draw(16), codes::ENDOW_BOUND);
    assert_eq!((held(&x), x.cash(1), care(&x).drawn), (75, BAL + 25, 25));
    x.pay(1, op::ENDOW_DRAW, draw(15));
    let row = records::read(&x.s, &keys::nft_cons_event(&id, 1)).unwrap();
    assert_eq!(row[8], b(receipt));
    assert_eq!(row[13..], [N(40), N(40)]);
    assert_eq!((held(&x), x.cash(1), care(&x).drawn), (60, BAL + 40, 40));
    assert_eq!(care(&x).event_count, 1);
}

#[test]
fn only_the_creator_lists_a_claim_and_only_its_issuer_revokes_it() {
    let mut x = Run::new();
    let id = publish(&mut x, draft(mutability::FROZEN, &[]), numbering::NONE);
    let bind = chain_exec::handlers::market::work_bind(&id, &work(&x, id));
    let claim =
        || S(vec![N(1), b(id), N(0), N(0), N(2), b(bind), N(0), N(1), b(ROOT), z(), Value::Bytes(vec![]), N(255), z()]);
    let a = ids::object_id(&x.pay(2, op::ATTEST, claim()), 0, 0x173b);
    x.attempt(2, op::ATTEST, claim(), codes::ATTEST_DUPLICATE);
    let by = keys::nft_attest_by(&person(2), &id, 2);
    let list = keys::nft_attest_list(1, &id, 1);
    let row = |x: &Run| records::read(&x.s, &keys::nft_attestation(&a)).unwrap();
    assert_eq!(records::read(&x.s, &by).unwrap(), vec![b(a), N(0)]);
    assert_eq!(row(&x)[0], b(person(2)));
    let show = || S(vec![b(a), N(1), N(255), z()]);
    x.attempt(2, op::ACCEPT, show(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert!(!records::exists(&x.s, &list).unwrap());
    x.pay(1, op::ACCEPT, show());
    assert_eq!(row(&x)[13], N(1));
    assert_eq!(records::read(&x.s, &list).unwrap(), vec![L(vec![S(vec![b(a), b(person(2)), N(2)])])]);
    let revoke = || S(vec![b(a), N(0)]);
    x.attempt(1, op::REVOKE, revoke(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(row(&x)[11], N(0));
    x.now += 1;
    x.pay(2, op::REVOKE, revoke());
    assert!(!records::exists(&x.s, &by).unwrap());
    assert!(!records::exists(&x.s, &list).unwrap());
    assert_eq!(row(&x)[11..14], [N(x.now.into()), N(1), N(0)]);
    let note = [12; 32];
    let catalogue = || S(vec![b(id), N(1), b(note)]);
    x.pay(1, op::CATALOGUE, catalogue());
    let prior = work(&x, id);
    x.attempt(1, op::CATALOGUE, catalogue(), codes::NO_CHANGE);
    assert_eq!(work(&x, id), prior);
    assert_eq!(
        records::read(&x.s, &keys::nft_catalogue(&person(1), &id)).unwrap(),
        vec![N(1), N(x.now.into()), b(note), N(0)]
    );
    assert_eq!(records::read(&x.s, &keys::nft_catalogue_at(&person(1), 0)).unwrap(), vec![b(id)]);
    assert_eq!(records::read(&x.s, &keys::nft_count(2, &person(1), 0)).unwrap(), vec![N(1)]);
}
