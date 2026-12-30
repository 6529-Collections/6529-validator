use super::*;
use chain_tx::nft_works::{CLASS_CLOSE, CONTROL_ACCEPT, CONTROL_OFFER, RECEIPT_REFUSE};
use chain_tx::schema::Value;

#[test]
fn nft_works_close_checks_authority_delay_and_live_sale() {
    let p = held_params();
    let (s, id) = with_units(&p);
    let mut o = Overlay::new(&s);
    let close = Value::Struct(vec![Value::b32(&id), Value::Uint(1)]);
    let invoke = |s: &mut Run<'_>, c: &Cx<'_>| works::run(s, c, CLASS_CLOSE, &close);
    assert_eq!(code_of(run(&mut o, by(Q, QW), &p, invoke)), codes::POWER_NOT_HELD);
    let sale = [&0xe112u16.to_be_bytes()[..], &ids::derived_id(&id, 1, 0x1710)].concat();
    o.set(&sale, vec![0xe1, 0x12, 0, 1, 1]).unwrap();
    assert_eq!(code_of(run(&mut o, by(P, ADDR), &p, invoke)), 0x343d);
    o.delete(&sale).unwrap();
    run(&mut o, by(P, ADDR), &p, invoke).unwrap();
    let class = class_of(&o, &id, 1);
    assert_eq!(class.close_by, P);
    assert_eq!(class.close_wallet, w(&ADDR));
    assert_eq!(class.closes_ms, BLOCK.time_ms + 7 * DAY);
    assert_eq!(code_of(run(&mut o, by(P, ADDR), &p, invoke)), codes::NO_CHANGE);
    let body = mint_body(id, 1, vec![entry(ADDR, 1)]);
    for (when, expected) in [(class.closes_ms - 1, Ok(())), (class.closes_ms, Err(Fail::field(codes::CLASS_CLOSED, 2)))]
    {
        let block = Block { time_ms: when, ..BLOCK };
        assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| mint(s, &Cx { block: &block, ..*c }, &body)), expected);
    }
}

#[test]
fn nft_works_control_withdraw_then_move_at_exact_delay() {
    let p = params();
    let (s, id) = with_open_work(&world(), WorkCreate { has_controller: 1, ..work_body() });
    let mut o = Overlay::new(&s);
    let offer = |target| Value::Struct(vec![Value::Uint(1), Value::b32(&id), Value::b32(&target)]);
    let accept = Value::Struct(vec![Value::Uint(1), Value::b32(&id)]);
    let send = |s: &mut Run<'_>, to| run(s, by(P, ADDR), &p, |s, c| works::run(s, c, CONTROL_OFFER, &offer(to)));
    assert_eq!(code_of(send(&mut o, [0xcd; 32])), codes::TARGET_INACTIVE);
    send(&mut o, Q).unwrap();
    let root = work_of(&o, &id).provenance_root;
    assert_eq!(send(&mut o, Q), Err(Fail::field(codes::NO_CHANGE, 3)));
    send(&mut o, P).unwrap();
    assert_eq!(
        work_of(&o, &id).provenance_root,
        event_root(&root, event::ACT_CANCELLED, BLOCK.time_ms, &TX_ID, &P, &ZERO32, 3 * 256, 255)
    );
    assert_eq!(send(&mut o, P), Err(Fail::field(codes::NO_CHANGE, 3)));
    assert_eq!(work_of(&o, &id).pending_controller, ZERO32);
    send(&mut o, Q).unwrap();
    let due = BLOCK.time_ms + 7 * DAY;
    for (time_ms, expected) in [(due - 1, Err(Fail::field(0x3421, 2))), (due, Ok(()))] {
        let block = Block { time_ms, ..BLOCK };
        assert_eq!(
            run(&mut o, by(Q, QW), &p, |s, c| works::run(s, &Cx { block: &block, ..*c }, CONTROL_ACCEPT, &accept)),
            expected
        );
    }
    let work = work_of(&o, &id);
    assert_eq!((work.controller, work.pending_controller, work.offer_ms, work.offer_wallet), (Q, ZERO32, 0, ZERO32));
}

#[test]
fn nft_works_wallet_return_is_atomic_and_idempotent() {
    let p = held_params();
    let (s, id) = with_units(&p);
    let mut o = Overlay::new(&s);
    let tx2 = [0x72; 32];
    let mut ids = [ids::receipt_id(&TX_ID, 1), ids::receipt_id(&tx2, 1)];
    let recipients = if ids[0] < ids[1] { [BOB, CAROL] } else { [CAROL, BOB] };
    ids.sort();
    run(&mut o, zero(ADDR), &p, |s, c| transfer(s, c, &send(id, 1, 0, 10, recipients[0]))).unwrap();
    run_tx(&mut o, zero(ADDR), &p, &tx2, |s, c| transfer(s, c, &send(id, 2, 1, 1, recipients[1]))).unwrap();
    let refuse = |s: &mut Run<'_>, a, ids: &[B32]| {
        run(s, zero(a), &p, |s, c| {
            works::run(s, c, RECEIPT_REFUSE, &Value::Struct(vec![Value::List(ids.iter().map(Value::b32).collect())]))
        })
    };
    assert_eq!(refuse(&mut o, BOB, &ids), Err(rule(codes::NOT_AUTHORIZED_FOR_OBJECT, 1, 2)));
    assert_eq!(receipt_of(&o, &ids[0]).recipient, w(&BOB));
    refuse(&mut o, BOB, &ids[..1]).unwrap();
    refuse(&mut o, BOB, &ids[..1]).unwrap();
    refuse(&mut o, CAROL, &ids[1..]).unwrap();
    let after = applied(&s, o);
    conserved(&after, &id);
    assert_eq!(holding(&after, &id, 1, &ADDR).quantity, 30);
    assert_eq!(unit(&after, &id, 2, 1).holder, w(&ADDR));
}

#[test]
fn nft_works_storage_payments_and_receipts_conserve_the_currency() {
    use chain_tx::nft_works::{CONSERVE, ENDOW_DRAW, ENDOW_PAY};
    use Value::{Bytes, Struct, Uint};
    let params = Params::new(Rules::rule19_preview([0; 32]));
    let (s, id) = with_open_work(&world(), work_body());
    let mut o = Overlay::new(&s);
    let cur = params.currency_asset;
    assert_eq!(cur, work_of(&o, &id).birth_currency);
    let root = work_of(&o, &id).provenance_root;
    let escrow = ids::derived_id(&id, 0, 0x1739);
    money::credit(&mut o, HolderKind::Address, &w(&ADDR), &cur, 100).unwrap();
    let balance = |o: &Run<'_>| money::balance(o, HolderKind::Address, &w(&ADDR), &cur).unwrap();
    let held = |o: &Run<'_>| crate::held_money::held(o, &escrow, &cur).unwrap();
    let before = balance(&o);
    let invoke = |s: &mut Run<'_>, code, args: Vec<Value>| {
        run(s, by(P, ADDR), &params, |s, c| works::run(s, c, code, &Struct(args.clone())))
    };
    invoke(&mut o, ENDOW_PAY, vec![Value::b32(&id), Uint(100)]).unwrap();
    assert_eq!((balance(&o), held(&o)), (before - 100, 100));
    assert_eq!(work_of(&o, &id).provenance_root, root);
    let doc = Value::b32(&[57; 32]);
    let receipt = vec![
        Value::b32(&id),
        Uint(9),
        Uint(0),
        Uint(1),
        Value::b32(&ZERO32),
        doc.clone(),
        Bytes(vec![]),
        Uint(2),
        Uint(1),
        Uint(0),
        Uint(0),
        Uint(40),
    ];
    invoke(&mut o, CONSERVE, receipt.clone()).unwrap();
    assert_eq!(code_of(invoke(&mut o, CONSERVE, receipt)), codes::ALREADY_EXISTS);
    let draw = |amount, cost| {
        vec![
            Value::b32(&id),
            Uint(2),
            Uint(amount),
            Uint(1),
            Uint(1),
            Value::b32(&ZERO32),
            doc.clone(),
            Uint(0),
            Uint(0),
            Uint(cost),
        ]
    };
    invoke(&mut o, ENDOW_DRAW, draw(21, 40)).unwrap();
    assert_eq!(code_of(invoke(&mut o, ENDOW_DRAW, draw(20, 41))), codes::STALE_VERSION);
    assert_eq!(code_of(invoke(&mut o, ENDOW_DRAW, draw(20, 40))), 0x3462);
    invoke(&mut o, ENDOW_DRAW, draw(19, 40)).unwrap();
    assert_eq!((balance(&o), held(&o)), (before - 60, 60));
    let care = typed::get::<crate::typed::Care, _>(&o, &keys::care(&id)).unwrap();
    assert_eq!((care.paid_in, care.drawn, care.event_count), (100, 40, 1));
}

#[test]
fn nft_works_curator_claims_allow_only_the_creator_and_bind_the_record() {
    use chain_tx::nft_works::{ACCEPT, ATTEST, CATALOGUE, REVOKE};
    use Value::{Bytes, Struct, Uint};
    let p = held_params();
    let (s, id) = with_units(&p);
    let mut o = Overlay::new(&s);
    let w = work_of(&o, &id);
    let hash = crate::handlers::market::work_bind(&id, &w);
    let claim = |bind| {
        Struct(vec![
            Uint(1),
            Value::b32(&id),
            Uint(0),
            Uint(0),
            Uint(2),
            Value::b32(&bind),
            Uint(0),
            Uint(1),
            Value::b32(&[4; 32]),
            Value::b32(&ZERO32),
            Bytes(vec![]),
            Uint(255),
            Value::b32(&ZERO32),
        ])
    };
    let request = |s: &mut Run<'_>, who, ty, val: Value| run(s, who, &p, |s, c| works::run(s, c, ty, &val));
    assert_eq!(code_of(request(&mut o, by(Q, QW), ATTEST, claim([0x82; 32]))), codes::STALE_VERSION);
    request(&mut o, by(Q, QW), ATTEST, claim(hash)).unwrap();
    assert_eq!(code_of(request(&mut o, by(Q, QW), ATTEST, claim(hash))), 0x3463);
    let att = Value::b32(&ids::object_id(&TX_ID, 0, 0x173b));
    let show = Struct(vec![att.clone(), Uint(1), Uint(255), Value::b32(&ZERO32)]);
    assert_eq!(code_of(request(&mut o, by(Q, QW), ACCEPT, show.clone())), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(work_of(&o, &id).provenance_root, w.provenance_root);
    request(&mut o, by(P, ADDR), ACCEPT, show.clone()).unwrap();
    let root = work_of(&o, &id).provenance_root;
    assert_ne!(root, w.provenance_root);
    let revoke = Struct(vec![att, Uint(0)]);
    assert_eq!(code_of(request(&mut o, by(P, ADDR), REVOKE, revoke.clone())), codes::NOT_AUTHORIZED_FOR_OBJECT);
    request(&mut o, by(Q, QW), REVOKE, revoke).unwrap();
    assert_eq!(code_of(request(&mut o, by(P, ADDR), ACCEPT, show)), 0x346a);
    let cat = Struct(vec![Value::b32(&id), Uint(1), Value::b32(&ZERO32)]);
    request(&mut o, by(Q, QW), CATALOGUE, cat.clone()).unwrap();
    assert_eq!(code_of(request(&mut o, by(Q, QW), CATALOGUE, cat.clone())), codes::NO_CHANGE);
    assert_eq!(work_of(&o, &id).provenance_root, root);
    request(&mut o, by(P, ADDR), CATALOGUE, cat).unwrap();
    assert_ne!(work_of(&o, &id).provenance_root, root);
}

#[test]
fn nft_works_machine_locks_its_script_and_invalidates_order_binding() {
    use chain_tx::nft_works::{MACHINE_SET, SCRIPT_SET, STATE_FIRE};
    use Value::{List, Struct, Uint};
    let p = held_params();
    for scope in 1..=2 {
        let (s, id) = with_units(&p);
        let mut o = Overlay::new(&s);
        let mut w = work_of(&o, &id);
        w.status = Work::DRAFT;
        w.class_count = 0;
        w.mutability = 2;
        w.expires_ms = BLOCK.time_ms + 1;
        typed::put(&mut o, &keys::work(&id), &w).unwrap();
        let call = |o: &mut Run<'_>, who, op, body: &Value| run(o, who, &p, |s, c| works::run(s, c, op, body));
        let script = |grade| {
            Struct(vec![
                Value::b32(&id),
                Uint(grade),
                Value::b32(&MANIFEST),
                Value::b32(&ROOT),
                Value::b32(&P),
                List(vec![]),
            ])
        };
        assert_eq!(code_of(call(&mut o, by(P, ADDR), SCRIPT_SET, &script(1))), 0x3459);
        call(&mut o, by(P, ADDR), SCRIPT_SET, &script(2)).unwrap();
        let state = |m| Struct(vec![Value::b32(&m), Value::b32(&ROOT), Uint(0)]);
        let edge = |trigger, arg| Struct(vec![Uint(0), Uint(1), Uint(trigger), Uint(arg), Value::b32(&ZERO32)]);
        let machine =
            |edges| Struct(vec![Value::b32(&id), Uint(scope), List(vec![state(MANIFEST), state(Q)]), List(edges)]);
        let trigger = if scope == 1 { edge(1, BLOCK.time_ms.into()) } else { edge(3, 0) };
        assert_eq!(
            code_of(call(&mut o, by(P, ADDR), MACHINE_SET, &machine(vec![trigger.clone(), trigger.clone()]))),
            codes::FIELD_RULE
        );
        let m = machine(vec![trigger]);
        assert_eq!(code_of(call(&mut o, by(Q, QW), MACHINE_SET, &m)), codes::NOT_AUTHORIZED_FOR_OBJECT);
        call(&mut o, by(P, ADDR), MACHINE_SET, &m).unwrap();
        let mut w = work_of(&o, &id);
        assert_ne!(w.script_ref, ZERO32);
        assert_ne!(w.state_root, ZERO32);
        w.class_count = 2;
        typed::put(&mut o, &keys::work(&id), &w).unwrap();
        assert_eq!(code_of(call(&mut o, by(P, ADDR), SCRIPT_SET, &script(2))), 0x3456);
        w.status = Work::OPEN;
        typed::put(&mut o, &keys::work(&id), &w).unwrap();
        let fire = Struct(vec![Value::b32(&id), Uint((scope - 1) * 2), Uint(scope - 1), Uint(0), Uint(0)]);
        if scope == 2 {
            assert_eq!(code_of(call(&mut o, by(Q, QW), STATE_FIRE, &fire)), codes::NOT_AUTHORIZED_FOR_OBJECT);
        }
        call(&mut o, by(P, ADDR), STATE_FIRE, &fire).unwrap();
        assert_eq!(code_of(call(&mut o, by(P, ADDR), STATE_FIRE, &fire)), 0x3454);
        let unit = typed::get::<Unit, _>(&o, &keys::unit(&id, 2, 1)).unwrap();
        assert_eq!(unit.state_index, (scope - 1) as u8);
        assert_eq!(work_of(&o, &id).state_root != w.state_root, scope == 1);
    }
}

#[test]
fn nft_works_preview_market_needs_issuer_and_valid_window() {
    let s = world();
    let mut p = params();
    let mut o = Overlay::new(&s);
    let id = work_id();
    let body =
        WorkCreate { mutability: no::mutability::DECLARED, storage_grade: no::storage_grade::ON_CHAIN, ..work_body() };
    assert!(no::check_work_create(&body, &p.rules).is_err());
    p.rules.version = 19;
    no::check_work_create(&body, &p.rules).unwrap();
    wc(&mut o, by(P, ADDR), &p, body).unwrap();
    let mut market = ClassAdd {
        supply_rule: no::supply::MARKET,
        sale_handler: no::sale::UNIFORM,
        start_ms: BLOCK.time_ms - 1,
        end_ms: BLOCK.time_ms,
        ..class_body(id, true, 10)
    };
    assert!(no::check_class_add(&market, &p.rules).is_err());
    p.rules.ops.push((0x1425, 1));
    no::check_class_add(&market, &p.rules).unwrap();
    let add = |o: &mut Run<'_>, m: &ClassAdd| run(o, by(P, ADDR), &p, |s, c| class_add(s, c, m));
    assert_eq!(add(&mut o, &market), Err(Fail::field(0x3415, 7)));
    market.end_ms += 1;
    market.price = 999_999_999_999_999;
    assert_eq!(no::check_class_add(&market, &p.rules), Err(Reject::field(codes::FIELD_RULE, 13, 0)));
    market.price += 1;
    no::check_class_add(&market, &p.rules).unwrap();
    add(&mut o, &market).unwrap();
    assert_eq!(class_of(&o, &id, 1).pay_asset, p.currency_asset);
}

#[test]
fn nft_works_cancel_needs_another_wallet_of_the_same_actor() {
    use chain_tx::content_ops::{check_power_cancel, slot, PowerCancel, HOLDER_PATH};
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let mut p = held_params();
        let (s, id) = with_units(&p);
        let mut o = Overlay::new(&s);
        let body =
            PowerCancel { object_kind: 1, object_id: id, slot: slot::CLASS_CLOSE, index: 1, creator: HOLDER_PATH };
        assert!(check_power_cancel(&body, &p.rules).is_err());
        p.rules.version = version;
        check_power_cancel(&body, &p.rules).unwrap();
        let close = Value::Struct(vec![Value::b32(&id), Value::Uint(1)]);
        run(&mut o, by(P, ADDR), &p, |s, c| works::run(s, c, CLASS_CLOSE, &close)).unwrap();
        let cancel = |o: &mut Run<'_>, who| run(o, who, &p, |s, c| content::power_cancel(s, c, &body));
        assert_eq!(code_of(cancel(&mut o, by(P, ADDR))), codes::CANCEL_SAME_WALLET);
        assert_eq!(code_of(cancel(&mut o, by(Q, QW))), codes::NOT_AUTHORIZED_FOR_OBJECT);
        cancel(&mut o, by(P, BOB)).unwrap();
        assert_eq!(class_of(&o, &id, 1).closes_ms, 0);
        assert_eq!(code_of(cancel(&mut o, by(P, BOB))), codes::ACT_NOT_PENDING);
    }
}

#[test]
fn nft_works_claim_preserves_supply_age_ownership_and_serials() {
    use chain_tx::nft_works::INDIVIDUATE;
    let mut p = params();
    let id = work_id();
    let class = ClassAdd { numbering: no::numbering::ON_CLAIM, ..class_body(id, false, 10) };
    assert!(no::check_class_add(&class, &p.rules).is_err());
    p.rules.version = 19;
    p.rules.ops.push((INDIVIDUATE, 1));
    no::check_class_add(&class, &p.rules).unwrap();
    let s = world();
    let mut o = Overlay::new(&s);
    wc(&mut o, by(P, ADDR), &p, work_body()).unwrap();
    run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &class)).unwrap();
    ca(&mut o, by(P, ADDR), &p, accept_body(id, 1)).unwrap();
    run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 1, vec![entry(ADDR, 2)]))).unwrap();
    let claim = |o: &mut Run<'_>, who| {
        run(o, who, &p, |s, c| works::run(s, c, INDIVIDUATE, &Value::Struct(vec![Value::b32(&id), Value::Uint(1)])))
    };
    let owned = |o: &Run<'_>, a| typed::get::<Owned, _>(o, &keys::owned(Owned::WORK, &id, &w(&a))).unwrap().quantity;
    let unit = |o: &Run<'_>, serial| typed::get::<Unit, _>(o, &keys::unit(&id, 1, serial)).unwrap();
    assert_eq!(code_of(claim(&mut o, by(Q, QW))), codes::INSUFFICIENT_HOLDING);
    let mut h = holding(&o, &id, 1, &ADDR);
    h.locked = 1;
    h.avg_basis = 45;
    h.avg_acquired_ms = BLOCK.time_ms - 1;
    typed::put(&mut o, &keys::holding(&id, 1, &w(&ADDR)), &h).unwrap();
    claim(&mut o, by(P, ADDR)).unwrap();
    let u = unit(&o, 1);
    assert_eq!((u.acquired_ms, u.basis, u.flags, u.content_version), (h.avg_acquired_ms, 45, Unit::PRIMARY_PENDING, 1));
    assert_eq!((owned(&o, ADDR), holding(&o, &id, 1, &ADDR).quantity), (2, 1));
    assert_eq!(code_of(claim(&mut o, by(P, ADDR))), codes::INSUFFICIENT_HOLDING);
    run(&mut o, zero(ADDR), &p, |s, c| transfer(s, c, &send(id, 1, 1, 1, QW))).unwrap();
    assert_eq!((owned(&o, ADDR), owned(&o, QW)), (1, 1));
    assert_eq!(holding(&o, &id, 1, &QW).quantity, 0);
    run(&mut o, zero(QW), &p, |s, c| burn(s, c, &burn_body(id, 1, 1, 1))).unwrap();
    assert_eq!(owned(&o, QW), 0);
    let mut h = holding(&o, &id, 1, &ADDR);
    h.locked = 0;
    typed::put(&mut o, &keys::holding(&id, 1, &w(&ADDR)), &h).unwrap();
    claim(&mut o, by(P, ADDR)).unwrap();
    assert_eq!(unit(&o, 2).holder, w(&ADDR));
    assert_eq!((class_of(&o, &id, 1).minted, class_of(&o, &id, 1).burned), (2, 1));
    assert_eq!(holding(&o, &id, 1, &ADDR).quantity, 0);
}

#[test]
fn nft_works_seed_requires_finality_preserves_facts_and_consumes_round_once() {
    use chain_tx::nft_works::{SCRIPT_SET, SEED_FINALIZE, SEED_TERMS_SET};
    use Value::{List, Struct, Uint};
    let id = work_id();
    let network = [0x77; 32];
    let class = ClassAdd { variation: 2, numbering: 3, ..class_body(id, true, 5) };
    for late in [false, true] {
        let mut p = held_params();
        assert!(no::check_class_add(&class, &p.rules).is_err());
        p.rules.version = 19;
        p.rules.ops.extend([(SEED_TERMS_SET, 1), (SEED_FINALIZE, 1)]);
        no::check_class_add(&class, &p.rules).unwrap();
        let s = world();
        let mut o = Overlay::new(&s);
        wc(&mut o, by(P, ADDR), &p, work_body()).unwrap();
        let send = |o: &mut Run<'_>, code, body: &Value, block: &Block| {
            run(o, by(P, ADDR), &p, |s, c| works::run(s, &Cx { block, ..*c }, code, body))
        };
        let script = Struct(vec![
            Value::b32(&id),
            Uint(2),
            Value::b32(&MANIFEST),
            Value::b32(&ROOT),
            Value::b32(&P),
            List(vec![]),
        ]);
        send(&mut o, SCRIPT_SET, &script, &BLOCK).unwrap();
        let terms = Struct(vec![
            Value::b32(&id),
            Uint(1),
            Uint(1),
            Value::b32(&network),
            Uint(24),
            Value::b32(&ZERO32),
            Uint(1),
            Value::b32(&id),
        ]);
        assert_eq!(code_of(send(&mut o, SEED_TERMS_SET, &terms, &BLOCK)), 0x345b);
        let input = |o: &mut Run<'_>, family: u16, parts: &[&[u8]], payload: &[u8]| {
            let k = [&family.to_be_bytes()[..], &parts.concat()].concat();
            o.set(&k, [&family.to_be_bytes()[..], &[0, 1], payload].concat()).unwrap();
        };
        let schedule = |o: &mut Run<'_>, accept| {
            input(
                o,
                0xe109,
                &[&[1], &network],
                &[
                    &[accept][..],
                    &BLOCK.time_ms.to_be_bytes(),
                    &60000u64.to_be_bytes(),
                    &1u64.to_be_bytes(),
                    &60000u64.to_be_bytes(),
                ]
                .concat(),
            )
        };
        schedule(&mut o, 1);
        send(&mut o, SEED_TERMS_SET, &terms, &BLOCK).unwrap();
        run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &class)).unwrap();
        assert_eq!(code_of(send(&mut o, SEED_TERMS_SET, &terms, &BLOCK)), 0x3456);
        ca(&mut o, by(P, ADDR), &p, accept_body(id, 1)).unwrap();
        let issue =
            |o: &mut Run<'_>, to| run(o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 1, vec![entry(to, 2)])));
        assert_eq!(code_of(issue(&mut o, QW)), codes::CLASS_RULE);
        assert_eq!(code_of(issue(&mut o, BOB)), codes::CLASS_RULE);
        issue(&mut o, ADDR).unwrap();
        schedule(&mut o, 0);
        assert_eq!(code_of(issue(&mut o, ADDR)), 0x345b);
        let unit = |o: &Run<'_>, n| typed::get::<Unit, _>(o, &keys::unit(&id, 1, n)).unwrap();
        assert_eq!(unit(&o, 1).seed_state, 1);
        let wb = crate::handlers::market::work_bind(&id, &work_of(&o, &id));
        let bind = |o: &Run<'_>| crate::handlers::market::unit_bind(&wb, 1, 1, &unit(o, 1));
        let initial = bind(&o);
        let finish = |o: &mut Run<'_>, block: &Block| {
            send(o, SEED_FINALIZE, &Struct(vec![Value::b32(&id), Uint(1), List(vec![Uint(1), Uint(2)])]), block)
        };
        assert_eq!(code_of(finish(&mut o, &BLOCK)), 0x345c);
        let later = Block { height: BLOCK.height + 2, time_ms: BLOCK.time_ms + 120000 };
        let f = BLOCK.time_ms + 60_000 - u64::from(p.slot_ms) + u64::from(late);
        input(&mut o, 0xe109, &[&[2], &BLOCK.height.to_be_bytes()], &f.to_be_bytes());
        let (r, source) = if late {
            finish(&mut o, &later).unwrap();
            assert_eq!(unit(&o, 1).seed_state, 1);
            input(&mut o, 0xe109, &[&[2], &later.height.to_be_bytes()], &(later.time_ms + 1).to_be_bytes());
            (4u64, 3u8)
        } else {
            (2u64, 2u8)
        };
        let final_block = Block { height: later.height + 5, time_ms: later.time_ms + 120000 };
        input(&mut o, 0xe109, &[&[3], &network, &r.to_be_bytes()], &[source]);
        assert_eq!(code_of(finish(&mut o, &final_block)), 0x345c);
        let seed_key = [&[0xe1, 4][..], &id, &[1], &1u64.to_be_bytes()].concat();
        let row = o.get(&seed_key).unwrap().unwrap();
        assert_eq!(&row[61..69], &BLOCK.height.to_be_bytes());
        assert_eq!(&row[134..150], &0u128.to_be_bytes());
        for i in 1..=2u64 {
            let id = ids::derived_id(&ids::derived_id(&id, 1, 0x1710), i, 0x1711);
            input(&mut o, 0xe109, &[&[4], &network, &r.to_be_bytes(), b"NFT_SEED", &id], &[i as u8; 32]);
            finish(&mut o, &final_block).unwrap();
            assert_eq!(unit(&o, i).seed_state, source);
        }
        assert_ne!(unit(&o, 1).seed, unit(&o, 2).seed);
        assert_eq!(bind(&o), initial);
        assert_eq!(code_of(finish(&mut o, &final_block)), codes::NO_CHANGE);
        let counts = [&[0xe1, 9, 5][..], &network, &r.to_be_bytes()].concat();
        assert!(!records::exists(&o, &counts).unwrap());
    }
}
