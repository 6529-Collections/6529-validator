//! Each test opens with a fully specified synthetic class, before signatures.
use super::*;
use chain_exec::{
    handlers::market,
    typed::{Group, GroupDef},
};
use chain_tx::wave_ops::{group, Member};

fn claim(c: u8, who: u8, serial: u64, a: Value) -> Value {
    S(vec![b(W), N(c.into()), b(person(who)), N(serial.into()), a])
}
fn earned(x: &mut Run, c: u8, kind: u8, numbering: u8) {
    let mut a = work_row(x);
    a.class_count = c;
    typed::put(&mut x.s, &keys::work(&W), &a).unwrap();
    let cl = NftClass {
        supply_rule: 7,
        numbering,
        binding: no::binding::IDENTITY,
        role: no::role::OTHER,
        ..Default::default()
    };
    typed::put(&mut x.s, &keys::nft_class(&W, c), &cl).unwrap();
    let mut l = ClassLife { earn_kind: kind, term_on_state: 255, ..Default::default() };
    match kind {
        1 => {
            l.earn_ref = [13; 32];
            l.earn_arg = 1;
            let group = Group { version: 2, controller: person(1), active_from: T - 10, visibility: 1, origin: 1 };
            typed::put(&mut x.s, &keys::group(&l.earn_ref), &group).unwrap();
            for (version, who) in [(1, 2), (2, 3)] {
                let d = GroupDef {
                    predicate_mode: group::LIST_ONLY,
                    includes: vec![Member { kind: group::PRINCIPAL, value: person(who) }],
                    activation_height: version.into(),
                    ..Default::default()
                };
                typed::put(&mut x.s, &keys::group_def(&l.earn_ref, version), &d).unwrap();
            }
        }
        2 => l.earn_party = 1,
        3 => {
            l.earn_class = 1;
            l.earn_state = 1;
        }
        _ => unreachable!(),
    }
    save(&mut x.s, &class_life(&W, c), &l).unwrap();
}

#[test]
fn group_claim_pins_the_original_membership_and_issues_without_receipt_or_payment() {
    let mut x = base(Work::OPEN, vec![]);
    earned(&mut x, 1, 1, 2);
    let before = x.principal_cash(2);
    x.attempt(3, 0x1808, claim(1, 2, 0, empty()), 0x1004);
    x.attempt(3, 0x1808, claim(1, 3, 0, empty()), 0x380e);
    x.attempt(2, 0x1808, claim(1, 2, 1, empty()), 0x380e);
    x.attempt(2, 0x1808, claim(1, 2, 0, approval([1; 32])), 0x3803);
    let tx = x.pay(2, 0x1808, claim(1, 2, 0, empty()));
    assert_eq!(x.principal_cash(2), before);
    assert_eq!((class_row(&x).minted, class_row(&x).pending_qty), (1, 0));
    let mark = load::<EarnedMark>(&x.s, &earned_mark(&W, 1, &person(2))).unwrap().unwrap();
    assert_eq!(mark.serial, 1);
    let u = typed::get::<Unit, _>(&x.s, &keys::unit(&W, 1, 1)).unwrap();
    assert_eq!((u.status, u.holder, u.mint_ref, u.basis), (Unit::HELD, addr(2), [13; 32], 0));
    assert_eq!(x.holding(W, 2).quantity, 1);
    let expected = chain_exec::handlers::nft::event_root(&ZERO32, 87, T, &tx, &person(2), &[13; 32], 1, 0);
    assert_eq!(work_row(&x).provenance_root, expected);
    x.attempt(2, 0x1808, claim(1, 2, 0, empty()), 0x380f);
    assert_eq!(class_row(&x).minted, 1);
}

#[test]
fn pooled_award_is_permanent_and_has_no_serial() {
    let mut x = base(Work::OPEN, vec![]);
    earned(&mut x, 1, 1, no::numbering::NONE);
    x.pay(2, 0x1808, claim(1, 2, 0, empty()));
    x.attempt(2, 0x1808, claim(1, 2, 0, empty()), 0x380f);
    let mark = load::<EarnedMark>(&x.s, &earned_mark(&W, 1, &person(2))).unwrap().unwrap();
    assert_eq!(mark.serial, 0);
    assert!(!records::exists(&x.s, &keys::unit(&W, 1, 1)).unwrap());
    assert_eq!(x.holding(W, 2).quantity, 1);
    assert_eq!(load::<ClassLife>(&x.s, &class_life(&W, 1)).unwrap().unwrap().live_open, 1);
}

#[test]
fn a_failed_attested_claim_does_not_spend_its_ballot() {
    let mut x = voting(true);
    earned(&mut x, 2, 2, 2);
    let make = |who, id| claim(2, who, 0, approval(id));
    let act = act_hash(&W, 0x1808, 1, 0, &make(4, [1; 32]), 5).unwrap();
    let id = open(&mut x, act, 1);
    x.pay(2, 0x1803, vote(id, 1, 0, &[1, 2]));
    x.attempt(3, 0x1808, make(3, id), 0x3805);
    assert_eq!(result(&x, id).used_ms, 0);
    x.pay(4, 0x1808, make(4, id));
    assert_eq!(result(&x, id).used_ms, T);
    let id2 = open(&mut x, act, 1);
    x.pay(2, 0x1803, vote(id2, 1, 0, &[1, 2]));
    x.attempt(4, 0x1808, make(4, id2), 0x3804);
    assert_eq!(result(&x, id2).used_ms, 0);
    let u = typed::get::<Unit, _>(&x.s, &keys::unit(&W, 2, 1)).unwrap();
    assert_eq!((u.status, u.holder), (Unit::HELD, addr(4)));
    assert_eq!(load::<EarnedMark>(&x.s, &earned_mark(&W, 2, &person(4))).unwrap().unwrap().serial, 1);
}

#[test]
fn a_checked_in_source_belongs_to_the_holder_at_entry_not_a_later_buyer() {
    let mut x = base(Work::OPEN, vec![]);
    issued(&mut x, 2, 2, ClassLife { seats: 2, live_open: 2, term_on_state: 255, ..Default::default() });
    earned(&mut x, 2, 3, 2);
    let mut a = work_row(&x);
    a.state_root = [55; 32];
    typed::put(&mut x.s, &keys::work(&W), &a).unwrap();
    let machine = Machine {
        scope: 2,
        work_state: 255,
        machine_hash: [22; 32],
        states: vec![Default::default(), Default::default()],
        transitions: vec![Transition { from: 0, to: 1, trigger: 3, ..Default::default() }],
        maker: person(1),
    };
    save(&mut x.s, &keys::nft_machine(&W), &machine).unwrap();
    let terms = MachineTerms {
        from_masks: vec![1],
        while_masks: vec![0],
        edge_flags: vec![0],
        content_state: 255,
        ..Default::default()
    };
    save(&mut x.s, &machine_terms(&W), &terms).unwrap();
    for (q, acquired) in [(1, T - 15), (2, T - 14)] {
        let u = Unit {
            status: Unit::HELD,
            holder: addr(2),
            state_index: 1,
            acquired_ms: acquired,
            holder_count: 1,
            ..Default::default()
        };
        typed::put(&mut x.s, &keys::unit(&W, 1, q), &u).unwrap();
        save(&mut x.s, &unit_term(&W, 1, q), &UnitTerm { since_ms: T - 15, content_state: 255, ..Default::default() })
            .unwrap();
    }
    x.attempt(3, 0x1808, claim(2, 3, 1, empty()), 0x1004);
    x.attempt(2, 0x1808, claim(2, 2, 2, empty()), 0x380e);
    x.pay(2, 0x1808, claim(2, 2, 1, empty()));
    let source = market::unit_id(&W, 1, 1);
    let u = typed::get::<Unit, _>(&x.s, &keys::unit(&W, 2, 1)).unwrap();
    assert_eq!((u.mint_ref, u.holder), (source, addr(2)));
    assert_eq!(load::<EarnedMark>(&x.s, &earned_mark(&W, 2, &source)).unwrap().unwrap().serial, 1);
    x.attempt(2, 0x1808, claim(2, 2, 1, empty()), 0x380f);
}
