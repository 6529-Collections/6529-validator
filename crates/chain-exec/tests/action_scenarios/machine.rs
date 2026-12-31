//! A signed declaration and a separate opened work seeded with that
//! declaration's exact records. All later transitions run as transactions.
use super::{nft_builders as builders, *};
use chain_exec::{
    handlers::beyond::{
        authority::{self as auth, Party, WorkTerms},
        machine as machine_api,
        roles::{self as life, records as rec},
    },
    typed::{Covenant, Power, Unit},
};
use chain_tx::beyond::authority::empty;
#[path = "machine/calendar.rs"]
pub(super) mod calendar;
#[path = "machine/schedules.rs"]
mod schedules;

const STATES: u32 = 1 << 10;
const TAKING: u32 = 1 << 13;
const ANY: u8 = 255;

fn draft(features: u32) -> Run {
    let mut x = Run::new();
    let a = Work {
        maker: person(1),
        controller: person(2),
        creators: vec![person(1)],
        birth_currency: x.cur(),
        status: Work::DRAFT,
        born_ms: T - 1_000,
        expires_ms: T + DAY,
        mutability: 1,
        ..Default::default()
    };
    typed::put(&mut x.s, &keys::work(&W), &a).unwrap();
    let powers = vec![Power { power: 6, holder: 4, rule: 1, ..Default::default() }];
    typed::put(&mut x.s, &keys::covenant(&W), &Covenant { delay_days: 1, powers }).unwrap();
    let parties = vec![
        Party { kind: 1, reference: person(3), ..Default::default() },
        Party { kind: 7, reference: chain_tx::hash::uint_word(4), ..Default::default() },
    ];
    auth::put_terms(&mut x.s, &W, &WorkTerms { profile: 8, features, parties }).unwrap();
    x
}
fn work(x: &Run) -> Work {
    typed::get(&x.s, &keys::work(&W)).unwrap()
}
fn terms(x: &Run) -> rec::MachineTerms {
    rec::load(&x.s, &rec::machine_terms(&W)).unwrap().unwrap()
}
fn table(x: &Run) -> rec::Machine {
    rec::load(&x.s, &keys::nft_machine(&W)).unwrap().unwrap()
}
fn unit(x: &Run, q: u64) -> Unit {
    typed::get(&x.s, &keys::unit(&W, 1, q)).unwrap()
}
fn term(x: &Run, q: u64) -> rec::UnitTerm {
    rec::load(&x.s, &rec::unit_term(&W, 1, q)).unwrap().unwrap()
}

fn array<T: Copy + Into<u128>>(numbers: &[T]) -> Value {
    L(numbers.iter().copied().map(|n| N(n.into())).collect())
}
fn record(value: &mut Value) -> &mut Vec<Value> {
    match value {
        S(v) | L(v) => v,
        _ => panic!("expected a list or structure"),
    }
}
fn declaration(ws: u8, flags: &[u8], entries: &[(u8, u8, u8, u64)]) -> Value {
    let scope = if ws == 0 {
        2
    } else if usize::from(ws) == flags.len() {
        1
    } else {
        3
    };
    let states = flags.iter().map(|&f| S(vec![z(), z(), N(f.into())])).collect();
    let mut sources = Vec::new();
    let mut transitions = Vec::new();
    for &(from, to, trigger, arg) in entries {
        transitions.push(S(vec![N(from.into()), N(to.into()), N(trigger.into()), N(arg.into()), z()]));
        sources.push(N(1u128 << from));
    }
    let zeroes = L(vec![N(0); entries.len()]);
    S(vec![b(W), N(scope), L(states), L(transitions), N(ws.into()), L(sources), zeroes.clone(), L(vec![]), zeroes])
}
fn put(x: &mut Run, who: u8, body: Value, want: u16) {
    x.request(who, person(who), (0x1432, 2), body, want);
}
fn fire(edge: u8, expect: u8, since: &[u64], units: &[u64]) -> Value {
    S(vec![
        b(W),
        N(u128::from(!units.is_empty())),
        N(0),
        N(edge.into()),
        N(0),
        N(expect.into()),
        array(since),
        array(units),
        empty(),
    ])
}
fn run(x: &mut Run, who: u8, body: Value, want: u16) {
    x.request(who, person(who), (0x1431, 2), body, want);
}
fn settled(x: &mut Run, q: u64, want: u16) {
    x.attempt(4, 0x1809, S(vec![b(W), N(u128::from(q != 0)), N(q.into())]), want);
}

fn initial(body: Value, units: &[(u8, u8, u16)]) -> Run {
    let mut d = draft(STATES | TAKING);
    put(&mut d, 1, body, 0);
    opened(&d, units)
}
fn opened(d: &Run, units: &[(u8, u8, u16)]) -> Run {
    // The opened fixture has its own account balances and nonces.
    let mut x = draft(auth::terms(&d.s, &W).unwrap().features);
    if let Some(fields) = rec::load::<rec::WorkFields>(&d.s, &rec::work_fields(&W)).unwrap() {
        rec::save(&mut x.s, &rec::work_fields(&W), &fields).unwrap();
    }
    let mut a = work(d);
    a.status = Work::OPEN;
    a.class_count = 1;
    typed::put(&mut x.s, &keys::work(&W), &a).unwrap();
    rec::save(&mut x.s, &keys::nft_machine(&W), &table(d)).unwrap();
    let t = terms(d);
    rec::save(&mut x.s, &rec::machine_terms(&W), &t).unwrap();
    for (i, &(owner, status, flags)) in units.iter().enumerate() {
        let q = i as u64 + 1;
        let holder = if owner == 0 { ZERO32 } else { addr(owner) };
        let u =
            Unit { holder, status, flags, acquired_ms: T + i as u64, state_index: t.work_states, ..Default::default() };
        typed::put(&mut x.s, &keys::unit(&W, 1, q), &u).unwrap();
        let ut = rec::UnitTerm { since_ms: T + i as u64, content_state: 255, ..Default::default() };
        rec::save(&mut x.s, &rec::unit_term(&W, 1, q), &ut).unwrap();
    }
    x.now = T + 10;
    x
}

#[test]
fn declaration_checks_features_replaces_only_in_draft_and_classifies_blockers() {
    let holder = declaration(0, &[0, 1], &[(0, 1, 3, 0), (1, 0, 3, 0)]);
    let mut x = draft(0);
    put(&mut x, 1, holder.clone(), 0x3801);
    let mut x = draft(STATES);
    put(&mut x, 2, holder.clone(), 0x1004);
    put(&mut x, 1, declaration(0, &[0, 1], &[(0, 1, 7, 3)]), 0x3802);
    put(&mut x, 1, declaration(0, &[0, 1], &[(0, 1, 13, 0)]), 0x3453);
    put(&mut x, 1, holder.clone(), 0);
    let t = terms(&x);
    assert_eq!((t.self_block_mask, t.blockable, t.freezing.len()), (2, 0, 1));
    assert_eq!((t.freezing[0].firer_kind, t.freezing[0].out_kind), (3, 1));
    let first = table(&x).machine_hash;
    let party = declaration(0, &[0, 1], &[(0, 1, 7, 1), (1, 0, 3, 0)]);
    put(&mut x, 1, party.clone(), 0x3801);
    assert_eq!(table(&x).machine_hash, first);
    put(&mut x, 1, declaration(2, &[0, 0], &[(0, 1, 8, 0)]), 0);
    assert_ne!(table(&x).machine_hash, first);
    assert_eq!(machine_api::work_masks(&x.s, &W).unwrap(), (3, 2));
    x.now = T + DAY;
    put(&mut x, 1, holder.clone(), 0x3424);
    let mut x = initial(party, &[(1, Unit::HELD, 0)]);
    assert_eq!((terms(&x).self_block_mask, terms(&x).blockable), (0, 1));
    put(&mut x, 1, holder, 0x3410);
}

#[test]
fn earliest_due_then_edge_order_and_explicit_settlement() {
    let body = declaration(4, &[0, 0, 0, 32], &[(0, 1, 10, 20), (0, 2, 11, T + 20), (1, 2, 10, 5), (2, 3, 8, 0)]);
    let mut x = initial(body, &[]);
    run(&mut x, 1, fire(0, ANY, &[], &[]), 0x3453);
    assert_eq!(machine_api::work_state_at(&x.s, &W, T + 19).unwrap(), (0, T));
    assert_eq!(machine_api::work_state_at(&x.s, &W, T + 20).unwrap(), (1, T + 20));
    assert_eq!(machine_api::work_state_at(&x.s, &W, T + 28).unwrap(), (2, T + 25));
    settled(&mut x, 0, 0x3454);
    x.now = T + 28;
    let root = machine_api::effective_root(&x.s, &W, x.now).unwrap();
    let stored = work(&x).state_root;
    settled(&mut x, 0, 0);
    assert_eq!(machine_api::effective_root(&x.s, &W, x.now).unwrap(), root);
    assert_ne!(work(&x).state_root, stored);
    assert_eq!((table(&x).work_state, terms(&x).work_since_ms), (2, T + 25));
    run(&mut x, 1, fire(3, 2, &[T + 28], &[]), 0x3454);
    run(&mut x, 2, fire(3, 2, &[T + 25], &[]), 0x1004);
    run(&mut x, 1, fire(3, 2, &[T + 25], &[]), 0);
    assert_eq!(machine_api::work_flags(&x.s, &W, x.now).unwrap(), 32);
    assert_ne!(machine_api::effective_root(&x.s, &W, x.now).unwrap(), root);
    run(&mut x, 1, fire(3, ANY, &[], &[]), 0x3454);
}

#[test]
fn partial_batch_preserves_skips_and_owner_firing_is_atomic() {
    let body = declaration(0, &[0, 0, 0], &[(0, 1, 2, 10), (0, 2, 3, 0), (1, 2, 3, 0)]);
    let mut x = initial(
        body,
        &[(1, Unit::HELD, 0), (1, Unit::HELD, 0), (0, Unit::PENDING, 0), (0, Unit::BURNED, 0), (2, Unit::HELD, 0)],
    );
    let before = work(&x).provenance_root;
    run(&mut x, 2, fire(0, 0, &[], &[1, 8]), 0x1002);
    run(&mut x, 1, fire(1, ANY, &[], &[1, 5]), 0x1004);
    run(&mut x, 1, fire(1, ANY, &[], &[1, 3]), 0x341a);
    assert_eq!(unit(&x, 1).state_index, 0);
    run(&mut x, 2, fire(0, 0, &[], &[1, 2, 3, 4, 5]), 0);
    assert_eq!(unit(&x, 1).state_index, 1);
    assert_eq!(term(&x, 1).since_ms, T + 10);
    for q in 2..=5 {
        assert_eq!(unit(&x, q).state_index, 0);
        assert_eq!(unit(&x, q).history_root, ZERO32);
    }
    assert_ne!(work(&x).provenance_root, before);
    run(&mut x, 1, fire(0, 0, &[], &[2, 3]), 0x3455);
    run(&mut x, 1, fire(0, 0, &[], &[4]), 0x341a);
    run(&mut x, 1, fire(1, 0, &[], &[1, 2]), 0x3454);
    assert_eq!(unit(&x, 2).state_index, 0);
    run(&mut x, 1, fire(2, 1, &[T + 10], &[1]), 0);
    assert_eq!(unit(&x, 1).state_index, 2);
}

#[test]
fn full_batch_commits_to_every_skipped_serial_in_order() {
    use chain_exec::handlers::nft::event_root;
    use chain_tx::hash::keccak256;
    let mut subjects = [(1, Unit::HELD, 0); 16];
    subjects[1] = (0, Unit::BURNED, 0);
    subjects[2] = (0, 5, 0); // In a vault.
    subjects[4] = (0, Unit::PENDING, 0);
    let body = declaration(0, &[0, 0, 0], &[(0, 1, 3, 0), (0, 2, 2, 9)]);
    let mut x = initial(body, &subjects);
    x.now = T + 20;
    let serials: Vec<_> = (1..=16).collect();
    let mut since: Vec<_> = (T..T + 16).collect();
    since[3] -= 1;
    let before = work(&x).provenance_root;
    let sender = person(3);
    let id = x.request(3, sender, (0x1431, 2), fire(1, 0, &since, &serials), 0);
    // Custody, entry time, then the holder test find these out of order.
    // The final four were held for less than nine milliseconds.
    let skipped = [2u64, 3, 4, 5, 13, 14, 15, 16];
    let bytes: Vec<_> = 8u32.to_be_bytes().into_iter().chain(skipped.into_iter().flat_map(u64::to_be_bytes)).collect();
    let event = event_root(&before, 89, x.now, &id, &sender, &keccak256(&bytes), 256 + 8, 0);
    assert_eq!(work(&x).provenance_root, event);
    let fired = event_root(&ZERO32, 35, x.now, &id, &sender, &ZERO32, 2, 1);
    for q in serials {
        let expected = if skipped.contains(&q) { (0, ZERO32, T + q - 1) } else { (2, fired, x.now) };
        let u = unit(&x, q);
        assert_eq!((u.state_index, u.history_root, term(&x, q).since_ms), expected);
    }
}

#[test]
fn owner_only_reversible_reports_and_nontransferable_exits() {
    // Only the holder's own report can pass through the lien. Its exit
    // remains unavailable while the encumbrance itself stands.
    let body = declaration(0, &[0, 1, 1], &[(0, 1, 3, 0), (0, 2, 3, 0), (1, 0, 3, 0), (2, 0, 8, 0)]);
    let mut x = initial(body, &[(1, Unit::HELD, 8), (1, Unit::HELD, 8), (1, Unit::HELD, 0)]);
    assert_eq!(terms(&x).self_block_mask, 2);
    run(&mut x, 1, fire(1, 0, &[], &[2]), 0x341a);
    run(&mut x, 1, fire(0, 0, &[], &[1, 3]), 0);
    assert!(machine_api::lien_exempt(&x.s, &W, 1, 1, x.now).unwrap());
    assert_eq!(life::flags_of(&x.s, &W, 1, 1, x.now).unwrap(), 1);
    assert_eq!(life::flags_of_lien(&x.s, &W, 1, 1, x.now).unwrap(), 0);
    run(&mut x, 1, fire(2, 1, &[], &[1, 3]), 0x341a);
    run(&mut x, 1, fire(2, 1, &[], &[3]), 0);
    assert_eq!((unit(&x, 1).state_index, unit(&x, 3).state_index), (1, 0));
    // A clock that can leave the report in an unrelated block or an
    // apparent exit that leads straight back to a block defeats the mask.
    for body in [
        declaration(0, &[0, 1, 0], &[(0, 1, 3, 0), (1, 0, 3, 0), (1, 2, 10, 50)]),
        declaration(0, &[0, 1, 0, 2], &[(0, 1, 3, 0), (1, 2, 3, 0), (2, 3, 11, T + 50)]),
        declaration(0, &[0, 1], &[(0, 1, 3, 0), (0, 1, 4, 0), (1, 0, 3, 0)]),
    ] {
        let mut x = initial(body, &[(1, Unit::HELD, 8)]);
        assert_eq!(terms(&x).self_block_mask, 0);
        run(&mut x, 1, fire(0, 0, &[], &[1]), 0x341a);
    }
}

#[test]
fn while_mask_uses_work_and_derive_changes_only_what_is_shown() {
    let mut body = declaration(2, &[0, 0, 0, 0, 4], &[(0, 1, 9, 0), (2, 3, 3, 0)]);
    record(&mut body)[6] = array(&[0u8, 2]);
    record(&mut body)[7] = L(vec![S(vec![N(1), N(2), N(4)])]);
    let mut x = initial(body, &[(1, Unit::HELD, 0)]);
    run(&mut x, 1, fire(1, 2, &[], &[2]), 0x1002);
    run(&mut x, 1, fire(1, 2, &[], &[1]), 0x3455);
    run(&mut x, 1, fire(0, 0, &[], &[]), 0x1004);
    run(&mut x, 2, fire(0, 0, &[], &[]), 0);
    assert_eq!(machine_api::unit_state_at(&x.s, &W, 1, 1, x.now).unwrap(), (2, T));
    assert_eq!(machine_api::unit_shows(&x.s, &W, 1, 1, x.now).unwrap(), 4);
    assert_eq!(machine_api::unit_flags(&x.s, &W, 1, 1, x.now).unwrap(), 4);
    assert_eq!(terms(&x).reach_facts, 2);
    run(&mut x, 1, fire(1, 4, &[], &[1]), 0x3454);
    run(&mut x, 1, fire(1, 2, &[T], &[1]), 0);
    assert_eq!(machine_api::unit_shows(&x.s, &W, 1, 1, x.now).unwrap(), 3);
}

#[test]
fn party_can_recall_pending_units_and_signed_transactions_cannot_use_engine_authority() {
    let body = declaration(0, &[0, 0, 0], &[(0, 1, 7, 1), (1, 2, 7, 2)]);
    let mut x = initial(body, &[(0, Unit::PENDING, 0), (0, 5, 0), (1, Unit::HELD, 8)]);
    assert_eq!(machine_api::refund_edge(&x.s, &W, 1, 4).unwrap(), 2);
    assert!(machine_api::refund_edge(&x.s, &W, 1, 5).is_err());
    assert!(machine_api::refund_edge(&x.s, &W, 0, 4).is_err());
    run(&mut x, 1, fire(0, 0, &[], &[1, 2, 3]), 0x1004);
    run(&mut x, 3, fire(0, 0, &[], &[1, 2, 3]), 0);
    for q in 1..=3 {
        assert_eq!(unit(&x, q).state_index, 1);
    }
    run(&mut x, 3, fire(1, 1, &[], &[3]), 0x3803);
    assert_eq!(unit(&x, 3).state_index, 1);
}

#[test]
fn use_and_multisource_filters_do_not_leak_between_serials() {
    let mut body = declaration(0, &[0, 0, 0], &[(0, 1, 7, 1), (0, 2, 7, 1)]);
    record(&mut body)[5] = array(&[1u8, 3]);
    record(&mut body)[8] = array(&[0u8, 1]);
    let mut x = initial(body, &[(1, Unit::HELD, 0), (0, Unit::PENDING, 0), (2, Unit::HELD, 0)]);
    run(&mut x, 3, fire(0, 0, &[], &[1]), 0);
    run(&mut x, 3, fire(1, ANY, &[], &[2]), 0x3807);
    run(&mut x, 3, fire(1, ANY, &[T + 10, T + 1, T + 2], &[1, 2, 3]), 0);
    assert_eq!((unit(&x, 1).state_index, unit(&x, 2).state_index, unit(&x, 3).state_index), (2, 0, 2));
}

#[test]
fn number_of_units_controls_reservation_and_versions_remain_disjoint() {
    let x = draft(STATES);
    let r = &x.p.rules;
    let extra = |q: &[u64]| chain_tx::beyond::machine::admission_extra(0x1431, &fire(0, ANY, &[], q), r).unwrap();
    assert!(extra(&[1, 2]) > extra(&[1]));
    assert_eq!(15_700 + extra(&(1..=16).collect::<Vec<_>>()), 803_700);
    for code in [0x1432, 0x1431] {
        assert!(r.accepts_op(code, 2));
        assert!(!chain_tx::Rules::v1(actions::NET).accepts_op(code, 2));
    }
}

fn field_spec(scope: u8, kind: u8, name: u8) -> Value {
    use Value::Int as I;
    let counter = kind == 1;
    S(vec![
        N(scope.into()),
        N(kind.into()),
        N(1),
        I(0),
        I(i128::from(u64::MAX)),
        I(0),
        N(0),
        N(0),
        N(0),
        N(1),
        N(0),
        N(0),
        N(u128::from(counter)),
        I(if counter { 5 } else { 0 }),
        I(0),
        I(0),
        I(0),
        b([name; 32]),
    ])
}
fn field(index: u8, value: u64, expect: u64) -> Value {
    let q = u128::from(index == 1);
    S(vec![b(W), N(index.into()), N(q), N(q), N(1), Value::Int(value.into()), z(), N(expect.into()), empty()])
}
#[test]
fn fields_freeze_prior_due_time_and_each_mark_applies_only_to_its_subject() {
    let mut d = draft(STATES | TAKING | 1 << 11);
    let fields = S(vec![b(W), L(vec![field_spec(1, 4, 1), field_spec(2, 1, 2)])]);
    d.pay(1, 0x1804, fields.clone());
    assert_eq!(machine_api::reading_ru(&d.s, &W, 0).unwrap(), 5_000);
    assert_eq!(machine_api::reading_units_ru(&d.s, &W, 2).unwrap(), 6_000);
    let mut body = declaration(2, &[0, 0, 0, 0], &[(0, 1, 15, 0), (2, 3, 13, 0)]);
    // Index zero is the deadline field. The counter belongs to each unit.
    record(&mut record(&mut record(&mut body)[3])[1])[4] = b(chain_tx::hash::uint_word(1));
    put(&mut d, 1, body, 0);
    d.attempt(1, 0x1804, fields, 0x3456);
    let mut x = opened(&d, &[(1, Unit::HELD, 0), (1, Unit::HELD, 0)]);
    assert_eq!(machine_api::reading_ru(&x.s, &W, 0).unwrap(), 6_000);
    assert_eq!(machine_api::reading_ru(&x.s, &W, 1).unwrap(), 7_000);
    assert_eq!(machine_api::reading_units_ru(&x.s, &W, 2).unwrap(), 9_000);
    assert_eq!(machine_api::reading_units_ru(&x.s, &W, 16).unwrap(), 37_000);
    assert_eq!(machine_api::reading_units_ru(&x.s, &W, u64::MAX).unwrap(), u64::MAX);
    assert_eq!(machine_api::work_state_at(&x.s, &W, x.now).unwrap(), (0, T));
    x.pay(3, 0x1805, field(0, T + 50, 0));
    assert_eq!(terms(&x).bind_count, 1);
    x.pay(3, 0x1805, field(1, 5, 0));
    assert_eq!(term(&x, 1).bind_count, 1);
    assert_eq!(machine_api::unit_state_at(&x.s, &W, 1, 1, x.now).unwrap(), (3, T + 10));
    assert_eq!(machine_api::unit_state_at(&x.s, &W, 1, 2, x.now).unwrap(), (2, T + 1));
    x.now = T + 20;
    x.pay(3, 0x1805, field(0, T + 70, 1));
    x.now = T + 60;
    assert_eq!(machine_api::work_state_at(&x.s, &W, x.now).unwrap(), (0, T));
    x.now = T + 80;
    x.pay(3, 0x1805, field(0, T + 9000, 2));
    assert_eq!((table(&x).work_state, terms(&x).work_since_ms), (1, T + 70));
    assert_eq!(terms(&x).bind_count, 3);
    settled(&mut x, 1, 0);
    assert_eq!((unit(&x, 1).state_index, term(&x, 1).since_ms), (3, T + 10));
}

#[test]
fn declared_content_is_fixed_at_freeze_even_if_the_work_moved_before_the_unit() {
    let mut d = draft(STATES | TAKING);
    let mut a = work(&d);
    a.mutability = 2;
    a.manifest_hash = [7; 32];
    a.content_root = [14; 32];
    typed::put(&mut d.s, &keys::work(&W), &a).unwrap();
    let mut body = declaration(2, &[0, 0, 0, 0, 0], &[(0, 1, 8, 0), (2, 3, 3, 0)]);
    put(&mut d, 1, body.clone(), 0x3453);
    record(&mut body)[2] = L((0..5).map(|i| S(vec![b([7 + i; 32]), b([14 + i; 32]), N(0)])).collect());
    record(&mut body)[7] = L(vec![S(vec![N(0), N(2), N(4)])]);
    put(&mut d, 1, body, 0);
    let mut x = opened(&d, &[(1, Unit::HELD, 0)]);
    let mut a = work(&x);
    a.next_mutability = 1;
    a.next_mutability_ms = T + 5;
    typed::put(&mut x.s, &keys::work(&W), &a).unwrap();
    run(&mut x, 1, fire(0, 0, &[], &[]), 0);
    assert_eq!((table(&x).work_state, terms(&x).content_state), (1, 0));
    run(&mut x, 1, fire(1, 2, &[], &[1]), 0);
    assert_eq!((unit(&x, 1).state_index, term(&x, 1).content_state), (3, 4));
}

#[test]
fn power_checks_every_holder_and_vacancy_ends_the_term() {
    let body = declaration(0, &[0, 8], &[(0, 1, 4, 0)]);
    let mut x = initial(body, &[(1, Unit::HELD, 0), (2, Unit::HELD, 0), (1, Unit::HELD, 8)]);
    run(&mut x, 1, fire(0, 0, &[], &[1, 2]), 0x1004);
    run(&mut x, 1, fire(0, 0, &[], &[1, 3]), 0x341a);
    assert_eq!(term(&x, 1).flags, 0);
    run(&mut x, 1, fire(0, 0, &[], &[1]), 0);
    assert_eq!(unit(&x, 1).state_index, 1);
    assert_eq!(term(&x, 1).flags & 1, 1);
    assert!(!life::unit_live(&x.s, &W, 1, 1, x.now).unwrap());
}

#[test]
fn not_before_and_clock_back_edges_are_exact_at_the_boundary() {
    let mut body = declaration(3, &[0, 0, 0], &[(0, 1, 11, T + 5), (1, 2, 1, T + 21), (2, 0, 9, 0)]);
    record(&mut record(&mut record(&mut body)[3])[2])[4] = b(chain_tx::hash::uint_word((T + 30).into()));
    let mut x = initial(body, &[]);
    run(&mut x, 1, fire(1, 1, &[T + 5], &[]), 0x3455);
    x.now = T + 21;
    run(&mut x, 1, fire(1, 1, &[T + 5], &[]), 0);
    x.now = T + 29;
    run(&mut x, 2, fire(2, 2, &[], &[]), 0x3455);
    x.now = T + 30;
    run(&mut x, 2, fire(2, 2, &[], &[]), 0);
    assert_eq!(machine_api::work_state_at(&x.s, &W, x.now).unwrap(), (1, T + 30));
}

#[test]
fn only_the_contracts_own_account_can_apply_the_engine_hook() {
    use chain_exec::{consensus::NoRosters, handlers::Cx, meter::Meter, Signer};
    let body = declaration(0, &[0, 0], &[(0, 1, 7, 2)]);
    let mut x = initial(body, &[(1, Unit::HELD, 0)]);
    // The account hook itself is not a user transaction. Exercise it
    // separately from the signed rejection of a human caller above.
    let h = TxHeader {
        principal: person(2),
        key_type: 1,
        key_id: addr(2),
        rule_version: x.p.rules.version,
        ..Default::default()
    };
    let cx = Cx {
        header: &h,
        tx_id: &[9; 32],
        signer: &Signer::Wallet { address: wallet(2).address() },
        block: &Block { height: x.height, time_ms: x.now },
        params: &x.p,
        tdh: &x.lists,
        rosters: &NoRosters,
        meter: &Meter::unlimited(),
        fee: None,
        entry_ordinal: &EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let id = ids::derived_id(&W, 4, 0x1b40);
    let first = x.s.roots();
    // A failed hook is optional, but exhausted work stops its caller.
    let short = Cx { meter: &Meter::new(15_700 + 13_000 - 1, 0, 0), ..cx };
    assert!(matches!(
        machine_api::fire_as(&mut x.s, &short, &W, 1, 1, 0, &id),
        Err(chain_exec::Fail::Rule(r)) if r.code == chain_tx::codes::WORK_EXHAUSTED
    ));
    assert!(short.meter.out_of_work());
    assert_eq!(x.s.roots(), first);
    for wrong in [ids::derived_id(&W, 3, 0x1b40), ids::derived_id(&W, 4, 0x1b41), ids::derived_id(&[1; 32], 4, 0x1b40)]
    {
        assert!(!machine_api::fire_as(&mut x.s, &cx, &W, 1, 1, 0, &wrong).unwrap());
        assert_eq!(x.s.roots(), first);
    }
    let exact = Cx { meter: &Meter::new(15_700 + 13_000, 0, 0), ..cx };
    assert!(machine_api::fire_as(&mut x.s, &exact, &W, 1, 1, 0, &id).unwrap());
    assert_eq!(exact.meter.op_work(), 15_700 + 5_000);
    let final_roots = x.s.roots();
    assert_ne!(first, final_roots);
    assert!(!machine_api::fire_as(&mut x.s, &cx, &W, 1, 1, 0, &id).unwrap());
    assert_eq!(x.s.roots(), final_roots);
    assert_eq!(unit(&x, 1).state_index, 1);
}

#[test]
fn terminal_states_and_the_holder_exit_mask_cover_every_lazy_branch() {
    let report = declaration(0, &[0, 1, 2], &[(0, 1, 3, 0), (1, 0, 3, 0), (1, 2, 10, 6), (2, 1, 3, 0)]);
    let mut x = initial(report, &[(1, Unit::HELD, 8)]);
    let t = terms(&x);
    assert_eq!(t.self_block_mask, 6);
    assert!(t.freezing.iter().all(|f| f.firer_kind == 3));
    run(&mut x, 1, fire(0, 0, &[], &[1]), 0);
    x.now += 6;
    assert_eq!(machine_api::unit_flags(&x.s, &W, 1, 1, x.now).unwrap(), 2);
    assert!(machine_api::lien_exempt(&x.s, &W, 1, 1, x.now).unwrap());
    let mut forced = declaration(2, &[0, 32, 0, 1, 2], &[(0, 1, 9, 0), (2, 3, 3, 0), (3, 2, 3, 0)]);
    record(&mut forced)[7] = L(vec![S(vec![N(1), N(3), N(4)])]);
    let x = initial(forced, &[]);
    let t = terms(&x);
    assert_eq!((t.terminal_mask, t.self_block_mask, t.reach_facts), (2, 0, 5));
    assert!(t.freezing.iter().any(|f| f.firer_kind == 7 && f.state == 1 && f.out_kind == 0));
}

fn on(w: B32, mut body: Value) -> Value {
    record(&mut body)[0] = b(w);
    body
}

fn signed_draft(x: &mut Run) -> B32 {
    let chain_tx::ops::Op::WorkCreate(mut d) = builders::work(addr(1)) else { unreachable!() };
    d.mutability = no::mutability::FROZEN;
    let mut f = d.to_fields();
    f[11] = L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)])]);
    f.extend([N(8), N(0x17ff), L(vec![])]);
    let id = x.request(1, person(1), (0x1407, 2), S(f), 0);
    ids::object_id(&id, 0, ids::kind::WORK)
}

fn signed_open(x: &mut Run, w: B32, body: Value, term_step: Option<u64>) {
    use chain_exec::handlers::beyond::draft_commitment;
    let before = draft_commitment(&x.s, &w).unwrap();
    put(x, 1, on(w, body.clone()), 0);
    let declared = draft_commitment(&x.s, &w).unwrap();
    assert_ne!(before, declared);
    let fields = builders::terms(w, false, false);
    if let Some(step) = term_step {
        let mut f = super::classes::extended(fields);
        f[41] = N((50 * step).into());
        f[44] = N((10 * step).into());
        f[46] = N(128);
        f[49] = N(1);
        f[50] = N(4);
        let mut pooled = super::classes::extended(builders::pooled(w, false));
        pooled[41] = N((50 * step).into());
        assert!(chain_tx::beyond::classes::Declaration::parse(&S(pooled), &x.p.rules).is_err());
        x.request(1, person(1), (0x1411, 3), S(f), 0);
    } else {
        x.pay(1, 0x1411, S(fields.as_struct().unwrap()[..18].to_vec()));
    }
    put(x, 1, on(w, body), 0x3456);
    let accept = no::CreatorAccept {
        work_id: w,
        manifest_hash: builders::MANIFEST,
        class_count: 1,
        floor: no::floor::ALWAYS_RECORDED,
        accept: no::accept::ACCEPT,
    };
    let fields = |digest| {
        let mut f = accept.to_fields();
        f.push(b(digest));
        S(f)
    };
    let current = draft_commitment(&x.s, &w).unwrap();
    assert_ne!(declared, current);
    x.attempt(1, 0x1410, S(accept.to_fields()), 0x1001);
    x.request(1, person(1), (0x1410, 2), fields(declared), 0x1001);
    x.request(1, person(1), (0x1410, 2), fields(current), 0);
}

fn mint_to(x: &mut Run, w: B32, owner: u8, quantity: u64) {
    let mut mint = builders::mint(w, 1, addr(owner), quantity).to_value();
    record(&mut mint).push(empty());
    x.request(1, person(1), (0x1408, 2), mint, 0);
}

#[test]
fn signed_work_opens_with_declared_unit_state_and_never_runs_an_older_firing() {
    let mut x = Run::new();
    let w = signed_draft(&mut x);
    let mut body = declaration(2, &[0, 0, 0, 0], &[(0, 1, 8, 0), (2, 3, 3, 0)]);
    record(&mut body)[6] = array(&[0u8, 2]);
    signed_open(&mut x, w, body, None);
    x.now += 10;
    mint_to(&mut x, w, 1, 1);
    assert_eq!(machine_api::unit_state_at(&x.s, &w, 1, 1, x.now).unwrap(), (2, T + 10));
    run(&mut x, 1, on(w, fire(1, 2, &[T + 10], &[1])), 0x3455);
    x.attempt(1, 0x1431, S(vec![b(w), N(1), N(1), N(1), N(0)]), 0x3803);
    x.now += 10;
    run(&mut x, 1, on(w, fire(0, 0, &[T], &[])), 0);
    run(&mut x, 1, on(w, fire(1, 2, &[T + 10], &[1])), 0);
    assert_eq!(machine_api::unit_state_at(&x.s, &w, 1, 1, x.now).unwrap(), (3, T + 20));
    let u: Unit = typed::get(&x.s, &keys::unit(&w, 1, 1)).unwrap();
    assert_eq!((u.status, u.holder, u.state_index), (Unit::HELD, addr(1), 3));
}

#[test]
fn the_result_must_have_settled_and_the_declared_group_version_controls_each_unit() {
    use chain_exec::decisions::{RESULT_DECIDED, STAGE_FINAL};
    use chain_tx::{
        ops::Op,
        wave_ops::{self as wo, group},
    };
    let mut x = Run::new();
    // The decision and three historical result rows precede this scenario.
    // Both group versions, the work, the class and all units are signed here.
    let id = [0xa1; 32];
    typed::put(&mut x.s, &keys::decision(&id), &typed::Decision { status: 2, ..Default::default() }).unwrap();
    for (time, height) in [(T - 4, 85), (T - 3, 0), (T - 2, 90)] {
        let r = typed::ResultRecord {
            status: RESULT_DECIDED,
            stage: STAGE_FINAL,
            settled_height: height,
            ..Default::default()
        };
        typed::put(&mut x.s, &keys::result(&id, time), &r).unwrap();
    }
    let member = |who| wo::Member { kind: group::PRINCIPAL, value: person(who) };
    let create = Op::GroupCreate(wo::GroupCreate {
        visibility: 1,
        predicate_mode: group::LIST_ONLY,
        includes: vec![member(1)],
        ..Default::default()
    });
    let g = ids::object_id(&x.previous(2, &create, 0), 0, ids::kind::GROUP);
    let w = signed_draft(&mut x);
    let mut body = declaration(2, &[0, 0, 0, 0], &[(0, 1, 5, T - 3), (2, 3, 6, 1)]);
    let bind = |body: &mut Value, i: usize, id: B32| record(&mut record(&mut record(body)[3])[i])[4] = b(id);
    bind(&mut body, 0, [0xf0; 32]);
    bind(&mut body, 1, [0xf1; 32]);
    put(&mut x, 1, on(w, body.clone()), 0x1002);
    bind(&mut body, 0, id);
    put(&mut x, 1, on(w, body.clone()), 0x1002);
    bind(&mut body, 1, g);
    signed_open(&mut x, w, body, None);
    x.now += 10;
    mint_to(&mut x, w, 1, 2);
    mint_to(&mut x, w, 2, 1);
    let replace = Op::GroupReplace(wo::GroupReplace {
        group_id: g,
        expected_version: 1,
        predicate_mode: group::LIST_ONLY,
        includes: vec![member(2)],
        ..Default::default()
    });
    x.previous(2, &replace, 0);
    for (time, code) in [(T - 4, 0x3455), (T - 3, 0x3455), (T - 1, 0x3455), (T - 2, 0)] {
        let mut fact = on(w, fire(0, 0, &[], &[]));
        record(&mut fact)[4] = N(time.into());
        run(&mut x, 4, fact, code);
    }
    assert_eq!(machine_api::work_state_at(&x.s, &w, x.now).unwrap(), (1, T + 10));
    run(&mut x, 3, on(w, fire(1, 2, &[], &[3])), 0x3455);
    run(&mut x, 3, on(w, fire(1, 2, &[], &[1, 2, 3])), 0);
    for q in 1..=3 {
        let u: Unit = typed::get(&x.s, &keys::unit(&w, 1, q)).unwrap();
        assert_eq!((u.status, u.state_index), (Unit::HELD, if q == 3 { 2 } else { 3 }));
    }
}

#[test]
fn renewal_at_grace_end_works_with_or_without_settlement_and_never_restarts_the_term() {
    renewal_clock(Run::new(), 1);
}

#[test]
fn first_chain_renews_at_grace_end_and_closes_only_the_unrenewed_unit() {
    let x = calendar::first_chain_run();
    let step = u64::from(x.p.slot_ms);
    renewal_clock(x, step);
}

fn renewal_clock(mut x: Run, step: u64) {
    let start = x.now;
    let w = signed_draft(&mut x);
    // Holder starts the term. The lazy clock then puts the unit in state 2.
    // Two renewals are possible from there. The first declared edge wins.
    let body =
        declaration(0, &[0, 0, 4, 0, 0], &[(0, 1, 3, 0), (1, 2, 12, 0), (2, 3, 14, 0), (2, 4, 14, 0), (3, 1, 3, 0)]);
    signed_open(&mut x, w, body, Some(step));
    x.now += 10 * step;
    mint_to(&mut x, w, 1, 3);
    let read = |x: &Run, q| rec::load::<rec::UnitTerm>(&x.s, &rec::unit_term(&w, 1, q)).unwrap().unwrap();
    let life = |x: &Run| rec::load::<rec::ClassLife>(&x.s, &rec::class_life(&w, 1)).unwrap().unwrap();
    let renew = |q| S(vec![b(w), N(1), N(q), N(0), empty()]);
    let settle = |q| S(vec![b(w), N(1), N(q)]);
    assert_eq!(life(&x).live_open, 3);
    x.attempt(1, 0x1806, renew(1), 0x380c);
    x.now = start + 20 * step;
    run(&mut x, 1, on(w, fire(0, 0, &[], &[1, 2, 3])), 0);
    assert_eq!(life(&x).live_open, 0);
    assert_eq!(read(&x, 1).term_end_ms, start + 70 * step);
    x.now = start + 69 * step;
    x.attempt(2, 0x1809, settle(1), 0x3454);
    x.now = start + 70 * step;
    x.pay(2, 0x1809, settle(1));
    assert_eq!(read(&x, 1).since_ms, start + 70 * step);
    assert_eq!(read(&x, 2).since_ms, start + 20 * step);
    x.now = start + 80 * step;
    for q in [1, 2] {
        x.pay(1, 0x1806, renew(q));
        let t = read(&x, q as u64);
        assert_eq!(
            (t.term_start_ms, t.term_end_ms, t.renewals, t.since_ms),
            (start + 20 * step, start + 120 * step, 1, start + 80 * step)
        );
        assert_eq!(machine_api::unit_state_at(&x.s, &w, 1, q as u64, x.now).unwrap(), (3, start + 80 * step));
    }
    x.now = start + 81 * step;
    x.attempt(1, 0x1806, renew(3), 0x3811);
    x.pay(2, 0x1809, settle(3));
    assert_eq!(read(&x, 3).flags & 1, 1);
    x.attempt(2, 0x1809, settle(3), 0x3454);
    run(&mut x, 1, on(w, fire(4, 3, &[], &[1, 2])), 0);
    assert_eq!(read(&x, 1).term_end_ms, start + 120 * step);
    assert_eq!(read(&x, 2).term_end_ms, start + 120 * step);
}

#[test]
fn a_unit_machine_needs_numbered_units_and_decline_discards_both_records() {
    use chain_exec::handlers::beyond::draft_commitment;
    let mut x = Run::new();
    let w = signed_draft(&mut x);
    let body = declaration(0, &[0, 0], &[(0, 1, 3, 0)]);
    put(&mut x, 1, on(w, body), 0);
    let fields = builders::pooled(w, false);
    x.pay(1, 0x1411, S(fields.as_struct().unwrap()[..18].to_vec()));
    let t = draft_commitment(&x.s, &w).unwrap();
    let response = |accept| {
        let mut fields = no::CreatorAccept {
            work_id: w,
            manifest_hash: builders::MANIFEST,
            class_count: 1,
            floor: no::floor::ALWAYS_RECORDED,
            accept,
        }
        .to_fields();
        fields.push(b(t));
        S(fields)
    };
    x.request(1, person(1), (0x1410, 2), response(no::accept::ACCEPT), 0x3453);
    x.request(3, person(3), (0x1410, 2), response(no::accept::REFUSE), 0x1004);
    let keys = [keys::work(&w), keys::nft_machine(&w), rec::machine_terms(&w), keys::nft_class(&w, 1)];
    assert!(keys.iter().all(|k| x.s.get(k).unwrap().is_some()));
    x.request(1, person(1), (0x1410, 2), response(no::accept::REFUSE), 0);
    assert!(keys.iter().all(|k| x.s.get(k).unwrap().is_none()));
}
