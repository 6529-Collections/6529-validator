//! ATTESTED fixes the content and identifies declared fields for rendering.
use super::*;
use chain_exec::handlers::beyond::{
    draft_commitment,
    roles::{fields_hash, records as rec},
};
use chain_tx::codes::Reject;

const APPROVE: (u16, u16) = (0x1410, 2);
const FIELDS: u128 = 1 << 11;

fn body() -> Vec<Value> {
    let S(mut f) = declaration(9, PartyIn { kind: 1, reference: person(2), ..Default::default() }) else {
        unreachable!()
    };
    f[7] = N(no::mutability::ATTESTED.into());
    f[18] = N(0x03ff | FIELDS);
    f
}

fn create(x: &mut Run, f: Vec<Value>) -> B32 {
    let tx = x.request(1, person(1), CREATE, S(f), 0);
    let w = ids::object_id(&tx, 0, ids::kind::WORK);
    let a = current(x, w);
    assert_eq!((a.status, a.mutability, a.accepted), (Work::DRAFT, 5, 0));
    w
}

fn current(x: &Run, w: B32) -> Work {
    typed::get(&x.s, &keys::work(&w)).unwrap()
}

fn approval(w: B32, digest: B32) -> Value {
    let mut v = approval_fields(w);
    v.push(b(digest));
    S(v)
}

fn declare(w: B32, scope: u8, binds: bool) -> Value {
    let S(mut spec) = writer_spec(1, scope) else { unreachable!() };
    spec[2] = N(binds.into());
    S(vec![b(w), L(vec![S(spec)])])
}

fn declined(x: &mut Run, w: B32) {
    let mut v = approval_fields(w);
    v[4] = N(no::accept::REFUSE.into());
    v.push(b(draft_commitment(&x.s, &w).unwrap()));
    x.request(1, person(1), APPROVE, S(v), 0);
    for k in [keys::work(&w), auth::terms_key(&w), rec::work_fields(&w), rec::machine_terms(&w)] {
        assert!(x.s.get(&k).unwrap().is_none());
    }
}

#[test]
fn earlier_clock_and_version_one_keep_their_modes() {
    let clock = actions::calendar(&chain_tx::Rules::v1(actions::NET));
    let at = clock.entries().last().unwrap().activation_slot;
    let before = clock.rules_at(at - 1).unwrap();
    let v2 = S(body());
    let mut original = body()[..17].to_vec();
    original[11] = L(vec![S(vec![N(1), N(1), N(1)]), S(vec![N(2), N(1), N(1)])]);
    let bad = Reject::field(codes::BAD_ENUM, 8, 0);
    assert_eq!(wire::decode_work(&v2, before).unwrap_err(), bad);
    let mut prior = Run::with_rules(4, before.clone());
    prior.height = at - 1;
    prior.now = clock.slot_start_ms(at - 1).unwrap();
    prior.uncharged(1, person(1), (0x1407, 1), S(original.clone()), bad);
    let mut x = Run::new();
    let signed = x.signed_request(1, person(1), CREATE, v2);
    let bytes = signed.encode().unwrap();
    assert_eq!(SignedTx::decode_admitted(&bytes, before), Err(Reject::new(codes::UNKNOWN_VERSION)));
    assert_eq!(SignedTx::decode_admitted(&bytes, &x.p.rules).unwrap(), signed);
    x.uncharged(1, person(1), (0x1407, 1), S(original), bad);
    for mode in [4, 6] {
        let mut f = body();
        f[7] = N(mode);
        x.uncharged(1, person(1), CREATE, S(f), bad);
    }
    for k in [no::power::EDIT, no::power::STATE] {
        let mut f = body();
        let L(powers) = &mut f[11] else { unreachable!() };
        powers.push(S(vec![N(k.into()), N(1), N(1), N(0)]));
        x.uncharged(1, person(1), CREATE, S(f), Reject::field(codes::FIELD_RULE, 12, 3));
    }
}

#[test]
fn no_terms_means_no_field_writers_and_no_way_to_open() {
    let mut x = Run::new();
    let mut f = body();
    f[11] = L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)])]);
    f[17..].clone_from_slice(&[N(0), N(0), L(vec![])]);
    let w = create(&mut x, f);
    assert!(x.s.get(&auth::terms_key(&w)).unwrap().is_none());
    assert_eq!(auth::terms(&x.s, &w).unwrap().features, 0x03ff);
    x.attempt(1, 0x1804, declare(w, 1, false), 0x3801);
    add_class(&mut x, w, no::numbering::AT_MINT);
    let digest = draft_commitment(&x.s, &w).unwrap();
    x.attempt(1, 0x1410, S(approval_fields(w)), 0x3456);
    x.request(1, person(1), APPROVE, approval(w, digest), 0x3456);
    assert_eq!(current(&x, w).status, Work::DRAFT);
    declined(&mut x, w);
}

#[test]
fn even_the_first_creator_needs_a_field_and_cannot_add_it_after_a_class() {
    let mut x = Run::new();
    let mut f = body();
    f[2] = L(vec![b(person(1)), b(person(2))]);
    let w = create(&mut x, f);
    x.uncharged(1, person(1), (0x1804, 1), S(vec![b(w), L(vec![])]), Reject::field(codes::FIELD_BOUND, 2, 0));
    add_class(&mut x, w, no::numbering::AT_MINT);
    let digest = draft_commitment(&x.s, &w).unwrap();
    let before = current(&x, w);
    x.attempt(1, 0x1410, S(approval_fields(w)), codes::STALE_VERSION);
    for i in [1, 2] {
        x.request(i, person(i), APPROVE, approval(w, digest), 0x3456);
        assert_eq!(x.last_detail, Reject::field(0x3456, 1, 0).detail);
    }
    x.attempt(1, 0x1804, declare(w, 1, true), 0x3456);
    assert_eq!(current(&x, w), before);
    declined(&mut x, w);
}

#[test]
fn a_unit_field_requires_a_numbered_class_and_is_removed_with_the_draft() {
    let mut x = Run::new();
    let w = create(&mut x, body());
    x.pay(1, 0x1804, declare(w, 2, true));
    add_class(&mut x, w, no::numbering::NONE);
    let digest = draft_commitment(&x.s, &w).unwrap();
    x.request(1, person(1), APPROVE, approval(w, digest), 0x3453);
    assert_eq!(current(&x, w).status, Work::DRAFT);
    declined(&mut x, w);
}

#[test]
fn both_creators_accept_one_unit_field_and_only_the_named_serial_changes() {
    let mut x = Run::new();
    let mut f = body();
    f[2] = L(vec![b(person(1)), b(person(2))]);
    let w = create(&mut x, f);
    x.pay(1, 0x1804, declare(w, 2, true));
    let fields = x.s.get(&rec::work_fields(&w)).unwrap().unwrap();
    add_class(&mut x, w, no::numbering::AT_MINT);
    let digest = draft_commitment(&x.s, &w).unwrap();
    x.request(2, person(2), APPROVE, approval(w, digest), 0);
    assert_eq!((current(&x, w).status, current(&x, w).accepted), (Work::DRAFT, 2));
    x.request(1, person(1), APPROVE, approval(w, digest), 0);
    assert_eq!((current(&x, w).status, current(&x, w).accepted), (Work::OPEN, 3));
    x.request(2, person(2), MINT, mint(w, 7, 2, wire::empty()), 0);
    let before = current(&x, w);
    x.attempt(2, 0x1805, field(w, 0, 0, 1, wire::empty()), 0x380a);
    x.pay(2, 0x1805, field(w, 0, 1, 1, wire::empty()));
    let one = rec::load::<rec::UnitTerm>(&x.s, &rec::unit_term(&w, 1, 1)).unwrap().unwrap();
    assert_eq!(one.bind_count, 1);
    assert!(x.s.get(&rec::field_value(&w, 0, 1, 2)).unwrap().is_none());
    assert_eq!(x.s.get(&rec::work_fields(&w)).unwrap().unwrap(), fields);
    assert_eq!(current(&x, w), before);
}

#[test]
fn the_declared_writer_changes_a_bound_counter_without_changing_content() {
    let mut x = Run::new();
    let w = create(&mut x, body());
    let before = current(&x, w);
    x.pay(1, 0x1804, declare(w, 1, false));
    let old = draft_commitment(&x.s, &w).unwrap();
    x.pay(1, 0x1804, declare(w, 1, true));
    assert_ne!(draft_commitment(&x.s, &w).unwrap(), old);
    let read = |x: &Run| rec::load::<rec::WorkFields>(&x.s, &rec::work_fields(&w)).unwrap().unwrap();
    let specs = read(&x);
    assert_eq!(specs.fields.len(), 1);
    assert_eq!(specs.fields_hash, fields_hash(&specs.fields));
    add_class(&mut x, w, no::numbering::AT_MINT);
    // The alternate branch has the same work, class, writer and binding
    // flag. Only the field name differs.
    let mut alternate = Run::new();
    assert_eq!(create(&mut alternate, body()), w);
    alternate.pay(1, 0x1804, declare(w, 1, false));
    let S(mut d) = declare(w, 1, true) else { unreachable!() };
    let L(list) = &mut d[1] else { unreachable!() };
    let S(named) = &mut list[0] else { unreachable!() };
    named[17] = b([8; 32]);
    alternate.pay(1, 0x1804, S(d));
    add_class(&mut alternate, w, no::numbering::AT_MINT);
    let previous = draft_commitment(&alternate.s, &w).unwrap();
    assert_ne!(draft_commitment(&x.s, &w).unwrap(), previous);
    x.request(1, person(1), APPROVE, approval(w, previous), codes::STALE_VERSION);
    assert_eq!(x.last_detail, Reject::field(codes::STALE_VERSION, 6, 0).detail);
    accept(&mut x, w);
    x.attempt(1, 0x1804, declare(w, 1, false), codes::WORK_NOT_OPEN);
    let write = field(w, 0, 0, 10, wire::empty());
    x.attempt(1, 0x1805, write.clone(), 0x1004);
    x.attempt(2, 0x1805, field(w, 0, 0, 11, wire::empty()), 0x380a);
    x.pay(2, 0x1805, write.clone());
    x.attempt(2, 0x1805, write, 0x380b);
    let offer = S(vec![b(w), N(1), b([74; 32]), b([75; 32]), Value::Bytes(vec![]), z(), wire::empty()]);
    x.request(1, person(1), (0x140b, 2), offer, codes::POWER_NOT_HELD);
    let row = rec::load::<rec::FieldValue>(&x.s, &rec::field_value(&w, 0, 0, 0)).unwrap().unwrap();
    assert_eq!((row.written_by, row.count, row.value), (person(2), 1, 10));
    let terms = rec::load::<rec::MachineTerms>(&x.s, &rec::machine_terms(&w)).unwrap().unwrap();
    assert_eq!(terms.bind_count, 1);
    assert_eq!(read(&x), specs);
    let after = current(&x, w);
    assert_eq!((after.status, after.mutability), (Work::OPEN, 5));
    assert_eq!(
        (after.content_root, after.manifest_hash, after.content_version),
        (before.content_root, before.manifest_hash, before.content_version)
    );
}

#[test]
fn a_machine_can_change_state_but_only_the_set_can_write_the_field() {
    let mut x = Run::new();
    let set = set(&mut x);
    let S(mut f) = declaration(5, PartyIn { kind: 2, reference: set, ..Default::default() }) else { unreachable!() };
    f[7] = N(no::mutability::ATTESTED.into());
    f[18] = N(0x03ff | FIELDS | (1 << 10));
    let w = create(&mut x, f);
    x.pay(1, 0x1804, declare(w, 1, true));
    let fields = rec::work_fields(&w);
    let original = x.s.get(&fields).unwrap().unwrap();
    let machine = |manifest, content| {
        let states = L(vec![S(vec![z(), z(), N(0)]), S(vec![manifest, content, N(0)])]);
        let edges = L(vec![S(vec![N(0), N(1), N(8), N(0), z()])]);
        S(vec![b(w), N(1), states, edges, N(2), L(vec![N(1)]), L(vec![N(0)]), L(vec![]), L(vec![N(0)])])
    };
    for invalid in [machine(b(MANIFEST), z()), machine(z(), b([0x35; 32]))] {
        x.request(1, person(1), (0x1432, 2), invalid, 0x3453);
        assert_eq!(x.last_detail, Reject::field(0x3453, 3, 2).detail);
    }
    x.request(1, person(1), (0x1432, 2), machine(z(), z()), 0);
    x.attempt(1, 0x1804, declare(w, 1, false), 0x3456);
    open(&mut x, w);
    let before = current(&x, w);
    let fire = S(vec![b(w), N(0), N(0), N(0), N(0), N(0), L(vec![]), L(vec![]), wire::empty()]);
    x.request(1, person(1), (0x1431, 2), fire, 0);
    assert_ne!(current(&x, w).state_root, before.state_root);
    let until = T + DAY;
    let write = |n, approvals| field(w, 0, 0, n, S(vec![N(2), N(0), z(), N(91), N(until.into()), L(approvals)]));
    let act = wire::act_hash(&w, 0x1805, 1, 0, &write(1, vec![]), 9).unwrap();
    let approved = approvals(set, w, &act, until, &[(0, 2), (1, 3)]);
    x.attempt(6, 0x1805, write(2, approved.clone()), codes::SET_APPROVAL);
    assert!(!records::exists(&x.s, &auth::spent_key(&w, &act)).unwrap());
    x.pay(6, 0x1805, write(1, approved));
    assert!(records::exists(&x.s, &auth::spent_key(&w, &act)).unwrap());
    let row = rec::load::<rec::FieldValue>(&x.s, &rec::field_value(&w, 0, 0, 0)).unwrap().unwrap();
    assert_eq!((row.written_by, row.value, row.count), (set, 1, 1));
    let after = current(&x, w);
    assert_eq!(x.s.get(&fields).unwrap().unwrap(), original);
    assert_eq!((after.manifest_hash, after.content_root), (before.manifest_hash, before.content_root));
}

#[test]
fn version_one_machine_refuses_draft_fields_even_without_a_binding_root() {
    use super::super::nft_builders;
    let clock = actions::calendar(&chain_tx::Rules::v1(actions::NET));
    let at = clock.entries().last().unwrap().activation_slot;
    let mut prior = Run::with_rules(4, clock.rules_at(at - 1).unwrap().clone());
    prior.height = at - 1;
    prior.now = clock.slot_start_ms(at - 1).unwrap();
    let machine = |w: B32| {
        let states = L(vec![S(vec![b(MANIFEST), b(nft_builders::ROOT), N(0)]), S(vec![b([7; 32]), b([8; 32]), N(0)])]);
        let edge = S(vec![N(0), N(1), N(1), N((T + DAY).into()), z()]);
        S(vec![b(w), N(1), states, L(vec![edge])])
    };
    for x in [&mut prior, &mut Run::new()] {
        let tx = x.pay(1, 0x1407, nft_builders::work(addr(1)).to_value());
        let w = ids::object_id(&tx, 0, ids::kind::WORK);
        x.pay(1, 0x1432, machine(w));
        assert_ne!(current(x, w).state_root, ZERO32);
    }
    let mut x = Run::new();
    let mut f = body();
    f[7] = N(no::mutability::DECLARED.into());
    f[18] = N(0x03ff | FIELDS | (1 << 10));
    let tx = x.request(1, person(1), CREATE, S(f), 0);
    let w = ids::object_id(&tx, 0, ids::kind::WORK);
    x.attempt(1, 0x1432, machine(w), 0x3803);
    for binds in [false, true] {
        x.pay(1, 0x1804, declare(w, 1, binds));
        let before = current(&x, w);
        assert_eq!(before.state_root != ZERO32, binds);
        let digest = draft_commitment(&x.s, &w).unwrap();
        x.attempt(1, 0x1432, machine(w), codes::DRAFT_ORDER);
        assert_eq!(x.last_detail, 0);
        assert_eq!(current(&x, w), before);
        assert_eq!(draft_commitment(&x.s, &w).unwrap(), digest);
        assert!(x.s.get(&keys::nft_machine(&w)).unwrap().is_none());
    }
    open(&mut x, w);
    x.attempt(1, 0x1432, machine(w), 0x3803);
}
