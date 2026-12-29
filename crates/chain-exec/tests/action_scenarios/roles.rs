//! Signed role operations on a synthetic work. Fixtures install the
//! initial terms only. Each change goes through ordinary transaction replay.
use super::*;
#[path = "roles/signers.rs"]
mod signers;
use chain_exec::{
    handlers::beyond::{
        authority::{self as auth, Party, WorkTerms},
        roles::{self as nf, records::*},
    },
    typed::{Covenant, Power, Unit},
};
use chain_tx::{
    beyond::authority::{act_hash, empty},
    schema::Value::Int as I,
};

fn base(status: u8, parties: Vec<Party>) -> Run {
    let mut x = Run::new();
    let a = Work {
        maker: person(1),
        controller: person(1),
        creators: vec![person(1)],
        birth_currency: x.cur(),
        status,
        born_ms: T - 1_000,
        conservation_tier: no::tier::CONSERVATION_WAIVED,
        expires_ms: T + DAY,
        mutability: 5,
        class_count: u8::from(status == Work::OPEN),
        ..Default::default()
    };
    typed::put(&mut x.s, &keys::work(&W), &a).unwrap();
    let powers = [1, 13].into_iter().map(|power| Power { power, holder: 1, rule: 1, ..Default::default() }).collect();
    typed::put(&mut x.s, &keys::covenant(&W), &Covenant { delay_days: 1, powers }).unwrap();
    auth::put_terms(&mut x.s, &W, &WorkTerms { profile: 8, features: (1 << 11) | (1 << 12), parties }).unwrap();
    x
}
fn person_party(i: u8) -> Party {
    Party { kind: 1, reference: person(i), flags: 1, ..Default::default() }
}
fn spec(writer: u8) -> Spec {
    Spec {
        scope: 1,
        kind: 1,
        flags: 1,
        min: 0,
        max: 100,
        start: 0,
        max_step: 25,
        min_gap_ms: 20,
        writer,
        mark_count: 2,
        marks: [10, 25, 0, 0],
        name_hash: [3; 32],
        ..Default::default()
    }
}
fn declaration(f: &Spec) -> Value {
    let mut v = vec![
        N(f.scope.into()),
        N(f.kind.into()),
        N(f.flags.into()),
        I(f.min),
        I(f.max),
        I(f.start),
        N(f.max_step),
        N(f.min_gap_ms.into()),
        N(f.stale_ms.into()),
        N(f.writer.into()),
        N(f.fallback.into()),
        N(f.reset_by.into()),
        N(f.mark_count.into()),
    ];
    v.extend(f.marks.map(I));
    v.push(b(f.name_hash));
    S(vec![b(W), L(vec![S(v)])])
}
fn work_row(x: &Run) -> Work {
    typed::get(&x.s, &keys::work(&W)).unwrap()
}
fn class_row(x: &Run) -> NftClass {
    typed::get(&x.s, &keys::nft_class(&W, 1)).unwrap()
}
fn fields(x: &mut Run, spec: &Spec) {
    save(
        &mut x.s,
        &work_fields(&W),
        &WorkFields { fields_hash: nf::fields_hash(std::slice::from_ref(spec)), fields: vec![spec.clone()] },
    )
    .unwrap();
    if spec.flags == 1 {
        let mut a = work_row(x);
        a.state_root = Abi::tagged("6529.NftState.v2").bytes32(&ZERO32).uint(255).uint(0).hash();
        typed::put(&mut x.s, &keys::work(&W), &a).unwrap();
        save(&mut x.s, &machine_terms(&W), &MachineTerms { content_state: 255, ..Default::default() }).unwrap();
    }
}
fn write(value: i128, count: u128, role: u8, auth: Value) -> Value {
    S(vec![b(W), N(0), N(0), N(0), N(role.into()), I(value), b([9; 32]), N(count), auth])
}

#[test]
fn declarations_replace_the_entire_draft_and_reset_bare_binding() {
    let mut x = base(Work::DRAFT, vec![person_party(2)]);
    let mut f = spec(1);
    x.attempt(2, 0x1804, declaration(&f), 0x1004);
    x.attempt(1, 0x1804, declaration(&spec(2)), 0x3802);
    x.pay(1, 0x1804, declaration(&f));
    let row = load::<WorkFields>(&x.s, &work_fields(&W)).unwrap().unwrap();
    assert_eq!(row.fields_hash, nf::fields_hash(&row.fields));
    assert_eq!(row.fields, [f.clone()]);
    assert_ne!(work_row(&x).state_root, ZERO32);
    let terms = load::<MachineTerms>(&x.s, &machine_terms(&W)).unwrap().unwrap();
    assert_eq!((terms.bind_count, terms.content_state), (0, 255));
    f.flags = 0;
    x.pay(1, 0x1804, declaration(&f));
    assert_eq!(work_row(&x).state_root, ZERO32);
    assert!(!records::exists(&x.s, &machine_terms(&W)).unwrap());
    x.now = T + DAY;
    x.attempt(1, 0x1804, declaration(&f), 0x3424);
}

#[test]
fn delayed_replacement_changes_writer_at_the_boundary_and_removal_is_final() {
    let mut x = base(Work::OPEN, vec![person_party(2), person_party(4)]);
    let mut f = spec(1);
    f.fallback = 2;
    f.stale_ms = 200;
    fields(&mut x, &f);
    let replace = |id: B32, cancel| S(vec![b(W), N(1), b(id), N(0), N(cancel), empty()]);
    x.attempt(2, 0x1801, replace(person(3), 0), 0x3412);
    x.pay(1, 0x1801, replace(person(3), 0));
    x.attempt(1, 0x1801, replace(ZERO32, 1), 0x3420);
    let first = auth::party(&x.s, &W, 1, T).unwrap();
    assert_eq!((first.reference, first.next_ref, first.next_ms), (person(2), person(3), T + DAY));
    x.attempt(3, 0x1805, write(20, 0, 1, empty()), 0x1004);
    x.attempt(2, 0x1805, write(26, 0, 1, empty()), 0x380a);
    x.pay(2, 0x1805, write(20, 0, 1, empty()));
    x.attempt(2, 0x1805, write(25, 0, 1, empty()), 0x380b);
    x.attempt(2, 0x1805, write(25, 1, 1, empty()), 0x380a);
    x.now += 199;
    x.attempt(4, 0x1805, write(25, 1, 2, empty()), 0x380a);
    x.now += 1;
    x.pay(4, 0x1805, write(25, 1, 2, empty()));
    x.now = T + DAY;
    x.attempt(2, 0x1805, write(40, 2, 1, empty()), 0x1004);
    x.pay(3, 0x1805, write(40, 2, 1, empty()));
    let val = load::<FieldValue>(&x.s, &field_value(&W, 0, 0, 0)).unwrap().unwrap();
    assert_eq!((val.value, val.written_by, val.count, val.mark_ms), (40, person(3), 3, [T, T + 200, 0, 0]));
    assert_eq!(load::<MachineTerms>(&x.s, &machine_terms(&W)).unwrap().unwrap().bind_count, 3);
    x.pay(1, 0x1801, replace(ZERO32, 0));
    x.now += DAY;
    x.attempt(1, 0x1801, replace(person(2), 0), 0x3802);
    x.attempt(3, 0x1805, write(45, 3, 1, empty()), 0x3802);
    assert_eq!(load::<FieldValue>(&x.s, &field_value(&W, 0, 0, 0)).unwrap().unwrap(), val);
}

#[test]
fn one_pending_reduction_at_a_time_and_no_increase_after_maturity() {
    let mut x = base(Work::OPEN, vec![]);
    let rule = |k, v, undo| S(vec![b(W), N(1), N(k), N(v), N(undo), empty()]);
    let life = ClassLife {
        seats: 7,
        live_open: 6,
        period_ms: DAY,
        period_anchor_ms: T,
        max_per_period: 3,
        term_on_state: 255,
        ..Default::default()
    };
    issued(&mut x, 2, 6, life);
    x.attempt(2, 0x1807, rule(1, 3, 0), 0x3412);
    x.attempt(1, 0x1807, rule(1, 7, 0), 0x3810);
    x.pay(1, 0x1807, rule(1, 4, 0));
    x.attempt(1, 0x1807, rule(2, 1, 0), 0x3810);
    x.attempt(1, 0x1807, rule(1, 0, 1), 0x3420);
    x.now += DAY;
    x.attempt(1, 0x1807, rule(1, 5, 0), 0x3810);
    x.pay(1, 0x1807, rule(2, 1, 0));
    let l = load::<ClassLife>(&x.s, &class_life(&W, 1)).unwrap().unwrap();
    assert_eq!((l.seats, l.live_open, l.max_per_period, l.next_ms, l.next_value), (4, 6, 3, T + DAY * 2, 1));
}

fn held(x: &mut Run, who: u8, serial: u64) {
    let u = Unit { status: Unit::HELD, holder: addr(who), acquired_ms: T - DAY, holder_count: 1, ..Default::default() };
    typed::put(&mut x.s, &keys::unit(&W, 1, serial), &u).unwrap();
}
fn issued(x: &mut Run, numbering: u8, minted: u64, life: ClassLife) {
    let a = if numbering == no::numbering::NONE {
        NftClass {
            numbering,
            minted,
            cap: minted,
            supply_rule: no::supply::FIXED,
            binding: no::binding::FREE,
            ..Default::default()
        }
    } else {
        NftClass { numbering, minted, supply_rule: 9, binding: no::binding::IDENTITY, ..Default::default() }
    };
    typed::put(&mut x.s, &keys::nft_class(&W, 1), &a).unwrap();
    save(&mut x.s, &class_life(&W, 1), &life).unwrap();
}

fn expiring(renew: u8) -> Run {
    let mut x = base(Work::OPEN, vec![person_party(3)]);
    let mut life = ClassLife {
        term_ms: DAY,
        grace_ms: 500,
        grid_ms: DAY,
        grid_anchor_ms: T - DAY * 2,
        expired_flags: 4,
        renew_price: if renew == 128 { 1001 } else { 0 },
        renew_by: renew,
        max_renewals: 2,
        seats: 1,
        term_on_state: 255,
        ..Default::default()
    };
    life.buckets[2] = Bucket { end_ms: T, count: 1 };
    issued(&mut x, 2, 1, life);
    held(&mut x, 2, 1);
    save(
        &mut x.s,
        &unit_term(&W, 1, 1),
        &UnitTerm {
            term_start_ms: T - DAY,
            term_end_ms: T,
            since_ms: T - DAY,
            flags: 2,
            content_state: 255,
            ..Default::default()
        },
    )
    .unwrap();
    let shares = [(3, 6000), (4, 4000)]
        .map(|(p, bps)| no::Share { recipient_kind: no::recipient::ADDRESS, recipient: addr(p), bps })
        .to_vec();
    typed::put(&mut x.s, &keys::split(&W, no::split::PRIMARY), &Split { shares }).unwrap();
    x
}
fn renewal(pay: u128) -> Value {
    S(vec![b(W), N(1), N(1), N(pay), empty()])
}

#[test]
fn renewal_uses_the_old_end_and_the_primary_split_and_counts_each_live_bucket_once() {
    let mut x = expiring(128);
    let before = (x.principal_cash(2), x.cash(3), x.cash(4));
    assert!(!nf::unit_live(&x.s, &W, 1, 1, T).unwrap());
    assert_eq!(nf::flags_of(&x.s, &W, 1, 1, T).unwrap(), 4);
    assert!(nf::issue_check(&x.s, &W, 1, 1, T, false).is_ok());
    x.attempt(1, 0x1806, renewal(1001), 0x1004);
    x.attempt(2, 0x1806, renewal(1000), 0x380c);
    assert_eq!((x.principal_cash(2), x.cash(3), x.cash(4)), before);
    x.now += 500;
    x.pay(2, 0x1806, renewal(1001));
    let term = load::<UnitTerm>(&x.s, &unit_term(&W, 1, 1)).unwrap().unwrap();
    assert_eq!((term.renewals, term.term_end_ms), (1, T + DAY));
    assert_eq!((x.principal_cash(2), x.cash(3), x.cash(4)), (before.0 - 1001, before.1 + 601, before.2 + 400));
    assert!(nf::unit_live(&x.s, &W, 1, 1, x.now).unwrap());
    assert!(nf::issue_check(&x.s, &W, 1, 1, x.now, false).is_err());
    x.pay(2, 0x1806, renewal(1001));
    let life = load::<ClassLife>(&x.s, &class_life(&W, 1)).unwrap().unwrap();
    assert_eq!((life.buckets[3].count, life.buckets[4].count), (0, 1));
    x.attempt(2, 0x1806, renewal(1001), 0x380c);
    x.now = T + DAY * 2 + 501;
    x.attempt(2, 0x1806, renewal(1001), 0x3811);
}

#[test]
fn party_renewal_is_free_but_excludes_the_holder() {
    let mut x = expiring(1);
    let before = x.principal_cash(3);
    x.attempt(2, 0x1806, renewal(0), 0x1004);
    x.pay(3, 0x1806, renewal(0));
    assert_eq!(x.principal_cash(3), before);
    assert_eq!(load::<UnitTerm>(&x.s, &unit_term(&W, 1, 1)).unwrap().unwrap().renewals, 1);
}

fn voting(numbered: bool) -> Run {
    let p = Party { kind: 5, class_index: 1, a: 6000, b: 5000, ms: DAY, ..Default::default() };
    let mut x = base(Work::OPEN, vec![p]);
    fields(&mut x, &spec(1));
    let count = if numbered { 3 } else { 15 };
    let l = ClassLife {
        life_flags: 2,
        term_on_state: 255,
        seats: if numbered { count } else { 0 },
        live_open: count,
        ..Default::default()
    };
    issued(&mut x, if numbered { 2 } else { no::numbering::NONE }, count, l);
    if numbered {
        for q in 1..=count {
            held(&mut x, if q == 3 { 3 } else { 2 }, q);
            save(
                &mut x.s,
                &unit_term(&W, 1, q),
                &UnitTerm { since_ms: T - DAY, content_state: 255, ..Default::default() },
            )
            .unwrap();
        }
    } else {
        for (i, q) in [(2, 10), (3, 5)] {
            typed::put(&mut x.s, &keys::holding(&W, 1, &addr(i)), &Holding { quantity: q, ..Default::default() })
                .unwrap();
        }
    }
    x
}
fn approval(id: B32) -> Value {
    S(vec![N(5), N(0), b(id), N(17), N((T + 3 * DAY).into()), L(vec![])])
}
fn proposal(act: B32, serial: u64) -> Value {
    S(vec![b(W), N(1), b(act), N(serial.into())])
}
fn open(x: &mut Run, act: B32, serial: u64) -> B32 {
    let tx_id = x.pay(2, 0x1802, proposal(act, serial));
    ids::object_id(&tx_id, 0, 0x1b07)
}
fn vote(id: B32, side: u128, quantity: u128, serials: &[u64]) -> Value {
    S(vec![b(id), N(side), N(quantity), L(serials.iter().map(|q| N(u128::from(*q))).collect())])
}
fn result(x: &Run, id: B32) -> Ballot {
    load(&x.s, &ballot(&id)).unwrap().unwrap()
}

#[test]
fn each_numbered_vote_backs_only_one_side_and_one_exact_act() {
    let mut x = voting(true);
    let make = |n, id| write(n, 0, 1, approval(id));
    let act = act_hash(&W, 0x1805, 1, 0, &make(10, [1; 32]), 9).unwrap();
    x.attempt(3, 0x1802, proposal(act, 1), 0x3807);
    let id = open(&mut x, act, 1);
    let a = result(&x, id);
    assert_eq!((a.base_max, a.act_hash, a.end_ms, a.use_end_ms), (3, act, T + DAY, T + 2 * DAY));
    x.attempt(3, 0x1803, vote(id, 1, 0, &[1]), 0x341a);
    let tid = x.pay(2, 0x1803, vote(id, 1, 0, &[1]));
    let lock = ids::object_id(&tid, 0, 0x1740);
    let hold = load::<UnitHold>(&x.s, &keys::unit_hold(&lock)).unwrap().unwrap();
    assert_eq!((hold.kind, hold.owner, hold.serial, hold.until), (4, person(2), 1, T + DAY));
    x.attempt(2, 0x1803, vote(id, 1, 0, &[1]), 0x3809);
    x.attempt(2, 0x1803, vote(id, 2, 0, &[2]), 0x3809);
    x.attempt(4, 0x1805, make(10, id), 0x3805);
    assert_eq!(result(&x, id).used_ms, 0);
    x.pay(3, 0x1803, vote(id, 2, 0, &[3]));
    x.pay(2, 0x1803, vote(id, 1, 0, &[2]));
    x.attempt(4, 0x1805, make(11, id), 0x3805);
    x.pay(4, 0x1805, make(10, id));
    let a = result(&x, id);
    assert_eq!((a.yes, a.no, a.used_ms), (2, 1, T));
    x.attempt(3, 0x1803, vote(id, 2, 0, &[3]), 0x3809);
    x.attempt(4, 0x1805, make(10, id), 0x380b);
    let v = load::<FieldValue>(&x.s, &field_value(&W, 0, 0, 0)).unwrap().unwrap();
    assert_eq!((v.value, v.count), (10, 1));
}

#[test]
fn pooled_votes_share_one_maximum_lock_and_wait_for_quorum() {
    let mut x = voting(false);
    let action = |id| write(10, 0, 1, approval(id));
    let act = act_hash(&W, 0x1805, 1, 0, &action([1; 32]), 9).unwrap();
    x.attempt(4, 0x1802, proposal(act, 0), 0x3405);
    let id = open(&mut x, act, 0);
    let id2 = open(&mut x, [33; 32], 0);
    let tid = x.pay(2, 0x1803, vote(id, 1, 5, &[]));
    let lock = ids::object_id(&tid, 0, 0x1740);
    x.pay(2, 0x1803, vote(id, 1, 1, &[]));
    x.pay(3, 0x1803, vote(id, 2, 3, &[]));
    x.pay(2, 0x1803, vote(id2, 2, 8, &[]));
    assert_eq!(x.holding(W, 2).locked, 8);
    let k = vote_book(&W, 1, &addr(2));
    let book = load::<VoteBook>(&x.s, &k).unwrap().unwrap();
    assert_eq!((book.hold_id, book.quantity, book.ballots), (lock, 8, vec![id, id2]));
    x.attempt(2, 0x1803, vote(id, 1, 5, &[]), 0x3405);
    x.attempt(4, 0x1805, action(id), 0x3805);
    x.now = T + DAY;
    x.attempt(2, 0x1803, vote(id, 1, 1, &[]), 0x3809);
    x.pay(4, 0x1805, action(id));
    let a = result(&x, id);
    assert_eq!((a.base_max, a.yes, a.no, a.used_ms), (15, 6, 3, T + DAY));
}

#[test]
fn subsequent_taking_lowers_only_votes_still_open_and_keeps_disjoint_carry_time() {
    let mut x = voting(false);
    let id = open(&mut x, [35; 32], 0);
    x.pay(2, 0x1803, vote(id, 1, 10, &[]));
    x.now += DAY / 2;
    let id2 = open(&mut x, [36; 32], 0);
    x.attempt(3, 0x1803, vote(id, 1, 6, &[]), 0x3405);
    x.pay(3, 0x1803, vote(id2, 2, 5, &[]));
    // Exercise the taking hook directly. Court settles the quantity transfer.
    nf::pooled_strip(&mut x.s, &W, 1, &addr(2), Some(&addr(3)), 4, x.now, &[6; 32], 1).unwrap();
    assert_eq!((x.holding(W, 2).locked, result(&x, id).yes), (6, 6));
    let k = vote_book(&W, 1, &addr(3));
    let book = load::<VoteBook>(&x.s, &k).unwrap().unwrap();
    assert_eq!((book.quantity, book.carried, book.until_ms), (9, 4, T + DAY));
    let hold = load::<UnitHold>(&x.s, &keys::unit_hold(&book.hold_id)).unwrap().unwrap();
    assert_eq!((hold.quantity, hold.until), (9, x.now + DAY));
    nf::pooled_strip(&mut x.s, &W, 1, &addr(3), None, 3, x.now, &[7; 32], 1).unwrap();
    assert_eq!((result(&x, id2).no, x.holding(W, 3).locked), (2, 6));
    x.now = T + DAY;
    nf::pooled_strip(&mut x.s, &W, 1, &addr(2), None, 2, x.now, &[8; 32], 1).unwrap();
    assert_eq!((result(&x, id).yes, x.holding(W, 2).locked), (6, 4));
}

#[test]
fn settling_requires_strictly_lapsed_grace_and_does_not_double_release_a_seat() {
    let mut x = expiring(128);
    let settle = || S(vec![b(W), N(1), N(1)]);
    x.now = T + 500;
    x.attempt(4, 0x1809, settle(), 0x3454);
    let before = load::<ClassLife>(&x.s, &class_life(&W, 1)).unwrap().unwrap();
    assert_eq!(before.out_live, 0);
    x.now += 1;
    x.pay(4, 0x1809, settle());
    let after = load::<ClassLife>(&x.s, &class_life(&W, 1)).unwrap().unwrap();
    assert_eq!((after.out_live, &after.buckets), (1, &before.buckets));
    let term = load::<UnitTerm>(&x.s, &unit_term(&W, 1, 1)).unwrap().unwrap();
    assert_eq!((term.flags, term.term_end_ms), (3, T));
    x.attempt(4, 0x1809, settle(), 0x3454);
    x.attempt(2, 0x1806, renewal(1001), 0x3811);
    assert_eq!(load::<ClassLife>(&x.s, &class_life(&W, 1)).unwrap().unwrap(), after);
}

#[test]
fn the_storage_waiver_does_not_waive_the_archived_runtime() {
    use chain_exec::typed::Care;
    let mut x = base(Work::OPEN, vec![]);
    let mut a = work_row(&x);
    a.conservation_tier = no::tier::MUSEUM_GRADE;
    a.script_ref = [1; 32];
    let cl = NftClass { numbering: 2, ..Default::default() };
    let mut care = Care { items: 1 << 10, families: 3, ..Default::default() };
    typed::put(&mut x.s, &keys::care(&W), &care).unwrap();
    a.floor = no::floor::STORAGE_WAIVED;
    assert!(nf::script_ready(&x.s, &W, &a, 1, &cl).is_err());
    care.items |= 1 << 12;
    care.families = 1;
    typed::put(&mut x.s, &keys::care(&W), &care).unwrap();
    assert!(nf::script_ready(&x.s, &W, &a, 1, &cl).unwrap().is_none());
    a.floor = 0;
    assert!(nf::script_ready(&x.s, &W, &a, 1, &cl).is_err());
    care.families = 3;
    typed::put(&mut x.s, &keys::care(&W), &care).unwrap();
    assert!(nf::script_ready(&x.s, &W, &a, 1, &cl).unwrap().is_none());
    assert!(nf::script_ready(&x.s, &W, &a, 1, &NftClass { numbering: 3, ..cl }).is_err());
}

#[test]
fn a_first_receipt_burn_releases_its_seat_without_consulting_any_vote_book() {
    let mut x = base(Work::OPEN, vec![]);
    issued(&mut x, 2, 1, ClassLife { seats: 1, live_open: 1, life_flags: 2, ..Default::default() });
    save(&mut x.s, &unit_term(&W, 1, 1), &UnitTerm { since_ms: T - 1, content_state: 255, ..Default::default() })
        .unwrap();
    typed::put(&mut x.s, &keys::unit(&W, 1, 1), &Unit { status: Unit::PENDING, ..Default::default() }).unwrap();
    nf::burn_pending(&mut x.s, &W, 1, 1, 1, T).unwrap();
    let l = load::<ClassLife>(&x.s, &class_life(&W, 1)).unwrap().unwrap();
    let t = load::<UnitTerm>(&x.s, &unit_term(&W, 1, 1)).unwrap().unwrap();
    assert_eq!((l.live_open, l.out_live, t.term_end_ms, t.flags), (0, 0, T, 1));
}
#[path = "roles/earn.rs"]
mod earn;

#[path = "roles/admission.rs"]
mod admission;

#[path = "roles/issued.rs"]
mod issued_path;

#[path = "roles/unlock.rs"]
mod unlock;
