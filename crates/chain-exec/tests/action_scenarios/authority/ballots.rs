//! Exercise the class electorate without seeding WorkTerms, a VoteBook,
//! quantities, a passing vote or an authorization record.
use super::*;
use chain_exec::handlers::beyond::roles::records as roles;

fn ballot(x: &mut Run, w: B32, n: i128, until: u64) -> (B32, B32) {
    let act = wire::act_hash(&w, 0x1805, 1, 0, &write(w, n, ZERO32, until), 9).unwrap();
    let id = x.pay(7, 0x1802, S(vec![b(w), N(2), b(act), N(1)]));
    (ids::object_id(&id, 0, 0x1b07), act)
}

fn vote(x: &mut Run, id: B32) {
    x.pay(7, 0x1803, S(vec![b(id), N(1), N(0), L(vec![N(1)])]));
}

fn write(w: B32, n: i128, id: B32, until: u64) -> Value {
    field(w, 0, 0, n, S(vec![N(5), N(0), b(id), N(54), N(until.into()), L(vec![])]))
}

fn record(x: &Run, id: B32) -> roles::Ballot {
    roles::load(&x.s, &roles::ballot(&id)).unwrap().unwrap()
}

#[test]
fn a_passed_ballot_is_spent_only_by_the_approved_field_write() {
    let mut x = Run::new();
    let S(mut fields) = declaration(9, PartyIn { kind: 1, reference: person(2), ..Default::default() }) else {
        unreachable!()
    };
    fields[18] = N(0x0bff);
    let L(parties) = &mut fields[19] else { unreachable!() };
    parties.push(S(PartyIn { kind: 5, class_index: 1, a: 5001, b: 10000, ms: DAY, ..Default::default() }.to_fields()));
    let id = x.request(1, person(1), CREATE, S(fields), 0);
    let w = ids::object_id(&id, 0, ids::kind::WORK);
    x.pay(1, 0x1804, S(vec![b(w), L(vec![writer_spec(2, 1)])]));
    open(&mut x, w);
    let life = roles::load::<roles::ClassLife>(&x.s, &roles::class_life(&w, 1)).unwrap().unwrap();
    assert_eq!(life.life_flags & 2, 2);
    x.request(2, person(2), MINT, mint(w, 7, 1, wire::empty()), 0);
    let until = T + DAY;
    let (bad, wrong) = ballot(&mut x, w, 11, until);
    vote(&mut x, bad);
    x.attempt(6, 0x1805, write(w, 11, bad, until), 0x380a);
    assert_eq!(record(&x, bad).used_ms, 0);
    assert!(!records::exists(&x.s, &auth::spent_key(&w, &wrong)).unwrap());
    let (old, expired) = ballot(&mut x, w, 1, T);
    vote(&mut x, old);
    x.attempt(6, 0x1805, write(w, 1, old, T), 0x100e);
    assert_eq!(record(&x, old).used_ms, 0);
    assert!(!records::exists(&x.s, &auth::spent_key(&w, &expired)).unwrap());
    let (good, act) = ballot(&mut x, w, 1, until);
    x.attempt(6, 0x1805, write(w, 1, good, until), 0x3805);
    vote(&mut x, good);
    let before = root(&x, w);
    x.attempt(6, 0x1805, write(w, 2, good, until), 0x3805);
    assert_eq!(root(&x, w), before);
    assert_eq!(record(&x, good).used_ms, 0);
    let tx = x.pay(6, 0x1805, write(w, 1, good, until));
    assert_eq!(record(&x, good).used_ms, T);
    let initial = nft::event_root(&before, 83, T, &tx, &ZERO32, &act, 2, 5);
    assert_eq!(root(&x, w), nft::event_root(&initial, 84, T, &tx, &person(6), &ZERO32, 0, 1));
    assert!(records::exists(&x.s, &auth::spent_key(&w, &act)).unwrap());
}
