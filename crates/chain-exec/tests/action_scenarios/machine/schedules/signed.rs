use super::*;
use chain_tx::beyond::authority::PartyIn;

#[path = "reach.rs"]
mod reach;

fn bound(f: u32) -> Reject {
    Reject::field(chain_tx::codes::FIELD_BOUND, f, 0)
}
fn create(n: u8) -> Value {
    let chain_tx::ops::Op::WorkCreate(mut d) = builders::work(addr(1)) else { unreachable!() };
    d.mutability = no::mutability::FROZEN;
    let mut f = d.to_fields();
    f[11] = L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)])]);
    let parties =
        (1..=n).map(|i| S(PartyIn { kind: 1, reference: person(i), ..Default::default() }.to_fields())).collect();
    f.extend([N(8), N(0x1fff), L(parties)]);
    S(f)
}

fn both(n: u128) -> Value {
    let mut body = declaration(4, &[0; 13], &[(0, 1, 8, 0), (4, 5, 3, 0)]);
    record(&mut body)[6] = array(&[0u8, 4]);
    record(&mut body)[7] = L((0..n).map(|j| S(vec![N(j / 9), N(4 + j % 9), N(4)])).collect());
    body
}

fn fire_at_bound(x: &mut Run, body: Value) -> u64 {
    use chain_tx::{codes, work};
    let principal = person(1);
    let pair = (0x1431, 2);
    let tx = x.signed_request(1, principal, pair, body.clone());
    let block = Block { height: x.height, time_ms: x.now };
    let (a, _) = tx::admit_signed_at(&x.s, &tx.encode().unwrap(), &x.p.rules, &block, &Native).unwrap();
    let stored = tx::stored_for_admission(&x.s, &a.op, &principal).unwrap();
    let ceiling =
        work::admission_bound_for_header(&a.op, &tx.signatures, &x.p.rules, false, &stored, &tx.header).unwrap();
    let repeated = Reject::header(codes::NONCE, 7);
    let roots = x.s.roots();
    let short = x.signed_with_work(1, principal, pair, body.clone(), ceiling - 1);
    x.submit_signed(1, short, Expected::Uncharged(Reject::header(codes::WORK_EXHAUSTED, 14)), None, repeated);
    assert_eq!(roots, x.s.roots());
    let exact = x.signed_with_work(1, principal, pair, body, ceiling);
    x.submit_signed(1, exact, Some(0), None, repeated);
    ceiling
}

fn exercise_limits(x: &mut Run, n: u8, rows: u128, step: u64) -> u64 {
    let start = x.now;
    x.uncharged(1, person(1), (0x1407, 2), create(n + 1), bound(20));
    let id = x.request(1, person(1), (0x1407, 2), create(n), 0);
    let w = ids::object_id(&id, 0, ids::kind::WORK);
    assert_eq!(auth::terms(&x.s, &w).unwrap().parties.len(), usize::from(n));
    let fields = |k| S(vec![b(w), L((1..=k).map(|i| field_spec(1, 1, i)).collect())]);
    x.uncharged(1, person(1), (0x1804, 1), fields(n + 1), bound(2));
    x.pay(1, 0x1804, fields(n));
    x.uncharged(1, person(1), (0x1432, 2), on(w, both(rows + 1)), bound(8));
    signed_open(x, w, both(rows), None);
    let t: rec::MachineTerms = rec::load(&x.s, &rec::machine_terms(&w)).unwrap().unwrap();
    assert_eq!(t.derive.len(), rows as usize);
    x.now = start + step;
    let body = on(w, fire(0, 0, &[start], &[]));
    let first = 5_000 + 1_000 * u64::from(n);
    assert_eq!(chain_tx::beyond::machine::admission_extra(0x1431, &body, &x.p.rules), Some(first + 2_500));
    let ceiling = fire_at_bound(x, body);
    assert_eq!(machine_api::work_state_at(&x.s, &w, x.now).unwrap(), (1, start + step));
    ceiling
}

#[test]
fn first_chain_prices_the_machine_at_the_registered_limit() {
    let mut x = crate::machine::calendar::first_chain_run();
    let step = u64::from(x.p.slot_ms);
    let ceiling = exercise_limits(&mut x, 8, 32, step);
    assert_eq!(ceiling, 3_084_800);
    println!("FIRST_CHAIN_DRAFT|8|8|32|{ceiling}");
}

#[test]
fn parties_fields_and_derivations_use_the_signed_drafts_calendar() {
    let mut baseline = None;
    for (profile, n, rows) in [(None, 8, 32), (Some(Profile::Launch), 8, 32), (Some(Profile::Restricted), 1, 0)] {
        let mut x = Run::with_rules(10, profile.map_or_else(|| actions::rules(&actions::clock_genesis()), rules));
        let ceiling = exercise_limits(&mut x, n, rows, 10);
        // Explicit launch limits must replay the ordinary requests
        // without altering the resulting state or the charges.
        match profile {
            None => baseline = Some((x.s.roots(), ceiling)),
            Some(Profile::Launch) => assert_eq!(baseline, Some((x.s.roots(), ceiling))),
            Some(Profile::Restricted) => assert_eq!(ceiling + 7_000, baseline.as_ref().unwrap().1),
        }
        println!("NFT_DRAFT|{profile:?}|{n}|{n}|{rows}|{ceiling}");
    }
}
