//! Signed machine prerequisites on the first-chain calendar.
use super::*;

fn bind(body: &mut Value, index: usize, value: B32) {
    record(&mut record(&mut record(body)[3])[index])[4] = b(value);
}

#[test]
fn first_chain_uses_held_time_group_history_and_the_settled_result() {
    use chain_tx::{
        ops::Op,
        wave_ops::{self as wo, group},
    };

    let mut x = first_chain_at_t();
    let step = u64::from(x.p.slot_ms);
    // The same opening TDH list as the voting scenarios. The decision,
    // submission, votes, count and both group versions are transactions.
    x.funded_day();
    let decision = crate::waves::open_ranked(&mut x);
    let member = |who| wo::Member { kind: group::PRINCIPAL, value: person(who) };
    let create = Op::GroupCreate(wo::GroupCreate {
        visibility: 1,
        predicate_mode: group::LIST_ONLY,
        includes: vec![member(1)],
        ..Default::default()
    });
    let group = ids::object_id(&x.previous(2, &create, 0), 0, ids::kind::GROUP);
    let w = signed_draft(&mut x);
    let mut body =
        declaration(3, &[0; 6], &[(0, 1, 1, T + 2 * step), (1, 2, 5, T + DAY), (3, 4, 2, 2 * step), (4, 5, 6, 1)]);
    bind(&mut body, 1, decision);
    bind(&mut body, 3, group);
    signed_open(&mut x, w, body, None);
    x.now += step;
    mint_to(&mut x, w, 1, 1);
    mint_to(&mut x, w, 2, 1);
    let replace = Op::GroupReplace(wo::GroupReplace {
        group_id: group,
        expected_version: 1,
        predicate_mode: group::LIST_ONLY,
        includes: vec![member(2)],
        ..Default::default()
    });
    x.previous(2, &replace, 0);
    let at = on(w, fire(0, 0, &[], &[]));
    let aged = on(w, fire(2, 3, &[], &[1, 2]));
    run(&mut x, 3, at.clone(), 0x3455);
    x.now = T + 2 * step;
    run(&mut x, 3, at, 0);
    run(&mut x, 3, aged.clone(), 0x3455);
    x.now = T + 3 * step;
    run(&mut x, 3, aged, 0);
    run(&mut x, 3, on(w, fire(3, 4, &[], &[2])), 0x3455);
    run(&mut x, 3, on(w, fire(3, 4, &[], &[1, 2])), 0);
    assert_eq!(unit_at(&x, &w, 1).state_index, 5);
    assert_eq!(unit_at(&x, &w, 2).state_index, 4);

    let mut proof = on(w, fire(1, 1, &[], &[]));
    record(&mut proof)[4] = N((T + DAY).into());
    run(&mut x, 4, proof.clone(), 0x3455);
    let (time, _) = crate::waves::win(&mut x, decision, [55; 32]);
    let mut wrong = proof.clone();
    record(&mut wrong)[4] = N((time + step).into());
    run(&mut x, 4, wrong, 0x3455);
    run(&mut x, 4, proof, 0);
    assert_eq!(machine_api::work_state_at(&x.s, &w, x.now).unwrap(), (2, time));
}

#[test]
fn first_chain_lazy_time_and_field_edges_follow_their_own_subjects() {
    use chain_tx::beyond::authority::PartyIn;
    let mut x = first_chain_run();
    let start = x.now;
    let step = u64::from(x.p.slot_ms);
    let chain_tx::ops::Op::WorkCreate(mut d) = builders::work(addr(1)) else { unreachable!() };
    d.mutability = no::mutability::FROZEN;
    let mut f = d.to_fields();
    f[11] = L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)])]);
    let writer = PartyIn { kind: 1, reference: person(3), ..Default::default() };
    f.extend([N(8), N(0x1fff), L(vec![S(writer.to_fields())])]);
    let id = x.request(1, person(1), (0x1407, 2), S(f), 0);
    let w = ids::object_id(&id, 0, ids::kind::WORK);
    let fields = S(vec![b(w), L(vec![field_spec(1, 4, 1), field_spec(2, 1, 2)])]);
    x.pay(1, 0x1804, fields);
    let mut graph =
        declaration(4, &[0; 6], &[(0, 1, 10, 2 * step), (1, 2, 11, start + 3 * step), (2, 3, 15, 0), (4, 5, 13, 0)]);
    bind(&mut graph, 3, chain_tx::hash::uint_word(1));
    signed_open(&mut x, w, graph, None);
    x.now += step;
    mint_to(&mut x, w, 3, 1);
    mint_to(&mut x, w, 4, 1);
    assert_eq!(machine_api::reading_units_ru(&x.s, &w, 2).unwrap(), 9_000);
    x.pay(3, 0x1805, on(w, field(0, start + 4 * step, 0)));
    x.pay(3, 0x1805, on(w, field(1, 5, 0)));
    assert_eq!(machine_api::unit_state_at(&x.s, &w, 1, 1, x.now).unwrap(), (5, x.now));
    assert_eq!(machine_api::unit_state_at(&x.s, &w, 1, 2, x.now).unwrap(), (4, x.now));
    let settle = |c, q| S(vec![b(w), N(c), N(q)]);
    x.pay(4, 0x1809, settle(1, 1));
    x.attempt(4, 0x1809, settle(1, 2), 0x3454);
    assert_eq!(unit_at(&x, &w, 1).state_index, 5);
    assert_eq!(unit_at(&x, &w, 2).state_index, 4);
    for (i, index) in [(1, 0), (2, 1), (3, 2), (4, 3)] {
        x.now = start + i * step;
        let since = if index == 0 { start } else { x.now };
        assert_eq!(machine_api::work_state_at(&x.s, &w, x.now).unwrap(), (index, since));
    }
    x.now += step;
    x.pay(4, 0x1809, settle(0, 0));
    x.attempt(4, 0x1809, settle(0, 0), 0x3454);
    let stored = rec::load::<rec::MachineTerms>(&x.s, &rec::machine_terms(&w)).unwrap().unwrap();
    assert_eq!(stored.work_since_ms, start + 4 * step);
}
