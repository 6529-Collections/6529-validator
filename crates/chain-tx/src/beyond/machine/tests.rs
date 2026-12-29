use super::*;
use crate::schema::Value::{List as L, Struct as S, Uint as U};
fn cell(flags: u8) -> Value {
    S(vec![Value::b32(&ZERO32), Value::b32(&ZERO32), U(flags.into())])
}
fn row(from: u8, to: u8, k: u8, a: u64) -> Value {
    S(vec![U(from.into()), U(to.into()), U(k.into()), U(a.into()), Value::b32(&ZERO32)])
}
fn valid() -> Vec<Value> {
    vec![
        Value::b32(&[1; 32]),
        U(3),
        L(vec![cell(0), cell(0x20), cell(0), cell(1), cell(0)]),
        L(vec![row(0, 1, 8, 0), row(2, 3, 3, 0), row(3, 2, 3, 0)]),
        U(2),
        L(vec![U(1), U(20), U(8)]),
        L(vec![U(0), U(1), U(0)]),
        L(vec![S(vec![U(1), U(3), U(4)])]),
        L(vec![U(0), U(1), U(0)]),
    ]
}
fn parse(v: Vec<Value>) -> Result<Declaration, Reject> {
    let mut rules = Rules::v1([1; 32]);
    rules.max_machine_states = 16;
    rules.max_machine_transitions = 32;
    declaration(&S(v), &rules)
}

#[test]
fn sources_guards_and_derivations_respect_both_parts() {
    assert_eq!(parse(valid()).unwrap().sources, vec![1, 20, 8]);
    for (index, bad, field, pos) in [
        (0, Value::b32(&ZERO32), 1, 0),
        (4, U(0), 5, 0),
        (5, L(vec![U(1)]), 6, 0),
        (5, L(vec![U(1), U(0), U(8)]), 6, 2),
        (5, L(vec![U(1), U(12), U(8)]), 6, 2),
        (5, L(vec![U(1), U(36), U(8)]), 6, 2),
        (5, L(vec![U(5), U(20), U(8)]), 6, 1),
        (6, L(vec![U(0), U(4), U(0)]), 7, 2),
        (6, L(vec![U(1), U(1), U(0)]), 7, 1),
        (7, L(vec![S(vec![U(1), U(3), U(4)]), S(vec![U(1), U(3), U(3)])]), 8, 2),
        (7, L(vec![S(vec![U(0), U(1), U(4)])]), 8, 1),
        (8, L(vec![U(1), U(1), U(0)]), 9, 1),
    ] {
        let mut v = valid();
        v[index] = bad;
        assert_eq!(parse(v), Err(rule(field, pos)));
    }
}
#[test]
fn no_exit_from_final_or_vacant_no_backward_fact_or_lazy_cycle() {
    for (index, f) in [(0, 32), (2, 8), (0, 4), (3, 16), (4, 128)] {
        let mut v = valid();
        let Value::List(xs) = &mut v[2] else { unreachable!() };
        xs[index] = cell(f);
        assert_eq!(parse(v), Err(rule(3, index as u32 + 1)));
    }
    let mut v = valid();
    v[3] = L(vec![row(0, 1, 8, 0), row(2, 3, 1, 1), row(3, 2, 3, 0)]);
    assert_eq!(parse(v.clone()), Err(rule(4, 2)));
    v[3] = L(vec![row(0, 1, 8, 0), row(2, 3, 10, 1), row(3, 4, 11, 50)]);
    v[6] = L(vec![U(0); 3]);
    v[8] = L(vec![U(0); 3]);
    assert_eq!(parse(v.clone()), Err(rule(4, 0)));
    v[5] = L(vec![U(1), U(4), U(8)]);
    assert!(parse(v).is_ok());
}

#[test]
fn firing_is_sorted_and_the_entry_times_match_the_subjects() {
    let mut a = vec![
        Value::b32(&[1; 32]),
        U(2),
        U(0),
        U(0),
        U(0),
        U(255),
        L(vec![U(9), U(9)]),
        L(vec![U(2), U(3)]),
        crate::beyond::authority::empty(),
    ];
    assert_eq!(fire(&S(a.clone())).unwrap().serials, vec![2, 3]);
    a[7] = L(vec![U(2), U(2)]);
    assert_eq!(fire(&S(a.clone())), Err(rule(8, 2)));
    a[7] = L(vec![U(2)]);
    assert_eq!(fire(&S(a.clone())), Err(rule(7, 0)));
    a[7] = L(vec![]);
    assert_eq!(fire(&S(a.clone())), Err(rule(8, 0)));
    a[1] = U(0);
    a[6] = L(vec![U(9)]);
    assert!(fire(&S(a.clone())).is_ok());
    a[2] = U(1);
    assert_eq!(fire(&S(a)), Err(rule(3, 0)));
}
