//! A retained transition must prove the same key and value as a state
//! that committed its writes, even when only a witness is present.

use chain_state::{keys, Diff, Prepared, RootClass, State, StateError, StateView, StateWrite};
use std::collections::BTreeSet;

fn value(key: &[u8], tag: u8) -> Vec<u8> {
    // Exercise the state layer only, with the family's prefix and version.
    vec![key[0], key[1], 0, 1, tag]
}

fn seeded() -> State {
    let mut state = State::new();
    for key in [keys::champion(&[1; 32]), keys::champion(&[2; 32]), keys::randao_mix(1), keys::randao_mix(2)] {
        state.set(&key, value(&key, 10)).unwrap();
    }
    state
}

fn check(post: &State, prepared: &Prepared, key: &[u8]) {
    assert_eq!(prepared.roots(), post.roots());
    let proof = prepared.prove(key).unwrap();
    assert_eq!(proof, post.prove(key).unwrap());
    assert_eq!(proof.state_key, key);
    assert_eq!(proof.value, post.get(key).unwrap());
    let (app, registration) = prepared.roots();
    let (right, wrong) = match keys::class_of(key) {
        RootClass::App => (app, registration),
        RootClass::Registration => (registration, app),
    };
    proof.verify(&right).unwrap();
    assert!(proof.verify(&wrong).is_err());
}

#[test]
fn changed_unchanged_deleted_and_absent_keys_match_the_committed_state() {
    let mut state = seeded();
    let mut diff = Diff::new();
    for k in [keys::champion(&[1; 32]), keys::randao_mix(1)] {
        diff.insert(k.clone(), Some(value(&k, 11)));
    }
    for k in [keys::champion(&[2; 32]), keys::randao_mix(2)] {
        diff.insert(k, None);
    }
    for k in [keys::champion(&[3; 32]), keys::randao_mix(3)] {
        diff.insert(k.clone(), Some(value(&k, 12)));
    }
    for k in [keys::champion(&[4; 32]), keys::randao_mix(4)] {
        state.set(&k, value(&k, 13)).unwrap();
    }
    let prepared = state.prepare(diff).unwrap();
    let original = state.roots();
    let key = keys::champion(&[1; 32]);
    assert_eq!(prepared.over_get(&key).unwrap(), Some(value(&key, 10)));
    assert_eq!(prepared.prove(&key).unwrap().value, Some(value(&key, 11)));
    assert_eq!(prepared.over_roots(), original);
    assert_eq!(state.roots(), original);
    state.commit(prepared.clone()).unwrap();
    for i in 1..=5 {
        check(&state, &prepared, &keys::champion(&[i; 32]));
        check(&state, &prepared, &keys::randao_mix(u64::from(i)));
    }
}

#[test]
fn sibling_and_later_writes_cannot_relabel_a_retained_proof() {
    let mut state = seeded();
    let key = keys::st_store(&[7; 32]);
    let one = state.prepare(Diff::from([(key.clone(), Some(value(&key, 1)))])).unwrap();
    let other = state.prepare(Diff::from([(key.clone(), Some(value(&key, 2)))])).unwrap();
    assert_eq!(one.over_roots(), other.over_roots());
    let held = one.prove(&key).unwrap();
    let sibling = other.prove(&key).unwrap();
    held.verify(&one.roots().0).unwrap();
    sibling.verify(&other.roots().0).unwrap();
    assert!(held.verify(&other.roots().0).is_err());
    assert!(sibling.verify(&one.roots().0).is_err());
    state.commit(other.clone()).unwrap();
    check(&state, &other, &key);
    state.set(&key, value(&key, 3)).unwrap();
    assert!(held.verify(&state.roots().0).is_err());
    assert!(sibling.verify(&state.roots().0).is_err());
    assert_eq!(one.prove(&key).unwrap(), held);
    assert_eq!(other.prove(&key).unwrap(), sibling);
}

#[test]
fn omitted_witness_entries_are_unavailable_but_proved_absence_survives() {
    let state = seeded();
    let known = keys::champion(&[1; 32]);
    let missing = keys::champion(&[9; 32]);
    let mix = keys::randao_mix(1);
    let wanted = BTreeSet::from([known.clone(), missing.clone(), mix.clone()]);
    let mut witness = state.witness(&wanted);
    let changes = Diff::from([(known.clone(), Some(value(&known, 33)))]);
    let full = state.prepare(changes.clone()).unwrap();
    let partial = witness.prepare(changes).unwrap();
    assert_eq!(partial.roots(), full.roots());
    witness.commit(partial.clone()).unwrap();
    for key in &wanted {
        check(&witness, &partial, key);
        assert_eq!(partial.prove(key), full.prove(key));
    }
    assert!(partial.prove(&missing).unwrap().value.is_none());
    for key in [keys::champion(&[2; 32]), keys::randao_mix(2)] {
        assert!(full.prove(&key).unwrap().value.is_some());
        assert!(partial.prove(&key).is_err());
        assert_eq!(partial.prove(&key), witness.prove(&key));
    }
}

#[test]
fn malformed_keys_receive_the_ordinary_state_error() {
    let state = seeded();
    let prepared = state.prepare(Diff::new()).unwrap();
    for key in [Vec::new(), vec![0], vec![0; chain_state::state::MAX_STATE_KEY + 1]] {
        assert_eq!(prepared.prove(&key), state.prove(&key));
        let expected = if key.len() < 2 { StateError::BadKey } else { StateError::TooLarge };
        assert_eq!(prepared.prove(&key), Err(expected));
    }
}

#[test]
fn an_empty_transition_can_prove_absence_in_both_trees() {
    let state = State::new();
    let prepared = state.prepare(Diff::new()).unwrap();
    for key in [keys::champion(&[8; 32]), keys::randao_mix(6)] {
        check(&state, &prepared, &key);
        assert!(prepared.prove(&key).unwrap().value.is_none());
    }
}
