//! One set approves the whole firing. Only subjects that move receive
//! its authority event. The work records the skipped serials separately.
use super::*;

const FIRE: (u16, u16) = (0x1431, 2);

fn declared(x: &mut Run, set: B32, power: bool) -> B32 {
    let S(mut draft) = declaration(5, PartyIn { kind: 2, reference: set, ..Default::default() }) else {
        unreachable!()
    };
    if power {
        draft[7] = N(no::mutability::DECLARED.into());
        let L(powers) = &mut draft[11] else { unreachable!() };
        powers.push(S(vec![N(6), N(5), N(0), N(1)]));
    }
    draft[18] = N(0x07ff);
    let id = x.request(1, person(1), CREATE, S(draft), 0);
    ids::object_id(&id, 0, ids::kind::WORK)
}

fn issued(x: &mut Run, set: B32) -> B32 {
    let w = declared(x, set, false);
    let states = L(vec![S(vec![z(), z(), N(0)]); 3]);
    let edge = |from, to, trigger, arg| S(vec![N(from), N(to), N(trigger), N(arg), z()]);
    let edges = L(vec![edge(0, 1, 8, 0), edge(0, 2, 7, 1), edge(2, 0, 8, 0)]);
    let masks = L(vec![N(1), N(1), N(4)]);
    let zeros = L(vec![N(0); 3]);
    let machine = S(vec![b(w), N(2), states, edges, N(0), masks, zeros.clone(), L(vec![]), zeros]);
    x.request(1, person(1), (0x1432, 2), machine, 0);
    open(x, w);
    let (auth, _) = signed_for(&x.p.network_id, set, w, 3, 1, T + DAY, &[(0, 2), (1, 3)]);
    x.request(6, person(6), MINT, mint(w, 7, 3, auth), 0);
    w
}

#[test]
fn one_firing_spends_once_and_records_authority_only_on_selected_units() {
    approve_units(Run::new());
}

#[test]
fn first_chain_checks_the_approval_network_and_the_units_that_actually_move() {
    approve_units(crate::machine::calendar::first_chain_at_t());
}

fn approve_units(mut x: Run) {
    let set = set(&mut x);
    let w = issued(&mut x, set);
    let fire = |edge, units, approval| S(vec![b(w), N(1), N(0), N(edge), N(0), N(0xff), L(vec![]), L(units), approval]);
    // Move unit two out of the permitted source state.
    x.request(1, person(1), FIRE, fire(0, vec![N(2)], wire::empty()), 0);
    let prior = root(&x, w);
    let before = [1, 2, 3].map(|q| x.unit(w, q).history_root);
    let until = T + DAY;
    let batch = |rows| {
        let a = S(vec![N(2), N(0), z(), N(77), N(until.into()), L(rows)]);
        fire(1, vec![N(1), N(2), N(3)], a)
    };
    let act = wire::act_hash(&w, FIRE.0, FIRE.1, 0, &batch(vec![]), 9).unwrap();
    let signed = batch(approvals_for(&x.p.network_id, set, w, &act, until, &[(0, 2), (1, 3)]));
    let key = auth::spent_key(&w, &act);
    if x.p.network_id == ids::NETWORK_ID_CHAIN_1 {
        let wrong = batch(approvals(set, w, &act, until, &[(0, 2), (1, 3)]));
        x.request(6, person(6), FIRE, wrong, codes::SET_APPROVAL);
        assert_eq!(root(&x, w), prior);
        assert_eq!([1, 2, 3].map(|q| x.unit(w, q).history_root), before);
    }
    assert!(!records::exists(&x.s, &key).unwrap());
    let tx = x.request(6, person(6), FIRE, signed.clone(), 0);
    let first = x.s.get(&key).unwrap().unwrap();
    for (q, old) in [1, 2, 3].into_iter().zip(before) {
        let unit = x.unit(w, q);
        if q == 2 {
            assert_eq!((unit.state_index, unit.history_root), (1, old));
            continue;
        }
        let used = nft::event_root(&old, 83, T, &tx, &set, &act, 1, 2);
        let moved = nft::event_root(&used, 35, T, &tx, &person(6), &ZERO32, 2, 1);
        assert_eq!((unit.state_index, unit.history_root), (2, moved));
    }
    let skipped = keccak256(&[1u32.to_be_bytes().as_slice(), &2u64.to_be_bytes()].concat());
    assert_eq!(root(&x, w), nft::event_root(&prior, 89, T, &tx, &person(6), &skipped, 257, 0));

    // Restore eligibility so that replay reaches the spend check.
    x.request(1, person(1), FIRE, fire(2, vec![N(1), N(3)], wire::empty()), 0);
    let restored = [1, 2, 3].map(|q| x.unit(w, q).history_root);
    let work = root(&x, w);
    x.request(5, person(5), FIRE, signed, 0x3804);
    assert_eq!(x.s.get(&key).unwrap().unwrap(), first);
    assert_eq!(root(&x, w), work);
    assert_eq!([1, 2, 3].map(|q| x.unit(w, q).history_root), restored);
}

#[test]
fn firing_the_work_requires_the_office_and_records_both_events_on_the_work() {
    approve_work(Run::new());
}

#[test]
fn first_chain_separates_the_work_office_from_the_same_set_as_a_party() {
    approve_work(crate::machine::calendar::first_chain_at_t());
}

fn approve_work(mut x: Run) {
    let set = set(&mut x);
    let w = declared(&mut x, set, true);
    let states = L(vec![S(vec![b(MANIFEST), b([0x35; 32]), N(0)]), S(vec![b([0x55; 32]), b([0x36; 32]), N(0)])]);
    let edges = L(vec![S(vec![N(0), N(1), N(4), N(0), z()])]);
    let machine = S(vec![b(w), N(1), states, edges, N(2), L(vec![N(1)]), L(vec![N(0)]), L(vec![]), L(vec![N(0)])]);
    x.request(1, person(1), (0x1432, 2), machine, 0);
    open(&mut x, w);
    let before = root(&x, w);
    let until = T + DAY;
    let with_approvals = |rows| {
        let a = S(vec![N(2), N(0), z(), N(91), N(until.into()), L(rows)]);
        S(vec![b(w), N(0), N(0), N(0), N(0), N(0), L(vec![]), L(vec![]), a])
    };
    let network_id = x.p.network_id;
    let request = |power| {
        let h = wire::act_hash(&w, FIRE.0, FIRE.1, power, &with_approvals(vec![]), 9).unwrap();
        (h, with_approvals(approvals_for(&network_id, set, w, &h, until, &[(0, 2), (1, 3)])))
    };
    let (wrong, party) = request(0);
    x.request(6, person(6), FIRE, party, codes::SET_APPROVAL);
    assert!(!records::exists(&x.s, &auth::spent_key(&w, &wrong)).unwrap());
    assert_eq!(root(&x, w), before);
    let (h, right) = request(6);
    let tx = x.request(6, person(6), FIRE, right, 0);
    let used = nft::event_root(&before, 83, T, &tx, &set, &h, 1 + 256 * 5, 2);
    assert_eq!(root(&x, w), nft::event_root(&used, 35, T, &tx, &person(6), &ZERO32, 1, 0));
    assert!(records::exists(&x.s, &auth::spent_key(&w, &h)).unwrap());
}
