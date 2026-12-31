//! Run the ordinary first-chain definitions with synthetic dates and wallets.
//! The opening supplies funded people and, for the voting test, a TDH list.
use super::*;
use chain_tx::codes::{self, Reject};

#[path = "calendar/triggers.rs"]
mod triggers;

fn opening(clock: &chain_tx::schedule::Schedule, height: u64) -> Run {
    let mut x = Run::with_rules(10, clock.rules_at(height).unwrap().clone());
    x.height = height;
    x.now = clock.slot_start_ms(height).unwrap();
    x.p.activation_day = (clock.entries()[0].activation_time_ms / DAY).try_into().unwrap();
    x.p.epochs = chain_exec::EpochClock::of(clock).unwrap();
    assert_eq!(x.p.epochs.slot_at(x.now), Some(height));
    assert_eq!(x.p.network_id, ids::NETWORK_ID_CHAIN_1);
    assert!(!x.p.rules.action_fixture && !x.p.rules.action_prefix);
    assert!(x.p.rules.nft_limits.is_none() && x.p.rules.model_panel.is_none());
    x
}

pub(crate) fn first_chain_run() -> Run {
    let clock = crate::authority::first_chain_calendar();
    let x = opening(&clock, clock.entries().last().unwrap().activation_slot);
    assert!(actions::active(&x.p.rules));
    x
}

fn unit_at(x: &Run, w: &B32, q: u64) -> Unit {
    typed::get(&x.s, &keys::unit(w, 1, q)).unwrap()
}

pub(crate) fn first_chain_at_t() -> Run {
    let clock = crate::authority::first_chain_calendar();
    let x = opening(&clock, clock.slot_at_ms(T).unwrap());
    assert_eq!(x.now, T);
    assert!(actions::active(&x.p.rules));
    x
}

fn legacy_declaration(w: B32) -> Value {
    let states =
        L(vec![S(vec![b(builders::MANIFEST), b(builders::ROOT), N(0)]), S(vec![b([7; 32]), b([8; 32]), N(0)])]);
    let edge = |from, to| S(vec![N(from), N(to), N(3), N(0), z()]);
    S(vec![b(w), N(2), states, L(vec![edge(0, 1), edge(1, 0)])])
}

#[test]
fn first_chain_keeps_the_holder_and_machine_across_the_rule_boundary() {
    let clock = crate::authority::first_chain_calendar();
    let at = clock.entries().last().unwrap().activation_slot;
    let before = clock.rules_at(at - 1).unwrap();
    let after = clock.rules_at(at).unwrap();
    let mut x = opening(&clock, at - 7);
    let time = |h| clock.slot_start_ms(h).unwrap();
    let id = x.pay(1, 0x1407, builders::work(addr(1)).to_value());
    let w = ids::object_id(&id, 0, ids::kind::WORK);
    x.now = time(x.height);
    x.pay(1, 0x1432, legacy_declaration(w));
    let table = keys::nft_machine(&w);
    let machine = x.s.get(&table).unwrap().unwrap();
    let terms = rec::machine_terms(&w);
    assert_eq!(x.s.get(&terms).unwrap(), None);
    x.now = time(x.height);
    let S(mut class) = builders::terms(w, false, false) else { unreachable!() };
    class[10] = N(no::binding::IDENTITY.into());
    class[24] = N(4);
    x.request(1, person(1), (0x1411, 2), S(class), 0);
    let binding_key = keys::class_terms(&w, 1);
    let binding = x.s.get(&binding_key).unwrap().unwrap();
    assert_eq!(&binding[..7], &[0x17, 0x41, 0, 1, 0, 0, 4]);
    x.now = time(x.height);
    x.pay(1, 0x1410, S(vec![b(w), b(builders::MANIFEST), N(1), N(no::floor::ALWAYS_RECORDED.into()), N(1)]));
    x.now = time(x.height);
    let mint = x.pay(1, 0x1408, builders::mint(w, 1, addr(3), 1).to_value());
    assert_eq!(unit_at(&x, &w, 1).status, Unit::PENDING);
    x.now = time(x.height);
    x.request(3, ZERO32, (0x1413, 1), S(vec![b(ids::receipt_id(&mint, 1)), N(0)]), 0);
    let previous = |i| S(vec![b(w), N(1), N(1), N(i), N(0)]);
    x.now = time(x.height);
    x.pay(3, 0x1431, previous(0));
    let title = unit_at(&x, &w, 1);
    assert_eq!((title.holder, title.state_index), (addr(3), 1));
    assert_eq!(x.height, at);

    let roots = x.s.roots();
    x.p.rules = after.clone();
    x.now = time(at);
    assert_eq!(x.p.epochs.slot_at(x.now), Some(at));
    assert_eq!(x.s.roots(), roots);
    // An ordinary v1 table is never a v2 grant. Neither a v2 request
    // nor the maker of the work can exercise the holder's v1 right.
    let newer = on(w, fire(1, 1, &[], &[1]));
    let signed = x.signed_request(3, person(3), (0x1431, 2), newer.clone());
    let bytes = signed.encode().unwrap();
    // Only the exact v1 pair selects the earlier joint registry.
    assert_eq!(SignedTx::decode_admitted(&bytes, before), Err(Reject::new(codes::UNKNOWN_OP)));
    assert_eq!(SignedTx::decode_admitted(&bytes, after).unwrap(), signed);
    run(&mut x, 3, newer, codes::NOT_FOUND);
    x.now = time(x.height);
    x.attempt(1, 0x1431, previous(1), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(unit_at(&x, &w, 1), title);
    x.now = time(x.height);
    x.pay(3, 0x1431, previous(1));
    let reverted = unit_at(&x, &w, 1);
    assert_eq!((reverted.holder, reverted.state_index), (addr(3), 0));
    assert_ne!(reverted.history_root, title.history_root);
    assert_eq!(x.s.get(&table).unwrap().unwrap(), machine);
    assert_eq!(x.s.get(&terms).unwrap(), None);

    // The same people may now declare a v2 machine on a new work.
    // The work state changes what is shown without changing ownership.
    x.now = time(x.height);
    let start = x.now;
    let next = signed_draft(&mut x);
    let mut graph = declaration(2, &[0, 0, 0, 0, 4], &[(0, 1, 9, 0), (2, 3, 3, 0)]);
    record(&mut graph)[6] = array(&[0u8, 2]);
    record(&mut graph)[7] = L(vec![S(vec![N(1), N(2), N(4)])]);
    let next_decl = x.signed_request(1, person(1), (0x1432, 2), on(next, graph.clone()));
    let bytes = next_decl.encode().unwrap();
    assert_eq!(SignedTx::decode_admitted(&bytes, before), Err(Reject::new(codes::UNKNOWN_OP)));
    assert_eq!(SignedTx::decode_admitted(&bytes, after).unwrap(), next_decl);
    signed_open(&mut x, next, graph, None);
    x.now = time(x.height);
    let issued = x.now;
    mint_to(&mut x, next, 3, 1);
    mint_to(&mut x, next, 4, 1);
    let declared = rec::machine_terms(&next);
    let encoded = x.s.get(&declared).unwrap().unwrap();
    assert_eq!(&encoded[..4], &[0x1b, 2, 0, 1]);
    assert_eq!(machine_api::unit_shows(&x.s, &next, 1, 1, x.now).unwrap(), 2);
    let enter = |who| on(next, fire(1, 2, &[issued], &[who]));
    run(&mut x, 3, enter(1), 0x3455);
    let control = || on(next, fire(0, 0, &[start], &[]));
    run(&mut x, 3, control(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    x.now = time(x.height);
    run(&mut x, 1, control(), 0);
    assert_eq!(machine_api::unit_shows(&x.s, &next, 1, 1, x.now).unwrap(), 4);
    assert_eq!(machine_api::unit_state_at(&x.s, &next, 1, 1, x.now).unwrap(), (2, issued));
    let titles = |x: &Run| [1, 2].map(|q| unit_at(x, &next, q));
    let original = titles(&x);
    run(&mut x, 3, on(next, fire(1, 2, &[issued, issued], &[1, 2])), codes::NOT_AUTHORIZED_FOR_OBJECT);
    run(&mut x, 3, on(next, fire(1, 4, &[], &[1])), 0x3454);
    x.attempt(3, 0x1431, on(next, previous(1)), 0x3803);
    assert_eq!(titles(&x), original);
    x.now = time(x.height);
    run(&mut x, 3, enter(1), 0);
    let [one, two] = titles(&x);
    assert_eq!((one.holder, one.state_index, two), (addr(3), 3, original[1].clone()));
    assert_eq!(machine_api::unit_shows(&x.s, &next, 1, 1, x.now).unwrap(), 3);
    assert_eq!(unit_at(&x, &w, 1), reverted);
    assert_eq!(x.s.get(&binding_key).unwrap().unwrap(), binding);
    assert_eq!(x.s.get(&table).unwrap().unwrap(), machine);
    assert_eq!(x.s.get(&terms).unwrap(), None);
}
