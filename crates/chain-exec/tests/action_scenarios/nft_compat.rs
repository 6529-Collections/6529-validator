//! Compatibility between existing operations and the private work extensions.
//! Signed declarations and mints supply each ingredient and exported unit.
//! Bridge tests start from a synthetic registry and mirror lines.
use super::*;
use chain_exec::{
    handlers::{
        beyond::{authority as auth, roles::records as rec},
        nft_rights::identity::no_grant,
    },
    typed::{EthLine, Unit},
};
use chain_state::state::StateWrite;
use chain_tx::{beyond::authority as wire, codes, nft_rights as rights, r19_bridge as bridge};

#[path = "nft_compat/capped.rs"]
mod capped;
#[path = "nft_compat/lifecycle.rs"]
mod lifecycle;
#[path = "nft_compat/stops.rs"]
mod stops;
pub(super) use capped::{purchased_window, returned_cap};

fn accept(x: &mut Run, w: B32) {
    let digest = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    let work = typed::get::<Work, _>(&x.s, &keys::work(&w)).unwrap();
    let open = S(vec![b(w), b(nft_builders::MANIFEST), N(1), N(work.floor.into()), N(1), b(digest)]);
    x.request(1, person(1), (0x1410, 2), open, 0);
}

pub(super) fn collective() -> (Run, B32, B32) {
    let mut x = Run::new();
    let declaration = S(vec![N(2), L(vec![b(person(2)), b(person(3)), b(person(4))]), Value::Bytes(vec![])]);
    let set = ids::object_id(&x.pay(1, 0x1464, declaration), 0, 0x1767);
    let party = wire::PartyIn { kind: 2, reference: set, ..Default::default() };
    let S(mut fields) = nft_builders::work(addr(1)).to_value() else { unreachable!() };
    fields[11] =
        L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)]), S(vec![N(12), N(5), N(0), N(1)])]);
    fields.extend([N(1), N(0x13ff), L(vec![S(party.to_fields())])]);
    let tx = x.request(1, person(1), (0x1407, 2), S(fields), 0);
    let w = ids::object_id(&tx, 0, ids::kind::WORK);
    let mut f = super::classes::extended(nft_builders::terms(w, false, false));
    f[10] = N(no::binding::IDENTITY.into());
    f[24] = N(4);
    f[41] = N(DAY.into());
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    accept(&mut x, w);
    (x, w, set)
}

pub(super) fn approved(set: B32, w: B32, nonce: u64, origin: Option<B32>) -> (Value, B32) {
    let until = T + DAY;
    let action = |rows| {
        let approval = S(vec![N(2), N(0), z(), N(nonce.into()), N(until.into()), L(rows)]);
        match origin {
            None => S(vec![b(w), N(1), N(255), N(1), N(0), approval]),
            Some(id) => S(vec![N(1), b(w), N(7), N(1), N(255), approval, b(id)]),
        }
    };
    let (code, version) = if origin.is_some() { (0x1415, 3) } else { (0x1446, 2) };
    let act = wire::act_hash(&w, code, version, 12, &action(vec![]), 6).unwrap();
    let digest = wire::set_digest(&actions::NET, &set, &w, &act, until);
    let signatures = [2, 3]
        .into_iter()
        .enumerate()
        .map(|(pos, i)| {
            let sig = wallet(i).sign(&digest);
            S(vec![
                N(pos as u128),
                Value::Bytes(sig[..32].to_vec()),
                Value::Bytes(sig[32..64].to_vec()),
                N(sig[64].into()),
            ])
        })
        .collect();
    (action(signatures), act)
}

#[test]
fn the_courier_cannot_undo_a_collective_release_or_reuse_its_approval() {
    let (mut x, w, set) = collective();
    let k = keys::class_terms(&w, 1);
    let initial = x.s.get(&k).unwrap().unwrap();
    assert_eq!(&initial[4..7], &[0, 10, 4]);
    let (open, act) = approved(set, w, 1, None);
    x.request(1, person(1), (0x1446, 1), S(vec![b(w), N(1), N(255), N(1), N(0)]), codes::POWER_NOT_HELD);
    let id = x.request(1, person(1), (0x1446, 2), open.clone(), 0);
    assert!(records::exists(&x.s, &auth::spent_key(&w, &act)).unwrap());
    let pending = x.s.get(&k).unwrap().unwrap();
    assert_eq!(&pending[79..111], &set);
    assert_eq!(&pending[111..143], &ZERO32);
    assert_eq!(&pending[164..], &id);
    assert_eq!(no_grant(&x.s, &x.p.rules, &w, 1).unwrap(), 4);
    x.request(5, person(5), (0x1446, 2), open, 0x3804);
    let legacy = S(vec![N(1), b(w), N(7), N(1), N(255), b(id)]);
    x.request(1, person(1), (0x1415, 2), legacy, 0x1004);
    let (wrong, wrong_act) = approved(set, w, 2, Some([77; 32]));
    x.request(5, person(5), (0x1415, 3), wrong, 0x341f);
    assert!(!records::exists(&x.s, &auth::spent_key(&w, &wrong_act)).unwrap());
    assert_eq!(x.s.get(&k).unwrap().unwrap(), pending);
    let (cancel, cancel_act) = approved(set, w, 2, Some(id));
    let S(mut stale) = cancel.clone() else { unreachable!() };
    stale[6] = b([66; 32]);
    x.request(5, person(5), (0x1415, 3), S(stale), codes::SET_APPROVAL);
    x.request(5, person(5), (0x1415, 3), cancel.clone(), 0);
    assert_eq!(x.s.get(&k).unwrap().unwrap(), initial);
    assert!(records::exists(&x.s, &auth::spent_key(&w, &cancel_act)).unwrap());
    x.request(1, person(1), (0x1415, 3), cancel, 0x3804);
}

fn recipe_with(w: B32, inputs: &[B32]) -> Value {
    S(vec![
        b(w),
        L(inputs.iter().map(|id| S(vec![N(1), b(*id), N(1), N(0), N(1)])).collect()),
        L(vec![S(vec![N(1), N(1)])]),
        N(0),
        N(0),
        N(0),
        L(vec![N(10000)]),
    ])
}
fn fire(w: B32, q: u128) -> Value {
    S(vec![b(w), N(1), L(if q == 0 { vec![] } else { vec![N(q)] })])
}

#[test]
fn recipe_counts_the_issue_and_refuses_before_spending_the_next_ingredient() {
    let mut x = Run::new();
    let ingredient = lifecycle::ingredient(&mut x, false, false);
    let S(mut fields) = nft_builders::work(addr(1)).to_value() else { unreachable!() };
    fields[11] = L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)])]);
    fields.extend([N(1), N(0x03ff), L(vec![])]);
    let tx = x.request(1, person(1), (0x1407, 2), S(fields), 0);
    let w = ids::object_id(&tx, 0, ids::kind::WORK);
    let mut f = super::classes::extended(nft_builders::terms(w, false, false));
    f[3] = N(no::supply::RECIPE.into());
    f[11] = N(no::sale::RECIPE.into());
    f[52] = N(DAY.into());
    f[53] = N(1);
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    accept(&mut x, w);
    x.attempt(2, rights::DECLARE, recipe_with(w, &[ingredient]), codes::POWER_NOT_HELD);
    x.pay(1, rights::DECLARE, recipe_with(w, &[ingredient]));
    x.request(1, person(1), (rights::RUN, 1), fire(w, 1), 0);
    assert_eq!(x.unit(ingredient, 1).status, Unit::BURNED);
    assert_eq!(x.unit(w, 1).holder, addr(1));
    let life: rec::ClassLife = rec::load(&x.s, &rec::class_life(&w, 1)).unwrap().unwrap();
    assert_eq!(life.live_open, 1);
    assert_eq!(life.period_minted, 1);
    let first: rec::UnitTerm = rec::load(&x.s, &rec::unit_term(&w, 1, 1)).unwrap().unwrap();
    assert_eq!(first.since_ms, T);
    let before = x.unit(ingredient, 2);
    let entry = x.s.get(&keys::recipe(&w, 1)).unwrap();
    x.request(1, person(1), (rights::RUN, 1), fire(w, 2), 0x380d);
    assert_eq!(x.unit(ingredient, 2), before);
    assert_eq!(x.s.get(&keys::recipe(&w, 1)).unwrap(), entry);
    assert!(!records::exists(&x.s, &rec::unit_term(&w, 1, 2)).unwrap());
    x.now += DAY;
    x.request(1, person(1), (rights::RUN, 1), fire(w, 2), 0);
    assert_eq!(x.unit(w, 2).holder, addr(1));
    assert_eq!(x.unit(ingredient, 2).status, Unit::BURNED);
}

#[test]
fn both_kinds_of_recipe_input_must_be_allowed_to_leave() {
    for pooled in [true, false] {
        let mut x = Run::new();
        let input = lifecycle::ingredient(&mut x, pooled, true);
        let output = lifecycle::declare_output(&mut x, 0, &[input]);
        x.request(1, person(1), (rights::RUN, 1), fire(output, if pooled { 0 } else { 1 }), 0x3843);
        assert_eq!(x.holding(input, 1).quantity, 3);
        assert_eq!(x.holding(output, 1).quantity, 0);
        if !pooled {
            assert_eq!(x.unit(input, 1).holder, addr(1));
        }
    }
}

#[test]
fn a_work_without_composition_cannot_declare_a_recipe_or_slots() {
    let mut x = Run::new();
    let input = lifecycle::ingredient(&mut x, false, false);
    let w = lifecycle::draft_with_features(&mut x, 0, 0x26ff);
    let slot = S(vec![b(w), L(vec![S(vec![N(3), L(vec![S(vec![b(input), N(1)])])])]), N(0)]);
    x.attempt(1, rights::COMPOSE, slot, 0x3801);
    let fields = super::classes::extended(nft_builders::terms(w, false, false));
    let mut recipe = fields.clone();
    recipe[3] = N(no::supply::RECIPE.into());
    recipe[11] = N(no::sale::RECIPE.into());
    x.request(1, person(1), (0x1411, 3), S(recipe), 0x3801);
    x.request(1, person(1), (0x1411, 3), S(fields), 0);
    accept(&mut x, w);
    x.attempt(1, rights::DECLARE, recipe_with(w, &[input]), 0x3801);
    assert!(!records::exists(&x.s, &keys::compose(&w)).unwrap());
    assert!(!records::exists(&x.s, &keys::recipe(&w, 1)).unwrap());
}

// The mirror and registry lines are synthetic initial test data.
fn bridge_lines(x: &mut Run) {
    for (n, role) in [(1, 6), (2, 8), (3, 8)] {
        typed::put(
            &mut x.s,
            &keys::eth_line(n),
            &EthLine { role, account: [n as u8; 20], state: 2, from_block: 65, ..Default::default() },
        )
        .unwrap();
    }
    x.s.set(&[0xe1, 0x83, 1], vec![0xe1, 0x83, 0, 1, 0, 2, 0, 3, 0, 1, 0x51, 0x80, 0]).unwrap();
    x.p.rules.outbox_value_register = 1;
}

#[test]
fn export_requires_an_unanchored_class_for_numbered_and_pooled_units() {
    for pooled in [true, false] {
        for anchored in [true, false] {
            let mut x = Run::new();
            bridge_lines(&mut x);
            let w = lifecycle::ingredient(&mut x, pooled, anchored);
            x.request(1, person(1), (bridge::OPEN, 1), S(vec![N(1)]), 0);
            let item = S(vec![N(1), b(w), N(1), N(if pooled { 0 } else { 1 }), N(1), b(addr(1))]);
            x.request(1, person(1), (bridge::EXPORT, 1), item, if anchored { 0x3843 } else { 0 });
            assert_eq!(x.holding(w, 1).quantity, if anchored { 3 } else { 2 });
        }
    }
}

#[test]
fn a_stop_prevents_a_new_hold_but_does_not_prevent_release() {
    let mut x = Run::new();
    let w = stops::signed_title(&mut x, no::binding::FREE, false);
    let lock = |serial, until| S(vec![b(w), N(1), N(serial), N(1), N(0), z(), N(until), N(0), z()]);
    let grant = || S(vec![b(w), N(1), N(2), N(1), N(2), N(0), N(1), b(person(4)), N((T + DAY).into()), N(3), N(0)]);
    let first = x.request(3, person(3), (rights::LOCK, 1), lock(3, (T + 1000).into()), 0);
    let hold = ids::object_id(&first, 0, keys::family::UNIT_HOLD);
    x.pay(2, 0x1842, stops::order(w, 2_000, 3));
    x.now += 1000;
    x.request(3, person(3), (rights::LOCK, 1), lock(1, (T + DAY).into()), 0x3842);
    x.request(3, person(3), (rights::GRANT, 1), grant(), 0x3842);
    x.request(3, person(3), (rights::UNLOCK, 1), S(vec![b(hold)]), 0);
    assert_eq!(x.unit(w, 3).lock_ref, ZERO32);
    assert_ne!(x.unit(w, 3).flags & (1 << 5 | 1 << 6), 0);
    x.now += 1000;
    x.request(3, person(3), (rights::LOCK, 1), lock(1, (T + DAY).into()), 0);
    x.request(3, person(3), (rights::GRANT, 1), grant(), 0);
    assert_ne!(x.unit(w, 1).lock_ref, ZERO32);
    assert_ne!(x.unit(w, 2).flags & (1 << 8), 0);
    for serial in 1..=2 {
        assert_eq!(x.unit(w, serial).flags & (1 << 5 | 1 << 6), 0);
    }
}

fn release_fixture(mask: u8) -> (Run, B32) {
    use chain_tx::{
        header::ROLE_JOINER,
        ops::{IdentityJoin, Op},
    };
    let mut x = Run::new();
    x.funded_day();
    money::credit(&mut x.s, HolderKind::Address, &addr(11), &x.p.currency_asset, BAL).unwrap();
    let join = Op::IdentityJoin(IdentityJoin { wallet: wallet(11).address() });
    x.with_second_wallet(1, &join, ROLE_JOINER, 11, 0);
    let w = lifecycle::draft_with_features(&mut x, 0, 0x37ff);
    let mut f = super::classes::extended(nft_builders::terms(w, false, false));
    f[10] = N(no::binding::IDENTITY.into());
    f[24] = N(mask.into());
    f[41] = N(DAY.into());
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    accept(&mut x, w);
    (x, w)
}

#[test]
fn cancelling_a_binding_release_restores_all_immutable_flags() {
    for mask in [0, 4] {
        let (mut x, w) = release_fixture(mask);
        let key = keys::class_terms(&w, 1);
        let before = x.s.get(&key).unwrap().unwrap();
        let open = || S(vec![b(w), N(1), N(255), N(1), N(0), wire::empty()]);
        let cancel = |origin| S(vec![N(1), b(w), N(7), N(1), N(255), wire::empty(), b(origin)]);
        x.request(2, person(2), (0x1446, 2), open(), 0x3412);
        let id = x.request(1, person(1), (0x1446, 2), open(), 0);
        let pending = x.s.get(&key).unwrap().unwrap();
        assert_eq!(pending.len(), 196);
        assert_eq!(&pending[4..7], &before[4..7]);
        assert_eq!(&pending[164..], &id);
        assert_eq!(no_grant(&x.s, &x.p.rules, &w, 1).unwrap(), mask);
        assert!(records::read(&x.s, &key).is_err());
        x.request(1, person(1), (0x1415, 3), cancel(id), codes::CANCEL_SAME_WALLET);
        x.request(11, person(1), (0x1415, 3), cancel([66; 32]), 0x341f);
        assert_eq!(x.s.get(&key).unwrap().unwrap(), pending);
        x.request(11, person(1), (0x1415, 3), cancel(id), 0);
        assert_eq!(x.s.get(&key).unwrap().unwrap(), before);
    }
}
