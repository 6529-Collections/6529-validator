//! No record insertion after initialization. Sign the machine, class,
//! creator approval and every subsequent use of the work.
use super::*;
use chain_tx::ops::Op;

pub(super) fn draft(x: &mut Run, ending_flags: u8) -> B32 {
    draft_with_features(x, ending_flags, 0x27ff)
}

pub(super) fn draft_with_features(x: &mut Run, ending_flags: u8, features: u128) -> B32 {
    let S(mut f) = nft_builders::work(addr(1)).to_value() else { unreachable!() };
    f[7] = N(no::mutability::FROZEN.into());
    f[11] = L([1, 2, 12].into_iter().map(|p| S(vec![N(p), N(1), N(1), N(0)])).collect());
    f.extend([N(8), N(features), L(vec![])]);
    let tx = x.request(1, person(1), (0x1407, 2), S(f), 0);
    let w = ids::object_id(&tx, 0, ids::kind::WORK);
    if ending_flags != 0 {
        let machine = S(vec![
            b(w),
            N(1),
            L(vec![S(vec![z(), z(), N(0)]), S(vec![z(), z(), N(ending_flags.into())])]),
            L(vec![S(vec![N(0), N(1), N(10), N(1_000), z()])]),
            N(2),
            L(vec![N(1)]),
            L(vec![N(0)]),
            L(vec![]),
            L(vec![N(0)]),
        ]);
        x.request(1, person(1), (0x1432, 2), machine, 0);
    }
    w
}

fn title(x: &mut Run, role: u8, state: u8) -> B32 {
    let w = draft(x, state);
    let mut f = super::super::classes::extended(nft_builders::terms(w, false, false));
    f[1] = N(role.into());
    f[10] = N(no::binding::IDENTITY.into());
    f[24] = N(4);
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    accept(x, w);
    w
}

pub(super) fn release(w: B32) -> Value {
    S(vec![b(w), N(1), N(255), N(1), N(0), wire::empty()])
}

#[test]
fn releasing_a_numbered_role_lifts_identity_at_the_deadline_only() {
    let mut x = Run::new();
    let w = title(&mut x, no::role::OTHER, 0);
    let S(mut mint) = nft_builders::mint(w, 1, addr(1), 1).to_value() else { unreachable!() };
    mint.push(wire::empty());
    x.request(1, person(1), (0x1408, 2), S(mint), 0);
    let send = || {
        Op::NftTransfer(no::NftTransfer {
            work_id: w,
            class_index: 1,
            serial: 1,
            quantity: 1,
            recipient_kind: no::recipient::ADDRESS,
            recipient: addr(2),
            as_receipt: no::as_receipt::LAND,
            fee: 0,
        })
        .to_value()
    };
    let tx = x.request(1, person(1), (0x1446, 2), release(w), 0);
    let terms = keys::class_terms(&w, 1);
    let scheduled = x.s.get(&terms).unwrap().unwrap();
    assert_eq!(&scheduled[164..], &tx);
    x.now = T + 7 * DAY - 1;
    x.request(1, ZERO32, (0x1409, 1), send(), 0x3418);
    assert_eq!(x.unit(w, 1).holder, addr(1));
    x.now += 1;
    x.request(1, ZERO32, (0x1409, 1), send(), 0);
    assert_eq!(x.unit(w, 1).holder, addr(2));
    assert_eq!(x.s.get(&terms).unwrap().unwrap(), scheduled);
    assert_eq!(no_grant(&x.s, &x.p.rules, &w, 1).unwrap(), 4);
    x.request(1, person(1), (0x1446, 2), release(w), 0x347c);
}

#[test]
fn nonreleasable_roles_and_final_authority_stay_closed() {
    for role in [11, 12, 17, 18] {
        let mut x = Run::new();
        let w = title(&mut x, role, 0);
        let key = keys::class_terms(&w, 1);
        let before = x.s.get(&key).unwrap();
        x.request(1, person(1), (0x1446, 2), release(w), 0x3812);
        assert_eq!(x.s.get(&key).unwrap(), before);
    }
    let mut x = Run::new();
    let w = title(&mut x, no::role::EDITION, 32);
    x.now += 1_000;
    x.request(1, person(1), (0x1446, 2), release(w), codes::POWER_NOT_HELD);
}

pub(super) fn ingredient(x: &mut Run, pooled: bool, anchored: bool) -> B32 {
    let w = draft_with_features(x, 0, 0x37ff);
    let mut fields = super::super::classes::extended(nft_builders::terms(w, false, false));
    if anchored {
        fields[42] = N((T + DAY).into());
    }
    if pooled {
        fields[9] = N(no::numbering::NONE.into());
    }
    x.request(1, person(1), (0x1411, 3), S(fields), 0);
    accept(x, w);
    let S(mut mint) = nft_builders::mint(w, 1, addr(1), 3).to_value() else { unreachable!() };
    mint.push(wire::empty());
    x.request(1, person(1), (0x1408, 2), S(mint), 0);
    w
}

pub(super) fn declare_output(x: &mut Run, flags: u8, inputs: &[B32]) -> B32 {
    let w = draft(x, flags);
    let mut f = super::super::classes::extended(nft_builders::terms(w, false, false));
    f[3] = N(no::supply::RECIPE.into());
    f[11] = N(no::sale::RECIPE.into());
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    accept(x, w);
    x.pay(1, rights::DECLARE, recipe_with(w, inputs));
    w
}

#[test]
fn a_recipe_run_obeys_the_issue_and_final_flags_at_lazy_transition() {
    for (flags, expected) in [(16, 0x3806), (32, codes::POWER_NOT_HELD)] {
        let mut x = Run::new();
        let input = ingredient(&mut x, false, false);
        let w = declare_output(&mut x, flags, &[input]);
        x.now = T + 999;
        x.request(1, person(1), (rights::RUN, 1), fire(w, 1), 0);
        let before = x.unit(input, 2);
        x.now += 1;
        x.request(1, person(1), (rights::RUN, 1), fire(w, 2), expected);
        assert_eq!(x.unit(input, 2), before);
        assert_eq!(x.holding(w, 1).quantity, 1);
    }
}

#[test]
fn a_locked_second_ingredient_rolls_back_the_first_until_release() {
    let mut x = Run::new();
    let pooled = ingredient(&mut x, true, false);
    let numbered = ingredient(&mut x, false, false);
    let w = declare_output(&mut x, 0, &[pooled, numbered]);
    let lock = S(vec![b(numbered), N(1), N(2), N(1), N(0), z(), N((T + 1_000).into()), N(0), z()]);
    let tx = x.request(1, person(1), (rights::LOCK, 1), lock, 0);
    let before = x.holding(pooled, 1);
    let entry = x.s.get(&keys::recipe(&w, 1)).unwrap();
    x.request(1, person(1), (rights::RUN, 1), fire(w, 2), codes::UNIT_STATE);
    assert_eq!(x.holding(pooled, 1), before);
    assert_eq!(x.s.get(&keys::recipe(&w, 1)).unwrap(), entry);
    assert!(!records::exists(&x.s, &keys::unit(&w, 1, 1)).unwrap());
    x.now += 1_000;
    let hold = ids::object_id(&tx, 0, keys::family::UNIT_HOLD);
    x.request(1, person(1), (rights::UNLOCK, 1), S(vec![b(hold)]), 0);
    x.request(1, person(1), (rights::RUN, 1), fire(w, 2), 0);
    assert_eq!(x.holding(pooled, 1).quantity, 2);
    assert_eq!(x.unit(numbered, 2).status, Unit::BURNED);
    assert_eq!(x.unit(w, 1).holder, addr(1));
}
