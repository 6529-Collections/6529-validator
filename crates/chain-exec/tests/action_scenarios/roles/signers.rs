use super::*;
use chain_tx::{
    beyond::{authority::PartyIn, classes::SEATS},
    codes::{self, Reject},
    envelope::{admit, wallet_class},
    ops::Op,
    shared::class,
};

fn opened_for(x: &mut Run, shared: Option<B32>) -> B32 {
    let party = PartyIn { kind: 1, reference: person(2), flags: 1, ..Default::default() };
    let Op::WorkCreate(mut work) = nft_builders::work(addr(1)) else { unreachable!() };
    work.no_export = 1;
    work.delay_days = 1;
    work.mutability = no::mutability::FROZEN;
    let mut fields = work.to_fields();
    let mut parties = vec![S(party.to_fields())];
    let holder = |power| {
        if shared.is_some() && power != 2 {
            S(vec![N(power), N(9), N(0), N(2)])
        } else {
            S(vec![N(power), N(1), N(1), N(0)])
        }
    };
    if let Some(reference) = shared {
        parties.push(S(PartyIn { kind: 1, reference, ..Default::default() }.to_fields()));
    }
    fields[11] = L([1, 2, 13].into_iter().map(holder).collect());
    fields.extend([N(8), N(0x3fff), L(parties)]);
    let tx = x.request(1, person(1), (0x1407, 2), S(fields), 0);
    let w = ids::object_id(&tx, 0, ids::kind::WORK);
    let mut f = classes::extended(nft_builders::terms(w, false, false));
    f[3] = N(SEATS.into());
    f[4] = N(3);
    f[41] = N(300_000);
    f[43] = N(300_000);
    f[55] = N(T.into());
    f[51] = N(2);
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    authority::accept(x, w);
    w
}

fn pending() -> (Run, B32) {
    let mut x = Run::new();
    let w = opened_for(&mut x, None);
    let S(mut mint) = nft_builders::mint(w, 1, addr(2), 1).to_value() else { unreachable!() };
    mint.push(empty());
    x.request(1, person(1), (0x1408, 2), S(mint), 0);
    x.pay(1, 0x1801, replace(w, false));
    x.pay(1, 0x1807, lower(w, false));
    assert_eq!(auth::party(&x.s, &w, 1, x.now).unwrap().next_ref, person(3));
    assert_eq!(load::<ClassLife>(&x.s, &class_life(&w, 1)).unwrap().unwrap().next_value, 1);
    crate::identity::two_wallets(&mut x);
    (x, w)
}

fn replace(w: B32, undo: bool) -> Value {
    S(vec![b(w), N(1), if undo { z() } else { b(person(3)) }, N(0), N(undo.into()), empty()])
}

fn lower(w: B32, undo: bool) -> Value {
    S(vec![b(w), N(1), N(1), N((!undo).into()), N(undo.into()), empty()])
}

#[test]
fn the_other_bound_wallet_can_cancel_but_cannot_impose_a_change() {
    let (mut x, w) = pending();
    let p = person(1);
    let threshold = Reject::signatures(codes::SIGNER_THRESHOLD, 0);
    for (op, action, missing) in [(0x1801, replace as fn(B32, bool) -> Value, 0x3802), (0x1807, lower, 0x3810)] {
        for undo in [false, true] {
            let t = x.signed_request(11, p, (op, 1), action(w, undo));
            let a = admit(&t.encode().unwrap(), &x.p.rules).unwrap();
            assert_eq!(a.policy_class(), (!undo).then_some(class::MONEY));
            assert_eq!(wallet_class(&a.op, x.now, &x.cur()), Some(class::MONEY));
        }
        x.uncharged(1, p, (op, 1), action(w, false), threshold);
        x.uncharged(11, p, (op, 1), action(w, false), threshold);
        x.uncharged(4, p, (op, 1), action(w, true), Reject::signatures(codes::KEY_NOT_BOUND, 1));
        x.attempt(1, op, action(w, true), 0x3420);
        x.request(11, p, (op, 1), action(w, true), 0);
        x.request(11, p, (op, 1), action(w, true), missing);
        x.uncharged(11, p, (op, 1), action(w, false), threshold);
    }
    x.now += DAY;
    let party = auth::party(&x.s, &w, 1, x.now).unwrap();
    assert_eq!((party.reference, party.next_ms), (person(2), 0));
    let life = load::<ClassLife>(&x.s, &class_life(&w, 1)).unwrap().unwrap();
    assert_eq!((life.seats, life.next_ms), (2, 0));
}

#[test]
fn shared_signers_can_cancel_their_own_decision_with_the_same_two_wallets() {
    use crate::identity::shared_works::{check, pair};
    let mut x = Run::new();
    let id = pair(&mut x, true);
    let w = opened_for(&mut x, Some(id));
    check(&mut x, id, 0x1801, replace(w, false), 0);
    check(&mut x, id, 0x1807, lower(w, false), 0);
    assert_eq!(auth::party(&x.s, &w, 1, x.now).unwrap().next_ref, person(3));
    assert_eq!(load::<ClassLife>(&x.s, &class_life(&w, 1)).unwrap().unwrap().next_value, 1);
    check(&mut x, id, 0x1801, replace(w, true), 0);
    check(&mut x, id, 0x1807, lower(w, true), 0);
    x.now += DAY;
    let party = auth::party(&x.s, &w, 1, x.now).unwrap();
    assert_eq!((party.reference, party.next_ms), (person(2), 0));
    let life = load::<ClassLife>(&x.s, &class_life(&w, 1)).unwrap().unwrap();
    assert_eq!((life.seats, life.next_ms), (2, 0));
}

#[test]
fn shared_signers_may_settle_but_cannot_cancel_another_holders_change() {
    use crate::identity::shared_works::{check, pair};
    let (mut x, w) = pending();
    let id = pair(&mut x, true);
    check(&mut x, id, 0x1801, replace(w, true), 0x3412);
    check(&mut x, id, 0x1807, lower(w, true), 0x3412);
    assert_eq!(auth::party(&x.s, &w, 1, x.now).unwrap().next_ref, person(3));
    assert_eq!(load::<ClassLife>(&x.s, &class_life(&w, 1)).unwrap().unwrap().next_value, 1);
    x.now = T + 300_001;
    check(&mut x, id, 0x1809, S(vec![b(w), N(1), N(1)]), 0);
    assert_eq!(load::<ClassLife>(&x.s, &class_life(&w, 1)).unwrap().unwrap().out_live, 1);
}

#[test]
fn one_bound_wallet_can_record_an_expired_seat_once() {
    let (mut x, w) = pending();
    let settle = || S(vec![b(w), N(1), N(1)]);
    let key = unit_term(&w, 1, 1);
    let before = load::<UnitTerm>(&x.s, &key).unwrap().unwrap();
    assert_eq!(before.term_end_ms, T + 300_000);
    x.now = before.term_end_ms;
    let spent = fees::spent_today(&x.s, &person(1), x.now).unwrap();
    let paid = x.person_paid[1];
    x.attempt(1, 0x1809, settle(), 0x3454);
    x.now += 1;
    x.pay(1, 0x1809, settle());
    x.attempt(1, 0x1809, settle(), 0x3454);
    let life = load::<ClassLife>(&x.s, &class_life(&w, 1)).unwrap().unwrap();
    assert_eq!(life.out_live, 1);
    assert_eq!(fees::spent_today(&x.s, &person(1), x.now).unwrap() - spent, x.person_paid[1] - paid);
}
