//! The sponsor pays a previously unproven address, including one failed
//! request. Leave its unused reserve for the normal expiry queue to return.
use super::*;
use chain_tx::{
    sponsor::{self, FeeSponsorSet},
    wave_ops::Member,
};
const CAP: u128 = 10 * ONE;
const MEMBER: u8 = 12;
const BACKER: u8 = 5;

pub(super) struct Pending {
    id: B32,
    expires_at: u64,
    before: u128,
    unused: u128,
}

fn set_expiring(life: &mut Story<'_>, expires_at: u64) -> B32 {
    let op = Op::FeeSponsorSet(Box::new(FeeSponsorSet {
        beneficiaries: vec![Member { kind: sponsor::member::ADDRESS, value: addr(MEMBER) }],
        ops: vec![ops::code::AWARD_DELIVERY_SET],
        per_action_cap: ONE,
        total_cap: CAP,
        per_beneficiary_day_fail_cap: 2 * ONE,
        flags: sponsor::flags::COVERS_FAILURES,
        expires_at,
        ..Default::default()
    }));
    ids::allowance_id(&spend(life, BACKER, &op, 0, (CAP, 0)))
}

fn change(life: &mut Story<'_>, id: B32, small: bool) -> u128 {
    let op = Op::AwardDeliverySet(ops::AwardDeliverySet { mode: ops::MODE_CLAIM });
    let rc = if small { codes::WORK_EXHAUSTED } else { 0 };
    let req = sign_wallet(life, MEMBER, &op, rc);
    let r = life.chain.sched.rules_at(life.next()).unwrap();
    let tx = SignedTx::decode_admitted(&req.bytes, r).unwrap();
    let least = chain_tx::work::admission_bound(&op, &tx.signatures, r, false).unwrap()
        + chain_exec::fees::sponsor::bound(1, r);
    let order = under(life, id, req, if small { least } else { 500_000 });

    let fee = with_fee(life, order);
    assert_eq!(cash(life, MEMBER), 0);
    let d = chain_exec::delivery::get(&life.chain.state, &addr(MEMBER), &life.cur()).unwrap();
    assert_eq!(d.mode, if small { ops::MODE_AUTO } else { ops::MODE_CLAIM });
    fee
}

pub(super) fn open(life: &mut Story<'_>) -> Pending {
    let expires_at = life.time() + DAY;
    assert!(!balances::proven(&life.chain.state, &wallet(MEMBER).address()).unwrap());
    let id = set_expiring(life, expires_at);
    let before = cash(life, BACKER);
    let fail = change(life, id, true);
    let ok = change(life, id, false);
    let unused = CAP - fail - ok;
    let used: typed::SponsorUse = typed::get(&life.chain.state, &keys::sponsor_use(&id, 0)).unwrap();
    assert_eq!((used.spent, used.day_fail_spent, used.day_failures), (ok + fail, fail, 1));
    assert_eq!(held_money::held(&life.chain.state, &id, &life.cur()).unwrap(), unused);
    assert_eq!(cash(life, BACKER), before);
    let body = S(vec![
        b(life.cur()),
        b(person(2)),
        N(ONE),
        L(vec![N(chain_tx::r19_assets::TRANSFER.into())]),
        N(expires_at.into()),
    ]);
    let offer = transaction(&life.chain, life.next(), 1, person(1), (chain_tx::r19_assets::SET, 1), body, 0);
    life.submit_signed(offer, person(1), (0, 0));
    println!("MONEY_EXPIRY|{fail}|{ok}|{unused}");
    Pending { id, expires_at, before, unused }
}

// Permission ends at the exact timestamp. The unused funds return only
// when the day containing that timestamp has ended.
pub(super) fn close(life: &mut Story<'_>, p: Pending) {
    let cutoff = life.chain.sched.slot_at_ms(p.expires_at).unwrap();
    life.before(cutoff);
    assert_eq!(life.time(), p.expires_at);
    let op = Op::AwardDeliverySet(ops::AwardDeliverySet { mode: ops::MODE_AUTO });
    let denied = under(life, p.id, sign_wallet(life, MEMBER, &op, 0), 500_000);
    life.reject_signed(denied, codes::SPONSOR_INVALID);
    let owner = |l: &Story<'_>| balances::balance(&l.chain.state, HolderKind::Principal, &person(1), &l.cur()).unwrap();
    let value = owner(life);
    let draw = S(vec![b(person(1)), b(life.cur()), N(ONE)]);
    let expired = transaction(
        &life.chain,
        life.next(),
        2,
        person(2),
        (chain_tx::r19_assets::TRANSFER, 1),
        draw,
        codes::SPEND_ALLOWANCE_EXPIRED,
    );
    life.submit_signed(expired, person(2), (0, 0));
    assert_eq!(owner(life), value);

    let end = (p.expires_at / DAY + 1) * DAY;
    let slot = life.chain.sched.slot_at_ms(end).unwrap();
    life.before(slot);
    assert_eq!(life.time(), end);
    assert_eq!(cash(life, BACKER), p.before);
    assert_eq!(held_money::held(&life.chain.state, &p.id, &life.cur()).unwrap(), p.unused);
    assert!(life.chain.state.get(&keys::spend_allowance(&person(1), &person(2), &life.cur())).unwrap().is_some());
    life.block(slot, None);
    assert_eq!(owner(life), value);
    let s = &life.chain.state;
    for k in [
        keys::spend_allowance(&person(1), &person(2), &life.cur()),
        keys::sponsor_allowance(&p.id),
        keys::sponsor_use(&p.id, 0),
    ] {
        assert!(s.get(&k).unwrap().is_none());
    }
    assert_eq!(held_money::held(s, &p.id, &life.cur()).unwrap(), 0);
    assert_eq!(cash(life, BACKER), p.before + p.unused);
}
