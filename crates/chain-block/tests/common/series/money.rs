//! Check a payment across the calendar boundary, then the two forms of
//! spending on somebody else's account. Awards come from the same chain.
use super::*;
use chain_exec::money as balances;
use chain_state::state::StateView;
use chain_tx::{codes, ids, ops};

#[path = "money/award.rs"]
mod award;
#[path = "money/expiry.rs"]
mod expiry;
#[path = "money/lock.rs"]
mod lock;

const ONE: u128 = 1_000_000_000_000_000_000;

pub(crate) const CASE: Case = Case {
    name: "MONEY",
    calendar,
    anchor: accounts,
    votes: Some(delivery::voter_lists),
    volatile: &[0, 7, 16, 19, 22, 28, 30, 32, 34, 2913, 5791, 5796, 5800, 25959, 31712, 31713, 46119],
    durable: &[4, 12, 18, 21, 25, 29, 31, 36, 5760, 5792, 5797, 5798, 25960, 31714, 46120],
    blocks: 542,
    requests: run,
};

fn run(life: &mut Story<'_>, cut: u64) {
    let w = award::accrue(life);
    life.before(cut - 1);
    payments(life);
    allowance(life);
    sponsor(life);
    award::claim(life, &w);
    lock::check(life);
    lock::limits(life);
}

fn cash(life: &Story<'_>, i: u8) -> u128 {
    balances::balance(&life.chain.state, HolderKind::Address, &addr(i), &life.cur()).unwrap()
}

// The ordinary helper assumes a fee debited from the signer's cash and
// a stale nonce on replay. Claims, sponsored costs and wallet controls
// need the same witness replay with their own debit or refusal checks.
fn settled(life: &mut Story<'_>, order: Order, retry: codes::Reject) -> u128 {
    let slot = life.next();
    let r = life.chain.sched.rules_at(slot).unwrap();
    let signed = SignedTx::decode_admitted(&order.bytes, r).unwrap();
    assert_eq!(signed.tx_id().unwrap(), order.id);
    assert_eq!(signed.encode().unwrap(), order.bytes);
    let h = &signed.header;
    let n = |l: &Story<'_>| nonce::expected(&l.chain.state, &h.principal, &h.key_id, 0).unwrap();
    assert_eq!(n(life), h.nonce);
    let fee = receipt::check_retry(life.label, &life.chain, slot, &order, signed.op_version, retry);
    life.block(slot, Some(order));
    assert_eq!(n(life), h.nonce + 1);
    fee
}

pub(super) fn reservation(life: &Story<'_>, order: &Order) -> u128 {
    use chain_block::frame::{judge::NextSlot, slot_step};
    use chain_econ::fees::{KIND_BYTES, KIND_RU, SECTION_TXS};
    let (parent, inputs) = (life.chain.parent(), life.chain.inputs());
    let step = slot_step(&parent, life.next(), &inputs).unwrap();
    let check = NextSlot::new(&parent, &step, &inputs).unwrap().unwrap();
    let price = |kind| {
        let (id, _) =
            check.rules().fee_resources.iter().find(|(_, r)| (r.kind, r.section_id) == (kind, SECTION_TXS)).unwrap();
        check.base_fees().iter().find(|(i, _)| i == id).unwrap().1
    };
    let h = SignedTx::decode_admitted(&order.bytes, check.rules()).unwrap().header;
    let total =
        price(KIND_BYTES) * order.bytes.len() as u128 + (price(KIND_RU) + h.tip_per_ru) * u128::from(h.max_work);
    total.min(h.max_fee)
}

fn with_fee(life: &mut Story<'_>, order: Order) -> u128 {
    settled(life, order, codes::Reject::header(codes::NONCE, 7))
}

fn sign_wallet(life: &Story<'_>, i: u8, op: &Op, rc: u16) -> Order {
    transaction(&life.chain, life.next(), i, ZERO32, (op.code(), op.version()), op.to_value(), rc)
}

fn spend(life: &mut Story<'_>, i: u8, op: &Op, rc: u16, flow: (u128, u128)) -> B32 {
    let order = sign_wallet(life, i, op, rc);
    life.submit_signed(order, ZERO32, flow)
}

fn transfer(asset_id: B32, i: u8, amount: u128) -> Op {
    Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id,
        amount,
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: addr(i),
        memo: ZERO32,
    })
}

fn payments(life: &mut Story<'_>) {
    let asset = life.cur();
    let id = ids::pending_id(&addr(1), 0);
    let pending = |x: &Story<'_>| balances::balance(&x.chain.state, HolderKind::Pending, &id, &asset).unwrap();
    let order = sign_wallet(life, 1, &transfer(asset, 11, 50 * ONE), 0);
    let before = cash(life, 1);
    let fee = with_fee(life, order);
    assert_eq!(cash(life, 1) + fee + 50 * ONE, before);
    assert_eq!((cash(life, 11), pending(life)), (0, 50 * ONE));

    let claim = Op::PendingClaim(ops::PendingClaim { pending_ids: vec![id] });
    life.reject_signed(sign_wallet(life, 12, &claim, 0), codes::NOT_PENDING_RECIPIENT);
    assert_eq!(pending(life), 50 * ONE);
    spend(life, 11, &claim, 0, (0, 50 * ONE));
    assert_eq!(pending(life), 0);
    assert!(balances::proven(&life.chain.state, &wallet(11).address()).unwrap());
    life.reject_signed(sign_wallet(life, 11, &claim, 0), codes::NOT_PENDING_RECIPIENT);
    let received = cash(life, 11);
    spend(life, 1, &transfer(asset, 1, ONE), codes::SELF_TRANSFER, (0, 0));
    spend(life, 1, &transfer(asset, 11, ONE), 0, (ONE, 0));
    assert_eq!(cash(life, 11), received + ONE);
    batch(life);
}

fn batch(life: &mut Story<'_>) {
    use chain_tx::batch::{BatchOutput, BatchTransfer};
    let asset_id = life.cur();
    let batch = |amount| {
        let mut outputs = vec![
            BatchOutput { to: wallet(11).address(), amount: 3 * ONE },
            BatchOutput { to: wallet(3).address(), amount },
        ];
        outputs.sort_by_key(|o| o.to);
        Op::BatchTransfer(BatchTransfer { asset_id, outputs })
    };
    let received = cash(life, 11);
    spend(life, 2, &batch(BAL), codes::INSUFFICIENT_BALANCE, (0, 0));
    assert_eq!((cash(life, 3), cash(life, 11)), (BAL, received));
    spend(life, 2, &batch(4 * ONE), 0, (7 * ONE, 0));
    assert_eq!((cash(life, 3), cash(life, 11)), (BAL + 4 * ONE, received + 3 * ONE));
    assert!(life.chain.state.get(&keys::pending(&ids::pending_id(&addr(2), 0))).unwrap().is_none());
}

fn allowance(life: &mut Story<'_>) {
    use chain_tx::r19_assets::{REVOKE, SET, TRANSFER};
    let asset = life.cur();
    let until = life.time() + DAY;
    let set = |amount, end: u64| S(vec![b(asset), b(person(2)), N(amount), L(vec![N(TRANSFER.into())]), N(end.into())]);
    let draw = |amount| S(vec![b(person(1)), b(asset), N(amount)]);
    let revoke = S(vec![b(asset), b(person(2))]);
    for (i, code, body, rc, credit) in [
        (1, SET, set(10 * ONE, until), 0, 0),
        (2, TRANSFER, draw(6 * ONE), 0, 6 * ONE),
        (1, SET, set(2 * ONE, until + 1), codes::SPEND_ALLOWANCE_EXTENDED, 0),
        (1, SET, set(2 * ONE, until), 0, 0),
        (2, TRANSFER, draw(6 * ONE + 1), codes::SPEND_ALLOWANCE_EXCEEDED, 0),
        (2, TRANSFER, draw(5 * ONE), 0, 5 * ONE),
        (3, REVOKE, revoke.clone(), codes::NOT_FOUND, 0),
        (1, REVOKE, revoke.clone(), 0, 0),
        (1, REVOKE, revoke, codes::NOT_FOUND, 0),
        (2, TRANSFER, draw(ONE), codes::NOT_FOUND, 0),
    ] {
        let owner =
            |x: &Story<'_>| balances::balance(&x.chain.state, HolderKind::Principal, &person(1), &asset).unwrap();
        let before = owner(life);
        let signed = transaction(&life.chain, life.next(), i, person(i), (code, 1), body, rc);
        life.submit_signed(signed, person(i), (0, credit));
        if i != 1 {
            assert_eq!(owner(life) + credit, before);
        }
    }
    assert!(life.chain.state.get(&keys::spend_allowance(&person(1), &person(2), &asset)).unwrap().is_none());
}

fn sponsored(life: &Story<'_>, sponsor: B32, i: u8, amount: u128, rc: u16) -> Order {
    let payment = transfer(life.cur(), 11, amount);
    let principal = person(i);
    let order = transaction(
        &life.chain,
        life.next(),
        i,
        principal,
        (payment.code(), payment.version()),
        payment.to_value(),
        rc,
    );
    under(life, sponsor, order, 500_000)
}

fn under(life: &Story<'_>, sponsor: B32, mut order: Order, max_work: u64) -> Order {
    let r = life.chain.sched.rules_at(life.next()).unwrap();
    let mut tx = SignedTx::decode_admitted(&order.bytes, r).unwrap();
    tx.header.fee_mode = 1;
    tx.header.sponsor_ref = sponsor;
    tx.header.tip_per_ru = 0;
    tx.header.max_work = max_work;
    tx.signatures.clear();
    order.id = tx.tx_id().unwrap();
    tx.signatures.push(wallet(order.signer).entry(&order.id));
    order.bytes = tx.encode().unwrap();
    order
}

// Only success qualifies for this allowance. Check who pays in each case.
fn use_sponsor(life: &mut Story<'_>, id: B32) -> u128 {
    let sponsor = cash(life, 1);
    let received = cash(life, 11);
    life.reject_signed(sponsored(life, id, 3, ONE, 0), codes::SPONSOR_NOT_ELIGIBLE);
    let order = sponsored(life, id, 2, 2 * BAL, codes::INSUFFICIENT_BALANCE);
    life.submit_signed(order, person(2), (0, 0));
    assert_eq!(held_money::held(&life.chain.state, &id, &life.cur()).unwrap(), 100 * ONE);
    assert_eq!(cash(life, 11), received);

    let sender =
        |l: &Story<'_>| balances::balance(&l.chain.state, HolderKind::Principal, &person(2), &l.cur()).unwrap();
    let value = sender(life);
    let order = sponsored(life, id, 2, 7 * ONE, 0);
    let day = (life.time() / DAY) as u32;
    let fee = with_fee(life, order);
    assert_eq!(sender(life), value - 7 * ONE);
    assert_eq!((cash(life, 1), cash(life, 11)), (sponsor, received + 7 * ONE));
    let used: typed::SponsorUse = typed::get(&life.chain.state, &keys::sponsor_use(&id, 0)).unwrap();
    assert_eq!((used.spent, used.day_spent, used.day_failures, used.day), (fee, fee, 0, day));
    println!("MONEY_SPONSOR|{fee}|{}", 100 * ONE - fee);
    fee
}

fn sponsor(life: &mut Story<'_>) {
    use chain_tx::{
        sponsor::{self, FeeSponsorRevoke, FeeSponsorSet},
        wave_ops::Member,
    };
    let expires_at = life.time() + DAY;
    let set = |value| {
        Op::FeeSponsorSet(Box::new(FeeSponsorSet {
            beneficiaries: vec![Member { kind: sponsor::member::PRINCIPAL, value }],
            ops: vec![ops::code::BALANCE_TRANSFER],
            per_action_cap: 5 * ONE,
            total_cap: 100 * ONE,
            expires_at,
            ..Default::default()
        }))
    };
    spend(life, 1, &set(person(20)), codes::TARGET_INACTIVE, (0, 0));
    let allowance_id = ids::allowance_id(&spend(life, 1, &set(person(2)), 0, (100 * ONE, 0)));
    let hold = |x: &Story<'_>| held_money::held(&x.chain.state, &allowance_id, &x.cur()).unwrap();
    assert_eq!(hold(life), 100 * ONE);
    let revoke = Op::FeeSponsorRevoke(FeeSponsorRevoke { allowance_id });
    spend(life, 2, &revoke, codes::NOT_AUTHORIZED_FOR_OBJECT, (0, 0));
    let record: typed::SponsorAllowance =
        typed::get(&life.chain.state, &keys::sponsor_allowance(&allowance_id)).unwrap();
    assert_eq!(record.sponsor, wallet(1).address());
    assert_eq!(hold(life), 100 * ONE);
    let fee = use_sponsor(life, allowance_id);
    let refund = 100 * ONE - fee;
    assert_eq!(hold(life), refund);
    spend(life, 1, &revoke, 0, (0, refund));
    assert_eq!(hold(life), 0);
    assert!(life.chain.state.get(&keys::sponsor_use(&allowance_id, 0)).unwrap().is_none());
    life.reject_signed(sponsored(life, allowance_id, 2, ONE, 0), codes::SPONSOR_INVALID);
    spend(life, 1, &revoke, codes::NOT_FOUND, (0, 0));
}
