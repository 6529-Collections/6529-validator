//! Lock a funded wallet, then put a payment on hold and cancel it.
//! Repeating the same signed bytes and signing again at the next nonce
//! must both fail before charging.
use super::*;
use chain_tx::{codes::Reject, holds as h, wallet_rules as wr};
const OWNER: u8 = 4;

fn rules(i: u8) -> wr::WalletPolicy {
    use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_WALLET};
    let classes = [class::MONEY, class::POLICY, class::RECOVERY, class::EVERYDAY, class::STOP];
    wr::WalletPolicy::from_rules(
        vec![PolicyMember { kind: MEMBER_WALLET, id: addr(i) }],
        classes.into_iter().map(|n| (n, vec![PolicyNode::new(node::MEMBER, vec![], vec![0])])).collect(),
        ONE,
        7,
    )
}

fn once(life: &mut Story<'_>, op: Op, reason: Reject) {
    let n = |l: &Story<'_>| nonce::expected(&l.chain.state, &ZERO32, &addr(OWNER), 0).unwrap();
    let (before, money) = (n(life), cash(life, OWNER));
    let order = sign_wallet(life, OWNER, &op, 0);
    let fee = settled(life, order, reason);
    assert_eq!(n(life), before + 1);
    life.reject_signed(sign_wallet(life, OWNER, &op, 0), reason.code);
    assert_eq!(n(life), before + 1);
    assert_eq!(cash(life, OWNER) + fee, money);
}

pub(super) fn check(life: &mut Story<'_>) {
    let a = wallet(OWNER).address();
    spend(life, OWNER, &Op::PolicySet2(rules(12)), codes::MEMBER_UNPROVEN, (0, 0));
    assert!(chain_exec::wallet::record(&life.chain.state, &a).unwrap().is_none());
    spend(life, OWNER, &Op::PolicySet2(rules(OWNER)), 0, (0, 0));
    for (action, locked) in [(wr::LOCK, true), (wr::UNLOCK, false)] {
        let now = life.time();
        once(life, Op::WalletLock(wr::WalletLock { action }), Reject::field(codes::LOCK_REFUSED, 1, 0));
        let record = chain_exec::wallet::record(&life.chain.state, &a).unwrap().unwrap();
        assert_eq!(record.policy, rules(OWNER));
        assert_eq!(record.locked(now), locked);
    }

    let recipient = cash(life, 11);
    let amount = 100 * ONE;
    let signed = sign_wallet(life, OWNER, &transfer(life.cur(), 11, amount), 0);
    let r = life.chain.sched.rules_at(life.next()).unwrap();
    let pay = SignedTx::decode_admitted(&signed.bytes, r).unwrap();
    let due_ms = life.time() + r.hold_delay_ms;
    let end_ms = due_ms + r.hold_life_ms;
    let body = pay.body_bytes().unwrap();
    let hold_id = h::hold_id(&ZERO32, &addr(OWNER), pay.op_type, pay.op_version, &body);
    let hold = Op::PaymentHold(h::PaymentHold {
        action: h::HOLD,
        op_type: pay.op_type,
        op_version: pay.op_version.try_into().unwrap(),
        body,
        hold_id: ZERO32,
    });
    once(life, hold.clone(), Reject::new(codes::HOLD_EXISTS));
    let read = |x: &Story<'_>| chain_exec::holds::held(&x.chain.state, &a).unwrap();
    assert_eq!(read(life).unwrap().holds, vec![typed::HeldPayment { hold_id, amount, due_ms, end_ms }]);
    assert_eq!(cash(life, 11), recipient);
    let cancel = Op::PaymentHold(h::PaymentHold { action: h::CANCEL, hold_id, ..Default::default() });
    once(life, cancel, Reject::new(codes::NO_SUCH_HOLD));
    assert!(read(life).is_none());
    assert_eq!(cash(life, 11), recipient);
    mature(life, hold, amount, recipient);
}

// An identical replacement starts its own delay. It can be used at the
// first due slot and must be consumed before another payment can use it.
fn mature(life: &mut Story<'_>, hold: Op, amount: u128, recipient: u128) {
    let pay = transfer(life.cur(), 11, amount);
    let sign = |x: &Story<'_>| sign_wallet(x, OWNER, &pay, 0);
    let now = life.time();
    let due_ms = now + life.chain.sched.rules_at(life.next()).unwrap().hold_delay_ms;
    let due = life.chain.sched.slot_at_ms(due_ms).unwrap();
    once(life, hold, Reject::new(codes::HOLD_EXISTS));
    let reserve = expiry::open(life);
    expiry::close(life, reserve);
    life.before(due - 1);
    assert!(life.time() < due_ms);
    life.reject_signed(sign(life), codes::OVER_WINDOW);
    life.block(life.next(), None);
    assert_eq!(life.time(), due_ms);
    assert_eq!(cash(life, 11), recipient);
    let before = cash(life, OWNER);
    let order = sign(life);
    let repeated = Reject::field(codes::OVER_WINDOW, 2, 0);
    let fee = settled(life, order, repeated);
    assert!(chain_exec::holds::held(&life.chain.state, &wallet(OWNER).address()).unwrap().is_none());
    life.reject_signed(sign(life), codes::OVER_WINDOW);
    assert_eq!((cash(life, OWNER) + fee, cash(life, 11)), (before - amount, recipient + amount));
}

#[path = "../../../../../chain-exec/tests/common/wallet_boundaries.rs"]
mod edges;

fn holds(life: &Story<'_>) -> Vec<typed::HeldPayment> {
    chain_exec::holds::held(&life.chain.state, &wallet(OWNER).address()).unwrap().unwrap().holds
}

// Fill all four slots, cancel the second hold and spend that slot on a
// different payment. Neither creating nor canceling a hold moves money.
fn fill(life: &mut Story<'_>) -> [(Op, B32); 5] {
    let rules = life.chain.sched.rules_at(life.next()).unwrap();
    let pending = [101, 102, 103, 104, 105].map(|units| {
        let req = sign_wallet(life, OWNER, &transfer(life.cur(), 11, units * ONE), 0);
        edges::hold(&SignedTx::decode_admitted(&req.bytes, rules).unwrap())
    });
    let full = Reject::new(codes::HOLD_FULL);
    let recipient = cash(life, 11);
    for (i, (op, _)) in pending[..4].iter().enumerate() {
        once(life, op.clone(), if i == 3 { full } else { Reject::new(codes::HOLD_EXISTS) });
        assert_eq!(holds(life).len(), i + 1);
    }
    life.reject_signed(sign_wallet(life, OWNER, &pending[4].0, 0), full.code);
    once(life, edges::cancel(pending[1].1), Reject::new(codes::NO_SUCH_HOLD));
    let ids = |x: &Story<'_>| holds(x).iter().map(|h| h.hold_id).collect::<Vec<_>>();
    assert_eq!(ids(life), [0, 2, 3].map(|i| pending[i].1));
    once(life, pending[4].0.clone(), full);
    assert_eq!(ids(life), [0, 2, 3, 4].map(|i| pending[i].1));
    assert_eq!(cash(life, 11), recipient);
    pending
}

fn replace(life: &mut Story<'_>, pending: &[(Op, B32); 5]) {
    let end = holds(life)[0].end_ms;
    let slot = life.chain.sched.slot_at_ms(end).unwrap();
    let recipient = cash(life, 11);
    life.before(slot - 1);
    assert_eq!(life.time() + 30_000, end);
    life.reject_signed(sign_wallet(life, OWNER, &pending[1].0, 0), codes::HOLD_FULL);
    life.block(slot - 1, None);
    assert_eq!(life.time(), end);
    life.reject_signed(sign_wallet(life, OWNER, &edges::cancel(pending[0].1), 0), codes::NO_SUCH_HOLD);
    once(life, pending[1].0.clone(), Reject::new(codes::HOLD_FULL));
    let live = holds(life);
    assert_eq!(live.iter().map(|h| h.hold_id).collect::<Vec<_>>(), [2, 3, 4, 1].map(|i| pending[i].1));
    assert_eq!(live[3].due_ms, end + h::HOLD_DELAY_MS);
    once(life, edges::cancel(ZERO32), Reject::new(codes::NO_SUCH_HOLD));
    assert!(chain_exec::holds::held(&life.chain.state, &wallet(OWNER).address()).unwrap().is_none());
    assert_eq!(cash(life, 11), recipient);
}

const DAILY: u8 = 3;

// The daily key can pay the transaction fee. It cannot add a tip.
fn daily(life: &Story<'_>, op: &Op) -> Order {
    let mut order = sign_wallet(life, DAILY, op, 0);
    let r = life.chain.sched.rules_at(life.next()).unwrap();
    let mut tx = SignedTx::decode_admitted(&order.bytes, r).unwrap();
    tx.header.tip_per_ru = 0;
    tx.signatures.clear();
    order.id = tx.tx_id().unwrap();
    tx.signatures.push(wallet(DAILY).entry(&order.id));
    order.bytes = tx.encode().unwrap();
    order
}

fn lock(life: &mut Story<'_>, op: &Op) {
    let at = life.time();
    let address = wallet(DAILY).address();
    let before = cash(life, DAILY);
    let tx = daily(life, op);
    let fee = settled(life, tx, Reject::field(codes::LOCK_REFUSED, 1, 0));
    let expected = wr::Lock { locker: address, confirmed: false, since_ms: at, lapse_at_ms: at + wr::LOCK_LAPSE_MS };
    let record = chain_exec::wallet::record(&life.chain.state, &address).unwrap().unwrap();
    assert_eq!(record.locks.lock, Some(expected));
    assert!(record.locks.cooldown.is_empty());
    assert_eq!(cash(life, DAILY) + fee, before);
}

// The daily key alone locks this wallet for seven days. It can spend
// again when the lock lapses, but it must wait seven more days to relock.
pub(super) fn limits(life: &mut Story<'_>) {
    let pending = fill(life);
    let op = Op::WalletLock(wr::WalletLock { action: wr::LOCK });
    // A transfer cannot go on hold without a policy. A lock is never
    // a payment, even when the wallet already holds four transfers.
    life.reject_signed(daily(life, &pending[0].0), codes::NOT_A_PAYMENT);
    let r = life.chain.sched.rules_at(life.next()).unwrap();
    let signed = SignedTx::decode_admitted(&sign_wallet(life, OWNER, &op, 0).bytes, r).unwrap();
    life.reject_signed(sign_wallet(life, OWNER, &edges::hold(&signed).0, 0), codes::NOT_A_PAYMENT);
    life.reject_signed(daily(life, &op), codes::SIGNER_THRESHOLD);
    let policy = daily(life, &edges::daily(addr(DAILY), addr(2)));
    life.submit_signed(policy, ZERO32, (0, 0));
    life.reject_signed(sign_wallet(life, DAILY, &op, 0), codes::TIP_NEEDS_MONEY);
    let lapse = life.time() + wr::LOCK_LAPSE_MS;
    let until = lapse + wr::LOCK_COOLDOWN_MS;
    lock(life, &op);
    let unlock = Op::WalletLock(wr::WalletLock { action: wr::UNLOCK });
    life.reject_signed(daily(life, &unlock), codes::SIGNER_THRESHOLD);

    let pay = transfer(life.cur(), 2, 1);
    let last = life.chain.sched.slot_at_ms(lapse).unwrap() - 1;
    life.before(last);
    assert_eq!(life.time() + 30_000, lapse);
    let before = cash(life, 2);
    life.reject_signed(daily(life, &pay), codes::WALLET_LOCKED);
    life.block(last, None);
    assert_eq!(life.time(), lapse);
    life.reject_signed(daily(life, &op), codes::LOCK_REFUSED);
    let signed = daily(life, &pay);
    life.submit_signed(signed, ZERO32, (1, 0));
    assert_eq!(cash(life, 2), before + 1);

    replace(life, &pending);
    let last = life.chain.sched.slot_at_ms(until).unwrap() - 1;
    life.before(last);
    assert_eq!(life.time() + 30_000, until);
    life.reject_signed(daily(life, &op), codes::LOCK_REFUSED);
    life.block(last, None);
    assert_eq!(life.time(), until);
    lock(life, &op);
}
