//! Changes to a wallet's signing rules, lock and delayed payments.
use super::*;
use chain_tx::{holds as h, wallet_rules as wr};

fn rules(i: u8) -> wr::WalletPolicy {
    wr::WalletPolicy::from_rules(
        vec![member(i)],
        vec![
            (class::MONEY, member_rule()),
            (class::POLICY, member_rule()),
            (class::RECOVERY, member_rule()),
            (class::EVERYDAY, member_rule()),
            (class::STOP, member_rule()),
        ],
        10u128.pow(18),
        7,
    )
}

fn record(x: &Run) -> chain_exec::wallet::WalletRecord {
    chain_exec::wallet::record(&x.s, &wallet(1).address()).unwrap().unwrap()
}

#[test]
fn wallet_recovery_needs_the_new_member_and_can_be_stopped() {
    let mut x = Run::new();
    x.address_op(1, &Op::PolicySet2(rules(11)), codes::MEMBER_UNPROVEN);
    assert!(chain_exec::wallet::record(&x.s, &wallet(1).address()).unwrap().is_none());
    x.address_op(1, &Op::PolicySet2(rules(1)), 0);
    assert_eq!(record(&x).policy, rules(1));
    let recover = |i| Op::RecoveryStart2(wr::RecoveryStart2 { policy: rules(i), starters: 1 });
    x.address_op(1, &recover(11), codes::MEMBER_UNPROVEN);
    assert!(record(&x).pending.is_none());
    x.address_op(1, &recover(2), 0);
    assert!(record(&x).recovery_pending(x.now));
    assert_eq!(record(&x).pending.unwrap().policy, rules(2));
    assert_eq!(record(&x).policy, rules(1));
    let cancel = Op::PolicyCancel(ops::PolicyCancel { kind: ops::CANCEL_RECOVERY, proposal_id: ZERO32 });
    change_once(&mut x, &cancel, Reject::field(codes::NOT_FOUND, 1, 0));
    assert!(record(&x).pending.is_none());
    assert_eq!(record(&x).policy, rules(1));
    assert_eq!(x.cash(1), BAL);
}

// These wallet checks run before the fee step. Verify the exact refusal
// both on retry and on a second request signed with the next nonce.
fn change_once(x: &mut Run, op: &Op, reason: Reject) {
    let pair = (op.code(), op.version());
    let signed = x.signed_request(1, ZERO32, pair, op.to_value());
    x.submit_signed(1, signed, Some(0), None, reason);
    let next = nonce::expected(&x.s, &ZERO32, &addr(1), 0).unwrap();
    x.uncharged(1, ZERO32, pair, op.to_value(), reason);
    assert_eq!(nonce::expected(&x.s, &ZERO32, &addr(1), 0).unwrap(), next);
    assert_eq!(x.cash(1), BAL);
}

#[test]
fn a_lock_changes_only_once_in_each_direction() {
    let mut x = Run::new();
    x.address_op(1, &Op::PolicySet2(rules(1)), 0);
    for (action, locked) in [(wr::LOCK, true), (wr::UNLOCK, false)] {
        let lock = Op::WalletLock(wr::WalletLock { action });
        change_once(&mut x, &lock, Reject::field(codes::LOCK_REFUSED, 1, 0));
        assert_eq!(record(&x).locked(x.now), locked);
    }
}

#[test]
fn a_hold_and_its_cancellation_leave_the_transfer_unpaid() {
    let mut x = Run::new();
    x.address_op(1, &Op::PolicySet2(rules(1)), 0);
    let amount = 100 * 10u128.pow(18);
    let transfer = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: x.cur(),
        amount,
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: addr(2),
        memo: ZERO32,
    });
    let pay = x.signed_request(1, ZERO32, (transfer.code(), transfer.version()), transfer.to_value());
    let body = pay.body_bytes().unwrap();
    let hold_id = h::hold_id(&ZERO32, &addr(1), pay.op_type, pay.op_version, &body);
    let hold = Op::PaymentHold(h::PaymentHold {
        action: h::HOLD,
        op_type: pay.op_type,
        op_version: pay.op_version.try_into().unwrap(),
        body,
        hold_id: ZERO32,
    });
    change_once(&mut x, &hold, Reject::new(codes::HOLD_EXISTS));
    let read = |x: &Run| chain_exec::holds::held(&x.s, &wallet(1).address()).unwrap();
    let held = read(&x).unwrap();
    let due_ms = x.now + x.p.rules.hold_delay_ms;
    assert_eq!(
        held.holds,
        vec![typed::HeldPayment { hold_id, amount, due_ms, end_ms: due_ms + x.p.rules.hold_life_ms }]
    );
    assert_eq!(x.cash(2), BAL);
    let cancel = Op::PaymentHold(h::PaymentHold { action: h::CANCEL, hold_id, ..Default::default() });
    change_once(&mut x, &cancel, Reject::new(codes::NO_SUCH_HOLD));
    assert!(read(&x).is_none());
    assert_eq!(x.cash(2), BAL);
}

#[path = "../../common/wallet_boundaries.rs"]
mod edges;

fn payment(x: &Run, amount: u128) -> Op {
    Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: x.cur(),
        amount,
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: addr(2),
        memo: ZERO32,
    })
}

// Admission tries the lock on a copy. Execution repeats the same change
// with the same signer and time. A refusal cannot charge for a write.
#[test]
fn a_lapsed_lock_allows_payments_before_the_locker_can_lock_again() {
    let mut x = Run::new();
    let lock = Op::WalletLock(wr::WalletLock { action: wr::LOCK });
    let refused = Reject::field(codes::LOCK_REFUSED, 1, 0);
    let pair = (lock.code(), lock.version());
    let needs_money = Reject::signatures(codes::SIGNER_THRESHOLD, 0);
    x.uncharged(1, ZERO32, pair, lock.to_value(), needs_money);
    x.address_op(1, &edges::daily(addr(1), addr(2)), 0);
    x.now += u64::from(x.p.rules.slot_ms);
    let at = x.now;
    change_once(&mut x, &lock, refused);
    let owner = wallet(1).address();
    let lapse = at + wr::LOCK_LAPSE_MS;
    let until = lapse + wr::LOCK_COOLDOWN_MS;
    let locked = |t| wr::Lock { locker: owner, confirmed: false, since_ms: t, lapse_at_ms: t + wr::LOCK_LAPSE_MS };
    let first = record(&x);
    assert_eq!(first.locks.lock, Some(locked(at)));
    let unlock = Op::WalletLock(wr::WalletLock { action: wr::UNLOCK });
    x.uncharged(1, ZERO32, pair, unlock.to_value(), needs_money);
    let send = payment(&x, 1);
    x.now = lapse - 1;
    assert!(first.locked(x.now));
    x.uncharged(1, ZERO32, (send.code(), send.version()), send.to_value(), Reject::new(codes::WALLET_LOCKED));
    x.now = lapse;
    assert!(!first.locked(x.now));
    x.uncharged(1, ZERO32, pair, lock.to_value(), refused);
    x.address_op(1, &send, 0);
    assert_eq!((x.cash(1), x.cash(2)), (BAL - 1, BAL + 1));
    x.now = until - 1;
    assert!(first.locks.on_cooldown(&owner, x.now, false));
    x.uncharged(1, ZERO32, pair, lock.to_value(), refused);
    x.now = until;
    assert!(!first.locks.on_cooldown(&owner, x.now, false));
    let signed = x.signed_request(1, ZERO32, pair, lock.to_value());
    x.submit_signed(1, signed, Some(0), None, refused);
    assert_eq!(record(&x).locks.lock, Some(locked(until)));
    assert!(record(&x).locks.cooldown.is_empty());
    assert_eq!((x.cash(1), x.cash(2)), (BAL - 1, BAL + 1));
}

// Admission decides which holds remain live. The handler writes that
// list. The fourth hold fills the list even for a retry of the same body.
#[test]
fn four_live_holds_prevent_a_fifth_until_cancellation_or_expiry() {
    let mut x = Run::new();
    x.now += 2 * u64::from(x.p.rules.slot_ms);
    assert_eq!(h::MAX_HOLDS, 4);
    let requests = [101, 102, 103, 104, 105].map(|units| {
        let pay = payment(&x, units * 10u128.pow(18));
        edges::hold(&x.signed_request(1, ZERO32, (pay.code(), pay.version()), pay.to_value()))
    });
    let entries = |x: &Run| chain_exec::holds::held(&x.s, &wallet(1).address()).unwrap().unwrap().holds;
    let full = Reject::new(codes::HOLD_FULL);
    let exists = Reject::new(codes::HOLD_EXISTS);
    let absent = Reject::new(codes::NO_SUCH_HOLD);
    let pair = (h::PAYMENT_HOLD, 1);
    // A valid payment without a wallet policy fails on field 1. Under
    // a policy the held action itself must be a payment, field 2.
    x.uncharged(1, ZERO32, pair, requests[0].0.to_value(), Reject::field(codes::NOT_A_PAYMENT, 1, 0));
    x.address_op(1, &Op::PolicySet2(rules(1)), 0);
    let lock = Op::WalletLock(wr::WalletLock { action: wr::LOCK });
    let signed = x.signed_request(1, ZERO32, (lock.code(), lock.version()), lock.to_value());
    x.uncharged(1, ZERO32, pair, edges::hold(&signed).0.to_value(), Reject::field(codes::NOT_A_PAYMENT, 2, 0));
    let due = x.now + x.p.rules.hold_delay_ms;
    let end = due + x.p.rules.hold_life_ms;
    let mut expected = Vec::new();
    for (i, (op, id)) in requests[..4].iter().enumerate() {
        change_once(&mut x, op, if i == 3 { full } else { exists });
        expected.push(typed::HeldPayment {
            hold_id: *id,
            amount: (101 + i as u128) * 10u128.pow(18),
            due_ms: due,
            end_ms: end,
        });
        assert_eq!(entries(&x), expected);
    }
    let fifth = &requests[4].0;
    x.uncharged(1, ZERO32, pair, fifth.to_value(), full);
    change_once(&mut x, &edges::cancel(requests[1].1), absent);
    expected.remove(1);
    assert_eq!(entries(&x), expected);
    change_once(&mut x, fifth, full);
    expected.push(typed::HeldPayment {
        hold_id: requests[4].1,
        amount: 105 * 10u128.pow(18),
        due_ms: due,
        end_ms: end,
    });
    assert_eq!(entries(&x), expected);
    x.now = end - 1;
    x.uncharged(1, ZERO32, pair, requests[1].0.to_value(), full);
    x.now = end;
    x.uncharged(1, ZERO32, pair, edges::cancel(requests[0].1).to_value(), absent);
    change_once(&mut x, fifth, exists);
    assert_eq!(
        entries(&x),
        vec![typed::HeldPayment {
            hold_id: requests[4].1,
            amount: 105 * 10u128.pow(18),
            due_ms: end + x.p.rules.hold_delay_ms,
            end_ms: end + x.p.rules.hold_delay_ms + x.p.rules.hold_life_ms,
        }]
    );
    change_once(&mut x, &edges::cancel(ZERO32), absent);
    assert!(chain_exec::holds::held(&x.s, &wallet(1).address()).unwrap().is_none());
    assert_eq!((x.cash(1), x.cash(2)), (BAL, BAL));
}
