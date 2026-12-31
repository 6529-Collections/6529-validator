//! The daily key can lock the wallet and pay small amounts. Only the
//! other key meets the money rule, so the lock has a time limit.
use chain_tx::{
    envelope::SignedTx,
    hash::{B32, ZERO32},
    holds as h,
    ops::Op,
    shared::{class, node, PolicyMember, PolicyNode, MEMBER_WALLET},
    wallet_rules::WalletPolicy,
};

pub(super) fn daily(owner: B32, other: B32) -> Op {
    let mut members = [owner, other];
    members.sort();
    let index = u8::from(members[0] != owner);
    let allow = |i| vec![PolicyNode::new(node::MEMBER, vec![], vec![i])];
    Op::PolicySet2(WalletPolicy::from_rules(
        members.into_iter().map(|id| PolicyMember { kind: MEMBER_WALLET, id }).collect(),
        vec![(class::MONEY, allow(1 - index)), (class::POLICY, allow(index)), (class::EVERYDAY, allow(index))],
        10u128.pow(18),
        7,
    ))
}

pub(super) fn hold(pay: &SignedTx) -> (Op, B32) {
    let body = pay.body_bytes().unwrap();
    let id = h::hold_id(&pay.header.principal, &pay.header.key_id, pay.op_type, pay.op_version, &body);
    let request = h::PaymentHold {
        action: h::HOLD,
        op_type: pay.op_type,
        op_version: pay.op_version.try_into().unwrap(),
        body,
        hold_id: ZERO32,
    };
    (Op::PaymentHold(request), id)
}

pub(super) fn cancel(hold_id: B32) -> Op {
    Op::PaymentHold(h::PaymentHold { action: h::CANCEL, hold_id, ..Default::default() })
}
