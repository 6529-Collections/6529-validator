//! Follow a wallet's rights and balances through changes of membership and policy.
use super::*;
use chain_exec::{delegations, merges, policy, typed::Principal, validator_seat};
use chain_tx::{
    codes::{self, Reject},
    header::{SigEntry, ROLE_MERGE_SOURCE},
    identity_extras::DelegationManagerSet,
    merges::{IdentityMerge, IdentityMergeStep},
    ops::{self, Op},
    shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
    validator_seat::ValidatorSeatSet,
};

#[path = "identity/contract.rs"]
mod contract;
pub(crate) use contract::prepare_appointment;
#[path = "identity/control.rs"]
mod control;
#[path = "identity/decisions.rs"]
mod decisions;
#[path = "identity/lifecycle.rs"]
mod lifecycle;
#[path = "identity/proposal_execution.rs"]
mod proposal_execution;
#[path = "identity/shared_works.rs"]
pub(super) mod shared_works;

fn member(i: u8) -> PolicyMember {
    PolicyMember { kind: MEMBER_WALLET, id: addr(i) }
}
fn member_rule() -> Vec<PolicyNode> {
    vec![PolicyNode::new(node::MEMBER, vec![], vec![0])]
}
fn single(i: u8) -> Policy {
    Policy::from_rules(
        vec![member(i)],
        vec![(class::MONEY, member_rule()), (class::POLICY, member_rule()), (class::RECOVERY, member_rule())],
    )
}

// The signer and a second wallet must both approve a payment.
fn both() -> Vec<PolicyNode> {
    vec![
        PolicyNode::new(node::MEMBER, vec![], vec![0]),
        PolicyNode::new(node::MEMBER, vec![], vec![1]),
        PolicyNode::new(node::ALL, vec![0, 1], vec![]),
    ]
}

pub(super) fn two_wallets(x: &mut Run) {
    x.applied_day();
    let join = Op::IdentityJoin(ops::IdentityJoin { wallet: wallet(11).address() });
    x.with_second_wallet(1, &join, chain_tx::header::ROLE_JOINER, 11, 0);
    let mut members = vec![member(1), member(11)];
    members.sort_by_key(|m| m.id);
    let p =
        Policy::from_rules(members, vec![(class::MONEY, both()), (class::POLICY, both()), (class::RECOVERY, both())]);
    let set = Op::PolicySet(p.clone());
    let t = x.signed_request(1, person(1), (set.code(), set.version()), set.to_value());
    // The only senior wallet adopts the policy. A retry already needs both.
    x.submit_signed(1, t, Some(0), None, Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    assert_eq!(policy::in_force(&x.s, &person(1), x.now).unwrap().unwrap().policy, p);
}

pub(super) fn two_keys(x: &mut Run, delayed: bool) {
    use chain_tx::wallet_rules::WalletPolicy;
    let mut members = vec![member(3), member(4)];
    members.sort_by_key(|m| m.id);
    let mut rules =
        vec![(class::MONEY, both()), (class::POLICY, both()), (class::RECOVERY, both()), (class::STOP, both())];
    if delayed {
        rules.push((class::EVERYDAY, member_rule()));
    }
    let p = WalletPolicy::from_rules(members, rules, 10u128.pow(18), 7);
    let set = Op::PolicySet2(p.clone());
    let t = x.signed_request(3, ZERO32, (set.code(), set.version()), set.to_value());
    x.submit_signed(3, t, Some(0), None, Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    assert_eq!(chain_exec::wallet::record(&x.s, &wallet(3).address()).unwrap().unwrap().policy, p);
}

fn principal(x: &Run, id: &B32) -> Principal {
    typed::get(&x.s, &keys::principal(id)).unwrap()
}

impl Run {
    fn own(&mut self, who: u8, action: &Op, expected: u16) -> B32 {
        self.request(who, person(who), (action.code(), action.version()), action.to_value(), expected)
    }
    fn address_op(&mut self, who: u8, action: &Op, expected: u16) -> B32 {
        self.request(who, ZERO32, (action.code(), action.version()), action.to_value(), expected)
    }
    pub(super) fn with_second_wallet(&mut self, who: u8, action: &Op, role: u8, other: u8, expected: u16) -> B32 {
        let mut t = self.signed_request(who, person(who), (action.code(), action.version()), action.to_value());
        let id = t.tx_id().unwrap();
        t.signatures.push(SigEntry { role, ..wallet(other).entry(&id) });
        // Signer checks precede the nonce. A merge moves the source wallet.
        let duplicate = if role == ROLE_MERGE_SOURCE && expected == 0 {
            Reject::signatures(codes::KEY_NOT_BOUND, 2)
        } else {
            Reject::header(codes::NONCE, 7)
        };
        self.submit_signed(who, t, Some(expected), None, duplicate)
    }
    fn applied_day(&mut self) {
        use chain_exec::tdh::{lone_cid, TdhLeaf};
        let day = (self.now / DAY - 1) as u32;
        let a = wallet(1).address();
        let leaf = TdhLeaf { wallet: a, cid: lone_cid(&a), identity_tdh: 10_000, wallet_tdh: 10_000, wallet_count: 1 };
        let (wallet_root, changes_root) = self.lists.insert(day, vec![leaf], vec![]).unwrap();
        let record = typed::TdhDay { wallet_count: 1, wallet_root, changes_root, ..Default::default() };
        typed::put(&mut self.s, &keys::tdh_day(day), &record).unwrap();
        typed::put(&mut self.s, &keys::meta(), &typed::Meta { tdh_cycle_current: day }).unwrap();
    }
}

#[test]
fn a_shared_account_requires_proven_members() {
    let mut x = Run::new();
    let refused = x.own(1, &Op::SharedCreate(single(11)), codes::MEMBER_UNPROVEN);
    let account = |id| ids::object_id(&id, 0, ids::kind::PRINCIPAL);
    assert!(!records::exists(&x.s, &keys::principal(&account(refused))).unwrap());
    let id = account(x.own(1, &Op::SharedCreate(single(2)), 0));
    let p = principal(&x, &id);
    assert_eq!((p.kind, p.status, p.created_height), (Principal::SHARED, Principal::ACTIVE, x.height - 1));
    assert_eq!(policy::record(&x.s, &id).unwrap().unwrap().policy, single(2));
    assert_eq!(x.principal_cash(1), BAL);
}

#[test]
fn both_identities_sign_the_merge_and_a_third_wallet_finishes_it() {
    let mut x = Run::new();
    x.applied_day();
    let into = person(1);
    let from = person(2);
    let merge = |keep_handle| Op::IdentityMerge(IdentityMerge { from, keep_handle, max_units: 0 });
    x.with_second_wallet(1, &merge(1), ROLE_MERGE_SOURCE, 2, codes::NOT_FOUND);
    assert_eq!(policy::bound_to(&x.s, &wallet(2).address()).unwrap(), Some(from));
    assert_eq!(x.cash(1), BAL);
    let id = x.with_second_wallet(1, &merge(0), ROLE_MERGE_SOURCE, 2, 0);
    let work = merges::record(&x.s, &into).unwrap().unwrap();
    assert_eq!(work.merge_id, chain_tx::merges::merge_id(&id));
    assert_eq!(work.reserve_payer, wallet(1).address());
    let locked = u128::from(work.units_paid) * work.unit_fee;
    assert!(locked > 0);
    assert_eq!(merges::reserve::held(&x.s, &work.merge_id, &x.cur()).unwrap(), Some(locked));
    assert_eq!(x.cash(1), BAL - locked);
    assert_eq!(principal(&x, &from).status, Principal::MERGING);
    assert_eq!(policy::bound_to(&x.s, &wallet(2).address()).unwrap(), Some(into));
    let step = Op::IdentityMergeStep(IdentityMergeStep { into, max_units: 48 });
    x.address_op(3, &step, 0);
    let left = merges::record(&x.s, &into).unwrap().unwrap();
    assert_eq!(left.units_paid, work.units_paid - 48);
    let remaining = left.unit_fee * u128::from(left.units_paid);
    assert_eq!(merges::reserve::held(&x.s, &work.merge_id, &x.cur()).unwrap(), Some(remaining));
    assert_eq!(x.cash(1), BAL - remaining);
    x.address_op(3, &step, 0);
    assert!(merges::record(&x.s, &into).unwrap().is_none());
    assert_eq!(principal(&x, &from).status, Principal::MERGED);
    assert_eq!(principal(&x, &into).merged_from, vec![from]);
    assert_eq!(merges::reserve::held(&x.s, &work.merge_id, &x.cur()).unwrap(), None);
    x.address_op(3, &step, codes::NOT_FOUND);
    assert_eq!(x.cash(1), BAL);
    assert_eq!(x.cash(2), 2 * BAL);
    assert_eq!(x.principal_cash(2), 0);
    assert_eq!(x.cash(3), BAL);
    assert_eq!(x.principal_cash(1), BAL);
}

#[test]
fn a_manager_can_delegate_only_during_the_appointment() {
    let mut x = Run::new();
    let appointment = ops::DelegationSet {
        collection: [0x51; 20],
        delegate: wallet(2).address(),
        use_case: ops::use_case::SUB_DELEGATION,
        all_tokens: 1,
        token_id: ZERO32,
        expiry: T / 1_000 + 86_400,
    };
    let set = |expiry| Op::DelegationSet(ops::DelegationSet { expiry, ..appointment });
    let target = ops::DelegationRevoke {
        scope: ops::SCOPE_ADDRESS,
        holder: addr(1),
        collection: appointment.collection,
        delegate: wallet(3).address(),
        use_case: ops::use_case::MINTING,
        all_tokens: 1,
        token_id: ZERO32,
    };
    let grant = |expiry| {
        Op::DelegationManagerSet(DelegationManagerSet {
            scope: target.scope,
            holder: target.holder,
            collection: target.collection,
            delegate: target.delegate,
            use_case: target.use_case,
            all_tokens: target.all_tokens,
            token_id: target.token_id,
            expiry,
        })
    };
    let key = delegations::revoke_key(&target);
    let revoke = Op::DelegationManagerRevoke(target);
    let valid = grant(appointment.expiry);
    x.address_op(2, &valid, codes::NOT_MANAGER);
    x.address_op(1, &set(T / 1_000), codes::DELEGATION_TERM);
    x.address_op(1, &set(appointment.expiry), 0);
    x.address_op(2, &grant(appointment.expiry + 1), codes::DELEGATION_TERM);
    assert!(delegations::get(&x.s, &key).unwrap().is_none());
    x.address_op(2, &valid, 0);
    let d = delegations::get(&x.s, &key).unwrap().unwrap();
    assert_eq!((d.set_by, d.expiry), (wallet(2).address(), appointment.expiry));
    x.address_op(2, &revoke, 0);
    assert!(delegations::get(&x.s, &key).unwrap().is_none());
    x.address_op(2, &revoke, codes::DELEGATION_ABSENT);
    x.address_op(2, &valid, 0);
    let renounce = Op::DelegationRenounce(target);
    x.address_op(3, &renounce, 0);
    x.address_op(3, &renounce, codes::DELEGATION_ABSENT);
    let end = Op::DelegationRevoke(ops::DelegationRevoke {
        delegate: appointment.delegate,
        use_case: appointment.use_case,
        ..target
    });
    x.address_op(1, &end, 0);
    x.address_op(1, &end, codes::DELEGATION_ABSENT);
    x.address_op(2, &valid, codes::NOT_MANAGER);
    assert!(delegations::get(&x.s, &key).unwrap().is_none());
    for i in 1..=3 {
        assert_eq!(x.cash(i), BAL);
    }
}

#[test]
fn the_identity_policy_controls_the_validator_seat_and_recovery() {
    let mut x = Run::new();
    x.applied_day();
    let p = person(1);
    let seat = |i| Op::ValidatorSeatSet(ValidatorSeatSet { account: addr(i) });
    x.own(1, &seat(1), codes::SEAT_NEEDS_POLICY);
    x.own(1, &Op::PolicySet(single(2)), codes::MEMBER_NOT_BOUND);
    x.own(1, &Op::PolicySet(single(1)), 0);
    assert_eq!(policy::record(&x.s, &p).unwrap().unwrap().policy, single(1));
    x.own(1, &seat(2), codes::NOT_IN_IDENTITY);
    let height = x.height;
    x.own(1, &seat(1), 0);
    x.own(1, &seat(1), codes::NO_CHANGE);
    assert_eq!(
        validator_seat::of(&x.s, &p).unwrap(),
        Some(typed::ValidatorSeat { account: addr(1), set_height: height })
    );
    x.own(1, &Op::RecoveryStart(single(2)), codes::MEMBER_NOT_BOUND);
    x.own(1, &Op::RecoveryStart(single(1)), 0);
    let pending = policy::record(&x.s, &p).unwrap().unwrap().pending.unwrap();
    assert!(pending.is(typed::PendingPolicy::RECOVERY));
    let cancel = Op::PolicyCancel(ops::PolicyCancel { kind: ops::CANCEL_RECOVERY, proposal_id: ZERO32 });
    x.own(1, &cancel, 0);
    x.own(1, &cancel, codes::NOT_FOUND);
    assert!(policy::record(&x.s, &p).unwrap().unwrap().pending.is_none());
    assert_eq!(x.principal_cash(1), BAL);
}
