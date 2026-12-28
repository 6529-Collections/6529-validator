//! A shared account can pay through either execution form. Only the
//! numbered action form can dispatch changes to the shared rules.
use super::*;
use chain_exec::{
    handlers::proposal_actions::read,
    typed::{PendingPolicy, Proposal, Proposal2, StoredProposal},
};
use chain_tx::{
    envelope,
    ops::{BalanceTransfer, PolicyCancel, ProposalExecute, RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL},
    proposal_actions::{self as pa, Action, Pair, ProposalApprove3, ProposalCreate2, ProposalExecute3},
};

const UNIT: u128 = 1_000_000_000_000_000_000;

fn current(x: &Run, id: B32) -> Proposal2 {
    let Some(StoredProposal::V2(p)) = read(&x.s, &id).unwrap() else { panic!("missing proposal") };
    p
}

fn shared(x: &mut Run) -> B32 {
    x.applied_day();
    let mut money = member_rule();
    money.push(PolicyNode::new(node::AFTER, vec![], (T - DAY).to_be_bytes().to_vec()));
    money.push(PolicyNode::new(node::ALL, vec![0, 1], vec![]));
    let p = Policy::from_rules(
        vec![member(2)],
        vec![(class::MONEY, money), (class::POLICY, member_rule()), (class::RECOVERY, member_rule())],
    );
    let id = x.own(1, &Op::SharedCreate(p.clone()), 0);
    let account = ids::object_id(&id, 0, ids::kind::PRINCIPAL);
    assert_eq!(policy::record(&x.s, &account).unwrap().unwrap().policy, p);
    account
}

fn create(x: &mut Run, account: B32, action: &Action) -> B32 {
    let op = Op::ProposalCreate2(Box::new(ProposalCreate2 {
        account,
        expires_at: T + DAY,
        action: action.clone(),
        creator_indices: vec![],
    }));
    let created = if action.pair() == pa::PAIR_TRANSFER {
        x.uncharged(2, ZERO32, (op.code(), op.version()), op.to_value(), Reject::header(codes::PRE_IDENTITY_OP, 2));
        x.own(2, &op, 0)
    } else {
        x.address_op(2, &op, 0)
    };
    let id = ids::object_id(&created, 0, ids::kind::PROPOSAL);
    let p = current(x, id);
    assert_eq!((p.account, p.pair(), p.action_hash), (account, action.pair(), action.hash().unwrap()));
    assert_eq!((p.status, p.member_bits), (Proposal::OPEN, 0));
    id
}

fn vote(x: &mut Run, id: B32, action: Action, act: u8) {
    let p = current(x, id);
    let op = Op::ProposalApprove3(Box::new(ProposalApprove3 {
        proposal_id: id,
        account: p.account,
        expires_at: T + DAY,
        action,
        act,
    }));
    x.address_op(2, &op, 0);
    if act == pa::ACT_APPROVE {
        assert_eq!(current(x, id).member_bits, 1);
    } else {
        assert_eq!(current(x, id).status, Proposal::CANCELLED);
    }
}

fn payment(id: B32) -> Op {
    Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] })
}

fn execute(id: B32, (op_type, op_version): Pair) -> Op {
    Op::ProposalExecute3(ProposalExecute3 { proposal_id: id, op_type, op_version })
}

#[test]
fn a_signed_payment_executes_once_under_either_form() {
    let mut x = Run::new();
    let account = shared(&mut x);
    let asset_id = x.cur();
    let cash = |x: &Run| money::balance(&x.s, HolderKind::Principal, &account, &asset_id).unwrap();
    let deposit = Op::BalanceTransfer(BalanceTransfer {
        asset_id,
        amount: 50 * UNIT,
        recipient_kind: RECIPIENT_PRINCIPAL,
        recipient: account,
        memo: ZERO32,
    });
    x.address_op(1, &deposit, 0);
    assert_eq!((x.cash(1), cash(&x)), (BAL - 50 * UNIT, 50 * UNIT));
    for version in [1, 3] {
        let (before_cash, before_recipient) = (cash(&x), x.cash(4));
        let action = Action::Transfer(BalanceTransfer {
            asset_id,
            amount: 25 * UNIT,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: addr(4),
            memo: ZERO32,
        });
        let id = create(&mut x, account, &action);
        let before = current(&x, id);
        let old = payment(id);
        let named = execute(id, action.pair());
        x.uncharged(3, ZERO32, (old.code(), old.version()), old.to_value(), Reject::header(codes::PRE_IDENTITY_OP, 2));
        x.own(3, &old, codes::RULE_NOT_MET);
        x.address_op(3, &named, codes::RULE_NOT_MET);
        assert_eq!(current(&x, id), before);
        assert_eq!((cash(&x), x.cash(4)), (before_cash, before_recipient));
        vote(&mut x, id, action, pa::ACT_APPROVE);
        if version == 1 {
            x.own(3, &old, 0);
            x.address_op(3, &named, codes::PROPOSAL_CLOSED);
        } else {
            x.address_op(3, &named, 0);
            x.own(3, &old, codes::PROPOSAL_CLOSED);
        }
        assert_eq!(current(&x, id).status, Proposal::EXECUTED);
        assert_eq!((cash(&x), x.cash(4)), (before_cash - 25 * UNIT, before_recipient + 25 * UNIT));
    }
    assert_eq!((cash(&x), x.cash(4)), (0, BAL + 50 * UNIT));
    assert_eq!(x.cash(3), BAL);
    assert_eq!(x.principal_cash(3), BAL);
    assert!(x.paid[3] > 0 && x.person_paid[3] > 0);
}

#[test]
fn the_named_pair_changes_rules_and_cancels_only_its_own_pending_kind() {
    let mut x = Run::new();
    let account = shared(&mut x);
    let initial = policy::record(&x.s, &account).unwrap().unwrap();
    for (action, kind, delay) in [
        (Action::PolicySet(single(3)), PendingPolicy::WEAKENING, x.p.policy_delay_ms),
        (Action::RecoveryStart(single(3)), PendingPolicy::RECOVERY, x.p.recovery_delay_ms),
    ] {
        let id = create(&mut x, account, &action);
        let named = execute(id, action.pair());
        x.address_op(4, &named, codes::RULE_NOT_MET);
        vote(&mut x, id, action, pa::ACT_APPROVE);
        let approved = current(&x, id);
        let unknown = execute(id, (pa::PAIR_TRANSFER.0, u16::MAX));
        x.uncharged(
            4,
            ZERO32,
            (unknown.code(), unknown.version()),
            unknown.to_value(),
            Reject::field(codes::APPROVAL_FORM, 2, 0),
        );
        x.own(4, &payment(id), codes::APPROVAL_FORM);
        assert_eq!(x.last_detail, Reject::field(codes::APPROVAL_FORM, 1, 0).detail);
        x.address_op(4, &execute(id, pa::PAIR_TRANSFER), codes::APPROVAL_FORM);
        assert_eq!(x.last_detail, Reject::field(codes::APPROVAL_FORM, 2, 0).detail);
        assert_eq!(current(&x, id), approved);
        assert_eq!(policy::record(&x.s, &account).unwrap().unwrap(), initial);
        x.address_op(4, &named, 0);
        assert_eq!(current(&x, id).status, Proposal::EXECUTED);
        let after = policy::record(&x.s, &account).unwrap().unwrap();
        assert_eq!(after.policy, initial.policy);
        assert_eq!(after.pending, Some(PendingPolicy { kind, policy: single(3), applies_at_ms: x.now + delay }));
        x.address_op(4, &named, codes::PROPOSAL_CLOSED);
        let other = if kind == PendingPolicy::WEAKENING { ops::CANCEL_RECOVERY } else { ops::CANCEL_WEAKENING };
        for target in [other, kind] {
            let cancel = Action::PolicyCancel(PolicyCancel { kind: target, proposal_id: ZERO32 });
            let cancel_id = create(&mut x, account, &cancel);
            vote(&mut x, cancel_id, cancel.clone(), pa::ACT_APPROVE);
            let op = execute(cancel_id, pa::PAIR_POLICY_CANCEL);
            if target == kind {
                x.address_op(4, &op, 0);
                assert_eq!(current(&x, cancel_id).status, Proposal::EXECUTED);
            } else {
                x.address_op(4, &op, codes::NOT_FOUND);
                assert_eq!(x.last_detail, 0);
                assert_eq!(current(&x, cancel_id).status, Proposal::OPEN);
                assert_eq!(policy::record(&x.s, &account).unwrap().unwrap(), after);
                // A failed action stays open. The creator must release
                // the slot before proposing the correct cancellation.
                vote(&mut x, cancel_id, cancel, pa::ACT_CLOSE);
            }
        }
        assert_eq!(policy::record(&x.s, &account).unwrap().unwrap(), initial);
    }
    assert_eq!(x.cash(4), BAL);
    assert_eq!(x.principal_cash(4), BAL);
}

#[test]
fn rule_fifteen_adds_the_named_form_without_retiring_the_payment_executor() {
    let clock = actions::calendar(&chain_tx::Rules::v1(actions::NET));
    let activation = clock.entries().iter().find(|r| r.rule_version == 15).unwrap().activation_slot;
    let before = clock.rules_at(activation - 1).unwrap();
    let after = clock.rules_at(activation).unwrap();
    assert_eq!((before.version, after.version), (14, 15));
    assert_eq!(after.proposal_forms_from_rule_version, 15);
    let boundary = clock.slot_start_ms(activation).unwrap();
    for (r, slot) in [(before, activation - 1), (after, activation)] {
        let mut x = Run::with_rules(4, r.clone());
        x.now = clock.slot_start_ms(slot).unwrap();
        x.height = slot;
        let id = [7; 32];
        for op in [payment(id), execute(id, pa::PAIR_TRANSFER)] {
            let t = x.signed_request(1, person(1), (op.code(), op.version()), op.to_value());
            let bytes = t.encode().unwrap();
            let at = Block { height: x.height, time_ms: x.now };
            let admitted = tx::admit_signed_at(&x.s, &bytes, r, &at, &Native);
            if r.version == 14 && op.version() == 3 {
                let reject = Reject::new(codes::UNKNOWN_VERSION);
                assert_eq!(envelope::admit(&bytes, r).err(), Some(reject));
                assert!(matches!(admitted, Err(chain_exec::Fail::Rule(e)) if e == reject));
            } else {
                assert_eq!(envelope::admit(&bytes, r).unwrap().tx_id, t.tx_id().unwrap());
                assert_eq!(admitted.unwrap().0.tx_id, t.tx_id().unwrap());
            }
        }
    }
    // A still-valid signature made just before activation can be
    // decoded, but step 9 bars that old rule version before any debit.
    let mut previous = Run::with_rules(4, before.clone());
    previous.now = boundary - 1;
    let op = payment([7; 32]);
    let t = previous.signed_request(1, person(1), (op.code(), op.version()), op.to_value());
    let mut current = Run::with_rules(4, after.clone());
    current.height = activation;
    current.now = boundary;
    envelope::check_window(&t.header, boundary).unwrap();
    assert_eq!(envelope::admit(&t.encode().unwrap(), after).unwrap().tx_id, t.tx_id().unwrap());
    let roots = current.s.roots();
    let reject = Reject::header(codes::APPROVAL_FORM, 1);
    current.submit_signed(1, t, Expected::Uncharged(reject), None, reject);
    assert_eq!(current.s.roots(), roots);
}
