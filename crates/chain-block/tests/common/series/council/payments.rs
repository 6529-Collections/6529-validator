//! Two payment forms share one balance. Each can use it only once.
use super::*;
use chain_tx::{
    ops::{BalanceTransfer, ProposalApprove, ProposalCreate, ProposalExecute, RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL},
    proposal_actions::{self as pa, Action, ProposalApprove3, ProposalCreate2, ProposalExecute3},
    shared::{self, class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
};

const COIN: u128 = 1_000_000_000_000_000_000;

fn policy(member: u8, starts: u64) -> Policy {
    let rule = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let mut pay = rule();
    pay.push(PolicyNode::new(node::AFTER, vec![], starts.to_be_bytes().to_vec()));
    pay.push(PolicyNode::new(node::ALL, vec![0, 1], vec![]));
    Policy::from_rules(
        vec![PolicyMember { kind: MEMBER_WALLET, id: addr(member) }],
        vec![(class::MONEY, pay), (class::POLICY, rule()), (class::RECOVERY, rule())],
    )
}

fn fund(life: &mut Story<'_>, amount: u128) -> B32 {
    let terms = policy(2, life.time() - DAY);
    let creation = signed(life, 1, person(1), &Op::SharedCreate(terms.clone()), 0);
    let account = object_id(&creation, 0, kind::PRINCIPAL);
    let policy_now = |c: &Chain| chain_exec::policy::record(&c.state, &account).unwrap().unwrap();
    assert_eq!(policy_now(&life.chain).policy, terms);
    let asset_id = life.cur();
    let deposit = Op::BalanceTransfer(BalanceTransfer {
        asset_id,
        amount,
        recipient_kind: RECIPIENT_PRINCIPAL,
        recipient: account,
        memo: ZERO32,
    });
    let order =
        transaction(&life.chain, life.next(), 1, ZERO32, (deposit.code(), deposit.version()), deposit.to_value(), 0);
    life.submit_signed(order, ZERO32, (amount, 0));
    account
}

pub(super) fn run(life: &mut Story<'_>) {
    let asset_id = life.cur();
    let original = policy(2, life.time() - DAY);
    let account = fund(life, 50 * COIN);
    let balances = |c: &Chain| {
        let amount = |k, owner| money::balance(&c.state, k, &owner, &asset_id).unwrap();
        (amount(HolderKind::Principal, account), amount(HolderKind::Address, addr(5)))
    };
    assert_eq!(balances(&life.chain), (50 * COIN, BAL));
    for version in [1, 3] {
        let before = balances(&life.chain);
        pay(life, account, version);
        assert_eq!(balances(&life.chain), (before.0 - 25 * COIN, before.1 + 25 * COIN));
    }
    assert_eq!(balances(&life.chain), (0, BAL + 50 * COIN));
    withdraw(life, account);
    let current = chain_exec::policy::record(&life.chain.state, &account).unwrap().unwrap();
    assert_eq!(current.policy, original);
}

// Execute an original payment before the creation form retires. Test a
// fresh signature at the next rule, still inside the same payment window.
pub(super) fn earlier(life: &mut Story<'_>) -> u64 {
    let boundary = life.chain.sched.entries().iter().find(|e| e.rule_version == 15).unwrap().activation_slot;
    life.voting_prefix(boundary - 8);
    assert_eq!(life.chain.sched.rules_at(life.next()).unwrap().version, 14);
    let account = fund(life, COIN);
    let asset_id = life.cur();
    let balances = |c: &Chain| {
        let amount = |k, owner| money::balance(&c.state, k, &owner, &asset_id).unwrap();
        (amount(HolderKind::Principal, account), amount(HolderKind::Address, addr(4)))
    };
    assert_eq!(balances(&life.chain), (COIN, BAL));
    let terms = ProposalCreate {
        account,
        expires_at: life.time() + DAY,
        op_type: pa::PAIR_TRANSFER.0,
        action: BalanceTransfer {
            asset_id,
            amount: COIN,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: addr(4),
            memo: ZERO32,
        },
    };
    let op = Op::ProposalCreate(terms.clone());
    signed(life, 1, person(1), &op, codes::CREATOR_NOT_ELIGIBLE);
    let created = signed(life, 2, person(2), &op, 0);
    let id = object_id(&created, 0, kind::PROPOSAL);
    let exec = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
    signed(life, 3, person(3), &exec, codes::RULE_NOT_MET);
    assert_eq!(balances(&life.chain), (COIN, BAL));
    let digest = shared::approve_digest(&actions::NET, &id, &terms);
    let approval = signed(life, 1, person(1), &bearer(id, digest), 0);
    let execution = signed(life, 3, person(3), &exec, 0);
    signed(life, 3, person(3), &exec, codes::PROPOSAL_CLOSED);
    let Some(StoredProposal::V1(p)) = proposal_actions::read(&life.chain.state, &id).unwrap() else {
        panic!("missing original payment")
    };
    assert_eq!(p.status, Proposal::EXECUTED);
    assert_eq!(balances(&life.chain), (0, BAL + COIN));
    assert_eq!(life.next(), boundary - 1);
    life.block(boundary - 1, None);
    let retired = transaction(&life.chain, boundary, 2, person(2), (0x0108, 1), op.to_value(), 0);
    life.reject_signed(retired, codes::UNKNOWN_VERSION);
    assert_eq!(balances(&life.chain), (0, BAL + COIN));
    println!("COUNCIL_RETIRED|14|15|{}|{}|{}|{}", hex(&created), hex(&approval), hex(&execution), hex(&id));
    boundary
}

fn consent(id: B32, terms: &ProposalCreate2, act: u8) -> Op {
    Op::ProposalApprove3(Box::new(ProposalApprove3 {
        proposal_id: id,
        account: terms.account,
        action: terms.action.clone(),
        expires_at: terms.expires_at,
        act,
    }))
}

fn bearer(id: B32, digest: B32) -> Op {
    Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals: vec![wallet(2).sign(&digest).to_vec()] })
}

fn pay(life: &mut Story<'_>, account: B32, version: u16) {
    let transfer = BalanceTransfer {
        asset_id: life.cur(),
        amount: 25 * COIN,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: addr(5),
        memo: ZERO32,
    };
    let expires_at = life.time() + DAY;
    let terms =
        ProposalCreate2 { account, expires_at, action: Action::Transfer(transfer.clone()), creator_indices: vec![] };
    let create = Op::ProposalCreate2(Box::new(terms.clone()));
    let signed_id = signed(life, 2, person(2), &create, 0);
    let id = object_id(&signed_id, 0, kind::PROPOSAL);
    let initial = proposal(&life.chain, &id);
    assert_eq!(initial.action_hash, terms.action.hash().unwrap());
    assert_eq!(initial.pair(), pa::PAIR_TRANSFER);
    let old = Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
    let named = Op::ProposalExecute3(ProposalExecute3 {
        proposal_id: id,
        op_type: initial.op_type,
        op_version: initial.op_version,
    });
    let (who, exec, other, repeat) =
        if version == 1 { (person(3), &old, ZERO32, &named) } else { (ZERO32, &named, person(3), &old) };
    signed(life, 3, who, exec, codes::RULE_NOT_MET);
    assert_eq!(proposal(&life.chain, &id), initial);
    let approval = if version == 1 {
        let t = ProposalCreate { account, expires_at, op_type: initial.op_type, action: transfer };
        let hash = shared::approve_digest(&actions::NET, &id, &t);
        signed(life, 1, person(1), &bearer(id, hash), 0)
    } else {
        signed(life, 2, ZERO32, &consent(id, &terms, pa::ACT_APPROVE), 0)
    };
    assert_eq!(proposal(&life.chain, &id).member_bits, 1);
    let execution = signed(life, 3, who, exec, 0);
    signed(life, 3, other, repeat, codes::PROPOSAL_CLOSED);
    assert_eq!(proposal(&life.chain, &id).status, Proposal::EXECUTED);
    println!("COUNCIL_PAYMENT|{version}|{}|{}|{}|{}", hex(&signed_id), hex(&approval), hex(&execution), hex(&id));
}

fn withdraw(life: &mut Story<'_>, account: B32) {
    let expires_at = life.time() + DAY;
    let terms = ProposalCreate2 {
        account,
        expires_at,
        action: Action::PolicySet(policy(3, life.time() - DAY)),
        creator_indices: vec![],
    };
    let op = Op::ProposalCreate2(Box::new(terms.clone()));
    signed(life, 1, ZERO32, &op, codes::CREATOR_NOT_ELIGIBLE);
    let id = object_id(&signed(life, 2, ZERO32, &op, 0), 0, kind::PROPOSAL);
    let p = proposal(&life.chain, &id);
    let digest = pa::bearer_digest(&actions::NET, &id, &account, p.pair(), &p.action_hash, expires_at).unwrap();
    let by_bearer = bearer(id, digest);
    signed(life, 1, person(1), &by_bearer, 0);
    assert_eq!(proposal(&life.chain, &id).member_bits, 1);
    signed(life, 2, ZERO32, &consent(id, &terms, pa::ACT_WITHDRAW), 0);
    signed(life, 1, person(1), &by_bearer, codes::PROPOSAL_APPROVAL_INVALID);
    signed(life, 3, ZERO32, &consent(id, &terms, pa::ACT_APPROVE), codes::PROPOSAL_APPROVAL_INVALID);
    assert_eq!(proposal(&life.chain, &id).member_bits, 0);
    signed(life, 2, ZERO32, &consent(id, &terms, pa::ACT_CLOSE), 0);
    assert_eq!(proposal(&life.chain, &id).status, Proposal::CANCELLED);
}
