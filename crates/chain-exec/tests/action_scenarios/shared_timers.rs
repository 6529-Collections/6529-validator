//! Signed transfer proposal on a shared account and its two automatic steps.
use super::*;
use chain_exec::{
    handlers::proposal_actions::read,
    policy,
    typed::{AccountPolicy, Principal, Proposal, StoredProposal},
};
use chain_tx::{
    proposal_actions::{Action, ProposalApprove3, ProposalCreate2, ACT_APPROVE},
    shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
};

#[test]
fn an_unexecuted_shared_payment_purges_its_approval_in_the_next_block() {
    let mut x = Run::new();
    x.funded_day();
    let account = [0xa3; 32];
    let principal = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut x.s, &keys::principal(&account), &principal).unwrap();
    let members = (1..=3).map(|i| PolicyMember { kind: MEMBER_WALLET, id: addr(i) }).collect();
    let rule = || {
        let mut entries: Vec<_> = (0..3).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect();
        entries.push(PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![2]));
        entries
    };
    let mut money_rule = rule();
    money_rule.push(PolicyNode::new(node::AFTER, vec![], (T - DAY).to_be_bytes().to_vec()));
    money_rule.push(PolicyNode::new(node::ALL, vec![3, 4], vec![]));
    let policy = Policy::from_rules(
        members,
        vec![(class::MONEY, money_rule), (class::POLICY, rule()), (class::RECOVERY, rule())],
    );
    policy::put(&mut x.s, &account, &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
    let cur = x.cur();
    money::credit(&mut x.s, HolderKind::Principal, &account, &cur, 50 * ONE).unwrap();
    let action = Action::Transfer(BalanceTransfer {
        asset_id: cur,
        amount: 25 * ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: addr(4),
        memo: ZERO32,
    });
    let expires_at = T + 10 * DAY;
    let create = Op::ProposalCreate2(Box::new(ProposalCreate2 {
        account,
        expires_at,
        action: action.clone(),
        creator_indices: vec![],
    }));
    let id = ids::object_id(&submit(&mut x, 1, person(1), create, 0), 0, ids::kind::PROPOSAL);
    let approve = Op::ProposalApprove3(Box::new(ProposalApprove3 {
        proposal_id: id,
        account,
        action,
        expires_at,
        act: ACT_APPROVE,
    }));
    submit(&mut x, 2, ZERO32, approve, 0);
    let end = (expires_at / DAY + 1) * DAY;
    let slot = u64::from(x.p.slot_ms);
    for (now, kind, due) in [(end - slot, 0x0f3d, false), (end, 0x0f3d, true), (end + slot, 0x0f3e, true)] {
        let it = single(&x, EXPIRY, kind);
        assert_eq!((it.object_ref, it.due_time), (id, expires_at));
        let Some(StoredProposal::V2(pr)) = read(&x.s, &id).unwrap() else { panic!("missing proposal") };
        assert_eq!(pr.approvals, 1);
        assert_eq!(pr.status, if kind == 0x0f3d { Proposal::OPEN } else { Proposal::ENDED });
        let env = Env {
            params: &x.p,
            block: Block { height: x.height, time_ms: now },
            tdh: &x.lists,
            entry_ordinal: &EntryOrdinal::new(),
        };
        let run = replay(&mut x.s, x.height, |s| items::run_queue(s, &env, 64, 0).unwrap());
        x.height += 1;
        if due {
            assert_eq!(run.ran.len(), 1);
            assert_eq!(run.work, items::ItemCosts::of(&x.p).cost(&it));
            println!("PAY-PURGE|{kind:04X}|{expires_at}|{now}|{}", run.work);
        } else {
            assert_eq!(run, items::QueueRun::default());
        }
    }
    assert_eq!(queue::head(&x.s, EXPIRY).unwrap(), queue::Head::default());
    assert!(!records::exists(&x.s, &keys::proposal(&id)).unwrap());
    assert!(!records::exists(&x.s, &keys::proposal_action(&id)).unwrap());
    assert!(!records::exists(&x.s, &keys::approval_at(&id, 0)).unwrap());
    assert_eq!(money::balance(&x.s, HolderKind::Principal, &account, &cur).unwrap(), 50 * ONE);
    assert_eq!(x.cash(4), BAL);
}
