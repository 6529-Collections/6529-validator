//! Compare a member's approval with a bearer approval and a network vote.
use super::*;
use chain_exec::{
    consensus::RosterLists,
    handlers::{network::approvals, proposal_actions},
    typed::{Proposal, Proposal2, StoredProposal},
};
use chain_tx::{
    network::{self, ApprovalEntry, NetworkAction, NetworkCreate, ProposalApprove2},
    proposal_actions::{self as pa, Action, ProposalApprove3, ProposalCreate2},
};

fn proposal(x: &Run, id: &B32) -> Proposal2 {
    let Some(StoredProposal::V2(p)) = proposal_actions::read(&x.s, id).unwrap() else { panic!("missing proposal") };
    p
}

#[test]
fn a_withdrawn_member_approval_cannot_be_restored_by_an_old_bearer_signature() {
    let mut x = Run::new();
    x.applied_day();
    let shared = x.own(1, &Op::SharedCreate(single(2)), 0);
    let account = ids::object_id(&shared, 0, ids::kind::PRINCIPAL);
    let action = Action::PolicySet(single(3));
    let expires_at = x.now + DAY;
    let create = Op::ProposalCreate2(Box::new(ProposalCreate2 {
        account,
        expires_at,
        action: action.clone(),
        creator_indices: vec![],
    }));
    x.address_op(1, &create, codes::CREATOR_NOT_ELIGIBLE);
    let proposal_id = ids::object_id(&x.address_op(2, &create, 0), 0, ids::kind::PROPOSAL);
    let p = proposal(&x, &proposal_id);
    assert_eq!((p.creator, p.member_bits, p.status), (addr(2), 0, Proposal::OPEN));
    assert_eq!(p.action_hash, action.hash().unwrap());
    let digest =
        pa::bearer_digest(&x.p.rules.network_id, &proposal_id, &account, p.pair(), &p.action_hash, expires_at).unwrap();
    let bearer =
        Op::ProposalApprove(ops::ProposalApprove { proposal_id, approvals: vec![wallet(2).sign(&digest).to_vec()] });
    let vote = |act| {
        Op::ProposalApprove3(Box::new(ProposalApprove3 {
            proposal_id,
            account,
            action: action.clone(),
            expires_at,
            act,
        }))
    };
    x.own(1, &bearer, 0);
    assert_eq!(proposal(&x, &proposal_id).member_bits, 1);
    x.address_op(2, &vote(pa::ACT_WITHDRAW), 0);
    x.own(1, &bearer, codes::PROPOSAL_APPROVAL_INVALID);
    x.address_op(3, &vote(pa::ACT_APPROVE), codes::PROPOSAL_APPROVAL_INVALID);
    assert_eq!(proposal(&x, &proposal_id).member_bits, 0);
    x.address_op(2, &vote(pa::ACT_APPROVE), 0);
    assert_eq!(proposal(&x, &proposal_id).member_bits, 1);
    x.address_op(2, &vote(pa::ACT_CLOSE), 0);
    assert_eq!(proposal(&x, &proposal_id).status, Proposal::CANCELLED);
    assert_eq!(policy::record(&x.s, &account).unwrap().unwrap().policy, single(2));
    for i in 1..=3 {
        assert_eq!(x.cash(i), BAL);
    }
    assert_eq!(x.principal_cash(1), BAL);
}

#[test]
fn a_network_vote_can_count_only_the_signers_roster_position() {
    let mut x = Run::new();
    governance::setup(&mut x);
    let day = (x.now / DAY) as u32;
    let index = {
        let rows = x.electors.as_ref().unwrap();
        assert_eq!(rows.len(day).unwrap(), 2);
        (0..2).find(|&j| rows.entry(day, j).unwrap().account == addr(1)).unwrap()
    };
    let action = NetworkAction { pair: (0x0D07, 1), body: S(vec![N(3), Value::Bytes(vec![3; 20]), N(0), N(0)]) };
    let create = Op::NetworkCreate(NetworkCreate {
        account: network::account(),
        expires_at: x.now + DAY,
        creator_indices: vec![index],
        action,
    });
    let proposal_id = ids::object_id(&x.address_op(1, &create, 0), 0, ids::kind::PROPOSAL);
    x.address_op(1, &create, codes::TOO_MANY_PROPOSALS);
    let p = proposal(&x, &proposal_id);
    let digest = approvals::direct_digest(&x.p.rules.network_id, &proposal_id, &p);
    let vote = |i| {
        Op::ProposalApprove2(ProposalApprove2 {
            proposal_id,
            entries: vec![ApprovalEntry {
                form: 1,
                account: addr(1),
                indices: vec![i],
                proof: wallet(1).sign(&digest).to_vec(),
                co_proofs: vec![],
            }],
        })
    };
    x.address_op(2, &vote(1 - index), codes::APPROVAL_NOT_OWN);
    assert_eq!(proposal(&x, &proposal_id), p);
    x.address_op(2, &vote(index), 0);
    assert_eq!(proposal(&x, &proposal_id).sums[0].sum, 1000);
    let votes = typed::get::<typed::NetworkVotes, _>(&x.s, &keys::network_votes(&proposal_id)).unwrap();
    assert_eq!(votes.bits, vec![1 << index]);
    assert_eq!(x.cash(1), BAL);
    assert_eq!(x.cash(2), BAL);
}
