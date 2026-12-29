//! Follow each signed proposal from creation through the votes to its effect.
//! The vote counts every active position of the six funded validator wallets.
use super::*;
use chain_exec::{
    handlers::{network as ballot, proposal_actions},
    typed::{NetworkVotes, Proposal, Proposal2, Roster, StoredProposal},
};
use chain_state::{records, StateView};
use chain_tx::{
    codes,
    hash::{address_word, hex},
    ids::kind,
    network::{self, ApprovalEntry, NetworkAction, NetworkCreate, ProposalApprove2},
};
#[path = "council/decisions.rs"]
mod decisions;
#[path = "council/payments.rs"]
mod payments;
#[path = "council/routes.rs"]
mod routes;
#[path = "council/successor.rs"]
mod successor;

pub(crate) const CASE: Case = Case {
    name: "COUNCIL",
    calendar,
    anchor: retirement::accounts,
    votes: Some(delivery::voter_lists),
    volatile: &[0, 4, 13, 22, 34, 49, 59, 5759],
    durable: &[6, 11, 18, 24, 36, 56, 64, 68, 5760],
    blocks: 522,
    requests: run,
};

pub(crate) const ROUTES: Case = Case {
    name: "COUNCIL_ROUTES",
    calendar: routes::calendar,
    anchor: retirement::accounts,
    votes: None,
    volatile: &[1, 10, 14, 24, 32, 39],
    durable: &[7, 12, 18, 28, 35, 40],
    blocks: 421,
    requests: routes::run,
};

pub(crate) const SUCCESSOR: Case = Case {
    name: "COUNCIL_SUCCESSOR",
    calendar: actions::gateway::calendar,
    anchor: retirement::accounts,
    votes: None,
    volatile: &[1, 11, 16, 24, 29, 32],
    durable: &[8, 13, 19, 25, 33, 37],
    blocks: 418,
    requests: successor::run,
};

fn run(life: &mut Story<'_>, cut: u64) {
    let change = payments::earlier(life);
    life.voting_prefix_from(change, cut);
    let prior = life.chain.sched.rules_at(cut - 1).unwrap();
    let current = life.chain.sched.rules_at(cut).unwrap();
    for pair in [(0x0d07, 1), network::OUTBOUND] {
        assert!(!network::listed(prior, pair));
        assert!(network::listed(current, pair));
        assert!(!current.runs(pair.0, pair.1));
    }
    assert_eq!((current.outbox_value_register, current.outbox_open_register), (0, 0));
    decisions::before_activation(life);
    life.block(cut - 1, None);
    payments::run(life);
    decisions::run(life);
}

fn proposal(c: &Chain, id: &B32) -> Proposal2 {
    let Some(StoredProposal::V2(p)) = proposal_actions::read(&c.state, id).unwrap() else { panic!("missing proposal") };
    p
}

fn signed(life: &mut Story<'_>, who: u8, principal: B32, op: &Op, want: u16) -> B32 {
    let o = transaction(&life.chain, life.next(), who, principal, (op.code(), op.version()), op.to_value(), want);
    life.submit_signed(o, principal, (0, 0))
}

fn proposer(life: &mut Story<'_>, i: u8, op: &Op, want: u16) -> B32 {
    let w = validator(i);
    let a = address_word(&w.address());
    let asset = life.cur();
    let cash = |c: &Chain| money::balance(&c.state, HolderKind::Address, &a, &asset).unwrap();
    let n = |c: &Chain| nonce::expected(&c.state, &ZERO32, &a, 0).unwrap();
    let before = (cash(&life.chain), n(&life.chain));
    let o = by_wallet(&life.chain, life.next(), (i, &w), ZERO32, (op.code(), op.version()), op.to_value(), want);
    let id = paid(life, o);
    assert_eq!(n(&life.chain), before.1 + 1);
    let debit = before.0.checked_sub(cash(&life.chain)).unwrap();
    assert!(debit > 0);
    println!("COUNCIL_CREATOR|{}|{}|{debit}", life.label, hex(&id));
    id
}

fn action(code: u16, fields: Vec<Value>) -> NetworkAction {
    NetworkAction { pair: (code, 1), body: S(fields) }
}

fn indices(c: &Chain, day: u32, i: u8) -> Vec<u32> {
    let a = address_word(&validator(i).address());
    c.list(day).iter().enumerate().filter_map(|(k, e)| (e.account == a).then_some(k as u32)).collect()
}

fn approve(life: &mut Story<'_>, id: B32, p: &Proposal2, check_positions: bool) -> B32 {
    let digest = ballot::approvals::direct_digest(&actions::NET, &id, p);
    let entries: Vec<_> = (0..6)
        .map(|i| {
            let signer = validator(i);
            ApprovalEntry {
                form: 1,
                account: address_word(&signer.address()),
                indices: indices(&life.chain, p.snapshot_day, i),
                proof: signer.sign(&digest).to_vec(),
                co_proofs: vec![],
            }
        })
        .collect();
    let vote = |entries| Op::ProposalApprove2(ProposalApprove2 { proposal_id: id, entries });
    if check_positions {
        let mut wrong = entries[0].clone();
        wrong.indices.clone_from(&entries[1].indices);
        signed(life, 3, ZERO32, &vote(vec![wrong]), codes::APPROVAL_NOT_OWN);
        assert_eq!(proposal(&life.chain, &id), *p);
    }
    let batch = vote(entries);
    let approval = signed(life, 3, ZERO32, &batch, 0);
    let tally = proposal(&life.chain, &id);
    assert_eq!(tally.sums[0].sum, u128::from(p.snapshot_active));
    assert_eq!(tally.approvals, p.snapshot_keys);
    let votes: NetworkVotes = typed::get(&life.chain.state, &keys::network_votes(&id)).unwrap();
    assert!((0..p.snapshot_keys).all(|i| ballot::counted(&votes.bits, i)));
    if check_positions {
        signed(life, 3, ZERO32, &batch, 0);
        assert_eq!(proposal(&life.chain, &id), tally);
    }
    approval
}

fn propose(life: &Story<'_>, voter: u8, item: NetworkAction) -> Op {
    Op::NetworkCreate(NetworkCreate {
        account: network::account(),
        expires_at: life.time() + DAY,
        creator_indices: indices(&life.chain, (life.time() / DAY) as u32, voter),
        action: item,
    })
}

fn decide(life: &mut Story<'_>, voter: u8, item: NetworkAction, want: u16) -> B32 {
    let day = (life.time() / DAY) as u32;
    let seats = life.chain.list(day);
    assert_eq!(seats.len(), 12);
    assert!(seats.iter().all(|e| e.active && !e.first));
    let pair = item.pair;
    let hash = item.hash().unwrap();
    let bytes = item.stored_bytes().unwrap();
    let roster: Roster = typed::get(&life.chain.state, &keys::roster(day)).unwrap();
    let create = propose(life, voter, item);
    let creation = proposer(life, voter, &create, 0);
    let id = object_id(&creation, 0, kind::PROPOSAL);
    let initial = proposal(&life.chain, &id);
    assert_eq!(initial.action, bytes);
    assert_eq!((initial.snapshot_root, initial.rule_version), (roster.top, 20));
    assert_eq!((initial.snapshot_keys, initial.snapshot_total, initial.snapshot_active), (12, roster.w, roster.x));
    assert_eq!((initial.pair(), initial.action_hash), (pair, hash));
    assert_eq!((initial.snapshot_day, initial.creator), (day, address_word(&validator(voter).address())));
    assert_eq!((initial.status, initial.approvals, initial.sums[0].sum), (Proposal::OPEN, 0, 0));
    let exec = Op::ProposalExecute2(id);
    let checks = pair == network::OUTBOUND && want == 0;
    if checks {
        proposer(life, voter, &create, codes::TOO_MANY_PROPOSALS);
        signed(life, 4, ZERO32, &exec, codes::RULE_NOT_MET);
        assert_eq!(proposal(&life.chain, &id), initial);
    }
    let approval = approve(life, id, &initial, checks);
    let approved = proposal(&life.chain, &id);
    let r = life.chain.sched.rules_at(life.next()).unwrap();
    assert_eq!(r.version, 20);
    if pair == network::OUTBOUND {
        let event = network::outbound_event_id(&actions::NET, &id);
        assert!(!records::exists(&life.chain.state, &keys::outbound_authorization(&event)).unwrap());
    }
    assert_eq!(approved.policy_hash, ballot::policy_hash(r));
    assert_eq!(ballot::verdict(&approved, r, life.time()).unwrap(), ballot::Verdict::Run);
    let execution = signed(life, 4, ZERO32, &exec, want);
    let end = proposal(&life.chain, &id);
    if want == 0 {
        assert_eq!(end.status, Proposal::EXECUTED);
        signed(life, 4, ZERO32, &exec, codes::PROPOSAL_CLOSED);
        assert_eq!(proposal(&life.chain, &id), end);
    } else {
        assert_eq!(end, approved);
    }
    println!(
        "SERIES_PROPOSAL|{}|{:04X}|{}|{}|{}|{}|{want:04X}",
        life.label,
        pair.0,
        pair.1,
        hex(&creation),
        hex(&approval),
        hex(&execution)
    );
    println!(
        "COUNCIL_VOTE|{}|{:04X}|{}|{}|{}|{}|{}|{}|{}",
        life.label,
        pair.0,
        hex(&id),
        hex(&hash),
        hex(&approved.policy_hash),
        approved.snapshot_day,
        approved.approvals,
        approved.sums[0].sum,
        approved.snapshot_total
    );
    id
}
