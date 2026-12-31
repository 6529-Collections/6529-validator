use super::*;
use chain_exec::{
    consensus::{roster, RosterEntry, RosterLists},
    handlers::{network::approvals, proposal_actions},
    typed::{EthLine, EthLineOf, Proposal, Roster, StoredProposal},
    ExecError,
};
use chain_tx::{
    codes,
    eth_lines::{state, EthLineRole},
    network::{self, ApprovalEntry, NetworkAction, NetworkCreate, ProposalApprove2},
    ops::Op,
};

pub(super) struct Electors {
    day: u32,
    top: B32,
    entries: Vec<RosterEntry>,
}

impl RosterLists for Electors {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        assert_eq!(day, self.day);
        Ok(self.entries.len() as u32)
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        assert_eq!(day, self.day);
        Ok(self.entries[i as usize])
    }
    fn entry_at(&self, day: u32, top: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        assert_eq!(top, &self.top);
        self.entry(day, i)
    }
}

pub(super) fn pair_roster(x: &mut Run, members: [(u8, [u8; 48]); 2]) -> [u8; 2] {
    pair_accounts(x, members, addr(2))
}

fn pair_accounts(x: &mut Run, mut members: [(u8, [u8; 48]); 2], second: B32) -> [u8; 2] {
    let day = (x.now / DAY) as u32;
    members.sort_by_key(|(_, key)| chain_tx::consensus::validator_key_id(key));
    let entries: Vec<_> = members
        .into_iter()
        .map(|(i, pubkey)| RosterEntry {
            key_id: chain_tx::consensus::validator_key_id(&pubkey),
            pubkey,
            account: if i == 2 { second } else { addr(i) },
            weight: 1000,
            active: true,
            first: false,
        })
        .collect();
    let top = roster::top_of(&entries).unwrap();
    let rec = Roster {
        keys: 2,
        accounts: 2,
        top,
        w: 2000,
        x: 2000,
        roster_root: roster::root(day, 2, &top, 2000, 2000, 0),
        ..Roster::default()
    };
    roster::verify_list(day, &rec, &entries).unwrap();
    typed::put(&mut x.s, &keys::roster(day), &rec).unwrap();
    x.electors = Some(Electors { day, top, entries });
    members.map(|(i, _)| i)
}

pub(super) fn setup(x: &mut Run) {
    setup_electors(x, addr(2));
}

fn setup_electors(x: &mut Run, second: B32) {
    pair_accounts(x, [(1, [1; 48]), (2, [2; 48])], second);
    let account = [3; 20];
    typed::put(
        &mut x.s,
        &keys::eth_line(3),
        &EthLine { account, role: EthLineRole::CONSUMPTION_REGISTER, state: state::LIVE, ..Default::default() },
    )
    .unwrap();
    typed::put(&mut x.s, &keys::eth_line_of(&account), &EthLineOf { line: 3 }).unwrap();
}

#[path = "network_profiles.rs"]
mod network_profiles;
#[path = "network_votes.rs"]
mod network_votes;

fn retire(x: &mut Run, clear: bool, at: u64, want: u16) {
    let body = S(vec![N(3), Value::Bytes(vec![3; 20]), N(u128::from(clear)), N(at.into())]);
    decide(x, NetworkAction { pair: (0x0D07, 1), body }, want);
}

// One proposer and two independent votes. Repeat a vote and the final request.
pub(super) fn decide(x: &mut Run, action: NetworkAction, want: u16) -> B32 {
    decide_after(x, action, want, 0)
}

fn decide_after(x: &mut Run, action: NetworkAction, want: u16, delay_ms: u64) -> B32 {
    let pair = action.pair;
    let action_hash = action.hash().unwrap();
    let rows = &x.electors.as_ref().unwrap().entries;
    let first = rows.iter().position(|e| e.account == addr(1)).unwrap() as u32;
    assert_eq!(rows.len(), 2);
    let second = 1 - first;
    let other = rows[second as usize].account;
    let o =
        NetworkCreate { account: network::account(), expires_at: x.now + DAY, creator_indices: vec![first], action };
    let tid = x.request(1, ZERO32, (0x0108, 2), Op::NetworkCreate(o).to_value(), 0);
    let id = ids::object_id(&tid, 0, ids::kind::PROPOSAL);
    let take = |s: &State| {
        let Some(StoredProposal::V2(p)) = proposal_actions::read(s, &id).unwrap() else { panic!() };
        p
    };
    let p = take(&x.s);
    assert_eq!(p.pair(), pair);
    assert_eq!(p.action_hash, action_hash);
    assert_eq!(p.status, Proposal::OPEN);
    let exec = || Op::ProposalExecute2(id).to_value();
    let early = x.request(1, ZERO32, (0x010C, 2), exec(), codes::RULE_NOT_MET);
    assert_eq!(take(&x.s).queued_ms, 0);
    let digest = approvals::direct_digest(&x.p.rules.network_id, &id, &p);
    let vote = |account, index, proof| {
        Op::ProposalApprove2(ProposalApprove2 {
            proposal_id: id,
            entries: vec![ApprovalEntry { form: 1, account, indices: vec![index], proof, co_proofs: vec![] }],
        })
        .to_value()
    };
    for _ in 0..2 {
        x.request(1, ZERO32, (0x0109, 2), vote(addr(1), first, wallet(1).sign(&digest).to_vec()), 0);
        assert_eq!(take(&x.s).sums[0].sum, 1000);
    }
    // Half is not above the delay threshold. A repeated vote adds nothing.
    let half = x.request(1, ZERO32, (0x010C, 2), exec(), codes::RULE_NOT_MET);
    assert_eq!((take(&x.s).queued_ms, take(&x.s).status), (0, Proposal::OPEN));
    let delegated = other == network_profiles::account();
    let proof = if delegated {
        let signed = |term| network_profiles::approval(&x.p.rules.network_id, &id, &p, term);
        let (current, previous) = (signed(1), signed(0));
        let before = take(&x.s);
        x.request(1, ZERO32, (0x0109, 2), vote(other, first, current.clone()), codes::APPROVAL_NOT_OWN);
        x.request(1, ZERO32, (0x0109, 2), vote(other, second, previous), 0);
        assert_eq!(take(&x.s), before);
        current
    } else {
        assert_eq!(other, addr(2));
        wallet(2).sign(&digest).to_vec()
    };
    x.request(1, ZERO32, (0x0109, 2), vote(other, second, proof), 0);
    assert_eq!(take(&x.s).sums[0].sum, 2000);
    let approved = take(&x.s);
    assert_eq!((approved.approvals, approved.sums[0].count), (2, 2));
    x.now += delay_ms;
    let signed = x.request(1, ZERO32, (0x010C, 2), exec(), want);
    use chain_tx::hash::hex;
    if pair.0 == 0x0D07 {
        println!("INNER|0D07|{want:04X}|{}", hex(&signed));
    }
    let form = if delegated { "delegate" } else { "direct" };
    println!("APPROVED|{}|{:04X}|{form}|{want:04X}|{}", x.p.rules.version, pair.0, hex(&signed));
    println!(
        "NETWORK|{}|{:04X}|{}|{want:04X}|{}|{}|{}|{}|{}",
        x.p.rules.version,
        pair.0,
        pair.1,
        hex(&id),
        hex(&signed),
        hex(&action_hash),
        hex(&p.policy_hash),
        hex(&tid)
    );
    if want != 0 {
        assert_eq!(take(&x.s), approved);
        assert_eq!(approved.status, Proposal::OPEN);
        return id;
    }
    assert_eq!(take(&x.s).status, Proposal::EXECUTED);
    let closed = x.request(1, ZERO32, (0x010C, 2), exec(), codes::PROPOSAL_CLOSED);
    println!(
        "VOTED|{}|{:04X}|{}|{}|{}|{}|{}",
        x.p.rules.version,
        pair.0,
        hex(&id),
        hex(&early),
        hex(&half),
        hex(&signed),
        hex(&closed)
    );
    id
}

#[test]
fn only_a_network_decision_sets_or_cancels_retirement() {
    let mut x = Run::new();
    setup(&mut x);
    let key = [0xe1, 0x80, 0, 3];
    assert!(x.s.get(&key).unwrap().is_none());
    retire(&mut x, false, 0, 0);
    let due = T / 1000 + 604_800;
    let expected = [&[0xe1, 0x80, 0, 1][..], &due.to_be_bytes()].concat();
    assert_eq!(x.s.get(&key).unwrap().unwrap(), expected);
    retire(&mut x, true, due, 0);
    assert!(x.s.get(&key).unwrap().is_none());
}

#[test]
fn duplicate_end_cannot_change_an_existing_notice_and_ticks_close_it_once() {
    use chain_exec::{eth::lines, typed::EthDeliver};
    let mut x = Run::new();
    setup(&mut x);
    typed::put(&mut x.s, &keys::eth_deliver(), &EthDeliver { done_number: 64, ..Default::default() }).unwrap();
    let schedule = actions::calendar(&chain_tx::Rules::v1(actions::NET));
    let due = T + 7 * DAY;
    let at = schedule.slot_at_ms(due).unwrap();
    assert_eq!(schedule.slot_start_ms(at), Some(due));
    assert_eq!(schedule.rules_at(at), Some(&x.p.rules));
    let key = [0xe1, 0x80, 0, 3];
    retire(&mut x, false, 0, 0);
    let original = x.s.get(&key).unwrap().unwrap();
    x.now += 1_000;
    retire(&mut x, false, 0, 0x2d0a);
    assert_eq!(x.s.get(&key).unwrap().unwrap(), original);
    for slot in [at - 1, at, at + 1] {
        let now = schedule.slot_start_ms(slot).unwrap();
        let recorded = chain_state::state::Recorder::new(&x.s);
        let mut fork = chain_state::Overlay::new(&recorded);
        let out = lines::activate_at(&mut fork, &schedule, slot, now).unwrap();
        let diff = fork.into_diff();
        let mut keys = recorded.keys();
        keys.extend(diff.keys().cloned());
        let (app, reg) = x.s.roots();
        let mut compact = State::decode_witness(&x.s.witness(&keys).encode_witness(), &app, &reg).unwrap();
        let echo = lines::activate_at(&mut compact, &schedule, slot, now).unwrap();
        assert_eq!((out.work, &out.lines), (echo.work, &echo.lines));
        x.s.apply(&diff).unwrap();
        assert_eq!(x.s.roots(), compact.roots());
        assert_eq!(out.lines.len(), usize::from(slot == at));
        let rec = lines::line(&x.s, 3).unwrap().unwrap();
        if slot < at {
            assert_eq!(rec.state, state::LIVE);
            assert_eq!(x.s.get(&key).unwrap().unwrap(), original);
        } else {
            assert_eq!((rec.state, rec.end_time), (state::ENDED, due / 1000 + 86_400));
            assert_eq!(lines::deliver(&x.s).unwrap().unwrap().ending, 4);
            assert!(x.s.get(&key).unwrap().is_none());
        }
    }
}
