//! Only NETWORK can post or cancel a notice for an existing register.
//! The address is a test input. All decisions come from the chain roster.
use super::*;
use chain_exec::{
    eth::lines,
    handlers::{network::approvals, proposal_actions},
    typed::{EthLine, EthLineOf, Proposal, StoredProposal},
};
use chain_state::{records, StateView};
use chain_tx::{
    codes,
    eth_lines::{state, EthLineRole},
    hash::address_word,
    ids::kind,
    network::{self, ApprovalEntry, NetworkAction, NetworkCreate, ProposalApprove2},
};
const KEY: [u8; 4] = [0xe1, 0x80, 0, 3];
const LINE: [u8; 20] = [3; 20];
pub(crate) fn accounts(s: &Schedule) -> chain_block::anchor::Anchor {
    let mut a = super::accounts(s);
    let r = s.rules_at(0).unwrap();
    for i in 0..6 {
        let signer = validator(i).address();
        records::write(&mut a.state, &keys::receivable(&signer), vec![]).unwrap();
        money::credit(&mut a.state, HolderKind::Address, &address_word(&signer), &r.currency_asset, BAL).unwrap();
    }
    typed::put(
        &mut a.state,
        &keys::eth_line(3),
        &EthLine { account: LINE, role: EthLineRole::CONSUMPTION_REGISTER, state: state::LIVE, ..Default::default() },
    )
    .unwrap();
    typed::put(&mut a.state, &keys::eth_line_of(&LINE), &EthLineOf { line: 3 }).unwrap();
    (a.commitment.app_state_root, a.commitment.registration_root) = a.state.roots();
    a.header = chain_block::anchor::anchor_header(r, &a.commitment.hash());
    a.root = chain_block::roots::block_root(&a.header);
    a.chain_activation_id = chain_block::roots::chain_activation_id(&actions::NET, &a.root);
    a
}

impl Story<'_> {
    fn network_call(&mut self, i: u8, op: Op, result: u16) -> B32 {
        let tx = by_wallet(&self.chain, self.next(), (i, &validator(i)), ZERO32, (op.code(), 2), op.to_value(), result);
        series::paid(self, tx)
    }
    fn decide_line(&mut self, proponent: u8, cancel: Option<u64>, result: u16) -> u64 {
        let day = (self.time() / DAY) as u32;
        let seats = self.chain.list(day).to_vec();
        let indices = |who| {
            let a = address_word(&validator(who).address());
            seats.iter().enumerate().filter_map(|(i, e)| (e.account == a).then_some(i as u32)).collect::<Vec<_>>()
        };
        let create = NetworkCreate {
            account: network::account(),
            expires_at: self.time() + DAY,
            creator_indices: indices(proponent),
            action: NetworkAction {
                pair: (0x0d07, 1),
                body: S(vec![
                    N(3),
                    Value::Bytes(LINE.to_vec()),
                    N(cancel.is_some().into()),
                    N(cancel.unwrap_or(0).into()),
                ]),
            },
        };
        let tid = self.network_call(proponent, Op::NetworkCreate(create), 0);
        let id = object_id(&tid, 0, kind::PROPOSAL);
        let read = |c: &Chain| {
            let Some(StoredProposal::V2(p)) = proposal_actions::read(&c.state, &id).unwrap() else {
                panic!("missing proposal")
            };
            assert_eq!(p.pair(), (0x0d07, 1));
            p
        };
        let initial = read(&self.chain);
        assert_eq!(initial.status, Proposal::OPEN);
        let digest = approvals::direct_digest(&actions::NET, &id, &initial);
        self.network_call(proponent, Op::ProposalExecute2(id), codes::RULE_NOT_MET);
        let cast = |i| {
            let w = validator(i);
            Op::ProposalApprove2(ProposalApprove2 {
                proposal_id: id,
                entries: vec![ApprovalEntry {
                    form: 1,
                    account: address_word(&w.address()),
                    indices: indices(i),
                    proof: w.sign(&digest).to_vec(),
                    co_proofs: vec![],
                }],
            })
        };
        self.network_call(proponent, cast(0), 0);
        let first = read(&self.chain).sums[0].sum;
        self.network_call(proponent, cast(0), 0);
        assert!(first > 0);
        assert_eq!(read(&self.chain).sums[0].sum, first);
        for i in 1..6 {
            self.network_call(proponent, cast(i), 0);
        }
        let p = read(&self.chain);
        assert_eq!(p.sums[0].sum, u128::from(p.snapshot_active));
        let at = self.time();
        let tx = self.network_call(proponent, Op::ProposalExecute2(id), result);
        println!(
            "DECIDED|0D07|{result:04X}|{}|{}|{}|{}|{}",
            self.chain.slot,
            chain_tx::hash::hex(&tx),
            chain_tx::hash::hex(&id),
            p.sums[0].sum,
            p.snapshot_total
        );
        if result == 0 {
            assert_eq!(read(&self.chain).status, Proposal::EXECUTED);
            self.network_call(proponent, Op::ProposalExecute2(id), codes::PROPOSAL_CLOSED);
        } else {
            assert_eq!(read(&self.chain).status, Proposal::OPEN);
        }
        at / 1000 + 604_800
    }
    fn notice(&self) -> Option<u64> {
        let v = self.chain.state.get(&KEY).unwrap()?;
        assert_eq!(&v[..4], &[0xe1, 0x80, 0, 1]);
        Some(u64::from_be_bytes(v[4..].try_into().unwrap()))
    }
    fn retirement(&mut self) {
        assert_eq!(self.notice(), None);
        let due = self.decide_line(0, None, 0);
        assert_eq!(self.notice(), Some(due));
        self.decide_line(1, None, 0x2d0a);
        assert_eq!(self.notice(), Some(due));
        self.decide_line(2, Some(due), 0);
        assert_eq!(self.notice(), None);
        let final_due = self.decide_line(3, None, 0);
        assert!(final_due > due);
        let at = self.chain.sched.slot_at_ms(final_due * 1000).unwrap();
        self.before(self.chain.sched.slot_at_ms(due * 1000).unwrap());
        self.block(self.next(), None);
        assert_eq!(self.notice(), Some(final_due));
        self.before(at);
        assert_eq!(lines::line(&self.chain.state, 3).unwrap().unwrap().state, state::LIVE);
        self.block(at, None);
        assert_eq!(self.notice(), None);
        let line = lines::line(&self.chain.state, 3).unwrap().unwrap();
        assert_eq!((line.state, line.end_time), (state::ENDED, final_due + 86_400));
        assert_eq!(lines::deliver(&self.chain.state).unwrap().unwrap().ending, 4);
        self.block(at + 1, None);
        assert_eq!(lines::line(&self.chain.state, 3).unwrap().unwrap(), line);
    }
}

pub(crate) fn run(mut record: impl FnMut(&Chain, &[u8])) {
    let s = calendar();
    let other = Schedule::action_clock(decode_schedule_file(&encode_schedule_file(s.entries()).unwrap()).unwrap());
    let cut = s.entries().last().unwrap().activation_slot;
    let mut life = Story {
        label: "REGISTER",
        chain: Chain::anchored(s.clone(), accounts(&s)),
        other: Chain::anchored(other.clone(), accounts(&other)),
        observe: &mut record,
        ok: BTreeSet::new(),
        refused: BTreeSet::new(),
        calls: 0,
    };
    life.eligible(cut);
    let day = (life.time() / DAY) as u32;
    let entries = life.chain.list(day);
    assert_eq!(entries.len(), 12);
    assert!(entries.iter().all(|e| e.active && !e.first));
    life.retirement();
    println!(
        "REGISTER_END|{}|{}|{}|{}",
        life.chain.height,
        life.calls,
        life.chain.slot - cut,
        chain_tx::hash::hex(&life.chain.root)
    );
}
