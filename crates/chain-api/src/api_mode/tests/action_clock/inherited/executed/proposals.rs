//! The ten proposal bodies have no standalone transaction. Follow each
//! wallet draft through its proposal id, approvals and execution request.
use super::*;
use chain_exec::{
    handlers::proposal_actions,
    typed::{Proposal, StoredProposal},
};
use chain_tx::{ids, network, ops::Op};
use std::collections::BTreeSet;

type Form = (u16, u16);

struct Created {
    id: B32,
    pair: Form,
    hash: B32,
    stored: Vec<u8>,
    voters: BTreeSet<B32>,
}

#[derive(Default)]
pub(super) struct Proposals {
    created: BTreeMap<B32, Created>,
    last: Option<(Form, u16, String)>,
    results: BTreeMap<Form, [usize; 2]>,
}

impl Proposals {
    pub(super) fn record(&mut self, v: &Views, a: &envelope::Admitted, made: &J, result: u16) {
        self.last = None;
        let version = a.tx.header.rule_version;
        match &a.op {
            Op::NetworkCreate(c) if result == 0 => {
                assert_eq!(c.account, network::account());
                let r = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
                let pair = c.action.pair;
                assert!(network::listed(r, pair));
                assert_eq!(made["typedData"]["primaryType"], network::names(pair).unwrap().create);
                let body = &made["typedData"]["message"]["body"];
                assert!(body["action"].is_object());
                let direct = json!({"opType":pair.0,"opVersion":pair.1,"body":body["action"]});
                let denied = draft::build_draft(v, direct.as_object().unwrap(), None).unwrap_err();
                assert_eq!((denied.status, denied.code), (422, "not_admitted"));
                let proposal = ids::object_id(&a.tx_id, 0, ids::kind::PROPOSAL);
                // A later test can create the identical id from a fresh state.
                self.created.insert(
                    proposal,
                    Created {
                        id: a.tx_id,
                        pair,
                        hash: c.action.hash().unwrap(),
                        stored: c.action.stored_bytes().unwrap(),
                        voters: BTreeSet::new(),
                    },
                );
            }
            Op::ProposalApprove2(approve) if result == 0 => {
                if let Some(c) = self.created.get_mut(&approve.proposal_id) {
                    c.voters.extend(approve.entries.iter().map(|e| e.account));
                }
            }
            Op::ProposalExecute2(id) => {
                let Some(c) = self.created.get(id) else { return };
                let Some(StoredProposal::V2(p)) = proposal_actions::read(&v.head.state, id).unwrap() else { return };
                if p.status != Proposal::OPEN || p.approvals != 2 {
                    return;
                }
                assert_eq!(p.account, network::account());
                assert_eq!(p.pair(), c.pair);
                assert_eq!(p.action_hash, c.hash);
                assert!(p.action == c.stored);
                assert_eq!(c.voters.len(), 2);
                let (code, revision) = c.pair;
                let row = format!(
                    "{version}|{code:04X}|{revision}|{result:04X}|{}|{}|{}|{}|{}",
                    h32(id),
                    h32(&a.tx_id),
                    h32(&c.hash),
                    h32(&p.policy_hash),
                    h32(&c.id)
                );
                self.last = Some((c.pair, result, row));
            }
            _ => {}
        }
    }

    pub(super) fn decision(&mut self, row: &str) {
        let (pair, result, expected) = self.last.take().expect("approved NETWORK execution must follow its votes");
        assert_eq!(row, expected);
        self.results.entry(pair).or_default()[usize::from(result != 0)] += 1;
        println!("PROPOSAL_REVIEW|{row}");
    }

    pub(super) fn require_catalogue(&self, r: &Rules) {
        for (code, version) in network::listed_pairs(r) {
            let [ok, charged] = self.results.get(&(code, version)).copied().unwrap_or_default();
            assert!(ok > 0 && charged > 0, "missing proposal outcome for {code:04X}.{version}");
        }
    }

    pub(super) fn report(self) {
        for ((code, revision), [ok, charged]) in self.results {
            println!("PROPOSAL_TOTAL|{code:04X}|{revision}|{ok}|{charged}");
        }
    }
}
