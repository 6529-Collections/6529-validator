//! Exercise a NETWORK freeze on the same branch and committee as the payment.
use super::*;
use crate::{
    consensus::RosterStore,
    handlers::{network::approvals, proposal_actions},
    typed::{Proposal, StoredProposal},
    ExecError,
};
use chain_tx::{
    ids,
    network::{self, ApprovalEntry, NetworkAction, NetworkCreate, ProposalApprove2},
};

impl RosterLists for Lab {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        let r = typed::get::<typed::Roster, _>(&self.s, &keys::roster(day))?;
        RosterStore::len(&self.store, day, &r.roster_root)?.ok_or(ExecError::Input("no roster"))
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        let r = typed::get::<typed::Roster, _>(&self.s, &keys::roster(day))?;
        RosterStore::entry(&self.store, day, &r.roster_root, i)
    }
    fn entry_at(&self, day: u32, top: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        let root = self.store.0.root_at(day, top)?.ok_or(ExecError::Input("no snapshot"))?;
        RosterStore::entry(&self.store, day, &root, i)
    }
}

impl Lab {
    fn network(&mut self, op: Op) -> B32 {
        let wallet = wallet(VALIDATORS.start);
        let mut t = SignedTx {
            header: self.header(ZERO32, wallet.key_id()),
            network_id: NET,
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let digest = t.tx_id().unwrap();
        t.signatures.push(wallet.entry(&digest));
        let result = self.submit(&t.encode().unwrap());
        assert_eq!(result.code, 0, "network {:04x}", op.code());
        digest
    }
}

#[test]
fn frozen_by_earlier_votes() {
    let mut lab = installed(true, [&[1, 85, 18, 32][..], &[9; 32]].concat());
    let action = NetworkAction { pair: network::FREEZE_APPLY, body: Struct(vec![Value::b32(&ID)]) };
    let creator = wallet(VALIDATORS.start).key_id();
    let index = lab.day.0.iter().position(|entry| entry.account == creator).unwrap() as u32;
    let tx = lab.network(Op::NetworkCreate(NetworkCreate {
        account: network::account(),
        expires_at: lab.now + DAY,
        creator_indices: vec![index],
        action,
    }));
    let id = ids::object_id(&tx, 0, ids::kind::PROPOSAL);
    let Some(StoredProposal::V2(p)) = proposal_actions::read(&lab.s, &id).unwrap() else { panic!() };
    assert_eq!(p.status, Proposal::OPEN);
    let digest = approvals::direct_digest(&NET, &id, &p);
    for (i, entry) in lab.day.0.clone().iter().enumerate() {
        let signer = wallet(owner(&entry.pubkey));
        let vote = ApprovalEntry {
            form: 1,
            account: entry.account,
            indices: vec![i as u32],
            proof: signer.sign(&digest).to_vec(),
            co_proofs: vec![],
        };
        lab.network(Op::ProposalApprove2(ProposalApprove2 { proposal_id: id, entries: vec![vote] }));
    }
    lab.network(Op::ProposalExecute2(id));
    assert!(super::super::super::frozen_read(&lab.s, &ID, lab.now).unwrap());
    assert!(super::super::super::storage_key(&lab.s, &lab.p, &ID, lab.now).is_err());
    let tx = lab.direct();
    assert!(matches!(lab.evaluate(&lab.s, &tx), TxOutcome::Inadmissible(_)));
}
