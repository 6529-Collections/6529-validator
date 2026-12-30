//! Compare a direct NETWORK approval with the current delegate of a
//! synthetic contract wallet. The appointment follows a signed account
//! and storage proof from a synthetic Ethereum head.
use super::*;
use chain_exec::typed::Proposal2;
use chain_tx::{
    approvals::APPROVALS_CONTRACT, envelope::domain_separator, hash::keccak256_parts, wallet_delegates::signs,
};

const CONTRACT: [u8; 20] = [0xc0; 20];

pub(super) fn account() -> B32 {
    address_word(&CONTRACT)
}

#[derive(Clone, Copy)]
pub(super) enum Profile {
    Direct,
    Delegate,
}

pub(super) const PROFILES: [Profile; 2] = [Profile::Direct, Profile::Delegate];

impl Profile {
    pub(super) fn prepare(self, x: &mut Run) {
        match self {
            Self::Direct => setup(x),
            Self::Delegate => {
                assert!(!signs(&x.p.rules));
                x.p.rules.approvals_contract = APPROVALS_CONTRACT;
                assert!(signs(&x.p.rules));
                let safe = crate::identity::prepare_appointment(x, wallet(2).address());
                assert_eq!(safe, CONTRACT);
                setup_electors(x, account());
            }
        }
    }
}

// The nested approval names the action, its revision and the proposal.
// The outer message also names the wallet and its current delegate term.
pub(super) fn approval(network: &B32, id: &B32, p: &Proposal2, term: u64) -> Vec<u8> {
    let names = network::names(p.pair()).unwrap();
    let registry = chain_tx::schema::registry();
    let domain = domain_separator(network);
    let direct = Abi::tagged(registry.encode_type(names.approval))
        .bytes32(id)
        .bytes32(&p.account)
        .uint(p.op_type.into())
        .uint(p.op_version.into())
        .bytes32(&p.action_hash)
        .uint(p.expires_ms.into())
        .hash();
    assert_eq!(keccak256_parts(&[b"\x19\x01", &domain, &direct]), approvals::direct_digest(network, id, p));
    let delegated =
        Abi::tagged(registry.encode_type(names.delegated)).bytes32(&direct).address(&CONTRACT).uint(term.into()).hash();
    let digest = keccak256_parts(&[b"\x19\x01", &domain, &delegated]);
    let mut proof = wallet(2).sign(&digest).to_vec();
    proof.extend_from_slice(&CONTRACT);
    proof
}
