//! The signers of one NETWORK approval (PROPOSAL_APPROVE version 2).
//! Check 3 rejects bad proofs. Check 5 gives no weight to an entry whose
//! wallets no longer speak for its account. The roster check runs between them.

use chain_state::state::StateView;
use chain_tx::codes::APPROVAL_SIGNERS;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::domain_separator;
use chain_tx::hash::{keccak256_parts, Abi, B32};
use chain_tx::rules::Rules;
use chain_tx::sig::Verifier;

use crate::error::{ExecError, Fail};
use crate::typed::Proposal2;

type Address = [u8; 20];
#[cfg(test)]
const KEY_TYPE_DELEGATE: u8 = 24;
fn vote_type(p: &Proposal2, delegated: bool) -> &'static str {
    let names = chain_tx::network::names(p.pair()).expect("listed NETWORK action");
    chain_tx::schema::registry().encode_type(if delegated { names.delegated } else { names.approval })
}

/// The delegate address and term from WalletDelegate. A removed delegate
/// leaves its term in the record and its address is zero.
#[derive(Clone, Copy)]
pub struct Term {
    /// The delegate allowed by the active rules, or zero when delegates
    /// are disabled. Keep the sequence number in either case.
    pub delegate: Address,
    pub seq: u64,
}

/// Step 6 accepts only form 1. A delegate proof names the wallet after
/// the signature. A direct approval from Ethereum has no form here.
pub struct Proof<'a> {
    signature: &'a [u8; 65],
    wallet: Option<Address>,
}

impl<'a> Proof<'a> {
    pub fn parse(form: u8, bytes: &'a [u8], entry: u32) -> Result<Self, Reject> {
        if form != 1 {
            return Err(Reject::field(codes::BAD_ENUM, 2, entry));
        }
        let bad = Reject::field(codes::FIELD_RULE, 2, entry);
        let (sig, tail) = bytes.split_at_checked(65).ok_or(bad)?;
        let wallet = if tail.is_empty() {
            None
        } else {
            let w: Address = tail.try_into().map_err(|_| bad)?;
            if w == [0; 20] {
                return Err(bad);
            }
            Some(w)
        };
        Ok(Self { signature: sig.try_into().map_err(|_| bad)?, wallet })
    }
}

/// The EIP-712 struct hash, before adding the domain. The delegate signs
/// this struct inside another one that names its wallet and term.
fn approval(id: &B32, proposal: &Proposal2) -> B32 {
    Abi::tagged(vote_type(proposal, false))
        .bytes32(id)
        .bytes32(&proposal.account)
        .uint(proposal.op_type.into())
        .uint(proposal.op_version.into())
        .bytes32(&proposal.action_hash)
        .uint(proposal.expires_ms.into())
        .hash()
}

/// The digest for a direct key. A delegate uses its own wallet and
/// sequence-bound message instead.
pub fn direct_digest(network_id: &B32, id: &B32, p: &Proposal2) -> B32 {
    keccak256_parts(&[b"\x19\x01", &domain_separator(network_id), &approval(id, p)])
}

/// The wallets named by an entry and the result of comparing each
/// delegate with the appointment in the same state view.
#[derive(Debug, PartialEq, Eq)]
pub struct Signers {
    wallets: Vec<Address>,
    delegates_match: bool,
}

/// Check 3 for the one-based entry. Read the term even when the gate
/// is shut. The term determines the message, while the gate determines
/// whether a valid proof counts. A missing record uses sequence zero.
pub fn recover<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    proposal: (&B32, &Proposal2),
    entry: u32,
    proofs: &[Proof<'_>],
    verifier: &impl Verifier,
    mut record: impl FnMut(&V, &Address) -> Result<Option<Term>, ExecError>,
) -> Result<Signers, Fail> {
    if !(1..=16).contains(&proofs.len()) {
        return Err(Reject::field(codes::FIELD_RULE, 2, entry).into());
    }
    let domain = domain_separator(&rules.network_id);
    let base = approval(proposal.0, proposal.1);
    let invalid = Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, entry);
    let mut keys = Vec::with_capacity(proofs.len());
    let mut wallets = Vec::with_capacity(proofs.len());
    let mut delegates_match = true;
    for proof in proofs {
        let (message, current) = match proof.wallet {
            None => (base, None),
            Some(w) => {
                let term = record(view, &w)?;
                let seq = term.map_or(0, |t| t.seq);
                let msg = Abi::tagged(vote_type(proposal.1, true)).bytes32(&base).address(&w).uint(seq.into()).hash();
                (msg, term)
            }
        };
        let digest = keccak256_parts(&[b"\x19\x01", &domain, &message]);
        let key = verifier.recover_secp256k1(&digest, proof.signature).map_err(|_| invalid)?;
        if proof.wallet.is_some() {
            delegates_match &= chain_tx::wallet_delegates::signs(rules)
                && rules.eth_input_frozen == 0
                && current.is_some_and(|t| t.delegate != [0; 20] && t.delegate == key);
        }
        keys.push(key);
        wallets.push(proof.wallet.unwrap_or(key));
    }
    // Only the recovered key's Receivable matters, even for a delegate.
    for key in &keys {
        if crate::approvals::is_approval_signer(view, key)? {
            return Err(invalid.into());
        }
    }
    keys.sort_unstable();
    if wallets.windows(2).any(|w| w[0] >= w[1]) || keys.windows(2).any(|k| k[0] == k[1]) {
        return Err(Reject::field(APPROVAL_SIGNERS, 2, entry).into());
    }
    Ok(Signers { wallets, delegates_match })
}

impl Signers {
    /// Check 5, after the roster indices match. Return the first failed
    /// test, or none when all six pass. A changed delegate adds no weight.
    pub fn cast_test<V: StateView + ?Sized>(
        &self,
        view: &V,
        account: &B32,
        now_ms: u64,
    ) -> Result<Option<u8>, ExecError> {
        let first = super::wallet_test(view, account, &self.wallets, now_ms)?;
        Ok(first.or((!self.delegates_match).then_some(6)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;
    use chain_tx::approvals::{opened, APPROVALS_CONTRACT};
    use chain_tx::hash::{address_word, hex, tag};
    use chain_tx::sig::SigError;
    use std::cell::RefCell;

    // Synthetic addresses only. Record the digest so a changed term can
    // be checked independently of the address the verifier reports.
    #[derive(Default)]
    struct Answers(RefCell<Vec<B32>>);
    impl Verifier for Answers {
        fn recover_secp256k1(&self, digest: &B32, sig: &[u8; 65]) -> Result<Address, SigError> {
            self.0.borrow_mut().push(*digest);
            if sig[0] == 0 {
                return Err(SigError::BadV);
            }
            Ok([sig[0]; 20])
        }
        fn verify_ed25519(&self, _: &[u8; 32], _: &[u8], _: &[u8; 64]) -> Result<(), SigError> {
            unreachable!()
        }
    }

    fn rules() -> Rules {
        let mut r = opened(Rules::with_later_ops([7; 32]), APPROVALS_CONTRACT);
        r.version = 19;
        r.wallet_delegates = true;
        r.key_types.push(KEY_TYPE_DELEGATE);
        r
    }

    fn run(
        state: &State,
        rules: &Rules,
        inputs: &[&[u8]],
        term: Option<Term>,
        answers: &Answers,
    ) -> Result<Signers, Fail> {
        let proofs = inputs.iter().map(|b| Proof::parse(1, b, 3)).collect::<Result<Vec<_>, _>>()?;
        let p = Proposal2 {
            account: super::super::account(),
            op_type: chain_tx::network::PAIR.0,
            op_version: 1,
            ..Proposal2::default()
        };
        recover(state, rules, (&[1; 32], &p), 3, &proofs, answers, |_, _| Ok(term))
    }

    fn delegated(key: u8, wallet: u8) -> [u8; 85] {
        let mut bytes = [key; 85];
        bytes[65..].fill(wallet);
        bytes
    }

    #[test]
    fn proof_length_and_form_name_the_entry() {
        for n in [0, 64, 66, 84, 86] {
            assert_eq!(Proof::parse(1, &vec![1; n], 3).err(), Some(Reject::field(codes::FIELD_RULE, 2, 3)));
        }
        assert!(Proof::parse(1, &[1; 65], 3).is_ok());
        assert!(Proof::parse(1, &delegated(9, 1), 3).is_ok());
        assert!(Proof::parse(1, &delegated(9, 0), 3).is_err());
        assert_eq!(Proof::parse(2, &[1; 65], 3).err(), Some(Reject::field(codes::BAD_ENUM, 2, 3)));
    }

    #[test]
    fn changed_terms_change_the_message_and_the_sixth_test_runs_last() {
        assert_eq!(
            hex(&tag(vote_type(
                &Proposal2 { op_type: chain_tx::network::PAIR.0, op_version: 1, ..Proposal2::default() },
                true
            ))),
            "0xd3ac4d38857059f4b26739e87e1b813b080a249cfbacb7c929d0145a09762509"
        );
        let state = State::new();
        let mut rules = rules();
        let answers = Answers::default();
        let account = address_word(&[1; 20]);
        let term = Some(Term { delegate: [9; 20], seq: 2 });
        let vote = |r: &Rules, t| run(&state, r, &[&delegated(9, 1)], t, &answers).unwrap();
        assert_eq!(vote(&rules, term).cast_test(&state, &account, 0).unwrap(), None);
        for replacement in [Some(Term { delegate: [8; 20], seq: 3 }), Some(Term { delegate: [0; 20], seq: 4 }), None] {
            let stale = vote(&rules, replacement);
            assert_eq!(stale.cast_test(&state, &account, 0).unwrap(), Some(6));
            assert_eq!(stale.cast_test(&state, &address_word(&[2; 20]), 0).unwrap(), Some(1));
        }
        let digests = answers.0.borrow().clone();
        assert_eq!(digests.iter().collect::<std::collections::BTreeSet<_>>().len(), 4);
        rules.version = 18;
        assert_eq!(vote(&rules, term).cast_test(&state, &account, 0).unwrap(), Some(6));
        rules.version = 19;
        rules.key_types.retain(|t| *t != KEY_TYPE_DELEGATE);
        assert_eq!(vote(&rules, term).cast_test(&state, &account, 0).unwrap(), Some(6));
        rules.key_types.push(KEY_TYPE_DELEGATE);
        rules.eth_input_frozen = 1;
        assert_eq!(vote(&rules, term).cast_test(&state, &account, 0).unwrap(), Some(6));
        rules.eth_input_frozen = 0;
        rules.approvals_contract = [0; 20];
        assert_eq!(vote(&rules, term).cast_test(&state, &account, 0).unwrap(), Some(6));
        assert_eq!(answers.0.borrow().last(), digests.first());
        let direct = run(&state, &rules, &[&[1; 65]], None, &answers).unwrap();
        assert_eq!(direct.cast_test(&state, &account, 0).unwrap(), None);
    }

    #[test]
    fn wallet_order_and_distinct_keys_are_separate_checks() {
        let mut state = State::new();
        let check = |s: &State, proofs: &[&[u8]]| run(s, &rules(), proofs, None, &Answers::default());
        let order = Err(Fail::Rule(Reject::field(APPROVAL_SIGNERS, 2, 3)));
        let bad = Err(Fail::Rule(Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, 3)));
        assert!(check(&state, &[&delegated(9, 1), &[2; 65]]).is_ok());
        assert_eq!(check(&state, &[&[2; 65], &delegated(9, 1)]), order);
        assert_eq!(check(&state, &[&delegated(9, 1), &delegated(8, 1)]), order);
        assert_eq!(check(&state, &[&delegated(9, 1), &delegated(9, 2)]), order);
        assert_eq!(check(&state, &[&delegated(9, 1), &[9; 65]]), order);
        assert_eq!(check(&state, &[&[0; 65]]), bad);
        crate::approvals::prove_signer(&mut state, &[1; 20]).unwrap();
        assert!(check(&state, &[&delegated(9, 1)]).is_ok());
        assert_eq!(check(&state, &[&[1; 65]]), bad);
        crate::approvals::prove_signer(&mut state, &[9; 20]).unwrap();
        assert_eq!(check(&state, &[&[2; 65], &delegated(9, 1)]), bad);
    }
}
