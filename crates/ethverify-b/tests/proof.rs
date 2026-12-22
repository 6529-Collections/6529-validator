//! EIP-1186 proofs against a real stateRoot: the Manifold lazy-claim
//! contract, and an absent account as the endpoint (Geth) serves it.

mod support;

use ethverify_b::fork::MAINNET;
use ethverify_b::rlp::{self, ListBuilder};
use ethverify_b::trie::{hex_prefix, nibbles};
use ethverify_b::{
    keccak256, verify_account, verify_eip1186, verify_storage, AccountClaim, Activation, Error, ProofError, Registry,
    Schema, StateProofFormat, VerifiedHeader, EMPTY_CODE_HASH, EMPTY_TRIE_ROOT, MAINNET_HORIZON, U256,
};
use support::*;

fn header() -> VerifiedHeader {
    // The proofs' block header, authenticated by its hash.
    let (number, _, _) = proof();
    assert_eq!(number, RECENT);
    block(RECENT).decoded()
}

#[test]
fn real_proof_verifies() {
    let header = header();
    let (_, account, storage) = proof();
    assert_eq!(account.address, address(CLAIM_CONTRACT));
    let (proven, values) = verify_eip1186(&header, &account, &storage).unwrap();
    assert!(proven.exists());
    assert_eq!(proven.block_hash(), header.hash());
    assert_ne!(*proven.code_hash(), EMPTY_CODE_HASH, "a contract has code");
    assert_eq!(*proven.code_hash(), account.code_hash);
    assert_eq!(values.len(), 4);
    // Slot 0 holds a nonzero value; slots 1-3 are proven absent, so zero.
    assert!(!values[0].1.is_zero());
    assert_eq!(values[0].1, storage[0].value);
    for (slot, v) in &values[1..] {
        assert!(v.is_zero(), "slot {slot:?}");
    }
}

#[test]
fn a_real_absence_proof_verifies_as_served() {
    // EIP-1186 leaves an absent account's hashes to the endpoint: Geth
    // answers storageHash and codeHash of 32 zero bytes, with an empty
    // storage proof. Before the fix this valid proof was refused
    // ("storageHash" mismatch).
    let header = header();
    let (number, account, storage) = absent_proof();
    assert_eq!(number, RECENT);
    assert_eq!(account.address, address(ABSENT_ACCOUNT));
    assert_eq!((account.storage_hash, account.code_hash), ([0; 32], [0; 32]), "as Geth serves it");
    assert!(storage[0].proof.is_empty());
    let (proven, values) = verify_eip1186(&header, &account, &storage).unwrap();
    assert!(!proven.exists());
    assert_eq!((proven.nonce(), *proven.balance()), (0, U256::ZERO));
    assert_eq!((*proven.storage_root(), *proven.code_hash()), (EMPTY_TRIE_ROOT, EMPTY_CODE_HASH));
    assert_eq!(values, vec![(storage[0].slot, U256::ZERO)]);

    // Other endpoints report the empty-trie and empty-code hashes: also valid.
    let mut other = account.clone();
    other.storage_hash = EMPTY_TRIE_ROOT;
    other.code_hash = EMPTY_CODE_HASH;
    assert_eq!(verify_account(&header, &other).unwrap(), proven);

    // Anything else claimed for an absent account is refused.
    let field = |a: &AccountClaim| match verify_account(&header, a).unwrap_err() {
        Error::Proof(ProofError::Account { field }) => field,
        other => panic!("{other:?}"),
    };
    let mut a = account.clone();
    a.storage_hash = [1; 32];
    assert_eq!(field(&a), "storageHash");
    let mut a = account.clone();
    a.code_hash = keccak256(b"code");
    assert_eq!(field(&a), "codeHash");
    let mut a = account.clone();
    a.nonce = 1;
    assert_eq!(field(&a), "nonce");
    let mut a = account.clone();
    a.balance = U256::from_u64(1);
    assert_eq!(field(&a), "balance");
    // A slot value claimed for it.
    let mut s = storage[0].clone();
    s.value = U256::from_u64(1);
    assert!(verify_eip1186(&header, &account, &[s]).is_err());
}

#[test]
fn zero_hashes_are_accepted_only_for_an_absent_account() {
    let header = header();
    let (_, account, _) = proof();
    let mut a = account.clone();
    a.storage_hash = [0; 32];
    assert_eq!(verify_account(&header, &a).unwrap_err(), Error::Proof(ProofError::Account { field: "storageHash" }));
    let mut a = account.clone();
    a.code_hash = [0; 32];
    assert_eq!(verify_account(&header, &a).unwrap_err(), Error::Proof(ProofError::Account { field: "codeHash" }));
    // The claim contract claimed absent, with its own (existence) proof.
    let mut a = account.clone();
    a.nonce = 0;
    a.balance = U256::ZERO;
    a.storage_hash = [0; 32];
    a.code_hash = [0; 32];
    assert!(verify_account(&header, &a).is_err());
    // The absent account's proof presented for the claim contract.
    let (_, absent, _) = absent_proof();
    let mut a = absent.clone();
    a.address = account.address;
    assert!(verify_account(&header, &a).is_err());
}

#[test]
fn forged_storage_values_fail() {
    let header = header();
    let (_, account, storage) = proof();
    let proven = verify_account(&header, &account).unwrap();

    let mut forged = storage[0].clone();
    let mut bytes = forged.value.to_be_bytes();
    bytes[31] ^= 1;
    forged.value = U256::from_be_bytes(bytes);
    assert_eq!(verify_storage(&proven, &forged).unwrap_err(), Error::Proof(ProofError::Storage { slot: forged.slot }));

    // Claiming zero for the nonzero slot fails too.
    let mut zeroed = storage[0].clone();
    zeroed.value = U256::ZERO;
    assert!(verify_storage(&proven, &zeroed).is_err());

    // A value claimed for an absent slot.
    let mut invented = storage[1].clone();
    invented.value = U256::from_u64(310);
    assert_eq!(
        verify_storage(&proven, &invented).unwrap_err(),
        Error::Proof(ProofError::Storage { slot: invented.slot })
    );

    // Slot 0's proof presented for slot 1.
    let mut moved = storage[0].clone();
    moved.slot = storage[1].slot;
    assert!(verify_storage(&proven, &moved).is_err());

    // The whole answer with one forged slot fails.
    let mut all = storage.clone();
    all[0] = forged;
    assert!(verify_eip1186(&header, &account, &all).is_err());
}

#[test]
fn forged_account_fields_fail() {
    let header = header();
    let (_, account, _) = proof();
    let field = |e: Error| match e {
        Error::Proof(ProofError::Account { field }) => field,
        other => panic!("{other:?}"),
    };
    let mut a = account.clone();
    a.nonce += 1;
    assert_eq!(field(verify_account(&header, &a).unwrap_err()), "nonce");
    let mut a = account.clone();
    a.balance = U256::from_u64(1);
    assert_eq!(field(verify_account(&header, &a).unwrap_err()), "balance");
    let mut a = account.clone();
    a.storage_hash = EMPTY_TRIE_ROOT;
    assert_eq!(field(verify_account(&header, &a).unwrap_err()), "storageHash");
    let mut a = account.clone();
    a.code_hash = EMPTY_CODE_HASH;
    assert_eq!(field(verify_account(&header, &a).unwrap_err()), "codeHash");
    // Another address with this account's proof: the path proves something
    // else (absence or a different leaf), never this account's claim.
    let mut a = account.clone();
    a.address[19] ^= 1;
    assert!(verify_account(&header, &a).is_err());
}

#[test]
fn tampered_or_misplaced_proofs_fail() {
    let header = header();
    let (_, account, storage) = proof();

    // A byte flipped in a node breaks its hash link.
    let mut a = account.clone();
    let last = a.proof.len() - 1;
    a.proof[last][40] ^= 1;
    let err = verify_account(&header, &a).unwrap_err();
    assert_eq!(err, Error::Proof(ProofError::NodeHash { index: last }));
    assert!(!err.is_unknown_format());

    // Another block's state root.
    let other = block(CUTOFF_NUMBER).decoded();
    assert_eq!(verify_account(&other, &account).unwrap_err(), Error::Proof(ProofError::NodeHash { index: 0 }));

    // Truncated and padded proofs.
    let mut a = account.clone();
    a.proof.pop();
    assert!(matches!(verify_account(&header, &a), Err(Error::Proof(ProofError::MissingNode { .. }))));
    let mut a = account.clone();
    a.proof.push(a.proof[0].clone());
    assert_eq!(verify_account(&header, &a).unwrap_err(), Error::Proof(ProofError::ExtraNodes));

    // A storage proof checked against another account's storage root (here
    // the absent account's empty one).
    let (_, absent, _) = absent_proof();
    let empty = verify_account(&header, &absent).unwrap();
    assert!(verify_storage(&empty, &storage[0]).is_err());

    // An empty proof proves nothing against a non-empty root.
    let mut a = account.clone();
    a.proof.clear();
    assert_eq!(verify_account(&header, &a).unwrap_err(), Error::Proof(ProofError::MissingNode { index: 0 }));
}

/// The recent header with another state root, verified under its own hash:
/// a state root Ethereum would vouch for.
fn header_with_state_root(state_root: [u8; 32], registry: &Registry) -> VerifiedHeader {
    let mut h = block(RECENT).header;
    h.state_root = state_root;
    self_verified(&h, registry)
}

#[test]
fn authenticated_unknown_proof_formats_are_unknown_format() {
    // P27 §5 rule 7 and §6.1: a proof format the registry does not know is
    // UNKNOWN_FORMAT; before the fix these were ordinary proof failures.
    let registry = Registry::mainnet();
    let (_, account, _) = proof();

    // 1. The schema names a state-proof format this crate does not verify.
    let binary = Schema { activation: Activation::Block(0), state_proof: StateProofFormat::BinaryTree, ..MAINNET[19] };
    let r = Registry::new(vec![binary], MAINNET_HORIZON).unwrap();
    let h = header_with_state_root(block(RECENT).header.state_root, &r);
    let err = verify_account(&h, &account).unwrap_err();
    assert_eq!(err, Error::Proof(ProofError::Unsupported { format: StateProofFormat::BinaryTree }));
    assert!(err.is_unknown_format());

    // 2. A node that hashes to the authenticated root but is no trie node
    // (a three-item list).
    let node = ListBuilder::new().bytes(&[0x11; 32]).bytes(&[0x22; 32]).bytes(&[0x33; 32]).finish();
    let h = header_with_state_root(keccak256(&node), &registry);
    let mut a = account.clone();
    a.proof = vec![node.clone()];
    let err = verify_account(&h, &a).unwrap_err();
    assert_eq!(err, Error::Proof(ProofError::BadNode { index: 0 }));
    assert!(err.is_unknown_format());
    // The same node against the real root fails its hash: a source fault.
    let err = verify_account(&header(), &a).unwrap_err();
    assert_eq!(err, Error::Proof(ProofError::NodeHash { index: 0 }));
    assert!(!err.is_unknown_format());

    // 3. A leaf the root authenticates whose value is not an account.
    let key = keccak256(&account.address);
    let value = rlp::bytes(b"not an account");
    let leaf = ListBuilder::new().bytes(&hex_prefix(&nibbles(&key), true)).bytes(&value).finish();
    let h = header_with_state_root(keccak256(&leaf), &registry);
    let mut a = account.clone();
    a.proof = vec![leaf];
    let err = verify_account(&h, &a).unwrap_err();
    assert_eq!(err, Error::Proof(ProofError::Value));
    assert!(err.is_unknown_format());
}
