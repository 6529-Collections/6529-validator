//! EIP-1186 account and storage proofs against a header's stateRoot (P27 §5).
//!
//! A read is pinned to one block and authenticated by the account's proof
//! in the state trie and each slot's proof in the account's storage trie.
//! A valid proof that a slot is empty is PROVEN_ABSENT and yields zero: a
//! fact, unlike a missing proof (P27 §5 rule 4, §6.1).

use crate::Error;
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_trie::{Nibbles, TrieAccount, EMPTY_ROOT_HASH, KECCAK_EMPTY};

/// One slot of an `eth_getProof` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageProof {
    /// The storage slot, as a 32-byte word.
    pub key: B256,
    /// The value the source claims.
    pub value: U256,
    /// The storage-trie nodes from the account's storage root down.
    pub proof: Vec<Bytes>,
}

/// An `eth_getProof` answer (EIP-1186).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountProof {
    /// The account.
    pub address: Address,
    /// The balance the source claims.
    pub balance: U256,
    /// The nonce the source claims.
    pub nonce: u64,
    /// The code hash the source claims.
    pub code_hash: B256,
    /// The storage root the source claims.
    pub storage_hash: B256,
    /// The state-trie nodes from the state root down.
    pub account_proof: Vec<Bytes>,
    /// The storage proofs.
    pub storage_proof: Vec<StorageProof>,
}

/// The two results a verified read can have (P27 §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// Present in the trie, with the value proven.
    Verified,
    /// Proven not to be in the trie: an account that does not exist, or a
    /// slot whose value is zero.
    ProvenAbsent,
}

/// A storage slot whose value is proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedSlot {
    /// The slot.
    pub key: B256,
    /// The proven value; zero when [`Outcome::ProvenAbsent`].
    pub value: U256,
    /// Whether the slot is in the storage trie.
    pub outcome: Outcome,
}

/// An account whose state and requested slots are proven at one state root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAccount {
    /// The account.
    pub address: Address,
    /// Whether the account exists.
    pub outcome: Outcome,
    /// Nonce, balance, storage root and code hash; the empty account when
    /// [`Outcome::ProvenAbsent`].
    pub account: TrieAccount,
    /// Every slot of the proof, in the proof's order.
    pub storage: Vec<VerifiedSlot>,
}

impl VerifiedAccount {
    /// The proven value of `key`, if the proof covered it.
    #[must_use]
    pub fn slot(&self, key: B256) -> Option<&VerifiedSlot> {
        self.storage.iter().find(|s| s.key == key)
    }
}

fn empty_account() -> TrieAccount {
    TrieAccount { nonce: 0, balance: U256::ZERO, storage_root: EMPTY_ROOT_HASH, code_hash: KECCAK_EMPTY }
}

/// Runs alloy-trie's verifier. Proof nodes come from an untrusted source,
/// so a panic inside the verifier is turned into an error rather than
/// taking the node down.
fn verify(root: B256, path: B256, value: Option<Vec<u8>>, proof: &[Bytes]) -> Result<(), String> {
    let key = Nibbles::unpack(path);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| alloy_trie::proof::verify_proof(root, key, value, proof)))
        .map_err(|_| "the trie verifier panicked on this proof".to_string())?
        .map_err(|e| e.to_string())
}

/// Verifies an EIP-1186 proof of the account `address` against a state
/// root, which must come from an authenticated header (P27 §5 rule 2), for
/// an adapter that expects the code hash `code_hash` (P27 §5 rules 1 and 3).
///
/// The address and code hash are the caller's, never the source's: the
/// proof must be for `address`, and the proven code hash must be
/// `code_hash`, so a source can neither answer for another account nor
/// pass off changed code.
///
/// The account is VERIFIED if the proof includes the claimed account, or
/// PROVEN_ABSENT if the source claims the empty account and the proof
/// excludes the address. Each slot is VERIFIED with its non-zero value, or
/// PROVEN_ABSENT with zero, against the proven storage root.
///
/// # Errors
///
/// [`Error::ProofInvalid`] if the proof is for another address or a proof
/// does not verify; [`Error::CodeHashMismatch`] if the proven code hash is
/// not `code_hash` (an absent account has the empty code hash).
pub fn verify_account_proof(
    state_root: B256,
    address: Address,
    code_hash: B256,
    proof: &AccountProof,
) -> Result<VerifiedAccount, Error> {
    let account_err = |reason: String| Error::ProofInvalid { address, slot: None, reason };
    if proof.address != address {
        return Err(account_err(format!("the proof is for {}", proof.address)));
    }
    let path = keccak256(address);
    let claimed = TrieAccount {
        nonce: proof.nonce,
        balance: proof.balance,
        storage_root: proof.storage_hash,
        code_hash: proof.code_hash,
    };
    // Clients report a missing account with zero or empty-hash fields.
    let claims_empty = proof.nonce == 0
        && proof.balance.is_zero()
        && (proof.code_hash == KECCAK_EMPTY || proof.code_hash == B256::ZERO)
        && (proof.storage_hash == EMPTY_ROOT_HASH || proof.storage_hash == B256::ZERO);

    let (outcome, account) = if claims_empty && verify(state_root, path, None, &proof.account_proof).is_ok() {
        (Outcome::ProvenAbsent, empty_account())
    } else {
        verify(state_root, path, Some(alloy_rlp::encode(claimed)), &proof.account_proof).map_err(account_err)?;
        (Outcome::Verified, claimed)
    };
    if account.code_hash != code_hash {
        return Err(Error::CodeHashMismatch { address, expected: code_hash, proven: account.code_hash });
    }

    let mut storage = Vec::with_capacity(proof.storage_proof.len());
    for slot in &proof.storage_proof {
        let expected = (!slot.value.is_zero()).then(|| alloy_rlp::encode(slot.value));
        verify(account.storage_root, keccak256(slot.key), expected, &slot.proof)
            .map_err(|reason| Error::ProofInvalid { address, slot: Some(slot.key), reason })?;
        let outcome = if slot.value.is_zero() { Outcome::ProvenAbsent } else { Outcome::Verified };
        storage.push(VerifiedSlot { key: slot.key, value: slot.value, outcome });
    }
    Ok(VerifiedAccount { address, outcome, account, storage })
}
