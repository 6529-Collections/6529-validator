//! EIP-1186 account and storage proofs against a verified header's
//! `stateRoot`.
//!
//! The state trie maps keccak256(address) to rlp([nonce, balance,
//! storageRoot, codeHash]); an account's storage trie maps keccak256(slot),
//! the slot as 32 bytes, to rlp(value) for every nonzero value. A proof is
//! the list of trie nodes on the key's path. A valid proof that a slot is
//! absent proves the value zero (P27 §5 rule 4, PROVEN_ABSENT); a missing or
//! broken proof proves nothing.
//!
//! An absent account reads as nonce 0, balance 0, no storage and no code.
//! EIP-1186 does not say which hashes an endpoint reports for it, and
//! endpoints differ: Geth (the server the fixtures came from) answers
//! `storageHash` and `codeHash` of 32 zero bytes, others the empty-trie root
//! and the empty-code hash. Both are accepted for an account the proof shows
//! absent, and only then.
//!
//! The proof format is part of the schema (P27 §5 rule 7): a state root
//! under a format this crate does not verify is UNKNOWN_FORMAT, as are proof
//! nodes and values that hash correctly but are not of the format.

use crate::error::{Error, ProofError};
use crate::fork::StateProofFormat;
use crate::header::VerifiedHeader;
use crate::keccak::{keccak256, EMPTY_CODE_HASH, EMPTY_TRIE_ROOT};
use crate::rlp;
use crate::trie::verify_proof;
use crate::types::{Address, Hash32, U256};

/// The account fields and proof an `eth_getProof` answer claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountClaim {
    /// The account.
    pub address: Address,
    /// Claimed nonce.
    pub nonce: u64,
    /// Claimed balance in wei.
    pub balance: U256,
    /// Claimed storage root (`storageHash`).
    pub storage_hash: Hash32,
    /// Claimed code hash.
    pub code_hash: Hash32,
    /// `accountProof`: the state-trie nodes, root first.
    pub proof: Vec<Vec<u8>>,
}

/// One storage slot of an `eth_getProof` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageClaim {
    /// The slot, as 32 bytes.
    pub slot: Hash32,
    /// Claimed value.
    pub value: U256,
    /// The storage-trie nodes, root first.
    pub proof: Vec<Vec<u8>>,
}

/// An account state proven against a verified header's state root. Only
/// [`verify_account`] makes one, so its storage root is authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenAccount {
    address: Address,
    block_hash: Hash32,
    exists: bool,
    nonce: u64,
    balance: U256,
    storage_root: Hash32,
    code_hash: Hash32,
}

impl ProvenAccount {
    /// The account.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// The block whose state root proves it.
    pub fn block_hash(&self) -> &Hash32 {
        &self.block_hash
    }

    /// Whether the state trie holds the account. An absent account reads as
    /// nonce 0, balance 0, empty storage and no code.
    pub fn exists(&self) -> bool {
        self.exists
    }

    /// Nonce.
    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// Balance.
    pub fn balance(&self) -> &U256 {
        &self.balance
    }

    /// Storage root; the empty-trie root for an absent account.
    pub fn storage_root(&self) -> &Hash32 {
        &self.storage_root
    }

    /// Code hash, which P27 §5 rule 3 compares with a read adapter's; the
    /// empty-code hash for an absent account.
    pub fn code_hash(&self) -> &Hash32 {
        &self.code_hash
    }
}

fn proof_error(e: ProofError) -> Error {
    Error::Proof(e)
}

/// Verifies the account part of an EIP-1186 answer against the verified
/// header's state root. Every claimed field must equal the proven one; for
/// an account the proof shows absent, `storageHash` and `codeHash` may also
/// be 32 zero bytes, as Geth serves them.
pub fn verify_account(header: &VerifiedHeader, claim: &AccountClaim) -> Result<ProvenAccount, Error> {
    let format = header.schema().state_proof;
    if format != StateProofFormat::MerklePatriciaKeccak {
        return Err(proof_error(ProofError::Unsupported { format }));
    }
    let state_root = header.header().state_root;
    let key = keccak256(&claim.address);
    let found = verify_proof(&state_root, &key, &claim.proof).map_err(proof_error)?;
    let proven = match found {
        None => ProvenAccount {
            address: claim.address,
            block_hash: *header.hash(),
            exists: false,
            nonce: 0,
            balance: U256::ZERO,
            storage_root: EMPTY_TRIE_ROOT,
            code_hash: EMPTY_CODE_HASH,
        },
        Some(value) => {
            // The value is authenticated by the proof, so a shape that is not
            // an account is UNKNOWN_FORMAT.
            let bad = || proof_error(ProofError::Value);
            let item = rlp::decode(value).map_err(|_| bad())?;
            let fields = item.list_of(4).map_err(|_| bad())?;
            ProvenAccount {
                address: claim.address,
                block_hash: *header.hash(),
                exists: true,
                nonce: fields[0].u64().map_err(|_| bad())?,
                balance: fields[1].u256().map_err(|_| bad())?,
                storage_root: fields[2].fixed().map_err(|_| bad())?,
                code_hash: fields[3].fixed().map_err(|_| bad())?,
            }
        }
    };
    // A hash claim matches the proven one, or, for an absent account only,
    // is the 32 zero bytes Geth reports.
    let matches =
        |claimed: &Hash32, proven_hash: &Hash32| claimed == proven_hash || (!proven.exists && *claimed == [0u8; 32]);
    let mismatch = |field| Err(Error::Proof(ProofError::Account { field }));
    if proven.nonce != claim.nonce {
        return mismatch("nonce");
    }
    if proven.balance != claim.balance {
        return mismatch("balance");
    }
    if !matches(&claim.storage_hash, &proven.storage_root) {
        return mismatch("storageHash");
    }
    if !matches(&claim.code_hash, &proven.code_hash) {
        return mismatch("codeHash");
    }
    Ok(proven)
}

/// Verifies one storage slot against a proven account's storage root and
/// returns the proven value: zero when the proof shows the slot absent.
pub fn verify_storage(account: &ProvenAccount, claim: &StorageClaim) -> Result<U256, Error> {
    let key = keccak256(&claim.slot);
    let proven = match verify_proof(&account.storage_root, &key, &claim.proof).map_err(proof_error)? {
        None => U256::ZERO,
        Some(value) => {
            // The trie holds rlp(value), canonical and nonzero: a zero is
            // deleted from the trie, never stored. The value is
            // authenticated, so anything else is UNKNOWN_FORMAT.
            let item = rlp::decode(value).map_err(|_| proof_error(ProofError::Value))?;
            let v = item.u256().map_err(|_| proof_error(ProofError::Value))?;
            if v.is_zero() {
                return Err(proof_error(ProofError::Value));
            }
            v
        }
    };
    if proven != claim.value {
        return Err(proof_error(ProofError::Storage { slot: claim.slot }));
    }
    Ok(proven)
}

/// Verifies a whole `eth_getProof` answer against the verified header: the
/// account, then each slot against the proven storage root. Returns the
/// account and the proven value of each slot, in the claim's order.
pub fn verify_eip1186(
    header: &VerifiedHeader,
    account: &AccountClaim,
    storage: &[StorageClaim],
) -> Result<(ProvenAccount, Vec<(Hash32, U256)>), Error> {
    // An absent account proves the empty storage root, so its slots must
    // prove absent against it.
    let proven = verify_account(header, account)?;
    let values = storage.iter().map(|s| verify_storage(&proven, s).map(|v| (s.slot, v))).collect::<Result<_, _>>()?;
    Ok((proven, values))
}
