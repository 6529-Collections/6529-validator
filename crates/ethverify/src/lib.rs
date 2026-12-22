//! Checked reads of Ethereum execution data, for validator v1 (the network
//! P53 §11, D118) and P52's program A (D119).
//!
//! The crate verifies data that any server supplied, so that the server can
//! withhold it but not falsify it:
//!
//! - [`Header`]: strict decoding and hashing under an explicit per-fork
//!   [`Schema`], selected by a [`Schedule`] and never guessed (P27 §2.5).
//! - [`verify_chain`]: headers linked to an anchor the caller authenticated,
//!   such as a finalized block of its own beacon light client (P52 §3.3
//!   step 1), each under the schema its fork's schedule entry gives;
//!   [`verify_raw_links`] for the walk past a horizon (P52 TP11).
//! - [`verify_receipts`]: a block's complete receipt list against its
//!   receiptsRoot, finding the logs of an address set (P52 §3.3 steps 2
//!   and 4, P27 §4.1). The logs are released by
//!   [`VerifiedReceipts::into_logs`] together with the block's transactions,
//!   checked against its transactionsRoot, so each [`VerifiedLog`] carries
//!   an authenticated transaction hash (P26 §3.2, §3.4, §7.1).
//! - [`verify_transactions`]: a block's complete transaction list against
//!   its transactionsRoot, with each transaction's type and hash.
//! - [`bloom_proves_absence`]: when a header's bloom alone proves that a
//!   block holds no log of the set (P52 §3.3 step 3, P27 §4.5).
//! - [`verify_account_proof`]: EIP-1186 account and storage proofs of an
//!   expected account with an expected code hash, against a stateRoot
//!   (P27 §5).
//! - [`verify_cutoff`]: the cutoff witness ts(b) < t_N <= ts(b + 1) with
//!   parent(b + 1) == hash(b) (P26 §4.2, P27 §2.2).
//! - [`json`] (feature `json`, on by default): strict conversion of
//!   JSON-RPC answers into the types above.
//!
//! The library does no I/O. Every failure is an [`Error`], which P27 §6.1
//! makes UNAVAILABLE: never zero events, a zero value or "unchanged".
//! UNKNOWN_FORMAT, which also starts a schema pause, is raised only on data
//! a hash has authenticated ([`Error::is_unknown_format`]).

mod bloom;
mod chain;
mod error;
mod header;
#[cfg(feature = "json")]
pub mod json;
pub mod proofs;
mod receipts;
pub mod schema;
mod state;
mod transactions;

pub use bloom::{
    bloom_accrue, bloom_has, bloom_of_logs, bloom_proves_absence, bloom_proves_absence_under, BLOOM_BYTES,
};
pub use chain::{cutoff_time, verify_chain, verify_cutoff, verify_raw_links, DAY};
pub use error::Error;
pub use header::{Header, RawLink, MAX_EXTRA_DATA};
pub use receipts::{receipts_root, verify_receipts, VerifiedLog, VerifiedReceipts, SYSTEM_ADDRESS};
pub use schema::{Activation, BloomRule, Schedule, Schema};
pub use state::{verify_account_proof, AccountProof, Outcome, StorageProof, VerifiedAccount, VerifiedSlot};
pub use transactions::{transactions_root, verify_transactions, VerifiedTransaction};

/// The alloy types in this crate's API, re-exported so callers use the
/// same pinned versions.
pub use alloy_consensus::{self, ReceiptEnvelope};
/// alloy-eips, for the EIP-2718 encoding traits of [`ReceiptEnvelope`]
/// (`Encodable2718`), at the pinned version.
pub use alloy_eips;
pub use alloy_primitives::{self, Address, Bloom, Bytes, Log, B256, U256};
pub use alloy_rlp;
pub use alloy_trie::TrieAccount;
