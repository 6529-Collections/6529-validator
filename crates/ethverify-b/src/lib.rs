//! Program B's Ethereum execution-data verification.
//!
//! A clean-room implementation of the checked reads that D118 requires of
//! every validator, written from the Ethereum yellow paper, FIPS 202, the
//! execution specifications, the EIPs and the 6529 specifications (P26, P27,
//! P28, P52, P53) only, for program B of P52 §3.7. It shares no code with
//! program A or the validator's core and depends on no other crate: its
//! keccak256 is its own, as P52 §3.7 asks.
//!
//! What it checks, given an anchor hash the caller trusts (a finalized block
//! hash from its own beacon light client):
//!
//! - [`keccak`]: Keccak-256 (FIPS 202's permutation, Keccak padding).
//! - [`rlp`]: strict canonical RLP decoding and encoding.
//! - [`fork`]: P27 §2.5's schema registry, one explicit entry per mainnet
//!   fork through BPO2; Amsterdam (Glamsterdam) only when selected; a fork
//!   horizon on every registry (P52 TP11), [`MAINNET_HORIZON`] by default.
//! - [`header`]: strict header decoding under the block's schema, the header
//!   hash, and headers rebuilt from JSON-RPC fields. Only a hash check makes
//!   a [`VerifiedHeader`], and everything below requires one.
//! - [`chain`]: contiguous header chains hash-linked to the anchor.
//! - [`trie`] and [`receipt`]: the receipt trie rebuilt from a block's
//!   complete typed receipt list (EIP-2718 types 0-4) and compared with
//!   `receiptsRoot`, then the logs of an address set with positions.
//! - [`transaction`]: for blocks holding such logs, the transaction trie
//!   rebuilt from the block's complete transaction list and compared with
//!   `transactionsRoot`, which authenticates each log's transaction hash
//!   (P26 §3.2, §3.4: the FirstGM burn transaction).
//! - [`bloom`]: P27 §4.5's rules for when a bloom proves absence, as P53 §4.6
//!   tightens them (an all-zero bloom never does), and the
//!   bloom cross-check.
//! - [`proof`]: EIP-1186 account and storage proofs against `stateRoot`.
//! - [`cutoff`]: P26 §4.2's cutoff witness.
//!
//! The library performs no I/O. Callers fetch data from any source; nothing
//! a source says is believed until a hash or root check passes, and only
//! what passed one can be UNKNOWN_FORMAT ([`Error::is_unknown_format`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bloom;
pub mod chain;
pub mod cutoff;
pub mod error;
pub mod fork;
pub mod header;
pub mod hex;
pub mod keccak;
pub mod proof;
pub mod receipt;
pub mod rlp;
pub mod transaction;
pub mod trie;
pub mod types;

pub use bloom::{bloom_contains, bloom_proves_absence, bloom_usable, logs_bloom};
pub use chain::{link_to_anchor, verify_chain, verify_chain_to_anchor};
pub use cutoff::{boundary_of, check_cutoff, check_cutoff_at, find_cutoff, find_cutoff_at, Cutoff, DAY};
pub use error::{
    ChainError, CutoffError, Error, FormatError, HeaderError, ProofError, ReceiptError, TransactionError,
    Unauthenticated,
};
pub use fork::{
    Activation, BloomRule, Fork, HeaderLayout, ReceiptOutcome, Registry, Schema, SchemaError, StateProofFormat,
    MAINNET_HORIZON,
};
pub use header::{decode_authenticated_header, decode_header, rebuild_header, Header, UncheckedHeader, VerifiedHeader};
pub use keccak::{keccak256, EMPTY_CODE_HASH, EMPTY_OMMERS_HASH, EMPTY_TRIE_ROOT};
pub use proof::{verify_account, verify_eip1186, verify_storage, AccountClaim, ProvenAccount, StorageClaim};
pub use receipt::{
    block_logs, receipts_root, verify_receipt_encodings, verify_receipts, BlockLogs, Log, Outcome, PositionedLog,
    Receipt, VerifiedReceipts,
};
pub use transaction::{
    transactions_root, verify_transaction_encodings, verify_transactions, AccessListItem, AccessListTx, Authorization,
    BlobTx, DynamicFeeTx, LegacyTx, SetCodeTx, Transaction, VerifiedTransactions,
};
pub use types::{Address, Bloom, Hash32, U256};
