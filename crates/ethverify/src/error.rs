//! The one error type of the crate.
//!
//! Every error means the data cannot be used, never that it is empty: under
//! P27 §6.1 a failed check is UNAVAILABLE from the source that supplied the
//! data, and it never becomes zero events, a zero value or "unchanged".
//!
//! Format errors come in two kinds, by whether a hash has vouched for the
//! data (P27 §2.5 rules 2 and 4):
//!
//! - [`Error::UnknownFormat`] is raised only on authenticated data: header
//!   bytes that hashed to an authenticated value before they were decoded,
//!   headers linked to an anchor, or receipts and transactions whose trie
//!   root matched an authenticated header. Ethereum really produced that
//!   data, so no source can supply a version the registry decodes: it is
//!   UNAVAILABLE from every source and starts a schema pause.
//! - [`Error::UnauthenticatedFormat`] is the same failure on data no hash
//!   has vouched for yet, such as a JSON-RPC answer or raw bytes not yet
//!   linked. It is what a faulty or hostile source produces, so it is
//!   UNAVAILABLE from that source only and never starts a schema pause.
//!
//! [`Error::is_unknown_format`] marks the errors that start a schema pause.

use crate::Schema;
use alloy_primitives::{Address, B256};
use core::fmt;

/// Why a header, receipt list, transaction list, bloom, state proof or
/// cutoff witness was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// UNKNOWN_FORMAT (P27 §2.5 rule 4), on authenticated data only: a
    /// header, receipt or transaction that a hash has vouched for and that
    /// the block's schema does not define (wrong field count, type or width,
    /// non-canonical RLP, trailing bytes, a type the fork does not have), or
    /// an authenticated block that the schedule has no schema for (before
    /// its first entry or past its horizon, P52 TP11).
    UnknownFormat(String),
    /// The same failures as [`Error::UnknownFormat`], on data that no hash
    /// has authenticated yet: a JSON-RPC answer, or header bytes decoded
    /// before they were linked. The source's fault until a hash says
    /// otherwise; never a schema pause.
    UnauthenticatedFormat(String),
    /// keccak256 of a header's RLP differs from the hash it must have.
    HeaderHashMismatch {
        /// The header's number.
        number: u64,
        /// The hash the header was required to have.
        expected: B256,
        /// keccak256 of its RLP.
        computed: B256,
    },
    /// `verify_chain` or `verify_raw_links` was given no headers to link.
    EmptyChain,
    /// A header's parentHash is not the hash of the header before it.
    ParentHashMismatch {
        /// Number of the header whose parentHash was checked (0 for a raw header).
        number: u64,
        /// The parentHash it carries.
        parent_hash: B256,
        /// The hash of the header before it.
        previous_hash: B256,
    },
    /// Header numbers do not increase by exactly one.
    NumberNotConsecutive {
        /// The earlier header's number.
        previous: u64,
        /// The next header's number.
        number: u64,
    },
    /// Header timestamps do not strictly increase (P26 §4.2).
    TimestampNotIncreasing {
        /// The later header's number.
        number: u64,
        /// The earlier header's timestamp.
        previous: u64,
        /// The later header's timestamp.
        timestamp: u64,
    },
    /// A linked header was decoded under another schema than the one the
    /// schedule selects for its number and timestamp (P27 §2.5 rule 1): the
    /// caller decoded it under an explicit schema that is not its fork's.
    SchemaMismatch {
        /// The header's number.
        number: u64,
        /// The schema the header was decoded under.
        decoded: Schema,
        /// The schema the schedule selects for it.
        scheduled: Schema,
    },
    /// The last header does not hash to the anchor.
    AnchorMismatch {
        /// The anchor hash the caller supplied.
        anchor: B256,
        /// The hash the chain ends in.
        last_hash: B256,
    },
    /// The trie rebuilt from the receipts does not have the header's receiptsRoot.
    ReceiptsRootMismatch {
        /// The block's number.
        number: u64,
        /// The header's receiptsRoot.
        header: B256,
        /// The root rebuilt from the receipts supplied.
        computed: B256,
    },
    /// The trie rebuilt from the transactions does not have the header's
    /// transactionsRoot.
    TransactionsRootMismatch {
        /// The block's number.
        number: u64,
        /// The header's transactionsRoot.
        header: B256,
        /// The root rebuilt from the transactions supplied.
        computed: B256,
    },
    /// Logs of the address set were found, but their block's transactions
    /// were not authenticated, so the logs have no transaction hash yet
    /// (P26 §3.2, §3.4 and §7.1 need it) and cannot be used.
    TransactionsRequired {
        /// The block's number.
        number: u64,
    },
    /// A receipt's bloom is not the bloom of its own logs (P27 §2.5, receipt entry).
    ReceiptBloomMismatch {
        /// The block's number.
        number: u64,
        /// Index of the receipt in the block.
        tx_index: u64,
    },
    /// Authenticated receipts and their authenticated header disagree on the
    /// bloom: a schema error, not a source fault (P27 §4.5 rule 5).
    HeaderBloomMismatch {
        /// The block's number.
        number: u64,
    },
    /// An EIP-1186 account or storage proof does not verify against the
    /// root, or is the proof of another account than the one asked for.
    ProofInvalid {
        /// The account asked for.
        address: Address,
        /// The storage slot, or `None` for the account proof itself.
        slot: Option<B256>,
        /// What failed.
        reason: String,
    },
    /// The proven account's code hash is not the adapter's (P27 §5 rule 3).
    CodeHashMismatch {
        /// The account.
        address: Address,
        /// The code hash the adapter expects.
        expected: B256,
        /// The proven code hash.
        proven: B256,
    },
    /// The cutoff witness does not satisfy ts(b) < t_N <= ts(b + 1) (P26 §4.2).
    CutoffNotStraddled {
        /// The boundary t_N.
        t_n: u64,
        /// ts(b).
        timestamp: u64,
        /// ts(b + 1).
        next_timestamp: u64,
    },
    /// The caller's own input breaks a rule: a schedule out of order, or an
    /// address set that lists the EIP-7708 system address (P27 §4.1).
    InvalidInput(String),
    /// A JSON-RPC value is malformed: not hex, a missing member, a wrong
    /// length. The source supplied something no Ethereum node returns.
    #[cfg(feature = "json")]
    Json(String),
}

impl Error {
    /// True for the errors that P27 §2.5 rule 4 treats as UNKNOWN_FORMAT:
    /// UNAVAILABLE from every source, and the start of a schema pause.
    ///
    /// Each is raised only on data a hash has authenticated: header bytes
    /// that hashed to an authenticated value before decoding
    /// ([`crate::Header::decode_linked`], [`crate::verify_raw_links`]),
    /// headers linked to an anchor ([`crate::verify_chain`]), or receipts
    /// and transactions whose root matched ([`crate::verify_receipts`],
    /// [`crate::verify_transactions`]). The same failure on unauthenticated
    /// data is [`Error::UnauthenticatedFormat`], for which this is false.
    #[must_use]
    pub fn is_unknown_format(&self) -> bool {
        matches!(self, Error::UnknownFormat(_) | Error::HeaderBloomMismatch { .. } | Error::ReceiptBloomMismatch { .. })
    }

    /// UNKNOWN_FORMAT: only for data a hash has authenticated.
    pub(crate) fn unknown(reason: impl Into<String>) -> Self {
        Error::UnknownFormat(reason.into())
    }

    /// A format failure on data no hash has authenticated yet.
    pub(crate) fn unauthenticated(reason: impl Into<String>) -> Self {
        Error::UnauthenticatedFormat(reason.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnknownFormat(r) => write!(f, "UNKNOWN_FORMAT: {r}"),
            Error::UnauthenticatedFormat(r) => write!(f, "unauthenticated data in an unknown format: {r}"),
            Error::HeaderHashMismatch { number, expected, computed } => {
                write!(f, "header {number} hashes to {computed}, not {expected}")
            }
            Error::EmptyChain => write!(f, "no headers to link"),
            Error::ParentHashMismatch { number, parent_hash, previous_hash } => {
                write!(f, "header {number} has parentHash {parent_hash}, but the previous header is {previous_hash}")
            }
            Error::NumberNotConsecutive { previous, number } => {
                write!(f, "header {number} follows header {previous}")
            }
            Error::TimestampNotIncreasing { number, previous, timestamp } => {
                write!(f, "header {number} has timestamp {timestamp}, not after {previous}")
            }
            Error::SchemaMismatch { number, decoded, scheduled } => {
                write!(f, "header {number} was decoded under {decoded}, but the schedule selects {scheduled}")
            }
            Error::AnchorMismatch { anchor, last_hash } => {
                write!(f, "the chain ends in {last_hash}, not in the anchor {anchor}")
            }
            Error::ReceiptsRootMismatch { number, header, computed } => {
                write!(f, "block {number}: receipts rebuild to {computed}, header has {header}")
            }
            Error::TransactionsRootMismatch { number, header, computed } => {
                write!(f, "block {number}: transactions rebuild to {computed}, header has {header}")
            }
            Error::TransactionsRequired { number } => {
                write!(f, "block {number}: logs of the address set need their transactions authenticated")
            }
            Error::ReceiptBloomMismatch { number, tx_index } => {
                write!(f, "UNKNOWN_FORMAT: block {number} receipt {tx_index}: bloom is not the bloom of its logs")
            }
            Error::HeaderBloomMismatch { number } => {
                write!(f, "UNKNOWN_FORMAT: block {number}: the receipts' logs do not give the header's logsBloom")
            }
            Error::ProofInvalid { address, slot: None, reason } => {
                write!(f, "account proof of {address}: {reason}")
            }
            Error::ProofInvalid { address, slot: Some(slot), reason } => {
                write!(f, "storage proof of {address} slot {slot}: {reason}")
            }
            Error::CodeHashMismatch { address, expected, proven } => {
                write!(f, "{address} has code hash {proven}, the adapter expects {expected}")
            }
            Error::CutoffNotStraddled { t_n, timestamp, next_timestamp } => {
                write!(f, "cutoff needs ts(b) < t_N <= ts(b+1); got {timestamp} < {t_n} <= {next_timestamp}")
            }
            Error::InvalidInput(r) => write!(f, "invalid input: {r}"),
            #[cfg(feature = "json")]
            Error::Json(r) => write!(f, "malformed JSON-RPC value: {r}"),
        }
    }
}

impl std::error::Error for Error {}
