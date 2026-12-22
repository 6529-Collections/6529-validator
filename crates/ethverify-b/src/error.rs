//! Errors, and their P27 §6.1 meaning.
//!
//! P27 separates two kinds of failure. Data that fails a hash or root check
//! is a fault of the source that supplied it: try another source. Data that
//! passes its hash or root check but does not fit the registry's schema is
//! UNKNOWN_FORMAT, which no source can cure; it starts a schema pause.
//!
//! Only authenticated data can be UNKNOWN_FORMAT. Every check here hashes
//! first: a header's bytes against an authenticated hash, a receipt or
//! transaction list against its header's root, a proof node against the
//! reference that leads to it. Whatever fails before that point, including a
//! source's JSON that cannot even be encoded ([`Error::Unauthenticated`]), is
//! a source fault and never pauses anything; a lying source therefore cannot
//! start a schema pause. [`Error::is_unknown_format`] draws the line.

use crate::fork::{Fork, SchemaError, StateProofFormat};
use crate::rlp::RlpError;
use crate::types::Hash32;

/// A header that decodes as RLP but does not fit its schema (P27 §2.5 rule 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatError {
    /// The bytes are not strict canonical RLP.
    Rlp(RlpError),
    /// The header is not an RLP list.
    NotAList,
    /// Fewer than the 15 fields every layout starts with, so the number and
    /// timestamp that select the schema cannot be read.
    TooFewFields {
        /// Items found.
        actual: usize,
    },
    /// The item count differs from the schema's field list.
    FieldCount {
        /// The selected fork.
        fork: Fork,
        /// Items the schema requires.
        expected: usize,
        /// Items found.
        actual: usize,
    },
    /// Field `index` (from zero) is not of its type or width.
    Field {
        /// Position in the header list.
        index: usize,
        /// The failure.
        error: RlpError,
    },
    /// The bloom has a length its rule does not allow.
    BloomLength {
        /// Bytes found.
        actual: usize,
    },
    /// `extraData` longer than 32 bytes.
    ExtraDataTooLong {
        /// Bytes found.
        actual: usize,
    },
    /// A proof-of-stake header with a nonzero difficulty or nonce, or a
    /// non-empty ommers hash.
    ProofOfStakeConstant {
        /// The field.
        field: &'static str,
    },
    /// A [`crate::Header`] whose present optional fields are not the
    /// schema's layout: a field would have to be dropped or invented.
    FieldPresence {
        /// The selected fork.
        fork: Fork,
    },
}

/// Why header bytes did not decode, before anything says whether they are
/// authenticated. [`crate::decode_header`] returns it; the verifying
/// functions turn it into UNKNOWN_FORMAT only after the hash check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// The bytes do not fit the selected schema.
    Format(FormatError),
    /// The number and timestamp select no schema.
    Schema(SchemaError),
}

impl From<FormatError> for HeaderError {
    fn from(e: FormatError) -> HeaderError {
        HeaderError::Format(e)
    }
}

impl From<SchemaError> for HeaderError {
    fn from(e: SchemaError) -> HeaderError {
        HeaderError::Schema(e)
    }
}

/// Header-chain failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    /// No headers.
    Empty,
    /// The newest header does not hash to the anchor.
    Anchor {
        /// The authenticated anchor.
        expected: Hash32,
        /// keccak256 of the newest header.
        actual: Hash32,
    },
    /// Header `index` does not hash to the parent hash of header `index + 1`.
    Link {
        /// The older header of the broken pair.
        index: usize,
    },
    /// Header `index + 1` does not carry the number after header `index`.
    Number {
        /// The older header of the pair.
        index: usize,
    },
    /// Header `index + 1` is not stamped later than header `index`.
    Timestamp {
        /// The older header of the pair.
        index: usize,
    },
}

/// A receipt that does not fit the block's schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptError {
    /// Receipt `index` has a transaction type the block's fork does not define.
    Type {
        /// Position in the block.
        index: usize,
        /// The type.
        tx_type: u8,
    },
    /// Receipt `index` has the wrong outcome kind for the fork (a state root
    /// where a status belongs, or the reverse).
    Outcome {
        /// Position in the block.
        index: usize,
    },
    /// Encoded receipt `index` is not strict RLP of the receipt shape.
    Encoding {
        /// Position in the block.
        index: usize,
        /// The failure.
        error: RlpError,
    },
    /// Encoded receipt `index` starts with a byte that is neither an
    /// EIP-2718 type (0x01-0x7f) nor an RLP list (0xc0-0xff).
    TypeByte {
        /// Position in the block.
        index: usize,
    },
    /// Encoded receipt `index` holds a bloom that is not the bloom of its logs.
    Bloom {
        /// Position in the block.
        index: usize,
    },
    /// More receipts or logs than a `u32` position can index.
    TooMany,
}

/// A transaction that does not fit the block's schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionError {
    /// Transaction `index` has an EIP-2718 type the block's fork does not define.
    Type {
        /// Position in the block.
        index: usize,
        /// The type.
        tx_type: u8,
    },
    /// Encoded transaction `index` starts with a byte that is neither an
    /// EIP-2718 type (0x01-0x7f) nor an RLP list (0xc0-0xff).
    TypeByte {
        /// Position in the block.
        index: usize,
    },
    /// Encoded transaction `index` is not strict RLP of its type's shape.
    Encoding {
        /// Position in the block.
        index: usize,
        /// The failure.
        error: RlpError,
    },
}

/// Merkle-Patricia proof failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofError {
    /// The proof ends before the path is resolved.
    MissingNode {
        /// Index of the node that should follow.
        index: usize,
    },
    /// Proof node `index` does not hash to the reference that leads to it.
    NodeHash {
        /// Position in the proof.
        index: usize,
    },
    /// Proof node `index`, which hashes to the reference that leads to it,
    /// is not a valid trie node. Authenticated, so UNKNOWN_FORMAT.
    BadNode {
        /// Position in the proof, or the last hashed node for an embedded one.
        index: usize,
    },
    /// Nodes left over after the path is resolved.
    ExtraNodes,
    /// The proven account does not match the claimed field.
    Account {
        /// The field.
        field: &'static str,
    },
    /// The proven storage value of `slot` differs from the claim.
    Storage {
        /// The slot.
        slot: Hash32,
    },
    /// A value the trie authenticates that is not the canonical encoding of
    /// what it holds (an account or a storage word). UNKNOWN_FORMAT.
    Value,
    /// The block's schema names a state-proof format this crate does not
    /// verify (P27 §5 rule 7). UNKNOWN_FORMAT.
    Unsupported {
        /// The format.
        format: StateProofFormat,
    },
}

/// Data a source gave that cannot even be encoded, so no hash or root can
/// authenticate it. It is the source's fault, like a failed hash check, and
/// never UNKNOWN_FORMAT: a source's claims about shape are not evidence of a
/// new Ethereum format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unauthenticated {
    /// Header fields, as the source gave them, that fit no layout (an
    /// optional field missing between present ones): there are no bytes to
    /// hash.
    HeaderFields,
    /// Receipt `index` claims a type of 0x80 or above, which has no
    /// EIP-2718 encoding.
    ReceiptType {
        /// Position in the block.
        index: usize,
        /// The claimed type.
        tx_type: u8,
    },
    /// Encoded receipt `index` is empty; no trie holds an empty value.
    EmptyReceipt {
        /// Position in the block.
        index: usize,
    },
    /// Encoded transaction `index` is empty; no trie holds an empty value.
    EmptyTransaction {
        /// Position in the block.
        index: usize,
    },
}

/// P26 §4.2 cutoff failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutoffError {
    /// The later header's parent hash is not the earlier header's hash.
    NotLinked,
    /// The headers are not consecutive blocks.
    NotConsecutive,
    /// The later header is not stamped after the earlier one.
    TimestampsNotIncreasing,
    /// ts(b) is not before the boundary: b belongs to a later cycle.
    BlockNotBeforeBoundary {
        /// ts(b).
        timestamp: u64,
        /// t_N.
        boundary: u64,
    },
    /// ts(b + 1) is before the boundary: b is not the last block before it.
    NextBeforeBoundary {
        /// ts(b + 1).
        timestamp: u64,
        /// t_N.
        boundary: u64,
    },
    /// No consecutive pair of the segment straddles the boundary.
    NoWitness {
        /// t_N.
        boundary: u64,
    },
    /// b + 1 is not yet finalized, so a reorg could still insert a later
    /// block stamped before the boundary: no result yet.
    NotFinalized {
        /// Number of b + 1.
        next: u64,
        /// Number of the highest finalized block.
        finalized: u64,
    },
}

/// Every failure this crate reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// An authenticated header that does not fit its schema (UNKNOWN_FORMAT).
    Format(FormatError),
    /// An authenticated header that no registry entry covers, or that is
    /// stamped at or after the fork horizon (UNKNOWN_FORMAT).
    Schema(SchemaError),
    /// keccak256 of the header bytes is not the authenticated hash.
    HeaderHash {
        /// The authenticated hash.
        expected: Hash32,
        /// keccak256 of the bytes received or rebuilt.
        actual: Hash32,
    },
    /// Data from a source that cannot be encoded, so cannot be authenticated.
    Unauthenticated(Unauthenticated),
    /// The header chain does not link to its anchor.
    Chain(ChainError),
    /// The rebuilt receipt trie root differs from the header's.
    ReceiptsRoot {
        /// Block number.
        number: u64,
        /// The header's `receiptsRoot`.
        expected: Hash32,
        /// The root rebuilt from the receipts.
        actual: Hash32,
    },
    /// Receipts that match `receiptsRoot` but do not fit the block's schema:
    /// an unknown type, outcome or encoding (UNKNOWN_FORMAT, P27 §6.1).
    Receipt(ReceiptError),
    /// The rebuilt transaction trie root differs from the header's.
    TransactionsRoot {
        /// Block number.
        number: u64,
        /// The header's `transactionsRoot`.
        expected: Hash32,
        /// The root rebuilt from the transactions.
        actual: Hash32,
    },
    /// Transactions that match `transactionsRoot` but do not fit the block's
    /// schema: an unknown type or encoding (UNKNOWN_FORMAT).
    Transaction(TransactionError),
    /// A block whose authenticated transaction and receipt lists differ in
    /// length (UNKNOWN_FORMAT: both roots matched).
    CountMismatch {
        /// Block number.
        number: u64,
        /// Transactions.
        transactions: usize,
        /// Receipts.
        receipts: usize,
    },
    /// Receipts that match `receiptsRoot` but whose logs' bloom differs from
    /// the header's: both are authenticated, so this is a schema error
    /// (P27 §4.5 rule 5, UNKNOWN_FORMAT).
    BloomMismatch {
        /// Block number.
        number: u64,
    },
    /// The block's bloom does not prove absence, so its receipts are needed.
    ReceiptsRequired {
        /// Block number.
        number: u64,
    },
    /// Receipts for a block whose bloom proves absence. Each block has
    /// exactly one form of evidence, the bloom there and its receipts
    /// elsewhere, so that both programs accept the same inputs and a day has
    /// one input (P53 §4.6).
    ReceiptsWhereBloomProvesAbsence {
        /// Block number.
        number: u64,
    },
    /// The block holds logs of the address set, so its transactions are
    /// needed to authenticate their transaction hashes (P26 §3.2).
    TransactionsRequired {
        /// Block number.
        number: u64,
    },
    /// Verified data of one block presented with another block's.
    BlockMismatch {
        /// The block the receipts belong to.
        expected: Hash32,
        /// The block the other data belongs to.
        actual: Hash32,
    },
    /// An EIP-1186 proof does not verify. [`ProofError::BadNode`],
    /// [`ProofError::Value`] and [`ProofError::Unsupported`] are
    /// UNKNOWN_FORMAT; the rest are source faults.
    Proof(ProofError),
    /// The cutoff witness does not hold.
    Cutoff(CutoffError),
}

impl Error {
    /// Whether this is P27's UNKNOWN_FORMAT: data authenticated by a hash or
    /// a root, or a schema the crate cannot verify, that does not fit the
    /// registry. It starts a schema pause. Every other error means the data
    /// or its source is wrong, or more data is needed.
    pub fn is_unknown_format(&self) -> bool {
        matches!(
            self,
            Error::Format(_)
                | Error::Schema(_)
                | Error::Receipt(_)
                | Error::Transaction(_)
                | Error::CountMismatch { .. }
                | Error::BloomMismatch { .. }
                | Error::Proof(ProofError::BadNode { .. } | ProofError::Value | ProofError::Unsupported { .. })
        )
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

// Only conversions that cannot misclassify are `From`. Format, schema,
// receipt, transaction and proof errors become `Error` inside the crate,
// after the check that authenticates their data.

impl From<ChainError> for Error {
    fn from(e: ChainError) -> Error {
        Error::Chain(e)
    }
}

impl From<CutoffError> for Error {
    fn from(e: CutoffError) -> Error {
        Error::Cutoff(e)
    }
}

impl From<Unauthenticated> for Error {
    fn from(e: Unauthenticated) -> Error {
        Error::Unauthenticated(e)
    }
}

/// UNKNOWN_FORMAT for a header that has been authenticated.
pub(crate) fn authenticated_header(e: HeaderError) -> Error {
    match e {
        HeaderError::Format(f) => Error::Format(f),
        HeaderError::Schema(s) => Error::Schema(s),
    }
}
