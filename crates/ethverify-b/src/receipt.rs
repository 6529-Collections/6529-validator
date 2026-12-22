//! Receipts: the consensus encoding the receipt trie holds, the trie root
//! check against a header's `receiptsRoot`, and the logs of an address set
//! with their positions and authenticated transaction hashes.
//!
//! A receipt is `[outcome, cumulativeGasUsed, logsBloom, logs]`, a log is
//! `[address, topics, data]`. The outcome is a 32-byte state root before
//! Byzantium and a status after it (EIP-658). Under EIP-2718 the trie value
//! of a typed receipt is its type byte followed by that RLP list; a legacy
//! receipt is the list alone. Types 1-4 are EIP-2930, EIP-1559, EIP-4844 and
//! EIP-7702. Each receipt's bloom is recomputed from its logs, since sources
//! may omit it (P27 §2.5), and encoded empty where a fork removes blooms.
//!
//! The trie root binds the whole ordered list (key rlp(i)), so a missing,
//! extra, reordered or altered receipt or log fails the check. The root is
//! checked first, on the receipts as the source gave them (any EIP-2718
//! type, either outcome kind) or on their raw encodings; only then are they
//! checked against the schema. So an unknown type, outcome or encoding is
//! UNKNOWN_FORMAT exactly when Ethereum's own root vouches for it (P27 §6.1,
//! P52 §3.3 point 5), and a source that lies about one is a source fault.

use std::borrow::Cow;

use crate::bloom::{bloom_proves_absence, check_bloom_consistent, logs_bloom};
use crate::error::{Error, ReceiptError, Unauthenticated};
use crate::fork::{BloomRule, ReceiptOutcome, Schema};
use crate::header::VerifiedHeader;
use crate::rlp::{self, ListBuilder, RlpError};
use crate::transaction::{verify_transactions, Transaction, VerifiedTransactions};
use crate::trie::ordered_trie_root;
use crate::types::{Address, Bloom, Hash32};

/// One log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    /// The emitting contract.
    pub address: Address,
    /// Topics, at most four.
    pub topics: Vec<Hash32>,
    /// Unindexed data.
    pub data: Vec<u8>,
}

/// A receipt's first field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The state root after the transaction (before Byzantium).
    PostState(Hash32),
    /// Whether the transaction succeeded (Byzantium on).
    Status(bool),
}

/// A transaction receipt, as consensus defines it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// The transaction type: 0 for legacy, 1-4 for EIP-2718 types.
    pub tx_type: u8,
    /// State root or status.
    pub outcome: Outcome,
    /// Gas used in the block up to and including this transaction.
    pub cumulative_gas_used: u64,
    /// The logs, in emission order.
    pub logs: Vec<Log>,
}

/// A log of a verified block with its position and its transaction's hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PositionedLog {
    /// Block number.
    pub block_number: u64,
    /// Block hash.
    pub block_hash: Hash32,
    /// Index of the transaction in the block.
    pub tx_index: u32,
    /// The transaction's hash, authenticated by `transactionsRoot`.
    pub tx_hash: Hash32,
    /// Index of the log in the block, counted across all its receipts.
    pub log_index: u32,
    /// The emitting contract.
    pub address: Address,
    /// Topics.
    pub topics: Vec<Hash32>,
    /// Data.
    pub data: Vec<u8>,
}

fn encode_logs(logs: &[Log]) -> Vec<u8> {
    let mut list = ListBuilder::new();
    for log in logs {
        let mut topics = ListBuilder::new();
        for t in &log.topics {
            topics.bytes(t);
        }
        list.raw(&ListBuilder::new().bytes(&log.address).raw(&topics.finish()).bytes(&log.data).finish());
    }
    list.finish()
}

impl Receipt {
    /// The bloom of this receipt's logs.
    pub fn bloom(&self) -> Bloom {
        logs_bloom(&self.logs)
    }

    /// The trie value of the receipt as given, under a bloom rule: any
    /// EIP-2718 type and either outcome kind. `None` for a type of 0x80 or
    /// above, which has no encoding.
    fn encode_as_given(&self, bloom: BloomRule) -> Option<Vec<u8>> {
        if self.tx_type >= 0x80 {
            return None;
        }
        let mut l = ListBuilder::new();
        match self.outcome {
            Outcome::PostState(root) => l.bytes(&root),
            Outcome::Status(true) => l.bytes(&[1]),
            Outcome::Status(false) => l.bytes(&[]),
        };
        l.u64(self.cumulative_gas_used);
        match bloom {
            BloomRule::Defined => l.bytes(&self.bloom()),
            BloomRule::Removed => l.bytes(&[]),
        };
        l.raw(&encode_logs(&self.logs));
        let body = l.finish();
        if self.tx_type == 0 {
            return Some(body);
        }
        let mut out = Vec::with_capacity(body.len() + 1);
        out.push(self.tx_type);
        out.extend_from_slice(&body);
        Some(out)
    }

    /// Whether the receipt fits `schema`: a type it defines and its outcome
    /// kind.
    fn check(&self, schema: &Schema, index: usize) -> Result<(), ReceiptError> {
        if !schema.allows_tx_type(self.tx_type) {
            return Err(ReceiptError::Type { index, tx_type: self.tx_type });
        }
        match (self.outcome, schema.receipt_outcome) {
            (Outcome::PostState(_), ReceiptOutcome::PostState) | (Outcome::Status(_), ReceiptOutcome::Status) => Ok(()),
            _ => Err(ReceiptError::Outcome { index }),
        }
    }

    /// The value the receipt trie holds for this receipt under `schema`,
    /// which must define its type and outcome kind.
    pub fn encode(&self, schema: &Schema) -> Result<Vec<u8>, ReceiptError> {
        self.check(schema, 0)?;
        Ok(self.encode_as_given(schema.bloom).expect("an allowed type is below 0x80"))
    }

    /// Decodes a trie value strictly under `schema`. The bloom inside must be
    /// the bloom of the logs (or empty where the fork removes it).
    pub fn decode(bytes: &[u8], schema: &Schema) -> Result<Receipt, ReceiptError> {
        decode_at(bytes, schema, 0)
    }
}

fn decode_at(bytes: &[u8], schema: &Schema, index: usize) -> Result<Receipt, ReceiptError> {
    let enc = |error| ReceiptError::Encoding { index, error };
    let first = *bytes.first().ok_or(enc(RlpError::Empty))?;
    let (tx_type, body) = match first {
        0xc0..=0xff => (0, bytes),
        0x01..=0x7f => (first, &bytes[1..]),
        _ => return Err(ReceiptError::TypeByte { index }),
    };
    if !schema.allows_tx_type(tx_type) {
        return Err(ReceiptError::Type { index, tx_type });
    }
    let item = rlp::decode(body).map_err(enc)?;
    let fields = item.list_of(4).map_err(enc)?;
    let outcome = match schema.receipt_outcome {
        ReceiptOutcome::PostState => Outcome::PostState(fields[0].fixed().map_err(enc)?),
        ReceiptOutcome::Status => match fields[0].bytes().map_err(enc)? {
            [] => Outcome::Status(false),
            [1] => Outcome::Status(true),
            _ => return Err(enc(RlpError::NonCanonicalInteger)),
        },
    };
    let cumulative_gas_used = fields[1].u64().map_err(enc)?;
    let bloom = fields[2].bytes().map_err(enc)?;
    let mut logs = Vec::new();
    for log in fields[3].list().map_err(enc)? {
        let parts = log.list_of(3).map_err(enc)?;
        let topics = parts[1].list().map_err(enc)?.iter().map(|t| t.fixed()).collect::<Result<_, _>>();
        logs.push(Log {
            address: parts[0].fixed().map_err(enc)?,
            topics: topics.map_err(enc)?,
            data: parts[2].bytes().map_err(enc)?.to_vec(),
        });
    }
    let receipt = Receipt { tx_type, outcome, cumulative_gas_used, logs };
    let bloom_ok = match schema.bloom {
        BloomRule::Defined => bloom == receipt.bloom().as_slice(),
        BloomRule::Removed => bloom.is_empty(),
    };
    if !bloom_ok {
        return Err(ReceiptError::Bloom { index });
    }
    Ok(receipt)
}

fn encode_all(receipts: &[Receipt], bloom: BloomRule) -> Result<Vec<Vec<u8>>, Error> {
    receipts
        .iter()
        .enumerate()
        .map(|(index, r)| {
            r.encode_as_given(bloom)
                .ok_or(Error::Unauthenticated(Unauthenticated::ReceiptType { index, tx_type: r.tx_type }))
        })
        .collect()
}

/// The receipt trie root of a block's complete receipt list, as given, with
/// blooms under `schema`'s rule.
pub fn receipts_root(receipts: &[Receipt], schema: &Schema) -> Result<Hash32, Error> {
    let values = encode_all(receipts, schema.bloom)?;
    // Every encoded receipt is a non-empty RLP list, so the build cannot fail.
    Ok(ordered_trie_root(&values).expect("receipt values are non-empty"))
}

/// A block's receipt list that matched its verified header's `receiptsRoot`
/// and fits the block's schema. Only [`verify_receipts`] and
/// [`verify_receipt_encodings`] make one.
#[derive(Debug, Clone)]
pub struct VerifiedReceipts<'a> {
    header: &'a VerifiedHeader,
    receipts: Cow<'a, [Receipt]>,
}

fn check_root(header: &VerifiedHeader, actual: Hash32) -> Result<(), Error> {
    let expected = header.header().receipts_root;
    if actual != expected {
        return Err(Error::ReceiptsRoot { number: header.number(), expected, actual });
    }
    Ok(())
}

/// Checks a block's complete receipt list, as a source gave it: the
/// rebuilt trie root must equal the verified header's `receiptsRoot` (else
/// [`Error::ReceiptsRoot`], a source fault). Then, with the receipts
/// authenticated, each must have a type and outcome kind its schema
/// defines, and (P27 §4.5 rule 5) the bloom of all logs must equal the
/// header's under a DEFINED rule; a failure there is UNKNOWN_FORMAT.
pub fn verify_receipts<'a>(header: &'a VerifiedHeader, receipts: &'a [Receipt]) -> Result<VerifiedReceipts<'a>, Error> {
    let values = encode_all(receipts, header.schema().bloom)?;
    check_root(header, ordered_trie_root(&values).expect("receipt values are non-empty"))?;
    for (i, r) in receipts.iter().enumerate() {
        r.check(header.schema(), i).map_err(Error::Receipt)?;
    }
    check_bloom_consistent(header, receipts)?;
    Ok(VerifiedReceipts { header, receipts: Cow::Borrowed(receipts) })
}

/// Checks a block's complete receipt list given as trie values (the
/// consensus encodings, as eth/69 or a block's receipt store holds them):
/// the trie root over the bytes first, then strict decoding of each under
/// the block's schema, which with the root matched is UNKNOWN_FORMAT on
/// failure, then the bloom cross-check.
pub fn verify_receipt_encodings<'a, T: AsRef<[u8]>>(
    header: &'a VerifiedHeader,
    encoded: &[T],
) -> Result<VerifiedReceipts<'a>, Error> {
    if let Some(index) = encoded.iter().position(|e| e.as_ref().is_empty()) {
        return Err(Unauthenticated::EmptyReceipt { index }.into());
    }
    check_root(header, ordered_trie_root(encoded).expect("checked non-empty"))?;
    let receipts = encoded
        .iter()
        .enumerate()
        .map(|(i, e)| decode_at(e.as_ref(), header.schema(), i))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::Receipt)?;
    check_bloom_consistent(header, &receipts)?;
    Ok(VerifiedReceipts { header, receipts: Cow::Owned(receipts) })
}

impl<'a> VerifiedReceipts<'a> {
    /// The verified receipts.
    pub fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }

    /// The header they belong to.
    pub fn header(&self) -> &'a VerifiedHeader {
        self.header
    }

    /// Whether the block holds a log emitted by an address in `addresses`,
    /// so that its transactions are needed (P26 §3.2).
    pub fn has_logs_of(&self, addresses: &[Address]) -> bool {
        self.receipts.iter().flat_map(|r| r.logs.iter()).any(|l| addresses.contains(&l.address))
    }

    /// Every log emitted by an address in `addresses`, in block order, with
    /// its transaction index and hash and its block-wide log index. The
    /// block's verified transactions are required when there is at least one
    /// such log ([`Error::TransactionsRequired`]); when given, they must be
    /// this block's and as many as its receipts.
    pub fn logs_of(
        &self,
        addresses: &[Address],
        transactions: Option<&VerifiedTransactions>,
    ) -> Result<Vec<PositionedLog>, Error> {
        self.select(|log| addresses.contains(&log.address), transactions)
    }

    /// Every log of the block, with positions and transaction hashes.
    pub fn all_logs(&self, transactions: &VerifiedTransactions) -> Result<Vec<PositionedLog>, Error> {
        self.select(|_| true, Some(transactions))
    }

    fn select(
        &self,
        keep: impl Fn(&Log) -> bool,
        transactions: Option<&VerifiedTransactions>,
    ) -> Result<Vec<PositionedLog>, Error> {
        let number = self.header.number();
        if let Some(t) = transactions {
            if t.block_hash() != self.header.hash() {
                return Err(Error::BlockMismatch { expected: *self.header.hash(), actual: *t.block_hash() });
            }
            if t.len() != self.receipts.len() {
                return Err(Error::CountMismatch { number, transactions: t.len(), receipts: self.receipts.len() });
            }
        }
        let mut out = Vec::new();
        let mut log_index: u32 = 0;
        for (i, receipt) in self.receipts.iter().enumerate() {
            let tx_index = u32::try_from(i).map_err(|_| Error::Receipt(ReceiptError::TooMany))?;
            for log in &receipt.logs {
                if keep(log) {
                    let t = transactions.ok_or(Error::TransactionsRequired { number })?;
                    out.push(PositionedLog {
                        block_number: number,
                        block_hash: *self.header.hash(),
                        tx_index,
                        tx_hash: t.hashes()[i],
                        log_index,
                        address: log.address,
                        topics: log.topics.clone(),
                        data: log.data.clone(),
                    });
                }
                log_index = log_index.checked_add(1).ok_or(Error::Receipt(ReceiptError::TooMany))?;
            }
        }
        Ok(out)
    }
}

/// What one block contributes to an address set's logs (P27 §4.1's loop).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockLogs {
    /// The header's bloom proves the block holds none of the addresses' logs.
    AbsentByBloom,
    /// The receipts were verified; these are the addresses' logs (possibly
    /// none), each with its authenticated transaction hash.
    Verified(Vec<PositionedLog>),
}

/// One block of P27 §4.1's `verify_cycle` loop for a verified header.
///
/// Each block has exactly one form of evidence (P53 §4.6): the header's
/// bloom where it proves absence ([`bloom_proves_absence`]: a fork that
/// defines blooms, 256 bytes, not all zero, matching no address of the set),
/// and its receipts for every other block. So receipts given for a block
/// whose bloom proves absence are refused
/// ([`Error::ReceiptsWhereBloomProvesAbsence`]), and a block without them
/// whose bloom does not prove absence needs them ([`Error::ReceiptsRequired`]).
/// Receipts are verified against `receiptsRoot` and the bloom. If the block
/// holds a log of the address set, its complete transaction list is required
/// too: it is verified against `transactionsRoot` and gives each log its
/// transaction hash (P26 §3.2). Transactions given for a block without such
/// logs are verified all the same.
pub fn block_logs(
    header: &VerifiedHeader,
    receipts: Option<&[Receipt]>,
    transactions: Option<&[Transaction]>,
    addresses: &[Address],
) -> Result<BlockLogs, Error> {
    let absent = bloom_proves_absence(header, addresses);
    let Some(receipts) = receipts else {
        if absent {
            return Ok(BlockLogs::AbsentByBloom);
        }
        return Err(Error::ReceiptsRequired { number: header.number() });
    };
    if absent {
        return Err(Error::ReceiptsWhereBloomProvesAbsence { number: header.number() });
    }
    let verified = verify_receipts(header, receipts)?;
    let txs = transactions.map(|t| verify_transactions(header, t)).transpose()?;
    Ok(BlockLogs::Verified(verified.logs_of(addresses, txs.as_ref())?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fork::Registry;

    fn sample() -> Receipt {
        Receipt {
            tx_type: 2,
            outcome: Outcome::Status(true),
            cumulative_gas_used: 51_234,
            logs: vec![
                Log { address: [0x11; 20], topics: vec![[0x22; 32], [0x33; 32]], data: vec![1, 2, 3] },
                Log { address: [0x44; 20], topics: vec![], data: vec![] },
            ],
        }
    }

    #[test]
    fn typed_round_trip() {
        let r = Registry::mainnet();
        let schema = *r.select(26_000_000, 1_790_000_000).unwrap();
        for ty in 0..=4 {
            for ok in [true, false] {
                let mut receipt = sample();
                receipt.tx_type = ty;
                receipt.outcome = Outcome::Status(ok);
                let enc = receipt.encode(&schema).unwrap();
                assert_eq!(enc[0] == ty, ty != 0);
                assert_eq!(Receipt::decode(&enc, &schema).unwrap(), receipt);
            }
        }
        let mut bad = sample();
        bad.tx_type = 5;
        assert_eq!(bad.encode(&schema), Err(ReceiptError::Type { index: 0, tx_type: 5 }));
        bad.tx_type = 0;
        bad.outcome = Outcome::PostState([0; 32]);
        assert_eq!(bad.encode(&schema), Err(ReceiptError::Outcome { index: 0 }));
    }

    #[test]
    fn pre_byzantium_and_berlin_rules() {
        let r = Registry::mainnet();
        let frontier = *r.select(1_000_000, 0).unwrap();
        let receipt =
            Receipt { tx_type: 0, outcome: Outcome::PostState([7; 32]), cumulative_gas_used: 21_000, logs: vec![] };
        let enc = receipt.encode(&frontier).unwrap();
        assert_eq!(Receipt::decode(&enc, &frontier).unwrap(), receipt);
        let berlin = *r.select(12_244_000, 0).unwrap();
        let mut typed = sample();
        typed.tx_type = 1;
        assert!(typed.encode(&berlin).is_ok());
        typed.tx_type = 2;
        assert!(typed.encode(&berlin).is_err());
    }

    #[test]
    fn decode_is_strict() {
        let r = Registry::mainnet();
        let schema = *r.select(26_000_000, 1_790_000_000).unwrap();
        let enc = sample().encode(&schema).unwrap();
        // Unknown type byte, type 0 written as a prefix, trailing byte.
        let mut t = enc.clone();
        t[0] = 0x05;
        assert_eq!(Receipt::decode(&t, &schema), Err(ReceiptError::Type { index: 0, tx_type: 5 }));
        let mut t = enc.clone();
        t[0] = 0x00;
        assert_eq!(Receipt::decode(&t, &schema), Err(ReceiptError::TypeByte { index: 0 }));
        let mut t = enc.clone();
        t.push(0);
        assert!(Receipt::decode(&t, &schema).is_err());
        // A bloom that is not the logs' bloom.
        let mut receipt = sample();
        let body = {
            let mut l = ListBuilder::new();
            l.bytes(&[1]).u64(receipt.cumulative_gas_used).bytes(&[0u8; 256]).raw(&encode_logs(&receipt.logs));
            l.finish()
        };
        let mut t = vec![2u8];
        t.extend(body);
        assert_eq!(Receipt::decode(&t, &schema), Err(ReceiptError::Bloom { index: 0 }));
        // A status written as 0x00 rather than the empty string.
        receipt.outcome = Outcome::Status(false);
        let mut l = ListBuilder::new();
        l.bytes(&[0]).u64(receipt.cumulative_gas_used).bytes(&receipt.bloom()).raw(&encode_logs(&receipt.logs));
        let mut t = vec![2u8];
        t.extend(l.finish());
        assert!(Receipt::decode(&t, &schema).is_err());
    }

    #[test]
    fn as_given_encoding_is_schema_free() {
        // The root is taken of what the source said; the schema is applied
        // only after the root matches.
        let mut r = sample();
        r.tx_type = 5;
        let enc = r.encode_as_given(BloomRule::Defined).unwrap();
        assert_eq!(enc[0], 5);
        r.tx_type = 0x80;
        assert_eq!(r.encode_as_given(BloomRule::Defined), None);
        let schema = *Registry::mainnet().select(26_000_000, 1_790_000_000).unwrap();
        assert_eq!(
            receipts_root(&[sample(), r.clone()], &schema),
            Err(Error::Unauthenticated(Unauthenticated::ReceiptType { index: 1, tx_type: 0x80 }))
        );
    }

    #[test]
    fn empty_block_root() {
        let r = Registry::mainnet();
        let schema = *r.select(26_000_000, 1_790_000_000).unwrap();
        assert_eq!(receipts_root(&[], &schema).unwrap(), crate::keccak::EMPTY_TRIE_ROOT);
    }
}
