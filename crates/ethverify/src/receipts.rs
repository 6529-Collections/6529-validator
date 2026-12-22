//! Receipt completeness (P52 §3.3 step 2, P27 §4.1): the trie rebuilt from
//! a block's complete, ordered receipt list must have the header's
//! receiptsRoot. The trie binds the whole list, so a missing, extra,
//! reordered or altered receipt or log changes the root.
//!
//! A receipt does not carry its transaction's hash, which TDH v1.4 needs
//! (P26 §3.4). Logs found in the receipts therefore become
//! [`VerifiedLog`]s only together with the block's transactions, checked
//! against the header's transactionsRoot ([`VerifiedReceipts::into_logs`]).

use crate::bloom::bloom_of_logs;
use crate::schema::{BloomRule, Schema};
use crate::transactions::verify_against;
use crate::{Error, Header};
use alloy_consensus::{Eip658Value, ReceiptEnvelope};
use alloy_eips::eip2718::{Encodable2718, Typed2718};
use alloy_primitives::{address, Address, Bytes, B256};

/// The sender of Glamsterdam's ETH-transfer logs (EIP-7708). P27 §4.1:
/// the address set never lists it.
pub const SYSTEM_ADDRESS: Address = address!("0xfffffffffffffffffffffffffffffffffffffffe");

/// A log taken from receipts that matched their header's receiptsRoot, with
/// the hash of its transaction taken from transactions that matched the
/// header's transactionsRoot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLog {
    /// The block's number.
    pub block_number: u64,
    /// The block's hash.
    pub block_hash: B256,
    /// The transaction's index in the block.
    pub tx_index: u64,
    /// The transaction's hash: keccak256 of its EIP-2718 encoding, bound by
    /// the transactionsRoot (P26 §3.2, §3.4).
    pub tx_hash: B256,
    /// The log's block-wide index, counted over every log of every receipt
    /// in order (P27 §4.1: never computed from a pre-fork assumption).
    pub log_index: u64,
    /// The emitting contract.
    pub address: Address,
    /// The log's topics, at most four.
    pub topics: Vec<B256>,
    /// The log's data.
    pub data: Bytes,
}

/// A log of the address set, before its transaction hash is known.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReceiptLog {
    tx_index: usize,
    log_index: u64,
    address: Address,
    topics: Vec<B256>,
    data: Bytes,
}

/// A block's receipts, verified against its header, and the logs of an
/// address set found in them. The logs are released only with their
/// transaction hashes ([`VerifiedReceipts::into_logs`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReceipts {
    number: u64,
    block_hash: B256,
    schema: Schema,
    transactions_root: B256,
    receipt_types: Vec<u8>,
    logs: Vec<ReceiptLog>,
}

impl VerifiedReceipts {
    /// The block's number.
    #[must_use]
    pub fn block_number(&self) -> u64 {
        self.number
    }

    /// The block's hash.
    #[must_use]
    pub fn block_hash(&self) -> B256 {
        self.block_hash
    }

    /// The number of receipts, one per transaction.
    #[must_use]
    pub fn receipt_count(&self) -> usize {
        self.receipt_types.len()
    }

    /// The number of logs of the address set in the block.
    #[must_use]
    pub fn matched_logs(&self) -> usize {
        self.logs.len()
    }

    /// Whether the block holds a log of the address set, so that its
    /// transactions must be fetched and verified to release the logs.
    #[must_use]
    pub fn needs_transactions(&self) -> bool {
        !self.logs.is_empty()
    }

    /// Releases the logs of the address set, in log-index order, each with
    /// its transaction's hash.
    ///
    /// `transactions` is the block's complete list of EIP-2718 encodings
    /// (for example from [`crate::json::transactions_from_json`]). It is
    /// required when [`Self::needs_transactions`] holds, and checked when
    /// given: its trie root must be the header's transactionsRoot
    /// ([`crate::verify_transactions`]), and, both lists being
    /// authenticated by then, it must have one transaction per receipt, of
    /// the receipt's type.
    ///
    /// # Errors
    ///
    /// [`Error::TransactionsRequired`] if logs matched and `transactions`
    /// is `None`; [`Error::TransactionsRootMismatch`] (the source's fault);
    /// [`Error::UnknownFormat`] if the authenticated transactions do not
    /// pair with the authenticated receipts or a type is not the fork's.
    pub fn into_logs(self, transactions: Option<&[Bytes]>) -> Result<Vec<VerifiedLog>, Error> {
        let number = self.number;
        let Some(transactions) = transactions else {
            return if self.logs.is_empty() { Ok(Vec::new()) } else { Err(Error::TransactionsRequired { number }) };
        };
        let txs = verify_against(number, self.schema, self.transactions_root, transactions)?;
        if txs.len() != self.receipt_types.len() {
            return Err(Error::unknown(format!(
                "block {number}: {} transactions but {} receipts",
                txs.len(),
                self.receipt_types.len()
            )));
        }
        for (i, (tx, &receipt_type)) in txs.iter().zip(&self.receipt_types).enumerate() {
            if tx.tx_type != receipt_type {
                return Err(Error::unknown(format!(
                    "block {number}: transaction {i} has type {} but its receipt type {receipt_type}",
                    tx.tx_type
                )));
            }
        }
        Ok(self
            .logs
            .into_iter()
            .map(|l| VerifiedLog {
                block_number: number,
                block_hash: self.block_hash,
                tx_index: l.tx_index as u64,
                tx_hash: txs[l.tx_index].hash,
                log_index: l.log_index,
                address: l.address,
                topics: l.topics,
                data: l.data,
            })
            .collect())
    }
}

/// The ordered trie root of receipts, each under its EIP-2718 encoding:
/// the type byte, if any, then the RLP of status, cumulative gas, bloom and logs.
#[must_use]
pub fn receipts_root(receipts: &[ReceiptEnvelope]) -> B256 {
    alloy_trie::root::ordered_trie_root_with_encoder(receipts, |r, buf| r.encode_2718(buf))
}

/// Verifies a block's complete receipt list against its header, and finds
/// every log whose address is in `addresses`, in log-index order.
///
/// The header must be authenticated separately, by [`crate::verify_chain`]
/// to an anchor; this function checks the receipts against it. Checks, in
/// order:
/// 1. the rebuilt receipts root equals the header's: until it does, the
///    receipts are only a source's claim, and any fault is that source's;
/// 2. each receipt's type is one the header's fork allows, and it carries
///    an EIP-658 status;
/// 3. where the fork defines blooms, each receipt's bloom is the bloom of
///    its logs, and the bloom of all logs is the header's (P27 §4.5 rule 5).
///
/// Checks 2 and 3 run on receipts the root has authenticated, so a failure
/// there is a schema error (UNKNOWN_FORMAT), not a source fault.
///
/// The logs found are released, with their transaction hashes, by
/// [`VerifiedReceipts::into_logs`].
///
/// # Errors
///
/// [`Error::InvalidInput`] if `addresses` lists [`SYSTEM_ADDRESS`];
/// otherwise the first failed check above.
pub fn verify_receipts(
    header: &Header,
    receipts: &[ReceiptEnvelope],
    addresses: &[Address],
) -> Result<VerifiedReceipts, Error> {
    if addresses.contains(&SYSTEM_ADDRESS) {
        return Err(Error::InvalidInput("the address set lists the EIP-7708 system address".into()));
    }
    let number = header.number();
    let schema = header.schema();

    let computed = receipts_root(receipts);
    if computed != header.receipts_root() {
        return Err(Error::ReceiptsRootMismatch { number, header: header.receipts_root(), computed });
    }

    for (i, r) in receipts.iter().enumerate() {
        if !schema.allows_receipt_type(r.ty()) {
            return Err(Error::unknown(format!("block {number} receipt {i}: type {} is not in {schema}", r.ty())));
        }
        let status = r.as_receipt().map(|r| r.status);
        if !matches!(status, Some(Eip658Value::Eip658(_))) {
            return Err(Error::unknown(format!("block {number} receipt {i}: no EIP-658 status")));
        }
    }

    if schema.bloom() == BloomRule::Defined {
        for (i, r) in receipts.iter().enumerate() {
            if bloom_of_logs(r.logs()) != *r.logs_bloom() {
                return Err(Error::ReceiptBloomMismatch { number, tx_index: i as u64 });
            }
        }
        if bloom_of_logs(receipts.iter().flat_map(|r| r.logs())) != *header.logs_bloom() {
            return Err(Error::HeaderBloomMismatch { number });
        }
    }

    let mut logs = Vec::new();
    let mut log_index = 0u64;
    for (tx_index, r) in receipts.iter().enumerate() {
        for log in r.logs() {
            if addresses.contains(&log.address) {
                logs.push(ReceiptLog {
                    tx_index,
                    log_index,
                    address: log.address,
                    topics: log.topics().to_vec(),
                    data: log.data.data.clone(),
                });
            }
            log_index += 1;
        }
    }
    Ok(VerifiedReceipts {
        number,
        block_hash: header.hash(),
        schema,
        transactions_root: header.transactions_root(),
        receipt_types: receipts.iter().map(Typed2718::ty).collect(),
        logs,
    })
}
