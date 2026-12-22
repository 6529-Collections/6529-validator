//! Transactions: the canonical encodings the transaction trie holds, the
//! trie root check against a header's `transactionsRoot`, and the
//! transaction hashes that the check authenticates.
//!
//! TDH-v1 needs each transfer's transaction hash, because the FirstGM burn
//! transaction is not credited to ZERO (P26 §3.2, §3.4, §7.1). A receipt does
//! not commit to its transaction's hash, so a log's `transactionHash` from a
//! source is not evidence. For every block holding a log of the address set,
//! the block's complete transaction list rebuilds the transaction trie (key
//! rlp(i), as the receipt trie), its root must equal the verified header's
//! `transactionsRoot`, and each hash is keccak256 of the transaction's
//! canonical encoding.
//!
//! Encodings (EIP-2718; the execution specifications' `encode_transaction`):
//!
//! | Type | Trie value |
//! | --- | --- |
//! | 0, legacy | `rlp([nonce, gasPrice, gas, to, value, data, v, r, s])` |
//! | 1, EIP-2930 | `0x01 \|\| rlp([chainId, nonce, gasPrice, gas, to, value, data, accessList, yParity, r, s])` |
//! | 2, EIP-1559 | `0x02 \|\| rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to, value, data, accessList, yParity, r, s])` |
//! | 3, EIP-4844 | `0x03 \|\| rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to, value, data, accessList, maxFeePerBlobGas, blobVersionedHashes, yParity, r, s])` |
//! | 4, EIP-7702 | `0x04 \|\| rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gas, to, value, data, accessList, authorizationList, yParity, r, s])` |
//!
//! `to` is empty for a contract creation (types 0-2 only); an access-list
//! entry is `[address, [storageKey, ...]]`; an authorization is `[chainId,
//! address, nonce, yParity, r, s]`. A blob transaction in a block carries no
//! blobs, commitments or proofs: those travel only in the network form.
//!
//! As with receipts, the root comes first. Transactions a source gives are
//! encoded as given; only once the root matches are they checked against the
//! schema, so an unknown type is UNKNOWN_FORMAT only when Ethereum's own
//! root vouches for it.

use crate::error::{Error, TransactionError, Unauthenticated};
use crate::header::VerifiedHeader;
use crate::keccak::keccak256;
use crate::rlp::{self, Item, ListBuilder, RlpError};
use crate::trie::ordered_trie_root;
use crate::types::{Address, Hash32, U256};

/// One entry of an EIP-2930 access list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessListItem {
    /// The account.
    pub address: Address,
    /// Its storage keys, in order.
    pub storage_keys: Vec<Hash32>,
}

/// One EIP-7702 authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    /// Chain id the authorization is valid on (0 for any).
    pub chain_id: U256,
    /// The delegate code's address.
    pub address: Address,
    /// The authority's nonce.
    pub nonce: u64,
    /// Signature parity.
    pub y_parity: u8,
    /// Signature r.
    pub r: U256,
    /// Signature s.
    pub s: U256,
}

/// Type 0: a legacy transaction, with or without EIP-155 replay protection
/// (which lives in `v`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyTx {
    /// Sender nonce.
    pub nonce: u64,
    /// Gas price in wei.
    pub gas_price: U256,
    /// Gas limit.
    pub gas_limit: u64,
    /// Recipient; `None` creates a contract.
    pub to: Option<Address>,
    /// Wei sent.
    pub value: U256,
    /// Call data or init code.
    pub data: Vec<u8>,
    /// Signature v: 27 or 28, or `chainId * 2 + 35` or `+ 36` (EIP-155).
    pub v: U256,
    /// Signature r.
    pub r: U256,
    /// Signature s.
    pub s: U256,
}

/// Type 1 (EIP-2930).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessListTx {
    /// Chain id.
    pub chain_id: u64,
    /// Sender nonce.
    pub nonce: u64,
    /// Gas price in wei.
    pub gas_price: U256,
    /// Gas limit.
    pub gas_limit: u64,
    /// Recipient; `None` creates a contract.
    pub to: Option<Address>,
    /// Wei sent.
    pub value: U256,
    /// Call data or init code.
    pub data: Vec<u8>,
    /// Access list.
    pub access_list: Vec<AccessListItem>,
    /// Signature parity.
    pub y_parity: U256,
    /// Signature r.
    pub r: U256,
    /// Signature s.
    pub s: U256,
}

/// Type 2 (EIP-1559).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicFeeTx {
    /// Chain id.
    pub chain_id: u64,
    /// Sender nonce.
    pub nonce: u64,
    /// Priority fee cap per gas.
    pub max_priority_fee_per_gas: U256,
    /// Fee cap per gas.
    pub max_fee_per_gas: U256,
    /// Gas limit.
    pub gas_limit: u64,
    /// Recipient; `None` creates a contract.
    pub to: Option<Address>,
    /// Wei sent.
    pub value: U256,
    /// Call data or init code.
    pub data: Vec<u8>,
    /// Access list.
    pub access_list: Vec<AccessListItem>,
    /// Signature parity.
    pub y_parity: U256,
    /// Signature r.
    pub r: U256,
    /// Signature s.
    pub s: U256,
}

/// Type 3 (EIP-4844), as a block holds it: no blobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobTx {
    /// Chain id.
    pub chain_id: u64,
    /// Sender nonce.
    pub nonce: u64,
    /// Priority fee cap per gas.
    pub max_priority_fee_per_gas: U256,
    /// Fee cap per gas.
    pub max_fee_per_gas: U256,
    /// Gas limit.
    pub gas_limit: u64,
    /// Recipient; a blob transaction cannot create a contract.
    pub to: Address,
    /// Wei sent.
    pub value: U256,
    /// Call data.
    pub data: Vec<u8>,
    /// Access list.
    pub access_list: Vec<AccessListItem>,
    /// Fee cap per blob gas.
    pub max_fee_per_blob_gas: U256,
    /// Versioned hashes of the blobs.
    pub blob_versioned_hashes: Vec<Hash32>,
    /// Signature parity.
    pub y_parity: U256,
    /// Signature r.
    pub r: U256,
    /// Signature s.
    pub s: U256,
}

/// Type 4 (EIP-7702).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetCodeTx {
    /// Chain id.
    pub chain_id: u64,
    /// Sender nonce.
    pub nonce: u64,
    /// Priority fee cap per gas.
    pub max_priority_fee_per_gas: U256,
    /// Fee cap per gas.
    pub max_fee_per_gas: U256,
    /// Gas limit.
    pub gas_limit: u64,
    /// Recipient; a set-code transaction cannot create a contract.
    pub to: Address,
    /// Wei sent.
    pub value: U256,
    /// Call data.
    pub data: Vec<u8>,
    /// Access list.
    pub access_list: Vec<AccessListItem>,
    /// Authorizations, in order.
    pub authorization_list: Vec<Authorization>,
    /// Signature parity.
    pub y_parity: U256,
    /// Signature r.
    pub r: U256,
    /// Signature s.
    pub s: U256,
}

/// A transaction of one of the EIP-2718 types 0-4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transaction {
    /// Type 0.
    Legacy(LegacyTx),
    /// Type 1.
    AccessList(AccessListTx),
    /// Type 2.
    DynamicFee(DynamicFeeTx),
    /// Type 3.
    Blob(BlobTx),
    /// Type 4.
    SetCode(SetCodeTx),
}

fn to_bytes(to: &Option<Address>) -> &[u8] {
    to.as_ref().map_or(&[], |a| a.as_slice())
}

fn encode_access_list(list: &[AccessListItem]) -> Vec<u8> {
    let mut outer = ListBuilder::new();
    for item in list {
        let mut keys = ListBuilder::new();
        for k in &item.storage_keys {
            keys.bytes(k);
        }
        outer.raw(&ListBuilder::new().bytes(&item.address).raw(&keys.finish()).finish());
    }
    outer.finish()
}

fn encode_authorizations(list: &[Authorization]) -> Vec<u8> {
    let mut outer = ListBuilder::new();
    for a in list {
        let mut l = ListBuilder::new();
        l.u256(&a.chain_id).bytes(&a.address).u64(a.nonce).u64(u64::from(a.y_parity)).u256(&a.r).u256(&a.s);
        outer.raw(&l.finish());
    }
    outer.finish()
}

fn typed(tx_type: u8, body: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 1);
    out.push(tx_type);
    out.extend_from_slice(&body);
    out
}

impl Transaction {
    /// The EIP-2718 type: 0 for legacy.
    pub fn tx_type(&self) -> u8 {
        match self {
            Transaction::Legacy(_) => 0,
            Transaction::AccessList(_) => 1,
            Transaction::DynamicFee(_) => 2,
            Transaction::Blob(_) => 3,
            Transaction::SetCode(_) => 4,
        }
    }

    /// The canonical encoding: the transaction trie's value, and the bytes
    /// the transaction hash is taken of.
    pub fn encode(&self) -> Vec<u8> {
        let mut l = ListBuilder::new();
        match self {
            Transaction::Legacy(t) => {
                l.u64(t.nonce)
                    .u256(&t.gas_price)
                    .u64(t.gas_limit)
                    .bytes(to_bytes(&t.to))
                    .u256(&t.value)
                    .bytes(&t.data)
                    .u256(&t.v)
                    .u256(&t.r)
                    .u256(&t.s);
                l.finish()
            }
            Transaction::AccessList(t) => {
                l.u64(t.chain_id)
                    .u64(t.nonce)
                    .u256(&t.gas_price)
                    .u64(t.gas_limit)
                    .bytes(to_bytes(&t.to))
                    .u256(&t.value)
                    .bytes(&t.data)
                    .raw(&encode_access_list(&t.access_list))
                    .u256(&t.y_parity)
                    .u256(&t.r)
                    .u256(&t.s);
                typed(1, l.finish())
            }
            Transaction::DynamicFee(t) => {
                l.u64(t.chain_id)
                    .u64(t.nonce)
                    .u256(&t.max_priority_fee_per_gas)
                    .u256(&t.max_fee_per_gas)
                    .u64(t.gas_limit)
                    .bytes(to_bytes(&t.to))
                    .u256(&t.value)
                    .bytes(&t.data)
                    .raw(&encode_access_list(&t.access_list))
                    .u256(&t.y_parity)
                    .u256(&t.r)
                    .u256(&t.s);
                typed(2, l.finish())
            }
            Transaction::Blob(t) => {
                let mut hashes = ListBuilder::new();
                for h in &t.blob_versioned_hashes {
                    hashes.bytes(h);
                }
                l.u64(t.chain_id)
                    .u64(t.nonce)
                    .u256(&t.max_priority_fee_per_gas)
                    .u256(&t.max_fee_per_gas)
                    .u64(t.gas_limit)
                    .bytes(&t.to)
                    .u256(&t.value)
                    .bytes(&t.data)
                    .raw(&encode_access_list(&t.access_list))
                    .u256(&t.max_fee_per_blob_gas)
                    .raw(&hashes.finish())
                    .u256(&t.y_parity)
                    .u256(&t.r)
                    .u256(&t.s);
                typed(3, l.finish())
            }
            Transaction::SetCode(t) => {
                l.u64(t.chain_id)
                    .u64(t.nonce)
                    .u256(&t.max_priority_fee_per_gas)
                    .u256(&t.max_fee_per_gas)
                    .u64(t.gas_limit)
                    .bytes(&t.to)
                    .u256(&t.value)
                    .bytes(&t.data)
                    .raw(&encode_access_list(&t.access_list))
                    .raw(&encode_authorizations(&t.authorization_list))
                    .u256(&t.y_parity)
                    .u256(&t.r)
                    .u256(&t.s);
                typed(4, l.finish())
            }
        }
    }

    /// The transaction hash: keccak256 of the canonical encoding.
    pub fn hash(&self) -> Hash32 {
        keccak256(&self.encode())
    }

    /// Decodes a canonical encoding strictly: a known type (0-4), exactly
    /// its field list, canonical integers, fixed widths, no trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Transaction, TransactionError> {
        decode_at(bytes, 0)
    }
}

/// Reads a transaction's fields in order.
struct Fields<'a, 'b> {
    items: &'b [Item<'a>],
    next: usize,
}

impl<'a> Fields<'a, '_> {
    fn item(&mut self) -> &Item<'a> {
        let item = &self.items[self.next];
        self.next += 1;
        item
    }

    fn u64(&mut self) -> Result<u64, RlpError> {
        self.item().u64()
    }

    fn u256(&mut self) -> Result<U256, RlpError> {
        self.item().u256()
    }

    fn data(&mut self) -> Result<Vec<u8>, RlpError> {
        Ok(self.item().bytes()?.to_vec())
    }

    fn address(&mut self) -> Result<Address, RlpError> {
        self.item().fixed()
    }

    /// Empty for a contract creation, else 20 bytes.
    fn to(&mut self) -> Result<Option<Address>, RlpError> {
        match self.item().bytes()? {
            [] => Ok(None),
            b => b.try_into().map(Some).map_err(|_| RlpError::WrongLength { expected: 20, actual: b.len() }),
        }
    }

    fn hashes(&mut self) -> Result<Vec<Hash32>, RlpError> {
        self.item().list()?.iter().map(Item::fixed).collect()
    }

    fn access_list(&mut self) -> Result<Vec<AccessListItem>, RlpError> {
        self.item()
            .list()?
            .iter()
            .map(|entry| {
                let parts = entry.list_of(2)?;
                Ok(AccessListItem {
                    address: parts[0].fixed()?,
                    storage_keys: parts[1].list()?.iter().map(Item::fixed).collect::<Result<_, _>>()?,
                })
            })
            .collect()
    }

    fn authorizations(&mut self) -> Result<Vec<Authorization>, RlpError> {
        self.item()
            .list()?
            .iter()
            .map(|entry| {
                let p = entry.list_of(6)?;
                Ok(Authorization {
                    chain_id: p[0].u256()?,
                    address: p[1].fixed()?,
                    nonce: p[2].u64()?,
                    y_parity: u8::try_from(p[3].u64()?).map_err(|_| RlpError::IntegerOverflow)?,
                    r: p[4].u256()?,
                    s: p[5].u256()?,
                })
            })
            .collect()
    }
}

fn decode_body(tx_type: u8, body: &[u8]) -> Result<Transaction, RlpError> {
    let item = rlp::decode(body)?;
    let count = match tx_type {
        0 => 9,
        1 => 11,
        2 => 12,
        3 => 14,
        _ => 13,
    };
    let mut f = Fields { items: item.list_of(count)?, next: 0 };
    Ok(match tx_type {
        0 => Transaction::Legacy(LegacyTx {
            nonce: f.u64()?,
            gas_price: f.u256()?,
            gas_limit: f.u64()?,
            to: f.to()?,
            value: f.u256()?,
            data: f.data()?,
            v: f.u256()?,
            r: f.u256()?,
            s: f.u256()?,
        }),
        1 => Transaction::AccessList(AccessListTx {
            chain_id: f.u64()?,
            nonce: f.u64()?,
            gas_price: f.u256()?,
            gas_limit: f.u64()?,
            to: f.to()?,
            value: f.u256()?,
            data: f.data()?,
            access_list: f.access_list()?,
            y_parity: f.u256()?,
            r: f.u256()?,
            s: f.u256()?,
        }),
        2 => Transaction::DynamicFee(DynamicFeeTx {
            chain_id: f.u64()?,
            nonce: f.u64()?,
            max_priority_fee_per_gas: f.u256()?,
            max_fee_per_gas: f.u256()?,
            gas_limit: f.u64()?,
            to: f.to()?,
            value: f.u256()?,
            data: f.data()?,
            access_list: f.access_list()?,
            y_parity: f.u256()?,
            r: f.u256()?,
            s: f.u256()?,
        }),
        3 => Transaction::Blob(BlobTx {
            chain_id: f.u64()?,
            nonce: f.u64()?,
            max_priority_fee_per_gas: f.u256()?,
            max_fee_per_gas: f.u256()?,
            gas_limit: f.u64()?,
            to: f.address()?,
            value: f.u256()?,
            data: f.data()?,
            access_list: f.access_list()?,
            max_fee_per_blob_gas: f.u256()?,
            blob_versioned_hashes: f.hashes()?,
            y_parity: f.u256()?,
            r: f.u256()?,
            s: f.u256()?,
        }),
        _ => Transaction::SetCode(SetCodeTx {
            chain_id: f.u64()?,
            nonce: f.u64()?,
            max_priority_fee_per_gas: f.u256()?,
            max_fee_per_gas: f.u256()?,
            gas_limit: f.u64()?,
            to: f.address()?,
            value: f.u256()?,
            data: f.data()?,
            access_list: f.access_list()?,
            authorization_list: f.authorizations()?,
            y_parity: f.u256()?,
            r: f.u256()?,
            s: f.u256()?,
        }),
    })
}

pub(crate) fn decode_at(bytes: &[u8], index: usize) -> Result<Transaction, TransactionError> {
    let first = *bytes.first().ok_or(TransactionError::TypeByte { index })?;
    let (tx_type, body) = match first {
        0xc0..=0xff => (0, bytes),
        0x01..=0x04 => (first, &bytes[1..]),
        0x05..=0x7f => return Err(TransactionError::Type { index, tx_type: first }),
        _ => return Err(TransactionError::TypeByte { index }),
    };
    decode_body(tx_type, body).map_err(|error| TransactionError::Encoding { index, error })
}

/// The transaction trie root of a block's complete transaction list, as
/// given.
pub fn transactions_root(transactions: &[Transaction]) -> Hash32 {
    let values: Vec<Vec<u8>> = transactions.iter().map(Transaction::encode).collect();
    // Every encoding is a non-empty RLP list or a typed envelope.
    ordered_trie_root(&values).expect("transaction values are non-empty")
}

/// A block's transaction hashes, authenticated by its header's
/// `transactionsRoot`. Only [`verify_transactions`] and
/// [`verify_transaction_encodings`] make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTransactions {
    block_hash: Hash32,
    number: u64,
    hashes: Vec<Hash32>,
}

impl VerifiedTransactions {
    /// The hash of the block they belong to.
    pub fn block_hash(&self) -> &Hash32 {
        &self.block_hash
    }

    /// The block number.
    pub fn number(&self) -> u64 {
        self.number
    }

    /// Each transaction's hash, in block order.
    pub fn hashes(&self) -> &[Hash32] {
        &self.hashes
    }

    /// The number of transactions.
    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    /// Whether the block holds no transactions.
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }
}

fn check_root(header: &VerifiedHeader, actual: Hash32) -> Result<(), Error> {
    let expected = header.header().transactions_root;
    if actual != expected {
        return Err(Error::TransactionsRoot { number: header.number(), expected, actual });
    }
    Ok(())
}

fn check_type(header: &VerifiedHeader, index: usize, tx_type: u8) -> Result<(), Error> {
    if !header.schema().allows_tx_type(tx_type) {
        return Err(Error::Transaction(TransactionError::Type { index, tx_type }));
    }
    Ok(())
}

/// Checks a block's complete transaction list, as a source gave it: the
/// rebuilt trie root must equal the verified header's `transactionsRoot`
/// (else [`Error::TransactionsRoot`], a source fault), and then every
/// transaction's type must be one the block's schema defines (else
/// UNKNOWN_FORMAT). Returns the authenticated hashes.
pub fn verify_transactions(
    header: &VerifiedHeader,
    transactions: &[Transaction],
) -> Result<VerifiedTransactions, Error> {
    let encoded: Vec<Vec<u8>> = transactions.iter().map(Transaction::encode).collect();
    check_root(header, ordered_trie_root(&encoded).expect("transaction values are non-empty"))?;
    for (i, tx) in transactions.iter().enumerate() {
        check_type(header, i, tx.tx_type())?;
    }
    Ok(VerifiedTransactions {
        block_hash: *header.hash(),
        number: header.number(),
        hashes: encoded.iter().map(|e| keccak256(e)).collect(),
    })
}

/// Checks a block's complete transaction list given as canonical encodings
/// (raw bytes, as a block body holds them): the trie root over the bytes
/// first, then strict decoding of each under the block's schema. Once the
/// root matches, a type or encoding the schema does not know is
/// UNKNOWN_FORMAT.
pub fn verify_transaction_encodings<T: AsRef<[u8]>>(
    header: &VerifiedHeader,
    encoded: &[T],
) -> Result<VerifiedTransactions, Error> {
    if let Some(index) = encoded.iter().position(|e| e.as_ref().is_empty()) {
        return Err(Unauthenticated::EmptyTransaction { index }.into());
    }
    check_root(header, ordered_trie_root(encoded).expect("checked non-empty"))?;
    for (i, e) in encoded.iter().enumerate() {
        let tx = decode_at(e.as_ref(), i).map_err(Error::Transaction)?;
        check_type(header, i, tx.tx_type())?;
    }
    Ok(VerifiedTransactions {
        block_hash: *header.hash(),
        number: header.number(),
        hashes: encoded.iter().map(|e| keccak256(e.as_ref())).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(v: u64) -> U256 {
        U256::from_u64(v)
    }

    fn samples() -> Vec<Transaction> {
        let access = vec![
            AccessListItem { address: [0x11; 20], storage_keys: vec![[0x22; 32], [0x23; 32]] },
            AccessListItem { address: [0x12; 20], storage_keys: vec![] },
        ];
        vec![
            Transaction::Legacy(LegacyTx {
                nonce: 0,
                gas_price: u(20_000_000_000),
                gas_limit: 21_000,
                to: None,
                value: U256::ZERO,
                data: vec![0x60, 0x80],
                v: u(27),
                r: u(1),
                s: u(2),
            }),
            Transaction::AccessList(AccessListTx {
                chain_id: 1,
                nonce: 7,
                gas_price: u(1),
                gas_limit: 50_000,
                to: Some([0x33; 20]),
                value: u(5),
                data: vec![],
                access_list: access.clone(),
                y_parity: U256::ZERO,
                r: u(3),
                s: u(4),
            }),
            Transaction::DynamicFee(DynamicFeeTx {
                chain_id: 1,
                nonce: 8,
                max_priority_fee_per_gas: u(2),
                max_fee_per_gas: u(100),
                gas_limit: 60_000,
                to: Some([0x34; 20]),
                value: U256::ZERO,
                data: vec![1; 70],
                access_list: vec![],
                y_parity: u(1),
                r: u(5),
                s: u(6),
            }),
            Transaction::Blob(BlobTx {
                chain_id: 1,
                nonce: 9,
                max_priority_fee_per_gas: u(2),
                max_fee_per_gas: u(100),
                gas_limit: 70_000,
                to: [0x35; 20],
                value: U256::ZERO,
                data: vec![],
                access_list: access.clone(),
                max_fee_per_blob_gas: u(3),
                blob_versioned_hashes: vec![[0x01; 32], [0x02; 32]],
                y_parity: U256::ZERO,
                r: u(7),
                s: u(8),
            }),
            Transaction::SetCode(SetCodeTx {
                chain_id: 1,
                nonce: 10,
                max_priority_fee_per_gas: u(2),
                max_fee_per_gas: u(100),
                gas_limit: 80_000,
                to: [0x36; 20],
                value: U256::ZERO,
                data: vec![],
                access_list: vec![],
                authorization_list: vec![Authorization {
                    chain_id: U256::ZERO,
                    address: [0x37; 20],
                    nonce: 11,
                    y_parity: 1,
                    r: u(9),
                    s: u(10),
                }],
                y_parity: u(1),
                r: u(11),
                s: u(12),
            }),
        ]
    }

    #[test]
    fn round_trip_every_type() {
        for tx in samples() {
            let enc = tx.encode();
            assert_eq!(enc[0] == tx.tx_type(), tx.tx_type() != 0);
            assert_eq!(Transaction::decode(&enc).unwrap(), tx);
            assert_eq!(tx.hash(), keccak256(&enc));
        }
    }

    #[test]
    fn decode_is_strict() {
        let all = samples();
        // Unknown and impossible type bytes.
        let mut t = all[2].encode();
        t[0] = 0x05;
        assert_eq!(Transaction::decode(&t), Err(TransactionError::Type { index: 0, tx_type: 5 }));
        t[0] = 0x00;
        assert_eq!(Transaction::decode(&t), Err(TransactionError::TypeByte { index: 0 }));
        t[0] = 0x80;
        assert_eq!(Transaction::decode(&t), Err(TransactionError::TypeByte { index: 0 }));
        assert_eq!(Transaction::decode(&[]), Err(TransactionError::TypeByte { index: 0 }));
        // A trailing byte.
        let mut t = all[1].encode();
        t.push(0);
        assert!(matches!(Transaction::decode(&t), Err(TransactionError::Encoding { .. })));
        // A type-2 body behind a type-3 byte: wrong field count.
        let mut t = all[2].encode();
        t[0] = 3;
        assert_eq!(
            Transaction::decode(&t),
            Err(TransactionError::Encoding { index: 0, error: RlpError::WrongItemCount { expected: 14, actual: 12 } })
        );
        // A 19-byte recipient, and a blob transaction that creates.
        let Transaction::Legacy(mut legacy) = all[0].clone() else { unreachable!() };
        legacy.to = Some([0x44; 20]);
        let enc = Transaction::Legacy(legacy).encode();
        let item = rlp::decode(&enc).unwrap();
        let mut l = ListBuilder::new();
        for (i, f) in item.list().unwrap().iter().enumerate() {
            if i == 3 {
                l.bytes(&[0x44; 19]);
            } else {
                l.raw(f.raw());
            }
        }
        assert_eq!(
            Transaction::decode(&l.finish()),
            Err(TransactionError::Encoding { index: 0, error: RlpError::WrongLength { expected: 20, actual: 19 } })
        );
        let blob = all[3].encode();
        let item = rlp::decode(&blob[1..]).unwrap();
        let mut l = ListBuilder::new();
        for (i, f) in item.list().unwrap().iter().enumerate() {
            if i == 5 {
                l.bytes(&[]);
            } else {
                l.raw(f.raw());
            }
        }
        let mut creating = vec![3u8];
        creating.extend(l.finish());
        assert!(matches!(Transaction::decode(&creating), Err(TransactionError::Encoding { .. })));
    }

    #[test]
    fn root_is_the_ordered_trie_of_the_encodings() {
        let all = samples();
        let encoded: Vec<Vec<u8>> = all.iter().map(Transaction::encode).collect();
        assert_eq!(transactions_root(&all), ordered_trie_root(&encoded).unwrap());
        assert_eq!(transactions_root(&[]), crate::keccak::EMPTY_TRIE_ROOT);
        let mut reversed = all.clone();
        reversed.reverse();
        assert_ne!(transactions_root(&reversed), transactions_root(&all));
    }
}
