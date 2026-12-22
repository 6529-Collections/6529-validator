//! Transaction hashes (P26 §3.2, §3.4, §7.1): the trie rebuilt from a
//! block's complete, ordered list of transaction encodings must have the
//! header's transactionsRoot.
//!
//! TDH v1.4 needs each transfer's transaction hash, because the FirstGM burn
//! transaction (registry `firstgm_burn_tx`) is not credited to ZERO
//! (P26 §3.4). A receipt does not bind its transaction's hash, so a source
//! could attach any hash to an authenticated log. The transactions trie
//! does bind it: a transaction's hash is keccak256 of its EIP-2718 encoding,
//! which is the trie's leaf, so once the root matches, every hash is
//! Ethereum's. Only blocks with a log of the address set need this, about
//! 50 a day.

use crate::schema::Schema;
use crate::{Error, Header};
use alloy_primitives::{keccak256, Bytes, B256};

/// A transaction whose encoding an authenticated header's transactionsRoot
/// binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerifiedTransaction {
    /// Its EIP-2718 type: 0 for a legacy transaction.
    pub tx_type: u8,
    /// keccak256 of its EIP-2718 encoding: the transaction hash.
    pub hash: B256,
}

/// The ordered trie root of transactions given in their EIP-2718 encoding:
/// the RLP list of a legacy transaction, or the type byte followed by the
/// RLP list of a typed one (EIP-2718, types 1-4).
#[must_use]
pub fn transactions_root(transactions: &[Bytes]) -> B256 {
    alloy_trie::root::ordered_trie_root_encoded(transactions)
}

/// Verifies a block's complete transaction list against its header, and
/// returns each transaction's type and hash, in block order.
///
/// The header must be authenticated separately, by [`crate::verify_chain`]
/// to an anchor. Checks, in order:
/// 1. the rebuilt transactions root equals the header's: until it does, the
///    encodings are only a source's claim, and any fault is that source's;
/// 2. each encoding is one EIP-2718 envelope (a legacy RLP list, or a type
///    byte and one RLP list, nothing after it) of a type the header's fork
///    allows (P27 §2.5).
///
/// Check 2 runs on transactions the root has authenticated, so a failure
/// there is a schema error (UNKNOWN_FORMAT), not a source fault.
///
/// # Errors
///
/// [`Error::TransactionsRootMismatch`], or [`Error::UnknownFormat`].
pub fn verify_transactions(header: &Header, transactions: &[Bytes]) -> Result<Vec<VerifiedTransaction>, Error> {
    verify_against(header.number(), header.schema(), header.transactions_root(), transactions)
}

/// [`verify_transactions`] against a root taken from an authenticated header.
pub(crate) fn verify_against(
    number: u64,
    schema: Schema,
    root: B256,
    transactions: &[Bytes],
) -> Result<Vec<VerifiedTransaction>, Error> {
    let computed = transactions_root(transactions);
    if computed != root {
        return Err(Error::TransactionsRootMismatch { number, header: root, computed });
    }
    transactions
        .iter()
        .enumerate()
        .map(|(i, tx)| {
            let tx_type =
                envelope_type(tx).map_err(|r| Error::unknown(format!("block {number} transaction {i}: {r}")))?;
            if !schema.allows_transaction_type(tx_type) {
                return Err(Error::unknown(format!(
                    "block {number} transaction {i}: type {tx_type} is not in {schema}"
                )));
            }
            Ok(VerifiedTransaction { tx_type, hash: keccak256(tx) })
        })
        .collect()
}

/// The EIP-2718 type of an encoding that is exactly one envelope: a legacy
/// RLP list (first byte 0xc0-0xfe), or a type byte (0x00-0x7f) followed by
/// one RLP list, with nothing after it.
fn envelope_type(tx: &[u8]) -> Result<u8, String> {
    let (&first, rest) = tx.split_first().ok_or("an empty transaction")?;
    let (tx_type, mut body) = match first {
        0x00..=0x7f => (first, rest),
        0xc0..=0xfe => (0, tx),
        _ => return Err(format!("first byte 0x{first:02x} is neither a type nor a legacy RLP list")),
    };
    let head = alloy_rlp::Header::decode(&mut body).map_err(|e| format!("type {tx_type} envelope: {e}"))?;
    if !head.list || body.len() != head.payload_length {
        return Err(format!("type {tx_type} envelope is not exactly one RLP list"));
    }
    Ok(tx_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelopes() {
        assert_eq!(envelope_type(&[0xc0]), Ok(0));
        assert_eq!(envelope_type(&[0x02, 0xc0]), Ok(2));
        assert_eq!(envelope_type(&[0x7f, 0xc1, 0x80]), Ok(0x7f));
        for bad in [&[][..], &[0x80], &[0xff], &[0x02], &[0x02, 0x80], &[0xc0, 0x00], &[0x02, 0xc1]] {
            assert!(envelope_type(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn empty_list_has_the_empty_root() {
        assert_eq!(transactions_root(&[]), alloy_trie::EMPTY_ROOT_HASH);
    }
}
