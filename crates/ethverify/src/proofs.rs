//! Proof nodes for the 6529 chain's proof steps (P61 "Reading Ethereum by
//! proof"), made from data a source gave and checked against a header:
//! one receipt's path in its block's receipts trie, rebuilt from every
//! receipt of the block. An account's and its slots' paths come as they
//! are from `eth_getProof` and are checked by [`crate::verify_account_proof`].

use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Bytes, B256};
use alloy_trie::proof::ProofRetainer;
use alloy_trie::{HashBuilder, Nibbles};

use crate::ReceiptEnvelope;

/// The receipts trie's key for transaction `index`: its RLP.
fn index_key(index: usize) -> Vec<u8> {
    alloy_rlp::encode(index)
}

/// The nodes on receipt `index`'s path in the receipts trie of
/// `receipts`, a block's whole receipt list, the root first and the
/// receipt's leaf last: each node's RLP, as the chain's RECEIPTS steps and
/// RECEIPT_LEAF parts carry them. `None` when the block has no receipt
/// `index`, or when the trie rebuilt from the list doesn't have
/// `receipts_root` as its root: the list is then not the block's, and
/// nothing made from it is proof.
#[must_use]
pub fn receipt_proof(receipts: &[ReceiptEnvelope], index: usize, receipts_root: B256) -> Option<Vec<Bytes>> {
    if index >= receipts.len() {
        return None;
    }
    let mut items: Vec<(Nibbles, Vec<u8>)> = receipts
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let mut v = Vec::new();
            r.encode_2718(&mut v);
            (Nibbles::unpack(index_key(i)), v)
        })
        .collect();
    items.sort_by_key(|a| a.0);
    let target = Nibbles::unpack(index_key(index));
    let mut hb = HashBuilder::default().with_proof_retainer(ProofRetainer::new(vec![target]));
    for (k, v) in &items {
        hb.add_leaf(*k, v);
    }
    if hb.root() != receipts_root {
        return None;
    }
    Some(hb.take_proof_nodes().into_nodes_sorted().into_iter().map(|(_, n)| n).collect())
}
