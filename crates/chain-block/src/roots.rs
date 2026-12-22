//! The block root, the signed digests and the body and results roots (CHAIN-SPEC 2.3, 2.4).
//!
//! ```text
//! headerFieldsHash = H("6529.BlockHeaderFields.v1", bytes32 networkId, uint32 ruleVersion,
//!     uint64 slot, uint64 height, bytes32 parentRoot, bytes32 proposerKeyId,
//!     bytes32 keccak256(randaoReveal), bytes32 bodyRoot, bytes32 resultsRoot,
//!     uint32 bodyBytes, uint16 bodyEncoding, bytes32 keccak256(CE(resources)))
//! blockRoot        = H("6529.BlockRoot.v1", uint16 headerVersion, bytes32 stateCommitment,
//!                      bytes32 headerFieldsHash)
//! proposalDigest   = H("6529.ChainProposal.v1", bytes32 NETWORK_ID, uint64 slot, bytes32 blockRoot)
//! leaf (TXS)       = H("6529.TxLeaf.v1", bytes32 txId, bytes32 keccak256(CE(list<Signature>)))
//! leaf (others)    = H("6529.BodyItem.v1", uint16 sectionId, bytes32 keccak256(CE(item)))
//! sectionRoot      = ROOT("6529.BodySection.v1", leaves in order)
//! bodyRoot         = ROOT("6529.BodyRoot.v1", [H("6529.BodySectionLeaf.v1", uint16 sectionId,
//!                         bytes32 sectionRoot) for each present section])
//! resultLeaf       = H("6529.TxResult.v1", bytes32 txId, uint16 code, uint32 detail,
//!                      uint128 feePaid, uint64 ruUsed)
//! resultsRoot      = ROOT("6529.TxResults.v1", one resultLeaf per TXS item, in order)
//! ```
//!
//! The block root leaves the signature out, so a copy with a bad signature
//! is a bad copy, never an invalid block (2.3). The state commitment sits
//! one hash below the block root in every header version (hook 1).
//!
//! The RANDAO digest and mix steps are chain-exec's (`consensus::randao`),
//! which writes the mix into state; they are re-exported here under 2.3's
//! names. `H`, `ROOT` and keccak-256 are chain-tx's.

use chain_tx::hash::{keccak256, list_root, Abi, B32};

use crate::codec::{BlockBody, SEC_TXS};

/// `headerFieldsHash`, `blockRoot` and `proposalDigest` (2.3) are chain-tx's,
/// beside its header codec.
pub use chain_tx::block::{block_root, header_fields_hash, proposal_digest, resources_hash};

pub use chain_exec::consensus::randao::{
    anchor_mix as randao_anchor_mix, digest as randao_digest, next_mix as randao_mix_next,
};
pub use chain_tx::envelope::tx_leaf;

/// `chainActivationId = H("6529.ChainActivation.v1", bytes32 NETWORK_ID,
/// bytes32 anchorRoot)` (3.5): it binds the anchor's block root, so every
/// genesis file, and the chain's topic names derive from it.
pub fn chain_activation_id(network_id: &B32, anchor_root: &B32) -> B32 {
    Abi::tagged("6529.ChainActivation.v1").bytes32(network_id).bytes32(anchor_root).hash()
}

/// The leaf of an item of any section but TXS: its section and the hash of
/// its CE bytes. A TXS item's leaf is `tx_leaf`, from its txId and
/// signature list (hook 3).
pub fn item_leaf(section_id: u16, item: &[u8]) -> B32 {
    Abi::tagged("6529.BodyItem.v1").uint(section_id.into()).bytes32(&keccak256(item)).hash()
}

/// A section's root over its leaves in order.
pub fn section_root(leaves: &[B32]) -> B32 {
    list_root("6529.BodySection.v1", leaves)
}

/// The root of a section with no leaves: the TXS root of a block with no
/// transactions (2.4, 2.6).
pub fn empty_section_root() -> B32 {
    section_root(&[])
}

/// `bodyRoot` over each present section's id and root, in body order.
pub fn body_root(sections: &[(u16, B32)]) -> B32 {
    let leaves: Vec<B32> = sections
        .iter()
        .map(|(id, root)| Abi::tagged("6529.BodySectionLeaf.v1").uint((*id).into()).bytes32(root).hash())
        .collect();
    list_root("6529.BodyRoot.v1", &leaves)
}

/// A body's section roots, in body order, and its `bodyRoot`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyRoots {
    pub sections: Vec<(u16, B32)>,
    pub body_root: B32,
}

impl BodyRoots {
    /// The root of the first section with this id.
    pub fn section(&self, id: u16) -> Option<B32> {
        self.sections.iter().find(|(s, _)| *s == id).map(|(_, r)| *r)
    }

    /// `txSectionRoot` (2.6): the TXS section's root, or the empty section
    /// root for a block with no transactions.
    pub fn txs_root(&self) -> B32 {
        self.section(SEC_TXS).unwrap_or_else(empty_section_root)
    }
}

/// The roots of `body`. Every TXS item's leaf comes from `txs_leaf`, called
/// once for each in body order with its index among the TXS items and its
/// bytes, since only the caller knows the item's txId; its first error
/// stops the walk. Every other item's leaf is `item_leaf`.
pub fn body_roots<E>(
    body: &BlockBody,
    mut txs_leaf: impl FnMut(usize, &[u8]) -> Result<B32, E>,
) -> Result<BodyRoots, E> {
    let mut sections = Vec::with_capacity(body.sections.len());
    let mut tx_index = 0;
    for s in &body.sections {
        let mut leaves = Vec::with_capacity(s.items.len());
        for item in &s.items {
            leaves.push(if s.id == SEC_TXS {
                tx_index += 1;
                txs_leaf(tx_index - 1, item)?
            } else {
                item_leaf(s.id, item)
            });
        }
        sections.push((s.id, section_root(&leaves)));
    }
    let body_root = body_root(&sections);
    Ok(BodyRoots { sections, body_root })
}

/// One user transaction's result (2.4): code 0 or the handler's code with
/// P40's detail, the fee it paid and the RU it was charged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxResult {
    pub tx_id: B32,
    pub code: u16,
    pub detail: u32,
    pub fee_paid: u128,
    pub ru_used: u64,
}

/// `resultLeaf` (2.4).
pub fn result_leaf(r: &TxResult) -> B32 {
    Abi::tagged("6529.TxResult.v1")
        .bytes32(&r.tx_id)
        .uint(r.code.into())
        .uint(r.detail.into())
        .uint(r.fee_paid)
        .uint(r.ru_used.into())
        .hash()
}

/// `resultsRoot` (2.4): one leaf per TXS item, in order.
pub fn results_root(results: &[TxResult]) -> B32 {
    let leaves: Vec<B32> = results.iter().map(result_leaf).collect();
    list_root("6529.TxResults.v1", &leaves)
}

/// The results root of a block with no transactions: the anchor's (2.7).
pub fn empty_results_root() -> B32 {
    results_root(&[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{ResourceUse, Section, SignedBlockHeader, SEC_CONTEXT, SEC_VOTES};

    #[test]
    fn body_roots_take_txs_leaves_from_the_caller_in_order() {
        // 2.4: a TXS item's leaf is the caller's (from its txId), every
        // other item's its section and bytes; sections in body order.
        let body = BlockBody {
            sections: vec![
                Section { id: SEC_CONTEXT, items: vec![vec![1]] },
                Section { id: SEC_VOTES, items: vec![vec![2], vec![3]] },
                Section { id: SEC_TXS, items: vec![vec![4], vec![5]] },
            ],
        };
        let mut seen = Vec::new();
        let got = body_roots(&body, |i, item| {
            seen.push((i, item.to_vec()));
            Ok::<_, ()>([i as u8 + 0x40; 32])
        })
        .unwrap();
        assert_eq!(seen, vec![(0, vec![4]), (1, vec![5])]);
        let ctx = section_root(&[item_leaf(SEC_CONTEXT, &[1])]);
        let votes = section_root(&[item_leaf(SEC_VOTES, &[2]), item_leaf(SEC_VOTES, &[3])]);
        let txs = section_root(&[[0x40; 32], [0x41; 32]]);
        assert_eq!(got.sections, vec![(SEC_CONTEXT, ctx), (SEC_VOTES, votes), (SEC_TXS, txs)]);
        assert_eq!(got.body_root, body_root(&got.sections));
        assert_eq!(got.txs_root(), txs);
        // A section's leaf binds its id: the same bytes in another section
        // give another leaf.
        assert_ne!(item_leaf(SEC_CONTEXT, &[1]), item_leaf(SEC_VOTES, &[1]));
        // The caller's first error stops the walk.
        assert_eq!(body_roots(&body, |i, _| if i == 0 { Err(7) } else { Ok([0; 32]) }), Err(7));
    }

    #[test]
    fn a_block_with_no_transactions_has_the_empty_txs_root() {
        let body = BlockBody { sections: vec![Section { id: SEC_CONTEXT, items: vec![vec![1]] }] };
        let got = body_roots(&body, |_, _| Err::<B32, ()>(())).unwrap();
        assert_eq!(got.txs_root(), empty_section_root());
        // The anchor's empty body: no sections.
        assert_eq!(body_roots(&BlockBody::default(), |_, _| Err::<B32, ()>(())).unwrap().body_root, body_root(&[]));
    }

    #[test]
    fn the_root_leaves_out_the_signature_and_binds_every_other_field() {
        // 2.3: blockRoot leaves the signature out; every other field moves
        // it, the state commitment one hash below.
        let h = SignedBlockHeader {
            network_id: [1; 32],
            rule_version: 1,
            slot: 2,
            height: 3,
            parent_root: [4; 32],
            proposer_key_id: [5; 32],
            randao_reveal: [6; 96],
            state_commitment: [7; 32],
            body_root: [8; 32],
            results_root: [9; 32],
            body_bytes: 10,
            body_encoding: 1,
            resources: vec![ResourceUse { resource: 1, used: 2, base_fee: 3 }],
            signature: [12; 96],
        };
        let root = block_root(&h);
        assert_eq!(block_root(&SignedBlockHeader { signature: [13; 96], ..h.clone() }), root);
        let changes: Vec<SignedBlockHeader> = vec![
            SignedBlockHeader { network_id: [0; 32], ..h.clone() },
            SignedBlockHeader { rule_version: 2, ..h.clone() },
            SignedBlockHeader { slot: 3, ..h.clone() },
            SignedBlockHeader { height: 4, ..h.clone() },
            SignedBlockHeader { parent_root: [0; 32], ..h.clone() },
            SignedBlockHeader { proposer_key_id: [0; 32], ..h.clone() },
            SignedBlockHeader { randao_reveal: [0; 96], ..h.clone() },
            SignedBlockHeader { state_commitment: [0; 32], ..h.clone() },
            SignedBlockHeader { body_root: [0; 32], ..h.clone() },
            SignedBlockHeader { results_root: [0; 32], ..h.clone() },
            SignedBlockHeader { body_bytes: 11, ..h.clone() },
            SignedBlockHeader { body_encoding: 2, ..h.clone() },
            SignedBlockHeader { resources: vec![ResourceUse { resource: 1, used: 2, base_fee: 4 }], ..h.clone() },
        ];
        for (i, c) in changes.iter().enumerate() {
            assert_ne!(block_root(c), root, "field {}", i + 1);
        }
        // The state commitment is not in headerFieldsHash: one hash below
        // the root (hook 1).
        assert_eq!(header_fields_hash(&changes[7]), header_fields_hash(&h));
    }
}
