//! Check both roots of an already valid block. The transaction leaf
//! commits to the signature list. The result at the same ordinal has
//! to commit to a success for that transaction and those charges.

use super::super::wire;
use super::{Archive, Check, Creation, Refusal, SignedBlockHeader, B32, ZERO32};
use chain_state::keys;
use chain_tx::{envelope::SignedTx, hash::Abi, ids::object_id, standing};

/// The two transaction trees have the same count and position. The
/// additional path locates the transaction section in the block body.
#[derive(Clone, Copy)]
pub struct Inclusion<'a> {
    pub index: u32,
    pub count: u32,
    pub transaction: &'a [u8],
    pub result: &'a [u8],
    pub fee_paid: u128,
    pub ru_used: u64,
    pub section_index: u32,
    pub section_count: u32,
    pub section: &'a [u8],
}

impl Inclusion<'_> {
    pub(super) fn verify_leaf(&self, header: &SignedBlockHeader, leaf: B32, id: &B32) -> Check<()> {
        // chain-block's SEC_TXS. The execution crate cannot depend on the frame.
        const TXS: u16 = 6;
        let invalid = |_| Refusal::Registration;
        let section =
            wire::list("6529.BodySection.v1", leaf, self.index, self.count, self.transaction).map_err(invalid)?;
        let item = Abi::tagged("6529.BodySectionLeaf.v1").uint(TXS.into()).bytes32(&section).hash();
        let root = wire::list("6529.BodyRoot.v1", item, self.section_index, self.section_count, self.section)
            .map_err(invalid)?;
        let success = Abi::tagged("6529.TxResult.v1")
            .bytes32(id)
            .uint(0)
            .uint(0)
            .uint(self.fee_paid)
            .uint(self.ru_used.into())
            .hash();
        let results = wire::list("6529.TxResults.v1", success, self.index, self.count, self.result).map_err(invalid)?;
        if root != header.body_root || results != header.results_root {
            return Err(Refusal::Registration);
        }
        Ok(())
    }
}

impl Archive<'_> {
    /// Capture a direct STORE_CREATE from an admitted block. This cannot
    /// substitute an outer transaction for an action executed inside it.
    /// The executor has already checked envelope signatures and permissions.
    pub fn keep_creation(&mut self, header: &SignedBlockHeader, bytes: &[u8], proof: Inclusion<'_>) -> Check<B32> {
        let at = self.at(header.height).ok_or(Refusal::Block)?;
        if header.try_encode().is_err() || at.root != header.block_root() {
            return Err(Refusal::Block);
        }
        let rules = self.schedule.rules_at(header.slot).ok_or(Refusal::Block)?;
        let bad = Refusal::Registration;
        if bytes.len() > rules.max_tx_bytes || bytes.len() > header.body_bytes as usize {
            return Err(bad);
        }
        let tx = SignedTx::decode_admitted(bytes, rules).map_err(|_| bad)?;
        if (tx.op_type, tx.op_version) != (standing::CREATE, 1)
            || tx.header.rule_version != at.rule_version
            || tx.network_id != at.network
            || tx.encode().map_err(|_| bad)? != bytes
        {
            return Err(bad);
        }
        let transaction = tx.tx_id().map_err(|_| bad)?;
        proof.verify_leaf(header, tx.tx_leaf(&transaction), &transaction)?;
        standing::check(standing::CREATE, &tx.body, &tx.header, rules).map_err(|_| bad)?;

        let [cid, root, size, _, public, follows, leaf, wake] = tx.body.as_struct().ok_or(bad)? else {
            return Err(bad);
        };
        let controller = tx.header.principal;
        let follows = follows.as_b32().ok_or(bad)?;
        let leaf = leaf.as_b32().ok_or(bad)?;
        let wake = u64::try_from(wake.as_uint().ok_or(bad)?).map_err(|_| bad)?;
        // The only path for a following store is a carried creation.
        if follows != ZERO32 || leaf != ZERO32 || wake != 0 {
            return Err(bad);
        }
        let first = standing::Version {
            cid: cid.as_bytes().ok_or(bad)?.try_into().map_err(|_| bad)?,
            root: root.as_b32().ok_or(bad)?,
            size: u64::try_from(size.as_uint().ok_or(bad)?).map_err(|_| bad)?,
        };
        let open_to_all = public.as_uint().ok_or(bad)? == 1;
        let record = Creation { transaction, height: header.height, controller, open_to_all, first, leaf, wake };
        let id = object_id(&transaction, 0, keys::family::STORE);
        if self.creations.get(&id).is_some_and(|old| old != &record) {
            return Err(bad);
        }
        self.creations.insert(id, record);
        Ok(id)
    }
}
