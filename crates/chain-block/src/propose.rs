//! A block its proposer builds (P61 2.2 to 2.5; 2.8 as its proposer runs
//! it), on the slot step it computed ahead (`frame::slot_step`).
//!
//! `assemble` takes the step, the proposer's reveal (header field 7) and
//! the items the proposer chose for each section, and gives the block as
//! its proposer signs it:
//! 1. the BlockContext from the step and the reveal (`frame::context_for`),
//!    so the block carries the context validity step 3 recomputes; a
//!    reveal that doesn't verify is `Invalid::Reveal`, before anything
//!    runs;
//! 2. the body, its sections in id order and each present only with
//!    items, and the header: fields 1 to 7 from the parent, the step and
//!    the slot's rule set, field 9 and 11 from the body, field 13's
//!    resources in the rule set's order;
//! 3. the block run on the step (`frame::build_block_from`), whose fields
//!    8, 10 and 13 fill the header. A block its own run finds invalid comes
//!    back as that `Invalid`, so the proposer can leave out the item it
//!    names and build again on a clone of the step.
//!
//! What comes back is `Unsigned`: its root is the block root the proposer
//! signs (`proposalDigest`, through its chain signer, which writes its
//! record first), and `seal` puts the signature in as field 14. Nothing
//! here signs, reads a clock or touches a store.
//!
//! **Bytes.** `fixed_bytes` is a block's size with its BlockContext alone
//! under a rule set, and `section_bytes` what a section of given items
//! adds: its 6-byte head and each item's 4-byte prefix with its bytes. So
//! a proposer that adds what it takes to `fixed_bytes` knows the block's
//! size before it builds: `blockMaxBytes` caps the whole encoding (2.4).
//! A section's `maxBytes` counts its items' bytes alone.

use chain_exec::ExecError;
use chain_tx::codes::Reject;
use chain_tx::consensus::VoteItem;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::rules::Rules;
use chain_tx::sig::Verifier;

use crate::codec::{
    Block, BlockBody, ResourceUse, Section, SignedBlockHeader, BODY_ENCODING, CONTEXT_LEN, EMPTY_BODY_LEN, SEC_AUTH,
    SEC_CONTEXT, SEC_FAULTS, SEC_SYSTEM, SEC_TXS, SEC_VOTES,
};
use crate::frame::{self, Applied, Inputs, Invalid, Parent, StepAhead, Verdict};
use crate::roots::{block_root, body_roots, proposal_digest};

#[cfg(test)]
mod tests;

/// A section's head: its id and its item count.
pub const SECTION_HEAD: u64 = 6;
/// An item's length prefix.
pub const ITEM_PREFIX: u64 = 4;

/// What a proposer puts in a block after its BlockContext, each item as
/// its section carries it: SYSTEM items, VOTES items, AUTH and FAULTS
/// items (`uint16 kind || body`, as the pool's pick gives them), and
/// whole SignedTx bytes, each list in block order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Contents {
    pub system: Vec<Vec<u8>>,
    pub votes: Vec<VoteItem>,
    pub auth: Vec<Vec<u8>>,
    pub faults: Vec<Vec<u8>>,
    pub txs: Vec<Vec<u8>>,
}

/// A block built and run, all but its signature: header field 14 is
/// zero until `seal`.
#[derive(Debug)]
pub struct Unsigned {
    block: Block,
    applied: Box<Applied>,
}

impl Unsigned {
    /// Its block root (2.3), which the proposer's signature covers.
    pub fn root(&self) -> B32 {
        block_root(&self.block.header)
    }

    /// `proposalDigest` (2.3): what the proposer signs for header field 14.
    pub fn digest(&self) -> B32 {
        proposal_digest(&self.block.header.network_id, self.block.header.slot, &self.root())
    }

    /// The block as built, field 14 zero.
    pub fn block(&self) -> &Block {
        &self.block
    }

    /// What the block's run gave: its state, results and the rest.
    pub fn applied(&self) -> &Applied {
        &self.applied
    }

    /// The block with `signature` as field 14, and its run. A signature
    /// over another digest makes a block every node refuses.
    pub fn seal(mut self, signature: [u8; 96]) -> (Block, Box<Applied>) {
        self.block.header.signature = signature;
        (self.block, self.applied)
    }
}

/// A block's size with its BlockContext alone, under `rules`: the Block
/// wrapper, the header with one ResourceUse for each of the rule set's fee
/// resources, and the body with its BlockContext section.
pub fn fixed_bytes(rules: &Rules) -> u64 {
    let header = SignedBlockHeader { resources: resources_of(rules), ..blank_header() };
    (4 + header.encoded_len() + EMPTY_BODY_LEN + CONTEXT_LEN) as u64 + SECTION_HEAD + ITEM_PREFIX
}

/// What a section with items of these lengths adds to a block: nothing
/// when it has none, else its head and each item with its prefix.
pub fn section_bytes(lens: impl IntoIterator<Item = u64>) -> u64 {
    let mut n = 0u64;
    let mut sum = 0u64;
    for len in lens {
        n += 1;
        sum = sum.saturating_add(ITEM_PREFIX.saturating_add(len));
    }
    if n == 0 {
        0
    } else {
        SECTION_HEAD.saturating_add(sum)
    }
}

/// The block at `step`'s slot on `parent` with `contents`, run as its
/// proposer runs it, unsigned. `reveal` is header field 7 by the slot's
/// proposer, `step.proposer()`. A TXS item that doesn't decode under the
/// slot's rule set is `Invalid::Tx` with that item, as 1.5's step 1 gives
/// it; any other refusal is the block's own run's. `step` must be a step
/// on `parent`, else it stops.
pub fn assemble<V: Verifier>(
    parent: &Parent<'_>,
    step: StepAhead,
    reveal: [u8; 96],
    contents: &Contents,
    inputs: &Inputs<'_, V>,
) -> Result<Result<Unsigned, Invalid>, ExecError> {
    let maker = step.proposer().key_id;
    assemble_as(parent, step, &maker, reveal, contents, inputs)
}

/// `assemble` for the maker `maker`, the keyId header field 6 names: the
/// slot's proposer, or from rule version 4 its backup (8.2), whose block
/// the backup duty builds when the proposer has made none. `reveal` is
/// field 7 by that key. A key that is neither maker of the slot is
/// `Invalid::NotProposer`, as the block would be.
pub fn assemble_as<V: Verifier>(
    parent: &Parent<'_>,
    step: StepAhead,
    maker: &B32,
    reveal: [u8; 96],
    contents: &Contents,
    inputs: &Inputs<'_, V>,
) -> Result<Result<Unsigned, Invalid>, ExecError> {
    assemble_with(parent, step, maker, reveal, contents, inputs, None, None)
}

type Ordered<'a, 'b, 'c> = (
    &'a chain_exec::fees::Timeline<'a>,
    chain_exec::ordered::Opening<'b>,
    Option<&'c chain_exec::count_service::Recovery<'c>>,
);

/// Assemble from the canonical inputs while limiting each ordered action
/// to its actual admitted position. No accepted receipt is issued here.
#[allow(clippy::too_many_arguments)]
pub fn assemble_ordered_as<V: Verifier>(
    parent: &Parent<'_>,
    step: StepAhead,
    maker: &B32,
    reveal: [u8; 96],
    contents: &Contents,
    inputs: &Inputs<'_, V>,
    history: &chain_exec::fees::Timeline<'_>,
    opening: chain_exec::ordered::Opening<'_>,
    archive: Option<&chain_exec::count_service::Recovery<'_>>,
) -> Result<Result<Unsigned, Invalid>, ExecError> {
    assemble_with(parent, step, maker, reveal, contents, inputs, Some((history, opening, archive)), None)
}

/// Include one storage attachment in an ordered block. The body root
/// commits to the attachment and the transaction pays the fee.
#[allow(clippy::too_many_arguments)]
pub fn assemble_with_store_as<V: Verifier>(
    parent: &Parent<'_>,
    step: StepAhead,
    maker: &B32,
    reveal: [u8; 96],
    contents: &Contents,
    inputs: &Inputs<'_, V>,
    history: &chain_exec::fees::Timeline<'_>,
    opening: chain_exec::ordered::Opening<'_>,
    archive: Option<&chain_exec::count_service::Recovery<'_>>,
    attachment: &[u8],
) -> Result<Result<Unsigned, Invalid>, ExecError> {
    assemble_with(parent, step, maker, reveal, contents, inputs, Some((history, opening, archive)), Some(attachment))
}

/// An ordinary 1020 does not select an ordered execution lease. Its
/// notice still occupies a bounded section covered by the block root.
pub fn assemble_with_post_as<V: Verifier>(
    parent: &Parent<'_>,
    step: StepAhead,
    maker: &B32,
    reveal: [u8; 96],
    contents: &Contents,
    inputs: &Inputs<'_, V>,
    attachment: &[u8],
) -> Result<Result<Unsigned, Invalid>, ExecError> {
    use crate::store_sidecar::{decode, Notice};
    if !matches!(decode(attachment), Some(Notice::Post(..))) {
        let rules = inputs.sched.rules_at(step.slot()).ok_or(ExecError::Invariant("a slot past the rule schedule"))?;
        let id = chain_tx::actions::store_section(rules);
        return Ok(Err(Invalid::Block(crate::validity::Invalid::ItemType { id })));
    }
    assemble_with(parent, step, maker, reveal, contents, inputs, None, Some(attachment))
}

#[allow(clippy::too_many_arguments)]
fn assemble_with<V: Verifier>(
    parent: &Parent<'_>,
    step: StepAhead,
    maker: &B32,
    reveal: [u8; 96],
    contents: &Contents,
    inputs: &Inputs<'_, V>,
    ordered: Option<Ordered<'_, '_, '_>>,
    attachment: Option<&[u8]>,
) -> Result<Result<Unsigned, Invalid>, ExecError> {
    let slot = step.slot();
    let rules = inputs.sched.rules_at(slot).ok_or(ExecError::Invariant("a slot past the rule schedule"))?;
    if contents.txs.len() > usize::from(u16::MAX) {
        return Err(ExecError::Invariant("a TXS section past 2^16 items"));
    }
    let context = match frame::context_for(parent, &step, maker, &reveal, inputs)? {
        Ok(c) => c,
        Err(why) => return Ok(Err(why)),
    };
    let votes = contents
        .votes
        .iter()
        .map(|v| v.encode())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ExecError::Invariant("a VOTES item of the proposer's own that doesn't encode"))?;
    let mut sections = vec![Section { id: SEC_CONTEXT, items: vec![context.encode().to_vec()] }];
    for (id, items) in [
        (SEC_SYSTEM, &contents.system),
        (SEC_VOTES, &votes),
        (SEC_AUTH, &contents.auth),
        (SEC_FAULTS, &contents.faults),
        (SEC_TXS, &contents.txs),
    ] {
        if !items.is_empty() {
            sections.push(Section { id, items: items.clone() });
        }
    }
    if let Some(bytes) = attachment {
        let id = chain_tx::actions::store_section(rules);
        if !chain_tx::actions::store_profile(rules) {
            return Ok(Err(Invalid::Block(crate::validity::Invalid::SectionClosed { id })));
        }
        if bytes.len() > chain_tx::actions::STORE_CAP.max_bytes as usize {
            return Ok(Err(Invalid::Block(crate::validity::Invalid::SectionBytes { id })));
        }
        sections.push(Section { id, items: vec![bytes.to_vec()] });
    }
    let body = BlockBody { sections };
    if let Some(bytes) = attachment {
        if !crate::store_sidecar::matches(&body, rules, bytes) {
            return Ok(Err(Invalid::Block(crate::validity::Invalid::ItemType {
                id: chain_tx::actions::store_section(rules),
            })));
        }
    }
    let roots = match body_roots(&body, |i, item| tx_leaf(i, item, rules)) {
        Ok(r) => r,
        Err(why) => return Ok(Err(why)),
    };
    let height = parent.height.checked_add(1).ok_or(ExecError::Invariant("a height past 2^64"))?;
    let header = SignedBlockHeader {
        network_id: rules.network_id,
        rule_version: rules.version,
        slot,
        height,
        parent_root: parent.root,
        proposer_key_id: *maker,
        randao_reveal: reveal,
        body_root: roots.body_root,
        body_bytes: u32::try_from(body.encoded_len()).map_err(|_| ExecError::Invariant("a body past 2^32 bytes"))?,
        body_encoding: BODY_ENCODING,
        resources: resources_of(rules),
        ..blank_header()
    };
    let mut block = Block { header, body };
    let verdict = match ordered {
        Some((history, opening, archive)) => {
            frame::build_ordered_from(parent, step, &block, &roots, inputs, history, opening, archive)?
        }
        None => frame::build_block_from(parent, step, &block, &roots, inputs)?,
    };
    match verdict {
        Verdict::Valid(applied) => {
            let h = &mut block.header;
            h.state_commitment = applied.commitment.hash();
            h.results_root = applied.results_root;
            h.resources = applied.field13.clone();
            Ok(Ok(Unsigned { block, applied }))
        }
        Verdict::Invalid(why) => Ok(Err(why)),
        Verdict::BadCopy(_) | Verdict::Held => {
            Err(ExecError::Invariant("a block its proposer built that is a bad copy"))
        }
    }
}

/// TXS item `i`'s leaf (2.4), its SignedTx decoded under the slot's
/// rules; `i` is below 2^16, which `assemble` checks first.
fn tx_leaf(i: usize, item: &[u8], rules: &Rules) -> Result<B32, Invalid> {
    let index = i as u16;
    let tx = SignedTx::decode_admitted(item, rules).map_err(|reject| Invalid::Tx { item: index, reject })?;
    let id = tx.tx_id().map_err(|_| Invalid::Tx { item: index, reject: Reject::new(chain_tx::codes::MALFORMED) })?;
    Ok(tx.tx_leaf(&id))
}

/// Field 13 before the run: each of the rule set's fee resources, in its
/// order, with nothing used.
fn resources_of(rules: &Rules) -> Vec<ResourceUse> {
    rules.fee_resources.iter().map(|(id, _)| ResourceUse { resource: *id, ..ResourceUse::default() }).collect()
}

fn blank_header() -> SignedBlockHeader {
    SignedBlockHeader {
        network_id: ZERO32,
        rule_version: 0,
        slot: 0,
        height: 0,
        parent_root: ZERO32,
        proposer_key_id: ZERO32,
        randao_reveal: [0; 96],
        state_commitment: ZERO32,
        body_root: ZERO32,
        results_root: ZERO32,
        body_bytes: 0,
        body_encoding: BODY_ENCODING,
        resources: Vec::new(),
        signature: [0; 96],
    }
}
