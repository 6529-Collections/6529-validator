//! FAULTS items a node builds from what it sees (CHAIN-SPEC 8.5), for the
//! pools: kind 2 from a double proposal, and kind 1 from a double vote
//! whose evidence fits one item whole.
//!
//! **The boundary with the evidence bundles** (agreed with the bundles'
//! helper, H7, 11 Nov): on the vote store's `Build` for a pair, a kind-1
//! item goes to the pools exactly when both votes are native, every signer
//! on this chain's roster list of its vote's day, and the inline item's
//! bytes are at most FAULTS' `maxBytes` at the block's slot. Anything else
//! goes to the bundle path, as 8.5's own split has it: a foreign signer
//! needs a kind-3 item, and a description past the item needs parts. So
//! each pair takes one path. [`double_vote`] gives `None` for the bundle
//! path.
//!
//! **Roster keys are described by their bits** (8.5's check 2 at -v1
//! draft A): a description never names a key of the vote day's roster list
//! as a foreign entry, which the check refuses with 0x2C08. This builder
//! has no foreign entries at all.

use chain_tx::codes::Reject;
use chain_tx::consensus::{encode_fault_item, ChainVote, Description, Evidence, EvidenceVote};
use chain_tx::hash::B32;

/// One side of a double vote as the node holds it: the vote, its
/// aggregate's signature, and its signers by index in this chain's roster
/// list of the vote's day, `roster_len` entries, each with its count.
/// `foreign` is how many of its signers that list doesn't carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Side {
    pub vote: ChainVote,
    pub signature: [u8; 96],
    pub roster_len: u32,
    pub signers: Vec<(u32, u16)>,
    pub foreign: usize,
}

/// The kind-1 FAULTS item proving `key_id`'s double or surround vote from
/// `a` and `b`, with inline descriptions, the side whose vote's digest is
/// lower first. `None` when the pair belongs to the bundle path: a foreign
/// signer on either side, or an item past `max_bytes`, FAULTS' `maxBytes`
/// at the block's slot. `Err` when a side's signers no description can
/// carry (8.5's check 2 refusal).
pub fn double_vote(
    network_id: &B32,
    key_id: B32,
    a: &Side,
    b: &Side,
    max_bytes: u32,
) -> Result<Option<Vec<u8>>, Reject> {
    if a.foreign > 0 || b.foreign > 0 {
        return Ok(None);
    }
    let side = |s: &Side| -> Result<Box<EvidenceVote>, Reject> {
        Ok(Box::new(EvidenceVote {
            vote: s.vote,
            signature: s.signature,
            parts: vec![],
            desc: Description::of(s.roster_len, &s.signers, &[])?,
        }))
    };
    let (x, y) = if a.vote.digest(network_id) <= b.vote.digest(network_id) { (a, b) } else { (b, a) };
    let item = encode_fault_item(&Evidence::Votes { key_id, a: side(x)?, b: side(y)? })?;
    Ok((item.len() <= max_bytes as usize).then_some(item))
}
