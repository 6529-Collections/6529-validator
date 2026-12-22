//! Decode the store, the committee's leaf and the list proof (catalogue ST.6).

use super::{Check, Refusal, B32, ZERO32};
use chain_tx::{
    hash::{keccak256, Abi},
    standing::{frozen, Version},
};

const MAX_TICKETS: usize = 2_048;
const MAX_SIGNED_LEAF: usize = 2_392 + 4 + 96;
const MAX_INCLUSION: usize = 4 + 32 + 4 + 4 + 32 * 32;

pub(super) struct Leaf<'a> {
    pub store: B32,
    pub champion: B32,
    pub wake: u64,
    pub prior_wake: B32,
    pub prior_store: B32,
    pub version: Version,
    pub hash: B32,
    pub signature: [u8; 96],
    pub minute: u32,
    pub poster: B32,
    pub index: u32,
    pub path: &'a [u8],
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Check<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Refusal::Encoding)?;
        self.0 = tail;
        Ok(head)
    }

    fn bytes<const N: usize>(&mut self) -> Check<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Refusal::Encoding)
    }

    fn number(&mut self) -> Check<u32> {
        Ok(u32::from_be_bytes(self.bytes()?))
    }

    fn var(&mut self, limit: usize) -> Check<&'a [u8]> {
        let n = self.number()? as usize;
        if n > limit {
            return Err(Refusal::Encoding);
        }
        self.take(n)
    }

    fn finish(self) -> Check<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Refusal::Encoding)
        }
    }
}

pub(super) fn parse(body: &[u8]) -> Check<Leaf<'_>> {
    let mut data = Cursor(body);
    let store = data.bytes()?;
    if store == ZERO32 {
        return Err(Refusal::Encoding);
    }
    let signed = data.var(MAX_SIGNED_LEAF)?;
    let mut leaf = Cursor(signed);
    let champion = leaf.bytes()?;
    let wake = u64::from_be_bytes(leaf.bytes()?);
    let prior_wake = leaf.bytes()?;
    leaf.take(3 * 32)?; // memory, wave and act roots
    let remaining = leaf.0;
    leaf.var(64)?;
    leaf.take(32 + 8)?;
    let version = frozen(&remaining[..remaining.len() - leaf.0.len()]).map_err(|_| Refusal::Version)?;
    let prior_store = leaf.bytes()?;
    leaf.take(32)?; // receipts root
    leaf.var(MAX_TICKETS)?;
    let ce = &signed[..signed.len() - leaf.0.len()];
    let hash = Abi::tagged("6529.AI.WakeLeaf.v1").bytes32(&keccak256(ce)).hash();
    let signature = leaf.var(96)?.try_into().map_err(|_| Refusal::Encoding)?;
    leaf.finish()?;

    let mut proof = Cursor(data.var(MAX_INCLUSION)?);
    data.finish()?;
    let minute = proof.number()?;
    let poster = proof.bytes()?;
    let index = proof.number()?;
    let count = proof.number()?;
    if count > 32 {
        return Err(Refusal::Encoding);
    }
    let path = proof.take(count as usize * 32)?;
    proof.finish()?;
    Ok(Leaf { store, champion, wake, prior_wake, prior_store, version, hash, signature, minute, poster, index, path })
}

// P28 section 3.3 promotes an odd last leaf unchanged. It consumes no sibling.
pub(super) fn root(node: B32, pos: u32, total: u32, path: &[u8]) -> Check<B32> {
    list("6529.AI.ChampionRoot.v1", node, pos, total, path)
}

pub(super) fn list(tag: &str, mut node: B32, mut pos: u32, total: u32, path: &[u8]) -> Check<B32> {
    let mut width = total;
    if pos >= width || path.len() > 32 * 32 || !path.len().is_multiple_of(32) {
        return Err(Refusal::Anchor);
    }
    let mut hashes = path.chunks_exact(32);
    while width > 1 {
        let right = pos & 1 == 1;
        if right || pos + 1 < width {
            let other: B32 = hashes.next().ok_or(Refusal::Anchor)?.try_into().map_err(|_| Refusal::Anchor)?;
            let (l, r) = if right { (other, node) } else { (node, other) };
            node = Abi::tagged("6529.MerkleNode.v1").bytes32(&l).bytes32(&r).hash();
        }
        width = width.div_ceil(2);
        pos /= 2;
    }
    if hashes.next().is_some() {
        return Err(Refusal::Anchor);
    }
    Ok(Abi::tagged(tag).uint(total.into()).bytes32(&node).hash())
}
