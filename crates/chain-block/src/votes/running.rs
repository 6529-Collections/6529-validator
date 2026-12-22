//! A vote message's running sum for one committee: what a node keeps of
//! the vote pieces it checked, to forward them (8.8) and to merge them into
//! its own blocks' VOTES (`merge`). The coordinator's ruling on the P53
//! review's Medium 3:
//!
//! - **A piece that brings no signer the sum lacks** is not added, and the
//!   node doesn't forward it. A signer the sum lacks is a member whose
//!   count is 0 in the sum and above 0 in the piece. So a scaled copy of
//!   one member (its count times m, its signature times m) adds once, as
//!   that member's first piece, and every copy after it is dropped: copies
//!   can't fill the forward bound ahead of honest signers.
//! - **16-bit counts,** as in a VOTES item: honest sums go on adding past a
//!   member's 255 (a scaled copy at 254 and honest pieces after it).
//! - **Sent as 8-bit pieces.** A BLS signature can't be divided by a
//!   count, so a sum whose count passed 255 can't be cut from its own
//!   signature. The sum keeps its parts instead: each piece it adds is
//!   summed, first fit in the order added, into the first part where every
//!   member's count stays at most 255, or starts a new part. Each part is
//!   an 8-bit piece whose signature is the sum of its pieces', so it
//!   verifies for its own counts; the parts add up to the sum. While every
//!   count is at most 255 there is one part, the sum itself. `to_send`
//!   gives the parts. At most `MAX_PARTS`, the forward bound: a piece that
//!   would start a part past it is not added (`Full`), and so the counts
//!   stay below 32 x 255, inside 16 bits.
//!
//! Pure: the node's vote shell keeps one `Running` for each (voteDigest,
//! committee) while the vote can be included, and checks each piece
//! (`votes::check_piece`) before it offers it.

use chain_tx::consensus::CommitteeAggregate;

use super::{add_counts, SigSum};

/// The parts a running sum keeps at most: 8.8's forward bound of 32.
pub const MAX_PARTS: usize = 32;

/// The largest count an 8-bit piece carries.
const PIECE_MAX: u16 = u8::MAX as u16;

/// One (vote message, committee)'s running sum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Running {
    counts: Vec<u16>,
    signature: [u8; 96],
    parts: Vec<CommitteeAggregate>,
}

/// What became of a piece offered to a running sum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Took {
    /// Added: it brought at least one signer the sum lacked.
    Added,
    /// Not added: every member it counts the sum counts already.
    NothingNew,
    /// Not added: it fits no part and the sum holds `MAX_PARTS`.
    Full,
    /// Not added: a member's count would pass 65,535, which `MAX_PARTS`
    /// keeps from happening.
    PastCount,
    /// Not added: its committee's size or its message differs from the
    /// sum's. The shell's own error.
    Other,
    /// Not added: its signature and the sum's add to no signature (the
    /// point at infinity, or a summand that doesn't decode).
    NoSum,
}

impl Running {
    /// A sum from its first piece, which must count at least one member.
    pub fn new(first: &CommitteeAggregate) -> Option<Running> {
        if first.counts.iter().all(|&c| c == 0) {
            return None;
        }
        Some(Running {
            counts: first.counts.iter().map(|&c| u16::from(c)).collect(),
            signature: first.signature,
            parts: vec![first.clone()],
        })
    }

    /// Offers `piece`, one of the sum's message and committee, checked.
    pub fn add(&mut self, piece: &CommitteeAggregate, sigs: &dyn SigSum) -> Took {
        let first = &self.parts[0];
        if (piece.vote, piece.committee) != (first.vote, first.committee) || piece.counts.len() != self.counts.len() {
            return Took::Other;
        }
        if !piece.counts.iter().zip(&self.counts).any(|(&p, &s)| p > 0 && s == 0) {
            return Took::NothingNew;
        }
        let mut counts = self.counts.clone();
        if !add_counts(&mut counts, &piece.counts) {
            return Took::PastCount;
        }
        let fits = |part: &CommitteeAggregate| {
            part.counts.iter().zip(&piece.counts).all(|(&a, &b)| u16::from(a) + u16::from(b) <= PIECE_MAX)
        };
        let at = self.parts.iter().position(fits);
        if at.is_none() && self.parts.len() >= MAX_PARTS {
            return Took::Full;
        }
        let Some(signature) = sigs.sum(&[&self.signature, &piece.signature]) else {
            return Took::NoSum;
        };
        let part = match at {
            Some(i) => {
                let p = &self.parts[i];
                let Some(s) = sigs.sum(&[&p.signature, &piece.signature]) else {
                    return Took::NoSum;
                };
                let c = p.counts.iter().zip(&piece.counts).map(|(&a, &b)| a + b).collect();
                Some((i, CommitteeAggregate { counts: c, signature: s, ..p.clone() }))
            }
            None => None,
        };
        match part {
            Some((i, p)) => self.parts[i] = p,
            None => self.parts.push(piece.clone()),
        }
        self.counts = counts;
        self.signature = signature;
        Took::Added
    }

    /// Its counts, a member of the committee each.
    pub fn counts(&self) -> &[u16] {
        &self.counts
    }

    /// The sum of its pieces' signatures.
    pub fn signature(&self) -> &[u8; 96] {
        &self.signature
    }

    /// The sum as 8-bit pieces to send, and to merge: its parts, each at
    /// most 255 a member, which add up to the sum. One part, the sum
    /// itself, while every count is at most 255.
    pub fn to_send(&self) -> &[CommitteeAggregate] {
        &self.parts
    }
}

#[cfg(test)]
mod tests;
