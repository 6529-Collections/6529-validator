//! Contiguous header chains linked to an anchor hash.
//!
//! The anchor is a hash the caller already trusts: under D118, a finalized
//! execution block hash from the validator's own beacon light client; in a
//! proof, a hash Ethereum returns at verification (P52 TP2). Descent from an
//! older hash is never enough, since anyone can build headers on top of a
//! real block; only the forward link to the anchor makes headers Ethereum's
//! (P52 TP3). The walk therefore starts at the anchor and moves back, so each
//! header is authenticated before anything in it is read.

use crate::error::{authenticated_header, ChainError, Error};
use crate::fork::Registry;
use crate::header::{decode_header, raw_parent_hash, VerifiedHeader};
use crate::keccak::keccak256;
use crate::types::Hash32;

/// Checks hash links only: the newest header hashes to `anchor`, and each
/// header hashes to the parent hash of the next. Headers are oldest first.
/// Nothing but the parent hash is read, so this works for any layout,
/// including headers past a fork horizon. Returns each header's hash.
pub fn link_to_anchor<T: AsRef<[u8]>>(raw_headers: &[T], anchor: &Hash32) -> Result<Vec<Hash32>, Error> {
    let last = raw_headers.len().checked_sub(1).ok_or(ChainError::Empty)?;
    let mut hashes = vec![[0u8; 32]; raw_headers.len()];
    hashes[last] = keccak256(raw_headers[last].as_ref());
    if hashes[last] != *anchor {
        return Err(ChainError::Anchor { expected: *anchor, actual: hashes[last] }.into());
    }
    for i in (0..last).rev() {
        // Header i + 1 is authenticated, so a parent hash it does not hold
        // in the one form every layout shares is UNKNOWN_FORMAT.
        let parent = raw_parent_hash(raw_headers[i + 1].as_ref()).map_err(Error::Format)?;
        hashes[i] = keccak256(raw_headers[i].as_ref());
        if hashes[i] != parent {
            return Err(ChainError::Link { index: i }.into());
        }
    }
    Ok(hashes)
}

/// Verifies a contiguous chain, oldest first, ending in the header whose
/// hash is `anchor`: hash links first, then strict decoding of every header
/// under its schema, consecutive numbers and strictly increasing timestamps
/// (P26 §4.2: a header set in which timestamps do not increase is invalid).
/// A decoding failure here is UNKNOWN_FORMAT, since every header is
/// authenticated before it is decoded. Every header is decoded, so the
/// anchor must be inside the fork horizon; [`verify_chain_to_anchor`] walks
/// to an anchor past it.
pub fn verify_chain<T: AsRef<[u8]>>(
    raw_headers: &[T],
    anchor: &Hash32,
    registry: &Registry,
) -> Result<Vec<VerifiedHeader>, Error> {
    verify_chain_to_anchor::<T, T>(raw_headers, &[], anchor, registry)
}

/// Verifies `segment`, a contiguous chain oldest first, through `to_anchor`,
/// the headers that follow it up to the one whose hash is `anchor`. Every
/// header is hash-linked, but only the segment's are decoded and checked as
/// [`verify_chain`] does; the headers to the anchor are read for their
/// parent hash alone. This is P52 TP11's exception: the walk to an anchor
/// may pass the fork horizon, so a segment inside the horizon (a cycle's
/// blocks through B_N + 1) verifies against a later anchor.
pub fn verify_chain_to_anchor<T: AsRef<[u8]>, U: AsRef<[u8]>>(
    segment: &[T],
    to_anchor: &[U],
    anchor: &Hash32,
    registry: &Registry,
) -> Result<Vec<VerifiedHeader>, Error> {
    let all: Vec<&[u8]> = segment.iter().map(AsRef::as_ref).chain(to_anchor.iter().map(AsRef::as_ref)).collect();
    link_to_anchor(&all, anchor)?;
    let headers: Vec<VerifiedHeader> = segment
        .iter()
        .map(|raw| decode_header(raw.as_ref(), registry).map(VerifiedHeader::authenticated))
        .collect::<Result<_, _>>()
        .map_err(authenticated_header)?;
    for (i, pair) in headers.windows(2).enumerate() {
        let (a, b) = (pair[0].header(), pair[1].header());
        if a.number.checked_add(1) != Some(b.number) {
            return Err(ChainError::Number { index: i }.into());
        }
        if b.timestamp <= a.timestamp {
            return Err(ChainError::Timestamp { index: i }.into());
        }
    }
    Ok(headers)
}
