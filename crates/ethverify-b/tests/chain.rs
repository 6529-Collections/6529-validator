//! Header chains linked to an anchor: the real chain verifies, broken ones fail.

mod support;

use ethverify_b::{
    decode_authenticated_header, keccak256, link_to_anchor, verify_chain, verify_chain_to_anchor, ChainError, Error,
    Hash32, Header, Registry,
};
use support::*;

fn anchor_of(raws: &[Vec<u8>]) -> Hash32 {
    // In the validator the anchor is a finalized hash from its own light
    // client; here it is the hash of block 26,165,482, which is also the
    // provider's reported value (checked below).
    keccak256(raws.last().unwrap())
}

#[test]
fn real_chain_links_to_its_anchor() {
    let raws = cutoff_raw_headers();
    let anchor = anchor_of(&raws);
    assert_eq!(anchor, block(CUTOFF_BLOCKS[3]).reported_hash);
    let headers = verify_chain(&raws, &anchor, &Registry::mainnet()).unwrap();
    assert_eq!(headers.len(), 4);
    for (d, &n) in headers.iter().zip(CUTOFF_BLOCKS.iter()) {
        assert_eq!(d.number(), n);
        assert_eq!(*d.hash(), block(n).reported_hash);
    }
    for pair in headers.windows(2) {
        assert_eq!(pair[1].header().parent_hash, *pair[0].hash());
    }
    // A single header is a chain of one.
    assert_eq!(verify_chain(&raws[3..], &anchor, &Registry::mainnet()).unwrap().len(), 1);
}

#[test]
fn broken_chains_fail() {
    let registry = Registry::mainnet();
    let raws = cutoff_raw_headers();
    let anchor = anchor_of(&raws);

    // Wrong anchor.
    let err = verify_chain(&raws, &[0u8; 32], &registry).unwrap_err();
    assert!(matches!(err, Error::Chain(ChainError::Anchor { .. })));

    // Missing middle header.
    let gap = vec![raws[0].clone(), raws[2].clone(), raws[3].clone()];
    assert_eq!(verify_chain(&gap, &anchor, &registry).unwrap_err(), Error::Chain(ChainError::Link { index: 0 }));

    // Two headers swapped.
    let swapped = vec![raws[1].clone(), raws[0].clone(), raws[2].clone(), raws[3].clone()];
    assert_eq!(verify_chain(&swapped, &anchor, &registry).unwrap_err(), Error::Chain(ChainError::Link { index: 1 }));

    // A duplicated header.
    let dup = vec![raws[0].clone(), raws[1].clone(), raws[1].clone(), raws[2].clone(), raws[3].clone()];
    assert_eq!(verify_chain(&dup, &anchor, &registry).unwrap_err(), Error::Chain(ChainError::Link { index: 1 }));

    // One byte flipped in the middle header (inside withdrawalsRoot) breaks its link.
    let mut flipped = raws.clone();
    let pos = flipped[1].len() - 100;
    flipped[1][pos] ^= 0x01;
    assert_eq!(verify_chain(&flipped, &anchor, &registry).unwrap_err(), Error::Chain(ChainError::Link { index: 1 }));

    // The newest header altered: it no longer hashes to the anchor.
    let mut tip = raws.clone();
    let pos = tip[3].len() - 5;
    tip[3][pos] ^= 0x80;
    assert!(matches!(verify_chain(&tip, &anchor, &registry), Err(Error::Chain(ChainError::Anchor { .. }))));

    // Nothing to verify.
    let none: Vec<Vec<u8>> = Vec::new();
    assert_eq!(verify_chain(&none, &anchor, &registry).unwrap_err(), Error::Chain(ChainError::Empty));
}

/// A header on top of `parent`, with one field changed by `edit`.
fn child_of(parent: &ethverify_b::VerifiedHeader, edit: impl FnOnce(&mut Header)) -> Vec<u8> {
    let mut h = parent.header().clone();
    h.parent_hash = *parent.hash();
    h.number += 1;
    h.timestamp += 12;
    edit(&mut h);
    h.encode(parent.schema()).unwrap()
}

#[test]
fn descent_from_a_real_block_is_not_enough() {
    // Anyone can build a well-formed child of a real block (P52 TP3). It links
    // to the real block, but not to the anchor.
    let registry = Registry::mainnet();
    let raws = cutoff_raw_headers();
    let anchor = anchor_of(&raws);
    let real = block(CUTOFF_BLOCKS[2]).decoded();
    let fake = child_of(&real, |_| {});
    let forged = vec![raws[2].clone(), fake.clone()];
    // Linked to its own hash it verifies, which is why only the anchor counts.
    assert!(verify_chain(&forged, &keccak256(&fake), &registry).is_ok());
    assert!(matches!(verify_chain(&forged, &anchor, &registry), Err(Error::Chain(ChainError::Anchor { .. }))));
    let mut with_fake = raws[..3].to_vec();
    with_fake.push(fake);
    assert!(matches!(link_to_anchor(&with_fake, &anchor), Err(Error::Chain(ChainError::Anchor { .. }))));
}

#[test]
fn numbers_and_timestamps_are_checked_after_the_links() {
    let registry = Registry::mainnet();
    let real = block(CUTOFF_BLOCKS[0]).decoded();

    let skip = child_of(&real, |h| h.number += 1);
    let err = verify_chain(&[real.raw().to_vec(), skip.clone()], &keccak256(&skip), &registry).unwrap_err();
    assert_eq!(err, Error::Chain(ChainError::Number { index: 0 }));

    let same_time = child_of(&real, |h| h.timestamp -= 12);
    let err = verify_chain(&[real.raw().to_vec(), same_time.clone()], &keccak256(&same_time), &registry).unwrap_err();
    assert_eq!(err, Error::Chain(ChainError::Timestamp { index: 0 }));

    let earlier = child_of(&real, |h| h.timestamp -= 13);
    let err = verify_chain(&[real.raw().to_vec(), earlier.clone()], &keccak256(&earlier), &registry).unwrap_err();
    assert_eq!(err, Error::Chain(ChainError::Timestamp { index: 0 }));
}

#[test]
fn an_authenticated_header_that_fails_its_schema_is_unknown_format() {
    // A linked header with 22 fields: authenticated by the link, then refused
    // as UNKNOWN_FORMAT (a schema pause), not as a source fault.
    let registry = Registry::mainnet();
    let real = block(CUTOFF_BLOCKS[0]).decoded();
    let mut h = real.header().clone();
    h.parent_hash = *real.hash();
    h.number += 1;
    h.timestamp += 12;
    let mut l = ethverify_b::rlp::ListBuilder::new();
    let encoded = h.encode(real.schema()).unwrap();
    for item in ethverify_b::rlp::decode(&encoded).unwrap().list().unwrap() {
        l.raw(item.raw());
    }
    l.bytes(&[0x55; 32]);
    let child = l.finish();
    let err = verify_chain(&[real.raw().to_vec(), child.clone()], &keccak256(&child), &registry).unwrap_err();
    assert!(err.is_unknown_format(), "{err:?}");
    // The link-only walk still accepts it: it reads nothing but parentHash.
    assert!(link_to_anchor(&[real.raw().to_vec(), child.clone()], &keccak256(&child)).is_ok());
}

#[test]
fn the_walk_to_the_anchor_may_pass_the_horizon() {
    // P52 TP11 with the horizon on by default: once the anchor is past it,
    // decoding every header to the anchor fails, but a segment inside the
    // horizon still verifies, with the later headers only hash-linked.
    let raws = cutoff_raw_headers();
    let anchor = anchor_of(&raws);
    let horizon = block(CUTOFF_BLOCKS[3]).header.timestamp;
    let registry = Registry::mainnet().with_horizon(horizon);
    let err = verify_chain(&raws, &anchor, &registry).unwrap_err();
    assert!(matches!(err, Error::Schema(_)), "{err:?}");
    let segment = verify_chain_to_anchor(&raws[..3], &raws[3..], &anchor, &registry).unwrap();
    assert_eq!(segment.len(), 3);
    assert_eq!(segment[2].number(), CUTOFF_NUMBER);
    // The links are still checked through to the anchor.
    let mut broken = raws[3].clone();
    let pos = broken.len() - 5;
    broken[pos] ^= 0x80;
    assert!(matches!(
        verify_chain_to_anchor(&raws[..3], &[broken], &anchor, &registry),
        Err(Error::Chain(ChainError::Anchor { .. }))
    ));
    assert!(matches!(
        verify_chain_to_anchor(&raws[..2], &raws[3..], &anchor, &registry),
        Err(Error::Chain(ChainError::Link { index: 1 }))
    ));
}

#[test]
fn parents_are_authenticated_by_their_children() {
    let registry = Registry::mainnet();
    let raws = cutoff_raw_headers();
    let tip = decode_authenticated_header(&raws[3], &anchor_of(&raws), &registry).unwrap();
    let parent = tip.parent(&raws[2], &registry).unwrap();
    assert_eq!(parent.number(), CUTOFF_NUMBER);
    assert!(matches!(tip.parent(&raws[1], &registry), Err(Error::HeaderHash { .. })));
}
