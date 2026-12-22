//! Header chains to an anchor (P52 §3.3 step 1), on the real blocks
//! 26,165,479-26,165,482.

mod common;

use common::{altered, block, cutoff_headers, B_N};
use ethverify::schema::mainnet;
use ethverify::{verify_chain, verify_raw_links, Activation, Error, Header, Schedule, Schema, B256};

fn anchor() -> B256 {
    block(26_165_482).header.hash()
}

fn chain(headers: &[Header], anchor: B256) -> Result<(), Error> {
    verify_chain(headers, &Schedule::mainnet(), anchor)
}

#[test]
fn real_chain_links_to_its_anchor() {
    let headers = cutoff_headers();
    chain(&headers, anchor()).unwrap();
    // The anchor may be the parentHash of the last header's successor.
    chain(&headers[..2], block(26_165_481).header.parent_hash()).unwrap();
    // One header is a chain of one.
    chain(&headers[3..], anchor()).unwrap();
}

#[test]
fn wrong_anchor_fails() {
    let headers = cutoff_headers();
    let err = chain(&headers, headers[2].hash()).unwrap_err();
    assert!(matches!(err, Error::AnchorMismatch { .. }), "{err}");
    // A prefix does not reach the anchor.
    assert!(matches!(chain(&headers[..3], anchor()), Err(Error::AnchorMismatch { .. })));
}

#[test]
fn broken_parent_link_fails() {
    let h = cutoff_headers();
    // A header left out.
    let gap = [h[0].clone(), h[2].clone(), h[3].clone()];
    assert!(matches!(chain(&gap, anchor()), Err(Error::ParentHashMismatch { .. })));
    // Two headers swapped.
    let swapped = [h[0].clone(), h[2].clone(), h[1].clone(), h[3].clone()];
    assert!(matches!(chain(&swapped, anchor()), Err(Error::ParentHashMismatch { .. })));
    // A header with one field changed has another hash, so its child no longer links.
    let mut forged = h.clone();
    forged[1] = altered(&h[1], |f| f.gas_used += 1);
    assert!(matches!(chain(&forged, anchor()), Err(Error::ParentHashMismatch { number: 26_165_481, .. })));
    // A header whose parentHash is changed.
    let mut reparented = h.clone();
    reparented[2] = altered(&h[2], |f| f.parent_hash = B256::repeat_byte(0x65));
    let err = chain(&reparented, anchor()).unwrap_err();
    assert!(matches!(err, Error::ParentHashMismatch { number: 26_165_481, .. }), "{err}");
}

#[test]
fn numbers_and_timestamps_must_advance() {
    let last = block(26_165_482).header.clone();
    let child = |number: u64, timestamp: u64| {
        altered(&last, |f| {
            f.parent_hash = last.hash();
            f.number = number;
            f.timestamp = timestamp;
        })
    };
    let good = child(last.number() + 1, last.timestamp() + 12);
    chain(&[last.clone(), good.clone()], good.hash()).unwrap();

    let same_time = child(last.number() + 1, last.timestamp());
    let err = chain(&[last.clone(), same_time.clone()], same_time.hash()).unwrap_err();
    assert!(matches!(err, Error::TimestampNotIncreasing { .. }), "{err}");

    let skipped = child(last.number() + 2, last.timestamp() + 12);
    let err = chain(&[last.clone(), skipped.clone()], skipped.hash()).unwrap_err();
    assert!(matches!(err, Error::NumberNotConsecutive { .. }), "{err}");
}

/// P27 §2.5 rule 1: every header must be decoded under the schema the
/// schedule selects for its number and timestamp. Prague and Osaka share a
/// layout, so an Osaka block decodes under Prague; a chain of such headers
/// was accepted while only the schemas' order was checked.
#[test]
fn every_header_must_have_its_forks_schema() {
    let h = cutoff_headers();
    let as_prague: Vec<Header> = h.iter().map(|x| Header::decode(x.rlp(), Schema::Prague).unwrap()).collect();
    assert_eq!(as_prague.last().unwrap().hash(), anchor(), "same bytes, same hash");
    let err = chain(&as_prague, anchor()).unwrap_err();
    assert_eq!(err, Error::SchemaMismatch { number: 26_165_479, decoded: Schema::Prague, scheduled: Schema::Osaka });
    assert!(!err.is_unknown_format());

    // One mislabelled header in the middle is found too.
    let mut one = h.clone();
    one[2] = as_prague[2].clone();
    let err = chain(&one, anchor()).unwrap_err();
    assert!(matches!(err, Error::SchemaMismatch { number: B_N, .. }), "{err}");

    // A chain that steps back a fork, Osaka then Prague, is the same error.
    let back = [h[0].clone(), as_prague[1].clone()];
    let err = chain(&back, h[1].hash()).unwrap_err();
    assert!(matches!(err, Error::SchemaMismatch { number: 26_165_480, .. }), "{err}");

    // The check uses the caller's schedule: one that puts Amsterdam before
    // these blocks refuses their Osaka decoding.
    let amsterdam = Schedule::mainnet().with_entry(Activation::Timestamp(mainnet::OSAKA_TIME + 1), Schema::Amsterdam);
    let err = verify_chain(&h, &amsterdam.unwrap(), anchor()).unwrap_err();
    assert!(matches!(err, Error::SchemaMismatch { scheduled: Schema::Amsterdam, .. }), "{err}");
}

/// Linked headers the schedule has no schema for (past the horizon) are
/// authenticated, so they are UNKNOWN_FORMAT: a schema pause. Unlinked,
/// the same headers fail at the link first.
#[test]
fn linked_headers_without_a_schema_are_unknown_format() {
    let h = cutoff_headers();
    let horizon = Schedule::mainnet().with_horizon(h[2].timestamp());
    let err = verify_chain(&h, &horizon, anchor()).unwrap_err();
    assert!(err.is_unknown_format(), "{err}");
    let err = verify_chain(&h, &horizon, B256::ZERO).unwrap_err();
    assert!(matches!(err, Error::AnchorMismatch { .. }), "{err}");
}

#[test]
fn raw_links_reach_an_anchor_past_the_horizon() {
    let h = cutoff_headers();
    // Raw RLP of the last two blocks links to the anchor and yields the hash
    // the decoded prefix must end in.
    let raw = [h[2].rlp().as_ref(), h[3].rlp().as_ref()];
    let tail_anchor = verify_raw_links(&raw, anchor()).unwrap();
    assert_eq!(tail_anchor, h[1].hash());
    chain(&h[..2], tail_anchor).unwrap();

    // A successor of a format no schema decodes yet (here 23 fields) still
    // links by its hash and parentHash alone.
    let mut fields = h[3].fields().clone();
    fields.parent_hash = h[3].hash();
    fields.number += 1;
    fields.timestamp += 12;
    fields.block_access_list_hash = Some(B256::repeat_byte(0x1d));
    fields.slot_number = Some(13_000_000);
    let future = ethverify::alloy_rlp::encode(&fields);
    assert!(Header::decode_scheduled(&future, &Schedule::mainnet()).is_err());
    let future_hash = ethverify::alloy_primitives::keccak256(&future);
    let tail_anchor = verify_raw_links(&[&future], future_hash).unwrap();
    chain(&h, tail_anchor).unwrap();

    // The walk starts at the anchor: swapped headers end in the wrong one.
    let swapped = [h[3].rlp().as_ref(), h[2].rlp().as_ref()];
    assert!(matches!(verify_raw_links(&swapped, anchor()), Err(Error::AnchorMismatch { .. })));
    let gap = [h[1].rlp().as_ref(), h[3].rlp().as_ref()];
    assert!(matches!(verify_raw_links(&gap, anchor()), Err(Error::ParentHashMismatch { .. })));
    assert!(matches!(verify_raw_links(&raw, B256::ZERO), Err(Error::AnchorMismatch { .. })));
    // Junk that is not the anchor's header is the source's fault, not UNKNOWN_FORMAT.
    let err = verify_raw_links(&[&[0xc0][..]], anchor()).unwrap_err();
    assert!(matches!(err, Error::AnchorMismatch { .. }), "{err}");
}

#[test]
fn b_n_is_in_the_chain() {
    let h = cutoff_headers();
    assert_eq!(h[2].number(), B_N);
    assert_eq!(h.iter().map(Header::number).collect::<Vec<_>>(), common::CUTOFF_BLOCKS);
}
