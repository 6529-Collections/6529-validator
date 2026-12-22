//! Real mainnet headers: hashes, strict decoding and the fork schema.

mod support;

use ethverify_b::rlp::{self, ListBuilder};
use ethverify_b::{
    decode_authenticated_header, decode_header, keccak256, link_to_anchor, rebuild_header, Error, Fork, FormatError,
    HeaderError, HeaderLayout, Registry, SchemaError, Unauthenticated, MAINNET_HORIZON,
};
use support::*;

#[test]
fn real_headers_hash_to_the_reported_hashes() {
    let registry = Registry::mainnet();
    for n in CUTOFF_BLOCKS.iter().copied().chain([RECENT]) {
        let b = block(n);
        let d = rebuild_header(b.header.clone(), &b.reported_hash, &registry).expect("hash matches");
        assert_eq!(d.number(), n);
        assert_eq!(d.schema().fork, Fork::Bpo2, "2026 blocks are under BPO2");
        assert_eq!(d.schema().header, HeaderLayout::Prague21);
        // The bytes decode back to the same fields, hash first.
        let again = decode_authenticated_header(d.raw(), &b.reported_hash, &registry).unwrap();
        assert_eq!(again, d);
        assert_eq!(keccak256(d.raw()), b.reported_hash);
    }
}

#[test]
fn cutoff_block_hash_is_pinned() {
    // keccak256(rlp(header)) of B_N = 26,165,481, recomputed here.
    let d = block(CUTOFF_NUMBER).decoded();
    assert_eq!(*d.hash(), h32("0x9d8779ccd70cb8d384d4641c44da5c8a10a53bba62b87d2d4409ef2e4d898873"));
    assert_eq!(d.timestamp(), 1_791_676_799);
}

#[test]
fn a_changed_field_no_longer_hashes() {
    let registry = Registry::mainnet();
    let b = block(CUTOFF_NUMBER);
    let mut h = b.header.clone();
    h.state_root[31] ^= 1;
    assert!(matches!(rebuild_header(h, &b.reported_hash, &registry), Err(Error::HeaderHash { .. })));
    let mut h = b.header.clone();
    h.timestamp += 1;
    assert!(matches!(rebuild_header(h, &b.reported_hash, &registry), Err(Error::HeaderHash { .. })));
    // Received bytes are hashed before they are decoded.
    let mut raw = b.decoded().raw().to_vec();
    let last = raw.len() - 1;
    raw[last] ^= 1;
    assert!(matches!(decode_authenticated_header(&raw, &b.reported_hash, &registry), Err(Error::HeaderHash { .. })));
}

/// Rebuilds a header list from its items, with `edit` applied to them.
fn reencode(raw: &[u8], edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    let item = rlp::decode(raw).unwrap();
    let mut items: Vec<Vec<u8>> = item.list().unwrap().iter().map(|i| i.raw().to_vec()).collect();
    edit(&mut items);
    let mut l = ListBuilder::new();
    for i in &items {
        l.raw(i);
    }
    l.finish()
}

#[test]
fn strict_decoding_rejects_every_p27_variant() {
    // P27 §12: a field more or fewer, a 0- or 255-byte bloom, a non-canonical
    // integer and a trailing byte are all UNKNOWN_FORMAT once authenticated.
    let registry = Registry::mainnet();
    let raw = block(CUTOFF_NUMBER).decoded().raw().to_vec();
    assert!(decode_header(&raw, &registry).is_ok());

    let added = reencode(&raw, |f| f.push(rlp::bytes(&[0x11; 32])));
    let removed = reencode(&raw, |f| {
        f.pop();
    });
    let bloom0 = reencode(&raw, |f| f[6] = rlp::bytes(&[]));
    let bloom255 = reencode(&raw, |f| f[6] = rlp::bytes(&[0xff; 255]));
    let bloom257 = reencode(&raw, |f| f[6] = rlp::bytes(&[0xff; 257]));
    let leading_zero = reencode(&raw, |f| {
        let n = rlp::decode(&f[8]).unwrap().bytes().unwrap().to_vec();
        let mut padded = vec![0u8];
        padded.extend(n);
        f[8] = rlp::bytes(&padded);
    });
    let gas_zero_byte = reencode(&raw, |f| f[10] = vec![0x00]);
    let hash_short = reencode(&raw, |f| f[0] = rlp::bytes(&[0x22; 31]));
    let list_field = reencode(&raw, |f| f[13] = ListBuilder::new().bytes(&[0x33; 32]).finish());
    let mut trailing = raw.clone();
    trailing.push(0x00);
    let long_form = {
        // The same list behind a length prefix padded with a zero byte.
        let item = rlp::decode(&raw).unwrap();
        let payload_len = item.list().unwrap().iter().map(|i| i.raw().len()).sum::<usize>();
        let mut v = vec![0xfa, 0x00]; // length in 3 bytes with a leading zero
        v.extend_from_slice(&(payload_len as u16).to_be_bytes());
        v.extend_from_slice(&raw[raw.len() - payload_len..]);
        v
    };

    let cases: Vec<(&str, Vec<u8>, FormatError)> = vec![
        ("field added", added, FormatError::FieldCount { fork: Fork::Bpo2, expected: 21, actual: 22 }),
        ("field removed", removed, FormatError::FieldCount { fork: Fork::Bpo2, expected: 21, actual: 20 }),
        ("0-byte bloom", bloom0, FormatError::BloomLength { actual: 0 }),
        ("255-byte bloom", bloom255, FormatError::BloomLength { actual: 255 }),
        ("257-byte bloom", bloom257, FormatError::BloomLength { actual: 257 }),
        (
            "number with a leading zero",
            leading_zero,
            FormatError::Field { index: 8, error: rlp::RlpError::NonCanonicalInteger },
        ),
        ("gasUsed as 0x00", gas_zero_byte, FormatError::Field { index: 10, error: rlp::RlpError::NonCanonicalInteger }),
        (
            "31-byte parent hash",
            hash_short,
            FormatError::Field { index: 0, error: rlp::RlpError::WrongLength { expected: 32, actual: 31 } },
        ),
        ("list as mixHash", list_field, FormatError::Field { index: 13, error: rlp::RlpError::ExpectedBytes }),
        ("trailing byte", trailing, FormatError::Rlp(rlp::RlpError::TrailingBytes)),
        ("long-form length with leading zero", long_form, FormatError::Rlp(rlp::RlpError::NonCanonicalLength)),
    ];
    for (name, bytes, expected) in cases {
        // Unauthenticated, the failure is only a decoding failure...
        assert_eq!(decode_header(&bytes, &registry).unwrap_err(), HeaderError::Format(expected), "{name}");
        // ...under its own (authenticated) hash it is UNKNOWN_FORMAT...
        let err = decode_authenticated_header(&bytes, &keccak256(&bytes), &registry).unwrap_err();
        assert_eq!(err, Error::Format(expected), "{name}");
        assert!(err.is_unknown_format(), "{name}");
        // ...and under the real hash it fails authentication: a source fault.
        let err = decode_authenticated_header(&bytes, &keccak256(&raw), &registry).unwrap_err();
        assert!(matches!(err, Error::HeaderHash { .. }), "{name}");
        assert!(!err.is_unknown_format(), "{name}");
    }
}

#[test]
fn a_lying_source_cannot_start_a_schema_pause() {
    // The HIGH finding. JSON fields are unauthenticated: whatever shape a
    // source claims for a real block, the result is a source fault, never
    // UNKNOWN_FORMAT. Before the fix the first case was FieldPresence and
    // the third BeyondHorizon, both UNKNOWN_FORMAT.
    let registry = Registry::mainnet();
    let b = block(CUTOFF_NUMBER);

    // Amsterdam's two fields added to a Prague header.
    let mut extra = b.header.clone();
    extra.block_access_list_hash = Some([0x44; 32]);
    extra.slot_number = Some(1);
    // requestsHash dropped (a valid Cancun layout, so it hashes, wrongly).
    let mut missing = b.header.clone();
    missing.requests_hash = None;
    // A timestamp at the horizon; a pre-merge number.
    let mut late = b.header.clone();
    late.timestamp = MAINNET_HORIZON;
    let mut early = b.header.clone();
    early.number = 100;
    for (what, h) in [("extra", extra), ("missing", missing), ("late", late), ("early", early)] {
        let err = rebuild_header(h, &b.reported_hash, &registry).unwrap_err();
        assert!(matches!(err, Error::HeaderHash { .. }), "{what}: {err:?}");
        assert!(!err.is_unknown_format(), "{what}");
    }
    // A field gap has no encoding at all.
    let mut gap = b.header.clone();
    gap.withdrawals_root = None;
    assert_eq!(gap.layout(), None);
    let err = rebuild_header(gap, &b.reported_hash, &registry).unwrap_err();
    assert_eq!(err, Error::Unauthenticated(Unauthenticated::HeaderFields));
    assert!(!err.is_unknown_format());
}

#[test]
fn amsterdam_only_when_selected() {
    // No mainnet block has the Amsterdam layout yet, so this is a synthetic
    // header on the real one's fields: the 23-field encoding decodes only
    // under a registry that selects Amsterdam, and a 21-field header no
    // longer decodes once Amsterdam is active.
    let real = block(CUTOFF_NUMBER).decoded();
    let ts = real.timestamp();
    let selected = Registry::mainnet().with_amsterdam(ts).unwrap();
    let mut h = real.header().clone();
    h.block_access_list_hash = Some(keccak256(&[0xc0]));
    h.slot_number = Some(13_500_000);
    let schema = *selected.select(h.number, h.timestamp).unwrap();
    assert_eq!(schema.fork, Fork::Amsterdam);
    let raw = h.encode(&schema).unwrap();
    assert_eq!(rlp::decode(&raw).unwrap().list().unwrap().len(), 23);
    let d = decode_header(&raw, &selected).unwrap();
    assert_eq!(d.header, h);
    assert_eq!(
        decode_header(&raw, &Registry::mainnet()).unwrap_err(),
        HeaderError::Format(FormatError::FieldCount { fork: Fork::Bpo2, expected: 21, actual: 23 })
    );
    assert_eq!(
        decode_header(real.raw(), &selected).unwrap_err(),
        HeaderError::Format(FormatError::FieldCount { fork: Fork::Amsterdam, expected: 23, actual: 21 })
    );
    // One second earlier the real header is still BPO2.
    let later = Registry::mainnet().with_amsterdam(ts + 1).unwrap();
    assert_eq!(decode_header(real.raw(), &later).unwrap().schema.fork, Fork::Bpo2);
}

#[test]
fn horizon_stops_decoding_but_not_the_hash_walk() {
    let raws = cutoff_raw_headers();
    let anchor = keccak256(raws.last().unwrap());
    let ts = block(CUTOFF_BLOCKS[3]).header.timestamp;
    let registry = Registry::mainnet().with_horizon(ts);
    // The newest header is at the horizon: refused whatever its shape...
    let err = decode_authenticated_header(raws.last().unwrap(), &anchor, &registry).unwrap_err();
    assert_eq!(err, Error::Schema(SchemaError::BeyondHorizon { timestamp: ts, horizon: ts }));
    assert!(err.is_unknown_format());
    assert!(decode_header(&raws[2], &registry).is_ok());
    // ...but the walk to the anchor may still hash it (P52 TP11).
    assert_eq!(link_to_anchor(&raws, &anchor).unwrap().len(), 4);
}

#[test]
fn the_default_horizon_refuses_a_same_shape_header_after_it() {
    // P52 TP11 by default: a real BPO2-shaped header restamped at the
    // horizon is refused by Registry::mainnet(), however well it decodes
    // otherwise.
    let real = block(CUTOFF_NUMBER).decoded();
    let mut h = real.header().clone();
    h.timestamp = MAINNET_HORIZON;
    let raw = h.encode_present().unwrap();
    let err = decode_authenticated_header(&raw, &keccak256(&raw), &Registry::mainnet()).unwrap_err();
    assert_eq!(err, Error::Schema(SchemaError::BeyondHorizon { timestamp: MAINNET_HORIZON, horizon: MAINNET_HORIZON }));
    h.timestamp = MAINNET_HORIZON - 1;
    let raw = h.encode_present().unwrap();
    assert!(decode_authenticated_header(&raw, &keccak256(&raw), &Registry::mainnet()).is_ok());
}
