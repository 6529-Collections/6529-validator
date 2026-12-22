//! Header decoding and hashing under explicit schemas (P27 §2.5), on real
//! mainnet headers and the proof fixture's local devnet header.

mod common;

use common::{block, devnet_schedule, fixture, rlp_items, rlp_list, PROOF_FIXTURE, RECEIPT_BLOCKS};
use ethverify::alloy_primitives::keccak256;
use ethverify::json::{header_from_json, header_from_json_scheduled};
use ethverify::schema::mainnet;
use ethverify::{Activation, Error, Header, Schedule, Schema, B256};
use serde_json::{json, Value};

fn real_header_jsons() -> Vec<Value> {
    RECEIPT_BLOCKS.iter().map(|&n| block(n).header_json.clone()).collect()
}

fn json_hash(v: &Value) -> B256 {
    v["hash"].as_str().unwrap().parse().unwrap()
}

fn json_u64(v: &Value, key: &str) -> u64 {
    u64::from_str_radix(v[key].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// A format failure on data no hash has vouched for: the source's fault,
/// never UNKNOWN_FORMAT.
fn assert_unauthenticated(result: Result<Header, Error>, what: &str) {
    match result {
        Err(e @ Error::UnauthenticatedFormat(_)) => assert!(!e.is_unknown_format(), "{what}: {e}"),
        other => panic!("{what}: expected an unauthenticated format error, got {other:?}"),
    }
}

#[test]
fn every_real_header_hash_matches() {
    let headers = real_header_jsons();
    assert_eq!(headers.len(), 5);
    for v in &headers {
        let h = header_from_json_scheduled(v, &Schedule::mainnet()).unwrap();
        assert_eq!(h.hash(), json_hash(v));
        assert_eq!(h.number(), json_u64(v, "number"));
        assert_eq!(h.timestamp(), json_u64(v, "timestamp"));
        assert_eq!(h.receipts_root(), v["receiptsRoot"].as_str().unwrap().parse::<B256>().unwrap());
        assert_eq!(h.transactions_root(), v["transactionsRoot"].as_str().unwrap().parse::<B256>().unwrap());
        // Every fixture is from October 2026, after Osaka (Fusaka) activated.
        assert!(h.timestamp() >= mainnet::OSAKA_TIME);
        assert_eq!(h.schema(), Schema::Osaka);
        assert_eq!(h.fields().block_access_list_hash, None);
        // The rebuilt RLP decodes strictly, and by schedule, to the same header.
        assert_eq!(Header::decode(h.rlp(), Schema::Osaka).unwrap(), h);
        assert_eq!(Header::decode_scheduled(h.rlp(), &Schedule::mainnet()).unwrap(), h);
        assert_eq!(Header::decode_linked(h.rlp(), &Schedule::mainnet(), json_hash(v)).unwrap(), h);
    }
}

/// The proof fixture's devnet header (every fork to Osaka from its
/// genesis) hashes to its hash under the devnet's schedule. Its number is
/// below London's, but forks from Shanghai on activate by timestamp, so
/// mainnet's schedule reads it as Osaka too.
#[test]
fn the_devnet_header_reads_under_its_own_schedule() {
    let v = fixture(PROOF_FIXTURE)["header"].clone();
    let h = header_from_json_scheduled(&v, &devnet_schedule()).unwrap();
    assert_eq!(h.hash(), json_hash(&v));
    assert_eq!((h.number(), h.schema()), (json_u64(&v, "number"), Schema::Osaka));
    assert!(h.number() < mainnet::LONDON_BLOCK && h.timestamp() >= mainnet::OSAKA_TIME);
    assert_eq!(Header::decode_linked(h.rlp(), &devnet_schedule(), json_hash(&v)).unwrap(), h);
    assert_eq!(Header::decode_linked(h.rlp(), &Schedule::mainnet(), json_hash(&v)).unwrap(), h);
}

#[test]
fn schema_is_explicit_not_guessed_from_shape() {
    let h = &block(common::B_N).header;
    // Prague has the same 21 fields as Osaka: same bytes, same hash.
    assert_eq!(Header::decode(h.rlp(), Schema::Prague).unwrap().hash(), h.hash());
    for other in [Schema::London, Schema::Paris, Schema::Shanghai, Schema::Cancun, Schema::Amsterdam] {
        assert_unauthenticated(Header::decode(h.rlp(), other), other.name());
    }
    // A schedule that says Amsterdam is active refuses a 21-field header:
    // the shape never selects the schema. Linked to its real hash, that is
    // UNKNOWN_FORMAT: the registry is wrong, not the source.
    let amsterdam_now =
        Schedule::mainnet().with_entry(Activation::Timestamp(h.timestamp()), Schema::Amsterdam).unwrap();
    assert_unauthenticated(Header::decode_scheduled(h.rlp(), &amsterdam_now), "Amsterdam schedule");
    assert!(Header::decode_linked(h.rlp(), &amsterdam_now, h.hash()).unwrap_err().is_unknown_format());
    // A horizon before the block makes it unreadable whatever its shape (P52 TP11).
    let horizon = Schedule::mainnet().with_horizon(h.timestamp());
    assert_unauthenticated(Header::decode_scheduled(h.rlp(), &horizon), "horizon");
    assert!(Header::decode_linked(h.rlp(), &horizon, h.hash()).unwrap_err().is_unknown_format());
}

/// P27 §2.5's reject vectors, on the real B_N header. Each is UNKNOWN_FORMAT
/// once a hash has authenticated the bytes; served in place of a header no
/// hash vouches for, each is only the source's fault.
#[test]
fn reject_vectors_are_unknown_format_only_when_authenticated() {
    let h = &block(common::B_N).header;
    let items = rlp_items(h.rlp());
    assert_eq!(items.len(), 21);
    assert_eq!(rlp_list(&items), h.rlp().to_vec());

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut added = items.clone();
    added.push(vec![0x80]);
    cases.push(("a field added", rlp_list(&added)));
    cases.push(("a field removed", rlp_list(&items[..20])));
    let mut bloom0 = items.clone();
    bloom0[6] = vec![0x80];
    cases.push(("a bloom of 0 bytes", rlp_list(&bloom0)));
    let mut bloom255 = items.clone();
    bloom255[6] = [&[0xb8, 0xff][..], &items[6][3..258]].concat();
    cases.push(("a bloom of 255 bytes", rlp_list(&bloom255)));
    let mut number = items.clone();
    // 26,165,481 = 0x018f40e9, given a leading zero byte.
    assert_eq!(number[8], vec![0x84, 0x01, 0x8f, 0x40, 0xe9]);
    number[8] = vec![0x85, 0x00, 0x01, 0x8f, 0x40, 0xe9];
    cases.push(("a non-canonical integer", rlp_list(&number)));
    let mut zero = items.clone();
    assert_eq!(zero[7], vec![0x80], "difficulty is zero after the merge");
    zero[7] = vec![0x00];
    cases.push(("zero as a single 0x00 byte", rlp_list(&zero)));
    let mut hash31 = items.clone();
    hash31[0] = [&[0x9f][..], &items[0][1..32]].concat();
    cases.push(("a 31-byte parentHash", rlp_list(&hash31)));
    let mut trailing = h.rlp().to_vec();
    trailing.push(0x00);
    cases.push(("a trailing byte", trailing));
    cases.push(("not a list", items[0].clone()));

    let mainnet = Schedule::mainnet();
    for (name, bytes) in cases {
        assert_unauthenticated(Header::decode(&bytes, Schema::Osaka), name);
        assert_unauthenticated(Header::decode_scheduled(&bytes, &mainnet), name);
        // In place of the real header: the hash fails first, the source's fault.
        let err = Header::decode_linked(&bytes, &mainnet, h.hash()).unwrap_err();
        assert!(matches!(err, Error::HeaderHashMismatch { .. }), "{name}: {err}");
        // Authenticated by its own hash: UNKNOWN_FORMAT.
        let err = Header::decode_linked(&bytes, &mainnet, keccak256(&bytes)).unwrap_err();
        assert!(matches!(err, Error::UnknownFormat(_)) && err.is_unknown_format(), "{name}: {err}");
    }
}

/// A JSON answer is no hash's word: a member no schema has, a later fork's
/// member or a missing one is the source's fault, never UNKNOWN_FORMAT.
#[test]
fn json_header_with_unknown_or_extra_fields_is_rejected() {
    let v = &block(common::B_N).header_json;
    let osaka = |v: &Value| header_from_json(v, Schema::Osaka);
    assert!(osaka(v).is_ok());

    let mut unknown = v.clone();
    unknown["fooRoot"] = json!(format!("0x{}", "11".repeat(32)));
    assert_unauthenticated(osaka(&unknown), "unknown member");

    let mut later = v.clone();
    later["blockAccessListHash"] = json!(format!("0x{}", "11".repeat(32)));
    assert_unauthenticated(osaka(&later), "later fork's member");

    let mut missing = v.clone();
    missing.as_object_mut().unwrap().remove("requestsHash");
    assert_unauthenticated(osaka(&missing), "missing member");

    // A block the schedule has no schema for, by the answer's own claim.
    let horizon = Schedule::mainnet().with_horizon(json_u64(v, "timestamp"));
    assert_unauthenticated(header_from_json_scheduled(v, &horizon), "past the horizon");

    // A changed field no longer hashes to the hash the answer claims.
    let mut changed = v.clone();
    changed["gasUsed"] = json!("0x1");
    assert!(matches!(osaka(&changed), Err(Error::HeaderHashMismatch { .. })));

    let mut wrong_hash = v.clone();
    wrong_hash["hash"] = json!(format!("0x{}", "00".repeat(32)));
    assert!(matches!(osaka(&wrong_hash), Err(Error::HeaderHashMismatch { .. })));

    let mut not_hex = v.clone();
    not_hex["gasUsed"] = json!("0x0120be61");
    assert!(matches!(osaka(&not_hex), Err(Error::Json(_))));
}

/// Quantities are lowercase hex (execution-apis `uint`), as the json module
/// documents: the real answer with one quantity in uppercase is refused,
/// though it would rebuild the same header.
#[test]
fn json_header_quantities_must_be_lowercase() {
    let v = &block(common::B_N).header_json;
    for key in ["gasUsed", "number", "baseFeePerGas", "timestamp"] {
        let mut upper = v.clone();
        let s = v[key].as_str().unwrap();
        assert!(s.bytes().any(|b| b.is_ascii_alphabetic() && b != b'x'), "{key} {s} has no letter");
        upper[key] = json!(format!("0x{}", s[2..].to_ascii_uppercase()));
        let err = header_from_json(&upper, Schema::Osaka).unwrap_err();
        assert!(matches!(err, Error::Json(_)), "{key}: {err}");
    }
    // DATA may be in either case: EIP-55 checksum capitals are valid.
    let mut checksummed = v.clone();
    let miner: ethverify::Address = v["miner"].as_str().unwrap().parse().unwrap();
    checksummed["miner"] = json!(miner.to_checksum(None));
    assert_ne!(checksummed["miner"], v["miner"]);
    assert_eq!(header_from_json(&checksummed, Schema::Osaka).unwrap().hash(), json_hash(v));
}

/// The Glamsterdam entry: 23 fields, `blockAccessListHash` then `slotNumber`
/// after `requestsHash`, decoded only where a schema says Amsterdam.
#[test]
fn amsterdam_entry_needs_an_explicit_schema() {
    let base = &block(common::B_N).header;
    let mut fields = base.fields().clone();
    // keccak256(rlp([])), the hash of an empty block access list.
    fields.block_access_list_hash =
        Some("0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347".parse().unwrap());
    fields.slot_number = Some(13_000_000);
    let rlp = ethverify::alloy_rlp::encode(&fields);
    assert_eq!(rlp_items(&rlp).len(), 23);

    let h = Header::decode(&rlp, Schema::Amsterdam).unwrap();
    assert_eq!(h.fields().slot_number, Some(13_000_000));
    assert_unauthenticated(Header::decode(&rlp, Schema::Osaka), "Osaka");
    // The built-in mainnet schedule has no Amsterdam date and never guesses one.
    assert_unauthenticated(Header::decode_scheduled(&rlp, &Schedule::mainnet()), "mainnet schedule");
    let explicit = Schedule::mainnet().with_entry(Activation::Timestamp(base.timestamp()), Schema::Amsterdam).unwrap();
    assert_eq!(Header::decode_scheduled(&rlp, &explicit).unwrap().schema(), Schema::Amsterdam);
    assert_eq!(Header::from_fields(fields.clone(), Schema::Amsterdam).unwrap(), h);
    assert_unauthenticated(Header::from_fields(fields, Schema::Osaka), "fields under Osaka");

    // The same through JSON: the two members are read only under Amsterdam.
    let mut v = block(common::B_N).header_json.clone();
    let m = v.as_object_mut().unwrap();
    m.remove("hash");
    m.insert("blockAccessListHash".into(), json!("0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347"));
    m.insert("slotNumber".into(), json!("0xc65d40"));
    assert_eq!(header_from_json(&v, Schema::Amsterdam).unwrap().hash(), h.hash());
    assert_unauthenticated(header_from_json(&v, Schema::Osaka), "JSON under Osaka");
}

/// Hash first (P27 §2.5 rule 2): a hash mismatch is the source's fault; a
/// decoding failure of bytes that did hash to the authenticated value is a
/// schema error.
#[test]
fn hash_first_decides_whose_fault() {
    let h = &block(common::B_N).header;
    let mainnet = Schedule::mainnet();
    assert_eq!(Header::decode_linked(h.rlp(), &mainnet, h.hash()).unwrap(), *h);

    let err = Header::decode_linked(h.rlp(), &mainnet, B256::ZERO).unwrap_err();
    assert!(matches!(err, Error::HeaderHashMismatch { number: common::B_N, .. }), "{err}");

    let mut extra = rlp_items(h.rlp());
    extra.push(vec![0x80]);
    let extra = rlp_list(&extra);
    // Served in place of the real header: the source's fault.
    let err = Header::decode_linked(&extra, &mainnet, h.hash()).unwrap_err();
    assert!(matches!(err, Error::HeaderHashMismatch { .. }), "{err}");
    // Decoded without a hash: the source's fault too.
    assert_unauthenticated(Header::decode_scheduled(&extra, &mainnet), "unlinked");
    // Authenticated, yet not decodable: the registry lacks the format.
    let authenticated = keccak256(&extra);
    assert!(Header::decode_linked(&extra, &mainnet, authenticated).unwrap_err().is_unknown_format());
}
