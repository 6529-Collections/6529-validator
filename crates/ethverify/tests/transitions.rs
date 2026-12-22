//! P27 §2.5's per-fork vectors on real blocks: the transition pair of every
//! mainnet fork boundary of the schedule (London to Osaka), and Glamsterdam
//! (Amsterdam) on Sepolia, with its transition pair and a block whose
//! receipts hold EIP-7708 ETH-transfer logs.

mod common;

use common::{fixture, json_u64, rlp_items, sepolia_block, sepolia_schedule, unhex, SEPOLIA_AMSTERDAM_TIME};
use ethverify::alloy_primitives::keccak256;
use ethverify::json::{header_from_json, header_from_json_scheduled};
use ethverify::schema::mainnet;
use ethverify::{
    receipts_root, verify_chain, verify_cutoff, verify_raw_links, verify_receipts, Activation, Address, Error, Header,
    Schedule, Schema, B256, SYSTEM_ADDRESS,
};
use serde_json::Value;
use std::collections::BTreeSet;

struct Side {
    rlp: Vec<u8>,
    json: Value,
    hash: B256,
}

struct Pair {
    fork: String,
    activation: Activation,
    before: Side,
    after: Side,
}

fn side(v: &Value) -> Side {
    let rlp = unhex(v["rlp"].as_str().unwrap());
    let hash: B256 = v["block"]["hash"].as_str().unwrap().parse().unwrap();
    assert_eq!(keccak256(&rlp), hash, "the vector's RLP hashes to the reported hash");
    Side { rlp, json: v["block"].clone(), hash }
}

fn pairs(file: &str) -> Vec<Pair> {
    fixture(file)["pairs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let a = &p["activation"];
            let activation = match (a["block"].as_u64(), a["timestamp"].as_u64()) {
                (Some(n), None) => Activation::Block(n),
                (None, Some(t)) => Activation::Timestamp(t),
                _ => panic!("activation {a}"),
            };
            Pair {
                fork: p["fork"].as_str().unwrap().to_string(),
                activation,
                before: side(&p["before"]),
                after: side(&p["after"]),
            }
        })
        .collect()
}

/// The schema of each mainnet fork, and the one before it (`None` for
/// Berlin, which no entry of the registry decodes).
fn mainnet_forks() -> [(&'static str, Option<Schema>, Schema, Activation); 6] {
    [
        ("London", None, Schema::London, Activation::Block(mainnet::LONDON_BLOCK)),
        ("Paris", Some(Schema::London), Schema::Paris, Activation::Block(mainnet::PARIS_BLOCK)),
        ("Shanghai", Some(Schema::Paris), Schema::Shanghai, Activation::Timestamp(mainnet::SHANGHAI_TIME)),
        ("Cancun", Some(Schema::Shanghai), Schema::Cancun, Activation::Timestamp(mainnet::CANCUN_TIME)),
        ("Prague", Some(Schema::Cancun), Schema::Prague, Activation::Timestamp(mainnet::PRAGUE_TIME)),
        ("Osaka", Some(Schema::Prague), Schema::Osaka, Activation::Timestamp(mainnet::OSAKA_TIME)),
    ]
}

fn reached(activation: Activation, h: &Value) -> bool {
    match activation {
        Activation::Block(n) => json_u64(&h["number"]) >= n,
        Activation::Timestamp(t) => json_u64(&h["timestamp"]) >= t,
    }
}

/// Each pair is the last block before the boundary and the first at or
/// after it, its child; the boundary is the crate's schedule entry.
#[test]
fn mainnet_pairs_straddle_the_schedule_entries() {
    let pairs = pairs("transitions-mainnet.json");
    assert_eq!(pairs.len(), 6);
    let entries = Schedule::mainnet().entries().to_vec();
    for (pair, (fork, _, schema, activation)) in pairs.iter().zip(mainnet_forks()) {
        assert_eq!(pair.fork, fork);
        assert_eq!(pair.activation, activation, "{fork}");
        assert!(entries.contains(&(activation, schema)), "{fork} is an entry of Schedule::mainnet");
        assert!(!reached(activation, &pair.before.json), "{fork}: the first block is before the boundary");
        assert!(reached(activation, &pair.after.json), "{fork}: the second block is at or after it");
        assert_eq!(json_u64(&pair.after.json["number"]), json_u64(&pair.before.json["number"]) + 1);
        let parent: B256 = pair.after.json["parentHash"].as_str().unwrap().parse().unwrap();
        assert_eq!(parent, pair.before.hash, "{fork}: the pair is parent and child");
    }
}

/// Hash first, then decode under the schedule: each side gets its own
/// fork's schema, the pair links, and the JSON rebuilds the same bytes.
#[test]
fn mainnet_pairs_decode_under_their_forks() {
    let mainnet = Schedule::mainnet();
    for (pair, (fork, previous, schema, _)) in pairs("transitions-mainnet.json").iter().zip(mainnet_forks()) {
        let after = Header::decode_linked(&pair.after.rlp, &mainnet, pair.after.hash).unwrap();
        assert_eq!(after.schema(), schema, "{fork}");
        assert_eq!(rlp_items(&pair.after.rlp).len(), schema.header_field_count(), "{fork}");
        assert_eq!(header_from_json_scheduled(&pair.after.json, &mainnet).unwrap(), after, "{fork}");
        assert_eq!(after.number(), json_u64(&pair.after.json["number"]));
        assert_eq!(after.timestamp(), json_u64(&pair.after.json["timestamp"]));

        match previous {
            Some(previous) => {
                let before = Header::decode_linked(&pair.before.rlp, &mainnet, pair.before.hash).unwrap();
                assert_eq!(before.schema(), previous, "{fork}");
                assert_eq!(rlp_items(&pair.before.rlp).len(), previous.header_field_count(), "{fork}");
                assert_eq!(header_from_json_scheduled(&pair.before.json, &mainnet).unwrap(), before, "{fork}");
                verify_chain(&[before.clone(), after.clone()], &mainnet, after.hash()).unwrap();
                // Decoded under the other side's schema, the chain is refused.
                if let Ok(wrong) = Header::decode(&pair.after.rlp, previous) {
                    let err = verify_chain(&[before, wrong], &mainnet, after.hash()).unwrap_err();
                    assert!(matches!(err, Error::SchemaMismatch { .. }), "{fork}: {err}");
                }
            }
            None => {
                // Berlin's 15 fields: authenticated, but no schema of the
                // registry decodes them, so UNKNOWN_FORMAT. The raw link
                // still reaches it from the London block.
                assert_eq!(rlp_items(&pair.before.rlp).len(), 15);
                let err = Header::decode_linked(&pair.before.rlp, &mainnet, pair.before.hash).unwrap_err();
                assert!(err.is_unknown_format(), "{fork}: {err}");
                let err = Header::decode_scheduled(&pair.before.rlp, &mainnet).unwrap_err();
                assert!(matches!(err, Error::UnauthenticatedFormat(_)), "{fork}: {err}");
                let parent: B256 = pair.before.json["parentHash"].as_str().unwrap().parse().unwrap();
                let raw = [pair.before.rlp.as_slice(), pair.after.rlp.as_slice()];
                assert_eq!(verify_raw_links(&raw, after.hash()).unwrap(), parent);
                verify_chain(&[after], &mainnet, pair.after.hash).unwrap();
            }
        }
    }
}

/// A registry that lacks the fork fails closed on the fork's first block:
/// where the shape changed, by the shape; where it did not (Paris, Osaka),
/// only a horizon at the boundary stops the old schema from reading it
/// (P52 TP11).
#[test]
fn a_schedule_without_the_fork_fails_closed() {
    let all = Schedule::mainnet().entries().to_vec();
    for (k, (pair, (fork, previous, schema, _))) in
        pairs("transitions-mainnet.json").iter().zip(mainnet_forks()).enumerate()
    {
        let Some(previous) = previous else { continue };
        let without = Schedule::new(all[..k].to_vec()).unwrap();
        let decoded = Header::decode_linked(&pair.after.rlp, &without, pair.after.hash);
        if previous.header_field_count() == schema.header_field_count() {
            assert_eq!(decoded.unwrap().schema(), previous, "{fork}: same shape, read as the old fork");
            let horizon = without.with_horizon(json_u64(&pair.after.json["timestamp"]));
            let err = Header::decode_linked(&pair.after.rlp, &horizon, pair.after.hash).unwrap_err();
            assert!(err.is_unknown_format(), "{fork}: {err}");
            Header::decode_linked(&pair.before.rlp, &horizon, pair.before.hash).unwrap();
        } else {
            assert!(decoded.unwrap_err().is_unknown_format(), "{fork}");
        }
    }
}

/// P27 §2.5's cutoff vector: a boundary between the pair is witnessed by it.
#[test]
fn the_pairs_witness_a_cutoff_at_their_boundary() {
    let mainnet = Schedule::mainnet();
    for pair in pairs("transitions-mainnet.json").iter().skip(1) {
        let before = Header::decode_linked(&pair.before.rlp, &mainnet, pair.before.hash).unwrap();
        let after = Header::decode_linked(&pair.after.rlp, &mainnet, pair.after.hash).unwrap();
        verify_cutoff(&before, &after, after.timestamp()).unwrap();
        if let Activation::Timestamp(t) = pair.activation {
            verify_cutoff(&before, &after, t).unwrap();
        }
    }
}

/// Glamsterdam on Sepolia: the first Amsterdam block has 23 fields, with
/// `blockAccessListHash` and `slotNumber` after `requestsHash` as P27 §2.5
/// reads them, and hashes to the real hash only in that order.
#[test]
fn sepolia_amsterdam_transition_pair() {
    let pairs = pairs("transitions-sepolia.json");
    let [pair] = pairs.as_slice() else { panic!("one Sepolia pair") };
    assert_eq!(pair.fork, "Amsterdam");
    assert_eq!(pair.activation, Activation::Timestamp(SEPOLIA_AMSTERDAM_TIME));
    let sepolia = sepolia_schedule();
    let before = Header::decode_linked(&pair.before.rlp, &sepolia, pair.before.hash).unwrap();
    let after = Header::decode_linked(&pair.after.rlp, &sepolia, pair.after.hash).unwrap();
    assert_eq!((before.schema(), after.schema()), (Schema::Osaka, Schema::Amsterdam));
    assert!(before.timestamp() < SEPOLIA_AMSTERDAM_TIME && SEPOLIA_AMSTERDAM_TIME <= after.timestamp());
    assert_eq!(rlp_items(&pair.after.rlp).len(), 23);
    assert_eq!(after.fields().slot_number, Some(json_u64(&pair.after.json["slotNumber"])));
    let bal: B256 = pair.after.json["blockAccessListHash"].as_str().unwrap().parse().unwrap();
    assert_eq!(after.fields().block_access_list_hash, Some(bal));
    verify_chain(&[before.clone(), after.clone()], &sepolia, after.hash()).unwrap();
    assert_eq!(header_from_json_scheduled(&pair.after.json, &sepolia).unwrap(), after);

    // The two new fields swapped do not give the real hash.
    let mut items = rlp_items(&pair.after.rlp);
    items.swap(21, 22);
    assert_ne!(keccak256(common::rlp_list(&items)), after.hash());

    // A schedule without Amsterdam refuses the authenticated block: UNKNOWN_FORMAT.
    let osaka_only = Schedule::new(vec![(Activation::Timestamp(common::SEPOLIA_OSAKA_TIME), Schema::Osaka)]).unwrap();
    let err = Header::decode_linked(&pair.after.rlp, &osaka_only, pair.after.hash).unwrap_err();
    assert!(err.is_unknown_format(), "{err}");
    // The same answer as JSON, which no hash vouches for, is only refused.
    let err = header_from_json(&pair.after.json, Schema::Osaka).unwrap_err();
    assert!(matches!(err, Error::UnauthenticatedFormat(_)), "{err}");
}

fn is_system(l: &Value) -> bool {
    l["address"].as_str().unwrap().parse::<Address>().unwrap() == SYSTEM_ADDRESS
}

/// A Sepolia block under Glamsterdam: EIP-7708 logs from the system address
/// come first in their transaction and take block-wide log indices, which
/// the logs of the set then carry as the source reports them (P27 §4.1).
#[test]
fn sepolia_block_with_eip7708_logs() {
    let b = sepolia_block();
    assert_eq!(b.header.schema(), Schema::Amsterdam);
    assert_eq!(b.header.hash(), b.header_json["hash"].as_str().unwrap().parse::<B256>().unwrap());
    assert_eq!(receipts_root(&b.receipts), b.header.receipts_root());

    let all: Vec<&Value> = b.receipts_json.iter().flat_map(|r| r["logs"].as_array().unwrap()).collect();
    let system = all.iter().filter(|l| is_system(l)).count();
    assert!(system > 0, "EIP-7708 logs present");
    // A transaction that sends ETH logs that transfer first, so its other
    // logs shift to later indices. Transfers inside its execution log where
    // they happen: an EIP-7708 log can also follow other logs, so only the
    // receipts give the indices (P27 §4.1).
    let (mut shifted, mut interleaved) = (0, 0);
    for (r, tx) in b.receipts_json.iter().zip(&b.transactions_json) {
        let logs = r["logs"].as_array().unwrap();
        if logs.is_empty() || tx["value"] == "0x0" {
            continue;
        }
        assert!(is_system(&logs[0]), "transaction {}: its own transfer logs first", tx["hash"]);
        if let Some(first_other) = logs.iter().position(|l| !is_system(l)) {
            shifted += 1;
            interleaved += usize::from(logs[first_other..].iter().any(is_system));
        }
    }
    assert!(shifted > 0, "a transaction whose other logs follow its EIP-7708 log");
    assert!(interleaved > 0, "an EIP-7708 log of an inner transfer after another log");

    // The set of every other emitter: logs keep the source's block-wide indices.
    let set: Vec<Address> = all
        .iter()
        .filter(|l| !is_system(l))
        .map(|l| l["address"].as_str().unwrap().parse().unwrap())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let logs = verify_receipts(&b.header, &b.receipts, &set).unwrap().into_logs(Some(&b.transactions)).unwrap();
    let expected: Vec<&&Value> = all.iter().filter(|l| !is_system(l)).collect();
    assert_eq!(logs.len(), expected.len());
    assert_eq!(logs.len() + system, all.len());
    for (log, json) in logs.iter().zip(expected) {
        assert_eq!(log.log_index, json_u64(&json["logIndex"]));
        assert_eq!(log.tx_index, json_u64(&json["transactionIndex"]));
        assert_eq!(log.tx_hash, json["transactionHash"].as_str().unwrap().parse::<B256>().unwrap());
        assert_ne!(log.address, SYSTEM_ADDRESS);
    }
    // The system address never enters the set.
    let err = verify_receipts(&b.header, &b.receipts, &[SYSTEM_ADDRESS]).unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)), "{err}");
}
