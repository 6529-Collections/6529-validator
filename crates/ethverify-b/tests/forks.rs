//! Historical fork vectors: every mainnet fork's first block and the block
//! before it, Frontier through BPO2, fetched from mainnet. Each header
//! hashes to its reported hash under the schema the registry selects, so
//! the registry's activations, layouts and proof-of-stake constants are
//! checked against Ethereum itself, with at least one header per layout.

mod support;

use ethverify_b::fork::MAINNET;
use ethverify_b::hex::quantity_u64;
use ethverify_b::{
    rebuild_header, verify_chain, Activation, Error, Fork, FormatError, HeaderLayout, Registry, SchemaError,
    VerifiedHeader,
};
use std::collections::BTreeSet;
use support::json::Json;
use support::*;

struct Vector {
    name: String,
    activation: Activation,
    previous: Option<(ethverify_b::Header, [u8; 32])>,
    first: (ethverify_b::Header, [u8; 32]),
}

fn vectors() -> Vec<Vector> {
    let json = load("forks.json");
    let parse = |b: &Json| (header_from_json(b), h32(b.at("hash").str()));
    json.at("forks")
        .arr()
        .iter()
        .map(|f| Vector {
            name: f.at("fork").str().to_string(),
            activation: match (f.get("activationBlock"), f.get("activationTimestamp")) {
                (Some(n), None) => Activation::Block(quantity_u64(n.str()).unwrap()),
                (None, Some(t)) => Activation::Timestamp(quantity_u64(t.str()).unwrap()),
                _ => panic!("one activation"),
            },
            previous: match f.at("previous") {
                Json::Null => None,
                b => Some(parse(b)),
            },
            first: parse(f.at("first")),
        })
        .collect()
}

fn verified((header, hash): &(ethverify_b::Header, [u8; 32]), registry: &Registry) -> VerifiedHeader {
    rebuild_header(header.clone(), hash, registry).unwrap_or_else(|e| panic!("block {}: {e:?}", header.number))
}

#[test]
fn every_activation_selects_its_entry() {
    let registry = Registry::mainnet();
    let vectors = vectors();
    assert_eq!(vectors.len(), MAINNET.len(), "one vector per mainnet fork");
    for (i, v) in vectors.iter().enumerate() {
        let entry = MAINNET[i];
        assert_eq!(format!("{:?}", entry.fork), v.name);
        assert_eq!(entry.activation, v.activation, "{}", v.name);
        let first = verified(&v.first, &registry);
        assert_eq!(first.schema().fork, entry.fork, "{}", v.name);
        assert!(entry.activation.is_active(first.number(), first.timestamp()));
        match &v.previous {
            None => assert_eq!((entry.fork, first.number()), (Fork::Frontier, 0), "only genesis has no parent"),
            Some(prev) => {
                let prev = verified(prev, &registry);
                assert_eq!(prev.schema().fork, MAINNET[i - 1].fork, "the block before {}", v.name);
                assert!(!entry.activation.is_active(prev.number(), prev.timestamp()), "{}", v.name);
                // The pair is a chain across the boundary.
                let chain = verify_chain(&[prev.raw(), first.raw()], first.hash(), &registry).unwrap();
                assert_eq!(chain[1].header().parent_hash, *chain[0].hash());
            }
        }
    }
}

#[test]
fn at_least_one_header_per_layout() {
    let registry = Registry::mainnet();
    let mut layouts = BTreeSet::new();
    for v in vectors() {
        for h in v.previous.iter().chain([&v.first]) {
            let d = verified(h, &registry);
            assert_eq!(d.header().layout(), Some(d.schema().header));
            layouts.insert(d.schema().header);
        }
    }
    let expected: BTreeSet<HeaderLayout> = [
        HeaderLayout::Frontier15,
        HeaderLayout::London16,
        HeaderLayout::Shanghai17,
        HeaderLayout::Cancun20,
        HeaderLayout::Prague21,
    ]
    .into();
    assert_eq!(layouts, expected);
}

#[test]
fn the_merge_switches_the_header_constants() {
    let registry = Registry::mainnet();
    let paris = vectors().into_iter().find(|v| v.name == "Paris").unwrap();
    let last_work = verified(paris.previous.as_ref().unwrap(), &registry);
    let first_stake = verified(&paris.first, &registry);
    assert!(!last_work.schema().proof_of_stake && first_stake.schema().proof_of_stake);
    assert!(!last_work.header().difficulty.is_zero());
    assert!(first_stake.header().difficulty.is_zero());
    assert_eq!(first_stake.header().nonce, [0; 8]);
}

#[test]
fn without_its_entry_a_fork_is_refused() {
    // A registry that stops before a fork: a fork that changes the layout
    // fails strict decoding, and its hash-authenticated header is
    // UNKNOWN_FORMAT. A fork that keeps the layout (Paris, Osaka, BPO1,
    // BPO2) would decode under the old entry, which is why every registry
    // has a horizon (P52 TP11): set at the fork, it refuses the block.
    for (i, v) in vectors().iter().enumerate().skip(1) {
        let first = &v.first.0;
        let without = Registry::new(MAINNET[..i].to_vec(), u64::MAX).unwrap();
        let grows = MAINNET[i].header != MAINNET[i - 1].header;
        match rebuild_header(first.clone(), &v.first.1, &without) {
            Err(err) => {
                assert!(grows, "{}: {err:?}", v.name);
                assert!(matches!(err, Error::Format(FormatError::FieldCount { .. })), "{}: {err:?}", v.name);
                assert!(err.is_unknown_format());
            }
            Ok(d) => {
                assert!(!grows, "{}", v.name);
                assert_eq!(d.schema().fork, MAINNET[i - 1].fork);
            }
        }
        let horizon = first.timestamp;
        let err = rebuild_header(first.clone(), &v.first.1, &without.with_horizon(horizon)).unwrap_err();
        assert_eq!(err, Error::Schema(SchemaError::BeyondHorizon { timestamp: horizon, horizon }), "{}", v.name);
        assert!(err.is_unknown_format());
    }
}
