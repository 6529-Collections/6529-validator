//! 0x0D01's step 6 with Amsterdam's 23-item headers
//! (`Rules::eth_header_items`): taken beside Prague's 21 only where the
//! definition has `amsterdam_headers`, and 22 or 24 items never. The real
//! pair is Sepolia's last block before Amsterdam (21 items) and the first
//! after it (23 items), from ethverify's transition fixture: the CHILD step
//! that records the 21-item header through its 23-item child crosses the
//! fork. Hoodi's pair, blocks 4,219,716 and 4,219,717, is the second
//! (fixtures/transitions-hoodi.json, two RLP headers and the activation timestamp
//! extracted from the light client's Hoodi fixture, source SHA-256
//! d93779f00377948fd9e2d6cc2c0ba39bbd469f676f4046a8ac470b100298bb57).

use chain_tx::codes;
use chain_tx::eth_ops::{check_checkpoint, via, ExternalCheckpointSubmit};
use chain_tx::eth_proof::{self as ep, AMSTERDAM_HEADER_ITEMS, HEADER_ITEMS};
use chain_tx::eth_steps as es;
use chain_tx::hash::{keccak256, unhex};
use chain_tx::ids::NETWORK_ID_CHAIN_1;
use chain_tx::rules::{EthStart, Rules};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn rules() -> Rules {
    Rules::eth_input_preview(NETWORK_ID_CHAIN_1, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 })
}

fn amsterdam() -> Rules {
    Rules { amsterdam_headers: true, ..rules() }
}

/// Hoodi's two transition headers without redundant RPC metadata.
const HOODI: &str = include_str!("fixtures/transitions-hoodi.json");

/// A fixture's transition pair: the last header before Amsterdam, which
/// activates at `activation`, then the first after it, each as its block's
/// RLP.
fn pair_of(fixture: &str, activation: u64) -> (Vec<u8>, Vec<u8>) {
    let fx: Value = serde_json::from_str(fixture).unwrap();
    let p = &fx["pairs"][0];
    assert_eq!(p["activation"]["timestamp"].as_u64(), Some(activation));
    let rlp = |side: &str| unhex(p[side]["rlp"].as_str().unwrap()).unwrap();
    (rlp("before"), rlp("after"))
}

/// Sepolia's pair.
fn pair() -> (Vec<u8>, Vec<u8>) {
    pair_of(include_str!("../../ethverify/tests/fixtures/transitions-sepolia.json"), 1_791_294_816)
}

/// A header with one empty string item after its own items.
fn one_more_item(header: &[u8]) -> Vec<u8> {
    let at = if header[0] >= 0xF8 { 1 + usize::from(header[0] - 0xF7) } else { 1 };
    let mut payload = header[at..].to_vec();
    payload.push(0x80);
    let mut out = ep::list_header(payload.len());
    out.extend(payload);
    out
}

fn history(header: Vec<u8>) -> ExternalCheckpointSubmit {
    ExternalCheckpointSubmit { header, via: via::HISTORY, child: Vec::new(), anchor: 9 }
}

/// The counts each rule set takes, and the pair read by them: the 23-item
/// header only by Amsterdam's list, with the same fields in the same places,
/// and its parent hash the 21-item header's hash.
#[test]
fn twenty_three_items_only_where_the_definition_takes_them() {
    assert_eq!(rules().eth_header_items(), HEADER_ITEMS);
    assert_eq!(amsterdam().eth_header_items(), AMSTERDAM_HEADER_ITEMS);
    assert!(!Rules::v1(NETWORK_ID_CHAIN_1).amsterdam_headers);
    let (before, after) = pair();
    let b = ep::header_fields(&before, &HEADER_ITEMS).unwrap();
    assert_eq!(ep::header_fields(&before, &AMSTERDAM_HEADER_ITEMS), Ok(b));
    assert!(ep::header_fields(&after, &HEADER_ITEMS).is_err());
    let a = ep::header_fields(&after, &AMSTERDAM_HEADER_ITEMS).unwrap();
    assert_eq!((b.number, a.number), (0xB4_E9D0, 0xB4_E9D1));
    assert_eq!(a.parent_hash, keccak256(&before));
    assert!(b.timestamp < 1_791_294_816 && a.timestamp >= 1_791_294_816);
}

/// Step 6 of the crossing: the 21-item header through its 23-item child
/// (field 3), and the 23-item header by HISTORY (field 1), refused without
/// Amsterdam's list and taken with it; the planner gives the same step.
#[test]
fn the_crossing_steps_need_amsterdams_list() {
    let (before, after) = pair();
    let child = ExternalCheckpointSubmit { header: before.clone(), via: via::CHILD, child: after.clone(), anchor: 0 };
    let e = check_checkpoint(&child, &rules()).unwrap_err();
    assert_eq!((e.code, e.detail), (codes::FIELD_RULE, 3 << 16));
    assert_eq!(check_checkpoint(&child, &amsterdam()), Ok(()));
    let e = check_checkpoint(&history(after.clone()), &rules()).unwrap_err();
    assert_eq!((e.code, e.detail), (codes::FIELD_RULE, 1 << 16));
    assert_eq!(check_checkpoint(&history(after.clone()), &amsterdam()), Ok(()));
    assert_eq!(check_checkpoint(&history(before.clone()), &rules()), Ok(()), "21 items stay taken");
    let chain = [after.clone(), before];
    assert!(es::child_steps(&chain, &rules()).is_err());
    let steps = es::child_steps(&chain, &amsterdam()).unwrap();
    assert_eq!(steps, [child]);
    assert!(es::history_step(after.clone(), 9, &rules()).is_err());
    assert_eq!(es::history_step(after.clone(), 9, &amsterdam()), Ok(history(after)));
}

/// Hoodi's fork pair, checked against both block hashes: block 4,219,716 (21
/// items) through its child 4,219,717 (23 items), whose parent hash is the
/// first's hash, taken by step 6 with `amsterdam_headers` and refused
/// (field 3) under the rule before.
#[test]
fn hoodis_fork_pair_is_taken_with_amsterdams_list() {
    let sum: [u8; 32] = Sha256::digest(HOODI.as_bytes()).into();
    assert_eq!(chain_tx::hash::hex(&sum), "0xff53f7777abbf8763614fa3ec34d29946485d23893f5997f3317198f61f5c32a");
    let (before, after) = pair_of(HOODI, 1_797_361_944);
    assert_eq!(
        chain_tx::hash::hex(&keccak256(&before)),
        "0x553c36f941bb091b72634d1bdb723ab0ce5e22e8d6c49c0a03268441e45936a8"
    );
    assert_eq!(
        chain_tx::hash::hex(&keccak256(&after)),
        "0x1ce1785636f6cdaaf0daf4a5e5e8a0103b7dfc91b5d89f3683d809c3fb82aa35"
    );
    let b = ep::header_fields(&before, &HEADER_ITEMS).unwrap();
    let a = ep::header_fields(&after, &AMSTERDAM_HEADER_ITEMS).unwrap();
    assert_eq!((b.number, a.number), (4_219_716, 4_219_717));
    assert_eq!(a.parent_hash, keccak256(&before));
    assert!(ep::header_fields(&after, &HEADER_ITEMS).is_err());
    let c = ExternalCheckpointSubmit { header: before, via: via::CHILD, child: after, anchor: 0 };
    assert_eq!(check_checkpoint(&c, &amsterdam()), Ok(()));
    let e = check_checkpoint(&c, &rules()).unwrap_err();
    assert_eq!((e.code, e.detail), (codes::FIELD_RULE, 3 << 16));
}

/// 22 items (Prague's and one more) and 24 (Amsterdam's and one more) are
/// no header of any rule set, as header and as child.
#[test]
fn no_rule_set_takes_22_or_24_items() {
    let (before, after) = pair();
    let (h22, h24) = (one_more_item(&before), one_more_item(&after));
    assert!(ep::header_fields(&one_more_item(&[0xC0]), &AMSTERDAM_HEADER_ITEMS).is_err());
    for h in [&h22, &h24] {
        assert!(ep::header_fields(h, &AMSTERDAM_HEADER_ITEMS).is_err());
        for r in [rules(), amsterdam()] {
            let e = check_checkpoint(&history(h.clone()), &r).unwrap_err();
            assert_eq!((e.code, e.detail), (codes::FIELD_RULE, 1 << 16));
            let c = ExternalCheckpointSubmit { header: before.clone(), via: via::CHILD, child: h.clone(), anchor: 0 };
            let e = check_checkpoint(&c, &r).unwrap_err();
            assert_eq!((e.code, e.detail), (codes::FIELD_RULE, 3 << 16));
        }
    }
}
