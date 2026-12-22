//! `proofs::receipt_proof` on the fixtures' mainnet blocks: the path
//! rebuilt from each block's receipts is, node for node, the one the
//! spec's eth-fixtures.json gives (chain-tx's copy), and a list that
//! isn't the block's makes none.

mod common;

use common::block;
use ethverify::proofs::receipt_proof;
use ethverify::B256;
use serde_json::Value;

fn spec_fixtures() -> Value {
    serde_json::from_str(include_str!("../../chain-tx/vectors/spec/eth-fixtures.json")).unwrap()
}

fn hex(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

#[test]
fn a_receipts_path_is_the_specs() {
    let fx = spec_fixtures();
    let mut seen = 0;
    let blocks = [("receipts", 26_193_563u64), ("leaf", 26_165_480), ("child", 26_165_481), ("type1", 26_165_482)];
    for (name, number) in blocks {
        let b = block(number);
        let root = b.header.receipts_root();
        for (idx, nodes) in fx[name]["paths"].as_object().unwrap() {
            let idx: usize = idx.parse().unwrap();
            let want: Vec<String> = nodes.as_array().unwrap().iter().map(|n| n.as_str().unwrap().to_string()).collect();
            match receipt_proof(&b.receipts, idx, root) {
                Some(got) => {
                    assert_eq!(got.iter().map(|n| hex(n)).collect::<Vec<_>>(), want, "{name} {idx}");
                    seen += 1;
                }
                // An index past the block's receipts: the spec's path is a
                // proof of absence, which this builds no path for.
                None => assert!(idx >= b.receipts.len(), "{name} {idx}"),
            }
        }
    }
    assert_eq!(seen, 7, "seven receipts on their paths; the other four paths are proofs of absence");
}

#[test]
fn a_list_that_isnt_the_blocks_makes_no_proof() {
    let b = block(26_193_563);
    let root = b.header.receipts_root();
    assert!(receipt_proof(&b.receipts, 0, root).is_some());
    assert_eq!(receipt_proof(&b.receipts, 0, B256::repeat_byte(7)), None, "another root");
    assert_eq!(receipt_proof(&b.receipts[1..], 0, root), None, "a list short of one");
    assert_eq!(receipt_proof(&b.receipts, b.receipts.len(), root), None, "past the list");
}
