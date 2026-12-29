//! The proof-step planner (`chain_tx::eth_steps`) on eth-fixtures.json's
//! mainnet data: an account and its storage slots from eth_getProof, and
//! receipts' logs from tries rebuilt from every receipt of their block.
//! Every plan walks as the chain walks it: each step starts where the one
//! before ended, and the walk ends with the fixture's value.

use chain_tx::eth_ops::{ExternalInputSubmit, MAX_NODES};
use chain_tx::eth_proof::{self as ep, part, trie, Walk};
use chain_tx::eth_steps::{self as es, PlanError};
use chain_tx::hash::{unhex, unhex32, B32, ZERO32};
use chain_tx::ids::NETWORK_ID_CHAIN_1;
use chain_tx::rules::{EthStart, Rules};
use serde_json::Value;

fn fixtures() -> Value {
    serde_json::from_str(include_str!("../vectors/spec/eth-fixtures.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v}"))
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(s(v)).unwrap()
}

/// A JSON-RPC quantity ("0x0", "0x57"), big-endian with no leading zero
/// byte: empty for zero.
fn quantity(v: &Value) -> Vec<u8> {
    let h = s(v).trim_start_matches("0x");
    let h = if h.len() % 2 == 1 { format!("0{h}") } else { h.to_string() };
    let b = unhex(&format!("0x{h}")).unwrap();
    b[b.iter().take_while(|x| **x == 0).count()..].to_vec()
}

fn rules() -> Rules {
    Rules::eth_input_preview(NETWORK_ID_CHAIN_1, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 })
}

/// A rule set whose maxEthStepBytes is `most`: more, smaller steps.
fn tight(most: u32) -> Rules {
    let mut r = rules();
    r.max_eth_step_bytes = most;
    r
}

/// Item `i` of a header's RLP list, a 32-byte root.
fn header_root(header: &[u8], i: usize) -> B32 {
    let h = ep::decode(header, ep::LEN_FIELD_MAX).unwrap();
    h.items().unwrap()[i].as_str().unwrap().try_into().unwrap()
}

fn header_number(header: &[u8]) -> u64 {
    let h = ep::decode(header, ep::LEN_FIELD_MAX).unwrap();
    ep::int(&h.items().unwrap()[8], 8).unwrap() as u64
}

/// The steps' nodes again, in order: a plan carries every node of the proof once.
fn nodes_of(steps: &[ExternalInputSubmit]) -> Vec<Vec<u8>> {
    steps.iter().flat_map(|s| s.nodes.clone()).collect()
}

/// Each step starts where the one before ended: its skip is the nibbles
/// walked so far, and its first node hashes to the hash the step before
/// ended at.
fn chained(steps: &[ExternalInputSubmit], root: &B32, path: &[u8]) {
    let (mut at, mut skip, mut is_root) = (*root, 0usize, true);
    for (k, st) in steps.iter().enumerate() {
        assert_eq!(st.skip as usize, skip, "step {k}'s skip");
        assert!(st.nodes.len() <= MAX_NODES as usize, "step {k}'s node count");
        match ep::verify(&at, path, skip, &st.nodes, is_root).unwrap() {
            Walk::Continue { consumed, hash } => (at, skip, is_root) = (hash, consumed, false),
            _ => assert_eq!(k + 1, steps.len(), "only the last step ends the walk"),
        }
    }
}

#[test]
fn an_account_and_its_slots_walk_as_the_chain_walks_them() {
    let fx = fixtures();
    let p = &fx["proof"];
    let header = bytes(&p["header"]);
    let (number, state_root) = (header_number(&header), header_root(&header, 3));
    let account: [u8; 20] = bytes(&p["address"]).try_into().unwrap();
    let nodes: Vec<Vec<u8>> = p["accountProof"].as_array().unwrap().iter().map(bytes).collect();
    for r in [rules(), tight(1_200), tight(700)] {
        let (steps, walk) = es::account_steps(number, &account, &state_root, &nodes, &r).unwrap();
        assert_eq!(nodes_of(&steps), nodes);
        assert!(steps.iter().all(|s| s.trie == trie::STATE && s.number == number && s.account == account));
        assert!(steps.iter().all(|s| s.nodes.iter().map(Vec::len).sum::<usize>() <= r.max_eth_step_bytes as usize));
        chained(&steps, &state_root, &ep::path_state(&account));
        let Walk::Present(v) = walk else { panic!("the account is present: {walk:?}") };
        let storage_root = ep::value_state(&v).unwrap().storage_root;
        for slot in p["storage"].as_array().unwrap() {
            let key = unhex32(s(&slot["key"])).unwrap();
            let sn: Vec<Vec<u8>> = slot["proof"].as_array().unwrap().iter().map(bytes).collect();
            let (st, w) = es::slot_steps(number, &account, &storage_root, &key, &sn, &r).unwrap();
            assert_eq!(nodes_of(&st), sn);
            assert!(st.iter().all(|x| x.trie == trie::STORAGE && x.key == key));
            chained(&st, &storage_root, &ep::path_storage(&key));
            let want = quantity(&slot["value"]);
            match w {
                Walk::Present(v) => {
                    let word = ep::value_storage(&v).unwrap();
                    assert_eq!(&word[32 - want.len()..], &want[..], "slot {}", s(&slot["key"]));
                    assert!(word[..32 - want.len()].iter().all(|b| *b == 0));
                }
                Walk::Absent { .. } => assert!(want.is_empty(), "an absent slot reads zero"),
                Walk::Continue { .. } => panic!("a slot's proof ends with its value"),
            }
        }
    }
}

#[test]
fn a_node_over_the_step_size_has_no_plan() {
    let fx = fixtures();
    let p = &fx["proof"];
    let header = bytes(&p["header"]);
    let account: [u8; 20] = bytes(&p["address"]).try_into().unwrap();
    let nodes: Vec<Vec<u8>> = p["accountProof"].as_array().unwrap().iter().map(bytes).collect();
    let big = nodes.iter().map(Vec::len).max().unwrap();
    let r = tight(big as u32 - 1);
    let at = nodes.iter().position(|n| n.len() == big).unwrap();
    let got = es::account_steps(header_number(&header), &account, &header_root(&header, 3), &nodes, &r);
    assert_eq!(got.unwrap_err(), PlanError::NodeTooLarge { item: at + 1, bytes: big });
}

#[test]
fn a_proof_from_another_root_has_no_plan() {
    let fx = fixtures();
    let p = &fx["proof"];
    let account: [u8; 20] = bytes(&p["address"]).try_into().unwrap();
    let nodes: Vec<Vec<u8>> = p["accountProof"].as_array().unwrap().iter().map(bytes).collect();
    let got = es::account_steps(1, &account, &[7; 32], &nodes, &rules());
    assert_eq!(got.unwrap_err(), PlanError::Proof { item: 1 });
}

/// The receipts the fixtures prove: (fixture, transaction index).
const RECEIPTS: [(&str, u16); 6] =
    [("receipts", 2), ("receipts", 12), ("receipts", 24), ("leaf", 104), ("type1", 119), ("child", 140)];

#[test]
fn a_receipts_log_walks_then_parses_in_parts_as_the_chain_does() {
    let fx = fixtures();
    for (name, idx) in RECEIPTS {
        let t = &fx[name];
        let header = bytes(&t["header"]);
        let (number, root) = (header_number(&header), header_root(&header, 5));
        let nodes: Vec<Vec<u8>> = t["paths"][idx.to_string()].as_array().unwrap().iter().map(bytes).collect();
        let leaf = nodes.last().unwrap().clone();
        for r in [rules(), tight(1_000), tight(600)] {
            let (steps, status, log_hash) = match es::receipt_steps(number, idx, 0, &root, &nodes, &r) {
                Ok(x) => x,
                // A receipt with no log has nothing to prove.
                Err(PlanError::NoSuchLog { .. }) => continue,
                Err(e) => panic!("{name} {idx} at {}: {e:?}", r.max_eth_step_bytes),
            };
            let walk: Vec<_> = steps.iter().filter(|s| s.trie == trie::RECEIPTS).cloned().collect();
            let parts: Vec<_> = steps.iter().filter(|s| s.trie == trie::RECEIPT_LEAF).cloned().collect();
            assert_eq!(walk.len() + parts.len(), steps.len(), "the walk, then the parts");
            assert_eq!(nodes_of(&walk), nodes[..nodes.len() - 1].to_vec(), "{name} {idx}");
            chained(&walk, &root, &ep::path_receipt(idx));
            assert!(parts.len() >= 2, "{name} {idx}: a FIRST part never ends a leaf");
            assert_eq!(parts.iter().map(|p| p.last).collect::<Vec<_>>().first(), Some(&part::FIRST));
            assert_eq!(parts.last().unwrap().last, part::LAST);
            assert!(parts[1..parts.len() - 1].iter().all(|p| p.last == part::MIDDLE && p.skip == 0));
            let joined: Vec<u8> = parts.iter().flat_map(|p| p.nodes[0].clone()).collect();
            assert_eq!(joined, leaf, "the parts are the leaf");
            assert!(parts.iter().all(|p| p.nodes[0].len() <= r.max_eth_step_bytes as usize));
            assert!(parts.iter().all(|p| p.key == es::index_key(idx) && p.log_pos == 0));
            assert!(status <= 1 && log_hash != ZERO32, "{name} {idx}");
        }
    }
}

#[test]
fn a_log_past_the_receipts_logs_has_no_plan() {
    let fx = fixtures();
    let t = &fx["receipts"];
    let header = bytes(&t["header"]);
    let nodes: Vec<Vec<u8>> = t["paths"]["2"].as_array().unwrap().iter().map(bytes).collect();
    let got = es::receipt_steps(header_number(&header), 2, 9_999, &header_root(&header, 5), &nodes, &rules());
    assert_eq!(got.unwrap_err(), PlanError::NoSuchLog { log_pos: 9_999 });
}

#[test]
fn child_steps_go_down_from_the_held_header() {
    let fx = fixtures();
    // The shape only (the chain checks the hash link): step k records
    // chain[k] with chain[k - 1] as its child.
    let a = bytes(&fx["child"]["header"]);
    let b = bytes(&fx["leaf"]["header"]);
    let steps = es::child_steps(&[a.clone(), b.clone(), a.clone()], &rules()).unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!((steps[0].header.clone(), steps[0].child.clone(), steps[0].via), (b.clone(), a.clone(), 1));
    assert_eq!((steps[1].header.clone(), steps[1].child.clone()), (a.clone(), b));
    assert!(es::child_steps(std::slice::from_ref(&a), &rules()).unwrap().is_empty(), "a held header needs no step");
    let h = es::history_step(a.clone(), 9, &rules()).unwrap();
    assert_eq!((h.via, h.anchor, h.child.is_empty()), (2, 9, true));
}
