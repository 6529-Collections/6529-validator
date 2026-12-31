//! A synthetic Ethereum parent includes the wallet code. Its child
//! commits to the four intents. The chain sees the child by attestation
//! and learns everything else through ordinary signed proof requests.
//! The test builds state proofs, without executing Ethereum contracts.
use super::*;
use chain_exec::eth::head::EthHeadAttest;
use chain_tx::{
    eth_input::{no_events, EthHead, CLASS_VERIFIED},
    eth_ops::{via, ExternalCheckpointSubmit, ExternalInputSubmit},
    eth_proof::{self as ep, encode_index as uint, trie},
};

pub(super) const CODE: &[u8] = &[0x60, 0, 0x60, 0, 0xf3];

fn bytes(v: &[u8]) -> Vec<u8> {
    if v.len() == 1 && v[0] < 0x80 {
        return v.to_vec();
    }
    // RLP byte strings and lists use the same length with different tags.
    let mut prefix = ep::list_header(v.len());
    prefix[0] -= 0x40;
    prefix.extend_from_slice(v);
    prefix
}

fn list(items: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    let body: Vec<_> = items.into_iter().flatten().collect();
    [ep::list_header(body.len()), body].concat()
}

type Path = Vec<u8>;
type Nodes = Vec<Vec<u8>>;

fn compact(path: &[u8], leaf: bool) -> Vec<u8> {
    let odd = path.len() % 2;
    let mut nibbles = vec![u8::from(leaf) * 2 + odd as u8];
    if odd == 0 {
        nibbles.push(0);
    }
    nibbles.extend(path);
    bytes(&nibbles.chunks_exact(2).map(|p| p[0] << 4 | p[1]).collect::<Vec<_>>())
}

// Each account or storage value in this fixture makes a leaf long enough
// to use a hash reference. Keep a proof for each of the requested paths.
fn build(rows: &[(Path, Vec<u8>)], ids: &[usize], depth: usize, proofs: &mut [Nodes]) -> B32 {
    let (first, value) = &rows[ids[0]];
    let node = if ids.len() == 1 {
        list([compact(&first[depth..], true), bytes(value)])
    } else {
        let split =
            (depth..first.len()).find(|&i| ids.iter().any(|&id| rows[id].0[i] != first[i])).expect("distinct keys");
        if split > depth {
            list([compact(&first[depth..split], false), bytes(&build(rows, ids, split, proofs))])
        } else {
            let mut branches = vec![bytes(&[]); 17];
            for nibble in 0u8..16 {
                let children: Vec<_> = ids.iter().copied().filter(|&id| rows[id].0[depth] == nibble).collect();
                if !children.is_empty() {
                    branches[usize::from(nibble)] = bytes(&build(rows, &children, depth + 1, proofs));
                }
            }
            list(branches)
        }
    };
    assert!(node.len() >= 32);
    for &i in ids {
        proofs[i].push(node.clone());
    }
    keccak256(&node)
}

fn tree<const N: usize>(rows: [(Path, Vec<u8>); N]) -> (B32, [Nodes; N]) {
    let mut proofs = std::array::from_fn(|_| Nodes::new());
    let root = build(&rows, &(0..N).collect::<Vec<_>>(), 0, &mut proofs);
    for ((path, value), nodes) in rows.into_iter().zip(&mut proofs) {
        nodes.reverse();
        assert_eq!(ep::verify(&root, &path, 0, nodes, true).unwrap(), ep::Walk::Present(value));
    }
    (root, proofs)
}

fn state(storage: B32) -> (B32, [Nodes; 2]) {
    let row = |account, storage: B32, code: B32| {
        (ep::path_state(account), list([uint(1), uint(0), bytes(&storage), bytes(&code)]))
    };
    tree([row(&SAFE, ep::empty_trie(), keccak256(CODE)), row(&ap::APPROVALS_CONTRACT, storage, ap::RUNTIME_CODE_HASH)])
}

fn header(number: u64, stamp: u64, parent: B32, state_root: B32) -> Vec<u8> {
    let empty = bytes(&ep::empty_trie());
    list([
        bytes(&parent),
        bytes(&keccak256(&[0xc0])),
        bytes(&[0; 20]),
        bytes(&state_root),
        empty.clone(),
        empty.clone(),
        bytes(&[0; 256]),
        uint(0),
        uint(number),
        uint(30_000_000),
        uint(0),
        uint(stamp),
        bytes(&[]),
        bytes(&ZERO32),
        bytes(&[0; 8]),
        uint(1),
        empty,
        uint(0),
        uint(0),
        bytes(&ZERO32),
        bytes(&ZERO32),
    ])
}

fn attest(life: &mut Story<'_>, head: EthHead) {
    let r = life.chain.sched.rules_at(life.next()).unwrap();
    assert!(head.timestamp < r.approval_facts_until && head.timestamp < r.eth_known_until);
    let round = (life.time() / DAY) as u32;
    let list = life.chain.list(round);
    let keys: Vec<_> = list.iter().map(|e| (&e.pubkey, 1)).collect();
    let mut item = EthHeadAttest {
        head,
        round,
        events_root: no_events(),
        source_class: CLASS_VERIFIED,
        signers: signer_bits(keys.len(), &(0..keys.len()).collect::<Vec<_>>()),
        aggregate: [0; 96],
    };
    item.aggregate = chain_block::testing::sign(&item.digest(&actions::NET, r.eth_chain_id), &keys);
    life.frame(life.next(), None, Body { system: vec![item.system_item()], ..Default::default() });
    let row = typed::get::<typed::EthHeader, _>(&life.chain.state, &keys::eth_header(H)).unwrap();
    assert_eq!(
        (row.source, row.hash, row.state_root, row.timestamp),
        (typed::SOURCE_HEAD, head.hash, head.state_root, head.timestamp)
    );
}

// Derive the EVM mapping independently from the submitted transaction.
// The one signer contributes role 0, key type 3 and a full address word.
// The with-code mapping nests wallet, network and change under slot zero.
fn approval_slot(intent: &Intent) -> B32 {
    use chain_tx::hash::keccak256_parts;
    let mut address = ZERO32;
    address[12..].copy_from_slice(&SAFE);
    let signers = keccak256_parts(&[&[0, 3], &address]);
    let id = keccak256_parts(&[&intent.tx.tx_id().unwrap(), &signers]);
    assert_eq!(id, intent.id);
    let change = keccak256_parts(&[&[1], &id]);
    assert_eq!(change, intent.change());
    let wallet = keccak256_parts(&[&address, &ZERO32]);
    let network = keccak256_parts(&[&actions::NET, &wallet]);
    keccak256_parts(&[&change, &network])
}

pub(super) fn submit(life: &mut Story<'_>, intents: &[Intent; 4]) {
    let first = &intents[0];
    let keys = intents.each_ref().map(approval_slot);
    let word = ap::word(H, ap::code_facts(CODE));
    let value = bytes(&word[word.iter().position(|&b| b != 0).unwrap()..]);
    let (storage, paths) = tree(keys.map(|k| (ep::path_storage(&k), value.clone())));
    let (before, [wallet_nodes, _]) = state(ep::empty_trie());
    let (after, [_, contract_nodes]) = state(storage);
    let r = life.chain.sched.rules_at(life.next()).unwrap();
    let timestamp = (life.time() - u64::from(r.eth_min_age_ms)) / 1000;
    let parent = header(G, timestamp - 12, ZERO32, before);
    let hash = keccak256(&parent);
    let child = header(H, timestamp, hash, after);
    let head_hash = keccak256(&child);
    attest(life, EthHead { number: H, hash: head_hash, state_root: after, receipts_root: ep::empty_trie(), timestamp });
    first.missing(life, codes::NOT_FOUND);
    let op =
        Op::ExternalCheckpointSubmit(ExternalCheckpointSubmit { header: parent, via: via::CHILD, child, anchor: 0 });
    send(life, 1, op, 0);
    let prior = typed::get::<typed::EthHeader, _>(&life.chain.state, &keys::eth_header(G)).unwrap();
    assert_eq!((prior.source, prior.hash, prior.state_root), (typed::SOURCE_PROVEN, hash, before));
    println!(
        "APPROVALS_ETH|{G}|{}|{}|{H}|{}|{}",
        chain_tx::hash::hex(&hash),
        chain_tx::hash::hex(&before),
        chain_tx::hash::hex(&head_hash),
        chain_tx::hash::hex(&after)
    );
    let account = |number, account, nodes| {
        Op::ExternalInputSubmit(ExternalInputSubmit { number, account, trie: trie::STATE, nodes, ..Default::default() })
    };
    let slot = |key, nodes| {
        Op::ExternalInputSubmit(ExternalInputSubmit {
            number: H,
            account: ap::APPROVALS_CONTRACT,
            key,
            trie: trie::STORAGE,
            nodes,
            ..Default::default()
        })
    };
    send(life, 1, slot(keys[0], paths[0].clone()), codes::NOT_FOUND);
    send(life, 1, account(H, ap::APPROVALS_CONTRACT, contract_nodes), 0);
    let a =
        typed::get::<typed::EthAccount, _>(&life.chain.state, &keys::eth_account(H, &ap::APPROVALS_CONTRACT)).unwrap();
    assert_eq!((a.exists, a.storage_root, a.code_hash), (1, storage, ap::RUNTIME_CODE_HASH));
    // All four leaves have the same value. A path to the wrong leaf
    // must fail even though it starts at the correct storage root.
    send(life, 1, slot(keys[0], paths[1].clone()), codes::INVALID_PROOF);
    for key in &keys {
        assert!(!records::exists(&life.chain.state, &keys::eth_slot(H, &ap::APPROVALS_CONTRACT, key)).unwrap());
    }
    for (key, nodes) in keys.into_iter().zip(paths) {
        send(life, 1, slot(key, nodes), 0);
        let got = typed::get::<typed::EthSlot, _>(&life.chain.state, &keys::eth_slot(H, &ap::APPROVALS_CONTRACT, &key))
            .unwrap();
        assert_eq!((got.proven, got.word), (1, word));
    }
    first.missing(life, codes::NOT_FOUND);
    send(life, 1, account(G, SAFE, wallet_nodes), 0);
    let w = typed::get::<typed::EthAccount, _>(&life.chain.state, &keys::eth_account(G, &SAFE)).unwrap();
    assert_eq!((w.exists, w.code_hash), (1, keccak256(CODE)));
    send(life, 1, first.proof(H), codes::APPROVER_NOT_COUNTED);
    assert!(!first.proven(life));
}
