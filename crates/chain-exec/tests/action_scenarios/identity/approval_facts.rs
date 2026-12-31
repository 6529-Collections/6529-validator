//! A synthetic Ethereum parent and child with two accounts. The wallet
//! already has code at G. The approval contract records the intent at H.
use super::*;
use chain_tx::{
    eth_ops::{via, ExternalCheckpointSubmit, ExternalInputSubmit},
    eth_proof::{self as ep, encode_index as uint, trie},
    hash::keccak256,
};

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

// A branch over the first nibble, then a leaf with 63 nibbles remaining.
fn account(w: [u8; 20], storage: B32, code: B32) -> (usize, Vec<u8>) {
    let mut path = keccak256(&w);
    let index = usize::from(path[0] >> 4);
    path[0] = 0x30 | (path[0] & 15);
    let value = list([uint(1), uint(0), bytes(&storage), bytes(&code)]);
    (index, list([bytes(&path), bytes(&value)]))
}

fn state(storage: B32) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (i, w) = account(SAFE, ep::empty_trie(), [0x77; 32]);
    let (j, c) = account(ap::APPROVALS_CONTRACT, storage, ap::RUNTIME_CODE_HASH);
    assert_ne!(i, j);
    let mut branches = vec![bytes(&[]); 17];
    branches[i] = bytes(&keccak256(&w));
    branches[j] = bytes(&keccak256(&c));
    (list(branches), w, c)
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

pub(super) fn submit(x: &mut Run, change: B32) {
    let r = &x.p.rules;
    let key = ap::prove_slot(&SAFE, &r.network_id, &change);
    let path = [&[0x20][..], &keccak256(&key)].concat();
    let word = ap::word(B, FACTS);
    let trimmed = &word[word.iter().position(|&b| b != 0).unwrap()..];
    let storage = list([bytes(&path), bytes(&bytes(trimmed))]);
    let (before, wallet_node, _) = state(ep::empty_trie());
    let (after, _, contract_node) = state(keccak256(&storage));
    // The boundary tests run earlier than the last supported Ethereum
    // timestamp. Their retained head must already exist at appointment.
    let stamp = r.approval_facts_until.min(r.eth_known_until).min(x.now / 1_000) - 1;
    let parent = header(G, stamp - 12, ZERO32, keccak256(&before));
    let child = header(H, stamp, keccak256(&parent), keccak256(&after));
    // Only the child head is assumed. The parent, the wallet's code,
    // the contract account and the exact approval word are signed inputs.
    let h = EthHeader {
        hash: keccak256(&child),
        state_root: keccak256(&after),
        receipts_root: ep::empty_trie(),
        source: typed::SOURCE_HEAD,
        timestamp: stamp,
        added_ms: x.now,
        next: 0,
    };
    typed::put(&mut x.s, &keys::eth_header(H), &h).unwrap();
    let parent =
        Op::ExternalCheckpointSubmit(ExternalCheckpointSubmit { header: parent, via: via::CHILD, child, anchor: 0 });
    x.address_op(1, &parent, 0);
    let prove = |number, account, nodes| {
        Op::ExternalInputSubmit(ExternalInputSubmit { number, account, trie: trie::STATE, nodes, ..Default::default() })
    };
    let slot = Op::ExternalInputSubmit(ExternalInputSubmit {
        number: H,
        account: ap::APPROVALS_CONTRACT,
        key,
        trie: trie::STORAGE,
        nodes: vec![storage],
        ..Default::default()
    });
    x.address_op(1, &slot, codes::NOT_FOUND);
    x.address_op(1, &prove(G, SAFE, vec![before, wallet_node]), 0);
    x.address_op(1, &prove(H, ap::APPROVALS_CONTRACT, vec![after, contract_node]), 0);
    x.address_op(1, &slot, 0);
    let received = typed::get::<EthSlot, _>(&x.s, &keys::eth_slot(H, &ap::APPROVALS_CONTRACT, &key)).unwrap();
    assert_eq!((received.proven, received.word), (1, word));
}
