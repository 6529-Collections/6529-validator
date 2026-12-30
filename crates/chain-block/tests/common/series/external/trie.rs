//! Short Ethereum tries for the signed native inputs. Each path and header
//! is built from its contents. Only the synthetic committee supplies a root.
use super::*;
use ep::{encode_index as int, list_header};

pub(super) fn bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return data.to_vec();
    }
    let mut header = list_header(data.len());
    header[0] -= 0x40;
    header.extend(data);
    header
}

pub(super) fn list(fields: &[Vec<u8>]) -> Vec<u8> {
    let mut raw = list_header(fields.iter().map(Vec::len).sum());
    for field in fields {
        raw.extend(field);
    }
    raw
}

const EMITTER: [u8; 20] = [5; 20];

fn topic() -> B32 {
    keccak256(b"Transfer(uint256)")
}

// Both logs have the same address and topic, so the receipt and block
// have identical bloom filters.
fn bloom() -> [u8; 256] {
    let mut result = [0; 256];
    for hash in [keccak256(&EMITTER), keccak256(&topic())] {
        for pair in hash[..6].chunks_exact(2) {
            let bit = usize::from(u16::from_be_bytes([pair[0], pair[1]]) & 2047);
            result[255 - bit / 8] |= 1 << (bit % 8);
        }
    }
    result
}

pub(super) fn header(n: u64, seconds: u64, parent: B32, state: B32, receipts: B32) -> Vec<u8> {
    let header = list(&[
        bytes(&parent),
        bytes(&keccak256(&[0xc0])),
        bytes(&[0; 20]),
        bytes(&state),
        bytes(&ep::empty_trie()),
        bytes(&receipts),
        bytes(&if n == 30 { bloom() } else { [0; 256] }),
        int(0),
        int(n),
        int(30_000_000),
        int(if n == 30 { 52_000 } else { 0 }),
        int(seconds),
        bytes(&[]),
        bytes(&[9; 32]),
        bytes(&[0; 8]),
        int(1_000_000_000),
        bytes(&ep::empty_trie()),
        int(0),
        int(0),
        bytes(&[10; 32]),
        bytes(&[11; 32]),
    ]);
    let f = ep::header_fields(&header, &ep::HEADER_ITEMS).unwrap();
    assert_eq!((f.number, f.timestamp, f.state_root, f.receipts_root), (n, seconds, state, receipts));
    header
}

pub(super) fn leaf(path: &[u8], value: &[u8]) -> Vec<u8> {
    list(&[bytes(path), bytes(value)])
}

pub(super) fn contract(root: B32, code: B32) -> Vec<u8> {
    list(&[int(1), int(0), bytes(&root), bytes(&code)])
}

pub(super) fn history(block_hash: B32) -> (Vec<u8>, Vec<u8>) {
    let word = &block_hash[block_hash.iter().take_while(|&&b| b == 0).count()..];
    let slot = leaf(&[&[0x20][..], &keccak256(&uint_word(30))].concat(), &bytes(word));
    let owner = leaf(&[&[0x20][..], &keccak256(&HISTORY_CONTRACT)].concat(), &contract(keccak256(&slot), [6; 32]));
    (owner, slot)
}

pub(super) struct Logs {
    pub leaf: Vec<u8>,
    pub hashes: [B32; 2],
    pub first: usize,
    pub second: usize,
}

pub(super) fn receipt() -> Logs {
    let emitter = EMITTER;
    let topic = topic();
    let amount = [uint_word(30), uint_word(40)];
    let events = amount.map(|a| list(&[bytes(&emitter), list(&[bytes(&topic)]), bytes(&a)]));
    let mut encoded = vec![2];
    encoded.extend(list(&[int(1), int(52_000), bytes(&bloom()), list(&events)]));
    let value = ep::value_receipt(&encoded).unwrap();
    let hashes = amount.map(|a| ep::log_hash(&emitter, &[topic], &a));
    assert_eq!([value.logs[0].hash(), value.logs[1].hash()], hashes);
    let leaf = leaf(&[0x20, 0x80], &encoded);
    let second = leaf.len() - events[1].len();
    let first = second - events[0].len();
    Logs { leaf, hashes, first, second }
}
