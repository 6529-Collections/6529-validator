//! Signed checkpoints start with one synthetic head on the native test clock.
//! Both header links, the account, two slots and the receipt come from proofs.
//! The test roster signs the head. No external finality is assumed.
use super::*;
use chain_exec::{
    eth::{facts, head::EthHeadAttest, proof::HISTORY_CONTRACT},
    typed::{SOURCE_HEAD, SOURCE_PROVEN},
};
use chain_tx::{
    codes,
    eth_input::{no_events, EthHead, CLASS_VERIFIED},
    eth_ops::{via, ExternalCheckpointSubmit, ExternalInputSubmit},
    eth_proof::{self as ep, trie},
};

#[path = "external/trie.rs"]
mod input;
#[path = "external/tokens.rs"]
mod tokens;

pub(crate) const TOKENS: Case = Case {
    name: "TOKEN_LINES",
    calendar: tokens::route,
    anchor: accounts,
    votes: None,
    volatile: &[1, 8, 11, 64, 20186, 20188, 20192],
    durable: &[3, 10, 13, 65, 20191, 20195],
    blocks: 560,
    requests: tokens::run,
};

pub(crate) const CASE: Case = Case {
    name: "EXTERNAL",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[1, 7, 12, 16, 19],
    durable: &[3, 10, 15, 18, 20],
    blocks: 401,
    requests: run,
};

fn send(life: &mut Story<'_>, i: u8, op: Op, rc: u16, debit: u128) -> B32 {
    let order = transaction(&life.chain, life.next(), i, ZERO32, (op.code(), op.version()), op.to_value(), rc);
    life.submit_signed(order, ZERO32, (debit, 0))
}

fn submit(life: &mut Story<'_>, proof: ExternalInputSubmit, rc: u16) {
    send(life, 2, Op::ExternalInputSubmit(proof), rc, 0);
}

fn attest(life: &mut Story<'_>, head: EthHead) {
    let r = life.chain.sched.rules_at(life.next()).unwrap();
    let round = (life.time() / DAY) as u32;
    let list = life.chain.list(round);
    let keys: Vec<_> = list.iter().map(|e| (&e.pubkey, 1)).collect();
    let mut item = EthHeadAttest {
        head,
        round,
        source_class: CLASS_VERIFIED,
        events_root: no_events(),
        signers: signer_bits(keys.len(), &(0..keys.len()).collect::<Vec<_>>()),
        aggregate: [0; 96],
    };
    item.aggregate = chain_block::testing::sign(&item.digest(&actions::NET, r.eth_chain_id), &keys);
    life.frame(life.next(), None, Body { system: vec![item.system_item()], ..Default::default() });
    let known = facts::eth_header(&life.chain.state, head.number).unwrap().unwrap();
    assert_eq!((known.source, known.hash, known.state_root), (SOURCE_HEAD, head.hash, head.state_root));
}

fn from_child(life: &mut Story<'_>, header: &[u8], child: &[u8], rc: u16) {
    let link = ExternalCheckpointSubmit { header: header.to_vec(), via: via::CHILD, child: child.to_vec(), anchor: 0 };
    send(life, 1, Op::ExternalCheckpointSubmit(link), rc, 0);
}

fn from_history(life: &mut Story<'_>, header: &[u8], rc: u16) {
    let link = ExternalCheckpointSubmit { header: header.to_vec(), via: via::HISTORY, child: vec![], anchor: 31 };
    send(life, 3, Op::ExternalCheckpointSubmit(link), rc, 0);
}

fn account(number: u64, owner: [u8; 20], line: u16, nodes: Vec<Vec<u8>>) -> ExternalInputSubmit {
    ExternalInputSubmit {
        trie: trie::STATE,
        number,
        account: owner,
        key: ZERO32,
        skip: 0,
        nodes,
        log_pos: 0,
        line,
        last: 0,
    }
}

fn storage_facts(life: &mut Story<'_>, account_leaf: Vec<u8>, slot_leaf: Vec<u8>, hash: B32) {
    let key = uint_word(30);
    let word = |k, node| ExternalInputSubmit {
        trie: trie::STORAGE,
        number: 31,
        key: k,
        ..account(31, HISTORY_CONTRACT, 0, vec![node])
    };
    let read = |c: &Chain, k: &B32| facts::eth_slot(&c.state, 31, &HISTORY_CONTRACT, k).unwrap();
    submit(life, word(key, slot_leaf.clone()), codes::NOT_FOUND);
    assert_eq!(read(&life.chain, &key), None);
    submit(life, account(31, HISTORY_CONTRACT, 0, vec![account_leaf.clone()]), 0);
    let held = facts::eth_account(&life.chain.state, 31, &HISTORY_CONTRACT).unwrap().unwrap();
    assert_eq!((held.exists, held.storage_root), (1, keccak256(&slot_leaf)));
    let other = [7; 20];
    submit(life, account(31, other, 0, vec![account_leaf]), 0);
    assert_eq!(facts::eth_account(&life.chain.state, 31, &other).unwrap().unwrap().exists, 0);
    let mut wrong = slot_leaf.clone();
    *wrong.last_mut().unwrap() ^= 1;
    submit(life, word(key, wrong), codes::INVALID_PROOF);
    assert_eq!(read(&life.chain, &key), None);
    submit(life, word(key, slot_leaf.clone()), 0);
    assert_eq!(read(&life.chain, &key), Some(hash));
    let absent = uint_word(41);
    assert_eq!(read(&life.chain, &absent), None);
    submit(life, word(absent, slot_leaf), 0);
    assert_eq!(read(&life.chain, &absent), Some(ZERO32));
}

// The receipt is small enough to open whole or in parts. Use both paths
// against the same root. The second log cannot be used before the last part.
fn logs(life: &mut Story<'_>, proof: input::Logs) {
    use chain_state::records;
    use ep::part;
    let event = |log_pos| ExternalInputSubmit {
        trie: trie::RECEIPTS,
        log_pos,
        ..account(30, [0; 20], 0, vec![proof.leaf.clone()])
    };
    submit(life, event(2), codes::NOT_FOUND);
    assert!(facts::eth_log(&life.chain.state, 30, 0, 2).unwrap().is_none());
    submit(life, event(0), 0);
    let seen = facts::eth_log(&life.chain.state, 30, 0, 0).unwrap().unwrap();
    assert_eq!((seen.status, seen.log_hash), (1, proof.hashes[0]));
    let chunk = |last, data: &[u8]| ExternalInputSubmit {
        trie: trie::RECEIPT_LEAF,
        log_pos: 1,
        last,
        ..account(30, [0; 20], 0, vec![data.to_vec()])
    };
    // The first part ends inside a skipped log, the next one ends at its boundary.
    let (prefix, end) = proof.leaf.split_at(proof.second);
    let (first, middle) = prefix.split_at(proof.first + 8);
    let pending = |i| keys::eth_leaf(&wallet(i).address(), 30, 0, 1);
    submit(life, chunk(part::FIRST, first), 0);
    assert!(records::exists(&life.chain.state, &pending(2)).unwrap());
    let moved = Op::ExternalInputSubmit(chunk(part::MIDDLE, middle));
    send(life, 3, moved, codes::INVALID_PROOF, 0);
    assert!(!records::exists(&life.chain.state, &pending(3)).unwrap());
    submit(life, chunk(part::MIDDLE, middle), 0);
    let mut wrong = end.to_vec();
    *wrong.last_mut().unwrap() ^= 1;
    submit(life, chunk(part::LAST, &wrong), codes::INVALID_PROOF);
    assert!(records::exists(&life.chain.state, &pending(2)).unwrap());
    assert!(facts::eth_log(&life.chain.state, 30, 0, 1).unwrap().is_none());
    submit(life, chunk(part::LAST, end), 0);
    let second = facts::eth_log(&life.chain.state, 30, 0, 1).unwrap().unwrap();
    assert_eq!((second.status, second.log_hash), (1, proof.hashes[1]));
    assert!(!records::exists(&life.chain.state, &pending(2)).unwrap());
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.eligible(cut);
    let age = life.chain.sched.rules_at(cut).unwrap().eth_min_age_ms;
    let now = (life.time() - u64::from(age)) / 1000;
    let receipt = input::receipt();
    let target = input::header(30, now - 24, [4; 32], ep::empty_trie(), keccak256(&receipt.leaf));
    let hash = keccak256(&target);
    let (owner, slot) = input::history(hash);
    let parent = input::header(31, now - 12, hash, keccak256(&owner), ep::empty_trie());
    let child = input::header(32, now, keccak256(&parent), [3; 32], ep::empty_trie());
    from_child(life, &parent, &child, codes::STALE_REFERENCE);
    attest(
        life,
        EthHead {
            number: 32,
            timestamp: now,
            hash: keccak256(&child),
            state_root: [3; 32],
            receipts_root: ep::empty_trie(),
        },
    );
    let wrong = input::header(31, now - 12, hash, [2; 32], ep::empty_trie());
    from_child(life, &wrong, &child, codes::INVALID_PROOF);
    assert!(facts::eth_header(&life.chain.state, 31).unwrap().is_none());
    from_child(life, &parent, &child, 0);
    let h = facts::eth_header(&life.chain.state, 31).unwrap().unwrap();
    assert_eq!((h.source, h.hash, h.state_root), (SOURCE_PROVEN, keccak256(&parent), keccak256(&owner)));
    from_child(life, &parent, &child, codes::ALREADY_EXISTS);
    from_history(life, &target, codes::NOT_FOUND);
    assert!(facts::eth_header(&life.chain.state, 30).unwrap().is_none());
    storage_facts(life, owner, slot, hash);
    from_history(life, &target, 0);
    let h = facts::eth_header(&life.chain.state, 30).unwrap().unwrap();
    assert_eq!((h.source, h.hash, h.receipts_root), (SOURCE_PROVEN, hash, keccak256(&receipt.leaf)));
    from_history(life, &target, codes::ALREADY_EXISTS);
    logs(life, receipt);
    assert_eq!(life.next(), cut + 21);
}
