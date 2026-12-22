//! Shared helpers for the mempool machine's tests.
#![allow(dead_code)]

use chain_node::sm::mempool::{Cfg, Event, Head, Mempool, Namespace, Rules, Source, Tx};
use chain_tx::hash::{keccak256, B32};
use chain_tx::testing::Wallet;
use chain_tx::Reject;

/// The RU base fee at rule version 1's floor.
pub const B2: u128 = 10_000_000_000_000;

/// Rule version 1's values.
pub fn v1() -> Rules {
    Rules::from(&chain_tx::Rules::v1([0; 32]))
}

/// The tests' validator secret.
pub const SECRET: B32 = [7; 32];

pub fn cfg() -> Cfg {
    Cfg::new(SECRET)
}

/// An empty mempool under `rules` at an RU base fee of `b2` and a bytes
/// base fee of 0, with the tests' secret.
pub fn pool(rules: Rules, b2: u128) -> Mempool {
    Mempool::new(cfg(), rules, 0, b2)
}

/// A `maxFee` that covers any tip the tests use at base fees of 0: its
/// payable tip is its `tipPerRU`.
pub const FUNDED: u128 = 1_000_000_000_000_000_000_000_000_000_000;

/// The address account of the test wallet `seed`, on `lane`. Each wallet's
/// key is derived once a thread: secp256k1 is slow in a debug build.
pub fn ns(seed: &str, lane: u8) -> Namespace {
    thread_local! {
        static KEYS: std::cell::RefCell<std::collections::HashMap<String, B32>> = Default::default();
    }
    let key_id = KEYS.with(|k| {
        *k.borrow_mut().entry(seed.to_string()).or_insert_with(|| Wallet::from_seed(seed.as_bytes()).key_id())
    });
    Namespace { principal: [0; 32], key_id, lane }
}

/// The `i`th of many namespaces: an identity's principal made up from `i`,
/// with one test wallet's key, so a test can use thousands without
/// deriving a key for each.
pub fn ns_n(i: u64) -> Namespace {
    Namespace { principal: keccak256(&i.to_be_bytes()), ..ns("many", 0) }
}

/// A transfer-sized transaction whose txId hashes its fields and `salt`,
/// so equal fields give equal txIds.
pub fn tx(ns: Namespace, nonce: u64, max_fee: u128, tip: u128, salt: u64) -> Tx {
    let mut t = Tx {
        tx_id: [0; 32],
        ns,
        nonce,
        max_fee,
        tip_per_ru: tip,
        bytes: 342,
        max_work: 143_200,
        expires_at: 4_000_000_000_000,
    };
    t.tx_id = id_of(&t, salt);
    t
}

pub fn id_of(t: &Tx, salt: u64) -> B32 {
    let mut b = Vec::new();
    b.extend_from_slice(&t.ns.principal);
    b.extend_from_slice(&t.ns.key_id);
    b.push(t.ns.lane);
    b.extend_from_slice(&t.nonce.to_be_bytes());
    b.extend_from_slice(&t.max_fee.to_be_bytes());
    b.extend_from_slice(&t.tip_per_ru.to_be_bytes());
    b.extend_from_slice(&t.bytes.to_be_bytes());
    b.extend_from_slice(&t.max_work.to_be_bytes());
    b.extend_from_slice(&t.expires_at.to_be_bytes());
    b.extend_from_slice(&salt.to_be_bytes());
    keccak256(&b)
}

/// A copy of `t`, admissible but for the nonce.
pub fn offer(t: Tx, next: u64, from: Source, now_ms: u64) -> Event {
    Event::Tx { tx: t, next, verdict: Ok(()), from, now_ms }
}

/// A copy of `t` the shell refused with `r`.
pub fn refused(t: Tx, next: u64, r: Reject) -> Event {
    Event::Tx { tx: t, next, verdict: Err(r), from: Source::Chosen, now_ms: 0 }
}

/// A head that keeps every held namespace's next, at `slot_ms`.
pub fn head_keeping(m: &Mempool, slot_ms: u64) -> Head {
    Head {
        nexts: m.namespaces().map(|n| (*n, m.next(n).unwrap())).collect(),
        b1: m.b1(),
        b2: m.b2(),
        slot_ms,
        rules: m.rules(),
        inadmissible: Vec::new(),
    }
}

/// keccak256(secret || txId) as a 256-bit number modulo `max + 1`, by
/// halves: (hi x 2^128 + lo) mod m.
pub fn wait_by_halves(secret: &B32, id: &B32, max: u32) -> u32 {
    let h = keccak256(&[&secret[..], &id[..]].concat());
    let (hi, lo) = (u128::from_be_bytes(h[..16].try_into().unwrap()), u128::from_be_bytes(h[16..].try_into().unwrap()));
    let m = u128::from(max) + 1;
    let two128 = (u128::MAX % m + 1) % m;
    (((hi % m) * two128 % m + lo % m) % m) as u32
}
