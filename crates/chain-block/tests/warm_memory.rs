//! The warm copy's memory a record, against a bound, as the store's memory
//! tests bound the store's. The world is address candidates, each with its
//! entry and an AccountKeys of one NAMED key, as all but the admitted of
//! 8.1's bound's are; at the bound the copy measured about 194 bytes a
//! record (the module doc of `warm`).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use chain_block::warm::Warm;
use chain_exec::typed::{self, AccountKeys, BlsKey, CandidateAt, NamedKey};
use chain_state::{keys, State};
use chain_tx::hash::{keccak256, B32};

struct Counting;

thread_local! {
    static LIVE: Cell<i64> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.with(|c| c.set(c.get() + l.size() as i64));
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.with(|c| c.set(c.get() - l.size() as i64));
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        LIVE.with(|c| c.set(c.get() + new as i64 - l.size() as i64));
        unsafe { System.realloc(p, l, new) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// The bound a record: the bound's 194 bytes with room for the map's
/// growth.
const PER_RECORD: i64 = 256;

fn account(i: u32) -> B32 {
    let mut a = [0u8; 32];
    a[12..].copy_from_slice(&keccak256(format!("chain-block warm memory wallet {i}").as_bytes())[..20]);
    a
}

#[test]
fn the_copy_holds_under_256_bytes_a_record() {
    const N: u32 = 20_000;
    let mut s = State::new();
    for i in 0..N {
        let a = account(i);
        let e = CandidateAt {
            account: a,
            weight: 2_000_000 + u64::from(i),
            keys: 1,
            flags: CandidateAt::ADDRESS,
            authorized_ms: 1_797_000_000_000,
            last_vote_ms: 1_797_000_000_000,
            excluded_until_day: 20_830,
            fence_flip_ms: 0,
        };
        typed::put(&mut s, &keys::candidate_at(i), &e).unwrap();
        let key = NamedKey { pubkey: BlsKey([i as u8; 48]), share: 10_000 };
        typed::put(&mut s, &keys::account_keys(&a), &AccountKeys { keys: vec![key], wallets: vec![] }).unwrap();
    }
    let before = LIVE.with(Cell::get);
    let w = Warm::build(&s).unwrap();
    let per = (LIVE.with(Cell::get) - before) / w.len() as i64;
    eprintln!("the warm copy holds {per} bytes a record over {} records", w.len());
    assert_eq!(w.len(), 2 * N as usize);
    assert!(per <= PER_RECORD, "{per} bytes a record; the bound is {PER_RECORD}");
}
