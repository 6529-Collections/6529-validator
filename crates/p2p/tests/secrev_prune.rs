//! Regression test for proof of concept C1 of the security review of 0.1.0
//! (2026-10-31): gossipsub 0.50.0 kept a PRUNE backoff for any topic hash a
//! peer named, for up to 3,600 s, and the gossip gate passed control
//! messages to it unfiltered. One connected peer streamed PRUNEs for random
//! topics; the victim kept 145 MiB alive for 9.1 MiB received, and the peer
//! kept its score and its connection.
//!
//! Now the gate drops control actions naming a topic outside this
//! network's six, and charges them to the sender: the victim keeps
//! nothing of them, and the sender is banned. (The patched gossipsub's own
//! half is `tests/gossipsub_patch.rs`.) Counting allocator: one test in this
//! file.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{prune_attacker, prune_rpc, spawn_node, PRUNES_PER_RPC};
use p2p::AcceptAll;

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
// SAFETY: forwards to the system allocator; the counter is statistics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            LIVE.fetch_add(l.size(), Ordering::Relaxed);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(l) };
        if !p.is_null() {
            LIVE.fetch_add(l.size(), Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        LIVE.fetch_sub(l.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, n) };
        if !q.is_null() {
            LIVE.fetch_sub(l.size(), Ordering::Relaxed);
            LIVE.fetch_add(n, Ordering::Relaxed);
        }
        q
    }
}
#[global_allocator]
static A: Counting = Counting;

const MIB: f64 = 1024.0 * 1024.0;

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn prunes_for_unknown_topics_are_dropped_and_charged() {
    let v = spawn_node(AcceptAll, |_| {});
    tokio::time::sleep(Duration::from_millis(500)).await;
    let base = LIVE.load(Ordering::Relaxed);

    let rpcs = 600u64;
    let wire: usize = (0..rpcs).map(|r| prune_rpc(r * PRUNES_PER_RPC, PRUNES_PER_RPC).len()).sum();
    let id = prune_attacker(v.dial_addr(), v.id, rpcs, Vec::new());
    // The sender is banned: its refused control actions count towards its
    // ignore load, past the unproven peers' threshold.
    let t = Instant::now();
    while !v.banned(&id) {
        assert!(t.elapsed() < Duration::from_secs(30), "the PRUNE flooder was never banned");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let banned_after = t.elapsed();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let live = LIVE.load(Ordering::Relaxed).saturating_sub(base);
    let stats = v.handle.peer_stats(id).await.unwrap().unwrap_or_default();
    let connected = v.handle.connected_peers().await.unwrap().contains(&id);
    println!(
        "attacker offered {:.1} MiB of PRUNEs ({} topics); banned after {banned_after:?} with {} actions refused; victim live growth {:.2} MiB; still connected: {connected}",
        wire as f64 / MIB,
        rpcs * PRUNES_PER_RPC,
        stats.rate_limited,
        live as f64 / MIB,
    );
    assert!(!connected);
    assert!(stats.rate_limited as f64 >= p2p::provisional::SCORE_IGNORE_FLOOD_THRESHOLD_UNPROVEN, "{stats:?}");
    // Before the fix the victim kept over three times what it was sent,
    // for an hour. Now it keeps nothing of it.
    assert!((live as f64) < 4.0 * MIB, "{live} bytes retained");
}
