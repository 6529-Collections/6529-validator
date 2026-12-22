//! Finding 1 of the third review (PoC H): peers sent 5-byte sync requests
//! and never read the answers. Each answer, a roster of 2 MiB, stayed in
//! memory until written or the 60 s request timeout, and the request stopped
//! counting as in flight once answered: four such peers held 145 MiB in
//! 8 s, and 96 peers could hold 18 to 36 GiB.
//!
//! Answers are now charged to their peer (8 MiB held) and to the host
//! (32 MiB held, one shared answer once) until written or failed, their
//! requests stay in flight until then, and an answer nobody reads fails
//! after its write deadline (10 s plus 128 KiB/s).
//!
//! A counting allocator measures every byte this process holds, so this
//! file has one test: other tests in the same binary would disturb the count.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::unread_answer_attacker;
use p2p::{AcceptAll, Bytes, Event, Host, HostConfig, Identity, Multiaddr, PeerId};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call forwards to the system allocator with the same layout;
// the counter is only a statistic.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            LIVE.fetch_add(layout.size(), Ordering::Relaxed);
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            LIVE.fetch_add(layout.size(), Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
            LIVE.fetch_add(new_size, Ordering::Relaxed);
        }
        p
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const MIB: usize = 1024 * 1024;

fn mib(n: usize) -> f64 {
    n as f64 / MIB as f64
}

/// A host whose application answers every request with `answer()`.
fn host(
    port: u64,
    answer: impl Fn() -> Bytes + Send + 'static,
) -> (PeerId, Multiaddr, p2p::HostHandle, Arc<AtomicUsize>) {
    let addr: Multiaddr = format!("/memory/{port}").parse().unwrap();
    let mut cfg = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    cfg.gossip_heartbeat = Duration::from_millis(100);
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
    let id = host.local_peer_id();
    host.spawn();
    let answered = Arc::new(AtomicUsize::new(0));
    let (h, a) = (handle.clone(), answered.clone());
    tokio::spawn(async move {
        while let Some(ev) = events.recv().await {
            if let Event::SyncRequest(r) = ev {
                if h.respond(r.responder, answer()).await.is_ok() {
                    a.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
    (id, addr.with_p2p(id).unwrap(), handle, answered)
}

async fn in_flight(handle: &p2p::HostHandle, peers: &[PeerId]) -> (u64, u64) {
    let (mut inflight, mut refused) = (0, 0);
    for p in peers {
        if let Some(s) = handle.peer_stats(*p).await.unwrap() {
            inflight += s.requests_in_flight;
            refused += s.answers_refused;
        }
    }
    (inflight, refused)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn unread_answers_hold_bounded_memory() {
    // Every answer a fresh 2 MiB roster, as in the proof of concept.
    let (id, target, handle, answered) = host(63_001, || Bytes::from(vec![0x5A; 2 * MIB]));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let base = LIVE.load(Ordering::Relaxed);
    let t0 = Instant::now();

    // Four peers, 80 one-byte requests each, never reading an answer.
    let peers: Vec<PeerId> = (0..4).map(|_| unread_answer_attacker(target.clone(), id, 80)).collect();
    tokio::time::sleep(Duration::from_secs(8)).await;
    let grown = LIVE.load(Ordering::Relaxed).saturating_sub(base);
    let (inflight, refused) = in_flight(&handle, &peers).await;
    println!(
        "4 peers, 1-byte requests, 2 MiB answers: {} answers handed over, {inflight} still in flight, \
         {refused} refused, memory grown {:.1} MiB",
        answered.load(Ordering::Relaxed),
        mib(grown)
    );
    // At most 32 MiB of answers held (the host's budget). The attackers run
    // in this process too: their receive windows (256 KiB a stream, about
    // 4 MiB) count here as well.
    assert!(grown < 44 * MIB, "unread answers hold {:.1} MiB", mib(grown));
    assert_eq!(answered.load(Ordering::Relaxed), 16, "four answers per peer fit their 8 MiB");
    assert_eq!(inflight, 16, "an answered request stays in flight until written");
    assert!(refused > 0);

    // After the write deadline (10 s, plus 16 s for 2 MiB) the answers fail
    // and the memory comes back.
    let deadline = t0 + Duration::from_secs(60);
    loop {
        let (inflight, _) = in_flight(&handle, &peers).await;
        if inflight == 0 {
            break;
        }
        assert!(Instant::now() < deadline, "{inflight} unread answers still held after a minute");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let after = LIVE.load(Ordering::Relaxed).saturating_sub(base);
    println!("after the write deadline ({:.0} s): memory grown {:.1} MiB", t0.elapsed().as_secs_f64(), mib(after));
    // What is left is the attackers' own: the bytes their windows took in.
    assert!(after < 8 * MIB, "{:.1} MiB still held", mib(after));
    handle.shutdown().await;

    // One shared roster answered to everyone: held, and counted, once.
    let roster = Bytes::from(vec![0x5B; 2 * MIB]);
    let (id, target, handle, answered) = host(63_002, move || roster.clone());
    tokio::time::sleep(Duration::from_millis(500)).await;
    let base = LIVE.load(Ordering::Relaxed);
    let peers: Vec<PeerId> = (0..4).map(|_| unread_answer_attacker(target.clone(), id, 80)).collect();
    tokio::time::sleep(Duration::from_secs(8)).await;
    let grown = LIVE.load(Ordering::Relaxed).saturating_sub(base);
    let (inflight, _) = in_flight(&handle, &peers).await;
    println!(
        "4 peers, one shared 2 MiB answer: {} answers handed over, {inflight} in flight, memory grown {:.1} MiB",
        answered.load(Ordering::Relaxed),
        mib(grown)
    );
    assert_eq!(answered.load(Ordering::Relaxed), 16);
    assert!(grown < 8 * MIB, "a shared answer held {:.1} MiB", mib(grown));
    handle.shutdown().await;
}
