//! Finding 1 (poc4): a sync request's 4-byte length prefix committed that
//! many bytes before a single body byte arrived, and before the per-peer
//! limiter ran. Peers sending only prefixes announcing 1 MiB held over a GiB.
//!
//! A counting allocator measures every byte this process holds, so this
//! file has one test: other tests in the same binary would disturb the count.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::header_only_attacker;
use p2p::{AcceptAll, Event, Host, HostConfig, Identity, Multiaddr};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grew(n: usize) {
    let now = LIVE.fetch_add(n, Ordering::Relaxed) + n;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: every call forwards to the system allocator with the same layout;
// the counters are only statistics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            grew(layout.size());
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
            grew(new_size);
        }
        p
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const MIB: usize = 1024 * 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn length_prefixes_commit_no_memory() {
    let addr: Multiaddr = "/memory/62001".parse().unwrap();
    let mut cfg = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    cfg.gossip_heartbeat = Duration::from_millis(100);
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
    let id = host.local_peer_id();
    host.spawn();
    let app = tokio::spawn(async move {
        let mut requests = 0usize;
        while let Some(ev) = events.recv().await {
            if let Event::SyncRequest(r) = ev {
                requests += 1;
                drop(r);
            }
        }
        requests
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);

    // Three peers x 450 streams, each announcing a 1 MiB request and sending
    // only the 4-byte prefix: 1,350 MiB if prefixes commit memory and nothing
    // bounds the streams before the limiter.
    let target = addr.with_p2p(id).unwrap();
    for _ in 0..3 {
        header_only_attacker(target.clone(), id, MIB as u32, 450);
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    // Forty more peers, two such streams each: 40 MiB if an admitted
    // request's buffer were sized by its prefix. An announced length holds
    // one byte of the budgets, and a request whose body does not start
    // within the first-chunk deadline fails (security review H6: each once
    // held its announced MiB of the host's 16 MiB for 18 s).
    let many: Vec<_> = (0..40).map(|_| header_only_attacker(target.clone(), id, MIB as u32, 2)).collect();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    let live = LIVE.load(Ordering::Relaxed).saturating_sub(base);
    println!("growth under attack: peak {:.1} MiB, live {:.1} MiB", peak as f64 / MIB as f64, live as f64 / MIB as f64);
    assert!(peak < 16 * MIB, "length prefixes committed {:.0} MiB", peak as f64 / MIB as f64);
    // The stalled requests are gone: none waits for a body that never came.
    let mut admitted = 0;
    for p in &many {
        admitted += handle.peer_stats(*p).await.unwrap().map_or(0, |s| s.requests_in_flight);
    }
    assert!(p2p::provisional::SYNC_FIRST_CHUNK_TIME < Duration::from_secs(4));
    assert_eq!(admitted, 0, "{admitted} stalled requests still admitted past the first-chunk deadline");

    handle.shutdown().await;
    let requests = app.await.unwrap();
    assert_eq!(requests, 0, "no stalled request reaches the application");
}
