//! Finding 2 of the third review (PoC G): every gossip message a peer sent
//! entered gossipsub's state (its duplicate cache, kept an hour, and its
//! score deliveries) before the host's limits saw it, at about 1.4 KB a
//! message for 132 s or more. Each fresh identity got about 20,900 messages
//! in before its ban: six identities left the victim holding 184 MiB.
//!
//! The gossip gate now refuses messages before gossipsub sees them: per
//! peer (with a slow start for unproven peers), and across all peers (new
//! messages and bytes per second, the unproven peers' share, what waits for
//! validation). New inbound identities are let in at a global rate too.
//!
//! The victim runs in this process, on loopback TCP; each attacking
//! identity runs in a child process (this test binary again, running only
//! `attacker`), so the counting allocator measures the victim alone. One
//! measured test per file: other tests in the same binary would disturb the
//! count.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use p2p::{AcceptAll, Event, Host, HostConfig, Keypair, Multiaddr, PeerId, Topic, Validation};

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

const MIB: f64 = 1024.0 * 1024.0;

/// Identities flooding the victim one after another, and the most messages
/// each sends before its ban (all distinct, 4 bytes, ignored by the
/// victim's validator).
const IDENTITIES: u32 = 6;
const PER_IDENTITY: u32 = 60_000;

const TARGET_VAR: &str = "P2P_POC_G_TARGET";
const SEED_VAR: &str = "P2P_POC_G_SEED";

fn held() -> f64 {
    LIVE.load(Ordering::Relaxed) as f64 / MIB
}

/// A clearnet host on loopback TCP, with a 100 ms heartbeat.
fn loopback_config() -> HostConfig {
    let mut cfg = HostConfig::rack(Keypair::generate_ed25519(), vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]);
    cfg.bootstrap = Vec::new();
    cfg.quic = false;
    cfg.autonat = false;
    cfg.dcutr = false;
    cfg.kademlia = false;
    cfg.gossip_heartbeat = Duration::from_millis(100);
    cfg
}

/// The child process: a fresh identity that floods the target, then exits.
#[test]
#[ignore = "run by fresh_identities_cannot_grow_gossip_state in a child process"]
fn attacker() {
    let Ok(target) = std::env::var(TARGET_VAR) else { return };
    let seed: u32 = std::env::var(SEED_VAR).unwrap().parse().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
    rt.block_on(async move {
        let target: Multiaddr = target.parse().unwrap();
        let target_id = p2p::peer_of(&target).unwrap();
        let mut cfg = loopback_config();
        cfg.listen_addrs = Vec::new();
        let (host, handle, events) = Host::new(cfg, AcceptAll).unwrap();
        println!("PEER {}", host.local_peer_id());
        host.spawn();
        let _events = events;
        handle.dial(target).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !handle.mesh_peers(Topic::Votes).await.unwrap().contains(&target_id) {
            assert!(Instant::now() < deadline, "no mesh with the target");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Until the target bans this identity. A message gossipsub could not
        // queue (its queue to the target full) is skipped after a pause.
        let (mut i, mut sent) = (0, 0u32);
        let deadline = Instant::now() + Duration::from_secs(30);
        while i < PER_IDENTITY && Instant::now() < deadline {
            let n = seed * 1_000_000 + i;
            let d = vec![0xEE, (n >> 16) as u8, (n >> 8) as u8, n as u8];
            i += 1;
            match handle.publish(Topic::Votes, d).await {
                Ok(_) => sent += 1,
                Err(_) if handle.connected_peers().await.unwrap().contains(&target_id) => {
                    tokio::time::sleep(Duration::from_millis(5)).await
                }
                Err(_) => break,
            }
        }
        eprintln!("attacker {seed}: {sent} sent");
        // Let the last messages leave.
        tokio::time::sleep(Duration::from_secs(1)).await;
        handle.shutdown().await;
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn fresh_identities_cannot_grow_gossip_state() {
    // v ignores 0xEE messages, so its application stores nothing.
    let validator = |_: Topic, _: &PeerId, d: &[u8]| if d[0] == 0xEE { Validation::Ignore } else { Validation::Accept };
    let (v, v_handle, mut v_events) = Host::new(loopback_config(), validator).unwrap();
    let v_id = v.local_peer_id();
    v.spawn();
    let listen = loop {
        if let Some(Event::ListenAddr(a)) = v_events.recv().await {
            break a;
        }
    };
    let target = listen.with_p2p(v_id).unwrap();
    let banned = Arc::new(Mutex::new(Vec::new()));
    let delivered = Arc::new(AtomicUsize::new(0));
    let (b, d) = (banned.clone(), delivered.clone());
    tokio::spawn(async move {
        while let Some(ev) = v_events.recv().await {
            match ev {
                Event::PeerBanned { peer, .. } => b.lock().unwrap().push(peer),
                Event::Message(m) if m.data[0] == 0x30 => {
                    d.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    let base = held();
    let t0 = Instant::now();

    let exe = std::env::current_exe().unwrap();
    let (mut in_gossipsub, mut refused) = (0u64, 0u64);
    let mut attackers = Vec::new();
    for k in 0..IDENTITIES {
        let (exe, target) = (exe.clone(), target.to_string());
        let out = tokio::task::spawn_blocking(move || {
            std::process::Command::new(exe)
                .args(["attacker", "--exact", "--ignored", "--test-threads", "1", "--nocapture"])
                .env(TARGET_VAR, target)
                .env(SEED_VAR, k.to_string())
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(out.status.success(), "attacker {k} failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let x: PeerId = stdout
            .split("PEER ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .expect("the attacker's peer ID")
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let s = v_handle.peer_stats(x).await.unwrap().unwrap_or_default();
        let was_banned = banned.lock().unwrap().contains(&x);
        // What counts towards x's ignore load: messages refused because the
        // host was saturated (`dropped`) are not x's fault and do not.
        attackers.push((x, s.ignored + s.rate_limited + s.expired));
        in_gossipsub += s.ignored + s.rejected + s.accepted + s.expired;
        refused += s.rate_limited + s.dropped;
        println!(
            "identity {k}: banned {was_banned}, let into gossipsub {}, refused before it {}; v holds {:+.1} MiB",
            s.ignored + s.rejected + s.accepted + s.expired,
            s.rate_limited + s.dropped,
            held() - base
        );
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    // A ban can be reported after the one-second look above, most often on
    // slow runners, so bans are counted once every event has had time to land.
    let bans = {
        let banned = banned.lock().unwrap();
        attackers.iter().filter(|(x, _)| banned.contains(x)).count()
    };
    let after = held() - base;
    println!(
        "{IDENTITIES} identities, {} messages received in {:.0} s: {in_gossipsub} let into gossipsub, {refused} \
         refused before it, {bans} identities banned; v holds {after:+.1} MiB",
        in_gossipsub + refused,
        t0.elapsed().as_secs_f64(),
    );
    // Before the fix: each identity got about 20,900 messages into
    // gossipsub, and six left v holding 184 MiB. Since the security review
    // of 0.1.0 (H4) an unproven identity is banned after about 5,000
    // ignored or refused messages, not 20,900.
    assert!(refused > 20_000 && refused > 3 * in_gossipsub, "only {refused} refused before gossipsub");
    assert!(in_gossipsub < 8_000, "{in_gossipsub} messages entered gossipsub");
    assert!(after < 8.0, "v holds {after:.1} MiB more");
    // No identity gets far past the graylist point (for an unproven peer
    // about 5,000 ignored or refused messages, a little more with the load's
    // decay) without a ban. On a slow runner the saturated host refuses
    // messages as `dropped`, which is not the sender's fault, so an identity
    // may run out of time before it is banned; this holds either way.
    {
        let banned = banned.lock().unwrap();
        let graylist_point = p2p::provisional::SCORE_IGNORE_FLOOD_THRESHOLD_UNPROVEN + 900.0;
        for (x, load) in &attackers {
            assert!(
                banned.contains(x) || (*load as f64) < graylist_point + 1_500.0,
                "an identity with ignore load {load} was not banned"
            );
        }
    }

    // An honest peer still gets through.
    let mut cfg = loopback_config();
    cfg.listen_addrs = Vec::new();
    let (honest, h_handle, _h_events) = Host::new(cfg, AcceptAll).unwrap();
    honest.spawn();
    h_handle.dial(target).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !h_handle.mesh_peers(Topic::Votes).await.unwrap().contains(&v_id) {
        assert!(Instant::now() < deadline, "no mesh");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for i in 0..20u8 {
        let mut vote = vec![0x30u8; 201];
        vote[2] = i;
        h_handle.publish(Topic::Votes, vote).await.unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while delivered.load(Ordering::Relaxed) < 20 {
        assert!(Instant::now() < deadline, "only {} honest votes delivered", delivered.load(Ordering::Relaxed));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h_handle.shutdown().await;
    v_handle.shutdown().await;
}
