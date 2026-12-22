//! Regression test for proof of concept H5 of the security review of 0.1.0
//! (2026-10-31): the host fed every listen address a peer announced in
//! identify (and in each identify push) into Kademlia,
//! which keeps them all and, for each new one, clones the peer's whole
//! address list into an event. One connected peer pushing ~380 fresh
//! addresses per 4 KiB push made the host's task do O(n) work per address:
//! 50 pushes blocked it for 3.1 s, and memory grew with them.
//!
//! Now the host gives Kademlia at most eight addresses per peer, public ones
//! only: the pushes are digested in the same short time however many came
//! before. Counting allocator: one test in this file.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::spawn_node;
use libp2p::multiaddr::Protocol;
use p2p::AcceptAll;

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
fn grew(n: usize) {
    let now = LIVE.fetch_add(n, Ordering::Relaxed) + n;
    PEAK.fetch_max(now, Ordering::Relaxed);
}
// SAFETY: forwards to the system allocator; counters are statistics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            grew(l.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(l) };
        if !p.is_null() {
            grew(l.size());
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
            grew(n);
        }
        q
    }
}
#[global_allocator]
static A: Counting = Counting;

const MIB: f64 = 1024.0 * 1024.0;
const PER_PUSH: u32 = 380;

fn varint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn field(tag: u8, bytes: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

/// A length-prefixed identify message: our key, the v1 network's version,
/// the Kademlia protocol, and `addrs`.
fn identify_msg(key: &p2p::Keypair, addrs: &[libp2p::Multiaddr]) -> Vec<u8> {
    let mut m = Vec::new();
    field(0x0a, &key.public().encode_protobuf(), &mut m);
    for a in addrs {
        field(0x12, &a.to_vec(), &mut m);
    }
    field(0x1a, p2p::protocols::KAD_PROTOCOL.as_bytes(), &mut m);
    field(0x2a, p2p::protocols::identify_protocol_version(&p2p::provisional::network_id()).as_bytes(), &mut m);
    field(0x32, b"x", &mut m);
    assert!(m.len() <= 4096, "{}", m.len());
    let mut out = Vec::new();
    varint(m.len() as u64, &mut out);
    out.extend_from_slice(&m);
    out
}

/// The first push's addresses are private (10/8), as in the proof of
/// concept; the later pushes' are public-looking (documentation ranges), so
/// the bound per peer is what holds them back.
fn addrs(round: u32) -> Vec<libp2p::Multiaddr> {
    (0..PER_PUSH)
        .map(|i| {
            let k = round * PER_PUSH + i;
            let a = if round == 0 {
                format!("/ip4/10.{}.{}.{}/tcp/{}", (k >> 16) & 255, (k >> 8) & 255, k & 255, 1 + (k >> 24))
            } else {
                format!("/ip4/198.51.{}.{}/tcp/{}", (k >> 8) & 255, k & 255, 1 + (k >> 16))
            };
            a.parse().unwrap()
        })
        .collect()
}

/// Raw identify: answers `/ipfs/id/1.0.0` without reading, pushes on
/// `/ipfs/id/push/1.0.0`.
#[derive(Clone, Default)]
struct RawIdentify;

impl libp2p::request_response::Codec for RawIdentify {
    type Protocol = libp2p::StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;
    async fn read_request<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T) -> std::io::Result<Vec<u8>>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        Ok(Vec::new())
    }
    async fn read_response<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T) -> std::io::Result<Vec<u8>>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        Ok(Vec::new())
    }
    async fn write_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T, r: Vec<u8>) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        use futures::AsyncWriteExt;
        io.write_all(&r).await?;
        io.flush().await
    }
    async fn write_response<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T, r: Vec<u8>) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        use futures::AsyncWriteExt;
        io.write_all(&r).await?;
        io.flush().await
    }
}

#[derive(libp2p::swarm::NetworkBehaviour)]
struct Atk {
    id: libp2p::request_response::Behaviour<RawIdentify>,
    push: libp2p::request_response::Behaviour<RawIdentify>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn identify_pushes_leave_kademlia_a_few_public_addresses() {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let v = spawn_node(AcceptAll, |_| {});
    tokio::time::sleep(Duration::from_millis(500)).await;

    let key = p2p::Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let cfg = || request_response::Config::default().with_request_timeout(Duration::from_secs(60));
    let atk = Atk {
        id: request_response::Behaviour::with_codec(
            RawIdentify,
            [(StreamProtocol::new("/ipfs/id/1.0.0"), ProtocolSupport::Inbound)],
            cfg(),
        ),
        push: request_response::Behaviour::with_codec(
            RawIdentify,
            [(StreamProtocol::new("/ipfs/id/push/1.0.0"), ProtocolSupport::Outbound)],
            cfg(),
        ),
    };
    let mut sw = Swarm::new(
        transport,
        atk,
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    sw.dial(v.dial_addr()).unwrap();
    let vid = v.id;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<u32>(1);
    let k2 = key.clone();
    let identified = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let idf = identified.clone();
    tokio::spawn(async move {
        let mut round = 1u32;
        loop {
            tokio::select! {
                e = sw.select_next_some() => {
                    if let SwarmEvent::Behaviour(AtkEvent::Id(request_response::Event::Message {
                        message: request_response::Message::Request { channel, .. }, ..
                    })) = e {
                        // The victim asks who we are: 380 private addresses.
                        let _ = sw.behaviour_mut().id.send_response(channel, identify_msg(&k2, &addrs(0)));
                        idf.store(true, Ordering::Relaxed);
                    }
                }
                Some(n) = rx.recv() => {
                    for _ in 0..n {
                        sw.behaviour_mut().push.send_request(&vid, identify_msg(&k2, &addrs(round)));
                        round += 1;
                        let until = tokio::time::Instant::now() + Duration::from_millis(20);
                        while let Ok(e) = tokio::time::timeout_at(until, sw.select_next_some()).await {
                            if let SwarmEvent::Behaviour(AtkEvent::Id(request_response::Event::Message {
                                message: request_response::Message::Request { channel, .. }, ..
                            })) = e {
                                let _ = sw.behaviour_mut().id.send_response(channel, identify_msg(&k2, &addrs(0)));
                            }
                        }
                    }
                }
            }
        }
    });
    let t = Instant::now();
    while !identified.load(Ordering::Relaxed) {
        assert!(t.elapsed() < Duration::from_secs(20), "victim never asked who we are");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The first identify's addresses were all private: Kademlia has none.
    assert!(v.handle.routing_addrs(id).await.unwrap().is_empty());
    let mut pushed = 0u32;
    let mut rows = Vec::new();
    for batch in [50u32; 8] {
        let base = LIVE.load(Ordering::Relaxed);
        PEAK.store(base, Ordering::Relaxed);
        let t = Instant::now();
        tx.send(batch).await.unwrap();
        pushed += batch;
        // Wait until the victim's host task answers a trivial command
        // promptly again: the pushes are digested.
        let mut slowest = Duration::ZERO;
        loop {
            let c = Instant::now();
            let _ = v.handle.connected_peers().await.unwrap();
            let took = c.elapsed();
            slowest = slowest.max(took);
            if took < Duration::from_millis(5) && t.elapsed() > Duration::from_millis(1200) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let busy = t.elapsed();
        let peak = PEAK.load(Ordering::Relaxed).saturating_sub(base);
        println!(
            "after {pushed} pushes ({} addresses, ~{} KiB sent): digested in {busy:?}, slowest command {slowest:?}, transient peak +{:.1} MiB",
            (pushed + 1) * PER_PUSH,
            (pushed + 1) * 4,
            peak as f64 / MIB
        );
        rows.push((busy, peak, slowest));
    }
    let held = v.handle.routing_addrs(id).await.unwrap();
    println!("Kademlia holds {} addresses of the peer", held.len());
    assert!(!held.is_empty() && held.len() <= p2p::provisional::MAX_KAD_ADDRS_PER_PEER, "{held:?}");
    assert!(held.iter().all(|a| !matches!(a.iter().next(), Some(Protocol::Ip4(ip)) if ip.is_private())), "{held:?}");
    // The work per batch no longer grows with what came before: the last
    // batch's digest and command latency are about the first's.
    let (first, last) = (rows[0], rows[rows.len() - 1]);
    assert!(last.0 < first.0 * 2 + Duration::from_millis(500), "{rows:?}");
    assert!(last.2 < Duration::from_millis(500), "{rows:?}");
    assert!((last.1 as f64) < 16.0 * MIB, "{rows:?}");
}
