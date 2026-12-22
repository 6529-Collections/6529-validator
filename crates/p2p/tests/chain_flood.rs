//! The daily path under a chain flood (`p2p::chain`): three peers flood a
//! node with chain blocks, transaction lists and chain-blocks requests
//! while its engine judges and answers nothing, so every chain message waits
//! out its verdict time and every chain request stays open. An honest
//! peer's daily votes and daily sync requests are timed first without the
//! flood, then under it: under the flood they come within three times the
//! quiet delay (beyond the link's own latency) plus 100 ms, none is lost,
//! and none of the honest peer's traffic is refused. Once over a plain
//! memory link, once over one with a Tor-like 300 ms each way.
//! In-memory transport.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use p2p::chain::encode_list;
use p2p::{
    AcceptAll, ChainConfig, ChainProtocol, ChainTag, ChainTopic, Event, Host, HostHandle, PeerId, SyncProtocol, Topic,
};

const TAG: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);

/// Each phase's length, and how often the honest peer sends a vote and a
/// sync request.
const PHASE: Duration = Duration::from_secs(3);
const VOTE_EVERY: Duration = Duration::from_millis(100);
const REQUEST_EVERY: Duration = Duration::from_millis(250);
/// Publishing tasks per flooder.
const PUBLISHERS: u8 = 4;

/// The node under the flood, and what it saw of the honest peer's votes.
struct Victim {
    handle: HostHandle,
    id: PeerId,
    arrived: Arc<Mutex<HashMap<Vec<u8>, Instant>>>,
}

/// The node: daily votes accepted and recorded with their arrival time,
/// daily requests answered at once; chain messages read and never judged,
/// chain requests read and never answered (held open).
fn victim(latency: Duration) -> (Victim, p2p::Multiaddr) {
    let (mut cfg, addr) = memory_config();
    cfg.chain = Some(ChainConfig::new(TAG, p2p::ChainBudget::home_onion()));
    cfg.memory_latency = latency;
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
    let id = host.local_peer_id();
    host.spawn();
    let arrived: Arc<Mutex<HashMap<Vec<u8>, Instant>>> = Arc::default();
    let mut chain = events.take_chain().unwrap();
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Some(e) = chain.recv().await {
            if let Event::ChainRequest(r) = e {
                open.push(r.responder);
            }
        }
    });
    let (a, h) = (arrived.clone(), handle.clone());
    tokio::spawn(async move {
        while let Some(e) = events.recv().await {
            match e {
                Event::Message(m) => {
                    a.lock().unwrap().insert(m.data, Instant::now());
                }
                Event::SyncRequest(r) => {
                    let _ = h.respond(r.responder, b"ok".to_vec()).await;
                }
                _ => {}
            }
        }
    });
    (Victim { handle, id, arrived }, addr.with_p2p(id).unwrap())
}

/// The 95th percentile of `d`.
fn p95(mut d: Vec<Duration>) -> Duration {
    d.sort();
    d[(d.len() * 95).div_ceil(100).saturating_sub(1)]
}

/// One phase of the honest peer's daily traffic: votes on their own timer,
/// sync requests on theirs. Returns each vote's delay and each request's.
async fn daily_phase(honest: &HostHandle, v: &Victim, tag: u8) -> (Vec<Duration>, Vec<Duration>) {
    let (h, vid) = (honest.clone(), v.id);
    let requests = tokio::spawn(async move {
        let mut took = Vec::new();
        let start = Instant::now();
        while start.elapsed() < PHASE {
            let at = Instant::now();
            let r = h.request(vid, SyncProtocol::Votes, vec![tag]).await;
            assert_eq!(r.expect("a daily request answered").as_slice(), b"ok");
            took.push(at.elapsed());
            tokio::time::sleep(REQUEST_EVERY.saturating_sub(at.elapsed())).await;
        }
        took
    });
    let mut sent = Vec::new();
    let mut tick = tokio::time::interval(VOTE_EVERY);
    for n in 0..(PHASE.as_millis() / VOTE_EVERY.as_millis()) as u8 {
        tick.tick().await;
        let vote = vec![0x01, tag, n, 0x56, 0x4F, 0x54, 0x45];
        honest.publish(Topic::Votes, vote.clone()).await.unwrap();
        sent.push((vote, Instant::now()));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while sent.iter().any(|(vote, _)| !v.arrived.lock().unwrap().contains_key(vote)) {
        assert!(Instant::now() < deadline, "a daily vote never arrived");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let votes = {
        let arrived = v.arrived.lock().unwrap();
        sent.iter().map(|(vote, at)| arrived[vote].saturating_duration_since(*at)).collect()
    };
    (votes, requests.await.unwrap())
}

async fn flood_keeps_daily_traffic_on_time(latency: Duration) {
    let (v, vaddr) = victim(latency);
    // The honest peer carries no chain; the flooders do.
    let honest = spawn_node(AcceptAll, |c| c.memory_latency = latency);
    honest.handle.dial(vaddr.clone()).await.unwrap();
    let mut flooders = Vec::new();
    for _ in 0..3 {
        let (mut cfg, _) = memory_config();
        cfg.listen_addrs = Vec::new();
        // A flooder paces nothing.
        cfg.chain = Some(ChainConfig::new(TAG, p2p::ChainBudget::new(256 << 20)));
        cfg.memory_latency = latency;
        let (host, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
        host.spawn();
        tokio::spawn(async move { while events.recv().await.is_some() {} });
        handle.dial(vaddr.clone()).await.unwrap();
        flooders.push(handle);
    }
    mesh_of(&v.handle, &[honest.id]).await;
    for f in &flooders {
        let deadline = Instant::now() + DEADLINE;
        while !f.chain_mesh_peers(ChainTopic::Tx).await.unwrap().contains(&v.id) {
            assert!(Instant::now() < deadline, "no chain mesh");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    // The quiet baseline.
    let (quiet_votes, quiet_requests) = daily_phase(&honest.handle, &v, 1).await;

    // The flood: blocks, lists and requests as fast as each flooder can.
    let flooding = Arc::new(AtomicBool::new(true));
    let published = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for (i, f) in flooders.iter().enumerate() {
        for j in 0..PUBLISHERS {
            let (fp, on, sent) = (f.clone(), flooding.clone(), published.clone());
            tasks.push(tokio::spawn(async move {
                let mut n = 0u32;
                while on.load(Ordering::Relaxed) {
                    n += 1;
                    let tag = [i as u8 * PUBLISHERS + j, (n >> 16) as u8, (n >> 8) as u8, n as u8];
                    let mut block = vec![0x42; 16_384];
                    block[..4].copy_from_slice(&tag);
                    let list = encode_list(&vec![[&tag[..], &[0x40, 0x01]].concat(); 32]);
                    for (topic, data) in [(ChainTopic::Block, block), (ChainTopic::Tx, list)] {
                        if fp.publish_chain(topic, data).await.is_ok() {
                            sent.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    tokio::task::yield_now().await;
                }
            }));
        }
        let (fr, on, vid) = (f.clone(), flooding.clone(), v.id);
        tasks.push(tokio::spawn(async move {
            let mut asks = Vec::new();
            while on.load(Ordering::Relaxed) {
                let f = fr.clone();
                asks.push(tokio::spawn(async move { f.chain_request(vid, ChainProtocol::Blocks, vec![7; 64]).await }));
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            for a in asks {
                a.abort();
            }
        }));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (flood_votes, flood_requests) = daily_phase(&honest.handle, &v, 2).await;
    flooding.store(false, Ordering::Relaxed);
    for t in tasks {
        let _ = t.await;
    }

    // Beyond the link's own latency (a vote crosses it once, a request and
    // its answer twice), the flood may triple the quiet delay, plus 100 ms.
    let limit = |quiet: Duration, crossings: u32| {
        let link = latency * crossings;
        link + quiet.saturating_sub(link) * 3 + Duration::from_millis(100)
    };
    let (qv, fv) = (p95(quiet_votes.clone()), p95(flood_votes.clone()));
    let (qr, fr) = (p95(quiet_requests.clone()), p95(flood_requests.clone()));
    println!(
        "latency {latency:?}: votes p95 {qv:?} quiet, {fv:?} flooded; requests p95 {qr:?} quiet, {fr:?} flooded; {} chain messages published",
        published.load(Ordering::Relaxed)
    );
    assert!(fv <= limit(qv, 1), "daily votes: {fv:?} under the flood against {qv:?} quiet");
    assert!(fr <= limit(qr, 2), "daily requests: {fr:?} under the flood against {qr:?} quiet");
    assert!(flood_requests.len() >= quiet_requests.len().saturating_sub(2), "requests slowed to a crawl");
    // None of the honest peer's traffic was refused.
    let s = v.handle.peer_stats(honest.id).await.unwrap().unwrap_or_default();
    assert_eq!((s.rate_limited, s.dropped, s.requests_refused, s.expired), (0, 0, 0, 0), "{s:?}");
    // The flood was real: each flooder ran into its per-key rate.
    for f in &flooders {
        let c = v.handle.chain_stats(f.local_peer_id()).await.unwrap().unwrap_or_default();
        assert!(c.rate_limited > 10, "a flooder was rate-limited only {} times", c.rate_limited);
    }
}

/// One test, the two links one after the other: a flood in one would slow
/// the other's quiet baseline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daily_traffic_stays_on_time_under_a_chain_flood() {
    flood_keeps_daily_traffic_on_time(Duration::ZERO).await;
    flood_keeps_daily_traffic_on_time(Duration::from_millis(300)).await;
}
