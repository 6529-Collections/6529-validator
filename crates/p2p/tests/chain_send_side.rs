//! The daily path on a slow home uplink under chain traffic at full load
//! (`p2p::chain`): the acceptance line is that down to 0.5 Mbit/s of upload
//! no daily vote is dropped, none arrives later than 1 s, and half of them
//! within 100 ms. The chain may fall behind; it never delays a daily vote.
//! And blocks go first: a block the home forwards reaches every peer of its
//! chain mesh within 3.5 s ([`p2p::chain::BLOCK_TO_MESH_TIME`]), a rack's
//! own block within 1 s.
//!
//! The home under test is a home's onion host, the one that forwards: its
//! writes, all its connections together, are limited to its uplink (the
//! test memory transport's [`p2p::transport::MemoryUplink`]) and it carries
//! the onion host's share of the home's chain budget
//! ([`p2p::ChainBudget::home_onion`]). Four chain peers hang off it, and the
//! chain gives it more than the budget allows: a peer feeds it valid 16 KiB
//! transaction lists, 50 a second; the four keep 16 chain-blocks requests
//! open each, as many as a connection may. With its queues full, the feeder
//! publishes a block the home forwards, and later the home publishes a
//! block of its own at the largest size a home may propose (rule version
//! 1's `blockMaxHomeBytes`; homes don't propose in rc.16, so its time is
//! measured, not held to a bar). Meanwhile it forwards the feeder's daily
//! votes and publishes its own, and answers one peer's daily sync requests.
//! A rack's run is the same on a rack's budget ([`p2p::ChainBudget::rack`])
//! and a 100 Mbit/s uplink, its block at `blockMaxBytes`. The full-mesh
//! runs give the home eleven sinks and the feeder, gossipsub's full mesh of
//! 12: the chain's mesh at the onion host holds to its derived top of 4
//! ([`p2p::chain::ChainMesh::for_budget`]). In the flood run, three sinks
//! keep 16 requests going each under the lists for 40 s, and each gets its
//! first answer within a bound derived from the budget's rules (about 34
//! s), inside the chain's request timeout (60 s).
//!
//! Each run checks that every daily vote reached the observing peer in
//! time, none dropped; that every daily sync request was answered within 2
//! s; and that the chain bytes each peer got stay within its share of the
//! budget. Runs with only the lists, or only the answers, fail when that
//! half's pacing is taken out; the full runs' blocks are late without the
//! send order; in the answers run each peer gets an answer, which none does
//! when a peer's answers are written all at once.
//!
//! The apart run puts a home's two hosts on one 1 Mbit/s uplink, each with
//! its own fixed share: the session host sending full lists of its own
//! moves the onion host's forwards by less than 0.3 s, well inside the
//! 0.54 s a shared budget would put between them.
//!
//! When the chain shared the daily gossipsub, at 3.2 Mbit/s and with no
//! budget, of about 65 votes 9 and 32 were dropped in two runs.
//! In-memory transport, with a write rate.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chain_tx::rules::Rules;
use common::*;
use p2p::chain::{encode_list, ChainMesh, ChainRole, BLOCK_TO_MESH_TIME};
use p2p::transport::MemoryUplink;
use p2p::{
    AcceptAll, ChainBudget, ChainConfig, ChainProtocol, ChainTag, ChainTopic, Event, Host, HostConfig, HostHandle,
    Multiaddr, PeerId, SyncProtocol, Topic, Validation,
};

const TAG: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);

/// 1 Mbit/s and 0.5 Mbit/s, in bytes a second.
const MBIT: u64 = 125_000;
const HALF_MBIT: u64 = 62_500;
/// A rack's uplink: 100 Mbit/s.
const RACK_UPLINK: u64 = 12_500_000;
/// How long the chain traffic runs.
const RUN: Duration = Duration::from_secs(8);
/// Chain peers on the home, the observer among them; in the full-mesh runs,
/// as many as make a full gossipsub mesh with the feeder (12).
const SINKS: usize = 4;
const FULL_MESH_SINKS: usize = 11;
/// Chain-blocks requests each of them keeps going: as many as one
/// connection takes at once (`MAX_SYNC_STREAMS_PER_CONNECTION`). The host
/// opens two of them at a time (`p2p::chain::CHAIN_REQUESTS_OPEN_PER_PEER`).
const OPEN_REQUESTS: usize = 16;
/// The latest a daily vote may reach the observer; the latest half of them
/// may (paced, about 10 ms; not paced, 170 ms and more).
const VOTE_ON_TIME: Duration = Duration::from_millis(1000);
const MEDIAN_VOTE_ON_TIME: Duration = Duration::from_millis(100);
/// The latest a daily sync answer may come back.
const ANSWER_ON_TIME: Duration = Duration::from_secs(2);
/// When, into the run, the feeder publishes the block the home forwards,
/// and the home its own.
const FORWARDED_BLOCK_AT: Duration = Duration::from_millis(1500);
const OWN_BLOCK_AT: Duration = Duration::from_millis(4500);
/// The latest a rack's own block may reach every peer of its mesh.
const RACK_BLOCK_ON_TIME: Duration = Duration::from_secs(1);
/// The answers run under a list flood: how many requesters, and how long
/// it runs, at least the latest first answer its derivation allows
/// (`under_a_list_flood_every_requester_gets_an_answer_in_time`) and well
/// within the chain's request timeout ([`p2p::chain::CHAIN_REQUEST_TIMEOUT`]).
const FLOOD_REQUESTERS: usize = 3;
const FLOOD_RUN: Duration = Duration::from_secs(40);
/// The most the session host's sends may move the onion host's forwards.
const APART_BOUND: Duration = Duration::from_millis(300);

/// Where the node under test runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Site {
    /// A home's onion host on this uplink, in bytes a second.
    Onion(u64),
    /// A rack.
    Rack,
}

impl Site {
    fn uplink(self) -> u64 {
        match self {
            Site::Onion(uplink) => uplink,
            Site::Rack => RACK_UPLINK,
        }
    }

    fn budget(self) -> ChainBudget {
        match self {
            Site::Onion(_) => ChainBudget::home_onion(),
            Site::Rack => ChainBudget::rack(),
        }
    }

    /// The largest block it may propose under rule version 1.
    fn block_bytes(self) -> usize {
        let rules = Rules::v1([0x65; 32]);
        match self {
            Site::Onion(_) => rules.block_max_home_bytes as usize,
            Site::Rack => rules.block_max_bytes as usize,
        }
    }
}

/// What the chain does to the home in a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Load {
    /// Lists, answers, a block to forward and one of its own.
    Full,
    /// Lists only.
    Lists,
    /// Answers only.
    Answers,
}

struct Peer {
    handle: HostHandle,
    id: PeerId,
    addr: Multiaddr,
    /// Daily messages received, with when.
    daily: Arc<Mutex<HashMap<Vec<u8>, Instant>>>,
    /// Chain bytes received: gossip payloads and answers.
    chain_bytes: Arc<AtomicUsize>,
    /// Chain answers received, and when the first came.
    answers: Arc<AtomicUsize>,
    first_answer: Arc<Mutex<Option<Instant>>>,
    /// Chain messages received, with when the first copy came.
    arrived: Arc<Mutex<HashMap<Vec<u8>, Instant>>>,
}

impl Peer {
    fn dial_addr(&self) -> Multiaddr {
        self.addr.clone().with_p2p(self.id).unwrap()
    }

    /// When `data` arrived here, from `since`.
    fn got_at(&self, data: &[u8], since: Instant) -> Option<Duration> {
        self.arrived.lock().unwrap().get(data).map(|at| at.saturating_duration_since(since))
    }
}

/// A host carrying the chain whose engine accepts every chain message and
/// answers every chain-blocks request with two blocks of 16,384 bytes (an
/// answer the onion host's floor sends in about 6.6 s); daily messages are
/// accepted and recorded, daily requests answered at once.
fn spawn(tweak: impl FnOnce(&mut HostConfig)) -> Peer {
    let (mut cfg, addr) = memory_config();
    cfg.chain = Some(ChainConfig::new(TAG, ChainBudget::new(256 << 20)));
    // No discovery: the sinks hear the feeder through the home only.
    cfg.kademlia = false;
    tweak(&mut cfg);
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
    let id = host.local_peer_id();
    host.spawn();
    let daily: Arc<Mutex<HashMap<Vec<u8>, Instant>>> = Arc::default();
    let chain_bytes = Arc::new(AtomicUsize::new(0));
    let arrived: Arc<Mutex<HashMap<Vec<u8>, Instant>>> = Arc::default();
    let mut chain_events = events.take_chain().unwrap();
    let (h, c, a) = (handle.clone(), chain_bytes.clone(), arrived.clone());
    let answer = p2p::Bytes::from(encode_list(&vec![vec![0xB1; 16_384]; 2]));
    tokio::spawn(async move {
        while let Some(e) = chain_events.recv().await {
            match e {
                Event::ChainMessage(m) => {
                    c.fetch_add(m.data.len(), Ordering::Relaxed);
                    a.lock().unwrap().entry(m.data.clone()).or_insert(m.received);
                    let _ = h.chain_verdict(m.id, Validation::Accept).await;
                }
                Event::ChainRequest(r) => {
                    let _ = h.chain_respond(r.responder, answer.clone()).await;
                }
                _ => {}
            }
        }
    });
    let (d, h) = (daily.clone(), handle.clone());
    tokio::spawn(async move {
        while let Some(e) = events.recv().await {
            match e {
                Event::Message(m) => {
                    d.lock().unwrap().insert(m.data, Instant::now());
                }
                Event::SyncRequest(r) => {
                    let _ = h.respond(r.responder, b"ok".to_vec()).await;
                }
                _ => {}
            }
        }
    });
    Peer { handle, id, addr, daily, chain_bytes, answers: Arc::default(), first_answer: Arc::default(), arrived }
}

/// Wait until `handle`'s chain mesh, on both topics, holds every one of
/// `peers` if there are fewer than `cap`'s top, and otherwise `cap.n` of
/// them.
async fn chain_mesh(handle: &HostHandle, peers: &[PeerId], cap: ChainMesh) {
    let deadline = Instant::now() + DEADLINE;
    loop {
        let mut all = true;
        for t in ChainTopic::CARRIED {
            let mesh = handle.chain_mesh_peers(t).await.unwrap();
            let ours = peers.iter().filter(|p| mesh.contains(p)).count();
            // Gossipsub prunes a mesh at its top, so a mesh of the top
            // never holds: below it, every peer; from it, D of them.
            all &= if peers.len() < cap.n_high { ours == peers.len() } else { ours >= cap.n };
        }
        if all {
            return;
        }
        assert!(Instant::now() < deadline, "no chain mesh");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A block's copies: the mesh it went to (its sender left out), when, and
/// the home's mesh just after.
type Sent = (Vec<PeerId>, Instant, Vec<PeerId>);

/// When a block reached each of `peers` it was sent to, waited for past
/// the run (none: never).
async fn block_arrivals(peers: &[&Peer], block: &[u8], (mesh, at, _): &Sent) -> Vec<Option<Duration>> {
    let peers: Vec<&&Peer> = peers.iter().filter(|p| mesh.contains(&p.id)).collect();
    assert_eq!(peers.len(), mesh.len(), "the block's mesh: {mesh:?}");
    let deadline = Instant::now() + Duration::from_secs(10);
    while peers.iter().any(|p| p.got_at(block, *at).is_none()) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    peers.iter().map(|p| p.got_at(block, *at)).collect()
}

/// Why a block's copy never reached the mesh peers it missed, for the
/// failure message: whether each was still in the home's mesh just after
/// the publish and still connected, the chain messages to it the home
/// never sent, and what its chain limits made of the home's messages.
async fn why_missing(home: &Peer, peers: &[&Peer], block: &[u8], (mesh, at, after): &Sent) -> Vec<String> {
    let mut why = Vec::new();
    for p in peers.iter().filter(|p| mesh.contains(&p.id) && p.got_at(block, *at).is_none()) {
        let unsent = home.handle.chain_stats(p.id).await.unwrap().unwrap_or_default().unsent;
        let connected = home.handle.connected_peers().await.unwrap().contains(&p.id);
        let theirs = p.handle.chain_stats(home.id).await.unwrap().unwrap_or_default();
        let meshed = p.handle.chain_mesh_peers(ChainTopic::Block).await.unwrap().contains(&home.id);
        why.push(format!(
            "{}: in the home's mesh after {}, connected {connected}, unsent at the home {unsent}, the home in its mesh {meshed}, its stats of the home {theirs:?}",
            p.id,
            after.contains(&p.id),
        ));
    }
    why
}

/// The last of a block's arrivals, if it reached every peer.
fn last(arrivals: &[Option<Duration>]) -> Option<Duration> {
    arrivals.iter().copied().collect::<Option<Vec<Duration>>>().map(|a| a.into_iter().max().unwrap_or_default())
}

/// What a run measured, past its assertions.
struct Outcome {
    /// How long the block the home forwarded, and its own, took to reach
    /// the last peer of its mesh, in a full run.
    forwarded: Option<Duration>,
    own: Option<Duration>,
    /// When each sink got its first chain answer, from the start.
    first_answers: Vec<Option<Duration>>,
}

/// Each scenario measures real deadlines on a separate simulated network.
/// Keep the networks from competing for the same CPU time. Within a
/// scenario the peers, votes, sync requests and block traffic run together.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One run: the node at `site` with `sinks` peers, under `load` for
/// `length`.
async fn run(site: Site, load: Load, sinks: usize, length: Duration) -> Outcome {
    let _turn = ONE_AT_A_TIME.lock().await;
    let budget = site.budget();
    let uplink = MemoryUplink::new(site.uplink());
    let (u, b) = (uplink.clone(), budget.clone());
    let home = spawn(move |cfg| {
        cfg.memory_uplink = Some(u);
        let mut chain = ChainConfig::new(TAG, b);
        // A home's onion host sends no list back to a peer that dialed it
        // (P61 3.5; node-net's `chain::config_for`).
        chain.forward_to_dialers = !matches!(site, Site::Onion(_));
        cfg.chain = Some(chain);
    });
    let cap = ChainMesh::for_budget(&budget);
    let feeder = spawn(|_| {});
    let sinks: Vec<Peer> = (0..sinks).map(|_| spawn(|_| {})).collect();
    let observer = &sinks[0];
    feeder.handle.dial(home.dial_addr()).await.unwrap();
    for s in &sinks {
        s.handle.dial(home.dial_addr()).await.unwrap();
    }
    let mut all: Vec<PeerId> = sinks.iter().map(|s| s.id).collect();
    all.push(feeder.id);
    mesh_of(&home.handle, &all).await;
    chain_mesh(&home.handle, &all, cap).await;
    // And each side's own view: the feeder publishes to the home.
    for s in &sinks {
        mesh_of(&s.handle, &[home.id]).await;
    }
    mesh_of(&feeder.handle, &[home.id]).await;
    for s in &sinks {
        s.chain_bytes.store(0, Ordering::Relaxed);
    }

    let running = Arc::new(AtomicBool::new(true));
    let mut tasks = Vec::new();
    if load != Load::Answers {
        // Valid 16 KiB lists, 50 a second: several times the budget.
        let (f, on) = (feeder.handle.clone(), running.clone());
        tasks.push(tokio::spawn(async move {
            let mut n = 0u32;
            while on.load(Ordering::Relaxed) {
                n += 1;
                let item = [&n.to_be_bytes()[..], &[0x40; 16_000]].concat();
                let _ = f.publish_chain(ChainTopic::Tx, encode_list(&[item])).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }));
    }
    if load != Load::Lists {
        // Chain-blocks requests, each sink keeping its 16 open.
        for s in &sinks {
            for _ in 0..OPEN_REQUESTS {
                let (sh, on, hid) = (s.handle.clone(), running.clone(), home.id);
                let (c, a, f) = (s.chain_bytes.clone(), s.answers.clone(), s.first_answer.clone());
                tasks.push(tokio::spawn(async move {
                    while on.load(Ordering::Relaxed) {
                        match sh.chain_request(hid, ChainProtocol::Blocks, vec![1]).await {
                            Ok(answer) => {
                                c.fetch_add(answer.len(), Ordering::Relaxed);
                                a.fetch_add(1, Ordering::Relaxed);
                                f.lock().unwrap().get_or_insert_with(Instant::now);
                            }
                            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                        }
                    }
                }));
            }
        }
    }
    // In a full run, once the queues are full, a block for the home to
    // forward, then one of its own, at the largest size the site may
    // propose: the mesh each went to, and when.
    let forwarded_block = vec![0xB6; site.block_bytes()];
    let own_block = vec![0xB7; site.block_bytes()];
    let forwarded: Arc<Mutex<Option<Sent>>> = Arc::default();
    let own: Arc<Mutex<Option<Sent>>> = Arc::default();
    if load == Load::Full {
        let (f, h, b, p, fid) =
            (feeder.handle.clone(), home.handle.clone(), forwarded_block.clone(), forwarded.clone(), feeder.id);
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep(FORWARDED_BLOCK_AT).await;
            let mut mesh = h.chain_mesh_peers(ChainTopic::Block).await.unwrap();
            mesh.retain(|p| *p != fid);
            let at = Instant::now();
            f.publish_chain(ChainTopic::Block, b).await.unwrap();
            let after = h.chain_mesh_peers(ChainTopic::Block).await.unwrap();
            *p.lock().unwrap() = Some((mesh, at, after));
        }));
        let (h, b, p) = (home.handle.clone(), own_block.clone(), own.clone());
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep(OWN_BLOCK_AT).await;
            let mesh = h.chain_mesh_peers(ChainTopic::Block).await.unwrap();
            let at = Instant::now();
            h.publish_chain(ChainTopic::Block, b).await.unwrap();
            let after = h.chain_mesh_peers(ChainTopic::Block).await.unwrap();
            *p.lock().unwrap() = Some((mesh, at, after));
        }));
    }

    // The daily traffic: the feeder's votes, forwarded by the home; the
    // home's own; the observer's sync requests to the home.
    let start = Instant::now();
    let written_before = uplink.written();
    let mut sent = Vec::new();
    let mut asked = Vec::new();
    let mut n = 0u16;
    let mut next_request = start;
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    while start.elapsed() < length {
        tick.tick().await;
        n = n.wrapping_add(1);
        let [hi, lo] = n.to_be_bytes();
        let forwarded = vec![0x01, hi, lo, 0x46, 0x57];
        feeder.handle.publish(Topic::Votes, forwarded.clone()).await.unwrap();
        sent.push((forwarded, Instant::now()));
        if n.is_multiple_of(5) {
            let own = vec![0x02, hi, lo, 0x4F, 0x57];
            home.handle.publish(Topic::Votes, own.clone()).await.unwrap();
            sent.push((own, Instant::now()));
        }
        if Instant::now() >= next_request {
            next_request += Duration::from_millis(250);
            let (o, at, hid) = (observer.handle.clone(), Instant::now(), home.id);
            asked.push(tokio::spawn(async move {
                let r = o.request(hid, SyncProtocol::Votes, vec![9]).await;
                (r.map(|a| a == b"ok").unwrap_or(false), at.elapsed())
            }));
        }
    }
    let elapsed = start.elapsed();
    let uplink_used = (uplink.written() - written_before) as f64 / elapsed.as_secs_f64() / site.uplink() as f64;
    running.store(false, Ordering::Relaxed);
    let (forwarded, own) = (forwarded.lock().unwrap().take(), own.lock().unwrap().take());
    for t in tasks {
        t.abort();
    }
    let chain_bytes: Vec<usize> = sinks.iter().map(|s| s.chain_bytes.load(Ordering::Relaxed)).collect();
    let chain_answers: Vec<usize> = sinks.iter().map(|s| s.answers.load(Ordering::Relaxed)).collect();
    let first_answers: Vec<Option<Duration>> =
        sinks.iter().map(|s| s.first_answer.lock().unwrap().map(|a| a.saturating_duration_since(start))).collect();

    let deadline = Instant::now() + Duration::from_secs(3);
    while observer.daily.lock().unwrap().len() < sent.len() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let got = observer.daily.lock().unwrap().clone();
    let mut late: Vec<Duration> =
        sent.iter().filter_map(|(v, at)| got.get(v).map(|g| g.saturating_duration_since(*at))).collect();
    late.sort();
    let missing = sent.len() - late.len();
    let (mut answers, mut failed) = (Vec::new(), 0);
    for t in asked {
        let (ok, took) = t.await.unwrap();
        failed += usize::from(!ok);
        answers.push(took);
    }
    answers.sort();
    let p50 = late.get(late.len() / 2).copied().unwrap_or_default();
    // The blocks at each of their mesh peers, waited for past the run.
    let peers: Vec<&Peer> = sinks.iter().chain([&feeder]).collect();
    let (mut forwarded_at, mut own_at, mut why) = (Vec::new(), Vec::new(), Vec::new());
    if let Some(sent) = &forwarded {
        assert!(sent.0.len() <= cap.n_high, "the forward went to {}, the mesh's top {}", sent.0.len(), cap.n_high);
        forwarded_at = block_arrivals(&peers, &forwarded_block, sent).await;
        why.extend(why_missing(&home, &peers, &forwarded_block, sent).await);
    }
    if let Some(sent) = &own {
        assert!(sent.0.len() <= cap.n_high, "the own block went to {}, the mesh's top {}", sent.0.len(), cap.n_high);
        own_at = block_arrivals(&peers, &own_block, sent).await;
        why.extend(why_missing(&home, &peers, &own_block, sent).await);
    }
    assert!(load != Load::Full || (forwarded.is_some() && own.is_some()), "the blocks were not published");
    println!(
        "{site:?}, {load:?}, {} sinks: {} daily votes, {missing} missing, p50 {p50:?}, max {:?}; {} daily answers, {failed} failed, max {:?}; forwarded block at {forwarded_at:?}; own block at {own_at:?}; uplink {:.0}% used; chain answers at each sink {chain_answers:?}, the first after {first_answers:?}; budget {} B/s, mesh D_high {} D {} D_low {} D_out {}, block to mesh time {BLOCK_TO_MESH_TIME:?}",
        sinks.len(),
        sent.len(),
        late.last(),
        answers.len(),
        answers.last(),
        uplink_used * 100.0,
        budget.bytes_per_sec(),
        cap.n_high,
        cap.n,
        cap.n_low,
        cap.outbound_min,
    );
    assert_eq!(missing, 0, "daily votes were dropped");
    assert!(late.last().is_some_and(|l| *l < VOTE_ON_TIME), "a daily vote took {:?}", late.last());
    assert!(p50 < MEDIAN_VOTE_ON_TIME, "half the daily votes took {p50:?} or more");
    assert_eq!(failed, 0, "daily sync requests failed");
    assert!(answers.last().is_some_and(|l| *l < ANSWER_ON_TIME), "a daily answer took {:?}", answers.last());
    // Each sink got at most its share of the budget, and all of them at
    // most the budget, each plus its burst (a quarter of a second for all,
    // at least a message; a message for a peer) and two messages or chunks
    // in flight.
    let secs = elapsed.as_secs_f64();
    let (rate, peer_rate) = (budget.bytes_per_sec() as f64, budget.per_peer_bytes_per_sec() as f64);
    let share = peer_rate * secs + 51_000.0;
    for (i, b) in chain_bytes.iter().enumerate() {
        assert!((*b as f64) <= share, "sink {i} got {b} chain bytes, its share {share:.0}");
    }
    let total: usize = chain_bytes.iter().sum();
    let whole = rate * secs + (rate / 4.0).max(17_000.0) + 36_000.0;
    assert!((total as f64) <= whole, "the sinks got {total} chain bytes, the budget {whole:.0}");
    // The chain did run: every sink got some of it while all of them are in
    // the mesh; with more, the sinks together. With answers alone, every
    // sink an answer.
    if sinks.len() < cap.n_high {
        assert!(chain_bytes.iter().all(|b| *b > 0), "{chain_bytes:?}");
    } else {
        assert!(total > 0, "{chain_bytes:?}");
    }
    if load == Load::Answers {
        assert!(chain_answers.iter().all(|a| *a > 0), "chain answers at each sink: {chain_answers:?}");
    }
    // Each sink keeps sixteen requests going but opens at most two at a
    // time (`CHAIN_REQUESTS_OPEN_PER_PEER`), within what the home takes, so
    // the home refuses none: no burst of streams at the start.
    for s in &sinks {
        let refused = home.handle.chain_stats(s.id).await.unwrap().unwrap_or_default().requests_refused;
        assert_eq!(refused, 0, "the home refused {refused} of a sink's requests");
    }
    // Every copy of a block arrived.
    for (what, at) in [("forwarded", &forwarded_at), ("own", &own_at)] {
        assert!(at.iter().all(Option::is_some), "the {what} block never reached some of its mesh: {at:?}; {why:?}");
    }
    Outcome {
        forwarded: forwarded.map(|_| last(&forwarded_at).unwrap()),
        own: own.map(|_| last(&own_at).unwrap()),
        first_answers,
    }
}

/// A full run at the onion host: the forwarded block reaches its mesh
/// within [`BLOCK_TO_MESH_TIME`]; the own block's time is measured.
async fn onion_run(uplink: u64, sinks: usize) {
    let o = run(Site::Onion(uplink), Load::Full, sinks, RUN).await;
    let took = o.forwarded.unwrap();
    assert!(took < BLOCK_TO_MESH_TIME, "the forwarded block took {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_1_mbit_full_chain_load_never_delays_a_daily_vote_nor_a_forwarded_block() {
    onion_run(MBIT, SINKS).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_half_a_mbit_full_chain_load_never_delays_a_daily_vote_nor_a_forwarded_block() {
    onion_run(HALF_MBIT, SINKS).await;
}

/// Twelve peers, a full gossipsub mesh: the chain's mesh at the onion host
/// holds to its top, so a block's copies, and the line, stay as with five.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_1_mbit_with_twelve_peers_the_line_and_the_forwarded_block_hold() {
    onion_run(MBIT, FULL_MESH_SINKS).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_half_a_mbit_with_twelve_peers_the_line_and_the_forwarded_block_hold() {
    onion_run(HALF_MBIT, FULL_MESH_SINKS).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_half_a_mbit_chain_lists_are_paced() {
    run(Site::Onion(HALF_MBIT), Load::Lists, SINKS, RUN).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_half_a_mbit_chain_answers_are_paced_and_each_peer_gets_answers() {
    run(Site::Onion(HALF_MBIT), Load::Answers, SINKS, RUN).await;
}

/// Under a full load of lists, answers get the floor in turn: each of three
/// requesters, 16 requests going each, gets its first answer within a bound
/// derived from the budget's rules, before its request could time out.
///
/// The derivation, at the onion host's budget (20,000 B/s, a floor of
/// 5,000 B/s):
/// - Answers take the floor in the order their turn came, one per peer at a
///   time, and a peer's next answer joins the line behind the others. So
///   the k-th requester's first answer is written after k answers.
/// - An answer is 32,780 bytes in two chunks. Each chunk waits for the
///   floor to refill, then for at most the one message already going at
///   the whole budget, a list of 16.6 KB: per answer 32,780 / 5,000 + 2 x
///   16,600 / 20,000 = 8.2 s. The reviewer measured 7.5-8.5 s a slot.
/// - Ahead of the floor in the budget's order: the forwarded block and the
///   home's own, each to at most 4 mesh peers, and IWANT replies for both
///   to the one peer outside the mesh: 10 copies of 16.6 KB at 20,000 B/s,
///   8.3 s.
/// - 1 s for the first requests to reach the home and be handed over.
/// - So the third requester's first answer comes by 3 x 8.2 + 8.3 + 1 = 34
///   s. Every term is a rule of the budget, not a timing guess, and the run
///   (40 s) lasts past it. With four requesters the same sum is 42 s, past
///   the old 40 s bound that the fourth's 32-40 s first answers came close
///   to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_a_list_flood_every_requester_gets_an_answer_in_time() {
    let budget = ChainBudget::home_onion();
    let (rate, floor) = (budget.bytes_per_sec() as f64, budget.floor_bytes_per_sec() as f64);
    let (answer, message) = (32_780.0, 16_600.0);
    let per_answer = answer / floor + 2.0 * message / rate;
    let blocks_ahead = 10.0 * message / rate;
    let bound = Duration::from_secs_f64(FLOOD_REQUESTERS as f64 * per_answer + blocks_ahead + 1.0);
    assert!(bound <= FLOOD_RUN && FLOOD_RUN < p2p::chain::CHAIN_REQUEST_TIMEOUT, "bound {bound:?}");
    let first = run(Site::Onion(HALF_MBIT), Load::Full, FLOOD_REQUESTERS, FLOOD_RUN).await.first_answers;
    println!("first answers after {first:?}, the bound {bound:?}");
    assert!(first.iter().all(|f| f.is_some_and(|f| f <= bound)), "first answers after {first:?}, the bound {bound:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_rack_full_chain_load_never_delays_a_block() {
    let o = run(Site::Rack, Load::Full, SINKS, RUN).await;
    let (forwarded, own) = (o.forwarded.unwrap(), o.own.unwrap());
    assert!(own < RACK_BLOCK_ON_TIME, "the own block took {own:?}");
    assert!(forwarded < RACK_BLOCK_ON_TIME, "the forwarded block took {forwarded:?}");
}

/// A home's two hosts on one uplink, with `budgets` (session, onion): the
/// onion host forwards a feeder's small lists to a sink, first with the
/// session host quiet, then while it sends full lists of its own to its
/// three session peers. Returns the slowest forward in each phase.
async fn apart_run(budgets: (ChainBudget, ChainBudget)) -> (Duration, Duration) {
    let _turn = ONE_AT_A_TIME.lock().await;
    let uplink = MemoryUplink::new(MBIT);
    let (u, b) = (uplink.clone(), budgets.0);
    let session = spawn(move |cfg| {
        cfg.memory_uplink = Some(u);
        let mut chain = ChainConfig::new(TAG, b);
        chain.role = ChainRole::PublishOnly;
        cfg.chain = Some(chain);
    });
    let (u, b) = (uplink.clone(), budgets.1);
    let onion = spawn(move |cfg| {
        cfg.memory_uplink = Some(u);
        cfg.chain = Some(ChainConfig::new(TAG, b));
    });
    let (feeder, sink) = (spawn(|_| {}), spawn(|_| {}));
    let session_peers: Vec<Peer> = (0..3).map(|_| spawn(|_| {})).collect();
    feeder.handle.dial(onion.dial_addr()).await.unwrap();
    sink.handle.dial(onion.dial_addr()).await.unwrap();
    for p in &session_peers {
        session.handle.dial(p.dial_addr()).await.unwrap();
    }
    let cap = ChainMesh::for_budget(&ChainBudget::home_onion());
    chain_mesh(&onion.handle, &[feeder.id, sink.id], cap).await;
    mesh_of(&feeder.handle, &[onion.id]).await;
    let sh = session.handle.clone();
    let deadline = Instant::now() + DEADLINE;
    while sh.connected_peers().await.unwrap().len() < 3 {
        assert!(Instant::now() < deadline, "the session host's peers");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    // The feeder's small lists, five a second; the session host, in the
    // second phase, its own full lists, faster than its share sends them.
    let mut slowest = [Duration::ZERO; 2];
    let mut n = 0u32;
    for (phase, slowest) in slowest.iter_mut().enumerate() {
        let busy = Arc::new(AtomicBool::new(phase == 1));
        let task = {
            let (h, on) = (session.handle.clone(), busy.clone());
            tokio::spawn(async move {
                let mut k = 0u32;
                while on.load(Ordering::Relaxed) {
                    k += 1;
                    let item = [&k.to_be_bytes()[..], &[0x53; 16_000]].concat();
                    let _ = h.publish_chain(ChainTopic::Tx, encode_list(&[item])).await;
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            })
        };
        if phase == 1 {
            // Let the session host's sends get going.
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let mut sent = Vec::new();
        for _ in 0..20 {
            n += 1;
            let item = [&n.to_be_bytes()[..], &[0x46; 1_000]].concat();
            let list = encode_list(&[item]);
            let at = Instant::now();
            feeder.handle.publish_chain(ChainTopic::Tx, list.clone()).await.unwrap();
            sent.push((list, at));
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        busy.store(false, Ordering::Relaxed);
        task.abort();
        for (list, at) in &sent {
            let took = sink.got_at(list, *at).expect("a forwarded list never came");
            *slowest = (*slowest).max(took);
        }
    }
    let at_session_peers: usize = session_peers.iter().map(|p| p.chain_bytes.load(Ordering::Relaxed)).sum();
    println!(
        "apart: the onion host's slowest forward {:?} with the session host quiet, {:?} while it sent its own lists ({at_session_peers} bytes reached its peers)",
        slowest[0], slowest[1]
    );
    assert!(at_session_peers > 32_000, "the session host sent little: {at_session_peers} bytes");
    (slowest[0], slowest[1])
}

/// A home's two hosts stay apart: on one 1 Mbit/s uplink, each with its own
/// fixed share, the session host's sends move the onion host's forwards by
/// less than [`APART_BOUND`]. With one shared budget they would wait about
/// 0.54 s behind each of its full lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_homes_two_hosts_stay_apart() {
    let (quiet, busy) = apart_run((ChainBudget::home_session(), ChainBudget::home_onion())).await;
    assert!(busy < quiet + APART_BOUND, "the onion host's forwards moved from {quiet:?} to {busy:?}");
}
