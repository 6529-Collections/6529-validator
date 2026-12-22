//! The 6529 chain's request protocols on the host (`p2p::chain`, P61 3.5):
//! chain-blocks, chain-status and chain-tdh-lists, each request and answer
//! within its cap,
//! served only by hosts that carry this chain. In-memory transport.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use p2p::chain::{encode_list, ChainRequest, ChainResponder};
use p2p::{
    AcceptAll, ChainBudget, ChainConfig, ChainProtocol, ChainTag, ChainTopic, Event, Host, HostConfig, HostError,
    HostHandle, Multiaddr, PeerId, Validation,
};

const TAG: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
const OTHER: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x78]);

/// What an engine answers a request with: `None` refuses it.
type Answer = fn(&ChainRequest) -> Option<Vec<u8>>;

/// A request an engine was handed (from, protocol, payload) and what
/// answering it returned.
type Asked = (PeerId, ChainProtocol, Vec<u8>, Result<(), String>);

struct ChainNode {
    handle: HostHandle,
    id: PeerId,
    addr: Multiaddr,
    /// The requests its engine was handed, and what answering each
    /// returned.
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl ChainNode {
    fn dial_addr(&self) -> Multiaddr {
        self.addr.clone().with_p2p(self.id).unwrap()
    }

    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    /// The requests its engine was handed, once it has noted `n`. The engine
    /// notes an answer when its host has taken it or refused it, and the
    /// requester can see its request end before that.
    async fn answered(&self, n: usize) -> Vec<Asked> {
        eventually("the engine's answers noted", || self.asked.lock().unwrap().len() >= n).await;
        self.asked()
    }

    /// What answering `request` on `protocol` returned, once the engine has
    /// noted it (see [`ChainNode::answered`]).
    async fn answer_to(&self, protocol: ChainProtocol, request: &[u8]) -> Result<(), String> {
        let find = || self.asked().into_iter().find(|q| q.1 == protocol && q.2 == request).map(|q| q.3);
        eventually("the engine's answer noted", || find().is_some()).await;
        find().unwrap()
    }
}

/// A host carrying the chain tagged `TAG` (unless `tweak` says otherwise)
/// whose engine answers requests with `answer`.
fn spawn_chain(answer: Answer, tweak: impl FnOnce(&mut HostConfig)) -> ChainNode {
    let (mut cfg, addr) = memory_config();
    // Answers at memory speed: the share's own test sets its own budget.
    cfg.chain = Some(ChainConfig::new(TAG, ChainBudget::new(256 << 20)));
    cfg.kademlia = false;
    tweak(&mut cfg);
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let asked = Arc::new(Mutex::new(Vec::new()));
    if let Some(mut chain) = events.take_chain() {
        let (h, a) = (handle.clone(), asked.clone());
        tokio::spawn(async move {
            while let Some(e) = chain.recv().await {
                let Event::ChainRequest(r) = e else { continue };
                let (peer, protocol, request) = (r.peer, r.protocol, r.request.clone());
                let result = match answer(&r) {
                    Some(data) => h.chain_respond(r.responder, data).await.map_err(|e| e.to_string()),
                    None => Err("refused".to_string()),
                };
                a.lock().unwrap().push((peer, protocol, request, result));
            }
        });
    }
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    ChainNode { handle, id, addr, asked }
}

/// Blocks of 16,384 bytes, or a status or a list chunk of that many bytes,
/// as many as the request says (a 2-byte big-endian number).
fn by_size(r: &ChainRequest) -> Option<Vec<u8>> {
    let n = usize::from(u16::from_be_bytes([r.request[0], r.request[1]]));
    Some(match r.protocol {
        ChainProtocol::Blocks => encode_list(&vec![vec![0xB1; 16_384]; n]),
        ChainProtocol::Status => vec![0x5A; n],
        ChainProtocol::TdhLists => vec![0x7D; n],
    })
}

/// Echo the request: blocks as a list of one block, the request; a status
/// or a list chunk equal to the request.
fn echo(r: &ChainRequest) -> Option<Vec<u8>> {
    Some(match r.protocol {
        ChainProtocol::Blocks => encode_list(std::slice::from_ref(&r.request)),
        ChainProtocol::Status | ChainProtocol::TdhLists => r.request.clone(),
    })
}

async fn connect(from: &ChainNode, to: &ChainNode) {
    from.handle.dial(to.dial_addr()).await.unwrap();
    connected(&from.handle, to.id, true).await;
}

/// Requests and answers on the three protocols, with the requesting peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_status_and_chunk_requests_are_answered() {
    let a = spawn_chain(echo, |_| {});
    let b = spawn_chain(echo, |_| {});
    connect(&a, &b).await;
    let blocks = a.handle.chain_request(b.id, ChainProtocol::Blocks, b"from slot 7, 3 blocks".to_vec()).await.unwrap();
    assert_eq!(blocks, encode_list(&[b"from slot 7, 3 blocks".to_vec()]));
    let status = a.handle.chain_request(b.id, ChainProtocol::Status, b"status".to_vec()).await.unwrap();
    assert_eq!(status, b"status");
    let chunk = a.handle.chain_request(b.id, ChainProtocol::TdhLists, vec![0x41; 41]).await.unwrap();
    assert_eq!(chunk, vec![0x41; 41]);
    let asked = b.answered(3).await;
    assert_eq!(asked.len(), 3);
    assert_eq!((asked[0].0, asked[0].1, asked[0].3.clone()), (a.id, ChainProtocol::Blocks, Ok(())));
    assert_eq!((asked[1].0, asked[1].1), (a.id, ChainProtocol::Status));
    assert_eq!((asked[2].0, asked[2].1, asked[2].2.len()), (a.id, ChainProtocol::TdhLists, 41));
}

/// The answer caps (64 blocks and 1 MiB of them; a status of 255 bytes; a
/// list chunk of 22,371 bytes), at
/// the limit and one over: this host sends none over them, and refuses one
/// a peer with larger caps sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_at_their_caps_and_one_over() {
    let a = spawn_chain(by_size, |_| {});
    let b = spawn_chain(by_size, |_| {});
    let big = spawn_chain(by_size, |c| {
        let chain = c.chain.as_mut().unwrap();
        chain.max_answer_blocks += 1;
        chain.max_answer_bytes += 16_384;
        chain.max_status_bytes += 1;
        chain.max_tdh_answer_bytes += 1;
    });
    connect(&a, &b).await;
    connect(&a, &big).await;

    // The size asked in the first two bytes; a chain-tdh-lists request is
    // its exact 41.
    let ask = |n: u16| {
        let mut v = n.to_be_bytes().to_vec();
        v.resize(41, 0);
        v
    };
    for (protocol, max) in
        [(ChainProtocol::Blocks, 64), (ChainProtocol::Status, 255), (ChainProtocol::TdhLists, 22_371)]
    {
        // At the cap: 64 blocks of 16,384 bytes (1 MiB of blocks), 255
        // bytes, or a list chunk of 22,371 bytes.
        let full = a.handle.chain_request(b.id, protocol, ask(max)).await.unwrap();
        let len = match protocol {
            ChainProtocol::Blocks => 1024 * 1024 + 4 + 64 * 4,
            _ => usize::from(max),
        };
        assert_eq!(full.len(), len);
        // One over: b refuses to send it, so a's request fails.
        let r = a.handle.chain_request(b.id, protocol, ask(max + 1)).await;
        assert!(matches!(r, Err(HostError::Request(_))), "{protocol}: {r:?}");
        let refused = b.answer_to(protocol, &ask(max + 1)).await;
        assert!(refused.unwrap_err().contains("exceeds"), "{protocol}: over the answer cap");
        // A peer with larger caps sends it: a refuses the answer.
        let r = a.handle.chain_request(big.id, protocol, ask(max + 1)).await;
        assert!(matches!(r, Err(HostError::Request(_))), "{protocol}: {r:?}");
        assert_eq!(big.answer_to(protocol, &ask(max + 1)).await, Ok(()));
    }
}

/// The answer's frame: a block over the block cap fails the request at the
/// requester, and a list with bytes after its last block is never sent; an
/// empty list is an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_malformed_blocks_answer_fails_the_request() {
    fn odd(r: &ChainRequest) -> Option<Vec<u8>> {
        Some(match r.request[0] {
            0 => encode_list::<Vec<u8>>(&[]),
            1 => encode_list(&[vec![0u8; 16_385]]),
            2 => {
                let mut l = encode_list(&[vec![0u8; 10]]);
                l.push(0);
                l
            }
            _ => vec![0xFF; 256],
        })
    }
    let a = spawn_chain(echo, |_| {});
    // A peer with no caps on what it answers (a bigger block, a longer
    // status) and a frame of its own making.
    let loose = spawn_chain(odd, |c| {
        let chain = c.chain.as_mut().unwrap();
        chain.max_block_bytes = 1 << 20;
        chain.max_status_bytes = 1 << 10;
    });
    connect(&a, &loose).await;
    assert_eq!(a.handle.chain_request(loose.id, ChainProtocol::Blocks, vec![0]).await.unwrap(), [0, 0, 0, 0]);
    // A block of 16,385 bytes: the loose peer sends it, a refuses it.
    match a.handle.chain_request(loose.id, ChainProtocol::Blocks, vec![1]).await {
        Err(HostError::Request(e)) => {
            assert_eq!(e.kind, p2p::RequestFailure::BadAnswer, "the peer's fault, not a refusal");
            assert!(e.why.contains("item 0 of 16385 bytes is over its cap"), "{e}");
        }
        other => panic!("{other:?}"),
    }
    // Bytes after the last block: even the loose peer's host refuses to
    // send that, so the request fails.
    let r = a.handle.chain_request(loose.id, ChainProtocol::Blocks, vec![2]).await;
    assert!(matches!(r, Err(HostError::Request(_))), "{r:?}");
    let sent: Vec<_> = loose.answered(3).await.into_iter().map(|q| (q.2[0], q.3.is_ok())).collect();
    assert_eq!(sent, [(0, true), (1, true), (2, false)]);
    // A status of 256 bytes: over the codec's cap at a, a bad answer.
    let r = a.handle.chain_request(loose.id, ChainProtocol::Status, vec![3]).await;
    assert!(matches!(&r, Err(HostError::Request(e)) if e.kind == p2p::RequestFailure::BadAnswer), "{r:?}");
}

/// The request caps: 4,096 bytes for chain-blocks, 255 for chain-status
/// and 41 for chain-tdh-lists, at the limit and one over. This host sends none over
/// them; a peer that does is refused before its engine sees the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_at_their_caps_and_one_over() {
    let a = spawn_chain(echo, |_| {});
    let b = spawn_chain(echo, |_| {});
    let big = spawn_chain(echo, |c| {
        let chain = c.chain.as_mut().unwrap();
        chain.max_blocks_request_bytes += 1;
        chain.max_status_bytes += 1;
        chain.max_tdh_request_bytes += 1;
    });
    connect(&a, &b).await;
    connect(&big, &b).await;
    for (protocol, max) in [(ChainProtocol::Blocks, 4096), (ChainProtocol::Status, 255), (ChainProtocol::TdhLists, 41)]
    {
        a.handle.chain_request(b.id, protocol, vec![1; max]).await.unwrap();
        let r = a.handle.chain_request(b.id, protocol, vec![1; max + 1]).await;
        assert!(matches!(r, Err(HostError::TooLarge { len, max: m }) if len == max + 1 && m == max), "{r:?}");
        let r = big.handle.chain_request(b.id, protocol, vec![2; max + 1]).await;
        assert!(matches!(r, Err(HostError::Request(_))), "{protocol}: {r:?}");
    }
    // a's three at the caps, then time for any other to reach the engine.
    b.answered(3).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let asked = b.asked();
    assert_eq!(asked.len(), 3, "only a's three requests at the caps");
    assert!(asked.iter().all(|q| q.0 == a.id));
}

/// A host without a chain configuration serves no chain protocol and sends
/// no chain request; a host of another chain serves none of this chain's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_hosts_of_this_chain_serve_its_protocols() {
    let a = spawn_chain(echo, |_| {});
    let plain = spawn_node(AcceptAll, |_| {});
    let theirs = spawn_chain(echo, |c| c.chain = Some(ChainConfig::new(OTHER, p2p::ChainBudget::home_onion())));
    a.handle.dial(plain.dial_addr()).await.unwrap();
    connected(&a.handle, plain.id, true).await;
    connect(&a, &theirs).await;
    for p in ChainProtocol::ALL {
        let r = a.handle.chain_request(plain.id, p, b"x".to_vec()).await;
        assert!(matches!(r, Err(HostError::Request(_))), "{p}: {r:?}");
        let r = a.handle.chain_request(theirs.id, p, b"x".to_vec()).await;
        assert!(matches!(r, Err(HostError::Request(_))), "{p}: {r:?}");
        assert!(matches!(plain.handle.chain_request(a.id, p, b"x".to_vec()).await, Err(HostError::NoChain)));
    }
    assert!(theirs.asked().is_empty());
    // The daily protocols still work between them.
    let r = a.handle.request(plain.id, p2p::SyncProtocol::Votes, b"v".to_vec()).await.unwrap();
    assert_eq!(r, b"/6529/validator/1/sync/votes|v");
}

/// Until the chain's queues are taken apart, [`p2p::Events::recv`] reads
/// them too: a chain message and a chain request come out of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_recv_reads_the_chain_queues() {
    let (mut cfg, addr) = memory_config();
    cfg.chain = Some(ChainConfig::new(TAG, p2p::ChainBudget::home_onion()));
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
    let id = host.local_peer_id();
    host.spawn();
    let a = spawn_chain(echo, |_| {});
    a.handle.dial(addr.with_p2p(id).unwrap()).await.unwrap();
    let ah = a.handle.clone();
    let asked = tokio::spawn(async move { ah.chain_request(id, ChainProtocol::Status, b"s".to_vec()).await });
    let (mut published, mut message, mut request) = (false, false, false);
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !(message && request) {
        assert!(tokio::time::Instant::now() < deadline, "timed out: message {message}, request {request}");
        if !published && a.handle.chain_mesh_peers(ChainTopic::Block).await.unwrap().contains(&id) {
            published = a.handle.publish_chain(ChainTopic::Block, vec![0xAA, 1]).await.is_ok();
        }
        tokio::select! {
            e = events.recv() => match e.expect("open") {
                Event::ChainMessage(m) => {
                    assert_eq!(m.data, [0xAA, 1]);
                    assert!(handle.chain_verdict(m.id, Validation::Accept).await.unwrap());
                    message = true;
                }
                Event::ChainRequest(r) => {
                    assert_eq!(r.request, b"s");
                    handle.chain_respond(r.responder, b"ok".to_vec()).await.unwrap();
                    request = true;
                }
                _ => {}
            },
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert_eq!(asked.await.unwrap().unwrap(), b"ok");
    assert!(events.take_chain().is_some());
    assert!(events.take_chain().is_none());
}

/// Chain requests wait on their own bounded queue: past it a request is
/// refused at once and counted, and those queued stay in flight. Here the
/// queue holds one, and a keeps three requests open at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_chain_request_queue_is_bounded() {
    let (mut cfg, addr) = memory_config();
    let mut chain = ChainConfig::new(TAG, p2p::ChainBudget::home_onion());
    chain.request_buffer = 1;
    cfg.chain = Some(chain);
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
    let id = host.local_peer_id();
    host.spawn();
    // The engine reads nothing.
    let _held = events.take_chain();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    let a = spawn_chain(echo, |c| c.chain.as_mut().unwrap().max_open_requests_per_peer = 3);
    a.handle.dial(addr.with_p2p(id).unwrap()).await.unwrap();
    connected(&a.handle, id, true).await;
    let asks: Vec<_> = (0..3u8)
        .map(|n| {
            let h = a.handle.clone();
            tokio::spawn(async move { h.chain_request(id, ChainProtocol::Blocks, vec![n]).await })
        })
        .collect();
    let (h, aid) = (&handle, a.id);
    let counted = move || async move {
        let s = h.chain_stats(aid).await.unwrap().unwrap_or_default();
        s.requests_refused == 2 && s.requests_in_flight == 1
    };
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !counted().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for the refusals");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The two refused fail at once; the one queued still waits.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let done: Vec<bool> = asks.iter().map(|t| t.is_finished()).collect();
    assert_eq!(done.iter().filter(|d| **d).count(), 2, "{done:?}");
    for t in asks.into_iter().filter(|t| t.is_finished()) {
        assert!(matches!(t.await.unwrap(), Err(HostError::Request(_))));
    }
}

/// Chain answers share the send budget fairly: each peer gets at most a
/// quarter of it, however many answers it asks for at once, so a greedy
/// peer asking from sixteen loops can't take it from a joiner asking one
/// at a time. Here the budget is 400 KB/s, so each peer's share is
/// 100 KB/s, and every answer is 64 KiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_greedy_peer_takes_no_more_than_its_share_of_the_answers() {
    let b = spawn_chain(by_size, |c| c.chain.as_mut().unwrap().budget = ChainBudget::new(400_000));
    let (greedy, joiner) = (spawn_chain(echo, |_| {}), spawn_chain(echo, |_| {}));
    connect(&greedy, &b).await;
    connect(&joiner, &b).await;
    let ask = 4u16.to_be_bytes().to_vec();
    let run = Duration::from_secs(5);
    let start = std::time::Instant::now();
    let greedy_answers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut loops = Vec::new();
    for _ in 0..16 {
        let (h, bid, ask, done) = (greedy.handle.clone(), b.id, ask.clone(), greedy_answers.clone());
        loops.push(tokio::spawn(async move {
            while start.elapsed() < run {
                if h.chain_request(bid, ChainProtocol::Blocks, ask.clone()).await.is_ok() {
                    done.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }));
    }
    let mut joined = 0;
    while start.elapsed() < run {
        if joiner.handle.chain_request(b.id, ChainProtocol::Blocks, ask.clone()).await.is_ok() {
            joined += 1;
        }
    }
    for l in loops {
        l.abort();
    }
    let greedy_answers = greedy_answers.load(std::sync::atomic::Ordering::Relaxed);
    println!("joiner {joined} answers, greedy {greedy_answers}, of 64 KiB each in {run:?}");
    // A share of 100 KB/s for 5 s, past a burst of 25 KB, is about 8
    // answers of 64 KiB: the joiner gets most of its own, the greedy peer no
    // more than its own.
    assert!(joined >= 5, "the joiner got {joined} answers");
    assert!(greedy_answers <= 10, "the greedy peer got {greedy_answers} answers");
}

/// The chain request bytes one peer may have waiting: 16 KiB, four
/// chain-blocks requests at their cap. Past it a request is refused before
/// its body is read, and counted. Here the host takes eight chain-blocks
/// requests from a peer at once and a keeps six open; at any number past
/// four, the bytes refuse the fifth all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_peers_waiting_chain_requests_are_bounded_in_bytes() {
    let (mut cfg, addr) = memory_config();
    let mut chain = ChainConfig::new(TAG, p2p::ChainBudget::home_onion());
    chain.max_admitted_requests_per_peer = 8;
    chain.max_open_requests_per_peer = 7;
    cfg.chain = Some(chain);
    cfg.kademlia = false;
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
    let id = host.local_peer_id();
    host.spawn();
    // The engine holds every request open.
    let mut chain = events.take_chain().unwrap();
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Some(e) = chain.recv().await {
            if let Event::ChainRequest(r) = e {
                open.push(r.responder);
            }
        }
    });
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    let a = spawn_chain(echo, |c| c.chain.as_mut().unwrap().max_open_requests_per_peer = 6);
    a.handle.dial(addr.with_p2p(id).unwrap()).await.unwrap();
    connected(&a.handle, id, true).await;
    let asks: Vec<_> = (0..6u8)
        .map(|n| {
            let h = a.handle.clone();
            tokio::spawn(async move { h.chain_request(id, ChainProtocol::Blocks, vec![n; 4096]).await })
        })
        .collect();
    let (h, aid) = (&handle, a.id);
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let s = h.chain_stats(aid).await.unwrap().unwrap_or_default();
        if s.requests_refused == 2 && s.requests_in_flight == 4 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{s:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for t in asks {
        t.abort();
    }
}

/// A request a holding engine holds: its protocol, its first byte, and
/// its responder.
struct Holding {
    protocol: ChainProtocol,
    first: u8,
    responder: ChainResponder,
}

type Held = Arc<Mutex<Vec<Holding>>>;

/// The requests `held` holds, by protocol and first byte, in order.
fn seen(held: &Held) -> Vec<(ChainProtocol, u8)> {
    held.lock().unwrap().iter().map(|h| (h.protocol, h.first)).collect()
}

/// A request body starting with `n`: one byte, or a chain-tdh-lists
/// request's exact 41.
fn body(protocol: ChainProtocol, n: u8) -> Vec<u8> {
    if protocol == ChainProtocol::TdhLists {
        vec![n; 41]
    } else {
        vec![n]
    }
}

/// Take the responder of the request of `protocol` whose first byte is
/// `first`.
fn take(held: &Held, protocol: ChainProtocol, first: u8) -> ChainResponder {
    let mut h = held.lock().unwrap();
    let i = h.iter().position(|h| h.protocol == protocol && h.first == first).expect("held");
    h.remove(i).responder
}

/// A host whose engine holds every chain request until told: its handle,
/// its ID and dial address, and the requests it holds, in order.
fn spawn_holding(tweak: impl FnOnce(&mut HostConfig)) -> (HostHandle, PeerId, Multiaddr, Held) {
    let (mut cfg, addr) = memory_config();
    cfg.chain = Some(ChainConfig::new(TAG, p2p::ChainBudget::new(256 << 20)));
    cfg.kademlia = false;
    tweak(&mut cfg);
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
    let id = host.local_peer_id();
    host.spawn();
    let held: Held = Arc::new(Mutex::new(Vec::new()));
    let mut chain = events.take_chain().unwrap();
    let h = held.clone();
    tokio::spawn(async move {
        while let Some(e) = chain.recv().await {
            if let Event::ChainRequest(r) = e {
                let first = r.request.first().copied().unwrap_or(0);
                h.lock().unwrap().push(Holding { protocol: r.protocol, first, responder: r.responder });
            }
        }
    });
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    (handle, id, addr.with_p2p(id).unwrap(), held)
}

/// A host keeps at most two chain-blocks requests open to one peer
/// ([`p2p::chain::CHAIN_REQUESTS_OPEN_PER_PEER`]): a third waits in the
/// host, no stream opened, until one of the two ends. b's engine holds
/// every request: it sees two of a's three, and nothing is refused. Once it
/// answers one, the third comes, and every request is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_third_request_to_one_peer_waits_unopened() {
    let (hb, bid, baddr, held) = spawn_holding(|_| {});
    let a = spawn_chain(echo, |_| {});
    a.handle.dial(baddr).await.unwrap();
    connected(&a.handle, bid, true).await;
    let asks: Vec<_> = (0..3u8)
        .map(|n| {
            let h = a.handle.clone();
            tokio::spawn(async move { h.chain_request(bid, ChainProtocol::Blocks, vec![n]).await })
        })
        .collect();
    eventually("two requests at b", || held.lock().unwrap().len() >= 2).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let s = hb.chain_stats(a.id).await.unwrap().unwrap_or_default();
    assert_eq!(held.lock().unwrap().len(), 2, "b saw more than two of a's requests at once");
    assert_eq!((s.requests_in_flight, s.requests_refused), (2, 0), "{s:?}");
    let first = held.lock().unwrap().remove(0).responder;
    hb.chain_respond(first, ok()).await.unwrap();
    eventually("the third at b", || held.lock().unwrap().len() >= 2).await;
    let rest = std::mem::take(&mut *held.lock().unwrap());
    for r in rest {
        hb.chain_respond(r.responder, ok()).await.unwrap();
    }
    for t in asks {
        assert_eq!(t.await.unwrap().unwrap(), ok());
    }
}

/// A peer that opens more chain requests at once than a host takes
/// (`ChainConfig::admitted_per_peer`: chain-blocks 3) has the rest
/// refused before their answers are queued, and counted. Here a keeps ten
/// chain-blocks requests open: b takes three, though it takes seven
/// requests of the three protocols in all; its engine sees three, the
/// seven others fail at once, and b's uplink carries only their streams'
/// few hundred bytes each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_past_the_requests_a_host_takes_is_refused() {
    let uplink = p2p::transport::MemoryUplink::new(62_500);
    let u = uplink.clone();
    let (hb, bid, baddr, held) = spawn_holding(move |c| c.memory_uplink = Some(u));
    let a = spawn_chain(echo, |c| c.chain.as_mut().unwrap().max_open_requests_per_peer = 10);
    a.handle.dial(baddr).await.unwrap();
    connected(&a.handle, bid, true).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = uplink.written();
    let asks: Vec<_> = (0..10u8)
        .map(|n| {
            let h = a.handle.clone();
            tokio::spawn(async move { h.chain_request(bid, ChainProtocol::Blocks, vec![n]).await })
        })
        .collect();
    let (h, aid) = (&hb, a.id);
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let s = h.chain_stats(aid).await.unwrap().unwrap_or_default();
        if s.requests_refused == 7 && s.requests_in_flight == 3 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{s:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let sent = uplink.written() - before;
    let failed = asks.iter().filter(|t| t.is_finished()).count();
    println!("b took {} requests, refused 7; {failed} failed at a; b wrote {sent} bytes", held.lock().unwrap().len());
    assert_eq!(held.lock().unwrap().len(), 3);
    assert_eq!(failed, 7);
    assert!(sent < 10 * 512, "b wrote {sent} bytes for ten requests");
    for t in asks {
        t.abort();
    }
}

/// A chain request dropped while it waits for a slot at its peer is never
/// sent: a's third request waits behind two that b holds, a drops it, and
/// once b answers one of the two, b sees no third.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_dropped_while_it_waits_is_never_sent() {
    let (hb, bid, baddr, held) = spawn_holding(|_| {});
    let a = spawn_chain(echo, |_| {});
    a.handle.dial(baddr).await.unwrap();
    connected(&a.handle, bid, true).await;
    let ask = |n: u8| {
        let h = a.handle.clone();
        tokio::spawn(async move { h.chain_request(bid, ChainProtocol::Blocks, vec![n]).await })
    };
    let (one, two) = (ask(1), ask(2));
    eventually("two requests at b", || held.lock().unwrap().len() >= 2).await;
    let third = ask(3);
    tokio::time::sleep(Duration::from_millis(300)).await;
    third.abort();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let first = held.lock().unwrap().remove(0).responder;
    hb.chain_respond(first, ok()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let s = hb.chain_stats(a.id).await.unwrap().unwrap_or_default();
    assert_eq!(held.lock().unwrap().len(), 1, "b got the dropped request");
    assert_eq!(s.requests_in_flight, 1, "{s:?}");
    one.abort();
    two.abort();
}

/// A valid chain-blocks answer for the holding engine's requests: a list
/// of one item.
fn ok() -> Vec<u8> {
    encode_list(&[b"ok".to_vec()])
}

/// Chain-status has an open slot of its own
/// ([`p2p::chain::CHAIN_STATUS_OPEN_PER_PEER`]), so a status request never
/// waits behind chain-blocks requests: with a's two chain-blocks requests
/// held at b, a's status request reaches b at once, and a second status
/// request waits for the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_status_request_never_waits_behind_blocks() {
    let (hb, bid, baddr, held) = spawn_holding(|_| {});
    let a = spawn_chain(echo, |_| {});
    a.handle.dial(baddr).await.unwrap();
    connected(&a.handle, bid, true).await;
    let ask = |protocol: ChainProtocol, n: u8| {
        let h = a.handle.clone();
        tokio::spawn(async move { h.chain_request(bid, protocol, body(protocol, n)).await })
    };
    let blocks = [ask(ChainProtocol::Blocks, 1), ask(ChainProtocol::Blocks, 2)];
    eventually("the two chain-blocks requests at b", || held.lock().unwrap().len() >= 2).await;
    let first_status = ask(ChainProtocol::Status, 3);
    eventually("the status request at b", || held.lock().unwrap().len() >= 3).await;
    let second_status = ask(ChainProtocol::Status, 4);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let s = hb.chain_stats(a.id).await.unwrap().unwrap_or_default();
    assert_eq!(held.lock().unwrap().len(), 3, "the second status request didn't wait for the first");
    assert_eq!((s.requests_in_flight, s.requests_refused), (3, 0), "{s:?}");
    hb.chain_respond(take(&held, ChainProtocol::Status, 3), b"s".to_vec()).await.unwrap();
    eventually("the second status request at b", || held.lock().unwrap().len() >= 3).await;
    assert_eq!(first_status.await.unwrap().unwrap(), b"s");
    second_status.abort();
    for t in blocks {
        t.abort();
    }
}

/// P61 3.5: a requester keeps at most one chunk request outstanding a
/// peer. Chain-tdh-lists has that slot of its own
/// ([`p2p::chain::CHAIN_TDH_OPEN_PER_PEER`]): with a's two chain-blocks
/// requests held at b, a's chunk request reaches b at once, and a second
/// waits for the first's answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_chunk_request_open_a_peer_never_behind_blocks() {
    let (hb, bid, baddr, held) = spawn_holding(|_| {});
    let a = spawn_chain(echo, |_| {});
    a.handle.dial(baddr).await.unwrap();
    connected(&a.handle, bid, true).await;
    let ask = |protocol: ChainProtocol, n: u8| {
        let h = a.handle.clone();
        tokio::spawn(async move { h.chain_request(bid, protocol, body(protocol, n)).await })
    };
    let blocks = [ask(ChainProtocol::Blocks, 1), ask(ChainProtocol::Blocks, 2)];
    eventually("the two chain-blocks requests at b", || held.lock().unwrap().len() >= 2).await;
    let first = ask(ChainProtocol::TdhLists, 3);
    eventually("the chunk request at b", || seen(&held).contains(&(ChainProtocol::TdhLists, 3))).await;
    let second = ask(ChainProtocol::TdhLists, 4);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!seen(&held).contains(&(ChainProtocol::TdhLists, 4)), "the second chunk request didn't wait");
    hb.chain_respond(take(&held, ChainProtocol::TdhLists, 3), vec![0x00]).await.unwrap();
    assert_eq!(first.await.unwrap().unwrap(), [0x00], "the byte 0x00 is an answer");
    eventually("the second chunk request at b", || seen(&held).contains(&(ChainProtocol::TdhLists, 4))).await;
    second.abort();
    for t in blocks {
        t.abort();
    }
}

/// A slot that frees opens a request of its own protocol only, the oldest
/// first: a's third chain-blocks request waits behind two held at b, and
/// when a's status request is answered, it stays waiting; a second status
/// request waits behind the first, and when a chain-blocks request is
/// answered, the waiting chain-blocks request opens and the status request
/// stays waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_freed_slot_opens_only_its_own_protocols_request() {
    let (hb, bid, baddr, held) = spawn_holding(|_| {});
    let a = spawn_chain(echo, |_| {});
    a.handle.dial(baddr).await.unwrap();
    connected(&a.handle, bid, true).await;
    let ask = |protocol: ChainProtocol, n: u8| {
        let h = a.handle.clone();
        tokio::spawn(async move { h.chain_request(bid, protocol, body(protocol, n)).await })
    };
    let mut asks = vec![ask(ChainProtocol::Blocks, 1), ask(ChainProtocol::Blocks, 2)];
    eventually("the two chain-blocks requests at b", || held.lock().unwrap().len() >= 2).await;
    asks.push(ask(ChainProtocol::Blocks, 3));
    tokio::time::sleep(Duration::from_millis(200)).await;
    asks.push(ask(ChainProtocol::Status, 4));
    eventually("the status request at b", || seen(&held).contains(&(ChainProtocol::Status, 4))).await;
    hb.chain_respond(take(&held, ChainProtocol::Status, 4), b"s".to_vec()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let s = seen(&held);
    assert!(!s.contains(&(ChainProtocol::Blocks, 3)), "a status slot opened a chain-blocks request: {s:?}");
    asks.push(ask(ChainProtocol::Status, 5));
    eventually("the second status request at b", || seen(&held).contains(&(ChainProtocol::Status, 5))).await;
    asks.push(ask(ChainProtocol::Status, 6));
    tokio::time::sleep(Duration::from_millis(300)).await;
    hb.chain_respond(take(&held, ChainProtocol::Blocks, 1), ok()).await.unwrap();
    eventually("the third chain-blocks request at b", || seen(&held).contains(&(ChainProtocol::Blocks, 3))).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let s = seen(&held);
    assert!(!s.contains(&(ChainProtocol::Status, 6)), "a chain-blocks slot opened a status request: {s:?}");
    let st = hb.chain_stats(a.id).await.unwrap().unwrap_or_default();
    assert_eq!((st.requests_in_flight, st.requests_refused), (3, 0), "{st:?}");
    for t in asks {
        t.abort();
    }
}

/// A status request that fails frees the status slot: b's engine drops
/// a's status request, a's request fails, and the status request waiting
/// behind it opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_status_request_frees_its_slot() {
    let (_hb, bid, baddr, held) = spawn_holding(|_| {});
    let a = spawn_chain(echo, |_| {});
    a.handle.dial(baddr).await.unwrap();
    connected(&a.handle, bid, true).await;
    let ask = |n: u8| {
        let h = a.handle.clone();
        tokio::spawn(async move { h.chain_request(bid, ChainProtocol::Status, vec![n]).await })
    };
    let first = ask(1);
    eventually("the status request at b", || seen(&held).contains(&(ChainProtocol::Status, 1))).await;
    let second = ask(2);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!seen(&held).contains(&(ChainProtocol::Status, 2)), "the second didn't wait for the first");
    drop(take(&held, ChainProtocol::Status, 1));
    assert!(first.await.unwrap().is_err());
    eventually("the second status request at b", || seen(&held).contains(&(ChainProtocol::Status, 2))).await;
    second.abort();
}

/// A host takes one more request of each protocol from a peer than the peer
/// keeps open ([`p2p::chain::CHAIN_REQUESTS_ADMITTED_PER_PEER`], 2 + 1 + 1
/// + 3), for the moment between an answer's last byte and its end being
/// counted: a status answer is written apart from the others, so one of
/// each can be in that moment at once. Here a keeps three chain-blocks, two
/// status and two chain-tdh-lists requests open, as an honest peer does
/// while every end is uncounted: b takes all seven and refuses none. An
/// eighth is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_takes_one_more_of_each_protocol_than_a_peer_keeps_open() {
    let (hb, bid, baddr, held) = spawn_holding(|_| {});
    let a = spawn_chain(echo, |c| {
        let chain = c.chain.as_mut().unwrap();
        chain.max_open_requests_per_peer = 4;
        chain.max_open_status_per_peer = 2;
        chain.max_open_tdh_per_peer = 2;
    });
    a.handle.dial(baddr).await.unwrap();
    connected(&a.handle, bid, true).await;
    let ask = |protocol: ChainProtocol, n: u8| {
        let h = a.handle.clone();
        tokio::spawn(async move { h.chain_request(bid, protocol, body(protocol, n)).await })
    };
    let mut asks: Vec<_> = (1..=3).map(|n| ask(ChainProtocol::Blocks, n)).collect();
    asks.extend((4..=5).map(|n| ask(ChainProtocol::Status, n)));
    asks.extend((6..=7).map(|n| ask(ChainProtocol::TdhLists, n)));
    eventually("seven requests at b", || held.lock().unwrap().len() >= 7).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let s = hb.chain_stats(a.id).await.unwrap().unwrap_or_default();
    assert_eq!((s.requests_in_flight, s.requests_refused), (7, 0), "{s:?}");
    asks.push(ask(ChainProtocol::Blocks, 8));
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let s = hb.chain_stats(a.id).await.unwrap().unwrap_or_default();
        if s.requests_refused == 1 {
            assert_eq!(s.requests_in_flight, 7, "{s:?}");
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{s:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(held.lock().unwrap().len(), 7);
    for t in asks {
        t.abort();
    }
}

/// A status answer is short, one chunk, and takes no turn behind the
/// peer's chain-blocks answers: with two chain-blocks answers of four
/// blocks being written to a at its share of b's budget (80,000 B/s, a
/// quarter of it a peer's: about 3.3 s an answer), a's status request is
/// answered within about one chunk's time at the share (0.82 s), while the
/// first of them is still being written. Behind them it took 6.3 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_status_answer_goes_between_the_chunks_of_blocks_answers() {
    let b = spawn_chain(by_size, |c| c.chain.as_mut().unwrap().budget = ChainBudget::new(80_000));
    let a = spawn_chain(echo, |_| {});
    connect(&a, &b).await;
    let status = 64u16.to_be_bytes().to_vec();
    let started = std::time::Instant::now();
    a.handle.chain_request(b.id, ChainProtocol::Status, status.clone()).await.unwrap();
    let alone = started.elapsed();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let started = std::time::Instant::now();
    let blocks: Vec<_> = (0..2)
        .map(|_| {
            let (h, bid) = (a.handle.clone(), b.id);
            tokio::spawn(async move {
                h.chain_request(bid, ChainProtocol::Blocks, 4u16.to_be_bytes().to_vec()).await.unwrap();
                started.elapsed()
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let asked = started.elapsed();
    a.handle.chain_request(b.id, ChainProtocol::Status, status).await.unwrap();
    let answered = started.elapsed();
    let mut done = Vec::new();
    for t in blocks {
        done.push(t.await.unwrap());
    }
    println!(
        "status alone {alone:?}; asked at {asked:?} behind two chain-blocks answers, answered at {answered:?}; \
         chain-blocks answers done at {done:?}"
    );
    assert!(answered - asked < Duration::from_secs(2), "the status answer took {:?}", answered - asked);
    assert!(answered < done[0].min(done[1]), "the status answer waited for a chain-blocks answer");
}

/// Sync picks whom to ask from the chain's peers: each with whether this
/// host dialed it and whether it listens in the open. A memory transport
/// has no onion, so a peer this host dialed is clearnet; one that dialed
/// it shows neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_chain_peers_say_who_dialed_whom() {
    let (a, b) = (spawn_chain(|_| None, |_| {}), spawn_chain(|_| None, |_| {}));
    a.handle.dial(b.dial_addr()).await.unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let (pa, pb) = (a.handle.chain_peers().await.unwrap(), b.handle.chain_peers().await.unwrap());
        if !pa.is_empty() && !pb.is_empty() {
            assert_eq!(pa, vec![p2p::chain::ChainPeer { peer: b.id, outbound: true, clearnet: true }]);
            assert_eq!(pb, vec![p2p::chain::ChainPeer { peer: a.id, outbound: false, clearnet: false }]);
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "the peers never linked");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// Every chunk of a chain answer passes the answering host's send hook,
/// with its peer: two answers of four blocks to a, and a status answer,
/// are heard as their bytes and their 4-byte length prefixes, all of them
/// a's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_answer_chunk_passes_the_send_hook() {
    let budget = ChainBudget::new(256 << 20);
    let heard = Arc::new(Mutex::new(Vec::new()));
    let h = heard.clone();
    budget.set_on_send(move |peer, bytes| h.lock().unwrap().push((*peer, bytes)));
    let b = spawn_chain(by_size, |c| c.chain.as_mut().unwrap().budget = budget);
    let a = spawn_chain(echo, |_| {});
    connect(&a, &b).await;
    let mut answered = 0;
    for _ in 0..2 {
        answered +=
            a.handle.chain_request(b.id, ChainProtocol::Blocks, 4u16.to_be_bytes().to_vec()).await.unwrap().len();
    }
    answered += a.handle.chain_request(b.id, ChainProtocol::Status, 64u16.to_be_bytes().to_vec()).await.unwrap().len();
    let heard = heard.lock().unwrap().clone();
    assert!(heard.iter().all(|(peer, _)| *peer == a.id), "{heard:?}");
    let total: usize = heard.iter().map(|(_, n)| n).sum();
    assert_eq!(total, answered + 3 * 4, "heard {total} bytes of {answered} answered");
}

/// P61 3.5: a chain-tdh-lists request is exactly 41 bytes. This host sends
/// none shorter; a host that does (its own cap moved to 40) has it refused
/// before the engine sees it, and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chunk_request_is_exactly_41_bytes() {
    let a = spawn_chain(echo, |_| {});
    let b = spawn_chain(echo, |_| {});
    let loose = spawn_chain(echo, |c| c.chain.as_mut().unwrap().max_tdh_request_bytes = 40);
    connect(&a, &b).await;
    connect(&loose, &b).await;
    let r = a.handle.chain_request(b.id, ChainProtocol::TdhLists, vec![1; 40]).await;
    let own = |e: &p2p::RequestError| e.why.contains("41") && e.kind == p2p::RequestFailure::Dropped;
    assert!(matches!(&r, Err(HostError::Request(e)) if own(e)), "this host's fault: {r:?}");
    let r = loose.handle.chain_request(b.id, ChainProtocol::TdhLists, vec![2; 40]).await;
    assert!(r.is_err(), "{r:?}");
    let s = b.handle.chain_stats(loose.id).await.unwrap().unwrap_or_default();
    assert_eq!(s.requests_refused, 1, "{s:?}");
    assert!(b.asked().iter().all(|q| q.1 != ChainProtocol::TdhLists), "the engine saw no short request");
    assert_eq!(a.handle.chain_request(b.id, ChainProtocol::TdhLists, vec![3; 41]).await.unwrap(), vec![3; 41]);
}

/// Admission per protocol: a peer keeping four chain-blocks requests open
/// has the fourth refused at chain-blocks' 3, while its status and chunk
/// requests are still taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_is_per_protocol() {
    let (hb, bid, baddr, held) = spawn_holding(|_| {});
    let a = spawn_chain(echo, |c| c.chain.as_mut().unwrap().max_open_requests_per_peer = 4);
    a.handle.dial(baddr).await.unwrap();
    connected(&a.handle, bid, true).await;
    let ask = |protocol: ChainProtocol, n: u8| {
        let h = a.handle.clone();
        tokio::spawn(async move { h.chain_request(bid, protocol, body(protocol, n)).await })
    };
    let mut asks: Vec<_> = (1..=4).map(|n| ask(ChainProtocol::Blocks, n)).collect();
    asks.push(ask(ChainProtocol::Status, 5));
    asks.push(ask(ChainProtocol::TdhLists, 6));
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let s = hb.chain_stats(a.id).await.unwrap().unwrap_or_default();
        if s.requests_refused == 1 && held.lock().unwrap().len() == 5 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{s:?} {:?}", seen(&held));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let s = seen(&held);
    assert_eq!(s.iter().filter(|x| x.0 == ChainProtocol::Blocks).count(), 3, "{s:?}");
    assert!(s.contains(&(ChainProtocol::Status, 5)) && s.contains(&(ChainProtocol::TdhLists, 6)), "{s:?}");
    for t in asks {
        t.abort();
    }
}
