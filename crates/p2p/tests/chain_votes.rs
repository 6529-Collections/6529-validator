//! The vote protocol on the host (`p2p::chain::votes`, P61 3.5 and 8.3): a
//! home's session host's padded frame each slot, a dummy when it has no
//! piece; a rack's own pieces; the engine's verdict and what it forwards;
//! the per-peer limits and the forward bound; and the faults that cost a
//! sender. In-memory transport.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chain_tx::consensus::{ChainCheckpoint, ChainVote, CommitteeAggregate};
use common::*;
use p2p::chain::{encode_list, votes_protocol, ChainRole, VoteForward, VotePiece, VoteSchedule, VoteStats};
use p2p::{
    AcceptAll, ChainBudget, ChainConfig, ChainProtocol, ChainTag, ChainTopic, Event, Host, HostConfig, HostHandle,
    Identity, Keypair, Multiaddr, PeerId, Validation,
};

const TAG: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

/// A piece for `slot` and `committee`, with these counts; `head` makes its
/// vote message.
fn piece(slot: u64, committee: u16, counts: Vec<u8>, head: u8) -> Vec<u8> {
    let vote = ChainVote {
        slot,
        head: [head; 32],
        source: ChainCheckpoint { epoch: 1, root: [1; 32] },
        target: ChainCheckpoint { epoch: 2, root: [2; 32] },
        roster_root: [3; 32],
    };
    CommitteeAggregate { vote, committee, counts, signature: [7; 96] }.encode().unwrap()
}

fn committee_of(p: &[u8]) -> u16 {
    CommitteeAggregate::decode(p).unwrap().committee
}

/// A frame of `payload`: its 2-byte length first.
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut f = (payload.len() as u16).to_be_bytes().to_vec();
    f.extend_from_slice(payload);
    f
}

/// A frame of `piece` as a rack sends it: its piece length, the piece.
fn bare(piece: &[u8]) -> Vec<u8> {
    let mut p = (piece.len() as u16).to_be_bytes().to_vec();
    p.extend_from_slice(piece);
    frame(&p)
}

/// A schedule of rule version 1's values (`paddedVoteBytes` 466, as the
/// coordinator ruled on 11 November), with slots of `slot_ms` whose
/// deadline is at `deadline_ms` into them; slot 0's deadline is `lead_ms`
/// from now. One committee a slot. A block is due a quarter of the way to
/// the deadline (no host here pads its blocks).
fn schedule(slot_ms: u64, deadline_ms: u64, lead_ms: u64) -> VoteSchedule {
    VoteSchedule {
        genesis_ms: now_ms() + lead_ms - deadline_ms,
        slot_ms,
        deadline_ms,
        padded_bytes: 466,
        msgs_per_vote_message: 24,
        messages_per_committee: 4,
        forward_bound: 32,
        committees: 1,
        block_send_ms: deadline_ms / 4,
        padded_block_bytes: 16_384,
    }
}

fn silent(_: &VotePiece) -> Option<(Validation, VoteForward)> {
    None
}

/// A forwarding host whose vote window holds `buffer` pieces, with an
/// engine that answers none: every piece it gets stays held.
fn window_host(buffer: usize) -> VoteNode {
    let (mut cfg, addr) = memory_config();
    let mut chain = ChainConfig::new(TAG, fast());
    chain.vote_buffer = buffer;
    cfg.chain = Some(chain);
    cfg.kademlia = false;
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let got = Arc::new(Mutex::new(Vec::new()));
    let mut chain = events.take_chain().unwrap();
    let g = got.clone();
    tokio::spawn(async move {
        while let Some(e) = chain.recv().await {
            if let Event::VotePiece(p) = e {
                g.lock().unwrap().push((Instant::now(), p));
            }
        }
    });
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    VoteNode { handle, id, addr, got, messages: Arc::default() }
}

/// A window host of 8 and a rack it dialed, both on the relay list, with
/// slot 0's deadline a second off.
async fn window_and_dialed_rack() -> (VoteNode, VoteNode, VoteSchedule) {
    let r = window_host(8);
    let rack = spawn_votes(ChainRole::Forwarding, fast(), silent);
    r.dial(&rack).await;
    connected(&r.handle, rack.id, true).await;
    let list: Vec<Multiaddr> = [&r, &rack].iter().map(|n| n.dial_addr()).collect();
    for n in [&r, &rack] {
        n.handle.set_racks(list.clone()).await.unwrap();
    }
    until("the racks up", || async { rack.handle.is_rack(r.id).await.unwrap() }).await;
    let s = schedule(30_000, 17_000, 1_000);
    for n in [&r, &rack] {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    (r, rack, s)
}

/// Inbound peers' pieces, each its own committee from `first`, `each` a
/// peer, from `peers` raw peers.
fn inbound_fill(r: &VoteNode, peers: u16, each: u16, first: u16) -> Vec<PeerId> {
    let protocol = votes_protocol(&TAG);
    (0..peers)
        .map(|p| {
            let script =
                (0..each).map(|i| (Duration::ZERO, bare(&piece(0, first + p * each + i, vec![1; 20], 6)))).collect();
            raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), script, true).0
        })
        .collect()
}

/// What an engine does with a piece, by its committee: 1 accepts and
/// forwards it as it is, 2 rejects it, 3 ignores it, 4 says nothing, 5
/// accepts it and forwards its counts doubled as the sum, anything else
/// accepts it and forwards nothing.
fn by_committee(p: &VotePiece) -> Option<(Validation, VoteForward)> {
    match committee_of(&p.piece) {
        1 => Some((Validation::Accept, VoteForward::AsIs)),
        2 => Some((Validation::Reject, VoteForward::Nothing)),
        3 => Some((Validation::Ignore, VoteForward::Nothing)),
        4 => None,
        5 => {
            let mut a = CommitteeAggregate::decode(&p.piece).unwrap();
            a.counts.iter_mut().for_each(|c| *c *= 2);
            Some((Validation::Accept, VoteForward::Sum(vec![a.encode().unwrap()])))
        }
        _ => Some((Validation::Accept, VoteForward::Nothing)),
    }
}

type Judge = fn(&VotePiece) -> Option<(Validation, VoteForward)>;

struct VoteNode {
    handle: HostHandle,
    id: PeerId,
    addr: Multiaddr,
    /// The pieces its engine was handed, with when.
    got: Arc<Mutex<Vec<(Instant, VotePiece)>>>,
    /// The chain messages it was handed (each accepted), with when.
    messages: Arc<Mutex<Vec<(Instant, ChainTopic)>>>,
}

impl VoteNode {
    fn got(&self) -> Vec<VotePiece> {
        self.got.lock().unwrap().iter().map(|(_, p)| p.clone()).collect()
    }

    fn dial_addr(&self) -> Multiaddr {
        self.addr.clone().with_p2p(self.id).unwrap()
    }

    async fn dial(&self, other: &VoteNode) {
        self.handle.dial(other.dial_addr()).await.unwrap();
    }

    async fn stats(&self, peer: PeerId) -> VoteStats {
        self.handle.vote_stats(peer).await.unwrap().unwrap_or_default()
    }
}

/// A host carrying the chain, in `role`, on `budget`, whose engine judges
/// each piece with `judge` and accepts every chain message.
fn spawn_votes(role: ChainRole, budget: ChainBudget, judge: Judge) -> VoteNode {
    spawn_votes_on(role, budget, judge, None)
}

/// [`spawn_votes`] with an uplink of `uplink` bytes a second, if given.
fn spawn_votes_on(role: ChainRole, budget: ChainBudget, judge: Judge, uplink: Option<u64>) -> VoteNode {
    spawn_votes_with(role, budget, judge, uplink)
}

/// [`spawn_votes_on`] with an engine that keeps state between pieces.
fn spawn_votes_with(
    role: ChainRole,
    budget: ChainBudget,
    judge: impl FnMut(&VotePiece) -> Option<(Validation, VoteForward)> + Send + 'static,
    uplink: Option<u64>,
) -> VoteNode {
    let mut chain = ChainConfig::new(TAG, budget);
    chain.role = role;
    spawn_votes_config(chain, judge, |c| c.memory_uplink = uplink.map(p2p::transport::MemoryUplink::new))
}

/// A Forwarding host that pads its own pieces (`ChainConfig::pad_own_votes`,
/// D164(a)), as a home's session host over Tor does.
fn spawn_padding_forwarder(judge: Judge) -> VoteNode {
    let mut chain = ChainConfig::new(TAG, fast());
    chain.pad_own_votes = true;
    spawn_votes_config(chain, judge, |_| {})
}

/// A host carrying `chain` as given, its host's settings changed by
/// `tweak`.
fn spawn_votes_config(
    chain: ChainConfig,
    mut judge: impl FnMut(&VotePiece) -> Option<(Validation, VoteForward)> + Send + 'static,
    tweak: impl FnOnce(&mut HostConfig),
) -> VoteNode {
    let (mut cfg, addr) = memory_config();
    tweak(&mut cfg);
    cfg.chain = Some(chain);
    cfg.kademlia = false;
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let got = Arc::new(Mutex::new(Vec::new()));
    let messages = Arc::new(Mutex::new(Vec::new()));
    let mut chain = events.take_chain().unwrap();
    let (h, g, m) = (handle.clone(), got.clone(), messages.clone());
    tokio::spawn(async move {
        while let Some(e) = chain.recv().await {
            match e {
                Event::VotePiece(p) => {
                    g.lock().unwrap().push((Instant::now(), p.clone()));
                    if let Some((verdict, forward)) = judge(&p) {
                        let _ = h.vote_verdict(p.ticket, verdict, forward).await;
                    }
                }
                Event::ChainMessage(c) => {
                    m.lock().unwrap().push((Instant::now(), c.topic));
                    let _ = h.chain_verdict(c.id, Validation::Accept).await;
                }
                // A request: a list of one block, the request echoed.
                Event::ChainRequest(r) => {
                    let _ = h.chain_respond(r.responder, encode_list(std::slice::from_ref(&r.request))).await;
                }
                _ => {}
            }
        }
    });
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    VoteNode { handle, id, addr, got, messages }
}

fn fast() -> ChainBudget {
    ChainBudget::new(256 << 20)
}

/// Wait until `cond` holds, asking every 20 ms.
async fn until<F: std::future::Future<Output = bool>>(what: &str, mut cond: impl FnMut() -> F) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !cond().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Wait until `handle`'s chain-block mesh holds `peers`.
async fn block_mesh(handle: &HostHandle, peers: &[PeerId]) {
    until("the chain-block mesh", || async {
        let mesh = handle.chain_mesh_peers(ChainTopic::Block).await.unwrap();
        peers.iter().all(|p| mesh.contains(p))
    })
    .await;
}

/// A home's session host sends one padded frame a slot to each of its
/// session peers, at most 3, connected longest first, at the vote
/// deadline: its piece in a slot it has one, a dummy in the others. The
/// peers see payloads of the schedule's padded size only: a piece, or a
/// dummy they drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_host_sends_one_padded_frame_a_slot_to_each_session_peer() {
    let racks: Vec<VoteNode> = (0..4).map(|_| spawn_votes(ChainRole::Forwarding, fast(), by_committee)).collect();
    let home = spawn_votes(ChainRole::PublishOnly, fast(), by_committee);
    for r in &racks {
        home.dial(r).await;
        connected(&home.handle, r.id, true).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    // Slots of 2 s, the deadline at 1 s; slot 0's deadline 1.5 s from now.
    let s = schedule(2_000, 1_000, 1_500);
    for n in racks.iter().chain([&home]) {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    let p = piece(1, 0, vec![1; 120], 9);
    home.handle.publish_vote_piece(p.clone()).await.unwrap();
    // Slots 0, 1 and 2 pass.
    tokio::time::sleep_until((Instant::now() + Duration::from_millis(1_500 + 2 * 2_000 + 500)).into()).await;
    for r in &racks[..3] {
        let st = r.stats(home.id).await;
        assert_eq!((st.received, st.dummies), (3, 2), "{st:?}");
        let got = r.got.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1.piece, p);
        // It came at slot 1's deadline.
        let deadline = s.deadline_of(1);
        let at = got[0].1.received_ms;
        assert!(at >= deadline && at < deadline + 300, "{} ms after the deadline", at as i64 - deadline as i64);
        let sent = home.stats(r.id).await;
        assert_eq!((sent.sent, sent.sent_bytes), (3, 3 * (2 + s.padded_bytes as u64)), "{sent:?}");
    }
    assert_eq!(racks[3].stats(home.id).await, VoteStats::default(), "a fourth peer");
    // The session host takes no piece and no chain gossip.
    assert!(home.got().is_empty());
    assert!(home.messages.lock().unwrap().is_empty());
}

/// The hourly traffic line's counts (`p2p::traffic`, rc.27) name the
/// chain's streams through the host's own transport and muxer: a home's
/// session host's vote frames under "chain-votes", its block on the
/// chain's gossipsub under "chain gossipsub" (and its "chain-block" topic),
/// and a blocks request and its answer under "chain-blocks", each at both
/// ends. Nothing counts as another protocol or as unrecognised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_traffic_counts_name_the_chains_streams() {
    use p2p::traffic::{Traffic, TrafficCounts, CHAIN_GOSSIPSUB, OTHER, UNRECOGNISED};
    let (home_traffic, rack_traffic) = (Traffic::new(), Traffic::new());
    let mut chain = ChainConfig::new(TAG, fast());
    chain.role = ChainRole::Forwarding;
    let t = rack_traffic.clone();
    let rack = spawn_votes_config(chain, by_committee, move |c| c.traffic = t);
    let mut chain = ChainConfig::new(TAG, fast());
    chain.role = ChainRole::PublishOnly;
    let t = home_traffic.clone();
    let home = spawn_votes_config(chain, by_committee, move |c| c.traffic = t);
    home.dial(&rack).await;
    connected(&home.handle, rack.id, true).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // A vote frame at slot 0's deadline, 1.5 s from now, and one a slot on.
    let s = schedule(2_000, 1_000, 1_500);
    for n in [&rack, &home] {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    home.handle.publish_vote_piece(piece(0, 0, vec![1; 120], 9)).await.unwrap();
    // The home's block, 2,000 bytes, on the chain's gossipsub.
    let block = vec![0xB1; 2_000];
    home.handle.publish_chain(ChainTopic::Block, block.clone()).await.unwrap();
    until("the rack has the block", || async {
        rack.messages.lock().unwrap().iter().any(|m| m.1 == ChainTopic::Block)
    })
    .await;
    // A blocks request, answered with a list of one block, the request.
    let ask = vec![0x42; 300];
    let answer = home.handle.chain_request(rack.id, ChainProtocol::Blocks, ask.clone()).await.unwrap();
    assert_eq!(answer, encode_list(std::slice::from_ref(&ask)));
    until("a vote frame", || async { rack.stats(home.id).await.received >= 1 }).await;
    let frame = 2 + s.padded_bytes as u64;
    let (h, r) = (home_traffic.counts(), rack_traffic.counts());
    let get = |c: &TrafficCounts, l: &str| c.protocols.get(l).copied().unwrap_or_default();
    // Written at the home, read at the rack; negotiation bytes on top.
    assert!(get(&h, "chain-votes").1 >= frame && get(&r, "chain-votes").0 >= frame, "{h:?}\n{r:?}");
    assert!(get(&h, CHAIN_GOSSIPSUB).1 >= 2_000 && get(&r, CHAIN_GOSSIPSUB).0 >= 2_000, "{h:?}\n{r:?}");
    let topic = |c: &TrafficCounts| c.gossip[CHAIN_GOSSIPSUB].get("chain-block").copied().unwrap_or_default();
    assert!(topic(&h).1 >= 2_000 && topic(&r).0 >= 2_000, "{h:?}\n{r:?}");
    let asked = ask.len() as u64;
    assert!(get(&h, "chain-blocks").1 >= asked && get(&h, "chain-blocks").0 >= asked, "{h:?}");
    assert!(get(&r, "chain-blocks").0 >= asked && get(&r, "chain-blocks").1 >= asked, "{r:?}");
    for c in [&h, &r] {
        assert!(!c.protocols.contains_key(OTHER) && !c.protocols.contains_key(UNRECOGNISED), "{c:?}");
    }
}

/// A rack's own pieces go at the deadline as they are, to its chain-block
/// mesh. A forwarding host hands each piece to its engine and does as the
/// verdict says: Accept forwards the piece, or the engine's sum, to its
/// mesh but never back to the sender; Reject costs the sender; Ignore and
/// no verdict within its two slots forward nothing, and the second counts
/// as expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarding_host_does_as_the_verdict_says() {
    let (s, r, m) = (
        spawn_votes(ChainRole::Forwarding, fast(), by_committee),
        spawn_votes(ChainRole::Forwarding, fast(), by_committee),
        spawn_votes(ChainRole::Forwarding, fast(), by_committee),
    );
    s.dial(&r).await;
    m.dial(&r).await;
    block_mesh(&r.handle, &[s.id, m.id]).await;
    block_mesh(&s.handle, &[r.id]).await;
    // Slots of 3 s: the silent piece's two slots run out in 6 s.
    let sched = schedule(3_000, 1_500, 800);
    for n in [&s, &r, &m] {
        n.handle.set_vote_schedule(sched).await.unwrap();
    }
    let pieces: Vec<Vec<u8>> = (0..6).map(|c| piece(0, c, vec![1; 40], 5)).collect();
    for p in &pieces {
        s.handle.publish_vote_piece(p.clone()).await.unwrap();
    }
    until("r's verdicts", || async {
        let st = r.stats(s.id).await;
        st.accepted + st.rejected + st.ignored + st.expired == 6
    })
    .await;
    let st = r.stats(s.id).await;
    assert_eq!((st.received, st.accepted, st.rejected, st.ignored, st.expired), (6, 3, 1, 1, 1), "{st:?}");
    // m got the piece forwarded as it is, and the sum, nothing else.
    until("m's two pieces", || async { m.got().len() == 2 }).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut got: Vec<Vec<u8>> = m.got().into_iter().map(|p| p.piece).collect();
    got.sort();
    let mut sum = CommitteeAggregate::decode(&pieces[5]).unwrap();
    sum.counts.iter_mut().for_each(|c| *c *= 2);
    let mut want = vec![pieces[1].clone(), sum.encode().unwrap()];
    want.sort();
    assert_eq!(got, want);
    assert!(m.got().iter().all(|p| p.from == r.id));
    // Nothing went back to s.
    assert_eq!(s.stats(r.id).await.received, 0);
    // The reject cost s on r's chain score.
    let score = r.handle.chain_peer_score(s.id).await.unwrap().unwrap_or(0.0);
    assert!(score < 0.0, "{score}");
    let chain = r.handle.chain_stats(s.id).await.unwrap().unwrap_or_default();
    assert_eq!(chain.rejected, 1);
}

/// The per-peer limits (P61 3.2): 24 pieces from a peer for one vote
/// message a slot, and 4 distinct vote messages for one committee; past
/// them a piece is dropped, the peer's score untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_past_the_limits_is_dropped_without_score() {
    let r = spawn_votes(ChainRole::Forwarding, fast(), |_| Some((Validation::Accept, VoteForward::Nothing)));
    r.handle.set_vote_schedule(schedule(30_000, 17_000, 10_000)).await.unwrap();
    let mut script = Vec::new();
    // 30 pieces of one vote message, each its own bytes.
    for i in 0..30u8 {
        script.push((Duration::ZERO, bare(&piece(4, 7, vec![1, i + 1], 1))));
    }
    // 5 vote messages for another committee.
    for head in 10..15u8 {
        script.push((Duration::ZERO, bare(&piece(4, 8, vec![1], head))));
    }
    let protocol = votes_protocol(&TAG);
    let (raw, _) = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), script, true);
    until("the raw peer's frames", || async { r.stats(raw).await.received == 35 }).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let st = r.stats(raw).await;
    assert_eq!((st.limited, st.accepted, st.rejected), (6 + 1, 24 + 4, 0), "{st:?}");
    assert_eq!(r.got().len(), 28);
    let score = r.handle.chain_peer_score(raw).await.unwrap().unwrap_or(0.0);
    assert!(score >= 0.0, "{score}");
}

/// What costs a sender: a nonzero byte after the piece, a piece that
/// doesn't decode, a frame over the cap; a dummy costs nothing. A copy of
/// a rejected piece costs its sender again without the engine, and a copy
/// of an accepted one is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn faults_cost_the_sender_and_copies_are_judged_once() {
    let r = spawn_votes(ChainRole::Forwarding, fast(), by_committee);
    r.handle.set_vote_schedule(schedule(30_000, 17_000, 10_000)).await.unwrap();
    let ok = piece(3, 1, vec![1; 10], 2);
    let bad = piece(3, 2, vec![1; 10], 2);
    let mut padded = (ok.len() as u16).to_be_bytes().to_vec();
    padded.extend_from_slice(&ok);
    padded.resize(498, 0);
    *padded.last_mut().unwrap() = 1;
    let script = vec![
        (Duration::ZERO, frame(&[0u8; 498])),
        (Duration::ZERO, frame(&padded)),
        (Duration::ZERO, bare(&[9u8; 40])),
        (Duration::ZERO, bare(&ok)),
        (Duration::ZERO, bare(&bad)),
        (Duration::from_millis(300), bare(&ok)),
        (Duration::ZERO, bare(&bad)),
        (Duration::ZERO, vec![0x07, 0xD0]),
    ];
    let protocol = votes_protocol(&TAG);
    let (raw, _) = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), script, true);
    until("the raw peer's frames", || async { r.stats(raw).await.received == 8 }).await;
    let st = r.stats(raw).await;
    // The padding, the junk piece, the rejected piece and its copy, and
    // the frame over the cap.
    assert_eq!((st.dummies, st.rejected, st.accepted, st.duplicates), (1, 5, 1, 1), "{st:?}");
    assert_eq!(r.got().len(), 2, "the engine saw each piece once");
    let score = r.handle.chain_peer_score(raw).await.unwrap().unwrap_or(0.0);
    assert!(score < 0.0, "{score}");
}

/// The forward bound: a host keeps and forwards at most 32 pieces for one
/// vote message and committee a slot. Forty distinct pieces from two
/// peers, each accepted to go on as it is: 32 are queued for the mesh
/// peer, sent or not sent in their time, and the other 8 go nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_forward_bound_holds_32_pieces_a_slot() {
    let (r, m) = (
        spawn_votes(ChainRole::Forwarding, fast(), by_committee),
        spawn_votes(ChainRole::Forwarding, fast(), |_| Some((Validation::Accept, VoteForward::Nothing))),
    );
    m.dial(&r).await;
    block_mesh(&r.handle, &[m.id]).await;
    // Slots of 4 s: a forward waits a slot at most.
    let s = schedule(4_000, 2_000, 1_000);
    r.handle.set_vote_schedule(s).await.unwrap();
    m.handle.set_vote_schedule(s).await.unwrap();
    // Start just after a slot begins, so all forty land in one.
    let next = s.genesis_ms + (s.slot_at(now_ms()) + 1) * s.slot_ms + 100;
    tokio::time::sleep(Duration::from_millis(next - now_ms())).await;
    let protocol = votes_protocol(&TAG);
    let script = |from: u8| (0..20u8).map(|i| (Duration::ZERO, bare(&piece(1, 1, vec![from, i + 1], 3)))).collect();
    let (a, _) = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), script(1), true);
    let (b, _) = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), script(2), true);
    until("forty accepted", || async { r.stats(a).await.accepted + r.stats(b).await.accepted == 40 }).await;
    // Past a slot every forward was sent or given up.
    tokio::time::sleep(Duration::from_millis(s.slot_ms + 500)).await;
    let to_m = r.stats(m.id).await;
    assert_eq!(to_m.sent + to_m.unsent, 32, "{to_m:?}");
    // Half the peer's limit a slot, after the burst of 4, reach it.
    assert!(to_m.sent >= 4 && to_m.sent <= 4 + 12 + 1, "{to_m:?}");
    assert_eq!(m.got().len() as u64, to_m.sent);
}

/// D164(a): with k committees a slot (here 3), a home's session host sends
/// each session peer 3 padded frames every slot, its pieces and dummies for
/// the rest: the same count whether its keys are in one committee, two, or
/// none, so the count never shows which.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_host_sends_k_frames_a_slot_whichever_committees_its_keys_are_in() {
    let rack = spawn_votes(ChainRole::Forwarding, fast(), by_committee);
    let home = spawn_votes(ChainRole::PublishOnly, fast(), by_committee);
    home.dial(&rack).await;
    connected(&home.handle, rack.id, true).await;
    let s = VoteSchedule { committees: 3, ..schedule(2_000, 1_000, 1_500) };
    for n in [&rack, &home] {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    // Slot 0: none; slot 1: one committee; slot 2: two.
    home.handle.publish_vote_piece(piece(1, 0, vec![1; 50], 9)).await.unwrap();
    home.handle.publish_vote_piece(piece(2, 0, vec![1; 50], 9)).await.unwrap();
    home.handle.publish_vote_piece(piece(2, 6, vec![1; 50], 9)).await.unwrap();
    let mut seen = Vec::new();
    for slot in 0..3u64 {
        let after = s.deadline_of(slot) + 700;
        tokio::time::sleep(Duration::from_millis(after.saturating_sub(now_ms()))).await;
        let st = rack.stats(home.id).await;
        seen.push((st.received, st.dummies));
    }
    assert_eq!(seen, [(3, 3), (6, 5), (9, 6)], "frames and dummies after each slot");
    assert_eq!(rack.got().len(), 3);
    let sent = home.stats(rack.id).await;
    assert_eq!((sent.sent, sent.sent_bytes), (9, 9 * (2 + s.padded_bytes as u64)));
}

/// What an engine does under the coordinator's ruling on the P53 review's
/// Medium 3, for the attack trace below: it keeps a 16-bit running sum for
/// the vote message and committee; a piece that brings no signer the sum
/// lacks is accepted and goes nowhere; one that does is added, and the sum
/// goes on as 8-bit pieces, more than one only past 255. (The signatures
/// here are stand-ins: a real engine sums the pieces it kept, in groups.)
fn ruled_engine() -> impl FnMut(&VotePiece) -> Option<(Validation, VoteForward)> + Send + 'static {
    let mut sum: Vec<u16> = Vec::new();
    move |p| {
        let a = CommitteeAggregate::decode(&p.piece).unwrap();
        sum.resize(sum.len().max(a.counts.len()), 0);
        let brings = a.counts.iter().zip(&sum).any(|(c, s)| *c > 0 && *s == 0);
        if !brings {
            return Some((Validation::Accept, VoteForward::Nothing));
        }
        for (s, c) in sum.iter_mut().zip(&a.counts) {
            *s = s.saturating_add(u16::from(*c));
        }
        let parts = sum.iter().map(|c| c.div_ceil(255)).max().unwrap_or(1).max(1);
        let pieces = (0..parts)
            .map(|j| {
                let counts = sum.iter().map(|c| (c.saturating_sub(255 * j)).min(255) as u8).collect();
                CommitteeAggregate { vote: a.vote, committee: a.committee, counts, signature: [8; 96] }
                    .encode()
                    .unwrap()
            })
            .collect();
        Some((Validation::Accept, VoteForward::Sum(pieces)))
    }
}

/// The rule before the ruling, for the must-fail: an 8-bit running sum
/// that adds a piece when no count would pass 255, and otherwise forwards
/// the piece as it came.
fn old_engine() -> impl FnMut(&VotePiece) -> Option<(Validation, VoteForward)> + Send + 'static {
    let mut sum: Vec<u8> = Vec::new();
    move |p| {
        let a = CommitteeAggregate::decode(&p.piece).unwrap();
        sum.resize(sum.len().max(a.counts.len()), 0);
        if a.counts.iter().zip(&sum).any(|(c, s)| u16::from(*c) + u16::from(*s) > 255) {
            return Some((Validation::Accept, VoteForward::AsIs));
        }
        for (s, c) in sum.iter_mut().zip(&a.counts) {
            *s += *c;
        }
        let piece =
            CommitteeAggregate { vote: a.vote, committee: a.committee, counts: sum.clone(), signature: [8; 96] };
        Some((Validation::Accept, VoteForward::Sum(vec![piece.encode().unwrap()])))
    }
}

/// The P53 review's attack trace (Medium 3, draft A) through a forwarding
/// host and its mesh peer, with the engine `engine`: an honest piece of
/// members 0 and 1; the attacker's copy of it scaled by 254, which takes
/// member 0 to 255 in an 8-bit sum; 31 more scaled copies from two
/// attacker peers; then 20 honest pieces, each of member 0 and one new
/// member. The members whose positive count reached the mesh peer.
async fn attack_trace(
    engine: impl FnMut(&VotePiece) -> Option<(Validation, VoteForward)> + Send + 'static,
) -> Vec<usize> {
    let r = spawn_votes_with(ChainRole::Forwarding, fast(), engine, None);
    let m = spawn_votes(ChainRole::Forwarding, fast(), |_| Some((Validation::Accept, VoteForward::Nothing)));
    m.dial(&r).await;
    block_mesh(&r.handle, &[m.id]).await;
    // Slots of 6 s: the trace runs in one, and a sum waits a turn at most
    // 6 / 12 s.
    let s = schedule(6_000, 3_000, 1_000);
    r.handle.set_vote_schedule(s).await.unwrap();
    m.handle.set_vote_schedule(s).await.unwrap();
    let next = s.genesis_ms + (s.slot_at(now_ms()) + 1) * s.slot_ms + 100;
    tokio::time::sleep(Duration::from_millis(next - now_ms())).await;
    let slot = s.slot_at(now_ms());
    let members = 30;
    let counts = |pairs: &[(usize, u8)]| {
        let mut c = vec![0u8; members];
        for (i, n) in pairs {
            c[*i] = *n;
        }
        c
    };
    let honest_first = counts(&[(0, 1), (1, 1)]);
    let protocol = votes_protocol(&TAG);
    let ms = Duration::from_millis;
    let one = vec![(Duration::ZERO, bare(&piece(slot, 1, honest_first.clone(), 7)))];
    let (_h1, _) = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), one, true);
    // The attacker: the copy scaled by 254, then 31 more scales, from two
    // peers (each within its 24 a vote message).
    let scaled = |m: u8| bare(&piece(slot, 1, honest_first.iter().map(|c| c * m).collect(), 7));
    let mut a1 = vec![(ms(300), scaled(254))];
    a1.extend((2..=16u8).map(|m| (Duration::ZERO, scaled(m))));
    let a2: Vec<_> = (17..=32u8).map(|m| (if m == 17 { ms(400) } else { Duration::ZERO }, scaled(m))).collect();
    let _ = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), a1, true);
    let _ = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), a2, true);
    // The honest pieces after it: member 0 and one new member each.
    let honest: Vec<_> = (2..22usize)
        .map(|i| (if i == 2 { ms(900) } else { Duration::ZERO }, bare(&piece(slot, 1, counts(&[(0, 1), (i, 1)]), 7))))
        .collect();
    let _ = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), honest, true);
    until("the trace's 53 pieces judged", || async { r.got().len() == 53 }).await;
    // Every turn of a slot has passed.
    tokio::time::sleep(Duration::from_millis(s.slot_ms)).await;
    let mut reached = vec![false; members];
    for p in m.got() {
        for (i, c) in CommitteeAggregate::decode(&p.piece).unwrap().counts.iter().enumerate() {
            reached[i] |= *c > 0;
        }
    }
    reached.iter().enumerate().filter(|(_, r)| **r).map(|(i, _)| i).collect()
}

/// Medium 3 fixed: under the ruling every honest signer of the trace
/// reaches the next peer, members 0 to 21, though the attacker's scaled
/// copies came first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scaled_copies_keep_no_honest_signer_out() {
    assert_eq!(attack_trace(ruled_engine()).await, (0..22).collect::<Vec<_>>());
}

/// The must-fail: under the rule before it, the attacker's copies fill the
/// forward bound's 32 places and the honest pieces after them, members 2 to
/// 21, never reach the next peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_the_old_rule_scaled_copies_keep_honest_signers_out() {
    assert_eq!(attack_trace(old_engine()).await, vec![0, 1]);
}

/// P53 8.7 and the P53 review's round 4: racks are each other's direct
/// peers on chain-block, never in each other's mesh, so a vote goes to
/// every connected rack as well as to the mesh. Six racks only: a rack's
/// own piece, and a piece a stranger hands another rack, reach the other
/// five. (Must-fail, by mutation: targets from the mesh alone, and no rack
/// gets either.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vote_reaches_every_rack_among_racks() {
    let racks: Vec<VoteNode> = (0..6).map(|_| spawn_votes(ChainRole::Forwarding, fast(), by_committee)).collect();
    let list: Vec<Multiaddr> = racks.iter().map(VoteNode::dial_addr).collect();
    for r in &racks {
        r.handle.set_racks(list.clone()).await.unwrap();
    }
    for a in &racks {
        for b in racks.iter().filter(|b| b.id != a.id) {
            until("the racks up", || async { a.handle.is_rack(b.id).await.unwrap() }).await;
        }
        let mesh = a.handle.chain_mesh_peers(ChainTopic::Block).await.unwrap();
        assert!(mesh.iter().all(|p| racks.iter().all(|r| r.id != *p)), "a rack in a rack's mesh: {mesh:?}");
    }
    let s = schedule(30_000, 17_000, 1_000);
    for r in &racks {
        r.handle.set_vote_schedule(s).await.unwrap();
    }
    // Rack 0's own piece (committee 0: the others take it and forward
    // nothing).
    racks[0].handle.publish_vote_piece(piece(0, 0, vec![1; 20], 3)).await.unwrap();
    let has = |r: &VoteNode, c: u16| r.got().iter().any(|p| committee_of(&p.piece) == c);
    until("rack 0's piece at the other five", || async { racks[1..].iter().all(|r| has(r, 0)) }).await;
    assert!(racks[1..].iter().all(|r| r
        .got()
        .iter()
        .filter(|p| committee_of(&p.piece) == 0)
        .all(|p| p.from == racks[0].id)));
    // A stranger's piece at rack 2 (committee 1: forwarded as it is).
    let protocol = votes_protocol(&TAG);
    let script = vec![(Duration::ZERO, bare(&piece(0, 1, vec![1; 20], 3)))];
    let _ = raw_gossip_listener(racks[2].dial_addr(), racks[2].id, protocol.as_ref(), script, true);
    let others: Vec<&VoteNode> = racks.iter().enumerate().filter(|(i, _)| *i != 2).map(|(_, r)| r).collect();
    until("the stranger's piece at the other five", || async { others.iter().all(|r| has(r, 1)) }).await;
}

/// The overdraft at the session host's least, 1,250 B/s (P53 8.7 and
/// PLAN 404's lever 2): a home's session host, on a 1 Mbit/s uplink, sends
/// a full own list to its session peers just before the vote deadline; at
/// the deadline its votes, one in each of 3 committees, still reach all 3
/// peers within 0.25 s. Without the overdraft they would wait for the list
/// at a peer's share: about 52 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_vote_behind_a_full_list_reaches_3_peers_within_a_quarter_second() {
    let racks: Vec<VoteNode> = (0..3).map(|_| spawn_votes(ChainRole::Forwarding, fast(), by_committee)).collect();
    let budget = ChainBudget::home_session();
    budget.set_ceiling(Some(0));
    let home = spawn_votes_on(ChainRole::PublishOnly, budget, by_committee, Some(125_000));
    for r in &racks {
        home.dial(r).await;
        connected(&home.handle, r.id, true).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let s = VoteSchedule { committees: 3, ..schedule(30_000, 17_000, 2_000) };
    for n in racks.iter().chain([&home]) {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    for c in [0, 1, 2] {
        home.handle.publish_vote_piece(piece(0, c, vec![1; 200], 4)).await.unwrap();
    }
    let deadline = s.deadline_of(0);
    tokio::time::sleep(Duration::from_millis(deadline - 100 - now_ms())).await;
    let list = p2p::chain::encode_list(&[vec![0x40u8; 16_000]]);
    home.handle.publish_chain(ChainTopic::Tx, list).await.unwrap();
    until("the votes at 3 racks", || async { racks.iter().all(|r| r.got().len() == 3) }).await;
    for r in &racks {
        for got in r.got() {
            let late = got.received_ms as i64 - deadline as i64;
            assert!((0..250).contains(&late), "{late} ms after the deadline");
        }
        assert_eq!(home.stats(r.id).await.overdrafts, 3);
    }
    // The list went to one rack at once; the other copies wait their turn.
    let lists: usize = racks.iter().map(|r| r.messages.lock().unwrap().len()).sum();
    assert!(lists <= 1, "{lists}");
}

/// The overdraft at the onion host's least, 2,500 B/s: a home's onion host
/// forwards a 16 KB block to its mesh, then pieces for 16 slots come, the
/// current one last. The current slot's piece reaches each mesh peer
/// within 0.5 s by the overdraft (it would wait about 6.6 s for the block
/// at the budget's rate, 26 s at the peer's share); the other 15 take no
/// overdraft and wait behind the block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarded_vote_behind_a_block_reaches_its_peers_within_half_a_second() {
    let budget = ChainBudget::home_onion();
    budget.set_ceiling(Some(0));
    let onion = spawn_votes(ChainRole::Forwarding, budget, by_committee);
    let (feeder, sink) = (
        spawn_votes(ChainRole::Forwarding, fast(), by_committee),
        spawn_votes(ChainRole::Forwarding, fast(), by_committee),
    );
    feeder.dial(&onion).await;
    sink.dial(&onion).await;
    block_mesh(&onion.handle, &[feeder.id, sink.id]).await;
    // The current slot is 20, 1 s in.
    let mut s = schedule(30_000, 17_000, 16_000);
    s.genesis_ms -= 20 * 30_000;
    for n in [&onion, &feeder, &sink] {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    feeder.handle.publish_chain(ChainTopic::Block, vec![0xB1; 16_384]).await.unwrap();
    until("the block at the sink", || async { !sink.messages.lock().unwrap().is_empty() }).await;
    let script: Vec<(Duration, Vec<u8>)> =
        (5..=20u64).map(|slot| (Duration::ZERO, bare(&piece(slot, 1, vec![1; 100], 6)))).collect();
    let protocol = votes_protocol(&TAG);
    let (raw, _) = raw_gossip_listener(onion.dial_addr(), onion.id, protocol.as_ref(), script, true);
    until("16 pieces accepted", || async { onion.stats(raw).await.accepted == 16 }).await;
    until("the current piece at the sink", || async { !sink.got().is_empty() }).await;
    let slot_of = |p: &VotePiece| CommitteeAggregate::decode(&p.piece).unwrap().vote.slot;
    let came = onion.got.lock().unwrap().iter().find(|(_, p)| slot_of(p) == 20).unwrap().0;
    let (at, first) = sink.got.lock().unwrap()[0].clone();
    let took = at.duration_since(came);
    assert!(took < Duration::from_millis(500), "{took:?} from the onion host's receipt");
    assert_eq!(slot_of(&first), 20);
    tokio::time::sleep(Duration::from_secs(2)).await;
    for peer in [sink.id, feeder.id] {
        let st = onion.stats(peer).await;
        assert_eq!(st.overdrafts, 1, "{st:?}");
    }
    assert_eq!(sink.got().len(), 1, "the earlier slots' pieces wait behind the block");
}

/// The review of draft B, M1 (P53 8.8, D164(a)): in a slot with no block
/// the voter signs at the vote deadline itself, so its piece comes just
/// after it. A late piece takes a dummy's place at the next deadline, so a
/// home holding a key in the slot's committee and a home without one send
/// the same frames, of the same sizes, across 3 slots. (Must-fail, by
/// mutation: a late piece sent at once is a fourth frame.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_piece_takes_a_dummys_place() {
    let (voting, quiet) = (
        spawn_votes(ChainRole::PublishOnly, fast(), by_committee),
        spawn_votes(ChainRole::PublishOnly, fast(), by_committee),
    );
    let (r1, r2) = (
        spawn_votes(ChainRole::Forwarding, fast(), by_committee),
        spawn_votes(ChainRole::Forwarding, fast(), by_committee),
    );
    voting.dial(&r1).await;
    quiet.dial(&r2).await;
    connected(&voting.handle, r1.id, true).await;
    connected(&quiet.handle, r2.id, true).await;
    let s = schedule(2_000, 1_000, 1_500);
    for n in [&voting, &quiet, &r1, &r2] {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    // The two homes' frames and bytes sent by the end of each slot.
    let mut snapshots = Vec::new();
    for slot in 0..3u64 {
        if slot == 1 {
            // Slot 1's piece, 10 ms after slot 1's deadline.
            let late = s.deadline_of(1) + 10;
            tokio::time::sleep(Duration::from_millis(late.saturating_sub(now_ms()))).await;
            voting.handle.publish_vote_piece(piece(1, 0, vec![1; 60], 2)).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis((s.deadline_of(slot) + 700).saturating_sub(now_ms()))).await;
        let (a, b) = (voting.stats(r1.id).await, quiet.stats(r2.id).await);
        snapshots.push(((a.sent, a.sent_bytes), (b.sent, b.sent_bytes)));
    }
    let frame = 2 + s.padded_bytes as u64;
    let k_a_slot: Vec<_> = (1..=3u64).map(|n| ((n, n * frame), (n, n * frame))).collect();
    assert_eq!(snapshots, k_a_slot, "each home's frames and bytes by the end of slots 0, 1 and 2");
    // The piece went in slot 2's frame, in a dummy's place.
    let (x, y) = (r1.stats(voting.id).await, r2.stats(quiet.id).await);
    assert_eq!((x.received, x.dummies, y.received, y.dummies), (3, 2, 3, 3));
    let got = r1.got();
    assert_eq!(got.len(), 1);
    // In slot 2's frame, or in slot 1's if it beat that deadline's turn by
    // the host's clock: k frames either way.
    assert!(got[0].received_ms >= s.deadline_of(1), "sent before its deadline");
}

/// The cap on a slot's set (the review of draft C): with k = 1, a late
/// piece for slot 1 and a timely one for slot 2 go in two frames, slot 2's
/// own piece in slot 2's frame and the late one in slot 3's: never two
/// frames in one slot. (Must-fail, by mutation: the cap taken out, slot 2
/// sends two.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slots_set_holds_k_frames_and_a_late_piece_waits_its_turn() {
    let home = spawn_votes(ChainRole::PublishOnly, fast(), by_committee);
    let rack = spawn_votes(ChainRole::Forwarding, fast(), by_committee);
    home.dial(&rack).await;
    connected(&home.handle, rack.id, true).await;
    let s = schedule(2_000, 1_000, 1_500);
    for n in [&home, &rack] {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    let (late, timely) = (piece(1, 0, vec![1; 30], 5), piece(2, 0, vec![1; 40], 6));
    tokio::time::sleep(Duration::from_millis((s.deadline_of(1) + 300).saturating_sub(now_ms()))).await;
    home.handle.publish_vote_piece(late.clone()).await.unwrap();
    home.handle.publish_vote_piece(timely.clone()).await.unwrap();
    let mut frames = Vec::new();
    for slot in 1..=3u64 {
        tokio::time::sleep(Duration::from_millis((s.deadline_of(slot) + 700).saturating_sub(now_ms()))).await;
        frames.push(home.stats(rack.id).await.sent);
    }
    // One frame a slot: slots 0 (before the late piece), 1, 2 and 3.
    assert_eq!(frames, [2, 3, 4], "frames sent by the end of slots 1, 2 and 3");
    let got = rack.got();
    assert_eq!(got.len(), 2);
    let slot_of = |ms: u64| s.slot_at(ms);
    assert_eq!((got[0].piece.clone(), slot_of(got[0].received_ms)), (timely, 2));
    assert_eq!((got[1].piece.clone(), slot_of(got[1].received_ms)), (late, 3));
}

/// The review of draft C's timing tell: a late piece in a dummy's place
/// leaves when the dummy would. Two homes at the session host's least
/// (1,250 B/s) on 1 Mbit/s uplinks, each sending a full own list just
/// before slot 1's deadline, so their budgets owe; one has a late piece
/// for slot 0, the other none. Slot 1's frame, the late piece and the
/// dummy alike, takes the overdraft and reaches its rack within 0.25 s.
/// (Must-fail, by mutation: the late piece keeps its own slot and waits
/// for its peer's share, about 52 s.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_piece_leaves_when_a_dummy_would() {
    let at_least = || {
        let b = ChainBudget::home_session();
        b.set_ceiling(Some(0));
        b
    };
    let (voting, quiet) = (
        spawn_votes_on(ChainRole::PublishOnly, at_least(), by_committee, Some(125_000)),
        spawn_votes_on(ChainRole::PublishOnly, at_least(), by_committee, Some(125_000)),
    );
    let (r1, r2) = (
        spawn_votes(ChainRole::Forwarding, fast(), by_committee),
        spawn_votes(ChainRole::Forwarding, fast(), by_committee),
    );
    voting.dial(&r1).await;
    quiet.dial(&r2).await;
    connected(&voting.handle, r1.id, true).await;
    connected(&quiet.handle, r2.id, true).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let s = schedule(6_000, 3_000, 2_000);
    for n in [&voting, &quiet, &r1, &r2] {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    // Slot 0's piece, after slot 0's deadline: it waits for slot 1's.
    tokio::time::sleep(Duration::from_millis((s.deadline_of(0) + 300).saturating_sub(now_ms()))).await;
    voting.handle.publish_vote_piece(piece(0, 0, vec![1; 60], 2)).await.unwrap();
    // Full own lists just before slot 1's deadline: the budgets owe.
    let deadline = s.deadline_of(1);
    tokio::time::sleep(Duration::from_millis((deadline - 100).saturating_sub(now_ms()))).await;
    for h in [&voting, &quiet] {
        h.handle.publish_chain(ChainTopic::Tx, p2p::chain::encode_list(&[vec![0x40u8; 16_000]])).await.unwrap();
    }
    // Slot 1's frames at their racks: the dummy (the quiet home's second
    // frame, slot 0's dummy the first), then the late piece as its rack's
    // engine got it. Each waited for on its own event; a frame counts as
    // received before its piece reaches the engine.
    until("the quiet home's slot 1 dummy at its rack", || async { r2.stats(quiet.id).await.received >= 2 }).await;
    let dummy_at = now_ms();
    until("the late piece at its rack's engine", || async { !r1.got().is_empty() }).await;
    let piece_at = r1.got()[0].received_ms;
    assert!(
        (deadline..deadline + 250).contains(&piece_at),
        "the late piece {} ms after the deadline",
        piece_at as i64 - deadline as i64
    );
    assert!(dummy_at < deadline + 250 + 100, "the dummy {} ms after the deadline", dummy_at as i64 - deadline as i64);
    let (a, b) = (voting.stats(r1.id).await, quiet.stats(r2.id).await);
    assert_eq!((a.sent, a.overdrafts), (b.sent, b.overdrafts), "{a:?} / {b:?}");
}

/// The verdict's window, two slots (P53 8.8: a piece whose head or target
/// is unknown "is tried again when a block arrives", and the engine holds
/// it for 2 slots): a piece the engine accepts 1.5 slots after it came is
/// still forwarded, to the racks and the mesh peers; one it answers 2.5
/// slots after is too late and goes nowhere. (Must-fail, by mutation: the
/// window back at 2 s, and the first goes nowhere either.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_piece_accepted_within_two_slots_is_still_forwarded() {
    let (r, rack, m) = (
        spawn_votes(ChainRole::Forwarding, fast(), silent),
        spawn_votes(ChainRole::Forwarding, fast(), silent),
        spawn_votes(ChainRole::Forwarding, fast(), silent),
    );
    let list: Vec<Multiaddr> = [&r, &rack].iter().map(|n| n.dial_addr()).collect();
    for n in [&r, &rack] {
        n.handle.set_racks(list.clone()).await.unwrap();
    }
    until("the racks up", || async { r.handle.is_rack(rack.id).await.unwrap() }).await;
    m.dial(&r).await;
    block_mesh(&r.handle, &[m.id]).await;
    // Slots of 2 s: the window is 4 s.
    let s = schedule(2_000, 1_000, 1_000);
    for n in [&r, &rack, &m] {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    let (held, late) = (piece(0, 1, vec![1; 30], 8), piece(0, 2, vec![1; 30], 8));
    let script = vec![(Duration::ZERO, bare(&held)), (Duration::ZERO, bare(&late))];
    let protocol = votes_protocol(&TAG);
    let _ = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), script, true);
    until("both pieces at r's engine", || async { r.got().len() == 2 }).await;
    let got = r.got();
    let ticket_of = |p: &[u8]| got.iter().find(|g| g.piece == p).unwrap().ticket;
    let came = r.got.lock().unwrap()[0].0;
    // 1.5 slots on: accepted, and forwarded.
    tokio::time::sleep_until((came + Duration::from_millis(3 * s.slot_ms / 2)).into()).await;
    assert!(r.handle.vote_verdict(ticket_of(&held), Validation::Accept, VoteForward::AsIs).await.unwrap());
    until("the held piece at the rack and the mesh peer", || async {
        rack.got().iter().any(|p| p.piece == held) && m.got().iter().any(|p| p.piece == held)
    })
    .await;
    // 2.5 slots on: too late, and nothing goes.
    tokio::time::sleep_until((came + Duration::from_millis(5 * s.slot_ms / 2)).into()).await;
    assert!(!r.handle.vote_verdict(ticket_of(&late), Validation::Accept, VoteForward::AsIs).await.unwrap());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(rack.got().iter().chain(m.got().iter()).all(|p| p.piece != late), "the late piece went on");
    assert_eq!(r.stats(rack.id).await.received, 0);
    let st = r.stats(r.got()[0].from).await;
    assert_eq!((st.accepted, st.expired), (1, 1), "{st:?}");
}

/// The window's room, full of pieces the engine holds: a piece from a
/// peer holding fewer takes the place of the oldest of the peer holding
/// most, which counts as dropped, so a few identities can't keep the
/// others' pieces out for the two slots. (Must-fail, by mutation: no room
/// made, and the second peer's piece is dropped.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_window_gives_way_to_a_peer_holding_fewer() {
    let r = window_host(8);
    r.handle.set_vote_schedule(schedule(30_000, 17_000, 10_000)).await.unwrap();
    let protocol = votes_protocol(&TAG);
    // One peer fills the 8 places with pieces the engine holds.
    let script: Vec<_> = (0..8u8).map(|i| (Duration::ZERO, bare(&piece(1, i.into(), vec![1; 20], 4)))).collect();
    let (filler, _) = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), script, true);
    until("the 8 at the engine", || async { r.got().len() == 8 }).await;
    // Another peer's piece takes the oldest's place.
    let script = vec![(Duration::ZERO, bare(&piece(1, 20, vec![1; 20], 4)))];
    let (other, _) = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), script, true);
    until("the other's piece at the engine", || async { r.got().iter().any(|p| p.from == other) }).await;
    let (f, o) = (r.stats(filler).await, r.stats(other).await);
    assert_eq!((f.dropped, o.dropped), (1, 0), "{f:?} / {o:?}");
    // The filler's oldest is no longer held: its verdict is too late.
    let oldest = r.got().iter().find(|p| p.from == filler).unwrap().ticket;
    assert!(!r.handle.vote_verdict(oldest, Validation::Accept, VoteForward::Nothing).await.unwrap());
}

/// The window keeps the pieces of a peer this host dialed (draft D's Low
/// on draft E): a rack it dialed fills it with its own pieces, which the
/// engine holds, and an inbound peer's piece then finds no room, as no
/// inbound peer holds any to give up. (Must-fail, by mutation: the give-way
/// blind to who dialed whom, and the rack's oldest piece goes.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_window_keeps_a_dialed_peers_pieces() {
    let (r, rack, _) = window_and_dialed_rack().await;
    for c in 0..8u16 {
        rack.handle.publish_vote_piece(piece(0, c, vec![1; 20], 6)).await.unwrap();
    }
    until("the rack's 8 at r's engine", || async { r.got().len() == 8 }).await;
    assert!(r.got().iter().all(|p| p.from == rack.id && p.outbound));
    let protocol = votes_protocol(&TAG);
    let script = vec![(Duration::ZERO, bare(&piece(0, 20, vec![1; 20], 6)))];
    let (stranger, _) = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), script, true);
    until("the stranger's frame", || async { r.stats(stranger).await.received == 1 }).await;
    let (k, x) = (r.stats(rack.id).await, r.stats(stranger).await);
    assert_eq!((k.dropped, x.dropped), (0, 1), "{k:?} / {x:?}");
    assert_eq!(r.got().len(), 8);
}

/// The dialed half of the give-way (H6's L1 on draft F): with the window
/// full, a rack this host dialed holding 2 pieces and 3 inbound peers 2
/// each, the rack's third piece takes the oldest place of an inbound peer,
/// which holds no more than it does. (Must-fail, by mutation: the dialed
/// peer treated as inbound, and its piece finds no room.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dialed_peers_piece_takes_an_inbound_place() {
    let (r, rack, s) = window_and_dialed_rack().await;
    for c in 0..2u16 {
        rack.handle.publish_vote_piece(piece(0, c, vec![1; 20], 6)).await.unwrap();
    }
    until("the rack's 2 at r's engine", || async { r.got().len() == 2 }).await;
    let strangers = inbound_fill(&r, 3, 2, 10);
    until("the window full", || async { r.got().len() == 8 }).await;
    // Past slot 0's deadline a rack's own piece goes at once.
    tokio::time::sleep(Duration::from_millis((s.deadline_of(0) + 100).saturating_sub(now_ms()))).await;
    rack.handle.publish_vote_piece(piece(0, 2, vec![1; 20], 6)).await.unwrap();
    until("the rack's third at r's engine", || async { r.got().len() == 9 }).await;
    assert_eq!(r.stats(rack.id).await.dropped, 0);
    let mut dropped = 0;
    for x in &strangers {
        dropped += r.stats(*x).await.dropped;
    }
    assert_eq!(dropped, 1, "one inbound piece gave way");
}

/// The floor (H6's L2 on draft F): dialed peers take inbound places only
/// while inbound pieces fill more than a quarter of the window, as dialed
/// need not mean chosen on a rack running Kademlia. With a window of 8, a
/// dialed rack holding 6 and inbound peers 2, the rack's seventh piece
/// finds no room. (Must-fail, by mutation: no floor, and an inbound piece
/// gives way.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbound_pieces_keep_a_quarter_of_the_window() {
    let (r, rack, s) = window_and_dialed_rack().await;
    for c in 0..6u16 {
        rack.handle.publish_vote_piece(piece(0, c, vec![1; 20], 6)).await.unwrap();
    }
    until("the rack's 6 at r's engine", || async { r.got().len() == 6 }).await;
    let strangers = inbound_fill(&r, 2, 1, 10);
    until("the window full", || async { r.got().len() == 8 }).await;
    tokio::time::sleep(Duration::from_millis((s.deadline_of(0) + 100).saturating_sub(now_ms()))).await;
    rack.handle.publish_vote_piece(piece(0, 6, vec![1; 20], 6)).await.unwrap();
    until("the rack's seventh at r", || async { r.stats(rack.id).await.received == 7 }).await;
    assert_eq!(r.stats(rack.id).await.dropped, 1, "the seventh found no room");
    for x in &strangers {
        assert_eq!(r.stats(*x).await.dropped, 0);
    }
    assert_eq!(r.got().len(), 8);
}

/// A validator behind its sentry, as the sentry setup has it: in
/// sentry-only mode, each listing the other in `[p2p] direct_peers`; and a
/// third host in the sentry's chain-block mesh, which the validator can't
/// connect to. Gossipsub never grafts a direct peer, so the validator's
/// chain-block mesh stays empty however few peers the sentry has (no busy
/// sentry needed, as `direct_peers.rs` needs on the votes topic). Each has
/// the other's chain-block subscription (a block each way) before the
/// schedule `s` is set.
struct BehindSentry {
    validator: VoteNode,
    sentry: VoteNode,
    third: VoteNode,
}

async fn behind_sentry(s: VoteSchedule) -> BehindSentry {
    let key = Keypair::generate_ed25519();
    let validator_id = key.public().to_peer_id();
    let sentry =
        spawn_votes_config(ChainConfig::new(TAG, fast()), by_committee, |c| c.direct_peers = vec![validator_id]);
    let (sentry_id, sentry_addr) = (sentry.id, sentry.dial_addr());
    let validator = spawn_votes_config(ChainConfig::new(TAG, fast()), by_committee, |c| {
        c.identity = Identity::Stable(Box::new(key));
        *c = c.clone().with_sentries(vec![sentry_addr]);
        c.direct_peers = vec![sentry_id];
    });
    let third = spawn_votes(ChainRole::Forwarding, fast(), by_committee);
    third.dial(&sentry).await;
    block_mesh(&sentry.handle, &[third.id]).await;
    block_mesh(&third.handle, &[sentry.id]).await;
    connected(&validator.handle, sentry.id, true).await;
    for (from, to) in [(&validator, &sentry), (&sentry, &validator)] {
        let mut tag = 0u8;
        until("a block each way", || {
            tag = tag.wrapping_add(1);
            async move {
                let _ = from.handle.publish_chain(ChainTopic::Block, vec![tag; 64]).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                to.messages.lock().unwrap().iter().any(|(_, t)| *t == ChainTopic::Block)
            }
        })
        .await;
    }
    assert!(validator.handle.chain_mesh_peers(ChainTopic::Block).await.unwrap().is_empty());
    assert!(!sentry.handle.chain_mesh_peers(ChainTopic::Block).await.unwrap().contains(&validator.id));
    assert_eq!(validator.handle.connected_peers().await.unwrap(), vec![sentry.id]);
    for n in [&validator, &sentry, &third] {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    BehindSentry { validator, sentry, third }
}

/// The validator's own piece reaches the sentry, which forwards it into its
/// mesh, to the third host; the third host's piece comes back through the
/// sentry to the validator; and neither goes back to its sender. In rc.16 a
/// host sent pieces to its chain-block mesh and its racks only, so a
/// validator behind sentries sent none and got none (the test chain, 13
/// November: such a validator's votes were only in blocks it made itself).
/// (Must-fail on draft G, and by mutation: no direct-peer target; a
/// forward back to its sender.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_behind_its_sentry_sends_and_gets_votes() {
    let BehindSentry { validator: v, sentry: s, third: t } = behind_sentry(schedule(30_000, 17_000, 1_000)).await;
    // Committee 1: each engine accepts the piece and forwards it as it is.
    let (mine, theirs) = (piece(0, 1, vec![1; 20], 3), piece(0, 1, vec![2; 20], 4));
    v.handle.publish_vote_piece(mine.clone()).await.unwrap();
    t.handle.publish_vote_piece(theirs.clone()).await.unwrap();
    let has = |n: &VoteNode, p: &[u8]| n.got().iter().any(|g| g.piece == p);
    until("the validator's piece at the third host", || async { has(&t, &mine) }).await;
    until("the third host's piece at the validator", || async { has(&v, &theirs) }).await;
    assert!(t.got().iter().chain(v.got().iter()).all(|g| g.from == s.id));
    // Each got the other's piece and nothing back of its own.
    tokio::time::sleep(Duration::from_millis(500)).await;
    for (n, own) in [(&v, &mine), (&t, &theirs)] {
        let st = n.stats(s.id).await;
        assert_eq!((st.received, st.duplicates), (1, 0), "{st:?}");
        assert!(n.got().iter().all(|g| g.piece != *own));
    }
}

/// The limits hold for a direct peer as for a mesh peer (the forward bound,
/// then the peer's turns): forty distinct pieces of one vote message and
/// committee from two peers, each accepted to go on as it is, and the
/// sentry queues 32 for its validator, sent or not sent in their time; the
/// other 8 go nowhere. (Must-fail, by mutation: no direct-peer target, and
/// none is queued.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_forward_bound_holds_for_a_direct_peer() {
    // Slots of 4 s: a forward waits a slot at most.
    let s = schedule(4_000, 2_000, 1_000);
    let BehindSentry { validator: v, sentry, .. } = behind_sentry(s).await;
    // Start just after a slot begins, so all forty land in one.
    let next = s.genesis_ms + (s.slot_at(now_ms()) + 1) * s.slot_ms + 100;
    tokio::time::sleep(Duration::from_millis(next - now_ms())).await;
    let protocol = votes_protocol(&TAG);
    let script = |from: u8| (0..20u8).map(|i| (Duration::ZERO, bare(&piece(1, 1, vec![from, i + 1], 3)))).collect();
    let (a, _) = raw_gossip_listener(sentry.dial_addr(), sentry.id, protocol.as_ref(), script(1), true);
    let (b, _) = raw_gossip_listener(sentry.dial_addr(), sentry.id, protocol.as_ref(), script(2), true);
    until("forty accepted", || async { sentry.stats(a).await.accepted + sentry.stats(b).await.accepted == 40 }).await;
    // Past a slot every forward was sent or given up.
    tokio::time::sleep(Duration::from_millis(s.slot_ms + 500)).await;
    let to_v = sentry.stats(v.id).await;
    assert_eq!(to_v.sent + to_v.unsent, 32, "{to_v:?}");
    // Half the peer's limit a slot, after the burst of 4, reach it.
    assert!(to_v.sent >= 4 && to_v.sent <= 4 + 12 + 1, "{to_v:?}");
    assert_eq!(v.got().len() as u64, to_v.sent);
}

/// D164(a) on a Forwarding host (a home's session host over Tor, the owner,
/// 13 Nov): its own piece goes padded, one frame a slot to each of its first
/// 3 peers by how long they've been connected, a dummy in the slots it has
/// none; a fourth peer gets none of its own frames. It still takes a
/// stranger's piece and forwards it to its chain-block mesh, the fourth
/// peer too, as any host does. (Must-fail, by mutation: the padding off,
/// and the own piece goes as it is to the mesh, with no dummies.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarding_host_that_pads_sends_one_frame_a_slot_and_still_forwards() {
    let racks: Vec<VoteNode> = (0..4).map(|_| spawn_votes(ChainRole::Forwarding, fast(), by_committee)).collect();
    let home = spawn_padding_forwarder(by_committee);
    for r in &racks {
        home.dial(r).await;
        connected(&home.handle, r.id, true).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let ids: Vec<PeerId> = racks.iter().map(|r| r.id).collect();
    block_mesh(&home.handle, &ids).await;
    // Slots of 2 s, the deadline at 1 s; slot 0's deadline 1.5 s from now.
    let s = schedule(2_000, 1_000, 1_500);
    for n in racks.iter().chain([&home]) {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    let p = piece(1, 0, vec![1; 120], 9);
    home.handle.publish_vote_piece(p.clone()).await.unwrap();
    tokio::time::sleep_until((Instant::now() + Duration::from_millis(1_500 + 2 * 2_000 + 500)).into()).await;
    for r in &racks[..3] {
        let st = r.stats(home.id).await;
        assert_eq!((st.received, st.dummies), (3, 2), "{st:?}");
        assert_eq!(
            r.got().iter().filter(|g| g.from == home.id).map(|g| g.piece.clone()).collect::<Vec<_>>(),
            std::slice::from_ref(&p)
        );
        let sent = home.stats(r.id).await;
        assert_eq!((sent.sent, sent.sent_bytes), (3, 3 * (2 + s.padded_bytes as u64)), "{sent:?}");
    }
    assert_eq!(racks[3].stats(home.id).await, VoteStats::default(), "a fourth peer gets none of its own frames");
    // A stranger's piece (committee 1: accepted and forwarded as it is)
    // goes on to the home's mesh, the fourth peer among it.
    let theirs = piece(3, 1, vec![1; 20], 4);
    let protocol = votes_protocol(&TAG);
    let _ =
        raw_gossip_listener(home.dial_addr(), home.id, protocol.as_ref(), vec![(Duration::ZERO, bare(&theirs))], true);
    until("the stranger's piece at the fourth peer", || async {
        racks[3].got().iter().any(|g| g.piece == theirs && g.from == home.id)
    })
    .await;
    assert_eq!(racks[3].stats(home.id).await.dummies, 0, "a forward goes as it is, unpadded");
}

/// Which slot carries a padded home's vote can't be told from its sends:
/// two Forwarding hosts that pad (the owner, 13 Nov), one with a piece for
/// slot 1 and one with none, send the same frames, of the same size, at
/// each deadline, slot after slot, and none before it; only the receiving
/// peer, which reads the frame, sees which one is a piece. The upload it
/// costs is that frame to 3 peers every slot: 3 x 468 bytes of frames, one
/// Tor cell each. (Must-fail, by mutation: the padding off, and the voting
/// host sends a frame only in slot 1; a piece sent ahead of its deadline.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn which_slot_carries_a_padded_homes_vote_cant_be_told() {
    let (voting, quiet) = (spawn_padding_forwarder(by_committee), spawn_padding_forwarder(by_committee));
    let racks: Vec<VoteNode> = (0..6).map(|_| spawn_votes(ChainRole::Forwarding, fast(), by_committee)).collect();
    for (home, rs) in [(&voting, &racks[..3]), (&quiet, &racks[3..])] {
        for r in rs {
            home.dial(r).await;
            connected(&home.handle, r.id, true).await;
        }
    }
    let s = schedule(2_000, 1_000, 1_500);
    for n in racks.iter().chain([&voting, &quiet]) {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    voting.handle.publish_vote_piece(piece(1, 0, vec![1; 60], 2)).await.unwrap();
    // Each home's frames and bytes to each of its peers by the end of each
    // slot.
    let sent = |home: &VoteNode, rs: &[VoteNode]| {
        let ids: Vec<PeerId> = rs.iter().map(|r| r.id).collect();
        let h = home.handle.clone();
        async move {
            let mut out = Vec::new();
            for id in ids {
                let st = h.vote_stats(id).await.unwrap().unwrap_or_default();
                out.push((st.sent, st.sent_bytes));
            }
            out
        }
    };
    let (mut before, mut snapshots) = (Vec::new(), Vec::new());
    for slot in 0..3u64 {
        // 400 ms before the deadline: a reading that came after it (a busy
        // machine) says nothing and is left out.
        tokio::time::sleep(Duration::from_millis((s.deadline_of(slot) - 400).saturating_sub(now_ms()))).await;
        let early = (sent(&voting, &racks[..3]).await, sent(&quiet, &racks[3..]).await);
        if now_ms() < s.deadline_of(slot) {
            before.push((slot, early));
        }
        tokio::time::sleep(Duration::from_millis((s.deadline_of(slot) + 700).saturating_sub(now_ms()))).await;
        snapshots.push((sent(&voting, &racks[..3]).await, sent(&quiet, &racks[3..]).await));
    }
    let frame_bytes = 2 + s.padded_bytes as u64;
    assert!(!before.is_empty(), "no reading came before a deadline");
    for (slot, (a, b)) in &before {
        assert_eq!(a, b, "slot {slot}: the same frames before the deadline");
        assert_eq!(a, &vec![(*slot, *slot * frame_bytes); 3], "slot {slot}: none of this slot's before its deadline");
    }
    for (slot, (a, b)) in snapshots.iter().enumerate() {
        let n = slot as u64 + 1;
        assert_eq!(a, b, "slot {slot}: the same frames and bytes from each");
        assert_eq!(a, &vec![(n, n * frame_bytes); 3], "slot {slot}: one padded frame a slot to each of 3 peers");
    }
    let (x, y) = (racks[0].stats(voting.id).await, racks[3].stats(quiet.id).await);
    assert_eq!((x.received, x.dummies, y.received, y.dummies), (3, 2, 3, 3), "only the peer reads which is a piece");
    eprintln!(
        "a padded home's own votes: {} bytes of frames a slot to 3 peers, {:.2} MB a day; one {}-byte Tor cell a frame on the wire, {:.2} MB a day",
        3 * frame_bytes,
        (2_880 * 3 * frame_bytes) as f64 / 1e6,
        p2p::transport::CELL,
        (2_880 * 3 * p2p::transport::CELL as u64) as f64 / 1e6
    );
}
