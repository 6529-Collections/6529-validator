//! Helpers shared by the in-memory network tests: hosts on fresh memory
//! addresses, an application that records what it sees, and polling waits.

#![allow(dead_code)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use p2p::{Event, Host, HostConfig, HostHandle, Identity, MessageValidator, Multiaddr, PeerId, Topic, Validation};

static NEXT_PORT: AtomicU64 = AtomicU64::new(41_000);
pub const DEADLINE: Duration = Duration::from_secs(30);

/// A fresh `/memory` address.
pub fn memory_addr() -> Multiaddr {
    format!("/memory/{}", NEXT_PORT.fetch_add(1, Ordering::Relaxed)).parse().unwrap()
}

#[derive(Default)]
pub struct Seen {
    pub messages: Vec<(Topic, Vec<u8>, PeerId)>,
    pub subscribed: HashSet<(PeerId, Topic)>,
    pub banned: Vec<(PeerId, f64)>,
    pub requests: Vec<(PeerId, p2p::SyncProtocol, Vec<u8>)>,
    pub connected: Vec<PeerId>,
    pub disconnected: Vec<PeerId>,
    pub broken: Vec<(PeerId, Vec<Multiaddr>, String)>,
}

pub struct Node {
    pub handle: HostHandle,
    pub id: PeerId,
    pub addr: Multiaddr,
    pub seen: Arc<Mutex<Seen>>,
}

impl Node {
    pub fn messages(&self) -> Vec<(Topic, Vec<u8>, PeerId)> {
        self.seen.lock().unwrap().messages.clone()
    }

    pub fn dial_addr(&self) -> Multiaddr {
        self.addr.clone().with_p2p(self.id).unwrap()
    }

    pub async fn dial(&self, other: &Node) {
        self.handle.dial(other.dial_addr()).await.unwrap();
    }

    pub fn banned(&self, peer: &PeerId) -> bool {
        self.seen.lock().unwrap().banned.iter().any(|(p, _)| p == peer)
    }

    pub fn ever_connected(&self, peer: &PeerId) -> bool {
        self.seen.lock().unwrap().connected.contains(peer)
    }
}

/// Accept, except payloads starting 0xFF (rejected) and 0xEE (ignored).
pub fn strict() -> impl MessageValidator {
    |_: Topic, _: &PeerId, data: &[u8]| match data[0] {
        0xFF => Validation::Reject,
        0xEE => Validation::Ignore,
        _ => Validation::Accept,
    }
}

/// A memory host's configuration on a fresh address, heartbeat 100 ms.
pub fn memory_config() -> (HostConfig, Multiaddr) {
    let addr = memory_addr();
    let mut cfg = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    cfg.gossip_heartbeat = Duration::from_millis(100);
    (cfg, addr)
}

/// Start a host on a fresh memory address. Its application records every
/// event and answers every sync request with `<protocol name>|<request>`.
pub fn spawn_node(validator: impl MessageValidator, tweak: impl FnOnce(&mut HostConfig)) -> Node {
    let (mut cfg, addr) = memory_config();
    tweak(&mut cfg);
    let (host, handle, mut events) = Host::new(cfg, validator).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let (s, h) = (seen.clone(), handle.clone());
    tokio::spawn(async move {
        while let Some(ev) = events.recv().await {
            match ev {
                Event::Message(m) => {
                    assert_eq!(m.id, v1_topics().message_id(m.topic, &m.data));
                    s.lock().unwrap().messages.push((m.topic, m.data, m.propagation_source));
                }
                Event::SyncRequest(r) => {
                    s.lock().unwrap().requests.push((r.peer, r.protocol, r.request.clone()));
                    let mut answer = r.protocol.name().as_bytes().to_vec();
                    answer.push(b'|');
                    answer.extend_from_slice(&r.request);
                    let _ = h.respond(r.responder, answer).await;
                }
                Event::Subscribed { peer, topic } => {
                    s.lock().unwrap().subscribed.insert((peer, topic));
                }
                Event::PeerBanned { peer, score } => s.lock().unwrap().banned.push((peer, score)),
                Event::PeerConnected(p) => s.lock().unwrap().connected.push(p),
                Event::PeerDisconnected(p) => s.lock().unwrap().disconnected.push(p),
                Event::PeerBroken { peer, addrs, reason } => s.lock().unwrap().broken.push((peer, addrs, reason)),
                Event::ListenAddr(_)
                | Event::DialFailed { .. }
                | Event::ChainMessage(_)
                | Event::ChainRequest(_)
                | Event::Rack(_)
                | Event::VotePiece(_) => {}
            }
        }
    });
    Node { handle, id, addr, seen }
}

pub async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !cond() {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait until `node`'s mesh holds `peers` on every topic.
pub async fn mesh_has(node: &Node, peers: &[&Node]) {
    mesh_of(&node.handle, &peers.iter().map(|p| p.id).collect::<Vec<_>>()).await
}

/// Wait until the mesh of `handle` holds `peers` on every topic.
pub async fn mesh_of(handle: &HostHandle, peers: &[PeerId]) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let mut all = true;
        for t in Topic::ALL {
            let mesh = handle.mesh_peers(t).await.unwrap();
            all &= peers.iter().all(|p| mesh.contains(p));
        }
        if all {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for the mesh");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait until `node` knows that every one of `peers` subscribed to `topic`.
pub async fn sees_subscribed(node: &Node, peers: &[&Node], topic: Topic) {
    eventually("subscriptions", || {
        let seen = node.seen.lock().unwrap();
        peers.iter().all(|p| seen.subscribed.contains(&(p.id, topic)))
    })
    .await;
}

/// Wait until `handle` is connected to `peer` (`want`), or no longer is.
pub async fn connected(handle: &HostHandle, peer: PeerId, want: bool) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while handle.connected_peers().await.unwrap().contains(&peer) != want {
        assert!(tokio::time::Instant::now() < deadline, "connection to {peer} never became {want}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A payload of `len` bytes for `topic`, tagged by its first byte.
pub fn payload(tag: u8, topic: Topic, len: usize) -> Vec<u8> {
    let mut v = vec![tag; len];
    v[1] = topic as u8;
    v
}

/// A sync request codec for attackers: it writes a 4-byte length prefix,
/// then stalls forever without a body byte.
#[derive(Clone)]
pub struct HeaderOnly(pub u32);

impl libp2p::request_response::Codec for HeaderOnly {
    type Protocol = libp2p::StreamProtocol;
    type Request = ();
    type Response = ();

    async fn read_request<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T) -> std::io::Result<()>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        futures::future::pending().await
    }

    async fn read_response<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T) -> std::io::Result<()>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        futures::future::pending().await
    }

    async fn write_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        use futures::AsyncWriteExt;
        io.write_all(&self.0.to_be_bytes()).await?;
        io.flush().await?;
        futures::future::pending().await
    }

    async fn write_response<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        futures::future::pending().await
    }
}

/// A raw libp2p peer on the memory transport that opens `streams` streams
/// of the votes sync protocol to `target`, each announcing a request of
/// `len` bytes and sending nothing more. Returns its peer ID.
pub fn header_only_attacker(target: Multiaddr, target_id: PeerId, len: u32, streams: usize) -> PeerId {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let key = p2p::Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = request_response::Behaviour::with_codec(
        HeaderOnly(len),
        [(StreamProtocol::new(p2p::SyncProtocol::Votes.name()), ProtocolSupport::Outbound)],
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(600))
            .with_max_concurrent_streams(100_000),
    );
    let mut sw = Swarm::new(
        transport,
        behaviour,
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    sw.dial(target).unwrap();
    tokio::spawn(async move {
        loop {
            if let SwarmEvent::ConnectionEstablished { peer_id, .. } = sw.select_next_some().await {
                if peer_id == target_id {
                    for _ in 0..streams {
                        sw.behaviour_mut().send_request(&target_id, ());
                    }
                }
            }
        }
    });
    id
}

/// A sync request codec for attackers: it writes a 1-byte request, then
/// never reads the answer.
#[derive(Clone)]
pub struct NeverReads;

impl libp2p::request_response::Codec for NeverReads {
    type Protocol = libp2p::StreamProtocol;
    type Request = ();
    type Response = ();

    async fn read_request<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T) -> std::io::Result<()>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        futures::future::pending().await
    }

    async fn read_response<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T) -> std::io::Result<()>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        futures::future::pending().await
    }

    async fn write_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        use futures::AsyncWriteExt;
        io.write_all(&[0, 0, 0, 1, 7]).await?;
        io.flush().await
    }

    async fn write_response<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        futures::future::pending().await
    }
}

/// A raw libp2p peer on the memory transport that sends `requests` 1-byte
/// requests to `target`, alternating the votes and objects sync protocols,
/// and never reads an answer. Returns its peer ID.
pub fn unread_answer_attacker(target: Multiaddr, target_id: PeerId, requests: usize) -> PeerId {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let key = p2p::Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let protocols = [p2p::SyncProtocol::Votes, p2p::SyncProtocol::Objects]
        .map(|p| (StreamProtocol::new(p.name()), ProtocolSupport::Outbound));
    let behaviour = request_response::Behaviour::with_codec(
        NeverReads,
        protocols,
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(600))
            .with_max_concurrent_streams(10_000),
    );
    let mut sw = Swarm::new(
        transport,
        behaviour,
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    sw.dial(target).unwrap();
    tokio::spawn(async move {
        loop {
            if let SwarmEvent::ConnectionEstablished { peer_id, .. } = sw.select_next_some().await {
                if peer_id == target_id {
                    for _ in 0..requests {
                        sw.behaviour_mut().send_request(&target_id, ());
                    }
                }
            }
        }
    });
    id
}

fn varint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// A gossipsub RPC (protobuf `RPC`) holding `body`, length-prefixed for the
/// wire.
fn framed_rpc(body: Vec<u8>) -> Vec<u8> {
    let mut frame = Vec::new();
    varint(body.len() as u64, &mut frame);
    frame.extend_from_slice(&body);
    frame
}

/// PRUNEs per RPC of [`prune_rpc`]: about 15 KiB.
pub const PRUNES_PER_RPC: u64 = 340;

/// One length-prefixed gossipsub RPC holding `n` PRUNEs for fresh topics
/// (40-char names, numbered from `start`), each asking for a 3,600 s
/// backoff (the security review's proof of concept C1).
pub fn prune_rpc(start: u64, n: u64) -> Vec<u8> {
    let mut control = Vec::new();
    for i in start..start + n {
        let topic = format!("{i:040x}");
        let mut prune = vec![0x0a];
        varint(topic.len() as u64, &mut prune);
        prune.extend_from_slice(topic.as_bytes());
        prune.push(0x18);
        varint(3600, &mut prune);
        control.push(0x22);
        varint(prune.len() as u64, &mut control);
        control.extend_from_slice(&prune);
    }
    let mut rpc = vec![0x1a];
    varint(control.len() as u64, &mut rpc);
    rpc.extend_from_slice(&control);
    framed_rpc(rpc)
}

/// One length-prefixed gossipsub RPC subscribing to `topic`.
pub fn subscribe_rpc(topic: &str) -> Vec<u8> {
    let mut sub = vec![0x08, 0x01, 0x12];
    varint(topic.len() as u64, &mut sub);
    sub.extend_from_slice(topic.as_bytes());
    let mut rpc = vec![0x0a];
    varint(sub.len() as u64, &mut rpc);
    rpc.extend_from_slice(&sub);
    framed_rpc(rpc)
}

/// One length-prefixed gossipsub RPC publishing `data` on `topic`, as an
/// anonymous message (no author, sequence number or signature).
pub fn publish_rpc(topic: &str, data: &[u8]) -> Vec<u8> {
    let mut message = vec![0x12];
    varint(data.len() as u64, &mut message);
    message.extend_from_slice(data);
    message.push(0x22);
    varint(topic.len() as u64, &mut message);
    message.extend_from_slice(topic.as_bytes());
    let mut rpc = vec![0x12];
    varint(message.len() as u64, &mut rpc);
    rpc.extend_from_slice(&message);
    framed_rpc(rpc)
}

/// Speaks `/meshsub/1.1.0` as a request-response "request": writes `.0`
/// RPCs of [`prune_rpc`] PRUNEs, then the bytes `.1`, then keeps the stream
/// open. Inbound gossipsub streams are drained.
#[derive(Clone)]
pub struct Prunes(pub u64, pub Vec<u8>);

impl libp2p::request_response::Codec for Prunes {
    type Protocol = libp2p::StreamProtocol;
    type Request = ();
    type Response = ();
    async fn read_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T) -> std::io::Result<()>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        use futures::AsyncReadExt;
        let mut b = [0u8; 4096];
        while io.read(&mut b).await? > 0 {}
        futures::future::pending().await
    }
    async fn read_response<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T) -> std::io::Result<()>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        futures::future::pending().await
    }
    async fn write_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        use futures::AsyncWriteExt;
        for r in 0..self.0 {
            io.write_all(&prune_rpc(r * PRUNES_PER_RPC, PRUNES_PER_RPC)).await?;
        }
        io.write_all(&self.1).await?;
        io.flush().await?;
        futures::future::pending().await
    }
    async fn write_response<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        futures::future::pending().await
    }
}

/// A raw libp2p peer on the memory transport that dials `target` and sends
/// it `rpcs` RPCs of PRUNEs for made-up topics, then `then`, on one
/// gossipsub stream. Returns its peer ID.
pub fn prune_attacker(target: Multiaddr, target_id: PeerId, rpcs: u64, then: Vec<u8>) -> PeerId {
    raw_gossip_attacker(target, target_id, "/meshsub/1.1.0", rpcs, then)
}

/// [`prune_attacker`] on the gossipsub protocol `protocol` (the chain's
/// gossip speaks one of its own).
pub fn raw_gossip_attacker(target: Multiaddr, target_id: PeerId, protocol: &str, rpcs: u64, then: Vec<u8>) -> PeerId {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let key = p2p::Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = request_response::Behaviour::with_codec(
        Prunes(rpcs, then),
        [(StreamProtocol::try_from_owned(protocol.to_string()).unwrap(), ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(Duration::from_secs(600)),
    );
    let mut sw = Swarm::new(
        transport,
        behaviour,
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    sw.dial(target).unwrap();
    tokio::spawn(async move {
        loop {
            if let SwarmEvent::ConnectionEstablished { peer_id, .. } = sw.select_next_some().await {
                if peer_id == target_id {
                    sw.behaviour_mut().send_request(&target_id, ());
                }
            }
        }
    });
    id
}

/// One length-prefixed gossipsub RPC with an IHAVE of `ids` on `topic`.
pub fn ihave_rpc(topic: &str, ids: &[[u8; 20]]) -> Vec<u8> {
    let mut ihave = vec![0x0a];
    varint(topic.len() as u64, &mut ihave);
    ihave.extend_from_slice(topic.as_bytes());
    for id in ids {
        ihave.push(0x12);
        varint(id.len() as u64, &mut ihave);
        ihave.extend_from_slice(id);
    }
    let mut control = vec![0x0a];
    varint(ihave.len() as u64, &mut control);
    control.extend_from_slice(&ihave);
    let mut rpc = vec![0x1a];
    varint(control.len() as u64, &mut rpc);
    rpc.extend_from_slice(&control);
    framed_rpc(rpc)
}

/// One length-prefixed gossipsub RPC with an IDONTWANT of `ids`.
pub fn idontwant_rpc(ids: &[[u8; 20]]) -> Vec<u8> {
    let mut idontwant = Vec::new();
    for id in ids {
        idontwant.push(0x0a);
        varint(id.len() as u64, &mut idontwant);
        idontwant.extend_from_slice(id);
    }
    let mut control = vec![0x2a];
    varint(idontwant.len() as u64, &mut control);
    control.extend_from_slice(&idontwant);
    let mut rpc = vec![0x1a];
    varint(control.len() as u64, &mut rpc);
    rpc.extend_from_slice(&control);
    framed_rpc(rpc)
}

/// One length-prefixed gossipsub RPC with an IWANT of `ids`.
pub fn iwant_rpc(ids: &[[u8; 20]]) -> Vec<u8> {
    let mut iwant = Vec::new();
    for id in ids {
        iwant.push(0x0a);
        varint(id.len() as u64, &mut iwant);
        iwant.extend_from_slice(id);
    }
    let mut control = vec![0x12];
    varint(iwant.len() as u64, &mut control);
    control.extend_from_slice(&iwant);
    let mut rpc = vec![0x1a];
    varint(control.len() as u64, &mut rpc);
    rpc.extend_from_slice(&control);
    framed_rpc(rpc)
}

/// The length-delimited fields `field` of the protobuf message `pb`, or
/// none if it does not parse.
fn pb_fields(pb: &[u8], field: u64) -> Option<Vec<&[u8]>> {
    fn read_varint(pb: &[u8], at: &mut usize) -> Option<u64> {
        let mut n = 0u64;
        for shift in (0..64).step_by(7) {
            let b = *pb.get(*at)?;
            *at += 1;
            n |= u64::from(b & 0x7f) << shift;
            if b < 0x80 {
                return Some(n);
            }
        }
        None
    }
    let (mut at, mut out) = (0, Vec::new());
    while at < pb.len() {
        let key = read_varint(pb, &mut at)?;
        match key & 7 {
            0 => {
                read_varint(pb, &mut at)?;
            }
            1 => at += 8,
            2 => {
                let len = read_varint(pb, &mut at)? as usize;
                let body = pb.get(at..at.checked_add(len)?)?;
                if key >> 3 == field {
                    out.push(body);
                }
                at += len;
            }
            5 => at += 4,
            _ => return None,
        }
    }
    Some(out)
}

/// Whether a gossipsub RPC (unframed) carries an IWANT.
fn has_iwant(rpc: &[u8]) -> bool {
    pb_fields(rpc, 3).unwrap_or_default().iter().any(|c| pb_fields(c, 2).is_some_and(|w| !w.is_empty()))
}

/// Whether a gossipsub RPC (unframed) carries an IHAVE.
fn has_ihave(rpc: &[u8]) -> bool {
    pb_fields(rpc, 3).unwrap_or_default().iter().any(|c| pb_fields(c, 1).is_some_and(|h| !h.is_empty()))
}

/// The message IDs of the IDONTWANTs a gossipsub RPC (unframed) carries.
fn idontwant_ids(rpc: &[u8]) -> Vec<Vec<u8>> {
    let mut ids = Vec::new();
    for control in pb_fields(rpc, 3).unwrap_or_default() {
        for idontwant in pb_fields(control, 5).unwrap_or_default() {
            ids.extend(pb_fields(idontwant, 1).unwrap_or_default().into_iter().map(<[u8]>::to_vec));
        }
    }
    ids
}

/// The payloads of the messages a gossipsub RPC (unframed) publishes.
fn published_data(rpc: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for m in pb_fields(rpc, 2).unwrap_or_default() {
        out.extend(pb_fields(m, 2).unwrap_or_default().into_iter().map(<[u8]>::to_vec));
    }
    out
}

/// What a [`raw_gossip_listener`] did and heard, with when.
#[derive(Debug, Default)]
pub struct Log {
    /// Each frame of its script written.
    pub written: Vec<std::time::Instant>,
    /// Each RPC of its target's carrying an IWANT.
    pub iwants: Vec<std::time::Instant>,
    /// Each RPC of its target's carrying an IHAVE.
    pub ihaves: Vec<std::time::Instant>,
    /// Each message its target published to it.
    pub publishes: Vec<std::time::Instant>,
    /// The payload of each message its target published to it, in order.
    pub published: Vec<Vec<u8>>,
    /// The message IDs its target sent it IDONTWANTs for, in order.
    pub idontwants: Vec<Vec<u8>>,
    /// What a script's gated frames wait for ([`GATED`]): one permit each.
    pub go: Arc<tokio::sync::Notify>,
}

/// A script frame's delay that means: wait for the test to let it go
/// (`Log::go`), not for a time.
pub const GATED: Duration = Duration::MAX;

/// A [`Log`] shared with the listener.
pub type Heard = Arc<Mutex<Log>>;

/// Writes its script's RPC frames, each after its delay (or, for [`GATED`],
/// once the test lets it go), on its gossipsub stream, and notes what comes
/// in on the other.
#[derive(Clone)]
pub struct Script(pub Vec<(Duration, Vec<u8>)>, pub Heard, pub bool);

impl libp2p::request_response::Codec for Script {
    type Protocol = libp2p::StreamProtocol;
    type Request = ();
    type Response = ();
    async fn read_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T) -> std::io::Result<()>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        use futures::AsyncReadExt;
        if !self.2 {
            // A peer that never reads what it is sent.
            return futures::future::pending().await;
        }
        loop {
            let (mut len, mut shift) = (0usize, 0);
            loop {
                let mut b = [0u8];
                io.read_exact(&mut b).await?;
                len |= usize::from(b[0] & 0x7f) << shift;
                shift += 7;
                if b[0] < 0x80 {
                    break;
                }
            }
            let mut rpc = vec![0u8; len];
            io.read_exact(&mut rpc).await?;
            let now = std::time::Instant::now();
            let mut log = self.1.lock().unwrap();
            if has_iwant(&rpc) {
                log.iwants.push(now);
            }
            if has_ihave(&rpc) {
                log.ihaves.push(now);
            }
            for _ in pb_fields(&rpc, 2).unwrap_or_default() {
                log.publishes.push(now);
            }
            log.published.extend(published_data(&rpc));
            log.idontwants.extend(idontwant_ids(&rpc));
        }
    }
    async fn read_response<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T) -> std::io::Result<()>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        futures::future::pending().await
    }
    async fn write_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        use futures::AsyncWriteExt;
        for (delay, frame) in &self.0 {
            if *delay == GATED {
                let go = self.1.lock().unwrap().go.clone();
                go.notified().await;
            } else {
                tokio::time::sleep(*delay).await;
            }
            io.write_all(frame).await?;
            io.flush().await?;
            self.1.lock().unwrap().written.push(std::time::Instant::now());
        }
        futures::future::pending().await
    }
    async fn write_response<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        futures::future::pending().await
    }
}

/// A raw libp2p peer on the memory transport speaking the gossipsub
/// protocol `protocol`: it dials `target`, writes `script` to it (each RPC
/// frame after its delay), and notes when the target's IWANTs and published
/// messages arrive; one that `reads` nothing never reads them. Returns its
/// peer ID and what it heard.
pub fn raw_gossip_listener(
    target: Multiaddr,
    target_id: PeerId,
    protocol: &str,
    script: Vec<(Duration, Vec<u8>)>,
    reads: bool,
) -> (PeerId, Heard) {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let key = p2p::Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let heard = Heard::default();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = request_response::Behaviour::with_codec(
        Script(script, heard.clone(), reads),
        [(StreamProtocol::try_from_owned(protocol.to_string()).unwrap(), ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(Duration::from_secs(600)),
    );
    let mut sw = Swarm::new(
        transport,
        behaviour,
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    sw.dial(target).unwrap();
    tokio::spawn(async move {
        loop {
            if let SwarmEvent::ConnectionEstablished { peer_id, .. } = sw.select_next_some().await {
                if peer_id == target_id {
                    sw.behaviour_mut().send_request(&target_id, ());
                }
            }
        }
    });
    (id, heard)
}

/// The v1 topics, for message IDs.
fn v1_topics() -> p2p::topics::Topics {
    p2p::topics::Topics::new(&p2p::provisional::network_id())
}

/// A raw peer on the memory transport that speaks the chain's gossip
/// protocol `gossip` and its keep protocol `keep` over one connection to
/// `target`: it writes `script` on its gossip stream, as
/// [`raw_gossip_listener`] does, and notes what comes in; if `keeps`, it
/// sends a keep (0x01) half a second after it connects, once its
/// subscriptions are in. Its peer ID, what it heard, and the keep's answer.
pub fn raw_keeper(
    target: Multiaddr,
    target_id: PeerId,
    gossip: &str,
    keep: libp2p::StreamProtocol,
    script: Vec<(Duration, Vec<u8>)>,
    keeps: bool,
) -> (PeerId, Heard, Arc<Mutex<Option<u8>>>) {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    #[derive(libp2p::swarm::NetworkBehaviour)]
    struct RawKeeper {
        gossip: request_response::Behaviour<Script>,
        keep: request_response::Behaviour<OneByte>,
    }

    let heard = Heard::default();
    let key = p2p::Keypair::generate_ed25519();
    let me = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let long = request_response::Config::default().with_request_timeout(Duration::from_secs(600));
    let behaviour = RawKeeper {
        gossip: request_response::Behaviour::with_codec(
            Script(script, heard.clone(), true),
            [(StreamProtocol::try_from_owned(gossip.to_string()).unwrap(), ProtocolSupport::Full)],
            long.clone(),
        ),
        keep: request_response::Behaviour::with_codec(OneByte, [(keep, ProtocolSupport::Full)], long),
    };
    let mut sw = Swarm::new(
        transport,
        behaviour,
        me,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    let answer = Arc::new(Mutex::new(None));
    sw.dial(target).unwrap();
    let a = answer.clone();
    tokio::spawn(async move {
        let mut keep_at: Option<tokio::time::Instant> = None;
        loop {
            let tick = tokio::time::sleep(Duration::from_millis(20));
            tokio::select! {
                e = sw.select_next_some() => match e {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == target_id => {
                        sw.behaviour_mut().gossip.send_request(&target_id, ());
                        if keeps {
                            keep_at = Some(tokio::time::Instant::now() + Duration::from_millis(500));
                        }
                    }
                    SwarmEvent::Behaviour(RawKeeperEvent::Keep(request_response::Event::Message {
                        message: request_response::Message::Response { response, .. },
                        ..
                    })) => *a.lock().unwrap() = Some(response),
                    _ => {}
                },
                _ = tick => {
                    if keep_at.is_some_and(|t| t <= tokio::time::Instant::now()) {
                        keep_at = None;
                        sw.behaviour_mut().keep.send_request(&target_id, 0x01);
                    }
                }
            }
        }
    });
    (me, heard, answer)
}

/// The keep protocol's wire for a raw peer: one byte each way.
#[derive(Clone, Copy, Default)]
pub struct OneByte;

impl libp2p::request_response::Codec for OneByte {
    type Protocol = libp2p::StreamProtocol;
    type Request = u8;
    type Response = u8;
    async fn read_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T) -> std::io::Result<u8>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        use futures::AsyncReadExt;
        let mut b = [0u8];
        io.read_exact(&mut b).await?;
        Ok(b[0])
    }
    async fn read_response<T>(&mut self, p: &libp2p::StreamProtocol, io: &mut T) -> std::io::Result<u8>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        self.read_request(p, io).await
    }
    async fn write_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T, b: u8) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        use futures::AsyncWriteExt;
        io.write_all(&[b]).await?;
        io.close().await
    }
    async fn write_response<T>(&mut self, p: &libp2p::StreamProtocol, io: &mut T, b: u8) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        self.write_request(p, io, b).await
    }
}
