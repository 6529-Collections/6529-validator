//! Gossipsub's stream-attempt cap (the vendored patch, 11 November).
//! Gossipsub disables a connection's gossip at its fifth stream open, and
//! upstream 0.50.0 (rc.15) counts them for the connection's life and tells
//! nobody: a Tor circuit's stalls, each costing a stream negotiation
//! timeout, added up until gossip went off on a connection that worked,
//! which stayed up as a dead mesh slot. Now traffic on a stream open a
//! while forgets the earlier opens, and at the cap the connection is
//! closed, so a redial starts afresh. Every open still
//! counts: a peer that replaces its streams in a loop reaches the cap
//! within seconds and loses its own connection, no one else's.
//!
//! The older side is modelled by `HostConfig::gossip_as_rc15`: the
//! vendored crate's switch back to upstream 0.50.0's paths (two copies of
//! gossipsub can't share one build). Each test runs both.

mod common;

use std::future::Future;
use std::time::Duration;

use common::{connected, payload, spawn_node, strict, Node};
use p2p::transport::MemoryStall;
use p2p::{Keypair, Multiaddr, PeerId, Topic};

/// RUST_LOG traces a run by hand.
fn trace() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .try_init();
}

async fn until<F: Future<Output = bool>>(what: &str, within: Duration, mut cond: impl FnMut() -> F) {
    let deadline = tokio::time::Instant::now() + within;
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A vote of 200 bytes (under MAX_VOTE_BYTES), tagged `tag`, numbered `i`.
fn vote(tag: u8, i: u32) -> Vec<u8> {
    let mut v = payload(tag, Topic::Votes, 200);
    v[2..6].copy_from_slice(&i.to_be_bytes());
    v
}

fn votes_from(node: &Node, tag: u8) -> usize {
    node.messages().iter().filter(|(t, data, _)| *t == Topic::Votes && data[0] == tag).count()
}

/// A publisher on a connection whose circuit stalls for 75 s while it has
/// votes to send, its outbound gossip stream gone (the receiver closed the
/// first one, as a stream lost to an error), and pings not closing the
/// connection (as when some succeed in between). Each open times out after
/// 10 s; the fifth since the first stream reaches the cap within the stall.
/// Fixed: the publisher closes the connection, the receiver dials again,
/// and the votes after the stall arrive. rc.15: gossip on the connection
/// is off for good while it stays up, and no vote after the stall arrives.
async fn stall_then_recover(rc15: bool) -> (u32, u32, u64) {
    trace();
    let stall = MemoryStall::default();
    let publisher = spawn_node(strict(), |c| {
        c.not_subscribed = Topic::ALL.to_vec();
        c.memory_stall = Some(stall.clone());
        c.broken_after_ping_failures = 0;
        c.gossip_as_rc15 = rc15;
    });
    // The first stream closed at its first frame; every later one read.
    let r = closing_receiver(&publisher, vec![None, None]);
    common::eventually("the receiver's subscription", || {
        publisher.seen.lock().unwrap().subscribed.contains(&(r.id, Topic::Votes))
    })
    .await;
    // A vote on the closed stream: the publisher finds it gone.
    let _ = publisher.handle.publish(Topic::Votes, vote(1, 0)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    stall.stall_for(Duration::from_secs(75));
    let started = tokio::time::Instant::now();
    let mut n = 0u32;
    while started.elapsed() < Duration::from_secs(75) {
        n += 1;
        let _ = publisher.handle.publish(Topic::Votes, vote(2, n)).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    tokio::time::sleep(Duration::from_secs(4)).await;
    let before = r.frames();
    let after = tokio::time::Instant::now();
    while after.elapsed() < Duration::from_secs(8) {
        n += 1;
        let _ = publisher.handle.publish(Topic::Votes, vote(3, n)).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let health = publisher.handle.gossip_health().borrow().clone();
    eprintln!("stall: {} streams, {} connections, {:?}", r.streams(), r.connections(), health);
    (r.connections(), r.frames() - before, health.disabled_outbound)
}

/// The scenario's must-fail half: rc.15's gossipsub keeps the connection
/// up with gossip off for good.
#[tokio::test]
async fn after_a_stall_rc15_gossip_stays_off_on_a_connection_that_stays_up() {
    let (connections, after, disabled) = stall_then_recover(true).await;
    assert_eq!(connections, 1, "rc.15 keeps the connection");
    assert_eq!(after, 0, "no vote after the stall reaches the receiver");
    assert_eq!(disabled, 0, "and nothing tells the host");
}

/// The fix: the connection is closed at the cap, redialled, and carries
/// the votes after the stall.
#[tokio::test]
async fn after_a_stall_the_connection_is_closed_at_the_cap_and_gossip_resumes() {
    let (connections, after, disabled) = stall_then_recover(false).await;
    assert_eq!(connections, 2, "closed at the cap and dialled again");
    assert_eq!(disabled, 1, "counted once");
    assert!(after > 10, "votes after the stall arrive: {after} frames");
}

/// A raw peer speaking gossipsub's protocol as request-response requests:
/// each request is a new stream (the victim's inbound, replacing the one
/// before), writing `.0`'s frames, each after its pause, then staying open.
#[derive(Clone)]
struct Streams;

#[derive(Clone, Debug)]
struct Plan(Vec<(Duration, Vec<u8>)>);

impl libp2p::request_response::Codec for Streams {
    type Protocol = libp2p::StreamProtocol;
    type Request = Plan;
    type Response = ();
    async fn read_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T) -> std::io::Result<Plan>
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
    async fn write_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T, plan: Plan) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        use futures::AsyncWriteExt;
        for (pause, frame) in plan.0 {
            tokio::time::sleep(pause).await;
            io.write_all(&frame).await?;
            io.flush().await?;
        }
        futures::future::pending().await
    }
    async fn write_response<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        Ok(())
    }
}

/// A peer that opens gossipsub streams to `target` as `plans` says, each
/// after its pause; how many of its connections the target accepted.
fn stream_opener(
    target: Multiaddr,
    target_id: PeerId,
    plans: Vec<(Duration, Plan)>,
) -> (PeerId, tokio::sync::watch::Receiver<u32>) {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = request_response::Behaviour::with_codec(
        Streams,
        [(StreamProtocol::new("/meshsub/1.1.0"), ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(Duration::from_secs(600)),
    );
    let mut sw = Swarm::new(
        transport,
        behaviour,
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    let (tx, rx) = tokio::sync::watch::channel(0u32);
    sw.dial(target).unwrap();
    tokio::spawn(async move {
        // Each plan's stream opens its pause after the one before.
        let mut plans = plans.into_iter();
        let mut due = plans.next().map(|(pause, plan)| (tokio::time::Instant::now() + pause, plan));
        loop {
            let at = due.as_ref().map_or(tokio::time::Instant::now() + Duration::from_secs(3600), |(at, _)| *at);
            tokio::select! {
                e = sw.select_next_some() => {
                    if let SwarmEvent::ConnectionEstablished { peer_id, .. } = e {
                        if peer_id == target_id {
                            tx.send_modify(|n| *n += 1);
                        }
                    }
                }
                _ = tokio::time::sleep_until(at), if due.is_some() => {
                    let (_, plan) = due.take().expect("due");
                    sw.behaviour_mut().send_request(&target_id, plan);
                    due = plans.next().map(|(pause, plan)| (tokio::time::Instant::now() + pause, plan));
                }
            }
        }
    });
    (id, rx)
}

/// One subscription RPC to `topic`, framed.
fn subscribe(topic: Topic) -> Vec<u8> {
    let topics = p2p::topics::Topics::new(&p2p::provisional::network_id());
    let hash = topics.hash(topic);
    let t = hash.as_str().as_bytes();
    let mut sub = vec![0x08, 0x01, 0x12];
    varint(t.len(), &mut sub);
    sub.extend_from_slice(t);
    let mut rpc = vec![0x0a];
    varint(sub.len(), &mut rpc);
    rpc.extend_from_slice(&sub);
    let mut frame = Vec::new();
    varint(rpc.len(), &mut frame);
    frame.extend_from_slice(&rpc);
    frame
}

fn varint(mut n: usize, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// Streams that each subscribe to one topic at once.
fn quick(topics: &[Topic]) -> Vec<(Duration, Plan)> {
    topics.iter().map(|t| (Duration::from_millis(200), Plan(vec![(Duration::ZERO, subscribe(*t))]))).collect()
}

/// A peer that replaces its stream 4 times, carries traffic on the fourth
/// past the forgiveness, then replaces it 4 more times, the last one
/// subscribing to a topic new to it. Fixed: the earlier opens are
/// forgotten, the handler stays on, the last subscription arrives. rc.15:
/// the fifth open disables the handler; the last never arrives.
async fn forgiven(rc15: bool) -> bool {
    let victim = spawn_node(strict(), |c| {
        c.gossip_attempts_forgiven_after = Duration::from_secs(2);
        c.gossip_as_rc15 = rc15;
    });
    let mut plans = quick(&[Topic::Votes, Topic::Grants, Topic::Certs]);
    let traffic: Vec<(Duration, Vec<u8>)> =
        (0..8).map(|_| (Duration::from_millis(500), subscribe(Topic::Votes))).collect();
    plans.push((Duration::from_millis(200), Plan(traffic)));
    plans.push((Duration::from_secs(5), Plan(vec![(Duration::ZERO, subscribe(Topic::Votes))])));
    plans.extend(quick(&[Topic::Grants, Topic::Certs, Topic::Evidence]));
    let (attacker, _) = stream_opener(victim.dial_addr(), victim.id, plans);
    tokio::time::sleep(Duration::from_secs(12)).await;
    let seen = victim.seen.lock().unwrap();
    assert!(seen.subscribed.contains(&(attacker, Topic::Votes)), "the first stream was read");
    seen.subscribed.contains(&(attacker, Topic::Evidence))
}

#[tokio::test]
async fn a_stream_that_carried_traffic_forgives_earlier_opens() {
    assert!(forgiven(false).await, "the eighth open's subscription arrived");
}

#[tokio::test]
async fn rc15_counts_every_open_for_the_connections_life() {
    assert!(!forgiven(true).await, "the fifth open disabled the handler");
}

/// A peer that replaces its stream 5 times in a row, again and again on
/// each new connection, while an honest peer is connected to the same
/// host. Fixed: each of its connections is closed at the fifth open and
/// counted, and the honest peer keeps getting every vote. rc.15: the
/// attacker's first connection stays up with gossip off, and nothing is
/// counted. With the victim's closes by cause (0.28.1).
async fn replacement_loop(rc15: bool) -> (bool, u64, usize, p2p::ConnectionCloses) {
    let victim = spawn_node(strict(), |c| c.gossip_as_rc15 = rc15);
    let honest = spawn_node(strict(), |_| {});
    honest.dial(&victim).await;
    connected(&honest.handle, victim.id, true).await;
    common::sees_subscribed(&victim, &[&honest], Topic::Votes).await;
    let plans = quick(&[Topic::Votes, Topic::Grants, Topic::Certs, Topic::Reports, Topic::Evidence]);
    let (attacker, _conns) = stream_opener(victim.dial_addr(), victim.id, plans);
    tokio::time::sleep(Duration::from_secs(1)).await;
    for i in 0..20u8 {
        let _ = victim.handle.publish(Topic::Votes, vote(4, i as u32)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let up = victim.handle.connected_peers().await.unwrap().contains(&attacker);
    let disabled = victim.handle.gossip_health().borrow().disabled_inbound;
    let closes = victim.handle.connection_closes().borrow().clone();
    (up, disabled, votes_from(&honest, 4), closes)
}

#[tokio::test]
async fn a_stream_replacement_loop_loses_only_its_own_connection() {
    let (up, disabled, votes, closes) = replacement_loop(false).await;
    assert!(!up, "the attacker's connection is closed at the fifth open");
    assert_eq!(disabled, 1);
    assert_eq!(votes, 20, "the honest peer got every vote");
    assert!(closes.here >= 1 && closes.io_error == 0, "the cap's close counts as closed here: {closes:?}");
}

#[tokio::test]
async fn rc15_keeps_a_replacement_loops_connection_up_with_gossip_off() {
    let (up, disabled, votes, _) = replacement_loop(true).await;
    assert!(up, "rc.15 keeps the connection");
    assert_eq!(disabled, 0, "and counts nothing");
    assert_eq!(votes, 20, "the honest peer still gets every vote");
}

/// Answers identify requests with `.0`, a whole identify message.
#[derive(Clone)]
struct RawIdentify(Vec<u8>);

impl libp2p::request_response::Codec for RawIdentify {
    type Protocol = libp2p::StreamProtocol;
    type Request = ();
    type Response = ();
    async fn read_request<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T) -> std::io::Result<()>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        Ok(())
    }
    async fn read_response<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T) -> std::io::Result<()>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        Ok(())
    }
    async fn write_request<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        Ok(())
    }
    async fn write_response<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        use futures::AsyncWriteExt;
        io.write_all(&self.0).await?;
        io.close().await
    }
}

/// An identify message of `key`'s on this network, listing gossipsub's
/// protocol, length-prefixed.
fn identify_message(key: &Keypair) -> Vec<u8> {
    let mut m = Vec::new();
    field(0x0a, &key.public().encode_protobuf(), &mut m);
    field(0x1a, b"/meshsub/1.1.0", &mut m);
    field(0x2a, p2p::protocols::identify_protocol_version(&p2p::provisional::network_id()).as_bytes(), &mut m);
    field(0x32, b"x", &mut m);
    let mut message = Vec::new();
    varint(m.len(), &mut message);
    message.extend_from_slice(&m);
    message
}

/// The closing receiver's protocols: gossipsub's streams as requests, and
/// identify answered.
#[derive(libp2p::swarm::NetworkBehaviour)]
struct ReceiverBehaviour {
    gossip: libp2p::request_response::Behaviour<Closer>,
    id: libp2p::request_response::Behaviour<RawIdentify>,
}

fn field(tag: u8, bytes: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    varint(bytes.len(), out);
    out.extend_from_slice(bytes);
}

/// A peer whose identify lists gossipsub's protocol but which speaks none,
/// as an rc.15 peer whose handler disabled itself answers: it dials
/// `target` `times` times in a row, each time once the last connection
/// closed or after a few seconds; how many connections it got.
fn refuser(target: Multiaddr, target_id: PeerId, times: u32) -> (PeerId, tokio::sync::watch::Receiver<u32>) {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let message = identify_message(&key);
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = request_response::Behaviour::with_codec(
        RawIdentify(message),
        [(StreamProtocol::new("/ipfs/id/1.0.0"), ProtocolSupport::Inbound)],
        request_response::Config::default(),
    );
    let mut sw = Swarm::new(
        transport,
        behaviour,
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    let (tx, rx) = tokio::sync::watch::channel(0u32);
    sw.dial(target.clone()).unwrap();
    tokio::spawn(async move {
        let mut dialed = 1;
        let mut again = tokio::time::Instant::now() + Duration::from_secs(4);
        loop {
            tokio::select! {
                e = sw.select_next_some() => match e {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == target_id => {
                        tx.send_modify(|n| *n += 1);
                    }
                    SwarmEvent::Behaviour(request_response::Event::Message {
                        message: request_response::Message::Request { channel, .. }, ..
                    }) => {
                        let _ = sw.behaviour_mut().send_response(channel, ());
                    }
                    SwarmEvent::ConnectionClosed { num_established: 0, .. } if dialed < times => {
                        dialed += 1;
                        let _ = sw.dial(target.clone());
                        again = tokio::time::Instant::now() + Duration::from_secs(4);
                    }
                    _ => {}
                },
                _ = tokio::time::sleep_until(again), if dialed < times => {
                    // Still connected: dial a further connection anyway.
                    dialed += 1;
                    let _ = sw.dial(target.clone());
                    again = tokio::time::Instant::now() + Duration::from_secs(4);
                }
            }
        }
    });
    (id, rx)
}

/// The ruling's addition: a connection whose peer refuses gossipsub while
/// its identify lists it is closed, so a redial starts both ends afresh;
/// at most once a peer in 10 minutes, so a peer that always refuses drives
/// no redial loop. The refuser dials 3 times: one close, then it stays.
#[tokio::test]
async fn a_peer_refusing_gossipsub_it_lists_is_closed_once_in_ten_minutes() {
    let victim = spawn_node(strict(), |_| {});
    let (peer, conns) = refuser(victim.dial_addr(), victim.id, 3);
    until("the refuser's connections", Duration::from_secs(30), || {
        let conns = conns.clone();
        async move { *conns.borrow() >= 3 }
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let health = victim.handle.gossip_health().borrow().clone();
    assert!(health.not_supported >= 2, "{health:?}");
    assert_eq!(health.refusal_closes, 1, "one close in ten minutes: {health:?}");
    assert!(victim.handle.connected_peers().await.unwrap().contains(&peer), "the later ones stay");
}

/// One IHAVE RPC of `n` 20-byte ids on `topic`, framed: past 16 KiB from
/// about 740 ids, as rc.15 sends them whole.
fn ihave(topic: Topic, n: u32) -> Vec<u8> {
    let topics = p2p::topics::Topics::new(&p2p::provisional::network_id());
    let hash = topics.hash(topic);
    let mut msg = Vec::new();
    field(0x0a, hash.as_str().as_bytes(), &mut msg);
    for i in 0..n {
        let mut id = [0x5au8; 20];
        id[..4].copy_from_slice(&i.to_be_bytes());
        field(0x12, &id, &mut msg);
    }
    let mut control = Vec::new();
    field(0x0a, &msg, &mut control);
    let mut rpc = Vec::new();
    field(0x1a, &control, &mut rpc);
    let mut frame = Vec::new();
    varint(rpc.len(), &mut frame);
    frame.extend_from_slice(&rpc);
    frame
}

/// An older peer's IHAVE of 1,000 ids (about 22 KiB of control, in one
/// RPC as rc.15 sends it) on a stream, then a subscription on the same
/// stream. Fixed: received, and the subscription after it too. With 0.50's
/// 16 KiB receive limit (rc.15), the IHAVE closes the stream and the
/// subscription is never read.
async fn big_ihave(rc15: bool) -> bool {
    let victim = spawn_node(strict(), |c| c.gossip_as_rc15 = rc15);
    let plan = Plan(vec![
        (Duration::ZERO, ihave(Topic::Votes, 1000)),
        (Duration::from_millis(300), subscribe(Topic::Evidence)),
    ]);
    let (peer, _) = stream_opener(victim.dial_addr(), victim.id, vec![(Duration::from_millis(200), plan)]);
    tokio::time::sleep(Duration::from_secs(4)).await;
    let seen = victim.seen.lock().unwrap();
    seen.subscribed.contains(&(peer, Topic::Evidence))
}

#[tokio::test]
async fn an_older_peers_long_ihave_is_received() {
    assert!(big_ihave(false).await, "the subscription after the long IHAVE arrived");
    assert!(!big_ihave(true).await, "0.50's 16 KiB limit closed the stream at the IHAVE");
}

/// A peer that opens a gossipsub stream to `target` and writes `first`'s
/// frames; if a write fails, it opens one more stream and writes `then`'s,
/// as gossipsub's handler opens another after a failed send.
fn reopener(target: Multiaddr, target_id: PeerId, first: Plan, then: Plan) -> PeerId {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = request_response::Behaviour::with_codec(
        Streams,
        [(StreamProtocol::new("/meshsub/1.1.0"), ProtocolSupport::Full)],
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
        let (mut first, mut then) = (Some(first), Some(then));
        loop {
            match sw.select_next_some().await {
                SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == target_id => {
                    if let Some(plan) = first.take() {
                        sw.behaviour_mut().send_request(&target_id, plan);
                    }
                }
                SwarmEvent::Behaviour(request_response::Event::OutboundFailure { .. }) => {
                    if let Some(plan) = then.take() {
                        sw.behaviour_mut().send_request(&target_id, plan);
                    }
                }
                _ => {}
            }
        }
    });
    id
}

/// A frame over the receiver's frame limit (MAX_TRANSMIT_SIZE).
fn oversized_frame() -> Vec<u8> {
    let mut frame = Vec::new();
    varint(100_000, &mut frame);
    frame.resize(frame.len() + 100_000, 0);
    frame
}

/// A frame that isn't protobuf: its one field has wire type 7, which none
/// has.
fn malformed_frame() -> Vec<u8> {
    vec![0x01, 0x0f]
}

/// Ruling 2: a sender writes an RPC the receiver can't read (`bad`), then,
/// half a second later, a subscription on the same stream. Fixed: the
/// receiver drops the stream unclosed, yamux resets it, the sender's write
/// fails, and its next stream carries the subscription. rc.15: the
/// receiver closes the stream with a FIN, yamux 0.14 takes the write
/// silently, and the subscription goes nowhere. Whether the subscription
/// arrived, and the receiver's gossip health.
async fn after_a_read_error(rc15: bool, bad: Vec<u8>) -> (bool, p2p::GossipHealth) {
    let victim = spawn_node(strict(), |c| c.gossip_as_rc15 = rc15);
    let first = Plan(vec![(Duration::ZERO, bad), (Duration::from_millis(500), subscribe(Topic::Evidence))]);
    let then = Plan(vec![(Duration::ZERO, subscribe(Topic::Evidence))]);
    let peer = reopener(victim.dial_addr(), victim.id, first, then);
    let arrived = tokio::time::timeout(Duration::from_secs(6), async {
        while !victim.seen.lock().unwrap().subscribed.contains(&(peer, Topic::Evidence)) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .is_ok();
    let health = victim.handle.gossip_health().borrow().clone();
    (arrived, health)
}

#[tokio::test]
async fn after_a_frame_over_the_limit_the_senders_next_stream_carries_what_follows() {
    let (arrived, health) = after_a_read_error(false, oversized_frame()).await;
    assert!(arrived, "the subscription after the oversized frame arrived on the next stream");
    assert_eq!((health.decode_limit_errors, health.other_read_errors), (1, 0), "{health:?}");
    assert!(health.last_decode_limit_error.is_some() && health.last_other_read_error.is_none(), "{health:?}");
}

#[tokio::test]
async fn after_a_malformed_rpc_the_senders_next_stream_carries_what_follows() {
    let (arrived, health) = after_a_read_error(false, malformed_frame()).await;
    assert!(arrived, "the subscription after the malformed RPC arrived on the next stream");
    assert_eq!((health.decode_limit_errors, health.other_read_errors), (0, 1), "{health:?}");
    assert!(health.last_other_read_error.is_some() && health.last_decode_limit_error.is_none(), "{health:?}");
}

/// The decode fix: a frame within the receiver's frame limit (an older
/// peer's IHAVE of 2,990 ids, 65,825 B, under 66,560), written with more
/// frames behind it, then a subscription. Upstream measured the whole read
/// buffer, which held the frame and the 8 KiB read after it, and rejected
/// it. Fixed: all of it is read.
#[tokio::test]
async fn a_frame_near_the_limit_with_more_behind_it_is_read() {
    let victim = spawn_node(strict(), |_| {});
    let mut frames = ihave(Topic::Votes, 2990);
    assert!(frames.len() > 65_000 && frames.len() <= p2p::provisional::MAX_TRANSMIT_SIZE, "{}", frames.len());
    frames.extend(ihave(Topic::Votes, 400));
    frames.extend(subscribe(Topic::Evidence));
    let peer = reopener(victim.dial_addr(), victim.id, Plan(vec![(Duration::ZERO, frames)]), Plan(vec![]));
    until("the subscription behind the frames", Duration::from_secs(5), || async {
        victim.seen.lock().unwrap().subscribed.contains(&(peer, Topic::Evidence))
    })
    .await;
    let health = victim.handle.gossip_health().borrow().clone();
    assert_eq!(health.decode_limit_errors, 0, "{health:?}");
}

/// The decode fix: a frame declaring 100,000 B, past the frame limit, with
/// only a few bytes of it sent, errors at its prefix, before it is
/// buffered: the stream is reset, and the subscription after it arrives on
/// the sender's next stream. Upstream waited for a buffer past the limit,
/// and took the subscription for the frame's body.
#[tokio::test]
async fn a_frame_declaring_more_than_the_limit_errors_at_its_prefix() {
    let mut frame = Vec::new();
    varint(100_000, &mut frame);
    frame.extend_from_slice(&[0; 16]);
    let (arrived, health) = after_a_read_error(false, frame).await;
    assert!(arrived, "the subscription arrived on the next stream");
    assert_eq!((health.decode_limit_errors, health.other_read_errors), (1, 0), "{health:?}");
}

#[tokio::test]
async fn rc15_closes_with_a_fin_and_what_follows_goes_nowhere() {
    let (arrived, _) = after_a_read_error(true, oversized_frame()).await;
    assert!(!arrived, "rc.15's FIN close took the subscription into the void");
}

/// A gossipsub peer whose inbound streams keep every RPC they are sent
/// (each without its length prefix), and whose outbound stream writes
/// [`Plan`]s as [`Streams`] does.
#[derive(Clone)]
struct Capture(std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>);

impl libp2p::request_response::Codec for Capture {
    type Protocol = libp2p::StreamProtocol;
    type Request = Plan;
    type Response = ();
    async fn read_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T) -> std::io::Result<Plan>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        use futures::AsyncReadExt;
        let (mut buf, mut b) = (Vec::new(), [0u8; 8192]);
        loop {
            let n = io.read(&mut b).await?;
            if n == 0 {
                return futures::future::pending().await;
            }
            buf.extend_from_slice(&b[..n]);
            while let Some((len, at)) = read_varint(&buf) {
                if buf.len() < at + len {
                    break;
                }
                self.0.lock().unwrap().push(buf[at..at + len].to_vec());
                buf.drain(..at + len);
            }
        }
    }
    async fn read_response<T>(&mut self, p: &libp2p::StreamProtocol, io: &mut T) -> std::io::Result<()>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        Streams.read_response(p, io).await
    }
    async fn write_request<T>(&mut self, p: &libp2p::StreamProtocol, io: &mut T, plan: Plan) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        Streams.write_request(p, io, plan).await
    }
    async fn write_response<T>(&mut self, _: &libp2p::StreamProtocol, _: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        Ok(())
    }
}

/// A varint at the start of `b`: its value and its length.
fn read_varint(b: &[u8]) -> Option<(usize, usize)> {
    let mut v = 0usize;
    for (i, byte) in b.iter().enumerate().take(10) {
        v |= ((byte & 0x7f) as usize) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

/// A protobuf message's length-delimited fields, as (field number, bytes);
/// varint fields skipped.
fn fields(mut b: &[u8]) -> Vec<(usize, &[u8])> {
    let mut out = Vec::new();
    while let Some((key, n)) = read_varint(b) {
        b = &b[n..];
        let (v, n) = read_varint(b).expect("a field's value");
        match key & 7 {
            0 => b = &b[n..],
            2 => {
                out.push((key >> 3, &b[n..n + v]));
                b = &b[n + v..];
            }
            w => panic!("wire type {w}"),
        }
    }
    out
}

/// Ruling 4, IWANT: an older peer subscribes to votes and sends an IHAVE of
/// 1,000 ids the node lacks (about 22 KiB, in one RPC as rc.15 sends it).
/// The node reads control up to the frame, so it asks for all 1,000; sent
/// whole, as upstream does, that IWANT (about 22 KiB) is one the older
/// peer's 16 KiB limit rejects, with its stream. Fixed: IWANTs of 16 KiB at
/// most. No rc.15 half: reading control at 16 KiB, rc.15 never asks for
/// more than about 740 ids at once (the mutant sending IWANT whole is the
/// check without the split). The IWANT RPCs' sizes (all control: what
/// 0.50 counts against its limit), and the ids they ask for.
async fn iwant_for_a_long_ihave() -> (Vec<usize>, usize) {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let node = spawn_node(strict(), |_| {});
    let rpcs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = request_response::Behaviour::with_codec(
        Capture(rpcs.clone()),
        [(StreamProtocol::new("/meshsub/1.1.0"), ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(Duration::from_secs(600)),
    );
    let mut sw = Swarm::new(
        transport,
        behaviour,
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    sw.dial(node.dial_addr()).unwrap();
    let plan =
        Plan(vec![(Duration::ZERO, subscribe(Topic::Votes)), (Duration::from_millis(300), ihave(Topic::Votes, 1000))]);
    let target = node.id;
    let swarm = tokio::spawn(async move {
        let mut plan = Some(plan);
        loop {
            if let SwarmEvent::ConnectionEstablished { peer_id, .. } = sw.select_next_some().await {
                if let Some(plan) = plan.take().filter(|_| peer_id == target) {
                    sw.behaviour_mut().send_request(&target, plan);
                }
            }
        }
    });
    tokio::time::sleep(Duration::from_secs(3)).await;
    swarm.abort();
    let (mut sizes, mut ids) = (Vec::new(), 0);
    for rpc in rpcs.lock().unwrap().iter() {
        let n: usize = fields(rpc)
            .into_iter()
            .filter(|(t, _)| *t == 3)
            .flat_map(|(_, control)| fields(control))
            .filter(|(t, _)| *t == 2)
            .map(|(_, iwant)| fields(iwant).iter().filter(|(t, _)| *t == 1).count())
            .sum();
        if n > 0 {
            sizes.push(rpc.len());
            ids += n;
        }
    }
    (sizes, ids)
}

#[tokio::test]
async fn a_long_ihave_is_answered_in_iwants_an_older_peer_takes() {
    let (sizes, ids) = iwant_for_a_long_ihave().await;
    assert_eq!(ids, 1000, "every id asked for: {sizes:?}");
    assert!(sizes.len() >= 2 && sizes.iter().all(|n| *n <= 16 * 1024), "each IWANT within 16 KiB: {sizes:?}");
}

/// A gossipsub receiver that closes the streams it is sent, by their
/// number as `read_for` says: at its first frame (`Some(0)`), or after
/// reading for a while; the last it reads for good, counting frames.
#[derive(Clone)]
struct Closer {
    streams: std::sync::Arc<std::sync::atomic::AtomicU32>,
    read_for: Vec<Option<Duration>>,
    frames: std::sync::Arc<std::sync::atomic::AtomicU32>,
    hello: Vec<u8>,
}

impl libp2p::request_response::Codec for Closer {
    type Protocol = libp2p::StreamProtocol;
    type Request = ();
    type Response = ();
    async fn read_request<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T) -> std::io::Result<()>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        use futures::AsyncReadExt;
        use std::sync::atomic::Ordering;
        let k = self.streams.fetch_add(1, Ordering::Relaxed) as usize;
        let last = k + 1 >= self.read_for.len();
        let read_for = self.read_for.get(k).copied().flatten();
        let started = tokio::time::Instant::now();
        let mut b = [0u8; 4096];
        loop {
            let n = io.read(&mut b).await?;
            if n == 0 {
                return Ok(());
            }
            if last {
                self.frames.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // An error drops the stream unclosed: yamux resets it, and the
            // sender's next write fails, as at a stream lost to an error. (A
            // stream closed with a FIN, as gossipsub's own reader closes one
            // at a decode error, takes the sender's later writes silently:
            // yamux 0.14 answers data on a dropped stream with nothing.)
            if read_for.is_none_or(|d| started.elapsed() >= d) {
                return Err(std::io::Error::other("the test drops this stream"));
            }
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
        // The subscription, and again every half second: traffic that keeps
        // the target's connection task polled, as any busy connection's is
        // (gossipsub's handler asks for a new stream only when polled).
        loop {
            io.write_all(&self.hello).await?;
            io.flush().await?;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    async fn write_response<T>(&mut self, _: &libp2p::StreamProtocol, io: &mut T, _: ()) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        use futures::AsyncWriteExt;
        io.close().await
    }
}

/// A publisher whose gossip streams a receiver closes: its opens 1 to 3
/// at once, the 4th after 3 s of traffic (past the forgiveness), 5 to 7 at
/// once, and the 8th it reads for good. Fixed: the 4th's traffic forgives
/// opens 1 to 4, the 8th counts 4, the handler stays on (one connection,
/// no disable), and the votes keep reaching the receiver. rc.15: the 5th
/// open disabled the publisher's handler, and nothing reaches the last
/// stream. The frames the receiver read, its connections, and the
/// publisher's outbound disables.
async fn outbound_forgiven(rc15: bool) -> (u32, u32, u64) {
    trace();
    let publisher = spawn_node(strict(), |c| {
        c.gossip_attempts_forgiven_after = Duration::from_secs(2);
        c.gossip_as_rc15 = rc15;
    });
    let at_once = Some(Duration::ZERO);
    // The publisher's opens: 1-3 closed at once, 4 carries traffic for 3 s,
    // 5-7 closed at once, the 8th read for good.
    let read_for = vec![at_once, at_once, at_once, Some(Duration::from_secs(3)), at_once, at_once, at_once, None];
    let r = closing_receiver(&publisher, read_for);
    common::eventually("the receiver's subscription", || {
        publisher.seen.lock().unwrap().subscribed.contains(&(r.id, Topic::Votes))
    })
    .await;
    for i in 0..120u32 {
        let _ = publisher.handle.publish(Topic::Votes, vote(5, i)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    eprintln!("outbound: {} streams, {} frames", r.streams(), r.frames());
    (r.frames(), r.connections(), publisher.handle.gossip_health().borrow().disabled_outbound)
}

/// A raw gossipsub receiver ([`Closer`]) dialing `target`: it subscribes to
/// the votes on a stream of its own, closes the target's streams by number
/// as `read_for` says, and dials again whenever its connection closes.
struct Receiver {
    id: PeerId,
    frames: std::sync::Arc<std::sync::atomic::AtomicU32>,
    streams: std::sync::Arc<std::sync::atomic::AtomicU32>,
    connections: tokio::sync::watch::Receiver<u32>,
}

impl Receiver {
    /// The target's gossip streams it was sent.
    fn streams(&self) -> u32 {
        self.streams.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn frames(&self) -> u32 {
        self.frames.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn connections(&self) -> u32 {
        *self.connections.borrow()
    }
}

fn closing_receiver(target: &Node, read_for: Vec<Option<Duration>>) -> Receiver {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};
    use std::sync::atomic::AtomicU32;
    use std::sync::Arc;

    let frames = Arc::new(AtomicU32::new(0));
    let streams = Arc::new(AtomicU32::new(0));
    let codec = Closer { streams: streams.clone(), read_for, frames: frames.clone(), hello: subscribe(Topic::Votes) };
    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = ReceiverBehaviour {
        gossip: request_response::Behaviour::with_codec(
            codec,
            [(StreamProtocol::new("/meshsub/1.1.0"), ProtocolSupport::Full)],
            request_response::Config::default().with_request_timeout(Duration::from_secs(600)),
        ),
        id: request_response::Behaviour::with_codec(
            RawIdentify(identify_message(&key)),
            [(StreamProtocol::new("/ipfs/id/1.0.0"), ProtocolSupport::Inbound)],
            request_response::Config::default(),
        ),
    };
    let mut sw = Swarm::new(
        transport,
        behaviour,
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    let (addr, target_id) = (target.dial_addr(), target.id);
    sw.dial(addr.clone()).unwrap();
    let (tx, connections) = tokio::sync::watch::channel(0u32);
    tokio::spawn(async move {
        loop {
            match sw.select_next_some().await {
                SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == target_id => {
                    tx.send_modify(|n| *n += 1);
                    sw.behaviour_mut().gossip.send_request(&target_id, ());
                }
                SwarmEvent::ConnectionClosed { num_established: 0, .. } => {
                    let _ = sw.dial(addr.clone());
                }
                SwarmEvent::Behaviour(ReceiverBehaviourEvent::Gossip(request_response::Event::Message {
                    message: request_response::Message::Request { channel, .. },
                    ..
                })) => {
                    let _ = sw.behaviour_mut().gossip.send_response(channel, ());
                }
                SwarmEvent::Behaviour(ReceiverBehaviourEvent::Id(request_response::Event::Message {
                    message: request_response::Message::Request { channel, .. },
                    ..
                })) => {
                    let _ = sw.behaviour_mut().id.send_response(channel, ());
                }
                _ => {}
            }
        }
    });
    Receiver { id, frames, streams, connections }
}

#[tokio::test]
async fn an_outbound_stream_that_carried_traffic_forgives_earlier_opens() {
    let (got, connections, disabled) = outbound_forgiven(false).await;
    assert!(got > 10, "the last stream carried the votes: {got} frames");
    assert_eq!((connections, disabled), (1, 0), "the handler stayed on, on its one connection");
}

#[tokio::test]
async fn rc15_disables_the_publisher_at_its_fifth_open() {
    assert_eq!(outbound_forgiven(true).await.0, 0, "nothing reached the last stream");
}

/// H6's flood loss (ruling 4): a flood puts more than about 740 ids in a
/// topic's gossip window (3 heartbeats), so the next heartbeat's IHAVE to
/// a peer outside the mesh is over 16 KiB of control. Every receiver here
/// runs rc.15's gossipsub (0.50's 16 KiB receive limit), as the field's
/// older peers do, and is connected to the publisher alone, so every vote
/// it delivers is the publisher's copy. 13 receivers, so seven are outside
/// the publisher's mesh of six and get its IHAVEs. The publisher sends
/// [`BURST`] votes, about 30 a second, within one gossip window of its
/// 25 s heartbeat, so the IHAVEs from late in the burst on name more than
/// 740 ids (the one after it, all 1,000: about 22 KiB); after that
/// heartbeat, [`TRICKLE`] more. Fixed publisher: each IHAVE goes in RPCs
/// of 16 KiB at most, and every receiver delivers every vote. rc.15
/// publisher: the first such IHAVE closes the receiving stream with a FIN,
/// and what the publisher writes behind it is taken into a void (yamux
/// 0.14). Counted against the votes the publisher reported dropping itself
/// (a full queue, or a publish waiting past gossipsub's 5 s timeout).
///
/// The shape keeps the loss to the IHAVE path. Faster, the receivers' gate
/// refuses votes unvalidated (128 waiting per peer): a burst at full speed
/// in a debug build, about 150 a second, had each receiver refuse about 60%
/// of them. With the default ignore-flood thresholds that load graylisted
/// the publisher. With them raised, the receivers outside the mesh asked
/// for the refused votes again by IWANT and graylisted it on its gossipsub
/// score all the same, while those in the mesh, which asked for none, kept
/// it (so likely broken IWANT promises, P7). At a fixed rate under a 6 s
/// heartbeat, the window's size depended on the machine's speed.
const BURST: u32 = 1000;
/// The votes after the heartbeat that follows the burst.
const TRICKLE: u32 = 200;
/// The publisher's heartbeat: its gossip window, three of them, holds a
/// burst that takes up to 50 s.
const FLOOD_HEARTBEAT: Duration = Duration::from_secs(25);

/// The votes each receiver delivered, those outside the publisher's mesh
/// at the heartbeat after the burst and those inside, and the votes the
/// publisher reported dropping.
async fn flood_behind_ihave(rc15_publisher: bool) -> (Vec<usize>, Vec<usize>, usize) {
    let roomy = |c: &mut p2p::HostConfig| {
        c.gossip_as_rc15 = true;
        c.gossip_messages_per_sec = 100_000;
        c.gossip_burst = 100_000;
        c.gossip_slow_start_burst = 100_000;
        c.global_gossip.new_per_sec = 100_000;
        c.global_gossip.new_burst = 100_000;
        c.global_gossip.unproven_per_sec = 100_000;
        c.global_gossip.unproven_burst = 100_000;
        c.global_gossip.bytes_per_sec = u32::MAX / 2;
        c.global_gossip.byte_burst = u32::MAX / 2;
        c.global_gossip.max_pending = 100_000;
        c.global_gossip.max_pending_bytes = usize::MAX / 2;
        c.ignore_flood_threshold = 1e12;
        c.ignore_flood_threshold_unproven = 1e12;
        // No receiver finds another: each reads the publisher's copies only.
        c.kademlia = false;
    };
    let publisher = spawn_node(strict(), |c| {
        c.gossip_heartbeat = FLOOD_HEARTBEAT;
        c.gossip_as_rc15 = rc15_publisher;
    });
    let mut peers = Vec::new();
    for _ in 0..13 {
        let p = spawn_node(strict(), roomy);
        p.dial(&publisher).await;
        peers.push(p);
    }
    common::sees_subscribed(&publisher, &peers.iter().collect::<Vec<_>>(), Topic::Votes).await;
    // The receivers graft up to mesh_n_high (12), and a heartbeat prunes the
    // mesh to six. (A pruned receiver grafts again after its minute's
    // backoff, so the mesh is read again at the IHAVE.)
    let (mut grown, settle) = (false, std::time::Instant::now());
    loop {
        let n = publisher.handle.mesh_peers(Topic::Votes).await.unwrap().len();
        grown |= n > 6;
        if grown && n <= 6 {
            break;
        }
        assert!(settle.elapsed() < Duration::from_secs(60), "the publisher's mesh settles at six: {n}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let started = std::time::Instant::now();
    for i in 0..BURST {
        publisher.handle.publish(Topic::Votes, vote(6, i)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let burst = started.elapsed();
    assert!(burst < 2 * FLOOD_HEARTBEAT, "the burst within one gossip window: {burst:?}");
    // The next heartbeat's IHAVE names the whole burst.
    tokio::time::sleep(FLOOD_HEARTBEAT + Duration::from_secs(1)).await;
    let mesh = publisher.handle.mesh_peers(Topic::Votes).await.unwrap();
    for i in BURST..BURST + TRICKLE {
        publisher.handle.publish(Topic::Votes, vote(6, i)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // A heartbeat more: gossipsub reports its drops at one.
    tokio::time::sleep(FLOOD_HEARTBEAT + Duration::from_secs(1)).await;
    let health = publisher.handle.gossip_health().borrow().clone();
    eprintln!("flood: burst in {burst:?}, publisher {health:?}");
    let (mut inside, mut outside) = (Vec::new(), Vec::new());
    for p in &peers {
        let s = p.handle.peer_stats(publisher.id).await.unwrap().unwrap_or_default();
        let read = s.accepted + s.ignored + s.rejected + s.rate_limited + s.dropped + s.expired;
        let delivered = votes_from(p, 6);
        eprintln!(
            "flood: in the mesh {}: delivered {delivered}, read {read} (rate_limited {}), banned {}",
            mesh.contains(&p.id),
            s.rate_limited,
            p.banned(&publisher.id)
        );
        if mesh.contains(&p.id) { &mut inside } else { &mut outside }.push(delivered);
    }
    (outside, inside, health.queue_full_drops as usize)
}

#[tokio::test]
async fn a_flood_behind_a_long_ihave_reaches_every_older_receiver() {
    let (outside, inside, dropped) = flood_behind_ihave(false).await;
    let all = (BURST + TRICKLE) as usize;
    assert!(!outside.is_empty(), "receivers outside the mesh: {outside:?} {inside:?}");
    assert!(
        outside.iter().chain(&inside).all(|n| n + dropped >= all),
        "every receiver delivered every vote the publisher sent: {outside:?} {inside:?}, {dropped} dropped"
    );
}

#[tokio::test]
async fn rc15_drops_the_votes_behind_a_long_ihave() {
    let (outside, inside, dropped) = flood_behind_ihave(true).await;
    let all = (BURST + TRICKLE) as usize;
    assert!(
        outside.iter().any(|n| n + dropped < all),
        "outside the mesh, votes behind an IHAVE lost unreported: {outside:?} (inside {inside:?}), {dropped} dropped"
    );
}
