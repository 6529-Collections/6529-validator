//! The host's pings and the delay probe (`p2p::pinger`, `p2p::probe`), over
//! `/memory`:
//! - an unmodified libp2p-ping peer answers our probes on its one stream,
//!   and our side answers its pings;
//! - a probe that fails never counts toward a broken connection, while the
//!   pings every interval still do, as before;
//! - a probe waits where a daily vote waits: under an answer backlog on a
//!   slow uplink, with each vote set against the probes beside it, the
//!   middle over the votes is at least a quarter of the vote's wait, and no
//!   more than the round trips of the answers asked beside it;
//! - a probe asked while another is out is timed from its own write.

mod common;

use common::*;
use futures::StreamExt;
use p2p::pinger::{Behaviour as Pinger, Config as PingConfig};
use p2p::probe::PROBE_WIRE_BYTES;
use p2p::transport::{MemoryStall, MemoryUplink};
use p2p::{AcceptAll, Event, Host, HostConfig, HostHandle, Identity, Multiaddr, PeerId, SyncProtocol, Topic};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// One test at a time: the queue test times a link, and the others would
/// share the machine with it.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A raw swarm on the memory transport with `behaviour`, listening on a
/// fresh address.
fn raw_swarm<B: libp2p::swarm::NetworkBehaviour>(behaviour: B) -> (libp2p::Swarm<B>, PeerId, Multiaddr) {
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::{noise, swarm, yamux, Transport};
    let key = p2p::Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let mut sw = libp2p::Swarm::new(
        transport,
        behaviour,
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    let addr = memory_addr();
    sw.listen_on(addr.clone()).unwrap();
    (sw, id, addr)
}

/// Our pings against libp2p-ping 0.48 itself, both ways: our probes every
/// 250 ms on the one stream are answered, as are its pings every 250 ms.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unmodified_ping_peer_and_ours_answer_each_other() {
    let _one = ONE.lock().await;
    let (mut theirs, _, their_addr) =
        raw_swarm(libp2p::ping::Behaviour::new(libp2p::ping::Config::new().with_interval(Duration::from_millis(250))));
    let (mut ours, _, _) = raw_swarm(Pinger::new(PingConfig::default()));
    ours.dial(their_addr).unwrap();
    let (mut answered, mut probed) = (0, 0);
    let mut conn = None;
    let mut every = tokio::time::interval(Duration::from_millis(250));
    let end = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < end && (answered < 8 || probed < 8) {
        tokio::select! {
            e = theirs.select_next_some() => {
                if let libp2p::swarm::SwarmEvent::Behaviour(libp2p::ping::Event { result: Ok(_), .. }) = e {
                    answered += 1;
                }
            }
            e = ours.select_next_some() => match e {
                libp2p::swarm::SwarmEvent::ConnectionEstablished { peer_id, connection_id, .. } => {
                    conn = Some((peer_id, connection_id));
                }
                libp2p::swarm::SwarmEvent::Behaviour(p2p::pinger::Event { result: Ok(_), probe: true, .. }) => probed += 1,
                _ => {}
            },
            _ = every.tick() => {
                if let Some((peer, c)) = conn {
                    ours.behaviour_mut().probe(peer, c);
                }
            }
        }
    }
    assert!(probed >= 8, "our probes answered by libp2p-ping: {probed}");
    assert!(answered >= 8, "its pings answered by ours: {answered}");
}

/// A peer that takes a ping and never echoes it: a request-response
/// protocol named as ping's, whose requests are never answered.
mod silent {
    use futures::prelude::*;
    use libp2p::request_response::{self, Codec, ProtocolSupport};
    use libp2p::StreamProtocol;

    #[derive(Clone, Default)]
    pub struct Swallow;

    impl Codec for Swallow {
        type Protocol = StreamProtocol;
        type Request = Vec<u8>;
        type Response = Vec<u8>;

        async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> std::io::Result<Vec<u8>>
        where
            T: AsyncRead + Unpin + Send,
        {
            let mut b = vec![0u8; 32];
            io.read_exact(&mut b).await?;
            Ok(b)
        }

        async fn read_response<T>(&mut self, _: &StreamProtocol, _: &mut T) -> std::io::Result<Vec<u8>>
        where
            T: AsyncRead + Unpin + Send,
        {
            Ok(Vec::new())
        }

        async fn write_request<T>(&mut self, _: &StreamProtocol, _: &mut T, _: Vec<u8>) -> std::io::Result<()>
        where
            T: AsyncWrite + Unpin + Send,
        {
            Ok(())
        }

        async fn write_response<T>(&mut self, _: &StreamProtocol, _: &mut T, _: Vec<u8>) -> std::io::Result<()>
        where
            T: AsyncWrite + Unpin + Send,
        {
            Ok(())
        }
    }

    pub fn behaviour() -> request_response::Behaviour<Swallow> {
        request_response::Behaviour::with_codec(
            Swallow,
            [(StreamProtocol::new("/ipfs/ping/1.0.0"), ProtocolSupport::Inbound)],
            request_response::Config::default().with_request_timeout(std::time::Duration::from_secs(600)),
        )
    }
}

/// The broken-connection rule as before: a peer that takes our pings and
/// never echoes them has its connection closed after
/// `broken_after_ping_failures` failures in a row of the pings every
/// interval, and is reported broken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pings_that_fail_still_close_a_connection() {
    let _one = ONE.lock().await;
    let a = spawn_node(AcceptAll, |c| {
        c.ping = PingConfig::new(Duration::from_millis(200), Duration::from_millis(300), Duration::from_secs(5));
        c.broken_after_ping_failures = 3;
    });
    let (mut sw, id, _) = raw_swarm(silent::behaviour());
    sw.dial(a.addr.clone().with_p2p(a.id).unwrap()).unwrap();
    tokio::spawn(async move {
        loop {
            sw.select_next_some().await;
        }
    });
    eventually("the silent peer reported broken", || {
        a.seen.lock().unwrap().broken.iter().any(|(p, _, reason)| *p == id && reason.contains("pings in a row"))
    })
    .await;
}

/// The time a connection that stalls takes to close, as the pings' timings
/// say (`pinger::Config::closes_a_stall_within`), pinned (rc.27): at the
/// pings' 15 s (every host but a home's onion host) 65 to 80 s after the
/// stall begins, as until rc.26; at a home's onion host's 60 s, 110 to 170
/// s. A failed ping waits its 20 s; each later one opens a new stream whose
/// negotiation fails after 10 s; the host closes at its 3rd reported
/// failure, the 4th in a row (the first passes unreported).
#[test]
fn a_stall_closes_within_the_pings_bounds() {
    use p2p::provisional::{BROKEN_CONNECTION_PING_FAILURES as FAILURES, ONION_HOST_PING_INTERVAL, PING_INTERVAL};
    let s = Duration::from_secs;
    assert_eq!((PING_INTERVAL, ONION_HOST_PING_INTERVAL, FAILURES), (s(15), s(60), 3));
    assert_eq!(p2p::pinger::STREAM_NEGOTIATION_TIMEOUT, s(10));
    let every = PingConfig::default();
    assert_eq!((every.interval(), every.timeout()), (s(15), s(20)));
    assert_eq!(every.closes_a_stall_within(FAILURES), Some((s(65), s(80))));
    let onion = PingConfig::default().with_interval(ONION_HOST_PING_INTERVAL);
    assert_eq!(onion.closes_a_stall_within(FAILURES), Some((s(110), s(170))));
    assert_eq!(onion.closes_a_stall_within(0), None, "never closed");
}

/// The bounds hold on a stalled connection: the peer's memory connections
/// stall (nothing read is handed on, nothing written leaves, as a Tor
/// circuit that hangs), and the host closes its connection to it within
/// `closes_a_stall_within`, its pings every second and their echoes due in
/// half a second: 31.5 to 32.5 s, of which 30 are the three stream
/// negotiations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_connection_closes_within_the_pings_bounds() {
    let _one = ONE.lock().await;
    let ping = PingConfig::new(Duration::from_millis(500), Duration::from_secs(1), Duration::from_secs(5));
    let (earliest, latest) = ping.closes_a_stall_within(3).unwrap();
    let a = spawn_node(AcceptAll, |c| {
        c.ping = ping;
        c.broken_after_ping_failures = 3;
    });
    let stall = MemoryStall::default();
    let b = spawn_node(AcceptAll, |c| {
        c.memory_stall = Some(stall.clone());
        c.broken_after_ping_failures = 0;
    });
    b.dial(&a).await;
    eventually("connected", || a.seen.lock().unwrap().connected.contains(&b.id)).await;
    // A few pings answered first.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(a.seen.lock().unwrap().broken.is_empty());
    stall.stall_for(latest + Duration::from_secs(30));
    let started = Instant::now();
    let deadline = started + latest + Duration::from_secs(10);
    while Instant::now() < deadline && !a.seen.lock().unwrap().broken.iter().any(|(p, ..)| *p == b.id) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let took = started.elapsed();
    let broken = a.seen.lock().unwrap().broken.clone();
    assert!(broken.iter().any(|(p, _, why)| *p == b.id && why.contains("pings in a row")), "{broken:?} after {took:?}");
    // A second of slack below (a ping already out when the stall began),
    // four above (scheduling, the round trips).
    assert!(
        took + Duration::from_secs(1) >= earliest && took <= latest + Duration::from_secs(4),
        "closed after {took:?}, bounds {earliest:?} to {latest:?}"
    );
}

/// A probe that fails is a delay reading, never a failure: probes that all
/// time out on a connection whose pings every interval are answered leave
/// it up. Counted as failures, they would close it within the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probes_that_fail_never_close_a_connection() {
    let _one = ONE.lock().await;
    let a = spawn_node(AcceptAll, |c| {
        // Every probe times out at once; the interval's pings take 20 s.
        c.ping = PingConfig::new(Duration::from_secs(20), Duration::from_millis(300), Duration::from_nanos(1));
        c.broken_after_ping_failures = 2;
    });
    let b = spawn_node(AcceptAll, |_| {});
    b.dial(&a).await;
    mesh_has(&a, &[&b]).await;
    let delays = a.handle.lower_ranked_delay();
    // /peers answers are lower-ranked bytes: the probe runs while they go.
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        let _ = b.handle.request(a.id, SyncProtocol::Peers, b"records".to_vec()).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(delays.borrow().seq >= 5, "probes ran and failed: {:?}", *delays.borrow());
    assert!(a.handle.connected_peers().await.unwrap().contains(&b.id), "closed for its probes");
    assert!(a.seen.lock().unwrap().broken.is_empty());
}

const ANSWER: usize = 9_300;
const UPLINK: u64 = 62_500;

/// A memory host, the probe's base window a minute: the test's idle start
/// stays its base. `tweak` sets its link.
fn host(tweak: impl FnOnce(&mut HostConfig)) -> (Host, HostHandle, p2p::Events, PeerId, Multiaddr) {
    let addr = memory_addr();
    let mut cfg = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    cfg.gossip_heartbeat = Duration::from_millis(100);
    cfg.kademlia = false;
    cfg.probe.base_window = Duration::from_secs(60);
    cfg.probe.bucket = Duration::from_secs(1);
    tweak(&mut cfg);
    let (host, handle, events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    (host, handle, events, id, addr)
}

/// Answers each sync request `events` brings with `answer` bytes, at once.
fn answer_all(handle: HostHandle, mut events: p2p::Events, answer: usize) {
    tokio::spawn(async move {
        while let Some(e) = events.recv().await {
            if let Event::SyncRequest(r) = e {
                let h = handle.clone();
                tokio::spawn(async move {
                    let _ = h.respond(r.responder, vec![7u8; answer]).await;
                });
            }
        }
    });
}

/// What [`ask`] asked: each request answered, when it was asked and its
/// round trip; when each request still out was asked; and the switch that
/// stops the asking.
#[derive(Default)]
struct Asked {
    answered: Mutex<Vec<(Instant, Duration)>>,
    out: Mutex<Vec<Instant>>,
    stop: AtomicBool,
}

/// `asker` asks `peer` for `/peers` every `every` until told to stop,
/// without waiting for the answers.
fn ask(asker: HostHandle, peer: PeerId, every: Duration) -> Arc<Asked> {
    let asked = Arc::new(Asked::default());
    let all = asked.clone();
    tokio::spawn(async move {
        while !all.stop.load(Ordering::Relaxed) {
            let (a, all, at) = (asker.clone(), all.clone(), Instant::now());
            all.out.lock().unwrap().push(at);
            tokio::spawn(async move {
                let answered = a.request(peer, SyncProtocol::Peers, b"peers".to_vec()).await.is_ok();
                all.out.lock().unwrap().retain(|t| *t != at);
                if answered {
                    all.answered.lock().unwrap().push((at, at.elapsed()));
                }
            });
            tokio::time::sleep(every).await;
        }
    });
    asked
}

/// How far apart `a` and `b` are.
fn apart(a: Instant, b: Instant) -> Duration {
    if a > b {
        a - b
    } else {
        b - a
    }
}

/// The middle of `xs`, which isn't empty: between the two middle ones when
/// there is an even number of them.
fn median(mut xs: Vec<f64>) -> f64 {
    xs.sort_by(f64::total_cmp);
    let n = xs.len();
    if n % 2 == 1 {
        xs[n / 2]
    } else {
        (xs[n / 2 - 1] + xs[n / 2]) / 2.0
    }
}

/// A probe reading as the host published it.
#[derive(Clone, Copy, Debug)]
struct Reading {
    /// When it came.
    at: Instant,
    /// Its number in the host's count of readings (`DelayView::seq`).
    n: u64,
    /// The delay it read.
    delay: Duration,
    /// The probes the host had asked for by then, on all its connections
    /// (`DelayView::probe_bytes`).
    asked: u64,
}

/// `handle`'s probe readings of `peer`, as they come. The views are a
/// watch's, so a reading the next one replaces before the watcher wakes is
/// missed; the numbers show it. Between readings, the views where a probe
/// still out reads more than the last reading are counted.
fn readings_of(handle: &HostHandle, peer: PeerId) -> (Arc<Mutex<Vec<Reading>>>, Arc<AtomicU64>) {
    let readings: Arc<Mutex<Vec<Reading>>> = Arc::default();
    let grew = Arc::new(AtomicU64::new(0));
    let (r, g, mut delays) = (readings.clone(), grew.clone(), handle.lower_ranked_delay());
    tokio::spawn(async move {
        let (mut seen, mut last) = (0, Duration::ZERO);
        while delays.changed().await.is_ok() {
            let (d, n, bytes) = {
                let v = delays.borrow_and_update();
                (v.peers.get(&peer).copied(), v.seq, v.probe_bytes)
            };
            if n == seen {
                if d.is_some_and(|d| d > last) {
                    g.fetch_add(1, Ordering::Relaxed);
                }
                continue;
            }
            seen = n;
            if let Some(delay) = d {
                last = delay;
                // Each ask adds one PROBE_WIRE_BYTES (probe.rs, `Probe::due`).
                let asked = bytes / PROBE_WIRE_BYTES;
                r.lock().unwrap().push(Reading { at: Instant::now(), n, delay, asked });
            }
        }
    });
    (readings, grew)
}

/// A probe waits where a daily vote waits. A relay on a 62,500 B/s uplink
/// answers an asker's `/peers` requests at once, 9,300 bytes each, a little
/// faster than the link; it publishes a vote every 2 s, and probes the asker
/// every 250 ms. For each vote sent after the one before it arrived (a vote
/// that waits behind an earlier vote on gossipsub's own stream waits for
/// more than the link), the median of the probes sent within 0.75 s of it is
/// set against its wait, and against the median round trip of the answers
/// asked within 0.75 s of it. Over the votes that waited, the middle of the
/// first ratios is at least a quarter, and the middle of the second at most
/// 1. A probe that read only its own write and flush, the sender's own
/// signal, reads a few microseconds here, a ratio under 0.001; timed from
/// after the flush, as libp2p-ping times, it reads the same as ours. Between
/// readings a probe out reads more as it waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_waits_where_a_vote_waits() {
    let _one = ONE.lock().await;
    let (relay, rh, revents, rid, raddr) = host(|c| c.memory_uplink = Some(MemoryUplink::new(UPLINK)));
    relay.spawn();
    answer_all(rh.clone(), revents, ANSWER);
    let (asker, ah, mut aevents, aid, _) = host(|_| {});
    asker.spawn();
    let arrivals: Arc<Mutex<HashMap<u32, Instant>>> = Arc::default();
    {
        let arrivals = arrivals.clone();
        tokio::spawn(async move {
            while let Some(e) = aevents.recv().await {
                if let Event::Message(m) = e {
                    if m.topic == Topic::Votes && m.data.len() == 201 && m.data[0] == 0xD0 {
                        let i = u32::from_be_bytes(m.data[1..5].try_into().unwrap());
                        arrivals.lock().unwrap().entry(i).or_insert_with(Instant::now);
                    }
                }
            }
        });
    }
    ah.dial(raddr.with_p2p(rid).unwrap()).await.unwrap();
    mesh_of(&rh, &[aid]).await;
    mesh_of(&ah, &[rid]).await;
    let (readings, grew) = readings_of(&rh, aid);
    // The asker asks 7.7 times a second: 71,500 B/s of answers, so the
    // queue grows by about 0.14 s a second.
    let asked = ask(ah.clone(), rid, Duration::from_millis(130));
    // The base: a second of an idle link first, then the votes.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut sent = Vec::new();
    for i in 0..13u32 {
        let mut v = vec![0xD0; 201];
        v[1..5].copy_from_slice(&i.to_be_bytes());
        let at = Instant::now();
        rh.publish(Topic::Votes, v).await.expect("a vote goes out");
        sent.push((i, at));
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    // The asking ends 2 s after the last vote, past the 0.75 s its answers
    // are taken from; then the answers asked up to 0.75 s after it come
    // back.
    asked.stop.store(true, Ordering::Relaxed);
    let last = sent[sent.len() - 1].1 + Duration::from_millis(750);
    tokio::time::sleep(Duration::from_secs(4)).await;
    eventually("the answers asked beside the votes", || asked.out.lock().unwrap().iter().all(|t| *t > last)).await;
    let arrivals = arrivals.lock().unwrap().clone();
    let readings = readings.lock().unwrap().clone();
    // Each vote that went after the one before it arrived: when it was
    // sent, its wait and the median of the probes beside it.
    let mut pairs = Vec::new();
    for (j, &(i, at)) in sent.iter().enumerate() {
        let Some(arrived) = arrivals.get(&i) else { continue };
        if j > 0 && arrivals.get(&sent[j - 1].0).is_none_or(|before| *before > at) {
            continue;
        }
        let vote = arrived.saturating_duration_since(at);
        // The probes sent within 0.75 s of the vote (one probe is out at a
        // time, so a deep queue leaves few): a reading of delay d at t was
        // a probe sent at about t - d. One probe or vote meets more of the
        // answers ahead of it than the next: their median is what the vote
        // is set against.
        let near: Vec<f64> = readings
            .iter()
            .filter(|r| apart(r.at - r.delay, at) <= Duration::from_millis(750))
            .map(|r| r.delay.as_secs_f64())
            .collect();
        if !near.is_empty() {
            pairs.push((at, vote, Duration::from_secs_f64(median(near))));
        }
    }
    let waited: Vec<(Instant, Duration, Duration)> =
        pairs.iter().copied().filter(|(_, v, _)| *v > Duration::from_millis(200)).collect();
    let shown: Vec<(Duration, Duration)> = pairs.iter().map(|(_, v, p)| (*v, *p)).collect();
    assert!(waited.len() >= 4, "votes that waited behind the answers, with a probe beside: {shown:?}");
    // The host publishes its view every probe round: a probe out reads more
    // as it waits, before its echo comes back.
    assert!(grew.load(Ordering::Relaxed) > 0, "no view between readings read a probe out");
    // A single vote or probe meets anywhere from about one answer (0.15 s on
    // this link) to most of the backlog. In some runs on 14 November, under
    // a backlog of 2 to 3 s (the answers' own round trips), every other probe
    // read about 0.18 s, and a vote 0.23 s; in some, most votes went through
    // early and the votes' median landed low: 0.56 to 0.9 s on the macOS
    // runners, against 1.1 to 1.7 s otherwise, and the probes' median was up
    // to 3.2 times it. So each side has its own bound, both taken vote by
    // vote: the queue grows through the run, and the votes' median and the
    // probes' median can come from different parts of it.
    //
    // Below, against the votes: the probes beside each vote against its
    // wait, the middle ratio at least a quarter. A probe reads the queue a
    // vote meets, not its own write and flush, which reads under 0.001 here.
    // The middle ratio was 0.59 to 1.37 in 19 runs' logs on Windows (14 of
    // them held to one or two cores), 0.54 to 0.99 in 26 runs of this test
    // on Windows (6 held) and 0.52 to 1.04 in 40 on the macOS runners.
    let by_vote: Vec<f64> = waited.iter().map(|(_, v, p)| p.as_secs_f64() / v.as_secs_f64()).collect();
    let below = median(by_vote.clone());
    // Above, against the backlog: the probes beside each vote against the
    // round trips of the answers asked within 0.75 s of it, the middle ratio
    // at most 1. An answer crosses the same queue with 9,300 bytes against a
    // ping's 32, so a probe that read longer than the answers beside it took
    // to come back read something other than the queue. In the 19 runs'
    // logs single ratios were 0.01 to 0.80, the middle 0.42 to 0.47; the
    // middle was 0.43 to 0.51 in this test's 26 runs on Windows and 0.41 to
    // 0.46 in its 40 on macOS. A probe timed from when it was asked, while
    // another was out, reads more too (0.82 in the middle in one run, against
    // about 0.45), but stays under this bound:
    // a_probe_asked_behind_another_is_timed_from_its_own_write checks that
    // rule alone.
    let answered = asked.answered.lock().unwrap().clone();
    let by_answer: Vec<f64> = waited
        .iter()
        .filter_map(|(at, _, p)| {
            let beside: Vec<f64> = answered
                .iter()
                .filter(|(t, _)| apart(*t, *at) <= Duration::from_millis(750))
                .map(|(_, d)| d.as_secs_f64())
                .collect();
            (!beside.is_empty()).then(|| p.as_secs_f64() / median(beside))
        })
        .collect();
    assert!(by_answer.len() >= 4, "votes with answers asked beside them: {by_answer:?}");
    let above = median(by_answer.clone());
    eprintln!(
        "over {} votes, the probes beside each against its wait {below:.2} in the middle {by_vote:.2?}, \
         against the answers' round trips {above:.2} {by_answer:.2?}",
        waited.len()
    );
    assert!(below >= 0.25, "the probes beside each vote against its wait: {below:.2} in the middle: {shown:?}");
    assert!(
        above <= 1.0,
        "the probes beside each vote against the answers' round trips: {above:.2} in the middle, {by_answer:.2?}"
    );
}

/// A probe asked while another is out goes after it, timed from its own
/// write, never from when it was asked. The relay reads what the asker
/// sends 100 ms late, so no two readings come within 100 ms of each other,
/// and probes the asker every 250 ms or so while it answers the asker's
/// requests; then the asker's connections stall for 3 s. The probe out
/// during the stall went within half a second of its start and reads about
/// 2.5 s or more. Meanwhile the relay asks for more: it keeps probing a
/// connection whose probe out reads over 100 ms (`ProbeConfig::keep_over`),
/// and its count of probes asked shows it. The reading after the stalled
/// one, of the probe written as its echo came back, is under 0.5 s (a few
/// milliseconds here): the stall is over by then. Timed from the first ask
/// after the stalled probe went out, half a second later at most, it would
/// read 2 s or more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_asked_behind_another_is_timed_from_its_own_write() {
    let _one = ONE.lock().await;
    let (relay, rh, revents, rid, raddr) = host(|c| c.memory_latency = Duration::from_millis(100));
    relay.spawn();
    answer_all(rh.clone(), revents, 100);
    let stall = MemoryStall::default();
    let (asker, ah, mut aevents, aid, _) = host(|c| c.memory_stall = Some(stall.clone()));
    asker.spawn();
    tokio::spawn(async move { while aevents.recv().await.is_some() {} });
    ah.dial(raddr.with_p2p(rid).unwrap()).await.unwrap();
    mesh_of(&rh, &[aid]).await;
    mesh_of(&ah, &[rid]).await;
    let (readings, _) = readings_of(&rh, aid);
    let _asked = ask(ah.clone(), rid, Duration::from_millis(100));
    eventually("the relay probes the asker", || readings.lock().unwrap().len() >= 4).await;
    let stalled = Instant::now();
    stall.stall_for(Duration::from_secs(3));
    // Each reading: when it came (since the stall began; one that came
    // before shows 0), its number, the delay it read and the probes asked
    // by then.
    let shown = |rs: &[Reading]| -> Vec<(Duration, u64, Duration, u64)> {
        rs.iter().map(|r| (r.at.saturating_duration_since(stalled), r.n, r.delay, r.asked)).collect()
    };
    // The stalled probe's reading, the first since the stall began to read
    // 2 s or more, and the next one: the stalled probe's echo comes back at
    // about 3.1 s.
    let deadline = Instant::now() + Duration::from_secs(10);
    let (all, i) = loop {
        let all = readings.lock().unwrap().clone();
        let i = all.iter().position(|r| r.at > stalled && r.delay >= Duration::from_secs(2));
        if let Some(i) = i.filter(|i| i + 1 < all.len()) {
            break (all, i);
        }
        let since: Vec<Reading> = all.iter().copied().filter(|r| r.at > stalled).collect();
        assert!(
            Instant::now() < deadline,
            "no reading of the stall with one after it; since the stall: {:?}",
            shown(&since)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    // The reading before it (four came before the stall), it and the next.
    let three = shown(&all[i - 1..=i + 1]);
    eprintln!("the reading before the stalled one, it and the next (when, number, delay, asked): {three:?}");
    // Numbered one after another: the watcher missed none of them, so the
    // stalled reading is the stalled probe's, and the next is the probe
    // written after it.
    assert!(three.windows(2).all(|w| w[1].1 == w[0].1 + 1), "a reading around the stalled one was missed: {three:?}");
    // Two probes or more asked between the reading before and the stalled
    // one: the stalled probe and one asked while it was out, or two while it
    // was out.
    assert!(three[1].3 >= three[0].3 + 2, "no probe asked while the stalled one was out: {three:?}");
    let next = three[2].2;
    assert!(next < Duration::from_millis(500), "the probe after the stalled one read {next:?}: {three:?}");
}
