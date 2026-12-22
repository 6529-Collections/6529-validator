//! The delay probe over Tor in a running host (`p2p::probe`, "Over Tor";
//! `p2p::ceiling`), over `/memory` with its connections counted as riding
//! Tor (`HostConfig::memory_rides_tor`):
//! - the chain's sends, told to the host with `note_lower_ranked`, start the
//!   probe: 4 of the vote mesh's connections, one Tor cell a ping each every
//!   2 s; with none told, no probe runs;
//! - over Tor the view carries no clearnet reading (no gate, no halving)
//!   and the host's delay over Tor once each probed connection has its 2
//!   readings;
//! - a host without the ceiling (a home's session host beside an onion
//!   host) runs no probe at all, and nothing caps its budgets, whatever
//!   it answers; its votes go out as ever;
//! - over Tor a sync request that times out backs its protocol off for
//!   that peer, never toward a broken peer: requests in the backoff fail at
//!   once, and after it they go again; on clearnet the same timeouts break
//!   the peer (`HostConfig::sync_backoff`, the coordinator, 11 November);
//! - over Tor an answer's stream costs 4 cells beside its data
//!   (`p2p::host::ANSWER_STREAM_CELLS`), measured on the memory Arti
//!   uplink, where every flush is a cell as Arti sends it.

mod common;

use common::*;
use futures::future::BoxFuture;
use p2p::host::{BackoffDraw, ANSWER_STREAM_CELLS};
use p2p::probe::TOR_PROBE_WIRE_BYTES;
use p2p::transport::{MemoryUplink, ARTI_LINE, CELL, CELL_DATA};
use p2p::{AcceptAll, Event, Host, HostError, HostHandle, PeerId, SyncProtocol, Topic};
use std::sync::Arc;
use std::time::Duration;

/// A host riding Tor and 5 peers meshed with it: the probe's lower-ranked
/// bytes come from `note_lower_ranked` only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_chains_sends_start_the_probe_over_tor() {
    let home = spawn_node(AcceptAll, |c| {
        c.memory_rides_tor = true;
        c.probe.old_after = Duration::from_secs(1);
    });
    let peers: Vec<Node> = (0..5).map(|_| spawn_node(AcceptAll, |_| {})).collect();
    for p in &peers {
        p.dial(&home).await;
    }
    mesh_has(&home, &peers.iter().collect::<Vec<_>>()).await;
    let delays = home.handle.lower_ranked_delay();
    // Nothing told: no probe in 3 s.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let v = delays.borrow().clone();
    assert_eq!(v.probe_bytes, 0, "no lower-ranked bytes, no probe: {v:?}");
    assert_eq!(v.tor.map(|t| t.probed), Some(0), "{v:?}");
    // The chain sends to peer 0 every 250 ms for 5 s.
    let start = tokio::time::Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        home.handle.note_lower_ranked(peers[0].id, 2_048);
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let v = delays.borrow().clone();
    let tor = v.tor.expect("a Tor host's view");
    assert_eq!(tor.probed, 4, "{v:?}");
    // 4 connections every 2 s for 5 s: 3 rounds, 12 pings.
    assert!(
        (8 * TOR_PROBE_WIRE_BYTES..=16 * TOR_PROBE_WIRE_BYTES).contains(&v.probe_bytes),
        "{} bytes: {v:?}",
        v.probe_bytes
    );
    assert!(v.host.is_none() && v.peers.is_empty() && v.fast.is_empty(), "no clearnet reading: {v:?}");
    assert!(tor.delay.is_some_and(|d| d < Duration::from_millis(400)), "an idle link reads under the target: {v:?}");
    assert_eq!(v.caps, None, "no cap on an idle link: {v:?}");
}

/// A host without the ceiling (`HostConfig::ceiling` false: a home's session
/// host beside an onion host) riding Tor: told of the chain's sends, it
/// runs no probe, reads no delay and caps nothing, so the onion host's
/// queue on their shared guard never moves its rates.
///
/// Neither fix of 11 November reaches it: told of the chain's sends,
/// answering `/peers` and a lower-ranked protocol's requests, the ceiling's
/// clock a second, it still probes nothing and caps nothing, and a daily
/// vote it publishes reaches its peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_without_the_ceiling_never_probes_over_tor() {
    let home = spawn_node(AcceptAll, |c| {
        c.memory_rides_tor = true;
        c.ceiling = false;
        c.probe.old_after = Duration::from_secs(1);
        c.lower_ranked_answers = vec![SyncProtocol::History];
        c.probe.tor.ceiling.relax_every = Duration::from_secs(1);
    });
    let peers: Vec<Node> = (0..5).map(|_| spawn_node(AcceptAll, |_| {})).collect();
    for p in &peers {
        p.dial(&home).await;
    }
    mesh_has(&home, &peers.iter().collect::<Vec<_>>()).await;
    let delays = home.handle.lower_ranked_delay();
    let start = tokio::time::Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        home.handle.note_lower_ranked(peers[0].id, 2_048);
        for protocol in [SyncProtocol::Peers, SyncProtocol::History] {
            let _ = peers[1].handle.request(home.id, protocol, b"ask".to_vec()).await;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let v = delays.borrow().clone();
    assert_eq!(v.probe_bytes, 0, "no probe: {v:?}");
    assert_eq!(v.tor, None, "no probe over Tor, no ceiling: {v:?}");
    assert_eq!(v.caps, None, "nothing capped: {v:?}");
    assert!(v.host.is_none() && v.peers.is_empty(), "no clearnet reading either: {v:?}");
    let vote = payload(0xD0, Topic::Votes, 201);
    home.handle.publish(Topic::Votes, vote.clone()).await.unwrap();
    eventually("its vote reaches its peers", || {
        peers.iter().all(|p| p.messages().iter().any(|(t, d, _)| *t == Topic::Votes && *d == vote))
    })
    .await;
}

/// A pace for `/peers` answers in pieces of 2,048 bytes, each at once.
struct AtOnce;

impl p2p::codec::AnswerPace for AtOnce {
    fn piece(&self) -> usize {
        2_048
    }

    fn ready(&self, _: PeerId, _: usize, _: bool) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }
}

/// `n` bytes in whole cells, as Arti sends them.
fn cells(n: u64) -> u64 {
    n.div_ceil(CELL_DATA as u64) * CELL as u64
}

/// The least the host's uplink carried for an answer of `len` bytes on
/// `protocol` to `asker`'s request, of 6, and what the host counted for it
/// as lower-ranked wire bytes (`HostHandle::lower_ranked_wire`).
async fn answer_wire(
    asker: &HostHandle,
    home: (PeerId, &HostHandle),
    uplink: &MemoryUplink,
    protocol: SyncProtocol,
    len: u32,
) -> (u64, u64) {
    let mut least = (u64::MAX, 0);
    for _ in 0..6 {
        let (before, counted) = (uplink.written(), home.1.lower_ranked_wire());
        let answer = asker.request(home.0, protocol, len.to_be_bytes().to_vec()).await.unwrap();
        assert_eq!(answer.len(), len as usize);
        // The stream's close follows the answer.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let got = (uplink.written() - before, home.1.lower_ranked_wire() - counted);
        if got.0 < least.0 {
            least = got;
        }
    }
    least
}

/// Over Tor an answer's stream costs 4 cells beside its data
/// (`ANSWER_STREAM_CELLS`): on the memory Arti uplink, where every flush
/// is a whole 514-byte cell, a host answers its peer's requests, each
/// asking an answer of a length:
/// - whole (a sync protocol's, the chain's blocks at the merge): 300,
///   2,048 and 6,000 bytes, their data's cells and 4;
/// - in pieces of 2,048 (`/peers`, paced): 300 bytes, its cell and 4; a
///   long answer of 10,000 bytes, four pieces of 5 cells and one of 4, and
///   the stream's 4 once, 28 cells.
///
/// The four are multistream-select's header and its echo of the protocol,
/// the answer's length, the stream's close: each flushed alone. What the
/// host counts as lower-ranked wire bytes is what its uplink carried: the
/// history protocol's answers as a lower-ranked protocol's
/// (`HostConfig::lower_ranked_answers`), their data told as the chain tells
/// it, the `/peers` answers whole. A libp2p upgrade that frames answers
/// otherwise fails here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answers_stream_costs_four_cells_over_tor() {
    let uplink = MemoryUplink::arti(1_000_000, ARTI_LINE);
    let (mut cfg, addr) = memory_config();
    cfg.memory_rides_tor = true;
    cfg.memory_uplink = Some(uplink.clone());
    // No probe pings in the counts.
    cfg.ceiling = false;
    cfg.kademlia = false;
    cfg.peers_pace = Some(p2p::codec::PaceRef(std::sync::Arc::new(AtOnce)));
    cfg.lower_ranked_answers = vec![SyncProtocol::History];
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let home = host.local_peer_id();
    host.spawn();
    let h = handle.clone();
    tokio::spawn(async move {
        while let Some(ev) = events.recv().await {
            if let Event::SyncRequest(r) = ev {
                let len = u32::from_be_bytes(r.request[..4].try_into().unwrap()) as usize;
                if r.protocol == SyncProtocol::History {
                    h.note_lower_ranked(r.peer, len);
                }
                let _ = h.respond(r.responder, vec![7; len]).await;
            }
        }
    });
    let asker = spawn_node(AcceptAll, |c| c.kademlia = false);
    asker.handle.dial(addr.with_p2p(home).unwrap()).await.unwrap();
    // Identify's and the meshes' first messages out of the way.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let stream = ANSWER_STREAM_CELLS * CELL as u64;
    let home = (home, &handle);
    for len in [300u32, 2_048, 6_000] {
        let (got, counted) = answer_wire(&asker.handle, home, &uplink, SyncProtocol::History, len).await;
        assert_eq!(got, cells(u64::from(len)) + stream, "a whole answer of {len} bytes: {got} wire bytes");
        assert_eq!(counted, got, "counted as carried: {len} bytes");
    }
    let (got, counted) = answer_wire(&asker.handle, home, &uplink, SyncProtocol::Peers, 300).await;
    assert_eq!(got, cells(300) + stream, "a paced answer of 300 bytes: {got}");
    assert_eq!(counted, got, "a paced answer counted as carried");
    let (got, counted) = answer_wire(&asker.handle, home, &uplink, SyncProtocol::Peers, 10_000).await;
    assert_eq!(got, 4 * cells(2_048) + cells(10_000 - 4 * 2_048) + stream, "a long paced answer: {got}");
    assert_eq!(got, 28 * CELL as u64);
    assert_eq!(counted, got, "a long paced answer's stream counted once");
}

/// A host that takes every sync request and never answers it: each one
/// held until the host stops, so its askers time out.
fn silent_node() -> (HostHandle, PeerId, p2p::Multiaddr) {
    let (cfg, addr) = memory_config();
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Some(ev) = events.recv().await {
            if let Event::SyncRequest(r) = ev {
                held.push(r.responder);
            }
        }
    });
    (handle, id, addr)
}

/// Over Tor (the asker's own connections ride it) a sync request that
/// times out backs the protocol off for that peer: the host never counts
/// it toward a broken peer (3 in a row would close the connection), every
/// request of that protocol to it in the backoff fails at once with
/// `HostError::Backoff`, another protocol still goes, and after the backoff
/// one goes again. The backoff is the drawn one (`HostConfig::backoff_draw`
/// at its top, 3.75 s for 3). The same silent peer asked on clearnet is
/// dropped as broken after 3 timeouts, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn over_tor_a_silent_peers_timeouts_back_off_and_never_break_it() {
    let (_silent, silent_id, addr) = silent_node();
    let tor = spawn_node(AcceptAll, |c| {
        c.memory_rides_tor = true;
        c.ceiling = false;
        c.request_timeout = Duration::from_millis(500);
        c.sync_backoff = Duration::from_secs(3);
        // The draw at its top: the backoff 3.75 s, a quarter past its base.
        c.backoff_draw = BackoffDraw(Arc::new(|| 1.0));
    });
    tor.handle.dial(addr.clone().with_p2p(silent_id).unwrap()).await.unwrap();
    connected(&tor.handle, silent_id, true).await;
    let ask = |protocol| tor.handle.request(silent_id, protocol, b"ask".to_vec());
    let e = ask(SyncProtocol::Votes).await.expect_err("no answer");
    assert!(matches!(e, HostError::Request(_)), "the first times out: {e:?}");
    let start = tokio::time::Instant::now();
    for i in 0..5 {
        let e = ask(SyncProtocol::Votes).await.expect_err("backed off");
        assert!(matches!(e, HostError::Backoff { protocol: SyncProtocol::Votes, .. }), "{e:?}");
        if let (0, HostError::Backoff { left, .. }) = (i, &e) {
            assert!(*left > Duration::from_secs(3), "the drawn backoff, past its base: {left:?}");
        }
    }
    assert!(start.elapsed() < Duration::from_millis(200), "at once: {:?}", start.elapsed());
    let e = ask(SyncProtocol::Grants).await.expect_err("no answer");
    assert!(matches!(e, HostError::Request(_)), "another protocol still goes: {e:?}");
    tokio::time::sleep(Duration::from_millis(3500)).await;
    let e = ask(SyncProtocol::Votes).await.expect_err("no answer");
    assert!(matches!(e, HostError::Request(_)), "after the backoff it goes again: {e:?}");
    let stats = tor.handle.peer_stats(silent_id).await.unwrap().expect("stats");
    assert_eq!(stats.request_backoffs, 3, "{stats:?}");
    assert!(tor.seen.lock().unwrap().broken.is_empty(), "never broken over Tor");
    connected(&tor.handle, silent_id, true).await;

    let clear = spawn_node(AcceptAll, |c| c.request_timeout = Duration::from_millis(500));
    clear.handle.dial(addr.with_p2p(silent_id).unwrap()).await.unwrap();
    connected(&clear.handle, silent_id, true).await;
    for _ in 0..3 {
        let e = clear.handle.request(silent_id, SyncProtocol::Votes, b"ask".to_vec()).await.expect_err("no answer");
        assert!(matches!(e, HostError::Request(_)), "clearnet: never backed off: {e:?}");
    }
    eventually("clearnet: broken after 3 timeouts", || {
        clear.seen.lock().unwrap().broken.iter().any(|(p, ..)| *p == silent_id)
    })
    .await;
}

/// Asks `peer` for votes again and again until `until`, waiting a backoff
/// out as node-net's port does: the timeouts counted, and when `peer` was
/// first dropped as broken (from `node`'s events), if it was.
async fn ask_until(node: &Node, peer: PeerId, until: Duration) -> (u32, Option<Duration>) {
    let start = tokio::time::Instant::now();
    let mut timeouts = 0;
    while start.elapsed() < until {
        if node.seen.lock().unwrap().broken.iter().any(|(p, ..)| *p == peer) {
            return (timeouts, Some(start.elapsed()));
        }
        match node.handle.request(peer, SyncProtocol::Votes, b"ask".to_vec()).await {
            Err(HostError::Backoff { left, .. }) => tokio::time::sleep(left).await,
            Err(_) => timeouts += 1,
            Ok(_) => {}
        }
    }
    (timeouts, None)
}

/// A Tor peer that answers pings and never a sync request is dropped in
/// the end: every 5 backoffs in a row (`SYNC_BACKOFFS_TO_BROKEN`) count one
/// failure, and 3 failures break it, so after 15 timeouts. Time scaled by
/// 1/120 (the request timeout 0.5 s for 60 s, the backoff 1 s for 2
/// minutes, jittered as in production, 0.75 to 1.25 s): dropped at the
/// 15th timeout, 15 x 0.5 s and the 14 backoffs between, 18 to 25 s (21.5
/// at the mean), within 17 to 27 s; at production's timings 36 to 50
/// minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn over_tor_a_peer_that_never_answers_is_dropped_after_15_backoffs() {
    let (_silent, silent_id, addr) = silent_node();
    let tor = spawn_node(AcceptAll, |c| {
        c.memory_rides_tor = true;
        c.ceiling = false;
        c.request_timeout = Duration::from_millis(500);
        c.sync_backoff = Duration::from_secs(1);
    });
    tor.handle.dial(addr.with_p2p(silent_id).unwrap()).await.unwrap();
    connected(&tor.handle, silent_id, true).await;
    let (timeouts, dropped) = ask_until(&tor, silent_id, Duration::from_secs(40)).await;
    let at = dropped.expect("dropped as broken in the end");
    assert_eq!(timeouts, 15, "after 15 timeouts, each backed off");
    assert!(at >= Duration::from_secs(17) && at <= Duration::from_secs(27), "within 17 to 27 s: {at:?}");
}

/// An answer starts a Tor peer's run of backoffs again: a peer that times
/// out 4 times, answers once and then never again is dropped at the 15th
/// timeout after its answer, 19 in all. Without the answer's reset the 4
/// before it would count toward the first failure, and it would go at the
/// 11th after it, 15 in all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn over_tor_an_answer_starts_the_run_of_backoffs_again() {
    let (cfg, addr) = memory_config();
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let once = host.local_peer_id();
    host.spawn();
    let h = handle.clone();
    tokio::spawn(async move {
        let (mut n, mut held) = (0u32, Vec::new());
        while let Some(ev) = events.recv().await {
            if let Event::SyncRequest(r) = ev {
                n += 1;
                if n == 5 {
                    let _ = h.respond(r.responder, b"votes".to_vec()).await;
                } else {
                    held.push(r.responder);
                }
            }
        }
    });
    let tor = spawn_node(AcceptAll, |c| {
        c.memory_rides_tor = true;
        c.ceiling = false;
        c.request_timeout = Duration::from_millis(500);
        c.sync_backoff = Duration::from_secs(1);
    });
    tor.handle.dial(addr.with_p2p(once).unwrap()).await.unwrap();
    connected(&tor.handle, once, true).await;
    let (timeouts, dropped) = ask_until(&tor, once, Duration::from_secs(60)).await;
    assert!(dropped.is_some(), "dropped as broken in the end");
    assert_eq!(timeouts, 19, "4 timeouts before the answer and 15 after it");
}

/// A capped home that answers one asker slowly (on average about 0.3 s, a
/// 36 s wait at time's 1/120; every third answer 0.8 s, past the 0.5 s
/// request timeout) is never dropped: an answer between its timeouts
/// starts each run again. 30 s, an hour scaled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn over_tor_a_slow_home_that_answers_is_never_dropped() {
    let (cfg, addr) = memory_config();
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let home = host.local_peer_id();
    host.spawn();
    let h = handle.clone();
    tokio::spawn(async move {
        let mut n = 0u32;
        while let Some(ev) = events.recv().await {
            if let Event::SyncRequest(r) = ev {
                n += 1;
                let wait = if n.is_multiple_of(3) { 800 } else { 200 };
                let h = h.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                    let _ = h.respond(r.responder, b"votes".to_vec()).await;
                });
            }
        }
    });
    let tor = spawn_node(AcceptAll, |c| {
        c.memory_rides_tor = true;
        c.ceiling = false;
        c.request_timeout = Duration::from_millis(500);
        c.sync_backoff = Duration::from_secs(1);
    });
    tor.handle.dial(addr.with_p2p(home).unwrap()).await.unwrap();
    connected(&tor.handle, home, true).await;
    let (timeouts, dropped) = ask_until(&tor, home, Duration::from_secs(30)).await;
    assert_eq!(dropped, None, "never dropped");
    assert!(timeouts >= 5, "it timed out often: {timeouts}");
    connected(&tor.handle, home, true).await;
}
