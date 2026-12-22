//! P53 8.7's keep protocol (`p2p::chain::keep`; push-design.md's keep
//! protocol, without the push): a home keeps its two kept racks, and a rack
//! sends its kept homes' block replies ahead of strangers' and outside the
//! per-block reply cap, which applies to everyone else. Each test names the
//! push-design review finding its bound answers.
//!
//! In-memory transport. The memory transport has no onion listener, so the
//! racks here count any inbound connection as one
//! (`ChainConfig::keep_over_any_inbound`), but in the test that shows a
//! keep refused off the onion listener.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use p2p::chain::{ChainRole, ChainTopics, KeepAnswer};
use p2p::{
    AcceptAll, ChainBudget, ChainConfig, ChainTag, ChainTopic, Event, Host, HostHandle, Multiaddr, PeerId, PeerStats,
    Validation,
};

const TAG: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);

/// The chain messages a host's engine got, and when.
type Got = Arc<Mutex<Vec<(Vec<u8>, Instant)>>>;

struct Node {
    handle: HostHandle,
    id: PeerId,
    addr: Multiaddr,
    got: Got,
    /// Set, the engine stops reading the chain queue: the host leaves the
    /// chain's topics at its next maintenance.
    stop: Arc<AtomicBool>,
}

impl Node {
    fn dial_addr(&self) -> Multiaddr {
        self.addr.clone().with_p2p(self.id).unwrap()
    }

    async fn dial(&self, other: &Node) {
        self.handle.dial(other.dial_addr()).await.unwrap();
        connected(&self.handle, other.id, true).await;
    }

    async fn keep(&self, rack: &Node) -> KeepAnswer {
        self.handle.keep_rack(rack.id).await.unwrap()
    }

    async fn kept_homes(&self) -> usize {
        self.handle.kept_homes().await.unwrap()
    }

    fn got_at(&self, data: &[u8]) -> Option<Instant> {
        self.got.lock().unwrap().iter().find(|(d, _)| d == data).map(|(_, t)| *t)
    }
}

/// A host on `budget` in `role`, its chain set by `tweak`.
fn spawn(budget: ChainBudget, role: ChainRole, tweak: impl FnOnce(&mut ChainConfig)) -> Node {
    let (mut cfg, addr) = memory_config();
    let mut chain = ChainConfig::new(TAG, budget);
    chain.role = role;
    chain.keep_over_any_inbound = true;
    tweak(&mut chain);
    cfg.chain = Some(chain);
    cfg.kademlia = false;
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let got = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut chain = events.take_chain().expect("a chain");
    let (h, g, s) = (handle.clone(), got.clone(), stop.clone());
    tokio::spawn(async move {
        loop {
            let e = tokio::select! {
                e = chain.recv() => e,
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    if s.load(Ordering::Relaxed) {
                        return;
                    }
                    continue;
                }
            };
            let Some(e) = e else { return };
            // Chain requests are never answered here: they stay open.
            if let Event::ChainMessage(m) = e {
                g.lock().unwrap().push((m.data.clone(), Instant::now()));
                let _ = h.chain_verdict(m.id, Validation::Accept).await;
            }
        }
    });
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    Node { handle, id, addr, got, stop }
}

fn home() -> Node {
    spawn(ChainBudget::home_onion(), ChainRole::Forwarding, |_| {})
}

/// A rack with a kept set of `cap`, on `budget`; on its own relay list.
async fn rack_with(budget: ChainBudget, cap: Option<usize>, onion_only: bool) -> Node {
    let r = spawn(budget, ChainRole::Forwarding, |c| {
        c.kept_cap = cap;
        c.keep_over_any_inbound = !onion_only;
    });
    r.handle.set_racks(vec![r.dial_addr()]).await.unwrap();
    r
}

async fn until<F: std::future::Future<Output = bool>>(what: &str, mut cond: impl FnMut() -> F) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn chain_stats(h: &HostHandle, peer: PeerId) -> PeerStats {
    h.chain_stats(peer).await.unwrap().unwrap_or_default()
}

/// Subscriptions cross the memory links within a few heartbeats.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(800)).await;
}

/// Push-design review 1, Medium 4 and Low 11; Medium 6's cap. A rack keeps
/// a home and answers kept; a second keep on the same connection adds
/// nothing; at the cap a keep is answered full and nothing is evicted. It
/// refuses a keep from a peer not subscribed to chain-block, from another
/// rack (by the relay list), off its onion listener, and a host that does
/// not run as a rack refuses every keep. An entry ends on unkeep, at the
/// peer's last connection close, and when the peer leaves chain-block; a
/// freed place is kept again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_a_rack_keeps_homes_up_to_its_cap_and_refuses_the_rest() {
    let r = rack_with(ChainBudget::rack(), Some(2), false).await;
    let (h1, h2, h3) = (home(), home(), home());
    for h in [&h1, &h2, &h3] {
        h.dial(&r).await;
    }
    settle().await;
    assert_eq!(h1.keep(&r).await, KeepAnswer::Kept);
    assert_eq!(h1.keep(&r).await, KeepAnswer::Kept, "a second keep on the same connection");
    assert_eq!(r.kept_homes().await, 1, "a second keep adds nothing");
    assert_eq!(h2.keep(&r).await, KeepAnswer::Kept);
    assert_eq!(h3.keep(&r).await, KeepAnswer::Full);
    assert_eq!(r.kept_homes().await, 2, "nothing evicted at the cap");

    // Refused: a peer not subscribed to chain-block (a publish-only host).
    let session = spawn(ChainBudget::home_session(), ChainRole::PublishOnly, |_| {});
    session.dial(&r).await;
    settle().await;
    let r2 = rack_with(ChainBudget::rack(), None, false).await;
    let list = vec![r.dial_addr(), r2.dial_addr()];
    r.handle.set_racks(list.clone()).await.unwrap();
    r2.handle.set_racks(list).await.unwrap();
    // Free a place first, so a refusal is not a full set's answer.
    r2.dial(&r).await;
    h1.handle.unkeep_rack(r.id).await.unwrap();
    until("the unkeep", || async { r.kept_homes().await == 1 }).await;
    settle().await;
    assert_eq!(session.keep(&r).await, KeepAnswer::Refused, "not subscribed");
    assert_eq!(r2.keep(&r).await, KeepAnswer::Refused, "another rack");
    // A host that does not run as a rack: no relay list names it.
    let x = spawn(ChainBudget::rack(), ChainRole::Forwarding, |_| {});
    h3.dial(&x).await;
    settle().await;
    assert_eq!(h3.keep(&x).await, KeepAnswer::Refused, "not a rack");
    // A rack that grants slots only over its onion listener: the memory
    // transport's inbound connections are not onion ones.
    let onion = rack_with(ChainBudget::rack(), None, true).await;
    h3.dial(&onion).await;
    settle().await;
    assert_eq!(h3.keep(&onion).await, KeepAnswer::Refused, "off the onion listener");
    assert_eq!(r.kept_homes().await, 1);

    // The freed place is kept again.
    assert_eq!(h3.keep(&r).await, KeepAnswer::Kept);
    assert_eq!(r.kept_homes().await, 2);
    // The last connection closes: h2's entry ends.
    h2.handle.disconnect(r.id).await.unwrap();
    until("h2's entry to end", || async { r.kept_homes().await == 1 }).await;
    // h3 leaves chain-block (its engine stops reading, and the host drops
    // the chain's topics): its entry ends.
    h3.stop.store(true, Ordering::Relaxed);
    until("h3's entry to end", || async { r.kept_homes().await == 0 }).await;
}

/// Push-design review 1, Medium 4. At a home: one keep open to a rack at a
/// time and 6 an hour; past them a keep is refused at once, with no stream
/// opened. A rack of an older release, without the protocol, answers
/// unsupported. And a keep is outside the chain requests' counts: with 2
/// chain requests open to a rack, the most a home keeps open, a keep is
/// still sent at once and answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_keeps_are_one_at_a_time_six_an_hour_and_outside_the_request_counts() {
    let r = rack_with(ChainBudget::rack(), None, false).await;
    let h = home();
    h.dial(&r).await;
    settle().await;
    // Two chain requests the rack never answers.
    for _ in 0..2 {
        let (hh, rid) = (h.handle.clone(), r.id);
        tokio::spawn(async move {
            let _ = hh.chain_request(rid, p2p::chain::ChainProtocol::Status, vec![1]).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = Instant::now();
    let (a, b) = tokio::join!(h.keep(&r), h.keep(&r));
    let took = started.elapsed();
    println!("two keeps at once: {a:?}, {b:?}, in {took:?}");
    let mut answers = [a, b];
    answers.sort_by_key(|a| *a as u8);
    assert_eq!(answers, [KeepAnswer::Kept, KeepAnswer::Refused], "one open at a time");
    assert!(took < Duration::from_secs(2), "the keep waited behind the open requests: {took:?}");
    for n in 2..=6 {
        assert_eq!(h.keep(&r).await, KeepAnswer::Kept, "keep {n} of the hour");
    }
    let started = Instant::now();
    assert_eq!(h.keep(&r).await, KeepAnswer::Refused, "the 7th keep of the hour");
    assert!(started.elapsed() < Duration::from_millis(50), "refused at once");

    // A host without the chain's keep protocol.
    let (mut cfg, addr) = memory_config();
    cfg.kademlia = false;
    let (host, plain, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let plain_id = host.local_peer_id();
    host.spawn();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    h.handle.dial(addr.with_p2p(plain_id).unwrap()).await.unwrap();
    connected(&h.handle, plain_id, true).await;
    assert_eq!(h.handle.keep_rack(plain_id).await.unwrap(), KeepAnswer::Unsupported);
    plain.shutdown().await;
}

/// A raw home: subscribes to chain-block, asks for the block `id` every
/// 50 ms from `ask_after` on, and, if `keeps`, keeps the rack over the same
/// connection ([`raw_keeper`]).
fn raw_home(rack: &Node, id: [u8; 20], ask_after: Duration, keeps: bool) -> (PeerId, Heard, Arc<Mutex<Option<u8>>>) {
    let topic = ChainTopics::new(&TAG).hash(ChainTopic::Block).into_string();
    let mut script = vec![(Duration::ZERO, subscribe_rpc(&topic)), (ask_after, iwant_rpc(&[id]))];
    script.extend((0..300).map(|_| (Duration::from_millis(50), iwant_rpc(&[id]))));
    let gossip = ChainConfig::new(TAG, ChainBudget::rack()).gossip_protocol();
    raw_keeper(rack.dial_addr(), rack.id, &gossip, p2p::chain::keep::keep_protocol(&TAG), script, keeps)
}

/// Push-design review 2, Medium 3 (IWANT replies outside the cap): answered
/// by the kept class plus the reply cap on everyone else. A rack on a slow
/// budget (40,000 B/s, about 0.4 s a copy) has the block cap of 4 s, 9
/// copies. Its mesh is full of real hosts, so the raw peers stay outside
/// it. 20 raw strangers ask for the block as soon as the rack holds it; a
/// raw home asks 0.3 s later. Kept, the home's reply goes ahead of the
/// strangers' waiting replies and outside the cap: at most the reply in
/// flight and one more go before it. Must fail: the same home not kept is
/// refused at the cap, counted in `replies_refused`, and gets no copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_a_kept_homes_reply_goes_ahead_of_strangers_and_outside_the_cap() {
    const STRANGERS: usize = 20;
    for kept in [true, false] {
        let budget = ChainBudget::new(40_000);
        assert_eq!(budget.reply_cap_bytes() / 16_600, 9, "the cap: 9 copies");
        let r = rack_with(budget, None, false).await;
        // The proposer and five more fill the rack's mesh (D_low 5 on this
        // budget), so the heartbeat grafts no raw peer.
        let fast = || spawn(ChainBudget::new(256 << 20), ChainRole::Forwarding, |_| {});
        let proposer = fast();
        let fillers: Vec<Node> = (0..5).map(|_| fast()).collect();
        proposer.dial(&r).await;
        for f in &fillers {
            f.dial(&r).await;
        }
        let rh = r.handle.clone();
        until("the rack's mesh", move || {
            let rh = rh.clone();
            async move { rh.chain_mesh_peers(ChainTopic::Block).await.unwrap().len() >= 5 }
        })
        .await;
        let data = vec![0xB0 | u8::from(kept); 16_384];
        let id: [u8; 20] = ChainTopics::new(&TAG).message_id(ChainTopic::Block, &data).0.try_into().unwrap();
        let protocol = ChainConfig::new(TAG, ChainBudget::rack()).gossip_protocol();
        // The strangers ask every 50 ms for 60 s; the rack answers each
        // one's first ask once it holds the block.
        let asks: Vec<(Duration, Vec<u8>)> =
            (0..1_200).map(|_| (Duration::from_millis(50), iwant_rpc(&[id]))).collect();
        let mut strangers = Vec::new();
        while strangers.len() < STRANGERS {
            for _ in 0..8.min(STRANGERS - strangers.len()) {
                strangers.push(raw_gossip_listener(r.dial_addr(), r.id, &protocol, asks.clone(), true));
            }
            let (rh, want) = (r.handle.clone(), strangers.len() + 6);
            until("the strangers", move || {
                let rh = rh.clone();
                async move { rh.connected_peers().await.unwrap().len() >= want }
            })
            .await;
        }
        // The home asks 8 s after its stream opens; the block goes 7.7 s in.
        let (home_id, heard, answer) = raw_home(&r, id, Duration::from_secs(8), kept);
        until("the home's stream", || async { !heard.lock().unwrap().written.is_empty() }).await;
        let opened = heard.lock().unwrap().written[0];
        if kept {
            until("the keep's answer", || async { answer.lock().unwrap().is_some() }).await;
            assert_eq!(*answer.lock().unwrap(), Some(0x01), "kept");
            assert_eq!(r.kept_homes().await, 1);
        }
        tokio::time::sleep_until((opened + Duration::from_millis(7_700)).into()).await;
        proposer.handle.publish_chain(ChainTopic::Block, data.clone()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(12)).await;
        let home_copy = heard.lock().unwrap().publishes.first().copied();
        let replies: Vec<Instant> =
            strangers.iter().filter_map(|(_, h)| h.lock().unwrap().publishes.first().copied()).collect();
        let at_rack = r.got_at(&data).expect("the block at the rack");
        let mut refused = 0;
        for (p, _) in &strangers {
            refused += chain_stats(&r.handle, *p).await.replies_refused;
        }
        let home_refused = chain_stats(&r.handle, home_id).await.replies_refused;
        let ahead = home_copy.map(|t| replies.iter().filter(|s| **s < t).count());
        println!(
            "kept: {kept}; the home's copy {:?} after the rack had the block, {ahead:?} stranger replies ahead of it; \
             {} strangers served, {refused} refused at the cap; the home refused {home_refused} times",
            home_copy.map(|t| t.saturating_duration_since(at_rack)),
            replies.len(),
        );
        assert!(replies.len() <= 9, "the cap let {} strangers' copies go", replies.len());
        assert!(refused as usize >= STRANGERS - 9, "{refused} refused at the cap");
        if kept {
            let ahead = ahead.expect("the kept home's copy");
            assert!(ahead <= 2, "{ahead} strangers' copies went ahead of the kept home's");
            assert_eq!(home_refused, 0);
        } else {
            assert_eq!(home_copy, None, "a home not kept got a copy past the cap");
            assert_eq!(home_refused, 1, "the home's reply refused at the cap");
        }
    }
}
