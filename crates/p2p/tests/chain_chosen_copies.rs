//! P61 3.5's chain-tx rules where they differ by host: a home's two hosts
//! keep gossipsub's forward rule (`ChainConfig::forward_to_dialers` off,
//! node-net's `chain::config_for`, a home Bootstrap's too), and keep the
//! first rule, no IDONTWANT to the peers they dialed after a first copy
//! from a peer they did not dial. What that leaves out, and what the two
//! rules cost a home's onion host (`onion_host_costs`, run by hand:
//! `--ignored --nocapture`). In-memory transport.

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use p2p::chain::{encode_list, ChainMessage, ChainTopics};
use p2p::traffic::{Traffic, TrafficCounts, CHAIN_GOSSIPSUB};
use p2p::{
    ChainBudget, ChainConfig, ChainTag, ChainTopic, Event, Host, HostHandle, Keypair, Multiaddr, PeerId, Validation,
};

const TAG: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x88]);

struct ChainNode {
    handle: HostHandle,
    id: PeerId,
    addr: Multiaddr,
    /// What its engine was handed, in order.
    got: Arc<Mutex<Vec<ChainMessage>>>,
    /// What its streams carried.
    traffic: Arc<Traffic>,
    /// Its chain configuration, as `tweak` left it.
    config: ChainConfig,
}

impl ChainNode {
    /// The copies of `data` its engine was handed, in order.
    fn copies(&self, data: &[u8]) -> Vec<ChainMessage> {
        self.got.lock().unwrap().iter().filter(|m| m.data == data).cloned().collect()
    }

    fn dial_addr(&self) -> Multiaddr {
        self.addr.clone().with_p2p(self.id).unwrap()
    }

    /// Dial `other` and wait for the connection.
    async fn dial(&self, other: &ChainNode) {
        self.handle.dial(other.dial_addr()).await.unwrap();
        connected(&self.handle, other.id, true).await;
    }
}

/// A host carrying the chain on `budget`, its chain configuration changed by
/// `tweak`, whose engine accepts every message `accept_after` after it came
/// and gives a hold copy no verdict.
fn spawn(budget: ChainBudget, accept_after: Duration, tweak: impl FnOnce(&mut ChainConfig)) -> ChainNode {
    let (mut cfg, addr) = memory_config();
    let mut config = ChainConfig::new(TAG, budget);
    tweak(&mut config);
    cfg.chain = Some(config.clone());
    // No discovery: who dials whom stays as the test says.
    cfg.kademlia = false;
    let traffic = Traffic::new();
    cfg.traffic = traffic.clone();
    let (host, handle, mut events) = Host::new(cfg, p2p::AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let got = Arc::new(Mutex::new(Vec::new()));
    let mut chain = events.take_chain().expect("a chain queue");
    let (h, g) = (handle.clone(), got.clone());
    tokio::spawn(async move {
        while let Some(e) = chain.recv().await {
            let Event::ChainMessage(m) = e else { continue };
            g.lock().unwrap().push(m.clone());
            if m.hold_only {
                continue;
            }
            let h = h.clone();
            tokio::spawn(async move {
                tokio::time::sleep(accept_after).await;
                let _ = h.chain_verdict(m.id, Validation::Accept).await;
            });
        }
    });
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    ChainNode { handle, id, addr, got, traffic, config }
}

/// A rack's host, test-sized: 256 MiB/s, so no list waits for the budget.
fn rack(accept_after: Duration) -> ChainNode {
    spawn(ChainBudget::new(256 << 20), accept_after, |_| {})
}

/// A list of `items` pool items of a transfer's size, made distinct by `n`
/// and `m`.
fn list(n: u8, m: u8, items: usize) -> Vec<u8> {
    let items: Vec<Vec<u8>> = (0..items)
        .map(|i| {
            let mut item = vec![n; 342];
            item[..2].copy_from_slice(&0x4001u16.to_be_bytes());
            item[2] = m;
            item[3] = i as u8;
            item
        })
        .collect();
    encode_list(&items)
}

fn topic(t: ChainTopic) -> String {
    ChainTopics::new(&TAG).hash(t).into_string()
}

fn protocol() -> String {
    ChainConfig::new(TAG, ChainBudget::rack()).gossip_protocol()
}

/// The ID of `data` on `t`, as an IDONTWANT carries it.
fn id_of(t: ChainTopic, data: &[u8]) -> Vec<u8> {
    p2p::message_id(&topic(t), data).0
}

/// A raw peer that dials `to`, subscribes to chain-tx and publishes each of
/// `lists` once the test lets it go (it came in, for `to`).
fn caller(to: &ChainNode, lists: &[&[u8]]) -> (PeerId, Heard) {
    raw_gossip_listener(to.dial_addr(), to.id, &protocol(), script(lists), true)
}

/// A raw peer that listens for a host to dial it (one it chose), subscribes
/// to chain-tx and publishes each of `lists` once the test lets it go.
fn listener(lists: &[&[u8]]) -> (PeerId, Multiaddr, Heard) {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let heard = Heard::default();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = request_response::Behaviour::with_codec(
        Script(script(lists), heard.clone(), true),
        [(StreamProtocol::try_from_owned(protocol()).unwrap(), ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(Duration::from_secs(600)),
    );
    let mut sw = Swarm::new(
        transport,
        behaviour,
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    let addr = memory_addr();
    sw.listen_on(addr.clone()).unwrap();
    tokio::spawn(async move {
        loop {
            if let SwarmEvent::ConnectionEstablished { peer_id, .. } = sw.select_next_some().await {
                sw.behaviour_mut().send_request(&peer_id, ());
            }
        }
    });
    (id, addr.with_p2p(id).unwrap(), heard)
}

/// Subscribe to chain-tx, then publish each of `lists` once let go.
fn script(lists: &[&[u8]]) -> Vec<(Duration, Vec<u8>)> {
    let mut s = vec![(Duration::ZERO, subscribe_rpc(&topic(ChainTopic::Tx)))];
    s.extend(lists.iter().map(|l| (GATED, publish_rpc(&topic(ChainTopic::Tx), l))));
    s
}

/// Lets a raw peer's next gated publish go.
fn go(heard: &Heard) {
    heard.lock().unwrap().go.notify_one();
}

fn was_sent(heard: &Heard, data: &[u8]) -> bool {
    heard.lock().unwrap().published.iter().any(|d| d == data)
}

fn told_dont_want(heard: &Heard, id: &[u8]) -> bool {
    heard.lock().unwrap().idontwants.iter().any(|i| i == id)
}

/// Wait until `handle`'s chain-tx mesh holds `peers`.
async fn tx_mesh(handle: &HostHandle, peers: &[PeerId]) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let mesh = handle.chain_mesh_peers(ChainTopic::Tx).await.unwrap();
        if peers.iter().all(|p| mesh.contains(p)) {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for the chain-tx mesh");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Time for a copy or an IDONTWANT that would go to reach its peer.
const SETTLE: Duration = Duration::from_millis(500);

/// Wait until `handle` has settled `n` of `peer`'s chain messages: judged,
/// or out of time for a verdict (`TX_VERDICT_TIME`, 1 s, which a loaded
/// runner can miss). Either way they no longer wait in `peer`'s window.
async fn settled(handle: &HostHandle, peer: PeerId, n: u64) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let s = handle.chain_stats(peer).await.unwrap().unwrap_or_default();
        if s.total() + s.expired >= n {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {n} verdicts on {peer}'s lists: {s:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A home's host (`forward_to_dialers` off) sends no list back to a peer
/// that dialed it and sent it first, and keeps P61 3.5's first rule: a big
/// list's first copy from y, a peer it did not dial, brings no IDONTWANT to
/// l, which it dialed, and one to z, which dialed it. A rack's budget, so the
/// mesh holds every peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_homes_host_sends_no_list_back_and_keeps_its_idontwants_from_the_peers_it_dialed() {
    let h = spawn(ChainBudget::new(256 << 20), Duration::ZERO, |c| c.forward_to_dialers = false);
    let (small, big) = (list(1, 0, 1), list(1, 1, 4));
    let (y, y_log) = caller(&h, &[small.as_slice(), big.as_slice()]);
    let (z, z_log) = caller(&h, &[]);
    let (l, l_addr, l_log) = listener(&[]);
    h.handle.dial(l_addr).await.unwrap();
    for p in [y, z, l] {
        connected(&h.handle, p, true).await;
    }
    tx_mesh(&h.handle, &[y, z, l]).await;

    go(&y_log);
    eventually("h's forward of y's list to z and l", || was_sent(&z_log, &small) && was_sent(&l_log, &small)).await;
    tokio::time::sleep(SETTLE).await;
    assert!(!was_sent(&y_log, &small), "a home's host sent a list back to a peer that dialed it");

    let id = id_of(ChainTopic::Tx, &big);
    go(&y_log);
    eventually("z's IDONTWANT for y's big list", || told_dont_want(&z_log, &id)).await;
    tokio::time::sleep(SETTLE).await;
    assert!(!told_dont_want(&l_log, &id), "an IDONTWANT to a peer the home dialed");
}

/// What a home's forward rule leaves out: n's only dialed peer is a home's
/// host h; h dialed v, a validator, and v dialed v2. A big list reaches n
/// first from x, a peer that dialed n, and n's forward is h's first copy.
/// - With h's forward back off (as built): n gets no copy from a peer it
///   dialed, so n holds the list with no clock. The list still reaches the
///   validators, and v's clock starts: v's first copy came from h, which
///   dialed it, so v sends v2 no IDONTWANT (the first rule), and v2 sends
///   its copy back to v (the second rule, on a rack).
/// - With it on: h's forward goes back to n, and n's clock starts too.
/// n's own list comes back from h only with it on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_only_dialed_peer_is_a_home_gets_no_clock_but_the_validators_do() {
    for home_forwards in [false, true] {
        let home = spawn(ChainBudget::home_onion(), Duration::ZERO, |c| c.forward_to_dialers = home_forwards);
        let (n, v, v2) = (rack(Duration::ZERO), rack(Duration::ZERO), rack(Duration::ZERO));
        n.dial(&home).await;
        home.dial(&v).await;
        v.dial(&v2).await;
        tx_mesh(&n.handle, &[home.id]).await;
        tx_mesh(&home.handle, &[n.id, v.id]).await;
        tx_mesh(&v.handle, &[home.id, v2.id]).await;
        tx_mesh(&v2.handle, &[v.id]).await;
        let relayed = list(2, u8::from(home_forwards), 4);
        let (x, x_log) = caller(&n, &[relayed.as_slice()]);
        connected(&n.handle, x, true).await;
        go(&x_log);

        eventually("v's hold copy from v2", || v.copies(&relayed).len() == 2).await;
        let at_v = v.copies(&relayed);
        assert_eq!((at_v[0].from, at_v[0].outbound, at_v[0].hold_only), (home.id, false, false), "h dialed v");
        assert_eq!((at_v[1].from, at_v[1].outbound, at_v[1].hold_only), (v2.id, true, true), "v dialed v2");
        if home_forwards {
            eventually("n's hold copy from h", || n.copies(&relayed).len() == 2).await;
            let at_n = n.copies(&relayed);
            assert_eq!((at_n[1].from, at_n[1].outbound, at_n[1].hold_only), (home.id, true, true));
        } else {
            tokio::time::sleep(2 * SETTLE).await;
            let at_n = n.copies(&relayed);
            assert_eq!(at_n.len(), 1, "n's only copies: x's, no clock");
            assert_eq!((at_n[0].from, at_n[0].outbound), (x, false));
        }

        // n's own list: h's copy back is the echo the rule costs.
        let own = list(3, u8::from(home_forwards), 1);
        let read = || chain_tx(&n.traffic.counts()).0;
        let before = read();
        n.handle.publish_chain(ChainTopic::Tx, own.clone()).await.unwrap();
        eventually("v's copy of n's own list", || !v.copies(&own).is_empty()).await;
        tokio::time::sleep(2 * SETTLE).await;
        let echo = read() - before;
        if home_forwards {
            assert!(echo >= own.len() as u64, "n's own list came back from h: {echo} bytes");
        } else {
            assert_eq!(echo, 0, "n's own list came back from a home");
        }
    }
}

/// A host's chain-tx message bytes read and written.
fn chain_tx(c: &TrafficCounts) -> (u64, u64) {
    c.gossip.get(CHAIN_GOSSIPSUB).and_then(|g| g.get("chain-tx")).copied().unwrap_or_default()
}

/// A host's chain gossip bytes written, every part, and its IDONTWANTs'.
fn chain_written(c: &TrafficCounts) -> (u64, u64) {
    let g = c.gossip.get(CHAIN_GOSSIPSUB).cloned().unwrap_or_default();
    let all = g.values().map(|(_, w)| w).sum();
    (all, g.get("IDONTWANT").map_or(0, |(_, w)| *w))
}

/// Every protocol's bytes written.
fn written(c: &TrafficCounts) -> u64 {
    c.protocols.values().map(|(_, w)| w).sum()
}

/// The P61 3.5 rules on a home's onion host and the racks around it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rules {
    /// Neither rule anywhere: draft A's chain-tx gossip.
    Before,
    /// Both rules everywhere, the onion host's forward back too.
    BackEverywhere,
    /// Both rules, the onion host's forward back off (as built).
    BackOffAtHome,
}

/// One phase's counts at the onion host, and the echo at x.
#[derive(Debug, Default)]
struct Phase {
    lists: usize,
    list_bytes: usize,
    seconds: f64,
    tx_written: u64,
    idontwant_written: u64,
    chain_written: u64,
    all_written: u64,
    accepted: u64,
    capped: u64,
    unsent: u64,
    echo_read: u64,
}

/// What P61 3.5's rules cost a home's onion host. The onion host h is on
/// `ChainBudget::home_onion()` (20,000 B/s, mesh D 3, top 4), dialed by four
/// racks and dialing none, as an onion host is dialed; the racks dial each
/// other in a ring, and x, a node that only dials out, dials every rack and
/// publishes the lists. Each engine judges a list 20 ms after it came.
/// Three phases: quiet (1 one-transfer list a second, 20 s), a burst of
/// small lists (2 transfers, 700 bytes, 25 a second for 8 s) and a burst of
/// big ones (3 transfers, 1,050 bytes, over the IDONTWANT line, 25 a second
/// for 8 s). Printed for each set of rules: h's chain-tx, IDONTWANT, chain
/// gossip and all bytes written, the lists it accepted, those accepted but
/// not forwarded (`PeerStats::late_accepted`: its forward caps, 40 lists a
/// second and a second of budget ahead, and also any verdict that came
/// after gossipsub's cache let the list go), the copies its queues dropped,
/// and the chain-tx bytes x read (its own lists coming back). This host
/// carries lists only, so the shares are of a host with no blocks, votes or
/// daily gossip: the added share is an upper bound on a real onion host's,
/// and the bytes it adds are not. "Back everywhere" is for comparison: a
/// home's hosts, its Bootstrap's too, send no list back as built.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "a measurement, run by hand with --nocapture"]
async fn onion_host_costs() {
    let mut table: BTreeMap<(usize, String), (Rules, Phase)> = BTreeMap::new();
    for rules in [Rules::Before, Rules::BackEverywhere, Rules::BackOffAtHome] {
        let chosen = rules != Rules::Before;
        let judge = Duration::from_millis(20);
        let h = spawn(ChainBudget::home_onion(), judge, |c| {
            c.chosen_copies = chosen;
            c.forward_to_dialers = rules == Rules::BackEverywhere;
        });
        let racks: Vec<ChainNode> =
            (0..4).map(|_| spawn(ChainBudget::new(256 << 20), judge, |c| c.chosen_copies = chosen)).collect();
        let x = spawn(ChainBudget::new(256 << 20), judge, |c| c.chosen_copies = chosen);
        for (i, r) in racks.iter().enumerate() {
            r.dial(&h).await;
            r.dial(&racks[(i + 1) % racks.len()]).await;
            x.dial(r).await;
        }
        let ids: Vec<PeerId> = racks.iter().map(|r| r.id).collect();
        tx_mesh(&x.handle, &ids).await;
        // h's mesh fills from the racks' grafts, up to its top.
        let deadline = tokio::time::Instant::now() + DEADLINE;
        while h.handle.chain_mesh_peers(ChainTopic::Tx).await.unwrap().len() < 3 {
            assert!(tokio::time::Instant::now() < deadline, "h's chain-tx mesh never reached D");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mesh = h.handle.chain_mesh_peers(ChainTopic::Tx).await.unwrap().len();

        let phases: [(&str, usize, usize, Duration); 3] = [
            ("1 quiet, 1-transfer lists", 20, 1, Duration::from_secs(1)),
            ("2 burst, 2-transfer lists", 200, 2, Duration::from_millis(40)),
            ("3 burst, 3-transfer lists", 200, 3, Duration::from_millis(40)),
        ];
        for (pi, (name, count, items, every)) in phases.into_iter().enumerate() {
            let stats = |h: &ChainNode, ids: Vec<PeerId>| {
                let handle = h.handle.clone();
                async move {
                    let mut sum = (0, 0, 0);
                    for p in ids {
                        let s = handle.chain_stats(p).await.unwrap().unwrap_or_default();
                        sum = (sum.0 + s.accepted, sum.1 + s.late_accepted, sum.2 + s.unsent);
                    }
                    sum
                }
            };
            let (h0, x0, s0) = (h.traffic.counts(), x.traffic.counts(), stats(&h, ids.clone()).await);
            let start = tokio::time::Instant::now();
            let mut list_bytes = 0;
            for k in 0..count {
                let l = list(40 + pi as u8, k as u8, items);
                list_bytes = l.len();
                x.handle.publish_chain(ChainTopic::Tx, l).await.unwrap();
                tokio::time::sleep_until(start + every * (k as u32 + 1)).await;
            }
            let seconds = start.elapsed().as_secs_f64();
            // A forwarded list waits 5 s in a queue at most.
            tokio::time::sleep(Duration::from_secs(6)).await;
            let (h1, x1, s1) = (h.traffic.counts(), x.traffic.counts(), stats(&h, ids.clone()).await);
            let (c0, c1) = (chain_written(&h0), chain_written(&h1));
            let phase = Phase {
                lists: count,
                list_bytes,
                seconds,
                tx_written: chain_tx(&h1).1 - chain_tx(&h0).1,
                idontwant_written: c1.1 - c0.1,
                chain_written: c1.0 - c0.0,
                all_written: written(&h1) - written(&h0),
                accepted: s1.0 - s0.0,
                capped: s1.1 - s0.1,
                unsent: s1.2 - s0.2,
                echo_read: chain_tx(&x1).0 - chain_tx(&x0).0,
            };
            println!("{rules:?} (h's mesh {mesh}) {name}: {phase:?}");
            table.insert((pi, format!("{rules:?}")), (rules, phase));
        }
    }
    println!(
        "\nphase | rules | h chain-tx written | IDONTWANT | chain gossip written | all written | tx share | added vs \
         Before | lists accepted | not forwarded (caps) | forwarded a second | unsent | x echo per list"
    );
    for pi in 0..3 {
        let before = table.get(&(pi, format!("{:?}", Rules::Before))).map(|(_, p)| p.all_written).unwrap_or(0);
        for rules in [Rules::Before, Rules::BackEverywhere, Rules::BackOffAtHome] {
            let Some((_, p)) = table.get(&(pi, format!("{rules:?}"))) else { continue };
            let share = p.tx_written as f64 / p.all_written.max(1) as f64;
            let added = (p.all_written as f64 - before as f64) / before.max(1) as f64;
            let forwarded = p.accepted.saturating_sub(p.capped) as f64 / p.seconds;
            let echo = p.echo_read as f64 / (p.lists * p.list_bytes).max(1) as f64;
            println!(
                "{} | {rules:?} | {} | {} | {} | {} | {:.1}% | {:+.1}% | {} | {} | {:.1} | {} | {:.2}",
                pi + 1,
                p.tx_written,
                p.idontwant_written,
                p.chain_written,
                p.all_written,
                100.0 * share,
                100.0 * added,
                p.accepted,
                p.capped,
                forwarded,
                p.unsent,
                echo
            );
        }
    }
}

/// A host with `chosen_copies` off (draft A's rules, its hold-copy gate
/// included; 0.28.0 has neither, and drops the copies back as duplicates)
/// takes the copies a host on P61 3.5's rules sends back without refusing
/// or scoring any: o dialed p, and o's first copy of each list came from x,
/// a peer o did not dial, so p sends each list o forwarded it back to o. At
/// o each is a duplicate: no refusal, no verdict, no score below zero; the
/// hold-copy gate makes each a hold copy. 100 lists, small and big, as fast
/// as o takes them; o forwards at most 40 a second.
///
/// x sends them a few at a time, the next few once o is done with the last:
/// a peer not yet proven on chain-tx (fewer than 16 of its lists accepted,
/// `provisional::PROVEN_AFTER_ACCEPTED`), dialed or not, may have only
/// `PendingLimits::per_unproven_key` (4) waiting for o's verdict, and o
/// refuses one past that for good. Sent all at once, the lists got in only
/// while o's verdicts kept pace, and on a loaded Windows runner they
/// didn't: the wait for all 100 timed out (Windows CI, twice on 2 Dec
/// 2026). Each wait is on what it needs, within `DEADLINE`, not on a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_before_p61_3_5_takes_the_copies_back_without_refusing_or_scoring_them() {
    let o = spawn(ChainBudget::new(256 << 20), Duration::ZERO, |c| c.chosen_copies = false);
    let p = rack(Duration::ZERO);
    o.dial(&p).await;
    tx_mesh(&o.handle, &[p.id]).await;
    tx_mesh(&p.handle, &[o.id]).await;
    let lists: Vec<Vec<u8>> = (0..100u8).map(|k| list(4, k, if k % 2 == 0 { 1 } else { 4 })).collect();
    let few = o.config.limits(ChainTopic::Tx).pending.per_unproven_key;
    let mut frames = vec![(Duration::ZERO, subscribe_rpc(&topic(ChainTopic::Tx)))];
    let delay = |k: usize| if k.is_multiple_of(few) { GATED } else { Duration::ZERO };
    frames.extend(lists.iter().enumerate().map(|(k, l)| (delay(k), publish_rpc(&topic(ChainTopic::Tx), l))));
    let (x, x_log) = raw_gossip_listener(o.dial_addr(), o.id, &protocol(), frames, true);
    connected(&o.handle, x, true).await;
    for sent in (few..lists.len() + few).step_by(few).map(|n| n.min(lists.len())) {
        go(&x_log);
        settled(&o.handle, x, sent as u64).await;
    }
    // Every list got in, none refused. One whose 1 s verdict time ran out
    // before o's engine had it (a loaded runner) is not among o's copies,
    // and x's expired counts it.
    let sx = o.handle.chain_stats(x).await.unwrap().unwrap_or_default();
    assert_eq!(sx.rate_limited, 0, "o refused some of x's lists: {sx:?}");
    let have = lists.iter().filter(|l| !o.copies(l).is_empty()).count() as u64;
    assert!(have + sx.expired >= lists.len() as u64, "o's engine has {have} of x's lists: {sx:?}");
    // p's copies back: some came, and none for a second.
    let from_p = || o.got.lock().unwrap().iter().filter(|m| m.from == p.id).count();
    let deadline = tokio::time::Instant::now() + DEADLINE;
    let (mut seen, mut since) = (0, tokio::time::Instant::now());
    loop {
        let (count, t) = (from_p(), tokio::time::Instant::now());
        if count != seen {
            (seen, since) = (count, t);
        }
        if seen > 0 && t - since >= 2 * SETTLE {
            break;
        }
        assert!(t < deadline, "timed out waiting for p's copies back ({seen} came)");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Both counts from one look, so no copy comes in between.
    let got = o.got.lock().unwrap().clone();
    let lists_back = |held: bool| {
        let back = |l: &[u8]| got.iter().any(|m| m.data == l && m.from == p.id && (m.hold_only || !held));
        lists.iter().filter(|l| back(l)).count()
    };
    let (back, held) = (lists_back(false), lists_back(true));
    assert!(back > 0, "p sent none back");
    assert_eq!(held, back, "each copy back is a hold copy at o, with no verdict");
    let s = o.handle.chain_stats(p.id).await.unwrap().unwrap_or_default();
    assert_eq!(
        (s.rate_limited, s.ignored, s.rejected, s.expired, s.replayed, s.late_rejected),
        (0, 0, 0, 0, 0, 0),
        "o refused or judged p's copies: {s:?}"
    );
    let score = o.handle.chain_peer_score(p.id).await.unwrap().unwrap_or_default();
    assert!(score >= 0.0, "p's chain score at o: {score}");
    println!("p sent {back} of 100 lists back to o; p's chain score at o {score}; o's stats for p {s:?}");
}

/// The forward cap counts the copy back (P61 3.5): on
/// a budget of 400 B/s a forwarded list's copies may run 2,000 bytes ahead
/// (five seconds of it, a list's time in the queue), and h's chain-tx mesh
/// is two peers, o and r. A big list of about 1,400 bytes from r, which h
/// dialed, goes to o alone and is forwarded; from r that dialed h it goes
/// back to r too, 2,800 bytes, and is delivered but not forwarded
/// (`PeerStats::late_accepted`). Counted as one copy, it would go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_forward_cap_counts_the_copy_back() {
    for r_dialed_h in [false, true] {
        let h = spawn(ChainBudget::new(400), Duration::ZERO, |_| {});
        let big = list(5, u8::from(r_dialed_h), 4);
        let (o, _o_log) = caller(&h, &[]);
        let (r, r_log) = if r_dialed_h {
            caller(&h, &[big.as_slice()])
        } else {
            let (r, addr, log) = listener(&[big.as_slice()]);
            h.handle.dial(addr).await.unwrap();
            (r, log)
        };
        for p in [o, r] {
            connected(&h.handle, p, true).await;
        }
        tx_mesh(&h.handle, &[o, r]).await;
        assert_eq!(h.handle.chain_mesh_peers(ChainTopic::Tx).await.unwrap().len(), 2, "h's mesh: o and r");
        go(&r_log);
        let deadline = tokio::time::Instant::now() + DEADLINE;
        let s = loop {
            let s = h.handle.chain_stats(r).await.unwrap().unwrap_or_default();
            if s.accepted == 1 {
                break s;
            }
            assert!(tokio::time::Instant::now() < deadline, "timed out waiting for h's verdict on r's list");
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let held = if r_dialed_h { "not forwarded: two copies run past the cap" } else { "forwarded: one copy fits" };
        assert_eq!(s.late_accepted, u64::from(r_dialed_h), "r dialed h: {r_dialed_h}; {held}");
    }
}

/// The forward cap counts every mesh peer when the relayer is outside the
/// mesh, as the forward goes to each of them: on the budget of
/// `the_forward_cap_counts_the_copy_back`, h's chain-tx mesh is o, which h
/// dialed (its outbound peer, so no heartbeat grafts another), and q, which
/// dialed h; r, which h dialed, subscribes last, past the mesh's low mark,
/// and stays out of it. r's big list goes to o and q, two copies, 2,800
/// bytes: delivered but not forwarded. Counted as the mesh less its
/// relayer, one copy, it would go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_forward_cap_counts_every_mesh_peer_when_the_relayer_is_outside_it() {
    let h = spawn(ChainBudget::new(400), Duration::ZERO, |_| {});
    let big = list(6, 0, 4);
    let (o, o_addr, _o_log) = listener(&[]);
    h.handle.dial(o_addr).await.unwrap();
    let (q, _q_log) = caller(&h, &[]);
    for p in [o, q] {
        connected(&h.handle, p, true).await;
    }
    tx_mesh(&h.handle, &[o, q]).await;
    let (r, r_addr, r_log) = listener(&[big.as_slice()]);
    h.handle.dial(r_addr).await.unwrap();
    connected(&h.handle, r, true).await;
    // A few heartbeats: r stays out of the mesh.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mesh = h.handle.chain_mesh_peers(ChainTopic::Tx).await.unwrap();
    assert!(mesh.len() == 2 && !mesh.contains(&r), "h's mesh is o and q alone: {mesh:?}");
    go(&r_log);
    let deadline = tokio::time::Instant::now() + DEADLINE;
    let s = loop {
        let s = h.handle.chain_stats(r).await.unwrap().unwrap_or_default();
        if s.accepted == 1 {
            break s;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for h's verdict on r's list");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(!h.handle.chain_mesh_peers(ChainTopic::Tx).await.unwrap().contains(&r), "r stayed out of the mesh");
    assert_eq!(s.late_accepted, 1, "two copies run past the cap: not forwarded");
}
