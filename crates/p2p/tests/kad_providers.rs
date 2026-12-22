//! The wave relays' provider records on a rack host, end to end over
//! loopback TCP (`HostConfig::kad_provider_keys`, `p2p::providers`): a
//! Kademlia client announces itself under the relays key and under another
//! key, the way wave-net's lookup does (an ADD_PROVIDER whose addresses are
//! its external ones), and a second client looks both keys up.
//!
//! - (b) A rack given the relays key keeps that key's record, with only the
//!   address at the IP the announcer connected from, and refuses the other
//!   key's.
//! - A rack given no key (every release so far, and every host with
//!   `[p2p] wave_relay_records` off) keeps nothing and counts nothing.
//!
//! The racks are configured as a devnet's are (private addresses
//! announced), since everything here is on 127.0.0.1.

use std::time::Duration;

use futures::StreamExt;
use libp2p::core::Endpoint;
use libp2p::kad::{self, store::MemoryStore, RecordKey};
use libp2p::swarm::{ConnectionId, NetworkBehaviour, SwarmEvent};
use libp2p::{noise, tcp, yamux, StreamProtocol, Swarm};
use p2p::{AcceptAll, Host, HostConfig, HostHandle, Keypair, Multiaddr, PeerId, ProviderRecordStats};

const DEADLINE: Duration = Duration::from_secs(30);

/// A rack on loopback, as a devnet's, that keeps the provider records of
/// `keys`.
async fn rack(keys: Vec<Vec<u8>>) -> (HostHandle, PeerId, Multiaddr) {
    let mut cfg = HostConfig::rack(Keypair::generate_ed25519(), vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]);
    cfg.quic = false;
    cfg.autonat = false;
    cfg.dcutr = false;
    cfg.announce_private_addrs = true;
    cfg.bootstrap = Vec::new();
    cfg.kad_provider_keys = keys;
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    for _ in 0..100 {
        if let Some(a) = handle.listen_addrs().await.unwrap().into_iter().next() {
            return (handle, id, a);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the rack has no listen address");
}

/// A Kademlia client of the validator network, as wave-net's lookup is: no
/// identify, nothing stored for others, no timers of its own.
fn client() -> Swarm<kad::Behaviour<MemoryStore>> {
    libp2p::SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(tcp::Config::default().nodelay(true), noise::Config::new, yamux::Config::default)
        .unwrap()
        .with_behaviour(|key| {
            let mut c = kad::Config::new(StreamProtocol::new(p2p::protocols::KAD_PROTOCOL));
            c.set_record_filtering(kad::StoreInserts::FilterBoth)
                .set_periodic_bootstrap_interval(None)
                .set_provider_publication_interval(None)
                .set_query_timeout(Duration::from_secs(20));
            let local = key.public().to_peer_id();
            let mut k = kad::Behaviour::with_config(local, MemoryStore::new(local), c);
            k.set_mode(Some(kad::Mode::Client));
            k
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(30)))
        .build()
}

/// Polls `swarm` until `done` holds (checked every 50 ms).
async fn drive_until(swarm: &mut Swarm<kad::Behaviour<MemoryStore>>, what: &str, mut done: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}");
        tokio::select! {
            _ = swarm.select_next_some() => {}
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

/// Announces `swarm` under `key` at `addrs` through `rack` (its peer ID
/// and address).
fn announce(
    swarm: &mut Swarm<kad::Behaviour<MemoryStore>>,
    rack: (PeerId, &Multiaddr),
    key: &[u8],
    addrs: &[Multiaddr],
) {
    for a in addrs {
        swarm.add_external_address(a.clone());
    }
    swarm.behaviour_mut().add_address(&rack.0, rack.1.clone());
    swarm.behaviour_mut().start_providing(RecordKey::new(&key)).expect("a local provider record");
}

/// The providers of `key` the rack at `rack` answers with, each with the
/// addresses the answer carried.
async fn providers_of(rack: (PeerId, &Multiaddr), key: &[u8]) -> Vec<(PeerId, Vec<Multiaddr>)> {
    let mut s = client();
    s.behaviour_mut().add_address(&rack.0, rack.1.clone());
    let query = s.behaviour_mut().get_providers(RecordKey::new(&key));
    let mut found = Vec::new();
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let ev = tokio::time::timeout_at(deadline, s.select_next_some()).await.expect("the lookup ends");
        let SwarmEvent::Behaviour(kad::Event::OutboundQueryProgressed { id, result, step, .. }) = ev else { continue };
        if id != query {
            continue;
        }
        if let kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders { providers, .. })) = result {
            for p in providers {
                // The addresses the query holds for it: the answer's. A read;
                // nothing is dialed.
                let addrs = s
                    .behaviour_mut()
                    .handle_pending_outbound_connection(ConnectionId::new_unchecked(0), Some(p), &[], Endpoint::Dialer)
                    .unwrap_or_default();
                found.push((p, addrs));
            }
        }
        if step.last {
            return found;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rack_keeps_the_relays_key_only_at_the_source_ip() {
    let relays = p2p::chain::wave_relays_key(&p2p::ChainTag([7; 8]));
    let other = b"/6529/validator/1/0707070707070707/other".to_vec();
    let (handle, rack_id, rack_addr) = rack(vec![relays.clone()]).await;
    let mut relay = client();
    let me = *relay.local_peer_id();
    let good: Multiaddr = format!("/ip4/127.0.0.1/tcp/7201/p2p/{me}").parse().unwrap();
    let offered: Vec<Multiaddr> = [
        format!("/ip4/127.0.0.2/tcp/7201/p2p/{me}"),
        format!("/dns4/{}/tcp/7201", "a".repeat(200)),
        good.to_string(),
        format!("/ip6/::ffff:127.0.0.1/tcp/7201/p2p/{me}"),
    ]
    .iter()
    .map(|a| a.parse().unwrap())
    .collect();
    announce(&mut relay, (rack_id, &rack_addr), &relays, &offered);
    drive_until(&mut relay, "the record kept", || handle.provider_records().kept == 1).await;
    relay.behaviour_mut().start_providing(RecordKey::new(&other)).unwrap();
    drive_until(&mut relay, "the other key refused", || handle.provider_records().refused_key == 1).await;
    assert_eq!(
        handle.provider_records(),
        ProviderRecordStats { kept: 1, refused_key: 1, ..Default::default() },
        "nothing else kept, refused or evicted"
    );

    // A lookup finds the relay under the relays key, at the one address
    // at its source IP; under the other key, nothing.
    let found = providers_of((rack_id, &rack_addr), &relays).await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0], (me, vec![good]), "only the address at its source IP");
    assert!(providers_of((rack_id, &rack_addr), &other).await.is_empty());

    // Renewed in place, not counted twice.
    relay.behaviour_mut().start_providing(RecordKey::new(&relays)).unwrap();
    drive_until(&mut relay, "the renewal", || handle.provider_records().renewed == 1).await;
    assert_eq!(handle.provider_records().kept, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rack_with_no_key_keeps_nothing() {
    let relays = p2p::chain::wave_relays_key(&p2p::ChainTag([7; 8]));
    let (handle, rack_id, rack_addr) = rack(Vec::new()).await;
    let mut relay = client();
    let me = *relay.local_peer_id();
    let addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/7201/p2p/{me}").parse().unwrap();
    announce(&mut relay, (rack_id, &rack_addr), &relays, &[addr]);
    // The announcement's own query ends once the rack has answered it.
    let mut ended = false;
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !ended {
        let ev = tokio::time::timeout_at(deadline, relay.select_next_some()).await.expect("the announcement ends");
        if let SwarmEvent::Behaviour(kad::Event::OutboundQueryProgressed {
            result: kad::QueryResult::StartProviding(r),
            ..
        }) = ev
        {
            assert!(r.is_ok(), "{r:?}");
            ended = true;
        }
    }
    assert!(providers_of((rack_id, &rack_addr), &relays).await.is_empty());
    assert_eq!(handle.provider_records(), ProviderRecordStats::default());
}
