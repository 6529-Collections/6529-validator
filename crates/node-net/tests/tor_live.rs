//! Live Tor (opt in with the `tor-live-test` feature; needs network access
//! to the Tor network, nothing else): a rack node with an onion service and
//! a home node with Tor on, each built by `P2pNetwork::new` from its
//! configuration as `validator run` builds it, each with its own Arti
//! client. The home node reaches the rack onion to onion, through no
//! clearnet address of its own; a vote crosses and a sync request is
//! answered.
//!
//! ```text
//! cargo test --release -p node-net --features tor-live-test --test tor_live -- --nocapture
//! ```

mod common;

use common::*;
use node_api::config::Mode;
use node_api::ports::{Network, PeerRef, TopicKind};
use node_api::sync::{SyncAnswer, SyncRequest};
use node_net::P2pNetwork;
use protocol::ce::TopLevel;
use std::sync::Arc;
use std::time::{Duration, Instant};

const LIVE: Duration = Duration::from_secs(900);

fn tor(rt: &tokio::runtime::Runtime, dir: &std::path::Path) -> p2p::tor::Tor {
    rt.block_on(async {
        let mut s = p2p::tor::TorSettings::in_dir(dir.join("tor"));
        s.trust_all_file_permissions = true;
        p2p::tor::Tor::new(&s)
    })
    .expect("tor client")
}

fn until(what: &str, mut cond: impl FnMut() -> bool) -> Duration {
    let t0 = Instant::now();
    while !cond() {
        assert!(t0.elapsed() < LIVE, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("{what}: {:.1} s", t0.elapsed().as_secs_f64());
    t0.elapsed()
}

#[test]
fn a_home_node_reaches_a_rack_onion_to_onion() {
    let rt = tokio::runtime::Runtime::new().unwrap();

    // The rack: Tor on, an onion service, no clearnet listener.
    let rack_dir = tmp("live-rack");
    let mut rc = config(Mode::Rack);
    rc.tor.enabled = Some(true);
    rc.p2p.onion = true;
    let mut rp = params(rc, &rack_dir);
    rp.tor = Some(tor(&rt, &rack_dir));
    let rack = P2pNetwork::new(rp).unwrap();
    let rack_fake = Arc::new(FakeNode::default());
    rack.start(rack_fake.clone(), rack_fake.clone()).unwrap();
    let rack_id = rack.local_peer().unwrap();
    let mut onion = None;
    until("the rack's onion address", || {
        onion = rack.status().announced.into_iter().find(|a| a.contains("/onion3/"));
        onion.is_some()
    });
    let onion = onion.unwrap();
    until("the rack's Tor status", || rack.status().tor_state == "READY");

    // The home node: Tor on, bootstrapping from the rack's onion address.
    let home_dir = tmp("live-home");
    let mut hc = config(Mode::Home);
    hc.tor.enabled = Some(true);
    hc.p2p.bootstrap = vec![format!("live-test={onion}/p2p/{}", rack_id.0)];
    let mut hp = params(hc, &home_dir);
    hp.tor = Some(tor(&rt, &home_dir));
    let home = P2pNetwork::new(hp).unwrap();
    let home_fake = Arc::new(FakeNode::default());
    home.start(home_fake.clone(), home_fake).unwrap();
    until("the home node connects over Tor", || home.peers().contains(&rack_id));
    let s = home.status();
    assert!(s.announced.is_empty(), "a home node announces nothing: {:?}", s.announced);
    assert!(s.warnings.iter().all(|w| !w.contains("Tor is off")), "{:?}", s.warnings);

    // A sync request and a vote, over Tor.
    let t0 = Instant::now();
    let answer = home.request(&rack_id, &SyncRequest::Proofs { from: DAY, to: DAY }, Duration::from_secs(120));
    println!("sync request over Tor: {:.1} s", t0.elapsed().as_secs_f64());
    assert_eq!(answer.unwrap(), SyncAnswer::Proofs(vec![]));
    let f = Fixture::new(&[10]);
    let v = vote(&f.keys[0], DAY, [6; 32], None, &f.nid).encode().unwrap();
    until("the votes mesh over Tor", || home.status().mesh_peers >= 1);
    until("the home node publishes", || home.publish(TopicKind::Votes, v.clone()).is_ok());
    let t0 = Instant::now();
    let mut got = false;
    while t0.elapsed() < Duration::from_secs(120) && !got {
        if let Some(node_api::ports::NetEvent::Accepted(i)) = rack.next_event(Duration::from_millis(500)) {
            got = i.ce == v;
        }
    }
    assert!(got, "the rack never got the vote");
    println!("vote over Tor: {:.1} s", t0.elapsed().as_secs_f64());
    // The rack heard it from the home node's session identity, not an address.
    let from = rack_fake.judged.lock().unwrap().last().map(|j| PeerRef(j.1.clone()));
    assert_eq!(from, home.local_peer());
    home.shutdown();
    rack.shutdown();
    drop(rt);
}

/// B63, live: a home Bootstrap (`p2p.bootstrap_service`, Tor on, no
/// clearnet address, no port forwarding) announces its onion address, and a
/// fresh home joiner that adds it reaches it over Tor: a sync request is
/// answered, and the joiner learns the Bootstrap's addresses from it
/// through the DHT the Bootstrap serves. Restarted, the Bootstrap keeps its
/// peer ID and its onion address.
#[test]
fn a_home_bootstrap_serves_a_fresh_joiner_over_tor() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let boot_dir = tmp("live-home-boot");
    let mut bc = config(Mode::Home);
    bc.tor.enabled = Some(true);
    bc.p2p.bootstrap_service = true;
    bc.p2p.replace_bootstrap = true;
    let start_boot = |rt: &tokio::runtime::Runtime| {
        let mut bp = params(bc.clone(), &boot_dir);
        bp.tor = Some(tor(rt, &boot_dir));
        let boot = P2pNetwork::new(bp).unwrap();
        let fake = Arc::new(FakeNode::default());
        boot.start(fake.clone(), fake).unwrap();
        boot
    };
    let boot = start_boot(&rt);
    let boot_id = boot.local_peer().unwrap();
    let mut onion = None;
    until("the home Bootstrap announces its onion address", || {
        onion = boot.status().announced.into_iter().find(|a| a.contains("/onion3/"));
        onion.is_some()
    });
    let onion = onion.unwrap();
    let s = boot.status();
    assert!(s.announced.iter().all(|a| a.starts_with("/onion3/")), "nothing but its onion: {:?}", s.announced);
    assert!(boot.listen_addrs().iter().all(|a| a.to_string().starts_with("/onion3/")), "no clearnet listener");

    // A fresh joiner at home adds it, as `validator peers add` would.
    let join_dir = tmp("live-home-joiner");
    let mut jc = config(Mode::Home);
    jc.tor.enabled = Some(true);
    jc.p2p.replace_bootstrap = true;
    jc.p2p.bootstrap = vec![format!("a friend={onion}/p2p/{}", boot_id.0)];
    let mut jp = params(jc, &join_dir);
    jp.tor = Some(tor(&rt, &join_dir));
    let joiner = P2pNetwork::new(jp).unwrap();
    let jf = Arc::new(FakeNode::default());
    joiner.start(jf.clone(), jf).unwrap();
    until("the joiner reaches the home Bootstrap over Tor", || joiner.peers().contains(&boot_id));
    let t0 = Instant::now();
    let answer = joiner.request(&boot_id, &SyncRequest::Proofs { from: DAY, to: DAY }, Duration::from_secs(120));
    println!("sync request to the home Bootstrap: {:.1} s", t0.elapsed().as_secs_f64());
    assert_eq!(answer.unwrap(), SyncAnswer::Proofs(vec![]));
    assert!(boot.peers().contains(&joiner.local_peer().unwrap()), "the Bootstrap took the joiner's connection");
    joiner.shutdown();

    // Restarted: the same peer ID and onion address.
    boot.shutdown();
    drop(boot);
    let boot = start_boot(&rt);
    assert_eq!(boot.local_peer(), Some(boot_id));
    until("the same onion address after a restart", || boot.status().announced.contains(&onion));
    boot.shutdown();
    drop(rt);
}
