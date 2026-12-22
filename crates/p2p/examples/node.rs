//! A bare host for trying the network by hand, and for measuring the binary.
//!
//! ```text
//! node rack <listen multiaddr>... [--onion <state dir>]   clearnet listener, optional onion address
//! node home <state dir> [<peer multiaddr>...]             outbound only, through Tor
//! node home-clearnet [<peer multiaddr>...]                outbound only, Tor switched off
//! ```
//!
//! It accepts every message within the topic size limits (a real node runs
//! the protocol crate's validator), prints what arrives, and answers sync
//! requests with an empty payload. Ctrl-C stops it.

use p2p::{AcceptAll, Event, Host, HostConfig, Keypair, Multiaddr};

fn usage() -> ! {
    eprintln!(
        "usage: node rack <listen>... [--onion <dir>] | node home <dir> [<peer>...] | node home-clearnet [<peer>...]"
    );
    std::process::exit(2)
}

fn addrs(args: &[String]) -> Vec<Multiaddr> {
    args.iter().map(|a| a.parse().unwrap_or_else(|e| panic!("{a}: {e}"))).collect()
}

async fn config(args: &[String]) -> HostConfig {
    match args.first().map(String::as_str) {
        Some("rack") => {
            let (listen, onion) = match args.iter().position(|a| a == "--onion") {
                Some(i) => (&args[1..i], args.get(i + 1)),
                None => (&args[1..], None),
            };
            let cfg = HostConfig::rack(Keypair::generate_ed25519(), addrs(listen));
            match onion {
                #[cfg(feature = "tor")]
                Some(dir) => {
                    // Connected first: a service on a Tor not yet connected
                    // waits for a watcher to launch it, and this host has
                    // none.
                    let tor = p2p::tor::Tor::new(&p2p::tor::TorSettings::in_dir(dir)).expect("tor");
                    tor.bootstrap().await.expect("tor bootstrap");
                    cfg.with_onion(tor, p2p::tor::OnionListen::open("validator", 4001))
                }
                #[cfg(not(feature = "tor"))]
                Some(_) => panic!("built without the tor feature"),
                None => cfg,
            }
        }
        #[cfg(feature = "tor")]
        Some("home") => {
            let dir = args.get(1).unwrap_or_else(|| usage());
            let tor = p2p::tor::Tor::new(&p2p::tor::TorSettings::in_dir(dir)).expect("tor");
            let mut cfg = HostConfig::home(tor);
            cfg.bootstrap = addrs(&args[2..]);
            cfg
        }
        Some("home-clearnet") => {
            let mut cfg = HostConfig::home_without_tor();
            cfg.bootstrap = addrs(&args[1..]);
            cfg
        }
        _ => usage(),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (host, handle, mut events) = Host::new(config(&args).await, AcceptAll).expect("host");
    for w in host.warnings() {
        eprintln!("warning: {w}");
    }
    println!("peer id {}", host.local_peer_id());
    let task = host.spawn();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            ev = events.recv() => match ev {
                Some(Event::Message(m)) => println!("{}: {} bytes", m.topic, m.data.len()),
                Some(Event::SyncRequest(r)) => {
                    println!("{} request: {} bytes", r.protocol, r.request.len());
                    let _ = handle.respond(r.responder, Vec::new()).await;
                }
                Some(Event::ListenAddr(a)) => println!("listening on {a}"),
                Some(Event::PeerConnected(p)) => println!("connected {p}"),
                Some(Event::PeerDisconnected(p)) => println!("disconnected {p}"),
                Some(Event::PeerBanned { peer, score }) => println!("banned {peer} at {score:.1}"),
                Some(Event::PeerBroken { peer, reason, .. }) => println!("broken {peer}: {reason}"),
                Some(Event::DialFailed { addr, failure, .. }) => println!("dial to {addr} failed: {}", failure.as_str()),
                Some(
                    Event::Subscribed { .. }
                    | Event::ChainMessage(_)
                    | Event::ChainRequest(_)
                    | Event::Rack(_)
                    | Event::VotePiece(_),
                ) => {}
                None => break,
            },
        }
    }
    handle.shutdown().await;
    let _ = task.await;
}
