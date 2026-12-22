//! The address book in its shell (the peer-to-peer release, step 3, piece
//! B), in one process over `/memory`: relays and homes whose records hold
//! made-up onion addresses, which the books dial at each node's `/memory`
//! address ([`common::register_onion`]). No Tor here, so each host's onion
//! reach is given.
//!
//! A relay learns each home's own record from the home, and hands it on
//! once its feeler reached the home's onion; it has no outbound peers. A
//! home learns other homes only from relays' samples, never the relays
//! themselves, feels them out, and dials its outbound peers from what it
//! reached, at most 2 from one source; once its first records are in it
//! keeps two relays and lets the third go. A home started again on its own data
//! reloads its book and dials what it reached before, with no relay to
//! learn from. A peer the holder adds is dialed at the start and never
//! closed for the book.

mod common;

use common::*;
use node_api::config::Mode;
use node_api::ports::{Network, PeerRef};
use node_net::network::OnionReach;
use node_net::sm::address_book::{At, Book, Peer, Source, Via};
use node_net::P2pNetwork;
use p2p::{HostConfig, Identity, Keypair, Multiaddr, PeerId};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

/// A made-up onion address of its own for each `n`.
fn onion_n(n: u8) -> String {
    let c = (b'a' + n % 26) as char;
    let d = (b'a' + n / 26) as char;
    format!("/onion3/{}{}:6529", d, std::iter::repeat_n(c, 55).collect::<String>())
}

/// Peer exchange's test timings: every peer asked again each second, a
/// relay answering an asker again a second on, a home answering each ask
/// (its answer limits' hour a second), the first records' relays let go
/// after 10 s. A relay keeps a home's record only from the home, while the
/// home is connected to it: a home whose record was signed after the
/// relay's first asks, or whose record found its New slot held, is heard
/// again at the next ask, and a slow start still leaves every relay time
/// to hear every home before one is let go.
fn timings() -> node_net::exchange::Timings {
    let book_keeping = node_net::book::Keeping { first: 10, ..node_net::book::Keeping::default() };
    node_net::exchange::Timings {
        ask_every: Duration::from_secs(1),
        asker_answered_for: Duration::from_secs(1),
        answer_hour: Duration::from_secs(1),
        book_keeping,
        ..exchange_timings()
    }
}

/// A relay: a rack with the relay service on, dialing `dial`, its record
/// at onion `n`.
fn relay(name: &str, n: u8, dial: Vec<Multiaddr>) -> Node {
    let addr = memory_addr();
    let mut hc = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    hc.gossip_heartbeat = Duration::from_millis(100);
    hc.bootstrap = dial;
    let mut cfg = config(Mode::Rack);
    cfg.p2p.relay_service = true;
    let net = Arc::new(
        P2pNetwork::with_host_config(params(cfg, &tmp(name)), hc)
            .with_exchange_timings(timings())
            .with_book_addrs(book_addrs()),
    );
    let fake = Arc::new(FakeNode::default());
    net.start(fake.clone(), fake.clone()).unwrap();
    register_onion(&onion_n(n), addr.clone());
    net.set_onion_reach(OnionReach::Up { addr: onion_n(n).parse().unwrap() });
    eventually("the relay's own record", || net.own_record().is_some());
    let id = net.local_peer().unwrap();
    Node { net, fake, addr, id }
}

/// A home in `dir` with onion host key `key`, its onion host dialing
/// `relays`, its record at onion `n`, the holder's `bootstrap` entries in
/// its configuration.
fn home_in(dir: &std::path::Path, key: Keypair, n: u8, relays: &[Multiaddr], bootstrap: Vec<String>) -> Home {
    let mut cfg = config(Mode::Rack);
    cfg.p2p.bootstrap = bootstrap;
    let h = Home::in_dir(dir, key, vec![], relays.to_vec(), timings(), cfg);
    // Dialable before any record names it: a feeler that came first would
    // fail and wait its backoff.
    register_onion(&onion_n(n), h.onion_dial());
    h.net.set_onion_reach(OnionReach::Up { addr: onion_n(n).parse().unwrap() });
    h
}

fn home(name: &str, n: u8, relays: &[Multiaddr]) -> Home {
    home_in(&tmp(name), Keypair::generate_ed25519(), n, relays, vec![])
}

fn pid(p: &node_api::ports::PeerRef) -> PeerId {
    PeerId::from_str(&p.0).unwrap()
}

fn book_of(net: &P2pNetwork) -> Book {
    net.address_book().expect("a book")
}

fn tried(b: &Book, p: &PeerId) -> bool {
    b.entries.get(&Peer(*p)).is_some_and(|e| matches!(e.at, At::Tried(_)))
}

/// Whether `b` reached `p`: `p` is in Tried, or `b` counted a success for
/// it and left it in New. Books this small put the peers one source told
/// of into 8 Tried slots, and a newcomer that finds its slot held takes it
/// only on a won coin flip; one that lost stays in New, and while it is
/// connected as an outbound peer no feeler dials it again.
fn reached(b: &Book, p: &PeerId) -> bool {
    b.entries.get(&Peer(*p)).is_some_and(|e| matches!(e.at, At::Tried(_)) || e.last_success.is_some())
}

/// Two relays and three homes: every relay reaches every home (in Tried,
/// or reached and left in New by a lost coin flip: [`reached`]) and hands
/// it on, with no outbound peer of its own; every home learns the other
/// two from a relay's sample only, as relay-sourced, never a relay itself,
/// reaches them, and dials outbound peers from what it reached, at most 2
/// from one source; and once its first records are in, each home's onion
/// host keeps two of the three relays, connected to those two only.
/// Without the feelers carried out,
/// no home reaches Tried at a relay; without a relay's answer from its
/// book, no home learns another; without the outbound dials, a home's
/// outbound set stays empty, and without asking them as peers it dialed,
/// it holds none of their records; without the first records' end, a home
/// stays connected to all three relays.
#[test]
fn relays_and_homes_fill_their_books_by_feelers() {
    let r1 = relay("shell-r1", 1, vec![]);
    let r2 = relay("shell-r2", 2, vec![r1.dial_addr()]);
    let r3 = relay("shell-r3", 4, vec![r1.dial_addr()]);
    let relays = [r1.dial_addr(), r2.dial_addr(), r3.dial_addr()];
    let homes: Vec<Home> = (0..3).map(|k| home(&format!("shell-h{k}"), 10 + k, &relays)).collect();
    let ids: Vec<PeerId> = homes.iter().map(|h| pid(&h.onion())).collect();
    let relay_ids = [pid(&r1.id), pid(&r2.id), pid(&r3.id)];
    for r in [&r1, &r2, &r3] {
        eventually("every home reached by the relay's feelers", || {
            let b = book_of(&r.net);
            ids.iter().all(|h| reached(&b, h))
        });
        assert!(book_of(&r.net).outbound.is_empty(), "a relay has no outbound set");
    }
    for (k, h) in homes.iter().enumerate() {
        eventually(&format!("home {k} reached the other homes"), || {
            let b = book_of(&h.net);
            ids.iter().enumerate().filter(|(j, _)| *j != k).all(|(_, o)| reached(&b, o))
        });
        let b = book_of(&h.net);
        assert!(relay_ids.iter().all(|r| !b.entries.contains_key(&Peer(*r))), "home {k} holds no relay");
        for (j, o) in ids.iter().enumerate().filter(|(j, _)| *j != k) {
            let e = &b.entries[&Peer(*o)];
            assert_eq!(e.via, Via::Relay, "home {k} learned home {j} from a relay");
            assert!(
                matches!(e.source, Source::Peer(p) if relay_ids.contains(&p.0)),
                "home {k}'s source for home {j} is a relay: {:?}",
                e.source
            );
        }
        eventually(&format!("home {k} has outbound peers"), || !book_of(&h.net).outbound.is_empty());
        let b = book_of(&h.net);
        let mut per_source: BTreeMap<String, u32> = BTreeMap::new();
        for p in &b.outbound {
            if let Some(e) = b.entries.get(p) {
                *per_source.entry(format!("{:?}", e.source)).or_default() += 1;
            }
        }
        assert!(per_source.values().all(|n| *n <= 2), "home {k}: {per_source:?}");
        // Its outbound peers are asked as peers it dialed: their records
        // are held as such.
        let outbound: Vec<PeerId> = b.outbound.iter().map(|p| p.0).collect();
        eventually(&format!("home {k} asks its outbound peers"), || {
            outbound.iter().any(|o| {
                h.net.held_record(&PeerRef(o.to_base58())).is_some_and(|(_, s)| s == node_net::records::Source::Dialed)
            })
        });
    }
    for (k, h) in homes.iter().enumerate() {
        let me = h.onion();
        eventually(&format!("home {k} keeps two relays"), || {
            let up: BTreeSet<PeerId> =
                [&r1, &r2, &r3].iter().filter(|r| r.net.peers().contains(&me)).map(|r| pid(&r.id)).collect();
            let kept: BTreeSet<PeerId> = h.net.kept_racks().borrow().racks.iter().map(|r| r.peer).collect();
            up.len() == 2 && kept == up
        });
        // The racks kept, as the node shows them: the two connected, in
        // slots 0 and 1, kept within the run.
        let kept = h.net.kept_racks().borrow().clone();
        let [x, y] = kept.racks[..] else { panic!("home {k}: {kept:?}") };
        assert_eq!((x.slot, y.slot), (0, 1), "{kept:?}");
        for rack in [x, y] {
            assert!([&r1, &r2, &r3].iter().any(|r| pid(&r.id) == rack.peer && r.net.peers().contains(&me)), "{kept:?}");
            // The node's clock stands still here (common::NOW): kept a
            // moment before it by the book's monotonic time.
            assert!(rack.kept_at_unix <= NOW && rack.kept_at_unix + 120 >= NOW, "{kept:?} at {NOW}");
        }
    }
}

/// A home started again on its own data reloads its book (its key and
/// entries) and dials, at its start, a home it reached before: with no
/// relay listed this time, the book is all it has. Without the save at
/// the stop, or the reload, the second home dials no one.
#[test]
fn a_home_started_again_dials_what_its_book_reached() {
    let r = relay("again-r", 3, vec![]);
    let other = home("again-other", 20, &[r.dial_addr()]);
    let other_id = pid(&other.onion());
    let dir = tmp("again-home");
    let key = Keypair::generate_ed25519();
    let first = home_in(&dir, key.clone(), 21, &[r.dial_addr()], vec![]);
    eventually("the home reached the other", || tried(&book_of(&first.net), &other_id));
    let before = book_of(&first.net);
    first.net.shutdown();
    drop(first);
    let again = home_in(&dir, key, 21, &[], vec![]);
    let after = book_of(&again.net);
    assert_eq!(after.key, before.key, "the same book");
    assert!(tried(&after, &other_id), "reloaded");
    eventually("the home dials the other from its book alone", || {
        book_of(&again.net).outbound.contains(&Peer(other_id))
    });
}

/// A peer the holder lists in `p2p.bootstrap` is added to the book,
/// dialed at the start as an outbound peer and kept: never Tried's to
/// lose, never rotated out. Taken off the list, it goes at the next start.
/// Without the holder's entries, the home never dials it: it knows no
/// relay.
#[test]
fn a_peer_the_holder_adds_is_dialed_first_and_kept() {
    let friend = home("holder-friend", 30, &[]);
    let entry = format!("a friend={}", friend.onion_dial());
    let dir = tmp("holder-home");
    let key = Keypair::generate_ed25519();
    let h = home_in(&dir, key.clone(), 31, &[], vec![entry]);
    let friend_id = pid(&friend.onion());
    eventually("the holder's peer dialed as outbound", || {
        let b = book_of(&h.net);
        b.is_added(&Peer(friend_id)) && b.outbound.contains(&Peer(friend_id))
    });
    assert!(book_of(&h.net).protected(&Peer(friend_id)), "never evicted or rotated out");
    h.net.shutdown();
    drop(h);
    let off = home_in(&dir, key, 31, &[], vec![]);
    assert!(!book_of(&off.net).is_added(&Peer(friend_id)), "off the list, out of the book's added peers");
}
