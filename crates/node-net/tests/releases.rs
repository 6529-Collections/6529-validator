//! The signed release list on the gossip topic `releases`
//! (`docs/releases-feed.md` section 5), through real `P2pNetwork`s over
//! `/memory`: a list goes to each node's release check, never to its
//! protocol validator; a newer list signed with the trusted key crosses
//! the network, judged by every node before it forwards it; an older,
//! tampered or foreign list stops at the first node.

mod common;

use common::*;
use node_api::config::Mode;
use node_api::ports::{NetEvent, Network, PeerRef, ReleaseFeed, TopicKind, Verdict};
use node_net::P2pNetwork;
use p2p::{HostConfig, Identity};
use releases::feed::{Feed, Release, ReleaseFile};
use releases::Held;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SECRET: [u8; 32] = [0x52; 32];

/// A release check: the real list check with a test key (and the test
/// post-quantum key for the co-signature), the sequence floor, and a record
/// of what it judged.
struct Check {
    key: [u8; 65],
    held: Mutex<u64>,
    seen: Mutex<Vec<(u64, Verdict, String)>>,
}

impl ReleaseFeed for Check {
    fn offer(&self, envelope: &[u8], from: &PeerRef) -> Verdict {
        let held = releases::envelope::decode(envelope)
            .ok()
            .and_then(|(j, s)| Held::verify(j, s, releases::testing::trust(&[self.key])).ok());
        let (seq, verdict) = match held {
            None => (0, Verdict::Reject),
            Some(h) => {
                let mut floor = self.held.lock().unwrap();
                let v = match h.feed.sequence.cmp(&*floor) {
                    std::cmp::Ordering::Greater => {
                        *floor = h.feed.sequence;
                        Verdict::Accept
                    }
                    std::cmp::Ordering::Equal => Verdict::Ignore,
                    std::cmp::Ordering::Less => Verdict::Reject,
                };
                (h.feed.sequence, v)
            }
        };
        self.seen.lock().unwrap().push((seq, verdict, from.0.clone()));
        verdict
    }
}

fn list(sequence: u64) -> Vec<u8> {
    let f = Feed {
        format: 1,
        sequence,
        published: "2026-11-02T12:00:00Z".into(),
        download_page: None,
        min_supported: None,
        deadline: None,
        deadline_reason: None,
        unsafe_versions: vec![],
        checkpoints: vec![],
        beacon_checkpoint: None,
        backup_duty: None,
        rule_starts: vec![],
        content: None,
        releases: vec![Release {
            version: "0.1.0-rc.5".into(),
            channel: "test".into(),
            severity: None,
            reason: None,
            date: "2026-11-02".into(),
            commit: "a10aa4e53aa578d58335ba89d258bedd46b5c81f".into(),
            software_id: format!("0x{}", releases::hex(&[5; 32])),
            notes: "The update check.".into(),
            notes_url: None,
            files: vec![ReleaseFile { name: "SHA256SUMS".into(), size: 1119, sha256: releases::hex(&[1; 32]) }],
        }],
    };
    // Co-signed with the test post-quantum key, as 6529 co-signs each list.
    let json = releases::testing::co_signed(&f.canonical());
    let sig = keys::eip712::sign_prehash(&SECRET, &releases::digest(&json)).unwrap();
    let address = keys::eip712::address_of_secret(&SECRET).unwrap().to_string();
    releases::envelope::encode(&json, &releases::SigFile::new(&address, &sig).to_bytes())
}

/// A memory node whose release check is `check`, set before it starts.
fn node_with(name: &str, check: Arc<Check>) -> Node {
    let addr = memory_addr();
    let mut hc = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    hc.gossip_heartbeat = Duration::from_millis(100);
    let dir = tmp(name);
    let net = Arc::new(P2pNetwork::with_host_config(params(config(Mode::Rack), &dir), hc));
    net.set_release_feed(check);
    let fake = Arc::new(FakeNode::default());
    net.start(fake.clone(), fake.clone()).unwrap();
    let id = net.local_peer().unwrap();
    Node { net, fake, addr, id }
}

fn check() -> Arc<Check> {
    Arc::new(Check {
        key: keys::eip712::public_key_of_secret(&SECRET).unwrap(),
        held: Mutex::new(0),
        seen: Mutex::default(),
    })
}

#[test]
fn a_newer_signed_list_crosses_the_network_and_nothing_else_does() {
    let (ca, cb, cc) = (check(), check(), check());
    let (a, b, c) = (node_with("rel-a", ca.clone()), node_with("rel-b", cb.clone()), node_with("rel-c", cc.clone()));
    b.dial(&a);
    c.dial(&b);
    eventually("connections", || b.net.peers().len() == 2 && a.net.peers().len() == 1 && c.net.peers().len() == 1);

    // a passes a list on: b judges it and forwards it, c judges it.
    let new = list(1_793_620_800);
    publish(&a, TopicKind::Releases, &new);
    eventually("c holds the list", || *cc.held.lock().unwrap() == 1_793_620_800);
    assert_eq!(cb.seen.lock().unwrap()[0], (1_793_620_800, Verdict::Accept, a.id.0.clone()));
    assert_eq!(cc.seen.lock().unwrap()[0], (1_793_620_800, Verdict::Accept, b.id.0.clone()), "c heard it from b");

    // An older list, a tampered one and junk: b refuses each; c sees none.
    let old = list(1_793_000_000);
    let mut tampered = list(1_793_700_000);
    let at = tampered.len() / 2;
    tampered[at] ^= 1;
    for m in [&old, &tampered] {
        publish(&a, TopicKind::Releases, m);
    }
    assert!(a.net.publish(TopicKind::Releases, b"junk".to_vec()).is_err(), "the adapter sends only envelopes");
    eventually("b judged both", || cb.seen.lock().unwrap().len() == 3);
    assert!(cb.seen.lock().unwrap()[1..].iter().all(|s| s.1 == Verdict::Reject), "{:?}", cb.seen.lock().unwrap());
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(cc.seen.lock().unwrap().len(), 1, "nothing refused reached c");

    // The protocol side saw nothing of it, and nothing was delivered.
    for n in [&a, &b, &c] {
        assert!(n.fake.judged.lock().unwrap().is_empty());
        assert!(n.drain(Duration::from_millis(300)).iter().all(|e| !matches!(e, NetEvent::Accepted(_))));
    }
}
