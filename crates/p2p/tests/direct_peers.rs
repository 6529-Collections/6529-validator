//! A validator behind a busy sentry (6529's on rc.8, 6 Nov 2026). Each
//! sentry had 64-69 peers, nearly all spokes that GRAFT it whenever they
//! may: its votes mesh climbed to 12 (mesh_n_high) and was pruned to 6
//! every 5-11 s. The validator, an inbound peer there, was outside the mesh
//! 78-97% of the time and heard about one vote in six late, through gossip.
//! A sentry and a validator that list each other as direct peers
//! (`HostConfig::direct_peers`, `[p2p] direct_peers`) send each other every
//! vote, outside the mesh.
//!
//! The sentry here beats once a minute, so it neither prunes nor gossips
//! (IHAVE) while a test runs: 16 spokes fill its votes mesh to 12 and it
//! stays full. A validator that connects then is refused when it GRAFTs
//! (an inbound peer, the mesh at 12), so without direct peering it hears no
//! vote at once; as a direct peer it hears every one.

mod common;

use std::future::Future;
use std::time::Duration;

use common::{connected, payload, spawn_node, strict, Node, DEADLINE};
use p2p::{Identity, Keypair, PeerId, Topic};

/// More spokes than the sentry's mesh holds.
const SPOKES: usize = 16;
/// Gossipsub's mesh_n_high, the default every node keeps.
const MESH_N_HIGH: usize = 12;

async fn until<F: Future<Output = bool>>(what: &str, mut cond: impl FnMut() -> F) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A sentry with a minute's heartbeat, taking `direct` as direct peers, and
/// its spokes, once its votes mesh is full.
async fn busy_sentry(direct: Vec<PeerId>) -> (Node, Vec<Node>) {
    let sentry = spawn_node(strict(), |c| {
        c.gossip_heartbeat = Duration::from_secs(60);
        c.direct_peers = direct;
    });
    let mut spokes = Vec::new();
    for _ in 0..SPOKES {
        let s = spawn_node(strict(), |_| {});
        s.dial(&sentry).await;
        spokes.push(s);
    }
    until("the sentry's votes mesh at mesh_n_high", || async {
        sentry.handle.mesh_peers(Topic::Votes).await.unwrap().len() == MESH_N_HIGH
    })
    .await;
    // A full mesh accounts for only 12 of the 16 publishers. Each spoke
    // must also have received the sentry's subscription before it can publish.
    common::eventually("all spokes see the sentry's vote subscription", || {
        spokes.iter().all(|s| s.seen.lock().unwrap().subscribed.contains(&(sentry.id, Topic::Votes)))
    })
    .await;
    (sentry, spokes)
}

/// A validator behind `sentry` alone, with the sentry as a direct peer or
/// not.
fn validator(key: &Keypair, sentry: &Node, direct: bool) -> Node {
    spawn_node(strict(), |c| {
        c.identity = Identity::Stable(Box::new(key.clone()));
        *c = c.clone().with_sentries(vec![sentry.dial_addr()]);
        if direct {
            c.direct_peers = vec![sentry.id];
        }
    })
}

/// Each spoke publishes one vote; their payloads.
async fn publish_votes(spokes: &[Node]) -> Vec<Vec<u8>> {
    let mut votes = Vec::new();
    for (i, s) in spokes.iter().enumerate() {
        let vote = payload(i as u8 + 1, Topic::Votes, 100);
        s.handle.publish(Topic::Votes, vote.clone()).await.unwrap();
        votes.push(vote);
    }
    votes
}

fn votes_held(node: &Node) -> Vec<Vec<u8>> {
    node.messages().into_iter().filter(|(t, _, _)| *t == Topic::Votes).map(|(_, d, _)| d).collect()
}

fn subscribed_to_votes(node: &Node) -> usize {
    node.seen.lock().unwrap().subscribed.iter().filter(|(_, t)| *t == Topic::Votes).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_and_its_sentry_as_direct_peers_get_every_vote() {
    let key = Keypair::generate_ed25519();
    let (sentry, spokes) = busy_sentry(vec![key.public().to_peer_id()]).await;
    let v = validator(&key, &sentry, true);
    connected(&v.handle, sentry.id, true).await;
    until("each takes the other as a direct peer on votes", || async {
        sentry.handle.direct_peers(Topic::Votes).await.unwrap() == vec![v.id]
            && v.handle.direct_peers(Topic::Votes).await.unwrap() == vec![sentry.id]
    })
    .await;
    common::eventually("more peers taking votes than the sentry's mesh holds", || {
        subscribed_to_votes(&sentry) == SPOKES + 1
    })
    .await;

    let votes = publish_votes(&spokes).await;
    common::eventually("every vote at the validator", || {
        let held = votes_held(&v);
        votes.iter().all(|vote| held.contains(vote))
    })
    .await;
    assert!(v.messages().iter().all(|(_, _, from)| *from == sentry.id));
    // Outside the mesh, both ways: the sentry's is still its 12 spokes, and
    // the validator never GRAFTed its sentry.
    let mesh = sentry.handle.mesh_peers(Topic::Votes).await.unwrap();
    assert_eq!(mesh.len(), MESH_N_HIGH);
    assert!(!mesh.contains(&v.id));
    assert!(v.handle.mesh_peers(Topic::Votes).await.unwrap().is_empty());
    // A peer that is not connected is not counted.
    assert!(spokes[0].handle.direct_peers(Topic::Votes).await.unwrap().is_empty());
}

/// The same validator and sentry without direct peering: the sentry, its
/// mesh full, refuses the validator's GRAFT and forwards it no vote.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_direct_peering_a_validator_outside_the_mesh_hears_no_vote_at_once() {
    let key = Keypair::generate_ed25519();
    let (sentry, spokes) = busy_sentry(vec![]).await;
    let v = validator(&key, &sentry, false);
    connected(&v.handle, sentry.id, true).await;
    common::eventually("each knows the other takes votes", || {
        sentry.seen.lock().unwrap().subscribed.contains(&(v.id, Topic::Votes))
            && v.seen.lock().unwrap().subscribed.contains(&(sentry.id, Topic::Votes))
    })
    .await;
    assert!(sentry.handle.direct_peers(Topic::Votes).await.unwrap().is_empty());

    let votes = publish_votes(&spokes).await;
    let mesh = sentry.handle.mesh_peers(Topic::Votes).await.unwrap();
    assert_eq!(mesh.len(), MESH_N_HIGH);
    assert!(!mesh.contains(&v.id));
    let in_mesh: Vec<&Node> = spokes.iter().filter(|s| mesh.contains(&s.id)).collect();
    common::eventually("every vote at each spoke in the sentry's mesh", || {
        in_mesh.iter().all(|s| {
            let held = votes_held(s);
            votes.iter().all(|vote| held.contains(vote) || own(s, vote, &spokes, &votes))
        })
    })
    .await;
    // The sentry sent those in one go; a copy for the validator would have
    // come with them. A second's grace, then none: the sentry's next
    // gossip is a minute away.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(votes_held(&v).is_empty(), "{} votes reached the validator", votes_held(&v).len());
}

/// Whether `vote` is the one `spoke` published.
fn own(spoke: &Node, vote: &[u8], spokes: &[Node], votes: &[Vec<u8>]) -> bool {
    spokes.iter().position(|s| s.id == spoke.id).is_some_and(|i| votes[i] == vote)
}
