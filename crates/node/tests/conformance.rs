//! The node's fixes from the conformance review:
//! C8.15 (TDH is the cost of a vote), I3 / C2.9 / G9 (vote sync rounds
//! around the close; votes a verified certificate carries count until the
//! final certificate), I12 (certificates on another roster), I10 (the
//! grant in effect is forwarded), I13 (the lease from FINAL certificates'
//! signers), I14 (the lease of a new node). And P53 §7.3: a grant a contract
//! wallet's delegate signs, on a node that holds no state of the 6529 chain.

mod common;

use common::*;
use node::books::JournalEntry;
use node_api::ports::{BookKind, InboundValidator, SyncServer, TopicKind, Verdict};
use node_api::sync::{GrantQuery, ObjectQuery, SyncAnswer, SyncRequest};
use node_api::Store;
use protocol::ce::TopLevel;
use protocol::messages::{boundary, Message};

/// C8.15: a vote of an identity with no TDH in N-1 is ignored: not kept,
/// not forwarded, in no certificate.
#[test]
fn a_vote_of_an_identity_without_tdh_is_not_kept_or_forwarded() {
    let (mut specs, mut ids, mut keys) = equal(3, 1_000);
    ids.push(Identity::new("no tdh", 0));
    keys.push(bls("no tdh key"));
    specs.push(Spec::keys(vec![keys[3].clone()]));
    let mut sim = Sim::new("c815", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    assert_eq!(sim.published_votes(&kid(&keys[3]), D0).len(), 1, "it signed and published");
    let (accepted, ignored, _) = sim.bus.verdicts.lock().unwrap()["Votes"];
    assert!(ignored >= 3, "each other node ignored it: {accepted} accepted, {ignored} ignored");
    for i in 0..3 {
        let c = sim.record(i, D0).certificate.unwrap();
        assert_eq!(c.signing_accounts, 3, "node {i}");
        assert_eq!(c.level, "STRONG");
    }
}

/// I3 / C2.9: votes a gossip mesh lost reach a node from the sync round
/// before the close, so its certificate has them while they still count.
#[test]
fn votes_the_mesh_lost_arrive_before_the_close() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("i3", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    {
        let mut deaf = sim.bus.deaf.lock().unwrap();
        deaf.insert((3, TopicKind::Votes));
        deaf.insert((3, TopicKind::Certs));
    }
    let close = boundary(D0) + 19 * 3600;
    let held =
        |sim: &Sim| match sim.node(3).inbound().answer(&peer(9), &SyncRequest::Votes { cycle_day: D0, after: None }) {
            SyncAnswer::Votes { votes, .. } => votes.len(),
            a => panic!("{a:?}"),
        };
    sim.run_until(close - 20 * 60, 300);
    assert_eq!(held(&sim), 1, "only its own vote so far");
    sim.run_until(close - 60, 60);
    assert_eq!(held(&sim), 4, "the sync round before the close brought the others' votes, while they count");
}

/// C2.9 (item 6): the vote sync around the close is rounds, not one: a
/// round whose peers do not answer is followed by another, while what it
/// brings still counts. Here the sync fails at 18:45 and again from 18:58
/// to after the close's own round; the rounds of 18:50 and 18:55 bring the
/// votes the mesh lost.
#[test]
fn a_failed_vote_sync_round_is_retried() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("rounds", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    {
        let mut deaf = sim.bus.deaf.lock().unwrap();
        deaf.insert((3, TopicKind::Votes));
        deaf.insert((3, TopicKind::Certs));
    }
    let close = boundary(D0) + 19 * 3600;
    sim.run_until(close - 20 * 60, 300);
    sim.bus.no_sync.lock().unwrap().insert(3);
    sim.run_until(close - 14 * 60, 60);
    sim.bus.no_sync.lock().unwrap().remove(&3);
    sim.run_until(close - 2 * 60, 60);
    sim.bus.no_sync.lock().unwrap().insert(3);
    sim.run_until(close + 10 * 60, 60);
    sim.bus.no_sync.lock().unwrap().remove(&3);
    sim.run_until(after_final(D0), 600);
    let c = sim.record(3, D0).certificate.unwrap();
    assert_eq!(c.signing_accounts, 4, "the retried rounds brought every vote: {c:?}");
    assert_eq!(c.level, "STRONG");
}

/// I3 / G9 and I12 (items 8, 9): a node whose roster differs (it heard no
/// vote, and its sync failed until after `close + 5 min`) is sent the
/// others' certificate, on their roster. It fetches that Roster object,
/// checks the certificate against it with the grants it holds, and the
/// votes the certificate carries, fetched after the tolerance, still count
/// until the final certificate. Its final certificate has every signer, on
/// the network's roster.
#[test]
fn a_certificate_on_another_roster_brings_its_votes_until_final() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("i12", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.bus.deaf.lock().unwrap().insert((3, TopicKind::Votes));
    sim.bus.no_sync.lock().unwrap().insert(3);
    let close = boundary(D0) + 19 * 3600;
    sim.run_until(close + 8 * 60, 600);
    let c = sim.record(3, D0).certificate.unwrap();
    assert_eq!(c.signing_accounts, 1, "only its own vote by the tolerance's end");
    sim.bus.no_sync.lock().unwrap().remove(&3);
    sim.run_until(after_final(D0), 60);
    let roots: std::collections::BTreeSet<String> =
        (0..4).map(|i| sim.record(i, D0).certificate.unwrap().roster_root).collect();
    assert_eq!(roots.len(), 1, "one roster after the merge");
    let c = sim.record(3, D0).certificate.unwrap();
    assert_eq!(c.signing_accounts, 4, "{c:?}");
    assert!(c.flags.contains(&"FINAL".to_string()));
    // And the next cycle starts on the network's roster.
    sim.bus.deaf.lock().unwrap().remove(&(3, TopicKind::Votes));
    sim.run_until(after_final(D0 + 1), 900);
    let r1: std::collections::BTreeSet<String> =
        (0..4).map(|i| sim.record(i, D0 + 1).certificate.unwrap().roster_root).collect();
    assert_eq!(r1.len(), 1);
}

/// I10 (item 11): an older grant is still taken and forwarded while it is
/// the grant in effect for the current cycle, though the node already holds
/// a newer one whose refBlock is after B_N.
#[test]
fn the_grant_in_effect_is_forwarded_though_a_newer_one_is_held() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs.truncate(2);
    let net = devnet();
    let genesis = grants_for(&net, &ids[..2], &keys[..2]);
    let mut sim = Sim::new("i10", specs, ids.clone(), genesis);
    sim.run_until(boundary(D0) + 3_600, 600);
    let from = peer(1);
    let at = boundary(D0) + 3_600;
    let validate = |sim: &Sim, g: &protocol::messages::Grant| {
        sim.node(0).inbound().validate(TopicKind::Grants, &Message::Grant(g.clone()), &from, at)
    };
    // The account's next grant, effective only from a later B_N, arrives first.
    let newer = grant(&net, &ids[2], 2, cutoff_number(D0 + 3), &[(&bls("i10 next key"), 1)]);
    assert_eq!(validate(&sim, &newer), Verdict::Accept);
    // The grant in effect today (refBlock before B_N) still is taken.
    let current = grant(&net, &ids[2], 1, cutoff_number(D0 - 1), &[(&keys[2], 1)]);
    assert_eq!(validate(&sim, &current), Verdict::Accept, "the grant in effect is forwarded");
    // An older one that a newer grant in effect replaces is not.
    let older = grant(&net, &ids[2], 0, cutoff_number(D0 - 2), &[(&bls("i10 old key"), 1)]);
    assert_eq!(validate(&sim, &older), Verdict::Ignore);
}

/// P53 §7.3: a grant a contract wallet's delegate signs (schemaVersion 2),
/// on a node that holds no state of the 6529 chain. Its signer is nobody's
/// delegate there, so the grant is ignored, never rejected, and each copy
/// is tested afresh. That holds over keys whose proofs fail, since the
/// signer is tested before any proof. A signature that recovers to no
/// address is rejected, as any grant's is. Nothing is kept.
#[test]
fn a_delegate_s_grant_is_ignored_on_a_node_with_no_chain() {
    let (specs, ids, keys) = equal(2, 1_000);
    let net = devnet();
    let rd = net.registry_domain;
    let mut sim = Sim::new("delegate", specs, ids.clone(), grants_for(&net, &ids, &keys));
    sim.run_until(boundary(D0) + 3_600, 600);
    let at = boundary(D0) + 3_600;
    let validate = |sim: &Sim, g: &protocol::messages::DelegateGrant| {
        sim.node(0).inbound().validate(TopicKind::Grants, &Message::DelegateGrant(g.clone()), &peer(1), at)
    };
    let asked = SyncRequest::Grants(GrantQuery::ByAccount { account: ids[1].wallet, min_auth_version: 0 });
    let held = |sim: &Sim| sim.node(0).inbound().answer(&peer(1), &asked);
    let before = held(&sim);
    let delegate = keys::keccak256(b"a contract wallet's delegate");
    let sign = |mut g: protocol::messages::DelegateGrant| {
        g.grant.wallet_signature = keys::eip712::sign(&delegate, &g.grant_hash(&rd)).unwrap();
        g
    };
    // The wallet of ids[1] holds TDH; its grant, as its delegate signs it.
    let mine = grant(&net, &ids[1], 7, cutoff_number(D0 - 1), &[(&bls("delegate's key"), 1)]);
    let g = sign(protocol::messages::DelegateGrant { grant: mine.clone(), delegate_seq: 1 });
    assert_eq!(validate(&sim, &g), Verdict::Ignore);
    assert_eq!(validate(&sim, &g), Verdict::Ignore, "a later copy, tested afresh");
    // Proofs made for another wallet: still ignored, the signer first.
    let theirs = grant(&net, &ids[0], 7, cutoff_number(D0 - 1), &[(&bls("delegate's key"), 1)]);
    let proofs = sign(protocol::messages::DelegateGrant {
        grant: protocol::messages::Grant { keys: theirs.keys, ..mine.clone() },
        delegate_seq: 1,
    });
    assert_eq!(validate(&sim, &proofs), Verdict::Ignore);
    assert_eq!(
        sim.node(0).inbound().validate(TopicKind::Grants, &Message::Grant(proofs.grant.clone()), &peer(1), at),
        Verdict::Reject,
        "the account's own form under that signature is rejected"
    );
    // A signature that recovers to no address: rejected.
    let mut bad = g.clone();
    bad.grant.wallet_signature = [0; 65];
    bad.grant.wallet_signature[64] = 27;
    assert_eq!(validate(&sim, &bad), Verdict::Reject);
    assert_eq!(held(&sim), before, "nothing kept");
}

/// With the comparison with 6529.io off (no comparator, as in these
/// simulations), a node keeps no cycle's computed records once the cycle is
/// computed: nothing would drop them before the cycle freezes, seven days
/// later, and each day's set is some 220-290 MB on mainnet.
#[test]
fn with_the_comparison_off_no_cycle_keeps_its_records() {
    let (specs, ids, keys) = equal(2, 1_000);
    let mut sim = Sim::new("records", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0 + 1) + 3_600, 900);
    let made: Vec<(usize, u32, bool)> =
        sim.made.lock().unwrap().iter().map(|(n, d, w)| (*n, *d, w.upgrade().is_some())).collect();
    assert!(made.iter().filter(|(_, d, _)| *d == D0 + 1).count() >= 2, "both nodes computed D0 + 1: {made:?}");
    assert!(made.iter().all(|(_, _, kept)| !kept), "records kept in memory: {made:?}");
}

/// I13: the signers of a FINAL certificate that verified against this
/// node's roster are recorded in its lease, though their votes never
/// reached it.
#[test]
fn the_signers_of_a_final_certificate_renew_the_lease() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("i13", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    // D0 as usual: every node holds every vote, so every roster is the same.
    sim.run_until(after_final(D0), 600);
    // D0 + 1: node 3 hears no vote, by gossip or sync; certificates reach it.
    sim.bus.deaf.lock().unwrap().insert((3, TopicKind::Votes));
    sim.bus.no_sync.lock().unwrap().insert(3);
    sim.run_until(after_final(D0 + 1) + 600, 600);
    let lease_of = |sim: &mut Sim, i: usize| {
        sim.kill(i);
        let store = node::FileStore::open(&sim.dirs[i].store()).unwrap();
        node::books::decode_lease(&store.book(BookKind::Lease).unwrap().unwrap()).unwrap()
    };
    let lease = lease_of(&mut sim, 3);
    for (n, id) in ids.iter().enumerate() {
        assert_eq!(lease.last_vote(&id.cid, D0 + 1), Some(D0 + 1), "account {n} is live through D0 + 1 here");
    }
}

/// The infrastructure finding: the node reports its own peer ID in its
/// status (`validator status --json` and `validator id` read it), for other
/// operators' `p2p.bootstrap` and sentry lists.
#[test]
fn the_status_carries_the_nodes_own_peer_id() {
    let (specs, ids, keys) = equal(2, 1_000);
    let mut sim = Sim::new("peer-id", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.step();
    for i in 0..2 {
        let s = sim.node(i).status_api().status();
        assert_eq!(s.net.peer_id.as_deref(), Some(peer(i).0.as_str()), "node {i}");
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["net"]["peer_id"], peer(i).0, "as status prints it");
    }
}

/// I14: a node new with the full check (not a D130 joiner) takes the lease
/// of the last eight cycles from peers' FINAL certificates, so an account
/// live by its lease but silent today is on its roster as on everyone's.
#[test]
fn a_new_node_takes_the_lease_from_peers_certificates() {
    let (specs, ids, keys) = equal(5, 1_000);
    let mut sim = Sim::new("i14", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    // Node 3 is not there yet; the others certify D0 and D0 + 1, then node
    // 4 stops: live by its lease in D0 + 2, silent there.
    sim.kill(3);
    sim.run_until(after_final(D0 + 1), 900);
    sim.kill(4);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    sim.start(3);
    sim.run_until(after_final(D0 + 2), 600);
    let rosters: std::collections::BTreeSet<String> =
        (0..4).map(|i| sim.record(i, D0 + 2).certificate.unwrap().roster_root).collect();
    assert_eq!(rosters.len(), 1, "the new node's roster is the others'");
    for i in 0..4 {
        let c = sim.record(i, D0 + 2).certificate.unwrap();
        assert_eq!(c.roster_count, 5, "node {i}: node 4 is live by its lease");
        assert_eq!(c.roster_accounts, 5, "node {i}: one key each");
        assert_eq!(c.signing_accounts, 4, "node {i}");
    }
    let asked: Vec<SyncRequest> =
        sim.bus.requests.lock().unwrap().iter().filter(|(from, _, _)| *from == 3).map(|(_, _, r)| r.clone()).collect();
    // N1, 3: the rebuild's grant book starts from the node's own, which
    // holds every grant here: it asks for none.
    assert!(
        !asked.iter().any(|r| matches!(r, SyncRequest::Grants(GrantQuery::ByHash(_)))),
        "the new node asked for grants it holds: {asked:?}"
    );
    // I14 (C8.14, C13.9): the exclusion timeline from the certificates of
    // the cycles before its first live one.
    assert!(asked.iter().any(|r| matches!(r, SyncRequest::Objects(ObjectQuery::Certificates(d)) if *d == D0)));
    let x = exclusions_of(&mut sim, 3);
    match x.journal().first() {
        Some(JournalEntry::Joining { first_live, asked, served }) => {
            assert_eq!(*first_live, D0 + 2);
            assert_eq!(*asked, (D0, D0 + 2), "from the first certified cycle");
            assert!(served.len() >= 2, "{served:?}");
        }
        other => panic!("not a joining node's book: {other:?}"),
    }
}

/// A node whose lease holds one day of its own (a new computer that heard
/// one day before it could ask peers) asks them for nothing at its start,
/// and lacks every account that voted only earlier in the week. Its roster
/// is shorter than the network's and its W smaller. A certificate it checks
/// on the network's roster shows the lease short, and while it waits for a
/// second peer to ask, the page has the network's size as reported. Then it
/// asks peers for the week's certificates once, today's roster, not yet
/// certified, is built again to the network's before the day is final, and
/// it takes the exclusion timeline of those days too.
#[test]
fn a_node_with_one_day_of_lease_fills_in_the_week_from_peers() {
    let (specs, ids, keys) = equal(6, 1_000);
    let mut sim = Sim::new("thin-lease", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    // Node 3 is not there yet. Nodes 4 and 5 sign D0 only: live by their
    // lease through D0 + 7, silent from D0 + 1 on.
    sim.kill(3);
    sim.run_until(after_final(D0), 900);
    sim.kill(4);
    sim.kill(5);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    // The new computer's lease: D0 + 1's signers, the day it heard. It
    // holds a lease of its own for the eight days before D0 + 2.
    {
        let store = node::FileStore::open_existing(&sim.dirs[3].store()).unwrap();
        let mut lease = protocol::lease::LeaseBook::new();
        for id in &ids[..3] {
            lease.record(id.cid, D0 + 1);
        }
        store.put_book(BookKind::Lease, &node::books::encode_lease(&lease)).unwrap();
    }
    sim.bus.requests.lock().unwrap().clear();
    // One peer at first: asking for the week takes two.
    sim.bus.set_links(&[3], &[1, 2, 4, 5], false);
    sim.start(3);
    sim.run_until(boundary(D0 + 2) + 2 * 3_600, 600);
    let nv = sim.node(3).status_api().network();
    let own = nv.members.expect("node 3 holds its roster of D0 + 2");
    let listed: usize = own.accounts.iter().map(|a| a.machines.len()).sum();
    assert_eq!((own.cycle_day, listed, own.accounts.len()), (D0 + 2, 4, 4), "its own list is short");
    let p = nv.peer_roster.expect("the network's roster, said as reported");
    assert_eq!((p.cycle_day, p.keys, p.accounts, p.signed_keys), (D0 + 2, 6, 6, 4));
    for i in 0..3 {
        assert_eq!(sim.node(i).status_api().network().peer_roster, None, "node {i} holds the network's roster");
    }
    // A second and third peer: the refill runs.
    sim.bus.set_links(&[3], &[1, 2], true);
    sim.run_until(after_final(D0 + 2), 600);
    let rosters: std::collections::BTreeSet<String> =
        (0..4).map(|i| sim.record(i, D0 + 2).certificate.unwrap().roster_root).collect();
    assert_eq!(rosters.len(), 1, "node 3's roster of D0 + 2 is the others'");
    let c = sim.record(3, D0 + 2).certificate.unwrap();
    assert_eq!(c.roster_count, 6, "nodes 4 and 5 are live by their lease of D0 on node 3 too");
    assert_eq!(c.signing_accounts, 4);
    // 4 of 6 equal weights is 2/3 exactly, not above it: the network's
    // level. On its short roster of 4 accounts node 3 called it STRONG.
    for i in 0..4 {
        assert_eq!(sim.record(i, D0 + 2).certificate.unwrap().level, "MAJORITY", "node {i}");
    }
    let nv = sim.node(3).status_api().network();
    assert_eq!(nv.peer_roster, None, "its own roster is the network's now");
    let listed: usize = nv.members.unwrap().accounts.iter().map(|a| a.machines.len()).sum();
    assert_eq!(listed, 6);
    // The certificates of the week before were asked for once, from D0 - 6,
    // the window's first day, to D0 + 1: each of its three peers at most
    // once. The exclusion timeline asks every day back to before D0, D0 - 8
    // too, so what D0 - 6 has more is the refill's.
    let asked: Vec<SyncRequest> =
        sim.bus.requests.lock().unwrap().iter().filter(|(from, _, _)| *from == 3).map(|(_, _, r)| r.clone()).collect();
    let of_day = |day: u32| {
        asked.iter().filter(|r| matches!(r, SyncRequest::Objects(ObjectQuery::Certificates(d)) if *d == day)).count()
    };
    let days: Vec<(u32, usize)> = (D0 - 8..=D0 + 2).map(|d| (d, of_day(d))).collect();
    assert!(of_day(D0 - 8) >= 1, "the timeline: {days:?}");
    let refill = of_day(D0 - 6).checked_sub(of_day(D0 - 8));
    assert!(refill.is_some_and(|n| (1..=3).contains(&n)), "one refill: {days:?}");
    // It was not live through those days: the exclusion timeline came from
    // the certificates too.
    let x = exclusions_of(&mut sim, 3);
    assert!(matches!(x.journal().first(), Some(JournalEntry::Joining { .. })), "{:?}", x.journal());
    let store = node::FileStore::open(&sim.dirs[3].store()).unwrap();
    let lease = node::books::decode_lease(&store.book(BookKind::Lease).unwrap().unwrap()).unwrap();
    for n in [4, 5] {
        assert_eq!(lease.last_vote(&ids[n].cid, D0 + 2), Some(D0), "account {n}, from D0's certificates");
    }
}

fn exclusions_of(sim: &mut Sim, i: usize) -> node::books::Exclusions {
    sim.kill(i);
    let store = node::FileStore::open(&sim.dirs[i].store()).unwrap();
    node::books::Exclusions::decode(&store.book(BookKind::Exclusions).unwrap().unwrap()).unwrap()
}

/// Security re-review N1, 2: a node that holds its own lease for the window
/// (live yesterday, restarted today) asks peers for no past certificates:
/// no lease rebuild, no exclusion timeline.
#[test]
fn a_restarted_live_node_asks_for_no_lease_or_timeline() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("n1-restart", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.kill(3);
    sim.bus.requests.lock().unwrap().clear();
    sim.start(3);
    sim.run_until(boundary(D0 + 2) + 3_600, 600);
    let past: Vec<SyncRequest> = sim
        .bus
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(from, _, r)| *from == 3 && matches!(r, SyncRequest::Objects(ObjectQuery::Certificates(_))))
        .map(|(_, _, r)| r.clone())
        .collect();
    assert!(past.is_empty(), "{past:?}");
    let x = exclusions_of(&mut sim, 3);
    assert!(matches!(x.journal().first(), Some(JournalEntry::Start { .. })), "{:?}", x.journal());
}

/// rc.8: a join took the lease from peers' certificates and the node
/// restarted before the exclusion timeline was walked. Its lease is in its
/// book by then, so it read as its own and, as above, the restarted node
/// asked for no timeline: the walk never came. The join now leaves
/// `timeline_owed` in its settings until the walk ends, and a node that
/// starts with it walks the timeline though it holds a lease.
#[test]
fn a_node_that_owes_the_timeline_walks_it_at_its_start() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("timeline-owed", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.kill(3);
    {
        let store = node::FileStore::open_existing(&sim.dirs[3].store()).unwrap();
        let raw = store.book(BookKind::Settings).unwrap().unwrap();
        let mut settings: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        settings["timeline_owed"] = serde_json::Value::Bool(true);
        store.put_book(BookKind::Settings, &serde_json::to_vec(&settings).unwrap()).unwrap();
    }
    sim.bus.requests.lock().unwrap().clear();
    sim.start(3);
    sim.run_until(boundary(D0 + 2) + 3_600, 600);
    let walked =
        sim.bus.requests.lock().unwrap().iter().any(|(from, _, r)| {
            *from == 3 && matches!(r, SyncRequest::Objects(ObjectQuery::Certificates(d)) if *d == D0)
        });
    assert!(walked, "the owed timeline was walked");
    let x = exclusions_of(&mut sim, 3);
    assert!(matches!(x.journal().first(), Some(JournalEntry::Joining { .. })), "{:?}", x.journal());
    let store = node::FileStore::open_existing(&sim.dirs[3].store()).unwrap();
    let settings: serde_json::Value =
        serde_json::from_slice(&store.book(BookKind::Settings).unwrap().unwrap()).unwrap();
    assert!(settings.get("timeline_owed").is_none_or(|v| v == false), "and is owed no more");
}

/// Security re-review N1, 4: a node without the grants asks for each chunk
/// of the rosters' grants once, of the first peer that answers, not of
/// three peers.
#[test]
fn each_chunk_of_roster_grants_is_asked_of_one_peer() {
    let (mut specs, ids, keys) = equal(5, 1_000);
    specs[3].no_grants = true;
    let mut sim = Sim::new("n1-chunks", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.kill(3);
    sim.run_until(after_final(D0 + 1), 900);
    {
        // Only the rebuild asks for grants by hash here.
        let mut deaf = sim.bus.deaf.lock().unwrap();
        deaf.insert((3, TopicKind::Votes));
        deaf.insert((3, TopicKind::Certs));
    }
    sim.bus.requests.lock().unwrap().clear();
    sim.start(3);
    sim.run_until(boundary(D0 + 2) + 3_600, 600);
    let mut chunks: std::collections::BTreeMap<Vec<[u8; 32]>, usize> = Default::default();
    for (from, _, r) in sim.bus.requests.lock().unwrap().iter() {
        if let (3, SyncRequest::Grants(GrantQuery::ByHash(h))) = (*from, r) {
            *chunks.entry(h.clone()).or_default() += 1;
        }
    }
    assert!(!chunks.is_empty(), "the rebuild fetched the rosters' grants");
    assert!(chunks.values().all(|n| *n == 1), "{chunks:?}");
}

/// A node whose day N differs from the network's while the weights stay the
/// same (rc.25's activation devnet, A3: one transfer log dropped) builds
/// Roster_{N+1} with the network's root on its own `weightBasis`. The
/// certificates of N+1 are then Ignore across that line, both ways, never
/// Reject: a Reject charged each relayer a few times, under the graylist,
/// and the node blocked every peer, its chain connections too, for an
/// hour. The other three still certify N+1 with node 3's vote, the same
/// root as theirs. (Must fail with them Reject.)
#[test]
fn certificates_on_another_weight_basis_are_ignored_not_rejected() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3] = specs[3].clone().faults(&format!("wrong_root_days = [{D0}]"));
    let mut sim = Sim::new("other-basis", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 1_800);
    let (accepted, ignored, rejected) = sim.bus.verdicts.lock().unwrap()["Certs"];
    assert_eq!(rejected, 0, "no certificate rejected: {accepted} accepted, {ignored} ignored");
    let roster = |i: usize| {
        let c = sim.record(i, D0 + 1).certificate.unwrap();
        (c.roster_root, c.weight_basis)
    };
    let ((root3, basis3), (root0, basis0)) = (roster(3), roster(0));
    assert_eq!(root3, root0, "node 3's Roster_{{D0 + 1}} has the network's root");
    assert_ne!(basis3, basis0, "on another basis");
    // Node 1 noted node 3's basis, and node 3 as its relayer.
    let noted = sim.node(1).other_basis_relayers(D0 + 1);
    assert!(noted.iter().any(|(_, peers)| peers.contains(&peer(3))), "node 1 noted node 3: {noted:?}");
    for i in 0..3 {
        let c = sim.record(i, D0 + 1).certificate.unwrap();
        assert_eq!((c.level.as_str(), c.signing_accounts), ("STRONG", 4), "node {i}: {c:?}");
    }
    // At node 3, node 0's certificate of D0 + 1 is checked in full on its
    // own basis: valid, Ignore; with anything else wrong besides, Reject.
    let store = node::FileStore::open_existing(&sim.dirs[0].store()).unwrap();
    let ce = store.objects(D0 + 1, node_api::ports::ObjectKind::Certificate).unwrap().pop().expect("node 0's");
    let theirs = protocol::messages::Certificate::decode(&ce).unwrap();
    let inbound = sim.node(3).inbound();
    let at = after_final(D0 + 1);
    let judge = |c: &protocol::messages::Certificate, from: usize| {
        inbound.validate(TopicKind::Certs, &Message::Certificate(c.clone()), &peer(from), at)
    };
    assert_eq!(judge(&theirs, 20), Verdict::Ignore, "valid on its own basis");
    let mut heavier = theirs.clone();
    heavier.signed_weight += 1;
    assert_eq!(judge(&heavier, 20), Verdict::Ignore, "peer 20's certificate rate started");
    assert_eq!(judge(&heavier, 21), Verdict::Reject, "a total that doesn't match");
    let mut other_w = theirs.clone();
    other_w.w += 1;
    assert_eq!(judge(&other_w, 22), Verdict::Reject, "another W on the same entries");
    // An aggregate that passes every other check and fails only at the
    // pairing: another day's, over another root.
    let ce = store.objects(D0, node_api::ports::ObjectKind::Certificate).unwrap().pop().expect("node 0's of D0");
    let other_day = protocol::messages::Certificate::decode(&ce).unwrap();
    let mut forged = theirs.clone();
    forged.groups[0].aggregate = other_day.groups[0].aggregate;
    assert_eq!(judge(&forged, 23), Verdict::Reject, "an aggregate that doesn't verify");

    // The peer-roster path, at node 0, with node 3's certificate of D0 (its
    // own root that day) on a roster node 0 doesn't hold as its own: the
    // network's entries and one more, so another root. Node 0 holds it as
    // a peer served it, on a made-up basis, which the root doesn't cover.
    let store3 = node::FileStore::open_existing(&sim.dirs[3].store()).unwrap();
    let ce = store3.objects(D0, node_api::ports::ObjectKind::Certificate).unwrap().pop().expect("node 3's of D0");
    let node3s = protocol::messages::Certificate::decode(&ce).unwrap();
    let rce = store.roster(&node3s.roster_root).unwrap().expect("node 0 holds the roster of D0");
    let mut served = protocol::messages::Roster::decode(&rce).unwrap();
    let last = served.entries.last().unwrap().key_id;
    let extra = (0u8..=255)
        .map(|seed| keys::bls::SecretKey::from_ikm(&[seed; 32]).unwrap().public_key())
        .find(|pk| pk.key_id() > last)
        .unwrap();
    served.entries.push(protocol::messages::RosterEntry {
        key_id: extra.key_id(),
        pubkey: extra,
        cid: [0xEE; 32],
        weight: 1,
        grant_hash: [0xEE; 32],
    });
    served.weight_basis = [0xAB; 32];
    let (served_root, served_w) = served.root().unwrap();
    sim.node(0).hold_peer_roster(served);
    let mut on_served = node3s.clone();
    on_served.roster_root = served_root;
    on_served.w = served_w;
    on_served.roster_count += 1;
    let inbound0 = sim.node(0).inbound();
    let judge0 = |c: &protocol::messages::Certificate, from: usize| {
        inbound0.validate(TopicKind::Certs, &Message::Certificate(c.clone()), &peer(from), at)
    };
    // On node 0's own basis: it verifies, as the served basis is not the
    // certificate's word (Reject on rc.24's code, held to the made-up one).
    // Accept, or Ignore when node 0's own certificate of that root already
    // holds its signer; never Reject, and not noted as another basis.
    let v = judge0(&on_served, 30);
    assert!(matches!(v, Verdict::Accept | Verdict::Ignore), "on this node's basis, through a peer's roster: {v:?}");
    assert!(sim.node(0).other_basis_relayers(D0).is_empty());
    // On another basis: valid on its own, Ignore, and noted with its
    // relayer; never taken and forwarded, which an older release would
    // reject.
    let mut elsewhere = on_served.clone();
    elsewhere.weight_basis = [0xCD; 32];
    assert_eq!(judge0(&elsewhere, 31), Verdict::Ignore, "another basis, through a peer's roster");
    let noted = sim.node(0).other_basis_relayers(D0);
    assert!(noted.contains(&([0xCD; 32], vec![peer(31)])), "{noted:?}");
}
