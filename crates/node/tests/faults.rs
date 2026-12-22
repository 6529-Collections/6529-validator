//! Fault evidence over time, and joining nodes' exclusions (ARCHITECTURE.md
//! §13.2, S20 and S21; B105, B107; the network D162).
//!
//! - **S20** (B105): evidence of a double vote counts for 730 cycles (P53
//!   §13.1), on a node that ran through and on one restarted, after the
//!   cycle left memory at age 9, and 722 cycles after every node stopped;
//!   at 731 cycles it is ignored.
//! - **S21** (B107, D162): a majority of a joining node's peers listing an
//!   account in their certificates excludes no one there; the double vote
//!   the network proved, fetched by sync and checked against the named
//!   cycle's roster, gives the joiner the network's incident, with its
//!   timing.

mod common;

use common::*;
use node_api::ports::{BookKind, InboundValidator, ObjectKind, PeerRef, Store, SyncServer, TopicKind, Verdict};
use node_api::status::Outcome;
use node_api::sync::{ObjectQuery, SyncAnswer, SyncRequest};
use node_api::Clock;
use protocol::ce::TopLevel;
use protocol::messages::{boundary, Certificate, Evidence, Message, Vote};

/// A vote of `sk` signed outside any signer state (an equivocating key).
fn raw_vote(sk: &keys::bls::SecretKey, day: u32, root: [u8; 32], grant_hash: [u8; 32], nid: &[u8; 32]) -> Vote {
    let class = keys::digests::SourceClass::Verified;
    let raw = blst::min_pk::SecretKey::from_bytes(keys::test_utils::secret_bytes(sk).as_ref()).unwrap();
    let digest = keys::digests::vote_digest(nid, day, &root, class);
    let signature = keys::bls::Signature::from_bytes(&raw.sign(&digest, keys::bls::SIG_DST, &[]).compress()).unwrap();
    Vote { cycle_day: day, cycle_root: root, source_class: class, key_id: kid(sk), grant_hash, signature }
}

/// Two votes of `sk` for `day` with different roots.
fn double_vote(sk: &keys::bls::SecretKey, day: u32, grant_hash: [u8; 32], nid: &[u8; 32]) -> Evidence {
    Evidence::new(raw_vote(sk, day, [0x11; 32], grant_hash, nid), raw_vote(sk, day, [0x22; 32], grant_hash, nid))
        .unwrap()
}

fn verdict(sim: &Sim, i: usize, e: &Evidence) -> Verdict {
    let m = Message::Evidence(e.clone());
    sim.node(i).inbound().validate(TopicKind::Evidence, &m, &PeerRef("s20".into()), sim.clock.now())
}

/// Node `i`'s exclusion book as it saved it.
fn book(sim: &Sim, i: usize) -> node::books::Exclusions {
    let store = node::FileStore::open_existing(&sim.dirs[i].store()).unwrap();
    node::books::Exclusions::decode(&store.book(BookKind::Exclusions).unwrap().unwrap()).unwrap()
}

/// The evidence node `i` stored for `day`.
fn stored(sim: &Sim, i: usize, day: u32) -> usize {
    node::FileStore::open_existing(&sim.dirs[i].store()).unwrap().objects(day, ObjectKind::Evidence).unwrap().len()
}

/// Node 0's place on the bus, to relay evidence from it whether it runs or
/// not.
fn relay(sim: &Sim, e: &Evidence) {
    let net = SimNet { i: 0, bus: sim.bus.clone() };
    node_api::ports::Network::publish(&net, TopicKind::Evidence, e.encode().unwrap()).unwrap();
}

/// S20 (B105). Evidence that names a cycle up to 730 cycles back is a fault
/// of the account the cycle's roster lists (P53 §13.1). The node took the
/// cycle out of memory at age 9, a restart never built it again, and both
/// of its evidence gates looked only in memory: such evidence was ignored,
/// though the roster was still on disk. Now both read the stored roster.
/// Ages 8 and 9 on a node that ran through (node 1) and one restarted on
/// day 8 (node 2); then every node stops for 722 cycles, nodes 1 and 2
/// start again on D0 + 731, and evidence naming D0 + 1 (age 730) counts
/// while evidence naming D0 (age 731) does not.
#[test]
fn s20_old_evidence_counts_for_730_cycles_across_a_restart() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let grants = grants_for(&net, &ids, &keys);
    let gh: Vec<[u8; 32]> = grants.iter().map(|g| g.grant_hash(&net.registry_domain)).collect();
    let nid = net.network_id;
    let mut sim = Sim::new("s20", specs, ids.clone(), grants);
    let fault = |sim: &Sim, i: usize, k: usize, day: u32| {
        let x = book(sim, i);
        (x.book.proof_cycle(&ids[k].cid, day, &kid(&keys[k])), x)
    };

    // Age 8: D0 is frozen, still in memory on node 1. Node 2 restarts: D0
    // is in its memory, never built again.
    sim.run_until(boundary(D0 + 8) + 3600, 1800);
    assert_eq!(sim.record(1, D0).state, node_api::types::CycleState::Frozen);
    sim.kill(2);
    sim.start(2);
    sim.step();
    let e8 = double_vote(&keys[1], D0, gh[1], &nid);
    for i in [1, 2] {
        assert_eq!(verdict(&sim, i, &e8), Verdict::Accept, "age 8, node {i}");
    }
    relay(&sim, &e8);
    sim.step();
    sim.step();
    for i in [1, 2, 3] {
        let (p, x) = fault(&sim, i, 1, D0);
        assert_eq!(p, Some(D0 + 8), "age 8, node {i}");
        assert!(!x.book.is_excluded(&ids[1].cid, D0 + 8) && x.book.is_excluded(&ids[1].cid, D0 + 9), "node {i}");
        assert_eq!(stored(&sim, i, D0), 1, "node {i}");
    }

    // Age 9: the prune of D0 + 9 took D0 out of memory everywhere.
    sim.run_until(boundary(D0 + 9) + 3600, 1800);
    let e9 = double_vote(&keys[2], D0, gh[2], &nid);
    for i in [1, 2] {
        assert_eq!(verdict(&sim, i, &e9), Verdict::Accept, "age 9, node {i}");
    }
    relay(&sim, &e9);
    sim.step();
    sim.step();
    for i in [1, 2, 3] {
        let (p, x) = fault(&sim, i, 2, D0);
        assert_eq!(p, Some(D0 + 9), "age 9, node {i}");
        assert!(x.book.is_excluded(&ids[2].cid, D0 + 10), "node {i}");
    }

    // Every node stops. Nodes 1 and 2 start again on D0 + 731.
    for i in 0..4 {
        sim.kill(i);
    }
    sim.clock.advance(boundary(D0 + 731) + 3600 - sim.clock.now());
    for i in [1, 2] {
        sim.start(i);
    }
    sim.step();
    // What they held came back: offered again, it is not taken twice.
    for i in [1, 2] {
        assert_eq!(verdict(&sim, i, &e8), Verdict::Ignore, "node {i}");
    }
    // Age 730 counts, by D0 + 1's stored roster; age 731 is ignored.
    let e730 = double_vote(&keys[3], D0 + 1, gh[3], &nid);
    let e731 = double_vote(&keys[3], D0, gh[3], &nid);
    for i in [1, 2] {
        assert_eq!(verdict(&sim, i, &e730), Verdict::Accept, "age 730, node {i}");
        assert_eq!(verdict(&sim, i, &e731), Verdict::Ignore, "age 731, node {i}");
    }
    relay(&sim, &e730);
    relay(&sim, &e731);
    sim.step();
    sim.step();
    for i in [1, 2] {
        let (p, x) = fault(&sim, i, 3, D0 + 1);
        assert_eq!(p, Some(D0 + 731), "age 730, node {i}");
        assert!(!x.book.is_excluded(&ids[3].cid, D0 + 731) && x.book.is_excluded(&ids[3].cid, D0 + 732), "node {i}");
        assert_eq!(fault(&sim, i, 3, D0).0, None, "age 731, node {i}");
        assert_eq!((stored(&sim, i, D0), stored(&sim, i, D0 + 1)), (2, 1), "node {i}: e8, e9; e730");
    }
}

/// A peer that serves what an honest node serves, except that the FINAL
/// certificates of one cycle also list one account as excluded. Its
/// gossip is ignored.
struct Liar {
    honest: std::sync::Arc<dyn SyncServer>,
    day: u32,
    invented: [u8; 32],
}

impl SyncServer for Liar {
    fn answer(&self, from: &PeerRef, request: &SyncRequest) -> SyncAnswer {
        let answer = self.honest.answer(from, request);
        match (request, answer) {
            (SyncRequest::Objects(ObjectQuery::Certificates(d)), SyncAnswer::Objects(list)) if *d == self.day => {
                let lied = list
                    .into_iter()
                    .map(|ce| match Certificate::decode(&ce) {
                        Ok(mut c) => {
                            c.excluded_accounts.push(self.invented);
                            c.excluded_accounts.sort();
                            c.excluded_accounts.dedup();
                            c.encode().unwrap()
                        }
                        Err(_) => ce,
                    })
                    .collect();
                SyncAnswer::Objects(lied)
            }
            (_, answer) => answer,
        }
    }
}

struct Deaf;

impl InboundValidator for Deaf {
    fn validate(&self, _: TopicKind, _: &Message, _: &PeerRef, _: u64) -> Verdict {
        Verdict::Ignore
    }
}

/// S21 (B107; the network D162, "Evidence first"). A joining node takes when
/// and how long an account was excluded from its peers' certificates
/// (P53 §13.1, "Joining nodes"), which nobody signs as a whole. Two of its
/// three peers list the joiner's own account on one past cycle: a whole run
/// of one cycle, which used to read as a first incident of 30 cycles, so the
/// joiner stopped signing on their word. Now a run opens nothing until the
/// node holds a double vote of the account, checked against the named
/// cycle's roster. The network's real fault, a key on two machines on D0,
/// reaches the joiner by sync from the same peers: it checks it against
/// D0's FINAL certificate and roster, and excludes that account for the
/// same cycles as the network, the incident proven on D0, a first step.
#[test]
fn s21_peer_timelines_cannot_invent_an_exclusion() {
    let (mut specs, ids, keys) = equal(7, 1_000);
    let ids: Vec<Identity> = ids.into_iter().take(5).collect();
    // 0-2 honest; 3 runs a copy of node 0's key and computes another root on
    // D0; 4 joins on D0 + 12; 5 and 6 are the liars' places on the bus.
    // Both sign on when they see the key sign on the other (the join lane's
    // stop, `node::elsewhere`, would keep the double vote from happening).
    specs[3] =
        Spec::keys(vec![keys[0].clone()]).faults(&format!("wrong_root_days = [{D0}]\nignore_key_elsewhere = true"));
    specs[0] = specs[0].clone().faults("ignore_key_elsewhere = true");
    specs[4].joining = true;
    specs[4].keys = vec![keys[4].clone()];
    for s in &mut specs[5..] {
        s.joining = true;
    }
    let net = devnet();
    let mut grants = grants_for(&net, &ids[..3], &keys[..3]);
    grants.extend(grants_for(&net, &ids[4..5], &keys[4..5]));
    let mut sim = Sim::new("s21", specs, ids.clone(), grants);
    let (offender, joiner) = (ids[0].cid, ids[4].cid);
    sim.run_until(after_final(D0 + 1), 1800);
    // The network proved the double vote on D0: account 0 is excluded from
    // D0 + 1 for 30 cycles.
    let live = book(&sim, 1);
    assert_eq!(live.book.incidents(&offender).iter().map(|i| (i.proven, i.step)).collect::<Vec<_>>(), vec![(D0, 1)]);

    sim.run_until(boundary(D0 + 12) + 1800, 1800);
    // The joiner's peers: node 0 and the two liars, who serve node 0's
    // answers with the joiner's account added to D0 + 5's excluded list.
    sim.bus.set_links(&[4], &[1, 2, 3], false);
    let honest: std::sync::Arc<dyn SyncServer> = sim.node(0).inbound();
    for i in [5, 6] {
        let liar = Liar { honest: honest.clone(), day: D0 + 5, invented: joiner };
        sim.bus.register(i, std::sync::Arc::new(Deaf), std::sync::Arc::new(liar));
    }
    sim.start(4);
    sim.run_until(after_final(D0 + 14), 1800);

    let x = book(&sim, 4);
    // The lie reached the joiner: its timeline shows a whole run of the
    // joiner's account, which opens nothing.
    let node::books::JournalEntry::Joining { first_live, asked, served } = &x.journal()[0] else {
        panic!("not a joining book: {:?}", x.journal());
    };
    let served: Vec<std::collections::BTreeMap<u32, Vec<[u8; 32]>>> = served
        .iter()
        .map(|m| m.iter().map(|(c, l)| (*c, l.iter().map(|s| node_api::hex::parse32(s).unwrap()).collect())).collect())
        .collect();
    let timeline = protocol::exclusion::CertificateTimeline::new(asked.0..asked.1, &served);
    let runs: Vec<_> = timeline.whole_runs(&joiner, *first_live).into_iter().map(|r| r.cycles).collect();
    assert_eq!(runs, vec![D0 + 5..D0 + 6], "the liars' run");
    assert!(x.book.incidents(&joiner).is_empty());
    assert!((D0..D0 + 40).all(|n| !x.book.is_excluded(&joiner, n)));
    for day in [D0 + 13, D0 + 14] {
        let r = sim.record(4, day);
        assert_eq!(r.keys[0].outcome, Outcome::Signed, "the joiner signs on {day}: {r:?}");
    }
    // The real fault: fetched, checked and timed as the network timed it.
    assert_eq!(x.book.proof_cycle(&offender, D0, &kid(&keys[0])), Some(D0));
    assert_eq!(x.book.incidents(&offender), live.book.incidents(&offender));
    for n in D0..D0 + 40 {
        assert_eq!(x.book.is_excluded(&offender, n), live.book.is_excluded(&offender, n), "cycle {n}");
    }
    assert_eq!(stored(&sim, 4, D0), 1, "the joiner keeps the evidence and serves it in turn");
    let served = sim.node(4).inbound().answer(&PeerRef("s21".into()), &SyncRequest::Objects(ObjectQuery::Evidence(D0)));
    assert!(matches!(&served, SyncAnswer::Objects(o) if o.len() == 1), "{served:?}");
    // A restart keeps all of it.
    sim.kill(4);
    sim.start(4);
    sim.step();
    let again = sim.node(4).inbound().answer(&PeerRef("s21".into()), &SyncRequest::Objects(ObjectQuery::Evidence(D0)));
    assert_eq!(again, served);
    let y = book(&sim, 4);
    assert_eq!(y.book.incidents(&offender), live.book.incidents(&offender));
    assert!(y.book.incidents(&joiner).is_empty());
}
