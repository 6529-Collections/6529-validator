//! Regression tests of the security review's H2 (its proof of concept,
//! `secrev_sync_grants.rs`): a peer's answer to `sync/grants` must pass the
//! gossip path's checks and more before anything is kept, and votes naming
//! made-up grants must not make the node ask its peers without bound.
//!
//! In the review, 2,592 junk grants (wallets with no TDH, never asked for,
//! 16 keys each) grew the grant book from 328 bytes to 6.35 MB and held the
//! core lock for 30.4 s in one tick.

mod common;

use common::*;
use keys::eip712;
use keys::keccak256;
use node_api::ports::{InboundValidator, Network, PeerRef, SyncServer, TopicKind, Verdict};
use node_api::sync::{GrantQuery, RefusedReason, SyncAnswer, SyncRequest};
use node_api::{Clock, NetworkParams};
use protocol::ce::TopLevel;
use protocol::messages::{boundary, Grant, GrantKey, Message, Vote};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PER_ANSWER: u64 = 32;
const KEYS_PER_GRANT: usize = 16;

/// A peer that answers every grants request with junk: grants from wallets
/// with no TDH, never asked for, and (`extra`) whatever else it is given.
struct Evil {
    net: NetworkParams,
    calls: AtomicU64,
    served: AtomicU64,
    asked: Mutex<Vec<SyncRequest>>,
    extra: Mutex<Vec<Grant>>,
}

impl Evil {
    fn new(net: &NetworkParams) -> Arc<Self> {
        Arc::new(Evil {
            net: net.clone(),
            calls: AtomicU64::new(0),
            served: AtomicU64::new(0),
            asked: Mutex::default(),
            extra: Mutex::default(),
        })
    }

    fn junk(&self, n: u64) -> Grant {
        let rd = self.net.registry_domain;
        let secret = keccak256(format!("junk wallet {n}").as_bytes());
        let wallet = eip712::address_of_secret(&secret).unwrap();
        let keys: Vec<GrantKey> = (0..KEYS_PER_GRANT)
            .map(|i| {
                let k = bls(&format!("junk key {n} {i}"));
                GrantKey { pubkey: k.public_key(), share: 1, pop: k.sign_pop(&rd, &wallet) }
            })
            .collect();
        let mut g = Grant {
            account: wallet,
            auth_version: 1,
            ref_block_number: cutoff_number(D0 - 1),
            ref_block_hash: keccak256(format!("sim block {}", cutoff_number(D0 - 1)).as_bytes()),
            keys,
            wallet_signature: [0; 65],
        };
        g.wallet_signature = eip712::sign(&secret, &g.grant_hash(&rd)).unwrap();
        g
    }
}

impl SyncServer for Evil {
    fn answer(&self, _from: &PeerRef, request: &SyncRequest) -> SyncAnswer {
        match request {
            SyncRequest::Grants(q) => {
                self.asked.lock().unwrap().push(request.clone());
                let c = self.calls.fetch_add(1, Ordering::SeqCst);
                let mut list: Vec<Vec<u8>> = (0..PER_ANSWER)
                    .map(|i| {
                        self.served.fetch_add(1, Ordering::SeqCst);
                        self.junk(c * PER_ANSWER + i).encode().unwrap()
                    })
                    .collect();
                // Its extras go beside what was asked by hash or account
                // only: a grant book asked of it in full (rc.8 catch-up,
                // `GrantQuery::After`) holds what it holds, and its valid
                // grants are kept as gossiped ones are, within the cap.
                if !matches!(q, GrantQuery::After(_)) {
                    list.extend(self.extra.lock().unwrap().iter().map(|g| g.encode().unwrap()));
                }
                SyncAnswer::Grants(list)
            }
            _ => SyncAnswer::Refused(RefusedReason::NotHeld),
        }
    }
}

struct Deaf;
impl InboundValidator for Deaf {
    fn validate(&self, _t: TopicKind, _m: &Message, _f: &PeerRef, _r: u64) -> Verdict {
        Verdict::Ignore
    }
}

fn size(p: &std::path::Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

/// One honest node (node 0) and an evil peer (node 1) that relays votes and
/// answers grant requests.
fn setup(tag: &str) -> (Sim, Arc<Evil>, SimNet, Vec<keys::bls::SecretKey>, Vec<Identity>) {
    let (mut specs, ids, keys) = equal(1, 1_000);
    specs.push(Spec::keys(vec![bls("evil node key")]));
    let net = devnet();
    let grants = grants_for(&net, &ids, &keys);
    let mut sim = Sim::new(tag, specs, ids.clone(), grants);
    sim.kill(1);
    let evil = Evil::new(&net);
    let evil_net = SimNet { i: 1, bus: sim.bus.clone() };
    evil_net.start(Arc::new(Deaf), evil.clone()).unwrap();
    (sim, evil, evil_net, keys, ids)
}

/// The review's proof of concept, fixed: forged votes (a known key, a bad
/// signature) naming made-up grants are rejected before the node asks
/// anyone for anything, and the grant book does not grow.
#[test]
fn h2_forged_votes_make_the_node_ask_nobody() {
    let (mut sim, evil, evil_net, keys, _) = setup("h2-forged");
    let book = sim.dirs[0].store().join("books").join("grants.bin");
    let before = size(&book);
    let forged = |round: u64| Vote {
        cycle_day: D0,
        cycle_root: [7; 32],
        source_class: keys::digests::SourceClass::Verified,
        key_id: kid(&keys[0]),
        grant_hash: keccak256(format!("no such grant {round}").as_bytes()),
        signature: keys[0].sign_report(&[0; 32], 0, keys::digests::ReportKind::Cycle, &[0; 32]),
    };
    // One while D0 is open but not judged yet (B_N + 1 not final): kept
    // aside, then dropped for its signature when the cycle can be judged.
    sim.run_until(boundary(D0) + 60, 600);
    evil_net.publish(TopicKind::Votes, forged(99).encode().unwrap()).unwrap();
    sim.step();
    let mut t = boundary(D0) + 1800;
    let mut slowest = Duration::ZERO;
    for round in 0..6u64 {
        evil_net.publish(TopicKind::Votes, forged(round).encode().unwrap()).unwrap();
        t += 60;
        sim.clock.advance(t - sim.clock.now());
        let start = Instant::now();
        sim.step();
        slowest = slowest.max(start.elapsed());
    }
    // The grant refresh before signing asks for node 0's own account; the
    // forged votes add no request by hash.
    let by_hash =
        evil.asked.lock().unwrap().iter().filter(|r| matches!(r, SyncRequest::Grants(GrantQuery::ByHash(_)))).count();
    assert_eq!(by_hash, 0, "a forged vote makes the node ask nobody");
    assert_eq!(size(&book), before, "no grant was kept");
    let verdicts = sim.bus.verdicts.lock().unwrap().clone();
    // The first arrives before node 0 opened the cycle (ignored); the other
    // five are rejected for their signature.
    assert!(verdicts.get("Votes").is_some_and(|v| v.2 >= 5), "forged votes are rejected: {verdicts:?}");
    assert!(slowest < Duration::from_secs(10), "slowest step {slowest:?}");
}

/// A real vote replayed with made-up grant hashes still verifies (the vote
/// digest does not cover `grantHash`): the node wants at most two hashes
/// for that key in the cycle, asks for each on its schedule (at most
/// `max_tries` times), and keeps none of the junk it is served, which was
/// never asked for and comes from wallets with no TDH.
#[test]
fn h2_replayed_votes_ask_a_bounded_number_of_times_and_junk_answers_are_dropped() {
    let (mut sim, evil, evil_net, keys, _) = setup("h2-replay");
    let book = sim.dirs[0].store().join("books").join("grants.bin");
    // Node 0 signs its vote for D0 (B_N + 1 final at t + 15 min).
    sim.run_until(boundary(D0) + 1800, 300);
    let own = sim.published_votes(&kid(&keys[0]), D0);
    assert_eq!(own.len(), 1, "node 0 signed D0");
    let real = Vote::decode(own.iter().next().unwrap()).unwrap();
    let before = size(&book);
    let mut t = boundary(D0) + 1800;
    for round in 0..40u64 {
        let mut v = real.clone();
        v.grant_hash = keccak256(format!("made-up grant {round}").as_bytes());
        evil_net.publish(TopicKind::Votes, v.encode().unwrap()).unwrap();
        t += 60;
        sim.clock.advance(t - sim.clock.now());
        sim.step();
    }
    let calls = evil.calls.load(Ordering::SeqCst);
    assert!(calls >= 1, "the first made-up hashes were asked for");
    let distinct: std::collections::BTreeSet<_> = evil
        .asked
        .lock()
        .unwrap()
        .iter()
        .flat_map(|r| match r {
            SyncRequest::Grants(GrantQuery::ByHash(h)) => h.clone(),
            _ => vec![],
        })
        .collect();
    assert!(
        distinct.len() <= node::grantsync::HASHES_PER_KEY_PER_CYCLE as usize,
        "{} hashes for one key",
        distinct.len()
    );
    let tries = node::grantsync::cfg().max_tries as usize;
    let mut per_hash: std::collections::BTreeMap<_, usize> = std::collections::BTreeMap::new();
    for r in evil.asked.lock().unwrap().iter() {
        if let SyncRequest::Grants(GrantQuery::ByHash(h)) = r {
            for x in h {
                *per_hash.entry(*x).or_default() += 1;
            }
        }
    }
    assert!(per_hash.values().all(|n| *n <= tries), "{per_hash:?}");
    let hashes: usize = evil
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|r| match r {
            SyncRequest::Grants(GrantQuery::ByHash(h)) => h.len(),
            _ => 0,
        })
        .sum();
    assert!(hashes <= node::grantsync::HASHES_PER_KEY_PER_CYCLE as usize * tries, "{hashes} asks for one key");
    assert_eq!(size(&book), before, "no junk grant kept: the grant book did not grow");
}

/// Once a key's two grant hashes for the cycle are taken (two replays of
/// its real vote), votes of that key naming other grants are held without
/// a signature check: a few at most, so made-up ones with bad signatures
/// can't fill the cycle's held votes.
#[test]
fn h2_unchecked_votes_of_a_full_key_are_bounded() {
    let (mut sim, _evil, evil_net, keys, _) = setup("h2-full-key");
    sim.run_until(boundary(D0) + 1800, 300);
    let own = sim.published_votes(&kid(&keys[0]), D0);
    let real = Vote::decode(own.iter().next().expect("node 0 signed D0")).unwrap();
    let mut t = boundary(D0) + 1800;
    let mut send = |sim: &mut Sim, v: Vote| {
        evil_net.publish(TopicKind::Votes, v.encode().unwrap()).unwrap();
        t += 30;
        sim.clock.advance(t - sim.clock.now());
        sim.step();
    };
    for round in 0..2u64 {
        let mut v = real.clone();
        v.grant_hash = keccak256(format!("made-up grant {round}").as_bytes());
        send(&mut sim, v);
    }
    let before = sim.node(0).held_votes(D0);
    let stranger = bls("not the key's holder");
    for round in 0..50u64 {
        let mut v = real.clone();
        v.grant_hash = keccak256(format!("garbage {round}").as_bytes());
        v.signature = stranger.sign_report(&[0; 32], 0, keys::digests::ReportKind::Cycle, &[0; 32]);
        send(&mut sim, v);
    }
    let after = sim.node(0).held_votes(D0);
    // Four of the key at most, the two replays among them.
    assert!(before <= 4 && after <= 4, "{before} held before, {after} after 50 made-up votes");
}

/// Votes of keys no held grant proves can't be checked: one peer that
/// relays many, each naming a made-up grant, makes the node want at most
/// `UNKNOWN_PER_PEER_PER_CYCLE` of them in the cycle, each asked for at
/// most three times, hold at most `PENDING_UNKNOWN_PER_CYCLE` of them, and
/// keep none of the junk it is served.
#[test]
fn h2_votes_of_unknown_keys_from_one_peer_are_bounded() {
    let (mut sim, evil, evil_net, _, _) = setup("h2-unknown-keys");
    let book = sim.dirs[0].store().join("books").join("grants.bin");
    sim.run_until(boundary(D0) + 1800, 300);
    let before = size(&book);
    let stranger = bls("a key no grant names");
    let forged = |n: u64| Vote {
        cycle_day: D0,
        cycle_root: [7; 32],
        source_class: keys::digests::SourceClass::Verified,
        key_id: keccak256(format!("unknown key {n}").as_bytes()),
        grant_hash: keccak256(format!("made-up grant {n}").as_bytes()),
        signature: stranger.sign_report(&[0; 32], 0, keys::digests::ReportKind::Cycle, &[0; 32]),
    };
    let mut t = boundary(D0) + 1800;
    for round in 0..100u64 {
        evil_net.publish(TopicKind::Votes, forged(round).encode().unwrap()).unwrap();
        t += 60;
        sim.clock.advance(t - sim.clock.now());
        sim.step();
    }
    // Many more, fifty a step: the votes held for their grants are bounded
    // apart from real ones, before the day is judged and after.
    for batch in 0..6u64 {
        for i in 0..50u64 {
            evil_net.publish(TopicKind::Votes, forged(1_000 + batch * 50 + i).encode().unwrap()).unwrap();
        }
        t += 60;
        sim.clock.advance(t - sim.clock.now());
        sim.step();
    }
    let held = sim.node(0).held_votes(D0);
    assert!(held <= node::core::PENDING_UNKNOWN_PER_CYCLE as usize, "{held} votes of unknown keys held");
    let mut per_hash: std::collections::BTreeMap<_, usize> = std::collections::BTreeMap::new();
    for r in evil.asked.lock().unwrap().iter() {
        if let SyncRequest::Grants(GrantQuery::ByHash(h)) = r {
            for x in h {
                *per_hash.entry(*x).or_default() += 1;
            }
        }
    }
    assert!(!per_hash.is_empty(), "the first were asked for");
    assert!(per_hash.len() <= node::grantsync::UNKNOWN_PER_PEER_PER_CYCLE as usize, "{} hashes", per_hash.len());
    let tries = node::grantsync::cfg().max_tries_unverified as usize;
    assert!(per_hash.values().all(|n| *n <= tries), "{per_hash:?}");
    assert_eq!(size(&book), before, "no junk grant kept");
}

/// A grant that was asked for, from a wallet with TDH, is kept from a sync
/// answer even when the same answer carries junk and other grants of the
/// same wallet that nobody asked for; those are dropped.
#[test]
fn h2_an_asked_grant_is_kept_beside_junk_and_unasked_grants_are_dropped() {
    let (mut specs, mut ids, keys) = equal(2, 1_000);
    specs.push(Spec::keys(vec![bls("evil node key")]));
    // A third identity with TDH and no node: its grants are valid, and
    // nobody asks for them.
    ids.push(Identity::new("id 2", 1_000));
    let net = devnet();
    let rd = net.registry_domain;
    // Every node holds key 0's grant; key 1's only its own node.
    let grants: Vec<_> = grants_for(&net, &ids[..2], &keys).into_iter().take(1).collect();
    let mut sim = Sim::new("h2-asked", specs, ids.clone(), grants);
    let g1 = grant(&net, &ids[1], 1, cutoff_number(D0 - 1), &[(&keys[1], 1)]);
    assert!(sim.node(1).import_grant(&g1).unwrap());
    // Node 2 turns evil: junk, plus valid grants nobody asked for.
    sim.kill(2);
    let evil = Evil::new(&net);
    let extra_key = bls("id 2 key");
    let unasked: Vec<Grant> =
        (1..9).map(|v| grant(&net, &ids[2], v, cutoff_number(D0 - 1), &[(&extra_key, 1)])).collect();
    {
        let mut extra = evil.extra.lock().unwrap();
        extra.push(g1.clone());
        extra.extend(unasked.iter().cloned());
    }
    let evil_net = SimNet { i: 2, bus: sim.bus.clone() };
    evil_net.start(Arc::new(Deaf), evil.clone()).unwrap();
    sim.run_until(after_final(D0), 600);
    let held = |hashes: Vec<[u8; 32]>| match sim
        .node(0)
        .inbound()
        .answer(&peer(1), &SyncRequest::Grants(GrantQuery::ByHash(hashes)))
    {
        SyncAnswer::Grants(g) => g.len(),
        a => panic!("{a:?}"),
    };
    assert_eq!(held(vec![g1.grant_hash(&rd)]), 1, "the asked-for grant is kept");
    assert_eq!(held(unasked.iter().map(|g| g.grant_hash(&rd)).collect()), 0, "grants never asked for are not");
    // Key 1's vote, judged once its grant came, is in node 0's certificate.
    let c = sim.record(0, D0).certificate.unwrap();
    assert_eq!(c.signing_accounts, 2, "{c:?}");
}
