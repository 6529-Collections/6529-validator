//! B93: a joiner without its history checks the network's newest agreed
//! days forward from its history checkpoint as soon as a peer connects,
//! apart from D130's walk and its download (ARCHITECTURE.md §2.9, "The
//! chain at connect"). B84: a D130 attempt that fails is tried again after
//! 30 s, 1 min and 2 min, then every 10 min, and the ladder starts again
//! when more peers connect.

mod common;

use common::*;
use node_api::ports::{HistoryPeers, InboundValidator, PeerRef, SyncServer, TopicKind, Verdict};
use node_api::status::Outcome;
use node_api::sync::{ObjectQuery, RefusedReason, SyncAnswer, SyncRequest};
use node_api::{Clock, PortError};
use protocol::messages::{boundary, History, Message};
use protocol::reports::Served;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// A client's words for a wait that no quick retry of its own ends.
const SLOW: &str = "waiting for a peer that serves the roster of the checkpoint's cycle";

/// A wired client that refuses every round, counting its calls: the
/// history never comes through it.
struct Refusing {
    calls: Arc<AtomicU64>,
}

impl HistoryPeers for Refusing {
    fn served(&self, _: u32, _: usize) -> Result<Vec<Served>, PortError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(PortError::Unavailable(SLOW.into()))
    }
    fn bundle(&self, _: &History) -> Result<Vec<u8>, PortError> {
        Err(PortError::Unavailable("no bundle".into()))
    }
}

/// Node `i`'s view of cycle `day` as a history checkpoint, as the release
/// pipeline reads it from its own node.
fn checkpoint_of(sim: &Sim, i: usize, day: u32) -> String {
    let r = sim.record(i, day);
    let cert = r.certificate.as_ref().expect("a certificate");
    assert!(cert.flags.iter().any(|f| f == "FINAL"), "{r:?}");
    format!(
        "{day}:{}:{}:{}:{}:{}",
        r.header.as_ref().unwrap().cutoff_number,
        r.history_root.as_ref().unwrap(),
        r.history_count.unwrap(),
        r.cycle_root.as_ref().unwrap(),
        cert.roster_root
    )
}

/// Each account's signed weight in a certificate's view, this node's own
/// among them, largest first.
fn signed_accounts(v: &node_api::status::CertificateView) -> Vec<u64> {
    let mut w = v.signer_weights.clone();
    if v.own_signed > 0 {
        w.push(v.own_signed);
    }
    w.sort_unstable_by(|a, b| b.cmp(a));
    w
}

/// Node 3 joins at `D0 + 2` with a checkpoint of `D0` set by its operator,
/// and a wired client that never serves it the history.
fn joiner(sim: &mut Sim) -> Arc<AtomicU64> {
    let cp = checkpoint_of(sim, 0, D0);
    sim.specs[3].extra = format!("[ethereum.history]\ncheckpoints = [\"{cp}\"]\n");
    sim.start(3);
    let calls = Arc::new(AtomicU64::new(0));
    sim.node(3).set_history_peers(Arc::new(Refusing { calls: calls.clone() }));
    calls
}

/// B93 (rc.5: "Nothing reported yet · 4 validators connected" for minutes):
/// within the first pass after its peers connect, a joiner shows the
/// network's newest agreed day, checked from its checkpoint through each
/// day's signers: STRONG, its signed share, its roster's accounts and the
/// day's header, while D130's walk has taken nothing. It moves on once the
/// next day is final, still without the history.
#[test]
fn a_joiner_shows_the_newest_agreed_day_from_its_checkpoint_before_it_holds_the_history() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("chain-shown", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    let calls = joiner(&mut sim);
    let nv = sim.node(3).status_api().network();
    assert_eq!((nv.newest_agreed, nv.newest_agreed_checkpoint), (None, None), "nothing checked before a peer");
    let t0 = sim.clock.now();
    sim.run_until(t0 + 30, 30);
    assert!(calls.load(Ordering::SeqCst) >= 1, "D130's walk ran, and took nothing");
    let data = sim.node(3).status_api().status().data;
    assert_eq!(data.history, "NONE", "{data:?}");

    let nv = sim.node(3).status_api().network();
    let shown = nv.newest_agreed.clone().expect("the network's newest agreed day");
    let theirs = sim.record(0, D0 + 1).certificate.expect("node 0's certificate");
    assert_eq!(shown.cycle_day, D0 + 1, "the newest final day, not the checkpoint's: {shown:?}");
    assert_eq!((shown.level.as_str(), &shown.cycle_root), ("STRONG", &theirs.cycle_root));
    assert!(shown.flags.iter().any(|f| f == "FINAL") && shown.verified_here, "{shown:?}");
    assert_eq!((shown.signed_weight, shown.w), (theirs.signed_weight, theirs.w), "its signed share");
    assert_eq!((shown.signed_keys, shown.key_count), (theirs.signed_keys, theirs.key_count));
    assert_eq!(shown.signing_accounts, theirs.signing_accounts);
    assert!(shown.roster_accounts >= 3, "{shown:?}");
    assert_eq!(shown.roster_accounts, theirs.roster_accounts, "the accounts of the roster it was checked on");
    assert_eq!(signed_accounts(&shown), signed_accounts(&theirs), "each account's weight");
    assert_eq!(shown.unsigned_weights, theirs.unsigned_weights);
    assert_eq!(shown.own_weight, None, "the joiner's key is not on that day's roster");
    assert_eq!(nv.newest_agreed_checkpoint, Some(D0));
    let header = nv.newest_agreed_header.clone().expect("the day's header");
    assert_eq!(Some(&header), sim.record(0, D0 + 1).header.as_ref());
    assert_eq!((header.cycle_day, header.total_tdh, header.identity_count), (D0 + 1, 4_000, 10));
    // Not "being signed" up to a day the network agreed on.
    assert_eq!(nv.latest_final_day, Some(D0 + 1), "{nv:?}");
    assert!(nv.latest_certified_day >= Some(D0 + 1), "{nv:?}");

    sim.run_until(after_final(D0 + 2) + 600, 300);
    let nv = sim.node(3).status_api().network();
    let shown = nv.newest_agreed.expect("the next day");
    assert_eq!(shown.cycle_day, D0 + 2);
    assert_eq!(Some(shown.cycle_root), sim.record(0, D0 + 2).certificate.map(|c| c.cycle_root));
    assert_eq!(nv.newest_agreed_checkpoint, Some(D0));
    assert_eq!(nv.newest_agreed_header.map(|h| h.cycle_day), Some(D0 + 2));
    assert_eq!(sim.node(3).status_api().status().data.history, "NONE");
}

/// A network without a checkpoint for the joiner (a devnet whose operator
/// set none) shows nothing from the chain: today's behaviour.
#[test]
fn without_a_checkpoint_the_chain_shows_nothing() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("chain-none", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    sim.start(3);
    let calls = Arc::new(AtomicU64::new(0));
    sim.node(3).set_history_peers(Arc::new(Refusing { calls }));
    let t0 = sim.clock.now();
    sim.run_until(t0 + 120, 30);
    let nv = sim.node(3).status_api().network();
    assert_eq!((nv.newest_agreed, nv.newest_agreed_checkpoint, nv.newest_agreed_header), (None, None, None));
}

/// A node that holds its history shows its own newest FINAL STRONG record,
/// with its header, and no checkpoint.
#[test]
fn a_node_with_its_history_shows_its_own_newest_agreed_day() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("chain-own", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1) + 600, 900);
    let nv = sim.node(0).status_api().network();
    let shown = nv.newest_agreed.expect("its own record");
    let own = sim.record(0, D0 + 1);
    assert_eq!(Some(&shown), own.certificate.as_ref());
    assert_eq!(nv.newest_agreed_checkpoint, None);
    assert_eq!(nv.newest_agreed_header, own.header);
}

/// A peer that serves the honest network's objects of the checkpoint's
/// cycle, and a forged network's of every later one: Roster objects,
/// certificates and reports made and signed by keys of its own, and their
/// grants, all well formed.
struct Forger {
    honest: Arc<dyn SyncServer>,
    forged: Arc<dyn SyncServer>,
    from_day: u32,
}

impl SyncServer for Forger {
    fn answer(&self, from: &PeerRef, req: &SyncRequest) -> SyncAnswer {
        match req {
            SyncRequest::Objects(ObjectQuery::Certificates(d) | ObjectQuery::CycleReports(d)) => {
                if *d >= self.from_day {
                    self.forged.answer(from, req)
                } else {
                    self.honest.answer(from, req)
                }
            }
            SyncRequest::Objects(ObjectQuery::Roster(_)) => match self.honest.answer(from, req) {
                SyncAnswer::Objects(o) if !o.is_empty() => SyncAnswer::Objects(o),
                _ => self.forged.answer(from, req),
            },
            SyncRequest::Grants(_) => {
                let mut all = Vec::new();
                for s in [&self.honest, &self.forged] {
                    if let SyncAnswer::Grants(g) = s.answer(from, req) {
                        all.extend(g);
                    }
                }
                SyncAnswer::Grants(all)
            }
            _ => SyncAnswer::Refused(RefusedReason::NotHeld),
        }
    }
}

/// The forger's gossip: it takes nothing.
struct Mute;

impl InboundValidator for Mute {
    fn validate(&self, _: TopicKind, _: &Message, _: &PeerRef, _: u64) -> Verdict {
        Verdict::Ignore
    }
}

/// B93: "never trust anything not endorsed by the chain". A joiner whose
/// only peer serves a forged network's days after its checkpoint (their own
/// Roster objects, STRONG certificates and grants) shows the checkpoint's
/// own day, never a forged one. Once an honest peer connects, the next run,
/// seconds later, reaches the network's newest day.
#[test]
fn a_forged_roster_and_certificate_are_not_shown() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    // Slot 4: the forger's, never a node of its own.
    let mut slot = Spec::keys(vec![]);
    slot.joining = true;
    specs.push(slot);
    let mut sim = Sim::new("chain-forged", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.bus.set_links(&[4], &[0, 1, 2], false);
    let fids: Vec<Identity> = (0..4).map(|i| Identity::new(&format!("forger {i}"), 5_000)).collect();
    let fkeys: Vec<_> = (0..4).map(|i| bls(&format!("forger key {i}"))).collect();
    let fspecs = fkeys.iter().map(|k| Spec::keys(vec![k.clone()])).collect();
    let mut forged = Sim::new("chain-forger", fspecs, fids.clone(), grants_for(&devnet(), &fids, &fkeys));
    for (t, step) in [(after_final(D0 + 1), 900), (boundary(D0 + 2) + 600, 600)] {
        sim.run_until(t, step);
        forged.run_until(t, step);
    }
    let fake = forged.record(0, D0 + 1).certificate.expect("the forged network's certificate");
    let real = sim.record(0, D0 + 1).certificate.expect("the network's certificate");
    assert!(fake.level == "STRONG" && fake.flags.iter().any(|f| f == "FINAL"), "{fake:?}");
    assert_ne!(fake.cycle_root, real.cycle_root);
    assert_ne!(fake.roster_root, real.roster_root);

    // The joiner reaches the forger alone.
    sim.bus.set_links(&[3], &[0, 1, 2], false);
    joiner(&mut sim);
    let forger = Forger { honest: sim.node(0).inbound(), forged: forged.node(0).inbound(), from_day: D0 + 1 };
    sim.bus.register(4, Arc::new(Mute), Arc::new(forger));
    let t0 = sim.clock.now();
    sim.run_until(t0 + 60, 10);
    let nv = sim.node(3).status_api().network();
    let shown = nv.newest_agreed.clone().expect("the checkpoint's own day, checked on its roster");
    assert_eq!(shown.cycle_day, D0, "{shown:?}");
    assert_eq!(Some(&shown.cycle_root), sim.record(0, D0).cycle_root.as_ref());
    assert_ne!(shown.cycle_root, fake.cycle_root);
    assert_eq!(nv.newest_agreed_checkpoint, Some(D0));
    assert_eq!(nv.latest_final_day, Some(D0), "no forged day counts as final: {nv:?}");
    // It took the forged rosters' grants, so the forged certificates
    // verified on their own rosters: the trusted roster's keys did not sign
    // them.
    let rd = devnet().registry_domain;
    let forged_grants: Vec<[u8; 32]> = grants_for(&devnet(), &fids, &fkeys).iter().map(|g| g.grant_hash(&rd)).collect();
    let asked = sim.bus.requests.lock().unwrap().iter().any(|(from, to, r)| {
        matches!((from, to, r), (3, 4, SyncRequest::Grants(node_api::sync::GrantQuery::ByHash(h)))
            if h.iter().any(|x| forged_grants.contains(x)))
    });
    assert!(asked, "the forged rosters' grants were asked for");

    // An honest peer: the run that came up short is tried again in seconds.
    sim.bus.set_links(&[3], &[1], true);
    let t1 = sim.clock.now();
    sim.run_until(t1 + 40, 2);
    let nv = sim.node(3).status_api().network();
    let shown = nv.newest_agreed.expect("the network's newest day");
    assert_eq!((shown.cycle_day, &shown.cycle_root), (D0 + 1, &real.cycle_root), "{shown:?}");
    assert_eq!(signed_accounts(&shown), signed_accounts(&real));
    assert_eq!(sim.node(3).status_api().status().data.history, "NONE");
}

/// When the joiner's attempts happened, protocol time: one tick every
/// `step` seconds up to `until`, and an attempt whenever its wired client
/// was asked again.
fn attempts(sim: &mut Sim, calls: &AtomicU64, until: u64, step: u64) -> Vec<u64> {
    let mut seen = calls.load(Ordering::SeqCst);
    let mut at = Vec::new();
    while sim.clock.now() < until {
        let next = sim.clock.now() + step;
        sim.run_until(next, step);
        let c = calls.load(Ordering::SeqCst);
        if c > seen {
            at.push(sim.clock.now());
            seen = c;
        }
    }
    at
}

/// B84 (rc.5: the first attempt, 2 seconds after start, failed, and the
/// next came 10 minutes later though more peers had connected): after the
/// first failures in a row the next attempt comes 30 s, 1 min and 2 min
/// later, then every 10 min, protocol time. More peers start the ladder
/// again.
#[test]
fn a_failed_join_is_tried_again_after_30_s_1_min_2_min_then_10_min() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("b84-ladder", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    // Two peers: node 2 is out of reach.
    sim.bus.set_links(&[3], &[2], false);
    sim.start(3);
    let calls = Arc::new(AtomicU64::new(0));
    sim.node(3).set_history_peers(Arc::new(Refusing { calls: calls.clone() }));
    let t0 = sim.clock.now();
    let at = attempts(&mut sim, &calls, t0 + 1_500, 10);
    assert_eq!(at.first(), Some(&(t0 + 10)), "the first attempt, at the first pass with peers");
    let gaps: Vec<u64> = at.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps, vec![30, 60, 120, 600, 600], "attempts at {at:?}");
    let note = sim.node(3).status_api().status().data.history_note.unwrap_or_default();
    assert_eq!(note, format!("waiting for the network's history: {SLOW}"), "the client's words");

    // Node 2 connects: an attempt comes at once (the last was over a minute
    // ago), and the ladder starts again.
    let last = *at.last().unwrap();
    let t1 = sim.clock.now();
    sim.bus.set_links(&[3], &[2], true);
    let at = attempts(&mut sim, &calls, t1 + 300, 10);
    assert!(t1 >= last + 60);
    assert_eq!(at.first(), Some(&(t1 + 10)), "the new peer brings an attempt: {at:?}");
    let gaps: Vec<u64> = at.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps, vec![30, 60, 120], "attempts at {at:?}");
}

// ------------------------------------------------ S19: the same signatures

/// A peer that serves the honest network's objects, but for the days of
/// `certs` the certificates there and the Roster objects of `rosters`, and
/// for the days of `reports` those reports beside the honest ones.
struct Reweigher {
    honest: Arc<dyn SyncServer>,
    rosters: std::collections::BTreeMap<[u8; 32], Vec<u8>>,
    certs: std::collections::BTreeMap<u32, Vec<Vec<u8>>>,
    reports: std::collections::BTreeMap<u32, Vec<Vec<u8>>>,
}

impl SyncServer for Reweigher {
    fn answer(&self, from: &PeerRef, req: &SyncRequest) -> SyncAnswer {
        match req {
            SyncRequest::Objects(ObjectQuery::Certificates(d)) if self.certs.contains_key(d) => {
                SyncAnswer::Objects(self.certs[d].clone())
            }
            SyncRequest::Objects(ObjectQuery::Roster(r)) if self.rosters.contains_key(r) => {
                SyncAnswer::Objects(vec![self.rosters[r].clone()])
            }
            SyncRequest::Objects(ObjectQuery::CycleReports(d)) if self.reports.contains_key(d) => {
                let mut all = match self.honest.answer(from, req) {
                    SyncAnswer::Objects(o) => o,
                    _ => Vec::new(),
                };
                all.extend(self.reports[d].iter().cloned());
                SyncAnswer::Objects(all)
            }
            _ => self.honest.answer(from, req),
        }
    }
}

/// `r` for cycle `day`, its keys in the same order, with `heavy`'s weight a
/// thousand times its own.
fn reweighed(r: &protocol::messages::Roster, heavy: &[u8; 32], day: u32) -> protocol::messages::Roster {
    let entries = r
        .entries
        .iter()
        .map(|e| protocol::messages::RosterEntry {
            weight: if e.key_id == *heavy { e.weight * 1_000 } else { e.weight },
            ..e.clone()
        })
        .collect();
    protocol::messages::Roster { cycle_day: day, weight_basis: r.weight_basis, entries }
}

/// `cert`'s bits and signatures with the totals `r` gives them.
fn refit(cert: &protocol::messages::Certificate, r: &protocol::messages::Roster) -> protocol::messages::Certificate {
    let mut c = cert.clone();
    let (root, w) = r.root().unwrap();
    for g in &mut c.groups {
        g.weight = (0..r.entries.len())
            .filter(|i| protocol::messages::bit(&g.bitfield, *i))
            .map(|i| r.entries[i].weight)
            .sum();
    }
    c.signed_weight = c.groups.iter().map(|g| g.weight).sum();
    (c.roster_root, c.w) = (root, w);
    c
}

/// S19 (AGREE-01, rc.8): the same valid signatures cannot authenticate
/// changed weights. The joiner's only peer serves the network's own FINAL
/// certificate of D0 + 1 on its Roster object re-weighed so that node 2's
/// key holds almost all of W: the same keys and bits, so the same
/// signatures verify there and it is STRONG. For D0 + 2 it serves a FINAL
/// certificate of a false root that node 2's key alone signed, STRONG on
/// that roster, and that key's report of a false history. Before rc.8 the
/// walk trusted the re-weighed roster from D0 + 1 on, showed the false root
/// and took the false history. Now the joiner shows D0 + 1 weighed with its
/// checkpoint's roster, never the false root; it takes the checkpoint's
/// history of D0, computes the days after it itself with the network's
/// roots, and signs.
#[test]
fn s19_a_reweighed_roster_moves_neither_the_chain_nor_the_history() {
    use protocol::ce::TopLevel;
    use protocol::messages::{
        bitfield_len, set_bit, Certificate, CycleReport, CycleReportBody, CycleStatus, DualRun, SignerGroup,
    };
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut slot = Spec::keys(vec![]);
    slot.joining = true;
    specs.push(slot);
    let net = devnet();
    let nid = net.network_id;
    let mut sim = Sim::new("s19", specs, ids.clone(), grants_for(&net, &ids, &keys));
    sim.bus.set_links(&[4], &[0, 1, 2], false);
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    let honest = sim.node(0).inbound();
    let objects = |q: ObjectQuery| match honest.answer(&peer(9), &SyncRequest::Objects(q)) {
        SyncAnswer::Objects(o) => o,
        a => panic!("{a:?}"),
    };
    let heavy = kid(&keys[2]);
    // D0 + 1: the network's FINAL certificate, on its roster re-weighed.
    let real = objects(ObjectQuery::Certificates(D0 + 1))
        .iter()
        .map(|ce| Certificate::decode(ce).unwrap())
        .find(|c| c.has(protocol::messages::flags::FINAL))
        .expect("the network's FINAL certificate of D0 + 1");
    let real_roster = protocol::messages::Roster::decode(&objects(ObjectQuery::Roster(real.roster_root))[0]).unwrap();
    let f1r = reweighed(&real_roster, &heavy, D0 + 1);
    let f1 = refit(&real, &f1r);
    assert_eq!(
        f1.groups.iter().map(|g| &g.aggregate).collect::<Vec<_>>(),
        real.groups.iter().map(|g| &g.aggregate).collect::<Vec<_>>()
    );
    assert_ne!(f1.roster_root, real.roster_root);
    assert_eq!(protocol::certificate::level(f1.signed_weight, f1.w), protocol::certificate::Level::Strong);
    // D0 + 2: a false root, node 2's key alone, on the re-weighed roster.
    let f2r = reweighed(&real_roster, &heavy, D0 + 2);
    let false_header = header(D0 + 2, true, 4_000);
    let false_root = protocol::messages::cycle_root(&false_header, &nid);
    let class = keys::digests::SourceClass::Verified;
    let raw = blst::min_pk::SecretKey::from_bytes(keys::test_utils::secret_bytes(&keys[2]).as_ref()).unwrap();
    let digest = keys::digests::vote_digest(&nid, D0 + 2, &false_root, class);
    let sig = keys::bls::Signature::from_bytes(&raw.sign(&digest, keys::bls::SIG_DST, &[]).compress()).unwrap();
    let mut bitfield = vec![0u8; bitfield_len(f2r.entries.len() as u32)];
    set_bit(&mut bitfield, f2r.index_of(&heavy).unwrap());
    let (f2_root, f2_w) = f2r.root().unwrap();
    let heavy_weight = f2r.entries[f2r.index_of(&heavy).unwrap()].weight;
    let f2 = Certificate {
        cycle_day: D0 + 2,
        header: false_header.clone(),
        weight_basis: f2r.weight_basis,
        roster_root: f2_root,
        roster_count: f2r.entries.len() as u32,
        w: f2_w,
        groups: vec![SignerGroup { source_class: class, bitfield, weight: heavy_weight, aggregate: sig }],
        signed_weight: heavy_weight,
        raw_signed_tdh: 0,
        raw_registered_tdh: 0,
        network_tdh: 4_000,
        signing_accounts: 1,
        flags: protocol::messages::flags::FINAL,
        excluded_accounts: vec![],
    };
    assert_eq!(protocol::certificate::level(f2.signed_weight, f2.w), protocol::certificate::Level::Strong);
    let body = CycleReportBody {
        status: CycleStatus::Signed,
        header: Some(false_header),
        source_class: Some(class),
        source_text: "a false history".into(),
        software_id: keys::keccak256(b"s19"),
        implementations: protocol::messages::implementations::RUST_CORE,
        dual_run: DualRun::Agreed,
        history: Some(History { root: keys::keccak256(b"a false history"), count: 7 }),
        diagnostics: None,
        compute_millis: 1,
        continent: None,
        infrastructure: None,
        country: None,
        state: None,
        metro: None,
    };
    let report = CycleReport::sign(D0 + 2, body, &keys[2], &nid).unwrap();
    let reweigher = Reweigher {
        honest: honest.clone(),
        rosters: [(f1.roster_root, f1r.encode().unwrap()), (f2_root, f2r.encode().unwrap())].into(),
        certs: [(D0 + 1, vec![f1.encode().unwrap()]), (D0 + 2, vec![f2.encode().unwrap()])].into(),
        reports: [(D0 + 2, vec![report.encode().unwrap()])].into(),
    };

    // The joiner reaches the re-weigher alone. Its history client refuses
    // at first, so the chain at connect runs on its own.
    sim.bus.set_links(&[3], &[0, 1, 2], false);
    let calls = joiner(&mut sim);
    sim.bus.register(4, Arc::new(Mute), Arc::new(reweigher));
    let t0 = sim.clock.now();
    sim.run_until(t0 + 60, 10);
    assert!(calls.load(Ordering::SeqCst) >= 1);
    let nv = sim.node(3).status_api().network();
    let shown = nv.newest_agreed.clone().expect("D0 + 1, checked from the checkpoint");
    let theirs = sim.record(0, D0 + 1).certificate.expect("node 0's certificate");
    assert_eq!((shown.cycle_day, &shown.cycle_root), (D0 + 1, &theirs.cycle_root), "never the false root: {shown:?}");
    assert_eq!((shown.signed_weight, shown.w), (3_000, 3_000), "the checkpoint's weights, not the re-weighed ones");
    assert_eq!(signed_accounts(&shown), vec![1_000, 1_000, 1_000]);
    assert_eq!((shown.signed_keys, shown.key_count), (3, 3));
    assert_ne!(shown.roster_root, node_api::hex::h32(&f1.roster_root));
    assert_eq!(nv.newest_agreed_checkpoint, Some(D0));
    assert_eq!(nv.latest_final_day, Some(D0 + 1), "{nv:?}");

    // Restarted with the network's own history client: it takes the
    // checkpoint's history of D0 from the re-weigher, computes the days
    // after it itself, and signs.
    sim.kill(3);
    sim.start(3);
    sim.run_until(after_final(D0 + 3), 600);
    let st = sim.node(3).status_api().status();
    assert_eq!(sim.record(3, D0).history_root, sim.record(0, D0).history_root, "{:?}", st.data);
    for d in [D0 + 1, D0 + 2, D0 + 3] {
        assert_eq!(sim.record(3, d).cycle_root, sim.record(0, d).cycle_root, "cycle {d}, computed here");
    }
    assert_ne!(sim.record(3, D0 + 2).cycle_root, Some(node_api::hex::h32(&false_root)));
    assert_eq!(sim.record(3, D0 + 3).keys[0].outcome, Outcome::Signed, "{:?}", sim.record(3, D0 + 3));
}

/// Node 0's answers, except the certificates and votes of one cycle while
/// `day` names it: a peer that hasn't got that day's result to give yet.
struct WithoutDay {
    inner: Arc<dyn SyncServer>,
    day: Arc<AtomicU64>,
}

impl SyncServer for WithoutDay {
    fn answer(&self, from: &PeerRef, req: &SyncRequest) -> SyncAnswer {
        let day = match req {
            SyncRequest::Objects(ObjectQuery::Certificates(d)) => Some(*d),
            SyncRequest::Votes { cycle_day, .. } => Some(*cycle_day),
            _ => None,
        };
        if day.is_some_and(|d| u64::from(d) == self.day.load(Ordering::SeqCst)) {
            return SyncAnswer::Refused(RefusedReason::NotHeld);
        }
        self.inner.answer(from, req)
    }
}

/// B152 (the devnet's S18, rc.8 gate run3): a joiner's view showed the
/// chain's newest agreed day, then, once its history was in, its own newest
/// final day, the join's, a day older, until the newer day's certificate
/// reached it. The chain's day stays shown until the node holds that day's
/// final certificate itself, then its own record.
#[test]
fn a_joiner_keeps_the_chains_newer_day_once_it_holds_the_history() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    // Slot 4: node 0's answers through a peer that can hold one day back.
    let mut slot = Spec::keys(vec![]);
    slot.joining = true;
    specs.push(slot);
    let mut sim = Sim::new("chain-kept", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.bus.set_links(&[4], &[0, 1, 2], false);
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    {
        // Nothing of D0 + 1 reaches it by gossip either.
        let mut deaf = sim.bus.deaf.lock().unwrap();
        deaf.insert((3, TopicKind::Votes));
        deaf.insert((3, TopicKind::Certs));
    }
    sim.bus.set_links(&[3], &[0, 1, 2], false);
    joiner(&mut sim);
    let held_back = Arc::new(AtomicU64::new(u64::MAX));
    sim.bus.register(4, Arc::new(Mute), Arc::new(WithoutDay { inner: sim.node(0).inbound(), day: held_back.clone() }));
    let t0 = sim.clock.now();
    sim.run_until(t0 + 30, 10);
    let nv = sim.node(3).status_api().network();
    assert_eq!(nv.newest_agreed.as_ref().map(|c| c.cycle_day), Some(D0 + 1), "the chain's day: {nv:?}");
    assert!(!nv.history_held);

    // The history comes; D0 + 1's result doesn't.
    held_back.store(u64::from(D0 + 1), Ordering::SeqCst);
    let net = Arc::new(SimNet { i: 3, bus: sim.bus.clone() });
    let client = node::history::PeersHistory::new(net, std::time::Duration::from_secs(5));
    sim.node(3).set_history_peers(Arc::new(client));
    let t1 = sim.clock.now();
    sim.run_until(t1 + 600, 10);
    let nv = sim.node(3).status_api().network();
    assert!(nv.history_held, "{:?}", sim.node(3).status_api().status().data);
    let own = sim.record(3, D0 + 1).certificate;
    assert!(
        own.as_ref().is_none_or(|c| !c.flags.iter().any(|f| f == "FINAL")),
        "no final certificate of D0 + 1 here: {own:?}"
    );
    let shown = nv.newest_agreed.clone().expect("the network's newest agreed day");
    let theirs = sim.record(0, D0 + 1).certificate.expect("node 0's certificate");
    assert_eq!((shown.cycle_day, &shown.cycle_root), (D0 + 1, &theirs.cycle_root), "never back to the join's day");
    // The day's root is the one this node computed: `ours` says so, as a
    // record's certificate does (it said false whatever the root).
    let computed = sim.record(3, D0 + 1).cycle_root;
    assert_eq!(computed.as_deref(), Some(shown.cycle_root.as_str()), "node 3 computed D0 + 1 itself");
    assert!(shown.ours, "the endorsed root is its own: {shown:?}");
    assert_eq!(nv.newest_agreed_checkpoint, Some(D0));
    assert_eq!(nv.newest_agreed_header.map(|h| h.cycle_day), Some(D0 + 1));
    assert_eq!(nv.latest_final_day, Some(D0 + 1));

    // D0 + 1's certificate reaches it: its own record from then on.
    held_back.store(u64::MAX, Ordering::SeqCst);
    sim.run_until(after_final(D0 + 2) + 600, 300);
    let nv = sim.node(3).status_api().network();
    let shown = nv.newest_agreed.expect("its own record");
    assert!(shown.cycle_day > D0, "{shown:?}");
    assert_eq!(Some(&shown), sim.record(3, shown.cycle_day).certificate.as_ref(), "as its record has it");
    assert_eq!(nv.newest_agreed_checkpoint, None);
}
