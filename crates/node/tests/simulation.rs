//! Deterministic multi-node simulations (ARCHITECTURE.md §13's scenarios
//! in process): the happy path, splits, dual-run mismatches, late grants,
//! equivocation and exclusion, a crash while signing, partitions healed by
//! anti-entropy, late windows, restarts, and the cap at 1 to 12 parties.

mod common;

use common::*;
use node_api::ports::{InboundValidator, Network, PeerRef, SyncServer, TopicKind, Verdict};
use node_api::status::Outcome;
use node_api::status::{ControlCommand, ControlReply};
use node_api::sync::{SyncAnswer, SyncRequest};
use node_api::types::{AlertLevel, CycleState};
use node_api::Clock;
use protocol::ce::TopLevel;
use protocol::messages::{boundary, CycleReport, CycleStatus, DualRun, Evidence, Message, NotSignedReason, Vote};

fn certified_everywhere(sim: &Sim, nodes: &[usize], day: u32) -> String {
    let mut root = None;
    for &i in nodes {
        let r = sim.record(i, day);
        assert_eq!(r.state, CycleState::Certified, "node {i} cycle {day}: {:?}", r);
        let c = r.certificate.as_ref().unwrap_or_else(|| panic!("node {i} cycle {day} has no certificate"));
        assert!(c.flags.contains(&"FINAL".to_string()), "node {i}: {:?}", c.flags);
        match &root {
            None => root = Some(c.cycle_root.clone()),
            Some(x) => assert_eq!(x, &c.cycle_root, "node {i} certified another root"),
        }
    }
    root.unwrap()
}

#[test]
fn s1_four_nodes_sign_and_certify_one_root_strong() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut sim = Sim::new("s1", specs, ids.clone(), grants_for(&net, &ids, &keys));
    sim.run_until(after_final(D0 + 1), 600);
    for day in [D0, D0 + 1] {
        certified_everywhere(&sim, &[0, 1, 2, 3], day);
        for i in 0..4 {
            let r = sim.record(i, day);
            let c = r.certificate.unwrap();
            assert_eq!(c.level, "STRONG");
            assert_eq!(c.signing_accounts, 4);
            // UI-SPEC A6: the ring's n and k.
            assert_eq!((c.key_count, c.signed_keys), (4, 4));
            assert_eq!(c.signed_weight, c.w);
            assert!(c.flags.contains(&"CAP_INACTIVE".to_string()), "fewer than six parties");
            assert!(!c.flags.contains(&"SPLIT".to_string()));
            assert!(c.ours);
            assert_eq!(r.keys.len(), 1);
            assert_eq!(r.keys[0].outcome, Outcome::Signed);
            assert!(r.keys[0].published_unix.is_some());
            assert!(r.keys[0].in_certificate);
            assert_eq!(r.dual_run.as_ref().unwrap().outcome, DualRun::Agreed);
            assert!(r.other_roots.is_empty());
        }
        for k in &keys {
            assert_eq!(sim.published_votes(&kid(k), day).len(), 1, "one vote per key per cycle");
        }
    }
    // The catch-up cycles before D0 gave weights and were never signed: their
    // windows closed before the node first ran (and before it held its
    // history), so they are not misses.
    for day in [D0 - 2, D0 - 1] {
        let r = sim.record(0, day);
        assert_eq!(r.not_signed.as_deref(), Some(node::BEFORE_START));
        assert!(r.keys.iter().all(|k| k.reason.as_deref() == Some(node::BEFORE_START)), "{r:?}");
        assert!(r.keys.iter().all(|k| k.outcome != Outcome::Signed));
        // Past its final time it holds no certificate, so it is not shown
        // CERTIFIED (the stage-B devnet's cosmetic bug).
        assert_eq!(r.state, CycleState::NotSigned, "day {day}: {r:?}");
        assert!(r.certificate.is_none());
    }
    // No alert above AL3 on a happy path.
    for i in 0..4 {
        let a = sim.node(i).status_api().alerts();
        assert!(a.iter().all(|x| x.level > AlertLevel::AL2), "node {i}: {a:?}");
    }
    // The status snapshot carries the network and the cycles.
    let s = sim.node(0).status_api().status();
    assert_eq!(s.network.chain_id, "6529-validator-devnet-sim");
    assert_eq!(s.keys.len(), 1);
    assert!(s.keys[0].streak_days >= 2);
    assert!(serde_json::to_string(&s).is_ok());
    let v = sim.node(0).status_api().network();
    assert_eq!(v.cycle_day, D0 + 1);
    assert!(sim.node(0).status_api().certificate_ce(D0).is_some());
}

#[test]
fn s9_a_minority_root_splits_the_cycle() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[2] = specs[2].clone().faults(&format!("wrong_root_days = [{D0}]"));
    let mut sim = Sim::new("s9", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    let majority = sim.record(0, D0).certificate.unwrap().cycle_root;
    for i in 0..4 {
        let r = sim.record(i, D0);
        assert_eq!(r.state, CycleState::Certified);
        let mut all = vec![r.certificate.clone().unwrap()];
        all.extend(r.other_roots.clone());
        assert_eq!(all.len(), 2, "node {i} holds both roots");
        for c in &all {
            assert!(c.flags.contains(&"SPLIT".to_string()), "node {i}: SPLIT on both");
        }
        let strong: Vec<_> = all.iter().filter(|c| c.level == "STRONG").collect();
        assert_eq!(strong.len(), 1);
        assert_eq!(strong[0].cycle_root, majority, "3 of 4 equal weights is STRONG");
        let alerts = sim.node(i).status_api().alerts();
        assert!(alerts.iter().any(|a| a.code == "SPLIT" && a.level == AlertLevel::AL1), "node {i}: {alerts:?}");
    }
    let n2 = sim.node(2).status_api().alerts();
    assert!(n2.iter().any(|a| a.code == "ROOT_NOT_STRONG"), "{n2:?}");
    assert_ne!(sim.record(2, D0).cycle_root.unwrap(), majority);
}

#[test]
fn s8_a_dual_run_mismatch_does_not_sign() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[1] = specs[1].clone().faults(&format!("dual_mismatch_days = [{D0}]"));
    let mut sim = Sim::new("s8", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    let r1 = sim.record(1, D0);
    assert_eq!(r1.not_signed.as_deref(), Some("DUAL_RUN_MISMATCH"));
    assert_eq!(r1.keys[0].outcome, Outcome::NotSigned);
    assert!(sim
        .node(1)
        .status_api()
        .alerts()
        .iter()
        .any(|a| a.code == "DUAL_RUN_MISMATCH" && a.level == AlertLevel::AL2));
    // Its CycleReport says so, after the window closed.
    let reports: Vec<CycleReport> = sim
        .published(TopicKind::Reports)
        .into_iter()
        .filter(|(i, _)| *i == 1)
        .filter_map(|(_, ce)| CycleReport::decode(&ce).ok())
        .filter(|r| r.cycle_day == D0)
        .collect();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].body.status, CycleStatus::NotSigned(NotSignedReason::DualRunMismatch));
    assert_eq!(reports[0].body.dual_run, DualRun::Mismatch);
    assert!(sim.published_votes(&kid(&keys[1]), D0).is_empty());
    for i in [0, 2, 3] {
        let c = sim.record(i, D0).certificate.unwrap();
        assert_eq!(c.signing_accounts, 3);
        assert_eq!(c.level, "STRONG");
    }
}

#[test]
fn a_late_grant_fetched_by_sync_lets_its_key_sign_in_the_window() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    // Node 3's grant is not in anyone's book at the start.
    let grants: Vec<_> = grants_for(&net, &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("late-grant", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 2 * 3600, 600);
    let r = sim.record(3, D0);
    assert_eq!(r.keys[0].outcome, Outcome::NotSigned);
    assert_eq!(r.keys[0].reason.as_deref(), Some("NOT_GRANTED"));
    assert_eq!(r.state, CycleState::NotSigned);
    // The wallet's grant (refBlock before B_N) reaches node 3 only.
    let g = grant(&net, &ids[3], 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]);
    assert!(sim.node(3).import_grant(&g).unwrap());
    sim.run_until(after_final(D0), 600);
    let r = sim.record(3, D0);
    assert_eq!(r.keys[0].outcome, Outcome::Signed, "a cause cleared in the window: NOT_SIGNED to SIGNED");
    // The others fetched the grant by hash when the vote named it, then
    // judged the vote they had kept aside.
    for i in 0..4 {
        let c = sim.record(i, D0).certificate.unwrap();
        assert_eq!(c.signing_accounts, 4, "node {i}");
    }
}

/// A vote of `sk` signed outside any signer state (an equivocating key).
fn raw_vote(sk: &keys::bls::SecretKey, day: u32, root: [u8; 32], grant_hash: [u8; 32], nid: &[u8; 32]) -> Vote {
    let class = keys::digests::SourceClass::Verified;
    let raw = blst::min_pk::SecretKey::from_bytes(keys::test_utils::secret_bytes(sk).as_ref()).unwrap();
    let digest = keys::digests::vote_digest(nid, day, &root, class);
    let signature = keys::bls::Signature::from_bytes(&raw.sign(&digest, keys::bls::SIG_DST, &[]).compress()).unwrap();
    Vote { cycle_day: day, cycle_root: root, source_class: class, key_id: kid(sk), grant_hash, signature }
}

/// Security review M3, the store's half (found on the stage-B devnet): the
/// votes of an equivocating key, kept aside until its grant arrived, were
/// all written to the store once it did, one file per root (65 for one key
/// on the devnet). Now a cycle keeps at most `VOTES_PER_KEY` votes of a
/// key, in memory and on disk.
#[test]
fn an_equivocating_key_never_fills_the_store() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let grants: Vec<_> = grants_for(&net, &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("m3-store", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 2 * 3600, 600);
    let g = grant(&net, &ids[3], 1, cutoff_number(D0 - 1), &[(&keys[3], 1)]);
    let gh = g.grant_hash(&net.registry_domain);
    let inbound = sim.node(0).inbound();
    let from = PeerRef("peer-x".into());
    let now = sim.clock.now();
    for i in 0..40u32 {
        let root = keys::keccak256(format!("m3 root {i}").as_bytes());
        let v = raw_vote(&keys[3], D0, root, gh, &net.network_id);
        let _ = inbound.validate(TopicKind::Votes, &Message::Vote(v), &from, now);
    }
    assert!(sim.node(0).import_grant(&g).unwrap());
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let k3 = kid(&keys[3]);
    let dir = sim.dirs[0].store().join("objects").join(D0.to_string()).join("votes");
    let stored = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| std::fs::read(e.path()).is_ok_and(|b| b.windows(32).any(|w| w == k3)))
        .count();
    assert!(stored >= 2, "the double vote is kept: {stored}");
    assert!(stored <= protocol::votes::VOTES_PER_KEY, "{stored} votes of one key stored");
}

/// A grant whose refBlock is at or below a certified cycle's B_N, arriving
/// after that cycle's FINAL certificates, counts from the next cycle not yet
/// final; Roster_N of the certified cycle and its FINAL certificate stay.
/// (The stage-B devnet: an account's grant with an old refBlock rewrote two
/// certified rosters, so their FINAL certificates no longer matched them,
/// the record showed a certificate without FINAL, and `verify cert --full`
/// failed.)
#[test]
fn a_late_grant_with_an_old_ref_block_never_rewrites_a_certified_roster() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut sim = Sim::new("late-old-grant", specs, ids.clone(), grants_for(&net, &ids, &keys));
    sim.run_until(after_final(D0) + 600, 600);
    let before = sim.record(0, D0);
    assert_eq!(before.state, CycleState::Certified);
    let cert = before.certificate.clone().unwrap();
    assert!(cert.flags.iter().any(|f| f == "FINAL"), "{cert:?}");
    // Account 1 rotates to a new key with refBlock B of D0 - 1, so §5.3
    // alone would apply it to D0 too.
    let store0 = sim.dirs[0].store();
    let rosters_of = |day: u32| -> std::collections::BTreeSet<String> {
        let dir = store0.join("rosters");
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| std::fs::read(e.path()).is_ok_and(|b| b.len() > 8 && b[4..8] == day.to_be_bytes()))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    };
    let rosters_before = rosters_of(D0);
    let rotated = bls("late old grant");
    let g = grant(&net, &ids[1], 2, cutoff_number(D0 - 1), &[(&rotated, 1)]);
    assert!(sim.node(0).import_grant(&g).unwrap());
    sim.run_until(after_final(D0) + 4 * 3600, 600);
    assert_eq!(rosters_of(D0), rosters_before, "no Roster_D0 is built after D0's FINAL certificates");
    let after = sim.record(0, D0);
    assert_eq!(after.state, CycleState::Certified);
    let c = after.certificate.unwrap();
    assert_eq!(c.roster_root, cert.roster_root, "Roster_D0 stays the one its FINAL certificates verified against");
    assert!(c.flags.iter().any(|f| f == "FINAL"), "{c:?}");
    assert_eq!(c.signing_accounts, cert.signing_accounts);
}

/// S22 (AGREE-02, rc.8): after a restart before the freeze, a kept
/// certificate loses a signer that later turns void. Three equal accounts
/// reach FINAL on D0, 3,000 of 3,000, STRONG. Account 1 then rotates its
/// key with an old refBlock: node 0's certified Roster_D0 stays (the test
/// above), but once node 0 restarts it builds Roster_D0 again from its
/// books, with the rotated key, while its FINAL certificate stays on the
/// roster it was made on. Evidence of key 0's double vote on D0 then
/// reaches node 0 and node 1 before the freeze. Before rc.8 node 0
/// superseded against the roster built at the restart, refused the
/// mismatch and kept serving 3,000 of 3,000 STRONG with the void signer.
/// Now it supersedes the certificate against the build it was made on, as
/// node 1, which never restarted, does: 2,000 of 3,000, MAJORITY, on the
/// same roster, with the same bytes.
#[test]
fn s22_a_restarted_node_drops_a_void_signer_from_a_certificate_on_its_old_roster() {
    let (specs, ids, keys) = equal(3, 1_000);
    let net = devnet();
    let grants = grants_for(&net, &ids, &keys);
    let mut sim = Sim::new("s22", specs, ids.clone(), grants.clone());
    sim.run_until(after_final(D0) + 600, 600);
    let before = sim.record(0, D0).certificate.unwrap();
    assert_eq!((before.signing_accounts, before.signed_weight, before.w), (3, 3_000, 3_000));
    assert_eq!(before.level, "STRONG");
    // A normal rotation with an earlier reference block: the certified
    // roster stays until node 0 restarts.
    let rotated = bls("s22 rotated key");
    let g = grant(&net, &ids[1], 2, cutoff_number(D0 - 1), &[(&rotated, 1)]);
    assert!(sim.node(0).import_grant(&g).unwrap());
    sim.run_until(sim.clock.now() + 1_200, 600);
    assert_eq!(sim.record(0, D0).certificate.unwrap().roster_root, before.roster_root);
    sim.kill(0);
    sim.start(0);
    sim.run_until(sim.clock.now() + 1_200, 600);
    let rec = sim.record(0, D0);
    assert_eq!(rec.state, CycleState::Certified);
    assert_eq!(rec.certificate.unwrap().roster_root, before.roster_root, "the FINAL certificate is kept on its roster");
    let rebuilt = std::fs::read_dir(sim.dirs[0].store().join("rosters")).unwrap().flatten().any(|e| {
        let Ok(bytes) = std::fs::read(e.path()) else { return false };
        let Some(body) = node::store::unseal(&bytes) else { return false };
        let Ok(r) = protocol::messages::Roster::decode(body) else { return false };
        r.cycle_day == D0 && r.entries.iter().any(|k| k.key_id == kid(&rotated))
    });
    assert!(rebuilt, "the restart built another Roster_D0, with the rotated key");

    // Key 0 signs a second root for D0: valid evidence, before the freeze.
    let root = node_api::hex::parse32(&before.cycle_root).unwrap();
    let gh = grants[0].grant_hash(&net.registry_domain);
    let first = raw_vote(&keys[0], D0, root, gh, &net.network_id);
    let second = raw_vote(&keys[0], D0, keys::keccak256(b"s22 second root"), gh, &net.network_id);
    let evidence = Evidence::new(first, second).unwrap();
    for i in [0, 1] {
        let v = sim.node(i).inbound().validate(
            TopicKind::Evidence,
            &Message::Evidence(evidence.clone()),
            &peer(2),
            sim.clock.now(),
        );
        assert_eq!(v, Verdict::Accept, "node {i}");
    }
    SimNet { i: 2, bus: sim.bus.clone() }.publish(TopicKind::Evidence, evidence.encode().unwrap()).unwrap();
    sim.run_until(sim.clock.now() + 3_600, 600);
    assert!(sim.clock.now() < boundary(D0) + 7 * 86_400, "before the freeze");
    let restarted = sim.record(0, D0).certificate.unwrap();
    let control = sim.record(1, D0).certificate.unwrap();
    assert_eq!((control.signing_accounts, control.signed_weight, control.level.as_str()), (2, 2_000, "MAJORITY"));
    assert_eq!(
        (restarted.signing_accounts, restarted.signed_weight, restarted.w, restarted.level.as_str()),
        (2, 2_000, 3_000, "MAJORITY"),
        "the restarted node drops the void signer too"
    );
    assert_eq!(restarted.roster_root, before.roster_root, "on the roster it was made on");
    let served = |i: usize| served_certs(&sim, i, D0);
    assert_eq!(served(0).iter().map(|c| c.signed_weight).max(), Some(2_000), "{:?}", served(0));
    assert_eq!(served(0), served(1), "the same certificate as the node that never restarted");
}

#[test]
fn a_grant_submitted_through_the_api_counts_from_the_next_cycle() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let grants: Vec<_> = grants_for(&net, &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("api-grant", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3600, 600);
    let api = sim.node(3).status_api();
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    let draft = api
        .control(ControlCommand::DraftGrant {
            account: ids[3].wallet.to_string(),
            auth_version: None,
            keys: vec![(k3, 1)],
            keep_current: None,
        })
        .unwrap();
    let ControlReply::Draft { digest, typed_data } = draft else { panic!("{draft:?}") };
    assert!(typed_data.contains("ValidatorGrant"));
    let sig = keys::eip712::sign(&ids[3].secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let reply = api
        .control(ControlCommand::SubmitGrant {
            account: ids[3].wallet.to_string(),
            auth_version: 1,
            signature: keys::hex::encode0x(&sig),
        })
        .unwrap();
    let ControlReply::Grant { effective_from_day, .. } = reply else { panic!("{reply:?}") };
    assert_eq!(effective_from_day, D0 + 1, "its refBlock is after B_N");
    sim.run_until(after_final(D0 + 1), 900);
    // Authorized during D0, counting from D0 + 1: D0 was before its grant,
    // not a day it lacked one.
    assert_eq!(sim.record(3, D0).keys[0].reason.as_deref(), Some("BEFORE_GRANT"));
    assert_eq!(sim.record(3, D0 + 1).keys[0].outcome, Outcome::Signed);
    for i in 0..4 {
        assert_eq!(sim.record(i, D0).certificate.unwrap().signing_accounts, 3);
        assert_eq!(sim.record(i, D0 + 1).certificate.unwrap().signing_accounts, 4, "the grant was gossiped");
    }
    let kv = api.keys();
    assert!(kv.grants.iter().any(|g| g.account == ids[3].wallet.to_string()));
}

#[test]
fn s5_a_key_on_two_machines_is_evidence_and_its_account_is_excluded() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    // Node 3 runs a copy of node 0's key (P53 VR6's mistake) and computes
    // another root; its own key is never granted.
    // Both sign on when they see the key sign on the other (rc.7's stop,
    // `node::elsewhere`, would keep the second vote from happening).
    specs[3] =
        Spec::keys(vec![keys[0].clone()]).faults(&format!("wrong_root_days = [{D0}]\nignore_key_elsewhere = true"));
    specs[0] = specs[0].clone().faults("ignore_key_elsewhere = true");
    let ids3: Vec<_> = ids.iter().take(3).cloned().collect();
    let grants = grants_for(&devnet(), &ids3, &keys[..3]);
    let mut sim = Sim::new("s5", specs, ids3.clone(), grants);
    sim.run_until(after_final(D0 + 1), 600);
    let k0 = kid(&keys[0]);
    assert_eq!(sim.published_votes(&k0, D0).len(), 2, "two different votes of one key");
    let ev: Vec<Evidence> =
        sim.published(TopicKind::Evidence).into_iter().filter_map(|(_, ce)| Evidence::decode(&ce).ok()).collect();
    assert!(!ev.is_empty(), "evidence gossiped");
    assert!(ev.iter().all(|e| e.key_id() == k0 && e.cycle_day() == D0));
    for i in 0..3 {
        // D0: the certificate was superseded without the void votes.
        let c = sim.record(i, D0).certificate.unwrap();
        assert_eq!(c.signing_accounts, 2, "node {i}: the void signer left");
        // D0 + 1: the account is excluded (proof cycle D0, 30 cycles).
        let c1 = sim.record(i, D0 + 1).certificate.unwrap();
        assert_eq!(c1.excluded_accounts, 1, "node {i}");
        assert_eq!(c1.signing_accounts, 2);
        assert_eq!(
            sim.record(i, D0 + 1).keys[0].reason.as_deref().filter(|_| i == 0),
            if i == 0 { Some("EXCLUDED") } else { None }
        );
    }
    let a0 = sim.node(0).status_api().alerts();
    assert!(a0.iter().any(|a| a.code == "KEY_EXCLUDED" && a.level == AlertLevel::AL1), "{a0:?}");
    // VA8 and I5: each node's exclusion journal bars the grant's key from
    // the exclusion's start, for the account and the wallets it had.
    for i in 0..3 {
        let store = node::FileStore::open(&sim.dirs[i].store()).unwrap();
        let bytes = node_api::Store::book(&store, node_api::ports::BookKind::Exclusions).unwrap().unwrap();
        let x = node::books::Exclusions::decode(&bytes).unwrap();
        let rec = x.journal().iter().find_map(|e| match e {
            node::books::JournalEntry::Record { grant_keys, wallets, .. } => Some((grant_keys, wallets)),
            _ => None,
        });
        let (grant_keys, wallets) = rec.unwrap_or_else(|| panic!("node {i}: no fault recorded"));
        assert_eq!(grant_keys, &vec![node_api::hex::h32(&k0)], "node {i}");
        assert_eq!(wallets.len(), ids[0].wallets().len(), "node {i}");
        let w: Vec<_> = wallets.iter().map(|s| node_api::types::Address::parse(s).unwrap()).collect();
        // Any identity holding the account's wallet carries the bar.
        assert!(!x.book.is_barred(&[0x99; 32], &w, &k0, D0), "node {i}: not before the exclusion");
        assert!(x.book.is_barred(&[0x99; 32], &w, &k0, D0 + 1), "node {i}");
        assert!(x.book.excludes(&[0x99; 32], &w, D0 + 1), "node {i}");
    }
}

#[test]
fn s2_a_crash_between_the_signer_record_and_the_vote_signs_once() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[1] = specs[1].clone().faults(&format!("crash_after_signer_write_days = [{D0}]"));
    let mut sim = Sim::new("s2", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    while !sim.crashed[1].load(std::sync::atomic::Ordering::SeqCst) {
        sim.clock.advance(300);
        sim.step();
        assert!(sim.clock.now() < boundary(D0) + 6 * 3600, "the fault never fired");
    }
    assert!(sim.node(1).crashed());
    assert!(sim.node(1).tick().is_err(), "a crashed node does nothing more");
    // The record says COMPUTING; the signer record already holds D0.
    let rec = sim.node(1).status_api().cycle(D0).unwrap().record;
    assert_eq!(rec.state, CycleState::Computing);
    sim.kill(1);
    let k1 = kid(&keys[1]);
    let signer = node::KeystoreSigner::in_memory(&sim.dirs[1], &sim.net, vec![]).unwrap();
    assert_eq!(signer.record(&k1).unwrap().cycle, D0);
    drop(signer);
    // Restarted with the same configuration, the fault still set: it fired
    // once (its marker is in the data directory), so the node computes
    // again and resends instead of crashing again (the stage-B devnet found
    // the restart loop).
    sim.clock.advance(600);
    sim.start(1);
    sim.run_until(after_final(D0), 600);
    let votes = sim.published_votes(&k1, D0);
    assert_eq!(votes.len(), 1, "one vote of the key, anywhere");
    // Byte-identical to a resend over the same signer state.
    let v = Vote::decode(votes.iter().next().unwrap()).unwrap();
    assert!(sim.published(TopicKind::Evidence).is_empty(), "no evidence");
    certified_everywhere(&sim, &[0, 1, 2, 3], D0);
    assert_eq!(sim.record(1, D0).certificate.unwrap().signing_accounts, 4);
    assert_eq!(node_api::hex::h32(&v.cycle_root), sim.record(1, D0).cycle_root.unwrap());
}

#[test]
fn s12_partitioned_halves_merge_at_close() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("s12", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.bus.set_links(&[0, 1], &[2, 3], false);
    let close = boundary(D0) + 19 * 3600;
    sim.run_until(close - 3600, 600);
    for i in 0..4 {
        // New accounts start silent (P53 §6.2): each half's roster holds
        // the accounts whose votes it saw.
        let c = sim.record(i, D0).certificate.unwrap();
        assert_eq!(c.signing_accounts, 2, "node {i} sees its half");
        assert_eq!(c.roster_count, 2);
    }
    // Joined shortly before the close: anti-entropy and merges.
    sim.bus.set_links(&[0, 1], &[2, 3], true);
    sim.run_until(after_final(D0), 300);
    for i in 0..4 {
        let c = sim.record(i, D0).certificate.unwrap();
        assert_eq!(c.signing_accounts, 4, "node {i}: every signer by the final certificate");
        assert_eq!(c.level, "STRONG");
    }
}

#[test]
fn s11_a_late_finality_signs_in_the_next_window_with_late_set() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    for s in specs.iter_mut() {
        s.withhold = vec![D0];
    }
    let mut sim = Sim::new("s11", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    for i in 0..4 {
        let r = sim.record(i, D0);
        assert!(r.window.late, "node {i}");
        assert_eq!(r.window.closes, boundary(D0 + 1) + 19 * 3600);
        assert_eq!(r.keys[0].outcome, Outcome::Signed);
        let c = r.certificate.unwrap();
        assert!(c.flags.contains(&"LATE".to_string()));
        assert_eq!(c.level, "STRONG");
        let r1 = sim.record(i, D0 + 1);
        assert_eq!(r1.keys[0].outcome, Outcome::Signed);
        assert!(!r1.window.late);
        assert!(r1.keys[0].signed_unix >= r.keys[0].signed_unix, "in order");
    }
}

/// Conformance I1 (C2.3): a node that first looks after 18:00 UTC, with a
/// source that stamps finality when it first saw it (as `EthSource` does),
/// must not sign a cycle the network closed, in the next day's window. It
/// takes the normal window: closed, no vote, OFFLINE; the next cycle signs.
/// (A node whose first run came after the close is the next test.)
#[test]
fn a_node_that_starts_after_the_close_does_not_sign_the_closed_cycle_late() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].observe = true;
    let mut sim = Sim::new("i1", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    // Node 3 ran before (it holds its history), then was off all day.
    sim.run_until(boundary(D0) - 1800, 900);
    sim.kill(3);
    sim.run_until(boundary(D0) + 20 * 3600, 900);
    sim.start(3);
    sim.run_until(after_final(D0 + 1), 900);
    let r = sim.record(3, D0);
    assert!(!r.window.late, "{r:?}");
    assert_eq!(r.not_signed.as_deref(), Some(node::WINDOW_CLOSED));
    // Its key missed the window: the CLI and the UI must not say its signer
    // state refused (round 1, the operator's finding).
    assert_eq!(r.keys[0].reason.as_deref(), Some(node::WINDOW_CLOSED), "{r:?}");
    assert!(sim.published_votes(&kid(&keys[3]), D0).is_empty(), "no vote for a closed cycle");
    // When the window closed and when it ran again, so a crash reads apart
    // from a sleep (round 6's operator: "Degraded" with no time).
    let alerts = sim.node(3).status_api().alerts();
    let off = alerts.iter().find(|a| a.code == "OFFLINE").unwrap_or_else(|| panic!("{alerts:?}"));
    assert!(off.message.contains("off or asleep for the whole signing time, which ended at 19:00 UTC"), "{off:?}");
    assert!(off.message.contains("It started again at 20:"), "{off:?}");
    let r1 = sim.record(3, D0 + 1);
    assert_eq!(r1.keys[0].outcome, Outcome::Signed);
    assert!(!r1.window.late);
    for i in 0..4 {
        assert_eq!(sim.record(i, D0 + 1).certificate.unwrap().signing_accounts, 4, "node {i}");
    }
}

/// A new node first started after a cycle's close: that cycle closed before
/// the data directory first ran (and before it held any history), so it was
/// never this node's to sign. It is closed BEFORE_START, no alert says the
/// holder was off or asleep, and the next cycle signs (round 1: the founding
/// validators' first screen said they had been off for the whole window;
/// the stage-B judges: a new validator's first screen said "off or asleep").
#[test]
fn a_new_node_first_started_after_the_close_blames_no_one_for_that_cycle() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].observe = true;
    let mut sim = Sim::new("i1-new", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.kill(3);
    sim.run_until(boundary(D0) + 20 * 3600, 900);
    sim.start(3);
    sim.run_until(after_final(D0 + 1), 900);
    let r = sim.record(3, D0);
    assert!(!r.window.late, "{r:?}");
    assert_eq!(r.not_signed.as_deref(), Some(node::BEFORE_START), "{r:?}");
    assert_eq!(r.keys[0].reason.as_deref(), Some(node::BEFORE_START), "{r:?}");
    assert!(sim.published_votes(&kid(&keys[3]), D0).is_empty(), "no vote for a closed cycle");
    let alerts = sim.node(3).status_api().alerts();
    assert!(alerts.iter().all(|a| a.code != "OFFLINE"), "{alerts:?}");
    assert_eq!(sim.record(3, D0 + 1).keys[0].outcome, Outcome::Signed);
}

/// Conformance I1 (G2), by chain time: when the blocks themselves stalled,
/// so that B_N + 1 is stamped after t_N + 18 h, the chain proves the cycle
/// LATE. A node that comes up after finality, and so never saw "not final",
/// takes the late window like the nodes that watched, and signs with them.
#[test]
fn a_cycle_whose_blocks_stalled_is_late_by_chain_time_for_a_node_that_did_not_watch() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    for s in specs.iter_mut() {
        s.stalled = vec![D0];
    }
    specs[3].observe = true;
    let mut sim = Sim::new("i1-chain", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.kill(3);
    // B_N + 1 is stamped at 19:00 and final at 19:15; node 3 starts at 20:00.
    sim.run_until(boundary(D0) + 20 * 3600, 900);
    sim.start(3);
    sim.run_until(after_final(D0 + 1), 900);
    for i in 0..4 {
        let r = sim.record(i, D0);
        assert!(r.window.late, "node {i}: {r:?}");
        assert_eq!(r.window.closes, boundary(D0 + 1) + 19 * 3600, "node {i}");
        assert_eq!(r.keys[0].outcome, Outcome::Signed, "node {i}");
        assert_eq!(r.certificate.unwrap().signing_accounts, 4, "node {i}");
    }
    assert_eq!(sim.published_votes(&kid(&keys[3]), D0).len(), 1, "node 3 voted for the late cycle");
}

#[test]
fn a_restart_keeps_books_records_and_the_next_cycle_signs() {
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new("restart", specs, ids.clone(), vec![]);
    for (i, g) in grants_for(&devnet(), &ids, &keys).iter().enumerate() {
        // Each node holds only its own grant; the others' come by gossip
        // and sync, and must survive the restart.
        let _ = i;
        for n in 0..3 {
            sim.node(n).import_grant(g).unwrap();
        }
    }
    sim.run_until(after_final(D0), 900);
    for i in 0..3 {
        sim.kill(i);
    }
    for i in 0..3 {
        sim.start(i);
    }
    // Nothing is signed twice, and the records are as they were.
    for i in 0..3 {
        assert_eq!(sim.record(i, D0).state, CycleState::Certified);
    }
    sim.run_until(after_final(D0 + 1), 900);
    certified_everywhere(&sim, &[0, 1, 2], D0 + 1);
    for k in &keys {
        assert_eq!(sim.published_votes(&kid(k), D0).len(), 1);
        assert_eq!(sim.published_votes(&kid(k), D0 + 1).len(), 1);
    }
}

#[test]
fn the_cap_holds_from_one_to_twelve_parties() {
    // Twelve independent networks, one per size, in parallel.
    std::thread::scope(|scope| {
        let handles: Vec<_> = (1..=12usize).map(|n| scope.spawn(move || cap_at(n))).collect();
        for h in handles {
            h.join().unwrap();
        }
    });
}

fn cap_at(n: usize) {
    // Unequal weights: the heaviest would hold far more than 19.99%.
    let ids: Vec<Identity> =
        (0..n).map(|i| Identity::new(&format!("cap {n} {i}"), 1_000 * ((i as u64 + 1).pow(2)))).collect();
    let keys: Vec<_> = (0..n).map(|i| bls(&format!("cap {n} {i}"))).collect();
    let specs = keys.iter().map(|k| Spec::keys(vec![k.clone()])).collect();
    let mut sim = Sim::new(&format!("cap-{n}"), specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 1800);
    let r = sim.record(0, D0);
    let c = r.certificate.unwrap_or_else(|| panic!("{n} parties: no certificate"));
    assert_eq!(c.signing_accounts as usize, n);
    assert_eq!(c.flags.contains(&"CAP_INACTIVE".to_string()), n < 6, "{n} parties");
    let raw: u64 = ids.iter().map(|i| i.tdh).sum();
    assert_eq!(c.raw_registered_tdh, raw);
    assert_eq!(c.raw_signed_tdh, raw);
    if n >= 6 {
        assert!(c.raw_signed_tdh > c.signed_weight, "{n} parties: the cap cut the heaviest");
        // No party above 19.99% of W, on the roster the certificate used.
        let store = node::FileStore::open(&sim.dirs[0].store()).unwrap();
        let root = node_api::hex::parse32(&c.roster_root).unwrap();
        let roster =
            protocol::messages::Roster::decode(&node_api::Store::roster(&store, &root).unwrap().unwrap()).unwrap();
        let mut by_party = std::collections::BTreeMap::new();
        for e in &roster.entries {
            *by_party.entry(e.cid).or_insert(0u64) += e.weight;
        }
        let max = *by_party.values().max().unwrap();
        assert!(u128::from(max) * 10_000 <= u128::from(c.w) * 1_999, "{n} parties: {max} of {}", c.w);
        assert_eq!(by_party.values().sum::<u64>(), c.w);
    } else {
        assert_eq!(c.signed_weight, raw);
    }
    assert_eq!(c.level, "STRONG");
    // Every node agrees on the roster.
    let roots: std::collections::BTreeSet<String> =
        (0..n).map(|i| sim.record(i, D0).certificate.unwrap().roster_root).collect();
    assert_eq!(roots.len(), 1, "{n} parties: one roster");
}

#[test]
fn inbound_verdicts() {
    let (specs, ids, keys) = equal(2, 1_000);
    let mut sim = Sim::new("verdicts", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) + 3600, 600);
    let inbound = sim.node(0).inbound();
    let from = PeerRef("peer-1".into());
    let now = sim.clock.now();
    // Node 1's vote, as published: already held, so ignored.
    let (_, ce) = sim.published(TopicKind::Votes).into_iter().find(|(i, _)| *i == 1).unwrap();
    let m = Message::decode(&ce).unwrap();
    assert_eq!(inbound.validate(TopicKind::Votes, &m, &from, now), Verdict::Ignore);
    // On the wrong topic: rejected.
    assert_eq!(inbound.validate(TopicKind::Grants, &m, &from, now), Verdict::Reject);
    // A forged signature: rejected.
    let Message::Vote(mut v) = m.clone() else { panic!() };
    v.signature = Vote::decode(&sim.published(TopicKind::Votes)[0].1).unwrap().signature;
    if v.signature != Vote::decode(&ce).unwrap().signature {
        assert_eq!(inbound.validate(TopicKind::Votes, &Message::Vote(v), &from, now), Verdict::Reject);
    }
    // After the window and its tolerance: ignored.
    let late = boundary(D0) + 19 * 3600 + 301;
    let Message::Vote(v) = m.clone() else { panic!() };
    let mut v2 = v.clone();
    v2.cycle_day = D0 + 5;
    assert_eq!(inbound.validate(TopicKind::Votes, &Message::Vote(v2), &from, late), Verdict::Ignore);
    // Proofs are never judged in 0.1.
    assert_eq!(inbound.validate(TopicKind::Proofs, &m, &from, now), Verdict::Ignore);
    // Sync: votes in pages, grants by account, objects, proofs empty.
    match inbound.answer(&from, &SyncRequest::Votes { cycle_day: D0, after: None }) {
        SyncAnswer::Votes { votes, more, .. } => {
            assert_eq!(votes.len(), 2);
            assert!(!more);
        }
        a => panic!("{a:?}"),
    }
    match inbound.answer(
        &from,
        &SyncRequest::Grants(node_api::sync::GrantQuery::ByAccount { account: ids[1].wallet, min_auth_version: 0 }),
    ) {
        SyncAnswer::Grants(g) => assert_eq!(g.len(), 1),
        a => panic!("{a:?}"),
    }
    assert_eq!(inbound.answer(&from, &SyncRequest::Proofs { from: D0, to: D0 }), SyncAnswer::Proofs(vec![]));
    assert!(matches!(
        inbound.answer(&from, &SyncRequest::Grants(node_api::sync::GrantQuery::ByHash(vec![]))),
        SyncAnswer::Refused(_)
    ));
}

#[test]
fn pausing_stops_signing_and_resuming_signs_in_the_window() {
    let (specs, ids, keys) = equal(2, 1_000);
    let mut sim = Sim::new("pause", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.node(1).status_api().control(ControlCommand::PauseSigning).unwrap();
    sim.run_until(boundary(D0) + 3600, 600);
    assert_eq!(sim.record(1, D0).keys[0].outcome, Outcome::NotSigned);
    assert!(sim.node(1).status_api().status().signing_paused);
    sim.node(1).status_api().control(ControlCommand::ResumeSigning).unwrap();
    sim.run_until(after_final(D0), 900);
    assert_eq!(sim.record(1, D0).keys[0].outcome, Outcome::Signed);
    assert_eq!(sim.record(0, D0).certificate.unwrap().signing_accounts, 2);
}

#[test]
fn s6_a_late_joiner_takes_the_networks_history_and_signs_with_the_rest() {
    let (mut specs, ids, keys) = equal(5, 1_000);
    specs[3].joining = true;
    // Node 4 votes in D0 and D0 + 1, then stops: live by its lease in
    // D0 + 2, silent there. The joiner rebuilds that lease from the
    // certificates it verified, so its roster is the others'.
    specs[4].faults = String::new();
    let mut sim = Sim::new("s6", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    assert!(sim.nodes[3].is_none(), "node 3 starts later");
    // Four nodes certify D0 and D0 + 1; node 4 then stops.
    sim.run_until(after_final(D0 + 1), 900);
    certified_everywhere(&sim, &[0, 1, 2, 4], D0 + 1);
    sim.kill(4);
    // Node 3 starts with no history at all, early in D0 + 2.
    sim.run_until(boundary(D0 + 2) + 600, 600);
    sim.start(3);
    sim.run_until(after_final(D0 + 2), 600);
    // It agreed on D0 + 1 (the newest STRONG cycle), reproduced its root,
    // then signed D0 + 2 with the root the others signed.
    let joined = sim.record(3, D0 + 1);
    assert_eq!(joined.cycle_root, sim.record(0, D0 + 1).cycle_root);
    let r3 = sim.record(3, D0 + 2);
    assert_eq!(r3.keys[0].outcome, Outcome::Signed, "{r3:?}");
    assert_eq!(r3.cycle_root, sim.record(0, D0 + 2).cycle_root);
    let rosters: std::collections::BTreeSet<String> =
        (0..4).map(|i| sim.record(i, D0 + 2).certificate.unwrap().roster_root).collect();
    assert_eq!(rosters.len(), 1, "the joiner's roster is the others'");
    for i in 0..4 {
        let c = sim.record(i, D0 + 2).certificate.unwrap();
        assert_eq!(c.signing_accounts, 4, "node {i}");
        assert_eq!(c.roster_count, 5, "node {i}: node 4 is live by its lease");
    }
    let note = sim.node(3).status_api().status().data.history_note.unwrap_or_default();
    assert!(note.contains("reproduced"), "{note}");
    assert!(sim.node(3).status_api().alerts().iter().all(|a| a.code != "HISTORY_MISMATCH"));
}

/// D161: a home validator sends its vote as soon as it is signed, as one in
/// a data center does. Passes of 5 protocol seconds from the snapshot, so a
/// send that waited even one pass would show.
#[test]
fn at_home_a_vote_goes_out_within_seconds_of_signing() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    for s in specs.iter_mut() {
        s.home = true;
        s.extra = "[tor]\nenabled = false\n".into();
    }
    let mut sim = Sim::new("home", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0), 300);
    sim.run_until(boundary(D0) + 3600, 5);
    for (i, k) in keys.iter().enumerate() {
        let r = sim.record(i, D0);
        let o = &r.keys[0];
        assert_eq!(o.outcome, Outcome::Signed, "node {i}: {o:?}");
        let (signed, published) = (o.signed_unix.unwrap(), o.published_unix.unwrap());
        assert!(published >= signed, "node {i}: {o:?}");
        assert!(published - signed <= 5, "node {i}: sent {} s after signing", published - signed);
        assert!(signed < boundary(D0) + 3600, "node {i}: signed within the hour");
        assert_eq!(sim.published_votes(&kid(k), D0).len(), 1, "node {i}: its vote is on the network");
    }
    sim.run_until(after_final(D0), 300);
    certified_everywhere(&sim, &[0, 1, 2], D0);
}

/// A vote gossip refuses (no peer takes it) is tried again on every pass,
/// and served on sync from the moment it is signed, so anti-entropy still
/// brings it into the network's final certificate, and its account onto
/// the node's own roster.
#[test]
fn at_home_a_vote_that_could_not_be_sent_still_reaches_the_certificate() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    for s in specs.iter_mut() {
        s.home = true;
        s.extra = "[tor]\nenabled = false\n".into();
    }
    let mut sim = Sim::new("home-unsent", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.bus.publish_fails.lock().unwrap().insert(2);
    sim.run_until(boundary(D0) + 3 * 3600, 300);
    let key = kid(&keys[2]);
    let SyncAnswer::Votes { votes, .. } =
        sim.node(2).inbound().answer(&peer(9), &SyncRequest::Votes { cycle_day: D0, after: None })
    else {
        panic!("votes")
    };
    let k = sim.record(2, D0).keys[0].clone();
    assert!(k.signed_unix.is_some() && k.published_unix.is_none(), "{k:?}");
    assert!(votes.iter().any(|ce| Vote::decode(ce).is_ok_and(|v| v.key_id == key)), "served once signed");
    sim.run_until(after_final(D0), 300);
    for i in 0..3 {
        let r = sim.record(i, D0);
        let c = r.certificate.unwrap();
        assert_eq!(c.signing_accounts, 3, "node {i}: node 2's vote came by anti-entropy");
    }
    assert!(sim.record(2, D0).keys[0].in_certificate, "on its own roster too");
}

/// Round 5's operator: a libp2p WARN "Not publishing a message that has
/// already been published" at every certificate. A node that received a
/// peer's certificate adding no signer (gossip keeps those bytes as seen)
/// does not publish the same bytes as its own.
#[test]
fn a_certificate_a_peer_sent_first_is_not_published_again() {
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new("same-final", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let final_at = boundary(D0) + 19 * 3600 + 1800;
    sim.run_until(final_at - 120, 300);
    sim.clock.set(final_at + 1);
    let is_final = |ce: &[u8]| {
        protocol::messages::Certificate::decode(ce)
            .is_ok_and(|c| c.cycle_day == D0 && c.has(protocol::messages::flags::FINAL))
    };
    // Node 1 finalizes first; nodes 0 and 2 receive its final certificate.
    sim.node(1).tick().unwrap();
    let theirs = sim
        .bus
        .log
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(n, t, ce)| *n == 1 && *t == TopicKind::Certs && is_final(ce))
        .map(|(_, _, ce)| ce.clone())
        .expect("node 1 published its final certificate");
    let cert = protocol::messages::Certificate::decode(&theirs).unwrap();
    let verdict =
        sim.node(0).inbound().validate(TopicKind::Certs, &Message::Certificate(cert), &peer(1), sim.clock.now());
    assert_eq!(verdict, Verdict::Ignore, "it adds no signer");
    let mark = sim.bus.log.lock().unwrap().len();
    sim.node(0).tick().unwrap();
    let r = sim.record(0, D0);
    assert!(r.certificate.as_ref().is_some_and(|c| c.flags.iter().any(|f| f == "FINAL")), "{r:?}");
    let SyncAnswer::Objects(held) =
        sim.node(0).inbound().answer(&peer(9), &SyncRequest::Objects(node_api::sync::ObjectQuery::Certificates(D0)))
    else {
        panic!("certificates")
    };
    assert!(held.contains(&theirs), "node 0's final certificate is the same bytes");
    let log = sim.bus.log.lock().unwrap().clone();
    assert!(
        !log[mark..].iter().any(|(n, t, ce)| *n == 0 && *t == TopicKind::Certs && *ce == theirs),
        "node 0 published bytes gossip already carried"
    );
}

#[test]
fn run_drives_the_node_on_its_own_threads() {
    let (specs, ids, keys) = equal(1, 1_000);
    let mut sim = Sim::new("threads", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.clock.set(boundary(D0) + 3600);
    let node = sim.nodes[0].take().unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let h = scope.spawn(|| node.run(&stop));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let r = node.status_api().cycle(D0).map(|d| d.record);
            if r.as_ref().is_some_and(|r| r.keys.first().is_some_and(|k| k.outcome == Outcome::Signed)) {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "not signed on the threads: {r:?}");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        h.join().unwrap().unwrap();
    });
    // The status file for `validator status` while the node is down.
    let text = std::fs::read_to_string(sim.dirs[0].status_file()).unwrap();
    let s: node_api::status::StatusSnapshot = serde_json::from_str(&text).unwrap();
    assert_eq!(s.network.chain_id, "6529-validator-devnet-sim");
    sim.nodes[0] = Some(node);
}

#[test]
fn a_restart_in_the_window_reads_back_votes_reports_and_certificates() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("restart-window", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) + 3 * 3600, 600);
    for i in 0..4 {
        assert_eq!(sim.record(i, D0).keys[0].outcome, Outcome::Signed);
    }
    // Every node restarts, and node 3 stays down until after the close:
    // the others' certificates still need its vote, which they read back.
    for i in 0..4 {
        sim.kill(i);
    }
    for i in 0..3 {
        sim.start(i);
    }
    sim.run_until(after_final(D0), 600);
    for i in 0..3 {
        let r = sim.record(i, D0);
        assert_eq!(r.state, CycleState::Certified);
        assert_eq!(r.keys[0].outcome, Outcome::Signed);
        let c = r.certificate.unwrap();
        assert_eq!(c.signing_accounts, 4, "node {i}: node 3's vote came back from the store");
        assert_eq!(c.level, "STRONG");
    }
    for k in &keys {
        assert_eq!(sim.published_votes(&kid(k), D0).len(), 1);
    }
    let detail = sim.node(0).status_api().cycle(D0).unwrap();
    assert_eq!(detail.reports.len(), 4, "CycleReports read back");
}

/// The certificates node `i` serves a peer for `day` (`sync/objects`).
fn served_certs(sim: &Sim, i: usize, day: u32) -> Vec<protocol::messages::Certificate> {
    let q = node_api::sync::ObjectQuery::Certificates(day);
    let SyncAnswer::Objects(ces) = sim.node(i).inbound().answer(&peer(9), &SyncRequest::Objects(q)) else {
        panic!("node {i}: certificates of {day}")
    };
    ces.iter().map(|ce| protocol::messages::Certificate::decode(ce).unwrap()).collect()
}

/// B61, found live on rc.4: every node restarted after a cycle became
/// final, and a new validator asking them for that day's certificates got
/// none ("the peers asked hold no certificate of the last nine cycles").
/// The certificates came back from the store but waited for a roster that
/// was never built again: a stored vote, judged after the roster was built,
/// marked it stale, and a CERTIFIED cycle with a roster is not built again.
/// A restarted node serves the certificates it stored at once, holds them
/// again on its first pass, and a new certificate a peer sends of that day
/// is checked as before.
#[test]
fn a_restarted_node_serves_the_certificates_of_days_it_certified() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("restart-serve", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1) + 3600, 600);
    let root = certified_everywhere(&sim, &[0, 1, 2, 3], D0);
    let finals = |certs: &[protocol::messages::Certificate]| {
        certs.iter().filter(|c| c.has(protocol::messages::flags::FINAL)).count()
    };
    let before: Vec<_> = (0..4).map(|i| served_certs(&sim, i, D0)).collect();
    for (i, certs) in before.iter().enumerate() {
        assert_eq!(finals(certs), 1, "node {i} before the restart: {certs:?}");
    }
    for i in 0..4 {
        sim.kill(i);
    }
    for i in 0..4 {
        sim.start(i);
    }
    // Before the first pass: from the store.
    for i in 0..4 {
        for day in [D0, D0 + 1] {
            let certs = served_certs(&sim, i, day);
            assert_eq!(finals(&certs), 1, "node {i} day {day} right after the restart: {certs:?}");
        }
    }
    sim.run_until(sim.clock.now() + 2 * 3600, 600);
    for (i, held) in before.iter().enumerate() {
        for day in [D0, D0 + 1] {
            let certs = served_certs(&sim, i, day);
            assert_eq!(finals(&certs), 1, "node {i} day {day} after the restart: {certs:?}");
            if day == D0 {
                assert_eq!(&certs, held, "node {i}: the same certificate as before the restart");
            }
        }
    }
    // Held again, not only served: the record is the same, and a peer's
    // copy of the final certificate adds no signer.
    assert_eq!(certified_everywhere(&sim, &[0, 1, 2, 3], D0), root);
    let theirs = before[1][0].clone();
    let verdict =
        sim.node(0).inbound().validate(TopicKind::Certs, &Message::Certificate(theirs), &peer(1), sim.clock.now());
    assert_eq!(verdict, Verdict::Ignore, "node 0 holds that certificate again");
}

/// B61's other half: a frozen cycle still in memory after a restart is not
/// read back from the store, so it answered with nothing at all, though a
/// joiner walks the last nine cycles. The store answers for it: the votes,
/// the CycleReports, and of the certificates, the final one alone (the
/// store also keeps each partial certificate made before it).
#[test]
fn a_restarted_node_serves_a_frozen_cycle_from_its_store() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("restart-frozen", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let frozen = boundary(D0) + 7 * 86_400 + 3600;
    sim.run_until(frozen, 3600);
    assert_eq!(sim.record(0, D0).state, CycleState::Frozen);
    let votes = |sim: &Sim| {
        let SyncAnswer::Votes { votes, .. } =
            sim.node(0).inbound().answer(&peer(9), &SyncRequest::Votes { cycle_day: D0, after: None })
        else {
            panic!("votes")
        };
        votes.len()
    };
    let reports = |sim: &Sim| {
        let q = node_api::sync::ObjectQuery::CycleReports(D0);
        let SyncAnswer::Objects(r) = sim.node(0).inbound().answer(&peer(9), &SyncRequest::Objects(q)) else {
            panic!("reports")
        };
        r.len()
    };
    let before = (votes(&sim), reports(&sim), served_certs(&sim, 0, D0));
    assert_eq!((before.0, before.1), (4, 4), "live");
    sim.kill(0);
    sim.start(0);
    sim.run_until(frozen + 2 * 3600, 600);
    assert_eq!(sim.record(0, D0).state, CycleState::Frozen);
    assert_eq!((votes(&sim), reports(&sim)), (4, 4), "after the restart");
    let certs = served_certs(&sim, 0, D0);
    assert_eq!(certs.len(), 1, "the final certificate, no partial one: {certs:?}");
    assert!(certs[0].has(protocol::messages::flags::FINAL));
    assert_eq!(certs, before.2);
}

#[test]
fn the_comparison_runs_behind_the_blind_gate_and_each_key_reports_it() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    let cmp: Vec<std::sync::Arc<SimComparator>> = (0..3).map(|_| Default::default()).collect();
    for (s, c) in specs.iter_mut().zip(&cmp) {
        s.compare = Some(c.clone());
    }
    let mut sim = Sim::new("compare", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    for (i, c) in cmp.iter().enumerate() {
        let calls = c.calls.lock().unwrap().clone();
        let d0: Vec<_> = calls.iter().filter(|(d, _)| *d == D0).collect();
        assert_eq!(d0.len(), 1, "node {i}: one comparison of D0: {calls:?}");
        assert!(d0[0].1, "node {i}: the gate opened only after the vote was out");
        let r = sim.record(i, D0);
        assert_eq!(r.compare.as_ref().unwrap().status, "COMPARED");
        let signed = r.keys[0].published_unix.unwrap();
        assert!(r.compare.unwrap().compared_unix.unwrap_or(u64::MAX) >= signed);
    }
    // Each key signed one CompareReport, and peers kept them.
    let reports = sim.published(TopicKind::Reports);
    let compare_reports: Vec<_> =
        reports.iter().filter_map(|(_, ce)| protocol::messages::CompareReport::decode(ce).ok()).collect();
    assert_eq!(compare_reports.iter().filter(|r| r.cycle_day == D0).count(), 3);
    assert!(sim.bus.verdicts.lock().unwrap().get("Reports").is_some_and(|v| v.2 == 0), "none rejected");
}
