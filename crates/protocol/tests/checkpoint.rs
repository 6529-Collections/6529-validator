//! D156: a joining node's history is a checkpoint's, with real keys,
//! grants, signatures, certificates and CycleReports.
//!
//! - The checkpoint's own cycle: one peer serving its certificate on its
//!   roster is enough; a peer serving another root or roster is not, and
//!   reports of another history, from any number of peers, are refused.
//! - A later day: endorsed only by the checkpoint's own roster, whose
//!   weights its signers weigh, never by the Roster object the day's
//!   certificate came with; churn is endorsed while the checkpoint's keys
//!   that signed hold more than two thirds of its weight.
//! - S19 (AGREE-01, rc.8): the same signatures verify on the same keys with
//!   other weights, so they cannot authenticate them: a re-weighed roster
//!   gives its keys no weight, and the history taken stays the
//!   checkpoint's.
//! - A forged roster (keys of the attacker's own, valid grants, a certificate
//!   that verifies against it) is refused however many peers serve it: the
//!   checkpoint's keys did not sign it.
//! - The checkpoint's roster by its root, a partial certificate, one on
//!   another roster than the one given, one not STRONG on its own.

mod common;

use commit::tdh::CycleHeader;
use common::{bls, grant, header, vote_sig, wallet};
use keys::bls::{aggregate, SecretKey, Signature};
use keys::digests::SourceClass;
use keys::{keccak256, B32};
use protocol::checkpoint::{
    at_checkpoint, endorse, endorsed_weight, is_checkpoint_roster, ChainError, Checkpoint, Step,
};
use protocol::exclusion::ExclusionBook;
use protocol::grants::{validate_grant, GrantBook};
use protocol::messages::*;
use protocol::reports::Served;

const C: u32 = 20_800;

/// Keys by label, with their grants in `book`.
struct Keys {
    keys: Vec<SecretKey>,
    grants: Vec<B32>,
}

fn keys(labels: &[&str], book: &mut GrantBook) -> Keys {
    let rd = keys::provisional::registry_domain();
    let (mut ks, mut grants) = (Vec::new(), Vec::new());
    for l in labels {
        let (ws, _) = wallet(&format!("checkpoint {l}"));
        let k = bls(&format!("checkpoint key {l}"));
        let g = validate_grant(&grant(&ws, 1, 1, &[(&k, 1)], &rd), &rd, true).unwrap();
        grants.push(g.grant_hash());
        book.insert(g);
        ks.push(k);
    }
    Keys { keys: ks, grants }
}

/// Day `day`'s roster: key `i` of `k` with weight `weights[i]` (0 leaves it
/// off).
fn roster(day: u32, k: &Keys, weights: &[u64]) -> Roster {
    let mut entries: Vec<RosterEntry> = k
        .keys
        .iter()
        .zip(weights)
        .zip(&k.grants)
        .filter(|((_, w), _)| **w > 0)
        .map(|((sk, w), g)| RosterEntry {
            key_id: sk.public_key().key_id(),
            pubkey: sk.public_key(),
            cid: keccak256(sk.public_key().as_bytes()),
            weight: *w,
            grant_hash: *g,
        })
        .collect();
    entries.sort_by_key(|e| e.key_id);
    Roster { cycle_day: day, weight_basis: [5; 32], entries }
}

/// The certificate of `hdr`'s root on `roster`, signed by `signers`.
fn certificate(nid: &B32, roster: &Roster, hdr: &CycleHeader, signers: &[&SecretKey], fin: bool) -> Certificate {
    let day = hdr.cycle_day;
    let root = cycle_root(hdr, nid);
    let (roster_root, w) = roster.root().unwrap();
    let mut bitfield = vec![0u8; bitfield_len(roster.entries.len() as u32)];
    let (mut sigs, mut weight): (Vec<Signature>, u64) = (Vec::new(), 0);
    for k in signers {
        let idx = roster.index_of(&k.public_key().key_id()).unwrap();
        set_bit(&mut bitfield, idx);
        sigs.push(vote_sig(k, nid, day, &root, SourceClass::OwnNode));
        weight += roster.entries[idx].weight;
    }
    let refs: Vec<&Signature> = sigs.iter().collect();
    Certificate {
        cycle_day: day,
        header: hdr.clone(),
        weight_basis: roster.weight_basis,
        roster_root,
        roster_count: roster.entries.len() as u32,
        w,
        groups: vec![SignerGroup {
            source_class: SourceClass::OwnNode,
            bitfield,
            weight,
            aggregate: aggregate(&refs).unwrap(),
        }],
        signed_weight: weight,
        raw_signed_tdh: 0,
        raw_registered_tdh: 0,
        network_tdh: 1_000_000,
        signing_accounts: signers.len() as u32,
        flags: if fin { flags::FINAL } else { 0 },
        excluded_accounts: Vec::new(),
    }
}

/// `sk`'s SIGNED CycleReport for `hdr`, reporting `history`.
fn report(nid: &B32, sk: &SecretKey, hdr: &CycleHeader, history: History) -> CycleReport {
    let body = CycleReportBody {
        status: CycleStatus::Signed,
        header: Some(hdr.clone()),
        source_class: Some(SourceClass::Verified),
        source_text: "a beacon light client".into(),
        software_id: keccak256(b"release manifest"),
        implementations: implementations::RUST_CORE | implementations::PROGRAM_B,
        dual_run: DualRun::Agreed,
        history: Some(history),
        diagnostics: None,
        compute_millis: 700,
        continent: None,
        infrastructure: None,
        country: None,
        state: None,
        metro: None,
    };
    Report::sign(hdr.cycle_day, body, sk, nid).unwrap()
}

fn history(label: &str, count: u64) -> History {
    History { root: keccak256(label.as_bytes()), count }
}

fn checkpoint(nid: &B32, start: &Roster, hdr: &CycleHeader, h: History) -> Checkpoint {
    Checkpoint { cycle_day: C, history: h, cycle_root: cycle_root(hdr, nid), roster_root: start.root().unwrap().0 }
}

fn served(roster: &Roster, certs: &[&Certificate], reports: Vec<CycleReport>) -> Served {
    Served { rosters: vec![roster.clone()], certificates: certs.iter().map(|c| (*c).clone()).collect(), reports }
}

/// The checkpoint's own cycle from a single peer; another root or another
/// roster, from any number of peers, is not the checkpoint's.
#[test]
fn the_checkpoint_s_own_cycle_from_one_peer() {
    let nid = keys::provisional::network_id();
    let mut book = GrantBook::new();
    let k = keys(&["a", "b", "c"], &mut book);
    let all: Vec<&SecretKey> = k.keys.iter().collect();
    let start = roster(C, &k, &[10, 10, 10]);
    let hdr = header(C, "checkpoint", 1_000_000);
    let cp = checkpoint(&nid, &start, &hdr, history("cp", 400_000));
    let cert = certificate(&nid, &start, &hdr, &all, true);
    let (agreed, r) =
        at_checkpoint(&cp, &[served(&start, &[&cert], vec![])], &book, &ExclusionBook::new(), &nid).unwrap();
    assert_eq!(
        (agreed.history, agreed.cycle_root, agreed.peers_agreed, agreed.peers_asked),
        (cp.history, cp.cycle_root, 1, 1)
    );
    assert_eq!(r, start);
    // Another root on the same roster, served by five peers: not the
    // checkpoint's certificate.
    let other = certificate(&nid, &start, &header(C, "other", 1_000_000), &all, true);
    let many: Vec<Served> = (0..5).map(|_| served(&start, &[&other], vec![])).collect();
    assert_eq!(
        at_checkpoint(&cp, &many, &book, &ExclusionBook::new(), &nid).unwrap_err(),
        ChainError::NoCertificate(C)
    );
    // Another roster: not the checkpoint's.
    let other_roster = roster(C, &k, &[10, 10, 11]);
    let c2 = certificate(&nid, &other_roster, &hdr, &all, true);
    let many: Vec<Served> = (0..5).map(|_| served(&other_roster, &[&c2], vec![])).collect();
    assert_eq!(at_checkpoint(&cp, &many, &book, &ExclusionBook::new(), &nid).unwrap_err(), ChainError::NoStartRoster);
    // A partial certificate of the root is not enough; with the final one
    // among them it is.
    let partial = certificate(&nid, &start, &hdr, &all, false);
    assert_eq!(
        at_checkpoint(&cp, &[served(&start, &[&partial], vec![])], &book, &ExclusionBook::new(), &nid).unwrap_err(),
        ChainError::NoCertificate(C)
    );
    assert!(
        at_checkpoint(&cp, &[served(&start, &[&partial, &cert], vec![])], &book, &ExclusionBook::new(), &nid).is_ok()
    );
    // The keys of the cycle reported another history than the checkpoint's:
    // the network's history is not the release's, however many serve it.
    let other = history("another", 400_000);
    let reports: Vec<CycleReport> = all.iter().map(|sk| report(&nid, sk, &hdr, other)).collect();
    let many: Vec<Served> = (0..5).map(|_| served(&start, &[&cert], reports.clone())).collect();
    assert_eq!(at_checkpoint(&cp, &many, &book, &ExclusionBook::new(), &nid).unwrap_err(), ChainError::Differs(C));
    // Reported as the checkpoint has it: taken.
    let same: Vec<CycleReport> = all.iter().map(|sk| report(&nid, sk, &hdr, cp.history)).collect();
    assert!(at_checkpoint(&cp, &[served(&start, &[&cert], same)], &book, &ExclusionBook::new(), &nid).is_ok());
}

/// Three days after the checkpoint, each on a roster of its own: every one
/// is endorsed by the checkpoint's roster, which stays the roster checked
/// against, so a day skipped (none served) changes nothing.
#[test]
fn later_days_are_endorsed_by_the_checkpoint_s_roster() {
    let nid = keys::provisional::network_id();
    let mut book = GrantBook::new();
    let k = keys(&["a", "b", "c", "d"], &mut book);
    let excl = ExclusionBook::new();
    let all: Vec<&SecretKey> = k.keys.iter().collect();
    let start = roster(C, &k, &[10, 10, 10, 10]);
    let rosters: Vec<Roster> = (1..=3).map(|i| roster(C + i, &k, &[10, 10, 10, 10 + u64::from(i)])).collect();
    let headers: Vec<CycleHeader> = (1..=3).map(|i| header(C + i, "day", 1_000_000)).collect();
    let certs: Vec<Certificate> =
        rosters.iter().zip(&headers).map(|(r, h)| certificate(&nid, r, h, &all[..3], true)).collect();
    for ((c, r), h) in certs.iter().zip(&rosters).zip(&headers) {
        let v = endorse(&start, Step { certificate: c, roster: r }, &book, &excl, &nid).unwrap();
        assert_eq!(v.cycle_root, cycle_root(h, &nid));
        // a, b and c weigh what the checkpoint's roster gives them, 30 of
        // its 40, whatever the day's roster gives them.
        assert_eq!(endorsed_weight(&start, c.cycle_day, &v.signers, &excl), 30);
    }
}

/// Day C+1: d leaves, e and f join. a, b and c (90 of the checkpoint's 100)
/// endorse it; a and b alone (60 of 100) do not, though the certificate is
/// STRONG on its own roster with e and f, which the checkpoint's roster does
/// not list and which weigh nothing.
#[test]
fn churn_is_endorsed_while_more_than_two_thirds_of_the_checkpoint_s_weight_signs() {
    let nid = keys::provisional::network_id();
    let mut book = GrantBook::new();
    let k = keys(&["a", "b", "c", "d", "e", "f"], &mut book);
    let excl = ExclusionBook::new();
    let start = roster(C, &k, &[30, 30, 30, 10, 0, 0]);
    let r1 = roster(C + 1, &k, &[30, 30, 30, 0, 20, 20]);
    let h1 = header(C + 1, "churn", 1_000_000);
    let c1 = certificate(&nid, &r1, &h1, &[&k.keys[0], &k.keys[1], &k.keys[2], &k.keys[4]], true);
    assert!(endorse(&start, Step { certificate: &c1, roster: &r1 }, &book, &excl, &nid).is_ok());
    let c1b = certificate(&nid, &r1, &h1, &[&k.keys[0], &k.keys[1], &k.keys[4], &k.keys[5]], true);
    let e = endorse(&start, Step { certificate: &c1b, roster: &r1 }, &book, &excl, &nid);
    assert_eq!(e.unwrap_err(), ChainError::Endorsement { day: C + 1, signed: 60, w: 100 });
}

/// S19 (AGREE-01, rc.8): the same valid signatures cannot authenticate
/// changed weights. A vote signs the day's root and nothing about the
/// roster, so day C+1's aggregate, signed by every key of the checkpoint's
/// roster, verifies just as well on a Roster object with the same keys in
/// the same order and other weights: one where d, which holds 1 of the
/// checkpoint's 100, holds 997 of 1,000. That certificate is STRONG there,
/// and the checkpoint's roster endorses it (its signers hold all 100).
/// Before rc.8 the walk then trusted that roster, and on C+2 d alone signed
/// a false root that it endorsed, with d's report of a false history. Now
/// the roster checked against is the checkpoint's on every day: C+2 is
/// refused, C+1's signers weigh the checkpoint's weights whatever Roster
/// object they came with, and the only history taken is the checkpoint's.
#[test]
fn s19_the_same_signatures_cannot_authenticate_changed_weights() {
    let nid = keys::provisional::network_id();
    let mut book = GrantBook::new();
    let k = keys(&["a", "b", "c", "d"], &mut book);
    let excl = ExclusionBook::new();
    let all: Vec<&SecretKey> = k.keys.iter().collect();
    let start = roster(C, &k, &[33, 33, 33, 1]);
    let h1 = header(C + 1, "the honest day", 1_000_000);
    let honest = roster(C + 1, &k, &[33, 33, 33, 1]);
    let c1 = certificate(&nid, &honest, &h1, &all, true);
    // The same keys, re-weighed: d holds 997 of 1,000.
    let forged = roster(C + 1, &k, &[1, 1, 1, 997]);
    assert_eq!(
        forged.entries.iter().map(|e| e.key_id).collect::<Vec<_>>(),
        honest.entries.iter().map(|e| e.key_id).collect::<Vec<_>>(),
        "the same keys in the same order: the same bits"
    );
    let f1 = certificate(&nid, &forged, &h1, &all, true);
    assert_eq!(f1.groups[0].aggregate, c1.groups[0].aggregate, "the same signatures");
    assert_ne!(f1.roster_root, c1.roster_root);
    let v = protocol::certificate::verify_with_peer_roster(&f1, &forged, &book, &nid).unwrap();
    assert_eq!((v.level, v.signed_weight, f1.w), (protocol::certificate::Level::Strong, 1_000, 1_000));
    // The checkpoint's roster endorses both, and weighs their signers alike.
    for (c, r) in [(&c1, &honest), (&f1, &forged)] {
        let v = endorse(&start, Step { certificate: c, roster: r }, &book, &excl, &nid).unwrap();
        assert_eq!(endorsed_weight(&start, C + 1, &v.signers, &excl), 100);
    }
    // C+2: d alone signs a false root, STRONG on the re-weighed roster.
    let h2 = header(C + 2, "a false day", 1_000_000);
    let f2r = roster(C + 2, &k, &[1, 1, 1, 997]);
    let f2 = certificate(&nid, &f2r, &h2, &[&k.keys[3]], true);
    let step = Step { certificate: &f2, roster: &f2r };
    assert!(
        endorse(&forged, step, &book, &excl, &nid).is_ok(),
        "had the re-weighed roster been trusted, d alone would carry the day"
    );
    assert_eq!(
        endorse(&start, step, &book, &excl, &nid).unwrap_err(),
        ChainError::Endorsement { day: C + 2, signed: 1, w: 100 }
    );
    // And no history is taken but the checkpoint's: served with everything
    // above, and d's report of a false history for C+2, by five peers, the
    // checkpoint gives its own cycle, history and roster.
    let h0 = header(C, "cp", 1_000_000);
    let cp = checkpoint(&nid, &start, &h0, history("cp", 1));
    let c0 = certificate(&nid, &start, &h0, &all, true);
    let peers: Vec<Served> = (0..5)
        .map(|_| Served {
            rosters: vec![start.clone(), forged.clone(), f2r.clone()],
            certificates: vec![c0.clone(), f1.clone(), f2.clone()],
            reports: vec![report(&nid, &k.keys[3], &h2, history("false", 9))],
        })
        .collect();
    let (agreed, r) = at_checkpoint(&cp, &peers, &book, &excl, &nid).unwrap();
    assert_eq!((agreed.cycle_day, agreed.history, agreed.roster_root), (C, cp.history, cp.roster_root));
    assert_eq!(r, start);
}

/// The attacker's own keys, with valid grants, sign a certificate of a
/// false root on a roster of their own, STRONG there: the checkpoint's
/// roster does not list them, so it endorses nothing of theirs however many
/// peers serve it, while the honest certificate of the day is endorsed.
#[test]
fn a_forged_roster_is_refused_however_many_peers_serve_it() {
    let nid = keys::provisional::network_id();
    let mut book = GrantBook::new();
    let honest = keys(&["a", "b", "c"], &mut book);
    let attacker = keys(&["x", "y", "z"], &mut book);
    let excl = ExclusionBook::new();
    let start = roster(C, &honest, &[10, 10, 10]);
    let forged = roster(C + 1, &attacker, &[1_000, 1_000, 1_000]);
    let fh = header(C + 1, "forged", 1_000_000);
    let bad: Vec<&SecretKey> = attacker.keys.iter().collect();
    let fc = certificate(&nid, &forged, &fh, &bad, true);
    assert!(
        protocol::certificate::verify_with_peer_roster(&fc, &forged, &book, &nid).is_ok(),
        "it verifies on its own"
    );
    let e = endorse(&start, Step { certificate: &fc, roster: &forged }, &book, &excl, &nid);
    assert_eq!(e.unwrap_err(), ChainError::Endorsement { day: C + 1, signed: 0, w: 30 });
    let r1 = roster(C + 1, &honest, &[10, 10, 10]);
    let hh = header(C + 1, "honest", 1_000_000);
    let good: Vec<&SecretKey> = honest.keys.iter().collect();
    let hc = certificate(&nid, &r1, &hh, &good, true);
    assert!(endorse(&start, Step { certificate: &hc, roster: &r1 }, &book, &excl, &nid).is_ok());
}

#[test]
fn the_start_roster_and_finality() {
    let nid = keys::provisional::network_id();
    let mut book = GrantBook::new();
    let k = keys(&["a", "b", "c"], &mut book);
    let excl = ExclusionBook::new();
    let all: Vec<&SecretKey> = k.keys.iter().collect();
    let start = roster(C, &k, &[10, 10, 10]);
    let cp = checkpoint(&nid, &start, &header(C, "cp", 1), history("cp", 1));
    assert!(is_checkpoint_roster(&cp, &start));
    assert!(!is_checkpoint_roster(&cp, &roster(C, &k, &[10, 10, 11])), "the same keys, other weights");
    assert!(!is_checkpoint_roster(&cp, &roster(C + 1, &k, &[10, 10, 10])), "the same entries, another day");
    let r1 = roster(C + 1, &k, &[10, 10, 10]);
    let partial = certificate(&nid, &r1, &header(C + 1, "p", 1), &all, false);
    let e = endorse(&start, Step { certificate: &partial, roster: &r1 }, &book, &excl, &nid);
    assert_eq!(e.unwrap_err(), ChainError::NotFinal(C + 1));
    // A certificate with another roster than the one given with it.
    let c1 = certificate(&nid, &r1, &header(C + 1, "x", 1), &all, true);
    let e = endorse(&start, Step { certificate: &c1, roster: &start }, &book, &excl, &nid);
    assert_eq!(e.unwrap_err(), ChainError::RosterMismatch(C + 1));
    // Not STRONG on its own roster: a alone.
    let weak = certificate(&nid, &r1, &header(C + 1, "w", 1), &all[..1], true);
    let e = endorse(&start, Step { certificate: &weak, roster: &r1 }, &book, &excl, &nid);
    assert_eq!(e.unwrap_err(), ChainError::NotStrong(C + 1));
}

/// A Roster object's `weightBasis` is outside its root, the serving peer's
/// word (rc.26). A peer serving the checkpoint's entries on another basis,
/// asked first, does not keep the network's certificate on those entries
/// from counting: each certificate is checked at its own basis. What a
/// basis can't do: move weight (the entries carry it, under the root), or
/// make a certificate of another root, roster or signer set count.
#[test]
fn a_roster_object_on_another_basis_does_not_hide_the_checkpoint_s_certificate() {
    let nid = keys::provisional::network_id();
    let mut book = GrantBook::new();
    let k = keys(&["a", "b", "c"], &mut book);
    let excl = ExclusionBook::new();
    let all: Vec<&SecretKey> = k.keys.iter().collect();
    let start = roster(C, &k, &[10, 10, 10]);
    let hdr = header(C, "checkpoint", 1_000_000);
    let cp = checkpoint(&nid, &start, &hdr, history("cp", 400_000));
    let cert = certificate(&nid, &start, &hdr, &all, true);
    // The first peer: the checkpoint's entries on another basis, and no
    // certificate of the root.
    let elsewhere = Roster { weight_basis: [9; 32], ..start.clone() };
    assert!(is_checkpoint_roster(&cp, &elsewhere), "the basis is outside the root");
    let first = Served { rosters: vec![elsewhere.clone()], certificates: vec![], reports: vec![] };
    let (agreed, _) = at_checkpoint(&cp, &[first.clone(), served(&start, &[&cert], vec![])], &book, &excl, &nid)
        .expect("the network's certificate counts");
    assert_eq!((agreed.peers_agreed, agreed.peers_asked), (1, 2));
    // A certificate on another basis than the object given with it, the
    // same entries: checked at its own.
    let other_basis = Certificate { weight_basis: [9; 32], ..cert.clone() };
    assert!(at_checkpoint(&cp, &[served(&start, &[&other_basis], vec![])], &book, &excl, &nid).is_ok());
    let r1 = roster(C + 1, &k, &[10, 10, 10]);
    let c1 = certificate(&nid, &r1, &header(C + 1, "day", 1_000_000), &all, true);
    let r1_elsewhere = Roster { weight_basis: [9; 32], ..r1.clone() };
    let v = endorse(&start, Step { certificate: &c1, roster: &r1_elsewhere }, &book, &excl, &nid).unwrap();
    assert_eq!(endorsed_weight(&start, C + 1, &v.signers, &excl), 30);
    // Nothing else changes: another root on the checkpoint's entries, a
    // partial certificate, or one signed by a alone, on any basis, still
    // does not count.
    let other_root = certificate(&nid, &elsewhere, &header(C, "other", 1_000_000), &all, true);
    let partial = Certificate { weight_basis: [9; 32], ..certificate(&nid, &start, &hdr, &all, false) };
    let weak = Certificate { weight_basis: [9; 32], ..certificate(&nid, &start, &hdr, &all[..1], true) };
    for c in [&other_root, &partial, &weak] {
        let e = at_checkpoint(&cp, &[first.clone(), served(&start, &[c], vec![])], &book, &excl, &nid);
        assert_eq!(e.unwrap_err(), ChainError::NoCertificate(C));
    }
    // Weights changed under another basis are another root: not the
    // checkpoint's roster.
    let reweighed = Roster { weight_basis: [9; 32], ..roster(C, &k, &[10, 10, 11]) };
    assert!(!is_checkpoint_roster(&cp, &reweighed));
}
