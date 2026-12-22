//! D130 (P53 §11.4, §7.5): a new validator accepts a history bundle whose
//! `historyRoot` keys holding more than two thirds of `W` reported in their
//! signed CycleReports, for a cycle with a STRONG certificate, on the roster
//! and certificate that a strict majority of the peers it asked serve.
//! `reports::agreed_history` decides which history that is from what each
//! peer served, with real keys, grants, signatures and certificates.
//!
//! - The threshold, STRONG, which reports count, a key with two histories,
//!   weights near the top of `uint64`.
//! - Which network: the peers that agree, and the verifier's round-6 probes
//!   (`p6v_*`): a forged roster one peer or a minority serves, a void key's
//!   report, a key whose last report agrees.

mod common;

use commit::tdh::CycleHeader;
use common::{bls, grant, header, vote_sig, wallet};
use keys::bls::{aggregate, SecretKey, Signature};
use keys::digests::SourceClass;
use keys::{keccak256, B32};
use protocol::certificate::{verify_with_peer_roster, Level};
use protocol::exclusion::ExclusionBook;
use protocol::grants::{validate_grant, GrantBook};
use protocol::messages::*;
use protocol::reports::{agreed_history, majority_signers, AgreedHistory, Served, HISTORY_PEERS_MIN};

const DAY: u32 = 20_800;

struct Net {
    nid: B32,
    keys: Vec<SecretKey>,
    cids: Vec<B32>,
    book: GrantBook,
    roster: Roster,
    hdr: CycleHeader,
}

/// One account per weight, one key each, every key on the roster with that
/// slice; `W` is their sum. The node holds every key's grant.
fn net(weights: &[u64]) -> Net {
    let nid = keys::provisional::network_id();
    let rd = keys::provisional::registry_domain();
    let mut book = GrantBook::new();
    let (mut keys, mut cids, mut entries) = (Vec::new(), Vec::new(), Vec::new());
    for (i, w) in weights.iter().enumerate() {
        let (ws, _) = wallet(&format!("history {}", i));
        let k = bls(&format!("history key {}", i));
        let g = validate_grant(&grant(&ws, 1, 1, &[(&k, 1)], &rd), &rd, true).unwrap();
        let cid = keccak256(format!("history cid {}", i).as_bytes());
        entries.push(RosterEntry {
            key_id: k.public_key().key_id(),
            pubkey: k.public_key(),
            cid,
            weight: *w,
            grant_hash: g.grant_hash(),
        });
        book.insert(g);
        keys.push(k);
        cids.push(cid);
    }
    entries.sort_by_key(|e| e.key_id);
    let roster = Roster { cycle_day: DAY, weight_basis: [5; 32], entries };
    Net { nid, keys, cids, book, roster, hdr: header(DAY, "agreed", 1_000_000) }
}

/// The FINAL certificate of `hdr`'s root against `roster`, signed by
/// `signers`, which it lists.
fn certificate(nid: &B32, roster: &Roster, hdr: &CycleHeader, signers: &[&SecretKey]) -> Certificate {
    let root = cycle_root(hdr, nid);
    let (roster_root, w) = roster.root().unwrap();
    let mut bitfield = vec![0u8; bitfield_len(roster.entries.len() as u32)];
    let (mut sigs, mut weight): (Vec<Signature>, u64) = (Vec::new(), 0);
    for k in signers {
        let idx = roster.index_of(&k.public_key().key_id()).unwrap();
        set_bit(&mut bitfield, idx);
        sigs.push(vote_sig(k, nid, DAY, &root, SourceClass::OwnNode));
        weight += roster.entries[idx].weight;
    }
    let refs: Vec<&Signature> = sigs.iter().collect();
    Certificate {
        cycle_day: DAY,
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
        flags: flags::FINAL,
        excluded_accounts: Vec::new(),
    }
}

/// `sk`'s SIGNED CycleReport for `hdr`, reporting `history`.
fn report_by(nid: &B32, sk: &SecretKey, hdr: &CycleHeader, history: History) -> CycleReport {
    let body = CycleReportBody {
        status: CycleStatus::Signed,
        header: Some(hdr.clone()),
        source_class: Some(SourceClass::Verified),
        source_text: "alchemy.com".into(),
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

impl Net {
    fn root(&self) -> B32 {
        cycle_root(&self.hdr, &self.nid)
    }

    /// The FINAL certificate of `hdr`'s root signed by keys `signers`.
    fn cert(&self, hdr: &CycleHeader, signers: &[usize]) -> Certificate {
        let keys: Vec<&SecretKey> = signers.iter().map(|&i| &self.keys[i]).collect();
        certificate(&self.nid, &self.roster, hdr, &keys)
    }

    /// The level a node with no roster of its own verifies `cert` at
    /// (P53 §9.4).
    fn level(&self, cert: &Certificate) -> Level {
        verify_with_peer_roster(cert, &self.roster, &self.book, &self.nid).unwrap().level
    }

    /// Key `i`'s SIGNED CycleReport for `hdr`, reporting `history`.
    fn report(&self, i: usize, hdr: &CycleHeader, history: History) -> CycleReport {
        report_by(&self.nid, &self.keys[i], hdr, history)
    }

    fn reports(&self, keys: &[usize], history: History) -> Vec<CycleReport> {
        keys.iter().map(|&i| self.report(i, &self.hdr, history)).collect()
    }

    /// A peer serving the Roster object, `certs` and `reports`.
    fn peer(&self, certs: &[&Certificate], reports: Vec<CycleReport>) -> Served {
        Served {
            rosters: vec![self.roster.clone()],
            certificates: certs.iter().map(|c| (*c).clone()).collect(),
            reports,
        }
    }

    /// Three peers, each serving the Roster object and `certs`, with the
    /// reports spread across them.
    fn peers(&self, certs: &[&Certificate], reports: &[CycleReport]) -> Vec<Served> {
        (0..3).map(|p| self.peer(certs, reports.iter().skip(p).step_by(3).cloned().collect())).collect()
    }

    fn agreed_with(&self, served: &[Served], exclusions: &ExclusionBook) -> Option<AgreedHistory> {
        agreed_history(DAY, served, &self.book, exclusions, &self.nid)
    }

    /// The history three peers serving `certs` and `reports` agree on, no
    /// key void.
    fn agreed(&self, certs: &[&Certificate], reports: &[CycleReport]) -> Option<History> {
        self.agreed_with(&self.peers(certs, reports), &ExclusionBook::new()).map(|a| a.history)
    }
}

fn history(label: &str, count: u64) -> History {
    History { root: keccak256(label.as_bytes()), count }
}

/// W = 300. Keys 0-3 hold 100, 100, 99 and 1. Two thirds of W is 200: a
/// history reported by exactly 200 is not agreed, 201 is.
#[test]
fn more_than_two_thirds_of_w_reported_it() {
    let n = net(&[100, 100, 99, 1]);
    let strong = n.cert(&n.hdr, &[0, 1, 2]);
    assert_eq!(n.level(&strong), Level::Strong);
    let h = history("agreed", 4_212_345);
    let agreed = |keys: &[usize]| n.agreed(&[&strong], &n.reports(keys, h));
    assert_eq!(agreed(&[0, 1]), None, "200 of 300: exactly two thirds");
    assert_eq!(agreed(&[0, 1, 3]), Some(h), "201 of 300");
    assert_eq!(agreed(&[0, 2, 3]), None, "200 of 300");
    assert_eq!(agreed(&[0, 1, 2]), Some(h));
    assert_eq!(agreed(&[0, 1, 2, 3]), Some(h));
    assert_eq!(agreed(&[]), None);
    // Two histories split the weight: neither is agreed.
    let other = history("other", 4_212_345);
    let mut split = n.reports(&[0, 1], h);
    split.extend(n.reports(&[2, 3], other));
    assert_eq!(n.agreed(&[&strong], &split), None);
    // The count is part of the history.
    let mut counts = n.reports(&[0, 1], h);
    counts.push(n.report(3, &n.hdr, History { count: h.count + 1, ..h }));
    assert_eq!(n.agreed(&[&strong], &counts), None);
}

/// Only a cycle with a STRONG certificate counts: a certificate signed by
/// exactly two thirds of W is MAJORITY, and every key's report then agrees
/// on nothing. Two roots STRONG at once agree on nothing either, even when
/// one peer alone serves the second.
#[test]
fn only_a_strong_cycle_counts() {
    let n = net(&[100, 100, 99, 1]);
    let h = history("agreed", 10);
    let all = n.reports(&[0, 1, 2, 3], h);
    let majority = n.cert(&n.hdr, &[0, 1]);
    assert_eq!(n.level(&majority), Level::Majority);
    assert_eq!(n.agreed(&[&majority], &all), None);
    assert_eq!(n.agreed(&[], &all), None);
    let strong = n.cert(&n.hdr, &[0, 1, 3]);
    assert_eq!(n.level(&strong), Level::Strong);
    assert_eq!(n.agreed(&[&majority, &strong], &all), Some(h));
    assert_eq!(n.agreed(&[&strong, &majority], &all), Some(h));
    // The same certificate served twice is one.
    assert_eq!(n.agreed(&[&strong, &strong], &all), Some(h));
    // A second STRONG root (more than a third of W signed both): nothing is
    // agreed, whichever root every key reports.
    let other = header(DAY, "other", 1_000_000);
    let second = n.cert(&other, &[0, 1, 2]);
    assert_eq!(n.level(&second), Level::Strong);
    for hdr in [&n.hdr, &other] {
        let reports: Vec<CycleReport> = (0..4).map(|i| n.report(i, hdr, h)).collect();
        assert_eq!(n.agreed(&[&strong, &second], &reports), None);
        assert_eq!(n.agreed(&[&second, &strong], &reports), None);
        assert_eq!(n.agreed(&[&strong], &reports), (hdr == &n.hdr).then_some(h));
        // One peer serving the second root's certificate shows it.
        let mut peers = n.peers(&[&strong], &reports);
        peers[2].certificates.push(second.clone());
        assert_eq!(n.agreed_with(&peers, &ExclusionBook::new()), None);
    }
    // A certificate against a roster no peer serves, for another cycle, or
    // not FINAL is not this cycle's certificate.
    let mut elsewhere = strong.clone();
    elsewhere.roster_root = [7; 32];
    assert_eq!(n.agreed(&[&elsewhere], &all), None);
    let mut later = strong.clone();
    later.cycle_day = DAY + 1;
    assert_eq!(n.agreed(&[&later], &all), None);
    let mut early = strong.clone();
    early.flags = 0;
    assert_eq!(n.agreed(&[&early], &all), None);
}

/// Which reports count: valid, SIGNED, for the cycle, from a key on the
/// roster, for the STRONG root, and each key once. Every case below would
/// be agreed if the report it adds to keys 0 and 1 (200 of 300) counted.
#[test]
fn which_reports_count() {
    let n = net(&[100, 100, 99, 1]);
    let strong = n.cert(&n.hdr, &[0, 1, 2]);
    let h = history("agreed", 10);
    let with = |extra: CycleReport| {
        let mut r = n.reports(&[0, 1], h);
        r.push(extra);
        n.agreed(&[&strong], &r)
    };
    let resign = |i: usize, f: &dyn Fn(&mut CycleReport)| {
        let mut r = n.report(i, &n.hdr, h);
        f(&mut r);
        Report::sign(r.cycle_day, r.body, &n.keys[i], &n.nid).unwrap()
    };
    assert_eq!(with(n.report(3, &n.hdr, h)), Some(h));
    // A copy of key 0's report: a key counts once.
    assert_eq!(with(n.report(0, &n.hdr, h)), None);
    // Key 3 reports another root's header: its history is not the one
    // behind the agreed root.
    assert_eq!(with(n.report(3, &header(DAY, "other", 1_000_000), h)), None);
    // NOT_SIGNED.
    assert_eq!(
        with(resign(3, &|r| {
            r.body.status = CycleStatus::NotSigned(NotSignedReason::WaitingSource);
        })),
        None
    );
    // SIGNED without the history: invalid (D130).
    assert_eq!(with(resign(3, &|r| r.body.history = None)), None);
    // For another cycle (and its header with it).
    let next = header(DAY + 1, "agreed", 1_000_000);
    assert_eq!(with(n.report(3, &next, h)), None);
    // Signed by a key that is not key 3's: the signature does not verify.
    let mut forged = n.report(3, &n.hdr, h);
    forged.signature = n.report(2, &n.hdr, h).signature;
    assert_eq!(with(forged), None);
    // A key off the roster, whatever it reports.
    let stranger = bls("history stranger");
    assert_eq!(with(report_by(&n.nid, &stranger, &n.hdr, h)), None);
    // A forged report does not cancel key 3's genuine one.
    let mut both = n.reports(&[0, 1, 3], h);
    let mut bogus = n.report(3, &n.hdr, history("bogus", 1));
    bogus.signature = n.report(2, &n.hdr, h).signature;
    both.push(bogus);
    assert_eq!(n.agreed(&[&strong], &both), Some(h));
}

/// P53 §7.5: one CycleReport per key per cycle. A key with two valid reports
/// naming different histories counts for neither, in whatever order they
/// come and whichever peers serve them; repeating the same one changes
/// nothing.
#[test]
fn a_key_reporting_two_histories_counts_for_neither() {
    let n = net(&[100, 100, 99, 1]);
    let strong = n.cert(&n.hdr, &[0, 1, 2]);
    let (h, g) = (history("agreed", 10), history("other", 10));
    let mut r = n.reports(&[0, 1, 2], h);
    assert_eq!(n.agreed(&[&strong], &r), Some(h));
    r.push(n.report(2, &n.hdr, g));
    assert_eq!(n.agreed(&[&strong], &r), None, "key 2 counts for neither: 200 of 300");
    r.push(n.report(3, &n.hdr, h));
    assert_eq!(n.agreed(&[&strong], &r), Some(h), "201 of 300");
    // Order does not matter.
    r.reverse();
    assert_eq!(n.agreed(&[&strong], &r), Some(h));
    r.push(n.report(0, &n.hdr, h));
    assert_eq!(n.agreed(&[&strong], &r), Some(h));
}

/// The verifier's round-6 pin of the last-report-wins mutant: key 2's last
/// report agrees with keys 0 and 1, but its earlier one named another
/// history, so it still counts for neither.
#[test]
fn p6v_two_histories_last_one_agreeing_still_counts_for_neither() {
    let n = net(&[100, 100, 99, 1]);
    let strong = n.cert(&n.hdr, &[0, 1, 2]);
    let (h, g) = (history("agreed", 10), history("other", 10));
    let r = [n.report(0, &n.hdr, h), n.report(1, &n.hdr, h), n.report(2, &n.hdr, g), n.report(2, &n.hdr, h)];
    assert_eq!(n.agreed(&[&strong], &r), None, "key 2 counts for neither: 200 of 300");
    // Served by one peer in that order, or the two by different peers.
    let one = [n.peer(&[&strong], r.to_vec()), n.peer(&[&strong], vec![]), n.peer(&[&strong], vec![])];
    assert_eq!(n.agreed_with(&one, &ExclusionBook::new()), None);
    let apart = [n.peer(&[&strong], r[..3].to_vec()), n.peer(&[&strong], r[3..].to_vec())];
    assert_eq!(n.agreed_with(&apart, &ExclusionBook::new()), None);
}

/// Weights near the top of `uint64`: the threshold is computed without
/// overflow. W = 3 * 6e18 fits a `uint64`; 3 times two of them does not.
#[test]
fn the_threshold_does_not_overflow() {
    let big = 6_000_000_000_000_000_000u64;
    let n = net(&[big, big, big]);
    assert_eq!(n.roster.root().unwrap().1, 3 * big);
    let strong = n.cert(&n.hdr, &[0, 1, 2]);
    let h = history("agreed", 1);
    assert_eq!(n.agreed(&[&strong], &n.reports(&[0, 1], h)), None);
    assert_eq!(n.agreed(&[&strong], &n.reports(&[0, 1, 2], h)), Some(h));
}

/// "Checking by eye" (P53 §11.4): the result names the cycle, the root, the
/// roster and how many of the peers asked agreed, a strict majority of
/// them: those that serve the Roster object and a FINAL certificate of the
/// agreed root that verifies against it. A peer that serves nothing, or a
/// certificate without the Roster object, counts against. Reports count
/// from any peer.
#[test]
fn the_peers_that_agreed() {
    let n = net(&[100, 100, 99, 1]);
    let none = ExclusionBook::new();
    let h = history("agreed", 10);
    let strong = n.cert(&n.hdr, &[0, 1, 2]);
    let reports = n.reports(&[0, 1, 2], h);
    let full = n.peer(&[&strong], reports.clone());
    let bare = n.peer(&[&strong], vec![]);
    let silent = Served::default();
    let expected = |agreed: usize, asked: usize| AgreedHistory {
        cycle_day: DAY,
        history: h,
        cycle_root: n.root(),
        roster_root: n.roster.root().unwrap().0,
        peers_agreed: agreed,
        peers_asked: asked,
    };
    let five = [full.clone(), bare.clone(), silent.clone(), bare.clone(), bare.clone()];
    assert_eq!(n.agreed_with(&five, &none), Some(expected(4, 5)));
    assert_eq!(n.agreed_with(&[silent.clone(), full.clone(), bare.clone()], &none), Some(expected(2, 3)));
    assert_eq!(n.agreed_with(&[silent.clone(), full.clone(), silent.clone()], &none), None);
    assert_eq!(n.agreed_with(&[silent.clone(), full.clone(), bare.clone(), silent.clone()], &none), None);
    // Fewer than two peers asked: one peer would decide alone.
    assert_eq!(HISTORY_PEERS_MIN, 2);
    assert_eq!(n.agreed_with(std::slice::from_ref(&full), &none), None);
    assert_eq!(n.agreed_with(&[], &none), None);
    assert_eq!(n.agreed_with(&[full.clone(), bare.clone()], &none), Some(expected(2, 2)));
    // A certificate served without its Roster object, or with a Roster
    // object of another weight basis, is not served.
    let no_roster = Served { rosters: vec![], ..full.clone() };
    assert_eq!(n.agreed_with(&[full.clone(), no_roster.clone(), no_roster.clone()], &none), None);
    let mut rebased = full.clone();
    rebased.rosters[0].weight_basis = [6; 32];
    assert_eq!(n.agreed_with(&[full.clone(), rebased.clone(), rebased.clone()], &none), None);
    // A peer serving a second, faulty Roster object as well still serves the
    // roster.
    let mut both = bare.clone();
    both.rosters.insert(0, rebased.rosters[0].clone());
    assert_eq!(n.agreed_with(&[full.clone(), both.clone(), silent.clone()], &none), Some(expected(2, 3)));
    // Peers that serve the roster with only another root's certificate
    // (MAJORITY at most) back the roster, but not the root: one of three
    // serves the agreed root.
    let other = header(DAY, "other", 1_000_000);
    let lagging = n.peer(&[&n.cert(&other, &[3])], vec![]);
    assert_eq!(n.agreed_with(&[full.clone(), lagging.clone(), lagging.clone()], &none), None);
    assert_eq!(n.agreed_with(&[full.clone(), lagging.clone(), bare.clone()], &none), Some(expected(2, 3)));
}

/// The verifier's round-6 probe, which agreed the fake history: one peer
/// serves a forged Roster object for the cycle, the honest keys plus ten
/// attacker keys (fresh wallets, valid grants and possession proofs the
/// node holds) holding most of its `W`, a STRONG certificate those keys
/// alone signed, and their reports of a fake history. A new validator has
/// no roster of its own, and before it was handed one roster. Now it takes
/// the roster a strict majority of the peers asked serve: a single forging
/// peer among honest ones decides nothing, and neither does a forging
/// minority; half is no majority. A majority run by one party does decide
/// (P53 §11.4, "What it trusts"; VR15).
#[test]
fn p6v_one_peer_forged_roster_decides_the_history() {
    let mut n = net(&[100, 100, 99, 1]);
    let rd = keys::provisional::registry_domain();
    let mut forged = n.roster.clone();
    let mut attackers = Vec::new();
    for j in 0..10 {
        let (ws, _) = wallet(&format!("attacker wallet {}", j));
        let k = bls(&format!("attacker key {}", j));
        let g = validate_grant(&grant(&ws, 1, 1, &[(&k, 1)], &rd), &rd, true).unwrap();
        forged.entries.push(RosterEntry {
            key_id: k.public_key().key_id(),
            pubkey: k.public_key(),
            cid: keccak256(format!("attacker cid {}", j).as_bytes()),
            weight: 1_000,
            grant_hash: g.grant_hash(),
        });
        n.book.insert(g);
        attackers.push(k);
    }
    forged.entries.sort_by_key(|e| e.key_id);
    let fake_hdr = header(DAY, "fake", 1_000_000);
    let signers: Vec<&SecretKey> = attackers.iter().collect();
    let fake_cert = certificate(&n.nid, &forged, &fake_hdr, &signers);
    let v = verify_with_peer_roster(&fake_cert, &forged, &n.book, &n.nid).unwrap();
    assert_eq!(v.level, Level::Strong);
    let fake = history("fake", 1);
    let forger = Served {
        rosters: vec![forged.clone()],
        certificates: vec![fake_cert],
        reports: attackers.iter().map(|k| report_by(&n.nid, k, &fake_hdr, fake)).collect(),
    };
    let h = history("agreed", 10);
    let strong = n.cert(&n.hdr, &[0, 1, 2]);
    let honest = n.peer(&[&strong], n.reports(&[0, 1, 2], h));
    let none = ExclusionBook::new();
    let agreed = |served: &[Served]| n.agreed_with(served, &none).map(|a| (a.history, a.peers_agreed));
    // Alone, or with peers that serve nothing.
    assert_eq!(agreed(std::slice::from_ref(&forger)), None);
    assert_eq!(agreed(&[forger.clone(), Served::default()]), None);
    assert_eq!(agreed(&[forger.clone(), Served::default(), Served::default()]), None);
    // One forging peer among honest ones, listed first or last.
    assert_eq!(agreed(&[forger.clone(), honest.clone(), honest.clone()]), Some((h, 2)));
    assert_eq!(agreed(&[honest.clone(), honest.clone(), forger.clone()]), Some((h, 2)));
    // A forging minority: two of five.
    let five = [forger.clone(), honest.clone(), forger.clone(), honest.clone(), honest.clone()];
    assert_eq!(agreed(&five), Some((h, 3)));
    // Half is not a strict majority.
    assert_eq!(agreed(&[forger.clone(), honest.clone(), forger.clone(), honest.clone()]), None);
    // A forger that also serves the honest roster and certificate backs them,
    // and its forged roster still decides nothing.
    let mut double = forger.clone();
    double.rosters.push(n.roster.clone());
    double.certificates.push(strong.clone());
    assert_eq!(agreed(&[double.clone(), honest.clone(), honest.clone()]), Some((h, 3)));
    // The forged roster backed by exactly half the peers (two of four) is
    // not a strict majority, though it is the heavier.
    assert_eq!(agreed(&[double.clone(), honest.clone(), honest.clone(), forger.clone()]), Some((h, 3)));
    // VR15: a strict majority run by one party decides, also when one of its
    // peers serves the honest roster as well (both rosters then have a strict
    // majority, and the certificate with the most signed weight decides).
    assert_eq!(agreed(&[forger.clone(), forger.clone(), honest.clone()]), Some((fake, 2)));
    assert_eq!(agreed(&[double.clone(), forger.clone(), honest.clone()]), Some((fake, 2)));
}

/// Security re-review N1: the lease of a node that was not live counts a
/// signer only from a certificate on a roster that a strict majority of the
/// peers asked back, the rule `agreed_history` chooses a roster by. The
/// signers of a certificate one forging peer serves, on a roster of its own
/// with a key of its own, never count; neither does a roster half the peers
/// back, or anything one peer asked serves.
#[test]
fn n1_lease_signers_only_from_the_majority_roster() {
    let mut n = net(&[100, 100, 99, 1]);
    let rd = keys::provisional::registry_domain();
    let (ws, _) = wallet("n1 attacker wallet");
    let k = bls("n1 attacker key");
    let g = validate_grant(&grant(&ws, 1, 1, &[(&k, 1)], &rd), &rd, true).unwrap();
    let mut forged = n.roster.clone();
    forged.entries.push(RosterEntry {
        key_id: k.public_key().key_id(),
        pubkey: k.public_key(),
        cid: keccak256(b"n1 attacker cid"),
        weight: 1_000,
        grant_hash: g.grant_hash(),
    });
    n.book.insert(g);
    forged.entries.sort_by_key(|e| e.key_id);
    let fake = certificate(&n.nid, &forged, &n.hdr, &[&k, &n.keys[3]]);
    assert!(verify_with_peer_roster(&fake, &forged, &n.book, &n.nid).is_ok(), "it verifies on its own roster");
    let forger = Served { rosters: vec![forged], certificates: vec![fake], reports: vec![] };
    let honest_cert = n.cert(&n.hdr, &[0, 1]);
    let honest = n.peer(&[&honest_cert], vec![]);
    let mut want = vec![n.keys[0].public_key().key_id(), n.keys[1].public_key().key_id()];
    want.sort();
    let signers = |s: &[Served]| majority_signers(DAY, s, &n.book, &n.nid);
    assert_eq!(signers(&[forger.clone(), honest.clone(), honest.clone()]), want);
    assert_eq!(signers(&[honest.clone(), forger.clone(), honest.clone()]), want, "in any order");
    let five = [forger.clone(), honest.clone(), forger.clone(), honest.clone(), honest.clone()];
    assert_eq!(signers(&five), want, "a forging minority");
    assert!(signers(&[forger.clone(), honest.clone()]).is_empty(), "half is no majority");
    assert!(signers(&[forger.clone(), Served::default()]).is_empty(), "a peer that serves nothing counts against");
    assert!(signers(std::slice::from_ref(&forger)).is_empty(), "one peer asked");
    assert!(signers(std::slice::from_ref(&honest)).is_empty(), "one peer asked, even an honest one");
}

/// The verifier's round-6 probe, which counted a void key: P53 §11.4,
/// "Votes of keys that are void in that cycle do not count". Key 2
/// double-voted in the cycle, and the node holds the evidence. Its report
/// does not count, nor does its signature on a certificate: one STRONG only
/// with it does not qualify, and the certificate whose weight that counts is
/// the most decides.
#[test]
fn p6v_void_key_report_counts() {
    let n = net(&[100, 100, 99, 1]);
    let key2 = n.keys[2].public_key().key_id();
    let none = ExclusionBook::new();
    let mut void = ExclusionBook::new();
    void.record(n.cids[2], key2, DAY, DAY + 1);
    assert!(void.is_void(DAY, &key2));
    let h = history("agreed", 10);
    let agreed = |certs: &[&Certificate], reports: &[CycleReport], ex: &ExclusionBook| {
        n.agreed_with(&n.peers(certs, reports), ex).map(|a| a.history)
    };
    // STRONG without key 2: 0, 1 and 3 signed, 201 of 300.
    let without = n.cert(&n.hdr, &[0, 1, 3]);
    assert_eq!(n.level(&without), Level::Strong);
    // The probe: key 2's report counted, 299 of 300. Void, it does not: 200.
    assert_eq!(agreed(&[&without], &n.reports(&[0, 1, 2], h), &none), Some(h));
    assert_eq!(agreed(&[&without], &n.reports(&[0, 1, 2], h), &void), None);
    assert_eq!(agreed(&[&without], &n.reports(&[0, 1, 2, 3], h), &void), Some(h));
    // Nor can its report of another history cancel anything.
    let mut r = n.reports(&[0, 1, 3], h);
    r.push(n.report(2, &n.hdr, history("bad", 1)));
    assert_eq!(agreed(&[&without], &r, &void), Some(h));
    // A fault naming another cycle leaves key 2's votes in this one.
    let mut earlier = ExclusionBook::new();
    earlier.record(n.cids[2], key2, DAY - 1, DAY + 1);
    assert_eq!(agreed(&[&without], &n.reports(&[0, 1, 2], h), &earlier), Some(h));
    // STRONG only with key 2: 299 signed, 200 without it.
    let with = n.cert(&n.hdr, &[0, 1, 2]);
    assert_eq!(n.level(&with), Level::Strong);
    let others = n.reports(&[0, 1, 3], h);
    assert_eq!(agreed(&[&with], &others, &none), Some(h));
    assert_eq!(agreed(&[&with], &others, &void), None);
    // With key 3 too: 201 without key 2.
    let all = n.cert(&n.hdr, &[0, 1, 2, 3]);
    assert_eq!(agreed(&[&all], &others, &void), Some(h));
    // Peers serving both: the certificate with 201 that counts decides, not
    // the one with 299 signed and 200 that counts.
    assert_eq!(agreed(&[&with, &without], &others, &void), Some(h));
    assert_eq!(agreed(&[&without, &with], &others, &void), Some(h));
}
