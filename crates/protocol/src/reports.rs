//! Report validity (P53 §7.5, §4.5; D125), and the history a new validator
//! takes from the network's agreement (P53 §11.4; D130).
//!
//! Reports are diagnostics: they carry no weight and cannot change a
//! certificate. A receiver checks the signature and the body's consistency
//! before forwarding (P53 §8.2: the first of each kind per key per cycle).

use crate::certificate::{level, verify_with_peer_roster, Level, Verified};
use crate::exclusion::{heavier, majority_best, ExclusionBook};
use crate::grants::GrantBook;
use crate::messages::{
    cycle_root, flags, implementations, Certificate, CompareReport, CycleReport, CycleStatus, DualRun, History,
    NotSignedReason, Roster,
};
use keys::bls::PublicKey;
use keys::B32;
use std::collections::BTreeMap;
use std::fmt;

/// Why a report is invalid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportError {
    BadSignature,
    /// A SIGNED report without the header or source class it signed.
    SignedWithoutHeader,
    /// A SIGNED report without `historyRoot` and `historyCount`: the history
    /// behind the root it signed (P53 §4.6, §7.5; D130).
    SignedWithoutHistory,
    /// The header is for another cycle.
    WrongCycle,
    /// D125: a SIGNED report needs both built-in implementations run and
    /// agreeing; a mismatch must be NOT_SIGNED with DUAL_RUN_MISMATCH.
    DualRun,
    /// Matched and differing records do not add up to those compared.
    Counts,
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ReportError::BadSignature => "signature does not verify",
            ReportError::SignedWithoutHeader => "SIGNED without header or source class",
            ReportError::SignedWithoutHistory => "SIGNED without historyRoot and historyCount",
            ReportError::WrongCycle => "header for another cycle",
            ReportError::DualRun => "dual-run result inconsistent with the status (D125)",
            ReportError::Counts => "record counts do not add up",
        })
    }
}

impl std::error::Error for ReportError {}

/// Check a CycleReport signed by `pk`.
pub fn validate_cycle_report(r: &CycleReport, pk: &PublicKey, network_id: &B32) -> Result<(), ReportError> {
    if !r.verify(pk, network_id) {
        return Err(ReportError::BadSignature);
    }
    let b = &r.body;
    if let Some(h) = &b.header {
        if h.cycle_day != r.cycle_day {
            return Err(ReportError::WrongCycle);
        }
    }
    let both = implementations::RUST_CORE | implementations::PROGRAM_B;
    match b.status {
        CycleStatus::Signed => {
            if b.header.is_none() || b.source_class.is_none() {
                return Err(ReportError::SignedWithoutHeader);
            }
            if b.history.is_none() {
                return Err(ReportError::SignedWithoutHistory);
            }
            if b.dual_run != DualRun::Agreed || b.implementations & both != both {
                return Err(ReportError::DualRun);
            }
        }
        CycleStatus::NotSigned(reason) => {
            let mismatch = b.dual_run == DualRun::Mismatch;
            if mismatch != (reason == NotSignedReason::DualRunMismatch) {
                return Err(ReportError::DualRun);
            }
        }
    }
    Ok(())
}

/// Check a CompareReport signed by `pk`.
pub fn validate_compare_report(r: &CompareReport, pk: &PublicKey, network_id: &B32) -> Result<(), ReportError> {
    if !r.verify(pk, network_id) {
        return Err(ReportError::BadSignature);
    }
    for c in [&r.body.identities, &r.body.wallets] {
        if c.matched as u64 + c.differing as u64 != c.compared as u64 {
            return Err(ReportError::Counts);
        }
    }
    Ok(())
}

/// The fewest peers a new validator asks for the history (P53 §11.4, "What
/// it trusts": one peer cannot decide the history). Of one peer asked, the
/// strict majority is that peer.
pub const HISTORY_PEERS_MIN: usize = 2;

/// What one peer asked served a new validator for the cycle it takes the
/// history from (P53 §8.3, §11.4): Roster objects, certificates and
/// CycleReports, as received. Nothing in it is trusted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Served {
    pub rosters: Vec<Roster>,
    pub certificates: Vec<Certificate>,
    pub reports: Vec<CycleReport>,
}

/// The history agreed for one cycle (P53 §11.4, D130), with what the node
/// shows its operator to compare with a source they trust ("Checking by
/// eye"): the `historyRoot` and `historyCount`, the cycle, and how many of
/// the peers asked agreed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgreedHistory {
    pub cycle_day: u32,
    pub history: History,
    /// The cycle's STRONG root, which the node must reproduce from the
    /// bundle before it signs (D130 step 3).
    pub cycle_root: B32,
    /// The roster the agreeing certificates verified against.
    pub roster_root: B32,
    /// The peers asked that served that roster and a FINAL certificate of
    /// that root that verifies against it: a strict majority of
    /// `peers_asked`.
    pub peers_agreed: usize,
    pub peers_asked: usize,
}

/// A certificate one peer served, verified against a Roster object the same
/// peer served.
struct Checked<'a> {
    cert: &'a Certificate,
    roster: &'a Roster,
    /// The roster's `W`.
    w: u64,
    verified: Verified,
    /// The signed weight without the signers that are void in the cycle.
    counted: u64,
}

/// What `s` serves that verifies: its FINAL certificates of `cycle`, each
/// checked against a Roster object `s` serves with its `rosterRoot`.
fn checked<'a>(
    s: &'a Served,
    cycle: u32,
    grants: &GrantBook,
    exclusions: &ExclusionBook,
    network_id: &B32,
) -> Vec<Checked<'a>> {
    let rosters: Vec<(&Roster, B32, u64)> = s
        .rosters
        .iter()
        .filter(|r| r.cycle_day == cycle)
        .filter_map(|r| r.root().ok().map(|(root, w)| (r, root, w)))
        .collect();
    let mut out = Vec::new();
    for cert in s.certificates.iter().filter(|c| c.cycle_day == cycle && c.has(flags::FINAL)) {
        for &(roster, _, w) in rosters.iter().filter(|(_, root, _)| *root == cert.roster_root) {
            let Ok(verified) = verify_with_peer_roster(cert, roster, grants, network_id) else { continue };
            let counted = verified
                .signers
                .iter()
                .filter(|k| !exclusions.is_void(cycle, k))
                .filter_map(|k| roster.index_of(k))
                .map(|i| roster.entries[i].weight)
                .sum();
            out.push(Checked { cert, roster, w, verified, counted });
            break;
        }
    }
    out
}

/// The history a new validator may accept from the network's agreement
/// (P53 §11.4, D130), for cycle `cycle`: the `historyRoot` and
/// `historyCount` that keys holding more than two thirds of `W` reported in
/// their signed CycleReports, for a cycle with a STRONG certificate, on the
/// roster and certificate a strict majority of the peers asked serve.
/// `None` if no history has that much weight behind it, if the cycle has no
/// such certificate, or if fewer than [`HISTORY_PEERS_MIN`] peers were
/// asked. A new validator accepts a history bundle whose leaves hash to the
/// result, then must recompute the cycle's root from the bundle and
/// reproduce [`AgreedHistory::cycle_root`] before it signs (D130 step 3,
/// not done here).
///
/// - **Which network.** A new node has no roster of its own: weights come
///   from TDH, and TDH from the history it lacks. So it takes the roster,
///   the certificate and the reports from its peers, and `served` holds what
///   each peer asked served for the cycle. A peer serves a certificate when
///   the certificate is FINAL, is for the cycle, and verifies
///   ([`verify_with_peer_roster`], with the grants the node holds) against a
///   Roster object the same peer serves. The roster and the certificate are
///   chosen as [`crate::exclusion::attributing_certificate`] chooses them:
///   of the certificates against a roster that a strict majority of the
///   peers asked serve, the one with the most signed weight that counts
///   (below), ties to the lower `rosterRoot`, then to the lower encoding. A
///   peer that serves nothing counts against. No caller passes a roster of
///   its own choosing: one peer, or a minority, serving a forged Roster
///   whose added keys (with valid grants of their own) hold most of its `W`
///   decides nothing (the verifier's round-6 probe).
/// - **Void keys.** Keys void in the cycle by the evidence the node holds
///   (`exclusions`, [`ExclusionBook::is_void`]) do not count: neither their
///   signatures on a certificate, whose level is computed from the weight of
///   its other signers (a certificate STRONG only with them is not), nor
///   their reports.
/// - **STRONG.** The chosen certificate is STRONG (`3 weight > 2 W`, P53
///   §9.2), and no certificate a peer serves against that roster is STRONG
///   for another root, void signers included: two STRONG roots, which takes
///   more than a third of the weight signing twice, agree on nothing. A
///   strict majority of the peers asked must serve a certificate of the
///   root; their number is [`AgreedHistory::peers_agreed`].
/// - **Reports** count from any peer: each is checked against the chosen
///   roster's key for its keyId, so a peer can withhold a report but not
///   forge one. A report counts when it is for the cycle, valid
///   ([`validate_cycle_report`]), SIGNED, from a key on the roster that is
///   not void, and its header's root is the STRONG root: its history is the
///   one behind the agreed root. The key counts with its slice of the
///   roster. A key counts once, however many copies of its report are held;
///   a key with two valid reports naming different histories (P53 §7.5
///   allows one per cycle) counts for neither, in whatever order they come.
/// - The threshold is P53 §9.2's, in integers: `3 weight > 2 W`, with `W`
///   the roster's.
/// - **What it trusts** (VR15): one peer cannot decide the history, but
///   many peers run by one party could. The operator's check of the result,
///   and the full check, remove that trust.
pub fn agreed_history(
    cycle: u32,
    served: &[Served],
    grants: &GrantBook,
    exclusions: &ExclusionBook,
    network_id: &B32,
) -> Option<AgreedHistory> {
    if served.len() < HISTORY_PEERS_MIN {
        return None;
    }
    let peers: Vec<Vec<Checked<'_>>> =
        served.iter().map(|s| checked(s, cycle, grants, exclusions, network_id)).collect();
    let best = majority_best(&peers, |c| c.verified.roster_root, |a, b| heavier(a.counted, a.cert, b.counted, b.cert))?;
    let (roster, w) = (best.roster, best.w);
    let (roster_root, root) = (best.verified.roster_root, best.verified.cycle_root);
    if level(best.counted, w) != Level::Strong {
        return None;
    }
    let against = |c: &&Checked<'_>| c.verified.roster_root == roster_root;
    if peers
        .iter()
        .flatten()
        .filter(against)
        .any(|c| c.verified.cycle_root != root && c.verified.level == Level::Strong)
    {
        return None;
    }
    let peers_agreed = peers.iter().filter(|p| p.iter().filter(against).any(|c| c.verified.cycle_root == root)).count();
    if 2 * peers_agreed <= served.len() {
        return None;
    }
    let history = reported_history(cycle, roster, w, &root, served, exclusions, network_id)?;
    Some(AgreedHistory {
        cycle_day: cycle,
        history,
        cycle_root: root,
        roster_root,
        peers_agreed,
        peers_asked: served.len(),
    })
}

/// The history of root `root` that keys holding more than two thirds of
/// `roster`'s `W` (`w`) reported, from the CycleReports any peer of `served`
/// serves (P53 §11.4, D130): a report counts when it is for the cycle,
/// SIGNED, valid ([`validate_cycle_report`]) for a key on `roster` that is
/// not void, and its header's root is `root`. A key counts once with its
/// slice, however many copies of its report are held; a key with two
/// reports naming different histories counts for neither. `None` when no
/// history has that much weight behind it. [`agreed_history`] calls it on
/// the roster a strict majority of peers serve; a joining node with a
/// checkpoint (D156, `crate::checkpoint`) on the roster the checkpoint's
/// chain endorses, whoever served it.
pub fn reported_history(
    cycle: u32,
    roster: &Roster,
    w: u64,
    root: &B32,
    served: &[Served],
    exclusions: &ExclusionBook,
    network_id: &B32,
) -> Option<History> {
    // Each key's history; `None` once two of its reports disagree.
    let mut by_key: BTreeMap<B32, Option<History>> = BTreeMap::new();
    for r in served.iter().flat_map(|s| &s.reports) {
        if r.cycle_day != cycle || r.body.status != CycleStatus::Signed || exclusions.is_void(cycle, &r.key_id) {
            continue;
        }
        let Some(i) = roster.index_of(&r.key_id) else { continue };
        if validate_cycle_report(r, &roster.entries[i].pubkey, network_id).is_err() {
            continue;
        }
        let (Some(h), Some(history)) = (&r.body.header, r.body.history) else { continue };
        if cycle_root(h, network_id) != *root {
            continue;
        }
        by_key.entry(r.key_id).and_modify(|held| *held = held.filter(|x| *x == history)).or_insert(Some(history));
    }
    let mut weight: BTreeMap<History, u128> = BTreeMap::new();
    for (key, history) in by_key {
        if let (Some(history), Some(i)) = (history, roster.index_of(&key)) {
            *weight.entry(history).or_default() += u128::from(roster.entries[i].weight);
        }
    }
    weight.into_iter().find(|(_, x)| 3 * x > 2 * u128::from(w)).map(|(h, _)| h)
}

/// The signers of the FINAL certificates of `cycle` that the peers asked
/// serve, counted only from certificates that verify against a roster a
/// strict majority of those peers back: each peer backs a roster once if a
/// FINAL certificate it serves verifies against a Roster object it serves
/// with that root, and a peer that serves nothing counts against, as
/// [`agreed_history`] and `exclusion::attributing_certificate` choose a
/// roster. Ascending keyIds, each once; empty with fewer than
/// [`HISTORY_PEERS_MIN`] peers asked.
///
/// For the lease of a node that was not live in the cycle (P53 §8.3;
/// conformance I14): one peer, or a minority of the peers asked, cannot
/// make an account look live there and so split this node's roster from
/// the network's (security re-review N1).
pub fn majority_signers(cycle: u32, served: &[Served], grants: &GrantBook, network_id: &B32) -> Vec<B32> {
    if served.len() < HISTORY_PEERS_MIN {
        return Vec::new();
    }
    let none = ExclusionBook::new();
    let peers: Vec<Vec<Checked<'_>>> = served.iter().map(|s| checked(s, cycle, grants, &none, network_id)).collect();
    let mut backers: BTreeMap<B32, usize> = BTreeMap::new();
    for p in &peers {
        let roots: std::collections::BTreeSet<B32> = p.iter().map(|c| c.verified.roster_root).collect();
        for r in roots {
            *backers.entry(r).or_default() += 1;
        }
    }
    let mut out = std::collections::BTreeSet::new();
    for c in peers.iter().flatten().filter(|c| 2 * backers[&c.verified.roster_root] > served.len()) {
        out.extend(c.verified.signers.iter().copied());
    }
    out.into_iter().collect()
}
