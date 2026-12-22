//! Faults and exclusion as P53 §13.1 now reads: a
//! double vote is the fault of the account that the named cycle's roster
//! lists for its key (for a node not live then, the roster of the FINAL
//! certificate with the most signed weight that a strict majority of the
//! peers asked serve), so a pooled key commits none and a grant published
//! later moves nothing; faults taken in order of proof cycle, named cycle
//! and keyId; a fault naming a cycle before the end of an earlier
//! exclusion, plus a margin of 7 cycles, joins the first such incident, any
//! other opens one at its proof cycle; every fault in an incident voids its
//! votes; each incident is kept until `e + length + 737`; a node that syncs
//! evidence before its first live cycle times each fault from the
//! certificates most of its peers served, and gives an incident a synced
//! fault opens the cycle before a whole exclusion run they show, runs
//! fewer than 7 cycles apart joined, the step nearest the run's length; a
//! run opens nothing by itself (D162).
//!
//! - S1-S8: one scenario per rule of the section.
//! - E1-E6: the verifier's round-2 probes (`excl.rs`), E3 qualified to what
//!   the margin guarantees, E4 with the network's timing.
//! - Views: live nodes proving a fault 1 to 7 cycles apart (a random
//!   search) and the three edges VR14 accepts; joiners timing faults from
//!   certificates, the verifier's round-4 probes J1 and J2, and the
//!   fallbacks.
//! - W1: the verifier's round-4 probe of "whose fault": a back-dated grant.
//! - F2 and S1: the verifier's round-5 probes: a forged roster one peer
//!   serves, and a run split by a cycle most peers lack.
//! - The verifier's round-6 pin of the attribution tie-break: the lower
//!   `rosterRoot`, then the lower encoding, whatever the order.
//! - A model of the section, written from its text and recomputed from
//!   scratch, against the book over thousands of random histories, with
//!   and without pruning.

mod common;

use common::{bls, grant, header, vote_sig, wallet, Rng};
use keys::bls::SecretKey;
use keys::digests::SourceClass;
use keys::{keccak256, Address, B32};
use protocol::cap::GroupSet;
use protocol::ce::Ce;
use protocol::exclusion::{
    attributing_certificate, fault_accounts, fault_accounts_by_certificate, named_key, verify_evidence_with_grants,
    CertificateTimeline, EvidenceError, EvidencePool, ExclusionBook, Incident, Recorded, EXCLUSION_LADDER,
    JOIN_MARGIN_CYCLES, REPEAT_WINDOW_CYCLES, RUN_GAP_CYCLES,
};
use protocol::grants::{resolve_cycle, validate_grant, GrantBook, Resolved};
use protocol::lease::LeaseBook;
use protocol::messages::{flags, Certificate, Evidence, Roster, Vote};
use protocol::roster::{build_roster, RosterInputs};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

const A: B32 = [0xa; 32];
const B: B32 = [0xb; 32];

fn key(i: u8) -> B32 {
    [i; 32]
}

/// The cycles of `[from, to)` in which `A` is excluded.
fn excluded(b: &ExclusionBook, from: u32, to: u32) -> Vec<u32> {
    (from..to).filter(|&n| b.is_excluded(&A, n)).collect()
}

/// `A`'s incidents as `(p, e, length, step)`.
fn steps(b: &ExclusionBook) -> Vec<(u32, u32, u32, u8)> {
    b.incidents(&A).iter().map(|i| (i.proven, i.starts, i.length, i.step)).collect()
}

/// `A`'s excluded cycles from `from` on, as merged half-open intervals.
fn intervals(b: &ExclusionBook, from: u32) -> Vec<(u32, u32)> {
    let mut v: Vec<(u32, u32)> =
        b.incidents(&A).iter().map(|i| (i.starts.max(from), i.ends())).filter(|(s, e)| s < e).collect();
    v.sort();
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (s, e) in v {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// How a held fault of `A` stands: the index of its incident, and whether it
/// opened it.
fn standing(b: &ExclusionBook, c: u32, k: &B32) -> Option<(usize, bool)> {
    let incs = b.incidents(&A);
    match b.fault(&A, c, k)? {
        Recorded::Opened(i) => Some((incs.iter().position(|x| *x == i)?, true)),
        Recorded::Joined(i) => Some((incs.iter().position(|x| *x == i)?, false)),
        _ => None,
    }
}

/// All orders of `n` items (Heap's algorithm).
fn permutations(n: usize, mut f: impl FnMut(&[usize])) {
    let mut idx: Vec<usize> = (0..n).collect();
    let mut c = vec![0usize; n];
    f(&idx);
    let mut i = 0;
    while i < n {
        if c[i] < i {
            if i % 2 == 0 {
                idx.swap(0, i);
            } else {
                idx.swap(c[i], i);
            }
            f(&idx);
            c[i] += 1;
            i = 0;
        } else {
            c[i] = 0;
            i += 1;
        }
    }
}

// ------------------------------------------------------------- the model ----

/// One incident of the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MInc {
    p: u32,
    first: u32,
    len: u32,
    step: u8,
}

impl MInc {
    /// "the end of one of the account's earlier exclusions": `e + length`.
    fn end(&self) -> u32 {
        self.p + 1 + self.len
    }

    /// "plus a margin of 7 cycles".
    fn bar(&self) -> u32 {
        self.end() + 7
    }
}

/// What the model says one held fault is: the index of its incident, and
/// whether it opened it.
type MClass = (usize, bool);

/// What a joiner's certificates say of `A`, for the model: the cycles it
/// asked for, those no peer served, and those whose certificate lists `A`.
/// Every peer serves the same certificates.
#[derive(Clone, Debug, Default)]
struct MCerts {
    asked: Range<u32>,
    missing: BTreeSet<u32>,
    listed: BTreeSet<u32>,
}

impl MCerts {
    /// Whether a cycle's certificates could be had: asked for and served.
    fn had(&self, n: u32) -> bool {
        self.asked.contains(&n) && !self.missing.contains(&n)
    }

    /// "Per fault. e is the first cycle after the named one whose
    /// certificate lists the account, and p = e - 1." "Not listed. If
    /// certificates up to the node's first live cycle exist and none lists
    /// the account, ... p is the node's first live cycle." "No
    /// certificates. Only if certificates cannot be had does p = the named
    /// cycle."
    fn proof(&self, c: u32, first_live: u32) -> u32 {
        for n in c + 1..first_live {
            if !self.had(n) {
                return c;
            }
            if self.listed.contains(&n) {
                return n - 1;
            }
        }
        first_live
    }

    /// "Each whole run of cycles in which certificates list the account is
    /// an incident that opened the cycle before the run. Its length, read to
    /// the nearest of 30, 365 and 1,461, gives its ladder step. ... Runs
    /// separated by fewer than 7 cycles of missing certificates are one
    /// run": every run of listed cycles, any gap of 1 to 6 unlisted cycles
    /// inside it, with a certificate that was had, and lists nothing, on
    /// each side, before the first live cycle; as the incident's `p` (the
    /// cycle before the run) to the step whose length is nearest the run's.
    /// Also returns how many runs joined across a gap.
    fn runs_joined(&self, first_live: u32) -> (BTreeMap<u32, u8>, usize) {
        let mut out = BTreeMap::new();
        let mut joined = 0;
        let mut n = self.asked.start;
        while n < first_live.min(self.asked.end) {
            if !self.listed.contains(&n) {
                n += 1;
                continue;
            }
            let s = n;
            let mut gaps = 0;
            loop {
                while self.listed.contains(&n) {
                    n += 1;
                }
                // Fewer than 7 unlisted cycles before the next listed one.
                match (n + 1..n + 7).find(|m| self.listed.contains(m)) {
                    Some(m) if m < first_live => {
                        gaps += 1;
                        n = m;
                    }
                    _ => break,
                }
            }
            if s > 0 && self.had(s - 1) && self.had(n) && n < first_live {
                joined += usize::from(gaps > 0);
                let len = n - s;
                out.insert(
                    s - 1,
                    if len <= 197 {
                        1
                    } else if len <= 913 {
                        2
                    } else {
                        3
                    },
                );
            }
        }
        (out, joined)
    }

    fn runs(&self, first_live: u32) -> BTreeMap<u32, u8> {
        self.runs_joined(first_live).0
    }

    /// The certificates as three peers serve them.
    fn timeline(&self) -> CertificateTimeline {
        let peer: BTreeMap<u32, Vec<B32>> = self
            .asked
            .clone()
            .filter(|n| !self.missing.contains(n))
            .map(|n| (n, if self.listed.contains(&n) { vec![A] } else { vec![] }))
            .collect();
        CertificateTimeline::new(self.asked.clone(), &[peer.clone(), peer.clone(), peer])
    }

    /// What the same certificates say of an account they never list.
    fn unlisted(&self) -> MCerts {
        MCerts { listed: BTreeSet::new(), ..self.clone() }
    }
}

/// "A fault is timed by its proof" and "Joining nodes": the cycle the
/// evidence reached the node; before its first live cycle, from the
/// certificates, or the named cycle if the node has none.
fn model_proof(c: u32, a: u32, first_live: u32, certs: Option<&MCerts>) -> u32 {
    if a >= first_live {
        return a;
    }
    match certs {
        Some(t) => t.proof(c, first_live),
        None => c,
    }
}

/// Take one fault, proven at `p` and naming `c`, against the incidents held
/// from index `from` on (the earlier ones are pruned): "a fault naming a
/// cycle before the end of one of the account's earlier exclusions, plus a
/// margin of 7 cycles, belongs to the first such incident"; "any other
/// fault opens a new incident at its proof cycle p": 30 cycles, 365 if one
/// earlier incident opened within the 730 cycles before this one, 1,461 if
/// two or more did, unless a whole run shown from `p + 1` gives the step.
fn model_take(incs: &mut Vec<MInc>, from: usize, p: u32, c: u32, shown: Option<u8>) -> MClass {
    if let Some(j) = (from..incs.len()).find(|&j| c < incs[j].bar()) {
        return (j, false);
    }
    let step = shown.unwrap_or_else(|| match incs[from..].iter().filter(|i| p - i.p <= 730).count() {
        0 => 1,
        1 => 2,
        _ => 3,
    });
    let len = [30, 365, 1_461][step as usize - 1];
    incs.push(MInc { p, first: c, len, step });
    (incs.len() - 1, true)
}

/// P53 §13.1 from its text, for one account and a node that never prunes:
/// `faults` are `(keyId, named cycle, arrival)`, in any order and with
/// repeats; `certs` are the certificates a joiner fetched, if any.
fn model(
    faults: &[(B32, u32, u32)],
    first_live: u32,
    certs: Option<&MCerts>,
) -> (Vec<MInc>, BTreeMap<(u32, B32), MClass>) {
    // "Evidence first (D162). ... A joining node applies the rules above
    // only to an account whose double vote it holds": with no fault held,
    // the runs open nothing.
    let (incs, class) = model_all(faults, first_live, certs);
    if class.is_empty() {
        return (Vec::new(), class);
    }
    (incs, class)
}

/// [`model`] before D162's gate: the incidents of the faults and of every
/// whole run, whether or not a fault is held.
fn model_all(
    faults: &[(B32, u32, u32)],
    first_live: u32,
    certs: Option<&MCerts>,
) -> (Vec<MInc>, BTreeMap<(u32, B32), MClass>) {
    // "a fault naming a cycle after the current one, or more than 730
    // cycles before its proof, is ignored". The same fault seen twice is
    // proven at the earlier.
    let mut proof: BTreeMap<(u32, B32), u32> = BTreeMap::new();
    for &(k, c, a) in faults {
        if c > a {
            continue;
        }
        let p = model_proof(c, a, first_live, certs);
        if p - c > 730 {
            continue;
        }
        let e = proof.entry((c, k)).or_insert(p);
        *e = (*e).min(p);
    }
    // "In order of proof cycle, then named cycle, then keyId." A whole run
    // is an incident at the cycle before it, taken after that cycle's
    // faults, as a fault naming its own cycle.
    let runs = certs.map_or_else(BTreeMap::new, |t| t.runs(first_live));
    let mut order: Vec<(u32, u32, u8, B32)> = proof.iter().map(|(&(c, k), &p)| (p, c, 0, k)).collect();
    order.extend(runs.keys().map(|&p| (p, p, 1, [0; 32])));
    order.sort();
    let mut incs: Vec<MInc> = Vec::new();
    let mut class = BTreeMap::new();
    for (p, c, run, k) in order {
        let m = model_take(&mut incs, 0, p, c, runs.get(&p).copied());
        if run == 0 {
            class.insert((c, k), m);
        }
    }
    (incs, class)
}

/// The same text for a node that records `faults` in time order and prunes
/// at every live cycle a fault arrives in: "Nodes keep each incident's
/// evidence until cycle e + length + 737", so at each such cycle `n` it
/// drops every incident with `e + length + 737 <= n`, and with it the
/// faults that belong to it (those naming a cycle before its end plus the
/// margin), and then takes the faults arriving in `n` in order. Returns the
/// incidents kept and every fault held, indexed among them.
fn model_pruned(
    faults: &[(B32, u32, u32)],
    first_live: u32,
    certs: Option<&MCerts>,
) -> (Vec<MInc>, BTreeMap<(u32, B32), MClass>) {
    let rebuilt: Vec<(B32, u32, u32)> = faults.iter().copied().filter(|f| f.2 < first_live).collect();
    let (mut incs, mut class) = model_all(&rebuilt, first_live, certs);
    // D162: the runs count once a fault of the account is held, rebuilt or
    // live, and from then on.
    let mut held = !class.is_empty();
    let mut arrivals: Vec<u32> = faults.iter().map(|f| f.2).filter(|&a| a >= first_live).collect();
    arrivals.sort();
    arrivals.dedup();
    let mut base = 0;
    for n in arrivals {
        let cut = incs[base..].iter().take_while(|i| i.bar() + 730 <= n).count();
        if cut > 0 {
            let bar = incs[base + cut - 1].bar();
            class.retain(|(c, _), _| *c >= bar);
            base += cut;
        }
        let mut new: Vec<(u32, B32)> = faults
            .iter()
            .filter(|f| f.2 == n && f.1 <= n && n - f.1 <= 730)
            .map(|f| (f.1, f.0))
            .filter(|f| !class.contains_key(f))
            .collect();
        new.sort();
        new.dedup();
        for (c, k) in new {
            let m = model_take(&mut incs, base, n, c, None);
            class.insert((c, k), m);
            held = true;
        }
    }
    if !held {
        return (Vec::new(), BTreeMap::new());
    }
    let class = class.into_iter().map(|(f, (j, o))| (f, (j - base, o))).collect();
    (incs[base..].to_vec(), class)
}

fn as_model(i: &Incident) -> MInc {
    MInc { p: i.proven, first: i.first_named, len: i.length, step: i.step }
}

/// The model's class of a fault, as the book reports it.
fn model_recorded(incs: &[MInc], (j, opened): MClass) -> (MInc, bool) {
    (incs[j], opened)
}

fn book_recorded(r: Recorded) -> Option<(MInc, bool)> {
    match r {
        Recorded::Opened(i) => Some((as_model(&i), true)),
        Recorded::Joined(i) => Some((as_model(&i), false)),
        _ => None,
    }
}

/// The model's excluded cycles.
fn model_excludes(incs: &[MInc], n: u32) -> bool {
    incs.iter().any(|i| i.p < n && n < i.end())
}

/// A random history for one account: for a third of them a joining node,
/// with the certificates it fetched three times in four (sometimes from a
/// later cycle on, sometimes not up to its first live cycle, sometimes with
/// cycles no peer served; runs of 30 or 365 cycles, or a few cycles off,
/// and of 1,461), and rebuilt evidence, some of it naming cycles just
/// before a listed run; then a live timeline. Named cycles range from the
/// future (ignored) to more than 730 cycles back (ignored), and faults
/// recur with other arrivals.
fn history(rng: &mut Rng) -> (u32, Option<MCerts>, Vec<(B32, u32, u32)>) {
    let first_live = if rng.below(3) == 0 { 200 + rng.below(600) as u32 } else { 0 };
    let mut faults: Vec<(B32, u32, u32)> = Vec::new();
    let certs = if first_live > 0 && rng.below(4) != 0 {
        let lo = if rng.below(3) == 0 { rng.below(u64::from(first_live)) as u32 } else { 0 };
        let hi = if rng.below(5) == 0 { first_live - rng.below(4) as u32 } else { first_live }.max(lo + 1);
        let mut missing = BTreeSet::new();
        if rng.below(4) == 0 {
            for _ in 0..1 + rng.below(3) {
                missing.insert(lo + rng.below(u64::from(hi - lo)) as u32);
            }
        }
        let mut listed = BTreeSet::new();
        for _ in 0..rng.below(4) {
            let s = 1 + rng.below(u64::from(first_live)) as u32;
            let len = match rng.below(5) {
                0 => 30,
                1 => 365,
                2 => 25 + rng.below(12) as u32,
                3 => 360 + rng.below(12) as u32,
                _ => 1_461,
            };
            listed.extend((s..s + len).filter(|n| (lo..hi).contains(n) && !missing.contains(n)));
            // A third of the runs have a hole of 1 to 8 cycles most peers
            // lack, so it is not listed; half its cycles no peer served.
            if rng.below(3) == 0 {
                let h = s + 1 + rng.below(u64::from(len - 2)) as u32;
                for c in h..h + 1 + rng.below(8) as u32 {
                    listed.remove(&c);
                    if rng.below(2) == 0 && (lo..hi).contains(&c) {
                        missing.insert(c);
                    }
                }
            }
        }
        Some(MCerts { asked: lo..hi, missing, listed })
    } else {
        None
    };
    if first_live > 0 {
        for _ in 0..rng.below(10) {
            let a = rng.below(u64::from(first_live)) as u32;
            let c = a.saturating_sub(rng.below(900) as u32);
            faults.push((key(1 + rng.below(3) as u8), c, a));
        }
        if let Some(t) = &certs {
            let listed: Vec<u32> = t.listed.iter().copied().collect();
            for _ in 0..rng.below(4) {
                if listed.is_empty() {
                    break;
                }
                let x = listed[rng.below(listed.len() as u64) as usize];
                let c = x.saturating_sub(rng.below(40) as u32);
                let a = c + rng.below(u64::from(first_live - c)) as u32;
                faults.push((key(1 + rng.below(3) as u8), c, a));
            }
        }
    }
    let mut now = first_live;
    for _ in 0..(5 + rng.below(40)) {
        now += match rng.below(3) {
            0 => rng.below(5),
            1 => rng.below(60),
            _ => rng.below(700),
        } as u32;
        for _ in 0..1 + rng.below(3) {
            let back = match rng.below(5) {
                0 => rng.below(3),
                1 => rng.below(40),
                2 => rng.below(400),
                3 => rng.below(800),
                _ => rng.below(1_600),
            } as u32;
            let c = (now + 1).saturating_sub(back);
            faults.push((key(1 + rng.below(3) as u8), c, now));
            if rng.below(8) == 0 && !faults.is_empty() {
                // A copy of an earlier fault, relayed again.
                let (k, c, _) = faults[rng.below(faults.len() as u64) as usize];
                faults.push((k, c, now));
            }
        }
    }
    (first_live, certs, faults)
}

/// The book a node with this history keeps: a joiner reads its
/// certificates, if it has any.
fn book_for(first_live: u32, certs: Option<&MCerts>) -> ExclusionBook {
    match certs {
        Some(t) => ExclusionBook::joining(first_live, t.timeline()),
        None => ExclusionBook::with_first_live_cycle(first_live),
    }
}

/// The book against the model over thousands of random histories. Recorded
/// in a random order, the book equals the model of a node that never
/// prunes. Recorded in time order with a prune every live cycle, it equals
/// the model of a node that prunes at `e + length + 737`, and from 730
/// cycles back on it excludes exactly as the book that never prunes: a
/// prune changes no result. A second account with the same keys, which no
/// certificate lists, is independent.
#[test]
fn the_book_follows_a_model_of_the_section() {
    assert_eq!((JOIN_MARGIN_CYCLES, REPEAT_WINDOW_CYCLES, RUN_GAP_CYCLES), (7, 730, 7));
    let (mut histories, mut incidents, mut pruned_incidents, mut faults_seen) = (0, 0usize, 0usize, 0usize);
    let (mut timed, mut runs, mut aimed, mut in_margin, mut joined) = (0usize, 0usize, 0usize, 0usize, 0usize);
    for seed in 0..3_000u64 {
        let mut rng = Rng(seed);
        let (first_live, certs, mut faults) = history(&mut rng);
        let certs = certs.as_ref();
        // A third of the histories add a fault aimed at the 7 cycles after
        // P53's earlier retention (e + length + 730): naming a cycle inside
        // an incident's margin, proven in the 7 cycles after that.
        let unaimed = model(&faults, first_live, certs).0;
        let late: Vec<&MInc> = unaimed.iter().filter(|i| i.end() + 730 >= first_live).collect();
        if !late.is_empty() && rng.below(3) == 0 {
            let i = late[rng.below(late.len() as u64) as usize];
            let da = rng.below(7) as u32;
            let dc = da + rng.below(u64::from(7 - da)) as u32;
            faults.push((key(4), i.end() + dc, i.end() + 730 + da));
            aimed += 1;
        }
        let (incs, class) = model(&faults, first_live, certs);
        let certs_b = certs.map(MCerts::unlisted);
        let (incs_b, class_b) = model(&faults[..faults.len() / 2], first_live, certs_b.as_ref());
        histories += 1;
        incidents += incs.len();
        faults_seen += class.len();
        timed += usize::from(certs.is_some());
        runs += certs.map_or(0, |t| t.runs(first_live).len());
        joined += certs.map_or(0, |t| t.runs_joined(first_live).1);

        // Any order of recording, A with every fault, B with the first half.
        let mut shuffled: Vec<(B32, B32, u32, u32)> = faults.iter().map(|&(k, c, a)| (A, k, c, a)).collect();
        shuffled.extend(faults[..faults.len() / 2].iter().map(|&(k, c, a)| (B, k, c, a)));
        rng.shuffle(&mut shuffled);
        let mut book = book_for(first_live, certs);
        for &(cid, k, c, a) in &shuffled {
            book.record(cid, k, c, a);
        }
        let got: Vec<MInc> = book.incidents(&A).iter().map(as_model).collect();
        assert_eq!(got, incs, "seed {}", seed);
        for (&(c, k), &mc) in &class {
            assert_eq!(book.fault(&A, c, &k).and_then(book_recorded), Some(model_recorded(&incs, mc)), "seed {}", seed);
            assert!(book.is_void(c, &k), "seed {}: every fault in an incident voids its votes", seed);
        }
        // Ignored faults are not held and void nothing.
        for &(k, c, _) in &faults {
            if !class.contains_key(&(c, k)) {
                assert_eq!(book.fault(&A, c, &k), None, "seed {}", seed);
            }
        }
        let got_b: Vec<MInc> = book.incidents(&B).iter().map(as_model).collect();
        assert_eq!(got_b, incs_b, "seed {}: B", seed);
        for &(c, k) in class_b.keys() {
            assert!(book.fault(&B, c, &k).is_some());
        }
        for n in 0..incs.last().map_or(0, |i| i.end() + 2) {
            assert_eq!(book.is_excluded(&A, n), model_excludes(&incs, n), "seed {} cycle {}", seed, n);
        }

        // Time order, pruning at every live cycle.
        let mut timeline = faults.clone();
        timeline.sort_by_key(|f| f.2);
        let (kept, class_p) = model_pruned(&timeline, first_live, certs);
        let mut p = book_for(first_live, certs);
        let mut last = 0;
        for &(k, c, a) in &timeline {
            if a >= first_live && a > last {
                p.prune(a);
                last = a;
            }
            p.record(A, k, c, a);
        }
        pruned_incidents += incs.iter().filter(|i| i.bar() + REPEAT_WINDOW_CYCLES <= last).count();
        let got: Vec<MInc> = p.incidents(&A).iter().map(as_model).collect();
        assert_eq!(got, kept, "seed {} pruned at {}", seed, last);
        for (&(c, k), &mc) in &class_p {
            assert_eq!(p.fault(&A, c, &k).and_then(book_recorded), Some(model_recorded(&kept, mc)), "seed {}", seed);
            assert!(p.is_void(c, &k));
        }
        for &(k, c, _) in &faults {
            if !class_p.contains_key(&(c, k)) {
                assert_eq!(p.fault(&A, c, &k), None, "seed {}", seed);
                assert!(!p.is_void(c, &k));
            }
        }
        // A prune changes no result: from 730 cycles back on, the pruning
        // node excludes exactly as the one that never prunes.
        let h = last.saturating_sub(REPEAT_WINDOW_CYCLES);
        for n in h..last + 1_500 {
            assert_eq!(p.is_excluded(&A, n), model_excludes(&kept, n), "seed {} cycle {}", seed, n);
            assert_eq!(p.is_excluded(&A, n), book.is_excluded(&A, n), "seed {} cycle {}: pruning", seed, n);
        }
        // E7: a key that double-signs the current cycle is excluded in it or
        // from the next one, unless the cycle is inside an exclusion's
        // margin, where the fault joins that incident and voids its votes.
        let now = last + rng.below(40) as u32;
        let mut x = p.clone();
        x.prune(now);
        let margin = x.incidents(&A).iter().any(|i| i.ends() <= now && now < i.joins_before());
        let r = x.record(A, key(9), now, now);
        assert!(r.belongs() && x.is_void(now, &key(9)));
        if margin {
            in_margin += 1;
            assert!(matches!(r, Recorded::Joined(_)), "seed {}", seed);
            assert!(!x.is_excluded(&A, now) && !x.is_excluded(&A, now + 1), "seed {}", seed);
        } else {
            assert!(x.is_excluded(&A, now) || x.is_excluded(&A, now + 1), "seed {}", seed);
        }
    }
    eprintln!(
        "model: {} histories, {} incidents, {} pruned, {} faults, {} timed by certificates, {} whole runs ({} joined across a gap), {} aimed at the old retention, {} E7 in a margin",
        histories, incidents, pruned_incidents, faults_seen, timed, runs, joined, aimed, in_margin
    );
    // The histories exclude, prune, ignore and use certificate timing and
    // runs, some joined across gaps: the comparison is not vacuous.
    assert_eq!(histories, 3_000);
    assert!(
        incidents > 4_000
            && pruned_incidents > 500
            && faults_seen > 50_000
            && timed > 300
            && runs > 100
            && joined > 20
            && in_margin > 0
            && aimed > 100,
        "{} {} {} {} {} {} {} {}",
        incidents,
        pruned_incidents,
        faults_seen,
        timed,
        runs,
        joined,
        in_margin,
        aimed
    );
}

// ----------------------------------------------------- S1-S8: the rules ----

/// Certificates for `asked`, as three peers serve them: `A` listed in
/// `run`, a certificate for every cycle.
fn timeline(asked: Range<u32>, run: Range<u32>) -> CertificateTimeline {
    let peer: BTreeMap<u32, Vec<B32>> =
        asked.clone().map(|n| (n, if run.contains(&n) { vec![A] } else { vec![] })).collect();
    CertificateTimeline::new(asked, &[peer.clone(), peer.clone(), peer])
}

/// What `peers` peers serve for `[from, to)`: the accounts `live` excluded.
fn served_by(peers: usize, live: &ExclusionBook, from: u32, to: u32) -> Vec<BTreeMap<u32, Vec<B32>>> {
    (0..peers).map(|_| (from..to).map(|n| (n, live.excluded_at(n))).collect()).collect()
}

/// S1. "A fault naming a cycle after the current one, or more than 730
/// cycles before its proof, is ignored." Exactly 730 counts; an ignored
/// fault voids nothing and does not hold back a valid copy.
#[test]
fn s1_ignored_faults() {
    let mut b = ExclusionBook::new();
    assert_eq!(b.record(A, key(1), 101, 100), Recorded::AfterCurrent);
    assert_eq!(b.record(A, key(1), 100, 831), Recorded::TooOld);
    assert!(b.incidents(&A).is_empty() && !b.is_void(100, &key(1)) && !b.is_void(101, &key(1)));
    assert!(matches!(b.record(A, key(1), 101, 831), Recorded::Opened(i) if i.proven == 831));
    let mut b = ExclusionBook::new();
    assert_eq!(b.record(A, key(2), 50, 49), Recorded::AfterCurrent);
    assert!(matches!(b.record(A, key(2), 50, 50), Recorded::Opened(i) if i.proven == 50));
    // Before the first live cycle, without certificates, the proof is the
    // named cycle, so nothing is too old.
    let mut j = ExclusionBook::with_first_live_cycle(5_000);
    assert!(matches!(j.record(A, key(1), 10, 4_000), Recorded::Opened(i) if i.proven == 10 && i.starts == 11));
    // With certificates listing it in 900-929, a fault naming an earlier
    // cycle takes p = 899: one naming 168 is 731 cycles before it, too old.
    let mut j = ExclusionBook::joining(5_000, timeline(0..5_000, 900..930));
    assert_eq!(j.record(A, key(1), 168, 4_000), Recorded::TooOld);
    assert!(matches!(j.record(A, key(1), 169, 4_000), Recorded::Opened(i) if i.proven == 899 && i.starts == 900));
    // Listed nowhere after the cycle it names: p is the first live cycle.
    assert_eq!(j.record(A, key(2), 4_269, 4_500), Recorded::TooOld);
    assert!(matches!(j.record(A, key(2), 4_270, 4_500), Recorded::Opened(i) if i.proven == 5_000));
}

/// S2. "In order of proof cycle, then named cycle, then keyId": every order
/// of receipt gives one book. At 200 the fault naming 11 falls before the
/// end plus margin of the incident opened at 10 and joins it; the lowest of
/// the rest opens the new incident and the others join it.
#[test]
fn s2_order_within_one_cycle() {
    let ev: Vec<(B32, u32)> = vec![(key(3), 11), (key(2), 190), (key(1), 150), (key(3), 199), (key(2), 150)];
    let mut reference: Option<ExclusionBook> = None;
    let mut count = 0;
    permutations(ev.len(), |order| {
        let mut b = ExclusionBook::new();
        b.record(A, key(1), 10, 10);
        for &j in order {
            b.record(A, ev[j].0, ev[j].1, 200);
        }
        match &reference {
            None => reference = Some(b),
            Some(r) => assert_eq!(&b, r, "order {:?}", order),
        }
        count += 1;
    });
    assert_eq!(count, 120);
    let r = reference.unwrap();
    let inc = r.incidents(&A).to_vec();
    assert_eq!(inc.len(), 2);
    assert_eq!((inc[1].starts, inc[1].step, inc[1].length, inc[1].first_named), (201, 2, 365, 150));
    assert_eq!(r.fault(&A, 11, &key(3)), Some(Recorded::Joined(inc[0])));
    assert_eq!(r.fault(&A, 150, &key(1)), Some(Recorded::Opened(inc[1])));
    for (k, c) in [(key(2), 150), (key(2), 190), (key(3), 199)] {
        assert_eq!(r.fault(&A, c, &k), Some(Recorded::Joined(inc[1])));
    }
    assert!(ev.iter().all(|(k, c)| r.is_void(*c, k)));
}

/// S2, over several cycles and two accounts: all 40,320 orders of
/// recording eight faults give one book.
#[test]
fn s2_every_order_gives_the_same_book() {
    // (account, key, named cycle, arrival).
    let ev: Vec<(B32, B32, u32, u32)> = vec![
        (A, key(1), 100, 101),
        (A, key(2), 100, 103),
        (A, key(1), 102, 102),
        (A, key(2), 110, 110),
        (A, key(1), 600, 600),
        (A, key(2), 40, 305),
        (B, key(1), 5, 9),
        (B, key(2), 7, 8),
    ];
    let mut reference: Option<ExclusionBook> = None;
    let mut count = 0;
    permutations(ev.len(), |order| {
        let mut b = ExclusionBook::new();
        for &j in order {
            let (cid, k, c, a) = ev[j];
            b.record(cid, k, c, a);
        }
        match &reference {
            None => reference = Some(b),
            Some(r) => assert_eq!(&b, r, "order {:?}", order),
        }
        count += 1;
    });
    assert_eq!(count, 40_320);
    let r = reference.unwrap();
    // A: 100 proven at 101 opens (102-131); 102, 100 (key 2), 110 and 40
    // (proven at 305) name cycles before 132 and join it; 600 opens the
    // second step (601-965).
    let st: Vec<(u32, u32, u8)> = r.incidents(&A).iter().map(|i| (i.starts, i.length, i.step)).collect();
    assert_eq!(st, vec![(102, 30, 1), (601, 365, 2)]);
    for (c, k) in [(100, key(1)), (100, key(2)), (102, key(1)), (110, key(2)), (40, key(2)), (600, key(1))] {
        assert!(r.is_void(c, &k));
    }
    assert!(matches!(r.fault(&A, 40, &key(2)), Some(Recorded::Joined(i)) if i.proven == 101));
    // B: 7 was proven at 8, before 5 (at 9), which joins its incident.
    let st: Vec<(u32, u32, u8)> = r.incidents(&B).iter().map(|i| (i.starts, i.length, i.step)).collect();
    assert_eq!(st, vec![(9, 30, 1)]);
    assert!(matches!(r.fault(&B, 5, &key(1)), Some(Recorded::Joined(_))));
}

/// S3. "A fault naming a cycle before the end of one of the account's
/// earlier exclusions, plus a margin of 7 cycles, belongs to the first such
/// incident", whatever its proof cycle and key.
#[test]
fn s3_joins_the_first_incident_whose_end_plus_margin_is_after_the_named_cycle() {
    let mut b = ExclusionBook::new();
    b.record(A, key(1), 100, 100); // I1: 101-130, ends 131, margin to 137
    b.record(A, key(1), 300, 300); // I2: 301-665, ends 666, margin to 672
    let i = b.incidents(&A).to_vec();
    assert_eq!(steps(&b), vec![(100, 101, 30, 1), (300, 301, 365, 2)]);
    assert_eq!((i[0].joins_before(), i[1].joins_before()), (138, 673));
    let cases = [(130, 0), (0, 0), (131, 0), (137, 0), (138, 1), (299, 1), (650, 1), (665, 1), (666, 1), (672, 1)];
    for (c, want) in cases {
        assert_eq!(b.record(A, key(2), c, 700), Recorded::Joined(i[want]), "{} at 700", c);
        assert!(b.is_void(c, &key(2)));
    }
    // At its end plus the margin, a new incident: the third within 730
    // cycles.
    let Recorded::Opened(i3) = b.record(A, key(3), 673, 700) else { panic!() };
    assert_eq!((i3.proven, i3.starts, i3.step, i3.length), (700, 701, 3, 1_461));
    assert_eq!(b.incidents(&A).len(), 3);
}

/// S4. "Any other fault opens a new incident at its proof cycle p, and the
/// exclusion takes effect at e = p + 1", not at the named cycle.
#[test]
fn s4_a_new_incident_opens_at_its_proof() {
    let mut b = ExclusionBook::new();
    let r = b.record(A, key(1), 100, 160);
    assert_eq!(r, Recorded::Opened(Incident { proven: 160, first_named: 100, starts: 161, length: 30, step: 1 }));
    assert_eq!(excluded(&b, 0, 1_000), (161..191).collect::<Vec<_>>());
}

/// S5. The ladder: 30 cycles; 365 if one earlier incident opened within the
/// 730 cycles before; 1,461 if two or more did. It counts proof cycles,
/// and incidents opened at 0, 700 and 1,400 are steps 1, 2 and 2.
#[test]
fn s5_the_ladder() {
    assert_eq!(EXCLUSION_LADDER, [30, 365, 1_461]);
    let open = |events: &[(u32, u32)]| {
        let mut b = ExclusionBook::new();
        for &(c, a) in events {
            b.record(A, key(1), c, a);
        }
        steps(&b).into_iter().map(|(_, _, len, step)| (step, len)).collect::<Vec<_>>()
    };
    assert_eq!(open(&[(100, 100), (200, 200), (600, 600)]), vec![(1, 30), (2, 365), (3, 1_461)]);
    assert_eq!(open(&[(0, 0), (700, 700), (1_400, 1_400)]), vec![(1, 30), (2, 365), (2, 365)]);
    assert_eq!(open(&[(100, 100), (830, 830)]), vec![(1, 30), (2, 365)]);
    assert_eq!(open(&[(100, 100), (831, 831)]), vec![(1, 30), (1, 30)]);
    // Named 100 cycles after the first incident's cycle, proven 800 after.
    assert_eq!(open(&[(100, 100), (200, 900)]), vec![(1, 30), (1, 30)]);
}

/// S6. "Every fault in it voids its votes", the faults proven during the
/// exclusion, inside the margin and those joining an earlier incident
/// included; a vote is void only for the key and the cycle its fault names.
#[test]
fn s6_every_fault_in_an_incident_voids_its_votes() {
    let mut b = ExclusionBook::new();
    b.record(A, key(1), 100, 101);
    b.record(A, key(2), 101, 102); // during the exclusion (102-131)
    b.record(A, key(3), 30, 131); // during it, named long before
    b.record(A, key(1), 131, 400); // after it, named before its end
    b.record(A, key(2), 138, 140); // inside the margin (132-138)
    assert_eq!(b.incidents(&A).len(), 1);
    for (c, k) in [(100, 1), (101, 2), (30, 3), (131, 1), (138, 2)] {
        assert!(b.is_void(c, &key(k)), "{} {}", c, k);
    }
    assert!(!b.is_void(101, &key(1)) && !b.is_void(100, &key(2)));
}

/// S8. "Nodes keep each incident's evidence until cycle e + length + 737:
/// 730 cycles after the margin that follows the exclusion." The incident
/// proven at 100 ends at 131 and its margin at 138, so it is kept through
/// 867 and dropped at 868, and until then every result matches a book that
/// never prunes. Evidence naming 131 to 137, inside its margin, can arrive
/// until 867, while it is kept, and joins it on both. Under P53's earlier
/// `e + length + 730` the incident went at 861, and such evidence arriving
/// from 861 to 867 opened a new incident on the pruning node only (the
/// round-3 report this closes). At 868 it goes with all its faults, those
/// inside its margin included; evidence naming 137 or earlier is then too
/// old for both, and evidence naming 138 or later has the same result
/// either way.
#[test]
fn s8_retention_keeps_an_incident_until_e_plus_length_plus_737() {
    let mut p = ExclusionBook::new();
    let mut never = ExclusionBook::new();
    for b in [&mut p, &mut never] {
        b.record(A, key(1), 100, 100);
        b.record(A, key(2), 120, 125);
        b.record(A, key(3), 135, 140); // inside the margin
    }
    let i = p.incidents(&A)[0];
    assert_eq!((i.ends(), i.joins_before(), i.kept_until()), (131, 138, 868));
    assert_eq!(i.kept_until(), i.starts + i.length + REPEAT_WINDOW_CYCLES + JOIN_MARGIN_CYCLES);
    p.prune(861);
    for b in [&mut p, &mut never] {
        assert!(matches!(b.record(A, key(4), 131, 861), Recorded::Joined(i) if i.proven == 100));
    }
    p.prune(867);
    assert_eq!(p.incidents(&A), never.incidents(&A));
    assert!(p.is_void(100, &key(1)) && p.is_void(120, &key(2)) && p.is_void(135, &key(3)));
    for b in [&mut p, &mut never] {
        assert!(matches!(b.record(A, key(5), 137, 867), Recorded::Joined(i) if i.proven == 100));
    }
    assert_eq!(excluded(&p, 0, 3_000), excluded(&never, 0, 3_000));
    // At 868 it goes, with its faults.
    p.prune(868);
    assert!(p.incidents(&A).is_empty());
    for (c, k) in [(100, 1), (120, 2), (131, 4), (135, 3), (137, 5)] {
        assert!(!p.is_void(c, &key(k)) && p.fault(&A, c, &key(k)).is_none(), "{}", c);
    }
    // From 868 on: 137 is too old for both; 138 opens the same incident.
    for b in [&mut p, &mut never] {
        assert_eq!(b.record(A, key(6), 137, 868), Recorded::TooOld);
        assert!(matches!(b.record(A, key(1), 138, 868), Recorded::Opened(i) if i.step == 1 && i.starts == 869));
    }
    assert_eq!(excluded(&p, 131, 3_000), excluded(&never, 131, 3_000));
    // Evidence recorded with an arrival before the last prune is refused.
    assert_eq!(p.record(A, key(6), 800, 850), Recorded::TooOld);
    // A node prunes nothing before its first live cycle.
    let mut j = ExclusionBook::with_first_live_cycle(5_000);
    j.record(A, key(1), 10, 4_000);
    j.prune(4_999);
    assert_eq!(j.incidents(&A).len(), 1);
    j.prune(5_000);
    assert!(j.incidents(&A).is_empty());
}

/// S8. A longer exclusion is kept longer: a third step (1,461 cycles) stays
/// until its e + length + 737, and the earlier steps go first.
#[test]
fn s8_retention_follows_each_exclusion() {
    let mut b = ExclusionBook::new();
    b.record(A, key(1), 100, 100);
    b.record(A, key(1), 200, 200);
    b.record(A, key(1), 600, 600);
    let ends: Vec<u32> = b.incidents(&A).iter().map(|i| i.ends()).collect();
    assert_eq!(ends, vec![131, 566, 2_062]);
    b.prune(565 + 737);
    assert_eq!(b.incidents(&A).len(), 2);
    b.prune(566 + 737);
    assert_eq!(b.incidents(&A).len(), 1);
    b.prune(2_061 + 737);
    assert_eq!(b.incidents(&A).len(), 1);
    assert!(b.is_void(600, &key(1)));
    b.prune(2_062 + 737);
    assert!(b.incidents(&A).is_empty() && !b.is_void(600, &key(1)));
}

/// S8: each incident's step and length are fixed when it
/// opens, and a prune removes evidence, never a kept incident's record. The
/// Lean model's `pruned_recompute_shortens`: a first incident opens at
/// cycle 0 (30 cycles, kept until 768) and a second at 700, which counts
/// the first: the second step, 365 cycles, to 1,066. At 768 the first and
/// its evidence go; the second keeps step 2 and its 365 cycles. Recomputed
/// from the evidence still held, it would be a first incident of 30 cycles,
/// over at 731, and the exclusion in force would end 298 cycles early.
#[test]
fn s8_a_prune_never_recomputes_a_kept_incident() {
    let mut b = ExclusionBook::new();
    assert!(matches!(b.record(A, key(1), 0, 0), Recorded::Opened(i) if (i.step, i.length) == (1, 30)));
    assert!(matches!(b.record(A, key(2), 699, 700), Recorded::Opened(i) if (i.step, i.length) == (2, 365)));
    assert_eq!(steps(&b), vec![(0, 1, 30, 1), (700, 701, 365, 2)]);
    assert_eq!(b.incidents(&A)[0].kept_until(), 768);
    let mut never = b.clone();
    b.prune(767);
    assert_eq!(b.incidents(&A), never.incidents(&A));
    b.prune(768);
    // The first incident and its evidence are gone; the second is as it
    // opened.
    assert_eq!(steps(&b), vec![(700, 701, 365, 2)]);
    assert!(b.fault(&A, 0, &key(1)).is_none() && !b.is_void(0, &key(1)));
    assert!(matches!(b.fault(&A, 699, &key(2)), Some(Recorded::Opened(i)) if (i.step, i.length) == (2, 365)));
    assert_eq!(excluded(&b, 768, 3_000), (768..1_066).collect::<Vec<_>>());
    assert_eq!(excluded(&b, 768, 3_000), excluded(&never, 768, 3_000));

    // Recomputed from the evidence left: a first incident, over at 731, so
    // the 298 cycles from 768 to 1,065 would be lost.
    let mut recomputed = ExclusionBook::new();
    recomputed.record(A, key(2), 699, 700);
    assert_eq!(steps(&recomputed), vec![(700, 701, 30, 1)]);
    assert!(excluded(&recomputed, 768, 3_000).is_empty());
    assert_eq!(excluded(&b, 768, 3_000).len(), 298);

    // Nothing recorded after the prune reopens the second incident: a fault
    // proven before 768 is refused, later ones join it or open a new
    // incident whose ladder counts it, as on the node that never prunes.
    assert_eq!(b.record(A, key(3), 650, 700), Recorded::TooOld);
    for x in [&mut b, &mut never] {
        assert!(matches!(x.record(A, key(3), 750, 800), Recorded::Joined(i) if i.proven == 700 && i.step == 2));
        assert!(matches!(x.record(A, key(4), 1_080, 1_100), Recorded::Opened(i) if (i.step, i.length) == (2, 365)));
    }
    assert_eq!(steps(&b)[0], (700, 701, 365, 2));
    assert_eq!(excluded(&b, 768, 3_000), excluded(&never, 768, 3_000));
}

/// The earliest proof counts: one fault recorded twice, first with the
/// later arrival, is proven at the earlier, as if only that copy had come;
/// recorded with a later arrival after, it does not move.
#[test]
fn one_fault_recorded_twice_keeps_its_earliest_proof() {
    let mut once = ExclusionBook::new();
    once.record(A, key(1), 100, 102);
    let mut twice = ExclusionBook::new();
    assert!(matches!(twice.record(A, key(1), 100, 105), Recorded::Opened(i) if i.proven == 105));
    assert!(matches!(twice.record(A, key(1), 100, 102), Recorded::Opened(i) if i.proven == 102));
    assert_eq!(twice, once);
    assert_eq!(twice.proof_cycle(&A, 100, &key(1)), Some(102));
    assert_eq!(excluded(&twice, 0, 500), (103..133).collect::<Vec<_>>());
    // E8: a replay with a later arrival never moves a fault.
    for a in [102, 150, 500, 831, 832, 2_000] {
        twice.record(A, key(1), 100, a);
    }
    assert_eq!(twice, once);
    // Moving a fault earlier can reorder incidents after it.
    let mut b = ExclusionBook::new();
    b.record(A, key(1), 300, 300);
    b.record(A, key(2), 290, 400);
    assert_eq!(steps(&b), vec![(300, 301, 30, 1)]);
    b.record(A, key(2), 290, 290);
    assert_eq!(steps(&b), vec![(290, 291, 30, 1)]);
    assert!(matches!(b.fault(&A, 300, &key(1)), Some(Recorded::Joined(i)) if i.proven == 290));
}

/// One account's 16 keys each double-sign every one of the 731 cycles
/// evidence may name, all proven in one cycle and recorded in the worst
/// order (each new fault comes first in the cycle): 11,696 records, one
/// incident, and fast (P53 §13.1; the verifier's `excost` probe).
#[test]
fn a_full_burst_in_one_cycle_records_fast() {
    let now = 5_000u32;
    let mut faults: Vec<(B32, u32)> = Vec::new();
    for k in 0..16u8 {
        for c in now - REPEAT_WINDOW_CYCLES..=now {
            faults.push((key(k + 1), c));
        }
    }
    faults.sort_by_key(|f| std::cmp::Reverse(f.1));
    assert_eq!(faults.len(), 16 * 731);
    let mut b = ExclusionBook::new();
    b.record(A, [0xee; 32], 100, 100);
    let t = std::time::Instant::now();
    for (k, c) in &faults {
        assert!(b.record(A, *k, *c, now).belongs());
    }
    let took = t.elapsed();
    assert!(took < std::time::Duration::from_secs(1), "{:?}", took);
    assert_eq!(steps(&b), vec![(100, 101, 30, 1), (now, now + 1, 30, 1)]);
    assert_eq!(b.incidents(&A)[1].first_named, now - REPEAT_WINDOW_CYCLES);
    assert!(matches!(b.fault(&A, now - REPEAT_WINDOW_CYCLES, &key(1)), Some(Recorded::Opened(_))));
    assert!(faults.iter().all(|(k, c)| b.is_void(*c, k)));
}

// ------------------------------------------- the round-1 and E probes ----

/// Round 1, probes A-C: back-dated evidence published during an exclusion
/// names a cycle before its end and joins it; no exclusion changes.
#[test]
fn backdated_evidence_changes_no_exclusion() {
    // A: a first offense (120 proven at 121, excluded 122-151); at 125 the
    // key signs two roots for 90.
    let mut b = ExclusionBook::new();
    b.record(A, key(1), 120, 121);
    let before = excluded(&b, 0, 3_000);
    assert!(matches!(b.record(A, key(2), 90, 125), Recorded::Joined(i) if i.proven == 121));
    assert_eq!(excluded(&b, 0, 3_000), before);
    assert!(b.is_void(90, &key(2)));
    // B: a second offense (365 cycles from 802); 435 published at 805.
    let mut b = ExclusionBook::new();
    b.record(A, key(1), 100, 100);
    b.record(A, key(1), 800, 801);
    let before = excluded(&b, 0, 3_000);
    assert!(matches!(b.record(A, key(2), 435, 805), Recorded::Joined(i) if i.proven == 801));
    assert_eq!(excluded(&b, 0, 3_000), before);
    // C: a third offense (1,461 cycles from 602); 140 and 0 at 610 join the
    // second and the first incident.
    let mut b = ExclusionBook::new();
    b.record(A, key(1), 100, 100);
    b.record(A, key(1), 200, 200);
    b.record(A, key(1), 600, 601);
    let before = excluded(&b, 0, 4_000);
    assert!(matches!(b.record(A, key(2), 140, 610), Recorded::Joined(i) if i.proven == 200));
    assert!(matches!(b.record(A, key(2), 0, 610), Recorded::Joined(i) if i.proven == 100));
    assert_eq!(excluded(&b, 0, 4_000), before);
}

/// E1: a thief's burst continues into the exclusion, and a relayer withholds
/// the double vote naming 110 until the exclusion (102-131) has ended. It
/// names a cycle before the end and joins: one incident, 30 cycles.
#[test]
fn e1_a_withheld_double_vote_from_the_exclusion_joins_it() {
    let mut b = ExclusionBook::new();
    b.record(A, key(1), 100, 101);
    assert!(matches!(b.record(A, key(1), 110, 132), Recorded::Joined(i) if i.proven == 101));
    assert_eq!(steps(&b), vec![(101, 102, 30, 1)]);
    assert!(excluded(&b, 132, 3_000).is_empty());
    assert!(b.is_void(110, &key(1)));
}

/// E2: one burst, signed before any evidence spread, released piece by
/// piece. The earlier rule opened three incidents and 1,856 excluded
/// cycles; now every piece names a cycle before the first exclusion's end.
/// A relayer releasing one piece of a 731-cycle burst every cycle for two
/// years gets no further.
#[test]
fn e2_a_burst_released_piece_by_piece_is_one_incident() {
    let mut staged = ExclusionBook::new();
    assert!(matches!(staged.record(A, key(1), 1_000, 1_000), Recorded::Opened(_)));
    assert!(matches!(staged.record(A, key(1), 990, 1_031), Recorded::Joined(_)));
    assert!(matches!(staged.record(A, key(1), 980, 1_397), Recorded::Joined(_)));
    assert_eq!(steps(&staged), vec![(1_000, 1_001, 30, 1)]);
    assert_eq!(excluded(&staged, 0, 5_000).len(), 30);
    let mut together = ExclusionBook::new();
    for c in [1_000, 990, 980] {
        together.record(A, key(1), c, 1_000);
    }
    assert_eq!(excluded(&together, 0, 5_000), excluded(&staged, 0, 5_000));
    // The greedy relayer: the thief signed every cycle of [t - 730, t] at t,
    // and the relayer releases the oldest piece still valid every cycle.
    let t = 2_000u32;
    let mut g = ExclusionBook::new();
    let mut pending: Vec<u32> = (t - 730..=t).collect();
    let mut released = 0;
    for now in t..=t + 730 {
        if let Some(pos) = pending.iter().position(|&c| now - c <= 730) {
            g.record(A, key(1), pending.remove(pos), now);
            released += 1;
        }
    }
    assert_eq!(released, 731);
    assert_eq!(g.incidents(&A).len(), 1);
    assert_eq!(excluded(&g, 0, 10_000).len(), 30);
}

/// E3, qualified to what the 7-cycle margin guarantees. Two live nodes
/// prove the same fault a cycle apart: x at 101 (excluded 102-131, ends
/// 132), y at 102 (103-132, ends 133). The round-3 finding, a fault naming
/// a cycle between their ends (132), joined on y and opened a year-long
/// incident on x; with the margin it joins on both, as does every fault
/// naming a cycle up to x's end plus 6, and the nodes differ only in 102 and
/// 132. The margin moves the edge without removing it: a fault naming 139,
/// x's end plus 7 and still inside y's margin, opens a 365-cycle incident on
/// x and joins on y: VR14's first edge, which P53 now lists and accepts.
/// From 140 on, both open it with the same step, and the next incident has
/// the same step on both.
#[test]
fn e3_two_live_nodes_a_cycle_apart() {
    let pair = || {
        let (mut x, mut y) = (ExclusionBook::new(), ExclusionBook::new());
        x.record(A, key(1), 100, 101);
        y.record(A, key(1), 100, 102);
        (x, y)
    };
    let disagree = |x: &ExclusionBook, y: &ExclusionBook| -> Vec<u32> {
        (0..5_000).filter(|&n| x.is_excluded(&A, n) != y.is_excluded(&A, n)).collect()
    };
    let (x, y) = pair();
    assert_eq!((x.incidents(&A)[0].ends(), y.incidents(&A)[0].ends()), (132, 133));
    assert_eq!((x.incidents(&A)[0].joins_before(), y.incidents(&A)[0].joins_before()), (139, 140));
    for c in 103..139 {
        let (mut x, mut y) = pair();
        assert!(matches!(x.record(A, key(2), c, 150), Recorded::Joined(i) if i.proven == 101), "{}", c);
        assert!(matches!(y.record(A, key(2), c, 150), Recorded::Joined(i) if i.proven == 102), "{}", c);
        assert_eq!(disagree(&x, &y), vec![102, 132], "{}", c);
    }
    // The edge: 139.
    let (mut x, mut y) = pair();
    assert!(matches!(x.record(A, key(2), 139, 150), Recorded::Opened(i) if (i.step, i.length) == (2, 365)));
    assert!(matches!(y.record(A, key(2), 139, 150), Recorded::Joined(i) if i.proven == 102));
    assert_eq!(disagree(&x, &y).len(), 2 + 365);
    // From 140: the same incidents and steps.
    let (mut x, mut y) = pair();
    for b in [&mut x, &mut y] {
        assert!(matches!(b.record(A, key(2), 140, 150), Recorded::Opened(i) if (i.step, i.starts) == (2, 151)));
    }
    let (Recorded::Opened(ix), Recorded::Opened(iy)) = (x.record(A, key(3), 600, 600), y.record(A, key(3), 600, 600))
    else {
        panic!()
    };
    assert_eq!((ix, iy.step), (iy, 3));
    assert_eq!(disagree(&x, &y), vec![102, 132]);
}

/// E4, with the network's timing (P53 §13.1, "Joining nodes"). The network
/// proved a burst at once, 100 and 140 both at 141: one incident, excluded
/// 142-171, and the certificates its peers serve list the account in those
/// cycles. A joiner that syncs both pieces takes p = 141 for each, the
/// cycle before the first listed after the one it names, and matches it.
/// Without certificates (p = the named cycle) it splits the burst into two
/// incidents 40 cycles apart. From its first live cycle on it times
/// evidence by arrival.
#[test]
fn e4_a_joiner_matches_a_burst_the_network_handled_as_one() {
    let mut live = ExclusionBook::new();
    live.record(A, key(1), 100, 141);
    live.record(A, key(1), 140, 141);
    assert_eq!(steps(&live), vec![(141, 142, 30, 1)]);
    let certs = CertificateTimeline::new(0..1_000, &served_by(3, &live, 0, 1_000));
    let mut joiner = ExclusionBook::joining(1_000, certs);
    assert_eq!(joiner.proof_of(&A, 140, 900), 141);
    assert_eq!(joiner.proof_of(&A, 100, 950), 141);
    joiner.record(A, key(1), 140, 900);
    joiner.record(A, key(1), 100, 950);
    assert_eq!(steps(&joiner), steps(&live));
    assert_eq!(joiner.incidents(&A), live.incidents(&A));
    assert_eq!(excluded(&joiner, 0, 3_000), excluded(&live, 0, 3_000));
    assert!(joiner.is_void(100, &key(1)) && joiner.is_void(140, &key(1)));
    let mut fallback = ExclusionBook::with_first_live_cycle(1_000);
    fallback.record(A, key(1), 100, 900);
    fallback.record(A, key(1), 140, 900);
    assert_eq!(steps(&fallback), vec![(100, 101, 30, 1), (140, 141, 365, 2)]);
    // Live from 1,000 on: by arrival.
    assert!(matches!(joiner.record(A, key(2), 990, 1_000), Recorded::Opened(i) if i.proven == 1_000 && i.step == 1));
}

/// E5: under the earlier rule a fault naming 95, proven with the one that
/// opened the incident at 200, joined the incident at 100 by its span, and
/// a fault naming 120 released at 600 opened a third incident. Now 95 and
/// 120 both name cycles before the first incident's end (131) and join it.
#[test]
fn e5_no_third_incident_from_cycles_before_the_first_end() {
    let mut b = ExclusionBook::new();
    b.record(A, key(1), 90, 100);
    assert!(matches!(b.record(A, key(2), 95, 200), Recorded::Joined(i) if i.proven == 100));
    assert!(matches!(b.record(A, key(3), 150, 200), Recorded::Opened(i) if i.step == 2));
    assert!(matches!(b.record(A, key(1), 120, 600), Recorded::Joined(i) if i.proven == 100));
    assert_eq!(steps(&b), vec![(100, 101, 30, 1), (200, 201, 365, 2)]);
}

/// E6: evidence proven during an exclusion used to be ignored and void
/// nothing. It joins the incident, and the votes it names are void.
#[test]
fn e6_evidence_proven_during_an_exclusion_voids_its_votes() {
    let mut b = ExclusionBook::new();
    b.record(A, key(1), 100, 101);
    assert!(matches!(b.record(A, key(1), 101, 102), Recorded::Joined(i) if i.proven == 101));
    assert!(b.is_void(101, &key(1)));
    assert!(!b.is_excluded(&A, 101) && b.is_excluded(&A, 102));
}

/// No evidence an account's keys can produce, naming any cycle, changes an
/// incident already opened or any cycle already passed; evidence proven
/// while the account is excluded opens nothing; and a node that prunes
/// every cycle at `e + length + 737` agrees with one that never prunes,
/// from 730 cycles back on (S8: a prune changes no result).
#[test]
fn no_evidence_changes_the_past_or_an_exclusion_in_force() {
    let mut total = 0usize;
    for seed in 0..300u64 {
        let mut rng = Rng(seed);
        let first_live = if seed % 2 == 0 { 0 } else { 300 + rng.below(300) as u32 };
        let mut book = ExclusionBook::with_first_live_cycle(first_live);
        if first_live > 0 {
            for _ in 0..rng.below(6) {
                let k = key(1 + rng.below(3) as u8);
                book.record(A, k, rng.below(first_live as u64) as u32, first_live - 1);
            }
        }
        let mut pruned = book.clone();
        let mut now = first_live;
        for _ in 0..50 {
            now += rng.below(50) as u32;
            pruned.prune(now);
            for _ in 0..1 + rng.below(3) {
                let named = (now + 2).saturating_sub(rng.below(803) as u32);
                let k = key(1 + rng.below(3) as u8);
                let before_now = |b: &ExclusionBook| -> Vec<Incident> {
                    b.incidents(&A).iter().filter(|i| i.proven < now).copied().collect()
                };
                let held = book.incidents(&A).to_vec();
                let opened = before_now(&book);
                let in_force = book.is_excluded(&A, now);
                let past = intervals(&book, 0);
                let r = book.record(A, k, named, now);
                let rp = pruned.record(A, k, named, now);
                assert_eq!(r.belongs(), rp.belongs(), "seed {} at {}", seed, now);
                assert_eq!(before_now(&book), opened, "seed {} at {}: an incident changed", seed, now);
                if in_force {
                    assert_eq!(book.incidents(&A), &held[..], "seed {} at {}: opened while excluded", seed, now);
                }
                let cut = |v: Vec<(u32, u32)>| {
                    v.into_iter().map(|(s, e)| (s, e.min(now + 1))).filter(|(s, e)| s < e).collect::<Vec<_>>()
                };
                assert_eq!(cut(intervals(&book, 0)), cut(past), "seed {} at {}: the past changed", seed, now);
            }
            let h = now.saturating_sub(730);
            assert_eq!(intervals(&pruned, h), intervals(&book, h), "seed {} at {}", seed, now);
        }
        total += book.incidents(&A).len();
    }
    eprintln!("no_evidence_changes_the_past: {} incidents", total);
    assert!(total > 300, "{} incidents", total);
}

// --------------------------------------------------------------- views ----

/// P53 §13.1, "Views": "Live nodes time a fault by when it reached them,
/// so nodes that proved one fault a few cycles apart can still differ at
/// three edges ... Everywhere else they agree." Node x proves a burst at p0
/// and node y `d` cycles later, 1 to 7; every later fault reaches both in
/// the same cycle, so the third edge (a fault reaching them at different
/// ages, `views_the_730_cycle_edge`) does not arise. 8,000 random runs, a
/// tenth of their later faults aimed at each edge:
/// - every fault naming a cycle before x's end plus the margin, those
///   between the two nodes' ends included, joins the first incident on
///   both: what the margin guarantees;
/// - a run that hits neither edge below agrees on every later incident and
///   step, and its exclusions differ only in the `d` cycles at each edge of
///   the first incident;
/// - the nodes disagree only at P53's first two edges, which VR14
///   accepts: a fault naming one of the `d` cycles from x's end plus 7
///   opens an incident on x and joins the first on y, every time; and an
///   incident opened 731 to 730 + `d` cycles after p0 can take one more
///   step on y than on x.
#[test]
fn views_live_nodes_proving_a_fault_1_to_7_cycles_apart() {
    const RUNS: u64 = 8_000;
    let (mut agree, mut margin_edge, mut ladder_edge, mut inside, mut between) = (0u64, 0u64, 0u64, 0u64, 0u64);
    for seed in 0..RUNS {
        let mut rng = Rng(seed ^ 0xe3e3_e3e3);
        let d = 1 + rng.below(7) as u32;
        let (mut x, mut y) = (ExclusionBook::new(), ExclusionBook::new());
        let p0 = 1_000 + rng.below(100) as u32;
        let mut faults: Vec<(B32, u32)> = Vec::new();
        for _ in 0..1 + rng.below(3) {
            let f = (key(1 + rng.below(3) as u8), p0 - rng.below(40) as u32);
            x.record(A, f.0, f.1, p0);
            y.record(A, f.0, f.1, p0 + d);
            faults.push(f);
        }
        let (fx, fy) = (x.incidents(&A)[0], y.incidents(&A)[0]);
        assert_eq!((fy.proven, fy.ends(), fy.joins_before()), (fx.proven + d, fx.ends() + d, fx.joins_before() + d));
        let mut now = p0 + d;
        let mut diverged = false;
        for _ in 0..1 + rng.below(10) {
            now += 1 + rng.below(60) as u32;
            let k = key(1 + rng.below(4) as u8);
            let c = match rng.below(10) {
                0 => {
                    let c = fx.ends() - 3 + rng.below(u64::from(d) + 14) as u32;
                    now = now.max(c);
                    c
                }
                1 => {
                    now = now.max(p0 + 722 + rng.below(16) as u32);
                    now - rng.below(3) as u32
                }
                _ => now.saturating_sub(rng.below(800) as u32),
            };
            let margin_hit = c >= fx.joins_before() && c < fy.joins_before() && now - c <= REPEAT_WINDOW_CYCLES;
            let ladder_hit = now - p0 > REPEAT_WINDOW_CYCLES && now - p0 <= REPEAT_WINDOW_CYCLES + d;
            let (rx, ry) = (x.record(A, k, c, now), y.record(A, k, c, now));
            assert_eq!(rx.belongs(), ry.belongs(), "seed {}", seed);
            if c < fx.joins_before() && rx.belongs() {
                let (sx, sy) = (standing(&x, c, &k), standing(&y, c, &k));
                assert_eq!((sx, sx.map(|s| s.0)), (sy, Some(0)), "seed {}", seed);
                inside += u64::from(c >= fx.ends());
                between += u64::from(c >= fx.ends() && c < fy.ends());
            }
            faults.push((k, c));
            let shape = |b: &ExclusionBook| b.incidents(&A).iter().map(|i| (i.step, i.length)).collect::<Vec<_>>();
            let same = shape(&x) == shape(&y) && faults.iter().all(|(k, c)| standing(&x, *c, k) == standing(&y, *c, k));
            assert!(same || margin_hit || ladder_hit, "seed {}: diverged at {} naming {} off the edges", seed, now, c);
            if margin_hit {
                assert!(!same, "seed {}: the margin edge always splits", seed);
            }
            if !same {
                diverged = true;
                if margin_hit {
                    margin_edge += 1;
                } else {
                    ladder_edge += 1;
                }
                break;
            }
        }
        if !diverged {
            agree += 1;
            // Every later incident is the same; the first differs by d.
            let (ix, iy) = (x.incidents(&A), y.incidents(&A));
            assert_eq!(ix[1..], iy[1..], "seed {}", seed);
            assert_eq!((ix[0].first_named, ix[0].step), (iy[0].first_named, iy[0].step));
        }
    }
    eprintln!(
        "views: {} runs; {} agree; {} split at the margin's edge; {} at the ladder's; {} faults inside the margin, {} between the ends",
        RUNS, agree, margin_edge, ladder_edge, inside, between
    );
    assert_eq!(agree + margin_edge + ladder_edge, RUNS);
    assert!(agree >= 5_000, "{} runs agree", agree);
    assert!(margin_edge > 0 && ladder_edge > 0 && between > 0, "{} {} {}", margin_edge, ladder_edge, between);
}

/// VR14's third edge (the verifier's round-4 probe V1): live nodes `d`
/// cycles apart and the 730-cycle history. A fault naming 1,000 reaches x
/// when it is exactly 730 cycles old and y 2 cycles later: x holds it and
/// opens an incident, y ignores it as too old. P53 lists this edge and
/// accepts it in v1.
#[test]
fn views_the_730_cycle_edge() {
    let (mut x, mut y) = (ExclusionBook::new(), ExclusionBook::new());
    x.record(A, key(1), 100, 101);
    y.record(A, key(1), 100, 103);
    let rx = x.record(A, key(2), 1_000, 1_730);
    let ry = y.record(A, key(2), 1_000, 1_732);
    assert!(matches!(rx, Recorded::Opened(i) if i.proven == 1_730));
    assert_eq!(ry, Recorded::TooOld);
    assert_eq!(intervals(&x, 1_700), vec![(1_731, 1_761)]);
    assert!(intervals(&y, 1_700).is_empty());
}

/// P53 §13.1, "Joining nodes": a joiner times each synced fault from the
/// certificates most of its peers served. Five live nodes prove a burst up
/// to 3 cycles apart, and the pieces released during the exclusion join
/// it: the network handles the burst as one. A joiner that syncs the
/// pieces before its first live cycle, in any order and at any time, with
/// the certificates from the earliest cycle a piece names, matches the
/// network: one incident, excluded exactly in the cycles most peers list,
/// every piece void. Without certificates it splits most of these bursts.
#[test]
fn views_a_joiner_takes_the_networks_timing_from_certificates() {
    const RUNS: u64 = 2_000;
    let mut split_without = 0u64;
    for seed in 0..RUNS {
        let mut rng = Rng(seed ^ 0x0101);
        let p0 = 2_000 + rng.below(500) as u32;
        // (key, named cycle, cycles after the burst's first piece).
        let mut pieces: Vec<(B32, u32, u32)> = vec![(key(1), p0 - rng.below(300) as u32, 0)];
        for _ in 0..rng.below(6) {
            pieces.push((key(1 + rng.below(3) as u8), p0 - rng.below(300) as u32, rng.below(26) as u32));
        }
        let mut live: Vec<ExclusionBook> = Vec::new();
        for _ in 0..5 {
            let delay = rng.below(4) as u32;
            let mut b = ExclusionBook::new();
            let mut timeline = pieces.clone();
            timeline.sort_by_key(|f| f.2);
            for (k, c, after) in timeline {
                b.record(A, k, c, p0 + delay + after);
            }
            assert_eq!(b.incidents(&A).len(), 1, "seed {}: the network handles the burst as one", seed);
            live.push(b);
        }
        let first_live = p0 + 400;
        let span = p0 - 310..first_live;
        let served: Vec<BTreeMap<u32, Vec<B32>>> =
            live.iter().map(|b| span.clone().map(|n| (n, b.excluded_at(n))).collect()).collect();
        let listed: Vec<u32> =
            span.clone().filter(|n| 2 * served.iter().filter(|s| s[n].contains(&A)).count() > served.len()).collect();
        let mut joiner = ExclusionBook::joining(first_live, CertificateTimeline::new(span.clone(), &served));
        let mut fallback = ExclusionBook::with_first_live_cycle(first_live);
        let mut order = pieces.clone();
        rng.shuffle(&mut order);
        for (k, c, _) in order {
            let arrival = c + rng.below(u64::from(first_live - c)) as u32;
            joiner.record(A, k, c, arrival);
            fallback.record(A, k, c, arrival);
        }
        let ji = joiner.incidents(&A);
        assert_eq!(ji.len(), 1, "seed {}", seed);
        assert_eq!((ji[0].starts, ji[0].length, ji[0].step), (listed[0], 30, 1), "seed {}", seed);
        assert_eq!(span.clone().filter(|&n| joiner.is_excluded(&A, n)).collect::<Vec<_>>(), listed, "seed {}", seed);
        assert!(pieces.iter().all(|(k, c, _)| joiner.is_void(*c, k)));
        split_without += u64::from(fallback.incidents(&A).len() > 1);
    }
    eprintln!("joiner: {} bursts, {} split without certificates", RUNS, split_without);
    assert!(split_without > RUNS / 2, "{}", split_without);
}

/// "Per fault", "Not listed" and "No certificates". Five peers; three list
/// A in 142-171 and two list B from 150 (no majority). A's synced faults
/// naming cycles before 142 take p = 141. B's, listed nowhere, take p =
/// the first live cycle, 800: the faults were not yet proven (one naming a
/// cycle more than 730 before 800 is too old). A's fault naming 178,
/// inside the margin, also takes p = 800 and joins the incident; one
/// naming 179 opens a new one at 800, a second step. Where a certificate
/// between the named cycle and the first listed one, or the first live
/// cycle, could not be had, p = the named cycle.
#[test]
fn views_per_fault_timing_and_its_fallbacks() {
    let served = |skip: u32| -> Vec<BTreeMap<u32, Vec<B32>>> {
        (0..5)
            .map(|i| {
                (0..800u32)
                    .filter(|&n| n != skip)
                    .map(|n| {
                        let mut l = Vec::new();
                        if (142..172).contains(&n) && i < 3 {
                            l.push(A);
                        }
                        if n >= 150 && i >= 3 {
                            l.push(B);
                        }
                        (n, l)
                    })
                    .collect()
            })
            .collect()
    };
    let certs = CertificateTimeline::new(0..800, &served(u32::MAX));
    assert!(certs.lists(&A, 142) && !certs.lists(&A, 172) && !certs.lists(&B, 150));
    let mut j = ExclusionBook::joining(800, certs);
    j.record(A, key(1), 100, 700);
    j.record(A, key(1), 140, 700);
    assert_eq!(steps(&j), vec![(141, 142, 30, 1)]);
    assert_eq!(j.record(B, key(1), 60, 700), Recorded::TooOld);
    j.record(B, key(1), 340, 700);
    j.record(B, key(1), 300, 700);
    let b: Vec<(u32, u32, u32, u8)> =
        j.incidents(&B).iter().map(|i| (i.proven, i.first_named, i.length, i.step)).collect();
    assert_eq!(b, vec![(800, 300, 30, 1)]);
    assert_eq!(j.proof_of(&A, 141, 700), 141);
    assert_eq!(j.proof_of(&A, 100, 700), 141);
    assert_eq!(j.proof_of(&A, 600, 700), 800);
    assert_eq!(j.proof_of(&B, 600, 700), 800);
    assert_eq!(j.proof_of(&A, 100, 800), 800);
    assert!(matches!(j.record(A, key(2), 178, 700), Recorded::Joined(i) if i.proven == 141));
    assert!(matches!(j.record(A, key(2), 179, 700), Recorded::Opened(i) if (i.proven, i.step) == (800, 2)));
    assert!(matches!(j.record(B, key(3), 600, 700), Recorded::Joined(i) if i.proven == 800));
    // No peer served the certificate of 500: faults that need it fall back
    // to the cycle they name; the others do not.
    let gap = CertificateTimeline::new(0..800, &served(500));
    assert!(!gap.had(500));
    let j = ExclusionBook::joining(800, gap);
    assert_eq!(j.proof_of(&A, 100, 700), 141);
    assert_eq!(j.proof_of(&A, 450, 700), 450);
    assert_eq!(j.proof_of(&B, 100, 700), 100);
    assert_eq!(j.proof_of(&B, 500, 700), 800);
    // Certificates from 300 on only: a fault naming 100 cannot be timed.
    let late = CertificateTimeline::new(300..800, &served(u32::MAX));
    assert_eq!(ExclusionBook::joining(800, late).proof_of(&A, 100, 700), 100);
}

/// P53 §13.1, "Per fault": each synced fault takes its own `e`, so a joiner
/// times every incident the network opened, not only the account's first.
/// The network excluded A from 102 (100 at 101), then proved a second burst
/// at once, 600 and 1,000 both at 1,000: one incident, a first step again
/// (1,000 is more than 730 cycles after 101). A joiner that syncs the three
/// faults takes p = 101 for 100, and p = 1,000 for 600 and 1,000: it
/// matches the network. (Round 3 gave a joiner one `e` per account: it
/// timed 600 and 1,000 by the cycles they name and split the burst.)
#[test]
fn views_a_joiner_times_every_incident() {
    let mut live = ExclusionBook::new();
    live.record(A, key(1), 100, 101);
    live.record(A, key(1), 600, 1_000);
    live.record(A, key(1), 1_000, 1_000);
    assert_eq!(steps(&live), vec![(101, 102, 30, 1), (1_000, 1_001, 30, 1)]);
    let certs = CertificateTimeline::new(0..2_000, &served_by(3, &live, 0, 2_000));
    let mut joiner = ExclusionBook::joining(2_000, certs);
    for c in [100, 600, 1_000] {
        joiner.record(A, key(1), c, 1_500);
    }
    assert_eq!(joiner.incidents(&A), live.incidents(&A));
}

/// J1 (the verifier's round-4 probe). The network excluded A for 30 cycles
/// from 101 (I1), then for 365 from 801 (I2, proven at 800 from a fault
/// naming 790: a second step, I1 is 700 cycles before). By 870, retention
/// has dropped I1 (its e + length + 737 is 868) and peers serve I2's
/// evidence only. A joiner going live at 870 that rebuilt I2 from it
/// alone took a first step: 30 cycles where the network excludes 365.
/// Now the certificates show I1 as a whole run of 30 cycles, an incident
/// the ladder counts though its evidence is gone, and time I2's fault at
/// 800: the joiner matches the network. With only the last eight cycles'
/// certificates, the fault's timing cannot be had and it falls back to p =
/// the named cycle, a first step (VR14). Joining after I2's exclusion
/// ended, with I1 outside its certificates, I2's own whole run gives the
/// step.
#[test]
fn j1_a_joiner_reads_the_step_from_whole_runs() {
    let mut live = ExclusionBook::new();
    live.record(A, key(1), 100, 100);
    live.record(A, key(2), 790, 800);
    assert_eq!(steps(&live), vec![(100, 101, 30, 1), (800, 801, 365, 2)]);
    let f = 870u32;
    let mut pruned = live.clone();
    for n in 800..f {
        pruned.prune(n);
    }
    assert_eq!(steps(&pruned), vec![(800, 801, 365, 2)]);
    assert!(pruned.fault(&A, 100, &key(1)).is_none());
    // Certificates as far back as P53 §8.3 asks (1,461 + 737 cycles: all).
    let mut j = ExclusionBook::joining(f, CertificateTimeline::new(0..f, &served_by(3, &live, 0, f)));
    assert!(matches!(j.record(A, key(2), 790, f - 1), Recorded::Opened(i) if (i.proven, i.step) == (800, 2)));
    assert_eq!(steps(&j), steps(&live));
    assert_eq!(intervals(&j, f), vec![(f, 1_166)]);
    assert_eq!(intervals(&j, f), intervals(&live, f));
    // Both prune I1 at once and agree on the next incident.
    j.prune(f);
    assert_eq!(steps(&j), steps(&pruned));
    let (rl, rj) = (pruned.record(A, key(3), 1_300, 1_300), j.record(A, key(3), 1_300, 1_300));
    assert_eq!(rl, rj);
    assert!(matches!(rj, Recorded::Opened(i) if i.step == 2));
    // The last eight cycles only: no timing, a first step (VR14).
    let last8 = CertificateTimeline::new(f - 8..f, &served_by(3, &live, f - 8, f));
    let mut k = ExclusionBook::joining(f, last8);
    k.record(A, key(2), 790, f - 1);
    assert_eq!(steps(&k), vec![(790, 791, 30, 1)]);
    // After I2 ended, certificates from 300 on: I2's run is whole.
    let g = 1_200u32;
    let mut l = ExclusionBook::joining(g, CertificateTimeline::new(300..g, &served_by(3, &live, 300, g)));
    // D162: nothing until the joiner holds I2's double vote.
    assert_eq!(steps(&l), vec![]);
    l.record(A, key(2), 790, g - 1);
    assert_eq!(steps(&l), vec![(800, 801, 365, 2)]);
    assert!(matches!(l.fault(&A, 790, &key(2)), Some(Recorded::Opened(i)) if i.first_named == 790));
}

/// KEY-02 (the rc.7 review) under D162, "Evidence first": certificates time
/// and measure an incident, they never open one. The review's fixture: two
/// peers, both listing one account on 997 alone, a joiner live from 1,000.
/// The book used to read that one-day run as a first step and exclude the
/// account through 1,026, so its holder stopped signing on the peers' word.
/// Now the run opens nothing, and the account is excluded nowhere, until
/// the book holds a double vote of it. With one held (here naming 995,
/// timed by the run to 996), the run is its incident and keeps its step:
/// peers can change when and how long a real offender is excluded on one
/// node, and never exclude an account that did not double-vote.
#[test]
fn key02_peer_timelines_alone_exclude_no_one() {
    let served: BTreeMap<u32, Vec<B32>> = (995..1_000).map(|d| (d, if d == 997 { vec![A] } else { vec![] })).collect();
    let timeline = CertificateTimeline::new(995..1_000, &[served.clone(), served]);
    assert_eq!(timeline.whole_runs(&A, 1_000).len(), 1);
    let mut j = ExclusionBook::joining(1_000, timeline);
    assert!(excluded(&j, 990, 1_100).is_empty() && steps(&j).is_empty());
    assert!(j.excluded_at(1_000).is_empty());
    // Another account's double vote opens that account's incident only.
    assert!(j.record(B, key(9), 999, 999).belongs());
    assert!(excluded(&j, 990, 1_100).is_empty());
    // A's own double vote, synced: it opens the incident the run times.
    assert!(matches!(j.record(A, key(1), 995, 999), Recorded::Opened(i) if (i.proven, i.step) == (996, 1)));
    assert_eq!(steps(&j), vec![(996, 997, 30, 1)]);
    assert_eq!(excluded(&j, 990, 1_100), (997..1_027).collect::<Vec<_>>());
}

/// J2 (the verifier's round-4 probe): fresh evidence reaches a joiner
/// during its sync. The network excluded A long ago (101-130), so
/// certificates list it; a double vote naming 1,500 is released at 1,999,
/// when the joiner syncs. The network proves it at 1,999 and excludes
/// 2,000-2,029. A joiner that timed it by the named cycle, because some
/// certificate listed A, put the incident at 1,500 and never excluded A,
/// and its next incident was a first step where the network's is a
/// second. Now no certificate after 1,500 lists A, so the fault was not
/// yet proven: p is the first live cycle, 2,000. The joiner excludes
/// 2,001-2,030, a cycle after the network, as a live node that received
/// the evidence a cycle later would; the next incident is a second step on
/// both, and identical. Without certificates it falls back to the named
/// cycle (VR14).
#[test]
fn j2_evidence_synced_before_going_live_is_not_backdated() {
    let mut live = ExclusionBook::new();
    live.record(A, key(1), 100, 100);
    live.record(A, key(2), 1_500, 1_999);
    assert_eq!(intervals(&live, 2_000), vec![(2_000, 2_030)]);
    let certs = CertificateTimeline::new(0..2_000, &served_by(3, &live, 0, 2_000));
    assert!(certs.lists(&A, 101) && !certs.lists(&A, 1_999));
    let mut j = ExclusionBook::joining(2_000, certs);
    assert!(matches!(j.record(A, key(2), 1_500, 1_999), Recorded::Opened(i) if (i.proven, i.step) == (2_000, 1)));
    assert_eq!(intervals(&j, 2_000), vec![(2_001, 2_031)]);
    let (rl, rj) = (live.record(A, key(3), 2_300, 2_300), j.record(A, key(3), 2_300, 2_300));
    assert!(matches!(rl, Recorded::Opened(i) if i.step == 2));
    assert_eq!(rl, rj);
    assert_eq!(intervals(&j, 2_100), intervals(&live, 2_100));
    // Without certificates: p = 1,500; it never excludes, and the next
    // incident is a first step.
    let mut k = ExclusionBook::with_first_live_cycle(2_000);
    k.record(A, key(2), 1_500, 1_999);
    assert!(intervals(&k, 2_000).is_empty());
    assert!(matches!(k.record(A, key(3), 2_300, 2_300), Recorded::Opened(i) if i.step == 1));
}

// ----------------------------- S7, W1 and S8: rosters, evidence, the pool ----

/// The cutoff block of `day`, as `common::header` sets it.
fn b_of(day: u32) -> u64 {
    common::header(day, "b", 1).cutoff_number
}

fn double_vote(sk: &SecretKey, day: u32, salt: &str) -> Evidence {
    let nid = keys::provisional::network_id();
    let v = |r: &str| {
        let root = keccak256(format!("{} {} {}", salt, day, r).as_bytes());
        Vote {
            cycle_day: day,
            cycle_root: root,
            source_class: SourceClass::OwnNode,
            key_id: sk.public_key().key_id(),
            grant_hash: keccak256(b"relayed, not signed"),
            signature: vote_sig(sk, &nid, day, &root, SourceClass::OwnNode),
        }
    };
    Evidence::new(v("x"), v("y")).unwrap()
}

struct Grants {
    book: GrantBook,
    ids: BTreeMap<B32, Vec<Address>>,
}

impl Grants {
    fn resolved(&self, day: u32) -> Resolved {
        resolve_cycle(&self.book, day, &self.ids, b_of(day))
    }

    /// Roster_day built from the grants held now, every identity live with
    /// TDH 1,000, under the exclusions of `ex`: what a node live in that
    /// cycle built then, if it held these grants.
    fn roster(&self, day: u32, ex: &ExclusionBook) -> Roster {
        let tdh: BTreeMap<B32, u64> = self.ids.keys().map(|c| (*c, 1_000)).collect();
        let mut lease = LeaseBook::new();
        for c in self.ids.keys() {
            lease.record(*c, day);
        }
        build_roster(&RosterInputs {
            cycle_day: day,
            weight_basis: [0; 32],
            identity_tdh: &tdh,
            identity_wallets: &self.ids,
            resolved: &self.resolved(day),
            lease: &lease,
            exclusions: ex,
            groups: &GroupSet::none(),
        })
        .unwrap()
        .roster
    }

    /// Whose fault, by the roster of the cycle it names.
    fn faults(&self, e: &Evidence) -> Vec<B32> {
        let roster = self.roster(e.cycle_day(), &ExclusionBook::new());
        fault_accounts(e, &roster, &keys::provisional::network_id()).unwrap()
    }
}

/// A FINAL certificate of `roster`'s cycle against it, as a joiner fetches
/// it with its Roster object. Its signer groups do not matter here.
fn certificate_of(roster: &Roster) -> Certificate {
    let (root, w) = roster.root().unwrap();
    Certificate {
        cycle_day: roster.cycle_day,
        header: header(roster.cycle_day, "w1", 1_000),
        weight_basis: roster.weight_basis,
        roster_root: root,
        roster_count: roster.entries.len() as u32,
        w,
        groups: Vec::new(),
        signed_weight: 0,
        raw_signed_tdh: 0,
        raw_registered_tdh: 0,
        network_tdh: 1_000,
        signing_accounts: 0,
        flags: flags::FINAL,
        excluded_accounts: Vec::new(),
    }
}

/// What `peers` peers serve for one cycle: each the same certificates.
fn all_serve(peers: usize, certs: &[&Certificate]) -> Vec<Vec<Certificate>> {
    vec![certs.iter().map(|c| (*c).clone()).collect(); peers]
}

const R: u32 = 20_800;

/// S7. "A double vote is a fault of the account that the named cycle's
/// roster lists for its key ... A key that is not on that roster, such as a
/// pooled key, commits no account's fault." Key 1 is rotated out and key 3
/// in at cycle R, and the account revokes every key at R + 100. A key
/// pooled between two accounts is on neither's roster, and neither is the
/// key of an excluded account: their double votes are no one's fault.
#[test]
fn s7_only_a_key_on_the_named_cycles_roster_commits_its_fault() {
    let rd = keys::provisional::registry_domain();
    let nid = keys::provisional::network_id();
    let (ws, w) = wallet("s7 account");
    let (ws2, w2) = wallet("s7 other");
    let [k1, k2, k3, shared] = ["s7 one", "s7 two", "s7 three", "s7 shared"].map(bls);
    let mut book = GrantBook::new();
    for g in [
        grant(&ws, 1, b_of(R - 500), &[(&k1, 1), (&k2, 1)], &rd),
        grant(&ws, 2, b_of(R), &[(&k2, 1), (&k3, 1)], &rd),
        grant(&ws, 3, b_of(R + 100), &[], &rd),
        grant(&ws2, 1, b_of(R - 500), &[(&shared, 1)], &rd),
    ] {
        book.insert(validate_grant(&g, &rd, true).unwrap());
    }
    let (c1, c2) = (commit::tdh::cid(&[w]).unwrap(), commit::tdh::cid(&[w2]).unwrap());
    let ids: BTreeMap<B32, Vec<Address>> = [(c1, vec![w]), (c2, vec![w2])].into_iter().collect();
    let mut g = Grants { book, ids };
    let none: Vec<B32> = vec![];
    // Before the rotation: keys 1 and 2; after: keys 2 and 3; after the
    // revocation, none.
    assert_eq!(g.faults(&double_vote(&k1, R - 1, "a")), vec![c1]);
    assert_eq!(g.faults(&double_vote(&k1, R, "a")), none);
    assert_eq!(g.faults(&double_vote(&k3, R - 1, "a")), none);
    assert_eq!(g.faults(&double_vote(&k3, R, "a")), vec![c1]);
    assert_eq!(g.faults(&double_vote(&k2, R + 99, "a")), vec![c1]);
    assert_eq!(g.faults(&double_vote(&k2, R + 100, "a")), none);
    assert_eq!(g.faults(&double_vote(&shared, R - 1, "a")), vec![c2]);
    // The roster must be the named cycle's.
    let e = double_vote(&k2, R, "a");
    let ex = ExclusionBook::new();
    assert_eq!(fault_accounts(&e, &g.roster(R - 1, &ex), &nid), Err(EvidenceError::WrongCycle));
    // An excluded account's keys are off the roster: no fault.
    let mut excl = ExclusionBook::new();
    excl.record(c1, k2.public_key().key_id(), R - 5, R - 5);
    assert!(excl.is_excluded(&c1, R - 1));
    let off = g.roster(R - 1, &excl);
    assert_eq!(fault_accounts(&double_vote(&k2, R - 1, "a"), &off, &nid), Ok(none.clone()));
    assert_eq!(fault_accounts(&double_vote(&shared, R - 1, "a"), &off, &nid), Ok(vec![c2]));
    // A pooled key: both accounts' grants list k1 for R - 1, so it is on
    // neither's roster, and its double vote is no account's fault. Each
    // account keeps its other keys.
    g.book.insert(validate_grant(&grant(&ws2, 2, b_of(R - 400), &[(&shared, 1), (&k1, 1)], &rd), &rd, true).unwrap());
    let roster = g.roster(R - 1, &ex);
    let k1_id = k1.public_key().key_id();
    assert!(g.resolved(R - 1).pooled.contains(&k1_id) && roster.index_of(&k1_id).is_none());
    assert_eq!(g.faults(&double_vote(&k1, R - 1, "a")), none);
    assert_eq!(g.faults(&double_vote(&k2, R - 1, "a")), vec![c1]);
    assert_eq!(g.faults(&double_vote(&shared, R - 1, "a")), vec![c2]);
    // A pooled key's evidence verifies, but it is no account's fault, and
    // the cycle lists the key neither on its roster nor in its resolution:
    // the pool neither keeps nor forwards it (the security review's M4).
    // A key the roster lists is kept.
    let mut pool = EvidencePool::new(nid);
    let resolved = g.resolved(R - 1);
    let named = |k: &SecretKey| named_key(Some(&roster), Some(&resolved), &k.public_key().key_id());
    assert_eq!(named(&k1), None);
    assert!(verify_evidence_with_grants(&double_vote(&k1, R - 1, "a"), &g.book, &nid).is_ok());
    assert_eq!(pool.insert(double_vote(&k1, R - 1, "a"), named(&k1).as_ref(), R), Err(EvidenceError::UnknownKey));
    assert_eq!(pool.insert(double_vote(&k2, R - 1, "a"), named(&k2).as_ref(), R), Ok(true));
    // A key on no roster maps to nothing; a bad signature is refused.
    let stranger = bls("s7 stranger");
    assert_eq!(fault_accounts(&double_vote(&stranger, R - 1, "a"), &roster, &nid), Ok(none));
    let mut e = double_vote(&k2, R - 1, "a");
    e.b.signature = double_vote(&k1, R - 1, "a").b.signature;
    assert_eq!(fault_accounts(&e, &roster, &nid), Err(EvidenceError::BadSignature));
}

/// W1 (the verifier's round-4 probe), and P53 §13.1: "A grant that appears
/// later cannot move a fault to another account." Account X's key k
/// double-votes in cycle R. Then two grants are published with a
/// `refBlockNumber` before B_R: one by a second identity Y of the same
/// holder (or of a thief holding the key) that also lists k, which pools k
/// in any new resolution of R; and one by X's own wallet that rotates k
/// out. Under round 3's rule, which resolved R again from the grants held,
/// the first made the double vote no account's fault and both together
/// made it Y's. The fault is read
/// from the roster R ran with, the node's own or the one R's certificate
/// commits to: it stays X's.
#[test]
fn w1_a_backdated_grant_cannot_move_a_fault() {
    let rd = keys::provisional::registry_domain();
    let nid = keys::provisional::network_id();
    let (wsx, wx) = wallet("w1 x");
    let (wsy, wy) = wallet("w1 y");
    let [k, other, other_y] = ["w1 k", "w1 other", "w1 y key"].map(bls);
    let mut book = GrantBook::new();
    book.insert(validate_grant(&grant(&wsx, 1, b_of(R - 100), &[(&k, 1), (&other, 1)], &rd), &rd, true).unwrap());
    book.insert(validate_grant(&grant(&wsy, 1, b_of(R - 100), &[(&other_y, 1)], &rd), &rd, true).unwrap());
    let (cx, cy) = (commit::tdh::cid(&[wx]).unwrap(), commit::tdh::cid(&[wy]).unwrap());
    let ids: BTreeMap<B32, Vec<Address>> = [(cx, vec![wx]), (cy, vec![wy])].into_iter().collect();
    let mut g = Grants { book, ids };
    let ex = ExclusionBook::new();
    // Roster_R as R ran with it, and R's certificate.
    let roster_r = g.roster(R, &ex);
    let cert = certificate_of(&roster_r);
    let e = double_vote(&k, R, "w1");
    let k_id = k.public_key().key_id();
    assert_eq!(fault_accounts(&e, &roster_r, &nid), Ok(vec![cx]));
    // Released at R + 5: Y's grant, refBlockNumber B_(R-50), listing k.
    g.book.insert(validate_grant(&grant(&wsy, 2, b_of(R - 50), &[(&other_y, 1), (&k, 1)], &rd), &rd, true).unwrap());
    let again = g.resolved(R);
    assert!(again.pooled.contains(&k_id) && again.key(&k_id).is_none());
    let rebuilt = g.roster(R, &ex);
    assert!(rebuilt.index_of(&k_id).is_none());
    // Round 3's rule: no account's fault. Now: still X's, by the roster R
    // ran with, for a node live in R and for a joiner reading R's
    // certificate.
    assert_eq!(fault_accounts(&e, &rebuilt, &nid), Ok(vec![]));
    assert_eq!(fault_accounts(&e, &roster_r, &nid), Ok(vec![cx]));
    let served = all_serve(3, &[&cert]);
    assert_eq!(fault_accounts_by_certificate(&e, &served, &roster_r, &nid), Ok(vec![cx]));
    // A Roster object that is not the certificate's is refused, and so is
    // one of another cycle.
    assert_eq!(fault_accounts_by_certificate(&e, &served, &rebuilt, &nid), Err(EvidenceError::RosterMismatch));
    let next = g.roster(R + 1, &ex);
    assert_eq!(fault_accounts_by_certificate(&e, &served, &next, &nid), Err(EvidenceError::WrongCycle));
    // Certificates of another cycle are not R's.
    let mut later = certificate_of(&next);
    let none = Err(EvidenceError::NoMajorityCertificate);
    assert_eq!(fault_accounts_by_certificate(&e, &all_serve(3, &[&later]), &roster_r, &nid), none);
    later.cycle_day = R;
    let wrong = all_serve(3, &[&later]);
    assert_eq!(fault_accounts_by_certificate(&e, &wrong, &roster_r, &nid), Err(EvidenceError::RosterMismatch));
    // X's own wallet then rotates k out, refBlockNumber B_(R-50). A new
    // resolution of R gives k to Y alone: round 3's rule moved the fault to
    // Y. It stays X's.
    g.book.insert(validate_grant(&grant(&wsx, 2, b_of(R - 50), &[(&other, 1)], &rd), &rd, true).unwrap());
    assert!(g.resolved(R).accounts[&cx].keys.iter().all(|x| x.key_id != k_id));
    assert_eq!(fault_accounts(&e, &g.roster(R, &ex), &nid), Ok(vec![cy]));
    assert_eq!(fault_accounts(&e, &roster_r, &nid), Ok(vec![cx]));
    assert_eq!(fault_accounts_by_certificate(&e, &served, &roster_r, &nid), Ok(vec![cx]));
    // The pool keeps the evidence, checked against the key R's roster
    // lists, and the book records X's fault.
    let mut pool = EvidencePool::new(nid);
    let named = named_key(Some(&roster_r), None, &k_id);
    assert_eq!(pool.insert(e, named.as_ref(), R + 5), Ok(true));
    let mut excl = ExclusionBook::new();
    assert!(matches!(excl.record(cx, k_id, R, R + 5), Recorded::Opened(i) if i.starts == R + 6));
}

/// F2 (the verifier's round-5 probe), and P53 §13.1 as amended: a node not
/// live in the named cycle attributes a fault by "the roster of that
/// cycle's FINAL certificate with the most signed weight, as a strict
/// majority of the peers asked serve it". One peer serves a Roster that
/// lists X's key k under Y (framed), or leaves it out (erased), with a
/// certificate against it: both verify, since nothing signs a roster's
/// accounts. Taken from one peer, they moved X's fault to Y or erased it.
/// Now a roster only one peer of three serves decides nothing, and the
/// roster a strict majority serves does.
#[test]
fn f2_a_fault_is_attributed_by_the_roster_most_peers_serve() {
    let rd = keys::provisional::registry_domain();
    let nid = keys::provisional::network_id();
    let (wsx, wx) = wallet("f2 x");
    let (wsy, wy) = wallet("f2 y");
    let [k, ky] = ["f2 k", "f2 y key"].map(bls);
    let mut book = GrantBook::new();
    book.insert(validate_grant(&grant(&wsx, 1, b_of(R - 100), &[(&k, 1)], &rd), &rd, true).unwrap());
    book.insert(validate_grant(&grant(&wsy, 1, b_of(R - 100), &[(&ky, 1)], &rd), &rd, true).unwrap());
    let (cx, cy) = (commit::tdh::cid(&[wx]).unwrap(), commit::tdh::cid(&[wy]).unwrap());
    let ids: BTreeMap<B32, Vec<Address>> = [(cx, vec![wx]), (cy, vec![wy])].into_iter().collect();
    let g = Grants { book, ids };
    let real = g.roster(R, &ExclusionBook::new());
    let i = real.index_of(&k.public_key().key_id()).unwrap();
    let mut framed = real.clone();
    framed.entries[i].cid = cy;
    let mut erased = real.clone();
    erased.entries.remove(i);
    let [c_real, c_framed, c_erased] = [&real, &framed, &erased].map(certificate_of);
    let e = double_vote(&k, R, "f2");
    let none = Err(EvidenceError::NoMajorityCertificate);
    let by = |served: &[Vec<Certificate>], roster: &Roster| fault_accounts_by_certificate(&e, served, roster, &nid);
    // The verifier's probe: one peer of three serves the forged roster, the
    // others serve nothing. Before, its certificate decided: Y, or no one.
    let one = |c: &Certificate| vec![vec![c.clone()], vec![], vec![]];
    assert_eq!(by(&one(&c_framed), &framed), none);
    assert_eq!(by(&one(&c_erased), &erased), none);
    assert_eq!(by(&one(&c_real), &real), none);
    assert_eq!(attributing_certificate(R, &one(&c_framed)), None);
    // The other two serve the real one: X's fault, and the forged Roster
    // object is not the deciding certificate's.
    let mostly_real = vec![vec![c_framed.clone()], vec![c_real.clone()], vec![c_real.clone()]];
    assert_eq!(by(&mostly_real, &real), Ok(vec![cx]));
    assert_eq!(by(&mostly_real, &framed), Err(EvidenceError::RosterMismatch));
    // A strict majority is trusted, as P53 says: two of three serving the
    // erased roster decide.
    let mostly_erased = vec![vec![c_erased.clone()], vec![c_erased.clone()], vec![c_real.clone()]];
    assert_eq!(by(&mostly_erased, &erased), Ok(vec![]));
    // Half is not a strict majority; a peer serving one roster twice counts
    // once; a certificate that is not FINAL does not count.
    let half = vec![vec![c_real.clone()], vec![c_real.clone()], vec![c_framed.clone()], vec![c_framed.clone()]];
    assert_eq!(by(&half, &real), none);
    assert_eq!(by(&[vec![c_real.clone(), c_real.clone()], vec![], vec![]], &real), none);
    let mut not_final = c_real.clone();
    not_final.flags = 0;
    assert_eq!(by(&all_serve(3, &[&not_final]), &real), none);
    let mut other_cycle = c_real.clone();
    other_cycle.cycle_day = R - 1;
    assert_eq!(by(&all_serve(3, &[&other_cycle]), &real), none);
    // Certificates of one roster can differ in their signers: they back it
    // together.
    let mut more = c_real.clone();
    more.signed_weight = 7;
    let mixed = vec![vec![c_real.clone()], vec![more.clone()], vec![c_framed.clone()]];
    assert_eq!(attributing_certificate(R, &mixed), Some(&more));
    assert_eq!(by(&mixed, &real), Ok(vec![cx]));
    // Two rosters each served by a strict majority: the certificate with the
    // most signed weight decides; a heavier one only a minority serves does
    // not.
    let mut heavy_framed = c_framed.clone();
    heavy_framed.signed_weight = 10;
    let both = vec![vec![more.clone(), heavy_framed.clone()], vec![c_real.clone(), heavy_framed.clone()], vec![]];
    assert_eq!(attributing_certificate(R, &both), Some(&heavy_framed));
    let minority = vec![vec![c_real.clone()], vec![c_real.clone()], vec![heavy_framed.clone()]];
    assert_eq!(attributing_certificate(R, &minority), Some(&c_real));
    // Equal signed weight: the lower rosterRoot.
    let tie = vec![vec![c_real.clone(), c_framed.clone()], vec![c_framed.clone(), c_real.clone()], vec![]];
    let lower = if c_real.roster_root < c_framed.roster_root { &c_real } else { &c_framed };
    assert_eq!(attributing_certificate(R, &tie), Some(lower));
}

/// The verifier's round-6 pin of the first-listed mutant: with equal signed
/// weight the lower `rosterRoot` decides, whatever order the peers list
/// their certificates in, and before the encoding does (the higher roster's
/// certificate below has the lower encoding). Two certificates of one
/// roster with equal weight, which attribute alike, give one result in
/// either order too.
#[test]
fn p6v_tie_to_lower_root_regardless_of_order() {
    let cert = |root: u8, label: &str| Certificate {
        cycle_day: R,
        header: header(R, label, 1),
        weight_basis: [0; 32],
        roster_root: [root; 32],
        roster_count: 0,
        w: 0,
        groups: vec![],
        signed_weight: 5,
        raw_signed_tdh: 0,
        raw_registered_tdh: 0,
        network_tdh: 1,
        signing_accounts: 0,
        flags: flags::FINAL,
        excluded_accounts: vec![],
    };
    let (mut hi, mut lo) = (cert(9, "t"), cert(1, "u"));
    if hi.ce_bytes().unwrap() > lo.ce_bytes().unwrap() {
        (hi, lo) = (cert(9, "u"), cert(1, "t"));
    }
    assert!(hi.ce_bytes().unwrap() < lo.ce_bytes().unwrap());
    let orders = |a: &Certificate, b: &Certificate| {
        let (ab, ba) = (vec![a.clone(), b.clone()], vec![b.clone(), a.clone()]);
        [
            vec![ab.clone(), ab.clone(), vec![]],
            vec![ba.clone(), ba.clone(), vec![]],
            vec![ab.clone(), ba.clone(), vec![]],
            vec![vec![], ba, ab],
        ]
    };
    for served in orders(&hi, &lo) {
        assert_eq!(attributing_certificate(R, &served).map(|c| c.roster_root), Some([1; 32]));
    }
    let (a, b) = (cert(1, "a"), cert(1, "b"));
    let first = if a.ce_bytes().unwrap() < b.ce_bytes().unwrap() { &a } else { &b };
    for served in orders(&a, &b) {
        assert_eq!(attributing_certificate(R, &served), Some(first));
    }
}

/// S1 (the verifier's round-5 probe), and P53 §13.1 as amended: "Runs
/// separated by fewer than 7 cycles of missing certificates are one run."
/// The network excluded A for 30 cycles from 101 and for 365 from 701 (a
/// second step). Three of five peers lack one cycle's certificate inside
/// the second run, so that cycle does not list A. A joiner split the run
/// in two: at 750 it read 701-749 as a first step and 751-1,065 as a new
/// incident, and a fault at 1,300 became a third step where the network's
/// is a second. Now the gap joins the run, and its 365 cycles read as the
/// second step wherever the gap falls, up to 6 cycles of it. The joiner
/// holds the double vote that opened the second incident (D162; its
/// evidence is kept until 1,803), synced before it went live.
#[test]
fn s1_a_run_split_by_cycles_most_peers_lack_is_one_run() {
    let mut live = ExclusionBook::new();
    live.record(A, key(1), 100, 100);
    live.record(A, key(2), 700, 700);
    assert_eq!(steps(&live), vec![(100, 101, 30, 1), (700, 701, 365, 2)]);
    let f = 1_200u32;
    let honest = served_by(5, &live, 0, f);
    let lacking = |gap: Range<u32>| {
        let mut peers = honest.clone();
        for p in peers.iter_mut().take(3) {
            for c in gap.clone() {
                p.remove(&c);
            }
        }
        CertificateTimeline::new(0..f, &peers)
    };
    let synced = |t: CertificateTimeline| {
        let mut j = ExclusionBook::joining(f, t);
        assert!(j.record(A, key(2), 700, f - 1).belongs());
        j
    };
    for gap in [0..0, 750..751, 900..901, 1_060..1_061, 702..703, 750..756, 1_000..1_006] {
        let t = lacking(gap.clone());
        for c in gap.clone() {
            assert!(t.had(c) && !t.lists(&A, c), "{:?}", gap);
        }
        let runs: Vec<(Range<u32>, u8, u32)> =
            t.whole_runs(&A, f).into_iter().map(|r| (r.cycles.clone(), r.step, r.length())).collect();
        assert_eq!(runs, vec![(101..131, 1, 30), (701..1_066, 2, 365)], "{:?}", gap);
        let mut j = synced(t);
        assert_eq!(steps(&j), steps(&live), "{:?}", gap);
        let mut l = live.clone();
        let (rj, rl) = (j.record(A, key(3), 1_300, 1_300), l.record(A, key(3), 1_300, 1_300));
        assert_eq!(rj, rl, "{:?}", gap);
        assert!(matches!(rj, Recorded::Opened(i) if i.step == 2));
    }
    // No peer at all serving the gap's certificates: the same.
    let mut gone = honest.clone();
    for p in gone.iter_mut() {
        p.remove(&750);
    }
    let t = CertificateTimeline::new(0..f, &gone);
    assert!(!t.had(750));
    assert_eq!(synced(t).incidents(&A), live.incidents(&A));
    // Seven cycles are no longer "fewer than 7": two runs, and the joiner
    // differs from the network, as P53 bounds it.
    let t = lacking(750..757);
    assert_eq!(
        t.whole_runs(&A, f).into_iter().map(|r| r.cycles).collect::<Vec<_>>(),
        vec![101..131, 701..750, 757..1_066]
    );
    assert_ne!(steps(&synced(t)), steps(&live));
}

/// S7, the revoked-key thief ("it can cause at most one incident after
/// it"): two stolen keys, revoked from cycle R, double-sign cycles before
/// and after the revocation, and a relayer releases the evidence on any
/// schedule. Evidence naming R or later is no fault, the keys being on no
/// roster from R; what remains names cycles before R, so after R at most
/// one incident opens. Thousands of schedules, over real evidence and
/// rosters.
#[test]
fn s7_a_thief_with_revoked_keys_causes_at_most_one_incident_after_it() {
    let rd = keys::provisional::registry_domain();
    let (ws, w) = wallet("thief victim");
    let stolen = [bls("thief key 1"), bls("thief key 2")];
    let mut book = GrantBook::new();
    book.insert(
        validate_grant(&grant(&ws, 1, b_of(R - 2_000), &[(&stolen[0], 1), (&stolen[1], 1)], &rd), &rd, true).unwrap(),
    );
    book.insert(validate_grant(&grant(&ws, 2, b_of(R), &[], &rd), &rd, true).unwrap());
    let victim = commit::tdh::cid(&[w]).unwrap();
    let g = Grants { book, ids: [(victim, vec![w])].into_iter().collect() };
    // Real evidence for a spread of named cycles, mapped once.
    let named: Vec<u32> = vec![R - 900, R - 700, R - 365, R - 100, R - 31, R - 30, R - 1, R, R + 1, R + 40, R + 400];
    let mut fault_of: BTreeMap<(u32, usize), Vec<B32>> = BTreeMap::new();
    for &c in &named {
        for (i, k) in stolen.iter().enumerate() {
            let f = g.faults(&double_vote(k, c, "thief"));
            assert_eq!(f, if c < R { vec![victim] } else { vec![] }, "cycle {}", c);
            fault_of.insert((c, i), f);
        }
    }
    let mut after = [0usize; 2];
    for seed in 0..3_000u64 {
        let mut rng = Rng(seed);
        let mut book = ExclusionBook::new();
        let mut now = R - 300;
        let mut pieces: Vec<(u32, usize)> = fault_of.keys().copied().collect();
        rng.shuffle(&mut pieces);
        for (c, i) in pieces.into_iter().take(1 + rng.below(20) as usize) {
            now += rng.below(150) as u32;
            if c > now {
                continue;
            }
            for cid in &fault_of[&(c, i)] {
                book.record(*cid, stolen[i].public_key().key_id(), c, now);
            }
        }
        let opened_after = book.incidents(&victim).iter().filter(|i| i.proven >= R).count();
        assert!(opened_after <= 1, "seed {}: {:?}", seed, book.incidents(&victim));
        after[opened_after] += 1;
    }
    // Both outcomes occur: the schedules do exclude after the revocation.
    assert!(after[0] > 100 && after[1] > 100, "{:?}", after);
}

/// S8 and P53 §7.6: for each (keyId, cycleDay) the pool keeps and forwards
/// only the first valid evidence, and none naming a cycle after the current
/// one or more than 730 before it; an invalid, early or unknown piece is
/// refused and holds nothing back; pieces are kept while the book holds
/// their faults or they can still prove one.
#[test]
fn s8_the_pool_keeps_the_first_valid_evidence_per_key_and_cycle() {
    let rd = keys::provisional::registry_domain();
    let nid = keys::provisional::network_id();
    let (ws, w) = wallet("pool account");
    let [k1, k2] = ["pool one", "pool two"].map(bls);
    let mut grants = GrantBook::new();
    grants.insert(validate_grant(&grant(&ws, 1, 1, &[(&k1, 1), (&k2, 1)], &rd), &rd, true).unwrap());
    // The key each named cycle lists, as the roster a node holds would.
    let (p1, p2) = (k1.public_key(), k2.public_key());
    let mut pool = EvidencePool::new(nid);
    // An invalid piece first: refused, and it blocks nothing.
    let mut bad = double_vote(&k1, R, "first");
    bad.b.signature = double_vote(&k2, R, "first").b.signature;
    assert_eq!(pool.insert(bad, Some(&p1), R), Err(EvidenceError::BadSignature));
    // A key the cycle does not list, or another key than the one it lists.
    assert_eq!(pool.insert(double_vote(&bls("pool stranger"), R, "first"), None, R), Err(EvidenceError::UnknownKey));
    assert_eq!(pool.insert(double_vote(&k1, R, "first"), Some(&p2), R), Err(EvidenceError::UnknownKey));
    // A valid piece naming R, offered during R - 1: neither kept nor
    // forwarded, so it cannot take R's slot before R begins.
    let early = double_vote(&k1, R, "early");
    assert_eq!(pool.insert(early.clone(), Some(&p1), R - 1), Err(EvidenceError::AfterCurrent));
    assert!(pool.is_empty() && !pool.contains(&k1.public_key().key_id(), R));
    let first = double_vote(&k1, R, "first");
    assert_eq!(pool.insert(first.clone(), Some(&p1), R), Ok(true));
    // Another pair of roots for the same key and cycle, or the same pair
    // with relayed grantHash fields: not kept, not forwarded.
    let other = double_vote(&k1, R, "second");
    assert_ne!(other.id(&nid), first.id(&nid));
    assert_eq!(pool.insert(other, Some(&p1), R), Ok(false));
    assert_eq!(pool.insert(early, Some(&p1), R + 1), Ok(false));
    let mut relayed = first.clone();
    relayed.a.grant_hash = [0x77; 32];
    assert_eq!(pool.insert(relayed, Some(&p1), R), Ok(false));
    assert_eq!(pool.get(&k1.public_key().key_id(), R), Some(&first));
    // A piece naming a cycle more than 730 before the current one: its
    // fault would be ignored, so it is neither kept nor forwarded. At 730
    // it is still kept.
    let old = REPEAT_WINDOW_CYCLES;
    assert_eq!(pool.insert(double_vote(&k2, R - old - 1, "x"), Some(&p2), R), Err(EvidenceError::TooOld));
    // Another cycle or key is another slot; ascending (keyId, cycleDay).
    assert_eq!(pool.insert(double_vote(&k1, R - 1, "x"), Some(&p1), R), Ok(true));
    assert_eq!(pool.insert(double_vote(&k2, R - old, "x"), Some(&p2), R), Ok(true));
    assert_eq!(pool.len(), 3);
    let order: Vec<(B32, u32)> = pool.iter().map(|e| (e.key_id(), e.cycle_day())).collect();
    let mut sorted = order.clone();
    sorted.sort();
    assert_eq!(order, sorted);
    // Retention: at R + 800, k1's pieces are faults the book holds; k2's
    // names R - 730 and no fault: it goes.
    let c = commit::tdh::cid(&[w]).unwrap();
    let mut book = ExclusionBook::new();
    book.record(c, k1.public_key().key_id(), R, R);
    book.record(c, k1.public_key().key_id(), R - 1, R);
    pool.prune(R + 800, &book);
    assert_eq!(pool.len(), 2);
    assert!(!pool.contains(&k2.public_key().key_id(), R - old));
    // Stored evidence comes back after a restart through the grants held,
    // kept as the pool keeps it: the cycle range, or a fault the book holds
    // (B105: so the node serves it as long as it keeps the fault).
    let mut restored = EvidencePool::new(nid);
    assert_eq!(restored.insert_stored(first.clone(), &grants, R, &book), Ok(true));
    assert_eq!(restored.insert_stored(first.clone(), &grants, R, &book), Ok(false));
    let stranger = double_vote(&bls("pool stranger"), R, "first");
    assert_eq!(restored.insert_stored(stranger, &grants, R, &book), Err(EvidenceError::UnknownKey));
    assert_eq!(
        restored.insert_stored(double_vote(&k2, R - old - 1, "y"), &grants, R, &book),
        Err(EvidenceError::TooOld)
    );
    assert_eq!(
        restored.insert_stored(double_vote(&k1, R, "x"), &grants, R - 1, &book),
        Err(EvidenceError::AfterCurrent)
    );
    let mut later = EvidencePool::new(nid);
    assert_eq!(later.insert_stored(first.clone(), &grants, R + 800, &book), Ok(true), "its fault is held");
    let mut bare = ExclusionBook::new();
    bare.record(c, k2.public_key().key_id(), R, R);
    assert_eq!(later.insert_stored(double_vote(&k1, R - 1, "x"), &grants, R + 800, &bare), Err(EvidenceError::TooOld));
    // Once the book drops the incident, at its e + length + 737, so does
    // the pool.
    let until = book.incidents(&c)[0].kept_until();
    book.prune(until - 1);
    pool.prune(until - 1, &book);
    assert_eq!(pool.len(), 2);
    book.prune(until);
    pool.prune(until, &book);
    assert!(pool.is_empty());
}

/// `CertificateTimeline`: a cycle's certificate lists an account when a
/// strict majority of the peers asked serve one listing it. A peer listing
/// an account three times counts once, and a peer that served nothing for
/// a cycle counts against.
#[test]
fn a_certificate_lists_an_account_by_a_strict_majority_of_the_peers_asked() {
    let served: Vec<BTreeMap<u32, Vec<B32>>> =
        vec![[(10, vec![A, A, A])].into_iter().collect(), [(10, vec![])].into_iter().collect(), BTreeMap::new()];
    let t = CertificateTimeline::new(0..20, &served);
    assert!(!t.lists(&A, 10) && t.accounts().next().is_none() && t.had(10) && !t.had(11));
    let served: Vec<BTreeMap<u32, Vec<B32>>> = vec![
        [(10, vec![A]), (11, vec![A, B])].into_iter().collect(),
        [(11, vec![B, A])].into_iter().collect(),
        [(9, vec![B]), (12, vec![A])].into_iter().collect(),
    ];
    let t = CertificateTimeline::new(0..20, &served);
    let listed = |cid: &B32| (0..20).filter(|&n| t.lists(cid, n)).collect::<Vec<_>>();
    assert_eq!((listed(&A), listed(&B)), (vec![11], vec![11]));
    // Four peers asked: two are not most of them, three are.
    let served: Vec<BTreeMap<u32, Vec<B32>>> = (0..4)
        .map(|i| {
            [(5, if i < 2 { vec![A] } else { vec![] }), (6, if i < 3 { vec![A] } else { vec![] })].into_iter().collect()
        })
        .collect();
    let t = CertificateTimeline::new(0..20, &served);
    assert!(!t.lists(&A, 5) && t.lists(&A, 6));
}
