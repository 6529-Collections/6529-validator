//! Evidence and the exclusion ladder (P53 §13.1; D113, D114).
//!
//! - **The only fault.** One key signing two different `voteDigest`s for one
//!   cycle: different roots, or one root with two source classes (MK3).
//!   Faults are judged per key; exclusion applies to the account.
//! - **Whose fault.** A double vote is a fault of the account that the named
//!   cycle's roster lists for its key (P53 §6.5): the node's own roster if
//!   it was live then ([`fault_accounts`]), otherwise the roster of that
//!   cycle's FINAL certificate with the most signed weight, as a strict
//!   majority of the peers asked serve it ([`attributing_certificate`],
//!   [`fault_accounts_by_certificate`]); the certificates must be ones the
//!   node verified. A fault naming the current cycle is attributed once its
//!   window closes and its roster is final. A key that is not on that
//!   roster, such as a pooled key (P53 §5.3), commits no account's fault,
//!   and its votes count for no one anyway. Nothing is resolved again from
//!   grants, so a grant that appears later cannot move a fault to another
//!   account.
//! - **A fault is timed by its proof.** A double vote names a cycle `c`, but
//!   its signer chose that cycle: a key can sign two roots for any past cycle
//!   at any time. So a fault is timed by its proof cycle `p`, the cycle in
//!   which its evidence reached this node, never by `c` (D114: "the time-out
//!   starts as soon as the fault is proven").
//! - **Incidents, not votes or keys** (D114). A node takes the faults it
//!   holds in order of proof cycle, then named cycle, then keyId:
//!   1. a fault naming a cycle after the current one, or more than 730
//!      cycles before its proof, is ignored ([`Recorded::AfterCurrent`],
//!      [`Recorded::TooOld`]);
//!   2. a fault naming a cycle before the end of one of the account's
//!      earlier exclusions, plus a margin of 7 cycles
//!      ([`JOIN_MARGIN_CYCLES`]), belongs to the first such incident
//!      ([`Recorded::Joined`]);
//!   3. any other fault opens a new incident at its proof cycle `p`, and the
//!      exclusion takes effect at `e = p + 1` ([`Recorded::Opened`]).
//!
//!   No key can name a future cycle, so evidence proven during an exclusion,
//!   or withheld and released later, names a cycle before that exclusion's
//!   end and joins its incident: evidence never stretches, shortens or
//!   repeats an exclusion, and a burst released piece by piece is one
//!   incident. Until a prune, [`ExclusionBook`] is a pure function of the
//!   faults it holds, each with its earliest proof cycle, and of the
//!   certificates a joining node fetched, whatever order the faults were
//!   recorded in.
//! - **Each incident's step and length are fixed when it opens** (P53
//!   §13.1), from the incidents held before it, and recorded in its
//!   [`Incident`]. A live node records faults as they arrive, so an incident
//!   opens in the cycle it is proven and nothing later changes it. Faults
//!   recorded out of arrival order, as a joining node rebuilds history,
//!   give the incidents in-order recording gives. A prune removes evidence
//!   and expired incidents, never the record of one it keeps, and nothing
//!   recomputes a kept incident afterwards (see "Offense history").
//! - **The ladder (D113).** An incident excludes for 30 cycles; for 365 if
//!   one earlier incident opened within the 730 cycles before this one
//!   (`p - p_prev <= 730`); for 1,461 if two or more did. Incidents opened at
//!   0, 700 and 1,400 are steps 1, 2 and 2.
//! - **Void votes.** Every fault in an incident voids its key's votes for the
//!   cycle it names, faults proven during the exclusion or inside the margin
//!   included; a certificate assembled after the evidence arrives drops
//!   them. Only an ignored fault voids nothing.
//! - **Return only with fresh keys (VA8, D144; the network G13).** From an
//!   incident's start `e`, every key of the grant that the named cycle's
//!   roster lists for the account is barred for that account for good
//!   ([`ExclusionBook::record_with`], [`ExclusionBook::is_barred`],
//!   [`grant_keys_of`]): the excluded keys may be in a thief's hands. A
//!   barred key is invalid for the account like a pooled key (P53 §5.3):
//!   resolution drops it (`grants::resolve_cycle_with`), so an account
//!   whose resolved grant keeps no valid key is not live. After the
//!   exclusion ends, a new grant with fresh keys brings the account back;
//!   a grant that mixes old and fresh keys counts with its fresh keys only.
//!   Bars are never pruned: a prune keeps each pruned fault's bars with the
//!   cycle they started in.
//! - **Exclusion follows the account's wallets (I5, G11).** An account is
//!   an identity, whose cid changes with its consolidation. Faults record
//!   the account's member wallets (its cluster in the TDH the named cycle is
//!   weighed with), and an identity holding any of them carries that
//!   account's exclusions and bars ([`ExclusionBook::excludes`]), so adding
//!   or removing a consolidated wallet cannot escape either. Every node
//!   computes the same clusters, so this is as deterministic as the rest.
//! - **Views: the edges VR14 accepts.** Live nodes time a fault by when it
//!   reached them, so nodes that proved one fault a few cycles apart can
//!   still differ at three edges:
//!   1. a later fault naming one of the few cycles just past the earlier
//!      node's margin opens an incident there and joins on the other node;
//!   2. a ladder step whose 730-cycle look-back ends between their proofs is
//!      one step higher on the later node;
//!   3. a fault that reaches one node at exactly 730 cycles of age and the
//!      other later is held by the first and ignored by the second.
//!
//!   Everywhere else they agree. A joining node without certificates (below)
//!   differs too. P53 accepts these differences in v1 (VR14): exclusion
//!   changes only reports. The tests in `tests/exclusion.rs` ("views") show
//!   each edge.
//! - **Joining nodes** ([`CertificateTimeline`], [`ExclusionBook::joining`]).
//!   Evidence that reaches a node before its first live cycle cannot be
//!   timed by its arrival, so the node reads the timing from the
//!   certificates it fetched (P53 §8.3). A cycle's certificate lists an
//!   account when a strict majority of the peers asked serve a certificate
//!   listing it; a peer that serves none counts against. For each fault:
//!   - **per fault:** `e` is the first cycle after the named one whose
//!     certificate lists the account, and `p = e - 1`;
//!   - **not listed:** if certificates up to the first live cycle exist and
//!     none lists the account, the fault was not yet proven: `p` is the
//!     first live cycle;
//!   - **no certificates:** only if certificates cannot be had does `p` =
//!     the named cycle ([`ExclusionBook::with_first_live_cycle`] has none);
//!   - **ladder step:** a whole exclusion run the certificates show is an
//!     incident at `p = start - 1`, and its length, read to the nearest of
//!     30, 365 and 1,461, gives that incident's ladder step, even if its
//!     evidence has since been pruned. Runs separated by fewer than 7 cycles
//!     of missing certificates are one run ([`CertificateTimeline::whole_runs`]).
//!     A synced fault timed into it belongs to it, and later incidents count
//!     it;
//!   - **evidence first (D162):** certificates time and measure an
//!     incident; they never open one. The rules above apply only to an
//!     account whose double vote the book holds, checked by the node
//!     against the named cycle's roster ([`fault_accounts`],
//!     [`fault_accounts_by_certificate`]) before it is recorded. A run of
//!     certificates listing any other account opens nothing: it excludes
//!     nothing and counts for no ladder. Certificates are not signed as a
//!     whole and votes do not sign the excluded list, so without this a
//!     strict majority of the peers asked could invent an exclusion. Peers
//!     can still change, on one node, when and for how long an account
//!     that did double-vote is excluded.
//!
//!   From the first live cycle on, evidence takes its arrival cycle.
//! - **Offense history.** Each incident and its faults are kept until cycle
//!   `e + length + 737`, 730 cycles after the margin that follows the
//!   exclusion ([`ExclusionBook::prune`]). Nothing is pruned sooner, and a
//!   prune changes no result but the void votes of the faults it drops.
//!   Pruning removes evidence, never the record of a kept incident: its
//!   opening cycle, `e`, step and length stay as they were, and the book
//!   never recomputes them from the evidence it still holds. Recomputing
//!   would end exclusions early: a first incident opens at cycle 0 (30
//!   cycles, kept until 768) and a second at 700, the second step (365
//!   cycles, to 1,066); recomputed at 768 without the first, the second
//!   would be a first incident of 30 cycles, over at 731, and the exclusion
//!   in force would end 298 cycles early (the network's Lean model,
//!   `pruned_recompute_shortens`). After a prune at `n` the book takes no
//!   fault proven before `n`, so it recomputes no incident opened before
//!   `n`. A pruned incident opened by `n - 768` and the ladder looks back
//!   730 cycles, so every kept incident whose step counted one opened
//!   before `n`, and no incident opened from `n` on counts one. For
//!   each `(keyId, cycleDay)` a node keeps and forwards only the first valid
//!   evidence it receives, none naming a cycle after the current one or
//!   more than 730 before it, and none for a key the named cycle does not
//!   list as the node holds that cycle ([`EvidencePool`], [`named_key`]).

use crate::ce::Ce;
use crate::grants::{GrantBook, Resolved};
use crate::messages::{flags, Certificate, Evidence, Roster};
use keys::bls::PublicKey;
use keys::{Address, B32};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Range;

/// D113's exclusion lengths in cycles, by ladder step.
pub const EXCLUSION_LADDER: [u32; 3] = [30, 365, 1_461];
/// The history nodes keep (P53 §13.1): evidence naming a cycle more than
/// this many cycles before its proof is ignored, the ladder counts the
/// incidents opened within this many cycles before a new one, and an
/// incident is kept until this many cycles after its exclusion's end plus
/// the margin.
pub const REPEAT_WINDOW_CYCLES: u32 = 730;
/// The join margin (P53 §13.1): a fault naming a cycle before an earlier
/// exclusion's end plus this many cycles joins that incident.
pub const JOIN_MARGIN_CYCLES: u32 = 7;

const KEY_MIN: B32 = [0u8; 32];
const KEY_MAX: B32 = [0xffu8; 32];

/// Why evidence was rejected, or could not be mapped to an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceError {
    /// No grant this node holds lists the key.
    UnknownKey,
    /// A signature does not verify.
    BadSignature,
    /// The roster or certificate passed is for another cycle than the one
    /// the evidence names.
    WrongCycle,
    /// The Roster object passed is not the certificate's: its root is not
    /// the certificate's `rosterRoot`.
    RosterMismatch,
    /// No FINAL certificate of the named cycle is served by a strict
    /// majority of the peers asked ([`attributing_certificate`]).
    NoMajorityCertificate,
    /// It names a cycle after the current one: neither kept nor forwarded
    /// (P53 §13.1, "Offense history").
    AfterCurrent,
    /// It names a cycle more than [`REPEAT_WINDOW_CYCLES`] before the
    /// current one: its fault would be ignored (P53 §13.1), so it is
    /// neither kept nor forwarded.
    TooOld,
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvidenceError::UnknownKey => f.write_str("key not found in any held grant"),
            EvidenceError::BadSignature => f.write_str("a vote's signature does not verify"),
            EvidenceError::WrongCycle => f.write_str("roster or certificate for another cycle than the evidence names"),
            EvidenceError::RosterMismatch => f.write_str("the roster is not the certificate's"),
            EvidenceError::NoMajorityCertificate => {
                f.write_str("no FINAL certificate of the cycle is served by a strict majority of the peers asked")
            }
            EvidenceError::AfterCurrent => f.write_str("evidence names a cycle after the current one"),
            EvidenceError::TooOld => f.write_str("evidence names a cycle more than 730 cycles before the current one"),
        }
    }
}

impl std::error::Error for EvidenceError {}

/// Check evidence against the key it names (P53 §7.6): both signatures
/// valid. The decoder already ensured one key, one cycle, two digests.
pub fn verify_evidence(e: &Evidence, pubkey: &PublicKey, network_id: &B32) -> Result<(), EvidenceError> {
    if pubkey.key_id() != e.key_id() {
        return Err(EvidenceError::UnknownKey);
    }
    for v in [&e.a, &e.b] {
        if !pubkey.verify(&v.digest(network_id), &v.signature) {
            return Err(EvidenceError::BadSignature);
        }
    }
    Ok(())
}

/// Find the accused key by its `keyId` in any held grant, then verify (P53
/// §7.6). The votes' `grantHash` fields are not used: no signature covers
/// them, so a relayer may have changed them.
pub fn verify_evidence_with_grants(
    e: &Evidence,
    grants: &GrantBook,
    network_id: &B32,
) -> Result<PublicKey, EvidenceError> {
    let pk = grants.proven_key(&e.key_id()).ok_or(EvidenceError::UnknownKey)?;
    verify_evidence(e, &pk, network_id)?;
    Ok(pk)
}

/// The accounts whose fault a piece of evidence is (P53 §13.1, "Whose
/// fault"), at most one: the account that `roster`, the named cycle's
/// roster, lists for the key. Pass this node's own Roster_c when it was
/// live in the named cycle `c`; a node that was not passes the roster of
/// c's certificate ([`fault_accounts_by_certificate`]). A fault naming the
/// current cycle is attributed once that cycle's window closes and its
/// roster is final.
///
/// Empty when the roster does not list the key: a key rotated out or
/// revoked before `c`, a pooled key (P53 §5.3, "No pools"), a key whose
/// slice is zero, or a key of an account that was not live or was excluded
/// in `c`. Its double vote is no account's fault; its votes count for no
/// one anyway. The evidence is checked against the key the roster lists
/// (its keyId names it). Nothing is resolved again from grants, so a grant
/// published after `c` with an earlier `refBlockNumber`, which would pool
/// the key or move it in a new resolution of `c`, cannot move the fault.
pub fn fault_accounts(e: &Evidence, roster: &Roster, network_id: &B32) -> Result<Vec<B32>, EvidenceError> {
    if roster.cycle_day != e.cycle_day() {
        return Err(EvidenceError::WrongCycle);
    }
    let Some(i) = roster.index_of(&e.key_id()) else { return Ok(Vec::new()) };
    let entry = &roster.entries[i];
    verify_evidence(e, &entry.pubkey, network_id)?;
    Ok(vec![entry.cid])
}

/// The certificate whose roster attributes the faults naming `cycle` for a
/// node that was not live then (P53 §13.1, "Whose fault"): of that cycle's
/// FINAL certificates that a strict majority of the peers asked serve, the
/// one with the most signed weight. `None` if no FINAL certificate of the
/// cycle has a strict majority.
///
/// `served` holds one list per peer asked: the certificates that peer
/// served for `cycle`, empty if it served none, which counts against.
/// Attribution reads only the roster, so a peer serves a certificate when it
/// serves a FINAL certificate of the cycle against the same `rosterRoot`:
/// certificates of one roster can differ in their signers (merges and
/// supersession) but attribute every fault alike. A peer that serves several
/// against one roster counts once. Among the rosters a strict majority
/// serve, the certificate with the most signed weight decides, ties to the
/// lower `rosterRoot`, then to the lower encoding, so the result does not
/// depend on the order in which the peers or their certificates are listed.
///
/// **Every certificate in `served` must be one the node trusts**: it
/// verified it itself (`certificate::verify_with_peer_roster`, against the
/// Roster object fetched by its `rosterRoot` and the grants the node holds).
/// This function reads `signedWeight`, `rosterRoot` and `FINAL` as given.
/// A certificate one peer alone serves never decides: a peer can serve a
/// Roster that lists the key under another account, or not at all, with a
/// certificate that verifies against it (the verifier's probe F2).
pub fn attributing_certificate(cycle: u32, served: &[Vec<Certificate>]) -> Option<&Certificate> {
    let finals: Vec<Vec<&Certificate>> = served
        .iter()
        .map(|certs| certs.iter().filter(|c| c.cycle_day == cycle && c.has(flags::FINAL)).collect())
        .collect();
    majority_best(&finals, |c| c.roster_root, |a, b| heavier(a.signed_weight, a, b.signed_weight, b)).copied()
}

/// The choice that "Whose fault" (P53 §13.1) and "Which network" (§11.4)
/// make among what the peers asked serve. `served` holds one list per peer
/// asked, empty if it served nothing, which counts against. A peer backs
/// each roster its items are against once, however many it serves against
/// it. Of the items against a roster that a strict majority of the peers
/// asked back, the greatest by `order` ([`attributing_certificate`],
/// `reports::agreed_history`). `order` must be total on distinct items, so
/// that the result does not depend on the order of `served` or its lists.
pub(crate) fn majority_best<T>(
    served: &[Vec<T>],
    roster_root: impl Fn(&T) -> B32,
    order: impl Fn(&T, &T) -> Ordering,
) -> Option<&T> {
    let mut backers: BTreeMap<B32, usize> = BTreeMap::new();
    for items in served {
        let rosters: BTreeSet<B32> = items.iter().map(&roster_root).collect();
        for r in rosters {
            *backers.entry(r).or_default() += 1;
        }
    }
    served.iter().flatten().filter(|x| 2 * backers[&roster_root(x)] > served.len()).max_by(|a, b| order(a, b))
}

/// The order [`majority_best`] ranks certificates by, `a` against `b`, with
/// `wa` and `wb` the signed weight that counts for each: more weight is
/// greater; on equal weight the lower `rosterRoot`, then the lower encoding.
/// Distinct certificates that a decoder accepts never compare equal.
pub(crate) fn heavier(wa: u64, a: &Certificate, wb: u64, b: &Certificate) -> Ordering {
    wa.cmp(&wb).then_with(|| b.roster_root.cmp(&a.roster_root)).then_with(|| b.ce_bytes().ok().cmp(&a.ce_bytes().ok()))
}

/// [`fault_accounts`] for a node that was not live in the named cycle: the
/// roster of [`attributing_certificate`] for that cycle, the FINAL
/// certificate with the most signed weight that a strict majority of the
/// peers asked serve. `served` holds the certificates each peer asked served
/// for the cycle, and every one must be one the node trusts (see
/// [`attributing_certificate`]). `roster` is the Roster object fetched by
/// that certificate's `rosterRoot` (P53 §8.3); it must hash to it.
pub fn fault_accounts_by_certificate(
    e: &Evidence,
    served: &[Vec<Certificate>],
    roster: &Roster,
    network_id: &B32,
) -> Result<Vec<B32>, EvidenceError> {
    if roster.cycle_day != e.cycle_day() {
        return Err(EvidenceError::WrongCycle);
    }
    let cert = attributing_certificate(e.cycle_day(), served).ok_or(EvidenceError::NoMajorityCertificate)?;
    match roster.root() {
        Ok((root, _)) if root == cert.roster_root => fault_accounts(e, roster, network_id),
        _ => Err(EvidenceError::RosterMismatch),
    }
}

/// The public key a piece of evidence naming a cycle is checked against
/// (the security review's M4): the key that cycle lists under `key_id`, as
/// this node holds the cycle. `roster` is the cycle's roster (its own, or
/// that of the certificate that attributes the cycle's faults);
/// `resolved` the cycle's grant resolution, which also lists keys whose
/// account is not on the roster yet (a first vote can still bring it in,
/// P53 §6.6). `None` when the node holds neither, or neither lists the key:
/// such evidence proves no account's fault here (P53 §13.1, "Whose fault"),
/// and is neither kept nor forwarded ([`EvidencePool::insert`]).
pub fn named_key(roster: Option<&Roster>, resolved: Option<&Resolved>, key_id: &B32) -> Option<PublicKey> {
    let on_roster = roster.and_then(|r| r.index_of(key_id).map(|i| r.entries[i].pubkey));
    on_roster.or_else(|| resolved.and_then(|r| r.key(key_id)).map(|(_, k)| k.pubkey))
}

/// The evidence a node keeps and forwards (P53 §13.1, "Offense history"):
/// for each `(keyId, cycleDay)`, only the first valid evidence it receives,
/// since one is enough to prove the fault. A later piece for the same key
/// and cycle, whatever its roots or relayed `grantHash` fields, is neither
/// kept nor forwarded, and neither is a piece naming a cycle after the
/// current one, which therefore cannot occupy its slot before that cycle
/// begins, or one more than [`REPEAT_WINDOW_CYCLES`] before it, whose fault
/// is ignored. Only evidence for a key the named cycle lists, as the node
/// holds that cycle ([`named_key`]), is kept: a key on no roster or
/// resolution the node holds commits no account's fault, and its evidence
/// would only fill memory and the network (the security review's M4).
/// Pieces are held in ascending `(keyId, cycleDay)` order, which is the
/// order of their identities (P53 §7.6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvidencePool {
    network_id: B32,
    by_key_cycle: BTreeMap<(B32, u32), Evidence>,
}

impl EvidencePool {
    pub fn new(network_id: B32) -> Self {
        EvidencePool { network_id, by_key_cycle: BTreeMap::new() }
    }

    /// Whether `cycle_day` is one evidence received in `current` may name:
    /// not after it, and at most [`REPEAT_WINDOW_CYCLES`] before it.
    fn in_range(cycle_day: u32, current: u32) -> Result<(), EvidenceError> {
        if cycle_day > current {
            return Err(EvidenceError::AfterCurrent);
        }
        if cycle_day.saturating_add(REPEAT_WINDOW_CYCLES) < current {
            return Err(EvidenceError::TooOld);
        }
        Ok(())
    }

    /// Offer `e`, received in cycle `current`. `named` is the public key
    /// the named cycle lists under the evidence's keyId, as this node holds
    /// that cycle ([`named_key`]).
    ///
    /// - `Ok(true)`: it is the first valid evidence for its key and cycle;
    ///   it is kept, and forwarded.
    /// - `Ok(false)`: the pool already holds evidence for that key and
    ///   cycle, and `e` is dropped unchecked.
    /// - `Err(AfterCurrent)`, `Err(TooOld)`: it names a cycle after
    ///   `current`, or more than [`REPEAT_WINDOW_CYCLES`] before it, and is
    ///   dropped unchecked.
    /// - `Err(UnknownKey)`: `named` is `None`, or another key: the cycle, as
    ///   the node holds it, lists no such key. Dropped unchecked, not a
    ///   relayer's fault.
    /// - `Err(BadSignature)`: `e` is invalid ([`verify_evidence`]).
    pub fn insert(&mut self, e: Evidence, named: Option<&PublicKey>, current: u32) -> Result<bool, EvidenceError> {
        Self::in_range(e.cycle_day(), current)?;
        let slot = (e.key_id(), e.cycle_day());
        if self.by_key_cycle.contains_key(&slot) {
            return Ok(false);
        }
        let pk = named.ok_or(EvidenceError::UnknownKey)?;
        verify_evidence(&e, pk, &self.network_id)?;
        self.by_key_cycle.insert(slot, e);
        Ok(true)
    }

    /// Restore evidence this node kept before, after a restart, when the
    /// named cycle's roster may not be in memory: evidence [`Self::insert`]
    /// kept, or that a joining node synced and checked against the named
    /// cycle's roster (P53 §13.1, "Joining nodes"). Its key is looked up in
    /// any held grant ([`verify_evidence_with_grants`]). It is kept as
    /// [`Self::prune`] keeps a piece: naming a cycle not after `current` and
    /// at most [`REPEAT_WINDOW_CYCLES`] before it, or one whose fault `book`
    /// holds, so the node serves it as long as it keeps the fault. Never
    /// for evidence from the network.
    pub fn insert_stored(
        &mut self,
        e: Evidence,
        grants: &GrantBook,
        current: u32,
        book: &ExclusionBook,
    ) -> Result<bool, EvidenceError> {
        if e.cycle_day() > current || !book.is_void(e.cycle_day(), &e.key_id()) {
            Self::in_range(e.cycle_day(), current)?;
        }
        let slot = (e.key_id(), e.cycle_day());
        if self.by_key_cycle.contains_key(&slot) {
            return Ok(false);
        }
        verify_evidence_with_grants(&e, grants, &self.network_id)?;
        self.by_key_cycle.insert(slot, e);
        Ok(true)
    }

    /// The evidence held for `key_id` and `cycle_day`.
    pub fn get(&self, key_id: &B32, cycle_day: u32) -> Option<&Evidence> {
        self.by_key_cycle.get(&(*key_id, cycle_day))
    }

    pub fn contains(&self, key_id: &B32, cycle_day: u32) -> bool {
        self.by_key_cycle.contains_key(&(*key_id, cycle_day))
    }

    /// Every piece held, ascending `(keyId, cycleDay)`.
    pub fn iter(&self) -> impl Iterator<Item = &Evidence> {
        self.by_key_cycle.values()
    }

    pub fn len(&self) -> usize {
        self.by_key_cycle.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_key_cycle.is_empty()
    }

    /// Drop, at cycle `n`, the evidence the node no longer keeps: a piece
    /// stays while `book` holds its fault (until its incident's `e + length
    /// + 737`, [`ExclusionBook::prune`]), or while it names a cycle that
    /// evidence arriving in `n` can still prove (`n - 730` or later).
    pub fn prune(&mut self, n: u32, book: &ExclusionBook) {
        let h = n.saturating_sub(REPEAT_WINDOW_CYCLES);
        self.by_key_cycle.retain(|(k, c), _| *c >= h || book.is_void(*c, k));
    }
}

/// The certificates a joining node fetched (P53 §8.3), as P53 §13.1
/// ("Joining nodes") reads them: which cycles' certificates could be had,
/// and in which cycles each account is listed as excluded.
///
/// A cycle's certificate lists an account when more than half of the peers
/// asked served a certificate for that cycle that lists it. A peer that
/// served none for that cycle counts as not listing it, and a cid listed
/// twice by one peer counts once. A cycle's certificates could be had when
/// the node asked for that cycle and at least one peer served one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertificateTimeline {
    /// The cycles asked for.
    asked: Range<u32>,
    /// The cycles asked for that no peer served a certificate for.
    missing: BTreeSet<u32>,
    /// For each account, the cycles whose certificate lists it, ascending.
    listed: BTreeMap<B32, BTreeSet<u32>>,
}

impl CertificateTimeline {
    /// `asked` is the cycles the node asked its peers for, at most the
    /// 1,461 + 737 before its first live cycle that P53 §8.3 fetches;
    /// `served` holds one map per peer asked, from each cycle to the
    /// `excludedAccounts` of the certificate that peer served for it. Cycles
    /// outside `asked` are ignored.
    pub fn new(asked: Range<u32>, served: &[BTreeMap<u32, Vec<B32>>]) -> Self {
        let mut had: BTreeSet<u32> = BTreeSet::new();
        let mut count: BTreeMap<(B32, u32), usize> = BTreeMap::new();
        for peer in served {
            for (&cycle, list) in peer.range(asked.clone()) {
                had.insert(cycle);
                let once: BTreeSet<&B32> = list.iter().collect();
                for cid in once {
                    *count.entry((*cid, cycle)).or_default() += 1;
                }
            }
        }
        let mut listed: BTreeMap<B32, BTreeSet<u32>> = BTreeMap::new();
        for ((cid, cycle), n) in count {
            if 2 * n > served.len() {
                listed.entry(cid).or_default().insert(cycle);
            }
        }
        let missing = asked.clone().filter(|n| !had.contains(n)).collect();
        CertificateTimeline { asked, missing, listed }
    }

    /// Whether cycle `n`'s certificates could be had.
    pub fn had(&self, n: u32) -> bool {
        self.asked.contains(&n) && !self.missing.contains(&n)
    }

    /// Whether every cycle of `cycles` could be had.
    pub fn all_had(&self, cycles: Range<u32>) -> bool {
        cycles.is_empty()
            || (self.asked.start <= cycles.start
                && cycles.end <= self.asked.end
                && self.missing.range(cycles).next().is_none())
    }

    /// Whether cycle `n`'s certificate lists `cid`.
    pub fn lists(&self, cid: &B32, n: u32) -> bool {
        self.listed.get(cid).is_some_and(|s| s.contains(&n))
    }

    /// The accounts some certificate lists, ascending.
    pub fn accounts(&self) -> impl Iterator<Item = &B32> {
        self.listed.keys()
    }

    /// The proof cycle of a fault of `cid` naming `named`, synced before
    /// `first_live` (P53 §13.1, "Joining nodes"): `e - 1` for `e` the first
    /// cycle after `named` whose certificate lists the account; if none
    /// does and every certificate from `named + 1` up to `first_live` could
    /// be had, `first_live`; if a certificate before `e` (or before
    /// `first_live`) could not be had, `named`. A fault naming `first_live`
    /// or later is not synced history: `named`.
    pub fn proof_cycle(&self, cid: &B32, named: u32, first_live: u32) -> u32 {
        if named >= first_live {
            return named;
        }
        let from = named + 1;
        match self.listed.get(cid).and_then(|s| s.range(from..first_live).next().copied()) {
            Some(e) if self.all_had(from..e) => e - 1,
            None if self.all_had(from..first_live) => first_live,
            _ => named,
        }
    }

    /// The whole exclusion runs of `cid` before `first_live`, ascending (P53
    /// §13.1, "Ladder step"): maximal runs of cycles whose certificates list
    /// it, where runs separated by fewer than [`RUN_GAP_CYCLES`] cycles are
    /// one run, with the cycle before and the cycle after both had (and so
    /// not listed), the cycle after before `first_live`. Each run's length,
    /// gap cycles included, gives the ladder step whose exclusion length is
    /// nearest to it ([`ladder_step_of_run`]).
    ///
    /// A gap of fewer than 7 cycles is missing certificates, not two
    /// incidents: no peer served those cycles, or most peers did not (a peer
    /// that serves none counts against, P53 §13.1), as in the verifier's
    /// probe S1, where three of five peers lacking one cycle split a 365-cycle
    /// run in two and the joiner took a third ladder step where the network
    /// took a second. One account's exclusions are never that close: an
    /// incident opens only from a fault naming a cycle at or after the
    /// previous end plus the 7-cycle margin, and starts after its proof, so
    /// at least 8 cycles lie between two runs.
    pub fn whole_runs(&self, cid: &B32, first_live: u32) -> Vec<WholeRun> {
        let Some(cycles) = self.listed.get(cid) else { return Vec::new() };
        let mut runs: Vec<Range<u32>> = Vec::new();
        for &n in cycles.range(..first_live) {
            match runs.last_mut() {
                Some(r) if n - r.end < RUN_GAP_CYCLES => r.end = n + 1,
                _ => runs.push(n..n + 1),
            }
        }
        runs.into_iter()
            .filter(|r| r.start > 0 && self.had(r.start - 1) && r.end < first_live && self.had(r.end))
            .map(|r| WholeRun { step: ladder_step_of_run(r.end - r.start), cycles: r })
            .collect()
    }
}

/// Runs of cycles whose certificates list an account, separated by fewer
/// than this many cycles, are one run (P53 §13.1, "Ladder step").
pub const RUN_GAP_CYCLES: u32 = 7;

// Two exclusions of one account are at least JOIN_MARGIN_CYCLES + 1 cycles
// apart, so joining runs across a shorter gap never merges two incidents.
const _: () = assert!(RUN_GAP_CYCLES <= JOIN_MARGIN_CYCLES + 1);

/// A whole exclusion run a joining node's certificates show
/// ([`CertificateTimeline::whole_runs`]): an incident that opened the cycle
/// before the run, whose ladder step the run's length gives, once the book
/// holds a double vote of the account (D162).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WholeRun {
    /// From the first cycle listed to the last, gap cycles included.
    pub cycles: Range<u32>,
    /// The step whose exclusion length is nearest the run's length: 1, 2 or
    /// 3.
    pub step: u8,
}

impl WholeRun {
    /// The incident's proof cycle: the cycle before the run.
    pub fn proven(&self) -> u32 {
        self.cycles.start - 1
    }

    /// The run's length read to the nearest of 30, 365 and 1,461: its
    /// step's exclusion length.
    pub fn length(&self) -> u32 {
        EXCLUSION_LADDER[usize::from(self.step) - 1]
    }
}

/// The ladder step whose exclusion length is nearest to `length`, ties to
/// the lower step: what a whole exclusion run of that many cycles shows
/// (P53 §13.1, "Ladder step": "read to the nearest of 30, 365 and 1,461").
/// Nodes that proved one fault a few cycles apart list it a few cycles
/// apart, so a run can be a few cycles off.
pub fn ladder_step_of_run(length: u32) -> u8 {
    let mut best = 0usize;
    for (i, &l) in EXCLUSION_LADDER.iter().enumerate() {
        if l.abs_diff(length) < EXCLUSION_LADDER[best].abs_diff(length) {
            best = i;
        }
    }
    best as u8 + 1
}

/// One incident: one step on the ladder (D114).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Incident {
    /// `p`: the proof cycle of the fault that opened it, or, for a whole
    /// exclusion run that only certificates show, the cycle before the run.
    pub proven: u32,
    /// The cycle the opening fault names: the lowest cycle named by the
    /// faults proven in cycle `p` that do not belong to an earlier incident;
    /// `p` for an incident that only certificates show. It bounds nothing:
    /// a fault proven later joins this incident whatever cycle before
    /// [`Incident::joins_before`] it names, unless it belongs to an earlier
    /// one, so the incident's faults may name earlier cycles.
    pub first_named: u32,
    /// `e = p + 1`: the first excluded cycle.
    pub starts: u32,
    /// Exclusion length in cycles: the step's, fixed when the incident
    /// opens.
    pub length: u32,
    /// 1, 2 or 3: fixed when the incident opens, from the incidents opened
    /// within the 730 cycles before it (or from a whole run the
    /// certificates show), and never recomputed after a prune (P53 §13.1).
    pub step: u8,
}

impl Incident {
    /// The first cycle after the exclusion: `e + length`.
    pub fn ends(&self) -> u32 {
        self.starts.saturating_add(self.length)
    }

    /// The end plus the 7-cycle margin. A fault naming an earlier cycle
    /// belongs to this incident unless it belongs to an earlier one.
    pub fn joins_before(&self) -> u32 {
        self.ends().saturating_add(JOIN_MARGIN_CYCLES)
    }

    /// `e + length + 737`: the incident and its faults are kept while the
    /// current cycle is before it ([`ExclusionBook::prune`]).
    pub fn kept_until(&self) -> u32 {
        self.joins_before().saturating_add(REPEAT_WINDOW_CYCLES)
    }

    pub fn excludes(&self, n: u32) -> bool {
        self.starts <= n && n < self.ends()
    }
}

/// What a fault is, given every fault held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// It opens an incident: it is the first fault, in processing order,
    /// that names no cycle before an earlier exclusion's end plus the
    /// margin.
    Opened(Incident),
    /// It belongs to an incident opened before it in processing order: the
    /// first whose end plus the margin is after the cycle it names. It
    /// changes nothing but its votes, which are void.
    Joined(Incident),
    /// Ignored: it names a cycle after the one it arrived in.
    AfterCurrent,
    /// Ignored: it names a cycle more than 730 cycles before its proof
    /// cycle, or it arrived before the cycle of the book's last prune.
    TooOld,
}

impl Recorded {
    /// Whether the fault belongs to an incident, which makes its votes void.
    /// Every fault that is not ignored does.
    pub fn belongs(&self) -> bool {
        matches!(self, Recorded::Opened(_) | Recorded::Joined(_))
    }
}

/// What the named cycle shows of the account a fault is attributed to, for
/// the bar of VA8 and for I5's member wallets ([`ExclusionBook::record_with`]).
/// Every node derives both from data it shares with every other: the named
/// cycle's roster and grants, and the TDH of the cycle before it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FaultAccount {
    /// Every keyId of the grant that the named cycle's roster lists for the
    /// account ([`grant_keys_of`]).
    pub grant_keys: Vec<B32>,
    /// The account's member wallets: its cluster in the TDH the named cycle
    /// is weighed with (cycle N-1's `identity_wallets`).
    pub wallets: Vec<Address>,
}

/// The keyIds barred with a fault of account `cid` naming the cycle of
/// `roster` (VA8): every key of the grant(s) the roster lists for the
/// account (its entries' `grantHash`, through `grants`), and the account's
/// keys on the roster itself, ascending. Every node holds the same roster
/// for a cycle it was live in, and the grant a roster entry names is the
/// grant the account resolved to.
pub fn grant_keys_of(roster: &Roster, cid: &B32, grants: &GrantBook) -> Vec<B32> {
    let mut keys: BTreeSet<B32> = BTreeSet::new();
    for e in roster.entries.iter().filter(|e| e.cid == *cid) {
        keys.insert(e.key_id);
        if let Some(g) = grants.get(&e.grant_hash) {
            keys.extend(g.key_ids().iter().copied());
        }
    }
    keys.into_iter().collect()
}

/// One account's faults and incidents.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Account {
    /// Each fault held, `(c, keyId)`, to its proof cycle `p`.
    proof: BTreeMap<(u32, B32), u32>,
    /// VA8 (D144): for each fault held, `(c, keyId)`, the keyIds of the grant
    /// that cycle `c`'s roster lists for the account. Each is barred for the
    /// account from the start `e` of the incident the fault belongs to.
    bars: BTreeMap<(u32, B32), BTreeSet<B32>>,
    /// The bars of faults a prune removed: keyId to the first cycle it is
    /// barred in. Bars are for good: never pruned.
    kept_bars: BTreeMap<B32, u32>,
    /// I5 (G11): the account's member wallets, as the faults recorded them.
    members: BTreeSet<Address>,
    /// The same faults in processing order, `(p, c, keyId)`.
    order: BTreeSet<(u32, u32, B32)>,
    /// For a joining node, each whole exclusion run its certificates show:
    /// the cycle before the run, to the ladder step its length gives. Each
    /// is taken as a fault proven in that cycle that names it, after every
    /// real fault of that cycle; it voids nothing.
    shown: BTreeMap<u32, u8>,
    /// Ascending by proof cycle. Their ends, and their ends plus the
    /// margin, ascend too: an incident opens only from a fault naming a
    /// cycle at or after every earlier end plus the margin.
    incidents: Vec<Incident>,
    /// Whether the book has held a fault of the account (D162). Until it
    /// has, the incidents of the runs `shown` are the certificates' word
    /// alone, and the book shows none of them: they exclude nothing and are
    /// not the account's incidents ([`ExclusionBook::incidents`]). From the
    /// first fault on they count, as P53 §13.1's "Ladder step" reads them.
    evidenced: bool,
}

impl Account {
    /// The end plus the margin of the last incident opened before cycle
    /// `p`, or 0: a fault proven at `p` naming an earlier cycle joins an
    /// earlier incident.
    fn joins_before(&self, p: u32) -> u32 {
        let i = self.incidents.partition_point(|x| x.proven < p);
        if i == 0 {
            0
        } else {
            self.incidents[i - 1].joins_before()
        }
    }

    /// The first fault proven in cycle `p`, in processing order, naming
    /// `from` or a later cycle.
    fn first_in(&self, p: u32, from: u32) -> Option<(u32, B32)> {
        self.order.range((p, from, KEY_MIN)..=(p, u32::MAX, KEY_MAX)).next().map(|&(_, c, k)| (c, k))
    }

    /// The cycle named by what opens an incident at `p`, if anything does,
    /// with `bar` the end plus the margin of the last incident before `p`:
    /// the first fault proven at `p` naming `bar` or later, else a whole
    /// run shown from `p + 1`, if `p` is not before `bar`.
    fn opener(&self, p: u32, bar: u32) -> Option<u32> {
        match self.first_in(p, bar) {
            Some((c, _)) => Some(c),
            None => (p >= bar && self.shown.contains_key(&p)).then_some(p),
        }
    }

    /// A new incident at `p`, opened by a fault naming `c`: its step is the
    /// one a whole run shown from `p + 1` gives, or else the ladder over the
    /// incidents before it.
    fn open(&self, p: u32, c: u32) -> Incident {
        let step = match self.shown.get(&p) {
            Some(&s) => s as usize,
            None => {
                let prior = self.incidents.iter().rev().take_while(|i| p - i.proven <= REPEAT_WINDOW_CYCLES).count();
                (prior + 1).min(EXCLUSION_LADDER.len())
            }
        };
        Incident {
            proven: p,
            first_named: c,
            starts: p.saturating_add(1),
            length: EXCLUSION_LADDER[step - 1],
            step: step as u8,
        }
    }

    /// The first proof cycle at or after `q` with a fault or a shown run.
    fn next_proof(&self, q: u32) -> Option<u32> {
        let fault = self.order.range((q, 0, KEY_MIN)..).next().map(|&(p, _, _)| p);
        let shown = self.shown.range(q..).next().map(|(&p, _)| p);
        match (fault, shown) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Recompute the incidents opened at proof cycle `from` or later; none
    /// before `from` depends on them. A cycle opens an incident if one of its
    /// faults names a cycle at or after the end plus the margin of the last
    /// incident before it, or if a whole run is shown from the next cycle.
    /// The cycles before that bar are skipped: their faults and shown runs
    /// name no later cycle than their own.
    ///
    /// `from` is a proof cycle the book takes, never one before its last
    /// prune ([`ExclusionBook::record`]), so the incidents a prune kept with
    /// their recorded steps are never recomputed (P53 §13.1).
    fn rederive(&mut self, from: u32) {
        let keep = self.incidents.partition_point(|i| i.proven < from);
        self.incidents.truncate(keep);
        let mut q = from;
        while let Some(p) = self.next_proof(q) {
            let bar = self.incidents.last().map_or(0, |i| i.joins_before());
            if let Some(c) = self.opener(p, bar) {
                let inc = self.open(p, c);
                self.incidents.push(inc);
            }
            let bar = self.incidents.last().map_or(0, |i| i.joins_before());
            match p.checked_add(1) {
                Some(next) => q = next.max(bar),
                None => break,
            }
        }
    }

    /// Add the fault proven at `p` that names `c`, already in `proof` and
    /// `order`, to the incidents.
    fn add(&mut self, p: u32, c: u32) {
        if c < self.joins_before(p) {
            // It joins an earlier incident and changes nothing.
            return;
        }
        let i = self.incidents.partition_point(|x| x.proven < p);
        match self.incidents.get_mut(i) {
            // The cycle's incident exists: the fault joins it, or opens it if
            // it now comes first.
            Some(inc) if inc.proven == p => inc.first_named = inc.first_named.min(c),
            // It opens an incident after every other. Every fault held that
            // is proven later names a cycle before the last bar, and so does
            // every run shown later, so nothing else changes.
            None => {
                let inc = self.open(p, c);
                self.incidents.push(inc);
            }
            // It opens an incident before others, which may change.
            Some(_) => self.rederive(p),
        }
    }

    /// What the held fault `(c, keyId)`, proven at `p`, is: it belongs to
    /// the first incident whose end plus the margin is after `c`, which was
    /// opened at `p` or before.
    fn class(&self, p: u32, c: u32, key: &B32) -> Recorded {
        let i = self.incidents.partition_point(|x| x.joins_before() <= c);
        let inc = self.incidents[i];
        if inc.proven == p && self.first_in(p, inc.first_named) == Some((c, *key)) {
            Recorded::Opened(inc)
        } else {
            Recorded::Joined(inc)
        }
    }

    fn is_empty(&self) -> bool {
        self.incidents.is_empty() && self.proof.is_empty() && self.shown.is_empty() && self.kept_bars.is_empty()
    }

    /// The incidents the book shows: none until it has held a fault of the
    /// account (D162, [`Account::evidenced`]).
    fn counted(&self) -> &[Incident] {
        if self.evidenced {
            &self.incidents
        } else {
            &[]
        }
    }

    /// The first cycle `key` is barred in for this account (VA8): the start
    /// `e` of the incident each held fault that bars it belongs to, or the
    /// cycle kept when that fault was pruned; the earliest of them.
    fn barred_from(&self, key: &B32) -> Option<u32> {
        let mut first = self.kept_bars.get(key).copied();
        for (&(c, k), keys) in &self.bars {
            if !keys.contains(key) {
                continue;
            }
            let Some(&p) = self.proof.get(&(c, k)) else { continue };
            if let Recorded::Opened(i) | Recorded::Joined(i) = self.class(p, c, &k) {
                first = Some(first.map_or(i.starts, |f| f.min(i.starts)));
            }
        }
        first
    }

    /// How many keys the account's bars name, counted per fault: it grows
    /// with every bar recorded (the node re-resolves when it changes).
    fn bar_count(&self) -> usize {
        self.bars.values().map(BTreeSet::len).sum::<usize>() + self.kept_bars.len()
    }
}

/// Every account's proven faults, and what they give: incidents, exclusions
/// and void votes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExclusionBook {
    /// The node's first live cycle: evidence that arrives before it is
    /// rebuilt history.
    first_live: u32,
    /// The certificates a joining node fetched, which time its rebuilt
    /// evidence; `None` if it has none.
    certificates: Option<CertificateTimeline>,
    /// The cycle of the last prune: evidence arriving before it is refused
    /// ([`Self::prune`]).
    pruned_at: u32,
    accounts: BTreeMap<B32, Account>,
    /// `(cycle, keyId, cid)` of every fault held; every one belongs to an
    /// incident.
    void: BTreeSet<(u32, B32, B32)>,
    /// I5 (G11): each member wallet the faults recorded, to the accounts it
    /// belonged to. An identity holding one of these wallets carries those
    /// accounts' exclusions and bars.
    by_wallet: BTreeMap<Address, BTreeSet<B32>>,
}

impl ExclusionBook {
    /// A book for a node live from the start: no evidence is rebuilt
    /// history.
    pub fn new() -> Self {
        ExclusionBook::default()
    }

    /// A book for a node whose first live cycle is `first_live` and that
    /// could have no certificates: evidence that arrives before it takes `p`
    /// = the cycle it names (P53 §13.1, "Joining nodes": no certificates).
    pub fn with_first_live_cycle(first_live: u32) -> Self {
        ExclusionBook { first_live, ..ExclusionBook::default() }
    }

    /// A book for a node whose first live cycle is `first_live`, which reads
    /// the timing of evidence that arrives before it from the certificates
    /// it fetched (P53 §13.1, "Joining nodes"; [`Self::proof_of`]). Every
    /// whole exclusion run those certificates show before `first_live`
    /// ([`CertificateTimeline::whole_runs`], which joins runs fewer than 7
    /// cycles apart) is an incident at the cycle before it, with the ladder
    /// step its length gives, even if the evidence it counted was pruned:
    /// synced faults timed into it belong to it, and the ladder of later
    /// incidents counts it.
    ///
    /// Evidence first (D162): the runs of an account count only once a
    /// fault of that account is recorded, its double vote checked by the
    /// node against the named cycle's roster. Until then the account is not
    /// excluded and has no incidents here, whatever the certificates list.
    pub fn joining(first_live: u32, certificates: CertificateTimeline) -> Self {
        let mut accounts: BTreeMap<B32, Account> = BTreeMap::new();
        for cid in certificates.accounts() {
            for run in certificates.whole_runs(cid, first_live) {
                accounts.entry(*cid).or_default().shown.insert(run.proven(), run.step);
            }
        }
        for acct in accounts.values_mut() {
            acct.rederive(0);
        }
        ExclusionBook { first_live, certificates: Some(certificates), accounts, ..ExclusionBook::default() }
    }

    pub fn first_live_cycle(&self) -> u32 {
        self.first_live
    }

    /// The proof cycle a fault of `cid` naming `cycle`, whose evidence
    /// reached this node in `arrival`, takes (P53 §13.1): `arrival` from the
    /// first live cycle on; before it, per fault, from the certificates
    /// ([`CertificateTimeline::proof_cycle`]), or `cycle` if the node has
    /// none. `cycle` is at most `arrival`.
    pub fn proof_of(&self, cid: &B32, cycle: u32, arrival: u32) -> u32 {
        if arrival >= self.first_live {
            return arrival;
        }
        match &self.certificates {
            Some(t) => t.proof_cycle(cid, cycle, self.first_live),
            None => cycle,
        }
    }

    /// Record a proven double vote by key `key_id` of account `cid` (one of
    /// [`fault_accounts`]) that names `cycle`, whose evidence reached this
    /// node in cycle `arrival`. Its proof cycle is [`Self::proof_of`].
    /// Recording the same fault again keeps the earliest proof cycle. Returns
    /// what the fault is given every fault held. Recording a fault can
    /// change which fault of its proof cycle opens that cycle's incident,
    /// and a fault proven before others can change their incidents, so
    /// callers read the book, not a log of these results.
    ///
    /// A call costs a few lookups, except one that opens an incident before
    /// an incident already held (evidence recorded out of order), which
    /// recomputes the incidents after it, one step per later proof cycle
    /// held.
    pub fn record(&mut self, cid: B32, key_id: B32, cycle: u32, arrival: u32) -> Recorded {
        if cycle > arrival {
            return Recorded::AfterCurrent;
        }
        if arrival < self.pruned_at {
            return Recorded::TooOld;
        }
        let p = self.proof_of(&cid, cycle, arrival);
        if p - cycle > REPEAT_WINDOW_CYCLES {
            return Recorded::TooOld;
        }
        // The incidents opened before the last prune keep their recorded
        // step and length (P53 §13.1): a fault proven before it could make
        // `Account::rederive` recompute them without the pruned ones. From
        // the first live cycle on, `p` is the arrival, so the check above
        // already refuses such a fault; this keeps the guarantee here.
        if p < self.pruned_at {
            return Recorded::TooOld;
        }
        let acct = self.accounts.entry(cid).or_default();
        acct.evidenced = true;
        match acct.proof.get(&(cycle, key_id)).copied() {
            Some(q) if q <= p => {}
            Some(q) => {
                // The same fault, proven earlier than held.
                acct.order.remove(&(q, cycle, key_id));
                acct.proof.insert((cycle, key_id), p);
                acct.order.insert((p, cycle, key_id));
                acct.rederive(p);
            }
            None => {
                acct.proof.insert((cycle, key_id), p);
                acct.order.insert((p, cycle, key_id));
                self.void.insert((cycle, key_id, cid));
                acct.add(p, cycle);
            }
        }
        let q = acct.proof[&(cycle, key_id)];
        acct.class(q, cycle, &key_id)
    }

    /// [`Self::record`], with what the named cycle shows of the account
    /// (`FaultAccount`): a fault that belongs to an incident bars the keys
    /// of the account's grant in that cycle (VA8) and records the account's
    /// member wallets (I5). A fault the book ignores records neither.
    pub fn record_with(&mut self, cid: B32, key_id: B32, cycle: u32, arrival: u32, account: &FaultAccount) -> Recorded {
        let r = self.record(cid, key_id, cycle, arrival);
        if !r.belongs() {
            return r;
        }
        let Some(acct) = self.accounts.get_mut(&cid) else { return r };
        if !account.grant_keys.is_empty() {
            acct.bars.entry((cycle, key_id)).or_default().extend(account.grant_keys.iter().copied());
        }
        for w in &account.wallets {
            acct.members.insert(*w);
            self.by_wallet.entry(*w).or_default().insert(cid);
        }
        r
    }

    /// `cid` and every account with a member wallet among `wallets`: those
    /// whose exclusions and bars an identity `(cid, wallets)` carries (I5).
    fn carried(&self, cid: &B32, wallets: &[Address]) -> BTreeSet<B32> {
        let mut out: BTreeSet<B32> = wallets.iter().filter_map(|w| self.by_wallet.get(w)).flatten().copied().collect();
        out.insert(*cid);
        out
    }

    /// Whether the identity `cid`, with member wallets `wallets` (its cycle
    /// N-1 cluster), is excluded in cycle `n`: its own account is, or an
    /// account with a member wallet among `wallets` is (I5, G11: an
    /// exclusion follows the account's wallets, so a consolidation change
    /// cannot escape it).
    pub fn excludes(&self, cid: &B32, wallets: &[Address], n: u32) -> bool {
        self.is_excluded(cid, n) || self.carried(cid, wallets).iter().any(|a| self.is_excluded(a, n))
    }

    /// Whether `key_id` is barred for the identity `(cid, wallets)` in cycle
    /// `n` (VA8, D144): it was in the grant that a fault's named cycle listed
    /// for the identity's account, or for an account it carries (I5), and
    /// `n` is at or after the start of that fault's incident. A barred key is
    /// invalid for the identity like a pooled key (P53 §5.3): an account
    /// returns from exclusion only with a new grant of keys never in the
    /// excluded grant. Bars are for good.
    pub fn is_barred(&self, cid: &B32, wallets: &[Address], key_id: &B32, n: u32) -> bool {
        self.carried(cid, wallets)
            .iter()
            .filter_map(|a| self.accounts.get(a))
            .any(|acct| acct.barred_from(key_id).is_some_and(|from| from <= n))
    }

    /// The identities of `identities` (cid to its member wallets) excluded in
    /// cycle `n` through an account they carry (I5), not by their own cid,
    /// ascending.
    pub fn carried_exclusions(&self, identities: &BTreeMap<B32, Vec<Address>>, n: u32) -> Vec<B32> {
        if self.by_wallet.is_empty() {
            return Vec::new();
        }
        identities
            .iter()
            .filter(|(cid, wallets)| !self.is_excluded(cid, n) && self.excludes(cid, wallets, n))
            .map(|(cid, _)| *cid)
            .collect()
    }

    /// A count that changes with every bar recorded (VA8): a resolution built
    /// with this book may be out of date when it changes.
    pub fn bar_count(&self) -> usize {
        self.accounts.values().map(Account::bar_count).sum()
    }

    /// What a held fault is, given every fault held. `None` if the book does
    /// not hold it: never recorded, ignored, or pruned.
    pub fn fault(&self, cid: &B32, cycle: u32, key_id: &B32) -> Option<Recorded> {
        let acct = self.accounts.get(cid)?;
        let p = *acct.proof.get(&(cycle, *key_id))?;
        Some(acct.class(p, cycle, key_id))
    }

    /// The proof cycle of a held fault: the earliest it was recorded with.
    pub fn proof_cycle(&self, cid: &B32, cycle: u32, key_id: &B32) -> Option<u32> {
        self.accounts.get(cid)?.proof.get(&(cycle, *key_id)).copied()
    }

    /// Whether account `cid` is excluded in cycle `n`. Never for an account
    /// whose fault the book has not held: the runs a joining node's
    /// certificates show exclude no one alone (D162).
    pub fn is_excluded(&self, cid: &B32, n: u32) -> bool {
        self.accounts.get(cid).is_some_and(|a| a.counted().iter().any(|i| i.excludes(n)))
    }

    /// The accounts excluded in cycle `n`, ascending.
    pub fn excluded_at(&self, n: u32) -> Vec<B32> {
        self.accounts.iter().filter(|(_, a)| a.counted().iter().any(|i| i.excludes(n))).map(|(c, _)| *c).collect()
    }

    /// Whether `key_id`'s votes for `cycle` are void: the book holds a fault
    /// of the key naming that cycle, and every held fault belongs to an
    /// incident.
    pub fn is_void(&self, cycle: u32, key_id: &B32) -> bool {
        self.void.range((cycle, *key_id, KEY_MIN)..=(cycle, *key_id, KEY_MAX)).next().is_some()
    }

    /// An account's incidents, ascending by proof cycle: none until the
    /// book has held a fault of it (D162).
    pub fn incidents(&self, cid: &B32) -> &[Incident] {
        self.accounts.get(cid).map(Account::counted).unwrap_or(&[])
    }

    /// Prune at cycle `n`, the node's current cycle (P53 §13.1, "Offense
    /// history"). An incident and its faults are kept until cycle `e +
    /// length + 737` ([`Incident::kept_until`]), 730 cycles after the margin
    /// that follows the exclusion, and dropped once `n` reaches it, never
    /// sooner. Its faults are those naming a cycle before its end plus the
    /// margin, and not before the previous incident's; a whole run the
    /// certificates showed goes with its incident.
    ///
    /// A prune changes no result except that the dropped faults' votes are
    /// no longer void. Evidence that arrives in `n` or later names a cycle
    /// at or after `n - 730`, so at or after the dropped incident's end plus
    /// the margin: it would not have joined it. An incident opened at `n` or
    /// later is more than 730 cycles after the dropped one, which its ladder
    /// would not have counted. Evidence recorded later with an arrival, or a
    /// proof cycle, before `n` is refused ([`Recorded::TooOld`]).
    ///
    /// A prune removes evidence and expired incidents, never the record of
    /// an incident it keeps: a kept incident's step and length stay those it
    /// opened with, even when its step counted an incident dropped here, and
    /// nothing recomputes it from the evidence left (P53 §13.1; the module
    /// documentation's 298-cycle example).
    ///
    /// Before its first live cycle a node prunes nothing: rebuilt evidence
    /// can take any earlier cycle as its proof.
    pub fn prune(&mut self, n: u32) {
        if n < self.first_live || n <= self.pruned_at {
            return;
        }
        self.pruned_at = n;
        let cids: Vec<B32> = self.accounts.keys().copied().collect();
        for cid in cids {
            let Some(acct) = self.accounts.get_mut(&cid) else { continue };
            let cut = acct.incidents.partition_point(|i| i.kept_until() <= n);
            if cut == 0 {
                continue;
            }
            let bar = acct.incidents[cut - 1].joins_before();
            let old: Vec<((u32, B32), u32)> = acct.proof.range(..(bar, KEY_MIN)).map(|(&f, &p)| (f, p)).collect();
            for ((c, k), p) in old {
                // The fault goes; its bars stay, from its incident's start
                // (VA8: for good).
                if let Some(keys) = acct.bars.remove(&(c, k)) {
                    if let Recorded::Opened(i) | Recorded::Joined(i) = acct.class(p, c, &k) {
                        for key in keys {
                            let from = acct.kept_bars.entry(key).or_insert(i.starts);
                            *from = (*from).min(i.starts);
                        }
                    }
                }
                acct.proof.remove(&(c, k));
                acct.order.remove(&(p, c, k));
                self.void.remove(&(c, k, cid));
            }
            acct.shown = acct.shown.split_off(&bar);
            acct.incidents.drain(..cut);
            if acct.is_empty() {
                // Nothing kept: no exclusion and no bar for its wallets to
                // carry.
                if let Some(gone) = self.accounts.remove(&cid) {
                    for w in &gone.members {
                        if let Some(set) = self.by_wallet.get_mut(w) {
                            set.remove(&cid);
                            if set.is_empty() {
                                self.by_wallet.remove(w);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: B32 = [0xa; 32];
    const K1: B32 = [1; 32];
    const K2: B32 = [2; 32];
    const K3: B32 = [3; 32];

    #[test]
    fn bars_outlive_a_prune_and_wallets_go_with_an_empty_account() {
        let (w1, w2, w3) = (Address([1; 20]), Address([2; 20]), Address([3; 20]));
        let b_cid: B32 = [0xb; 32];
        let mut b = ExclusionBook::new();
        // A: its grant's keys K1, K2 barred; B: wallets only, no bar.
        let fa = FaultAccount { grant_keys: vec![K1, K2], wallets: vec![w1, w2] };
        assert!(b.record_with(A, K1, 100, 100, &fa).belongs());
        let fb = FaultAccount { grant_keys: vec![], wallets: vec![w3] };
        assert!(b.record_with(b_cid, K3, 100, 100, &fb).belongs());
        // A new identity holding w2 carries A's exclusion and bars.
        let c: B32 = [0xc; 32];
        assert!(b.excludes(&c, &[w2], 101) && !b.excludes(&c, &[w2], 131));
        assert!(b.is_barred(&c, &[w2], &K2, 500) && !b.is_barred(&c, &[w2], &K2, 100));
        let ids: BTreeMap<B32, Vec<Address>> = [(c, vec![w2]), ([0xd; 32], vec![w3])].into_iter().collect();
        assert_eq!(b.carried_exclusions(&ids, 110), vec![c, [0xd; 32]]);
        // Pruned at the incidents' last kept cycle: A keeps its bars (and
        // the wallets they follow); B is gone with its wallets.
        let kept = b.incidents(&A)[0].kept_until();
        b.prune(kept);
        assert!(b.incidents(&A).is_empty() && b.incidents(&b_cid).is_empty());
        assert!(b.is_barred(&A, &[], &K1, kept + 1) && b.is_barred(&c, &[w1], &K2, kept + 1));
        assert!(!b.excludes(&c, &[w3], kept + 1));
        assert_eq!(b.carried_exclusions(&ids, kept + 1), Vec::<B32>::new());
        assert!(!b.by_wallet.contains_key(&w3) && b.by_wallet.contains_key(&w1));
        // The record of a plain `record` carries no bar.
        let mut plain = ExclusionBook::new();
        plain.record(A, K1, 100, 100);
        assert!(!plain.is_barred(&A, &[w1], &K1, 500));
        assert_eq!(plain.bar_count(), 0);
    }

    #[test]
    fn a_fault_is_timed_by_its_proof() {
        let mut b = ExclusionBook::new();
        // A double vote for cycle 100 whose evidence arrives in 102: the
        // incident opens at p = 102 and excludes from 103.
        let r = b.record(A, K1, 100, 102);
        assert_eq!(r, Recorded::Opened(Incident { proven: 102, first_named: 100, starts: 103, length: 30, step: 1 }));
        assert!(!b.is_excluded(&A, 102));
        assert!(b.is_excluded(&A, 103) && b.is_excluded(&A, 132) && !b.is_excluded(&A, 133));
        assert!(b.is_void(100, &K1) && !b.is_void(100, &K2) && !b.is_void(102, &K1));
        assert_eq!(b.excluded_at(110), vec![A]);
    }

    /// Faults proven in the incident's cycle or during its exclusion name a
    /// cycle before its end: they join it, whichever key signed them.
    #[test]
    fn one_incident_for_everything_before_its_end() {
        let mut b = ExclusionBook::new();
        assert!(matches!(b.record(A, K1, 100, 102), Recorded::Opened(i) if i.starts == 103));
        assert!(matches!(b.record(A, K2, 100, 102), Recorded::Joined(_)));
        assert!(matches!(b.record(A, K1, 102, 102), Recorded::Joined(_)));
        // Within the cycle the faults are taken by (named cycle, keyId): the
        // one naming 40, recorded last, now opens the incident.
        assert!(matches!(b.record(A, K3, 40, 102), Recorded::Opened(_)));
        // Proven during the exclusion, naming any cycle before its end.
        assert!(matches!(b.record(A, K2, 120, 125), Recorded::Joined(_)));
        assert!(matches!(b.record(A, K3, 10, 130), Recorded::Joined(_)));
        assert_eq!(b.incidents(&A).len(), 1);
        let i = b.incidents(&A)[0];
        assert_eq!((i.proven, i.first_named, i.starts, i.step), (102, 40, 103, 1));
        assert_eq!(b.fault(&A, 40, &K3), Some(Recorded::Opened(i)));
        assert_eq!(b.fault(&A, 100, &K1), Some(Recorded::Joined(i)));
        assert_eq!(b.fault(&A, 10, &K3), Some(Recorded::Joined(i)));
        // Every fault in it voids its votes.
        for (c, k) in [(40, K3), (100, K1), (100, K2), (102, K1), (120, K2), (10, K3)] {
            assert!(b.is_void(c, &k), "{} {}", c, k[0]);
        }
    }

    /// The margin: the incident proven at 102 ends at 133; faults naming 133
    /// to 139 still join it and void their votes, and 140 opens the next.
    #[test]
    fn the_margin_joins_seven_cycles_after_the_end() {
        let mut b = ExclusionBook::new();
        let Recorded::Opened(i) = b.record(A, K1, 100, 102) else { panic!() };
        assert_eq!((i.ends(), i.joins_before(), i.kept_until()), (133, 140, 870));
        for c in 133..140 {
            assert_eq!(b.record(A, K2, c, 150), Recorded::Joined(i), "{}", c);
            assert!(b.is_void(c, &K2));
        }
        assert!(matches!(b.record(A, K2, 140, 150), Recorded::Opened(j) if j.proven == 150 && j.step == 2));
    }

    #[test]
    fn evidence_after_the_current_cycle_or_older_than_730_is_ignored() {
        let mut b = ExclusionBook::new();
        assert_eq!(b.record(A, K1, 101, 100), Recorded::AfterCurrent);
        assert_eq!(b.record(A, K1, 100, 831), Recorded::TooOld);
        assert!(b.incidents(&A).is_empty() && !b.is_void(100, &K1) && !b.is_void(101, &K1));
        assert_eq!(b.fault(&A, 100, &K1), None);
        // Exactly 730 cycles before p still counts.
        assert!(matches!(b.record(A, K1, 101, 831), Recorded::Opened(i) if i.starts == 832));
        // Ignored evidence does not hold back a valid copy: the same fault
        // arriving in its own cycle is proven there.
        let mut b = ExclusionBook::new();
        assert_eq!(b.record(A, K2, 50, 49), Recorded::AfterCurrent);
        assert!(matches!(b.record(A, K2, 50, 50), Recorded::Opened(i) if i.proven == 50));
    }

    #[test]
    fn ladder_30_365_1461() {
        let mut b = ExclusionBook::new();
        let Recorded::Opened(i1) = b.record(A, K1, 100, 100) else { panic!() };
        assert_eq!((i1.step, i1.length), (1, 30));
        let Recorded::Opened(i2) = b.record(A, K1, 200, 200) else { panic!() };
        assert_eq!((i2.step, i2.length, i2.starts), (2, 365, 201));
        let Recorded::Opened(i3) = b.record(A, K2, 600, 600) else { panic!() };
        assert_eq!((i3.step, i3.length), (3, 1_461));
        // Long after, the history window has passed: a first incident again.
        let c = i3.ends() + 800;
        let Recorded::Opened(i4) = b.record(A, K2, c, c) else { panic!() };
        assert_eq!((i4.step, i4.length), (1, 30));
    }

    /// The reading of D113's "third": earlier incidents opened within the
    /// 730 cycles before this one, not a chain of incidents each within 730
    /// cycles of the previous.
    #[test]
    fn ladder_reads_the_730_cycle_history() {
        let mut b = ExclusionBook::new();
        b.record(A, K1, 0, 0);
        b.record(A, K1, 700, 700);
        let Recorded::Opened(i) = b.record(A, K1, 1_400, 1_400) else { panic!() };
        assert_eq!((i.step, i.length), (2, 365));
        let mut b = ExclusionBook::new();
        b.record(A, K1, 0, 0);
        b.record(A, K1, 40, 40);
        let Recorded::Opened(i3) = b.record(A, K1, 730, 730) else { panic!() };
        assert_eq!((i3.step, i3.length), (3, 1_461));
        // Opened 731 cycles apart: a first incident again; 730: a second.
        let mut b = ExclusionBook::new();
        b.record(A, K1, 100, 100);
        assert!(matches!(b.record(A, K1, 831, 831), Recorded::Opened(i) if i.step == 1));
        let mut b = ExclusionBook::new();
        b.record(A, K1, 100, 100);
        assert!(matches!(b.record(A, K1, 830, 830), Recorded::Opened(i) if i.step == 2));
    }

    /// The ladder counts proof cycles, not named ones.
    #[test]
    fn the_ladder_counts_proof_cycles() {
        let mut b = ExclusionBook::new();
        b.record(A, K1, 100, 100);
        // Names 200, 100 cycles after the first incident's cycle, but is
        // proven at 900, 800 cycles after it: a first step.
        let Recorded::Opened(i) = b.record(A, K2, 200, 900) else { panic!() };
        assert_eq!((i.proven, i.first_named, i.step, i.length), (900, 200, 1, 30));
    }

    /// A majority of the peers asked, per account and cycle; a peer that
    /// served nothing for a cycle counts against. Cycles no peer served, or
    /// not asked for, could not be had.
    #[test]
    fn timeline_by_majority() {
        let peer =
            |v: &[(u32, &[B32])]| -> BTreeMap<u32, Vec<B32>> { v.iter().map(|(c, l)| (*c, l.to_vec())).collect() };
        let b = [0xb; 32];
        let served = vec![
            peer(&[(101, &[A]), (102, &[A, b]), (103, &[A, A])]),
            peer(&[(102, &[A]), (103, &[A, b])]),
            peer(&[(101, &[A]), (103, &[A, b])]),
            peer(&[(100, &[A, b])]),
            peer(&[]),
        ];
        // A: 101 and 102 have 2 of 5, 103 has 3 (a duplicate counts once);
        // b: at most 2 of 5 in any cycle, never a majority.
        let t = CertificateTimeline::new(90..110, &served);
        assert_eq!(t.accounts().collect::<Vec<_>>(), vec![&A]);
        assert!(t.lists(&A, 103) && !t.lists(&A, 102) && !t.lists(&b, 103));
        assert!(t.had(100) && t.had(103) && !t.had(99) && !t.had(104) && !t.had(200));
        assert!(t.all_had(100..104) && !t.all_had(99..104) && t.all_had(5..5));
        // A cycle outside the range asked is ignored.
        assert!(!CertificateTimeline::new(90..103, &served).lists(&A, 103));
        let none = CertificateTimeline::new(0..10, &[]);
        assert!(!none.had(5) && none.all_had(5..5) && !none.all_had(5..6));
    }

    /// Per fault: `e - 1` for the first listed cycle after the named one;
    /// the first live cycle if every certificate up to it was had and none
    /// lists the account; the named cycle if one before was not had.
    #[test]
    fn proof_cycle_per_fault() {
        let listed = |n: u32| (110..140).contains(&n) || (300..665).contains(&n);
        let served: Vec<BTreeMap<u32, Vec<B32>>> =
            vec![(50..900).filter(|&n| n != 700).map(|n| (n, if listed(n) { vec![A] } else { vec![] })).collect()];
        let t = CertificateTimeline::new(0..900, &served);
        assert_eq!(t.proof_cycle(&A, 100, 900), 109);
        assert_eq!(t.proof_cycle(&A, 109, 900), 109);
        assert_eq!(t.proof_cycle(&A, 140, 900), 299);
        // Inside a run: the next cycle.
        assert_eq!(t.proof_cycle(&A, 120, 900), 120);
        assert_eq!(t.proof_cycle(&A, 665, 900), 665); // 700 was not had
        assert_eq!(t.proof_cycle(&A, 700, 900), 900);
        assert_eq!(t.proof_cycle(&A, 40, 900), 40); // 41-49 were not had
        assert_eq!(t.proof_cycle(&[0xb; 32], 800, 900), 900);
        assert_eq!(t.proof_cycle(&A, 899, 900), 900);
        // Whole runs: 110-139 and 300-664, before and after both had.
        assert_eq!(cycles(t.whole_runs(&A, 900)), vec![110..140, 300..665]);
        assert_eq!(cycles(t.whole_runs(&A, 664)), vec![110..140]);
        let t = CertificateTimeline::new(111..900, &served);
        assert_eq!(cycles(t.whole_runs(&A, 900)), vec![300..665]);
    }

    fn cycles(runs: Vec<WholeRun>) -> Vec<Range<u32>> {
        runs.into_iter().map(|r| r.cycles).collect()
    }

    #[test]
    fn a_run_shows_the_nearest_step() {
        let steps: Vec<u8> =
            [0, 30, 31, 197, 198, 365, 362, 912, 913, 914, 1_461, 5_000].map(ladder_step_of_run).into();
        assert_eq!(steps, vec![1, 1, 1, 1, 2, 2, 2, 2, 2, 3, 3, 3]);
        let run = |len: u32| WholeRun { cycles: 10..10 + len, step: ladder_step_of_run(len) };
        let read: Vec<(u32, u32)> =
            [24, 197, 198, 360, 913, 914, 1_470].map(|l| (run(l).proven(), run(l).length())).into();
        assert_eq!(read, vec![(9, 30), (9, 30), (9, 365), (9, 365), (9, 365), (9, 1_461), (9, 1_461)]);
    }

    /// P53 §13.1 as amended: "Runs separated by fewer than 7 cycles of
    /// missing certificates are one run", and a run's length is read to the
    /// nearest of 30, 365 and 1,461. One peer of three serves every cycle
    /// listing A in 100-129 and 200-564; the other two serve nothing in
    /// the gaps below, so those cycles do not list A. A gap of 1 to 6 cycles
    /// joins the two parts; one of 7 or more does not, so 200-564 is split.
    #[test]
    fn whole_runs_join_across_fewer_than_seven_missing_cycles() {
        let gaps = |gap: Range<u32>| {
            let all: BTreeMap<u32, Vec<B32>> = (0..1_000)
                .map(|n| (n, if (100..130).contains(&n) || (200..565).contains(&n) { vec![A] } else { vec![] }))
                .collect();
            let lacking: BTreeMap<u32, Vec<B32>> =
                all.iter().filter(|(n, _)| !gap.contains(n)).map(|(n, l)| (*n, l.clone())).collect();
            CertificateTimeline::new(0..1_000, &[all, lacking.clone(), lacking])
        };
        for len in 1..=6u32 {
            let t = gaps(300..300 + len);
            assert!(!t.lists(&A, 300) && t.had(300));
            let runs = t.whole_runs(&A, 1_000);
            assert_eq!(cycles(runs.clone()), vec![100..130, 200..565], "gap of {}", len);
            assert_eq!(
                runs.iter().map(|r| (r.proven(), r.step, r.length())).collect::<Vec<_>>(),
                vec![(99, 1, 30), (199, 2, 365)]
            );
        }
        let t = gaps(300..307);
        assert_eq!(cycles(t.whole_runs(&A, 1_000)), vec![100..130, 200..300, 307..565]);
        assert_eq!(t.whole_runs(&A, 1_000).iter().map(|r| r.step).collect::<Vec<_>>(), vec![1, 1, 2]);
        // Cycles no peer served join too: the run around them is whole.
        let one: BTreeMap<u32, Vec<B32>> = (0..1_000)
            .filter(|n| !(400..403).contains(n))
            .map(|n| (n, if (200..565).contains(&n) { vec![A] } else { vec![] }))
            .collect();
        let t = CertificateTimeline::new(0..1_000, &[one]);
        assert!(!t.had(401));
        assert_eq!(cycles(t.whole_runs(&A, 1_000)), vec![200..565]);
        // Two runs 7 cycles apart are two; 6 apart, one, of 30 + 6 + 30.
        let two = |gap: u32| {
            let s: BTreeMap<u32, Vec<B32>> = (0..1_000)
                .map(|n| {
                    (n, if (100..130).contains(&n) || (130 + gap..160 + gap).contains(&n) { vec![A] } else { vec![] })
                })
                .collect();
            CertificateTimeline::new(0..1_000, &[s]).whole_runs(&A, 1_000)
        };
        assert_eq!(cycles(two(7)), vec![100..130, 137..167]);
        assert_eq!(cycles(two(6)), vec![100..166]);
        assert_eq!(two(6)[0].step, 1);
    }

    /// Evidence first (D162): the runs the certificates show are nothing
    /// until the book holds a fault of the account. From then on each whole
    /// run is an incident at the cycle before it, with the step its length
    /// gives, though the evidence it counted is gone; a synced fault timed
    /// into it belongs to it, and later incidents count it.
    #[test]
    fn a_joiner_takes_whole_runs_as_incidents_once_it_holds_a_fault() {
        let listed = |n: u32| (101..131).contains(&n) || (801..1_166).contains(&n);
        let served: Vec<BTreeMap<u32, Vec<B32>>> =
            vec![(0..1_200).map(|n| (n, if listed(n) { vec![A] } else { vec![] })).collect()];
        let b = ExclusionBook::joining(1_200, CertificateTimeline::new(0..1_200, &served));
        assert!(b.incidents(&A).is_empty(), "no fault held: the runs open nothing");
        assert!(!b.is_excluded(&A, 110) && b.excluded_at(1_000).is_empty());
        assert!(!b.is_void(100, &K1) && b.fault(&A, 100, &K1).is_none());
        let mut b = b;
        // Another account's fault changes nothing for A.
        assert!(b.record([0xb; 32], K3, 900, 1_100).belongs());
        assert!(b.incidents(&A).is_empty() && !b.is_excluded(&A, 1_000));
        assert!(matches!(b.record(A, K1, 790, 1_100), Recorded::Opened(i) if (i.proven, i.step) == (800, 2)));
        let st: Vec<(u32, u32, u8)> = b.incidents(&A).iter().map(|i| (i.proven, i.length, i.step)).collect();
        assert_eq!(st, vec![(100, 30, 1), (800, 365, 2)]);
        assert!(b.is_excluded(&A, 110) && b.is_excluded(&A, 1_000));
        assert!(matches!(b.record(A, K1, 1_170, 1_199), Recorded::Joined(i) if i.proven == 800));
        assert!(matches!(b.record(A, K2, 1_190, 1_200), Recorded::Opened(i) if (i.proven, i.step) == (1_200, 2)));
        // A run is dropped with its incident.
        b.prune(1_166 + 737);
        assert_eq!(b.incidents(&A).len(), 1);
    }
}
