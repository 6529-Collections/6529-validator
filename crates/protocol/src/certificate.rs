//! Certificates: assembly, merge, verification and agreement levels
//! (P53 §9.1-§9.4).
//!
//! Every node aggregates; there is no leader. For each root with valid
//! votes, a node builds one certificate against its own Roster_N: per source
//! class, the bitfield of signers, the sum of their slices and the aggregate
//! of their signatures. A cycle with votes for two roots has two
//! certificates, each with `SPLIT`.
//!
//! - **Flags are never copied** (P53 §7.4). Certificates are not signed as
//!   a whole, so every flag is recomputed: `CAP_INACTIVE` from the roster
//!   build, `LATE` and `FINAL` from the window and the time, and `SPLIT`
//!   only from roots this node holds evidence for itself ([`held_roots`]):
//!   valid votes from keys with positive weight on its roster, or
//!   certificates for another root that verified against its roster with
//!   at least one signer that is not void.
//! - **New signers until final** (P53 §9.3). A merge adds signers only
//!   before `close_N + 30 min`; after that it can only keep the local
//!   certificate.
//! - **Void votes leave by subtraction** (P53 §9.3). [`supersede`], and
//!   [`merge`] for both certificates it compares, drop each void signer by
//!   subtracting that signer's own vote from its group's aggregate. A
//!   signer that is not void is never dropped, and no signer is added. If
//!   the node lacks a void signer's vote, it fetches it by sync and keeps
//!   the certificate as it was until then (`NeedVotes`). A group whose
//!   signers are all void needs no vote: it is dropped whole, with nothing
//!   to subtract from, so a certificate whose signers are all void is
//!   dropped without fetching anything. A fetched vote arrives late, so it
//!   is not valid under §7.2: it is held apart from the valid votes, in
//!   [`FetchedVotes`], only if it is a void signer's vote for the root and
//!   class of the certificate it leaves, a certificate that verifies against
//!   the roster, in a group with a signer that is not void, and its
//!   signature verifies against the roster's public key, at most
//!   [`FETCHED_VOTES_PER_KEY`] per key; it is used only to
//!   subtract. A result from which a vote was subtracted is verified before
//!   it is returned.
//! - **Verification trusts no peer roster** (P53 §7.6). A Roster object from
//!   a peer proves nothing about its keys: a forged entry can hold a rogue
//!   key that cancels honest keys in an aggregate. [`verify_with_peer_roster`]
//!   therefore requires, for every key whose bit is set, a held grant that
//!   lists it with a verified possession proof. [`verify_with_local_roster`]
//!   checks against the node's own build, whose keys all came from such
//!   grants. Both run every cheap check before any hashing or pairing: the
//!   local check compares `rosterRoot` and `W` with the build's own and
//!   never rehashes the roster (the security review's M5).
//! - **Signatures that cancel** (the security review's H3). A possession
//!   proof shows that a key's holder knows its secret, which stops rogue
//!   keys, but one holder can register keys whose secrets sum to zero: `pk`
//!   and `-pk` in two grants, or three keys in one. Their votes for one root
//!   and class sum to the point at infinity, which no certificate can carry
//!   (the decoders reject it). No one else can cancel a key, since that
//!   needs its secret, so a group of signatures that sums to infinity holds
//!   only keys of one party that chose to cancel itself. Such a group is
//!   dropped, and a failed group never fails the rest: [`assemble`] drops
//!   it, [`assemble_cycle`] assembles every root on its own, a void signer's
//!   subtraction that leaves such a group drops it, and a merge keeps the
//!   local group of a class whose union would cancel. `validate_grant`
//!   refuses a grant that lists a key with its negation.

use crate::exclusion::ExclusionBook;
use crate::grants::GrantBook;
use crate::messages::{
    bit, bitfield_len, clear_bit, cycle_root, flags, set_bit, set_bits, Certificate, Roster, SignerGroup, Vote,
};
use crate::roster::RosterBuild;
use crate::votes::{AcceptedVote, VoteSet};
use crate::window::Window;
use commit::tdh::CycleHeader;
use keys::bls::{aggregate, fast_aggregate_verify, subtract, PublicKey, Signature};
use keys::digests::{vote_digest, SourceClass};
use keys::B32;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Agreement level of a root (P53 §9.2). D118 removed the draft's
/// INDEPENDENT level: every counted vote checked its data, so independent
/// weight equals signed weight.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// No agreement: reported, not counted.
    Weak,
    /// `2 signedWeight > W`.
    Majority,
    /// `3 signedWeight > 2 W`: the cycle is agreed (VX1's bar).
    Strong,
}

/// P53 §9.2's level, in integers.
pub fn level(signed_weight: u64, w: u64) -> Level {
    let (s, w) = (signed_weight as u128, w as u128);
    if 3 * s > 2 * w {
        Level::Strong
    } else if 2 * s > w {
        Level::Majority
    } else {
        Level::Weak
    }
}

/// Why a certificate could not be built or does not verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertError {
    /// Inputs for different cycles.
    WrongCycle,
    /// `rosterRoot`, `rosterCount` or `W` differ from the roster's.
    RosterMismatch(&'static str),
    /// `weightBasis`, the cycle root of N-1 the weights come from, differs
    /// from the roster's: the certificate's signers hold another day N-1
    /// than the roster's holder. `rosterRoot` hashes the entries alone, so
    /// two nodes whose days N-1 differ can build Roster_N with one root and
    /// two bases.
    WeightBasis,
    /// A bitfield's length, trailing bits or overlap.
    Bitfield(&'static str),
    /// A group's aggregate does not verify.
    Aggregate(SourceClass),
    /// A recomputed total differs from the certificate's.
    Totals(&'static str),
    /// An excluded account has keys on the roster.
    ExcludedOnRoster,
    /// A sum above `uint64`.
    Overflow,
    /// A key whose bit is set has no held grant that lists it with a
    /// verified possession proof (P53 §7.6).
    UnprovenKey(B32),
    /// The cycle's certificates are frozen (P53 §9.3).
    Frozen,
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertError::WrongCycle => f.write_str("cycle mismatch"),
            CertError::RosterMismatch(w) => write!(f, "roster mismatch: {}", w),
            // The words of the Lean model's `.rosterMismatch "weightBasis"`
            // (vectors/sm/certificate/verify.json, `verify/weight-basis`).
            CertError::WeightBasis => f.write_str("roster mismatch: weightBasis"),
            CertError::Bitfield(w) => write!(f, "bitfield: {}", w),
            CertError::Aggregate(c) => write!(f, "aggregate of class {:?} does not verify", c),
            CertError::Totals(w) => write!(f, "{} does not match", w),
            CertError::ExcludedOnRoster => f.write_str("excluded account on the roster"),
            CertError::Overflow => f.write_str("sum overflows uint64"),
            CertError::UnprovenKey(k) => write!(f, "no held grant proves possession of key {}", keys::hex::encode0x(k)),
            CertError::Frozen => f.write_str("the cycle's certificates are frozen"),
        }
    }
}

impl std::error::Error for CertError {}

/// What a node needs to assemble, merge or supersede certificates for
/// cycle N.
#[derive(Clone, Copy, Debug)]
pub struct CertContext<'a> {
    pub network_id: B32,
    pub build: &'a RosterBuild,
    /// `totalTDH` of the N-1 header: the denominator of the public share.
    pub network_tdh: u64,
    /// The cycle's window (P53 §10): gives `LATE`, and with `now` the
    /// `FINAL` flag and whether merges may still add signers.
    pub window: Window,
    /// When this node acts, in Unix seconds.
    pub now: u64,
    pub exclusions: &'a ExclusionBook,
    /// Every root this node holds evidence for itself ([`held_roots`]).
    /// `SPLIT` is set when it holds one other than the certificate's.
    pub held_roots: &'a BTreeSet<B32>,
}

impl CertContext<'_> {
    /// The cycle signs in a later day's window (P53 §10.2).
    pub fn late(&self) -> bool {
        self.window.is_late()
    }

    /// At or after `close + 30 min`: certificates carry `FINAL` (P53 §9.3).
    pub fn is_final(&self) -> bool {
        self.now >= self.window.final_at()
    }

    /// Before `close + 30 min`: merges may still add signers (P53 §9.3).
    pub fn accepts_new_signers(&self) -> bool {
        !self.is_final()
    }

    /// Whether this node holds a root other than `root`.
    fn split(&self, root: &B32, extra: &BTreeSet<B32>) -> bool {
        self.held_roots.iter().chain(extra).any(|r| r != root)
    }
}

fn checked_sum(mut it: impl Iterator<Item = u64>) -> Result<u64, CertError> {
    it.try_fold(0u64, |s, x| s.checked_add(x)).ok_or(CertError::Overflow)
}

/// Fill in every derived field from the groups and the local roster build.
/// No flag comes from anywhere else.
fn finish(
    ctx: &CertContext<'_>,
    header: &CycleHeader,
    mut groups: Vec<SignerGroup>,
    split: bool,
) -> Result<Certificate, CertError> {
    let roster = &ctx.build.roster;
    groups.sort_by_key(|g| g.source_class);
    let mut raw_signed = 0u64;
    let mut accounts = BTreeSet::new();
    for g in groups.iter_mut() {
        let idx = set_bits(&g.bitfield);
        if g.bitfield.len() != bitfield_len(roster.entries.len() as u32)
            || idx.iter().any(|&i| i >= roster.entries.len())
        {
            return Err(CertError::Bitfield("bits beyond the roster"));
        }
        g.weight = checked_sum(idx.iter().map(|&i| roster.entries[i].weight))?;
        for &i in &idx {
            let e = &roster.entries[i];
            raw_signed = raw_signed
                .checked_add(ctx.build.raw_slices.get(&e.key_id).copied().unwrap_or(0))
                .ok_or(CertError::Overflow)?;
            accounts.insert(e.cid);
        }
    }
    let signed_weight = checked_sum(groups.iter().map(|g| g.weight))?;
    let mut f = 0u8;
    if ctx.build.cap_inactive {
        f |= flags::CAP_INACTIVE;
    }
    if ctx.late() {
        f |= flags::LATE;
    }
    if ctx.is_final() {
        f |= flags::FINAL;
    }
    if split {
        f |= flags::SPLIT;
    }
    Ok(Certificate {
        cycle_day: header.cycle_day,
        header: header.clone(),
        weight_basis: roster.weight_basis,
        roster_root: ctx.build.root,
        roster_count: roster.entries.len() as u32,
        w: ctx.build.w,
        groups,
        signed_weight,
        raw_signed_tdh: raw_signed,
        raw_registered_tdh: ctx.build.raw_registered_tdh,
        network_tdh: ctx.network_tdh,
        signing_accounts: accounts.len() as u32,
        flags: f,
        excluded_accounts: ctx.build.excluded.clone(),
    })
}

/// The votes that count: not void, and not from a key with two different
/// votes.
fn countable<'v>(exclusions: &ExclusionBook, votes: &'v VoteSet) -> Vec<&'v AcceptedVote> {
    let equivocators = votes.equivocators();
    votes
        .votes()
        .filter(|v| !equivocators.contains(&v.vote().key_id))
        .filter(|v| !exclusions.is_void(v.vote().cycle_day, &v.vote().key_id))
        .collect()
}

/// The roots with countable votes from keys on the roster, which all have
/// positive weight (P53 §9.2 as amended: a vote from a key off the roster
/// never sets `SPLIT`).
fn vote_roots(build: &RosterBuild, exclusions: &ExclusionBook, votes: &VoteSet) -> BTreeSet<B32> {
    countable(exclusions, votes)
        .iter()
        .filter(|v| build.roster.index_of(&v.vote().key_id).is_some())
        .map(|v| v.vote().cycle_root)
        .collect()
}

/// Every root this node holds evidence for itself, which is what `SPLIT`
/// may rest on (P53 §7.4, §9.2): roots with countable votes from keys with
/// positive weight on its roster, and the roots of certificates for its
/// cycle that verified against its roster ([`verify_with_local_roster`])
/// with at least one signer that is not void. A certificate whose signers
/// are all void splits nothing.
pub fn held_roots(
    build: &RosterBuild,
    exclusions: &ExclusionBook,
    votes: &VoteSet,
    verified: &[Verified],
) -> BTreeSet<B32> {
    let mut roots = vote_roots(build, exclusions, votes);
    for v in verified {
        let mine = v.roster_root == build.root && v.cycle_day == build.cycle_day();
        if mine && v.signers.iter().any(|k| !exclusions.is_void(v.cycle_day, k)) {
            roots.insert(v.cycle_root);
        }
    }
    roots
}

/// Assemble the certificate for `header`'s root from the valid votes held
/// (P53 §9.1). `None` if no roster key signed that root, or if the
/// signatures of every class sum to the point at infinity. `SPLIT` is set if
/// this node holds another root, in `ctx.held_roots` or in `votes`.
///
/// A class whose signatures sum to infinity is left out (see "Signatures
/// that cancel" above): its signers are one party's keys that cancel each
/// other, and a certificate cannot carry the group. The other classes are
/// assembled as usual, so such keys never stop a certificate.
pub fn assemble(
    ctx: &CertContext<'_>,
    header: &CycleHeader,
    votes: &VoteSet,
) -> Result<Option<Certificate>, CertError> {
    let roster = &ctx.build.roster;
    if header.cycle_day != roster.cycle_day || votes.cycle_day != roster.cycle_day {
        return Err(CertError::WrongCycle);
    }
    let root = cycle_root(header, &ctx.network_id);
    let len = bitfield_len(roster.entries.len() as u32);
    let mut by_class: BTreeMap<SourceClass, (Vec<u8>, Vec<Signature>)> = BTreeMap::new();
    for v in countable(ctx.exclusions, votes) {
        if v.vote().cycle_root != root {
            continue;
        }
        let Some(i) = roster.index_of(&v.vote().key_id) else { continue };
        let entry = by_class.entry(v.vote().source_class).or_insert_with(|| (vec![0u8; len], Vec::new()));
        set_bit(&mut entry.0, i);
        entry.1.push(v.vote().signature);
    }
    if by_class.is_empty() {
        return Ok(None);
    }
    let mut groups = Vec::new();
    for (class, (bitfield, sigs)) in by_class {
        let refs: Vec<&Signature> = sigs.iter().collect();
        // The signatures are valid and the list is not empty, so the only
        // failure is a sum at the point at infinity: leave the class out.
        let Ok(agg) = aggregate(&refs) else { continue };
        groups.push(SignerGroup { source_class: class, bitfield, weight: 0, aggregate: agg });
    }
    if groups.is_empty() {
        return Ok(None);
    }
    let split = ctx.split(&root, &vote_roots(ctx.build, ctx.exclusions, votes));
    finish(ctx, header, groups, split).map(Some)
}

/// Assemble one certificate per root with countable votes from roster keys
/// whose header this node holds. Every one sets `SPLIT` when the node holds
/// two or more roots (P53 §9.2); roots whose header this node lacks still
/// count toward `SPLIT`.
///
/// Each root is assembled on its own: a root whose certificate cannot be
/// built is left out and never stops the others (the security review's
/// H3). The only error is [`CertError::WrongCycle`], for a roster or vote
/// set of another cycle, which no root could be assembled from.
pub fn assemble_cycle(
    ctx: &CertContext<'_>,
    headers: &BTreeMap<B32, CycleHeader>,
    votes: &VoteSet,
) -> Result<Vec<Certificate>, CertError> {
    if votes.cycle_day != ctx.build.cycle_day() {
        return Err(CertError::WrongCycle);
    }
    let mut out = Vec::new();
    for root in &vote_roots(ctx.build, ctx.exclusions, votes) {
        let Some(h) = headers.get(root) else { continue };
        // An error is unreachable here (a root names its own header's
        // cycle, and a built roster's weights add up within uint64); a root
        // that failed anyway is left out, not every root.
        if let Ok(Some(c)) = assemble(ctx, h, votes) {
            out.push(c);
        }
    }
    Ok(out)
}

/// What a verification established.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub cycle_day: u32,
    pub cycle_root: B32,
    /// The roster the certificate verified against.
    pub roster_root: B32,
    /// The keyIds whose bits are set, every group, ascending roster index:
    /// callers filter them, e.g. for void votes ([`held_roots`]).
    pub signers: Vec<B32>,
    pub level: Level,
    pub signed_weight: u64,
    /// Signed weight per source class, ascending class (P53 §9.4 step 3).
    pub class_weights: Vec<(SourceClass, u64)>,
    pub signing_accounts: u32,
}

/// Check a certificate against the node's own Roster_N (P53 §9.4). Its keys
/// came from grants this node validated, possession proofs included, so the
/// aggregate check is safe (P53 §3.2).
///
/// `rosterRoot` and `W` are compared with the build's own, which
/// `roster::build_roster` computed from these entries, before anything
/// else: the roster is never hashed again, so a certificate against another
/// roster costs a comparison (the security review's M5).
pub fn verify_with_local_roster(
    cert: &Certificate,
    build: &RosterBuild,
    network_id: &B32,
) -> Result<Verified, CertError> {
    if cert.roster_root != build.root {
        return Err(CertError::RosterMismatch("rosterRoot"));
    }
    check(cert, &build.roster, || Ok((build.root, build.w)), network_id, |_| Ok(()))
}

/// Check a certificate offline against a Roster object from a peer (P53
/// §9.4, §7.6). The Roster is untrusted: a forged entry can hold a rogue key
/// built to cancel honest keys in an aggregate. So before any aggregate is
/// trusted, every key whose bit is set must be listed, with a verified
/// possession proof, by a grant in `grants` (which holds only grants that
/// passed `grants::validate_grant`). The key is looked up by keyId.
///
/// 1. Recompute `cycleRoot` from the header and `rosterRoot` from the roster
///    entries, and check `W` and the counts.
/// 2. For each group, check the bitfield, prove possession of every set
///    key, and run `FastAggregateVerify` over them.
/// 3. Recompute `signedWeight`, the weight per class, `signingAccounts` and
///    the level.
///
/// `rawSignedTDH` and `rawRegisteredTDH` need each account's uncapped TDH,
/// which the Roster object does not carry; a full check compares them.
///
/// Every check that needs neither hashing nor pairing runs first, so a
/// certificate that fails one costs no roster hash (the security review's
/// M5); the roster is hashed once, before any aggregate.
pub fn verify_with_peer_roster(
    cert: &Certificate,
    untrusted_roster: &Roster,
    grants: &GrantBook,
    network_id: &B32,
) -> Result<Verified, CertError> {
    let root_and_w = || untrusted_roster.root().map_err(|_| CertError::RosterMismatch("roster entries"));
    check(cert, untrusted_roster, root_and_w, network_id, |e| match grants.proven_key(&e.key_id) {
        Some(pk) if pk == e.pubkey => Ok(()),
        _ => Err(CertError::UnprovenKey(e.key_id)),
    })
}

/// P53 §9.4's checks, cheapest first: the cycle, `weightBasis`,
/// `rosterCount`, the groups' form and the totals the bitfields give; then
/// `root_and_w`, the roster's `(rosterRoot, W)`, against the certificate's;
/// then `prove` on every set key, and only then each group's aggregate.
fn check(
    cert: &Certificate,
    roster: &Roster,
    root_and_w: impl FnOnce() -> Result<(B32, u64), CertError>,
    network_id: &B32,
    prove: impl Fn(&crate::messages::RosterEntry) -> Result<(), CertError>,
) -> Result<Verified, CertError> {
    if cert.cycle_day != roster.cycle_day || cert.header.cycle_day != cert.cycle_day {
        return Err(CertError::WrongCycle);
    }
    if cert.weight_basis != roster.weight_basis {
        return Err(CertError::WeightBasis);
    }
    if cert.roster_count as usize != roster.entries.len() {
        return Err(CertError::RosterMismatch("rosterCount"));
    }

    // The groups' form and totals: no hash, no pairing.
    let len = bitfield_len(cert.roster_count);
    let mut union = vec![0u8; len];
    let mut accounts = BTreeSet::new();
    let mut signed = 0u64;
    let mut class_weights = Vec::new();
    let mut members = Vec::with_capacity(cert.groups.len());
    let mut last_class = None;
    for g in &cert.groups {
        if last_class.is_some_and(|c| c >= g.source_class) {
            return Err(CertError::Bitfield("groups not ascending by class"));
        }
        last_class = Some(g.source_class);
        if g.bitfield.len() != len {
            return Err(CertError::Bitfield("length"));
        }
        let idx = set_bits(&g.bitfield);
        if idx.is_empty() {
            return Err(CertError::Bitfield("empty group"));
        }
        if idx.iter().any(|&i| i >= roster.entries.len()) {
            return Err(CertError::Bitfield("bits beyond rosterCount"));
        }
        for &i in &idx {
            if bit(&union, i) {
                return Err(CertError::Bitfield("groups overlap"));
            }
            set_bit(&mut union, i);
            accounts.insert(roster.entries[i].cid);
        }
        let gw = checked_sum(idx.iter().map(|&i| roster.entries[i].weight))?;
        if gw != g.weight {
            return Err(CertError::Totals("group weight"));
        }
        signed = signed.checked_add(gw).ok_or(CertError::Overflow)?;
        class_weights.push((g.source_class, gw));
        members.push(idx);
    }
    if signed != cert.signed_weight {
        return Err(CertError::Totals("signedWeight"));
    }
    if accounts.len() as u32 != cert.signing_accounts {
        return Err(CertError::Totals("signingAccounts"));
    }
    let excluded: BTreeSet<&B32> = cert.excluded_accounts.iter().collect();
    if !excluded.is_empty() && roster.entries.iter().any(|e| excluded.contains(&e.cid)) {
        return Err(CertError::ExcludedOnRoster);
    }

    // The roster: one hash for a peer's, none for the node's own.
    let (root, w) = root_and_w()?;
    if root != cert.roster_root {
        return Err(CertError::RosterMismatch("rosterRoot"));
    }
    if cert.w != w {
        return Err(CertError::RosterMismatch("W"));
    }

    // Possession of every set key, then the aggregates.
    for idx in &members {
        for &i in idx {
            prove(&roster.entries[i])?;
        }
    }
    let cycle_root = cycle_root(&cert.header, network_id);
    for (g, idx) in cert.groups.iter().zip(&members) {
        let pks: Vec<&PublicKey> = idx.iter().map(|&i| &roster.entries[i].pubkey).collect();
        let digest = vote_digest(network_id, cert.cycle_day, &cycle_root, g.source_class);
        if !fast_aggregate_verify(&pks, &digest, &g.aggregate) {
            return Err(CertError::Aggregate(g.source_class));
        }
    }
    let signers = set_bits(&union).into_iter().map(|i| roster.entries[i].key_id).collect();
    Ok(Verified {
        cycle_day: cert.cycle_day,
        cycle_root,
        roster_root: root,
        signers,
        level: level(signed, w),
        signed_weight: signed,
        class_weights,
        signing_accounts: cert.signing_accounts,
    })
}

/// The agreement of a cycle: the level of the root with the most signed
/// weight (ties to the lower root), and whether more than one root signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agreement {
    pub root: B32,
    pub level: Level,
    pub split: bool,
}

/// The agreement of this node's own certificates for one cycle: those it
/// assembled, merged or superseded itself, whose weights and flags it
/// computed. It reads `signedWeight`, `W` and `SPLIT` as given, and
/// certificates are not signed as a whole (P53 §7.4), so it is not for
/// received certificates: their fields prove nothing until
/// [`verify_with_local_roster`] or [`verify_with_peer_roster`] recomputes
/// them, and their [`Verified`] results are what to compare.
pub fn agreement(certs: &[Certificate], network_id: &B32) -> Option<Agreement> {
    let best = certs.iter().max_by(|a, b| {
        a.signed_weight.cmp(&b.signed_weight).then_with(|| b.root(network_id).cmp(&a.root(network_id)))
    })?;
    let roots: BTreeSet<B32> = certs.iter().map(|c| c.root(network_id)).collect();
    Some(Agreement {
        root: best.root(network_id),
        level: level(best.signed_weight, best.w),
        split: roots.len() > 1 || best.has(flags::SPLIT),
    })
}

/// Whether a certificate of the window's cycle may still be superseded at
/// `now`: until `t_N + 7 days`, after which the cycle is frozen (P53 §9.3).
pub fn accepts_merge(window: &crate::window::Window, now: u64) -> bool {
    now < window.frozen_at()
}

/// The result of merging a received certificate into the local one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeOutcome {
    /// The local certificate already has every signer of the received one
    /// that is not void. Void signers of the local one are [`supersede`]'s
    /// to drop.
    KeepLocal,
    /// The received signers, void ones dropped, are a strict superset of
    /// the local ones: take them (P53 §9.1).
    Replace(Certificate),
    /// Disjoint signer sets: their aggregates add up.
    Combined(Certificate),
    /// Fetch these keys' votes through `/sync/votes` (P53 §8.3) and keep
    /// the local certificate until then: void signers of either certificate
    /// whose own votes this node lacks, or, when the signer sets overlap
    /// without one containing the other, the received signers it lacks.
    NeedVotes(Vec<B32>),
    /// The received certificate has signers the local one lacks, but it is
    /// `close_N + 30 min` or later: no new signers are added (P53 §9.3), and
    /// the local certificate stays.
    SignersClosed,
    /// Another root, roster or cycle, or a certificate that does not verify.
    Incompatible(String),
}

fn class_bits(groups: &[SignerGroup]) -> BTreeMap<usize, SourceClass> {
    let mut m = BTreeMap::new();
    for g in groups {
        for i in set_bits(&g.bitfield) {
            m.insert(i, g.source_class);
        }
    }
    m
}

/// Why a fetched vote was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The vote, the certificate or the roster is for another cycle, or the
    /// certificate is against another roster.
    WrongCycle,
    /// Its key is not on the roster.
    NotOnRoster,
    /// Its key's votes for the cycle are not void: there is nothing to drop.
    NotVoid,
    /// The certificate is for another root, or does not set the key's bit
    /// in the group of the vote's class: the vote is not the one to subtract
    /// from it.
    NotInCertificate,
    /// Every signer in the vote's group is void: the group is dropped whole,
    /// with nothing to subtract, so the vote is not needed. Certificates
    /// whose signers are all void therefore never take a key's fetched
    /// votes.
    NotNeeded,
    /// The key already has [`FETCHED_VOTES_PER_KEY`] fetched votes.
    Full,
    /// The certificate does not verify against the roster
    /// ([`verify_with_local_roster`]): its bits may name signers that never
    /// signed its root, so it says nothing about which vote leaves it.
    UnverifiedCertificate,
    /// Its signature does not verify against its key's public key on the
    /// roster.
    BadSignature,
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FetchError::WrongCycle => "fetched vote, certificate or roster for another cycle or roster",
            FetchError::NotOnRoster => "fetched vote of a key not on the roster",
            FetchError::NotVoid => "fetched vote of a key whose votes are not void",
            FetchError::NotInCertificate => "fetched vote is not one the certificate holds",
            FetchError::NotNeeded => "every signer of the fetched vote's group is void: no subtraction needs it",
            FetchError::Full => "the key has as many fetched votes as are kept",
            FetchError::UnverifiedCertificate => "the certificate does not verify against the roster",
            FetchError::BadSignature => "fetched vote's signature does not verify against the roster's key",
        })
    }
}

impl std::error::Error for FetchError {}

/// The most fetched votes kept for one key. A void signer leaves each
/// certificate it is in by subtraction of its vote for that certificate's
/// root under its group's class, so it needs one vote per (root, class) it
/// was counted under: four is a double vote over two roots, each under both
/// classes. A key on the roster cannot fill memory by signing ever more
/// roots and wrapping each in a certificate of its own, and such
/// certificates, whose signers are all void, take none of its four: their
/// groups leave whole ([`FetchError::NotNeeded`]).
pub const FETCHED_VOTES_PER_KEY: usize = 4;

/// Votes fetched by sync after the window, to drop void signers from
/// certificates (P53 §9.3). A fetched vote arrives late, so it is not valid
/// under §7.2 and never enters a [`VoteSet`]: it counts for nothing, sets no
/// `SPLIT` and makes no key an equivocator. It is kept only if it is the
/// vote a void signer must leave a certificate with, and only once its
/// signature verifies against its key's public key on the roster, so a
/// bogus copy served first is refused and cannot hold the genuine vote out.
/// It is used only to subtract. Held by key, then (root, class): one vote
/// per signed message, at most [`FETCHED_VOTES_PER_KEY`] per key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FetchedVotes {
    pub cycle_day: u32,
    by_key: BTreeMap<B32, BTreeMap<(B32, SourceClass), Vote>>,
}

impl FetchedVotes {
    pub fn new(cycle_day: u32) -> Self {
        FetchedVotes { cycle_day, by_key: BTreeMap::new() }
    }

    /// Keep `vote`, fetched by sync to drop its key from `cert`, the
    /// certificate being superseded or merged against `ctx`'s roster (P53
    /// §9.3), if:
    /// - the vote, `cert` and the roster are all for this cycle, and `cert`
    ///   is against that roster ([`FetchError::WrongCycle`]);
    /// - the key is on the roster ([`FetchError::NotOnRoster`]) and its votes
    ///   for the cycle are void ([`FetchError::NotVoid`]);
    /// - `cert` is for the vote's root and sets the key's bit in the group
    ///   of the vote's class: it is the vote that leaves `cert`
    ///   ([`FetchError::NotInCertificate`]);
    /// - that group has a signer that is not void: a group whose signers
    ///   are all void leaves whole, with no subtraction
    ///   ([`FetchError::NotNeeded`]);
    /// - the key has fewer than [`FETCHED_VOTES_PER_KEY`] votes held, unless
    ///   this one is held already ([`FetchError::Full`]);
    /// - `cert` verifies against the roster ([`verify_with_local_roster`];
    ///   [`FetchError::UnverifiedCertificate`]). The checks above read its
    ///   bits, and only a verified certificate's bits are signers of its
    ///   root. Otherwise a void key could sign made-up roots, set an honest
    ///   key's bit beside its own in a forged certificate for each, and fill
    ///   its [`FETCHED_VOTES_PER_KEY`] with votes no real certificate needs,
    ///   so that its vote in the real one was refused as `Full` and it never
    ///   left;
    /// - its signature verifies against the key's public key on the roster
    ///   ([`FetchError::BadSignature`]).
    ///
    /// `Ok(true)` if it is new, `Ok(false)` if the key's vote for that root
    /// and class is already held. The certificate is verified on every call
    /// that reaches that check: a few pairings per group.
    pub fn insert(&mut self, ctx: &CertContext<'_>, cert: &Certificate, vote: Vote) -> Result<bool, FetchError> {
        let build = ctx.build;
        let day = self.cycle_day;
        if vote.cycle_day != day || build.cycle_day() != day || cert.cycle_day != day || cert.roster_root != build.root
        {
            return Err(FetchError::WrongCycle);
        }
        let i = build.roster.index_of(&vote.key_id).ok_or(FetchError::NotOnRoster)?;
        if !ctx.exclusions.is_void(day, &vote.key_id) {
            return Err(FetchError::NotVoid);
        }
        let group = cert.groups.iter().find(|g| g.source_class == vote.source_class && bit(&g.bitfield, i));
        let Some(group) = group.filter(|_| cert.root(&ctx.network_id) == vote.cycle_root) else {
            return Err(FetchError::NotInCertificate);
        };
        if all_void(ctx, day, group) {
            return Err(FetchError::NotNeeded);
        }
        let slot = (vote.cycle_root, vote.source_class);
        let held = self.by_key.get(&vote.key_id);
        let have = held.is_some_and(|m| m.contains_key(&slot));
        if !have && held.map_or(0, BTreeMap::len) >= FETCHED_VOTES_PER_KEY {
            return Err(FetchError::Full);
        }
        if verify_with_local_roster(cert, build, &ctx.network_id).is_err() {
            return Err(FetchError::UnverifiedCertificate);
        }
        if !build.roster.entries[i].pubkey.verify(&vote.digest(&ctx.network_id), &vote.signature) {
            return Err(FetchError::BadSignature);
        }
        if have {
            return Ok(false);
        }
        self.by_key.entry(vote.key_id).or_default().insert(slot, vote);
        Ok(true)
    }

    /// The fetched vote of `key_id` for `root` under `class`.
    pub fn get(&self, key_id: &B32, root: &B32, class: SourceClass) -> Option<&Vote> {
        self.by_key.get(key_id)?.get(&(*root, class))
    }

    pub fn len(&self) -> usize {
        self.by_key.values().map(BTreeMap::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}

/// Whether every signer of `g`, a group of a certificate of `cycle_day`
/// against the local roster, is void. Bits beyond the roster are no
/// signer's; a group with one is not all void, and fails later checks.
fn all_void(ctx: &CertContext<'_>, cycle_day: u32, g: &SignerGroup) -> bool {
    let entries = &ctx.build.roster.entries;
    set_bits(&g.bitfield).iter().all(|&i| entries.get(i).is_some_and(|e| ctx.exclusions.is_void(cycle_day, &e.key_id)))
}

/// A certificate's groups once its void signers are dropped.
enum Stripped {
    /// No signer is void.
    Unchanged,
    /// The groups without the void signers, each group's aggregate less
    /// their votes; a group whose signers were all void is gone, without a
    /// subtraction.
    Groups(Vec<SignerGroup>),
    /// Void signers whose own votes this node lacks.
    Missing(Vec<B32>),
}

/// `agg` less the signatures in `leaving`, every one of which it holds:
/// their sum is subtracted once, so a partial sum or a difference at the
/// point at infinity on the way (signatures that cancel) changes nothing.
/// `None` when what stays is the point at infinity.
fn without(agg: &Signature, leaving: &[Signature]) -> Option<Signature> {
    if leaving.is_empty() {
        return Some(*agg);
    }
    let refs: Vec<&Signature> = leaving.iter().collect();
    match aggregate(&refs) {
        Ok(sum) => subtract(agg, &sum).ok(),
        // The leaving signatures cancel each other: nothing to subtract.
        Err(_) => Some(*agg),
    }
}

/// Drop the void signers of `cert`, a certificate against the local
/// roster, by subtracting each one's own vote from its group's aggregate
/// (P53 §9.3). A signer's own vote is the one it signed for this cycle,
/// this root and its group's class; any other vote it holds (a double
/// vote) is not in the aggregate. It is taken from the valid votes held,
/// which only `validate_vote` makes, or else from the fetched ones, looked
/// up by key, root and class, whose signatures verified against the
/// roster's public keys when they were kept (a keyId names one public key,
/// so every roster gives the same one). Signers that are not void stay,
/// whether or not this node holds their votes. A group whose signers are all
/// void is dropped whole: no vote is needed, or fetched, for it. The one
/// exception: a group whose remaining signers' signatures sum to the point
/// at infinity is dropped too, since no certificate can carry it, and those
/// signers are one party's keys that cancel each other ("Signatures that
/// cancel" in the module documentation).
fn strip_void(
    ctx: &CertContext<'_>,
    cert: &Certificate,
    votes: &VoteSet,
    fetched: &FetchedVotes,
) -> Result<Stripped, CertError> {
    let root = cert.root(&ctx.network_id);
    let entries = &ctx.build.roster.entries;
    let mut any = false;
    let mut missing = Vec::new();
    let mut groups = Vec::new();
    for g in &cert.groups {
        let idx = set_bits(&g.bitfield);
        if !idx.is_empty() && all_void(ctx, cert.cycle_day, g) {
            any = true;
            continue;
        }
        let mut bitfield = g.bitfield.clone();
        let mut leaving = Vec::new();
        let mut left = idx.len();
        for &i in &idx {
            let key = entries.get(i).ok_or(CertError::Bitfield("bits beyond the roster"))?.key_id;
            if !ctx.exclusions.is_void(cert.cycle_day, &key) {
                continue;
            }
            any = true;
            let own_vote =
                |v: &&Vote| v.cycle_day == cert.cycle_day && v.cycle_root == root && v.source_class == g.source_class;
            let own = votes
                .of_key(&key)
                .iter()
                .map(AcceptedVote::vote)
                .find(own_vote)
                .or_else(|| fetched.get(&key, &root, g.source_class).filter(own_vote));
            let Some(own) = own else {
                missing.push(key);
                continue;
            };
            clear_bit(&mut bitfield, i);
            left -= 1;
            leaving.push(own.signature);
        }
        if left == 0 {
            continue;
        }
        // What stays sums to the point at infinity: its signers are one
        // party's keys that cancel each other ("Signatures that cancel"),
        // and no certificate can carry the group, so it is dropped.
        let Some(agg) = without(&g.aggregate, &leaving) else { continue };
        groups.push(SignerGroup { source_class: g.source_class, bitfield, weight: 0, aggregate: agg });
    }
    Ok(if !missing.is_empty() {
        Stripped::Missing(missing)
    } else if any {
        Stripped::Groups(groups)
    } else {
        Stripped::Unchanged
    })
}

/// Merge `received` into `local`, both for the same root against the local
/// roster build (P53 §9.1). `votes` are the valid votes this node holds for
/// the cycle and `fetched` the votes it fetched by sync to subtract (see
/// [`supersede`]): void signers leave both certificates by subtraction of
/// their own votes first (P53 §9.3), so a received certificate with void
/// votes is taken over without them, and a result from which a vote was
/// subtracted is verified before it is returned. The result's flags are
/// this node's own; nothing is copied from `received`. Signers are added
/// only before `close_N + 30 min` (P53 §9.3).
pub fn merge(
    ctx: &CertContext<'_>,
    local: &Certificate,
    received: &Certificate,
    votes: &VoteSet,
    fetched: &FetchedVotes,
) -> MergeOutcome {
    let nid = ctx.network_id;
    let root = local.root(&nid);
    if local.cycle_day != received.cycle_day || root != received.root(&nid) || local.roster_root != received.roster_root
    {
        return MergeOutcome::Incompatible("another cycle, root or roster".into());
    }
    if let Err(e) = verify_with_local_roster(received, ctx.build, &nid) {
        return MergeOutcome::Incompatible(format!("received certificate: {}", e));
    }
    let mut missing = Vec::new();
    let mut stripped = false;
    let mut groups_of = |c: &Certificate| -> Result<Vec<SignerGroup>, CertError> {
        Ok(match strip_void(ctx, c, votes, fetched)? {
            Stripped::Unchanged => c.groups.clone(),
            Stripped::Groups(g) => {
                stripped = true;
                g
            }
            Stripped::Missing(k) => {
                missing.extend(k);
                Vec::new()
            }
        })
    };
    let (lg, rg) = match (groups_of(local), groups_of(received)) {
        (Ok(l), Ok(r)) => (l, r),
        (Err(e), _) | (_, Err(e)) => return MergeOutcome::Incompatible(e.to_string()),
    };
    if !missing.is_empty() {
        missing.sort();
        missing.dedup();
        return MergeOutcome::NeedVotes(missing);
    }
    let lb = class_bits(&lg);
    let rb = class_bits(&rg);
    let key_of = |i: &usize| ctx.build.roster.entries[*i].key_id;
    // One key for one root under two classes is a double vote: the raw
    // votes make the evidence.
    let both: Vec<B32> =
        rb.iter().filter(|(i, c)| lb.get(i).is_some_and(|lc| lc != *c)).map(|(i, _)| key_of(i)).collect();
    if !both.is_empty() {
        return MergeOutcome::NeedVotes(both);
    }
    let extra: Vec<B32> = rb.keys().filter(|i| !lb.contains_key(i)).map(key_of).collect();
    if extra.is_empty() {
        return MergeOutcome::KeepLocal;
    }
    if !ctx.accepts_new_signers() {
        return MergeOutcome::SignersClosed;
    }
    let split = ctx.split(&root, &BTreeSet::new());
    let checked = |c: Certificate| {
        if stripped {
            verify_with_local_roster(&c, ctx.build, &nid).map(|_| c)
        } else {
            Ok(c)
        }
    };
    if lb.keys().all(|i| rb.contains_key(i)) {
        return match finish(ctx, &local.header, rg, split).and_then(checked) {
            Ok(c) => MergeOutcome::Replace(c),
            Err(e) => MergeOutcome::Incompatible(e.to_string()),
        };
    }
    if lb.keys().any(|i| rb.contains_key(i)) {
        return MergeOutcome::NeedVotes(extra);
    }
    // Disjoint: OR the bitfields and add the aggregates, class by class.
    let mut groups: BTreeMap<SourceClass, SignerGroup> = lg.into_iter().map(|g| (g.source_class, g)).collect();
    let mut added = false;
    for g in rg {
        match groups.get_mut(&g.source_class) {
            None => {
                groups.insert(g.source_class, g);
                added = true;
            }
            Some(mine) => {
                // Both aggregates are valid, so the sum fails only at the
                // point at infinity: the two groups' signers are one party's
                // keys that cancel each other ("Signatures that cancel").
                // The class keeps the local group; the received signers are
                // not added, so the result never flips back and forth.
                let Ok(s) = aggregate(&[&mine.aggregate, &g.aggregate]) else { continue };
                for (a, b) in mine.bitfield.iter_mut().zip(&g.bitfield) {
                    *a |= b;
                }
                mine.aggregate = s;
                added = true;
            }
        }
    }
    if !added {
        return MergeOutcome::KeepLocal;
    }
    match finish(ctx, &local.header, groups.into_values().collect(), split).and_then(checked) {
        Ok(c) => MergeOutcome::Combined(c),
        Err(e) => MergeOutcome::Incompatible(e.to_string()),
    }
}

/// Take `received`, a certificate for a root this node holds no certificate
/// of its own for, as its own (P53 §9.1): the node lacks the votes behind
/// it, so it cannot assemble one, and [`merge`] needs a local certificate.
/// It must be against the local roster build and verify there
/// ([`verify_with_local_roster`]); void signers leave it first, as in
/// [`merge`]. The result's flags are this node's own, `SPLIT` included;
/// nothing is copied from `received`. Like a merge, it adds signers, so
/// only before `close_N + 30 min` ([`MergeOutcome::SignersClosed`] after).
///
/// [`MergeOutcome::Replace`] carries the adopted certificate;
/// [`MergeOutcome::NeedVotes`] the void signers whose votes this node
/// lacks; [`MergeOutcome::Incompatible`] another cycle or roster, a
/// certificate that does not verify, or one whose signers are all void.
pub fn adopt(ctx: &CertContext<'_>, received: &Certificate, votes: &VoteSet, fetched: &FetchedVotes) -> MergeOutcome {
    let nid = ctx.network_id;
    if received.cycle_day != ctx.build.cycle_day() || received.roster_root != ctx.build.root {
        return MergeOutcome::Incompatible("another cycle or roster".into());
    }
    if let Err(e) = verify_with_local_roster(received, ctx.build, &nid) {
        return MergeOutcome::Incompatible(format!("received certificate: {}", e));
    }
    let (groups, stripped) = match strip_void(ctx, received, votes, fetched) {
        Ok(Stripped::Unchanged) => (received.groups.clone(), false),
        Ok(Stripped::Groups(g)) if g.is_empty() => {
            return MergeOutcome::Incompatible("every signer is void".into());
        }
        Ok(Stripped::Groups(g)) => (g, true),
        Ok(Stripped::Missing(mut keys)) => {
            keys.sort();
            keys.dedup();
            return MergeOutcome::NeedVotes(keys);
        }
        Err(e) => return MergeOutcome::Incompatible(e.to_string()),
    };
    if !ctx.accepts_new_signers() {
        return MergeOutcome::SignersClosed;
    }
    let root = received.root(&nid);
    let split = ctx.split(&root, &vote_roots(ctx.build, ctx.exclusions, votes));
    let built = finish(ctx, &received.header, groups, split).and_then(|c| {
        if stripped {
            verify_with_local_roster(&c, ctx.build, &nid).map(|_| c)
        } else {
            Ok(c)
        }
    });
    match built {
        Ok(c) => MergeOutcome::Replace(c),
        Err(e) => MergeOutcome::Incompatible(e.to_string()),
    }
}

/// This node's own certificate `local` (assembled, merged or adopted by it)
/// with every derived field and flag recomputed at `ctx.now`: `FINAL` from
/// `close_N + 30 min` on (P53 §9.3), `SPLIT` from the roots it holds. Its
/// signers do not change: void ones leave only by [`supersede`], and no
/// signer is added, so this is how a certificate with signers this node
/// holds no votes for (merged before the final time) is published as
/// final. It must verify against the local roster build.
///
/// # Errors
///
/// [`CertError`] when `local` does not verify against the roster build.
pub fn finalize(ctx: &CertContext<'_>, local: &Certificate, votes: &VoteSet) -> Result<Certificate, CertError> {
    if local.cycle_day != ctx.build.cycle_day() || local.roster_root != ctx.build.root {
        return Err(CertError::RosterMismatch("rosterRoot"));
    }
    verify_with_local_roster(local, ctx.build, &ctx.network_id)?;
    let root = local.root(&ctx.network_id);
    let split = ctx.split(&root, &vote_roots(ctx.build, ctx.exclusions, votes));
    finish(ctx, &local.header, local.groups.clone(), split)
}

/// What superseding a certificate gives (P53 §9.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Supersession {
    /// No signer is void: the certificate stands as it is.
    Unchanged,
    /// The void signers' own votes were subtracted from their groups'
    /// aggregates. No signer was added, and none that is not void was
    /// dropped.
    Superseded(Box<Certificate>),
    /// Every signer was void: no certificate remains for the root.
    Empty,
    /// The node lacks these void signers' own votes. It fetches them by
    /// sync (P53 §8.3) and until then keeps the certificate as it was.
    NeedVotes(Vec<B32>),
}

/// Supersede `local` (P53 §9.3): until `t_N + 7 days`, drop its void votes,
/// those of keys whose account's incident covers them. Each void signer
/// leaves by subtraction of its own vote, from `votes`, the valid votes this
/// node holds for the cycle, or else from `fetched`, the votes it fetched
/// by sync after the window ([`FetchedVotes`]: late, so not valid under
/// §7.2, and kept only as void signers' votes for the root and class of the
/// certificate they leave, once their signatures verify against the
/// roster's public keys). Signers that are not void stay, whether or not
/// their votes are held, and no signer is added. The superseding certificate carries
/// this node's own flags, and is verified against the roster before it is
/// returned: a subtraction from an aggregate that did not hold the vote
/// fails there (`CertError::Aggregate`). Refused once the cycle is frozen.
pub fn supersede(
    ctx: &CertContext<'_>,
    local: &Certificate,
    votes: &VoteSet,
    fetched: &FetchedVotes,
) -> Result<Supersession, CertError> {
    if !accepts_merge(&ctx.window, ctx.now) {
        return Err(CertError::Frozen);
    }
    if local.roster_root != ctx.build.root || local.cycle_day != ctx.build.cycle_day() {
        return Err(CertError::RosterMismatch("rosterRoot"));
    }
    let groups = match strip_void(ctx, local, votes, fetched)? {
        Stripped::Unchanged => return Ok(Supersession::Unchanged),
        Stripped::Missing(keys) => return Ok(Supersession::NeedVotes(keys)),
        Stripped::Groups(g) if g.is_empty() => return Ok(Supersession::Empty),
        Stripped::Groups(g) => g,
    };
    let root = local.root(&ctx.network_id);
    let split = ctx.split(&root, &vote_roots(ctx.build, ctx.exclusions, votes));
    let c = finish(ctx, &local.header, groups, split)?;
    // The subtraction is right only if each subtracted vote was in the
    // aggregate: check the result as a received certificate is checked.
    verify_with_local_roster(&c, ctx.build, &ctx.network_id)?;
    Ok(Supersession::Superseded(Box::new(c)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_in_integers() {
        assert_eq!(level(0, 0), Level::Weak);
        assert_eq!(level(67, 100), Level::Strong);
        assert_eq!(level(66, 99), Level::Majority);
        assert_eq!(level(67, 101), Level::Majority); // 201 > 202 is false
        assert_eq!(level(51, 100), Level::Majority);
        assert_eq!(level(50, 100), Level::Weak);
        assert_eq!(level(u64::MAX, u64::MAX), Level::Strong);
    }
}
