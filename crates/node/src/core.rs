//! The node's state between ticks: the books and one [`CycleMem`] per
//! cycle not yet frozen. The driver ([`crate::node`]) is its only writer;
//! the inbound validator and the local API read it under a short lock and
//! do their expensive checks (signatures, pairings) on `Arc` snapshots
//! outside it. The sync server copies what it serves from memory under the
//! lock and reads the store only after releasing it (B110).

use crate::books::{Alerts, Exclusions, Grants, Settings};
use crate::labels::Labels;
use crate::reports::Computation;
use node_api::gate::SignableRoot;
use node_api::hex::h32;
use node_api::ports::PeerRef;
use node_api::status::Outcome;
use node_api::status::{CertificateView, CycleRecord, KeyOutcome, WindowView};
use node_api::types::{Address, ComputedRecords, CycleHeader, CycleState, IdentityWeights, KeyInfo};
use node_api::B32;
use protocol::cap::GroupSet;
use protocol::certificate::{level, CertContext, FetchedVotes, Level, Verified};
use protocol::exclusion::EvidencePool;
use protocol::grants::{resolve_cycle_with_in, Resolved};
use protocol::lease::LeaseBook;
use protocol::messages::{bit, flags, Certificate, CompareReport, CycleReport, Evidence, Vote};
use protocol::roster::{build_roster, RosterBuild, RosterInputs};
use protocol::votes::{AcceptedVote, Inserted, VoteError, VoteSet};
use protocol::window::Window;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Seconds in a cycle.
pub const DAY: u64 = 86_400;
/// Partial certificates go out at most this often (P53 §9.1 [E]).
pub const CERT_EVERY_SECS: u64 = 15 * 60;
/// Votes received this long after `close` still count (P53 §10.1).
pub const TOLERANCE_SECS: u64 = 5 * 60;
/// Pending votes kept per cycle while it cannot be judged yet.
pub const PENDING_PER_CYCLE: usize = 16_384;
/// Of them, votes of keys no held grant lists, kept before the cycle is
/// judged: bounded apart, so made-up keys cannot crowd out real votes.
pub const PENDING_UNKNOWN_PER_CYCLE: u32 = 256;
/// Daily reports kept per cycle while its grants are not resolved yet
/// ([`EarlyReport`]): one CycleReport and one CompareReport per key a held
/// grant proves, at most this many in all.
pub const EARLY_REPORTS_PER_CYCLE: usize = 4_096;
/// The other `weightBasis` values a cycle notes at most
/// (`CycleMem::other_bases`).
pub const OTHER_BASES_LOGGED: usize = 8;
/// The distinct relayers a cycle notes for each of them.
pub const OTHER_BASIS_RELAYERS: usize = 64;
/// Peers' Roster objects kept per cycle (conformance I12).
pub const PEER_ROSTERS_PER_CYCLE: usize = 8;
/// Certificates on another roster kept per cycle while that roster, or the
/// grants that prove its keys, are fetched.
pub const PEER_CERTS_PER_CYCLE: usize = 32;
/// Of them, held from one peer.
pub const PEER_CERTS_PER_PEER: usize = 8;
/// Objects and weights are kept this many cycles (1,461 + 737, P53 §8.3).
pub const KEEP_CYCLES: u32 = 2_198;

/// The cycle of protocol time `unix`.
pub fn day_of(unix: u64) -> u32 {
    u32::try_from(unix / DAY).unwrap_or(u32::MAX)
}

/// The record's form of a window.
pub fn window_view(w: &Window) -> WindowView {
    WindowView { opens: w.opens, closes: w.closes, final_at: w.final_at(), frozen_at: w.frozen_at(), late: w.is_late() }
}

/// The window a record states.
pub fn window_of(day: u32, v: &WindowView) -> Window {
    let window_day = day_of(v.closes.saturating_sub(keys::provisional::WINDOW_CLOSE_SECS)).max(day);
    Window { cycle_day: day, window_day, opens: v.opens, closes: v.closes }
}

/// The signers of a certificate, by keyId, against `build`'s roster.
pub fn signers(cert: &Certificate, build: &RosterBuild) -> BTreeSet<B32> {
    signers_in(cert, &build.roster)
}

/// The signers of a certificate, by keyId, against its own roster: `build`'s
/// when the certificate names it, else the one in `others` with its root.
/// Empty when that roster is not held. A certificate this node built before
/// its roster grew (a new account's first vote) is on the older roster, and
/// its bits mean other keys on the new one (round 5: a home node read its
/// own key into such a certificate).
pub fn cert_signers(
    cert: &Certificate,
    build: &RosterBuild,
    others: &BTreeMap<B32, Arc<protocol::messages::Roster>>,
) -> BTreeSet<B32> {
    if cert.roster_root == build.root {
        return signers(cert, build);
    }
    others.get(&cert.roster_root).map(|r| signers_in(cert, r)).unwrap_or_default()
}

/// The signers of a certificate, by keyId, against `roster`.
pub fn signers_in(cert: &Certificate, roster: &protocol::messages::Roster) -> BTreeSet<B32> {
    let entries = &roster.entries;
    let mut out = BTreeSet::new();
    for g in &cert.groups {
        for (i, e) in entries.iter().enumerate() {
            if bit(&g.bitfield, i) {
                out.insert(e.key_id);
            }
        }
    }
    out
}

/// The accounts on a roster: its distinct cids.
pub fn roster_accounts(roster: &protocol::messages::Roster) -> u32 {
    roster.entries.iter().map(|e| e.cid).collect::<BTreeSet<_>>().len() as u32
}

/// The roster a certificate names, when this node holds it: `build`'s, else
/// the one in `others` with its root.
pub fn cert_roster<'a>(
    cert: &Certificate,
    build: &'a RosterBuild,
    others: &'a BTreeMap<B32, Arc<protocol::messages::Roster>>,
) -> Option<&'a protocol::messages::Roster> {
    if cert.roster_root == build.root {
        return Some(&build.roster);
    }
    others.get(&cert.roster_root).map(|r| &**r)
}

/// The build of `roster`, one this node built before for a cycle, made
/// again for `cert`, a certificate it holds on it (AGREE-02, rc.8;
/// `protocol::roster::build_from_roster`): each account's uncapped TDH from
/// `weights`, the cycle's weights of N-1, and each key's share from the
/// grant its entry names in `book`. `None` for a certificate on another
/// roster.
pub fn stored_build(
    roster: &protocol::messages::Roster,
    cert: &Certificate,
    weights: &IdentityWeights,
    book: &protocol::grants::GrantBook,
) -> Option<RosterBuild> {
    let share = |e: &protocol::messages::RosterEntry| {
        let g = book.get(&e.grant_hash)?;
        g.grant().keys.iter().find(|k| k.pubkey == e.pubkey).map(|k| k.share)
    };
    protocol::roster::build_from_roster(roster.clone(), cert, &weights.identity_tdh, share).ok()
}

/// One account on a roster: its weight, and the part of it a certificate
/// signed.
pub type Weighed = (u64, u64);

/// Each account's weight on `roster` and the part of it `cert` signed, the
/// accounts of `own_keys` apart: `(others, own)`.
pub fn account_weights(
    cert: Option<&Certificate>,
    roster: &protocol::messages::Roster,
    own_keys: &[B32],
) -> (Vec<Weighed>, Option<Weighed>) {
    account_weights_by(roster, |i, _| cert.is_some_and(|c| c.groups.iter().any(|g| bit(&g.bitfield, i))), own_keys)
}

/// [`account_weights`] with the keys that signed given by `signed`, of each
/// entry's index and the entry.
fn account_weights_by(
    roster: &protocol::messages::Roster,
    signed: impl Fn(usize, &protocol::messages::RosterEntry) -> bool,
    own_keys: &[B32],
) -> (Vec<Weighed>, Option<Weighed>) {
    let mut by: BTreeMap<B32, Weighed> = BTreeMap::new();
    for (i, e) in roster.entries.iter().enumerate() {
        let a = by.entry(e.cid).or_default();
        a.0 = a.0.saturating_add(e.weight);
        if signed(i, e) {
            a.1 = a.1.saturating_add(e.weight);
        }
    }
    let own_cids: BTreeSet<B32> =
        own_keys.iter().filter_map(|k| roster.index_of(k)).map(|i| roster.entries[i].cid).collect();
    let mut own: Option<Weighed> = None;
    let mut others = Vec::new();
    for (cid, a) in by {
        if own_cids.contains(&cid) {
            let o = own.get_or_insert((0, 0));
            *o = (o.0.saturating_add(a.0), o.1.saturating_add(a.1));
        } else {
            others.push(a);
        }
    }
    (others, own)
}

/// A certificate's flags by name, as its record shows them.
pub fn flag_names(cert: &Certificate) -> Vec<String> {
    [(flags::CAP_INACTIVE, "CAP_INACTIVE"), (flags::LATE, "LATE"), (flags::FINAL, "FINAL"), (flags::SPLIT, "SPLIT")]
        .into_iter()
        .filter(|(f, _)| cert.has(*f))
        .map(|(_, name)| name.to_string())
        .collect()
}

/// The view of a certificate the API shows. `roster` is the certificate's
/// own roster when this node holds it (its account count, and each
/// account's weight for the page's meter); `own_keys` are this node's keys.
pub fn certificate_view(
    cert: &Certificate,
    network_id: &B32,
    own_root: Option<&B32>,
    roster: Option<&protocol::messages::Roster>,
    own_keys: &[B32],
) -> CertificateView {
    use keys::digests::SourceClass;
    let root = cert.root(network_id);
    let class = |c: SourceClass| cert.groups.iter().filter(|g| g.source_class == c).map(|g| g.weight).sum();
    let fl = flag_names(cert);
    let (others, own) = roster.map(|r| account_weights(Some(cert), r, own_keys)).unwrap_or_default();
    let mut signer_weights: Vec<u64> = others.iter().map(|a| a.1).filter(|w| *w > 0).collect();
    signer_weights.sort_unstable_by(|a, b| b.cmp(a));
    let mut unsigned_weights: Vec<u64> = others.iter().map(|a| a.0 - a.1).filter(|w| *w > 0).collect();
    unsigned_weights.sort_unstable_by(|a, b| b.cmp(a));
    CertificateView {
        cycle_day: cert.cycle_day,
        cycle_root: h32(&root),
        level: level_name(level(cert.signed_weight, cert.w)).into(),
        signed_weight: cert.signed_weight,
        w: cert.w,
        weight_own_node: class(SourceClass::OwnNode),
        weight_verified: class(SourceClass::Verified),
        raw_signed_tdh: cert.raw_signed_tdh,
        raw_registered_tdh: cert.raw_registered_tdh,
        network_tdh: cert.network_tdh,
        signing_accounts: cert.signing_accounts,
        roster_count: cert.roster_count,
        roster_root: h32(&cert.roster_root),
        weight_basis: h32(&cert.weight_basis),
        flags: fl,
        excluded_accounts: cert.excluded_accounts.len() as u32,
        verified_here: true,
        ours: own_root == Some(&root),
        // UI-SPEC A6: the ring's n and k. A key's bit is set in at most one
        // group (its vote's source class), so the bits add up.
        key_count: cert.roster_count,
        signed_keys: cert.groups.iter().flat_map(|g| g.bitfield.iter()).map(|b| b.count_ones()).sum(),
        roster_accounts: roster.map_or(0, roster_accounts),
        signer_weights,
        unsigned_weights,
        own_weight: own.map(|o| o.0),
        own_signed: own.map_or(0, |o| o.1),
        reported_by: 0,
        strong_unix: None,
    }
}

/// The view of a day the checkpoint chain endorsed (B93), weighed with the
/// checkpoint's roster (AGREE-01, rc.8). The certificate gives the day, its
/// root and header, and its signers: its bits, read on `day_roster`, the
/// Roster object it verified against. Every weight, the level, the keys and
/// the accounts are `checkpoint`'s, the roster the checkpoint names by its
/// root; a signer it does not list weighs nothing. What the certificate
/// says of itself beyond its signatures (its weights, its uncapped TDH
/// totals, its excluded accounts, its flags but FINAL) no signature covers,
/// and none of it is shown. `own_root` is the root this node computed for
/// the day, if it did: `ours` says whether the endorsed root is that one.
pub fn endorsed_view(
    cert: &Certificate,
    day_roster: &protocol::messages::Roster,
    checkpoint: &protocol::messages::Roster,
    network_id: &B32,
    own_keys: &[B32],
    own_root: Option<&B32>,
) -> CertificateView {
    use keys::digests::SourceClass;
    let weight: BTreeMap<&B32, u64> = checkpoint.entries.iter().map(|e| (&e.key_id, e.weight)).collect();
    let (mut own_node, mut verified) = (0u64, 0u64);
    let mut signed_keys = BTreeSet::new();
    for g in &cert.groups {
        for (i, e) in day_roster.entries.iter().enumerate() {
            let Some(w) = weight.get(&e.key_id).filter(|_| bit(&g.bitfield, i)) else { continue };
            match g.source_class {
                SourceClass::OwnNode => own_node = own_node.saturating_add(*w),
                SourceClass::Verified => verified = verified.saturating_add(*w),
            }
            signed_keys.insert(e.key_id);
        }
    }
    let (others, own) = account_weights_by(checkpoint, |_, e| signed_keys.contains(&e.key_id), own_keys);
    let mut signer_weights: Vec<u64> = others.iter().map(|a| a.1).filter(|w| *w > 0).collect();
    signer_weights.sort_unstable_by(|a, b| b.cmp(a));
    let mut unsigned_weights: Vec<u64> = others.iter().map(|a| a.0 - a.1).filter(|w| *w > 0).collect();
    unsigned_weights.sort_unstable_by(|a, b| b.cmp(a));
    let (root, w) = checkpoint.root().unwrap_or_default();
    let signed = own_node.saturating_add(verified);
    let accounts: BTreeSet<B32> =
        checkpoint.entries.iter().filter(|e| signed_keys.contains(&e.key_id)).map(|e| e.cid).collect();
    let fl = if cert.has(flags::FINAL) { vec!["FINAL".to_string()] } else { vec![] };
    CertificateView {
        cycle_day: cert.cycle_day,
        cycle_root: h32(&cert.root(network_id)),
        level: level_name(level(signed, w)).into(),
        signed_weight: signed,
        w,
        weight_own_node: own_node,
        weight_verified: verified,
        raw_signed_tdh: 0,
        raw_registered_tdh: 0,
        network_tdh: 0,
        signing_accounts: accounts.len() as u32,
        roster_count: checkpoint.entries.len() as u32,
        roster_root: h32(&root),
        weight_basis: h32(&checkpoint.weight_basis),
        flags: fl,
        excluded_accounts: 0,
        verified_here: true,
        ours: own_root == Some(&cert.root(network_id)),
        key_count: checkpoint.entries.len() as u32,
        signed_keys: signed_keys.len() as u32,
        roster_accounts: roster_accounts(checkpoint),
        signer_weights,
        unsigned_weights,
        own_weight: own.map(|o| o.0),
        own_signed: own.map_or(0, |o| o.1),
        reported_by: 0,
        strong_unix: None,
    }
}

/// `STRONG`, `MAJORITY` or `WEAK`.
pub fn level_name(l: Level) -> &'static str {
    match l {
        Level::Strong => "STRONG",
        Level::Majority => "MAJORITY",
        Level::Weak => "WEAK",
    }
}

/// What the gate said about this node's own root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gate {
    /// A [`SignableRoot`].
    Signable(Box<SignableRoot>),
    /// No vote for a reason of the cycle's own (DUAL_RUN_MISMATCH).
    Refused(protocol::messages::NotSignedReason),
    /// An unchecked history: computed and recorded, never signed.
    Unchecked,
}

/// This node's computation of a cycle, in memory (a restart computes
/// again: a [`SignableRoot`] is never read back from disk).
#[derive(Clone, Debug)]
pub struct Own {
    /// What the reports carry.
    pub comp: Computation,
    /// `cycleRoot_N` under this node's network.
    pub root: B32,
    /// The gate.
    pub gate: Gate,
    /// For the comparison; dropped once it ran.
    pub records: Option<Arc<ComputedRecords>>,
}

/// A certificate on another roster than this node's (conformance I12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerCert {
    pub cert: Certificate,
    /// Its bytes, to forward.
    pub ce: Vec<u8>,
    /// The peer it came from, which holds its signers' votes.
    pub from: PeerRef,
    /// Forward it once it verifies: the gossip validator could not judge it
    /// (its roster was not held), so gossip did not.
    pub forward: bool,
}

impl CycleMem {
    /// Keeps a peer's certificate on a roster this node doesn't hold yet,
    /// to check once the roster is here: at most [`PEER_CERTS_PER_CYCLE`]
    /// held at once, [`PEER_CERTS_PER_PEER`] of them from one peer, each
    /// once, by whichever way it came (gossip, a catch-up's answer). A peer
    /// sending made-up ones fills its own share, not the others'. Whether it
    /// was kept.
    pub fn keep_peer_cert(&mut self, p: PeerCert) -> bool {
        let of_peer = self.peer_certs.iter().filter(|x| x.from == p.from).count();
        if self.peer_certs.len() >= PEER_CERTS_PER_CYCLE
            || of_peer >= PEER_CERTS_PER_PEER
            || self.peer_certs.iter().any(|x| x.cert == p.cert)
        {
            return false;
        }
        self.peer_certs.push(p);
        true
    }
}

/// A peer's daily report that came before its cycle's grants were resolved
/// (this node had not prepared the day yet, or was still joining), with
/// its bytes. Its signature was checked against the key a held grant
/// proves; it is kept once the resolution places that key for the cycle.
#[derive(Clone, Debug)]
pub enum EarlyReport {
    Cycle(Box<CycleReport>, Vec<u8>),
    Compare(Box<CompareReport>, Vec<u8>),
}

impl EarlyReport {
    /// Whether it is `key_id`'s report of the same kind (`compare`).
    pub fn is(&self, key_id: &B32, compare: bool) -> bool {
        match self {
            EarlyReport::Cycle(r, _) => !compare && r.key_id == *key_id,
            EarlyReport::Compare(r, _) => compare && r.key_id == *key_id,
        }
    }
}

/// The asks of a process that started in a day's signing time, for the
/// day's votes and certificates. They end once at least
/// [`START_QUORUM`] peers (or every connected one, if fewer) answered with
/// all the votes they hold, and the keys whose votes it holds include every
/// signer of the best certificate it holds: one lagging or empty peer
/// doesn't end them. They end anyway after [`START_ROUNDS`] rounds.
#[derive(Debug, Default)]
pub struct StartCatchUp {
    /// When the last asks went out.
    pub asked_at: Option<u64>,
    /// Rounds asked so far: the peers asked move on by two each round,
    /// and the wait grows ([`START_WAITS`]).
    pub tries: u32,
    /// Peers that answered with all the votes they hold.
    pub answered: BTreeSet<PeerRef>,
    pub done: bool,
}

/// Peers whose answers end a start's catch-up.
pub const START_QUORUM: usize = 3;
/// Seconds between a start's rounds of asks; the last repeats.
pub const START_WAITS: [u64; 5] = [30, 60, 120, 300, 600];
/// Rounds of a start's asks at most: with [`START_WAITS`], about five
/// hours of them.
pub const START_ROUNDS: u32 = 33;

/// A roster another validator's certificate was made on, the certificate
/// checked here and signed by two accounts or more
/// ([`CycleMem::peer_heaviest`]). Its keys and accounts are counted as this
/// node's own resolution of the day places them: the peer's Roster object
/// names neither weights nor accounts that any signature covers (AGREE-01),
/// so a key no grant held here places is left out, and a made-up roster
/// can't count more keys than the day's resolution has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRosterSeen {
    pub roster_root: B32,
    /// Keys whose signatures the certificate holds.
    pub signers: u32,
    /// Keys on the roster this node's resolution places.
    pub keys: u32,
    /// Their accounts.
    pub accounts: u32,
}

impl PeerRosterSeen {
    /// Whether it ranks above `other`: more signers, then fewer accounts.
    /// Signatures can't be made up, and anyone can wrap the day's votes in
    /// a roster padded with every key the grants hold, so of two rosters
    /// the same votes verify on, the smaller is the likelier. On a tie the
    /// one held first stays.
    pub fn above(&self, other: &PeerRosterSeen) -> bool {
        (self.signers, std::cmp::Reverse(self.accounts)) > (other.signers, std::cmp::Reverse(other.accounts))
    }
}

/// One cycle in memory.
#[derive(Debug)]
pub struct CycleMem {
    /// The record, as written to the store.
    pub record: CycleRecord,
    /// The window this node applies.
    pub window: Window,
    /// B_N's number, once the input was prepared (or read from the record).
    pub b_n: Option<u64>,
    /// This node's computation, when in memory.
    pub own: Option<Own>,
    /// The weights the cycle's votes are weighed with (this node's TDH of
    /// N-1; a devnet's borrowed ones).
    pub weights: Option<Arc<IdentityWeights>>,
    /// The grants resolved for the cycle.
    pub resolved: Option<Arc<Resolved>>,
    /// Roster_N as last built.
    pub build: Option<Arc<RosterBuild>>,
    /// The builds of the other rosters this node's certificates of the
    /// cycle are on, by root (AGREE-02, rc.8): one it built before, kept as
    /// built when the roster was built again; after a restart, made again
    /// from the stored Roster object ([`stored_build`]). Supersession and a
    /// vote fetched to subtract read a certificate against its own build.
    pub cert_builds: BTreeMap<B32, Arc<RosterBuild>>,
    /// An input of the roster changed since it was built.
    pub roster_dirty: bool,
    /// Every valid vote held.
    pub votes: VoteSet,
    /// Their bytes, by keyId (both votes of an equivocating key).
    pub vote_ce: BTreeMap<B32, Vec<Vec<u8>>>,
    /// Headers by root: this node's and those CycleReports and certificates
    /// carried.
    pub headers: BTreeMap<B32, CycleHeader>,
    /// This node's latest certificate per root.
    pub certs: BTreeMap<B32, Certificate>,
    /// The signers of each root's certificate as last published.
    pub published: BTreeMap<B32, BTreeSet<B32>>,
    /// When partial certificates are next assembled.
    pub next_cert_at: u64,
    /// Received certificates that verified against the roster (for `SPLIT`).
    pub verified: Vec<Verified>,
    /// Peers' Roster objects of the cycle, by `rosterRoot`, fetched to check
    /// certificates built on another roster (P53 §8.2, §9.1; conformance
    /// I12). Untrusted: a certificate checked against one needs a held
    /// grant with a possession proof for every set key.
    pub peer_rosters: BTreeMap<B32, Arc<protocol::messages::Roster>>,
    /// Of the certificates that verified here on another roster, the one
    /// with the most signers, then the fewest accounts
    /// ([`PeerRosterSeen::above`]): the size of the day's roster as other
    /// validators hold it, for the page (`NetworkView::peer_roster`).
    pub peer_heaviest: Option<PeerRosterSeen>,
    /// The other `weightBasis` values than this node's own that valid
    /// certificates of the cycle came on, on its own Roster_N or a peer's
    /// (`inbound::on_another_basis`), each with the distinct peers that
    /// relayed one, for the log: at most [`OTHER_BASES_LOGGED`] bases and
    /// [`OTHER_BASIS_RELAYERS`] peers each.
    pub other_bases: BTreeMap<B32, BTreeSet<PeerRef>>,
    /// Certificates on another roster waiting for that roster (or for the
    /// grants that prove its keys).
    pub peer_certs: Vec<PeerCert>,
    /// When the rosters those certificates name are asked for again.
    pub next_roster_ask_at: u64,
    /// (root, keyId) of every signer of a certificate that verified, on this
    /// node's roster or a fetched one: until the final certificate, a
    /// fetched vote such a certificate carries still counts (P53 §9.3;
    /// conformance I3).
    pub wrapped: BTreeSet<(B32, B32)>,
    /// The first CycleReport of each key, and its bytes.
    pub reports: BTreeMap<B32, (CycleReport, Vec<u8>)>,
    /// The first CompareReport of each key, and its bytes.
    pub compare_reports: BTreeMap<B32, (CompareReport, Vec<u8>)>,
    /// Reports received before the cycle's grants were resolved
    /// ([`EARLY_REPORTS_PER_CYCLE`]).
    pub early_reports: Vec<EarlyReport>,
    /// Void signers' votes fetched after the window (P53 §9.3).
    pub fetched: FetchedVotes,
    /// Votes received before the cycle could be judged: (vote, bytes,
    /// receipt, relayer).
    pub pending: Vec<(Vote, Vec<u8>, u64, PeerRef)>,
    /// This node's votes, by key.
    pub own_votes: BTreeMap<B32, Vote>,
    /// When the grant refresh before signing was asked (protocol time), and
    /// whether its answers came.
    pub grant_refresh: Option<(u64, bool)>,
    /// When the next round of vote sync around the close is due (protocol
    /// time), and how many rounds were asked (each asks other peers).
    pub next_vote_sync_at: u64,
    pub vote_sync_rounds: u32,
    /// The comparison: when it is due, and whether it is settled.
    pub compare_due: Option<u64>,
    /// The comparison is settled (compared, live gap or skipped).
    pub compare_done: bool,
    /// When a waiting cycle asks its data source next.
    pub next_input_at: u64,
    /// The grant book's size and the exclusion book's bar count (VA8) when
    /// the cycle was last resolved.
    pub resolved_epoch: (usize, usize, bool),
    /// Evidence this pass made from the cycle's votes.
    pub pending_evidence_local: Vec<Evidence>,
    /// Votes to fetch, found while the cycle was borrowed.
    pub wanted_local: BTreeSet<(u32, PeerRef)>,
    /// The record as last written (a write that changes nothing is skipped).
    pub saved: Option<CycleRecord>,
    /// The cycle's state ([`node_api::sm::cycle`]): its stage, its time (on
    /// any clock, never back), whether its signing time ended on a trusted
    /// clock, the close-time steps, the computation handed out, the
    /// refused keys, the votes asked before signing, the LATE judgement.
    /// Written with the record; only [`crate::sm::shell`] changes it.
    pub sm: node_api::sm::cycle::Cycle,
    /// The state as last written.
    pub saved_state: Option<node_api::sm::cycle::Cycle>,
    /// What the machine asked of the node and the shell has not done yet
    /// (alerts, once the cycle is no longer borrowed).
    pub sm_fx: Vec<node_api::sm::cycle::Effect>,
    /// The final certificates were assembled at the final time in this
    /// process: a day that stays NOT_SIGNED without a certificate, or still
    /// computes, is not assembled and logged as final again on every pass.
    /// (The certificates' own record of it belongs to the certificate book.)
    pub final_ran: bool,
    /// The cycle's stored objects were read back (after a restart).
    pub loaded: bool,
    /// Stored certificates to judge again once Roster_N is built.
    /// Each with whether this node made it (a received one is
    /// [`ObjectKind::ReceivedCertificate`] in the store). Received ones
    /// first, then its own, each oldest first.
    ///
    /// [`ObjectKind::ReceivedCertificate`]: node_api::ports::ObjectKind
    pub stored_certs: Vec<(Certificate, bool)>,
    /// When peers were last asked for the cycle's final certificate, which
    /// this node missed (it was off at the final time), protocol time.
    pub final_asked_at: Option<u64>,
    /// keccak256 of the certificate bytes this node received or sent: not
    /// published (again).
    pub seen_ce: BTreeSet<B32>,
    /// On a day this node missed, the roots whose certificate it
    /// holds as a peer's FINAL certificate came. A heavier one replaces it.
    pub taken_whole: BTreeSet<B32>,
    /// Roots whose partial certificate this node held again after a
    /// restart past the final time; the final pass merges the votes it
    /// holds into it.
    pub restored_partial: BTreeSet<B32>,
    /// This process started in the day's signing time: its asks for the
    /// votes gossiped while it was down, which come no other way.
    pub start_votes: StartCatchUp,
    /// Keys whose vote was asked for again once their grant came: at most
    /// once a key and day.
    pub key_vote_asked: BTreeSet<B32>,
    /// The certificates changed outside a certificate pass (a
    /// heavier final certificate of a missed day): the next pass works the
    /// record out again.
    pub record_stale: bool,
    /// The number of own votes when the roster's rebuild last made
    /// the certificate pass due for them.
    pub own_forced: usize,
    /// Votes of keys no held grant listed, kept in `pending` before the
    /// cycle was judged ([`PENDING_UNKNOWN_PER_CYCLE`]).
    pub pending_unknown: u32,
    /// When this node first held each key's vote of the cycle (protocol
    /// time): received from a peer, or signed here. Votes read back from
    /// the store after a restart have none (`NetworkView.members`).
    pub vote_seen: BTreeMap<B32, u64>,
}

impl CycleMem {
    /// A cycle from its record alone: one written before the cycle's state
    /// was written beside it, or by an older release.
    pub fn from_record(record: CycleRecord) -> Self {
        Self::from_stored(record, None)
    }

    /// A cycle from its record and the state written beside it. A state
    /// this build can't read is taken from the record's own fields, with a
    /// warning in the log.
    pub fn from_stored(record: CycleRecord, state: Option<serde_json::Value>) -> Self {
        use node_api::sm::cycle;
        let day = record.day;
        let read = state.and_then(|v| match serde_json::from_value::<cycle::Cycle>(v) {
            Ok(s) if s.day == day => Some(cycle::restore(s)),
            Ok(s) => {
                tracing::warn!(cycle = day, "cycle {day}: the saved state names cycle {}; read from the record", s.day);
                None
            }
            Err(e) => {
                tracing::warn!(cycle = day, "cycle {day}: the saved state can't be read ({e}); read from the record");
                None
            }
        });
        let mut sm = read.unwrap_or_else(|| {
            let (s, unknown) = cycle::from_legacy(&cycle::Legacy {
                day,
                state: record.state,
                waiting: record.waiting,
                not_signed: record.not_signed.as_deref(),
                window: &record.window,
                cycle_root: record.cycle_root.as_deref(),
                updated_unix: record.updated_unix,
            });
            if unknown {
                tracing::warn!(
                    cycle = day,
                    "cycle {day}: the record's reason {:?} is not one this release knows",
                    record.not_signed
                );
            }
            s
        });
        // A day compared on an earlier release, whose state has no latch
        // (rc.13 and rc.14 wrote none): the comparison went out, so no key
        // that hasn't signed signs it, one added after the upgrade
        // included.
        if record.compare.is_some() {
            sm.compare_sent = true;
        }
        let mut c = Self::from_parts(record, sm);
        // The record shows what the state says from now on.
        crate::sm::shell::sync_view(&mut c, 0);
        c
    }

    fn from_parts(record: CycleRecord, sm: node_api::sm::cycle::Cycle) -> Self {
        let window = sm.window.window(record.day);
        let b_n = record.header.as_ref().map(|h| h.cutoff_number);
        let mut headers = BTreeMap::new();
        if let (Some(h), Some(r)) = (record.header.as_ref(), record.cycle_root.as_ref()) {
            if let (Ok(h), Ok(r)) = (h.header(), node_api::hex::parse32(r)) {
                headers.insert(r, h);
            }
        }
        CycleMem {
            votes: VoteSet::new(record.day),
            fetched: FetchedVotes::new(record.day),
            window,
            b_n,
            own: None,
            weights: None,
            resolved: None,
            build: None,
            cert_builds: BTreeMap::new(),
            roster_dirty: true,
            vote_ce: BTreeMap::new(),
            headers,
            certs: BTreeMap::new(),
            published: BTreeMap::new(),
            next_cert_at: 0,
            verified: Vec::new(),
            peer_rosters: BTreeMap::new(),
            peer_heaviest: None,
            other_bases: BTreeMap::new(),
            peer_certs: Vec::new(),
            next_roster_ask_at: 0,
            wrapped: BTreeSet::new(),
            reports: BTreeMap::new(),
            compare_reports: BTreeMap::new(),
            early_reports: Vec::new(),
            pending: Vec::new(),
            own_votes: BTreeMap::new(),
            grant_refresh: None,
            next_vote_sync_at: 0,
            vote_sync_rounds: 0,
            compare_due: None,
            compare_done: record.compare.is_some(),
            next_input_at: 0,
            resolved_epoch: (0, 0, false),
            pending_evidence_local: Vec::new(),
            wanted_local: BTreeSet::new(),
            saved: Some(record.clone()),
            saved_state: Some(node_api::sm::cycle::persist(&sm)),
            sm,
            sm_fx: Vec::new(),
            final_ran: false,
            loaded: false,
            stored_certs: Vec::new(),
            final_asked_at: None,
            seen_ce: BTreeSet::new(),
            taken_whole: BTreeSet::new(),
            restored_partial: BTreeSet::new(),
            start_votes: StartCatchUp::default(),
            key_vote_asked: BTreeSet::new(),
            record_stale: false,
            own_forced: 0,
            pending_unknown: 0,
            vote_seen: BTreeMap::new(),
            record,
        }
    }

    /// A new CLOSED cycle with its normal window (not written yet).
    pub fn new_closed(day: u32, now: u64) -> Self {
        let w = Window::normal(day);
        let mut c = CycleMem::from_parts(
            CycleRecord::new(day, CycleState::Closed, window_view(&w), now),
            node_api::sm::cycle::Cycle::new(day),
        );
        crate::sm::shell::sync_view(&mut c, now);
        c.saved = None;
        c.saved_state = None;
        c
    }

    /// Whether the record, or the state written beside it, differs from
    /// the one last written.
    pub fn record_changed(&self) -> bool {
        let state_changed = self.saved_state.as_ref() != Some(&node_api::sm::cycle::persist(&self.sm));
        state_changed
            || match &self.saved {
                None => true,
                Some(s) => {
                    let mut a = s.clone();
                    a.updated_unix = self.record.updated_unix;
                    a != self.record
                }
            }
    }

    /// The day.
    pub fn day(&self) -> u32 {
        self.record.day
    }

    /// This node's root, from memory or the record.
    pub fn own_root(&self) -> Option<B32> {
        self.own
            .as_ref()
            .map(|o| o.root)
            .or_else(|| self.record.cycle_root.as_deref().and_then(|r| node_api::hex::parse32(r).ok()))
    }

    /// A key's outcome, created PENDING if missing.
    pub fn outcome_mut(&mut self, key_id: &B32) -> &mut KeyOutcome {
        let k = h32(key_id);
        if let Some(i) = self.record.keys.iter().position(|o| o.key_id == k) {
            return &mut self.record.keys[i];
        }
        self.record.keys.push(KeyOutcome {
            key_id: k,
            outcome: Outcome::Pending,
            reason: None,
            signed_unix: None,
            published_unix: None,
            grant_hash: None,
            in_certificate: false,
        });
        self.record.keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        let k = h32(key_id);
        let i = self.record.keys.iter().position(|o| o.key_id == k).expect("just inserted");
        &mut self.record.keys[i]
    }

    /// A key's outcome.
    pub fn outcome(&self, key_id: &B32) -> Option<&KeyOutcome> {
        let k = h32(key_id);
        self.record.keys.iter().find(|o| o.key_id == k)
    }

    /// Resolves the grants for the cycle, when its weights and B_N are
    /// known, with the exclusion book's bars (VA8: keys of an excluded
    /// grant are invalid for their account for good). `true` if the
    /// resolution changed.
    pub fn resolve(
        &mut self,
        view: &dyn protocol::delegates::DelegateView,
        grants: &protocol::grants::GrantBook,
        exclusions: &protocol::exclusion::ExclusionBook,
    ) -> bool {
        let (Some(w), Some(b_n)) = (self.weights.as_ref(), self.b_n) else { return false };
        let r = resolve_cycle_with_in(grants, view, self.day(), &w.identity_wallets, b_n, exclusions);
        if self.resolved.as_deref() == Some(&r) {
            return false;
        }
        self.resolved = Some(Arc::new(r));
        self.roster_dirty = true;
        true
    }

    /// Rebuilds Roster_N if an input changed. `Ok(true)` if it changed.
    ///
    /// # Errors
    ///
    /// The protocol crate's (an overflow).
    pub fn rebuild_roster(
        &mut self,
        lease: &LeaseBook,
        exclusions: &protocol::exclusion::ExclusionBook,
        groups: &GroupSet,
    ) -> Result<bool, String> {
        if !self.roster_dirty && self.build.is_some() {
            return Ok(false);
        }
        let (Some(w), Some(resolved)) = (self.weights.as_ref(), self.resolved.as_ref()) else { return Ok(false) };
        let b = build_roster(&RosterInputs {
            cycle_day: self.day(),
            weight_basis: w.weight_basis,
            identity_tdh: &w.identity_tdh,
            identity_wallets: &w.identity_wallets,
            resolved,
            lease,
            exclusions,
            groups,
        })?;
        self.roster_dirty = false;
        if self.build.as_deref() == Some(&b) {
            return Ok(false);
        }
        // A certificate made on the build replaced keeps its build.
        if let Some(old) = self.build.replace(Arc::new(b)) {
            if self.certs.values().any(|c| c.roster_root == old.root) {
                self.cert_builds.insert(old.root, old);
            }
        }
        Ok(true)
    }

    /// The signers of `cert`, read on the roster it was made on: Roster_N
    /// or a build kept for it ([`Self::build_of`]), else a peer's roster
    /// held for it; none when neither is here. Reading a certificate made on
    /// an older roster against Roster_N gives the wrong keys.
    pub fn signers_of(&self, cert: &Certificate) -> BTreeSet<B32> {
        if let Some(b) = self.build_of(cert) {
            return signers(cert, &b);
        }
        self.peer_rosters.get(&cert.roster_root).map(|r| signers_in(cert, r)).unwrap_or_default()
    }

    /// The build `cert` was made on: Roster_N's, or one of
    /// [`Self::cert_builds`].
    pub fn build_of(&self, cert: &Certificate) -> Option<Arc<RosterBuild>> {
        match &self.build {
            Some(b) if b.root == cert.roster_root => Some(b.clone()),
            _ => self.cert_builds.get(&cert.roster_root).cloned(),
        }
    }

    /// Adds a valid vote: whether it was kept (a new vote of the key, or
    /// one of its first [`protocol::votes::VOTES_PER_KEY`] different ones),
    /// and the evidence a second, different vote of a key makes. A vote not
    /// kept (the same message again, or one past the per-key bound) is not
    /// written to the store either (security review M3: an equivocating key
    /// grew the store by one file per root it signed).
    ///
    /// # Errors
    ///
    /// The vote names another cycle.
    /// `seen`: when this node received it or signed it, for the page
    /// ([`CycleMem::vote_seen`]); `None` for a vote read back from the
    /// store.
    pub fn insert_vote(
        &mut self,
        v: AcceptedVote,
        ce: Vec<u8>,
        seen: Option<u64>,
    ) -> Result<(bool, Option<Evidence>), VoteError> {
        let key = v.vote().key_id;
        let inserted = self.votes.insert(v)?;
        if let (Some(t), Inserted::New | Inserted::Equivocation(_)) = (seen, &inserted) {
            let at = self.vote_seen.entry(key).or_insert(t);
            *at = (*at).min(t);
        }
        match inserted {
            Inserted::New => {
                self.vote_ce.entry(key).or_default().push(ce);
                self.roster_dirty = true;
                Ok((true, None))
            }
            Inserted::Duplicate => Ok((false, None)),
            Inserted::Equivocation(e) => {
                let list = self.vote_ce.entry(key).or_default();
                if !list.contains(&ce) {
                    list.push(ce);
                }
                self.roster_dirty = true;
                Ok((true, Some(*e)))
            }
        }
    }

    /// The certificate context at `now`, held on the same side of the final
    /// time as the day's own time (its phase): a clock running ahead can't
    /// make a certificate FINAL, or stop it taking signers, before the day
    /// is final here, and one set back can't take them after.
    pub fn cert_context<'a>(
        &'a self,
        network_id: B32,
        build: &'a RosterBuild,
        exclusions: &'a protocol::exclusion::ExclusionBook,
        held_roots: &'a BTreeSet<B32>,
        now: u64,
    ) -> CertContext<'a> {
        self.cert_context_at(network_id, build, exclusions, held_roots, self.cert_time(now))
    }

    /// The time the day's certificates are judged at ([`Self::cert_context`]):
    /// `now`, on the same side of the final time as the day's phase.
    pub fn cert_time(&self, now: u64) -> u64 {
        use node_api::sm::cycle::{Phase, Stage};
        match self.sm.stage {
            // A day with no window fixed yet has no time of its own: the
            // certificates of a day it has not worked out are judged as sent.
            Stage::Closed { .. } => now,
            // Certified or frozen: past the final time, whatever the phase
            // (a record from before the cycle's state was kept).
            Stage::Certified { .. } | Stage::Frozen { .. } => now.max(self.window.final_at()),
            _ if self.sm.phase >= Phase::Final => now.max(self.window.final_at()),
            _ => now.min(self.window.final_at().saturating_sub(1)),
        }
    }

    /// The certificate context at `at` exactly, for a caller that judges a
    /// certificate at a time of its own choosing (a partial certificate held
    /// again after a restart, merged as of before the final time).
    /// [`Self::cert_context`] is the one to use otherwise.
    pub fn cert_context_at<'a>(
        &'a self,
        network_id: B32,
        build: &'a RosterBuild,
        exclusions: &'a protocol::exclusion::ExclusionBook,
        held_roots: &'a BTreeSet<B32>,
        at: u64,
    ) -> CertContext<'a> {
        CertContext {
            network_id,
            build,
            network_tdh: self.weights.as_ref().map_or(0, |w| w.network_tdh),
            window: self.window,
            now: at,
            exclusions,
            held_roots,
        }
    }

    /// Whether the cycle's authorization lists `key`: it can sign the
    /// cycle. A key the authorization leaves out (never authorized, or
    /// counted from a later cycle) can't, so the comparison doesn't wait
    /// for it. Before the cycle's grants are resolved, every key may.
    pub fn authorizes(&self, key: &B32) -> bool {
        self.resolved.as_ref().is_none_or(|r| r.key(key).is_some())
    }

    /// Whether the day's window ended: on a trusted clock
    /// ([`node_api::sm::cycle::Cycle::window_over`]), or the day is certified
    /// or frozen. Never by the clock alone.
    pub fn window_ended(&self) -> bool {
        self.sm.window_over
            || matches!(
                self.sm.stage,
                node_api::sm::cycle::Stage::Certified { .. } | node_api::sm::cycle::Stage::Frozen { .. }
            )
    }

    /// Whether `key` closed the cycle: a signed key once its vote is
    /// published or its window ended (a vote never sent by then never will
    /// be); any other key once the day settled (it says why, or its window
    /// ended). The one rule [`Self::keys_open`] and
    /// [`crate::compare::key_state`] read, so the two can't drift.
    pub fn key_closed(&self, key: &B32) -> bool {
        match self.outcome(key) {
            Some(o) if o.outcome == Outcome::Signed => o.published_unix.is_some() || self.window_ended(),
            // A key the comparison didn't wait for, one the signer refused
            // for good, or one on a day whose comparison went out, can't sign
            // it either. A key the signer didn't know may come back after a
            // restart: it still holds.
            _ => {
                !self.authorizes(key)
                    || self.sm.compare_sent
                    || self.sm.unwaited.contains(&h32(key))
                    || self.sm.refused.contains(&h32(key))
                    || self.record.not_signed.is_some()
                    || self.window_ended()
            }
        }
    }

    /// Whether any of `keys` has not closed the cycle ([`Self::key_closed`]).
    pub fn keys_open(&self, keys: &[B32], _now: u64) -> bool {
        keys.iter().any(|k| !self.key_closed(k))
    }
}

/// Every account this node's keys are listed for in held grants.
pub fn own_accounts(grants: &protocol::grants::GrantBook, keys: &[B32]) -> BTreeSet<Address> {
    keys.iter().flat_map(|k| grants.grants_listing(k).map(|g| g.wallet()).collect::<Vec<_>>()).collect()
}

/// One peer's statement of a day's certificate ([`Core::heard`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Heard {
    /// The accounts the certificate states.
    pub accounts: u32,
    /// It was sent as final.
    pub final_: bool,
    /// Its stated weight is Strong (more than two thirds of W).
    pub strong: bool,
    /// Keys whose votes it aggregates (the ring's k): round 6, a joiner's
    /// ring stayed a hollow track while day one was signed and final.
    pub keys: u32,
    /// Keys on its roster (the ring's n).
    pub roster_keys: u32,
    /// Its stated signed weight, per million of W (the arc).
    pub weight_ppm: u32,
}

/// A certificate peers sent of a day this node cannot check
/// ([`Core::reported`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reported {
    /// The heaviest one sent of its root (final first).
    pub cert: Certificate,
    /// The peers that sent its root, at most [`HEARD_PEERS`].
    pub peers: BTreeSet<PeerRef>,
}

/// Roots kept per day in [`Core::reported`].
pub const REPORTED_ROOTS: usize = 4;

/// Days of hearsay kept, back from today.
pub const HEARD_DAYS: u32 = 14;
/// Peers' statements kept per day.
pub const HEARD_PEERS: usize = 16;

/// The node's state.
#[derive(Debug)]
pub struct Core {
    /// Grants held.
    pub grants: Grants,
    /// The lease.
    pub lease: LeaseBook,
    /// Exclusions and their journal.
    pub exclusions: Exclusions,
    /// Evidence kept (first per key and cycle).
    pub evidence: EvidencePool,
    /// Alerts.
    pub alerts: Alerts,
    /// Settings kept across runs.
    pub settings: Settings,
    /// Cycles in memory.
    pub cycles: BTreeMap<u32, CycleMem>,
    /// The 6529 chain's TDH days this node lacks, worked out again
    /// ([`crate::backfill`]).
    pub backfill: crate::backfill::State,
    /// This node's keys.
    pub keys: Vec<KeyInfo>,
    /// Their keyIds.
    pub key_ids: Vec<B32>,
    /// 0.31.7, the family pack: the possession proofs made since this start
    /// (a join code, a draft, a key made for an account), by keyId, each
    /// the wallet it was made for. Only the check of the most accounts for
    /// one computer reads it (`account::past_the_most`): the key list stays
    /// what the signer held at the start, as rc.26's did, until a restart
    /// reads the keys' records again.
    pub proofs: BTreeMap<B32, Address>,
    /// The cap's groups.
    pub groups: GroupSet,
    /// What the reports say about where the node runs.
    pub labels: Labels,
    /// `[location]` as a `Configure` from Settings changed it in this run
    /// (owner, 14 Nov: it applies at once); `None`: as the start read it.
    pub location: Option<node_api::config::LocationSection>,
    /// `softwareId`.
    pub software_id: B32,
    /// The latest weights computed (proxied on a devnet): who may publish
    /// grants (P53 §8.4).
    pub latest_weights: Option<Arc<IdentityWeights>>,
    /// Wallet to cid over `latest_weights`.
    pub wallet_cid: Arc<BTreeMap<Address, B32>>,
    /// The grants this node wants and lacks, and when it asks for them
    /// (`crate::sm::grantfetch`; its shell is `crate::grantsync`).
    pub grant_fetch: crate::sm::grantfetch::State,
    /// Votes of these cycles to fetch from these peers.
    pub wanted_votes: BTreeSet<(u32, PeerRef)>,
    /// rc.8 catch-up (validator-v1 §6.6): what this node asks peers for
    /// after a start, a join or a wake from sleep, until done.
    pub catch_up: Option<CatchUp>,
    /// Whether a grant may have been left for want of weights, and when the
    /// node last asked peers again for every grant ([`crate::sm::grant_reask`]).
    pub reask: crate::sm::grant_reask::Reask,
    /// The wall clock at the last step: a gap of minutes is a wake from
    /// sleep (`crate::driver`'s `WAKE_GAP`).
    pub last_step_wall: Option<std::time::SystemTime>,
    /// Roster objects to fetch: (cycle, rosterRoot, the peer that used it).
    pub wanted_rosters: BTreeSet<(u32, B32, PeerRef)>,
    /// Second votes the validator saw: evidence to make.
    pub conflicts: Vec<(AcceptedVote, Vec<u8>)>,
    /// Evidence made from votes, to keep and publish.
    pub conflicts_evidence: Vec<Evidence>,
    /// When the data source is polled next.
    pub next_poll_at: u64,
    /// D130, D156: taking the history from the network, one typed state
    /// ([`crate::sm::join`]): the phase, the walk, the attempts, the note
    /// the status shows.
    pub join: crate::sm::join::Join,
    /// The shell's watch over the join's walk ([`crate::sm::walk_watch`]):
    /// each walk's number, a walk with nothing new for ten minutes given
    /// up, a retry that can't start logged.
    pub walk_watch: crate::sm::walk_watch::Watch,
    /// Whether the lease of the last eight cycles is still to be taken
    /// from peers' FINAL certificates, and the days before the chain's
    /// first from its checkpoint (I14, D168; [`crate::sm::lease_catchup`]).
    pub lease_catchup: crate::sm::lease_catchup::LeaseCatchUp,
    /// The day of a certificate checked on another validator's roster that
    /// showed this node's lease short
    /// ([`crate::sm::lease_catchup::Beside::short`]), since the last lease
    /// job a peer served ended: the catch-up's `short` while it is today's
    /// or yesterday's.
    pub lease_short: Option<u32>,
    /// The highest join progress the status showed in this join (B101:
    /// `api::forward_only`).
    pub join_shown: Option<u32>,
    /// Whether this process looked once at when the data directory first
    /// held its history (`Settings::history_from_unix`).
    pub history_from_checked: bool,
    /// The FINAL certificate of the cycle the network agreed on (D130), as
    /// the peers that agreed serve it and verified by
    /// `protocol::reports::agreed_history`: that cycle's record shows it
    /// from the agreement on, before the history is downloaded.
    pub agreed_cert: Option<protocol::messages::Certificate>,
    /// The exclusion timeline owed after a join, or after an unreadable
    /// exclusion book, and this process's walk of it
    /// ([`crate::sm::timeline`]; only [`crate::sm::timeline_shell`] changes it).
    pub timeline: crate::sm::timeline::State,
    /// When each peer's last certificate per cycle was accepted.
    pub cert_rate: BTreeMap<(PeerRef, u32), u64>,
    /// Grants accepted per account per cycle.
    pub grant_rate: BTreeMap<(Address, u32), u32>,
    /// Grants whose verdict the log already has, by `grantHash`: one line
    /// each however often peers send it ([`Core::log_grant_once`]).
    pub grants_logged: BTreeSet<B32>,
    /// What peers' certificates stated of days this node could not check
    /// them for (no roster: its history is not here yet), per peer: kept
    /// for the page's unheld days, never as a certificate.
    pub heard: BTreeMap<u32, BTreeMap<PeerRef, Heard>>,
    /// When peers were last asked what they hold of a day [`Self::heard`]
    /// has from one peer only (protocol time).
    pub heard_asked: BTreeMap<u32, u64>,
    /// The certificates behind [`Self::heard`], as they state themselves:
    /// per day and root the heaviest one and the peers that sent that root
    /// (`NetworkView.reported`). Hearsay, never checked, never forwarded.
    pub reported: BTreeMap<u32, BTreeMap<B32, Reported>>,
    /// Evidence held and not yet recorded in the exclusion book, with its
    /// arrival ([`crate::sm::evidence`]); kept in the settings.
    pub evidence_sm: crate::sm::evidence::State,
    /// Connected peers.
    pub peers: BTreeSet<PeerRef>,
    /// Network warnings.
    pub net_warnings: Vec<String>,
    /// When the data source's polls began to fail, while they do.
    pub poll_failing_since: Option<u64>,
    /// Books to write at the end of the tick.
    pub dirty: Dirty,
    /// Protocol time of the last tick.
    pub now: u64,
    /// Protocol time this process started: a window that closed after it
    /// closed while the node ran (still catching up), one before it while
    /// the node was off.
    pub process_started: u64,
    /// The network's first signing cycle, when the node knows it from its
    /// genesis (a devnet): no grant counts before it, whatever its
    /// reference block (a devnet's genesis grants refer to the weights-only
    /// cycle before it).
    pub network_first_day: Option<u32>,
    /// The last look at each open day's authorizations
    /// (`crate::grant_watch::Looked`), not kept: a start looks again.
    pub grant_looked: BTreeMap<u32, crate::grant_watch::Looked>,
    /// rc.26: when the sure first signed days are next judged
    /// (`crate::members::remember_first_signed`), protocol time; 0 at a
    /// start.
    pub first_sure_at: u64,
    /// Something the API shows changed.
    pub changed: bool,
    /// Counts the API caches built ([`crate::api::Cache::seq`]).
    pub cache_seq: u64,
    /// Protocol time since which no peer has been connected (`NO_PEERS`).
    pub no_peers: crate::sm::no_peers::NoPeers,
    /// When the grants submitted here and not yet sent to a peer are tried
    /// again.
    pub next_grant_send_at: u64,
    /// rc.27: when OTHER_KEY_STOPPED's pass ran last ([`crate::other_keys`]),
    /// protocol time; 0 before its first, which a start makes at once.
    pub other_keys_at: u64,
    /// B93: the recent days this node checked forward from a history
    /// checkpoint while it has no history ([`crate::chain`]).
    pub chain: crate::chain::ChainSeen,
    /// When the checkpoint chain runs ([`crate::node::Job::Chain`]).
    pub chain_runs: crate::chain::ChainRuns,
    /// The Roster object [`Self::agreed_cert`] verifies against, as the
    /// walk kept it in the store: that day's record shows each account's
    /// weight.
    pub agreed_roster: Option<Arc<protocol::messages::Roster>>,
    /// B82: the data source's block scan as the API's cache builder last
    /// saw it: where the pass started and the rate (`DataView::blocks`).
    pub blocks: crate::blocks::BlockMeter,
    /// B145: when the join's stage began and its count last moved, as the
    /// API's cache builder last saw them (`DataView::moved_unix`).
    pub stage_clock: crate::blocks::StageClock,
    /// Whether the clock is trusted for the steps that can't be undone, as
    /// the last pass read it ([`node_api::sm::clock_trust`]).
    pub clock_trust: node_api::sm::clock_trust::State,
    /// How far the days' own time stands from the clock's, as the last pass
    /// read the clock ([`crate::sm::shell::day_offset`]); `None` while it
    /// holds (and before the first pass).
    pub day_offset: Option<i64>,
    /// Since when the clock has had no reference at all, in monotonic
    /// seconds where the clock has them, else by its own time: the days'
    /// time holds from then ([`crate::sm::shell::hold_for`]).
    pub clock_unknown_since: Option<u64>,
    /// The same, from the first such reading after the beacon servers were
    /// first asked ([`node_api::Clock::servers_asked`]): a slow start
    /// (Tor) hasn't had its chance at a reference before
    /// ([`crate::sm::shell::hold_for`]).
    pub clock_asked_since: Option<u64>,
    /// The last time the references vouched for, with the monotonic and
    /// wall seconds it was read at, as the last pass that had both read
    /// them: carried on for the LATE rule's finality time
    /// ([`crate::sm::shell::carried`]).
    pub vouch_anchor: Option<(u64, u64, u64)>,
    /// How far a raw finality stamp (`Prepared::finality_raw`) is corrected
    /// on a clock that can't be trusted, as the last pass read it
    /// ([`crate::sm::shell::finality_offset`]); `None` while the days' time
    /// holds. A stamp the clock vouched for is never corrected.
    pub finality_offset: Option<i64>,
}

/// rc.8 catch-up (validator-v1 §6.6: grants, the open window's votes,
/// final certificates and evidence converge by gossip and by sync). After
/// a start, a join or a wake from sleep, a node asks two peers for today's
/// votes in full, the final certificates of the last eight days it lacks,
/// every grant they hold, and today's evidence: each part twice, ten
/// minutes apart, from the first step at which what it needs is here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatchUp {
    /// Why: "a start", "the join", "a wake from sleep".
    pub reason: &'static str,
    /// Protocol time it became due (0: at the first step).
    pub since: u64,
    /// The parts: votes, final certificates, grants, evidence.
    pub parts: [CatchUpPart; 4],
}

/// One part of a [`CatchUp`]: rounds done, and when the next may run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CatchUpPart {
    pub rounds: u8,
    pub next_at: u64,
}

impl CatchUp {
    /// Rounds of each part.
    pub const ROUNDS: u8 = 2;
    pub const VOTES: usize = 0;
    pub const FINALS: usize = 1;
    pub const GRANTS: usize = 2;
    pub const EVIDENCE: usize = 3;

    pub fn new(reason: &'static str, now: u64) -> Self {
        CatchUp { reason, since: now, parts: [CatchUpPart::default(); 4] }
    }

    /// Every part ran its rounds.
    pub fn done(&self) -> bool {
        self.parts.iter().all(|p| p.rounds >= Self::ROUNDS)
    }

    /// Whether part `i` may run a round at `now`.
    pub fn due(&self, i: usize, now: u64) -> bool {
        self.parts[i].rounds < Self::ROUNDS && now >= self.parts[i].next_at
    }

    /// Part `i` ran a round at `now`; the next is `gap` later.
    pub fn ran(&mut self, i: usize, now: u64, gap: u64) {
        self.parts[i].rounds += 1;
        self.parts[i].next_at = now + gap;
    }
}

/// Books to write.
#[derive(Clone, Copy, Debug, Default)]
pub struct Dirty {
    /// Grants.
    pub grants: bool,
    /// The lease.
    pub lease: bool,
    /// Exclusions.
    pub exclusions: bool,
    /// Alerts.
    pub alerts: bool,
    /// Settings.
    pub settings: bool,
}

impl Core {
    /// The key ids as a slice.
    pub fn keys(&self) -> &[B32] {
        &self.key_ids
    }

    /// Whether the last pass trusted the clock: the steps that can't be
    /// undone run only then.
    pub fn trusted(&self) -> bool {
        self.clock_trust.untrusted_since.is_none()
    }

    /// The clock as the cycles read it at `now`: its trust and the days'
    /// time, both as the last pass read the clock.
    pub(crate) fn reading(&self, now: u64) -> crate::sm::shell::Reading {
        let day = self.day_offset.map(|o| {
            let t = i64::try_from(now).unwrap_or(i64::MAX).saturating_add(o);
            u64::try_from(t).unwrap_or(0)
        });
        crate::sm::shell::Reading { trusted: self.trusted(), day }
    }

    /// One step of the alerts machine (`crate::alerts`), its outcome noted.
    /// In a debug build (every test), a raise the code table has no row for
    /// fails at once; a release build reports it as an illegal move.
    fn alerts_step(&mut self, e: node_api::sm::alerts::Event) {
        if let node_api::sm::alerts::Event::Raise { code, level, day, .. } = &e {
            let row = node_api::alerts::AlertCode::parse(code).and_then(|c| node_api::alerts::spec(c, *day, *level));
            debug_assert!(row.is_some(), "no row in node_api::alerts for {code} at {level:?}, day {day:?}");
        }
        let out = crate::alerts::run(&mut self.alerts, e, self.now);
        self.dirty.alerts |= out.persist;
        self.changed |= out.changed;
    }

    /// Raises an alert. Every alert goes to the log once, when it is raised
    /// (ARCHITECTURE.md §2.10), and again if it becomes more urgent.
    pub fn alert(&mut self, level: node_api::types::AlertLevel, code: &str, day: Option<u32>, message: String) {
        let e = node_api::sm::alerts::Event::Raise { code: code.into(), level, day, subject: None, message };
        self.alerts_step(e);
    }

    /// Raises an alert that a later success ends, about `subject` (a job,
    /// a key): it ends once each subject it was raised about has succeeded.
    pub fn alert_about(
        &mut self,
        level: node_api::types::AlertLevel,
        code: &str,
        day: Option<u32>,
        subject: &str,
        message: String,
    ) {
        let subject = Some(subject.to_string());
        self.alerts_step(node_api::sm::alerts::Event::Raise { code: code.into(), level, day, subject, message });
    }

    /// An attempt that `code` (about `day`, and `subject`) may be about
    /// succeeded: ends that alert if it says it tries again.
    pub fn alert_ok(&mut self, code: &str, day: Option<u32>, subject: Option<&str>) {
        let subject = subject.map(str::to_string);
        self.alerts_step(node_api::sm::alerts::Event::Succeeded { code: code.into(), day, subject });
    }

    /// Clears an alert by id: its condition no longer holds.
    pub fn clear_alert(&mut self, id: &str) {
        let (code, day) = match id.split_once(':') {
            Some((c, d)) => match d.parse() {
                Ok(d) => (c, Some(d)),
                Err(_) => (id, None),
            },
            None => (id, None),
        };
        self.alerts_step(node_api::sm::alerts::Event::Clear { code: code.into(), day });
    }

    /// The holder acknowledged alert `id`; `false` when none is shown.
    pub fn acknowledge_alert(&mut self, id: &str) -> bool {
        let shown = self.alerts.by_id.get(id).is_some_and(|a| a.shown());
        self.alerts_step(node_api::sm::alerts::Event::Acknowledge { id: id.into() });
        shown
    }

    /// Once per pass: ends the alerts whose day has moved past their step,
    /// and raises ILLEGAL_TRANSITION for the moves any machine refused.
    pub fn alerts_pass(&mut self) {
        let stages = crate::alerts::stages(&self.alerts, &self.cycles, self.now);
        self.alerts_step(node_api::sm::alerts::Event::Days { stages });
        // Each move is in the log (target `sm`); the alert says it once a
        // day, in words.
        let taken = node_api::sm::take_illegal();
        if !taken.moves.is_empty() || taken.lost > 0 {
            let today = u32::try_from(self.now / 86_400).ok();
            let words = "Part of the validator was asked to do something its rules don't allow, and didn't. The \
                         log names each case. If it shows two days in a row, report it on 6529.io/validator.";
            self.alert(node_api::types::AlertLevel::AL3, node_api::sm::ILLEGAL_TRANSITION, today, words.into());
        }
    }

    /// A key as people check it: its code (UI-SPEC A1, the last 4 bytes of
    /// its public key) when this node holds it, else the keyId's short form.
    pub fn key_code(&self, key_id: &B32) -> String {
        let id = node_api::hex::h32(key_id);
        self.keys
            .iter()
            .find(|k| k.key_id.eq_ignore_ascii_case(&id))
            .and_then(|k| node_api::hex::key_code_hex(&k.pubkey))
            .unwrap_or_else(|| node_api::hex::short_key(key_id))
    }

    /// Sets the latest weights and their wallet index.
    pub fn set_latest_weights(&mut self, w: Arc<IdentityWeights>) {
        if self.latest_weights.as_ref().is_some_and(|l| l.cycle_day > w.cycle_day) {
            return;
        }
        let mut idx = BTreeMap::new();
        for (cid, wallets) in &w.identity_wallets {
            for a in wallets {
                idx.insert(*a, *cid);
            }
        }
        self.wallet_cid = Arc::new(idx);
        self.latest_weights = Some(w);
    }

    /// The newest weights this node holds: the latest it computed (kept
    /// across restarts), else the newest a cycle in memory is weighed with.
    /// The account page, the draft's check and a key's standing read these.
    pub fn newest_weights(&self) -> Option<Arc<IdentityWeights>> {
        self.latest_weights
            .clone()
            .or_else(|| self.cycles.values().filter_map(|c| c.weights.clone()).max_by_key(|w| w.cycle_day))
    }

    /// Whether `account` belongs to an identity with positive TDH in the
    /// latest computed cycle (P53 §8.4: who may publish grants).
    pub fn has_positive_tdh(&self, account: &Address) -> bool {
        let (Some(w), Some(cid)) = (self.latest_weights.as_ref(), self.wallet_cid.get(account)) else { return false };
        w.identity_tdh.get(cid).is_some_and(|t| *t > 0)
    }

    /// Keeps what `from`'s certificate states of a day this node cannot
    /// check it for (no roster yet): its accounts, whether final, whether
    /// Strong by its stated weights. Hearsay for the page, bounded: the
    /// last [`HEARD_DAYS`] days, [`HEARD_PEERS`] peers a day, the highest
    /// statement of each.
    pub fn note_heard(&mut self, cert: &protocol::messages::Certificate, from: &PeerRef, today: u32, network_id: &B32) {
        let day = cert.cycle_day;
        if day > today || day + HEARD_DAYS < today {
            return;
        }
        let weight_ppm = if cert.w == 0 {
            0
        } else {
            u32::try_from((u128::from(cert.signed_weight.min(cert.w)) * 1_000_000) / u128::from(cert.w))
                .unwrap_or(1_000_000)
        };
        // The certificate itself, for the page's meter: per root the
        // heaviest (a final one over a partial of the same weight).
        let roots = self.reported.entry(day).or_default();
        let root = cert.root(network_id);
        if roots.contains_key(&root) || roots.len() < REPORTED_ROOTS {
            let r = roots.entry(root).or_insert_with(|| Reported { cert: cert.clone(), peers: BTreeSet::new() });
            let rank = |c: &Certificate| (c.signed_weight, c.has(protocol::messages::flags::FINAL));
            if rank(cert) > rank(&r.cert) {
                r.cert = cert.clone();
            }
            if r.peers.len() < HEARD_PEERS {
                r.peers.insert(from.clone());
            }
        }
        self.reported.retain(|d, _| *d + HEARD_DAYS >= today);
        let h = Heard {
            accounts: cert.signing_accounts,
            final_: cert.has(protocol::messages::flags::FINAL),
            strong: u128::from(cert.signed_weight) * 3 > u128::from(cert.w) * 2,
            keys: cert.groups.iter().flat_map(|g| g.bitfield.iter()).map(|b| b.count_ones()).sum(),
            roster_keys: cert.roster_count,
            weight_ppm,
        };
        let peers = self.heard.entry(day).or_default();
        if peers.len() >= HEARD_PEERS && !peers.contains_key(from) {
            return;
        }
        let e = peers.entry(from.clone()).or_default();
        *e = Heard {
            accounts: e.accounts.max(h.accounts),
            final_: e.final_ || h.final_,
            strong: e.strong || h.strong,
            keys: e.keys.max(h.keys),
            roster_keys: e.roster_keys.max(h.roster_keys),
            weight_ppm: e.weight_ppm.max(h.weight_ppm),
        };
        let floor = today.saturating_sub(HEARD_DAYS);
        self.heard.retain(|d, _| *d >= floor);
    }

    /// What at least two peers said of `day` ([`Core::note_heard`]): the
    /// lower of the two highest of each count (accounts, keys, roster keys,
    /// weight), so no single peer can raise one, and whether two said final
    /// and Strong. `None` with fewer than two.
    pub fn heard_of(&self, day: u32) -> Option<Heard> {
        let peers = self.heard.get(&day)?;
        if peers.len() < 2 {
            return None;
        }
        let second = |f: fn(&Heard) -> u32| {
            let mut v: Vec<u32> = peers.values().map(f).collect();
            v.sort_unstable_by(|a, b| b.cmp(a));
            v[1]
        };
        Some(Heard {
            accounts: second(|h| h.accounts),
            final_: peers.values().filter(|h| h.final_).count() >= 2,
            strong: peers.values().filter(|h| h.strong).count() >= 2,
            keys: second(|h| h.keys),
            roster_keys: second(|h| h.roster_keys),
            weight_ppm: second(|h| h.weight_ppm),
        })
    }

    /// Whether the log should say what became of grant `hash`: true the
    /// first time only (ARCHITECTURE §2.10: every grant taken or left, one
    /// line each; round 3's founder logged nothing about the grants it
    /// dropped).
    pub fn log_grant_once(&mut self, hash: &B32) -> bool {
        if self.grants_logged.len() >= 4096 {
            self.grants_logged.clear();
        }
        self.grants_logged.insert(*hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A roster padded with every granted key can carry the day's votes as
    /// well as the network's: of two with the same signers, the smaller
    /// ranks first, and more signers rank above either.
    #[test]
    fn a_peer_roster_ranks_by_signers_then_by_fewer_accounts() {
        let seen = |signers: u32, accounts: u32| PeerRosterSeen {
            roster_root: [accounts as u8; 32],
            signers,
            keys: accounts * 2,
            accounts,
        };
        let network = seen(120, 217);
        let padded = seen(120, 400);
        assert!(network.above(&padded) && !padded.above(&network));
        assert!(seen(121, 400).above(&network), "more signatures");
        assert!(!network.above(&network.clone()), "a tie keeps the one held first");
        assert!(!seen(2, 3).above(&network));
    }

    #[test]
    fn windows_round_trip_through_the_record() {
        let w = Window::normal(20_740);
        assert_eq!(window_of(20_740, &window_view(&w)), w);
        let late = Window::for_cycle(20_740, 20_740 * 86_400 + 20 * 3600);
        assert!(late.is_late());
        assert_eq!(window_of(20_740, &window_view(&late)), late);
        assert_eq!(day_of(20_740 * 86_400 + 5), 20_740);
    }

    #[test]
    fn certificates_are_judged_on_the_side_of_the_final_time_the_day_is() {
        use node_api::sm::cycle::{Phase, Stage};
        let mut c = CycleMem::new_closed(20_740, 0);
        let f = c.window.final_at();
        // No window fixed: the time as it is, either side.
        assert_eq!((c.cert_time(f - 10), c.cert_time(f + 10)), (f - 10, f + 10));
        // Worked out, before its final time: never final, whatever the clock.
        c.sm.stage = Stage::Computing { weights_missing: false, missed: None };
        assert_eq!((c.cert_time(f - 10), c.cert_time(f + 3600)), (f - 10, f - 1));
        // Final by the day's time: final, a clock set back included.
        c.sm.phase = Phase::Final;
        assert_eq!((c.cert_time(f - 3600), c.cert_time(f + 10)), (f, f + 10));
        // Certified or frozen (a migrated day's phase may lag): final.
        c.sm.phase = Phase::Open;
        c.sm.stage = Stage::Certified { reason: None };
        assert_eq!(c.cert_time(f - 3600), f);
        c.sm.stage = Stage::Frozen { reason: None };
        assert_eq!(c.cert_time(f - 3600), f);
    }

    #[test]
    fn outcomes_are_kept_sorted_and_found() {
        let mut c = CycleMem::new_closed(5, 5 * 86_400);
        c.outcome_mut(&[9; 32]).outcome = Outcome::Signed;
        c.outcome_mut(&[1; 32]);
        assert_eq!(c.record.keys.len(), 2);
        assert!(c.record.keys[0].key_id < c.record.keys[1].key_id);
        assert_eq!(c.outcome(&[9; 32]).unwrap().outcome, Outcome::Signed);
        assert!(c.outcome(&[3; 32]).is_none());
        // An unpublished vote keeps the cycle open for the blind gate; so does
        // an unsettled key before the window closes.
        assert!(c.keys_open(&[[9; 32]], 5 * 86_400 + 10));
        c.outcome_mut(&[9; 32]).published_unix = Some(1);
        assert!(!c.keys_open(&[[9; 32]], 5 * 86_400 + 10));
        assert!(c.keys_open(&[[1; 32]], 5 * 86_400 + 10));
        // The clock alone closes nothing; the window's end does.
        assert!(c.keys_open(&[[1; 32]], c.window.closes + 1));
        c.sm.window_over = true;
        assert!(!c.keys_open(&[[1; 32]], c.window.closes + 1));
    }
}
