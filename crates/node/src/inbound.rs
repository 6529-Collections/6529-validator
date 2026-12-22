//! What the node tells the network (ARCHITECTURE.md §2.5, §3.5): the
//! verdict on each gossip message ([`InboundValidator`]) and the answers to
//! sync requests ([`SyncServer`]).
//!
//! Verdicts are judged against the node's current state under a short
//! lock; signature and pairing checks run outside it, on `Arc` snapshots.
//! A vote that passes is put into its cycle's vote set here, so a second,
//! different vote of the same key is caught at once (it is not forwarded;
//! the driver makes Evidence of it). Votes that arrive before the node can
//! judge them (its cycle not prepared yet, or a grant not held) are kept
//! aside, bounded, and judged when it can, with their receipt time. So are
//! daily reports of keys a held grant proves, checked against that key.

use crate::core::{
    day_of, Core, EarlyReport, PeerCert, EARLY_REPORTS_PER_CYCLE, OTHER_BASES_LOGGED, OTHER_BASIS_RELAYERS,
    PENDING_PER_CYCLE, PENDING_UNKNOWN_PER_CYCLE,
};
use crate::node::Shared;
use node_api::ports::{InboundValidator, ObjectKind, PeerRef, SyncServer, TopicKind, Verdict};
use node_api::sync::{GrantQuery, ObjectQuery, SyncAnswer, SyncRequest, ANSWER_MAX_BYTES, GRANTS_MAX, VOTES_PAGE_MAX};
use node_api::{PortError, B32};
use protocol::ce::TopLevel;
use protocol::certificate::{verify_with_local_roster, verify_with_peer_roster, CertError};
use protocol::delegates::ChainState;
use protocol::exclusion::{named_key, verify_evidence, EvidenceError, REPEAT_WINDOW_CYCLES};
use protocol::grants::{validate_delegate_grant, validate_grant};
use protocol::messages::{Certificate, CompareReport, CycleReport, Evidence, Grant, Message, Roster, Vote};
use protocol::reports::{validate_compare_report, validate_cycle_report};
use protocol::votes::{validate_vote, GossipAction, VoteError};
use std::sync::{Arc, MutexGuard};

/// Grants accepted per account per cycle (P53 §8.2 [E]), gossip and sync
/// together.
pub use crate::grantsync::GRANTS_PER_ACCOUNT_PER_CYCLE;
/// Certificates accepted per peer per cycle per this many seconds.
pub const CERT_RATE_SECS: u64 = 15 * 60;

/// Held votes of one key kept per cycle unchecked: those naming a grant the
/// fetch machine would not want, whose signature is not checked.
const PENDING_UNCHECKED_PER_KEY: usize = 4;

/// The node's verdicts and sync answers.
pub struct Inbound {
    pub(crate) shared: Arc<Shared>,
}

impl std::fmt::Debug for Inbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Inbound")
    }
}

/// A grant as the log names it: its hash in the short form every other
/// screen uses (`0x9d2e…1d4c`; round 6's operator: "1F2F.B61E" here,
/// "0x9d2e…1d4c" everywhere else), its wallet, its authorization number and
/// the codes of the keys it lists (none: a revocation).
pub(crate) fn grant_words(g: &Grant, hash: &B32) -> String {
    let codes: Vec<String> = g.keys.iter().map(|k| node_api::hex::key_code(&k.pubkey.to_bytes())).collect();
    let keys =
        if codes.is_empty() { "no keys (a revocation)".to_string() } else { format!("key {}", codes.join(", ")) };
    format!("grant {} of {} (authorization #{}, {keys})", short_hash(hash), g.account, g.auth_version)
}

/// A grant as gossip brings it: the account's own (schemaVersion 1), or one
/// its delegate signed (schemaVersion 2, P53 §5.2).
#[derive(Clone, Copy)]
enum Incoming<'a> {
    Own(&'a Grant),
    Delegate(&'a protocol::messages::DelegateGrant),
}

impl<'a> Incoming<'a> {
    /// The grant's fields: its account is the wallet's either way.
    fn grant(self) -> &'a Grant {
        match self {
            Incoming::Own(g) => g,
            Incoming::Delegate(d) => &d.grant,
        }
    }

    /// `grantHash`: the digest its signature is over.
    fn grant_hash(self, registry_domain: &B32) -> B32 {
        match self {
            Incoming::Own(g) => g.grant_hash(registry_domain),
            Incoming::Delegate(d) => d.grant_hash(registry_domain),
        }
    }
}

/// The states of the 6529 chain a grant from gossip is tested in (P53
/// §7.3): each cycle this node holds whose window is open, and the latest
/// final state. A delegate's grant is forwarded when its signer is the
/// account's delegate in one of them. A draft's `authVersion` is counted
/// over the grants that pass in one of them too (`api`).
pub(crate) fn delegate_states(core: &Core) -> Vec<ChainState> {
    let open = core.cycles.iter().filter(|(_, c)| !c.window_ended()).map(|(day, _)| ChainState::Cycle(*day));
    open.chain([ChainState::LatestFinal]).collect()
}

/// `0x9d2e…1d4c`: a hash as the CLI and the page shorten it.
pub(crate) fn short_hash(hash: &B32) -> String {
    let h = node_api::hex::h32(hash);
    format!("{}…{}", &h[..6], &h[h.len() - 4..])
}

fn verdict(a: GossipAction) -> Verdict {
    match a {
        GossipAction::Accept => Verdict::Accept,
        GossipAction::Ignore => Verdict::Ignore,
        GossipAction::Reject => Verdict::Reject,
    }
}

impl Inbound {
    fn lock(&self) -> MutexGuard<'_, Core> {
        self.shared.lock()
    }

    fn vote(&self, v: &Vote, from: &PeerRef, receipt: u64) -> Verdict {
        // A day this chain does not count (D168): before a later chain's
        // first signed day, or from the next chain's on. Not a fault.
        if !self.shared.network.counts_day(v.cycle_day) {
            return Verdict::Ignore;
        }
        // rc.7: a vote of this node's own key that it never made stops the
        // key at once (`crate::elsewhere`), before the driver signs again.
        let own = crate::elsewhere::own_key(&self.lock(), &v.key_id);
        if let Some(pk) = own {
            if let Some(e) = crate::elsewhere::vote_seen(&self.shared, v, &pk) {
                let mut core = self.lock();
                crate::elsewhere::stop(&self.shared, &mut core, v.key_id, v.cycle_day, e, None);
            }
        }
        let nid = self.shared.network.network_id;
        let ce = match protocol::ce::TopLevel::encode(v) {
            Ok(ce) => ce,
            Err(_) => return Verdict::Reject,
        };
        let (window, resolved, excl, weights) = {
            let mut core = self.lock();
            let today = day_of(core.now.max(receipt));
            let known_key = core.grants.book.grants_listing(&v.key_id).next().is_some();
            let Some(c) = core.cycles.get_mut(&v.cycle_day) else {
                return Verdict::Ignore;
            };
            if c.votes.of_key(&v.key_id).iter().any(|a| a.vote() == v) {
                return Verdict::Ignore;
            }
            let Some(resolved) = c.resolved.clone() else {
                // Not judged yet: kept aside when it could count. A key no
                // held grant lists too, a few per cycle: its grant is asked
                // for once the cycle is judged (round 3: a vote that came
                // before this node had resolved the day, from a key whose
                // grant it had not had, was dropped, and day one's
                // certificate here lacked a signer the network had).
                let near = v.cycle_day + 1 >= today && v.cycle_day <= today;
                let room =
                    c.pending.len() < PENDING_PER_CYCLE && (known_key || c.pending_unknown < PENDING_UNKNOWN_PER_CYCLE);
                if near && room {
                    c.pending.push((v.clone(), ce, receipt, from.clone()));
                    if !known_key {
                        c.pending_unknown += 1;
                    }
                }
                return Verdict::Ignore;
            };
            let (window, weights) = (c.window, c.weights.clone());
            (window, resolved, core.exclusions.book.clone(), weights)
        };
        match validate_vote(v, &nid, &window, &resolved, &excl, receipt) {
            Ok(acc) => {
                // TDH is the cost of gossip (P53 §8.4; conformance C8.15): a
                // vote of an identity with no TDH in N-1 weighs nothing and
                // is neither kept nor forwarded.
                if weights.as_ref().is_some_and(|w| w.identity_tdh.get(&acc.cid()).is_none_or(|t| *t == 0)) {
                    return Verdict::Ignore;
                }
                let mut core = self.lock();
                let cid = acc.cid();
                let day = v.cycle_day;
                let Some(c) = core.cycles.get_mut(&day) else { return Verdict::Ignore };
                let first = c.votes.of_key(&v.key_id).is_empty();
                if !first {
                    // A second, different vote: Evidence, not a forwarded vote.
                    core.conflicts.push((acc, ce));
                    return Verdict::Ignore;
                }
                match c.insert_vote(acc, ce, Some(receipt)) {
                    Ok((true, _)) => {
                        core.lease.record(cid, day);
                        core.dirty.lease = true;
                        Verdict::Accept
                    }
                    Ok((false, _)) | Err(_) => Verdict::Ignore,
                }
            }
            Err(e @ (VoteError::NotGranted | VoteError::WrongGrant)) => {
                let book = {
                    let mut core = self.lock();
                    if core.grants.book.get(&v.grant_hash).is_some() {
                        return verdict(e.gossip_action());
                    }
                    // A grant the fetch machine would not want (its key's
                    // two hashes for the cycle are taken, or it gave up on
                    // this one): the vote waits for it with no signature
                    // check, so a real vote replayed with ever new made-up
                    // hashes costs at most two BLS verifications a cycle.
                    let hash = node_api::hex::h32(&v.grant_hash);
                    let key = node_api::hex::h32(&v.key_id);
                    let cfg = crate::grantsync::cfg();
                    if !crate::sm::grantfetch::admits(cfg, &core.grant_fetch, &hash, &key, v.cycle_day) {
                        // Unchecked, so a few per key at most, and each once:
                        // made-up votes of a key whose room is taken crowd
                        // out no other key's.
                        if let Some(c) = core.cycles.get_mut(&v.cycle_day) {
                            let of_key = c.pending.iter().filter(|p| p.0.key_id == v.key_id);
                            let (n, again) = of_key.fold((0, false), |(n, a), p| (n + 1, a || p.0 == *v));
                            if !again && n < PENDING_UNCHECKED_PER_KEY && c.pending.len() < PENDING_PER_CYCLE {
                                c.pending.push((v.clone(), ce, receipt, from.clone()));
                            }
                        }
                        return verdict(e.gossip_action());
                    }
                    core.grants.book.clone()
                };
                // An unknown grant. The vote's signature first, outside the
                // lock, when a held grant proves its key: a forged vote makes
                // this node ask nobody for anything (security review H2).
                let known = match crate::grantsync::vote_signature(&book, v, &nid) {
                    Some(false) => return Verdict::Reject,
                    Some(true) => true,
                    None => false,
                };
                // Fetched by sync within the bounds of `grantsync::want`; the
                // vote judged then.
                let mut core = self.lock();
                crate::grantsync::want(&mut core, v, from, known, receipt);
                if let Some(c) = core.cycles.get_mut(&v.cycle_day) {
                    // A key no held grant proves: made-up ones cost nothing,
                    // so they are bounded apart, as before the day is judged.
                    let room = known || c.pending_unknown < PENDING_UNKNOWN_PER_CYCLE;
                    if room && c.pending.len() < PENDING_PER_CYCLE {
                        c.pending.push((v.clone(), ce, receipt, from.clone()));
                        if !known {
                            c.pending_unknown += 1;
                        }
                    }
                }
                verdict(e.gossip_action())
            }
            Err(e) => verdict(e.gossip_action()),
        }
    }

    /// A grant from gossip, of either schemaVersion. The gates come first,
    /// under the lock: held already, older than the account's latest, the
    /// account's limit for the cycle, no TDH. Then the signatures, outside
    /// it: a bad one is rejected. A delegate's grant whose signer is not the
    /// account's delegate, in any state it is tested in, is ignored
    /// ([`protocol::grants::GrantError::gossip_action`]). Last the referenced
    /// block.
    fn grant(&self, incoming: Incoming<'_>, receipt: u64) -> Verdict {
        let g = incoming.grant();
        let rd = self.shared.network.registry_domain;
        let hash = incoming.grant_hash(&rd);
        let today = day_of(receipt);
        let view = self.shared.delegate_view();
        let states = {
            let mut core = self.lock();
            if core.grants.book.get(&hash).is_some() {
                return Verdict::Ignore;
            }
            let states = delegate_states(&core);
            if core.grants.book.latest_auth_version_in(view, &states, &g.account).is_some_and(|l| g.auth_version < l) {
                // An older authVersion is still forwarded while it is the
                // grant in effect for the current cycle: a newer one whose
                // refBlock is after B_N does not count yet (P53 §5.2), and a
                // node that saw it first must still take and pass on the one
                // that does (conformance I10). B_N is the newest this node
                // holds; without one, the newer grant is taken as in effect.
                let b_n = core.cycles.iter().rev().find_map(|(day, c)| c.b_n.map(|b| (*day, b)));
                let superseded = match b_n {
                    None => true,
                    Some((_, b)) if g.ref_block_number > b => true,
                    Some((day, b)) => match core.grants.book.grant_for_wallet_in(view, day, &g.account, b) {
                        protocol::grants::WalletGrant::Grant(h) => h.grant().auth_version > g.auth_version,
                        protocol::grants::WalletGrant::Voided(v) => v > g.auth_version,
                        protocol::grants::WalletGrant::None => false,
                    },
                };
                if superseded {
                    return Verdict::Ignore;
                }
            }
            if core.grant_rate.get(&(g.account, today)).copied().unwrap_or(0) >= GRANTS_PER_ACCOUNT_PER_CYCLE {
                return Verdict::Ignore;
            }
            if !core.has_positive_tdh(&g.account) {
                // Asked for again once there are weights (`sm::grant_reask`).
                if core.latest_weights.is_none() {
                    use crate::sm::grant_reask::{step, Event};
                    core.reask = step(core.reask, Event::Left, core.now).0;
                }
                if core.log_grant_once(&hash) {
                    let why = match &core.latest_weights {
                        Some(w) => format!("the wallet holds no TDH in cycle {}, this node's latest", w.cycle_day),
                        None => "this node has no TDH to check the wallet against until it computes a cycle".into(),
                    };
                    tracing::info!("{} left: {why}", grant_words(g, &hash));
                }
                return Verdict::Ignore;
            }
            states
        };
        // Signatures first: a bad one is rejected whatever the refBlock. A
        // delegate's grant is tested for its signer before any possession
        // proof (P53 §7.3).
        let checked = match incoming {
            Incoming::Own(g) => validate_grant(g, &rd, true),
            Incoming::Delegate(d) => validate_delegate_grant(d, &rd, view, &states, true),
        };
        let valid = match checked {
            Ok(valid) => valid,
            Err(e) if e.gossip_action() == GossipAction::Ignore => {
                if self.lock().log_grant_once(&hash) {
                    tracing::info!("{} left: {e}", grant_words(g, &hash));
                }
                return Verdict::Ignore;
            }
            Err(_) => {
                if self.lock().log_grant_once(&hash) {
                    tracing::info!("{} rejected: a wallet signature or possession proof fails", grant_words(g, &hash));
                }
                return Verdict::Reject;
            }
        };
        match self.shared.chain.block_is_canonical(g.ref_block_number, &g.ref_block_hash) {
            Ok(true) => {
                // Kept here, checked once: the driver applies the accepted
                // message without validating it again under its lock.
                let mut core = self.lock();
                if core.grant_rate.get(&(g.account, today)).copied().unwrap_or(0) >= GRANTS_PER_ACCOUNT_PER_CYCLE {
                    return Verdict::Ignore;
                }
                if core.grants.insert(valid) {
                    core.dirty.grants = true;
                    core.changed = true;
                    if core.log_grant_once(&hash) {
                        tracing::info!("{} taken from a peer", grant_words(g, &hash));
                    }
                }
                *core.grant_rate.entry((g.account, today)).or_default() += 1;
                Verdict::Accept
            }
            Ok(false) => {
                if self.lock().log_grant_once(&hash) {
                    let n = g.ref_block_number;
                    tracing::info!(
                        "{} rejected: its block {n} is not on the chain this node follows",
                        grant_words(g, &hash)
                    );
                }
                Verdict::Reject
            }
            // Not known to the data source yet.
            Err(_) => Verdict::Ignore,
        }
    }

    fn certificate(&self, cert: &Certificate, from: &PeerRef, receipt: u64) -> Verdict {
        let nid = self.shared.network.network_id;
        let (build, ours, peer_roster, book, other) = {
            let mut core = self.lock();
            let last = core.cert_rate.get(&(from.clone(), cert.cycle_day)).copied();
            // A day this node cannot check a certificate of (its history is
            // not here yet): what the peer stated, kept as hearsay for the
            // page, and the certificate left (P53 §8.2).
            let checkable = core.cycles.get(&cert.cycle_day).is_some_and(|c| c.build.is_some());
            if !checkable {
                let today = day_of(core.now.max(receipt));
                core.note_heard(cert, from, today, &nid);
                return Verdict::Ignore;
            }
            let other = on_another_basis(&core, cert);
            let book = core.grants.book.clone();
            let Some(c) = core.cycles.get_mut(&cert.cycle_day) else { return Verdict::Ignore };
            let Some(build) = c.build.clone() else { return Verdict::Ignore };
            let root = cert.root(&nid);
            // Its own certificate's signers on the roster it was made on.
            let ours = c.certs.get(&root).map(|x| c.signers_of(x));
            let peer_roster = if cert.roster_root == build.root {
                None
            } else {
                // Another roster (P53 §8.2: forwarded when it verifies
                // against "a roster the receiver holds or can fetch";
                // conformance I12). The peer holds votes this node lacks.
                let held = c.peer_rosters.get(&cert.roster_root).cloned();
                if held.is_none() {
                    // Fetched, with the certificate kept to check and forward
                    // once the roster is here; checked but never forwarded
                    // when only a home's onion host had it, since the session
                    // host would publish what a peer of both hosts sent the
                    // onion host alone (`PeerRef::via_onion_host`).
                    if last.is_none_or(|t| receipt >= t + CERT_RATE_SECS) {
                        if let Ok(ce) = protocol::ce::TopLevel::encode(cert) {
                            let forward = !from.via_onion_host();
                            c.keep_peer_cert(PeerCert { cert: cert.clone(), ce, from: from.clone(), forward });
                        }
                    }
                    let (day, rr) = (cert.cycle_day, cert.roster_root);
                    // Asked of the relaying peer, unless only a home's onion
                    // host had it: the session host's ask would link the two
                    // for a peer of both (`PeerRef::via_onion_host`).
                    if !from.via_onion_host() {
                        core.wanted_rosters.insert((day, rr, from.clone()));
                        core.wanted_votes.insert((day, from.clone()));
                    }
                    return Verdict::Ignore;
                }
                held
            };
            if last.is_some_and(|t| receipt < t + CERT_RATE_SECS) {
                return Verdict::Ignore;
            }
            (build, ours, peer_roster, book, other)
        };
        let v = match &peer_roster {
            // On this node's own roster entries but another basis: checked
            // in full as on a roster of the certificate's basis, then Ignore
            // ([`on_another_basis`]). Any other failure is Reject.
            None if other => {
                let mut theirs = (*build).clone();
                theirs.roster.weight_basis = cert.weight_basis;
                if verify_with_local_roster(cert, &theirs, &nid).is_err() {
                    return Verdict::Reject;
                }
                self.other_basis(cert, from, receipt, &build.roster.weight_basis);
                return Verdict::Ignore;
            }
            None => match verify_with_local_roster(cert, &build, &nid) {
                Ok(v) => v,
                Err(_) => return Verdict::Reject,
            },
            // A key no held grant proves: not judged yet (its grant may be on
            // its way), never forwarded unchecked. A peer's roster is taken
            // on the certificate's basis ([`roster_on_basis`]); a valid one on
            // another basis than this node's own is Ignore, as on the local
            // path, never forwarded: an older release would reject it.
            Some(r) => match verify_with_peer_roster(cert, &roster_on_basis(r, cert.weight_basis), &book, &nid) {
                Ok(_) if cert.weight_basis != build.roster.weight_basis => {
                    self.other_basis(cert, from, receipt, &build.roster.weight_basis);
                    return Verdict::Ignore;
                }
                Ok(v) => v,
                Err(CertError::UnprovenKey(_)) => {
                    let mut core = self.lock();
                    // The roster hashed to the certificate's rosterRoot
                    // (checked before any key): ask for the grants of its
                    // unproven keys, bounded.
                    let want: Vec<B32> = r
                        .entries
                        .iter()
                        .filter(|e| core.grants.book.proven_key(&e.key_id).is_none())
                        .map(|e| e.grant_hash)
                        .filter(|h| core.grants.book.get(h).is_none())
                        .take(GRANTS_MAX)
                        .collect();
                    let day = cert.cycle_day;
                    if let Some(until) = core.cycles.get(&day).map(|c| c.window.frozen_at()) {
                        crate::grantsync::want_for_roster(&mut core, day, want, from, until);
                    }
                    return Verdict::Ignore;
                }
                Err(_) => return Verdict::Reject,
            },
        };
        let adds = match &ours {
            None => true,
            Some(s) => v.signers.iter().any(|k| !s.contains(k)),
        };
        if !adds {
            // Gossip keeps these bytes as seen: this node's own certificate,
            // the same bytes, is then not published (round 5's operator: a
            // libp2p WARN "Not publishing a message that has already been
            // published" at every partial and final certificate).
            if let Ok(ce) = protocol::ce::TopLevel::encode(cert) {
                if let Some(c) = self.lock().cycles.get_mut(&cert.cycle_day) {
                    c.seen_ce.insert(keys::keccak256(&ce));
                }
            }
            return Verdict::Ignore;
        }
        self.lock().cert_rate.insert((from.clone(), cert.cycle_day), receipt);
        Verdict::Accept
    }

    /// A valid certificate on another basis than this node's own
    /// ([`on_another_basis`], or a peer's roster): its relayer's certificate
    /// rate for the day starts, and the log says, with both roots, that the
    /// basis's relayers say they hold another day N-1 than this node: at 2,
    /// 4, 8 and so on distinct relayers, so one peer alone logs nothing.
    fn other_basis(&self, cert: &Certificate, from: &PeerRef, receipt: u64, ours: &B32) {
        let mut core = self.lock();
        core.cert_rate.insert((from.clone(), cert.cycle_day), receipt);
        let Some(c) = core.cycles.get_mut(&cert.cycle_day) else { return };
        if !c.other_bases.contains_key(&cert.weight_basis) && c.other_bases.len() >= OTHER_BASES_LOGGED {
            return;
        }
        let relayers = c.other_bases.entry(cert.weight_basis).or_default();
        if relayers.len() >= OTHER_BASIS_RELAYERS || !relayers.insert(from.clone()) {
            return;
        }
        let n = relayers.len();
        if n >= 2 && n.is_power_of_two() {
            let (day, theirs, ours) = (cert.cycle_day, short_hash(&cert.weight_basis), short_hash(ours));
            let before = day.saturating_sub(1);
            tracing::info!(
                "cycle {day}: certificates from {n} relayers say their weights come from another root of \
                 cycle {before} ({theirs}) than this node's ({ours}): they hold a different day {before} \
                 than this node, so they are not counted here"
            );
        }
    }

    /// The key a report of `key_id` for `day` is judged with, and whether
    /// it came early; `None`: not judged (the cycle is not held, its
    /// report of this kind is held or kept aside already, or the cycle's
    /// resolution does not place the key). A report that comes before the
    /// cycle's grants are resolved (this node has not prepared the day yet,
    /// or is still joining) is judged against the key a held grant proves,
    /// for today or yesterday, and kept aside when valid, bounded
    /// ([`EarlyReport`]). A devnet run: a computer that signed first had its
    /// report dropped by the nodes that had not built the day yet, and its
    /// place stayed unknown on their Keys and Network pages.
    fn report_key(&self, day: u32, key_id: &B32, compare: bool, receipt: u64) -> Option<(keys::bls::PublicKey, bool)> {
        let core = self.lock();
        let c = core.cycles.get(&day)?;
        let held = if compare { c.compare_reports.contains_key(key_id) } else { c.reports.contains_key(key_id) };
        if held || c.early_reports.iter().any(|e| e.is(key_id, compare)) {
            return None;
        }
        if let Some(b) = &c.build {
            if let Some(i) = b.roster.index_of(key_id) {
                return Some((b.roster.entries[i].pubkey, false));
            }
        }
        if let Some(r) = &c.resolved {
            return r.key(key_id).map(|(_, k)| (k.pubkey, false));
        }
        let today = day_of(core.now.max(receipt));
        let near = day + 1 >= today && day <= today;
        if !near || c.early_reports.len() >= EARLY_REPORTS_PER_CYCLE {
            return None;
        }
        core.grants.book.proven_key(key_id).map(|pk| (pk, true))
    }

    /// Keeps a valid report that came early, judged once its cycle's grants
    /// are resolved (the driver's `judge_early_reports`).
    fn keep_early(&self, day: u32, key_id: &B32, compare: bool, e: EarlyReport) {
        let mut core = self.lock();
        let Some(c) = core.cycles.get_mut(&day) else { return };
        if c.resolved.is_none()
            && c.early_reports.len() < EARLY_REPORTS_PER_CYCLE
            && !c.early_reports.iter().any(|x| x.is(key_id, compare))
        {
            c.early_reports.push(e);
        }
    }

    fn cycle_report(&self, r: &CycleReport, receipt: u64) -> Verdict {
        let nid = self.shared.network.network_id;
        let Some((pk, early)) = self.report_key(r.cycle_day, &r.key_id, false, receipt) else { return Verdict::Ignore };
        if validate_cycle_report(r, &pk, &nid).is_err() {
            return Verdict::Reject;
        }
        if !early {
            return Verdict::Accept;
        }
        if let Ok(ce) = TopLevel::encode(r) {
            self.keep_early(r.cycle_day, &r.key_id, false, EarlyReport::Cycle(Box::new(r.clone()), ce));
        }
        Verdict::Ignore
    }

    fn compare_report(&self, r: &CompareReport, receipt: u64) -> Verdict {
        let nid = self.shared.network.network_id;
        let Some((pk, early)) = self.report_key(r.cycle_day, &r.key_id, true, receipt) else { return Verdict::Ignore };
        if validate_compare_report(r, &pk, &nid).is_err() {
            return Verdict::Reject;
        }
        if !early {
            return Verdict::Accept;
        }
        if let Ok(ce) = TopLevel::encode(r) {
            self.keep_early(r.cycle_day, &r.key_id, true, EarlyReport::Compare(Box::new(r.clone()), ce));
        }
        Verdict::Ignore
    }

    /// Evidence naming any cycle of the last 730 (P53 §13.1), checked only
    /// for a key the named cycle lists as this node holds the cycle: a key
    /// on no roster or resolution it holds commits no account's fault, and
    /// its evidence is not forwarded (the security review's M4).
    ///
    /// A cycle built in memory answers from memory. One that is not (frozen
    /// and dropped from memory at age 9, or not built again after a
    /// restart) answers from the roster this node stored for it
    /// ([`crate::history::stored_roster`]; B105: such evidence was ignored
    /// though it counts for 730 cycles). That roster is read with the lock
    /// released, and only for a key a held grant proves whose two
    /// signatures verify, so evidence for unknown keys costs no disk read.
    fn evidence(&self, e: &Evidence, receipt: u64) -> Verdict {
        let nid = self.shared.network.network_id;
        let day = e.cycle_day();
        let stored = {
            let core = self.lock();
            let today = day_of(core.now.max(receipt));
            if day > today || day + REPEAT_WINDOW_CYCLES < today {
                return Verdict::Ignore;
            }
            if core.evidence.contains(&e.key_id(), day) {
                return Verdict::Ignore;
            }
            match core.cycles.get(&day) {
                Some(c) if c.build.is_some() || c.resolved.is_some() => {
                    let pk = named_key(c.build.as_ref().map(|b| &b.roster), c.resolved.as_deref(), &e.key_id());
                    drop(core);
                    let Some(pk) = pk else { return Verdict::Ignore };
                    return match verify_evidence(e, &pk, &nid) {
                        Ok(()) => Verdict::Accept,
                        Err(EvidenceError::UnknownKey) => Verdict::Ignore,
                        Err(_) => Verdict::Reject,
                    };
                }
                // A cycle in memory with no certificate yet has no roster on
                // disk either.
                Some(c) if c.record.certificate.is_none() => return Verdict::Ignore,
                held => {
                    let Some(pk) = core.grants.book.proven_key(&e.key_id()) else { return Verdict::Ignore };
                    (held.map(|c| c.record.clone()), pk)
                }
            }
        };
        let (record, pk) = stored;
        if verify_evidence(e, &pk, &nid).is_err() {
            return Verdict::Reject;
        }
        let roster = crate::history::stored_roster(&*self.shared.store, day, record);
        match roster.and_then(|r| named_key(Some(&r), None, &e.key_id())) {
            Some(listed) if listed == pk => Verdict::Accept,
            _ => Verdict::Ignore,
        }
    }
}

/// Whether `cert` is on this node's own Roster_N, by its root, but another
/// `weightBasis`, the cycle root of N-1 its weights come from.
/// `rosterRoot` hashes the entries alone, so a node whose own day N-1
/// differs from the network's, with the same weights, builds the network's
/// root on its own basis: the network's certificates of day N fail its
/// check on the basis alone ([`CertError::WeightBasis`]), and its own fail
/// every peer's. That is no fault of the peer that relays them; a Reject
/// would charge each relayer a few times a day, enough for the graylist.
/// So such a certificate is checked in full on its own basis, the same
/// entries: valid so, it is Ignore (not counted here, its weights being
/// another day's), and its relayer's certificate rate for the day starts,
/// so its next ones within [`CERT_RATE_SECS`] cost no check; any other
/// failure is Reject.
fn on_another_basis(core: &Core, cert: &Certificate) -> bool {
    core.cycles
        .get(&cert.cycle_day)
        .and_then(|c| c.build.as_ref())
        .is_some_and(|b| b.root == cert.roster_root && b.roster.weight_basis != cert.weight_basis)
}

/// `roster` on `basis`. A Roster object's `weightBasis` is outside its
/// root, so a peer's is that peer's word, checked by nothing, and a
/// certificate on a peer's roster is checked on its own basis: one peer
/// serving the network's entries on a made-up basis must not keep the
/// network's certificates on them from verifying here.
pub(crate) fn roster_on_basis(roster: &Roster, basis: B32) -> std::borrow::Cow<'_, Roster> {
    if roster.weight_basis == basis {
        std::borrow::Cow::Borrowed(roster)
    } else {
        std::borrow::Cow::Owned(Roster { weight_basis: basis, ..roster.clone() })
    }
}

impl InboundValidator for Inbound {
    fn validate(&self, topic: TopicKind, message: &Message, from: &PeerRef, receipt_unix: u64) -> Verdict {
        match (topic, message) {
            (TopicKind::Votes, Message::Vote(v)) => self.vote(v, from, receipt_unix),
            (TopicKind::Grants, Message::Grant(g)) => self.grant(Incoming::Own(g), receipt_unix),
            (TopicKind::Grants, Message::DelegateGrant(g)) => self.grant(Incoming::Delegate(g), receipt_unix),
            (TopicKind::Certs, Message::Certificate(c)) => self.certificate(c, from, receipt_unix),
            (TopicKind::Reports, Message::CycleReport(r)) => self.cycle_report(r, receipt_unix),
            (TopicKind::Reports, Message::CompareReport(r)) => self.compare_report(r, receipt_unix),
            (TopicKind::Evidence, Message::Evidence(e)) => self.evidence(e, receipt_unix),
            // No verifier is wired in 0.1 (ARCHITECTURE.md §10).
            (TopicKind::Proofs, _) => Verdict::Ignore,
            // The signed release list is the release check's (node-net
            // hands it there); it never reaches the node.
            (TopicKind::Releases, _) => Verdict::Ignore,
            // The wrong topic for the object.
            _ => Verdict::Reject,
        }
    }
}

/// Stored certificates a sync answer reads for a cycle, at most: the newest
/// (`Store::newest_objects`). The store keeps each certificate this node
/// held, in the order it kept them: partial ones as signers joined, then
/// the FINAL ones at the final time, then any that supersede them. The
/// newest hold the latest of every root, and a cycle with hundreds of
/// partial certificates costs a joiner's request no more than these (B110).
pub const STORED_CERTS_READ_MAX: usize = 64;

/// Stored certificates of a cycle, newest first, as the newest of each
/// root. A joiner asks for many days at once: one per root is all it needs.
fn latest_by_root(
    newest_first: Result<Vec<Vec<u8>>, node_api::PortError>,
    network_id: &B32,
) -> std::collections::BTreeMap<B32, Vec<u8>> {
    let mut by_root = std::collections::BTreeMap::new();
    for ce in newest_first.unwrap_or_default() {
        if let Ok(x) = Certificate::decode(&ce) {
            by_root.entry(x.root(network_id)).or_insert(ce);
        }
    }
    by_root
}

/// What a `sync/objects` answer takes from memory, copied under the core
/// lock, and what it reads from the store once the lock is released.
enum ObjectsFrom {
    /// A cycle's certificates: those held in memory, by root, over the
    /// newest stored of each root when the store is read too.
    Certificates(u32, Vec<(B32, Certificate)>, bool),
    /// The Roster object with this root: the build held in memory with it,
    /// else the store's.
    Roster(B32, Option<Arc<protocol::roster::RosterBuild>>),
    /// The reports of a kind held in memory, else the store's.
    Reports(u32, ObjectKind, Vec<Vec<u8>>),
    /// The evidence held, to encode.
    Evidence(Vec<Evidence>),
    /// This machine's statements (D156).
    PeerKeys,
}

fn page(objects: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut size = 64usize;
    let mut out = Vec::new();
    for o in objects {
        size += o.len() + 4;
        if size > ANSWER_MAX_BYTES {
            break;
        }
        out.push(o);
    }
    out
}

impl Inbound {
    /// A page of the votes held for `day`.
    fn votes_page(&self, day: u32, after: Option<B32>) -> SyncAnswer {
        let core = self.lock();
        // From memory once the cycle's votes were read back (after a
        // restart, not before its first pass, nor ever on a frozen cycle,
        // which is not loaded again): from the store until then.
        let held: Vec<(B32, Vec<Vec<u8>>)> = match core.cycles.get(&day) {
            Some(c) if !c.vote_ce.is_empty() => c.vote_ce.iter().map(|(k, v)| (*k, v.clone())).collect(),
            _ => {
                drop(core);
                let mut by_key: std::collections::BTreeMap<B32, Vec<Vec<u8>>> = Default::default();
                for ce in self.shared.store.objects(day, ObjectKind::Vote).unwrap_or_default() {
                    if let Ok(v) = <Vote as protocol::ce::TopLevel>::decode(&ce) {
                        by_key.entry(v.key_id).or_default().push(ce);
                    }
                }
                return Self::votes_answer(day, by_key.into_iter().collect(), after);
            }
        };
        drop(core);
        Self::votes_answer(day, held, after)
    }

    fn votes_answer(day: u32, held: Vec<(B32, Vec<Vec<u8>>)>, after: Option<B32>) -> SyncAnswer {
        let mut votes = Vec::new();
        let mut size = 64usize;
        let mut last = None;
        let mut more = false;
        for (k, list) in held.into_iter().filter(|(k, _)| after.is_none_or(|a| *k > a)) {
            let add: usize = list.iter().map(|v| v.len() + 4).sum();
            if votes.len() + list.len() > VOTES_PAGE_MAX || size + add > ANSWER_MAX_BYTES {
                more = true;
                break;
            }
            size += add;
            votes.extend(list);
            last = Some(k);
        }
        SyncAnswer::Votes { cycle_day: day, votes, more, next_after: if more { last } else { None } }
    }

    /// A `sync/objects` answer. What memory holds is copied under the core
    /// lock; the lock is released before the store is read, and before any
    /// encoding, so a joiner asking for old days never holds up the driver,
    /// signing or the vote checks behind a slow disk (B110, as
    /// [`Self::votes_page`] does).
    fn objects(&self, q: &ObjectQuery) -> SyncAnswer {
        let from = {
            let core = self.lock();
            match q {
                ObjectQuery::Certificates(day) => {
                    // A cycle in memory answers from memory once what the
                    // store held of it was read back. After a restart that is
                    // not before its first pass, and never on a frozen cycle,
                    // which is not read back: until then, and for a cycle not
                    // in memory, the store answers too.
                    let c = core.cycles.get(day);
                    let mem = c.map(|c| c.certs.iter().map(|(r, x)| (*r, x.clone())).collect()).unwrap_or_default();
                    let read_back = c.is_some_and(|c| c.loaded && c.stored_certs.is_empty() && !c.certs.is_empty());
                    ObjectsFrom::Certificates(*day, mem, !read_back)
                }
                ObjectQuery::Roster(root) => ObjectsFrom::Roster(
                    *root,
                    core.cycles.values().find_map(|c| c.build.clone().filter(|b| b.root == *root)),
                ),
                ObjectQuery::CycleReports(day) => ObjectsFrom::Reports(
                    *day,
                    ObjectKind::CycleReport,
                    core.cycles
                        .get(day)
                        .map(|c| c.reports.values().map(|(_, ce)| ce.clone()).collect())
                        .unwrap_or_default(),
                ),
                ObjectQuery::CompareReports(day) => ObjectsFrom::Reports(
                    *day,
                    ObjectKind::CompareReport,
                    core.cycles
                        .get(day)
                        .map(|c| c.compare_reports.values().map(|(_, ce)| ce.clone()).collect())
                        .unwrap_or_default(),
                ),
                ObjectQuery::Evidence(day) => {
                    ObjectsFrom::Evidence(core.evidence.iter().filter(|e| e.cycle_day() >= *day).cloned().collect())
                }
                ObjectQuery::PeerKeys => ObjectsFrom::PeerKeys,
            }
        };
        let store = &self.shared.store;
        let objects = match from {
            ObjectsFrom::Certificates(_, mem, false) => {
                mem.iter().filter_map(|(_, x)| TopLevel::encode(x).ok()).collect()
            }
            // B61 (rc.4, live): after a restart the certificates came back
            // from the store but waited, on a CERTIFIED cycle for good, to
            // be judged again, and a joiner asking for the day got none.
            // They were checked when this node first kept them, and the
            // receiver checks them again: the newest stored of each root is
            // served, with any held in memory in its place.
            ObjectsFrom::Certificates(day, mem, true) => {
                let nid = self.shared.network.network_id;
                // Its own newest of each root; a peer's for a root it made
                // none of.
                let received = store.newest_objects(day, ObjectKind::ReceivedCertificate, STORED_CERTS_READ_MAX);
                let mut by_root = latest_by_root(received, &nid);
                let stored = store.newest_objects(day, ObjectKind::Certificate, STORED_CERTS_READ_MAX);
                by_root.extend(latest_by_root(stored, &nid));
                for (root, x) in mem {
                    if let Ok(ce) = TopLevel::encode(&x) {
                        by_root.insert(root, ce);
                    }
                }
                by_root.into_values().collect()
            }
            ObjectsFrom::Roster(root, mem) => {
                match mem.and_then(|b| b.roster.encode().ok()).or_else(|| store.roster(&root).ok().flatten()) {
                    Some(r) => vec![r],
                    None => return SyncAnswer::Refused(node_api::sync::RefusedReason::NotHeld),
                }
            }
            // One report of each kind per key and cycle is kept, so the
            // store holds at most as many as the cycle had keys.
            ObjectsFrom::Reports(day, kind, mem) if mem.is_empty() => store.objects(day, kind).unwrap_or_default(),
            ObjectsFrom::Reports(_, _, mem) => mem,
            ObjectsFrom::Evidence(held) => held.iter().filter_map(|e| TopLevel::encode(e).ok()).collect(),
            ObjectsFrom::PeerKeys => self.peer_keys(),
        };
        SyncAnswer::Objects(page(objects))
    }

    /// D156: this machine's statements that its keys run on it, one per key
    /// that stands authorized today as the status shows it, for its peer ID
    /// once the network knows it; none from a machine with no such key.
    /// Signed again only when the peer ID or the keys change.
    fn peer_keys(&self) -> Vec<Vec<u8>> {
        let (peer_id, keys) = {
            let cache = self.shared.cache.read().unwrap_or_else(|p| p.into_inner());
            let Some(st) = cache.status.as_ref() else { return vec![] };
            let Some(id) = st.net.peer_id.clone() else { return vec![] };
            let keys: Vec<B32> = st
                .keys
                .iter()
                .filter(|k| k.standing == node_api::status::STANDING_AUTHORIZED)
                .filter_map(|k| node_api::hex::parse32(&k.key.key_id).ok())
                .collect();
            (id, keys)
        };
        let mut held = self.shared.peer_keys.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(h) = held.as_ref().filter(|h| h.peer_id == peer_id && h.keys == keys) {
            return h.statements.clone();
        }
        let signer = &self.shared.signer;
        let statements = crate::sources::statements(&peer_id, &keys, |k, p| signer.sign_peer_key(k, p).ok());
        *held = Some(crate::sources::OwnStatements { peer_id, keys, statements: statements.clone() });
        statements
    }

    fn grants(&self, q: &GrantQuery) -> SyncAnswer {
        let core = self.lock();
        let list: Vec<Vec<u8>> = match q {
            GrantQuery::ByHash(hs) => hs.iter().filter_map(|h| core.grants.held.get(h).map(|g| g.ce.clone())).collect(),
            GrantQuery::ByAccount { account, min_auth_version } => {
                core.grants.of_account(account, *min_auth_version).into_iter().map(|g| g.ce.clone()).collect()
            }
            // rc.8 catch-up: the book after the cursor, ascending grantHash.
            GrantQuery::After(after) => {
                let from = after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
                core.grants
                    .held
                    .range((from, std::ops::Bound::Unbounded))
                    .take(GRANTS_MAX)
                    .map(|(_, g)| g.ce.clone())
                    .collect()
            }
        };
        SyncAnswer::Grants(page(list.into_iter().take(GRANTS_MAX).collect()))
    }
}

impl SyncServer for Inbound {
    fn answer(&self, _from: &PeerRef, request: &SyncRequest) -> SyncAnswer {
        if !request.in_bounds() {
            return SyncAnswer::Refused(node_api::sync::RefusedReason::Invalid);
        }
        match request {
            SyncRequest::Votes { cycle_day, after } => self.votes_page(*cycle_day, *after),
            SyncRequest::Grants(q) => self.grants(q),
            SyncRequest::Objects(q) => self.objects(q),
            // No proofs are kept in 0.1.
            SyncRequest::Proofs { .. } => SyncAnswer::Proofs(vec![]),
            // The history is the data source's (D130).
            SyncRequest::History { history_root, history_count, from_leaf, max_leaves } => {
                let h = protocol::messages::History { root: *history_root, count: *history_count };
                let page = self.shared.chain.history_page(&h, *from_leaf, *max_leaves);
                if *from_leaf == 0 {
                    // A joining peer's first page: one line per download it
                    // starts here (the pages after it are not logged, nor a
                    // busy answer, which the peer asks again in seconds).
                    let root = short_hash(&h.root);
                    match &page {
                        Ok(_) => tracing::info!(
                            leaves = h.count,
                            "history: serving the history of {} leaves (root {root}) to a joining peer",
                            h.count
                        ),
                        Err(PortError::Unavailable(e)) => {
                            tracing::debug!("history: a joining peer is asked to wait: {e}")
                        }
                        Err(e) => tracing::info!(
                            leaves = h.count,
                            "history: a joining peer asked for a history of {} leaves (root {root}), not served: {e}",
                            h.count
                        ),
                    }
                }
                history_answer(*from_leaf, page)
            }
        }
    }
}

/// The answer to a `sync/history` request from what the data source said
/// (`DataSource::history_page`): the page; `Busy` for one too large for an
/// answer, or for a source busy now (`Unavailable`: preparing the pages, its
/// store held by the node's own work), which the joiner asks again later;
/// `Invalid` for a page that does not exist; `NotHeld` for any other
/// refusal: another history, or none held.
pub fn history_answer(from_leaf: u64, page: Result<(Vec<u8>, bool), PortError>) -> SyncAnswer {
    use node_api::sync::RefusedReason;
    match page {
        Ok((entries, more)) if entries.len() <= ANSWER_MAX_BYTES => SyncAnswer::History { from_leaf, entries, more },
        Ok(_) | Err(PortError::Unavailable(_)) => SyncAnswer::Refused(RefusedReason::Busy),
        Err(PortError::Invalid(_)) => SyncAnswer::Refused(RefusedReason::Invalid),
        Err(_) => SyncAnswer::Refused(RefusedReason::NotHeld),
    }
}
