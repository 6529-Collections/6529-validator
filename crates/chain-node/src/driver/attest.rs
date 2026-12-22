//! TDH attestations on this node (rule version 5; design 2.3): the
//! messages on `chain-tdh-attest`, the pool that holds and aggregates them,
//! and the duty that signs this node's own.
//!
//! **The message** ([`AttestMsg`]) is one key's attestation, with the day's
//! TDH_DAILY_APPLY item beside it so a peer that didn't compute the day
//! learns what the root names:
//!
//! ```text
//! uint8 version 1 || uint32 day || uint32 round || bytes32 dayRoot || bytes32 historyRoot ||
//! uint64 historyCount || uint8 sourceClass || bytes32 keyId || bytes96 signature ||
//! uint8 hasItem || [the item's 284-byte body when hasItem is 1]
//! ```
//!
//! That is 211 bytes, or 495 with the item. ABSTAIN has dayRoot,
//! historyRoot and historyCount 0 and no item. The message is the
//! network's, not the chain's: blocks carry aggregates (`attest::TdhAttest`).
//!
//! **The gossip check** ([`Attester`], before a message is forwarded): the
//! form; the round is the clock's UTC day (a minute either side of
//! midnight, the round next to it too); the day lies in the head's window
//! and has begun; an item beside it names the root; the key is in
//! Roster(round) on the head; the key hasn't given this pool another root
//! for the day and round; and the signature verifies. A message that fails
//! on what this node's head may not know yet (the window, the roster, the
//! round near midnight) is ignored, never charged. Each signature is
//! checked on its own before its message is accepted (a sum of several
//! could hide two that cancel), at most [`VERIFY_PER_PASS`] and
//! [`VERIFY_MS`] a pass, taken from the senders in turn, the rest waiting
//! in a bounded backlog with a share per sender, so a burst at a round's
//! start, or a flood, never holds the driver's pass long. A key's second
//! root for a (day, round), its signature checked, is kept beside the first
//! as evidence ([`AttestPool::equivocations`]) and never taken.
//!
//! **The pool** ([`AttestPool`], in the duties' `Shared`) keeps the checked
//! signatures by claim (day, round, root, history pair, class) and key,
//! one claim per key and (day, round), a root replacing an ABSTAIN once,
//! as the chain counts them. The proposer picks at most
//! `tdhAttestItemsMax` aggregates of the block's round from it, each of
//! the keys new to the block's state, at most `tdhAttestKeysMax`.
//!
//! **Signing** ([`Attester`], once a second at most):
//! - only while the clock is trusted and the node follows the chain (sync's
//!   follow machine: not behind its peers, not stopped): otherwise it
//!   would speak for a chain it doesn't follow. Empty slots, a head behind
//!   the clock with no peer ahead of it, don't stop it;
//! - day N only once the chain's N - 1 is applied on the head (the next day
//!   to apply), or passes there in this round; the first day at once;
//! - from the engine's own result for the day (`Chain::own_result`), the
//!   day derived on the chain's N - 1, with the daily path's history pair
//!   and source class: the same computation the daily vote signs;
//! - ABSTAIN when the node has no result [`ABSTAIN_AFTER_MS`] into the
//!   next day; a root later overwrites it once;
//! - with each own key in Roster(round), through the key's chain signer,
//!   which allows one root per key per (day, round);
//! - a day set aside for a superseded rule (0.28.0) follows P61 8.10 as
//!   any other day: an older release computed it under tdh-v1.4 from the
//!   identity switch's first tdh-v1.5 day on, and this node set it aside
//!   and computed it again (`OwnDays::set_rule_from`). Within a round the
//!   chain signer allows one root, so a key that signed the old rule's root
//!   in round C, before or after a restart, signs nothing else in round C;
//!   it signs the recomputed root from round C + 1, as each round lets a
//!   key sign a corrected root, and the day clears once two thirds have it;
//! - again each round (00:00 UTC) for every day still pending, and for the
//!   day applied last while this node's attestation of it isn't on the
//!   chain (late credit for its awards);
//! - the day applied last, N, with this node's own root whenever the
//!   engine gives it before N + 1 applies: a result ready only after the
//!   others applied N, or after a restart, still earns N's awards (7.2: a
//!   root of N in any round up to the block that applies N + 1). Only a
//!   day this node computed: the result carries the daily path's facts,
//!   which the chain's day handed over at a release checkpoint doesn't.
//!   One edge stays: a node that computed N itself and then took the
//!   chain's N at a release checkpoint (`Daily::chain_day`) keeps its own
//!   facts for N, so it signs the chain's item; the attester can't see
//!   which item the daily path holds (`Daily::holds_chain_day` is the
//!   engine's). A
//!   key already marked for N on the head (`KeyAttest`) signs no more; an
//!   own ABSTAIN of N on the chain (the next day's, before N applied) is
//!   no root, and the root goes over it;
//! - never ABSTAIN for the day applied last: its root still counts until
//!   N + 1 applies, and this node can't tell a result not ready yet from
//!   one it can't make (the driver answers an engine error as no result).
//!   ABSTAIN adds to no tally, bar or award (8.10, 7.2); it only moves the
//!   key from "withholding" to "abstaining" in `GET /chain/days`
//!   (`crate::read::days`, `part_of`), so a node without its result for
//!   the day applied last shows there as withholding;
//! - gossiped once a round, and again when not included after
//!   [`RESEND_EPOCHS`] epochs.
//!
//! **Liveness.** Nothing here can stop a pass, a block or a vote: every
//! failure is said in the view ([`AttestView`]) and the log, and the TDH
//! day only waits.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use chain_block::frame::{Inputs, Parent};
use chain_block::votes::SigSum;
use chain_exec::attest::{self, AgreeRules, TdhAttest};
use chain_exec::consensus::slot::Committed;
use chain_exec::consensus::{Bls, Counted, RosterLists};
use chain_exec::daily::{TdhDailyApply, TDH_DAILY_APPLY};
use chain_exec::typed::{self, Meta};
use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::Schedule;
use chain_tx::sig::Native;

use super::chain::Gossip;
use super::duties::{AttestSign, Duty, Shared};
use super::inbox::{AttestIn, Peer, Ticket};
use super::join::Reads;
use super::ports::{Cx, Follow};
use crate::engine::agree::OwnResult;
use crate::engine::Engine;
use crate::store::Store;

/// The message's version byte.
pub const MSG_VERSION: u8 = 1;
/// A message without the item, and with it.
pub const MSG_BARE: usize = 1 + 4 + 4 + 32 + 32 + 8 + 1 + 32 + 96 + 1;
pub const MSG_WITH_ITEM: usize = MSG_BARE + TdhDailyApply::BODY_LEN;

/// An own attestation not on the head's chain this many epochs after it
/// was sent is sent again.
pub const RESEND_EPOCHS: u64 = 4;

/// A node with no result for the next day this long into the day signs
/// ABSTAIN for it: it can't compute it, and says so.
pub const ABSTAIN_AFTER_MS: u64 = 3 * 3_600_000;

/// Messages whose signatures a pass checks at most; the rest wait.
pub const VERIFY_PER_PASS: usize = 512;

/// The time a pass gives the signature checks at most, ms: a pairing is
/// about a millisecond, so about 30 messages a pass, 300 a second.
pub const VERIFY_MS: u64 = 30;

/// Messages waiting for their check at most; past it a message is ignored.
pub const BACKLOG_MAX: usize = 8_192;

/// Messages one sender has waiting at most.
pub const BACKLOG_PER_PEER: usize = 1_024;

/// Second roots kept as evidence at most.
pub const EVIDENCE_MAX: usize = 1_024;

/// Signatures the pool holds at most: 13,796 keys for eight days and two
/// rounds is about 220,000.
pub const POOL_SIGS_MAX: usize = 262_144;

/// Day items the pool holds at most. Past it the item with the fewest
/// signatures behind its root goes, the oldest first, but never this
/// node's own ([`AttestPool::add_own_item`]).
pub const POOL_ITEMS_MAX: usize = 64;

/// A root's tally at this share of the bar on the head, in basis points,
/// asks peers for its lists ahead of its apply: a third (design 2.4).
pub const PREFETCH_BPS: u64 = 3_334;

/// How close to midnight the round next to the clock's is taken too.
pub const ROUND_SKEW_MS: u64 = 60_000;

/// How often the signing step runs at most.
pub const SIGN_EVERY_MS: u64 = 1_000;

/// What a group of attestations signs: everything but the key and the
/// signature. Two keys' attestations aggregate when their claims are
/// equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Claim {
    pub day: u32,
    pub round: u32,
    pub day_root: B32,
    pub history_root: B32,
    pub history_count: u64,
    pub source_class: u8,
}

impl Claim {
    /// ABSTAIN: day root 0.
    pub fn is_abstain(&self) -> bool {
        self.day_root == ZERO32
    }

    /// Its `agreeRoot`, 0 for ABSTAIN.
    pub fn agree_root(&self) -> B32 {
        attest::agree_root(&self.day_root, &self.history_root, self.history_count)
    }

    /// Its `attestDigest` on `network_id`.
    pub fn digest(&self, network_id: &B32) -> B32 {
        attest::attest_digest(network_id, self.day, self.round, &self.agree_root(), self.source_class)
    }

    /// The form the chain checks (`attest`'s check 1): class 1 or 2, and
    /// an ABSTAIN with no history pair.
    pub fn form_ok(&self) -> bool {
        (attest::CLASS_OWN_NODE..=attest::CLASS_VERIFIED).contains(&self.source_class)
            && (!self.is_abstain() || (self.history_root == ZERO32 && self.history_count == 0))
    }

    /// The claim a block's attestation item makes.
    pub fn of(t: &TdhAttest) -> Claim {
        Claim {
            day: t.day,
            round: t.round,
            day_root: t.day_root,
            history_root: t.history_root,
            history_count: t.history_count,
            source_class: t.source_class,
        }
    }

    /// ABSTAIN for `day` in `round`, in class `class`.
    pub fn abstain(day: u32, round: u32, class: u8) -> Claim {
        Claim { day, round, day_root: ZERO32, history_root: ZERO32, history_count: 0, source_class: class }
    }
}

/// One key's attestation as `chain-tdh-attest` carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestMsg {
    pub claim: Claim,
    pub key_id: B32,
    pub signature: [u8; 96],
    /// The day's item, whose `dayRoot` is the claim's; none for ABSTAIN.
    pub item: Option<TdhDailyApply>,
}

impl AttestMsg {
    pub fn encode(&self) -> Vec<u8> {
        let c = &self.claim;
        let mut out = Vec::with_capacity(MSG_WITH_ITEM);
        out.push(MSG_VERSION);
        out.extend_from_slice(&c.day.to_be_bytes());
        out.extend_from_slice(&c.round.to_be_bytes());
        out.extend_from_slice(&c.day_root);
        out.extend_from_slice(&c.history_root);
        out.extend_from_slice(&c.history_count.to_be_bytes());
        out.push(c.source_class);
        out.extend_from_slice(&self.key_id);
        out.extend_from_slice(&self.signature);
        match &self.item {
            Some(i) => {
                out.push(1);
                out.extend_from_slice(&i.encode());
            }
            None => out.push(0),
        }
        out
    }

    /// The message of `bytes`; why not, for a message that isn't one.
    pub fn decode(bytes: &[u8]) -> Result<AttestMsg, &'static str> {
        if bytes.len() != MSG_BARE && bytes.len() != MSG_WITH_ITEM {
            return Err("not the length of an attestation");
        }
        if bytes[0] != MSG_VERSION {
            return Err("an attestation of another version");
        }
        let b32 = |at: usize| -> B32 { bytes[at..at + 32].try_into().unwrap_or([0; 32]) };
        let u32_at = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap_or([0; 4]));
        let claim = Claim {
            day: u32_at(1),
            round: u32_at(5),
            day_root: b32(9),
            history_root: b32(41),
            history_count: u64::from_be_bytes(bytes[73..81].try_into().unwrap_or([0; 8])),
            source_class: bytes[81],
        };
        let key_id = b32(82);
        let signature: [u8; 96] = bytes[114..210].try_into().unwrap_or([0; 96]);
        let item = match (bytes[210], bytes.len()) {
            (0, MSG_BARE) => None,
            (1, MSG_WITH_ITEM) => {
                let item = [&TDH_DAILY_APPLY.to_be_bytes()[..], &bytes[MSG_BARE..]].concat();
                Some(TdhDailyApply::decode_item(&item).map_err(|_| "an item that doesn't decode")?)
            }
            _ => return Err("an item flag that doesn't fit the length"),
        };
        Ok(AttestMsg { claim, key_id, signature, item })
    }
}

/// The duties' pool ([`Shared::attests`]): a lock no other thread takes.
pub fn pool(shared: &Shared) -> std::sync::MutexGuard<'_, AttestPool> {
    shared.attests.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One of this node's own attestations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Own {
    pub claim: Claim,
    pub signed_ms: u64,
    /// When it was last gossiped.
    pub sent_ms: u64,
    /// Whether the head's state records it (its key's `TdhKeyRoot` names
    /// its root, or ABSTAIN for an ABSTAIN).
    pub included: bool,
}

/// What became of a signature offered to the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    New,
    /// The pool holds it already.
    Known,
    /// The key gave the pool another claim for the day and round.
    Conflict,
    /// The pool is full.
    Full,
}

/// A claim in the pick: its rank, the weight it adds, and its new keys'
/// roster indices and signatures.
type Scored = (u8, u64, Claim, Vec<(u32, [u8; 96])>);

/// Roster(round)'s keys by keyId: index, weight, active.
#[derive(Clone, Debug, Default)]
struct RosterIndex {
    round: u32,
    root: B32,
    n: u32,
    keys: BTreeMap<B32, (u32, u64, bool, [u8; 48])>,
}

/// The checked attestations this node holds (module doc).
#[derive(Debug, Default)]
pub struct AttestPool {
    sigs: BTreeMap<Claim, BTreeMap<B32, [u8; 96]>>,
    by_key: BTreeMap<(u32, u32, B32), Claim>,
    count: usize,
    /// Day items by root, each with when it came (a counter) and whether it
    /// is this node's own.
    items: BTreeMap<B32, (TdhDailyApply, u64, bool)>,
    item_seq: u64,
    own: BTreeMap<(u32, u32, B32), Own>,
    roster: Option<RosterIndex>,
    equivocations: BTreeMap<(u32, u32, B32), Equivocation>,
}

/// A key's two signed attestations of one (day, round) with two roots,
/// each signature checked: evidence for a later rule version (design 2.3,
/// "Double attestation"). Nothing is done with it in rc.25.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Equivocation {
    pub first: (Claim, [u8; 96]),
    pub second: (Claim, [u8; 96]),
}

impl AttestPool {
    pub fn new() -> AttestPool {
        AttestPool::default()
    }

    /// Signatures held.
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The claim `key` gave for (day, round), if the pool holds one.
    pub fn claim_of(&self, day: u32, round: u32, key: &B32) -> Option<Claim> {
        self.by_key.get(&(day, round, *key)).copied()
    }

    /// Takes `key`'s checked signature of `claim`: the first claim of a key
    /// for a (day, round) stands, but a root replaces an ABSTAIN.
    pub fn add(&mut self, claim: Claim, key: B32, sig: [u8; 96]) -> Added {
        let at = (claim.day, claim.round, key);
        if let Some(held) = self.by_key.get(&at).copied() {
            if held == claim {
                return Added::Known;
            }
            if !held.is_abstain() || claim.is_abstain() {
                return Added::Conflict;
            }
            self.remove(&held, &key);
        }
        if self.count >= POOL_SIGS_MAX {
            return Added::Full;
        }
        self.sigs.entry(claim).or_default().insert(key, sig);
        self.by_key.insert(at, claim);
        self.count += 1;
        Added::New
    }

    fn remove(&mut self, claim: &Claim, key: &B32) {
        if let Some(m) = self.sigs.get_mut(claim) {
            if m.remove(key).is_some() {
                self.count -= 1;
            }
            if m.is_empty() {
                self.sigs.remove(claim);
            }
        }
        self.by_key.remove(&(claim.day, claim.round, *key));
    }

    /// Keeps `item`, by its day root, for the blocks that apply it and the
    /// messages that carry it. Past [`POOL_ITEMS_MAX`] the item with the
    /// fewest signatures behind its root goes, the oldest first, never this
    /// node's own; a new item with none behind it goes itself.
    pub fn add_item(&mut self, item: TdhDailyApply) {
        self.put_item(item, false);
    }

    /// [`AttestPool::add_item`] for this node's own day: never evicted.
    pub fn add_own_item(&mut self, item: TdhDailyApply) {
        self.put_item(item, true);
    }

    fn put_item(&mut self, item: TdhDailyApply, own: bool) {
        let root = attest::day_root(&item);
        if let Some(held) = self.items.get_mut(&root) {
            held.2 |= own;
            return;
        }
        self.item_seq += 1;
        self.items.insert(root, (item, self.item_seq, own));
        while self.items.len() > POOL_ITEMS_MAX {
            let behind =
                |r: &B32| -> usize { self.sigs.iter().filter(|(c, _)| c.day_root == *r).map(|(_, m)| m.len()).sum() };
            let Some(out) = self
                .items
                .iter()
                .filter(|(_, (_, _, own))| !own)
                .min_by_key(|(r, (_, seq, _))| (behind(r), *seq))
                .map(|(r, _)| *r)
            else {
                break;
            };
            self.items.remove(&out);
        }
    }

    /// The item whose day root is `day_root`, if held.
    pub fn item(&self, day_root: &B32) -> Option<TdhDailyApply> {
        self.items.get(day_root).map(|(i, _, _)| *i)
    }

    /// The second roots kept as evidence, by (day, round, key).
    pub fn equivocations(&self) -> &BTreeMap<(u32, u32, B32), Equivocation> {
        &self.equivocations
    }

    /// Keeps `key`'s second root `second` beside its first, both
    /// signatures checked, as evidence; at most [`EVIDENCE_MAX`].
    fn keep_equivocation(&mut self, key: B32, second: (Claim, [u8; 96])) -> bool {
        let c = second.0;
        let at = (c.day, c.round, key);
        if self.equivocations.contains_key(&at) || self.equivocations.len() >= EVIDENCE_MAX {
            return false;
        }
        let Some(first) = self.by_key.get(&at).copied() else { return false };
        let Some(sig) = self.sigs.get(&first).and_then(|m| m.get(&key)).copied() else { return false };
        self.equivocations.insert(at, Equivocation { first: (first, sig), second });
        true
    }

    /// Lets go of `key`'s signature of `claim`: it doesn't verify.
    pub fn remove_sig(&mut self, claim: &Claim, key: &B32) {
        self.remove(claim, key);
    }

    /// The day roots of `day` in `round` the pool holds signatures of, but
    /// ABSTAIN.
    pub fn roots(&self, day: u32, round: u32) -> BTreeSet<B32> {
        self.sigs.keys().filter(|c| c.day == day && c.round == round && !c.is_abstain()).map(|c| c.day_root).collect()
    }

    /// This node's own attestation of `key` for (day, round).
    pub fn own(&self, day: u32, round: u32, key: &B32) -> Option<&Own> {
        self.own.get(&(day, round, *key))
    }

    /// Notes this node's own attestation, signed at `now_ms` and sent.
    pub fn own_signed(&mut self, claim: Claim, key: B32, sig: [u8; 96], now_ms: u64) -> Added {
        let added = self.add(claim, key, sig);
        if matches!(added, Added::New | Added::Known) {
            let own = Own { claim, signed_ms: now_ms, sent_ms: now_ms, included: false };
            self.own.insert((claim.day, claim.round, key), own);
        }
        added
    }

    /// Whether an own root of `key` for `day`, of any round, is on the
    /// head's chain. An own ABSTAIN there is not: the day's awards need a
    /// root, which still goes over it (the next day's ABSTAIN, carried
    /// before the day applied and this node's result came).
    pub fn own_included(&self, day: u32, key: &B32) -> bool {
        self.own.iter().any(|((d, _, k), o)| *d == day && k == key && o.included && !o.claim.is_abstain())
    }

    /// Lets go of what no block can carry any more: rounds before
    /// `round_min` and days before `day_min`, the own record kept for the
    /// days only.
    pub fn prune(&mut self, round_min: u32, day_min: u32) {
        let dead: Vec<Claim> = self.sigs.keys().filter(|c| c.round < round_min || c.day < day_min).copied().collect();
        for c in dead {
            if let Some(m) = self.sigs.remove(&c) {
                self.count -= m.len();
            }
        }
        self.by_key.retain(|(d, r, _), _| *r >= round_min && *d >= day_min);
        self.items.retain(|_, (i, _, _)| i.cycle_day >= day_min);
        self.own.retain(|(d, _, _), _| *d >= day_min);
        self.equivocations.retain(|(d, r, _), _| *r >= round_min && *d >= day_min);
    }

    /// Roster(round)'s index on `view`, kept while its Roster record's root
    /// is the same.
    fn roster_index(&mut self, view: &dyn StateView, lists: &dyn RosterLists, round: u32) -> Option<&RosterIndex> {
        let k = keys::roster(round);
        if !chain_state::records::exists(view, &k).ok()? {
            return None;
        }
        let r = typed::get::<typed::Roster, _>(view, &k).ok()?;
        let fresh = self.roster.as_ref().is_some_and(|x| x.round == round && x.root == r.roster_root);
        if !fresh {
            let n = lists.len(round).ok()?;
            let mut keys = BTreeMap::new();
            for i in 0..n {
                let e = lists.entry(round, i).ok()?;
                keys.insert(e.key_id, (i, e.weight, e.active, e.pubkey));
            }
            self.roster = Some(RosterIndex { round, root: r.roster_root, n, keys });
        }
        self.roster.as_ref()
    }

    /// The proposer's pick for a block of round `round` on `view` (the
    /// block's state before SYSTEM): at most `ar.items_max` aggregates,
    /// each of the keys of Roster(round) new to the state's (day, round),
    /// at most `ar.keys_max`, days in `window` that began by `time_ms`.
    /// Roots of `first_day` come first, then other roots, then ABSTAIN,
    /// each by the weight it adds. A claim whose keys' sum doesn't add
    /// up is left out.
    ///
    /// Each aggregate is checked against its keys before it is given out:
    /// one that fails has its signatures checked one by one, those that
    /// fail leave the pool, and the aggregate is made again of the rest.
    /// So a bad signature in the pool costs it once, never a block's
    /// attestations.
    #[allow(clippy::too_many_arguments)]
    pub fn pick(
        &mut self,
        view: &dyn StateView,
        lists: &dyn RosterLists,
        round: u32,
        ar: &AgreeRules,
        window: (u32, u32),
        time_ms: u64,
        first_day: u32,
        sums: &dyn SigSum,
        bls: &dyn Bls,
        network_id: &B32,
    ) -> Vec<TdhAttest> {
        if !ar.attests || ar.items_max == 0 {
            return Vec::new();
        }
        let claims: Vec<Claim> = self
            .sigs
            .keys()
            .filter(|c| {
                c.round == round
                    && (window.0..=window.1).contains(&c.day)
                    && u64::from(c.day).saturating_mul(DAY_MS) <= time_ms
            })
            .copied()
            .collect();
        if claims.is_empty() {
            return Vec::new();
        }
        let Some(index) = self.roster_index(view, lists, round).cloned() else { return Vec::new() };
        // Each claim's keys new to the state, heaviest first.
        let mut scored: Vec<Scored> = Vec::new();
        for c in claims {
            let Some(sigs) = self.sigs.get(&c) else { continue };
            let mut new: Vec<(u32, u64, [u8; 96])> = Vec::new();
            for (key, sig) in sigs {
                let Some(&(i, weight, active, _)) = index.keys.get(key) else { continue };
                let fresh = match attest::key_root(view, c.day, round, key) {
                    Ok(None) => true,
                    Ok(Some(r)) => r.day_root == ZERO32 && !c.is_abstain(),
                    Err(_) => false,
                };
                if fresh {
                    new.push((i, if active { weight } else { 0 }, *sig));
                }
            }
            if new.is_empty() {
                continue;
            }
            new.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            new.truncate(ar.keys_max as usize);
            let weight = new.iter().map(|n| n.1).fold(0u64, u64::saturating_add);
            let rank = match (c.is_abstain(), c.day == first_day) {
                (false, true) => 0,
                (false, false) => 1,
                (true, _) => 2,
            };
            let mut keys: Vec<(u32, [u8; 96])> = new.into_iter().map(|(i, _, s)| (i, s)).collect();
            keys.sort_by_key(|k| k.0);
            scored.push((rank, weight, c, keys));
        }
        scored.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
        let mut out = Vec::new();
        for (_, _, c, keys) in scored {
            if out.len() >= ar.items_max as usize {
                break;
            }
            let digest = c.digest(network_id);
            let by_index: BTreeMap<u32, [u8; 48]> = index.keys.values().map(|v| (v.0, v.3)).collect();
            let aggregate_of = |keys: &[(u32, [u8; 96])]| -> Option<[u8; 96]> {
                let sig_refs: Vec<&[u8; 96]> = keys.iter().map(|k| &k.1).collect();
                let agg = sums.sum(&sig_refs)?;
                let pks: Vec<(&[u8; 48], u16)> =
                    keys.iter().filter_map(|k| by_index.get(&k.0)).map(|pk| (pk, 1)).collect();
                (pks.len() == keys.len() && bls.verify_counted(&digest, &pks, &agg) == Counted::Verifies).then_some(agg)
            };
            let mut keys = keys;
            let aggregate = match aggregate_of(&keys) {
                Some(a) => a,
                None => {
                    // One by one: the bad leave the pool.
                    let key_of: BTreeMap<u32, B32> = index.keys.iter().map(|(k, v)| (v.0, *k)).collect();
                    keys.retain(|(i, sig)| {
                        let good = by_index
                            .get(i)
                            .is_some_and(|pk| bls.verify_counted(&digest, &[(pk, 1)], sig) == Counted::Verifies);
                        if !good {
                            if let Some(k) = key_of.get(i) {
                                self.remove(&c, k);
                            }
                        }
                        good
                    });
                    if keys.is_empty() {
                        continue;
                    }
                    let Some(a) = aggregate_of(&keys) else { continue };
                    a
                }
            };
            let idx: Vec<u32> = keys.iter().map(|k| k.0).collect();
            let Some(signers) = attest::signers(index.n, &idx) else { continue };
            out.push(TdhAttest {
                day: c.day,
                round: c.round,
                day_root: c.day_root,
                history_root: c.history_root,
                history_count: c.history_count,
                source_class: c.source_class,
                signers,
                aggregate,
            });
        }
        out
    }

    /// Lets go of every signature of `claim`; its keys may give the pool a
    /// claim again. A bad signature never needs it: the pick lets go of
    /// the bad ones alone.
    pub fn drop_claim(&mut self, claim: &Claim) {
        if let Some(m) = self.sigs.remove(claim) {
            self.count -= m.len();
            for k in m.keys() {
                self.by_key.remove(&(claim.day, claim.round, *k));
            }
        }
    }
}

/// What the attester knows of one TDH day, for the alerts and pages.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DayView {
    pub day: u32,
    /// This node's own day root, once the engine gives its result for the
    /// day (derived on the chain's day before).
    pub own_root: Option<B32>,
    /// The day root the head applied for the day.
    pub applied_root: Option<B32>,
    /// The day root past the bar on the head in this round.
    pub passing_root: Option<B32>,
    /// The leading root's tally on the head in this round, as a share of
    /// the bar in basis points (10,000 at the bar).
    pub share_bps: Option<u64>,
    /// When this node's keys first signed the day this round, root or
    /// ABSTAIN.
    pub signed_ms: Option<u64>,
    /// Whether what they signed this round is ABSTAIN.
    pub abstained: bool,
    /// Own keys that signed the day this round.
    pub keys: u32,
    /// Whether an own attestation of the day is on the head's chain, of
    /// this round or one before.
    pub included: bool,
    /// The chain signer's last refusal for the day, in words.
    pub refused: Option<String>,
    /// Every own key of the round's roster had its attestations closed
    /// through this round at start (`super::start_floor`): it signs the
    /// day from the next round.
    pub closed_at_start: bool,
}

/// What the chain signer's refusal of a round at or below its attest
/// record's floor says (`keys::chain_signer::Refusal::RoundClosed`): the
/// attester gives such a refusal the start floor's words when the start
/// closed that round, and no other.
pub(crate) const ROUND_CLOSED: &str = "through which this key's attestations are closed";

/// Why a key attests nothing in a round the start floor closed
/// (`super::start_floor`).
pub fn closed_at_start() -> String {
    "when this validator started, the key had no signing record here, or an older one than the chain shows, so it \
     attests again from the next UTC day. If this key was copied from another computer, stop that one."
        .into()
}

/// What the attester knows, for the alerts and pages: rewritten each time
/// it signs or looks (at most once a second).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttestView {
    /// Whether rule version 5's attestations are in force at the clock's
    /// slot.
    pub in_force: bool,
    /// When the view was made (ms).
    pub at_ms: u64,
    /// The clock's round (UTC day).
    pub round: u32,
    /// The head's latest applied TDH day; 0 for none.
    pub applied: u32,
    /// The next day to apply on the head.
    pub next: u32,
    /// Whether this node may sign now: a trusted clock, following the
    /// chain (not behind its peers), no list wait.
    pub signs: bool,
    /// Own keys in Roster(round).
    pub keys: u32,
    /// The days of the window that began, the latest applied first.
    pub days: Vec<DayView>,
    /// The engine's list wait on the head: the day and since when (ms).
    pub lists_wait: Option<(u32, u64)>,
    /// Signatures the pool holds.
    pub pool: usize,
    /// Messages checked since the start: accepted, ignored, rejected.
    pub accepted: u64,
    pub ignored: u64,
    pub rejected: u64,
}

/// A message waiting for its signature check.
struct Waiting {
    ticket: Option<Ticket>,
    msg: AttestMsg,
}

/// What a signing step read on the head.
#[derive(Default)]
struct Head {
    current: u32,
    next: u32,
    window: Option<(u32, u32)>,
    /// Own keys in Roster(round).
    keys: Vec<B32>,
    /// Those of them the head marks for the day applied last's awards
    /// (7.2's `KeyAttest`): a root of it is on the chain, in some round.
    marked: BTreeSet<B32>,
    days: Vec<DayView>,
    /// (day, round, key) of own attestations the head records, with the
    /// day root recorded.
    recorded: BTreeMap<(u32, u32, B32), B32>,
    /// Items to ask lists for ahead of their apply.
    prefetch: Vec<TdhDailyApply>,
    /// The item past the bar for `next` this round, when the pool holds it.
    passing_next: Option<TdhDailyApply>,
}

/// The duty that checks the network's attestations and signs this node's
/// own (module doc).
pub struct Attester {
    sched: Arc<Schedule>,
    view: Arc<Mutex<AttestView>>,
    /// Messages waiting for their check, by sender, taken in turn.
    backlog: BTreeMap<Peer, VecDeque<Waiting>>,
    waiting: usize,
    /// The sender a pass starts its turns after.
    turn: Option<Peer>,
    next_ms: u64,
    /// The claim this node signed last for each day, its round aside: what
    /// it signs again in a later round.
    signed: BTreeMap<u32, (Claim, Option<TdhDailyApply>)>,
    refused: BTreeMap<u32, String>,
    prefetched: BTreeSet<(u32, B32)>,
    counts: (u64, u64, u64),
    /// A devnet's `attest-twice`: the (day, round, key) a second root went
    /// out for.
    twice_sent: BTreeSet<(u32, u32, B32)>,
    /// Keys seen giving a second root for a (day, round), said once each.
    second_roots: BTreeSet<(u32, u32, B32)>,
}

impl Attester {
    /// `view` is shared with whoever reads it (alerts, pages).
    pub fn new(sched: Arc<Schedule>, view: Arc<Mutex<AttestView>>) -> Attester {
        Attester {
            sched,
            view,
            backlog: BTreeMap::new(),
            waiting: 0,
            turn: None,
            next_ms: 0,
            signed: BTreeMap::new(),
            refused: BTreeMap::new(),
            prefetched: BTreeSet::new(),
            counts: (0, 0, 0),
            twice_sent: BTreeSet::new(),
            second_roots: BTreeSet::new(),
        }
    }

    /// The view as it stands.
    pub fn view(&self) -> AttestView {
        self.view.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    fn publish_view(&self, v: AttestView) {
        *self.view.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = v;
    }

    /// The rules in force at the clock's slot, and the slot.
    fn rules_now(&self, now_ms: u64) -> Option<(u64, &Rules)> {
        let slot = self.sched.slot_at_ms(now_ms)?;
        Some((slot, self.sched.rules_at(slot)?))
    }

    /// The activation day: the schedule's entry 0's.
    fn activation_day(&self) -> u32 {
        self.sched.entries().first().map_or(0, |e| u32::try_from(e.activation_time_ms / DAY_MS).unwrap_or(0))
    }

    /// The rounds a message may name at `now_ms`: the clock's, and the one
    /// next to it within [`ROUND_SKEW_MS`] of midnight.
    fn rounds_at(now_ms: u64) -> (u32, u32) {
        let round = attest::round_of(now_ms);
        let into = now_ms % DAY_MS;
        if into < ROUND_SKEW_MS {
            (round.saturating_sub(1), round)
        } else if DAY_MS - into <= ROUND_SKEW_MS {
            (round, round.saturating_add(1))
        } else {
            (round, round)
        }
    }

    /// Takes the network's messages: their form first, then the head's
    /// checks and each signature, at most [`VERIFY_PER_PASS`] and
    /// [`VERIFY_MS`] a pass, one sender's at a time in turn.
    fn intake<C: Reads>(&mut self, cx: &mut Cx<'_, C>, shared: &mut Shared, msgs: Vec<(Peer, AttestIn)>) {
        let mut verdicts: Vec<(Ticket, Gossip)> = Vec::new();
        for (from, m) in msgs {
            match AttestMsg::decode(&m.bytes) {
                Ok(msg) if msg.claim.form_ok() && item_fits(&msg) => {
                    if let Some(t) = self.queue(from, Waiting { ticket: m.ticket, msg }) {
                        verdicts.push((t, Gossip::Ignore));
                    }
                }
                _ => verdicts.extend(m.ticket.map(|t| (t, Gossip::Reject))),
            }
        }
        self.backlog.retain(|_, q| !q.is_empty());
        if self.waiting > 0 {
            let batch = self.take_turns(VERIFY_PER_PASS);
            let now_ms = cx.now.ms;
            let agree = self.rules_now(now_ms).map(|(_, r)| (AgreeRules::of(r), r.network_id));
            let activation = self.activation_day();
            let mut pool = pool(shared);
            let chain = cx.chain;
            let mut seconds = Vec::new();
            let until = std::time::Instant::now() + std::time::Duration::from_millis(VERIFY_MS);
            let out = chain.at_head(|parent, inp| match agree {
                Some((ar, network_id)) if ar.attests => {
                    let at = At { ar: &ar, network_id, activation, now_ms };
                    check_batch(parent, inp, &at, batch, &mut pool, &mut seconds, until)
                }
                // Before rule version 5 nothing is taken.
                _ => (
                    batch.into_iter().filter_map(|(_, w)| w.ticket.map(|t| (t, Gossip::Ignore))).collect(),
                    Vec::new(),
                    None,
                ),
            });
            match out {
                Ok((v, left, last)) => {
                    verdicts.extend(v);
                    // The next pass's turns start after the last sender whose
                    // message was checked, so with more senders than a pass
                    // checks, each comes in turn.
                    if last.is_some() {
                        self.turn = last;
                    }
                    // What the time left unchecked waits at the front of its
                    // sender's queue.
                    for (from, w) in left.into_iter().rev() {
                        self.backlog.entry(from).or_default().push_front(w);
                        self.waiting += 1;
                    }
                }
                Err(e) => tracing::warn!("chain: TDH attestations unchecked, the head didn't read: {e}"),
            }
            drop(pool);
            for (day, round, key) in seconds {
                if self.second_roots.len() < 1_024 && self.second_roots.insert((day, round, key)) {
                    tracing::info!(
                        "chain: key {} attested a second root of TDH day {day} in round {round}; the first stands, \
                         the second is not taken and both are kept as evidence",
                        hex4(&key)
                    );
                }
            }
        }
        for (_, g) in &verdicts {
            match g {
                Gossip::Accept => self.counts.0 += 1,
                Gossip::Ignore => self.counts.1 += 1,
                Gossip::Reject => self.counts.2 += 1,
            }
        }
        if let Some(net) = cx.net() {
            for (t, g) in verdicts {
                net.verdict(t, g);
            }
        }
    }

    /// Queues `w` from `from`. Past the sender's share it is dropped; past
    /// [`BACKLOG_MAX`] in all, the newest message of the longest queue is
    /// dropped instead (the newcomer's own, when its queue is the longest),
    /// so a flooding sender can't keep the others' messages out. The ticket
    /// of the message dropped, if any, for its Ignore.
    fn queue(&mut self, from: Peer, w: Waiting) -> Option<Ticket> {
        let own = self.backlog.get(&from).map_or(0, VecDeque::len);
        if own >= BACKLOG_PER_PEER {
            return w.ticket;
        }
        let mut dropped = None;
        if self.waiting >= BACKLOG_MAX {
            let longest = self.backlog.iter().max_by_key(|(_, q)| q.len()).map(|(p, q)| (p.clone(), q.len()));
            match longest {
                Some((p, n)) if n > own + 1 => {
                    let q = self.backlog.get_mut(&p).expect("the longest queue");
                    dropped = q.pop_back().and_then(|d| d.ticket);
                    if q.is_empty() {
                        self.backlog.remove(&p);
                    }
                    self.waiting -= 1;
                }
                _ => return w.ticket,
            }
        }
        self.backlog.entry(from).or_default().push_back(w);
        self.waiting += 1;
        dropped
    }

    /// Up to `n` waiting messages, one from each sender in turn, starting
    /// after the sender the last pass checked last: a flood from one sender
    /// waits behind the others' messages.
    fn take_turns(&mut self, n: usize) -> Vec<(Peer, Waiting)> {
        let mut out = Vec::new();
        let mut cursor = self.turn.clone();
        while out.len() < n && self.waiting > 0 {
            let next = match &cursor {
                Some(t) => {
                    self.backlog.range((std::ops::Bound::Excluded(t.clone()), std::ops::Bound::Unbounded)).next()
                }
                None => None,
            }
            .or_else(|| self.backlog.iter().next())
            .map(|(p, _)| p.clone());
            let Some(peer) = next else { break };
            if let Some(q) = self.backlog.get_mut(&peer) {
                if let Some(w) = q.pop_front() {
                    self.waiting -= 1;
                    out.push((peer.clone(), w));
                }
                if q.is_empty() {
                    self.backlog.remove(&peer);
                }
            }
            cursor = Some(peer);
        }
        out
    }

    /// The signing step (module doc), at most once a second.
    fn sign_step<S: Store + Send>(&mut self, cx: &mut Cx<'_, Engine<S, Peer>>, shared: &mut Shared) {
        let now = cx.now;
        let Some((clock_slot, rules)) = self.rules_now(now.ms) else { return };
        let ar = AgreeRules::of(rules);
        let mut view = AttestView {
            in_force: ar.attests,
            at_ms: now.ms,
            round: attest::round_of(now.ms),
            pool: pool(shared).len(),
            accepted: self.counts.0,
            ignored: self.counts.1,
            rejected: self.counts.2,
            ..AttestView::default()
        };
        if !ar.attests {
            self.publish_view(view);
            return;
        }
        let network_id = rules.network_id;
        let round = view.round;
        let activation = self.activation_day();
        let own_keys: Vec<B32> = shared.signer.key_ids().copied().collect();
        let chain = cx.chain;
        view.lists_wait = super::chain::Chain::lists_wait(chain).map(|w| (w.day, w.since_ms));
        let read = {
            let mut pool = pool(shared);
            chain.at_head(|parent, inp| read_head(parent, inp, rules, &ar, round, activation, &own_keys, &mut pool))
        };
        let why = match read {
            Ok(Ok(h)) => Ok(h),
            Ok(Err(why)) => Err(why),
            Err(e) => Err(e.to_string()),
        };
        let mut head = match why {
            Ok(h) => h,
            Err(why) => {
                tracing::warn!("chain: TDH attestations: the head didn't read: {why}");
                self.publish_view(view);
                return;
            }
        };
        view.applied = head.current;
        view.next = head.next;
        view.keys = head.keys.len() as u32;
        // Sync's follow machine says whether the node is behind its peers;
        // a head behind the clock with no peer ahead (empty slots) signs.
        let follows = now.may_sign && *cx.following() == Follow::Following;
        view.signs = follows && view.lists_wait.is_none();

        // Inclusion of own attestations, as the head records them.
        {
            let mut pool = pool(shared);
            for ((d, r, k), own) in pool.own.iter_mut() {
                if let Some(root) = head.recorded.get(&(*d, *r, *k)) {
                    own.included = *root == own.claim.day_root;
                } else if *r == round {
                    own.included = false;
                }
            }
            if let Some((lo, _)) = head.window {
                pool.prune(round.saturating_sub(1), lo);
            }
        }
        self.prefetched.retain(|(d, _)| head.window.is_none_or(|(lo, _)| *d >= lo));
        self.second_roots.retain(|(_, r, _)| r.saturating_add(1) >= round);
        for item in &head.prefetch {
            if self.prefetched.insert((item.cycle_day, attest::day_root(item))) {
                cx.want_lists(*item);
            }
        }

        if view.signs && !head.keys.is_empty() {
            // The next day: the engine's result, asked each step and read as
            // the last ask gave it. Not asked yet (the first step after a
            // start) is no answer: nothing is signed until there is one.
            cx.ask_own(head.next);
            let result = cx.own_result(head.next).cloned();
            match result {
                Some(Some(r)) => {
                    let (claim, item) = claim_of(&r, round);
                    self.sign(cx, shared, claim, item, &head, network_id, now.ms);
                }
                Some(None)
                    if now.ms >= u64::from(head.next).saturating_mul(DAY_MS).saturating_add(ABSTAIN_AFTER_MS) =>
                {
                    let class = self.signed.values().last().map_or(attest::CLASS_VERIFIED, |(c, _)| c.source_class);
                    self.sign(cx, shared, Claim::abstain(head.next, round, class), None, &head, network_id, now.ms);
                }
                _ => {}
            }
            // The day after, when the next passes this round on the head but
            // hasn't applied: its result derived on that passing day.
            if let Some(passing) = head.passing_next {
                let after = head.next.saturating_add(1);
                if head.window.is_some_and(|(_, hi)| after <= hi) {
                    cx.ask_own_on(after, passing);
                    if let Some(r) = cx.own_result(after).cloned().flatten() {
                        let (claim, item) = claim_of(&r, round);
                        self.sign(cx, shared, claim, item, &head, network_id, now.ms);
                    }
                }
            }
            // Late credit: the day applied last, again this round while no
            // own root of it is on the chain, until each own key is marked
            // for it. The root signed before; else, a day the chain applied
            // before this node signed it (its result came after the others'
            // attestations carried the day, or the node restarted), its own
            // root once the engine gives it, for a day this node computed:
            // the result carries the daily path's facts. The chain's day,
            // handed to the daily path at a release checkpoint, carries none
            // and isn't signed. Never ABSTAIN (module doc): the root still
            // counts until the day after applies.
            let open = head.keys.iter().any(|k| !head.marked.contains(k));
            if open && head.current != 0 && head.window.is_some_and(|(lo, _)| lo <= head.current) {
                match self.signed.get(&head.current).copied() {
                    Some((c, item)) if !c.is_abstain() => {
                        let claim = Claim { round, ..c };
                        self.sign(cx, shared, claim, item, &head, network_id, now.ms);
                    }
                    _ => {
                        cx.ask_own(head.current);
                        if let Some(r) = cx.own_result(head.current).cloned().flatten().filter(|r| r.facts.is_some()) {
                            let (claim, item) = claim_of(&r, round);
                            self.sign(cx, shared, claim, item, &head, network_id, now.ms);
                        }
                    }
                }
            }
            // Again, those of this round not on the chain after a while.
            self.resend(cx, shared, round, now.ms, clock_slot);
            // A devnet's attest-twice knob: a second root once the first is
            // on the head.
            self.twice(cx, shared, &head, round);
        }

        // The view's days.
        let mut days = std::mem::take(&mut head.days);
        let pool = pool(shared);
        for d in days.iter_mut() {
            let mine: Vec<&Own> =
                pool.own.iter().filter(|((dd, r, _), _)| *dd == d.day && *r == round).map(|(_, o)| o).collect();
            d.signed_ms = mine.iter().map(|o| o.signed_ms).min();
            d.abstained = !mine.is_empty() && mine.iter().all(|o| o.claim.is_abstain());
            d.keys = mine.len() as u32;
            // On the chain: an own record of any round, or this round's as
            // the head holds it (after a restart the pool holds none).
            d.included = pool.own.iter().any(|((dd, _, _), o)| *dd == d.day && o.included)
                || head.recorded.iter().any(|((dd, r, _), root)| *dd == d.day && *r == round && *root != ZERO32);
            d.refused = self.refused.get(&d.day).cloned();
            // Every own key of the round closed at start through it: the
            // day's alert says so (node-api's tdh_alerts).
            d.closed_at_start = !head.keys.is_empty()
                && head.keys.iter().all(|k| shared.start_closed.get(k).is_some_and(|r| *r >= round));
            if d.own_root.is_none() {
                d.own_root = cx.own_result(d.day).and_then(|r| r.as_ref()).map(|r| attest::day_root(&r.item));
            }
            if d.own_root.is_none() {
                d.own_root = self.signed.get(&d.day).map(|(c, _)| c.day_root).filter(|r| *r != ZERO32);
            }
        }
        view.days = days;
        view.pool = pool.len();
        drop(pool);
        self.publish_view(view);
    }

    /// Signs `claim` with each own key of Roster(round) that hasn't yet
    /// this round, adds each to the pool and gossips it.
    #[allow(clippy::too_many_arguments)]
    fn sign<C>(
        &mut self,
        cx: &mut Cx<'_, C>,
        shared: &mut Shared,
        claim: Claim,
        item: Option<TdhDailyApply>,
        head: &Head,
        network_id: B32,
        now_ms: u64,
    ) {
        let _ = network_id;
        // A devnet's knobs (`crate::devnet_knobs`, never set elsewhere):
        // withhold the day, or sign ABSTAIN in place of its root.
        let (claim, item) = match crate::devnet_knobs::attest(claim.day) {
            crate::devnet_knobs::AttestKnob::Withhold => return,
            crate::devnet_knobs::AttestKnob::Abstain if !claim.is_abstain() => {
                (Claim::abstain(claim.day, claim.round, claim.source_class), None)
            }
            _ => (claim, item),
        };
        let mut pool = pool(shared);
        if let Some(i) = item {
            pool.add_own_item(i);
        }
        let mut out: Vec<Vec<u8>> = Vec::new();
        for key in &head.keys {
            // On the head already: a root, or for an ABSTAIN anything.
            if let Some(root) = head.recorded.get(&(claim.day, claim.round, *key)) {
                if *root != ZERO32 || claim.is_abstain() {
                    continue;
                }
            }
            if let Some(o) = pool.own(claim.day, claim.round, key) {
                if !o.claim.is_abstain() || claim.is_abstain() {
                    continue;
                }
            }
            // Late credit: one on the chain already in any round is enough,
            // as this node saw it included or as the head marks the key for
            // the day applied last (`KeyAttest`, after a restart too).
            if claim.day <= head.current
                && (pool.own_included(claim.day, key) || (claim.day == head.current && head.marked.contains(key)))
            {
                continue;
            }
            let Some(signer) = shared.signer.key(key) else { continue };
            let a = AttestSign {
                day: claim.day,
                round: claim.round,
                agree_root: claim.agree_root(),
                source_class: claim.source_class,
            };
            match signer.sign_attest(&a) {
                Ok(sig) => {
                    if pool.own_signed(claim, *key, sig, now_ms) == Added::Full {
                        tracing::warn!("chain: the TDH attestation pool is full; this node's own isn't kept");
                    }
                    out.push(
                        AttestMsg { claim, key_id: *key, signature: sig, item: item.filter(|_| !claim.is_abstain()) }
                            .encode(),
                    );
                    self.refused.remove(&claim.day);
                }
                Err(e) => {
                    // A round the start floor closed (super::start_floor):
                    // its own words for that refusal alone; any other, a
                    // stopped key's among them, keeps the signer's.
                    let closed = e.0.contains(ROUND_CLOSED);
                    let why = match shared.start_closed.get(key) {
                        Some(r) if closed && claim.round <= *r => closed_at_start(),
                        _ => e.0,
                    };
                    if self.refused.get(&claim.day) != Some(&why) {
                        tracing::warn!(
                            "chain: the chain signer refused key {}'s attestation of TDH day {} in round {}: {}",
                            hex4(key),
                            claim.day,
                            claim.round,
                            why
                        );
                    }
                    self.refused.insert(claim.day, why);
                }
            }
        }
        drop(pool);
        if !out.is_empty() {
            self.signed.insert(claim.day, (Claim { round: 0, ..claim }, item));
            while self.signed.len() > 16 {
                self.signed.pop_first();
            }
            tracing::info!(
                "chain: signed {} attestation(s) of TDH day {} in round {}: {}",
                out.len(),
                claim.day,
                claim.round,
                if claim.is_abstain() { "ABSTAIN".to_string() } else { format!("root {}", hex4(&claim.day_root)) }
            );
        }
        if let Some(net) = cx.net() {
            for bytes in out {
                net.publish_attest(bytes);
            }
        }
    }

    /// A devnet's `attest-twice` (`crate::devnet_knobs`, installed on a
    /// devnet alone): for each own key whose root for a day the knob names
    /// is on the head this round, one more attestation of the same (day,
    /// round) with another root (`devnet_knobs::second_root`, the same
    /// history pair and class), past the signer's one-root record
    /// (`KeySigner::sign_attest_second`), gossiped once with no item, and
    /// the line the devnet's harness reads. Every node's gossip check,
    /// this one's too, holds the first root for the key and ignores the
    /// second; a block carrying it would be refused (chain-exec's
    /// conflict check). It is never applied.
    fn twice<C>(&mut self, cx: &mut Cx<'_, C>, shared: &mut Shared, head: &Head, round: u32) {
        use crate::devnet_knobs::{self, AttestKnob};
        self.twice_sent.retain(|(_, r, _)| *r >= round);
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut lines: BTreeSet<(u32, u32)> = BTreeSet::new();
        for ((day, r, key), root) in &head.recorded {
            if *r != round || *root == ZERO32 || self.twice_sent.contains(&(*day, *r, *key)) {
                continue;
            }
            let Some((first, _)) = self.signed.get(day).copied() else { continue };
            if first.day_root != *root || devnet_knobs::attest(*day) != AttestKnob::Twice {
                continue;
            }
            let Some(signer) = shared.signer.key(key) else { continue };
            self.twice_sent.insert((*day, *r, *key));
            let second = Claim { round: *r, day_root: devnet_knobs::second_root(root), ..first };
            let a = AttestSign {
                day: second.day,
                round: second.round,
                agree_root: second.agree_root(),
                source_class: second.source_class,
            };
            match signer.sign_attest_second(&a) {
                Ok(sig) => {
                    out.push(AttestMsg { claim: second, key_id: *key, signature: sig, item: None }.encode());
                    lines.insert((*day, *r));
                }
                Err(e) => {
                    tracing::warn!("devnet: key {}'s second root for day {day} wasn't signed: {}", hex4(key), e.0)
                }
            }
        }
        for (day, r) in lines {
            tracing::info!("{}", devnet_knobs::twice_line(day, r));
        }
        if let Some(net) = cx.net() {
            for bytes in out {
                net.publish_attest(bytes);
            }
        }
    }

    /// Gossips again each own attestation of `round` not on the head's
    /// chain [`RESEND_EPOCHS`] epochs after it was last sent.
    fn resend<C>(&mut self, cx: &mut Cx<'_, C>, shared: &mut Shared, round: u32, now_ms: u64, clock_slot: u64) {
        let Some(rules) = self.sched.rules_at(clock_slot) else { return };
        let wait = RESEND_EPOCHS * u64::from(rules.slots_per_epoch) * u64::from(rules.slot_ms);
        let mut out = Vec::new();
        let mut guard = pool(shared);
        let pool = &mut *guard;
        let due: Vec<(u32, u32, B32)> = pool
            .own
            .iter()
            .filter(|((_, r, _), o)| *r == round && !o.included && now_ms >= o.sent_ms.saturating_add(wait))
            .map(|(k, _)| *k)
            .collect();
        for k in due {
            let Some(sig) = pool.own.get(&k).and_then(|o| pool.sigs.get(&o.claim)).and_then(|m| m.get(&k.2)).copied()
            else {
                continue;
            };
            let Some(o) = pool.own.get_mut(&k) else { continue };
            o.sent_ms = now_ms;
            let item = (!o.claim.is_abstain()).then(|| pool.items.get(&o.claim.day_root).map(|(i, _, _)| *i)).flatten();
            out.push(AttestMsg { claim: o.claim, key_id: k.2, signature: sig, item }.encode());
        }
        drop(guard);
        if let Some(net) = cx.net() {
            for bytes in out {
                net.publish_attest(bytes);
            }
        }
    }
}

impl<S: Store + Send> Duty<Engine<S, Peer>> for Attester {
    fn due(&self, _now_ms: u64) -> bool {
        // Never a reason for a pass to yield: its work runs each pass.
        false
    }

    fn run(&mut self, cx: &mut Cx<'_, Engine<S, Peer>>, shared: &mut Shared) {
        let msgs = cx.take_attests();
        if !msgs.is_empty() || self.waiting > 0 {
            self.intake(cx, shared, msgs);
        }
        if cx.now.ms >= self.next_ms {
            self.next_ms = cx.now.ms.saturating_add(SIGN_EVERY_MS);
            self.sign_step(cx, shared);
        }
    }
}

/// The claim and item of an own result in `round`. A day the daily path
/// gave no history pair or class for (a day worked out again) is signed
/// with no pair, in the verified class: its data were checked when stored.
fn claim_of(r: &OwnResult, round: u32) -> (Claim, Option<TdhDailyApply>) {
    let (history_root, history_count, source_class) = match &r.facts {
        Some(f) => (f.history_root, f.history_count, f.source_class),
        None => (ZERO32, 0, attest::CLASS_VERIFIED),
    };
    let source_class = if (attest::CLASS_OWN_NODE..=attest::CLASS_VERIFIED).contains(&source_class) {
        source_class
    } else {
        attest::CLASS_VERIFIED
    };
    let claim =
        Claim { day: r.day, round, day_root: attest::day_root(&r.item), history_root, history_count, source_class };
    (claim, Some(r.item))
}

/// Whether a message's item, when it carries one, names its claim's day
/// and root; an ABSTAIN carries none.
fn item_fits(m: &AttestMsg) -> bool {
    match &m.item {
        None => true,
        Some(_) if m.claim.is_abstain() => false,
        Some(i) => i.cycle_day == m.claim.day && attest::day_root(i) == m.claim.day_root,
    }
}

fn hex4(b: &B32) -> String {
    b[..4].iter().map(|x| format!("{x:02x}")).collect()
}

/// What the gossip check reads beside the head.
struct At<'a> {
    ar: &'a AgreeRules,
    network_id: B32,
    activation: u32,
    now_ms: u64,
}

/// The verdicts, the messages left unchecked, and the last sender whose
/// message was checked.
type Checked = (Vec<(Ticket, Gossip)>, Vec<(Peer, Waiting)>, Option<Peer>);

/// The head's checks and each signature of `batch` (module doc), until
/// `until`: each message's verdict, the accepted ones in `pool`, and those
/// the time left unchecked, with their senders. Each signature is checked
/// on its own: a sum of several could hold two that cancel (a key's `s + X`
/// and `s - X`), so none is taken on a sum. A key's second root for a (day,
/// round), its signature checked, goes to `seconds` and the pool's evidence.
fn check_batch(
    parent: &Parent<'_>,
    inp: &Inputs<'_, Native>,
    at: &At<'_>,
    batch: Vec<(Peer, Waiting)>,
    pool: &mut AttestPool,
    seconds: &mut Vec<(u32, u32, B32)>,
    until: std::time::Instant,
) -> Checked {
    let mut verdicts = Vec::new();
    let mut left = Vec::new();
    let state: &dyn StateView = parent.state;
    let lists = Committed::new(parent.state, inp.rosters);
    let current = typed::get::<Meta, _>(state, &keys::meta()).map(|m| m.tdh_cycle_current).unwrap_or(0);
    let window = attest::window_of(current, at.activation, at.ar.pending_days);
    let (r0, r1) = Attester::rounds_at(at.now_ms);
    let mut verdict = |t: Option<Ticket>, g: Gossip| {
        if let Some(t) = t {
            verdicts.push((t, g));
        }
    };
    let mut rosters: BTreeMap<u32, bool> = BTreeMap::new();
    let mut checked = 0usize;
    let mut last: Option<Peer> = None;
    for (from, w) in batch {
        // One pairing at least, so at least one message a pass.
        if checked > 0 && std::time::Instant::now() >= until {
            left.push((from, w));
            continue;
        }
        let c = w.msg.claim;
        let in_window = window.is_some_and(|(lo, hi)| (lo..=hi).contains(&c.day));
        let begun = u64::from(c.day).saturating_mul(DAY_MS) <= at.now_ms;
        if (c.round != r0 && c.round != r1) || !in_window || !begun {
            verdict(w.ticket, Gossip::Ignore);
            continue;
        }
        let has_roster = *rosters
            .entry(c.round)
            .or_insert_with(|| chain_state::records::exists(state, &keys::roster(c.round)).unwrap_or(false));
        let entry = if has_roster { lists.find(c.round, &w.msg.key_id).ok().flatten() } else { None };
        let Some(entry) = entry else {
            verdict(w.ticket, Gossip::Ignore);
            continue;
        };
        let held = pool.claim_of(c.day, c.round, &w.msg.key_id);
        if held == Some(c) {
            // Held already; its item may still be new.
            if let Some(i) = w.msg.item {
                pool.add_item(i);
            }
            verdict(w.ticket, Gossip::Ignore);
            continue;
        }
        let second = held.is_some_and(|h| !h.is_abstain() && !c.is_abstain() && h.day_root != c.day_root);
        let passed_over = held.is_some_and(|h| !h.is_abstain() || c.is_abstain());
        // A second root whose evidence is held already: nothing to check.
        let known = second && pool.equivocations().contains_key(&(c.day, c.round, w.msg.key_id));
        if (passed_over && !second) || known {
            verdict(w.ticket, Gossip::Ignore);
            continue;
        }
        checked += 1;
        last = Some(from);
        let digest = c.digest(&at.network_id);
        if inp.bls.verify_counted(&digest, &[(&entry.pubkey, 1)], &w.msg.signature) != Counted::Verifies {
            verdict(w.ticket, Gossip::Reject);
            continue;
        }
        if second {
            // The first stands, as the chain's conflict check has it; both
            // are kept, signed, as evidence.
            if pool.keep_equivocation(w.msg.key_id, (c, w.msg.signature)) {
                seconds.push((c.day, c.round, w.msg.key_id));
            }
            verdict(w.ticket, Gossip::Ignore);
            continue;
        }
        if let Some(i) = w.msg.item {
            pool.add_item(i);
        }
        match pool.add(c, w.msg.key_id, w.msg.signature) {
            Added::New => verdict(w.ticket, Gossip::Accept),
            Added::Known | Added::Conflict | Added::Full => verdict(w.ticket, Gossip::Ignore),
        }
    }
    (verdicts, left, last)
}

/// What the signing step reads on the head (module doc).
#[allow(clippy::too_many_arguments)]
fn read_head(
    parent: &Parent<'_>,
    inp: &Inputs<'_, Native>,
    rules: &Rules,
    ar: &AgreeRules,
    round: u32,
    activation: u32,
    own_keys: &[B32],
    pool: &mut AttestPool,
) -> Result<Head, String> {
    let state: &dyn StateView = parent.state;
    let e = |e: chain_exec::ExecError| format!("{e:?}");
    let current = typed::get::<Meta, _>(state, &keys::meta()).map_err(e)?.tdh_cycle_current;
    let next = if current == 0 { activation } else { current.saturating_add(1) };
    let window = attest::window_of(current, activation, ar.pending_days);
    let lists = Committed::new(parent.state, inp.rosters);
    let has_roster = chain_state::records::exists(state, &keys::roster(round)).map_err(|e| format!("{e:?}"))?;
    let mut head = Head { current, next, window, ..Head::default() };
    if has_roster {
        for k in own_keys {
            if lists.find(round, k).map_err(e)?.is_some() {
                head.keys.push(*k);
            }
        }
    }
    if current != 0 {
        for k in &head.keys {
            if chain_exec::awards::attested(state, current, k).map_err(e)? {
                head.marked.insert(*k);
            }
        }
    }
    let bar = attest::bar(state, round, rules).ok().flatten();
    let Some((lo, hi)) = window else { return Ok(head) };
    // The days of the window that began, up to the next one and the one
    // after it: no later day can be signed before those apply.
    let last = hi.min(next.saturating_add(1));
    for day in lo..=last {
        let mut d = DayView { day, ..DayView::default() };
        if current != 0 && day <= current {
            d.applied_root = crate::engine::daily::applied_item(state, day).map_err(e)?.map(|i| attest::day_root(&i));
        }
        let passing = attest::passing(state, day, round).map_err(e)?;
        d.passing_root = passing.map(|p| p.day_root);
        if day == next {
            head.passing_next = d.passing_root.and_then(|r| pool.item(&r));
        }
        // The leading root's share of the bar, and the prefetch.
        if let Some(bar) = &bar {
            let mut best: Option<u64> = None;
            for root in pool.roots(day, round) {
                let t = attest::tally(state, day, round, &root).map_err(e)?;
                let share = bar.share_bps(t.weight);
                if share.is_some_and(|s| s >= PREFETCH_BPS) && d.applied_root.is_none() {
                    if let Some(item) = pool.item(&root) {
                        head.prefetch.push(item);
                    }
                }
                best = best.max(share);
            }
            d.share_bps = best;
        }
        for k in &head.keys {
            if let Some(r) = attest::key_root(state, day, round, k).map_err(e)? {
                head.recorded.insert((day, round, *k), r.day_root);
            }
        }
        head.days.push(d);
    }
    Ok(head)
}

#[cfg(test)]
mod tests;
