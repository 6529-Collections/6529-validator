//! The start floor (P61 8.6: the chain signer records are the node's rule,
//! outside consensus). A key's chain records may not be the newest copy:
//! `keys/` copied to another computer without `signer/`, or a `signer/`
//! brought back from a backup while another copy of the key signed on.
//! Before an own key signs anything after a start, or after it joins the
//! duties while the node runs (a key made on this computer since the
//! start: `crate::keyring::Reconcile`), this step decides whether its
//! records can be trusted, and writes the start floor where they can't
//! (`keys::chain_signer::ChainSigner::start_floor`): nothing at or below
//! the current slot and epoch signs again, nor a TDH attestation in the
//! current round.
//!
//! - **When.** In the first pass with a trusted clock and following the
//!   chain, after the planner and before every duty that signs
//!   (`super::duties::Duties::with_start_floor`). Until a key's step is
//!   done, its signer is a stand-in that refuses everything
//!   (`super::duties::Signer::hold_all`), so no duty signs with it before.
//!   A key that joins while the node runs is held the same way from the
//!   pass it joins (`super::duties::Signer::add_held`), and its step is
//!   made in that pass, or the first after it with the gate open.
//! - **At what.** One time, `t` = now plus the margin the node gives (2 x
//!   the clock's largest offset: each machine may be that far off): the
//!   slot, the later of fork choice's and `t`'s; its epoch; and the round,
//!   `t`'s UTC day. The chain floor refuses sources below the epoch before
//!   ([`source_part`]), as a resume's does; but on a chain that has
//!   justified nothing past genesis, where every vote's source is 0, its
//!   source part is 0, so a key that starts late on a new chain can still
//!   vote it to justification. That is read only once the node is caught
//!   up, following the chain with a trusted peer's status heard, and only
//!   within the chain's first [`LAUNCH_DAYS`] UTC days, the floor's round
//!   below T0's day plus that ([`in_launch_window`]). Until then, or past
//!   the window, a key whose chain record needs the floor stays held: it
//!   waits for a peer, or for a justified checkpoint ([`Wait`]). What the
//!   window bounds: an eclipsed node whose every peer claims genesis on a
//!   chain that has justified could take source 0, and a later vote could
//!   then surround one the other copy made with a later source.
//! - **Which records** ([`decide`]). A missing chain record is floored, and
//!   so is the attest record with it, unless that one is present and no
//!   older than the chain shows; a missing attest record beside a chain
//!   record that doesn't read is floored too. A chain record older than the chain shows
//!   is floored the same way: the head's state counts a vote of the key
//!   for a target above the record's (its Participation records, within
//!   their kept window), or the head's chain holds a block of the key at a
//!   slot above the record's. An attest record is floored when the head
//!   records an attestation of the key, in the current round, that the
//!   record neither holds nor has closed. A record left alone signs as
//!   before.
//! - **A read of the chain that fails** is tried [`READS`] times, every
//!   [`READ_AGAIN_MS`], while the key stays held. Then a key with records
//!   signs with them as they are, and [`FloorView::unchecked`] names it
//!   for the node's CHAIN_RECORD_UNCHECKED ([`Unchecked`]: its chain
//!   record as saved, or, with that missing and floored or unreadable, its
//!   attest record alone); a missing record is floored all the same, which
//!   needs no read. A floor that fails to write keeps the key held, and is
//!   tried again every [`WRITE_AGAIN_MS`]; its attest record is written
//!   first, so one cut short leaves the chain record to floor again.
//! - **What it can't see**: what another copy signed that no block on the
//!   head's chain holds, the last seconds before it stopped among it. The
//!   margin narrows that.
//!
//! What it costs a floored key: the rest of the current epoch's votes and
//! slots (the next epoch's too when the margin crosses into it), and the
//! current round's attestations. It votes again from the next epoch with a
//! source at or above the epoch before the floor's, so while the chain
//! isn't justifying it waits for justification as a resumed key does.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use ::keys::chain_signer::{AttestRecord, ChainFloor, ChainRecord, TdhAttestation};
use chain_block::codec::Block;
use chain_exec::attest::{self, AgreeRules};
use chain_exec::consensus::ffg::Finality;
use chain_exec::consensus::slot::Committed;
use chain_exec::consensus::RosterLists;
use chain_exec::error::ExecError;
use chain_exec::typed::{self, Meta, Participation};
use chain_state::state::StateView;
use chain_tx::hash::B32;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::Schedule;

use super::chain::Chain;
use super::duties::{Duty, Records, Shared};
use super::inbox::Peer;
use super::ports::{Cx, Follow};
use crate::engine::lists::Rosters;
use crate::engine::Engine;
use crate::release_schedule::date_of;
use crate::store::Store;

/// How many times a key's read of the chain is made before it signs with
/// its saved records.
pub const READS: u32 = 3;

/// The wait between two reads of the chain for one key: three reads over
/// about 30 s.
pub const READ_AGAIN_MS: u64 = 15_000;

/// The wait before a floor that failed to write is tried again.
pub const WRITE_AGAIN_MS: u64 = 10_000;

/// What the head's chain shows a key signed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    /// The highest target epoch of a vote of the key that the head's state
    /// counts ([`vote_on`]).
    pub vote_target: Option<u64>,
    /// The highest slot of a block of the key on the head's chain, the
    /// finalized block included.
    pub proposal_slot: Option<u64>,
    /// The key's attestations the head records in the rounds read
    /// ([`attests_on`]).
    pub attests: Vec<TdhAttestation>,
}

/// Why a chain record is floored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainWhy {
    /// No record file.
    Missing,
    /// Older than the chain shows: the record's last vote target and block
    /// slot, and the chain's.
    Older { record: (Option<u64>, Option<u64>), chain: (Option<u64>, Option<u64>) },
}

/// Why an attest record is floored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestWhy {
    /// No file, with the chain record floored too, or not readable.
    Missing,
    /// The head records the key's attestation of `day` in `round`, which
    /// the record neither holds nor has closed.
    Older { day: u32, round: u32 },
}

/// What [`decide`] floors: each part, and why; `None` for a part left as
/// it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Decided {
    pub chain: Option<ChainWhy>,
    pub attest: Option<AttestWhy>,
}

/// Whether deciding on `r` needs the chain's evidence: not when the chain
/// record is missing or doesn't read and the attest record is missing or
/// doesn't read (each part floored if it can be, as [`decide`] has it).
pub fn needs_evidence(r: &Records) -> bool {
    !matches!((&r.chain, &r.attest), (Ok(None) | Err(_), Ok(None) | Err(_)))
}

/// The start floor's rule on a key's records `r`, with the chain's
/// evidence `ev` when it was read (module doc).
pub fn decide(r: &Records, ev: Option<&Evidence>) -> Decided {
    let chain = match &r.chain {
        Ok(None) => Some(ChainWhy::Missing),
        Ok(Some(rec)) => ev.and_then(|e| chain_older(rec, e)),
        Err(_) => None,
    };
    let attest = match &r.attest {
        Err(_) => None,
        Ok(a) => match ev.and_then(|e| attest_older(a.as_ref(), e)) {
            Some((day, round)) => Some(AttestWhy::Older { day, round }),
            // No attest file beside a chain record floored, or one that
            // doesn't read: nothing tells what the key attested.
            None if a.is_none() && (chain.is_some() || r.chain.is_err()) => Some(AttestWhy::Missing),
            None => None,
        },
    };
    Decided { chain, attest }
}

/// `Older` when the chain shows a vote of the key above the record's last
/// target, or a block of it above the record's last slot; a part the
/// record lacks is older than any the chain shows.
fn chain_older(rec: &ChainRecord, e: &Evidence) -> Option<ChainWhy> {
    let above = |held: Option<u64>, chain: Option<u64>| chain.is_some_and(|c| held.is_none_or(|h| c > h));
    let record = (rec.vote.map(|v| v.target), rec.proposal.map(|p| p.slot));
    let chain = (e.vote_target, e.proposal_slot);
    (above(record.0, chain.0) || above(record.1, chain.1)).then_some(ChainWhy::Older { record, chain })
}

/// The first attestation the chain shows that the record `a` neither holds
/// nor has closed, its day and round. The record holds it when it has the
/// same one for the day and round, or, for an ABSTAIN the chain shows, a
/// root there: a root replaces the key's own ABSTAIN in its record (rule
/// version 5), so after a restart the chain can still show the ABSTAIN
/// while the record has the root, which refuses any other.
fn attest_older(a: Option<&AttestRecord>, e: &Evidence) -> Option<(u32, u32)> {
    e.attests
        .iter()
        .find(|t| {
            let closed = a.and_then(|a| a.floor).is_some_and(|f| t.round <= f);
            let held = match a.and_then(|a| a.get(t.day, t.round)) {
                Some(x) => x == *t || (t.is_abstain() && !x.is_abstain()),
                None => false,
            };
            !closed && !held
        })
        .map(|t| (t.day, t.round))
}

/// The index of `key` in day `day`'s roster list, ascending by keyId.
fn index_of(lists: &dyn RosterLists, day: u32, key: &B32) -> Result<Option<u32>, ExecError> {
    let (mut lo, mut hi) = (0u32, lists.len(day)?);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match lists.entry(day, mid)?.key_id.cmp(key) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => return Ok(Some(mid)),
        }
    }
    Ok(None)
}

fn exec(e: ExecError) -> String {
    format!("{e:?}")
}

/// The highest target epoch of a vote of `key` that `view` counts: its
/// Participation records from Finality's oldest kept epoch to
/// `head_epoch`, bit j naming entry j of the roster of the epoch's day as
/// `lists` hold it (P61 8.3). `None` when it counts none.
pub fn vote_on(
    view: &dyn StateView,
    lists: &dyn RosterLists,
    sched: &Schedule,
    key: &B32,
    head_epoch: u64,
) -> Result<Option<u64>, String> {
    let fin: Finality = typed::get(view, &chain_state::keys::finality()).map_err(exec)?;
    let mut index: BTreeMap<u32, Option<u32>> = BTreeMap::new();
    for v in (fin.oldest_epoch..=head_epoch).rev() {
        let bits = typed::get::<Participation, _>(view, &chain_state::keys::participation(v)).map_err(exec)?.bits;
        if bits.iter().all(|b| *b == 0) {
            continue;
        }
        let day = sched
            .epoch_first_slot(v)
            .and_then(|s| sched.cycle_day(s))
            .and_then(|d| u32::try_from(d).ok())
            .ok_or_else(|| format!("epoch {v} is past the schedule"))?;
        let j = match index.get(&day) {
            Some(j) => *j,
            None => {
                let j = index_of(lists, day, key).map_err(exec)?;
                index.insert(day, j);
                j
            }
        };
        if j.is_some_and(|j| chain_tx::consensus::participates(&bits, j)) {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

/// `key`'s attestations `view` records (rule version 5's TdhKeyRoot) for
/// the days of `window` in the rounds `from..=to`.
pub fn attests_on(
    view: &dyn StateView,
    key: &B32,
    window: Option<(u32, u32)>,
    (from, to): (u32, u32),
) -> Result<Vec<TdhAttestation>, String> {
    let Some((lo, hi)) = window else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    for round in from..=to {
        for day in lo..=hi {
            if let Some(r) = attest::key_root(view, day, round, key).map_err(exec)? {
                out.push(TdhAttestation { day, round, agree_root: r.agree_root, source_class: r.source_class });
            }
        }
    }
    Ok(out)
}

/// The head window's days a key may attest (rule version 5,
/// `attest::window_of`) under the rules in force at `slot`; `None` before
/// rule version 5, or with no day to name.
fn window_at(view: &dyn StateView, sched: &Schedule, slot: u64) -> Result<Option<(u32, u32)>, String> {
    let Some(rules) = sched.rules_at(slot) else { return Ok(None) };
    let ar = AgreeRules::of(rules);
    if !ar.attests {
        return Ok(None);
    }
    let current = typed::get::<Meta, _>(view, &chain_state::keys::meta()).map_err(exec)?.tdh_cycle_current;
    let activation = sched.entries().first().map_or(0, |e| u32::try_from(e.activation_time_ms / DAY_MS).unwrap_or(0));
    Ok(attest::window_of(current, activation, ar.pending_days))
}

/// What the chain shows `key` signed, read on the head's chain, for the
/// TDH attestations in the rounds `rounds`.
pub trait Witness<C>: Send {
    fn read(&self, cx: &Cx<'_, C>, key: &B32, rounds: (u32, u32)) -> Result<Evidence, String>;
}

/// The engine's evidence: its head's state and roster lists, its tree,
/// and the finalized block's bytes in its store.
pub struct EngineWitness;

impl<S: Store + Send> Witness<Engine<S, Peer>> for EngineWitness {
    fn read(&self, cx: &Cx<'_, Engine<S, Peer>>, key: &B32, rounds: (u32, u32)) -> Result<Evidence, String> {
        let engine = cx.chain;
        let (tree, sched) = (engine.tree(), engine.sched());
        let head = tree.head();
        let head_slot = tree.slot_of(&head).ok_or("the tree doesn't hold its head")?;
        let head_epoch = sched.epoch(head_slot).ok_or("the head's slot is past the schedule")?;
        let view: &dyn StateView = tree.head_state();
        let store = Rosters(engine.store());
        let lists = Committed::new(tree.head_state(), &store);
        let vote_target = vote_on(view, &lists, sched, key, head_epoch)?;
        let mut proposal_slot = None;
        for root in tree.branch(&head).map_err(|e| e.to_string())? {
            if let Some(h) = tree.get(&root).filter(|h| h.header.proposer_key_id == *key) {
                proposal_slot = proposal_slot.max(Some(h.record.slot));
            }
        }
        if proposal_slot.is_none() {
            // The finalized block, from its bytes: the tree holds no header
            // of it. The anchor's may have none.
            let base = tree.base();
            if let Some(bytes) = engine.store().block_bytes(&base.root).map_err(|e| e.to_string())? {
                let b = Block::decode(&bytes).map_err(|e| format!("the finalized block's bytes: {e:?}"))?;
                if b.header.proposer_key_id == *key {
                    proposal_slot = Some(base.slot);
                }
            }
        }
        let window = window_at(view, sched, cx.now.slot)?;
        let attests = attests_on(view, key, window, rounds)?;
        Ok(Evidence { vote_target, proposal_slot, attests })
    }
}

/// The slot, epoch and round a start floor is written at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct At {
    pub slot: u64,
    pub epoch: u64,
    pub round: u32,
}

impl At {
    /// At `now_ms` plus `margin_ms`: the slot the later of fork choice's,
    /// `now_slot`, and that time's; its epoch; that time's UTC day.
    pub fn of(sched: &Schedule, now_slot: u64, now_ms: u64, margin_ms: u64) -> Option<At> {
        let t = now_ms.saturating_add(margin_ms);
        let slot = now_slot.max(sched.slot_at_ms(t)?);
        Some(At { slot, epoch: sched.epoch(slot)?, round: attest::round_of(t) })
    }
}

/// The UTC days from T0's, entry 0's activation, in which the source-0
/// cap applies ([`in_launch_window`]): the chain's first two.
pub const LAUNCH_DAYS: u32 = 2;

/// Whether a floor at `at` is within a new chain's launch window: its
/// round, the UTC day of the clock plus the margin, is below T0's UTC day
/// plus [`LAUNCH_DAYS`]. False with no entry 0.
pub fn in_launch_window(sched: &Schedule, at: &At) -> bool {
    let Some(t0) = sched.entries().first().map(|e| e.activation_time_ms) else { return false };
    let t0_day = u32::try_from(t0 / DAY_MS).unwrap_or(u32::MAX);
    at.round < t0_day.saturating_add(LAUNCH_DAYS)
}

/// Why a key whose chain record needs the floor waits ([`source_part`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// For a trusted peer's status: within the launch window, on a chain
    /// with nothing justified, this node isn't caught up yet.
    Peer,
    /// For a justified checkpoint: past the launch window, nothing
    /// justified.
    Justified,
}

/// The chain floor's source part: `full`, the epoch before the floor's, as
/// a resume's floor has it, unless that is above 0 while fork choice knows
/// no justified checkpoint past genesis, realized (`justified`) or not
/// (`unrealized`). Then, within the launch window (`in_launch`,
/// [`in_launch_window`]) and caught up (`caught_up`), 0: every vote on such
/// a chain has source 0, so a later vote with source 0 surrounds none, and
/// the target part still refuses a second vote at any target up to the
/// floor's. Otherwise the key waits, and why.
///
/// Caught up is following ([`Follow::Following`]) with a trusted peer's
/// status heard ([`Cx::peer_heard`]): sync's follow machine follows only
/// once no trusted peer claims a head more than sync's `follow_slots`
/// ahead (`sm::follow`, `decide`), and without a peer heard it follows
/// alone after a minute, which tells nothing of the network. A node just
/// started may hold only genesis because it is behind, and a source-0 vote
/// then could surround one another copy made on the real chain. The head's
/// distance from the clock is not read: on a chain where every key started
/// late no block is made until one signs, and every head stays at genesis.
/// What is left: an eclipsed node whose every peer claims genesis on a
/// chain that has justified could still take source 0, which is why the
/// cap holds in the launch window alone.
pub fn source_part(full: u64, justified: u64, unrealized: u64, caught_up: bool, in_launch: bool) -> Result<u64, Wait> {
    if full == 0 || justified > 0 || unrealized > 0 {
        return Ok(full);
    }
    match (in_launch, caught_up) {
        (false, _) => Err(Wait::Justified),
        (true, false) => Err(Wait::Peer),
        (true, true) => Ok(0),
    }
}

/// [`source_part`] at `at` from fork choice, sync's word and the clock's
/// schedule.
pub fn source_at<C>(cx: &Cx<'_, C>, at: &At) -> Result<u64, Wait> {
    let fc = cx.choice.fc();
    source_part(
        at.epoch.saturating_sub(1),
        fc.justified().epoch,
        fc.unrealized_justified().epoch,
        *cx.following() == Follow::Following && cx.peer_heard(),
        in_launch_window(cx.choice.clock().schedule(), at),
    )
}

/// One key's start floor as it was written, for the node and the tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Floor {
    pub key: B32,
    pub at: At,
    /// The chain floor's source part ([`source_at`]); `at.epoch - 1` but on
    /// a chain that has justified nothing.
    pub source: u64,
    pub decided: Decided,
}

/// What the step did, for the node's alerts and the tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FloorView {
    /// Own keys still held, signing nothing.
    pub held: Vec<B32>,
    /// Keys whose start floor was written.
    pub floored: Vec<Floor>,
    /// Keys with records the chain couldn't be read against after
    /// [`READS`] tries, each signing with what it has ([`Unchecked`]).
    pub unchecked: Vec<Unchecked>,
    /// Keys held while their chain record waits for its floor's source
    /// part ([`source_at`]): the node's CHAIN_KEY_WAITING, until each signs.
    pub waiting: Vec<B32>,
    /// What they wait for.
    pub waiting_for: Option<Wait>,
    /// Reads of the chain that failed, every key's.
    pub failed_reads: u32,
    /// Held keys whose start floor's last write failed, each with why.
    pub unwritten: Vec<(B32, String)>,
    /// Own keys that have signed nothing for [`crate::keyring::KEY_IDLE_MS`]
    /// while the node followed the chain on a trusted clock, each with why
    /// (`crate::keyring::Reconcile`, which writes it): the node's
    /// CHAIN_KEY_IDLE.
    pub idle: Vec<Idle>,
}

/// An own key that isn't signing ([`FloorView::idle`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Idle {
    pub key: B32,
    pub why: IdleWhy,
}

/// Why an own key isn't signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdleWhy {
    /// Its start floor's last write failed, with the error.
    Unwritten(String),
    /// Its signer didn't open, with the error: the key ring's.
    Unopened(String),
    /// Still held, for no reason the step names: its reads of the chain
    /// retried, or the clock's schedule giving no time for its floor.
    Held,
}

/// A key whose records the chain couldn't be read against at start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unchecked {
    pub key: B32,
    /// The last read's error.
    pub why: String,
    /// Only its attest record was left unchecked: its chain record was
    /// missing, and floored, or doesn't read, and signs nothing. Else its
    /// chain record signs as it was saved.
    pub attest_only: bool,
}

/// The wait before a key that waits for its floor's source part reads the
/// chain again.
pub const WAIT_AGAIN_MS: u64 = 5_000;

/// The step (module doc), with the margin the node gives.
pub struct StartFloor<C> {
    witness: Box<dyn Witness<C>>,
    margin_ms: u64,
    view: Arc<Mutex<FloorView>>,
    /// Each key's failed reads since its last read that worked.
    reads: BTreeMap<B32, u32>,
    /// When a key is tried again, after a failed read or write.
    again_ms: BTreeMap<B32, u64>,
    /// Write failures said, once each.
    said: BTreeSet<(B32, String)>,
    /// Keys held while their chain floor's source part waits, and for what.
    waiting: BTreeSet<B32>,
    waiting_for: Option<Wait>,
    /// When a waiting key reads again while its source part still waits.
    wait_until: BTreeMap<B32, u64>,
    /// What each key's reads of the chain found so far ([`joined`]): a key
    /// read once floors at least that, whatever a later read gives.
    decided: BTreeMap<B32, Decided>,
    /// Held keys whose floor's last write failed, with why.
    unwritten: BTreeMap<B32, String>,
}

/// `a` with what `b` floors added: a part either floors stays floored, `b`'s
/// reason kept where it has one. The chain's evidence only grows, so what
/// one read found holds for the key across a later pass, a failed read's
/// or a failed write's.
pub fn joined(a: Decided, b: Decided) -> Decided {
    Decided { chain: b.chain.or(a.chain), attest: b.attest.or(a.attest) }
}

impl<C> StartFloor<C> {
    /// `view` is shared with the node, which reads it for its alerts.
    pub fn new(witness: Box<dyn Witness<C>>, margin_ms: u64, view: Arc<Mutex<FloorView>>) -> StartFloor<C> {
        StartFloor {
            witness,
            margin_ms,
            view,
            reads: BTreeMap::new(),
            again_ms: BTreeMap::new(),
            said: BTreeSet::new(),
            waiting: BTreeSet::new(),
            waiting_for: None,
            wait_until: BTreeMap::new(),
            decided: BTreeMap::new(),
            unwritten: BTreeMap::new(),
        }
    }

    fn with_view(&self, f: impl FnOnce(&mut FloorView)) {
        f(&mut self.view.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    }

    /// How many per-key entries the step keeps.
    fn kept(&self) -> usize {
        self.reads.len()
            + self.again_ms.len()
            + self.decided.len()
            + self.wait_until.len()
            + self.waiting.len()
            + self.unwritten.len()
            + self.said.len()
    }

    /// What the step keeps of each key no longer among the own keys (one
    /// gone from the ring, `crate::keyring::Reconcile`) let go: its reads
    /// and back-offs, what its reads found, its wait and its failed write,
    /// and the lines said of it. A key added again starts afresh, as at a
    /// start. Whether anything went.
    fn forget_gone(&mut self, shared: &Shared) -> bool {
        let before = self.kept();
        if before == 0 {
            return false;
        }
        let here = |k: &B32| shared.signer.own(k).is_some();
        self.reads.retain(|k, _| here(k));
        self.again_ms.retain(|k, _| here(k));
        self.decided.retain(|k, _| here(k));
        self.wait_until.retain(|k, _| here(k));
        self.waiting.retain(|k| here(k));
        self.unwritten.retain(|k, _| here(k));
        self.said.retain(|(k, _)| here(k));
        self.kept() != before
    }
}

fn hex4(k: &B32) -> String {
    ::keys::hex::encode0x(&k[..4])
}

/// What a floored key signs nothing of, in words.
fn skipped(at: &At, d: &Decided) -> String {
    let mut parts = Vec::new();
    if d.chain.is_some() {
        parts.push(format!("no block at or before slot {} and no vote for epoch {} or before", at.slot, at.epoch));
    }
    if d.attest.is_some() {
        parts.push(format!("no TDH attestation before {} (UTC)", date_of(at.round.saturating_add(1))));
    }
    parts.join(", and ")
}

/// The WARN line for a key's start floor; `None` when nothing was floored.
pub fn floor_line(key: &B32, at: &At, d: &Decided) -> Option<String> {
    let k = hex4(key);
    let skips = skipped(at, d);
    Some(match (d.chain, d.attest) {
        (None, None) => return None,
        (Some(ChainWhy::Missing), _) => format!(
            "chain key {k}: no signing record for this chain in this folder, so it signs {skips}. This is \
             expected for a new key. If this key was copied from another computer, stop that one."
        ),
        (Some(ChainWhy::Older { record, chain }), _) => {
            let mut what = Vec::new();
            if let Some(c) = chain.0.filter(|c| record.0.is_none_or(|r| c > &r)) {
                what.push(match record.0 {
                    Some(r) => format!("the record's last vote is for epoch {r}, the chain counts one for epoch {c}"),
                    None => format!("the record has no vote, the chain counts one for epoch {c}"),
                });
            }
            if let Some(c) = chain.1.filter(|c| record.1.is_none_or(|r| c > &r)) {
                what.push(match record.1 {
                    Some(r) => format!("the record's last block is at slot {r}, the chain holds one at slot {c}"),
                    None => format!("the record has no block, the chain holds one at slot {c}"),
                });
            }
            format!(
                "chain key {k}: its signing record is older than the chain shows ({}), so it signs {skips}. If \
                 another computer runs this key, or ran it since this record was saved, stop that one.",
                what.join("; ")
            )
        }
        (None, Some(AttestWhy::Older { day, round })) => format!(
            "chain key {k}: its TDH attestation record is older than the chain shows (the chain holds its \
             attestation of TDH day {day} in round {round}, which the record lacks), so it signs {skips}. If \
             another computer runs this key, stop that one."
        ),
        (None, Some(AttestWhy::Missing)) => format!("chain key {k}: it signs {skips}."),
    })
}

impl<C: Chain> Duty<C> for StartFloor<C> {
    /// Never due on its own: it runs in each pass, after the planner.
    fn due(&self, _: u64) -> bool {
        false
    }

    fn run(&mut self, cx: &mut Cx<'_, C>, shared: &mut Shared) {
        let forgot = self.forget_gone(shared);
        let held: Vec<B32> = shared.signer.held().copied().collect();
        if held.is_empty() {
            // A key that left the duties while it waited, or while its
            // floor failed to write (crate::keyring::Reconcile), does so no
            // more.
            if forgot || !self.waiting.is_empty() || !self.unwritten.is_empty() {
                (self.waiting, self.waiting_for) = (BTreeSet::new(), None);
                self.wait_until.clear();
                self.unwritten.clear();
                self.with_view(|v| {
                    (v.held, v.waiting, v.waiting_for, v.unwritten) = (Vec::new(), Vec::new(), None, Vec::new())
                });
            }
            return;
        }
        // The gate every duty that signs keeps: a trusted clock, and
        // following the chain. Until then every key stays held, and none
        // waits on its source part: that is read again once following.
        if !cx.now.may_sign || *cx.following() != Follow::Following {
            self.waiting.clear();
            self.wait_until.clear();
            self.waiting_for = None;
            self.with_view(|v| (v.held, v.waiting, v.waiting_for) = (held, Vec::new(), None));
            return;
        }
        let now = cx.now.ms;
        let Some(at) = At::of(cx.choice.clock().schedule(), cx.now.slot, now, self.margin_ms) else {
            self.with_view(|v| v.held = held);
            return;
        };
        let rounds = (attest::round_of(now), at.round);
        let source = source_at(cx, &at);
        for key in held {
            // A key that waits on its source part reads again on its own
            // back-off; once the source part comes it waits no more, and the
            // back-offs of a failed read or write hold as before.
            if self.waiting.contains(&key) {
                if source.is_ok() {
                    self.waiting.remove(&key);
                    self.wait_until.remove(&key);
                } else if self.wait_until.get(&key).is_some_and(|t| now < *t) {
                    continue;
                }
            }
            if self.again_ms.get(&key).is_some_and(|t| now < *t) {
                continue;
            }
            let Some(signer) = shared.signer.own(&key) else {
                shared.signer.release(&key);
                continue;
            };
            let records = signer.records();
            let read_once = self.decided.contains_key(&key);
            let mut unchecked = None;
            let ev = if needs_evidence(&records) {
                match self.witness.read(cx, &key, rounds) {
                    Ok(e) => {
                        self.reads.remove(&key);
                        Some(e)
                    }
                    Err(why) => {
                        self.with_view(|v| v.failed_reads += 1);
                        let n = self.reads.entry(key).or_insert(0);
                        *n += 1;
                        if *n < READS {
                            tracing::warn!(
                                "chain key {}: reading what the chain shows it signed failed ({why}); it signs \
                                 nothing until the read is made, tried again in {} s",
                                hex4(&key),
                                READ_AGAIN_MS / 1_000
                            );
                            self.again_ms.insert(key, now.saturating_add(READ_AGAIN_MS));
                            continue;
                        }
                        // A key read once keeps what that read found;
                        // only one never read signs with its records as
                        // they are.
                        if !read_once {
                            unchecked = Some(why);
                        }
                        None
                    }
                }
            } else {
                None
            };
            let d = joined(self.decided.get(&key).copied().unwrap_or_default(), decide(&records, ev.as_ref()));
            if ev.is_some() || !needs_evidence(&records) || read_once {
                self.decided.insert(key, d);
            }
            let chain = match (d.chain, source) {
                (None, _) => None,
                (Some(_), Ok(source)) => Some(ChainFloor { slot: at.slot, epoch: at.epoch, source }),
                (Some(_), Err(wait)) => {
                    self.waiting.insert(key);
                    self.waiting_for = Some(wait);
                    let until = match wait {
                        Wait::Peer => "it hears from a peer that it has caught up with the chain",
                        Wait::Justified => "the chain justifies a checkpoint",
                    };
                    if self.said.insert((key, until.to_string())) {
                        tracing::warn!(
                            "chain key {}: this computer sees nothing justified on the 6529 chain yet, so the key \
                             signs nothing until {until}",
                            hex4(&key)
                        );
                    }
                    // Read again on a back-off of its own, not every pass.
                    self.wait_until.insert(key, now.saturating_add(WAIT_AGAIN_MS));
                    continue;
                }
            };
            let round = d.attest.map(|_| at.round);
            if chain.is_some() || round.is_some() {
                if let Err(e) = signer.start_floor(chain, round) {
                    self.unwritten.insert(key, e.0.clone());
                    if self.said.insert((key, e.0.clone())) {
                        tracing::warn!(
                            "chain key {}: its start floor wasn't written ({}); it signs nothing until it is, \
                             tried again every {} s",
                            hex4(&key),
                            e.0,
                            WRITE_AGAIN_MS / 1_000
                        );
                    }
                    self.again_ms.insert(key, now.saturating_add(WRITE_AGAIN_MS));
                    continue;
                }
            }
            if let Some(line) = floor_line(&key, &at, &d) {
                tracing::warn!("{line}");
            }
            // Only the attest record unchecked when the chain record was
            // missing, and floored, or doesn't read.
            let attest_only = !matches!(records.chain, Ok(Some(_)));
            if let Some(why) = &unchecked {
                let what = if attest_only {
                    "its attestation record against the chain at start, so it attests with the saved one"
                } else {
                    "its signing record against the chain at start, so it signs with the saved record"
                };
                tracing::warn!("chain key {}: couldn't check {what} ({why}, {READS} tries)", hex4(&key));
            }
            // The round this start closed; or one a floor cut short closed
            // already (its attest record written first), its chain record
            // floored now: the attester's words say why either way.
            let closed = round.or_else(|| {
                let floor = records.attest.as_ref().ok().and_then(|a| a.as_ref()).and_then(|a| a.floor)?;
                (d.chain.is_some() && floor >= at.round).then_some(floor)
            });
            if let Some(r) = closed {
                shared.start_closed.insert(key, r);
            }
            shared.signer.release(&key);
            self.unwritten.remove(&key);
            self.again_ms.remove(&key);
            self.reads.remove(&key);
            self.decided.remove(&key);
            self.with_view(|v| {
                if d.chain.is_some() || d.attest.is_some() {
                    v.floored.push(Floor { key, at, source: chain.map_or(0, |c| c.source), decided: d });
                }
                if let Some(why) = unchecked {
                    v.unchecked.push(Unchecked { key, why, attest_only });
                }
            });
        }
        let still: Vec<B32> = shared.signer.held().copied().collect();
        self.waiting.retain(|k| still.contains(k));
        self.unwritten.retain(|k, _| still.contains(k));
        if self.waiting.is_empty() {
            self.waiting_for = None;
        }
        let (waiting, waiting_for) = (self.waiting.iter().copied().collect(), self.waiting_for);
        let unwritten = self.unwritten.iter().map(|(k, e)| (*k, e.clone())).collect();
        self.with_view(|v| (v.held, v.waiting, v.waiting_for, v.unwritten) = (still, waiting, waiting_for, unwritten));
    }
}

#[cfg(test)]
mod tests;
