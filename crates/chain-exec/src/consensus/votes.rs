//! VOTES (CHAIN-SPEC 8.3): the checks of a block's vote
//! items, then first inclusion, which sets each new signer's Participation
//! bit, gives its vote a weight `w` and counts it for FFG (8.4); and the
//! checks of one committee's piece on the network (`check_piece`), for a
//! node's vote pool, on the node's head (`check_piece`) or on the
//! checkpoint state of the piece's target (`check_piece_at_target`, 8.8).
//!
//! An item's checks, in order; a failure makes the block invalid:
//! 1. `vote.slot` is not 0, the anchor's (0x0414 VOTE_SLOT_ZERO); then it
//!    is before the block's slot S, and `epoch(vote.slot) +
//!    voteInclusionEpochs > E`, E the block's epoch (0x2C05 VOTE_WINDOW);
//! 2. the day of `vote.slot` is before `issuanceStartDay`, or has no
//!    settle under way or finished (0x0413 VOTE_DAY_CLOSED; 3.6);
//! 3. `target.epoch` is the slot's epoch, and `source.epoch` is below it
//!    or both are 0 (0x2C06 VOTE_CHECKPOINTS);
//! 4. `rosterRoot` is the Roster record's of the slot's day (0x2C07
//!    VOTE_ROSTER);
//! 5. `committees` is not 0 and sets no bit at or above the slot's k
//!    (0x2C08 VOTE_COUNTS, field 2); `counts` has one entry per member of
//!    the covered committees, and each covered committee has a count above
//!    0 (field 3);
//! 6. no earlier item of the block has the same `voteDigest` (0x2C09
//!    VOTE_REPEATED);
//! 7. `signature` decodes and verifies over `voteDigest` under the counted
//!    key sum, `sum of count x pubkey` over the members with a positive
//!    count (0x2C0A VOTE_SIGNATURE, field 4).
//!
//! Checks 1, 2, 3 and 4 name field 1, the vote. A piece meets 3, 4, 5 and
//! 7 for its one committee and slot 0's refusal, and is not counted past
//! the one-epoch lookahead or before the mixes the view keeps
//! (`lookahead`); the window and the day are the block's, so the node
//! checks a piece's slot against its own clock.

use std::collections::BTreeSet;

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{self as cc, ChainVote, CommitteeAggregate, VoteItem};
use chain_tx::hash::B32;

use super::ffg::{self, Finality};
use super::{committees, Counted, Cx8, Refused, RosterEntry};
use crate::awards;
use crate::error::ExecError;
use crate::typed::{self, Checkpoint, Participation, RandaoState, Roster, ValidatorAuth};

/// A vote a block first includes (8.3): its slot, its key, the key's
/// roster account, and `w`: the key's roster weight when the vote's target
/// is this chain's checkpoint of its epoch and its source the justified
/// checkpoint 8.4 counts it against (`currJustified` for a vote of the
/// block's epoch, `prevJustified` for one of the epoch before), else 0.
/// 7.3 credits it at the block's end under the account that names the key
/// then, its weight joining the KeyDay of the key's first account that day
/// (`awards::block_end`, `awards::earn`).
///
/// `index` and `weight` are for the node's awards archive (API only; no
/// rule reads them): the signer's place on its day's roster list, its
/// roster index, and its roster weight. So `w` is `weight` or 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct First {
    pub slot: u64,
    pub key_id: B32,
    pub account: B32,
    pub w: u64,
    pub index: u32,
    pub weight: u64,
}

pub use super::ffg::Target;

/// A first-included vote counted for FFG: its target, its key and the
/// weight it added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FfgCount {
    pub target: Target,
    pub key_id: B32,
    pub weight: u64,
}

/// One VOTES item of a block, as fork choice reads it (the node's
/// `NewBlock.votes`): its vote, with its head root, source and target, and
/// its signers with a positive count by keyId, in the order of its counts:
/// the keys of the counted key sum its signature verified under (check 7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RanItem {
    pub vote: ChainVote,
    pub keys: Vec<B32>,
}

/// What a block's VOTES did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VotesRan {
    /// Every item, in block order, whether or not it first included a
    /// signer.
    pub items: Vec<RanItem>,
    /// The first-included votes, in block order and within an item in the
    /// order of its counts: 7.3's list.
    pub first: Vec<First>,
    /// Those counted for FFG, in the same order.
    pub ffg: Vec<FfgCount>,
    /// For each first-included vote with `w` above 0, its roster account
    /// and the vote's slot time, in order: what raised the account's
    /// `ValidatorAuth.lastVoteMs` when later (8.1's lease and X).
    pub active: Vec<(B32, u64)>,
}

/// A vote's signers: each member of its covered committees, its roster
/// index and count, in the order of the counts.
pub type Signers = Vec<(u32, u16)>;

fn gap() -> ExecError {
    ExecError::Invariant("a slot past the rule schedule")
}

/// The epoch and cycle day of `slot`.
fn place(cx: &Cx8<'_>, slot: u64) -> Result<(u64, u32), ExecError> {
    let day = u32::try_from(cx.sched.cycle_day(slot).ok_or_else(gap)?).map_err(|_| gap())?;
    Ok((cx.sched.epoch(slot).ok_or_else(gap)?, day))
}

fn slot_zero(v: &ChainVote) -> Option<Reject> {
    (v.slot == 0).then_some(Reject::field(codes::VOTE_SLOT_ZERO, 1, 0))
}

/// The one-epoch lookahead (8.2, 8.7): whether a vote checked against
/// a view rather than inside a block can count, its epoch at most the
/// view's own block's epoch plus one. After that block's end (4.5) this
/// reads `RandaoState.lastEpoch + 1`, which is what a view holds. Past it,
/// `seedMix(e)` reads `RandaoMix[lastEpoch]`, which each later block of
/// that epoch rewrites, or the running mix: the view's committees for the
/// vote are not yet the chain's, and the vote cannot count (8.7, vector
/// `stopFollowing`, `pastTheSeed`). Such a vote is a network message, not
/// a block item, so it is not counted and gets no code. Every caller that
/// weighs a vote outside a block asks here first, `check_piece` among
/// them; fix8c's stop-following rule, which counts such votes, extends
/// this one function. A piece checked on its target's checkpoint state
/// (`check_piece_at_target`, 8.8) is the exception: the target fixes its
/// seed, so only the kept mixes bound it. A block's own VOTES need no such bound: check 1
/// holds each vote's slot below the block's, and the block fixes the mixes
/// its votes draw from, the running mix after a gap (8.2, vector
/// `gapLog`, block 12).
///
/// Nor can a vote of an epoch e of 2 or more whose seed, `RandaoMix[e -
/// 2]`, is older than the mixes the view keeps, `RandaoState.oldestEpoch`
/// (4.5): its draw is gone. A class-S raise can keep an old day's Roster
/// record past randaoKeepMs, so such a piece can pass check 4; it is not
/// counted either, and never reaches `seedMix`.
pub fn lookahead<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, slot: u64) -> Result<bool, ExecError> {
    Ok(seeds(view, cx, slot, Seed::Lookahead)?.is_none())
}

/// Which view a piece is checked against, so which seed bounds hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seed {
    /// A view of the node's head (8.7): the one-epoch lookahead and the
    /// mixes it keeps.
    Lookahead,
    /// The checkpoint state of the vote's target (8.8): the mixes it keeps
    /// alone, since the target fixes the vote's seed.
    AtTarget,
}

/// Why a vote of `slot` checked against `view` cannot count, by its
/// epoch's seed (`lookahead`), or `None` when it can. At the target's
/// checkpoint state (`Seed::AtTarget`) 8.7's bound on the epoch does not
/// apply; the kept mixes do.
fn seeds<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    slot: u64,
    seed: Seed,
) -> Result<Option<NotCounted>, ExecError> {
    let st = typed::get_present::<RandaoState, _>(view, &keys::randao_state(), "a view with no RandaoState")?;
    let e = cx.sched.epoch(slot).ok_or_else(gap)?;
    if seed == Seed::Lookahead && e > st.last_epoch.saturating_add(1) {
        return Ok(Some(NotCounted::PastTheSeed));
    }
    if e >= 2 && e - 2 < st.oldest_epoch {
        return Ok(Some(NotCounted::SeedNotKept));
    }
    Ok(None)
}

/// Why a piece does not count (8.3, 8.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotCounted {
    /// It fails one of 8.3's checks that a piece meets: the refusal the
    /// same vote would get in a block.
    Refused(Reject),
    /// Its epoch is past the view's one-epoch lookahead (`lookahead`);
    /// never at the target's checkpoint state (`check_piece_at_target`).
    PastTheSeed,
    /// Its epoch's seed mix is older than the mixes the view keeps
    /// (`lookahead`).
    SeedNotKept,
}

/// Check 1: slot 0, then the window of a block at `cx.slot`, with the rule
/// values in force at its slot.
fn window(cx: &Cx8<'_>, v: &ChainVote) -> Result<Option<Reject>, ExecError> {
    if let Some(r) = slot_zero(v) {
        return Ok(Some(r));
    }
    let refused = Some(Reject::field(codes::VOTE_WINDOW, 1, 0));
    if v.slot >= cx.slot {
        return Ok(refused);
    }
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
    let e = cx.sched.epoch(cx.slot).ok_or_else(gap)?;
    let ve = cx.sched.epoch(v.slot).ok_or_else(gap)?;
    if ve.saturating_add(u64::from(rules.vote_inclusion_epochs)) <= e {
        return Ok(refused);
    }
    Ok(None)
}

/// Checks 3 to 5 for the committees `covered` sets (bit c for committee c)
/// and the counts given: the signers, or the refusal.
pub(crate) fn form<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    v: &ChainVote,
    covered: u32,
    counts: &[u16],
) -> Result<Result<Signers, Reject>, ExecError> {
    let (e, day) = place(cx, v.slot)?;
    let (src, tgt) = (v.source.epoch, v.target.epoch);
    if tgt != e || !(src < tgt || (src == 0 && tgt == 0)) {
        return Ok(Err(Reject::field(codes::VOTE_CHECKPOINTS, 1, 0)));
    }
    // An absent Roster record is no root: a zero rosterRoot never matches.
    let rk = keys::roster(day);
    if !records::exists(view, &rk)? || typed::get::<Roster, _>(view, &rk)?.roster_root != v.roster_root {
        return Ok(Err(Reject::field(codes::VOTE_ROSTER, 1, 0)));
    }
    let slot = committees::of_slot(view, cx, v.slot)?;
    if covered == 0 || covered.checked_shr(slot.k).unwrap_or(0) != 0 {
        return Ok(Err(Reject::field(codes::VOTE_COUNTS, 2, 0)));
    }
    let members: Vec<&Vec<u32>> =
        slot.members.iter().enumerate().filter(|(c, _)| (covered >> c) & 1 == 1).map(|(_, m)| m).collect();
    if counts.len() != members.iter().map(|m| m.len()).sum::<usize>() {
        return Ok(Err(Reject::field(codes::VOTE_COUNTS, 3, 0)));
    }
    let mut signers = Vec::with_capacity(counts.len());
    let mut at = counts.iter();
    for m in members {
        let mut any = false;
        for (&i, &c) in m.iter().zip(at.by_ref()) {
            any |= c > 0;
            signers.push((i, c));
        }
        if !any {
            return Ok(Err(Reject::field(codes::VOTE_COUNTS, 3, 0)));
        }
    }
    Ok(Ok(signers))
}

/// The roster entries of the signers with a positive count, with their
/// roster index and count.
pub(crate) fn entries(cx: &Cx8<'_>, day: u32, signers: &Signers) -> Result<Vec<(u32, RosterEntry, u16)>, ExecError> {
    let mut out = Vec::with_capacity(signers.len());
    for &(i, c) in signers.iter().filter(|x| x.1 > 0) {
        out.push((i, cx.rosters.entry(day, i)?, c));
    }
    Ok(out)
}

/// Check 7: the signature over `digest` under the counted key sum.
pub(crate) fn signed(cx: &Cx8<'_>, digest: &B32, keys: &[(u32, RosterEntry, u16)], sig: &[u8; 96]) -> Option<Reject> {
    let counted: Vec<(&[u8; 48], u16)> = keys.iter().map(|(_, e, c)| (&e.pubkey, *c)).collect();
    match cx.bls.verify_counted(digest, &counted, sig) {
        Counted::Verifies => None,
        Counted::Fails | Counted::Undecodable => Some(Reject::field(codes::VOTE_SIGNATURE, 4, 0)),
    }
}

/// An item that passed its checks: its vote's epoch and day, and its
/// signers with a positive count, their roster entries in the order of the
/// counts.
struct Checked {
    epoch: u64,
    day: u32,
    signers: Vec<(u32, RosterEntry, u16)>,
}

/// Checks 1 to 7 of one item; `seen` holds the digests of the block's
/// items before it.
fn check_item<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    item: &VoteItem,
    seen: &mut BTreeSet<B32>,
) -> Result<Result<Checked, Reject>, ExecError> {
    let v = &item.vote;
    if let Some(r) = window(cx, v)? {
        return Ok(Err(r));
    }
    let (epoch, day) = place(cx, v.slot)?;
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
    let c = chain_econ::daily::SettleCursor::from(awards::cursor(view)?);
    if c.day_closed(day, rules.issuance_start_day) {
        return Ok(Err(Reject::field(codes::VOTE_DAY_CLOSED, 1, 0)));
    }
    let signers = match form(view, cx, v, u32::from(item.committees), &item.counts)? {
        Ok(s) => s,
        Err(r) => return Ok(Err(r)),
    };
    let digest = v.digest(&rules.network_id);
    if !seen.insert(digest) {
        return Ok(Err(Reject::new(codes::VOTE_REPEATED)));
    }
    let signers = entries(cx, day, &signers)?;
    if let Some(r) = signed(cx, &digest, &signers, &item.signature) {
        return Ok(Err(r));
    }
    Ok(Ok(Checked { epoch, day, signers }))
}

/// Checks 3 to 5 and 7 of one committee's piece (8.3), slot 0's refusal
/// and the one-epoch lookahead (`lookahead`), against the view of the
/// node's head: the committee's members with their counts, in committee
/// order, zero counts included, or why the piece does not count. The
/// piece covers committee `piece.committee`, its counts one byte a
/// member. Committees are final an epoch past the view's own, so a piece
/// for a later epoch is not counted, before any committee is read; the
/// node keeps pieces to the slots its clock allows.
pub fn check_piece<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    piece: &CommitteeAggregate,
) -> Result<Result<Vec<(u32, u8)>, NotCounted>, ExecError> {
    piece_checks(view, cx, piece, Seed::Lookahead)
}

/// A network piece as 8.8 checks it (the draft rules
/// lines 52810-52820): `check_piece`'s checks against the
/// checkpoint state of the vote's target, as Ethereum's
/// `store_target_checkpoint_state` (vector `targetState`), without 8.7's
/// bound on the epoch (lines 52456-52464, `NotCounted::PastTheSeed`). The
/// target's root is the last block before the epoch's first slot, so that
/// state's `seedMix(e)` is final for every block that can count the vote,
/// `RandaoMix[e - 2]` or, after empty epochs, the running mix the next
/// block writes into it (4.5): a vote after an empty epoch counts as one
/// after a full epoch does. A seed older than the mixes the state keeps
/// still does not count (`NotCounted::SeedNotKept`). The caller passes
/// that checkpoint state: the target block's post-state advanced through
/// slot processing to the epoch's first slot.
pub fn check_piece_at_target<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    piece: &CommitteeAggregate,
) -> Result<Result<Vec<(u32, u8)>, NotCounted>, ExecError> {
    piece_checks(view, cx, piece, Seed::AtTarget)
}

/// `check_piece` and `check_piece_at_target`, one body: they differ in the
/// seed bounds alone (`seeds`).
fn piece_checks<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    piece: &CommitteeAggregate,
    seed: Seed,
) -> Result<Result<Vec<(u32, u8)>, NotCounted>, ExecError> {
    let v = &piece.vote;
    if let Some(r) = slot_zero(v) {
        return Ok(Err(NotCounted::Refused(r)));
    }
    if let Some(why) = seeds(view, cx, v.slot, seed)? {
        return Ok(Err(why));
    }
    let covered = 1u32.checked_shl(u32::from(piece.committee)).unwrap_or(0);
    let counts: Vec<u16> = piece.counts.iter().map(|&c| u16::from(c)).collect();
    // A committee at 32 or above sets no bit: check 5's field 2.
    let signers = match form(view, cx, v, covered, &counts)? {
        Ok(s) => s,
        Err(r) => return Ok(Err(NotCounted::Refused(r))),
    };
    let (_, day) = place(cx, v.slot)?;
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
    let digest = v.digest(&rules.network_id);
    if let Some(r) = signed(cx, &digest, &entries(cx, day, &signers)?, &piece.signature) {
        return Ok(Err(NotCounted::Refused(r)));
    }
    Ok(Ok(signers.into_iter().map(|(i, c)| (i, c as u8)).collect()))
}

/// The FFG count of a first-included roster entry (8.4): its weight, or 0
/// when its account is on its first roster day (8.1), whose keys still
/// vote and earn while FFG leaves their weight out.
fn ffg_weight(entry: &RosterEntry) -> u64 {
    if entry.active {
        entry.weight
    } else {
        0
    }
}

/// A counted vote's activity (8.3, 8.1): the roster account's
/// `lastVoteMs` rises to the vote's slot time when that is later, with
/// 8.1's hook. Every roster account has its ValidatorAuth, never deleted.
/// [L] With `later_ops` the account is read through its binding. A listed
/// account's renewal clears its own lapse mark, its reads recorded in the
/// block's `renewals` (8.1, `lapse::clear_own`). Public for the vectors
/// that run a vote's activity alone (`fixEntries`).
pub fn raise_last_vote(
    s: &mut dyn StateWrite,
    account: &B32,
    t: u64,
    later_ops: bool,
    renewals: &mut super::lapse::Renewals,
) -> Result<(), ExecError> {
    // [L] The roster account read through its binding: once an address
    // account's wallet binds, its key's votes are the activity of its
    // principal, when the principal has a ValidatorAuth (8.1, 8.3).
    // `later_ops` is the rule set's `Rules::bound_validator_rules`: rule
    // versions 1 to 5 have no binding, and under native membership (rule
    // version 6) the roster account is its own (1.14).
    let mut account = *account;
    if later_ops {
        let p = super::roster::effective(&*s, &account, true)?;
        if p != account && records::exists(&*s, &keys::validator_auth(&p))? {
            account = p;
        }
    }
    let k = keys::validator_auth(&account);
    let va = typed::get_present::<ValidatorAuth, _>(&*s, &k, "a roster account with no ValidatorAuth")?;
    if t > va.last_vote_ms {
        typed::put(s, &k, &ValidatorAuth { last_vote_ms: t, ..va })?;
        // 8.1's hook: a listed account's entry; and 8.1's renewal rule
        // (draft B): while a pass runs, the renewed entry clears its own
        // lapse mark.
        if super::entries::set(s, &account, |e| e.last_vote_ms = t)? {
            super::lapse::clear_own(s, &account, super::lapse::Renewer::Vote, renewals)?;
        }
    }
    Ok(())
}

/// A block's VOTES (8.3), after its slot processing: every item's checks
/// in block order, the first failure making the block invalid with
/// nothing written (`Refused`, `item` its place from 0). Then each item in
/// block order, each signer with a positive count in the order of the
/// counts: one whose bit in Participation[epoch of the vote] is clear is
/// first included, its bit set. A first-included vote whose
/// `target.root` is `Checkpoint[epoch]` and whose source is the justified
/// checkpoint 8.4 counts it against has `w` its key's roster weight, else
/// 0 (the source rule); with `w` above 0 it raises its roster account's
/// `lastVoteMs` to the vote's slot time and counts for FFG unless its
/// entry is first-day. The
/// Participation record has `ceil(n / 8)` bytes from its first write, n
/// the entries of the roster of the epoch's day. Each item, as fork choice
/// reads it, is in `VotesRan.items`. Its renewals' reads go to the block's
/// `renewals`, which the block passes on to AUTH (8.1).
pub fn apply(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    items: &[VoteItem],
    renewals: &mut super::lapse::Renewals,
) -> Result<Result<VotesRan, Refused>, ExecError> {
    let mut seen = BTreeSet::new();
    let mut checked = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        match check_item(&*s, cx, item, &mut seen)? {
            Ok(c) => checked.push(c),
            Err(reject) => {
                let item = u16::try_from(i).map_err(|_| ExecError::Invariant("a VOTES section past 2^16 items"))?;
                return Ok(Err(Refused { item, reject }));
            }
        }
    }
    let mut ran = VotesRan::default();
    if items.is_empty() {
        return Ok(Ok(ran));
    }
    let e0 = cx.sched.epoch(cx.slot).ok_or_else(gap)?;
    // [L] only: under native membership a vote raises the address
    // account's own activity (1.14, 8.3).
    let later_ops = cx.sched.rules_at(cx.slot).ok_or_else(gap)?.bound_validator_rules();
    let before = typed::get::<Finality, _>(&*s, &keys::finality())?;
    let mut fin = before;
    let broken = |_| ExecError::Invariant("Participation bits that don't fit the epoch's roster");
    for (item, c) in items.iter().zip(&checked) {
        let v = &item.vote;
        ran.items.push(RanItem { vote: *v, keys: c.signers.iter().map(|(_, e, _)| e.key_id).collect() });
        let n = cx.rosters.len(c.day)?;
        let pk = keys::participation(c.epoch);
        let mut bits = if records::exists(&*s, &pk)? {
            typed::get::<Participation, _>(&*s, &pk)?.bits
        } else {
            vec![0; cc::participation_len(n)]
        };
        let ck = keys::checkpoint(c.epoch);
        let on_chain = records::exists(&*s, &ck)? && typed::get::<Checkpoint, _>(&*s, &ck)?.root == v.target.root;
        // The source rule (8.3): `w` needs the justified checkpoint 8.4
        // counts the vote against, `currJustified` for a vote of the
        // block's epoch and `prevJustified` for one of the epoch before. A
        // vote of an older epoch has `w` 0.
        let source = if c.epoch == e0 {
            v.source == fin.curr_justified
        } else {
            c.epoch.checked_add(1) == Some(e0) && v.source == fin.prev_justified
        };
        let t = cx.sched.slot_start_ms(v.slot).ok_or_else(gap)?;
        for (i, entry, _) in &c.signers {
            if !cc::include(&mut bits, n, *i).map_err(broken)? {
                continue;
            }
            let w = if on_chain && source { entry.weight } else { 0 };
            let (index, weight) = (*i, entry.weight);
            ran.first.push(First { slot: v.slot, key_id: entry.key_id, account: entry.account, w, index, weight });
            if w == 0 {
                continue;
            }
            ran.active.push((entry.account, t));
            raise_last_vote(s, &entry.account, t, later_ops, renewals)?;
            // A first-day key earns, and adds no FFG weight (8.1, 8.4).
            let weight = ffg_weight(entry);
            if weight == 0 {
                continue;
            }
            if let Some(target) = ffg::count(&mut fin, e0, c.epoch, &v.source, weight)? {
                ran.ffg.push(FfgCount { target, key_id: entry.key_id, weight });
            }
        }
        typed::put(s, &pk, &Participation { bits })?;
    }
    if fin != before {
        typed::put(s, &keys::finality(), &fin)?;
    }
    Ok(Ok(ran))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ffg::ChainCheckpoint;
    use crate::consensus::fixture::{mark, roster, sched, state, Marked, N0, NID, ROOT, T0};
    use crate::settle::EveryHolder;
    use crate::typed::SettleCursorRecord;
    use chain_state::State;
    use chain_tx::rules::DAY_MS;
    use chain_tx::schedule::Schedule;

    fn with<T>(sc: &Schedule, slot: u64, f: impl FnOnce(&Cx8<'_>) -> T) -> T {
        let r = roster();
        f(&Cx8 {
            slot,
            parent_slot: slot - 1,
            parent_root: [0; 32],
            sched: sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        })
    }

    fn cp(epoch: u64, root: B32) -> ChainCheckpoint {
        ChainCheckpoint { epoch, root }
    }

    /// A vote for `slot` with target this chain's checkpoint of its epoch
    /// and source (0, zero).
    fn vote(slot: u64) -> ChainVote {
        let e = slot / 2;
        ChainVote {
            slot,
            head: [slot as u8; 32],
            source: cp(0, [0; 32]),
            target: cp(e, [0xC0 + e as u8; 32]),
            roster_root: ROOT,
        }
    }

    /// An item over both committees of the vote's slot, with `counts`, or
    /// a count of 1 each, signed as the stand-in signs.
    fn item(s: &State, cx: &Cx8<'_>, v: ChainVote, counts: Option<Vec<u16>>) -> VoteItem {
        let n: usize = committees::of_slot(s, cx, v.slot).unwrap().members.iter().map(Vec::len).sum();
        let counts = counts.unwrap_or(vec![1; n]);
        let total = counts.iter().map(|c| u32::from(*c)).sum();
        VoteItem { vote: v, committees: 3, counts, signature: mark(&v.digest(&NID), total) }
    }

    fn members(s: &State, cx: &Cx8<'_>, slot: u64) -> Vec<u32> {
        committees::of_slot(s, cx, slot).unwrap().members.concat()
    }

    fn field(code: u16, f: u32) -> Reject {
        Reject::field(code, f, 0)
    }

    #[test]
    fn the_source_rule() {
        // 8.3: w above 0 needs the justified checkpoint 8.4 counts the vote
        // against, currJustified for the block's epoch and prevJustified for
        // the epoch before. At a block at slot 5 (epoch 2), with
        // currJustified (1, C1) and prevJustified (0, zero): a vote of slot
        // 4 naming source (0, zero) is first-included with w 0, sets its
        // bits and raises no lastVoteMs; the same keys' right vote after it
        // adds nothing. The right vote alone counts, a vote of epoch 1 with
        // source (0, zero) counts for the previous target, and one of epoch
        // 0, which voteInclusionEpochs 3 lets in, has w 0.
        let sc = sched(3);
        let mut s = state();
        let j = cp(1, [0xC1; 32]);
        typed::put(&mut s, &keys::finality(), &Finality { curr_justified: j, ..Finality::default() }).unwrap();
        with(&sc, 5, |cx| {
            let last = |st: &State| {
                (0..6u8)
                    .map(|a| {
                        typed::get::<ValidatorAuth, _>(st, &keys::validator_auth(&[100 + a; 32])).unwrap().last_vote_ms
                    })
                    .collect::<Vec<_>>()
            };
            let right = ChainVote { source: j, ..vote(4) };
            let mut st = s.copy_full();
            let ran = apply(&mut st, cx, &[item(&s, cx, vote(4), None)], &mut Default::default()).unwrap().unwrap();
            assert!(!ran.first.is_empty() && ran.first.iter().all(|f| f.w == 0));
            // A w of 0 still carries the signer's roster place and weight
            // (the awards archive's): the fixture's entry i is key i + 1 of
            // weight 10 + i.
            assert!(ran
                .first
                .iter()
                .all(|f| f.key_id == [f.index as u8 + 1; 32] && f.weight == 10 + u64::from(f.index)));
            assert!(ran.ffg.is_empty() && ran.active.is_empty());
            assert_eq!(last(&st), last(&s), "no activity");
            assert!(records::exists(&st, &keys::participation(2)).unwrap());
            let again = apply(&mut st, cx, &[item(&s, cx, right, None)], &mut Default::default()).unwrap().unwrap();
            assert!(again.first.is_empty(), "the bits are set: nothing more");
            let mut st = s.copy_full();
            let ran = apply(&mut st, cx, &[item(&s, cx, right, None)], &mut Default::default()).unwrap().unwrap();
            assert!(ran.first.iter().all(|f| f.w > 0));
            assert!(ran.ffg.iter().all(|f| f.target == Target::Current) && !ran.ffg.is_empty());
            let ran = apply(&mut s.copy_full(), cx, &[item(&s, cx, vote(3), None)], &mut Default::default())
                .unwrap()
                .unwrap();
            assert!(ran.first.iter().all(|f| f.w > 0));
            assert!(ran.ffg.iter().all(|f| f.target == Target::Previous) && !ran.ffg.is_empty());
            let ran = apply(&mut s.copy_full(), cx, &[item(&s, cx, vote(1), None)], &mut Default::default())
                .unwrap()
                .unwrap();
            assert!(!ran.first.is_empty() && ran.first.iter().all(|f| f.w == 0) && ran.ffg.is_empty());
        });
    }

    #[test]
    fn a_key_outside_x_earns_and_counts_for_no_checkpoint() {
        // 8.1, 8.4 (fix8c): an entry outside X, first-day or dormant, has a
        // vote with w, its weight, raising its account's lastVoteMs, and
        // adds nothing to a target weight. Slot 2's first member's account
        // is first-day, its last member's dormant: carried, not first-day,
        // with no vote in the window before the fix.
        let sc = sched(2);
        let s = state();
        let (lead, last) = with(&sc, 3, |cx| {
            let m = members(&s, cx, 2);
            (roster().0[m[0] as usize].account, roster().0[*m.last().unwrap() as usize].account)
        });
        assert_ne!(lead, last);
        let first = crate::consensus::fixture::Day(
            roster()
                .0
                .into_iter()
                .map(|e| RosterEntry { first: e.account == lead, active: e.account != lead && e.account != last, ..e })
                .collect(),
        );
        let cx = Cx8 {
            slot: 3,
            parent_slot: 2,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &first,
        };
        let mut st = s.copy_full();
        let ran = apply(&mut st, &cx, &[item(&s, &cx, vote(2), None)], &mut Default::default()).unwrap().unwrap();
        let mine: Vec<_> = ran.first.iter().filter(|f| f.account == lead || f.account == last).collect();
        assert!(mine.iter().any(|f| f.account == lead) && mine.iter().any(|f| f.account == last));
        assert!(mine.iter().all(|f| f.w > 0));
        assert!(ran.ffg.iter().all(|c| first.0.iter().any(|e| e.key_id == c.key_id && e.active)));
        let counted: u64 = ran.ffg.iter().map(|c| c.weight).sum();
        let all: u64 = ran.first.iter().map(|f| f.w).sum();
        let theirs: u64 = mine.iter().map(|f| f.w).sum();
        assert_eq!(counted, all - theirs);
        let fin = typed::get::<Finality, _>(&st, &keys::finality()).unwrap();
        assert_eq!(fin.curr_target_weight, counted);
    }

    #[test]
    fn each_check_refuses_in_its_order() {
        // 8.3's checks 1 to 7 at a block at slot 3 (epoch 1), each case
        // failing its check and every later one, so the earliest decides.
        let sc = sched(2);
        let s = state();
        with(&sc, 3, |cx| {
            let good = item(&s, cx, vote(2), None);
            let mut st = s.copy_full();
            assert!(matches!(apply(&mut st, cx, std::slice::from_ref(&good), &mut Default::default()), Ok(Ok(_))));
            let bad = |f: &dyn Fn(&mut VoteItem)| {
                let mut it = good.clone();
                f(&mut it);
                it.signature[95] = 0xFF;
                it
            };
            let refused = |items: Vec<VoteItem>| {
                let mut st = s.copy_full();
                match apply(&mut st, cx, &items, &mut Default::default()).unwrap() {
                    Err(r) => {
                        // A refused block writes nothing.
                        assert_eq!(st.roots(), s.roots());
                        r
                    }
                    Ok(_) => panic!("accepted"),
                }
            };
            let one = |f: &dyn Fn(&mut VoteItem)| refused(vec![bad(f)]).reject;
            // 1: slot 0 before the window and everything else.
            assert_eq!(
                one(&|it| {
                    it.vote.slot = 0;
                    it.vote.roster_root = [1; 32];
                }),
                field(codes::VOTE_SLOT_ZERO, 1)
            );
            assert_eq!(one(&|it| it.vote.slot = 3), field(codes::VOTE_WINDOW, 1));
            assert_eq!(one(&|it| it.vote.slot = 9), field(codes::VOTE_WINDOW, 1));
            // 3: target of another epoch; source after the target; source
            // equal to a target above 0.
            assert_eq!(one(&|it| it.vote.target.epoch = 0), field(codes::VOTE_CHECKPOINTS, 1));
            assert_eq!(one(&|it| it.vote.source.epoch = 2), field(codes::VOTE_CHECKPOINTS, 1));
            assert_eq!(one(&|it| it.vote.source.epoch = 1), field(codes::VOTE_CHECKPOINTS, 1));
            // 4, 5.
            assert_eq!(one(&|it| it.vote.roster_root = [0; 32]), field(codes::VOTE_ROSTER, 1));
            assert_eq!(one(&|it| it.committees = 0), field(codes::VOTE_COUNTS, 2));
            assert_eq!(one(&|it| it.committees = 7), field(codes::VOTE_COUNTS, 2));
            assert_eq!(one(&|it| it.committees = 1 << 15), field(codes::VOTE_COUNTS, 2));
            assert_eq!(one(&|it| it.counts.push(1)), field(codes::VOTE_COUNTS, 3));
            assert_eq!(
                one(&|it| {
                    it.committees = 1;
                    it.counts.truncate(4);
                }),
                field(codes::VOTE_COUNTS, 3)
            );
            assert_eq!(one(&|it| it.counts[3..].fill(0)), field(codes::VOTE_COUNTS, 3));
            // 7: undecodable, and a count the signature does not cover.
            assert_eq!(one(&|_| {}), field(codes::VOTE_SIGNATURE, 4));
            let mut more = good.clone();
            more.counts[0] = 2;
            assert_eq!(refused(vec![more]).reject, field(codes::VOTE_SIGNATURE, 4));
            // 6 before 7: the same message again, its signature broken;
            // the refused item's place is 1.
            let r = refused(vec![good.clone(), bad(&|_| {})]);
            assert_eq!((r.item, r.reject), (1, Reject::new(codes::VOTE_REPEATED)));
            // Another head is another message.
            let mut v = vote(2);
            v.head = [0xEE; 32];
            let other = item(&s, cx, v, None);
            let mut st = s.copy_full();
            assert!(matches!(apply(&mut st, cx, &[good.clone(), other], &mut Default::default()), Ok(Ok(_))));
        });
        // The window: at slot 4 (epoch 2) a vote for slot 1 (epoch 0) has
        // closed under voteInclusionEpochs 2, and is open under 3.
        let s = state();
        with(&sc, 4, |cx| {
            let it = item(&s, cx, vote(1), None);
            assert_eq!(
                apply(&mut s.copy_full(), cx, &[it], &mut Default::default()).unwrap().unwrap_err().reject,
                field(codes::VOTE_WINDOW, 1)
            );
        });
        with(&sched(3), 4, |cx| {
            let it = item(&s, cx, vote(1), None);
            assert!(apply(&mut s.copy_full(), cx, &[it], &mut Default::default()).unwrap().is_ok());
        });
        // 2: day N0's settle has started (slots 0 to 3), before check 3.
        let mut closed = state();
        typed::put(&mut closed, &keys::settle_cursor(), &SettleCursorRecord { day: N0, ..Default::default() }).unwrap();
        with(&sc, 3, |cx| {
            let mut it = item(&closed, cx, vote(2), None);
            it.vote.target.epoch = 0;
            let r = apply(&mut closed.copy_full(), cx, &[it], &mut Default::default()).unwrap().unwrap_err().reject;
            assert_eq!(r, field(codes::VOTE_DAY_CLOSED, 1));
        });
        // 2 from issuanceStartDay only (3.6): under a rule set whose
        // issuanceStartDay is N0 + 1, day N0 never closes, so the same item
        // passes check 2 and fails check 3.
        let mut r = sc.rules_at(0).unwrap().clone();
        r.issuance_start_day = N0 + 1;
        let later =
            Schedule::new_l(vec![chain_tx::schedule::Entry::new(1, r.params(), 0, u64::from(N0) * DAY_MS)], NID);
        with(&later, 3, |cx| {
            let mut it = item(&closed, cx, vote(2), None);
            it.vote.target.epoch = 0;
            let r = apply(&mut closed.copy_full(), cx, &[it], &mut Default::default()).unwrap().unwrap_err().reject;
            assert_eq!(r, field(codes::VOTE_CHECKPOINTS, 1));
        });
        // 4: an absent Roster record is no root, not a zero one.
        let mut none = state();
        records::remove(&mut none, &keys::roster(N0)).unwrap();
        with(&sc, 3, |cx| {
            let mut it = item(&s, cx, vote(2), None);
            it.vote.roster_root = [0; 32];
            let r = apply(&mut none.copy_full(), cx, &[it], &mut Default::default()).unwrap().unwrap_err().reject;
            assert_eq!(r, field(codes::VOTE_ROSTER, 1));
        });
    }

    #[test]
    fn a_signer_is_first_included_once_and_counted_for_its_target() {
        // At slot 3, epoch 1: slot 2's votes count for the current target,
        // slot 1's for the previous one; a second message for slot 2 adds
        // only its new signer, and a count of 2 counts once.
        let sc = sched(2);
        let s = state();
        with(&sc, 3, |cx| {
            let (m2, m1) = (members(&s, cx, 2), members(&s, cx, 1));
            let w = |i: u32| 10 + u64::from(i);
            let mut counts = vec![1; 6];
            counts[0] = 0;
            counts[4] = 2;
            let a = item(&s, cx, vote(2), Some(counts));
            let b = item(&s, cx, vote(1), None);
            let mut v = vote(2);
            v.head = [0xEE; 32];
            let c = item(&s, cx, v, None);
            let mut st = s.copy_full();
            let ran = apply(&mut st, cx, &[a, b, c], &mut Default::default()).unwrap().unwrap();
            let account = |i: u32| [100 + i as u8 / 2; 32];
            // Each signer's roster index and weight too: the archive's.
            let first = |slot: u64, i: u32| First {
                slot,
                key_id: [i as u8 + 1; 32],
                account: account(i),
                w: w(i),
                index: i,
                weight: w(i),
            };
            let mut want: Vec<First> = m2[1..].iter().map(|&i| first(2, i)).collect();
            want.extend(m1.iter().map(|&i| first(1, i)));
            want.push(first(2, m2[0]));
            assert_eq!(ran.first, want);
            // Each item as fork choice reads it: its vote, and its signers
            // with a positive count by keyId in the order of its counts, a's
            // first member at 0 left out and its count of 2 named once.
            let key = |i: &u32| [*i as u8 + 1; 32];
            assert_eq!(
                ran.items,
                vec![
                    RanItem { vote: vote(2), keys: m2[1..].iter().map(key).collect() },
                    RanItem { vote: vote(1), keys: m1.iter().map(key).collect() },
                    RanItem { vote: v, keys: m2.iter().map(key).collect() },
                ]
            );
            let target = |f: &First| if f.slot == 2 { Target::Current } else { Target::Previous };
            let ffg: Vec<FfgCount> =
                want.iter().map(|f| FfgCount { target: target(f), key_id: f.key_id, weight: f.w }).collect();
            assert_eq!(ran.ffg, ffg);
            let t = |slot: u64| u64::from(N0) * DAY_MS + slot * 21_600_000;
            assert_eq!(ran.active, want.iter().map(|f| (f.account, t(f.slot))).collect::<Vec<_>>());
            // Each voting account's lastVoteMs is its latest vote's slot
            // time, a vote for slot 1 after one for slot 2 lowering
            // nothing; the others stay at T0.
            for a in 0..6u8 {
                let account = [100 + a; 32];
                let latest = want.iter().filter(|f| f.account == account).map(|f| t(f.slot)).max();
                let va = typed::get::<ValidatorAuth, _>(&st, &keys::validator_auth(&account)).unwrap();
                assert_eq!(va.last_vote_ms, latest.unwrap_or(T0), "account {a}");
            }
            let fin = typed::get::<Finality, _>(&st, &keys::finality()).unwrap();
            assert_eq!(fin.curr_target_weight, m2.iter().map(|&i| w(i)).sum::<u64>());
            assert_eq!(fin.prev_target_weight, m1.iter().map(|&i| w(i)).sum::<u64>());
            // Epoch 1's bits are slot 2's six, in ceil(12 / 8) = 2 bytes;
            // epoch 0's, slot 1's.
            let bits = |e: u64| typed::get::<Participation, _>(&st, &keys::participation(e)).unwrap().bits;
            assert_eq!(bits(1), cc::participation_bits(12, m2.clone()).unwrap());
            assert_eq!(bits(0), cc::participation_bits(12, m1.clone()).unwrap());
            // The same signers in a later block add nothing.
            let mut v = vote(2);
            v.head = [0xDD; 32];
            let again = item(&st, cx, v, None);
            let mut later = st.copy_full();
            let ran = apply(&mut later, cx, &[again], &mut Default::default()).unwrap().unwrap();
            let keys = m2.iter().map(key).collect();
            assert_eq!(ran, VotesRan { items: vec![RanItem { vote: v, keys }], ..VotesRan::default() });
            assert_eq!(later.roots(), st.roots());
        });
    }

    #[test]
    fn a_vote_off_this_chain_or_its_justification_counts_less() {
        let sc = sched(3);
        let s = state();
        with(&sc, 5, |cx| {
            // Block at slot 5, epoch 2. A target root other than this
            // chain's Checkpoint[2]: w 0, its bits still set, no activity.
            let mut v = vote(4);
            v.target.root = [0xEE; 32];
            let off = item(&s, cx, v, None);
            // A source other than currJustified: w 0 (the source rule).
            let mut v = vote(4);
            v.head = [1; 32];
            v.source = cp(1, [0xC1; 32]);
            let src = item(&s, cx, v, None);
            // A vote of epoch 0, two before the block's, under
            // voteInclusionEpochs 3: w 0.
            let old = item(&s, cx, vote(1), None);
            let mut st = s.copy_full();
            let ran = apply(&mut st, cx, &[off, src.clone(), old], &mut Default::default()).unwrap().unwrap();
            let (m4, m1) = (members(&s, cx, 4), members(&s, cx, 1));
            assert_eq!(ran.first.len(), 12, "the second item's signers were first included by the first");
            assert!(ran.first[..6].iter().all(|f| f.w == 0 && f.slot == 4));
            assert!(ran.first[6..].iter().all(|f| f.w == 0 && f.slot == 1));
            assert!(ran.active.is_empty());
            assert!(ran.ffg.is_empty());
            assert!(!records::exists(&st, &keys::finality()).unwrap(), "an all-zero Finality is not written");
            let bits = |e: u64| typed::get::<Participation, _>(&st, &keys::participation(e)).unwrap().bits;
            assert_eq!(bits(2), cc::participation_bits(12, m4).unwrap());
            assert_eq!(bits(0), cc::participation_bits(12, m1).unwrap());
            // Alone, the other source's votes earn nothing, are no
            // activity, and count for no target.
            let mut st = s.copy_full();
            let ran = apply(&mut st, cx, &[src], &mut Default::default()).unwrap().unwrap();
            assert!(!ran.first.is_empty() && ran.first.iter().all(|f| f.w == 0));
            assert!(ran.active.is_empty());
            assert!(ran.ffg.is_empty());
            // An absent checkpoint is no root: a target of zero earns 0.
            let mut st = s.copy_full();
            records::remove(&mut st, &keys::checkpoint(2)).unwrap();
            let mut v = vote(4);
            v.target.root = [0; 32];
            let zero = item(&st, cx, v, None);
            let ran = apply(&mut st, cx, &[zero], &mut Default::default()).unwrap().unwrap();
            assert_eq!(ran.first.len(), 6);
            assert!(ran.first.iter().all(|f| f.w == 0));
        });
    }

    #[test]
    fn a_piece_past_the_one_epoch_lookahead_is_not_counted() {
        // 8.2, 8.7: a view's committees are final up to its last block's
        // epoch plus one. On the state a block of epoch 1 leaves (4.5's
        // block end writes RandaoMix[1]), a piece for epoch 2 draws from
        // RandaoMix[0], fixed, and counts. One for epoch 3 would draw from
        // RandaoMix[1], which the next block of epoch 1 rewrites: it is
        // not counted, with no code, before any committee is read.
        let sc = sched(2);
        let mut s = state();
        chain_state::randao::block_end(&mut s, 1, &[0x31; 32], 0).unwrap();
        let mut later = s.copy_full();
        chain_state::randao::block_end(&mut later, 1, &[0x32; 32], 0).unwrap();
        with(&sc, 7, |cx| {
            let piece = |st: &State, slot: u64| {
                let v = vote(slot);
                let n = committees::of_slot(st, cx, slot).unwrap().members[0].len();
                CommitteeAggregate {
                    vote: v,
                    committee: 0,
                    counts: vec![1; n],
                    signature: mark(&v.digest(&NID), n as u32),
                }
            };
            assert_eq!(committees::of_slot(&s, cx, 4), committees::of_slot(&later, cx, 4));
            assert!(check_piece(&s, cx, &piece(&s, 4)).unwrap().is_ok(), "epoch 2, lastEpoch + 1");
            assert_ne!(
                committees::of_slot(&s, cx, 6).unwrap(),
                committees::of_slot(&later, cx, 6).unwrap(),
                "epoch 3's draw moves with the next block of epoch 1"
            );
            for st in [&s, &later] {
                assert_eq!(check_piece(st, cx, &piece(st, 6)).unwrap(), Err(NotCounted::PastTheSeed));
            }
            assert_eq!((lookahead(&s, cx, 5), lookahead(&s, cx, 6)), (Ok(true), Ok(false)));
            // A view with no RandaoState is no view of a chain.
            let mut bare = s.copy_full();
            chain_state::records::remove(&mut bare, &keys::randao_state()).unwrap();
            assert!(matches!(lookahead(&bare, cx, 5), Err(ExecError::Invariant(_))));
        });
    }

    #[test]
    fn a_piece_whose_seed_mix_is_not_kept_is_not_counted() {
        // 4.5, 8.2: a block of epoch 4 with emin 2 leaves the mixes from
        // epoch 2 on. A piece for slot 6 (epoch 3, day N0 + 1, whose
        // Roster record the state still holds) would draw from
        // RandaoMix[1], gone: it is not counted, with no code, and stops
        // nothing. Epochs 0 and 1 draw from genesisMix, and epoch 4 from
        // RandaoMix[2], kept.
        let sc = sched(2);
        let s = state();
        let mut kept = s.copy_full();
        chain_state::randao::block_end(&mut kept, 4, &[0x34; 32], 2).unwrap();
        with(&sc, 10, |cx| {
            let v = vote(6);
            let n = committees::of_slot(&s, cx, 6).unwrap().members[0].len();
            let piece = CommitteeAggregate {
                vote: v,
                committee: 0,
                counts: vec![1; n],
                signature: mark(&v.digest(&NID), n as u32),
            };
            assert_eq!(check_piece(&kept, cx, &piece).unwrap(), Err(NotCounted::SeedNotKept));
            let at = |slot| lookahead(&kept, cx, slot);
            assert_eq!((at(2), at(6), at(8), at(10), at(12)), (Ok(true), Ok(false), Ok(true), Ok(true), Ok(false)));
        });
    }

    #[test]
    fn a_piece_meets_the_committee_checks() {
        // check_piece: checks 3 to 5 and 7 for one committee, and slot 0.
        let sc = sched(2);
        let s = state();
        with(&sc, 3, |cx| {
            let c = committees::of_slot(&s, cx, 2).unwrap().members;
            let v = vote(2);
            let piece = |committee: u16, counts: Vec<u8>| {
                let total = counts.iter().map(|c| u32::from(*c)).sum();
                CommitteeAggregate { vote: v, committee, counts, signature: mark(&v.digest(&NID), total) }
            };
            let got = check_piece(&s, cx, &piece(1, vec![2, 0, 1])).unwrap().unwrap();
            assert_eq!(got, vec![(c[1][0], 2), (c[1][1], 0), (c[1][2], 1)]);
            let no = |p: CommitteeAggregate| match check_piece(&s, cx, &p).unwrap() {
                Err(NotCounted::Refused(r)) => r,
                other => panic!("{other:?}"),
            };
            let mut p = piece(0, vec![1, 1, 1]);
            p.vote.slot = 0;
            assert_eq!(no(p), field(codes::VOTE_SLOT_ZERO, 1));
            let mut p = piece(0, vec![1, 1, 1]);
            p.vote.target.epoch = 2;
            assert_eq!(no(p), field(codes::VOTE_CHECKPOINTS, 1));
            let mut p = piece(0, vec![1, 1, 1]);
            p.vote.roster_root = [1; 32];
            assert_eq!(no(p), field(codes::VOTE_ROSTER, 1));
            assert_eq!(no(piece(2, vec![1, 1, 1])), field(codes::VOTE_COUNTS, 2));
            assert_eq!(no(piece(40, vec![1, 1, 1])), field(codes::VOTE_COUNTS, 2));
            assert_eq!(no(piece(0, vec![1, 1])), field(codes::VOTE_COUNTS, 3));
            assert_eq!(no(piece(0, vec![0, 0, 0])), field(codes::VOTE_COUNTS, 3));
            let mut p = piece(0, vec![1, 1, 1]);
            p.signature[0] ^= 1;
            assert_eq!(no(p), field(codes::VOTE_SIGNATURE, 4));
        });
    }
}
