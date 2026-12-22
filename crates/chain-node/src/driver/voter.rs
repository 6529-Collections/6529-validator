//! The voter duty (ENGINE.md 5, P61 8.3): for each own key with a seat in
//! a committee of the slot, a vote signed once the slot's block is valid,
//! or at `voteDeadlineMs` without one, then one CommitteeAggregate of this
//! node's keys per committee, published.
//!
//! - **What it votes.** The head is the slot's block when one is valid and
//!   on the head's chain (this node's own once fork choice added it, from
//!   the proposer through [`Shared::proposed`]); otherwise fork choice's
//!   head. From rule version 4 its own block counts only while it is on
//!   the head's chain ([`slot_block`]): a backup's maker whose head moved
//!   to the proposer's block votes that.
//! - **When, from rule version 4** (8.3): before the deadline only when
//!   that block is fork choice's boosted block at rank 0, the proposer's.
//!   A backup's block (8.2), this node's own among them, or a block that
//!   holds no boost, is voted at the deadline. Before rule version 4 the
//!   slot's block is voted as soon as it is held, as before ([`early`]).
//!   At the deadline it decides after a pass that judged the blocks inbox
//!   from the deadline on. Then a backup's block on the head while this
//!   node holds a copy of the slot's proposer's block that passed the copy
//!   check with no verdict yet (waiting for its TDH day) waits for that
//!   verdict, until the slot ends: the proposer's block is voted if valid
//!   (of two, the larger root, [`proposer_valid`]), else, or when the slot
//!   ends first, the head ([`at_deadline`]). A copy with no copy check, in
//!   the inbox or waiting for its parent, is never waited for, so a header
//!   naming the proposer without its signature holds no voter.
//! - **Source and target.** The source and the roster root are the plan's:
//!   the head chain's state's justified checkpoint at the epoch's first
//!   slot, which a block including the vote checks it against (8.3). The
//!   target is the vote head's checkpoint block for the epoch, its latest
//!   block at or before the epoch's first slot.
//! - **Once a slot.** The voter votes a slot once. The signer's record
//!   refuses a double or surround vote anyway, across a restart too
//!   ([`super::duties::KeySigner`]).
//! - **Due.** It is due at the vote deadline of a slot it holds seats in
//!   and hasn't voted, so a long pass yields to it then; a block that
//!   arrives before the deadline is voted in the next pass's first step.

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::consensus::CommitteeAggregate;
use chain_tx::hash::B32;

use super::chain::Chain;
use super::duties::{Duty, Seat, Shared, Signature};
use super::ports::{Cx, Follow};
use crate::sm::forkchoice::{ChainCheckpoint, ChainVote, Head, SlotClock};

/// The sum of signatures by BLS addition, which the node gives (the keys
/// crate's `bls::aggregate`).
pub trait SigSum: Send {
    fn sum(&self, sigs: &[Signature]) -> Option<Signature>;
}

/// Where this node's own pieces go: the vote transport's
/// `publish_vote_piece`. The session host queues a piece for its padded
/// send at the vote deadline; elsewhere it goes at once.
pub trait VoteOut: Send {
    fn publish(&mut self, piece: CommitteeAggregate);
}

/// What the voter did, for the snapshot and the tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VoterCounts {
    pub slots_voted: u64,
    pub pieces: u64,
    /// Signatures a signer refused.
    pub refused: u64,
    /// Seats in a slot whose committee had no own signature to sum.
    pub unsummed: u64,
}

/// The voter duty.
pub struct Voter {
    sum: Box<dyn SigSum>,
    out: Box<dyn VoteOut>,
    voted: BTreeSet<u64>,
    /// The vote deadline of the slot it waits to vote, once it has seats in
    /// it.
    due_at: Option<u64>,
    /// The slot it waits at for the proposer's verdict (8.3 from rule
    /// version 4).
    waited: Option<u64>,
    pub counts: VoterCounts,
}

impl Voter {
    pub fn new(sum: Box<dyn SigSum>, out: Box<dyn VoteOut>) -> Voter {
        Voter { sum, out, voted: BTreeSet::new(), due_at: None, waited: None, counts: VoterCounts::default() }
    }
}

/// The block at `slot` on the chain of `head`, if one is: the head itself
/// or an ancestor, by fork choice's tree.
fn on_chain_at(parents: &BTreeMap<B32, (u64, B32)>, head: B32, slot: u64) -> Option<B32> {
    let mut r = head;
    loop {
        let (s, p) = *parents.get(&r)?;
        if s == slot {
            return Some(r);
        }
        if s < slot {
            return None;
        }
        r = p;
    }
}

/// Whether the voter votes now, before the deadline, for `block`, the
/// slot's block it would vote for (8.3): before rule version 4
/// (`backup_rules` false) whenever there is one; from rule version 4 only
/// when it is fork choice's boosted block, `boost`'s root, at rank 0, the
/// proposer's. A backup's block, which fork choice boosts at rank 1, or a
/// block that holds no boost, waits for the deadline.
pub fn early(backup_rules: bool, block: Option<B32>, boost: (B32, u8)) -> bool {
    match block {
        None => false,
        Some(_) if !backup_rules => true,
        Some(b) => b == boost.0 && boost.1 == crate::sm::forkchoice::RANK_PROPOSER,
    }
}

/// The slot's block the voter votes for (8.3): before rule version 4
/// (`backup_rules` false) this node's own, `own`, when fork choice holds
/// it, else the head chain's, `on_chain`; from rule version 4 the head
/// chain's alone, so its own counts only while it is on the head's chain.
pub fn slot_block(backup_rules: bool, own: Option<B32>, on_chain: Option<B32>) -> Option<B32> {
    if backup_rules {
        on_chain
    } else {
        own.or(on_chain)
    }
}

/// The proposer's valid block the voter names after its wait (8.3 from
/// rule version 4): of the valid blocks of the slot by the proposer's key,
/// those fork choice holds (`held`), the one with the larger root, so two
/// from a double proposal (8.5, kind 2) give one answer. None when fork
/// choice holds none of them.
pub fn proposer_valid(blocks: Vec<B32>, held: impl Fn(&B32) -> bool) -> Option<B32> {
    blocks.into_iter().filter(|r| held(r)).max()
}

/// What the voter does at or past its deadline (8.3 from rule version 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtDeadline {
    /// Decides after the next pass, which judges the blocks inbox from the
    /// deadline on.
    Pass,
    /// Waits for the verdict on the proposer's copy, until the slot ends.
    Wait,
    /// Votes this block: the proposer's, found valid while it waited.
    Proposer(B32),
    /// Votes its head, as before.
    Head,
}

/// The voter at or past its deadline (8.3 from rule version 4), a pure
/// function: `waited`, it waited at this slot already; `backup_head`, the
/// head's block of the slot is a backup's; `judged`, a pass judged the
/// blocks inbox from the deadline on; `unjudged`, this node holds a copy
/// of the slot's proposer's block that passed the copy check with no
/// verdict yet; `valid`, the proposer's valid block fork choice holds
/// ([`proposer_valid`]); `before_end`, the slot hasn't ended. Once it
/// waited, it votes the proposer's block when valid. Before the slot ends
/// it decides only after such a pass; then it waits while a backup's
/// block is the head's and a checked proposer copy has no verdict; else,
/// and when the slot ends first, it votes its head.
pub fn at_deadline(
    waited: bool,
    backup_head: bool,
    judged: bool,
    unjudged: bool,
    valid: Option<B32>,
    before_end: bool,
) -> AtDeadline {
    if waited {
        if let Some(p) = valid {
            return AtDeadline::Proposer(p);
        }
    }
    if !before_end {
        return AtDeadline::Head;
    }
    if !judged {
        return AtDeadline::Pass;
    }
    if (waited || backup_head) && unjudged {
        return AtDeadline::Wait;
    }
    AtDeadline::Head
}

/// What the voter read at one look at its slot (8.3), the inputs of
/// [`look`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Look {
    pub backup_rules: bool,
    /// The slot's vote deadline and its end, and the look's time, ms.
    pub deadline_ms: u64,
    pub slot_end_ms: u64,
    pub now_ms: u64,
    /// It waited at this slot already, at or after the deadline.
    pub waited: bool,
    /// The slot's block it votes ([`slot_block`]) and its rank, 1 a
    /// backup's.
    pub block: Option<(B32, u8)>,
    /// Fork choice's boostRoot and boostRank.
    pub boost: (B32, u8),
    /// A pass judged the blocks inbox from the deadline on.
    pub judged: bool,
    /// A copy of the slot's proposer's block past the copy check with no
    /// verdict yet.
    pub unjudged: bool,
    /// The proposer's valid block fork choice holds ([`proposer_valid`]).
    pub valid: Option<B32>,
}

/// The voter's decision at one look (8.3), `Voter::vote`'s, a pure
/// function: before the deadline, `Head` when [`early`] votes the slot's
/// block now, else `Wait` for the deadline; at or after it, from rule
/// version 4 [`at_deadline`]'s answer, `backup_head` being the slot's
/// block's rank 1; before rule version 4 `Head`. `Head` votes the slot's
/// block, or with none on the head's chain the head's latest block at or
/// before the slot.
pub fn look(l: &Look) -> AtDeadline {
    let block = l.block.map(|(b, _)| b);
    if l.now_ms < l.deadline_ms {
        return if early(l.backup_rules, block, l.boost) { AtDeadline::Head } else { AtDeadline::Wait };
    }
    if !l.backup_rules {
        return AtDeadline::Head;
    }
    let backup_head = l.block.is_some_and(|(_, rank)| rank == crate::sm::forkchoice::RANK_BACKUP);
    at_deadline(l.waited, backup_head, l.judged, l.unjudged, l.valid, l.now_ms < l.slot_end_ms)
}

/// What one pass of the voter at its slot does (8.3), from [`look`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// Whether it waits at this slot for the proposer's verdict after the
    /// pass: a `Wait` at or after the deadline sets it.
    pub waited: bool,
    /// When it is next due, while it votes nothing: the deadline, before
    /// it; the slot's end, while it waits for the verdict; the next pass,
    /// while no pass judged the inbox from the deadline.
    pub due_at: Option<u64>,
    /// Its vote, if it votes now: `Some(Some(p))` the proposer's block,
    /// `Some(None)` the slot's block, or with none on the head's chain the
    /// head's latest block at or before the slot.
    pub vote: Option<Option<B32>>,
}

/// One pass of the voter at its slot (8.3), `Voter::vote`'s, a pure
/// function of what it read: [`look`]'s decision as the voter acts on it.
pub fn step(l: &Look) -> Step {
    let keep = |due_at| Step { waited: l.waited, due_at: Some(due_at), vote: None };
    match look(l) {
        AtDeadline::Wait if l.now_ms < l.deadline_ms => keep(l.deadline_ms),
        AtDeadline::Wait => Step { waited: true, due_at: Some(l.slot_end_ms), vote: None },
        AtDeadline::Pass => keep(l.now_ms.saturating_add(1)),
        AtDeadline::Proposer(p) => Step { waited: l.waited, due_at: None, vote: Some(Some(p)) },
        AtDeadline::Head => Step { waited: l.waited, due_at: None, vote: Some(None) },
    }
}

/// Whether a slot that ended is still voted (8.3):
/// from rule version 4 (`backup_rules`), while the current epoch is below
/// the slot's epoch plus `voteInclusionEpochs`, so a block may still
/// include the vote. Before rule version 4, or past that bound, the slot
/// goes unvoted.
pub fn late_vote_open(backup_rules: bool, slot_epoch: u64, now_epoch: u64, vote_inclusion_epochs: u64) -> bool {
    backup_rules && now_epoch < slot_epoch.saturating_add(vote_inclusion_epochs)
}

/// The own seat slots a run at `now_slot` votes late, oldest first (8.3
/// from rule version 4): each of `seats`, and the slot
/// it waited at, that ended before `now_slot`, is still `open`
/// ([`late_vote_open`]) and isn't `voted`. Its decision is the deadline's
/// with the slot ended: the proposer's block if it waited and that block
/// is valid, else the head.
pub fn late_slots(
    seats: impl IntoIterator<Item = u64>,
    voted: &BTreeSet<u64>,
    waited: Option<u64>,
    now_slot: u64,
    open: impl Fn(u64) -> bool,
) -> Vec<u64> {
    let mut out: BTreeSet<u64> = seats.into_iter().collect();
    out.extend(waited);
    out.retain(|&s| s < now_slot && open(s) && !voted.contains(&s));
    out.into_iter().collect()
}

/// `head`'s ancestor at or before `slot`: the target's root for an epoch
/// whose first slot is `slot`.
fn ancestor_at(parents: &BTreeMap<B32, (u64, B32)>, head: B32, slot: u64) -> B32 {
    let mut r = head;
    while let Some((s, p)) = parents.get(&r).copied() {
        if s <= slot || !parents.contains_key(&p) {
            return r;
        }
        r = p;
    }
    r
}

impl<C: Chain> Duty<C> for Voter {
    fn due(&self, now_ms: u64) -> bool {
        self.due_at.is_some_and(|t| now_ms >= t)
    }

    fn run(&mut self, cx: &mut Cx<'_, C>, shared: &mut Shared) {
        self.due_at = None;
        // From rule version 4 each own seat slot that ended unvoted, the
        // one that waited for the proposer's verdict among them, is voted
        // now, late, before the current slot (8.3): with the proposer's
        // block if it waited and that block is valid, else the head.
        let now = cx.now.slot;
        let (late, waited_closed) = {
            let clock = cx.choice.clock();
            let epoch = clock.epoch(now);
            let inclusion = clock.schedule().rules_at(now).map_or(1, |r| u64::from(r.vote_inclusion_epochs));
            let from_epoch = epoch.saturating_sub(inclusion.saturating_sub(1));
            let seats = shared
                .plans
                .range(from_epoch..=epoch)
                .flat_map(|(_, p)| p.own_seats.iter().map(|s| s.slot))
                .collect::<Vec<u64>>();
            let open = |s: u64| late_vote_open(clock.backup_rules(s), clock.epoch(s), epoch, inclusion);
            // The slots voted are kept while a late vote could still reach
            // them, and the last 64 slots as before.
            let floor = clock.first_slot(from_epoch).min(now.saturating_sub(63));
            self.voted.retain(|&s| s >= floor);
            let closed = self.waited.is_some_and(|w| w < now && !open(w));
            (late_slots(seats, &self.voted, self.waited, now, open), closed)
        };
        for s in late {
            self.vote(cx, shared, s);
        }
        // The waited slot stays waited until it is decided: voted, or past
        // its inclusion bound. A late vote that didn't go out (the node not
        // following) still names the proposer's valid block at the next.
        if self.waited.is_some_and(|w| w < now && (self.voted.contains(&w) || waited_closed)) {
            self.waited = None;
        }
        self.vote(cx, shared, now);
    }
}

impl Voter {
    /// Votes `slot` when due: the current slot, or from rule version 4 one
    /// that ended unvoted ([`late_slots`]).
    fn vote<C: Chain>(&mut self, cx: &mut Cx<'_, C>, shared: &mut Shared, slot: u64) {
        let clock = cx.choice.clock();
        let epoch = clock.epoch(slot);
        // Duties sign only while this node follows the chain (ENGINE.md 7),
        // and under rule version 5 not while a block it can't execute for a
        // TDH day's lists waits on its head (design 2.4, step 6): it sends
        // no stale vote, and votes again once the lists are in.
        if slot == 0
            || self.voted.contains(&slot)
            || *cx.following() != Follow::Following
            || cx.chain.lists_wait().is_some()
        {
            return;
        }
        let Some(plan) = shared.plans.get(&epoch) else { return };
        let seats: Vec<Seat> = plan.own_seats.iter().filter(|s| s.slot == slot).copied().collect();
        if seats.is_empty() {
            return;
        }
        let fc = cx.choice.fc();
        let Head::Block(head) = fc.head() else { return };
        let parents: BTreeMap<B32, (u64, B32)> = fc.blocks().map(|(r, b)| (r, (b.slot, b.parent))).collect();
        let own = shared.proposed.filter(|(s, r)| *s == slot && parents.contains_key(r)).map(|(_, r)| r);
        let backup_rules = clock.backup_rules(slot);
        let block = slot_block(backup_rules, own, on_chain_at(&parents, head, slot));
        let deadline = clock.slot_start(slot).saturating_add(u64::from(clock.values(slot).vote_deadline_ms));
        let end = clock.slot_start(slot.saturating_add(1));
        // From rule version 4 a block votes early only as fork choice's
        // boosted block at rank 0 (8.3): a backup's block waits. At the
        // deadline, after a pass that judged the blocks inbox from it on, a
        // backup's block of the slot on the head while this node holds a
        // copy of the slot's proposer's block past the copy check with no
        // verdict (waiting for its TDH day) waits for that verdict until
        // the slot ends, and votes the proposer's block if valid ([`look`]).
        let proposer = plan.proposers.get(slot.saturating_sub(clock.first_slot(epoch)) as usize).copied();
        let l = Look {
            backup_rules,
            deadline_ms: deadline,
            slot_end_ms: end,
            now_ms: cx.now.ms,
            waited: self.waited == Some(slot),
            block: block.map(|b| (b, cx.chain.rank_of(&b).unwrap_or(crate::sm::forkchoice::RANK_PROPOSER))),
            boost: (fc.boost_root(), fc.boost_rank()),
            judged: cx.inbound().blocks_judged_ms >= deadline,
            unjudged: proposer.is_some_and(|p| cx.chain.waits_maker(slot, &p)),
            valid: proposer.and_then(|p| proposer_valid(cx.chain.maker_blocks(slot, &p), |r| parents.contains_key(r))),
        };
        let st = step(&l);
        // The source is the head chain's state's justified checkpoint at the
        // epoch's first slot, which the block including the vote checks it
        // against (8.3); fork choice's store keeps its own, which can differ
        // (pulled up, or the anchor's root for the state's zero at genesis).
        // The target is checkpointBlock: the vote head chain's latest block
        // at or before the epoch's first slot, the Checkpoint record a later
        // block writes.
        // A late vote of an ended slot names no block after it.
        if st.waited {
            self.waited = Some(slot);
        }
        let Some(named) = st.vote else {
            self.due_at = st.due_at;
            return;
        };
        let vote_head = named.unwrap_or_else(|| block.unwrap_or_else(|| ancestor_at(&parents, head, slot)));
        let target_root = ancestor_at(&parents, vote_head, clock.first_slot(epoch));
        let vote = ChainVote {
            slot,
            head: vote_head,
            source: plan.source,
            target: ChainCheckpoint { epoch, root: target_root },
            roster_root: plan.roster_root,
        };
        self.voted.insert(slot);
        self.counts.slots_voted += 1;
        let mut by_committee: BTreeMap<u32, Vec<&Seat>> = BTreeMap::new();
        for s in &seats {
            by_committee.entry(s.committee).or_default().push(s);
        }
        for (committee, seats) in by_committee {
            let mut sigs = Vec::new();
            let size = seats.iter().map(|s| s.size).max().unwrap_or(0) as usize;
            let mut counts = vec![0u8; size];
            for s in seats {
                let Some(k) = shared.signer.key(&s.key_id) else {
                    self.counts.refused += 1;
                    continue;
                };
                match k.sign_vote(&vote) {
                    Ok(sig) => {
                        sigs.push(sig);
                        if let Some(c) = counts.get_mut(s.position as usize) {
                            *c = 1;
                        }
                    }
                    Err(_) => self.counts.refused += 1,
                }
            }
            match (sigs.is_empty(), self.sum.sum(&sigs)) {
                (false, Some(signature)) => {
                    let committee = u16::try_from(committee).unwrap_or(u16::MAX);
                    self.out.publish(CommitteeAggregate { vote, committee, counts, signature });
                    self.counts.pieces += 1;
                }
                _ => self.counts.unsummed += 1,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_rule_version_4_only_a_boosted_proposer_block_votes_early() {
        // 8.3 from rule version 4: the slot's block on the head chain votes
        // before the deadline only as fork choice's boosted block at rank
        // 0. A backup's block, boosted at rank 1, this node's own among
        // them, waits; so does a block that holds no boost, or one the
        // boost went past. Before rule version 4 any block of the slot on
        // the head chain votes early, the boosted one or not, as before.
        // Must fail: the voter voting early on a backup's block.
        let (p, b) = ([2; 32], [3; 32]);
        assert!(early(true, Some(p), (p, 0)), "the proposer's boosted block");
        assert!(!early(true, Some(b), (b, 1)), "a backup's boosted block waits");
        assert!(!early(true, Some(p), ([0; 32], 0)), "a block with no boost waits");
        assert!(!early(true, Some(p), (b, 1)), "the boost on another block");
        assert!(!early(true, None, (p, 0)), "no block of the slot");
        // Rule version 3: as rc.20, a block of the slot that isn't the
        // boosted one still votes early.
        assert!(early(false, Some(p), ([0; 32], 0)));
        assert!(early(false, Some(b), (p, 0)));
        assert!(!early(false, None, (p, 0)));
    }

    #[test]
    fn at_the_deadline_a_backup_head_waits_for_the_proposers_verdict() {
        // 8.3 from rule version 4: at 17 s the head's block of the slot is
        // the backup's, B. Before a pass judged the inbox from 17 s on, it
        // decides nothing (Pass). After it, the proposer's copy P past the
        // copy check, waiting for its TDH day: wait. P found valid at 20 s:
        // vote P. P invalid: vote the head, B. P still unjudged when the
        // slot ends: vote B. A head that isn't a backup's, or no checked
        // copy, votes the head. Must fail: voting B at 17 s while P's
        // checked copy waits, or P never voted.
        let p = [2; 32];
        assert_eq!(at_deadline(false, true, false, true, None, true), AtDeadline::Pass, "17 s, no pass yet");
        assert_eq!(at_deadline(false, true, true, true, None, true), AtDeadline::Wait, "P in the TDH wait");
        assert_eq!(at_deadline(true, true, true, false, Some(p), true), AtDeadline::Proposer(p), "P valid at 20 s");
        assert_eq!(at_deadline(true, true, true, false, None, true), AtDeadline::Head, "P invalid");
        assert_eq!(at_deadline(true, true, true, true, None, false), AtDeadline::Head, "P unjudged at the slot's end");
        assert_eq!(at_deadline(true, true, true, true, None, true), AtDeadline::Wait, "still waiting");
        assert_eq!(at_deadline(false, false, true, true, None, true), AtDeadline::Head, "the head is no backup's");
        assert_eq!(at_deadline(false, true, true, false, Some(p), true), AtDeadline::Head, "no checked copy at 17 s");
        // A late vote of an ended slot that waited names P when valid.
        assert_eq!(at_deadline(true, true, true, false, Some(p), false), AtDeadline::Proposer(p));
    }

    #[test]
    fn a_forged_proposer_header_holds_no_voter() {
        // 8.3: a header naming the proposer without
        // its signature, in the blocks inbox at 17 s, or waiting for a
        // parent this node lacks, never had the copy check, so it is no
        // checked copy (`Chain::waits_maker` reads the TDH waits, step 7's
        // and the pool's after a copy check, alone). At the deadline the
        // voter waits one pass, which drops the forged copy (its copy check
        // fails), then votes its head, B: no wait to the slot's end. Must
        // fail: the voter counting the inbox's or the pool's unchecked
        // copies, so the forged header holds it until 30 s.
        let forged_counted = true;
        assert_eq!(at_deadline(false, true, false, forged_counted, None, true), AtDeadline::Pass, "one pass");
        assert_eq!(at_deadline(false, true, true, false, None, true), AtDeadline::Head, "after it, B");
    }

    #[test]
    fn from_rule_version_4_its_own_block_counts_only_on_the_head_chain() {
        // The backup's maker made B; its fork choice's head moved to the
        // proposer's P (the boost passed to P). From rule version 4 it
        // votes P, the head chain's block at the slot, not its own B.
        // Before rule version 4 its own block stands, as before. Must
        // fail: a backup's maker voting its own block against its own
        // fork choice.
        let (b, p) = ([3; 32], [2; 32]);
        assert_eq!(slot_block(true, Some(b), Some(p)), Some(p));
        assert_eq!(slot_block(true, Some(b), None), None);
        assert_eq!(slot_block(true, Some(b), Some(b)), Some(b));
        assert_eq!(slot_block(false, Some(b), Some(p)), Some(b));
        assert_eq!(slot_block(false, None, Some(p)), Some(p));
    }

    fn at(now_ms: u64, waited: bool, judged: bool, block: Option<(B32, u8)>, valid: Option<B32>) -> Look {
        Look {
            backup_rules: true,
            deadline_ms: 47_000,
            slot_end_ms: 60_000,
            now_ms,
            waited,
            block,
            boost: ([0; 32], 0),
            judged,
            unjudged: false,
            valid,
        }
    }

    #[test]
    fn a_pass_step_sets_waited_and_its_due_time() {
        // At 17 s with the backup's block B on the head and a checked copy
        // of P unjudged: wait, waited set, due at the slot's end. Before a
        // pass judged the inbox: due at the next pass. Before the deadline
        // with no boost: due at the deadline. Must fail: a voter that
        // never sets waited, or no due time.
        let (b, p) = ([3; 32], [2; 32]);
        let mut l = at(47_000, false, true, Some((b, 1)), None);
        l.unjudged = true;
        assert_eq!(step(&l), Step { waited: true, due_at: Some(60_000), vote: None });
        l.judged = false;
        assert_eq!(step(&l), Step { waited: false, due_at: Some(47_001), vote: None });
        let early_l = Look { now_ms: 46_999, ..at(46_999, false, true, Some((b, 1)), None) };
        assert_eq!(step(&early_l), Step { waited: false, due_at: Some(47_000), vote: None });
        // Waited, P found valid: P.
        let l = at(50_000, true, true, Some((b, 1)), Some(p));
        assert_eq!(step(&l), Step { waited: true, due_at: None, vote: Some(Some(p)) });
    }

    #[test]
    fn a_slot_that_ended_unvoted_is_voted_at_the_first_pass_after() {
        // 8.3, from rule version 4: every look
        // answered Pass, or no look came before the end (a stalled
        // driver): at the first pass from the end it votes the head's
        // block, B. Not waited, P valid and held, B on the head: B, as at
        // the deadline. Waited and P valid: P.
        let (b, p) = ([3; 32], [2; 32]);
        assert_eq!(step(&at(60_000, false, false, Some((b, 1)), None)).vote, Some(None), "after Passes");
        assert_eq!(step(&at(61_500, false, true, Some((b, 1)), None)).vote, Some(None), "no look before");
        assert_eq!(step(&at(60_000, false, true, Some((b, 1)), Some(p))).vote, Some(None), "not waited: B");
        assert_eq!(step(&at(60_000, true, true, Some((b, 1)), Some(p))).vote, Some(Some(p)), "waited: P");
        // Which slots a run votes late: from rule version 4, each own seat
        // slot that ended unvoted while a block may still include its vote
        // (8-slot epochs, voteInclusionEpochs 2, now in epoch 3), the
        // waited one too; never the current slot, a voted one, one past
        // the bound, or one under rule version 3.
        assert!(late_vote_open(true, 2, 3, 2) && !late_vote_open(true, 1, 3, 2), "the bound: epoch 2, not 1");
        assert!(!late_vote_open(false, 3, 3, 2), "rule version 3");
        let voted = BTreeSet::from([20]);
        let open = |s: u64| late_vote_open(s >= 16, s / 8, 3, 2);
        assert_eq!(late_slots([10, 17, 20, 23, 25], &voted, None, 25, open), [17, 23]);
        assert_eq!(late_slots([5, 17], &voted, None, 25, open), [17], "slot 5 past the bound");
        assert_eq!(late_slots([17], &voted, Some(22), 25, open), [17, 22], "the waited slot");
        assert_eq!(late_slots([17], &voted, Some(25), 25, open), [17], "the waited slot not ended");
        assert_eq!(late_slots([], &voted, Some(9), 25, open), Vec::<u64>::new(), "a waited slot past the bound");
        assert!(late_slots([9, 12], &voted, None, 14, |s| late_vote_open(false, s / 8, 1, 2)).is_empty());
    }

    #[test]
    fn of_two_valid_proposer_blocks_the_larger_root() {
        // A double proposal (8.5, kind 2): both blocks valid and held, the
        // vote names the larger root, whatever order the tree gives them;
        // a valid block fork choice dropped counts as none.
        let (lo, hi) = ([1; 32], [9; 32]);
        assert_eq!(proposer_valid(vec![lo, hi], |_| true), Some(hi));
        assert_eq!(proposer_valid(vec![hi, lo], |_| true), Some(hi));
        assert_eq!(proposer_valid(vec![hi, lo], |r| *r == lo), Some(lo));
        assert_eq!(proposer_valid(vec![hi], |_| false), None);
        assert_eq!(proposer_valid(vec![], |_| true), None);
    }
}
