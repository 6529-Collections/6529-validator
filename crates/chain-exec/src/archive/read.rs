//! Reading the archive: the final chain from FINAL records, what a day's
//! coverage lacks, the verdict in force, and a day's figures from its
//! records. The node's routes take every figure from here, so they build
//! no split of their own.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use chain_econ::arith::mul_div;
use chain_econ::daily;
use chain_tx::hash::B32;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::Schedule;

use super::{kind, ArchiveError, DayRecord, Draw, FinalRoots, Head, RosterCopy, Slots, Verdict};
use crate::error::ExecError;
use crate::settle::{self, AwardParts, KeyRead, SlotClock};

// ------------------------------------------------------ the final chain

/// FINAL records read together: each height's final root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FinalChain {
    roots: BTreeMap<u64, B32>,
}

/// Two roots recorded final at one height: damage, which queues the day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Damage {
    pub height: u64,
    pub roots: [B32; 2],
}

/// FINAL records read together, a union by height: a repair's repeats
/// agree with the first, and a height with two roots is damage.
pub fn final_chain(records: &[&FinalRoots]) -> Result<FinalChain, Damage> {
    let mut roots = BTreeMap::new();
    for &(h, r) in records.iter().flat_map(|f| &f.roots) {
        if let Some(x) = roots.insert(h, r) {
            if x != r {
                return Err(Damage { height: h, roots: [x, r] });
            }
        }
    }
    Ok(FinalChain { roots })
}

impl FinalChain {
    /// The highest height h such that every height from 0 to h has its
    /// root; None when height 0, the anchor's, has none.
    pub fn contiguous_to(&self) -> Option<u64> {
        let mut to = None;
        for (i, &h) in self.roots.keys().enumerate() {
            if h != i as u64 {
                break;
            }
            to = Some(h);
        }
        to
    }

    /// Some(true) when `root` is final at `height`, Some(false) when
    /// another root is, None when the records hold no root there ("not
    /// recorded", never absent).
    pub fn is_final(&self, height: u64, root: &B32) -> Option<bool> {
        self.roots.get(&height).map(|r| r == root)
    }

    /// The root final at `height`, if recorded.
    pub fn root(&self, height: u64) -> Option<&B32> {
        self.roots.get(&height)
    }
}

// --------------------------------------------- coverage and verdicts

/// What the archive lacks for the final blocks of day `e`: `(kind, root,
/// day)` for each final root with no own-day SLOTS among `slots`, and for
/// each record a final block's own-day SLOTS lists in `others` that `has`
/// doesn't find, in whichever day's log it belongs. `final_roots` are the
/// final blocks of day `e` with their heights; `slots` the SLOTS records
/// of `e`'s log with their headers, of which the ones with a proposer
/// are own-day. Empty when nothing is missing. `has` looks a key up across
/// days' logs: the node keeps the lookup.
pub fn missing(
    e: u32,
    final_roots: &[(B32, u64)],
    slots: &[(&Head, &Slots)],
    has: &dyn Fn(u8, &B32, u32) -> bool,
) -> Vec<(u8, B32, u32)> {
    let own: BTreeMap<B32, &Slots> =
        slots.iter().filter(|(h, s)| h.day == e && s.proposer.is_some()).map(|(h, s)| (h.root, *s)).collect();
    let mut out = Vec::new();
    for (root, _) in final_roots {
        match own.get(root) {
            None => out.push((kind::SLOTS, *root, e)),
            Some(s) => out.extend(s.others.iter().filter(|(k, d)| !has(*k, root, *d)).map(|&(k, d)| (k, *root, d))),
        }
    }
    out
}

/// The days whose blocks write records about day `d`: `d - 1`, whose fix
/// makes d's roster, to `end_day`, the day of the block that finished d's
/// walk, or of the block that ran the switch for a day the switch stopped
/// or closed. A verdict on `d` needs `missing` clean on each. Never ends
/// before `d`.
pub fn writers_of(d: u32, end_day: u32) -> RangeInclusive<u32> {
    d.saturating_sub(1)..=end_day.max(d)
}

/// The verdict in force for a day, its CHECKED with the highest `seq`,
/// whatever its header; of two with one `seq`, which the one writer never
/// makes, the later in the log. None for a day with no verdict.
pub fn in_force<'a>(records: &[&'a Verdict]) -> Option<&'a Verdict> {
    records.iter().copied().max_by_key(|v| v.seq)
}

// ---------------------------------------------------- a day's figures

fn record(e: ExecError) -> ArchiveError {
    match e {
        ExecError::Invariant(why) => ArchiveError::Record(why),
        _ => ArchiveError::Record("a share its day's split refuses"),
    }
}

fn sum_past() -> ArchiveError {
    ArchiveError::Record("a sum past u128")
}

/// `keys[i]`'s four shares of the day, from the cut START stores:
/// execution's own `settle::shares`, so a page shows what the unit pays
/// (an unpaid day aside, `unpaid_shares`). All 0 for a key whose incident
/// step is above 0.
pub fn shares(day: &DayRecord, i: usize) -> Result<AwardParts, ArchiveError> {
    let k = day.keys.get(i).ok_or(ArchiveError::Record("a key past its day's list"))?;
    let ds = daily::DayStart { splits: day.splits, ..daily::DayStart::default() };
    let kr = KeyRead {
        key_id: k.key_id,
        account: k.account,
        index: k.index,
        blocks: k.blocks,
        votes: k.votes,
        incident: k.incident,
    };
    settle::shares(&ds, &kr).map_err(record)
}

/// The unpaid pairs of a walk: the union of its own-day SLOTS' `unpaid`
/// lists. A pair is unpaid when START's `incident` for it is 0; for any
/// other, `shares` is 0 anyway.
pub fn unpaid_set(slots: &[&Slots]) -> BTreeSet<(u32, B32)> {
    slots.iter().flat_map(|s| s.unpaid.iter().copied()).collect()
}

/// The issue and return parts of a walk's unpaid pairs: each (day, key)
/// of `unpaid` among `days` (each START day with its day) at its `shares`.
/// What the walk issued is its days' `paid_issue` less the first; what
/// left FORFEIT_POOL for its keys is their `paid_return` less the second.
pub fn unpaid_shares(days: &[(u32, &DayRecord)], unpaid: &BTreeSet<(u32, B32)>) -> Result<(u128, u128), ArchiveError> {
    let (mut issue, mut back) = (0u128, 0u128);
    for &(d, r) in days {
        for (i, k) in r.keys.iter().enumerate() {
            if unpaid.contains(&(d, k.key_id)) {
                let x = shares(r, i)?;
                issue = issue.checked_add(x.proposer_issued + x.voter_issued).ok_or_else(sum_past)?;
                back = back.checked_add(x.proposer_returned + x.voter_returned).ok_or_else(sum_past)?;
            }
        }
    }
    Ok((issue, back))
}

/// What a day did not issue, and what of its Q stayed in FORFEIT_POOL.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NotIssued {
    /// D_p less what the cut gave the keys: empty slots, and the blocks of
    /// keys an incident excluded.
    pub blocks: u128,
    /// D_v less what the cut gave the keys: votes not in, and the votes of
    /// keys an incident excluded.
    pub votes: u128,
    /// The day's unpaid issue: what the cut gave keys whose unit then paid
    /// none of it (`unpaid_shares`).
    pub unpaid: u128,
    /// Q less what the keys were paid: it stays in FORFEIT_POOL.
    pub returns_kept: u128,
}

/// Day `d`'s `NotIssued` from its START and the walk's unpaid pairs. `D`
/// less what the keys were paid, `issuance - (paid_issue - unpaid)`, is
/// `blocks + votes + unpaid`.
pub fn not_issued(d: u32, day: &DayRecord, unpaid: &BTreeSet<(u32, B32)>) -> Result<NotIssued, ArchiveError> {
    let (mut cut, mut lost) = (AwardParts::default(), AwardParts::default());
    // `cut`: what the cut gave every key; `lost`: the unpaid ones' part.
    for (i, k) in day.keys.iter().enumerate() {
        let x = shares(day, i)?;
        add(&mut cut, &x)?;
        if unpaid.contains(&(d, k.key_id)) {
            add(&mut lost, &x)?;
        }
    }
    let over = || ArchiveError::Record("a day whose keys take more than its split");
    let sp = &day.splits;
    let paid_back = (cut.proposer_returned + cut.voter_returned)
        .checked_sub(lost.proposer_returned + lost.voter_returned)
        .ok_or_else(over)?;
    Ok(NotIssued {
        blocks: sp.proposer_issue.amount.checked_sub(cut.proposer_issued).ok_or_else(over)?,
        votes: sp.voter_issue.amount.checked_sub(cut.voter_issued).ok_or_else(over)?,
        unpaid: lost.proposer_issued + lost.voter_issued,
        returns_kept: day.returned.checked_sub(paid_back).ok_or_else(over)?,
    })
}

fn add(into: &mut AwardParts, x: &AwardParts) -> Result<(), ArchiveError> {
    let f = |a: u128, b: u128| a.checked_add(b).ok_or_else(sum_past);
    *into = AwardParts {
        proposer_issued: f(into.proposer_issued, x.proposer_issued)?,
        voter_issued: f(into.voter_issued, x.voter_issued)?,
        proposer_returned: f(into.proposer_returned, x.proposer_returned)?,
        voter_returned: f(into.voter_returned, x.voter_returned)?,
    };
    Ok(())
}

/// The schedule's clock as the settle reads it (`settle::step`).
fn with_clock<T>(sched: &Schedule, f: impl FnOnce(&SlotClock<'_>) -> T) -> Option<T> {
    let t0_ms = sched.slot_start_ms(0)?;
    let epoch = |x: u64| sched.epoch(x).unwrap_or(u64::MAX);
    let slot_at = |t: u64| sched.slot_at_ms(t).unwrap_or(0);
    Some(f(&SlotClock { epoch: &epoch, slot_at_ms: &slot_at, t0_ms }))
}

/// T_p: day `day`'s slots, from the later of its start and T0 to its end,
/// as the settle's start counts them (`settle::day_slots`). None for a
/// schedule with no slot 0.
pub fn day_slots(sched: &Schedule, day: u32) -> Option<u128> {
    with_clock(sched, |c| settle::day_slots(c, day))
}

/// T_v at day `day`'s end, from its ROSTER: its epochs x W, a day being
/// whole epochs under one rule set (8.2, the draft rules
/// lines 38215 and 39595), less W_0 on the day that holds slot 0, whose
/// committees cast no vote. W_0 is the weight of slot 0's committees in the
/// epoch 0 draw, `epoch0`. None when the schedule doesn't reach the day, or
/// on slot 0's day without the epoch 0 draw or with a member past the
/// roster.
pub fn vote_total_at_end(sched: &Schedule, day: u32, roster: &RosterCopy, epoch0: Option<&Draw>) -> Option<u128> {
    let t0 = sched.slot_start_ms(0)?;
    let from = (u64::from(day) * DAY_MS).max(t0);
    let end = (u64::from(day) + 1) * DAY_MS;
    if end <= from {
        return Some(0);
    }
    let (first, next) = (sched.slot_at_ms(from)?, sched.slot_at_ms(end)?);
    let (e1, e2) = (sched.epoch(first)?, sched.epoch(next.checked_sub(1)?)?);
    let total = u128::from(e2.checked_sub(e1)? + 1) * u128::from(roster.w);
    if first != 0 {
        return Some(total);
    }
    let d = epoch0.filter(|d| d.epoch == 0)?;
    let slot0 = d.epoch_draw(day).committees().into_iter().next()?;
    let w0 = slot0
        .iter()
        .flatten()
        .map(|&i| roster.entries.get(i as usize).map(|e| u128::from(e.weight)))
        .sum::<Option<u128>>()?;
    total.checked_sub(w0)
}

/// A day's rates, so a page never builds an AwardSplit: D and its halves,
/// T_p and T_v.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rates {
    pub d: u128,
    pub d_p: u128,
    pub d_v: u128,
    pub t_p: u128,
    pub t_v: u128,
}

impl Rates {
    /// A settled day's, from its START.
    pub fn of_day(day: &DayRecord) -> Rates {
        Rates {
            d: day.issuance,
            d_p: day.splits.proposer_issue.amount,
            d_v: day.splits.voter_issue.amount,
            t_p: day.slots,
            t_v: day.vote_total,
        }
    }

    /// An open day's: D from issuanceStartDay and `issued` now (7.1, exact
    /// while the day's D is below the cap's room), halved at
    /// `proposerShareBps` as the start halves it, under the rule set in
    /// force at the day's first slot; T_p from `day_slots`; T_v from
    /// `vote_total_at_end`. Q is left out until the start. D is 0 before
    /// issuanceStartDay.
    pub fn open(sched: &Schedule, day: u32, issued: u128, roster: &RosterCopy, epoch0: Option<&Draw>) -> Option<Rates> {
        let t0 = sched.slot_start_ms(0)?;
        let rules = sched.rules_at(sched.slot_at_ms((u64::from(day) * DAY_MS).max(t0))?)?;
        let d = match daily::issuance(rules.issuance_start_day, day, issued) {
            Ok(d) => d,
            Err(chain_econ::Error::BeforeIssuance) => 0,
            Err(_) => return None,
        };
        let (d_p, d_v) = daily::halves(d, rules.proposer_share_bps).ok()?;
        let t_v = vote_total_at_end(sched, day, roster, epoch0)?;
        Some(Rates { d, d_p, d_v, t_p: day_slots(sched, day)?, t_v })
    }

    /// One block's part: floor(D_p / T_p), 0 with no slots.
    pub fn per_block(&self) -> u128 {
        self.d_p.checked_div(self.t_p).unwrap_or(0)
    }

    /// One vote's part at weight `w`: floor(D_v x w / T_v), 0 with no vote
    /// total. A `w` above T_v, which no vote has, saturates.
    pub fn per_vote(&self, w: u128) -> u128 {
        match self.t_v {
            0 => 0,
            t => mul_div(self.d_v, w, t).unwrap_or(u128::MAX),
        }
    }
}
