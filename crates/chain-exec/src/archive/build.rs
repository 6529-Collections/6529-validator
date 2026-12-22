//! The records a kept block gives the archive, the anchor's roster and a
//! finalization's final roots.

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;

use super::codec::fits;
use super::{
    ArchiveError, DayRecord, Draw, FinalRoots, Group, GroupVote, Head, KeyRow, Proposer, Record, RosterCopy, RosterRow,
    Slots, Votes, Wide,
};
use crate::awards::Earned;
use crate::consensus::committees::EpochDraw;
use crate::consensus::roster::Fixed;
use crate::consensus::slot::SlotRan;
use crate::consensus::votes::First;
use crate::consensus::RosterEntry;
use crate::settle::{self, Started, Unit};

/// What a kept block gives the archive: its `Applied` parts, as the node's
/// block frame holds them.
#[derive(Clone, Copy, Debug)]
pub struct BlockFacts<'a> {
    pub root: B32,
    pub height: u64,
    pub slot: u64,
    /// The parent's slot: the one-shot form needs it.
    pub parent_slot: u64,
    /// `Applied.proposer`.
    pub proposer: &'a RosterEntry,
    /// `Applied.slot`, slot processing's run, its fixes moved out or not.
    pub slots: &'a SlotRan,
    /// `Applied.fixes`: read after `slots.fixes`, the later of two fixes of
    /// one day winning either way.
    pub fixes: &'a [Fixed],
    /// `Applied.votes.first`.
    pub first: &'a [First],
    /// `Applied.earned`.
    pub earned: &'a Earned,
    /// `Applied.system.settle.start`.
    pub start: Option<&'a Started>,
    /// `Applied.system.settle.chunks.done`.
    pub done: Option<u32>,
    /// `Applied.system.settle.chunks.ran`, where `unpaid` comes from.
    pub units: &'a [settle::Ran],
}

fn facts(why: &'static str) -> ArchiveError {
    ArchiveError::Facts(why)
}

/// The block's records, in the order to append them: a SLOTS for each
/// earlier day its slot processing reached, each with empty `unpaid` and
/// `others`; a VOTES for each day its first-included votes are for; a
/// ROSTER for each day it fixed; a START for each day of the walk it
/// started; then its own day's SLOTS, listing the others in that order.
///
/// Deterministic: two nodes that kept the same block give the same bytes,
/// whether its slot processing ran at once or a gap day at a time.
/// - It rewrites slot processing to the one-shot form. An epoch whose first
///   slot is after `parent_slot`, and whose next epoch starts by `slot`,
///   is a whole entry with no draw, as one run to `slot` makes
///   it (`consensus::slot::advance`). A run a day at a time weighs a day's
///   last epoch slot by slot: its `W_s` add up to the day's W (8.2), and
///   the whole entry's W is their sum.
/// - It keeps one draw per weighed epoch; two different draws of one epoch
///   are an error.
/// - Of two fixes of one day, the later wins (`slot::WithFixed`'s rule).
///
/// Refused (`ArchiveError`): facts execution never makes together, such as
/// weights out of order, an epoch weighed in part, a vote earned with a
/// `w` of 0 or a start whose days and reads differ; and a record past the
/// format's limits.
pub fn of_block(f: &BlockFacts<'_>, sched: &Schedule) -> Result<Vec<Record>, ArchiveError> {
    let day_of = |s: u64| -> Result<u32, ArchiveError> {
        sched.cycle_day(s).and_then(|d| u32::try_from(d).ok()).ok_or(facts("a slot the schedule gives no day"))
    };
    if f.slot <= f.parent_slot {
        return Err(facts("a block whose slot is not after its parent's"));
    }
    let own = day_of(f.slot)?;
    let first_day = day_of(f.parent_slot + 1)?;
    let head = |day: u32| Head { day, root: f.root, height: f.height };

    // SLOTS: one for each day slot processing reached.
    let mut slots: BTreeMap<u32, Slots> =
        (first_day..=own).map(|d| (d, Slots { slot: f.slot, ..Slots::default() })).collect();
    fn on(slots: &mut BTreeMap<u32, Slots>, day: u32) -> Result<&mut Slots, ArchiveError> {
        slots.get_mut(&day).ok_or(facts("slot processing outside the block's slots"))
    }
    let (weights, whole, draws) = one_shot(f, sched)?;
    for (s, w) in weights {
        on(&mut slots, day_of(s)?)?.weights.push((s, w));
    }
    for (e, w) in whole {
        let first = sched.epoch_first_slot(e).ok_or(facts("an epoch the schedule gives no first slot"))?;
        on(&mut slots, day_of(first)?)?.whole.push((e, w));
    }
    for d in draws {
        on(&mut slots, day_of(d.first_slot)?)?.draws.push(draw(&d)?);
    }
    if let Some((x, _)) = f.slots.switch {
        on(&mut slots, day_of(x)?)?.switch = Some(x);
    }

    // VOTES: one for each day the votes are for.
    if f.earned.votes.len() != f.first.len() {
        return Err(facts("an Earned whose votes are not the block's first-included votes"));
    }
    // By day: each slot's group, and the wide votes.
    type DayVotes = (BTreeMap<u64, Vec<GroupVote>>, Vec<Wide>);
    let mut votes: BTreeMap<u32, DayVotes> = BTreeMap::new();
    for (v, earned) in f.first.iter().zip(&f.earned.votes) {
        let index = u16::try_from(v.index).map_err(|_| facts("a roster index past 16 bits"))?;
        let (groups, wide) = votes.entry(day_of(v.slot)?).or_default();
        let earned = earned.is_some();
        if v.w == 0 {
            if earned {
                return Err(facts("a vote earned with a w of 0"));
            }
            groups.entry(v.slot).or_default().push(GroupVote { index, flags: 0 });
        } else if v.w == v.weight {
            let flags = GroupVote::COUNTED | if earned { GroupVote::EARNED } else { 0 };
            groups.entry(v.slot).or_default().push(GroupVote { index, flags });
        } else {
            wide.push(Wide { slot: v.slot, index, w: v.w, earned });
        }
    }

    // ROSTER: the last fix of each day.
    let mut fixed: BTreeMap<u32, &Fixed> = BTreeMap::new();
    for fx in f.slots.fixes.iter().chain(f.fixes) {
        fixed.insert(fx.day, fx);
    }

    let mut out = Vec::new();
    let own_slots = slots.remove(&own).ok_or(facts("no SLOTS for the block's own day"))?;
    out.extend(slots.into_iter().map(|(d, s)| Record::Slots(head(d), s)));
    for (d, (groups, wide)) in votes {
        let groups = groups.into_iter().map(|(slot, votes)| Group { slot, votes }).collect();
        out.push(Record::Votes(head(d), Votes { groups, wide }));
    }
    out.extend(fixed.values().map(|fx| of_fix(f.root, f.height, fx)));
    if let Some(st) = f.start {
        out.extend(start(st)?.into_iter().map(|(d, r)| Record::Start(head(d), r)));
    }
    let others = out.iter().map(|r| (r.kind(), r.head().day)).collect();
    let own_slots = Slots {
        proposer: Some(Proposer { key_id: f.proposer.key_id, credited: f.earned.proposer.is_some() }),
        done: f.done,
        unpaid: unpaid(f.units),
        others,
        ..own_slots
    };
    out.push(Record::Slots(head(own), own_slots));
    if !out.iter().all(fits) {
        return Err(facts("a record past the format's limits"));
    }
    Ok(out)
}

/// Slot processing's weights, whole epochs and draws in the one-shot form
/// (`of_block`), each ascending.
#[allow(clippy::type_complexity)]
fn one_shot(
    f: &BlockFacts<'_>,
    sched: &Schedule,
) -> Result<(Vec<(u64, u64)>, Vec<(u64, u64)>, Vec<EpochDraw>), ArchiveError> {
    let ran = f.slots;
    let epoch = |s: u64| sched.epoch(s).ok_or(facts("a slot the schedule gives no epoch"));
    let first = |e: u64| sched.epoch_first_slot(e).ok_or(facts("an epoch the schedule gives no first slot"));
    let mut prev = f.parent_slot;
    let mut by_epoch: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for &(s, w) in &ran.weights {
        if s <= prev || s > f.slot {
            return Err(facts("slot processing's weights out of order or outside the block's slots"));
        }
        prev = s;
        by_epoch.entry(epoch(s)?).or_default().push((s, w));
    }
    let mut whole: BTreeMap<u64, u64> = BTreeMap::new();
    for &(e, w) in &ran.whole {
        if whole.insert(e, w).is_some() {
            return Err(facts("an epoch whole twice"));
        }
    }
    let (mut weights, mut weighed, mut made_whole) = (Vec::new(), BTreeSet::new(), BTreeSet::new());
    for (e, ws) in by_epoch {
        let (start, next) = (first(e)?, first(e.checked_add(1).ok_or(facts("an epoch past u64"))?)?);
        // Epoch 0 starts at the anchor's slot, which no block's parent
        // precedes, so it is never whole (8.2: its slot 0 counts 0).
        let is_whole = start > f.parent_slot && next <= f.slot;
        if whole.contains_key(&e) {
            return Err(facts("an epoch both weighed and whole"));
        }
        if !is_whole {
            weights.extend(ws);
            weighed.insert(e);
            continue;
        }
        // Every slot of the epoch, each once and ascending.
        if ws.len() as u64 != next - start {
            return Err(facts("an epoch weighed in part"));
        }
        let w = ws.iter().try_fold(0u64, |a, (_, w)| a.checked_add(*w)).ok_or(facts("an epoch's W past u64"))?;
        whole.insert(e, w);
        made_whole.insert(e);
    }
    let mut draws: BTreeMap<u64, EpochDraw> = BTreeMap::new();
    for d in &ran.draws {
        match draws.get(&d.epoch) {
            Some(x) if x != d => return Err(facts("two different draws of one epoch")),
            Some(_) => {}
            None => {
                draws.insert(d.epoch, *d);
            }
        }
    }
    // The draws of the epochs made whole here go; each weighed epoch keeps
    // one.
    draws.retain(|e, _| !made_whole.contains(e));
    if !draws.keys().copied().eq(weighed.iter().copied()) {
        return Err(facts("a weighed epoch with no draw, or a draw with no weights"));
    }
    Ok((weights, whole.into_iter().collect(), draws.into_values().collect()))
}

fn draw(d: &EpochDraw) -> Result<Draw, ArchiveError> {
    let n = u16::try_from(d.n).map_err(|_| facts("a draw's roster past 16 bits"))?;
    let k = u16::try_from(d.k).map_err(|_| facts("a draw's committees past 16 bits"))?;
    Ok(Draw { epoch: d.epoch, first_slot: d.first_slot, slots_per_epoch: d.slots_per_epoch, n, k, seed: d.seed })
}

/// Each Settled unit of `ran`, in the walk's order, an exact fold's read
/// inside it (`Unit::Exact`'s `dest`, a Settled, as the index's settled
/// rows flatten it). Folded, Passed and LeftUnsettled units carry no award.
fn settled(ran: &[settle::Ran], each: &mut dyn FnMut(&Unit)) {
    fn walk(u: &Unit, each: &mut dyn FnMut(&Unit)) {
        match u {
            Unit::Settled { .. } => each(u),
            Unit::Exact { dest, fold, passed } => {
                for x in dest.iter().chain(Some(fold)).chain(passed.iter()) {
                    walk(x, each);
                }
            }
            Unit::Folded { .. } | Unit::Passed { .. } | Unit::LeftUnsettled { .. } => {}
        }
    }
    for u in ran.iter().flat_map(|r| &r.units) {
        walk(u, each);
    }
}

/// Each (day, key) a Settled unit read at a step above 0, ascending.
pub(crate) fn unpaid(ran: &[settle::Ran]) -> Vec<(u32, B32)> {
    let mut out = BTreeSet::new();
    settled(ran, &mut |u| {
        if let Unit::Settled { key_id, days, .. } = u {
            out.extend(days.iter().filter(|d| d.step > 0).map(|d| (d.day, *key_id)));
        }
    });
    out.into_iter().collect()
}

/// What a walk's units paid: `(account, key, parts)` for each Settled unit
/// of `ran`, in the walk's order, an exact fold's included as `unpaid`
/// reads them. `check_walk`'s units when they come from a replay (the
/// backfill's `walk` 1) or from a block's `Applied`, not the index.
pub fn paid_units(ran: &[settle::Ran]) -> Vec<(B32, B32, settle::AwardParts)> {
    let mut out = Vec::new();
    settled(ran, &mut |u| {
        if let Unit::Settled { account, key_id, parts, .. } = u {
            out.push((*account, *key_id, *parts));
        }
    });
    out
}

/// A walk's START days, each with its day: its `days` and `read` side by
/// side.
pub(crate) fn start(st: &Started) -> Result<Vec<(u32, DayRecord)>, ArchiveError> {
    if st.days.len() != st.read.len() {
        return Err(facts("a start whose days and reads differ"));
    }
    st.days
        .iter()
        .zip(&st.read)
        .map(|(ds, rd)| {
            if ds.day != rd.day {
                return Err(facts("a start whose days and reads differ"));
            }
            let keys = rd
                .keys
                .iter()
                .map(|k| KeyRow {
                    key_id: k.key_id,
                    account: k.account,
                    index: k.index,
                    blocks: k.blocks,
                    votes: k.votes,
                    incident: k.incident,
                })
                .collect();
            let r = DayRecord {
                walk_first: st.day,
                walk_last: st.last_day,
                currency: st.currency,
                issuance: ds.issuance,
                returned: ds.returned,
                slots: rd.slots,
                vote_total: rd.vote_total,
                issued_before: ds.issued_before,
                pool_before: ds.pool_before,
                paid_issue: ds.paid_issue,
                paid_return: ds.paid_return,
                splits: ds.splits,
                keys,
            };
            Ok((ds.day, r))
        })
        .collect()
}

/// A fix's roster as a ROSTER record of `fix.day`, from the block at
/// `root` and `height`. The anchor's roster (day N0), which no block's
/// fixes carry, comes from the release's genesis files at the anchor's
/// root and height 0.
pub fn of_fix(root: B32, height: u64, fix: &Fixed) -> Record {
    let entries = fix
        .entries
        .iter()
        .map(|e| {
            let mut code = [0u8; 4];
            code.copy_from_slice(&e.pubkey[44..]);
            let flags = if e.first { RosterRow::FIRST } else { 0 } | if e.active { RosterRow::ACTIVE } else { 0 };
            RosterRow { key_id: e.key_id, account: e.account, weight: e.weight, code, flags }
        })
        .collect();
    let copy =
        RosterCopy { roster_root: fix.record.roster_root, w: fix.record.w, accounts: fix.record.accounts, entries };
    Record::Roster(Head { day: fix.day, root, height }, copy)
}

/// A finalization's FINAL records: `finalized`, each final root with its
/// height and day, as the finalization gives them, one record for each day
/// they fall in, ascending, each record's roots ascending by height. The
/// header carries the finalization's final block. `contiguous_to` is the
/// writer's before the call: every height from 0 to it has a FINAL root.
/// Each record's `contiguous_to` is that, run on through the record's
/// heights and the earlier records' (the roots of one chain rise with
/// their days). The same call over roots walked from the store fills a
/// gap; the anchor's root goes in at height 0 with `contiguous_to` 0.
pub fn of_final(final_root: B32, final_height: u64, finalized: &[(B32, u64, u32)], contiguous_to: u64) -> Vec<Record> {
    let mut by_day: BTreeMap<u32, BTreeSet<(u64, B32)>> = BTreeMap::new();
    for &(root, h, d) in finalized {
        by_day.entry(d).or_default().insert((h, root));
    }
    let mut run = contiguous_to;
    by_day
        .into_iter()
        .map(|(day, roots)| {
            for &(h, _) in &roots {
                if Some(h) == run.checked_add(1) {
                    run = h;
                }
            }
            let head = Head { day, root: final_root, height: final_height };
            Record::Final(head, FinalRoots { roots: roots.into_iter().collect(), contiguous_to: run })
        })
        .collect()
}
