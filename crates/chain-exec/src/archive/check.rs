//! The checks: a day's records held to each other and to the schedule
//! (`check_day`), a walk's START to what its units paid (`check_walk`),
//! and the walks' issue to Asset.issued (`check_issued`). Each takes the
//! records of the read's chain only, and gives Ok or the first mismatch,
//! named.

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::hash::{hex, B32};
use chain_tx::schedule::Schedule;

use super::read::{day_slots, shares, unpaid_shares, vote_total_at_end};
use super::{ArchiveError, DayRecord, GroupVote, RosterCopy, Slots, Votes};
use crate::settle::AwardParts;

/// The first thing a check found that doesn't hold: the check, and what.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mismatch {
    pub check: &'static str,
    pub what: String,
}

impl core::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.check, self.what)
    }
}

fn short(k: &B32) -> String {
    hex(&k[..4])
}

/// Day `d`'s records held to each other and to the schedule: `day` its
/// START, `slots` and `votes` its SLOTS and VOTES records on the read's
/// chain (every block's, a gap's included), `roster` its ROSTER.
/// - START's T_p is `day_slots`.
/// - Each weighed slot's W_s is the roster weight of the committees its
///   SLOTS' draw puts in the slot; each whole epoch's W is the roster's W.
///   Their sum is START's T_v, and so is `vote_total_at_end`.
/// - Each key's credited blocks in SLOTS and earned w in VOTES are START's
///   `blocks` and `votes`, and no other key earned. On a day rule version
///   5's award rule covers (`settle::covers_day`), START's (0, 0) is a key
///   that attested no root: the start forfeited what it earned.
/// - START's `paid_issue` and `paid_return` are what its cut gives its keys
///   (`shares`).
pub fn check_day(
    sched: &Schedule,
    d: u32,
    day: &DayRecord,
    slots: &[&Slots],
    votes: &[&Votes],
    roster: &RosterCopy,
) -> Result<(), Mismatch> {
    let bad = |what: String| Mismatch { check: "check_day", what };
    let t_p = day_slots(sched, d).ok_or_else(|| bad(format!("day {d}: a day the schedule doesn't reach")))?;
    if day.slots != t_p {
        return Err(bad(format!("day {d}: START's T_p {} but the day has {t_p} slots", day.slots)));
    }
    let weight = |i: u16| roster.entries.get(usize::from(i)).map(|e| (e.key_id, e.weight));
    let (mut t_v, mut epoch0) = (0u128, None);
    for s in slots {
        // Each draw's committees, cut once.
        let mut drawn = BTreeMap::new();
        for dr in &s.draws {
            if usize::from(dr.n) != roster.entries.len() {
                return Err(bad(format!(
                    "day {d}: epoch {}'s draw over {} keys, the roster's {}",
                    dr.epoch,
                    dr.n,
                    roster.entries.len()
                )));
            }
            if dr.epoch == 0 {
                epoch0 = Some(*dr);
            }
            drawn.insert(dr.epoch, (dr.first_slot, dr.epoch_draw(d).committees()));
        }
        for &(x, w_s) in &s.weights {
            let e = sched.epoch(x).ok_or_else(|| bad(format!("day {d}: slot {x} past the schedule")))?;
            let (first, c) = drawn.get(&e).ok_or_else(|| bad(format!("day {d}: slot {x} weighed with no draw")))?;
            let at = x.checked_sub(*first).and_then(|j| c.get(j as usize));
            let members = at.ok_or_else(|| bad(format!("day {d}: slot {x} outside its draw")))?;
            // A weighed slot is never slot 0, whose committees cast no vote:
            // of_block refuses weights at or before the parent's slot.
            let mut due = 0u64;
            for &i in members.iter().flatten() {
                let w = u16::try_from(i).ok().and_then(weight).map(|x| x.1);
                due += w.ok_or_else(|| bad(format!("day {d}: slot {x}'s member {i} past the roster")))?;
            }
            if due != w_s {
                return Err(bad(format!("day {d}: slot {x}'s W_s {w_s} but its committees weigh {due}")));
            }
            t_v += u128::from(w_s);
        }
        for &(e, w) in &s.whole {
            if w != roster.w {
                return Err(bad(format!("day {d}: whole epoch {e}'s W {w} but the roster's {}", roster.w)));
            }
            t_v += u128::from(w);
        }
    }
    if t_v != day.vote_total {
        return Err(bad(format!("day {d}: START's T_v {} but its slots weigh {t_v}", day.vote_total)));
    }
    let at_end = vote_total_at_end(sched, d, roster, epoch0.as_ref())
        .ok_or_else(|| bad(format!("day {d}: no vote total at the day's end (slot 0's day with no epoch 0 draw)")))?;
    if at_end != day.vote_total {
        return Err(bad(format!("day {d}: START's T_v {} but the roster gives {at_end}", day.vote_total)));
    }
    // Each key's credited blocks and earned w.
    let mut blocks: BTreeMap<B32, u32> = BTreeMap::new();
    for p in slots.iter().filter_map(|s| s.proposer.filter(|p| p.credited)) {
        *blocks.entry(p.key_id).or_default() += 1;
    }
    let mut earned: BTreeMap<B32, u128> = BTreeMap::new();
    for v in votes {
        for g in &v.groups {
            for x in g.votes.iter().filter(|x| x.flags & GroupVote::EARNED != 0) {
                let (k, w) = weight(x.index)
                    .ok_or_else(|| bad(format!("day {d}: a vote's index {} past the roster", x.index)))?;
                *earned.entry(k).or_default() += u128::from(w);
            }
        }
        for x in v.wide.iter().filter(|x| x.earned) {
            let (k, _) =
                weight(x.index).ok_or_else(|| bad(format!("day {d}: a vote's index {} past the roster", x.index)))?;
            *earned.entry(k).or_default() += u128::from(x.w);
        }
    }
    // Rule version 5's award rule (OWNER-4): on a day it covers, the start
    // set a key's weights to 0 when it attested no root of the day, so
    // START holds (0, 0) for a key that earned in SLOTS and VOTES. No
    // KeyDay holds (0, 0) otherwise: a key's first weight writes it.
    let covered = crate::settle::covers_day(sched, d);
    for k in &day.keys {
        let got = (blocks.remove(&k.key_id).unwrap_or(0), earned.remove(&k.key_id).unwrap_or(0));
        let forfeited = covered && (k.blocks, k.votes) == (0, 0);
        if got != (k.blocks, k.votes) && !forfeited {
            let key = short(&k.key_id);
            return Err(bad(format!(
                "day {d}: key {key}'s blocks and w {got:?} in SLOTS and VOTES, START's ({}, {})",
                k.blocks, k.votes
            )));
        }
    }
    if let Some(k) = blocks.keys().chain(earned.keys()).next() {
        return Err(bad(format!("day {d}: key {} earned in SLOTS or VOTES, not in START", short(k))));
    }
    // START's paid sums are its cut's.
    let (mut issue, mut back) = (0u128, 0u128);
    for i in 0..day.keys.len() {
        let x = shares(day, i).map_err(|e| from(bad, e))?;
        issue += x.proposer_issued + x.voter_issued;
        back += x.proposer_returned + x.voter_returned;
    }
    if (issue, back) != (day.paid_issue, day.paid_return) {
        return Err(bad(format!(
            "day {d}: START's paid ({}, {}) but its cut gives ({issue}, {back})",
            day.paid_issue, day.paid_return
        )));
    }
    Ok(())
}

fn from(bad: impl Fn(String) -> Mismatch, e: ArchiveError) -> Mismatch {
    bad(e.to_string())
}

/// A walk's START days, each with its day, and its unpaid pairs
/// (`unpaid_set`).
#[derive(Clone, Copy, Debug)]
pub struct Walk<'a> {
    pub days: &'a [(u32, &'a DayRecord)],
    pub unpaid: &'a BTreeSet<(u32, B32)>,
}

/// The walk's START days are its days, each once, in order.
fn walk_days(check: &'static str, days: &[(u32, &DayRecord)]) -> Result<(), Mismatch> {
    let bad = |what: String| Mismatch { check, what };
    let Some((_, r)) = days.first() else { return Err(bad("a walk with no START days".into())) };
    let (first, last) = (r.walk_first, r.walk_last);
    let whole = last >= first && days.len() as u64 == u64::from(last - first) + 1;
    let each = days.iter().enumerate().all(|(i, (d, x))| {
        u64::from(*d) == u64::from(first) + i as u64 && (x.walk_first, x.walk_last) == (first, last)
    });
    if !(whole && each) {
        return Err(bad(format!("the walk {first} to {last}'s START days aren't its days, each once, in order")));
    }
    Ok(())
}

/// A walk's START against what its units paid: per (account, key), its
/// `shares` summed over the walk's days, its unpaid pairs left out, must be
/// what its Settled units paid together. `days` are the walk's START
/// days, each with its day; `unpaid` its own-day SLOTS' pairs
/// (`unpaid_set`); `units` each Settled unit's `(account, key, parts)` in
/// the walk's blocks, an exact fold's flattened (`paid_units`, or the
/// index's Settled rows). The account is the KeyDay's, START's.
pub fn check_walk(
    days: &[(u32, &DayRecord)],
    unpaid: &BTreeSet<(u32, B32)>,
    units: &[(B32, B32, AwardParts)],
) -> Result<(), Mismatch> {
    let bad = |what: String| Mismatch { check: "check_walk", what };
    walk_days("check_walk", days)?;
    let sum = |m: &mut BTreeMap<(B32, B32), AwardParts>, at: (B32, B32), x: &AwardParts| -> Result<(), Mismatch> {
        let p = m.entry(at).or_default();
        let f = |a: u128, b: u128| a.checked_add(b).ok_or_else(|| bad("a sum past u128".into()));
        *p = AwardParts {
            proposer_issued: f(p.proposer_issued, x.proposer_issued)?,
            voter_issued: f(p.voter_issued, x.voter_issued)?,
            proposer_returned: f(p.proposer_returned, x.proposer_returned)?,
            voter_returned: f(p.voter_returned, x.voter_returned)?,
        };
        Ok(())
    };
    let mut want = BTreeMap::new();
    for &(d, r) in days {
        for (i, k) in r.keys.iter().enumerate() {
            if !unpaid.contains(&(d, k.key_id)) {
                sum(&mut want, (k.account, k.key_id), &shares(r, i).map_err(|e| from(bad, e))?)?;
            }
        }
    }
    let mut got = BTreeMap::new();
    for (a, k, x) in units {
        sum(&mut got, (*a, *k), x)?;
    }
    let zero = AwardParts::default();
    want.retain(|_, x| *x != zero);
    got.retain(|_, x| *x != zero);
    if want != got {
        let at = want.keys().chain(got.keys()).find(|k| want.get(k) != got.get(k)).copied().unwrap_or_default();
        return Err(bad(format!(
            "account {} key {}: START's shares {:?} but its units paid {:?}",
            short(&at.0),
            short(&at.1),
            want.get(&at).copied().unwrap_or_default(),
            got.get(&at).copied().unwrap_or_default()
        )));
    }
    Ok(())
}

/// What a walk issued: its days' `paid_issue` less its unpaid issue.
fn issued_by(w: &Walk<'_>) -> Result<u128, Mismatch> {
    let bad = |what: String| Mismatch { check: "check_issued", what };
    let paid = w.days.iter().try_fold(0u128, |a, (_, r)| a.checked_add(r.paid_issue));
    let paid = paid.ok_or_else(|| bad("a sum past u128".into()))?;
    let (lost, _) = unpaid_shares(w.days, w.unpaid).map_err(|e| from(bad, e))?;
    paid.checked_sub(lost).ok_or_else(|| bad("a walk whose unpaid issue passes its paid issue".into()))
}

/// The walks' issue linked to Asset.issued, `walks` in their order.
/// - Each walk's first-day `issued_before` is the walk before's plus what
///   that walk issued (`paid_issue` less the unpaid issue), when the two
///   settle one currency.
/// - A walk in another currency than the walk before is the first after
///   the switch to $6529, whose `issued` starts at 0 (3.6, `settle::issued`):
///   its `issued_before` must be 0.
/// - `before_first`, when given, is what the first walk's must be:
///   Asset.issued in the anchor state for the chain's first walk.
/// - `issued_now`, when given, is `(currency, Asset[currency].issued)` in the
///   finalized state: the last walk settles that currency, and its
///   `issued_before` plus what it issued is that `issued`. Pass it only when
///   that walk is the newest whose START is final and no walk is under way
///   in the finalized state, with the last walk's START `currency`, never
///   `currencyAsset` read alone: finality can pass the switch's slot while
///   the newest final walk is still $fake6529's.
pub fn check_issued(
    walks: &[Walk<'_>],
    before_first: Option<u128>,
    issued_now: Option<(B32, u128)>,
) -> Result<(), Mismatch> {
    let bad = |what: String| Mismatch { check: "check_issued", what };
    let mut prev: Option<(&DayRecord, u128)> = None;
    for w in walks {
        walk_days("check_issued", w.days)?;
        let (d, first) = w.days[0];
        let issued = issued_by(w)?;
        let want = match prev {
            None => before_first,
            Some((p, by)) if p.currency == first.currency => {
                Some(p.issued_before.checked_add(by).ok_or_else(|| bad("a sum past u128".into()))?)
            }
            // The first walk after the switch to $6529: 3.6's switch step
            // writes Asset[$6529] with 0 issued (the draft rules lines
            // 39944-39946), and only the settle issues
            // it after. A later rule that issues $6529 otherwise, or
            // writes it with another issued, changes this link.
            Some(_) => Some(0),
        };
        if let Some(x) = want.filter(|x| *x != first.issued_before) {
            return Err(bad(format!(
                "the walk from day {d}: issued_before {} but the walks before give {x}",
                first.issued_before
            )));
        }
        prev = Some((first, issued));
    }
    if let (Some((currency, now)), Some((p, by))) = (issued_now, prev) {
        if currency != p.currency {
            return Err(bad(format!(
                "Asset.issued of {} for a walk that settles {}",
                short(&currency),
                short(&p.currency)
            )));
        }
        let end = p.issued_before.checked_add(by).ok_or_else(|| bad("a sum past u128".into()))?;
        if end != now {
            return Err(bad(format!("the newest walk ends at issued {end} but Asset.issued is {now}")));
        }
    }
    Ok(())
}
