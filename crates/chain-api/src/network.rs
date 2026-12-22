//! `GET /api/v1/awards/network/...`: the network's awards a day at a
//! time, read from what the node already keeps (API-READ.md):
//! - the settle rows of every account, from the index, as the chain paid
//!   them: nothing here recomputes an award from the day's split;
//! - each block's proposer and the votes it first included, from the day
//!   logs (`index/days/`), on the read's chain;
//! - the blocks a day has, from the index's heights.
//!
//! **No per-block amount.** The chain pays per key per day (7.5); a block
//! shows who proposed it and whose votes it carried, never an amount.
//!
//! **The read's chain.** A row counts when its block is final at or below
//! the read's finalized height, or above it on the head's chain. A day
//! log's turn is final when its log marks it.
//!
//! **What the archive will add** (INTERFACE.md, rc.19) and this read
//! can't: the day's inputs (D, Q, T_p, T_v, the splits), what wasn't
//! issued, the unpaid share, who was due to vote, whether a vote's weight
//! joined a KeyDay, and the checked verdicts. The routes carry none of
//! them, so adding them later changes no field here.

use std::collections::{BTreeMap, BTreeSet};

use chain_node::read::ChainRead;
use chain_node::store::index::days::{DayLog, DaySource, RosterCopy, Turn};
use chain_node::store::index::{Index, IndexBlock, Settled};
use chain_tx::hash::B32;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::Schedule;
use node_api::chain::{
    Amount, AsOf, AwardParts, BlockProposer, ChainApiError, Coverage, DayState, DayVotes, Earners, NetworkBlock,
    NetworkBlocks, NetworkDay, NetworkDayRow, NetworkDays, NetworkKey, NetworkVote, Paid, PaidFor, PaidParts, Recorded,
    SettleSpan,
};
use node_api::hex::{h, h32};

use crate::awards::{ledger_from, lock, symbol_on};
use crate::chain::ChainInfo;
use crate::date::date_of;

/// An account as the API shows it: an address account's address (its
/// first 12 bytes zero), else the 32-byte ID.
pub fn account_text(a: &B32) -> String {
    if a[..12].iter().all(|b| *b == 0) {
        h(&a[12..])
    } else {
        h32(a)
    }
}

pub(crate) fn code_text(code: &[u8; 4]) -> String {
    code.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn as_of(read: &ChainRead) -> AsOf {
    AsOf { height: read.head.height, time: read.head.time_ms, final_: read.head.root == read.finalized.root }
}

fn head_day(read: &ChainRead) -> u32 {
    u32::try_from(read.head.time_ms / DAY_MS).unwrap_or(u32::MAX)
}

/// Day `day` on the chain so far: from its first day to the head's; 404
/// for any other.
fn check_day(read: &ChainRead, info: &ChainInfo, day: u32) -> Result<(), ChainApiError> {
    match info.start_day {
        Some(first) if day >= first && day <= head_day(read) => Ok(()),
        _ => Err(ChainApiError::NotFound),
    }
}

/// How many slots start in day `day`, by the rule schedule: from the
/// chain's first slot on the first day. `None` past the schedule.
pub fn slots_of(sched: &Schedule, day: u32) -> Option<u32> {
    let start = u64::from(day).checked_mul(DAY_MS)?;
    let end = start.checked_add(DAY_MS)?;
    let t0 = sched.slot_start_ms(0)?;
    if end <= t0 {
        return Some(0);
    }
    let mut first = sched.slot_at_ms(start.max(t0))?;
    if sched.slot_start_ms(first)? < start {
        first = first.checked_add(1)?;
    }
    let last = sched.slot_at_ms(end - 1)?;
    u32::try_from(last.checked_add(1)?.saturating_sub(first)).ok()
}

fn state_of(read: &ChainRead, day: u32) -> DayState {
    if day >= head_day(read) {
        DayState::Open
    } else if read.day.is_some_and(|d| d.finished_day >= day) {
        DayState::Settled
    } else {
        DayState::Closing
    }
}

// ------------------------------------------------------- paid rows

/// Settle rows summed.
#[derive(Clone, Copy, Default)]
struct Sum {
    award: u128,
    proposer_issued: u128,
    voter_issued: u128,
    proposer_returned: u128,
    voter_returned: u128,
    released: u128,
    fees: u128,
    forfeited: u128,
    charged: u128,
    unvested: u128,
}

impl Sum {
    fn add(&mut self, s: &Settled) {
        let add = |a: &mut u128, b: u128| *a = a.saturating_add(b);
        add(&mut self.award, s.award);
        add(&mut self.proposer_issued, s.proposer_issued);
        add(&mut self.voter_issued, s.voter_issued);
        add(&mut self.proposer_returned, s.proposer_returned);
        add(&mut self.voter_returned, s.voter_returned);
        add(&mut self.released, s.released);
        add(&mut self.fees, s.fees);
        add(&mut self.forfeited, s.forfeited);
        add(&mut self.charged, s.charged);
        add(&mut self.unvested, s.unvested);
    }

    fn paid(&self) -> Paid {
        Paid {
            award: AwardParts {
                total: Amount(self.award),
                blocks_part: Amount(self.proposer_issued.saturating_add(self.proposer_returned)),
                votes_part: Amount(self.voter_issued.saturating_add(self.voter_returned)),
            },
            parts: PaidParts {
                proposer_issued: Amount(self.proposer_issued),
                voter_issued: Amount(self.voter_issued),
                proposer_returned: Amount(self.proposer_returned),
                voter_returned: Amount(self.voter_returned),
            },
            released: Amount(self.released),
            fees: Amount(self.fees),
            forfeited: Amount(self.forfeited),
            credit_fees: Amount(self.charged),
            unvested: Amount(self.unvested),
        }
    }
}

/// The days a set of rows paid for, `day` their last: the earliest first
/// day, or unknown when any row's is.
fn paid_for(rows: &[(&IndexBlock, &Settled)], day: u32) -> Option<PaidFor> {
    if rows.is_empty() {
        return None;
    }
    let first = rows.iter().map(|(_, s)| s.first).try_fold(day, |lo, f| f.map(|f| lo.min(f)));
    Some(PaidFor { first_day: first, last_day: day })
}

/// What a day's settle rows give the day's figures.
struct DayPaid {
    paid: Option<Paid>,
    paid_for: Option<PaidFor>,
    paid_with: Vec<u32>,
    earners: Option<Earners>,
    settle: Option<SettleSpan>,
    all_final: bool,
}

fn day_paid(index: &Index, read: &ChainRead, day: u32) -> DayPaid {
    let rows = index.settled_on(day, read);
    let mut sum = Sum::default();
    let (mut accounts, mut keys) = (BTreeSet::new(), BTreeSet::new());
    for (_, s) in &rows {
        sum.add(s);
        if s.award > 0 {
            accounts.insert(s.account);
            keys.insert((s.account, s.key_id));
        }
    }
    let heights = rows.iter().map(|(b, _)| b.height);
    let all_final = rows.iter().all(|(b, _)| index.is_final_on(&b.root, read));
    // The days the figure covers come from the key rows: an own bucket's
    // first day is its own last settle's day on, which can be days before
    // the walk's (its row's own `paid_for` says so).
    let key_rows: Vec<(&IndexBlock, &Settled)> = rows.iter().filter(|(_, s)| s.key_id != [0; 32]).copied().collect();
    let settle = heights.clone().min().zip(heights.max()).map(|(first_height, last_height)| SettleSpan {
        first_height,
        last_height,
        final_: all_final,
    });
    let paid_with: BTreeSet<u32> = index.lumped_over(day, read).iter().map(|(_, s)| s.cycle).collect();
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    DayPaid {
        paid: (!rows.is_empty()).then(|| sum.paid()),
        paid_for: paid_for(if key_rows.is_empty() { &rows } else { &key_rows }, day),
        paid_with: paid_with.into_iter().collect(),
        earners: (!rows.is_empty()).then(|| Earners { accounts: count(accounts.len()), keys: count(keys.len()) }),
        settle,
        all_final: !rows.is_empty() && all_final,
    }
}

/// Whether the node holds the settle rows for day `day`: rows come only
/// from blocks it executed, and day `day` is paid from the next day's
/// blocks on. A day before that with some rows (the node's ledger began
/// mid-walk) is part recorded: its sums are short.
fn awards_recorded(index: &Index, read: &ChainRead, day: u32, has_rows: bool) -> Coverage {
    match ledger_from(index, read) {
        None => Coverage::All,
        Some((_, whole)) if day.saturating_add(1) >= whole => Coverage::All,
        Some(_) if has_rows => Coverage::Part,
        Some(_) => Coverage::None,
    }
}

/// Whether day `day`'s blocks have their turns, from where the day logs
/// start alone, without reading them: the list's mark. The day's own
/// routes count its turns.
fn turns_recorded(index: &Index, read: &ChainRead, day: u32) -> Coverage {
    let Some((from_day, from_height)) = index.turns_from() else { return Coverage::None };
    if day < from_day {
        return Coverage::None;
    }
    if day > from_day {
        return Coverage::All;
    }
    let lowest = index.lowest_height_on(day, read);
    if lowest.is_some_and(|h| from_height <= h) {
        Coverage::All
    } else {
        Coverage::Part
    }
}

fn held_on(index: &Index, read: &ChainRead, day: u32) -> bool {
    index.pending().iter().any(|(_, r)| read.above_final.contains(r) && index.block(r).is_some_and(|b| b.day == day))
}

fn blocks_of(index: &Index, read: &ChainRead, day: u32) -> Option<u32> {
    // An index with no block yet: on a node begun at a checkpoint, the
    // chain's blocks aren't known here, not none.
    if index.is_empty() {
        return (read.head.height == 0).then_some(0);
    }
    if index.counted_from_day().is_some_and(|from| day < from) {
        return None;
    }
    Some(u32::try_from(index.blocks_on(day, read)).unwrap_or(u32::MAX))
}

// ------------------------------------------------------- route 1

/// `GET /awards/network/days?from&to&limit`.
pub fn days(
    read: &ChainRead,
    info: &ChainInfo,
    from: Option<u32>,
    to: Option<u32>,
    limit: u32,
) -> Result<NetworkDays, ChainApiError> {
    let head = head_day(read);
    let Some(first) = info.start_day else {
        return Ok(NetworkDays {
            first_day: None,
            head_day: head,
            days: Vec::new(),
            next_to: None,
            as_of: as_of(read),
        });
    };
    let hi = to.unwrap_or(head).min(head);
    let lo = from.unwrap_or(first).max(first);
    let mut out = Vec::new();
    let mut d = hi;
    while d >= lo && out.len() < usize::try_from(limit).unwrap_or(usize::MAX) {
        // The index's lock a day at a time, so the driver's writes wait
        // for one day's sums at most.
        out.push(day_row(&lock(read), read, info, d));
        if d == 0 {
            break;
        }
        d -= 1;
    }
    let next_to = out.last().map(|r| r.day).filter(|last| *last > lo).map(|last| last - 1);
    Ok(NetworkDays { first_day: Some(first), head_day: head, days: out, next_to, as_of: as_of(read) })
}

fn day_row(index: &Index, read: &ChainRead, info: &ChainInfo, day: u32) -> NetworkDayRow {
    let state = state_of(read, day);
    let p = day_paid(index, read, day);
    let turns = turns_recorded(index, read, day);
    let awards = awards_recorded(index, read, day, p.paid.is_some());
    NetworkDayRow {
        day,
        date: date_of(day),
        currency: symbol_on(info, day),
        state,
        final_: state == DayState::Settled
            && p.all_final
            && !held_on(index, read, day)
            && awards == Coverage::All
            && turns != Coverage::Part,
        slots: slots_of(&read.schedule, day),
        blocks: blocks_of(index, read, day),
        paid: p.paid,
        paid_for: p.paid_for,
        paid_with: p.paid_with,
        earners: p.earners,
        settle: p.settle,
        recorded: Recorded { awards, blocks: turns, votes: turns },
    }
}

// ------------------------------------------------------- the day logs

/// Days' logs, each read whole after the index's lock is let go; a log
/// that can't be read is empty, so its blocks show as not recorded.
pub(crate) fn load(sources: Vec<(u32, DaySource)>) -> BTreeMap<u32, DayLog> {
    sources.into_iter().map(|(d, s)| (d, s.load().unwrap_or_default())).collect()
}

/// Whether a turn read from `log` is on the read's chain.
pub(crate) fn on_chain(read: &ChainRead, log: &DayLog, t: &Turn) -> bool {
    (log.finals.contains(&t.root) && t.height <= read.finalized.height) || read.above_final.contains(&t.root)
}

fn is_final(read: &ChainRead, log: &DayLog, t: &Turn) -> bool {
    log.finals.contains(&t.root) && t.height <= read.finalized.height
}

/// Whether a turn read from `log` is safe on the read's chain: final, or
/// one of its blocks above the finalized one at or below its safe block
/// (`read::safe_point`), which is on that chain.
pub(crate) fn is_safe(read: &ChainRead, log: &DayLog, t: &Turn) -> bool {
    is_final(read, log, t) || (read.above_final.contains(&t.root) && t.height <= read.safe.height)
}

/// Every roster copy the loaded logs hold.
pub(crate) fn copies(logs: &BTreeMap<u32, DayLog>) -> BTreeMap<(u32, B32), RosterCopy> {
    let mut out = BTreeMap::new();
    for log in logs.values() {
        for (k, c) in &log.rosters {
            out.entry(*k).or_insert_with(|| c.clone());
        }
    }
    out
}

/// A key's code and roster account, from any copy that holds it: a key's
/// ID binds its public key, so every copy agrees on the code.
fn key_lines(copies: &BTreeMap<(u32, B32), RosterCopy>, day: u32) -> BTreeMap<B32, ([u8; 4], B32)> {
    let mut out = BTreeMap::new();
    // The day's own copies first, so a key's account is the day's.
    let mut ordered: Vec<&RosterCopy> = copies.values().collect();
    ordered.sort_by_key(|c| (c.day != day, c.day));
    for c in ordered {
        for l in &c.lines {
            out.entry(l.key_id).or_insert((l.code, l.account));
        }
    }
    out
}

/// The end of day `day`'s votes' window (7.5): no block from this slot
/// on can carry its votes. Before rule version 5's award rule it is the
/// first slot of the day's settle; on a day the rule covers the settle
/// waits for the next TDH day too (`awards::award_settle_ms`). `None` past
/// the schedule.
fn settle_slot(sched: &Schedule, day: u32) -> Option<u64> {
    sched.slot_at_ms(crate::awards::settle_start_ms(sched, day)?)
}

/// Whether the next day's blocks that can carry day `day`'s votes, those
/// before its settle's first slot (`settle`), all have their turns on the
/// read's chain: from the next day's lowest block (`lowest`) on, one turn
/// a height, to a turn at or past `settle`, or to the day's last block
/// (`blocks` in all) when none is past it yet.
fn late_votes_recorded(
    read: &ChainRead,
    next: Option<&DayLog>,
    settle: Option<u64>,
    lowest: Option<u64>,
    blocks: u64,
) -> bool {
    let Some(lowest) = lowest else { return true };
    let Some(log) = next.filter(|l| !l.damaged) else { return false };
    let mut on: Vec<&Turn> = log.turns.iter().filter(|t| on_chain(read, log, t)).collect();
    on.sort_by_key(|t| t.height);
    let mut want = lowest;
    let mut walked = 0u64;
    for t in on {
        if t.height != want {
            return false;
        }
        if settle.is_some_and(|s| t.slot >= s) {
            return true;
        }
        want = want.saturating_add(1);
        walked = walked.saturating_add(1);
    }
    walked == blocks
}

/// How much of a day's `blocks` the `recorded` turns cover.
fn coverage(recorded: u32, blocks: Option<u32>) -> Coverage {
    match blocks {
        Some(n) if recorded >= n => Coverage::All,
        _ if recorded == 0 => Coverage::None,
        _ => Coverage::Part,
    }
}

// ------------------------------------------------------- route 2

/// One key's row before it is ranked.
#[derive(Default)]
struct KeyRow {
    account: B32,
    key: Option<B32>,
    blocks: u32,
    votes: u32,
    zero: u32,
    weight: u128,
    paid: Option<Sum>,
    rows: Vec<Option<u32>>,
}

/// `GET /awards/network/day/{d}?after&limit`.
pub fn day(read: &ChainRead, info: &ChainInfo, day: u32, after: u32, limit: u32) -> Result<NetworkDay, ChainApiError> {
    check_day(read, info, day)?;
    let index = lock(read);
    let state = state_of(read, day);
    let p = day_paid(&index, read, day);
    let blocks = blocks_of(&index, read, day);
    let paid_rows: Vec<(B32, B32, Settled)> =
        index.settled_on(day, read).into_iter().map(|(_, s)| (s.account, s.key_id, *s)).collect();
    let awards = awards_recorded(&index, read, day, !paid_rows.is_empty());
    let held = held_on(&index, read, day);
    let next_lowest = index.lowest_height_on(day.saturating_add(1), read);
    let next_blocks = index.blocks_on(day.saturating_add(1), read);
    let sources = [day.saturating_sub(1), day, day.saturating_add(1)].map(|d| (d, index.day_log(d))).to_vec();
    drop(index);
    let logs = load(sources);
    let copies = copies(&logs);
    let mut lines = key_lines(&copies, day);
    let sched = &read.schedule;
    let day_of = |slot: u64| sched.cycle_day(slot).and_then(|d| u32::try_from(d).ok());
    // A proposer's code and account are its turn's own.
    for log in logs.values() {
        for t in &log.turns {
            lines.entry(t.proposer).or_insert((t.proposer_code, t.proposer_account));
        }
    }

    // Blocks and votes per key, from the turns on the read's chain.
    let mut by_key: BTreeMap<B32, (u32, u32, u32, u128, Option<B32>)> = BTreeMap::new();
    // A damaged log, or a vote group whose roster copy can't be read,
    // leaves the day's counts part recorded.
    let (mut recorded, mut short) = (0u32, false);
    let (mut v_count, mut v_zero, mut v_weight) = (0u64, 0u64, 0u128);
    for d in [day, day.saturating_add(1)] {
        let Some(log) = logs.get(&d) else { continue };
        short |= log.damaged;
        for t in log.turns.iter().filter(|t| on_chain(read, log, t)) {
            if d == day && day_of(t.slot) == Some(day) {
                recorded = recorded.saturating_add(1);
                let e = by_key.entry(t.proposer).or_default();
                e.0 = e.0.saturating_add(1);
                e.4 = e.4.or(Some(t.proposer_account));
            }
            let (votes, unplaced) = t.votes_where(&copies, |slot| day_of(slot) == Some(day));
            short |= unplaced > 0;
            for v in votes {
                let e = by_key.entry(v.key_id).or_default();
                if v.w > 0 {
                    e.1 = e.1.saturating_add(1);
                    v_count = v_count.saturating_add(1);
                } else {
                    e.2 = e.2.saturating_add(1);
                    v_zero = v_zero.saturating_add(1);
                }
                e.3 = e.3.saturating_add(u128::from(v.w));
                v_weight = v_weight.saturating_add(u128::from(v.w));
                e.4 = e.4.or(Some(v.account));
            }
        }
    }
    let turns = if short && recorded > 0 { Coverage::Part } else { coverage(recorded, blocks) };
    let counted = turns != Coverage::None;
    // The day's last slots' votes ride in the next day's first blocks,
    // until its settle starts: whole only when each of those has its turn.
    let votes_mark = match turns {
        Coverage::All if state != DayState::Open => {
            let next = logs.get(&day.saturating_add(1));
            let late = late_votes_recorded(read, next, settle_slot(sched, day), next_lowest, next_blocks);
            if late {
                Coverage::All
            } else {
                Coverage::Part
            }
        }
        other => other,
    };

    // The rows: each (account, key) paid, then each key with blocks or
    // votes but no payment, under its roster account.
    let mut rows: BTreeMap<(B32, Option<B32>), KeyRow> = BTreeMap::new();
    for (account, key, s) in &paid_rows {
        let key = (*key != [0; 32]).then_some(*key);
        let r = rows.entry((*account, key)).or_insert_with(|| KeyRow { account: *account, key, ..KeyRow::default() });
        r.paid.get_or_insert_with(Sum::default).add(s);
        r.rows.push(s.first);
    }
    let keys_paid: BTreeMap<B32, (B32, Option<B32>)> =
        rows.keys().filter_map(|(a, k)| Some(((*k)?, (*a, *k)))).collect();
    for (key, (b, v, z, w, account)) in &by_key {
        let at = match keys_paid.get(key) {
            Some(at) => *at,
            None => (account.unwrap_or_default(), Some(*key)),
        };
        let r = rows.entry(at).or_insert_with(|| KeyRow { account: at.0, key: Some(*key), ..KeyRow::default() });
        r.blocks = *b;
        r.votes = *v;
        r.zero = *z;
        r.weight = *w;
    }
    let mut ranked: Vec<KeyRow> = rows.into_values().collect();
    ranked.sort_by(|a, b| {
        let award = |r: &KeyRow| r.paid.map_or(0, |p| p.award);
        award(b)
            .cmp(&award(a))
            .then(b.weight.cmp(&a.weight))
            .then(b.blocks.cmp(&a.blocks))
            .then(a.key.is_none().cmp(&b.key.is_none()))
            .then(a.key.cmp(&b.key))
            .then(a.account.cmp(&b.account))
    });
    let total = u32::try_from(ranked.len()).unwrap_or(u32::MAX);
    let start = usize::try_from(after).unwrap_or(usize::MAX);
    let take = usize::try_from(limit).unwrap_or(usize::MAX);
    let keys: Vec<NetworkKey> = ranked
        .iter()
        .enumerate()
        .skip(start)
        .take(take)
        .map(|(i, r)| {
            let code = r.key.and_then(|k| lines.get(&k)).map(|l| code_text(&l.0));
            let first = r.rows.iter().try_fold(day, |lo, f| f.map(|f| lo.min(f)));
            NetworkKey {
                rank: u32::try_from(i + 1).unwrap_or(u32::MAX),
                key_id: r.key.map(|k| h32(&k)),
                key_code: code,
                account: account_text(&r.account),
                blocks: (counted && r.key.is_some()).then_some(r.blocks),
                votes: (counted && r.key.is_some()).then_some(r.votes),
                votes_zero_weight: (counted && r.key.is_some()).then_some(r.zero),
                vote_weight: (counted && r.key.is_some()).then_some(Amount(r.weight)),
                paid: r.paid.map(|s| s.paid()),
                paid_for: r.paid.map(|_| PaidFor { first_day: first, last_day: day }),
            }
        })
        .collect();
    let shown = start.saturating_add(keys.len());
    let next_after = (shown < ranked.len()).then(|| u32::try_from(shown).unwrap_or(u32::MAX));
    Ok(NetworkDay {
        day,
        date: date_of(day),
        currency: symbol_on(info, day),
        state,
        final_: state == DayState::Settled
            && p.all_final
            && !held
            && awards == Coverage::All
            && turns != Coverage::Part
            && votes_mark != Coverage::Part,
        slots: slots_of(sched, day),
        blocks,
        votes: counted.then_some(DayVotes { count: v_count, weight: Amount(v_weight), zero_weight: v_zero }),
        paid: p.paid,
        paid_for: p.paid_for,
        paid_with: p.paid_with,
        earners: p.earners,
        settle: p.settle,
        recorded: Recorded { awards, blocks: turns, votes: votes_mark },
        keys,
        total_keys: total,
        next_after,
        as_of: as_of(read),
    })
}

// ------------------------------------------------------- route 3

/// `GET /awards/network/day/{d}/blocks?after_slot&limit`.
pub fn blocks(
    read: &ChainRead,
    info: &ChainInfo,
    day: u32,
    after_slot: Option<u64>,
    limit: u32,
) -> Result<NetworkBlocks, ChainApiError> {
    blocks_by(read, info, day, after_slot, limit, None)
}

/// [`blocks`] with `?proposer=ACCOUNT`: the same day log read, its rows
/// only the blocks that account proposed (none for one that made no
/// block); the day's figures (`blocks`, `recorded`, `not_recorded`) stay
/// the day's.
pub fn blocks_by(
    read: &ChainRead,
    info: &ChainInfo,
    day: u32,
    after_slot: Option<u64>,
    limit: u32,
    proposer: Option<&B32>,
) -> Result<NetworkBlocks, ChainApiError> {
    check_day(read, info, day)?;
    let index = lock(read);
    let blocks = blocks_of(&index, read, day);
    let sources = [day.saturating_sub(1), day].map(|d| (d, index.day_log(d))).to_vec();
    drop(index);
    let logs = load(sources);
    let copies = copies(&logs);
    let sched = &read.schedule;
    let empty = DayLog::default();
    let log = logs.get(&day).unwrap_or(&empty);
    let in_day = |t: &&Turn| sched.cycle_day(t.slot).and_then(|d| u32::try_from(d).ok()) == Some(day);
    let mut on: Vec<&Turn> = log.turns.iter().filter(in_day).filter(|t| on_chain(read, log, t)).collect();
    on.sort_by_key(|t| t.slot);
    let recorded = u32::try_from(on.len()).unwrap_or(u32::MAX);
    let unplaced = on.iter().any(|t| t.unplaced(&copies) > 0);
    let cov = if (log.damaged || unplaced) && recorded > 0 { Coverage::Part } else { coverage(recorded, blocks) };
    let page: Vec<&Turn> = on
        .iter()
        .copied()
        .filter(|t| after_slot.is_none_or(|a| t.slot > a))
        .filter(|t| proposer.is_none_or(|p| t.proposer_account == *p))
        .collect();
    let take = usize::try_from(limit).unwrap_or(usize::MAX);
    let rows: Vec<NetworkBlock> = page
        .iter()
        .take(take)
        .map(|t| NetworkBlock {
            slot: t.slot,
            time: sched.slot_start_ms(t.slot).unwrap_or(0),
            height: t.height,
            root: h32(&t.root),
            final_: is_final(read, log, t),
            safe: is_safe(read, log, t),
            proposer: BlockProposer {
                key_id: h32(&t.proposer),
                key_code: Some(code_text(&t.proposer_code)),
                account: Some(account_text(&t.proposer_account)),
                backup: t.rank != 0,
            },
            votes: t
                .votes(&copies)
                .0
                .iter()
                .map(|v| NetworkVote {
                    slot: v.slot,
                    key_id: h32(&v.key_id),
                    key_code: v.code.map(|c| code_text(&c)),
                    account: account_text(&v.account),
                    w: Amount(u128::from(v.w)),
                })
                .collect(),
        })
        .collect();
    let next_after_slot = (page.len() > rows.len()).then(|| rows.last().map(|r| r.slot)).flatten();
    Ok(NetworkBlocks {
        day,
        date: date_of(day),
        slots: slots_of(sched, day),
        blocks,
        recorded: cov,
        not_recorded: blocks.map(|b| b.saturating_sub(recorded)),
        rows,
        next_after_slot,
        as_of: as_of(read),
    })
}
