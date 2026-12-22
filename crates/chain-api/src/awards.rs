//! `GET /api/v1/awards` and `GET /api/v1/awards/days`: this computer's
//! account as the head's state holds it, with the node's own ledger of
//! settled days, transfers and roster fixes from the index (P61 7.1-7.6,
//! 8.1, 8.5; API-SAMPLES 2 and 3).
//!
//! The totals always add up (chain-fe's contract):
//! `earned - vesting - forfeited = released` and `released + fees_earned +
//! received - sent - fees_paid = spendable`. `spendable` and `vesting` are
//! the state's; `fees_earned`, `forfeited`, `received`, `sent` and
//! `fees_paid` the index's; `released` and `earned` follow from them. So
//! anything else the account was credited, a genesis balance for one,
//! shows as released.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLockReadGuard;

use chain_econ::arith::mul_div;
use chain_econ::awards::split_largest_remainder;
use chain_econ::daily::{halves, issuance};
use chain_econ::vesting::Vesting;
use chain_node::read::payout::{linear_payout_amount, linear_projection, payout_amount, settle_rules};
use chain_node::read::{AccountRead, ChainRead, DayRead};
use chain_node::store::index::{Fault, Index, IndexBlock};
use chain_tx::codes::OK;
use chain_tx::hash::B32;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::Schedule;
use node_api::chain::{
    AccountKind, Amount, AsOf, AwardDay, AwardDays, AwardKey, AwardParts, AwardsView, ChainApiError, ChainState,
    Incident, IncidentKind, NextPayout, Projection, Role, RosterRun, Today, Totals,
};
use node_api::hex::{h, h32, key_code};

use crate::chain::ChainInfo;
use crate::date::date_of;

/// `/awards/days` without bounds: the last 30 settled days.
pub const DAYS_DEFAULT: usize = 30;
/// `/awards/days`' most days.
pub const DAYS_MOST: usize = 64;

/// The symbol before the switch to $6529.
const TEST_SYMBOL: &str = "$fake6529";

/// The most days `projection` covers: 26 weeks, the page's longest figure.
/// Under vestRule 2 all that vests now is released within 91 days, so the
/// list ends sooner.
pub const PROJECTION_DAYS: u32 = 182;

/// `GET /awards` for this computer's account; `NotFound` when it has none.
pub fn view(read: &ChainRead, info: &ChainInfo) -> Result<AwardsView, ChainApiError> {
    let acc = own_account(read)?;
    let index = lock(read);
    let started = info.state != ChainState::BeforeStart && info.start_day.is_some_and(|s| acc.day >= s);
    let from = ledger_from(&index, read);
    Ok(AwardsView {
        account: account_text(acc),
        kind: if acc.address.is_some() { AccountKind::Address } else { AccountKind::Identity },
        role: if acc.keys.iter().any(|k| k.own && k.named) { Role::Signer } else { Role::Watcher },
        spendable: Amount(acc.spendable),
        vesting: Amount(acc.vesting),
        next_payout: next_payout(acc, read),
        projection: projection(acc, read, info),
        roster: roster_run(acc, &index, read, info.start_day),
        today: if started { read.day.and_then(|d| today(acc, &d, read)) } else { None },
        totals: totals(acc, &index, read, from.map_or(0, |(h, _)| h)),
        totals_from_day: from.map(|(_, day)| day),
        incident: incident(acc, &index, read),
        as_of: AsOf {
            height: read.head.height,
            time: read.head.time_ms,
            final_: read.head.root == read.finalized.root,
        },
        keys: keys(acc, &index, read),
    })
}

/// `GET /awards/days?from&to`: settled days, newest first. Without either
/// bound the last [`DAYS_DEFAULT`]; with one, the newest days on that side
/// of it; at most [`DAYS_MOST`].
pub fn days(
    read: &ChainRead,
    info: &ChainInfo,
    from: Option<u32>,
    to: Option<u32>,
) -> Result<AwardDays, ChainApiError> {
    let acc = own_account(read)?;
    let index = lock(read);
    let proposed = index.proposed_by(&acc.account, read);
    // Before the ledger's first whole day, rebuilt blocks name no proposer.
    let whole_from = ledger_from(&index, read).map_or(0, |(_, day)| day);
    let mut by_day: BTreeMap<u32, Day> = BTreeMap::new();
    for (blk, s) in index.settled_of(&acc.account, read) {
        let d = by_day.entry(s.cycle).or_insert_with(|| Day { final_: true, ..Day::default() });
        d.award = d.award.saturating_add(s.award);
        d.blocks_part = d.blocks_part.saturating_add(s.proposer_issued).saturating_add(s.proposer_returned);
        d.votes_part = d.votes_part.saturating_add(s.voter_issued).saturating_add(s.voter_returned);
        d.released = d.released.saturating_add(s.released);
        d.fees = d.fees.saturating_add(s.fees);
        d.forfeited = d.forfeited.saturating_add(s.forfeited);
        d.charged = d.charged.saturating_add(s.charged);
        d.vesting_after = d.vesting_after.saturating_add(s.unvested);
        d.settled_height = d.settled_height.max(blk.height);
        d.final_ &= index.is_final_on(&blk.root, read);
        // A settled day is paid in the unit that settles it (7.4, 7.5).
        if s.released > 0 || s.fees > 0 {
            d.paid_day = Some(d.paid_day.map_or(blk.day, |p: u32| p.max(blk.day)));
        }
    }
    let keep = if from.is_none() && to.is_none() { DAYS_DEFAULT } else { DAYS_MOST };
    let lo = from.unwrap_or(0);
    let hi = to.unwrap_or(u32::MAX);
    let days = by_day
        .range(lo..=hi)
        .rev()
        .take(keep)
        .map(|(&day, d)| {
            let from_ms = u64::from(day).saturating_mul(DAY_MS);
            AwardDay {
                day,
                date: date_of(day),
                currency: symbol_on(info, day),
                award: AwardParts {
                    total: Amount(d.award),
                    blocks_part: Amount(d.blocks_part),
                    votes_part: Amount(d.votes_part),
                },
                blocks: (day >= whole_from).then(|| proposed.get(&day).copied().unwrap_or(0)),
                released: Amount(d.released),
                fees: Amount(d.fees),
                forfeited: Amount(d.forfeited),
                credit_fees: Amount(d.charged),
                vesting_after: Amount(d.vesting_after),
                settled_height: d.settled_height,
                final_: d.final_,
                // Null when the node's own record doesn't cover the day whole.
                off_ms: index.off_ms(from_ms, from_ms.saturating_add(DAY_MS)),
                paid_day: d.paid_day,
            }
        })
        .collect();
    Ok(AwardDays { account: account_text(acc), days })
}

/// The account the awards routes show: the first this computer signs for,
/// else the first it watches. `Unavailable` when the head's state couldn't
/// be read for it this pass; `NotFound` with none.
pub(crate) fn own_account(read: &ChainRead) -> Result<&AccountRead, ChainApiError> {
    let signs = |a: &&AccountRead| a.keys.iter().any(|k| k.own && k.named);
    let acc = read.accounts.iter().find(signs).or_else(|| read.accounts.first()).ok_or(ChainApiError::NotFound)?;
    if acc.unread {
        return Err(ChainApiError::Unavailable);
    }
    Ok(acc)
}

/// One settled day's rows of the account, its buckets together.
#[derive(Default)]
struct Day {
    award: u128,
    blocks_part: u128,
    votes_part: u128,
    released: u128,
    fees: u128,
    forfeited: u128,
    charged: u128,
    vesting_after: u128,
    settled_height: u64,
    final_: bool,
    paid_day: Option<u32>,
}

/// The index for one query; the driver is its only writer, and a reader
/// never sees half a write, so a poisoned lock still reads whole rows.
pub(crate) fn lock(read: &ChainRead) -> RwLockReadGuard<'_, Index> {
    read.index.read().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The address awards are credited to, or an identity's principal.
fn account_text(acc: &AccountRead) -> String {
    match &acc.address {
        Some(a) => h(a),
        None => h32(&acc.account),
    }
}

/// The symbol day `day`'s amounts are in.
pub(crate) fn symbol_on(info: &ChainInfo, day: u32) -> String {
    match &info.switch {
        Some(s) if day >= s.day => s.to_symbol.clone(),
        Some(_) if !info.currency.test => TEST_SYMBOL.into(),
        _ => info.currency.symbol.clone(),
    }
}

/// Where the node's own ledger starts, `(height, first whole day)`, when
/// it starts after the anchor: after a rebuild from stored blocks, which
/// gives no settle units or results, or for an index begun after the
/// chain's first block. `None` when it holds every block's execution.
pub(crate) fn ledger_from(index: &Index, read: &ChainRead) -> Option<(u64, u32)> {
    let from = match index.complete_from() {
        Some(h) => h,
        // A node whose engine began at a checkpoint holds no block yet.
        None if index.is_empty() && read.finalized.height > 0 => read.finalized.height.saturating_add(1),
        None => return None,
    };
    let head_day = u32::try_from(read.head.time_ms / DAY_MS).unwrap_or(u32::MAX);
    Some((from, index.first_whole_day(from).unwrap_or(head_day.saturating_add(1))))
}

/// The totals since the first day, or since the ledger's start, which add
/// up (the module's rule): rows of blocks below `from`, or that a rebuild
/// read from their bytes alone, aren't counted, and what they moved shows
/// in `released`, as an opening balance would.
pub(crate) fn totals(acc: &AccountRead, index: &Index, read: &ChainRead, from: u64) -> Totals {
    let counted = |b: &IndexBlock| b.executed && b.height >= from;
    let (mut fees_earned, mut forfeited, mut charged) = (0u128, 0u128, 0u128);
    for (_, s) in index.settled_of(&acc.account, read).into_iter().filter(|(b, _)| counted(b)) {
        fees_earned = fees_earned.saturating_add(s.fees);
        forfeited = forfeited.saturating_add(s.forfeited);
        charged = charged.saturating_add(s.charged);
    }
    let asset = read.schedule.rules_at(read.head.slot).map(|r| r.currency_asset);
    let (mut received, mut sent, mut tx_fees) = (0u128, 0u128, 0u128);
    for at in index.transfers_of(&acc.account, read) {
        let Some((blk, tx)) = index.tx_at(&at) else { continue };
        if !counted(blk) {
            continue;
        }
        // A transfer, or a batch's outputs (rule version 18). The index
        // lists a batch under its sender only with its outputs part
        // (`insert_extra`, `refill_named`), so a listed batch always has
        // its legs: its fee counts with them, never apart.
        let Some((moved_asset, legs)) = crate::transfers::legs(blk, tx) else { continue };
        let moved = tx.result.is_some_and(|r| r.code == OK) && asset.is_none_or(|a| a == moved_asset);
        if tx.sender() == acc.account {
            tx_fees = tx_fees.saturating_add(tx.result.map_or(0, |r| r.fee_paid));
            if moved {
                sent = legs.iter().fold(sent, |s, (_, x)| s.saturating_add(*x));
            }
        }
        if moved {
            received =
                legs.iter().filter(|(to, _)| *to == acc.account).fold(received, |s, (_, x)| s.saturating_add(*x));
        }
    }
    let fees_paid = tx_fees.saturating_add(charged);
    // released + fees_earned + received - sent - fees_paid = spendable.
    let released = acc
        .spendable
        .saturating_add(sent)
        .saturating_add(fees_paid)
        .saturating_sub(fees_earned.saturating_add(received));
    // earned - vesting - forfeited = released.
    let earned = released.saturating_add(acc.vesting).saturating_add(forfeited);
    Totals {
        earned: Amount(earned),
        released: Amount(released),
        fees_earned: Amount(fees_earned),
        received: Amount(received),
        sent: Amount(sent),
        fees_paid: Amount(fees_paid),
        forfeited: Amount(forfeited),
    }
}

/// The account's place on the roster: `on` from the head's state, the run's
/// first day from the state's kept rosters and, before them, the index's
/// fixes. A day neither holds ends the walk with no answer.
pub(crate) fn roster_run(acc: &AccountRead, index: &Index, read: &ChainRead, start_day: Option<u32>) -> RosterRun {
    let mut known: BTreeMap<u32, bool> = BTreeMap::new();
    for f in index.fixes_on(read) {
        known.insert(f.day, f.accounts.binary_search(&acc.account).is_ok());
    }
    for &(d, on) in &acc.rosters {
        known.insert(d, on);
    }
    let on = acc.on(acc.day).unwrap_or(false);
    // The first day of the run `on` is in that reaches today: None when a
    // day of it is unknown, or (off) when the account was never on.
    let run_start = |on: bool| -> Option<u32> {
        let start = start_day?;
        let mut d = acc.day;
        loop {
            if d <= start {
                // The run reaches back to the chain's first day.
                return on.then_some(start);
            }
            match known.get(&(d - 1)) {
                Some(&was) if was == on => d -= 1,
                Some(_) => return Some(d),
                None => return None,
            }
        }
    };
    let last_vote_day = (acc.last_vote_ms > read.schedule.slot_start_ms(0).unwrap_or(0))
        .then(|| u32::try_from(acc.last_vote_ms / DAY_MS).unwrap_or(u32::MAX));
    RosterRun {
        on,
        since_day: if on { run_start(true) } else { None },
        last_vote_day,
        left_day: if on { None } else { run_start(false) },
        // Rule version 2's rejoin by its own key; none in rc.16.
        rejoined_day: None,
        // What its own key's rejoin needs (8.1's kind 3).
        voted_since_joined: acc.authorized.then_some(acc.last_vote_ms > acc.authorized_ms),
        listed: acc.authorized.then_some(acc.listed),
    }
}

/// Today so far: the account's keys' blocks and first-included votes, and
/// the award they come to at today's issuance against the day's totals,
/// `T_v` projected from the slots processed so far (7.1, 7.2). Settled
/// tomorrow: by the votes' window alone from 00:04 UTC at launch (7.5); on
/// a day the award rule covers, once the next TDH day has applied, at the
/// earliest when [`award_settle_ms`] says.
fn today(acc: &AccountRead, d: &DayRead, read: &ChainRead) -> Option<Today> {
    let sched = &read.schedule;
    let rules = sched.rules_at(d.head_slot)?;
    let blocks: u32 = acc.keys.iter().map(|k| k.blocks).fold(0, u32::saturating_add);
    let votes: u32 = acc.keys.iter().map(|k| k.votes).fold(0, u32::saturating_add);
    let vote_weight: u128 = acc.keys.iter().map(|k| k.vote_weight).fold(0, u128::saturating_add);
    let slot_ms = u64::from(rules.slot_ms).max(1);
    let t_p = u128::from(DAY_MS / slot_ms);
    // Slot 0, the anchor's, is never processed.
    let processed = u128::from(d.head_slot.saturating_sub(d.first_slot.max(1)).saturating_add(1));
    let t_v = mul_div(d.vote_total, t_p, processed.max(1)).unwrap_or(0);
    let issued = issuance(rules.issuance_start_day, d.day, d.issued).unwrap_or(0);
    let (d_p, d_v) = halves(issued, rules.proposer_share_bps).unwrap_or((0, 0));
    let from_blocks = mul_div(d_p, u128::from(blocks), t_p).unwrap_or(0);
    let from_votes = mul_div(d_v, vote_weight, t_v).unwrap_or(0).min(d_v);
    Some(Today {
        day: d.day,
        date: date_of(d.day),
        blocks,
        votes,
        estimate: Amount(from_blocks.saturating_add(from_votes)),
        settles_at: award_settle_ms(sched, d.day, next_tdh(read, d.day)).unwrap_or(0),
    })
}

/// The rule set the next payout and the projection read under vestRule 2
/// (7.4, D181): the head's child's, as GET /chain's `rules` give it, so
/// both answers name one vestRule from the switch's first slot. The settle
/// that pays the next payout runs in a later block anyway. `None` under
/// vestRule 1.
fn linear_at(read: &ChainRead) -> Option<&Rules> {
    read.schedule.rules_at(read.head.slot.saturating_add(1)).filter(|r| r.is_linear())
}

/// 7.4's next payout of the account, with the node's date, time and
/// amount: null when nothing is vesting or the account is on no list.
/// Under vestRule 2 (`linear_at`) the amount is what a settle of the
/// buckets' days releases from their VestEntries (D181); under vestRule 1,
/// each bucket's daily share by the head's rule set. Null too when the
/// buckets' entries break 7.4's invariant, which no settle leaves.
fn next_payout(acc: &AccountRead, read: &ChainRead) -> Option<NextPayout> {
    if acc.vesting == 0 {
        return None;
    }
    let p = acc.next_payout?;
    let amount = match linear_at(read) {
        Some(rules) => {
            let settle = settle_rules(&read.schedule, rules)?;
            linear_payout_amount(&acc.buckets, p.first_day, p.last_day, &settle).ok()?
        }
        None => {
            let rules = read.schedule.rules_at(read.head.slot)?;
            let vesting = Vesting::new(rules.vest_divisor, rules.vest_dust).ok()?;
            payout_amount(&acc.buckets, p.first_day, p.last_day, &vesting)
        }
    };
    Some(NextPayout {
        day: p.day,
        date: date_of(p.day),
        time: award_settle_ms(&read.schedule, p.last_day, next_tdh(read, p.last_day)).unwrap_or(0),
        amount: Amount(amount),
        first_day: p.first_day,
        last_day: p.last_day,
        expected: p.expected,
    })
}

/// Under vestRule 2 (7.4, D181, `linear_at`), when what is vesting now is
/// released, from the head's day: each day's release of the buckets'
/// VestEntries, cumulative, to the last one, over at most
/// [`PROJECTION_DAYS`] days. A bucket with no daily record starts on the
/// next payout's first day, as there. For a test currency the list stops
/// on the last day whose release is paid before the switch deletes the
/// balance (3.6: none is paid on the switch's day). `None` under vestRule
/// 1, where the page computes the figure itself, and when the entries
/// break 7.4's invariant.
fn projection(acc: &AccountRead, read: &ChainRead, info: &ChainInfo) -> Option<Projection> {
    let settle = settle_rules(&read.schedule, linear_at(read)?)?;
    let from = acc.day;
    let start = acc.next_payout.map_or(from, |p| p.first_day.min(from));
    let mut through = from.saturating_add(PROJECTION_DAYS - 1);
    if let Some(s) = info.switch.as_ref().filter(|_| info.currency.test) {
        // Day d's release is paid on day d + 1, and none on the switch's
        // day: the last is the release of the day two days before it.
        through = through.min(s.day.saturating_sub(2));
    }
    let released = linear_projection(&acc.buckets, start, from, through, &settle).ok()?;
    Some(Projection { from_day: from, released: released.into_iter().map(Amount).collect() })
}

/// What the node knows of TDH day d + 1 for award day d's settle time
/// ([`award_settle_ms`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextTdh {
    /// Applied on the head's chain by the block that starts at this time.
    AppliedAt(u64),
    /// Applied, and its block no longer in the node's days read: after a
    /// start, or more than a week of applied days back.
    Applied,
    /// Not applied yet; the head's slot start.
    Pending { head_ms: u64 },
}

/// When award day `day`'s settle starts, at the earliest: 7.5's
/// [`settle_start_ms`], and on a day rule version 5's award rule covers
/// (`chain_exec::settle::covers_day`, from the rule set at the day's
/// 00:00 UTC) not before the block after the one that applies TDH day
/// `day + 1` (`settle::AttestRule::waits`): that block's start plus a slot.
/// Applied with its block no longer known, or still pending, the apply is
/// taken at the earliest the node expects it, once that day's Ethereum
/// blocks are final, its 00:00 UTC plus 15 minutes (the node's convention);
/// while pending, nor before the head's next slot, so the time is never
/// one already past. The earliest, never a promise: an empty slot, or a
/// walk capped at awardWalkDaysMax after a TDH stall, makes it later.
pub fn award_settle_ms(sched: &Schedule, day: u32, next: NextTdh) -> Option<u64> {
    let epochs = settle_start_ms(sched, day)?;
    if !chain_exec::settle::covers_day(sched, day) {
        return Some(epochs);
    }
    let slot_ms = |at: u64| Some(u64::from(sched.rules_at(sched.slot_at_ms(at)?)?.slot_ms));
    let final_ms = node_api::tdh_alerts::final_ms(day.saturating_add(1));
    let apply = match next {
        NextTdh::AppliedAt(at) => at,
        NextTdh::Applied => final_ms,
        NextTdh::Pending { head_ms } => final_ms.max(head_ms.saturating_add(slot_ms(head_ms)?)),
    };
    Some(epochs.max(apply.saturating_add(slot_ms(apply)?)))
}

/// TDH day `day + 1` as the read knows it: applied at its block's start
/// while the days read lists the apply; applied when the finalized state
/// has it or the chain's next day is past it; else pending.
fn next_tdh(read: &ChainRead, day: u32) -> NextTdh {
    let next = day.saturating_add(1);
    let listed = read.days.days.iter().find(|d| d.day == next).and_then(|d| d.applied);
    if let Some(a) = listed {
        return NextTdh::AppliedAt(a.time_ms);
    }
    if next <= read.finalized_tdh_day || read.days.next_day.is_some_and(|n| next < n) {
        return NextTdh::Applied;
    }
    NextTdh::Pending { head_ms: read.head.time_ms }
}

/// When day `day`'s settle starts by 7.5 alone: the first block whose
/// epoch is at least the epoch of the day's last slot plus
/// `voteInclusionEpochs`, at that slot's start. Under rule version 5's
/// award rule a covered day waits for its TDH too ([`award_settle_ms`]).
pub fn settle_start_ms(sched: &Schedule, day: u32) -> Option<u64> {
    let last = sched.slot_at_ms(u64::from(day).checked_add(1)?.checked_mul(DAY_MS)?.checked_sub(1)?)?;
    let last_epoch = sched.epoch(last)?;
    // A few epochs on: 3.2 holds the window to a day.
    let most = u64::from(sched.rules_at(last)?.slots_per_epoch).saturating_mul(64);
    let mut s = last.checked_add(1)?;
    for _ in 0..most {
        // The window in force at that block (7.5).
        let vie = u64::from(sched.rules_at(s)?.vote_inclusion_epochs);
        if sched.epoch(s)? >= last_epoch.checked_add(vie)? {
            return sched.slot_start_ms(s);
        }
        s = s.checked_add(1)?;
    }
    None
}

/// The latest fault the chain proved against the account's keys, with
/// the day state's Incident gives it.
fn incident(acc: &AccountRead, index: &Index, read: &ChainRead) -> Option<Incident> {
    let ids: Vec<B32> = acc.keys.iter().map(|k| k.key_id).collect();
    let (blk, fault) = index.faults_of(&acc.account, &ids, read).into_iter().next()?;
    let key = acc.keys.iter().find(|k| k.key_id == fault.key_id && k.pubkey != [0; 48])?;
    let kind = match fault.kind {
        Fault::DOUBLE_VOTE => IncidentKind::DoubleVote,
        Fault::SURROUND_VOTE => IncidentKind::SurroundVote,
        Fault::DOUBLE_PROPOSAL => IncidentKind::DoubleProposal,
        _ => return None,
    };
    let day = if acc.incident_day != 0 { acc.incident_day } else { blk.day };
    Some(Incident { day, date: date_of(day), kind, evidence_height: blk.height, key: key_code(&key.pubkey) })
}

/// The account's named keys, each with its part of the latest settled
/// day's award, or its share of the account's weight before any day has
/// settled; the parts add up to 1 by largest remainders.
fn keys(acc: &AccountRead, index: &Index, read: &ChainRead) -> Vec<AwardKey> {
    let named: Vec<_> = acc.keys.iter().filter(|k| k.named).collect();
    let rows = index.settled_of(&acc.account, read);
    let latest = rows.iter().map(|(_, s)| s.cycle).max();
    let mut weights: BTreeMap<B32, u128> = BTreeMap::new();
    if let Some(day) = latest {
        for (_, s) in rows.iter().filter(|(_, s)| s.cycle == day && s.key_id != [0; 32]) {
            let w = weights.entry(s.key_id).or_insert(0);
            *w = w.saturating_add(s.award);
        }
    }
    let ids: BTreeSet<B32> = named.iter().map(|k| k.key_id).collect();
    weights.retain(|k, w| ids.contains(k) && *w > 0);
    if weights.is_empty() {
        weights = named.iter().map(|k| (k.key_id, u128::from(k.share))).filter(|(_, w)| *w > 0).collect();
    }
    let list: Vec<(B32, u128)> = weights.into_iter().collect();
    let total = list.iter().map(|(_, w)| *w).fold(0u128, u128::saturating_add);
    let parts = split_largest_remainder(10_000, &list, total).map(|s| s.shares).unwrap_or_default();
    named
        .iter()
        .map(|k| {
            let bps = parts.get(&k.key_id).copied().unwrap_or(0);
            AwardKey {
                code: key_code(&k.pubkey),
                name: k.name.clone(),
                share: format!("{}.{:04}", bps / 10_000, bps % 10_000),
            }
        })
        .collect()
}
