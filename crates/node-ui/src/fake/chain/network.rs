//! The fake's network awards (`GET /api/v1/awards/network/...`): twelve
//! keys of nine accounts, this computer's account among them with two,
//! and a made-up turn for every slot of every day, so the three routes
//! agree with one another: a day's per-key blocks and votes are the sums
//! of its blocks' rows, and a paid figure is its keys' parts.
//!
//! Each story's chain shows every case the page draws:
//! - its first five days are from before the release that records blocks
//!   and votes (`recorded` none, the first day unknown), the sixth part
//!   recorded (from 09:36 UTC);
//! - days 11 to 13 were paid together on day 13, after a gap;
//! - yesterday settled at 00:04, today is open;
//! - now and then a vote no roster copy placed shows with no key code;
//! - every 40th slot is empty, so a block's height is its slot less the
//!   empty slots before it, the same in every route ([`FakeChain::height_of`]).
//!
//! It never shows a closing day (its moments are past 00:04), awards part
//! or not recorded, or a day with no block count.

use node_api::chain::{
    Amount, AwardParts, BlockProposer, ChainApiError, Coverage, DayState, DayVotes, Earners, NetworkBlock,
    NetworkBlocks, NetworkDay, NetworkDayRow, NetworkDays, NetworkKey, NetworkVote, Paid, PaidFor, PaidParts, Recorded,
    SettleSpan,
};

use super::{date_of, label, ChainStory, FakeChain, DAY_MS, E};
use crate::fake::ACCOUNT;

pub(super) const SLOTS: u64 = 2_880;
const SLOTS_PER_EPOCH: u64 = 8;
/// Every this many slots, one has no block: slot 0 (the anchor's) and each
/// multiple after it.
pub(super) const EMPTY_EVERY: u64 = 40;
/// The day's issuance, as on the chain's first days: 8,975,396.
const ISSUANCE: u128 = 8_975_396 * E;
/// Days from the start: before it nothing records blocks and votes; on it,
/// slots from this one on.
const RECORDED_FROM_DAY: u32 = 5;
const RECORDED_FROM_SLOT: u64 = 1_152;
/// The days paid together, from the start: the first and the last.
const LUMP: (u32, u32) = (11, 13);

/// A key of the fake's roster.
pub(super) struct Key {
    pub id: String,
    pub code: String,
    pub account: String,
    pub weight: u64,
}

/// The roster: twelve keys, this computer's account holding two: this
/// computer's own key (`9f3a2c71`) and its other computer's (`4c1b77e0`),
/// as GET /chain/me and the authorization name them. In the order of the
/// made-up keys they stand in for, which the story's turns are drawn on.
pub(super) fn roster() -> Vec<Key> {
    let accounts = [0u8, 0, 1, 2, 2, 3, 4, 5, 6, 7, 8, 8];
    let mut keys: Vec<Key> = accounts
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let id = label(&format!("network key {i}"));
            let account = if *a == 0 { ACCOUNT.to_string() } else { address(*a) };
            Key { code: id[58..66].to_string(), id, account, weight: 18_000_000 + 2_750_000 * (i as u64 % 5) }
        })
        .collect();
    keys.sort_by(|a, b| a.id.cmp(&b.id));
    // This computer's account's two keys, by their real names.
    let own =
        [(crate::fake::KEY, &crate::fake::PUBKEY[90..]), (crate::fake::OTHER_KEY, &crate::fake::OTHER_PUBKEY[90..])];
    for (k, (id, code)) in keys.iter_mut().filter(|k| k.account == ACCOUNT).zip(own) {
        (k.id, k.code) = (id.to_string(), code.to_string());
    }
    keys
}

/// The network's account `n`; the first starts `0x5eed`, as one holder's
/// address does, so a search for those digits finds two accounts.
pub(super) fn address(n: u8) -> String {
    let h = label(&format!("network account {n}"));
    if n == 1 {
        return format!("0x5eed{}", &h[30..66]);
    }
    format!("0x{}", &h[26..66])
}

/// A number from 0 to 999 for `(a, b)`, the same every run.
pub(super) fn noise(a: u64, b: u64) -> u64 {
    let mut x = a.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ b.wrapping_mul(0xc2b2_ae3d_27d4_eb4f);
    x ^= x >> 31;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 29;
    x % 1_000
}

/// One slot of the fake chain: its proposer, or none for an empty slot,
/// and the votes its block carried for the slot before it.
pub(super) struct Slot {
    pub slot: u64,
    pub proposer: Option<usize>,
    /// `(roster place, w)`.
    pub votes: Vec<(usize, u64)>,
}

/// What this computer's account does on the fake chain in the story told:
/// its keys propose in their turns wherever the chain runs here, a home
/// over Tor too (W10), and vote only while it is on the day's list of
/// validators, so the Chain page's headline, strip and blocks table tell
/// one story.
#[derive(Clone, Copy)]
pub(super) struct Mine {
    pub proposes: bool,
    pub votes: bool,
}

pub(super) fn slot_of(keys: &[Key], slot: u64, mine: Mine) -> Slot {
    let empty = slot.is_multiple_of(EMPTY_EVERY);
    let ours = |p: usize| keys[p].account == ACCOUNT;
    let proposer = (!empty).then(|| {
        let mut p = usize::try_from(noise(slot, 2)).unwrap_or(0) % keys.len();
        // a story where this account makes no blocks: the turn goes to the
        // next key of another account
        while !mine.proposes && ours(p) {
            p = (p + 1) % keys.len();
        }
        p
    });
    // Each key votes once an epoch, in the slot its place gives it; a
    // block carries the slot before's votes, an empty slot none.
    let voted = slot.saturating_sub(1);
    let votes = if empty || slot == 0 {
        Vec::new()
    } else {
        (0..keys.len())
            .filter(|k| (*k as u64 + voted).is_multiple_of(SLOTS_PER_EPOCH) && noise(voted, *k as u64 + 10) >= 60)
            .filter(|k| mine.votes || !ours(*k))
            .map(|k| (k, if noise(voted, k as u64 + 40) < 8 { 0 } else { keys[k].weight }))
            .collect()
    };
    Slot { slot, proposer, votes }
}

/// A day's sums per key: blocks, votes above 0, votes of weight 0, weight.
#[derive(Clone, Copy, Default)]
pub(super) struct Tally {
    pub blocks: u32,
    pub votes: u32,
    pub zero: u32,
    pub weight: u128,
}

impl FakeChain {
    /// This account's part in the story (see [`Mine`]).
    pub(super) fn mine(&self) -> Mine {
        let on = self.roster().on;
        Mine { proposes: on && self.proposes(), votes: on }
    }

    /// Whether the fake chain's block at `slot` is this computer's
    /// account's: the Chain page's own turns.
    pub(super) fn ours(&self, slot: u64) -> bool {
        let keys = roster();
        slot_of(&keys, slot, self.mine()).proposer.is_some_and(|p| keys[p].account == ACCOUNT)
    }

    /// The blocks this account made on the head's day, and its votes with
    /// weight that the day's blocks carried: GET /awards `today`, as the
    /// Chain page's blocks table counts them.
    pub(super) fn own_today(&self) -> (u32, u32) {
        let Some((day, _)) = self.net_head() else { return (0, 0) };
        let keys = roster();
        let mine = self.mine();
        let range = self.net_slots(day);
        let (mut blocks, mut votes) = (0u32, 0u32);
        for s in range.clone() {
            let slot = slot_of(&keys, s, mine);
            if slot.proposer.is_some_and(|p| keys[p].account == ACCOUNT) {
                blocks += 1;
            }
            // the votes today's blocks carried, as its blocks table lists them
            votes += slot.votes.iter().filter(|(k, w)| *w > 0 && keys[*k].account == ACCOUNT).count() as u32;
        }
        (blocks, votes)
    }

    fn net_start(&self) -> Option<u32> {
        (!self.no_start()).then(|| self.start_day())
    }

    pub(super) fn net_head(&self) -> Option<(u32, u64)> {
        let h = self.head()?;
        Some((u32::try_from(h.time / DAY_MS).unwrap_or(0), h.slot))
    }

    pub(super) fn net_as_of(&self) -> node_api::chain::AsOf {
        let h = self.head();
        node_api::chain::AsOf {
            height: h.as_ref().map_or(0, |b| b.height),
            time: h.map_or(self.now, |b| b.time),
            final_: false,
        }
    }

    pub(super) fn net_symbol(&self, day: u32) -> String {
        if self.story == ChainStory::After6529 && day >= self.switch_day() {
            "$6529".into()
        } else {
            "$fake6529".into()
        }
    }

    pub(super) fn net_reads(&self) -> Result<(), ChainApiError> {
        match self.story {
            ChainStory::Off => Err(ChainApiError::NotFound),
            ChainStory::OffError => Err(ChainApiError::Unavailable),
            _ => Ok(()),
        }
    }

    /// Day `day`'s slots, from the fake's chain start, up to the head's on
    /// the open day.
    fn net_slots(&self, day: u32) -> std::ops::Range<u64> {
        let start = self.start_day();
        let lo = u64::from(day.saturating_sub(start)) * SLOTS;
        let hi = match self.net_head() {
            Some((d, slot)) if d == day => slot + 1,
            _ => lo + SLOTS,
        };
        lo..hi
    }

    /// The height of the block at `slot`, or of the last block before it
    /// for an empty slot: its slot less the empty slots after the anchor's.
    pub(super) fn height_of(slot: u64) -> u64 {
        slot - slot / EMPTY_EVERY
    }

    pub(super) fn recorded_from(&self, day: u32) -> Option<u64> {
        let rel = day.checked_sub(self.start_day())?;
        match rel.cmp(&RECORDED_FROM_DAY) {
            std::cmp::Ordering::Less => None,
            std::cmp::Ordering::Equal => Some(u64::from(rel) * SLOTS + RECORDED_FROM_SLOT),
            std::cmp::Ordering::Greater => Some(u64::from(rel) * SLOTS),
        }
    }

    /// Day `day`'s sums per key, from the blocks at or after slot `from`
    /// when given (what was recorded), and its blocks in all. A vote for
    /// a slot rides in the next slot's block, so the day's last slot's
    /// votes are in the next day's first block, which the open day doesn't
    /// have yet.
    pub(super) fn tally(&self, keys: &[Key], day: u32, from: Option<u64>) -> (Vec<Tally>, u32) {
        let mut t = vec![Tally::default(); keys.len()];
        let range = self.net_slots(day);
        let from = from.unwrap_or(0);
        let mut blocks = 0u32;
        for s in range.clone() {
            if let Some(p) = slot_of(keys, s, self.mine()).proposer {
                blocks += 1;
                if s >= from {
                    t[p].blocks += 1;
                }
            }
        }
        let carried_to = if self.state_of(day) == DayState::Open { range.end } else { range.end + 1 };
        for s in (range.start + 1).max(from)..carried_to {
            for (k, w) in slot_of(keys, s, self.mine()).votes {
                if w > 0 {
                    t[k].votes += 1;
                } else {
                    t[k].zero += 1;
                }
                t[k].weight += u128::from(w);
            }
        }
        (t, blocks)
    }

    fn state_of(&self, day: u32) -> DayState {
        match self.net_head() {
            Some((d, _)) if day >= d => DayState::Open,
            _ => DayState::Settled,
        }
    }

    /// The day's paid rows, `(key place or None for an account's own
    /// bucket, its account, sums)`, for a day whose last day it is.
    pub(super) fn paid_rows(&self, keys: &[Key], day: u32) -> Vec<(Option<usize>, String, [u128; 6])> {
        let rel = day.saturating_sub(self.start_day());
        if self.state_of(day) != DayState::Settled || (LUMP.0..LUMP.1).contains(&rel) {
            return Vec::new();
        }
        let days: Vec<u32> =
            if rel == LUMP.1 { (LUMP.0..=LUMP.1).map(|r| self.start_day() + r).collect() } else { vec![day] };
        let w: u128 = keys.iter().map(|k| u128::from(k.weight)).sum();
        let t_v = w * u128::from(SLOTS / SLOTS_PER_EPOCH);
        let tallies: Vec<Vec<Tally>> = days.iter().map(|d| self.tally(keys, *d, None).0).collect();
        let mut rows: Vec<(Option<usize>, String, [u128; 6])> = Vec::new();
        for (i, k) in keys.iter().enumerate() {
            let (mut bp, mut vp) = (0u128, 0u128);
            for t in &tallies {
                bp += ISSUANCE / 2 * u128::from(t[i].blocks) / u128::from(SLOTS);
                vp += ISSUANCE / 2 * t[i].weight / t_v;
            }
            let age = u128::from(rel + 1).min(91);
            let award = bp + vp;
            let released = award * (age - 1) / 91 / 2;
            rows.push((Some(i), k.account.clone(), [award, bp, vp, released, award * age * 9 / 10, 0]));
        }
        // each account with two keys has its own bucket too: its award 0
        for (i, k) in keys.iter().enumerate() {
            if keys.iter().filter(|o| o.account == k.account).count() > 1
                && keys.iter().position(|o| o.account == k.account) == Some(i)
            {
                rows.push((None, k.account.clone(), [0, 0, 0, 1_250 * E + u128::from(rel) * E, 0, 0]));
            }
        }
        rows
    }

    pub(super) fn paid_for_of(&self, day: u32) -> PaidFor {
        let rel = day.saturating_sub(self.start_day());
        if rel < RECORDED_FROM_DAY {
            PaidFor { first_day: None, last_day: day }
        } else if rel == LUMP.1 {
            PaidFor { first_day: Some(self.start_day() + LUMP.0), last_day: day }
        } else {
            PaidFor { first_day: Some(day), last_day: day }
        }
    }

    fn paid_with_of(&self, day: u32) -> Vec<u32> {
        let rel = day.saturating_sub(self.start_day());
        let last = self.start_day() + LUMP.1;
        if (LUMP.0..LUMP.1).contains(&rel) && self.state_of(last) == DayState::Settled {
            vec![last]
        } else {
            Vec::new()
        }
    }

    fn turns_coverage(&self, day: u32) -> Coverage {
        match day.checked_sub(self.start_day()) {
            Some(rel) if rel > RECORDED_FROM_DAY => Coverage::All,
            Some(RECORDED_FROM_DAY) => Coverage::Part,
            _ => Coverage::None,
        }
    }

    fn settle_span(&self, day: u32) -> Option<SettleSpan> {
        if self.state_of(day) != DayState::Settled || !self.paid_with_of(day).is_empty() {
            return None;
        }
        if (LUMP.0..LUMP.1).contains(&day.saturating_sub(self.start_day())) {
            return None;
        }
        let first = u64::from(day + 1 - self.start_day()) * SLOTS + 8;
        Some(SettleSpan { first_height: Self::height_of(first), last_height: Self::height_of(first + 2), final_: true })
    }

    fn day_row(&self, keys: &[Key], day: u32) -> NetworkDayRow {
        let rows = self.paid_rows(keys, day);
        let (_, blocks) = self.tally(keys, day, None);
        let state = self.state_of(day);
        let paid = (!rows.is_empty()).then(|| paid_of(rows.iter().map(|r| &r.2)));
        let earners = (!rows.is_empty()).then(|| {
            let paid: Vec<_> = rows.iter().filter(|r| r.0.is_some() && r.2[0] > 0).collect();
            let mut accounts: Vec<&String> = paid.iter().map(|r| &r.1).collect();
            accounts.sort();
            accounts.dedup();
            Earners { accounts: accounts.len() as u32, keys: paid.len() as u32 }
        });
        let turns = self.turns_coverage(day);
        NetworkDayRow {
            day,
            date: date_of(day),
            currency: self.net_symbol(day),
            state,
            // the node's rule: settled, from final blocks, no mark part
            final_: state == DayState::Settled && self.settle_span(day).is_some() && turns != Coverage::Part,
            slots: Some(SLOTS as u32),
            blocks: Some(blocks),
            paid,
            paid_for: (!rows.is_empty()).then(|| self.paid_for_of(day)),
            paid_with: self.paid_with_of(day),
            earners,
            settle: self.settle_span(day),
            recorded: Recorded { awards: Coverage::All, blocks: turns, votes: turns },
        }
    }

    fn check_day(&self, day: u32) -> Result<(), ChainApiError> {
        self.net_reads()?;
        match (self.net_start(), self.net_head()) {
            (Some(s), Some((h, _))) if day >= s && day <= h => Ok(()),
            _ => Err(ChainApiError::NotFound),
        }
    }

    /// `GET /awards/network/days`.
    pub(super) fn net_days(
        &self,
        from: Option<u32>,
        to: Option<u32>,
        limit: u32,
    ) -> Result<NetworkDays, ChainApiError> {
        self.net_reads()?;
        let head_day = self.net_head().map_or(self.today, |(d, _)| d);
        let as_of = self.net_as_of();
        let (Some(first), Some(_)) = (self.net_start(), self.net_head()) else {
            return Ok(NetworkDays { first_day: self.net_start(), head_day, days: Vec::new(), next_to: None, as_of });
        };
        let keys = roster();
        let hi = to.unwrap_or(head_day).min(head_day);
        let lo = from.unwrap_or(first).max(first);
        let days: Vec<NetworkDayRow> = (lo..=hi).rev().take(limit as usize).map(|d| self.day_row(&keys, d)).collect();
        let next_to = days.last().map(|r| r.day).filter(|d| *d > lo).map(|d| d - 1);
        Ok(NetworkDays { first_day: Some(first), head_day, days, next_to, as_of })
    }

    /// `GET /awards/network/day/{d}`.
    pub(super) fn net_day(&self, day: u32, after: u32, limit: u32) -> Result<NetworkDay, ChainApiError> {
        self.check_day(day)?;
        let keys = roster();
        let row = self.day_row(&keys, day);
        let (tally, _) = self.tally(&keys, day, self.recorded_from(day));
        let turns = self.turns_coverage(day);
        let counted = turns != Coverage::None;
        let paid = self.paid_rows(&keys, day);
        let paid_for = (!paid.is_empty()).then(|| self.paid_for_of(day));
        let mut rows: Vec<NetworkKey> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let t = tally[i];
                let p = paid.iter().find(|r| r.0 == Some(i)).map(|r| paid_of(std::iter::once(&r.2)));
                NetworkKey {
                    rank: 0,
                    key_id: Some(k.id.clone()),
                    // A code comes from a roster copy in the day's logs or
                    // its neighbours', none of which exist before the
                    // records start.
                    key_code: (day + 1 >= self.start_day() + RECORDED_FROM_DAY).then(|| k.code.clone()),
                    account: k.account.clone(),
                    blocks: counted.then_some(t.blocks),
                    votes: counted.then_some(t.votes),
                    votes_zero_weight: counted.then_some(t.zero),
                    vote_weight: counted.then_some(Amount(t.weight)),
                    paid_for: p.as_ref().and(paid_for),
                    paid: p,
                }
            })
            .collect();
        for r in paid.iter().filter(|r| r.0.is_none()) {
            rows.push(NetworkKey {
                rank: 0,
                key_id: None,
                key_code: None,
                account: r.1.clone(),
                blocks: None,
                votes: None,
                votes_zero_weight: None,
                vote_weight: None,
                paid: Some(paid_of(std::iter::once(&r.2))),
                paid_for,
            });
        }
        let award = |k: &NetworkKey| k.paid.as_ref().map_or(0, |p| p.award.total.0);
        let weight = |k: &NetworkKey| k.vote_weight.map_or(0, |w| w.0);
        rows.sort_by(|a, b| {
            award(b)
                .cmp(&award(a))
                .then(weight(b).cmp(&weight(a)))
                .then(b.blocks.cmp(&a.blocks))
                .then(a.key_id.is_none().cmp(&b.key_id.is_none()))
                .then(a.key_id.cmp(&b.key_id))
                .then(a.account.cmp(&b.account))
        });
        for (i, r) in rows.iter_mut().enumerate() {
            r.rank = i as u32 + 1;
        }
        let total = rows.len() as u32;
        let page: Vec<NetworkKey> = rows.into_iter().skip(after as usize).take(limit as usize).collect();
        let shown = after + page.len() as u32;
        let votes = counted.then(|| DayVotes {
            count: tally.iter().map(|t| u64::from(t.votes)).sum(),
            weight: Amount(tally.iter().map(|t| t.weight).sum()),
            zero_weight: tally.iter().map(|t| u64::from(t.zero)).sum(),
        });
        Ok(NetworkDay {
            day,
            date: row.date,
            currency: row.currency,
            state: row.state,
            final_: row.final_,
            slots: row.slots,
            blocks: row.blocks,
            votes,
            paid: row.paid,
            paid_for: row.paid_for,
            paid_with: row.paid_with,
            earners: row.earners,
            settle: row.settle,
            recorded: row.recorded,
            keys: page,
            total_keys: total,
            next_after: (shown < total).then_some(shown),
            as_of: self.net_as_of(),
        })
    }

    /// `GET /awards/network/day/{d}/blocks`, with `proposer` only that
    /// account's blocks.
    pub(super) fn net_blocks(
        &self,
        day: u32,
        after_slot: Option<u64>,
        limit: u32,
        proposer: Option<&str>,
    ) -> Result<NetworkBlocks, ChainApiError> {
        self.check_day(day)?;
        let keys = roster();
        let (_, blocks) = self.tally(&keys, day, None);
        let from = self.recorded_from(day);
        let start = u64::from(self.start_day()) * DAY_MS;
        let range = self.net_slots(day);
        let recorded: Vec<Slot> = range
            .clone()
            .filter(|s| from.is_some_and(|f| *s >= f))
            .map(|s| slot_of(&keys, s, self.mine()))
            .filter(|s| s.proposer.is_some())
            .collect();
        let n = recorded.len() as u32;
        let made_by = |s: &&Slot| proposer.is_none_or(|p| s.proposer.is_some_and(|k| keys[k].account == p));
        let page: Vec<&Slot> =
            recorded.iter().filter(|s| after_slot.is_none_or(|a| s.slot > a)).filter(made_by).collect();
        let rows: Vec<NetworkBlock> = page
            .iter()
            .take(limit as usize)
            .map(|s| {
                let p = &keys[s.proposer.unwrap_or(0)];
                NetworkBlock {
                    slot: s.slot,
                    time: start + s.slot * 30_000,
                    height: Self::height_of(s.slot),
                    root: super::explorer::block_root(s.slot),
                    final_: Self::height_of(s.slot) <= self.final_height(),
                    safe: Self::height_of(s.slot) <= self.safe_height(),
                    proposer: BlockProposer {
                        key_id: p.id.clone(),
                        key_code: Some(p.code.clone()),
                        account: Some(p.account.clone()),
                        backup: false,
                    },
                    votes: s
                        .votes
                        .iter()
                        .map(|(k, w)| NetworkVote {
                            slot: s.slot - 1,
                            key_id: keys[*k].id.clone(),
                            // now and then a vote no roster copy placed
                            key_code: (noise(s.slot, 77) >= 4).then(|| keys[*k].code.clone()),
                            account: keys[*k].account.clone(),
                            w: Amount(u128::from(*w)),
                        })
                        .collect(),
                }
            })
            .collect();
        let next_after_slot = (page.len() > rows.len()).then(|| rows.last().map(|r| r.slot)).flatten();
        Ok(NetworkBlocks {
            day,
            date: date_of(day),
            slots: Some(SLOTS as u32),
            blocks: Some(blocks),
            recorded: self.turns_coverage(day),
            not_recorded: Some(blocks.saturating_sub(n)),
            rows,
            next_after_slot,
            as_of: self.net_as_of(),
        })
    }
}

/// Rows' sums as a paid figure: `[award, blocks part, votes part,
/// released, unvested, fees]`.
fn paid_of<'a>(rows: impl Iterator<Item = &'a [u128; 6]>) -> Paid {
    let mut s = [0u128; 6];
    for r in rows {
        for (a, b) in s.iter_mut().zip(r) {
            *a += b;
        }
    }
    Paid {
        award: AwardParts { total: Amount(s[0]), blocks_part: Amount(s[1]), votes_part: Amount(s[2]) },
        parts: PaidParts {
            proposer_issued: Amount(s[1]),
            voter_issued: Amount(s[2]),
            proposer_returned: Amount(0),
            voter_returned: Amount(0),
        },
        released: Amount(s[3]),
        fees: Amount(s[5]),
        forfeited: Amount(0),
        credit_fees: Amount(0),
        unvested: Amount(s[4]),
    }
}
