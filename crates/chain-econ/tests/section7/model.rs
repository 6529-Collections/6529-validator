//! Section 7's state and its bookkeeping, ported from the reference's
//! `settle.py` function by function (each names its
//! original), with the money through [`Money`]: the lists and their
//! ranges (7.3, 7.5), enrolment and the block's end weights, the incident
//! periods' writes (7.2), the start over a range, the walk in chunks with
//! its folds and leavers, the off-roster list and its best-effort walk,
//! the dust close and the finish (7.5), and the next payout (7.4).
//!
//! A unit is built as the reference's dict, so a replay compares it whole
//! with the vector's. The payout is chain-exec's where it reads a route
//! (1.11): there the unit's credits come from the vector, checked against
//! the amount, and every other payout's one credit is built here.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::{
    DayAward, DaysIn, Incident, Lin, Money, PassedIn, Split, Splits, StartDay, StartKey, UnitPrices, Vest, B32,
};
use chain_econ::linear::VestEntry;

pub const ZERO: B32 = [0; 32];
pub const UNVESTED: u8 = 3;
pub const FEE_ACCRUAL: u8 = 4;
pub const SYSTEM: u8 = 11;
pub const CLAIMABLE: u8 = 27;
pub const AUTO: u8 = 1;
pub const CLAIM: u8 = 2;
pub const ACTIVE: u8 = 1;

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// A bucket's Balance holder: the account for its own bucket, else
/// `H("6529.KeyBucket.v1", account, keyId)`.
pub fn holder(a: &B32, k: &B32) -> B32 {
    if *k == ZERO {
        return *a;
    }
    chain_tx::hash::Abi::tagged("6529.KeyBucket.v1").bytes32(a).bytes32(k).hash()
}

/// A Bucket record (7.3, 7.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bucket {
    pub index: u32,
    pub last_day: u32,
    pub cycle: u32,
    pub award: u128,
    pub released: u128,
    pub fees: u128,
    pub forfeited: u128,
    pub charged: u128,
}

/// SettleCursor (7.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    pub finished_day: u32,
    pub day: u32,
    pub accounts: u32,
    pub walk_end: u32,
    pub prev_day_end: u32,
    pub day_end: u32,
    pub next: u32,
    pub buckets_left: u32,
    pub credits_left: u32,
    pub day_credits_left: u32,
    pub step: u8,
    pub splits: Splits,
}

/// The cursor's three ranges (settle.RANGES).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Range {
    Walk,
    PrevDay,
    Day,
}

pub const RANGES: [Range; 3] = [Range::Walk, Range::PrevDay, Range::Day];

impl Cursor {
    pub fn end(&self, r: Range) -> u32 {
        match r {
            Range::Walk => self.walk_end,
            Range::PrevDay => self.prev_day_end,
            Range::Day => self.day_end,
        }
    }
    pub fn set_end(&mut self, r: Range, x: u32) {
        match r {
            Range::Walk => self.walk_end = x,
            Range::PrevDay => self.prev_day_end = x,
            Range::Day => self.day_end = x,
        }
    }
}

/// OffRosterWalk (7.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OffWalk {
    pub count: u32,
    pub next: u32,
    pub left: u32,
}

/// A KeyDay record (7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyDay {
    pub account: B32,
    pub blocks: u128,
    pub votes: u128,
    pub index: u32,
}

/// A Principal's settle reads: its status and `mergedInto` (5.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Principal {
    pub status: u8,
    pub merged_into: B32,
}

/// The rule values a block's settle reads (3.2, 7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct R7 {
    pub issuance_start_day: u32,
    pub proposer_share_bps: u16,
    pub vest: Vest,
    pub max_payout_credits: u32,
    pub max_settle_credits: u32,
    pub payout_credit_fee: u128,
    pub system_chunk_items: u32,
    pub off_roster_settle_days: u32,
    pub off_roster_work_bps: u32,
    pub system_work_bps: u32,
    pub max_ru: u64,
    pub slot_ms: u64,
    /// 7.4 under vestRule 2 in the rule set in force (D181), else None.
    pub lin: Option<Lin>,
}

impl R7 {
    /// The block's system budget (5.1).
    pub fn system_budget(&self) -> u64 {
        (u128::from(self.system_work_bps) * u128::from(self.max_ru) / 10_000) as u64
    }
    /// settle.off_roster_share.
    pub fn off_share(&self) -> u64 {
        (u128::from(self.off_roster_work_bps) * u128::from(self.system_work_bps) * u128::from(self.max_ru)
            / 10_000
            / 10_000) as u64
    }
}

/// 7.5's work table, by name: rule version 1's and [L]'s (prices.py).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prices {
    pub start_key: u64,
    pub account: u64,
    pub bucket: u64,
    pub fold: u64,
    pub fold_linked: u64,
    pub fold_passed: u64,
    pub leave: u64,
    pub chunk: u64,
    pub mode: u64,
    pub to_claimable: u64,
    pub day_vest: u64,
    pub closed_form: u64,
    pub day_keyday: u64,
    pub range_day: u64,
    pub off_block: u64,
    pub credit: u64,
    pub credit_pends: u64,
    pub route: u64,
    /// 7.4 under vestRule 2 (D181, settle.py's WORK_VEST_ENTRIES,
    /// WORK_POOL_ENTRIES, WORK_LINEAR_DAY and WORK_LINEAR_RANGE):
    /// prices.py's VEST_READ_RU, 5,200, plus 500 of compute for a unit's
    /// list, and the read alone for the start's.
    pub vest_entries: u64,
    pub pool_entries: u64,
    pub linear_day: u64,
    pub linear_range: u64,
}

impl Prices {
    /// prices.from_reads at 5.4's cold read price, 3,700 RU: a 9 November
    /// price of `old` RU, `compute` of it the unit's own, the rest reads
    /// at 500.
    const fn v1(old: u64, compute: u64) -> u64 {
        compute + (old - compute) / 500 * 3_700
    }
    pub const V1: Prices = Prices {
        start_key: Prices::v1(3_000, 1_500),
        account: Prices::v1(2_000, 0),
        bucket: Prices::v1(3_500, 500),
        fold: Prices::v1(4_000, 0),
        fold_linked: Prices::v1(4_500, 0),
        fold_passed: Prices::v1(500, 0),
        leave: Prices::v1(1_000, 0),
        chunk: Prices::v1(2_500, 0),
        mode: Prices::v1(500, 0),
        to_claimable: Prices::v1(500, 0),
        day_vest: 500,
        closed_form: 1_500,
        day_keyday: Prices::v1(500, 0),
        range_day: Prices::v1(500, 0),
        off_block: Prices::v1(500, 0),
        credit: Prices::v1(1_500, 0),
        credit_pends: Prices::v1(2_500, 0),
        route: Prices::v1(500, 0),
        vest_entries: 5_200 + 500,
        pool_entries: 5_200,
        linear_day: 1_000,
        linear_range: 1_500,
    };
    /// Rule set L's, the 9 November prices (prices.L_PRICES).
    pub const L: Prices = Prices {
        start_key: 3_000,
        account: 2_000,
        bucket: 3_500,
        fold: 4_000,
        fold_linked: 4_500,
        fold_passed: 500,
        leave: 1_000,
        chunk: 2_500,
        mode: 500,
        to_claimable: 500,
        day_vest: 500,
        closed_form: 1_500,
        day_keyday: 500,
        range_day: 500,
        off_block: 500,
        credit: 1_500,
        credit_pends: 2_500,
        route: 500,
        vest_entries: 1_000,
        pool_entries: 500,
        linear_day: 1_000,
        linear_range: 1_500,
    };
    pub fn unit(&self) -> UnitPrices {
        UnitPrices {
            day_vest: self.day_vest,
            day_keyday: self.day_keyday,
            closed_form: self.closed_form,
            vest_entries: self.vest_entries,
            linear_day: self.linear_day,
            linear_range: self.linear_range,
            pool_entries: self.pool_entries,
            v1: *self == Prices::V1,
        }
    }
}

/// The reference's mutation switches (settle.py's module flags, 8.9), each
/// off in the rule: a run under one shows what the vectors' mutation
/// cases show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mutant {
    /// not FOLD_ON_FIRST_DAY: a key bucket folds into its own bucket on the
    /// day after its lastDay inside the walk.
    pub fold_in_walk: bool,
    /// not ENROLL_AT_DAY: a new bucket starts at its walk's first day.
    pub enroll_at_walk: bool,
    /// not FOLD_EXACT: a linked fold into a passed bucket waits a walk, and
    /// an own fold settles nothing around it.
    pub fold_waits: bool,
    /// FOLD_TO_NAMER: a dropped key's bucket folds to whichever account
    /// names the key.
    pub fold_to_namer: bool,
    /// not WALK_RANGE: a walk takes every account listed while it runs.
    pub no_range: bool,
    /// not LEAVE_TO_OFF: a leaver's own bucket settles in the walk first.
    pub leave_settles: bool,
    /// rangeWalk's: the finish a day short, each unit from the walk's first
    /// day.
    pub finish_short: bool,
    /// not OFF_KEEPS_PLACE: an account that rejoins while a switch's
    /// deletion runs leaves the off-roster list at once.
    pub off_drops_place: bool,
    /// OWN_FIRST_DAY_FRESH (the reference, vector `ownHeldStepLog`): an
    /// own bucket whose pending days start before the walk's first day
    /// reads that day from its Incident, not the step held, the reading
    /// before draft A. Modelled by the bucket's unit holding no step: an own
    /// bucket has no award days, so only `_forfeit_day` reads it, exact for
    /// days that run in one segment, as the log's do.
    pub own_first_day_fresh: bool,
    /// Not a mutation: a twin run, a log's blocks with a stand-in left out
    /// (7.2's write logs without their write), its blocks unchecked.
    pub twin: bool,
}

/// The settle's state: section 7's records, the balances it moves, and
/// the stand-ins for what other sections own (the authorization naming
/// each key, the principals and bindings a payout follows, the routes).
#[derive(Clone, Debug, Default)]
pub struct State {
    pub cursor: Cursor,
    pub settle_range: Option<u32>,
    pub day_splits: BTreeMap<u32, (Splits, u32)>,
    pub award_day: BTreeMap<u32, (u128, u32)>,
    pub key_day: BTreeMap<(u32, B32), KeyDay>,
    pub key_day_at: BTreeMap<(u32, u32), B32>,
    pub settle_account: BTreeMap<B32, (u32, u32)>,
    pub settle_at: BTreeMap<u32, B32>,
    pub bucket: BTreeMap<(B32, B32), Bucket>,
    pub bucket_at: BTreeMap<(B32, u32), B32>,
    pub incident: BTreeMap<B32, Incident>,
    pub off_at: BTreeMap<u32, B32>,
    pub off_account: BTreeMap<B32, u32>,
    pub off_walk: OffWalk,
    pub balance: BTreeMap<(u8, B32), u128>,
    pub forfeit_pool: u128,
    pub fee_pool: u128,
    pub issued: u128,
    /// Section 8's stand-in: the account whose authorization names each key.
    pub auth: BTreeMap<B32, B32>,
    pub principal: BTreeMap<B32, Principal>,
    /// AddressBinding: an address account's word to its principal.
    pub binding: BTreeMap<B32, B32>,
    /// AwardDelivery's mode for an account in CLAIM.
    pub mode: BTreeMap<B32, u8>,
    /// The accounts with a PayoutRoute record, whose payout chain-exec
    /// routes.
    pub routed: std::collections::BTreeSet<(B32, B32)>,
    /// Set when a unit's payout read a route, whose reads are chain-exec's.
    pub routed_payout: bool,
    /// The cycle day of the block under way (settle's `v.block_day`).
    pub block_day: Option<u32>,
    /// Ask chain-econ's bookkeeping beside the model's (`shadow`).
    pub shadow: bool,
    /// The rule's mutations, all off but in a mutation's run.
    pub mutant: Mutant,
    /// A switch's deletion under way (3.6, settle's `SW.under_way`).
    pub switch_under_way: bool,
    /// 7.4 under vestRule 2 (D181): VestEntries by (account, keyId), and
    /// ForfeitEntries. A list with no entry is no record.
    pub vest: BTreeMap<(B32, B32), Vec<VestEntry>>,
    pub pool_entries: Vec<VestEntry>,
    /// The day ForfeitEntries are settled through: the last day of the walk
    /// whose start wrote them (`Linear::check`'s `through`).
    pub pool_through: u32,
    /// settle.py's TRACE, kept while the linear log's model reads it
    /// (`super::Trace`); None in every other run.
    pub trace: Option<super::Trace>,
    /// What `issued` must be when the walk under way finishes: its first
    /// day's `issued_before` plus every day's `paid_issue`, as the start
    /// gave them (the awards archive's check of the start's running values
    /// against the units).
    pub walk_issue: Option<u128>,
    /// Whether an incident period was written while that walk ran: a join
    /// may then cover a day of it that its start read as uncovered, a later
    /// day, or the walk's first day for an account whose own bucket has
    /// pending days when the join lands before the account's first unit
    /// (firstDayJoinLog), and that day's share goes unpaid (7.2 in
    /// draft B, the draft rules).
    pub walk_written: bool,
}

/// A payout's credits as the vector gives them, for a payout that reads a
/// route (chain-exec's), taken in order.
pub type Expected<'a> = Option<&'a Value>;

impl State {
    /// settle.get_entries.
    pub fn entries(&self, a: &B32, k: &B32) -> Vec<VestEntry> {
        self.vest.get(&(*a, *k)).cloned().unwrap_or_default()
    }
    /// settle.put_entries: an empty list deletes the record.
    pub fn put_entries(&mut self, a: B32, k: B32, e: Vec<VestEntry>) {
        assert!(e.len() <= 90, "VestEntries holds at most 90 entries");
        if e.is_empty() {
            self.vest.remove(&(a, k));
        } else {
            self.vest.insert((a, k), e);
        }
    }
    pub fn bal(&self, kind: u8, h: &B32) -> u128 {
        self.balance.get(&(kind, *h)).copied().unwrap_or(0)
    }
    pub fn add(&mut self, kind: u8, h: B32, x: u128) {
        *self.balance.entry((kind, h)).or_insert(0) += x;
    }
    pub fn sub(&mut self, kind: u8, h: B32, x: u128) {
        let b = self.balance.entry((kind, h)).or_insert(0);
        *b = b.checked_sub(x).expect("a balance below 0");
    }
    pub fn set(&mut self, kind: u8, h: B32, x: u128) {
        self.balance.insert((kind, h), x);
    }

    // ---------------------------------------------------- 7.2 and 7.3

    /// settle.walk_end: the last day of the walk under way.
    pub fn walk_end(&self) -> u32 {
        self.settle_range.unwrap_or(self.cursor.day)
    }

    /// settle.open_day, o (7.2).
    pub fn open_day(&self) -> u32 {
        (if self.cursor.day != 0 { self.walk_end() } else { self.cursor.finished_day }) + 1
    }

    /// settle.unfinished_day, u (7.2), for `account` when given.
    pub fn unfinished_day(&self, account: Option<&B32>) -> u32 {
        let c = &self.cursor;
        let mut u = if c.day != 0 { c.day } else { c.finished_day + 1 };
        if let Some(b) = account.and_then(|a| self.bucket.get(&(*a, ZERO))) {
            if b.cycle != 0 && b.cycle + 1 < u {
                u = b.cycle + 1;
            }
        }
        u
    }

    pub fn incident(&self, a: &B32) -> Incident {
        self.incident.get(a).copied().unwrap_or_default()
    }

    /// settle.incident_step.
    pub fn incident_step(&self, a: &B32, day: u32) -> u8 {
        match self.incident.get(a) {
            Some(r) if r.step != 0 && r.from_day <= day && day <= r.to_day => r.step,
            _ => 0,
        }
    }

    /// settle.with_period.
    pub fn with_period(&self, rec: &Incident, f: u32, t: u32, step: u8, account: Option<&B32>) -> Incident {
        assert!(f >= self.open_day(), "a period starts at o or later (7.2)");
        if rec.step != 0 && rec.to_day >= self.unfinished_day(account) {
            return Incident {
                from_day: rec.from_day.min(f),
                to_day: rec.to_day.max(t),
                step: rec.step.max(step),
                ..*rec
            };
        }
        Incident { from_day: f, to_day: t, step, ..*rec }
    }

    /// settle.write_period.
    pub fn write_period(&mut self, a: B32, f: u32, t: u32, step: u8) {
        let rec = self.with_period(&self.incident(&a), f, t, step, Some(&a));
        if rec != self.incident(&a) {
            self.incident.insert(a, rec);
            self.walk_written |= self.walk_issue.is_some();
        }
    }

    /// settle.combine: a wallet's move from src to dst carries src's state.
    pub fn combine(&mut self, src: B32, dst: B32) {
        let (s, d) = (self.incident(&src), self.incident(&dst));
        if s == Incident::default() || src == dst {
            return;
        }
        let o = self.open_day();
        let mut rec = d;
        if s.step != 0 && s.to_day >= o {
            rec = self.with_period(&rec, s.from_day.max(o), s.to_day, s.step, Some(&dst));
        }
        rec.excluded_until_day = d.excluded_until_day.max(s.excluded_until_day);
        let mut days: Vec<u32> = [d.last_incident_day, d.prev_incident_day, s.last_incident_day, s.prev_incident_day]
            .into_iter()
            .filter(|x| *x != 0)
            .collect();
        days.sort_unstable_by(|a, b| b.cmp(a));
        days.dedup();
        days.extend([0, 0]);
        (rec.last_incident_day, rec.prev_incident_day) = (days[0], days[1]);
        if rec != d {
            self.incident.insert(dst, rec);
            self.walk_written |= self.walk_issue.is_some();
        }
    }

    fn settle_put(&mut self, i: u32, a: B32) {
        self.settle_at.insert(i, a);
        self.settle_account.get_mut(&a).unwrap().0 = i;
    }

    fn off_put(&mut self, i: u32, a: B32) {
        self.off_at.insert(i, a);
        self.off_account.insert(a, i + 1);
    }

    /// settle._to_off_roster.
    pub fn push_off_roster(&mut self, a: B32) {
        assert_eq!(self.settle_account[&a].1, 1);
        self.unlist(a);
        if self.off_account.contains_key(&a) {
            return;
        }
        let i = self.off_walk.count;
        let before = self.off_walk;
        self.off_put(i, a);
        self.off_walk.count = i + 1;
        if self.shadow {
            super::shadow::off_push(&before, &self.off_walk);
        }
    }

    /// settle._from_off_roster: a removal keeping the pass's order.
    pub fn remove_off_roster(&mut self, a: B32) {
        let i0 = self.off_account[&a] - 1;
        let mut i = i0;
        let ow = self.off_walk;
        let (last, mut nxt) = (ow.count - 1, ow.next);
        let mut moves = Vec::new();
        if i < nxt {
            if i != nxt - 1 {
                let x = self.off_at[&(nxt - 1)];
                self.off_put(i, x);
                moves.push((nxt - 1, i));
            }
            i = nxt - 1;
            nxt -= 1;
        }
        if i != last {
            let x = self.off_at[&last];
            self.off_put(i, x);
            moves.push((last, i));
        }
        self.off_at.remove(&last);
        self.off_account.remove(&a);
        self.off_walk = OffWalk { count: last, next: nxt.min(last), left: ow.left.min(last) };
        if self.shadow {
            super::shadow::off_remove(&ow, i0, &moves, &self.off_walk);
        }
    }

    /// settle._list_account: an account with no SettleAccount joins the
    /// end of the settle's list, leaving the off-roster list first.
    pub fn list_account(&mut self, a: B32) -> (u32, u32) {
        if let Some(sa) = self.settle_account.get(&a) {
            return *sa;
        }
        let on = self.off_account.contains_key(&a);
        let leaves = on && (self.mutant.off_drops_place || !self.switch_under_way);
        if self.shadow {
            super::shadow::listing_leaves(on, self.switch_under_way, leaves);
        }
        if leaves {
            self.remove_off_roster(a);
        }
        let i = self.cursor.accounts;
        self.settle_at.insert(i, a);
        self.settle_account.insert(a, (i, 1));
        self.cursor.accounts = i + 1;
        (i, 1)
    }

    /// settle._enroll.
    pub fn enroll(&mut self, a: B32, key: B32, day: u32) {
        assert_ne!(key, ZERO);
        let open = self.open_day();
        let at_day = !self.mutant.enroll_at_walk;
        if let Some(b) = self.bucket.get_mut(&(a, key)) {
            b.last_day = b.last_day.max(day);
            if at_day && b.cycle >= day && day >= open {
                b.cycle = day - 1;
            }
            self.earlier_day(a, day);
            return;
        }
        let (i, j) = self.list_account(a);
        self.earlier_day(a, day);
        self.bucket_at.insert((a, j), key);
        self.settle_account.insert(a, (self.settle_account.get(&a).map_or(i, |sa| sa.0), j + 1));
        let cycle = if at_day { day - 1 } else { 0 };
        self.bucket.insert((a, key), Bucket { index: j, last_day: day, cycle, ..Bucket::default() });
    }

    /// settle.credit_fees.
    pub fn credit_fees(&mut self, a: B32, key: B32, amount: u128, day: u32) {
        if amount == 0 {
            return;
        }
        self.add(FEE_ACCRUAL, holder(&a, &key), amount);
        if !self.bucket.contains_key(&(a, key)) {
            self.enroll(a, key, day);
        }
    }

    /// settle.earn.
    pub fn earn(&mut self, day: u32, a: B32, key: B32, blocks: u128, votes: u128) {
        if !self.key_day.contains_key(&(day, key)) {
            let ad = self.award_day.entry(day).or_insert((0, 0));
            let i = ad.1;
            ad.1 += 1;
            self.key_day_at.insert((day, i), key);
            self.key_day.insert((day, key), KeyDay { account: a, blocks: 0, votes: 0, index: i });
        }
        let kd = self.key_day.get_mut(&(day, key)).unwrap();
        kd.blocks += blocks;
        kd.votes += votes;
        let account = kd.account;
        self.enroll(account, key, day);
    }

    /// settle.slot_weight.
    pub fn slot_weight(&mut self, day: u32, w: u128) {
        if w != 0 {
            self.award_day.entry(day).or_insert((0, 0)).0 += w;
        }
    }

    /// settle.day_closed.
    pub fn day_closed(&self, day: u32, issuance_start_day: u32) -> bool {
        if day < issuance_start_day {
            return false;
        }
        let c = &self.cursor;
        day <= c.finished_day || (c.day != 0 && day <= self.walk_end())
    }

    // ---------------------------------------------------- the ranges

    /// settle._remove_bucket.
    pub fn remove_bucket(&mut self, a: B32, k: B32) {
        let b = self.bucket[&(a, k)];
        let (si, n) = self.settle_account[&a];
        let last = n - 1;
        assert!(1 <= b.index && b.index <= last);
        if b.index != last {
            let lk = self.bucket_at[&(a, last)];
            self.bucket_at.insert((a, b.index), lk);
            self.bucket.get_mut(&(a, lk)).unwrap().index = b.index;
        }
        self.bucket_at.remove(&(a, last));
        self.bucket.remove(&(a, k));
        self.settle_account.insert(a, (si, last));
    }

    /// settle._unlist: `a` leaves the settle's list, its place filled from
    /// the inside out so every range stays a prefix. Returns the moves.
    pub fn unlist(&mut self, a: B32) -> Vec<(u32, u32)> {
        let shadow = self.shadow.then(|| (super::shadow::cursor(self), self.settle_account[&a].0));
        let moves = self.unlist_model(a);
        if let Some((mut c, i)) = shadow {
            assert_eq!(c.unlist(i).unwrap(), moves, "chain-econ's unlist");
            super::shadow::same(&c, &self.cursor, "unlist");
        }
        moves
    }

    fn unlist_model(&mut self, a: B32) -> Vec<(u32, u32)> {
        let (mut i, _) = self.settle_account[&a];
        let c = self.cursor;
        let last = c.accounts - 1;
        if c.day != 0 && i < c.walk_end && !self.mutant.no_range {
            assert_eq!(i, c.next, "only the walk removes inside its range");
        }
        let mut order: Vec<Range> = if self.mutant.no_range { Vec::new() } else { RANGES.to_vec() };
        order.sort_by_key(|r| c.end(*r));
        let mut ends = c;
        let mut moves = Vec::new();
        for r in order {
            let e = ends.end(r);
            if i < e {
                if i != e - 1 {
                    let x = self.settle_at[&(e - 1)];
                    self.settle_put(i, x);
                    moves.push((e - 1, i));
                }
                i = e - 1;
                ends.set_end(r, e - 1);
            }
        }
        if i != last {
            let x = self.settle_at[&last];
            self.settle_put(i, x);
            moves.push((last, i));
        }
        self.settle_at.remove(&last);
        self.settle_account.remove(&a);
        self.cursor.accounts = last;
        for r in RANGES {
            self.cursor.set_end(r, ends.end(r));
        }
        moves
    }

    /// settle._into_range: listed account `a` joins range `inner` and every
    /// range that must contain it, a tie included. Returns the swaps.
    pub fn join_range(&mut self, a: B32, inner: Range) -> Vec<(u32, u32)> {
        let shadow = self.shadow.then(|| (super::shadow::cursor(self), self.settle_account[&a].0));
        let swaps = self.join_range_model(a, inner);
        if let Some((mut c, i)) = shadow {
            assert_eq!(c.into_range(i, super::shadow::range(inner)), swaps, "chain-econ's into_range");
            super::shadow::same(&c, &self.cursor, "into_range");
        }
        swaps
    }

    fn join_range_model(&mut self, a: B32, inner: Range) -> Vec<(u32, u32)> {
        let mut c = self.cursor;
        let mut i = self.settle_account[&a].0;
        // 7.5 [L] (lines 47354-47362): `inner` and every
        // range after it in RANGES, a tie included, taken by (end, index)
        // from the largest, settle.py's INTO_RANGE_CHAIN.
        let at = |x: Range| RANGES.iter().position(|y| *y == x).unwrap();
        let mut order: Vec<Range> = RANGES[at(inner)..].to_vec();
        order.sort_by_key(|r| std::cmp::Reverse((c.end(*r), at(*r))));
        let mut swaps = Vec::new();
        for r in order {
            let end = c.end(r);
            if i >= end {
                if i != end {
                    let x = self.settle_at[&end];
                    self.settle_put(i, x);
                    self.settle_put(end, a);
                    swaps.push((i, end));
                    i = end;
                }
                c.set_end(r, end + 1);
            }
        }
        for r in RANGES {
            self.cursor.set_end(r, c.end(r));
        }
        swaps
    }

    /// settle._earlier_day: a weight or credit for a day before the block's
    /// brings its account into dayEnd's range.
    pub fn earlier_day(&mut self, a: B32, day: u32) {
        if !self.mutant.no_range && matches!(self.block_day, Some(t) if day < t) {
            self.join_range(a, Range::Day);
        }
    }

    /// settle._into_walk: a fold's destination joins the walk's range.
    pub fn join_walk(&mut self, a: B32) {
        if self.cursor.day != 0 && !self.mutant.no_range {
            self.join_range(a, Range::Walk);
        }
    }

    /// settle.day_boundary: the first block of each day marks the day.
    pub fn day_boundary(&mut self, day: u32, parent_day: Option<u32>) {
        let shadow = self.shadow.then(|| super::shadow::cursor(self));
        self.day_boundary_model(day, parent_day);
        if let Some(mut c) = shadow {
            c.day_boundary(parent_day, day);
            super::shadow::same(&c, &self.cursor, "day_boundary");
        }
    }

    fn day_boundary_model(&mut self, day: u32, parent_day: Option<u32>) {
        self.block_day = Some(day);
        if parent_day.is_none_or(|p| day > p) {
            let c = &mut self.cursor;
            let prev = if parent_day == Some(day - 1) { c.day_end } else { c.accounts };
            c.prev_day_end = prev;
            c.day_end = c.accounts;
        }
    }

    /// settle._walk_end_at_start: the range of a walk whose last day is m.
    fn walk_end_at_start(&self, m: u32) -> u32 {
        if self.mutant.no_range {
            return self.cursor.accounts;
        }
        match self.block_day {
            Some(today) if m + 1 >= today => self.cursor.day_end,
            Some(_) => self.cursor.prev_day_end,
            None => self.cursor.accounts,
        }
    }

    // ---------------------------------------------------- 7.5

    /// settle.start: the walk of days n to m starts. `slots(day)` is the
    /// day's slot count. Returns the vector's `start` value.
    pub fn start<M: Money + ?Sized>(
        &mut self,
        m: &M,
        r: &R7,
        p: &Prices,
        n: u32,
        last: u32,
        slots: &dyn Fn(u32) -> u128,
    ) -> Value {
        let mut days = Vec::new();
        for day in n..=last {
            let (vote_total, count) = self.award_day.get(&day).copied().unwrap_or((0, 0));
            let keys: Vec<StartKey> = (0..count)
                .map(|i| {
                    let k = self.key_day_at[&(day, i)];
                    let kd = self.key_day[&(day, k)];
                    StartKey { key: k, blocks: kd.blocks, votes: kd.votes, step: self.incident_step(&kd.account, day) }
                })
                .collect();
            days.push(StartDay {
                day,
                issuance_start_day: r.issuance_start_day,
                proposer_share_bps: r.proposer_share_bps,
                vest: r.vest,
                slots: slots(day),
                vote_total,
                keys,
                prices: p.unit(),
                start_per_key: p.start_key,
                lin: r.lin,
            });
        }
        let (out, pool_entries) = m.start_walk(self.issued, self.forfeit_pool, &self.pool_entries, &days);
        assert_eq!(out.len(), days.len());
        // The start's running values (DayStart's last four fields): the
        // walk's issued and pool before its first day, each later day's
        // from the day before's shares; the units then issue the days'
        // paid_issue in all (`finish`).
        let (mut iss, mut pool) = (self.issued, self.forfeit_pool);
        for s in &out {
            assert_eq!((s.issued_before, s.pool_before), (iss, pool), "{}: day {}'s running values", m.name(), s.day);
            iss += s.paid_issue;
            pool -= s.paid_return;
        }
        self.walk_issue = Some(iss);
        self.walk_written = false;
        if let Some(t) = self.trace.as_mut() {
            // What each day paid back of its Q: its keys' return shares,
            // an excluded key's weight absent (settle.start's `paid`).
            let paid = days.iter().zip(&out).map(|(d, s)| {
                let wp: Vec<(B32, u128)> = d.keys.iter().filter(|k| k.step == 0).map(|k| (k.key, k.blocks)).collect();
                let wv: Vec<(B32, u128)> = d.keys.iter().filter(|k| k.step == 0).map(|k| (k.key, k.votes)).collect();
                super::port::paid(m, &s.splits[2], &wp) + super::port::paid(m, &s.splits[3], &wv)
            });
            t.starts.insert(n, paid.collect());
        }
        let mut work = 0u64;
        let mut days_json = Vec::new();
        for (d, s) in days.iter().zip(&out) {
            assert_eq!((s.day, s.keys), (d.day, d.keys.len() as u32), "{}: a day's start", m.name());
            if d.day == n {
                let shadow = self.shadow.then(|| super::shadow::cursor(self));
                let we = self.walk_end_at_start(last);
                let days_n = u64::from(last - n + 1);
                let c = &mut self.cursor;
                *c = Cursor {
                    day: n,
                    next: 0,
                    walk_end: we,
                    prev_day_end: we,
                    buckets_left: 0,
                    credits_left: 0,
                    day_credits_left: (u64::from(r.max_settle_credits) * days_n).min(u64::from(u32::MAX)) as u32,
                    splits: s.splits,
                    ..*c
                };
                if let Some(mut c) = shadow {
                    super::shadow::begin(&mut c, r, p, n, last, s, self.block_day.unwrap());
                    super::shadow::same(&c, &self.cursor, "begin");
                }
            } else {
                self.day_splits.insert(d.day, (s.splits, s.keys));
            }
            // Under vestRule 2 the walk's first day from A reads
            // ForfeitEntries, and each day from A is a linear day (D181).
            let linear = match r.lin {
                Some(l) if d.day >= l.a_day => p.linear_day + if d.day == n.max(l.a_day) { p.pool_entries } else { 0 },
                _ => 0,
            };
            assert_eq!(s.work, p.start_key * u64::from(s.keys) + linear, "{}: a day's start work", m.name());
            work += s.work;
            days_json
                .push(json!({ "day": d.day, "issuance": s.issuance.to_string(), "returned": s.returned.to_string(),
                "slots": d.slots.to_string(), "voteTotal": d.vote_total.to_string(), "keys": s.keys }));
        }
        if last > n {
            self.settle_range = Some(last);
        }
        if let Some(e) = pool_entries {
            assert!(e.len() <= 90, "ForfeitEntries holds at most 90 entries");
            self.pool_entries = e;
            self.pool_through = last;
        }
        let mut st = json!({ "day": n, "issuance": out[0].issuance.to_string(), "forfeitPool": self.forfeit_pool.to_string(),
            "returned": out[0].returned.to_string(), "slots": days[0].slots.to_string(),
            "voteTotal": days[0].vote_total.to_string(), "keys": out[0].keys, "work": work });
        if last > n {
            st["lastDay"] = json!(last);
            st["days"] = Value::Array(days_json);
        }
        st
    }

    /// settle.day_splits: day d's splits within the walk, and its keys.
    pub fn splits_of(&self, d: u32) -> (Splits, u32) {
        if d == self.cursor.day {
            return (self.cursor.splits, 0);
        }
        self.day_splits.get(&d).copied().unwrap_or(([Split::default(); 4], 0))
    }

    /// settle.AW.receiver: the account a payout of `a` reaches.
    pub fn receiver(&self, a: &B32) -> B32 {
        if self.principal.contains_key(a) {
            return self.credit_holder(a);
        }
        self.binding.get(a).copied().unwrap_or(*a)
    }

    /// accounts.credit_holder: a MERGING or MERGED principal's credits go
    /// to its mergedInto, at most two steps.
    pub fn credit_holder(&self, q: &B32) -> B32 {
        let mut q = *q;
        for _ in 0..3 {
            match self.principal.get(&q) {
                Some(p) if p.merged_into != ZERO => q = p.merged_into,
                _ => return q,
            }
        }
        panic!("a credit takes at most two steps");
    }

    /// settle.namer and settle.named: section 8's stand-in.
    pub fn named(&self, a: &B32, k: &B32) -> bool {
        self.auth.get(k) == Some(a)
    }

    /// settle.linked_namer.
    pub fn linked_namer(&self, a: &B32, k: &B32) -> Option<B32> {
        let to = *self.auth.get(k)?;
        (to != *a && (self.mutant.fold_to_namer || to == self.receiver(a))).then_some(to)
    }

    /// settle.pay_out. `expected` gives the credits of a payout chain-exec
    /// routes; every other one's one credit is built here.
    #[allow(clippy::too_many_arguments)]
    pub fn pay_out(
        &mut self,
        p: &Prices,
        fee: u128,
        a: &B32,
        k: &B32,
        x: u128,
        expected: Expected<'_>,
        budget: &mut [u32; 2],
        work: &mut u64,
    ) -> (Vec<Value>, u128) {
        if x == 0 {
            return (Vec::new(), 0);
        }
        let to = self.receiver(a);
        *work += p.mode;
        if self.mode.get(&to) == Some(&CLAIM) {
            self.add(CLAIMABLE, to, x);
            *work += p.to_claimable;
            return (vec![json!({ "to": "claimable", "id": hex(&to), "amount": x.to_string() })], 0);
        }
        if let Some(pr) = self.principal.get(a) {
            if pr.status != ACTIVE {
                *work += p.credit;
                return (
                    vec![json!({ "to": "account", "id": hex(&self.credit_holder(a)), "amount": x.to_string() })],
                    0,
                );
            }
            if !self.routed.contains(&(*a, *k)) && !self.routed.contains(&(*a, ZERO)) {
                // accounts.route_at_settle: an absent route's read, the key's
                // and then the default, or the default alone.
                *work += p.route * if *k != ZERO { 2 } else { 1 } + p.credit;
                return (vec![json!({ "to": "account", "id": hex(a), "amount": x.to_string() })], 0);
            }
            // Routed: chain-exec's (1.11). The vector's credits, which add up
            // to the amount with their fees, each counted credit taking one
            // of the account's and the day's.
            let credits = expected.and_then(Value::as_array).expect("a routed payout's credits");
            let (mut sum, mut charged) = (0u128, 0u128);
            for c in credits {
                sum += super::replay::int(&c["amount"]);
                if let Some(f) = c.get("fee") {
                    let f = super::replay::int(f);
                    assert_eq!(f, fee, "a credit's fee is payoutCreditFee");
                    charged += f;
                    budget[0] -= 1;
                    budget[1] -= 1;
                }
            }
            assert_eq!(sum + charged, x, "a routed payout's credits");
            *work += p.credit * credits.len() as u64;
            self.fee_pool += charged;
            self.routed_payout = true;
            return (credits.clone(), charged);
        }
        assert_eq!(a[..12], [0; 12], "an account is a principal or an address");
        *work += p.credit;
        match self.binding.get(a) {
            Some(pr) => (vec![json!({ "to": "principal", "id": hex(pr), "amount": x.to_string() })], 0),
            None => (vec![json!({ "to": "address", "id": hex(&a[12..]), "amount": x.to_string() })], 0),
        }
    }

    /// The award days of bucket (a, k) from `first` to `to`, as settle_bucket
    /// reads them: each day's KeyDay when it names `a`, and its splits.
    fn awards(&self, a: &B32, k: &B32, first: u32, to: u32) -> Vec<DayAward> {
        (first..=to)
            .map(|d| {
                let kd = self.key_day.get(&(d, *k)).filter(|kd| kd.account == *a).map(|kd| (kd.blocks, kd.votes));
                let (splits, keys) = self.splits_of(d);
                DayAward { day: d, key_day: kd, splits, has_keys: keys > 0 }
            })
            .collect()
    }

    /// settle.settle_bucket: 7.4 for (a, k) over `first` to `last`, then the
    /// payout once. `held`: a unit of the settle's walk. `credits`: the
    /// best-effort walk's own budget, else the cursor's. Returns the record
    /// and the credits.
    #[allow(clippy::too_many_arguments)]
    pub fn settle_bucket<M: Money + ?Sized>(
        &mut self,
        m: &M,
        r: &R7,
        p: &Prices,
        a: B32,
        k: B32,
        first: u32,
        last: u32,
        held: bool,
        credits: Option<&mut [u32; 2]>,
        expected: Expected<'_>,
        work: &mut u64,
    ) -> (Value, Vec<Value>) {
        let h = holder(&a, &k);
        let (u0, phi) = (self.bal(UNVESTED, &h), self.bal(FEE_ACCRUAL, &h));
        let b = self.bucket.get(&(a, k)).copied().unwrap_or_default();
        let award_to = if k != ZERO { last.min(b.last_day) } else { first - 1 };
        let awards = self.awards(&a, &k, first, award_to);
        let x = DaysIn {
            key: (k != ZERO).then_some(k),
            first,
            last,
            last_day: b.last_day,
            walk_first: self.cursor.day,
            held_step: (held && !(self.mutant.own_first_day_fresh && k == ZERO && first < self.cursor.day))
                .then_some(self.cursor.step),
            incident: self.incident(&a),
            unvested: u0,
            fees: phi,
            forfeit_pool: self.forfeit_pool,
            vest: r.vest,
            prices: p.unit(),
            awards: &awards,
            lin: r.lin,
            entries: &self.entries(&a, &k),
        };
        let out = m.settle_days(&x);
        if let Some(t) = self.trace.as_mut() {
            t.settles.insert((a, k, last), super::port::settle_trace(m, &x));
        }
        if let Some(e) = out.entries.clone() {
            self.put_entries(a, k, e);
        }
        *work += out.work;
        for d in first..=award_to {
            if let Some(kd) = self.key_day.get(&(d, k)).copied().filter(|kd| kd.account == a) {
                self.key_day.remove(&(d, k));
                self.key_day_at.remove(&(d, kd.index));
            }
        }
        self.forfeit_pool = out.forfeit_pool;
        self.issued += out.issued;
        self.set(UNVESTED, h, out.unvested);
        self.set(FEE_ACCRUAL, h, 0);
        let mut owed = 0;
        if k == ZERO && self.mode.get(&a).copied().unwrap_or(AUTO) == AUTO {
            owed = self.bal(CLAIMABLE, &a);
            if owed > 0 {
                self.sub(CLAIMABLE, a, owed);
            }
        }
        let before = self.fee_pool;
        let mut own = [self.cursor.credits_left, self.cursor.day_credits_left];
        let cursor_budget = credits.is_none();
        let budget: &mut [u32; 2] = match credits {
            Some(c) => c,
            None => &mut own,
        };
        let paid_cr = self.pay_out(p, r.payout_credit_fee, &a, &k, out.released + phi + owed, expected, budget, work).0;
        if cursor_budget {
            (self.cursor.credits_left, self.cursor.day_credits_left) = (own[0], own[1]);
        }
        let charged = self.fee_pool - before;
        let rec_b = Bucket {
            cycle: last,
            award: out.award,
            released: out.released,
            fees: phi,
            forfeited: out.forfeited,
            charged,
            ..self.bucket.get(&(a, k)).copied().unwrap_or_default()
        };
        let idle = k == ZERO
            && out.award == 0
            && out.released == 0
            && phi == 0
            && out.forfeited == 0
            && charged == 0
            && out.unvested == 0;
        if idle {
            self.bucket.remove(&(a, k));
        } else {
            self.bucket.insert((a, k), rec_b);
        }
        let mut rec = json!({ "cycle": last, "award": out.award.to_string(), "released": out.released.to_string(),
            "fees": phi.to_string(), "forfeited": out.forfeited.to_string(), "charged": charged.to_string(),
            "unvested": out.unvested.to_string(), "issued": out.issued.to_string(),
            "returned": (out.award - out.issued).to_string(), "removed": idle });
        if last > first {
            rec["firstDay"] = json!(first);
        }
        if owed > 0 {
            rec["claimablePaid"] = json!(owed.to_string());
        }
        (rec, paid_cr)
    }

    /// settle._finish.
    pub fn finish(&mut self, r: &R7) {
        let shadow = self.shadow.then(|| (super::shadow::cursor(self), self.off_walk));
        // The units issued what the start said its keys take of D: every
        // KeyDay of the walk paid once, an excluded key's weight absent.
        // With a period written during the walk, a join may cover a day the
        // start read as uncovered, a later day or, for an account whose own
        // bucket has pending days, the walk's first day (firstDayJoinLog),
        // whose share then goes unpaid (7.2, the draft rules lines 46512-46542
        //): the units issue at most the start's sum. A
        // mutation's run may break it on purpose, and is left to the
        // vectors.
        //
        // FORFEIT_POOL has no such identity at the finish: folds and step 2
        // or 3 settles forfeit into it while the walk runs, so its balance
        // isn't the start's `pool_before` less the days' `paid_return`.
        // The start's running values of the pool are checked at the start
        // instead (`start`).
        if let Some(want) = self.walk_issue.take() {
            if (Mutant { twin: false, ..self.mutant }) == Mutant::default() {
                if self.walk_written {
                    assert!(self.issued <= want, "the walk's units issued past its days' paid_issue");
                } else {
                    assert_eq!(self.issued, want, "the walk's units issued its days' paid_issue");
                }
            }
        }
        self.finish_model(r);
        if let Some((mut c, ow)) = shadow {
            c.finish().unwrap();
            super::shadow::same(&c, &self.cursor, "finish");
            if ow.count != 0 {
                super::shadow::top_up(&ow, r.off_roster_settle_days, &self.off_walk);
            }
        }
    }

    fn finish_model(&mut self, r: &R7) {
        let ow = self.off_walk;
        if ow.count != 0 {
            let k = r.off_roster_settle_days;
            self.off_walk = OffWalk {
                next: if ow.next >= ow.count { 0 } else { ow.next },
                left: ow.count.min(ow.left + ow.count.div_ceil(k)),
                ..ow
            };
        }
        let (n, m) = (self.cursor.day, self.walk_end());
        for d in n..=m {
            self.award_day.remove(&d);
            if d > n {
                self.day_splits.remove(&d);
            }
        }
        self.settle_range = None;
        let c = &mut self.cursor;
        let m = if self.mutant.finish_short { m - 1 } else { m };
        *c = Cursor {
            finished_day: m,
            accounts: c.accounts,
            prev_day_end: c.prev_day_end,
            day_end: c.day_end,
            ..Cursor::default()
        };
    }

    fn dest_walked(&self, to: &B32) -> bool {
        self.settle_account.get(to).is_some_and(|sa| sa.0 < self.cursor.next)
    }

    /// settle._move: src's unvested awards and fees to holder dst.
    fn move_(&mut self, src: B32, dst: B32) -> (u128, u128) {
        let (u, phi) = (self.bal(UNVESTED, &src), self.bal(FEE_ACCRUAL, &src));
        for (kind, x) in [(UNVESTED, u), (FEE_ACCRUAL, phi)] {
            if x > 0 {
                self.sub(kind, src, x);
                self.add(kind, dst, x);
            }
        }
        (u, phi)
    }

    /// settle._forfeit.
    fn forfeit(&mut self, h: B32, step: u8) -> u128 {
        let f = if step == 2 || step == 3 { self.bal(UNVESTED, &h) } else { 0 };
        if f > 0 {
            self.sub(UNVESTED, h, f);
            self.forfeit_pool += f;
        }
        f
    }

    /// settle.fold_bucket. Under vestRule 2 (`lin`, D181) a forfeit takes
    /// every entry, and the move takes the key bucket's entries into the own
    /// bucket's, merged by day (`_move_entries`), whose reads `work` gains;
    /// a linked fold is [L], vestRule 1's alone.
    #[allow(clippy::too_many_arguments)]
    pub fn fold_bucket<M: Money + ?Sized>(
        &mut self,
        m: &M,
        a: B32,
        k: B32,
        n: u32,
        step: u8,
        to: Option<B32>,
        lin: bool,
        p: &Prices,
        work: &mut u64,
    ) -> Value {
        let h = holder(&a, &k);
        let f = self.forfeit(h, step);
        let (to, dest) = match to {
            Some(t) if t != a => {
                assert!(!lin, "[L] linked folds are defined for vestRule 1 only (7.4)");
                self.enroll(t, k, n);
                self.join_walk(t);
                (t, holder(&t, &k))
            }
            _ => (a, a),
        };
        if lin {
            // A forfeit takes every entry first; the rest go with the
            // balance, merged into the own bucket's by day.
            let moved = self.entries(&a, &k);
            self.put_entries(a, k, Vec::new());
            let merged = m.fold_entries(&self.entries(&to, &ZERO), &moved, f > 0);
            self.put_entries(to, ZERO, merged);
            *work += 2 * p.vest_entries;
        }
        let (u, phi) = self.move_(h, dest);
        self.remove_bucket(a, k);
        json!({ "to": hex(&to), "keyId": hex(if to != a { &k } else { &ZERO }), "forfeited": f.to_string(),
            "unvested": u.to_string(), "fees": phi.to_string() })
    }

    /// settle.fold_own.
    pub fn fold_own(&mut self, a: B32, to: B32, step: u8) -> Value {
        let f = self.forfeit(a, step);
        self.list_account(to);
        self.join_walk(to);
        let (u, phi) = self.move_(a, to);
        self.bucket.remove(&(a, ZERO));
        json!({ "to": hex(&to), "keyId": hex(&ZERO), "forfeited": f.to_string(), "unvested": u.to_string(),
            "fees": phi.to_string() })
    }

    /// settle._linked_dest_ready.
    #[allow(clippy::too_many_arguments)]
    fn linked_dest_ready<M: Money + ?Sized>(
        &mut self,
        m: &M,
        r: &R7,
        p: &Prices,
        to: B32,
        k: B32,
        day: u32,
        credits: Option<&mut [u32; 2]>,
        work: &mut u64,
    ) -> Option<Value> {
        let b = *self.bucket.get(&(to, k))?;
        if b.cycle + 1 < day {
            *work += p.bucket;
            let mut day_cr = [r.max_payout_credits, self.cursor.day_credits_left];
            let own = credits.is_none();
            let cr = match credits {
                Some(c) => c,
                None => &mut day_cr,
            };
            let (rec, credits) = self.settle_bucket(m, r, p, to, k, b.cycle + 1, day - 1, false, Some(cr), None, work);
            if own {
                self.cursor.day_credits_left = day_cr[1];
            }
            // 7.5: destinationSettled is the pair a unit
            // reports for its own bucket, its record and its credits, on
            // every path that settles a destination first (a linked key
            // fold, and an own fold in the walk and in the best-effort walk).
            return Some(json!({ "record": rec, "credits": credits }));
        }
        if b.cycle >= day {
            self.bucket.get_mut(&(to, k)).unwrap().cycle = day - 1;
        }
        None
    }

    /// settle._linked_passed.
    #[allow(clippy::too_many_arguments)]
    fn linked_passed<M: Money + ?Sized>(
        &mut self,
        m: &M,
        r: &R7,
        p: &Prices,
        to: B32,
        k: B32,
        moved: (u128, u128),
        day: u32,
        last: u32,
        credits: Option<&mut [u32; 2]>,
        expected: Expected<'_>,
        work: &mut u64,
    ) -> Value {
        let h = holder(&to, &k);
        let (u, phi) = moved;
        let out = m.passed(&PassedIn {
            day,
            last,
            walk_first: self.cursor.day,
            incident: self.incident(&to),
            unvested: u,
            vest: r.vest,
            prices: p.unit(),
            _days: &[],
        });
        *work += p.fold_passed + if last - day > 1 { p.closed_form } else { 0 };
        if out.released > 0 {
            self.sub(UNVESTED, h, out.released);
        }
        if out.lost > 0 {
            self.sub(UNVESTED, h, out.lost);
            self.forfeit_pool += out.lost;
        }
        if phi > 0 {
            self.sub(FEE_ACCRUAL, h, phi);
        }
        let mut day_cr = [r.max_payout_credits, self.cursor.day_credits_left];
        let own = credits.is_none();
        let cr = match credits {
            Some(c) => c,
            None => &mut day_cr,
        };
        let (paid, _) = self.pay_out(p, r.payout_credit_fee, &to, &k, out.released + phi, expected, cr, work);
        if own {
            self.cursor.day_credits_left = day_cr[1];
        }
        if let Some(b) = self.bucket.get_mut(&(to, k)) {
            if b.cycle < last {
                b.cycle = last;
            }
        }
        json!({ "days": [day + 1, last], "released": out.released.to_string(), "forfeited": out.lost.to_string(),
            "fees": phi.to_string(), "credits": paid })
    }

    /// settle._own_next_day.
    fn own_next_day(&self, to: &B32) -> u32 {
        if let Some(b) = self.bucket.get(&(*to, ZERO)).filter(|b| b.cycle != 0) {
            return b.cycle + 1;
        }
        if self.cursor.day != 0 {
            return if self.dest_walked(to) { self.walk_end() + 1 } else { self.cursor.day };
        }
        self.cursor.finished_day + 1
    }

    /// settle.fold_own_exact.
    #[allow(clippy::too_many_arguments)]
    pub fn fold_own_exact<M: Money + ?Sized>(
        &mut self,
        m: &M,
        r: &R7,
        p: &Prices,
        a: B32,
        to: B32,
        day: u32,
        step: u8,
        mut credits: Option<&mut [u32; 2]>,
        expected: Expected<'_>,
        unit: &mut Value,
        work: &mut u64,
    ) {
        let s = self.own_next_day(&to);
        if self.shadow {
            let dc = self.bucket.get(&(to, ZERO)).map(|b| b.cycle);
            let ready = dc.filter(|c| s < day && c + 1 < day).map(|c| (c + 1, day - 1));
            let moved = (s > day + 1).then_some((day + 1, s - 1));
            super::shadow::own_fold(self, &to, s, day, ready, moved);
        }
        let exact = !self.mutant.fold_waits;
        if exact && s < day {
            if let Some(rec) = self.linked_dest_ready(m, r, p, to, ZERO, day, credits.as_deref_mut(), work) {
                unit["destinationSettled"] = rec;
            }
        }
        let fold = self.fold_own(a, to, step);
        let moved = (super::replay::int(&fold["unvested"]), super::replay::int(&fold["fees"]));
        unit["fold"] = fold;
        if exact && s > day + 1 {
            unit["foldSettled"] = self.linked_passed(m, r, p, to, ZERO, moved, day, s - 1, credits, expected, work);
        }
    }

    /// settle._range_end: walkEnd, or under the mutation the list's end.
    fn range_end(&self) -> u32 {
        if self.mutant.no_range {
            self.cursor.accounts
        } else {
            self.cursor.walk_end
        }
    }

    /// settle._first_day.
    fn first_day(&self, b: Option<&Bucket>) -> u32 {
        if self.mutant.finish_short {
            return self.cursor.day;
        }
        match b {
            Some(b) if b.cycle != 0 => b.cycle + 1,
            _ => self.cursor.day,
        }
    }

    /// settle.chunks: the settle's units in a block under `budget`.
    /// `want` gives the vector's units, for the routed payouts' credits.
    pub fn chunks<M: Money + ?Sized>(&mut self, m: &M, r: &R7, p: &Prices, budget: u64, want: &[Value]) -> Value {
        let mut units: Vec<Value> = Vec::new();
        let (mut used, mut turn): (u64, Option<B32>) = (0, None);
        let n = self.cursor.day;
        if n == 0 {
            return json!({ "work": 0, "units": [] });
        }
        let last = self.walk_end();
        let shared = p.chunk + p.range_day * u64::from(last - n);
        while self.cursor.next < self.range_end() {
            if !units.is_empty() && (used >= budget || units.len() as u32 >= r.system_chunk_items) {
                break;
            }
            let expected = want.get(units.len());
            self.routed_payout = false;
            let a = self.settle_at[&self.cursor.next];
            let mut work: u64 = if units.is_empty() { shared } else { 0 };
            if turn != Some(a) {
                work += p.account;
                turn = Some(a);
            }
            if self.cursor.buckets_left == 0 {
                self.cursor.buckets_left = self.settle_account[&a].1;
                self.cursor.credits_left = r.max_payout_credits;
                self.cursor.step = self.incident_step(&a, n);
            }
            let j = self.cursor.buckets_left - 1;
            let k = if j > 0 { self.bucket_at[&(a, j)] } else { ZERO };
            let mut unit = json!({ "account": hex(&a), "keyId": hex(&k), "index": j });
            let b = self.bucket.get(&(a, k)).copied();
            let first = self.first_day(b.as_ref());
            let to = if k == ZERO { Some(self.receiver(&a)) } else { None };
            let ex_credits = expected.and_then(|u| u.get("credits"));
            if k != ZERO {
                let b = b.expect("a key bucket's record");
                let first = first.max(n);
                let (mut fold_on, mut to_, mut passed) = (None, None, false);
                let f = first.max(b.last_day + 1);
                if !self.named(&a, &k) && f <= last {
                    to_ = self.linked_namer(&a, &k);
                    if let Some(t) = to_ {
                        passed = self.dest_walked(&t);
                        if !self.mutant.fold_waits || f == first || !passed {
                            fold_on = Some(f);
                        }
                    } else if self.mutant.fold_in_walk || f == first {
                        fold_on = Some(f);
                    }
                }
                let upto = fold_on.map_or(last, |d| d - 1);
                if self.shadow {
                    let settle = (upto >= first).then_some((first, upto));
                    super::shadow::key_unit(self, &a, &k, first, b.last_day, last, settle, fold_on.map(|d| (d, to_)));
                    if let (Some(day), Some(t)) = (fold_on, to_) {
                        let dc = self.bucket.get(&(t, k)).map(|b| b.cycle);
                        let ready = dc.filter(|c| !passed && c + 1 < day).map(|c| (c + 1, day - 1));
                        let moved = (passed && last > day).then_some((day + 1, last));
                        super::shadow::linked_fold(dc, passed, day, last, ready, moved);
                    }
                }
                if upto >= first {
                    work += p.bucket;
                    let (rec, credits) =
                        self.settle_bucket(m, r, p, a, k, first, upto, true, None, ex_credits, &mut work);
                    unit["record"] = rec;
                    unit["credits"] = Value::Array(credits);
                }
                if let Some(day) = fold_on {
                    let step = if day == n { self.cursor.step } else { self.incident_step(&a, day) };
                    match to_ {
                        None => {
                            work += p.fold;
                            unit["fold"] = self.fold_bucket(m, a, k, day, step, None, r.lin.is_some(), p, &mut work);
                        }
                        Some(t) => {
                            work += p.fold_linked;
                            if !passed {
                                if let Some(rec) = self.linked_dest_ready(m, r, p, t, k, day, None, &mut work) {
                                    unit["destinationSettled"] = rec;
                                }
                            }
                            let fold = self.fold_bucket(m, a, k, day, step, Some(t), r.lin.is_some(), p, &mut work);
                            let moved = (super::replay::int(&fold["unvested"]), super::replay::int(&fold["fees"]));
                            unit["fold"] = fold;
                            if passed && !self.mutant.fold_waits && last > day {
                                let ex = expected.and_then(|u| u.get("foldSettled")).and_then(|f| f.get("credits"));
                                unit["foldSettled"] =
                                    self.linked_passed(m, r, p, t, k, moved, day, last, None, ex, &mut work);
                            }
                        }
                    }
                }
            } else if to != Some(a) {
                assert!(r.lin.is_none(), "[L] an own bucket's fold is defined for vestRule 1 only");
                if self.shadow {
                    super::shadow::own_unit(&a, &to.unwrap(), self.settle_account[&a].1, first, last, "fold");
                }
                work += p.fold_linked;
                let step = self.cursor.step;
                let ex = expected.and_then(|u| u.get("foldSettled")).and_then(|f| f.get("credits"));
                self.fold_own_exact(m, r, p, a, to.unwrap(), n, step, None, ex, &mut unit, &mut work);
            } else if !self.mutant.leave_settles && self.settle_account[&a].1 == 1 {
                // the account has left: its own bucket goes to the off-roster
                // list unsettled, its record starting at the walk's first day
                if self.shadow {
                    super::shadow::own_unit(&a, &a, 1, first, last, "leave");
                    let written = (!self.bucket.contains_key(&(a, ZERO))).then_some(n - 1);
                    super::shadow::leave_record(b.map(|b| b.cycle), n, written);
                }
                work += p.leave;
                self.bucket.entry((a, ZERO)).or_insert(Bucket { cycle: n - 1, ..Bucket::default() });
                unit["leftUnsettled"] = json!(true);
            } else if first <= last {
                if self.shadow {
                    super::shadow::own_unit(&a, &a, self.settle_account[&a].1, first, last, "settle");
                }
                work += p.bucket;
                let (rec, credits) = self.settle_bucket(m, r, p, a, k, first, last, true, None, ex_credits, &mut work);
                unit["record"] = rec;
                unit["credits"] = Value::Array(credits);
            }
            self.cursor.buckets_left = j;
            if j == 0 {
                if self.shadow {
                    let (n_b, rec) = (self.settle_account[&a].1, self.bucket.contains_key(&(a, ZERO)));
                    let want = match (n_b, rec) {
                        (1, false) => "removed",
                        (1, true) => "offRoster",
                        _ => "next",
                    };
                    super::shadow::close_account(n_b, rec, want);
                }
                if self.settle_account[&a].1 == 1 {
                    if !self.bucket.contains_key(&(a, ZERO)) {
                        self.unlist(a);
                        unit["accountRemoved"] = json!(true);
                    } else {
                        self.push_off_roster(a);
                        unit["offRoster"] = json!(true);
                    }
                } else {
                    self.cursor.next += 1;
                }
                self.cursor.credits_left = 0;
                self.cursor.step = 0;
                unit["accountDone"] = json!(true);
                turn = None;
            }
            if self.routed_payout {
                unit["_routed"] = json!(true);
            }
            unit["work"] = json!(work);
            used += work;
            units.push(unit);
        }
        if self.cursor.next >= self.range_end() {
            self.finish(r);
            if let Some(u) = units.last_mut() {
                u["settleDone"] = json!(n);
                return json!({ "work": used, "units": units });
            }
            return json!({ "work": used, "units": units, "settleDone": n });
        }
        json!({ "work": used, "units": units })
    }

    /// settle.off_roster_walk: the best-effort walk under `room`.
    pub fn off_roster_walk<M: Money + ?Sized>(
        &mut self,
        m: &M,
        r: &R7,
        p: &Prices,
        room: u64,
        want: &[Value],
    ) -> Value {
        let mut units: Vec<Value> = Vec::new();
        let mut used = 0u64;
        let cap = r.off_share().min(room);
        let fin = self.cursor.finished_day;
        while self.off_walk.left > 0
            && self.off_walk.next < self.off_walk.count
            && used < cap
            && (units.len() as u32) < r.system_chunk_items
        {
            let expected = want.get(units.len());
            self.routed_payout = false;
            let mut work = if units.is_empty() { p.off_block } else { 0 } + p.account;
            let a = self.off_at[&self.off_walk.next];
            let left0 = self.off_walk.left;
            let mut unit = json!({ "account": hex(&a), "keyId": hex(&ZERO), "index": 0, "offRoster": true });
            let b = self.bucket.get(&(a, ZERO)).copied();
            let mut counted = true;
            if self.shadow {
                let on = self.settle_account.contains_key(&a);
                let want = match b {
                    Some(b) if !on && b.cycle >= fin => ("pass", 0, 0),
                    Some(b) if !on => {
                        let first = if b.cycle != 0 { b.cycle + 1 } else { fin };
                        if self.receiver(&a) != a {
                            ("fold", first, 0)
                        } else {
                            ("settle", first, fin)
                        }
                    }
                    _ => ("leave", 0, 0),
                };
                super::shadow::off_unit(&a, on, b.map(|b| b.cycle), fin, &self.receiver(&a), want);
            }
            let pending = b.filter(|_| !self.settle_account.contains_key(&a));
            if pending.is_none() {
                self.remove_off_roster(a);
                unit["left"] = json!(true);
                counted = false;
            } else if pending.is_some_and(|b| b.cycle >= fin) {
                unit["passed"] = json!(true);
                counted = false;
                self.off_walk.next += 1;
            } else if let Some(b) = pending {
                let first = if b.cycle != 0 { b.cycle + 1 } else { fin };
                let to = self.receiver(&a);
                let mut cr = [r.max_payout_credits, r.max_payout_credits];
                if to != a {
                    assert!(r.lin.is_none(), "[L] an own bucket's fold is defined for vestRule 1 only");
                    work += p.fold_linked;
                    let step = self.incident_step(&a, first);
                    let ex = expected.and_then(|u| u.get("foldSettled")).and_then(|f| f.get("credits"));
                    self.fold_own_exact(m, r, p, a, to, first, step, Some(&mut cr), ex, &mut unit, &mut work);
                } else {
                    work += p.bucket;
                    let ex = expected.and_then(|u| u.get("credits"));
                    let (rec, credits) =
                        self.settle_bucket(m, r, p, a, ZERO, first, fin, false, Some(&mut cr), ex, &mut work);
                    unit["record"] = rec;
                    unit["credits"] = Value::Array(credits);
                }
                let closes =
                    self.bal(UNVESTED, &a) == 0 && self.bal(FEE_ACCRUAL, &a) == 0 && self.bal(CLAIMABLE, &a) == 0;
                if self.shadow && self.bucket.contains_key(&(a, ZERO)) {
                    super::shadow::dust_closes(
                        self.bal(UNVESTED, &a),
                        self.bal(FEE_ACCRUAL, &a),
                        self.bal(CLAIMABLE, &a),
                        closes,
                    );
                }
                if self.bucket.contains_key(&(a, ZERO)) && closes {
                    self.bucket.remove(&(a, ZERO));
                    unit["closed"] = json!(true);
                }
                if !self.bucket.contains_key(&(a, ZERO)) {
                    self.remove_off_roster(a);
                    unit["accountRemoved"] = json!(true);
                } else {
                    self.off_walk.next += 1;
                }
            }
            self.off_walk.left = (left0 - u32::from(counted)).min(self.off_walk.count);
            if self.routed_payout {
                unit["_routed"] = json!(true);
            }
            unit["work"] = json!(work);
            used += work;
            units.push(unit);
        }
        json!({ "work": used, "units": units })
    }

    /// settle.off_roster_pace.
    pub fn off_roster_pace(&self, r: &R7, p: &Prices) -> u64 {
        let slots = 86_400_000 / r.slot_ms;
        // settle.off_unit_estimate: under vestRule 2 its VestEntries and the
        // linear range in place of the closed form (D181).
        let estimate = p.account
            + p.bucket
            + p.mode
            + p.credit
            + if r.lin.is_some() { p.vest_entries + p.linear_range } else { p.closed_form };
        let by_share = (slots * r.off_share() / estimate).max(1);
        u64::from(self.off_walk.count.div_ceil(r.off_roster_settle_days)).min(by_share).max(1)
    }

    /// settle.next_payout.
    pub fn next_payout(&self, r: &R7, p: &Prices, a: &B32) -> Option<Value> {
        let c = &self.cursor;
        let under = c.day != 0;
        let base = (if under { self.walk_end() } else { c.finished_day }) + 1;
        let own = self.bucket.get(&(*a, ZERO));
        let (last, start, expected) = if let Some(sa) = self.settle_account.get(a) {
            // In the walk under way only inside its range, next <= index <
            // walkEnd (settle._range_end): one listed
            // while the walk runs, past walkEnd, waits for the next walk.
            if under && sa.0 >= c.next && sa.0 < c.walk_end {
                (self.walk_end(), c.day, false)
            } else {
                (base, base, false)
            }
        } else {
            let place = *self.off_account.get(a)?;
            let ow = self.off_walk;
            let i = place - 1;
            let pace = self.off_roster_pace(r, p);
            let days = if i >= ow.next {
                let ahead = u64::from(i - ow.next);
                if ahead < u64::from(ow.left) {
                    0
                } else {
                    1 + (ahead - u64::from(ow.left)) / pace
                }
            } else {
                let rest = (i64::from(ow.count) - i64::from(ow.next) - i64::from(ow.left)).max(0) as u64;
                1 + (rest + u64::from(i)) / pace
            };
            let last = c.finished_day + days as u32;
            (last, last, true)
        };
        let first = match own {
            Some(b) if b.cycle != 0 => b.cycle + 1,
            _ => start,
        };
        Some(json!({ "day": last + 1, "firstDay": first.min(last), "lastDay": last, "expected": expected }))
    }
}
