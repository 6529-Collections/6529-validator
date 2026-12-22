//! Section 7.5's settle over state: its start, and its walk in chunks of
//! system work (CHAIN-SPEC 7.4, 7.5). The arithmetic
//! is chain-econ's `daily` (the splits, each bucket's day, the unit's kind,
//! the fold's forfeit and its destination, the cursor's moves, the list
//! indexes, the work prices); the records it reads and writes are this
//! module's, in the reference `settle.py`'s order.
//!
//! - **The start** (`start`), once day N is ready (`ready`): D and Q,
//!   their halves, and the four cuts over the day's keys, fixed in
//!   SettleCursor. Its work is outside the system budget.
//! - **The walk** (`chunks`): the accounts by index from 0, each account's
//!   buckets from its list's last entry down to 0, its own bucket. A unit
//!   is one bucket (`daily::unit_kind`):
//!   - a key bucket (a, K) whose key a's authorization no longer names,
//!     with no weight for N, folds (`fold_key`): a step 2 or 3 incident
//!     forfeits first, then its balances go to K's bucket under the
//!     account that names K, enrolled when it has none, or to a's own
//!     bucket, and it leaves the list;
//!   - an own bucket whose payout reaches another account, a bound
//!     address's principal or a MERGING or MERGED principal's receiver,
//!     folds into that account's own bucket (`fold_own`), the account
//!     listed when it is not;
//!   - any other runs 7.4's day and pays out (`settle_bucket`).
//!
//!   The account's first unit reads its Incident, and every unit of its
//!   walk forfeits and excludes by the step of its period on the day
//!   (`SettleCursor.step`, draft A). The unit that reaches index 0 closes
//!   the account, its Incident staying, and an account left with only an
//!   own bucket that has no record leaves the list. The settle finishes when the walk passes the last account.
//! - **Section 8's authorization** is the caller's (`Names`, on
//!   `consensus::Cx8`), read at the unit's block: on a chain,
//!   `consensus::naming::Named` over KeyAuth and the day's roster; in the
//!   spec's section 7 logs, their stated map, never a state record.
//! - **Payouts.** A principal's by its routes (1.11, `payout_by_route`),
//!   with 7.5's credits and their fee; an address account's as 1.10
//!   credits an address.
//! - **In a block** (`step`, which `system::run` calls third, after the
//!   lapse sweep and the switch's deletion, which skips it while
//!   CurrencySwitch exists): the start when a day is ready, then the chunks,
//!   within what the steps before them left. The day boundary the start
//!   reads is slot processing's (`day_boundary`), run first in the block.

use chain_econ::daily::{self, DayKey, SettleRules};
use chain_econ::linear::VestEntry;
use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::hash::{word_address, B32, ZERO32};

use crate::awards::{cursor, holder};
use crate::bindings::merge::credit_holder;
use crate::error::{ExecError, Fail};
use crate::fees::fee_pool;
use crate::money::{self, Credited};
use crate::params::{Block, Params, DAY_MS};
use crate::typed::{
    self, Asset, AwardDay, Balance, Bucket, BucketAt, DaySplits, ForfeitEntries, Incident, KeyDay, KeyDayAt,
    PayoutRoute, Principal, SettleAccount, SettleAccountAt, SettleCursorRecord, SettleRange, VestEntries,
};

pub mod marks;

/// `SystemAccount("FORFEIT_POOL")`'s holder (7.3).
pub fn forfeit_pool() -> B32 {
    crate::fees::system_account("FORFEIT_POOL")
}

/// 7.4 under vestRule 2 (D181): bucket `(a, k)`'s VestEntries, empty for
/// none.
pub(crate) fn vest_entries<V: chain_state::state::StateView + ?Sized>(
    s: &V,
    a: &B32,
    k: &B32,
) -> Result<Vec<VestEntry>, ExecError> {
    let key = keys::vest_entries(a, k);
    Ok(if records::exists(s, &key)? { typed::get::<VestEntries, _>(s, &key)?.entries } else { Vec::new() })
}

/// Writes bucket `(a, k)`'s VestEntries; an empty list deletes the record,
/// as no record holds the zero value (4.1).
pub(crate) fn put_vest_entries(
    s: &mut dyn StateWrite,
    a: &B32,
    k: &B32,
    entries: Vec<VestEntry>,
) -> Result<(), ExecError> {
    let key = keys::vest_entries(a, k);
    if !entries.is_empty() {
        typed::put(s, &key, &VestEntries { entries })?;
    } else if records::exists(&*s, &key)? {
        records::remove(s, &key)?;
    }
    Ok(())
}

/// FORFEIT_POOL's ForfeitEntries (D181), empty for none.
pub(crate) fn pool_entries<V: chain_state::state::StateView + ?Sized>(s: &V) -> Result<Vec<VestEntry>, ExecError> {
    let key = keys::forfeit_entries();
    Ok(if records::exists(s, &key)? { typed::get::<ForfeitEntries, _>(s, &key)?.entries } else { Vec::new() })
}

/// 7.4 under vestRule 2's invariant (D181; the core plan's section 5,
/// the draft rules). It holds after
/// every block, as 8.1's does (`consensus::invariant::check`), and reads
/// whole families, so it takes full state. Under the rule set's linear
/// rule (`rules.linear`):
/// - each VestEntries record's list keeps `Linear::check` against its
///   Bucket's `cycle`: at most 90 entries, strictly ascending, each of the
///   `d` days through the cycle, its `left` above 0 and its `part` at most
///   its `left`; a bucket with entries has a Bucket record;
/// - the entries' `left` is at most the bucket's UNVESTED balance in
///   `cur`. It equals it after every settle (7.4: "after each settle a
///   bucket's U equals its entries' left"); only a fold of a bucket not yet
///   settled under vestRule 2 leaves more until the destination's next
///   settle, which the walk that made the fold runs;
/// - ForfeitEntries keeps the list's rules through the last day the
///   settle's walks have started, and its `left` is at most FORFEIT_POOL's
///   balance: forfeits enter at the next walk's start.
///
/// While the switch's deletion is under way (3.6) the balances are the
/// retired asset's, not `cur`'s: no walk starts until it ends, so every
/// list left is one the deletion has not reached, held with its bucket's
/// retired balance, and a bucket it has reached holds neither (its unit
/// deletes both under vestRule 2). The step deleted ForfeitEntries.
///
/// Under vestRule 1 neither family holds a record. `Invariant` names the
/// first rule broken.
pub fn linear_invariant<V: chain_state::state::StateScan + ?Sized>(
    view: &V,
    rules: &SettleRules,
    cur: &B32,
) -> Result<(), ExecError> {
    use chain_state::keys::family;
    let broken = ExecError::Invariant;
    let buckets = crate::consensus::invariant::family_of(view, family::VEST_ENTRIES)?;
    let pool = crate::consensus::invariant::family_of(view, family::FORFEIT_ENTRIES)?;
    let Some(l) = &rules.linear else {
        if buckets.is_empty() && pool.is_empty() {
            return Ok(());
        }
        return Err(broken("7.4's invariant: VestEntries or ForfeitEntries under vestRule 1"));
    };
    let cur = &match crate::switch::cursor(view)? {
        Some(c) => c.retired,
        None => *cur,
    };
    for (k, _) in &buckets {
        if k.len() != 64 {
            return Err(broken("7.4's invariant: a VestEntries key of another length"));
        }
        let (mut a, mut kid) = ([0u8; 32], [0u8; 32]);
        a.copy_from_slice(&k[..32]);
        kid.copy_from_slice(&k[32..]);
        let entries = vest_entries(view, &a, &kid)?;
        let bk = keys::bucket(&a, &kid);
        if !records::exists(view, &bk)? {
            return Err(broken("7.4's invariant: VestEntries of a bucket with no Bucket record"));
        }
        let cycle = typed::get::<Bucket, _>(view, &bk)?.cycle;
        l.linear.check(&entries, cycle).map_err(|_| broken("7.4's invariant: a VestEntries list out of its rules"))?;
        let left = chain_econ::linear::entries_left(&entries).map_err(econ)?;
        if left > money::balance(view, HolderKind::Unvested, &holder(&a, &kid), cur)? {
            return Err(broken("7.4's invariant: a bucket's entries hold more than its balance"));
        }
    }
    let entries = pool_entries(view)?;
    let c = crate::awards::settle_cursor(view)?;
    let through = if c.under_way() { c.walk_last() } else { c.finished_day };
    l.linear.check(&entries, through).map_err(|_| broken("7.4's invariant: ForfeitEntries out of its rules"))?;
    let left = chain_econ::linear::entries_left(&entries).map_err(econ)?;
    if left > money::balance(view, HolderKind::System, &forfeit_pool(), cur)? {
        return Err(broken("7.4's invariant: ForfeitEntries hold more than FORFEIT_POOL"));
    }
    Ok(())
}

/// Writes ForfeitEntries; an empty list deletes the record.
pub(crate) fn put_pool_entries(s: &mut dyn StateWrite, entries: Vec<VestEntry>) -> Result<(), ExecError> {
    let key = keys::forfeit_entries();
    if !entries.is_empty() {
        typed::put(s, &key, &ForfeitEntries { entries })?;
    } else if records::exists(&*s, &key)? {
        records::remove(s, &key)?;
    }
    Ok(())
}

/// chain-econ's refusals as execution's: each a broken invariant, which
/// stops the block and is never a verdict. A unit's shares of Q past what
/// FORFEIT_POOL holds is one (`InvalidRecord` from `daily::settle_days`
/// or `daily::start_range`): 7.5 keeps it as an internal check that
/// refuses nothing, and a node that finds it false halts as on a system
/// fault, 9.3's 0xF001 to 0xFFFF (the reference's
/// the rules lines 47160 to 47176).
fn econ(e: chain_econ::Error) -> ExecError {
    match e {
        chain_econ::Error::ChunkUnbacked => ExecError::Invariant("a settle unit that Q and the pool do not back"),
        // The cursor's refusals: a cursor out of step with the walk is a
        // broken state, as a missing record is, and stops the block.
        chain_econ::Error::SettleUnderWay => ExecError::Invariant("a settle started while one is under way"),
        chain_econ::Error::InvalidRecord => ExecError::Invariant("a settle record or cursor out of step"),
        _ => ExecError::Invariant("section 7's arithmetic"),
    }
}

/// A slot's place in time, as the rule schedule gives it (3.3, 3.4): its
/// epoch and the slot a time falls in.
pub struct SlotClock<'a> {
    pub epoch: &'a dyn Fn(u64) -> u64,
    /// The slot whose start is the latest at or before a time.
    pub slot_at_ms: &'a dyn Fn(u64) -> u64,
    /// T0, slot 0's start: no slot runs before it (`day_slots`).
    pub t0_ms: u64,
}

/// A day's slots, which its splits are cut by (`settle.day_slots`): from
/// the later of the day's start and T0 to its end. 7.2 in
/// draft B (the draft rules): "A day's slots run from the
/// later of its start and T0, so a short first day counts its own"; 7.1
/// there (line 46304) issues the short first day a
/// full day's amount over them. A genesis mid-day gives day N0 its real
/// count, not the day's full one, and a day that ends by T0 has none.
/// Every later day keeps its full count.
pub fn day_slots(clock: &SlotClock<'_>, day: u32) -> u128 {
    let end = (u64::from(day) + 1) * DAY_MS;
    let from = (u64::from(day) * DAY_MS).max(clock.t0_ms);
    if end <= from {
        return 0;
    }
    u128::from((clock.slot_at_ms)(end) - (clock.slot_at_ms)(from))
}

fn set_balance(s: &mut dyn StateWrite, kind: HolderKind, h: &B32, cur: &B32, amount: u128) -> Result<(), ExecError> {
    typed::put(s, &keys::balance(kind, h, cur), &Balance { amount })
}

/// The currency's `issued`, what the daily settle has issued of it:
/// `Asset[currencyAsset].issued` (7.1, 3.6), 0 for $6529 at the switch.
pub fn issued(s: &dyn StateWrite, cur: &B32) -> Result<u128, ExecError> {
    Ok(typed::get::<Asset, _>(s, &keys::asset(cur))?.issued)
}

fn add_issued(s: &mut dyn StateWrite, cur: &B32, x: u128) -> Result<(), ExecError> {
    if x == 0 {
        return Ok(());
    }
    let k = keys::asset(cur);
    let a = typed::get_present::<Asset, _>(&*s, &k, "an award in a currency with no Asset record")?;
    let issued = a.issued.checked_add(x).ok_or(ExecError::Invariant("the currency's issued past 2^128"))?;
    typed::put(s, &k, &Asset { issued, ..a })
}

/// The day whose settle may start in a block at `slot`, or `None`: none is
/// under way, no switch deletion runs (3.6), and the day's last slot's
/// votes can no longer be included. Rule versions 1 to 4's reading:
/// `ready_under` with no award rule.
pub fn ready(
    s: &dyn StateWrite,
    rules: &SettleRules,
    clock: &SlotClock<'_>,
    vote_inclusion_epochs: u64,
    slot: u64,
) -> Result<Option<u32>, ExecError> {
    ready_under(s, rules, clock, vote_inclusion_epochs, slot, None)
}

/// `ready` at a block under rule version 5's award rule (`AttestRule`):
/// a day the rule covers also waits until TDH day n + 1 has applied
/// (`AttestRule::waits`). `None` for the rule is `ready` exactly.
pub fn ready_under(
    s: &dyn StateWrite,
    rules: &SettleRules,
    clock: &SlotClock<'_>,
    vote_inclusion_epochs: u64,
    slot: u64,
    rule: Option<&AttestRule<'_>>,
) -> Result<Option<u32>, ExecError> {
    let c: daily::SettleCursor = cursor(s)?.into();
    if c.under_way() || crate::switch::under_way(s)? {
        return Ok(None);
    }
    let n = c.next_day(rules.issuance_start_day);
    let last = (clock.slot_at_ms)((u64::from(n) + 1) * DAY_MS).saturating_sub(1);
    let closed = daily::may_start((clock.epoch)(slot), (clock.epoch)(last), vote_inclusion_epochs);
    Ok((closed && !rule.is_some_and(|r| r.waits(n))).then_some(n))
}

/// Rule version 5's award rule (OWNER-4, D185) as a block's settle reads
/// it. `step` builds it at a block whose rule version is 5 or later, and
/// passes none below that, so rule versions 1 to 4 read no record of it.
/// - **(i) The gate.** Award day d that the rule covers (`covers`)
///   settles only once TDH day d + 1 has applied, `tdh_current >= d + 1`,
///   beside 7.5's own condition that d's votes can no longer come
///   (`ready_under`, `range_end_under`). The block's SYSTEM items, the
///   attestations and the apply, run after its system work, so the block
///   that applies TDH day d + 1 doesn't start d's walk; the next block
///   does.
/// - **(ii) The weights.** At the walk's start, a key's weights for a day
///   the rule covers count only when it attested a root of that TDH day
///   (`KeyAttest`, `awards::mark_attested`). A key that didn't has its
///   KeyDay's `blocks` and `votes` set to 0 before rule version 13 (from
///   13 its unit reads the mark instead, `marks::MarkRead`), so its weights
///   are absent in all four splits, as an excluded key's are (7.2): its share of D is
///   never issued and its share of Q stays in FORFEIT_POOL, and its unit
///   pays it nothing for the day. The day's amounts and totals don't
///   change, so no other key's share grows, but for at most one unit of
///   each split from the largest remainders' ranking.
/// - **The marks go** at the walk's start, every day of the walk's,
///   covered or not (`start_under`); from rule version 13 once the day has
///   settled, by the marks' clean-up, the key bucket's unit reading them
///   in place of the start's rewrite (`marks`).
///
/// A TDH day that never applies holds its award day and those after it,
/// and nothing else: slot processing reads no mark it could miss.
pub struct AttestRule<'a> {
    /// `Meta.tdhCycleCurrent` at the block: the last TDH day applied.
    pub tdh_current: u32,
    /// Whether the rule covers award day `d`: the rule set in force at the
    /// start of day d has `tdhAgreeMode` 1 (`step`).
    pub covers: &'a dyn Fn(u32) -> bool,
}

impl AttestRule<'_> {
    /// Whether award day `d` still waits for its TDH: the rule covers it
    /// and TDH day d + 1 has not applied.
    pub fn waits(&self, d: u32) -> bool {
        (self.covers)(d) && u64::from(self.tdh_current) < u64::from(d) + 1
    }
}

/// The cap a rule set puts on a walk's days (the awards lane's Q2, ruled
/// for rule version 6's row, 22 Nov). A walk's start reads every key of
/// each of its days in one block, outside the system budget; after a long
/// TDH stall the waiting days all have keys, unlike a chain gap's, so
/// without a cap a walk could take weeks of days at `maxRosterKeys`. The
/// days past it settle in the next walk.
///
/// The key 0x090D `awardWalkDaysMax` (uint16, 1 to 31, P61 3.2 and 7.5 at
/// the reference), which rule version 6's row registers
/// and its entry sets to 7: a cap where the rule set holds the key, none
/// where it doesn't, read at the walk's start. The key's presence is the
/// gate, no rule version number (`Rules::award_walk_days_max`, 0 where the
/// key isn't held), so rule versions 1 to 5 run as they ship. It acts
/// wherever the rule set holds the key, the award rule's or not (7.5:
/// "Where the rule set doesn't hold it, a walk takes every day due"); the
/// first chain's rule sets that hold it run the award rule too
/// (`range_end_under`'s `cap`, beside its `rule`).
pub fn walk_days_max(rules: &chain_tx::rules::Rules) -> Option<u32> {
    match rules.award_walk_days_max() {
        0 => None,
        d => Some(u32::from(d)),
    }
}

/// Rule version 6's entry's value of `awardWalkDaysMax`: 7 days.
pub const WALK_DAYS_MAX: u32 = 7;

/// `Incident[account]`, all zero when the account has none (7.2).
pub fn incident<V: chain_state::state::StateView + ?Sized>(s: &V, account: &B32) -> Result<daily::Incident, ExecError> {
    Ok(typed::get::<Incident, _>(s, &keys::incident(account))?.into())
}

/// The step of `account`'s incident period on `day`, 0 when its period
/// does not cover the day (7.2, `daily::incident_step`). A step above 3
/// is a record no rule writes, and stops the block.
pub fn incident_step(s: &dyn StateWrite, account: &B32, day: u32) -> Result<u8, ExecError> {
    daily::incident_step(&incident(s, account)?, day).map_err(econ)
}

/// 7.5: the walk that may start at a block of `slot` with day `n` takes
/// every day from `n` whose last slot's votes can no longer come
/// (`settle.range_end`). `range_end_under` with no award rule.
pub fn range_end(clock: &SlotClock<'_>, vote_inclusion_epochs: u64, slot: u64, n: u32) -> u32 {
    range_end_under(clock, vote_inclusion_epochs, slot, n, None, None)
}

/// `range_end` under rule version 5's award rule and the rule set's walk
/// cap: the walk's last day is the last d from `n` on, in order, whose
/// votes can no longer come and that doesn't wait for its TDH
/// (`AttestRule::waits`), at most `cap` days from `n`
/// (`walk_days_max`, the rule set's at the walk's start), with the award
/// rule or without. The first day that waits ends the walk before it, so
/// days settle in order. The walk's
/// range is then the accounts `SettleCursor::begin` takes for a last day
/// before the block's day before, `prevDayEnd`: every account listed by
/// the end of that day, and those listed since, whose buckets have no day
/// of the walk.
pub fn range_end_under(
    clock: &SlotClock<'_>,
    vote_inclusion_epochs: u64,
    slot: u64,
    n: u32,
    rule: Option<&AttestRule<'_>>,
    cap: Option<u32>,
) -> u32 {
    let closed = |d: u32| {
        let last = (clock.slot_at_ms)((u64::from(d) + 1) * DAY_MS).saturating_sub(1);
        daily::may_start((clock.epoch)(slot), (clock.epoch)(last), vote_inclusion_epochs)
    };
    let mut m = n;
    let ends = |d: u32| rule.is_some_and(|r| r.waits(d)) || cap.is_some_and(|x| d.saturating_sub(n) >= x);
    while m < u32::MAX && closed(m + 1) && !ends(m + 1) {
        m += 1;
    }
    m
}

/// The walk of days `n` to `m` starts (7.5, `settle.start`), in a block of
/// day `block_day`: for each day in order D and Q, their halves, and the
/// cut of each of the four splits over the day's keys that no incident
/// excludes (`daily::start_range`). Day n's splits go in SettleCursor, each
/// later day's in DaySplits, and SettleRange holds m when it is past n. The
/// walk's range is the accounts listed by the end of m (`begin`). D is cut
/// by the issued of the currency `cur`, and Q is released from
/// FORFEIT_POOL's balance of it (7.1, 7.4). Returns its work, which is
/// outside the system budget, and what it fixed. Rule versions 1 to 4's
/// start: `start_under` with no award rule.
#[allow(clippy::too_many_arguments)]
pub fn start(
    s: &mut dyn StateWrite,
    rules: &SettleRules,
    clock: &SlotClock<'_>,
    n: u32,
    m: u32,
    block_day: u32,
    cur: &B32,
) -> Result<Started, ExecError> {
    start_under(s, rules, clock, n, m, block_day, cur, None)
}

/// `start` under rule version 5's award rule (`AttestRule`), at a block
/// whose rule version is 5 or later; `None` is `start` exactly. For each
/// day of the walk, in order:
/// 1. each key of the day, in KeyDayAt's order, as `start` reads it; on a
///    day the rule covers, then its mark `KeyAttest[(day, keyId)]`. A key
///    with no mark forfeits the day's weights: its KeyDay is written back
///    with `blocks` and `votes` 0, and they count as 0 in the splits;
/// 2. the day's marks go, covered or not: each `KeyAttestAt[(day, i)]` and
///    the KeyAttest it names, then `AttestDay[day]`;
/// 3. the splits, as `start` cuts them, over the weights that count.
///
/// All of it is outside the system budget, as the start is. The start's
/// `work` stays 7.5's count of the day's keys. Rule versions 5 to 12's
/// start: `start_with`, not bounded.
#[allow(clippy::too_many_arguments)]
pub fn start_under(
    s: &mut dyn StateWrite,
    rules: &SettleRules,
    clock: &SlotClock<'_>,
    n: u32,
    m: u32,
    block_day: u32,
    cur: &B32,
    rule: Option<&AttestRule<'_>>,
) -> Result<Started, ExecError> {
    start_with(s, rules, clock, n, m, block_day, cur, rule, false)
}

/// `start_under`, and from rule version 13 (`bounded`, the rule set's
/// `settle_start_bounded`: P61 7.5, "The start from rule version 13", at
/// the reference, over draft C and draft D) the start that writes only its walk's own records: a
/// DaySplits for each day after the first, SettleRange for a walk of more
/// than one day, SettleCursor and ForfeitEntries, at most
/// (D - 1) + [D > 1] + 2 for a walk of D days, whatever the roster. It reads
/// the marks and ranks every key as `start_under` does, so its splits, its
/// `Started` and every payout are the same, but it rewrites no KeyDay
/// (step 1) and deletes no mark (step 2):
/// the key bucket's unit reads the mark (`marks::MarkRead`) and the marks'
/// clean-up deletes it once its day has settled (`marks::clean`). The first
/// walk that starts so writes MarkClean, its first day and 0, when it is
/// absent (`marks::open`). Not bounded, it is `start_under` exactly.
#[allow(clippy::too_many_arguments)]
pub fn start_with(
    s: &mut dyn StateWrite,
    rules: &SettleRules,
    clock: &SlotClock<'_>,
    n: u32,
    m: u32,
    block_day: u32,
    cur: &B32,
    rule: Option<&AttestRule<'_>>,
    bounded: bool,
) -> Result<Started, ExecError> {
    if m < n {
        return Err(ExecError::Invariant("a walk whose last day is before its first"));
    }
    let mut all_keys: Vec<Vec<DayKey>> = Vec::new();
    let mut facts = Vec::new();
    // What the start reads, kept for the node's awards archive (`Started.
    // read`): the same records, read once, nothing more.
    let mut read = Vec::with_capacity((m - n) as usize + 1);
    let mut forfeits = Vec::new();
    for day in n..=m {
        let covered = rule.is_some_and(|r| (r.covers)(day));
        let ad = typed::get::<AwardDay, _>(&*s, &keys::award_day(day))?;
        let mut day_keys = Vec::with_capacity(ad.keys as usize);
        let mut key_reads = Vec::with_capacity(ad.keys as usize);
        for i in 0..ad.keys {
            let k = typed::get_present::<KeyDayAt, _>(&*s, &keys::key_day_at(day, i), "a day's key with no KeyDayAt")?
                .key_id;
            let kk = keys::key_day(day, &k);
            let mut kd = typed::get_present::<KeyDay, _>(&*s, &kk, "a day's key with no KeyDay")?;
            let incident = incident_step(s, &kd.account, day)?;
            if covered && !crate::awards::attested(&*s, day, &k)? {
                forfeits.push(Forfeit { day, key_id: k, account: kd.account, blocks: kd.blocks, votes: kd.votes });
                kd = KeyDay { blocks: 0, votes: 0, ..kd };
                // From rule version 13 the KeyDay stays as it is: the key
                // bucket's unit reads the mark (`marks::MarkRead`).
                if !bounded {
                    typed::put(s, &kk, &kd)?;
                }
            }
            day_keys.push(DayKey { key_id: k, blocks: u128::from(kd.blocks), votes: kd.votes, incident });
            key_reads.push(KeyRead {
                key_id: k,
                account: kd.account,
                index: kd.index,
                blocks: kd.blocks,
                votes: kd.votes,
                incident,
            });
        }
        // From rule version 13 the marks stay until the marks' clean-up
        // reaches their day (`marks::clean`).
        if rule.is_some() && !bounded {
            clear_marks(s, day)?;
        }
        let slots = day_slots(clock, day);
        facts.push((day, slots, ad.vote_total, ad.keys));
        read.push(DayRead { day, slots, vote_total: ad.vote_total, keys: key_reads });
        all_keys.push(day_keys);
    }
    let days: Vec<daily::DayIn<'_>> = facts
        .iter()
        .zip(&all_keys)
        .map(|(&(day, slots, vote_total, _), k)| daily::DayIn { day, slots, vote_total, keys: k })
        .collect();
    let pool = money::balance(&*s, HolderKind::System, &forfeit_pool(), cur)?;
    // 7.4 under vestRule 2 (D181): each day from A returns what
    // ForfeitEntries release, read once and written back.
    let held = match rules.linear {
        Some(_) => pool_entries(&*s)?,
        None => Vec::new(),
    };
    let walk = daily::start_walk(rules, issued(s, cur)?, pool, &held, &days).map_err(econ)?;
    if let Some(e) = walk.pool_entries {
        put_pool_entries(s, e)?;
    }
    let starts = walk.days;
    let first = *starts.first().ok_or(ExecError::Invariant("a walk of no day"))?;
    let mut c = crate::awards::settle_cursor(&*s)?;
    c.begin(n, m, &first, rules, block_day).map_err(econ)?;
    for d in &starts[1..] {
        let sp = &d.splits;
        let rec = DaySplits {
            proposer_issue: sp.proposer_issue,
            voter_issue: sp.voter_issue,
            proposer_return: sp.proposer_return,
            voter_return: sp.voter_return,
            keys: d.keys,
        };
        typed::put(s, &keys::day_splits(d.day), &rec)?;
    }
    if m > n {
        typed::put(s, &keys::settle_range(), &SettleRange { last_day: m })?;
    }
    typed::put(s, &keys::settle_cursor(), &SettleCursorRecord::from(c))?;
    if bounded {
        marks::open(s, n)?;
    }
    let (_, slots, vote_total, keys) = *facts.first().ok_or(ExecError::Invariant("a walk of no day"))?;
    Ok(Started {
        day: n,
        last_day: m,
        issuance: first.issuance,
        forfeit_pool: pool,
        returned: first.returned,
        slots,
        vote_total,
        keys,
        work: starts.iter().map(|d| d.work).sum(),
        days: starts,
        currency: *cur,
        read,
        forfeits,
    })
}

/// Rule version 5: award day `day`'s marks go (`awards::mark_attested`),
/// each KeyAttestAt and the KeyAttest it names, then AttestDay. A day with
/// no AttestDay record has none.
fn clear_marks(s: &mut dyn StateWrite, day: u32) -> Result<(), ExecError> {
    let dk = keys::attest_day(day);
    if !records::exists(&*s, &dk)? {
        return Ok(());
    }
    let count = typed::get::<typed::AttestDay, _>(&*s, &dk)?.keys;
    for i in 0..count {
        let at = keys::key_attest_at(day, i);
        let k = typed::get_present::<typed::KeyAttestAt, _>(&*s, &at, "an attest list with a gap")?.key_id;
        records::remove(s, &at)?;
        records::remove(s, &keys::key_attest(day, &k))?;
    }
    records::remove(s, &dk)?;
    Ok(())
}

/// A key's weights for a day that rule version 5's award rule forfeited at
/// the walk's start: it attested no root of that TDH day
/// (`AttestRule`). Its KeyDay's `blocks` and `votes` as they were, before
/// the start set them to 0 (before rule version 13; from it the start leaves
/// the KeyDay as it is). API only, for the node: no record holds it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Forfeit {
    pub day: u32,
    pub key_id: B32,
    /// The KeyDay's account, the one the day's weight went to.
    pub account: B32,
    pub blocks: u32,
    pub votes: u128,
}

/// What a walk's start fixed (7.5): its first and last days, day n's `D`
/// (issuance), FORFEIT_POOL and `Q` (returned) at the start, `T_p` (the
/// day's slots), `T_v` (its vote total) and its keys, the start's work,
/// and each day's start; then, for the node's awards archive, the currency
/// it settles in and what it read for each day.
///
/// `currency` and `read` are API only: no record holds them, no root
/// commits them and no rule reads them. `read` holds the records the start
/// reads anyway, so taking it adds no read and no work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Started {
    pub day: u32,
    pub last_day: u32,
    pub issuance: u128,
    pub forfeit_pool: u128,
    pub returned: u128,
    pub slots: u128,
    pub vote_total: u128,
    pub keys: u32,
    pub work: u64,
    pub days: Vec<daily::DayStart>,
    /// `currencyAsset`, whose `issued` and FORFEIT_POOL the start read
    /// (`DayStart.issued_before` and `pool_before` are in it).
    pub currency: B32,
    /// What the start read for each day of `days`, in the same order. A
    /// key whose weights rule version 5's award rule forfeited reads with
    /// the weights that counted, 0 (`forfeits`).
    pub read: Vec<DayRead>,
    /// Under rule version 5's award rule, each key of the walk's days whose
    /// weights didn't count, with the weights it had (`Forfeit`), in the
    /// start's order. API only.
    pub forfeits: Vec<Forfeit>,
}

/// One day of a walk as its start read it (7.2, 7.5): `T_p`, the day's
/// slots (`day_slots`); `T_v`, `AwardDay.voteTotal`; and each key of the
/// day in KeyDayAt's order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DayRead {
    pub day: u32,
    pub slots: u128,
    pub vote_total: u128,
    pub keys: Vec<KeyRead>,
}

/// One key of a day as the start read it: its KeyDay, whose account is the
/// one the day's weight goes to, the first account the key earned for that
/// day (7.2, the draft rules), its
/// KeyDayAt index, and the step of that account's incident period on the
/// day, 0 when its period does not cover the day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyRead {
    pub key_id: B32,
    pub account: B32,
    pub index: u32,
    pub blocks: u32,
    pub votes: u128,
    pub incident: u8,
}

/// A key's four shares of `day` from the cut the start stored (7.2,
/// the draft rules): its blocks' shares
/// of `D_p` and `Q_p` and its votes' of `D_v` and `Q_v`, by
/// `daily::share`. All 0 for a key whose account's incident period covers
/// the day: its weight is absent from every split.
///
/// These are what the key's bucket's unit pays for that day, with one
/// exception, the unpaid share. The unit computes the same shares from the
/// same cut (`settle_bucket`) with the step it reads for the day
/// (`Unit::Settled::days`):
/// - for the walk's first day, the step its account's first unit read from
///   its Incident, which the walk then holds (`SettleCursor.step`);
/// - for a later day of a walk of several days, the step the account's
///   Incident gives when the unit runs.
///
/// 7.2 holds one direction:
/// - A day the start read as covered stays covered: "None uncovers a day
///   whose settle has not finished" (the draft rules). 7.5
///   (lines 47168-47170) rests on it: a unit pays a key's share only for a
///   weight the start counted, and each KeyDay pays once.
///
/// It doesn't hold the other. A write after the start can join a period and
/// cover a day the start read as uncovered. The unit then reads it as
/// covered: "The start's split stands, and the key's share of that day goes
/// unpaid" (the draft rules lines 46512-46542, vectors
/// `rangePeriodWrite`, `settleWriteLog`, `midWalkIncidentLog`,
/// `firstDayJoinLog`). There `shares` gives the share, and the unit pays
/// none of it: its part of D is never issued and its part of Q stays in
/// FORFEIT_POOL.
/// - That can be a later day of the walk (`midWalkIncidentLog`).
/// - It can be the walk's first day too: an account whose own bucket has
///   pending days has a u before the walk's first day, so a period ending
///   between u and that day joins a write that lands between the start and
///   the account's first unit (`firstDayJoinLog`). 7.2's "so its units
///   agree" means the account's units agree with each other, not with the
///   start: its first unit reads the step and its other units keep it.
///
/// `tests/spec_awards.rs` holds `shares` equal to the units over every walk
/// of the section 7 logs it counts, the unpaid shares aside: one each in
/// `midWalkIncidentLog` and `firstDayJoinLog`. The unit tests here build one
/// on each kind of day too.
pub fn shares(day: &daily::DayStart, key: &KeyRead) -> Result<AwardParts, ExecError> {
    if key.incident != 0 {
        return Ok(AwardParts::default());
    }
    let share = |split: &daily::AwardSplit, w: u128| daily::share(split, &key.key_id, w).map_err(econ);
    let (sp, blocks) = (&day.splits, u128::from(key.blocks));
    Ok(AwardParts {
        proposer_issued: share(&sp.proposer_issue, blocks)?,
        voter_issued: share(&sp.voter_issue, key.votes)?,
        proposer_returned: share(&sp.proposer_return, blocks)?,
        voter_returned: share(&sp.voter_return, key.votes)?,
    })
}

/// Key bucket `(a, k)` leaves its account's list: the list's last entry
/// takes its place. The own bucket, at index 0, never moves.
fn remove_bucket(s: &mut dyn StateWrite, a: &B32, k: &B32) -> Result<(), ExecError> {
    let b = typed::get_present::<Bucket, _>(&*s, &keys::bucket(a, k), "a listed key bucket with no Bucket")?;
    let sk = keys::settle_account(a);
    let sa = typed::get_present::<SettleAccount, _>(&*s, &sk, "a listed account with no SettleAccount")?;
    let last = sa.buckets - 1;
    if let Some(from) = daily::leave(b.index, sa.buckets, 1).map_err(econ)? {
        let lk = typed::get_present::<BucketAt, _>(&*s, &keys::bucket_at(a, from), "a bucket list with a gap")?.key_id;
        typed::put(s, &keys::bucket_at(a, b.index), &BucketAt { key_id: lk })?;
        let lb = typed::get_present::<Bucket, _>(&*s, &keys::bucket(a, &lk), "a listed key bucket with no Bucket")?;
        typed::put(s, &keys::bucket(a, &lk), &Bucket { index: b.index, ..lb })?;
    }
    records::remove(s, &keys::bucket_at(a, last))?;
    records::remove(s, &keys::bucket(a, k))?;
    typed::put(s, &sk, &SettleAccount { buckets: last, ..sa })
}

/// Section 8's authorization as the settle reads it (7.2, 7.5, 8.1): the
/// account whose authorization names a validator key at a unit's block,
/// after the parent block's AUTH section. On a chain it is
/// `consensus::naming::Named`, a read of state that can stop the block;
/// the spec's section 7 logs state a map, never a state record.
pub trait Names {
    /// The account whose authorization names `key_id`, if any.
    fn namer(&self, key_id: &B32) -> Result<Option<B32>, ExecError>;

    /// Whether `account`'s authorization names `key_id`.
    fn names(&self, account: &B32, key_id: &B32) -> Result<bool, ExecError> {
        Ok(self.namer(key_id)?.as_ref() == Some(account))
    }
}

/// The view with no authorization map, the reference's for one that models
/// no authorization change: every account that holds a bucket of a key
/// names it, so no key bucket folds.
pub struct EveryHolder;

impl Names for EveryHolder {
    fn namer(&self, _: &B32) -> Result<Option<B32>, ExecError> {
        Ok(None)
    }

    fn names(&self, _: &B32, _: &B32) -> Result<bool, ExecError> {
        Ok(true)
    }
}

/// A map of each named key to the account that names it.
impl Names for std::collections::BTreeMap<B32, B32> {
    fn namer(&self, key_id: &B32) -> Result<Option<B32>, ExecError> {
        Ok(self.get(key_id).copied())
    }
}

/// A fold's forfeit and move (7.4, 7.5, `daily::fold`): on a step 2 or 3
/// incident all of holder `from`'s `U` joins FORFEIT_POOL first; then the
/// rest of its `U`, and its `Phi`, go to holder `to`. In the currency
/// `cur`.
fn fold_balances(
    s: &mut dyn StateWrite,
    from: &B32,
    to: &B32,
    step: u8,
    cur: &B32,
) -> Result<daily::Folded, ExecError> {
    let u = money::balance(&*s, HolderKind::Unvested, from, cur)?;
    let phi = money::balance(&*s, HolderKind::FeeAccrual, from, cur)?;
    let pool = money::balance(&*s, HolderKind::System, &forfeit_pool(), cur)?;
    let f = daily::fold(u, phi, step, pool).map_err(econ)?;
    if f.forfeited != 0 {
        set_balance(s, HolderKind::System, &forfeit_pool(), cur, f.forfeit_pool)?;
    }
    for (kind, x) in [(HolderKind::Unvested, u), (HolderKind::FeeAccrual, phi)] {
        if x != 0 {
            money::debit(s, kind, from, cur, x)?;
        }
    }
    for (kind, x) in [(HolderKind::Unvested, f.unvested), (HolderKind::FeeAccrual, f.fees)] {
        if x != 0 {
            money::credit(s, kind, to, cur, x)?;
        }
    }
    Ok(f)
}

/// The day of the block a unit runs in (`settle`'s `block_day`).
fn today(at: &At<'_>) -> u32 {
    (at.block.time_ms / DAY_MS) as u32
}

/// [L] Whether the walk has passed account `to` in this walk: listed below
/// the account it is in (`settle._dest_walked`).
fn dest_walked(s: &dyn StateWrite, c: &daily::SettleCursor, to: &B32) -> Result<bool, ExecError> {
    let k = keys::settle_account(to);
    Ok(records::exists(s, &k)? && typed::get::<SettleAccount, _>(s, &k)?.index < c.next)
}

/// A Bucket record's cycle, `None` for none.
fn bucket_cycle(s: &dyn StateWrite, a: &B32, k: &B32) -> Result<Option<u32>, ExecError> {
    let bk = keys::bucket(a, k);
    Ok(if records::exists(s, &bk)? { Some(typed::get::<Bucket, _>(s, &bk)?.cycle) } else { None })
}

/// 7.5's fold of key bucket `(a, k)` on `day`, which a's authorization no
/// longer names (`settle.fold_bucket`): a step 2 or 3 incident forfeits its
/// unvested awards first; the rest and its fees go to a's own bucket, or
/// [L] to the bucket of k under `to`, the account a binding or merge links
/// a to, enrolled on `day` when it has none and brought into the walk's
/// range; the bucket leaves the list. It runs no release and pays nothing.
fn fold_bucket(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    a: &B32,
    k: &B32,
    day: u32,
    step: u8,
    to: Option<&B32>,
) -> Result<(Unit, daily::Folded), ExecError> {
    let linear = at.rules.linear.is_some();
    let (to, to_key) = match to {
        Some(t) if t != a => {
            if linear {
                return Err(ExecError::Invariant("[L] a linked fold under vestRule 2 (7.4 defines it for vestRule 1)"));
            }
            crate::awards::enroll(s, t, k, day, today(at))?;
            crate::awards::into_walk_stored(s, t)?;
            (*t, *k)
        }
        _ => (*a, ZERO32),
    };
    let cur = &at.params.currency_asset;
    let f = fold_balances(s, &holder(a, k), &holder(&to, &to_key), step, cur)?;
    if linear {
        // 7.4 under vestRule 2 (D181, settle.py's _move_entries): a forfeit
        // takes every entry; else the key bucket's entries go with its
        // balance, merged into the own bucket's by day.
        let moved = vest_entries(&*s, a, k)?;
        put_vest_entries(s, a, k, Vec::new())?;
        if f.forfeited == 0 && !moved.is_empty() {
            let own = vest_entries(&*s, &to, &to_key)?;
            put_vest_entries(s, &to, &to_key, daily::fold_entries(&own, &moved, false).map_err(econ)?)?;
        }
    }
    remove_bucket(s, a, k)?;
    let unit = Unit::Folded {
        account: *a,
        key_id: *k,
        to,
        to_key,
        forfeited: f.forfeited,
        unvested: f.unvested,
        fees: f.fees,
    };
    Ok((unit, f))
}

/// 7.5's fold of a's own bucket into `to`'s own bucket (`settle.fold_own`):
/// a step 2 or 3 incident forfeits first, `to` listed when it is not and
/// brought into the walk's range, then the rest and the fees go to `to`.
/// a's own Bucket record goes; a's Incident record stays (7.2). In the
/// currency `cur`.
fn fold_own(
    s: &mut dyn StateWrite,
    a: &B32,
    to: &B32,
    step: u8,
    cur: &B32,
) -> Result<(Unit, daily::Folded), ExecError> {
    crate::awards::list_account(s, to)?;
    crate::awards::into_walk_stored(s, to)?;
    let f = fold_balances(s, a, to, step, cur)?;
    let bk = keys::bucket(a, &ZERO32);
    if records::exists(&*s, &bk)? {
        records::remove(s, &bk)?;
    }
    let (forfeited, unvested, fees) = (f.forfeited, f.unvested, f.fees);
    Ok((Unit::Folded { account: *a, key_id: ZERO32, to: *to, to_key: ZERO32, forfeited, unvested, fees }, f))
}

/// [L] Before an exact fold into bucket `(to, k)` on a day, the receiving
/// bucket's step (`settle._linked_dest_ready`, `daily::DestPrep`): it
/// settles its days before it, with no held step, and pays once; or it
/// starts on the day. Returns its unit when it settled. `marks` is the
/// walk's mark read from rule version 13 (`settle_bucket`).
#[allow(clippy::too_many_arguments)]
fn dest_prep(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    c: &daily::SettleCursor,
    to: &B32,
    k: &B32,
    prep: daily::DestPrep,
    credits: &mut daily::Credits,
    work: &mut u64,
    out: &mut Vec<Credit>,
    marks: Option<&marks::MarkRead<'_>>,
) -> Result<Option<Unit>, ExecError> {
    match prep {
        daily::DestPrep::None => Ok(None),
        daily::DestPrep::Settle { first, last } => {
            Ok(Some(settle_bucket(s, at, c, to, k, first, last, false, credits, work, out, marks)?))
        }
        daily::DestPrep::StartAt { cycle } => {
            let bk = keys::bucket(to, k);
            let b = typed::get_present::<Bucket, _>(&*s, &bk, "a receiving bucket with no record")?;
            typed::put(s, &bk, &Bucket { cycle, ..b })?;
            Ok(None)
        }
    }
}

/// [L] The passed path (`settle._linked_passed`): what moved into `(to, k)`
/// on `lo - 1` settles over `lo` to `hi` by the closed form, with no held
/// step, to the receiving account's first step 2 or 3 day, which forfeits
/// the rest; `to` is paid once its release and the moved fees, and the
/// bucket's cycle becomes `hi` when it is below.
#[allow(clippy::too_many_arguments)]
fn passed(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    c: &daily::SettleCursor,
    to: &B32,
    k: &B32,
    moved: &daily::Folded,
    (lo, hi): (u32, u32),
    credits: &mut daily::Credits,
    work: &mut u64,
    out: &mut Vec<Credit>,
) -> Result<Unit, ExecError> {
    let h = holder(to, k);
    let ff = daily::forfeit_day(None, c.day, &incident(&*s, to)?, lo, hi);
    let p = daily::linked_passed(moved, lo, hi, ff, &at.rules.vesting).map_err(econ)?;
    let cur = &at.params.currency_asset;
    if p.released != 0 {
        money::debit(s, HolderKind::Unvested, &h, cur, p.released)?;
    }
    if p.forfeited != 0 {
        money::debit(s, HolderKind::Unvested, &h, cur, p.forfeited)?;
        money::credit(s, HolderKind::System, &forfeit_pool(), cur, p.forfeited)?;
    }
    if p.fees != 0 {
        money::debit(s, HolderKind::FeeAccrual, &h, cur, p.fees)?;
    }
    let mut made = Vec::new();
    pay_out(s, at, to, k, p.payout().map_err(econ)?, hi, credits, work, &mut made)?;
    out.extend(made.iter().cloned());
    let bk = keys::bucket(to, k);
    if records::exists(&*s, &bk)? {
        let b = typed::get::<Bucket, _>(&*s, &bk)?;
        if b.cycle < hi {
            typed::put(s, &bk, &Bucket { cycle: hi, ..b })?;
        }
    }
    Ok(Unit::Passed {
        account: *to,
        key_id: *k,
        first: lo,
        last: hi,
        released: p.released,
        forfeited: p.forfeited,
        fees: p.fees,
        credits: made,
    })
}

/// [L] 7.5's fold of a's own bucket on `day` into `to`'s own bucket, exact
/// on either path as a linked key fold is (`settle.fold_own_exact`,
/// `daily::own_fold`): a destination whose next settle starts before `day`
/// settles those days first, so it vests the moved balance from `day` only;
/// one whose next settle starts after `day + 1`, which the walk has
/// passed, settles the moved part over `day + 1` to the day before at once
/// and is paid once. Both walks use it. `work` gains the plan's own price
/// beside what its settles add; the fold's `fold_linked` is the caller's.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fold_own_exact(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    c: &daily::SettleCursor,
    a: &B32,
    to: &B32,
    day: u32,
    step: u8,
    credits: &mut daily::Credits,
    work: &mut u64,
    out: &mut Vec<Credit>,
) -> Result<Unit, ExecError> {
    // [L] 7.4 defines an own bucket's fold for vestRule 1 only (D181).
    if at.rules.linear.is_some() {
        return Err(ExecError::Invariant("[L] an own bucket's fold under vestRule 2 (7.4 defines it for vestRule 1)"));
    }
    let own = crate::awards::own_cycle(&*s, to)?;
    let walk = if c.under_way() {
        Some(daily::WalkAt { first: c.day, last: c.walk_last(), passed: dest_walked(&*s, c, to)? })
    } else {
        None
    };
    let next = daily::own_next_day(own, walk, c.finished_day).map_err(econ)?;
    let plan = daily::own_fold(next, day, own).map_err(econ)?;
    *work += plan.work(&at.rules.work());
    // An own bucket reads no KeyDay, so no mark.
    let dest = dest_prep(s, at, c, to, &ZERO32, plan.dest, credits, work, out, None)?;
    let (fold, moved) = fold_own(s, a, to, step, &at.params.currency_asset)?;
    let after = match plan.passed {
        Some(days) => Some(passed(s, at, c, to, &ZERO32, &moved, days, credits, work, out)?),
        None => None,
    };
    Ok(Unit::Exact { dest: dest.map(Box::new), fold: Box::new(fold), passed: after.map(Box::new) })
}

/// 7.4's vestDust close of an off-roster account's own bucket: its record
/// goes (`off_roster`'s walk, 7.5).
// The off-roster helper's walk calls it, through its module's merge.
#[allow(dead_code)]
pub(crate) fn delete_own_bucket(s: &mut dyn StateWrite, a: &B32) -> Result<(), ExecError> {
    let bk = keys::bucket(a, &ZERO32);
    if records::exists(&*s, &bk)? {
        records::remove(s, &bk)?;
    }
    Ok(())
}

/// One unit of the settle as it ran (7.5, 7.6), for the node's awards
/// index: a bucket settled, with its day's record and the parts of its
/// award, or a bucket folded, with where its balances went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unit {
    Settled {
        account: B32,
        key_id: B32,
        /// Its days, `first` to `cycle`: the record's new `cycle` is the
        /// last.
        first: u32,
        cycle: u32,
        /// The award `A` and its four parts: the key's shares of the
        /// proposers' and the voters' halves of `D` (issued) and of `Q`
        /// (returned from FORFEIT_POOL). All 0 for the own bucket, a
        /// bucket with no KeyDay of the day, and an excluded account.
        award: u128,
        parts: AwardParts,
        released: u128,
        fees: u128,
        forfeited: u128,
        /// The credit fees its payout paid.
        charged: u128,
        /// `U` after the day.
        unvested: u128,
        /// Whether its Bucket record went: an own bucket with nothing to
        /// do.
        removed: bool,
        /// An AUTO own bucket's account's claimable, out of its
        /// Balance[CLAIMABLE], paid with its release and fees as one
        /// amount (1.13).
        claimable_paid: u128,
        /// Where the payout went: each credit in the order it was made.
        credits: Vec<Credit>,
        /// Each award day whose KeyDay names this account, ascending: the
        /// parts it paid and the incident step it read. Their parts add up
        /// to `parts`. For the node's awards archive (API only): a day read
        /// at a step above 0 paid nothing, even where the start's cut
        /// counted the key (`shares`).
        days: Vec<DayParts>,
    },
    Folded {
        account: B32,
        key_id: B32,
        /// The bucket its balances went to: the key's bucket under the
        /// account that names it (`to_key` the key), or an own bucket
        /// (`to_key` zero).
        to: B32,
        to_key: B32,
        forfeited: u128,
        unvested: u128,
        fees: u128,
    },
    /// [L] The passed path of an exact fold: the moved part's days `first`
    /// to `last` in the receiving bucket, settled at once and paid once.
    Passed {
        account: B32,
        key_id: B32,
        first: u32,
        last: u32,
        released: u128,
        forfeited: u128,
        fees: u128,
        credits: Vec<Credit>,
    },
    /// [L] An exact own fold: the receiving bucket's days settled first,
    /// the fold, and the passed path, as `fold_own_exact` ran them.
    Exact { dest: Option<Box<Unit>>, fold: Box<Unit>, passed: Option<Box<Unit>> },
    /// An account that left the settle's list with its own bucket unsettled
    /// for the off-roster list, its record starting at the walk's first day.
    LeftUnsettled { account: B32 },
}

/// One award day of a Settled unit (`Unit::Settled::days`): the day, the
/// parts its unit paid for it, and the incident step the unit read for it
/// (7.2): the walk's held step on the walk's first day, the account's
/// Incident on a later one. A step above 0 pays nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DayParts {
    pub day: u32,
    pub parts: AwardParts,
    pub step: u8,
}

/// A key's award by its parts (7.2, 7.5): shares of `D_p`, `D_v`, `Q_p`
/// and `Q_v`, by its blocks and its vote weight.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AwardParts {
    pub proposer_issued: u128,
    pub voter_issued: u128,
    pub proposer_returned: u128,
    pub voter_returned: u128,
}

/// The block a settle unit runs in, and the rule values its payouts read.
pub struct At<'a> {
    pub block: Block,
    pub params: &'a Params,
    pub rules: &'a SettleRules,
}

/// The route in force for bucket `k` of principal `p` at the settle of
/// `cycle` (1.11): `next` when `nextFromDay` is 1 to `cycle`, which this
/// read moves into `current` and writes back, else `current`. `work`
/// gains the read's price at the rule set's `prices`.
#[allow(clippy::too_many_arguments)]
fn route_at_settle(
    s: &mut dyn StateWrite,
    p: &B32,
    k: &B32,
    cycle: u32,
    prices: &daily::work::Prices,
    work: &mut u64,
    promote: bool,
) -> Result<Vec<chain_tx::ops::PayoutRecipient>, ExecError> {
    let rk = keys::payout_route(p, k);
    if !records::exists(&*s, &rk)? {
        *work += prices.route(None);
        return Ok(vec![]);
    }
    let r = typed::get::<PayoutRoute, _>(&*s, &rk)?;
    *work += prices.route(Some(r.current.len() + r.next.len()));
    if r.next_from_day != 0 && r.next_from_day <= cycle {
        let promoted = PayoutRoute { current: r.next, next: vec![], next_from_day: 0 };
        // AWARD_CLAIM reads the route in force without moving it (1.13).
        if promote {
            typed::put(s, &rk, &promoted)?;
        }
        return Ok(promoted.current);
    }
    Ok(r.current)
}

/// The route in force for bucket `k` of `p` at `cycle`, read without
/// moving a due `next` (1.13's AWARD_CLAIM).
fn route_in_force<V: chain_state::state::StateView + ?Sized>(
    view: &V,
    p: &B32,
    k: &B32,
    cycle: u32,
) -> Result<Vec<chain_tx::ops::PayoutRecipient>, ExecError> {
    let rk = keys::payout_route(p, k);
    if !records::exists(view, &rk)? {
        return Ok(vec![]);
    }
    let r = typed::get::<PayoutRoute, _>(view, &rk)?;
    Ok(if r.next_from_day != 0 && r.next_from_day <= cycle { r.next } else { r.current })
}

/// An error of step 9's count: chain-econ's mapped as `econ` maps it, or
/// a read's.
struct CountError(ExecError);

impl From<chain_econ::Error> for CountError {
    fn from(e: chain_econ::Error) -> Self {
        CountError(econ(e))
    }
}

/// Step 9's count of an AWARD_CLAIM's credits (1.13): the credits `p`'s
/// default route in force for `cycle` makes for `amount`, counted as a
/// settle counts them within maxPayoutCredits (`chain_econ::delivery::
/// claim_credits`). The count stops once it passes `stop`, the claim's
/// `maxCredits`, so the number can be below the full count when
/// it is above `stop`, the verdict the same. A level-one ACCOUNT
/// recipient's route is read only when the count reaches it with a part
/// above the fee and a credit left, and none past the stop; a recipient
/// that is not ACTIVE has none. A principal that is not ACTIVE, or none,
/// makes none.
pub fn claim_count<V: chain_state::state::StateView + ?Sized>(
    view: &V,
    p: &B32,
    amount: u128,
    cycle: u32,
    rules: &SettleRules,
    stop: u16,
) -> Result<u32, ExecError> {
    use chain_econ::delivery::Recipient;
    use chain_tx::ops::RECIPIENT_ADDRESS;
    let pk = keys::principal(p);
    if amount == 0 || !records::exists(view, &pk)? || typed::get::<Principal, _>(view, &pk)?.status != Principal::ACTIVE
    {
        return Ok(0);
    }
    let route = route_in_force(view, p, &ZERO32, cycle)?;
    let list: Vec<Recipient> = route
        .iter()
        .map(|r| {
            if r.kind == RECIPIENT_ADDRESS {
                Recipient::Address { bps: r.bps }
            } else {
                Recipient::Account { bps: r.bps }
            }
        })
        .collect();
    let route_of = |i: usize| -> Result<Vec<u16>, CountError> {
        let id = route[i].id;
        let q = typed::get_present::<Principal, _>(view, &keys::principal(&id), "a route naming no principal")
            .map_err(CountError)?;
        if q.status != Principal::ACTIVE {
            return Ok(vec![]);
        }
        Ok(route_in_force(view, &id, &ZERO32, cycle).map_err(CountError)?.iter().map(|x| x.bps).collect())
    };
    chain_econ::delivery::claim_credits(
        amount,
        &list,
        rules.payout_credit_fee,
        rules.max_payout_credits,
        stop,
        route_of,
    )
    .map_err(|e| e.0)
}

/// AWARD_CLAIM's payout of `amount` from `p`'s claimable (1.13): by `p`'s
/// default route as one settle unit pays it, the same credits and credit
/// fees within `credits`, the routes in force for `cycle` read without
/// moving a due `next`. Key routes do not apply. Returns its work.
pub fn pay_claim(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    p: &B32,
    amount: u128,
    cycle: u32,
    credits: &mut daily::Credits,
) -> Result<u64, ExecError> {
    let pr = typed::get_present::<Principal, _>(&*s, &keys::principal(p), "a claim by no principal")?;
    let mut work = 0;
    payout_by_route(s, at, p, &pr, &ZERO32, amount, cycle, credits, &mut work, false, &mut vec![])?;
    Ok(work)
}

/// `amount` by the recipients' bps, rounding down; the units left go one
/// each to the largest remainders, ties to the earlier recipient (1.11),
/// by chain-econ's split. A stored route's bps add up to 10,000, as
/// PAYOUT_SET's step 6 makes them: one that does not is a broken state.
fn split_by_bps(amount: u128, route: &[chain_tx::ops::PayoutRecipient]) -> Result<Vec<u128>, ExecError> {
    let bps: Vec<u16> = route.iter().map(|r| r.bps).collect();
    chain_econ::delivery::split_by_bps(amount, &bps).map_err(|e| match e {
        chain_econ::Error::InvalidRecord => ExecError::Invariant("a payout route whose bps do not add up to 10,000"),
        e => econ(e),
    })
}

/// One payout's state as it goes (1.11, 7.5): the credits it may still
/// make, what reaches the account itself, and the fees it has charged.
struct Paying<'a> {
    p: B32,
    /// The rule set's settle prices (`SettleRules::work`).
    prices: daily::work::Prices,
    /// The currency, `currencyAsset`.
    cur: B32,
    fee: u128,
    credits: &'a mut daily::Credits,
    work: &'a mut u64,
    to_self: u128,
    charged: u128,
    /// The fees of the credits whose parts reached p.
    self_fee: u128,
    out: &'a mut Vec<Credit>,
}

impl Paying<'_> {
    fn take(&mut self, n: u32) -> Result<(), ExecError> {
        if !self.credits.take(n) {
            return Err(ExecError::Invariant("a payout past its credits"));
        }
        *self.work += self.prices.credit() * u64::from(n);
        Ok(())
    }

    /// A credit whose part reaches p: it pays the fee as any credit does,
    /// and the rest joins p's own credit at the end.
    fn back(&mut self, x: u128) {
        self.to_self += x - self.fee;
        self.charged += self.fee;
        self.self_fee += self.fee;
    }

    /// A part `x` to address `a`, as 1.10 credits an address from p; a
    /// credit that cannot pend reaches p.
    fn address(&mut self, s: &mut dyn StateWrite, at: &At<'_>, a: &[u8; 20], x: u128) -> Result<(), ExecError> {
        match money::credit_address(s, a, x - self.fee, &self.p, &at.block, at.params) {
            Ok(c) => {
                self.charged += self.fee;
                if matches!(c, Credited::Pending(_)) {
                    *self.work += self.prices.credit_pends();
                }
                self.out.push(Credit { to: CreditTo::of(a, c), amount: x - self.fee, fee: self.fee });
                Ok(())
            }
            Err(Fail::Rule(_)) => {
                self.back(x);
                Ok(())
            }
            Err(Fail::Stop(e)) => Err(e),
        }
    }

    /// A part `x` to principal `q`, paid directly by 5.7's rule: to its
    /// mergedInto while set; a part that reaches p joins p's own credit.
    fn principal(&mut self, s: &mut dyn StateWrite, q: &B32, x: u128) -> Result<(), ExecError> {
        let h = credit_holder(&*s, q)?;
        if h == self.p {
            self.back(x);
            return Ok(());
        }
        money::credit(s, HolderKind::Principal, &h, &self.cur, x - self.fee)?;
        self.charged += self.fee;
        self.out.push(Credit { to: CreditTo::Account(h), amount: x - self.fee, fee: self.fee });
        Ok(())
    }
}

/// One credit a payout made (7.5, 1.11, 1.13), as the reference's unit
/// lists it: where it went, its amount and the credit fee it paid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Credit {
    pub to: CreditTo,
    pub amount: u128,
    /// `payoutCreditFee`, 0 for a credit that pays none; p's own credit
    /// carries the fees of the parts that reached it.
    pub fee: u128,
}

/// Where a payout's credit went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreditTo {
    /// A principal's balance, paid directly: an ACCOUNT recipient, p's own
    /// credit, or a HELD, MERGING or MERGED account's.
    Account(B32),
    /// An address's own balance (1.10).
    Address([u8; 20]),
    /// The principal an address is bound to.
    Principal(B32),
    /// A pending credit to an address that never signed, by its id.
    Pending(B32),
    /// An account's claimable, in CLAIM (1.13).
    Claimable(B32),
}

impl CreditTo {
    fn of(a: &[u8; 20], c: Credited) -> CreditTo {
        match c {
            Credited::Principal(p) => CreditTo::Principal(p),
            Credited::Address => CreditTo::Address(*a),
            Credited::Pending(id) => CreditTo::Pending(id),
        }
    }
}

/// A principal's payout of `amount` from its bucket `k` at the settle of
/// `cycle` (1.11, 7.5).
/// - A HELD, MERGING or MERGED principal's routes are not applied: the
///   income is credited to it, by 5.7's rule.
/// - Else the key's route, or the default route, in force at the settle;
///   with none, the principal's balance takes it.
/// - Each part above `payoutCreditFee` that has a credit left makes one,
///   which pays the fee to FEE_POOL; its rest reaches the recipient, or p
///   when it cannot pend or the recipient is merged into p. A part at or
///   below the fee, or with no credit left, goes to p whole, uncharged and
///   uncounted. An ACCOUNT recipient that is ACTIVE with a default route
///   expands one level by it when every part above the fee has a credit;
///   else it is paid directly. p's own credit comes last.
#[allow(clippy::too_many_arguments)]
fn payout_by_route(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    p: &B32,
    pr: &Principal,
    k: &B32,
    amount: u128,
    cycle: u32,
    credits: &mut daily::Credits,
    work: &mut u64,
    promote: bool,
    out: &mut Vec<Credit>,
) -> Result<(), ExecError> {
    use chain_tx::ops::RECIPIENT_ADDRESS;
    // 1.11: a bucket of 0 pays nothing and reads no route.
    if amount == 0 {
        return Ok(());
    }
    let prices = at.rules.work();
    let cur = &at.params.currency_asset;
    if pr.status != Principal::ACTIVE {
        let h = credit_holder(&*s, p)?;
        money::credit(s, HolderKind::Principal, &h, cur, amount)?;
        *work += prices.credit();
        out.push(Credit { to: CreditTo::Account(h), amount, fee: 0 });
        return Ok(());
    }
    let mut route = route_at_settle(s, p, k, cycle, &prices, work, promote)?;
    if route.is_empty() && *k != ZERO32 {
        route = route_at_settle(s, p, &ZERO32, cycle, &prices, work, promote)?;
    }
    if route.is_empty() {
        money::credit(s, HolderKind::Principal, p, cur, amount)?;
        *work += prices.credit();
        out.push(Credit { to: CreditTo::Account(*p), amount, fee: 0 });
        return Ok(());
    }
    let fee = at.rules.payout_credit_fee;
    let mut pay = Paying { p: *p, prices, cur: *cur, fee, credits, work, to_self: 0, charged: 0, self_fee: 0, out };
    let address_of = |id: &B32| word_address(id).ok_or(ExecError::Invariant("an ADDRESS recipient that is no word"));
    for (r, x) in route.iter().zip(split_by_bps(amount, &route)?) {
        if x <= fee || pay.credits.left() == 0 {
            pay.to_self += x;
            continue;
        }
        if r.kind == RECIPIENT_ADDRESS {
            pay.take(1)?;
            pay.address(s, at, &address_of(&r.id)?, x)?;
            continue;
        }
        let q = r.id;
        let qp = typed::get_present::<Principal, _>(&*s, &keys::principal(&q), "a route naming no principal")?;
        let qroute = if qp.status == Principal::ACTIVE {
            route_at_settle(s, &q, &ZERO32, cycle, &prices, pay.work, promote)?
        } else {
            vec![]
        };
        let parts = split_by_bps(x, &qroute)?;
        let need = parts.iter().filter(|x2| **x2 > fee).count() as u32;
        if !qroute.is_empty() && need >= 1 && need <= pay.credits.left() {
            pay.take(need)?;
            for (r2, x2) in qroute.iter().zip(parts) {
                if x2 <= fee {
                    pay.to_self += x2;
                } else if r2.kind == RECIPIENT_ADDRESS {
                    pay.address(s, at, &address_of(&r2.id)?, x2)?;
                } else {
                    pay.principal(s, &r2.id, x2)?;
                }
            }
        } else {
            pay.take(1)?;
            pay.principal(s, &q, x)?;
        }
    }
    crate::fees::pool_add(s, cur, pay.charged)?;
    if pay.to_self != 0 {
        money::credit(s, HolderKind::Principal, p, cur, pay.to_self)?;
        *pay.work += prices.credit();
        pay.out.push(Credit { to: CreditTo::Account(*p), amount: pay.to_self, fee: pay.self_fee });
    }
    Ok(())
}

/// Principal `p`'s payout of `amount` from its bucket `k` at the settle of
/// `cycle`, with the credits the account and the day have left (1.11,
/// 7.5): `payout_by_route` on `p`'s record. Returns its work.
#[allow(clippy::too_many_arguments)]
pub fn pay_principal(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    p: &B32,
    k: &B32,
    amount: u128,
    cycle: u32,
    credits: &mut daily::Credits,
) -> Result<u64, ExecError> {
    let pr = typed::get_present::<Principal, _>(&*s, &keys::principal(p), "a payout to no principal")?;
    let mut work = 0;
    payout_by_route(s, at, p, &pr, k, amount, cycle, credits, &mut work, true, &mut vec![])?;
    Ok(work)
}

/// The account validator account `a`'s payout reaches, whose delivery
/// mode decides it (1.13): a principal itself, or, MERGING or MERGED, the
/// account 5.7 sends its credits to; an address account's principal once
/// its address is bound, else the address account. Under native
/// membership (`through_bindings` false) an address account is paid
/// itself, bound or not, and no bound address's bucket folds into a
/// principal's (1.14).
pub(crate) fn receiver(s: &dyn StateWrite, a: &B32, through_bindings: bool) -> Result<B32, ExecError> {
    if records::exists(s, &keys::principal(a))? {
        return credit_holder(s, a);
    }
    let w = word_address(a).ok_or(ExecError::Invariant("a validator account that is no principal and no address"))?;
    if !through_bindings {
        return Ok(*a);
    }
    Ok(money::bound_to(s, &w)?.unwrap_or(*a))
}

/// A bucket's released awards and fees: by its routes for a principal
/// (1.11), or to an address account as 1.10 credits an address, which has
/// signed (1.10), so the credit never pends. A payout of 0 reads nothing,
/// as settle.py's `pay_out` returns before the receiver.
#[allow(clippy::too_many_arguments)]
fn pay_out(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    a: &B32,
    k: &B32,
    x: u128,
    cycle: u32,
    credits: &mut daily::Credits,
    work: &mut u64,
    out: &mut Vec<Credit>,
) -> Result<(), ExecError> {
    if x == 0 {
        return Ok(());
    }
    // 1.13: by the mode of the account the payout reaches, read for a
    // payout above 0 (7.5, "A payout above 0"). In CLAIM it joins that
    // account's claimable, with no route read and no credit.
    let cur = &at.params.currency_asset;
    let to = receiver(&*s, a, at.params.reads_through_bindings())?;
    let how = chain_econ::delivery::payout(x, crate::delivery::get(&*s, &to, cur)?)
        .map_err(|_| ExecError::Invariant("a claimable past 2^128"))?;
    *work += how.work_at(&at.rules.work());
    match how {
        chain_econ::delivery::Payout::Nothing => return Ok(()),
        chain_econ::delivery::Payout::Claimable(d) => {
            out.push(Credit { to: CreditTo::Claimable(to), amount: x, fee: 0 });
            return crate::delivery::put(s, &to, cur, &d);
        }
        chain_econ::delivery::Payout::Routes => {}
    }
    let pk = keys::principal(a);
    if records::exists(&*s, &pk)? {
        let pr = typed::get::<Principal, _>(&*s, &pk)?;
        return payout_by_route(s, at, a, &pr, k, x, cycle, credits, work, true, out);
    }
    let w = word_address(a).ok_or(ExecError::Invariant("a validator account that is no principal and no address"))?;
    match money::credit_address(s, &w, x, &ZERO32, &at.block, at.params) {
        Ok(Credited::Pending(_)) | Err(Fail::Rule(_)) => {
            return Err(ExecError::Invariant("a validator's address credit that pends"))
        }
        Ok(c) => out.push(Credit { to: CreditTo::of(&w, c), amount: x, fee: 0 }),
        Err(Fail::Stop(e)) => return Err(e),
    }
    *work += at.rules.work().credit();
    Ok(())
}

/// Day `d`'s four splits within the walk (`settle.day_splits`): the
/// cursor's for its first day, DaySplits' for each later one, all zero for
/// a later day with none; and whether the day has keys.
fn day_splits(s: &dyn StateWrite, c: &daily::SettleCursor, d: u32) -> Result<(daily::Splits, bool), ExecError> {
    if d == c.day {
        let sp = daily::Splits {
            proposer_issue: c.proposer_issue,
            voter_issue: c.voter_issue,
            proposer_return: c.proposer_return,
            voter_return: c.voter_return,
        };
        return Ok((sp, false));
    }
    let r = typed::get::<DaySplits, _>(s, &keys::day_splits(d))?;
    let sp = daily::Splits {
        proposer_issue: r.proposer_issue,
        voter_issue: r.voter_issue,
        proposer_return: r.proposer_return,
        voter_return: r.voter_return,
    };
    Ok((sp, r.keys != 0))
}

/// 7.4 for bucket `(a, k)` over its days `first` to `last`, then its payout
/// once (7.5, `settle.settle_bucket`, `daily::settle_days`). A key bucket's
/// days to its `lastDay` take their awards one at a time, each day's KeyDay
/// naming this account deleted; the days after, and every day of an own
/// bucket, vest by the closed form. The payout is the days' releases, the
/// fees and, for an own bucket in AUTO, its claimable. `held`: the walk's
/// first day takes the step the account's first unit held (a unit of the
/// settle's walk); the best-effort walk and a receiving bucket read each
/// day's step from the Incident. `work` gains the days' extras and the
/// payout's; the unit's own `settled` is the caller's. `credits` are the
/// payout's; `out` gains its credits. Writes the bucket's record, its
/// cycle `last`, or removes an idle own bucket.
///
/// `marks`, from rule version 13 in a walk whose start kept its marks
/// (`marks::MarkRead`): beside each KeyDay the unit deletes on a day the
/// award rule covers it reads the key's mark, and counts the KeyDay's
/// weights as absent when there is none, as the start's rewrite to 0 did
/// before rule version 13; `work` gains the read's price. Every amount it
/// pays is then the same as before rule version 13 for the same walk. `None` reads no mark,
/// as an own bucket's unit, which reads no KeyDay, always does.
#[allow(clippy::too_many_arguments)]
pub(crate) fn settle_bucket(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    c: &daily::SettleCursor,
    a: &B32,
    k: &B32,
    first: u32,
    last: u32,
    held: bool,
    credits: &mut daily::Credits,
    work: &mut u64,
    out: &mut Vec<Credit>,
    marks: Option<&marks::MarkRead<'_>>,
) -> Result<Unit, ExecError> {
    let h = holder(a, k);
    let cur = &at.params.currency_asset;
    let u = money::balance(&*s, HolderKind::Unvested, &h, cur)?;
    let phi = money::balance(&*s, HolderKind::FeeAccrual, &h, cur)?;
    let pool = money::balance(&*s, HolderKind::System, &forfeit_pool(), cur)?;
    let bk = keys::bucket(a, k);
    let b = if records::exists(&*s, &bk)? { typed::get::<Bucket, _>(&*s, &bk)? } else { Bucket::default() };
    let inc = incident(&*s, a)?;
    let award_to = if *k != ZERO32 { last.min(b.last_day) } else { first.saturating_sub(1) };
    // Each award day's KeyDay naming this account, its splits, and the
    // award's four parts, for the node's index.
    let mut kds = Vec::new();
    let mut splits = Vec::new();
    for d in first..=award_to {
        let kk = keys::key_day(d, k);
        let kd = if records::exists(&*s, &kk)? { Some(typed::get::<KeyDay, _>(&*s, &kk)?) } else { None };
        let kd = match (kd.filter(|x| x.account == *a), marks) {
            (Some(x), Some(m)) => Some(m.weights(&*s, d, k, x, work)?),
            (x, _) => x,
        };
        kds.push(kd);
        splits.push(day_splits(&*s, c, d)?);
    }
    let awards: Vec<daily::DayAward<'_>> = (first..=award_to)
        .zip(kds.iter().zip(&splits))
        .map(|(day, (kd, (sp, has_keys)))| daily::DayAward {
            day,
            key_day: kd.as_ref().map(|x| (u128::from(x.blocks), x.votes)),
            splits: sp,
            has_keys: *has_keys,
        })
        .collect();
    let bd = daily::BucketDays {
        key: (*k != ZERO32).then_some(*k),
        first,
        last,
        last_day: b.last_day,
        walk_first: c.day,
        held_step: held.then_some(c.step),
        incident: inc,
        unvested: u,
        fees: phi,
        forfeit_pool: pool,
        awards: &awards,
    };
    // 7.4 under vestRule 2 (D181): the bucket's VestEntries, read, settled
    // with its days from A and written back; none under vestRule 1.
    let entries = match at.rules.linear {
        Some(_) => vest_entries(&*s, a, k)?,
        None => Vec::new(),
    };
    let day = daily::settle_days_at(at.rules, &bd, &entries).map_err(econ)?;
    if let Some(e) = &day.entries {
        put_vest_entries(s, a, k, e.clone())?;
    }
    *work += day.work;
    let mut parts = AwardParts::default();
    let mut days = Vec::new();
    for (a_day, (kd, (sp, _))) in (first..=award_to).zip(kds.iter().zip(&splits)) {
        let Some(x) = kd else { continue };
        let step = if held && a_day == c.day { c.step } else { daily::incident_step(&inc, a_day).map_err(econ)? };
        let mut paid = AwardParts::default();
        if step == 0 {
            let share = |split: &daily::AwardSplit, w: u128| daily::share(split, k, w).map_err(econ);
            let blocks = u128::from(x.blocks);
            paid = AwardParts {
                proposer_issued: share(&sp.proposer_issue, blocks)?,
                voter_issued: share(&sp.voter_issue, x.votes)?,
                proposer_returned: share(&sp.proposer_return, blocks)?,
                voter_returned: share(&sp.voter_return, x.votes)?,
            };
            parts.proposer_issued += paid.proposer_issued;
            parts.voter_issued += paid.voter_issued;
            parts.proposer_returned += paid.proposer_returned;
            parts.voter_returned += paid.voter_returned;
        }
        days.push(DayParts { day: a_day, parts: paid, step });
        records::remove(s, &keys::key_day(a_day, k))?;
        records::remove(s, &keys::key_day_at(a_day, x.index))?;
    }
    if (parts.proposer_issued + parts.voter_issued, parts.proposer_returned + parts.voter_returned)
        != (day.issued, day.returned)
    {
        return Err(ExecError::Invariant("an award whose parts are not its days'"));
    }
    set_balance(s, HolderKind::System, &forfeit_pool(), cur, day.forfeit_pool)?;
    add_issued(s, cur, day.issued)?;
    set_balance(s, HolderKind::Unvested, &h, cur, day.unvested)?;
    set_balance(s, HolderKind::FeeAccrual, &h, cur, 0)?;
    // 1.13: an account in AUTO pays its claimable with its own bucket,
    // one amount by the default route; its CLAIMABLE balance goes.
    let mut owed = 0;
    if *k == ZERO32 {
        let (x, after) = chain_econ::delivery::own_bucket(crate::delivery::get(&*s, a, cur)?);
        if x != 0 {
            crate::delivery::put(s, a, cur, &after)?;
            owed = x;
        }
    }
    let before = money::balance(&*s, HolderKind::System, &fee_pool(), cur)?;
    let x = day
        .released
        .checked_add(phi)
        .and_then(|x| x.checked_add(owed))
        .ok_or(ExecError::Invariant("a payout past 2^128"))?;
    let mut made = Vec::new();
    pay_out(s, at, a, k, x, last, credits, work, &mut made)?;
    out.extend(made.iter().cloned());
    let charged = money::balance(&*s, HolderKind::System, &fee_pool(), cur)?.saturating_sub(before);
    // Only an own bucket with nothing to do loses its record; a key bucket
    // keeps it while it is listed, and leaves only by its fold.
    let removed = *k == ZERO32 && daily::own_idle(&day, charged);
    let unit = Unit::Settled {
        account: *a,
        key_id: *k,
        first,
        cycle: last,
        award: day.award,
        parts,
        released: day.released,
        fees: phi,
        forfeited: day.forfeited,
        charged,
        unvested: day.unvested,
        removed,
        claimable_paid: owed,
        credits: made,
        days,
    };
    if removed {
        if records::exists(&*s, &bk)? {
            records::remove(s, &bk)?;
        }
    } else {
        let rec = Bucket {
            cycle: last,
            award: day.award,
            released: day.released,
            fees: phi,
            forfeited: day.forfeited,
            charged,
            ..b
        };
        typed::put(s, &bk, &rec)?;
    }
    Ok(unit)
}

/// What the settle did in a block (5.1 step 1): the day whose settle
/// started and the start's work, which is outside the system budget, and
/// the chunks, inside it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettleRun {
    /// The start's facts, when a settle started in the block.
    pub start: Option<Started>,
    pub started: Option<(u32, u64)>,
    pub chunks: Chunks,
}

/// The settle's part of a block (5.1 step 1, 7.5). The day's first block
/// marks the day first (`day_boundary`): before any section, so the ranges
/// hold the accounts listed by the end of each day. Then a walk starts when
/// none is under way and day n's votes can no longer come, taking every
/// day from n whose votes have closed (`range_end`), outside the system
/// budget; then its chunks run under `budget`, before the block's other
/// system work. `cx` is the block's section 8 context: its slot, parent and
/// schedule, which the boundary and the start read, and its naming, which
/// the units read. Section 7's rule values are read only when a settle
/// starts or runs; values that break 3.2's rules stop the block then.
pub fn step(
    s: &mut dyn StateWrite,
    block: Block,
    params: &Params,
    cx: &crate::consensus::Cx8<'_>,
    budget: u64,
) -> Result<SettleRun, ExecError> {
    // 7.4 under vestRule 2 (D181): the linear rule's day A from the block's
    // schedule, never from state.
    let rules =
        || params.settle_rules_in(cx.sched).ok_or(ExecError::Invariant("section 7's rule values break 3.2's rules"));
    let mut out = SettleRun::default();
    let gap = || ExecError::Invariant("a slot past the rule schedule");
    let day_of = |x: u64| cx.sched.cycle_day(x).map(|d| d as u32).ok_or_else(gap);
    let block_day = day_of(cx.slot)?;
    {
        let r = rules()?;
        let epoch = |x: u64| cx.sched.epoch(x);
        let slot_at = |t: u64| cx.sched.slot_at_ms(t);
        // The schedule answers every slot and time from activation on.
        let (e, a) = (|x| epoch(x).unwrap_or(u64::MAX), |t| slot_at(t).unwrap_or(0));
        epoch(cx.slot).ok_or_else(gap)?;
        let t0_ms = cx.sched.slot_start_ms(0).ok_or_else(gap)?;
        let clock = SlotClock { epoch: &e, slot_at_ms: &a, t0_ms };
        let vie = u64::from(params.vote_inclusion_epochs);
        // Rule version 5's award rule (OWNER-4): from that rule version on
        // at the block, with Meta.tdhCycleCurrent read then only.
        let covers = |d: u32| covers_day(cx.sched, d);
        let rule = match award_rule_at(&params.rules) {
            true => Some(AttestRule {
                tdh_current: typed::get::<typed::Meta, _>(&*s, &keys::meta())?.tdh_cycle_current,
                covers: &covers,
            }),
            false => None,
        };
        // 7.5's walk cap, where the rule set holds awardWalkDaysMax.
        let cap = walk_days_max(&params.rules);
        // From rule version 13 the start that writes only its walk's own
        // records (`start_with`).
        let bounded = marks::runs(&params.rules);
        if let Some(n) = ready_under(&*s, &r, &clock, vie, cx.slot, rule.as_ref())? {
            let m = range_end_under(&clock, vie, cx.slot, n, rule.as_ref(), cap);
            let cur = &params.currency_asset;
            let st = start_with(s, &r, &clock, n, m, block_day, cur, rule.as_ref(), bounded)?;
            out.started = Some((n, st.work));
            out.start = Some(st);
        }
    }
    if crate::awards::settle_cursor(&*s)?.under_way() {
        let r = rules()?;
        // From rule version 13 the units read the marks of the days the
        // award rule covers, in a walk whose start kept them.
        let covers = |d: u32| covers_day(cx.sched, d);
        let reads = marks::runs(&params.rules).then_some(&covers as &dyn Fn(u32) -> bool);
        out.chunks = chunks_with(s, &At { block, params, rules: &r }, cx.names, budget, reads)?;
    }
    Ok(out)
}

/// Whether a block under rule set `rules` reads rule version 5's award
/// rule (`AttestRule`): its rule version is `TDH_AGREE_RULE_VERSION` or
/// later. Below it the settle reads no mark and no TDH day.
pub fn award_rule_at(rules: &chain_tx::rules::Rules) -> bool {
    rules.version >= chain_tx::rules::TDH_AGREE_RULE_VERSION
}

/// Whether rule version 5's award rule covers award day `d` (OWNER-4,
/// D185): the rule set in force at the start of day d, 00:00 UTC, when
/// rule-version entries activate, has `tdhAgreeMode` 1. Read the first day
/// agreed under rule version 5 from the schedule:
/// TDH day d agrees under rule version 5 from that rule version's first day
/// on. So the days before it settle as before, and a raise that sets
/// `tdhAgreeMode` 0 ends the rule for its days. No state is read. A day
/// that starts before the schedule's entry 0 is not covered.
pub fn covers_day(sched: &chain_tx::schedule::Schedule, d: u32) -> bool {
    let t = u64::from(d) * DAY_MS;
    sched
        .entries()
        .iter()
        .rposition(|e| e.activation_time_ms <= t)
        .and_then(|i| sched.rules(i))
        .is_some_and(|r| r.tdh_agree_mode() == 1)
}

/// 7.5's day boundary (`settle.day_boundary`): the first block of each
/// day, the chain's first among them, before its sections run, sets
/// `prevDayEnd` to `dayEnd` when its parent's block is of the day before,
/// else to the list's length, and `dayEnd` to the list's length
/// (`SettleCursor::day_boundary`). `parent_day` is `None` for the chain's
/// first block. Slot processing runs it (`consensus::slot::advance`), at
/// each day's first slot the block runs, before that slot's switch step
/// (3.6), in every block whatever CurrencySwitch holds: the switch's stop
/// of the settle keeps the two ends it set.
pub fn day_boundary(s: &mut dyn StateWrite, parent_day: Option<u32>, day: u32) -> Result<(), ExecError> {
    let mut c = crate::awards::settle_cursor(&*s)?;
    if c.day_boundary(parent_day, day) {
        typed::put(s, &keys::settle_cursor(), &SettleCursorRecord::from(c))?;
    }
    Ok(())
}

/// What a block's chunks did: their work, how many units ran and each
/// unit as it ran, in the walk's order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chunks {
    pub work: u64,
    pub units: u32,
    /// The day whose settle finished in the block.
    pub done: Option<u32>,
    /// The units, for the node's awards index (`Ran`): `units` of them.
    pub ran: Vec<Ran>,
}

/// A unit as the walk ran it: its bucket's index in its account's list, 0
/// the own bucket; its work, the block's shared reads and the account's
/// turn included where it paid them; whether it closed its account's walk,
/// whether the account then left the list and whether it went to the
/// off-roster list; and what it did, in order: a key bucket's days settled
/// and its fold, an exact fold's parts, or an own bucket's settle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    /// The walk's bucket: its account and key, zero for the own bucket.
    pub account: B32,
    pub key_id: B32,
    pub index: u32,
    pub work: u64,
    pub account_done: bool,
    pub account_removed: bool,
    pub off_roster: bool,
    pub units: Vec<Unit>,
}

/// The settle's system work in a block (7.5, `settle.chunks`): units while
/// its work is below `budget`, the first always, at most
/// `systemChunkItems`. The walk takes the accounts of its range, the
/// indices below SettleCursor.walkEnd, from 0 up, and each account's
/// buckets from its list's last entry down to 0, the own bucket. A unit is
/// one bucket over its days, from the day after its last settled one to the
/// walk's last day (`daily::key_unit`, `daily::own_unit`). The block's
/// first unit reads the records every unit shares and each later day's
/// DaySplits (`chunk`, `range_day`), the unit that starts an account's turn
/// adds `account`, and each unit its plan's price, all at the rule set's
/// settle prices. The unit that settles index 0 closes the account
/// (`daily::close_account`): one left with no bucket record leaves the
/// list, one whose own bucket still holds something goes to the off-roster
/// list, each keeping the walk's range (`awards::unlist`). The walk
/// finishes when it has taken its range: each of its days' AwardDay goes,
/// its DaySplits and SettleRange, and the best-effort walk is topped up.
/// `names` is section 8's authorization at the block. Rule versions 1 to
/// 12's chunks: `chunks_with` with no mark read.
pub fn chunks(s: &mut dyn StateWrite, at: &At<'_>, names: &dyn Names, budget: u64) -> Result<Chunks, ExecError> {
    chunks_with(s, at, names, budget, None)
}

/// `chunks`, and from rule version 13 (`covers`, the award rule's covered
/// days, given under a rule set that `marks::runs`) the block's first unit
/// reads MarkClean too, at 5.4's present read or its absent read, in the
/// block's shared reads (`marks::block_read`). When it exists the walk
/// under way started under rule version 13 and kept its marks, and each key
/// bucket's unit reads a covered day's mark beside the KeyDay it deletes
/// (`settle_bucket`); when it doesn't, the walk started before rule version
/// 13 and its units read no mark. With `covers` `None` it is `chunks` exactly.
pub fn chunks_with(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    names: &dyn Names,
    budget: u64,
    covers: Option<&dyn Fn(u32) -> bool>,
) -> Result<Chunks, ExecError> {
    let mut c = crate::awards::settle_cursor(&*s)?;
    let n = c.day;
    let mut out = Chunks::default();
    if !c.under_way() {
        return Ok(out);
    }
    let last = c.walk_last();
    let p = at.rules.work();
    let mut shared = p.chunk() + p.range_day() * u64::from(last - n);
    let mut mark_read = None;
    if let (Some(covers), true) = (covers, c.walking()) {
        let (price, read) = marks::block_read(&*s, &at.params.rules, covers)?;
        shared = shared.checked_add(price).ok_or(ExecError::Invariant("a settle unit's work past 2^64"))?;
        mark_read = read;
    }
    let reads = mark_read.as_ref();
    let chunk_items = u64::from(at.params.system_chunk_items);
    let mut turn: Option<B32> = None;
    while c.walking() {
        if !daily::work::unit_may_start(u64::from(out.units), out.work, budget, chunk_items) {
            break;
        }
        let a = typed::get_present::<SettleAccountAt, _>(
            &*s,
            &keys::settle_account_at(c.next),
            "a settle list with a gap",
        )?
        .account;
        let mut w = if out.units == 0 { shared } else { 0 };
        if turn != Some(a) {
            w += p.account();
            turn = Some(a);
        }
        // The account's first unit reads its SettleAccount and its
        // Incident, whose step on the walk's first day every unit of the
        // account holds (`SettleCursor.step`).
        let (buckets, inc) = if c.entering() {
            let sa = typed::get_present::<SettleAccount, _>(
                &*s,
                &keys::settle_account(&a),
                "a listed account with no SettleAccount",
            )?;
            (sa.buckets, incident(&*s, &a)?)
        } else {
            (0, daily::Incident::default())
        };
        let j = c.enter(buckets, &inc, at.rules).map_err(econ)?;
        let k = if j == 0 {
            ZERO32
        } else {
            typed::get_present::<BucketAt, _>(&*s, &keys::bucket_at(&a, j), "a bucket list with a gap")?.key_id
        };
        let bk = keys::bucket(&a, &k);
        let b = if k == ZERO32 {
            records::exists(&*s, &bk)?.then(|| typed::get::<Bucket, _>(&*s, &bk)).transpose()?
        } else {
            Some(typed::get_present::<Bucket, _>(&*s, &bk, "a listed key bucket whose Bucket record is missing")?)
        };
        // The walk's fields go to state before the unit: a listing during
        // it, a fold's or a credit's, reads and writes the stored cursor.
        typed::put(s, &keys::settle_cursor(), &SettleCursorRecord::from(c))?;
        let first = daily::first_day(b.as_ref().map(|b| b.cycle), n);
        let mut credits = c.credits();
        let mut made = Vec::new();
        let mut units = Vec::new();
        if k != ZERO32 {
            let b = b.as_ref().ok_or(ExecError::Invariant("a key bucket with no record"))?;
            let first = first.max(n);
            let into = if names.names(&a, &k)? {
                None
            } else {
                let to = receiver(&*s, &a, at.params.reads_through_bindings())?;
                Some(daily::fold_into(&a, names.namer(&k)?.as_ref(), &to).map_err(econ)?)
            };
            let ku = daily::key_unit(first, b.last_day, last, into).map_err(econ)?;
            w += ku.work(&p);
            if let Some((f0, upto)) = ku.settle {
                units.push(settle_bucket(s, at, &c, &a, &k, f0, upto, true, &mut credits, &mut w, &mut made, reads)?);
            }
            if let Some(fold) = ku.fold {
                let step = if fold.day == n { c.step } else { incident_step(s, &a, fold.day)? };
                match fold.into {
                    daily::FoldInto::Own => {
                        // Under vestRule 2 the fold reads both lists (D181).
                        if at.rules.linear.is_some() {
                            w += p.linear_fold();
                        }
                        units.push(fold_bucket(s, at, &a, &k, fold.day, step, None)?.0)
                    }
                    daily::FoldInto::Linked(to) => {
                        let walked = dest_walked(&*s, &c, &to)?;
                        let plan =
                            daily::linked_fold(bucket_cycle(&*s, &to, &k)?, walked, fold.day, last).map_err(econ)?;
                        w += plan.work(&p);
                        // A receiving bucket the walk takes the account's
                        // credits afresh and the walk's day credits.
                        let mut dc = daily::Credits { account: at.rules.max_payout_credits, day: credits.day };
                        let prep = dest_prep(s, at, &c, &to, &k, plan.dest, &mut dc, &mut w, &mut made, reads)?;
                        if let Some(u) = prep {
                            units.push(u);
                        }
                        let (fold_unit, moved) = fold_bucket(s, at, &a, &k, fold.day, step, Some(&to))?;
                        units.push(fold_unit);
                        if let Some(days) = plan.passed {
                            units.push(passed(s, at, &c, &to, &k, &moved, days, &mut dc, &mut w, &mut made)?);
                        }
                        credits.day = dc.day;
                    }
                }
            }
        } else {
            let to = receiver(&*s, &a, at.params.reads_through_bindings())?;
            let sa = typed::get_present::<SettleAccount, _>(
                &*s,
                &keys::settle_account(&a),
                "a listed account with no SettleAccount",
            )?;
            let ou = daily::own_unit(&a, &to, sa.buckets, first, last).map_err(econ)?;
            w += ou.work(&p);
            match ou {
                daily::OwnUnit::Fold { into } => {
                    let mut dc = daily::Credits { account: at.rules.max_payout_credits, day: credits.day };
                    units.push(fold_own_exact(s, at, &c, &a, &into, n, c.step, &mut dc, &mut w, &mut made)?);
                    credits.day = dc.day;
                }
                daily::OwnUnit::Leave => {
                    // Its own bucket goes to the off-roster list unsettled,
                    // its record starting at the walk's first day.
                    if b.is_none() {
                        typed::put(s, &bk, &Bucket { cycle: n.saturating_sub(1), ..Bucket::default() })?;
                    }
                    units.push(Unit::LeftUnsettled { account: a });
                }
                daily::OwnUnit::Settle { first, last } => {
                    // An own bucket reads no KeyDay, so no mark.
                    let unit =
                        settle_bucket(s, at, &c, &a, &k, first, last, true, &mut credits, &mut w, &mut made, None)?;
                    units.push(unit);
                }
                daily::OwnUnit::Idle => {}
            }
        }
        // A fold or a credit can list an account and move the ranges: the
        // list's length and its ranges are the stored ones.
        let stored = crate::awards::settle_cursor(&*s)?;
        (c.accounts, c.walk_end, c.prev_day_end, c.day_end) =
            (stored.accounts, stored.walk_end, stored.prev_day_end, stored.day_end);
        c.bucket_done(credits).map_err(econ)?;
        let (mut removed, mut off) = (false, false);
        if j == 0 {
            let sa = typed::get_present::<SettleAccount, _>(
                &*s,
                &keys::settle_account(&a),
                "a listed account with no SettleAccount",
            )?;
            let own = records::exists(&*s, &bk)?;
            match daily::close_account(sa.buckets, own).map_err(econ)? {
                daily::Close::Next => c.account_done(false).map_err(econ)?,
                close => {
                    crate::awards::unlist(s, &mut c, &a)?;
                    c.account_done(true).map_err(econ)?;
                    if close == daily::Close::OffRoster {
                        crate::off_roster::push(s, &a)?;
                        off = true;
                    } else {
                        removed = true;
                    }
                }
            }
            turn = None;
        }
        out.ran.push(Ran {
            account: a,
            key_id: k,
            index: j,
            work: w,
            account_done: j == 0,
            account_removed: removed,
            off_roster: off,
            units,
        });
        out.work += w;
        out.units += 1;
    }
    if c.walk_done() {
        let (n, m) = c.finish().map_err(econ)?;
        for d in n..=m {
            records::remove(s, &keys::award_day(d))?;
            if d > n {
                let k = keys::day_splits(d);
                if records::exists(&*s, &k)? {
                    records::remove(s, &k)?;
                }
            }
        }
        if m > n {
            records::remove(s, &keys::settle_range())?;
        }
        typed::put(s, &keys::settle_cursor(), &SettleCursorRecord::from(c))?;
        crate::off_roster::top_up(s, at.rules)?;
        out.done = Some(n);
        return Ok(out);
    }
    typed::put(s, &keys::settle_cursor(), &SettleCursorRecord::from(c))?;
    Ok(out)
}

#[cfg(test)]
mod award_rule;
#[cfg(test)]
mod receiver_tests {
    use super::*;
    use crate::typed::{AddressBinding, Principal};
    use chain_state::State;
    use chain_tx::hash::address_word;

    #[test]
    fn under_native_membership_the_settle_pays_the_address_account() {
        // 1.14 (N3): an address account whose wallet is bound is paid
        // itself, no bucket folding into the principal's; rule set L's
        // reading pays the principal. A principal is its own receiver both
        // ways.
        let (w, p) = ([0xa5; 20], [0x51; 32]);
        let mut s = State::new();
        typed::put(&mut s, &keys::principal(&p), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        typed::put(
            &mut s,
            &keys::address_binding(&w),
            &AddressBinding { principal_id: p, ..AddressBinding::default() },
        )
        .unwrap();
        let mut o = chain_state::Overlay::new(&s);
        let a = address_word(&w);
        assert_eq!(receiver(&o, &a, false), Ok(a));
        assert_eq!(receiver(&o, &a, true), Ok(p));
        assert_eq!(receiver(&o, &p, false), Ok(p));
        let _ = &mut o;
    }

    /// Rule version 7's balance model (P61 1.15, 6.3) needs no change here:
    /// a validator account is an address (AUTH check 6 refuses one with a
    /// principal under native membership, 0x2C13), and the settle pays its
    /// award to `Balance[ADDRESS a]`, or in CLAIM mode to its claimable,
    /// even when its wallet is bound to an identity: never to the
    /// principal.
    #[test]
    fn under_rule_version_7_an_award_lands_on_the_address() {
        use crate::typed::BoundAt;
        use chain_econ::delivery::{Delivery, CLAIM};
        const ONE: u128 = 1_000_000_000_000_000_000;
        let (w, p) = ([0xa7; 20], [0x57; 32]);
        let params = Params::new(chain_tx::rules::Rules::row7_preview([0x67; 32]));
        assert!(params.rules.waves() && !params.reads_through_bindings());
        let rules = params.settle_tables().unwrap();
        let at = At { block: Block { height: 2, time_ms: 20_770 * DAY_MS }, params: &params, rules: &rules };
        let cur = params.currency_asset;
        let mut s = State::new();
        let pr = Principal { kind: 1, status: 1, anchor: w, wallets: 1, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&p), &pr).unwrap();
        let b = AddressBinding { principal_id: p, ..AddressBinding::default() };
        typed::put(&mut s, &keys::address_binding(&w), &b).unwrap();
        typed::put(&mut s, &keys::bound_at(&p, 0), &BoundAt { address: w }).unwrap();
        let a = address_word(&w);
        let pay = |s: &State, x: u128| {
            let mut o = chain_state::Overlay::new(s);
            let mut credits = daily::Credits { account: 1_024, day: 16_384 };
            let (mut work, mut out) = (0, Vec::new());
            pay_out(&mut o, &at, &a, &ZERO32, x, 20_769, &mut credits, &mut work, &mut out).unwrap();
            assert_eq!(out.len(), 1);
            let d = o.into_diff();
            let mut after = s.copy_full();
            after.apply(&d).unwrap();
            after
        };
        let bal = |s: &State, kind, h: &B32| money::balance(s, kind, h, &cur).unwrap();
        // AUTO: the address's own balance.
        let after = pay(&s, 7 * ONE);
        assert_eq!(bal(&after, HolderKind::Address, &a), 7 * ONE);
        assert_eq!(bal(&after, HolderKind::Principal, &p), 0, "never the principal");
        // CLAIM: the address's claimable, still not the principal.
        crate::delivery::put(&mut s, &a, &cur, &Delivery { mode: CLAIM, claimable: 0 }).unwrap();
        let after = pay(&s, 5 * ONE);
        assert_eq!(crate::delivery::get(&after, &a, &cur).unwrap(), Delivery { mode: CLAIM, claimable: 5 * ONE });
        assert_eq!(bal(&after, HolderKind::Address, &a), 0);
        assert_eq!(bal(&after, HolderKind::Principal, &p), 0, "never the principal");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The settle's prices of rule set L, the tests' `Params::with_later_ops`
    /// rule set (`SettleRules::work`).
    const L: daily::work::Prices = daily::work::Prices::L;
    use crate::typed::PendingCount;
    use chain_state::State;
    use chain_tx::hash::address_word;
    use chain_tx::ops::{PayoutRecipient, RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL};
    use std::collections::BTreeSet;

    const P: B32 = [0x51; 32];
    const Q: B32 = [0x52; 32];
    const A1: [u8; 20] = [0xa1; 20];
    const A2: [u8; 20] = [0xa2; 20];

    /// 7.4 under vestRule 2's invariant (D181, `linear_invariant`): no
    /// record under vestRule 1; each bucket's list within its rules
    /// against its cycle and within its balance; ForfeitEntries within
    /// FORFEIT_POOL. Each broken rule is refused by name.
    #[test]
    fn the_linear_invariant() {
        use chain_econ::daily::LinearRule;
        use chain_econ::linear::Linear;
        let cur = chain_tx::ids::asset_fake6529();
        let v1 = Params::with_later_ops().settle_rules().unwrap();
        let mut lin = v1;
        lin.linear = Some(LinearRule { linear: Linear::V3, from_day: 90, before: chain_econ::vesting::Vesting::V1 });
        assert_eq!(linear_invariant(&State::new(), &v1, &cur), Ok(()));
        assert_eq!(linear_invariant(&State::new(), &lin, &cur), Ok(()));
        let (a, k) = ([1; 32], [2; 32]);
        let e = |day: u32, part: u128, left: u128| VestEntry { day, part, left };
        // A bucket settled through day 100 holding 95 in two entries.
        let base = || {
            let mut s = State::new();
            typed::put(&mut s, &keys::bucket(&a, &k), &Bucket { cycle: 100, ..Bucket::default() }).unwrap();
            put_vest_entries(&mut s, &a, &k, vec![e(95, 1, 90), e(100, 0, 5)]).unwrap();
            money::credit(&mut s, HolderKind::Unvested, &holder(&a, &k), &cur, 95).unwrap();
            s
        };
        let fails = |s: &State, r: &SettleRules, why: &str| match linear_invariant(s, r, &cur) {
            Err(ExecError::Invariant(m)) => assert_eq!(m, why),
            other => panic!("{why}: {other:?}"),
        };
        assert_eq!(linear_invariant(&base(), &lin, &cur), Ok(()));
        fails(&base(), &v1, "7.4's invariant: VestEntries or ForfeitEntries under vestRule 1");
        // A balance below its entries; a fold's unconverted balance above
        // them holds until the next settle.
        let mut t = base();
        money::debit(&mut t, HolderKind::Unvested, &holder(&a, &k), &cur, 1).unwrap();
        fails(&t, &lin, "7.4's invariant: a bucket's entries hold more than its balance");
        let mut t = base();
        money::credit(&mut t, HolderKind::Unvested, &holder(&a, &k), &cur, 7).unwrap();
        assert_eq!(linear_invariant(&t, &lin, &cur), Ok(()));
        // An entry past its last day by the bucket's cycle, and a list with
        // no Bucket record.
        let mut t = base();
        typed::put(&mut t, &keys::bucket(&a, &k), &Bucket { cycle: 185, ..Bucket::default() }).unwrap();
        fails(&t, &lin, "7.4's invariant: a VestEntries list out of its rules");
        let mut t = base();
        records::remove(&mut t, &keys::bucket(&a, &k)).unwrap();
        fails(&t, &lin, "7.4's invariant: VestEntries of a bucket with no Bucket record");
        // ForfeitEntries within FORFEIT_POOL, through the last walk's day.
        let mut t = base();
        typed::put(&mut t, &keys::settle_cursor(), &SettleCursorRecord { finished_day: 100, ..Default::default() })
            .unwrap();
        put_pool_entries(&mut t, vec![e(99, 2, 200)]).unwrap();
        fails(&t, &lin, "7.4's invariant: ForfeitEntries hold more than FORFEIT_POOL");
        money::credit(&mut t, HolderKind::System, &forfeit_pool(), &cur, 200).unwrap();
        assert_eq!(linear_invariant(&t, &lin, &cur), Ok(()));
        put_pool_entries(&mut t, vec![e(99, 2, 200), e(99, 2, 1)]).unwrap();
        fails(&t, &lin, "7.4's invariant: ForfeitEntries out of its rules");
        // While the switch's deletion is under way to $6529, a bucket it has
        // not reached holds its entries with its retired balance, $fake6529,
        // checked against that.
        let real = chain_tx::ids::asset_6529();
        let mut t = base();
        let sw = chain_econ::switch::Cursor { retired: cur, day: 101, phase: 2, ..Default::default() };
        typed::put(&mut t, &keys::currency_switch(), &crate::typed::CurrencySwitch::from(sw)).unwrap();
        assert_eq!(linear_invariant(&t, &lin, &real), Ok(()));
        money::debit(&mut t, HolderKind::Unvested, &holder(&a, &k), &cur, 1).unwrap();
        match linear_invariant(&t, &lin, &real) {
            Err(ExecError::Invariant(m)) => {
                assert_eq!(m, "7.4's invariant: a bucket's entries hold more than its balance")
            }
            other => panic!("{other:?}"),
        }
    }

    fn route(s: &mut State, p: &B32, rs: Vec<PayoutRecipient>) {
        let r = PayoutRoute { current: rs, next: vec![], next_from_day: 0 };
        typed::put(s, &keys::payout_route(p, &ZERO32), &r).unwrap();
    }

    fn to(kind: u8, id: B32, bps: u16) -> PayoutRecipient {
        PayoutRecipient { kind, id, bps }
    }

    /// P and Q ACTIVE, A1 and A2 proven.
    /// day_slots: a genesis at 12:00 of day N0, 30 s slots, gives day N0
    /// its 1,440 slots from T0, and every later day its full 2,880; a day
    /// that ends by T0 has none. The clock refuses a time before T0, so a
    /// count from the day's start fails here.
    #[test]
    fn a_days_slots_start_at_t0() {
        let n0: u32 = 20_769;
        let t0 = u64::from(n0) * DAY_MS + DAY_MS / 2;
        let epoch = |x: u64| x / 32;
        let slot_at = move |t: u64| {
            assert!(t >= t0, "a time before T0: {t}");
            (t - t0) / 30_000
        };
        let clock = SlotClock { epoch: &epoch, slot_at_ms: &slot_at, t0_ms: t0 };
        assert_eq!(day_slots(&clock, n0), 1_440);
        assert_eq!((day_slots(&clock, n0 + 1), day_slots(&clock, n0 + 2)), (2_880, 2_880));
        assert_eq!(day_slots(&clock, n0 - 1), 0);
        // A genesis at a day's start: its first day is whole.
        let t1 = u64::from(n0) * DAY_MS;
        let at1 = move |t: u64| (t - t1) / 30_000;
        let whole = SlotClock { epoch: &epoch, slot_at_ms: &at1, t0_ms: t1 };
        assert_eq!(day_slots(&whole, n0), 2_880);
    }

    /// `shares` at a cut whose last unit goes to one of two keys with the
    /// same remainder (7.2, the draft rules): 2
    /// over weights 1 and 1 against a total of 3 leaves each key and the
    /// absent recipient a remainder of 2. The two units left go to the two
    /// keys, ties to the lower keyId before the absent recipient, so the
    /// cut is the higher key at that remainder: both keys take 1 and the
    /// absent recipient none. With 1 over the same weights, one unit is
    /// left: the lower key takes it, and the higher, at the same
    /// remainder, takes none.
    #[test]
    fn a_keys_share_at_a_tied_remainder_follows_the_cut() {
        let (lo, hi) = ([0x10; 32], [0x20; 32]);
        let key = |key_id: B32, blocks: u32, votes: u128| KeyRead { key_id, blocks, votes, ..KeyRead::default() };
        let day = |amount: u128| {
            let cut = daily::make_split(amount, &[(lo, 1), (hi, 1)], 3).unwrap();
            daily::DayStart {
                splits: daily::Splits {
                    proposer_issue: cut,
                    voter_issue: cut,
                    proposer_return: cut,
                    voter_return: cut,
                },
                ..daily::DayStart::default()
            }
        };
        let two = day(2);
        assert_eq!((two.splits.proposer_issue.cut_remainder, two.splits.proposer_issue.cut_key), (2, hi));
        let all = |x: u128| AwardParts { proposer_issued: x, voter_issued: x, proposer_returned: x, voter_returned: x };
        assert_eq!(shares(&two, &key(lo, 1, 1)), Ok(all(1)));
        assert_eq!(shares(&two, &key(hi, 1, 1)), Ok(all(1)));
        let one = day(1);
        assert_eq!((one.splits.proposer_issue.cut_remainder, one.splits.proposer_issue.cut_key), (1, lo));
        assert_eq!(shares(&one, &key(lo, 1, 1)), Ok(all(1)));
        assert_eq!(shares(&one, &key(hi, 1, 1)), Ok(all(0)));
    }

    /// `shares` takes each part from its own split by its own weight, and
    /// none for a key an incident excludes.
    #[test]
    fn a_keys_shares_take_each_split_by_its_weight() {
        // D_p 1,000 over 10 blocks, D_v 7,000 over 100 votes, Q_p 10 over
        // 10, Q_v 70 over 100: 3 blocks and 20 votes take 300, 1,400, 3
        // and 14, each from its own split, so a swap of splits or of
        // weights fails.
        let split = |amount, total| daily::AwardSplit { amount, total, cut_remainder: total, cut_key: [0; 32] };
        let day = daily::DayStart {
            splits: daily::Splits {
                proposer_issue: split(1_000, 10),
                voter_issue: split(7_000, 100),
                proposer_return: split(10, 10),
                voter_return: split(70, 100),
            },
            ..daily::DayStart::default()
        };
        let k = KeyRead { key_id: [0x4b; 32], account: P, index: 0, blocks: 3, votes: 20, incident: 0 };
        let want = AwardParts { proposer_issued: 300, voter_issued: 1_400, proposer_returned: 3, voter_returned: 14 };
        assert_eq!(shares(&day, &k), Ok(want));
        // Any step of an incident period that covers the day: all absent.
        for incident in 1..=3 {
            assert_eq!(shares(&day, &KeyRead { incident, ..k }), Ok(AwardParts::default()), "step {incident}");
        }
    }

    /// The start's read (`Started.read`, `currency`) and each day's
    /// running values (`DayStart`'s last four fields), on a walk of two
    /// days: N0 with keys K1 (P's, 3 blocks and 40 votes) and K2 (Q's, 1
    /// block and 60 votes, Q's incident period covering N0 at step 1), and
    /// N0 + 1 with K2 alone, Q's period over by then. What it reads is the
    /// records, in KeyDayAt's order; Asset.issued and FORFEIT_POOL before
    /// N0; N0's issue less K2's excluded part; and N0 + 1's from what N0's
    /// keys took.
    #[test]
    fn the_start_reads_each_days_keys_and_runs_its_sums() {
        use crate::typed::Incident as IncidentRecord;
        let n0: u32 = 20_769;
        let cur = chain_tx::ids::asset_fake6529();
        let (k1, k2) = ([0x01; 32], [0x02; 32]);
        let mut s = world();
        typed::put(&mut s, &keys::asset(&cur), &Asset { issued: 5_000, ..Asset::default() }).unwrap();
        set_balance(&mut s, HolderKind::System, &forfeit_pool(), &cur, 91_000).unwrap();
        crate::awards::earn(&mut s, n0, n0, &P, &k1, 3, 40).unwrap();
        crate::awards::earn(&mut s, n0, n0, &Q, &k2, 1, 60).unwrap();
        crate::awards::earn(&mut s, n0 + 1, n0 + 1, &Q, &k2, 2, 0).unwrap();
        let q_period = daily::Incident { from_day: n0, to_day: n0, step: 1, ..daily::Incident::default() };
        typed::put(&mut s, &keys::incident(&Q), &IncidentRecord::from(q_period)).unwrap();
        for (day, total) in [(n0, 100u128), (n0 + 1, 50)] {
            let k = keys::award_day(day);
            let ad = typed::get::<AwardDay, _>(&s, &k).unwrap();
            typed::put(&mut s, &k, &AwardDay { vote_total: total, ..ad }).unwrap();
        }
        // The range is the list's length, as a block of N0 + 2 takes it.
        let mut c = cursor(&s).unwrap();
        c.prev_day_end = c.accounts;
        typed::put(&mut s, &keys::settle_cursor(), &c).unwrap();
        let t0 = u64::from(n0) * DAY_MS;
        let epoch = |x: u64| x / 8;
        let slot_at = move |t: u64| t.saturating_sub(t0) / 30_000;
        let clock = SlotClock { epoch: &epoch, slot_at_ms: &slot_at, t0_ms: t0 };
        let rules = Params::with_later_ops().settle_rules().unwrap();
        let st = start(&mut s, &rules, &clock, n0, n0 + 1, n0 + 2, &cur).unwrap();
        assert_eq!(st.currency, cur);
        let kr = |key_id, account, index, blocks, votes, incident| KeyRead {
            key_id,
            account,
            index,
            blocks,
            votes,
            incident,
        };
        let want = vec![
            DayRead {
                day: n0,
                slots: 2_880,
                vote_total: 100,
                keys: vec![kr(k1, P, 0, 3, 40, 0), kr(k2, Q, 1, 1, 60, 1)],
            },
            DayRead { day: n0 + 1, slots: 2_880, vote_total: 50, keys: vec![kr(k2, Q, 0, 2, 0, 0)] },
        ];
        assert_eq!(st.read, want);
        // The running values: N0 from the state, N0 + 1 from N0's shares.
        let (d0, d1) = (&st.days[0], &st.days[1]);
        assert_eq!((d0.issued_before, d0.pool_before), (5_000, 91_000));
        let s1 = shares(d0, &st.read[0].keys[0]).unwrap();
        assert_eq!(shares(d0, &st.read[0].keys[1]).unwrap(), AwardParts::default(), "K2 excluded on N0");
        assert_eq!(
            (d0.paid_issue, d0.paid_return),
            (s1.proposer_issued + s1.voter_issued, s1.proposer_returned + s1.voter_returned)
        );
        assert!(d0.paid_issue > 0, "K1 earns on N0: {d0:?}");
        assert_eq!((d1.issued_before, d1.pool_before), (5_000 + d0.paid_issue, 91_000 - d0.paid_return));
        let s2 = shares(d1, &st.read[1].keys[0]).unwrap();
        assert_eq!(d1.paid_issue, s2.proposer_issued + s2.voter_issued);
        assert!(s2.proposer_issued > 0, "K2 earns on N0 + 1: {s2:?}");
    }

    /// A Settled unit's account, key, parts and days.
    type SettledDays = (B32, B32, AwardParts, Vec<DayParts>);

    /// How a test walk writes Q's period: its (from, to, step), and how
    /// many units run before it (0: right after the start).
    struct Write {
        period: (u32, u32, u8),
        after_units: u32,
    }

    /// What a test walk did: its start, every Settled unit's (account,
    /// key, parts, days), and Asset.issued and FORFEIT_POOL before the
    /// units and after the walk.
    struct WalkRun {
        st: Started,
        units: Vec<SettledDays>,
        issued: (u128, u128),
        pool: (u128, u128),
        /// What each Settled unit forfeited, in the walk's order.
        forfeits: Vec<(B32, B32, u128)>,
        /// Every unit as the walk ran it, for the archive's checks.
        ran: Vec<Ran>,
    }

    /// A walk of days `w` to `w + len - 1` with keys K1 (P's) and K2 (Q's)
    /// earning on its first two days, FORFEIT_POOL holding `pool.0` and
    /// Q's key and own buckets `pool.1` and `pool.2` unvested, Q's
    /// Incident `period` and, when `own` is Some, Q's own Bucket at that
    /// cycle. Its start runs, then `write.after_units` units, then the
    /// write, then the rest of the walk.
    ///
    /// It runs under rule set L at rule version 1 (`Params::with_later_ops`),
    /// so under vestRule 1. With `linear` Some(A), it runs under vestRule 2
    /// from day A (D181: rule version 3's linear rule at vestDivisor 90,
    /// `Linear::V3`), FORFEIT_POOL's `pool.0` held as one ForfeitEntries
    /// entry from day w - 5, which the walk's days release Q from.
    #[allow(clippy::too_many_arguments)]
    fn unpaid_walk(
        w: u32,
        len: u32,
        pool: (u128, u128, u128),
        period: daily::Incident,
        own: Option<u32>,
        write: Write,
        linear: Option<u32>,
    ) -> WalkRun {
        use crate::typed::Incident as IncidentRecord;
        let cur = chain_tx::ids::asset_fake6529();
        let (k1, k2) = ([0x01; 32], [0x02; 32]);
        let mut s = world();
        let asset = Asset { kind: 1, decimals: 18, cap: chain_econ::SUPPLY_CAP, ..Asset::default() };
        typed::put(&mut s, &keys::asset(&cur), &asset).unwrap();
        let c = daily::SettleCursor { finished_day: w - 1, ..Default::default() };
        typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
        // P is listed first, so the walk's first unit is P's and Q's come
        // after the write, as in firstDayJoinLog.
        crate::awards::list_account(&mut s, &P).unwrap();
        if let Some(cycle) = own {
            crate::awards::list_account(&mut s, &Q).unwrap();
            typed::put(&mut s, &keys::bucket(&Q, &ZERO32), &Bucket { cycle, ..Bucket::default() }).unwrap();
        }
        for day in [w, w + 1] {
            crate::awards::earn(&mut s, day, day, &P, &k1, 2, 30).unwrap();
            crate::awards::earn(&mut s, day, day, &Q, &k2, 1, 70).unwrap();
        }
        for day in w..w + len {
            let k = keys::award_day(day);
            let ad = typed::get::<AwardDay, _>(&s, &k).unwrap();
            typed::put(&mut s, &k, &AwardDay { vote_total: 100, ..ad }).unwrap();
        }
        typed::put(&mut s, &keys::incident(&Q), &IncidentRecord::from(period)).unwrap();
        set_balance(&mut s, HolderKind::System, &forfeit_pool(), &cur, pool.0).unwrap();
        // Q's unvested balances before the walk: its key bucket's and its
        // own bucket's.
        set_balance(&mut s, HolderKind::Unvested, &crate::awards::holder(&Q, &k2), &cur, pool.1).unwrap();
        set_balance(&mut s, HolderKind::Unvested, &Q, &cur, pool.2).unwrap();
        // The walk's range is the whole list: a block of the day after the
        // walk's last takes dayEnd (7.5), as the day boundary leaves it.
        let mut c = cursor(&s).unwrap();
        (c.prev_day_end, c.day_end) = (c.accounts, c.accounts);
        typed::put(&mut s, &keys::settle_cursor(), &c).unwrap();
        let t0 = u64::from(w - 20) * DAY_MS;
        let epoch = |x: u64| x / 8;
        let slot_at = move |t: u64| t.saturating_sub(t0) / 30_000;
        let clock = SlotClock { epoch: &epoch, slot_at_ms: &slot_at, t0_ms: t0 };
        let params = Params::with_later_ops();
        let mut rules = params.settle_rules().unwrap();
        if let Some(a) = linear {
            use chain_econ::linear::Linear;
            rules.linear =
                Some(daily::LinearRule { linear: Linear::V3, from_day: a, before: chain_econ::vesting::Vesting::V1 });
            put_pool_entries(&mut s, vec![Linear::V3.entry_of(w - 5, pool.0)]).unwrap();
        }
        let issued = |s: &State| typed::get::<Asset, _>(s, &keys::asset(&cur)).unwrap().issued;
        let pooled = |s: &State| money::balance(s, HolderKind::System, &forfeit_pool(), &cur).unwrap();
        let st = start(&mut s, &rules, &clock, w, w + len - 1, w + len, &cur).unwrap();
        let before = (issued(&s), pooled(&s));
        let at =
            At { block: Block { height: 9, time_ms: u64::from(w + len) * DAY_MS }, params: &params, rules: &rules };
        let names = std::collections::BTreeMap::from([(k1, P), (k2, Q)]);
        let (mut units, mut forfeits, mut all) = (Vec::new(), Vec::new(), Vec::new());
        let mut ran = 0;
        loop {
            if ran == write.after_units {
                let (f, t, step) = write.period;
                crate::awards::write_incident(&mut s, &Q, f, t, step).unwrap();
            }
            // One unit a call until the write, then the rest.
            let budget = if ran < write.after_units { 1 } else { u64::MAX / 4 };
            let out = chunks(&mut s, &at, &names, budget).unwrap();
            ran += out.units;
            all.extend(out.ran.iter().cloned());
            for r in &out.ran {
                for u in &r.units {
                    if let Unit::Settled { account, key_id, parts, days, forfeited, .. } = u {
                        units.push((*account, *key_id, *parts, days.clone()));
                        forfeits.push((*account, *key_id, *forfeited));
                    }
                }
            }
            if out.done.is_some() {
                break;
            }
        }
        WalkRun { st, units, issued: (before.0, issued(&s)), pool: (before.1, pooled(&s)), forfeits, ran: all }
    }

    /// The walk through the awards archive's production reads, as the
    /// node's checker takes it: START's days (`archive::of_block`'s), the
    /// unpaid pairs its units give a SLOTS record, `check_walk` on the
    /// units' parts, and `unpaid_shares`. The pairs a reader marks unpaid,
    /// those whose START `incident` is 0, are `unpaid`; with no unpaid set
    /// the walk fails. Returns the unpaid issue and return.
    fn through_the_archive(run: &WalkRun, unpaid: &[(u32, B32)]) -> (u128, u128) {
        let days = crate::archive::start_days(&run.st).unwrap();
        let walk: Vec<(u32, &crate::archive::DayRecord)> = days.iter().map(|(d, r)| (*d, r)).collect();
        let set: std::collections::BTreeSet<(u32, B32)> = crate::archive::unpaid_pairs(&run.ran).into_iter().collect();
        let incident = |d: u32, k: &B32| {
            let r = days.iter().find(|x| x.0 == d).unwrap();
            r.1.keys.iter().find(|x| x.key_id == *k).unwrap().incident
        };
        let marked: Vec<(u32, B32)> = set.iter().filter(|(d, k)| incident(*d, k) == 0).copied().collect();
        assert_eq!(marked, unpaid, "the pairs a reader marks unpaid");
        let units = crate::archive::paid_units(&run.ran);
        crate::archive::check_walk(&walk, &set, &units).unwrap();
        let none = std::collections::BTreeSet::new();
        assert_eq!(crate::archive::check_walk(&walk, &none, &units).unwrap_err().check, "check_walk");
        crate::archive::unpaid_shares(&walk, &set).unwrap()
    }

    /// Each key's units against the start: per day, the unit paid its
    /// `shares`, or nothing at a step above 0; and the day's parts add up
    /// to the unit's. Returns each key's unpaid shares: the days it was
    /// paid nothing although the start's cut counted it.
    fn per_day_is_shares_or_unpaid(st: &Started, units: &[SettledDays]) -> Vec<(u32, B32)> {
        let mut unpaid = Vec::new();
        for (account, key, parts, days) in units {
            let mut sum = AwardParts::default();
            for d in days {
                let i = st.read.iter().position(|r| r.day == d.day).unwrap();
                let kr = st.read[i].keys.iter().find(|k| k.key_id == *key && k.account == *account).unwrap();
                let want = shares(&st.days[i], kr).unwrap();
                if d.step == 0 {
                    assert_eq!(d.parts, want, "day {}: a step of 0 pays the share", d.day);
                } else {
                    assert_eq!(d.parts, AwardParts::default(), "day {}: a step above 0 pays nothing", d.day);
                    if kr.incident == 0 {
                        assert_ne!(want, AwardParts::default(), "day {}: the cut counted it", d.day);
                        unpaid.push((d.day, *key));
                    }
                }
                sum.proposer_issued += d.parts.proposer_issued;
                sum.voter_issued += d.parts.voter_issued;
                sum.proposer_returned += d.parts.proposer_returned;
                sum.voter_returned += d.parts.voter_returned;
            }
            assert_eq!(sum, *parts, "{key:?}: its days add up to its parts");
        }
        unpaid
    }

    #[test]
    fn a_period_joined_after_the_walks_first_unit_leaves_a_later_days_share_unpaid() {
        // Under vestRule 1 (rule set L at rule version 1).
        mid_walk_unpaid(None);
    }

    #[test]
    fn under_vestrule_2_a_period_joined_mid_walk_leaves_a_share_unpaid_too() {
        // Under vestRule 2 from 10 days before the walk (D181, rc.18's rule
        // version 3): Q comes from FORFEIT_POOL's linear entries, and the
        // unpaid share's part of it stays held there.
        mid_walk_unpaid(Some(20_779));
    }

    /// 7.2 (the draft rules), in the
    /// shape of the vector midWalkIncidentLog, which tests/spec_awards.rs
    /// replays block by block: a walk of w to w + 2, K1 and K2 earning on w
    /// and w + 1 and no key on w + 2. Q's period covers w at step 1, so the
    /// start counts K2 absent on w and present on w + 1. After the walk's
    /// first unit, a write from w + 3 at step 1 joins Q's period, which then
    /// covers w + 1 and w + 2. K2's unit reads w + 1 at step 1 and pays
    /// nothing for it: the start's split stands, K2's part of D is never
    /// issued, and its part of Q stays in FORFEIT_POOL. Step 1 forfeits
    /// nothing, so the pool and issued show exactly what the units paid.
    /// `linear` as `unpaid_walk` takes it.
    fn mid_walk_unpaid(linear: Option<u32>) {
        let w = 20_789;
        let pool = 9_100 * 10u128.pow(18);
        let period = daily::Incident { from_day: w - 2, to_day: w, step: 1, ..daily::Incident::default() };
        let write = Write { period: (w + 3, w + 30, 1), after_units: 1 };
        let run = unpaid_walk(w, 3, (pool, 0, 0), period, None, write, linear);
        let (st, units) = (&run.st, &run.units);
        let k2 = [0x02; 32];
        let k2_read = |d: usize| st.read[d].keys.iter().find(|k| k.key_id == k2).map(|k| k.incident);
        assert_eq!((k2_read(0), k2_read(1), k2_read(2)), (Some(1), Some(0), None), "the start excluded K2 on w");
        let unpaid = per_day_is_shares_or_unpaid(st, units);
        assert_eq!(unpaid, vec![(w + 1, k2)]);
        let (lost_issue, lost_return) = through_the_archive(&run, &unpaid);
        let (_, _, parts, days) = units.iter().find(|u| u.1 == k2).unwrap();
        assert_eq!(days.iter().map(|d| (d.day, d.step)).collect::<Vec<_>>(), [(w, 1), (w + 1, 1)]);
        assert_eq!(*parts, AwardParts::default(), "K2 is paid nothing");
        let lost = shares(&st.days[1], st.read[1].keys.iter().find(|k| k.key_id == k2).unwrap()).unwrap();
        assert!(lost.voter_issued > 0 && lost.voter_returned > 0, "K2's unpaid share of w + 1: {lost:?}");
        let lost_parts = (lost.proposer_issued + lost.voter_issued, lost.proposer_returned + lost.voter_returned);
        assert_eq!((lost_issue, lost_return), lost_parts, "the archive's unpaid shares");
        // What the walk issued and returned: the days' paid sums less the
        // unpaid share, which stays unissued and in the pool.
        let paid_issue: u128 = st.days.iter().map(|d| d.paid_issue).sum();
        let paid_return: u128 = st.days.iter().map(|d| d.paid_return).sum();
        assert_eq!(run.issued.1 - run.issued.0, paid_issue - lost.proposer_issued - lost.voter_issued);
        assert_eq!(run.pool.0 - run.pool.1, paid_return - lost.proposer_returned - lost.voter_returned);
    }

    #[test]
    fn a_period_joined_after_the_start_can_leave_the_first_days_share_unpaid() {
        // The first day's path, which 7.2 and 7.5 allow (the draft rules lines
        // 46501-46507, 46513-46524 and 47398-47405): an
        // account's first unit, not the start, reads the step the walk
        // holds for its first day. Q's own bucket settled through w - 3, so
        // 7.2's u is w - 2, and its period ending on w - 2 at step 1 joins a
        // step 2 write from w + 2. The start read w and w + 1 as uncovered;
        // the write lands before Q's first unit, so even the first day is
        // covered at the unit, and K2's share of it goes unpaid. "So its
        // units agree" means the account's units agree with each other.
        let w = 20_789;
        let period = daily::Incident { from_day: w - 5, to_day: w - 2, step: 1, ..daily::Incident::default() };
        // As the vector firstDayJoinLog has it: the write lands after the
        // walk's first unit, P's, before Q's first; FORFEIT_POOL holds
        // 1,000, and Q's key bucket 91 and its own bucket 50, which step 2
        // forfeits. The shares themselves follow this test's 30-second
        // clock, not the vector's; tests/spec_awards.rs replays the vector
        // itself.
        let fake = |x: u128| x * 10u128.pow(18);
        let write = Write { period: (w + 2, w + 30, 2), after_units: 1 };
        // Under vestRule 1 (rule set L at rule version 1); the mid-walk
        // case runs under vestRule 2 as well.
        let run = unpaid_walk(w, 2, (fake(1_000), fake(91), fake(50)), period, Some(w - 3), write, None);
        let (st, units) = (&run.st, &run.units);
        let k2 = [0x02; 32];
        assert!(st.read.iter().all(|r| r.keys.iter().all(|k| k.incident == 0)), "the start excluded nobody");
        let unpaid = per_day_is_shares_or_unpaid(st, units);
        assert_eq!(unpaid, vec![(w, k2), (w + 1, k2)]);
        let archived = through_the_archive(&run, &unpaid);
        let lost: Vec<AwardParts> = (0..2)
            .map(|d| shares(&st.days[d], st.read[d].keys.iter().find(|k| k.key_id == k2).unwrap()).unwrap())
            .collect();
        let lost_issue: u128 = lost.iter().map(|x| x.proposer_issued + x.voter_issued).sum();
        let lost_return: u128 = lost.iter().map(|x| x.proposer_returned + x.voter_returned).sum();
        assert_eq!(archived, (lost_issue, lost_return), "the archive's unpaid shares");
        let paid_issue: u128 = st.days.iter().map(|d| d.paid_issue).sum();
        let paid_return: u128 = st.days.iter().map(|d| d.paid_return).sum();
        assert_eq!(run.issued.1 - run.issued.0, paid_issue - lost_issue);
        // Q's buckets forfeit their 91 and 50; P's forfeit nothing. The own
        // bucket's 50 is forfeited whole on its pending day w - 2, before
        // any of it vests: 7.5 (lines 47401-47404, vector
        // ownHeldStepLog) reads an own bucket's pending days w - 2 and
        // w - 1 by its Incident, and the join raised w - 2 to step 2, as
        // firstDayJoinLog has it (line 48299). Only the walk's first day, w,
        // takes the step held, and w - 2 comes first. The reading before
        // draft F, every day by the Incident, gave the same forfeit here;
        // ownHeldStepLog's period starts on w, where the two differ.
        let forfeited = |a: &B32, k: &B32| run.forfeits.iter().find(|f| (&f.0, &f.1) == (a, k)).unwrap().2;
        assert_eq!((forfeited(&Q, &k2), forfeited(&Q, &ZERO32)), (fake(91), fake(50)));
        assert_eq!(forfeited(&P, &[0x01; 32]), 0);
        // FORFEIT_POOL: the start's pool, less the return the units paid
        // (the days' paid_return less K2's unpaid return), plus the
        // forfeits.
        assert_eq!(run.pool.1, run.pool.0 - (paid_return - lost_return) + fake(91) + fake(50));
    }

    fn world() -> State {
        let mut s = State::new();
        for p in [P, Q] {
            let pr = Principal { kind: 1, status: Principal::ACTIVE, ..Principal::default() };
            typed::put(&mut s, &keys::principal(&p), &pr).unwrap();
        }
        for a in [A1, A2] {
            records::write(&mut s, &keys::receivable(&a), vec![]).unwrap();
        }
        s
    }

    fn pay(s: &mut State, amount: u128) -> (daily::Credits, u64) {
        let params = Params::with_later_ops();
        let rules = params.settle_rules().unwrap();
        let at = At { block: Block { height: 2, time_ms: 20_770 * DAY_MS }, params: &params, rules: &rules };
        let pr = typed::get::<Principal, _>(&*s, &keys::principal(&P)).unwrap();
        let mut credits = daily::Credits { account: 1_024, day: 16_384 };
        let mut work = 0;
        let mut o = chain_state::Overlay::new(&*s);
        payout_by_route(&mut o, &at, &P, &pr, &ZERO32, amount, 20_770, &mut credits, &mut work, true, &mut vec![])
            .unwrap();
        let d = o.into_diff();
        s.apply(&d).unwrap();
        (credits, work)
    }

    fn bal(s: &State, kind: HolderKind, h: &B32) -> u128 {
        money::balance(s, kind, h, &chain_tx::ids::asset_fake6529()).unwrap()
    }

    /// A cursor out of step with the settle's records is a broken state,
    /// as a missing record is: the block stops, nothing is refused.
    #[test]
    fn an_incident_step_above_3_stops_the_block() {
        // D113's ladder has steps 1 to 3: an Incident at step 4 is broken
        // state, refused on any day, covered or not, and the settle's
        // start that reads it stops (chain-econ's `incident_step`).
        let mut s = State::new();
        let a = [0x1a; 32];
        let k = keys::incident(&a);
        let rec = |step| Incident { from_day: 10, to_day: 12, step, ..Incident::default() };
        typed::put(&mut s, &k, &rec(3)).unwrap();
        assert_eq!((incident_step(&s, &a, 11), incident_step(&s, &a, 13)), (Ok(3), Ok(0)));
        typed::put(&mut s, &k, &rec(4)).unwrap();
        for day in [11, 13] {
            assert_eq!(incident_step(&s, &a, day), Err(ExecError::Invariant("a settle record or cursor out of step")));
        }
        // The start reads it for the day's key.
        let key = [0x4b; 32];
        typed::put(&mut s, &keys::award_day(11), &AwardDay { vote_total: 1, keys: 1 }).unwrap();
        typed::put(&mut s, &keys::key_day_at(11, 0), &KeyDayAt { key_id: key }).unwrap();
        typed::put(&mut s, &keys::key_day(11, &key), &KeyDay { account: a, blocks: 1, votes: 0, index: 0 }).unwrap();
        let rules = Params::with_later_ops().settle_rules().unwrap();
        let (e, at) = (|x: u64| x / 8, |t: u64| t / 30_000);
        let clock = SlotClock { epoch: &e, slot_at_ms: &at, t0_ms: 0 };
        assert!(matches!(
            start(&mut s, &rules, &clock, 11, 11, 12, &chain_tx::ids::asset_fake6529()),
            Err(ExecError::Invariant(_))
        ));
    }

    #[test]
    fn a_cursor_out_of_step_stops_the_block() {
        let params = Params::with_later_ops();
        let rules = params.settle_rules().unwrap();
        let at = At { block: Block { height: 2, time_ms: 20_770 * DAY_MS }, params: &params, rules: &rules };
        let under_way = |s: &mut State, accounts: u32| {
            let c = daily::SettleCursor {
                finished_day: 20_768,
                day: 20_769,
                accounts,
                walk_end: accounts,
                prev_day_end: accounts,
                day_end: accounts,
                ..Default::default()
            };
            typed::put(s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
        };
        // The walk's account claims no buckets, not even its own: `enter`
        // refuses. (Its index is 1, as an all-zero record is none.)
        let mut s = world();
        under_way(&mut s, 1);
        typed::put(&mut s, &keys::settle_account_at(0), &SettleAccountAt { account: P }).unwrap();
        typed::put(&mut s, &keys::settle_account(&P), &SettleAccount { index: 1, buckets: 0 }).unwrap();
        let out = Err(ExecError::Invariant("a settle record or cursor out of step"));
        assert_eq!(chunks(&mut s, &at, &EveryHolder, 500_000), out);
        // A settle started while one is under way: `begin` refuses.
        let epoch = |x: u64| x;
        let slot_at = |t: u64| t / DAY_MS;
        let clock = SlotClock { epoch: &epoch, slot_at_ms: &slot_at, t0_ms: 0 };
        let out = Err(ExecError::Invariant("a settle started while one is under way"));
        assert_eq!(start(&mut s, &rules, &clock, 20_770, 20_770, 20_771, &chain_tx::ids::asset_fake6529()), out);
        // Under way with an empty range: the walk has taken it, and
        // finishes in the block.
        let mut s = world();
        under_way(&mut s, 0);
        assert_eq!(chunks(&mut s, &at, &EveryHolder, 500_000).unwrap().done, Some(20_769));
        // A day other than the next one (5.1: none skipped, none settled
        // twice): `begin` refuses. `enter` refuses a walk with no account
        // to visit, which `chunks` never asks of it: it enters only while
        // walking.
        let mut s = world();
        let finished = daily::SettleCursor { finished_day: 20_769, ..Default::default() };
        typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(finished)).unwrap();
        for day in [20_769, 20_771] {
            let out = Err(ExecError::Invariant("a settle record or cursor out of step"));
            assert_eq!(
                start(
                    &mut chain_state::Overlay::new(&s),
                    &rules,
                    &clock,
                    day,
                    day,
                    day + 1,
                    &chain_tx::ids::asset_fake6529()
                ),
                out,
                "{day}"
            );
        }
        assert!(start(&mut s, &rules, &clock, 20_770, 20_770, 20_771, &chain_tx::ids::asset_fake6529()).is_ok());
    }

    /// A listed account: its own bucket's `lastDay`, `None` for no Bucket
    /// record, and its key buckets, `(keyId, lastDay)`.
    type Listed = (B32, Option<u32>, Vec<(B32, u32)>);

    /// Day 20,769's settle under way over `accounts`, each listed with its
    /// buckets.
    fn under_way(accounts: &[Listed]) -> State {
        let mut s = world();
        // The currency's Asset record, as genesis writes it: the settle
        // adds what it issues to it.
        let asset = Asset {
            kind: 1,
            decimals: 18,
            cap: chain_econ::SUPPLY_CAP,
            symbol: "$fake6529".into(),
            ..Asset::default()
        };
        typed::put(&mut s, &keys::asset(&chain_tx::ids::asset_fake6529()), &asset).unwrap();
        // The walk of day 20,769 under way over the whole list, the ends
        // nested as the start leaves them (7.5,
        // the draft rules): prevDayEnd is walkEnd, and dayEnd
        // the list, since no account joined after the start.
        let n = accounts.len() as u32;
        let c = daily::SettleCursor {
            finished_day: 20_768,
            day: 20_769,
            accounts: n,
            walk_end: n,
            prev_day_end: n,
            day_end: n,
            ..Default::default()
        };
        typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
        for (i, (a, own, ks)) in accounts.iter().enumerate() {
            typed::put(&mut s, &keys::settle_account_at(i as u32), &SettleAccountAt { account: *a }).unwrap();
            let sa = SettleAccount { index: i as u32, buckets: 1 + ks.len() as u32 };
            typed::put(&mut s, &keys::settle_account(a), &sa).unwrap();
            if let Some(d) = own {
                typed::put(&mut s, &keys::bucket(a, &ZERO32), &Bucket { index: 0, last_day: *d, ..Bucket::default() })
                    .unwrap();
            }
            for (j, (k, d)) in ks.iter().enumerate() {
                let j = j as u32 + 1;
                typed::put(&mut s, &keys::bucket_at(a, j), &BucketAt { key_id: *k }).unwrap();
                typed::put(&mut s, &keys::bucket(a, k), &Bucket { index: j, last_day: *d, ..Bucket::default() })
                    .unwrap();
            }
        }
        s
    }

    fn run_day(s: &mut State, names: &dyn Names) -> Chunks {
        run_budget(s, names, 500_000)
    }

    /// A block's chunks at `budget`.
    fn run_budget(s: &mut State, names: &dyn Names, budget: u64) -> Chunks {
        let params = Params::with_later_ops();
        let rules = params.settle_rules().unwrap();
        let at = At { block: Block { height: 2, time_ms: 20_770 * DAY_MS }, params: &params, rules: &rules };
        let mut o = chain_state::Overlay::new(&*s);
        let out = chunks(&mut o, &at, names, budget).unwrap();
        let d = o.into_diff();
        s.apply(&d).unwrap();
        out
    }

    #[test]
    fn a_named_key_bucket_with_nothing_to_do_keeps_its_record_and_its_place() {
        // draft E 7.5: a key bucket lives while its account's
        // authorization names its key, whether or not the key earns. One
        // with nothing at all settles and keeps its record and its place;
        // the same bucket once the key is not named folds and leaves.
        let k = [0x4b; 32];
        let mut s = under_way(&[(P, None, vec![(k, 20_768)])]);
        let out = run_day(&mut s, &std::collections::BTreeMap::from([(k, P)]));
        assert_eq!((out.units, out.done), (2, Some(20_769)));
        let b = typed::get::<Bucket, _>(&s, &keys::bucket(&P, &k)).unwrap();
        assert_eq!((b.index, b.last_day, b.cycle), (1, 20_768, 20_769), "kept, with the day's record");
        assert_eq!(typed::get::<SettleAccount, _>(&s, &keys::settle_account(&P)).unwrap().buckets, 2);
        assert_eq!(out.work, L.chunk() + L.account() + 2 * L.settled());
        // Not named: the fold, and P, left with its own bucket alone,
        // leaves the list for the off-roster one, its own bucket unsettled
        // with a record from the walk's first day (draft G 7.5).
        let mut s = under_way(&[(P, None, vec![(k, 20_768)])]);
        let out = run_day(&mut s, &std::collections::BTreeMap::new());
        assert!(!records::exists(&s, &keys::bucket(&P, &k)).unwrap());
        assert!(!records::exists(&s, &keys::settle_account(&P)).unwrap());
        assert_eq!(typed::get::<Bucket, _>(&s, &keys::bucket(&P, &ZERO32)).unwrap().cycle, 20_768);
        assert!(out.ran[1].off_roster && matches!(out.ran[1].units[..], [Unit::LeftUnsettled { .. }]));
        assert_eq!(out.work, L.chunk() + L.account() + L.fold() + L.leave());
    }

    /// 7.4 under vestRule 2 (D181): the fold of a key bucket its account no
    /// longer names takes its VestEntries into the own bucket's, merged by
    /// day, and the unit reads both lists (`linear_fold`); a step 2 fold
    /// takes them with the balance into FORFEIT_POOL and merges none.
    #[test]
    fn a_fold_under_vestrule_2_takes_its_entries_and_reads_both_lists() {
        use chain_econ::daily::LinearRule;
        use chain_econ::linear::Linear;
        let (k, cur) = ([0x4b; 32], chain_tx::ids::asset_fake6529());
        let params = Params::with_later_ops();
        let mut rules = params.settle_rules().unwrap();
        rules.linear =
            Some(LinearRule { linear: Linear::V3, from_day: 20_700, before: chain_econ::vesting::Vesting::V1 });
        let e = |day: u32, amount: u128| Linear::V3.entry_of(day, amount);
        let setup = |step: u8| {
            let mut s = under_way(&[(P, None, vec![(k, 20_768)])]);
            money::credit(&mut s, HolderKind::Unvested, &holder(&P, &k), &cur, 990).unwrap();
            put_vest_entries(&mut s, &P, &k, vec![e(20_760, 900), e(20_768, 90)]).unwrap();
            if step != 0 {
                // The account's Incident as it stood when the walk started:
                // its first unit holds the step for the walk's first day.
                let inc = Incident { from_day: 20_769, to_day: 20_769, step, ..Incident::default() };
                typed::put(&mut s, &keys::incident(&P), &inc).unwrap();
            }
            s
        };
        let run = |s: &mut State| {
            let at = At { block: Block { height: 2, time_ms: 20_770 * DAY_MS }, params: &params, rules: &rules };
            let mut o = chain_state::Overlay::new(&*s);
            let out = chunks(&mut o, &at, &std::collections::BTreeMap::new(), 500_000).unwrap();
            let d = o.into_diff();
            s.apply(&d).unwrap();
            out
        };
        let mut s = setup(0);
        let out = run(&mut s);
        assert_eq!(out.work, L.chunk() + L.account() + L.fold() + L.linear_fold() + L.leave());
        assert_eq!(L.linear_fold(), 2_000);
        assert!(!records::exists(&s, &keys::vest_entries(&P, &k)).unwrap());
        assert_eq!(vest_entries(&s, &P, &ZERO32).unwrap(), vec![e(20_760, 900), e(20_768, 90)]);
        assert_eq!(money::balance(&s, HolderKind::Unvested, &P, &cur).unwrap(), 990);
        assert_eq!(linear_invariant(&s, &rules, &cur), Ok(()));
        // A step 2 incident on the fold's day: the balance and every entry
        // to FORFEIT_POOL, none merged.
        let mut s = setup(2);
        run(&mut s);
        assert!(!records::exists(&s, &keys::vest_entries(&P, &k)).unwrap());
        assert!(!records::exists(&s, &keys::vest_entries(&P, &ZERO32)).unwrap());
        assert_eq!(money::balance(&s, HolderKind::System, &forfeit_pool(), &cur).unwrap(), 990);
    }

    #[test]
    fn a_payout_of_0_reads_neither_the_receiver_nor_its_mode() {
        // settle.py's pay_out returns at 0 before the receiver, and 7.5
        // reads the AwardDelivery record for "A payout above 0". A key
        // bucket with nothing to pay runs on a witness of every record but
        // P's Principal and AwardDelivery, which the spec's unit never
        // reads; the unit alone runs, on a budget of 1.
        let k = [0x4b; 32];
        let s = under_way(&[(P, None, vec![(k, 20_768)])]);
        let mut keep: BTreeSet<Vec<u8>> = s.entries().unwrap().into_iter().map(|(key, _)| key).collect();
        keep.remove(&keys::principal(&P));
        keep.remove(&keys::award_delivery(&P));
        let w = s.witness(&keep);
        let params = Params::with_later_ops();
        let rules = params.settle_rules().unwrap();
        let at = At { block: Block { height: 2, time_ms: 20_770 * DAY_MS }, params: &params, rules: &rules };
        let mut o = chain_state::Overlay::new(&w);
        let names = std::collections::BTreeMap::from([(k, P)]);
        let out = chunks(&mut o, &at, &names, 1).unwrap();
        assert_eq!(out.units, 1);
        assert_eq!(out.work, L.chunk() + L.account() + L.settled());
    }

    #[test]
    fn a_part_that_reaches_p_pays_its_fee_on_ps_own_credit() {
        // 1.11, 7.5: P's route names Q, merged into P, and A1. Q's part
        // counts a credit and pays the fee, and its rest joins P's own
        // credit, which carries that fee; A1's is its own credit.
        let mut s = world();
        let pr = typed::get::<Principal, _>(&s, &keys::principal(&Q)).unwrap();
        typed::put(&mut s, &keys::principal(&Q), &Principal { status: Principal::MERGED, merged_into: P, ..pr })
            .unwrap();
        route(&mut s, &P, vec![to(RECIPIENT_PRINCIPAL, Q, 5_000), to(RECIPIENT_ADDRESS, address_word(&A1), 5_000)]);
        let params = Params::with_later_ops();
        let rules = params.settle_rules().unwrap();
        let fee = rules.payout_credit_fee;
        let at = At { block: Block { height: 2, time_ms: 20_770 * DAY_MS }, params: &params, rules: &rules };
        let pr = typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap();
        let mut credits = daily::Credits { account: 1_024, day: 16_384 };
        let (mut o, mut out) = (chain_state::Overlay::new(&s), Vec::new());
        payout_by_route(&mut o, &at, &P, &pr, &ZERO32, 4 * fee, 20_770, &mut credits, &mut 0, true, &mut out).unwrap();
        let want = vec![
            Credit { to: CreditTo::Address(A1), amount: fee, fee },
            Credit { to: CreditTo::Account(P), amount: fee, fee },
        ];
        assert_eq!(out, want);
    }

    #[test]
    fn a_settled_units_award_carries_each_part_of_its_split() {
        // 7.2, 7.5: a key's award is its shares of the proposers' and the
        // voters' halves of D and Q. K proposed 3 blocks and voted 20:
        // 1,000 over 10 blocks gives it 300, and 7,000 over 100 votes
        // 1,400; Q's halves are 10 over 10 and 70 over 100: 3 and 14.
        // Each part is checked on its own, so swapped parts fail.
        let (mut s, k) = split_world(17);
        let out = run_day(&mut s, &std::collections::BTreeMap::from([(k, P)]));
        let Unit::Settled { award, parts, .. } = &out.ran[0].units[0] else { panic!("{:?}", out.ran[0]) };
        let want = AwardParts { proposer_issued: 300, voter_issued: 1_400, proposer_returned: 3, voter_returned: 14 };
        assert_eq!((*award, *parts), (1_717, want));
    }

    /// `a_settled_units_award_carries_each_part_of_its_split`'s walk: P's
    /// key K proposed 3 of the day's 10 blocks and voted 20 of its 100,
    /// D's halves 1,000 and 7,000 and Q's 10 and 70, FORFEIT_POOL holding
    /// `pool`. Returns the state and K.
    fn split_world(pool: u128) -> (State, B32) {
        use crate::typed::{KeyDay, KeyDayAt};
        let k = [0x4b; 32];
        let mut s = under_way(&[(P, None, vec![(k, 20_769)])]);
        let split = |amount, total| daily::AwardSplit { amount, total, cut_remainder: 0, cut_key: [0; 32] };
        let c = daily::SettleCursor {
            finished_day: 20_768,
            day: 20_769,
            accounts: 1,
            walk_end: 1,
            prev_day_end: 1,
            day_end: 1,
            proposer_issue: split(1_000, 10),
            voter_issue: split(7_000, 100),
            proposer_return: split(10, 10),
            voter_return: split(70, 100),
            ..Default::default()
        };
        typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
        typed::put(&mut s, &keys::key_day(20_769, &k), &KeyDay { account: P, blocks: 3, votes: 20, index: 0 }).unwrap();
        typed::put(&mut s, &keys::key_day_at(20_769, 0), &KeyDayAt { key_id: k }).unwrap();
        money::credit(&mut s, HolderKind::System, &forfeit_pool(), &chain_tx::ids::asset_fake6529(), pool).unwrap();
        (s, k)
    }

    #[test]
    fn a_unit_whose_return_passes_the_pool_stops_the_block() {
        // R2, 7.5 (lines 47160 to 47176): a unit's
        // return shares never pass FORFEIT_POOL. That is the range walk's
        // invariant, not a refusal: with the pool one short of K's 17,
        // the unit stops the block with a broken invariant (an
        // ExecError, 9.3's system fault), never a block or transaction
        // verdict, and the block writes nothing.
        let (s, k) = split_world(16);
        let params = Params::with_later_ops();
        let rules = params.settle_rules().unwrap();
        let at = At { block: Block { height: 2, time_ms: 20_770 * DAY_MS }, params: &params, rules: &rules };
        let mut o = chain_state::Overlay::new(&s);
        let names = std::collections::BTreeMap::from([(k, P)]);
        let why = ExecError::Invariant("a settle record or cursor out of step");
        assert_eq!(chunks(&mut o, &at, &names, 500_000), Err(why));
    }

    #[test]
    fn an_own_fold_drops_its_record_and_the_incident_stays() {
        // draft A 7.5: MERGING Q's own bucket folds into P's own, P listed
        // at the list's end and brought into the walk's range, so the walk
        // reaches it the same day. Q's own Bucket record goes, whatever its
        // lastDay, and Q leaves the list, while Q's Incident record, its
        // period covering a later day, stays: no unit deletes one. The fold
        // forfeits nothing, Q's period not covering the day. P holds its
        // own bucket alone, so its unit sends it to the
        // off-roster list unsettled, the moved balance waiting for the
        // best-effort walk.
        let x = 91 * 10u128.pow(18);
        for last_day in [20_770, 20_769] {
            let mut s = under_way(&[(Q, Some(last_day), vec![])]);
            let pr = typed::get::<Principal, _>(&s, &keys::principal(&Q)).unwrap();
            typed::put(&mut s, &keys::principal(&Q), &Principal { status: Principal::MERGING, merged_into: P, ..pr })
                .unwrap();
            let rec = Incident { from_day: 20_770, to_day: 20_799, step: 2, ..Incident::default() };
            typed::put(&mut s, &keys::incident(&Q), &rec).unwrap();
            money::credit(&mut s, HolderKind::Unvested, &Q, &chain_tx::ids::asset_fake6529(), x).unwrap();
            let out = run_day(&mut s, &EveryHolder);
            assert_eq!((out.units, out.done), (2, Some(20_769)), "Q's fold, then P's own bucket");
            assert_eq!(money::balance(&s, HolderKind::Unvested, &Q, &chain_tx::ids::asset_fake6529()).unwrap(), 0);
            assert_eq!(
                money::balance(&s, HolderKind::Unvested, &P, &chain_tx::ids::asset_fake6529()).unwrap(),
                x,
                "P left unsettled"
            );
            assert!(out.ran[1].off_roster, "P to the off-roster list");
            assert_eq!(typed::get::<Bucket, _>(&s, &keys::bucket(&P, &ZERO32)).unwrap().cycle, 20_768);
            assert!(!records::exists(&s, &keys::bucket(&Q, &ZERO32)).unwrap(), "lastDay {last_day}");
            assert!(!records::exists(&s, &keys::settle_account(&Q)).unwrap(), "lastDay {last_day}");
            assert_eq!(typed::get::<Incident, _>(&s, &keys::incident(&Q)).unwrap(), rec);
        }
    }

    #[test]
    fn the_walk_holds_the_step_its_first_unit_read() {
        // draft A 7.5: an account's first unit reads its Incident, and the
        // whole walk of the account forfeits by that step. Q's period
        // covers the day at step 2: the fold of its key bucket, which no
        // authorization names, forfeits its U. A period that starts after
        // the day, or ended before it, forfeits nothing.
        const K: B32 = [0x4b; 32];
        let x = 50 * 10u128.pow(18);
        for (from, to, forfeits) in [(20_769, 20_769, true), (20_770, 20_771, false), (20_760, 20_768, false)] {
            let mut s = under_way(&[(Q, Some(20_769), vec![(K, 20_768)])]);
            let rec = Incident { from_day: from, to_day: to, step: 2, ..Incident::default() };
            typed::put(&mut s, &keys::incident(&Q), &rec).unwrap();
            money::credit(&mut s, HolderKind::Unvested, &holder(&Q, &K), &chain_tx::ids::asset_fake6529(), x).unwrap();
            let pool =
                money::balance(&s, HolderKind::System, &forfeit_pool(), &chain_tx::ids::asset_fake6529()).unwrap();
            let names: std::collections::BTreeMap<B32, B32> = std::collections::BTreeMap::new();
            run_day(&mut s, &names);
            let lost = money::balance(&s, HolderKind::System, &forfeit_pool(), &chain_tx::ids::asset_fake6529())
                .unwrap()
                - pool;
            assert_eq!(lost, if forfeits { x } else { 0 }, "a period {from} to {to}");
        }
    }

    #[test]
    fn a_fold_in_a_resumed_turn_forfeits_by_the_held_step() {
        // draft G 7.5 (`chunks`: a fold on the walk's first day takes
        // SettleCursor.step): Q's period covers the day at step 1 when its
        // first unit, K2's, reads it, and the walk stops there. A step 3
        // write from 20,773 then joins the period, which still covers the
        // day (7.2, rangePeriodWrite): the record now reads step 3 for it.
        // K's unit in the next block folds the bucket no authorization
        // names by the held step 1, so its U moves to Q's own bucket
        // whole; the record's step 3 would forfeit it all.
        const K: B32 = [0x4b; 32];
        const K2: B32 = [0x4c; 32];
        let x = 50 * 10u128.pow(18);
        let mut s = under_way(&[(Q, Some(20_769), vec![(K, 20_768), (K2, 20_769)])]);
        let rec = Incident { from_day: 20_767, to_day: 20_769, step: 1, ..Incident::default() };
        typed::put(&mut s, &keys::incident(&Q), &rec).unwrap();
        money::credit(&mut s, HolderKind::Unvested, &holder(&Q, &K), &chain_tx::ids::asset_fake6529(), x).unwrap();
        let pool = money::balance(&s, HolderKind::System, &forfeit_pool(), &chain_tx::ids::asset_fake6529()).unwrap();
        let names = std::collections::BTreeMap::from([(K2, Q)]);
        let first = run_budget(&mut s, &names, 1);
        assert_eq!((first.units, first.ran[0].key_id), (1, K2), "K2's unit alone");
        assert_eq!(crate::awards::cursor(&s).unwrap().step, 1, "the step held");
        crate::awards::write_incident(&mut s, &Q, 20_773, 20_800, 3).unwrap();
        assert_eq!(incident_step(&s, &Q, 20_769), Ok(3), "the joined period covers the day at step 3");
        let rest = run_day(&mut s, &names);
        assert_eq!(rest.ran[0].key_id, K, "K's unit next");
        let folded = rest.ran[0].units.iter().find_map(|u| match u {
            Unit::Folded { forfeited, unvested, .. } => Some((*forfeited, *unvested)),
            _ => None,
        });
        assert_eq!(folded, Some((0, x)), "by the held step 1");
        assert_eq!(
            money::balance(&s, HolderKind::System, &forfeit_pool(), &chain_tx::ids::asset_fake6529()).unwrap(),
            pool
        );
    }

    #[test]
    fn the_claim_count_stops_past_max_credits_and_reads_no_further_route() {
        // draft E 1.13: step 9's count ends once it passes maxCredits and
        // reads no route past it. P's route: Q, whose route of two
        // addresses makes 2 credits, then an ACCOUNT recipient with no
        // principal, a broken record the count reaches only without a stop.
        let mut s = world();
        let none = [0x60; 32];
        route(&mut s, &P, vec![to(RECIPIENT_PRINCIPAL, Q, 5_000), to(RECIPIENT_PRINCIPAL, none, 5_000)]);
        route(
            &mut s,
            &Q,
            vec![to(RECIPIENT_ADDRESS, address_word(&A1), 5_000), to(RECIPIENT_ADDRESS, address_word(&A2), 5_000)],
        );
        let rules = Params::with_later_ops().settle_rules().unwrap();
        let x = 100 * 10u128.pow(18);
        assert_eq!(claim_count(&s, &P, x, 20_770, &rules, 1), Ok(2), "past 1 after Q: X's route unread");
        let broken = Err(ExecError::Invariant("a route naming no principal"));
        assert_eq!(claim_count(&s, &P, x, 20_770, &rules, 2), broken);
        assert_eq!(claim_count(&s, &P, x, 20_770, &rules, u16::MAX), broken);
    }

    #[test]
    fn a_stored_route_whose_bps_are_not_10_000_stops_the_block() {
        // 1.11: PAYOUT_SET's step 6 makes a route's bps add up to 10,000.
        // A stored one that does not is a broken state: the payout stops
        // the block, nothing paid.
        for bps in [4_999, 5_001] {
            let mut s = world();
            route(
                &mut s,
                &P,
                vec![to(RECIPIENT_ADDRESS, address_word(&A1), 5_000), to(RECIPIENT_ADDRESS, address_word(&A2), bps)],
            );
            let params = Params::with_later_ops();
            let rules = params.settle_rules().unwrap();
            let at = At { block: Block { height: 2, time_ms: 20_770 * DAY_MS }, params: &params, rules: &rules };
            let pr = typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap();
            let mut credits = daily::Credits { account: 1_024, day: 16_384 };
            let mut o = chain_state::Overlay::new(&s);
            let out =
                payout_by_route(&mut o, &at, &P, &pr, &ZERO32, 10_000, 20_770, &mut credits, &mut 0, true, &mut vec![]);
            assert_eq!(out, Err(ExecError::Invariant("a payout route whose bps do not add up to 10,000")), "{bps}");
        }
    }

    /// X, MERGED into P; U, an address that never signed.
    const X: B32 = [0x53; 32];
    const U: [u8; 20] = [0xa3; 20];

    #[test]
    fn a_level_two_part_merged_into_p_joins_ps_own_credit() {
        // 1.11, 5.7: P's route pays Q, whose route pays A1 and X, MERGED
        // into P. X's part reaches P by 5.7's rule: it counts its credit,
        // pays the fee, and its rest joins P's own credit at the end.
        let mut s = world();
        let x = Principal { kind: 1, status: Principal::MERGED, merged_into: P, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&X), &x).unwrap();
        route(&mut s, &P, vec![to(RECIPIENT_PRINCIPAL, Q, 10_000)]);
        let mut rs = vec![to(RECIPIENT_ADDRESS, address_word(&A1), 5_000), to(RECIPIENT_PRINCIPAL, X, 5_000)];
        rs.sort_by_key(|r| (r.kind, r.id));
        route(&mut s, &Q, rs);
        let fee = Params::with_later_ops().payout_credit_fee;
        let (credits, work) = pay(&mut s, 2_000 * fee);
        assert_eq!(bal(&s, HolderKind::Address, &address_word(&A1)), 999 * fee);
        assert_eq!(bal(&s, HolderKind::Principal, &P), 999 * fee, "X's part, less the fee");
        // P's route and Q's read, Q's two credits, and P's own at the end.
        let reads = L.route(Some(1)) + L.route(Some(2));
        assert_eq!(work, reads + 3 * L.credit());
        assert_eq!((bal(&s, HolderKind::Principal, &X), bal(&s, HolderKind::Principal, &Q)), (0, 0));
        assert_eq!(bal(&s, HolderKind::System, &fee_pool()), 2 * fee);
        assert_eq!(credits.account, 1_022, "two credits");
    }

    #[test]
    fn a_level_two_address_over_the_pending_bound_reaches_p() {
        // 1.10, 1.11: P's route pays Q, whose route pays A1 and U, which
        // never signed. P, the sender, has maxPendingPerSender items open,
        // so U's part cannot pend: it counts its credit, pays the fee, and
        // its rest reaches P.
        let mut s = world();
        let open = PendingCount { open: u32::from(Params::with_later_ops().max_pending_per_sender), next_seq: 64 };
        typed::put(&mut s, &keys::pending_count(PendingCount::SENDER, &P), &open).unwrap();
        route(&mut s, &P, vec![to(RECIPIENT_PRINCIPAL, Q, 10_000)]);
        let mut rs =
            vec![to(RECIPIENT_ADDRESS, address_word(&A1), 5_000), to(RECIPIENT_ADDRESS, address_word(&U), 5_000)];
        rs.sort_by_key(|r| (r.kind, r.id));
        route(&mut s, &Q, rs);
        let x = 4 * Params::with_later_ops().min_pending_amount;
        let fee = Params::with_later_ops().payout_credit_fee;
        let (credits, _) = pay(&mut s, x);
        assert_eq!(bal(&s, HolderKind::Address, &address_word(&A1)), x / 2 - fee);
        assert_eq!(bal(&s, HolderKind::Principal, &P), x / 2 - fee, "U's part, less the fee");
        let still = typed::get::<PendingCount, _>(&s, &keys::pending_count(PendingCount::SENDER, &P)).unwrap();
        assert_eq!(still, open, "no item opened");
        assert_eq!(bal(&s, HolderKind::System, &fee_pool()), 2 * fee);
        assert_eq!(credits.account, 1_022);
    }

    #[test]
    fn a_held_level_one_recipient_is_paid_and_its_route_is_not_read() {
        // 1.11: Q is HELD, with a route whose `next` is due. P's route pays
        // Q directly: one credit, no route read, Q's record as it was.
        let mut s = world();
        let held = Principal { kind: 1, status: Principal::HELD, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&Q), &held).unwrap();
        let due = PayoutRoute {
            current: vec![],
            next: vec![to(RECIPIENT_ADDRESS, address_word(&A1), 10_000)],
            next_from_day: 20_770,
        };
        typed::put(&mut s, &keys::payout_route(&Q, &ZERO32), &due).unwrap();
        route(&mut s, &P, vec![to(RECIPIENT_PRINCIPAL, Q, 10_000)]);
        let fee = Params::with_later_ops().payout_credit_fee;
        let (credits, work) = pay(&mut s, 10 * fee);
        assert_eq!(bal(&s, HolderKind::Principal, &Q), 9 * fee);
        assert_eq!(typed::get::<PayoutRoute, _>(&s, &keys::payout_route(&Q, &ZERO32)).unwrap(), due);
        assert_eq!(credits.account, 1_023);
        // P's route read, and the credit: no read of Q's.
        assert_eq!(work, L.route(Some(1)) + L.credit());
    }

    #[test]
    fn a_payout_of_0_reads_no_route_and_credits_nothing() {
        // 1.11: a bucket of 0 pays nothing: no route read, so a due `next`
        // stays, and no credit, a HELD account's included.
        for status in [Principal::ACTIVE, Principal::HELD] {
            let mut s = world();
            let pr = Principal { kind: 1, status, ..Principal::default() };
            typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
            let due = PayoutRoute {
                current: vec![],
                next: vec![to(RECIPIENT_ADDRESS, address_word(&A1), 10_000)],
                next_from_day: 20_770,
            };
            typed::put(&mut s, &keys::payout_route(&P, &ZERO32), &due).unwrap();
            let before = s.copy_full();
            let (credits, work) = pay(&mut s, 0);
            assert_eq!((work, credits.account), (0, 1_024), "status {status}");
            assert_eq!(s, before, "status {status}: nothing written");
        }
    }

    #[test]
    fn a_listed_key_bucket_without_its_record_stops_before_a_balance_moves() {
        // 7.3: a key bucket the list names has its Bucket record. One
        // without it stops the block at its read, before a fold moves its
        // balances to the own bucket.
        let params = Params::with_later_ops();
        let rules = params.settle_rules().unwrap();
        let at = At { block: Block { height: 2, time_ms: 20_770 * DAY_MS }, params: &params, rules: &rules };
        let mut s = world();
        let k = [0x4b; 32];
        let c = daily::SettleCursor {
            finished_day: 20_768,
            day: 20_769,
            accounts: 1,
            walk_end: 1,
            prev_day_end: 1,
            day_end: 1,
            ..Default::default()
        };
        typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
        typed::put(&mut s, &keys::settle_account_at(0), &SettleAccountAt { account: P }).unwrap();
        typed::put(&mut s, &keys::settle_account(&P), &SettleAccount { index: 0, buckets: 2 }).unwrap();
        typed::put(&mut s, &keys::bucket_at(&P, 1), &BucketAt { key_id: k }).unwrap();
        money::credit(&mut s, HolderKind::Unvested, &holder(&P, &k), &chain_tx::ids::asset_fake6529(), 10).unwrap();
        let mut o = chain_state::Overlay::new(&s);
        let out = chunks(&mut o, &at, &EveryHolder, 500_000);
        assert_eq!(out, Err(ExecError::Invariant("a listed key bucket whose Bucket record is missing")));
        assert!(o.diff().is_empty(), "nothing moved: {:?}", o.diff());
    }

    #[test]
    fn a_part_at_or_below_the_fee_goes_to_the_account_whole() {
        // 1.11, 7.5: two halves of exactly payoutCreditFee each make no
        // credit, pay no fee and count nothing.
        let mut s = world();
        route(
            &mut s,
            &P,
            vec![to(RECIPIENT_ADDRESS, address_word(&A1), 5_000), to(RECIPIENT_ADDRESS, address_word(&A2), 5_000)],
        );
        let fee = Params::with_later_ops().payout_credit_fee;
        let (credits, work) = pay(&mut s, 2 * fee);
        assert_eq!(bal(&s, HolderKind::Principal, &P), 2 * fee);
        assert_eq!(bal(&s, HolderKind::Address, &address_word(&A1)), 0);
        assert_eq!(bal(&s, HolderKind::System, &fee_pool()), 0, "nothing charged");
        assert_eq!((credits.account, credits.day), (1_024, 16_384), "no credit counted");
        // One route read of two recipients, and P's own credit.
        assert_eq!(work, L.route(Some(2)) + L.credit());
        // One unit above the fee each: two credits, each charged.
        let mut s = world();
        route(
            &mut s,
            &P,
            vec![to(RECIPIENT_ADDRESS, address_word(&A1), 5_000), to(RECIPIENT_ADDRESS, address_word(&A2), 5_000)],
        );
        let (credits, _) = pay(&mut s, 2 * fee + 2);
        assert_eq!(bal(&s, HolderKind::Address, &address_word(&A1)), 1);
        assert_eq!(bal(&s, HolderKind::System, &fee_pool()), 2 * fee);
        assert_eq!(credits.account, 1_022);
    }

    #[test]
    fn an_active_account_recipient_expands_one_level_by_its_default_route() {
        // P routes all to account Q, whose default route is address A1: the
        // part reaches A1, less one fee, as one credit; Q's balance gets
        // nothing.
        let mut s = world();
        route(&mut s, &P, vec![to(RECIPIENT_PRINCIPAL, Q, 10_000)]);
        route(&mut s, &Q, vec![to(RECIPIENT_ADDRESS, address_word(&A1), 10_000)]);
        let fee = Params::with_later_ops().payout_credit_fee;
        let (credits, _) = pay(&mut s, 10 * fee);
        assert_eq!(bal(&s, HolderKind::Address, &address_word(&A1)), 9 * fee);
        assert_eq!(bal(&s, HolderKind::Principal, &Q), 0);
        assert_eq!(bal(&s, HolderKind::System, &fee_pool()), fee);
        assert_eq!(credits.account, 1_023);
        // A HELD Q is paid directly: its route is not applied.
        let mut s = world();
        route(&mut s, &P, vec![to(RECIPIENT_PRINCIPAL, Q, 10_000)]);
        route(&mut s, &Q, vec![to(RECIPIENT_ADDRESS, address_word(&A1), 10_000)]);
        let held = Principal { kind: 1, status: Principal::HELD, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&Q), &held).unwrap();
        pay(&mut s, 10 * fee);
        assert_eq!(bal(&s, HolderKind::Principal, &Q), 9 * fee);
        assert_eq!(bal(&s, HolderKind::Address, &address_word(&A1)), 0);
    }
}
