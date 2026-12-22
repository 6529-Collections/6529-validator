//! CHAIN-SPEC section 7, awards and vesting, as pure functions over its
//! records (the reference, 7.2's u rule draft A's): the day's
//! issuance (7.1), the cut that
//! splits each amount over the day's keys (7.2), an account's incident
//! period and its writes (7.2, 5.7), the settle's start, its walk and
//! fold, each bucket's day (7.4), the payout's credit fee and credit
//! counts, and the settle's work (7.5).
//!
//! **The records** are chain-state's, families 0x0910-0x0918 (0x0919,
//! AwardDelivery, is `delivery`'s); this crate reads none, the caller
//! hands their values in:
//!
//! ```text
//! SettleCursor     uint32 finishedDay, uint32 day, uint32 accounts, uint32 next,
//!                  uint32 bucketsLeft, uint16 creditsLeft, uint32 dayCreditsLeft,
//!                  uint8 step, AwardSplit proposerIssue, AwardSplit voterIssue,
//!                  AwardSplit proposerReturn, AwardSplit voterReturn
//!   AwardSplit     uint128 amount, uint128 total, uint128 cutRemainder, bytes32 cutKey
//! AwardDay         uint128 voteTotal, uint32 keys
//! KeyDay           bytes32 account, uint32 blocks, uint128 votes, uint32 index
//! Bucket           uint32 index, uint32 lastDay, uint32 cycle, uint128 award,
//!                  uint128 released, uint128 fees, uint128 forfeited, uint128 charged
//! Incident         uint32 fromDay, uint32 toDay, uint8 step, uint32 excludedUntilDay,
//!                  uint32 lastIncidentDay, uint32 prevIncidentDay      by account
//! SettleAccount    uint32 index, uint32 buckets      its own bucket at index 0, keys from 1
//! ```
//!
//! **The flow,** so execution stays a pure function of the parent state:
//! 1. When the day's settle may start (`SettleCursor::next_day`,
//!    `may_start`), `start` reads the day's AwardDay, every KeyDay and the
//!    Incident of each KeyDay's account, whose period may cover the day
//!    (`incident_step`), takes `D` and `Q = release(P)`, and cuts each of the
//!    four amounts once (`make_split`). `SettleCursor::begin` stores the
//!    four cuts. Its work, 3,000 RU a key, is outside the system budget.
//! 2. Each chunk walks the accounts by index from `next` up, oldest first,
//!    and each account's buckets from its list's last entry down to index
//!    0, its own bucket (`SettleCursor::enter`). The account's first unit
//!    reads its Incident and holds the step of its period on the day in
//!    `SettleCursor.step`, which every unit of the account's walk forfeits
//!    and excludes by. A unit is one bucket,
//!    folded or settled (`unit_kind`). A key bucket (a, K) folds when a's
//!    authorization no longer names K and its `lastDay` is below the day:
//!    a step 2 or 3 forfeits its `U` first, then its `U` and `Phi`
//!    go to a's own bucket in every rule set, or [L] to the bucket of K
//!    under the account a binding or merge links a to when that account
//!    names K (`fold`, `fold_into`, `key_unit`), and it leaves the list.
//!    An own bucket whose payout reaches another account (a bound address,
//!    a MERGING or MERGED principal) folds the same way into that
//!    account's own bucket. Any other unit is `bucket_day` from its own
//!    balances, its KeyDay and the stored cuts (`share`), then its payout.
//!    The payout follows the mode of the
//!    account it reaches (1.13, `delivery`): in CLAIM it joins that
//!    account's claimable; in AUTO chain-exec routes it (1.11), the own
//!    bucket of an account in AUTO adding the account's claimable. Only a
//!    part above `payoutCreditFee` makes a counted credit: it counts
//!    against the account's `maxPayoutCredits` and the day's
//!    `maxSettleCredits` and pays the fee, whoever its rest reaches, the
//!    account itself included when the rest cannot pend or its recipient
//!    is merged into the account (`credit_part`, `Credits`). A part at or
//!    below the fee goes to the account whole, uncharged, and counts
//!    nothing. A HELD, MERGING, MERGED or address account's payout is one
//!    credit, which counts against neither budget and pays no fee (7.5).
//! 3. The unit at index 0 closes the account (`SettleCursor::account_done`,
//!    `account_leaves`); the settle finishes when the walk passes the
//!    list's last account, or as it starts with no account listed
//!    (`SettleCursor::begin`).
//!
//! **The lists** (7.3): a listed account's list holds its own bucket at
//! index 0 and its key buckets from index 1. A key's weight, or a tip or
//! fee share above 0, enrolls a key bucket with no Bucket record at the end
//! of its account's list (`enroll`), and an account with no SettleAccount
//! record joins the end of the settle's list (`list_account`). An
//! Incident's write lists nothing, and no unit deletes one: an account's
//! Incident record lives on. A key bucket and an account leave their lists
//! the same way, the last entry taking the place of the one that leaves
//! (`leave`); the own bucket never moves.
//!
//! Every share is computed from the stored cut when its bucket's unit
//! runs, so no per-key share is stored, and the result is the same as the
//! largest-remainder split of `awards::split_largest_remainder`, ties to
//! the lower keyId and the absent recipient after every key.

use crate::arith::{mul_div, mul_div_rem};
use crate::linear::{entries_left, merge_entries, Linear, VestEntry};
use crate::vesting::{IncidentStep, Vesting};
use crate::{Error, SUPPLY_CAP};

/// A keyId or an account: 32 bytes.
pub type B32 = [u8; 32];

/// The absent recipient's place in a cut: `cutKey` all ones, after every
/// key.
pub const ABSENT: B32 = [0xff; 32];

// ------------------------------------------------------------ 7.1

/// Day 0's issuance, 8,975,396 coins of the currency: the largest whole
/// number for which 200 years issue at most the supply cap. Day S, the
/// switch's, is $6529's day 0 (3.6).
pub const R0: u128 = 8_975_396 * 1_000_000_000_000_000_000;
/// `floor(2^64 x 2^(-1/1,461))`: one day's decay.
pub const RHO: u128 = 18_437_994_398_145_588_903;
/// A halving period, four years with their leap day.
pub const PERIOD_DAYS: u32 = 1_461;
/// The halvings before the floor (D88).
pub const HALVINGS: u32 = 8;
/// The floor every day issues from day 11,688 on: `R0 >> 8`.
pub const TAIL: u128 = R0 >> HALVINGS;
/// The first day of the floor.
pub const TAIL_FROM_DAY: u32 = HALVINGS * PERIOD_DAYS;

/// `issuanceRule` 1's issuance on day `d` after `issuanceStartDay`, before
/// the cap: each day of a period is the day before times `RHO / 2^64`,
/// rounded down, and each period starts at `R0` halved once more; `TAIL`
/// from day 11,688. At most 1,460 products of up to 147 bits.
pub fn day_issuance(d: u32) -> u128 {
    if d >= TAIL_FROM_DAY {
        return TAIL;
    }
    let mut x = R0 >> (d / PERIOD_DAYS);
    for _ in 0..d % PERIOD_DAYS {
        x = mul_div(x, RHO, 1 << 64).expect("RHO / 2^64 is below 1");
    }
    x
}

/// `D` for cycle day `day`: `day_issuance(day - issuanceStartDay)` cut to
/// what the supply cap leaves after `issued`. A day before
/// `issuanceStartDay` has no issuance (`Error::BeforeIssuance`).
pub fn issuance(issuance_start_day: u32, day: u32, issued: u128) -> Result<u128, Error> {
    let d = day.checked_sub(issuance_start_day).ok_or(Error::BeforeIssuance)?;
    Ok(day_issuance(d).min(SUPPLY_CAP.saturating_sub(issued)))
}

/// `x` cut into the proposers' half, `floor(x x bps / 10,000)`, and the
/// voters' half, the rest.
pub fn halves(x: u128, proposer_share_bps: u16) -> Result<(u128, u128), Error> {
    if proposer_share_bps > 10_000 {
        return Err(Error::InvalidShare);
    }
    let p = mul_div(x, proposer_share_bps.into(), 10_000).ok_or(Error::Overflow)?;
    Ok((p, x - p))
}

// ------------------------------------------------------------ 7.2

/// One of the four splits the settle stores when it starts: the amount, the
/// total weight, and the cut, the recipient that takes the last unit left
/// over: its remainder and keyId, `ABSENT` for the absent recipient. With
/// no unit left, `cut_remainder` is `total`, which no remainder reaches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AwardSplit {
    pub amount: u128,
    pub total: u128,
    pub cut_remainder: u128,
    pub cut_key: B32,
}

/// The cut of `amount` over `weights`, each `(keyId, w)` with distinct
/// keyIds in any order, and the absent weight, `total` less their sum:
/// each recipient takes `floor(amount x w / total)`, and the units left go
/// one each to the largest remainders, ties to the lower keyId, the absent
/// recipient after every key. A total of 0 pays nothing. Refused when the
/// weights pass the total.
pub fn make_split(amount: u128, weights: &[(B32, u128)], total: u128) -> Result<AwardSplit, Error> {
    if total == 0 {
        return Ok(AwardSplit { amount, ..AwardSplit::default() });
    }
    let listed = weights.iter().try_fold(0u128, |s, (_, w)| s.checked_add(*w)).ok_or(Error::WeightsAboveTotal)?;
    if listed > total {
        return Err(Error::WeightsAboveTotal);
    }
    let mut floors: u128 = 0;
    // (remainder, the absent recipient, keyId): the absent recipient
    // sorts after every key.
    let mut rems: Vec<(u128, bool, B32)> = Vec::new();
    let recipients =
        weights.iter().map(|(k, w)| (*k, *w, false)).chain(std::iter::once((ABSENT, total - listed, true)));
    for (key, w, absent) in recipients {
        let (q, r) = mul_div_rem(amount, w, total).ok_or(Error::Overflow)?;
        floors = floors.checked_add(q).ok_or(Error::Overflow)?;
        if r > 0 {
            rems.push((r, absent, key));
        }
    }
    let left = amount.checked_sub(floors).ok_or(Error::Overflow)?;
    if left == 0 {
        return Ok(AwardSplit { amount, total, cut_remainder: total, cut_key: [0; 32] });
    }
    rems.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    let (r, _, k) = *rems.get(left as usize - 1).ok_or(Error::Overflow)?;
    Ok(AwardSplit { amount, total, cut_remainder: r, cut_key: k })
}

/// A key's share of a stored split: its floor, and one unit more when its
/// remainder ranks at or above the cut. 0 for a total or a weight of 0.
pub fn share(s: &AwardSplit, key: &B32, w: u128) -> Result<u128, Error> {
    if s.total == 0 || w == 0 {
        return Ok(0);
    }
    let (q, r) = mul_div_rem(s.amount, w, s.total).ok_or(Error::Overflow)?;
    let up = r > s.cut_remainder || (r == s.cut_remainder && *key <= s.cut_key);
    Ok(q + u128::from(up))
}

// ------------------------------------------------------------ 7.5 start

/// One key of the day, from its KeyDay and its account's Incident.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DayKey {
    pub key_id: B32,
    /// KeyDay's `blocks` and `votes`.
    pub blocks: u128,
    pub votes: u128,
    /// `incident_step` of the KeyDay's account's Incident on the day, 0
    /// when its period does not cover it: an excluded key's weights count
    /// as absent in all four splits.
    pub incident: u8,
}

/// What the settle's start reads.
#[derive(Clone, Copy, Debug)]
pub struct StartIn<'a> {
    /// The day N to settle.
    pub day: u32,
    /// `Asset[currencyAsset].issued` now: the currency's own, so day S's
    /// settle, $6529's first, starts from 0 (3.6).
    pub issued: u128,
    /// The FORFEIT_POOL balance `P` now.
    pub forfeit_pool: u128,
    /// `T_p`: the day's slots, empty slots included.
    pub slots: u128,
    /// `T_v`: `AwardDay[N].voteTotal`.
    pub vote_total: u128,
    /// Every key of the day, in KeyDayAt's order.
    pub keys: &'a [DayKey],
}

/// The settle's start: `D`, `Q` and the four cuts, which
/// `SettleCursor::begin` stores, and its work.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Start {
    pub issuance: u128,
    pub returned: u128,
    pub proposer_issue: AwardSplit,
    pub voter_issue: AwardSplit,
    pub proposer_return: AwardSplit,
    pub voter_return: AwardSplit,
    /// 3,000 RU a key of the day, outside the system budget.
    pub work: u64,
}

/// The values of 3.2 the settle reads, and its rule set's prices.
///
/// Built only by `SettleRules::new`: its prices are private (`work`, read
/// through `SettleRules::work`), so no struct literal or `..` update
/// outside this module compiles, and no caller swaps a table in or skips
/// `check`.
///
/// Assumption: the value fields stay public, readable and writable, for
/// the settle's callers; a caller that writes one after `new` skips
/// `check` for it. chain-exec builds a block's settle rules once
/// (`Params::settle_rules`) and writes none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettleRules {
    pub issuance_start_day: u32,
    pub proposer_share_bps: u16,
    /// `vestDivisor` and `vestDust`.
    pub vesting: Vesting,
    pub max_payout_credits: u16,
    pub max_settle_credits: u32,
    /// The fee each counted credit pays, taken from its part whoever the
    /// rest reaches (`credit_part`). A HELD, MERGING, MERGED or address
    /// account's one credit pays none (7.5).
    pub payout_credit_fee: u128,
    /// `offRosterSettleDays` (1 to 31) and `offRosterWorkBps` (1 to
    /// 10,000), move 4's (7.5, 3.2).
    pub off_roster_settle_days: u16,
    pub off_roster_work_bps: u16,
    /// 7.4 under `vestRule` 2 (D181): the linear rule, its day A and the
    /// release before it; `None` under `vestRule` 1.
    pub linear: Option<LinearRule>,
    /// The rule set's settle prices (5.4, 7.5): rule version 1's, or rule
    /// set L's 9 November ones, as `SettleRules::new`'s `SettlePrices`
    /// names. Private, so only `new` sets it.
    work: work::Prices,
    /// The same rule set's switch prices (3.6, `switch::work`), from the
    /// same `SettlePrices`, so the settle and the switch never price by
    /// two rule sets. Private, so only `new` sets it.
    switch: crate::switch::work::Prices,
}

/// Which rule set's settle and switch prices (5.4, 7.5, 3.6)
/// `SettleRules::new` takes: rule version 1's, at 5.4's cold read price, or
/// rule set L's 9 November ones. It carries no prices; the tables are
/// `work`'s and `switch::work`'s own and private, and this is the one way
/// to them outside the tests.
///
/// Assumption: chain-econ cannot see chain-tx's `Rules`, so it cannot tell
/// a rule set's kind itself. Its one caller outside the tests,
/// chain-exec's `Params::settle_rules`, maps the rule set in force to a
/// variant with an exhaustive match, and chain-tx's no_bare_prices scan
/// holds `SettleRules::new` and the variants' names to that one site.
/// There is no `Default`: none picks a table for its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlePrices {
    /// Rule version 1's prices (the reference's `prices.from_reads`).
    V1,
    /// Rule set L's, the 9 November prices (the reference's
    /// `prices.L_PRICES`).
    L,
}

/// The values of 3.2 the settle reads, without its prices: what
/// `SettleRules::new` takes beside the rule set's choice of prices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettleValues {
    pub issuance_start_day: u32,
    pub proposer_share_bps: u16,
    pub vesting: Vesting,
    pub max_payout_credits: u16,
    pub max_settle_credits: u32,
    pub payout_credit_fee: u128,
    /// `offRosterSettleDays` (0x090A) and `offRosterWorkBps` (0x090B),
    /// move 4's (7.5): the best-effort walk's fastest pace, one walk an
    /// account in that many days, and its share of each block's system
    /// budget.
    pub off_roster_settle_days: u16,
    pub off_roster_work_bps: u16,
    /// 7.4 under `vestRule` 2 (D181): `Some` when the rule set in force
    /// sets `vestRule` 2, with the schedule's day A and the release in force
    /// on day A - 1 (`LinearRule`); `None` under `vestRule` 1.
    pub linear: Option<LinearRule>,
}

/// 7.4 under `vestRule` 2 in the rule set in force (D181, the draft rules
/// lines 47016-47031; the reference's `linear` and
/// `linear_from`): the linear rule, the day A the entry that sets
/// `vestRule` 2 activates, and the release in force on day A - 1.
///
/// A settle under `vestRule` 2 vests a bucket's pending days before A by
/// `before`, rule version 1's release with day A - 1's `vestDivisor` and
/// `vestDust`; what the bucket then holds beyond its entries enters as one
/// amount on the day before its first linear day, and its days from A vest
/// linearly. A walk's start returns FORFEIT_POOL's forfeits the same way.
///
/// Assumption: A is no state. Every node holds the schedule, so the caller
/// (chain-exec) reads A from the entry that sets `vestRule` 2 and `before`
/// from the rule set before it, never from a record; the activation day is
/// a schedule input set at the cut, never a constant here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinearRule {
    /// `vestDivisor` under `vestRule` 2 (1 to 90).
    pub linear: Linear,
    /// A, the UTC day `vestRule` 2 came into force.
    pub from_day: u32,
    /// `vestDivisor` and `vestDust` in force on day A - 1.
    pub before: Vesting,
}

impl SettleValues {
    /// Rule version 1's values (CHAIN-SPEC 3.2), for tests only: this
    /// crate's (`cfg(test)`) and those that turn on `test-values`, which
    /// only a dev-dependency does. A node's values are its rule set's,
    /// read from chain-tx's `Rules` (chain-exec's `Params::settle_rules`),
    /// never rule version 1's by default.
    #[cfg(any(test, feature = "test-values"))]
    pub const V1: SettleValues = SettleValues {
        issuance_start_day: 20_769,
        proposer_share_bps: 5_000,
        vesting: Vesting::V1,
        max_payout_credits: 1_024,
        max_settle_credits: 16_384,
        payout_credit_fee: 2_400_000_000_000_000,
        off_roster_settle_days: 7,
        off_roster_work_bps: 1_350,
        linear: None,
    };
}

impl SettleRules {
    /// A rule set's settle rules: its values `v`, checked by 3.2's rules
    /// (`check`), and the settle's and the switch's prices `prices` names
    /// (`work::Prices::of`, `switch::work::Prices::of`). Outside the tests
    /// this is the one way to settle rules and the one place that picks the
    /// settle's and the switch's prices, so the caller names its rule set
    /// and no path prices at rule version 1 by default.
    pub fn new(v: SettleValues, prices: SettlePrices) -> Result<SettleRules, Error> {
        let r = SettleRules {
            issuance_start_day: v.issuance_start_day,
            proposer_share_bps: v.proposer_share_bps,
            vesting: v.vesting,
            max_payout_credits: v.max_payout_credits,
            max_settle_credits: v.max_settle_credits,
            payout_credit_fee: v.payout_credit_fee,
            off_roster_settle_days: v.off_roster_settle_days,
            off_roster_work_bps: v.off_roster_work_bps,
            linear: v.linear,
            work: work::Prices::of(prices),
            switch: crate::switch::work::Prices::of(prices),
        };
        r.check()?;
        Ok(r)
    }

    /// The rule set's settle prices.
    pub const fn work(&self) -> work::Prices {
        self.work
    }

    /// The rule set's switch prices (3.6), the table its `SettlePrices`
    /// names. Under `vestRule` 2 the step and the deletion read their
    /// entries too; that table is `switch::work::Prices::with_vest_entries`,
    /// the one selector, which the caller applies by the rule set each
    /// reads (the step the rule set before the switch, the deletion its
    /// own: chain-exec's `Params::switch_work`).
    pub const fn switch_work(&self) -> crate::switch::work::Prices {
        self.switch
    }

    /// Rule version 1's values and prices, for this crate's unit tests.
    #[cfg(test)]
    pub fn v1() -> SettleRules {
        SettleRules::new(SettleValues::V1, SettlePrices::V1).unwrap()
    }

    /// 3.2's rules on these values: `proposerShareBps` at most 10,000,
    /// `vestDust` at least 1, which 7.4's reverse bound rests on,
    /// `maxSettleCredits` at least `maxPayoutCredits`, `payoutCreditFee`
    /// at most the supply cap, `offRosterSettleDays` from 1 to 31 and
    /// `offRosterWorkBps` from 1 to 10,000 (7.5). `Vesting::new` refuses
    /// a `vestDust` of 0 already; this holds the rule for any `Vesting`.
    /// Under `vestRule` 2, A is a day after the genesis day, so day A - 1
    /// exists, and the release before it keeps `vestDust` at least 1 too.
    pub fn check(&self) -> Result<(), Error> {
        if let Some(l) = &self.linear {
            if l.from_day == 0 || l.before.dust() == 0 {
                return Err(Error::InvalidRules("vestRule 2's day A or the release before it"));
            }
        }
        if self.proposer_share_bps > 10_000 {
            return Err(Error::InvalidShare);
        }
        if self.vesting.dust() == 0 {
            return Err(Error::InvalidRules("vestDust zero"));
        }
        if self.max_settle_credits < u32::from(self.max_payout_credits) || self.payout_credit_fee > SUPPLY_CAP {
            return Err(Error::InvalidRules("maxSettleCredits or payoutCreditFee"));
        }
        if !(1..=31).contains(&self.off_roster_settle_days) || !(1..=10_000).contains(&self.off_roster_work_bps) {
            return Err(Error::InvalidRules("offRosterSettleDays or offRosterWorkBps"));
        }
        Ok(())
    }
}

/// The settle of `x.day` starts (7.5): `D` from the issuance curve and the
/// cap, `Q = release(P)`, their halves, and the cut of each over the keys
/// that no incident excludes: the proposers' halves by blocks against the
/// day's slots, the voters' halves by votes against the day's vote total.
/// `D` is the schedule's (`issuance`); the rest is `start_from`'s. Under
/// `vestRule` 2, `Q` is what ForfeitEntries release (`start_walk`), so this
/// is refused there (`InvalidRules`).
pub fn start(rules: &SettleRules, x: &StartIn<'_>) -> Result<Start, Error> {
    let q = v1_return(rules, x.forfeit_pool)?;
    start_from(rules, issuance(rules.issuance_start_day, x.day, x.issued)?, q, x)
}

/// `Q = release(P)` under `vestRule` 1; refused under `vestRule` 2, whose
/// `Q` comes from ForfeitEntries (`start_walk`).
fn v1_return(rules: &SettleRules, pool: u128) -> Result<u128, Error> {
    match rules.linear {
        None => Ok(rules.vesting.release(pool)),
        Some(_) => Err(Error::InvalidRules("vestRule 2's start takes ForfeitEntries (start_walk)")),
    }
}

/// `start` with the day's issuance `d` given, not read from 7.1's schedule
/// (`start_from`). For tests only, as `SettleCursor::begin_day` is: the
/// Lean ledger cases name their own `D` in each settle, and their replay
/// through this crate's settle calls this (`tests/lean_daily.rs`).
/// Execution calls `start`.
#[cfg(any(test, feature = "test-values"))]
pub fn start_with(rules: &SettleRules, d: u128, x: &StartIn<'_>) -> Result<Start, Error> {
    start_from(rules, d, v1_return(rules, x.forfeit_pool)?, x)
}

/// The start from the day's issuance `d` and return `q`: `d` cut at what
/// the supply cap leaves, their halves, the four cuts and the start's work.
/// `start` passes the schedule's `D`, already cut, which the cut leaves as
/// it is, and `Q = release(P)`; `start_walk` passes each day's `Q` by the
/// rule that returns it.
fn start_from(rules: &SettleRules, d: u128, q: u128, x: &StartIn<'_>) -> Result<Start, Error> {
    let d = d.min(SUPPLY_CAP.saturating_sub(x.issued));
    let (dp, dv) = halves(d, rules.proposer_share_bps)?;
    let (qp, qv) = halves(q, rules.proposer_share_bps)?;
    let earning = x.keys.iter().filter(|k| k.incident == 0);
    let wp: Vec<(B32, u128)> = earning.clone().map(|k| (k.key_id, k.blocks)).collect();
    let wv: Vec<(B32, u128)> = earning.map(|k| (k.key_id, k.votes)).collect();
    Ok(Start {
        issuance: d,
        returned: q,
        proposer_issue: make_split(dp, &wp, x.slots)?,
        voter_issue: make_split(dv, &wv, x.vote_total)?,
        proposer_return: make_split(qp, &wp, x.slots)?,
        voter_return: make_split(qv, &wv, x.vote_total)?,
        work: rules.work.start_per_key().saturating_mul(x.keys.len() as u64),
    })
}

/// A day's four splits: day n's in SettleCursor, each later day's of the
/// walk in its DaySplits record (7.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Splits {
    pub proposer_issue: AwardSplit,
    pub voter_issue: AwardSplit,
    pub proposer_return: AwardSplit,
    pub voter_return: AwardSplit,
}

/// One day of a walk's start: the day, its slots, its vote total and its
/// keys, as `StartIn` gives them for one day.
#[derive(Clone, Copy, Debug)]
pub struct DayIn<'a> {
    pub day: u32,
    pub slots: u128,
    pub vote_total: u128,
    pub keys: &'a [DayKey],
}

/// What a walk's start fixes for one of its days: `D`, `Q`, the four
/// splits, the count of keys (DaySplits' `keys`), and the day's work, 3,000
/// RU a key ([L]; 12,600 in rule version 1), outside the system budget.
///
/// The last four fields are the walk's running values as `start_walk`
/// computes them, for the node's awards archive: no record holds them and
/// no rule reads them, and the settle's arithmetic is the same with or
/// without them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DayStart {
    pub day: u32,
    pub issuance: u128,
    pub returned: u128,
    pub splits: Splits,
    pub keys: u32,
    pub work: u64,
    /// The start's running `issued` before the day: on the walk's first day
    /// `Asset[currencyAsset].issued` at the start; on a later day that plus
    /// what the earlier days' cuts give their keys of `D`, the value the
    /// day's `D` is cut to the supply cap by. A later day's is the start's
    /// arithmetic, not `issued` at any moment: only a walk's first day
    /// links to state.
    pub issued_before: u128,
    /// The same for FORFEIT_POOL: its balance at the start on the first
    /// day, the start's running value on a later day.
    pub pool_before: u128,
    /// What the day's cut gives its keys that no incident excludes of `D`,
    /// their two issue shares. The units issue it less any share they find
    /// unpaid (7.2, chain-exec's `Unit::Settled::days`). The absent
    /// recipient's part is never issued.
    pub paid_issue: u128,
    /// What the cut gives them of `Q`, their two return shares: it leaves
    /// FORFEIT_POOL as their units run, less any unpaid share, and the
    /// absent part stays.
    pub paid_return: u128,
}

impl DayStart {
    /// A one-day `Start` as a day of a walk. The running values are 0:
    /// a `Start` doesn't hold them, and `start_walk` sets them.
    pub fn from_start(day: u32, s: &Start, keys: u32) -> DayStart {
        DayStart {
            day,
            issuance: s.issuance,
            returned: s.returned,
            splits: Splits {
                proposer_issue: s.proposer_issue,
                voter_issue: s.voter_issue,
                proposer_return: s.proposer_return,
                voter_return: s.voter_return,
            },
            keys,
            work: s.work,
            issued_before: 0,
            pool_before: 0,
            paid_issue: 0,
            paid_return: 0,
        }
    }
}

/// What a split's listed keys take (`settle._paid`): every key's share,
/// the absent recipient's left out.
fn paid(s: &AwardSplit, weights: &[(B32, u128)]) -> Result<u128, Error> {
    weights.iter().try_fold(0u128, |t, (k, w)| t.checked_add(share(s, k, *w)?).ok_or(Error::Overflow))
}

/// The walk of `days`, in order and one after another, starts (7.5,
/// `settle.start`): for each day `D` and `Q`, their halves, and the cut of
/// each of the four splits over the day's keys that no incident excludes,
/// as `start` makes them for one day. Each day's `D` and `Q` follow from
/// what the days before it in the walk issue and return, as when each day
/// settles alone: `D` is cut to what the supply cap leaves after them
/// (`issued` plus their keys' issue shares), and `Q` is released from the
/// pool they leave (`forfeit_pool` less their keys' return shares).
/// Refused for no day, or days not consecutive (`InvalidRecord`). Under
/// `vestRule` 2 the start reads and writes ForfeitEntries, so it is
/// `start_walk`'s and refused here (`InvalidRules`).
pub fn start_range(
    rules: &SettleRules,
    issued: u128,
    forfeit_pool: u128,
    days: &[DayIn<'_>],
) -> Result<Vec<DayStart>, Error> {
    v1_return(rules, forfeit_pool)?;
    start_walk(rules, issued, forfeit_pool, &[], days).map(|w| w.days)
}

/// A walk's start (`start_walk`): each day's start, and under `vestRule` 2
/// FORFEIT_POOL's entries after the walk's days from A, to write back
/// (`None` when no day of the walk is from A, and the record stays as it
/// is; an empty list deletes it).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalkStart {
    pub days: Vec<DayStart>,
    pub pool_entries: Option<Vec<VestEntry>>,
}

/// The walk of `days` starts (7.5, `settle.start`), as `start_range` says,
/// in either vesting rule. Each day's `Q`:
/// - under `vestRule` 1, `release(P)` of the pool the earlier days leave;
/// - under `vestRule` 2 (D181, the draft rules in
///   draft B), for a day before A, the release in force on day A - 1,
///   `before.release(P)`; for a day from A, what the pool's entries release
///   on it. What the pool holds beyond `pool_entries`' `left` (the forfeits
///   since the last walk began and the returns no key took) enters as one
///   amount on the day before the walk's first day, or on A - 1 for a walk
///   that starts before A, whose earlier days return first: on the day
///   before the walk's first day from A either way, from the pool those
///   days leave. So each forfeit returns in equal parts from the day after
///   the settle that made it.
///
/// The work: each day's keys (`start_per_key`); under `vestRule` 2, the
/// ForfeitEntries read once, at the first day from A (`pool_entries`), and
/// each day from A its linear day (`linear_day`), in that day's `work`,
/// outside the system budget as the start's is. `pool_entries` are
/// ForfeitEntries' at the start, settled through the last walk's last day;
/// under `vestRule` 1 there are none (`InvalidRecord` otherwise).
pub fn start_walk(
    rules: &SettleRules,
    issued: u128,
    forfeit_pool: u128,
    pool_entries: &[VestEntry],
    days: &[DayIn<'_>],
) -> Result<WalkStart, Error> {
    let first = days.first().ok_or(Error::InvalidRecord)?.day;
    if rules.linear.is_none() && !pool_entries.is_empty() {
        return Err(Error::InvalidRecord);
    }
    let (mut iss, mut pool) = (issued, forfeit_pool);
    let mut entries: Option<Vec<VestEntry>> = None;
    let mut out = Vec::with_capacity(days.len());
    for (i, d) in days.iter().enumerate() {
        if Some(d.day) != first.checked_add(i as u32) {
            return Err(Error::InvalidRecord);
        }
        let x = StartIn {
            day: d.day,
            issued: iss,
            forfeit_pool: pool,
            slots: d.slots,
            vote_total: d.vote_total,
            keys: d.keys,
        };
        let mut linear_work = 0;
        let q = match &rules.linear {
            None => rules.vesting.release(pool),
            Some(l) if d.day >= l.from_day => {
                let held = match entries.take() {
                    Some(e) => e,
                    None => {
                        // ForfeitEntries is read once, by the walk's first
                        // day from A; what the pool holds beyond them
                        // enters on the day before it: the walk's first
                        // day less one, or A - 1 for a walk that starts
                        // before A, after its earlier days returned.
                        // d.day >= A >= 1.
                        linear_work += rules.work.pool_entries();
                        l.linear.schedule(pool_entries, pool, d.day.checked_sub(1).ok_or(Error::InvalidRecord)?)?
                    }
                };
                let (q, rest) = l.linear.vest_range(&held, d.day, d.day)?;
                entries = Some(rest);
                linear_work += rules.work.linear_day();
                q
            }
            Some(l) => l.before.release(pool),
        };
        let mut s = start_from(rules, issuance(rules.issuance_start_day, x.day, x.issued)?, q, &x)?;
        s.work = s.work.saturating_add(linear_work);
        let earning = d.keys.iter().filter(|k| k.incident == 0);
        let wp: Vec<(B32, u128)> = earning.clone().map(|k| (k.key_id, k.blocks)).collect();
        let wv: Vec<(B32, u128)> = earning.map(|k| (k.key_id, k.votes)).collect();
        let issue = paid(&s.proposer_issue, &wp)?.checked_add(paid(&s.voter_issue, &wv)?).ok_or(Error::Overflow)?;
        let back = paid(&s.proposer_return, &wp)?.checked_add(paid(&s.voter_return, &wv)?).ok_or(Error::Overflow)?;
        let (issued_before, pool_before) = (iss, pool);
        iss = iss.checked_add(issue).ok_or(Error::Overflow)?;
        // 7.5: a unit's shares of Q never pass what
        // FORFEIT_POOL holds, since each day's Q is released from what the
        // earlier days' shares leave. A node keeps this as an internal check
        // that refuses nothing; one that finds it false has a fault of its
        // own and halts, as on a system fault (9.3's 0xF001 to 0xFFFF). The
        // cap is cut once, at each day's D, and checked no further.
        // InvalidRecord is that check: chain-exec's `econ` maps it to
        // ExecError::Invariant, which stops the block with no verdict.
        pool = pool.checked_sub(back).ok_or(Error::InvalidRecord)?;
        let keys = u32::try_from(d.keys.len()).map_err(|_| Error::InvalidRecord)?;
        out.push(DayStart {
            issued_before,
            pool_before,
            paid_issue: issue,
            paid_return: back,
            ..DayStart::from_start(d.day, &s, keys)
        });
    }
    // ForfeitEntries exist only after a walk from A, and walks run in day
    // order: a walk wholly before A finds none, as under vestRule 1.
    if entries.is_none() && !pool_entries.is_empty() {
        return Err(Error::InvalidRecord);
    }
    Ok(WalkStart { days: out, pool_entries: entries })
}

// ------------------------------------------------------------ 7.4 a bucket's days

/// One award day of a key bucket's walk (`settle.settle_bucket`'s loop):
/// the day, the bucket's KeyDay weights when that day's KeyDay names the
/// bucket's account (`None` otherwise), the day's splits (the cursor's
/// for the walk's first day, DaySplits' for a later one), and whether the
/// day has keys, which prices its KeyDay read.
#[derive(Clone, Copy, Debug)]
pub struct DayAward<'a> {
    pub day: u32,
    /// `(blocks, votes)`.
    pub key_day: Option<(u128, u128)>,
    pub splits: &'a Splits,
    pub has_keys: bool,
}

/// A bucket over its days `first` to `last` (7.4, 7.5): what its unit
/// reads.
#[derive(Clone, Copy, Debug)]
pub struct BucketDays<'a> {
    /// The bucket's keyId, `None` for the own bucket.
    pub key: Option<B32>,
    pub first: u32,
    pub last: u32,
    /// The Bucket record's `lastDay`: a key bucket's award days run from
    /// `first` to the smaller of it and `last`.
    pub last_day: u32,
    /// The walk's first day, the cursor's `day`.
    pub walk_first: u32,
    /// `Some(cursor.step)` when the walk's first day takes the step the
    /// account's first unit held (a unit of the settle's walk); `None` for
    /// the best-effort walk and a linked destination's days, which read
    /// each day's step from the Incident.
    pub held_step: Option<u8>,
    /// The account's Incident record at the unit, all zero for none.
    pub incident: Incident,
    /// The bucket's UNVESTED and FEE_ACCRUAL balances, and FORFEIT_POOL.
    pub unvested: u128,
    pub fees: u128,
    pub forfeit_pool: u128,
    /// One entry for each award day, in order: a key bucket's days
    /// `first` to `min(last, last_day)`, none for the own bucket.
    pub awards: &'a [DayAward<'a>],
}

/// What a bucket's days settle to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BucketSettled {
    /// The days' releases, the forfeits, the awards and their issue part.
    pub released: u128,
    pub forfeited: u128,
    pub award: u128,
    pub issued: u128,
    /// The awards' return part: `award - issued`.
    pub returned: u128,
    /// The bucket's fees, all paid with the release.
    pub fees: u128,
    /// UNVESTED and FORFEIT_POOL after.
    pub unvested: u128,
    pub forfeit_pool: u128,
    /// The Bucket record's new `cycle`: `last`.
    pub cycle: u32,
    /// The unit's work beyond the caller's own price (`settled`): a
    /// further day's vesting step, a further day's KeyDay with keys, and
    /// the closed form; under `vestRule` 2, from A, the VestEntries read
    /// and the linear days and range in their place.
    pub work: u64,
    /// Under `vestRule` 2, the bucket's VestEntries after its days from A,
    /// to write back, their `left` summing to `unvested`; an empty list
    /// deletes the record. `None` when no day was from A (`vestRule` 1, or
    /// a walk wholly before A): the record, if any, stays as it is.
    pub entries: Option<Vec<VestEntry>>,
}

/// The first day from `lo` to `last` whose step is 2 or 3, or `None`
/// (`settle._forfeit_day`): the walk's first day,
/// `walk_first`, at the step the account's first unit held, when the unit
/// holds it (`held_step`), and every other day at its Incident's step (7.2,
/// 7.5). An own bucket with pending days starts before the walk's first
/// day: when `lo < walk_first <= last`, its pending days `lo` to
/// `walk_first - 1` read the Incident, `walk_first` the held step, and the
/// days after it the Incident again, the first of them at step 2 or 3
/// winning (the draft rules, vector
/// `ownHeldStepLog`). So a write that joins the account's period after its
/// first unit can raise a pending or later day, never the walk's first.
/// A run that holds no `walk_first` reads every day from the Incident. The
/// reference's mutation OWN_FIRST_DAY_FRESH, the walk's first day read from
/// the Incident whenever `lo` is below it, is the reading before draft C.
pub fn forfeit_day(held_step: Option<u8>, walk_first: u32, incident: &Incident, lo: u32, last: u32) -> Option<u32> {
    // The first day from `f` to `t` the Incident's period covers at step 2
    // or 3.
    let fresh = |f: u32, t: u32| -> Option<u32> {
        if !matches!(incident.step, 2 | 3) || f > t {
            return None;
        }
        let d = f.max(incident.from_day);
        (d <= t.min(incident.to_day)).then_some(d)
    };
    // The reference's condition, `lo == w or lo < w <= last`; its caller
    // runs it only with `lo <= last`, as `settle_days` does.
    match held_step {
        Some(step) if lo == walk_first || (lo < walk_first && walk_first <= last) => {
            // The pending days before the walk's first; none when `lo` is
            // the walk's first day.
            if let Some(d) = walk_first.checked_sub(1).and_then(|t| fresh(lo, t)) {
                return Some(d);
            }
            if matches!(step, 2 | 3) {
                return Some(walk_first);
            }
            walk_first.checked_add(1).and_then(|f| fresh(f, last))
        }
        _ => fresh(lo, last),
    }
}

/// A bucket's first day in the walk (`settle._first_day`): the day after
/// its record's cycle, or `walk_first` for a bucket with no record or a
/// cycle of 0. A key bucket's caller takes the larger of it and the walk's
/// first day; an own bucket's pending days can start before it.
pub fn first_day(cycle: Option<u32>, walk_first: u32) -> u32 {
    match cycle {
        Some(c) if c != 0 => c.saturating_add(1),
        _ => walk_first,
    }
}

/// A key bucket's start when a weight or credit for cycle day `day`
/// enrolls it (`settle._enroll`, 7.3): one with no Bucket record starts at
/// its enrolment day, cycle `day - 1`; a listed one's start moves back to
/// `day` when its cycle is `day` or later and `day` is `open_day` or later,
/// a late vote's weight for a day no walk has reached. A fold's day is one
/// the walk takes, below `open_day`, so a fold never moves it. Returns the
/// cycle to write, `None` when the record's stays.
pub fn enrolled_cycle(existing: Option<u32>, day: u32, open_day: u32) -> Option<u32> {
    match existing {
        None => Some(day.saturating_sub(1)),
        Some(c) if c >= day && day >= open_day => Some(day.saturating_sub(1)),
        Some(_) => None,
    }
}

/// 7.4 for a bucket over its days `first` to `last`, then its payout once
/// (7.5, `settle.settle_bucket`). A key bucket's award days, `first` to
/// `min(last, lastDay)`, go one at a time, in order: a step 2 or 3 incident
/// that covers the day forfeits its unvested awards to FORFEIT_POOL; the
/// vesting step releases its part; and when its KeyDay names this account
/// the bucket takes the day's award, its shares of that day's splits,
/// unless an incident covers the day. The days after, and every day of an
/// own bucket, take no award: they vest in one step by the closed form
/// (`Vesting::vest_days`) up to the first day a step 2 or 3 covers
/// (`forfeit_day`), which forfeits the rest. One day is the walk of a day
/// alone. The payout (the release and the fees, and for an own bucket in
/// AUTO its claimable), its credits and charge, the KeyDay deletes and the
/// record's write are the caller's.
///
/// Assumption: the totals conserve exactly, per bucket and per day: every
/// unit the bucket holds before (`unvested`, and from the pool its awards'
/// return part) is after released, forfeited to the pool or unvested, and
/// `issued` is the only unit made, the issue part of the awards. Refused
/// (`InvalidRecord`) when the award days are not the bucket's, a return
/// share passes the pool, or `last` is below `first`.
///
/// This is `vestRule` 1's settle, with the vesting values given;
/// `settle_days_at` takes a rule set's, `vestRule` 2's included.
pub fn settle_days(v: &Vesting, p: &work::Prices, b: &BucketDays<'_>) -> Result<BucketSettled, Error> {
    run_days(p, b, &[(b.first, b.last, Vest::Closed(v))], &[])
}

/// 7.4 for a bucket over its days under the rule set `rules` (7.5,
/// `settle.settle_bucket`): `settle_days` under `vestRule` 1, where
/// `entries` must be empty, since no VestEntries record exists there.
///
/// Under `vestRule` 2 (D181, the draft rules in
/// draft B), the days run in segments by the rule that vests them:
/// - the days before A, by the release in force on day A - 1
///   (`LinearRule::before`), each step as under `vestRule` 1, the closed
///   form and its price included;
/// - the days from A, linearly. At the segment's start what the balance
///   holds beyond `entries`' `left`, the balance rule version 1 left or
///   what a fold of an unconverted bucket moved, enters as one amount on
///   the day before its first day (the transition; `Linear::schedule`).
///   Then each award day: a step 2 or 3 forfeits `U` and every entry; the
///   release is what the entries release on the day; the award enters as
///   an amount on the day. The days with no award release in one step,
///   `Linear::vest_range`, exactly what the days one at a time release,
///   up to the first forfeit day, which forfeits the rest.
///
/// `entries` are the bucket's VestEntries at the unit. The work adds, from
/// A, the VestEntries read with the first day's compute (`vest_entries`),
/// each further day's `linear_day` in place of `day_vest`, and a run's
/// `linear_range` in place of `closed_form`: each segment's run pays its
/// own flat price. After the days from A the entries' `left` is the
/// balance (`InvalidRecord` otherwise, as is a balance below the entries'
/// `left` when they are scheduled).
pub fn settle_days_at(rules: &SettleRules, b: &BucketDays<'_>, entries: &[VestEntry]) -> Result<BucketSettled, Error> {
    let Some(l) = &rules.linear else {
        if !entries.is_empty() {
            return Err(Error::InvalidRecord);
        }
        return settle_days(&rules.vesting, &rules.work, b);
    };
    let mut segs = Vec::with_capacity(2);
    if b.first < l.from_day {
        segs.push((b.first, b.last.min(l.from_day - 1), Vest::Closed(&l.before)));
    }
    if b.last >= b.first.max(l.from_day) {
        segs.push((b.first.max(l.from_day), b.last, Vest::Linear(&l.linear)));
    } else if !entries.is_empty() {
        // A bucket gets entries only by settling a day from A, or by a fold
        // from one that did, which shares its cycle: one whose days are all
        // before A holds none, as under vestRule 1.
        return Err(Error::InvalidRecord);
    }
    run_days(&rules.work, b, &segs, entries)
}

/// The rule that vests a segment of a bucket's days (7.4).
#[derive(Clone, Copy)]
enum Vest<'a> {
    /// `vestRule` 1's release, its closed form over a run.
    Closed(&'a Vesting),
    /// `vestRule` 2's linear release over the bucket's entries.
    Linear(&'a Linear),
}

/// A bucket's days `b.first` to `b.last`, in segments of consecutive days
/// that cover them in order, each by its rule (`settle_days`,
/// `settle_days_at`). `entries` are the bucket's VestEntries at the unit,
/// scheduled at the first linear segment's start.
fn run_days(
    p: &work::Prices,
    b: &BucketDays<'_>,
    segs: &[(u32, u32, Vest<'_>)],
    entries: &[VestEntry],
) -> Result<BucketSettled, Error> {
    if b.last < b.first || b.first == 0 {
        return Err(Error::InvalidRecord);
    }
    let award_to = match b.key {
        Some(_) => b.last.min(b.last_day),
        None => b.first - 1,
    };
    let days = award_to.saturating_add(1).saturating_sub(b.first);
    if b.awards.len() as u64 != u64::from(days) || b.awards.iter().zip(b.first..).any(|(a, d)| a.day != d) {
        return Err(Error::InvalidRecord);
    }
    let (mut u, mut pool) = (b.unvested, b.forfeit_pool);
    let mut s = BucketSettled { fees: b.fees, cycle: b.last, ..BucketSettled::default() };
    for &(s0, s1, rule) in segs {
        // A linear segment's entries: at its start, what the balance holds
        // beyond them enters on the day before its first day (the
        // transition, D181; s0 >= first >= 1). A closed segment has none.
        let mut ents = match rule {
            Vest::Linear(l) => {
                s.work += p.vest_entries();
                l.schedule(entries, u, s0 - 1)?
            }
            Vest::Closed(_) => Vec::new(),
        };
        segment(p, b, &mut s, &mut u, &mut pool, s0, s1, award_to, rule, &mut ents)?;
        if let Vest::Linear(_) = rule {
            s.entries = Some(ents);
        }
    }
    if let Some(e) = &s.entries {
        // 7.4: after each settle a bucket's U equals its entries' left.
        if entries_left(e)? != u {
            return Err(Error::InvalidRecord);
        }
    }
    s.returned = s.award - s.issued;
    s.unvested = u;
    s.forfeit_pool = pool;
    Ok(s)
}

/// One segment of a bucket's days, `s0` to `s1`, by `rule`: its award days
/// one at a time, then the days with no award in one step to the first
/// forfeit day. Prices a further day of the bucket's walk (one after
/// `b.first`), not of the segment's. `ents` are a linear segment's entries,
/// scheduled at its start; a closed segment's are empty and unread.
#[allow(clippy::too_many_arguments)]
fn segment(
    p: &work::Prices,
    b: &BucketDays<'_>,
    s: &mut BucketSettled,
    u: &mut u128,
    pool: &mut u128,
    s0: u32,
    s1: u32,
    award_to: u32,
    rule: Vest<'_>,
    ents: &mut Vec<VestEntry>,
) -> Result<(), Error> {
    let further = match rule {
        Vest::Closed(_) => p.day_vest(),
        Vest::Linear(_) => p.linear_day(),
    };
    for a in b.awards.iter().filter(|a| s0 <= a.day && a.day <= s1) {
        let d = a.day;
        let step = match b.held_step {
            Some(held) if d == b.walk_first => held,
            _ => incident_step(&b.incident, d)?,
        };
        if d > b.first {
            s.work += further;
            if d > b.walk_first && a.has_keys {
                s.work += p.day_keyday();
            }
        }
        let f = if matches!(step, 2 | 3) { *u } else { 0 };
        *u -= f;
        let r = match rule {
            Vest::Closed(v) => v.release(*u),
            Vest::Linear(l) => {
                // A forfeit takes every entry with the balance.
                if f > 0 {
                    ents.clear();
                }
                let (r, rest) = l.vest_range(ents, d, d)?;
                *ents = rest;
                r
            }
        };
        *u = u.checked_sub(r).ok_or(Error::InvalidRecord)?;
        let (mut ip, mut rp) = (0, 0);
        if let (Some((blocks, votes)), Some(k), 0) = (a.key_day, b.key, step) {
            let sp = a.splits;
            ip = share(&sp.proposer_issue, &k, blocks)?
                .checked_add(share(&sp.voter_issue, &k, votes)?)
                .ok_or(Error::Overflow)?;
            rp = share(&sp.proposer_return, &k, blocks)?
                .checked_add(share(&sp.voter_return, &k, votes)?)
                .ok_or(Error::Overflow)?;
        }
        // 7.5: a unit's shares of Q never pass what
        // FORFEIT_POOL holds:
        // - each day's Q is released from what the earlier days' shares
        //   leave (`start_range`), and a unit pays exactly `share` of them;
        // - a unit pays a key's share only for a weight the start counted,
        //   since 7.2's write never uncovers a day the start read as covered;
        // - each KeyDay pays once;
        // - nothing else draws on the pool during a walk: forfeits only add
        //   to it, and the switch, which deletes it, stops the walk (3.6).
        // A node keeps this as an internal check that refuses nothing; one
        // that finds it false has a fault of its own and halts, as on a
        // system fault (9.3's 0xF001 to 0xFFFF). The reference asserts it
        // (settle.py's `assert rp <= p + f`) and checks the cap at no unit:
        // the start cut it. InvalidRecord is that check: chain-exec's `econ`
        // maps it to ExecError::Invariant, which stops the block with no
        // verdict.
        *pool = pool.checked_add(f).ok_or(Error::Overflow)?.checked_sub(rp).ok_or(Error::InvalidRecord)?;
        *u = u.checked_add(ip).and_then(|x| x.checked_add(rp)).ok_or(Error::Overflow)?;
        if let Vest::Linear(l) = rule {
            // The award enters as an amount on its day.
            *ents = l.add_entry(ents, d, ip + rp)?;
        }
        s.released += r;
        s.forfeited += f;
        s.award += ip + rp;
        s.issued += ip;
    }
    let lo = s0.max(award_to.saturating_add(1));
    if lo <= s1 {
        // The days with no award: one step to the first forfeit day (7.4);
        // its price is fixed by the run's length alone.
        let ff = forfeit_day(b.held_step, b.walk_first, &b.incident, lo, s1);
        let j = ff.unwrap_or(s1 + 1) - lo;
        let (released, run) = match rule {
            Vest::Closed(v) => {
                let vd = v.vest_days(*u, j);
                *u = vd.left;
                (vd.released, p.closed_form())
            }
            Vest::Linear(l) => {
                // The linear range: the same release as j days one at a
                // time. An empty run (j = 0) releases nothing.
                let r = if j == 0 {
                    0
                } else {
                    let (r, rest) = l.vest_range(ents, lo, lo + (j - 1))?;
                    *ents = rest;
                    r
                };
                *u = u.checked_sub(r).ok_or(Error::InvalidRecord)?;
                (r, p.linear_range())
            }
        };
        s.released += released;
        if j > 1 {
            s.work += run;
        } else if j == 1 && lo > b.first {
            s.work += further;
        }
        if ff.is_some() {
            *pool = pool.checked_add(*u).ok_or(Error::Overflow)?;
            s.forfeited += *u;
            *u = 0;
            if let Vest::Linear(_) = rule {
                ents.clear();
            }
        }
    }
    Ok(())
}

/// 7.4 under `vestRule` 2: a key bucket's fold into its own bucket takes
/// its entries along, merged by day, part to part and left to left
/// (`settle._move_entries`, the draft rules in
/// draft B). A fold that forfeits (`forfeited`, a step 2 or 3 that took a
/// balance above 0) takes every entry first, so nothing merges. Returns
/// the destination's entries; the key bucket's record goes. The caller
/// prices it `linear_fold` whenever the rule set in force is `vestRule`
/// 2, as the reference does, whether or not an entry moves. What the key
/// bucket held beyond its entries, unscheduled, moves with its balance and
/// enters at the destination's next settle (`Linear::schedule`).
///
/// [L] Linked folds, into a bucket a binding or merge links, are defined
/// for `vestRule` 1 only (7.4); the caller refuses them under `vestRule`
/// 2.
pub fn fold_entries(dst: &[VestEntry], src: &[VestEntry], forfeited: bool) -> Result<Vec<VestEntry>, Error> {
    if forfeited || src.is_empty() {
        return Ok(dst.to_vec());
    }
    merge_entries(dst, src)
}

/// Whether an own bucket's settle leaves it with nothing to do, so its
/// record goes (`settle_bucket`'s idle): no award, release, fees, forfeit or
/// charge (`charged`, what its payout charged), and nothing unvested.
pub fn own_idle(s: &BucketSettled, charged: u128) -> bool {
    s.award == 0 && s.released == 0 && s.fees == 0 && s.forfeited == 0 && charged == 0 && s.unvested == 0
}

// ------------------------------------------------------------ 7.4 next payout

/// Where an account is listed, for `next_payout`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListPlace {
    /// On the settle's list at `index` (its SettleAccount's).
    Settle { index: u32 },
    /// On the off-roster list at `index`, its OffRosterAccount's place
    /// less 1.
    OffRoster { index: u32 },
}

/// 7.4's next payout of an account (`settle.next_payout`): `day`, the day
/// the walk that pays its pending days can start or, off the roster, the
/// day the best-effort walk is expected to reach it; `last_day` the last day
/// that walk pays and `first_day` the first; and whether the day is an
/// estimate (`expected`, off the roster).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NextPayout {
    pub day: u32,
    pub first_day: u32,
    pub last_day: u32,
    pub expected: bool,
}

/// The best-effort walk's unit as `next_payout` prices its pace
/// (`settle.off_unit_estimate`): an account's turn, its own bucket paying
/// by a default route, and the closed form; 53,800 RU in rule version 1.
pub fn off_unit_estimate(p: &work::Prices) -> u64 {
    p.account() + p.settled() + p.mode_read() + p.credit() + p.closed_form()
}

/// `off_unit_estimate` under `vestRule` 2 (D181, the draft rules lines
/// 46923-46926): its VestEntries and the linear range in
/// place of the closed form, 59,500 RU in rule version 1.
pub fn off_unit_estimate_linear(p: &work::Prices) -> u64 {
    p.account() + p.settled() + p.mode_read() + p.credit() + p.vest_entries() + p.linear_range()
}

/// The accounts the best-effort walk takes a day, as `next_payout`
/// estimates it from state, in integers (`settle.off_roster_pace`):
/// `min(ceil(count / offRosterSettleDays), max(1, floor(slots x share /
/// unit)))`, and at least 1. `slots` is a day's slots (`DAY_MS / slotMs`),
/// `share` the walk's share of a block's system budget
/// (`off_roster_share`), `unit` `off_unit_estimate`'s.
pub fn off_roster_pace(count: u32, settle_days: u16, slots: u64, share: u64, unit: u64) -> u32 {
    let by_share = slots.saturating_mul(share).checked_div(unit).unwrap_or(0).max(1);
    let by_days = u64::from(count).div_ceil(u64::from(settle_days.max(1)));
    u32::try_from(by_days.min(by_share).max(1)).unwrap_or(u32::MAX)
}

/// 7.4's next payout of an account from state alone (`settle.next_payout`,
/// for the app; no rule reads it). It assumes the chain keeps up, a walk a
/// day, and the lists keep their lengths. A walk of days up to d starts on
/// day d + 1.
/// - On the settle's list: the walk under way when the account is in it,
///   its index at `next` or above and inside the walk's range (below
///   `walkEnd`, `settle._range_end`); else the next walk, of one day,
///   after the walk's last day. So an account listed while the walk runs,
///   outside its range, is paid by the next walk. Not an estimate.
/// - On the off-roster list, an estimate: the walk takes `left` more
///   accounts from `next` in this pass (`off`, OffRosterWalk's count, next
///   and left), then `pace` a day (`off_roster_pace`): the account's place
///   ahead of `next` gives the days, and one below `next` waits for the
///   next pass. Each unit pays through `finishedDay` as it stands then.
///
/// The first day is the day after its own bucket's last settled one
/// (`own_cycle`, its own Bucket's cycle), or the paying walk's first day
/// for a bucket with none. A past payout's day is the block that paid it,
/// which a node's index keeps; no rule holds it.
pub fn next_payout(
    c: &SettleCursor,
    place: ListPlace,
    own_cycle: Option<u32>,
    off: (u32, u32, u32),
    pace: u32,
) -> NextPayout {
    let under = c.under_way();
    let base = (if under { c.walk_last() } else { c.finished_day }).saturating_add(1);
    let (last, start, expected) = match place {
        ListPlace::Settle { index } if under && index >= c.next && index < c.range_end() => {
            (c.walk_last(), c.day, false)
        }
        ListPlace::Settle { .. } => (base, base, false),
        ListPlace::OffRoster { index } => {
            let (count, next, left) = off;
            let pace = pace.max(1);
            let days = if index >= next {
                let ahead = index - next;
                if ahead < left {
                    0
                } else {
                    1 + (ahead - left) / pace
                }
            } else {
                let rest = count.saturating_sub(next).saturating_sub(left);
                1 + rest.saturating_add(index) / pace
            };
            let last = c.finished_day.saturating_add(days);
            (last, last, true)
        }
    };
    let first = match own_cycle {
        Some(cy) if cy != 0 => cy.saturating_add(1),
        _ => start,
    };
    NextPayout { day: last.saturating_add(1), first_day: first.min(last), last_day: last, expected }
}

/// Whether a block at epoch `block_epoch`, with no settle under way and no
/// CurrencySwitch record (3.6), may start the settle of a day whose last
/// slot is at `last_slot_epoch`: no vote for that day can still be
/// included. The caller checks the two records.
pub fn may_start(block_epoch: u64, last_slot_epoch: u64, vote_inclusion_epochs: u64) -> bool {
    block_epoch >= last_slot_epoch.saturating_add(vote_inclusion_epochs)
}

// ------------------------------------------------------------ the cursor

/// The SettleCursor record, and the walk's last day.
///
/// Move 4's walk takes every day whose votes have closed, days `day` to
/// `last_day`, and the accounts listed by the end of its last day: the
/// indices below `walk_end`. `prev_day_end` and `day_end` are the list's
/// length at the end of the day before the latest block's day before, and
/// at the end of the day before (`day_boundary`). The three are prefixes of
/// the list, and a removal keeps each (`unlist`).
///
/// `last_day` is not in the record: it is SettleRange's `lastDay` for a
/// walk of more than one day, the cursor's `day` for a walk of one, and 0
/// between walks. The caller loads it with the record and writes
/// SettleRange from it (`begin`, `finish`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettleCursor {
    /// The last day whose settle has finished, 0 before the first.
    pub finished_day: u32,
    /// The walk's first day, 0 when none is under way.
    pub day: u32,
    /// The settle's list's length.
    pub accounts: u32,
    /// The walk's range: the indices below it.
    pub walk_end: u32,
    /// The accounts listed by the end of the day before the latest block's
    /// day before, and by the end of the day before.
    pub prev_day_end: u32,
    pub day_end: u32,
    /// The index of the walk's account.
    pub next: u32,
    /// 0 until the walk enters the account, then its buckets still to
    /// visit: the walk's bucket is at index `buckets_left - 1`.
    pub buckets_left: u32,
    /// The credits the account and the walk have left.
    pub credits_left: u16,
    pub day_credits_left: u32,
    /// The walk's account's incident step on the walk's first day, 0 for
    /// none: what the account's first unit read of its Incident (`enter`).
    /// Every unit of the account forfeits and excludes by it on that day,
    /// so an Incident write while the walk is inside the account, a
    /// class-S raise (8.5), changes none of its units' first day. A later
    /// day of the walk reads the Incident at the unit (7.2).
    pub step: u8,
    /// The walk's first day's four splits; each later day's are
    /// DaySplits'.
    pub proposer_issue: AwardSplit,
    pub voter_issue: AwardSplit,
    pub proposer_return: AwardSplit,
    pub voter_return: AwardSplit,
    /// The walk's last day: SettleRange's `lastDay`, or `day` for a walk of
    /// one day, 0 between walks. Not in the record. A value below `day`,
    /// as a cursor read without its SettleRange holds, reads as `day`: a
    /// walk of one day (`walk_last`).
    pub last_day: u32,
}

/// One of the settle's list's three ranges (`SettleCursor::into_range`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Range {
    /// The walk's, `walk_end`.
    Walk,
    /// `prev_day_end`.
    PrevDay,
    /// `day_end`.
    Day,
}

/// The ranges in the reference's order (`settle.RANGES`), which breaks
/// ties between equal ends.
const RANGES: [Range; 3] = [Range::Walk, Range::PrevDay, Range::Day];

impl SettleCursor {
    /// The next day to settle: `max(finishedDay + 1, issuanceStartDay)`.
    pub fn next_day(&self, issuance_start_day: u32) -> u32 {
        self.finished_day.saturating_add(1).max(issuance_start_day)
    }

    /// Whether a settle is under way.
    pub fn under_way(&self) -> bool {
        self.day != 0
    }

    fn end(&self, r: Range) -> u32 {
        match r {
            Range::Walk => self.walk_end,
            Range::PrevDay => self.prev_day_end,
            Range::Day => self.day_end,
        }
    }

    fn end_mut(&mut self, r: Range) -> &mut u32 {
        match r {
            Range::Walk => &mut self.walk_end,
            Range::PrevDay => &mut self.prev_day_end,
            Range::Day => &mut self.day_end,
        }
    }

    /// The walk's last day (`settle.walk_end`): `last_day`, at least `day`;
    /// 0 with no walk under way.
    pub fn walk_last(&self) -> u32 {
        if self.day != 0 {
            self.last_day.max(self.day)
        } else {
            0
        }
    }

    /// o, the first day whose settle has not started (7.2): the day after
    /// the walk under way, its last day, or after the last finished. Every
    /// period written starts on it or later (`Incident::with_period`).
    pub fn open_day(&self) -> u32 {
        (if self.day != 0 { self.walk_last() } else { self.finished_day }).saturating_add(1)
    }

    /// u, the first day whose settle has not finished (7.2): the walk's
    /// first day while one runs, or the day after the last finished; for an
    /// account whose own bucket has pending days, on the off-roster list or
    /// back from it, the first day that bucket has not settled when that is
    /// earlier (`own_cycle`, its own Bucket's cycle, `None` for none). A
    /// period that covers u or later joins a new write
    /// (`Incident::with_period`).
    pub fn unfinished_day(&self, own_cycle: Option<u32>) -> u32 {
        let u = if self.day != 0 { self.day } else { self.finished_day.saturating_add(1) };
        match own_cycle {
            Some(c) if c != 0 && c.saturating_add(1) < u => c + 1,
            _ => u,
        }
    }

    /// Whether `day`'s votes have closed (7.3): its walk is under way or
    /// has finished. A day before `issuance_start_day` never closes: after
    /// the switch to $6529 moves issuanceStartDay on, its votes still count
    /// for FFG and earn nothing (3.6, 8.3's check 2), as the reference's
    /// `settle.day_closed` reads it. A block whose VOTES holds a vote for a
    /// slot of a closed day is invalid, 0x0413 VOTE_DAY_CLOSED. chain-exec
    /// checks it after the block's settle start and chunks, so a walk that
    /// starts in the block closes its days for the block's own votes.
    pub fn day_closed(&self, day: u32, issuance_start_day: u32) -> bool {
        if day < issuance_start_day {
            return false;
        }
        day <= self.finished_day || (self.day != 0 && day <= self.walk_last())
    }

    /// The VOTES checks section 7 states (7.3), vote by vote in the
    /// block's order, each `(slot, day)` with the day of its slot: a vote
    /// for slot 0, the anchor's, which no committee holds (`VoteSlotZero`,
    /// 0x0414, field 1; 8.3's check 1 tests it before the window), then a
    /// vote for a day whose votes have closed
    /// (`VoteDayClosed`, 0x0413, `day_closed`). The first vote that fails
    /// decides the code. Run after the block's settle start and chunks, as
    /// `day_closed` says, with `issuance_start_day` the rule set's in force
    /// at the block; each window is `awards::VoteWindow`'s.
    ///
    /// A vote for a day before `issuance_start_day` passes these checks
    /// and earns nothing: no fee share, as the switch deleted its slot's
    /// FeeShare, and no KeyDay weight (7.3, 3.6). No function here encodes
    /// that. It is chain-exec's rule, applied at its block end, which
    /// leaves such votes out of `awards::block_end`'s votes and of the
    /// KeyDay weights, and chain-exec's test is its check. spec_settle's
    /// replay of `currencySwitchLog` skips them as chain-exec does; that
    /// log cannot tell, since the deletion removes day S - 1's KeyDays the
    /// block after.
    pub fn check_votes(&self, votes: &[(u64, u32)], issuance_start_day: u32) -> Result<(), Error> {
        for &(slot, day) in votes {
            if slot == 0 {
                return Err(Error::VoteSlotZero);
            }
            if self.day_closed(day, issuance_start_day) {
                return Err(Error::VoteDayClosed);
            }
        }
        Ok(())
    }

    /// The settle's list after `list_account` or `enroll` wrote `l` for an
    /// account: an account that joins makes the list one longer, at its
    /// end, outside every range (`list`). Refused, with nothing changed,
    /// when `l` was not made from this cursor's `accounts`
    /// (`InvalidRecord`).
    pub fn listed(&mut self, l: &Listed) -> Result<(), Error> {
        let ok = match l.joins_at {
            Some(i) => i == self.accounts && Some(l.accounts) == self.accounts.checked_add(1),
            None => l.accounts == self.accounts && l.settle_account.0 < self.accounts,
        };
        if !ok {
            return Err(Error::InvalidRecord);
        }
        self.accounts = l.accounts;
        Ok(())
    }

    /// An account joins the end of the settle's list (`_list_account`):
    /// its index. It is outside every range, so a walk under way does not
    /// take it, unless `into_range` brings it in.
    pub fn list(&mut self) -> Result<u32, Error> {
        let i = self.accounts;
        self.accounts = i.checked_add(1).ok_or(Error::InvalidRecord)?;
        Ok(i)
    }

    /// The walk's range's end. A legacy one-day walk (`begin_day`) stands
    /// for the whole list, however long it grows.
    fn range_end(&self) -> u32 {
        self.walk_end.min(self.accounts)
    }

    /// Whether the walk has an account to visit: a walk is under way and
    /// `next` is below its range's end.
    pub fn walking(&self) -> bool {
        self.under_way() && self.next < self.range_end()
    }

    /// Whether the walk under way has taken its range: the caller then
    /// calls `finish`.
    pub fn walk_done(&self) -> bool {
        self.under_way() && self.next >= self.range_end()
    }

    /// Whether the next unit is its account's first: the walk has an
    /// account and has not entered it. Only that unit reads the account's
    /// SettleAccount and Incident for `enter`.
    pub fn entering(&self) -> bool {
        self.walking() && self.buckets_left == 0
    }

    /// The walk of days `n` to `m` starts (7.5, `settle.start`), with
    /// `first` day n's start (`start_range`'s first): `next` 0,
    /// `bucketsLeft` and `creditsLeft` 0, the walk's credits,
    /// `maxSettleCredits` a day saturated at 2^32 - 1, and day n's four
    /// cuts. Its range is the accounts listed by the end of m: `dayEnd`
    /// when m is the day before the block's (`block_day`) or later, else
    /// `prevDayEnd`, which it also sets, so the ranges nest. The caller
    /// writes DaySplits for each later day and SettleRange when `m > n`.
    /// Refused, with nothing changed, while a walk is under way
    /// (`SettleUnderWay`), for an `n` other than
    /// `next_day(issuanceStartDay)`, an `m` below `n` or `first` not day
    /// n's (`InvalidRecord`): no day is skipped or settled twice (5.1). A
    /// walk with an empty range is done at once (`walk_done`).
    pub fn begin(
        &mut self,
        n: u32,
        m: u32,
        first: &DayStart,
        rules: &SettleRules,
        block_day: u32,
    ) -> Result<(), Error> {
        if self.under_way() {
            return Err(Error::SettleUnderWay);
        }
        if n != self.next_day(rules.issuance_start_day) || m < n || first.day != n {
            return Err(Error::InvalidRecord);
        }
        let we = if m.saturating_add(1) >= block_day { self.day_end } else { self.prev_day_end };
        let days = u64::from(m - n) + 1;
        let credits = (u64::from(rules.max_settle_credits) * days).min(u64::from(u32::MAX)) as u32;
        let s = &first.splits;
        *self = SettleCursor {
            day: n,
            walk_end: we,
            prev_day_end: we,
            next: 0,
            buckets_left: 0,
            credits_left: 0,
            day_credits_left: credits,
            step: 0,
            proposer_issue: s.proposer_issue,
            voter_issue: s.voter_issue,
            proposer_return: s.proposer_return,
            voter_return: s.voter_return,
            last_day: m,
            ..*self
        };
        Ok(())
    }

    /// 7.5's day boundary (`settle.day_boundary`): the first block of each
    /// day, the chain's first among them, before its sections run, sets
    /// `prevDayEnd` to `dayEnd` when the parent block is of the day before,
    /// else to the list's length, since no block listed an account since,
    /// and `dayEnd` to the list's length. `parent_day` is the parent block's
    /// day, `None` for the chain's first block. Returns whether the cursor
    /// changed.
    pub fn day_boundary(&mut self, parent_day: Option<u32>, block_day: u32) -> bool {
        if parent_day.is_some_and(|p| block_day <= p) {
            return false;
        }
        let prev = match parent_day {
            Some(p) if p.checked_add(1) == Some(block_day) => self.day_end,
            _ => self.accounts,
        };
        let before = *self;
        self.prev_day_end = prev;
        self.day_end = self.accounts;
        *self != before
    }

    /// An account leaves the settle's list, keeping its ranges
    /// (`settle._unlist`): the place it leaves, `index`, is filled from the
    /// inside out, the ranges taken by their ends from the smallest (ties
    /// in `RANGES`' order). Inside a range the place gets that range's last
    /// account, at its end - 1, whose end falls by one, and the place then
    /// left goes on to the next range out; a place outside them all gets
    /// the list's last account. So up to four accounts move, and none moves
    /// into a range it was listed after. Returns the moves in order, each
    /// `(from, to)`: the account at `from` takes place `to`; the list's
    /// last place then goes, and with it the leaving account's
    /// SettleAccount. Refused, with nothing changed, for an index past the
    /// list (`InvalidRecord`), and inside the walk's range for any account
    /// but the walk's (`next`): only the walk removes inside its range.
    pub fn unlist(&mut self, index: u32) -> Result<Vec<(u32, u32)>, Error> {
        let last = self.accounts.checked_sub(1).filter(|l| index <= *l).ok_or(Error::InvalidRecord)?;
        if self.under_way() && index < self.walk_end && index != self.next {
            return Err(Error::InvalidRecord);
        }
        let mut order = RANGES;
        order.sort_by_key(|r| self.end(*r));
        let (mut i, mut moves) = (index, Vec::new());
        for r in order {
            let end = self.end(r);
            if i < end {
                if i != end - 1 {
                    moves.push((end - 1, i));
                }
                i = end - 1;
                *self.end_mut(r) = i;
            }
        }
        if i != last {
            moves.push((last, i));
        }
        self.accounts = last;
        Ok(moves)
    }

    /// Listed account at `index` joins range `inner` and every range that
    /// must contain it (`settle._into_range`; 7.5 [L],
    /// the draft rules lines 47354-47362, vector `intoWalkTie`). The ranges
    /// nest, walkEnd <= prevDayEnd <= dayEnd <= the list's length, so those
    /// are `inner` and the ranges after it in `RANGES`, a tie included: a
    /// fold joining the walk's range when walkEnd equals dayEnd joins the
    /// day's too, and a late vote joining dayEnd's leaves an equal walkEnd
    /// as it is. They are taken by their ends from the largest, ties from
    /// the last in `RANGES`; at each, when the account is at or past the
    /// end, it trades places with the account at the end, and the end
    /// rises by one. The moved account stays in every range it was in,
    /// since the account joins each larger one first. Returns the swaps
    /// `(a, b)` in order, the accounts at places a and b trading places.
    pub fn into_range(&mut self, index: u32, inner: Range) -> Vec<(u32, u32)> {
        let at = |x: Range| RANGES.iter().position(|y| *y == x).unwrap_or(0);
        let mut order: Vec<Range> = RANGES[at(inner)..].to_vec();
        // Largest end first, ties from the last range: `sorted(..., key=(end,
        // index), reverse=True)` in the reference.
        order.sort_by_key(|r| core::cmp::Reverse((self.end(*r), at(*r))));
        let (mut i, mut swaps) = (index, Vec::new());
        for r in order {
            let e = self.end(r);
            if i >= e {
                if i != e {
                    swaps.push((i, e));
                    i = e;
                }
                *self.end_mut(r) = e + 1;
            }
        }
        swaps
    }

    /// A unit in the walk's account starts. The account's first
    /// (`entering`) sets `bucketsLeft` to `buckets`, its SettleAccount's
    /// count (its own bucket included), `creditsLeft` to
    /// `maxPayoutCredits`, and `step` to `incident_step(incident, day)` for
    /// the walk's first day, `incident` the account's Incident record (all
    /// zero when it has none). A later unit of the account reads neither:
    /// what it passes is ignored. Returns the index of the bucket to visit:
    /// `bucketsLeft - 1`, 0 the own bucket. Refused (`InvalidRecord`) when
    /// the walk has no account to visit, the account's list is empty, which
    /// no listed account's is, or the record's step is above 3.
    pub fn enter(&mut self, buckets: u32, incident: &Incident, rules: &SettleRules) -> Result<u32, Error> {
        if !self.walking() {
            return Err(Error::InvalidRecord);
        }
        if self.buckets_left == 0 {
            if buckets == 0 || incident.step > 3 {
                return Err(Error::InvalidRecord);
            }
            self.buckets_left = buckets;
            self.credits_left = rules.max_payout_credits;
            self.step = incident_step(incident, self.day)?;
        }
        Ok(self.buckets_left - 1)
    }

    /// The walk's bucket is done, settled or folded, with `credits` what
    /// its payout left (a fold's, unchanged). Refused, with nothing
    /// changed, when the walk is in no account (`InvalidRecord`): `enter`
    /// comes first.
    pub fn bucket_done(&mut self, credits: Credits) -> Result<(), Error> {
        if !self.walking() || self.buckets_left == 0 {
            return Err(Error::InvalidRecord);
        }
        self.buckets_left -= 1;
        self.credits_left = credits.account;
        self.day_credits_left = credits.day;
        Ok(())
    }

    /// The unit at index 0 closed the account: `creditsLeft` and `step` 0.
    /// When the account `left` the list, removed or gone to the off-roster
    /// list, the caller has already called `unlist(next)`, which shortened
    /// the list and its ranges and moved another account to `next`, so
    /// `next` stays; otherwise `next` rises by one. It deletes no Incident
    /// (7.2) and never finishes the walk: the caller asks `walk_done`.
    /// Refused, with nothing changed, when buckets of the account are left
    /// (`InvalidRecord`), or, for an account that did not leave, when no
    /// account is being walked.
    pub fn account_done(&mut self, left: bool) -> Result<(), Error> {
        if self.buckets_left != 0 || !self.under_way() || (!left && !self.walking()) {
            return Err(Error::InvalidRecord);
        }
        self.credits_left = 0;
        self.step = 0;
        if !left {
            self.next += 1;
        }
        Ok(())
    }

    /// The walk of days `day` to `last_day` finishes (`settle._finish`):
    /// `finishedDay` is its last day, and every other field of the walk is
    /// at rest, 0 and the splits zero; `accounts`, `prevDayEnd` and
    /// `dayEnd` keep their values. Returns `(n, m)`, the walk's days: the
    /// caller deletes AwardDay of each, DaySplits of each later one, and
    /// SettleRange, and tops up the off-roster walk
    /// (`OffRosterWalk::top_up`). Refused when no walk is under way or it
    /// has not taken its range (`InvalidRecord`). The Lean model's finish
    /// refuses while awards are left (AwardsLeft) instead; the two agree
    /// because every account with weight for a walked day is in that day's
    /// range (`into_range`), which the Lean side's SettleList model proves.
    pub fn finish(&mut self) -> Result<(u32, u32), Error> {
        if !self.walk_done() || self.buckets_left != 0 {
            return Err(Error::InvalidRecord);
        }
        let (n, m) = (self.day, self.walk_last());
        *self = SettleCursor {
            finished_day: m,
            accounts: self.accounts,
            prev_day_end: self.prev_day_end,
            day_end: self.day_end,
            ..SettleCursor::default()
        };
        Ok((n, m))
    }

    /// The credits the walk's account and the walk have left.
    pub fn credits(&self) -> Credits {
        Credits { account: self.credits_left, day: self.day_credits_left }
    }

    /// A walk of one day over the whole list, as the walks of a day each
    /// that the vectors compare against take it, and as this crate's
    /// earlier one-day models drive it: its range is the list however long
    /// it grows (`walk_end` `u32::MAX`, which no record holds), and it
    /// finishes as soon as it has nothing to walk. For tests only.
    #[cfg(any(test, feature = "test-values"))]
    pub fn begin_day(&mut self, day: u32, s: &Start, rules: &SettleRules) -> Result<(), Error> {
        let first = DayStart::from_start(day, s, 0);
        self.begin(day, day, &first, rules, day.saturating_add(1))?;
        self.walk_end = u32::MAX;
        if self.walk_done() {
            self.finish()?;
        }
        Ok(())
    }

    /// `account_done` for `begin_day`'s walk: a leaving account's place
    /// takes the list's last account, the list one shorter, and the walk
    /// finishes when it has passed the list's last account. For tests only.
    #[cfg(any(test, feature = "test-values"))]
    pub fn account_done_one_day(&mut self, left: bool) -> Result<(), Error> {
        if !self.walking() || self.buckets_left != 0 {
            return Err(Error::InvalidRecord);
        }
        if left {
            self.accounts -= 1;
        }
        self.account_done(left)?;
        if self.walk_done() {
            self.finish()?;
        }
        Ok(())
    }
}

/// What a unit does with the walk's bucket at the settle of `day` (7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitKind {
    /// A key bucket (a, K) that a's authorization no longer names, whose
    /// `lastDay` is below `day`, so it has no weight for the day. A step 2
    /// or 3 incident forfeits its `U` first (`fold`); its `U` and `Phi` then
    /// go where `fold_into` says, and it leaves the list with its Bucket
    /// record. No release, no payout.
    KeyFold,
    /// The own bucket of an account whose payout reaches another account:
    /// a bound address's principal, or the account 5.7 sends a MERGING or
    /// MERGED principal's credits to. It forfeits first as a fold does,
    /// and its `U` and `Phi` go to that account's own bucket, the account
    /// listed when it is not. Its Bucket record goes, so an account left
    /// with no other bucket leaves the list at this unit, even while an
    /// incident period covers a later day; its Incident record stays.
    OwnFold,
    /// 7.4 (`bucket_day`) and the payout: every other bucket.
    Settle,
}

/// The unit of bucket `key` (zero for the own bucket) at the settle of
/// `day`. For a key bucket, `named` is whether its account's authorization
/// names `key` at the unit's block and `last_day` its Bucket record's
/// `lastDay`; for the own bucket, `reaches_other` is whether the account's
/// payout reaches another account. A key bucket with weight for `day`
/// settles whoever names its key.
pub fn unit_kind(key: &B32, named: bool, last_day: u32, day: u32, reaches_other: bool) -> UnitKind {
    match *key == [0; 32] {
        false if !named && last_day < day => UnitKind::KeyFold,
        true if reaches_other => UnitKind::OwnFold,
        _ => UnitKind::Settle,
    }
}

/// What a fold moves (7.4, 7.5), forfeit first: on a step 2 or 3 incident
/// all of `U` joins FORFEIT_POOL; then what is left of `U`, and all of
/// `Phi`, go to the receiving bucket. A fold's forfeit shows in
/// FORFEIT_POOL alone: the folded bucket's record goes, and the receiving
/// bucket's counts only what it forfeits itself (7.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Folded {
    /// `F`, to FORFEIT_POOL.
    pub forfeited: u128,
    /// The `U` that moves.
    pub unvested: u128,
    /// The `Phi` that moves.
    pub fees: u128,
    /// FORFEIT_POOL after the fold: `P + F`.
    pub forfeit_pool: u128,
}

/// The fold of a bucket holding `unvested` and `fees`, under `incident`,
/// the walk's `SettleCursor.step` (0 for none), with FORFEIT_POOL at
/// `forfeit_pool`. Refused for a step above 3.
pub fn fold(unvested: u128, fees: u128, incident: u8, forfeit_pool: u128) -> Result<Folded, Error> {
    let forfeited = if forfeits(incident)? { unvested } else { 0 };
    Ok(Folded {
        forfeited,
        unvested: unvested - forfeited,
        fees,
        forfeit_pool: forfeit_pool.checked_add(forfeited).ok_or(Error::Overflow)?,
    })
}

// Move 4's fold (7.5): where a dropped key's bucket
// folds, on which day, and the exact fold's settles around the move.
mod fold;
pub use fold::{
    fold_into, fold_step, key_unit, linked_dest, linked_fold, linked_passed, own_fold, own_next_day, DestPrep,
    FoldInto, FoldPlan, KeyFold, KeyUnit, Passed, WalkAt,
};

// Move 4's leavers and off-roster list (7.5, 7.4's vestDust close).
mod off_roster;
pub use off_roster::{
    close_account, dust_closes, index_of, leave_record, listing_leaves_off_roster, off_credits, off_roster_share,
    off_unit, off_unit_may_start, own_unit, place_of, Close, OffMove, OffMoves, OffRosterWalk, OffUnit, OwnUnit,
};

/// Whether incident step `incident` (0 for none) forfeits: steps 2 and 3.
/// Refused for a step above 3.
fn forfeits(incident: u8) -> Result<bool, Error> {
    match incident {
        0 => Ok(false),
        s => Ok(IncidentStep::from_u8(s).ok_or(Error::InvalidRecord)?.forfeits()),
    }
}

/// Whether the account leaves the settle's list when its own bucket's unit
/// closes it: only its own bucket is left (`buckets` 1) and that has no
/// Bucket record.
pub fn account_leaves(buckets: u32, own_bucket_record: bool) -> bool {
    buckets == 1 && !own_bucket_record
}

// ------------------------------------------------------------ 7.2 incidents

/// `Incident[account]` (7.2, 8.5): the account's incident state, one
/// record however long its period. An absent record reads as all zero
/// (`Incident::default()`), and no record is ever deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Incident {
    /// The awards period, `from_day` to `to_day` at `step` 1, 2 or 3. With
    /// `step` 0 it covers no day.
    pub from_day: u32,
    pub to_day: u32,
    pub step: u8,
    /// 8.5's: the last day the roster fix leaves the account off (8.1),
    /// and the two latest days an incident of the account opened, 0 for
    /// none.
    pub excluded_until_day: u32,
    pub last_incident_day: u32,
    pub prev_incident_day: u32,
}

impl Incident {
    /// Whether its period covers `day`: `step` above 0 and `fromDay <= day
    /// <= toDay`.
    pub fn covers(&self, day: u32) -> bool {
        self.step != 0 && self.from_day <= day && day <= self.to_day
    }

    /// 7.2's write of an awards period (`from`, `to`, `step`) into this
    /// record, with `open` o, the first day whose settle has not started
    /// (`SettleCursor::open_day`), and `unfinished` u, the first whose
    /// settle has not finished (`SettleCursor::unfinished_day`). When this
    /// record's period covers u or later (`step` above 0 and `toDay` at u
    /// or later), the two become one, from the earlier start to the later
    /// end at the higher step; otherwise the new one replaces it. The other
    /// fields stay. So a period that covers the day under way keeps
    /// covering it, and one that does not never comes to: the settle's
    /// start and the account's walk read the same.
    /// Every write has `from` at o or later (8.5's opening, joining and
    /// raise, 5.7's move); one before it is refused, as is a step above 3.
    pub fn with_period(&self, open: u32, unfinished: u32, from: u32, to: u32, step: u8) -> Result<Incident, Error> {
        if step > 3 || self.step > 3 || from < open {
            return Err(Error::InvalidRecord);
        }
        Ok(if self.step != 0 && self.to_day >= unfinished {
            Incident {
                from_day: self.from_day.min(from),
                to_day: self.to_day.max(to),
                step: self.step.max(step),
                ..*self
            }
        } else {
            Incident { from_day: from, to_day: to, step, ..*self }
        })
    }
}

/// The step of an account's incident on `day`, its record `incident`: the
/// period's step when the period covers the day, else 0 (7.2). The
/// settle's start reads it for each KeyDay's account (`DayKey`), and the
/// account's first unit for its walk (`SettleCursor::enter`). Refused for a
/// step above 3, on any day, as `enter` and every write refuse one.
pub fn incident_step(incident: &Incident, day: u32) -> Result<u8, Error> {
    if incident.step > 3 {
        return Err(Error::InvalidRecord);
    }
    Ok(if incident.covers(day) { incident.step } else { 0 })
}

/// 5.7's incident move (8.5, "the exclusion follows the wallets"): a
/// wallet that moves from account g to account r carries g's incident
/// state. With `from` g's record, `to` r's, `open` o, the first day whose
/// settle has not started, and `unfinished` u, the record r takes:
/// - when g's step is above 0 and its `toDay` is o or later, `(max(fromDay,
///   o), toDay, step)` by `Incident::with_period`; otherwise no period;
/// - the later `excludedUntilDay` of the two;
/// - as `lastIncidentDay` and `prevIncidentDay`, the two latest distinct
///   days among both records' four, 0 counting as none.
///
/// g keeps its own. `None` when nothing is written: g has no record (all
/// zero), or r's would not change. The caller passes two different
/// accounts. Refused for a step above 3.
pub fn move_incident(from: &Incident, to: &Incident, open: u32, unfinished: u32) -> Result<Option<Incident>, Error> {
    if from.step > 3 || to.step > 3 {
        return Err(Error::InvalidRecord);
    }
    if *from == Incident::default() {
        return Ok(None);
    }
    let mut rec = *to;
    if from.step != 0 && from.to_day >= open {
        rec = rec.with_period(open, unfinished, from.from_day.max(open), from.to_day, from.step)?;
    }
    rec.excluded_until_day = to.excluded_until_day.max(from.excluded_until_day);
    let mut days: Vec<u32> =
        [to.last_incident_day, to.prev_incident_day, from.last_incident_day, from.prev_incident_day]
            .into_iter()
            .filter(|d| *d != 0)
            .collect();
    days.sort_unstable_by(|a, b| b.cmp(a));
    days.dedup();
    rec.last_incident_day = days.first().copied().unwrap_or(0);
    rec.prev_incident_day = days.get(1).copied().unwrap_or(0);
    Ok((rec != *to).then_some(rec))
}

// ------------------------------------------------------------ 7.4

/// What a bucket's unit reads: its balances when its unit runs, and its
/// key's KeyDay of the settle's day if it has one under this account. Its
/// account's incident step is the cursor's (`SettleCursor.step`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BucketIn {
    /// `U`, the bucket's UNVESTED balance.
    pub unvested: u128,
    /// `Phi`, its FEE_ACCRUAL balance.
    pub fees: u128,
    /// KeyDay's `(blocks, votes)`.
    pub key_day: Option<(u128, u128)>,
}

/// A bucket's day (7.4) and what it moves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BucketDay {
    /// `F`, forfeited to FORFEIT_POOL (steps 2 and 3).
    pub forfeited: u128,
    /// `R = release(U)`.
    pub released: u128,
    /// `Phi`, all of FEE_ACCRUAL, taken out.
    pub fees: u128,
    /// `A`, the key's award: `issued + returned`, 0 when excluded.
    pub award: u128,
    /// Its shares of `D_p` and `D_v`, added to `issued`.
    pub issued: u128,
    /// Its shares of `Q_p` and `Q_v`, taken from FORFEIT_POOL.
    pub returned: u128,
    /// `U` after the day.
    pub unvested: u128,
    /// FORFEIT_POOL after the day: `P + F - returned`.
    pub forfeit_pool: u128,
}

impl BucketDay {
    /// What the payout pays out: `R + Phi`.
    pub fn payout(&self) -> u128 {
        self.released + self.fees
    }

    /// Whether bucket `key`'s Bucket record is deleted after its day: only
    /// an own bucket with nothing to do loses it, with no award, release,
    /// fees or forfeit, no credit fee `charged` by its payout, and no
    /// unvested balance left (7.5). So an own bucket whose payout was only
    /// its account's claimable keeps the day's record when that payout
    /// paid credit fees. A key bucket keeps its record while it is listed,
    /// one with nothing to do too: it leaves only by its fold.
    pub fn idle(&self, key: &B32, charged: u128) -> bool {
        *key == [0; 32]
            && self.award == 0
            && self.released == 0
            && self.fees == 0
            && self.forfeited == 0
            && charged == 0
            && self.unvested == 0
    }
}

/// Bucket `key`'s day under the stored cuts of `c` and its account's step,
/// `c.step`, with FORFEIT_POOL at `forfeit_pool`: forfeit (steps 2 and 3),
/// release, fees, award (none when excluded), in 7.4's order. Refused for
/// an incident step above 3,
/// or a returned share the pool can't back, which no settle by the rules
/// reaches.
pub fn bucket_day(
    c: &SettleCursor,
    key: &B32,
    x: &BucketIn,
    forfeit_pool: u128,
    vesting: &Vesting,
) -> Result<BucketDay, Error> {
    // 7.4: the own bucket's award is 0; no KeyDay names it.
    if *key == [0; 32] && x.key_day.is_some() {
        return Err(Error::InvalidRecord);
    }
    let forfeited = if forfeits(c.step)? { x.unvested } else { 0 };
    let u = x.unvested - forfeited;
    let released = vesting.release(u);
    let u = u - released;
    let (mut issued, mut returned) = (0u128, 0u128);
    if let (Some((blocks, votes)), 0) = (x.key_day, c.step) {
        let add = |a: u128, b: u128| a.checked_add(b).ok_or(Error::Overflow);
        issued = add(share(&c.proposer_issue, key, blocks)?, share(&c.voter_issue, key, votes)?)?;
        returned = add(share(&c.proposer_return, key, blocks)?, share(&c.voter_return, key, votes)?)?;
    }
    let pool = forfeit_pool.checked_add(forfeited).ok_or(Error::Overflow)?;
    let forfeit_pool = pool.checked_sub(returned).ok_or(Error::ChunkUnbacked)?;
    let award = issued.checked_add(returned).ok_or(Error::Overflow)?;
    Ok(BucketDay {
        forfeited,
        released,
        fees: x.fees,
        award,
        issued,
        returned,
        unvested: u.checked_add(award).ok_or(Error::Overflow)?,
        forfeit_pool,
    })
}

// ------------------------------------------------------------ payouts

/// The credits left: the walk's account's of `maxPayoutCredits` and the
/// day's of `maxSettleCredits`. A counted credit takes one from both, and
/// the fewer of the two is what is left.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Credits {
    pub account: u16,
    pub day: u32,
}

impl Credits {
    pub fn left(&self) -> u32 {
        u32::from(self.account).min(self.day)
    }

    /// Takes `n` credits, or none when fewer than `n` are left.
    pub fn take(&mut self, n: u32) -> bool {
        if n > self.left() {
            return false;
        }
        self.account -= n as u16;
        self.day -= n;
        true
    }
}

/// Where one part of a payout goes under the credit fee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// A credit: it counts one and pays the fee, which joins FEE_POOL;
    /// `paid`, the rest, goes to the recipient, or to the account when it
    /// cannot pend or the recipient is merged into the account.
    Charged { paid: u128, fee: u128 },
    /// A part at or below the fee goes to the account itself, whole and
    /// uncharged: it makes no credit, counts nothing and reads nothing.
    ToAccount(u128),
}

/// A part `x` of a payout under `payoutCreditFee` `fee`. The account's own
/// credit, one per bucket at the end of its split, is not a part: it
/// counts nothing and pays no fee of its own.
pub fn credit_part(x: u128, fee: u128) -> Part {
    if x <= fee {
        Part::ToAccount(x)
    } else {
        Part::Charged { paid: x - fee, fee }
    }
}

// ------------------------------------------------------------ the lists

/// What listing an account writes (7.3): an account with no SettleAccount
/// record joins the end of the settle's list, with its own bucket at
/// index 0 of its own list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    /// `Some(i)` when the account joins: `SettleAccountAt[i]` names it.
    pub joins_at: Option<u32>,
    /// The account's SettleAccount: `(index, buckets)`.
    pub settle_account: (u32, u32),
    /// The settle list's length after.
    pub accounts: u32,
}

/// Lists an account, given the settle list's length and its SettleAccount
/// record if it has one. Refused past 2^32 accounts.
pub fn list_account(accounts: u32, settle_account: Option<(u32, u32)>) -> Result<Listed, Error> {
    Ok(match settle_account {
        Some(sa) => Listed { joins_at: None, settle_account: sa, accounts },
        None => Listed {
            joins_at: Some(accounts),
            settle_account: (accounts, 1),
            accounts: accounts.checked_add(1).ok_or(Error::InvalidRecord)?,
        },
    })
}

/// What enrolling a key bucket with no Bucket record writes (7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Enrolled {
    /// The account's listing, its SettleAccount counting the new bucket.
    pub listed: Listed,
    /// The bucket's index in its account's list, at least 1:
    /// `BucketAt[(account, i)]` names its keyId and its Bucket record holds
    /// it, with `lastDay` the day that enrolled it, never 0.
    pub bucket_index: u32,
}

/// A key bucket joins the end of its account's list, the account listed
/// first if it is not. Refused past 2^32 entries. The returned
/// SettleAccount is the record before any move: a caller that moves the
/// account between this and its write (7.5's `earlier_day`) must read it
/// again, as `chain_exec::awards::enroll_in` does.
pub fn enroll(accounts: u32, settle_account: Option<(u32, u32)>) -> Result<Enrolled, Error> {
    let mut listed = list_account(accounts, settle_account)?;
    let (index, buckets) = listed.settle_account;
    listed.settle_account = (index, buckets.checked_add(1).ok_or(Error::InvalidRecord)?);
    Ok(Enrolled { listed, bucket_index: buckets })
}

/// An entry at `index` leaves a list of `len` (a key bucket its account's,
/// an account the settle's): the last entry takes its place. Returns the
/// index of the entry that moves to `index`, `None` when the one leaving is
/// the last; the list is then `len - 1` long. A key bucket's index is at
/// least 1, since the own bucket never moves; the caller passes `min` 1
/// for those, 0 for accounts.
pub fn leave(index: u32, len: u32, min: u32) -> Result<Option<u32>, Error> {
    let last = len.checked_sub(1).filter(|l| min <= index && index <= *l).ok_or(Error::InvalidRecord)?;
    Ok((index != last).then_some(last))
}

// ------------------------------------------------------------ work

/// The settle's work (7.5), in RU at 2.1 ns per RU: from the system budget,
/// except the start.
///
/// Each price is its compute plus its reads (5.4; move
/// 4's rows, 7.5's table): rule version 1's at the cold read
/// price of 3,700 a read (the reference's `prices.from_reads`), rule set
/// L's at the 9 November 500 (the reference's `prices.L_PRICES`). Two rows
/// are compute alone, the same in both: a unit's further day's vesting
/// step and 7.4's closed form. `SettleRules::work` holds the rule set's.
///
/// **No other way to a table.** The two tables (`V1`, `L` below) are
/// private to this module. Outside it a table is reached only by its rule
/// set, `Prices::of(SettlePrices)`, which only this module's parent can
/// call and which `SettleRules::new` alone calls. `Prices`'s fields are
/// private too: no code outside this module builds a `Prices` by a struct
/// literal or changes one's price, so every `Prices` there is is one of the
/// two tables, whole. The tests name the tables as `Prices::V1` and
/// `Prices::L`, which exist only under `cfg(test)` or the `test-values`
/// feature. So code a rule set L path runs cannot price at rule version 1
/// by naming a table: it does not compile.
///
/// Assumption: the compiler holds this in every normal build, the one a
/// node ships. A build of test targets (`cargo test`, `clippy
/// --all-targets`) turns `test-values` on across its graph, as resolver 2
/// unifies a dev-dependency's features there, so non-test code that names
/// a table compiles in such a build; chain-tx's no_bare_prices scan is the
/// check there, and chain-tx's test_features_scope keeps every normal
/// dependency from turning `test-values` on.
///
/// Private fields, not `#[non_exhaustive]`: `non_exhaustive` stops a struct
/// literal in another crate only, while chain-econ's other modules could
/// still build one, and any code could change a field of a copy
/// (`p.fold = 0`) and price by it. Private fields stop both everywhere
/// outside this module; the getters keep every price readable.
pub mod work {
    use super::SettlePrices;

    /// 5.4's read price in rule version 1, and the 9 November basis. Code
    /// outside the price tables reads a rule set's prices (`Prices`), never
    /// these.
    const READ_RU: u64 = 3_700;
    const OLD_READ_RU: u64 = 500;

    /// A price of the 9 November basis rebuilt at rule version 1's read
    /// price: its reads, `(old - compute) / 500` of them, at 3,700, and its
    /// compute. For rule version 1's price tables only: this module's and
    /// `switch::work`'s, which no other code names (chain-tx's
    /// no_bare_prices holds `from_reads` to the tables).
    pub(crate) const fn from_reads(old: u64, compute: u64) -> u64 {
        assert!((old - compute) % OLD_READ_RU == 0, "a price of whole reads");
        compute + (old - compute) / OLD_READ_RU * READ_RU
    }

    /// The two compute rows, the same in both tables (7.5's table, draft D):
    /// a unit's further day of its walk, the vesting step (0.5 us measured,
    /// 240, priced at 500), and 7.4's closed form over two days or more,
    /// its products, at most 62 of 256 bits (`vesting::closed_ratio`).
    const DAY_VEST: u64 = 500;
    const CLOSED_FORM: u64 = 1_500;

    /// 7.4 under `vestRule` 2 (D181, the draft rules lines 47068-47086 at
    /// the reference): a VestEntries or ForfeitEntries read, priced at
    /// its largest value, 90 entries, 3,248 bytes (`linear::VEST_RECORD_BYTES`).
    /// 5.4's size step, 36 RU over the 87 bytes from 64 to 151, taken on to
    /// 3,248 bytes: `(1,597 + 268.9 x 4 + 36 x 3,184 / 87 + 333) / 0.84`,
    /// 5,146.6, rounded up to 5,200 (the reference's
    /// `prices.read_ru_of_size(3_248)`, `VEST_READ_RU`). It is a base price,
    /// as `READ_RU` is, since the switch's table reads it too. It is the
    /// spec's figure until measured [BENCH: a 3,248-byte record's cold
    /// read].
    pub(crate) const VEST_READ_RU: u64 = 5_200;

    /// The linear step's compute over at most 90 entries, the same in both
    /// tables (the reference's `WORK_VEST_COMPUTE`, `WORK_LINEAR_DAY` and
    /// `WORK_LINEAR_RANGE`): a unit's first day, 500; a further day taken
    /// one at a time, 1,000 in place of `DAY_VEST`; a run of days in one
    /// step, 1,500, the closed form's price.
    const VEST_COMPUTE: u64 = 500;
    const LINEAR_DAY: u64 = 1_000;
    const LINEAR_RANGE: u64 = 1_500;

    /// Rule version 1's table, at the cold read price. Private: reached
    /// only through `Prices::of(SettlePrices::V1)`.
    const V1: Prices = Prices {
        start_per_key: from_reads(3_000, 1_500),
        chunk: from_reads(2_500, 0),
        account: from_reads(2_000, 0),
        settled: from_reads(3_500, 500),
        fold: from_reads(4_000, 0),
        fold_linked: from_reads(4_500, 0),
        fold_passed: from_reads(500, 0),
        leave: from_reads(1_000, 0),
        day_vest: DAY_VEST,
        closed_form: CLOSED_FORM,
        day_keyday: from_reads(500, 0),
        range_day: from_reads(500, 0),
        off_block: from_reads(500, 0),
        mode_read: from_reads(500, 0),
        to_claimable: from_reads(500, 0),
        route_read: from_reads(500, 0),
        route_per_recipient: 130,
        credit: from_reads(1_500, 0),
        credit_pends: from_reads(2_500, 0),
        vest_entries: VEST_READ_RU + VEST_COMPUTE,
        pool_entries: VEST_READ_RU,
        linear_day: LINEAR_DAY,
        linear_range: LINEAR_RANGE,
    };

    /// Rule set L's table, the 9 November prices. Private: reached only
    /// through `Prices::of(SettlePrices::L)`.
    const L: Prices = Prices {
        start_per_key: 3_000,
        chunk: 2_500,
        account: 2_000,
        settled: 3_500,
        fold: 4_000,
        fold_linked: 4_500,
        fold_passed: 500,
        leave: 1_000,
        day_vest: DAY_VEST,
        closed_form: CLOSED_FORM,
        day_keyday: 500,
        range_day: 500,
        off_block: 500,
        mode_read: 500,
        to_claimable: 500,
        route_read: 500,
        route_per_recipient: 130,
        credit: 1_500,
        credit_pends: 2_500,
        vest_entries: 1_000,
        pool_entries: 500,
        linear_day: LINEAR_DAY,
        linear_range: LINEAR_RANGE,
    };

    /// The settle's prices in one rule set (7.5's table): always one of
    /// the two tables, whole. Read through the getters of the same names.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Prices {
        /// A key of the day, when the settle starts: its KeyDayAt, KeyDay
        /// and Incident reads and its part of the four splits (compute
        /// 1,500).
        start_per_key: u64,
        /// The settle in a block: the SettleCursor, FORFEIT_POOL, the
        /// currency's Asset, FEE_POOL and FeeShares reads, by the block's
        /// first unit; its later units use them.
        chunk: u64,
        /// An account's turn in a block: the walk starts it or resumes it.
        account: u64,
        /// A unit that settles a bucket: BucketAt, Bucket, the
        /// authorization that names its key, KeyDay and its two balances,
        /// and the vesting step (compute 500).
        settled: u64,
        /// A unit that folds a key bucket into its account's own bucket
        /// (7.5, every rule set): BucketAt, Bucket, the
        /// authorization naming its key, its two balances, the list's last
        /// entry it swaps with, and the own bucket's two balances.
        fold: u64,
        /// [L] A key bucket folded into the bucket of the key under the
        /// account a binding or merge links it to, or an own bucket folded
        /// into another account's: as `fold`, with the receiving bucket's
        /// Bucket and SettleAccount for its enrolment, up to two Principal
        /// records among them.
        fold_linked: u64,
        /// [L] And, the receiving bucket passed in the walk, the moved
        /// part's days settled at once: the receiving account's Incident;
        /// the closed form and one payout are priced on their own.
        fold_passed: u64,
        /// An account that has left the roster, its own bucket unsettled:
        /// its own Bucket record and its OffRosterAccount.
        leave: u64,
        /// A unit's further day of its walk: the vesting step (compute).
        day_vest: u64,
        /// 7.4's closed form over two days or more (compute).
        closed_form: u64,
        /// A key bucket's further day with keys: its KeyDay read.
        day_keyday: u64,
        /// Each further day of a walk, once a block: its DaySplits read, by
        /// the block's first unit.
        range_day: u64,
        /// The off-roster list, once a block its best-effort walk runs:
        /// OffRosterWalk.
        off_block: u64,
        /// A payout above 0: the AwardDelivery read of the account it
        /// reaches, and its CLAIMABLE balance when it goes to claimable
        /// (1.13).
        mode_read: u64,
        to_claimable: u64,
        /// A route read, plus each recipient its `current` and `next`
        /// hold; a credit, the account's own included, and more when it
        /// pends. Rule version 1 reads no route and makes no pending
        /// credit; its prices are the reference's all the same.
        route_read: u64,
        route_per_recipient: u64,
        credit: u64,
        credit_pends: u64,
        /// 7.4 under `vestRule` 2 (D181): a unit's read of its bucket's
        /// VestEntries and the linear step's compute on its first day,
        /// 5,700 in rule version 1 (the reference's `WORK_VEST_ENTRIES`).
        /// A fold reads both lists, twice this (`linear_fold`).
        vest_entries: u64,
        /// The settle's start's read of ForfeitEntries, once a walk
        /// reaches A, outside the system budget (`WORK_POOL_ENTRIES`).
        pool_entries: u64,
        /// Under `vestRule` 2, a unit's further day taken one at a time,
        /// in place of `day_vest`; and each day of the start's walk from A,
        /// the pool's day (`WORK_LINEAR_DAY`).
        linear_day: u64,
        /// Under `vestRule` 2, 7.4's linear range over two days or more,
        /// in place of `closed_form` (`WORK_LINEAR_RANGE`).
        linear_range: u64,
    }

    impl Prices {
        /// The table `p` names, by an exhaustive match: a new variant does
        /// not compile until it has its table. Visible to `daily` alone,
        /// where `SettleRules::new` is its one caller.
        pub(super) const fn of(p: SettlePrices) -> Prices {
            match p {
                SettlePrices::V1 => V1,
                SettlePrices::L => L,
            }
        }

        /// Rule version 1's table by name, for tests only: this crate's
        /// (`cfg(test)`) and those that turn on `test-values`, which only a
        /// dev-dependency does.
        #[cfg(any(test, feature = "test-values"))]
        pub const V1: Prices = Prices::of(SettlePrices::V1);
        /// Rule set L's table by name, for tests only, as `V1`.
        #[cfg(any(test, feature = "test-values"))]
        pub const L: Prices = Prices::of(SettlePrices::L);

        /// The fields' getters, each documented at its field.
        pub const fn start_per_key(&self) -> u64 {
            self.start_per_key
        }
        pub const fn chunk(&self) -> u64 {
            self.chunk
        }
        pub const fn account(&self) -> u64 {
            self.account
        }
        pub const fn settled(&self) -> u64 {
            self.settled
        }
        pub const fn fold(&self) -> u64 {
            self.fold
        }
        pub const fn fold_linked(&self) -> u64 {
            self.fold_linked
        }
        pub const fn fold_passed(&self) -> u64 {
            self.fold_passed
        }
        pub const fn leave(&self) -> u64 {
            self.leave
        }
        pub const fn day_vest(&self) -> u64 {
            self.day_vest
        }
        pub const fn closed_form(&self) -> u64 {
            self.closed_form
        }
        pub const fn day_keyday(&self) -> u64 {
            self.day_keyday
        }
        pub const fn range_day(&self) -> u64 {
            self.range_day
        }
        pub const fn off_block(&self) -> u64 {
            self.off_block
        }
        pub const fn mode_read(&self) -> u64 {
            self.mode_read
        }
        pub const fn to_claimable(&self) -> u64 {
            self.to_claimable
        }
        pub const fn route_read(&self) -> u64 {
            self.route_read
        }
        pub const fn route_per_recipient(&self) -> u64 {
            self.route_per_recipient
        }
        pub const fn credit(&self) -> u64 {
            self.credit
        }
        pub const fn credit_pends(&self) -> u64 {
            self.credit_pends
        }
        pub const fn vest_entries(&self) -> u64 {
            self.vest_entries
        }
        pub const fn pool_entries(&self) -> u64 {
            self.pool_entries
        }
        pub const fn linear_day(&self) -> u64 {
            self.linear_day
        }
        pub const fn linear_range(&self) -> u64 {
            self.linear_range
        }

        /// A fold under `vestRule` 2 reads both lists, the key bucket's and
        /// its destination's (the reference's `_move_entries`, `2 x
        /// WORK_VEST_ENTRIES`): 11,400 in rule version 1.
        pub const fn linear_fold(&self) -> u64 {
            2 * self.vest_entries
        }

        /// A unit's own price (7.5's table): `settled` for a
        /// bucket settled, `fold` for a key bucket's fold into its own
        /// bucket, `fold_linked` for an own bucket's fold into another
        /// account's. The block's first unit adds `chunk`, and the unit that
        /// starts an account's turn `account`.
        pub fn unit(&self, kind: super::UnitKind) -> u64 {
            match kind {
                super::UnitKind::Settle => self.settled,
                super::UnitKind::KeyFold => self.fold,
                super::UnitKind::OwnFold => self.fold_linked,
            }
        }

        /// A route read: `recipients` its `current` and `next` hold, `None`
        /// for no record.
        pub fn route(&self, recipients: Option<usize>) -> u64 {
            self.route_read + self.route_per_recipient * recipients.unwrap_or(0) as u64
        }
    }

    /// A wallet's incident move (5.7, `move_incident`): the two accounts'
    /// Incident reads, counted by every binding and unbinding, a merge's
    /// wallets, IDENTITY_CREATE's wallets and IDENTITY_LEAVE.
    pub const INCIDENT_MOVE: u64 = 1_000;
    /// The rate the prices assume: 2.1 ns per RU, in tenths of a ns.
    pub const NS_PER_RU_TENTHS: u64 = 21;

    /// Whether another unit starts in a block whose settle has run `units`
    /// for `used` RU: the first always, then only below the system budget
    /// and below `systemChunkItems` units.
    pub fn unit_may_start(units: u64, used: u64, budget: u64, chunk_items: u64) -> bool {
        units == 0 || (used < budget && units < chunk_items)
    }

    /// `ru` at 2.1 ns per RU, in ns.
    pub fn ns(ru: u64) -> u64 {
        ru.saturating_mul(NS_PER_RU_TENTHS) / 10
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::awards::split_largest_remainder;

    fn k(i: u8) -> B32 {
        [i; 32]
    }

    #[test]
    fn the_curve() {
        assert_eq!(day_issuance(0), R0);
        assert_eq!(day_issuance(PERIOD_DAYS), R0 >> 1);
        assert_eq!(day_issuance(TAIL_FROM_DAY), TAIL);
        assert_eq!(day_issuance(u32::MAX), TAIL);
        assert_eq!(issuance(10, 9, 0), Err(Error::BeforeIssuance));
        assert_eq!(issuance(10, 10, SUPPLY_CAP - 5), Ok(5));
        assert_eq!(issuance(10, 10, SUPPLY_CAP), Ok(0));
    }

    #[test]
    fn the_cut_gives_the_largest_remainder_split() {
        // Every amount and weights over a few totals: each key's share from
        // the cut equals its largest-remainder share.
        let keys = [k(3), k(1), k(7), k(2)];
        for total in [1u128, 3, 7, 10, 100] {
            for amount in [0u128, 1, 2, 5, 9, 99, 1_001] {
                for mask in 0..16u32 {
                    let mut weights: Vec<(B32, u128)> = Vec::new();
                    let mut sum = 0;
                    for (i, key) in keys.iter().enumerate() {
                        let w = (u128::from(mask >> i & 1) + i as u128) % (total + 1);
                        if sum + w <= total {
                            sum += w;
                            weights.push((*key, w));
                        }
                    }
                    let s = make_split(amount, &weights, total).unwrap();
                    let mut sorted = weights.clone();
                    sorted.sort();
                    let want = split_largest_remainder(amount, &sorted, total).unwrap();
                    for (key, w) in &weights {
                        let got = share(&s, key, *w).unwrap();
                        let lr = want.shares.get(key).copied().unwrap_or(0);
                        assert_eq!(got, lr, "{amount} {total} {weights:?}");
                    }
                }
            }
        }
        assert_eq!(make_split(5, &[(k(1), 3), (k(2), 3)], 5), Err(Error::WeightsAboveTotal));
    }

    /// `SettleRules::new`, the one way to settle rules: the settle's and
    /// the switch's tables its `SettlePrices` names, each rule set its own
    /// (rule version 1's settled unit 22,700 at the cold read price, rule
    /// set L's 3,500), and 3.2's rules on the values, whichever the
    /// prices.
    #[test]
    fn the_rules_take_their_rule_sets_prices() {
        let (v1, l) =
            (SettleRules::new(SettleValues::V1, SettlePrices::V1), SettleRules::new(SettleValues::V1, SettlePrices::L));
        let (v1, l) = (v1.unwrap(), l.unwrap());
        assert_eq!((v1.work(), l.work()), (work::Prices::V1, work::Prices::L));
        assert_eq!((v1.work().settled(), l.work().settled()), (22_700, 3_500));
        assert_eq!(
            (work::Prices::of(SettlePrices::V1), work::Prices::of(SettlePrices::L)),
            (work::Prices::V1, work::Prices::L)
        );
        // The switch's table of the same rule set (3.6): the step at 37,000
        // in rule version 1 and 5,000 under rule set L.
        use crate::switch::work::Prices as Switch;
        assert_eq!((v1.switch_work(), l.switch_work()), (Switch::V1, Switch::L));
        assert_eq!((v1.switch_work().switch(), l.switch_work().switch()), (37_000, 5_000));
        assert_eq!((Switch::of(SettlePrices::V1), Switch::of(SettlePrices::L)), (Switch::V1, Switch::L));
        // The values are the caller's, whichever the prices.
        assert_eq!(SettleRules { work: l.work, switch: l.switch, ..v1 }, l);
        // 3.2's rules: proposerShareBps at most 10,000, maxSettleCredits
        // at least maxPayoutCredits, payoutCreditFee at most the cap.
        for p in [SettlePrices::V1, SettlePrices::L] {
            let new = |v: SettleValues| SettleRules::new(v, p);
            assert!(new(SettleValues { proposer_share_bps: 10_000, ..SettleValues::V1 }).is_ok());
            assert_eq!(new(SettleValues { proposer_share_bps: 10_001, ..SettleValues::V1 }), Err(Error::InvalidShare));
            let few = SettleValues { max_settle_credits: 1_023, ..SettleValues::V1 };
            assert_eq!(new(few), Err(Error::InvalidRules("maxSettleCredits or payoutCreditFee")));
            assert!(new(SettleValues { max_settle_credits: 1_024, ..SettleValues::V1 }).is_ok());
            let fee = SettleValues { payout_credit_fee: SUPPLY_CAP + 1, ..SettleValues::V1 };
            assert_eq!(new(fee), Err(Error::InvalidRules("maxSettleCredits or payoutCreditFee")));
            assert!(new(SettleValues { payout_credit_fee: SUPPLY_CAP, ..SettleValues::V1 }).is_ok());
            // vestDust at least 1 (3.2, 7.4's reverse bound).
            let dust = |d: u128| SettleValues { vesting: Vesting::unchecked(91, d), ..SettleValues::V1 };
            assert_eq!(new(dust(0)), Err(Error::InvalidRules("vestDust zero")));
            assert!(new(dust(1)).is_ok());
            // offRosterSettleDays from 1 to 31, offRosterWorkBps from 1 to
            // 10,000 (7.5).
            let off = "offRosterSettleDays or offRosterWorkBps";
            for (days, ok) in [(0, false), (1, true), (31, true), (32, false)] {
                let v = SettleValues { off_roster_settle_days: days, ..SettleValues::V1 };
                assert_eq!(new(v).is_ok(), ok, "offRosterSettleDays {days}");
                if !ok {
                    assert_eq!(new(v), Err(Error::InvalidRules(off)));
                }
            }
            for (bps, ok) in [(0, false), (1, true), (10_000, true), (10_001, false)] {
                let v = SettleValues { off_roster_work_bps: bps, ..SettleValues::V1 };
                assert_eq!(new(v).is_ok(), ok, "offRosterWorkBps {bps}");
                if !ok {
                    assert_eq!(new(v), Err(Error::InvalidRules(off)));
                }
            }
        }
    }

    /// 7.5's [L] figures from rule set L's prices, the
    /// 9 November ones: the bound per bucket, and the days at the launch
    /// values, 13,796 keys, a system budget of 500,000 RU a block, each
    /// block's shared reads and a resumed turn (4,500), 2,880 slots and
    /// 16,384 counted credits.
    ///
    /// Two of the text's [L] figures do not follow from its own prices, and
    /// these come from the prices: the worst day without moves prices the
    /// key dropped on N - 1 at 4,500, a linked fold's, where draft D's
    /// L_PRICES gives a fold into the own bucket 4,000 (100,400 RU, not the
    /// text's 100,900); and the forced lag's moved-and-replaced key is
    /// 143,980 RU, as the text's own table has it, not the 144,980 beside
    /// it. The keys-that-move bullet's 64,160 reads both its 4,500 folds as
    /// linked ones (a binding's), and so does this.
    #[test]
    #[allow(non_snake_case)]
    fn the_settle_figures() {
        let p = work::Prices::L;
        let (SETTLED, FOLD, ACCOUNT, CHUNK, MODE_READ) = (p.settled(), p.fold(), p.account(), p.chunk(), p.mode_read());
        let (CREDIT, CREDIT_PENDS, LINKED) = (p.credit(), p.credit_pends(), p.fold_linked());
        let route_read = |r| p.route(r);
        // Routes at 3.2's ceiling, 58 recipients in each of current and
        // next; at the launch value of 32.
        let full = route_read(Some(2 * 58));
        assert_eq!((full, route_read(Some(64))), (15_580, 8_820));
        let key_bucket = SETTLED + MODE_READ + 2 * full + CREDIT;
        let own_by_default = SETTLED + MODE_READ + full + CREDIT;
        let no_route = SETTLED + MODE_READ + CREDIT;
        assert_eq!((key_bucket, own_by_default, no_route, FOLD, LINKED), (36_660, 21_080, 5_500, 4_000, 4_500));
        let counted = full + CREDIT + CREDIT_PENDS;
        assert_eq!(counted, 19_580);
        const KEYS: u64 = 13_796;
        const BUDGET: u64 = 500_000;
        const CREDITS: u64 = 16_384;
        let per_block = CHUNK + ACCOUNT;
        assert_eq!(per_block, 4_500);
        const SLOTS: u64 = 2_880;
        let blocks = |work: u64| work.div_ceil(BUDGET - per_block);
        let day = |work: u64| work + blocks(work) * per_block;
        // A share of the day's 1,440 million, in whole percent, rounded.
        let pct = |work: u64| (day(work) * 100 + SLOTS * BUDGET / 2) / (SLOTS * BUDGET);
        // The roster limit with no routes: 12,000 an account, 335 blocks,
        // 167.1 million, 11.6% of the day (by blocks).
        let empty_own = SETTLED;
        let plain = ACCOUNT + (SETTLED + MODE_READ + 2 * route_read(None) + CREDIT) + empty_own;
        assert_eq!(plain, 12_000);
        assert_eq!((blocks(KEYS * plain), day(KEYS * plain) / 100_000), (335, 1_670));
        assert_eq!(blocks(KEYS * plain) * 1_000 / SLOTS, 116);
        // Default routes at the ceiling: 804 blocks, 401.8 million, 28%.
        let ceiling = KEYS * (plain + full - route_read(None)) + CREDITS * CREDIT;
        assert_eq!((blocks(ceiling), day(ceiling) / 100_000, pct(ceiling)), (804, 4_017, 28));
        // The worst day without moves: the turn, the fold of the key
        // stopped on N - 1 into the own bucket, the key stopped on N paying
        // N's award and the key named for N + 1 its fees, each by full
        // routes, and the own bucket by its default route: 100,400 (the
        // text's 100,900 prices that fold at 4,500). With the credits it
        // lags: 3,443 blocks, 120%.
        let worst = ACCOUNT + FOLD + 2 * key_bucket + own_by_default;
        assert_eq!(worst, 100_400);
        assert_eq!((KEYS * worst, CREDITS * counted), (1_385_118_400, 320_798_720));
        let w = KEYS * worst + CREDITS * counted;
        assert_eq!((blocks(w), pct(w)), (3_443, 120));
        assert!(blocks(w) > SLOTS, "it lags");
        // It passes the day's 2,880 blocks from about 11,020 keys, and at
        // 3.2's ceiling of 32,000 keys it would take 248%.
        let lags = |n: u64| blocks(n * worst + CREDITS * counted) > SLOTS;
        assert!(lags(11_019) && !lags(11_018));
        assert_eq!(pct(32_000 * worst + CREDITS * counted), 248);
        // Every key moves, by a binding: the fold of the bucket it left the
        // day before and X's own bucket's fold into P's, both linked
        // (4,500), X's bucket paid to P as one credit, P's bucket by full
        // routes, two empty own buckets and three turns: 64,160 a key,
        // 885.2 million, 1,217 million with the credits and the blocks'
        // reads, 2,434 blocks, 85%; it does not lag.
        let moved = LINKED + no_route + key_bucket + LINKED + 2 * empty_own + 3 * ACCOUNT;
        assert_eq!(moved, 64_160);
        let m = KEYS * moved + CREDITS * counted;
        assert_eq!((KEYS * moved, blocks(m), day(m), pct(m)), (885_151_360, 2_434, 1_216_903_080, 85));
        // And replaced too: the two buckets of the day before fold into own
        // buckets (8,000) that then pay them by full routes (17,580 more
        // each), and the key named for N + 1 adds a settled key bucket:
        // 143,980 a key, 2,328 million, 4,657 blocks, 162%.
        let replaced = moved + 2 * FOLD + 2 * (own_by_default - empty_own) + key_bucket;
        assert_eq!(replaced, 143_980);
        let r = KEYS * replaced + CREDITS * counted;
        assert_eq!((blocks(r), day(r) / 1_000_000, pct(r)), (4_657, 2_328, 162));
        // Forcing a lag from the day with no routes: about 10,640 keys at
        // 100,400 (77% of the roster), about 7,130 at 143,980 (52%).
        let forced = |per: u64, n: u64| blocks(n * per + (KEYS - n) * plain + CREDITS * counted) > SLOTS;
        assert!(forced(worst, 10_642) && !forced(worst, 10_641));
        assert!(forced(replaced, 7_128) && !forced(replaced, 7_127));
        assert_eq!(((10_642 * 100 + KEYS / 2) / KEYS, (7_128 * 100 + KEYS / 2) / KEYS), (77, 52));
        // An account off the roster: its turn, its own bucket paying by a
        // default route at the ceiling and the closed form, about 24,580.
        assert_eq!(ACCOUNT + own_by_default + p.closed_form(), 24_580);
    }

    /// 7.5's rule version 1 figures at 5.4's cold read price (the network
    /// draft D): each unit its compute and 3,700 a read; a block's shared
    /// reads and a resumed turn, 33,300, against its budget of 2,000,000
    /// RU, 2,880 slots and 13,796 keys. Rule version 1 reads no route.
    #[test]
    fn the_settle_figures_in_rule_version_1() {
        let p = work::Prices::V1;
        assert_eq!(
            (p.start_per_key(), p.chunk(), p.account(), p.settled(), p.fold(), p.mode_read(), p.credit()),
            (12_600, 18_500, 14_800, 22_700, 29_600, 3_700, 11_100)
        );
        assert_eq!(
            (p.to_claimable(), p.route_read(), p.route_per_recipient(), p.credit_pends()),
            (3_700, 3_700, 130, 18_500)
        );
        assert_eq!(
            (p.fold_linked(), p.fold_passed(), p.leave(), p.day_vest(), p.closed_form()),
            (33_300, 3_700, 7_400, 500, 1_500)
        );
        assert_eq!((p.day_keyday(), p.range_day(), p.off_block()), (3_700, 3_700, 3_700));
        assert_eq!((p.route(None), p.route(Some(2))), (3_700, 3_960));
        const KEYS: u64 = 13_796;
        const BUDGET: u64 = 2_000_000;
        const SLOTS: u64 = 2_880;
        // The start: 173.8 million RU at the roster limit.
        assert_eq!(KEYS * p.start_per_key(), 173_829_600);
        // A bucket that pays: settled, the payout's read and its credit;
        // the largest unit. A fold 29,600, an empty own bucket 22,700.
        let pays = p.settled() + p.mode_read() + p.credit();
        assert_eq!((pays, p.fold(), p.settled()), (37_500, 29_600, 22_700));
        let per_block = p.chunk() + p.account();
        assert_eq!(per_block, 33_300);
        let blocks = |work: u64| work.div_ceil(BUDGET - per_block);
        // A share of the day's 2,880 blocks, in tenths of a percent, rounded.
        let share = |work: u64| (blocks(work) * 1_000 + SLOTS / 2) / SLOTS;
        // The roster limit, every key paying and its own bucket empty:
        // 75,000 an account, 1,034.7 million, 527 blocks, 18.3%.
        let plain = p.account() + pays + p.settled();
        assert_eq!((plain, KEYS * plain, blocks(KEYS * plain), share(KEYS * plain)), (75_000, 1_034_700_000, 527, 183));
        // Key churn, every key replaced every day: the turn, the key
        // stopped on N - 1 folding into its own bucket, the key stopped on N
        // paying, the own bucket paying what folded, and the closed form
        // for a rejoin's pending days: 120,900, 1,667.9 million, 849
        // blocks, 29.5%.
        let key_churn = p.account() + p.fold() + 2 * pays + p.closed_form();
        assert_eq!(key_churn, 120_900);
        assert_eq!((KEYS * key_churn, blocks(KEYS * key_churn), share(KEYS * key_churn)), (1_667_936_400, 849, 295));
        // Account churn, every seat to another account every day: the day
        // before's account (its turn, its key's fold, its leave unsettled)
        // and the day's (its turn, its key bucket paying and its own bucket
        // paying a rejoin's pending days by the closed form): 143,100,
        // 1,974.2 million, 1,004 blocks, 34.9%.
        let before = p.account() + p.fold() + p.leave();
        let today = p.account() + 2 * pays + p.closed_form();
        assert_eq!((before, today, before + today), (51_800, 91_300, 143_100));
        let churn = before + today;
        assert_eq!((KEYS * churn, blocks(KEYS * churn), share(KEYS * churn)), (1_974_207_600, 1_004, 349));
        // An account off the roster, a best-effort unit: its turn, its own
        // bucket paying and the closed form, 53,800. At offRosterWorkBps
        // 1,350 of every block's budget, about 14,450 a day.
        let off = p.account() + pays + p.closed_form();
        assert_eq!(off, 53_800);
        assert_eq!(SLOTS * (BUDGET * 1_350 / 10_000) / off, 14_453);
    }

    /// 3.6, 7.3 and 8.3's check 2: a day before `issuanceStartDay` never
    /// closes, whatever the cursor says. After the switch moves
    /// issuanceStartDay to S, the cursor has finished days before S, and a
    /// block of day S carrying votes for S - 1's last slots stays valid:
    /// those votes count for FFG and earn nothing. From S on, a day closes
    /// as before.
    #[test]
    fn a_day_before_issuance_never_closes() {
        let s = 20_772;
        let past = SettleCursor { finished_day: s + 3, ..SettleCursor::default() };
        let running = SettleCursor { finished_day: s - 5, day: s + 1, ..SettleCursor::default() };
        for c in [past, running] {
            assert!(!c.day_closed(s - 1, s) && !c.day_closed(1, s), "{c:?}: before S");
            assert!(c.day_closed(s, s), "{c:?}: S itself, which the cursor has reached");
            assert_eq!(c.check_votes(&[(11, s - 1), (12, s - 1)], s), Ok(()), "{c:?}");
            assert_eq!(c.check_votes(&[(11, s - 1), (13, s)], s), Err(Error::VoteDayClosed), "{c:?}");
            assert_eq!(c.check_votes(&[(0, s - 1)], s), Err(Error::VoteSlotZero), "{c:?}");
        }
        // A day of S on that the cursor has not reached is open.
        assert!(!past.day_closed(s + 4, s) && !running.day_closed(s + 2, s));
    }

    /// 7.5's start leaves out the keys an incident excludes: their weights
    /// count as absent in all four cuts. The walk zeroes a stepped bucket
    /// anyway, so the exclusion shows only in which recipient takes a
    /// cut's leftover unit. Q = release(14) = 14, its proposers' half 7, over
    /// 4 slots: with k2 (2 blocks) excluded, k1 (1 block) takes 1 r 3 and
    /// the absent row 5 r 1, so the one unit left is k1's; were k2 counted,
    /// k1's 1 r 3, k2's 3 r 2 and the absent row's 1 r 3 leave two units,
    /// the second the absent row's.
    #[test]
    fn the_start_leaves_out_an_excluded_key() {
        let rules = SettleRules::v1();
        let keys = |incident| {
            [
                DayKey { key_id: k(1), blocks: 1, votes: 0, incident: 0 },
                DayKey { key_id: k(2), blocks: 2, votes: 0, incident },
            ]
        };
        fn input(keys: &[DayKey]) -> StartIn<'_> {
            StartIn { day: 20_769, issued: 0, forfeit_pool: 14, slots: 4, vote_total: 0, keys }
        }
        let excluded = keys(2);
        let s = start(&rules, &input(&excluded)).unwrap();
        assert_eq!((s.returned, s.proposer_return.amount, s.proposer_return.total), (14, 7, 4));
        assert_eq!((s.proposer_return.cut_key, s.proposer_return.cut_remainder), (k(1), 3));
        assert_eq!(share(&s.proposer_return, &k(1), 1), Ok(2));
        let counted = keys(0);
        let c = start(&rules, &input(&counted)).unwrap();
        assert_eq!((c.proposer_return.cut_key, c.proposer_return.cut_remainder), (ABSENT, 3));
        assert_eq!((share(&c.proposer_return, &k(1), 1), share(&c.proposer_return, &k(2), 2)), (Ok(2), Ok(3)));
        // Every step above 0 excludes.
        for step in [1, 3] {
            let ks = keys(step);
            assert_eq!(start(&rules, &input(&ks)).unwrap().proposer_return, s.proposer_return, "{step}");
        }
    }

    proptest::proptest! {
        /// `start` is `start_with` over the schedule's `D`: over random
        /// days, issued totals up to the cap, pools, totals and keys, some
        /// excluded, the two give the same start. Some days fall before
        /// `issuanceStartDay` and some totals below the keys' weights, so
        /// the refusals, BeforeIssuance and WeightsAboveTotal, are among
        /// what they give.
        #[test]
        fn start_is_start_with_the_schedules_issuance(
            d in proptest::prop_oneof![proptest::strategy::Just(0u32), 0u32..12_000],
            issued in proptest::prop_oneof![
                proptest::strategy::Just(0u128),
                proptest::strategy::Just(SUPPLY_CAP - R0 / 2),
                proptest::strategy::Just(SUPPLY_CAP),
            ],
            pool in 0u128..1_000 * C,
            ks in proptest::collection::vec((1u8..9, 0u128..5, 0u128..200, 0u8..4), 0..5),
            extra in (0u128..4, 0u128..300),
            before in proptest::bool::weighted(0.2),
            short in proptest::bool::weighted(0.2),
        ) {
            let rules = SettleRules::v1();
            let mut keys: Vec<DayKey> = Vec::new();
            for (i, b, v, step) in ks {
                if !keys.iter().any(|x| x.key_id == k(i)) {
                    keys.push(DayKey { key_id: k(i), blocks: b, votes: v, incident: step });
                }
            }
            // A short total is one below the keys' weights, which an
            // excluded key's weight need not pass.
            let (blocks, votes) = (keys.iter().map(|x| x.blocks).sum::<u128>(), keys.iter().map(|x| x.votes).sum::<u128>());
            let (slots, vote_total) =
                if short { (blocks.saturating_sub(1), votes.saturating_sub(1)) } else { (blocks + extra.0, votes + extra.1) };
            let day = if before { rules.issuance_start_day - 1 - d % 3 } else { rules.issuance_start_day + d };
            let x = StartIn { day, issued, forfeit_pool: pool, slots, vote_total, keys: &keys };
            let via = issuance(rules.issuance_start_day, day, issued).and_then(|dd| start_with(&rules, dd, &x));
            proptest::prop_assert_eq!(start(&rules, &x), via);
            if before {
                proptest::prop_assert_eq!(start(&rules, &x), Err(Error::BeforeIssuance));
            } else {
                // The schedule's D before the cap gives the same: the cut
                // is start_with's too.
                proptest::prop_assert_eq!(start(&rules, &x), start_with(&rules, day_issuance(d), &x));
            }
        }
    }

    /// The start's refusals, `start` and `start_with` alike: a day before
    /// `issuanceStartDay`, which has no issuance (7.1), and a proposers' or
    /// voters' total below the earning keys' weights.
    #[test]
    fn the_start_refuses_a_day_before_issuance_and_a_short_total() {
        let rules = SettleRules::v1();
        let keys = [DayKey { key_id: k(1), blocks: 3, votes: 10, incident: 0 }];
        let x = StartIn {
            day: rules.issuance_start_day,
            issued: 0,
            forfeit_pool: 0,
            slots: 4,
            vote_total: 10,
            keys: &keys,
        };
        assert!(start(&rules, &x).is_ok());
        let early = StartIn { day: rules.issuance_start_day - 1, ..x };
        assert_eq!(start(&rules, &early), Err(Error::BeforeIssuance));
        for short in [StartIn { slots: 2, ..x }, StartIn { vote_total: 9, ..x }] {
            assert_eq!(start(&rules, &short), Err(Error::WeightsAboveTotal));
            assert_eq!(start_with(&rules, R0, &short), Err(Error::WeightsAboveTotal));
        }
        // An excluded key's weight counts in no half.
        let out = [DayKey { incident: 2, ..keys[0] }];
        assert!(start(&rules, &StartIn { slots: 2, keys: &out, ..x }).is_ok());
    }

    proptest::proptest! {
        /// `start_with` cuts the `D` it is given at what the supply cap
        /// leaves, whatever it is given.
        #[test]
        fn start_with_cuts_at_the_cap(d in 0u128..10 * R0, issued in 0u128..=SUPPLY_CAP) {
            let rules = SettleRules::v1();
            let x = StartIn { day: rules.issuance_start_day, issued, forfeit_pool: 0, slots: 0, vote_total: 0, keys: &[] };
            proptest::prop_assert_eq!(start_with(&rules, d, &x).map(|s| s.issuance), Ok(d.min(SUPPLY_CAP - issued)));
        }
    }

    #[test]
    fn a_bucket_day_and_the_cursor() {
        let rules = SettleRules::v1();
        assert_eq!(rules.check(), Ok(()));
        let keys = [
            DayKey { key_id: k(1), blocks: 1, votes: 60, incident: 0 },
            DayKey { key_id: k(2), blocks: 2, votes: 40, incident: 2 },
        ];
        let x = StartIn { day: 20_769, issued: 0, forfeit_pool: 0, slots: 4, vote_total: 100, keys: &keys };
        let s = start(&rules, &x).unwrap();
        // 12,600 a key in rule version 1, 3,000 under rule set L (5.4).
        assert_eq!((s.issuance, s.returned, s.work), (R0, 0, 25_200));
        let l = SettleRules::new(SettleValues::V1, SettlePrices::L).unwrap();
        assert_eq!(start(&l, &x).map(|s| s.work), Ok(6_000));
        let mut c = SettleCursor { accounts: 2, ..SettleCursor::default() };
        assert_eq!(c.next_day(rules.issuance_start_day), 20_769);
        // Before any account is entered, no bucket or account is done.
        let rest = SettleCursor { accounts: 2, ..SettleCursor::default() };
        assert_eq!({ c }.bucket_done(c.credits()), Err(Error::InvalidRecord));
        assert_eq!({ c }.account_done(false), Err(Error::InvalidRecord));
        assert_eq!(c, rest);
        // Only the next day starts: not one before, not one skipped ahead.
        for day in [20_768, 20_770] {
            assert_eq!({ c }.begin_day(day, &s, &rules), Err(Error::InvalidRecord), "{day}");
        }
        let after = SettleCursor { finished_day: 20_771, ..c };
        assert_eq!({ after }.begin_day(20_771, &s, &rules), Err(Error::InvalidRecord), "a day settled");
        c.begin_day(20_769, &s, &rules).unwrap();
        assert_eq!((c.next, c.buckets_left, c.day_credits_left), (0, 0, 16_384));
        // A settle under way is not started again.
        let mut again = c;
        assert_eq!(again.begin_day(20_770, &s, &rules), Err(Error::SettleUnderWay));
        assert_eq!(again, c);
        assert_eq!({ c }.bucket_done(c.credits()), Err(Error::InvalidRecord), "no account entered");
        // Key 1 takes a quarter of the proposers' half and 60% of the
        // voters'; key 2's account is excluded and forfeits.
        let one = bucket_day(&c, &k(1), &BucketIn { key_day: Some((1, 60)), ..BucketIn::default() }, 0, &rules.vesting)
            .unwrap();
        assert_eq!(one.award, R0 / 2 / 4 + R0 / 2 * 6 / 10);
        // Its step is the cursor's, which the account's first unit read.
        let stepped = SettleCursor { step: 2, ..c };
        let two =
            bucket_day(&stepped, &k(2), &BucketIn { unvested: 91, fees: 3, key_day: Some((2, 40)) }, 0, &rules.vesting)
                .unwrap();
        assert_eq!((two.award, two.forfeited, two.released, two.payout(), two.forfeit_pool), (0, 91, 0, 3, 91));
        let bad = SettleCursor { step: 4, ..c };
        assert_eq!(bucket_day(&bad, &k(2), &BucketIn::default(), 0, &rules.vesting), Err(Error::InvalidRecord));
        let own = [0; 32];
        assert!(!two.idle(&own, 0));
        let none = bucket_day(&c, &k(9), &BucketIn::default(), 0, &rules.vesting).unwrap();
        assert!(none.idle(&own, 0));
        // A key bucket keeps its record while it is listed, with nothing
        // to do too: it leaves only by its fold (7.5).
        assert!(!none.idle(&k(9), 0));
        // A payout that paid credit fees keeps the record: an own bucket
        // whose payout was only its account's claimable (7.5, 1.13).
        assert!(!none.idle(&own, 2_400_000_000_000_000));
        // The own bucket's award is 0 (7.4): a KeyDay given for it is
        // refused, not paid.
        let own = BucketIn { key_day: Some((1, 60)), ..BucketIn::default() };
        assert_eq!(bucket_day(&c, &[0; 32], &own, 0, &rules.vesting), Err(Error::InvalidRecord));
        // The walk: account 0's three buckets downward, its own last. No
        // Incident: step 0.
        let none = Incident::default();
        assert!(c.entering());
        assert_eq!(c.enter(3, &none, &rules), Ok(2));
        assert!(!c.entering());
        assert_eq!((c.credits_left, c.step), (1_024, 0));
        let mut credits = c.credits();
        assert!(credits.take(1_000) && !credits.take(25) && credits.take(24));
        c.bucket_done(credits).unwrap();
        assert_eq!({ c }.account_done(false), Err(Error::InvalidRecord), "buckets left");
        let late = Incident { from_day: 20_769, to_day: 20_769, step: 3, ..Incident::default() };
        assert_eq!(c.enter(3, &late, &rules), Ok(1), "inside the account, the count is the cursor's");
        assert_eq!(c.step, 0, "and so is the step: an Incident written mid-walk changes none of its units");
        c.bucket_done(c.credits()).unwrap();
        assert_eq!(c.enter(2, &none, &rules), Ok(0), "the own bucket");
        assert_eq!((c.credits_left, c.day_credits_left), (0, 16_384 - 1_024));
        c.bucket_done(c.credits()).unwrap();
        assert_eq!({ c }.bucket_done(c.credits()), Err(Error::InvalidRecord), "every bucket done");
        c.account_done_one_day(false).unwrap();
        assert_eq!((c.next, c.buckets_left, c.credits_left), (1, 0, 0));
        // Account 1, whose period covers the day at step 2, leaves the
        // list: the walk is past its end, and the settle finishes. Its
        // step goes with its turn.
        let two = Incident { from_day: 20_769, to_day: 20_798, step: 2, ..Incident::default() };
        assert_eq!(c.enter(1, &two, &rules), Ok(0));
        assert_eq!(c.step, 2);
        c.bucket_done(c.credits()).unwrap();
        assert!(account_leaves(1, false) && !account_leaves(1, true) && !account_leaves(2, false));
        c.account_done_one_day(true).unwrap();
        assert_eq!(c, SettleCursor { finished_day: 20_769, accounts: 1, ..SettleCursor::default() });
        assert_eq!(SettleCursor::default().enter(0, &none, &rules), Err(Error::InvalidRecord));
        // With no settle under way, or the walk past the list's end, there
        // is no account to enter.
        let idle = SettleCursor { accounts: 3, ..SettleCursor::default() };
        assert_eq!({ idle }.enter(2, &none, &rules), Err(Error::InvalidRecord));
        let done = SettleCursor {
            day: 20_769,
            accounts: 2,
            walk_end: 2,
            prev_day_end: 2,
            day_end: 2,
            next: 2,
            ..SettleCursor::default()
        };
        assert_eq!({ done }.enter(1, &none, &rules), Err(Error::InvalidRecord));
        let walking = SettleCursor {
            day: 20_769,
            accounts: 1,
            walk_end: 1,
            prev_day_end: 1,
            day_end: 1,
            ..SettleCursor::default()
        };
        let four = Incident { step: 4, ..two };
        assert_eq!({ walking }.enter(1, &four, &rules), Err(Error::InvalidRecord), "a step above 3");
        // The units: a key bucket folds once its key is no longer named
        // and it has no weight for the day; an own bucket once its payout
        // reaches another account.
        assert_eq!(unit_kind(&k(1), false, 20_768, 20_769, false), UnitKind::KeyFold);
        assert_eq!(unit_kind(&k(1), true, 20_768, 20_769, false), UnitKind::Settle, "a named key");
        assert_eq!(unit_kind(&k(1), false, 20_769, 20_769, false), UnitKind::Settle, "the day's weight");
        assert_eq!(unit_kind(&k(1), true, 20_768, 20_769, true), UnitKind::Settle, "a key bucket follows its key");
        assert_eq!(unit_kind(&[0; 32], false, 0, 20_769, false), UnitKind::Settle);
        assert_eq!(unit_kind(&[0; 32], true, 20_770, 20_769, true), UnitKind::OwnFold);
        // 7.5's table: a key bucket's fold into its own bucket
        // 29,600 ([L] 4,000), an own bucket's fold into another account's
        // 33,300 ([L] 4,500).
        let v1 = work::Prices::V1;
        assert_eq!(
            (v1.unit(UnitKind::Settle), v1.unit(UnitKind::KeyFold), v1.unit(UnitKind::OwnFold)),
            (22_700, 29_600, 33_300)
        );
        let l = work::Prices::L;
        assert_eq!(
            (l.unit(UnitKind::Settle), l.unit(UnitKind::KeyFold), l.unit(UnitKind::OwnFold)),
            (3_500, 4_000, 4_500)
        );
        // 7.5: another namer takes nothing; [L] the linked one
        // takes the bucket.
        assert_eq!(
            (fold_into(&k(1), None, &k(1)), fold_into(&k(1), Some(&k(2)), &k(1))),
            (Ok(FoldInto::Own), Ok(FoldInto::Own))
        );
        assert_eq!(fold_into(&k(1), Some(&k(2)), &k(2)), Ok(FoldInto::Linked(k(2))));
        assert_eq!(fold_into(&k(1), Some(&k(1)), &k(1)), Err(Error::InvalidRecord), "a named key does not fold");
        // A fold forfeits first, at steps 2 and 3 only, and moves the rest.
        for (step, f) in [(0u8, 0u128), (1, 0), (2, 91), (3, 91)] {
            let want = Folded { forfeited: f, unvested: 91 - f, fees: 3, forfeit_pool: 5 + f };
            assert_eq!(fold(91, 3, step, 5), Ok(want), "step {step}");
        }
        assert_eq!(fold(91, 3, 4, 5), Err(Error::InvalidRecord));
        assert_eq!(fold(2, 0, 2, u128::MAX - 1), Err(Error::Overflow));
        // With issuance from day 1, every day the cursor has reached is
        // closed.
        assert!(c.day_closed(20_769, 1) && c.day_closed(1, 1) && !c.day_closed(20_770, 1));
        // The VOTES checks, vote by vote: slot 0 first, its day closed or
        // not; then a closed day.
        assert_eq!(c.check_votes(&[(5, 20_770), (9, 20_770)], 1), Ok(()));
        assert_eq!(c.check_votes(&[(0, 20_769)], 1), Err(Error::VoteSlotZero));
        assert_eq!(c.check_votes(&[(5, 20_770), (0, 20_769)], 1), Err(Error::VoteSlotZero));
        assert_eq!(c.check_votes(&[(4, 20_769), (0, 20_769)], 1), Err(Error::VoteDayClosed));
        // A listing follows the list: one that joins makes it longer, a
        // listed account changes nothing; one made from another length is
        // refused.
        let mut lc = SettleCursor { accounts: 3, ..SettleCursor::default() };
        let joins = list_account(3, None).unwrap();
        lc.listed(&joins).unwrap();
        assert_eq!(lc.accounts, 4);
        assert_eq!(lc.listed(&joins), Err(Error::InvalidRecord), "made from 3 accounts");
        lc.listed(&list_account(4, Some((1, 2))).unwrap()).unwrap();
        assert_eq!(lc.accounts, 4);
        assert_eq!(lc.listed(&list_account(4, Some((4, 1))).unwrap()), Err(Error::InvalidRecord));
        lc.listed(&enroll(4, None).unwrap().listed).unwrap();
        assert_eq!(lc.accounts, 5);
        let mut open = SettleCursor { finished_day: 20_768, ..SettleCursor::default() };
        assert!(open.day_closed(20_768, 1) && !open.day_closed(20_769, 1));
        open.day = 20_769;
        assert!(open.day_closed(20_769, 1) && !open.day_closed(20_770, 1));
        // No account listed: the settle finishes as it starts.
        let mut empty = SettleCursor { finished_day: 20_768, ..SettleCursor::default() };
        empty.begin_day(20_769, &s, &rules).unwrap();
        assert_eq!(empty, SettleCursor { finished_day: 20_769, ..SettleCursor::default() });
        // Listing, enrollment and leaving.
        assert_eq!(list_account(3, None), Ok(Listed { joins_at: Some(3), settle_account: (3, 1), accounts: 4 }));
        assert_eq!(
            enroll(3, None),
            Ok(Enrolled { listed: Listed { joins_at: Some(3), settle_account: (3, 2), accounts: 4 }, bucket_index: 1 })
        );
        assert_eq!(
            enroll(3, Some((1, 2))),
            Ok(Enrolled { listed: Listed { joins_at: None, settle_account: (1, 3), accounts: 3 }, bucket_index: 2 })
        );
        assert_eq!(list_account(u32::MAX, None), Err(Error::InvalidRecord));
        assert_eq!(
            (leave(1, 3, 1), leave(2, 3, 1), leave(0, 3, 1)),
            (Ok(Some(2)), Ok(None), Err(Error::InvalidRecord))
        );
        assert_eq!((leave(0, 3, 0), leave(3, 3, 0)), (Ok(Some(2)), Err(Error::InvalidRecord)));
        assert_eq!(credit_part(10, 15), Part::ToAccount(10));
        assert_eq!(credit_part(15, 15), Part::ToAccount(15));
        assert_eq!(credit_part(16, 15), Part::Charged { paid: 1, fee: 15 });
        assert!(work::unit_may_start(0, u64::MAX, 0, 0));
        assert!(!work::unit_may_start(1, 100, 100, 1_024));
        assert_eq!(work::ns(500_000), 1_050_000);
    }

    /// 7.2's incident period: one record an account, which
    /// covers a day from `fromDay` to `toDay` at a step above 0; its
    /// writes, joined or replaced by whether the period still covers a day
    /// whose settle has not finished; and 5.7's move of a
    /// wallet's incident state.
    #[test]
    fn the_incident_period() {
        let n = 20_770;
        let none = Incident::default();
        assert_eq!((incident_step(&none, n), none.covers(n)), (Ok(0), false));
        let p = Incident { from_day: n, to_day: n + 29, step: 1, ..none };
        assert_eq!([n - 1, n, n + 29, n + 30].map(|d| incident_step(&p, d)), [Ok(0), Ok(1), Ok(1), Ok(0)]);
        // Step 0 covers no day, whatever its days.
        assert_eq!(incident_step(&Incident { step: 0, ..p }, n), Ok(0));
        assert!(p.covers(n) && !Incident { step: 0, ..p }.covers(n));
        // A step above 3 is refused, on a day its period covers or not, as
        // `enter` and every write refuse it.
        for d in [n, n + 30] {
            assert_eq!(incident_step(&Incident { step: 4, ..p }, d), Err(Error::InvalidRecord), "{d}");
        }
        // o, the first day whose settle has not started, and u, the first
        // whose settle has not finished: the same at rest, u = o - 1 while
        // a settle runs.
        let at_rest = SettleCursor { finished_day: n - 1, ..SettleCursor::default() };
        let running = SettleCursor { finished_day: n - 2, day: n - 1, ..SettleCursor::default() };
        assert_eq!((at_rest.open_day(), running.open_day()), (n, n));
        assert_eq!((at_rest.unfinished_day(None), running.unfinished_day(None)), (n, n - 1));
        // A write while the period still covers u or later joins it, at the
        // higher step; one after it ends replaces it.
        let x = Incident { excluded_until_day: n + 29, last_incident_day: n, ..p };
        let joined = x.with_period(n, n, n + 5, n + 400, 2).unwrap();
        assert_eq!((joined.from_day, joined.to_day, joined.step), (n, n + 400, 2));
        assert_eq!((joined.excluded_until_day, joined.last_incident_day), (n + 29, n), "the other fields stay");
        assert_eq!(x.with_period(n, n, n, n, 1).unwrap(), x, "a lower step inside keeps the higher");
        let later = x.with_period(n + 30, n + 30, n + 40, n + 40, 1).unwrap();
        assert_eq!((later.from_day, later.to_day, later.step), (n + 40, n + 40, 1), "replaced");
        assert_eq!(none.with_period(n, n, n, n, 3).map(|r| (r.from_day, r.to_day, r.step)), Ok((n, n, 3)));
        assert_eq!(none.with_period(n, n, n, n, 4), Err(Error::InvalidRecord));
        // draft A: while day n - 1's settle runs (u = n - 1, o = n), a
        // period ending on n - 1 joins the write, so it still covers the
        // day under way; once that settle has finished (u = n) it is
        // replaced. A write before o is none.
        let ends = Incident { from_day: n - 30, to_day: n - 1, step: 2, ..none };
        let (o, u) = (running.open_day(), running.unfinished_day(None));
        let j = ends.with_period(o, u, n, n + 29, 1).unwrap();
        assert_eq!((j.from_day, j.to_day, j.step), (n - 30, n + 29, 2));
        let r = ends.with_period(at_rest.open_day(), at_rest.unfinished_day(None), n, n + 29, 1).unwrap();
        assert_eq!((r.from_day, r.to_day, r.step), (n, n + 29, 1));
        assert_eq!(ends.with_period(o, u, n - 1, n + 29, 1), Err(Error::InvalidRecord));
        // The move: the receiving account takes the period from the open
        // day, the later exclusion, and the two latest distinct days.
        let g = Incident {
            from_day: n - 3,
            to_day: n + 26,
            step: 1,
            excluded_until_day: n + 26,
            last_incident_day: n - 3,
            prev_incident_day: n - 400,
        };
        let r = Incident { last_incident_day: n - 3, prev_incident_day: n - 700, ..none };
        let took = move_incident(&g, &r, n, n).unwrap().unwrap();
        assert_eq!(
            took,
            Incident {
                from_day: n,
                to_day: n + 26,
                step: 1,
                excluded_until_day: n + 26,
                last_incident_day: n - 3,
                prev_incident_day: n - 400,
            }
        );
        // Nothing from an account with no record, nor when nothing changes.
        assert_eq!(move_incident(&none, &r, n, n), Ok(None));
        assert_eq!(move_incident(&g, &took, n, n), Ok(None));
        // A period whose days have all started to settle does not move; the
        // ladder's days and the exclusion still do.
        let old = Incident { to_day: n - 1, ..g };
        let kept = move_incident(&old, &none, n, n).unwrap().unwrap();
        assert_eq!((kept.step, kept.excluded_until_day, kept.last_incident_day), (0, n + 26, n - 3));
        // fix7d's boundary: while day n - 1's settle runs (o = n, u = n -
        // 1), a period ending on n - 1 still covers u but no day whose
        // settle has not started, so it does not move: the giver's period
        // passes only when its toDay is o or later. r takes the ladder's
        // days and the exclusion alone.
        let running = move_incident(&old, &none, n, n - 1).unwrap().unwrap();
        assert_eq!(
            running,
            Incident { excluded_until_day: n + 26, last_incident_day: n - 3, prev_incident_day: n - 400, ..none }
        );
        assert_eq!(move_incident(&Incident { step: 4, ..g }, &none, n, n), Err(Error::InvalidRecord));
    }

    // ------------------------------------------------ move 4: E2 to E4

    /// One $fake6529 in base units.
    const C: u128 = crate::vesting::DUST;

    fn dk(i: u8, blocks: u128, votes: u128, incident: u8) -> DayKey {
        DayKey { key_id: k(i), blocks, votes, incident }
    }

    /// E2 (7.5, `settle.start`): a walk of three days starts as each day
    /// would alone, each day's D cut to what the cap leaves after the days
    /// before and each Q released from the pool they leave; an excluded
    /// key's weight is absent on its day.
    #[test]
    fn the_walk_starts_over_its_days() {
        let rules = SettleRules::v1();
        // Day 1 holds an excluded key, whose weight is absent: what it
        // would have taken stays out of the next days' D and Q.
        let (d1, d2, d3) =
            ([dk(1, 2, 60, 0), dk(2, 1, 30, 0), dk(4, 1, 10, 3)], [], [dk(1, 1, 10, 2), dk(3, 3, 30, 0)]);
        let days = [
            DayIn { day: 20_769, slots: 4, vote_total: 100, keys: &d1 },
            DayIn { day: 20_770, slots: 4, vote_total: 0, keys: &d2 },
            DayIn { day: 20_771, slots: 4, vote_total: 80, keys: &d3 },
        ];
        // Near the cap, so the third day's D is cut by what the first
        // two issued.
        let issued = SUPPLY_CAP - R0 - R0 / 2;
        let pool = 900 * C;
        let got = start_range(&rules, issued, pool, &days).unwrap();
        // The oracle: one day's start at a time, the issue and return
        // shares the keys take moved before the next day's.
        let (mut iss, mut p) = (issued, pool);
        for (d, g) in days.iter().zip(&got) {
            let x = StartIn {
                day: d.day,
                issued: iss,
                forfeit_pool: p,
                slots: d.slots,
                vote_total: d.vote_total,
                keys: d.keys,
            };
            let s = start(&rules, &x).unwrap();
            // The running values: Asset.issued and FORFEIT_POOL before the
            // day, and what its earning keys take of D and of Q, each share
            // counted here one key at a time.
            let (before, pool_before) = (iss, p);
            let (mut issue, mut back) = (0, 0);
            for key in d.keys.iter().filter(|k| k.incident == 0) {
                issue += share(&s.proposer_issue, &key.key_id, key.blocks).unwrap()
                    + share(&s.voter_issue, &key.key_id, key.votes).unwrap();
                back += share(&s.proposer_return, &key.key_id, key.blocks).unwrap()
                    + share(&s.voter_return, &key.key_id, key.votes).unwrap();
            }
            let want = DayStart {
                issued_before: before,
                pool_before,
                paid_issue: issue,
                paid_return: back,
                ..DayStart::from_start(d.day, &s, d.keys.len() as u32)
            };
            assert_eq!(*g, want, "day {}", d.day);
            (iss, p) = (iss + issue, p - back);
        }
        // An excluded key's weight is absent: day 1's issue leaves out key
        // 4's, so the day issues less than D, and the absent units are none
        // of what was paid.
        assert!(got[0].paid_issue < got[0].issuance, "day 1 issues {} of {}", got[0].paid_issue, got[0].issuance);
        assert_eq!(got[1].paid_issue, 0, "a day with no key issues nothing");
        assert_eq!(got[2].issued_before, got[1].issued_before + got[1].paid_issue);
        assert_eq!(got[2].pool_before, got[1].pool_before - got[1].paid_return);
        assert!(got[2].issuance < day_issuance(2), "the cap cuts day 3: {}", got[2].issuance);
        assert_eq!(got[1].splits.proposer_issue.total, 4, "a day with no key: the absent recipient takes it");
        assert_eq!((got[0].work, got[1].work, got[2].work), (37_800, 0, 25_200));
        // A pool exactly backing its day: Q = release(5) = 5, all of it to
        // the one key that holds every weight, so the pool ends at 0. A Q
        // past the pool, which no rule makes, is InvalidRecord.
        let all = [dk(1, 4, 100, 0)];
        let exact = start_range(&rules, 0, 5, &[DayIn { day: 20_769, slots: 4, vote_total: 100, keys: &all }]);
        assert_eq!(
            exact.map(|d| (d[0].returned, d[0].splits.proposer_return.amount + d[0].splits.voter_return.amount)),
            Ok((5, 5))
        );
        // The days are the walk's, in order.
        assert_eq!(start_range(&rules, 0, 0, &[]), Err(Error::InvalidRecord));
        assert_eq!(start_range(&rules, 0, 0, &[days[0], days[2]]), Err(Error::InvalidRecord));
        assert_eq!(start_range(&rules, 0, 0, &[days[1], days[0]]), Err(Error::InvalidRecord));
    }

    /// E3 (7.5, `settle.start` and `day_boundary`): a walk's range is the
    /// accounts listed by the end of its last day, dayEnd when that is the
    /// day before the block's, else prevDayEnd, which the start also sets;
    /// its credits are maxSettleCredits a day, saturated; it finishes with
    /// its days, keeping the list's ends.
    #[test]
    fn the_walks_range_and_its_day_boundary() {
        let rules = SettleRules::v1();
        let s = start_range(&rules, 0, 0, &[DayIn { day: 20_769, slots: 4, vote_total: 0, keys: &[] }]).unwrap();
        let mut c =
            SettleCursor { finished_day: 20_768, accounts: 9, prev_day_end: 5, day_end: 7, ..SettleCursor::default() };
        // A walk to 20,770 started on 20,771: dayEnd's 7.
        let mut a = c;
        a.begin(20_769, 20_770, &s[0], &rules, 20_771).unwrap();
        assert_eq!((a.walk_end, a.prev_day_end, a.day_end, a.last_day, a.walk_last()), (7, 7, 7, 20_770, 20_770));
        assert_eq!(a.day_credits_left, 2 * 16_384);
        // A walk to 20,769 started on 20,771, two days back: prevDayEnd's 5.
        let mut b = c;
        b.begin(20_769, 20_769, &s[0], &rules, 20_771).unwrap();
        assert_eq!((b.walk_end, b.prev_day_end, b.day_end, b.walk_last()), (5, 5, 7, 20_769));
        // The days' credits saturate at 2^32 - 1.
        let wide = SettleRules { max_settle_credits: u32::MAX / 2 + 1, ..rules };
        let mut w = c;
        w.begin(20_769, 20_770, &s[0], &wide, 20_771).unwrap();
        assert_eq!(w.day_credits_left, u32::MAX);
        // Refused: a range ending before its start, a start not the next
        // day's, the start of another day, a walk under way.
        assert_eq!({ c }.begin(20_769, 20_768, &s[0], &rules, 20_771), Err(Error::InvalidRecord));
        assert_eq!({ c }.begin(20_770, 20_770, &s[0], &rules, 20_771), Err(Error::InvalidRecord));
        let other = DayStart { day: 20_770, ..s[0] };
        assert_eq!({ c }.begin(20_769, 20_770, &other, &rules, 20_771), Err(Error::InvalidRecord));
        assert_eq!({ a }.begin(20_771, 20_771, &s[0], &rules, 20_772), Err(Error::SettleUnderWay));
        // o, u and day_closed take the walk's last day.
        assert_eq!((a.open_day(), a.unfinished_day(None), a.unfinished_day(Some(20_760))), (20_771, 20_769, 20_761));
        assert_eq!((a.unfinished_day(Some(0)), a.unfinished_day(Some(20_769))), (20_769, 20_769));
        assert!(a.day_closed(20_770, 20_769) && !a.day_closed(20_771, 20_769));
        // A cursor read without its SettleRange is a walk of one day.
        let one = SettleCursor { last_day: 0, ..a };
        assert_eq!((one.walk_last(), one.open_day()), (20_769, 20_770));
        // The walk takes its range, then finishes: finishedDay its last day,
        // the list and its two day ends kept.
        a.next = 7;
        assert!(a.walk_done() && !a.walking());
        assert_eq!(a.finish(), Ok((20_769, 20_770)));
        assert_eq!(
            a,
            SettleCursor { finished_day: 20_770, accounts: 9, prev_day_end: 7, day_end: 7, ..SettleCursor::default() }
        );
        assert_eq!(a.finish(), Err(Error::InvalidRecord), "no walk under way");
        // The day boundary: the first block of a day marks the day before's
        // end; a day after a gap has nothing listed since the day before
        // the gap's end, so both take the list's length.
        assert!(!c.day_boundary(Some(20_770), 20_770), "not the day's first block");
        assert!(c.day_boundary(Some(20_769), 20_770));
        assert_eq!((c.prev_day_end, c.day_end), (7, 9));
        c.accounts = 11;
        assert!(c.day_boundary(Some(20_770), 20_773));
        assert_eq!((c.prev_day_end, c.day_end), (11, 11));
        let mut first = SettleCursor { accounts: 2, ..SettleCursor::default() };
        assert!(first.day_boundary(None, 20_769), "the chain's first block");
        assert_eq!((first.prev_day_end, first.day_end), (2, 2));
        assert!(!first.day_boundary(Some(20_768), 20_769), "nothing changed");
    }

    /// E3 (7.5, `settle._unlist`): vector walkRange's seven removals, each
    /// filling the place from the inside out and keeping every range.
    #[test]
    fn a_removal_keeps_the_ranges() {
        let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let cases = v["7"]["walkRange"]["unlist"].as_array().unwrap();
        assert_eq!(cases.len(), 7);
        let n = |x: &serde_json::Value| x.as_u64().unwrap() as u32;
        let names = |x: &serde_json::Value| {
            x.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect::<Vec<_>>()
        };
        let mut most = 0;
        for c in cases {
            let at = c["name"].as_str().unwrap();
            let mut list = names(&c["before"]);
            let e = &c["endsBefore"];
            let mut cur = SettleCursor {
                day: n(&c["day"]),
                accounts: list.len() as u32,
                walk_end: n(&e["walkEnd"]),
                prev_day_end: n(&e["prevDayEnd"]),
                day_end: n(&e["dayEnd"]),
                next: n(&c["next"]),
                ..SettleCursor::default()
            };
            let gone = c["removed"].as_str().unwrap();
            let i = list.iter().position(|x| x == gone).unwrap() as u32;
            let moves = cur.unlist(i).unwrap();
            for (from, to) in &moves {
                list[*to as usize] = list[*from as usize].clone();
            }
            list.pop();
            most = most.max(moves.len());
            assert_eq!(list, names(&c["after"]), "{at}");
            let ea = &c["endsAfter"];
            assert_eq!(
                (cur.walk_end, cur.prev_day_end, cur.day_end),
                (n(&ea["walkEnd"]), n(&ea["prevDayEnd"]), n(&ea["dayEnd"])),
                "{at}"
            );
            assert_eq!(cur.accounts, list.len() as u32, "{at}");
        }
        assert_eq!(most, 4, "up to four moves");
        // Only the walk removes inside its range, the account it is at.
        let mut w = SettleCursor {
            day: 20_769,
            accounts: 5,
            walk_end: 3,
            prev_day_end: 3,
            day_end: 3,
            next: 1,
            ..SettleCursor::default()
        };
        assert_eq!({ w }.unlist(0), Err(Error::InvalidRecord));
        assert_eq!({ w }.unlist(5), Err(Error::InvalidRecord), "past the list");
        assert!(w.unlist(3).is_ok(), "outside the range");
    }

    /// E3 (7.5, `settle._into_range`): an account joins a range and every
    /// range past it, trading places with each end's account, the moved
    /// account staying in each range it was in.
    #[test]
    fn an_account_joins_the_ranges() {
        let mut list: Vec<u32> = (0..8).collect();
        let mut c = SettleCursor {
            day: 20_769,
            accounts: 8,
            walk_end: 2,
            prev_day_end: 3,
            day_end: 5,
            ..SettleCursor::default()
        };
        // Account 6, listed after every range, joins the walk's: it takes
        // place 5 (dayEnd's end), then 3, then 2, each end one higher.
        let swaps = c.into_range(6, Range::Walk);
        for (a, b) in &swaps {
            list.swap(*a as usize, *b as usize);
        }
        assert_eq!(swaps, [(6, 5), (5, 3), (3, 2)]);
        assert_eq!((c.walk_end, c.prev_day_end, c.day_end), (3, 4, 6));
        assert_eq!(list, [0, 1, 6, 2, 4, 3, 5, 7]);
        // Each account is still in every range it was in: 0 and 1 the
        // walk's, 0 to 2 the day before's, 0 to 4 the day's; and 6 in all.
        assert!([0, 1, 6].iter().all(|a| list[..3].contains(a)));
        assert!([0, 1, 2].iter().all(|a| list[..4].contains(a)));
        assert!([0, 1, 2, 3, 4].iter().all(|a| list[..6].contains(a)));
        // One inside the day's range joining it again changes nothing.
        assert_eq!(c.into_range(1, Range::Day), Vec::<(u32, u32)>::new());
        assert_eq!((c.walk_end, c.prev_day_end, c.day_end), (3, 4, 6));
        // At an end itself: no swap, the end rises.
        let mut d = SettleCursor { accounts: 4, prev_day_end: 2, day_end: 2, ..SettleCursor::default() };
        assert_eq!(d.into_range(2, Range::Day), Vec::<(u32, u32)>::new());
        assert_eq!((d.prev_day_end, d.day_end), (2, 3), "only the day's range: prevDayEnd ties and stays");
        // A new account joins the list's end, outside every range.
        assert_eq!(d.list(), Ok(4));
        assert_eq!((d.accounts, d.day_end), (5, 3));
    }

    /// 7.5 [L] (the draft rules lines 47354-47362, vector
    /// `intoWalkTie`): a join raises the range it joins and every range
    /// that must contain it, a tie included, so the ends keep nesting,
    /// walkEnd <= prevDayEnd <= dayEnd <= the list's length.
    #[test]
    fn a_join_raises_every_range_that_must_contain_it_ties_included() {
        let nested = |c: &SettleCursor| c.walk_end <= c.prev_day_end && c.prev_day_end <= c.day_end;
        let ends = |c: &SettleCursor| (c.walk_end, c.prev_day_end, c.day_end);
        // A fold into the walk's range when every end is tied at 3: account
        // 4 takes place 3 and all three ends rise, dayEnd too.
        let tied = SettleCursor { accounts: 5, walk_end: 3, prev_day_end: 3, day_end: 3, ..SettleCursor::default() };
        let mut c = tied;
        assert_eq!(c.into_range(4, Range::Walk), [(4, 3)]);
        assert_eq!(ends(&c), (4, 4, 4));
        assert!(nested(&c));
        // walkEnd tied with prevDayEnd alone, below dayEnd: account 5 takes
        // dayEnd's end, then the tied ends' place, and both rise.
        let mut c = SettleCursor { accounts: 6, walk_end: 2, prev_day_end: 2, day_end: 4, ..SettleCursor::default() };
        assert_eq!(c.into_range(5, Range::Walk), [(5, 4), (4, 2)]);
        assert_eq!(ends(&c), (3, 3, 5));
        assert!(nested(&c));
        // A late vote's join of dayEnd's range leaves an equal walkEnd and
        // prevDayEnd as they are: they need not contain it.
        let mut c = tied;
        assert_eq!(c.into_range(4, Range::Day), [(4, 3)]);
        assert_eq!(ends(&c), (3, 3, 4));
        assert!(nested(&c));
        // One already inside every range: nothing moves.
        let mut c = tied;
        assert_eq!(c.into_range(1, Range::Walk), Vec::<(u32, u32)>::new());
        assert_eq!(ends(&c), (3, 3, 3));
    }

    /// The day-by-day oracle for a bucket's days: 7.4's steps one day at a
    /// time, the closed form left out, the step each day as `settle_days`
    /// reads it.
    fn by_day(v: &Vesting, b: &BucketDays<'_>) -> (u128, u128, u128, u128, u128, u128) {
        let (mut u, mut pool) = (b.unvested, b.forfeit_pool);
        let (mut released, mut forfeited, mut award, mut issued) = (0, 0, 0, 0);
        for d in b.first..=b.last {
            let step = match b.held_step {
                Some(s) if d == b.walk_first => s,
                _ => incident_step(&b.incident, d).unwrap(),
            };
            let f = if matches!(step, 2 | 3) { u } else { 0 };
            u -= f;
            pool += f;
            let r = v.release(u);
            u -= r;
            if let (Some(a), Some(key), 0) = (b.awards.iter().find(|a| a.day == d), b.key, step) {
                if let Some((bl, vo)) = a.key_day {
                    let ip = share(&a.splits.proposer_issue, &key, bl).unwrap()
                        + share(&a.splits.voter_issue, &key, vo).unwrap();
                    let rp = share(&a.splits.proposer_return, &key, bl).unwrap()
                        + share(&a.splits.voter_return, &key, vo).unwrap();
                    pool -= rp;
                    u += ip + rp;
                    award += ip + rp;
                    issued += ip;
                }
            }
            released += r;
            forfeited += f;
        }
        (released, forfeited, award, issued, u, pool)
    }

    fn splits(amount: u128) -> Splits {
        let w = [(k(1), 3u128), (k(2), 1)];
        let one = make_split(amount, &w, 4).unwrap();
        Splits {
            proposer_issue: one,
            voter_issue: one,
            proposer_return: make_split(amount / 10, &w, 4).unwrap(),
            voter_return: one,
        }
    }

    /// E4 (7.4, 7.5, `settle.settle_bucket`): a key bucket's award days one
    /// at a time, then the no-award days in one step, against the daily
    /// steps: exact over the award days and a single no-award day, and
    /// within 7.4's bound over a run; its work's extras; and an own
    /// bucket's pending days, all by the closed form.
    #[test]
    fn a_buckets_days() {
        let v = Vesting::V1;
        let p = work::Prices::V1;
        let (s1, s2) = (splits(800 * C), splits(400 * C));
        let awards = [
            DayAward { day: 20_770, key_day: Some((2, 2)), splits: &s1, has_keys: true },
            DayAward { day: 20_771, key_day: None, splits: &s2, has_keys: true },
            DayAward { day: 20_772, key_day: Some((1, 1)), splits: &s2, has_keys: false },
        ];
        let b = BucketDays {
            key: Some(k(1)),
            first: 20_770,
            last: 20_773,
            last_day: 20_772,
            walk_first: 20_770,
            held_step: Some(0),
            incident: Incident::default(),
            unvested: 500 * C,
            fees: 7,
            forfeit_pool: 1_000 * C,
            awards: &awards,
        };
        let s = settle_days(&v, &p, &b).unwrap();
        // One no-award day after the awards: the daily step exactly.
        let (r, f, a, i, u, pool) = by_day(&v, &b);
        assert_eq!((s.released, s.forfeited, s.award, s.issued, s.unvested, s.forfeit_pool), (r, f, a, i, u, pool));
        assert_eq!((s.fees, s.cycle, s.returned), (7, 20_773, a - i));
        // Work: three further days' vesting steps, one further day with
        // keys' KeyDay read (20,771; 20,772 has none), no closed form.
        assert_eq!(s.work, 3 * 500 + 3_700);
        // A run of no-award days: the closed form, within 7.4's bound of
        // the daily steps, priced at 1,500.
        let long = BucketDays { last: 20_800, ..b };
        let s = settle_days(&v, &p, &long).unwrap();
        let (r, f, a, i, u, pool) = by_day(&v, &long);
        assert_eq!((s.forfeited, s.award, s.issued), (f, a, i));
        assert!(u.saturating_sub(1) <= s.unvested && s.unvested <= u + 28, "{} against {}", s.unvested, u);
        assert_eq!(s.released + s.unvested, r + u, "the same units, released or kept");
        assert_eq!(s.forfeit_pool, pool);
        assert_eq!(s.work, 2 * 500 + 3_700 + 1_500);
        // An own bucket's days: every one by the closed form, its rejoin's
        // pending days before the walk's.
        let own = BucketDays { key: None, first: 20_700, last: 20_772, held_step: None, awards: &[], ..b };
        let s = settle_days(&v, &p, &own).unwrap();
        let vd = v.vest_days(500 * C, 73);
        assert_eq!((s.released, s.unvested, s.award, s.work), (vd.released, vd.left, 0, 1_500));
        // The held step decides the walk's first day; the Incident each
        // later day. A step 2 on the first day forfeits before its award.
        let held = BucketDays { held_step: Some(2), ..b };
        let s = settle_days(&v, &p, &held).unwrap();
        assert_eq!((s.forfeited, s.award), (500 * C, by_day(&v, &held).2));
        assert_eq!(s.forfeit_pool, by_day(&v, &held).5);
        let later =
            BucketDays { incident: Incident { from_day: 20_771, to_day: 20_771, step: 3, ..Incident::default() }, ..b };
        assert_eq!(
            settle_days(&v, &p, &later).map(|s| (s.forfeited, s.award)),
            Ok((by_day(&v, &later).1, by_day(&v, &later).2))
        );
        // A forfeit day inside the no-award run ends it and forfeits the
        // rest (7.4, step 1).
        let ends = BucketDays {
            incident: Incident { from_day: 20_790, to_day: 20_900, step: 2, ..Incident::default() },
            ..long
        };
        let s = settle_days(&v, &p, &ends).unwrap();
        let short = settle_days(&v, &p, &BucketDays { last: 20_772, ..b }).unwrap();
        let vd = v.vest_days(short.unvested, 20_790 - 20_773);
        assert_eq!(s.unvested, 0);
        assert_eq!((s.released, s.forfeited), (short.released + vd.released, short.forfeited + vd.left));
        assert_eq!(s.forfeit_pool, short.forfeit_pool + vd.left);
        // Refused: award days that are not the bucket's, a return share
        // past the pool, days backwards.
        assert_eq!(settle_days(&v, &p, &BucketDays { awards: &awards[1..], ..b }), Err(Error::InvalidRecord));
        assert_eq!(settle_days(&v, &p, &BucketDays { forfeit_pool: 0, ..b }), Err(Error::InvalidRecord));
        // The backing at its edge: a pool of exactly the days' return
        // shares ends at 0; one unit less is the state no rule reaches.
        let back = settle_days(&v, &p, &b).unwrap().returned;
        assert_eq!(settle_days(&v, &p, &BucketDays { forfeit_pool: back, ..b }).map(|s| s.forfeit_pool), Ok(0));
        assert_eq!(settle_days(&v, &p, &BucketDays { forfeit_pool: back - 1, ..b }), Err(Error::InvalidRecord));
        assert_eq!(settle_days(&v, &p, &BucketDays { last: 20_769, ..b }), Err(Error::InvalidRecord));
        // An own bucket with nothing to do goes; one that paid a credit fee
        // stays.
        let idle = BucketSettled { cycle: 9, ..BucketSettled::default() };
        assert!(own_idle(&idle, 0) && !own_idle(&idle, 1) && !own_idle(&BucketSettled { unvested: 1, ..idle }, 0));
    }

    /// D181's rule for the tests: A at day 20,780, rule version 1's release
    /// before it, and the linear divisor 90. The rule set in force holds
    /// rule version 3's vestDivisor, 90, which only the linear rule reads:
    /// a day before A vests by the release before it, never by the values
    /// in force.
    const DAY_A: u32 = 20_780;
    fn linear_rule() -> LinearRule {
        LinearRule { linear: Linear::V3, from_day: DAY_A, before: Vesting::V1 }
    }
    fn linear_rules() -> SettleRules {
        let v = SettleValues { vesting: Vesting::new(90, C).unwrap(), linear: Some(linear_rule()), ..SettleValues::V1 };
        SettleRules::new(v, SettlePrices::V1).unwrap()
    }

    /// What a bucket's days settle to by the daily oracle under `vestRule`
    /// 2, with its entries after.
    type Linear7 = (u128, u128, u128, u128, u128, u128, Option<Vec<VestEntry>>);

    /// The day-by-day oracle under `vestRule` 2 (7.4, D181): each day
    /// before A by the release before it, one at a time, as `by_day`; at
    /// the first day from A, the balance beyond `entries` entered on the
    /// day before; then each day from A its forfeit, its linear release and
    /// its award, one at a time. No closed form and no range.
    fn by_day_linear(l: &LinearRule, b: &BucketDays<'_>, entries: &[VestEntry]) -> Linear7 {
        let (mut u, mut pool) = (b.unvested, b.forfeit_pool);
        let (mut released, mut forfeited, mut award, mut issued) = (0, 0, 0, 0);
        let mut ents: Option<Vec<VestEntry>> = None;
        for d in b.first..=b.last {
            let step = match b.held_step {
                Some(s) if d == b.walk_first => s,
                _ => incident_step(&b.incident, d).unwrap(),
            };
            let lin = d >= l.from_day;
            if lin && ents.is_none() {
                ents = Some(l.linear.schedule(entries, u, d - 1).unwrap());
            }
            let f = if matches!(step, 2 | 3) { u } else { 0 };
            u -= f;
            pool += f;
            let r = if lin {
                let e = if f > 0 { Vec::new() } else { ents.take().unwrap() };
                let (r, rest) = l.linear.vest_range(&e, d, d).unwrap();
                ents = Some(rest);
                r
            } else {
                l.before.release(u)
            };
            u -= r;
            if let (Some(a), Some(key), 0) = (b.awards.iter().find(|a| a.day == d), b.key, step) {
                if let Some((bl, vo)) = a.key_day {
                    let ip = share(&a.splits.proposer_issue, &key, bl).unwrap()
                        + share(&a.splits.voter_issue, &key, vo).unwrap();
                    let rp = share(&a.splits.proposer_return, &key, bl).unwrap()
                        + share(&a.splits.voter_return, &key, vo).unwrap();
                    pool -= rp;
                    u += ip + rp;
                    award += ip + rp;
                    issued += ip;
                    if lin {
                        ents = Some(l.linear.add_entry(&ents.take().unwrap(), d, ip + rp).unwrap());
                    }
                }
            }
            released += r;
            forfeited += f;
        }
        (released, forfeited, award, issued, u, pool, ents)
    }

    fn linear7(s: &BucketSettled) -> Linear7 {
        (s.released, s.forfeited, s.award, s.issued, s.unvested, s.forfeit_pool, s.entries.clone())
    }

    /// E2 (7.4 under `vestRule` 2, D181): a bucket's days across A. The
    /// days before A by rule version 1's release; at the first day from A,
    /// what the balance holds beyond its entries enters on the day before
    /// (the transition); then the linear days, awards entered on their day,
    /// against the daily oracle exactly; the work's extras from A; and the
    /// rules that refuse.
    #[test]
    fn a_buckets_days_across_a() {
        let rules = linear_rules();
        let l = linear_rule();
        let (s1, s2) = (splits(800 * C), splits(400 * C));
        let awards: Vec<DayAward<'_>> = (DAY_A - 2..=DAY_A + 3)
            .map(|d| DayAward {
                day: d,
                key_day: Some((1 + u128::from(d % 2), 1)),
                splits: if d % 2 == 0 { &s1 } else { &s2 },
                has_keys: true,
            })
            .collect();
        let b = BucketDays {
            key: Some(k(1)),
            first: DAY_A - 2,
            last: DAY_A + 3,
            last_day: DAY_A + 3,
            walk_first: DAY_A - 2,
            held_step: Some(0),
            incident: Incident::default(),
            unvested: 500 * C,
            fees: 7,
            forfeit_pool: 10_000 * C,
            awards: &awards,
        };
        let s = settle_days_at(&rules, &b, &[]).unwrap();
        assert_eq!(linear7(&s), by_day_linear(&l, &b, &[]));
        let e = s.entries.clone().unwrap();
        // The transition's entry on A - 1: what was left of the 500 coins and
        // the two awards before A after rule version 1's two days.
        assert_eq!(e[0].day, DAY_A - 1);
        assert_eq!(
            e.iter().map(|x| x.day).collect::<Vec<_>>(),
            vec![DAY_A - 1, DAY_A, DAY_A + 1, DAY_A + 2, DAY_A + 3]
        );
        assert_eq!(entries_left(&e).unwrap(), s.unvested);
        rules.linear.unwrap().linear.check(&e, DAY_A + 3).unwrap();
        // Work: five further days, the two before A at 500 and the four from
        // A at 1,000 less the bucket's first; the VestEntries read with its
        // first day's compute, 5,700; four further days' KeyDay reads.
        let p = work::Prices::V1;
        assert_eq!(s.work, 500 + 4 * 1_000 + 5_700 + 5 * p.day_keyday());
        // A run from A in one step: the same as the days one at a time.
        let own = BucketDays { key: None, first: DAY_A - 1, last: DAY_A + 40, held_step: None, awards: &[], ..b };
        let s = settle_days_at(&rules, &own, &[]).unwrap();
        assert_eq!(linear7(&s), by_day_linear(&l, &own, &[]));
        // One pre-A day (A - 1, the bucket's first, no further-day price),
        // the read and a linear run of 41 days: 5,700 + 1,500.
        assert_eq!(s.work, 5_700 + 1_500);
        let r1 = Vesting::V1.release(500 * C);
        assert_eq!(s.released, r1 + 41 * ((500 * C - r1) / 90));
        // A run before A of two days or more: the closed form, then the
        // linear run, each its own flat price.
        let gap = BucketDays { first: DAY_A - 10, ..own };
        let s = settle_days_at(&rules, &gap, &[]).unwrap();
        let vd = Vesting::V1.vest_days(500 * C, 10);
        let converted = [Linear::V3.entry_of(DAY_A - 1, vd.left)];
        assert_eq!(s.entries, Some(Linear::V3.vest_range(&converted, DAY_A, DAY_A + 40).unwrap().1));
        assert_eq!(s.work, 1_500 + 5_700 + 1_500);
        // Wholly before A under vestRule 2: rule version 1's settle of the
        // days by the release before A, and no entries to write.
        let before = BucketDays { first: DAY_A - 10, last: DAY_A - 1, ..own };
        let s = settle_days_at(&rules, &before, &[]).unwrap();
        assert_eq!(s, settle_days(&l.before, &p, &before).unwrap());
        assert_eq!(s.entries, None);
        // A bucket already converted: its entries keep their days, and what
        // a fold moved beyond them enters on the day before its first day.
        let held = [Linear::V3.entry_of(DAY_A + 5, 90 * C), Linear::V3.entry_of(DAY_A + 7, 9 * C)];
        let conv = BucketDays { first: DAY_A + 8, last: DAY_A + 20, unvested: 99 * C + 30 * C, ..own };
        let s = settle_days_at(&rules, &conv, &held).unwrap();
        assert_eq!(linear7(&s), by_day_linear(&l, &conv, &held));
        // The 30 coins beyond the entries join day A + 7's entry, the day
        // before the bucket's first.
        assert_eq!(s.entries.as_ref().unwrap().len(), 2);
        assert_eq!(s.work, 5_700 + 1_500);
        // A forfeit in the linear run takes every entry with the balance.
        let inc = Incident { from_day: DAY_A + 10, to_day: DAY_A + 30, step: 2, ..Incident::default() };
        let lost = BucketDays { incident: inc, ..conv };
        let s = settle_days_at(&rules, &lost, &held).unwrap();
        assert_eq!(linear7(&s), by_day_linear(&l, &lost, &held));
        assert_eq!((s.unvested, s.entries.clone()), (0, Some(vec![])));
        assert!(s.forfeited > 0);
        // Refused: entries under vestRule 1, or under vestRule 2 for days
        // wholly before A; a balance below its entries; entries out of
        // order.
        let early = BucketDays { first: DAY_A - 10, last: DAY_A - 1, ..conv };
        assert_eq!(settle_days_at(&rules, &early, &held), Err(Error::InvalidRecord));
        assert!(settle_days_at(&rules, &early, &[]).is_ok());
        let v1 = SettleRules::v1();
        assert_eq!(settle_days_at(&v1, &conv, &held), Err(Error::InvalidRecord));
        assert_eq!(settle_days_at(&v1, &conv, &[]), settle_days(&Vesting::V1, &p, &conv));
        assert_eq!(settle_days_at(&rules, &BucketDays { unvested: 98 * C, ..conv }, &held), Err(Error::InvalidRecord));
        assert_eq!(settle_days_at(&rules, &conv, &[held[1], held[0]]), Err(Error::InvalidRecord));
    }

    /// E2: the walk's start under `vestRule` 2. A day before A returns by
    /// the release before it; what the pool holds beyond its entries enters
    /// on A - 1 for this walk, which starts before A, from the pool its
    /// earlier days leave, and each day from A returns what the entries
    /// release; the read once and a linear day each in the work. `start`
    /// and `start_range` are vestRule 1's alone.
    #[test]
    fn the_walk_starts_across_a() {
        let rules = linear_rules();
        let keys = [dk(1, 3, 60, 0), dk(2, 1, 40, 0)];
        let days: Vec<DayIn<'_>> =
            (DAY_A - 2..=DAY_A + 1).map(|day| DayIn { day, slots: 4, vote_total: 100, keys: &keys }).collect();
        let held = [Linear::V3.entry_of(DAY_A - 5, 900 * C)];
        let pool = 2_000 * C;
        let w = start_walk(&rules, 0, pool, &held, &days).unwrap();
        // Day A - 2 and A - 1: rule version 1's release of the pool each
        // leaves; the keys take all of Q (no absent weight), so the pool
        // falls by Q.
        let q0 = Vesting::V1.release(pool);
        let q1 = Vesting::V1.release(pool - q0);
        assert_eq!((w.days[0].returned, w.days[1].returned), (q0, q1));
        // From A: the pool's entries, with what the pool holds beyond them
        // entered on A - 1, the day before the walk's first day from A.
        let p2 = pool - q0 - q1;
        let sched = Linear::V3.schedule(&held, p2, DAY_A - 1).unwrap();
        let (qa, rest) = Linear::V3.vest_range(&sched, DAY_A, DAY_A).unwrap();
        let (qb, rest) = Linear::V3.vest_range(&rest, DAY_A + 1, DAY_A + 1).unwrap();
        assert_eq!((w.days[2].returned, w.days[3].returned), (qa, qb));
        assert_eq!(w.pool_entries, Some(rest));
        // The work: 12,600 a key each day; the ForfeitEntries read at A and
        // a linear day at A and A + 1.
        let key = work::Prices::V1.start_per_key() * 2;
        assert_eq!(w.days.iter().map(|d| d.work).collect::<Vec<_>>(), vec![key, key, key + 5_200 + 1_000, key + 1_000]);
        // A walk wholly before A writes no entries; under vestRule 1 it is
        // start_range's.
        let early = start_walk(&rules, 0, pool, &[], &days[..2]).unwrap();
        assert_eq!(early.pool_entries, None);
        // ForfeitEntries before A: a walk wholly before A never meets any.
        assert_eq!(start_walk(&rules, 0, pool, &held, &days[..2]), Err(Error::InvalidRecord));
        let v1 = SettleRules::v1();
        assert_eq!(start_walk(&v1, 0, pool, &[], &days).unwrap().days, start_range(&v1, 0, pool, &days).unwrap());
        assert_eq!(start_walk(&v1, 0, pool, &held, &days), Err(Error::InvalidRecord));
        let refused = Some(Error::InvalidRules("vestRule 2's start takes ForfeitEntries (start_walk)"));
        assert_eq!(start_range(&rules, 0, pool, &days).err(), refused);
        let x = StartIn { day: DAY_A, issued: 0, forfeit_pool: pool, slots: 4, vote_total: 100, keys: &keys };
        assert_eq!(start(&rules, &x).err(), refused);
        // A pool below its entries' left is no state the rules make.
        assert_eq!(start_walk(&rules, 0, 800 * C, &held, &days[2..]), Err(Error::InvalidRecord));
        // A forfeit made at day N's settle returns 1/90 a day from N + 1
        // (vector forfeitMidSchedule): the walk of N + 1 enters it on N.
        let f = 7_717 * C;
        let w = start_walk(&rules, 0, f, &[], &days[3..]).unwrap();
        assert_eq!(w.days[0].returned, f / 90);
        assert_eq!(w.pool_entries, Some(vec![VestEntry { day: DAY_A, part: f / 90, left: f - f / 90 }]));
    }

    /// E2 at the list's bound (the M4a review): a bucket holding 90 live
    /// entries, one a day through its cycle, meets more. A fold's
    /// unscheduled amount enters on the cycle's day, the day before the
    /// settle's first, so it joins that day's entry; the first day's release
    /// takes the oldest entry whole, so the day's award enters as the 90th.
    /// The reference asserts 90 at put; chain-econ refuses a 91st at add and
    /// at merge, which no settle reaches.
    #[test]
    fn a_full_list_meets_a_fold_and_an_award() {
        let rules = linear_rules();
        let l = linear_rule();
        let cycle = DAY_A + 100;
        let full: Vec<VestEntry> =
            (cycle - 89..=cycle).map(|d| Linear::V3.entry_of(d, 90 * C + u128::from(d))).collect();
        assert_eq!(full.len(), 90);
        Linear::V3.check(&full, cycle).unwrap();
        let held = entries_left(&full).unwrap();
        let s1 = splits(800 * C);
        let awards = [DayAward { day: cycle + 1, key_day: Some((2, 2)), splits: &s1, has_keys: true }];
        let b = BucketDays {
            key: Some(k(1)),
            first: cycle + 1,
            last: cycle + 1,
            last_day: cycle + 1,
            walk_first: cycle + 1,
            held_step: Some(0),
            incident: Incident::default(),
            unvested: held + 7 * C,
            fees: 0,
            forfeit_pool: 10_000 * C,
            awards: &awards,
        };
        let s = settle_days_at(&rules, &b, &full).unwrap();
        assert_eq!(linear7(&s), by_day_linear(&l, &b, &full));
        let e = s.entries.clone().unwrap();
        assert_eq!(e.len(), 90);
        assert_eq!((e[0].day, e[88].day, e[89].day), (cycle - 88, cycle, cycle + 1));
        Linear::V3.check(&e, cycle + 1).unwrap();
        // The fold's 7 coins joined the cycle's entry, released in parts from
        // the settle's first day.
        assert_eq!(e[88].part, full[89].part + 7 * C / 90);
        // A list of 90 never takes a 91st: an amount on a new day, or a merge
        // of two lists of different days.
        assert_eq!(Linear::V3.add_entry(&full, cycle + 1, 1), Err(Error::InvalidRecord));
        let next = [Linear::V3.entry_of(cycle + 1, 9)];
        assert_eq!(fold_entries(&full, &next, false), Err(Error::InvalidRecord));
        assert_eq!(fold_entries(&full, &next, true).map(|x| x.len()), Ok(90));
    }

    /// E2: a key bucket's fold under `vestRule` 2 takes its entries into
    /// its own bucket's, merged by day; a forfeit takes them first.
    #[test]
    fn a_fold_takes_its_entries() {
        let l = Linear::V3;
        let own = [l.entry_of(DAY_A + 1, 90), l.entry_of(DAY_A + 3, 900)];
        let key = [l.entry_of(DAY_A + 1, 180), l.entry_of(DAY_A + 2, 9)];
        assert_eq!(
            fold_entries(&own, &key, false).unwrap(),
            vec![
                VestEntry { day: DAY_A + 1, part: 3, left: 270 },
                l.entry_of(DAY_A + 2, 9),
                l.entry_of(DAY_A + 3, 900)
            ]
        );
        assert_eq!(fold_entries(&own, &key, true).unwrap(), own.to_vec());
        assert_eq!(fold_entries(&own, &[], false).unwrap(), own.to_vec());
        assert_eq!(fold_entries(&[], &key, false).unwrap(), key.to_vec());
        assert_eq!(fold_entries(&own, &[key[1], key[0]], false), Err(Error::InvalidRecord));
        assert_eq!(work::Prices::V1.linear_fold(), 11_400);
    }

    /// E2: vestRule 2's rule needs a day A after day 0 and a release before
    /// it with vestDust at least 1 (3.2).
    #[test]
    fn the_linear_rule_is_checked() {
        let at =
            |l: LinearRule| SettleRules::new(SettleValues { linear: Some(l), ..SettleValues::V1 }, SettlePrices::L);
        let why = Err(Error::InvalidRules("vestRule 2's day A or the release before it"));
        assert_eq!(at(LinearRule { from_day: 0, ..linear_rule() }), why);
        assert_eq!(at(LinearRule { before: Vesting::unchecked(91, 0), ..linear_rule() }), why);
        assert!(at(linear_rule()).is_ok());
        assert_eq!(linear_rules().linear, Some(linear_rule()));
        // The switch's table is the rule set's, whatever its vesting rule;
        // under vestRule 2 the caller selects the table with the entries'
        // reads, `with_vest_entries`: the step and each bucket's unit read
        // them too, 5,200 each in rule version 1, 500 under rule set L,
        // every other unit as under vestRule 1.
        use crate::switch::work::Prices as Switch;
        assert_eq!((linear_rules().switch_work(), SettleRules::v1().switch_work()), (Switch::V1, Switch::V1));
        let (lin, v1) = (Switch::V1.with_vest_entries(), Switch::V1);
        assert_eq!(
            (lin.switch() - v1.switch(), lin.own_bucket() - v1.own_bucket(), lin.key_bucket() - v1.key_bucket()),
            (5_200, 5_200, 5_200)
        );
        let l = Switch::L.with_vest_entries();
        assert_eq!((l.switch(), l.own_bucket(), l.key_bucket()), (5_500, 2_000, 2_500));
        assert_eq!((lin.open_account(), lin.number(), lin.block()), (v1.open_account(), v1.number(), v1.block()));
    }

    /// E4: the first forfeit day of a run (`settle._forfeit_day`), the first
    /// day of a bucket in the walk (`_first_day`) and an enrolled bucket's
    /// start (`_enroll`).
    #[test]
    fn forfeit_and_first_days() {
        let two = Incident { from_day: 20, to_day: 30, step: 2, ..Incident::default() };
        let one = Incident { step: 1, ..two };
        assert_eq!(forfeit_day(None, 10, &two, 15, 40), Some(20));
        assert_eq!(forfeit_day(None, 10, &two, 25, 40), Some(25));
        assert_eq!(forfeit_day(None, 10, &two, 31, 40), None, "after the period");
        assert_eq!(forfeit_day(None, 10, &two, 10, 19), None, "before it");
        assert_eq!(forfeit_day(None, 10, &one, 15, 40), None, "step 1 forfeits nothing");
        // The held step on the walk's first day: a step 3 there forfeits on
        // it; a held 0 there passes over the record's period on that day.
        assert_eq!(forfeit_day(Some(3), 15, &Incident::default(), 15, 40), Some(15));
        let covers = Incident { from_day: 15, to_day: 30, step: 2, ..Incident::default() };
        assert_eq!(forfeit_day(Some(0), 15, &covers, 15, 40), Some(16));
        assert_eq!(forfeit_day(Some(0), 15, &covers, 15, 15), None);
        assert_eq!(forfeit_day(Some(3), 14, &Incident::default(), 15, 40), None, "held only on the walk's first day");
        // A bucket's first day: after its cycle, or the walk's first.
        assert_eq!(
            (first_day(Some(20_760), 20_770), first_day(Some(0), 20_770), first_day(None, 20_770)),
            (20_761, 20_770, 20_770)
        );
        // A new bucket starts at its enrolment day; a listed one moves
        // back to a day not yet walked, never for a day a walk took.
        assert_eq!(enrolled_cycle(None, 20_771, 20_770), Some(20_770));
        assert_eq!(enrolled_cycle(Some(20_772), 20_771, 20_770), Some(20_770));
        assert_eq!(enrolled_cycle(Some(20_770), 20_771, 20_770), None, "already starts on it");
        assert_eq!(enrolled_cycle(Some(20_772), 20_769, 20_770), None, "a day the walk took");
    }

    /// 7.5 (`settle._forfeit_day`, vector
    /// `ownHeldStepLog`): an own bucket whose pending days start before the
    /// walk's first day w reads them, `lo` to w - 1, by its Incident, w by
    /// the step the account's first unit held, and the days after w by its
    /// Incident, the first day at step 2 or 3 winning. The reading before
    /// draft C took w from the Incident too unless `lo` was w (the
    /// reference's mutation OWN_FIRST_DAY_FRESH); the cases marked "fresh"
    /// are where it differs.
    #[test]
    fn an_own_buckets_pending_days_then_the_held_first_day() {
        let w = 20;
        let inc = |from_day, to_day, step| Incident { from_day, to_day, step, ..Incident::default() };
        // ownHeldStepLog's shape: a join after the account's first unit
        // covers w at step 2, the unit held 1. Fresh: forfeits on w.
        assert_eq!(forfeit_day(Some(1), w, &inc(w, w + 10, 2), w - 2, w), None);
        // The days after w read the Incident again. Fresh: w.
        assert_eq!(forfeit_day(Some(1), w, &inc(w, w + 10, 2), w - 2, w + 5), Some(w + 1));
        // A held step 2 or 3 forfeits on w, the pending days uncovered.
        // Fresh: none, the Incident holding nothing.
        assert_eq!(forfeit_day(Some(3), w, &Incident::default(), w - 2, w + 5), Some(w));
        assert_eq!(forfeit_day(Some(2), w, &inc(w + 3, w + 4, 3), w - 2, w + 5), Some(w));
        // A pending day the Incident covers comes first, whatever is held
        // (firstDayJoinLog's own bucket, forfeiting on N0 - 2).
        assert_eq!(forfeit_day(Some(0), w, &inc(w - 5, w + 30, 2), w - 2, w), Some(w - 2));
        assert_eq!(forfeit_day(Some(3), w, &inc(w - 1, w - 1, 2), w - 2, w + 5), Some(w - 1));
        // Step 1 on a pending day forfeits nothing; then w by the held step.
        assert_eq!(forfeit_day(Some(2), w, &inc(w - 2, w - 1, 1), w - 2, w + 5), Some(w));
        // A later day after a held 0 on w, the period covering w as well.
        assert_eq!(forfeit_day(Some(0), w, &inc(w, w + 3, 3), w - 2, w + 5), Some(w + 1));
        // A run that holds no w reads every day from the Incident: one
        // before w (an own bucket's days before A under vestRule 2) and one
        // after it.
        assert_eq!(forfeit_day(Some(3), w, &Incident::default(), w - 3, w - 1), None);
        assert_eq!(forfeit_day(Some(0), w, &inc(w - 2, w + 3, 2), w - 3, w - 1), Some(w - 2));
        assert_eq!(forfeit_day(Some(0), w, &inc(w, w + 3, 2), w + 1, w + 5), Some(w + 1));
        // The best-effort walk and a linked destination hold nothing.
        assert_eq!(forfeit_day(None, w, &inc(w, w + 10, 2), w - 2, w), Some(w));
        // The ends of u32: no day before 0, none after u32::MAX.
        assert_eq!(forfeit_day(Some(0), 0, &inc(0, 5, 2), 0, 5), Some(1));
        assert_eq!(forfeit_day(Some(1), u32::MAX, &inc(0, u32::MAX, 2), u32::MAX - 1, u32::MAX), Some(u32::MAX - 1));
        assert_eq!(forfeit_day(Some(1), u32::MAX, &inc(u32::MAX, u32::MAX, 2), u32::MAX - 1, u32::MAX), None);
    }

    /// The same through `settle_days`, ownHeldStepLog's own bucket: pending
    /// since w - 2, a walk of w alone, the account's first unit holding step
    /// 1 for w while its Incident, joined after that unit, covers w at step
    /// 2. It forfeits nothing and vests its three days by the closed form,
    /// as with no write. Reading w from the Incident forfeits what is left
    /// on w.
    #[test]
    fn an_own_bucket_takes_the_walks_first_day_at_the_step_held() {
        let v = Vesting::V1;
        let p = work::Prices::V1;
        let w = 20_770;
        let own = BucketDays {
            key: None,
            first: w - 2,
            last: w,
            last_day: 0,
            walk_first: w,
            held_step: Some(1),
            incident: Incident { from_day: w, to_day: w + 10, step: 2, ..Incident::default() },
            unvested: 50 * C,
            fees: 0,
            forfeit_pool: 1_000 * C,
            awards: &[],
        };
        let s = settle_days(&v, &p, &own).unwrap();
        let no_write = settle_days(&v, &p, &BucketDays { incident: Incident::default(), ..own }).unwrap();
        assert_eq!(s, no_write, "the join after the first unit changes nothing");
        assert_eq!((s.forfeited, s.forfeit_pool), (0, 1_000 * C));
        let vd = v.vest_days(50 * C, 3);
        assert_eq!((s.released, s.unvested), (vd.released, vd.left));
        // The Incident's reading of w: two days vest, the rest forfeits.
        let fresh = settle_days(&v, &p, &BucketDays { held_step: None, ..own }).unwrap();
        let two = v.vest_days(50 * C, 2);
        assert_eq!((fresh.released, fresh.forfeited, fresh.unvested), (two.released, two.left, 0));
        assert_eq!(fresh.forfeit_pool, 1_000 * C + two.left);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(400))]

        /// E4's conservation (Assumption on `settle_days`): per bucket and
        /// over its days, every unit before is after released, forfeited
        /// into the pool or unvested, the awards' return part comes out of
        /// the pool, and the issue part is the only unit made. A unit
        /// leaked into dust anywhere fails it.
        #[test]
        fn a_buckets_days_conserve(
            u in 0u128..2_000_000 * C,
            pool in 0u128..2_000_000 * C,
            first_off in 0u32..5,
            span in 0u32..40,
            last_day_off in 0u32..45,
            held in proptest::option::of(0u8..4),
            inc in (0u32..60, 0u32..60, 0u8..4),
            amounts in proptest::collection::vec((0u128..10_000 * C, proptest::option::of((0u128..4, 0u128..4))), 45),
        ) {
            let walk_first = 20_770;
            let first = walk_first + first_off;
            let last = first + span;
            let last_day = (walk_first + last_day_off).max(first);
            let all: Vec<Splits> = amounts.iter().map(|(a, _)| splits(*a)).collect();
            let award_to = last.min(last_day);
            let awards: Vec<DayAward<'_>> = (first..=award_to)
                .map(|d| {
                    let i = (d - first) as usize;
                    DayAward { day: d, key_day: amounts[i].1, splits: &all[i], has_keys: true }
                })
                .collect();
            let incident = Incident { from_day: walk_first + inc.0, to_day: walk_first + inc.0 + inc.1, step: inc.2, ..Incident::default() };
            let b = BucketDays {
                key: Some(k(1)), first, last, last_day, walk_first, held_step: held, incident,
                unvested: u, fees: 3, forfeit_pool: pool.max(10_000 * C * 45), awards: &awards,
            };
            let s = settle_days(&Vesting::V1, &work::Prices::V1, &b).unwrap();
            proptest::prop_assert_eq!(s.released + s.forfeited + s.unvested, u + s.award);
            proptest::prop_assert_eq!(s.forfeit_pool + s.returned, b.forfeit_pool + s.forfeited);
            proptest::prop_assert_eq!(s.award, s.issued + s.returned);
            proptest::prop_assert_eq!(s.cycle, last);
            // Exact against the daily steps when no run of two no-award
            // days is closed-formed.
            if last <= award_to + 1 {
                let (r, f, a, i, uu, pp) = by_day(&Vesting::V1, &b);
                proptest::prop_assert_eq!((s.released, s.forfeited, s.award, s.issued, s.unvested, s.forfeit_pool), (r, f, a, i, uu, pp));
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(300))]

        /// E2's conservation under `vestRule` 2, across A: every unit before
        /// is after released, forfeited or unvested; the entries hold the
        /// balance whole and keep their invariant; and against the daily
        /// oracle, exactly, whenever no run of two no-award days before A is
        /// closed-formed. From A there is no bound: a linear run is its days.
        #[test]
        fn a_buckets_days_across_a_conserve(
            u in 0u128..2_000_000 * C,
            extra in 0u128..1_000 * C,
            first_off in 0u32..12,
            span in 0u32..40,
            last_day_off in 0u32..45,
            held in proptest::option::of(0u8..4),
            inc in (0u32..60, 0u32..60, 0u8..4),
            own in proptest::bool::ANY,
            amounts in proptest::collection::vec((0u128..10_000 * C, proptest::option::of((0u128..4, 0u128..4))), 45),
            before in proptest::collection::vec(1u128..1_000 * C, 0..30),
        ) {
            let rules = linear_rules();
            let l = linear_rule();
            let walk_first = DAY_A - 6;
            let first = walk_first + first_off;
            let last = first + span;
            let last_day = (walk_first + last_day_off).max(first);
            // A bucket that settled days from A already holds entries of
            // its last 90 days and, after an unconverted fold, more.
            let mut ents = Vec::new();
            if first > DAY_A {
                for (i, x) in before.iter().enumerate() {
                    let d = (first - 1).saturating_sub(before.len() as u32) + i as u32 + 1;
                    let (_, rest) = l.linear.vest_range(&ents, d, d).unwrap();
                    ents = l.linear.add_entry(&rest, d, *x).unwrap();
                }
            }
            let unvested = if first > DAY_A { entries_left(&ents).unwrap() + extra } else { u };
            let all: Vec<Splits> = amounts.iter().map(|(a, _)| splits(*a)).collect();
            let award_to = if own { first - 1 } else { last.min(last_day) };
            let awards: Vec<DayAward<'_>> = (first..=award_to)
                .map(|d| {
                    let i = (d - first) as usize;
                    DayAward { day: d, key_day: amounts[i].1, splits: &all[i], has_keys: true }
                })
                .collect();
            let incident = Incident { from_day: walk_first + inc.0, to_day: walk_first + inc.0 + inc.1, step: inc.2, ..Incident::default() };
            let b = BucketDays {
                key: (!own).then_some(k(1)), first, last, last_day, walk_first, held_step: held, incident,
                unvested, fees: 3, forfeit_pool: 10_000 * C * 45, awards: &awards,
            };
            let s = settle_days_at(&rules, &b, &ents).unwrap();
            proptest::prop_assert_eq!(s.released + s.forfeited + s.unvested, unvested + s.award);
            proptest::prop_assert_eq!(s.forfeit_pool + s.returned, b.forfeit_pool + s.forfeited);
            proptest::prop_assert_eq!(s.award, s.issued + s.returned);
            match &s.entries {
                Some(e) => {
                    proptest::prop_assert!(last >= DAY_A);
                    proptest::prop_assert_eq!(entries_left(e).unwrap(), s.unvested);
                    l.linear.check(e, last).unwrap();
                }
                None => proptest::prop_assert!(last < DAY_A),
            }
            let pre_run = if first < DAY_A { (last.min(DAY_A - 1) + 1).saturating_sub(first.max(award_to + 1)) } else { 0 };
            if pre_run <= 1 {
                proptest::prop_assert_eq!(linear7(&s), by_day_linear(&l, &b, &ents));
            }
        }
    }

    /// E8 (7.4, `settle.next_payout`): vector nextPayout's nine cases, X
    /// and Y on the settle's list at 0 and 1 and Z alone on the off-roster
    /// list, during the first walk; and the off-roster estimate's passes.
    #[test]
    fn the_next_payout() {
        let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let np = &v["7"]["nextPayout"];
        let cases = np["cases"].as_array().unwrap();
        // X, Y and Z at each of three blocks of day N0's walk, and W, listed
        // while the walk runs, at index 2, walkEnd: the next walk pays it
        // (7.4 at the cut head).
        assert_eq!(cases.len(), 12);
        let n = |x: &serde_json::Value| x.as_u64().unwrap() as u32;
        let want_of = |c: &serde_json::Value| NextPayout {
            day: n(&c["day"]),
            first_day: n(&c["firstDay"]),
            last_day: n(&c["lastDay"]),
            expected: c["expected"].as_bool().unwrap(),
        };
        // The vector's cursor gives no day ends: both at the walk's end,
        // W listed after the day's end, so the ends nest, walkEnd <=
        // prevDayEnd <= dayEnd <= the list's 3 accounts (7.5).
        let cursor_of = |cur: &serde_json::Value, walk_end: u32| SettleCursor {
            day: n(&cur["day"]),
            next: n(&cur["next"]),
            buckets_left: n(&cur["bucketsLeft"]),
            accounts: 3,
            walk_end,
            prev_day_end: walk_end,
            day_end: walk_end,
            last_day: n(&cur["day"]),
            ..SettleCursor::default()
        };
        let nested =
            |c: &SettleCursor| c.walk_end <= c.prev_day_end && c.prev_day_end <= c.day_end && c.day_end <= c.accounts;
        let place_of = |a: &str| match a {
            "X" => ListPlace::Settle { index: 0 },
            "Y" => ListPlace::Settle { index: 1 },
            "W" => ListPlace::Settle { index: 2 },
            _ => ListPlace::OffRoster { index: 0 },
        };
        for c in cases {
            let cur = &c["cursor"];
            let cursor = cursor_of(cur, n(&cur["walkEnd"]));
            assert!(nested(&cursor), "{cursor:?}");
            let got = next_payout(&cursor, place_of(c["account"].as_str().unwrap()), None, (1, 0, 0), 1);
            assert_eq!(got, want_of(c), "{} after {}", c["account"], c["after"]);
        }
        // The vector's mutation, next_payout without the walk's range: W
        // read as in the walk under way, as a range reaching the list's end
        // gives it.
        let m = &np["mutation"];
        let first = &cases.iter().find(|c| c["account"] == "W").unwrap()["cursor"];
        let all = cursor_of(first, 3);
        assert!(nested(&all), "{all:?}");
        assert_eq!(next_payout(&all, place_of("W"), None, (1, 0, 0), 1), want_of(&m["W"]), "{}", m["name"]);
        // Off the roster, after finishedDay 20,780: within this pass's
        // `left`, the walk that runs now; past it, a day for each `pace`
        // more; one the pass has taken waits for the next pass, after this
        // pass's rest. The first day is the own bucket's next.
        let rest = SettleCursor { finished_day: 20_780, accounts: 3, ..SettleCursor::default() };
        let off = |i| ListPlace::OffRoster { index: i };
        assert_eq!(next_payout(&rest, off(12), Some(20_770), (40, 10, 3), 4).last_day, 20_780);
        assert_eq!(next_payout(&rest, off(13), Some(20_770), (40, 10, 3), 4).last_day, 20_781);
        assert_eq!(next_payout(&rest, off(17), Some(20_770), (40, 10, 3), 4).last_day, 20_782);
        let wait = next_payout(&rest, off(2), Some(20_770), (40, 10, 3), 4);
        assert_eq!(
            (wait.last_day, wait.first_day, wait.day, wait.expected),
            (20_780 + 1 + (27 + 2) / 4, 20_771, 20_789, true)
        );
        // On the settle's list during a walk: in it, at next or above and
        // below walkEnd, the walk under way pays; one listed while the walk
        // runs, at walkEnd or past it, waits for the next walk, after the
        // walk's last day (7.4 at the cut head, review (a)'s L1).
        let walk = SettleCursor {
            finished_day: 20_779,
            day: 20_780,
            last_day: 20_781,
            accounts: 5,
            walk_end: 3,
            prev_day_end: 3,
            day_end: 3,
            next: 1,
            ..SettleCursor::default()
        };
        let at = |i| next_payout(&walk, ListPlace::Settle { index: i }, None, (0, 0, 0), 1);
        assert_eq!(at(2), NextPayout { day: 20_782, first_day: 20_780, last_day: 20_781, expected: false });
        for i in [3, 4] {
            assert_eq!(at(i), NextPayout { day: 20_783, first_day: 20_782, last_day: 20_782, expected: false }, "{i}");
        }
        assert_eq!(at(0).last_day, 20_782, "passed: the next walk");
        // On the settle's list with no walk under way: the next walk, of
        // one day; a first day no later than the last.
        let on = next_payout(&rest, ListPlace::Settle { index: 1 }, Some(20_790), (0, 0, 0), 1);
        assert_eq!(on, NextPayout { day: 20_782, first_day: 20_781, last_day: 20_781, expected: false });
        // The pace: a day's units by the share, at most ceil(count / days),
        // at least 1. Rule version 1's unit is 53,800 RU.
        let p = work::Prices::V1;
        assert_eq!(off_unit_estimate(&p), 53_800);
        assert_eq!(off_roster_pace(1_000_000, 7, 2_880, 270_000, 53_800), 14_453, "by the share");
        assert_eq!(off_roster_pace(100_000, 7, 2_880, 270_000, 53_800), 14_286, "by the days");
        assert_eq!(off_roster_pace(10_000, 7, 2_880, 270_000, 53_800), 1_429);
        assert_eq!((off_roster_pace(0, 7, 2_880, 270_000, 53_800), off_roster_pace(5, 7, 1, 1, 53_800)), (1, 1));
    }

    /// 7.4's prices under `vestRule` 2 (D181, the draft rules),
    /// each table its own: the VestEntries read at
    /// 3,248 bytes, 5,200, by 5.4's size step (the reference's
    /// `read_ru_of_size`, here in integers: the sum times 870, so 268.9 x 4
    /// and 36 / 87 a byte are whole, then the calibration 0.84 as 84/100,
    /// rounded up to 100), which gives `READ_RU` at 151 bytes; a unit's
    /// VestEntries and first day, 5,700; a further day 1,000 and a run
    /// 1,500, alike in both tables; a fold 11,400; the start's
    /// ForfeitEntries 5,200; the best-effort unit
    /// 59,500, and its rate at offRosterWorkBps 2,000 and 1,350 (vector
    /// `linearVesting`, `budget`: 19,361 and 13,068 accounts a day).
    #[test]
    fn the_linear_prices() {
        let read_of_size = |bytes: u64| {
            // 870 x (1,597 + 333 + 268.9 x 4 + 36 x (bytes - 64) / 87),
            // then / 870 / 0.84, up to 100.
            let x870 = 870 * (1_597 + 333) + 87 * 10_756 + 360 * (bytes - 64);
            (x870 * 100).div_ceil(870 * 84 * 100) * 100
        };
        assert_eq!((read_of_size(151), read_of_size(crate::linear::VEST_RECORD_BYTES.into())), (3_700, 5_200));
        assert_eq!(work::VEST_READ_RU, read_of_size(3_248));
        let (v, l) = (work::Prices::V1, work::Prices::L);
        assert_eq!(
            (v.vest_entries(), v.pool_entries(), v.linear_day(), v.linear_range(), v.linear_fold()),
            (5_700, 5_200, 1_000, 1_500, 11_400)
        );
        assert_eq!(
            (l.vest_entries(), l.pool_entries(), l.linear_day(), l.linear_range(), l.linear_fold()),
            (1_000, 500, 1_000, 1_500, 2_000)
        );
        // The linear range is the closed form's price; a further linear day
        // is twice the vesting step's.
        assert_eq!((v.linear_range(), v.linear_day()), (v.closed_form(), 2 * v.day_vest()));
        let unit = off_unit_estimate_linear(&v);
        assert_eq!((unit, unit - off_unit_estimate(&v)), (59_500, 5_700));
        let share = |bps: u64| 2_000_000 * bps / 10_000;
        assert_eq!((2_880 * share(2_000) / unit, 2_880 * share(1_350) / unit), (19_361, 13_068));
        // The switch reads and deletes each list: 5,200 and 500.
        use crate::switch::work::Prices as Switch;
        assert_eq!((Switch::V1.vest_entries(), Switch::L.vest_entries()), (5_200, 500));
    }
}
