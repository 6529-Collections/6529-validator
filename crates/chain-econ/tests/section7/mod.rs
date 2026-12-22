//! Section 7's test models (CHAIN-SPEC, move 4): a
//! model of the settle's state and its bookkeeping, written from the spec's
//! 7.2 to 7.5 and the reference's `settle.py`, and the money it calls
//! through [`Money`], so that one replay runs twice. [`Port`] is the
//! reference's money ported to Rust (`port`), and [`Src`] is chain-econ's.
//! Each step of each log is checked against the vectors both ways, so the
//! port is checked against the reference and chain-econ against both.
//!
//! - `port`: the money, from settle.py;
//! - `model`: the records and settle.py's lists, ranges, folds, leavers,
//!   the off-roster list and its walk, and the walk in chunks;
//! - `replay`: the logs, block by block, against their vectors;
//! - `awards`: what section 1's award delivery logs add to a replay (1.13);
//! - `switch`: what section 3's switch to $6529 adds (3.6).
//!
//! Assumption: the money chain-econ has not shipped yet for move 4 (the
//! start over a range, the unit over a bucket's days, the passed fold) is
//! composed in [`Src`] from chain-econ's primitives by the port's loops,
//! the trait's default bodies, until each lands (E2 to E6); [`Src`] then
//! overrides each with chain-econ's own.

#![allow(dead_code)]

pub mod awards;
pub mod chain;
pub mod linear;
pub mod model;
pub mod port;
pub mod replay;
pub mod shadow;
pub mod switch;

use chain_econ::daily::{self, work, AwardSplit, DayKey, LinearRule, SettlePrices, SettleRules, SettleValues};
use chain_econ::linear::{Linear, VestEntry};
use chain_econ::vesting::Vesting;

pub type B32 = [u8; 32];

/// vestDivisor and vestDust.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vest {
    pub divisor: u128,
    pub dust: u128,
}

/// An AwardSplit (7.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Split {
    pub amount: u128,
    pub total: u128,
    pub cut_remainder: u128,
    pub cut_key: B32,
}

/// The four splits, in SettleCursor's order: proposerIssue, voterIssue,
/// proposerReturn, voterReturn.
pub type Splits = [Split; 4];

/// The settle's prices a unit adds beyond its kind's (7.5's work table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnitPrices {
    pub day_vest: u64,
    pub day_keyday: u64,
    pub closed_form: u64,
    /// 7.4 under vestRule 2 (D181): a unit's VestEntries with its first
    /// day, a further linear day, a linear run, and the start's
    /// ForfeitEntries.
    pub vest_entries: u64,
    pub linear_day: u64,
    pub linear_range: u64,
    pub pool_entries: u64,
    /// Rule version 1's prices, else rule set L's.
    pub v1: bool,
}

/// 7.4 under vestRule 2 in the rule set in force (D181, settle.py's
/// `linear` and `linear_from`): A, the day the entry that sets vestRule 2
/// activates, the linear divisor, and the release in force on day A - 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lin {
    pub a_day: u32,
    pub divisor: u32,
    pub before: Vest,
}

/// One key of a day at the start: its weights and its account's step.
#[derive(Clone, Copy, Debug)]
pub struct StartKey {
    pub key: B32,
    pub blocks: u128,
    pub votes: u128,
    pub step: u8,
}

/// One day of a walk at its start.
#[derive(Clone, Debug)]
pub struct StartDay {
    pub day: u32,
    pub issuance_start_day: u32,
    pub proposer_share_bps: u16,
    pub vest: Vest,
    pub slots: u128,
    pub vote_total: u128,
    pub keys: Vec<StartKey>,
    pub prices: UnitPrices,
    pub start_per_key: u64,
    /// The walk's rule set under vestRule 2, else None.
    pub lin: Option<Lin>,
}

/// What a walk's start fixes for one day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DayStart {
    pub day: u32,
    pub issuance: u128,
    pub returned: u128,
    pub splits: Splits,
    pub keys: u32,
    /// The day's start work, 7.5's price a key.
    pub work: u64,
    /// The walk's running values before the day (Asset.issued and
    /// FORFEIT_POOL), and what its earning keys take of D and of Q.
    pub issued_before: u128,
    pub pool_before: u128,
    pub paid_issue: u128,
    pub paid_return: u128,
}

/// What one unit's days did, as settle.py's TRACE gives it to the linear
/// log's model (`vectors_linear.Model`): the day's
/// award (issue and return shares) on each day that takes one, the days a
/// step 2 or 3 forfeits, each run's first forfeit day by the run's first
/// day, and the last day that takes an award (`awardTo`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettleTrace {
    pub awards: std::collections::BTreeMap<u32, u128>,
    pub forfeits: Vec<u32>,
    pub runs: std::collections::BTreeMap<u32, Option<u32>>,
    pub award_to: u32,
}

/// settle.py's TRACE while the linear log runs: each unit's
/// (`SettleTrace`), by (account, keyId, last day), and each start's days'
/// paid-back shares of Q, by the walk's first day.
#[derive(Clone, Debug, Default)]
pub struct Trace {
    pub settles: std::collections::BTreeMap<(B32, B32, u32), SettleTrace>,
    pub starts: std::collections::BTreeMap<u32, Vec<u128>>,
}

/// One award day of a key bucket's unit: its KeyDay when it names the
/// bucket's account, and the day's splits.
#[derive(Clone, Copy, Debug)]
pub struct DayAward {
    pub day: u32,
    pub key_day: Option<(u128, u128)>,
    pub splits: Splits,
    pub has_keys: bool,
}

/// An Incident record (7.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Incident {
    pub from_day: u32,
    pub to_day: u32,
    pub step: u8,
    pub excluded_until_day: u32,
    pub last_incident_day: u32,
    pub prev_incident_day: u32,
}

/// A unit's days, `first` to `last`, of the bucket of `key` (None for the
/// own bucket).
#[derive(Clone, Copy, Debug)]
pub struct DaysIn<'a> {
    pub key: Option<B32>,
    pub first: u32,
    pub last: u32,
    pub last_day: u32,
    pub walk_first: u32,
    /// The step the account's first unit held, for a unit of the settle's
    /// walk; None for the best-effort walk and a destination's settle.
    pub held_step: Option<u8>,
    pub incident: Incident,
    pub unvested: u128,
    pub fees: u128,
    pub forfeit_pool: u128,
    pub vest: Vest,
    pub prices: UnitPrices,
    pub awards: &'a [DayAward],
    /// Under vestRule 2: the rule, and the bucket's VestEntries at the
    /// unit.
    pub lin: Option<Lin>,
    pub entries: &'a [VestEntry],
}

/// What a unit's days come to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DaysOut {
    pub released: u128,
    pub forfeited: u128,
    pub award: u128,
    pub issued: u128,
    pub unvested: u128,
    pub forfeit_pool: u128,
    pub work: u64,
    /// Under vestRule 2, the bucket's VestEntries after its days from A;
    /// None when no day was from A.
    pub entries: Option<Vec<VestEntry>>,
}

/// A linked or own fold into a bucket the walk has passed: the moved part
/// settles over `day + 1` to `last`.
#[derive(Clone, Copy, Debug)]
pub struct PassedIn<'a> {
    pub day: u32,
    pub last: u32,
    pub walk_first: u32,
    pub incident: Incident,
    pub unvested: u128,
    pub vest: Vest,
    pub prices: UnitPrices,
    pub _days: &'a [DayAward],
}

/// What the moved part's settle releases, forfeits and leaves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PassedOut {
    pub released: u128,
    pub lost: u128,
    pub left: u128,
}

/// The money section 7's model calls. The default bodies of the composed
/// calls are the reference's loops over the primitives.
pub trait Money {
    fn name(&self) -> &'static str;
    fn day_issuance(&self, d: u32) -> u128;
    fn release(&self, v: Vest, u: u128) -> u128;
    /// The closed form over `j` days: (released, left).
    fn vest_days(&self, v: Vest, u: u128, j: u32) -> (u128, u128);
    fn halves(&self, x: u128, bps: u16) -> (u128, u128);
    fn make_split(&self, amount: u128, weights: &[(B32, u128)], total: u128) -> Split;
    fn share(&self, s: &Split, key: &B32, w: u128) -> u128;
    /// Whether the model asks chain-econ's bookkeeping beside its own
    /// (`shadow`).
    fn shadow(&self) -> bool {
        false
    }
    fn start_range(&self, issued: u128, pool: u128, days: &[StartDay]) -> Vec<DayStart> {
        port::start_range(self, issued, pool, days)
    }
    /// The walk's start in either vesting rule: each day's start and,
    /// under vestRule 2, ForfeitEntries after it (None when no day is from
    /// A).
    fn start_walk(
        &self,
        issued: u128,
        pool: u128,
        pool_entries: &[VestEntry],
        days: &[StartDay],
    ) -> (Vec<DayStart>, Option<Vec<VestEntry>>) {
        port::start_walk(self, issued, pool, pool_entries, days)
    }
    fn settle_days(&self, x: &DaysIn<'_>) -> DaysOut {
        port::settle_days(self, x)
    }
    fn passed(&self, x: &PassedIn<'_>) -> PassedOut {
        port::passed(self, x)
    }
    /// A key bucket's fold under vestRule 2: its entries into its own
    /// bucket's, merged by day, or none after a forfeit (D181).
    fn fold_entries(&self, dst: &[VestEntry], src: &[VestEntry], forfeited: bool) -> Vec<VestEntry> {
        if forfeited || src.is_empty() {
            dst.to_vec()
        } else {
            port::merge_entries(dst, src)
        }
    }
}

/// The reference's money, ported.
pub struct Port;

impl Money for Port {
    fn name(&self) -> &'static str {
        "port"
    }
    fn day_issuance(&self, d: u32) -> u128 {
        port::day_issuance(d)
    }
    fn release(&self, v: Vest, u: u128) -> u128 {
        port::release(v, u)
    }
    fn vest_days(&self, v: Vest, u: u128, j: u32) -> (u128, u128) {
        port::vest_days(v, u, j)
    }
    fn halves(&self, x: u128, bps: u16) -> (u128, u128) {
        port::halves(x, bps)
    }
    fn make_split(&self, amount: u128, weights: &[(B32, u128)], total: u128) -> Split {
        port::make_split(amount, weights, total)
    }
    fn share(&self, s: &Split, key: &B32, w: u128) -> u128 {
        port::share(s, key, w)
    }
}

/// chain-econ's money.
pub struct Src;

fn vesting(v: Vest) -> Vesting {
    Vesting::new(u16::try_from(v.divisor).unwrap(), v.dust).unwrap()
}

/// chain-econ's linear rule from the model's.
fn linear_rule(l: Lin) -> LinearRule {
    LinearRule {
        linear: Linear::new(u16::try_from(l.divisor).unwrap()).unwrap(),
        from_day: l.a_day,
        before: vesting(l.before),
    }
}

/// chain-econ's settle rules for a start or a unit: its vesting values, the
/// linear rule under vestRule 2, and its prices.
fn src_rules(issuance_start_day: u32, proposer_share_bps: u16, vest: Vest, lin: Option<Lin>, v1: bool) -> SettleRules {
    let v = SettleValues {
        issuance_start_day,
        proposer_share_bps,
        vesting: vesting(vest),
        linear: lin.map(linear_rule),
        ..SettleValues::V1
    };
    SettleRules::new(v, if v1 { SettlePrices::V1 } else { SettlePrices::L }).unwrap()
}

fn of_start(s: &daily::DayStart) -> DayStart {
    DayStart {
        day: s.day,
        issuance: s.issuance,
        returned: s.returned,
        splits: [
            of_src(&s.splits.proposer_issue),
            of_src(&s.splits.voter_issue),
            of_src(&s.splits.proposer_return),
            of_src(&s.splits.voter_return),
        ],
        keys: s.keys,
        work: s.work,
        issued_before: s.issued_before,
        pool_before: s.pool_before,
        paid_issue: s.paid_issue,
        paid_return: s.paid_return,
    }
}

fn to_src(s: &Split) -> AwardSplit {
    AwardSplit { amount: s.amount, total: s.total, cut_remainder: s.cut_remainder, cut_key: s.cut_key }
}

fn of_src(s: &AwardSplit) -> Split {
    Split { amount: s.amount, total: s.total, cut_remainder: s.cut_remainder, cut_key: s.cut_key }
}

impl Money for Src {
    fn name(&self) -> &'static str {
        "chain-econ"
    }
    fn shadow(&self) -> bool {
        true
    }
    fn day_issuance(&self, d: u32) -> u128 {
        daily::day_issuance(d)
    }
    fn release(&self, v: Vest, u: u128) -> u128 {
        vesting(v).release(u)
    }
    fn vest_days(&self, v: Vest, u: u128, j: u32) -> (u128, u128) {
        let x = vesting(v).vest_days(u, j);
        (x.released, x.left)
    }
    fn halves(&self, x: u128, bps: u16) -> (u128, u128) {
        daily::halves(x, bps).unwrap()
    }
    fn make_split(&self, amount: u128, weights: &[(B32, u128)], total: u128) -> Split {
        // chain-econ's cut wants its keys ascending; the reference sorts.
        let mut w = weights.to_vec();
        w.sort_by_key(|a| a.0);
        of_src(&daily::make_split(amount, &w, total).unwrap())
    }
    fn share(&self, s: &Split, key: &B32, w: u128) -> u128 {
        daily::share(&to_src(s), key, w).unwrap()
    }

    /// E2's `daily::start_range`.
    fn start_range(&self, issued: u128, pool: u128, days: &[StartDay]) -> Vec<DayStart> {
        let d0 = &days[0];
        let v = SettleValues {
            issuance_start_day: d0.issuance_start_day,
            proposer_share_bps: d0.proposer_share_bps,
            vesting: vesting(d0.vest),
            ..SettleValues::V1
        };
        let rules = SettleRules::new(v, if d0.prices.v1 { SettlePrices::V1 } else { SettlePrices::L }).unwrap();
        let keys: Vec<Vec<DayKey>> = days
            .iter()
            .map(|d| {
                d.keys
                    .iter()
                    .map(|k| DayKey { key_id: k.key, blocks: k.blocks, votes: k.votes, incident: k.step })
                    .collect()
            })
            .collect();
        let ins: Vec<daily::DayIn<'_>> = days
            .iter()
            .zip(&keys)
            .map(|(d, k)| daily::DayIn { day: d.day, slots: d.slots, vote_total: d.vote_total, keys: k })
            .collect();
        daily::start_range(&rules, issued, pool, &ins).unwrap().iter().map(of_start).collect()
    }

    /// E2's `daily::start_walk` (D181).
    fn start_walk(
        &self,
        issued: u128,
        pool: u128,
        pool_entries: &[VestEntry],
        days: &[StartDay],
    ) -> (Vec<DayStart>, Option<Vec<VestEntry>>) {
        let d0 = &days[0];
        let rules = src_rules(d0.issuance_start_day, d0.proposer_share_bps, d0.vest, d0.lin, d0.prices.v1);
        let keys: Vec<Vec<DayKey>> = days
            .iter()
            .map(|d| {
                d.keys
                    .iter()
                    .map(|k| DayKey { key_id: k.key, blocks: k.blocks, votes: k.votes, incident: k.step })
                    .collect()
            })
            .collect();
        let ins: Vec<daily::DayIn<'_>> = days
            .iter()
            .zip(&keys)
            .map(|(d, k)| daily::DayIn { day: d.day, slots: d.slots, vote_total: d.vote_total, keys: k })
            .collect();
        let w = daily::start_walk(&rules, issued, pool, pool_entries, &ins).unwrap();
        (w.days.iter().map(of_start).collect(), w.pool_entries)
    }

    /// E2's `daily::fold_entries` (D181).
    fn fold_entries(&self, dst: &[VestEntry], src: &[VestEntry], forfeited: bool) -> Vec<VestEntry> {
        daily::fold_entries(dst, src, forfeited).unwrap()
    }

    /// E5's `daily::linked_passed`, with E4's `forfeit_day` read with no
    /// held step.
    fn passed(&self, x: &PassedIn<'_>) -> PassedOut {
        let i = &x.incident;
        let inc = daily::Incident {
            from_day: i.from_day,
            to_day: i.to_day,
            step: i.step,
            excluded_until_day: i.excluded_until_day,
            last_incident_day: i.last_incident_day,
            prev_incident_day: i.prev_incident_day,
        };
        let (first, last) = (x.day + 1, x.last);
        let ff = daily::forfeit_day(None, x.walk_first, &inc, first, last);
        let moved = daily::Folded { forfeited: 0, unvested: x.unvested, fees: 0, forfeit_pool: 0 };
        let p = daily::linked_passed(&moved, first, last, ff, &vesting(x.vest)).unwrap();
        assert_eq!((p.first, p.last, p.closed_form), (first, last, last > first), "linked_passed's days");
        PassedOut { released: p.released, lost: p.forfeited, left: p.kept }
    }

    /// E3's `daily::settle_days`.
    fn settle_days(&self, x: &DaysIn<'_>) -> DaysOut {
        let splits: Vec<daily::Splits> = x
            .awards
            .iter()
            .map(|a| daily::Splits {
                proposer_issue: to_src(&a.splits[0]),
                voter_issue: to_src(&a.splits[1]),
                proposer_return: to_src(&a.splits[2]),
                voter_return: to_src(&a.splits[3]),
            })
            .collect();
        let awards: Vec<daily::DayAward<'_>> = x
            .awards
            .iter()
            .zip(&splits)
            .map(|(a, s)| daily::DayAward { day: a.day, key_day: a.key_day, splits: s, has_keys: a.has_keys })
            .collect();
        let i = &x.incident;
        let b = daily::BucketDays {
            key: x.key,
            first: x.first,
            last: x.last,
            last_day: x.last_day,
            walk_first: x.walk_first,
            held_step: x.held_step,
            incident: daily::Incident {
                from_day: i.from_day,
                to_day: i.to_day,
                step: i.step,
                excluded_until_day: i.excluded_until_day,
                last_incident_day: i.last_incident_day,
                prev_incident_day: i.prev_incident_day,
            },
            unvested: x.unvested,
            fees: x.fees,
            forfeit_pool: x.forfeit_pool,
            awards: &awards,
        };
        let s = match x.lin {
            None => {
                let p = if x.prices.v1 { work::Prices::V1 } else { work::Prices::L };
                daily::settle_days(&vesting(x.vest), &p, &b).unwrap()
            }
            // E2's `daily::settle_days_at` (D181): segments by A.
            Some(l) => {
                let rules = src_rules(0, 0, x.vest, Some(l), x.prices.v1);
                daily::settle_days_at(&rules, &b, x.entries).unwrap()
            }
        };
        assert_eq!((s.returned, s.fees, s.cycle), (s.award - s.issued, x.fees, x.last), "settle_days' record");
        DaysOut {
            released: s.released,
            forfeited: s.forfeited,
            award: s.award,
            issued: s.issued,
            unvested: s.unvested,
            forfeit_pool: s.forfeit_pool,
            work: s.work,
            entries: s.entries,
        }
    }
}
