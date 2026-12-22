//! Award vesting (the award vesting specification: D172, D176-D178, D183,
//! D184).
//!
//! Each account keeps one unvested balance `U`. Once a day it receives
//! `ceil(U / 91)` of it, and all of it once `U` is one $6529 or less; its
//! award for the day is then added to `U`, so an award first releases the
//! next day. A forfeiture moves all of `U` to the forfeit pool `P`, which
//! returns to the day's award budget at the same pace, `release(P)` a day.
//! Amounts are base units (18 decimals) in u128; nothing rounds but the
//! one ceiling. `vestDivisor` (0x0904) and `vestDust` (0x0905) are schedule
//! keys (`Vesting`); rule version 1 sets them to `VEST_DIVISOR` and `DUST`,
//! which the free functions here use.

use crate::Error;

/// The 3-month average: each day an account receives 1/91 of its
/// unvested balance, rounded up (D183).
pub const VEST_DIVISOR: u128 = 91;

/// One $6529 (or $fake6529) in base units: a balance at or below it is
/// released whole, so every balance reaches zero (D184).
pub const DUST: u128 = 1_000_000_000_000_000_000;

/// The vesting rule values, schedule keys `vestDivisor` (0x0904, positive)
/// and `vestDust` (0x0905). `Vesting::V1`, rule version 1's, is the
/// default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vesting {
    divisor: u128,
    dust: u128,
}

impl Vesting {
    /// Rule version 1: 91 and one coin.
    pub const V1: Vesting = Vesting { divisor: VEST_DIVISOR, dust: DUST };

    /// The values a rule set gives; `vestDivisor` 0 and `vestDust` 0 are
    /// refused, as P61 3.2 refuses them. 7.4's reverse bound rests on
    /// `vestDust` being at least 1.
    pub fn new(divisor: u16, dust: u128) -> Result<Vesting, Error> {
        if divisor == 0 {
            return Err(Error::InvalidRules("vestDivisor zero"));
        }
        if dust == 0 {
            return Err(Error::InvalidRules("vestDust zero"));
        }
        Ok(Vesting { divisor: divisor.into(), dust })
    }

    /// Values `new` refuses, for this crate's tests of the checks that
    /// refuse them again (`SettleRules::check`).
    #[cfg(test)]
    pub(crate) const fn unchecked(divisor: u16, dust: u128) -> Vesting {
        Vesting { divisor: divisor as u128, dust }
    }

    pub fn divisor(&self) -> u128 {
        self.divisor
    }

    pub fn dust(&self) -> u128 {
        self.dust
    }

    /// The day's release from an unvested balance: `U` if `U <= dust`,
    /// else `ceil(U / divisor)`.
    pub fn release(&self, u: u128) -> u128 {
        if u <= self.dust {
            u
        } else {
            // (U + divisor - 1) div divisor without overflow near u128::MAX.
            u / self.divisor + u128::from(u % self.divisor != 0)
        }
    }

    /// One account's daily step under these values (`settle_account`).
    pub fn settle_account(&self, cycle: u32, u: u128, day: DayInput) -> Result<DayRecord, Error> {
        let (forfeited, u) = match day.incident {
            Some(s) if s.forfeits() => (u, 0),
            _ => (0, u),
        };
        let released = self.release(u);
        let u = u - released;
        let unvested = u.checked_add(day.award).ok_or(Error::Overflow)?;
        Ok(DayRecord { cycle, award: day.award, released, fees: day.fees, forfeited, unvested })
    }

    /// The forfeit pool's daily step under these values (`settle_pool`).
    pub fn settle_pool(&self, p: u128) -> (u128, u128) {
        let q = self.release(p);
        (q, p - q)
    }

    /// 7.4's closed form (CHAIN-SPEC 7.4,
    /// `settle.vest_days`): `u` vested over `j` days that take no award
    /// and forfeit nothing, in one step. For `j - 1` days `u' = floor(u x
    /// R / F)` with `R = closed_ratio(vestDivisor, j - 1)`, then the last
    /// day's daily step, `release(u')`. One day is the daily step exactly,
    /// and a `u` at or below `vestDust` takes the daily step only. The
    /// products are fixed by `j` alone (`closed_ratio`).
    ///
    /// 7.4's bound (the draft rules): the closed
    /// form is not the daily walk. Against `j` daily steps,
    /// `daily_left - 1 <= closed_left <= daily_left + min(j - 1, d)`,
    /// `d` = `vestDivisor`, away from the `vestDust` crossings. Forward,
    /// where the daily steps release everything while `u'` is still above
    /// `vestDust` before the last step: the closed form keeps at most
    /// `(vestDust + d) x (d - 1) / d`, paid one settle later. Reverse,
    /// where `u'` is at or below `vestDust` while the daily steps keep a
    /// balance: they keep at most `(vestDust + 1) x (d - 1) / d`, which the
    /// closed form pays one settle early (small [S] values only). So the
    /// settle is held bit-exact to the reference's algorithm, and to the
    /// daily walk only within this bound (`tests/spec_vest_closed.rs`).
    pub fn vest_days(&self, u: u128, j: u32) -> VestDays {
        if j == 0 {
            return VestDays { released: 0, left: u, products: 0 };
        }
        let (mut left, mut products) = (u, 0);
        if j > 1 && u > self.dust {
            let (r, p) = closed_ratio(self.divisor, j - 1);
            // u is below the supply cap, 2.1e28 < 2^95, but the high half
            // of the 256-bit product is exact for any u128.
            left = crate::arith::mul_hi(u, r);
            products = p;
        }
        left -= self.release(left);
        VestDays { released: u - left, left, products }
    }
}

/// What `Vesting::vest_days` gives: the days' release, what stays
/// unvested, and the fixed-point products taken.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VestDays {
    pub released: u128,
    pub left: u128,
    pub products: u32,
}

/// 7.4's closed form's ratio `((d - 1) / d)^n`, `n >= 1`, in 128-bit fixed
/// point, `F = 2^128` (`settle.closed_ratio`): `r = floor(F x (d - 1) /
/// d)`; `R` starts at `r` and, for each bit of `n` after its top one,
/// from the top down, becomes `floor(R x R / F)` and then, when the bit is
/// 1, `floor(R x r / F)`. Both factors are below 2^128, so each product
/// is exact in 256 bits (`arith::mul_hi`). Returns `R` and the products
/// taken: (bit length of `n`) - 1 squarings and (ones in `n`) - 1
/// multiplications. `d` is a valid `vestDivisor`, 1 or more; `n` 0 is
/// taken as 1 (`vest_days` asks for `j - 1` only when `j >= 2`).
pub fn closed_ratio(d: u128, n: u32) -> (u128, u32) {
    // floor(2^128 (d - 1) / d) = 2^128 - ceil(2^128 / d)
    // = (2^128 - 1) - floor((2^128 - 1) / d), with no 2^128 in u128.
    let r = u128::MAX - u128::MAX / d.max(1);
    let n = n.max(1);
    let (mut big, mut products) = (r, 0);
    for i in (0..n.ilog2()).rev() {
        big = crate::arith::mul_hi(big, big);
        products += 1;
        if (n >> i) & 1 == 1 {
            big = crate::arith::mul_hi(big, r);
            products += 1;
        }
    }
    (big, products)
}

impl Default for Vesting {
    fn default() -> Vesting {
        Vesting::V1
    }
}

/// The day's release from an unvested balance under rule version 1:
/// 0 if `U` is 0; `U` if `U <= DUST`; else `ceil(U / 91)`.
pub fn release(u: u128) -> u128 {
    if u <= DUST {
        u
    } else {
        // (U + 90) div 91 without overflow near u128::MAX.
        u / VEST_DIVISOR + u128::from(u % VEST_DIVISOR != 0)
    }
}

/// The ladder step of an incident taking effect (D113, D114).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IncidentStep {
    /// A first isolated incident: 30 cycles out, nothing forfeited.
    One = 1,
    /// 365 cycles out; the unvested balance is forfeited.
    Two = 2,
    /// 1,461 cycles out; the unvested balance is forfeited.
    Three = 3,
}

impl IncidentStep {
    /// 1, 2 or 3; anything else is no step.
    pub fn from_u8(v: u8) -> Option<IncidentStep> {
        match v {
            1 => Some(IncidentStep::One),
            2 => Some(IncidentStep::Two),
            3 => Some(IncidentStep::Three),
            _ => None,
        }
    }

    /// Steps 2 and 3 forfeit the unvested balance; step 1 nothing (D172).
    pub fn forfeits(self) -> bool {
        matches!(self, IncidentStep::Two | IncidentStep::Three)
    }
}

/// What one account's day brings: the award `A`, the fees `Phi` accrued
/// over the day's blocks, and an incident taking effect, if any. The daily
/// settle (`settle::settle_day`) gives an account with an incident no
/// award, since the incident excludes it from the cycle; this step itself
/// takes whatever award it is given.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DayInput {
    pub award: u128,
    pub fees: u128,
    pub incident: Option<IncidentStep>,
}

/// The daily record of one account (spec §5, D174, D177): the source of
/// the validator's tax records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DayRecord {
    /// The TDH cycle.
    pub cycle: u32,
    /// `A_N`: the award, added to `U`.
    pub award: u128,
    /// `R_N`: released, spendable at once.
    pub released: u128,
    /// `Phi_N`: fees credited directly, without vesting.
    pub fees: u128,
    /// `F`: forfeited to the pool.
    pub forfeited: u128,
    /// `U` after the step.
    pub unvested: u128,
}

/// One account's daily step (spec §4), in its order: forfeiture, release,
/// fees, award. `u` is the account's unvested balance before the step;
/// the record holds it after. The caller credits `released + fees` to the
/// account's `rewardTo`, and `forfeited` to the forfeit pool. The only
/// error is a sum past u128, which a supply capped at 2.1e28 base units
/// never reaches.
pub fn settle_account(cycle: u32, u: u128, day: DayInput) -> Result<DayRecord, Error> {
    Vesting::V1.settle_account(cycle, u, day)
}

/// The forfeit pool's daily step (D184): `Q = release(P)` returns to the
/// day's award budget; the pool keeps `P - Q`.
pub fn settle_pool(p: u128) -> (u128, u128) {
    Vesting::V1.settle_pool(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_rule() {
        assert_eq!(release(0), 0);
        assert_eq!(release(1), 1);
        assert_eq!(release(DUST), DUST);
        // Just above DUST: ceil, never zero.
        assert_eq!(release(DUST + 1), (DUST + 1).div_ceil(91));
        assert_eq!(release(91 * DUST), DUST);
        assert_eq!(release(91 * DUST + 1), DUST + 1);
        assert_eq!(release(u128::MAX), u128::MAX / 91 + 1);
    }

    #[test]
    fn the_step_order() {
        // An incident at step 2 forfeits everything before the release, and
        // its fees are still credited.
        let two = Some(IncidentStep::Two);
        let r = settle_account(30, 500 * DUST, DayInput { award: 0, fees: 3, incident: two }).unwrap();
        assert_eq!(r, DayRecord { cycle: 30, award: 0, released: 0, fees: 3, forfeited: 500 * DUST, unvested: 0 });
        // Step 3 the same; step 1 forfeits nothing.
        let three = settle_account(30, 9, DayInput { incident: Some(IncidentStep::Three), ..DayInput::default() });
        assert_eq!(three.unwrap().forfeited, 9);
        let one = Some(IncidentStep::One);
        let r = settle_account(30, 182 * DUST, DayInput { award: 0, fees: 0, incident: one }).unwrap();
        assert_eq!((r.forfeited, r.released, r.unvested), (0, 2 * DUST, 180 * DUST));
        // An award is never released the day it is earned.
        let r = settle_account(0, 0, DayInput { award: 1000 * DUST, ..DayInput::default() }).unwrap();
        assert_eq!((r.released, r.unvested), (0, 1000 * DUST));
        assert_eq!(
            settle_account(0, u128::MAX - 1, DayInput { award: u128::MAX, ..DayInput::default() }),
            Err(Error::Overflow)
        );
    }

    #[test]
    fn incident_steps() {
        assert_eq!(IncidentStep::from_u8(0), None);
        assert_eq!(IncidentStep::from_u8(4), None);
        let steps: Vec<bool> = (1..=3).map(|v| IncidentStep::from_u8(v).unwrap().forfeits()).collect();
        assert_eq!(steps, vec![false, true, true]);
    }

    #[test]
    fn the_vesting_values_are_parameters() {
        // Rule version 1's values are the default and the free functions'.
        assert_eq!(Vesting::default(), Vesting::V1);
        assert_eq!((Vesting::V1.divisor(), Vesting::V1.dust()), (91, DUST));
        assert_eq!(Vesting::new(91, DUST), Ok(Vesting::V1));
        assert_eq!(Vesting::new(0, DUST), Err(Error::InvalidRules("vestDivisor zero")));
        // vestDust at least 1 (3.2): 7.4's reverse bound rests on it.
        assert_eq!(Vesting::new(91, 0), Err(Error::InvalidRules("vestDust zero")));
        assert_eq!(Vesting::new(91, 1).map(|v| v.dust()), Ok(1));
        // Another rule set's: a 30-day divisor and a dust line of 10.
        let v = Vesting::new(30, 10).unwrap();
        assert_eq!((v.release(10), v.release(11), v.release(60), v.release(61)), (10, 1, 2, 3));
        let r = v.settle_account(1, 61, DayInput { award: 5, ..DayInput::default() }).unwrap();
        assert_eq!((r.released, r.unvested), (3, 63));
        assert_eq!(v.settle_pool(300), (10, 290));
        assert_eq!(release(91 * DUST), Vesting::V1.release(91 * DUST));
    }

    #[test]
    fn the_pool_drains_like_an_account() {
        let (q, p) = settle_pool(91 * DUST);
        assert_eq!((q, p), (DUST, 90 * DUST));
        assert_eq!(settle_pool(DUST), (DUST, 0));
        assert_eq!(settle_pool(0), (0, 0));
    }
}
