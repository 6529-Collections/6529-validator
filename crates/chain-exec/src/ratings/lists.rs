//! A rating's records and the index lists the daily reduction walks
//! (CHAIN-SPEC §5.5, §5.6).
//!
//! ```text
//! Rating[rater, matter, targetKind, target, category] = (value, updatedHeight, viaGrant, index)
//! RatingByTarget[targetKind, target, matter, category, rater]   (presence)
//! RatingTotal[targetKind, target, matter, category]   = (int128 sum, uint64 raters)
//! RaterBudget[rater, matter]  = (spent, count, raterIndex)
//! RatingAt[rater, matter, i]  = the rater's i-th rating of the matter, i < count
//! RaterAt[matter, i]          = the matter's i-th rater, i < RatingScan.raters1 or raters2,
//!                               or RaterCount[matter].raters from matter 3 (P61 1.15)
//! ```
//!
//! - A REP rating counts in its category's total and in ALL's
//!   (`0xff..ff`); a NIC rating in its own only. A wave's REP, state matter
//!   3 (P61 1.15), counts as REP does, its category zero included. A
//!   total's `raters` counts ratings, ALL's included.
//! - A new rating takes the next index of its rater's list; a rater's
//!   first rating of a matter adds the rater to the matter's list.
//! - An entry leaves a list by swap: the last entry moves into its place
//!   and the count falls. A rater whose last rating goes leaves the
//!   matter's list, and while the matter is being scanned `scanNext`
//!   becomes `min(scanNext, the new count)`.
//!
//! RATING_SET and the reduction both change ratings through `set` and
//! `reduce_one`, so the lists hold the same way whichever writes.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;

use crate::error::ExecError;
use crate::typed::{self, RaterAt, RaterBudget, RaterCount, Rating, RatingAt, RatingScan, RatingTotal};

/// Matters: REP and NIC.
pub const REP: u8 = 1;
pub const NIC: u8 = 2;
/// State matter 3, a wave's REP (P61 1.15): a RATING_SET with a WAVE
/// target keys every record under it, so wave REP has its own budget,
/// lists and totals. Its raters count in `RaterCount[3]`.
pub const WAVE_REP: u8 = 3;

/// REP's ALL category: the key of a matter's total over every category.
pub const ALL: B32 = [0xff; 32];

/// Where a rating sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RatingKey {
    pub rater: B32,
    pub matter: u8,
    pub target_kind: u8,
    pub target: B32,
    pub category: B32,
}

impl RatingKey {
    pub fn rating(&self) -> Vec<u8> {
        keys::rating(&self.rater, self.matter, self.target_kind, &self.target, &self.category)
    }

    fn by_target(&self) -> Vec<u8> {
        keys::rating_by_target(self.target_kind, &self.target, self.matter, &self.category, &self.rater)
    }

    /// The totals the rating counts in: its category's, and ALL's for REP
    /// and a wave's REP.
    fn totals(&self) -> Vec<Vec<u8>> {
        let mut out = vec![keys::rating_total(self.target_kind, &self.target, self.matter, &self.category)];
        if matches!(self.matter, REP | WAVE_REP) {
            out.push(keys::rating_total(self.target_kind, &self.target, self.matter, &ALL));
        }
        out
    }

    fn at(&self) -> RatingAt {
        RatingAt { target_kind: self.target_kind, target: self.target, category: self.category }
    }
}

fn scan(s: &dyn StateWrite) -> Result<RatingScan, ExecError> {
    typed::get::<RatingScan, _>(s, &keys::rating_scan())
}

/// The raters of `matter`: RatingScan's `raters1` and `raters2` for REP and
/// NIC, `RaterCount[matter]` from matter 3 (P61 1.15); absent reads 0.
pub fn raters<V: StateView + ?Sized>(view: &V, matter: u8) -> Result<u32, ExecError> {
    match matter {
        REP | NIC => Ok(typed::get::<RatingScan, _>(view, &keys::rating_scan())?.raters(matter)),
        _ => Ok(typed::get::<RaterCount, _>(view, &keys::rater_count(matter))?.raters),
    }
}

/// Sets the raters of `matter` to `n` (`raters`); a RaterCount at 0 is
/// deleted.
fn set_raters(s: &mut dyn StateWrite, matter: u8, n: u32) -> Result<(), ExecError> {
    match matter {
        REP | NIC => {
            let mut sc = scan(s)?;
            sc.set_raters(matter, n);
            typed::put(s, &keys::rating_scan(), &sc)
        }
        _ => typed::put(s, &keys::rater_count(matter), &RaterCount { raters: n }),
    }
}

fn bad(why: &'static str) -> ExecError {
    ExecError::Invariant(why)
}

/// `trunc(value x num / den)`, rounded toward zero, over a 128-bit
/// product: it keeps the value's sign and never raises its size when
/// `num <= den`.
pub fn reduce_value(value: i64, num: u64, den: u64) -> Result<i64, ExecError> {
    if den == 0 {
        return Err(bad("a reduction with den 0"));
    }
    let q = u128::from(value.unsigned_abs()) * u128::from(num) / u128::from(den);
    let q = i128::try_from(q).map_err(|_| bad("a reduced rating past int64"))?;
    i64::try_from(if value < 0 { -q } else { q }).map_err(|_| bad("a reduced rating past int64"))
}

/// Adds `dsum` to the totals the rating counts in, and `draters` to their
/// rating counts.
fn add_totals(s: &mut dyn StateWrite, k: &RatingKey, dsum: i128, draters: i64) -> Result<(), ExecError> {
    for tk in k.totals() {
        let mut t = typed::get::<RatingTotal, _>(&*s, &tk)?;
        t.sum = t.sum.checked_add(dsum).ok_or(bad("a rating total past int128"))?;
        t.raters = t.raters.checked_add_signed(draters).ok_or(bad("a total's raters below zero"))?;
        typed::put(s, &tk, &t)?;
    }
    Ok(())
}

/// The new `spent`: `spent - |old| + |new|`, exactly.
fn respend(spent: u64, old: i64, new: i64) -> Result<u64, ExecError> {
    let v = i128::from(spent) - i128::from(old.unsigned_abs()) + i128::from(new.unsigned_abs());
    u64::try_from(v).map_err(|_| bad("a rater's spent out of range"))
}

/// Whether a new rating at `k` would take one of its totals' `raters` past
/// 2^64 - 1 (5.5: RATING_SET's 0x1008).
pub fn raters_full<V: StateView + ?Sized>(view: &V, k: &RatingKey) -> Result<bool, ExecError> {
    for tk in k.totals() {
        if typed::get::<RatingTotal, _>(view, &tk)?.raters == u64::MAX {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Sets the rating at `k` to `value` (0 deletes it), as RATING_SET does:
/// `updatedHeight` is `height` and `viaGrant` is `via_grant`. Returns the
/// old value. A value equal to the old one writes nothing.
pub fn set(s: &mut dyn StateWrite, k: &RatingKey, value: i64, height: u64, via_grant: &B32) -> Result<i64, ExecError> {
    let rk = k.rating();
    let had = records::exists(&*s, &rk)?;
    let old = typed::get::<Rating, _>(&*s, &rk)?;
    if value == old.value {
        return Ok(old.value);
    }
    match (had, value) {
        (false, _) => add(s, k, value, height, via_grant)?,
        (true, 0) => remove(s, k, &old)?,
        (true, _) => {
            add_totals(s, k, i128::from(value) - i128::from(old.value), 0)?;
            let bk = keys::rater_budget(&k.rater, k.matter);
            let mut rb = typed::get::<RaterBudget, _>(&*s, &bk)?;
            rb.spent = respend(rb.spent, old.value, value)?;
            typed::put(s, &bk, &rb)?;
            typed::put(s, &rk, &Rating { value, updated_height: height, via_grant: *via_grant, index: old.index })?;
        }
    }
    Ok(old.value)
}

/// A new rating: the next index of its rater's list, the rater added to
/// the matter's list if it is the rater's first.
fn add(s: &mut dyn StateWrite, k: &RatingKey, value: i64, height: u64, via_grant: &B32) -> Result<(), ExecError> {
    let bk = keys::rater_budget(&k.rater, k.matter);
    let mut rb = if records::exists(&*s, &bk)? {
        typed::get::<RaterBudget, _>(&*s, &bk)?
    } else {
        let i = raters(&*s, k.matter)?;
        typed::put(s, &keys::rater_at(k.matter, i), &RaterAt { rater: k.rater })?;
        set_raters(s, k.matter, i.checked_add(1).ok_or(bad("a rater list past 2^32"))?)?;
        RaterBudget { spent: 0, count: 0, rater_index: i }
    };
    let i = rb.count;
    typed::put(s, &keys::rating_at(&k.rater, k.matter, i), &k.at())?;
    typed::put(s, &k.rating(), &Rating { value, updated_height: height, via_grant: *via_grant, index: i })?;
    records::write(s, &k.by_target(), vec![])?;
    add_totals(s, k, value.into(), 1)?;
    rb.spent = respend(rb.spent, 0, value)?;
    rb.count = i.checked_add(1).ok_or(bad("a rater's ratings past 2^32"))?;
    typed::put(s, &bk, &rb)
}

/// Deletes the rating `old` at `k`: its list entry leaves by swap, and a
/// rater left with none leaves the matter's list.
fn remove(s: &mut dyn StateWrite, k: &RatingKey, old: &Rating) -> Result<(), ExecError> {
    add_totals(s, k, -i128::from(old.value), -1)?;
    records::remove(s, &k.rating())?;
    records::remove(s, &k.by_target())?;
    let bk = keys::rater_budget(&k.rater, k.matter);
    let mut rb = typed::get_present::<RaterBudget, _>(&*s, &bk, "a rating whose rater has no RaterBudget")?;
    rb.spent = respend(rb.spent, old.value, 0)?;
    let last = rb.count.checked_sub(1).ok_or(bad("a rating outside its rater's list"))?;
    if old.index != last {
        let moved = typed::get_present::<RatingAt, _>(
            &*s,
            &keys::rating_at(&k.rater, k.matter, last),
            "a rating index below the count with no RatingAt",
        )?;
        typed::put(s, &keys::rating_at(&k.rater, k.matter, old.index), &moved)?;
        let mk = RatingKey { target_kind: moved.target_kind, target: moved.target, category: moved.category, ..*k };
        let mut m = typed::get_present::<Rating, _>(&*s, &mk.rating(), "a RatingAt naming no Rating")?;
        m.index = old.index;
        typed::put(s, &mk.rating(), &m)?;
    }
    records::remove(s, &keys::rating_at(&k.rater, k.matter, last))?;
    rb.count = last;
    if rb.count == 0 {
        records::remove(s, &bk)?;
        remove_rater(s, k.matter, rb.rater_index)
    } else {
        typed::put(s, &bk, &rb)
    }
}

/// The rater at `idx` leaves the matter's list by swap; while the matter
/// is scanned, the cursor never points past the list's end.
fn remove_rater(s: &mut dyn StateWrite, matter: u8, idx: u32) -> Result<(), ExecError> {
    let last = raters(&*s, matter)?.checked_sub(1).ok_or(bad("a rater outside the matter's list"))?;
    if idx != last {
        let moved = typed::get_present::<RaterAt, _>(
            &*s,
            &keys::rater_at(matter, last),
            "a rater index below the count with no RaterAt",
        )?
        .rater;
        typed::put(s, &keys::rater_at(matter, idx), &RaterAt { rater: moved })?;
        let mk = keys::rater_budget(&moved, matter);
        let mut mb = typed::get_present::<RaterBudget, _>(&*s, &mk, "a listed rater with no RaterBudget")?;
        mb.rater_index = idx;
        typed::put(s, &mk, &mb)?;
    }
    records::remove(s, &keys::rater_at(matter, last))?;
    set_raters(s, matter, last)?;
    let mut sc = scan(s)?;
    if sc.scan_matter == matter && sc.scan_next > last {
        sc.scan_next = last;
        typed::put(s, &keys::rating_scan(), &sc)?;
    }
    Ok(())
}

/// What `reduce_one` did to a rating: the `viaGrant` it kept and how much
/// its size fell, which the pTDH row's `used` rule reads (P65 section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reduced {
    pub via_grant: B32,
    pub cut: u64,
}

/// The reduction's step for one rating: its rater's i-th rating of the
/// matter becomes `trunc(value x num / den)`, keeping its `updatedHeight`
/// and `viaGrant`; one that reaches 0 is deleted as RATING_SET deletes
/// one.
pub fn reduce_one(
    s: &mut dyn StateWrite,
    rater: &B32,
    matter: u8,
    i: u32,
    num: u64,
    den: u64,
) -> Result<Reduced, ExecError> {
    let at = typed::get::<RatingAt, _>(&*s, &keys::rating_at(rater, matter, i))?;
    let k = RatingKey { rater: *rater, matter, target_kind: at.target_kind, target: at.target, category: at.category };
    let rk = k.rating();
    if !records::exists(&*s, &rk)? {
        return Err(bad("a rating list entry without its rating"));
    }
    let r = typed::get::<Rating, _>(&*s, &rk)?;
    let new = reduce_value(r.value, num, den)?;
    let cut = r.value.unsigned_abs().checked_sub(new.unsigned_abs()).ok_or(bad("a reduction that raises a rating"))?;
    let done = Reduced { via_grant: r.via_grant, cut };
    if new == 0 {
        remove(s, &k, &r)?;
        return Ok(done);
    }
    add_totals(s, &k, i128::from(new) - i128::from(r.value), 0)?;
    let bk = keys::rater_budget(rater, matter);
    let mut rb = typed::get::<RaterBudget, _>(&*s, &bk)?;
    rb.spent = respend(rb.spent, r.value, new)?;
    typed::put(s, &bk, &rb)?;
    typed::put(s, &rk, &Rating { value: new, ..r })?;
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;

    fn key(rater: u8, target: u8, matter: u8) -> RatingKey {
        let category = if matter == REP { [0xca; 32] } else { [0; 32] };
        RatingKey { rater: [rater; 32], matter, target_kind: 1, target: [target; 32], category }
    }

    fn rating(s: &State, k: &RatingKey) -> Option<Rating> {
        records::exists(s, &k.rating()).unwrap().then(|| typed::get::<Rating, _>(s, &k.rating()).unwrap())
    }

    fn budget(s: &State, rater: u8, matter: u8) -> RaterBudget {
        typed::get::<RaterBudget, _>(s, &keys::rater_budget(&[rater; 32], matter)).unwrap()
    }

    fn total(s: &State, k: &RatingKey, category: &B32) -> RatingTotal {
        typed::get::<RatingTotal, _>(s, &keys::rating_total(k.target_kind, &k.target, k.matter, category)).unwrap()
    }

    #[test]
    fn a_rating_whose_list_records_are_gone_stops_its_removal() {
        // Removing a rating reads its rater's RaterBudget and the list's
        // last entry: each absence is a broken invariant.
        let mut s = State::new();
        let (a, b) = (key(1, 7, REP), key(1, 8, REP));
        set(&mut s, &a, 500, 3, &[0; 32]).unwrap();
        set(&mut s, &b, 300, 3, &[0; 32]).unwrap();
        let mut gone = s.copy_full();
        records::remove(&mut gone, &keys::rater_budget(&[1; 32], REP)).unwrap();
        let no_budget = ExecError::Invariant("a rating whose rater has no RaterBudget");
        assert_eq!(set(&mut gone, &a, 0, 4, &[0; 32]), Err(no_budget), "no RaterBudget");
        let mut gone = s.copy_full();
        records::remove(&mut gone, &keys::rating_at(&[1; 32], REP, 1)).unwrap();
        let no_entry = ExecError::Invariant("a rating index below the count with no RatingAt");
        assert_eq!(set(&mut gone, &a, 0, 4, &[0; 32]), Err(no_entry), "no last RatingAt");
        // The last entry names a rating that is gone: no rating of zeros
        // takes the freed index.
        let mut gone = s.copy_full();
        records::remove(&mut gone, &b.rating()).unwrap();
        let no_rating = ExecError::Invariant("a RatingAt naming no Rating");
        assert_eq!(set(&mut gone, &a, 0, 4, &[0; 32]), Err(no_rating), "the moved rating");
    }

    #[test]
    fn reductions_round_toward_zero() {
        assert_eq!(reduce_value(500, 300, 1_000), Ok(150));
        assert_eq!(reduce_value(-300, 300, 1_000), Ok(-90));
        assert_eq!(reduce_value(1, 1, 3), Ok(0));
        assert_eq!(reduce_value(-1, 1, 3), Ok(0));
        assert_eq!(reduce_value(i64::MIN, 1, 1), Ok(i64::MIN), "the most negative value keeps its size");
        assert_eq!(reduce_value(i64::MAX, u64::MAX, u64::MAX), Ok(i64::MAX), "a 128-bit product");
        assert!(reduce_value(5, 1, 0).is_err());
        assert!(reduce_value(i64::MAX, 2, 1).is_err(), "never raised past int64");
    }

    #[test]
    fn new_ratings_join_the_lists_and_totals() {
        let mut s = State::new();
        let (a, b) = (key(1, 7, REP), key(1, 8, REP));
        assert_eq!(set(&mut s, &a, 500, 3, &[0; 32]), Ok(0));
        assert_eq!(set(&mut s, &b, -300, 4, &[9; 32]), Ok(0));
        set(&mut s, &key(2, 7, REP), 100, 4, &[0; 32]).unwrap();
        set(&mut s, &key(3, 7, NIC), 40, 4, &[0; 32]).unwrap();
        assert_eq!(rating(&s, &b), Some(Rating { value: -300, updated_height: 4, via_grant: [9; 32], index: 1 }));
        assert_eq!(budget(&s, 1, REP), RaterBudget { spent: 800, count: 2, rater_index: 0 });
        assert_eq!(budget(&s, 2, REP).rater_index, 1);
        assert_eq!(budget(&s, 3, NIC).rater_index, 0);
        let sc = typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap();
        assert_eq!((sc.raters1, sc.raters2), (2, 1));
        assert_eq!(typed::get::<RatingAt, _>(&s, &keys::rating_at(&[1; 32], REP, 1)).unwrap(), b.at());
        // REP counts in its category and ALL; NIC in its own only.
        assert_eq!(total(&s, &a, &a.category), RatingTotal { sum: 600, raters: 2 });
        assert_eq!(total(&s, &a, &ALL), RatingTotal { sum: 600, raters: 2 });
        let n = key(3, 7, NIC);
        assert_eq!(total(&s, &n, &n.category), RatingTotal { sum: 40, raters: 1 });
        assert_eq!(total(&s, &n, &ALL), RatingTotal::default());
        assert!(records::exists(&s, &a.by_target()).unwrap());
    }

    #[test]
    fn a_change_keeps_its_place_and_a_repeat_writes_nothing() {
        let mut s = State::new();
        let a = key(1, 7, REP);
        set(&mut s, &a, 500, 3, &[9; 32]).unwrap();
        let before = s.roots();
        assert_eq!(set(&mut s, &a, 500, 9, &[0; 32]), Ok(500));
        assert_eq!(s.roots(), before, "the same value: no write");
        assert_eq!(set(&mut s, &a, -200, 5, &[0; 32]), Ok(500));
        assert_eq!(rating(&s, &a), Some(Rating { value: -200, updated_height: 5, via_grant: [0; 32], index: 0 }));
        assert_eq!(budget(&s, 1, REP).spent, 200);
        assert_eq!(total(&s, &a, &ALL), RatingTotal { sum: -200, raters: 1 });
    }

    #[test]
    fn deletions_leave_by_swap() {
        let mut s = State::new();
        let ks: Vec<RatingKey> = (0..3).map(|t| key(1, 10 + t, REP)).collect();
        for (i, k) in ks.iter().enumerate() {
            set(&mut s, k, 10 + i as i64, 1, &[0; 32]).unwrap();
        }
        set(&mut s, &key(2, 10, REP), 5, 1, &[0; 32]).unwrap();
        // The first goes: the last moves into index 0.
        assert_eq!(set(&mut s, &ks[0], 0, 2, &[0; 32]), Ok(10));
        assert_eq!(rating(&s, &ks[0]), None);
        assert!(!records::exists(&s, &ks[0].by_target()).unwrap());
        assert_eq!(rating(&s, &ks[2]).unwrap().index, 0);
        assert_eq!(typed::get::<RatingAt, _>(&s, &keys::rating_at(&[1; 32], REP, 0)).unwrap(), ks[2].at());
        assert!(!records::exists(&s, &keys::rating_at(&[1; 32], REP, 2)).unwrap());
        assert_eq!(budget(&s, 1, REP), RaterBudget { spent: 23, count: 2, rater_index: 0 });
        assert_eq!(total(&s, &ks[0], &ALL), RatingTotal { sum: 5, raters: 1 });
        // The rater's last ratings go: rater 2 moves into its place.
        set(&mut s, &ks[1], 0, 3, &[0; 32]).unwrap();
        set(&mut s, &ks[2], 0, 3, &[0; 32]).unwrap();
        assert!(!records::exists(&s, &keys::rater_budget(&[1; 32], REP)).unwrap());
        assert_eq!(typed::get::<RaterAt, _>(&s, &keys::rater_at(REP, 0)).unwrap().rater, [2; 32]);
        assert_eq!(budget(&s, 2, REP).rater_index, 0);
        assert!(!records::exists(&s, &keys::rater_at(REP, 1)).unwrap());
        assert_eq!(typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap().raters1, 1);
    }

    #[test]
    fn a_rater_leaving_the_scanned_matter_pulls_the_cursor_in() {
        let mut s = State::new();
        for r in 0..3 {
            set(&mut s, &key(r, 1, REP), 5, 1, &[0; 32]).unwrap();
        }
        let sc =
            RatingScan { scan_day: 9, scan_matter: REP, scan_next: 3, ..typed::get(&s, &keys::rating_scan()).unwrap() };
        typed::put(&mut s, &keys::rating_scan(), &sc).unwrap();
        set(&mut s, &key(2, 1, REP), 0, 2, &[0; 32]).unwrap();
        assert_eq!(typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap().scan_next, 2);
        // A rater of the other matter leaving moves nothing.
        set(&mut s, &key(5, 1, NIC), 5, 2, &[0; 32]).unwrap();
        set(&mut s, &key(5, 1, NIC), 0, 3, &[0; 32]).unwrap();
        assert_eq!(typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap().scan_next, 2);
    }

    #[test]
    fn reducing_one_keeps_its_version_and_deletes_at_zero() {
        let mut s = State::new();
        let (a, b) = (key(1, 7, REP), key(1, 8, REP));
        set(&mut s, &a, 500, 3, &[9; 32]).unwrap();
        set(&mut s, &b, 1, 4, &[0; 32]).unwrap();
        reduce_one(&mut s, &[1; 32], REP, 0, 300, 1_000).unwrap();
        assert_eq!(rating(&s, &a), Some(Rating { value: 150, updated_height: 3, via_grant: [9; 32], index: 0 }));
        reduce_one(&mut s, &[1; 32], REP, 1, 300, 1_000).unwrap();
        assert_eq!(rating(&s, &b), None);
        assert_eq!(budget(&s, 1, REP), RaterBudget { spent: 150, count: 1, rater_index: 0 });
        assert_eq!(total(&s, &a, &ALL), RatingTotal { sum: 150, raters: 1 });
        assert!(reduce_one(&mut s, &[1; 32], REP, 1, 1, 2).is_err(), "no rating at index 1");
    }
}
