//! Ratings, their totals and budgets, categories, and the index lists and
//! cursors of the daily reduction (CHAIN-SPEC §4.3, §5.6).

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `Rating[rater, matter, targetKind, target, category]` (0x0701).
    Rating = fam::RATING;
    value: i64 = "value",
    /// The height of the RATING_SET that last set it: its version.
    updated_height: u64 = "updatedHeight",
    /// The grant of the session key that last set it; zero for a wallet.
    via_grant: B32 = "viaGrant",
    /// Its place in the rater's list of the matter (`RatingAt`).
    index: u32 = "index",
}

record! {
    /// `RaterBudget[rater, matter]` (0x0703).
    RaterBudget = fam::RATER_BUDGET;
    /// The sum of the rater's absolute ratings of the matter.
    spent: u64 = "spent",
    /// The rater's ratings of the matter: `RatingAt` 0 to `count - 1`.
    count: u32 = "count",
    /// The rater's place in the matter's rater list (`RaterAt`).
    rater_index: u32 = "raterIndex",
}

record! {
    /// `RatingTotal[targetKind, target, matter, category]` (0x0704).
    RatingTotal = fam::RATING_TOTAL;
    sum: i128 = "sum",
    /// The ratings counted, one per rater of the target in the category.
    raters: u64 = "raters",
}

record! {
    /// `Category[categoryId]` (0x0705): a REP category.
    Category = fam::CATEGORY;
    name: String = "name",
    created_height: u64 = "createdHeight",
}

record! {
    /// `RatingAt[rater, matter, i]` (0x0706): a rater's i-th rating.
    RatingAt = fam::RATING_AT;
    target_kind: u8 = "targetKind",
    target: B32 = "target",
    category: B32 = "category",
}

record! {
    /// `RaterAt[matter, i]` (0x0707): a matter's i-th rater.
    RaterAt = fam::RATER_AT;
    rater: B32 = "rater",
}

record! {
    /// `RatingScan`, the singleton (0x0708): the rater lists' lengths and
    /// the daily scan's cursor.
    RatingScan = fam::RATING_SCAN;
    /// REP raters: `RaterAt[1, 0..raters1]`.
    raters1: u32 = "raters1",
    /// NIC raters: `RaterAt[2, 0..raters2]`.
    raters2: u32 = "raters2",
    /// The day the scan under way checks against; 0 when none is.
    scan_day: u32 = "scanDay",
    /// The matter being scanned, 1 or 2; 0 when no scan is under way.
    scan_matter: u8 = "scanMatter",
    /// The raters of the matter not yet checked: `RaterAt` 0 to
    /// `scanNext - 1`.
    scan_next: u32 = "scanNext",
    /// The last day whose scan ended.
    finished_day: u32 = "finishedDay",
}

impl RatingScan {
    /// The length of a matter's rater list.
    pub fn raters(&self, matter: u8) -> u32 {
        if matter == 1 {
            self.raters1
        } else {
            self.raters2
        }
    }

    pub fn set_raters(&mut self, matter: u8, n: u32) {
        if matter == 1 {
            self.raters1 = n;
        } else {
            self.raters2 = n;
        }
    }
}

record! {
    /// `RatingReduce`, the singleton (0x0709): the reduction under way.
    RatingReduce = fam::RATING_REDUCE;
    rater: B32 = "rater",
    matter: u8 = "matter",
    /// The ratings not yet reduced: `RatingAt` 0 to `next - 1`.
    next: u32 = "next",
    /// Each rating becomes `trunc(value x num / den)`.
    num: u64 = "num",
    den: u64 = "den",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn every_struct_matches_its_family() {
        check(Rating { value: -5, updated_height: 3, via_grant: [1; 32], index: 2 });
        check(RaterBudget { spent: 9, count: 2, rater_index: 1 });
        check(RatingTotal { sum: -(1 << 70), raters: 3 });
        check(Category { name: "Art".into(), created_height: 4 });
        check(RatingAt { target_kind: 1, target: [2; 32], category: [3; 32] });
        check(RaterAt { rater: [4; 32] });
        check(RatingScan { raters1: 1, raters2: 2, scan_day: 3, scan_matter: 1, scan_next: 1, finished_day: 2 });
        check(RatingReduce { rater: [5; 32], matter: 2, next: 1, num: 10, den: 40 });
    }

    #[test]
    fn rater_list_lengths_by_matter() {
        let mut s = RatingScan::default();
        s.set_raters(1, 4);
        s.set_raters(2, 7);
        assert_eq!((s.raters(1), s.raters(2), s.raters1, s.raters2), (4, 7, 4, 7));
    }
}
