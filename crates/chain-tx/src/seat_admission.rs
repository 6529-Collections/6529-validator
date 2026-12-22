//! The validator seat's reads in IDENTITY_EXIT's and the keyed
//! IDENTITY_MERGE's admission (rule version 14, proposed; P61 "Identity
//! validator seat: rule version 12", its Prices line, and 1.32's and
//! 1.39's lines marked [14]). What the row puts in a rule version's
//! definition (`open`) and what each admission adds.
//!
//! - From rule version 12 every unbinding of native membership reads the
//!   identity's ValidatorSeat once at the read price, found or not
//!   (`work::SEAT_UNBIND_READS`; chain-exec's `validator_seat::unbound`).
//!   IDENTITY_REMOVE's admission counts that read; IDENTITY_EXIT's, one
//!   unbinding, and the keyed IDENTITY_MERGE's, one for each of q's
//!   wallets its start moves, don't, as shipped through rule version 13.
//! - From the row that opens it, where the seat runs, they do:
//!   IDENTITY_EXIT's admission opWork adds one read (`exit_extra`), 3,700
//!   at rule version 6's prices, and IDENTITY_MERGE's adds one for each
//!   wallet its start can move, at most 15 (`merge_extra`), 55,500. A seat
//!   that is absent is still charged its read, as before.
//! - **Gate**: the definition's flag (`Definition::seat_unbind_admission`),
//!   read only where the seat runs (`Rules::seat_unbind_admission`). Rule
//!   set L never runs it; row 14 of the first chain's table sets it, its
//!   `define` calling `open`.
//! - **Below the flag** nothing changes: every admission figure of the
//!   rows before, and of rule version 12 and 13, stays as it is.

use crate::rules::Rules;
use crate::versions::Definition;
use crate::work::{MAX_WALLETS_CEILING, SEAT_UNBIND_READS};

/// The rule version whose row opens the count: a guard the tests hold the
/// table to, not a rule; no rule reads it.
pub const RULE_VERSION: u32 = 14;

/// The most wallets a keyed merge's start moves: q's, which with p's
/// wallet at least one are at most `MAX_WALLETS_CEILING`, so 15.
pub const MOVED_MAX: u64 = MAX_WALLETS_CEILING - 1;

/// Puts the count into `d`. Opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.seat_unbind_admission = true;
}

/// What IDENTITY_EXIT's admission opWork adds: under the flag, where the
/// seat runs, its one unbinding's read of the seat at the read price; else
/// 0.
pub fn exit_extra(rules: &Rules) -> u64 {
    if !rules.seat_unbind_admission() {
        return 0;
    }
    SEAT_UNBIND_READS * rules.prices().read()
}

/// What the keyed IDENTITY_MERGE's admission opWork adds: under the flag,
/// where the seat runs, a read of q's seat for each wallet the start can
/// move, at most `MOVED_MAX`, at the read price; else 0.
pub fn merge_extra(rules: &Rules) -> u64 {
    if !rules.seat_unbind_admission() {
        return 0;
    }
    MOVED_MAX * SEAT_UNBIND_READS * rules.prices().read()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::SigEntry;
    use crate::identity_extras::IdentityExit;
    use crate::merges::IdentityMerge;
    use crate::ops::Op;
    use crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    use crate::work;

    /// The table's rule sets, each with the rows and entries before it, as a
    /// chain runs them; the switch included.
    fn table() -> Vec<(u32, Rules)> {
        let mut r = Rules::v1([1; 32]);
        let mut out = Vec::new();
        for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.version = v;
            r.define(crate::versions::definition(v).unwrap());
            if let Some(p) = crate::versions::entry_params(v) {
                r.apply_params(&p).unwrap_or_else(|e| panic!("rule version {v}'s entry: {e:?}"));
            }
            out.push((v, r.clone()));
        }
        out
    }

    /// The table's rule version 12, the first that runs the seat.
    fn twelve() -> Rules {
        let (_, r) = table().into_iter().find(|(v, _)| *v == 12).expect("row 12");
        assert!(r.validator_seat(), "row 12 runs the seat");
        r
    }

    fn exit() -> Op {
        Op::IdentityExit(IdentityExit { from: [7; 32] })
    }

    fn merge(max_units: u16) -> Op {
        Op::IdentityMerge(IdentityMerge { from: [8; 32], keep_handle: 0, max_units })
    }

    fn admission(op: &Op, r: &Rules) -> u64 {
        work::admission_op_work(op, r).expect("priced")
    }

    /// Rule version 7's row, which never sets it, with
    /// `seat_unbind_admission` set: its digest, the same under any digest
    /// that writes a flag as its name's length and its name
    /// (`Definition::digest`), as delay_cap's ROW7_DELAY_CAP.
    const ROW7_SEAT_UNBIND_ADMISSION: &str = "ed8c7d53dbb9b46f9950222fbe9521df66f4b958ea18602d1894102a08e57571";

    #[test]
    fn the_count_opens_at_the_specs_rule_version() {
        // A deliberate second copy: P61 puts the count at rule version 14.
        // Change it only with the spec.
        assert_eq!(RULE_VERSION, 14);
        assert_eq!(MOVED_MAX, 15);
    }

    #[test]
    fn open_sets_the_flag_and_nothing_else() {
        let b = Definition::of(&twelve());
        assert!(!b.seat_unbind_admission);
        let mut d = b.clone();
        open(&mut d);
        assert!(d.seat_unbind_admission);
        assert_eq!(Definition { seat_unbind_admission: false, ..d.clone() }, b, "operations, fields and prices stay");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), b.digest(), "the flag moves the digest");
        assert!(!Definition::later().seat_unbind_admission, "rule set L");
        let mut row7 = crate::versions::definition(7).expect("rule version 7's row").clone();
        assert!(!row7.seat_unbind_admission, "rule version 7 never sets it");
        open(&mut row7);
        let hex = row7.digest().iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex, ROW7_SEAT_UNBIND_ADMISSION, "rule version 7's row with the flag set");
    }

    /// The table's rows run the count from `RULE_VERSION` on and never
    /// before: the row that opens it sets the flag, every later row keeps
    /// it, and the switch (the version after the last row) keeps the last
    /// row's. The table's rows stop below rule version 14 today, so this
    /// holds with no row setting it, and every shipped rule version, 12 and
    /// its seat among them, prices both operations as before; once row 14
    /// is composed it catches a missing flag, a flag on an earlier row, and
    /// a later row that drops it.
    #[test]
    fn the_table_runs_the_count_from_its_rule_version() {
        let rows = crate::versions::FIRST_CHAIN.len() as u32;
        for (v, r) in table() {
            let on = if v <= rows { v >= RULE_VERSION } else { rows >= RULE_VERSION };
            let d = crate::versions::definition(v).unwrap();
            assert_eq!(d.seat_unbind_admission, on, "rule version {v}'s definition");
            assert_eq!(r.seat_unbind_admission(), on, "rule version {v}'s rule set");
            if !on {
                assert_eq!((exit_extra(&r), merge_extra(&r)), (0, 0), "rule version {v}");
            }
        }
    }

    /// The flag counts only where the seat runs: rule version 11's rule set
    /// (identity policies, no seat) and rule set L ignore it.
    #[test]
    fn the_gate_is_the_flag_where_the_seat_runs() {
        assert!(twelve().with_seat_unbind_admission().seat_unbind_admission());
        assert!(!twelve().seat_unbind_admission(), "row 12 alone");
        let eleven = Rules::control_preview([1; 32], 0);
        assert!(!eleven.validator_seat());
        let flagged = eleven.with_seat_unbind_admission();
        assert!(!flagged.seat_unbind_admission(), "no seat, no count");
        assert_eq!((exit_extra(&flagged), merge_extra(&flagged)), (0, 0));
        assert!(!Rules::with_later_ops([1; 32]).with_seat_unbind_admission().seat_unbind_admission(), "rule set L");
    }

    /// The count P61 pins for rule version 14 (the reference: 1.39's
    /// [14] exit lines, 1.32's [14] lines and the seat section's Prices
    /// line), over the table's row 12, which runs the seat and the pTDH row,
    /// with the flag set and without:
    /// - IDENTITY_EXIT's admission opWork adds one seat read, 214,564 to
    ///   218,264; step 9's bound for one keyType 1 entry, no policy read
    ///   (principal zero), 348,064 to 351,764, so a `maxWork` of 351,763
    ///   passes step 9 at row 12 and is refused 0x1009, header field 14, under
    ///   the flag;
    /// - the keyed IDENTITY_MERGE's admission opWork adds fifteen, 55,500, at
    ///   any `maxUnits`: with two entries and `maxUnits` 0, 502,900 to 558,400;
    ///   and so does step 9's bound at 16 entries, of keyType 1 with or
    ///   without the policy term, and of keyType 6 with it, `maxUnits` 0,
    ///   2,915,664 under the flag.
    #[test]
    fn the_exit_counts_one_seat_read_and_the_keyed_merge_fifteen() {
        let at12 = twelve();
        let at14 = at12.clone().with_seat_unbind_admission();
        assert!(at12.ptdh(), "row 12 runs the pTDH row");
        let read = at12.prices().read();
        assert_eq!(read, 3_700);
        // IDENTITY_EXIT: its admission opWork, 1.39 [14].
        let (before, after) = (admission(&exit(), &at12), admission(&exit(), &at14));
        assert_eq!(after - before, 3_700, "the exit: one seat read");
        assert_eq!(after - before, SEAT_UNBIND_READS * read);
        assert_eq!((before, after), (214_564, 218_264), "the exit's admission opWork with the pTDH row");
        // Its step 9: one keyType 1 entry, no policy read, the least maxWork
        // 348,064 at row 12 and 351,764 under the flag; 351,763 passes at 12
        // and is refused at 14, free, 0x1009 naming header field 14.
        let key1 = |role| SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
        let one = [key1(0)];
        let exit_bound = |r: &Rules| work::admission_bound(&exit(), &one, r, false).expect("priced");
        assert_eq!((exit_bound(&at12), exit_bound(&at14)), (348_064, 351_764), "the exit's step 9 bound");
        assert_eq!(work::check_bound(351_763, exit_bound(&at12)), Ok(()), "351,763 at row 12");
        assert_eq!(
            work::check_bound(351_763, exit_bound(&at14)),
            Err(crate::codes::Reject::header(crate::codes::WORK_EXHAUSTED, 14)),
            "351,763 under the flag"
        );
        assert_eq!(crate::codes::WORK_EXHAUSTED, 0x1009);
        assert_eq!(work::check_bound(351_764, exit_bound(&at14)), Ok(()), "the least under the flag");
        // The keyed IDENTITY_MERGE, its admission opWork at 0 and 48 units.
        for units in [0, 48] {
            let (before, after) = (admission(&merge(units), &at12), admission(&merge(units), &at14));
            assert_eq!(after - before, 55_500, "the merge at {units} units: fifteen seat reads");
            let o = IdentityMerge { from: [8; 32], keep_handle: 0, max_units: units };
            let own = crate::merges::admission_op_work(&o, &at14) - crate::merges::admission_op_work(&o, &at12);
            assert_eq!(own, 55_500, "merges::admission_op_work at {units} units");
        }
        // With two entries and maxUnits 0 (1.32 [14]): the opWork and the
        // second entry's, 502,900 to 558,400.
        let two = |r: &Rules| admission(&merge(0), r) + crate::merges::per_entry_in(r);
        assert_eq!((two(&at12), two(&at14)), (502_900, 558_400), "two entries, maxUnits 0");
        // Step 9's bound for 16 entries of keyType 1 (entry 0 and fifteen of
        // q's), with and without the policy term: 55,500 more.
        let list: Vec<SigEntry> = std::iter::once(key1(0)).chain((0..15).map(|_| key1(5))).collect();
        for has_policy in [false, true] {
            let bound = |r: &Rules| work::admission_bound(&merge(47), &list, r, has_policy).expect("priced");
            assert_eq!(bound(&at14) - bound(&at12), 55_500, "16 entries, the policy term {has_policy}");
        }
        // And 16 of keyType 6 with the policy term, maxUnits 0 (1.32 [14]):
        // 361,200 + 9,800 x 15 + 131,900 + 48,264 + 55,500 + 16 x 135,000
        // + 236 x 50 = 2,915,664.
        let key6 = |role| SigEntry { role, key_type: 6, sig: vec![0; 64], proof: vec![0; 200] };
        let passkeys: Vec<SigEntry> = std::iter::once(key6(0)).chain((0..15).map(|_| key6(5))).collect();
        let edge = |r: &Rules| work::admission_bound(&merge(0), &passkeys, r, true).expect("priced");
        assert_eq!((edge(&at12), edge(&at14)), (2_915_664 - 55_500, 2_915_664), "16 entries of keyType 6");
    }

    /// Every other operation prices as before under the flag: it adds to the
    /// exit and the keyed merge alone.
    #[test]
    fn nothing_else_moves() {
        let (at12, at14) = (twelve(), twelve().with_seat_unbind_admission());
        let ops = [
            Op::IdentityRemove(crate::ops::IdentityRemove { wallet: [9; 20] }),
            Op::IdentityMergeStep(crate::merges::IdentityMergeStep { into: [8; 32], max_units: 48 }),
            Op::IdentityLeave,
            Op::ValidatorSeatSet(crate::validator_seat::ValidatorSeatSet { account: [0; 32] }),
        ];
        for op in &ops {
            assert_eq!(work::admission_op_work(op, &at14), work::admission_op_work(op, &at12), "{op:?}");
        }
    }
}
