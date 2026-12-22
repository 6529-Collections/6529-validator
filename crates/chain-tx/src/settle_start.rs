//! The bounded settle start (P61 7.5, "The start from rule version 13", at
//! the reference, over draft A and draft B): from the row that opens it, the daily
//! settle's start writes only its walk's own records, a DaySplits for each
//! day after the first, SettleRange, SettleCursor and ForfeitEntries,
//! whatever the roster. It reads the award marks and ranks every key as
//! before, but rewrites no KeyDay and deletes no mark: the key bucket's
//! settle unit reads a covered day's mark beside the KeyDay it deletes, in
//! a walk that started under the flag, and the marks' clean-up, a step of
//! system work, deletes the marks once their day has settled, keeping its
//! place in MarkClean (0x0928). What the row puts in a rule version's
//! definition (`open`); chain-exec's settle (`settle::marks`) asks
//! `Rules::settle_start_bounded`.
//!
//! - **Gate**: the definition's flag (`Definition::settle_start_bounded`),
//!   read as `Rules::settle_start_bounded`. No row before `RULE_VERSION`
//!   sets it; the row that opens it calls `open` from its `define`, and the
//!   tests hold the table to that. A rule set without it runs the settle
//!   as rule versions 5 to 12 do and reads no MarkClean.

use crate::versions::Definition;

/// The rule version whose row opens it: a guard the tests hold the table
/// to, not a rule; no rule reads it.
pub const RULE_VERSION: u32 = 13;

/// Puts it into `d`. Opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.settle_start_bounded = true;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Rules, FIRST_CHAIN_SWITCH_RULE_VERSION};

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

    #[test]
    fn it_opens_at_its_rule_version() {
        // A deliberate second copy: P61 7.5 puts it at rule version 13.
        // Change it only with the spec, never to move the guard past a row
        // composed without the flag.
        assert_eq!(RULE_VERSION, 13);
    }

    #[test]
    fn open_sets_the_flag_and_nothing_else() {
        let b = crate::versions::definition(7).expect("rule version 7's row").clone();
        assert!(!b.settle_start_bounded, "rule version 7 never sets it");
        let mut d = b.clone();
        open(&mut d);
        assert!(d.settle_start_bounded);
        assert_eq!(Definition { settle_start_bounded: false, ..d.clone() }, b, "operations, fields and prices stay");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), b.digest(), "the flag moves the digest");
        assert!(!Definition::later().settle_start_bounded, "rule set L");
        assert!(!Rules::v1([1; 32]).settle_start_bounded(), "rule version 1");
        let mut r = Rules::v1([1; 32]);
        r.define(&d);
        assert!(r.settle_start_bounded(), "a rule set takes it with its definition");
    }

    /// Every row of the table has the flag exactly from `RULE_VERSION` on,
    /// in its definition and in the rule set a chain composes from the
    /// rows: a row 13 composed without `open`, a flag on an earlier row,
    /// and a later row that drops it each fail here. The switch, the
    /// version after the last row, is no row and keeps the last row's.
    #[test]
    fn the_table_runs_it_from_its_rule_version() {
        let rows = crate::versions::FIRST_CHAIN.len() as u32;
        let last = crate::versions::definition(rows).unwrap().settle_start_bounded;
        for (v, r) in table() {
            let d = crate::versions::definition(v).unwrap().settle_start_bounded;
            if v > rows {
                assert_eq!((d, r.settle_start_bounded()), (last, last), "the switch, rule version {v}");
                continue;
            }
            let on = v >= RULE_VERSION;
            assert_eq!(d, on, "rule version {v}'s definition");
            assert_eq!(r.settle_start_bounded(), on, "rule version {v}'s rule set");
        }
    }
}
