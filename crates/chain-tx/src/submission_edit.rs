//! Submission edits (P61, "Submission edits: rule version 17", the network
//! draft A; D248): within 15 minutes of an entry's first submission its
//! author replaces the entry's content. The old entry leaves ACTIVE as
//! EDITED (status 5) where it stands, a new entry takes its place in
//! DecisionEntryAt with the first submission's `createdMs`, and
//! EntryEditedTo links the old entry to the new. Every
//! vote on the old entry, the author's own included, counts nothing from
//! that block and is released by 1.16's rule for a vote on an entry that
//! is not ACTIVE. chain-exec's `decisions::submission::edit` is the
//! handler.
//!
//! - **The switch**: `Rules::submission_edit`, "runs SUBMISSION_EDIT"
//!   (0x060C at opVersion 1), which `open` adds. It needs rule version 7's
//!   decisions (`Rules::waves`): a rule set with it and without them is
//!   invalid (`faults`). It has no keys: the window is a rule constant
//!   (`EDIT_WINDOW_MS`), so no entry params, and `minTxRuleVersion` stays.
//!   Rows 1 to 16 and rule set L run none of it; row 17 calls `open` from
//!   its `define`, first, and the switch keeps row 17's definition.
//! - **Signers**: a bound wallet of the entry's author, with principal p.
//!   It is wallet-only (a session key fails 0x020D at step 5, and no grant
//!   lists it), and takes no principal zero (0x020C, header field 2). Step
//!   9 as for 1.16's operations: 0x210D, then 0x2507 (chain-exec's
//!   `waves::gated`), then 5.7's order.
//! - **Step 6** is `decision_ops::check_submission_edit`; the price
//!   `work`'s, 76,900 RU, admitted at 328,500 with the submit group's
//!   `isMember` at its 68 reads (5.4).

use crate::ops::code;
use crate::rules::Rules;
use crate::versions::Definition;

/// The rule version whose row opens submission edits.
pub const RULE_VERSION: u32 = 17;

/// The operation `open` adds.
pub const OPS: [u16; 1] = [code::SUBMISSION_EDIT];

/// The edit window (D248): SUBMISSION_EDIT is taken while the block's time
/// is below the entry's `createdMs` plus this, 15 minutes. A rule
/// constant, not a key. An edit carries the first `createdMs` to the new
/// entry, so several edits fit in the 15 minutes and none extends them.
pub const EDIT_WINDOW_MS: u64 = 900_000;

/// Puts SUBMISSION_EDIT into `d`: at opVersion 1, wallet-only, with
/// principal p alone (not in `principal_zero_ops`) and in no grant's list.
/// Adding it twice changes nothing. The rule set it makes needs rule
/// version 7's decisions (`faults`).
pub fn open(d: &mut Definition) {
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        if !d.wallet_only_ops.contains(&c) {
            d.wallet_only_ops.push(c);
        }
    }
}

/// The rule-set rule submission edits add: SUBMISSION_EDIT only with rule
/// version 7's decisions, whose entries it edits. Empty for a rule set
/// without it.
pub fn faults(r: &Rules) -> Vec<String> {
    match r.submission_edit() && !r.waves() {
        true => vec!["SUBMISSION_EDIT only with rule version 7's waves and decisions (submission edits)".into()],
        false => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    use crate::versions::{self, FIRST_CHAIN};

    const N: [u8; 32] = [7; 32];

    /// Over row 7, `open` adds SUBMISSION_EDIT at opVersion 1, wallet-only,
    /// at principal p alone and in no grant's list, and moves nothing else;
    /// twice changes nothing. No key, so no entry.
    #[test]
    fn open_adds_the_edit_alone() {
        let row7 = crate::waves::preview_definition();
        let r = Rules::submission_edit_over_row_7(N);
        let d = Definition::of(&r);
        let c = code::SUBMISSION_EDIT;
        assert!(d.runs(c, 1) && !row7.runs(c, 1) && !d.runs(c, 2));
        assert!(d.wallet_only_ops.contains(&c));
        assert!(!d.principal_zero_ops.contains(&c) && !d.principal_zero_only_ops.contains(&c));
        assert!(!d.grant_ops.contains(&c));
        let back = Definition { ops: row7.ops.clone(), wallet_only_ops: row7.wallet_only_ops.clone(), ..d.clone() };
        assert_eq!(&back, row7);
        assert_eq!(d.ops.len(), row7.ops.len() + 1);
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert!(r.submission_edit() && !Rules::row7_preview(N).submission_edit());
        assert_eq!((r.version, r.keys_in_force()), (7, Rules::row7_preview(N).keys_in_force()), "no key");
        assert_eq!(r.faults(), Vec::<String>::new());
        assert_eq!(Rules::handles_preview(N).with_submission_edit().faults(), Vec::<String>::new());
        assert_eq!(EDIT_WINDOW_MS, 15 * 60 * 1_000);
    }

    /// A rule set that runs SUBMISSION_EDIT without rule version 7's
    /// decisions is invalid; the same rule set without it is not.
    #[test]
    fn the_edit_needs_rule_version_7s_decisions() {
        let row6 = Rules::row6_preview(N);
        assert!(!row6.waves() && row6.faults().is_empty());
        let mut r = row6.clone();
        let mut d = Definition::of(&r);
        open(&mut d);
        r.define(&d);
        assert!(r.submission_edit());
        assert_eq!(r.faults(), ["SUBMISSION_EDIT only with rule version 7's waves and decisions (submission edits)"]);
        assert_eq!(faults(&row6), Vec::<String>::new());
    }

    /// The rows from `RULE_VERSION` on run SUBMISSION_EDIT, wallet-only,
    /// and the rows before do not, the switch keeping its last row's. A row
    /// 17 composed without `open`, or a row before it with it, fails here.
    #[test]
    fn the_rows_from_rule_version_17_run_it() {
        assert_eq!(RULE_VERSION, 17);
        for v in 1..=FIRST_CHAIN.len() as u32 {
            let d = versions::definition(v).expect("a row");
            for c in OPS {
                assert_eq!(d.runs(c, 1), v >= RULE_VERSION, "rule version {v}: 0x{c:04X}");
                assert_eq!(d.wallet_only_ops.contains(&c), v >= RULE_VERSION, "rule version {v}: wallet-only");
            }
        }
        assert!(!Definition::later().runs(code::SUBMISSION_EDIT, 1), "rule set L runs none");
        let last = versions::definition(FIRST_CHAIN.len() as u32).expect("the last row");
        let switch = versions::definition(FIRST_CHAIN_SWITCH_RULE_VERSION).expect("the switch");
        for c in OPS {
            assert_eq!(switch.runs(c, 1), last.runs(c, 1), "the switch keeps the last row's");
        }
    }
}
