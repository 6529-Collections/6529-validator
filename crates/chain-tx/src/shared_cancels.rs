//! A shared account's POLICY_CANCEL that counts a member through its own
//! STOP rule needs something to cancel (P61 1.29 and 1.36, rule version
//! 13,). With rule version 12's cancel rule (P61
//! 1.29), a wallet's or an identity's POLICY_CANCEL of kind 1 or 2 on the
//! STOP path is refused when no change of its kind waits, not yet due, in
//! the record it names: else a key that meets only a wallet's STOP rule
//! could spend, on cancels that fail, a balance that rule never let it
//! spend. That rule is rule version 12's, not this base's. From the row
//! that opens this, a shared account S's own cancels take the same rule at
//! step 9 (`envelope::shared_cancel_waits`):
//!
//! - **Which cancels**: S's POLICY_CANCEL of kind 1 (WEAKENING) or 2
//!   (RECOVERY) that counts a member with a wallet policy, which a
//!   POLICY_CANCEL counts by its STOP rule (`wallet_rules::wallet_op`'s
//!   Stop). With no change of the cancel's kind waiting, not yet due, in
//!   S's own record, it is refused 0x1002 naming field 1, inadmissible and
//!   free, as its handler would refuse it. A cancel whose counted members
//!   are all plain wallets is left as rule version 10 shipped it: admitted,
//!   and charged when its handler finds nothing to cancel.
//! - **Kind 3** (a proposal of S's): it may find one, so it stays admitted,
//!   but no longer free for the member a short account's fee falls back to
//!   (`envelope::shared_wallet_counts`): the charge counts against that
//!   member's own allowance, as rule version 12's cancel rule (P61 1.29)
//!   counts a kind 3 cancel for a principal.
//! - **Kind 4** (a control change): a shared account never holds one, so
//!   its handler refused every such cancel, charged. From the row it is
//!   refused at step 9 instead, 0x1002 naming field 2, inadmissible and
//!   free, whoever signs (P61 1.5, 1.29 and 1.36).
//! - **Reads**: S's record is the one step 9 already reads for the account's
//!   policy in force (chain-exec's `signer::check_shared`); no new read.
//! - **Gate**: the definition's flag (`Definition::shared_cancels_wait`),
//!   read as `Rules::shared_cancels_need_waiting`. No row before
//!   `RULE_VERSION` sets it; the row that opens it calls `open` from its
//!   `define`, beside `member_helpers::open`, and the tests hold the table
//!   to that. The block's rule set decides: a cancel signed under an
//!   earlier rule version is decided by it.

use crate::versions::Definition;

/// The rule version whose row opens it: a guard the tests hold the table
/// to, not a rule; no rule reads it.
pub const RULE_VERSION: u32 = 13;

/// Puts it into `d`. Opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.shared_cancels_wait = true;
}

/// The kinds of a change waiting in an account's record, as the record
/// holds them (chain-exec's `PendingPolicy`, whose numbers its tests pin to
/// these): the one a cancel of kind 1 finds, and the one kind 2 finds.
pub const WAITING_WEAKENING: u8 = 1;
pub const WAITING_RECOVERY: u8 = 2;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;
    use crate::versions::{self, FIRST_CHAIN};

    #[test]
    fn it_opens_at_rule_version_13() {
        // A second copy of RULE_VERSION, so moving it changes this test
        // too, never only the guards that follow it.
        assert_eq!(RULE_VERSION, 13);
    }

    #[test]
    fn open_sets_the_one_field_and_twice_is_once() {
        let before = versions::definition(7).expect("rule version 7's row").clone();
        assert!(!before.shared_cancels_wait);
        let mut d = before.clone();
        open(&mut d);
        assert!(d.shared_cancels_wait);
        assert_eq!(Definition { shared_cancels_wait: false, ..d.clone() }, before, "nothing else moves");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), before.digest());
        assert!(!Definition::later().shared_cancels_wait, "rule set L");
        let r = Rules::row7_preview([1; 32]);
        assert!(!r.shared_cancels_need_waiting() && r.with_shared_cancels_waiting().shared_cancels_need_waiting());
    }

    /// The digest of a definition with the flag at rest is the one it had
    /// before the field, and each flag writes its own name, so no two sets
    /// of flags hash alike (`Definition::digest`), the helper rule's,
    /// which row 13 sets beside it, among them.
    #[test]
    fn the_digest_moves_only_where_it_is_set_and_by_its_own_name() {
        for v in 1..=FIRST_CHAIN.len() as u32 {
            let d = versions::definition(v).expect("a row");
            let at_rest = Definition { shared_cancels_wait: false, ..d.clone() };
            let mut opened = at_rest.clone();
            open(&mut opened);
            assert_ne!(opened.digest(), at_rest.digest(), "rule version {v}");
            let same = if d.shared_cancels_wait { &opened } else { &at_rest };
            assert_eq!(d.digest(), same.digest(), "rule version {v}");
        }
        let base = versions::definition(7).expect("rule version 7's row").clone();
        let mut ours = base.clone();
        open(&mut ours);
        let mut helpers = base.clone();
        crate::member_helpers::open(&mut helpers);
        let mut both = ours.clone();
        crate::member_helpers::open(&mut both);
        assert_ne!(ours.digest(), helpers.digest(), "another flag's name");
        assert!(both.digest() != ours.digest() && both.digest() != helpers.digest(), "the two together");
    }

    /// The rows-only guard: every row of the table has the flag exactly
    /// from `RULE_VERSION` on. The table's rows stop before it today, so
    /// each is held without it, and the row that opens it is checked once
    /// the table holds it.
    #[test]
    fn the_table_runs_it_from_its_rule_version() {
        let rows = FIRST_CHAIN.len() as u32;
        for v in 1..=rows {
            let d = versions::definition(v).expect("a row");
            assert_eq!(d.shared_cancels_wait, v >= RULE_VERSION, "rule version {v}'s definition");
        }
        if rows < RULE_VERSION {
            return;
        }
        assert!(versions::definition(RULE_VERSION).expect("its row").shared_cancels_wait, "its row calls open");
    }
}
