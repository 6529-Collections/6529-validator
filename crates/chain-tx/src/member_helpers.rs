//! A helper key never counts for a member wallet on a shared account's
//! operation (P61 1.36, rule version 13). A member wallet's contact (a key
//! of kind HELPER in its own rules) helps recover that wallet alone. From
//! the row that opens this, step 9's count of a member's keys
//! (`envelope::shared_key_members`) never gives a key to a member whose
//! rules list it as a HELPER, on any operation: the key counts for a plain
//! member whose own address it is, else for the first member whose rules
//! list it as a WALLET, else for none, and then its entry is refused 0x0205
//! as any key no member counts. Before the row a
//! contact counts for its wallet on the four operations it may sign
//! for that wallet (`wallet_rules::HELPER_OPS`: POLICY_SET,
//! RECOVERY_START, POLICY_CANCEL and WALLET_LOCK), as rule version 10
//! shipped, so a member's contact alone could stand for that member on the
//! shared account's RECOVERY_START.
//!
//! - **Where it reads**: every count of a member wallet's keys goes through
//!   `shared_key_members`, so step 9's check (`check_shared_signers`), the
//!   fee's fallback to a member (`shared_wallet_counts`, chain-exec's
//!   `signer::shared_fee_wallet`) and the node's describe give one answer.
//! - **Gate**: the definition's flag (`Definition::helpers_never_count`),
//!   read as `Rules::helpers_never_count_for_members`. No row before
//!   `RULE_VERSION` sets it; the row that opens it calls `open` from its
//!   `define`, and the tests hold the table to that.

use crate::versions::Definition;

/// The rule version whose row opens it: a guard the tests hold the table
/// to, not a rule; no rule reads it.
pub const RULE_VERSION: u32 = 13;

/// Puts it into `d`. Opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.helpers_never_count = true;
}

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
        assert!(!before.helpers_never_count);
        let mut d = before.clone();
        open(&mut d);
        assert!(d.helpers_never_count);
        assert_eq!(Definition { helpers_never_count: false, ..d.clone() }, before, "nothing else moves");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), before.digest());
        assert!(!Definition::later().helpers_never_count, "rule set L");
        let r = Rules::row7_preview([1; 32]);
        assert!(!r.helpers_never_count_for_members() && r.with_helpers_never_count().helpers_never_count_for_members());
    }

    /// The digest of a definition with the flag at rest is the one it had
    /// before the field, and each flag writes its own name, so no two sets
    /// of flags hash alike (`Definition::digest`).
    #[test]
    fn the_digest_moves_only_where_it_is_set_and_by_its_own_name() {
        for v in 1..=FIRST_CHAIN.len() as u32 {
            let d = versions::definition(v).expect("a row");
            let at_rest = Definition { helpers_never_count: false, ..d.clone() };
            let mut opened = at_rest.clone();
            open(&mut opened);
            assert_ne!(opened.digest(), at_rest.digest(), "rule version {v}");
            let same = if d.helpers_never_count { &opened } else { &at_rest };
            assert_eq!(d.digest(), same.digest(), "rule version {v}");
        }
        let base = versions::definition(7).expect("rule version 7's row").clone();
        let mut ours = base.clone();
        open(&mut ours);
        let mut other = base.clone();
        crate::merge_key_once::open(&mut other);
        assert_ne!(ours.digest(), other.digest(), "another flag's name");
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
            assert_eq!(d.helpers_never_count, v >= RULE_VERSION, "rule version {v}'s definition");
        }
        if rows < RULE_VERSION {
            return;
        }
        assert!(versions::definition(RULE_VERSION).expect("its row").helpers_never_count, "its row calls open");
    }
}
