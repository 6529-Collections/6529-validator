//! One key signs a merge once (rule version 11, proposed): from the row
//! that opens it, IDENTITY_MERGE's step 8 refuses a later entry, role 2 or
//! role 5, whose address is the key step 8 proved for entry 0, 0x010F
//! naming that entry, whatever its key type. Under a policy on W, the
//! wallet `keyId` names, entry 0 is a member's key K, which the order pass
//! held only against W; a role-2 or role-5 entry by K then signed twice,
//! and step 9's side test counted W and K as two wallets. A P-256 key was
//! refused already (1.29's one key, `envelope::OneKeyOnce`); a secp256k1
//! key was not. The general list refuses a co-signer equal to entry 0's
//! key, and this holds a merge's list to the same. Below the row, a merge's
//! step 8 is rule version 10's, unchanged.
//!
//! - **Gate**: the definition's flag (`Definition::merge_key_once`), read
//!   as `Rules::merge_key_once` and handed to step 8
//!   (`envelope::verify_signature_in`, `merges::check_order_in`). No row
//!   before `RULE_VERSION` sets it; the row that opens it calls `open` from
//!   its `define`, and the tests hold the table to that.

use crate::versions::Definition;

/// The rule version whose row opens it: a guard the tests hold the table
/// to, not a rule; no rule reads it.
pub const RULE_VERSION: u32 = 11;

/// Puts it into `d`. Opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.merge_key_once = true;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;
    use crate::versions::{self, FIRST_CHAIN};

    #[test]
    fn it_opens_at_rule_version_11() {
        // 1.32: from rule version 11 a merge entry may not repeat entry 0's
        // key. A second copy of RULE_VERSION, so moving it changes this
        // test too, never only the guards that follow it.
        assert_eq!(RULE_VERSION, 11);
    }

    #[test]
    fn open_sets_the_one_field_and_twice_is_once() {
        let before = versions::definition(7).expect("rule version 7's row").clone();
        assert!(!before.merge_key_once);
        let mut d = before.clone();
        open(&mut d);
        assert!(d.merge_key_once);
        assert_eq!(Definition { merge_key_once: false, ..d.clone() }, before, "nothing else moves");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), before.digest());
        assert!(!Definition::later().merge_key_once, "rule set L");
        let r = Rules::row7_preview([1; 32]);
        assert!(!r.merge_key_once() && r.with_merge_key_once().merge_key_once());
    }

    /// The digest of a definition with the flag at rest is the one it had
    /// before the field, and each flag writes its own name, so no two sets
    /// of flags hash alike (`Definition::digest`).
    #[test]
    fn the_digest_moves_only_where_it_is_set_and_by_its_own_name() {
        for v in 1..=FIRST_CHAIN.len() as u32 {
            let d = versions::definition(v).expect("a row");
            let at_rest = Definition { merge_key_once: false, ..d.clone() };
            let mut opened = at_rest.clone();
            open(&mut opened);
            assert_ne!(opened.digest(), at_rest.digest(), "rule version {v}");
            let same = if d.merge_key_once { &opened } else { &at_rest };
            assert_eq!(d.digest(), same.digest(), "rule version {v}");
        }
        let base = versions::definition(7).expect("rule version 7's row").clone();
        let mut ours = base.clone();
        open(&mut ours);
        let mut held = base.clone();
        crate::held_money::open(&mut held);
        assert_ne!(ours.digest(), held.digest(), "another flag's name");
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
            assert_eq!(d.merge_key_once, v >= RULE_VERSION, "rule version {v}'s definition");
        }
        if rows < RULE_VERSION {
            return;
        }
        assert!(versions::definition(RULE_VERSION).expect("its row").merge_key_once, "its row calls open");
    }
}
