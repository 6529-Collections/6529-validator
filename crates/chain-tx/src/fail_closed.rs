//! Failing closed on an account's record (rule version 11, proposed): from
//! the row that opens it, a transaction that finds a wallet's own rules
//! where it reads an identity's or a shared account's policy is refused,
//! never stops the block, and no write replaces them. Below it, every
//! path behaves as before, stops included. What the row puts in a rule
//! version's definition (`open`); chain-exec's readers and writers ask
//! `Rules::fail_closed`.
//!
//! - **Readers that refuse**: PROPOSAL_CREATE's check 1 (0x1002, field 1)
//!   and APPROVE's and EXECUTE's policyHash check (0x2208, field 1) find
//!   no policy there; step 9's signer checks, an identity's and a shared
//!   account's, refuse the principal 0x0209 naming header field 2.
//! - **Transactions that write**: POLICY_SET, RECOVERY_START,
//!   POLICY_CANCEL, IDENTITY_REMOVE and IDENTITY_LEAVE refuse the
//!   principal 0x0209, header field 2. SHARED_CREATE refuses a new account
//!   that is there already, a Principal or a wallet's own rules at its id,
//!   0x1003 ALREADY_EXISTS. A wallet's first POLICY_SET whose identity's
//!   record is a wallet's own rules is refused as if that identity's
//!   policy named it (0x2212).
//! - **System steps** can't refuse and keep their stops: the merge's copy
//!   of q's policy, KEEP_DUE, and 5.7's binding steps' unbinding rule. The
//!   merge's removal of q's record is a plain remove, unchecked: q is a
//!   MERGING identity, never an address word.
//!
//! None of it can be reached: account ids are hashes, so no Principal sits
//! at an address account, and step 9 refuses a principal with no record.
//!
//! - **Gate**: the definition's flag (`Definition::fail_closed`), read as
//!   `Rules::fail_closed`. No row before `RULE_VERSION` sets it; the row
//!   that opens it calls `open` from its `define`, and the tests hold the
//!   table to that.

use crate::versions::Definition;

/// The rule version whose row opens it: a guard the tests hold the table
/// to, not a rule; no rule reads it.
pub const RULE_VERSION: u32 = 11;

/// Puts it into `d`. Opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.fail_closed = true;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Rules, FIRST_CHAIN_SWITCH_RULE_VERSION};

    /// Rule version 7's row, which never sets it, with fail_closed set: its
    /// digest, the same on every branch that writes a flag as its name's
    /// length and its name (`Definition::digest`).
    const ROW7_FAIL_CLOSED: &str = "2f53f6b6f2b7632ed6da9a1af659324e75d7148256e2d4896f370fbef87df5d7";

    fn hex(b: [u8; 32]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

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
    fn it_opens_at_the_ruled_rule_version() {
        // A deliberate second copy: the ruling puts it at rule version 11.
        // Change it only with the ruling, never to move the guards past a
        // row composed without the flag.
        assert_eq!(RULE_VERSION, 11);
    }

    #[test]
    fn open_sets_the_flag_and_nothing_else() {
        let b = Definition::of(&Rules::proposals_preview([1; 32]));
        assert!(!b.fail_closed);
        let mut d = b.clone();
        open(&mut d);
        assert!(d.fail_closed);
        assert_eq!(Definition { fail_closed: false, ..d.clone() }, b, "operations, fields and prices stay");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), b.digest());
        assert!(!Definition::later().fail_closed, "rule set L");
        assert!(Rules::proposals_preview([1; 32]).with_fail_closed().fail_closed());
        assert!(!Rules::proposals_preview([1; 32]).fail_closed());
        let mut row7 = crate::versions::definition(7).expect("rule version 7's row").clone();
        assert!(!row7.fail_closed, "rule version 7 never sets it");
        open(&mut row7);
        assert_eq!(hex(row7.digest()), ROW7_FAIL_CLOSED, "the digest every branch pins");
    }

    /// Every row of the table has the flag exactly from `RULE_VERSION` on,
    /// in its definition and in the rule set a chain composes from the
    /// rows: a row 11 composed without `open`, a flag on an earlier row,
    /// and a later row that drops it each fail here. The switch, the
    /// version after the last row, is no row and keeps the last row's.
    #[test]
    fn the_table_runs_it_from_its_rule_version() {
        let rows = crate::versions::FIRST_CHAIN.len() as u32;
        let last = crate::versions::definition(rows).unwrap().fail_closed;
        for (v, r) in table() {
            let d = crate::versions::definition(v).unwrap().fail_closed;
            if v > rows {
                assert_eq!((d, r.fail_closed()), (last, last), "the switch, rule version {v}");
                continue;
            }
            let on = v >= RULE_VERSION;
            assert_eq!(d, on, "rule version {v}'s definition");
            assert_eq!(r.fail_closed(), on, "rule version {v}'s rule set");
        }
    }

    /// The table's own row 11, once composed, fails closed; chain-exec's
    /// `the_tables_own_rows_fail_closed_from_rule_version_11` runs a
    /// crafted record against it. The rows stop at rule version 10 today,
    /// so there is no such row yet.
    #[test]
    fn the_tables_own_row_11_fails_closed() {
        if (crate::versions::FIRST_CHAIN.len() as u32) < RULE_VERSION {
            return;
        }
        let (_, r) = table().into_iter().find(|(v, _)| *v == RULE_VERSION).expect("row 11");
        assert!(r.fail_closed(), "row 11 calls fail_closed::open");
    }
}
