//! Taking a vote back without the walk (P61 1.16 and 5.4, rule version 12,
//! proposed): from the row that opens it, a VOTE_SET whose `amount` is 0 is
//! admitted without the walk term, `min(activeVotes, maxVotesPerVoter)`
//! stored votes at five reads and 2,000 of compute each (20,500 RU at a
//! read price of 3,700).
//!
//! Such a vote never walks, in any block order. On a stale vote it is the
//! take-back, released by its index before checks 15 and 16. On an ACTIVE
//! entry it moves the vote toward 0, so check 15 passes without credit and
//! check 16, which is for new votes, does not apply; the walk runs only
//! after one of them fails. So with the walk out of its bound every wallet
//! can take back each of its votes, one a transaction, however many it
//! holds in a decision: with 16 passkey entries at 248 stored votes the
//! bound falls from 8,037,004 to 2,953,004, within `maxTxWork`.
//!
//! - **Admission only**: step 9's bound (`work::admission_op_work_stored`)
//!   drops the walk term for an amount-0 VOTE_SET and keeps its others,
//!   the membership test, the approval and the pTDH row's 54 credit reads.
//!   The handler is unchanged: an amount-0 VOTE_SET still writes its
//!   EntryHistory and can write an approval's Result, so a draft's 52,200
//!   RU of VOTE_SET's handler state beside the bound stays. A VOTE_SET of
//!   any other amount, and VOTE_RELEASE, keep the walk.
//! - **Class**: none of its own. VOTE_SET keeps its class, EVERYDAY.
//! - **System work**: none. It moves admission work, not what a block's
//!   system work writes, so 3.2's commit rule counts the same.
//! - **Gate**: the definition's flag (`Definition::vote_take_back`), put
//!   in force as `Rules::vote_take_back`. Rule set L and no row of the
//!   first chain's table before `RULE_VERSION` set it; the row that opens
//!   it calls `open` from its `define`. With it off every row's bound and
//!   digest are what they were.

use crate::versions::Definition;

/// The rule version whose row opens the take-back.
pub const RULE_VERSION: u32 = 12;

/// Puts the take-back into `d`. Opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.vote_take_back = true;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Rules, FIRST_CHAIN_SWITCH_RULE_VERSION};
    use crate::versions::{self, FIRST_CHAIN};

    #[test]
    fn open_sets_the_flag_and_nothing_else() {
        let before = versions::definition(10).expect("rule version 10's row").clone();
        assert!(!before.vote_take_back);
        let mut d = before.clone();
        open(&mut d);
        assert!(d.vote_take_back);
        assert_eq!(Definition { vote_take_back: false, ..d.clone() }, before, "nothing else moves");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), before.digest());
        let mut r = Rules::v1([1; 32]);
        assert!(!r.vote_take_back);
        r.define(&d);
        assert!(r.vote_take_back, "define puts it in force");
        assert_eq!(Definition::of(&r), d);
        assert!(!Definition::later().vote_take_back, "rule set L holds none");
    }

    /// A row's digest with the flag at rest is the digest without the flag:
    /// it is written only when set, as its name's length and its name
    /// (`Definition::digest`). Setting it moves every row's.
    #[test]
    fn the_digest_moves_only_where_it_is_set() {
        for v in 1..=FIRST_CHAIN.len() as u32 {
            let d = versions::definition(v).expect("a row");
            let at_rest = Definition { vote_take_back: false, ..d.clone() };
            let mut opened = at_rest.clone();
            open(&mut opened);
            assert_ne!(opened.digest(), at_rest.digest(), "rule version {v}");
            let same = if d.vote_take_back { &opened } else { &at_rest };
            assert_eq!(d.digest(), same.digest(), "rule version {v}");
        }
    }

    /// The rows from `RULE_VERSION` on hold the flag and the rows before do
    /// not, the switch keeping its last row's. While the table has no row
    /// 12 this asks only that no row sets it; a row 12 composed without
    /// `open` fails here.
    #[test]
    fn the_rows_from_rule_version_12_hold_it() {
        for v in 1..=FIRST_CHAIN.len() as u32 {
            let d = versions::definition(v).expect("a row");
            assert_eq!(d.vote_take_back, v >= RULE_VERSION, "rule version {v}");
        }
        let last = versions::definition(FIRST_CHAIN.len() as u32).expect("the last row");
        let switch = versions::definition(FIRST_CHAIN_SWITCH_RULE_VERSION).expect("the switch");
        assert_eq!(switch.vote_take_back, last.vote_take_back, "the switch keeps the last row's");
    }
}
