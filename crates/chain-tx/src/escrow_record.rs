//! An Escrow that step 9 reads for a wallet's class and that doesn't
//! decode (P61 1.29 "Records and work", "An Escrow that can't be read";
//! 1.33; proposed for rule version 18). The class of ESCROW_FUND,
//! ESCROW_REFUND and ESCROW_CANCEL by a wallet with rules reads the Escrow
//! its `escrowId` names (`wallet_rules::escrow_read`). Only the chain
//! writes an Escrow record, and rule versions before 18 read it as they
//! shipped: a value that doesn't decode stops the block.
//!
//! A rule set this module opens (`Rules::escrow_read_strict`) refuses the
//! transaction instead, 0x0219 WALLET_POLICY_UNREADABLE, no detail
//! (`wallet_record::unreadable`), inadmissible and free, with nothing
//! written, and the block goes on:
//!
//! - on 1.29's own path, at the start of W's checks, where chain-exec
//!   reads W's class (`wallet::escrow_facts_in`): after the gates, 5.7's
//!   identity checks, the champions' signer rule and p's checks with W as
//!   its one wallet, and before W's EverydaySpend and W's signer checks;
//! - on co-signing's ("Co-signing through a wallet's own rules: rule
//!   version 17"), where chain-exec's `cosign::context` reads the same
//!   Escrow through `wallet::escrow_facts_in`: right after P's record and
//!   the keyId's, before W0's EverydaySpend, the champions' part and the
//!   section's check.
//!
//! The meter's read of the same Escrow at its start never refuses
//! (chain-exec's `wallet::class_reads`), so admission and a block give one
//! code. An absent Escrow and a readable one read as before, and so does
//! the Channel a CHANNEL_CLOSE_COOP's class reads (rule version 15). No
//! minTxRuleVersion raise: the block's rule set decides.
//!
//! The same rule set reads the Escrow the same way everywhere else, so no
//! read of one that doesn't decode stops the chain (chain-exec's
//! `handlers::escrow`): ESCROW_FUND, ESCROW_RELEASE, ESCROW_REFUND and
//! ESCROW_CANCEL fail 0x1002, field 1, at their first check, as for an
//! absent Escrow, charged as a handler's failure; ESCROW_END takes it as
//! its case 1, an absent one, and writes nothing, so the value and its
//! held balance stay and the queue goes on. A value decodes when its
//! header is the Escrow family at schemaVersion 1 and the CE fields after
//! it are the record's fourteen, each within its maximum, with no byte
//! after them; a field holding a number outside its list decodes. State
//! holds at the Escrow's key only a value of at least 4 bytes that begins
//! with the Escrow's family (CHAIN-SPEC 4.1, chain-state's `check_entry`),
//! so another family's record never reaches a read; one at another
//! schemaVersion, cut short or with bytes after its end can.
//!
//! Rule version 18's row of `versions::FIRST_CHAIN` composes it over row
//! 17's definition: its define calls [`open`]. The reader rule versions before
//! 18 use is named for them (chain-exec's `wallet::escrow_facts_shipped`),
//! so a caller of the old name stops compiling where two lines meet.

use crate::versions::Definition;

/// The rule version that opens the strict read, row 18's define calling
/// [`open`]; no row before it does.
pub const FIRST_OPENING_ROW: u32 = 18;

/// Opens the strict read in `d`. Opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.escrow_read_strict = true;
}

/// `r` with the strict read opened, as `open` over its definition puts it
/// in force, for tests that run it before a row of the table does.
/// Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(r: crate::rules::Rules) -> crate::rules::Rules {
    crate::rules::Rules { escrow_read_strict: true, ..r }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;
    use crate::versions::{self, FIRST_CHAIN};

    #[test]
    fn open_sets_the_one_field_and_twice_is_once() {
        assert!(!Definition::later().escrow_read_strict, "rule set L never opens it");
        let before = versions::definition(FIRST_OPENING_ROW - 1).expect("the row before it").clone();
        assert!(!before.escrow_read_strict, "the row before it opens it");
        let mut d = before.clone();
        open(&mut d);
        assert!(d.escrow_read_strict);
        assert_eq!(Definition { escrow_read_strict: false, ..d.clone() }, before, "nothing else moves");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), before.digest(), "the flag moves the digest");
        assert_eq!(Definition { escrow_read_strict: false, ..d }.digest(), before.digest());
    }

    #[test]
    fn opened_puts_it_in_force_and_nothing_else() {
        let r = Rules::row9_preview([7; 32]);
        assert!(!r.escrow_read_strict);
        let o = opened(r.clone());
        assert!(o.escrow_read_strict);
        assert_eq!(Rules { escrow_read_strict: false, ..o.clone() }, r);
        // As a row's definition puts it in force.
        let mut d = Definition::of(&r);
        open(&mut d);
        let mut defined = r;
        defined.define(&d);
        assert_eq!(defined, o);
        assert_eq!(Definition::of(&o), d);
    }

    /// Every row of the table from rule version 18 on opens it and no row
    /// before does: row 18's define calls [`open`]. The switch's definition
    /// is the last row's (`versions::definition`), so it opens it exactly
    /// when that row does.
    #[test]
    fn each_row_from_18_opens_it_and_no_row_before_does() {
        let rows = FIRST_CHAIN.len() as u32;
        assert!(rows >= FIRST_OPENING_ROW, "the table holds row 18");
        for v in 1..=rows {
            let d = versions::definition(v).expect("a row");
            assert_eq!(d.escrow_read_strict, v >= FIRST_OPENING_ROW, "rule version {v}");
        }
        let switch = versions::definition(rows + 1).expect("the switch");
        assert_eq!(switch.escrow_read_strict, rows >= FIRST_OPENING_ROW, "the switch");
    }
}
