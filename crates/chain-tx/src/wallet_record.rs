//! A wallet's own rules record that can't be read (proposed, P61):
//! `AccountPolicy[ADDRESS W]` holds wallet W's rules at `schemaVersion` 2,
//! and only chain-exec's `wallet::put` writes it, never longer than
//! `WALLET_POLICY_VALUE_MAX_BYTES`. Rule versions 9 to 11 read it as they
//! shipped: a value that doesn't fit stops the block, and a longer one is
//! charged 12 RU a byte past what step 9's bound counts.
//!
//! A rule set this module opens (`Rules::wallet_record_strict`) refuses
//! the wallet's transaction instead, inadmissible and free, with no
//! change to state, wherever steps 8 and 9 read the record (chain-exec's
//! `wallet::record_in`), and the block goes on:
//!
//! - a value longer than `WALLET_POLICY_VALUE_MAX_BYTES`: 0x1009 naming
//!   header field 14, `maxWork` ([`oversized`]), before any work is
//!   metered, since step 9's bound counts the record at its most;
//! - any other that doesn't read as a wallet's record ([`unreadable`],
//!   0x0219 WALLET_POLICY_UNREADABLE, no detail): a value at
//!   `schemaVersion` 1 or any other but 2, one cut short or with bytes
//!   after its end, one whose fields don't fit, or one whose `seq` is
//!   2^64 - 1, which no change can follow.
//!
//! `EverydaySpend[W]`, the bucket step 9 reads for W's payment, is refused
//! the same way, 0x0219, when it doesn't decode.
//!
//! The same flag gates step 9's cancel rule for a wallet's signers
//! (`wallet_rules::judge`): a POLICY_CANCEL on the STOP path whose handler
//! would refuse it, nothing of its kind waiting in the record of the account
//! it names (or kind 3 with principal zero), is refused at step 9 with the
//! handler's own 0x1002, uncharged; kind 3 for a principal stays admitted,
//! counted against the allowance.
//!
//! Rule version 12's row of `versions::FIRST_CHAIN` opens it: its
//! definition calls [`open`].

use crate::codes::{self, Reject};
use crate::versions::Definition;

pub use crate::wallet_rules::WALLET_POLICY_VALUE_MAX_BYTES;

/// Opens the strict reading in `d`. The same flag also gates step 9's
/// cancel rule (`wallet_rules::judge`): a POLICY_CANCEL on a wallet's STOP
/// path with nothing of its kind waiting in the record of the account it
/// names is refused there, uncharged, with its handler's refusal. Opening
/// it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.wallet_record_strict = true;
}

/// Whether a value of `len` bytes is longer than a wallet's record can be.
pub fn too_long(len: usize) -> bool {
    len as u64 > WALLET_POLICY_VALUE_MAX_BYTES
}

/// The refusal of a wallet's record longer than one can be: 0x1009 naming
/// header field 14, as step 9's work bound refuses (`work::check_bound`).
pub const fn oversized() -> Reject {
    Reject::header(codes::WORK_EXHAUSTED, 14)
}

/// The refusal of a wallet's record that doesn't read as one: 0x0219, no
/// detail.
pub const fn unreadable() -> Reject {
    Reject::new(codes::WALLET_POLICY_UNREADABLE)
}

/// `r` with the strict reading opened, as `open` over its definition puts
/// it in force, for tests that run it before a row of the table does.
/// Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(r: crate::rules::Rules) -> crate::rules::Rules {
    crate::rules::Rules { wallet_record_strict: true, ..r }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;
    use crate::versions::{self, FIRST_CHAIN};

    /// The rule version that may first open it: no row before it does.
    const FIRST_OPENING_ROW: u32 = 12;

    #[test]
    fn open_sets_the_one_field_and_twice_is_once() {
        for v in 1..=FIRST_CHAIN.len() as u32 {
            let d = versions::definition(v).expect("a row");
            assert!(v >= FIRST_OPENING_ROW || !d.wallet_record_strict, "rule version {v} opens it");
        }
        assert!(!Definition::later().wallet_record_strict, "rule set L never opens it");
        let before = versions::definition(9).expect("rule version 9's row").clone();
        let mut d = before.clone();
        open(&mut d);
        assert!(d.wallet_record_strict);
        assert_eq!(Definition { wallet_record_strict: false, ..d.clone() }, before, "nothing else moves");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), before.digest(), "the flag moves the digest");
        assert_eq!(Definition { wallet_record_strict: false, ..d }.digest(), before.digest());
    }

    #[test]
    fn opened_puts_it_in_force_and_nothing_else() {
        let r = Rules::row9_preview([7; 32]);
        assert!(!r.wallet_record_strict);
        let o = opened(r.clone());
        assert!(o.wallet_record_strict);
        assert_eq!(Rules { wallet_record_strict: false, ..o.clone() }, r);
        // As a row's definition puts it in force.
        let mut d = Definition::of(&r);
        open(&mut d);
        let mut defined = r;
        defined.define(&d);
        assert_eq!(defined, o);
        assert_eq!(Definition::of(&o), d);
    }

    #[test]
    fn the_two_refusals() {
        assert!(!too_long(4_020) && too_long(4_021));
        assert_eq!(oversized(), crate::work::check_bound(0, 1).unwrap_err(), "step 9's own bound refusal");
        assert_eq!((unreadable().code, unreadable().detail), (0x0219, 0));
        assert!(codes::is_inadmissible(unreadable().code));
    }
}
