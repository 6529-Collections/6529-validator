//! Held money, holder kind 5 (CHAIN-SPEC 1.6's ESCROW kind): an amount held
//! at an object's id, `Balance[(5, objectId, assetId)]`, until the object
//! pays it out or into the fee pool. Escrows (0x0B01), fee allowances
//! (0x0A01) and merges' reserves (0x0113) hold money this way.
//! Their ids are object ids of distinct kinds, `ObjectId(txId, 0, kind)`,
//! so two objects never share a holder.
//!
//! The kind is reserved until a rule version opens it: `open` puts it into
//! a definition (`Definition::held_money`, `Rules::held_money`), and a row
//! that opens any of those objects calls it from its `define`. chain-exec's
//! `held_money` moves the money: from an address into the record, out to an
//! address at once (never pending), or into the fee pool; the record is
//! deleted at 0.

use crate::versions::Definition;

/// A first held Balance record's state bytes in a handler's work bound
/// (5.4): its 67-byte key `(uint8 5, bytes32 objectId, bytes32 assetId)`
/// after the family, its value and the leaf overhead, the same 151 bytes as
/// any first Balance record.
pub const FIRST_HELD_RECORD_STATE_BYTES: u64 = 151;

/// Opens holder kind 5 in `d`. Opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.held_money = true;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;
    use crate::versions::{self, FIRST_CHAIN};

    /// The first rule version that may open holder kind 5: the identity
    /// merges' row, 10; escrow's and the fee sponsors' row is 11.
    const FIRST_OPENING_ROW: u32 = 10;

    /// Rule version 7's row, which never opens holder kind 5, with
    /// held_money opened: its digest, the same on every branch that writes
    /// a flag as its name's length and its name (`Definition::digest`).
    const ROW7_HELD_MONEY: &str = "ff1b5dffdbce032be97823781780e1ce0d2470da084de8a73d68e18c6ee3426b";

    fn hex(b: [u8; 32]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn open_sets_the_one_field_and_twice_is_once() {
        let before = versions::definition(7).expect("rule version 7's row").clone();
        assert!(!before.held_money, "rule version 7 never opens it");
        let mut d = before.clone();
        open(&mut d);
        assert!(d.held_money);
        assert_eq!(Definition { held_money: false, ..d.clone() }, before, "nothing else moves");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_eq!(again.digest(), d.digest());
        assert_eq!(hex(d.digest()), ROW7_HELD_MONEY, "the digest every branch pins");
    }

    #[test]
    fn the_digest_moves_only_for_a_definition_that_opens_it() {
        // No row before the merges' sets it, and opening it moves every
        // row's digest.
        for v in 1..=FIRST_CHAIN.len() as u32 {
            let d = versions::definition(v).expect("a row");
            assert!(v >= FIRST_OPENING_ROW || !d.held_money, "rule version {v} opens it");
            let at_rest = Definition { held_money: false, ..d.clone() };
            let mut opened = at_rest.clone();
            open(&mut opened);
            assert_ne!(opened.digest(), at_rest.digest(), "rule version {v}");
        }
        assert!(!Definition::later().held_money, "rule set L holds none");
        // The field at rest writes nothing: the shipped rows hash as their
        // pins (tests/rule_versions.rs), set before the field existed.
        let (v1, row6, row7) = (
            "07b88c07b810beb482f229845ae76da24d28a3d242ae986001cb6e1674b96317",
            "87e0b5752572f3300b18e918143d8264aa09265acb0af2781b2bfbb25c6cf107",
            "288b1761f6d03a6c2bd42670cc5caa06c58364f7bb6dd324335c46f4675de96b",
        );
        for (v, pin) in [(1, v1), (2, v1), (3, v1), (4, v1), (5, v1), (6, row6), (7, row7)] {
            let d = versions::definition(v).expect("a shipped row");
            assert_eq!(hex(Definition { held_money: false, ..d.clone() }.digest()), pin, "rule version {v}");
        }
    }

    #[test]
    fn define_puts_it_in_force() {
        let mut r = Rules::with_later_ops([3; 32]);
        assert!(!r.held_money);
        let mut d = Definition::of(&r);
        open(&mut d);
        r.define(&d);
        assert!(r.held_money);
        assert_eq!(Definition::of(&r), d);
    }
}
