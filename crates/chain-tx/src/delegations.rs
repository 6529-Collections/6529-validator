//! Rule version 6's delegations (P61 1.14 on the reference):
//! what DELEGATION_SET and DELEGATION_REVOKE put in a rule version's
//! definition (`open`). The first chain's table calls it from row 6's
//! `define`, beside the identity family's (`membership::open`) and the award
//! pair; `membership::preview_definition` does so for the tests until then.
//!
//! - **Operations**: DELEGATION_SET and DELEGATION_REVOKE, each at
//!   opVersion 1.
//! - **Header row 2**: either principal. Principal zero signs a wallet's own
//!   records (the signing wallet's, bound or not), principal p the
//!   identity's.
//! - **Signers**: wallets only, one signature; no session key signs them.
//!
//! The bodies and their step-6 rules are `ops`' (`DelegationSet`,
//! `DelegationRevoke`); the handlers and the records are chain-exec's.

use crate::ops::code;
use crate::versions::Definition;

/// The two operations, in the order `open` adds them.
pub const OPS: [u16; 2] = [code::DELEGATION_SET, code::DELEGATION_REVOKE];

/// Puts the two delegation operations into `d` (1.14): opVersion 1, either
/// principal, wallets only. Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        add(&mut d.principal_zero_ops, c);
        add(&mut d.wallet_only_ops, c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_adds_both_once() {
        let mut d = Definition::later().clone();
        let before = d.clone();
        open(&mut d);
        let again = d.clone();
        open(&mut d);
        assert_eq!(d, again, "a second open changes nothing");
        for c in OPS {
            assert!(d.runs(c, 1) && !before.runs(c, 1), "0x{c:04X}");
            assert!(d.principal_zero_ops.contains(&c) && d.wallet_only_ops.contains(&c), "0x{c:04X}");
            assert!(!d.principal_zero_only_ops.contains(&c), "0x{c:04X}: principal p too");
        }
        assert_eq!(d.ops.len(), before.ops.len() + 2);
        // Nothing else of the definition moves.
        assert_eq!(Definition { ops: before.ops.clone(), ..d.clone() }.prices, before.prices);
        assert_eq!(d.key_types, before.key_types);
        assert_eq!(d.max_cosigners, before.max_cosigners);
    }

    #[test]
    fn the_row_6_preview_runs_them() {
        let r = crate::Rules::row6_preview([0; 32]);
        for c in OPS {
            assert!(r.runs(c, 1), "0x{c:04X}");
            assert!(r.principal_zero_ops.contains(&c) && r.wallet_only_ops.contains(&c), "0x{c:04X}");
        }
    }
}
