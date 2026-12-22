//! Created assets (rule version 12; the catalogue's F.1 at the reference
//! draft A): what they put in a rule version's definition (`open`), and
//! the keys and params the opening row's entry carries
//! (`params::KEYS_ASSETS`, `entry_params`). Rule version 12's row calls
//! `open` beside that day's other open functions and lists the keys; until
//! it exists, `Rules::assets_preview` is the rule set the tests use.
//!
//! - **Operations**, each at opVersion 1: ASSET_CREATE (0x1401),
//!   ASSET_MINT (0x1402) and ASSET_BURN (0x1403). ASSET_CONFIGURE (0x1404)
//!   stays shut.
//! - **Signers**: all three are wallet-only (0x020D at step 5 for a session
//!   key). ASSET_CREATE and ASSET_MINT take a principal: a wallet bound to
//!   it signs, under its policy (MONEY, `shared::class_of`). ASSET_BURN
//!   takes principal zero alone: the holding wallet burns its own balance
//!   (0x020C, header field 2, for a principal). A wallet with a policy
//!   signs all three, and BALANCE_TRANSFER of a created asset, under MONEY
//!   (`wallet_rules::CLASSES`, P61 1.18).
//! - **BALANCE_TRANSFER** carries a created asset wherever ASSET_CREATE
//!   runs (`Rules::assets`, `asset_ops::check_transfer_asset`), at principal
//!   zero. No definition field changes, so no shipped digest moves.
//! - **Prices**: the row keeps the price table before it; the operations'
//!   opWork is `work::asset_op_work`, the same in every table.
//! - `minTxRuleVersion` stays: no signed operation changes meaning.

use crate::ops::code;
use crate::params::{key_type, Param, ASSET_CREATE_FEE, KEYS_ASSETS};
use crate::versions::Definition;

/// The three operations, in the order `open` adds them.
pub const OPS: [u16; 3] = [code::ASSET_CREATE, code::ASSET_MINT, code::ASSET_BURN];

/// Puts the created assets' operations into `d`, over the definition
/// before it. Adding them twice changes nothing.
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
        add(&mut d.wallet_only_ops, c);
    }
    add(&mut d.principal_zero_ops, code::ASSET_BURN);
    add(&mut d.principal_zero_only_ops, code::ASSET_BURN);
}

/// The opening row's entry values for `KEYS_ASSETS`, keys ascending:
/// assetCreateFee 0 (the catalogue's TQ-F6, closed: the create fee starts
/// at 0).
pub const ENTRY: [(u16, u128); 1] = [(ASSET_CREATE_FEE, 0)];

/// The opening row's entry params for its own keys (3.3), each at its key's
/// CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_ASSETS));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Ce;
    use crate::rules::Rules;

    /// Row 11, the row before row 12 opens created assets, then `open` over
    /// it.
    fn last_and_assets() -> (&'static Definition, Definition) {
        let last = crate::versions::definition(11).expect("row 11, the row before row 12");
        let mut d = last.clone();
        open(&mut d);
        (last, d)
    }

    #[test]
    fn open_adds_the_three_operations_and_nothing_else() {
        let (last, d) = last_and_assets();
        for c in OPS {
            assert!(d.runs(c, 1) && !last.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}: a session key signs none");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}");
            assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&c), "0x{c:04X}: no 0x2101 at step 9");
        }
        assert!(!d.runs(0x1404, 1), "ASSET_CONFIGURE stays shut");
        assert_eq!(d.ops.len(), last.ops.len() + 3);
        // ASSET_BURN at principal zero alone; ASSET_CREATE and ASSET_MINT
        // with a principal alone.
        assert!(
            d.principal_zero_ops.contains(&code::ASSET_BURN) && d.principal_zero_only_ops.contains(&code::ASSET_BURN)
        );
        for c in [code::ASSET_CREATE, code::ASSET_MINT] {
            assert!(!d.principal_zero_ops.contains(&c) && !d.principal_zero_only_ops.contains(&c), "0x{c:04X}");
        }
        // Nothing else moves: the transfer's recipient kinds, the fee
        // modes, the grant rules and the prices.
        let back = Definition {
            ops: last.ops.clone(),
            wallet_only_ops: last.wallet_only_ops.clone(),
            principal_zero_ops: last.principal_zero_ops.clone(),
            principal_zero_only_ops: last.principal_zero_only_ops.clone(),
            ..d.clone()
        };
        assert_eq!(&back, last);
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        // Row 12 and the switch open them, and no row before.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            assert_eq!(
                crate::versions::definition(v).unwrap().runs(code::ASSET_CREATE, 1),
                v >= 12,
                "rule version {v}"
            );
        }
    }

    #[test]
    fn the_preview_has_created_assets() {
        let r = Rules::assets_preview([1; 32]);
        assert!(r.assets() && r.ptdh() && r.waves() && r.identities());
        assert!(!Rules::ptdh_preview([1; 32]).assets() && !Rules::v1([1; 32]).assets());
        assert!(!Rules::with_later_ops([1; 32]).assets());
        assert_eq!(r.asset_create_fee, 0);
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
    }

    #[test]
    fn the_key_and_its_entry() {
        assert_eq!(KEYS_ASSETS, [0x1005]);
        assert_eq!(crate::params::key_name_type(0x1005), Some(("assetCreateFee".into(), Ce::U128)));
        assert_eq!(entry_params(), vec![(0x1005, vec![0; 16])]);
        // Row 12 and the switch register it, no row before, nor rule set L.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            assert_eq!(crate::params::is_registered(v, 0x1005), v >= 12, "rule version {v}");
        }
        assert!(!crate::params::registered_keys_l(1).contains(&0x1005));
        // The bound, once a row registers it: 0 to 21e27 (catalogue F.7).
        // `param` and `set` round-trip the value at 16 bytes.
        let r = Rules { asset_create_fee: 21 * 10u128.pow(27), ..Rules::assets_preview([1; 32]) };
        assert_eq!(r.param(0x1005), Some((21 * 10u128.pow(27)).to_be_bytes().to_vec()));
    }
}
