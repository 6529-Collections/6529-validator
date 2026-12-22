//! Pools (P61 "Pools", which rule version 19 opens; the catalogue's F.4):
//! what they put in a rule version's definition (`open`), and the keys and
//! params the opening row's entry carries (`params::KEYS_POOLS`,
//! `entry_params`). The opening row calls `open` beside that day's other
//! open functions and lists the keys; until the table has it,
//! `Rules::pools_preview` is the rule set the tests use.
//!
//! - **Operations**, each at opVersion 1: POOL_CREATE (0x1501),
//!   POOL_ADD_LIQUIDITY (0x1502), POOL_REMOVE_LIQUIDITY (0x1503) and
//!   POOL_SWAP (0x1504). They open together: a rule set that runs POOL_SWAP
//!   runs the clearing step after the market's (`Rules::pools`).
//! - **Signers**: each takes principal zero alone (0x020C, header field 2,
//!   at step 5), so a session key never signs one, and all four are
//!   wallet-only; no grant lists them. Entry 0 is a wallet of keyType 1, 5
//!   or 6, or, by the delegate's wallet rule while the gate is open, a
//!   contract wallet of keyType 3 or 24 (`check_key_type`, the one place
//!   that says which; a session key fails 0x020D after row 2,
//!   `check_session_key`). Neither the identity import's gate
//!   nor the waves gate applies. A wallet with a policy signs them under
//!   its own class table (`wallet_rules::wallet_op`): POOL_CREATE and
//!   POOL_ADD_LIQUIDITY MONEY, POOL_REMOVE_LIQUIDITY EVERYDAY, POOL_SWAP a
//!   payment of `amountIn` when the currency goes in, else MONEY.
//! - **Created assets**: a pool's share is a created asset of kind 4,
//!   which rule version 12's transfer moves, and rule version 17's delayed
//!   large payments count the pools' payments; the opening row comes after
//!   both, and after rule version 18's bridge.
//! - **Prices**: the row keeps the price table before it; the operations'
//!   opWork is `work::pool::op_work`, the same in every table.
//! - `minTxRuleVersion` stays: no signed operation changes meaning.

use crate::approvals::{gate_open, KEY_TYPE_CONTRACT};
use crate::codes::{self, Reject};
use crate::header::TxHeader;
use crate::ops::code;
use crate::params::{key_type, Param, KEYS_POOLS, MIN_LIQUIDITY, POOL_CREATE_FEE};
use crate::passkeys::{KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use crate::rules::Rules;
use crate::versions::Definition;

/// The rule version that opens the section (1.3, P61 "Pools").
pub const RULE_VERSION: u32 = 19;

/// The four operations, in the order `open` adds them.
pub const OPS: [u16; 4] = [code::POOL_CREATE, code::POOL_ADD_LIQUIDITY, code::POOL_REMOVE_LIQUIDITY, code::POOL_SWAP];

/// Entry 0's wallet key types for the four (P61 "Pools", the signers): a
/// wallet, keyType 1, 5 or 6 with no `authRef` (1.29).
pub const WALLET_KEY_TYPES: [u8; 3] = [1, KEY_TYPE_P256, KEY_TYPE_WEBAUTHN];

/// A contract wallet's two key types, keyType 3 by approval and keyType 24
/// by its delegate ("A contract wallet's delegate: rule version 19"): from
/// rule version 19 they stand wherever a keyType-1 wallet signer stands
/// while the gate is open ("Where a contract wallet and its delegate
/// sign"), the four's entry 0 among them.
pub const CONTRACT_KEY_TYPES: [u8; 2] = [KEY_TYPE_CONTRACT, 24];

/// The one rule for entry 0's key type on the four: `WALLET_KEY_TYPES`,
/// and `CONTRACT_KEY_TYPES` while the gate is open (a non-zero
/// approvalsContract, `approvals::gate_open`). A session key's 2 is not
/// one; `check_session_key` refuses it after header row 2.
pub fn entry0_key_type(key_type: u8, rules: &Rules) -> bool {
    WALLET_KEY_TYPES.contains(&key_type) || (CONTRACT_KEY_TYPES.contains(&key_type) && gate_open(rules))
}

/// Header row 3 for the four (pools.py's `step5`, its first rule), in
/// place of rule version 18's list (`approvals::check_key_type`), which the
/// delegate's wallet rule ends at rule version 19: entry 0 of a key type
/// `entry0_key_type` refuses, a contract wallet's while the gate is shut
/// among them, fails 0x0204, header field 3, before row 2's principal rule.
/// The session key's 2 passes here. Nothing for another operation.
pub fn check_key_type(h: &TxHeader, op_type: u16, rules: &Rules) -> Result<(), Reject> {
    if OPS.contains(&op_type) && h.key_type != 2 && !entry0_key_type(h.key_type, rules) {
        return Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    }
    Ok(())
}

/// After header row 2 (principal zero alone, 0x020C), the four's signer
/// rule (pools.py's `step5`, its last rule): a session key, keyType 2,
/// fails 0x020D, header field 3, before rows 4 and 5. Nothing for another
/// operation.
pub fn check_session_key(h: &TxHeader, op_type: u16) -> Result<(), Reject> {
    if OPS.contains(&op_type) && h.key_type == 2 {
        return Err(Reject::header(codes::WALLET_ONLY_OP, 3));
    }
    Ok(())
}

/// Puts the pools' operations into `d`, over the definition before it:
/// each at opVersion 1, wallet-only, with principal zero alone and in no
/// grant's list. Opening them twice changes nothing.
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
        add(&mut d.principal_zero_ops, c);
        add(&mut d.principal_zero_only_ops, c);
    }
}

/// The opening row's entry values for `KEYS_POOLS`, keys ascending:
/// poolCreateFee 0 (the catalogue's TQ-F6) and minLiquidity 1,000 (the
/// catalogue's F.7).
pub const ENTRY: [(u16, u128); 2] = [(POOL_CREATE_FEE, 0), (MIN_LIQUIDITY, 1_000)];

/// The opening row's entry params for its own keys (3.3), each at its key's
/// CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_POOLS));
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

    const N: [u8; 32] = [1; 32];

    /// Over the decision export's preview, `open` adds the four
    /// operations at opVersion 1, wallet-only, at principal zero alone and
    /// in no grant's list, and moves nothing else; twice changes nothing.
    /// No row of the table runs them.
    #[test]
    fn open_adds_the_four_operations_and_nothing_else() {
        let before = Definition::of(&Rules::export_preview(N));
        let d = Definition::of(&Rules::pools_preview(N));
        let mut want = before.clone();
        open(&mut want);
        assert_eq!(want, d, "the preview is `open` over the export's definition");
        for c in OPS {
            assert!(d.runs(c, 1) && !before.runs(c, 1) && !d.runs(c, 2), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}: a session key signs none");
            assert!(d.principal_zero_ops.contains(&c) && d.principal_zero_only_ops.contains(&c), "0x{c:04X}");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}");
        }
        assert_eq!(d.ops.len(), before.ops.len() + 4);
        let back = Definition {
            ops: before.ops.clone(),
            wallet_only_ops: before.wallet_only_ops.clone(),
            principal_zero_ops: before.principal_zero_ops.clone(),
            principal_zero_only_ops: before.principal_zero_only_ops.clone(),
            ..d.clone()
        };
        assert_eq!(back, before);
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            assert_eq!(crate::versions::definition(v).unwrap().runs(code::POOL_SWAP, 1), v >= 19, "rule version {v}");
        }
    }

    /// The preview is rule version 19 with pools over created assets, proxy
    /// TDH and the decision export; the rule sets before it have none.
    #[test]
    fn the_preview_has_pools_over_created_assets() {
        assert_eq!(RULE_VERSION, 19);
        let r = Rules::pools_preview(N);
        assert_eq!(r.version, RULE_VERSION);
        assert!(r.pools() && r.assets() && r.ptdh() && r.decision_export());
        assert!(!Rules::export_preview(N).pools() && !Rules::v1(N).pools() && !Rules::with_later_ops(N).pools());
        assert_eq!((r.pool_create_fee, r.min_liquidity), (0, 1_000));
        assert_eq!(r.faults(), Vec::<String>::new());
    }

    /// A transaction of `op_type` whose entry 0 is of `key_type`, for
    /// `principal`, with no `authRef`, in a valid window.
    fn signed(op_type: u16, principal: [u8; 32], key_type: u8) -> crate::envelope::SignedTx {
        crate::envelope::SignedTx {
            network_id: N,
            header: TxHeader {
                principal,
                key_type,
                key_id: crate::hash::address_word(&[0xa1; 20]),
                not_before: 1_800_000_000_000,
                expires_at: 1_800_000_060_000,
                fee_mode: 3,
                max_work: 1_000,
                ..TxHeader::default()
            },
            op_type,
            op_version: 1,
            body: crate::schema::Value::Struct(vec![]),
            signatures: vec![],
        }
    }

    /// The preview with every key type listed, and the gate open (a
    /// non-zero approvalsContract) or shut.
    fn every_key_type(open: bool) -> Rules {
        let mut r = Rules::rule19_preview(N);
        r.key_types = (0..=u8::MAX).collect();
        r.approvals_contract = [0x77; 20];
        assert!(!crate::approvals::gate_open(&r));
        r.approvals_contract = if open { crate::approvals::APPROVALS_CONTRACT } else { [0; 20] };
        r
    }

    /// Entry 0 of each of the four (pools.py's `step5`, the delegate's
    /// wallet rule): over the preview with every key type listed, for each
    /// key type, principal zero or not, the gate open or shut, step 5's
    /// header rules give row 3's 0x0204 (header field 3) to a key type
    /// outside the one rule, a contract wallet's 3 and 24 while the gate is
    /// shut among them; then row 2's 0x020C (field 2) to a principal; then
    /// 0x020D (field 3) to a session key's 2. A wallet's 1, 5 and 6 sign,
    /// and 3 and 24 while the gate is open.
    #[test]
    fn entry_0_is_a_wallet_or_a_contract_wallet_while_the_gate_is_open() {
        use crate::envelope::check_header;
        assert_eq!((WALLET_KEY_TYPES, CONTRACT_KEY_TYPES), ([1, 5, 6], [3, 24]));
        let row3 = Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
        let row2 = Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
        let session = Err(Reject::header(codes::WALLET_ONLY_OP, 3));
        for open in [true, false] {
            let r = every_key_type(open);
            for c in OPS {
                for kt in 0..=u8::MAX {
                    let signs = matches!(kt, 1 | 5 | 6) || (open && matches!(kt, 3 | 24));
                    assert_eq!(entry0_key_type(kt, &r), signs, "keyType {kt}, gate open {open}");
                    for (principal, want) in [([0; 32], Ok(())), ([0x51; 32], row2)] {
                        let want = match kt {
                            2 if principal == [0; 32] => session,
                            2 => row2,
                            _ if !signs => row3,
                            _ => want,
                        };
                        let got = check_header(&signed(c, principal, kt), &r);
                        assert_eq!(got, want, "0x{c:04X}, keyType {kt}, gate open {open}");
                    }
                }
            }
        }
        // poolsSigners (its keyTypes 1, 2, 3, 5, 6 and
        // 24, and 1, 3 and 24 with the gate shut), by (keyType, principal
        // zero, gate open): 0, 0x0204 or 0x020C.
        let ok = Ok(());
        let vectors = [
            (1, true, true, ok),
            (3, true, true, ok),
            (5, true, true, ok),
            (6, true, true, ok),
            (24, true, true, ok),
            (1, false, true, row2),
            (2, false, true, row2),
            (3, false, true, row2),
            (5, false, true, row2),
            (6, false, true, row2),
            (24, false, true, row2),
            (1, true, false, ok),
            (3, true, false, row3),
            (24, true, false, row3),
            (1, false, false, row2),
            (3, false, false, row3),
            (24, false, false, row3),
        ];
        for c in OPS {
            for (kt, zero, open, want) in vectors {
                let principal = if zero { [0; 32] } else { [0x51; 32] };
                assert_eq!(check_header(&signed(c, principal, kt), &every_key_type(open)), want, "0x{c:04X} {kt}");
            }
        }
        // Another operation is not the four's: both rules pass it on to the
        // envelope's own rows.
        let r = every_key_type(false);
        for kt in [0, 2, 3, 24] {
            let h = signed(code::BALANCE_TRANSFER, [0; 32], kt).header;
            assert_eq!(check_key_type(&h, code::BALANCE_TRANSFER, &r), Ok(()), "keyType {kt}");
            assert_eq!(check_session_key(&h, code::BALANCE_TRANSFER), Ok(()), "keyType {kt}");
        }
    }

    /// The two keys, their names and types, and the entry that sets them;
    /// no row of the table and not rule set L registers them.
    #[test]
    fn the_keys_and_their_entry() {
        assert_eq!(KEYS_POOLS, [0x1007, 0x1009]);
        assert_eq!(crate::params::key_name_type(0x1007), Some(("poolCreateFee".into(), Ce::U128)));
        assert_eq!(crate::params::key_name_type(0x1009), Some(("minLiquidity".into(), Ce::U64)));
        assert_eq!(entry_params(), vec![(0x1007, vec![0; 16]), (0x1009, 1_000u64.to_be_bytes().to_vec())]);
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            assert!(KEYS_POOLS.iter().all(|k| crate::params::is_registered(v, *k) == (v >= 19)), "{v}");
        }
        assert!(!crate::params::registered_keys_l(1).contains(&0x1007));
        assert!(!crate::params::registered_keys_l(1).contains(&0x1009));
        let r = Rules { min_liquidity: 1_000_000, ..Rules::pools_preview(N) };
        assert_eq!(r.param(0x1009), Some(1_000_000u64.to_be_bytes().to_vec()));
        assert!(r.params().contains(&(0x1009, 1_000_000u64.to_be_bytes().to_vec())));
        let mut r = Rules::pools_preview(N);
        assert_eq!(r.apply_params(&[(0x1007, 5u128.to_be_bytes().to_vec())]), Ok(()));
        assert_eq!(r.pool_create_fee, 5);
    }
}
