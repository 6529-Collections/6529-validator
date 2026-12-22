//! Rule 6 added native membership (section 1.14). This module
//! defines what the identity operations add to the rules (`open`)
//! and the values in the Rule 6 entry for
//! the keys it registers (`ENTRY`, `entry_params`). The first chain's table
//! (`versions::FIRST_CHAIN`) calls `open` from row 6's `define`, beside the
//! award pair's and the delegations' own, and takes `params::KEYS_ROW6` as
//! the row's `keys_added`.
//!
//! - **Operations** (1.14's table), each at opVersion 1: IDENTITY_CREATE
//!   (native: it binds the signer alone, `legacy_adoption` off),
//!   PROFILE_REPLACE, HANDLE_CLAIM, NONCE_SKIP, CAPABILITY_GRANT,
//!   CAPABILITY_REVOKE, RATING_SET, IDENTITY_JOIN and IDENTITY_REMOVE;
//!   BALANCE_TRANSFER stays at opVersion 1, now from and to principals too.
//! - **Header row 2**: principal zero for BALANCE_TRANSFER (the address
//!   account) and always for IDENTITY_CREATE; the award pair adds
//!   AWARD_DELIVERY_SET and AWARD_CLAIM (`versions::award_pair`), the
//!   delegations DELEGATION_SET and DELEGATION_REVOKE (`delegations::open`).
//! - **Signers**: key types 1 and 2 and fee mode 3, rule set L's, which
//!   rule version 1 kept; rule set L's grant rules (session keys
//!   for PROFILE_REPLACE and RATING_SET, each with a FEE budget); IDENTITY_JOIN
//!   and IDENTITY_REMOVE wallet-only; no co-signer (no policy opens), so
//!   `max_cosigners` 0. IDENTITY_JOIN's joiner is no co-signer: its entry
//!   is role 4 JOINER (`envelope::JOINER_OPS`), which only IDENTITY_JOIN
//!   takes and only rule version 6 accepts.
//! - **Transfers**: recipient kinds PRINCIPAL and ADDRESS, no memo, no
//!   pending credits (they wait for a later rule version), so
//!   `minTxRuleVersion` stays 1.
//! - **Prices**: row 6 sets `PriceTable::W1` (P61 5.4's "Rule version 6's
//!   prices"; `versions::rule_version_6`), not this family: rule version
//!   1's table with each operation row 6 opens re-derived.

use crate::ops::{code, RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL};
use crate::params::{key_type, Param, KEYS_ROW6};
use crate::versions::Definition;

/// The identity family's operations in rule version 6 (1.14), each at
/// opVersion 1, in the order `open` adds them.
pub const OPS: [u16; 9] = [
    code::IDENTITY_CREATE,
    code::PROFILE_REPLACE,
    code::HANDLE_CLAIM,
    code::NONCE_SKIP,
    code::CAPABILITY_GRANT,
    code::CAPABILITY_REVOKE,
    code::RATING_SET,
    code::IDENTITY_JOIN,
    code::IDENTITY_REMOVE,
];

/// Puts the identity family of rule version 6 into `d` (1.14): its
/// operations and their fields, over the definition before it (rule version
/// 5's, which is rule version 1's).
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
    }
    // Header row 2: zero for the address account's transfer, always for
    // IDENTITY_CREATE; a transfer may now carry a principal too.
    add(&mut d.principal_zero_ops, code::BALANCE_TRANSFER);
    add(&mut d.principal_zero_ops, code::IDENTITY_CREATE);
    d.principal_zero_only_ops = vec![code::IDENTITY_CREATE];
    // Rule set L's wallet-only list, which rule version 1 kept, and the two
    // membership operations.
    add(&mut d.wallet_only_ops, code::IDENTITY_JOIN);
    add(&mut d.wallet_only_ops, code::IDENTITY_REMOVE);
    // Key types 1 and 2 and fee mode 3 are rule set L's already, which
    // rule version 1 kept: not set here, so the registry check reads them
    // from rule set L's list alone (plumbing's check_registry).
    d.max_cosigners = 0;
    d.legacy_adoption = false;
    d.transfer_recipient_kinds = vec![RECIPIENT_PRINCIPAL, RECIPIENT_ADDRESS];
    d.transfer_memo = false;
    d.pending_credits = false;
}

/// Rule version 6's entry values (INTERFACES 1.5, P61 3.2's [L] and [6]
/// columns), keys ascending, as `params::KEYS_ROW6` lists them.
pub const ENTRY: [(u16, u128); 11] = [
    (0x0605, 31_536_000_000),        // maxSessionLifetimeMs
    (0x0606, 64),                    // maxSessionKeys
    (0x0607, 256),                   // maxGrants
    (0x0608, 4_096),                 // maxRatingsPerRater
    (0x0609, 9_007_199_254_740_991), // maxVoteAbs
    (0x060A, 2_592_000_000),         // handleCooldownMs
    (0x0613, 16),                    // maxWalletsPerIdentity
    (0x061B, 0),                     // importFileHash: zero but in the data cut's entry
    (0x061C, 86_400_000),            // rejoinWaitMs: a day (owner, 22 Nov: 30 days "too strict")
    (0x061D, 8_192),                 // importRecordsPerBlock
    (0x090D, 7),                     // awardWalkDaysMax (7.5, P61)
];

/// Rule version 6's entry params (3.3: a rule version that registers a new
/// key comes with an entry that sets it), each at its key's CE width.
/// `import_file_hash` is the data cut's file hash, zero in the code cut and
/// in every test entry (1.14); maxWalletsPerIdentity `ENTRY`'s 16.
pub fn entry_params(import_file_hash: [u8; 32]) -> Vec<Param> {
    entry_params_with(import_file_hash, 16)
}

/// `entry_params` with maxWalletsPerIdentity (0x0613) `max_wallets`: an
/// entry value of row 6, which the rc.27 cut sets, 16 or 4 (identity lead,
/// INTERFACES 13.17), never a definition constant. IDENTITY_JOIN's 0x210F
/// reads the value in force; a later entry may raise it, and a lower one
/// unbinds nothing. 3.2 holds it to 4 to 16.
pub fn entry_params_with(import_file_hash: [u8; 32], max_wallets: u8) -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_ROW6));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            if k == crate::params::IMPORT_FILE_HASH {
                return (k, import_file_hash.to_vec());
            }
            if k == crate::params::MAX_WALLETS_PER_IDENTITY {
                return (k, vec![max_wallets]);
            }
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

/// Rule version 6's definition, the table's row 6
/// (`versions::definition(6)`): this family's `open`, the delegations' and
/// the award pair over rule version 5's. Kept for the tests that named it
/// before the row was in the table. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn preview_definition() -> &'static Definition {
    crate::versions::definition(6).expect("the table's row 6")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;

    #[test]
    fn open_gives_interfaces_3s_row() {
        let d = preview_definition();
        for c in OPS.iter().chain(&[code::BALANCE_TRANSFER, code::AWARD_DELIVERY_SET, code::AWARD_CLAIM]) {
            assert!(d.runs(*c, 1), "0x{c:04X}");
        }
        for c in [code::IDENTITY_KEEP, code::IDENTITY_LEAVE, code::PENDING_CLAIM, code::PAYOUT_SET, code::POLICY_SET] {
            assert!(!d.ops.iter().any(|(t, _)| *t == c), "0x{c:04X} stays closed");
        }
        // IDENTITY_CREATE, and the award pair, which no principal holds a
        // bucket for under rule version 6 (P61 1.14 at the reference).
        assert_eq!(d.principal_zero_only_ops, [code::IDENTITY_CREATE, code::AWARD_DELIVERY_SET, code::AWARD_CLAIM]);
        for c in [code::BALANCE_TRANSFER, code::IDENTITY_CREATE, code::AWARD_DELIVERY_SET, code::AWARD_CLAIM] {
            assert!(d.principal_zero_ops.contains(&c), "0x{c:04X}");
        }
        assert!(d.wallet_only_ops.contains(&code::IDENTITY_JOIN) && d.wallet_only_ops.contains(&code::IDENTITY_REMOVE));
        assert!(!d.wallet_only_ops.contains(&code::PROFILE_REPLACE) && !d.wallet_only_ops.contains(&code::RATING_SET));
        assert_eq!((d.max_cosigners, d.legacy_adoption, d.transfer_memo, d.pending_credits), (0, false, false, false));
        assert_eq!(d.transfer_recipient_kinds, [RECIPIENT_PRINCIPAL, RECIPIENT_ADDRESS]);
        assert_eq!((d.key_types.as_slice(), d.fee_modes.as_slice()), (&[1, 2][..], &[3][..]));
        // Rule set L's grant rules, which rule version 1 kept.
        let l = crate::versions::Definition::later();
        assert_eq!((&d.grant_ops, &d.budget_kinds), (&l.grant_ops, &l.budget_kinds));
        assert!(d.grant_fee_budget_required);
    }

    #[test]
    fn the_entry_sets_every_key_row_6_registers() {
        let p = entry_params([0; 32]);
        assert_eq!(p.iter().map(|(k, _)| *k).collect::<Vec<_>>(), KEYS_ROW6);
        let r = Rules::row6_preview([1; 32]);
        for (k, v) in &p {
            assert_eq!(r.param(*k).as_ref(), Some(v), "0x{k:04X}");
        }
        assert_eq!(entry_params([9; 32])[7], (0x061B, vec![9; 32]));
        // 13.17: the cut's 4 in one line, the entry's value in force.
        let four = entry_params_with([0; 32], 4);
        assert_eq!(four[6], (0x0613, vec![4]));
        let mut r4 = Rules::row6_preview([1; 32]);
        r4.apply_params(&four).unwrap();
        assert_eq!(r4.max_wallets_per_identity, 4);
        assert_eq!(r4.faults_test_only(), Vec::<String>::new());
        assert_eq!((r.rejoin_wait_ms, r.import_records_per_block, r.max_wallets_per_identity), (86_400_000, 8_192, 16));
        assert_eq!(r.award_walk_days_max, 7);
        assert!(r.native_membership() && r.identities() && r.import_gate() && !r.bound_validator_rules());
        assert!(!r.reads_through_bindings());
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
    }

    #[test]
    fn no_earlier_rule_set_has_native_membership() {
        for v in (1..=5).chain([crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION + 1]) {
            let mut r = Rules::v1([2; 32]);
            r.version = v;
            assert!(!r.native_membership() && !r.import_gate(), "rule version {v}");
            assert!(r.reads_through_bindings() && !r.bound_validator_rules(), "rule version {v}");
        }
        let l = Rules::with_later_ops([2; 32]);
        assert!(!l.native_membership() && !l.import_gate() && l.reads_through_bindings() && l.bound_validator_rules());
        for k in crate::params::KEYS_V6 {
            assert!(!crate::params::registered_keys_l(1).contains(&k), "0x{k:04X}");
            assert!((0..=5).all(|v| !crate::params::is_registered(v, k)), "0x{k:04X}");
            assert!((6..=7).all(|v| crate::params::is_registered(v, k)), "row 6 and the switch: 0x{k:04X}");
        }
    }

    #[test]
    fn the_6_keys_bounds() {
        let r = Rules::row6_preview([1; 32]);
        type Case = (fn(&mut Rules), &'static str);
        let cases: [Case; 6] = [
            (|r| r.award_walk_days_max = 0, "awardWalkDaysMax from 1 to 31 (7.5)"),
            (|r| r.award_walk_days_max = 32, "awardWalkDaysMax from 1 to 31 (7.5)"),
            (|r| r.rejoin_wait_ms = 86_399_999, "rejoinWaitMs from a day to 365 days (1.14)"),
            (|r| r.rejoin_wait_ms = 365 * 86_400_000 + 1, "rejoinWaitMs from a day to 365 days (1.14)"),
            (|r| r.import_records_per_block = 127, "importRecordsPerBlock from 128 to 16,384 (1.14)"),
            (|r| r.import_records_per_block = 16_385, "importRecordsPerBlock from 128 to 16,384 (1.14)"),
        ];
        for (i, (break_it, want)) in cases.iter().enumerate() {
            let mut x = r.clone();
            break_it(&mut x);
            assert_eq!(x.faults_test_only(), [*want], "case {i}");
            // Rule set L and rule version 1 register neither key.
            let mut l = Rules::with_later_ops([1; 32]);
            break_it(&mut l);
            assert_eq!(l.faults_test_only(), Vec::<String>::new(), "case {i} under rule set L");
        }
        for ok in [86_400_000, 365 * 86_400_000] {
            assert_eq!(Rules { rejoin_wait_ms: ok, ..r.clone() }.faults_test_only(), Vec::<String>::new());
        }
    }
}
