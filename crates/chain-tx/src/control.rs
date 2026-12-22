//! The identity control rule (D194, item 3) over identity
//! policies (`multisig`): what the row puts in a rule version's definition
//! (`open`), and the params its entry carries (`ENTRY`, `entry_params`).
//! The first chain's table (`versions::FIRST_CHAIN`) holds no row for it
//! yet: the row that opens it calls `multisig::open` and then `open` from
//! its `define`, and takes `params::KEYS_CONTROL` as its `keys_added`.
//!
//! For an identity with no policy in force (`Rules::control_rule`):
//! - a wallet removing itself acts at once, alone, as before;
//! - a control change, IDENTITY_JOIN, IDENTITY_REMOVE naming another wallet,
//!   or the identity's first POLICY_SET, is signed by entry 0 and role-2
//!   co-signers, every one bound to the identity and senior. Signed by more
//!   than half of its senior wallets it applies at once; signed by fewer it
//!   waits memberChangeDelayMs as a pending change, which any one senior
//!   wallet cancels (POLICY_CANCEL kind 4, `ops::CANCEL_CONTROL`), and which
//!   applies when due only if it is still valid. A senior wallet removes a
//!   probationary wallet (one joined by one wallet, for
//!   memberChangeDelayMs) at once, alone;
//! - seniority reads stored data: a binding's `via` and `boundCycle`
//!   against `Meta.tdhCycleCurrent`, with seniorDays (chain-exec's
//!   `control`).
//!
//! An identity with a policy in force keeps its POLICY rule (`multisig`).
//!
//! - **Definition**: the control flag (`Definition::control_rule`); no new
//!   operation, and POLICY_CANCEL's kind 4 is accepted at step 6 only where
//!   the rule set runs the control rule (`ops`).
//! - **Keys** (`params::KEYS_CONTROL`): seniorDays (0x0618), 2 days, an [L]
//!   key no row registered before; memberChangeDelayMs (0x061E), 7 days, its
//!   own, from a day to 365 days (`Rules::faults`).

use crate::params::{key_type, Param, KEYS_CONTROL, MEMBER_CHANGE_DELAY_MS, SENIOR_DAYS};
use crate::versions::Definition;

/// Puts the control rule into `d`, over a definition with identity
/// policies (`multisig::open`). Opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.control_rule = true;
}

/// The row's entry values, keys ascending, as `params::KEYS_CONTROL` lists
/// them: seniorDays 2 (rule set L's), memberChangeDelayMs 7 days. Fakenet
/// takes the mainnet values.
pub const ENTRY: [(u16, u128); 2] = [
    (SENIOR_DAYS, 2),
    (MEMBER_CHANGE_DELAY_MS, 604_800_000), // 7 days
];

/// The row's entry params (3.3: a rule version that registers a new key
/// comes with an entry that sets it), each at its key's CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_CONTROL));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

/// A one-wallet join's probation, in TDH days: memberChangeDelayMs rounded
/// up to whole days, 7 at the entry. A bound of 365 days keeps it within
/// 365.
pub fn probation_days(member_change_delay_ms: u64) -> u32 {
    let days = member_change_delay_ms.div_ceil(crate::rules::DAY_MS);
    u32::try_from(days).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;

    /// Rule version 7's row, which never sets it, with `control_rule` set:
    /// its digest, the same wherever a definition writes a flag as its
    /// name's length and its name (`Definition::digest`).
    const ROW7_CONTROL_RULE: &str = "f0179cb65ed0a6593d82bb442d1f00b63bddb9745b530a098c533e6ba37dd5d6";

    #[test]
    fn open_sets_the_control_flag_and_nothing_else() {
        let ms = Rules::multisig_preview([1; 32]);
        let b = Definition::of(&ms);
        assert!(!b.control_rule);
        let mut d = b.clone();
        open(&mut d);
        assert!(d.control_rule);
        assert_eq!(Definition { control_rule: false, ..d.clone() }, b, "operations, fields and prices stay");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        // The digest of a definition without the flag is the one before it.
        assert_ne!(d.digest(), b.digest());
        // Row 11 opens it (rule version 11); no row before it does.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            assert_eq!(crate::versions::definition(v).unwrap().control_rule, v >= 11, "rule version {v}");
        }
        let mut row7 = crate::versions::definition(7).unwrap().clone();
        open(&mut row7);
        let hex = row7.digest().iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex, ROW7_CONTROL_RULE, "rule version 7's row with the flag set");
    }

    #[test]
    fn the_preview_runs_the_control_rule_and_the_rows_before_do_not() {
        let r = Rules::control_preview([1; 32], 5);
        assert!(r.control_rule() && r.identity_policies() && r.native_membership());
        assert_eq!(r.control_since_ms, 5);
        assert_eq!((r.senior_days, r.member_change_delay_ms), (2, 604_800_000));
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
        assert!(!Rules::multisig_preview([1; 32]).control_rule());
        assert!(!Rules::ptdh_preview([1; 32]).control_rule());
        // The flag alone, without identity policies, runs nothing: rule set
        // L has POLICY_SET but not native membership.
        let l = Rules { control_rule: true, ..Rules::with_later_ops([1; 32]) };
        assert!(!l.control_rule());
    }

    #[test]
    fn the_entry_sets_every_key_the_row_registers() {
        let p = entry_params();
        assert_eq!(p.iter().map(|(k, _)| *k).collect::<Vec<_>>(), KEYS_CONTROL);
        assert_eq!(p, vec![(0x0618, vec![2]), (0x061E, 604_800_000u64.to_be_bytes().to_vec())]);
        // seniorDays is an [L] key, which rule set L registers at 2;
        // memberChangeDelayMs is the row's own, which rule set L doesn't.
        assert!(crate::params::is_later_key(SENIOR_DAYS) && !crate::params::is_later_key(MEMBER_CHANGE_DELAY_MS));
        assert!(crate::params::registered_keys_l(1).contains(&SENIOR_DAYS));
        assert!(!crate::params::registered_keys_l(1).contains(&MEMBER_CHANGE_DELAY_MS));
        assert_eq!(Rules::with_later_ops([1; 32]).param(SENIOR_DAYS), Some(vec![2]));
        assert_eq!(
            (0..=u16::MAX).filter(|k| crate::params::is_control_key(*k)).collect::<Vec<_>>(),
            [MEMBER_CHANGE_DELAY_MS]
        );
        // Row 11 registers them; no row before it does.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let all = KEYS_CONTROL.iter().all(|k| crate::params::is_registered(v, *k));
            let none = KEYS_CONTROL.iter().all(|k| !crate::params::is_registered(v, *k));
            assert!(if v >= 11 { all } else { none }, "rule version {v}");
        }
    }

    #[test]
    fn member_change_delay_ms_runs_from_a_day_to_365_days() {
        let day = crate::rules::DAY_MS;
        assert_eq!(probation_days(7 * day), 7);
        assert_eq!(probation_days(7 * day + 1), 8);
        assert_eq!(probation_days(day), 1);
        assert_eq!(probation_days(365 * day), 365);
    }
}
