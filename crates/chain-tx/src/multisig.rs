//! Shared accounts and identity policies (P61 1.9) under native membership:
//! what the row puts in a rule version's definition (`open`), and the
//! params its entry carries (`ENTRY`, `entry_params`). The first chain's
//! table (`versions::FIRST_CHAIN`) holds no row for it yet: the row that
//! opens it calls `open` from its `define` and takes `params::KEYS_MULTISIG`
//! as its `keys_added`.
//!
//! - **Operations**, each at opVersion 1: SHARED_CREATE (0x010A),
//!   POLICY_SET (0x0105), POLICY_CANCEL (0x010B) and RECOVERY_START
//!   (0x0106). All four are wallet-only already (rule set L's list, which
//!   rule version 1 kept).
//! - **Co-signers**: `max_cosigners` 15, so entry 0 and 15 co-signers make
//!   the CE maximum of 16 members (1.9). IDENTITY_JOIN may then carry
//!   co-signers after its joiner (`envelope::check_signature_list`).
//! - **Transfers**: recipient kind PRINCIPAL is in the list, for a shared
//!   account; the transfer handler refuses any other principal.
//! - **Rules that read the definition**: `Rules::identity_policies`, which
//!   is native membership with POLICY_SET in the definition. Under it an
//!   identity's membership falls in its policy's POLICY class, its first
//!   policy needs every bound wallet, and every IDENTITY_REMOVE applies
//!   1.9's unbinding rule.
//! - **Prices**: the row keeps the price table before it; under `W1` its
//!   operations are re-derived from their reads (`work::Prices`).

use crate::ops::{code, RECIPIENT_PRINCIPAL};
use crate::params::{key_type, Param, KEYS_MULTISIG};
use crate::versions::Definition;

/// The four operations, in the order `open` adds them.
pub const OPS: [u16; 4] = [code::SHARED_CREATE, code::POLICY_SET, code::POLICY_CANCEL, code::RECOVERY_START];

/// Co-signers a transaction may carry under the row: role 0 and 15
/// co-signers are the CE maximum of 16 members (1.9).
pub const MAX_COSIGNERS: usize = 15;

/// Puts the row's operations into `d` (1.9), over the definition before
/// it. Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        if !d.wallet_only_ops.contains(&c) {
            d.wallet_only_ops.push(c);
        }
    }
    d.max_cosigners = MAX_COSIGNERS;
    // A transfer may name a shared account (kind PRINCIPAL); the handler
    // refuses any principal that is not a SHARED, ACTIVE one. The list
    // stays ascending.
    if !d.transfer_recipient_kinds.contains(&RECIPIENT_PRINCIPAL) {
        d.transfer_recipient_kinds.push(RECIPIENT_PRINCIPAL);
        d.transfer_recipient_kinds.sort_unstable();
    }
}

/// The row's entry values (P61 3.2's [S] values, rule set L's), keys
/// ascending, as `params::KEYS_MULTISIG` lists them. Fakenet takes the
/// mainnet values (owner, 22 Nov).
pub const ENTRY: [(u16, u128); 4] = [
    (0x0611, 2_592_000_000),              // recoveryDelayMs: 30 days
    (0x0614, 16),                         // maxSharedMembers
    (0x0615, 172_800_000),                // policyDelayMs: 2 days
    (0x0650, 10_000_000_000_000_000_000), // policyFeePerDay: 10 of the currency
];

/// The row's entry params (3.3: a rule version that registers a new key
/// comes with an entry that sets it), each at its key's CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_MULTISIG));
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
    use crate::ops::RECIPIENT_ADDRESS;
    use crate::rules::Rules;

    /// Row 8, the row before row 9, which opens the shared accounts.
    fn before() -> &'static Definition {
        crate::versions::definition(8).expect("the table's row 8")
    }

    #[test]
    fn open_adds_the_four_operations_and_nothing_else() {
        let b = before();
        let mut d = b.clone();
        open(&mut d);
        for c in OPS {
            assert!(d.runs(c, 1) && !b.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}");
            assert!(!d.principal_zero_ops.contains(&c) && !d.grant_ops.contains(&c), "0x{c:04X}");
        }
        assert_eq!(d.ops.len(), b.ops.len() + 4);
        assert_eq!(d.max_cosigners, 15);
        assert_eq!(d.transfer_recipient_kinds, [RECIPIENT_PRINCIPAL, RECIPIENT_ADDRESS]);
        // Rule version 7 took PRINCIPAL out; the row puts it back.
        assert_eq!(b.transfer_recipient_kinds, [RECIPIENT_ADDRESS]);
        let back = Definition {
            ops: b.ops.clone(),
            max_cosigners: b.max_cosigners,
            transfer_recipient_kinds: b.transfer_recipient_kinds.clone(),
            ..d.clone()
        };
        assert_eq!(&back, b, "the keys, fees, grant rules and prices stay");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        // A definition with transfers to addresses alone takes PRINCIPAL
        // back, the list ascending.
        let mut addresses = Definition { transfer_recipient_kinds: vec![RECIPIENT_ADDRESS], ..b.clone() };
        open(&mut addresses);
        assert_eq!(addresses.transfer_recipient_kinds, [RECIPIENT_PRINCIPAL, RECIPIENT_ADDRESS]);
    }

    #[test]
    fn the_preview_has_identity_policies_and_the_rows_before_do_not() {
        let r = Rules::multisig_preview([1; 32]);
        assert!(r.identity_policies() && r.native_membership() && r.ptdh());
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let d = crate::versions::definition(v).unwrap();
            // Row 9 opens them (integration's composition, 1 Dec); the rows
            // after it, the pTDH row and the switch, keep them.
            assert_eq!(d.runs(code::POLICY_SET, 1), v >= 9, "rule version {v}");
            // Rule set L's 15 stays in rule versions 1 to 5, whose one
            // operation is principal zero's; row 6 sets 0, row 9 15.
            assert_eq!(d.max_cosigners, if (6..9).contains(&v) { 0 } else { 15 }, "rule version {v}");
        }
        assert!(!Rules::ptdh_preview([1; 32]).identity_policies());
        assert!(!Rules::row6_preview([1; 32]).identity_policies());
        // Rule set L runs POLICY_SET without native membership.
        assert!(!Rules::with_later_ops([1; 32]).identity_policies());
        // Its values are the entry's.
        let ms = (r.recovery_delay_ms, r.max_shared_members, r.policy_delay_ms, r.policy_fee_per_day);
        assert_eq!(ms, (2_592_000_000, 16, 172_800_000, 10 * 10u128.pow(18)));
    }

    /// The row's prices (5.4): under `W1` each operation re-derived from
    /// its reads, a member's reads at the read price and the subset charge
    /// `W1`'s; rule set L keeps the 9 November figures.
    #[test]
    fn the_rows_prices() {
        use crate::shared::{Policy, PolicyMember, PolicyNode};
        use crate::work::{self, base_op_work_in};
        let (w1, l) = (Rules::multisig_preview([1; 32]), Rules::with_later_ops([1; 32]));
        assert_eq!(w1.price_table, crate::rules::PriceTable::W1);
        let wallet_envelope = 4 * 3_700 + 3 * 2_400;
        for (c, w1_work, l_work) in [
            (code::SHARED_CREATE, wallet_envelope + 3_700 + 2 * 2_400 + 20_300, 20_300),
            (code::POLICY_SET, wallet_envelope + 10_700, 10_700),
            (code::RECOVERY_START, wallet_envelope + 10_700, 10_700),
            (code::POLICY_CANCEL, wallet_envelope + 3 * 3_700 + 10_700, 10_700),
        ] {
            assert_eq!(base_op_work_in(c, &w1), Some(w1_work), "0x{c:04X} under W1");
            assert_eq!(base_op_work_in(c, &l), Some(l_work), "0x{c:04X} under rule set L");
        }
        assert_eq!(base_op_work_in(code::SHARED_CREATE, &w1), Some(50_800));
        assert_eq!(base_op_work_in(code::POLICY_CANCEL, &w1), Some(43_800));
        // Rule version 6's own operations keep their figures.
        let row6 = Rules::row6_preview([1; 32]);
        assert_eq!(w1.prices().opened(), row6.prices().opened());
        // Admission: a member's reads, every member new and an identity's.
        let members: Vec<PolicyMember> = (1..=3u8).map(|i| PolicyMember { kind: 1, id: [i; 32] }).collect();
        let rule = || {
            let mut n: Vec<PolicyNode> = (0..3).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
            n.push(PolicyNode::new(4, vec![0, 1, 2], vec![2]));
            n
        };
        let pol = Policy::from_rules(members, vec![(1, rule()), (2, rule())]);
        let subsets = 2 * (1 << 3);
        let p = w1.prices();
        assert_eq!((p.new_member(), p.bound_member(), p.subset()), (3_700, 3_700, 14));
        let set = crate::ops::Op::PolicySet(pol.clone());
        assert_eq!(work::admission_op_work(&set, &w1), Some(32_700 + 3 * 7_400 + subsets * p.subset()));
        assert_eq!(work::admission_op_work(&set, &l), Some(10_700 + 3 * 400 + subsets * 10));
        let create = crate::ops::Op::SharedCreate(pol.clone());
        assert_eq!(work::admission_op_work(&create, &w1), Some(50_800 + 3 * 3_700));
        assert_eq!(work::admission_op_work(&create, &l), Some(20_300 + 3 * 400));
        let recovery = crate::ops::Op::RecoveryStart(pol);
        assert_eq!(work::admission_op_work(&recovery, &w1), Some(32_700 + 3 * 7_400));
        // Each co-signer's AddressBinding and Receivable under W1, counted in
        // opWork beside its signature (the rule version 9 section's prices);
        // none under rule set L.
        assert_eq!(p.cosigner(), 7_400);
        let sig = |role| crate::header::SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
        let one = [sig(0)];
        let three = [sig(0), sig(crate::header::ROLE_COSIGNER), sig(crate::header::ROLE_COSIGNER)];
        let joiner = [sig(0), sig(crate::header::ROLE_JOINER), sig(crate::header::ROLE_COSIGNER)];
        assert_eq!(work::cosigner_reads(&three, p), 2 * 7_400);
        assert_eq!(work::cosigner_reads(&joiner, p), 7_400, "the joiner's reads are its operation's");
        assert_eq!(work::cosigner_reads(&three, l.prices()), 0);
        let bound = |sigs: &[crate::header::SigEntry], r: &Rules| work::admission_bound(&set, sigs, r, true).unwrap();
        assert_eq!(bound(&three, &w1) - bound(&one, &w1), 2 * (90_000 + 7_400));
        assert_eq!(bound(&three, &l) - bound(&one, &l), 2 * 90_000);
        // The spec section's worked bound: a 2-of-3 POLICY_SET with a policy in
        // force, signed by two members, at stateRuPerByte 50. Its state is the
        // envelope's 236 bytes and the AccountPolicy record at its CE maximum,
        // 4,120 bytes, under the row; rule set L counts no record.
        let two = [sig(0), sig(crate::header::ROLE_COSIGNER)];
        assert_eq!(w1.state_ru_per_byte, 50);
        assert_eq!(bound(&two, &w1), 55_124 + 7_400 + 180_000 + (236 + 4_120) * 50 + 48_264);
        assert_eq!(bound(&two, &w1), 508_588);
        for op in [set, create, recovery] {
            assert_eq!(work::handler_bound_bytes_under(&op, &w1), 4_120, "{op:?}");
            assert_eq!(work::handler_bound_bytes_under(&op, &l), 0, "{op:?}");
        }
    }

    /// IDENTITY_REMOVE's admission opWork under the row (5.4): 112,300, and
    /// the unbinding rule's policy reads at their most, 48,264 + 15 x 3,700
    /// = 103,764: 216,064 over rule version 7's definition with `open`
    /// alone. The pTDH row adds its own reads, 3,700 + 900: 220,664.
    #[test]
    fn identity_remove_admission_with_and_without_the_ptdh_row() {
        let op = crate::ops::Op::IdentityRemove(crate::ops::IdentityRemove { wallet: [1; 20] });
        let mut alone = Rules::row7_preview([1; 32]);
        let mut d = Definition::of(&alone);
        open(&mut d);
        alone.define(&d);
        assert!(alone.identity_policies() && !alone.ptdh());
        assert_eq!(crate::work::admission_op_work(&op, &alone), Some(216_064));
        let with_ptdh = Rules::multisig_preview([1; 32]);
        assert!(with_ptdh.identity_policies() && with_ptdh.ptdh());
        assert_eq!(crate::work::admission_op_work(&op, &with_ptdh), Some(220_664));
    }

    /// The row's worst POLICY_SET (5.4) against `maxTxWork`: 16 members,
    /// three rules of "any 8 of 16", each charged per subset, signed by 16
    /// (entry 0 and 15 co-signers), a policy in force, and the AccountPolicy
    /// record at its CE maximum.
    #[test]
    fn the_worst_policy_set_fits_max_tx_work() {
        use crate::shared::{class, Policy, PolicyMember, PolicyNode};
        let w1 = Rules::multisig_preview([1; 32]);
        let members: Vec<PolicyMember> = (1..=16u8).map(|i| PolicyMember { kind: 1, id: [i; 32] }).collect();
        let rule = || {
            let mut n: Vec<PolicyNode> = (0..16).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
            n.push(PolicyNode::new(4, (0..16).collect(), vec![8]));
            n
        };
        let rules = vec![(class::MONEY, rule()), (class::POLICY, rule()), (class::RECOVERY, rule())];
        let pol = Policy::from_rules(members, rules);
        let sig = |role| crate::header::SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
        let sigs: Vec<_> = std::iter::once(sig(0)).chain((0..15).map(|_| sig(crate::header::ROLE_COSIGNER))).collect();
        let worst = crate::work::admission_bound(&crate::ops::Op::PolicySet(pol), &sigs, &w1, true).unwrap();
        let subsets = 3 * 14 * (1 << 16);
        assert_eq!(worst, 32_700 + 16 * 7_400 + subsets + 15 * 7_400 + 16 * 90_000 + (236 + 4_120) * 50 + 48_264);
        assert_eq!(worst, 4_720_676);
        assert!(worst < w1.max_tx_work, "{worst} of {}", w1.max_tx_work);
    }

    #[test]
    fn the_entry_sets_every_key_the_row_registers() {
        let p = entry_params();
        assert_eq!(p.iter().map(|(k, _)| *k).collect::<Vec<_>>(), KEYS_MULTISIG);
        assert_eq!(p.iter().map(|(_, v)| v.len()).collect::<Vec<_>>(), [8, 1, 8, 16]);
        // Rule set L holds the same values under the same keys.
        let l = Rules::with_later_ops([1; 32]);
        for (k, v) in &p {
            assert_eq!(l.param(*k).as_ref(), Some(v), "0x{k:04X}");
            assert!(crate::params::is_multisig_key(*k) && crate::params::is_later_key(*k), "0x{k:04X}");
        }
        assert_eq!((0..=u16::MAX).filter(|k| crate::params::is_multisig_key(*k)).collect::<Vec<_>>(), KEYS_MULTISIG);
        // Row 9 registers them; no row before it does.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let held = KEYS_MULTISIG.iter().map(|k| crate::params::is_registered(v, *k)).collect::<Vec<_>>();
            assert_eq!(held, [v >= 9; 4], "rule version {v}");
        }
    }
}
