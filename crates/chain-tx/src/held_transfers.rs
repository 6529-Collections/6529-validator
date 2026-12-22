//! Held transfers from addresses (P61 "Held transfers from addresses: rule
//! version 11 (Sat 5 Dec)"): what the row puts in a rule version's
//! definition (`open`), the params its entry carries (`entry_params_at`),
//! its key's bound (`key_faults`) and its prices; chain-exec's
//! `money::signed_before_check` runs the step-9 gate for transfers signed
//! before it. No row
//! of the first chain's table (`versions::FIRST_CHAIN`) holds transfers
//! yet: rule version 11's row will call `open` from its `define`, with
//! `params::KEYS_HELD` as its `keys_added`.
//!
//! - **The rule.** Rule version 7 put money at addresses (P61 1.15, D196).
//!   From this row a BALANCE_TRANSFER from an address account (principal
//!   zero) to an address with no Receivable is held until that address
//!   claims it, and returns to the sender's address after
//!   `pendingExpiryMs`. A transfer from an identity lands at once: an
//!   expiry never puts money back into an identity. 1.10's records keep
//!   their shapes; Pending's sender and PendingCount's SENDER side are
//!   address words. chain-exec's `money` and `handlers::{transfer,
//!   pending}` run it, gated on `Rules::held_transfers`.
//! - **Operations.** PENDING_CLAIM (0x0903) at opVersion 1: wallet-only,
//!   principal zero always, one signature.
//! - **Keys.** The row registers `KEYS_HELD`: the four pending [L] keys and
//!   heldFromRuleVersion (0x065C), all set by its entry.
//! - **Signed before.** `minTxRuleVersion` stays (P61 1.5's exception): a
//!   BALANCE_TRANSFER signed for a rule version below heldFromRuleVersion
//!   whose credit would now be held fails 0x290E at step 9.
//! - **Prices** (P61 5.4, rule version 7's method: the reads at the rule
//!   set's read prices, `work::held_*`, and rule set L's compute here): a
//!   held credit adds `work::held_extra`; PENDING_CLAIM starts at
//!   `work::held_claim_start` and adds `work::held_claim_item` per item;
//!   PENDING_EXPIRE costs `work::held_expire` of the system budget; a
//!   transfer's bound counts `HELD_STATE_BYTES`.

use crate::ops::code;
use crate::params::{key_type, Param, HELD_FROM_RULE_VERSION, KEYS_HELD};
use crate::versions::Definition;

/// A held credit's compute beyond the transfer's opWork, rule set L's figure;
/// its reads are `work::held_extra`'s: the sender's and the recipient's
/// PendingCount and the queue's Queue and QueueBucket present, the Pending
/// record and its balance absent.
pub const HELD_COMPUTE: u64 = 5_000;

/// PENDING_CLAIM's compute when it starts, rule set L's figure; its reads
/// are `work::held_claim_start`'s: the Nonce, the Receivable, the address's
/// Balance and its IdToNumber absent; the RECIPIENT PendingCount and
/// NumberCounter (ADDRESS) present.
pub const CLAIM_COMPUTE: u64 = 10_300;

/// Each claimed item's compute, rule set L's figure; its reads are
/// `work::held_claim_item`'s: its Pending record, its balance, its
/// sender's PendingCount and CurrencySwitch present, and the item's retired
/// balance absent, at their worst.
pub const CLAIM_ITEM_COMPUTE: u64 = 6_000;

/// PENDING_EXPIRE's compute; its reads are `work::held_expire`'s, at their
/// worst: its Pending record, its balance, both PendingCounts,
/// CurrencySwitch, the sender's Balance and NumberCounter present; the
/// item's retired balance and the sender's IdToNumber absent.
pub const EXPIRE_COMPUTE: u64 = 5_000;

/// The most state a held credit adds, which a transfer's bound counts: a
/// Pending record (162), its balance (151), two first PendingCounts (115
/// each) and a first QueueItem, QueueBucket and Queue (133, 87 and 95).
pub const HELD_STATE_BYTES: u64 = 162 + 151 + 2 * 115 + 133 + 87 + 95;

const _: () = assert!(HELD_STATE_BYTES == 858);

/// The row's entry values but heldFromRuleVersion, keys ascending:
/// pendingExpiryMs 30 days, maxPendingPerSender and maxPendingPerRecipient
/// 64, minPendingAmount 1 of the currency.
pub const ENTRY: [(u16, u128); 4] =
    [(0x060C, 2_592_000_000), (0x060D, 64), (0x060E, 64), (0x0612, 1_000_000_000_000_000_000)];

/// Puts held transfers into `d`, over the definition before it: PENDING_CLAIM
/// at opVersion 1, wallet-only and always principal zero; pending credits,
/// from addresses. Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    if !d.ops.contains(&(code::PENDING_CLAIM, 1)) {
        d.ops.push((code::PENDING_CLAIM, 1));
    }
    add(&mut d.wallet_only_ops, code::PENDING_CLAIM);
    add(&mut d.principal_zero_ops, code::PENDING_CLAIM);
    add(&mut d.principal_zero_only_ops, code::PENDING_CLAIM);
    d.pending_credits = true;
    d.held_transfers = true;
}

/// The row's entry params (3.3) at rule version `v`, the row's number:
/// `ENTRY` and heldFromRuleVersion `v`, each at its key's CE width, keys
/// ascending.
pub fn entry_params_at(v: u32) -> Vec<Param> {
    let mut out: Vec<Param> = ENTRY
        .iter()
        .map(|&(k, x)| {
            let w = key_type(k).expect("a key of 3.2").width();
            (k, x.to_be_bytes()[16 - w..].to_vec())
        })
        .collect();
    out.push((HELD_FROM_RULE_VERSION, v.to_be_bytes().to_vec()));
    debug_assert!(out.iter().map(|(k, _)| *k).eq(KEYS_HELD));
    out
}

/// 3.2's bound on held transfers' own key, the messages of those `r`
/// breaks, where `has` says the rule set registers it: heldFromRuleVersion
/// from 1 to the rule set's own rule version, so no entry refuses a
/// transfer signed for the version in force. `Rules::faults` runs it
/// (`later_key_faults`), so it holds from the row that registers
/// `KEYS_HELD` and calls `open`, and never before it. The four pending [L]
/// keys keep 3.2's own rules.
pub fn key_faults(r: &crate::rules::Rules, has: &dyn Fn(u16) -> bool) -> Vec<&'static str> {
    let mut bad = Vec::new();
    if has(HELD_FROM_RULE_VERSION) && r.held_from_rule_version == 0 {
        bad.push("heldFromRuleVersion from 1 to 2^32 - 1 (held transfers)");
    }
    if has(HELD_FROM_RULE_VERSION) && r.held_from_rule_version > r.version {
        bad.push("heldFromRuleVersion at most the entry's rule version (held transfers)");
    }
    bad
}

/// A rule set with held transfers opened over `r`'s definition, and the
/// entry's values set directly, since no rule version registers the keys
/// yet; heldFromRuleVersion `from`. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: crate::rules::Rules, from: u32) -> crate::rules::Rules {
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    let [(_, expiry), (_, per_sender), (_, per_recipient), (_, min)] = ENTRY;
    r.pending_expiry_ms = expiry as u64;
    r.max_pending_per_sender = per_sender as u16;
    r.max_pending_per_recipient = per_recipient as u16;
    r.min_pending_amount = min;
    r.held_from_rule_version = from;
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;

    #[test]
    fn open_opens_the_claim_and_holds_transfers() {
        let r = Rules::row7_preview([0; 32]);
        let mut d = Definition::of(&r);
        assert!(!d.held_transfers && !d.pending_credits && !d.runs(code::PENDING_CLAIM, 1));
        open(&mut d);
        assert!(d.held_transfers && d.pending_credits && d.runs(code::PENDING_CLAIM, 1));
        for list in [&d.wallet_only_ops, &d.principal_zero_ops, &d.principal_zero_only_ops] {
            assert!(list.contains(&code::PENDING_CLAIM));
        }
        let once = d.clone();
        open(&mut d);
        assert_eq!(d, once, "opening twice changes nothing");
        // Nothing else in the definition moves: the recipient kinds and the
        // fee modes. The prices that change are held transfers' own
        // (`work::held_*`); AWARD_CLAIM's is the next test's.
        let back = Definition {
            ops: Definition::of(&r).ops,
            wallet_only_ops: Definition::of(&r).wallet_only_ops,
            principal_zero_ops: Definition::of(&r).principal_zero_ops,
            principal_zero_only_ops: Definition::of(&r).principal_zero_only_ops,
            pending_credits: false,
            held_transfers: false,
            ..d.clone()
        };
        assert_eq!(back, Definition::of(&r));
    }

    #[test]
    fn award_claims_admission_is_unchanged() {
        // Awards land at once under held transfers, so AWARD_CLAIM's bound
        // counts no pending credit, though `open` sets pending_credits
        // (P61 "Held transfers", 1.13's bound).
        use crate::ops::{AwardClaim, Op};
        let r7 = Rules::row7_preview([0; 32]);
        let r11 = opened(r7.clone(), 11);
        assert!(r11.pending_credits && r11.max_pending_per_sender > 0);
        for max_credits in [0, 1, 64, 1_024] {
            assert_eq!(
                crate::work::award_claim_payout_most(max_credits, &r11),
                crate::work::award_claim_payout_most(max_credits, &r7),
                "maxCredits {max_credits}"
            );
            let op = Op::AwardClaim(AwardClaim { amount: 0, max_credits });
            let (at11, at7) = (crate::work::admission_op_work(&op, &r11), crate::work::admission_op_work(&op, &r7));
            assert!(at7.is_some());
            assert_eq!(at11, at7, "maxCredits {max_credits}");
        }
    }

    #[test]
    fn over_the_ptdh_row_the_bounds_and_the_other_prices_hold() {
        // Rule version 11 sits on the rows before it: over the pTDH row's
        // rule set, the transfer's bounds are held transfers' own, and the
        // award claim's, a grant's and a vote's admission are unchanged.
        use crate::header::{SigEntry, TxHeader, ROLE_SIGNER};
        use crate::ops::{AwardClaim, BalanceTransfer, Op, RECIPIENT_ADDRESS};
        use crate::ptdh_ops::{grantee, GrantScope, PtdhGrant, PtdhGrantee};
        use crate::work;
        // At the pTDH row's own version: the first chain's registry knows no
        // row 11 yet, and its features follow the version's keys.
        let r8 = Rules::ptdh_preview([0; 32]);
        let r = opened(r8.clone(), 11);
        assert!(r.ptdh() && r.held_transfers);
        let t = Op::BalanceTransfer(BalanceTransfer {
            asset_id: r.currency_asset,
            amount: 1,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: [7; 32],
            memo: [0; 32],
        });
        let sig = [SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![], proof: vec![] }];
        let s = work::Stored::default();
        let h = |by: [u8; 32], v: u32| TxHeader { principal: by, rule_version: v, ..TxHeader::default() };
        let bound = |r: &Rules, h: TxHeader| work::admission_bound_by(&t, &sig, r, false, &s, Some(&h));
        assert_eq!(bound(&r, h([0; 32], 11)), Some(224_600));
        assert_eq!(bound(&r, h([0x71; 32], 11)), Some(185_300));
        assert_eq!(bound(&r, h([0; 32], 10)), Some(185_300));
        assert_eq!(bound(&r, h([0x71; 32], 11)), bound(&r8, h([0x71; 32], 8)));
        for max_credits in [0, 64, 1_024] {
            let claim = Op::AwardClaim(AwardClaim { amount: 0, max_credits });
            assert_eq!(work::admission_op_work(&claim, &r), work::admission_op_work(&claim, &r8));
        }
        let grant = Op::PtdhGrant(Box::new(PtdhGrant {
            scope: GrantScope { waves: vec![[9; 32]], ..Default::default() },
            end_day: 0,
            grantees: (0..4u8).map(|i| PtdhGrantee { kind: grantee::PRINCIPAL, id: [i + 1; 32] }).collect(),
            amounts: vec![10_000],
        }));
        let vote = Op::VoteSet(crate::wave_ops::VoteSet::default());
        for op in [grant, vote] {
            let (a, b) = (work::admission_op_work(&op, &r), work::admission_op_work(&op, &r8));
            assert!(a.is_some());
            assert_eq!(a, b, "0x{:04x}", op.code());
        }
    }

    #[test]
    fn the_rows_entry_is_what_opened_sets_and_3_2_holds_it() {
        // The row's path short of the registry: `apply_params` refuses a key
        // the version doesn't register, and the first chain's registry
        // registers KEYS_HELD only once row 11 lands (pending-NOTES'
        // checklist). Until then: each value the entry carries is the one
        // `opened` sets, read back through the key's own encoding, and 3.2's
        // bound holds with KEYS_HELD registered.
        let r = Rules { version: 11, ..opened(Rules::row7_preview([0; 32]), 11) };
        for (k, v) in entry_params_at(11) {
            assert_eq!(r.param(k), Some(v), "0x{k:04x}");
        }
        let has = |k: u16| KEYS_HELD.contains(&k);
        assert_eq!(key_faults(&r, &has), Vec::<&str>::new());
        let ahead = Rules { held_from_rule_version: 12, ..r };
        assert_eq!(key_faults(&ahead, &has), ["heldFromRuleVersion at most the entry's rule version (held transfers)"]);
    }

    #[test]
    fn the_digest_writes_the_flag_only_when_set() {
        let r = Rules::row7_preview([0; 32]);
        let d = Definition::of(&r);
        assert!(!d.held_transfers);
        let mut flagged = d.clone();
        flagged.held_transfers = true;
        assert_ne!(flagged.digest(), d.digest());
    }

    #[test]
    fn the_entry_carries_the_rows_number() {
        let p = entry_params_at(11);
        assert_eq!(p.iter().map(|(k, _)| *k).collect::<Vec<_>>(), KEYS_HELD);
        assert_eq!(p[0].1, 2_592_000_000u64.to_be_bytes());
        assert_eq!(p[1].1, 64u16.to_be_bytes());
        assert_eq!(p[3].1, (10u128.pow(18)).to_be_bytes());
        assert_eq!(p[4].1, 11u32.to_be_bytes());
        assert_eq!(entry_params_at(12)[4].1, 12u32.to_be_bytes());
    }

    #[test]
    fn opened_puts_the_values_in_force() {
        let r = opened(Rules::row7_preview([0; 32]), 11);
        assert!(r.held_transfers && r.pending_credits);
        assert_eq!((r.max_pending_per_sender, r.max_pending_per_recipient), (64, 64));
        assert_eq!(
            (r.pending_expiry_ms, r.min_pending_amount, r.held_from_rule_version),
            (2_592_000_000, 10u128.pow(18), 11)
        );
        assert!(r.ops.contains(&(code::PENDING_CLAIM, 1)));
    }

    /// The first row that may register heldFromRuleVersion: rule version 11,
    /// the held transfers' row. A row the table composes before it never
    /// does, so a composed row 11 moves none of these tests.
    const FIRST_OPENING_ROW: u32 = 11;

    #[test]
    fn no_row_before_11_registers_the_rows_own_key() {
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let has = crate::params::registered_keys(v).contains(&HELD_FROM_RULE_VERSION);
            assert!(v >= FIRST_OPENING_ROW || !has, "rule version {v}");
        }
        assert!(!crate::params::registered_keys_l(1).contains(&HELD_FROM_RULE_VERSION));
    }

    #[test]
    fn the_prices_reach_admission_and_the_bound() {
        use crate::hash::ZERO32;
        use crate::ops::{BalanceTransfer, Op, PendingClaim, RECIPIENT_ADDRESS};
        use crate::work;
        let r7 = Rules::row7_preview([0; 32]);
        let r = opened(r7.clone(), 11);
        let t = Op::BalanceTransfer(BalanceTransfer {
            asset_id: r.currency_asset,
            amount: 1,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: [7; 32],
            memo: ZERO32,
        });
        // Rule version 7's method at row 6's table: 24,600 (7,400 and
        // 17,200), 27,300, 23,200 and 35,700 (P61 "Held transfers", 5.4).
        let p = r.prices();
        assert_eq!(
            (work::held_extra(p), work::held_claim_start(p), work::held_claim_item(p), work::held_expire(p)),
            (24_600, 27_300, 23_200, 35_700)
        );
        assert_eq!((work::held_counts(p), work::held_write(p)), (7_400, 17_200));
        let before = work::admission_op_work(&t, &r7).unwrap();
        assert_eq!(work::admission_op_work(&t, &r), Some(before + work::held_extra(p)));
        assert_eq!(work::handler_bound_bytes_under(&t, &r), HELD_STATE_BYTES);
        assert_eq!(work::handler_bound_bytes_under(&t, &r7), work::TRANSFER_HANDLER_STATE_BYTES);
        // Step 9's bound: an address's transfer 224,600 at the launch
        // values; one never held, an identity's or an address's signed
        // below heldFromRuleVersion, rule version 1's 185,300.
        use crate::header::{SigEntry, TxHeader, ROLE_SIGNER};
        let sig = [SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![], proof: vec![] }];
        let s = work::Stored::default();
        let h = |by: [u8; 32], v: u32| TxHeader { principal: by, rule_version: v, ..TxHeader::default() };
        let bound = |r: &Rules, h: TxHeader| work::admission_bound_by(&t, &sig, r, false, &s, Some(&h));
        assert_eq!(bound(&r, h(ZERO32, 11)), Some(224_600));
        assert_eq!(work::admission_bound_stored(&t, &sig, &r, false, &s), Some(224_600));
        assert_eq!(bound(&r, h([0x71; 32], 11)), Some(185_300));
        assert_eq!(bound(&r, h(ZERO32, 10)), Some(185_300), "signed below the row: the gate holds its credit back");
        assert_eq!(bound(&r7, h([0x71; 32], 7)), bound(&r7, h(ZERO32, 7)));
        assert_eq!(bound(&r, h([0x71; 32], 11)), bound(&r7, h([0x71; 32], 7)));
        let c = Op::PendingClaim(PendingClaim { pending_ids: vec![[1; 32]; 16] });
        assert_eq!(work::admission_op_work(&c, &r), Some(398_500));
        assert_eq!(work::base_op_work_in(code::PENDING_CLAIM, &r), Some(27_300));
        assert_eq!(work::handler_bound_bytes_under(&c, &r), work::CLAIM_HANDLER_STATE_BYTES);
    }

    #[test]
    fn its_key_is_from_1_to_the_entrys_version_where_registered() {
        let r = Rules { version: 11, ..opened(Rules::row7_preview([0; 32]), 11) };
        let (yes, no) = (|_: u16| true, |_: u16| false);
        assert_eq!(key_faults(&r, &yes), Vec::<&str>::new());
        let ahead = Rules { held_from_rule_version: 12, ..r.clone() };
        assert_eq!(key_faults(&ahead, &yes), ["heldFromRuleVersion at most the entry's rule version (held transfers)"]);
        assert_eq!(key_faults(&ahead, &no), Vec::<&str>::new());
        let zero = Rules { held_from_rule_version: 0, ..r.clone() };
        assert_eq!(key_faults(&zero, &yes), ["heldFromRuleVersion from 1 to 2^32 - 1 (held transfers)"]);
        assert_eq!(key_faults(&zero, &no), Vec::<&str>::new(), "a rule set that doesn't register it");
        // No row before 11 registers it, so no rule set in force there breaks
        // it; a row from 11 that registers it is held to it.
        for v in 1..FIRST_OPENING_ROW {
            let at = Rules { version: v, ..zero.clone() };
            assert!(at.faults().iter().all(|f| !f.contains("heldFromRuleVersion")), "rule version {v}");
        }
    }
}
