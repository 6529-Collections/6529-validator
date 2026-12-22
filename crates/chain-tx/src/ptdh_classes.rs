//! The proxy TDH operations' own classes (rule version 12): from the row
//! that opens it, the four pTDH operations are classed by what each does
//! with the identity's TDH, on both sides a policy governs.
//!
//! - **A wallet with its own rules** (P61 1.29,
//!   `wallet_rules::CLASSES_ROW12`): PTDH_REVOKE is a revoke, as
//!   CAPABILITY_REVOKE and DELEGATION_REVOKE are, so any one non-helper
//!   member, locked or not, or signers that meet MONEY, take a loan back;
//!   PTDH_RATE is EVERYDAY, a rating set with TDH already lent;
//!   PTDH_GRANT and PTDH_END_SET stay POLICY.
//! - **An identity policy** (1.9, `envelope::Admitted::policy_class_in`):
//!   PTDH_GRANT and PTDH_END_SET are MONEY, since each lends the
//!   identity's TDH or lengthens a loan of it, so one bound wallet no
//!   longer lends it alone; PTDH_REVOKE and PTDH_RATE stay ungoverned.
//!   `shared::class_of`, the type-only table rule set L reads, is
//!   unchanged.
//!
//! Below the row, every class is rule version 10's: each of the four
//! POLICY for a wallet with its own rules, and none under an identity
//! policy.
//!
//! - **Gate**: the definition's flag (`Definition::ptdh_classes`), read as
//!   `Rules::ptdh_classes` and handed to each class (`wallet_op_in`,
//!   `policy_class_in`) by step 9, execution and the API. No row before
//!   `RULE_VERSION` sets it; the row that opens it calls `open` from its
//!   `define`, and the tests hold the table to that.

use crate::versions::Definition;

/// The rule version whose row opens it: a guard the tests hold the table
/// to, not a rule; no rule reads it.
pub const RULE_VERSION: u32 = 12;

/// Puts it into `d`. Opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.ptdh_classes = true;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{Admitted, SignedTx};
    use crate::header::TxHeader;
    use crate::ops::{code, Op, RatingSet};
    use crate::ptdh_ops::{GrantScope, PtdhEndSet, PtdhGrant, PtdhGrantee, PtdhRate, PtdhRevoke};
    use crate::rules::Rules;
    use crate::shared::class;
    use crate::versions::{self, FIRST_CHAIN};
    use crate::wallet_rules::{wallet_op, wallet_op_in, EscrowRead, WalletOp};

    #[test]
    fn it_opens_at_rule_version_12() {
        // The pTDH classes start at rule version 12. A second copy of
        // RULE_VERSION, so moving it changes this test too, never only the
        // guards that follow it.
        assert_eq!(RULE_VERSION, 12);
    }

    #[test]
    fn open_sets_the_one_field_and_twice_is_once() {
        let before = versions::definition(7).expect("rule version 7's row").clone();
        assert!(!before.ptdh_classes);
        let mut d = before.clone();
        open(&mut d);
        assert!(d.ptdh_classes);
        assert_eq!(Definition { ptdh_classes: false, ..d.clone() }, before, "nothing else moves");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), before.digest());
        assert!(!Definition::later().ptdh_classes, "rule set L");
        let r = Rules::row7_preview([1; 32]);
        assert!(!r.ptdh_classes() && r.with_ptdh_classes().ptdh_classes());
    }

    /// The digest of a definition with the flag at rest is the one it had
    /// before the field, and the flag writes its own name, so it hashes
    /// apart from every other flag (`Definition::digest`).
    #[test]
    fn the_digest_moves_only_where_it_is_set_and_by_its_own_name() {
        for v in 1..=FIRST_CHAIN.len() as u32 {
            let d = versions::definition(v).expect("a row");
            let at_rest = Definition { ptdh_classes: false, ..d.clone() };
            let mut opened = at_rest.clone();
            open(&mut opened);
            assert_ne!(opened.digest(), at_rest.digest(), "rule version {v}");
            let same = if d.ptdh_classes { &opened } else { &at_rest };
            assert_eq!(d.digest(), same.digest(), "rule version {v}");
        }
        let base = versions::definition(7).expect("rule version 7's row").clone();
        let mut ours = base.clone();
        open(&mut ours);
        let mut held = base.clone();
        crate::held_money::open(&mut held);
        assert_ne!(ours.digest(), held.digest(), "another flag's name");
    }

    /// The rows-only guard: every row of the table has the flag exactly
    /// from `RULE_VERSION` on. The table's rows stop before it today, so
    /// each is held without it, and the row that opens it is checked once
    /// the table holds it.
    #[test]
    fn the_table_runs_it_from_its_rule_version() {
        let rows = FIRST_CHAIN.len() as u32;
        for v in 1..=rows {
            let d = versions::definition(v).expect("a row");
            assert_eq!(d.ptdh_classes, v >= RULE_VERSION, "rule version {v}'s definition");
        }
        if rows < RULE_VERSION {
            return;
        }
        assert!(versions::definition(RULE_VERSION).expect("its row").ptdh_classes, "its row calls open");
    }

    /// The four operations, bodies of any value: the classes read the
    /// operation alone.
    fn ops() -> [Op; 4] {
        let rating = RatingSet {
            matter: 1,
            target_kind: 1,
            target: [0x53; 32],
            category: [0x54; 32],
            category_name: String::new(),
            value: 5,
            prior_version: 0,
        };
        [
            Op::PtdhGrant(Box::new(PtdhGrant {
                scope: GrantScope { flags: crate::ptdh_ops::scope::REP, ..GrantScope::default() },
                end_day: 0,
                grantees: vec![PtdhGrantee { kind: 1, id: [0x55; 32] }],
                amounts: vec![10],
            })),
            Op::PtdhRevoke(PtdhRevoke { grant_ids: vec![[0x56; 32]] }),
            Op::PtdhEndSet(PtdhEndSet { grant_id: [0x56; 32], end_day: 0 }),
            Op::PtdhRate(PtdhRate { rating, grant_id: [0x56; 32] }),
        ]
    }

    /// `op` for identity `principal`, signed by a wallet (key type 1, no
    /// `authRef`), or by a session key.
    fn admitted(op: Op, principal: [u8; 32], session_key: bool) -> Admitted {
        let header = TxHeader {
            principal,
            key_type: 1,
            key_id: crate::hash::address_word(&[0x0a; 20]),
            auth_ref: if session_key { [0x5e; 32] } else { [0; 32] },
            ..TxHeader::default()
        };
        let tx = SignedTx {
            network_id: [1; 32],
            header,
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![],
        };
        Admitted { tx, op, tx_id: [9; 32], size: 0 }
    }

    /// Each operation's class on both sides, below rule version 12 and
    /// from it. A wallet's own rules: every one POLICY before; from 12
    /// PTDH_REVOKE a revoke and PTDH_RATE EVERYDAY, the other two POLICY.
    /// An identity policy: none governed before; from 12 PTDH_GRANT and
    /// PTDH_END_SET MONEY, the other two none. A session key's and
    /// principal zero's stay unclassed, as every operation's are.
    #[test]
    fn each_class_below_rule_version_12_and_from_it() {
        let (old, new) = (Rules::row7_preview([1; 32]), Rules::row7_preview([1; 32]).with_ptdh_classes());
        let cur = old.currency_asset;
        let want = |c: u16| match c {
            code::PTDH_GRANT => (WalletOp::Policy, Some(class::MONEY)),
            code::PTDH_REVOKE => (WalletOp::Revoke, None),
            code::PTDH_END_SET => (WalletOp::Policy, Some(class::MONEY)),
            code::PTDH_RATE => (WalletOp::Everyday, None),
            _ => unreachable!(),
        };
        for op in ops() {
            let c = op.code();
            assert_eq!(wallet_op(&op, 1_000, &cur), Some(WalletOp::Policy), "0x{c:04X} before");
            let before = wallet_op_in(&op, 1_000, &old, EscrowRead::NotRead);
            assert_eq!(before, Some(WalletOp::Policy), "0x{c:04X} before");
            assert_eq!(wallet_op_in(&op, 1_000, &new, EscrowRead::NotRead), Some(want(c).0), "0x{c:04X} from 12");
            let a = admitted(op.clone(), [0x1d; 32], false);
            assert_eq!((a.policy_class(), a.policy_class_in(false)), (None, None), "0x{c:04X} before");
            assert_eq!(a.policy_class_in(true), want(c).1, "0x{c:04X} from 12");
            for a in [admitted(op.clone(), [0x1d; 32], true), admitted(op.clone(), [0; 32], false)] {
                assert_eq!(a.policy_class_in(true), None, "0x{c:04X}: no wallet of an identity signs it");
            }
        }
        // Every other operation's identity class is the one it had.
        let other = Op::NonceSkip(crate::ops::NonceSkip { key_id: [0; 32], lane: 0, new_next: 1 });
        let a = admitted(other, [0x1d; 32], false);
        assert_eq!(a.policy_class_in(true), a.policy_class());
    }

    /// A shared account signs only `SHARED_ACCOUNT_OPS`, and no pTDH
    /// operation is one, so the classes a shared account's member wallets
    /// take (`envelope::wallet_class`, `check_shared_signers`,
    /// `shared_wallet_counts`) never meet one and read no flag. If a later
    /// row lets a shared account sign a pTDH operation, those three must
    /// take the rule version 12 flag (`Rules::ptdh_classes`), as
    /// `wallet_op_in` does. From rule version 17 ("Identities on the same
    /// path") identities reuse that member-class path
    /// (`shared_wallet_counts`, `wallet_class`): pTDH operations reach it
    /// then, and it must take the flag, or PTDH_REVOKE through a wallet
    /// with its own rules for an identity is POLICY again.
    #[test]
    fn no_ptdh_op_is_a_shared_account_op() {
        for op in ops() {
            let c = op.code();
            assert!(!crate::envelope::SHARED_ACCOUNT_OPS.contains(&c), "0x{c:04X}");
        }
    }

    /// Every row of the table, each below rule version 12, gives each
    /// operation its old class on both sides, by the flag its own rule set
    /// holds.
    #[test]
    fn every_row_below_12_gives_the_old_class() {
        // A row from RULE_VERSION on is held by the rows-only guard above.
        for v in (1..=FIRST_CHAIN.len() as u32).filter(|v| *v < RULE_VERSION) {
            let mut r = Rules::row7_preview([1; 32]);
            r.define(versions::definition(v).expect("a row"));
            assert!(!r.ptdh_classes(), "rule version {v}");
            for op in ops() {
                let c = op.code();
                let w = wallet_op_in(&op, 1_000, &r, EscrowRead::NotRead);
                assert_eq!(w, Some(WalletOp::Policy), "rule version {v}: 0x{c:04X}");
                let a = admitted(op, [0x1d; 32], false);
                assert_eq!(a.policy_class_in(r.ptdh_classes()), None, "rule version {v}: 0x{c:04X}");
            }
        }
    }
}
