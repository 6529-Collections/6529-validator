//! The cap on a payment's wait (rule version 12, proposed; P61 1.12): from
//! the row that opens it, a policy's DELAY node waits at most
//! `MAX_PROPOSAL_DELAY_HOURS`, so a proposal's approvals and its wait both
//! fit in the time it stays open. What the row puts in a rule version's
//! definition (`open`), the figure, and 3.2's bound it brings.
//!
//! - **Step 6**: SHARED_CREATE, POLICY_SET and RECOVERY_START at opVersion
//!   1 carry a policy (1.9); `shared::Policy::check` refuses one with a
//!   DELAY node of more than `MAX_PROPOSAL_DELAY_HOURS` hours
//!   (`PolicyFault::DelayCap`), 0x010D FIELD_RULE naming the policy as a
//!   whole (detail 0), as 1.9's other limits. A wallet's own rules
//!   (opVersion 2) hold no DELAY: they are direct mode only.
//! - **Policies already written** keep working and paying as they are: the
//!   cap checks a new policy, and no record is read against it. But
//!   POLICY_SET and RECOVERY_START restate every class, so an account whose
//!   policy has a longer DELAY must bring it under the cap at its next
//!   change; its MONEY rule then changes, so under 1.9 that change is a
//!   weakening and waits `policyDelayMs`.
//! - **3.2**: where the rule set registers `maxProposalMs` under the cap,
//!   `maxProposalMs` is at least the cap's wait and a week for approvals
//!   (`MIN_MAX_PROPOSAL_MS`), so a payment at the cap can still be sent
//!   before a proposal open that long closes.
//! - **Gate**: the definition's flag (`Definition::delay_cap`), under
//!   identity policies (`Rules::delay_cap`). Rule set L never runs it, and
//!   no row before `RULE_VERSION` sets it; the row that opens it calls
//!   `open` from its `define`. The tests hold the table to that: the flag
//!   from `RULE_VERSION` on, and never before.
//!
//! The figure lives here alone: 1.12 names it as `maxProposalDelayHours`,
//! and the reference's `shared.MAX_PROPOSAL_DELAY_HOURS` is the same. Once
//! a release runs rule version 12, the figure is frozen: changing it would
//! change how that rule version's blocks replay, so a different cap later
//! is a new row ("from rule version N, maxProposalDelayHours is X").

use crate::rules::{DAY_MS, HOUR_MS};
use crate::shared::{node, Args, PolicyNode};
use crate::versions::Definition;

/// The rule version whose row opens the cap: a guard the tests hold the
/// table to, not a rule; no rule reads it.
pub const RULE_VERSION: u32 = 12;

/// `maxProposalDelayHours` (1.12): the longest wait a DELAY node may set,
/// 336 hours, 14 days. A rule-version constant, no schedule key.
pub const MAX_PROPOSAL_DELAY_HOURS: u32 = 336;

/// The week 3.2's bound leaves for approvals before a wait at the cap.
pub const APPROVAL_WEEK_MS: u64 = 7 * DAY_MS;

/// 3.2's least `maxProposalMs` under the cap: the cap's wait and a week for
/// approvals.
pub const MIN_MAX_PROPOSAL_MS: u64 = MAX_PROPOSAL_DELAY_HOURS as u64 * HOUR_MS + APPROVAL_WEEK_MS;

/// Whether `n` is a DELAY node that waits more than the cap, or whose wait
/// can't be read: a DELAY passes only with a wait it reads as within the
/// cap.
pub fn over_cap(n: &PolicyNode) -> bool {
    n.op == node::DELAY && !matches!(n.args(), Some(Args::Delay { hours }) if hours <= MAX_PROPOSAL_DELAY_HOURS)
}

/// Whether a `maxProposalMs` leaves too little time for a week of
/// approvals and the longest wait (3.2's bound under the cap).
pub fn window_too_short(max_proposal_ms: u64) -> bool {
    max_proposal_ms < MIN_MAX_PROPOSAL_MS
}

/// Puts the cap into `d`. Opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    d.delay_cap = true;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codes::{self, Reject};
    use crate::hash::address_word;
    use crate::header::TxHeader;
    use crate::ops::Op;
    use crate::rules::{Rules, FIRST_CHAIN_SWITCH_RULE_VERSION};
    use crate::shared::{Policy, PolicyFault, PolicyMember};

    /// The longest wait the cap allows, and an hour more.
    const AT: u32 = MAX_PROPOSAL_DELAY_HOURS;
    const PAST: u32 = MAX_PROPOSAL_DELAY_HOURS + 1;

    /// Rule version 7's row, which never sets it, with `delay_cap` set: its
    /// digest, the same under any digest that writes a flag as its name's
    /// length and its name (`Definition::digest`).
    const ROW7_DELAY_CAP: &str = "8799edc5c455444f63510157636a94285f486980c6e4e8a7fa4bb755dff73186";

    fn m(i: u8) -> PolicyNode {
        PolicyNode::new(node::MEMBER, vec![], vec![i])
    }

    /// Two members; MONEY ALL [member 0, DELAY of `hours`], POLICY member 0.
    fn waiting(hours: u32) -> Policy {
        let members = [[0xa1; 20], [0xa2; 20]].iter().map(|a| PolicyMember { kind: 1, id: address_word(a) }).collect();
        let delay = PolicyNode::new(node::DELAY, vec![], hours.to_be_bytes().to_vec());
        let money = vec![m(0), delay, PolicyNode::new(node::ALL, vec![0, 1], vec![])];
        Policy::from_rules(members, vec![(1, money), (2, vec![m(0)])])
    }

    /// The cap over the seat's row, under identity policies.
    fn capped() -> Rules {
        Rules::seat_preview([1; 32], 0).with_delay_cap()
    }

    /// The table's rule sets, each with the rows and entries before it, as a
    /// chain runs them; the switch included.
    fn table() -> Vec<(u32, Rules)> {
        let mut r = Rules::v1([1; 32]);
        let mut out = Vec::new();
        for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.version = v;
            r.define(crate::versions::definition(v).unwrap());
            if let Some(p) = crate::versions::entry_params(v) {
                r.apply_params(&p).unwrap_or_else(|e| panic!("rule version {v}'s entry: {e:?}"));
            }
            out.push((v, r.clone()));
        }
        out
    }

    #[test]
    fn the_cap_opens_at_the_specs_rule_version() {
        // A deliberate second copy: 1.12 puts the cap at rule version 12.
        // Change it only with the spec, never to move the guards past a
        // row composed without the flag.
        assert_eq!(RULE_VERSION, 12);
    }

    #[test]
    fn the_figures() {
        // the relations only: the figure itself lives in its one constant
        assert_eq!(APPROVAL_WEEK_MS, 7 * DAY_MS);
        assert_eq!(MIN_MAX_PROPOSAL_MS, u64::from(MAX_PROPOSAL_DELAY_HOURS) * HOUR_MS + APPROVAL_WEEK_MS);
        assert!(!window_too_short(MIN_MAX_PROPOSAL_MS) && window_too_short(MIN_MAX_PROPOSAL_MS - 1));
    }

    #[test]
    fn open_sets_the_flag_and_nothing_else() {
        let b = Definition::of(&Rules::seat_preview([1; 32], 0));
        assert!(!b.delay_cap);
        let mut d = b.clone();
        open(&mut d);
        assert!(d.delay_cap);
        assert_eq!(Definition { delay_cap: false, ..d.clone() }, b, "operations, fields and prices stay");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), b.digest());
        assert!(!Definition::later().delay_cap, "rule set L");
        let mut row7 = crate::versions::definition(7).expect("rule version 7's row").clone();
        assert!(!row7.delay_cap, "rule version 7 never sets it");
        open(&mut row7);
        let hex = row7.digest().iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex, ROW7_DELAY_CAP, "rule version 7's row with the flag set");
    }

    /// The table's rows run the cap from `RULE_VERSION` on and never
    /// before: the row that opens it sets the flag, every later row keeps
    /// it, and the switch (the version after the last row) keeps the last
    /// row's. The table's rows stop below rule version 12 today, so this
    /// holds with no row setting it, and with a switch at 12 while the rows
    /// end at 11; once row 12 is composed it catches a missing flag, a flag
    /// on an earlier row, and a later row that drops it. With 11 rows the
    /// switch is rule version 12 and runs no cap, while the reference caps
    /// any rule version from 12: that differs only if the $6529 switch is
    /// cut at 11 rows.
    #[test]
    fn the_table_runs_the_cap_from_its_rule_version() {
        let rows = crate::versions::FIRST_CHAIN.len() as u32;
        for (v, r) in table() {
            let on = if v <= rows { v >= RULE_VERSION } else { rows >= RULE_VERSION };
            assert_eq!(crate::versions::definition(v).unwrap().delay_cap, on, "rule version {v}'s definition");
            assert_eq!(r.delay_cap(), on, "rule version {v}'s rule set");
        }
    }

    /// The table's own row 12, once composed: it runs proposals and
    /// registers maxProposalMs (the proposals row before it), so the cap's
    /// two rules both bite there, and step 6 refuses a DELAY past the cap.
    /// Until the table's rows reach rule version 12 there is no such row.
    /// If the proposals row ever comes after the cap's, move the proposals
    /// assertions to that row; don't delete them.
    #[test]
    fn the_tables_own_row_runs_the_cap_over_proposals() {
        if (crate::versions::FIRST_CHAIN.len() as u32) < RULE_VERSION {
            return;
        }
        let (_, r) = table().into_iter().find(|(v, _)| *v == RULE_VERSION).expect("row 12");
        assert!(r.delay_cap(), "row 12 opens the cap");
        assert!(r.runs(crate::ops::code::PROPOSAL_CREATE, 1), "row 12 runs proposals");
        assert!(r.keys_in_force().binary_search(&0x0616).is_ok(), "row 12 registers maxProposalMs");
        let h = TxHeader { principal: [0x11; 32], ..TxHeader::default() };
        assert_eq!(Op::SharedCreate(waiting(AT)).check(&h, &r), Ok(()));
        assert_eq!(Op::SharedCreate(waiting(PAST)).check(&h, &r), Err(Reject::new(codes::FIELD_RULE)));
        let short = Rules { max_proposal_ms: MIN_MAX_PROPOSAL_MS - 1, ..r };
        let fault = "maxProposalMs at least maxProposalDelayHours and a week (the payment wait cap)";
        assert!(short.faults_test_only().iter().any(|f| f == fault), "3.2's bound at row 12");
    }

    #[test]
    fn the_gate_is_the_flag_under_identity_policies() {
        assert!(capped().delay_cap());
        assert!(!Rules::control_preview([1; 32], 0).delay_cap(), "rule version 11's: no cap");
        assert!(!Rules::seat_preview([1; 32], 0).delay_cap(), "the seat alone brings no cap");
        assert!(Rules::control_preview([1; 32], 0).with_delay_cap().delay_cap());
        // rule set L, even with the flag set, has no identity policies
        assert!(!Rules::with_later_ops([1; 32]).with_delay_cap().delay_cap());
    }

    #[test]
    fn under_the_cap_the_longest_wait_passes_and_an_hour_more_is_refused() {
        let r = capped();
        assert_eq!(waiting(1).check(&r), Ok(()));
        assert_eq!(waiting(AT).check(&r), Ok(()));
        assert_eq!(waiting(PAST).check(&r), Err(PolicyFault::DelayCap));
        assert_eq!(waiting(u32::MAX).check(&r), Err(PolicyFault::DelayCap));
        assert!(!over_cap(&waiting(AT).nodes[1]) && over_cap(&waiting(PAST).nodes[1]));
        assert!(!over_cap(&m(0)), "a node other than DELAY");
    }

    /// A DELAY whose wait can't be read (an argument not 4 bytes long) is
    /// over the cap: the cap fails closed.
    #[test]
    fn a_delay_it_cant_read_is_over_the_cap() {
        for arg in [vec![], vec![0, 1], vec![0, 0, 1, 80, 0], vec![0; 32]] {
            let bad = PolicyNode::new(node::DELAY, vec![], arg.clone());
            assert!(bad.args().is_none(), "{arg:?} reads as no wait");
            assert!(over_cap(&bad), "{arg:?}");
        }
    }

    #[test]
    fn without_the_cap_nothing_changes() {
        for r in [Rules::control_preview([1; 32], 0), Rules::seat_preview([1; 32], 0), Rules::with_later_ops([1; 32])] {
            for hours in [AT, PAST, u32::MAX] {
                assert_eq!(waiting(hours).check(&r), Ok(()), "{hours} hours");
            }
        }
    }

    #[test]
    fn step_6_refuses_it_0x010d_for_the_three_operations_that_carry_a_policy() {
        // an account's, not principal zero (a wallet's own rules take opVersion 2)
        let (r, h) = (capped(), TxHeader { principal: [0x11; 32], ..TxHeader::default() });
        let eleven = Rules::control_preview([1; 32], 0);
        for (name, op) in [
            ("SHARED_CREATE", Op::SharedCreate as fn(Policy) -> Op),
            ("POLICY_SET", Op::PolicySet),
            ("RECOVERY_START", Op::RecoveryStart),
        ] {
            assert_eq!(op(waiting(AT)).check(&h, &r), Ok(()), "{name} at the cap");
            assert_eq!(op(waiting(PAST)).check(&h, &r), Err(Reject::new(codes::FIELD_RULE)), "{name} past the cap");
            assert_eq!(op(waiting(PAST)).check(&h, &eleven), Ok(()), "{name} without the cap");
        }
    }

    /// 3.2's bound reads the key, as the reference does: where the rule set
    /// registers maxProposalMs under the cap. No rule set registers it under
    /// the cap until the table composes the proposals row with the cap's
    /// row, so the bound is read on each such rule set of the table (none
    /// yet); a rule set under the cap that runs PROPOSAL_CREATE without the
    /// key has no such bound.
    #[test]
    fn three_2_needs_room_for_a_week_of_approvals_and_the_longest_wait() {
        const FAULT: &str = "maxProposalMs at least maxProposalDelayHours and a week (the payment wait cap)";
        let has = |r: &Rules| r.faults_test_only().iter().any(|f| f == FAULT);
        for (v, r) in table() {
            let registers = r.keys_in_force().binary_search(&0x0616).is_ok();
            let short = Rules { max_proposal_ms: MIN_MAX_PROPOSAL_MS - 1, ..r.clone() };
            assert_eq!(has(&short), r.delay_cap() && registers, "rule version {v}");
            assert!(!has(&Rules { max_proposal_ms: MIN_MAX_PROPOSAL_MS, ..r }), "rule version {v} at the bound");
        }
        let mut d = Definition::of(&capped());
        d.ops.push((crate::ops::code::PROPOSAL_CREATE, 1));
        let mut runs = capped();
        runs.define(&d);
        assert!(!has(&Rules { max_proposal_ms: MIN_MAX_PROPOSAL_MS - 1, ..runs }), "the operation alone, no key");
    }

    /// The bound fires where it must, before the table has a row 12: the
    /// table's row 11, which registers maxProposalMs (the proposals row
    /// before it), with the cap opened over it.
    #[test]
    fn three_2_fires_under_the_cap_where_maxproposalms_is_registered() {
        const FAULT: &str = "maxProposalMs at least maxProposalDelayHours and a week (the payment wait cap)";
        let has = |r: &Rules| r.faults_test_only().iter().any(|f| f == FAULT);
        let (_, eleven) = table().into_iter().find(|(v, _)| *v == 11).expect("rule version 11");
        assert!(eleven.keys_in_force().binary_search(&0x0616).is_ok(), "row 11 registers maxProposalMs");
        assert!(!eleven.delay_cap(), "row 11 runs no cap");
        let r = eleven.with_delay_cap();
        assert!(r.delay_cap(), "the cap opened over row 11");
        let short = Rules { max_proposal_ms: MIN_MAX_PROPOSAL_MS - 1, ..r.clone() };
        assert!(has(&short), "a millisecond short of the bound");
        assert!(!has(&Rules { max_proposal_ms: MIN_MAX_PROPOSAL_MS, ..r.clone() }), "at the bound");
        assert!(!has(&r), "row 11's own maxProposalMs, 30 days");
    }
}
