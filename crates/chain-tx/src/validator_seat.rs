//! The identity's validator seat (rule version 12; P61
//! "Identity validator seat: rule version 12"): an identity with a policy
//! names the one account of its cluster that may hold the cluster's seat
//! at the roster fix, so a wallet stolen from it can't re-authorize and
//! take the seat. What the row puts in a rule version's definition
//! (`open`), VALIDATOR_SEAT_SET's body and its step 6 (`check`), and the
//! numbers its prices read. The first chain's table holds no row for it
//! yet: the row that opens it calls `open` from its `define`, over a
//! definition with identity policies (`multisig::open`).
//!
//! - **Operation**: VALIDATOR_SEAT_SET (0x0141, opVersion 1), body
//!   `(bytes32 account)`: the address word of a wallet bound to the
//!   identity, or zero to clear the seat. Step 6: zero, or an address word
//!   (0x010D, field 1). It needs a principal and a wallet: a session key
//!   signs none (0x020D, step 5). It is a POLICY operation
//!   (`Admitted::policy_class`'s arm for it, and its own arm in the wallet
//!   table, `wallet_rules::wallet_op`), so the identity's POLICY rule judges
//!   its signers at step 9, co-signers included, as for any POLICY
//!   operation. `shared::class_of`, the type-only table every rule set
//!   reads, has no row for it.
//! - **Handler** (chain-exec's `validator_seat`): p a PERSON with an
//!   AccountPolicy record, else 0x2213 SEAT_NEEDS_POLICY (field 0); a
//!   non-zero `account` bound to p, else 0x2111 NOT_IN_IDENTITY (field 1);
//!   a request that changes nothing (the account already named, or zero
//!   with none named), 0x100C NO_CHANGE (field 1). Then `ValidatorSeat[p]
//!   = (account, setHeight)`, or its deletion for zero.
//! - **Deletes**: the record goes when its account leaves p and when p's
//!   AccountPolicy record goes (chain-exec's `validator_seat::unbound`, from
//!   native membership's unbinding, and 5.7's merge step 3), so a seat is
//!   only ever named under a policy, for a wallet bound to p.
//! - **Gate**: the rule set runs VALIDATOR_SEAT_SET (`Rules::validator_seat`);
//!   no definition flag, since the operation in `ops` moves the digest.
//! - **Prices** (5.4, `work`): opWork 43,800 under `W1`
//!   (`work::seat_op_work`); the record's 142 bytes (`work::SEAT_STATE_BYTES`);
//!   each unbinding under the row one read more (`work::SEAT_UNBIND_READS`).

use crate::codes::{self, Reject};
use crate::hash::{word_address, B32, ZERO32};
use crate::ops::code::VALIDATOR_SEAT_SET;
use crate::versions::Definition;

/// The rule version whose row opens the seat: a guard the tests hold the
/// table to, not a rule; no rule reads it.
pub const RULE_VERSION: u32 = 12;

/// The fence cursor's writes a block (chain-exec's `entries::fence_step`),
/// its entries' stamps: a pinned constant, at most the rule set's
/// `Rules::fence_commit_writes`, 3.2's commit rule's headroom over the
/// block's other system records, less the cursor's own record. 170 on the
/// composed line (ruled 2 December): rule version 11's other records count
/// 23,605, or 23,596 once a queue part of its own rule is pinned, so 170
/// holds either way within 23,776 and leaves 9 records in the second case.
/// The reference's `consensus.FENCE_CHUNK_WRITES`.
pub const FENCE_CHUNK_WRITES: u32 = 170;

/// The least `FENCE_CHUNK_WRITES` and headroom a rule set that runs the
/// seat may have (3.2): ceil(308,484 / 2,632), the 30-second slots from
/// the activation at 00:00 to the first fix at 22:00 less the epoch before
/// the fix's, whose 8 blocks take no chunk, so the pass ends before that
/// fix with no stall when every listed wallet is fenced. The reference's
/// `consensus.FENCE_WRITES_FLOOR`.
pub const FENCE_WRITES_FLOOR: u32 = 118;

/// The cap on `Rules::fence_commit_writes`: 190, the headroom at the
/// first count of the reference, above which no chunk
/// needs to go. The reference's `fence_commit_writes`' `min(190, ...)`.
pub const FENCE_COMMIT_CAP: u32 = 190;

/// VALIDATOR_SEAT_SET's body: `account`, the address word of a wallet bound
/// to the identity, or zero to clear the seat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorSeatSet {
    pub account: B32,
}

impl ValidatorSeatSet {
    /// Whether the body clears the seat.
    pub fn clears(&self) -> bool {
        self.account == ZERO32
    }

    /// The wallet the body names, `None` for a clear.
    pub fn wallet(&self) -> Option<[u8; 20]> {
        if self.clears() {
            return None;
        }
        word_address(&self.account)
    }
}

/// VALIDATOR_SEAT_SET's step 6: `account` zero, or an address word
/// (0x010D, field 1).
pub fn check(o: &ValidatorSeatSet) -> Result<(), Reject> {
    if o.clears() || word_address(&o.account).is_some() {
        return Ok(());
    }
    Err(Reject::field(codes::FIELD_RULE, 1, 0))
}

/// Puts the validator seat into `d`: VALIDATOR_SEAT_SET at opVersion 1,
/// wallet-only, over a definition with identity policies. Opening it twice
/// changes nothing.
pub fn open(d: &mut Definition) {
    if !d.ops.contains(&(VALIDATOR_SEAT_SET, 1)) {
        d.ops.push((VALIDATOR_SEAT_SET, 1));
    }
    if !d.wallet_only_ops.contains(&VALIDATOR_SEAT_SET) {
        d.wallet_only_ops.push(VALIDATOR_SEAT_SET);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;

    fn word(a: [u8; 20]) -> B32 {
        crate::hash::address_word(&a)
    }

    #[test]
    fn step_6_takes_zero_or_an_address_word() {
        assert_eq!(check(&ValidatorSeatSet { account: ZERO32 }), Ok(()));
        assert_eq!(check(&ValidatorSeatSet { account: word([7; 20]) }), Ok(()));
        let mut not_a_word = word([7; 20]);
        not_a_word[0] = 1;
        assert_eq!(check(&ValidatorSeatSet { account: not_a_word }), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
        assert_eq!(ValidatorSeatSet { account: word([7; 20]) }.wallet(), Some([7; 20]));
        assert_eq!(ValidatorSeatSet { account: ZERO32 }.wallet(), None);
    }

    #[test]
    fn open_adds_the_operation_wallet_only_and_nothing_else() {
        let b = crate::versions::Definition::of(&Rules::control_preview([1; 32], 0));
        assert!(!b.runs(VALIDATOR_SEAT_SET, 1));
        let mut d = b.clone();
        open(&mut d);
        assert!(d.runs(VALIDATOR_SEAT_SET, 1) && d.wallet_only_ops.contains(&VALIDATOR_SEAT_SET));
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        let back = Definition { ops: b.ops.clone(), wallet_only_ops: b.wallet_only_ops.clone(), ..d.clone() };
        assert_eq!(back, b, "fields, flags and prices stay");
        assert_ne!(d.digest(), b.digest());
        let rows = crate::versions::FIRST_CHAIN.len() as u32;
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let on = if v <= rows { v >= RULE_VERSION } else { rows >= RULE_VERSION };
            assert_eq!(crate::versions::definition(v).unwrap().runs(VALIDATOR_SEAT_SET, 1), on, "rule version {v}");
        }
    }

    #[test]
    fn the_preview_runs_the_seat_over_the_control_rule() {
        let r = Rules::seat_preview([1; 32], 5);
        assert!(r.validator_seat() && r.control_rule() && r.identity_policies());
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
        assert!(!Rules::control_preview([1; 32], 5).validator_seat());
        assert!(!Rules::with_later_ops([1; 32]).validator_seat());
    }

    #[test]
    fn the_seat_opens_at_the_specs_rule_version() {
        // A deliberate second copy: the spec puts the seat at rule version
        // 12. Change it only with the spec, never to move the guards past a
        // row composed without the operation.
        assert_eq!(RULE_VERSION, 12);
    }

    #[test]
    fn the_record_is_142_bytes() {
        assert_eq!(crate::work::SEAT_STATE_BYTES, 142);
    }

    const FLOOR_FAULT: &str =
        "rule version 12's fence cursor holds at least 118 writes a block within the commit rule (3.2)";

    /// 3.2's clause for the fence cursor at `r`'s values (rule version 12):
    /// its part in the commit count, the pin and its own record; its
    /// headroom (`Rules::fence_commit_writes`), `want` on this line, at
    /// least the pin; and, with the other records raised until the headroom
    /// is the floor or one under it, the commit rule broken by the pin and
    /// the floor's fault under it alone. A composed line passes its own
    /// `want`.
    fn fence_clause(r: &Rules, want: u64) {
        use crate::rules::{COMMIT_NS_MAX, COMMIT_SHARE_BPS};
        let (total, parts) = r.system_commit_records();
        assert_eq!(parts.fence_cursor, u64::from(FENCE_CHUNK_WRITES) + 1, "the pin and the cursor's record");
        assert_eq!(r.fence_commit_writes(), want, "the headroom");
        assert!(want >= u64::from(FENCE_CHUNK_WRITES) && r.commit_rule_holds());
        assert!(!r.faults().iter().any(|f| f == FLOOR_FAULT));
        let limit = u64::from(r.vote_deadline_ms) * 1_000_000 * u64::from(COMMIT_SHARE_BPS) / (COMMIT_NS_MAX * 10_000);
        let room = limit - 1 - (total - parts.fence_cursor);
        for (left, floor) in [(u64::from(FENCE_WRITES_FLOOR), false), (u64::from(FENCE_WRITES_FLOOR) - 1, true)] {
            let more = u32::try_from(room - left).unwrap();
            let x = Rules { import_records_per_block: r.import_records_per_block + more, ..r.clone() };
            assert_eq!(x.fence_commit_writes(), left);
            assert!(!x.commit_rule_holds(), "headroom {left}: the pin past it");
            assert_eq!(x.faults().iter().any(|f| f == FLOOR_FAULT), floor, "headroom {left}");
        }
    }

    #[test]
    fn rule_version_12s_commit_rule_counts_the_fence_cursor() {
        // This line's seat preview, over the control rule's rule set: the
        // cursor's 171 records counted, headroom 190 (the cap). The
        // control rule's own rule set counts no cursor and has no floor.
        fence_clause(&Rules::seat_preview([1; 32], 5), 190);
        let plain = Rules::control_preview([1; 32], 5);
        assert_eq!(plain.system_commit_records().1.fence_cursor, 0);
        assert_eq!(
            Rules::seat_preview([1; 32], 5).system_commit_records().0 - plain.system_commit_records().0,
            u64::from(FENCE_CHUNK_WRITES) + 1
        );
        let low = Rules { import_records_per_block: 30_000, ..plain };
        assert!(!low.faults().iter().any(|f| f == FLOOR_FAULT), "no seat, no floor");
        assert_eq!((FENCE_CHUNK_WRITES, FENCE_WRITES_FLOOR, FENCE_COMMIT_CAP), (170, 118, 190));
    }
}
