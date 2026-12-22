//! The fee sponsors' prices (P61 "Fee sponsors: rule version 11", its
//! prices, by rule version 7's method in 5.4): each present read at the
//! read price and each absent one at the absent price, the envelope's
//! included (a wallet of p, rule version 7's 25,700), plus the catalogue's
//! compute estimate on the 9 November basis, which errs high. A credit to
//! an address is 7.5's credit at the rule set's price. Each figure below
//! is at the read price of the table the fee sponsors' row keeps
//! (`PriceTable::W1`: 3,700 a present read, 2,400 an absent one, 11,100 a
//! credit), as 5.4 writes rule version 7's.
//!
//! - **The two operations** start at their opWork (`base`) and add each
//!   later read or credit at the rule set's price as the handler reaches
//!   it (`read`, `credit`). Admission counts the most the body allows
//!   (`admission`), and each work bound adds the handler's worst new state
//!   (`state_bytes`).
//! - **A sponsored transaction** adds `sponsor_work` to its opWork first,
//!   and `sponsor_state` to its work bound.
//! - **SPONSOR_END** costs a flat price from the system budget (4.4).
//! - **Where the figures live**, as escrow's do (`work::escrow`): each
//!   operation's starting opWork and SPONSOR_END's flat price are
//!   constants at the table the row keeps, since 5.4 fixes an operation's
//!   opWork when its row opens, the same in every table, as it does rule
//!   version 7's; the reads and credits added as the handler goes take the
//!   rule set's prices. `tests` derives each constant from `PriceTable::W1`.

use super::Prices;
use crate::ops::{code, Op};

/// FEE_SPONSOR_SET's opWork: the envelope (IdentityImport, WavesImport,
/// Principal, the signer's AddressBinding and p's Balance present;
/// AccountPolicy, the Nonce and the signer's Receivable absent);
/// `Balance[ADDRESS a]`, the queue's Queue and QueueBucket present; the
/// allowance's Balance absent; and compute 18,200: 8 present and 4 absent
/// reads and 18,200.
pub const SET: u64 = 57_400;
/// FEE_SPONSOR_REVOKE's start: the envelope; the allowance and the
/// allowance's Balance present; compute 15,700: 7 present and 3 absent
/// reads and 15,700.
pub const REVOKE: u64 = 48_800;
/// SPONSOR_END's flat price, from the system budget: a queue item's 5,000,
/// the allowance, the allowance's Balance, one credit and 8 SponsorUse
/// records, whatever the allowance lists.
pub const SPONSOR_END: u64 = 53_100;

/// The most beneficiaries an allowance lists.
pub const MAX_BENEFICIARIES: u64 = crate::sponsor::MAX_BENEFICIARIES as u64;

/// A read a handler adds as it reaches it: a PRINCIPAL beneficiary's
/// Principal, a slot's SponsorUse.
pub const fn read(p: &Prices) -> u64 {
    p.read()
}

/// A credit to an address, added before it is made.
pub const fn credit(p: &Prices) -> u64 {
    p.credit()
}

/// The opWork a sponsor operation starts with, or `None` for another.
pub fn base(op_type: u16) -> Option<u64> {
    Some(match op_type {
        code::FEE_SPONSOR_SET => SET,
        code::FEE_SPONSOR_REVOKE => REVOKE,
        _ => return None,
    })
}

/// A sponsor operation's admission opWork at prices `p`, or `None` for
/// another: FEE_SPONSOR_SET with a read for each PRINCIPAL beneficiary the
/// body lists and its SPONSOR_END's system work (140,100 at W1 with 8);
/// FEE_SPONSOR_REVOKE with the credit
/// and 8 SponsorUse reads, since the body does not show the count (89,500).
pub fn admission(op: &Op, p: &Prices) -> Option<u64> {
    Some(match op {
        Op::FeeSponsorSet(o) => {
            let n = o.beneficiaries.iter().filter(|m| m.kind == crate::sponsor::member::PRINCIPAL).count() as u64;
            SET + n * read(p) + SPONSOR_END
        }
        Op::FeeSponsorRevoke(_) => REVOKE + credit(p) + MAX_BENEFICIARIES * read(p),
        _ => return None,
    })
}

/// A Balance record: 151 bytes (5.4).
pub const RECORD_151: u64 = 151;
/// The SponsorAllowance record at its largest: a 34-byte key, a 481-byte
/// value at 8 beneficiaries and 32 operations, and the leaf's 64.
pub const ALLOWANCE_RECORD_MAX: u64 = 579;
/// A SponsorUse record: a 35-byte key, a 57-byte value and the leaf's 64.
pub const USE_RECORD: u64 = 156;
/// A first queue item's QueueItem (no `data`), QueueBucket and Queue.
pub const FIRST_ITEM_BYTES: u64 = 133 + 87 + 95;
/// A wallet's first Receivable (1.10).
pub const RECEIVABLE: u64 = 90;

/// The new state each operation's work bound adds (5.4):
/// FEE_SPONSOR_SET its record, the allowance's Balance and a first queue
/// item, 1,045 bytes; FEE_SPONSOR_REVOKE the sponsor's Balance, which may
/// have reached 0 since the set (its ADDRESS number stays), 151.
pub const SET_STATE_BYTES: u64 = ALLOWANCE_RECORD_MAX + RECORD_151 + FIRST_ITEM_BYTES;
pub const REVOKE_STATE_BYTES: u64 = RECORD_151;

/// The new state a sponsor operation's work bound adds, or `None` for
/// another.
pub fn state_bytes(op: &Op) -> Option<u64> {
    Some(match op {
        Op::FeeSponsorSet(_) => SET_STATE_BYTES,
        Op::FeeSponsorRevoke(_) => REVOKE_STATE_BYTES,
        _ => return None,
    })
}

/// `sponsorWork` (step 9, part 7): in fee mode 1 the allowance, the
/// SponsorUse record and the allowance's Balance (11,100 at W1); in mode 2
/// the sponsor's `Balance[ADDRESS s]` and its Receivable (7,400); else 0.
/// A transaction adds it to its opWork first, so a failed handler pays it.
pub const fn sponsor_work(fee_mode: u8, p: &Prices) -> u64 {
    match fee_mode {
        1 => 3 * read(p),
        2 => 2 * read(p),
        _ => 0,
    }
}

/// Fee mode 2's read of whether the sponsor's `AccountPolicy[ADDRESS s]`
/// exists, under a rule set that refuses a sponsor with rules (P61 1.34,
/// the reference; `Rules::mode2_no_rules`, rule version 12):
/// `(charged, bound)`, each added to `sponsor_work`. A present record
/// refuses the transaction at step 9, inadmissible and free, so a
/// transaction that runs read it absent and is charged the absent price
/// (2,400 at W1); its work bound counts the present price (3,700), so mode
/// 2's `sponsorWork` is 9,800 charged and 11,100 in the bound. `(0, 0)` in
/// modes 1 and 3, and in mode 2 under a rule set without the refusal (7,400
/// both).
pub const fn rules_read(fee_mode: u8, no_rules: bool, p: &Prices) -> (u64, u64) {
    if fee_mode == 2 && no_rules {
        (p.absent(), p.read())
    } else {
        (0, 0)
    }
}

/// `sponsorState` (step 9, part 7): a first SponsorUse record in mode 1, the
/// sponsor's first Receivable in mode 2.
pub const fn sponsor_state(fee_mode: u8) -> u64 {
    match fee_mode {
        1 => USE_RECORD,
        2 => RECEIVABLE,
        _ => 0,
    }
}

#[cfg(test)]
mod tests;
