//! The 6529 NFT market's prices (rule version 14; the catalogue's NF2 Cost
//! lines), by the method rule versions 6 and 7 re-derive their operations
//! with (P61 5.4): principal zero's envelope, 12,200; each present read at
//! 3,700 and each absent one at 2,400; and the catalogue's Cost-line
//! compute on the 9 November basis until a calibrated run measures it.
//!
//! - **ORDER_CREATE** 448,600: Work, Class, the maker's Holding or the
//!   Unit, MakerOrders, Queue and QueueBucket present; compute 18,200
//!   (CAPABILITY_GRANT's row: a new object and a counter); and rule M-Q's
//!   prepay of ORDER_END, twenty times its 19,800, 396,000. A pooled order
//!   adds its guard's absent Fill, 2,400; a numbered one its LISTED, 500.
//! - **ORDER_CANCEL** 22,500: compute 10,300 (the catalogue's). Each entry
//!   17,800, added first: Order, MakerOrders, the Holding or the Unit and
//!   the Work present, and 3,000. A numbered unit's release adds UNLISTED,
//!   500.
//! - **ORDER_FILL** 247,400, the hold and its part of the clearing step:
//!   - the hold, 62,200: Order, Work, Class, the buyer's Holding and
//!     Balance, FillList and both Splits present; Fill, FillListAt and the
//!     escrow's Balance absent; compute 13,200;
//!   - the buyer's part of the step, 51,200: FillListAt, Fill, the escrow,
//!     the buyer's Holding, two Owned and Balance, the Class and the Work or
//!     the Unit, and the buyer's ADDRESS IdToNumber (the money back is a
//!     held payout, `held_money::pay_out`) present; 1,000 the sort and
//!     13,200 the moves;
//!   - two seller sides, 67,000 each: Order, MakerOrders, the seller's
//!     Holding, two Owned and Balance, both Splits, the seller's ADDRESS
//!     IdToNumber, the buyer's AddressBinding and its identity's Principal
//!     (the heir rule's kept part), and the buyer's Holding and two Owned
//!     read again for the pair, present; 13,200 rule M-T; 2,000 its four
//!     events. A fill's pairs are fewer than twice the block's fills, so
//!     two a fill pay every pair.
//!
//!   Then 16,800 a share of the class's two splits (8,400 on each of two
//!   seller sides: a recipient's Balance, its ADDRESS IdToNumber and 1,000
//!   of compute), a numbered unit's Unit at the hold, and, when the buyer
//!   holds none of the class, its first Holding and two Owned at the rule
//!   set's state price.
//!
//! ORDER_END costs the system budget 20,300: 19,800 (5,000 and the four
//! records it reads at most: Order, MakerOrders, Holding, Work) and its
//! UNLISTED's 500 (`ORDER_END_RUN`). Its prepay is twenty times the 19,800.

use super::Prices;
use crate::ops::{code, Op};
use crate::rules::Rules;

/// Each type's fixed opWork.
pub const CREATE: u64 = 448_600;
pub const CANCEL: u64 = super::asset::ZERO_ENVELOPE + CANCEL_COMPUTE;
/// ORDER_CANCEL's compute, the catalogue's Cost line.
pub const CANCEL_COMPUTE: u64 = 10_300;
pub const FILL: u64 = 247_400;

/// The parts of a fill's figure.
pub const FILL_HOLD: u64 = 62_200;
pub const FILL_BUYER: u64 = 51_200;
pub const FILL_SELLER: u64 = 67_000;
/// A share of the class's two splits, paid on each of a fill's two seller
/// sides.
pub const FILL_PER_SHARE: u64 = 16_800;

/// An ORDER_CANCEL entry, added first.
pub const CANCEL_ENTRY: u64 = 17_800;
/// One event a handler writes (rule N-E's 500).
pub const EVENT: u64 = 500;

/// ORDER_END: 5,000 and four present reads; its event; and the prepay of
/// rule M-Q, twenty times the item's figure without its event.
pub const ORDER_END_WORK: u64 = 19_800;
pub const ORDER_END_RUN: u64 = ORDER_END_WORK + EVENT;
pub const ORDER_END_PREPAY: u64 = 20 * ORDER_END_WORK;

/// Records' sizes by 5.4's rule, a record's key and value and 64.
pub const ORDER_BYTES: u64 = 410;
pub const MAKER_ORDERS_BYTES: u64 = 114;
pub const FILL_BYTES: u64 = 222;
pub const FILL_LIST_BYTES: u64 = 74;
pub const FILL_LIST_AT_BYTES: u64 = 138;
pub const ESCROW_BYTES: u64 = 151;
/// A queue item, a new bucket's count and the queue's head, at most.
pub const QUEUE_BYTES: u64 = 315;
/// A holder's first Holding and its two Owned counters (part NF1's).
pub const HOLDER_BYTES: u64 = super::nft::HOLDER_BYTES;

/// What the step's first records for a buyer cost, prepaid at the hold.
pub fn holder_prepay(state_ru_per_byte: u32) -> u64 {
    HOLDER_BYTES * u64::from(state_ru_per_byte)
}

/// The fixed opWork of a market operation, or `None` for another.
pub fn op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        code::ORDER_CREATE => CREATE,
        code::ORDER_CANCEL => CANCEL,
        code::ORDER_FILL => FILL,
        _ => return None,
    })
}

// Admission cannot see the class. Allow one ClassTerms read even when
// a listing fails its serial check or a batch discards the fill.
pub(crate) fn binding_prepay(rules: &Rules) -> u64 {
    if rules.joint_19() && rules.accepts_op(0x1446, 1) {
        rules.prices().read()
    } else {
        0
    }
}

/// What the body adds to a market operation's admission opWork under
/// `rules`, 0 for another operation: a create's case; a cancel's entries,
/// each with a release's event; a fill's splits at their most, a Unit, and
/// a new holder's records.
pub fn admission_extra(op: &Op, rules: &Rules) -> u64 {
    let p: &Prices = rules.prices();
    match op {
        Op::OrderCreate(o) => binding_prepay(rules) + if o.serial == 0 { p.absent() } else { EVENT },
        Op::OrderCancel(o) => (CANCEL_ENTRY + EVENT) * o.orders.len() as u64,
        Op::OrderFill(_) => {
            FILL_PER_SHARE * 2 * u64::from(rules.max_split_recipients)
                + p.read()
                + binding_prepay(rules)
                + holder_prepay(rules.state_ru_per_byte)
        }
        _ => 0,
    }
}

/// The most new state a market operation's handler writes, or `None` for
/// another: ORDER_CREATE its Order, the maker's first MakerOrders and a
/// queue item; ORDER_CANCEL none; ORDER_FILL its Fill, the list's place,
/// the list and the escrow, which the step deletes.
pub fn state_bytes(op: &Op) -> Option<u64> {
    Some(match op {
        Op::OrderCreate(_) => ORDER_BYTES + MAKER_ORDERS_BYTES + QUEUE_BYTES,
        Op::OrderCancel(_) => 0,
        Op::OrderFill(_) => FILL_BYTES + FILL_LIST_AT_BYTES + FILL_LIST_BYTES + ESCROW_BYTES,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_figures_are_the_reads_and_the_compute() {
        let (read, absent) = (super::super::READ_RU, super::super::ABSENT_RU);
        let zero = super::super::asset::ZERO_ENVELOPE;
        assert_eq!(ORDER_END_WORK, 5_000 + 4 * read);
        assert_eq!(ORDER_END_PREPAY, 396_000);
        assert_eq!(CREATE, zero + 6 * read + 18_200 + ORDER_END_PREPAY);
        assert_eq!(CREATE + absent, 451_000);
        assert_eq!(CREATE + EVENT, 449_100);
        assert_eq!(CANCEL, zero + 10_300);
        assert_eq!(CANCEL_ENTRY, 4 * read + 3_000);
        assert_eq!(FILL_HOLD, zero + 8 * read + 3 * absent + 13_200);
        assert_eq!(FILL_BUYER, 10 * read + 1_000 + 13_200);
        assert_eq!(FILL_SELLER, 14 * read + 13_200 + 4 * EVENT);
        assert_eq!(FILL_PER_SHARE, 2 * (2 * read + 1_000));
        assert_eq!(FILL, FILL_HOLD + FILL_BUYER + 2 * FILL_SELLER);
        // One share a split: 281,000.
        assert_eq!(FILL + 2 * FILL_PER_SHARE, 281_000);
        assert_eq!(holder_prepay(50), 33_050);
        assert_eq!(FILL_BYTES + FILL_LIST_AT_BYTES + FILL_LIST_BYTES + ESCROW_BYTES, 585);
    }

    #[test]
    fn the_rule_set_prices_them() {
        let r = Rules::market_preview([1; 32]);
        for (c, w) in [(code::ORDER_CREATE, CREATE), (code::ORDER_CANCEL, CANCEL), (code::ORDER_FILL, FILL)] {
            assert_eq!(super::super::base_op_work_in(c, &r), Some(w), "0x{c:04X}");
        }
        let fill = Op::OrderFill(Default::default());
        assert_eq!(super::super::admission_op_work(&fill, &r), Some(821_750));
        // The catalogue's other market types have no price: no rule set
        // runs them.
        for c in 0x1420..=0x1427u16 {
            assert_eq!(op_work(c), None, "0x{c:04X}");
        }
    }
}
