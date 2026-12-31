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

pub mod catalogue;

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

/// A pooled buyer can add eight lots even to a holding it already owns.
/// The clearing step cannot charge the wallet a second time.
pub fn lot_prepay(rules: &Rules) -> u64 {
    if crate::actions::active(rules) {
        return HIGH_BYTES * u64::from(rules.state_ru_per_byte);
    }
    0
}

pub(crate) const HIGH_BYTES: u64 = 8 * (8 + 16);

/// Additional work and new bytes for market ownership checks.
/// Existing holder, lot and fee charges stay separate.
pub fn trial_extra(op: &Op, rules: &Rules) -> (u64, u64) {
    if !crate::actions::active(rules) {
        return (0, 0);
    }
    // A binding and permission can read the machine separately. Each
    // of the eight declared fields is either a work field or a unit
    // field. A reading of one work and one unit sees at most eight.
    // Permission checks a dated stop and up to 32 anchored children.
    const READING: u64 = 5_000 + 8 * 1_000;
    const LIST: u64 = READING + 1_000;
    const DELIVER: u64 = LIST + 32 * 3_000;
    const ACQUIRE: u64 = 3_000;
    const ISSUE: u64 = 4_000;
    let fold = 1_000 + 4 * 300 + rules.prices().read();
    // A numbered reservation checks LIST. Only DELIVER walks the vault.
    // A pooled reservation has no children, but can clear against two
    // sellers. Count its own checks and prepay both pairs.
    let reserve = READING + LIST + ACQUIRE;
    // NF4.13. A reservation checks the buyer once. Neither settlement
    // nor a refund asks whether it still meets the gate.
    let gates = super::NftQuotes::W1;
    let fill = gates.gate_signer + fold + reserve + (READING + DELIVER + ACQUIRE).max(2 * reserve);
    // NF2 M-C, BATCH_FILL (49540–80) quotes by the signed list, without
    // opening orders at admission. Include the NF4.13 gate per entry
    // (63374–75) in the existing 96,000 allowance for a numbered fill.
    // This is a quote, not an upper bound. A gated parent can also carry
    // children. At reservation pay BOTH the gate and every actual child
    // (NF8.3, 74634–57). Running out stops even a BEST_EFFORT batch.
    let batch = fold + reserve + (reserve + gates.gate_signer.max(32 * 3_000)).max(2 * reserve);
    let count = |index: usize, max: u64| match op {
        Op::Devnet(body) => {
            body.fields().get(index).and_then(|v| v.as_list()).map_or(max, |v| (v.len() as u64).min(max))
        }
        _ => max,
    };
    // The first chain uses the same ownership checks as the preview.
    // Price additional list entries even if execution refuses later.
    let ordinary = catalogue::active(rules);
    let work = match op.code() {
        0x1422 if ordinary => fold + READING + LIST + 2_000 + EVENT.max(rules.prices().absent()),
        code::ORDER_CREATE | 0x1422 => fold + READING + LIST + 2_000,
        code::ORDER_FILL => fill,
        0x1421 => count(1, 16) * batch,
        // NF4 checks the price at the bid or reveal. A lien bid also
        // reads the binding. Settlement uses the accepted price.
        0x1423 => gates.gate_signer + READING + ACQUIRE + 3 * rules.prices().read(),
        0x1428 => READING + ACQUIRE,
        0x1424 | 0x142a => {
            let entries = if ordinary && op.code() == 0x142a { count(1, 16) } else { 0 };
            READING + fold + DELIVER + ACQUIRE + catalogue::SEALED_ENTRY * entries
        }
        0x142e => {
            let clauses = if ordinary { 4 * catalogue::CLAUSE } else { 0 };
            gates.gate_other + fold + DELIVER + ACQUIRE + rules.prices().read() + clauses
        }
        0x1425 => 15_000 + ISSUE,
        0x1426 => {
            let bids = count(2, 16);
            // A day mark, numbered terms and a first mint for each winner.
            // The sale freezes the unit limit on its first bid.
            let units = if ordinary { crate::nft_ops::MAX_MINT_UNITS } else { u64::from(rules.max_mint_units) };
            let bytes = 131 + 145 * units + 156 * bids;
            let entry = if ordinary { catalogue::SALE_ENTRY } else { 0 };
            return (fold + 17_000 + (ISSUE + entry) * bids, bytes);
        }
        0x1429 => gates.gate_other + READING + 2 * rules.prices().read(),
        0x142b => (count(3, 16).max(1) + count(7, 8)) * (READING + LIST),
        // Baskets refuse every loaded vault before a movement. A named
        // lot checks the hash while binding, an open lot checks the
        // chosen unit, and each extra checks its unit in Leg::check.
        // The court index has no candidates for a zero vault hash.
        0x142c if ordinary => {
            return (24 * (READING + LIST) + 9 * (fold + ACQUIRE), catalogue::basket_growth());
        }
        // The stored basket caps numbered legs at 16 across both sides.
        // Each side moves its total quantity once per distinct class.
        0x142c => 24 * READING + 16 * DELIVER + 8 * LIST + 9 * (fold + ACQUIRE),
        0x142d => gates.gate_signer + LIST + rules.prices().read(),
        _ => 0,
    };
    (work, 0)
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
        Op::OrderFill(_) => fill_extra(rules),
        Op::OrderFill2(_, min) if crate::actions::active(rules) => {
            // The current split limit can fall after the work opens.
            let earlier = if catalogue::active(rules) {
                2 * FILL_PER_SHARE * catalogue::SPLIT.saturating_sub(u64::from(rules.max_split_recipients))
            } else {
                0
            };
            fill_extra(rules) + earlier + u64::from(*min != 0) * p.read()
        }
        _ => 0,
    }
}

fn fill_extra(rules: &Rules) -> u64 {
    FILL_PER_SHARE * 2 * u64::from(rules.max_split_recipients)
        + rules.prices().read()
        + binding_prepay(rules)
        + holder_prepay(rules.state_ru_per_byte)
        + lot_prepay(rules)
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
        Op::OrderFill2(_, min) => {
            // The deferred auction carries a positive minimum to clearing.
            let guard = if *min == 0 { 0 } else { 34 + 20 + 64 };
            FILL_BYTES + FILL_LIST_AT_BYTES + FILL_LIST_BYTES + ESCROW_BYTES + guard
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "test-clock")]
    #[test]
    fn trial_only_adds_work_for_the_signed_legs_and_storage_for_sale_winners() {
        use crate::schema::Value::{List, Struct, Uint};
        let prior = Rules::v1(crate::actions::NET);
        let r = crate::actions::rules(&prior);
        let read = r.prices().read();
        let fill = Op::OrderFill(Box::default());
        let batch = |n| Op::from_value(0x1421, &Struct(vec![Uint(1), List(vec![Uint(1); n]), Uint(100)])).unwrap();
        let settle = |n| Op::from_value(0x1426, &Struct(vec![Uint(1), Uint(1), List(vec![Uint(1); n])])).unwrap();
        assert_eq!(trial_extra(&fill, &prior), (0, 0));
        assert_eq!(trial_extra(&fill, &r), (158_200 + 69_000 + read, 0));
        assert_eq!(trial_extra(&Op::OrderFill2(Box::default(), 50), &r), trial_extra(&fill, &r));
        for n in 1..=16 {
            assert_eq!(trial_extra(&batch(n), &r), (n as u64 * (158_200 + read), 0));
        }
        let auction = |code, n| Op::from_value(code, &Struct(vec![Uint(1); n])).unwrap();
        assert_eq!(trial_extra(&auction(0x1423, 3), &r), (16_000 + 69_000 + 3 * read, 0));
        assert_eq!(trial_extra(&auction(0x1429, 5), &r), (13_000 + 70_000 + 2 * read, 0));
        assert_eq!(trial_extra(&auction(0x142d, 10), &r), (14_000 + 69_000 + read, 0));
        assert_eq!(trial_extra(&auction(0x142e, 4), &r), (115_200 + 70_000 + 2 * read, 0));
        assert_eq!(trial_extra(&auction(0x1424, 1), &r), (128_200 + read, 0));
        assert_eq!(trial_extra(&auction(0x142a, 2), &r), (128_200 + read, 0));
        assert_eq!(trial_extra(&settle(1), &r), (23_200 + read, 2_607));
        assert_eq!(trial_extra(&settle(16), &r), (83_200 + read, 4_947));
        assert_eq!(trial_extra(&Op::OrderCancel(Default::default()), &r), (0, 0));
        let basket = Op::from_value(0x142c, &Struct(vec![Uint(1); 6])).unwrap();
        assert_eq!(trial_extra(&basket, &r), (2_230_800 + 9 * read, 0));
    }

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
