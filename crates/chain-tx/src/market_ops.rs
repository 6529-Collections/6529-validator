//! Rule version 14 defines the 6529 NFT market. Each block clears at
//! a uniform price in a batch auction under rule version 7's money model.
//! These are the bodies, enumerations and step 6 checks for ORDER_CREATE,
//! ORDER_CANCEL and ORDER_FILL.
//!
//! Each body is the catalogue's whole. A value the rule set does not open
//! fails 0x010A at step 6 with its field (P61 1.3, "defined but not
//! enabled"; the catalogue's rule N-T): `Open` lists what a rule set opens,
//! so a later row opens more with no new opVersion. Rule version 14 opens
//! stored SELL orders at a fixed or falling price, for anyone or for one
//! named wallet, with no marketplace fee and no `minKeep`; their cancel;
//! and a fill of a stored order, which its handler holds for the block's
//! clearing step. Orders signed off the chain stay shut: a signature kept
//! off the chain is a standing right its holder cannot see.
//!
//! Step 6 reads the body and the rules only. Details follow P40 2.6: a body
//! field's 1-based number, and a list entry's 1-based position.

use crate::codes::{self, Reject};
use crate::hash::{word_address, B32, ZERO32};
use crate::rules::Rules;
use crate::schema::Value;
use crate::wave_ops::{body, list_field, BodyField};

/// The most units an order carries: NF1's bound on a quantity.
pub const MAX_QUANTITY: u64 = crate::nft_ops::MAX_QUANTITY;
/// ORDER_CANCEL's entries, at most.
pub const MAX_CANCEL_ENTRIES: u32 = 16;
/// A signed order's further signatures, at most (`coSigs`).
pub const MAX_CO_SIGS: u32 = 15;
/// A secp256k1 signature, `r || s || v`.
pub const SIG_BYTES: usize = 65;
/// A fee's rate is at most the whole price.
pub const MAX_FEE_BPS: u16 = 10_000;
/// ORDER_FILL's field 6 at most: the CE bytes of the catalogue's
/// `SignedOrder(NftOrder order, bytes sig)`, its NftOrder 317 bytes and a
/// 65-byte signature with its length. P28 7.6 lets a body's struct hold no
/// further struct, and NftOrder holds a Fee, so the field is carried as
/// bytes; the row that opens signed orders decodes them.
pub const MAX_SIGNED_BYTES: u32 = 317 + 4 + 65;

/// An order's side (NF2.2).
pub mod side {
    pub const SELL: u8 = 1;
    pub const BUY: u8 = 2;
    /// Defined for part NF2b; no rule set opens it.
    pub const SWAP: u8 = 3;
}

/// An ORDER_CANCEL entry's form.
pub mod form {
    pub const STORED: u8 = 1;
    pub const SIGNED: u8 = 2;
}

/// What a rule set opens of the three bodies (rule N-T). A value outside
/// these fails 0x010A at step 6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Open {
    /// ORDER_CREATE's `side`.
    pub sides: &'static [u8],
    /// ORDER_CANCEL's entry forms.
    pub cancel_forms: &'static [u8],
    /// Whether a marketplace fee may be named (`makerFee`, `takerFee`).
    pub fees: bool,
    /// Whether `minKeep` may be above 0.
    pub min_keep: bool,
    /// Whether ORDER_FILL may carry a signed order (fields 6 and 7).
    pub signed: bool,
    /// Whether ORDER_FILL's `serial` may name a unit delivered into a BUY.
    pub fill_serial: bool,
}

impl Open {
    /// Rule version 14: stored SELL orders and their cancel and fill.
    /// Shut, each with its reason on the app's screen: BUY orders (offers)
    /// and the fill's `serial` that delivers into one; marketplace fees;
    /// `minKeep`; signed orders and the SIGNED cancel.
    pub const RV14: Open = Open {
        sides: &[side::SELL],
        cancel_forms: &[form::STORED],
        fees: false,
        min_keep: false,
        signed: false,
        fill_serial: false,
    };

    /// Every value of the catalogue's NF2 tier 1. No rule set opens it; the
    /// tests read the catalogue's step-6 rules through it.
    pub const TIER_1: Open = Open {
        sides: &[side::SELL, side::BUY],
        cancel_forms: &[form::STORED, form::SIGNED],
        fees: true,
        min_keep: true,
        signed: true,
        fill_serial: true,
    };

    /// What `rules` opens. Rule version 14's row is the only one that runs
    /// these operations.
    pub fn of(_rules: &Rules) -> &'static Open {
        &Open::RV14
    }
}

body! {
    /// A marketplace fee (rule M-F): `bps` of the price and `flat` a unit,
    /// to `recipient`; all zero for none.
    #[derive(Copy)]
    Fee {
        recipient: B32 = "recipient",
        bps: u16 = "bps",
        flat: u128 = "flat",
    }
}

body! {
    /// One entry of ORDER_CANCEL: a stored order by its id, or (shut) a
    /// signed order by its hash and its times.
    #[derive(Copy)]
    OrderCancelEntry {
        form: u8 = "form",
        reference: B32 = "ref",
        start_ms: u64 = "startMs",
        expires_ms: u64 = "expiresMs",
    }
}

list_field!(OrderCancelEntry);

body! {
    /// ORDER_CREATE (0x140C): the holding wallet stores an order.
    OrderCreate {
        side: u8 = "side",
        work_id: B32 = "workId",
        class_index: u8 = "classIndex",
        /// 0 for pooled units; the unit, for a numbered one.
        serial: u64 = "serial",
        quantity: u64 = "quantity",
        unit_price: u128 = "unitPrice",
        /// Below `unitPrice`, the price falls in a straight line from
        /// `startMs` to `expiresMs`.
        end_unit_price: u128 = "endUnitPrice",
        pay_asset: B32 = "payAsset",
        start_ms: u64 = "startMs",
        expires_ms: u64 = "expiresMs",
        /// Zero: anyone; else the one wallet that may fill, an address word.
        taker: B32 = "taker",
        maker_fee: Fee = "makerFee",
        bind: B32 = "bind",
        min_keep: u128 = "minKeep",
    }
}

body! {
    /// ORDER_CANCEL (0x140D): up to 16 orders withdrawn, or cleared once
    /// they can no longer fill.
    OrderCancel {
        orders: Vec<OrderCancelEntry> = "orders",
    }
}

body! {
    /// ORDER_FILL (0x140E): the buying wallet's fill of a stored order,
    /// held until the block's clearing step.
    OrderFill {
        order_ref: B32 = "orderRef",
        quantity: u64 = "quantity",
        /// A unit delivered into a BUY order; 0 otherwise.
        serial: u64 = "serial",
        /// The most the buyer pays in all.
        limit: u128 = "limit",
        taker_fee: Fee = "takerFee",
        /// A signed order's CE bytes (`MAX_SIGNED_BYTES`); empty for none.
        signed: Vec<u8> = "signed",
        co_sigs: Vec<Vec<u8>> = "coSigs",
    }
}

fn bad_enum(f: u32, i: u32) -> Reject {
    Reject::field(codes::BAD_ENUM, f, i)
}

fn rule_fail(f: u32, i: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, f, i)
}

fn bound(f: u32, i: u32) -> Reject {
    Reject::field(codes::FIELD_BOUND, f, i)
}

/// A 1-based list position as a detail's item.
fn pos(i: usize) -> u32 {
    i as u32 + 1
}

/// `fee(f, P, q) = P x bps / 10,000 + flat x q` (rule M-F), floored, or
/// `None` past 2^128. A price within 2.1e28 times a rate within 10,000 is
/// below 2^109, so the product fits.
pub fn fee(f: &Fee, price: u128, quantity: u64) -> Option<u128> {
    let rate = price.checked_mul(u128::from(f.bps))? / 10_000;
    rate.checked_add(f.flat.checked_mul(u128::from(quantity))?)
}

/// A fee's step-6 rules on field `f` (rule M-F): a zero recipient with a
/// `bps` or a `flat` 0x010D; `bps` above 10,000 or `flat` above 2.1e28
/// 0x0109; a fee where the rule set opens none 0x010A.
fn check_fee(x: &Fee, f: u32, rules: &Rules, open: &Open) -> Result<(), Reject> {
    if x.recipient == ZERO32 && (x.bps != 0 || x.flat != 0) {
        return Err(rule_fail(f, 0));
    }
    if x.bps > MAX_FEE_BPS || x.flat > rules.max_amount {
        return Err(bound(f, 0));
    }
    if x.recipient != ZERO32 && !open.fees {
        return Err(bad_enum(f, 0));
    }
    Ok(())
}

/// ORDER_CREATE's step 6, in field order: `side` not open 0x010A (1);
/// `workId` zero 0x010D (2); `classIndex` 0 0x0109 (3); `quantity` 0 or
/// above 2^63 - 1 0x0109, above 1 with a serial 0x010D (5); `unitPrice` 0
/// or above 2.1e28 0x0109 (6); `endUnitPrice` 0 0x0109, above `unitPrice`
/// or, for a BUY, unequal 0x010D (7); `quantity x unitPrice`, for a BUY
/// with twice the fee at a full fill, above 2.1e28 0x0109 (6); `payAsset`
/// zero 0x010D (8); a `startMs` not below `expiresMs` 0x010D (9); a
/// `taker` that is no address word 0x010D (11); the fee (12); `bind` zero
/// 0x010D (13); `minKeep` above `unitPrice` 0x0109, not 0 for a BUY
/// 0x010D, above 0 where the rule set opens none 0x010A (14).
pub fn check_create(o: &OrderCreate, rules: &Rules) -> Result<(), Reject> {
    let open = Open::of(rules);
    check_create_open(o, rules, open)
}

/// `check_create` under `open`, which tests read the catalogue's whole
/// rules through.
pub fn check_create_open(o: &OrderCreate, rules: &Rules, open: &Open) -> Result<(), Reject> {
    let max = rules.max_amount;
    if !open.sides.contains(&o.side) {
        return Err(bad_enum(1, 0));
    }
    let buy = o.side == side::BUY;
    if o.work_id == ZERO32 {
        return Err(rule_fail(2, 0));
    }
    if o.class_index == 0 {
        return Err(bound(3, 0));
    }
    if o.quantity == 0 || o.quantity > MAX_QUANTITY {
        return Err(bound(5, 0));
    }
    if o.serial != 0 && o.quantity != 1 {
        return Err(rule_fail(5, 0));
    }
    if o.unit_price == 0 || o.unit_price > max {
        return Err(bound(6, 0));
    }
    if o.end_unit_price == 0 {
        return Err(bound(7, 0));
    }
    if o.end_unit_price > o.unit_price || (buy && o.end_unit_price != o.unit_price) {
        return Err(rule_fail(7, 0));
    }
    // Rule M-P: the total, and for a BUY its escrow, within 2.1e28.
    let total = o.unit_price.checked_mul(u128::from(o.quantity)).filter(|t| *t <= max).ok_or_else(|| bound(6, 0))?;
    if buy {
        let f = fee(&o.maker_fee, total, o.quantity).ok_or_else(|| bound(6, 0))?;
        let held = f.checked_mul(2).and_then(|f2| f2.checked_add(total));
        if held.is_none_or(|h| h > max) {
            return Err(bound(6, 0));
        }
    }
    if o.pay_asset == ZERO32 {
        return Err(rule_fail(8, 0));
    }
    if o.start_ms != 0 && o.start_ms >= o.expires_ms {
        return Err(rule_fail(9, 0));
    }
    if o.taker != ZERO32 && word_address(&o.taker).is_none() {
        return Err(rule_fail(11, 0));
    }
    check_fee(&o.maker_fee, 12, rules, open)?;
    if o.bind == ZERO32 {
        return Err(rule_fail(13, 0));
    }
    if o.min_keep > o.unit_price {
        return Err(bound(14, 0));
    }
    if buy && o.min_keep != 0 {
        return Err(rule_fail(14, 0));
    }
    if o.min_keep != 0 && !open.min_keep {
        return Err(bad_enum(14, 0));
    }
    Ok(())
}

/// ORDER_CANCEL's step 6: 1 to 16 entries 0x0109 (1); each entry's form
/// not open 0x010A, a zero `ref` 0x010D, a time not 0 for STORED or a
/// `startMs` not below `expiresMs` for SIGNED 0x010D, with its position.
/// The set's order is step 1's (0x010C).
pub fn check_cancel(o: &OrderCancel, rules: &Rules) -> Result<(), Reject> {
    check_cancel_open(o, Open::of(rules))
}

pub fn check_cancel_open(o: &OrderCancel, open: &Open) -> Result<(), Reject> {
    if o.orders.is_empty() || o.orders.len() > MAX_CANCEL_ENTRIES as usize {
        return Err(bound(1, 0));
    }
    for (i, e) in o.orders.iter().enumerate() {
        if !open.cancel_forms.contains(&e.form) {
            return Err(bad_enum(1, pos(i)));
        }
        if e.reference == ZERO32 {
            return Err(rule_fail(1, pos(i)));
        }
        let times_ok = match e.form {
            form::STORED => e.start_ms == 0 && e.expires_ms == 0,
            _ => e.start_ms < e.expires_ms,
        };
        if !times_ok {
            return Err(rule_fail(1, pos(i)));
        }
    }
    Ok(())
}

/// ORDER_FILL's step 6, in field order: `orderRef` zero 0x010D (1);
/// `quantity` 0 or above 2^63 - 1 0x0109 (2); a `serial` where the rule
/// set opens no delivery into an offer 0x010A (3); `limit` above 2.1e28
/// 0x0109 (4); the fee (5); a signed order where the rule set opens none
/// 0x010A (6); more than 15 `coSigs` 0x0109, any of them where the rule set
/// opens no signed order 0x010A, without field 6 or not 65 bytes 0x010D
/// (7). A signed order's own rules come with the row that opens it.
pub fn check_fill(o: &OrderFill, rules: &Rules) -> Result<(), Reject> {
    check_fill_open(o, rules, Open::of(rules))
}

pub fn check_fill2(o: &OrderFill, min: u128, rules: &Rules) -> Result<(), Reject> {
    if !crate::actions::active(rules) || !rules.accepts_op(crate::ops::code::ORDER_FILL, 2) {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    // A positive guard with a serial contradicts the signed body itself.
    // Leave every other serial and signed-order restriction in force.
    if let Err(e) = check_fill(o, rules) {
        if min == 0 || e != bad_enum(3, 0) {
            return Err(e);
        }
    }
    if min > rules.max_amount {
        return Err(bound(8, 0));
    }
    if min != 0 && o.serial != 0 {
        return Err(rule_fail(8, 0));
    }
    Ok(())
}

pub fn check_fill_open(o: &OrderFill, rules: &Rules, open: &Open) -> Result<(), Reject> {
    if o.order_ref == ZERO32 {
        return Err(rule_fail(1, 0));
    }
    if o.quantity == 0 || o.quantity > MAX_QUANTITY {
        return Err(bound(2, 0));
    }
    if o.serial != 0 && !open.fill_serial {
        return Err(bad_enum(3, 0));
    }
    if o.limit > rules.max_amount {
        return Err(bound(4, 0));
    }
    check_fee(&o.taker_fee, 5, rules, open)?;
    if !o.signed.is_empty() && !open.signed {
        return Err(bad_enum(6, 0));
    }
    if o.co_sigs.len() > MAX_CO_SIGS as usize {
        return Err(bound(7, 0));
    }
    if !o.co_sigs.is_empty() {
        if !open.signed {
            return Err(bad_enum(7, 0));
        }
        if o.signed.is_empty() || o.co_sigs.iter().any(|c| c.len() != SIG_BYTES) {
            return Err(rule_fail(7, 0));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
