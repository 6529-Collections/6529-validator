//! The bridge's operations, rule version 18 (P61 1.26, "Bridge", the network
//! draft A): their bodies and step-6 rules. The handlers are chain-exec's
//! (`bridge`).
//!
//! ```text
//! BridgeLockBody(bytes32 lineId,uint128 amount,bytes32 recipient)
//! BridgeBurnBody(bytes32 lineId,uint128 amount,bytes32 recipient)
//! BridgeRefundBody(uint64 n)
//! ```
//!
//! The EIP-712 types are the bodies' fields in order (P61 1.26, "Bridge", vector `rv15Topics`' types). A lock's or a
//! burn's body is 80 bytes, a refund's 8.

use crate::bridge::AMOUNT_MAX;
use crate::codes::{self, Reject};
use crate::hash::{word_address, B32, ZERO32};
use crate::schema::Value;
use crate::wave_ops::{body, BodyField};

body! {
    /// BRIDGE_LOCK (0x1301): the signing wallet locks `amount` of the
    /// currency on the LOCKED line `lineId`, and the line's gateway on
    /// Ethereum may mint the same amount to `recipient`.
    BridgeLock {
        line_id: B32 = "lineId",
        amount: u128 = "amount",
        recipient: B32 = "recipient",
    }
}

body! {
    /// BRIDGE_BURN (0x1302): the signing wallet gives up `amount` of the
    /// ESCROWED line's bridged asset, and the line's escrow on Ethereum may
    /// pay the same amount to `recipient`.
    BridgeBurn {
        line_id: B32 = "lineId",
        amount: u128 = "amount",
        recipient: B32 = "recipient",
    }
}

body! {
    /// BRIDGE_REFUND (0x1304): anyone returns the expired, unexecuted
    /// transfer `n` to its sender.
    BridgeRefund {
        n: u64 = "n",
    }
}

/// A lock's or a burn's fields, which step 6 checks alike.
pub fn check_transfer(line_id: &B32, amount: u128, recipient: &B32) -> Result<(), Reject> {
    if *line_id == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if amount == 0 || amount > AMOUNT_MAX {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    match word_address(recipient) {
        Some(a) if a != [0; 20] => Ok(()),
        _ => Err(Reject::field(codes::FIELD_RULE, 3, 0)),
    }
}

/// BRIDGE_LOCK's step 6, in field order: `lineId` non-zero (0x010D field
/// 1); `amount` from 1 to 2.1e28 (0x0109 field 2); `recipient` 12 zero
/// bytes and a non-zero address (0x010D field 3).
pub fn check_lock(o: &BridgeLock) -> Result<(), Reject> {
    check_transfer(&o.line_id, o.amount, &o.recipient)
}

/// BRIDGE_BURN's step 6: as BRIDGE_LOCK's.
pub fn check_burn(o: &BridgeBurn) -> Result<(), Reject> {
    check_transfer(&o.line_id, o.amount, &o.recipient)
}

/// BRIDGE_REFUND's step 6: `n` at least 1 (0x0109 field 1).
pub fn check_refund(o: &BridgeRefund) -> Result<(), Reject> {
    if o.n == 0 {
        return Err(Reject::field(codes::FIELD_BOUND, 1, 0));
    }
    Ok(())
}

/// The recipient's address, after step 6.
pub fn recipient_address(recipient: &B32) -> [u8; 20] {
    word_address(recipient).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::address_word;

    #[test]
    fn step_6_in_field_order() {
        let ok = BridgeLock { line_id: [1; 32], amount: 25, recipient: address_word(&[5; 20]) };
        assert_eq!(check_lock(&ok), Ok(()));
        let r = |c: u16, f: u32| Err(Reject::field(c, f, 0));
        assert_eq!(check_lock(&BridgeLock { line_id: ZERO32, amount: 0, ..ok.clone() }), r(codes::FIELD_RULE, 1));
        assert_eq!(check_lock(&BridgeLock { amount: 0, ..ok.clone() }), r(codes::FIELD_BOUND, 2));
        assert_eq!(check_lock(&BridgeLock { amount: AMOUNT_MAX + 1, ..ok.clone() }), r(codes::FIELD_BOUND, 2));
        assert_eq!(check_lock(&BridgeLock { amount: AMOUNT_MAX, ..ok.clone() }), Ok(()));
        assert_eq!(check_lock(&BridgeLock { recipient: ZERO32, ..ok.clone() }), r(codes::FIELD_RULE, 3));
        assert_eq!(check_lock(&BridgeLock { recipient: [1; 32], ..ok.clone() }), r(codes::FIELD_RULE, 3));
        let b = BridgeBurn { line_id: ok.line_id, amount: ok.amount, recipient: ok.recipient };
        assert_eq!(check_burn(&b), Ok(()));
        assert_eq!(check_refund(&BridgeRefund { n: 0 }), r(codes::FIELD_BOUND, 1));
        assert_eq!(check_refund(&BridgeRefund { n: 1 }), Ok(()));
    }

    #[test]
    fn the_fields_round_trip() {
        let o = BridgeLock { line_id: [1; 32], amount: 25, recipient: address_word(&[5; 20]) };
        assert_eq!(BridgeLock::from_fields(&o.to_fields()), Some(o.clone()));
        assert_eq!(BridgeLock::FIELDS, ["lineId", "amount", "recipient"]);
        assert_eq!(BridgeRefund::FIELDS, ["n"]);
        let _ = Value::Uint(0);
    }
}
