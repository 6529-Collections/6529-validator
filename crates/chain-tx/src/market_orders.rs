//! Selected stored orders. The PERSON profile governs only these two wire types.
use crate::{
    codes::{self, Reject},
    hash::ZERO32,
    header::TxHeader,
    market_ext,
    market_ops::{check_fill, OrderFill},
    rules::Rules,
    schema::{Fields, Value},
    work::market,
};

pub const CANCEL_ALL: u16 = 0x1420;
pub const BATCH_FILL: u16 = 0x1421;
pub const ORDER_DEAD: u16 = 0x3430;
pub const BATCH_EMPTY: u16 = 0x3436;

pub fn fields(code: u16) -> Option<Fields> {
    match code {
        CANCEL_ALL | BATCH_FILL => market_ext::fields(code),
        _ => None,
    }
}
pub fn nested() -> Vec<(&'static str, Fields)> {
    market_ext::nested().into_iter().filter(|x| x.0 == "Fill").collect()
}

pub fn check(code: u16, body: &Value, h: &TxHeader, r: &Rules) -> Result<(), Reject> {
    if !r.direct_orders() || h.rule_version != r.version || !matches!(code, CANCEL_ALL | BATCH_FILL) {
        return Err(Reject::header(codes::BAD_ENUM, 1));
    }
    check_wallet(h, r.direct_orders3())?;
    check_body(code, body, r, r.direct_orders3())
}

// Identity and wallet MONEY, binding and account kind are stateful
// envelope checks. A nonzero principal alone never authorizes a debit.
fn check_wallet(h: &TxHeader, person: bool) -> Result<(), Reject> {
    if person && h.principal == ZERO32 {
        return Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
    }
    if !person && h.principal != ZERO32 {
        return Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
    }
    if h.key_type != 1 || h.auth_ref != ZERO32 {
        return Err(Reject::header(codes::WALLET_ONLY_OP, 3));
    }
    if h.fee_mode != 3 {
        return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
    }
    if h.sponsor_ref != ZERO32 {
        return Err(Reject::header(codes::HEADER_RULE, 12));
    }
    Ok(())
}

fn check_body(code: u16, body: &Value, r: &Rules, person: bool) -> Result<(), Reject> {
    if code == CANCEL_ALL {
        market_ext::validate(code, body)?;
        // Stored titles name addresses. A principal id must never
        // create a second, ineffective cancellation counter.
        if person
            && body
                .as_struct()
                .and_then(|a| a.first())
                .and_then(Value::as_b32)
                .and_then(|w| crate::hash::word_address(&w))
                .is_none()
        {
            return Err(Reject::field(codes::FIELD_RULE, 1, 0));
        }
        return Ok(());
    }
    let invalid = |f| Reject::field(0x0109, f, 0);
    let a = body.as_struct().filter(|a| a.len() == 3).ok_or_else(|| invalid(0))?;
    if !matches!(a[0].as_uint(), Some(1 | 2)) {
        return Err(Reject::field(codes::BAD_ENUM, 1, 0));
    }
    let list = a[1].as_list().ok_or_else(|| invalid(2))?;
    if list.is_empty() || list.len() > usize::from(r.max_batch_fills.min(16)) {
        return Err(invalid(2));
    }
    let mut seen = std::collections::BTreeSet::new();
    for (i, v) in list.iter().enumerate() {
        let err = |c| Reject::field(c, 2, i as u32 + 1);
        let fill = v.as_struct().and_then(OrderFill::from_fields).ok_or_else(|| err(0x0109))?;
        if person {
            // Pin the stored SELL subset even if a later row opens relays.
            crate::market_ops::check_fill_open(&fill, r, &crate::market_ops::Open::RV14).map_err(|e| err(e.code))?;
        } else {
            check_fill(&fill, r).map_err(|e| err(e.code))?;
        }
        if !seen.insert(fill.order_ref) {
            return Err(err(0x010d));
        }
    }
    if a[2].as_uint().is_none_or(|x| x > market_ext::MAX) {
        return Err(invalid(3));
    }
    Ok(())
}

pub fn base_cost(code: u16) -> u64 {
    match code {
        CANCEL_ALL | BATCH_FILL => market::CANCEL_COMPUTE,
        _ => 0,
    }
}

fn count(body: &Value) -> u64 {
    body.as_struct().and_then(|a| a.get(1)).and_then(Value::as_list).map_or(16, |list| list.len().min(16) as u64)
}

pub fn counter_prepay(r: &Rules) -> u64 {
    if r.direct_orders() {
        2 * r.prices().read()
    } else {
        0
    }
}

// NF2 M-C, stored requests only. Admission counts signed positions,
// including BEST_EFFORT misses. The execution meter charges actual work.
fn stored_admission(body: &Value, r: &Rules) -> u64 {
    (crate::work::TrialQuotes::W1.stored_fill_bound + market::binding_prepay(r) + market::lot_prepay(r)) * count(body)
}

pub fn admission_extra(code: u16, body: &Value, r: &Rules) -> u64 {
    if code != BATCH_FILL {
        return 0;
    }
    if r.direct_orders3() {
        return stored_admission(body, r);
    }
    // Hold and uniform clearance prepayment, both sides of both splits,
    // the numbered unit, the new buyer and two maker-counter checks.
    count(body)
        * (market::FILL
            + counter_prepay(r)
            + market::FILL_PER_SHARE * 2 * u64::from(r.max_split_recipients)
            + r.prices().read()
            + market::lot_prepay(r)
            + market::holder_prepay(r.state_ru_per_byte))
}

pub fn state_bytes(code: u16, body: &Value) -> u64 {
    match code {
        CANCEL_ALL => market::MAKER_ORDERS_BYTES,
        BATCH_FILL => {
            count(body)
                * (market::FILL_BYTES + market::FILL_LIST_AT_BYTES + market::FILL_LIST_BYTES + market::ESCROW_BYTES)
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Value::{Bytes, List, Struct, Uint};

    #[test]
    fn person_wallet_only_money_no_sponsor_or_grant() {
        let wallet = TxHeader { principal: [7; 32], key_type: 1, fee_mode: 3, ..Default::default() };
        let old = TxHeader { principal: ZERO32, ..wallet.clone() };
        assert!(check_wallet(&wallet, true).is_ok());
        assert!(check_wallet(&old, false).is_ok());
        assert!(check_wallet(&old, true).is_err());
        assert!(check_wallet(&wallet, false).is_err());
        for bad in [
            TxHeader { key_type: 2, ..wallet.clone() },
            TxHeader { key_type: 3, ..wallet.clone() },
            TxHeader { auth_ref: [1; 32], ..wallet.clone() },
            TxHeader { fee_mode: 2, ..wallet.clone() },
            TxHeader { sponsor_ref: [1; 32], ..wallet.clone() },
        ] {
            assert!(check_wallet(&bad, true).is_err());
        }
        for code in [CANCEL_ALL, BATCH_FILL] {
            let row = crate::devnet::row(code).unwrap();
            assert_eq!(row.policy_class(), Some(crate::shared::class::MONEY));
            assert_eq!(row.wallet_class(), Some(crate::wallet_rules::WalletOp::Money));
            assert_eq!(base_cost(code), 10_300);
        }
    }

    fn bid(id: u8) -> Value {
        Struct(vec![
            Value::b32(&[id; 32]),
            Uint(1),
            Uint(0),
            Uint(8),
            Struct(vec![Value::b32(&ZERO32), Uint(0), Uint(0)]),
            Bytes(vec![]),
            List(vec![]),
        ])
    }

    #[test]
    fn stored_only_maker_and_ordinal_bounds() {
        let mut r = Rules::row7_preview([3; 32]);
        r.max_batch_fills = 16;
        let cancel = |maker| Struct(vec![Value::b32(&maker), Uint(0)]);
        let mut address = ZERO32;
        address[31] = 1;
        assert!(check_body(CANCEL_ALL, &cancel(address), &r, true).is_ok());
        for bad in [ZERO32, [1; 32]] {
            assert!(check_body(CANCEL_ALL, &cancel(bad), &r, true).is_err());
        }
        let batch = |list| Struct(vec![Uint(2), List(list), Uint(8)]);
        for n in 0u8..=17 {
            let body = batch((1..=n).map(bid).collect());
            assert_eq!(check_body(BATCH_FILL, &body, &r, true).is_ok(), (1..=16).contains(&n));
            if (1..=16).contains(&n) {
                assert_eq!(stored_admission(&body, &r), u64::from(n) * 175_000);
            }
        }
        let duplicate = batch(vec![bid(1), bid(1)]);
        assert_eq!(check_body(BATCH_FILL, &duplicate, &r, true), Err(Reject::field(0x010d, 2, 2)));
        for (j, bad) in [(2, Uint(1)), (5, Bytes(vec![1])), (6, List(vec![Bytes(vec![1; 65])]))] {
            let Struct(mut fields) = bid(2) else { unreachable!() };
            fields[j] = bad;
            let body = batch(vec![bid(1), Struct(fields)]);
            assert_eq!(check_body(BATCH_FILL, &body, &r, true), Err(Reject::field(codes::BAD_ENUM, 2, 2)));
        }
    }
}
