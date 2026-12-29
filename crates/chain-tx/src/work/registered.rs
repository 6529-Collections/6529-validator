//! Meter the same signed forms against the first chain's registered definitions.
use super::{admission_op_work, ai_models, handler_bound_bytes_under, market, nft, operation_base};
use crate::{
    actions, codes, hash::ZERO32, header::TxHeader, ids, market_ext, market_ops, nft_ops, ops::Op, rules::Rules,
    schema::Value, versions, Reject,
};

fn row(version: u32) -> Rules {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for n in 1..=version {
        r.version = n;
        r.define(versions::definition(n).unwrap());
        if let Some(params) = versions::entry_params(n) {
            r.apply_params(&params).unwrap();
        }
    }
    r
}

#[test]
fn minimums_use_the_signed_version_and_the_registered_row() {
    let prior = row(19);
    let active = row(20);
    let mut relabelled = prior.clone();
    relabelled.version = active.version;
    assert!(actions::active(&active));
    let fill = market_ops::OrderFill { order_ref: [9; 32], quantity: 1, ..Default::default() };
    let mut fields = vec![
        Value::b32(&[1; 32]),
        Value::List(vec![]),
        Value::List(vec![]),
        Value::List(vec![]),
        Value::Uint(1),
        Value::Struct(vec![Value::b32(&ZERO32), Value::Uint(0), Value::Uint(0)]),
    ];
    let first = Value::Struct(fields.clone());
    fields.push(Value::Uint(1));
    let second = Value::Struct(fields.clone());
    let order = Op::OrderFill2(Box::new(fill.clone()), 1);
    let basket = Op::high_fill(0x142c, 2, &second).unwrap();
    assert_eq!(basket.version(), 2);
    for r in [&prior, &relabelled] {
        let h = TxHeader { key_type: 1, rule_version: r.version, ..Default::default() };
        assert!(!actions::active(r));
        assert_eq!(market_ops::check_fill2(&fill, 1, r), Err(Reject::new(codes::UNKNOWN_VERSION)));
        assert_eq!(market_ext::check_version(0x142c, 2, &second, &h, r), Err(Reject::new(codes::UNKNOWN_VERSION)));
        for op in [&order, &basket] {
            assert_eq!(admission_op_work(op, r), None);
        }
    }
    let h = TxHeader { key_type: 1, rule_version: active.version, ..Default::default() };
    assert_eq!(order.check(&h, &active), Ok(()));
    assert_eq!(basket.check(&h, &active), Ok(()));
    assert_eq!(market_ext::check(0x142c, &first, &h, &active), Ok(()));
    let wrong_shape = Err(Reject::field(0x109, 0, 0));
    assert_eq!(market_ext::check(0x142c, &second, &h, &active), wrong_shape);
    assert_eq!(market_ext::check_version(0x142c, 2, &first, &h, &active), wrong_shape);
    assert_eq!(market_ext::check_version(0x142c, 3, &second, &h, &active), Err(Reject::new(codes::UNKNOWN_VERSION)));
    for i in [1, 3] {
        let mut numbered = fields.clone();
        numbered[i] = Value::List(vec![Value::Uint(1)]);
        let changed = Op::high_fill(0x142c, 2, &Value::Struct(numbered)).unwrap();
        assert_eq!(changed.check(&h, &active), Err(Reject::field(0x10d, 7, 0)));
    }
    let serial = market_ops::OrderFill { serial: 1, ..fill };
    assert_eq!(market_ops::check_fill2(&serial, 1, &active), Err(Reject::field(0x10d, 8, 0)));
}

#[test]
fn old_quotes_and_incremental_charges_use_the_same_byte_price() {
    let prior = row(19);
    let active = row(20);
    assert_eq!(active.state_ru_per_byte, prior.state_ru_per_byte);
    assert_eq!(active.currency_asset, prior.currency_asset);
    assert_eq!(market::lot_prepay(&prior), 0);
    let more = 192 * u64::from(active.state_ru_per_byte);
    assert_eq!(market::lot_prepay(&active), more);
    let read = active.prices().read();
    let fill = Op::OrderFill(Box::default());
    let unchanged = admission_op_work(&fill, &prior).unwrap();
    assert_eq!(unchanged, market::FILL + market::admission_extra(&fill, &prior) + 2 * read);
    let now = unchanged + more + 227_200 + read;
    assert_eq!(admission_op_work(&fill, &active), Some(now));
    // Version two reserves both earlier splits even at a zero minimum.
    assert_eq!(active.max_split_recipients, 16);
    let earlier = 2 * (32 - 16) * market::FILL_PER_SHARE;
    for (min, lookup, bytes) in [(0, 0, 585), (1, read, 703)] {
        let guarded = Op::OrderFill2(Box::default(), min);
        assert_eq!(admission_op_work(&guarded, &active), Some(now + earlier + lookup));
        assert_eq!(handler_bound_bytes_under(&guarded, &active), bytes);
    }
    let send = Op::NftTransfer(Default::default());
    let base = nft::HOLDER_BYTES.max(nft::RECEIPT_STATE_BYTES);
    assert_eq!(handler_bound_bytes_under(&send, &prior), base);
    assert_eq!(handler_bound_bytes_under(&send, &active), base + 192 + 155);
    let mint = Op::NftMint(nft_ops::NftMint {
        mints: vec![nft_ops::MintEntry { quantity: 2, ..Default::default() }],
        ..Default::default()
    });
    // One recipient profile. Neither first-chain row admits a seeded class.
    let old = handler_bound_bytes_under(&mint, &prior);
    assert_eq!(handler_bound_bytes_under(&mint, &active), old + 155);
    #[cfg(feature = "test-clock")]
    {
        let fixture = actions::rules(&Rules::v1(actions::NET));
        assert_eq!(handler_bound_bytes_under(&mint, &fixture), old + 155 + 2 * 297 + 150);
    }
}

#[test]
fn vaultable_editions_pay_for_class_terms_once() {
    let common = Op::ClassAdd(Box::new(nft_ops::ClassAdd {
        work_id: [1; 32],
        role: nft_ops::role::EDITION,
        variation: nft_ops::variation::IDENTICAL,
        numbering: nft_ops::numbering::AT_MINT,
        supply_rule: nft_ops::supply::FIXED,
        cap: 10,
        binding: nft_ops::binding::FREE,
        sale_handler: nft_ops::sale::NONE,
        gift_rule: nft_ops::gift::FREE,
        ..Default::default()
    }));
    let mut fields = common.to_value().as_struct().unwrap().to_vec();
    fields.resize(41, Value::Uint(0));
    for number in [19, 20, 22, 28, 31, 33, 34, 38] {
        fields[number - 1] = Value::b32(&ZERO32);
    }
    for number in [23, 39] {
        fields[number - 1] = Value::List(vec![]);
    }
    fields[23] = Value::Uint(1);
    let body = Value::Struct(fields);
    let r = row(20);
    assert!(crate::nft_rights::Declaration::parse(&body, &row(19)).is_err());
    assert!(crate::nft_rights::Declaration::parse(&body, &r).unwrap().vaultable);
    let op = Op::from_value(0x1411, &body).unwrap();
    assert_eq!(op.version(), 2);
    let terms = 35 + 164 + 64;
    let index_and_seats = 34 + 37 + 34 + 1024;
    assert_eq!(handler_bound_bytes_under(&op, &r), nft::CLASS_BYTES + terms + index_and_seats);
}

#[test]
fn audit_and_post_are_priced_independently_of_panel_references() {
    let old = row(19);
    let new = row(20);
    for (code, ru) in [(actions::POST, 80_000), (actions::FAULT, 250_000)] {
        assert_eq!(super::base_op_work_in(code, &old), None);
        assert_eq!(super::base_op_work_in(code, &new), Some(ru));
        assert_eq!(crate::devnet::row(code).unwrap().state_bytes(), 2_048);
    }
    let model = Op::ModelRegister(Box::new(crate::ai_models::ModelRegister {
        kind: crate::ai_models::kind::MODEL,
        audit_ref: vec![Default::default()],
        ..Default::default()
    }));
    let off = Rules { audit_ref_max: 0, ..new.clone() };
    assert!(!actions::model_panel::active(&old));
    assert!(!actions::model_panel::active(&off));
    assert!(actions::model_panel::active(&new));
    for r in [&old, &off] {
        assert_eq!(operation_base(&model, r), Some(ai_models::REGISTER_START));
    }
    assert_eq!(operation_base(&model, &new), Some(ai_models::REGISTER_START + new.prices().read()));
}
