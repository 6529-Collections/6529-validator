//! Catalogue NF2 and NF2b. Only the action clock opens these direct revisions.
use chain_tx::{
    actions, codes,
    envelope::{self, SignedTx, WalletPolicy},
    hash::ZERO32,
    header::TxHeader,
    market_ops::{Fee, OrderFill},
    schema::{
        self,
        Value::{self, List as L, Struct as S, Uint as N},
    },
    sig::Native,
    testing::Wallet,
    Rules,
};

fn previous(code: u16) -> Vec<Value> {
    if code == 0x140e {
        OrderFill { order_ref: [7; 32], quantity: 2, limit: 300, ..Default::default() }.to_fields()
    } else {
        vec![Value::b32(&[7; 32]), L(vec![]), L(vec![]), L(vec![]), N(300), S(Fee::default().to_fields())]
    }
}

fn signed(r: &Rules, code: u16, version: u16, fields: Vec<Value>) -> SignedTx {
    let w = Wallet::from_seed(b"pooled-high-action-clock");
    let mut tx = SignedTx {
        network_id: r.network_id,
        op_type: code,
        op_version: version,
        body: S(fields),
        header: TxHeader {
            rule_version: r.version,
            principal: ZERO32,
            key_type: 1,
            key_id: w.key_id(),
            nonce: 1,
            not_before: 1_800_000_000_000,
            expires_at: 1_800_000_060_000,
            fee_mode: 3,
            max_fee: 20_000_000_000_000_000_000,
            max_work: r.max_tx_work,
            ..Default::default()
        },
        signatures: vec![],
    };
    tx.signatures.push(w.entry(&tx.tx_id().unwrap()));
    tx
}

#[test]
fn guarded_bodies_extend_the_original_bytes_and_change_the_signed_type() {
    let r = actions::rules(&Rules::v1(actions::NET));
    for (code, name) in [(0x140e, "OrderFill2"), (0x142c, "BasketFill2")] {
        let mut f = previous(code);
        let first = signed(&r, code, 1, f.clone());
        let bytes = first.body_bytes().unwrap();
        envelope::admit(&first.encode().unwrap(), &r).unwrap();
        f.push(N(0));
        let mut second = signed(&r, code, 2, f.clone());
        assert_eq!(second.primary_type(), Some(name));
        assert!(schema::high_fill_registry().encode_type(&format!("{name}Body")).contains(",uint128 minHigh)"));
        assert_eq!(schema::devnet_registry().primary_type(code, 2), None);
        assert_ne!(first.tx_id().unwrap(), second.tx_id().unwrap());
        if code == 0x140e {
            assert_eq!(bytes.len(), 119);
        }
        for min in [0, 1, r.max_amount] {
            *f.last_mut().unwrap() = N(min);
            second = signed(&r, code, 2, f.clone());
            assert_eq!(second.body_bytes().unwrap(), [bytes.as_slice(), &min.to_be_bytes()].concat());
            let wire = second.encode().unwrap();
            let a = envelope::admit(&wire, &r).unwrap();
            assert_eq!(a.op.version(), 2);
            assert_eq!(a.op.to_value(), second.body);
            assert_eq!(a.tx.encode().unwrap(), wire);
            envelope::verify_signature_under(&a, None, WalletPolicy::Absent, &r, &Native).unwrap();
            let mut partial = r.clone();
            partial.ops.retain(|pair| *pair != (0x142b, 1));
            assert!(envelope::admit(&wire, &partial).is_err());
            assert!(envelope::admit(&wire[..wire.len() - 1], &r).is_err());
            assert!(SignedTx::decode(&wire).is_err());
        }
        second.signatures = first.signatures;
        let a = envelope::admit(&second.encode().unwrap(), &r).unwrap();
        assert!(envelope::verify_signature_under(&a, None, WalletPolicy::Absent, &r, &Native).is_err());
    }
}

#[test]
fn signed_bounds_and_impossible_delivery_have_exact_field_details() {
    let r = actions::rules(&Rules::v1(actions::NET));
    let refuse = |code, f: Vec<Value>, want| {
        let pos = f.len() as u32;
        let tx = signed(&r, code, 2, f);
        let Err(e) = envelope::admit(&tx.encode().unwrap(), &r) else { panic!("unexpected admission") };
        assert_eq!((e.code, e.detail), (want, pos << 16));
    };
    for code in [0x140e, 0x142c] {
        let mut f = previous(code);
        f.push(N(r.max_amount + 1));
        refuse(code, f, codes::FIELD_BOUND);
    }
    let mut order = previous(0x140e);
    order[2] = N(1);
    order.push(N(1));
    refuse(0x140e, order, codes::FIELD_RULE);
    for index in [1, 3] {
        let mut basket = previous(0x142c);
        basket[index] = L(vec![N(1)]);
        basket.push(N(1));
        refuse(0x142c, basket, codes::FIELD_RULE);
    }
}
