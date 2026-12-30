//! Signed transaction admission and ordering under a full ordinary budget.
//! The selector consumes metadata. State execution is a distinct check.
mod mempool_util;
use chain_node::sm::mempool::{payable_tip, Budget, Mempool, Namespace, Rules as Policy, Source, Tx};
use chain_tx::{
    envelope, hash::address_word, ids, schema::Value, sig::Native, testing::Wallet, versions, Op, Rules, SignedTx,
    TxHeader,
};
use mempool_util::{cfg, offer, FUNDED};
const NOW: u64 = 20_811 * 86_400_000;
const CLOSE: u64 = NOW + 60_000;
const B1: u128 = 160_000_000_000_000;
const B2: u128 = 1_600_000_000_000;
fn rules(v: u32) -> Rules {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for n in 1..=v {
        r.version = n;
        r.define(versions::definition(n).unwrap());
        if let Some(p) = versions::entry_params(n) {
            r.apply_params(&p).unwrap();
        }
    }
    if v == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.currency_asset = ids::asset_6529();
        r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        r.issuance_start_day = 20_810;
    }
    r
}
fn ordinary(op: Op) -> (u16, u16, Value) {
    (op.code(), op.version(), op.to_value())
}
fn signed(r: &Rules, i: u8, tip: u128) -> Tx {
    let (op_type, op_version, body) = match i {
        1 => (0x1113, 1, Value::Struct(vec![Value::b32(&[61; 32]), Value::Uint(1)])),
        2 => (
            0x1113,
            2,
            Value::Struct(vec![Value::b32(&[62; 32]), Value::b32(&[63; 32]), Value::Uint(0), Value::b32(&[64; 32])]),
        ),
        3 => ordinary(Op::ProfileReplace(chain_tx::ops::ProfileReplace { expected_version: 1, doc_cid: vec![] })),
        4 => ordinary(Op::VoteSet(chain_tx::wave_ops::VoteSet {
            decision_id: [7; 32],
            entry_id: [8; 32],
            expected_config_version: 1,
            amount: 1,
            prior_vote_version: 0,
            budget_scope: 1,
        })),
        5 => ordinary(Op::NftTransfer(chain_tx::nft_ops::NftTransfer {
            work_id: [9; 32],
            class_index: 1,
            quantity: 3,
            recipient_kind: 2,
            recipient: address_word(&[2; 20]),
            ..Default::default()
        })),
        6 => ordinary(Op::BridgeRefund(chain_tx::bridge_ops::BridgeRefund { n: 1 })),
        7..=9 => ordinary(launch::operation(i)),
        _ => unreachable!(),
    };
    let w = Wallet::from_seed(&[i; 32]);
    let header = TxHeader {
        rule_version: r.version,
        principal: if i == 5 { [0; 32] } else { [i; 32] },
        key_type: 1,
        key_id: w.key_id(),
        nonce: 0,
        not_before: NOW - 1000,
        expires_at: NOW + 120_000,
        fee_mode: 3,
        max_fee: FUNDED,
        max_work: r.max_tx_work,
        tip_per_ru: tip,
        ..Default::default()
    };
    let mut tx =
        SignedTx { network_id: ids::NETWORK_ID_CHAIN_1, header, op_type, op_version, body, signatures: vec![] };
    tx.signatures.push(w.entry(&tx.tx_id().unwrap()));
    let bytes = tx.encode().unwrap();
    let a =
        envelope::admit(&bytes, r).unwrap_or_else(|e| panic!("version {} op {op_type:x} rejected {e:?}", r.version));
    let h = &a.tx.header;
    for at in [NOW, CLOSE, CLOSE + 30_000] {
        envelope::check_window(h, at).unwrap();
    }
    envelope::verify_signature(&a, None, &Native).unwrap();
    let cost = chain_tx::work::admission_bound(&a.op, &a.tx.signatures, r, false).unwrap();
    assert!(cost <= h.max_work, "op {op_type:x} cost {cost}");
    let (principal, key_id, lane) = a.nonce_namespace(false);
    let t = Tx {
        tx_id: a.tx_id,
        ns: Namespace { principal, key_id, lane: u8::try_from(lane).unwrap() },
        nonce: h.nonce,
        max_fee: h.max_fee,
        tip_per_ru: h.tip_per_ru,
        bytes: u32::try_from(a.size).unwrap(),
        max_work: h.max_work,
        expires_at: h.expires_at,
    };
    assert_eq!(payable_tip(&t, B1, B2), tip);
    t
}
#[test]
fn signed_ballots_and_count_pages_compete_for_the_same_capacity() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let r = rules(v);
        for tips in [[1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1], [3; 6]] {
            let mut m = Mempool::new(cfg(), Policy::from(&r), B1, B2);
            let mut items = Vec::new();
            for (i, tip) in tips.into_iter().enumerate() {
                let t = signed(&r, (i + 1) as u8, tip);
                m.apply(offer(t, 0, Source::Chosen, NOW));
                let at = m.eligible_at(&t.tx_id).unwrap();
                assert!(at < CLOSE);
                items.push((std::cmp::Reverse(tip), at, t.tx_id));
            }
            items.sort();
            for at in [CLOSE - 1, CLOSE, CLOSE + 30_000] {
                for n in 0..=6 {
                    let expected: Vec<_> = items.iter().take(n).map(|x| x.2).collect();
                    for (max_items, ru) in [(n as u32, u64::MAX), (6, (n as u64) * r.max_tx_work)] {
                        assert_eq!(m.select(at, at, Budget { items: max_items, bytes: u64::MAX, ru }), expected);
                    }
                }
            }
        }
    }
}

#[path = "member_order/launch.rs"]
mod launch;
