//! Escrow's operations at admission (P61 "Escrow: rule version 11"),
//! under a rule set built with `escrow::opened`, never a rule-version
//! number: step 1 where escrow isn't open, step 5's signers (all five
//! wallet-only, principal zero or the wallet's identity), step 6 through
//! the envelope, the payouts' CE maximum at step 1, and template 2 defined,
//! not enabled, until `open_prize`.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::admit;
use chain_tx::escrow::{self as eo, controller, template, EscrowPayout};
use chain_tx::hash::{address_word, ZERO32};
use chain_tx::ids::{self, NETWORK_ID_VALIDATOR_2};
use chain_tx::ops::{code, Op};
use chain_tx::{Rules, TxHeader};

mod common;

use common::v1::*;

fn escrow(prize: bool) -> Rules {
    eo::opened(Rules::row7_preview(NETWORK_ID_VALIDATOR_2), prize)
}

fn header() -> TxHeader {
    TxHeader { max_work: 1_000_000, ..wallet_header() }
}

fn create() -> eo::EscrowCreate {
    eo::EscrowCreate {
        template: template::CONTROLLED,
        asset_id: ids::asset_fake6529(),
        target: 3,
        initial_amount: 1,
        controller_kind: controller::ADDRESS,
        controller: address_word(&[0xc1; 20]),
        deadline: T0 + 30 * DAY,
        payouts: vec![
            EscrowPayout { rank: 0, payee: [1; 20], amount: 1 },
            EscrowPayout { rank: 0, payee: [2; 20], amount: 2 },
        ],
        ..eo::EscrowCreate::default()
    }
}

/// One valid body of each escrow operation.
fn bodies() -> Vec<Op> {
    let id = [7; 32];
    vec![
        Op::EscrowCreate(Box::new(create())),
        Op::EscrowFund(eo::EscrowFund { escrow_id: id, amount: 2 }),
        Op::EscrowRelease(eo::EscrowRelease { escrow_id: id }),
        Op::EscrowRefund(eo::EscrowRefund { escrow_id: id }),
        Op::EscrowCancel(eo::EscrowCancel { escrow_id: id }),
    ]
}

#[test]
fn escrow_runs_where_opened_and_nowhere_before() {
    for op in bodies() {
        let c = op.code();
        let a = admit(&signed(header(), &op), &escrow(false)).unwrap_or_else(|r| panic!("0x{c:04X}: {r}"));
        assert_eq!(a.op, op, "0x{c:04X} decodes as signed");
        // Step 1: defined, not run, before the body, under the rule sets
        // that don't open escrow.
        for r in [Rules::row7_preview(NETWORK_ID_VALIDATOR_2), rules(), gated()] {
            assert_eq!(admit(&signed(header(), &op), &r).map(|_| ()), Err(Reject::new(codes::UNKNOWN_VERSION)));
        }
    }
}

#[test]
fn step_5_wallets_only_with_principal_zero_or_the_identity() {
    let r = escrow(false);
    for op in bodies() {
        let c = op.code();
        let session = admit(&signed(TxHeader { max_work: 1_000_000, ..session_header() }, &op), &r).map(|_| ());
        assert_eq!(session, Err(Reject::header(codes::WALLET_ONLY_OP, 3)), "0x{c:04X}: wallet-only");
        let zero = admit(&signed(TxHeader { principal: ZERO32, ..header() }, &op), &r).map(|_| ());
        assert_eq!(zero, Ok(()), "0x{c:04X}: the wallet as itself");
        assert!(!r.principal_zero_only_ops.contains(&c));
    }
}

#[test]
fn step_6_through_the_envelope() {
    let r = escrow(false);
    let go = |o: eo::EscrowCreate| admit(&signed(header(), &Op::EscrowCreate(Box::new(o))), &r).map(|_| ());
    assert_eq!(go(eo::EscrowCreate { deadline: T0, ..create() }), Err(Reject::field(codes::FIELD_RULE, 9, 0)));
    // refundTo the signer itself: one encoding, zero, for the funder.
    let me: [u8; 20] = wallet().key_id()[12..].try_into().unwrap();
    assert_eq!(go(eo::EscrowCreate { refund_to: me, ..create() }), Err(Reject::field(codes::FIELD_RULE, 10, 0)));
    let fund = Op::EscrowFund(eo::EscrowFund { escrow_id: [7; 32], amount: 0 });
    assert_eq!(admit(&signed(header(), &fund), &r).map(|_| ()), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
    let release = Op::EscrowRelease(eo::EscrowRelease { escrow_id: ZERO32 });
    assert_eq!(admit(&signed(header(), &release), &r).map(|_| ()), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
}

#[test]
fn a_prize_is_defined_and_not_enabled_until_open_prize() {
    let prize = eo::EscrowCreate {
        template: template::DECISION_PRIZE,
        initial_amount: 3,
        controller_kind: controller::NONE,
        controller: ZERO32,
        decision_id: [0xde; 32],
        result_time: T0 + 10 * DAY,
        deadline: T0 + 17 * DAY,
        payouts: vec![EscrowPayout { rank: 1, payee: [0; 20], amount: 3 }],
        ..create()
    };
    let op = Op::EscrowCreate(Box::new(prize));
    assert_eq!(admit(&signed(header(), &op), &escrow(false)).map(|_| ()), Err(Reject::field(codes::BAD_ENUM, 1, 0)));
    assert_eq!(admit(&signed(header(), &op), &escrow(true)).map(|_| ()), Ok(()));
}

/// 16 payouts, the CE maximum, decode and pass. One more is past it: no
/// signer encodes it, and step 1 refuses such bytes (0x0109, detail 0).
#[test]
fn sixteen_payouts_are_the_most() {
    let mut o = create();
    o.payouts = (1..=16u8).map(|i| EscrowPayout { rank: 0, payee: [i; 20], amount: 1 }).collect();
    o.target = 16;
    let op = Op::EscrowCreate(Box::new(o.clone()));
    assert_eq!(admit(&signed(header(), &op), &escrow(false)).map(|_| ()), Ok(()));
    o.payouts.push(EscrowPayout { rank: 0, payee: [17; 20], amount: 1 });
    let v = Op::EscrowCreate(Box::new(o)).to_value();
    let body = chain_tx::schema::Ty::Struct("EscrowCreateBody");
    assert!(chain_tx::schema::registry().encode(&body, &v, &mut Vec::new()).is_err());
    assert_eq!(code::ESCROW_CREATE, 0x0B01);
}
