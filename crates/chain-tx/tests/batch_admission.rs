//! Batch payments at admission (P61 "Batch payments",
//! the draft rules), under a rule set built with
//! `batch::opened` over held transfers, as the spec's vectors compose rule
//! version 18 over rule version 11's: step 1 where batch payments aren't
//! open, step 5's signer (a wallet, principal zero, no authRef), step 6
//! through the envelope, and the outputs' CE maximum of 32.

use chain_tx::batch::{self, BatchOutput, BatchTransfer, MAX_OUTPUTS};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::admit;
use chain_tx::hash::ZERO32;
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::ops::{code, Op};
use chain_tx::{Rules, TxHeader};

mod common;

use common::v1::*;

/// Rule version 11's held transfers over row 7's preview, as the vectors'
/// rule set before the crossing has them.
fn rule_version_11() -> Rules {
    chain_tx::held_transfers::opened(Rules::row7_preview(NETWORK_ID_VALIDATOR_2), 11)
}

/// Rule version 18 as the vectors compose it: batch payments over rule
/// version 11's rule set.
fn rule_version_18() -> Rules {
    batch::opened(Rules { version: batch::OPENING_RULE_VERSION, ..rule_version_11() })
}

/// A wallet's header at principal zero.
fn header() -> TxHeader {
    TxHeader { principal: ZERO32, max_work: 3_000_000, ..wallet_header() }
}

fn pay(outputs: &[([u8; 20], u128)]) -> Op {
    let outputs = outputs.iter().map(|&(to, amount)| BatchOutput { to, amount }).collect();
    Op::BatchTransfer(BatchTransfer { asset_id: rule_version_18().currency_asset, outputs })
}

fn go(h: TxHeader, op: &Op, r: &Rules) -> Result<(), Reject> {
    admit(&signed(h, op), r).map(|_| ())
}

/// Step 1: BATCH_TRANSFER is defined, not run, before rule version 18:
/// under row 7's preview (rule versions 7 to 10), under rule version 11's
/// held transfers, under rule set L's later operations and under rule
/// version 1, 0x0107 (`batch`'s tests walk the table's rows). Where it is
/// open, it decodes as signed.
#[test]
fn batch_payments_run_where_opened_and_nowhere_before() {
    let op = pay(&[([1; 20], 5), ([2; 20], 7)]);
    let r18 = rule_version_18();
    let a = admit(&signed(header(), &op), &r18).unwrap_or_else(|r| panic!("{r:?}"));
    assert_eq!((a.op, a.tx.op_type), (op.clone(), code::BATCH_TRANSFER));
    for r in [Rules::row7_preview(NETWORK_ID_VALIDATOR_2), rule_version_11(), rules(), gated()] {
        assert!(!r.runs(code::BATCH_TRANSFER, 1));
        assert_eq!(go(header(), &op, &r), Err(Reject::new(codes::UNKNOWN_VERSION)), "rule version {}", r.version);
    }
}

/// Step 5: a wallet at principal zero, one signature. A principal fails
/// 0x020C naming header field 2, so a session key, whose header names its
/// identity, fails there first; a session key's header at principal zero,
/// or a wallet's with an authRef, fails 0x010E naming header field 5.
#[test]
fn step_5_a_wallet_at_principal_zero() {
    let (r, op) = (rule_version_18(), pay(&[([1; 20], 5)]));
    let session = || TxHeader { max_work: 3_000_000, ..session_header() };
    let identity = Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
    assert_eq!(go(TxHeader { max_work: 3_000_000, ..wallet_header() }, &op, &r), identity);
    assert_eq!(go(session(), &op, &r), identity);
    let auth_ref = Err(Reject::header(codes::HEADER_RULE, 5));
    assert_eq!(go(TxHeader { principal: ZERO32, ..session() }, &op, &r), auth_ref);
    assert_eq!(go(TxHeader { auth_ref: grant_id(), ..header() }, &op, &r), auth_ref);
    for list in [&r.wallet_only_ops, &r.principal_zero_ops, &r.principal_zero_only_ops] {
        assert!(list.contains(&code::BATCH_TRANSFER));
    }
}

/// Step 6 through the envelope, each refusal naming body field 2 and the
/// output's position where it names one.
#[test]
fn step_6_through_the_envelope() {
    let r = rule_version_18();
    let me = wallet().address();
    let rule = |i| Err(Reject::field(codes::FIELD_RULE, 2, i));
    assert_eq!(go(header(), &pay(&[]), &r), rule(0));
    assert_eq!(go(header(), &pay(&[([2; 20], 5), ([1; 20], 7)]), &r), rule(2));
    assert_eq!(go(header(), &pay(&[([1; 20], 5), (me, 7)]), &r), rule(2));
    assert_eq!(go(header(), &pay(&[([1; 20], 0)]), &r), Err(Reject::field(codes::FIELD_BOUND, 2, 1)));
    let one = vec![BatchOutput { to: [1; 20], amount: 1 }];
    let other = Op::BatchTransfer(BatchTransfer { asset_id: [9; 32], outputs: one });
    assert_eq!(go(header(), &other, &r), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
}

/// 32 outputs, the CE maximum, decode and pass. One more is past it: no
/// signer encodes it, and step 1 refuses such bytes (0x0109, the vectors'
/// `thirtyThree`).
#[test]
fn thirty_two_outputs_are_the_most() {
    assert_eq!(MAX_OUTPUTS, 32);
    let mut outs: Vec<([u8; 20], u128)> = (1..=32u8).map(|i| ([i; 20], 1)).collect();
    assert_eq!(go(header(), &pay(&outs), &rule_version_18()), Ok(()));
    outs.push(([33; 20], 1));
    let v = pay(&outs).to_value();
    let body = chain_tx::schema::Ty::Struct("BatchTransferBody");
    assert!(chain_tx::schema::registry().encode(&body, &v, &mut Vec::new()).is_err());
}
