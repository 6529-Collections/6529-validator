//! Rule version 12's validator seat (`validator_seat`) in chain-tx:
//! the operation's body and step 6, its class, its prices, and the read an
//! unbinding adds, against the control row it sits on
//! (`Rules::seat_preview` over `Rules::control_preview`).

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{Admitted, SignedTx};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, IdentityRemove, Op};
use chain_tx::rules::{Rules, FIRST_CHAIN_SWITCH_RULE_VERSION};
use chain_tx::shared::{self, class};
use chain_tx::validator_seat::{self, ValidatorSeatSet};
use chain_tx::versions::{self, Definition};
use chain_tx::wallet_rules::{self as wr, WalletOp};
use chain_tx::work;

const NETWORK: B32 = [0x5c; 32];

fn seat(account: B32) -> Op {
    Op::ValidatorSeatSet(ValidatorSeatSet { account })
}

fn rules() -> Rules {
    Rules::seat_preview(NETWORK, 0)
}

#[test]
fn the_body_round_trips_and_step_6_takes_zero_or_an_address_word() {
    let h = TxHeader { principal: [0xa1; 32], ..TxHeader::default() };
    let r = rules();
    for account in [ZERO32, address_word(&[7; 20])] {
        let op = seat(account);
        assert_eq!(op.code(), code::VALIDATOR_SEAT_SET);
        assert_eq!(Op::from_value(code::VALIDATOR_SEAT_SET, &op.to_value()), Some(op.clone()));
        assert_eq!(op.check(&h, &r), Ok(()));
    }
    let mut not_a_word = address_word(&[7; 20]);
    not_a_word[3] = 9;
    assert_eq!(seat(not_a_word).check(&h, &r), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
}

#[test]
fn the_wallet_table_makes_it_policy() {
    let cur = chain_tx::ids::asset_fake6529();
    for account in [ZERO32, address_word(&[7; 20])] {
        assert_eq!(wr::wallet_op(&seat(account), 1_000, &cur), Some(WalletOp::Policy));
    }
}

/// Its POLICY class is an arm of `Admitted::policy_class`, for a wallet of
/// a principal, never a row of `shared::class_of`, the type-only table
/// every rule set reads (chain-exec's `governed_class` is it): no row below
/// rule version 12 runs it, nor rule set L, and that table gives it no
/// class, so nothing changes for them.
#[test]
fn its_class_is_an_arm_of_policy_class_alone() {
    for v in (1..=FIRST_CHAIN_SWITCH_RULE_VERSION).filter(|v| *v < validator_seat::RULE_VERSION) {
        assert!(!versions::definition(v).unwrap().runs(code::VALIDATOR_SEAT_SET, 1), "rule version {v}");
    }
    assert!(!Definition::later().runs(code::VALIDATOR_SEAT_SET, 1), "rule set L");
    assert_eq!(shared::class_of(code::VALIDATOR_SEAT_SET), None);
    let admitted = |header: TxHeader| {
        let op = seat(address_word(&[7; 20]));
        let (op_type, body) = (op.code(), op.to_value());
        let tx = SignedTx { network_id: NETWORK, header, op_type, op_version: 1, body, signatures: vec![] };
        Admitted { tx, op, tx_id: ZERO32, size: 0 }
    };
    let p = [0xa1; 32];
    let class_by = |principal: B32, key_type: u8, auth_ref: B32| {
        admitted(TxHeader { principal, key_type, auth_ref, ..TxHeader::default() }).policy_class()
    };
    assert_eq!(class_by(p, 1, ZERO32), Some(class::POLICY), "a wallet of p");
    assert_eq!(class_by(p, 2, ZERO32), None, "a session key");
    assert_eq!(class_by(p, 1, [1; 32]), None, "a key-type-1 session key, by its authRef");
    assert_eq!(class_by(ZERO32, 1, ZERO32), None, "principal zero");
}

#[test]
fn the_row_runs_it_and_the_rows_before_do_not() {
    let r = rules();
    assert!(r.validator_seat() && r.runs(code::VALIDATOR_SEAT_SET, 1));
    let d = chain_tx::versions::Definition::of(&r);
    assert!(d.wallet_only_ops.contains(&code::VALIDATOR_SEAT_SET), "a session key signs none");
    assert!(!Rules::control_preview(NETWORK, 0).validator_seat());
    assert!(!Rules::control_row9_preview(NETWORK, 0).validator_seat());
    assert!(!Rules::with_later_ops(NETWORK).validator_seat());
}

/// 5.4 under `W1`: the envelope's worst for a wallet of p (4 present reads
/// and 3 absent, 22,000), its three reads present (11,100) and its compute
/// (10,700): 43,800. Rule version 1's table and rule set L's price none.
#[test]
fn its_opwork_is_43_800() {
    assert_eq!(work::base_op_work_in(code::VALIDATOR_SEAT_SET, &rules()), Some(43_800));
    assert_eq!(work::base_op_work_in(code::VALIDATOR_SEAT_SET, &rules()), Some(22_000 + 3 * 3_700 + 10_700));
    assert_eq!(work::base_op_work_in(code::VALIDATOR_SEAT_SET, &Rules::with_later_ops(NETWORK)), None);
    let op = seat(address_word(&[7; 20]));
    assert_eq!(work::admission_op_work(&op, &rules()), Some(43_800));
    // Its handler writes ValidatorSeat, new at most: 142 bytes, the value's
    // 4-byte header counted.
    assert_eq!(work::handler_bound_bytes_under(&op, &rules()), 142);
    assert_eq!(work::SEAT_STATE_BYTES, 34 + 4 + 32 + 8 + 64);
}

/// IDENTITY_REMOVE under the row reads ValidatorSeat[p] once more, at the
/// read price; its state bound and CONTROL_DUE's price stay.
#[test]
fn an_unbinding_reads_the_seat_once() {
    let remove = Op::IdentityRemove(IdentityRemove { wallet: [9; 20] });
    let before = Rules::control_preview(NETWORK, 0);
    let after = rules();
    assert_eq!(
        work::admission_op_work(&remove, &after).unwrap() - work::admission_op_work(&remove, &before).unwrap(),
        work::SEAT_UNBIND_READS * 3_700
    );
    assert_eq!(work::handler_bound_bytes_under(&remove, &after), work::handler_bound_bytes_under(&remove, &before));
    assert_eq!(work::control_due_work(after.prices()), 376_600);
    // The worst control change (a first POLICY_SET) is the row's floor still.
    assert_eq!(after.control_min_max_tx_work(), before.control_min_max_tx_work());
}
