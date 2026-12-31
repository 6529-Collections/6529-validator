//! Bridge admission and the wallet signer rules for exports, delivery and batch payments.
//! Rule version 18's bridge operations (P61 1.26, "Bridge"), under its rule set as the tests see it
//! (`Rules::bridge_preview`): step 1 under every rule set that does not run
//! them (0x0107, before the body), step 5's signers (wallet-only;
//! BRIDGE_LOCK and BRIDGE_BURN at principal zero alone, BRIDGE_REFUND at
//! principal zero or p) and step 6 through admission. Step 9's bound,
//! which reads state, is chain-exec's.

use chain_tx::batch::{BatchOutput, BatchTransfer};
use chain_tx::bridge_ops::{BridgeBurn, BridgeLock, BridgeRefund};
use chain_tx::codes::{self, Reject};
use chain_tx::delivery_ops::{DecisionExport, DeliveryFeeClaim, DeliveryJobFund, DeliveryJobSettle};
use chain_tx::envelope::{admit, check_header, check_signature_list};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{ROLE_COSIGNER, ROLE_SIGNER, ROLE_SPONSOR, ROLE_WALLET_COSIGNER};
use chain_tx::ids::{NETWORK_ID_CHAIN_1, NETWORK_ID_VALIDATOR_2};
use chain_tx::ops::{code, Op};
use chain_tx::rules::EthStart;
use chain_tx::schedule::{decode_schedule_file, Schedule};
use chain_tx::wave_ops::DecisionExportSet;
use chain_tx::{Rules, SigEntry, SignedTx, TxHeader};

mod common;

use common::v1::*;

fn bridge() -> Rules {
    Rules::bridge_preview(NETWORK_ID_VALIDATOR_2, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 })
}

fn header() -> TxHeader {
    TxHeader { max_work: 2_000_000, ..wallet_header() }
}

fn zero_header() -> TxHeader {
    TxHeader { principal: ZERO32, ..header() }
}

fn lock() -> Op {
    Op::BridgeLock(BridgeLock { line_id: [1; 32], amount: 25, recipient: address_word(&[5; 20]) })
}

fn burn() -> Op {
    Op::BridgeBurn(BridgeBurn { line_id: [1; 32], amount: 25, recipient: address_word(&[5; 20]) })
}

fn refund() -> Op {
    Op::BridgeRefund(BridgeRefund { n: 3 })
}

/// The bridge's rule set runs the three, the rule sets it is built over
/// don't, and row 18 of the table runs them first (P61 1.26, rule version
/// 18), the switch after it too.
#[test]
fn the_bridge_runs_them_and_row_18_first() {
    for op in [lock(), burn(), refund()] {
        let c = op.code();
        let a = admit(&signed(zero_header(), &op), &bridge()).unwrap_or_else(|r| panic!("0x{c:04X}: {r}"));
        assert_eq!(a.op, op, "0x{c:04X} decodes as signed");
        for r in [
            gated(),
            rules(),
            Rules::ptdh_preview(NETWORK_ID_VALIDATOR_2),
            Rules::eth_input_preview(NETWORK_ID_VALIDATOR_2, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 }),
            Rules::eth_lines_preview(NETWORK_ID_VALIDATOR_2, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 }),
        ] {
            assert_eq!(
                admit(&signed(zero_header(), &op), &r).map(|_| ()),
                Err(Reject::new(codes::UNKNOWN_VERSION)),
                "0x{c:04X}"
            );
        }
    }
    // Every row of the table, the switch included: rows 1 to 17 run none,
    // row 18 and the switch all three.
    for v in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = chain_tx::versions::definition(v).unwrap();
        let open = v >= 18;
        assert!([0x1301, 0x1302, 0x1304].iter().all(|c| d.runs(*c, 1) == open), "rule version {v}");
    }
}

/// The signer table: the wallet; a lock and a burn at principal zero alone
/// (0x020C, header field 2), so a session key, which signs for a
/// principal, fails there first; a refund at principal zero or p, never by
/// a session key (0x020D, header field 3). At p an identity's policy
/// classes a refund POLICY; at principal zero no policy governs any of the
/// three.
#[test]
fn step_5_the_signers() {
    let r = bridge();
    let session = TxHeader { max_work: 2_000_000, ..session_header() };
    for op in [lock(), burn(), refund()] {
        let c = op.code();
        let a = admit(&signed(zero_header(), &op), &r).unwrap_or_else(|e| panic!("0x{c:04X}: {e}"));
        assert_eq!(a.policy_class(), None, "0x{c:04X}: the wallet as itself");
    }
    for op in [lock(), burn()] {
        let c = op.code();
        let zero_only = Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
        assert_eq!(admit(&signed(header(), &op), &r).map(|_| ()), zero_only, "0x{c:04X}: principal zero alone");
        assert_eq!(admit(&signed(session.clone(), &op), &r).map(|_| ()), zero_only, "0x{c:04X}: a session key");
    }
    let a = admit(&signed(header(), &refund()), &r).expect("a refund by a bound wallet with p");
    assert_eq!(a.policy_class(), Some(chain_tx::shared::class::POLICY), "a refund at p");
    assert_eq!(
        admit(&signed(session, &refund()), &r).map(|_| ()),
        Err(Reject::header(codes::WALLET_ONLY_OP, 3)),
        "a refund by a session key"
    );
}

/// Step 6 through admission, in field order.
#[test]
fn step_6_at_admission() {
    let r = bridge();
    let go = |op: Op| admit(&signed(zero_header(), &op), &r).map(|_| ());
    let l = BridgeLock { line_id: [1; 32], amount: 25, recipient: address_word(&[5; 20]) };
    assert_eq!(
        go(Op::BridgeLock(BridgeLock { line_id: ZERO32, ..l.clone() })),
        Err(Reject::field(codes::FIELD_RULE, 1, 0))
    );
    assert_eq!(go(Op::BridgeLock(BridgeLock { amount: 0, ..l.clone() })), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
    assert_eq!(
        go(Op::BridgeLock(BridgeLock { recipient: [1; 32], ..l.clone() })),
        Err(Reject::field(codes::FIELD_RULE, 3, 0))
    );
    assert_eq!(go(Op::BridgeRefund(BridgeRefund { n: 0 })), Err(Reject::field(codes::FIELD_BOUND, 1, 0)));
}

fn first_chain() -> Schedule {
    let rows = decode_schedule_file(include_bytes!("../../chain-node/release/schedule.bin")).unwrap();
    let s = Schedule::new(rows, NETWORK_ID_CHAIN_1);
    assert_eq!(s.check(), Vec::<String>::new());
    s
}

// One body for each form and each allowed principal (P61 1.26, 1.28,
// 1.31 and Batch payments).
fn payments_and_exports(r: &Rules) -> [(Op, B32); 11] {
    let p = [7; 32];
    let set = DecisionExportSet {
        wave_id: [1; 32],
        decision_id: [2; 32],
        expected_export_version: 0,
        export_line: [3; 20],
        export_notice_sec: 86_400,
        export_window_sec: 604_800,
    };
    let export = Op::DecisionExport(DecisionExport { decision_id: [2; 32], d: 1_796_000_000_000 });
    let fund = DeliveryJobFund { index: 3, start_amount: 2, max_amount: 5, rise_sec: 3_600 };
    let outputs = vec![BatchOutput { to: [4; 20], amount: 5 }];
    [
        (lock(), ZERO32),
        (burn(), ZERO32),
        (refund(), ZERO32),
        (refund(), p),
        (Op::DecisionExportSet(set), p),
        (export.clone(), ZERO32),
        (export, p),
        (Op::DeliveryJobFund(fund), ZERO32),
        (Op::DeliveryFeeClaim(DeliveryFeeClaim { job_id: [5; 32] }), ZERO32),
        (Op::DeliveryJobSettle(DeliveryJobSettle { job_id: [5; 32] }), ZERO32),
        (Op::BatchTransfer(BatchTransfer { asset_id: r.currency_asset, outputs }), ZERO32),
    ]
}

// Step 5 checks the form of each entry. The signature bytes are placeholders.
fn entry(role: u8, key_type: u8) -> SigEntry {
    let len = match key_type {
        3 => 0,
        5 | 6 => 64,
        _ => 65,
    };
    let carries_wallet = role == ROLE_WALLET_COSIGNER || (role == ROLE_COSIGNER && matches!(key_type, 3 | 24));
    let proof = if carries_wallet { vec![9; 20] } else { vec![] };
    SigEntry { role, key_type, sig: vec![0; len], proof }
}

fn request(r: &Rules, op: &Op, principal: B32, key_type: u8) -> SignedTx {
    let header = TxHeader {
        rule_version: r.version,
        principal,
        key_type,
        key_id: address_word(&[8; 20]),
        expires_at: 60_000,
        fee_mode: 3,
        max_work: 2_000_000,
        ..TxHeader::default()
    };
    SignedTx {
        network_id: r.network_id,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![entry(ROLE_SIGNER, key_type)],
    }
}

fn admission(tx: &SignedTx, r: &Rules) -> Result<(), Reject> {
    admit(&tx.encode().unwrap(), r).map(|_| ())
}

#[test]
fn the_effective_first_chain_row_selects_the_p256_restriction() {
    let s = first_chain();
    let slot = s.entries()[19].activation_slot;
    let before = s.rules_at(slot - 1).unwrap();
    let after = s.rules_at(slot).unwrap();
    assert_eq!((before.version, after.version), (19, 20));
    let earlier = s.rules_at(s.entries()[17].activation_slot).unwrap();
    let other = chain_tx::actions::rules(&chain_tx::actions::clock_genesis());
    for (r, restrict) in [(earlier, false), (before, false), (&other, false), (after, true)] {
        for (op, p) in payments_and_exports(r) {
            for k in [1, 5, 6] {
                let closed = restrict && k != 1;
                let primary = request(r, &op, p, k);
                let want = if closed { Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)) } else { Ok(()) };
                assert_eq!(admission(&primary, r), want, "row {}, op {:04x}, key {k}", r.version, op.code());
                let mut tx = request(r, &op, p, 1);
                tx.signatures.push(entry(ROLE_COSIGNER, k));
                let want = if closed { Err(Reject::signatures(codes::SIGNATURE_LIST, 2)) } else { Ok(()) };
                assert_eq!(admission(&tx, r), want, "co-signer on {:04x}", op.code());
                if p != ZERO32 {
                    // A member wallet approves its own role-8 message, not the transaction ID.
                    tx.signatures[1] = entry(ROLE_WALLET_COSIGNER, k);
                    assert_eq!(admission(&tx, r), Ok(()), "wallet co-signer on {:04x}", op.code());
                }
            }
        }
    }
}

#[test]
fn an_earlier_header_version_keeps_the_blocks_signer_rules_across_the_currency_switch() {
    let s = first_chain();
    let r = s.rules_at(s.entries()[19].activation_slot).unwrap();
    let mut later = r.clone();
    later.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    later.min_tx_rule_version = later.version;
    later.currency_asset = chain_tx::ids::asset_6529();
    // Check step 5 independently of step 4's accepted header versions.
    for rules in [r, &later] {
        for (op, p) in payments_and_exports(rules) {
            let mut tx = request(rules, &op, p, 5);
            tx.header.rule_version = 19;
            assert_eq!(check_header(&tx, rules), Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)));
            let mut tx = request(rules, &op, p, 1);
            tx.header.rule_version = 19;
            tx.signatures.push(entry(ROLE_COSIGNER, 6));
            assert_eq!(check_signature_list(&tx, rules), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
        }
    }
}

#[test]
fn contract_signers_still_require_approvals_and_their_own_entry_forms() {
    let s = first_chain();
    let r = s.rules_at(s.entries()[19].activation_slot).unwrap();
    let mut open = r.clone();
    open.approvals_contract = chain_tx::approvals::APPROVALS_CONTRACT;
    for (op, p) in payments_and_exports(r) {
        for k in [3, 24] {
            let tx = request(r, &op, p, k);
            assert_eq!(admission(&tx, r), Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)));
            assert_eq!(admission(&tx, &open), Ok(()));
            let mut tx = request(r, &op, p, 1);
            tx.signatures.push(entry(ROLE_COSIGNER, k));
            assert_eq!(admission(&tx, r), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
            assert_eq!(admission(&tx, &open), Ok(()));
        }
    }
}

#[test]
fn sponsors_keep_their_place_and_other_wallet_operations_keep_both_key_types() {
    let s = first_chain();
    let r = s.rules_at(s.entries()[19].activation_slot).unwrap();
    for (op, p) in payments_and_exports(r) {
        let mut tx = request(r, &op, p, 1);
        tx.header.fee_mode = 2;
        tx.header.sponsor_ref = address_word(&[6; 20]);
        tx.signatures.push(entry(ROLE_SPONSOR, 1));
        tx.signatures.push(entry(ROLE_COSIGNER, 1));
        if op.code() == code::DELIVERY_FEE_CLAIM {
            assert_eq!(admission(&tx, r), Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11)));
            continue;
        }
        assert_eq!(admission(&tx, r), Ok(()));
        tx.signatures[2] = entry(ROLE_COSIGNER, 6);
        assert_eq!(admission(&tx, r), Err(Reject::signatures(codes::SIGNATURE_LIST, 3)));
        tx.signatures[1] = entry(ROLE_SPONSOR, 5);
        assert_eq!(admission(&tx, r), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    }
    for k in [5, 6] {
        let mut tx = request(r, &transfer(), ZERO32, k);
        tx.signatures.push(entry(ROLE_COSIGNER, k));
        assert_eq!(admission(&tx, r), Ok(()));
        // The two Ethereum fact operations have their own signer rules.
        for code in [code::EXTERNAL_CHECKPOINT_SUBMIT, code::EXTERNAL_INPUT_SUBMIT] {
            tx.op_type = code;
            assert_eq!(check_header(&tx, r), Ok(()));
            assert_eq!(check_signature_list(&tx, r), Ok(()));
        }
    }
}
