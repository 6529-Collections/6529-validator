//! Rule version 1, gated (CHAIN-SPEC 1.3): the
//! chain's first rule set accepts one operation, BALANCE_TRANSFER at
//! opVersion 1, from an address account to an address. `Rules::v1` is that
//! rule set; the later rule versions' operations, the text CHAIN-SPEC marks
//! [L], are `Rules::with_later_ops`'s, which the other tests here run.
//!
//! Each refusal 1.3 lists for rule version 1 has a test of its own:
//! - step 1, detail 0: 0x0107 for an operation P40 or P61 defines that rule
//!   version 1 does not accept, and for BALANCE_TRANSFER at another
//!   opVersion; 0x0106 for a code absent from the carried wire schema;
//! - step 5: a principal (0x020C, header field 2) in the reference's
//!   order, key type first; keyId, authRef, fee mode, one signature;
//! - step 6, in P40 §10.1's field order: the asset, the amount, the
//!   recipient's kind (an address alone), the recipient, no memo;
//! - step 9's work bound, counting the recipient's new state: 143,200 RU.
//!
//! 1.8's v1Admission runs its 67 transactions through
//! steps 1-8 under rule version 1's entry 0, the asset check reading the
//! currencyAsset in force (0x0909), and v1Refusals its 31, each
//! at the stage its code comes from: step 1, a bad copy in a block, or
//! steps 2 to 8.
//!
//! What the handler and the rest of step 9 read (the nonce, the payer's
//! Balance[ADDRESS a], coverage, the block budget, 0x2901 and 0x1007, the
//! direct credit) is chain-exec's, from chain-tx's and chain-econ's parts.

mod common;

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{admit, check_signers, check_window, verify_signature, Account};
use chain_tx::hash::{address_word, unhex, unhex32, ZERO32};
use chain_tx::header::SigEntry;
use chain_tx::ids::{self, NETWORK_ID_VALIDATOR_2};
use chain_tx::ops::{self, code, Op};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::{work, Rules, SignedTx, TxHeader};

use common::v1::*;

/// A transaction of rule version 1: the wallet's own address account,
/// principal zero, keyType 1, fee mode 3.
fn address_header() -> TxHeader {
    TxHeader { principal: ZERO32, ..wallet_header() }
}

fn body(asset_id: [u8; 32], amount: u128, recipient_kind: u8, recipient: [u8; 32], memo: [u8; 32]) -> Op {
    Op::BalanceTransfer(ops::BalanceTransfer { asset_id, amount, recipient_kind, recipient, memo })
}

fn to(recipient: [u8; 32]) -> Op {
    body(ids::asset_fake6529(), 5 * 10u128.pow(18), ops::RECIPIENT_ADDRESS, recipient, ZERO32)
}

fn v1_admit(raw: &[u8]) -> Result<chain_tx::envelope::Admitted, Reject> {
    admit(raw, &gated())
}

fn refused(raw: &[u8]) -> Reject {
    v1_admit(raw).expect_err("refused under rule version 1")
}

#[test]
fn a_transfer_between_address_accounts_is_admitted() {
    // 342 bytes (1.3's size), the wallet's own namespace (0, its address
    // word, lane) (1.7), and one signer: no principal holds a policy.
    let raw = signed(address_header(), &to(address_word(&[0x22; 20])));
    assert_eq!(raw.len(), 342);
    let a = v1_admit(&raw).unwrap();
    assert_eq!(a.tx.op_type, code::BALANCE_TRANSFER);
    assert_eq!(a.nonce_namespace(false), (ZERO32, wallet().key_id(), 0));
    assert_eq!(a.wallet_address(), Some(wallet().address()));
    let r = verify_signature(&a, None, &Native).unwrap();
    assert_eq!(check_signers(&a, r.cosigners(), Account::None).map(|s| s.cosigners), Ok(vec![]));
    // The later rule versions' transfer is an identity's: there principal
    // zero is 0x020C.
    let later = admit(&raw, &rules()).unwrap_err();
    assert_eq!(later, Reject::header(codes::PRE_IDENTITY_OP, 2));
}

/// A transaction's wire bytes with another (opType, opVersion): the rest is
/// a transfer's, which step 1 never reads for these.
fn with_op(op_type: u16, op_version: u16) -> Vec<u8> {
    let mut raw = signed(address_header(), &to(address_word(&[0x22; 20])));
    let mut header = Vec::new();
    address_header().encode(&mut header);
    let at = 4 + 32 + header.len();
    raw[at..at + 2].copy_from_slice(&op_type.to_be_bytes());
    raw[at + 2..at + 4].copy_from_slice(&op_version.to_be_bytes());
    raw
}

#[test]
fn step_1_refuses_every_other_operation() {
    // 1.3's table: every carried envelope operation but BALANCE_TRANSFER
    // fails 0x0107 UNKNOWN_VERSION before its body, detail 0.
    let mut defined: Vec<u16> = vec![
        0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0106, 0x0108, 0x0109, 0x010A, 0x010B, 0x010C, 0x010D, 0x010E, 0x010F,
        0x0110, 0x0201, 0x0301, 0x0302, 0x0303, 0x0701, 0x0902, 0x0903, 0x0904, 0x0905, 0x0A01, 0x0A02, 0x0C04, 0x0E01,
        0x0E02, // Rule version 6's delegations (P61 1.14).
        0x0120, 0x0121,
    ];
    defined.extend((0x0401..=0x0404).chain(0x0501..=0x0504).chain(0x0601..=0x0606).chain([0x0610, 0x0611]));
    // Rule version 7's four (P61 1.16): the polls, the count's request and
    // a voter's release; the pTDH row's four (P65 section 10); the profile
    // statements' two (D192); the identity merges' two (P61, rule version
    // 10); the AI row's three (P61 1.17); and the model list's two (6529
    // AI's part A).
    defined.extend(0x0607..=0x060A);
    defined.extend(0x0801..=0x0804);
    defined.extend(0x0131..=0x0132);
    defined.extend(0x0113..=0x0114);
    defined.extend([0x1004, 0x1005, 0x1009]);
    defined.extend([0x1001, 0x1002]);
    // Escrow's five (P61 "Escrow: rule version 11").
    defined.extend(0x0B01..=0x0B05);
    // Rule version 9's WALLET_LOCK (proposed, `wallet_rules`), and rule
    // version 12's VALIDATOR_SEAT_SET (`validator_seat`).
    defined.push(0x0140);
    defined.push(0x0141);
    // Rule version 17's PAYMENT_HOLD (proposed, `holds`).
    defined.push(0x0142);
    // Rule version 10's identity extras.
    defined.extend([0x0112, 0x0122, 0x0123, 0x0124, 0x0130]);
    // Rule version 12's created assets (catalogue F.1).
    defined.extend(0x1401..=0x1403);
    // And the 6529 NFT's seven and its held sends' claim (catalogue NF1).
    defined.extend([0x1405, 0x1407, 0x1408, 0x1409, 0x140A, 0x1410, 0x1411, 0x1413]);
    // Rule version 13's two (P61 "Reading Ethereum by proof"): P40's
    // EXTERNAL_CHECKPOINT_SUBMIT and EXTERNAL_INPUT_SUBMIT, 0x0107 under
    // rule versions 1 to 12 ([NEXT] v1Refusals).
    defined.extend([0x0D01, 0x0D02]);
    // And the market's three (catalogue NF2, rule version 14).
    defined.extend(0x140C..=0x140E);
    // And 6529 AI's paid channels' three (rule version 15).
    defined.extend([0x1010, 0x1012, 0x1013]);
    // And founder-run champions' three (rule version 17).
    defined.extend([0x1101, 0x1134, 0x1135]);
    // And champion key creation's CHAMPION_LIST and CHAMPION_RELEASE (rule
    // version 18, proposed).
    defined.extend([0x1136, 0x1137]);
    // And submission edits' SUBMISSION_EDIT (rule version 17).
    defined.push(0x060C);
    // And batch payments' BATCH_TRANSFER (P61 "Batch payments", rule
    // version 18).
    defined.push(0x0909);
    // And messaging devices' MLS_DEVICE_SET and MLS_DEVICE_REMOVE (rule
    // version 18, proposed).
    defined.extend([0x0210, 0x0211]);
    // And private groups' six operations (rule version 18).
    defined.extend(0x0510..=0x0515);
    // And the decision export's DECISION_EXPORT_SET (rule version 18,
    // proposed).
    defined.push(0x060B);
    // And the bridge's three (P61 1.26, rule version 18): BRIDGE_LOCK,
    // BRIDGE_BURN and BRIDGE_REFUND.
    defined.extend([0x1301, 0x1302, 0x1304]);
    // And the decision export's and the delivery jobs' four (P61 1.31, rule
    // version 18): DECISION_EXPORT, DELIVERY_JOB_FUND, DELIVERY_FEE_CLAIM
    // and DELIVERY_JOB_SETTLE.
    defined.extend(0x0D09..=0x0D0C);
    // And contract wallets' APPROVAL_PROVE (rule version 18, proposed).
    defined.push(0x0128);
    // And curation's four and the public post proposal (P61 "Curation", proposed).
    defined.extend(0x0505..=0x0509);
    // And the 6529 NFT's content changes' four (rule version 18, proposed).
    defined.extend([0x1406, 0x140B, 0x1415, 0x1430]);
    // And the pools' four (P61 "Pools", rule version 19, proposed).
    defined.extend(0x1501..=0x1504);
    // And a contract wallet's delegate's WALLET_DELEGATE_SET and
    // WALLET_DELEGATE_RENOUNCE (rule version 19, proposed).
    defined.extend([0x0126, 0x0127]);
    // And the network account's MAIN_STAGE_SET (rule version 19, proposed),
    // which no rule version runs as a transaction.
    defined.push(0x0D08);
    // The catalogue also describes the private rehearsal. Only the carried
    // 128 non-transfer envelope operations have a historical wire schema.
    let draft = Rules::rule19_devnet([7; 32]);
    assert!(draft.private_full_19());
    let mut private = Vec::new();
    for &op in &defined {
        let raw = with_op(op, 1);
        if matches!(op, 0x0126 | 0x0127 | 0x0509 | 0x0D08 | 0x1501..=0x1504) {
            private.push(op);
            assert_eq!(refused(&raw), Reject::new(codes::UNKNOWN_OP), "0x{op:04X}");
            assert_eq!(SignedTx::decode(&raw), Err(Reject::new(codes::UNKNOWN_OP)));
            // A known rehearsal code at an unsupported version still fails
            // before any body is read. Main Stage is proposal-only even at v1.
            let nested = op == code::MAIN_STAGE_SET;
            assert_eq!(draft.accepts_op(op, 1), !nested, "0x{op:04X}");
            if nested {
                assert!(chain_tx::network::listed(&draft, (op, 1)));
            }
            let mut wire = vec![0x40, 1, 0, 1];
            wire.extend(draft.network_id);
            TxHeader { rule_version: 19, ..Default::default() }.encode(&mut wire);
            wire.extend(op.to_be_bytes());
            let version = if nested { 1u16 } else { u16::MAX };
            wire.extend(version.to_be_bytes());
            assert_eq!(SignedTx::decode_admitted(&wire, &draft), Err(Reject::new(codes::UNKNOWN_VERSION)));
        } else {
            assert_eq!(refused(&raw), Reject::new(codes::UNKNOWN_VERSION), "0x{op:04X}");
        }
    }
    private.sort_unstable();
    assert_eq!(private, [0x0126, 0x0127, 0x0509, 0x0D08, 0x1501, 0x1502, 0x1503, 0x1504]);
    assert_eq!(defined.len() - private.len(), 128);
    // 129 operations: with BALANCE_TRANSFER, every envelope operation of
    // P40's and P61's registries, 130; P61 1.14's IDENTITY_JOIN,
    // IDENTITY_REMOVE, DELEGATION_SET and DELEGATION_REVOKE among them
    // (rule version 6), P61 1.16's POLL_CREATE, POLL_BALLOT_SET,
    // SETTLEMENT_REQUEST and VOTE_RELEASE (rule version 7), P65's four,
    // rule version 9's WALLET_LOCK, escrow's five, rule version 10's five
    // identity extras, the profile statements' two, the identity merges' two,
    // PROVIDER_REGISTER, PROVIDER_UPDATE and SERVING_GRANT (P61 1.17),
    // MODEL_REGISTER and MODEL_WITHDRAW (6529 AI's part A), the created
    // assets' three and the 6529 NFT's eight (rule version 12),
    // VALIDATOR_SEAT_SET (rule version 12), rule version 13's two, the
    // market's three (rule version 14), 6529 AI's paid channels' three (rule
    // version 15), rule version 17's PAYMENT_HOLD (`holds`),
    // founder-run champions' three and submission edits' SUBMISSION_EDIT
    // (rule version 17), CHAMPION_LIST and CHAMPION_RELEASE (rule version
    // 18), BATCH_TRANSFER (rule version 18), MLS_DEVICE_SET and MLS_DEVICE_REMOVE (rule version 18),
    // private groups' six (rule version 18), DECISION_EXPORT_SET (rule
    // version 18), the bridge's three (rule version 18), the decision
    // export's and the delivery jobs' four (rule version 18) and
    // the eight curation and content operations, plus APPROVAL_PROVE (rule version 18) and the six pool and delegate operations, plus MAIN_STAGE_SET and CURATION_POST_SET.
    assert_eq!(defined.len(), 136);
    // A code nothing defines, as PROVIDER_EXIT (0x1007) is under every rule
    // version: 0x0106.
    assert_eq!(refused(&with_op(0x1007, 1)), Reject::new(codes::UNKNOWN_OP));
    let mut envelope: Vec<u16> = chain_tx::schema::registry()
        .ops()
        .iter()
        .filter(|o| o.form == chain_tx::schema::Form::Envelope && o.code != code::BALANCE_TRANSFER)
        .map(|o| o.code)
        .collect();
    envelope.sort_unstable();
    defined.sort_unstable();
    assert_eq!(defined, envelope);
    // Those the later rule versions open are admitted there up to their
    // body: their step 1 passes, so the code is the rule set's alone.
    let later = rules();
    for op_type in chain_tx::rules::FIRST_SET.iter().filter(|c| **c != code::BALANCE_TRANSFER) {
        assert!(later.runs(*op_type, 1) && !gated().runs(*op_type, 1), "0x{op_type:04X}");
    }
}

#[test]
fn step_1_refuses_a_transfer_at_another_op_version() {
    for v in [0, 2, 0xFFFF] {
        assert_eq!(refused(&with_op(code::BALANCE_TRANSFER, v)), Reject::new(codes::UNKNOWN_VERSION), "{v}");
    }
}

#[test]
fn step_1_refuses_a_code_no_operation_names() {
    // 0x0106 UNKNOWN_OP, detail 0: SAFE_LINK's reserved code, the
    // validator messages, a pseudo-operation (index 0xF0-0xFF), a system
    // kind (module 0x0F), and codes no spec defines; under the later rule
    // versions too.
    for op_type in [0x0107, 0x0C01, 0x0C02, 0x0C03, 0x01F0, 0x09FF, 0x0F01, 0x0F02, 0x0000, 0x0999, 0x1003, 0xFFFF] {
        assert_eq!(refused(&with_op(op_type, 1)), Reject::new(codes::UNKNOWN_OP), "0x{op_type:04X}");
        assert_eq!(admit(&with_op(op_type, 1), &rules()), Err(Reject::new(codes::UNKNOWN_OP)), "0x{op_type:04X}");
    }
}

#[test]
fn step_5_a_principal() {
    // No principal exists in rule version 1: 0x020C, header field 2.
    let raw = signed(wallet_header(), &to(address_word(&[0x22; 20])));
    assert_eq!(refused(&raw), Reject::header(codes::PRE_IDENTITY_OP, 2));
    // The key type comes first (the reference's check_header_rule1).
    let mut h = wallet_header();
    h.key_type = 3;
    assert_eq!(refused(&signed(h, &to(address_word(&[0x22; 20])))), Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
}

#[test]
fn step_5_a_key_id_that_is_no_address() {
    let h = TxHeader { key_id: [0x11; 32], ..address_header() };
    assert_eq!(refused(&signed(h, &to(address_word(&[0x22; 20])))), Reject::header(codes::HEADER_RULE, 4));
}

#[test]
fn step_5_an_auth_ref() {
    // With principal zero no grant exists: a session key of either type
    // breaks this rule first, 0x010E naming header field 5, before the
    // wallet-only rule (0x020D).
    let h = TxHeader { auth_ref: grant_id(), ..address_header() };
    assert_eq!(refused(&signed(h, &to(address_word(&[0x22; 20])))), Reject::header(codes::HEADER_RULE, 5));
    let s = TxHeader { principal: ZERO32, ..session_header() };
    assert_eq!(refused(&signed(s, &to(address_word(&[0x22; 20])))), Reject::header(codes::HEADER_RULE, 5));
}

#[test]
fn step_5_a_fee_mode_other_than_3() {
    for mode in [0, 1, 2] {
        let h = TxHeader { fee_mode: mode, ..address_header() };
        let got = refused(&signed(h, &to(address_word(&[0x22; 20]))));
        assert_eq!(got, Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11), "{mode}");
    }
    let h = TxHeader { fee_mode: 4, ..address_header() };
    assert_eq!(refused(&signed(h, &to(address_word(&[0x22; 20])))), Reject::header(codes::BAD_ENUM, 11));
}

#[test]
fn step_5_one_signature() {
    // A co-signer: 0x010F, item 2 of the signature list; principal zero
    // carries none.
    let [c1, _] = cosigners();
    let raw = cosigned(address_header(), &to(address_word(&[0x22; 20])), &[c1]);
    assert_eq!(refused(&raw), Reject::signatures(codes::SIGNATURE_LIST, 2));
    // An entry 0 with a proof: item 1.
    let mut tx = SignedTx::decode(&signed(address_header(), &to(address_word(&[0x22; 20])))).unwrap();
    tx.signatures[0] = SigEntry { proof: vec![1], ..tx.signatures[0].clone() };
    assert_eq!(refused(&tx.encode().unwrap()), Reject::signatures(codes::SIGNATURE_LIST, 1));
}

#[test]
fn step_6_the_asset() {
    let op = body(ids::asset_6529(), 1, ops::RECIPIENT_ADDRESS, address_word(&[0x22; 20]), ZERO32);
    assert_eq!(refused(&signed(address_header(), &op)), Reject::field(codes::FIELD_RULE, 1, 0));
}

#[test]
fn step_6_the_amount() {
    // From 1 to 2.1e28 base units.
    let cap = 21_000_000_000 * 10u128.pow(18);
    for amount in [0, cap + 1] {
        let op = body(ids::asset_fake6529(), amount, ops::RECIPIENT_ADDRESS, address_word(&[0x22; 20]), ZERO32);
        assert_eq!(refused(&signed(address_header(), &op)), Reject::field(codes::FIELD_BOUND, 2, 0), "{amount}");
    }
    for amount in [1, cap] {
        let op = body(ids::asset_fake6529(), amount, ops::RECIPIENT_ADDRESS, address_word(&[0x22; 20]), ZERO32);
        assert!(v1_admit(&signed(address_header(), &op)).is_ok(), "{amount}");
    }
}

#[test]
fn step_6_an_address_alone() {
    // recipientKind 1, PRINCIPAL, is defined but not enabled; 3 is
    // undefined: 0x010A, field 3.
    for kind in [ops::RECIPIENT_PRINCIPAL, 3] {
        let op = body(ids::asset_fake6529(), 1, kind, principal(), ZERO32);
        assert_eq!(refused(&signed(address_header(), &op)), Reject::field(codes::BAD_ENUM, 3, 0), "{kind}");
    }
    // The later rule versions' identity may pay a principal.
    let op = body(ids::asset_fake6529(), 1, ops::RECIPIENT_PRINCIPAL, principal(), ZERO32);
    assert!(admit(&signed(wallet_header(), &op), &rules()).is_ok());
}

#[test]
fn step_6_the_recipient() {
    // A non-zero address word: zero, and a word that is no address.
    for recipient in [ZERO32, [0x33; 32]] {
        let op = body(ids::asset_fake6529(), 1, ops::RECIPIENT_ADDRESS, recipient, ZERO32);
        assert_eq!(refused(&signed(address_header(), &op)), Reject::field(codes::FIELD_RULE, 4, 0));
    }
}

#[test]
fn step_6_no_memo() {
    let op = body(ids::asset_fake6529(), 1, ops::RECIPIENT_ADDRESS, address_word(&[0x22; 20]), [0x44; 32]);
    assert_eq!(refused(&signed(address_header(), &op)), Reject::field(codes::FIELD_RULE, 5, 0));
    // The later rule versions carry one.
    assert!(admit(&signed(wallet_header(), &op), &rules()).is_ok());
}

#[test]
fn step_9_the_work_bound() {
    // 55,300 + sigWork + (236 + 564) x 50: the recipient's new Balance
    // record and ADDRESS number, as PENDING_CLAIM's bound counts them;
    // 185,300 RU at launch for one secp256k1 signature (1.3, 5.4 at
    // draft B; 13,200 and 143,200 at the 9 November prices).
    let r = gated();
    let raw = signed(address_header(), &to(address_word(&[0x22; 20])));
    let a = v1_admit(&raw).unwrap();
    assert_eq!(work::admission_op_work(&a.op, &r), Some(55_300));
    assert_eq!(work::handler_bound_bytes_under(&a.op, &r), 564);
    let bound = work::admission_bound(&a.op, &a.tx.signatures, &r, false).unwrap();
    assert_eq!(bound, 185_300);
    assert_eq!(work::check_bound(185_299, bound), Err(Reject::header(codes::WORK_EXHAUSTED, 14)));
    assert_eq!(work::check_bound(185_300, bound), Ok(()));
    // Under the later rule versions, rule set L's 9 November prices, a
    // credit may pend: 13,200 and 5,000 more in its opWork and no state
    // counted, 120,000 (5.4's table).
    let later = rules();
    assert_eq!(work::handler_bound_bytes_under(&a.op, &later), 0);
    assert_eq!(work::admission_bound(&a.op, &a.tx.signatures, &later, false), Some(120_000));
}

#[test]
fn the_two_rule_sets() {
    // Rule version 1 accepts one (opType, opVersion); rule set L every
    // operation chain-tx types. Rule version 1's entry 0 has 81 keys, rule
    // set L's 103: the 22 [L] keys too. They share every other value but
    // the launch's exclusion values (8.5), systemWorkBps (3.2:
    // 1,000 in rule version 1, rule set L's 250) and
    // paddedVoteBytes (3.2: 466 in rule version 1, rule set L's 498).
    let (v1, later) = (gated(), rules());
    assert_eq!(v1.ops, vec![(code::BALANCE_TRANSFER, 1)]);
    assert_eq!(later.ops.len(), 21);
    assert_eq!((v1.params().len(), later.params().len()), (81, 103));
    assert_eq!((v1.fault_exclusion_from, v1.safety_exclusion), (0, 0));
    assert_eq!((later.fault_exclusion_from, later.safety_exclusion), (1, 1));
    let shared: Vec<_> = later.params().into_iter().filter(|(k, _)| v1.param(*k).is_some()).collect();
    let differ: Vec<u16> = v1.params().iter().filter(|p| !shared.contains(p)).map(|p| p.0).collect();
    assert_eq!(differ, [0x0203, 0x040A, 0x040B, 0x0801]);
    assert_eq!((v1.principal_zero_ops.clone(), v1.principal_zero_only_ops.clone()), (vec![0x0901], vec![0x0901]));
    assert_eq!((v1.transfer_recipient_kinds.clone(), v1.transfer_memo, v1.pending_credits), (vec![2], false, false));
    // Entry 0's rule set is rule version 1's, gated.
    let from = Rules::from_params(1, NETWORK_ID_VALIDATOR_2, &v1.params()).unwrap();
    assert_eq!(from, v1);
    assert_eq!(Wallet::from_seed(b"rc15 wallet").key_id(), wallet().key_id());
}

fn spec_vectors() -> serde_json::Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

/// Rule version 1's entry 0 from section 3's vectors: its 81 params, as
/// `Rules::from_params` builds them.
fn entry_0_rules(v: &serde_json::Value) -> Rules {
    let params: Vec<(u16, Vec<u8>)> = v["3"]["entry0"]["entry"]["params"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["key"].as_u64().unwrap() as u16, unhex(p["value"].as_str().unwrap()).unwrap()))
        .collect();
    assert_eq!(params.len(), 81);
    Rules::from_params(1, NETWORK_ID_VALIDATOR_2, &params).unwrap()
}

/// CHAIN-SPEC 1.8's v1Admission: 67 transactions, 71 at
/// draft D with rule version 6's four new operations (IDENTITY_JOIN,
/// IDENTITY_REMOVE, DELEGATION_SET, DELEGATION_REVOKE), 75 with
/// rule version 7's four (POLL_CREATE, POLL_BALLOT_SET, SETTLEMENT_REQUEST,
/// VOTE_RELEASE), and 80 with five of rule version 10's
/// (PROFILE_STATEMENT_SET, PROFILE_STATEMENT_REMOVE, PROVIDER_REGISTER,
/// PROVIDER_UPDATE, SERVING_GRANT), and 85 with five of rule
/// version 12's (MODEL_REGISTER, MODEL_WITHDRAW, ASSET_CREATE, ASSET_MINT,
/// ASSET_BURN), and 87 with rule version 13's two
/// (EXTERNAL_CHECKPOINT_SUBMIT, EXTERNAL_INPUT_SUBMIT), each defined, not
/// accepted at rule version 1: 0x0107 at step 1. And 95 with
/// rule version 16's eight, the same, which opened them at rule
/// version 17, and, which opens them at rule version
/// 18 (DECISION_EXPORT_SET, DECISION_EXPORT, DELIVERY_JOB_FUND,
/// DELIVERY_FEE_CLAIM, DELIVERY_JOB_SETTLE, BRIDGE_LOCK, BRIDGE_BURN,
/// BRIDGE_REFUND). Our schema defines all eight (`decisions_export`,
/// `delivery`, `bridge`), and rule version 1 runs none of them (row 18
/// opens them), so each case fails 0x0107 at step 1 here as in the spec
/// (1.3's rows for them,
/// the draft rules lines 365, 379 and 385: refused,
/// rule version 18, 0x0107). An operation tests/not-ours-yet.tsv lists,
/// none now, is one no row of ours runs and our schema doesn't define:
/// where the spec's case fails 0x0107 at step 1, it fails 0x0106
/// UNKNOWN_OP here, since our schema defines no such operation; both
/// refuse it at step 1. Each case
/// is judged by steps 1-8 under rule version 1's entry 0 at `judgedAtMs`,
/// with its code and detail. One transfer and one of exactly 2.1e28 pass.
/// Five proposal vectors have no carried wire type either. Their spec
/// results and the historical refusals are checked separately.
/// Every other operation the file has a case for, but for those exceptions,
/// fails 0x0107 at step 1, and an operation number no operation has fails
/// 0x0106 there. Rule version 17's SUBMISSION_EDIT and rule version 18's
/// MLS_DEVICE_SET and MLS_DEVICE_REMOVE have no case here (the header of
/// tests/not-ours-yet.tsv names them), nor has rule version 18's
/// BATCH_TRANSFER, which is ours: step 1 refuses it below rule version 18
/// (`step_1_refuses_every_other_operation`). Step 5 refuses a
/// principal, key type 3, an authRef, fee mode 2 and a co-signer; step 6
/// refuses an asset
/// other than the currency, the amount's bounds, a principal or undefined
/// recipient kind, a zero or non-address recipient and a memo.
#[test]
fn v1_admission_vectors() {
    let v = spec_vectors();
    let x = &v["1"]["v1Admission"];
    let r = entry_0_rules(&v);
    assert_eq!(r, gated(), "entry 0's rule set is Rules::v1");
    let tau = x["judgedAtMs"].as_u64().unwrap();
    let cases = x["cases"].as_array().unwrap();
    // Includes the four pool operations and the nested Main Stage action.
    assert_eq!(cases.len(), 100);
    let mut proposed = Vec::new();
    let mut not_ours: Vec<u16> = common::not_ours_yet::of("opType")
        .iter()
        .map(|r| {
            let after = r.rule_version.is_some_and(|v| v > common::not_ours_yet::last_row());
            assert!(after, "{} {}: listed at a row of the table", r.number, r.name);
            u16::try_from(r.value()).unwrap()
        })
        .collect();
    not_ours.sort_unstable();
    let (mut wrong, mut admitted, mut listed) = (Vec::new(), 0, Vec::new());
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let raw = unhex(c["signedTx"].as_str().unwrap()).unwrap();
        assert_eq!(raw.len() as u64, c["txBytes"].as_u64().unwrap(), "{name}");
        let mut want = (
            u16::from_str_radix(c["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap(),
            c["detail"].as_u64().unwrap() as u32,
        );
        // "NAME (0xNNNN): defined, not accepted by rule version 1".
        let op = name.split_once(" (0x").and_then(|(_, h)| h.get(..4)).and_then(|h| u16::from_str_radix(h, 16).ok());
        if let Some(op @ (0x0D08 | 0x1501..=0x1504)) = op {
            assert_eq!(want, (codes::UNKNOWN_VERSION, 0), "{name}: catalogue");
            let mut reader = chain_tx::schema::Reader::new(&raw[4 + 32..]);
            TxHeader::decode(&mut reader).unwrap();
            assert_eq!(reader.u16().unwrap(), op);
            assert_eq!(reader.u16().unwrap(), 1);
            assert!(chain_tx::schema::registry().op(op).is_some());
            assert_eq!(SignedTx::decode(&raw), Err(Reject::new(codes::UNKNOWN_OP)));
            want = (codes::UNKNOWN_OP, 0);
            proposed.push(op);
        } else if let Some(op) = op.filter(|op| not_ours.contains(op)) {
            assert_eq!(want, (codes::UNKNOWN_VERSION, 0), "{name}: the spec's step 1 refusal");
            let schema = chain_tx::schema::registry();
            assert!(schema.op(op).is_none(), "{name}: listed as not ours yet, but our schema defines it");
            want = (codes::UNKNOWN_OP, 0);
            listed.push(op);
        }
        let judged = admit(&raw, &r).and_then(|a| {
            check_window(&a.tx.header, tau)?;
            verify_signature(&a, None, &Native)?;
            Ok(a)
        });
        let got = match &judged {
            Ok(_) => (codes::OK, 0),
            Err(e) => (e.code, e.detail),
        };
        if got != want {
            wrong.push(format!("{name}: got {:04X}/{:08X}, want {:04X}/{:08X}", got.0, got.1, want.0, want.1));
        }
        if let (Ok(a), Some(id)) = (&judged, c.get("txId")) {
            assert_eq!(a.tx_id, unhex32(id.as_str().unwrap()).unwrap(), "{name}");
        }
        if let Ok(a) = &judged {
            // Step 9's bound for a transfer: 143,200 RU, the least maxWork.
            let bound = work::admission_bound(&a.op, &a.tx.signatures, &r, false);
            assert_eq!(bound, x["admissionBound"].as_u64(), "{name}");
            admitted += 1;
        }
    }
    assert!(wrong.is_empty(), "{} cases:\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!(admitted, 2);
    proposed.sort_unstable();
    assert_eq!(proposed, [0x0D08, 0x1501, 0x1502, 0x1503, 0x1504]);
    assert_eq!(cases.len() - proposed.len(), 95);
    listed.sort_unstable();
    assert_eq!(listed, not_ours, "each listed operation has its one case");
    assert!(listed.is_empty(), "every operation of rule version 18 with a case is in our schema: {listed:04X?}");
}

/// CHAIN-SPEC 1.8's v1Refusals: 31 signed
/// transactions under rule version 1's entry 0, each judged at its `tauMs`
/// with its code, detail and stage. Those of stage "step 1" fail the copy
/// check's step 1 (`SignedTx::decode_admitted`), so a block holding one is
/// a bad copy; those of "steps 2 to 8" pass it and fail admission's later
/// steps, the window (7) and the signature (8) among them.
#[test]
fn v1_refusals_vectors() {
    let v = spec_vectors();
    let x = &v["1"]["v1Refusals"];
    let r = entry_0_rules(&v);
    assert_eq!(r, gated(), "entry 0's rule set is Rules::v1");
    let cases = x["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 31);
    let (mut wrong, mut stages) = (Vec::new(), std::collections::BTreeMap::new());
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let raw = unhex(c["signedTx"].as_str().unwrap()).unwrap();
        assert_eq!(raw.len() as u64, c["txBytes"].as_u64().unwrap(), "{name}");
        let tau = c["tauMs"].as_u64().unwrap();
        let want = (
            u16::from_str_radix(c["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap(),
            c["detail"].as_u64().unwrap() as u32,
        );
        let stage = c["stage"].as_str().unwrap();
        *stages.entry(stage).or_insert(0) += 1;
        let step_1 = SignedTx::decode_admitted(&raw, &r).map(|_| ());
        match stage {
            "step 1" => assert_eq!(step_1.map_err(|e| (e.code, e.detail)), Err(want), "{name}: step 1"),
            "steps 2 to 8" => assert_eq!(step_1, Ok(()), "{name}: passes step 1"),
            s => panic!("{name}: stage {s}"),
        }
        let judged = admit(&raw, &r).and_then(|a| {
            check_window(&a.tx.header, tau)?;
            verify_signature(&a, None, &Native)?;
            Ok(a)
        });
        let got = judged.map(|_| (codes::OK, 0)).unwrap_or_else(|e| (e.code, e.detail));
        if got != want {
            wrong.push(format!("{name}: got {:04X}/{:08X}, want {:04X}/{:08X}", got.0, got.1, want.0, want.1));
        }
    }
    assert!(wrong.is_empty(), "{} cases:\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!(stages.into_iter().collect::<Vec<_>>(), [("step 1", 5), ("steps 2 to 8", 26)]);
}

/// 1.3's asset check reads the currencyAsset in force, not a constant: a
/// rule set whose currency is another asset refuses $fake6529 at field 1
/// and takes that asset.
#[test]
fn step_6_the_asset_is_the_currency_in_force() {
    let raw = signed(address_header(), &to(address_word(&[0x22; 20])));
    let other = Rules { currency_asset: [9; 32], ..gated() };
    assert_eq!(admit(&raw, &other).map(|_| ()), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
    let op = body([9; 32], 5 * 10u128.pow(18), ops::RECIPIENT_ADDRESS, address_word(&[0x22; 20]), ZERO32);
    let raw = signed(address_header(), &op);
    assert!(admit(&raw, &other).is_ok());
    assert_eq!(admit(&raw, &gated()).map(|_| ()), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
}
