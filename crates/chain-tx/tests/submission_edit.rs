//! Submission edits (P61, "Submission edits: rule version 17"), chain-tx's
//! part, against the spec's vectors (`submissionEdit`, the network
//! draft A, in
//! `vectors/spec/vectors-submission-edit.json`): step 1 at rule
//! versions 15, 16 and 17, step 6 in field order, SubmissionEdit's and
//! SubmissionEditBody's EIP-712 types, a body's CE and hashStruct, and the
//! price. Signer rules at step 5: wallet-only, a principal, no grant.
//! chain-exec's tests/spec_decisions.rs replays the handler's logs. Its
//! class at step 9 (`submissionEditClass`, from the same commit's
//! `vectors-passkeys.json`, in
//! `vectors/spec/vectors-submission-edit-class.json`): EVERYDAY for a
//! wallet with a wallet policy, and no class for an identity with a policy.
//!
//! "Rule versions 15 and 16" here are row 7's rule set, which runs every
//! operation a SUBMISSION_EDIT needs but itself; "rule version 17" is the
//! same with `submission_edit::open` over it
//! (`Rules::submission_edit_over_row_7`).

mod common;

use chain_tx::codes::{self, Reject};
use chain_tx::decision_ops::check_submission_edit;
use chain_tx::envelope::{admit, check_signers, Account, Admitted, SignedTx};
use chain_tx::hash::{address_word, keccak256, unhex, unhex32, word_address, B32, ZERO32};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::ops::{code, CapabilityGrant, Op};
use chain_tx::schema::{registry, Reader, Ty, Value};
use chain_tx::shared::{class, Policy};
use chain_tx::wallet_rules::{self as wr, Path, WalletOp, WalletPolicy, WalletState};
use chain_tx::wave_ops::SubmissionEdit;
use chain_tx::{work, Rules, TxHeader};
use common::v1::*;
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/vectors/spec/vectors-submission-edit.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The vector group `submissionEdit.<name>`.
fn group(name: &str) -> Json {
    let g = vectors()["submissionEdit"][name].clone();
    assert!(!g.is_null(), "no submissionEdit.{name}");
    g
}

/// The reference's `_id(label)`.
fn id(label: &str) -> B32 {
    keccak256(format!("rv7 decisions {label}").as_bytes())
}

/// The reference's `_edit_body`.
fn body(entry_id: B32, version: u32, label: &str) -> SubmissionEdit {
    SubmissionEdit {
        entry_id,
        expected_version: version,
        manifest_hash: id(&format!("manifest {label}")),
        content_cid: [&[0x01, 0x55, 0x12, 0x20][..], &id(&format!("cid {label}"))].concat(),
    }
}

fn b32(j: &Json) -> B32 {
    unhex32(j.as_str().unwrap()).unwrap()
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(j.as_str().unwrap()).unwrap()
}

/// A rule set that runs every operation an edit needs but the edit: rule
/// versions 15 and 16 here.
fn before_17() -> Rules {
    Rules::row7_preview(NETWORK_ID_VALIDATOR_2)
}

fn rv17() -> Rules {
    Rules::submission_edit_over_row_7(NETWORK_ID_VALIDATOR_2)
}

fn header() -> TxHeader {
    TxHeader { max_work: 1_000_000, ..wallet_header() }
}

/// `step1`: rule versions 15 and 16 refuse SUBMISSION_EDIT 0x0107 before
/// its body; rule version 17 admits it.
#[test]
fn step_1() {
    let op = Op::SubmissionEdit(body(id("an entry"), 1, "step6"));
    let cases = group("step1");
    let cases = cases.as_array().unwrap();
    let versions: Vec<u64> = cases.iter().map(|c| c["ruleVersion"].as_u64().unwrap()).collect();
    assert_eq!(versions, [15, 16, 17], "the vector's rule versions");
    for (case, rules) in cases.iter().zip([before_17(), before_17(), rv17()]) {
        let want = (case["code"].as_u64().unwrap() as u16, case["detail"].as_u64().unwrap() as u32);
        let got = admit(&signed(header(), &op), &rules).map_or_else(|r| (r.code, r.detail), |_| (0, 0));
        assert_eq!(got, want, "rule version {}", case["ruleVersion"]);
    }
    let a = admit(&signed(header(), &op), &rv17()).unwrap();
    assert_eq!(a.op, op, "it decodes as signed");
    assert_eq!(
        admit(&signed(header(), &op), &before_17()).map(|_| ()),
        Err(Reject::new(codes::UNKNOWN_VERSION)),
        "0x0107, detail 0"
    );
}

/// Step 5: wallet-only (a session key 0x020D, header field 3), with a
/// principal (zero 0x020C, header field 2), and no grant lists it (a grant
/// naming 0x060C fails 0x010D at its place in the list).
#[test]
fn step_5_a_wallet_of_the_author_alone() {
    let r = rv17();
    let op = Op::SubmissionEdit(body(id("an entry"), 1, "step5"));
    let session = admit(&signed(TxHeader { max_work: 1_000_000, ..session_header() }, &op), &r).map(|_| ());
    assert_eq!(session, Err(Reject::header(codes::WALLET_ONLY_OP, 3)));
    let zero = admit(&signed(TxHeader { principal: ZERO32, ..header() }, &op), &r).map(|_| ());
    assert_eq!(zero.map_err(|e| e.code), Err(codes::PRE_IDENTITY_OP));
    let g = Op::CapabilityGrant(CapabilityGrant { ops: vec![code::SUBMISSION_EDIT], ..grant() });
    assert_eq!(admit(&signed(header(), &g), &r).map(|_| ()), Err(Reject::field(codes::FIELD_RULE, 5, 1)));
}

/// `step6`: each case is the reference's body with its `change`, and gives
/// the code and detail it records; the first rule that fails gives them.
#[test]
fn step_6() {
    let cases = group("step6");
    for case in cases.as_array().unwrap() {
        let mut b = body(id("an entry"), 1, "step6");
        for (k, v) in case["change"].as_object().unwrap() {
            match k.as_str() {
                "entryId" => b.entry_id = b32(v),
                "expectedVersion" => b.expected_version = v.as_u64().unwrap() as u32,
                "manifestHash" => b.manifest_hash = b32(v),
                "contentCid" => b.content_cid = bytes(v),
                other => panic!("a change to {other}"),
            }
        }
        let want = (case["code"].as_u64().unwrap() as u16, case["detail"].as_u64().unwrap() as u32);
        let got = check_submission_edit(&b).map_or_else(|r| (r.code, r.detail), |()| (0, 0));
        assert_eq!(got, want, "{}", case["change"]);
        let through_op = Op::SubmissionEdit(b.clone()).check(&header(), &rv17());
        assert_eq!(through_op.map_or_else(|r| (r.code, r.detail), |()| (0, 0)), want, "through Op::check");
    }
    assert_eq!(cases.as_array().unwrap().len(), 8);
}

/// `types` and `body`: SubmissionEdit's and SubmissionEditBody's encodeType
/// and typeHash, and a body's CE and hashStruct.
#[test]
fn the_types_and_a_body() {
    let types = group("types");
    for name in ["SubmissionEdit", "SubmissionEditBody"] {
        let t = &types[name];
        assert_eq!(registry().encode_type(name), t["encodeType"].as_str().unwrap(), "{name}");
        assert_eq!(registry().type_hash(name), b32(&t["typeHash"]), "{name}");
    }
    assert_eq!(registry().primary_type(code::SUBMISSION_EDIT, 1), Some("SubmissionEdit"));
    let g = group("body");
    let f = &g["fields"];
    let b = SubmissionEdit {
        entry_id: b32(&f["entryId"]),
        expected_version: f["expectedVersion"].as_u64().unwrap() as u32,
        manifest_hash: b32(&f["manifestHash"]),
        content_cid: bytes(&f["contentCid"]),
    };
    assert_eq!(b, body(id("an entry"), 1, "step6"), "the reference's step-6 body");
    let v = Value::Struct(b.to_fields());
    assert_eq!(registry().encode_vec(&Ty::Struct("SubmissionEditBody"), &v).unwrap(), bytes(&g["ce"]));
    assert_eq!(registry().hash_struct("SubmissionEditBody", &v).unwrap(), b32(&g["hashStruct"]));
    assert_eq!(Op::from_value(code::SUBMISSION_EDIT, &v), Some(Op::SubmissionEdit(b)));
}

/// `price`: opWork 76,900, admitted at 328,500 (the submit group's
/// `isMember` at its 68 reads), the same over row 7 and over the handle
/// limits. The new state's bytes (`newStateBytes`) are measured on the
/// edit's own diff in chain-exec's tests/spec_decisions.rs.
#[test]
fn the_price() {
    let g = group("price");
    let op = Op::SubmissionEdit(body(id("an entry"), 1, "price"));
    for r in [rv17(), Rules::handles_preview(NETWORK_ID_VALIDATOR_2).with_submission_edit()] {
        assert_eq!(work::base_op_work_in(code::SUBMISSION_EDIT, &r), g["opWork"].as_u64());
        assert_eq!(work::admission_op_work(&op, &r), g["admission"].as_u64());
        assert_eq!(work::handler_bound_bytes_under(&op, &r), 0, "its handler's state is outside the bound");
    }
}

// ------------------------------------------------------------- the class

/// `submissionEditClass.<side>`: `wallet` or `identity`.
fn class_side(side: &str) -> Json {
    let path = format!("{}/vectors/spec/vectors-submission-edit-class.json", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let s = v["submissionEditClass"][side].clone();
    assert!(!s.is_null(), "no submissionEditClass.{side}");
    s
}

/// A class case's `opType`.
fn op_type(c: &Json) -> u16 {
    u16::from_str_radix(c["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// The operation `code` at opVersion `version` with every field of its
/// body zero, as step 1 decodes it. Every code the class cases name has a
/// schema in this tree.
fn zero_op(code: u16, version: u16) -> Op {
    let p = registry().primary_type(code, version).unwrap_or_else(|| panic!("0x{code:04X}: no opVersion {version}"));
    let body = format!("{p}Body");
    let name = registry().struct_names().find(|n| *n == body).unwrap_or_else(|| panic!("0x{code:04X}: no {body}"));
    Op::from_value(code, &registry().zero(&Ty::Struct(name))).expect("a typed body")
}

/// `op` as step 9 takes it, entry 0 the wallet `signer` (key type 1, its
/// address the keyId), for principal `p`. The co-signers are the addresses
/// step 8 recovered, which the checks take beside it.
fn admitted(op: Op, signer: &[u8; 20], p: B32) -> Admitted {
    let header = TxHeader {
        rule_version: 17,
        principal: p,
        key_type: 1,
        key_id: address_word(signer),
        expires_at: 1,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: NETWORK_ID_VALIDATOR_2,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    Admitted { tx, op, tx_id: [9; 32], size: 0 }
}

/// A case's refusal: its code, and its detail where the case gives one.
fn refused_as(case: &str, got: Reject, c: &Json) {
    assert_eq!(format!("0x{:04X}", got.code), c["expect"].as_str().unwrap(), "{case}");
    if let Some(d) = c["detail"].as_str() {
        assert_eq!(got.detail, u32::from_str_radix(d.trim_start_matches("0x"), 16).unwrap(), "{case}: the detail");
    }
}

/// `submissionEditClass.wallet`: SUBMISSION_EDIT is EVERYDAY for a wallet
/// with a wallet policy (`wallet_rules`' table), on 1.29's default policy
/// (P the everyday key, B the recovery code, R a helper). Step 9's
/// judgement (`judge`) admits P alone under EVERYDAY and P with B under
/// MONEY, which meets every EVERYDAY operation, and refuses B alone 0x0212
/// naming the signature list and P with R 0x0205 at R's entry; while the
/// wallet is locked it refuses P alone 0x0216 and admits P with B. Two cases
/// more:
/// - rule version 16's, where the code has no class: no transaction reaches
///   it, since step 1 refuses SUBMISSION_EDIT first (0x0107). The table
///   reads no rule version, so this replays that refusal;
/// - the contrast, the wallet's own POLICY_SET (0x0105 at opVersion 2,
///   principal zero), POLICY by 1.29's POLICY row: P alone is refused
///   0x0212 naming the signature list.
///
/// Every case is replayed, the contrast once: every other case is a
/// SUBMISSION_EDIT, six at rule version 17 and one at rule version 16.
/// The class asserted is the one step 9 reads (`wallet_op_in`).
#[test]
fn the_class_for_a_wallet() {
    let w = class_side("wallet");
    let raw = bytes(&w["policy"]);
    let mut rd = Reader::new(&raw);
    let v = registry().decode(&Ty::Struct("Policy2"), &mut rd).unwrap();
    assert_eq!(rd.position(), raw.len(), "the whole policy read");
    let pol = WalletPolicy::from_value(&v).unwrap();
    let member = |n: &Json| {
        let i = ["P", "B", "R"].iter().position(|m| Some(*m) == n.as_str()).unwrap_or_else(|| panic!("{n}"));
        word_address(&pol.policy.members[i].id).unwrap()
    };
    let r = rv17();
    let rows = w["rows"].as_array().unwrap();
    let (mut replayed, mut contrast) = (0, 0);
    for c in rows {
        let case = c["id"].as_str().unwrap();
        let code = op_type(c);
        assert_eq!(c["policy"], "default", "{case}");
        if c["ruleVersion"] == 16 {
            assert!(c["class"].is_null() && code == code::SUBMISSION_EDIT, "{case}");
            assert!(c["reach"].as_str().unwrap().contains("0x0107"), "{case}");
            let op = Op::SubmissionEdit(body(id("an entry"), 1, "class"));
            let got = admit(&signed(header(), &op), &before_17()).map(|_| ());
            assert_eq!(got, Err(Reject::new(codes::UNKNOWN_VERSION)), "{case}");
            replayed += 1;
            continue;
        }
        assert_eq!(c["ruleVersion"], 17, "{case}");
        // The contrast is the wallet's own POLICY_SET: opVersion 2, which
        // carries Policy version 2, with principal zero.
        let (op, p) = if code == code::POLICY_SET {
            contrast += 1;
            let op = zero_op(code, wr::OP_VERSION_2);
            assert!(matches!(op, Op::PolicySet2(_)), "{case}: the wallet's form");
            (op, ZERO32)
        } else {
            assert_eq!(code, code::SUBMISSION_EDIT, "{case}: an edit");
            (zero_op(code, 1), principal())
        };
        let want = match c["class"].as_str().unwrap() {
            "EVERYDAY" => WalletOp::Everyday,
            "POLICY" => WalletOp::Policy,
            other => panic!("{case}: {other}"),
        };
        assert_eq!(wr::wallet_op_in(&op, T0, &r, wr::EscrowRead::NotRead), Some(want), "{case}");
        let signers: Vec<[u8; 20]> = c["signers"].as_array().unwrap().iter().map(member).collect();
        let st = WalletState {
            policy: &pol,
            pending: None,
            locked: c["locked"].as_bool().unwrap(),
            bucket_left: pol.daily_limit,
            spendable: u128::MAX,
            solo_ok: true,
            escrow: wr::EscrowRead::NotRead,
            named_pending: None,
            control_waits: false,
            control_senior: false,
        };
        match (wr::judge(&st, &admitted(op, &signers[0], p), &signers, T0, &r), c["expect"].as_str()) {
            (Ok(v), Some("admitted")) => {
                let path = match c["ruleMet"].as_str().unwrap() {
                    "EVERYDAY" => Path::Everyday,
                    "MONEY" => Path::Money,
                    other => panic!("{case}: {other}"),
                };
                assert_eq!(v.path, path, "{case}: the rule met");
            }
            (Err(got), Some(e)) if e != "admitted" => refused_as(case, got, c),
            (got, e) => panic!("{case}: {got:?}, the vector {e:?}"),
        }
        replayed += 1;
    }
    assert_eq!((replayed, contrast), (8, 1), "every case, the contrast once");
}

/// `submissionEditClass.identity`: no rule of an identity's policy governs
/// SUBMISSION_EDIT (`Admitted::policy_class` gives none, as for
/// SUBMISSION_CREATE and SUBMISSION_WITHDRAW), so step 9's signer check
/// (`check_signers`) takes it from any one wallet bound to the identity,
/// under a policy of any 2 of A, B and C for MONEY and POLICY: A alone,
/// and E, bound and no member, alone. Co-signers make it a MONEY operation:
/// A and B meet it, and all three are refused 0x0212, not a minimal set.
/// With no policy in force A alone signs it, and A with B as a co-signer
/// is refused 0x010F at B's entry, whether state names the identity
/// `Account::Identity` with no policy or, under the identity control rule,
/// `Account::NoPolicy`. The contrast, the identity's POLICY_SET (0x0105 at
/// opVersion 1), POLICY under its policy: A alone is refused 0x0212 naming
/// the signature list.
///
/// Every case is replayed, the contrast once: every other case is a
/// SUBMISSION_EDIT, a SUBMISSION_CREATE or a SUBMISSION_WITHDRAW.
#[test]
fn the_class_for_an_identity() {
    let side = class_side("identity");
    let p = unhex32(side["identity"].as_str().unwrap()).unwrap();
    let wallets: Vec<(String, [u8; 20])> =
        side["wallets"].as_object().unwrap().iter().map(|(n, a)| (n.clone(), bytes(a).try_into().unwrap())).collect();
    let address = |n: &Json| wallets.iter().find(|(m, _)| Some(m.as_str()) == n.as_str()).unwrap().1;
    let raw = bytes(&side["policy"]);
    let pol = Policy::from_value(&registry().decode(&Ty::Struct("Policy"), &mut Reader::new(&raw)).unwrap()).unwrap();
    for (n, a) in &wallets {
        assert_eq!(pol.member_index(a).is_some(), n != "E", "{n}: A, B and C are its members, E is not");
    }
    let bound = |w: &[u8; 20]| wallets.iter().any(|(_, a)| a == w);
    let rows = side["rows"].as_array().unwrap();
    let (mut replayed, mut contrast) = (0, 0);
    for c in rows {
        let case = c["id"].as_str().unwrap();
        assert_eq!(c["ruleVersion"], 17, "{case}");
        let code = op_type(c);
        let op = zero_op(code, 1);
        if code == code::POLICY_SET {
            contrast += 1;
            assert!(matches!(op, Op::PolicySet(_)), "{case}: the identity's form");
        } else {
            let entry_ops = [code::SUBMISSION_EDIT, code::SUBMISSION_CREATE, code::SUBMISSION_WITHDRAW];
            assert!(entry_ops.contains(&code), "{case}: an entry's operation");
        }
        let signers: Vec<[u8; 20]> = c["signers"].as_array().unwrap().iter().map(address).collect();
        let a = admitted(op, &signers[0], p);
        let want = match c["class"].as_str().unwrap() {
            "none" => None,
            "POLICY" => Some(class::POLICY),
            other => panic!("{case}: {other}"),
        };
        assert_eq!(a.policy_class(), want, "{case}");
        let check = |account: Account<'_>| match (check_signers(&a, &signers[1..], account), c["expect"].as_str()) {
            (Ok(_), Some("admitted")) => {}
            (Err(got), Some(e)) if e != "admitted" => refused_as(case, got, c),
            (got, e) => panic!("{case}: {got:?}, the vector {e:?}"),
        };
        match c["policy"].as_str() {
            Some("twoOfThree") => check(Account::Identity { policy: Some(&pol), bound: &bound }),
            None => {
                check(Account::Identity { policy: None, bound: &bound });
                check(Account::NoPolicy { bound: &bound, wallets: wallets.len() as u8, control: true });
            }
            Some(other) => panic!("{case}: {other}"),
        }
        replayed += 1;
    }
    assert_eq!((replayed, contrast), (9, 1), "every case, the contrast once");
}

// ------------------------------------------------------------- the extracts

/// The two extracts these tests read, against this crate's copies of the
/// spec files they are taken from at the pin (`vectors-decisions.json` and
/// `vectors-passkeys.json`, the pin's bytes): each extract's group is its
/// file's, value for value, and its source object names that file and the
/// file's SHA-256. A re-pin that moves a file and not its extract fails
/// here.
#[test]
fn the_extracts_are_the_pinned_files_groups() {
    use sha2::{Digest, Sha256};
    let dir = format!("{}/vectors/spec", env!("CARGO_MANIFEST_DIR"));
    let read = |f: &str| std::fs::read(format!("{dir}/{f}")).unwrap_or_else(|e| panic!("{f}: {e}"));
    for (extract, file, group) in [
        ("vectors-submission-edit.json", "vectors-decisions.json", "submissionEdit"),
        ("vectors-submission-edit-class.json", "vectors-passkeys.json", "submissionEditClass"),
    ] {
        let ex: Json = serde_json::from_slice(&read(extract)).unwrap();
        let raw = read(file);
        let pinned: Json = serde_json::from_slice(&raw).unwrap();
        assert!(ex[group].is_object(), "{extract}: no {group}");
        assert_eq!(ex[group], pinned[group], "{extract}'s {group} is {file}'s");
        let sha: String = Sha256::digest(&raw).iter().map(|b| format!("{b:02x}")).collect();
        let (source, path) = (&ex["source"], file.to_string());
        assert_eq!(source["file"].as_str(), Some(path.as_str()), "{extract}: the file it is taken from");
        assert_eq!(source["fileSha256"].as_str(), Some(sha.as_str()), "{extract}: {file}'s SHA-256");
    }
}
