//! P61 "A contract wallet's delegate: rule version 19" (proposed): the
//! spec's vectors, `vectors-delegates.json` (written by the reference's
//! vectors_delegates.py over delegates.py), copied byte for byte from
//! the reference to vectors/spec/ and held to its sha256 here and in
//! the fixture manifest, against chain-tx:
//! - the file's groups, each one the tests know, and each group of cases
//!   with at least one; the counts are the file's, so a copy from a later
//!   commit that adds cases needs no change here;
//! - the networks and the parties from their labels;
//! - the record's size;
//! - the gate's cases that steps 1 and 5 decide: the two operations under
//!   rule versions 18 and 19 (`SignedTx::decode_admitted`), and keyType 24
//!   under rule version 18 and while approvalsContract is zero, and the
//!   appointment then, through `check_header` and `check_signature_list`,
//!   the same code and detail word;
//! - the two operations' types and bodies, the appointments, the renounce
//!   and the delegate's transfer from their bytes, and the prices: opWork,
//!   sigWork, the envelope's state and the least maxWork step 9 takes;
//! - DL3's form cases, every one, and DL7's and DL9's that steps 5 and 6
//!   decide;
//! - the types: WalletDelegateSign's encoding and type hash, and a later
//!   entry's message on both networks in each later role;
//! - the later entries the file gives in full, a co-signer, a joiner by
//!   delegate and by approval, beside a keyType-3 co-signer: their bytes,
//!   step 5, step 8's first pass (each entry's address and a delegate's
//!   key address), signersHash where a keyType-3 entry needs it, and the
//!   key addresses the third pass hands on; a joiner's proof that is not
//!   the body's wallet; a merge's entry; a delegate's signature presented
//!   as a key's own;
//! - DL1's form cases: entry 0 of keyType 3 and 24 on the operations a
//!   wallet signs, at principal zero and for an identity;
//! - walletRules: a key wallet's rules name a key, each case's policy
//!   built from its trees;
//! - step 9's bound: the later entries' Receivables by role, key type and
//!   operation; 3.2's control floor and the caps it sets; an execution's
//!   flagged change and the worst execution by each kind of sender;
//! - the system budget's least approvals and worst mixes, and rule
//!   version 17's POLICY_SET guarantees against rule version 19's floor.
//!
//! chain-exec's delegates_spec_vectors runs the groups that read state.

use std::collections::BTreeMap;

use chain_tx::approvals::{self as ap, ListEntry, APPROVALS_CONTRACT};
use chain_tx::codes::Reject;
use chain_tx::cosign;
use chain_tx::envelope::{admit, check_header, check_signature_list, list_addresses, SignedTx, WalletPolicy};
use chain_tx::hash::{address_word, keccak256, unhex, unhex32, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_JOINER};
use chain_tx::ids::{asset_fake6529, network_id_p28_devnet, NETWORK_ID_CHAIN_1};
use chain_tx::merges::IdentityMerge;
use chain_tx::ops::{code, BalanceTransfer, IdentityJoin, IdentityRemove, Op};
use chain_tx::proposal_actions as pa;
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Value};
use chain_tx::shared::{node, Policy, PolicyMember, PolicyNode};
use chain_tx::sig::{recover_secp256k1, Native};
use chain_tx::testing::Wallet;
use chain_tx::wallet_delegates::{self as wd, WalletDelegateRenounce, WalletDelegateSet, KEY_TYPE_DELEGATE};
use chain_tx::{wallet_rules, work};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

const FILE: &[u8] = include_bytes!("../vectors/spec/vectors-delegates.json");
const FILE_SHA256: &str = "966955934db2bcd03a8bbca10280be0f3ad70d8f925f8ea2ee187a094a4d7bb3";

/// The file's top-level keys, each with whether it holds cases (objects
/// with a `case` key) at any depth: the groups the reference writes, and
/// its scalars and tables with none.
const GROUPS: [(&str, bool); 26] = [
    ("appointment", true),
    ("attacks", true),
    ("authVersionTop", true),
    ("authorization", true),
    ("controlChange", true),
    ("delegateTransfer", true),
    ("devnetNetworkId", false),
    ("exit", true),
    ("gate", true),
    ("grant", true),
    ("grantAgreement", false),
    ("grantResolution", true),
    ("laterEntries", true),
    ("marks", true),
    ("networkId", false),
    ("oneWay", true),
    ("parties", false),
    // A waiting policy change or recovery that a contract wallet signed:
    // its state figures here, its cases in chain-exec's.
    ("policyChange", true),
    ("prices", false),
    ("provenance", false),
    ("record", false),
    ("ruleVersion", false),
    ("rules", true),
    ("systemBudget", false),
    ("types", false),
    ("walletRules", true),
];

fn file() -> Json {
    serde_json::from_slice(FILE).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap_or_else(|| panic!("not 32 bytes: {j}"))
}

fn a20(j: &Json) -> [u8; 20] {
    unhex(s(j)).and_then(|b| b.try_into().ok()).unwrap_or_else(|| panic!("not 20 bytes: {j}"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|x| format!("{x:02x}")).collect()
}

/// The objects in `j` that name a case, at any depth.
fn cases(j: &Json) -> usize {
    match j {
        Json::Object(m) => usize::from(m.contains_key("case")) + m.values().map(cases).sum::<usize>(),
        Json::Array(xs) => xs.iter().map(cases).sum(),
        _ => 0,
    }
}

/// A contract wallet's address in the vectors: the last 20 bytes of
/// keccak256 of its label.
fn contract(label: &[u8]) -> [u8; 20] {
    keccak256(label)[12..].try_into().unwrap()
}

#[test]
fn the_file_is_the_pins_bytes() {
    assert_eq!(sha256_hex(FILE), FILE_SHA256);
}

/// The file's groups are the ones the tests know, and each that holds
/// cases holds at least one: a group added or dropped fails here first.
/// The tests that run a group read its cases from the file, so a copy that
/// adds cases changes them only where a case is new to the code.
#[test]
fn the_groups_and_their_cases() {
    let f = file();
    let got: BTreeMap<String, bool> = f.as_object().unwrap().iter().map(|(k, v)| (k.clone(), cases(v) > 0)).collect();
    let want: BTreeMap<String, bool> = GROUPS.iter().map(|(k, c)| (k.to_string(), *c)).collect();
    assert_eq!(got, want);
    assert_eq!(f["ruleVersion"].as_u64(), Some(19));
    // The rules group keys its ten groups DL1 to DL10 and championRule,
    // rule version 17's signer rule over a delegate's key address, which
    // reads state: chain-exec's delegates_spec_vectors runs its cases
    // (`the_champion_rule`).
    let rules: Vec<&String> = f["rules"].as_object().unwrap().keys().collect();
    let dl: Vec<String> = (1..=10).map(|i| format!("DL{i}")).chain(["championRule".to_string()]).collect();
    let mut sorted: Vec<&String> = dl.iter().collect();
    sorted.sort();
    assert_eq!(rules, sorted);
}

/// The networks are the first chain's and the devnet's; every key is
/// keccak256 of its label, every contract wallet the last 20 bytes of
/// keccak256 of its label, and R a fixed pattern.
#[test]
fn the_parties_from_their_labels() {
    let f = file();
    assert_eq!(b32(&f["networkId"]), NETWORK_ID_CHAIN_1);
    assert_eq!(b32(&f["devnetNetworkId"]), network_id_p28_devnet());
    let pt = &f["parties"];
    let keys: [(&str, &[u8]); 6] = [
        ("D", b"P61 delegates delegate D"),
        ("E", b"P61 delegates delegate E"),
        ("K", b"P61 delegates key wallet K"),
        ("T", b"P61 delegates stranger T"),
        ("SP", b"P61 delegates sponsor SP"),
        ("Z", b"P61 delegates champion's wallet Z"),
    ];
    for (name, label) in keys {
        assert_eq!(Wallet::from_seed(label).address(), a20(&pt[name]), "{name}");
    }
    assert_eq!(contract(b"P61 delegates contract wallet W"), a20(&pt["W"]));
    assert_eq!(contract(b"P61 delegates contract wallet X"), a20(&pt["X"]));
    assert_eq!(a20(&pt["R"]), [0xe1; 20]);
    assert_eq!(b32(&pt["p"]), keccak256(b"P61 delegates identity p"));
    assert_eq!(b32(&pt["S"]), keccak256(b"P61 delegates shared account S"));
    // 2026-12-16 00:00 UTC and three hours, the vectors' block time.
    assert_eq!(pt["blockTime"].as_u64(), Some(TAU));
}

/// The vectors' block time, 2026-12-16 00:00 UTC and three hours.
const TAU: u64 = 1_797_379_200_000 + 3 * 3_600_000;

/// The record's size, as the record and the prices give it.
#[test]
fn the_records_size() {
    let f = file();
    assert_eq!(f["record"]["bytes"].as_u64(), Some(wd::RECORD_BYTES));
    assert_eq!(f["prices"]["recordBytes"].as_u64(), Some(wd::RECORD_BYTES));
    assert_eq!(s(&f["record"]["family"]), "0x012A");
}

/// Rule version 18's rule set as the approvals' vectors compose it: the
/// champions' preview, co-signing, and the approvals with the gate open.
fn rules18() -> Rules {
    let r = Rules::champions_preview(NETWORK_ID_CHAIN_1);
    let r = cosign::opened(Rules { version: cosign::FROM_RULE_VERSION, ..r }, cosign::FROM_RULE_VERSION);
    ap::opened(Rules { version: ap::RULE_VERSION, ..r }, APPROVALS_CONTRACT)
}

/// Rule version 19's joint schedule with the vector's approvalsContract.
fn rules19(contract: [u8; 20]) -> Rules {
    // The real row opens delegate operations with the other Rule 19
    // actions. An ad hoc set of operations must not select the schema.
    let mut rules = Rules::v1(NETWORK_ID_CHAIN_1);
    for version in 1..=wd::RULE_VERSION {
        rules.version = version;
        rules.define(chain_tx::versions::definition(version).unwrap());
        if version > 1 {
            rules.apply_params(&chain_tx::versions::entry_params(version).unwrap()).unwrap();
        }
    }
    rules.approvals_contract = contract;
    assert!(rules.joint_19());
    rules
}

fn delegate(bytes: &[u8]) -> SignedTx {
    // The active chain must supply this schema. The same bytes must
    // still fail in the unbound decoder and under the preceding row.
    let unknown = Reject::new(chain_tx::codes::UNKNOWN_OP);
    assert_eq!(SignedTx::decode(bytes), Err(unknown));
    assert_eq!(SignedTx::decode_admitted(bytes, &rules18()), Err(unknown));
    let bound = SignedTx::decode_admitted(bytes, &rules19(APPROVALS_CONTRACT)).unwrap();
    assert!(wd::OPS.contains(&bound.op_type));
    assert_eq!(bound.encode().unwrap(), bytes);
    bound
}

/// The reference's header: rule version `rule_version`, a window around
/// the block time, fee mode 3, the only one the rule sets take, a fee cap
/// of one token, nonce 0.
fn header(rule_version: u32, key_type: u8, key_id: B32, principal: B32) -> TxHeader {
    TxHeader {
        rule_version,
        principal,
        key_type,
        key_id,
        not_before: TAU - 600_000,
        expires_at: TAU + 3_600_000,
        fee_mode: 3,
        max_fee: 1_000_000_000_000_000_000,
        ..TxHeader::default()
    }
}

/// The reference's transfer: one token of $fake6529 to R's address.
fn transfer(pt: &Json, h: TxHeader, signatures: Vec<SigEntry>) -> SignedTx {
    let body = Op::BalanceTransfer(BalanceTransfer {
        asset_id: asset_fake6529(),
        amount: 1_000_000_000_000_000_000,
        recipient_kind: 2,
        recipient: address_word(&a20(&pt["R"])),
        memo: ZERO32,
    });
    let (op_type, op_version, body) = (body.code(), body.version(), body.to_value());
    SignedTx { network_id: NETWORK_ID_CHAIN_1, header: h, op_type, op_version, body, signatures }
}

/// A keyType-24 entry of `role` for `wallet`, its signature 65 bytes of
/// ones: step 5 reads its form alone. Entry 0 carries no proof, a later
/// entry the wallet's address.
fn e24(role: u8, wallet: Option<[u8; 20]>) -> SigEntry {
    let proof = wallet.map(|w| w.to_vec()).unwrap_or_default();
    SigEntry { role, key_type: KEY_TYPE_DELEGATE, sig: vec![1; 65], proof }
}

/// W's transfer with a keyType-24 entry 0.
fn by_delegate(pt: &Json, rule_version: u32) -> SignedTx {
    let h = header(rule_version, KEY_TYPE_DELEGATE, address_word(&a20(&pt["W"])), ZERO32);
    transfer(pt, h, vec![e24(0, None)])
}

/// K's transfer for p with a keyType-1 entry 0 and W's keyType-24
/// co-signer.
fn cosigned(pt: &Json, rule_version: u32) -> SignedTx {
    let h = header(rule_version, 1, address_word(&a20(&pt["K"])), b32(&pt["p"]));
    let e1 = SigEntry { role: 0, key_type: 1, sig: vec![1; 65], proof: Vec::new() };
    transfer(pt, h, vec![e1, e24(2, Some(a20(&pt["W"])))])
}

/// Step 5's header rows, then the signature list's rules.
fn step5(t: &SignedTx, r: &Rules) -> Result<(), Reject> {
    check_header(t, r).and_then(|()| check_signature_list(t, r))
}

/// A case's code and detail word as a result.
fn want(c: &Json) -> Result<(), Reject> {
    let code = u16::from_str_radix(s(&c["code"]).trim_start_matches("0x"), 16).unwrap();
    let detail = u32::from_str_radix(s(&c["detail"]).trim_start_matches("0x"), 16).unwrap();
    match code {
        0 => Ok(()),
        _ => Err(Reject { code, detail }),
    }
}

/// The gate's cases that need keyType 24's signature or the record, which
/// this file doesn't run.
const GATE_NOT_HERE: [&str; 8] = [
    "keyType 24, entry 0, while the Ethereum input is frozen",
    "keyType 24, a co-signer, while it is frozen",
    "and when it is no longer frozen: the record counts again",
    "past approvalFactsUntil: a proof of W's approval of a new appointment, against a head at the bound",
    "so the new appointment has no approval on record",
    "the delegate W has still signs for it",
    "until it renounces",
    "after which nothing signs for W while that lasts",
];

/// The appointment's bytes, as the file gives them: W's first, D, signed by
/// approval in lane 15.
fn appointment_bytes(f: &Json) -> Vec<u8> {
    b(&f["appointment"]["first"]["signedTx"])
}

/// D's renounce for W, as the file gives it (DL7's first entry).
fn renounce_bytes(f: &Json) -> Vec<u8> {
    let first = &f["rules"]["DL7"][0];
    assert_eq!(s(&first["case"]), "the renounce on the wire");
    b(&first["tx"]["signedTx"])
}

/// Step 1 as admission runs it (`SignedTx::decode_admitted`): the result
/// alone.
fn step1(bytes: &[u8], r: &Rules) -> Result<(), Reject> {
    SignedTx::decode_admitted(bytes, r).map(|_| ())
}

/// The gate at steps 1 and 5. Under rule version 18, with the definition
/// before the delegates' and with their flag below their rule version, step
/// 1 refuses the two operations before dispatch. Key type 24 fails 0x0204 at
/// header field 3 as entry 0 and 0x010F, its item, as a co-signer. Under
/// rule version 19 step 1 takes both, with the gate open or closed. While
/// approvalsContract is zero keyType 24 fails as under rule version 18, and
/// the appointment, signed by approval, fails 0x0204 with keyType 3. Every
/// other case of the group is `GATE_NOT_HERE`.
#[test]
fn the_gate_at_steps_1_and_5() {
    let f = file();
    let pt = &f["parties"];
    let below = [rules18(), Rules { version: ap::RULE_VERSION, ..rules19(APPROVALS_CONTRACT) }];
    assert!(!below[0].wallet_delegates && below[1].wallet_delegates && !below[1].wallet_delegates());
    let closed = [rules19([0; 20])];
    assert!(closed[0].wallet_delegates() && !wd::signs(&closed[0]) && wd::signs(&rules19(APPROVALS_CONTRACT)));
    let at19 = [rules19(APPROVALS_CONTRACT), rules19([0; 20])];
    let (rv18, rv19) = (ap::RULE_VERSION, wd::RULE_VERSION);
    let (set, renounce) = (appointment_bytes(&f), renounce_bytes(&f));
    let first = delegate(&set);
    let mut ran = 0;
    for c in f["gate"].as_array().unwrap() {
        let name = s(&c["case"]);
        let (sets, bytes) = match name {
            "WALLET_DELEGATE_SET under rule version 18: step 1" => (&below[..], &set),
            "WALLET_DELEGATE_SET under rule version 19: step 1" => (&at19[..], &set),
            "WALLET_DELEGATE_RENOUNCE under rule version 18: step 1" => (&below[..], &renounce),
            "WALLET_DELEGATE_RENOUNCE under rule version 19: step 1" => (&at19[..], &renounce),
            _ => {
                let (sets, t) = match name {
                    "keyType 24, entry 0, under rule version 18" => (&below[..], by_delegate(pt, rv18)),
                    "keyType 24, a co-signer, under rule version 18" => (&below[..], cosigned(pt, rv18)),
                    "keyType 24, entry 0, while approvalsContract is zero" => (&closed[..], by_delegate(pt, rv19)),
                    "keyType 24, a co-signer, while approvalsContract is zero" => (&closed[..], cosigned(pt, rv19)),
                    "the appointment while approvalsContract is zero" => (&closed[..], first.clone()),
                    _ => {
                        assert!(GATE_NOT_HERE.contains(&name), "a gate case this file doesn't know: {name}");
                        continue;
                    }
                };
                for r in sets {
                    assert_eq!(step5(&t, r), want(c), "{name}, rule version {}", r.version);
                }
                ran += 1;
                continue;
            }
        };
        for r in sets {
            // The vectors exercise the version gate on a known delegate
            // operation. Production now keeps that schema out of the wire
            // registry altogether until the matching joint row is active.
            let tx = delegate(bytes);
            let gate = ap::runs(r, tx.op_type, tx.op_version)
                .then_some(())
                .ok_or(Reject::new(chain_tx::codes::UNKNOWN_VERSION));
            assert_eq!(gate, want(c), "{name}, rule version {}", r.version);
            if r.version == rv18 {
                assert_eq!(step1(bytes, r), Err(Reject::new(chain_tx::codes::UNKNOWN_OP)), "{name}");
            } else {
                assert_eq!(step1(bytes, r), want(c), "{name}, rule version {}", r.version);
            }
        }
        ran += 1;
    }
    assert_eq!(ran, 9, "the gate's cases at steps 1 and 5");
}

fn b(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap_or_else(|| panic!("not hex: {j}"))
}

fn n(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a number: {j}"))
}

fn u8_of(j: &Json) -> u8 {
    u8::try_from(n(j)).unwrap()
}

fn sig_entry(e: &Json) -> SigEntry {
    SigEntry { role: u8_of(&e["role"]), key_type: u8_of(&e["keyType"]), sig: b(&e["sig"]), proof: b(&e["proof"]) }
}

fn sigs(j: &Json) -> Vec<SigEntry> {
    j.as_array().unwrap().iter().map(sig_entry).collect()
}

/// A signer list as the file writes it: each entry's role, key type and
/// address, a role-8 entry's wallet, and a keyType-24 entry's key address.
fn signers(j: &Json) -> Vec<ListEntry> {
    let entry = |e: &Json| ListEntry {
        wallet: e.get("wallet").map(a20),
        key: e.get("keyAddress").map(a20),
        ..ListEntry::new(u8_of(&e["role"]), u8_of(&e["keyType"]), a20(&e["address"]))
    };
    j.as_array().unwrap().iter().map(entry).collect()
}

/// signersHash's preimage: each entry's role, key type and address word,
/// a role-8 entry's wallet word after them. A keyType-24 entry's address
/// is its wallet's, and its key address is in none of it.
fn encoded(list: &[ListEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in list {
        out.extend_from_slice(&[e.role, e.key_type]);
        out.extend_from_slice(&address_word(&e.address));
        if let Some(w) = &e.wallet {
            out.extend_from_slice(&address_word(w));
        }
    }
    out
}

/// WalletDelegateSign's encoding and type hash, and a later entry's
/// message on the first chain and the devnet in roles 2, 4 and 5: the
/// domain separator, the struct hash and m, six messages, none the txId.
#[test]
fn the_types() {
    let f = file();
    let t = &f["types"];
    let sign = &t["types"]["WalletDelegateSign"];
    assert_eq!(s(&sign["encodeType"]), wd::SIGN_ENCODE_TYPE);
    assert_eq!(b32(&sign["typeHash"]), wd::SIGN_TYPE_HASH);
    assert_eq!(wd::sign_type_hash(), wd::SIGN_TYPE_HASH);
    let later = t["laterEntry"].as_array().unwrap();
    let mut ms = Vec::new();
    for c in later {
        let nid = match s(&c["network"]) {
            "the first chain" => NETWORK_ID_CHAIN_1,
            "the devnet" => network_id_p28_devnet(),
            other => panic!("a network the file doesn't name: {other}"),
        };
        let (tx_id, role, w) = (b32(&c["txId"]), u8_of(&c["role"]), a20(&c["wallet"]));
        assert!(wd::LATER_ROLES.contains(&role));
        assert_eq!(chain_tx::envelope::domain_separator(&nid), b32(&c["domainSeparator"]));
        assert_eq!(wd::sign_struct_hash(&tx_id, role, &w), b32(&c["hashStruct"]));
        let m = wd::later_message(&tx_id, role, &w, &nid);
        assert_eq!(m, b32(&c["m"]), "{} in role {role}", s(&c["network"]));
        assert_ne!(m, tx_id);
        ms.push(m);
    }
    ms.sort();
    ms.dedup();
    assert_eq!(ms.len(), later.len(), "each network and role its own message");
}

/// The later entries' transactions the file gives in full.
const LATER: [&str; 4] = ["sharedAccountCosigner", "besideAnApprovalCosigner", "joinByDelegate", "joinByApproval"];

/// Each from its bytes: canonical, with its txId and its list, and
/// admitted to step 6 under rule version 19. Step 8's first pass finds the
/// file's signers, a delegate's entry by its wallet W with D's key address
/// beside it. With a keyType-3 entry in the list, the file's signersHash,
/// approval id and changeId are over them. The third pass hands on each
/// delegate's key address by its list index. A later entry's message is
/// the file's.
#[test]
fn the_later_entries_from_their_bytes() {
    let f = file();
    let r = rules19(APPROVALS_CONTRACT);
    let w = a20(&f["parties"]["W"]);
    for name in LATER {
        let v = &f["laterEntries"][name];
        let bytes = b(&v["signedTx"]);
        let t = SignedTx::decode(&bytes).unwrap();
        assert_eq!(t.encode().unwrap(), bytes, "{name}: the bytes are canonical");
        assert_eq!(u64::try_from(bytes.len()).unwrap(), n(&v["size"]), "{name}");
        assert_eq!(t.tx_id().unwrap(), b32(&v["txId"]), "{name}");
        assert_eq!(t.signatures, sigs(&v["signatures"]), "{name}");
        assert_eq!(keccak256(&t.signatures_ce()), b32(&v["sigsHash"]), "{name}");
        let a = admit(&bytes, &r).unwrap_or_else(|e| panic!("{name}: refused before step 7: {e:?}"));
        let listed = list_addresses(&a, WalletPolicy::Absent, &Native).unwrap();
        assert_eq!(listed, signers(&v["signers"]), "{name}: step 8's first pass");
        if let Some(sh) = v.get("signersHash") {
            assert_eq!(encoded(&listed), b(&v["signersEncoded"]), "{name}");
            assert_eq!(ap::signers_hash(&listed), b32(sh), "{name}");
            let id = ap::approval_id(&a.tx_id, &b32(sh));
            assert_eq!(id, b32(&v["approvalId"]), "{name}");
            assert_eq!(ap::change_id(ap::kind::TRANSACTION, &id), b32(&v["changeId"]), "{name}");
        }
        let rec = chain_tx::envelope::verify_signature_under(&a, None, WalletPolicy::Absent, &r, &Native).unwrap();
        let keyed = |(i, e): (usize, &ListEntry)| e.key.map(|d| (i, d));
        let keys: Vec<(usize, [u8; 20])> = listed.iter().enumerate().filter_map(keyed).collect();
        assert_eq!(rec.delegate_keys(), keys.as_slice(), "{name}: the key addresses step 8 hands on");
        if let Some(m) = v.get("m") {
            let role = t.signatures[1].role;
            assert_eq!(wd::later_message(&a.tx_id, role, &w, &t.network_id), b32(m), "{name}");
        }
    }
}

/// IDENTITY_JOIN by W's delegate passes step 5; with the body naming X
/// instead, step 5 holds the joiner's proof to the body's wallet: 0x010F,
/// entry 2. chain-exec runs step 8 of the first.
#[test]
fn a_joiners_proof_is_the_bodys_wallet() {
    let f = file();
    let v = &f["laterEntries"]["joinByDelegate"];
    let t = SignedTx::decode(&b(&v["signedTx"])).unwrap();
    let x = a20(&f["parties"]["X"]);
    let r = rules19(APPROVALS_CONTRACT);
    let mut ran = 0;
    for c in v["cases"].as_array().unwrap() {
        let name = s(&c["case"]);
        let t = match name {
            "W joins p by its delegate's signature" => t.clone(),
            "the joiner's proof is not the body's wallet" => {
                SignedTx { body: Op::IdentityJoin(IdentityJoin { wallet: x }).to_value(), ..t.clone() }
            }
            other => panic!("a joinByDelegate case this file doesn't know: {other}"),
        };
        assert_eq!(step5(&t, &r), want(c), "{name}");
        ran += 1;
    }
    assert!(ran > 0);
}

/// A merge's entry by W's delegate: m over WalletDelegateSign in role 5,
/// D's signature over it recovers D, and signersHash covers (5, 24, W).
#[test]
fn a_merges_entry() {
    let f = file();
    let v = &f["laterEntries"]["mergeEntry"];
    let (tx_id, w, role) = (b32(&v["txId"]), a20(&v["wallet"]), u8_of(&v["role"]));
    let m = wd::later_message(&tx_id, role, &w, &NETWORK_ID_CHAIN_1);
    assert_eq!(m, b32(&v["m"]));
    let sig: [u8; 65] = b(&v["sig"]).try_into().unwrap();
    assert_eq!(recover_secp256k1(&m, &sig).unwrap(), a20(&v["keyAddress"]));
    assert_eq!(a20(&v["keyAddress"]), a20(&f["parties"]["D"]));
    assert_eq!(encoded(&[ListEntry::new(role, KEY_TYPE_DELEGATE, w)]), b(&v["signersEncoded"]));
}

/// D's co-signature for W, presented as D's own keyType-1 co-signature,
/// recovers another address over the txId: a delegate's signature is
/// never the key's own.
#[test]
fn a_delegates_signature_is_not_its_keys_own() {
    let f = file();
    let v = &f["laterEntries"]["sharedAccountCosigner"];
    let good = &v["signatures"][1];
    assert_eq!(u8_of(&good["keyType"]), KEY_TYPE_DELEGATE);
    let sig: [u8; 65] = b(&good["sig"]).try_into().unwrap();
    let swapped = f["attacks"]["swappedEntries"].as_array().unwrap();
    let c = swapped.iter().find(|c| c.get("recovered").is_some()).unwrap();
    let got = recover_secp256k1(&b32(&v["txId"]), &sig).unwrap();
    assert_eq!(got, a20(&c["recovered"]));
    assert_eq!(c["isD"].as_bool(), Some(false));
    assert_ne!(got, a20(&f["parties"]["D"]));
}

/// The operations DL1's form cases name.
const DL1_OPS: [(&str, u16); 15] = [
    ("BALANCE_TRANSFER", code::BALANCE_TRANSFER),
    ("PENDING_CLAIM", code::PENDING_CLAIM),
    ("IDENTITY_EXIT", code::IDENTITY_EXIT),
    ("IDENTITY_CREATE", code::IDENTITY_CREATE),
    ("DELEGATION_SET", code::DELEGATION_SET),
    ("DELEGATION_REVOKE", code::DELEGATION_REVOKE),
    ("DELEGATION_RENOUNCE", code::DELEGATION_RENOUNCE),
    ("PROVIDER_REGISTER", code::PROVIDER_REGISTER),
    ("PROFILE_REPLACE", code::PROFILE_REPLACE),
    ("CAPABILITY_GRANT", code::CAPABILITY_GRANT),
    ("PROFILE_STATEMENT_SET", code::PROFILE_STATEMENT_SET),
    ("NONCE_SKIP", code::NONCE_SKIP),
    ("POLICY_SET", code::POLICY_SET),
    ("RECOVERY_START", code::RECOVERY_START),
    ("POLICY_CANCEL", code::POLICY_CANCEL),
];

/// DL1's cases this file doesn't run: BATCH_TRANSFER, which this chain's
/// code has no operation for yet, and the cases that need the record,
/// which chain-exec runs.
const DL1_NOT_HERE: [&str; 8] = [
    "entry 0 of keyType 24, principal zero: BATCH_TRANSFER",
    "entry 0 of keyType 3, principal zero: BATCH_TRANSFER",
    "W's own address account: admitted",
    "the identity W is bound to: admitted",
    "a co-signer under a key wallet's own rules, principal zero",
    "a key that is not the delegate signs for W",
    "the delegate of W signs for X, which has none",
    "a signature that does not recover: keyType 1's code, the entry's item",
];

/// DL1 at step 5, the delegate being the wallet. Entry 0 of keyType 24,
/// and of keyType 3, stands on each operation a wallet signs, at principal
/// zero and for an identity; no exception's operation is among them. The
/// delegate signs a wallet-only operation. The same from a session key
/// fails 0x020D at header field 3.
#[test]
fn dl1_at_step_5() {
    let f = file();
    let pt = &f["parties"];
    let (w, k, p) = (a20(&pt["W"]), a20(&pt["K"]), b32(&pt["p"]));
    let r = rules19(APPROVALS_CONTRACT);
    let form = |key_type: u8, key_id: [u8; 20], principal: B32, op_type: u16, sig: Vec<u8>| {
        let h = header(wd::RULE_VERSION, key_type, address_word(&key_id), principal);
        let signatures = vec![SigEntry { role: 0, key_type, sig, proof: Vec::new() }];
        let body = Value::Struct(Vec::new());
        SignedTx { network_id: NETWORK_ID_CHAIN_1, header: h, op_type, op_version: 1, body, signatures }
    };
    let (mut ran, mut not_here) = (0, 0);
    for c in f["rules"]["DL1"].as_array().unwrap() {
        let name = s(&c["case"]);
        let t = match name.split_once(": ") {
            _ if DL1_NOT_HERE.contains(&name) => {
                not_here += 1;
                continue;
            }
            Some(("a wallet-only operation, DELEGATION_SET", _)) => {
                form(KEY_TYPE_DELEGATE, w, ZERO32, code::DELEGATION_SET, vec![1; 65])
            }
            None if name == "the same from a session key" => {
                let mut t = form(1, k, p, code::DELEGATION_SET, vec![1; 65]);
                t.header.auth_ref = keccak256(b"a grant");
                t
            }
            Some((head, op)) if head.starts_with("entry 0 of keyType ") => {
                let known = DL1_OPS.iter().find(|(x, _)| *x == op);
                let op_type = known.map(|(_, x)| *x).unwrap_or_else(|| panic!("an operation DL1_OPS lacks: {op}"));
                let principal = if head.ends_with("principal zero") { ZERO32 } else { p };
                if head.contains("keyType 24") {
                    form(KEY_TYPE_DELEGATE, w, principal, op_type, vec![1; 65])
                } else {
                    form(ap::KEY_TYPE_CONTRACT, w, principal, op_type, Vec::new())
                }
            }
            _ => panic!("a DL1 case this file doesn't know: {name}"),
        };
        assert_eq!(step5(&t, &r), want(c), "{name}");
        ran += 1;
    }
    assert!(ran > 0);
    assert_eq!(not_here, DL1_NOT_HERE.len(), "each case not run here is in the file");
}

/// A header as the file writes it.
fn file_header(j: &Json) -> TxHeader {
    TxHeader {
        rule_version: u32::try_from(n(&j["ruleVersion"])).unwrap(),
        principal: b32(&j["principal"]),
        key_type: u8_of(&j["keyType"]),
        key_id: b32(&j["keyId"]),
        auth_ref: b32(&j["authRef"]),
        nonce_lane: u32::try_from(n(&j["nonceLane"])).unwrap(),
        nonce: n(&j["nonce"]),
        not_before: n(&j["notBefore"]),
        expires_at: n(&j["expiresAt"]),
        eth_ref_number: n(&j["ethRefNumber"]),
        eth_ref_hash: b32(&j["ethRefHash"]),
        fee_mode: u8_of(&j["feeMode"]),
        sponsor_ref: b32(&j["sponsorRef"]),
        max_fee: u128::from(n(&j["maxFee"])),
        max_work: n(&j["maxWork"]),
        tip_per_ru: u128::from(n(&j["tipPerRU"])),
    }
}

/// The type's encoding and hash, the header, its hash and the payload
/// hash, the txId, the CE body, the list and its hash, the bytes and the
/// size a transaction of the file gives, from its decoded bytes `t`.
fn the_hashes(v: &Json, t: &SignedTx, primary: &str) {
    assert_eq!(registry().encode_type(primary), s(&v["encodeType"]), "{primary}");
    assert_eq!(registry().type_hash(primary), b32(&v["typeHash"]), "{primary}");
    assert_eq!(t.header, file_header(&v["header"]), "{primary}");
    assert_eq!(t.header.hash_struct(), b32(&v["headerHash"]), "{primary}");
    assert_eq!(t.payload_hash().unwrap(), b32(&v["payloadHash"]), "{primary}");
    assert_eq!(t.tx_id().unwrap(), b32(&v["txId"]), "{primary}");
    assert_eq!(t.body_bytes().unwrap(), b(&v["ceBody"]), "{primary}");
    assert_eq!(t.signatures, sigs(&v["signatures"]), "{primary}");
    assert_eq!(keccak256(&t.signatures_ce()), b32(&v["sigsHash"]), "{primary}");
    let bytes = b(&v["signedTx"]);
    assert_eq!(t.encode().unwrap(), bytes, "{primary}: the bytes are canonical");
    assert_eq!(u64::try_from(bytes.len()).unwrap(), n(&v["size"]), "{primary}");
    assert_eq!(t.network_id, NETWORK_ID_CHAIN_1, "{primary}");
}

/// W's appointment of D, its replacement by E in fee mode 2 and D's
/// renounce for W, from their bytes. Each is canonical, with its hashes,
/// and admitted to step 6 under rule version 19; step 8's first pass finds
/// the file's signers. The appointments are W's keyType-3 entry 0 in lane
/// 15, the replacement's list W's entry and the sponsor's, each with the
/// file's signersHash, approval id, changeId and the contract's calldata.
/// The renounce is D's keyType-1 entry 0 for W at principal zero. Where the
/// file gives the least maxWork step 9 takes, it is step 9's bound and the
/// header's maxWork.
#[test]
fn the_two_operations_from_their_bytes() {
    let f = file();
    let pt = &f["parties"];
    let (w, d, e, sp) = (a20(&pt["W"]), a20(&pt["D"]), a20(&pt["E"]), a20(&pt["SP"]));
    let r = rules19(APPROVALS_CONTRACT);
    let set = |delegate: [u8; 20]| Op::WalletDelegateSet(WalletDelegateSet { delegate });
    let renounce = Op::WalletDelegateRenounce(WalletDelegateRenounce { wallet: w });
    let wire = [
        (&f["appointment"]["first"], "WalletDelegateSet", set(d), 0),
        (&f["appointment"]["replacementWithSponsor"], "WalletDelegateSet", set(e), 1),
        (&f["rules"]["DL7"][0]["tx"], "WalletDelegateRenounce", renounce, 0),
    ];
    for (v, primary, op, nonce) in wire {
        let bytes = b(&v["signedTx"]);
        let t = delegate(&bytes);
        the_hashes(v, &t, primary);
        assert_eq!((t.op_type, t.op_version), (op.code(), 1), "{primary}");
        assert!(s(&v["op"]).starts_with(&format!("0x{:04X} ", op.code())), "{primary}");
        assert_eq!(Op::from_value(t.op_type, &t.body), Some(op), "{primary}");
        let h = &t.header;
        assert_eq!((h.principal, h.nonce), (ZERO32, nonce), "{primary}");
        let a = admit(&bytes, &r).unwrap_or_else(|x| panic!("{primary}: refused before step 7: {x:?}"));
        let listed = list_addresses(&a, WalletPolicy::Absent, &Native).unwrap();
        assert_eq!(listed, signers(&v["signers"]), "{primary}: step 8's first pass");
        if let Some(sh) = v.get("signersHash") {
            let sh = b32(sh);
            assert_eq!((h.key_type, h.key_id, h.nonce_lane), (ap::KEY_TYPE_CONTRACT, address_word(&w), 15));
            assert_eq!(encoded(&listed), b(&v["signersEncoded"]), "{primary}");
            assert_eq!(ap::signers_hash(&listed), sh, "{primary}");
            let id = ap::approval_id(&a.tx_id, &sh);
            assert_eq!(id, b32(&v["approvalId"]), "{primary}");
            assert_eq!(ap::change_id(ap::kind::TRANSACTION, &id), b32(&v["changeId"]), "{primary}");
            let call = [&ap::SELECTOR_APPROVE_TRANSACTION[..], &t.network_id[..], &a.tx_id[..], &sh[..]].concat();
            assert_eq!(call, b(&v["calldata"]), "{primary}");
        } else {
            assert_eq!((h.key_type, h.key_id, h.nonce_lane), (1, address_word(&d), 0));
        }
        if let Some(least) = v.get("leastMaxWork") {
            let most = work::Stored::most(&r);
            let bound = work::admission_bound_for_header(&a.op, &t.signatures, &r, false, &most, h);
            assert_eq!(bound, Some(n(least)), "{primary}: step 9's bound");
            assert_eq!(h.max_work, n(least), "{primary}: the header's");
        }
        if let Some(sig_work) = v.get("sigWork") {
            assert_eq!(work::sig_work(h.key_type), Some(n(sig_work)), "{primary}");
        }
    }
    let replacement = delegate(&b(&f["appointment"]["replacementWithSponsor"]["signedTx"]));
    assert_eq!((replacement.header.fee_mode, replacement.header.sponsor_ref), (2, address_word(&sp)));
}

/// W's transfer signed by its delegate D, from its bytes: keyType 24 with
/// W's word as keyId, in lane 0 at principal zero; its hashes; admitted to
/// step 6, with W in the list and D's key address beside it; W's namespace,
/// (zero, W, lane 0). Its sigWork is keyType 1's and the delegate's reads;
/// the same transfer with a keyType-1 entry 0 is as long, and with W's
/// keyType-3 entry 0 65 bytes shorter.
#[test]
fn the_delegates_transfer_from_its_bytes() {
    let f = file();
    let v = &f["delegateTransfer"];
    let pt = &f["parties"];
    let w = a20(&pt["W"]);
    let r = rules19(APPROVALS_CONTRACT);
    let bytes = b(&v["signedTx"]);
    let t = SignedTx::decode(&bytes).unwrap();
    the_hashes(v, &t, "BalanceTransfer");
    let h = &t.header;
    assert_eq!((h.key_type, h.key_id, h.principal, h.nonce_lane), (KEY_TYPE_DELEGATE, address_word(&w), ZERO32, 0));
    assert_eq!((t.op_type, t.op_version), (code::BALANCE_TRANSFER, 1));
    assert!(s(&v["op"]).starts_with("0x0901 "));
    assert_eq!(t.body, transfer(pt, h.clone(), Vec::new()).body, "the reference's transfer");
    let a = admit(&bytes, &r).unwrap_or_else(|x| panic!("refused before step 7: {x:?}"));
    let listed = list_addresses(&a, WalletPolicy::Absent, &Native).unwrap();
    assert_eq!(listed, signers(&v["signers"]), "step 8's first pass");
    assert_eq!(chain_tx::hash::word_address(&h.key_id), Some(a20(&v["signingWallet"])));
    let ns = v["nonceNamespace"].as_array().unwrap();
    let lane = u32::try_from(n(&ns[2])).unwrap();
    assert_eq!(a.nonce_namespace(false), (b32(&ns[0]), b32(&ns[1]), lane));
    assert_eq!(work::sig_work(KEY_TYPE_DELEGATE), Some(n(&v["sigWork"])));
    assert_eq!(wd::SIG_WORK, n(&v["sigWork"]));
    assert_eq!(work::sig_work(1), Some(n(&v["sigWorkOfAKey"])));
    let entry0 = |key_type: u8, sig: Vec<u8>| {
        let header = TxHeader { key_type, ..h.clone() };
        SignedTx { header, signatures: vec![SigEntry { role: 0, key_type, sig, proof: Vec::new() }], ..t.clone() }
    };
    let size = |x: SignedTx| u64::try_from(x.encode().unwrap().len()).unwrap();
    assert_eq!(size(entry0(1, vec![0; 65])), n(&v["sizeWithKeyEntry"]));
    assert_eq!(size(entry0(ap::KEY_TYPE_CONTRACT, Vec::new())), n(&v["sizeWithApprovalEntry"]));
}

/// The two operations' types and their bodies', as the registry encodes
/// them; and each body the file gives: its CE bytes and its hashStruct,
/// which is the payload hash of a transaction that carries it.
#[test]
fn the_two_operations_types_and_bodies() {
    let f = file();
    let types = &f["types"];
    let names = ["WalletDelegateSet", "WalletDelegateSetBody", "WalletDelegateRenounce", "WalletDelegateRenounceBody"];
    for name in names {
        let ty = &types["types"][name];
        assert_eq!(registry().encode_type(name), s(&ty["encodeType"]), "{name}");
        assert_eq!(registry().type_hash(name), b32(&ty["typeHash"]), "{name}");
    }
    let set = delegate(&appointment_bytes(&f));
    let renounce = delegate(&renounce_bytes(&f));
    let mut ran = 0;
    for c in types["bodies"].as_array().unwrap() {
        let (ty, body) = (s(&c["type"]), &c["body"]);
        let t = match ty {
            "WalletDelegateSetBody" => {
                let op = Op::WalletDelegateSet(WalletDelegateSet { delegate: a20(&body["delegate"]) });
                SignedTx { body: op.to_value(), ..set.clone() }
            }
            "WalletDelegateRenounceBody" => {
                let op = Op::WalletDelegateRenounce(WalletDelegateRenounce { wallet: a20(&body["wallet"]) });
                SignedTx { body: op.to_value(), ..renounce.clone() }
            }
            other => panic!("a body type this file doesn't know: {other}"),
        };
        assert_eq!(registry().hash_struct(ty, &t.body).unwrap(), b32(&c["hashStruct"]), "{ty}");
        assert_eq!(t.payload_hash().unwrap(), b32(&c["hashStruct"]), "{ty}");
        assert_eq!(t.body_bytes().unwrap(), b(&c["ce"]), "{ty}");
        ran += 1;
    }
    assert!(ran > 0);
}

/// The two operations' prices: each one's opWork, the envelope's, the
/// record priced present and PROFILE_REPLACE's compute; the sigWork of an
/// approval, of a delegate's entry and of a key's; the envelope's state
/// with each kind of entry 0; and the least maxWork step 9 takes for each,
/// the appointment's with the record's 126 bytes of state and the
/// renounce's with none of its own.
#[test]
fn the_prices() {
    let f = file();
    let p = &f["prices"];
    let r = rules19(APPROVALS_CONTRACT);
    assert_eq!(work::base_op_work_in(wd::WALLET_DELEGATE_SET, &r), Some(n(&p["setOpWork"])));
    assert_eq!(work::base_op_work_in(wd::WALLET_DELEGATE_RENOUNCE, &r), Some(n(&p["renounceOpWork"])));
    assert_eq!(wd::OP_WORK, n(&p["setOpWork"]));
    assert_eq!(work::sig_work(ap::KEY_TYPE_CONTRACT), Some(n(&p["sigWorkApproval"])));
    assert_eq!(work::sig_work(KEY_TYPE_DELEGATE), Some(n(&p["sigWorkDelegate"])));
    assert_eq!(work::sig_work(1), Some(n(&p["sigWorkKey"])));
    let entry0 = |key_type: u8| SigEntry { role: 0, key_type, sig: Vec::new(), proof: Vec::new() };
    assert_eq!(work::envelope_state_bytes(&[entry0(ap::KEY_TYPE_CONTRACT)]), n(&p["envelopeStateApproval"]));
    assert_eq!(work::envelope_state_bytes(&[entry0(KEY_TYPE_DELEGATE)]), n(&p["envelopeStateDelegate"]));
    let per_byte = u64::from(r.state_ru_per_byte);
    let set_state = n(&p["envelopeStateApproval"]) + n(&p["recordBytes"]);
    let set_least = n(&p["setOpWork"]) + n(&p["sigWorkApproval"]) + set_state * per_byte;
    assert_eq!(set_least, n(&p["setLeastMaxWork"]));
    let renounce_least = n(&p["renounceOpWork"]) + n(&p["sigWorkKey"]) + n(&p["envelopeStateDelegate"]) * per_byte;
    assert_eq!(renounce_least, n(&p["renounceLeastMaxWork"]));
    let most = work::Stored::most(&r);
    let least = [(appointment_bytes(&f), "setLeastMaxWork"), (renounce_bytes(&f), "renounceLeastMaxWork")];
    for (bytes, name) in least {
        let a = admit(&bytes, &r).unwrap();
        let bound = work::admission_bound_for_header(&a.op, &a.tx.signatures, &r, false, &most, &a.tx.header);
        assert_eq!(bound, Some(n(&p[name])), "{name}");
    }
}

/// Step 9's bound from rule version 19 counts a later entry's Receivable,
/// which the envelope writes where its signer has none
/// (`work::later_receivable_bytes`, the draft rules lines 35178-35200 at
/// the reference). The cases are the laterEntries group's
/// stateInTheBound. Each list is built as the reference builds it, a key's
/// entry 0 and the later entries the case names.
/// - "plain" is an identity with a policy, whose co-signers it names.
/// - "controlChange" is a control change of an identity with none:
///   IDENTITY_JOIN where the list holds a joiner, IDENTITY_REMOVE where not.
/// - "merge" is IDENTITY_MERGE.
///
/// Each case counts its bytes at rule version 19 and none at 18. It moves
/// the bound by them at stateRuPerByte, beside a flagged change's 133
/// bytes. laterEntryState gives the sizes: 90 for a key's entry and a
/// delegate's, 91 for a keyType-3 entry's own.
#[test]
fn the_later_entries_state() {
    let f = file();
    let sizes = &f["prices"]["laterEntryState"];
    assert_eq!(work::sponsor::RECEIVABLE, n(&sizes["key"]));
    assert_eq!(work::sponsor::RECEIVABLE, n(&sizes["delegate"]));
    assert_eq!(ap::RECEIVABLE_BYTES, n(&sizes["approval"]));
    let r = rules19(APPROVALS_CONTRACT);
    let without = Rules { wallet_delegates: false, ..r.clone() };
    let per_byte = u64::from(r.state_ru_per_byte);
    let w = a20(&f["parties"]["W"]);
    let e = |role: u8, key_type: u8| {
        let sig = if key_type == ap::KEY_TYPE_CONTRACT { Vec::new() } else { vec![0; 65] };
        let proof = if key_type == 1 { Vec::new() } else { w.to_vec() };
        SigEntry { role, key_type, sig, proof }
    };
    let (key, approval, delegate) = (1, ap::KEY_TYPE_CONTRACT, KEY_TYPE_DELEGATE);
    let named: [(&str, Vec<SigEntry>); 12] = [
        ("a policy's co-signer by key: proven", vec![e(2, key)]),
        ("a policy's co-signer by approval: proven", vec![e(2, approval)]),
        ("a policy's co-signer by its delegate: the delegate's", vec![e(2, delegate)]),
        ("IDENTITY_JOIN's joiner by key", vec![e(ROLE_JOINER, key)]),
        ("the joiner by approval: its own, with the flags byte", vec![e(ROLE_JOINER, approval)]),
        ("the joiner by its delegate", vec![e(ROLE_JOINER, delegate)]),
        ("a control change's co-signer by key: bound, not proven", vec![e(2, key)]),
        ("a control change's co-signer by approval", vec![e(2, approval)]),
        ("a control change's co-signer by its delegate", vec![e(2, delegate)]),
        ("a control change with 15 co-signers by key", vec![e(2, key); 15]),
        (
            "a join that is a control change: the joiner and 14 co-signers by key",
            std::iter::once(e(ROLE_JOINER, key)).chain(vec![e(2, key); 14]).collect(),
        ),
        (
            "a merge's later entries: none in the bound; 1.32's start state holds them",
            vec![e(5, key), e(5, delegate), e(5, approval)],
        ),
    ];
    let join = Op::IdentityJoin(IdentityJoin { wallet: w });
    let remove = Op::IdentityRemove(IdentityRemove { wallet: w });
    let merge = Op::IdentityMerge(IdentityMerge { from: [1; 32], keep_handle: 0, max_units: 0 });
    let mut ran = 0;
    for c in f["laterEntries"]["stateInTheBound"].as_array().unwrap() {
        let case = s(&c["case"]);
        let found = named.iter().find(|(name, _)| *name == case);
        let (_, later) = found.unwrap_or_else(|| panic!("a case unknown here: {case}"));
        let list: Vec<SigEntry> = std::iter::once(e(0, key)).chain(later.iter().cloned()).collect();
        let joins = later.iter().any(|x| x.role == ROLE_JOINER);
        let change = if joins { &join } else { &remove };
        let (op, has_policy) = match s(&c["operation"]) {
            "plain" => (change, true),
            "controlChange" => (change, false),
            "merge" => (&merge, false),
            other => panic!("{case}: an operation unknown here: {other}"),
        };
        let bytes = n(&c["bytes"]);
        assert_eq!(work::later_receivable_bytes(op, &list, &r, has_policy), bytes, "{case}");
        assert_eq!(work::later_receivable_bytes(op, &list, &rules18(), has_policy), 0, "{case}: rule version 18");
        let bound = |r: &Rules| {
            let most = work::Stored::most(r);
            work::admission_bound_by(op, &list, r, has_policy, &most, None).unwrap()
        };
        let flagged = work::control_flagged_bytes(op, &list, &r);
        assert_eq!(bound(&r) - bound(&without), (bytes + flagged) * per_byte, "{case}: the bound");
        ran += 1;
    }
    assert_eq!(ran, named.len());
}

/// 3.2's control floor at rule version 19 (the draft rules lines
/// 35248-35266). The worst control change is a
/// first policy of 16 members signed by entry 0 and 15 co-signers.
/// - By keys, rule version 18's count is 5,690,412 + 4,356 x
///   stateRuPerByte.
/// - Rule version 19 counts the 15 co-signers' Receivables
///   (`work::later_receivable_bytes`), 1,350 bytes more.
/// - The floor makes each of the 16 signers a delegate's entry, 7,400 RU
///   more each (`Rules::control_min_max_tx_work`).
/// - The caps on stateRuPerByte that each count sets: at maxTxWork
///   6,000,000, the rule versions' before 18, and at 6,150,000.
/// - The worst PROPOSAL_APPROVE with a delegate as its submitter is 7,400
///   above the floor 3.2 counts for a key's.
#[test]
fn the_control_floor() {
    let f = file();
    let p = &f["prices"];
    let r = rules19(APPROVALS_CONTRACT);
    let r18 = rules18();
    assert_eq!(r.max_tx_work, n(&p["maxTxWork"]));
    assert_eq!(ap::MAX_TX_WORK_ENTRY, n(&p["maxTxWork"]));
    let at = |r: &Rules, s: u32| Rules { state_ru_per_byte: s, ..r.clone() };
    let line = |j: &Json, s: u32| n(&j["fixed"]) + n(&j["perStateRu"]) * u64::from(s);
    let (rv11, rv19) = (&p["controlChangeByKeys"]["ruleVersion11"], &p["controlChangeByKeys"]["ruleVersion19"]);
    let floor = &p["controlFloor"];
    let key = |role: u8| SigEntry { role, key_type: 1, sig: vec![0; 65], proof: Vec::new() };
    let keys: Vec<SigEntry> = std::iter::once(key(0)).chain(vec![key(2); 15]).collect();
    let first = Op::PolicySet(Policy::from_rules(Vec::new(), Vec::new()));
    let receivables = work::later_receivable_bytes(&first, &keys, &r, false);
    assert_eq!(receivables, 15 * n(&p["laterEntryState"]["key"]));
    let by_keys = |s: u32| at(&r18, s).control_min_max_tx_work() + receivables * u64::from(s);
    for (s, name) in [(50, "at50"), (51, "at51")] {
        assert_eq!(at(&r18, s).control_min_max_tx_work(), n(&rv11[name]), "rule version 18's floor at {s}");
        assert_eq!(by_keys(s), n(&rv19[name]), "by keys at {s}");
        assert_eq!(at(&r, s).control_min_max_tx_work(), n(&floor[name]), "the floor at {s}");
        for j in [rv11, rv19, floor] {
            assert_eq!(line(j, s), n(&j[name]), "{s}");
        }
        let approve = &p["proposalApproveDelegateSubmitter"];
        let more = wd::SIG_WORK - work::SECP256K1_SIG_WORK;
        assert_eq!(at(&r, s).proposals_min_max_tx_work() + more, n(&approve[name]), "PROPOSAL_APPROVE at {s}");
        assert_eq!(line(approve, s), n(&approve[name]), "{s}");
    }
    // The most stateRuPerByte at which each count stays within maxTxWork.
    let cap = |count: &dyn Fn(u32) -> u64, most: u64| (0..1_000u32).take_while(|s| count(*s) <= most).last().unwrap();
    let caps = &p["stateRuPerByteCap"];
    let rv18_count = |s: u32| at(&r18, s).control_min_max_tx_work();
    let this_floor = |s: u32| at(&r, s).control_min_max_tx_work();
    assert_eq!(u64::from(cap(&rv18_count, 6_000_000)), n(&caps["ruleVersion11CountAt6000000"]));
    assert_eq!(u64::from(cap(&by_keys, 6_000_000)), n(&caps["byKeysCountedAt6000000"]));
    assert_eq!(u64::from(cap(&this_floor, 6_000_000)), n(&caps["thisFloorAt6000000"]));
    assert_eq!(u64::from(cap(&this_floor, r.max_tx_work)), n(&caps["thisFloorAtMaxTxWork"]));
}

/// PROPOSAL_EXECUTE at opVersion 3 of a POLICY_SET or RECOVERY_START pair
/// (the draft rules lines 34788-34792 and 35329-35333 in
/// draft A). Step 9 can't tell whose approvals count. So its bound counts
/// a flagged change of 16 terms for every such execution, 92,000 RU and
/// 889 bytes, and none for a payment's or under rule version 18
/// (`work::execute3_flagged`). The worst execution
/// (`proposal_actions::worst_execute`):
/// - sent by a key;
/// - by a delegate, 7,400 more;
/// - by a passkey wallet with rules of its own, 45,000 and the wallet
///   record's 48,240 more.
///
/// Each is also held at rule version 18's count, without the flagged
/// change; the delegate's there is proposalExecuteDelegateSender. Last,
/// the first stateRuPerByte at which each pair's worst passes 3.2's [11]
/// floor, each sent by a passkey wallet with rules of its own, as 3.2's
/// list measures it.
#[test]
fn the_execution() {
    let f = file();
    let st = &f["policyChange"]["state"];
    let worst = &st["worstExecution"];
    let counts = (n(&st["executionCounts"]["work"]), n(&st["executionCounts"]["state"]));
    let r = rules19(APPROVALS_CONTRACT);
    let r18 = rules18();
    for pair in [pa::PAIR_POLICY_SET, pa::PAIR_RECOVERY_START] {
        assert_eq!(work::execute3_flagged(pair, &r), counts, "{pair:?}");
        assert_eq!(work::execute3_flagged(pair, &r18), (0, 0), "{pair:?}");
    }
    assert_eq!(work::execute3_flagged(pa::PAIR_TRANSFER, &r), (0, 0));
    let at = |r: &Rules, s: u32| Rules { state_ru_per_byte: s, ..r.clone() };
    let bound = |r: &Rules, pair: pa::Pair, key_type: u8| {
        let o = pa::ProposalExecute3 { proposal_id: [1; 32], op_type: pair.0, op_version: pair.1 };
        let entry0 = [SigEntry { role: 0, key_type, sig: vec![0; 65], proof: Vec::new() }];
        work::admission_bound(&Op::ProposalExecute3(o), &entry0, r, true).unwrap()
    };
    let line = |j: &Json, s: u32| n(&j[0]) + n(&j[1]) * u64::from(s);
    let before = |j: &Json, s: u32| line(j, s) - counts.0 - counts.1 * u64::from(s);
    let sender = &f["prices"]["proposalExecuteDelegateSender"];
    for s in [50, 51] {
        let (now, then) = (at(&r, s), at(&r18, s));
        assert_eq!(pa::worst_execute(&now), line(&worst["byKey"], s), "by key at {s}");
        assert_eq!(bound(&now, pa::PAIR_POLICY_SET, 1), line(&worst["byKey"], s), "by key at {s}");
        assert_eq!(bound(&now, pa::PAIR_POLICY_SET, KEY_TYPE_DELEGATE), line(&worst["byDelegate"], s), "{s}");
        assert_eq!(pa::worst_execute(&then), before(&worst["byKey"], s), "rule version 18's by key at {s}");
        assert_eq!(bound(&then, pa::PAIR_POLICY_SET, KEY_TYPE_DELEGATE), before(&worst["byDelegate"], s), "{s}");
        let fixed = n(&sender["fixed"]) + n(&sender["perStateRu"]) * u64::from(s);
        assert_eq!(before(&worst["byDelegate"], s), fixed, "proposalExecuteDelegateSender at {s}");
    }
    assert_eq!(bound(&at(&r18, 50), pa::PAIR_POLICY_SET, KEY_TYPE_DELEGATE), n(&sender["at50"]));
    let (key, passkey) = (&worst["byKey"], &worst["byPasskeyWalletWithRules"]);
    let passkey_more = work::WEBAUTHN_SIG_WORK - work::SECP256K1_SIG_WORK + wallet_rules::WALLET_POLICY_READ_MAX;
    assert_eq!((n(&passkey[0]) - n(&key[0]), n(&passkey[1])), (passkey_more, n(&key[1])));
    for (i, j) in [key, &worst["byDelegate"], passkey].into_iter().enumerate() {
        assert_eq!(line(j, 51), n(&worst["at51"][i]), "at 51, {i}");
    }
    // The first stateRuPerByte at which each pair's worst passes the [11]
    // floor, each sent by a passkey wallet with rules of its own, as 3.2's
    // list measures it (the draft rules lines 38336-38340 and 38401-38406 at
    // the reference).
    let over = |pair: pa::Pair, more: u64| {
        let past = |s: &u32| bound(&at(&r, *s), pair, 1) + more > at(&r, *s).row11_min_max_tx_work();
        u64::from((0..2_000u32).find(past).unwrap())
    };
    let from = &worst["overFloor11From"];
    assert_eq!(over(pa::PAIR_POLICY_SET, passkey_more), n(&from["policySetPair"]));
    assert_eq!(over(pa::PAIR_RECOVERY_START, passkey_more), n(&from["recoveryStartPair"]));
}

/// Every split of at most `total` members over `parts` kinds, in the
/// reference's order (`compositions`): the first kind's count rising, and
/// for each the rest the same way.
fn compositions(total: u64, parts: usize) -> Vec<Vec<u64>> {
    if parts == 1 {
        return (0..=total).map(|c| vec![c]).collect();
    }
    let mut out = Vec::new();
    for c in 0..=total {
        for rest in compositions(total - c, parts - 1) {
            out.push(std::iter::once(c).chain(rest).collect());
        }
    }
    out
}

/// Rule 19's system budget. It holds the system
/// work a proposal causes against the user RU that paid for it, under
/// 2,000 basis points.
/// - A delegate's least member approval is a key's with a keyType-24
///   entry's sigWork and its marks entry's 9 bytes at stateRuPerByte. It
///   is 2,650 under a wallet-rules approver's.
/// - An approval's is the same with a keyType-3 entry's sigWork.
/// - A proof is APPROVAL_PROVE's opWork and its sender's key, and its
///   APPROVAL_PROVEN_END.
/// - The spec's worked figures hold, each a mix's basis points.
/// - Each group tries every mix of at most 16 members of its kinds, as
///   the reference's `worst_mix` does. PROPOSAL_END and the PURGE are at
///   the rule set's prices. The group's worst basis points and the mix
///   that sets it match, the first in the reference's order.
///
/// The creates' 241,316 and 250,626 are the spec's (lines 35380-35382 at
/// the reference), and the 2,650 (lines 35377-35378).
/// A wallet-rules approver's 148,000 and 170,000, the PROPOSAL_APPROVE
/// handler's 47,500 and its hashes are the reference's figures for rule
/// versions 15 and 17.
#[test]
fn the_system_budget() {
    let f = file();
    let sb = &f["systemBudget"];
    let r = rules19(APPROVALS_CONTRACT);
    let p = r.prices();
    let per_byte = u64::from(r.state_ru_per_byte);
    let mark = n(&f["prices"]["markEntryBytes"]) * per_byte;
    let sig = |key_type: u8| work::sig_work(key_type).unwrap();
    let pair = |j: &Json| (n(&j["ruleChange"]), n(&j["payment"]));
    let by_key = pair(&sb["approvalByKey"]);
    // A kind's least approval from a key's: its own sigWork and the marks
    // entry's bytes for keyType 1's sigWork. Added before keyType 1's is
    // taken off, since a keyType-3 entry's 10,700 is under it.
    let swap = |x: u64, key_type: u8| x + sig(key_type) + mark - sig(1);
    let from_key = |key_type: u8| (swap(by_key.0, key_type), swap(by_key.1, key_type));
    let (by_delegate, by_approval) = (from_key(KEY_TYPE_DELEGATE), from_key(ap::KEY_TYPE_CONTRACT));
    assert_eq!(by_delegate, pair(&sb["approvalByDelegate"]));
    assert_eq!(by_approval, pair(&sb["approvalByApproval"]));
    let rules = pair(&sb["approvalByWalletRules"]);
    assert_eq!((rules.0 - by_delegate.0, rules.1 - by_delegate.1), (2_650, 2_650));
    let (proof_user, proof_system) = (n(&sb["proofUser"]), n(&sb["proofSystem"]));
    assert_eq!(proof_user, ap::PROVE_OP_WORK + sig(1));
    assert_eq!(proof_system, ap::PROVEN_END_RU);
    let (end, purge, unit) = (p.proposal_end(), p.purge_base(), p.purge_per_approver());
    let take_back_key = sig(1) + 47_500 + 66 + mark;
    assert_eq!(take_back_key, by_key.0 + mark);
    let take_back_approval = take_back_key - sig(1) + sig(ap::KEY_TYPE_CONTRACT);
    // One member's part by kind, (user RU, its own system RU, units), on a
    // rule change and on a payment; with `proofs` a kind signed by
    // approval counts its proof.
    let cost = |kind: &str, payment: bool, proofs: bool| -> (u64, u64, u64) {
        let (pu, ps) = if proofs { (proof_user, proof_system) } else { (0, 0) };
        let pick = |x: (u64, u64)| if payment { x.1 } else { x.0 };
        match kind {
            "rules" => (pick((148_000, 170_000)), 0, pick((1, 2))),
            "key" => (pick(by_key), 0, pick((0, 1))),
            "delegate" => (pick(by_delegate), 0, pick((1, 2))),
            "approval" => (pick(by_approval) + pu, ps, pick((1, 2))),
            "takeBackKey" => (take_back_key, 0, 1),
            "takeBackApproval" => (take_back_approval + pu, ps, 1),
            other => panic!("a kind unknown here: {other}"),
        }
    };
    let share = |payment: bool, created_by_approval: bool, counts: &[(&str, u64)], proofs: bool| {
        let mut user: u64 = if payment { 250_626 } else { 241_316 };
        let mut system = end;
        if created_by_approval {
            user -= sig(1) - sig(ap::KEY_TYPE_CONTRACT);
            if proofs {
                (user, system) = (user + proof_user, system + proof_system);
            }
        }
        let mut units = 0u64;
        for &(kind, c) in counts {
            let (u, s, k) = cost(kind, payment, proofs);
            (user, system, units) = (user + c * u, system + c * s, units + c * k);
        }
        system += units.div_ceil(16) * purge + units * unit;
        system * 10_000 / user
    };
    // The spec's worked figures (lines 35379-35405),
    // in order. First a rule change with one delegate's approval. By
    // approval, a rule change approved once, a payment approved once and
    // one with a take-back. With the proofs, a rule change with one approval
    // and a payment with one take-back.
    let worked = [
        (share(false, false, &[("delegate", 1)], true), 1_484),
        (share(false, true, &[("approval", 1)], false), 2_600),
        (share(true, true, &[("approval", 1)], false), 2_835),
        (share(true, true, &[("takeBackApproval", 1)], false), 2_495),
        (share(false, true, &[("approval", 1)], true), 1_400),
        (share(true, true, &[("takeBackApproval", 1)], true), 1_376),
    ];
    for (i, (got, want)) in worked.into_iter().enumerate() {
        assert_eq!(got, want, "the spec's worked figure {i}");
    }
    const ALL: [&str; 6] = ["rules", "key", "delegate", "approval", "takeBackKey", "takeBackApproval"];
    let groups: [(&str, &[&str], bool, &[bool]); 4] = [
        ("byKeyAndDelegate", &["rules", "key", "delegate", "takeBackKey"], true, &[false]),
        ("byApprovalAlone", &["approval", "takeBackApproval"], false, &[true]),
        ("byApprovalWithProofs", &["approval", "takeBackApproval"], true, &[true]),
        ("everyMixWithProofs", &ALL, true, &[false, true]),
    ];
    let bound = n(&sb["bound"]);
    for (group, kinds, proofs, creates) in groups {
        for (name, payment) in [("ruleChangeWorst", false), ("paymentWorst", true)] {
            let mut best: (u64, bool, BTreeMap<String, u64>) = (0, false, BTreeMap::new());
            let mut first = true;
            for &created_by_approval in creates {
                for comp in compositions(16, kinds.len()) {
                    let counts: Vec<(&str, u64)> = kinds.iter().copied().zip(comp).collect();
                    let bp = share(payment, created_by_approval, &counts, proofs);
                    if first || bp > best.0 {
                        let named = counts.iter().filter(|(_, c)| *c > 0).map(|(k, c)| (k.to_string(), *c));
                        best = (bp, created_by_approval, named.collect());
                        first = false;
                    }
                }
            }
            let want = &sb[group][name];
            let members: BTreeMap<String, u64> =
                want["members"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), n(v))).collect();
            let created = want["createByApproval"].as_bool().unwrap();
            assert_eq!(best, (n(&want["basisPoints"]), created, members), "{group} {name}");
        }
    }
    // Under the bound wherever the proofs count; by approval alone, without
    // them, it is not.
    for group in ["byKeyAndDelegate", "byApprovalWithProofs", "everyMixWithProofs"] {
        for name in ["ruleChangeWorst", "paymentWorst"] {
            assert!(n(&sb[group][name]["basisPoints"]) < bound, "{group} {name}");
        }
    }
}

/// Rule version 17's two guarantees for an untipped POLICY_SET that an
/// approval or a delegate signs (the draft rules
/// lines 35274-35316 and 35340-35345).
/// - The floor is the larger of 3.2's [17] floor (`cosign::floor`) and the
///   control rule's (`Rules::control_min_max_tx_work`). It holds at each
///   listed stateRuPerByte and as a line.
/// - In each guarantee, each count of delegates that some arrangement has
///   stays under the floor at every stateRuPerByte up to 51. Where the
///   least margin falls at 51, it is the floor there less the worst.
/// - The worst that keys sign stays within [17]'s floor at 51.
/// - At most 12 passkey entries: the worst is 83,177 under the floor at
///   51. At most 11 members: it is under the worst that keys sign and
///   under 5,990,000.
/// - maxTxWork is 55,888 above the floor at 50 and 50,182 at 51, and
///   133,359 above the first guarantee's worst at 51.
#[test]
fn the_guarantees() {
    let f = file();
    let g = &f["policyChange"]["guarantees"];
    let r = rules19(APPROVALS_CONTRACT);
    let control = |s: u32| Rules { state_ru_per_byte: s, ..r.clone() }.control_min_max_tx_work();
    let floor = |s: u32| cosign::floor(s).max(control(s));
    let fl = &g["floor"];
    assert_eq!(n(&fl["flat17"]), cosign::FLOOR_FLAT);
    assert_eq!((n(&fl["controlRule"][0]), n(&fl["controlRule"][1])), (control(0), control(1) - control(0)));
    for (s, v) in fl["at"].as_object().unwrap() {
        assert_eq!(floor(s.parse().unwrap()), n(v), "the floor at {s}");
    }
    let most = u32::try_from(n(&g["stateRuPerByteMost"])).unwrap();
    assert_eq!(most, cosign::STATE_RU_PER_BYTE_MOST);
    for name in ["entries12", "members11"] {
        let x = &g[name];
        assert!(n(&g["byKeysAt51"][name]) <= cosign::floor(most), "{name}: by keys");
        // A count that no arrangement has is listed with arrangement null.
        let rows: Vec<&Json> = x["byDelegates"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| !row.get("arrangement").is_some_and(Json::is_null))
            .collect();
        assert!(!rows.is_empty(), "{name}");
        for row in rows {
            let d = n(&row["delegates"]);
            let (least, at) = (n(&row["leastMargin"]), u32::try_from(n(&row["leastMarginAt"])).unwrap());
            assert!(least > 0 && at <= most, "{name}, {d} delegates");
            if at == most {
                assert_eq!(least, floor(most) - n(&row["worstAt51"]), "{name}, {d} delegates");
            }
            assert!(n(&row["worstAt51"]) < floor(most), "{name}, {d} delegates");
        }
        assert!(n(&x["leastMargin"]) > 0 && n(&x["tippedLeastMargin"]) > 0, "{name}");
        assert!(n(&x["worstAt51"]) < floor(most) && n(&x["tippedWorstAt51"]) < floor(most), "{name}");
    }
    let (entries12, members11) = (n(&g["entries12"]["worstAt51"]), n(&g["members11"]["worstAt51"]));
    assert_eq!(floor(most) - entries12, 83_177);
    assert!(members11 < n(&g["byKeysAt51"]["members11"]).min(cosign::FLOOR_FLAT));
    let room = |w: u64| ap::MAX_TX_WORK_ENTRY - w;
    assert_eq!((room(floor(50)), room(floor(most)), room(entries12)), (55_888, 50_182, 133_359));
}

/// A form step 5 reads: an operation at its opVersion under `h`, with
/// `body` and `signatures`.
fn form(h: &TxHeader, (op_type, op_version): (u16, u16), body: &Value, signatures: Vec<SigEntry>) -> SignedTx {
    let body = body.clone();
    SignedTx { network_id: NETWORK_ID_CHAIN_1, header: h.clone(), op_type, op_version, body, signatures }
}

/// DL3's operations by the names its cases give them, each at the
/// opVersion rule version 19 runs: the three that carry Ethereum's facts
/// and approvals, then the four that give an address account rules of its
/// own.
const DL3_OPS: [(&str, (u16, u16)); 7] = [
    ("EXTERNAL_CHECKPOINT_SUBMIT", (code::EXTERNAL_CHECKPOINT_SUBMIT, 1)),
    ("EXTERNAL_INPUT_SUBMIT", (code::EXTERNAL_INPUT_SUBMIT, 1)),
    ("APPROVAL_PROVE", (code::APPROVAL_PROVE, 1)),
    ("POLICY_SET", (code::POLICY_SET, wallet_rules::OP_VERSION_2)),
    ("RECOVERY_START", (code::RECOVERY_START, wallet_rules::OP_VERSION_2)),
    ("POLICY_CANCEL", (code::POLICY_CANCEL, 1)),
    ("WALLET_LOCK", (wallet_rules::WALLET_LOCK, 1)),
];

/// DL3's cases as the reference builds them, each by its name: the
/// appointment's exception and lane, the renounce's exception, the other
/// exceptions with keyType 24 and 3 on each operation they name, and the
/// entries' forms.
fn dl3_cases(pt: &Json) -> Vec<(String, SignedTx)> {
    let (w, k, e, p) = (a20(&pt["W"]), a20(&pt["K"]), a20(&pt["E"]), b32(&pt["p"]));
    let rv = wd::RULE_VERSION;
    let h24 = header(rv, KEY_TYPE_DELEGATE, address_word(&w), ZERO32);
    let h3 = header(rv, ap::KEY_TYPE_CONTRACT, address_word(&w), ZERO32);
    let h1 = header(rv, 1, address_word(&k), ZERO32);
    let at = |h: &TxHeader, nonce_lane: u32, principal: B32| TxHeader { nonce_lane, principal, ..h.clone() };
    let (h24a, h3a, h1a, hp) = (at(&h24, 15, ZERO32), at(&h3, 15, ZERO32), at(&h1, 15, ZERO32), at(&h1, 0, p));
    let (k24, c24) = (e24(0, None), e24(2, Some(w)));
    let k3 = SigEntry { role: 0, key_type: ap::KEY_TYPE_CONTRACT, sig: Vec::new(), proof: Vec::new() };
    let c3 = SigEntry { role: 2, proof: w.to_vec(), ..k3.clone() };
    let k1 = SigEntry { role: 0, key_type: 1, sig: vec![1; 65], proof: Vec::new() };
    let set_body = Op::WalletDelegateSet(WalletDelegateSet { delegate: e }).to_value();
    let renounce_body = Op::WalletDelegateRenounce(WalletDelegateRenounce { wallet: w }).to_value();
    let (set_op, renounce_op) = ((wd::WALLET_DELEGATE_SET, 1), (wd::WALLET_DELEGATE_RENOUNCE, 1));
    let empty = Value::Struct(Vec::new());
    let set = |h: &TxHeader, sigs: Vec<SigEntry>| form(h, set_op, &set_body, sigs);
    let renounce = |h: &TxHeader, sigs: Vec<SigEntry>| form(h, renounce_op, &renounce_body, sigs);
    let tr = |h: &TxHeader, sigs: Vec<SigEntry>| transfer(pt, h.clone(), sigs);
    let mut out: Vec<(String, SignedTx)> = Vec::new();
    let mut add = |name: String, t: SignedTx| out.push((name, t));
    add("exception 1: the appointment with entry 0 of keyType 24".into(), set(&h24a, vec![k24.clone()]));
    add("exception 1: the appointment with entry 0 of keyType 1".into(), set(&h1a, vec![k1.clone()]));
    add("the appointment with entry 0 of keyType 3, lane 15".into(), set(&h3a, vec![k3.clone()]));
    add("the appointment in lane 14".into(), set(&at(&h3, 14, ZERO32), vec![k3.clone()]));
    add("the appointment for a principal".into(), set(&at(&h3, 15, p), vec![k3.clone()]));
    add("the appointment with a co-signer".into(), set(&h3a, vec![k3.clone(), SigEntry { role: 2, ..k1.clone() }]));
    add("a keyType-3 transfer in lane 15".into(), tr(&h3a, vec![k3.clone()]));
    add("a keyType-24 transfer in lane 15".into(), tr(&h24a, vec![k24.clone()]));
    add("a keyType-24 transfer in lane 14".into(), tr(&at(&h24, 14, ZERO32), vec![k24.clone()]));
    let h24p = at(&h24, 15, p);
    add("a keyType-24 transfer for an identity in lane 15: the identity's lane".into(), tr(&h24p, vec![k24.clone()]));
    add("exception 2: the renounce with entry 0 of keyType 24".into(), renounce(&h24, vec![k24.clone()]));
    add("exception 2: the renounce with entry 0 of keyType 3".into(), renounce(&h3, vec![k3.clone()]));
    let kinds = [(24, &h24, &k24, &c24), (3, &h3, &k3, &c3)];
    for (name, op) in &DL3_OPS[..3] {
        for (kt, h, entry, co) in kinds {
            let t = form(h, *op, &empty, vec![entry.clone()]);
            add(format!("exception 3: entry 0 of keyType {kt} on {name}"), t);
            let t = form(&hp, *op, &empty, vec![k1.clone(), co.clone()]);
            add(format!("exception 3: a keyType-{kt} co-signer on {name}"), t);
        }
    }
    let sponsored = TxHeader { fee_mode: 2, sponsor_ref: address_word(&w), ..h1.clone() };
    for (kt, _, _, co) in kinds {
        let t = tr(&sponsored, vec![k1.clone(), SigEntry { role: 1, ..co.clone() }]);
        add(format!("exception 4: a keyType-{kt} entry as a mode-2 sponsor's"), t);
        let t = form(&h1, DL3_OPS[3].1, &empty, vec![k1.clone(), SigEntry { role: 6, ..co.clone() }]);
        add(format!("exception 5: a keyType-{kt} NEW_SIGNER"), t);
        let t = tr(&hp, vec![k1.clone(), SigEntry { role: 8, ..co.clone() }]);
        add(format!("exception 5: a keyType-{kt} WALLET_COSIGNER"), t);
    }
    let r8 = SigEntry { role: 8, key_type: 1, sig: vec![1; 65], proof: k.to_vec() };
    for (kt, h, entry, _) in kinds {
        let t = tr(&at(h, 0, p), vec![entry.clone(), r8.clone()]);
        add(format!("exception 5: a role-8 entry when entry 0 is keyType {kt}"), t);
        for (name, op) in &DL3_OPS[3..] {
            let t = form(h, *op, &empty, vec![entry.clone()]);
            add(format!("exception 6: entry 0 of keyType {kt}, principal zero, on {name}"), t);
        }
        let granted = TxHeader { principal: p, auth_ref: keccak256(b"a grant"), ..h.clone() };
        add(format!("exception 7: keyType {kt} with an authRef"), tr(&granted, vec![entry.clone()]));
        let not_a_word = TxHeader { key_id: keccak256(b"not an address word"), ..h.clone() };
        add(format!("a keyId that is not an address word, keyType {kt}"), tr(&not_a_word, vec![entry.clone()]));
    }
    for (kt, _, _, co) in kinds {
        for (name, op) in &DL3_OPS[3..] {
            let t = form(&h1, *op, &empty, vec![k1.clone(), co.clone()]);
            add(format!("a keyType-{kt} co-signer under a key wallet's own rules, principal zero, on {name}"), t);
        }
    }
    let later = |c: SigEntry| vec![k1.clone(), c];
    let proved = SigEntry { proof: w.to_vec(), ..k24.clone() };
    add("entry 0 of keyType 24 with a proof".into(), tr(&h24, vec![proved]));
    let short = SigEntry { sig: vec![1; 64], ..k24.clone() };
    add("entry 0 of keyType 24 with a 64-byte sig".into(), tr(&h24, vec![short]));
    let no_wallet = SigEntry { proof: Vec::new(), ..c24.clone() };
    add("a later keyType-24 entry with no wallet".into(), tr(&hp, later(no_wallet)));
    let zero = SigEntry { proof: vec![0; 20], ..c24.clone() };
    add("a later keyType-24 entry for the zero address".into(), tr(&hp, later(zero)));
    let joiner = SigEntry { role: 4, ..c24.clone() };
    add("a keyType-24 joiner on an operation that is not a join".into(), tr(&hp, later(joiner)));
    let merge = SigEntry { role: 5, ..c24.clone() };
    add("a keyType-24 merge's entry on an operation that is not a merge".into(), tr(&hp, later(merge.clone())));
    let t = form(&hp, (code::IDENTITY_MERGE, 1), &empty, later(merge));
    add("a keyType-24 merge's entry on IDENTITY_MERGE".into(), t);
    out
}

/// DL3 at step 5, every case: what stays the wallet's alone. The
/// appointment is a keyType-3 entry 0 in lane 15 at principal zero; entry
/// 0 of another key type fails 0x0204 at header field 3, another lane or a
/// keyType-3 transfer in lane 15 0x010E at field 6, a principal 0x020C at
/// field 2, and a co-signer 0x010F at its item. The renounce by keyType 24
/// or 3, and the other exceptions, fail at field 3 or at the entry, as the
/// file gives each.
#[test]
fn dl3_at_step_5() {
    let f = file();
    let r = rules19(APPROVALS_CONTRACT);
    let built = dl3_cases(&f["parties"]);
    let mut names: Vec<&str> = built.iter().map(|(name, _)| name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), built.len(), "each case built once");
    let mut ran = 0;
    for c in f["rules"]["DL3"].as_array().unwrap() {
        let name = s(&c["case"]);
        let found = built.iter().find(|(x, _)| x == name);
        let (_, t) = found.unwrap_or_else(|| panic!("a DL3 case this file doesn't build: {name}"));
        assert_eq!(step5(t, &r), want(c), "{name}");
        ran += 1;
    }
    assert_eq!(ran, built.len(), "each case built is the file's");
}

/// DL7's, DL9's and DL10's cases that steps 1 to 6 decide, from the
/// renounce and the appointment the file gives. A renounce naming the zero
/// address, and W naming itself, fail step 6, 0x010D at field 1; a renounce
/// for a principal or from a session key fails step 5. With the gate closed
/// D's transfer for W fails 0x0204 and D's renounce is admitted. An
/// approval is bound to its network, body, nonce, wallet and window: each
/// changes the txId and the approval id. chain-exec runs the rest.
#[test]
fn the_renounce_and_the_appointment_at_steps_1_to_6() {
    let f = file();
    let pt = &f["parties"];
    let (w, e, x) = (a20(&pt["W"]), a20(&pt["E"]), a20(&pt["X"]));
    let (r, closed) = (rules19(APPROVALS_CONTRACT), rules19([0; 20]));
    let renounce = delegate(&renounce_bytes(&f));
    let first = delegate(&appointment_bytes(&f));
    let admitted = |t: &SignedTx, rules: &Rules| admit(&t.encode().unwrap(), rules).map(|_| ());
    let hr = |h: TxHeader| SignedTx { header: h, ..renounce.clone() };
    let mut ran = 0;
    for c in f["rules"]["DL7"].as_array().unwrap() {
        let name = s(&c["case"]);
        let rh = renounce.header.clone();
        let got = match name {
            "a renounce naming the zero address" => {
                let body = Op::WalletDelegateRenounce(WalletDelegateRenounce { wallet: [0; 20] }).to_value();
                admitted(&SignedTx { body, ..hr(TxHeader { nonce: 3, ..rh }) }, &r)
            }
            "a renounce for a principal" => step5(&hr(TxHeader { principal: b32(&pt["p"]), ..rh }), &r),
            "a renounce from a session key" => step5(&hr(TxHeader { auth_ref: keccak256(b"a grant"), ..rh }), &r),
            "D's transfer for W with the gate closed" => step5(&by_delegate(pt, wd::RULE_VERSION), &closed),
            "D renounces with the gate closed" => admitted(&renounce, &closed),
            _ => continue,
        };
        assert_eq!(got, want(c), "DL7: {name}");
        ran += 1;
    }
    assert_eq!(ran, 5, "DL7's cases at steps 1 to 6");
    let setting = |delegate: [u8; 20]| Op::WalletDelegateSet(WalletDelegateSet { delegate }).to_value();
    let dl9 = f["rules"]["DL9"].as_array().unwrap();
    let c = dl9.iter().find(|c| s(&c["case"]) == "W names itself").unwrap();
    assert_eq!(admitted(&SignedTx { body: setting(w), ..first.clone() }, &r), want(c), "DL9: W names itself");
    let sh = ap::signers_hash(&[ListEntry::new(0, ap::KEY_TYPE_CONTRACT, w)]);
    let dl10 = f["rules"]["DL10"].as_array().unwrap();
    let bound = dl10.iter().find(|c| s(&c["case"]) == "one approval, one id").unwrap();
    let with = |header: TxHeader| SignedTx { header, ..first.clone() };
    let mut ids = Vec::new();
    for c in bound["ids"].as_array().unwrap() {
        let name = s(&c["case"]);
        let h = first.header.clone();
        let t = match name {
            "the appointment of D by W" => first.clone(),
            "on the devnet" => SignedTx { network_id: network_id_p28_devnet(), ..first.clone() },
            "naming E" => SignedTx { body: setting(e), ..first.clone() },
            "at the next nonce" => with(TxHeader { nonce: 1, ..h }),
            "for X" => with(TxHeader { key_id: address_word(&x), ..h }),
            "with another window" => with(TxHeader { expires_at: h.expires_at + 1, ..h }),
            other => panic!("a DL10 binding this file doesn't know: {other}"),
        };
        let tx_id = t.tx_id().unwrap();
        assert_eq!(tx_id, b32(&c["txId"]), "DL10: {name}");
        assert_eq!(ap::approval_id(&tx_id, &sh), b32(&c["approvalId"]), "DL10: {name}");
        ids.push(b32(&c["approvalId"]));
    }
    let count = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert!(count > 1 && ids.len() == count, "one approval, one id");
}

/// A rule's tree as the file writes it, put into `run` leaves first, each
/// node after its inputs, so the root is the run's last node. Its position
/// in `run`, which its parent's inputs name.
fn run_of(j: &Json, run: &mut Vec<PolicyNode>) -> u8 {
    let op = s(&j["op"]);
    let this = if op == "MEMBER" {
        PolicyNode::new(node::MEMBER, vec![], vec![u8_of(&j["member"])])
    } else {
        let inputs: Vec<u8> = j["inputs"].as_array().unwrap().iter().map(|x| run_of(x, run)).collect();
        match op {
            "ALL" => PolicyNode::new(node::ALL, inputs, vec![]),
            "ANY" => PolicyNode::new(node::ANY, inputs, vec![]),
            "AT_LEAST" => PolicyNode::new(node::AT_LEAST, inputs, vec![u8_of(&j["threshold"])]),
            other => panic!("a node the walletRules cases don't use: {other}"),
        }
    };
    run.push(this);
    u8::try_from(run.len() - 1).unwrap()
}

/// walletRules: a key wallet's rules name a key. Each case's policy is
/// built from its members and its rules' trees. Each root sits at the
/// position the case gives, and the classes come in the order the policy
/// keeps them. W and X sign by approval, their Receivables with
/// APPROVAL_SIGNER, and every other member by key. The check runs under
/// the case's rule version and principal.
#[test]
fn the_wallet_rules() {
    let f = file();
    let pt = &f["parties"];
    let by_approval = [address_word(&a20(&pt["W"])), address_word(&a20(&pt["X"]))];
    let cases = f["walletRules"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let name = s(&c["case"]);
        let member = |m: &Json| PolicyMember { kind: u8_of(&m["kind"]), id: address_word(&a20(&m["address"])) };
        let members: Vec<PolicyMember> = c["members"].as_array().unwrap().iter().map(member).collect();
        let mut root = 0;
        let mut classes: Vec<(u8, Vec<PolicyNode>)> = Vec::new();
        for r in c["rules"].as_array().unwrap() {
            let mut run = Vec::new();
            run_of(&r["rule"], &mut run);
            root += u64::try_from(run.len()).unwrap();
            assert_eq!(root, n(&r["rootNode"]), "{name}: the root's position");
            let class = u8_of(&r["class"]);
            assert!(classes.last().is_none_or(|&(last, _)| last < class), "{name}: the classes in order");
            classes.push((class, run));
        }
        let policy = Policy::from_rules(members.clone(), classes);
        let by_key = |i: usize| members.get(i).is_some_and(|m| !by_approval.contains(&m.id));
        let r = match n(&c["ruleVersion"]) {
            18 => rules18(),
            19 => rules19(APPROVALS_CONTRACT),
            other => panic!("{name}: a rule version this test doesn't know: {other}"),
        };
        assert_eq!(wd::check_wallet_rules(&r, &b32(&c["principal"]), &policy, by_key), want(c), "{name}");
    }
}

/// policyChange's state figures (P61 "A policy's waiting change",
/// the draft rules): PendingTerms'
/// bytes, 125 + 28 x n; the item's three queue records, 316; its price,
/// 21,700 + 3,700 x n; the writer's work, 32,800 + 3,700 x n, and state,
/// 441 + 28 x n, at 0, 1, 2 and 16 terms; and an execution's, the most,
/// 92,000 and 889. Step 9's share (`work::flagged_change_bound`) is the
/// writer's work and its state at stateRuPerByte, for a list whose entry 0
/// or a co-signer is keyType 3 or 24, n its keyType-24 entries; a mode-2
/// sponsor's entry is no signer of the change, a list of keys counts none,
/// and rule version 18 none. At opVersion 2 only POLICY_SET and
/// RECOVERY_START count it (`work::wallet_flagged_change_bound`).
#[test]
fn the_policy_changes_state() {
    let f = file();
    let st = &f["policyChange"]["state"];
    let r = rules19(APPROVALS_CONTRACT);
    let p = r.prices();
    assert_eq!(work::POLICY_DUE_QUEUE_BYTES, n(&st["queueRecordsBytes"]));
    let terms = st["pendingTermsBytes"].as_object().unwrap();
    assert_eq!(terms.len(), 4);
    for (k, v) in terms {
        let t: u64 = k.parse().unwrap();
        assert_eq!(work::PENDING_TERMS_BYTES + work::PENDING_TERM_BYTES * t, n(v), "{k}");
        assert_eq!(work::policy_due_work(p, t), n(&st["policyDueWork"][k]), "{k}");
        assert_eq!(work::flagged_change_work(p, t), n(&st["writerWork"][k]), "{k}");
        assert_eq!(work::flagged_change_state(t), n(&st["writerState"][k]), "{k}");
    }
    assert_eq!(work::flagged_change_work(p, 16), n(&st["executionCounts"]["work"]));
    assert_eq!(work::flagged_change_state(16), n(&st["executionCounts"]["state"]));
    let per_byte = u64::from(r.state_ru_per_byte);
    let share = |t: &str| n(&st["writerWork"][t]) + n(&st["writerState"][t]) * per_byte;
    let e = |role: u8, key_type: u8| SigEntry { role, key_type, sig: Vec::new(), proof: Vec::new() };
    let contract = ap::KEY_TYPE_CONTRACT;
    let cases = [
        (vec![e(0, KEY_TYPE_DELEGATE), e(2, 1)], share("1")),
        (vec![e(0, 1), e(2, KEY_TYPE_DELEGATE)], share("1")),
        (vec![e(0, contract), e(2, KEY_TYPE_DELEGATE), e(2, KEY_TYPE_DELEGATE)], share("2")),
        (vec![e(0, contract), e(2, 1)], share("0")),
        (vec![e(0, 1), e(2, contract)], share("0")),
        (vec![e(0, 1), e(1, KEY_TYPE_DELEGATE)], 0),
        (vec![e(0, 1), e(2, 1)], 0),
    ];
    for (sigs, want) in &cases {
        assert_eq!(work::flagged_change_bound(sigs, &r), *want);
        assert_eq!(work::flagged_change_bound(sigs, &rules18()), 0);
    }
    let set2 = Op::PolicySet2(wallet_rules::WalletPolicy::from_rules(Vec::new(), Vec::new(), 0, 7));
    let one = &cases[0].0;
    assert_eq!(work::wallet_flagged_change_bound(&set2, one, &r), share("1"));
    let other = Op::WalletDelegateSet(WalletDelegateSet { delegate: [0; 20] });
    assert_eq!(work::wallet_flagged_change_bound(&other, one, &r), 0);
}
