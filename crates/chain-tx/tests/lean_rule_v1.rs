//! The Lean lane's model of rule version 1's gate (the reference
//! draft A, `vectors/sm/rule_v1/rule_v1.json`, written by
//! `Validator/Ledger/RuleV1.lean` at P61 the reference), copied byte
//! for byte to `vectors/lean/rule_v1.json`, its SHA-256 pinned here
//! (`LEAN_RULE_V1`). Not under the repository's `vectors/sm`, which CI
//! rewrites. Its 195 cases replay here under `Rules::v1` with the case's
//! rules (steps 2 to 6's values), each built as a real SignedTx with the
//! case's properties and run through chain-tx's admission:
//! - `envelope` (102): steps 1 to 4, every code of P40's and P61's
//!   registries and step 1's order against steps 2 to 4. A body fault is
//!   the memo's option tag 2 (0x0101) or a fault in signature entry 1
//!   (0x010F), as the file's README builds them;
//! - `transfer` (57): a transfer's whole admission, its header, signature
//!   list and body as the case gives them: steps 1 to 6 here; step 7, the
//!   validity window at the case's slot start (`tauMs`,
//!   `envelope::check_window`); step 8, chain-tx's own
//!   `envelope::verify_signature`, with the one thing the model takes as an
//!   input, whether the signature check holds (`signatureFault`), fed in
//!   where chain-tx's admission takes a signature result, its `Verifier`
//!   and the signature's bytes (`Verdict`); chain-tx computes everything
//!   after it, a failure's code and item among them; and step 9's order
//!   over the state's codes the case gives (`authCode`, `resolveCode`,
//!   `postCode`) and the nonce. Steps 7, 8 and 9 run in 1.5's order, as
//!   chain-exec's admission runs them; chain-tx has no function that runs
//!   them in sequence, and step 9's signer checks take step 8's
//!   `Recovered`;
//! - `item` (30) and `block` (6): which items rule version 1 opens. Here,
//!   chain-tx's parts: a TXS item's step 1 and network (`badCopy`), the AUTH
//!   and FAULTS kinds (`consensus`), and the sections open (`sectionCap`).
//!   SYSTEM's kinds are chain-exec's (its TDH_DAILY_APPLY, kind 1), and the
//!   block's verdict, a bad copy before an invalid item, chain-block's: the
//!   test applies them as the file's README states them.
//!
//! Every case is built as the file states it. Where the model and
//! chain-tx differ, the difference is listed (`DIFFERS`) with the side
//! CHAIN-SPEC 1.3 supports; none does.

mod common;

use chain_tx::codes::{self, Reject};
use chain_tx::consensus;
use chain_tx::envelope::{admit, SignedTx};
use chain_tx::hash::B32;
use chain_tx::hash::{unhex, ZERO32};
use chain_tx::header::{encode_signatures, SigEntry, MAX_SIG_BYTES};
use chain_tx::ops::{self, code, Op};
use chain_tx::sig::{SigError, Verifier};
use chain_tx::{Rules, TxHeader};
use serde_json::Value;

use common::v1::{HOUR, T0};

/// The SHA-256 of `rule_v1.json` (blob
/// draft B). To move to a newer commit,
/// copy the file again and update this, the counts and the list below.
const LEAN_RULE_V1: &str = "fb399f3c71e6b783c1322de29b877b811dfe9fabd401e1574dc6a81b908ba25d";

fn file() -> Value {
    use sha2::{Digest, Sha256};
    let path = format!("{}/vectors/lean/rule_v1.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).unwrap();
    let sha: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sha, LEAN_RULE_V1, "vectors/lean/rule_v1.json is the Lean lane's file, byte for byte");
    serde_json::from_slice(&bytes).unwrap()
}

fn b32(v: &Value) -> [u8; 32] {
    unhex(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn n(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        other => other.as_u64().unwrap(),
    }
}

/// The rule set a case runs under: rule version 1 with the values steps 2
/// to 6 read. Each is rule version 1's entry 0 but `network` and, after
/// the switch, `currencyAsset`.
fn rules_of(j: &Value) -> Rules {
    let mut r = Rules::v1(b32(&j["network"]));
    let entry0 = (r.max_validity_ms, r.max_tx_work);
    r.max_tx_bytes = n(&j["maxTxBytes"]) as usize;
    r.min_tx_rule_version = n(&j["minTxRuleVersion"]) as u32;
    r.version = n(&j["ruleVersion"]) as u32;
    r.max_validity_ms = n(&j["maxValidityMs"]);
    r.max_tx_work = n(&j["maxTxWork"]);
    r.currency_asset = b32(&j["currencyAsset"]);
    assert_eq!((r.max_validity_ms, r.max_tx_work), entry0, "rule version 1's entry 0");
    r
}

/// A refusal as the file gives it: `{code, detail}`, the detail `null`
/// where the model pins none.
fn refusal(v: &Value) -> Option<(u16, Option<u32>)> {
    v.as_object().map(|o| (n(&o["code"]) as u16, o["detail"].as_u64().map(|d| d as u32)))
}

/// What chain-tx gives, against what the file expects: equal codes, and
/// equal details where the file pins one.
fn agrees(got: &Result<(), Reject>, want: Option<(u16, Option<u32>)>) -> bool {
    match (got, want) {
        (Ok(()), None) => true,
        (Err(r), Some((code, detail))) => r.code == code && detail.is_none_or(|d| d == r.detail),
        _ => false,
    }
}

fn show(got: &Result<(), Reject>) -> String {
    match got {
        Ok(()) => "admitted".into(),
        Err(r) => format!("0x{:04X} detail 0x{:08X}", r.code, r.detail),
    }
}

/// A transfer header with the case's fields, or rule version 1's own: the
/// address account of a wallet, principal zero.
fn header(env: &Value, h: Option<&Value>) -> TxHeader {
    let base = TxHeader {
        rule_version: n(&env["ruleVersion"]) as u32,
        principal: ZERO32,
        key_type: 1,
        key_id: chain_tx::hash::address_word(&[0xa1; 20]),
        nonce: 5,
        not_before: T0,
        expires_at: T0 + HOUR,
        fee_mode: 3,
        max_fee: 10u128.pow(18),
        max_work: 200_000,
        ..TxHeader::default()
    };
    match h {
        None => base,
        Some(h) => TxHeader {
            principal: b32(&h["principal"]),
            key_type: n(&h["keyType"]) as u8,
            key_id: b32(&h["keyId"]),
            auth_ref: b32(&h["authRef"]),
            nonce_lane: n(&h["nonceLane"]) as u32,
            nonce: n(&h["nonce"]),
            not_before: n(&h["notBefore"]),
            expires_at: n(&h["expiresAt"]),
            eth_ref_number: n(&h["ethRefNumber"]),
            eth_ref_hash: b32(&h["ethRefHash"]),
            fee_mode: n(&h["feeMode"]) as u8,
            sponsor_ref: b32(&h["sponsorRef"]),
            max_work: n(&h["maxWork"]),
            ..base
        },
    }
}

fn body(b: Option<&Value>) -> Op {
    match b {
        None => Op::BalanceTransfer(ops::BalanceTransfer {
            asset_id: chain_tx::ids::asset_fake6529(),
            amount: 10u128.pow(18),
            recipient_kind: ops::RECIPIENT_ADDRESS,
            recipient: chain_tx::hash::address_word(&[0xb1; 20]),
            memo: ZERO32,
        }),
        Some(b) => Op::BalanceTransfer(ops::BalanceTransfer {
            asset_id: b32(&b["assetId"]),
            amount: b["amount"].as_str().unwrap().parse().unwrap(),
            recipient_kind: n(&b["recipientKind"]) as u8,
            recipient: b32(&b["recipient"]),
            memo: b.get("memo").filter(|m| !m.is_null()).map_or(ZERO32, b32),
        }),
    }
}

/// The signature list a case gives (`signatures`: each entry's role, key
/// type and lengths), or the header's signer alone.
fn signatures(s: Option<&Value>, h: &TxHeader) -> Vec<SigEntry> {
    match s {
        None => {
            let sig_len = if h.key_type == 2 { 64 } else { 65 };
            vec![SigEntry { role: 0, key_type: h.key_type, sig: vec![0x11; sig_len], proof: vec![] }]
        }
        Some(s) => s
            .as_array()
            .unwrap()
            .iter()
            .map(|e| SigEntry {
                role: n(&e["role"]) as u8,
                key_type: n(&e["keyType"]) as u8,
                sig: vec![0x11; n(&e["sigBytes"]) as usize],
                proof: vec![0x22; n(&e["proofBytes"]) as usize],
            })
            .collect(),
    }
}

/// A SignedTx with an envelope's properties (the file's README): a
/// transfer's body under the case's opType and opVersion, the header's
/// rule version, the carried NETWORK_ID, the schema, the signature list, a
/// fault where the case names one, and its length against maxTxBytes kept
/// by moving `rules.max_tx_bytes` to the real length.
fn build(env: &Value, h: TxHeader, sigs: Vec<SigEntry>, op: &Op, rules: &mut Rules) -> Vec<u8> {
    let tx = SignedTx {
        network_id: b32(&env["network"]),
        header: h.clone(),
        op_type: code::BALANCE_TRANSFER,
        op_version: 1,
        body: op.to_value(),
        signatures: sigs,
    };
    let mut raw = tx.encode().unwrap();
    let mut head = Vec::new();
    h.encode(&mut head);
    let at = 4 + 32 + head.len();
    raw[at..at + 2].copy_from_slice(&(n(&env["opType"]) as u16).to_be_bytes());
    raw[at + 2..at + 4].copy_from_slice(&(n(&env["opVersion"]) as u16).to_be_bytes());
    if let Some(f) = refusal(&env["bodyFault"]) {
        let mut sigs = Vec::new();
        encode_signatures(&tx.signatures, &mut sigs);
        let body_end = raw.len() - sigs.len();
        match f {
            // The signature list's second entry over its sig maximum.
            (codes::SIGNATURE_LIST, Some(d)) if d == Reject::signatures(codes::SIGNATURE_LIST, 2).detail => {
                raw.truncate(body_end);
                raw.extend_from_slice(&2u32.to_be_bytes());
                raw.extend_from_slice(&sigs[4..]);
                raw.extend_from_slice(&[2, 1]);
                raw.extend_from_slice(&(MAX_SIG_BYTES + 1).to_be_bytes());
            }
            // The memo's option tag 2: 0x0101, detail 0.
            (codes::MALFORMED, Some(0)) => {
                // The memo is absent: its flag is the body's last byte.
                assert_eq!(raw[body_end - 1], 0);
                raw[body_end - 1] = 2;
            }
            f => panic!("a body fault the README does not build: {f:?}"),
        }
    }
    if refusal(&env["headerFault"]).is_some() || env["headerFault"].is_u64() {
        // Cut inside the header: 0x0101.
        raw.truncate(4 + 32 + 3);
    }
    raw[0..2].copy_from_slice(&(n(&env["schema"]) as u16).to_be_bytes());
    raw[2..4].copy_from_slice(&(n(&env["schemaVersion"]) as u16).to_be_bytes());
    let len = n(&env["bytes"]) as usize;
    if len < 4 {
        raw.truncate(len);
    } else {
        rules.max_tx_bytes = if len > rules.max_tx_bytes { raw.len() - 1 } else { raw.len() };
    }
    raw
}

/// Steps 1 to 4 (and 5 and 6, which a transfer of the case's own fields
/// passes): chain-tx's admission.
fn steps_1_to_6(raw: &[u8], rules: &Rules) -> Result<(), Reject> {
    admit(raw, rules).map(|_| ())
}

/// Step 9's order over what the state decides, as the case gives it: the
/// identity's check (`authCode`), the signer (none of the cases fails it),
/// the signer's resolution (`resolveCode`), the nonce (only the
/// namespace's next, 0x0301 naming header field 7, 1.7), and the fee
/// coverage, the work bound and the block budget (`postCode`). The details
/// are chain-tx's and chain-econ's: 0x2101 names header field 2
/// (`ops::check_zero_principal`), 0x030B header field 14.
fn step_9(c: &Value, h: &TxHeader) -> Result<(), Reject> {
    let i = &c["input"];
    let state = |v: &Value| -> Result<(), Reject> {
        match v.as_u64().map(|x| x as u16) {
            None => Ok(()),
            Some(codes::ADDRESS_BOUND) => ops::check_zero_principal(h, true),
            Some(0x030B) => Err(Reject::header(0x030B, 14)),
            Some(code) => Err(Reject::new(code)),
        }
    };
    state(&i["authCode"])?;
    state(&i["resolveCode"])?;
    if h.nonce != n(&i["nextNonce"]) {
        return Err(Reject::header(codes::NONCE, 7));
    }
    state(&i["postCode"])
}

/// Step 7 (CHAIN-SPEC 1.5): `notBefore <= tau < expiresAt` at the case's
/// slot start, chain-tx's own check.
fn step_7(i: &Value, h: &TxHeader) -> Result<(), Reject> {
    chain_tx::envelope::check_window(h, n(&i["tauMs"]))
}

/// The model's input for step 8, the signature check's result, which the
/// model takes as given (`signatureFault`): it holds; the signature is not
/// canonical (the model's 0x0202); or it is canonical and does not verify
/// (its 0x0201). Only that kind is read of the case, never its detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Holds,
    NotCanonical,
    DoesNotVerify,
}

fn verdict(i: &Value) -> Verdict {
    match refusal(&i["signatureFault"]) {
        None => Verdict::Holds,
        Some((codes::NONCANONICAL_SIGNATURE, _)) => Verdict::NotCanonical,
        Some((codes::BAD_SIGNATURE, _)) => Verdict::DoesNotVerify,
        Some(f) => panic!("a signature result the model does not give: {f:?}"),
    }
}

/// The signature check as the model's input has it, where chain-tx's
/// admission takes a signature result (`sig::Verifier`): role 0's
/// recovery gives the address keyId names, or another when the verdict is
/// that it does not verify; each co-signer recovers a distinct address
/// above the last.
struct Model {
    signer: [u8; 20],
    holds: bool,
    calls: std::cell::Cell<u8>,
}

impl Verifier for Model {
    fn recover_secp256k1(&self, _digest: &B32, _sig: &[u8; 65]) -> Result<[u8; 20], SigError> {
        let k = self.calls.get();
        self.calls.set(k + 1);
        Ok(match (k, self.holds) {
            (0, true) => self.signer,
            (0, false) => {
                let mut other = self.signer;
                other[19] ^= 1;
                other
            }
            (k, _) => [0xF0 + k; 20],
        })
    }

    fn verify_ed25519(&self, _pk: &[u8; 32], _msg: &[u8], _sig: &[u8; 64]) -> Result<(), SigError> {
        if self.holds {
            Ok(())
        } else {
            Err(SigError::Invalid)
        }
    }
}

/// The signature bytes for a verdict: a wallet's 65 bytes canonical (`v`
/// 27, `s` below n/2) unless the verdict is that they are not; chain-tx's
/// step 8 reads the encoding itself.
fn sign(sigs: &mut [SigEntry], v: Verdict) {
    for e in sigs.iter_mut().filter(|e| e.sig.len() == 65) {
        e.sig[64] = if v == Verdict::NotCanonical { 0x11 } else { 27 };
    }
}

/// Step 8 (CHAIN-SPEC 1.5): chain-tx's `envelope::verify_signature` over
/// the admitted transaction, with the model's verdict fed in as its
/// verifier. The reject, its code and its item, are chain-tx's.
fn step_8(a: &chain_tx::Admitted, v: Verdict) -> Result<(), Reject> {
    let model = Model {
        signer: a.signer_address().unwrap_or_default(),
        holds: v != Verdict::DoesNotVerify,
        calls: std::cell::Cell::new(0),
    };
    chain_tx::envelope::verify_signature(a, None, &model).map(|_| ())
}

/// One case: chain-tx's result.
fn replay(c: &Value) -> Result<(), Reject> {
    let i = &c["input"];
    match c["fn"].as_str().unwrap() {
        "envelope" => {
            let mut rules = rules_of(&i["rules"]);
            let h = header(&i["envelope"], None);
            let raw = build(&i["envelope"], h.clone(), signatures(None, &h), &body(None), &mut rules);
            steps_1_to_6(&raw, &rules)
        }
        "transfer" => {
            let mut rules = rules_of(&i["rules"]);
            let h = header(&i["envelope"], Some(&i["header"]));
            let v = verdict(i);
            let mut sigs = signatures(Some(&i["signatures"]), &h);
            sign(&mut sigs, v);
            let raw = build(&i["envelope"], h.clone(), sigs, &body(Some(&i["body"])), &mut rules);
            admit(&raw, &rules)
                .and_then(|a| step_7(i, &h).map(|()| a))
                .and_then(|a| step_8(&a, v))
                .and_then(|()| step_9(c, &h))
        }
        f => panic!("{f}"),
    }
}

/// An item's verdict under rule version 1, for a block of `network`.
fn item(it: &Value, network: &[u8; 32]) -> &'static str {
    let rules = Rules::v1(*network);
    let section = n(&it["section"]);
    let kind = it.get("kind").map(n);
    if section == u64::from(chain_tx::rules::SECTION_TXS) {
        // The copy check: step 1, the gate among its checks, and the
        // network the item carries.
        let env = serde_json::json!({
            "network": it["network"], "opType": it["opType"], "opVersion": it["opVersion"], "ruleVersion": 1,
            "schema": 0x4001, "schemaVersion": 1, "bytes": 300, "headerFault": null, "bodyFault": null,
        });
        let mut r = rules.clone();
        let h = header(&env, None);
        let raw = build(&env, h.clone(), signatures(None, &h), &body(None), &mut r);
        let step1 = SignedTx::decode_admitted(&raw, &r);
        return if step1.is_err() || b32(&it["network"]) != *network { "badCopy" } else { "ok" };
    }
    if !(1..=12).contains(&section) || rules.section_cap(section as u16).max_items == 0 {
        return "invalid";
    }
    let kind_ok = match section {
        // SYSTEM: chain-exec's kinds, TDH_DAILY_APPLY alone.
        2 => kind == Some(1),
        // AUTH and FAULTS: the item's own decoding refuses another kind.
        4 => {
            consensus::decode_auth_item(&(kind.unwrap() as u16).to_be_bytes()).err().map(|r| r.code)
                != Some(codes::AUTH_KIND)
        }
        5 => {
            consensus::decode_fault_item(&(kind.unwrap() as u16).to_be_bytes()).err().map(|r| r.code)
                != Some(codes::FAULT_KIND)
        }
        _ => true,
    };
    if kind_ok {
        "ok"
    } else {
        "invalid"
    }
}

/// A block's verdict: a bad copy first, then an invalid item.
fn block(items: &[Value], network: &[u8; 32]) -> &'static str {
    let v: Vec<&str> = items.iter().map(|it| item(it, network)).collect();
    if v.contains(&"badCopy") {
        "badCopy"
    } else if v.contains(&"invalid") {
        "invalid"
    } else {
        "ok"
    }
}

/// The cases that differ, as (id, the side 1.3 supports). None at
/// draft A: the session-key and authRef transfers that differed at
/// draft C give the reference's 0x010E, header field 5, as chain-tx does;
/// the body faults are ones a transfer's body carries; and FAULTS' kinds 3
/// and 4, which 8.5 opens and the model
/// refused, pass the model (item/faults-3-foreign-keys,
/// item/faults-4-part), kind 5 still invalid. Two since P61 1.14 (rule
/// version 6): IDENTITY_JOIN (0x010F) and IDENTITY_REMOVE (0x0110) are
/// defined operations, so a rule version that doesn't accept them refuses
/// them 0x0107 at step 1, where the model's registry, which predates them,
/// gives 0x0106. The Lean lane's rule version 6 rows move them. One since
/// P65 (the pTDH row): 0x0801, PTDH_GRANT, the same way. One since rule
/// version 9's wallet rules: 0x0140, WALLET_LOCK, the same way; one since
/// the identity extras (rule version 10): 0x0130, HANDLE_RELEASE; one
/// since escrow (P61 "Escrow: rule version 11"): 0x0B01, ESCROW_CREATE;
/// two since rule version 13: 0x0D01 and 0x0D02, P40's Ethereum
/// operations; one since messaging devices (P61 "Messaging devices and
/// records", rule version 18): 0x0210, MLS_DEVICE_SET, the same way; and
/// one since private groups (P61 "Private groups", rule version 18):
/// 0x0510, PRIVATE_GROUP_CREATE, the same way.
const DIFFERS: [(&str, &str); 10] = [
    ("registry/0x010f-IDENTITY_GROUP_RESERVED", "P61 1.14: 0x010F IDENTITY_JOIN defined, 0x0107"),
    ("registry/0x0130-HANDLE_RELEASE_RESERVED", "rule version 10: 0x0130 HANDLE_RELEASE defined, 0x0107"),
    ("registry/0x0140-SHARED_LATER_RESERVED", "rule version 9 (proposed): 0x0140 WALLET_LOCK defined, 0x0107"),
    ("registry/0x0210-MLS_DEVICE_SET_RESERVED", "rule version 18 (proposed): 0x0210 MLS_DEVICE_SET defined, 0x0107"),
    ("registry/0x0510-PRIVATE_GROUP_CREATE_RESERVED", "rule version 18: 0x0510 PRIVATE_GROUP_CREATE defined, 0x0107"),
    ("registry/0x0801-XTDH_GRANT_CREATE_RESERVED", "P65: 0x0801 PTDH_GRANT defined, 0x0107"),
    ("registry/0x0b01-ESCROW_CREATE_RESERVED", "P61 escrow: 0x0B01 ESCROW_CREATE defined, 0x0107"),
    (
        "registry/0x0d01-EXTERNAL_CHECKPOINT_SUBMIT",
        "P61 rule version 13: 0x0D01 EXTERNAL_CHECKPOINT_SUBMIT defined, 0x0107",
    ),
    ("registry/0x0d02-EXTERNAL_INPUT_SUBMIT", "P61 rule version 13: 0x0D02 EXTERNAL_INPUT_SUBMIT defined, 0x0107"),
    ("registry/0x0110-UNDEFINED", "P61 1.14: 0x0110 IDENTITY_REMOVE defined, 0x0107"),
];

#[test]
fn the_lean_lanes_rule_version_1() {
    let v = file();
    assert_eq!((v["format"].as_str(), v["machine"].as_str()), (Some("6529-sm-vectors/1"), Some("rule_v1")));
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 195);
    let (mut differ, mut counts) = (Vec::new(), std::collections::BTreeMap::new());
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let f = c["fn"].as_str().unwrap();
        *counts.entry(f).or_insert(0) += 1;
        let agree = match f {
            "envelope" | "transfer" => {
                let got = replay(c);
                let ok = agrees(&got, refusal(&c["expect"]));
                if !ok {
                    eprintln!("{id}: theirs {}, ours {}", c["expect"], show(&got));
                }
                ok
            }
            "item" => {
                let i = &c["input"];
                item(&i["item"], &b32(&i["network"])) == c["expect"].as_str().unwrap()
            }
            "block" => {
                let i = &c["input"];
                block(i["items"].as_array().unwrap(), &b32(&i["network"])) == c["expect"].as_str().unwrap()
            }
            f => panic!("{id}: fn {f}"),
        };
        if !agree {
            differ.push(id);
        }
    }
    assert_eq!(
        counts.into_iter().collect::<Vec<_>>(),
        [("block", 6), ("envelope", 102), ("item", 30), ("transfer", 57)]
    );
    assert_eq!(differ, DIFFERS.map(|d| d.0).to_vec());
}
