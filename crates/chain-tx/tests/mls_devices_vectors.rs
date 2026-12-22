//! Messaging devices' stateless vectors (P61 "Messaging devices and
//! records", rule version 18; `vectors-rv15.json`, made by the
//! reference's `vectors_rv15.py` from `devices_records.py`; the fixture manifest
//! pins the copy and names its spec commit), replayed
//! against chain-tx:
//!
//! - `numbers`: the registry rows this crate's numbers lie in, the
//!   constants and the EIP-712 types; the records' rows reserved;
//! - `stepOne`: step 1 under a rule set without devices (0x0107), and the
//!   records' codes while they are provisional (0x0106), with devices or
//!   not;
//! - `largestSet`: the largest SignedTx of each signer, decoded under a
//!   rule set with devices and encoded back, the passkey wallets' (keyType
//!   6, and the phone with its keyType 5 backup) with each entry's size and
//!   signature, one over maxTxBytes (0x0103), and a KeyPackage one byte
//!   over its cap (0x0109);
//! - `signers`: the step-5 cases, and step 5 and step 6 for the others,
//!   whose step 9 chain-exec replays; a passkey wallet's case under the
//!   rule set with rule version 9's key types, its entry verified as step 8
//!   verifies it;
//! - `step6`: every step-6 rule of the two operations;
//! - `prices` and `upkeep`: 5.4's prices, bounds and the upkeep's fee, the
//!   passkey wallets' bounds, a co-signer's part, the default wallet's bound
//!   for MLS_DEVICE_SET and 3.2's commit deltas;
//! - `walletClasses` and `tableClass`: 1.29's class of each operation on a
//!   wallet (`wallet_rules::wallet_op`, `fixed_class`); the rows of
//!   `walletClasses` run through `judge`, and the `grants` cases through
//!   step 6 on every row of the table, in `wallet_rules`' own tests;
//! - `identityClasses`: the class an identity's policy gives each operation
//!   (`Admitted::policy_class`), and step 9's signers for it (`resolve`) on
//!   an identity whose POLICY rule is any 2 of 3, and on one with no policy
//!   in force.
//!
//! The records' cases are skipped and counted: their numbers stay reserved
//! until a use is decided, so no rule set of ours runs them. The stateful
//! vectors (`devices`, `keyEnds`, the signers' step 9, MERGE_WORK's unit
//! price) run in chain-exec (`handlers::devices::vectors`).

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{check_header, resolve, Account, Admitted, SignedTx};
use chain_tx::hash::{address_word, unhex, unhex32, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ids;
use chain_tx::ops::{code, Op};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::{wallet_signer, Native};
use chain_tx::testing::Wallet;
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{fixed_class, wallet_op, WalletOp};
use chain_tx::{mls_devices as md, work};
use serde_json::Value as Json;

/// The records' operations, reserved while they are provisional.
const RECORD_OPS: [u16; 2] = [0x1A01, 0x1A02];

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-rv15.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn u(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a u64: {j}"))
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap_or_else(|| panic!("not hex: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap_or_else(|| panic!("not 32 bytes: {j}"))
}

fn hex16(j: &Json) -> u16 {
    u16::from_str_radix(&s(j)[2..], 16).unwrap()
}

/// A result `[code, detail]`, detail `field << 16 | item`.
fn result(j: &Json) -> Result<(), Reject> {
    match (u(&j[0]) as u16, u(&j[1]) as u32) {
        (0, _) => Ok(()),
        (code, detail) => Err(Reject { code, detail }),
    }
}

/// A code and detail given as `"code": "0x...", "detail": n`.
fn coded(j: &Json) -> Result<(), Reject> {
    match (hex16(&j["code"]), u(&j["detail"]) as u32) {
        (0, _) => Ok(()),
        (code, detail) => Err(Reject { code, detail }),
    }
}

/// The vectors' rule sets: rule version 6's values and the definitions
/// after it, with `$fake6529` the currency (the reference's
/// `RULE_SET_V6`), without devices and with them (`mls_devices::opened`).
fn without() -> Rules {
    let mut r = Rules::ptdh_preview(ids::NETWORK_ID_VALIDATOR_2);
    r.currency_asset = ids::asset_fake6529();
    r
}

fn with() -> Rules {
    md::opened(without())
}

/// `with()` with rule version 9's wallet key types 5 and 6
/// (`passkeys::open`), which the devices' rule version sits above: the
/// reference's rule set predates them, and its passkey cases are signed and
/// pass.
fn with_passkeys() -> Rules {
    let mut r = with();
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    r.define(&d);
    r
}

/// A passkey wallet's entry (keyType 5 or 6) over `tx_id`, verified as
/// step 8 verifies its key type: the key address it proves.
fn passkey_address(tx_id: &B32, e: &SigEntry) -> [u8; 20] {
    wallet_signer(&Native, tx_id, e.key_type, &e.sig, &e.proof).expect("a passkey entry that verifies")
}

/// The body struct of an operation, and a body decoded from its CE.
fn body_struct(op: u16) -> String {
    format!("{}Body", registry().primary_type(op, 1).unwrap())
}

fn decode_body(op: u16, raw: &[u8]) -> Result<Op, Reject> {
    let mut r = Reader::new(raw);
    let v = registry().decode_body(&body_struct(op), &mut r)?;
    r.finish().map_err(Reject::new)?;
    Ok(Op::from_value(op, &v).expect("a typed body"))
}

fn body(op: u16, j: &Json) -> Op {
    decode_body(op, &bytes(j)).unwrap()
}

/// A header that passes step 5 under these rule sets but for what the test
/// sets: `principal`, `key_type`, `key_id` and `auth_ref`.
fn header(principal: B32, key_type: u8, key_id: B32, auth_ref: B32) -> TxHeader {
    let r = with();
    TxHeader {
        rule_version: r.version,
        principal,
        key_type,
        key_id,
        auth_ref,
        not_before: 1,
        expires_at: 2,
        fee_mode: r.fee_modes[0],
        max_work: 1_000_000,
        ..TxHeader::default()
    }
}

/// Step 5's header rules for operation `op`.
fn step5(h: &TxHeader, op: &Op, rules: &Rules) -> Result<(), Reject> {
    let tx = SignedTx {
        network_id: rules.network_id,
        header: h.clone(),
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    check_header(&tx, rules)
}

/// The registry rows the section's numbers lie in: the two operations and
/// the three codes assigned, as ours; 0x2233 on P58's, unnamed; MlsDevice's
/// family assigned (4.2); and the records' numbers reserved, none of them
/// ours: no schema, no code name, no row running them.
#[test]
fn numbers() {
    let v = file();
    let n = &v["numbers"];
    let c = &n["constants"];
    assert_eq!(
        (u(&c["lastResortKPMax"]), u(&c["inboxMax"]), u(&c["suitesMax"]), u(&c["lifetimeMs"])),
        (u64::from(md::KP_MAX), u64::from(md::INBOX_MAX), u64::from(md::SUITES_MAX), md::LIFETIME_MS)
    );
    let mut types = 0;
    for (name, want) in n["eip712"].as_object().unwrap() {
        if name.starts_with("Record") {
            assert!(registry().struct_names().all(|n| n != name.as_str()), "{name}");
            continue;
        }
        assert_eq!(registry().encode_type(name), s(want), "{name}");
        types += 1;
    }
    assert_eq!(types, 2);
    let mut seen = 0;
    for row in n["rows"].as_array().unwrap() {
        let (space, x, status, text) = (s(&row["space"]), hex16(&row["number"]), s(&row["status"]), s(&row["row"]));
        let provisional = text.contains("provisional");
        match space {
            "opType" if provisional => {
                assert!(registry().op(x).is_none() && RECORD_OPS.contains(&x), "0x{x:04X}");
                assert!(!with().ops.iter().any(|&(t, _)| t == x), "0x{x:04X}");
            }
            "opType" => {
                let o = registry().op(x).unwrap_or_else(|| panic!("0x{x:04X}"));
                assert!(text.contains(o.name), "0x{x:04X} {}", o.name);
                assert_eq!((md::OPS.contains(&x), status), (true, "assigned"), "0x{x:04X}");
            }
            // 0x2233 on stay P58's reservation, and the records' codes are
            // reserved; the rest name their row.
            "error" if x == 0x2233 || provisional => assert_eq!(codes::name(x), "UNNAMED", "0x{x:04X}"),
            "error" => {
                assert!(text.contains(codes::name(x)), "0x{x:04X} {}", codes::name(x));
                assert_eq!(status, "assigned", "0x{x:04X}");
            }
            "module" | "familyGroup" | "objectKind" => assert!(provisional, "{space} 0x{x:04X}"),
            // P31's MlsDevice, assigned, and the provisional Record; chain-state
            // holds MlsDevice's records (its records.rs tests).
            "family" => match x {
                0x0205 => assert_eq!((status, text.contains("MlsDevice")), ("assigned", true), "{text}"),
                0x1D01 => assert!(text.starts_with("Record") && provisional, "{text}"),
                other => panic!("family 0x{other:04X}"),
            },
            other => panic!("space {other}"),
        }
        // The records' numbers stay reserved while they are provisional.
        if provisional {
            assert_eq!(status, "reserved", "{space} 0x{x:04X}");
        }
        seen += 1;
    }
    assert_eq!(seen, 15);
}

/// Step 1: the two operations under a rule set without devices, 0x0107;
/// with devices each decodes. The records' codes are no operation, 0x0106,
/// with devices or not.
#[test]
fn step_one() {
    let v = file();
    let cases = v["stepOne"].as_array().unwrap();
    for c in cases {
        let raw = bytes(&c["signedTx"]);
        let name = s(&c["name"]);
        assert_eq!(SignedTx::decode_admitted(&raw, &without()).map(|_| ()), coded(c), "{name}");
        if hex16(&c["code"]) == codes::UNKNOWN_VERSION {
            let tx = SignedTx::decode_admitted(&raw, &with()).unwrap();
            assert!(md::OPS.contains(&tx.op_type), "{name}");
        } else {
            assert_eq!(hex16(&c["code"]), codes::UNKNOWN_OP, "{name}");
            assert_eq!(SignedTx::decode_admitted(&raw, &with()).map(|_| ()), coded(c), "{name}");
        }
    }
    assert_eq!(cases.len(), 4);
}

#[test]
fn largest_sets() {
    let v = file();
    let l = &v["largestSet"];
    let r = with();
    assert_eq!(u(&l["maxTxBytes"]), r.max_tx_bytes as u64);
    assert_eq!((u(&l["deviceValueMax"]), u(&l["deviceRecordMax"])), (md::VALUE_MAX_BYTES, md::RECORD_MAX_BYTES));
    let cases = l["cases"].as_array().unwrap();
    for c in cases {
        let (raw, name) = (bytes(&c["signedTx"]), s(&c["name"]));
        assert_eq!(raw.len() as u64, u(&c["txBytes"]), "{name}");
        // A passkey wallet's: each entry's size, and its signature over the
        // txId, verified as step 8 verifies its key type. Role 0's key is
        // the header's wallet: its key address, with rpId 6529.io, is the
        // keyId. An entry at its largest names a 64-byte rpId, so it proves
        // the same key under another key address; these cases measure
        // bytes, and step 8 would refuse that entry 0x0201. Over
        // maxTxBytes it decodes, and admission refuses it 0x0103.
        if let Some(sizes) = c.get("entries") {
            let tx = SignedTx::decode_admitted(&raw, &r).unwrap_or_else(|e| panic!("{name}: {e}"));
            let id = b32(&c["txId"]);
            assert_eq!(tx.tx_id().unwrap(), id, "{name}");
            let got: Vec<u64> =
                tx.signatures.iter().map(|e| (1 + 1 + 4 + e.sig.len() + 4 + e.proof.len()) as u64).collect();
            assert_eq!(got, sizes.as_array().unwrap().iter().map(u).collect::<Vec<_>>(), "{name}");
            let addresses: Vec<[u8; 20]> = tx.signatures.iter().map(|e| passkey_address(&id, e)).collect();
            for (e, &a) in tx.signatures.iter().zip(&addresses).filter(|(e, _)| e.role == 0) {
                let desc = chain_tx::sig::WebAuthnProof::decode(&e.proof).unwrap().key_desc;
                let rp_id = &desc[35..];
                let home = [&desc[..34], &[7u8][..], &b"6529.io"[..]].concat();
                let wallet = ids::key_address(e.key_type, &home);
                assert_eq!(address_word(&wallet), tx.header.key_id, "{name}");
                match rp_id.len() {
                    64 => assert_ne!(a, wallet, "{name}: the largest entry's own key address"),
                    _ => assert_eq!((rp_id, a), (&b"6529.io"[..], wallet), "{name}"),
                }
            }
        }
        if c.get("code").is_some() {
            assert_eq!(chain_tx::envelope::admit(&raw, &r).map(|_| ()), coded(c), "{name}");
            continue;
        }
        let tx = SignedTx::decode_admitted(&raw, &r).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(tx.op_type, code::MLS_DEVICE_SET, "{name}");
        assert!(raw.len() <= r.max_tx_bytes, "{name}");
        assert_eq!(tx.encode().unwrap(), raw, "{name}: canonical");
        assert_eq!(tx.tx_id().unwrap(), b32(&c["txId"]), "{name}");
        if let Some(b) = c.get("bodyBytes") {
            let ce = registry().encode_vec(&Ty::Struct("MlsDeviceSetBody"), &tx.body).unwrap();
            assert_eq!(ce.len() as u64, u(b), "{name}");
        }
        // The body is well formed: step 6 passes for its signer.
        let op = Op::from_value(tx.op_type, &tx.body).unwrap();
        assert_eq!(op.check(&tx.header, &r), Ok(()), "{name}");
    }
    assert_eq!(cases.len(), 10);
}

/// The step-6 vectors' session key: k1, whose keyId the session key's
/// create names.
fn k1(v: &Json) -> B32 {
    let c =
        v["step6"].as_array().unwrap().iter().find(|c| s(&c["name"]).starts_with("a session key's create")).unwrap();
    match body(code::MLS_DEVICE_SET, &c["body"]) {
        Op::MlsDeviceSet(o) => o.key_id,
        _ => unreachable!(),
    }
}

/// Every step-6 case of the two operations (P61 "Messaging devices and
/// records", step 6, the draft rules lines 26234-26251 and 26299-26301 at
/// the reference), each signer's header; the records' cases skipped.
#[test]
fn step_6() {
    let v = file();
    let key = k1(&v);
    let rules = with();
    let wallet = header([1; 32], 1, address_word(&[0xaa; 20]), ZERO32);
    let session = header([1; 32], 2, key, [0x6a; 32]);
    let cases = v["step6"].as_array().unwrap();
    let (mut ran, mut skipped) = (0, 0);
    for c in cases {
        let (op, name) = (hex16(&c["op"]), s(&c["name"]));
        if RECORD_OPS.contains(&op) {
            skipped += 1;
            continue;
        }
        assert!(c.get("decodeRefusesFirst").is_none(), "{name}");
        let h = if s(&c["signer"]) == "wallet" { &wallet } else { &session };
        let o = body(op, &c["body"]);
        assert_eq!(o.check(h, &rules), coded(c), "0x{op:04X} {name}");
        ran += 1;
    }
    assert_eq!((ran, skipped), (13, 17));
}

/// The Ed25519 base point's encoding: a strict key of prime order.
fn ed25519_base() -> B32 {
    let mut b = [0x66; 32];
    b[0] = 0x58;
    b
}

/// The signers' step 5, and step 5 and step 6 for the cases step 9 decides
/// (chain-exec replays their step 9); the records' cases skipped.
#[test]
fn signers_steps_5_and_6() {
    let v = file();
    let key = k1(&v);
    let rules = with_passkeys();
    let cases = v["signers"].as_array().unwrap();
    let (mut ran, mut skipped) = (0, 0);
    for c in cases {
        let name = s(&c["name"]);
        let hj = &c["header"];
        let h = header(b32(&hj["principal"]), u(&hj["keyType"]) as u8, b32(&hj["keyId"]), b32(&hj["authRef"]));
        // A passkey wallet's case: its entry over the txId proves the key
        // address, whose word is the header's keyId.
        if let Some(a) = c.get("keyAddress") {
            let e = SigEntry { role: 0, key_type: h.key_type, sig: bytes(&c["sig"]), proof: bytes(&c["proof"]) };
            assert_eq!(passkey_address(&b32(&c["txId"]), &e).to_vec(), bytes(a), "{name}");
            assert_eq!(address_word(&passkey_address(&b32(&c["txId"]), &e)), h.key_id, "{name}");
        }
        let op = match hex16(&c["op"]) {
            code::MLS_DEVICE_SET => Op::MlsDeviceSet(md::MlsDeviceSet {
                key_id: if h.is_session_key() { h.key_id } else { key },
                mls_sig_key: ed25519_base(),
                suites: vec![0x004E],
                last_resort_kp: vec![1; 100],
                inbox: vec![],
                expires_at: 1,
                expected_version: 1,
            }),
            code::MLS_DEVICE_REMOVE => {
                Op::MlsDeviceRemove(md::MlsDeviceRemove { key_id: h.key_id, expected_version: 1 })
            }
            other => {
                assert!(RECORD_OPS.contains(&other), "{name}");
                skipped += 1;
                continue;
            }
        };
        let want = result(&c["result"]);
        let got = step5(&h, &op, &rules).and_then(|()| op.check(&h, &rules));
        match s(&c["stage"]) {
            "step 5" => assert_eq!(got, want, "{name}"),
            "step 9" | "passes" => assert_eq!(got, Ok(()), "{name}"),
            other => panic!("{name}: stage {other}"),
        }
        ran += 1;
    }
    assert_eq!((ran, skipped), (8, 5));
}

/// The operation `op` with its zero body.
fn zero_op(op: u16) -> Op {
    let name = body_struct(op);
    let zero = registry().zero(&Ty::Struct(registry().struct_names().find(|n| *n == name).unwrap()));
    Op::from_value(op, &zero).unwrap()
}

/// 5.4's prices (P61 "Messaging devices and records", "Prices",
/// the draft rules): each
/// operation's opWork, admission opWork, worst new bytes and least maxWork
/// for each signer; CAPABILITY_REVOKE and GRANT_END one read more under
/// devices, NAMESPACE_CLEANUP unchanged; and the commit rule's deltas.
#[test]
fn prices() {
    let v = file();
    let p = &v["prices"];
    let r = with();
    let t = r.prices();
    assert_eq!((u(&p["readRU"]), u(&p["absentRU"])), (t.read(), t.absent()));
    let env = &p["envelope"];
    assert_eq!(u(&env["wallet"]), work::V6Signer::Wallet.envelope(t.read(), t.absent()));
    assert_eq!(u(&env["session"]), work::V6Signer::Session.envelope(t.read(), t.absent()));
    assert_eq!(
        (u(&p["sigWork"]["secp256k1"]), u(&p["sigWork"]["Ed25519"])),
        (work::SECP256K1_SIG_WORK, work::ED25519_SIG_WORK)
    );
    let compute = &p["compute"];
    assert_eq!(
        [u(&compute["MLS_DEVICE_SET"]), u(&compute["MLS_DEVICE_REMOVE"])],
        [md::SET_COMPUTE, md::REMOVE_COMPUTE]
    );
    let sig = |key_type: u8| {
        let len = if key_type == 2 { 64 } else { 65 };
        [SigEntry { role: 0, key_type, sig: vec![0; len], proof: vec![] }]
    };
    let ops = p["operations"].as_object().unwrap();
    let mut seen = 0;
    for (name, row) in ops {
        if name.starts_with("RECORD_") {
            continue;
        }
        let c = registry().ops().iter().find(|o| o.name == name.as_str()).unwrap().code;
        let op = zero_op(c);
        assert_eq!(work::base_op_work_in(c, &r), Some(u(&row["opWork"])), "{name}");
        assert_eq!(work::admission_op_work(&op, &r), Some(u(&row["admissionOpWork"])), "{name}");
        assert_eq!(work::handler_bound_bytes_under(&op, &r), u(&row["handlerWorstBytes"]), "{name}");
        assert_eq!(work::admission_bound(&op, &sig(1), &r, false), Some(u(&row["leastMaxWorkWallet"])), "{name}");
        let w = &row["leastMaxWorkEd25519SessionKey"];
        assert_eq!(work::admission_bound(&op, &sig(2), &r, false), Some(u(w)), "{name}");
        // A secp256k1 session key signs with a wallet's sigWork.
        assert_eq!(u(&row["leastMaxWorkSecp256k1SessionKey"]), u(&row["leastMaxWorkWallet"]), "{name}");
        // A passkey wallet (keyType 6) signs at 135,000. With its own
        // AccountPolicy record (a version 2 wallet policy), step 9 adds the
        // wallet's read at its maximum, 4,020 bytes, 48,240
        // (`wallet_rules::WALLET_POLICY_READ_MAX`, chain-exec's `tx`
        // `wallet_bound`), apart from `admission_bound`'s `has_policy`,
        // which is the identity's own policy, 48,264.
        if let Some(w) = row.get("leastMaxWorkPasskeyWallet") {
            let pw = work::admission_bound(&op, &sig(6), &r, false).unwrap();
            assert_eq!(pw, u(w), "{name}");
            let own = pw + chain_tx::wallet_rules::WALLET_POLICY_READ_MAX;
            assert_eq!(own, u(&row["leastMaxWorkPasskeyWalletWithItsPolicy"]), "{name}");
            // Both an identity policy and the wallet's own record: each
            // read at its maximum, 48,264 and 48,240.
            let both =
                work::admission_bound(&op, &sig(6), &r, true).unwrap() + chain_tx::wallet_rules::WALLET_POLICY_READ_MAX;
            assert_eq!(both, pw + work::POLICY_READ_MAX + chain_tx::wallet_rules::WALLET_POLICY_READ_MAX);
            assert_eq!(both - pw, 48_264 + 48_240, "{name}: an identity policy and the wallet's own record");
            // A co-signer: its sigWork and its AddressBinding and Receivable.
            let per = &row["perCosigner"];
            let cosigner = |key_type: u8| {
                let one = [SigEntry { role: chain_tx::header::ROLE_COSIGNER, key_type, sig: vec![], proof: vec![] }];
                work::sig_work(key_type).unwrap() + work::cosigner_reads(&one, t)
            };
            assert_eq!(
                (cosigner(1), cosigner(5), cosigner(6)),
                (u(&per["keyType1"]), u(&per["keyType5or6"]), u(&per["keyType5or6"]))
            );
            // MLS_DEVICE_SET is POLICY: on the default personal wallet the
            // phone signs it with the backup, a keyType 5 co-signer, 561,790
            // (chain-exec's rv9_wallet_rules admits it there and refuses
            // one less, 0x1009).
            assert_eq!(name, "MLS_DEVICE_SET");
            assert_eq!((own + cosigner(5), u(&row["leastMaxWorkDefaultWallet"])), (561_790, 561_790));
        }
        seen += 1;
    }
    assert_eq!((seen, ops.len()), (2, 4));
    // CAPABILITY_REVOKE's one read more under devices; GRANT_END's (from the
    // system budget, chain-exec's `items::ItemCosts`) and
    // NAMESPACE_CLEANUP's, which stays.
    let revoke = &p["capabilityRevoke"];
    assert_eq!(work::base_op_work_in(code::CAPABILITY_REVOKE, &without()), Some(u(&revoke["ruleVersion6"])));
    assert_eq!(work::base_op_work_in(code::CAPABILITY_REVOKE, &r), Some(u(&revoke["withDevices"])));
    let revoke_op = Op::CapabilityRevoke(chain_tx::ops::CapabilityRevoke {
        grant_id: [1; 32],
        expected_version: 1,
        p2p_seq_cutoff: 0,
    });
    assert_eq!(work::admission_op_work(&revoke_op, &r), Some(u(&revoke["withDevices"])));
    assert_eq!(work::admission_op_work(&revoke_op, &without()), Some(u(&revoke["ruleVersion6"])));
    let ge = &p["grantEnd"];
    assert_eq!((t.v6_grant_end(), t.v6_grant_end() + t.read()), (u(&ge["ruleVersion6"]), u(&ge["withDevices"])));
    assert_eq!(u(&p["namespaceCleanup"]), t.v6_grant_end());
    // 3.2's commit rule: the queue's part is HANDLE_COOLDOWN_END's, 690,
    // with devices as without them (GRANT_END's 22 records a unit, 572).
    let q = &p["commitRuleQueue"];
    let budget = u(&q["systemBudget"]);
    assert_eq!(budget, r.system_work_ru());
    assert_eq!((1 + budget / t.v6_handle_cooldown_end()) * 3, u(&q["handleCooldownEnd"]));
    assert_eq!((1 + budget / (t.v6_grant_end() + t.read())) * 22, u(&q["grantEnd"]));
    assert_eq!(r.system_commit_records().0, without().system_commit_records().0);
    // 3.2's commit deltas: GRANT_END's 21 and 22 records an item, at
    // 75,300 and 79,000, the queue's part HANDLE_COOLDOWN_END's either way;
    // MERGE_WORK's revoking unit 5 and 6 records at 23,700 and 27,400 RU
    // (the joint count's kinds, tests/commit_joint.rs). The queue's own
    // rule's GRANT_END items are this crate's prices: 26 of 21 and the head
    // record, 547, against 25 of 22, 551.
    let d = &p["commitDeltas"];
    let ge = |cost: u64, records: u64| (1 + budget / cost) * records;
    let pair = |j: &Json| (u(&j[0]), u(&j[1]));
    assert_eq!(pair(&d["grantEndPerItem"]), (21, 22));
    assert_eq!(pair(&d["grantEndPerBlock"]), (ge(t.v6_grant_end(), 21), ge(t.v6_grant_end() + t.read(), 22)));
    let cooldown = ge(t.v6_handle_cooldown_end(), 3);
    assert_eq!(
        pair(&d["queuePart"]),
        (cooldown.max(ge(t.v6_grant_end(), 21)), cooldown.max(ge(t.v6_grant_end() + t.read(), 22)))
    );
    assert_eq!((pair(&d["mergeRevokeUnitRU"]), pair(&d["mergeRevokeUnitRecords"])), ((23_700, 27_400), (5, 6)));
    let qr = &d["queueRule"];
    let items = (budget / t.v6_grant_end(), budget / (t.v6_grant_end() + t.read()));
    assert_eq!(pair(&qr["grantEndItems"]), items);
    assert_eq!(pair(&qr["grantEndRun"]), (items.0 * 21 + 1, items.1 * 22 + 1));
    assert_eq!(pair(&qr["grantEndRun"]), (547, 551));
    assert_eq!((u(&d["mergeDelta"]), u(&d["deltaPerBlock"])), (0, 0));
}

fn wallet_class(name: &str) -> WalletOp {
    match name {
        "POLICY" => WalletOp::Policy,
        "REVOKE" => WalletOp::Revoke,
        other => panic!("{other}"),
    }
}

/// `walletClasses` and `tableClass`: 1.29's class of each operation on a
/// wallet (P61 "Messaging devices and records", "Wallet classes",
/// the draft rules), MLS_DEVICE_SET
/// POLICY and MLS_DEVICE_REMOVE the revoke exception, through `wallet_op`
/// on its zero body and `fixed_class` on its code. The table reads no rule
/// set (step 1 refuses each operation under a rule set that does not run
/// it), so the rows hold at both rule versions the vectors name, 18 and 19.
/// The records' rows have no class here: they stay reserved.
#[test]
fn wallet_and_table_classes() {
    let v = file();
    let now = u(&v["devices"]["now"]);
    let cur = ids::asset_fake6529();
    let rows = v["walletClasses"].as_array().unwrap();
    let got: Vec<(u16, &str, usize)> =
        rows.iter().map(|c| (hex16(&c["op"]), s(&c["class"]), c["rows"].as_array().unwrap().len())).collect();
    assert_eq!(
        got,
        [
            (code::MLS_DEVICE_SET, "POLICY", 6),
            (code::MLS_DEVICE_REMOVE, "REVOKE", 6),
            (0x1A01, "EVERYDAY", 6),
            (0x1A02, "EVERYDAY", 6)
        ]
    );
    for (op, class, _) in got {
        match RECORD_OPS.contains(&op) {
            true => assert_eq!(fixed_class(op), None, "0x{op:04X}"),
            false => {
                assert_eq!(wallet_op(&zero_op(op), now, &cur), Some(wallet_class(class)), "0x{op:04X}");
                assert_eq!(fixed_class(op), Some(wallet_class(class)), "0x{op:04X}");
            }
        }
    }
    let table = v["tableClass"].as_array().unwrap();
    for c in table.iter().filter(|c| !RECORD_OPS.contains(&hex16(&c["op"]))) {
        let op = hex16(&c["op"]);
        let want = Some(wallet_class(s(&c["class"])));
        let rv = u(&c["ruleVersion"]);
        assert!(rv == 18 || rv == 19, "rule version {rv}");
        assert_eq!(wallet_op(&zero_op(op), now, &cur), want, "rule version {rv}, 0x{op:04X}");
        assert_eq!(fixed_class(op), want, "rule version {rv}, 0x{op:04X}");
        assert_eq!(rows.iter().find(|r| hex16(&r["op"]) == op).map(|r| &r["class"]), Some(&c["class"]));
    }
    let named: Vec<(u64, u16)> = table.iter().map(|c| (u(&c["ruleVersion"]), hex16(&c["op"]))).collect();
    let ops = [code::MLS_DEVICE_SET, code::MLS_DEVICE_REMOVE, 0x1A01, 0x1A02];
    let want: Vec<(u64, u16)> = [18, 19].into_iter().flat_map(|rv| ops.map(|op| (rv, op))).collect();
    assert_eq!(named, want);
}

/// `identityClasses`: the class an identity's policy gives each operation
/// (`Admitted::policy_class`; the class MLS_DEVICE_SET's own section
/// names, as 1.28 names DECISION_EXPORT_SET's, the draft rules lines
/// 26137-26142) and step 9's signers for it
/// (`resolve`), as the reference checks them (`accounts.check_policy_signers`):
/// identity P, with wallets A, B, C and E bound, each the multisig vectors'
/// wallet of its label, under any 2 of A, B and C for MONEY and POLICY (the
/// file's policy, decoded). MLS_DEVICE_SET is POLICY: A alone is refused
/// 0x0212 naming the signature list, A and B pass, A, B and C are no
/// minimal set, 0x0212, and E, bound but no member, is refused 0x0205 at
/// its entry. MLS_DEVICE_REMOVE has no class: A signs it alone. With no
/// policy in force, A alone sets a device record. The records' two rows
/// are skipped.
#[test]
fn identity_classes() {
    let v = file();
    let ic = &v["identityClasses"];
    let p = b32(&ic["identity"]);
    assert_eq!(p, chain_tx::hash::keccak256(b"P61 multisig principal P"));
    let wallet = |x: &str| -> [u8; 20] {
        let a = Wallet::from_seed(format!("P61 multisig wallet {x}").as_bytes()).address();
        assert_eq!(bytes(&ic["wallets"][x]), a, "wallet {x}");
        a
    };
    let [a, b, c, e] = ["A", "B", "C", "E"].map(wallet);
    let ce = bytes(&ic["policy"]);
    let policy = Policy::from_value(&registry().decode(&Ty::Struct("Policy"), &mut Reader::new(&ce)).unwrap()).unwrap();
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let two = vec![m(0), m(1), m(2), PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![2])];
    let members = [a, b, c].iter().map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(w) }).collect();
    assert_eq!(policy, Policy::from_rules(members, vec![(class::MONEY, two.clone()), (class::POLICY, two)]));
    let bound = |w: &[u8; 20]| [a, b, c, e].contains(w);
    let accounts = [
        ("twoOfThree", Account::Identity { policy: Some(&policy), bound: &bound }),
        // No policy in force under identity policies: the executor's
        // `NoPolicy`, the identity's four wallets.
        ("none", Account::NoPolicy { bound: &bound, wallets: 4, control: false }),
    ];
    // `op` for P with entry 0 `signer` (key type 1, its address word):
    // step 9 reads the header and the body.
    let admitted = |op: Op, signer: &[u8; 20]| {
        let tx = SignedTx {
            network_id: with().network_id,
            header: header(p, 1, address_word(signer), ZERO32),
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![],
        };
        let tx_id = tx.tx_id().unwrap();
        Admitted { tx, op, tx_id, size: 0 }
    };
    let rows = ic["rows"].as_array().unwrap();
    let (mut seen, mut skipped) = (Vec::new(), 0);
    for row in rows {
        let op = hex16(&row["op"]);
        assert_eq!(u(&row["ruleVersion"]), u64::from(md::RULE_VERSION));
        if RECORD_OPS.contains(&op) {
            skipped += 1;
            continue;
        }
        let signers: Vec<[u8; 20]> = s(&row["signers"])
            .chars()
            .map(|x| match x {
                'A' => a,
                'B' => b,
                'C' => c,
                'E' => e,
                other => panic!("{other}"),
            })
            .collect();
        let name = row["policy"].as_str().unwrap_or("none");
        let account = accounts.iter().find(|(n, _)| *n == name).unwrap().1;
        let tx = admitted(zero_op(op), &signers[0]);
        let want_class = match &row["class"] {
            Json::Null => None,
            x => {
                assert_eq!(s(x), "POLICY", "0x{op:04X}");
                Some(class::POLICY)
            }
        };
        assert_eq!(tx.policy_class(), want_class, "0x{op:04X}");
        let label = format!("0x{op:04X}, {name}, {}", s(&row["signers"]));
        let expect = match s(&row["expect"]) {
            "admitted" => Ok(()),
            "0x0212" => Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)),
            "0x0205" => Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)),
            other => panic!("{other}"),
        };
        assert_eq!(resolve(&tx, &signers[1..], account).map(|_| ()), expect, "{label}");
        seen.push(label);
    }
    assert_eq!(
        seen,
        [
            "0x0210, twoOfThree, A",
            "0x0210, twoOfThree, AB",
            "0x0210, twoOfThree, ABC",
            "0x0210, twoOfThree, E",
            "0x0211, twoOfThree, A",
            "0x0210, none, A"
        ]
    );
    assert_eq!(skipped, 2);
}

/// The upkeep's fee (P61 "Messaging devices and records", "Prices"): an
/// Ed25519 session key replacing 6529.io's 2,772-byte KeyPackage, its RU
/// used, its maxWork and its fee and reserve at the floor, twelve a year.
#[test]
fn upkeep() {
    let v = file();
    let k = &v["upkeep"];
    let r = with();
    let raw = bytes(&v["largestSet"]["cases"][3]["signedTx"]);
    assert_eq!(raw.len() as u64, u(&k["txBytes"]));
    let tx = SignedTx::decode_admitted(&raw, &r).unwrap();
    let op = Op::from_value(tx.op_type, &tx.body).unwrap();
    let op_work = work::base_op_work_in(code::MLS_DEVICE_SET, &r).unwrap();
    let ru = work::ru_used(op_work, work::signatures_work(&tx.signatures).unwrap(), 0, 50);
    assert_eq!(ru, u(&k["ruUsed"]));
    let max_work = work::admission_bound(&op, &tx.signatures, &r, false).unwrap();
    assert_eq!(max_work, u(&k["maxWork"]));
    let (per_ru, per_byte) = (u128::from(u(&k["floorPerRU"])), u128::from(u(&k["floorPerByte"])));
    let fee = u128::from(ru) * per_ru + raw.len() as u128 * per_byte;
    let reserve = u128::from(max_work) * per_ru + raw.len() as u128 * per_byte;
    let n = |j: &Json| s(j).parse::<u128>().unwrap();
    assert_eq!((fee, reserve, 12 * fee + reserve), (n(&k["fee"]), n(&k["reserve"]), n(&k["feeBudgetForAYear"])));
}
