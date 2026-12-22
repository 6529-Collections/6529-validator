//! Section 1 checks transaction envelopes. The fixture manifest pins
//! the Python reference output in `vectors/spec/chain-spec-vectors.json`.
//! Sections 2 and 3 (blocks and the rule schedule) belong to other crates.
//!
//! The vectors are the later rule versions'
//! operations, CHAIN-SPEC's [L] text, so they run under rule set L
//! (appendix A), `Rules::with_later_ops`; rule version 1 itself, gated to
//! BALANCE_TRANSFER between address accounts, and 1.8's v1Admission are
//! `tests/rule_version_1.rs`'s.
//!
//! The shared-account, proposal, pending-credit and payout vectors
//! (1.9-1.12) also run steps 9 and 10, which read state this crate never
//! sees. For those cases the tests here check what the stateless steps
//! decide, what this crate hands step 9 (the co-signers and the class), and
//! what a handler computes from what it reads (the approval digest, the
//! weight sums, a rule's value), and name the part they leave to the
//! executor.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{
    self, admit, check_fee_allowance, check_window, domain_separator, verify_signature, Account, Admitted, Recovered,
    SignedTx,
};
use chain_tx::hash::{keccak256, unhex, unhex32, B32, ZERO32};
use chain_tx::ids::{self, kind};
use chain_tx::ops::{self, code, Op};
use chain_tx::schema::registry;
use chain_tx::shared::{self, PolicyFault};
use chain_tx::sig::{self, Native, SigError};
use chain_tx::testing::Wallet;
use chain_tx::{Rules, TxHeader};
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn section_1() -> Value {
    vectors()["1"].clone()
}

/// Rule version 6's vectors and section 1's admission cases after the
/// rulings of 22 November: an extract of the reference
/// draft A's vectors.json (the fixture manifest; its own `source` object).
fn rv6_vectors() -> Value {
    let path = format!("{}/vectors/spec/rv6-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

/// A line break, for a failure's list of cases.
const NL: &str = "\n";

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn b32(v: &Value) -> B32 {
    unhex32(s(v)).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(s(v)).unwrap()
}

fn code(v: &Value) -> u16 {
    u16::from_str_radix(s(v).trim_start_matches("0x"), 16).unwrap()
}

#[test]
fn covers_every_part_of_section_1() {
    let v = section_1();
    let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    let mine = [
        "network",
        "keys",
        "assets",
        "tx",
        "admission",
        "secp256k1",
        "zip215",
        "ed25519KeyAcceptance",
        "numbers",
        "holderKinds",
        "shared",
        "pending",
        "payout",
        "moreTx",
        "policyOps",
        "awardDelivery",
    ];
    // Read elsewhere: BLS validator keys and signatures sign blocks, not
    // transactions, so the consensus crate tests them; 1.8's v1Admission
    // and v1Refusals are rule_version_1.rs's.
    let elsewhere = ["blsEncodings", "v1Admission", "v1Refusals"];
    for k in &keys {
        assert!(mine.contains(k) || elsewhere.contains(k), "section 1 has {k}, which no test reads");
    }
}

#[test]
fn networks_keys_assets() {
    let v = section_1();
    let v2 = &v["network"]["validator2"];
    assert_eq!(s(&v2["chainId"]), ids::CHAIN_ID_VALIDATOR_2);
    assert_eq!(b32(&v2["networkId"]), ids::NETWORK_ID_VALIDATOR_2);
    assert_eq!(ids::network_id(s(&v2["chainId"]), &b32(&v2["genesisCommitment"])), ids::NETWORK_ID_VALIDATOR_2);
    let dev = &v["network"]["devnet"];
    assert_eq!(b32(&dev["genesisCommitment"]), keccak256(b"example genesis commitment"));
    assert_eq!(b32(&dev["networkId"]), ids::network_id_p28_devnet());
    for w in ["walletA", "walletB"] {
        let k = &v["keys"][w];
        let sk = k256::ecdsa::SigningKey::from_slice(&bytes(&k["privateKey"])).unwrap();
        let point = sk.verifying_key().to_encoded_point(false);
        let addr = &keccak256(&point.as_bytes()[1..])[12..];
        assert_eq!(addr, bytes(&k["address"]).as_slice(), "{w}");
        assert_eq!(chain_tx::hash::address_word(addr.try_into().unwrap()), b32(&k["keyId"]), "{w}");
    }
    let sess = &v["keys"]["session"];
    let key = chain_tx::testing::SessionKey::from_secret(b32(&sess["seed"]));
    assert_eq!(key.public_key(), b32(&sess["publicKey"]));
    assert_eq!(key.key_id(), b32(&sess["keyId"]));
    assert_eq!(b32(&v["assets"]["fake6529"]), ids::asset_fake6529());
    assert_eq!(b32(&v["assets"]["6529"]), ids::asset_6529());
}

#[test]
fn transactions() {
    let v = section_1();
    let t = v["tx"].as_object().unwrap();
    let mut n = 0;
    for (name, x) in t {
        if name == "note" {
            continue;
        }
        let raw = bytes(&x["signedTx"]);
        let tx = SignedTx::decode(&raw).unwrap_or_else(|r| panic!("{name}: {r}"));
        assert_eq!(tx.encode().unwrap(), raw, "{name}: one encoding");
        let primary = tx.primary_type().unwrap();
        let tx_id = tx.tx_id().unwrap();
        assert_eq!(b32(&x["txId"]), tx_id, "{name}");
        assert_eq!(b32(&x["domainSeparator"]), domain_separator(&tx.network_id), "{name}");
        // Every one is admitted on its own network under rule version 1.
        let rules = Rules::with_later_ops(tx.network_id);
        let a = admit(&raw, &rules).unwrap_or_else(|r| panic!("{name}: {r}"));
        assert_eq!(a.tx_id, tx_id);
        n += 1;
        if name == "T1devnet" {
            continue; // T1 again on the devnet: its ID and domain only.
        }
        assert_eq!(s(&x["primaryType"]), primary, "{name}");
        assert_eq!(s(&x["encodeType"]), registry().encode_type(primary), "{name}");
        assert_eq!(b32(&x["typeHash"]), registry().type_hash(primary), "{name}");
        assert_eq!(b32(&x["headerHash"]), tx.header.hash_struct(), "{name}");
        assert_eq!(b32(&x["payloadHash"]), tx.payload_hash().unwrap(), "{name}");
        let mut ce_header = Vec::new();
        tx.header.encode(&mut ce_header);
        assert_eq!(bytes(&x["ceHeader"]), ce_header, "{name}");
        let unsigned = tx.unsigned_bytes().unwrap();
        assert_eq!(bytes(&x["ceBody"]), &unsigned[4 + 32 + ce_header.len() + 4..], "{name}");
        assert_eq!(bytes(&x["signature"]), tx.signatures[0].sig, "{name}");
        assert_eq!(b32(&x["sigsHash"]), keccak256(&tx.signatures_ce()), "{name}");
        assert_eq!(b32(&x["txLeaf"]), tx.tx_leaf(&tx_id), "{name}");
        assert_eq!(x["size"].as_u64().unwrap() as usize, raw.len(), "{name}");
        if let Some(p) = x.get("principalId") {
            assert_eq!(b32(p), ids::object_id(&tx_id, 0, kind::PRINCIPAL), "{name}");
        }
        if let Some(g) = x.get("grantId") {
            assert_eq!(b32(g), ids::object_id(&tx_id, 0, kind::CAPABILITY), "{name}");
        }
    }
    assert_eq!(n, 5);
}

/// Steps 1-8: the stateless checks, the window at `tau`, then the
/// signatures with the session key state holds.
fn steps_1_to_8(raw: &[u8], tau: u64, session_key: Option<B32>) -> Result<(Admitted, Recovered), Reject> {
    let rules = Rules::with_later_ops(ids::NETWORK_ID_VALIDATOR_2);
    let a = admit(raw, &rules)?;
    check_window(&a.tx.header, tau)?;
    let signers = verify_signature(&a, session_key.as_ref(), &Native)?;
    Ok((a, signers))
}

/// Steps 1-8 for one admission case, as a code.
fn judge(raw: &[u8], tau: u64, session_key: Option<B32>) -> (u16, u32) {
    match steps_1_to_8(raw, tau, session_key) {
        Ok(_) => (codes::OK, 0),
        Err(r) => (r.code, r.detail),
    }
}

/// A case's verdict: its code, and its detail (P40 2.6, as CHAIN-SPEC 5.5
/// pins it), which every stateless vector records.
fn verdict(c: &Value) -> (u16, u32) {
    let detail = c["detail"].as_u64().unwrap_or_else(|| panic!("{}: no detail", s(&c["name"])));
    (code(&c["expect"]), detail as u32)
}

#[test]
fn every_admission_case() {
    // The Rule 6 fixture `vectors/spec/rv6-vectors.json` covers
    // the rules, codes and details of step 6. Its 116 original cases
    // include transfer bounds and an IDENTITY_CREATE handle with a
    // trailing newline. Four more cover the 22 November decisions in
    // P40 section 5.3. Two spaces in a row are valid in a category, so
    // that test now names another category (0x010D, field 5); a '#' name and a name starting with '('
    // still fail it (0x010B); and two names with , ! ? ( ) and doubled
    // spaces are admitted.
    let v = rv6_vectors();
    let cases = v["1"]["admission"].as_array().unwrap();
    assert_eq!(cases.len(), 120);
    let mut wrong = Vec::new();
    for c in cases {
        let name = s(&c["name"]);
        let sk = c["sessionKey"].as_str().map(|k| unhex32(k).unwrap());
        let got = judge(&bytes(&c["signedTx"]), c["tauMs"].as_u64().unwrap(), sk);
        if got != verdict(c) {
            wrong.push(format!(
                "{name}: got {:04X}/{:08X}, want {:04X}/{:08X}",
                got.0,
                got.1,
                verdict(c).0,
                verdict(c).1
            ));
        }
    }
    assert!(wrong.is_empty(), "{} cases:{}{}", wrong.len(), NL, wrong.join(NL));
}

#[test]
fn secp256k1_cases() {
    let v = section_1();
    let x = &v["secp256k1"];
    let eth = &x["ethereumKey"];
    let sk = k256::ecdsa::SigningKey::from_slice(&bytes(&eth["privateKey"])).unwrap();
    let point = sk.verifying_key().to_encoded_point(false);
    assert_eq!(&keccak256(&point.as_bytes()[1..])[12..], bytes(&eth["address"]).as_slice());
    // RFC 6979's deterministic nonce, as k256 signs: the same signature.
    let r = &x["rfc6979"];
    let sk = k256::ecdsa::SigningKey::from_slice(&bytes(&r["privateKey"])).unwrap();
    let (sig, rid) = sk.sign_prehash_recoverable(&bytes(&r["digest"])).unwrap();
    let (sig, odd) = match sig.normalize_s() {
        Some(low) => (low, !rid.is_y_odd()),
        None => (sig, rid.is_y_odd()),
    };
    let mut ours = sig.to_bytes().to_vec();
    ours.push(27 + odd as u8);
    assert_eq!(ours, bytes(&r["signature"]));
    let signer: [u8; 20] = bytes(&x["signer"]).try_into().unwrap();
    let cases = x["recover"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for c in cases {
        let name = s(&c["name"]);
        let sig = bytes(&c["signature"]);
        let got = match <[u8; 65]>::try_from(sig.as_slice()) {
            Err(_) => codes::SIGNATURE_LIST,
            Ok(sig65) => match sig::recover_secp256k1(&b32(&c["digest"]), &sig65) {
                Ok(a) if a == signer => codes::OK,
                Ok(_) => codes::BAD_SIGNATURE,
                Err(e) if e.is_encoding() => codes::NONCANONICAL_SIGNATURE,
                Err(_) => codes::BAD_SIGNATURE,
            },
        };
        assert_eq!(got, code(&c["expect"]), "{name}");
    }
}

#[test]
fn zip215_cases_and_key_acceptance() {
    let v = section_1();
    let cases = v["zip215"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for c in cases {
        let name = s(&c["name"]);
        let sig: [u8; 64] = bytes(&c["signature"]).try_into().unwrap();
        let got = match sig::verify_ed25519(&b32(&c["publicKey"]), &bytes(&c["message"]), &sig) {
            Ok(()) => codes::OK,
            Err(SigError::NonCanonicalS) => codes::NONCANONICAL_SIGNATURE,
            Err(_) => codes::BAD_SIGNATURE,
        };
        assert_eq!(got, code(&c["zip215"]), "{name}");
        // A batch of one gives the same verdict.
        let mut b = sig::Ed25519Batch::new();
        b.push(b32(&c["publicKey"]), &bytes(&c["message"]), sig);
        assert_eq!(b.verify(), got == codes::OK, "{name}: batch");
    }
    let keys = v["ed25519KeyAcceptance"].as_array().unwrap();
    assert_eq!(keys.len(), 7);
    for k in keys {
        let name = s(&k["name"]);
        assert_eq!(sig::is_enrollable_ed25519_key(&b32(&k["publicKey"])), k["accepted"].as_bool().unwrap(), "{name}");
    }
}

#[test]
fn number_kinds() {
    use chain_tx::numbers::NumberKind;
    let v = section_1();
    let kinds = v["numbers"]["kinds"].as_object().unwrap();
    for (k, d) in kinds {
        let n: u8 = k.parse().unwrap();
        let scope = s(&d["scope"]);
        match NumberKind::from_u8(n) {
            Some(kind) => {
                assert_eq!(format!("{kind:?}").to_uppercase().replace('_', ""), s(&d["name"]).replace('_', ""));
                assert_eq!(kind.per_principal(), scope == "principal", "{k}");
                assert!(scope != "reserved");
            }
            None => {
                assert_eq!(scope, "reserved", "{k}");
                assert!(chain_tx::numbers::RESERVED_KINDS.contains(&n), "{k}");
            }
        }
    }
    // The family keys are chain-state's; the holder kinds too.
}

// ------------------------------------------------- 1.9 shared accounts

/// The reference's `TAU`, the time it judges its 1.9-1.11 transactions
/// at: a minute past their headers' `notBefore`.
fn tau(v: &Value) -> u64 {
    header_s(v).not_before + 60_000
}

/// The 1.9 vectors' wallets A-E, rebuilt from the reference's seeds
/// (`keccak256("P61 multisig wallet " + name)`), so this test can sign new
/// transactions as them.
fn vector_wallet(v: &Value, name: &str) -> Wallet {
    let w = Wallet::from_seed(format!("P61 multisig wallet {name}").as_bytes());
    assert_eq!(w.address().to_vec(), bytes(&v["shared"]["wallets"][name]), "wallet {name}");
    w
}

/// T6's header: wallet A for shared account S.
fn header_s(v: &Value) -> TxHeader {
    SignedTx::decode(&bytes(&v["shared"]["T6"]["signedTx"])).unwrap().header
}

/// `moreTx`'s PAYOUT_SET header: wallet A for identity P, the reference's
/// `header("A")`.
fn header_p(v: &Value) -> TxHeader {
    SignedTx::decode(&bytes(&v["moreTx"]["PAYOUT_SET"]["signedTx"])).unwrap().header
}

/// A transaction of P's, signed by wallet A alone.
fn signed_for_p(v: &Value, op: &Op) -> Vec<u8> {
    cosigned_for_p(v, op, "A")
}

/// A transaction of P's: the first wallet named in `signers` ("AB") signs,
/// the rest co-sign, listed by ascending address as step 7 requires.
fn cosigned_for_p(v: &Value, op: &Op, signers: &str) -> Vec<u8> {
    cosigned(v, header_p(v), op, signers)
}

/// A transaction with `header`, signed by the wallets named in `signers` as
/// `cosigned_for_p` signs; the header's keyId becomes the first one's.
fn cosigned(v: &Value, header: TxHeader, op: &Op, signers: &str) -> Vec<u8> {
    let mut tx = SignedTx {
        network_id: ids::NETWORK_ID_VALIDATOR_2,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let mut wallets: Vec<Wallet> = signers.chars().map(|w| vector_wallet(v, &w.to_string())).collect();
    wallets[1..].sort_by_key(Wallet::address);
    // Entry 0's wallet is the header's key.
    tx.header.key_id = wallets[0].key_id();
    let id = tx.tx_id().unwrap();
    for (i, w) in wallets.iter().enumerate() {
        tx.signatures.push(if i == 0 { w.entry(&id) } else { w.cosigner_entry(&id) });
    }
    tx.encode().unwrap()
}

/// A node as the vectors give one: with its class in a policy's flat list,
/// without in a bare rule (`directMode`, `stateful`).
fn json_node(n: &Value) -> shared::PolicyNode {
    shared::PolicyNode {
        class: n["class"].as_u64().unwrap_or(0) as u8,
        op: n["op"].as_u64().unwrap() as u8,
        inputs: n["inputs"].as_array().unwrap().iter().map(|i| i.as_u64().unwrap() as u8).collect(),
        arg: bytes(&n["arg"]),
    }
}

fn json_nodes(j: &Value) -> Vec<shared::PolicyNode> {
    j.as_array().unwrap().iter().map(json_node).collect()
}

fn json_policy(j: &Value) -> shared::Policy {
    shared::Policy {
        version: j["version"].as_u64().unwrap() as u8,
        members: j["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| shared::PolicyMember { kind: m["kind"].as_u64().unwrap() as u8, id: b32(&m["id"]) })
            .collect(),
        nodes: json_nodes(&j["nodes"]),
    }
}

fn v1() -> Rules {
    Rules::with_later_ops(ids::NETWORK_ID_VALIDATOR_2)
}

/// Member indexes of the wallets named in `signers` ("AB"), with the
/// members named in `members` ("ABC").
fn member_set(members: &str, signers: &str) -> u16 {
    signers.chars().map(|c| 1u16 << members.find(c).unwrap()).fold(0, |a, b| a | b)
}

#[test]
fn shared_policy_bytes_and_limits() {
    let v = section_1();
    let x = &v["shared"];
    // The 2-of-3 policy's CE bytes.
    let p = json_policy(&x["policy"]["policy"]);
    assert_eq!(p.encode().unwrap(), bytes(&x["policy"]["ce"]));
    assert_eq!(p.check(&v1()), Ok(()));
    // 35 policies the limits refuse, each for the reason the reference
    // gives. Where it lists more than one, this crate's check stops at the
    // first; the verdict is the same.
    let refusals = x["policyRefusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 35);
    for c in refusals {
        let name = s(&c["name"]);
        let failures: Vec<&str> = c["failures"].as_array().unwrap().iter().map(s).collect();
        let want = match failures.as_slice() {
            ["1 to maxSharedMembers members", ..] => PolicyFault::MemberCount,
            ["node 1: inputs are earlier nodes"] => PolicyFault::ForwardInput(1),
            ["depth at most 4"] => PolicyFault::Depth,
            ["one rule per class, MONEY and POLICY present"] => PolicyFault::Classes,
            ["node 0: member index in range"] => PolicyFault::MemberIndex(0),
            ["only MONEY may be a proposal-mode rule"] => PolicyFault::ProposalClass,
            ["each class's nodes one run, classes ascending"] => PolicyFault::Runs,
            ["a member at most once per rule"] => PolicyFault::MemberTwice,
            ["node 2: inputs distinct"] => PolicyFault::RepeatedInput(2),
            ["every node reaches the root"] => PolicyFault::Unreachable,
            ["at most 32 nodes per class"] => PolicyFault::RunLength,
            ["at most 8 weight nodes"] => PolicyFault::WeightNodes,
            ["at most 2,000 bytes"] => PolicyFault::Size,
            ["node 2: k from 1 to its inputs"] => PolicyFault::AtLeastK(2),
            ["version 1"] => PolicyFault::Version,
            ["each member a WALLET address word"] => PolicyFault::MemberKind,
            ["each member id non-zero (1.6)"] => PolicyFault::MemberZero,
            ["node 0: a defined op and its argument"] => PolicyFault::NodeOp(0),
            ["members distinct"] => PolicyFault::MembersRepeat,
            ["node 0: inputs only for ALL, ANY, AT_LEAST", ..] => PolicyFault::Inputs(0),
            ["node 1: inputs only for ALL, ANY, AT_LEAST"] => PolicyFault::Inputs(1),
            other => panic!("{name}: no fault for {other:?}"),
        };
        // The later cases carry their policy; for the earlier, built in the
        // reference's script, the vector carries only the verdict, so they
        // are rebuilt here. One case lowers maxSharedMembers.
        let refused = c.get("policy").map_or_else(|| rebuild_refused(&p, name), json_policy);
        let rules = match c.get("maxSharedMembers") {
            Some(m) => Rules { max_shared_members: m.as_u64().unwrap() as usize, ..v1() },
            None => v1(),
        };
        assert_eq!(refused.check(&rules), Err(want), "{name}");
        // As a SHARED_CREATE, step 6 refuses each with 0x010D naming the
        // policy as a whole (detail 0). Seventeen members pass CE's maximum,
        // which this crate will not encode; `seventeen_members_fail_decoding`
        // in tests/admission.rs sends those bytes (0x0109, detail 0).
        if name != "seventeen members" {
            let raw = signed_for_p(&v, &Op::SharedCreate(refused));
            let got = admit(&raw, &rules).map(|_| ()).map_err(|r| (r.code, r.detail));
            assert_eq!(got, Err((codes::FIELD_RULE, 0)), "{name}");
        }
    }
}

#[test]
fn shared_policy_set_work() {
    // CHAIN-SPEC 5.4: POLICY_SET's subset charge, from the body and whether
    // a policy is in force.
    let v = section_1();
    let cases = v["shared"]["policySetWork"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        let name = s(&c["name"]);
        let p = json_policy(&c["policy"]);
        let in_force = c["policyInForce"].as_bool().unwrap();
        assert_eq!(shared::policy_set_work(&p, in_force), c["ru"].as_u64().unwrap(), "{name}");
    }
}

/// The reference's `sized_policy(target)`: a direct-mode policy of exactly
/// `target` CE bytes, 16 members and three rules, each 16 MEMBER nodes, 15
/// AT_LEAST 1 nodes and an ANY of those as the root. A rule is 186 + 12 x
/// 15 bytes plus its AT_LEAST inputs, spread as evenly as they go.
fn sized_policy(target: usize) -> shared::Policy {
    use shared::{node, PolicyNode};
    let members: Vec<shared::PolicyMember> =
        (1..=16u8).map(|i| shared::PolicyMember { kind: 1, id: chain_tx::hash::address_word(&[i; 20]) }).collect();
    let rest = target - (1 + 4 + 16 * 33 + 4);
    let rules = (0..3usize)
        .map(|c| {
            let size = rest / 3 + usize::from(c < rest % 3);
            let s = size - 186 - 12 * 15;
            assert!((16..=15 * 16).contains(&s), "{target}");
            let mut nodes: Vec<PolicyNode> = (0..16).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect();
            for i in 0..15 {
                let n = s / 15 + usize::from(i < s % 15);
                let mut inputs: Vec<u8> = (0..n).map(|t| ((i + t) % 16) as u8).collect();
                inputs.sort_unstable();
                nodes.push(PolicyNode::new(node::AT_LEAST, inputs, vec![1]));
            }
            nodes.push(PolicyNode::new(node::ANY, (16..31).collect(), vec![]));
            (c as u8 + 1, nodes)
        })
        .collect();
    let p = shared::Policy::from_rules(members, rules);
    assert_eq!(p.encode().unwrap().len(), target);
    p
}

#[test]
fn shared_value_bounds() {
    // CHAIN-SPEC 1.9, 3.2 and 4.1: a 2,000-byte policy passes, and
    // maxPayoutRecipients stops at 58. The two values these bound,
    // AccountPolicy's and PayoutRoute's, are chain-state's to encode.
    let v = section_1();
    let x = &v["shared"]["valueBounds"];
    assert_eq!(x["valueMaxBytes"], 4_096);
    assert_eq!(x["policyMaxBytes"].as_u64(), Some(shared::MAX_POLICY_BYTES as u64));
    assert_eq!(x["maxPayoutRecipients"].as_u64(), Some(chain_tx::rules::MAX_ROUTE_RECIPIENTS as u64));
    let p = json_policy(&x["policy"]);
    assert_eq!(p, sized_policy(shared::MAX_POLICY_BYTES), "the reference's sized_policy");
    assert_eq!(p.encode().unwrap().len() as u64, x["policyCeLength"].as_u64().unwrap());
    assert_eq!(p.check(&v1()), Ok(()));
    assert_eq!(sized_policy(shared::MAX_POLICY_BYTES + 1).check(&v1()), Err(PolicyFault::Size));
}

/// The 24 refused policies of the reference's `multisig()`, over the
/// 2-of-3 policy `p` (members A, B, C; MONEY 2 of 3, POLICY 3 of 3).
fn rebuild_refused(p: &shared::Policy, name: &str) -> shared::Policy {
    use shared::{class, node, PolicyNode};
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let all = |inputs: Vec<u8>| PolicyNode::new(node::ALL, inputs, vec![]);
    let any = |inputs: Vec<u8>| PolicyNode::new(node::ANY, inputs, vec![]);
    let k = |k: u8, inputs: Vec<u8>| PolicyNode::new(node::AT_LEAST, inputs, vec![k]);
    let two = |money: Vec<PolicyNode>, policy: Vec<PolicyNode>| {
        shared::Policy::from_rules(p.members[..2].to_vec(), vec![(class::MONEY, money), (class::POLICY, policy)])
    };
    let sixteen = || -> Vec<shared::PolicyMember> {
        (1..=16u8).map(|i| shared::PolicyMember { kind: 1, id: chain_tx::hash::address_word(&[i; 20]) }).collect()
    };
    // The reference's `wide(n)`: 16 MEMBER nodes, AT_LEAST 1, 2, ... of all
    // of them, and an ANY of those last.
    let wide = |n: u8| -> Vec<PolicyNode> {
        let mut nodes: Vec<PolicyNode> = (0..16).map(m).collect();
        nodes.extend((0..n - 17).map(|j| k(1 + j, (0..16).collect())));
        nodes.push(any((16..n - 1).collect()));
        nodes
    };
    let weight = || {
        PolicyNode::new(node::TDH_COUNT, vec![], [5u64.to_be_bytes().to_vec(), 1u32.to_be_bytes().to_vec()].concat())
    };
    let mut q = p.clone();
    match name {
        "seventeen members" => {
            q.members = (1..=17u8)
                .map(|i| shared::PolicyMember { kind: 1, id: chain_tx::hash::address_word(&[i; 20]) })
                .collect();
        }
        "a forward input" => q.set_rule(class::MONEY, vec![m(0), all(vec![2]), m(1)]),
        "depth 5" => {
            q = two(
                vec![m(0), all(vec![0]), all(vec![1]), all(vec![2]), all(vec![3])],
                vec![m(0), m(1), k(2, vec![0, 1])],
            );
        }
        "no POLICY rule" => q.nodes.retain(|n| n.class == class::MONEY),
        "POLICY's nodes before MONEY's" => {
            let (money, policy): (Vec<_>, Vec<_>) = p.nodes.iter().cloned().partition(|n| n.class == class::MONEY);
            q.nodes = [policy, money].concat();
        }
        "a member index out of range" => q = two(vec![m(2)], vec![m(0)]),
        "one member twice in a rule" => {
            q = two(vec![m(0), m(0), k(2, vec![0, 1])], vec![m(0), m(1), k(2, vec![0, 1])]);
        }
        "an input twice" => q = two(vec![m(0), m(1), k(2, vec![0, 0])], vec![m(0), m(1), k(2, vec![0, 1])]),
        "a weight node in the POLICY rule" => q = two(vec![m(0)], vec![weight()]),
        "a node no path from the root reaches" => q = two(vec![m(0), m(1), all(vec![0])], vec![m(0)]),
        "33 nodes in one class" => {
            q = shared::Policy::from_rules(sixteen(), vec![(class::MONEY, wide(33)), (class::POLICY, vec![m(0)])]);
        }
        "nine weight nodes" => {
            let mut money = vec![weight(); 9];
            money.push(any((0..9).collect()));
            q = two(money, vec![m(0)]);
        }
        "2,355 bytes" => {
            q = shared::Policy::from_rules(
                sixteen(),
                vec![(class::MONEY, wide(32)), (class::POLICY, wide(32)), (class::RECOVERY, wide(32))],
            );
            assert_eq!(q.encode().unwrap().len(), 2_355);
        }
        "2,001 bytes, one past the limit" => q = sized_policy(2_001),
        "a node of class 4" => {
            q = two(vec![m(0)], vec![m(1)]);
            q.nodes.push(PolicyNode { class: 4, ..m(0) });
        }
        "a WALLET id of zero, the zero address" => {
            q = two(vec![m(0)], vec![m(1)]);
            q.members[1].id = ZERO32;
        }
        "a WALLET id that is not an address word" => {
            q = two(vec![m(0)], vec![m(1)]);
            q.members[1].id = keccak256(b"not an address word");
        }
        "one member twice" => {
            q = two(vec![m(0)], vec![m(1)]);
            q.members[1] = q.members[0].clone();
        }
        "ALL with no inputs" => q = two(vec![m(0), m(1), k(2, vec![0, 1])], vec![all(vec![])]),
        "ANY with no inputs" => q = two(vec![m(0), m(1), k(2, vec![0, 1])], vec![any(vec![])]),
        "a MEMBER node with an input" => {
            q = two(vec![m(0), PolicyNode { inputs: vec![0], ..m(1) }], vec![m(1)]);
        }
        "AT_LEAST 3 of two inputs" => q = two(vec![m(0), m(1), k(3, vec![0, 1])], vec![m(0)]),
        "version 2" => q = shared::Policy { version: 2, ..two(vec![m(0)], vec![m(1)]) },
        "a member of kind 2" => {
            q = two(vec![m(0)], vec![m(1)]);
            q.members[0].kind = 2;
        }
        "no members" => {
            let m0 = |class| PolicyNode { class, ..m(0) };
            q = shared::Policy { version: 1, members: vec![], nodes: vec![m0(class::MONEY), m0(class::POLICY)] };
        }
        other => panic!("no policy for {other}"),
    }
    q
}

#[test]
fn shared_t6() {
    let v = section_1();
    let t6 = &v["shared"]["T6"];
    let raw = bytes(&t6["signedTx"]);
    let tx = SignedTx::decode(&raw).unwrap();
    assert_eq!(tx.encode().unwrap(), raw, "one encoding");
    assert_eq!(b32(&t6["txId"]), tx.tx_id().unwrap());
    assert_eq!(b32(&t6["sigsHash"]), keccak256(&tx.signatures_ce()));
    // A signs, B co-signs, for shared account S: a MONEY operation.
    let (a, recovered) = steps_1_to_8(&raw, tau(&v), None).unwrap();
    assert_eq!(a.tx.header.principal, b32(&v["shared"]["sharedAccount"]));
    assert_eq!(a.signer_address(), Some(vector_wallet(&v, "A").address()));
    assert_eq!(a.policy_class(), Some(shared::class::MONEY));
    // Step 9 under S's policy: two members of the 2-of-3 rule.
    let policy = json_policy(&v["shared"]["policy"]["policy"]);
    let signers = recovered.check_signers(&a, Account::Shared(&policy)).unwrap();
    assert_eq!(signers.cosigners, vec![vector_wallet(&v, "B").address()]);
    let mut all = vec![a.signer_address().unwrap()];
    all.extend(signers.cosigners);
    assert_eq!(policy.check_direct_signers(shared::class::MONEY, &all), Ok(()));
    assert_eq!(a.nonce_namespace(true), (a.tx.header.principal, ZERO32, a.tx.header.nonce_lane));
}

#[test]
fn shared_stateless_cases() {
    let v = section_1();
    let session = b32(&v["keys"]["session"]["publicKey"]);
    let cases = v["shared"]["stateless"].as_array().unwrap();
    assert_eq!(cases.len(), 25);
    for c in cases {
        let name = s(&c["name"]);
        let raw = bytes(&c["signedTx"]);
        // The reference gives the session key's public key where one signs.
        let key = SignedTx::decode(&raw).ok().filter(|t| t.header.key_type == 2).map(|_| session);
        let got = judge(&raw, tau(&v), key);
        assert_eq!(got, verdict(c), "{name}: got 0x{:04X}, detail 0x{:08X}", got.0, got.1);
    }
    // Two cases stop before step 8; their signatures still verify over the
    // txId this crate computes, which pins SharedCreate's and Policy's
    // EIP-712 types, and PayoutSet's, to the reference's.
    let find =
        |n: &str| SignedTx::decode(&bytes(&cases.iter().find(|c| s(&c["name"]) == n).unwrap()["signedTx"])).unwrap();
    let k0 = find("SHARED_CREATE whose AT_LEAST has k 0");
    let sig: [u8; 65] = k0.signatures[0].sig.as_slice().try_into().unwrap();
    assert_eq!(sig::recover_secp256k1(&k0.tx_id().unwrap(), &sig), Ok(vector_wallet(&v, "A").address()));
    let payout = find("PAYOUT_SET signed by a session key");
    let sig: [u8; 64] = payout.signatures[0].sig.as_slice().try_into().unwrap();
    assert_eq!(sig::verify_ed25519(&session, &payout.tx_id().unwrap(), &sig), Ok(()));
}

#[test]
fn shared_minimal_sets() {
    // Direct mode's step-9 rule over a flat 2 of 3 and a tree.
    let v = section_1();
    let cases = v["shared"]["stateful"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for c in cases {
        let name = s(&c["name"]);
        let set = member_set(s(&c["members"]), s(&c["signers"]));
        let got = shared::minimal_set_ok(&json_nodes(&c["nodes"]), set);
        assert_eq!(got, c["passes"].as_bool().unwrap(), "{name}");
    }
}

#[test]
fn shared_policy_changes() {
    // Twelve POLICY_SETs: at once when they strengthen, else after the
    // delay. Three keep MONEY's AFTER rule: node for node it applies, and
    // it waits when its MEMBER node names another address or only moves
    // its index; a RECOVERY rule added or removed waits; and so does a
    // plain rule that replaces one with a weight node.
    let v = section_1();
    let cases = v["shared"]["policyChanges"].as_array().unwrap();
    assert_eq!(cases.len(), 12);
    for c in cases {
        let name = s(&c["name"]);
        let (old, new) = (json_policy(&c["oldPolicy"]), json_policy(&c["newPolicy"]));
        assert_eq!(shared::strengthens(&old, &new), c["appliesAtOnce"].as_bool().unwrap(), "{name}");
    }
}

fn proposal(v: &Value) -> &Value {
    &v["shared"]["proposal"]
}

/// Every group of 1.12's vectors has a runner in this repository (this
/// file, or chain-exec's spec_proposals for the logs): a group a vector
/// sync brings that none lists fails here, so none is skipped in silence.
#[test]
fn every_proposal_group_has_a_runner() {
    let v = section_1();
    let listed = [
        "action",
        "aliases",
        "approverStateBytes",
        "delayCap",
        "directMode",
        "fallback",
        "limits",
        "lowerMaxRepReads",
        "rep",
        "stateless",
        "tdh",
        "tdhShare",
        "tdhSum",
        "tx",
        "types",
    ];
    for k in proposal(&v).as_object().unwrap().keys() {
        assert!(listed.contains(&k.as_str()), "proposal.{k}: a vector group no runner lists");
    }
}

/// The payment wait cap's vectors (rule version 12, 1.12 and 3.2), once
/// the vectors carry them: the policy check with and without the cap, the
/// gate, step 6's refusal and 3.2's bound.
#[test]
fn the_payment_wait_caps_vectors() {
    use chain_tx::delay_cap::{window_too_short, MAX_PROPOSAL_DELAY_HOURS, MIN_MAX_PROPOSAL_MS, RULE_VERSION};
    let v = section_1();
    // The pinned vectors may lack the group only while the table's rows
    // stop below the cap's rule version: once row 12 ships, so must they.
    // At the vector sync that brings the group, this skip becomes
    // `.expect("proposal.delayCap")`.
    let rows = chain_tx::versions::FIRST_CHAIN.len() as u32;
    let Some(x) = proposal(&v).get("delayCap") else {
        if rows >= RULE_VERSION {
            panic!("the table holds rule version {RULE_VERSION}: the vectors must carry proposal.delayCap");
        }
        return;
    };
    assert_eq!(x["maxProposalDelayHours"].as_u64(), Some(u64::from(MAX_PROPOSAL_DELAY_HOURS)));
    assert_eq!(x["leastMaxProposalMs"].as_u64(), Some(MIN_MAX_PROPOSAL_MS));
    let nid = ids::NETWORK_ID_VALIDATOR_2;
    // native membership before the cap, and with it
    let plain = Rules::control_preview(nid, 0);
    let capped = plain.clone().with_delay_cap();
    let at = |rv: u64| if rv >= u64::from(RULE_VERSION) { &capped } else { &plain };
    // The spec's gates put the cap at exactly RULE_VERSION: the first rule
    // version they cap is it, and the one before it runs none.
    let gates = x["gates"].as_array().unwrap();
    let native = |rv: u64| gates.iter().find(|c| c["nativeMembership"] == true && c["ruleVersion"] == rv);
    assert_eq!(
        native(u64::from(RULE_VERSION)).map(|c| c["delayCap"] == true),
        Some(true),
        "the spec caps {RULE_VERSION}"
    );
    assert_eq!(native(u64::from(RULE_VERSION) - 1).map(|c| c["delayCap"] == true), Some(false), "and not before");
    for c in x["policyChecks"].as_array().unwrap() {
        let name = s(&c["name"]);
        let r = if c["delayCap"].as_bool().unwrap() { &capped } else { &plain };
        let want = if c["failures"].as_array().unwrap().is_empty() { Ok(()) } else { Err(PolicyFault::DelayCap) };
        assert_eq!(json_policy(&c["policy"]).check(r), want, "{name}");
    }
    for c in x["gates"].as_array().unwrap() {
        let name = s(&c["name"]);
        let rv = c["ruleVersion"].as_u64().unwrap();
        let base = if c["nativeMembership"].as_bool().unwrap() { plain.clone() } else { Rules::with_later_ops(nid) };
        let r = if rv >= u64::from(RULE_VERSION) { base.with_delay_cap() } else { base };
        assert_eq!(r.delay_cap(), c["delayCap"].as_bool().unwrap(), "{name}");
    }
    let h = TxHeader { principal: [0x11; 32], ..TxHeader::default() };
    for c in x["step6"].as_array().unwrap() {
        let name = s(&c["name"]);
        let p = json_policy(&c["policy"]);
        let op = match code(&c["opType"]) {
            code::SHARED_CREATE => Op::SharedCreate(p),
            code::POLICY_SET => Op::PolicySet(p),
            code::RECOVERY_START => Op::RecoveryStart(p),
            other => panic!("{name}: opType 0x{other:04X}"),
        };
        let want = match code(&c["expect"]) {
            0 => Ok(()),
            k => Err(Reject::new(k)),
        };
        assert_eq!(op.check(&h, at(c["ruleVersion"].as_u64().unwrap())), want, "{name}");
    }
    // 3.2's bound: its window test, and once the table holds the cap's
    // row, Rules::faults on that row and the one before it.
    let row = |v: u32| {
        let mut r = Rules::v1(nid);
        for i in 1..=v {
            r.version = i;
            r.define(chain_tx::versions::definition(i).unwrap());
            if let Some(p) = chain_tx::versions::entry_params(i) {
                r.apply_params(&p).unwrap();
            }
        }
        r
    };
    const BOUND: &str = "maxProposalMs at least maxProposalDelayHours and a week (the payment wait cap)";
    for c in x["rule3_2"].as_array().unwrap() {
        let name = s(&c["name"]);
        let rv = c["ruleVersion"].as_u64().unwrap();
        let ms = c["maxProposalMs"].as_u64().unwrap();
        let want = c["fault"].as_bool().unwrap();
        assert_eq!(rv >= u64::from(RULE_VERSION) && window_too_short(ms), want, "{name}");
        if rows >= RULE_VERSION {
            let r = Rules { max_proposal_ms: ms, ..row(rv as u32) };
            assert_eq!(r.faults_test_only().iter().any(|f| f == BOUND), want, "{name}: Rules::faults");
        }
    }
    {
        let cases = x["preCap"].as_array().expect("preCap");
        assert!(!cases.is_empty(), "preCap");
        for c in cases {
            let name = s(&c["name"]);
            let new = json_policy(&c["policy"]);
            let want = match code(&c["expect"]) {
                0 => Ok(()),
                k => Err(Reject::new(k)),
            };
            assert_eq!(Op::PolicySet(new.clone()).check(&h, &capped), want, "{name}");
            if let Some(w) = c.get("strengthens") {
                let old = json_policy(&x["preCapPolicy"]);
                assert_eq!(shared::strengthens(&old, &new), w.as_bool().unwrap(), "{name}");
            }
        }
    }
}

fn json_transfer(j: &Value) -> ops::BalanceTransfer {
    ops::BalanceTransfer {
        asset_id: b32(&j["assetId"]),
        amount: j["amount"].as_u64().map(u128::from).unwrap_or_else(|| s(&j["amount"]).parse().unwrap()),
        recipient_kind: j["recipientKind"].as_u64().unwrap() as u8,
        recipient: b32(&j["recipient"]),
        memo: b32(&j["memo"]),
    }
}

/// A proposal's terms: PROPOSAL_CREATE's body, or the Proposal record's
/// fields of the same names (`expiresMs` for `expiresAt`).
fn json_terms(j: &Value) -> ops::ProposalCreate {
    let expires = if j["expiresAt"].is_null() { &j["expiresMs"] } else { &j["expiresAt"] };
    ops::ProposalCreate {
        account: b32(&j["account"]),
        expires_at: expires.as_u64().unwrap(),
        op_type: j["opType"].as_u64().unwrap() as u16,
        action: json_transfer(&j["action"]),
    }
}

/// The weight nodes' verdicts a Proposal record's sums give, by node index.
fn tdh_verdicts(nodes: &[shared::PolicyNode], record: &Value) -> Vec<(usize, bool)> {
    let total = u128::from(record["snapshotTotal"].as_u64().unwrap());
    let tdh: Vec<usize> = (0..nodes.len()).filter(|&i| shared::node::TDH.contains(&nodes[i].op)).collect();
    let sums = record["sums"].as_array().unwrap();
    assert_eq!(sums.len(), tdh.len());
    tdh.iter()
        .zip(sums)
        .map(|(&i, x)| {
            let sum = (u128::from(x["sum"].as_u64().unwrap()), x["count"].as_u64().unwrap() as u32);
            (i, shared::tdh_holds(&nodes[i], sum, total).unwrap())
        })
        .collect()
}

#[test]
fn proposal_types() {
    // CHAIN-SPEC 1.12's EIP-712 types, as the reference writes them.
    let v = section_1();
    let types = proposal(&v)["types"].as_object().unwrap();
    assert_eq!(types.len(), 8);
    for (name, t) in types {
        assert_eq!(registry().encode_type(name), s(&t["encodeType"]), "{name}");
        assert_eq!(registry().type_hash(name), b32(&t["typeHash"]), "{name}");
    }
}

#[test]
fn proposal_transactions() {
    // The three operations, each through steps 1-8, with its body, txId and
    // signatures hash. PROPOSAL_CREATE's txId gives the proposal its id;
    // the approvals sign the digest of its terms.
    let v = section_1();
    let x = &proposal(&v)["tx"];
    let admitted = |name: &str, op: u16| {
        let t = &x[name];
        let raw = bytes(&t["signedTx"]);
        let tx = SignedTx::decode(&raw).unwrap();
        assert_eq!(tx.op_type, op, "{name}");
        assert_eq!(tx.encode().unwrap(), raw, "{name}: one encoding");
        assert_eq!(tx.tx_id().unwrap(), b32(&t["txId"]), "{name}");
        assert_eq!(keccak256(&tx.signatures_ce()), b32(&t["sigsHash"]), "{name}");
        let (a, recovered) = steps_1_to_8(&raw, tau(&v), None).unwrap_or_else(|r| panic!("{name}: {r}"));
        // An identity with no policy signs: step 9 hands on no co-signer.
        let bound = |_: &[u8; 20]| true;
        let identity = Account::Identity { policy: None, bound: &bound };
        assert!(recovered.check_signers(&a, identity).unwrap().cosigners.is_empty());
        a
    };
    let create = admitted("PROPOSAL_CREATE", code::PROPOSAL_CREATE);
    let terms = json_terms(&x["PROPOSAL_CREATE"]["body"]);
    assert_eq!(create.op, Op::ProposalCreate(terms.clone()));
    let id = ids::proposal_id(&create.tx_id);
    let approve = admitted("PROPOSAL_APPROVE", code::PROPOSAL_APPROVE);
    let ab = &x["PROPOSAL_APPROVE"]["body"];
    assert_eq!(b32(&ab["proposalId"]), id);
    let approvals: Vec<Vec<u8>> = ab["approvals"].as_array().unwrap().iter().map(bytes).collect();
    assert_eq!(approve.op, Op::ProposalApprove(ops::ProposalApprove { proposal_id: id, approvals: approvals.clone() }));
    let digest = shared::approve_digest(&ids::NETWORK_ID_VALIDATOR_2, &id, &terms);
    assert_eq!(digest, b32(&x["PROPOSAL_APPROVE"]["approvalDigest"]));
    let wallets = &proposal(&v)["tdh"]["wallets"];
    let want: Vec<[u8; 20]> = ["whale", "h2"].iter().map(|w| bytes(&wallets[*w]).try_into().unwrap()).collect();
    assert_eq!(shared::approval_signers(&digest, &approvals, &Native), Ok(want));
    let execute = admitted("PROPOSAL_EXECUTE", code::PROPOSAL_EXECUTE);
    let reads = x["PROPOSAL_EXECUTE"]["body"]["repReads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| ops::RepRead {
            node: r["node"].as_u64().unwrap() as u8,
            approver: r["approver"].as_u64().unwrap() as u32,
        })
        .collect();
    assert_eq!(execute.op, Op::ProposalExecute(ops::ProposalExecute { proposal_id: id, rep_reads: reads }));
    // The largest PROPOSAL_APPROVE, 48 approvals, is admitted at the
    // reference's size.
    let mut big = approve.tx.clone();
    let Op::ProposalApprove(mut body) = approve.op.clone() else { unreachable!() };
    body.approvals = vec![approvals[0].clone(); 48];
    big.body = Op::ProposalApprove(body).to_value();
    let raw = big.encode().unwrap();
    assert_eq!(raw.len() as u64, x["approveOf48Bytes"].as_u64().unwrap());
    assert!(admit(&raw, &Rules::with_later_ops(ids::NETWORK_ID_VALIDATOR_2)).is_ok());
}

#[test]
fn proposal_stateless_cases() {
    // Steps 1-8 of the proposal operations and of policies with proposal
    // nodes: the code and, where the reference gives one, the detail.
    let v = section_1();
    let cases = proposal(&v)["stateless"].as_array().unwrap();
    assert_eq!(cases.len(), 33);
    for c in cases {
        let name = s(&c["name"]);
        let got = steps_1_to_8(&bytes(&c["signedTx"]), tau(&v), None).map(|_| ());
        let want = code(&c["expect"]);
        match (got, c["detail"].as_u64()) {
            (Ok(()), _) => assert_eq!(want, codes::OK, "{name}: admitted"),
            (Err(r), detail) => {
                assert_eq!(r.code, want, "{name}: got {r}");
                if let Some(d) = detail {
                    assert_eq!(u64::from(r.detail), d, "{name}: got {r}");
                }
            }
        }
    }
}

#[test]
fn proposal_nodes_in_direct_mode_and_tdh_share() {
    // Time and weight nodes read false in direct mode.
    let v = section_1();
    let cases = proposal(&v)["directMode"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for c in cases {
        let set = c["signers"].as_array().unwrap().iter().fold(0u16, |a, i| a | 1 << i.as_u64().unwrap());
        let got = shared::minimal_set_ok(&json_nodes(&c["nodes"]), set);
        assert_eq!(got, c["passes"].as_bool().unwrap(), "{}", s(&c["note"]));
    }
    // TDH_SHARE never holds over a total of zero.
    let cases = proposal(&v)["tdhShare"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for c in cases {
        let n = json_node(&c["node"]);
        let sums = (u128::from(c["sums"][0].as_u64().unwrap()), c["sums"][1].as_u64().unwrap() as u32);
        let total = u128::from(c["snapshotTotal"].as_u64().unwrap());
        assert_eq!(shared::tdh_holds(&n, sums, total), c["holds"].as_bool(), "total {total}");
    }
}

#[test]
fn proposal_under_tdh() {
    // The reference's TDH scenario, the parts that need no state: TDH_SHARE
    // 20% with a 5% cap, TDH_COUNT of 3 at 100 and DELAY 48 hours, under
    // ALL. Each APPROVE's approvals recover to the wallets it names, and
    // the counted ones' TDH gives the sums its Proposal record holds; the
    // record's sums and times give each EXECUTE's verdict. Which approvers
    // count (a principal or cluster once) is the executor's.
    let v = section_1();
    let x = &proposal(&v)["tdh"];
    let policy = json_policy(&x["policy"]);
    assert_eq!(policy.check(&v1()), Ok(()));
    assert_eq!(policy.encode().unwrap(), bytes(&x["policyCe"]));
    assert_eq!(shared::policy_hash(&policy, 0).unwrap(), b32(&x["policyHash"]));
    assert_eq!(chain_tx::hash::tag("6529.PolicyHash.v1"), b32(&vectors()["tags"]["6529.PolicyHash.v1"]));
    let id = ids::proposal_id(&b32(&x["createTxId"]));
    assert_eq!(id, b32(&x["proposalId"]));
    assert_eq!(registry().type_hash("ApproveProposal"), b32(&x["approveTypeHash"]));
    let nodes = policy.rule(shared::class::MONEY).unwrap().nodes.to_vec();
    let log = x["log"].as_array().unwrap();
    assert_eq!(log.len(), 17);
    let created = &log[1]["proposal"];
    assert_eq!(s(&created["policyHash"]), s(&x["policyHash"]));
    let terms = json_terms(created);
    let digest = shared::approve_digest(&ids::NETWORK_ID_VALIDATOR_2, &id, &terms);
    assert_eq!(digest, b32(&x["approvalDigest"]));
    let total = u128::from(created["snapshotTotal"].as_u64().unwrap());
    let tdh: Vec<usize> = (0..nodes.len()).filter(|&i| shared::node::TDH.contains(&nodes[i].op)).collect();
    let mut sums = vec![(0u128, 0u32); tdh.len()];
    let (mut approves, mut last) = (0, created);
    for step in log {
        let name = step["step"].as_str().unwrap_or("the initial records");
        let result = &step["result"];
        if let Some(approvals) = result["approvals"].as_array() {
            approves += 1;
            let approvals: Vec<Vec<u8>> = approvals.iter().map(bytes).collect();
            let entries = result["entries"].as_array().unwrap();
            let wallets: Vec<[u8; 20]> = entries.iter().map(|e| bytes(&e["wallet"]).try_into().unwrap()).collect();
            assert_eq!(shared::approval_signers(&digest, &approvals, &Native), Ok(wallets), "{name}");
            for e in entries.iter().filter(|e| e["counted"].as_bool().unwrap()) {
                let t = u128::from(e["tdh"].as_u64().unwrap());
                for (j, &i) in tdh.iter().enumerate() {
                    sums[j] = shared::tdh_add(&nodes[i], sums[j], t, total).unwrap();
                }
            }
            let record = &step["proposal"]["sums"];
            for (j, sum) in sums.iter().enumerate() {
                let want =
                    (u128::from(record[j]["sum"].as_u64().unwrap()), record[j]["count"].as_u64().unwrap() as u32);
                assert_eq!(*sum, want, "{name}: node {}", tdh[j]);
            }
        }
        let p = if step["proposal"].is_object() { &step["proposal"] } else { last };
        let bits = p["memberBits"].as_u64().unwrap() as u16;
        let ctx = |now, queued_ms| shared::Context { now_ms: now, queued_ms, weights: tdh_verdicts(&nodes, p) };
        if result["refused"].as_str() == Some("0x220D") {
            // Not even queueable, or queued and short of the delay.
            let queued = p["queuedMs"].as_u64().unwrap();
            if queued == 0 {
                assert!(!shared::evaluate_except_delay(&nodes, bits, Some(&ctx(u64::MAX, 0))), "{name}");
            } else {
                let at = queued + 48 * 3_600_000;
                assert!(!shared::evaluate(&nodes, bits, Some(&ctx(at - 1, queued))), "{name}");
                assert!(shared::evaluate(&nodes, bits, Some(&ctx(at, queued))), "{name}");
            }
        }
        if let Some(queued) = result["queuedMs"].as_u64() {
            assert!(shared::evaluate_except_delay(&nodes, bits, Some(&ctx(queued, 0))), "{name}");
            assert!(!shared::evaluate(&nodes, bits, Some(&ctx(queued, 0))), "{name}");
        }
        if result["executed"].is_object() {
            let queued = p["queuedMs"].as_u64().unwrap();
            assert!(shared::evaluate(&nodes, bits, Some(&ctx(queued + 48 * 3_600_000, queued))), "{name}");
        }
        if step["proposal"].is_object() {
            last = &step["proposal"];
        }
    }
    assert_eq!(approves, 7);
}

#[test]
fn proposal_under_rep() {
    // The reference's REP scenario, the parts that need no state: REP_SUM
    // (min 1,000, a 40% cap, floor 50) and REP_COUNT (2 approvers of 200
    // REP from 2 raters each), under ALL. Each approver's REP gives what it
    // adds or whether it counts; the EXECUTE steps list approvers by name.
    let v = section_1();
    let x = &proposal(&v)["rep"];
    let policy = json_policy(&x["policy"]);
    assert_eq!(policy.check(&v1()), Ok(()));
    assert_eq!(policy.encode().unwrap(), bytes(&x["policyCe"]));
    let nodes = policy.rule(shared::class::MONEY).unwrap().nodes.to_vec();
    let (sum, count) = (&nodes[0], &nodes[1]);
    for n in [sum, count] {
        let category = match n.args().unwrap() {
            shared::Args::RepSum { category, .. } | shared::Args::RepCount { category, .. } => category,
            other => panic!("{other:?}"),
        };
        assert_eq!(category, b32(&x["category"]));
    }
    let totals = x["approverREP"].as_object().unwrap();
    assert_eq!(totals.len(), 8);
    let total = |name: &str| {
        let t = &totals[name];
        (i128::from(t["sum"].as_i64().unwrap()), t["raters"].as_u64().unwrap())
    };
    for (name, t) in totals {
        assert_eq!(shared::rep_sum_adds(sum, total(name)), t["repSumAdds"].as_u64().map(u128::from), "{name}");
        assert_eq!(shared::rep_count_counts(count, total(name)), t["repCountCounts"].as_bool(), "{name}");
    }
    let holds = |n, names: &[&str]| shared::rep_holds(n, &names.iter().map(|w| total(w)).collect::<Vec<_>>());
    // 950 of 1,000; then R1 and R3 count.
    assert_eq!(holds(sum, &["R1", "R2", "R3"]), Some(false));
    assert_eq!(holds(count, &["R1", "R3"]), Some(true));
    // R2 has one rater and R6 120 REP.
    assert_eq!(holds(count, &["R2", "R6"]), Some(false));
    // 1,070 of 1,000: the transfer runs.
    assert_eq!(holds(sum, &["R1", "R2", "R3", "R6"]), Some(true));
    // The handler's read checks: approver 8 is past the eight approvers;
    // node 2 is the ALL node.
    let log = x["log"].as_array().unwrap();
    let refused = |i: usize| {
        let r = &log[i]["result"];
        Err((code(&r["refused"]), r["detail"].as_u64().unwrap() as u32))
    };
    let detail = |r: Result<(), Reject>| r.map_err(|r| (r.code, r.detail));
    let ex = |reads: &[(u8, u32)]| ops::ProposalExecute {
        proposal_id: b32(&x["proposalId"]),
        rep_reads: reads.iter().map(|&(node, approver)| ops::RepRead { node, approver }).collect(),
    };
    assert!(s(&log[11]["step"]).contains("approver 8"));
    assert_eq!(detail(ex(&[(0, 0), (0, 8)]).check_reads(&nodes, 8)), refused(11));
    assert!(s(&log[12]["step"]).contains("node 2"));
    assert_eq!(detail(ex(&[(2, 0)]).check_reads(&nodes, 8)), refused(12));
    assert_eq!(ex(&[(0, 0), (0, 1), (0, 2), (0, 5), (1, 0), (1, 2)]).check_reads(&nodes, 8), Ok(()));
    // The ALL category's totals: one rater rating the target in two
    // categories is two raters there.
    let all = &x["allCategory"];
    let t = |k: &str| (i128::from(all["totals"][k][0].as_i64().unwrap()), all["totals"][k][1].as_u64().unwrap());
    let min_raters_2 = count;
    assert_eq!(shared::rep_count_counts(min_raters_2, t("category")), all["repCountMinRaters2InCategory"].as_bool());
    assert_eq!(shared::rep_count_counts(min_raters_2, t("ALL")), all["repCountMinRaters2InALL"].as_bool());
}

#[test]
fn p61_type_hashes() {
    // The EIP-712 type hash of each operation CHAIN-SPEC 1.9-1.13 and 5.7 add, as
    // the reference computes it at the commit the fixture manifest pins
    // (`common.type_hash` over `envelope.NEW_OPS`).
    let pinned = [
        (0x0105, "0xcc6b5c4bdb8c10ac93e41a3a9b591e578746543d85a84bd77359b0e64f95d3a0"),
        (0x0106, "0xbbc6f556849c047ffa70248ec34ccac2953895be5ec06730ab2c545bc05bed3f"),
        (0x0108, "0x0374281f90048e3b72adcfa167b4b0c1ed4f194114abb91ad36702aa29cb6a53"),
        (0x0109, "0x53167290df2c5738e97af20a124237181e37d5cef4ff69468003534d1e962984"),
        (0x010A, "0x42682a21a6b51aa3756355d7ca6fe8d5a89f0a095bde0d9dd70e1cb6e0293624"),
        (0x010B, "0xe518cbaf3d5f9d1b7ddd162b8e1feb12eed0ea6eb62154c8563c63e477f823fc"),
        (0x010C, "0xd6e286e9a7a0262a0fbfaa21b0de3e864c285f3eb31f7c462fd5e17e49ab0f77"),
        (0x010D, "0x0afc232a8cb7c7485cd210bd39e56826243bb8f22b115649a609f42ae41d32ee"),
        (0x010E, "0xe605045c800accd7cdf0c3f77c6d5e8ea1c6f76846735bd951eea847d8f46274"),
        (0x0902, "0x79b7cfdfa46a08a3976b6d7db4ee3d83e10a41f4a867216143fe22d262a14e40"),
        (0x0903, "0x66536801abc866d79dc35cc1c4dd233d8e4f5ef82b2d6c6c73d91371c2bb3eed"),
        (0x0904, "0xf6716c9c7f767391c51dcd9f72e4b1c59883b69564b774350a7e8372db1f3c83"),
        (0x0905, "0x9676b64d120370b23313bb1b515978943d79c05958052ac42d8bc3b2d06bbf8f"),
    ];
    // P61 1.14's IDENTITY_JOIN and IDENTITY_REMOVE (rule version 6) take
    // their type hashes from the spec-reference lane's vectors once they
    // land; until then their EIP-712 forms as INTERFACES 1.6 names them.
    assert_eq!(pinned.len() + 2, chain_tx::schema::P61_OPS.len());
    for (op, name, body) in
        [(0x010F, "IdentityJoin", "IdentityJoinBody"), (0x0110, "IdentityRemove", "IdentityRemoveBody")]
    {
        assert_eq!(registry().primary_type(op, 1), Some(name), "0x{op:04X}");
        let fields = registry().fields(body).unwrap_or_else(|| panic!("{body}"));
        assert_eq!(fields.iter().map(|(n, _)| *n).collect::<Vec<_>>(), ["wallet"], "{body}");
    }
    for (op, hash) in pinned {
        assert!(chain_tx::schema::P61_OPS.contains(&op), "0x{op:04X}");
        let primary = registry().primary_type(op, 1).unwrap();
        assert_eq!(registry().type_hash(primary), unhex32(hash).unwrap(), "0x{op:04X} {primary}");
    }
}

#[test]
fn more_transactions() {
    // Six transactions with their txIds, type hashes and signature-list
    // hashes; POLICY_SET, RECOVERY_START and POLICY_CANCEL are co-signed.
    let v = section_1();
    assert_eq!(v["moreTx"].as_object().unwrap().len(), 6);
    for (name, op) in [
        ("PENDING_CLAIM", code::PENDING_CLAIM),
        ("PAYOUT_SET", code::PAYOUT_SET),
        ("SHARED_CREATE", code::SHARED_CREATE),
        ("POLICY_SET", code::POLICY_SET),
        ("RECOVERY_START", code::RECOVERY_START),
        ("POLICY_CANCEL", code::POLICY_CANCEL),
    ] {
        let x = &v["moreTx"][name];
        let raw = bytes(&x["signedTx"]);
        let tx = SignedTx::decode(&raw).unwrap();
        assert_eq!(tx.op_type, op, "{name}");
        assert_eq!(tx.encode().unwrap(), raw, "{name}");
        assert_eq!(b32(&x["txId"]), tx.tx_id().unwrap(), "{name}");
        assert_eq!(b32(&x["sigsHash"]), keccak256(&tx.signatures_ce()), "{name}");
        assert_eq!(b32(&x["typeHash"]), registry().type_hash(tx.primary_type().unwrap()), "{name}");
        let tau = tx.header.not_before;
        steps_1_to_8(&raw, tau, None).unwrap_or_else(|r| panic!("{name}: {r}"));
    }
}

// ------------------------------------------------ 1.10 pending credits

#[test]
fn pending_ids_and_claims() {
    // The log is the handlers' and the queue's: each credit's outcome and
    // the app root after it are the executor's to reproduce. What is this
    // crate's: each pending credit's id, DerivedId(sender, the sender's
    // next sequence number, 0x0905), and that a claim by an address no
    // account has bound is admitted with principal zero.
    let v = section_1();
    let p = header_p(&v).principal;
    let log = v["pending"]["log"].as_array().unwrap();
    assert!(log[0]["initialRecords"].is_array(), "the log starts from its records");
    let steps: Vec<&Value> = log.iter().filter(|e| e.get("step").is_some()).collect();
    assert_eq!(steps.len(), 27);
    // Every refusal in the log has its code in this crate's registry.
    for e in steps.iter().filter(|e| e["result"]["refused"].is_string()) {
        let c = code(&e["result"]["refused"]);
        assert!(
            matches!(
                c,
                codes::NOT_PENDING_RECIPIENT
                    | codes::PENDING_LIMIT
                    | codes::PENDING_TOO_SMALL
                    | codes::ADDRESS_BOUND
                    | codes::IDENTITY_HELD
            ),
            "{e}"
        );
    }
    // Identity Q, which the first credit pays and wallet E binds to.
    let q = b32(&steps[0]["result"]["id"]);
    let bound_to_q = steps.iter().find(|e| e["result"]["boundTo"].is_string()).unwrap();
    assert_eq!(b32(&bound_to_q["result"]["boundTo"]), q);
    let pending: Vec<B32> = steps
        .iter()
        .filter(|e| e["result"]["to"].as_str() == Some("pending"))
        .map(|e| b32(&e["result"]["id"]))
        .collect();
    assert_eq!(pending.len(), 7);
    // P sends the first six, with sequence numbers 0-5, the sixth to wallet
    // G once it is unbound; the seventh is Q's first.
    for (seq, id) in pending[..6].iter().enumerate() {
        assert_eq!(*id, ids::pending_id(&p, seq as u64), "credit {seq}");
    }
    assert_eq!(pending[6], ids::pending_id(&q, 0), "Q's credit");
    // The never-signed address is wallet D; its claim of the first credit
    // is signed by D alone, for principal zero.
    let d = vector_wallet(&v, "D");
    assert_eq!(d.address().to_vec(), bytes(&v["pending"]["addresses"]["unproven"]));
    let claim = |ids: Vec<B32>| {
        let mut tx = SignedTx {
            network_id: ids::NETWORK_ID_VALIDATOR_2,
            header: TxHeader { principal: ZERO32, key_id: d.key_id(), ..header_p(&v) },
            op_type: ops::code::PENDING_CLAIM,
            op_version: 1,
            body: Op::PendingClaim(ops::PendingClaim { pending_ids: ids }).to_value(),
            signatures: vec![],
        };
        tx.signatures = vec![d.entry(&tx.tx_id().unwrap())];
        tx.encode().unwrap()
    };
    let (a, signers) = steps_1_to_8(&claim(vec![pending[0]]), tau(&v), None).unwrap();
    assert_eq!((a.policy_class(), signers.count()), (None, 1));
    assert_eq!(a.signer_address(), Some(d.address()));
    // Step 9 then finds each item with this recipient and live. The first
    // two credits are D's; the third went to the contract address, so D's
    // claim of it is refused 0x2903, as the log's refusal shows.
    let contract: [u8; 20] = bytes(&v["pending"]["addresses"]["contract"]).try_into().unwrap();
    let now = tau(&v);
    let item = |id: &B32| match pending.iter().position(|p| p == id) {
        Some(0 | 1) => Some((d.address(), now + 30 * 86_400_000)),
        Some(2) => Some((contract, now + 30 * 86_400_000)),
        _ => None,
    };
    let Op::PendingClaim(first) = &a.op else { unreachable!() };
    assert_eq!(first.check_items(&d.address(), now, item), Ok(()));
    let (b, _) = steps_1_to_8(&claim(vec![pending[2]]), tau(&v), None).unwrap();
    let Op::PendingClaim(other) = &b.op else { unreachable!() };
    assert_eq!(other.check_items(&d.address(), now, item), Err(Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 1)));
    // A claim at the item's expiresMs is refused 0x2903 too, as the log's
    // step shows (the spec lane's ruling of 2026-11-08).
    let at_expiry = steps.iter().find(|e| s(&e["step"]).contains("expiresMs")).unwrap();
    assert_eq!(code(&at_expiry["result"]["refused"]), codes::NOT_PENDING_RECIPIENT);
    let expires = now + 30 * 86_400_000;
    assert_eq!(first.check_items(&d.address(), expires - 1, item), Ok(()));
    assert_eq!(first.check_items(&d.address(), expires, item), Err(Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 1)));
    // Two claims step 6 refuses: an empty set, and a zero id.
    let refusals = v["pending"]["schemaRefusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 2);
    for c in refusals {
        let got = judge(&bytes(&c["signedTx"]), tau(&v), None);
        assert_eq!(got, verdict(c), "{}", s(&c["name"]));
    }
    // D is unbound, so its principal-zero claim passes; once bound, 0x2101.
    assert_eq!(ops::PendingClaim::check_principal(&a.tx.header, false), Ok(()));
    assert_eq!(ops::PendingClaim::check_principal(&a.tx.header, true).map_err(|r| r.code), Err(codes::ADDRESS_BOUND));
    // Wallet E, bound to Q since its credit: a claim for principal zero
    // passes steps 1-8 and is refused 0x2101 at step 9, as the log shows;
    // one for Q passes both, signed by E alone.
    let e = vector_wallet(&v, "E");
    assert_eq!(e.address().to_vec(), bytes(&v["pending"]["addresses"]["E"]));
    let refused =
        steps.iter().find(|x| s(&x["step"]).contains("principal zero") && s(&x["step"]).contains("0x2101")).unwrap();
    assert_eq!(code(&refused["result"]["refused"]), codes::ADDRESS_BOUND);
    let by_e = |principal: B32| {
        let mut tx = SignedTx {
            network_id: ids::NETWORK_ID_VALIDATOR_2,
            header: TxHeader { principal, key_id: e.key_id(), ..header_p(&v) },
            op_type: ops::code::PENDING_CLAIM,
            op_version: 1,
            body: Op::PendingClaim(ops::PendingClaim { pending_ids: vec![pending[4]] }).to_value(),
            signatures: vec![],
        };
        tx.signatures = vec![e.entry(&tx.tx_id().unwrap())];
        steps_1_to_8(&tx.encode().unwrap(), tau(&v), None).unwrap().0
    };
    let zero = by_e(ZERO32);
    assert_eq!(zero.signer_address(), Some(e.address()));
    assert_eq!(ops::PendingClaim::check_principal(&zero.tx.header, true), Err(Reject::header(codes::ADDRESS_BOUND, 2)));
    let for_q = by_e(q);
    assert_eq!(ops::PendingClaim::check_principal(&for_q.tx.header, true), Ok(()));
}

// --------------------------------------------------- 1.11 payout routes

fn recipients(j: &Value) -> Vec<ops::PayoutRecipient> {
    j.as_array()
        .unwrap()
        .iter()
        .map(|r| ops::PayoutRecipient {
            kind: r["kind"].as_u64().unwrap() as u8,
            id: b32(&r["id"]),
            bps: r["bps"].as_u64().unwrap() as u16,
        })
        .collect()
}

#[test]
fn payout_bodies() {
    let v = section_1();
    let x = &v["payout"];
    // Five bodies refused at step 6. Step 8 never sees them, so their
    // signatures are checked here: each is wallet A's over the txId this
    // crate computes, which pins PayoutSet's EIP-712 type and hashing to
    // the reference's.
    let a = vector_wallet(&v, "A").address();
    let refusals = x["schemaRefusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 5);
    for c in refusals {
        let name = s(&c["name"]);
        let raw = bytes(&c["signedTx"]);
        // These record no detail; 1.8's and 1.9's lists do.
        let (got, _) = judge(&raw, tau(&v), None);
        assert_eq!(got, code(&c["expect"]), "{name}: got 0x{got:04X}");
        let tx = SignedTx::decode(&raw).unwrap();
        let sig: [u8; 65] = tx.signatures[0].sig.as_slice().try_into().unwrap();
        assert_eq!(sig::recover_secp256k1(&tx.tx_id().unwrap(), &sig), Ok(a), "{name}: the txId");
    }
    // The handler's refusals (a route naming P itself or an account whose
    // route names P, 0x2904; a key that is not P's, 0x2905, checked before
    // the recipients; an account that does not exist, 0x100F) and the
    // routes the settle pays by: each body passes steps 1-8, signed by
    // wallet A for identity P. The handler and the settle are the
    // executor's and chain-econ's.
    let k = b32(&x["routes"]["K"]);
    let mut bodies: Vec<(String, ops::PayoutSet)> = x["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let body = ops::PayoutSet {
                validator_key_id: b32(&c["body"]["validatorKeyId"]),
                recipients: recipients(&c["body"]["recipients"]),
            };
            (s(&c["name"]).to_string(), body)
        })
        .collect();
    assert_eq!(bodies.len(), 4);
    let route = |name: &str, key: B32, j: &Value| {
        (name.to_string(), ops::PayoutSet { validator_key_id: key, recipients: recipients(j) })
    };
    bodies.push(route("a cycle", ZERO32, &x["cycleRefused"]["route"]));
    bodies.push(route("P's route for key K", k, &x["routes"]["P key K"]));
    bodies.push(route("Q's route", ZERO32, &x["routes"]["Q"]));
    // A cycle found through Q's `next` (0x2904, field 2, recipient 1): the
    // handler's, like the rest.
    let through_next = &x["cycleThroughNext"];
    assert_eq!(code(&through_next["expect"]), codes::PAYOUT_CYCLE);
    bodies.push(route("a cycle through next", ZERO32, &through_next["body"]["recipients"]));
    for list in ["current", "next"] {
        bodies.push(route(list, ZERO32, &through_next["qRecord"][list]));
    }
    for (name, body) in bodies {
        let raw = signed_for_p(&v, &Op::PayoutSet(body));
        let (a, signers) = steps_1_to_8(&raw, tau(&v), None).unwrap_or_else(|r| panic!("{name}: {r}"));
        // A route is a money operation an identity's policy governs (1.9).
        assert_eq!((a.policy_class(), signers.count()), (Some(shared::class::MONEY), 1), "{name}");
    }
    // The split of 10^18 + 7 and the settles are chain-econ's; the parts
    // and each settle's credits sum to the amount.
    let amount = x["split"]["amount"].as_u64().unwrap() as u128;
    let sum = |j: &Value| j.as_array().unwrap().iter().map(|p| p.as_u64().unwrap() as u128).sum::<u128>();
    assert_eq!(sum(&x["split"]["parts"]), amount);
    for settle in ["settleNextDay", "settleWithTwoCredits", "settleWithOneCredit"] {
        let credits = x[settle]["credits"].as_array().unwrap();
        assert_eq!(credits.iter().map(|c| c["amount"].as_u64().unwrap() as u128).sum::<u128>(), amount, "{settle}");
    }
    assert!(x["initialRecords"].is_array(), "the settles start from their records");
    // A PAYOUT_SET over a due route promotes it first: the handler's. Both
    // lists of the record it leaves are routes step 6 accepts.
    let due = &x["payoutSetOverDueRoute"];
    assert_eq!(due["record"]["nextFromDay"], due["secondSetDay"].as_u64().unwrap() + 1);
    for list in ["current", "next"] {
        let body = ops::PayoutSet { validator_key_id: ZERO32, recipients: recipients(&due["record"][list]) };
        let raw = signed_for_p(&v, &Op::PayoutSet(body));
        assert!(steps_1_to_8(&raw, tau(&v), None).is_ok(), "{list}");
    }
}

#[test]
fn rule_values_are_the_spec_rule_set() {
    // Section 3's rule set of rule version 1, for the values this crate
    // holds: the stateless checks'. The [L] keys (minPendingAmount and the
    // rest) are rule set L's, whose entry 0 the [L] invalid schedules
    // carry (appendix A).
    let all: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR")))
            .unwrap(),
    )
    .unwrap();
    let rs = &all["3"]["ruleSetV1"];
    let n = |k: &str| rs[k].as_u64().unwrap_or_else(|| panic!("{k}")) as u128;
    let v1 = Rules::v1(ids::NETWORK_ID_VALIDATOR_2);
    assert_eq!(n("minTxRuleVersion"), v1.min_tx_rule_version.into());
    assert_eq!(n("maxValidityMs"), v1.max_validity_ms.into());
    assert_eq!(n("maxTxWork"), v1.max_tx_work.into());
    assert_eq!(n("maxTxBytes"), v1.max_tx_bytes as u128);
    assert_eq!(n("maxPayoutRecipients"), v1.max_payout_recipients as u128);
    assert_eq!(s(&rs["currencyAsset"]), chain_tx::hash::hex(&ids::asset_fake6529()));
    assert_eq!(v1.currency_asset, ids::asset_fake6529());
    for k in ["maxSessionLifetimeMs", "minPendingAmount", "maxRepReads", "policyFeePerDay"] {
        assert!(rs.get(k).is_none(), "{k}: an [L] key in rule version 1's rule set");
    }
    assert_eq!(v1.faults(), Vec::<String>::new());
    let invalid = all["3"]["invalidSchedules"].as_array().unwrap();
    let case = |prefix: &str| invalid.iter().find(|c| s(&c["name"]).starts_with(prefix)).unwrap();
    let failures = |prefix: &str| {
        case(prefix)["failures"].as_array().unwrap().iter().map(|f| s(f).to_string()).collect::<Vec<_>>()
    };
    // Rule set L's entry 0, from an [L] case: Rules::with_later_ops's
    // values, all 103 keys.
    let e0 = &case("[L] policyFeePerDay 0")["entries"][0];
    let params: Vec<(u16, Vec<u8>)> = e0["params"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["key"].as_u64().unwrap() as u16, bytes(&p["value"])))
        .collect();
    assert_eq!(params.len(), 103);
    let r = Rules::with_later_ops(ids::NETWORK_ID_VALIDATOR_2);
    assert_eq!(Rules::from_params_l(1, ids::NETWORK_ID_VALIDATOR_2, &params), Ok(r.clone()));
    // Every rule its schedules are checked by (the test-only check, the
    // reference's L harness); `faults` adds 3.2's 70% rule, which rule set
    // L's 250 bps does not meet (spec_system_budget).
    assert_eq!(r.faults_test_only(), Vec::<String>::new());
    // 3.2's bounds on them, two of which the invalid schedules show.
    assert!(failures("maxPayoutRecipients 59")[0].contains("maxPayoutRecipients from 1 to 58"));
    assert!(failures("[L] policyFeePerDay 0")[0].contains("policyFeePerDay positive"));
    let top = chain_tx::rules::MAX_ROUTE_RECIPIENTS;
    // Rule set L's values as its schedules check them (`faults_test_only`).
    let valid = |x: &Rules| x.faults_test_only().is_empty();
    assert!(valid(&Rules { max_payout_recipients: top, ..r.clone() }));
    assert!(valid(&Rules { max_rep_reads: 256, ..r.clone() }));
    for (bad, why) in [
        (Rules { max_payout_recipients: top + 1, ..r.clone() }, "maxPayoutRecipients 59"),
        (Rules { max_payout_recipients: 0, ..r.clone() }, "maxPayoutRecipients 0"),
        (Rules { policy_fee_per_day: 0, ..r.clone() }, "policyFeePerDay 0"),
        (Rules { min_pending_amount: 0, ..r.clone() }, "minPendingAmount 0"),
        (Rules { max_rep_reads: 0, ..r.clone() }, "maxRepReads 0"),
        (Rules { max_rep_reads: 257, ..r.clone() }, "maxRepReads 257, past PROPOSAL_EXECUTE's CE maximum"),
        (Rules { max_shared_members: 17, ..r.clone() }, "maxSharedMembers 17"),
        (Rules { max_shared_members: 0, ..r.clone() }, "maxSharedMembers 0"),
    ] {
        assert!(!valid(&bad), "{why}");
    }
    for (bad, why) in [
        (Rules { senior_days: 0, ..r.clone() }, "seniorDays 0"),
        (Rules { keep_wait_ms: chain_tx::rules::DAY_MS - 1, ..r.clone() }, "keepWaitMs under a day"),
        (Rules { max_merged_aliases: 0, ..r.clone() }, "maxMergedAliases 0"),
        (Rules { max_merged_aliases: 9, ..r.clone() }, "maxMergedAliases 9"),
    ] {
        assert!(!valid(&bad), "{why}");
    }
}

#[test]
fn policy_bodies_and_p40s_member() {
    // CHAIN-SPEC 1.9: the three policy operations carry the policy's
    // fields themselves, so typed data nests two levels; P40's Member keeps
    // its name and fields, so the group operations hash as P40 pins them.
    let r = registry();
    let flat = "(uint8 version,PolicyMember[] members,PolicyNode[] nodes)PolicyMember(uint8 kind,bytes32 id)\
                PolicyNode(uint8 class,uint8 op,uint8[] inputs,bytes arg)";
    for body in ["PolicySetBody", "RecoveryStartBody", "SharedCreateBody"] {
        assert_eq!(r.encode_type(body), format!("{body}{flat}"));
    }
    assert_eq!(r.encode_type("Policy"), format!("Policy{flat}"));
    assert_eq!(r.encode_type("PolicyCancelBody"), "PolicyCancelBody(uint8 kind,bytes32 proposalId)");
    assert_eq!(r.encode_type("Member"), "Member(uint8 kind,bytes32 value)");
    for (name, hash) in [
        ("GroupCreate", "0xaf37665cfc37d1eb5d4ffa880a029800528312d661dee83298e35422ae0b95d2"),
        ("GroupReplace", "0x8199c73eb129ebd8a377420248797b4c544487acf47749509879dc6ba82a5162"),
    ] {
        assert_eq!(r.type_hash(name), unhex32(hash).unwrap(), "{name}");
    }
}

/// A body for a transaction of P's in the identity-policy vectors, by
/// opType. RATING_SET is T3's body; CAPABILITY_REVOKE revokes `grant`.
fn p_body(v: &Value, op_type: u16, policy: &shared::Policy, grant: B32) -> Op {
    match op_type {
        code::BALANCE_TRANSFER => Op::BalanceTransfer(ops::BalanceTransfer {
            asset_id: ids::asset_fake6529(),
            amount: 10u128.pow(18),
            recipient_kind: ops::RECIPIENT_ADDRESS,
            recipient: chain_tx::hash::address_word(&vector_wallet(v, "D").address()),
            memo: ZERO32,
        }),
        code::PAYOUT_SET => admit(&bytes(&v["moreTx"]["PAYOUT_SET"]["signedTx"]), &v1()).unwrap().op,
        code::PROFILE_REPLACE => Op::ProfileReplace(ops::ProfileReplace { expected_version: 1, doc_cid: vec![] }),
        code::POLICY_SET => Op::PolicySet(policy.clone()),
        // A's own namespace: the POLICY class governs a wallet's NONCE_SKIP.
        code::NONCE_SKIP => {
            Op::NonceSkip(ops::NonceSkip { key_id: vector_wallet(v, "A").key_id(), lane: 1, new_next: 9 })
        }
        code::CAPABILITY_REVOKE => {
            Op::CapabilityRevoke(ops::CapabilityRevoke { grant_id: grant, expected_version: 1, p2p_seq_cutoff: 0 })
        }
        code::PENDING_CLAIM => Op::PendingClaim(ops::PendingClaim { pending_ids: vec![[7; 32]] }),
        code::RATING_SET => admit(&bytes(&v["tx"]["T3"]["signedTx"]), &v1()).unwrap().op,
        code::IDENTITY_KEEP => Op::IdentityKeep,
        code::IDENTITY_LEAVE => Op::IdentityLeave,
        other => panic!("no body for 0x{other:04X}"),
    }
}

/// T3's RATING_SET signed by T3's session key for `principal`, with a tip.
fn session_rating(v: &Value, principal: B32, tip: u128) -> (Vec<u8>, B32) {
    let session = chain_tx::testing::SessionKey::from_secret(b32(&v["keys"]["session"]["seed"]));
    let mut tx = admit(&bytes(&v["tx"]["T3"]["signedTx"]), &v1()).unwrap().tx;
    tx.header.principal = principal;
    tx.header.tip_per_ru = tip;
    tx.signatures = vec![session.entry(&tx.tx_id().unwrap())];
    (tx.encode().unwrap(), session.public_key())
}

#[test]
fn identity_policies() {
    // CHAIN-SPEC 1.9: identity P's policy over its bound wallets A, B and C
    // (MONEY 2 of 3, POLICY all three); D is bound to no one. Each case's
    // signers sign a transaction of P's, steps 1-8 run, and step 9 judges
    // them with what state says: the policy, or none, and the bindings.
    let v = section_1();
    let x = &v["shared"]["identityPolicy"];
    assert_eq!(header_p(&v).principal, b32(&x["identity"]));
    let policy = json_policy(&x["policy"]);
    assert_eq!(policy.check(&v1()), Ok(()));
    assert_eq!(policy.encode().unwrap(), bytes(&x["policyCe"]));
    let bound: Vec<[u8; 20]> = ["A", "B", "C"].iter().map(|w| vector_wallet(&v, w).address()).collect();
    let is_bound = |a: &[u8; 20]| bound.contains(a);
    // Fifteen cases, among them co-signers on operations no rule governs,
    // which step 9 checks as MONEY's (1.9).
    let cases = x["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 15);
    for c in cases {
        let name = s(&c["name"]);
        let op = p_body(&v, c["opType"].as_u64().unwrap() as u16, &policy, [9; 32]);
        let raw = cosigned_for_p(&v, &op, s(&c["signers"]));
        let (a, recovered) = steps_1_to_8(&raw, tau(&v), None).unwrap_or_else(|r| panic!("{name}: {r}"));
        let held = if c["noPolicy"].as_bool() == Some(true) { None } else { Some(&policy) };
        let got = recovered.check_signers(&a, Account::Identity { policy: held, bound: &is_bound });
        // The detail 5.7 pins for the code (the vector gives codes only).
        let want = code(&c["expect"]);
        let signers: Vec<[u8; 20]> =
            s(&c["signers"]).chars().map(|w| vector_wallet(&v, &w.to_string()).address()).collect();
        assert_eq!(
            got.map_or_else(|r| (r.code, r.detail), |_| (codes::OK, 0)),
            (want, step9_detail(want, &signers, held, &is_bound)),
            "{name}"
        );
    }
    // A policy naming D, bound to no one: POLICY_SET's handler refuses it,
    // 0x220E naming field 2 and D's position.
    let bad = json_policy(&x["memberNotBound"]["policy"]);
    let proven = |_: &[u8; 20]| true;
    assert_eq!(code(&x["memberNotBound"]["expect"]), codes::MEMBER_NOT_BOUND);
    assert_eq!(bad.check_members(None, Some(&is_bound), &proven), Err(Reject::field(codes::MEMBER_NOT_BOUND, 2, 3)));
    assert_eq!(x["memberNotBound"]["detail"].as_u64(), Some(u64::from(Reject::field(0, 2, 3).detail)));
    assert_eq!(policy.check_members(None, Some(&is_bound), &proven), Ok(()));
}

/// The detail 5.7 pins for a step-9 signer or tip code: 0x0205 the first
/// signer, in list order, that is no member or not bound, as signature
/// item e + 1; 0x010F the first co-signer, item 2; 0x0212 the signature
/// list; 0x0213 header field 15; 0 for OK.
fn step9_detail(
    code: u16,
    signers: &[[u8; 20]],
    policy: Option<&shared::Policy>,
    bound: &dyn Fn(&[u8; 20]) -> bool,
) -> u32 {
    let list = |i: u32| Reject::signatures(0, i).detail;
    match code {
        codes::OK => 0,
        codes::SIGNATURE_LIST => list(2),
        codes::SIGNER_THRESHOLD => list(0),
        codes::TIP_NEEDS_MONEY => Reject::header(0, 15).detail,
        codes::KEY_NOT_BOUND => {
            let refused = |w: &[u8; 20]| policy.is_some_and(|p| p.member_index(w).is_none()) || !bound(w);
            list(signers.iter().position(refused).expect("a signer step 9 refuses") as u32 + 1)
        }
        other => panic!("no step-9 detail rule for 0x{other:04X}"),
    }
}

#[test]
fn identity_policy_tips() {
    // CHAIN-SPEC 1.9: while P's policy is in force, a tip needs wallet
    // signers that meet MONEY, evaluated as it stands; a session key never
    // does. 0x0213, header field 15, after the signers' own checks. The
    // last case is shared account S's: A and B meet its RECOVERY rule, not
    // its MONEY rule.
    let v = section_1();
    let x = &v["shared"]["identityPolicy"];
    let policy = json_policy(&x["policy"]);
    let bound: Vec<[u8; 20]> = ["A", "B", "C"].iter().map(|w| vector_wallet(&v, w).address()).collect();
    let is_bound = |a: &[u8; 20]| bound.contains(a);
    // Fifteen cases: a co-signed PROFILE_REPLACE, claims for P and for
    // principal zero, shared account S's RECOVERY_START, and shared account
    // S2, whose MONEY rule reads an AFTER node: in direct mode it reads
    // false, so C alone meets S2's POLICY rule, not its MONEY rule. Codes
    // only: the spec lane pins step 9's details next.
    let tips = x["tips"].as_array().unwrap();
    assert_eq!(tips.len(), 15);
    for c in tips {
        let name = s(&c["name"]);
        let tip = u128::from(c["tipPerRU"].as_u64().unwrap());
        let op_type = c["opType"].as_u64().unwrap() as u16;
        let shared_account = c.get("account").map(|a| (b32(a), json_policy(&c["policy"])));
        let zero = c.get("principal").map(b32) == Some(ZERO32);
        let (raw, key) = match c["signers"].as_str() {
            Some(signers) => {
                let mut h = TxHeader { tip_per_ru: tip, ..header_p(&v) };
                let op = match &shared_account {
                    Some((account, p)) => {
                        h.principal = *account;
                        match op_type {
                            code::RECOVERY_START => Op::RecoveryStart(p.clone()),
                            // A shared account's namespace is keyId zero.
                            code::NONCE_SKIP => Op::NonceSkip(ops::NonceSkip { key_id: ZERO32, lane: 0, new_next: 5 }),
                            other => p_body(&v, other, p, [9; 32]),
                        }
                    }
                    None => p_body(&v, op_type, &policy, [9; 32]),
                };
                if zero {
                    // An unbound wallet's claim for principal zero.
                    let w = vector_wallet(&v, signers);
                    h = TxHeader { principal: ZERO32, key_id: w.key_id(), ..h };
                }
                (cosigned(&v, h, &op, signers), None)
            }
            None => {
                assert_eq!(op_type, code::RATING_SET, "{name}");
                let (raw, key) = session_rating(&v, header_p(&v).principal, tip);
                (raw, Some(key))
            }
        };
        let (a, recovered) = steps_1_to_8(&raw, tau(&v), key).unwrap_or_else(|r| panic!("{name}: {r}"));
        assert_eq!(a.tx.header.is_session_key(), key.is_some(), "{name}");
        assert_eq!(a.tx.op_type, op_type, "{name}");
        let held = if c["noPolicy"].as_bool() == Some(true) { None } else { Some(&policy) };
        let account = match &shared_account {
            Some((_, p)) => Account::Shared(p),
            None if zero => Account::None,
            None => Account::Identity { policy: held, bound: &is_bound },
        };
        let got = recovered.check_signers(&a, account);
        let want = code(&c["expect"]);
        match got {
            Ok(signers) => {
                assert_eq!(want, codes::OK, "{name}");
                if let Some(counted) = c["countedAgainstAllowance"].as_bool() {
                    assert_eq!(signers.fee_allowance, counted, "{name}");
                }
            }
            Err(r) => {
                assert_eq!(r.code, want, "{name}");
                // 5.7's details: the tip rule names header field 15, and
                // S2's minimal-set refusal the signature list.
                let detail = match r.code {
                    codes::TIP_NEEDS_MONEY => Reject::header(0, 15).detail,
                    codes::SIGNER_THRESHOLD => Reject::signatures(0, 0).detail,
                    other => panic!("{name}: 0x{other:04X}"),
                };
                assert_eq!(r.detail, detail, "{name}");
            }
        }
    }
}

#[test]
fn identity_fee_allowance() {
    // CHAIN-SPEC 1.9: while P's policy is in force, a transaction whose
    // wallet signers do not meet MONEY counts against policyFeePerDay;
    // signers who meet it, PENDING_CLAIM and an account with no policy do
    // not. `check_signers` says whether one counts; `check_fee_allowance`
    // is step 9's bound on FeeSpend's day, which this test keeps as the
    // reference's log does.
    let v = section_1();
    let x = &v["shared"]["identityPolicy"]["feeAllowance"];
    let r = v1();
    assert_eq!(x["policyFeePerDay"].as_u64().map(u128::from), Some(r.policy_fee_per_day));
    let p = b32(&x["identity"]);
    assert_eq!(p, header_p(&v).principal);
    let policy = json_policy(&x["policy"]);
    let all_bound = |_: &[u8; 20]| true;
    let body = |op_type: u16| p_body(&v, op_type, &policy, [9; 32]);
    let log = x["log"].as_array().unwrap();
    assert!(log[0]["initialRecords"].is_array());
    assert_eq!(log.len(), 16);
    // FeeSpend[P] as (day, spent). A step with no transaction (P made HELD
    // by 5.7) is state the executor writes.
    let mut record: Option<(u64, u128)> = None;
    for e in log[1..].iter().filter(|e| e.get("opType").is_some()) {
        let name = s(&e["step"]);
        let principal = b32(&e["principal"]);
        let op_type = e["opType"].as_u64().unwrap() as u16;
        let now = e["timeMs"].as_u64().unwrap();
        let (raw, key) = match e["signers"].as_str() {
            // Q's wallet has no key in the vectors; Q holds no policy, so
            // any one wallet's signature gives the same verdict.
            Some("Q") => {
                let d = TxHeader { principal, key_id: vector_wallet(&v, "D").key_id(), ..header_p(&v) };
                (cosigned(&v, d, &body(op_type), "D"), None)
            }
            Some(signers) => (cosigned(&v, TxHeader { principal, ..header_p(&v) }, &body(op_type), signers), None),
            None => {
                assert_eq!(op_type, code::RATING_SET, "{name}");
                let (raw, key) = session_rating(&v, principal, 0);
                (raw, Some(key))
            }
        };
        let (a, recovered) = steps_1_to_8(&raw, tau(&v), key).unwrap_or_else(|r| panic!("{name}: {r}"));
        let held = if principal == p { Some(&policy) } else { None };
        let signers = recovered
            .check_signers(&a, Account::Identity { policy: held, bound: &all_bound })
            .unwrap_or_else(|r| panic!("{name}: {r}"));
        let today = now / chain_tx::rules::DAY_MS;
        let spent = record.filter(|(day, _)| *day == today).map_or(0, |(_, s)| s);
        // Its worst() is not compared with what is left (1.9).
        let result = &e["result"];
        if result["refused"].is_string() {
            assert!(signers.fee_allowance, "{name}");
            assert_eq!(code(&result["refused"]), codes::FEE_ALLOWANCE_SPENT, "{name}");
            assert_eq!(check_fee_allowance(spent, &r), Err(Reject::new(codes::FEE_ALLOWANCE_SPENT)), "{name}");
            continue;
        }
        assert_eq!(Some(signers.fee_allowance), result["counted"].as_bool(), "{name}");
        if !signers.fee_allowance {
            continue;
        }
        assert_eq!(check_fee_allowance(spent, &r), Ok(()), "{name}");
        let charge = u128::from(e["charge"].as_u64().unwrap());
        record = Some((today, spent + charge));
        assert_eq!(result["spentToday"].as_u64().map(u128::from), Some(spent + charge), "{name}");
        assert_eq!(result["record"]["day"].as_u64(), Some(today), "{name}");
    }
    // The bound itself: below the allowance, and at it.
    assert_eq!(check_fee_allowance(r.policy_fee_per_day - 1, &r), Ok(()));
    assert_eq!(check_fee_allowance(r.policy_fee_per_day, &r), Err(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
}

#[test]
fn identity_lockout() {
    // CHAIN-SPEC 1.9: a thief spends P's allowance with a stolen session
    // key; the holder's CAPABILITY_REVOKE by one wallet is then refused
    // 0x0214, and the same co-signed by a second MONEY member, with a tip,
    // is admitted and not counted.
    let v = section_1();
    let x = &v["shared"]["identityPolicy"]["lockout"];
    let r = v1();
    assert_eq!(x["policyFeePerDay"].as_u64().map(u128::from), Some(r.policy_fee_per_day));
    let p = b32(&x["identity"]);
    assert_eq!(p, header_p(&v).principal);
    let policy = json_policy(&x["policy"]);
    let grant = b32(&x["grantId"]);
    let all_bound = |_: &[u8; 20]| true;
    let log = x["log"].as_array().unwrap();
    assert!(log[0]["initialRecords"].is_array());
    assert_eq!(log.len(), 7);
    let mut spent = 0u128;
    for e in &log[1..] {
        let name = s(&e["step"]);
        let op_type = e["opType"].as_u64().unwrap() as u16;
        let tip = u128::from(e["tipPerRU"].as_u64().unwrap());
        // The thief's key is any session key: none meets MONEY.
        let (raw, key) = match e["signers"].as_str() {
            Some(signers) => {
                let h = TxHeader { tip_per_ru: tip, ..header_p(&v) };
                (cosigned(&v, h, &p_body(&v, op_type, &policy, grant), signers), None)
            }
            None => {
                let (raw, key) = session_rating(&v, p, tip);
                (raw, Some(key))
            }
        };
        let (a, recovered) = steps_1_to_8(&raw, tau(&v), key).unwrap_or_else(|r| panic!("{name}: {r}"));
        assert_eq!(a.tx.op_type, op_type, "{name}");
        let signers = recovered
            .check_signers(&a, Account::Identity { policy: Some(&policy), bound: &all_bound })
            .unwrap_or_else(|r| panic!("{name}: {r}"));
        let result = &e["result"];
        if result["refused"].is_string() {
            assert!(signers.fee_allowance, "{name}");
            assert_eq!(check_fee_allowance(spent, &r).map_err(|r| r.code), Err(code(&result["refused"])), "{name}");
            continue;
        }
        assert_eq!(Some(signers.fee_allowance), result["counted"].as_bool(), "{name}");
        if signers.fee_allowance {
            assert_eq!(check_fee_allowance(spent, &r), Ok(()), "{name}");
            spent += u128::from(e["charge"].as_u64().unwrap());
        }
        assert_eq!(result["spentToday"].as_u64().map(u128::from), Some(spent), "{name}");
    }
}

#[test]
fn identity_recovery_quorum() {
    // CHAIN-SPEC 1.9: under MONEY all of A, B and C, POLICY ALL [A, B] and
    // RECOVERY C alone, C's recoveries count against the allowance; A and B
    // meet POLICY by the minimal-set rule, so their cancel is not counted,
    // but they meet no MONEY rule and may not tip.
    let v = section_1();
    let x = &v["shared"]["identityPolicy"]["recoveryQuorum"];
    let r = v1();
    assert_eq!(x["policyFeePerDay"].as_u64().map(u128::from), Some(r.policy_fee_per_day));
    let p = b32(&x["identity"]);
    assert_eq!(p, header_p(&v).principal);
    let policy = json_policy(&x["policy"]);
    assert_eq!(policy.check(&v1()), Ok(()));
    let (recovery, with_after) = (json_policy(&x["recovery"]), json_policy(&x["recoveryWithAfter"]));
    let all_bound = |_: &[u8; 20]| true;
    let log = x["log"].as_array().unwrap();
    assert!(log[0]["initialRecords"].is_array());
    assert_eq!(log.len(), 8);
    let mut spent = 0u128;
    for e in &log[1..] {
        let name = s(&e["step"]);
        let op_type = e["opType"].as_u64().unwrap() as u16;
        let op = match op_type {
            code::RECOVERY_START if name.contains("AFTER") || name.starts_with("the same") => {
                Op::RecoveryStart(with_after.clone())
            }
            code::RECOVERY_START => Op::RecoveryStart(recovery.clone()),
            code::POLICY_CANCEL => {
                Op::PolicyCancel(ops::PolicyCancel { kind: ops::CANCEL_RECOVERY, proposal_id: ZERO32 })
            }
            other => p_body(&v, other, &policy, [9; 32]),
        };
        let h = TxHeader { tip_per_ru: u128::from(e["tipPerRU"].as_u64().unwrap()), ..header_p(&v) };
        let raw = cosigned(&v, h, &op, s(&e["signers"]));
        let (a, recovered) = steps_1_to_8(&raw, tau(&v), None).unwrap_or_else(|r| panic!("{name}: {r}"));
        let got = recovered.check_signers(&a, Account::Identity { policy: Some(&policy), bound: &all_bound });
        let result = &e["result"];
        match result["refused"].as_str() {
            Some("0x0213") => {
                assert_eq!(got.map(|_| ()), Err(Reject::header(codes::TIP_NEEDS_MONEY, 15)), "{name}");
                continue;
            }
            Some(_) => {
                let signers = got.unwrap_or_else(|r| panic!("{name}: {r}"));
                assert!(signers.fee_allowance, "{name}");
                assert_eq!(check_fee_allowance(spent, &r).map_err(|r| r.code), Err(code(&result["refused"])), "{name}");
                continue;
            }
            None => {}
        }
        let signers = got.unwrap_or_else(|r| panic!("{name}: {r}"));
        assert_eq!(Some(signers.fee_allowance), result["counted"].as_bool(), "{name}");
        if signers.fee_allowance {
            assert_eq!(check_fee_allowance(spent, &r), Ok(()), "{name}");
            spent += u128::from(e["charge"].as_u64().unwrap());
        }
        assert_eq!(result["spentToday"].as_u64().map(u128::from), Some(spent), "{name}");
    }
}

#[test]
fn identity_keep_and_leave() {
    // CHAIN-SPEC 5.7: the two operations' empty bodies, whose type hashes
    // `p61_type_hashes` pins with the rest.
    let r = registry();
    assert_eq!(r.encode_type("IdentityKeepBody"), "IdentityKeepBody()");
    assert_eq!(r.encode_type("IdentityLeaveBody"), "IdentityLeaveBody()");
    let v = section_1();
    for op in [Op::IdentityKeep, Op::IdentityLeave] {
        let raw = signed_for_p(&v, &op);
        let (a, recovered) = steps_1_to_8(&raw, tau(&v), None).unwrap();
        assert_eq!(a.op, op);
        let bound = |_: &[u8; 20]| true;
        let identity = Account::Identity { policy: None, bound: &bound };
        assert!(recovered.check_signers(&a, identity).unwrap().cosigners.is_empty());
    }
}

#[test]
fn policy_ops_at_step_9() {
    // The reference's policyOps log, its step-9 entries: identity P with no
    // policy, then its first policy; shared account S under the policy each
    // step names. Which policy is in force, a pending change once due
    // included, is the executor's reading of AccountPolicy; the log's steps
    // and policies say it. The handler steps (0x1002, 0x220E, 0x2210, 0x2206,
    // 0x220F, the records, the strengthening order) are the executor's, but
    // for the two checks this crate gives the handlers.
    let v = section_1();
    let x = &v["policyOps"];
    let (p, s_account) = (b32(&x["identity"]), b32(&x["account"]));
    assert_eq!(p, header_p(&v).principal);
    let pol = |name: &str| json_policy(&x["policies"][name]);
    for name in ["first", "withAfter", "shared", "weak", "recovery", "allThree"] {
        assert_eq!(pol(name).check(&v1()), Ok(()), "{name}");
    }
    let bound: Vec<[u8; 20]> = ["A", "B", "C"].iter().map(|w| vector_wallet(&v, w).address()).collect();
    let is_bound = |a: &[u8; 20]| bound.contains(a);
    let log = x["log"].as_array().unwrap();
    assert_eq!(log.len(), 49);
    // The one step whose text holds `text`.
    let find = |text: &str| {
        let at: Vec<usize> =
            (0..log.len()).filter(|&i| log[i]["step"].as_str().is_some_and(|t| t.contains(text))).collect();
        assert_eq!(at.len(), 1, "{text}");
        at[0]
    };
    let step = |i: usize| {
        let e = &log[i];
        let name = s(&e["step"]).to_string();
        let op_type = e["opType"].as_u64().map_or_else(|| s(&e["opType"]).parse().unwrap(), |x| x as u16);
        assert_eq!(b32(&e["principal"]), if name.starts_with("P") { p } else { s_account }, "{name}");
        (name, op_type, s(&e["signers"]).to_string(), e["result"].clone())
    };
    let transfer = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: ids::asset_fake6529(),
        amount: 10u128.pow(18),
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: chain_tx::hash::address_word(&vector_wallet(&v, "D").address()),
        memo: ZERO32,
    });
    let payout = admit(&bytes(&v["moreTx"]["PAYOUT_SET"]["signedTx"]), &v1()).unwrap().op;
    // Step 9's verdict for the step whose text holds `text`. Codes only:
    // the spec lane pins step 9's details next.
    let judge = |text: &str, op: &Op, principal: B32, account: Account<'_>| {
        let (name, op_type, signers, result) = step(find(text));
        assert_eq!(op.code(), op_type, "{name}");
        let mut tx = SignedTx::decode(&cosigned_for_p(&v, op, &signers)).unwrap();
        tx.header.principal = principal;
        let id = tx.tx_id().unwrap();
        let mut wallets: Vec<Wallet> = signers.chars().map(|w| vector_wallet(&v, &w.to_string())).collect();
        wallets[1..].sort_by_key(Wallet::address);
        for (k, w) in wallets.iter().enumerate() {
            tx.signatures[k] = if k == 0 { w.entry(&id) } else { w.cosigner_entry(&id) };
        }
        let (a, recovered) = steps_1_to_8(&tx.encode().unwrap(), tau(&v), None).unwrap();
        let got = recovered.check_signers(&a, account).map(|_| ()).map_err(|r| r.code);
        // A refusal at step 9 is this crate's; one in the handler passed
        // step 9.
        if result["at"].as_str() == Some("step 9") {
            assert_eq!(got, Err(code(&result["refused"])), "{name}");
        } else {
            assert_eq!(got, Ok(()), "{name}");
        }
    };
    let none = Account::Identity { policy: None, bound: &is_bound };
    let first = pol("first");
    let held = Account::Identity { policy: Some(&first), bound: &is_bound };
    let (shared, all_three) = (pol("shared"), pol("allThree"));
    // P with no policy: RECOVERY_START by A, 0x0212.
    judge("P, no policy: RECOVERY_START by A", &Op::RecoveryStart(pol("recovery")), p, none);
    // P's first policy: A alone can no longer change it, 0x0212.
    judge("P: A alone can no longer change it", &Op::PolicySet(pol("weak")), p, held);
    // S: a PAYOUT_SET by A and B, 0x0205 on header field 2.
    judge("S: PAYOUT_SET by A and B", &payout, s_account, Account::Shared(&shared));
    // S: a transfer by A and B a millisecond before the WEAKENING is due,
    // under all three (0x0212), and at appliesAtMs, under 2 of 3.
    judge("S: a millisecond before it is due", &transfer, s_account, Account::Shared(&all_three));
    judge("S: once due, a transfer by A and B", &transfer, s_account, Account::Shared(&shared));
    // S: a millisecond before the RECOVERY to A and B is due, a transfer
    // by A and B fails under all three (0x0212); once due, under the
    // recovered policy, C is no member (0x0205) and A and B pass.
    let recovered_policy = pol("recovery");
    judge("S: a millisecond before the recovery is due", &transfer, s_account, Account::Shared(&all_three));
    let recovered = Account::Shared(&recovered_policy);
    judge("S: once due, the recovered policy is in force", &transfer, s_account, recovered);
    judge("S: and a transfer by A and B passes", &transfer, s_account, recovered);
    // P: a transfer by A and C under MONEY 2 of 3 while its RECOVERY
    // waits, then under the recovered policy, which C, still bound, is no
    // member of (0x0205).
    let p_recovered = pol("identityRecovery");
    judge("P: a millisecond before the recovery is due", &transfer, p, held);
    let p_held = Account::Identity { policy: Some(&p_recovered), bound: &is_bound };
    judge("P: once due, the recovered policy is in force", &transfer, p, p_held);
    // Five NONCE_SKIPs by A and B under the POLICY rule, S's and then P's,
    // each passing step 9; the handler's 0x2202 and the namespace each
    // reads are the executor's (1.7, 1.9).
    let skip = |key_id: B32| Op::NonceSkip(ops::NonceSkip { key_id, lane: 0, new_next: 5 });
    let (a_key, b_key) = (vector_wallet(&v, "A").key_id(), vector_wallet(&v, "B").key_id());
    judge("S: NONCE_SKIP by A and B of keyId zero", &skip(ZERO32), s_account, recovered);
    judge("S: NONCE_SKIP naming A's keyId", &skip(a_key), s_account, recovered);
    judge("P: NONCE_SKIP by A and B naming keyId zero", &skip(ZERO32), p, p_held);
    judge("P: NONCE_SKIP by A and B of A's keyId", &skip(a_key), p, p_held);
    judge("P: NONCE_SKIP by A, entry 0, and B of B's keyId", &skip(b_key), p, p_held);
    // The handlers' two checks this crate gives: a first policy naming D,
    // bound to no one (0x220E, field 2, member 3), and one with an AFTER
    // node (0x2210 POLICY_NOT_DIRECT, field 3, node 2). Both together:
    // the members come first.
    let detail = |text: &str| {
        let r = &log[find(text)]["result"];
        (code(&r["refused"]), r["detail"].as_u64().unwrap() as u32)
    };
    let naming_d = shared::Policy {
        members: vec![
            first.members[0].clone(),
            first.members[1].clone(),
            shared::PolicyMember { kind: 1, id: chain_tx::hash::address_word(&vector_wallet(&v, "D").address()) },
        ],
        ..first.clone()
    };
    let r = naming_d.check_members(None, Some(&is_bound), &|_: &[u8; 20]| true).unwrap_err();
    assert_eq!((r.code, r.detail), detail("P: a first policy naming D, not bound to P (0x220E)"));
    let r = pol("withAfter").check_direct_only().unwrap_err();
    assert_eq!((r.code, r.detail), detail("P: a first policy with an AFTER node (0x2210"));
    let both = detail("with an AFTER node: the members come first");
    assert_eq!(both.0, codes::MEMBER_NOT_BOUND);
}

// ------------------------------------------- section 5's stateless parts

#[test]
fn revoke_cutoff_at_step_6() {
    // CHAIN-SPEC 5.5: rule version 1 grants no DISCUSS, so a
    // CAPABILITY_REVOKE with a `p2pSeqCutoff` fails step 6, naming field 3.
    let v = vectors();
    let cases = v["5"]["revokeStateless"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for c in cases {
        let raw = bytes(&c["signedTx"]);
        let tx = SignedTx::decode(&raw).unwrap();
        // Steps 1-8 at the header's notBefore, with the session key of
        // section 5's handler log where one signs.
        let key = (tx.header.key_type == 2).then(|| b32(&v["5"]["handlers"]["sessionKey"]["publicKey"]));
        assert_eq!(judge(&raw, tx.header.not_before, key), verdict(c), "{}", s(&c["name"]));
    }
}

#[test]
fn lower_max_rep_reads() {
    // CHAIN-SPEC 1.12: step 6 reads maxRepReads from the rules in force.
    // At 100, an EXECUTE of 101 reads fails 0x010D on field 2, and a policy
    // whose REP_COUNT has k 101 fails 0x010D; at 256 both pass.
    let v = section_1();
    let cases = proposal(&v)["lowerMaxRepReads"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for c in cases {
        let name = s(&c["name"]);
        let rules = Rules { max_rep_reads: c["maxRepReads"].as_u64().unwrap() as u32, ..v1() };
        // A rule set L value, valid as its schedules check it.
        assert_eq!(rules.faults_test_only(), Vec::<String>::new(), "{name}");
        let raw = bytes(&c["signedTx"]);
        let got = admit(&raw, &rules).and_then(|a| {
            check_window(&a.tx.header, tau(&v))?;
            verify_signature(&a, None, &Native).map(|_| ())
        });
        assert_eq!(got.map_or_else(|r| (r.code, r.detail), |_| (codes::OK, 0)), verdict(c), "{name}");
    }
}

#[test]
fn keep_and_leave_transactions() {
    // CHAIN-SPEC 5.7's two operations as signed transactions: their typed
    // data, txIds, bytes and signature-list hashes.
    let v = vectors();
    let x = &v["5"]["splitRule"]["tx"];
    let signer = bytes(&x["signer"]);
    for (name, op) in [("IDENTITY_KEEP", code::IDENTITY_KEEP), ("IDENTITY_LEAVE", code::IDENTITY_LEAVE)] {
        let t = &x[name];
        let raw = bytes(&t["signedTx"]);
        let tx = SignedTx::decode(&raw).unwrap();
        assert_eq!(tx.op_type, op, "{name}");
        assert_eq!(tx.encode().unwrap(), raw, "{name}");
        let primary = tx.primary_type().unwrap();
        assert_eq!(registry().encode_type(primary), s(&t["encodeType"]), "{name}");
        assert_eq!(registry().type_hash(primary), b32(&t["typeHash"]), "{name}");
        assert_eq!(registry().type_hash(&format!("{primary}Body")), b32(&t["bodyTypeHash"]), "{name}");
        assert_eq!(tx.tx_id().unwrap(), b32(&t["txId"]), "{name}");
        assert_eq!(keccak256(&tx.signatures_ce()), b32(&t["sigsHash"]), "{name}");
        assert_eq!(b32(&t["header"]["principal"]), tx.header.principal, "{name}");
        let (a, recovered) = steps_1_to_8(&raw, tx.header.not_before, None).unwrap_or_else(|r| panic!("{name}: {r}"));
        assert_eq!(a.signer_address().map(|w| w.to_vec()), Some(signer.clone()), "{name}");
        assert_eq!(recovered.count(), 1, "{name}");
    }
}

#[test]
fn adoption_at_step_6() {
    // CHAIN-SPEC 5.5: a body with a `legacyId` takes the reserved handle,
    // so its own `handle` must be empty (0x010D, field 2).
    let v = vectors();
    let cases = v["5"]["adoption"]["stateless"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for c in cases {
        let name = s(&c["name"]);
        let raw = bytes(&c["signedTx"]);
        let tx = SignedTx::decode(&raw).unwrap();
        let Some(Op::IdentityCreate(body)) = Op::from_value(tx.op_type, &tx.body) else {
            panic!("{name}: not an IDENTITY_CREATE")
        };
        assert_ne!(body.legacy_id, [0; 16], "{name}");
        assert_eq!(judge(&raw, tx.header.not_before, None), verdict(c), "{name}");
    }
}

#[test]
fn more_stateless_cases() {
    // A PAYOUT_SET with an empty list (it clears the route), CAPABILITY_GRANT
    // with and without scopes (rule version 1 takes none: 0x010D, field 7),
    // and RATING_SET of a principal and of a WAVE (0x010D, field 2): steps
    // 1-8, code and detail.
    let v = vectors();
    let one = |c: &Value, want: (u16, u32), session: Option<B32>| {
        let raw = bytes(&c["signedTx"]);
        let tx = SignedTx::decode(&raw).unwrap();
        let key = (tx.header.key_type == 2).then(|| session.expect("a session key"));
        assert_eq!(judge(&raw, tx.header.not_before, key), want, "{}", c["name"]);
    };
    let empty = &v["1"]["payout"]["emptyListAccepted"];
    one(empty, (code(&empty["expect"]), 0), None);
    let grants = v["5"]["grantStateless"].as_array().unwrap();
    assert_eq!(grants.len(), 2);
    for c in grants {
        one(c, verdict(c), None);
    }
    let handlers = &v["5"]["handlerCodes"];
    let session = handlers["sessionKey"]["publicKey"].as_str().map(|_| b32(&handlers["sessionKey"]["publicKey"]));
    let ratings = handlers["stateless"].as_array().unwrap();
    assert_eq!(ratings.len(), 2);
    for c in ratings {
        let detail = c["detail"].as_u64().unwrap() as u32;
        one(c, (code(&c["code"]), detail), session);
    }
}

// ------------------------------------------------ step 9's order (5.7)

/// `vectors.json` "5".step9Order: 32 transactions through step 9 in 5.7's
/// order, each with every part that fails on its own. This crate gives
/// three of the parts, signer resolution (`Recovered::resolve`, and a
/// claim's principal, `PendingClaim::check_principal`), the tip rule
/// (`Recovered::tip_rule`) and the work bound (`work::admission_bound`,
/// given whether the principal holds a policy): each must fail exactly
/// where the vector says, with its code and detail, and each case's bound
/// is the vector's `workBound`. The first two cases are a keyType-1
/// session key signing for an identity with a policy: admitted, since a
/// policy governs wallet signers only, and its tip refused 0x0213 at
/// header field 15. The identity checks, the nonce, the claim's items, fee
/// coverage, the allowance and the block budget read state and are the
/// executor's (chain-exec) and chain-econ's.
#[test]
fn step_9_order_signer_and_tip_parts() {
    let v = vectors();
    let x = &v["5"]["step9Order"];
    let tau = x["blockTimeMs"].as_u64().unwrap();
    let records = |list: &Value| -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|r| (bytes(&r["stateKey"]), r["valueBytes"].as_str().map(|h| unhex(h).unwrap())))
            .collect()
    };
    let cases = x["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 37);
    let mut checked = 0;
    for c in cases {
        let name = s(&c["name"]);
        // The starting records with the case's own changes.
        let mut state: std::collections::BTreeMap<Vec<u8>, Vec<u8>> =
            records(&x["initialRecords"]).into_iter().filter_map(|(k, v)| v.map(|v| (k, v))).collect();
        for (k, v) in records(&c["records"]) {
            match v {
                Some(v) => state.insert(k, v),
                None => state.remove(&k),
            };
        }
        let key = |family: u16, id: &[u8]| [&family.to_be_bytes()[..], id].concat();
        // AddressBinding[a]: value `0x0102 0001 || bytes32 principalId ...`.
        let binding = |a: &[u8; 20]| state.get(&key(0x0102, a)).map(|v| -> B32 { v[4..36].try_into().unwrap() });
        let raw = bytes(&c["signedTx"]);
        let (a, recovered) = steps_1_to_8(&raw, tau, None).unwrap_or_else(|r| panic!("{name}: {r}"));
        let h = &a.tx.header;
        let p = h.principal;
        // AccountPolicy[p]: its schema header, then the Policy.
        let policy = state.get(&key(0x0109, &p)).map(|v| {
            let mut r = chain_tx::schema::Reader::new(&v[4..]);
            shared::Policy::from_value(&registry().decode(&chain_tx::schema::Ty::Struct("Policy"), &mut r).unwrap())
                .unwrap()
        });
        let bound = |w: &[u8; 20]| binding(w) == Some(p);
        let account = if p == ZERO32 {
            Account::None
        } else {
            // Principal[p]: `0x0101 0001 || uint8 kind ...`, 2 for SHARED.
            match state.get(&key(0x0101, &p)).map(|v| v[4]) {
                Some(2) => Account::Shared(policy.as_ref().expect("a shared account's policy")),
                _ => Account::Identity { policy: policy.as_ref(), bound: &bound },
            }
        };
        let mut got: Vec<(&str, Reject)> = Vec::new();
        // A session key's SessionKey and its grant's Capability (1.4):
        // `0x0201 0001 || keyType, publicKey, grantId, status ...` (ACTIVE
        // 1) and `0x0301 0001 || version, grantor, granteeKind, grantee,
        // ops, flags, scopes, budgets, notBefore, expiresAt, acceptMode,
        // status ...` (ACTIVE 2).
        let session = state.get(&key(0x0201, &[&p[..], &h.key_id[..]].concat())).map(|v| {
            let n = u32::from_be_bytes(v[5..9].try_into().unwrap()) as usize;
            let at = 9 + n;
            envelope::SessionKeyState { grant_id: v[at..at + 32].try_into().unwrap(), active: v[at + 32] == 1 }
        });
        let grant_ops: Vec<u16>;
        let grant = match state.get(&key(0x0301, &h.auth_ref)) {
            Some(v) => {
                let mut at = 4 + 4 + 32 + 1 + 32;
                let u32_at = |at: usize| u32::from_be_bytes(v[at..at + 4].try_into().unwrap()) as usize;
                let n = u32_at(at);
                grant_ops = (0..n).map(|i| u16::from_be_bytes([v[at + 4 + 2 * i], v[at + 5 + 2 * i]])).collect();
                at += 4 + 2 * n + 2;
                at += 4 + 34 * u32_at(at);
                at += 4 + 65 * u32_at(at);
                let u64_at = |at: usize| u64::from_be_bytes(v[at..at + 8].try_into().unwrap());
                Some(envelope::GrantState {
                    not_before: u64_at(at),
                    expires_at: u64_at(at + 8),
                    active: v[at + 17] == 2,
                    ops: &grant_ops,
                })
            }
            None => None,
        };
        if p == ZERO32 {
            if a.tx.op_type == code::PENDING_CLAIM {
                let signer = a.signer_address().unwrap();
                if let Err(r) = ops::PendingClaim::check_principal(h, binding(&signer).is_some()) {
                    got.push(("signers", r));
                }
            }
        } else if let Err(r) = envelope::check_session_key(&a, session.as_ref(), grant.as_ref(), tau) {
            got.push(("signers", r));
        } else if let Err(r) = recovered.resolve(&a, account) {
            got.push(("signers", r));
        }
        if let Err(r) = recovered.tip_rule(&a, account) {
            got.push(("tip", r));
        }
        // The free functions over step 8's co-signers agree with the
        // methods, for principal zero too.
        let co = recovered.cosigners();
        assert_eq!(envelope::resolve(&a, co, account), recovered.resolve(&a, account), "{name}");
        assert_eq!(envelope::tip_rule(&a, co, account), recovered.tip_rule(&a, account), "{name}");
        assert_eq!(envelope::check_signers(&a, co, account), recovered.clone().check_signers(&a, account), "{name}");
        let bound = chain_tx::work::admission_bound(&a.op, &a.tx.signatures, &v1(), policy.is_some()).unwrap();
        assert_eq!(bound, c["workBound"].as_u64().unwrap(), "{name}: workBound");
        if let Err(r) = chain_tx::work::check_bound(h.max_work, bound) {
            got.push(("work", r));
        }
        let want: Vec<(&str, Reject)> = c["faults"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| matches!(s(&f["part"]), "signers" | "tip" | "work"))
            .map(|f| (s(&f["part"]), Reject { code: code(&f["code"]), detail: f["detail"].as_u64().unwrap() as u32 }))
            .collect();
        assert_eq!(got, want, "{name}");
        checked += want.len();
    }
    // 33 since draft C: 1.4's session-key checks give four more.
    assert_eq!(checked, 33, "the signer, tip and work faults");
}

// ------------------------------------------------ the mempool (6.5)

/// `vectors.json` "6".versions: twelve cases of the version rule at their
/// RU base fee, each offer's result, the versions held after it in rank
/// order, the count accepted and whether the nonce is contested, and a
/// held version leaving; `fivePlusOne`: six versions held the same in all
/// 720 orders.
#[test]
fn mempool_versions() {
    use chain_tx::mempool::{held_set, NonceVersions, Version};
    let v = vectors();
    let cases = v["6"]["versions"].as_array().unwrap();
    assert_eq!(cases.len(), 12);
    let num = |j: &Value| -> u128 { j.as_u64().map(u128::from).unwrap_or_else(|| s(j).parse().unwrap()) };
    let version =
        |j: &Value| Version { tx_id: b32(&j["txId"]), max_fee: num(&j["maxFee"]), tip_per_ru: num(&j["tipPerRU"]) };
    let (mut refused, mut left) = (0, 0);
    for c in cases {
        let name = s(&c["name"]);
        let b2 = num(&c["ruBaseFee"]);
        let mut labels: std::collections::BTreeMap<B32, String> = std::collections::BTreeMap::new();
        let mut state = NonceVersions::default();
        for step in c["steps"].as_array().unwrap() {
            if let Some(gone) = step.get("leave") {
                let id = *labels.iter().find(|(_, l)| l.as_str() == s(gone)).unwrap().0;
                state = state.leave(&id);
                left += 1;
            } else {
                let o = &step["offer"];
                labels.insert(b32(&o["txId"]), s(&o["label"]).to_string());
                let result = match state.offer(version(o), b2) {
                    Ok(next) => {
                        state = next;
                        "held".to_string()
                    }
                    Err(u) => {
                        assert_eq!(u.reject(), Reject::new(codes::REPLACEMENT_UNDERPRICED), "{name}");
                        refused += 1;
                        format!("refused 0x0383: {}", u.why())
                    }
                };
                assert_eq!(result, s(&step["result"]), "{name}");
                assert_eq!(state.contested(), step["contested"].as_bool().unwrap(), "{name}");
            }
            let names: Vec<&str> = state.held.iter().map(|x| labels[&x.tx_id].as_str()).collect();
            let want: Vec<&str> = step["held"].as_array().unwrap().iter().map(s).collect();
            assert_eq!(names, want, "{name}");
            assert_eq!(state.accepted as u64, step["accepted"].as_u64().unwrap(), "{name}");
        }
    }
    assert_eq!((refused, left), (3, 1));
    // Five versions within 10% and one that beats the first: the same set
    // held in every order, and the unbeaten that rank highest.
    let f = &v["6"]["fivePlusOne"];
    let all: Vec<Version> = f["versions"].as_array().unwrap().iter().map(version).collect();
    let label = |x: &Version| {
        s(&f["versions"].as_array().unwrap().iter().find(|j| b32(&j["txId"]) == x.tx_id).unwrap()["label"]).to_string()
    };
    let want: Vec<String> = f["heldSet"].as_array().unwrap().iter().map(|x| s(x).to_string()).collect();
    let b2 = 10_000_000_000_000;
    assert_eq!(held_set(&all, b2).iter().map(label).collect::<Vec<_>>(), want);
    let mut orders = 0;
    let mut idx: Vec<usize> = (0..all.len()).collect();
    // Heap's algorithm over the six.
    let mut c = vec![0usize; idx.len()];
    let mut run = |idx: &[usize]| {
        let mut st = NonceVersions::default();
        for &k in idx {
            if let Ok(next) = st.offer(all[k], b2) {
                st = next;
            }
        }
        assert_eq!(st.held.iter().map(label).collect::<Vec<_>>(), want, "order {idx:?}");
        orders += 1;
    };
    run(&idx);
    let mut i = 0;
    while i < idx.len() {
        if c[i] < i {
            if i % 2 == 0 {
                idx.swap(0, i);
            } else {
                idx.swap(c[i], i);
            }
            run(&idx);
            c[i] += 1;
            i = 0;
        } else {
            c[i] = 0;
            i += 1;
        }
    }
    assert_eq!(orders, f["ordersChecked"].as_u64().unwrap());
}

/// `vectors.json` "6".mempoolWindow: the entry window around a next nonce
/// of 5, and the four ways a version leaves or stays.
#[test]
fn mempool_window_and_leaving() {
    use chain_tx::mempool::{leaves, window_check};
    let v = vectors();
    let mw = &v["6"]["mempoolWindow"];
    let n = |j: &Value| j.as_u64().unwrap();
    let window = n(&mw["nonceWindow"]);
    for w in mw["window"].as_array().unwrap() {
        let got = window_check(n(&w["nonce"]), n(&w["next"]), window).err().map_or(0, |r| r.code);
        assert_eq!(got, code(&w["code"]), "nonce {}", w["nonce"]);
    }
    for w in mw["leaving"].as_array().unwrap() {
        let got = leaves(
            n(&w["nonce"]),
            n(&w["expiresAt"]),
            n(&w["next"]),
            n(&w["slotMs"]),
            w["admissibleExceptNonce"].as_bool().unwrap(),
        );
        assert_eq!(got.map(|l| l.why()), w["leaves"].as_str(), "{}", s(&w["name"]));
    }
}

/// A step9Order-style case the vector lacks: identity P, under its policy
/// (MONEY 2 of A, B and C), signed by a secp256k1 session key whose
/// address no one has bound. Signer resolution passes, since a policy
/// governs wallet signers only (1.9) and step 9 checks a binding only for
/// a wallet (step9.py's `wallet`); the tip rule refuses its tip, since a
/// session key never meets MONEY.
#[test]
fn step_9_order_a_secp256k1_session_key() {
    let v = vectors();
    let x = &v["5"]["step9Order"];
    let tau = x["blockTimeMs"].as_u64().unwrap();
    let state: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = x["initialRecords"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (bytes(&r["stateKey"]), bytes(&r["valueBytes"])))
        .collect();
    let p = b32(&x["principals"]["P"]);
    let key = |family: u16, id: &[u8]| [&family.to_be_bytes()[..], id].concat();
    let value = &state[&key(0x0109, &p)];
    let mut r = chain_tx::schema::Reader::new(&value[4..]);
    let policy =
        shared::Policy::from_value(&registry().decode(&chain_tx::schema::Ty::Struct("Policy"), &mut r).unwrap())
            .unwrap();
    let bound = |w: &[u8; 20]| state.get(&key(0x0102, w)).is_some_and(|v| v[4..36] == p);
    let session = Wallet::from_seed(b"P's secp256k1 session key");
    assert!(!bound(&session.address()));
    let sign = |tip: u128| {
        let header = TxHeader {
            rule_version: 1,
            principal: p,
            key_type: 1,
            key_id: session.key_id(),
            auth_ref: keccak256(b"P's grant"),
            not_before: tau,
            expires_at: tau + 3_600_000,
            fee_mode: 3,
            max_fee: 10u128.pow(19),
            max_work: 100_000,
            tip_per_ru: tip,
            ..TxHeader::default()
        };
        let op = Op::ProfileReplace(ops::ProfileReplace {
            expected_version: 0,
            doc_cid: [&[0x01, 0x55, 0x12, 0x20][..], &[7; 32]].concat(),
        });
        let mut tx = SignedTx {
            network_id: ids::NETWORK_ID_VALIDATOR_2,
            header,
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures = vec![session.entry(&id)];
        tx.encode().unwrap()
    };
    let account = Account::Identity { policy: Some(&policy), bound: &bound };
    let (a, recovered) = steps_1_to_8(&sign(0), tau, None).unwrap();
    assert_eq!(recovered.resolve(&a, account).map(|s| s.cosigners), Ok(vec![]), "signers");
    assert_eq!(recovered.tip_rule(&a, account), Ok(()), "no tip");
    let (a, recovered) = steps_1_to_8(&sign(1), tau, None).unwrap();
    assert_eq!(recovered.resolve(&a, account).map(|_| ()), Ok(()), "signers");
    assert_eq!(recovered.tip_rule(&a, account), Err(Reject::header(codes::TIP_NEEDS_MONEY, 15)), "tip");
}

// ------------------------------------------------------ 1.13: award delivery

/// Section 1's `awardDelivery` part, every integer past u64 kept exact as a
/// decimal string: its amounts reach 1e30, which an f64 would round.
fn award_delivery() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Value = serde_json::from_str(&exact(&std::fs::read_to_string(&path).unwrap())).unwrap();
    all["1"]["awardDelivery"].clone()
}

/// The JSON text with each integer outside a string that a u64 cannot hold
/// written as a decimal string.
fn exact(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 4096);
    let (mut in_str, mut escaped) = (false, false);
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if in_str {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_str = false,
                _ => {}
            }
            out.push(c);
        } else if c.is_ascii_digit() || (c == '-' && chars.peek().is_some_and(|&(_, d)| d.is_ascii_digit())) {
            // A number, its sign with it: one past i64 (a negative amount
            // past 2^63, draft D's `ZPaidMore`) is kept as a string too.
            let mut end = i + 1;
            while let Some(&(j, d)) = chars.peek() {
                if !d.is_ascii_digit() {
                    break;
                }
                end = j + 1;
                chars.next();
            }
            let digits = &text[i..end];
            if digits.parse::<u64>().is_ok() || digits.parse::<i64>().is_ok() {
                out.push_str(digits);
            } else {
                out.push('"');
                out.push_str(digits);
                out.push('"');
            }
        } else {
            in_str = c == '"';
            out.push(c);
        }
    }
    out
}

/// An amount: a JSON number within u64, or `exact`'s decimal string.
fn amount(v: &Value) -> u128 {
    match v {
        Value::Number(n) => u128::from(n.as_u64().unwrap_or_else(|| panic!("not a whole number: {n}"))),
        Value::String(t) => t.parse().unwrap_or_else(|_| panic!("not a decimal: {t}")),
        _ => panic!("not an amount: {v}"),
    }
}

fn award_claim(amount: u128, max_credits: u16) -> Op {
    Op::AwardClaim(ops::AwardClaim { amount, max_credits })
}

#[test]
fn award_delivery_types() {
    // 1.13's two operations: their EIP-712 types, as the reference writes
    // them, and their bodies' fields in order.
    let x = award_delivery();
    let types = x["types"].as_object().unwrap();
    assert_eq!(types.len(), 2);
    for (name, t) in types {
        let op = code(&t["opType"]);
        assert_eq!(registry().primary_type(op, 1), Some(name.as_str()), "{name}");
        assert_eq!(registry().type_hash(name), b32(&t["typeHash"]), "{name}");
        let fields: Vec<String> = t["bodyFields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| format!("{}{} {}", s(&f[1][0]), f[1][1], s(&f[0])))
            .collect();
        let body = format!("{name}Body");
        assert_eq!(registry().encode_type(&body), format!("{body}({})", fields.join(",")), "{name}");
    }
    assert_eq!(code(&types["AwardDeliverySet"]["opType"]), code::AWARD_DELIVERY_SET);
    assert_eq!(code(&types["AwardClaim"]["opType"]), code::AWARD_CLAIM);
}

#[test]
fn award_delivery_admission_work() {
    // AWARD_DELIVERY_SET's admission opWork, 10,300 and the settle's list;
    // AWARD_CLAIM's least maxWork and its reserve at the floors for
    // maxCredits 0, 2 and 1,024, one secp256k1 signature, no policy.
    let x = award_delivery();
    let w = &x["admissionWork"];
    let r = Rules::with_later_ops(ids::NETWORK_ID_VALIDATOR_2);
    let set = Op::AwardDeliverySet(ops::AwardDeliverySet { mode: ops::MODE_AUTO });
    assert_eq!(chain_tx::work::admission_op_work(&set, &r), w["awardDeliverySet"].as_u64());
    let floor = |kind| r.fee_resource(kind, 6).unwrap().1.min_base_fee;
    let (bytes_floor, ru_floor) = (floor(chain_tx::rules::KIND_BYTES), floor(chain_tx::rules::KIND_RU));
    // The one-signature AWARD_CLAIM of the log, by P's wallet A: its length
    // is every such claim's, the body's size fixed.
    let alone = x["log"][10]["txs"]["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| s(&t["step"]) == "P claims, by A alone")
        .unwrap();
    let alone = SignedTx::decode(&bytes(&alone["signedTx"])).unwrap();
    assert_eq!((alone.op_type, alone.signatures.len(), alone.header.auth_ref), (code::AWARD_CLAIM, 1, ZERO32));
    let cases = w["awardClaim"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for c in cases {
        let max = c["maxCredits"].as_u64().unwrap() as u16;
        let op = award_claim(0, max);
        let least = chain_tx::work::admission_bound(&op, &alone.signatures, &r, false).unwrap();
        assert_eq!(chain_tx::work::admission_op_work(&op, &r), c["admissionOpWork"].as_u64(), "{max}");
        assert_eq!(least, c["leastMaxWork"].as_u64().unwrap(), "{max}");
        let len = alone.encode().unwrap().len() as u64;
        assert_eq!(len, c["txBytes"].as_u64().unwrap(), "{max}");
        assert_eq!(
            u128::from(len) * bytes_floor + u128::from(least) * ru_floor,
            amount(&c["reserveAtFloors"]),
            "{max}"
        );
    }
}

#[test]
fn award_delivery_refusals() {
    // AWARD_DELIVERY_SET's mode other than AUTO or CLAIM: 0x010A at step 6,
    // body field 1. AWARD_CLAIM and AWARD_DELIVERY_SET from a session key
    // (a wallet's address with an authRef): 0x020D at step 5, header field
    // 3. Each at the window's start plus a minute, as the reference judges
    // it.
    let x = award_delivery();
    let at = |raw: &[u8]| SignedTx::decode(raw).unwrap().header.not_before + 60_000;
    let refusals = x["schemaRefusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 2);
    let sessions = [&x["sessionKeyRefusal"], &x["sessionKeySetRefusal"]];
    for c in refusals.iter().chain(sessions) {
        let name = s(&c["name"]);
        let raw = bytes(&c["signedTx"]);
        let tx = SignedTx::decode(&raw).unwrap();
        assert_eq!(tx.tx_id().unwrap(), b32(&c["txId"]), "{name}");
        let want = (code(&c["code"]), c["detail"].as_u64().unwrap() as u32);
        assert_eq!(judge(&raw, at(&raw), None), want, "{name}");
    }
    for (c, op) in sessions.into_iter().zip([code::AWARD_CLAIM, code::AWARD_DELIVERY_SET]) {
        assert_eq!(code(&c["code"]), codes::WALLET_ONLY_OP);
        assert_eq!(SignedTx::decode(&bytes(&c["signedTx"])).unwrap().op_type, op, "{}", s(&c["name"]));
    }
}

/// Whether the log's state holds an AccountPolicy record for `account`:
/// its admission bound counts the policy read (5.4).
fn holds_policy(initial: &Value, account: &B32) -> bool {
    let key = format!("0x0109{}", &chain_tx::hash::hex(account)[2..]);
    initial["initialRecords"].as_array().unwrap().iter().any(|r| s(&r["stateKey"]) == key)
}

/// A shared account's policy, when the log's first state holds `p`'s
/// Principal record with kind 2 (SHARED) and its AccountPolicy:
/// `0x0101 0001 || uint8 kind ...` and `0x0109 0001 || Policy ...`.
fn shared_policy(initial: &Value, p: &B32) -> Option<shared::Policy> {
    let records = initial["initialRecords"].as_array().unwrap();
    let value = |family: &str| {
        let key = format!("0x{family}{}", &chain_tx::hash::hex(p)[2..]);
        records.iter().find(|r| s(&r["stateKey"]) == key).map(|r| bytes(&r["valueBytes"]))
    };
    if value("0101")?.get(4) != Some(&2) {
        return None;
    }
    let v = value("0109")?;
    let mut r = chain_tx::schema::Reader::new(&v[4..]);
    Some(
        shared::Policy::from_value(&registry().decode(&chain_tx::schema::Ty::Struct("Policy"), &mut r).unwrap())
            .unwrap(),
    )
}

/// The account a transaction acts for (1.13): its principal, or for
/// principal zero the signing wallet's address account, its key's word.
fn acting_for(h: &TxHeader) -> B32 {
    if h.principal == ZERO32 {
        h.key_id
    } else {
        h.principal
    }
}

/// The accounts a log's transactions act for, by their names in its
/// AwardDelivery tables: a principal's name, or for principal zero its
/// wallet's name in capitals.
fn award_names(l: &[Value]) -> std::collections::BTreeMap<String, B32> {
    let mut names = std::collections::BTreeMap::new();
    for t in l[1..].iter().flat_map(|b| b["txs"]["transactions"].as_array().unwrap()) {
        let tx = SignedTx::decode(&bytes(&t["signedTx"])).unwrap();
        let name = match s(&t["principal"]) {
            "zero" => s(&t["signers"][0]).to_uppercase(),
            p => p.to_string(),
        };
        let id = acting_for(&tx.header);
        assert_eq!(*names.entry(name.clone()).or_insert(id), id, "{name}: two accounts");
    }
    names
}

/// Each account's claimable in a log's first state (1.13 in
/// draft E): `Balance[CLAIMABLE, account, currencyAsset]`, `0x0901 || 27
/// || account || asset`, valued `0x0901 0001 || uint128`. An AwardDelivery
/// record, `0x0919 || account`, holds its mode alone, `0x0919 0001 ||
/// mode`.
fn initial_claimables(initial: &Value) -> std::collections::BTreeMap<B32, u128> {
    let records = initial["initialRecords"].as_array().unwrap();
    for r in records.iter().filter(|r| s(&r["stateKey"]).starts_with("0x0919")) {
        let (key, value) = (bytes(&r["stateKey"]), bytes(&r["valueBytes"]));
        assert_eq!((key.len(), value.len(), &value[..4]), (34, 5, &[0x09, 0x19, 0, 1][..]));
    }
    let claimable = award_delivery()["claimableHolderKind"].as_u64().unwrap();
    assert_eq!(claimable, 27);
    records
        .iter()
        .filter(|r| s(&r["stateKey"]).starts_with("0x09011b"))
        .map(|r| {
            let (key, value) = (bytes(&r["stateKey"]), bytes(&r["valueBytes"]));
            assert_eq!((key.len(), value.len(), &value[..4]), (67, 20, &[0x09, 0x01, 0, 1][..]));
            assert_eq!(key[35..], ids::asset_fake6529());
            (key[3..35].try_into().unwrap(), u128::from_be_bytes(value[4..].try_into().unwrap()))
        })
        .collect()
}

/// The address words a log's first state binds: its AddressBinding
/// records, `0x0102 || address`.
fn initial_bound(initial: &Value) -> std::collections::BTreeSet<B32> {
    let records = initial["initialRecords"].as_array().unwrap();
    records
        .iter()
        .filter(|r| s(&r["stateKey"]).starts_with("0x0102"))
        .map(|r| {
            let key = bytes(&r["stateKey"]);
            assert_eq!(key.len(), 22, "AddressBinding[address]");
            let mut word = ZERO32;
            word[12..].copy_from_slice(&key[2..]);
            word
        })
        .collect()
}

/// The addresses a block's stand-ins bind (5.7): "X's address to Q", and a
/// `boundYToQ2` entry, each by the address account's name.
fn stand_in_bindings(b: &Value) -> Vec<&str> {
    let Some(si) = b["txs"].get("standIn").and_then(Value::as_object) else { return vec![] };
    si.iter()
        .filter_map(|(k, v)| match k.as_str() {
            "bound" => s(v).split_once("'s address to ").map(|(a, _)| a),
            k if k.starts_with("bound") => k.trim_start_matches("bound").split_once("To").map(|(a, _)| a),
            _ => None,
        })
        .collect()
}

/// The two award logs' transactions, as steps 1-8 and this crate's part of
/// step 9 see them: each decodes to its body, its txId and type hash, its
/// bytes; it passes the stateless steps at its block's time; its admission
/// bound (5.4) is the vector's, with the policy read for a principal whose
/// policy the log's state holds; and what this crate decides of a claim
/// (the claimed amount, 0x1007, 0x2907's detail, 0x2101) is the vector's,
/// the claimable before it followed through the log's records. A shared
/// account's AWARD_DELIVERY_SET and AWARD_CLAIM fail signer resolution
/// with 0x0205 at header field 2, its policy read from the log's state
/// (draft C: neither is a shared account's operation). The other step-9
/// refusals (0x020A, 0x0212, 0x0305, 0x2109, 0x210C) and the credit count
/// read more state, so chain-exec and chain-econ check them.
#[test]
fn award_delivery_logs() {
    let x = award_delivery();
    let mut seen = std::collections::BTreeMap::<u16, usize>::new();
    let (mut claims, mut shared_refused) = (0, 0);
    // The 16-block log, the edge log, switchLog's two switches during a
    // settle's walk, and capLog's claim under maxPayoutRecipients and
    // maxPayoutCredits 4, the rules its admission bound reads.
    let mut cap_rules = Rules::with_later_ops(ids::NETWORK_ID_VALIDATOR_2);
    for (k, v) in x["capLog"]["rules"].as_object().unwrap() {
        match k.as_str() {
            "maxPayoutRecipients" => cap_rules.max_payout_recipients = v.as_u64().unwrap() as usize,
            "maxPayoutCredits" => cap_rules.max_payout_credits = v.as_u64().unwrap() as u16,
            _ => panic!("capLog: rule {k}"),
        }
    }
    let logs = [
        ("log", &x["log"], 16, Rules::with_later_ops(ids::NETWORK_ID_VALIDATOR_2)),
        ("edgeLog", &x["edgeLog"], 8, Rules::with_later_ops(ids::NETWORK_ID_VALIDATOR_2)),
        ("switchLog", &x["switchLog"], 10, Rules::with_later_ops(ids::NETWORK_ID_VALIDATOR_2)),
        ("capLog", &x["capLog"]["log"], 2, cap_rules),
    ];
    for (log, l, blocks, r) in logs {
        let l = l.as_array().unwrap();
        assert_eq!(l.len(), blocks, "{log}");
        let names = award_names(l);
        let mut claimable = initial_claimables(&l[0]);
        // The bound addresses, from the log's first state and its
        // bindings, which the stand-ins run before the block's
        // transactions.
        let mut bound_addresses = initial_bound(&l[0]);
        for b in &l[1..] {
            let tau = b["timeMs"].as_u64().unwrap();
            for who in stand_in_bindings(b) {
                bound_addresses.insert(names[&who.to_uppercase()]);
            }
            for t in b["txs"]["transactions"].as_array().unwrap() {
                let name = format!("{log}: {}", s(&t["step"]));
                let raw = bytes(&t["signedTx"]);
                assert_eq!(raw.len() as u64, t["txBytes"].as_u64().unwrap(), "{name}");
                let (a, recovered) = steps_1_to_8(&raw, tau, None).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(a.tx_id, b32(&t["txId"]), "{name}");
                assert_eq!(a.op.code(), code(&t["opType"]), "{name}");
                assert_eq!(registry().type_hash(a.tx.primary_type().unwrap()), b32(&t["typeHash"]), "{name}");
                let h = &a.tx.header;
                assert_eq!(
                    (h.max_work, h.max_fee, h.tip_per_ru),
                    (t["maxWork"].as_u64().unwrap(), amount(&t["maxFee"]), amount(&t["tipPerRU"])),
                    "{name}"
                );
                let policy = holds_policy(&l[0], &h.principal);
                let bound = chain_tx::work::admission_bound(&a.op, &a.tx.signatures, &r, policy);
                assert_eq!(bound, t["admissionBound"].as_u64(), "{name}");
                let account = acting_for(h);
                let before = claimable.get(&account).copied().unwrap_or(0);
                let want = (code(&t["code"]), t["detail"].as_u64().unwrap() as u32);
                let refused = |e: Reject| (e.code, e.detail);
                match &a.op {
                    Op::AwardDeliverySet(o) => {
                        assert_eq!(u64::from(o.mode), t["body"]["mode"].as_u64().unwrap(), "{name}");
                    }
                    Op::AwardClaim(o) => {
                        assert_eq!(o.amount, amount(&t["body"]["amount"]), "{name}");
                        assert_eq!(u64::from(o.max_credits), t["body"]["maxCredits"].as_u64().unwrap(), "{name}");
                        match want.0 {
                            codes::INSUFFICIENT_BALANCE => {
                                assert_eq!(o.claimed(before).map_err(refused), Err(want), "{name}");
                                claims += 1;
                            }
                            codes::CLAIM_CREDITS_EXCEEDED => {
                                let over = u32::from(o.max_credits) + 1;
                                assert_eq!(o.check_credits(over).map_err(refused), Err(want), "{name}");
                                assert_eq!(o.check_credits(u32::from(o.max_credits)), Ok(()), "{name}");
                            }
                            codes::OK => {
                                assert_eq!(o.claimed(before), Ok(amount(&t["claimed"])), "{name}");
                                claims += 1;
                            }
                            _ => {}
                        }
                    }
                    _ => panic!("{name}: not an award operation"),
                }
                // A shared principal: 0x0205 at header field 2, signed by
                // enough of its members or not (1.13, 5.7).
                if let Some(policy) = shared_policy(&l[0], &a.tx.header.principal) {
                    let got = recovered.resolve(&a, Account::Shared(&policy)).map_err(refused);
                    assert_eq!(got, Err((codes::KEY_NOT_BOUND, 0x0102_0000)), "{name}");
                    assert_eq!(want, (codes::KEY_NOT_BOUND, 0x0102_0000), "{name}");
                    shared_refused += 1;
                }
                // Principal zero on an address the log has bound (1.13).
                let zero = ops::check_zero_principal(h, h.principal == ZERO32 && bound_addresses.contains(&h.key_id))
                    .map_err(refused);
                match want.0 {
                    codes::ADDRESS_BOUND => assert_eq!(zero, Err(want), "{name}"),
                    _ => assert_eq!(zero, Ok(()), "{name}"),
                }
                // Each refusal is inadmissible: nothing is written or paid.
                if want.0 != codes::OK {
                    assert!(codes::is_inadmissible_for(a.op.code(), want.0), "{name}: 0x{:04X}", want.0);
                    assert!(s(&t["result"]).starts_with("inadmissible"), "{name}");
                }
                *seen.entry(want.0).or_default() += 1;
                match t.get("record") {
                    Some(Value::Null) => {
                        claimable.remove(&account);
                    }
                    Some(rec) => {
                        claimable.insert(account, amount(&rec["claimable"]));
                    }
                    None => {}
                }
            }
            // The block's end: its settle, merges and bindings, read back
            // from its table for each account a transaction names.
            for (who, rec) in b["awardDelivery"].as_object().unwrap() {
                if let Some(id) = names.get(who) {
                    match rec {
                        Value::Null => claimable.remove(id),
                        _ => claimable.insert(*id, amount(&rec["claimable"])),
                    };
                }
            }
        }
    }
    // Every refusal the logs show, this crate's and the rest, and the
    // claims whose claimed amount was checked.
    let codes_seen: Vec<u16> = seen.keys().copied().collect();
    assert_eq!(codes_seen, [0x0000, 0x0205, 0x020A, 0x0212, 0x0305, 0x1007, 0x2101, 0x2109, 0x210C, 0x2907]);
    assert!(claims >= 10, "{claims} claims");
    // S's AWARD_DELIVERY_SET and AWARD_CLAIM, each refused.
    assert_eq!(shared_refused, 2);
}
