//! P61 1.36's count of a shared account's member wallets on both sides of
//! rule version 13: the `helperMembers` cases of the reference's
//! `vectors-passkeys.json` (made by `vectors_passkeys.py` from
//! `passkeys.py`'s `shared_key_members` and `shared_member_signers`, at
//! the reference, the file's sha256 c66dbece...4c4db91480a824),
//! replayed against chain-tx's `envelope::shared_key_members` and
//! `check_shared_signers`, each case under rule version 12's rule set and
//! 13's:
//!
//! - `keysCountFor`: the member each key counts for, a plain member's own
//!   address, else the first member whose wallet policy lists it as a
//!   WALLET; before rule version 13 also as a HELPER, on the four
//!   operations a helper signs;
//! - `expect`: admitted with the members `counted`, or the code and its
//!   `detail`. The rule set decides: a case's `headerRuleVersion` is the
//!   rule version its header names under both.
//!
//! The `helperMembers` group in `vectors-passkeys.json` must agree with
//! `HELPER_MEMBERS` here, byte for byte.

use chain_tx::codes::Reject;
use chain_tx::envelope::{check_shared_signers, shared_key_members, Admitted, MemberWallet, SignedTx};
use chain_tx::hash::{address_word, unhex, word_address, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{Op, PolicyCancel};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::shared::Policy;
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::WalletPolicy;
use serde_json::Value as Json;

const NET: [u8; 32] = [0x6b; 32];
/// The shared account: step 9's count reads only its policy.
const ACCOUNT: [u8; 32] = [0x5a; 32];

/// `vectors-passkeys.json`'s `helperMembers`, one
/// member or case a line.
const HELPER_MEMBERS: &str = r#"{"accounts": {
 "S": {"policy": "0x0100000002010000000000000000000000007ce0883f52fa4223b3b79d667806f304dd749ed501000000000000000000000000fe5b077c93457116b918ddf04e39619e7891570000000009010100000000000000010001010000000000000001010102000000020001000000000201000000000000000100020100000000000000010102020000000200010000000003010000000000000001000301000000000000000101030200000002000100000000", "members": [
  {"name": "X", "address": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5", "walletPolicy": null},
  {"name": "W", "address": "0xfe5b077c93457116b918ddf04e39619e78915700", "walletPolicy": "0x020000000301000000000000000000000000f699bec209043d2548510cb451ff32c84490cdb301000000000000000000000000fa1967cf433377c3228bc0f541dcb0a9f676aa970300000000000000000000000059b0f1ea464e72b5b44ed1e9918ac4587ca1419f000000120101000000000000000100010100000000000000010101020000000200010000000002010000000000000001000201000000000000000101020200000002000100000000020100000000000000010202020000000200030000000002030000000202040000000003010000000000000001010301000000000000000102030300000002000100000000040100000000000000010005010000000000000001010501000000000000000100050100000000000000010205020000000201020000000005030000000200030000000000000000000000056bc75e2d631000000007ff"}
 ]},
 "S2": {"policy": "0x0100000003010000000000000000000000007ce0883f52fa4223b3b79d667806f304dd749ed501000000000000000000000000fe5b077c93457116b918ddf04e39619e789157000100000000000000000000000068e109001a5acf82d62dd403d432f269fafad4e70000000b010100000000000000010001010000000000000001010101000000000000000102010200000003000102000000000201000000000000000100020100000000000000010102010000000000000001020202000000030001020000000003010000000000000001000301000000000000000102030200000002000100000000", "members": [
  {"name": "X", "address": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5", "walletPolicy": null},
  {"name": "W", "address": "0xfe5b077c93457116b918ddf04e39619e78915700", "walletPolicy": "0x020000000301000000000000000000000000f699bec209043d2548510cb451ff32c84490cdb301000000000000000000000000fa1967cf433377c3228bc0f541dcb0a9f676aa970300000000000000000000000059b0f1ea464e72b5b44ed1e9918ac4587ca1419f000000120101000000000000000100010100000000000000010101020000000200010000000002010000000000000001000201000000000000000101020200000002000100000000020100000000000000010202020000000200030000000002030000000202040000000003010000000000000001010301000000000000000102030300000002000100000000040100000000000000010005010000000000000001010501000000000000000100050100000000000000010205020000000201020000000005030000000200030000000000000000000000056bc75e2d631000000007ff"},
  {"name": "V", "address": "0x68e109001a5acf82d62dd403d432f269fafad4e7", "walletPolicy": "0x02000000020100000000000000000000000059b0f1ea464e72b5b44ed1e9918ac4587ca1419f01000000000000000000000000744260227a6da8d5bf821466c0150340f90b74c80000000901010000000000000001000101000000000000000101010200000002000100000000020100000000000000010002010000000000000001010202000000020001000000000301000000000000000100030100000000000000010103030000000200010000000000000000000000056bc75e2d631000000007ff"}
 ]},
 "S3": {"policy": "0x0100000002010000000000000000000000007ce0883f52fa4223b3b79d667806f304dd749ed501000000000000000000000000b18177ca9cc733440657b230aa3a117878d02d8b00000009010100000000000000010001010000000000000001010102000000020001000000000201000000000000000100020100000000000000010102020000000200010000000003010000000000000001000301000000000000000101030200000002000100000000", "members": [
  {"name": "X", "address": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5", "walletPolicy": null},
  {"name": "W3", "address": "0xb18177ca9cc733440657b230aa3a117878d02d8b", "walletPolicy": "0x020000000301000000000000000000000000f699bec209043d2548510cb451ff32c84490cdb301000000000000000000000000fa1967cf433377c3228bc0f541dcb0a9f676aa970300000000000000000000000059b0f1ea464e72b5b44ed1e9918ac4587ca1419f0000000e01010000000000000001000101000000000000000101010200000002000100000000020100000000000000010002010000000000000001010202000000020001000000000201000000000000000102020200000002000300000000020300000002020400000000030100000000000000010103010000000000000001020303000000020001000000000401000000000000000100050100000000000000010200000000000000056bc75e2d631000000007ff"}
 ]}
}, "cases": [
 {"id": "R alone for W on S's RECOVERY_START: W's RECOVERY is ANY [B, R]", "operation": "RECOVERY_START", "account": "S", "keyId": "X", "keys": [{"name": "X", "keyAddress": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5"},{"name": "R", "keyAddress": "0x59b0f1ea464e72b5b44ed1e9918ac4587ca1419f"}], "ruleVersion12": {"expect": "admitted", "counted": ["X", "W"], "keysCountFor": ["X", "W"]}, "ruleVersion13": {"expect": "0x0205", "detail": "0x02000002", "keysCountFor": ["X",null]}},
 {"id": "P and R for W on S's POLICY_CANCEL: W's STOP is ANY [B, ALL [P, R]]", "operation": "POLICY_CANCEL", "account": "S", "keyId": "X", "keys": [{"name": "X", "keyAddress": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5"},{"name": "P", "keyAddress": "0xf699bec209043d2548510cb451ff32c84490cdb3"},{"name": "R", "keyAddress": "0x59b0f1ea464e72b5b44ed1e9918ac4587ca1419f"}], "cancel": {"kind": 2, "waiting": "RECOVERY"}, "ruleVersion12": {"expect": "admitted", "counted": ["X", "W"], "keysCountFor": ["X", "W", "W"]}, "ruleVersion13": {"expect": "0x0205", "detail": "0x02000003", "keysCountFor": ["X", "W",null]}},
 {"id": "B for W on S's RECOVERY_START", "operation": "RECOVERY_START", "account": "S", "keyId": "X", "keys": [{"name": "X", "keyAddress": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5"},{"name": "B", "keyAddress": "0xfa1967cf433377c3228bc0f541dcb0a9f676aa97"}], "ruleVersion12": {"expect": "admitted", "counted": ["X", "W"], "keysCountFor": ["X", "W"]}, "ruleVersion13": {"expect": "admitted", "counted": ["X", "W"], "keysCountFor": ["X", "W"]}},
 {"id": "B for W on S's POLICY_CANCEL", "operation": "POLICY_CANCEL", "account": "S", "keyId": "X", "keys": [{"name": "X", "keyAddress": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5"},{"name": "B", "keyAddress": "0xfa1967cf433377c3228bc0f541dcb0a9f676aa97"}], "cancel": {"kind": 2, "waiting": "RECOVERY"}, "ruleVersion12": {"expect": "admitted", "counted": ["X", "W"], "keysCountFor": ["X", "W"]}, "ruleVersion13": {"expect": "admitted", "counted": ["X", "W"], "keysCountFor": ["X", "W"]}},
 {"id": "R on S2's RECOVERY_START, ALL [X, V], where V lists R as a WALLET", "operation": "RECOVERY_START", "account": "S2", "keyId": "X", "keys": [{"name": "X", "keyAddress": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5"},{"name": "R", "keyAddress": "0x59b0f1ea464e72b5b44ed1e9918ac4587ca1419f"}], "ruleVersion12": {"expect": "0x0212", "detail": "0x02000000", "keysCountFor": ["X", "W"]}, "ruleVersion13": {"expect": "admitted", "counted": ["X", "V"], "keysCountFor": ["X", "V"]}},
 {"id": "P and R for W on S's POLICY_SET: W's POLICY is ANY [ALL [P, B], ALL [P, R]]", "operation": "POLICY_SET", "account": "S", "keyId": "X", "keys": [{"name": "X", "keyAddress": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5"},{"name": "P", "keyAddress": "0xf699bec209043d2548510cb451ff32c84490cdb3"},{"name": "R", "keyAddress": "0x59b0f1ea464e72b5b44ed1e9918ac4587ca1419f"}], "ruleVersion12": {"expect": "admitted", "counted": ["X", "W"], "keysCountFor": ["X", "W", "W"]}, "ruleVersion13": {"expect": "0x0205", "detail": "0x02000003", "keysCountFor": ["X", "W",null]}},
 {"id": "P and B for W on S's POLICY_SET", "operation": "POLICY_SET", "account": "S", "keyId": "X", "keys": [{"name": "X", "keyAddress": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5"},{"name": "P", "keyAddress": "0xf699bec209043d2548510cb451ff32c84490cdb3"},{"name": "B", "keyAddress": "0xfa1967cf433377c3228bc0f541dcb0a9f676aa97"}], "ruleVersion12": {"expect": "admitted", "counted": ["X", "W"], "keysCountFor": ["X", "W", "W"]}, "ruleVersion13": {"expect": "admitted", "counted": ["X", "W"], "keysCountFor": ["X", "W", "W"]}},
 {"id": "R alone for W on S's RECOVERY_START, its header naming rule version 12: the block's rule set decides", "operation": "RECOVERY_START", "account": "S", "keyId": "X", "keys": [{"name": "X", "keyAddress": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5"},{"name": "R", "keyAddress": "0x59b0f1ea464e72b5b44ed1e9918ac4587ca1419f"}], "headerRuleVersion": 12, "ruleVersion12": {"expect": "admitted", "counted": ["X", "W"], "keysCountFor": ["X", "W"]}, "ruleVersion13": {"expect": "0x0205", "detail": "0x02000002", "keysCountFor": ["X",null]}},
 {"id": "R for W3 on S3's POLICY_CANCEL: W3's STOP is R alone", "operation": "POLICY_CANCEL", "account": "S3", "keyId": "X", "keys": [{"name": "X", "keyAddress": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5"},{"name": "R", "keyAddress": "0x59b0f1ea464e72b5b44ed1e9918ac4587ca1419f"}], "cancel": {"kind": 2, "waiting": "RECOVERY"}, "ruleVersion12": {"expect": "admitted", "counted": ["X", "W3"], "keysCountFor": ["X", "W3"]}, "ruleVersion13": {"expect": "0x0205", "detail": "0x02000002", "keysCountFor": ["X",null]}},
 {"id": "B for W3 on S3's POLICY_CANCEL: B doesn't meet W3's STOP", "operation": "POLICY_CANCEL", "account": "S3", "keyId": "X", "keys": [{"name": "X", "keyAddress": "0x7ce0883f52fa4223b3b79d667806f304dd749ed5"},{"name": "B", "keyAddress": "0xfa1967cf433377c3228bc0f541dcb0a9f676aa97"}], "cancel": {"kind": 2, "waiting": "RECOVERY"}, "ruleVersion12": {"expect": "0x0212", "detail": "0x02000000", "keysCountFor": ["X", "W3"]}, "ruleVersion13": {"expect": "0x0212", "detail": "0x02000000", "keysCountFor": ["X", "W3"]}}
]}"#;

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("a string: {j}"))
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap_or_else(|| panic!("hex: {j}"))
}

fn address(j: &Json) -> [u8; 20] {
    bytes(j).try_into().unwrap_or_else(|_| panic!("20 bytes: {j}"))
}

fn hex_number(t: &str) -> u32 {
    u32::from_str_radix(t.trim_start_matches("0x"), 16).unwrap_or_else(|_| panic!("a hex number: {t}"))
}

/// A shared account's policy (version 1) from its bytes, every byte read.
fn account_policy(b: &[u8]) -> Policy {
    let mut rd = Reader::new(b);
    let v = registry().decode(&Ty::Struct("Policy"), &mut rd).unwrap();
    assert_eq!(rd.position(), b.len(), "the whole policy read");
    Policy::from_value(&v).unwrap()
}

/// A member's wallet policy (version 2) from its bytes, every byte read.
fn wallet_policy(b: &[u8]) -> WalletPolicy {
    let mut rd = Reader::new(b);
    let v = registry().decode(&Ty::Struct("Policy2"), &mut rd).unwrap();
    assert_eq!(rd.position(), b.len(), "the whole wallet policy read");
    WalletPolicy::from_value(&v).unwrap()
}

/// One of the group's accounts: its policy, and its members in the
/// policy's order.
struct Account {
    policy: Policy,
    members: Vec<Member>,
}

/// A member by name and address, with its wallet policy if it holds one.
struct Member {
    name: String,
    address: [u8; 20],
    wallet: Option<WalletPolicy>,
}

fn account(j: &Json) -> Account {
    let policy = account_policy(&bytes(&j["policy"]));
    let members: Vec<Member> = j["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let wallet = match &m["walletPolicy"] {
                Json::Null => None,
                w => Some(wallet_policy(&bytes(w))),
            };
            Member { name: s(&m["name"]).to_string(), address: address(&m["address"]), wallet }
        })
        .collect();
    let named: Vec<Option<[u8; 20]>> = policy.members.iter().map(|m| word_address(&m.id)).collect();
    assert_eq!(
        named,
        members.iter().map(|m| Some(m.address)).collect::<Vec<_>>(),
        "the policy names its members in order"
    );
    Account { policy, members }
}

/// The rule set at `rule_version`: the wallet rules' preview, with rule
/// version 13's helper rule (`member_helpers::open`) from it.
fn rules(rule_version: u32) -> Rules {
    let mut r = Rules::multisig_preview(NET);
    if rule_version >= chain_tx::member_helpers::RULE_VERSION {
        let mut d = Definition::of(&r);
        chain_tx::member_helpers::open(&mut d);
        r.define(&d);
    }
    r
}

/// The case's operation from `account`, `keyId` naming `key_id`, its
/// header naming `rule_version`: a POLICY_SET or RECOVERY_START to the
/// account's own policy, or a POLICY_CANCEL of the case's kind (the change
/// it cancels waits in state, which step 9's count never reads).
fn admitted(case: &Json, account: &Policy, key_id: [u8; 20], rule_version: u32) -> Admitted {
    let op = match s(&case["operation"]) {
        "POLICY_SET" => Op::PolicySet(account.clone()),
        "RECOVERY_START" => Op::RecoveryStart(account.clone()),
        "POLICY_CANCEL" => {
            let kind = u8::try_from(case["cancel"]["kind"].as_u64().unwrap()).unwrap();
            Op::PolicyCancel(PolicyCancel { kind, proposal_id: ZERO32 })
        }
        other => panic!("an operation the group doesn't use: {other}"),
    };
    let header = TxHeader {
        rule_version,
        principal: ACCOUNT,
        key_type: 1,
        key_id: address_word(&key_id),
        expires_at: 1,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: NET,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    Admitted { tx, op, tx_id: [9; 32], size: 0 }
}

/// Each case at rule versions 12 and 13: which member each key counts
/// for, and step 9's verdict, the members it counts or its refusal. A
/// contact's key counts for its wallet on S's POLICY_SET, RECOVERY_START
/// and POLICY_CANCEL at 12 and for no member at 13 (0x0205 naming its
/// entry), its header naming 12 or not; W's own B counts at both; on S2,
/// whose V lists R as a WALLET, R counts for W at 12, V short of S2's
/// RECOVERY (0x0212), and for V at 13; on S3, whose W3 stops only by its
/// contact, R counts for W3 at 12 alone, and B never meets W3's STOP.
#[test]
fn a_contacts_key_counts_for_its_wallet_before_rule_version_13_and_only_as_a_wallet_from_it() {
    let g: Json = serde_json::from_str(HELPER_MEMBERS).unwrap();
    let cases = g["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 10, "the group's cases");
    for case in cases {
        let id = s(&case["id"]);
        let acct = account(&g["accounts"][s(&case["account"])]);
        let key_id = acct.members.iter().find(|m| m.name == s(&case["keyId"])).expect("keyId names a member").address;
        let keys: Vec<[u8; 20]> = case["keys"].as_array().unwrap().iter().map(|k| address(&k["keyAddress"])).collect();
        let members: Vec<MemberWallet<'_>> = acct
            .members
            .iter()
            .map(|m| match &m.wallet {
                None => MemberWallet::Plain,
                Some(policy) => MemberWallet::Ruled { policy, locked: false },
            })
            .collect();
        let name = |j: usize| Json::from(acct.members[j].name.clone());
        for rule_version in [12u32, 13] {
            let want = &case[format!("ruleVersion{rule_version}").as_str()];
            let at = format!("{id}, rule version {rule_version}");
            let r = rules(rule_version);
            assert_eq!(r.helpers_never_count_for_members(), rule_version >= 13, "{at}");
            // The header names the case's rule version, or the rule set's.
            let header = case["headerRuleVersion"].as_u64().map_or(rule_version, |v| u32::try_from(v).unwrap());
            let a = admitted(case, &acct.policy, key_id, header);
            let who = shared_key_members(&acct.policy, &members, &keys, a.tx.op_type, &r);
            let count_for: Vec<Json> = who.iter().map(|j| j.map_or(Json::Null, name)).collect();
            assert_eq!(Json::from(count_for), want["keysCountFor"], "{at}: keysCountFor");
            let got = check_shared_signers(&a, Some(keys[0]), &keys[1..], &acct.policy, &members, 0, &r);
            match s(&want["expect"]) {
                "admitted" => {
                    let (signers, signer) = got.unwrap_or_else(|e| panic!("{at}: {e}"));
                    assert_eq!((signers.cosigners, signer), (keys[1..].to_vec(), key_id), "{at}");
                    let mut counted: Vec<usize> = who.iter().flatten().copied().collect();
                    counted.sort_unstable();
                    counted.dedup();
                    let counted: Vec<Json> = counted.into_iter().map(name).collect();
                    assert_eq!(Json::from(counted), want["counted"], "{at}: counted");
                }
                code => {
                    let code = u16::try_from(hex_number(code)).unwrap();
                    let refused = Reject { code, detail: hex_number(s(&want["detail"])) };
                    assert_eq!(got.map(|_| ()), Err(refused), "{at}");
                }
            }
        }
    }
}

/// The vendored `vectors-passkeys.json`'s `helperMembers` is this replay's
/// literal: a re-pin that changes the group fails here until the literal
/// follows it.
#[test]
fn the_vendored_vectors_hold_the_replayed_group() {
    let path = format!("{}/vectors/spec/vectors-passkeys.json", env!("CARGO_MANIFEST_DIR"));
    let file: Json = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let group = file.get("helperMembers").expect("the pinned copy carries helperMembers");
    assert_eq!(group, &serde_json::from_str::<Json>(HELPER_MEMBERS).unwrap(), "the vendored group");
}
