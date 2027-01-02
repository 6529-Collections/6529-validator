//! CHAIN-SPEC's vectors for the rule set (3.2) and the work prices (5.4),
//! the stateless parts: rule version 1's values and their RuleParams form,
//! 3.2's rules on a rule set's values, the admission opWork and step 9's
//! work bound, the worst transactions' fit, and the RU of the common
//! transactions. `vectors/spec/chain-spec-vectors.json` is copied from
//! the network at the commit the fixture manifest pins.
//!
//! The schedule (3.3, 3.4) and its invalid schedules, each with the 3.2
//! faults of its rule sets, are `tests/spec_schedule.rs`'s.

use std::collections::BTreeMap;

use chain_tx::envelope::SignedTx;
use chain_tx::hash::{unhex, unhex32};
use chain_tx::header::{SigEntry, ROLE_COSIGNER, ROLE_SIGNER};
use chain_tx::ops::{code, Op, PayoutRecipient, RepRead, RECIPIENT_PRINCIPAL};
use chain_tx::params::{self, encode_params, key_name_type, params_hash, Ce, Param};
use chain_tx::rules::{Rules, MIN_MAX_TX_WORK};
use chain_tx::schedule::{rule_v5_fee_params, RULE_V5_ENTRY};
use chain_tx::schema::registry;
use chain_tx::shared;
use chain_tx::work;
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// A JSON integer that may pass u64.
fn big(v: &Value) -> u128 {
    v.as_u64().map(u128::from).unwrap_or_else(|| v.to_string().parse().unwrap_or_else(|_| panic!("{v}")))
}

fn op_code(v: &Value) -> u16 {
    u16::from_str_radix(s(v).trim_start_matches("0x"), 16).unwrap()
}

fn entry_params(e: &Value) -> Vec<Param> {
    e["params"].as_array().unwrap().iter().map(|p| (n(&p["key"]) as u16, unhex(s(&p["value"])).unwrap())).collect()
}

fn v1() -> Rules {
    Rules::v1(chain_tx::ids::NETWORK_ID_VALIDATOR_2)
}

/// Rule set L, whose 9 November prices the reference writes section 5's
/// price vectors at (prices.use("L")): the opWork
/// table, the worst transactions and the common fees.
fn l() -> Rules {
    Rules::with_later_ops(chain_tx::ids::NETWORK_ID_VALIDATOR_2)
}

/// A JSON value of 3.2's table as its key's CE.
fn json_ce(ce: Ce, j: &Value) -> Vec<u8> {
    let uint = |v: u128, len: usize| v.to_be_bytes()[16 - len..].to_vec();
    match ce {
        Ce::Bool => vec![u8::from(j.as_bool().unwrap())],
        Ce::SectionCap => {
            [uint(big(&j["maxItems"]), 2), uint(big(&j["maxBytes"]), 4), uint(big(&j["maxRu"]), 8)].concat()
        }
        Ce::FeeResource => [
            uint(big(&j["kind"]), 1),
            uint(big(&j["sectionId"]), 2),
            uint(big(&j["targetPerSlot"]), 8),
            uint(big(&j["maxPerBlock"]), 8),
            uint(big(&j["minBaseFee"]), 16),
            uint(big(&j["changeDenominator"]), 2),
        ]
        .concat(),
        Ce::IncidentLadder => ["first", "second", "third", "lookbackDays", "marginDays"]
            .iter()
            .flat_map(|k| uint(big(&j[*k]), 2))
            .collect(),
        Ce::Bytes32 => unhex(s(j)).unwrap(),
        _ => uint(big(j), ce.width()),
    }
}

#[test]
fn the_rule_set_of_rule_version_1() {
    let v = vectors();
    let x = &v["3"];
    let r = v1();
    // Every key rule version 1 registers: its name and type, and its value
    // in the JSON table, byte for byte. The 22 [L] keys are rule set L's
    // alone (appendix A).
    let keys = v["3"]["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 81);
    assert_eq!(params::registered(1), keys.iter().map(|k| n(&k["key"]) as u16).collect::<Vec<_>>());
    let later: Vec<u16> = x["laterKeys"].as_array().unwrap().iter().map(|k| n(k) as u16).collect();
    assert_eq!(later, (0..=u16::MAX).filter(|k| params::is_later_key(*k)).collect::<Vec<_>>());
    let mut all = params::registered(1);
    all.extend(&later);
    all.sort_unstable();
    assert_eq!(params::registered_keys_l(1), all);
    assert_eq!(x["ruleSetV1"].as_object().unwrap().len(), 81);
    for k in keys {
        let key = n(&k["key"]) as u16;
        let (name, ce) = key_name_type(key).unwrap();
        assert_eq!(name, s(&k["name"]), "0x{key:04X}");
        let ty = s(&k["type"]);
        assert_eq!(ce.name(), ty.trim_start_matches("struct "), "{name}");
        assert_eq!(r.param(key), Some(json_ce(ce, &x["ruleSetV1"][&name])), "{name}");
    }
    // paddedVoteBytes (0x0203): 466 in rule version 1 in
    // draft A, one Tor cell of data after the transport's framing; rule
    // set L keeps 498.
    assert_eq!(n(&x["ruleSetV1"]["paddedVoteBytes"]), 466);
    assert_eq!((r.padded_vote_bytes, Rules::with_later_ops(r.network_id).padded_vote_bytes), (466, 498));
    // Entry 0's params, their bytes and paramsHash.
    let e0 = &x["entry0"]["entry"];
    let p = entry_params(e0);
    assert_eq!(r.params(), p);
    assert_eq!(hex(&encode_params(&p)), s(&x["entry0"]["paramsCe"]));
    assert_eq!(params_hash(&p), unhex32(s(&e0["paramsHash"])).unwrap());
    assert_eq!(Rules::from_params(1, r.network_id, &p), Ok(r.clone()));
    assert_eq!(r.faults(), Vec::<String>::new());
    // The schedule of three entries: each later entry's params over the
    // rule set before it, every one valid.
    let three = &x["threeEntries"];
    let mut cur: Option<Rules> = None;
    for (i, e) in three["entries"].as_array().unwrap().iter().enumerate() {
        let p = entry_params(e);
        assert_eq!(hex(&encode_params(&p)), s(&three["paramsCe"][i]), "entry {i}");
        assert_eq!(params_hash(&p), unhex32(s(&e["paramsHash"])).unwrap(), "entry {i}");
        let version = n(&e["ruleVersion"]) as u32;
        let next = match cur.take() {
            None => Rules::from_params(version, r.network_id, &p).unwrap(),
            Some(mut prev) => {
                prev.version = version;
                prev.apply_params(&p).unwrap();
                prev
            }
        };
        assert_eq!(next.faults(), Vec::<String>::new(), "entry {i}");
        cur = Some(next);
    }
    assert_ne!(cur.unwrap(), r, "the later entries change values");
}

/// Rule version 3's keys and each rule version's registered keys (3.3,
/// vectors `keysV3` and `registered`, the reference's KEYS_V3 and
/// REGISTERED): proposerWindowEpochs and vestRule, two uint16 that rule
/// versions 3 to 7 register beside rule version 1's 81; rule version 2
/// registers rule version 1's alone; rule versions 4 to 7, the backup
/// maker, TDH agreement, identities (row 6, P61 1.14) and the first
/// chain's switch, backupDelayMs too; and no other version is known (8
/// none). Row 6 registers rule version 5's keys and its own
/// (`KEYS_ROW6`), and the switch at 7 the same. Rule set L registers none of
/// the three. Rule version
/// 1's rule set holds 0 and 1 for rule version 3's keys, 8.2's draw and
/// 7.4's release, and 0 for backupDelayMs, no backup. The registry needs
/// the vectors at the spec commit that adds rule version 4.
#[test]
fn rule_version_3s_keys_and_the_registry() {
    let v = vectors();
    let x = &v["3"];
    let keys = x["keysV3"].as_array().unwrap();
    assert_eq!(keys.iter().map(|k| n(&k["key"]) as u16).collect::<Vec<_>>(), params::KEYS_V3);
    for k in keys {
        let key = n(&k["key"]) as u16;
        let (name, ce) = key_name_type(key).unwrap();
        assert_eq!(name, s(&k["name"]), "0x{key:04X}");
        assert_eq!(ce.name(), s(&k["type"]), "{name}");
        assert!(!params::is_registered(1, key) && !params::is_registered(2, key), "{name}");
        assert!((3..=crate_version(FILE_SWITCH)).all(|v| params::is_registered(v, key)), "{name}");
        assert!(!params::registered_keys_l(1).contains(&key), "{name}");
        assert!(x["keys"].as_array().unwrap().iter().all(|r| n(&r["key"]) as u16 != key), "{name}");
    }
    let registered = v["3"]["registered"].as_object().unwrap();
    assert_eq!(registered.keys().map(String::as_str).collect::<Vec<_>>(), ["1", "2", "3", "4", "5", "6", "7"]);
    for (version, list) in registered {
        let want: Vec<u16> = list.as_array().unwrap().iter().map(|k| n(k) as u16).collect();
        assert_eq!(registered_as_the_vectors_see(version.parse().unwrap()), want, "rule version {version}");
    }
    let row6: Vec<u16> = params::registered(6).iter().copied().filter(|k| !params::registered(5).contains(k)).collect();
    assert_eq!(row6, params::KEYS_ROW6, "row 6's keys beside rule version 5's");
    assert!(params::registered(0).is_empty() && params::registered(crate_version(FILE_SWITCH) + 1).is_empty());
    let backup = params::BACKUP_DELAY_MS;
    assert_eq!(key_name_type(backup), Some(("backupDelayMs".into(), Ce::U32)));
    let switch = crate_version(FILE_SWITCH);
    assert!(
        (1..=3).all(|v| !params::is_registered(v, backup)) && (4..=switch).all(|v| params::is_registered(v, backup))
    );
    assert!(!params::registered_keys_l(1).contains(&backup));
    let r = v1();
    assert_eq!((r.proposer_window_epochs, r.vest_rule, r.backup_delay_ms), (0, 1, 0));
    // Rule version 4's key (vector `keysV4`, the reference's KEYS_V4).
    let keys = x["keysV4"].as_array().unwrap();
    assert_eq!(keys.iter().map(|k| n(&k["key"]) as u16).collect::<Vec<_>>(), params::KEYS_V4);
    for k in keys {
        let key = n(&k["key"]) as u16;
        let (name, ce) = key_name_type(key).unwrap();
        assert_eq!((name.as_str(), ce.name()), (s(&k["name"]), s(&k["type"])), "0x{key:04X}");
        assert!(params::is_v4_key(key) && !params::is_v3_key(key), "{name}");
        assert!(x["keys"].as_array().unwrap().iter().all(|r| n(&r["key"]) as u16 != key), "{name}");
    }
    assert_eq!((r.param(0x040C), r.param(0x090C)), (Some(vec![0, 0]), Some(vec![0, 1])));
}

/// P61 3.2 and 3.3's rule version 5 (vectors `keysV5`, `ruleV5Entry` and
/// `registered`, the reference's KEYS_V5, RULE_V5_ENTRY and REGISTERED):
/// six keys, a uint8 and five uint16, that rule version 5 and each one
/// after it, row 6 and the switch at 7, register beside rule version 4's
/// 84, 90 in all at rule version 5; no earlier version and not rule set
/// L. Its entry sets the six, tdhApplyFromMs 0
/// and both fee floors, whose bytes `rule_version_5s_fee_floors` checks.
#[test]
fn rule_version_5s_keys_and_entry() {
    let v = vectors();
    let x = &v["3"];
    let keys = x["keysV5"].as_array().unwrap();
    assert_eq!(keys.iter().map(|k| n(&k["key"]) as u16).collect::<Vec<_>>(), params::KEYS_V5);
    for k in keys {
        let key = n(&k["key"]) as u16;
        let (name, ce) = key_name_type(key).unwrap();
        assert_eq!((name.as_str(), ce.name()), (s(&k["name"]), s(&k["type"])), "0x{key:04X}");
        assert!(params::is_v5_key(key) && !params::is_v4_key(key) && !params::is_v3_key(key), "{name}");
        assert!((1..=4).all(|v| !params::is_registered(v, key)), "{name}");
        assert!((5..=crate_version(FILE_SWITCH)).all(|v| params::is_registered(v, key)), "{name}");
        assert!(!params::registered_keys_l(1).contains(&key), "{name}");
        assert!(x["keys"].as_array().unwrap().iter().all(|r| n(&r["key"]) as u16 != key), "{name}");
    }
    assert_eq!((params::registered(4).len(), params::registered(5).len()), (84, 90));
    assert_eq!(params::registered(6).len(), 90 + params::KEYS_ROW6.len());
    assert_eq!(params::registered(6), registered_as_the_vectors_see(FILE_SWITCH));
    let want = x["ruleV5Entry"].as_object().unwrap();
    assert_eq!(want.len(), RULE_V5_ENTRY.len() + rule_v5_fee_params().len());
    for (key, value) in RULE_V5_ENTRY {
        let (name, _) = key_name_type(key).unwrap();
        assert_eq!(want[&name].as_u64(), Some(value), "{name}");
    }
    for (key, _) in rule_v5_fee_params() {
        let name = format!("feeResource.{}", key - 0x0710);
        assert!(want[&name].is_object(), "{name}");
    }
}

/// The vectors know rows 1 to 6 and put the first chain's switch at 7.
/// The crate registers rows 7 through 21 before its switch at 22.
const EXTRA_ROWS: [&str; 15] = [
    "waves, groups and decisions",
    "handle claims limited by TDH",
    "shared accounts, passkeys and rules on any wallet",
    "proxy TDH, proposals, identity merges, statements and extras, and AI providers",
    "escrow, fee sponsors, held transfers, the identity control rule, one key a merge and failing closed",
    "created assets, the 6529 NFT, the identity's validator seat, the model list, pTDH classes, the wait cap, the vote take-back and strict wallet records",
    "the Ethereum input, the handle corrections, the bounded settle start and the marks' clean-up, the shared cancel rule and the helper rule",
    "the 6529 NFT market and heirs for merged identities, and the validator seat's reads in the exit's and the keyed merge's admission",
    "shared account rule changes by proposal and member approvals, and 6529 AI's paid channels",
    "no change of rules",
    "submission edits, delayed large payments, founder-run champions, and co-signing through a wallet's own rules with the take-back that sticks",
    "the 6529 NFT content changes, the listed contracts, the outbox and the bridge, decision export and delivery jobs, the strict Escrow read, batch payments, messaging devices, 6529 Approvals v2, curation and private groups",
    "wallet delegates, public posts, champion listings, network proposals, allowances, hashlocks, asset settings, stored orders, indexed blobs, edition rights, locks and attestor sets",
    "Ethereum dates, storage, AI, NFT instruments and NETWORK instructions",
    "Level for ordinary handles, test handles and a seven-day rename wait",
];

/// The vectors put the switch immediately after their six known rows.
const FILE_SWITCH: u32 = 7;

/// The crate's rule version for the vectors' `v`: the same below their
/// switch, moved past the crate's extra rows from it on.
fn crate_version(v: u32) -> u32 {
    if v >= FILE_SWITCH {
        v + EXTRA_ROWS.len() as u32
    } else {
        v
    }
}

/// The keys the crate's extra rows add.
fn extra_keys() -> Vec<u16> {
    chain_tx::versions::FIRST_CHAIN[FILE_SWITCH as usize - 1..]
        .iter()
        .flat_map(|r| r.keys_added.iter().copied())
        .collect()
}

/// The crate's registry at the vectors' rule version `v`, as the vectors
/// see it: its extra rows' keys left out.
fn registered_as_the_vectors_see(v: u32) -> Vec<u16> {
    let extra = extra_keys();
    params::registered(crate_version(v)).iter().copied().filter(|k| !extra.contains(k)).collect()
}

/// The crate's extra rows, by name: each registers the row before's keys
/// and its own, and the switch keeps the last.
#[test]
fn the_crates_rows_beyond_the_vectors() {
    let rows = &chain_tx::versions::FIRST_CHAIN;
    let names: Vec<&str> = rows[FILE_SWITCH as usize - 1..].iter().map(|r| r.what).collect();
    assert_eq!(names, EXTRA_ROWS);
    assert_eq!(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, crate_version(FILE_SWITCH));
    let mut want: Vec<u16> = params::registered(FILE_SWITCH - 1).to_vec();
    for (i, row) in rows[FILE_SWITCH as usize - 1..].iter().enumerate() {
        want.extend(row.keys_added.iter().copied());
        want.sort_unstable();
        assert_eq!(params::registered(FILE_SWITCH + i as u32), want, "{}", row.what);
    }
    assert_eq!(params::registered(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION), want, "the switch");
    assert_eq!(
        extra_keys(),
        [
            &params::KEYS_ROW7[..],
            &params::KEYS_HANDLES,
            &params::KEYS_ROW9,
            &params::KEYS_ROW10,
            &params::KEYS_ROW11_ADDED,
            &params::KEYS_ROW12_ADDED,
            &params::KEYS_ROW13_ADDED,
            &params::KEYS_ROW14_ADDED,
            &params::KEYS_ROW15_ADDED,
            &params::KEYS_ROW17_ADDED,
            &params::KEYS_ROW18_ADDED,
            &chain_tx::versions::JOINT_KEYS,
            &[0x021d, 0x0b6d, 0x1052, 0x1053, 0x1054, 0x1055, 0x1056, 0x1060, 0x1061, 0x1062, 0x1063, 0x1064, 0x1065],
            &[0x0696],
        ]
        .concat()
    );
}

fn hex(b: &[u8]) -> String {
    format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

/// One typed body of each operation in the vectors' signed transactions.
fn ops_by_type(v: &Value) -> BTreeMap<u16, Op> {
    fn walk(j: &Value, out: &mut BTreeMap<u16, Op>) {
        match j {
            Value::Object(m) => {
                for (k, x) in m {
                    if k == "signedTx" {
                        if let Some(tx) = x.as_str().and_then(unhex).and_then(|b| SignedTx::decode(&b).ok()) {
                            if let Some(op) = Op::from_value(tx.op_type, &tx.body) {
                                out.entry(tx.op_type).or_insert(op);
                            }
                        }
                    }
                    walk(x, out);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = BTreeMap::new();
    walk(v, &mut out);
    out
}

fn secp(count: usize) -> Vec<SigEntry> {
    (0..count)
        .map(|i| SigEntry {
            role: if i == 0 { ROLE_SIGNER } else { ROLE_COSIGNER },
            key_type: 1,
            sig: vec![],
            proof: vec![],
        })
        .collect()
}

fn decoded_policy(hex_ce: &str) -> shared::Policy {
    let ce = unhex(hex_ce).unwrap();
    let mut r = chain_tx::schema::Reader::new(&ce);
    let value = registry().decode(&chain_tx::schema::Ty::Struct("Policy"), &mut r).unwrap();
    assert_eq!(r.remaining(), 0);
    shared::Policy::from_value(&value).unwrap()
}

/// The body a case of `admissionWork` names: the vectors' own body of its
/// operation, with the counts its name gives, or its policy.
fn case_body(c: &Value, ops: &BTreeMap<u16, Op>) -> Op {
    let name = s(&c["name"]);
    let op = op_code(&c["op"]);
    if let Some(p) = c.get("policyCe") {
        let p = decoded_policy(s(p));
        return match op {
            code::SHARED_CREATE => Op::SharedCreate(p),
            code::POLICY_SET => Op::PolicySet(p),
            code::RECOVERY_START => Op::RecoveryStart(p),
            other => panic!("{name}: 0x{other:04X}"),
        };
    }
    let count = |prefix: &str| -> usize {
        name.strip_prefix(prefix).unwrap().split_whitespace().next().unwrap().replace("no", "0").parse().unwrap()
    };
    let id = [7u8; 32];
    match op {
        code::PROPOSAL_APPROVE => Op::ProposalApprove(chain_tx::ops::ProposalApprove {
            proposal_id: id,
            approvals: vec![vec![]; count("PROPOSAL_APPROVE of ")],
        }),
        code::PROPOSAL_EXECUTE => Op::ProposalExecute(chain_tx::ops::ProposalExecute {
            proposal_id: id,
            rep_reads: (0..count("PROPOSAL_EXECUTE with ") as u32).map(|a| RepRead { node: 0, approver: a }).collect(),
        }),
        code::PENDING_CLAIM => Op::PendingClaim(chain_tx::ops::PendingClaim {
            pending_ids: (0..count("PENDING_CLAIM of ") as u8).map(|i| [i; 32]).collect(),
        }),
        code::PAYOUT_SET => {
            assert_eq!(name, "PAYOUT_SET of 2 ACCOUNT and 1 ADDRESS recipients");
            let r = |kind, i| PayoutRecipient { kind, id: [i; 32], bps: 0 };
            Op::PayoutSet(chain_tx::ops::PayoutSet {
                validator_key_id: [0; 32],
                recipients: vec![
                    r(RECIPIENT_PRINCIPAL, 1),
                    r(RECIPIENT_PRINCIPAL, 2),
                    r(chain_tx::ops::RECIPIENT_ADDRESS, 3),
                ],
            })
        }
        code::IDENTITY_KEEP => Op::IdentityKeep,
        code::IDENTITY_LEAVE => Op::IdentityLeave,
        // Its admission counts the settle's list whatever the mode.
        code::AWARD_DELIVERY_SET => {
            Op::AwardDeliverySet(chain_tx::ops::AwardDeliverySet { mode: chain_tx::ops::MODE_AUTO })
        }
        // "with maxCredits 2,000, counted as 1,024": the body's count.
        code::AWARD_CLAIM => {
            let first = name.strip_prefix("AWARD_CLAIM with maxCredits ").unwrap().split_whitespace().next().unwrap();
            let max_credits = first.trim_end_matches(',').replace(',', "").parse().unwrap();
            Op::AwardClaim(chain_tx::ops::AwardClaim { amount: 0, max_credits })
        }
        // No vector signs one; its admission opWork is its constant.
        code::HANDLE_CLAIM => {
            Op::HandleClaim(chain_tx::ops::HandleClaim { handle: "a_handle".into(), expected_current: String::new() })
        }
        _ => ops.get(&op).unwrap_or_else(|| panic!("{name}: no body of 0x{op:04X} in the vectors")).clone(),
    }
}

#[test]
fn admission_work() {
    let v = vectors();
    let ops = ops_by_type(&v);
    // The later rule versions' operations (CHAIN-SPEC's [L] text), as the
    // vectors give them: a transfer that may pend among them.
    let r = Rules::with_later_ops(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    // 25, and 1.13's AWARD_DELIVERY_SET and three AWARD_CLAIMs.
    let cases = v["5"]["admissionWork"].as_array().unwrap();
    assert_eq!(cases.len(), 29);
    for c in cases {
        let name = s(&c["name"]);
        let op = case_body(c, &ops);
        assert_eq!(op.code(), op_code(&c["op"]), "{name}");
        assert_eq!(work::admission_op_work(&op, &r), Some(n(&c["admissionOpWork"])), "{name}");
        assert_eq!(work::handler_bound_bytes(&op), n(&c["handlerWorstBytes"]), "{name}");
        assert_eq!(work::admission_bound(&op, &secp(1), &r, false), Some(n(&c["leastMaxWorkSecp"])), "{name}");
        match c.get("leastMaxWorkSecpWithPolicy") {
            Some(w) => assert_eq!(work::admission_bound(&op, &secp(1), &r, true), Some(n(w)), "{name}"),
            None => assert_eq!(op.code(), code::IDENTITY_CREATE, "{name}: only principal zero's has none"),
        }
    }
}

#[test]
fn the_prices() {
    let v = vectors();
    let x = &v["5"];
    assert_eq!(n(&x["sigWork"]["secp256k1"]), work::SECP256K1_SIG_WORK);
    assert_eq!(n(&x["sigWork"]["ed25519"]), work::ED25519_SIG_WORK);
    assert_eq!(work::sig_work(2), Some(work::ED25519_SIG_WORK));
    // A contract wallet's entry (rule version 18, `approvals`) is priced
    // whatever the rule set: step 5 refuses key type 3 below rule version 18
    // (`approvals::tests::the_rows_that_list_key_type_3`).
    assert_eq!(work::sig_work(3), Some(chain_tx::approvals::SIG_WORK));
    // A group's epoch key, key type 4 (P61 "Private groups"), is Ed25519's
    // 20,000 (the draft rules lines 237 and 42595-42596 at
    // the reference). The spec assigns key types 1 to 6 alone, keeps 7
    // reserved, and refuses any key type but those its rule set opens at
    // header row 3, 0x0204 (the draft rules lines 55631-55633 and 549 at
    // the reference), so key type 7 has no price.
    assert_eq!(work::sig_work(4), Some(work::ED25519_SIG_WORK));
    assert_eq!(work::sig_work(7), None);
    let pr = &x["policyRead"];
    assert_eq!(
        (n(&pr["ruPerByte"]), n(&pr["valueMaxBytes"]), n(&pr["admissionRu"])),
        (work::POLICY_READ_PER_BYTE, work::POLICY_VALUE_MAX_BYTES, work::POLICY_READ_MAX)
    );
    // Each operation's opWork when it starts, and its extras in the table's
    // words, the first figure of each its constant.
    let table = x["opWork"].as_object().unwrap();
    assert_eq!(table.len(), chain_tx::rules::FIRST_SET.len());
    for (k, w) in table {
        assert_eq!(work::base_op_work_in(op_code(&Value::String(k.clone())), &l()), Some(n(w)), "{k}");
    }
    let extras = x["opWorkExtra"].as_object().unwrap();
    for c in chain_tx::rules::FIRST_SET {
        let k = format!("0x{c:04X}");
        assert_eq!(work::op_work_extra(c), extras.get(&k).map(s), "{k}");
    }
    let first = |t: &str| -> u64 { t.split_whitespace().next().unwrap().replace(',', "").parse().unwrap() };
    for (c, price) in [
        (code::IDENTITY_CREATE, work::IDENTITY_PER_EXTRA_WALLET),
        (code::POLICY_SET, work::PER_MEMBER),
        (code::PROPOSAL_CREATE, work::POLICY_READ_PER_BYTE),
        (code::PROPOSAL_APPROVE, work::APPROVE_PER_APPROVAL),
        (code::SHARED_CREATE, work::PER_MEMBER),
        (code::IDENTITY_KEEP, work::KEEP_STARTS_ROUND),
        (code::RATING_SET, work::RATING_PER_CAP_WALLET),
        (code::BALANCE_TRANSFER, work::TRANSFER_PENDS),
        (code::PAYOUT_SET, work::PAYOUT_PER_ACCOUNT),
        (code::PENDING_CLAIM, work::CLAIM_PER_ITEM),
        (code::AWARD_DELIVERY_SET, work::DELIVERY_LISTS),
    ] {
        assert_eq!(first(work::op_work_extra(c).unwrap()), price, "0x{c:04X}");
    }
    // The claim's, KEEP's and LEAVE's admission bounds.
    let r = v1();
    let ca = &x["claimAdmission"];
    assert_eq!(n(&ca["stateRuPerByte"]), u64::from(r.state_ru_per_byte));
    assert_eq!(n(&ca["handlerWorstBytes"]), work::CLAIM_HANDLER_STATE_BYTES);
    assert_eq!(n(&ca["handlerWorstRu"]), work::CLAIM_HANDLER_STATE_BYTES * 50);
    let one = Op::PendingClaim(chain_tx::ops::PendingClaim { pending_ids: vec![[1; 32]] });
    assert_eq!(work::admission_bound(&one, &secp(1), &r, false), Some(n(&ca["minMaxWorkOneItemSecp"])));
    let kl = &x["keepLeaveAdmission"];
    assert_eq!(n(&kl["stateRuPerByte"]), 50);
    let keep = &kl["keep"];
    let parts: u64 = ["Keep", "QueueItem", "QueueBucket", "Queue"].iter().map(|f| n(&keep[*f])).sum();
    assert_eq!(
        (parts, n(&keep["handlerWorstBytes"])),
        (work::KEEP_HANDLER_STATE_BYTES, work::KEEP_HANDLER_STATE_BYTES)
    );
    assert_eq!(n(&keep["handlerWorstRu"]), work::KEEP_HANDLER_STATE_BYTES * 50);
    assert_eq!(work::admission_bound(&Op::IdentityKeep, &secp(1), &r, false), Some(n(&keep["leastMaxWorkSecp"])));
    assert_eq!(
        work::admission_bound(&Op::IdentityKeep, &secp(1), &r, true),
        Some(n(&keep["leastMaxWorkSecpWithPolicy"]))
    );
    let leave = &kl["leave"];
    assert_eq!(n(&leave["Left"]) + n(&leave["policyGrowth"]), work::LEAVE_HANDLER_STATE_BYTES);
    assert_eq!(n(&leave["policyAfterBytes"]) - n(&leave["policyBeforeBytes"]), n(&leave["policyGrowth"]));
    assert_eq!(n(&leave["handlerWorstRu"]), work::LEAVE_HANDLER_STATE_BYTES * 50);
    assert_eq!(work::admission_bound(&Op::IdentityLeave, &secp(1), &r, false), Some(n(&leave["leastMaxWorkSecp"])));
    // The bound takes the CE maximum of 16 members, whatever
    // maxSharedMembers is in force.
    for (m, w) in leave["leastMaxWorkSecpByMaxSharedMembers"].as_object().unwrap() {
        let r = Rules { max_shared_members: m.parse().unwrap(), ..v1() };
        assert_eq!(work::admission_bound(&Op::IdentityLeave, &secp(1), &r, true), Some(n(w)), "{m}");
    }
}

/// "6".keepLeaveDue: each KEEP and LEAVE's fee-due bound is 5.4's work
/// bound, the policy read included when the identity holds an
/// AccountPolicy record.
#[test]
fn keep_and_leave_due_bounds() {
    let v = vectors();
    let cases = v["6"]["keepLeaveDue"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let r = v1();
    let mut with_policy = 0;
    for c in cases {
        let raw = unhex(s(&c["signedTx"])).unwrap();
        let tx = SignedTx::decode(&raw).unwrap();
        let op = Op::from_value(tx.op_type, &tx.body).unwrap();
        let has_policy = c.get("policyRead").is_some();
        if has_policy {
            assert_eq!(n(&c["policyRead"]), work::POLICY_READ_MAX);
            with_policy += 1;
        }
        let bound = work::admission_bound(&op, &tx.signatures, &r, has_policy).unwrap();
        assert_eq!(bound, n(&c["workBound"]), "{}", s(&c["step"]));
    }
    assert_eq!(with_policy, 2);
}

#[test]
fn the_worst_transactions_fit() {
    let v = vectors();
    let f = &v["5"]["worstFits"];
    let r = l();
    assert_eq!(n(&f["maxTxWork"]), r.max_tx_work);
    assert_eq!(n(&f["minTxWork"]), MIN_MAX_TX_WORK);
    assert_eq!(n(&f["txsRuMaximum"]), r.txs_max_ru());
    let bodies: BTreeMap<u16, Op> = [
        (code::POLICY_SET, Op::PolicySet(largest_plain_policy())),
        (
            code::PROPOSAL_APPROVE,
            Op::ProposalApprove(chain_tx::ops::ProposalApprove { proposal_id: [7; 32], approvals: vec![vec![]; 48] }),
        ),
        (
            code::PROPOSAL_EXECUTE,
            Op::ProposalExecute(chain_tx::ops::ProposalExecute {
                proposal_id: [7; 32],
                rep_reads: (0..256).map(|a| RepRead { node: 0, approver: a }).collect(),
            }),
        ),
    ]
    .into_iter()
    .collect();
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for c in cases {
        let name = s(&c["name"]);
        let op = &bodies[&op_code(&c["op"])];
        let admission = work::admission_op_work(op, &r).unwrap();
        assert_eq!(admission, n(&c["admissionOpWork"]), "{name}");
        let sig = n(&c["sigWork"]);
        assert_eq!(sig % work::SECP256K1_SIG_WORK, 0, "{name}");
        let sigs = secp((sig / work::SECP256K1_SIG_WORK) as usize);
        assert_eq!(work::signatures_work(&sigs), Some(sig), "{name}");
        // The bound for a submitter with a policy.
        assert_eq!(n(&c["envelopeStateBytes"]), work::ENVELOPE_STATE_BYTES, "{name}");
        assert_eq!(work::admission_bound(op, &sigs, &r, true), Some(n(&c["workBound"])), "{name}");
        // Its most ruUsed: the policy reads at their actual sizes in place
        // of the account's read at its maximum, with its handler's state.
        let reads: u64 =
            c["policyReadBytes"].as_array().unwrap().iter().map(|b| work::policy_read(n(b) as usize)).sum();
        let account_read = match op {
            Op::ProposalApprove(_) | Op::ProposalExecute(_) => work::POLICY_READ_MAX,
            _ => 0,
        };
        let state = work::ENVELOPE_STATE_BYTES + n(&c["handlerStateBytes"]);
        let worst = work::ru_used(admission - account_read + reads, sig, state, u64::from(r.state_ru_per_byte));
        assert_eq!(worst, n(&c["worstRuUsed"]), "{name}");
        assert!(worst <= MIN_MAX_TX_WORK && MIN_MAX_TX_WORK <= r.max_tx_work, "{name}");
    }
    // Eleven 16-signature transactions: bytes bind before RU.
    let b = &f["sixteenSignatureBlock"];
    assert_eq!(n(&b["transactions"]), 11);
    assert!(n(&b["txBytes"]) <= u64::from(r.section_cap(6).max_bytes));
    assert!(n(&b["ruUsed"]) <= r.txs_max_ru());
}

/// The reference's largest plain policy, 2,000 bytes: 16 members and three
/// rules, each 16 MEMBER nodes, 15 AT_LEAST 1 nodes and an ANY of those.
fn largest_plain_policy() -> shared::Policy {
    use shared::{node, PolicyNode};
    let target = 2_000;
    let members: Vec<shared::PolicyMember> =
        (1..=16u8).map(|i| shared::PolicyMember { kind: 1, id: chain_tx::hash::address_word(&[i; 20]) }).collect();
    let rest = target - (1 + 4 + 16 * 33 + 4);
    let rules = (0..3usize)
        .map(|c| {
            let size = rest / 3 + usize::from(c < rest % 3);
            let s = size - 186 - 12 * 15;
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

/// "6".commonFees: each transaction's RU from 5.4's prices and its fee at
/// the floors, now and at the earlier prices.
#[test]
fn common_fees() {
    let v = vectors();
    let x = &v["6"]["commonFees"];
    let r = l();
    let floor = |kind| r.fee_resource(kind, 6).unwrap().1.min_base_fee;
    let (bytes_floor, ru_floor) = (floor(chain_tx::rules::KIND_BYTES), floor(chain_tx::rules::KIND_RU));
    assert_eq!((big(&x["floors"]["bytes"]), big(&x["floors"]["ru"])), (bytes_floor, ru_floor));
    let before = &x["before"];
    let cases = x["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    let (mut total, mut total_before) = (0u128, 0u128);
    for c in cases {
        let name = s(&c["name"]);
        let op = op_code(&c["opType"]);
        let sigs = n(&c["signatures"]);
        let policy = work::policy_read(n(&c["policyReadBytes"]) as usize);
        // The opWork a handler adds: the base, its extras, the policy read.
        let extra = match op {
            code::RATING_SET => work::RATING_PER_CAP_WALLET,
            code::PENDING_CLAIM => work::CLAIM_PER_ITEM,
            _ => 0,
        };
        let op_work = work::base_op_work_in(op, &r).unwrap() + extra + policy;
        assert_eq!(op_work, n(&c["opWork"]), "{name}");
        assert_eq!(sigs * work::SECP256K1_SIG_WORK, n(&c["sigWork"]), "{name}");
        let state = n(&c["envelopeStateBytes"]) + n(&c["stateBytes"]);
        let ru = work::ru_used(op_work, n(&c["sigWork"]), state, u64::from(r.state_ru_per_byte));
        assert_eq!(ru, n(&c["ruUsed"]), "{name}");
        let fee = u128::from(n(&c["txBytes"])) * bytes_floor + u128::from(ru) * ru_floor;
        assert_eq!(fee, big(&c["fee"]), "{name}");
        // The earlier prices: sigWork 3,000, 8 RU a byte, no policy read.
        let ru_b =
            work::ru_used(op_work - policy, sigs * n(&before["sigWorkSecp256k1"]), state, n(&before["stateRuPerByte"]));
        assert_eq!(n(&before["policyReadRuPerByte"]), 0);
        assert_eq!(ru_b, n(&c["before"]["ruUsed"]), "{name}");
        let fee_b =
            u128::from(n(&c["txBytes"])) * big(&before["bytesFloor"]) + u128::from(ru_b) * big(&before["ruFloor"]);
        assert_eq!(fee_b, big(&c["before"]["fee"]), "{name}");
        total += fee;
        total_before += fee_b;
    }
    assert_eq!((total, total_before), (big(&x["totalFee"]), big(&x["totalFeeBefore"])));
}
