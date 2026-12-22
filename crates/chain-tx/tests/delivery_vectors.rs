//! The decision export's and the delivery jobs' vectors that need no state
//! (P61 1.31, "Decision export and delivery jobs",
//! vectors-bridge.json): step 1 at both values of deliveryOpen, step 5's
//! signers and step 6 through admission, under the section's rule set as
//! the tests see it (`delivery::opened` over `Rules::bridge_preview`); the
//! rule set's rules (4) to (10) in their words (`exportRuleSets`); the
//! prices, the new state and rule (8)'s bound (`exportPrices`); the bodies'
//! EIP-712 types; an exported entry's `policyHash` and `dataHash`, and the
//! notice and the window check 3 fits to the keys; every job's `jobId`;
//! and the pay formula. The handlers' steps read state and are
//! chain-exec's.

use chain_tx::codes::{self, Reject};
use chain_tx::delivery::{self, OPS, STARTS};
use chain_tx::delivery_ops::{DecisionExport, DeliveryFeeClaim, DeliveryJobFund, DeliveryJobSettle};
use chain_tx::envelope::admit;
use chain_tx::eth_lines::{EthLineParam, EthLineRole};
use chain_tx::hash::{hex, keccak256, unhex, unhex32, B32, ZERO32};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::ops::{code, Op};
use chain_tx::rules::EthStart;
use chain_tx::work::{self as cw, bridge as wb, delivery as wd};
use chain_tx::{Rules, TxHeader};
use serde_json::Value;

mod common;

use common::v1::*;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../vectors/spec/vectors-bridge.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v}"))
}

/// An amount, written as a decimal string above 2^53 - 1.
fn amount(v: &Value) -> u128 {
    v.as_str().map(|x| x.parse().unwrap()).unwrap_or_else(|| u128::from(n(v)))
}

fn b32(v: &Value) -> B32 {
    unhex32(s(v)).unwrap()
}

fn addr(v: &Value) -> [u8; 20] {
    unhex(s(v)).unwrap().try_into().unwrap()
}

/// A vector's refusal, `(code, detail)`: its detail the field it names, a
/// body field, or a header field for a step-5 refusal; 0 for none.
fn refusal(x: &Value) -> (u16, u32) {
    let r = &x["refused"];
    (u16::from_str_radix(s(&r["code"]).trim_start_matches("0x"), 16).unwrap(), n(&r["detail"]) as u32)
}

/// The step of a vector group named `step`.
fn step<'a>(v: &'a Value, group: &str, step: &str) -> &'a Value {
    v[group].as_array().unwrap().iter().find(|x| s(&x["step"]) == step).unwrap_or_else(|| panic!("{group}: {step}"))
}

const START: EthStart = EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 };

/// The section's rule set: the outbox's and the bridge's, with the decision
/// export and the delivery jobs opened and the entry's values (deliveryOpen
/// 1, no open register).
fn opened() -> Rules {
    delivery::opened(Rules::bridge_preview(NETWORK_ID_VALIDATOR_2, START))
}

fn header() -> TxHeader {
    TxHeader { max_work: 2_000_000, ..wallet_header() }
}

fn zero_header() -> TxHeader {
    TxHeader { principal: ZERO32, ..header() }
}

fn export() -> Op {
    Op::DecisionExport(DecisionExport { decision_id: [0x79; 32], d: 1_796_000_000_000 })
}

fn fund() -> Op {
    Op::DeliveryJobFund(DeliveryJobFund { index: 3, start_amount: 2, max_amount: 5, rise_sec: 3_600 })
}

fn claim() -> Op {
    Op::DeliveryFeeClaim(DeliveryFeeClaim { job_id: [0x4a; 32] })
}

fn settle() -> Op {
    Op::DeliveryJobSettle(DeliveryJobSettle { job_id: [0x4b; 32] })
}

fn four() -> [Op; 4] {
    [export(), fund(), claim(), settle()]
}

fn go(h: TxHeader, op: &Op, r: &Rules) -> Result<(), Reject> {
    admit(&signed(h, op), r).map(|_| ())
}

/// Step 1 (:15326-15334; `jobsClosed`, `exportEntry` and `jobsFund`'s
/// "deliveryOpen 0" steps): with deliveryOpen 1 the section's rule set
/// admits all four as signed; with 0 it refuses DECISION_EXPORT and
/// DELIVERY_JOB_FUND 0x0107 before the body, while the claim and the
/// settle, the exits, are admitted. The rule sets it is built over run none
/// of the four at either value; rows 1 to 17 of the table run none, and
/// row 18 and the switch all four.
#[test]
fn step_1_at_both_values_of_delivery_open() {
    let v = vectors();
    let mut r = opened();
    assert_eq!(r.delivery_open, 1);
    for op in four() {
        let c = op.code();
        let a = admit(&signed(zero_header(), &op), &r).unwrap_or_else(|e| panic!("0x{c:04X}: {e}"));
        assert_eq!(a.op, op, "0x{c:04X} decodes as signed");
    }
    r.delivery_open = 0;
    let closed = [
        ("jobsClosed", "deliveryOpen 0: DECISION_EXPORT", export()),
        ("jobsClosed", "deliveryOpen 0: DELIVERY_JOB_FUND", fund()),
        ("exportEntry", "deliveryOpen 0: step 1", export()),
        ("jobsFund", "deliveryOpen 0: step 1", fund()),
    ];
    for (group, name, op) in &closed {
        assert_eq!(refusal(step(&v, group, name)), (codes::UNKNOWN_VERSION, 0), "{group}: {name}");
        assert_eq!(go(zero_header(), op, &r), Err(Reject::new(codes::UNKNOWN_VERSION)), "{group}: {name}");
    }
    for op in four() {
        let c = op.code();
        assert_eq!(go(zero_header(), &op, &r).is_ok(), !STARTS.contains(&c), "0x{c:04X} at deliveryOpen 0");
    }
    let before = Rules::bridge_preview(NETWORK_ID_VALIDATOR_2, START);
    for open in [1, 0] {
        for base in [gated(), rules(), before.clone()] {
            let base = Rules { delivery_open: open, ..base };
            for op in four() {
                let c = op.code();
                let refused = Err(Reject::new(codes::UNKNOWN_VERSION));
                assert_eq!(go(zero_header(), &op, &base), refused, "0x{c:04X}, deliveryOpen {open}");
            }
        }
    }
    for v in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = chain_tx::versions::definition(v).unwrap();
        let open = v >= 18;
        assert!(OPS.iter().all(|c| d.runs(*c, 1) == open), "rule version {v}");
    }
}

/// Step 5's signers in row 18 (:15347-15366): all four wallet-only, so a session key
/// fails 0x020D naming header field 3 where it is not refused for its
/// principal first; DECISION_EXPORT at principal zero or p, and an
/// identity's policy classes it POLICY at p; the other three at principal
/// zero alone, 0x020C naming header field 2 (`jobsFund`'s "a principal").
#[test]
fn step_5_the_signers() {
    let v = vectors();
    let r = opened();
    let session = TxHeader { max_work: 2_000_000, ..session_header() };
    for op in four() {
        let c = op.code();
        let a = admit(&signed(zero_header(), &op), &r).unwrap_or_else(|e| panic!("0x{c:04X}: {e}"));
        assert_eq!(a.policy_class(), None, "0x{c:04X}: the wallet as itself");
    }
    let a = admit(&signed(header(), &export()), &r).expect("an export by a bound wallet with p");
    assert_eq!(a.policy_class(), Some(chain_tx::shared::class::POLICY), "an export at p");
    let session_key = Err(Reject::header(codes::WALLET_ONLY_OP, 3));
    assert_eq!(go(session.clone(), &export(), &r), session_key, "an export by a session key");
    let (c, field) = refusal(step(&v, "jobsFund", "a principal"));
    assert_eq!((c, field), (codes::PRE_IDENTITY_OP, 2));
    let at_p = Reject::header(c, field);
    for op in [fund(), claim(), settle()] {
        let c = op.code();
        assert_eq!(go(header(), &op, &r), Err(at_p), "0x{c:04X}: principal zero alone");
        assert_eq!(go(session.clone(), &op, &r), Err(at_p), "0x{c:04X}: a session key");
    }
}

/// Step 6 through admission, in field order (`exportEntry` and `jobsFund`'s
/// "step 6" steps), and the claim's and the settle's `jobId`.
#[test]
fn step_6_at_admission() {
    let v = vectors();
    let r = opened();
    let f = DeliveryJobFund { index: 3, start_amount: 2, max_amount: 5, rise_sec: 3_600 };
    let cases = [
        ("exportEntry", "step 6: decisionId zero", Op::DecisionExport(DecisionExport { decision_id: ZERO32, d: 1 })),
        ("jobsFund", "step 6: startAmount 0", Op::DeliveryJobFund(DeliveryJobFund { start_amount: 0, ..f.clone() })),
        (
            "jobsFund",
            "step 6: maxAmount below startAmount",
            Op::DeliveryJobFund(DeliveryJobFund { start_amount: 5, max_amount: 4, ..f.clone() }),
        ),
        (
            "jobsFund",
            "step 6: maxAmount above 2.1e28",
            Op::DeliveryJobFund(DeliveryJobFund { max_amount: chain_tx::bridge::AMOUNT_MAX + 1, ..f.clone() }),
        ),
        (
            "jobsFund",
            "step 6: riseSec above 90 days",
            Op::DeliveryJobFund(DeliveryJobFund { rise_sec: 7_776_001, ..f }),
        ),
    ];
    for (group, name, op) in &cases {
        let (c, field) = refusal(step(&v, group, name));
        assert_eq!(go(zero_header(), op, &r), Err(Reject::field(c, field, 0)), "{group}: {name}");
    }
    for op in [
        Op::DeliveryFeeClaim(DeliveryFeeClaim { job_id: ZERO32 }),
        Op::DeliveryJobSettle(DeliveryJobSettle { job_id: ZERO32 }),
    ] {
        assert_eq!(go(zero_header(), &op, &r), Err(Reject::field(codes::FIELD_RULE, 1, 0)), "0x{:04X}", op.code());
    }
}

/// `exportRuleSets` (:15470-15501): each case refused in its words, rules
/// (4) to (10) by `Rules::delivery_faults_test_only` and the outbox's (1)
/// to (3) by `Rules::bridge_family_faults_test_only`, from a rule set that
/// holds every key and breaks none: a closed register at line 1, a gateway
/// at line 2 and an open register at line 4. Rule (8) holds to 6 tries at
/// deliveryOpen 1 and is not asked at 0, where the outbox's rule (2) still
/// holds outboxEndTries to 6. Rule (10) is read without exportNoticeMinSec.
/// Rule (4) holds for an open register past the lines, to uint16's most.
#[test]
fn every_rule_set_rule_in_its_words() {
    let v = vectors();
    let line = |a: u8, role: u8| EthLineParam {
        account: [a; 20],
        code_hash: keccak256(&[a]),
        role,
        rank: 1,
        share: 4,
        last_block: 0,
    };
    let mut base = opened();
    base.eth_line_params[0] = line(0x61, EthLineRole::CONSUMPTION_REGISTER);
    base.eth_line_params[1] = line(0x62, EthLineRole::W6529_GATEWAY);
    base.eth_line_params[3] = line(0x64, EthLineRole::CONSUMPTION_REGISTER);
    base.tdh_attest_items_max = 2;
    base.eth_attest_items_max = 2;
    base.outbox_value_register = 1;
    base.outbox_open_register = 4;
    assert_eq!((base.outbox_end_tries, base.max_tx_work), (1, 6_000_000));
    assert_eq!(base.bridge_family_faults_test_only(), Vec::<String>::new());
    assert_eq!(base.delivery_faults_test_only(), Vec::<String>::new());
    let cases = v["exportRuleSets"].as_array().unwrap();
    assert_eq!(cases.len(), 20);
    for x in cases {
        let name = s(&x["case"]);
        let want: Vec<String> = x["refused"].as_array().unwrap().iter().map(|w| s(w).to_string()).collect();
        let mut r = base.clone();
        match name {
            "outboxOpenRegister names the closed register" => r.outbox_open_register = 1,
            "outboxOpenRegister names a line of role 5" => r.outbox_open_register = 2,
            "outboxOpenRegister names an unset line" => r.outbox_open_register = 9,
            "outboxWindowMinSec 86,399" => r.outbox_window_min_sec = 86_399,
            "outboxWindowMinSec above outboxWindowMaxSec" => {
                r.outbox_window_min_sec = 604_801;
                r.outbox_window_max_sec = 604_800;
            }
            "outboxWindowMaxSec 7,776,001" => r.outbox_window_max_sec = 7_776_001,
            "outboxNoticeMaxSec 7,776,001" => r.outbox_notice_max_sec = 7_776_001,
            "exportClaimWindowMs 86,399,999" => r.export_claim_window_ms = 86_399_999,
            "exportClaimWindowMs 7,776,000,001" => r.export_claim_window_ms = 7_776_000_001,
            "deliveryOpen 2" => r.delivery_open = 2,
            "exportNoticeMinSec above outboxNoticeMaxSec" => {
                r.export_notice_min_sec = 7_776_000;
                r.outbox_notice_max_sec = 7_775_999;
            }
            "exportNoticeMinSec equal to outboxNoticeMaxSec" => r.export_notice_min_sec = 7_776_000,
            "exportNoticeMinSec 86,399, below 1.28's floor" => r.export_notice_min_sec = 86_399,
            "exportNoticeMinSec 86,400, at 1.28's floor" => r.export_notice_min_sec = 86_400,
            "deliveryOpen 1 at 6 tries" => r.outbox_end_tries = 6,
            "deliveryOpen 1 at 7 tries" | "deliveryOpen 1 at 7 tries, the outbox's rules" => r.outbox_end_tries = 7,
            "deliveryOpen 0 at 7 tries" | "deliveryOpen 0 at 7 tries, the outbox's rules" => {
                r.outbox_end_tries = 7;
                r.delivery_open = 0;
            }
            "a rule set without exportNoticeMinSec" => {
                assert!(delivery::entry_params().iter().any(|(k, _)| *k == chain_tx::params::EXPORT_NOTICE_MIN_SEC));
                let got = r.delivery_faults_without_test_only(chain_tx::params::EXPORT_NOTICE_MIN_SEC);
                assert_eq!(got, want, "{name}");
                continue;
            }
            other => panic!("a case this file does not run: {other}"),
        }
        let got = match s(&x["scope"]) {
            "rules (4) to (10), decision export and delivery jobs" => r.delivery_faults_test_only(),
            "rules (1) to (3), the outbox" => r.bridge_family_faults_test_only(),
            other => panic!("a scope this file does not read: {other}"),
        };
        assert_eq!(got, want, "{name}");
    }
    // An open register past the 32 lines names no line, up to uint16's
    // most, which no sum with the lines' first key may overflow.
    let words = vec!["outboxOpenRegister is 0, or names a set line of line role 6 other than outboxValueRegister"];
    for register in [33, 0x8000, u16::MAX] {
        let r = Rules { outbox_open_register: register, ..base.clone() };
        assert_eq!(r.delivery_faults_test_only(), words, "outboxOpenRegister {register}");
    }
}

/// `exportPrices` (:15827-15854 and 5.4's rows, :43208-43221): the opWork,
/// new state and least maxWork of the four at the lookup's bound and with
/// one stored version, the jobs' prepayments and system work, line role 6's
/// price, and rule (8)'s least maxWork by outboxEndTries and its largest
/// tries; then `worstSigners`; and the bodies' EIP-712 types.
#[test]
fn the_prices() {
    let v = vectors();
    let p = &v["exportPrices"];
    let r = Rules { outbox_end_tries: 1, ..opened() };
    assert_eq!(wb::REGISTER_MOST, n(&p["rolePrice6"]));
    let at = &p["atBound"];
    let e = &at["export"];
    assert_eq!(wd::admission(code::DECISION_EXPORT, &r, u32::MAX, true), Some(n(&e["opWork"])));
    assert_eq!(wd::state_bytes(code::DECISION_EXPORT, true), n(&e["newState"]));
    assert_eq!(wd::least_max_work(code::DECISION_EXPORT, &r, u32::MAX, true), Some(n(&e["leastMaxWork"])));
    let worst = wd::worst_least_max_work(code::DECISION_EXPORT, &r, u32::MAX, true);
    assert_eq!(worst, Some(n(&e["leastMaxWorkWorst"])));
    assert_eq!(worst.map(|w| w - cw::POLICY_READ_MAX), Some(n(&e["leastMaxWorkWorstZero"])));
    assert_eq!(u64::from(chain_tx::decisions_export::SEARCH_READS_MAX), n(&e["lookupReads"]));
    assert_eq!(u64::from(chain_tx::decisions_export::SEARCH_READS_MAX), n(&p["lookupBound"]));
    let one = &p["oneVersion"];
    assert_eq!(u64::from(chain_tx::decisions_export::search_reads(1)), n(&p["oneVersionLookupReads"]));
    assert_eq!(wd::admission(code::DECISION_EXPORT, &r, 1, true), Some(n(&one["opWork"])));
    assert_eq!(wd::least_max_work(code::DECISION_EXPORT, &r, 1, true), Some(n(&one["leastMaxWork"])));
    assert_eq!(wd::worst_least_max_work(code::DECISION_EXPORT, &r, 1, true), Some(n(&one["leastMaxWorkWorst"])));
    let f = &at["fund"];
    let fc = code::DELIVERY_JOB_FUND;
    assert_eq!(wd::admission(fc, &r, 0, false), Some(n(&f["opWork"])));
    assert_eq!(wd::admission(fc, &r, 0, true), Some(n(&f["opWorkFirst"])));
    assert_eq!((wd::state_bytes(fc, false), wd::state_bytes(fc, true)), (n(&f["newState"]), n(&f["newStateFirst"])));
    assert_eq!(wd::least_max_work(fc, &r, 0, false), Some(n(&f["leastMaxWork"])));
    assert_eq!(wd::least_max_work(fc, &r, 0, true), Some(n(&f["firstLeastMaxWork"])));
    assert_eq!(wd::worst_least_max_work(fc, &r, 0, true), Some(n(&f["firstLeastMaxWorkWorst"])));
    assert_eq!((wd::prepay(false), wd::prepay(true)), (n(&f["prepay"]), n(&f["prepayFirst"])));
    for (name, c) in [("claim", code::DELIVERY_FEE_CLAIM), ("settle", code::DELIVERY_JOB_SETTLE)] {
        assert_eq!(wd::admission(c, &r, 0, false), Some(n(&at[name]["opWork"])), "{name}");
        assert_eq!(wd::state_bytes(c, false), n(&at[name]["newState"]), "{name}");
        assert_eq!(wd::least_max_work(c, &r, 0, false), Some(n(&at[name]["leastMaxWork"])), "{name}");
    }
    assert_eq!(
        [wd::CONSUMED_JOBS, wb::REGISTER_MOST, wd::JOB_EXECUTED, wd::JOB_RETURN, wd::JOBS_ITEM, wd::CLAIM_END_ITEM],
        [
            n(&at["onConsumedJobs"]),
            n(&at["onConsumedWithJobs"]),
            n(&at["jobExecuted"]),
            n(&at["jobReturn"]),
            n(&at["jobsItem"]),
            n(&at["claimEndItem"]),
        ]
    );
    let sizes = &p["sizes"];
    assert_eq!(
        [wd::RESULT_EXPORT_BYTES, wd::DELIVERY_JOB_BYTES, wd::ENTRY_JOBS_ONE_BYTES, wd::BALANCE_BYTES],
        [n(&sizes["ResultExport"]), n(&sizes["DeliveryJob"]), n(&sizes["EntryJobs1"]), n(&sizes["Balance"])]
    );
    let records = [wd::ADDRESS_NUMBER_BYTES, wd::NUMBER_COUNTER_BYTES, wd::QUEUE_ITEM_BYTES, wd::QUEUE_BUCKET_BYTES];
    let names = ["AddressNumber", "NumberCounter", "QueueItem", "QueueBucket"];
    assert_eq!(records, names.map(|k| n(&sizes[k])));
    assert_eq!(wd::QUEUE_BYTES, n(&sizes["Queue"]));
    // Rule (8)'s least maxWork by outboxEndTries, the larger of the export's
    // for an identity at the lookup's bound and a first fund's, and the most
    // tries it lets through at maxTxWork 6,000,000.
    let tries = |t: u8| Rules { outbox_end_tries: t, max_tx_work: 6_000_000, ..r.clone() };
    let least = |t: u8| {
        let e = wd::worst_least_max_work(code::DECISION_EXPORT, &tries(t), u32::MAX, true).unwrap();
        e.max(wd::worst_least_max_work(fc, &tries(t), 0, true).unwrap())
    };
    for (t, want) in p["leastMaxWork"].as_object().unwrap() {
        assert_eq!(least(t.parse().unwrap()), n(want), "{t} tries");
    }
    let most = (0..=16u8).filter(|t| wd::fits_max_tx_work(&tries(*t))).max().unwrap();
    assert_eq!(u64::from(most), n(&p["maxTries"]));
    worst_signers(&p["worstSigners"], &r);
    // The bodies' types, each under its operation's primary type.
    let reg = chain_tx::schema::registry();
    let types = p["bodyTypes"].as_object().unwrap();
    assert_eq!(types.len(), 4);
    for (name, t) in types {
        assert_eq!(reg.encode_type(name), s(&t["type"]), "{name}");
        assert_eq!(hex(&reg.type_hash(name)), s(&t["typeHash"]), "{name}");
        let op = reg.op(n(&t["opType"]) as u16).unwrap();
        assert_eq!(op.primary.map(|p| format!("{p}Body")).as_deref(), Some(name.as_str()), "{name}");
        assert!(OPS.contains(&op.code), "{name}");
    }
}

/// `exportPrices.worstSigners` (1.25, 1.31): rules (2), (3) and (8) at the
/// worst signer set a wallet with a policy can carry, from `r`: the terms,
/// DECISION_EXPORT for an identity and at principal zero, the lock and the
/// burn, a first fund, the three bounds, and the bounds at keyType 1 alone
/// (each least maxWork `lessEachTx` lower) and with one secp256k1
/// signature.
fn worst_signers(ws: &Value, r: &Rules) {
    use chain_tx::ops::code::{BRIDGE_BURN, BRIDGE_LOCK, DECISION_EXPORT, DELIVERY_JOB_FUND};
    let terms = &ws["terms"];
    let read = r.prices().read();
    assert_eq!(cw::worst_signer_work(read, true), n(&terms["withPrincipal"]));
    assert_eq!(cw::worst_signer_work(read, false), n(&terms["withoutPrincipal"]));
    assert_eq!(cw::POLICY_READ_MAX, n(&terms["principalPolicyRead"]));
    assert_eq!(cw::ENVELOPE_STATE_BYTES, n(&terms["envelopeBytes"]));
    let at = |t: u8| Rules { outbox_end_tries: t, max_tx_work: 6_000_000, ..r.clone() };
    let tries = |k: &str| -> u8 { k.parse().unwrap() };
    let export = |t: u8| wd::worst_least_max_work(DECISION_EXPORT, &at(t), u32::MAX, true).unwrap();
    for (k, want) in ws["exportForAnIdentity"].as_object().unwrap() {
        assert_eq!(export(tries(k)), n(want), "an export for an identity at {k}");
    }
    for (k, want) in ws["exportPrincipalZero"].as_object().unwrap() {
        assert_eq!(export(tries(k)) - cw::POLICY_READ_MAX, n(want), "an export at principal zero at {k}");
    }
    for (name, c) in [("lock", BRIDGE_LOCK), ("burn", BRIDGE_BURN)] {
        for (k, want) in ws[name].as_object().unwrap() {
            assert_eq!(wb::worst_least_max_work(c, &at(tries(k))), Some(n(want)), "{name} at {k}");
        }
    }
    let fund = wd::worst_least_max_work(DELIVERY_JOB_FUND, &at(1), 0, true).unwrap();
    assert_eq!(fund, n(&ws["firstFund"]));
    let most = |fits: &dyn Fn(u8) -> bool| u64::from((0..=16u8).take_while(|t| fits(*t)).last().unwrap());
    assert_eq!(most(&|t| wd::fits_max_tx_work(&at(t))), n(&ws["rule8MaxTries"]));
    assert_eq!(most(&|t| wb::fits_max_tx_work(&at(t))), n(&ws["rule3MaxTries"]));
    let bound = n(&ws["rule2Bound"]) as u8;
    let rule2 = |t: u8| at(t).bridge_family_faults_test_only().iter().any(|f| f == "outboxEndTries is at most 6");
    assert!(!rule2(bound) && rule2(bound + 1), "rule (2) at {bound}");
    // keyType 1 alone: each least maxWork lessEachTx lower.
    let k1 = &ws["keyType1MaxTries"];
    let less = n(&k1["lessEachTx"]);
    let rule8_k1 = |t: u8| export(t).max(fund) - less <= 6_000_000;
    let rule3_k1 = |t: u8| {
        [BRIDGE_LOCK, BRIDGE_BURN].iter().all(|&c| wb::worst_least_max_work(c, &at(t)).unwrap() - less <= 6_000_000)
    };
    assert_eq!((most(&rule8_k1), most(&rule3_k1)), (n(&k1["rule8"]), n(&k1["rule3"])));
    // One secp256k1 signature, no policy.
    let plain = &ws["plainKeyMaxTries"];
    let rule8_plain = |t: u8| {
        let e = wd::least_max_work(DECISION_EXPORT, &at(t), u32::MAX, true).unwrap();
        e.max(wd::least_max_work(DELIVERY_JOB_FUND, &at(t), 0, true).unwrap()) <= 6_000_000
    };
    let rule3_plain =
        |t: u8| [BRIDGE_LOCK, BRIDGE_BURN].iter().all(|&c| wb::least_max_work(c, &at(t)).unwrap() <= 6_000_000);
    assert_eq!((most(&rule8_plain), most(&rule3_plain)), (n(&plain["rule8"]), n(&plain["rule3"])));
}

/// An exported entry's `policyHash` and `dataHash` (:15510-15514,
/// `exportEntry`'s "exported" step): `H("6529.ProtocolRule.v1",
/// keccak256("DECISION_EXPORT"), 32 zero bytes)`, the same in every entry
/// the export writes, and `H("6529.OutboxDecision.v1", decisionId, D,
/// outcomeHash, winnersHash)` over the step's payload.
#[test]
fn an_exported_entrys_hashes() {
    let v = vectors();
    let exported = step(&v, "exportEntry", "exported");
    let want = s(&exported["entry"]["policyHash"]);
    assert_eq!(hex(&chain_tx::delivery_ops::policy_hash()), want);
    for x in v["exportEntry"].as_array().unwrap().iter().filter(|x| x.get("entry").is_some()) {
        assert_eq!(s(&x["entry"]["policyHash"]), want, "{}", s(&x["step"]));
        assert_eq!(n(&x["entry"]["kind"]), 8, "{}", s(&x["step"]));
    }
    let p = &exported["payload"];
    let data = chain_tx::delivery_ops::data_hash(
        &b32(&p["decisionId"]),
        n(&p["D"]),
        &b32(&p["outcomeHash"]),
        &b32(&p["winnersHash"]),
    );
    assert_eq!(hex(&data), s(&exported["entry"]["dataHash"]));
    assert_eq!(hex(&data), s(&exported["result"]["dataHash"]));
}

/// Check 3's fitting (:15566-15574, `delivery::effective`): each "check 3
/// fits" step's notice and window under the entry's keys with the step's
/// one key changed, and its entry's `expiresAt`, `notBefore + noticeSec +
/// window`. The steps export two decisions, told apart by their
/// `dataHash`: the "exported" step's, whose settings are its result's day
/// of notice and week of window, and one whose steps fix its settings at
/// 432,000 and 2,592,000 (its notice and its window where only the other
/// bound moves; 1.28 holds both from 86,400).
#[test]
fn check_3_fits_the_notice_and_the_window() {
    let v = vectors();
    let exported = step(&v, "exportEntry", "exported");
    let first = s(&exported["entry"]["dataHash"]);
    let settings = |data: &str| -> (u32, u32) {
        if data == first {
            (n(&exported["result"]["noticeSec"]) as u32, n(&exported["result"]["windowSec"]) as u32)
        } else {
            (432_000, 2_592_000)
        }
    };
    let steps = v["exportEntry"].as_array().unwrap();
    let fits: Vec<&Value> = steps.iter().filter(|x| s(&x["step"]).starts_with("check 3 fits")).collect();
    assert_eq!(fits.len(), 6);
    for x in fits {
        let name = s(&x["step"]);
        let mut r = opened();
        for (k, val) in x["keys"].as_object().unwrap() {
            let val = n(val) as u32;
            match k.as_str() {
                "exportNoticeMinSec" => r.export_notice_min_sec = val,
                "outboxNoticeMaxSec" => r.outbox_notice_max_sec = val,
                "outboxWindowMinSec" => r.outbox_window_min_sec = val,
                "outboxWindowMaxSec" => r.outbox_window_max_sec = val,
                other => panic!("{name}: a key this file does not set: {other}"),
            }
        }
        assert_eq!(r.delivery_faults_test_only(), Vec::<String>::new(), "{name}");
        let e = &x["entry"];
        let (notice, window) = settings(s(&e["dataHash"]));
        let got = delivery::effective(notice, window, &r);
        assert_eq!(got, (n(&x["noticeSec"]) as u32, n(&x["windowSec"]) as u32), "{name}");
        assert_eq!(u64::from(got.0), n(&e["noticeSec"]), "{name}");
        assert_eq!(n(&e["notBefore"]) + u64::from(got.0) + u64::from(got.1), n(&e["expiresAt"]), "{name}");
    }
}

/// `jobId = H("6529.DeliveryJob.v1", uint64 index, address funder)`
/// (:15420): every job in every step's state is keyed by its entry's index
/// and its funder, the first job and the fifth that displaces one among
/// them; "four jobs" lists JOBS_MAX.
#[test]
fn every_job_id_names_its_entry_and_its_funder() {
    fn walk(x: &Value, seen: &mut Vec<String>) {
        match x {
            Value::Object(o) => {
                if let Some(Value::Object(jobs)) = o.get("jobs") {
                    for (id, j) in jobs {
                        let got = chain_tx::delivery_ops::job_id(n(&j["index"]), &addr(&j["funder"]));
                        assert_eq!(&hex(&got), id);
                        seen.push(id.clone());
                    }
                }
                o.values().for_each(|y| walk(y, seen));
            }
            Value::Array(a) => a.iter().for_each(|y| walk(y, seen)),
            _ => {}
        }
    }
    let v = vectors();
    let mut seen = Vec::new();
    for g in ["jobsFund", "jobsDelivery", "jobsSettle", "jobsMoney", "jobsClosed"] {
        walk(&v[g], &mut seen);
    }
    for name in ["the first job", "a fifth above the lowest: the first listed lowest returns"] {
        let id = s(&step(&v, "jobsFund", name)["result"]["jobId"]);
        assert!(seen.iter().any(|x| x == id), "{name}");
    }
    let four = &step(&v, "jobsFund", "four jobs")["entryJobs"];
    assert_eq!(four.as_array().unwrap().len(), chain_tx::delivery_ops::JOBS_MAX);
}

/// `jobsDelivery`'s "the pay formula" (:15675-15679, `delivery::pay`): the
/// delivered jobs' amounts (startAmount 0.2 and maxAmount 2 in 10^18 base
/// units, as the step after it holds them) from `from = notBefore +
/// noticeSec` at 1,100: at and before it, along the rise, at its end and
/// with riseSec 0.
#[test]
fn the_pay_formula() {
    let v = vectors();
    let held = step(&v, "jobsDelivery", "Consumed, the relayer in no identity: held");
    let job = held["state"]["jobs"].as_object().unwrap().values().next().unwrap();
    let (start, max) = (amount(&job["startAmount"]), amount(&job["maxAmount"]));
    assert_eq!((start, max), (2 * 10u128.pow(17), 2 * 10u128.pow(18)));
    let cases = step(&v, "jobsDelivery", "the pay formula")["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for c in cases {
        let (t, rise) = (n(&c["T"]), n(&c["riseSec"]) as u32);
        assert_eq!(delivery::pay(start, max, rise, 1_100, t), amount(&c["pay"]), "T {t}, riseSec {rise}");
    }
}
