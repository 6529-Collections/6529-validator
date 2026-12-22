//! The profile statements from signed bytes to state (P61, "Profile
//! statements: rule version 10", D192): the section's handlers log,
//! chain-tx's vendored `vectors/spec/vectors-statements.json` (the network
//! draft A). Each transaction runs through steps 1 to 10 with section 6's
//! fee step at the block's base fees (6.2, the floors with no FeeMarket
//! record), from the log's initial records, which hold ann's identity of
//! two wallets, ben's and cyd's. Compared, step by step: the code and
//! detail; for a statement, its opWork; for one that executed, its ruUsed
//! and its fee line (payer, payerId, reserve, charge, refund and refundTo),
//! so the identity's leftover paying, and the signing wallet or for a
//! session key the anchor paying when it holds nothing (6.3, D196); the
//! records it changed and each Statement record the log reads back with
//! its setBy; and the app state root and the record count after each step
//! and at the end. Every disagreement is listed, not bent: the test fails
//! with all of them.
//!
//! Rule version 10 is built as the family's provisional row builds it: rule
//! version 6's rule set with the import file's hash, row 7's definition and
//! entry over it, and the statements opened (`statements::open`), at
//! version 10. The log signs at header `ruleVersion` 10.
//!
//! The rule set reads its features from the keys its version registers
//! (`params::registered_keys`), and only a build with a row for rule
//! version 10 (`params::is_known_version(10)`) registers any: without one,
//! rule version 10 reads rule version 1's keys, so 6.3's one payer from
//! rule version 7, which the waves row's keys turn on, isn't in force. Such
//! a build replays the log up to [`BEFORE_ONE_PAYER`], the first step whose
//! payer is a wallet, and checks each step and root up to there. A build
//! with the row (the family's provisional row, and the row integration
//! composes) must have the one payer in force at rule version 10, or the
//! test fails, and replays all 28 steps and the final root.
//!
//! The crate's own 24 cases that stood here until the spec lane published
//! these vectors are gone: the log and chain-tx's tests of the vectors'
//! step 6 and rule-version cases cover each of them, and the handlers'
//! unit tests (src/handlers/statements.rs) the rest.

use chain_exec::fees::{BlockFees, FeeRules, FeeStep, Payer, RefundTo};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Statement};
use chain_exec::{tx, Block, EntryOrdinal, Env, Fail, Params, TxOutcome};
use chain_state::keys;
use chain_state::state::{StateView, StateWrite};
use chain_state::State;
use chain_tx::codes;
use chain_tx::hash::{address_word, unhex, unhex32, B32, ZERO32};
use chain_tx::ops::code;
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::versions::Definition;
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};

fn read(file: &str) -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/{file}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex32(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn int(v: &Json) -> u128 {
    match v {
        Json::String(x) if x.starts_with("0x") => u128::from_str_radix(&x[2..], 16).unwrap(),
        Json::String(x) => x.parse().unwrap(),
        x => u128::from(x.as_u64().unwrap()),
    }
}

fn code_of(v: &Json) -> u16 {
    u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn root_of(s: &State) -> String {
    format!("0x{}", hex32(&s.roots().0))
}

fn put(s: &mut State, records: &Json) {
    for r in records.as_array().unwrap() {
        match &r["valueBytes"] {
            Json::Null => s.delete(&hex(&r["stateKey"])).unwrap(),
            v => s.set(&hex(&r["stateKey"]), hex(v)).unwrap(),
        }
    }
}

/// Rule version 6's rule set as a schedule puts it in force on `network`,
/// row 6's entry carrying importFileHash `file_hash` (tests/rv7_money.rs's
/// build).
fn rule_version_6(network: B32, file_hash: B32) -> Rules {
    use chain_tx::schedule::{rule_entry, rule_entry_with_import, Entry, Schedule};
    let v1 = Rules::v1(network);
    let n0 = v1.issuance_start_day;
    let mut es = vec![Entry::new(1, v1.params(), 0, u64::from(n0) * chain_tx::rules::DAY_MS)];
    for v in 2..=6 {
        let before = Schedule::new(es.clone(), network);
        let day = Some(n0 + v - 1);
        let e = match v {
            6 => rule_entry_with_import(&before, v, day, file_hash),
            _ => rule_entry(&before, v, day),
        };
        es.push(e.unwrap());
    }
    let sched = Schedule::new(es, network);
    assert_eq!(sched.check(), Vec::<String>::new());
    let r = sched.rules(5).unwrap().clone();
    assert_eq!(r.version, 6);
    r
}

/// Rule version 10 over rule version 6: row 7's definition and entry, then
/// the statements opened, at version 10, as the provisional row has it.
fn rule_version_10(r6: &Rules) -> Rules {
    let mut r = Rules { version: 7, ..r6.clone() };
    r.define(chain_tx::versions::definition(7).unwrap());
    r.apply_params(&chain_tx::waves::entry_params([0; 32])).unwrap();
    let mut d = Definition::of(&r);
    chain_tx::statements::open(&mut d);
    r.define(&d);
    Rules { version: 10, ..r }
}

/// The fee resources of `rules`, as the fee step reads them (6.2).
fn rules_fees(rules: &Rules) -> FeeRules {
    let resources = rules
        .fee_resources
        .iter()
        .map(|(id, r)| {
            let res = chain_econ::fees::FeeResource {
                kind: r.kind,
                section_id: r.section_id,
                target_per_slot: r.target_per_slot,
                max_per_block: r.max_per_block,
                min_base_fee: r.min_base_fee,
                change_denominator: r.change_denominator,
            };
            (*id, res)
        })
        .collect();
    FeeRules::new(resources).unwrap()
}

/// The handlers log's first step whose fee a wallet pays, the identity
/// holding nothing (step 21: cyd1's SET, then cyd2's grant and the session
/// key's SET, which the anchor pays).
const BEFORE_ONE_PAYER: usize = 21;

/// The handlers log, replayed as the module says.
#[test]
fn p61_statements_handlers_log() {
    let v = read("vectors-statements.json");
    let m = &v["handlers"];
    let file_hash = unhex32(read("rv6-vectors.json")["rv6"]["file"]["keccak256"].as_str().unwrap()).unwrap();
    assert!(m["rules"].as_str().unwrap().contains(&format!("0x{}", hex32(&file_hash))), "the log's import file");
    let mut findings: Vec<String> = Vec::new();
    let mut s = State::new();
    put(&mut s, &m["initialRecords"]);
    if root_of(&s) != m["initialAppStateRoot"].as_str().unwrap() {
        findings.push("the initial records' app state root".into());
    }
    let steps = m["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 28, "the log's steps");
    let mut rules: Option<Rules> = None;
    // A row for rule version 10 in this build: every step, with the one
    // payer in force; else up to the first step a wallet pays.
    let whole = chain_tx::params::is_known_version(10);
    if whole {
        let net: B32 = hex(steps.iter().find_map(|st| st.get("signedTx")).unwrap())[4..36].try_into().unwrap();
        assert!(
            rule_version_10(&rule_version_6(net, file_hash)).waves(),
            "a row for rule version 10 is in this build, so 6.3's one payer (rule version 7's) must be in force at it"
        );
    } else {
        eprintln!("no row for rule version 10 in this build: the log replays up to step {BEFORE_ONE_PAYER}");
    }
    let mut replayed = 0;
    let mut statements_checked = 0;
    for (i, st) in steps.iter().enumerate().take(if whole { steps.len() } else { BEFORE_ONE_PAYER }) {
        let at = format!("step {i} ({})", st["step"].as_str().unwrap());
        match st["kind"].as_str().unwrap() {
            "setup" => put(&mut s, &st["setRecords"]),
            "transaction" => {
                let raw = hex(&st["signedTx"]);
                let r = rules.get_or_insert_with(|| {
                    let net: B32 = raw[4..36].try_into().unwrap();
                    rule_version_10(&rule_version_6(net, file_hash))
                });
                let block = Block { height: int(&st["height"]) as u64, time_ms: int(&st["atMs"]) as u64 };
                let fee_rules = rules_fees(r);
                let base_fees = chain_exec::fees::base_fees_of(&s, &fee_rules).unwrap();
                let fees = BlockFees { fee_rules: &fee_rules, base_fees, ru_so_far: 0, proposer: (ZERO32, ZERO32) };
                let want = (code_of(&st["code"]), int(&st["detail"]) as u32);
                let mut admitted = None;
                let mut executed = None;
                let mut terms = None;
                let mut wallet = None;
                let got = match tx::admit_signed_at(&s, &raw, r, &block, &Native) {
                    Err(Fail::Rule(rj)) => (rj.code, rj.detail),
                    Err(Fail::Stop(e)) => panic!("{at}: stopped at admission: {e:?}"),
                    Ok((a, signers)) => {
                        let step = FeeStep::new(&fees, signers.fee_allowance, r);
                        let params = Params::new(r.clone());
                        let tdh = HeldLists::new();
                        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
                        let out = tx::execute_charged(&s, &env, &a, &signers.cosigners, &step).unwrap();
                        terms = step.terms();
                        wallet = step.wallet();
                        admitted = Some(a);
                        match out {
                            TxOutcome::Inadmissible(rj) => (rj.code, rj.detail),
                            TxOutcome::Executed(e) => {
                                let cd = (e.code, e.detail);
                                executed = Some(e);
                                cd
                            }
                        }
                    }
                };
                if got != want {
                    findings.push(format!("{at}: code and detail {got:?}, the log's {want:?}"));
                }
                if let (Some(a), Some(id)) = (&admitted, st["txId"].as_str()) {
                    if format!("0x{}", hex32(&a.tx_id)) != id {
                        findings.push(format!("{at}: txId"));
                    }
                }
                // A statement's opWork: the price the spec gives, 41,000.
                if let (Some(a), Some(w)) = (&admitted, st.get("opWork")) {
                    let c = a.tx.op_type;
                    if c == code::PROFILE_STATEMENT_SET || c == code::PROFILE_STATEMENT_REMOVE {
                        let ours = chain_tx::work::admission_op_work(&a.op, r);
                        if ours.map(u128::from) != Some(int(w)) {
                            findings.push(format!("{at}: opWork {ours:?}, the log's {w}"));
                        }
                    }
                }
                match (&executed, st.get("fee")) {
                    (Some(e), Some(f)) => {
                        let (a, terms) = (admitted.as_ref().unwrap(), terms.unwrap());
                        let h = &a.tx.header;
                        let c = e.fee.unwrap();
                        let address_payer = wallet.map_or(h.key_id, |w| address_word(&w));
                        let (kind, id) = match terms.payer() {
                            Payer::Principal => ("principal", h.principal),
                            Payer::Address | Payer::AddressAccount => ("address", address_payer),
                            other => panic!("{at}: a payer this log doesn't have: {other:?}"),
                        };
                        let refund_to = match terms.payer().refund_to(e.code == codes::OK) {
                            RefundTo::Principal => ("principal", h.principal),
                            RefundTo::Address => ("address", address_payer),
                            other => panic!("{at}: a refund this log doesn't have: {other:?}"),
                        };
                        let ours = (kind, format!("0x{}", hex32(&id)), terms.reserve(), c.charge, c.refund);
                        let theirs = (
                            f["payer"].as_str().unwrap(),
                            f["payerId"].as_str().unwrap().to_string(),
                            int(&f["reserve"]),
                            int(&f["charge"]),
                            int(&f["refund"]),
                        );
                        if ours != theirs {
                            findings.push(format!("{at}: fee {ours:?}, the log's {theirs:?}"));
                        }
                        let rt = (refund_to.0, format!("0x{}", hex32(&refund_to.1)));
                        let want_rt = (
                            f["refundTo"]["kind"].as_str().unwrap(),
                            f["refundTo"]["id"].as_str().unwrap().to_string(),
                        );
                        if rt != want_rt {
                            findings.push(format!("{at}: refundTo {rt:?}, the log's {want_rt:?}"));
                        }
                        if u128::from(e.ru_used) != int(&st["ruUsed"]) {
                            findings.push(format!("{at}: ruUsed {}, the log's {}", e.ru_used, st["ruUsed"]));
                        }
                    }
                    (None, None) => {}
                    (e, f) => {
                        findings.push(format!("{at}: charged {}, the log's fee line {}", e.is_some(), f.is_some()))
                    }
                }
                // The records it changed: our writes that change a value,
                // against the log's.
                let mut ours = BTreeMap::new();
                if let Some(e) = &executed {
                    for (k, v) in &e.diff {
                        if s.get(k).unwrap() != *v {
                            ours.insert(k.clone(), v.clone());
                        }
                    }
                }
                let theirs: BTreeMap<Vec<u8>, Option<Vec<u8>>> = st["changed"]
                    .as_array()
                    .map(|cs| {
                        cs.iter()
                            .map(|c| (hex(&c["stateKey"]), c["valueBytes"].as_str().map(|x| unhex(x).unwrap())))
                            .collect()
                    })
                    .unwrap_or_default();
                for k in ours.keys().chain(theirs.keys()).collect::<BTreeSet<_>>() {
                    if ours.get(k) != theirs.get(k) {
                        let show = |v: Option<&Option<Vec<u8>>>| v.map(|v| v.as_ref().map(|b| hex32(b)));
                        findings.push(format!(
                            "{at}: record 0x{}: ours {:?}, the log's {:?}",
                            hex32(k),
                            show(ours.get(k)),
                            show(theirs.get(k))
                        ));
                    }
                }
                if let Some(e) = executed {
                    s.apply(&e.diff).unwrap();
                }
                replayed += 1;
            }
            other => panic!("{at}: a step kind this replay can't read: {other}"),
        }
        if let Some(root) = st["appStateRoot"].as_str() {
            if root_of(&s) != root || u128::from(s.len().0) != int(&st["n"]) {
                findings.push(format!("{at}: app state root and record count"));
            }
        }
        // Each Statement record the log reads back, its setBy among it.
        for rec in st["records"].as_array().into_iter().flatten().filter(|r| r["family"] == "Statement") {
            let p = unhex32(rec["key"]["principalId"].as_str().unwrap()).unwrap();
            let slot = rec["slot"].as_u64().unwrap() as u8;
            let id = chain_tx::statements::statement_id(&p, slot);
            if format!("0x{}", hex32(&id)) != rec["key"]["statementId"].as_str().unwrap() {
                findings.push(format!("{at}: slot {slot}'s statement id"));
            }
            let k = keys::statement(&p, &id);
            let w = &rec["value"];
            if w.is_null() {
                // Removed: no record, the transaction in history its tombstone.
                if s.get(&k).unwrap().is_some() {
                    findings.push(format!("{at}: slot {slot} still holds a Statement"));
                }
            } else {
                let got: Statement = typed::get(&s, &k).unwrap();
                let want = Statement {
                    statement_type: w["type"].as_u64().unwrap() as u16,
                    version: w["version"].as_u64().unwrap() as u32,
                    content_hash: unhex32(w["contentHash"].as_str().unwrap()).unwrap(),
                    set_by: w["setBy"].as_u64().unwrap() as u8,
                };
                if got != want {
                    findings.push(format!("{at}: slot {slot}'s Statement {got:?}, the log's {want:?}"));
                }
            }
            statements_checked += 1;
        }
    }
    assert_eq!(replayed, if whole { 26 } else { 20 }, "the log's transactions");
    assert!(statements_checked >= if whole { 8 } else { 6 }, "the Statement records read back: {statements_checked}");
    if whole && (root_of(&s) != m["finalAppStateRoot"].as_str().unwrap() || u128::from(s.len().0) != int(&m["finalN"]))
    {
        findings.push("the final app state root and record count".into());
    }
    assert!(
        findings.is_empty(),
        "{} disagreements with P61's statements log:\n{}",
        findings.len(),
        findings.join("\n")
    );
}
