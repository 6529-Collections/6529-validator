//! P61 "Batch payments" (rule version 18; the draft rules
//! lines 23922-24104): the reference's vectors (`vectors-batch.json`,
//! the reference's `vectors_batch.py` from `batch.py` over `held.py`;
//! the fixture manifest pins the copy in chain-tx's `vectors/spec`) replayed
//! through the validator's own code.
//!
//! Each log starts from its initial records (rule version 6's identities
//! file imported, TDH day C - 1 applied) and crosses to rule version 18
//! (`batchEdges` after three steps under the rule sets before it):
//! rule version 6's rule set as a schedule puts it in force, row 7's
//! definition and entry over it, held transfers opened over that by
//! `held_transfers::opened` (heldFromRuleVersion 11), and batch payments
//! over those by `batch::opened`, never a rule-version number; version 18.
//! `batchEdges`' step under rule version 13 runs rule version 11's rule set
//! with row 13's definition over it, version 13, which doesn't open batch
//! payments.
//! A step that names other values (`rules`) runs with them. Every
//! transaction runs from its signed bytes through steps 1 to 10 with
//! section 6's fee step at the block's base fees; the queue step runs the
//! expiry queue, its price (`work`) compared too. Each step's code and
//! detail, txId, fee line, ruUsed, the records it changed and the app root
//! after it are compared, and the balances the log shows.

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::fees::{BlockFees, FeeRules, FeeStep, Payer, RefundTo};
use chain_exec::money;
use chain_exec::tdh::HeldLists;
use chain_exec::{items, tx, Block, EntryOrdinal, Env, Fail, Params, TxOutcome};
use chain_state::keys::HolderKind;
use chain_state::state::{StateView, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::codes;
use chain_tx::hash::{unhex, unhex32, B32};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use serde_json::Value as Json;

fn read(f: &str) -> Json {
    let dir = format!("{}/../chain-tx/vectors/spec", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{f}")).unwrap()).unwrap()
}

fn hex(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn hex32(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn int(v: &Json) -> u128 {
    match v {
        Json::String(x) if x.starts_with("0x") => u128::from_str_radix(&x[2..], 16).unwrap(),
        Json::String(x) => x.parse().unwrap(),
        x => u128::from(x.as_u64().unwrap()),
    }
}

fn code(v: &Json) -> u16 {
    u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn cur() -> B32 {
    chain_tx::ids::asset_fake6529()
}

fn put(s: &mut State, records: &Json) {
    for r in records.as_array().unwrap() {
        match &r["valueBytes"] {
            Json::Null => s.delete(&hex(&r["stateKey"])).unwrap(),
            v => s.set(&hex(&r["stateKey"]), hex(v)).unwrap(),
        }
    }
}

fn root_of(s: &State) -> String {
    format!("0x{}", hex32(&s.roots().0))
}

/// Rule version 6's rule set as a schedule puts it in force on `network`,
/// row 6's entry carrying importFileHash `file_hash`: entry 0 and each
/// row's entry after it a day apart, so it keeps the values rule versions 2
/// to 5 set.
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

/// Rule version 7 as the log has it, row 7's definition and entry over
/// rule version 6's: the rule set before the crossing, as rule versions 7
/// to 10.
fn rule_version_7(r6: &Rules) -> Rules {
    let mut r = Rules { version: 7, ..r6.clone() };
    r.define(chain_tx::versions::definition(7).unwrap());
    r.apply_params(&chain_tx::waves::entry_params([0; 32])).unwrap();
    r
}

/// Rule version 11 as the logs have it: rule version 7's, then held
/// transfers opened (heldFromRuleVersion 11), version 11; no batch
/// payments (`batchEdges`' step under it).
fn rule_version_11(r7: &Rules) -> Rules {
    let r = chain_tx::held_transfers::opened(Rules { version: 11, ..r7.clone() }, 11);
    assert!(r.held_transfers && r.held_from_rule_version == 11);
    r
}

/// Rule version 13 as `batchEdges`' step under it has it: rule version
/// 11's, with row 13's definition over it, version 13; no batch payments.
fn rule_version_13(r11: &Rules) -> Rules {
    let mut r = Rules { version: 13, ..r11.clone() };
    r.define(chain_tx::versions::definition(13).unwrap());
    assert!(r.held_transfers && !r.runs(chain_tx::ops::code::BATCH_TRANSFER, 1));
    r
}

/// Rule version 18 as the logs have it: rule version 11's, then batch
/// payments over it by `batch::opened`, version 18 (the section's
/// "Vectors": the opening rule version's definition over rule version
/// 11's rule set).
fn rule_version_18(r11: &Rules) -> Rules {
    chain_tx::batch::opened(Rules { version: chain_tx::batch::OPENING_RULE_VERSION, ..r11.clone() })
}

/// `r` with a step's own values (`rules`): the pending bounds and minimum,
/// and the currency after the switch (`heldSwitch`).
fn with_step_values(r: &Rules, changed: &Json) -> Rules {
    let mut r = r.clone();
    for (name, v) in changed.as_object().into_iter().flatten() {
        match name.as_str() {
            // The log names the rule version and whether it has batch
            // payments where a step sets a value; the replay picked that
            // rule set (`replay`).
            "ruleVersion" => assert_eq!(u32::try_from(int(v)).ok(), Some(r.version)),
            "batchTransfers" => {
                assert_eq!(v.as_bool(), Some(r.ops.contains(&(chain_tx::ops::code::BATCH_TRANSFER, 1))))
            }
            "currencyAsset" => r.currency_asset = unhex32(v.as_str().unwrap()).unwrap(),
            "maxPendingPerSender" => r.max_pending_per_sender = int(v) as u16,
            "maxPendingPerRecipient" => r.max_pending_per_recipient = int(v) as u16,
            "minPendingAmount" => r.min_pending_amount = int(v),
            other => panic!("a step value this replay can't set: {other}"),
        }
    }
    r
}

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

/// The records a diff changes from `s`, against the log's `changed`.
fn compare_changed(
    at: &str,
    s: &State,
    diff: Option<&chain_state::state::Diff>,
    log: &Json,
    findings: &mut Vec<String>,
) {
    let mut ours = BTreeMap::new();
    if let Some(d) = diff {
        for (k, v) in d {
            if s.get(k).unwrap() != *v {
                ours.insert(k.clone(), v.clone());
            }
        }
    }
    let theirs: BTreeMap<Vec<u8>, Option<Vec<u8>>> = log
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (hex(&c["stateKey"]), c["valueBytes"].as_str().map(|x| unhex(x).unwrap())))
        .collect();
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
}

/// One log replayed; returns the transactions and queue runs it replayed.
fn replay(name: &str, m: &Json, file_hash: B32, findings: &mut Vec<String>) -> usize {
    let mut s = State::new();
    put(&mut s, &m["initialRecords"]);
    if root_of(&s) != m["initialAppStateRoot"].as_str().unwrap() {
        findings.push(format!("{name}: the initial records' app state root"));
    }
    // Rule version 7's, 11's, 13's and 18's rule sets, and whether the log
    // has crossed.
    let mut r7: Option<Rules> = None;
    let mut r11: Option<Rules> = None;
    let mut r13: Option<Rules> = None;
    let mut r18: Option<Rules> = None;
    let mut crossed = false;
    let mut replayed = 0;
    for (i, st) in m["steps"].as_array().unwrap().iter().enumerate() {
        let at = format!("{name} step {i} ({})", st["id"].as_str().unwrap_or(st["kind"].as_str().unwrap()));
        match st["kind"].as_str().unwrap() {
            "setup" => put(&mut s, &st["setRecords"]),
            "activation" => {
                assert_eq!(st["ruleVersion"].as_u64(), Some(18), "{at}");
                crossed = true;
            }
            "transaction" => {
                let raw = hex(&st["signedTx"]);
                if r18.is_none() {
                    let net: B32 = raw[4..36].try_into().unwrap();
                    let r = rule_version_7(&rule_version_6(net, file_hash));
                    let held = rule_version_11(&r);
                    (r13, r18) = (Some(rule_version_13(&held)), Some(rule_version_18(&held)));
                    (r7, r11) = (Some(r), Some(held));
                }
                // A step under rule version 11's or 13's rule set names it
                // (`batchEdges`' ruleVersion11 and ruleVersion13); before the
                // crossing, rule version 7's.
                let base = match st["rules"]["ruleVersion"].as_u64() {
                    Some(11) => &r11,
                    Some(13) => &r13,
                    _ if crossed => &r18,
                    _ => &r7,
                };
                // batchBound's batch is signed at the least maxWork step 9
                // admits, so its code checks admission's figure.
                if let Some(least) = st.get("leastMaxWork") {
                    assert_eq!(st["maxWork"], *least, "{at}");
                }
                let r = with_step_values(base.as_ref().unwrap(), &st["rules"]);
                let block = Block { height: int(&st["height"]) as u64, time_ms: int(&st["atMs"]) as u64 };
                let fee_rules = rules_fees(&r);
                let base_fees = chain_exec::fees::base_fees_of(&s, &fee_rules).unwrap();
                let fees =
                    BlockFees { fee_rules: &fee_rules, base_fees, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
                let want = (code(&st["code"]), int(&st["detail"]) as u32);
                let (mut admitted, mut executed, mut terms) = (None, None, None);
                let got = match tx::admit_signed_at(&s, &raw, &r, &block, &Native) {
                    Err(Fail::Rule(rj)) => (rj.code, rj.detail),
                    Err(Fail::Stop(e)) => panic!("{at}: stopped at admission: {e:?}"),
                    Ok((a, signers)) => {
                        let step = FeeStep::new(&fees, signers.fee_allowance, &r);
                        let params = Params::new(r.clone());
                        let tdh = HeldLists::new();
                        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
                        let out = tx::execute_charged(&s, &env, &a, &signers.cosigners, &step).unwrap();
                        terms = step.terms();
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
                match (&executed, st.get("fee")) {
                    (Some(e), Some(f)) => {
                        let (a, terms) = (admitted.as_ref().unwrap(), terms.unwrap());
                        let h = &a.tx.header;
                        let c = e.fee.unwrap();
                        let (kind, id) = match terms.payer() {
                            Payer::Principal => ("principal", Json::String(format!("0x{}", hex32(&h.principal)))),
                            Payer::Address | Payer::AddressAccount => {
                                ("address", Json::String(format!("0x{}", hex32(&h.key_id))))
                            }
                            // An address account's AWARD_CLAIM (heldSignedBefore).
                            Payer::ClaimedAmount => {
                                ("claimableAddress", Json::String(format!("0x{}", hex32(&h.key_id))))
                            }
                            Payer::ClaimedTotal => {
                                let ids = match &a.op {
                                    chain_tx::ops::Op::PendingClaim(o) => o.pending_ids.clone(),
                                    _ => unreachable!(),
                                };
                                (
                                    "claim",
                                    Json::Array(ids.iter().map(|i| Json::String(format!("0x{}", hex32(i)))).collect()),
                                )
                            }
                        };
                        let refund_to = match terms.payer().refund_to(e.code == codes::OK) {
                            RefundTo::Principal => ("principal", h.principal),
                            RefundTo::Address | RefundTo::ClaimHolder => ("address", h.key_id),
                            RefundTo::Claimable => ("claimable", h.key_id),
                            other => panic!("{at}: a refund this log doesn't have: {other:?}"),
                        };
                        let ours = (kind, id, terms.reserve(), c.charge, c.refund);
                        let theirs = (
                            f["payer"].as_str().unwrap(),
                            f["payerId"].clone(),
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
                compare_changed(&at, &s, executed.as_ref().map(|e| &e.diff), &st["changed"], findings);
                if let Some(e) = executed {
                    s.apply(&e.diff).unwrap();
                }
                replayed += 1;
            }
            "queue" => {
                let r = with_step_values(r18.as_ref().expect("a queue run after a transaction"), &st["rules"]);
                let block = Block { height: int(&st["height"]) as u64, time_ms: int(&st["atMs"]) as u64 };
                let params = Params::new(r);
                let tdh = HeldLists::new();
                let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
                let mut o = Overlay::new(&s);
                let run = items::run_queue(&mut o, &env, 1_024, u64::MAX).unwrap();
                if run.ran.len() != st["ran"].as_array().unwrap().len() {
                    findings.push(format!("{at}: ran {} items, the log's {}", run.ran.len(), st["ran"]));
                }
                // Each PENDING_EXPIRE at its system-budget price (5.4).
                if u128::from(run.work) != int(&st["work"]) {
                    findings.push(format!("{at}: work {}, the log's {}", run.work, st["work"]));
                }
                let d = o.into_diff();
                compare_changed(&at, &s, Some(&d), &st["changed"], findings);
                s.apply(&d).unwrap();
                replayed += 1;
            }
            other => panic!("{at}: a step kind this replay can't read: {other}"),
        }
        if let Some(root) = st["appStateRoot"].as_str() {
            if root_of(&s) != root || u128::from(s.len().0) != int(&st["n"]) {
                findings.push(format!("{at}: app state root and record count"));
            }
        }
        for rec in st["records"].as_array().into_iter().flatten() {
            // A balance; the log's other records are among the changed.
            let Some(k) = rec["holder"]["kind"].as_u64() else { continue };
            let kind = HolderKind::from_u8(k as u8).unwrap_or_else(|| panic!("{at}: holder kind {k}"));
            let holder = unhex32(rec["holder"]["id"].as_str().unwrap()).unwrap();
            let have = money::balance(&s, kind, &holder, &cur()).unwrap();
            if have != int(&rec["amount"]) {
                findings.push(format!("{at}: {kind:?} {}: {have}, the log's {}", rec["holder"]["id"], rec["amount"]));
            }
        }
    }
    if root_of(&s) != m["finalAppStateRoot"].as_str().unwrap() || u128::from(s.len().0) != int(&m["finalN"]) {
        findings.push(format!("{name}: the final app state root and record count"));
    }
    replayed
}

#[test]
fn p61_batch_payment_vectors() {
    let all = read("vectors-batch.json");
    let file_hash = unhex32(read("rv6-vectors.json")["rv6"]["file"]["keccak256"].as_str().unwrap()).unwrap();
    let th = chain_tx::schema::registry().type_hash("BatchTransfer");
    assert_eq!(format!("0x{}", hex32(&th)), all["batchLog"]["typeHash"].as_str().unwrap(), "typeHash");
    let mut findings = Vec::new();
    let mut n = 0;
    for name in ["batchLog", "batchEdges", "batchBound"] {
        n += replay(name, &all[name], file_hash, &mut findings);
    }
    assert_eq!(n, 16 + 9 + 1, "the logs' transactions and queue runs");
    assert!(
        findings.is_empty(),
        "{} disagreements with P61's batch-payment vectors:\n{}",
        findings.len(),
        findings.join("\n")
    );
}
