//! Replay 6529 AI provider examples from
//! `crates/chain-tx/vectors/spec/vectors-ai.json` on the file's
//! network, under the rule set in force at each case's block: rule version
//! 10's, the AI row over row 9 (`Rules::ai_preview_at`); rule version
//! 11's, the same with its fee sponsors (`Rules::ai_sponsors_preview_at`);
//! rule version 12's, the model list's over that with the three opened to
//! 1.29's passkeys and 1.32's co-signers (`Rules::ai_models_preview_at`).
//!
//! - **The earlier rule versions' answers** from rule version 10 on: the
//!   three's bytes at each version's first block, on an empty state. Under
//!   rule versions 10 and 11 entry 0 of keyType 5 or 6 fails step 5 from
//!   the bytes alone, 0x0204 naming header field 3, and a co-signer 0x010F
//!   at its item; under rule version 12 each passes through step 8.
//!   PROVIDER_EXIT, which no text defines, fails step 1 with 0x0106.
//! - **The crafted signed SERVING_GRANT that an account's wallet policy
//!   refuses**, posted by another wallet: handler 0x1004 naming field 1 at
//!   26,200 of opWork, the policy read made without charge, under rule
//!   versions 10 and 11 alike.
//! - **Every case of `ruleVersion12`** (rule version 12's change to the
//!   three under wallet policies: the signed form's priced policy read,
//!   the own form's members, the safety lanes, a tip, passkeys at entry 0
//!   and as co-signers, one key signing once) **and of `sponsored`** (the
//!   three paid by a sponsor's approval or an allowance), each from its
//!   `preState` at its block: a sponsored case's is the whole state, a
//!   ruleVersion12 case's the records it adds to the sequence's end state.
//!
//! A case is held to its stage, code and detail: steps 1 to 6 from its
//! bytes alone (`envelope::admit`); steps 7 and 8, and the part of step 9
//! the file calls `signers` (1.9's tip rule for a wallet among it), from
//! `tx::admit_signed_at`; step 9's other parts and the handler from `tx::execute_charged`, with
//! section 6's fee at the file's floors. From step 9 on, its least maxWork:
//! admission's bound, a signing wallet's policy read at its most where it
//! has a policy, and a sponsor's part. At the handler, opWork, sigWork, the
//! new state bytes, ruUsed and, where the file gives it, the fee; and for
//! every case the records it changed, byte for byte both ways, and the
//! roots before and after it where the file gives them (the ruleVersion12
//! cases list the records they read, with no root).
//!
//! The reference keeps each epoch's RANDAO mix as a fixture beside the app
//! state (vectors_ai.py's `mix_of`), on the test schedule's slot clock from
//! its first entry's activation, so a signed grant's anchor record is
//! loaded before the case runs and taken out before the root is compared.

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, RandaoMix};
use chain_exec::{money, tx, Block, ClockEntry, EntryOrdinal, Env, EpochClock, Fail, Params, TxOutcome};
use chain_state::keys;
use chain_state::state::{Diff, StateView};
use chain_state::State;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, Admitted};
use chain_tx::hash::{hex, keccak256, unhex, word_address, B32};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::work;
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-ai.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn x(v: &Json) -> Vec<u8> {
    unhex(s(v)).unwrap_or_else(|| panic!("not hex: {v}"))
}

fn n(v: &Json) -> u64 {
    v.as_u64().or_else(|| v.as_str().and_then(|t| t.parse().ok())).unwrap_or_else(|| panic!("not a number: {v}"))
}

/// An amount the file writes as a number, or as a decimal string.
fn amount(v: &Json) -> u128 {
    v.as_u64().map(u128::from).or_else(|| v.as_str().and_then(|t| t.parse().ok())).unwrap()
}

fn code(v: &Json) -> u16 {
    u16::from_str_radix(s(v).trim_start_matches("0x"), 16).unwrap_or_else(|_| panic!("not a code: {v}"))
}

fn network(f: &Json) -> B32 {
    x(&f["networkId"]).try_into().unwrap()
}

/// vectors_ai.py's `FUND`: 10 coins.
const FUND: u128 = 10_000_000_000_000_000_000;

/// The reference's wallet `label`: its secret keccak256("P61 1.17 wallet "
/// || label), below the curve's order (vectors_ai.py's `key`).
fn wallet(label: &str) -> Wallet {
    Wallet::from_seed(format!("P61 1.17 wallet {label}").as_bytes())
}

/// The file's fee floors (rule version 5's): 1.6e12 a byte, 1.6e10 an RU.
const BASE_FEES: [(u8, u128); 2] = [(1, 1_600_000_000_000), (2, 16_000_000_000)];

/// The rule set in force at `version`, with the file's randaoKeepMs.
fn rules_at(f: &Json, version: u32) -> Rules {
    let r = match version {
        10 => Rules::ai_preview_at(network(f), 10),
        11 => Rules::ai_sponsors_preview_at(network(f), 11),
        12 => Rules::ai_models_preview_at(network(f), 12),
        v => panic!("rule version {v}"),
    };
    Rules { randao_keep_ms: n(&f["randaoKeepRule"][0]["randaoKeepMs"]), ..r }
}

/// Steps 1 to 8 of `raw` at block time `t` on `st`, and no further: the
/// bytes alone (`envelope::admit`), the window, and each entry's signature
/// with the signing wallet's policy record read (`verify_signature_with`).
/// Step 9's signer resolution, which `tx::admit_signed_at` ends with, isn't
/// theirs: a co-signer on a wallet with no policy passes step 8 and fails
/// step 9.
fn through_step_8(st: &State, raw: &[u8], r: &Rules, t: u64) -> Result<(), String> {
    let a = envelope::admit(raw, r).map_err(|e| format!("steps 1 to 6: {e}"))?;
    envelope::check_window(&a.tx.header, t).map_err(|e| format!("step 7: {e}"))?;
    let key = chain_exec::signer::signing_key(st, &a.tx.header).map_err(|e| format!("{e:?}"))?;
    let wallet = chain_exec::wallet::of_tx(st, r, &a, t).map_err(|e| format!("{e:?}"))?;
    let on_w = if wallet.is_some() { envelope::WalletPolicy::Present } else { envelope::WalletPolicy::Absent };
    envelope::verify_signature_with(&a, key.as_ref(), on_w, &Native).map_err(|e| format!("step 8: {e}"))?;
    Ok(())
}

/// The earlier rule versions' answers from rule version 10 on, at each
/// entry's time, on an empty state: a refusal at step 1 or 5 from the
/// bytes alone, or the bytes through step 8.
#[test]
fn the_earlier_rule_versions_answers() {
    let f = file();
    let st = State::new();
    let rows: Vec<&Json> =
        f["earlierRuleVersions"].as_array().unwrap().iter().filter(|w| n(&w["ruleVersion"]) >= 10).collect();
    let (mut refused, mut through, mut key_types) = (0, 0, 0);
    for w in rows {
        let v = n(&w["ruleVersion"]) as u32;
        let r = rules_at(&f, v);
        let block = Block { height: 1, time_ms: n(&w["atMs"]) };
        for a in w["answers"].as_array().unwrap() {
            let op = s(&a["opType"]);
            let what = format!("rule version {v}, {op}, keyType {}", a["keyType"]);
            if !a["keyType"].is_null() {
                key_types += 1;
                assert!(matches!(n(&a["keyType"]), 5 | 6), "{what}");
            }
            let raw = x(&a["signedTx"]);
            match s(&a["step"]) {
                "through step 8" => {
                    through += 1;
                    if let Err(e) = through_step_8(&st, &raw, &r, block.time_ms) {
                        panic!("{what}: {e}");
                    }
                }
                "step 1" | "step 5" => {
                    refused += 1;
                    let want = Reject { code: code(&a["code"]), detail: n(&a["detail"]) as u32 };
                    assert_eq!(envelope::admit(&raw, &r).err(), Some(want), "{what}");
                    if !a["keyType"].is_null() {
                        assert_eq!(want, Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3), "{what}");
                    }
                }
                t => panic!("{what}: a step {t}"),
            }
        }
    }
    // Rule version 10: PROVIDER_EXIT's 0x0106 at step 1, the six key-type
    // refusals and four through step 8; rule version 11: the six and a
    // co-signer's 0x010F; rule version 12: the six and one through step 8.
    assert_eq!((refused, through, key_types), (14, 11, 18));
}

/// A state holding exactly `records` (`stateKey`, `valueBytes`).
fn state_of(records: &Json) -> State {
    let mut st = State::new();
    let d: Diff = records.as_array().unwrap().iter().map(|r| (x(&r["stateKey"]), Some(x(&r["valueBytes"])))).collect();
    st.apply(&d).unwrap();
    st
}

/// The sequence's end state, which the ruleVersion12 cases run on
/// (vectors_ai.py's `crafted12`, on copies of it): the start's records and
/// each step's changes, its root and count the file's.
fn end_state(f: &Json) -> State {
    let q = &f["sequence"];
    let mut st = state_of(&q["start"]["records"]);
    assert_eq!(root(&st), s(&q["start"]["appStateRoot"]), "the sequence's start");
    for v in q["steps"].as_array().unwrap() {
        st.apply(&changed(v)).unwrap();
    }
    assert_eq!(root(&st), s(&q["finalAppStateRoot"]), "the sequence's end");
    assert_eq!(st.len().0, n(&q["finalN"]), "the sequence's end");
    st
}

/// A case's `changed`: each record's bytes after it, `None` for one it
/// deleted.
fn changed(v: &Json) -> Diff {
    let list = v["changed"].as_array().cloned().unwrap_or_default();
    list.iter()
        .map(|r| (x(&r["stateKey"]), if r["valueBytes"].is_null() { None } else { Some(x(&r["valueBytes"])) }))
        .collect()
}

fn root(st: &State) -> String {
    hex(&st.roots().0)
}

/// A case's stage: `Some(n)` for "step n", `None` for "handler".
fn stage(v: &Json) -> Option<u64> {
    match s(&v["stage"]) {
        "handler" => None,
        t => Some(t.strip_prefix("step ").and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("a stage: {t}"))),
    }
}

/// The test schedule's epoch clock (vectors_ai.py's `epoch_at`): the rule
/// set's slot length and epoch, from the first schedule entry's
/// activation, which is its slot 0.
fn clock(f: &Json, r: &Rules) -> EpochClock {
    let first = &f["schedule"][0];
    assert_eq!(n(&first["activationSlot"]), 0);
    let second = &f["schedule"][1];
    let slot_ms = (n(&second["activationTimeMs"]) - n(&first["activationTimeMs"])) / n(&second["activationSlot"]);
    assert_eq!(slot_ms, u64::from(r.slot_ms), "the schedule's slots are the rule set's");
    EpochClock::new(vec![ClockEntry {
        activation_ms: n(&first["activationTimeMs"]),
        first_slot: 0,
        first_epoch: 0,
        slot_ms,
        slots_per_epoch: u64::from(r.slots_per_epoch),
    }])
    .expect("one entry")
}

/// The reference's mix of an ended epoch `e` (vectors_ai.py's `mix_of`).
fn mix_of(e: u64) -> B32 {
    keccak256(format!("P61 1.17 RANDAO mix of epoch {e}").as_bytes())
}

/// Step 9's least maxWork for `a`: admission's bound, the signing wallet's
/// policy read at its most where it has a policy (1.29, as `tx` counts it),
/// and a sponsored transaction's part (1.34).
fn least(st: &State, a: &Admitted, r: &Rules) -> Result<u64, String> {
    let wallet = word_address(&a.tx.header.key_id).ok_or("a keyId that is no address word")?;
    let policy = chain_exec::wallet::record_bytes(st, &wallet).map_err(|e| format!("{e:?}"))?.is_some();
    let read = if policy { chain_tx::wallet_rules::WALLET_POLICY_READ_MAX } else { 0 };
    let bound = work::admission_bound(&a.op, &a.tx.signatures, r, false).ok_or("no work bound")?;
    Ok(bound + read + chain_exec::fees::sponsor::bound(a.tx.header.fee_mode, r))
}

/// Runs case `v` under rule version `version` from its `preState`: its
/// stage, code and detail, its figures and records, and the root after it.
/// A preState with a root is the whole state (the crafted and the
/// sponsored cases); one without, the records a ruleVersion12 case adds to
/// the sequence's end state `end`, its AccountPolicy records among them,
/// in vectors_ai.py's `crafted12` world: M1, M2 and M3's keys proved
/// (their Receivable records, 1.10), and K5's, the P-256 key `k5`, but
/// where the case is the first signature of the wallet born from it; that
/// wallet funded with `FUND` at its address (`World.fund`) where its
/// vectors name it.
fn replay(f: &Json, v: &Json, version: u32, end: &State, k5: Option<[u8; 20]>) -> Result<(), String> {
    let r = rules_at(f, version);
    let mut st = match v["preState"]["appStateRoot"].is_null() {
        true => {
            let mut st = end.copy_full();
            let first = s(&v["name"]).contains("its first signature");
            let k5 = k5.filter(|_| !first);
            for a in ["M1", "M2", "M3"].map(|l| wallet(l).address()).into_iter().chain(k5) {
                chain_state::records::write(&mut st, &keys::receivable(&a), vec![]).unwrap();
            }
            let records = v["preState"]["records"].as_array().unwrap();
            let d: Diff = records.iter().map(|r| (x(&r["stateKey"]), Some(x(&r["valueBytes"])))).collect();
            st.apply(&d).unwrap();
            if s(&v["name"]).contains("a wallet born from a P-256 key") {
                let w: [u8; 20] = x(&v["wallet"]).try_into().map_err(|_| "a 20-byte wallet")?;
                money::credit_unbound(&mut st, &w, &r.currency_asset, FUND, n(&v["block"]["height"]))
                    .map_err(|e| format!("{e:?}"))?;
            }
            st
        }
        false => state_of(&v["preState"]["records"]),
    };
    if !v["preState"]["appStateRoot"].is_null() && root(&st) != s(&v["preState"]["appStateRoot"]) {
        return Err("the preState's root".into());
    }
    let params = Params { epochs: clock(f, &r), ..Params::new(r.clone()) };
    let block = Block { height: n(&v["block"]["height"]), time_ms: n(&v["block"]["timeMs"]) };
    // A signed grant's anchor, the reference's fixture.
    let mix_key = match (v["body"]["case"].as_u64(), v["body"]["anchorEpoch"].as_u64()) {
        (Some(1), Some(e)) => {
            if x(&v["body"]["anchorMix"]) != mix_of(e).to_vec() {
                return Err(format!("the anchor's mix isn't the fixture's for epoch {e}"));
            }
            let k = keys::randao_mix(e);
            typed::put(&mut st, &k, &RandaoMix { mix: mix_of(e) }).unwrap();
            Some(k)
        }
        _ => None,
    };
    let raw = x(&v["signedTx"]);
    if raw.len() as u64 != n(&v["txBytes"]) {
        return Err("txBytes".into());
    }
    let want = Reject { code: code(&v["code"]), detail: n(&v["detail"]) as u32 };
    let at = stage(v);
    let admission_part = at == Some(9) && v["part"].as_str() == Some("signers");
    let want_changed = changed(v);
    let stateless = envelope::admit(&raw, &r);
    match (&stateless, at) {
        (Err(got), Some(step)) if step <= 6 => {
            return match *got == want && want_changed.is_empty() {
                true => Ok(()),
                false => Err(format!("refused at steps 1 to 6 with {got}, the file's step {step} {want}")),
            };
        }
        (Ok(_), Some(step)) if step <= 6 => return Err(format!("steps 1 to 6 pass it, the file's step {step}")),
        (Err(got), _) => return Err(format!("refused at steps 1 to 6 with {got}, the file's {}", s(&v["stage"]))),
        (Ok(_), _) => {}
    }
    let (a, signers) = match tx::admit_signed_at(&st, &raw, &r, &block, &Native) {
        Ok(ok) => ok,
        Err(Fail::Rule(got)) => {
            if !(matches!(at, Some(7 | 8)) || admission_part) || got != want || !want_changed.is_empty() {
                return Err(format!("refused at steps 7 to 9 with {got}, the file's {} {want}", s(&v["stage"])));
            }
            return Ok(());
        }
        Err(Fail::Stop(e)) => return Err(format!("stopped: {e:?}")),
    };
    if matches!(at, Some(step) if step <= 8) || admission_part {
        return Err(format!("admitted, the file's {} {want}", s(&v["stage"])));
    }
    let ours = least(&st, &a, &r)?;
    if !v["leastMaxWork"].is_null() && ours != n(&v["leastMaxWork"]) {
        return Err(format!("leastMaxWork {ours}, the file's {}", v["leastMaxWork"]));
    }
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    let fee_rules = FeeRules::v1();
    let fees = BlockFees {
        fee_rules: &fee_rules,
        base_fees: BASE_FEES.to_vec(),
        ru_so_far: v["ruSoFarInBlock"].as_u64().unwrap_or(0),
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    let step = FeeStep::new(&fees, signers.fee_allowance, &r);
    let ex = match tx::execute_charged(&st, &env, &a, &signers.cosigners, &step).map_err(|e| format!("{e:?}"))? {
        TxOutcome::Inadmissible(got) => {
            return match at == Some(9) && got == want && want_changed.is_empty() {
                true => Ok(()),
                false => Err(format!("inadmissible at step 9 with {got}, the file's {} {want}", s(&v["stage"]))),
            };
        }
        TxOutcome::Executed(ex) => ex,
    };
    if at.is_some() {
        return Err(format!("executed, the file's {} {want}", s(&v["stage"])));
    }
    let sig_work = work::signatures_work(&a.tx.signatures).ok_or("no sigWork")?;
    let mut got = vec![
        ("code", u128::from(ex.code), u128::from(want.code)),
        ("detail", u128::from(ex.detail), u128::from(want.detail)),
        ("opWork", u128::from(ex.op_work), amount(&v["opWork"])),
        ("sigWork", u128::from(sig_work), amount(&v["sigWork"])),
        ("envelopeStateBytes", u128::from(ex.envelope_bytes), amount(&v["envelopeStateBytes"])),
        ("newStateBytes", u128::from(ex.envelope_bytes + ex.handler_bytes), amount(&v["newStateBytes"])),
        ("ruUsed", u128::from(ex.ru_used), amount(&v["ruUsed"])),
    ];
    if !v["fee"].is_null() {
        let charge = ex.fee.ok_or("no fee step ran")?;
        got.push(("the fee's reserve", charge.charge + charge.refund, amount(&v["fee"]["reserve"])));
        got.push(("the fee's charge", charge.charge, amount(&v["fee"]["charge"])));
        got.push(("the fee's refund", charge.refund, amount(&v["fee"]["refund"])));
    }
    for (what, ours, want) in got {
        if ours != want {
            return Err(format!("{what} {ours}, the file's {want}"));
        }
    }
    let mut ours = Diff::new();
    for (k, val) in &ex.diff {
        if st.get(k).map_err(|e| format!("{e:?}"))? != *val {
            ours.insert(k.clone(), val.clone());
        }
    }
    if ours != want_changed {
        let keys: std::collections::BTreeSet<&Vec<u8>> = ours.keys().chain(want_changed.keys()).collect();
        let k = keys.into_iter().find(|k| ours.get(*k) != want_changed.get(*k)).unwrap();
        return Err(format!("record {} differs", hex(k)));
    }
    st.apply(&ex.diff).unwrap();
    if let Some(k) = mix_key {
        st.apply(&[(k, None)].into_iter().collect()).unwrap();
    }
    match v["appStateRoot"].is_null() || root(&st) == s(&v["appStateRoot"]) {
        true => Ok(()),
        false => Err(format!("the root after it {}, the file's {}", root(&st), s(&v["appStateRoot"]))),
    }
}

/// The crafted signed SERVING_GRANT that A's policy refuses, posted by C:
/// handler 0x1004 naming field 1 at 26,200 of opWork, GRANT_START and the
/// anchor's read, the policy read free, under rule versions 10 and 11.
#[test]
fn the_signed_form_refused_for_an_account_with_a_policy() {
    let f = file();
    let v = f["crafted"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| code(&c["code"]) == codes::NOT_AUTHORIZED_FOR_OBJECT && code(&c["opType"]) == 0x1009)
        .expect("the crafted policy refusal");
    assert_eq!((n(&v["detail"]), n(&v["opWork"])), (1 << 16, 26_200));
    let end = State::new();
    for version in [10, 11] {
        if let Err(e) = replay(&f, v, version, &end, None) {
            panic!("rule version {version}: {e}");
        }
    }
}

/// Every case of `ruleVersion12` and `sponsored`, each under the rule set
/// in force at its block.
#[test]
fn rule_version_12s_and_the_sponsored_cases() {
    let f = file();
    let cases: Vec<&Json> =
        f["ruleVersion12"].as_array().unwrap().iter().chain(f["sponsored"].as_array().unwrap()).collect();
    assert_eq!(cases.len(), 19);
    let end = end_state(&f);
    // K5's key address: the wallet born from it, as its vectors name it.
    let k5: Vec<[u8; 20]> = cases
        .iter()
        .filter(|v| s(&v["name"]).contains("a wallet born from a P-256 key"))
        .map(|v| x(&v["wallet"]).try_into().unwrap())
        .collect();
    assert!(!k5.is_empty() && k5.iter().all(|w| *w == k5[0]), "one wallet born from K5");
    let mut failed = Vec::new();
    for v in cases {
        let version = n(&v["block"]["ruleVersion"]) as u32;
        if let Err(e) = replay(&f, v, version, &end, Some(k5[0])) {
            failed.push(format!("{}: {e}", s(&v["name"])));
        }
    }
    assert!(failed.is_empty(), "{} differ:\n{}", failed.len(), failed.join("\n"));
}
