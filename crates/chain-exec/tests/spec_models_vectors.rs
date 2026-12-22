//! Replay `crates/chain-tx/vectors/spec/vectors-models.json` through the
//! pipeline under the model
//! list's rule set on the file's network (`Rules::ai_models_preview_at`,
//! rule version 12 in force): every step of its sequence by name, each on
//! the state the ones before it leave; the nine crafted, each from its own
//! `preState`; and the earlier rule versions' answers.
//!
//! **A transaction step** is held to its stage, code and detail: steps 1
//! to 6 from its bytes alone (`envelope::admit`), which pass any other;
//! steps 7 and 8, and the part of step 9 the file calls `signers` (1.29's
//! signer resolution: members, helpers, the class's rule, the safety
//! lanes, a tip, a lock), from `tx::admit_signed_at`; step 9's other parts
//! (the nonce, the fee and 1.29's daily fee allowance, the work bound, the
//! block's budget) and the handler from `tx::execute_charged`, with section
//! 6's fee at the file's floors, the block's RU so far, and the allowance
//! counted where admission says the signers make it count
//! (`Signers::fee_allowance`), as a block counts it. From step 9 on, its bound and the least maxWork that
//! can't run out; at the handler, opWork, sigWork, the envelope's and the
//! handler's new state bytes and their sum, ruUsed, and the fee's reserve,
//! charge and refund. **Every step**, refused or not, is held to the
//! records it changed, byte for byte both ways, and to `appStateRoot`, the
//! root of the whole state after it. A setup step applies its records and
//! checks the root: an identity made and joined through the reference's
//! handlers, two passkey wallets funded, and for 1.29's steps a wallet W
//! with a policy, W locked and unlocked, W's day of fee allowance spent,
//! and a wallet W2 whose policy lists both addresses of one P-256 key.
//! After the last, the state holds the file's `finalN` records under its
//! `finalAppStateRoot`.
//!
//! **The sponsor steps** (`SPONSOR_STEPS`): the seven steps of fee modes
//! 1 and 2 (1.34's fee sponsors) replay as any other, under rule version
//! 11's sponsors (`Rules::ai_models_preview` goes over
//! `Rules::ai_sponsors_preview`): each refused at step 5 for its own rule,
//! as the file's step is, and changing nothing.
//!
//! **The properties block** gives no transaction's bytes, only how 160
//! drawn transactions came out and the root they leave. The test draws
//! them as the reference does (`prop_word`: keccak256 of a counter, read
//! as an integer by divmod), on its three wallets and seven bodies, runs
//! each through the same pipeline, and holds the outcomes, the number of
//! entries, the final root and the number of records to the file's.

use std::collections::BTreeMap;

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Nonce};
use chain_exec::{money, tx, Block, EntryOrdinal, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, family, family_of};
use chain_state::state::{Diff, StateView};
use chain_state::State;
use chain_tx::ai_models::{self as am, kind, license_class, ModelRegister, ModelWithdraw};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, Admitted, SignedTx};
use chain_tx::hash::{address_word, hex, keccak256, unhex, word_address, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::work;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

fn file() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-models.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn x(v: &Json) -> Vec<u8> {
    unhex(s(v)).unwrap_or_else(|| panic!("not hex: {v}"))
}

fn n(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

fn code(v: &Json) -> u16 {
    u16::from_str_radix(s(v).trim_start_matches("0x"), 16).unwrap_or_else(|_| panic!("not a code: {v}"))
}

/// An amount the file writes as a number, or as a decimal string.
fn amount(v: &Json) -> u128 {
    v.as_u64().map(u128::from).or_else(|| v.as_str().and_then(|t| t.parse().ok())).unwrap()
}

/// The steps of fee modes 1 and 2 (1.34's fee sponsors), which replay as
/// any other under rule version 11's sponsors.
const SPONSOR_STEPS: [&str; 7] = [
    "fee mode 1 with no sponsorRef",
    "fee mode 2 with no sponsorRef",
    "fee mode 2 naming the signer's own address as sponsor",
    "fee mode 2 with no sponsor's entry",
    "fee mode 2 with a co-signer in place of the sponsor's entry",
    "fee mode 2 with a second sponsor's entry after the sponsor's: an entry from entry 2 is a co-signer, role 2, 0x010F, \
     item 3",
    "fee mode 2: the sponsor's entry, a co-signer at entry 2, then an entry 3 of role 1: 0x010F, item 4",
];

/// The fee floors the file's fees are at (rule version 5's): 1.6e12 a
/// byte, 1.6e10 an RU.
const BASE_FEES: [(u8, u128); 2] = [(1, 1_600_000_000_000), (2, 16_000_000_000)];

/// The model list's rule set at rule version 12 on the file's network.
fn rules(f: &Json) -> Rules {
    assert_eq!(n(&f["ruleVersion"]), 12);
    Rules::ai_models_preview_at(x(&f["networkId"]).try_into().unwrap(), 12)
}

/// A state holding exactly `records` (`stateKey`, `valueBytes`).
fn state_of(records: &Json) -> State {
    let mut st = State::new();
    let d: Diff = records.as_array().unwrap().iter().map(|r| (x(&r["stateKey"]), Some(x(&r["valueBytes"])))).collect();
    st.apply(&d).unwrap();
    st
}

/// A step's `changed`: each record's bytes after it, `None` for one it
/// deleted.
fn changed(v: &Json) -> Diff {
    let list = v["changed"].as_array().cloned().unwrap_or_default();
    list.iter()
        .map(|r| (x(&r["stateKey"]), if r["valueBytes"].is_null() { None } else { Some(x(&r["valueBytes"])) }))
        .collect()
}

/// Of `diff`, the writes that change `st`.
fn changes(st: &State, diff: &Diff) -> Result<Diff, String> {
    let mut out = Diff::new();
    for (k, v) in diff {
        if st.get(k).map_err(|e| format!("{e:?}"))? != *v {
            out.insert(k.clone(), v.clone());
        }
    }
    Ok(out)
}

/// Where `ours` and `want` first differ, by key.
fn first_difference(ours: &Diff, want: &Diff) -> Option<String> {
    let keys: std::collections::BTreeSet<&Vec<u8>> = ours.keys().chain(want.keys()).collect();
    keys.into_iter().find(|k| ours.get(*k) != want.get(*k)).map(|k| {
        let show = |v: Option<&Option<Vec<u8>>>| match v {
            None => "unchanged".to_string(),
            Some(None) => "deleted".to_string(),
            Some(Some(b)) => hex(b),
        };
        format!("record {}: ours {}, the file's {}", hex(k), show(ours.get(k)), show(want.get(k)))
    })
}

fn root(st: &State) -> String {
    hex(&st.roots().0)
}

/// A step's stage: `Some(n)` for "step n", `None` for "handler".
fn stage(v: &Json) -> Option<u64> {
    match s(&v["stage"]) {
        "handler" => None,
        t => Some(t.strip_prefix("step ").and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("a stage: {t}"))),
    }
}

/// Step 9's bound for `a`: admission's, a signing wallet's policy read at
/// its most where it has a policy (1.29, as `tx` counts it), and a
/// sponsored transaction's sponsorWork and sponsorState (1.34,
/// `fees::sponsor::bound`).
fn bound(st: &State, a: &Admitted, r: &Rules) -> Result<(u64, u64), String> {
    let wallet = word_address(&a.tx.header.key_id).ok_or("a keyId that is no address word")?;
    let policy = chain_exec::wallet::record_bytes(st, &wallet).map_err(|e| format!("{e:?}"))?.is_some();
    let read = if policy { chain_tx::wallet_rules::WALLET_POLICY_READ_MAX } else { 0 };
    let read = read + chain_exec::fees::sponsor::bound(a.tx.header.fee_mode, r);
    let b = work::admission_bound(&a.op, &a.tx.signatures, r, false).ok_or("no work bound")? + read;
    let least = work::ai_models::least_max_work(&a.op, &a.tx.signatures, r).ok_or("no least maxWork")? + read;
    Ok((b, least))
}

/// Step 9's figures against the step's, where it gives them.
fn check_bound(st: &State, a: &Admitted, r: &Rules, v: &Json) -> Result<(), String> {
    let (b, least) = bound(st, a, r)?;
    for (name, ours) in [("step9Bound", b), ("leastMaxWork", least)] {
        if !v[name].is_null() && ours != n(&v[name]) {
            return Err(format!("{name} {ours}, the file's {}", v[name]));
        }
    }
    Ok(())
}

/// Runs transaction step `v` on `st` and applies what it changed; an
/// error names the first difference from `v`. The root is the caller's.
fn replay(st: &mut State, r: &Rules, v: &Json) -> Result<(), String> {
    let raw = x(&v["signedTx"]);
    let block = Block { height: n(&v["block"]["height"]), time_ms: n(&v["block"]["timeMs"]) };
    let want_code = Reject { code: code(&v["code"]), detail: n(&v["detail"]) as u32 };
    let at = stage(v);
    // Step 9's signer resolution runs last in admission; its other parts
    // in execution.
    let signers_part = at == Some(9) && v["part"].as_str() == Some("signers");
    let want_changed = changed(v);
    // Steps 1 to 6 judge the bytes alone.
    let stateless = envelope::admit(&raw, r);
    match (&stateless, at) {
        (Err(got), Some(step)) if step <= 6 => {
            return match *got == want_code && want_changed.is_empty() {
                true => Ok(()),
                false => Err(format!("refused at steps 1 to 6 with {got}, the file's step {step} {want_code}")),
            };
        }
        (Ok(_), Some(step)) if step <= 6 => return Err(format!("steps 1 to 6 pass it, the file's step {step}")),
        (Err(got), _) => return Err(format!("refused at steps 1 to 6 with {got}, the file's {}", s(&v["stage"]))),
        (Ok(_), _) => {}
    }
    let (a, signers) = match tx::admit_signed_at(&*st, &raw, r, &block, &Native) {
        Ok(ok) => ok,
        Err(Fail::Rule(got)) => {
            if !(matches!(at, Some(7 | 8)) || signers_part) || got != want_code || !want_changed.is_empty() {
                return Err(format!("refused at steps 7 to 9 with {got}, the file's {} {want_code}", s(&v["stage"])));
            }
            if signers_part {
                check_bound(st, stateless.as_ref().unwrap(), r, v)?;
            }
            return Ok(());
        }
        Err(Fail::Stop(e)) => return Err(format!("stopped: {e:?}")),
    };
    if matches!(at, Some(step) if step <= 8) || signers_part {
        return Err(format!("admitted, the file's {} {want_code}", s(&v["stage"])));
    }
    check_bound(st, &a, r, v)?;
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    let fee_rules = FeeRules::v1();
    let fees = BlockFees {
        fee_rules: &fee_rules,
        base_fees: BASE_FEES.to_vec(),
        ru_so_far: n(&v["ruSoFarInBlock"]),
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    let step = FeeStep::new(&fees, signers.fee_allowance, r);
    let out = tx::execute_charged(&*st, &env, &a, &signers.cosigners, &step).map_err(|e| format!("stopped: {e:?}"))?;
    let ex = match out {
        TxOutcome::Inadmissible(got) => {
            return match at == Some(9) && got == want_code && want_changed.is_empty() {
                true => Ok(()),
                false => Err(format!("inadmissible at step 9 with {got}, the file's {} {want_code}", s(&v["stage"]))),
            };
        }
        TxOutcome::Executed(ex) => ex,
    };
    if at.is_some() {
        return Err(format!("executed, the file's {} {want_code}", s(&v["stage"])));
    }
    let sig_work = work::signatures_work(&a.tx.signatures).ok_or("no sigWork")?;
    let charge = ex.fee.ok_or("no fee step ran")?;
    let got = [
        ("code", u128::from(ex.code), u128::from(want_code.code)),
        ("detail", u128::from(ex.detail), u128::from(want_code.detail)),
        ("opWork", u128::from(ex.op_work), amount(&v["opWork"])),
        ("sigWork", u128::from(sig_work), amount(&v["sigWork"])),
        ("envelopeStateBytes", u128::from(ex.envelope_bytes), amount(&v["envelopeStateBytes"])),
        ("handlerStateBytes", u128::from(ex.handler_bytes), amount(&v["handlerStateBytes"])),
        ("newStateBytes", u128::from(ex.envelope_bytes + ex.handler_bytes), amount(&v["newStateBytes"])),
        ("ruUsed", u128::from(ex.ru_used), amount(&v["ruUsed"])),
        ("the fee's reserve", charge.charge + charge.refund, amount(&v["fee"]["reserve"])),
        ("the fee's charge", charge.charge, amount(&v["fee"]["charge"])),
        ("the fee's refund", charge.refund, amount(&v["fee"]["refund"])),
    ];
    for (name, ours, want) in got {
        if ours != want {
            return Err(format!("{name} {ours}, the file's {want}"));
        }
    }
    let ours = changes(st, &ex.diff)?;
    if let Some(d) = first_difference(&ours, &want_changed) {
        return Err(d);
    }
    st.apply(&ex.diff).map_err(|e| format!("{e:?}"))?;
    Ok(())
}

/// Every step of the sequence by name, each on the state the ones before
/// it leave, from the file's start: its stage, code and detail, its
/// figures, the records it changed and the root after it, the seven fee
/// sponsor steps (`SPONSOR_STEPS`) among them.
#[test]
fn the_sequence_by_name() {
    let f = file();
    let r = rules(&f);
    let q = &f["sequence"];
    let mut st = state_of(&q["start"]["records"]);
    assert_eq!(root(&st), s(&q["start"]["appStateRoot"]), "the start's root");
    let steps = q["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 131);
    let names: std::collections::BTreeSet<&str> = steps.iter().map(|v| s(&v["name"])).collect();
    assert_eq!(names.len(), steps.len(), "every name once");
    assert!(SPONSOR_STEPS.iter().all(|n| names.contains(n)), "each sponsor step is the file's");
    let (mut ran, mut setups) = (0, 0);
    let mut failed: Vec<String> = Vec::new();
    for v in steps {
        let name = s(&v["name"]);
        let result = if v["kind"].as_str() == Some("setup") {
            setups += 1;
            st.apply(&changed(v)).map_err(|e| format!("{e:?}"))
        } else {
            ran += 1;
            replay(&mut st, &r, v)
        };
        if let Err(e) = result {
            failed.push(format!("{name}: {e}"));
        } else if root(&st) != s(&v["appStateRoot"]) {
            failed.push(format!("{name}: the root after it {}, the file's {}", root(&st), s(&v["appStateRoot"])));
        }
    }
    assert!(failed.is_empty(), "{} of {} steps differ:\n{}", failed.len(), steps.len(), failed.join("\n"));
    assert_eq!((ran, setups), (125, 6));
    assert_eq!(root(&st), s(&q["finalAppStateRoot"]), "the final root");
    assert_eq!(st.len().0, n(&q["finalN"]), "the final number of records");
}

/// The nine crafted, each from its own `preState`: the chain's first entry
/// at its largest as its signer's first transaction, its ruUsed the least
/// maxWork; the same at one RU less, which runs out at its last write; a
/// listing paid by an allowance (fee mode 1) and by a sponsor's approval
/// (fee mode 2), its signer holding nothing; an allowance whose beneficiary
/// is an identity, which never pays for the list's principal-zero
/// operations (0x0308); the default policy's phone alone drawing on an
/// allowance that doesn't pay failures, its wallet holding everydayReserve
/// past the worst charge (it lands) and one short of it (0x0217); the
/// phone alone with a tip, drawing on an allowance that doesn't exist: 1.9's
/// tip rule at signer resolution, before the sponsor part (0x0213 naming
/// header field 15); and seventeen entries, refused as the list is decoded
/// (0x010F).
#[test]
fn the_crafted_by_name() {
    let f = file();
    let r = rules(&f);
    let crafted = f["crafted"].as_array().unwrap();
    assert_eq!(crafted.len(), 9);
    for v in crafted {
        let name = s(&v["name"]);
        let mut st = state_of(&v["preState"]["records"]);
        assert_eq!(root(&st), s(&v["preState"]["appStateRoot"]), "{name}: the preState's root");
        if let Err(e) = replay(&mut st, &r, v) {
            panic!("{name}: {e}");
        }
        assert_eq!(root(&st), s(&v["appStateRoot"]), "{name}: the root after it");
    }
}

/// Steps 1 to 8 of the two and of 0x1003 under each rule version of the
/// file's schedule, on an empty state: before rule version 12, the AI
/// row's rule set at that version (rule version 1's own at 1) refuses the
/// two at step 1, 0x0107, as every rule set without the list does; at 12
/// both pass through step 8; 0x1003, which no text defines, fails step 1
/// with 0x0106 under all.
#[test]
fn the_earlier_rule_versions_answers() {
    let f = file();
    let nid: B32 = x(&f["networkId"]).try_into().unwrap();
    let rows = f["earlierRuleVersions"].as_array().unwrap();
    assert_eq!(rows.iter().map(|w| n(&w["ruleVersion"]) as u32).collect::<Vec<_>>(), (1..=12).collect::<Vec<_>>());
    let st = State::new();
    for w in rows {
        let v = n(&w["ruleVersion"]) as u32;
        let r = match v {
            1 => Rules::v1(nid),
            12 => rules(&f),
            _ => Rules::ai_preview_at(nid, v),
        };
        let block = Block { height: 1, time_ms: n(&w["atMs"]) };
        for a in w["answers"].as_array().unwrap() {
            let raw = x(&a["signedTx"]);
            let got = tx::admit_signed_at(&st, &raw, &r, &block, &Native).err();
            let want = match s(&a["step"]) {
                "through step 8" => None,
                "step 1" => Some(Reject { code: code(&a["code"]), detail: n(&a["detail"]) as u32 }),
                t => panic!("a step: {t}"),
            };
            let got = got.map(|e| match e {
                Fail::Rule(r) => r,
                Fail::Stop(e) => panic!("stopped: {e:?}"),
            });
            assert_eq!(got, want, "rule version {v}, {}", s(&a["opType"]));
            if want.is_some() {
                assert_eq!(envelope::admit(&raw, &r).err(), want, "rule version {v}: step 1 from the bytes alone");
            }
        }
    }
}

fn sha256(b: &[u8]) -> B32 {
    Sha256::digest(b).into()
}

/// The reference's wallet `label`: its secret keccak256("P61 model list
/// wallet " || label), below the curve's order.
fn wallet(label: &str) -> Wallet {
    Wallet::from_seed(format!("P61 model list wallet {label}").as_bytes())
}

/// The reference's `model_body(label)`: a text model llama.cpp runs,
/// Apache-2.0, its manifest's and files' IDs and root from `label`.
fn model_body(label: &str) -> ModelRegister {
    let sha = sha256(format!("{{\"schema\":\"6529.ai.manifest.v2\",\"name\":\"{label}\"}}").as_bytes());
    let files = sha256(format!("P61 model list files {label}").as_bytes());
    ModelRegister {
        kind: kind::MODEL,
        inputs: 0x01,
        outputs: 0x0001,
        files_cid: [&[0x01, 0x70, 0x12, 0x20][..], &files].concat(),
        cid_profile: 2,
        files_root: sha256(format!("P61 model list list root {label}").as_bytes()),
        total_bytes: 4_683_073_536,
        license_id: 1,
        license_class: license_class::PERMISSIVE,
        conditions: 0x0001,
        engines: 0x0001,
        manifest_cid: [&[0x01, 0x55, 0x12, 0x20][..], &sha].concat(),
        manifest_sha256: sha,
        base_model_id: ZERO32,
        relation: 0,
        audit_ref: vec![],
    }
}

/// The reference's `prop_bodies`: seven bodies, three on a base of an
/// earlier one.
fn prop_bodies() -> Vec<ModelRegister> {
    let id = |b: &ModelRegister| am::model_id(b).unwrap();
    let m1 = model_body("P-M1");
    let m2 = ModelRegister { license_class: 3, conditions: 0x0021, ..model_body("P-M2") };
    let u1 = ModelRegister {
        files_cid: vec![],
        cid_profile: 0,
        files_root: ZERO32,
        total_bytes: 0,
        license_id: 0,
        license_class: license_class::CLOSED,
        conditions: 0,
        engines: am::ENGINES_UPSTREAM,
        ..model_body("P-U1")
    };
    let g1 = ModelRegister { kind: kind::AGENT_IMAGE, inputs: 0, outputs: 0, engines: 0, ..model_body("P-G1") };
    let q = ModelRegister { base_model_id: id(&m1), relation: 1, ..model_body("P-M1-Q") };
    let ft = ModelRegister {
        base_model_id: id(&m2),
        relation: 3,
        license_class: 3,
        conditions: 0x0021,
        ..model_body("P-M2-FT")
    };
    let d = ModelRegister { base_model_id: id(&q), relation: 4, ..model_body("P-M1-Q-D") };
    vec![m1, m2, u1, g1, q, ft, d]
}

/// `x`, a 256-bit integer as four words, most significant first, divided
/// by `k` in place; the remainder (the reference's `divmod`).
fn divmod(x: &mut [u64; 4], k: u64) -> u64 {
    let mut rem: u128 = 0;
    for limb in x.iter_mut() {
        let cur = (rem << 64) | u128::from(*limb);
        *limb = (cur / u128::from(k)) as u64;
        rem = cur % u128::from(k);
    }
    rem as u64
}

/// Draw `i`: keccak256("P61 model list property " || uint32 i), as an
/// integer.
fn prop_word(i: u32) -> [u64; 4] {
    let h = keccak256(&[&b"P61 model list property "[..], &i.to_be_bytes()].concat());
    std::array::from_fn(|j| u64::from_be_bytes(h[8 * j..8 * j + 8].try_into().unwrap()))
}

/// How one transaction came out, as the file's `outcomes` name it: the
/// handler's code, or the step that refused it and its code.
fn outcome(st: &mut State, r: &Rules, raw: &[u8], block: Block) -> String {
    let refused = |step: &str, c: u16| format!("{step} 0x{c:04X}");
    if let Err(e) = SignedTx::decode_admitted(raw, r) {
        return refused("step 1", e.code);
    }
    // The header and the signature list are well formed here, so steps 3
    // to 5 pass: a refusal after decoding is the size's or step 6's.
    if let Err(e) = envelope::admit(raw, r) {
        return refused(if e.code == codes::OVERSIZE { "step 2" } else { "step 6" }, e.code);
    }
    let (a, signers) = match tx::admit_signed_at(&*st, raw, r, &block, &Native) {
        Ok(ok) => ok,
        Err(Fail::Rule(e)) => return refused("steps 7 to 9 in admission", e.code),
        Err(Fail::Stop(e)) => panic!("stopped: {e:?}"),
    };
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    let fee_rules = FeeRules::v1();
    let fees = BlockFees {
        fee_rules: &fee_rules,
        base_fees: BASE_FEES.to_vec(),
        ru_so_far: 0,
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    let step = FeeStep::new(&fees, signers.fee_allowance, r);
    match tx::execute_charged(&*st, &env, &a, &signers.cosigners, &step).unwrap() {
        TxOutcome::Inadmissible(e) => refused("step 9", e.code),
        TxOutcome::Executed(ex) => {
            st.apply(&ex.diff).unwrap();
            refused("handler", ex.code)
        }
    }
}

/// The properties block, drawn and run as the reference does: three
/// wallets, P1 to P3, each funded with 10 at height 20,000, its ADDRESS
/// number assigned; then 160 transactions, one a slot from 03:00 on rule
/// version 12's day, each drawing its signer, its body, the operation (a
/// withdrawal one time in three) and a fault (one of eight, one draw in
/// two), signed at the least maxWork that can't run out. Their outcomes,
/// the entries, the final root and the number of records are the file's.
#[test]
fn the_properties_drawn_and_run() {
    let f = file();
    let r = rules(&f);
    let p = &f["properties"];
    assert_eq!(wallet("A").address().to_vec(), x(&f["signers"]["A"]["address"]), "the reference's wallets");
    let rv12 = f["schedule"].as_array().unwrap().iter().find(|e| n(&e["ruleVersion"]) == 12).unwrap();
    let (mut now, mut height) = (n(&rv12["activationTimeMs"]) + 3 * 3_600_000, 20_000u64);
    let ops = &f["prices"]["operations"];
    let least = |op: &Op| match op {
        Op::ModelRegister(_) => n(&ops["MODEL_REGISTER"]["leastMaxWorkThatCantRunOut"]),
        _ => n(&ops["MODEL_WITHDRAW"]["leastMaxWorkThatCantRunOut"]),
    };
    let labels = ["P1", "P2", "P3"];
    let mut st = State::new();
    for l in labels {
        money::credit_unbound(&mut st, &wallet(l).address(), &r.currency_asset, 10 * 10u128.pow(18), height).unwrap();
    }
    let bodies = prop_bodies();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for i in 0..n(&p["transactions"]) as u32 {
        let mut x = prop_word(i);
        let signer = wallet(labels[divmod(&mut x, 3) as usize]);
        let mut body = bodies[divmod(&mut x, bodies.len() as u64) as usize].clone();
        let withdraw = divmod(&mut x, 3) == 0;
        let fault = divmod(&mut x, 16);
        let op = if withdraw {
            let id = am::model_id(&body).unwrap();
            Op::ModelWithdraw(ModelWithdraw { model_id: if fault == 0 { ZERO32 } else { id } })
        } else {
            match fault {
                0 => body.kind = 3,
                1 => body.inputs |= 0x10,
                2 => {
                    body.files_cid.pop();
                    if body.files_cid.is_empty() {
                        body.files_cid = vec![0x01];
                    }
                }
                3 => body.cid_profile = 3,
                4 => body.license_id = 6,
                5 => body.conditions |= 0x8000,
                6 => body.manifest_cid[1] = 0x70,
                7 => body.relation = 6,
                _ => {}
            }
            Op::ModelRegister(Box::new(body))
        };
        now += 30_000;
        height += 1;
        let key_id = address_word(&signer.address());
        let nonce = typed::get::<Nonce, _>(&st, &keys::nonce(&ZERO32, &key_id, 0)).unwrap().next;
        let header = TxHeader {
            rule_version: 12,
            principal: ZERO32,
            key_type: 1,
            key_id,
            nonce,
            not_before: now - 600_000,
            expires_at: now + 3_000_000,
            fee_mode: 3,
            max_fee: 10u128.pow(17),
            max_work: least(&op),
            ..TxHeader::default()
        };
        let mut t = SignedTx {
            network_id: r.network_id,
            header,
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![],
        };
        let id = t.tx_id().unwrap();
        t.signatures = vec![signer.entry(&id)];
        let got = outcome(&mut st, &r, &t.encode().unwrap(), Block { height, time_ms: now });
        *counts.entry(got).or_insert(0) += 1;
    }
    let want: BTreeMap<String, u64> =
        p["outcomes"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), n(v))).collect();
    assert_eq!(counts, want, "the outcomes");
    let entries = st.entries().unwrap().into_iter().filter(|(k, _)| family_of(k) == Some(family::MODEL_ENTRY)).count();
    assert_eq!(entries as u64, n(&p["entries"]), "the entries");
    assert_eq!(root(&st), s(&p["finalAppStateRoot"]), "the final root");
    assert_eq!(st.len().0, n(&p["finalN"]), "the final number of records");
}

/// The file's own count of what its sequence and crafted cover agrees
/// with ours by stage (`crossCheck6529Ai` names 6529 AI's part A, which
/// chain-tx's tests/ai_models_vectors.rs replays on its own).
#[test]
fn the_sequence_stages() {
    let f = file();
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    for v in f["sequence"]["steps"].as_array().unwrap().iter().filter(|v| v["kind"].is_null()) {
        *by.entry(s(&v["stage"]).to_string()).or_insert(0) += 1;
    }
    assert_eq!(by.values().sum::<usize>(), 125);
    assert!(by.contains_key("handler") && by.contains_key("step 9") && by.contains_key("step 5"));
}
