//! 6529 AI's stage 1 vectors for its paid channels (docs/chain-stage1.md at
//! draft A; P61 "6529 AI's paid channels: rule version 15"), replayed
//! through the pipeline: chain-tx's `vectors/ai/chain-stage1-vectors.json`
//! (the fixture manifest). 77 in sequence, each on the state the ones before it
//! leave from the file's `initialState`, which after the last holds the
//! file's `finalState`; then the 12 crafted, each from its own state. Then
//! P61's own file for them, which replays the same through the reference
//! and adds the specification's own cases.
//!
//! **The rule set** is `Rules::ai_channels_preview` on the file's network:
//! the table's rows through rule version 15, which opens the channels, and
//! `minTxRuleVersion` the file's stand-in, 8
//! (`ai_channels::VECTORS_MIN_TX_RULE_VERSION`), where the chain's stays 1,
//! so a header of rule version 7 fails step 4 as the file has it. A vector
//! that names `ruleVersionInForce` 14 runs under the same rule set at rule
//! version 14 with the table's row 14 definition, which runs no channel
//! operation, so step 1 refuses one.
//!
//! **The steps.** Each transaction is held to the step, code and detail it
//! names: steps 1 to 6 from the bytes alone (`envelope::admit`), each
//! refusal at the step whose check gives it (`stateless_step`); step 8
//! from the signatures alone; step 7 and step 9's signer part from
//! `tx::admit_signed_at`; step 9's other checks and the handler from
//! `tx::execute_charged`, with section 6's fee at the file's floors. One
//! that reaches step 8 has each `preState` record as our state holds it.
//!
//! **The figures.** Each envelope's txId, size, header and body hashes,
//! domain separator and header CE (`the_envelopes_are_the_files`). For one
//! that reaches step 9, its bound and least `maxWork` against
//! `work::admission_bound` and `work::ai_channels::least_max_work` (the
//! model list's `step9Bound`); for one step 9 refuses, its `stepNine`: the
//! bound, its maxWork, the nonce our state expects, and the payer's
//! balance, reserve and worst. For an executed one `opWork`, `sigWork`,
//! `newStateBytes`, `envelopeStateBytes`, `ruUsed`, the fee's charge,
//! reserve, refund and worst, the payer's balance before and after and
//! FEE_POOL's after (`feePoolAfter`: with no tip every charge joins it
//! whole); its writes byte for byte, each against the record before it,
//! the payer's own Balance as the file gives it, after the fee's
//! reservation, so ours is that and the refund; its queued items as
//! `queuePushes` names them, each at the bucket and seq P61's entry gives
//! it (`with_slots`); and no write outside them but the envelope's,
//! the fee's and the queue's. The 17 `estimates` are vectors' figures.
//!
//! **The settle items** run from our queue at the item's bucket and seq,
//! which must hold the file's item, through `items::run_item_at` at the
//! vector's block; their writes are the file's byte for byte, and their
//! price `price`.
//!
//! **The setup** vectors, PROVIDER_REGISTER and SERVING_GRANT, are 1.17's,
//! run by 6529 AI's main page's generator at its own figures, and replayed
//! through the real handlers too (`setup_shape`): each held to its code, its
//! writes, its `ruUsed`, its fee and its payer's balance before and after,
//! the figures it gives, and to P61's `opWork`, `sigWork` and state bytes
//! for it. MODEL_REGISTER and MODEL_WITHDRAW are replayed as the channels
//! are.
//!
//! **Departures** (`DEPARTURES`): the crafted wallet with a policy, which
//! the file refuses at step 9 for want of a class, is held to the
//! specification's expectation for it, `POLICY_WALLET_WANT`, which P61's
//! file gives too, with step 9's bound and least maxWork for it.
//!
//! **P61's file** (`p61`): chain-tx's `vectors/spec/vectors-channels.json`,
//! the reference's, which its vectors_channels.py writes. Its 77 and
//! 12 entries are the reference's outcomes for 6529 AI's vectors, each held
//! to that vector (`summary_matches`): name, block, stage, code, detail,
//! txId, work figures, fee, writes and queued items, so the replay above
//! holds ours to P61's as well; with its counts of outcomes and final
//! records. Then the specification's own cases:
//!
//! - `underRuleVersion14`: every channel transaction of the file under rule
//!   versions 10, 11, 12 and 14, refused 0x0107 at step 1, 296 in all.
//! - `keyRules`: 3.2 [15]'s five rules, each at its edge and one past it,
//!   against `Rules::faults`.
//! - `edges`: the rules 6529 AI's file doesn't reach, from P61's signed
//!   bytes, each on the sequence's state before its first claim at that
//!   claim's block, held to its stage, code and detail. The file doesn't
//!   carry the wallets' AccountPolicy records its policy cases run on;
//!   `with_policy` writes each as vectors_channels.py's `edge_policy` does,
//!   with the 10 of the currency it credits. Each of those is held to step
//!   9's bound and, run, to its `opWork`, `ruUsed` and fee, and is refused
//!   one RU below the bound and admitted at it, re-signed with the file's
//!   published keys. The FEE_SPONSOR_SET pair is step 6's rule for a body
//!   the file names but doesn't carry, built as the reference builds it.
//!
//! **Not compared**, each for its reason: the setup vectors' `leastMaxWork`,
//! a client figure for 1.17's operations, which this crate's work module
//! gives for the channels and the model list alone; P61's `prices` table,
//! whose bounds and least maxWork the replayed vectors cover; a
//! `stepNine`'s `payerBalance`, `reserve` and `worst` where 6529 AI's
//! generator refused before the fee's reservation and wrote 0 (a nonce one
//! ahead, the wallet with a policy); and the envelopes of the two 66-byte
//! signatures, which no decoder reads, refused at step 1.

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::fees::{BlockFees, Fee, FeeRules, FeeStep, TxTerms};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Balance, Nonce};
use chain_exec::wallet::WalletRecord;
use chain_exec::{items, tx, Block, EntryOrdinal, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, family, family_of, HolderKind};
use chain_state::queue::{self, Item};
use chain_state::records;
use chain_state::state::{Diff, StateScan, StateView};
use chain_state::State;
use chain_tx::ai_channels as ac;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, SignedTx, WalletPolicy};
use chain_tx::hash::{hex, keccak256, unhex, word_address, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::rules::Rules;
use chain_tx::schema::{Reader, Value};
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::sponsor::{self, member, FeeSponsorSet};
use chain_tx::testing::Wallet;
use chain_tx::wallet_rules as wr;
use chain_tx::wave_ops::Member;
use chain_tx::work;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

const ONE: u128 = 1_000_000_000_000_000_000;
const DAY: u64 = 86_400_000;

fn file() -> Json {
    let path = format!("{}/../chain-tx/vectors/ai/chain-stage1-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// P61's file: the reference's vectors-channels.json (the fixture manifest).
fn p61() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-channels.json", env!("CARGO_MANIFEST_DIR"));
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

/// An amount the file writes as a decimal string.
fn amount(v: &Json) -> u128 {
    s(v).parse().unwrap_or_else(|_| panic!("not an amount: {v}"))
}

fn bytes(j: &Json) -> Option<Vec<u8>> {
    if j.is_null() {
        None
    } else {
        Some(x(j))
    }
}

fn code_of(v: &Json) -> u16 {
    u16::from_str_radix(s(v).trim_start_matches("0x"), 16).unwrap()
}

fn header(v: &Json) -> TxHeader {
    TxHeader::decode(&mut Reader::new(&x(&v["tx"]["ceHeader"]))).unwrap()
}

fn op_type(v: &Json) -> Option<u16> {
    v["opType"].as_str().map(|_| code_of(&v["opType"]))
}

fn is_channel(v: &Json) -> bool {
    op_type(v).is_some_and(|c| ac::OPS.contains(&c))
}

fn is_model(v: &Json) -> bool {
    op_type(v).is_some_and(|c| chain_tx::ai_models::OPS.contains(&c))
}

fn is_setup(v: &Json) -> bool {
    op_type(v).is_some_and(|c| chain_tx::ai::OPS.contains(&c))
}

fn is_settle(v: &Json) -> bool {
    !v["item"].is_null()
}

/// The fee floors the file's fees are at (rule version 5's): 1.6e12 a
/// byte, 1.6e10 an RU.
const BASE_FEES: [(u8, u128); 2] = [(1, 1_600_000_000_000), (2, 16_000_000_000)];

fn network(f: &Json) -> B32 {
    x(&f["networkId"]).try_into().unwrap()
}

/// The rule set a vector runs under: the channels' preview with the
/// file's stand-in minTxRuleVersion, or at a `ruleVersionInForce` before
/// the channels' row the table's row of that version, which runs none.
fn rules(f: &Json, v: &Json) -> Rules {
    assert_eq!(f["ruleVersion"]["minTxRuleVersion"].as_u64(), Some(u64::from(ac::VECTORS_MIN_TX_RULE_VERSION)));
    assert_eq!(f["ruleVersion"]["channels"].as_u64(), Some(u64::from(ac::RULE_VERSION)));
    let r = Rules { min_tx_rule_version: ac::VECTORS_MIN_TX_RULE_VERSION, ..Rules::ai_channels_preview(network(f)) };
    let Some(before) = v["ruleVersionInForce"].as_u64() else { return r };
    let version = u32::try_from(before).unwrap();
    assert!(version < ac::RULE_VERSION);
    let mut earlier = Rules { version, ..r };
    earlier.define(chain_tx::versions::definition(version).unwrap());
    assert!(ac::OPS.iter().all(|c| !earlier.runs(*c, 1)));
    earlier
}

fn currency(f: &Json) -> B32 {
    x(&f["assetId"]["currency"]).try_into().unwrap()
}

fn balance_key(f: &Json, w: &B32) -> Vec<u8> {
    keys::balance(HolderKind::Address, w, &currency(f))
}

fn balance_of(st: &State, f: &Json, w: &B32) -> u128 {
    typed::get::<Balance, _>(st, &balance_key(f, w)).unwrap().amount
}

/// A fresh state with the file's `initialState`: each signer's balance in
/// $fake6529.
fn genesis(f: &Json) -> State {
    let mut st = State::new();
    assert_eq!(s(&f["assetId"]["currency"]), hex(&chain_tx::ids::asset_fake6529()), "the file's currency");
    let d: Diff =
        f["initialState"].as_array().unwrap().iter().map(|r| (x(&r["stateKey"]), bytes(&r["valueBytes"]))).collect();
    st.apply(&d).unwrap();
    st
}

/// Why a vector is held to something other than the file's expectation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    /// A wallet with a policy: the specification gives the channels' three
    /// classes, so such a wallet is judged by its class, not refused for
    /// want of one (`POLICY_WALLET_WANT`).
    PolicyWallet,
}

const DEPARTURES: [(&str, Why); 1] =
    [("CHANNEL_OPEN refused: a wallet with a policy, signed by a member's key", Why::PolicyWallet)];

/// The specification's expectation for the crafted wallet with a policy
/// (P61 "6529 AI's paid channels: rule version 15", its vectors): the
/// file gives the three no class and refuses it 0x0212 naming no field;
/// P61's CHANNEL_OPEN is MONEY, which the member's key alone doesn't meet
/// by the minimal-set rule, so step 9 refuses it 0x0212 naming the
/// signature list, `0x200 << 16`.
const POLICY_WALLET_WANT: Option<(u64, Reject)> =
    Some((9, Reject { code: codes::SIGNER_THRESHOLD, detail: 0x200 << 16 }));

fn departure(v: &Json) -> Option<Why> {
    DEPARTURES.iter().find(|(n, _)| *n == s(&v["name"])).map(|(_, why)| *why)
}

/// The refusal a vector is held to at steps 1 to 9, with its step.
fn want_refusal(v: &Json) -> Option<(u64, Reject)> {
    if departure(v) == Some(Why::PolicyWallet) {
        return POLICY_WALLET_WANT;
    }
    let e = &v["expected"];
    let step = e["refusedAtStep"].as_u64()?;
    Some((step, Reject { code: code_of(&e["code"]), detail: n(&e["detail"]) as u32 }))
}

/// The codes of step 9's signer part, which `tx::admit_signed_at` runs.
const STEP_9_SIGNER: [u16; 5] = [
    codes::KEY_NOT_BOUND,
    codes::SIGNER_THRESHOLD,
    codes::TIP_NEEDS_MONEY,
    codes::WALLET_LOCKED,
    codes::SIGNATURE_LIST,
];

fn has_policy(st: &State, w: &B32) -> Result<bool, String> {
    let a = word_address(w).ok_or("a keyId that is no address word")?;
    Ok(chain_exec::wallet::record_bytes(st, &a).map_err(|e| format!("{e:?}"))?.is_some())
}

/// Step 9's bound and the least maxWork against the vector's, where it
/// gives them: the channels' `work.bound` and `stepNine.bound`, the model
/// list's `work.step9Bound`.
fn check_bounds(a: &envelope::Admitted, r: &Rules, v: &Json) -> Result<(), String> {
    let bound = work::admission_bound(&a.op, &a.tx.signatures, r, false).ok_or("no work bound")?;
    let w = &v["work"];
    let want_bound = w["bound"].as_u64().or(w["step9Bound"].as_u64()).or(v["stepNine"]["bound"].as_u64());
    if want_bound.is_some_and(|b| b != bound) {
        return Err(format!("step 9's bound {bound}, the vector's {}", want_bound.unwrap()));
    }
    if let Some(want) = w["leastMaxWork"].as_u64() {
        let least = match is_channel(v) {
            true => work::ai_channels::least_max_work(&a.op, &a.tx.signatures, r),
            false => work::ai_models::least_max_work(&a.op, &a.tx.signatures, r),
        }
        .ok_or("no least maxWork")?;
        if least != want {
            return Err(format!("leastMaxWork {least}, the vector's {want}"));
        }
    }
    let admission = work::admission_op_work(&a.op, r);
    if w["admissionOpWork"].as_u64().is_some_and(|o| Some(o) != admission) {
        return Err(format!("admission opWork {admission:?}, the vector's {}", w["admissionOpWork"]));
    }
    Ok(())
}

/// A setup vector in the shape `replay` reads: its fee's payer balance
/// before and after from the payer's record, its `ruUsed`, the one work
/// figure it gives, and the figures P61's entry `p` gives for it beside
/// that: `opWork`, `sigWork` and the state bytes.
fn setup_shape(v: &Json, p: &Json) -> Json {
    let mut out = v.clone();
    let fee = &v["fee"];
    assert_eq!(p["ruUsed"], fee["ruUsed"], "{}: P61's ruUsed", s(&v["name"]));
    out["fee"]["payerBalanceBefore"] = Json::from(balance_in(&fee["payer"]["beforeBytes"]).to_string());
    out["fee"]["payerBalanceAfter"] = Json::from(balance_in(&fee["payer"]["afterBytes"]).to_string());
    out["work"] = serde_json::json!({
        "ruUsed": fee["ruUsed"],
        "opWork": p["opWork"],
        "sigWork": p["sigWork"],
        "envelopeStateBytes": p["envelopeStateBytes"],
        "newStateBytes": p["newStateBytes"],
    });
    out
}

/// Whether a write outside a vector's changes is the envelope's, the fee's
/// or the queue's.
fn allowed_extra(k: &[u8], payer_key: &[u8]) -> bool {
    match family_of(k) {
        Some(family::NONCE | family::RECEIVABLE | family::FEE_SHARE | family::FEE_SHARES | family::FEE_SPEND) => true,
        Some(family::QUEUE | family::QUEUE_ITEM | family::QUEUE_BUCKET) => true,
        Some(family::BALANCE) => k == payer_key || k.get(2) == Some(&(HolderKind::System as u8)),
        _ => false,
    }
}

/// A queued item: its key, `QueueItem[queueId, bucket, seq]`, then its
/// kind, dueTime, objectRef and data.
type Queued = (Vec<u8>, u16, u64, B32, Vec<u8>);

/// The items a diff queues, each with its key.
fn pushes(d: &Diff) -> Vec<Queued> {
    let id = family::QUEUE_ITEM;
    d.iter()
        .filter(|(k, v)| family_of(k) == Some(id) && v.is_some())
        .map(|(k, v)| {
            let f = records::decode_value(id, v.as_ref().unwrap()).unwrap();
            let kind = u16::try_from(records::uint(id, &f, "kind").unwrap()).unwrap();
            let due = u64::try_from(records::uint(id, &f, "dueTime").unwrap()).unwrap();
            let obj: B32 = records::field(id, &f, "objectRef").unwrap().as_b32().unwrap();
            let data = records::field(id, &f, "data").unwrap().as_bytes().unwrap().to_vec();
            assert_eq!(k.get(2), Some(&queue::EXPIRY), "queue 1");
            (k.clone(), kind, due, obj, data)
        })
        .collect()
}

/// Vector `v` with the slot P61's entry `e` gives each item it queues, its
/// bucket and seq, in its `queuePushes`, where `replay` holds ours to it:
/// the file gives none.
fn with_slots(v: &Json, e: &Json) -> Json {
    assert_eq!(e["name"], v["name"], "P61's entry for it");
    let theirs = e["queued"].as_array().cloned().unwrap_or_default();
    let mut out = v.clone();
    let list = out.pointer_mut("/postState/queuePushes").and_then(Json::as_array_mut);
    let pushed: Vec<&mut Json> = list.into_iter().flatten().collect();
    assert_eq!(pushed.len(), theirs.len(), "{}: P61's queued items", s(&v["name"]));
    for (p, q) in pushed.into_iter().zip(&theirs) {
        p["bucket"] = q["bucket"].clone();
        p["seq"] = q["seq"].clone();
    }
    out
}

/// Runs transaction vector `v` on `st` with its bytes, and applies what it
/// wrote; an error names the first difference from `v`.
fn replay(st: &mut State, f: &Json, r: &Rules, v: &Json) -> Result<(), String> {
    let raw = x(&v["tx"]["signedTx"]);
    let e = &v["expected"];
    let block = Block { height: n(&v["block"]["height"]), time_ms: n(&v["block"]["timeMs"]) };
    let want = want_refusal(v);
    let step_of = |want: Option<(u64, Reject)>| want.map(|(step, _)| step);
    if !v["stepNine"].is_null() {
        check_step_nine(st, f, r, v)?;
    }
    if want.is_none_or(|(step, _)| step >= 8) {
        // The payer's own Balance is listed after the fee's reservation.
        let payer = header(v).key_id;
        let payer_key = balance_key(f, &payer);
        for p in v["preState"].as_array().unwrap() {
            let k = x(&p["stateKey"]);
            if k == payer_key && !p["valueBytes"].is_null() {
                let (held, listed) =
                    (balance_of(st, f, &payer), balance_in(&p["valueBytes"]) + amount(&v["fee"]["reserve"]));
                if held != listed {
                    return Err(format!("the payer holds {held}, its preState and reserve {listed}"));
                }
                continue;
            }
            if st.get(&k).unwrap() != bytes(&p["valueBytes"]) {
                return Err(format!("preState's {} differs from the state", s(&p["stateKey"])));
            }
        }
    }
    let changes = match departure(v) {
        Some(_) => Vec::new(),
        None => v["postState"]["changes"].as_array().cloned().unwrap_or_default(),
    };
    let nothing = |got: Reject| -> Result<(), String> {
        match want.map(|(_, w)| w) == Some(got) && changes.is_empty() {
            true => Ok(()),
            false => Err(format!("refused with {got}, the vector expects {want:?}")),
        }
    };
    // Steps 1 to 6, a refusal at the step whose check gives it
    // (`stateless_step`): 0x0109 is step 1's for a body that doesn't decode
    // and step 6's for a field the body's rules refuse.
    let stateless = match envelope::admit(&raw, r) {
        Err(got) if step_of(want).is_some_and(|s| s <= 6) => {
            let step = stateless_step(&raw, r, got);
            if step_of(want) != Some(step) {
                return Err(format!("refused at step {step} with {got}, the vector expects {want:?}"));
            }
            return nothing(got);
        }
        Err(got) => return Err(format!("refused at steps 1 to 6 with {got}, the vector expects {want:?}")),
        Ok(_) if step_of(want).is_some_and(|s| s <= 6) => {
            return Err(format!("steps 1 to 6 pass it, the vector expects {want:?}"))
        }
        Ok(a) => a,
    };
    // Step 8, from the signatures alone.
    let policy =
        if has_policy(st, &stateless.tx.header.key_id)? { WalletPolicy::Present } else { WalletPolicy::Absent };
    if step_of(want) != Some(7) {
        match envelope::verify_signature_with(&stateless, None, policy, &Native) {
            Err(got) if step_of(want) == Some(8) => return nothing(got),
            Err(got) => return Err(format!("refused at step 8 with {got}, the vector expects {want:?}")),
            Ok(_) if step_of(want) == Some(8) => return Err(format!("step 8 passes it, the vector expects {want:?}")),
            Ok(_) => {}
        }
    }
    // Step 7, and step 9's signer part.
    let signer_part =
        |w: Option<(u64, Reject)>| w.is_some_and(|(step, r)| step == 9 && STEP_9_SIGNER.contains(&r.code));
    let (a, signers) = match tx::admit_signed_at(&*st, &raw, r, &block, &Native) {
        Ok(ok) => ok,
        Err(Fail::Rule(got)) if step_of(want) == Some(7) => return nothing(got),
        Err(Fail::Rule(got)) if signer_part(want) => return nothing(got),
        Err(Fail::Rule(got)) => return Err(format!("refused in admission with {got}, the vector expects {want:?}")),
        Err(Fail::Stop(e)) => return Err(format!("stopped: {e:?}")),
    };
    if step_of(want).is_some_and(|s| s <= 8) || signer_part(want) {
        return Err(format!("admitted, the vector expects {want:?}"));
    }
    check_bounds(&a, r, v)?;
    let terms = terms_of(st, r, &a)?;
    let fee = &v["fee"];
    let payer = a.tx.header.key_id;
    let payer_key = balance_key(f, &payer);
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
    let out = tx::execute_charged(&*st, &env, &a, &signers.cosigners, &step).map_err(|e| format!("stopped: {e:?}"))?;
    let ex = match out {
        TxOutcome::Inadmissible(got) if step_of(want) == Some(9) => return nothing(got),
        TxOutcome::Inadmissible(got) => {
            return Err(format!("inadmissible at step 9 with {got}, the vector expects {want:?}"))
        }
        TxOutcome::Executed(ex) => ex,
    };
    if want.is_some() {
        return Err(format!("executed, the vector expects {want:?}"));
    }
    let held = balance_of(st, f, &payer);
    if held != amount(&fee["payerBalanceBefore"]) {
        return Err(format!("the payer held {held}, the vector's {}", fee["payerBalanceBefore"]));
    }
    let w = &v["work"];
    let sig_work = work::signatures_work(&a.tx.signatures).ok_or("no sigWork")?;
    let got = [
        ("code", u64::from(ex.code), Some(u64::from(code_of(&e["code"])))),
        ("detail", u64::from(ex.detail), e["detail"].as_u64()),
        ("opWork", ex.op_work, w["opWork"].as_u64()),
        ("sigWork", sig_work, w["sigWork"].as_u64()),
        ("newStateBytes", ex.envelope_bytes + ex.handler_bytes, w["newStateBytes"].as_u64()),
        ("envelopeStateBytes", ex.envelope_bytes, w["envelopeStateBytes"].as_u64()),
        ("ruUsed", ex.ru_used, w["ruUsed"].as_u64()),
    ];
    for (name, value, want) in got {
        // A setup vector gives its code, detail and ruUsed alone; every
        // other vector gives each figure.
        match want {
            None if is_setup(v) => {}
            None => return Err(format!("the vector gives no {name}")),
            Some(want) if want != value => return Err(format!("{name} {value}, the vector's {want}")),
            Some(_) => {}
        }
    }
    let charge = ex.fee.ok_or("no fee step ran")?;
    let refund = amount(&fee["refund"]);
    let fee_terms = [
        ("charge", charge.charge, amount(&fee["charge"])),
        ("reserve", charge.charge + charge.refund, amount(&fee["reserve"])),
        ("refund", charge.refund, refund),
    ];
    for (name, value, want) in fee_terms {
        if value != want {
            return Err(format!("the fee's {name} {value}, the vector's {want}"));
        }
    }
    // The fee's worst, the reservation at the floors with no tip.
    if fee["worst"].as_str().is_some_and(|w| w.parse::<u128>().ok() != Some(terms.worst())) {
        return Err(format!("the fee's worst {}, the vector's {}", terms.worst(), fee["worst"]));
    }
    // Each change byte for byte, against the record before it; the
    // payer's Balance after the reservation, so ours holds the refund too.
    let mut want_writes: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    for c in &changes {
        let k = x(&c["stateKey"]);
        if k == payer_key {
            let before = typed::get::<Balance, _>(&*st, &k).map_err(|e| format!("{e:?}"))?.amount;
            if before.checked_sub(amount(&fee["reserve"])) != Some(balance_in(&c["beforeBytes"])) {
                return Err("the payer's Balance before differs after the reservation".into());
            }
            let after = balance_in(&c["afterBytes"]) + refund;
            let mut o = chain_state::Overlay::new(&*st);
            typed::put(&mut o, &k, &Balance { amount: after }).unwrap();
            want_writes.extend(o.into_diff());
            continue;
        }
        if st.get(&k).unwrap() != bytes(&c["beforeBytes"]) {
            return Err(format!("the record before {} differs", s(&c["stateKey"])));
        }
        want_writes.insert(k, bytes(&c["afterBytes"]));
    }
    for (k, want_v) in &want_writes {
        if ex.diff.get(k) != Some(want_v) {
            return Err(format!("the write of {} differs from the vector's", hex(k)));
        }
    }
    let extra = ex.diff.iter().find(|(k, _)| !want_writes.contains_key(*k) && !allowed_extra(k, &payer_key));
    if let Some((k, _)) = extra {
        return Err(format!("a write outside the changes, the envelope's, the fee's and the queue's: {}", hex(k)));
    }
    // Each queued item as `queuePushes` names it, at the bucket and seq
    // P61's entry gives it (`with_slots`).
    let mut want_pushes: Vec<Queued> = Vec::new();
    for p in v["postState"]["queuePushes"].as_array().into_iter().flatten() {
        assert_eq!(p["queue"].as_u64(), Some(1));
        let (Some(bucket), Some(seq)) = (p["bucket"].as_u64(), p["seq"].as_u64()) else {
            return Err("a queued item with no bucket and seq: P61's entry gives them".into());
        };
        let key = keys::queue_item(queue::EXPIRY, bucket, seq);
        let obj: B32 = x(&p["objectRef"]).try_into().unwrap();
        want_pushes.push((key, n(&p["kind"]) as u16, n(&p["dueTime"]), obj, x(&p["data"])));
    }
    if pushes(&ex.diff) != want_pushes {
        return Err(format!("queued {:?}, the vector's {:?}", pushes(&ex.diff), want_pushes));
    }
    st.apply(&ex.diff).unwrap();
    let left = balance_of(st, f, &payer);
    if left != amount(&fee["payerBalanceAfter"]) {
        return Err(format!("the payer holds {left} after, the vector's {}", fee["payerBalanceAfter"]));
    }
    Ok(())
}

/// The amount of a Balance record's bytes, `null` for none: the file's
/// numbers past 2^64 are read from the bytes, never as JSON numbers.
fn balance_in(v: &Json) -> u128 {
    let Some(b) = bytes(v) else { return 0 };
    let f = records::decode_value(family::BALANCE, &b).unwrap();
    records::uint(family::BALANCE, &f, "amount").unwrap()
}

/// Section 6's terms for `a` on `st` at the file's floors, for its payer as
/// the fee step finds it: its reserve and its worst.
fn terms_of(st: &State, r: &Rules, a: &envelope::Admitted) -> Result<Fee, String> {
    let (payer, balance) = chain_exec::fees::payer_of(st, a, &r.currency_asset).map_err(|e| format!("{e:?}"))?;
    let h = &a.tx.header;
    let terms = TxTerms::new(u64::try_from(a.size).unwrap(), h.max_work, h.max_fee, h.tip_per_ru);
    FeeRules::v1().fee(&BASE_FEES, terms, payer, balance, None).map_err(|e| format!("{e:?}"))
}

/// A step 9 refusal's `stepNine` against ours, on the state before it: the
/// bound (`check_bounds` holds it), its maxWork and the nonce our state
/// expects; then, where 6529 AI's generator reached the fee's reservation,
/// the payer's balance and the reservation's reserve and worst. Where it
/// refused before that it wrote 0 for those three, no figure of ours.
fn check_step_nine(st: &State, f: &Json, r: &Rules, v: &Json) -> Result<(), String> {
    let nine = &v["stepNine"];
    let a = envelope::admit(&x(&v["tx"]["signedTx"]), r).map_err(|g| format!("steps 1 to 6 refuse it: {g}"))?;
    let h = &a.tx.header;
    let nonce = typed::get::<Nonce, _>(st, &keys::nonce(&ZERO32, &h.key_id, h.nonce_lane));
    let next = nonce.map_err(|e| format!("{e:?}"))?.next;
    if (h.max_work, next) != (n(&nine["maxWork"]), n(&nine["nonceExpected"])) {
        return Err(format!(
            "maxWork {} and nonce {next}, stepNine's {} and {}",
            h.max_work, nine["maxWork"], nine["nonceExpected"]
        ));
    }
    if amount(&nine["reserve"]) == 0 {
        return Ok(());
    }
    let terms = terms_of(st, r, &a)?;
    let ours = (balance_of(st, f, &h.key_id), terms.reserve(), terms.worst());
    let theirs = (amount(&nine["payerBalance"]), amount(&nine["reserve"]), amount(&nine["worst"]));
    if ours != theirs {
        return Err(format!("stepNine's balance, reserve and worst {theirs:?}, ours {ours:?}"));
    }
    Ok(())
}

/// FEE_POOL's balance of the file's currency.
fn pool_of(st: &State, f: &Json) -> u128 {
    let k = keys::balance(HolderKind::System, &chain_exec::fees::fee_pool(), &currency(f));
    typed::get::<Balance, _>(st, &k).unwrap().amount
}

/// A settle vector run from our queue: the file's item at its bucket and
/// seq, through `items::run_item_at` at the vector's block, its writes the
/// file's byte for byte.
fn settle(st: &mut State, f: &Json, v: &Json) -> Result<(), String> {
    let it = &v["item"];
    let (bucket, seq) = (n(&it["bucket"]), n(&it["seq"]));
    let ours = queue::item(&*st, n(&it["queue"]) as u8, bucket, seq).map_err(|e| format!("{e:?}"))?;
    let want = Item {
        kind: n(&it["kind"]) as u16,
        due_time: n(&it["dueTime"]),
        object_ref: x(&it["objectRef"]).try_into().unwrap(),
        data: x(&it["data"]),
    };
    if ours != want || want.kind != ac::SETTLE_ITEM || bucket != want.due_time / queue::BUCKET_MS {
        return Err(format!("our queue holds {ours:?} at {bucket}/{seq}, the vector's {want:?}"));
    }
    if items::item_cost(&ours) != n(&v["price"]) {
        return Err(format!("its price {}, the vector's {}", items::item_cost(&ours), v["price"]));
    }
    let block = Block { height: n(&v["block"]["height"]), time_ms: n(&v["block"]["timeMs"]) };
    let params = Params::new(rules(f, v));
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    for p in v["preState"].as_array().unwrap() {
        if st.get(&x(&p["stateKey"])).unwrap() != bytes(&p["valueBytes"]) {
            return Err(format!("preState's {} differs from the state", s(&p["stateKey"])));
        }
    }
    let mut o = chain_state::Overlay::new(&*st);
    items::run_item_at(&mut o, &ours, &env).map_err(|e| format!("stopped: {e:?}"))?;
    let d = o.into_diff();
    let mut want_writes: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    for c in v["postState"]["changes"].as_array().unwrap() {
        let k = x(&c["stateKey"]);
        if st.get(&k).unwrap() != bytes(&c["beforeBytes"]) {
            return Err(format!("the record before {} differs", s(&c["stateKey"])));
        }
        want_writes.insert(k, bytes(&c["afterBytes"]));
    }
    let got: BTreeMap<Vec<u8>, Option<Vec<u8>>> = d.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    if got != want_writes {
        let show = |m: &BTreeMap<Vec<u8>, Option<Vec<u8>>>| m.keys().map(Vec::as_slice).map(hex).collect::<Vec<_>>();
        return Err(format!("writes {:?}, the vector's {:?}", show(&got), show(&want_writes)));
    }
    st.apply(&d).unwrap();
    Ok(())
}

/// Vector `v` of the sequence on `st`, by its kind, `p` P61's entry for it,
/// whose least maxWork for a step 9 refusal the file gives none for joins
/// the figures held. After a transaction that pays a fee, FEE_POOL holds
/// the file's `feePoolAfter`: with no tip every charge joins it whole (6.4).
fn run_vector(st: &mut State, f: &Json, v: &Json, p: &Json) -> Result<(), String> {
    assert_eq!(p["name"], v["name"], "P61's entry for it");
    if is_settle(v) {
        return settle(st, f, v);
    }
    if is_setup(v) {
        replay(st, f, &rules(f, v), &setup_shape(v, p))?;
    } else {
        assert!(is_channel(v) || is_model(v), "{}", s(&v["name"]));
        let mut held = with_slots(v, p);
        if !v["stepNine"].is_null() && v["work"]["leastMaxWork"].is_null() {
            held["work"]["leastMaxWork"] = p["leastMaxWork"].clone();
        }
        replay(st, f, &rules(f, v), &held)?;
    }
    match v["fee"]["feePoolAfter"].as_str() {
        Some(after) if after.parse::<u128>().ok() != Some(pool_of(st, f)) => {
            Err(format!("FEE_POOL holds {}, the vector's {after}", pool_of(st, f)))
        }
        _ => Ok(()),
    }
}

/// The sequence's first `end` vectors on a fresh state, P61's file `p`
/// beside them.
fn sequence_to(f: &Json, p: &Json, end: usize) -> State {
    let mut st = genesis(f);
    let (seq, theirs) = (f["vectors"].as_array().unwrap(), p["sequence"].as_array().unwrap());
    for (i, (v, e)) in seq.iter().zip(theirs).take(end).enumerate() {
        run_vector(&mut st, f, v, e).unwrap_or_else(|why| panic!("vector {i}, {}: {why}", s(&v["name"])));
    }
    st
}

/// The sequence on a fresh state, each vector by its kind. Returns the
/// state after it and how many transactions of the channels and the model
/// list it replayed, setup transactions it replayed and items it settled.
fn the_sequence(f: &Json) -> (State, [usize; 3]) {
    let seq = f["vectors"].as_array().unwrap();
    let counts = [
        seq.iter().filter(|v| is_channel(v) || is_model(v)).count(),
        seq.iter().filter(|v| is_setup(v)).count(),
        seq.iter().filter(|v| is_settle(v)).count(),
    ];
    (sequence_to(f, &p61(), seq.len()), counts)
}

/// The block a vector names.
fn block_of(v: &Json) -> Block {
    Block { height: n(&v["block"]["height"]), time_ms: n(&v["block"]["timeMs"]) }
}

#[test]
fn the_77_in_sequence_end_at_the_final_state() {
    let f = file();
    let (st, counts) = the_sequence(&f);
    // 6 of the model list's and 62 of the channels', 4 setup and 5 settle.
    assert_eq!(counts, [68, 4, 5]);
    let last = f["finalState"].as_array().unwrap();
    for r in last {
        assert_eq!(st.get(&x(&r["stateKey"])).unwrap(), bytes(&r["valueBytes"]), "{}", s(&r["stateKey"]));
    }
    // P61's count of them.
    assert_eq!(last.len() as u64, n(&p61()["finalStateRecords"]));
    // Every channel ended: no Channel record and no channel's Balance.
    let channels = st.range(&family::CHANNEL.to_be_bytes(), None, usize::MAX).unwrap();
    assert!(channels.is_empty(), "{} channels left", channels.len());
    let prefix = [&family::BALANCE.to_be_bytes()[..], &[HolderKind::Channel as u8]].concat();
    assert!(st.range(&prefix, None, usize::MAX).unwrap().is_empty(), "a channel's Balance left");
}

/// Crafted vector `v`'s state: the state after the sequence with its own
/// records in place, its `preState` and its wallet's AccountPolicy; its
/// signer's nonce from `stepNine` where `preState` doesn't list it, and its
/// payer's balance (`fee`, or `stepNine`).
fn crafted_state(after: &State, f: &Json, v: &Json) -> State {
    let mut st = after.copy_full();
    let mut d: Diff =
        v["preState"].as_array().unwrap().iter().map(|p| (x(&p["stateKey"]), bytes(&p["valueBytes"]))).collect();
    let policy = &v["walletPolicy"];
    if !policy.is_null() {
        d.insert(x(&policy["stateKey"]), bytes(&policy["valueBytes"]));
    }
    st.apply(&d).unwrap();
    let h = header(v);
    let mut o = chain_state::Overlay::new(&st);
    let nonce_key = keys::nonce(&ZERO32, &h.key_id, h.nonce_lane);
    let nonce = v["stepNine"]["nonceExpected"].as_u64();
    if let Some(next) = nonce.filter(|next| *next > 0 && !d.contains_key(&nonce_key)) {
        typed::put(&mut o, &nonce_key, &Nonce { next }).unwrap();
    }
    let balance = v["fee"]["payerBalanceBefore"].as_str().or(v["stepNine"]["payerBalance"].as_str());
    if let Some(b) = balance {
        typed::put(&mut o, &balance_key(f, &h.key_id), &Balance { amount: b.parse().unwrap() }).unwrap();
    }
    let d = o.into_diff();
    st.apply(&d).unwrap();
    st
}

/// The 12 crafted, each from its own state, the wallet with a policy held
/// to `POLICY_WALLET_WANT`, and each item queued at the bucket and seq
/// P61's entry gives it.
#[test]
fn the_12_crafted() {
    let (f, p) = (file(), p61());
    let (after, _) = the_sequence(&f);
    let crafted = f["craftedVectors"].as_array().unwrap();
    assert_eq!(crafted.len(), 12);
    let mut failed = Vec::new();
    for (v, e) in crafted.iter().zip(p["crafted"].as_array().unwrap()) {
        assert!(is_channel(v), "{}", s(&v["name"]));
        let mut st = crafted_state(&after, &f, v);
        if let Err(why) = replay(&mut st, &f, &rules(&f, v), &with_slots(v, e)) {
            failed.push(format!("{}: {why}", s(&v["name"])));
        }
    }
    assert!(failed.is_empty(), "{} of 12 crafted differ:\n{}", failed.len(), failed.join("\n"));
}

/// Each departure is what its vector is, and the only one; P61's file holds
/// it to the same expectation, at the bound and the least maxWork with the
/// wallet's record.
#[test]
fn the_departures_are_whats_held() {
    let (f, p) = (file(), p61());
    let all: Vec<&Json> =
        f["vectors"].as_array().unwrap().iter().chain(f["craftedVectors"].as_array().unwrap()).collect();
    let theirs: Vec<&Json> = p["sequence"].as_array().unwrap().iter().chain(p["crafted"].as_array().unwrap()).collect();
    for (name, why) in DEPARTURES {
        let v = all.iter().find(|v| s(&v["name"]) == name).unwrap_or_else(|| panic!("{name}: no such vector"));
        let e = theirs.iter().find(|e| s(&e["name"]) == name).unwrap_or_else(|| panic!("{name}: not in P61's"));
        match why {
            Why::PolicyWallet => {
                assert!(!v["walletPolicy"].is_null(), "{name}");
                let ex = &v["expected"];
                let file_own = (code_of(&ex["code"]), n(&ex["detail"]));
                assert_eq!(file_own, (codes::SIGNER_THRESHOLD, 0), "{name}: the file's own");
                // P61's bound for it: the plain one and the wallet's record
                // at its most, 146,200 + 48,240.
                let a = envelope::admit(&x(&v["tx"]["signedTx"]), &rules(&f, v)).unwrap();
                let plain = work::admission_bound(&a.op, &a.tx.signatures, &rules(&f, v), false).unwrap();
                assert_eq!((plain, plain + wr::WALLET_POLICY_READ_MAX), (146_200, 194_440));
                assert_eq!(n(&v["stepNine"]["bound"]), plain, "{name}: the file's plain bound");
                // P61's entry: ours, with the file's own beside it.
                let (step, want) = POLICY_WALLET_WANT.unwrap();
                let stage = format!("step {step}");
                let held = (s(&e["stage"]), code_of(&e["code"]), n(&e["detail"]));
                assert_eq!(held, (stage.as_str(), want.code, u64::from(want.detail)), "{name}: P61's");
                assert_eq!(n(&e["step9Bound"]), plain + wr::WALLET_POLICY_READ_MAX, "{name}: P61's bound");
                // And its least maxWork: the plain one and the wallet's
                // record, 183,850 + 48,240.
                let least = work::ai_channels::least_max_work(&a.op, &a.tx.signatures, &rules(&f, v)).unwrap();
                assert_eq!((least, least + wr::WALLET_POLICY_READ_MAX), (183_850, 232_090));
                assert_eq!(n(&e["leastMaxWork"]), least + wr::WALLET_POLICY_READ_MAX, "{name}: P61's least maxWork");
                let given = &e["file"];
                let named = (s(&given["stage"]), code_of(&given["code"]), n(&given["detail"]));
                assert_eq!(named, ("step 9", file_own.0, file_own.1), "{name}: the file's, as P61 names it");
            }
        }
    }
    assert_eq!(all.iter().filter(|v| !v["walletPolicy"].is_null()).count(), DEPARTURES.len());
    assert_eq!(theirs.iter().filter(|e| !e["p61"].is_null()).count(), DEPARTURES.len());
}

/// Under rule versions 10, 11, 12 and 14 every channel transaction of the
/// file fails step 1 with 0x0107, naming no field: P61's
/// `underRuleVersion14`, 296.
#[test]
fn before_rule_version_15_step_1_refuses_every_channel_transaction() {
    let (f, p) = (file(), p61());
    let mut seen = 0;
    for version in [10, 11, 12, 14] {
        let earlier = rules(&f, &serde_json::json!({ "ruleVersionInForce": version }));
        let all = f["vectors"].as_array().unwrap().iter().chain(f["craftedVectors"].as_array().unwrap());
        for v in all.filter(|v| is_channel(v)) {
            let got = envelope::admit(&x(&v["tx"]["signedTx"]), &earlier).err();
            assert_eq!(got, Some(Reject::new(codes::UNKNOWN_VERSION)), "{version}: {}", s(&v["name"]));
            seen += 1;
        }
    }
    assert_eq!((seen, n(&p["underRuleVersion14"])), (4 * (62 + 12), 296));
}

/// The file's domain, types and keys are this crate's: the off-chain
/// domain and its two types, the five keys at rule version 15's entry
/// values, and the settle item's queue and price. P61's file names the
/// same.
#[test]
fn the_files_constants_are_ours() {
    let f = file();
    let d = &f["offChainDomain"];
    assert_eq!(s(&d["separator"]), hex(&ac::domain_separator()));
    assert_eq!(s(&d["salt"]), hex(&chain_tx::ai_ops::registry_domain()));
    assert_eq!(s(&f["offChainTypes"]["AiVoucher"]), ac::voucher_encode_type());
    assert_eq!(s(&f["offChainTypes"]["AiChannelClose"]), ac::close_encode_type());
    assert_eq!(s(&f["networkId"]), hex(&network(&f)));
    let r = Rules::ai_channels_preview(network(&f));
    for (name, want) in [
        ("CH_MIN_DEPOSIT", r.ch_min_deposit),
        ("CH_MAX_DEPOSIT", r.ch_max_deposit),
        ("CH_MIN_LIFETIME", u128::from(r.ch_min_lifetime)),
        ("CH_MAX_LIFETIME", u128::from(r.ch_max_lifetime)),
        ("CH_GRACE", u128::from(r.ch_grace)),
    ] {
        assert_eq!(amount(&f["parameters"][name]), want, "{name}");
        let key = u16::from_str_radix(s(&f["scheduleKeys"][name]["key"]).trim_start_matches("0x"), 16).unwrap();
        assert!(ac::KEYS.contains(&key) && r.registered().contains(&key), "{name}");
    }
    let q = &f["queue"];
    assert_eq!((n(&q["queueId"]), n(&q["bucketMs"]), n(&q["price"])), (1, queue::BUCKET_MS, 23_500));
    assert_eq!(chain_exec::handlers::ai_channels::settle_price(), 23_500);
    // P61's file: its network, keys, domain, voucher types, family and
    // settle item.
    let p = p61();
    assert_eq!(network(&p), network(&f));
    let keys = p["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 5);
    for k in keys {
        let name = s(&k["name"]);
        assert_eq!(code_of(&k["key"]), code_of(&f["scheduleKeys"][name]["key"]), "{name}");
        assert_eq!(s(&k["entryValue"]), s(&f["parameters"][name]), "{name}");
    }
    assert_eq!(s(&p["offChainDomainSeparator"]), hex(&ac::domain_separator()));
    assert_eq!(s(&p["types"]["AiVoucher"]["encodeType"]), ac::voucher_encode_type());
    assert_eq!(s(&p["types"]["AiChannelClose"]["encodeType"]), ac::close_encode_type());
    assert_eq!(code_of(&p["family"]["id"]), family::CHANNEL);
    let item = &p["prices"]["settleItem"];
    assert_eq!((code_of(&item["kind"]), n(&item["queue"])), (ac::SETTLE_ITEM, u64::from(queue::EXPIRY)));
    assert_eq!(n(&item["priceFromSystemBudget"]), chain_exec::handlers::ai_channels::settle_price());
}

/// The replay is no tautology. The first claim as the file has it runs; a
/// bit of entry 0's signature flipped, step 8 refuses it; a bit of its
/// voucher's signature flipped and the transaction signed again by its
/// sender, the handler refuses the voucher; and a figure one off or a byte
/// of a write flipped, the comparison names it. Each time `replay` returns
/// the difference.
#[test]
fn a_changed_claim_fails() {
    let (f, p) = (file(), p61());
    let seq = f["vectors"].as_array().unwrap();
    let first_claim = seq.iter().position(|v| op_type(v) == Some(ac::OPS[1])).unwrap();
    let st = sequence_to(&f, &p, first_claim);
    let v = &seq[first_claim];
    let (r, block, raw) = (rules(&f, v), block_of(v), x(&v["tx"]["signedTx"]));
    let with_bytes = |b: &[u8]| {
        let mut out = v.clone();
        out["tx"]["signedTx"] = Json::from(hex(b));
        out
    };
    assert_eq!(outcome(&st, &r, &raw, block).unwrap().stage, "handler");
    replay(&mut st.copy_full(), &f, &r, v).unwrap();
    let mut forged = SignedTx::decode(&raw).unwrap();
    forged.signatures[0].sig[10] ^= 1;
    let forged = forged.encode().unwrap();
    assert_eq!(outcome(&st, &r, &forged, block).unwrap().stage, "step 8");
    assert!(replay(&mut st.copy_full(), &f, &r, &with_bytes(&forged)).is_err(), "a forged signature");
    let resigned = resign(&raw, |t| {
        let Value::Struct(fields) = &mut t.body else { panic!("a claim's body is a struct") };
        let Value::Bytes(sig) = &mut fields[6] else { panic!("its seventh field is the voucher's signature") };
        sig[10] ^= 1;
    });
    let got = outcome(&st, &r, &resigned, block).unwrap();
    assert_eq!((got.stage, got.code), ("handler", codes::BAD_VOUCHER_SIG));
    assert!(replay(&mut st.copy_full(), &f, &r, &with_bytes(&resigned)).is_err(), "a changed voucher");
    let mut bumped = v.clone();
    bumped["work"]["ruUsed"] = Json::from(n(&v["work"]["ruUsed"]) + 1);
    assert!(replay(&mut st.copy_full(), &f, &r, &bumped).is_err(), "one RU more");
    // A byte of a write the vector lists flipped, other than the payer's
    // Balance, whose bytes the replay reads as an amount: the comparison of
    // each write names it.
    let changes = v["postState"]["changes"].as_array().unwrap();
    let payer_key = balance_key(&f, &header(v).key_id);
    let k = changes.iter().position(|c| !c["afterBytes"].is_null() && x(&c["stateKey"]) != payer_key).unwrap();
    let mut written = x(&changes[k]["afterBytes"]);
    *written.last_mut().unwrap() ^= 1;
    let mut flipped = v.clone();
    flipped["postState"]["changes"][k]["afterBytes"] = Json::from(hex(&written));
    let why = replay(&mut st.copy_full(), &f, &r, &flipped).unwrap_err();
    assert!(why.starts_with("the write of"), "a write's bytes: {why}");
}

/// The settle comparison sees a change: the first settle item as the file
/// has it passes; with a write's bytes changed, a write left out, its due
/// time moved or its price changed, `settle` returns the difference.
#[test]
fn a_changed_settle_fails() {
    let (f, p) = (file(), p61());
    let seq = f["vectors"].as_array().unwrap();
    let first = seq.iter().position(is_settle).unwrap();
    let st = sequence_to(&f, &p, first);
    let v = &seq[first];
    settle(&mut st.copy_full(), &f, v).unwrap();
    let changes = v["postState"]["changes"].as_array().unwrap();
    let k = changes.iter().position(|c| !c["afterBytes"].is_null()).unwrap();
    let mut written = x(&changes[k]["afterBytes"]);
    *written.last_mut().unwrap() ^= 1;
    let mut flipped = v.clone();
    flipped["postState"]["changes"][k]["afterBytes"] = Json::from(hex(&written));
    let mut fewer = v.clone();
    fewer["postState"]["changes"].as_array_mut().unwrap().remove(k);
    let mut later = v.clone();
    later["item"]["dueTime"] = Json::from(n(&v["item"]["dueTime"]) + 1);
    let mut dearer = v.clone();
    dearer["price"] = Json::from(n(&v["price"]) + 1);
    let cases =
        [("a write's bytes", flipped), ("a write left out", fewer), ("the due time", later), ("the price", dearer)];
    for (what, bad) in cases {
        assert!(settle(&mut st.copy_full(), &f, &bad).is_err(), "{what}");
    }
}

/// A P61 entry against the file's vector it replays: the same vector, and
/// the reference's outcome, figures, fee, writes and queued items as the
/// file's, which `replay` and `settle` hold ours to. The setup vectors'
/// figures beyond `ruUsed`, which the file doesn't give, the replay holds
/// ours to directly (`setup_shape`).
fn summary_matches(v: &Json, e: &Json) -> Result<(), String> {
    if (&e["name"], &e["block"]) != (&v["name"], &v["block"]) {
        return Err("another vector".into());
    }
    let writes = |list: &Json, before: &str, after: &str| -> BTreeSet<String> {
        let all = list.as_array().into_iter().flatten();
        all.map(|c| format!("{} {} {}", c["stateKey"], c[before], c[after])).collect()
    };
    // P61 lists the writes of the channels' transactions and the items.
    let theirs = writes(&e["changes"], "before", "after");
    if !e["changes"].is_null() && theirs != writes(&v["postState"]["changes"], "beforeBytes", "afterBytes") {
        return Err("the writes differ".into());
    }
    if is_settle(v) {
        let (it, theirs) = (&v["item"], &e["item"]);
        let same = (n(&theirs["bucket"]), n(&theirs["seq"]), u64::from(code_of(&theirs["kind"])))
            == (n(&it["bucket"]), n(&it["seq"]), n(&it["kind"]))
            && (&theirs["dueTime"], x(&theirs["objectRef"])) == (&it["dueTime"], x(&it["objectRef"]))
            && (format!("case {}", e["case"]), &e["price"]) == (s(&v["check"]).to_string(), &v["price"]);
        return if same { Ok(()) } else { Err("the item, its case or its price differs".into()) };
    }
    let ex = &v["expected"];
    let stage = match ex["refusedAtStep"].as_u64() {
        Some(k) => format!("step {k}"),
        None => "handler".to_string(),
    };
    let got = (s(&e["stage"]), code_of(&e["code"]), &e["detail"], code_of(&e["opType"]));
    if got != (stage.as_str(), code_of(&ex["code"]), &ex["detail"], code_of(&v["opType"])) {
        return Err(format!("P61's outcome {got:?}, the file's {stage} {}", ex["code"]));
    }
    if !e["txId"].is_null() && e["txId"] != v["tx"]["txId"] {
        return Err("the txId differs".into());
    }
    let w = &v["work"];
    let figures = [
        ("step9Bound", w["bound"].as_u64().or(w["step9Bound"].as_u64()).or(v["stepNine"]["bound"].as_u64())),
        ("leastMaxWork", w["leastMaxWork"].as_u64()),
        ("opWork", w["opWork"].as_u64()),
        ("sigWork", w["sigWork"].as_u64()),
        ("envelopeStateBytes", w["envelopeStateBytes"].as_u64()),
        ("newStateBytes", w["newStateBytes"].as_u64()),
        ("ruUsed", w["ruUsed"].as_u64().or(v["fee"]["ruUsed"].as_u64())),
    ];
    for (name, file_own) in figures {
        // What the file doesn't give, `run_vector` holds ours to: a setup
        // vector's figures and a step 9 refusal's least maxWork.
        let held = is_setup(v) || (name == "leastMaxWork" && !v["stepNine"].is_null());
        match (e[name].as_u64(), file_own) {
            (Some(theirs), Some(own)) if theirs != own => return Err(format!("{name}: P61's {theirs}, ours {own}")),
            (Some(_), None) if !held => return Err(format!("{name}: P61 gives it, the file doesn't")),
            _ => {}
        }
    }
    for k in ["reserve", "charge", "refund"] {
        if !e["fee"].is_null() && e["fee"][k].as_u64().map(u128::from) != Some(amount(&v["fee"][k])) {
            return Err(format!("the fee's {k} differs"));
        }
    }
    let queued = |list: &Json, kind: fn(&Json) -> u64| -> Vec<(u64, u64, Vec<u8>)> {
        let all = list.as_array().into_iter().flatten();
        all.map(|q| (kind(&q["kind"]), n(&q["dueTime"]), x(&q["objectRef"]))).collect()
    };
    // P61's bucket and seq for each, which the file doesn't give, `replay`
    // holds ours to (`with_slots`).
    let code_word = |k: &Json| u64::from(code_of(k));
    if !e["queued"].is_null() && queued(&e["queued"], code_word) != queued(&v["postState"]["queuePushes"], n) {
        return Err("the queued items differ".into());
    }
    Ok(())
}

/// P61's 77 and 12 entries are 6529 AI's vectors as the reference replays
/// them, each matching its vector (`summary_matches`), the wallet with a
/// policy apart (`the_departures_are_whats_held`); the file it pins is this
/// one, and its count of outcomes is its entries'.
#[test]
fn p61s_entries_are_the_files_vectors() {
    let (f, p) = (file(), p61());
    // P61 replays this file: the SHA-256 it pins is this file's.
    let path = format!("{}/../chain-tx/vectors/ai/chain-stage1-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let digest: B32 = Sha256::digest(std::fs::read(path).unwrap()).into();
    assert_eq!(hex(&digest), format!("0x{}", s(&p["source"]["sha256"])));
    for (ours, theirs) in [("vectors", "sequence"), ("craftedVectors", "crafted")] {
        let (a, b) = (f[ours].as_array().unwrap(), p[theirs].as_array().unwrap());
        assert_eq!(a.len(), b.len(), "{theirs}");
        for (v, e) in a.iter().zip(b) {
            assert_eq!(e["p61"].is_null(), departure(v).is_none(), "{}", s(&v["name"]));
            if departure(v).is_none() {
                summary_matches(v, e).unwrap_or_else(|why| panic!("{}: {why}", s(&v["name"])));
            }
        }
    }
    let mut tally: BTreeMap<String, u64> = BTreeMap::new();
    for e in p["sequence"].as_array().unwrap() {
        let k = match e["case"].as_u64() {
            Some(c) => format!("item case {c}"),
            None => format!("{} 0x{:04X}", s(&e["stage"]), code_of(&e["code"])),
        };
        *tally.entry(k).or_default() += 1;
    }
    let outcomes = p["outcomes"].as_object().unwrap();
    assert_eq!(tally, outcomes.iter().map(|(k, c)| (k.clone(), n(c))).collect::<BTreeMap<_, _>>());
}

/// The file's 17 estimates (the reference's `check_estimates`), each an
/// admitted vector's: its size, ruUsed, step 9's bound and least maxWork,
/// no queued charge, and its fee at the floors to four places, each a
/// figure the replay holds ours to. P61 counts the same 17.
#[test]
fn the_17_estimates() {
    let (f, p) = (file(), p61());
    let all = f["vectors"].as_array().unwrap();
    let estimates = f["estimates"].as_array().unwrap();
    for e in estimates {
        let name = s(&e["vector"]);
        let v = all.iter().find(|v| s(&v["name"]) == name).unwrap_or_else(|| panic!("{name}: no such vector"));
        let w = &v["work"];
        assert_eq!(code_of(&v["expected"]["code"]), codes::OK, "{name}");
        assert_eq!(e["size"], v["tx"]["size"], "{name}");
        assert_eq!(e["ruUsed"], w["ruUsed"], "{name}");
        assert_eq!(e["bound"].as_u64().or(e["step9Bound"].as_u64()), w["bound"].as_u64().or(w["step9Bound"].as_u64()));
        assert_eq!(e["leastMaxWork"], w["leastMaxWork"], "{name}");
        assert_eq!(e["queuedCharge"].as_u64().unwrap_or(0), 0, "{name}");
        let charge = amount(&v["fee"]["charge"]);
        assert_eq!(s(&e["feeAtFloors"]), format!("{:.4}", charge as f64 / 1e18), "{name}");
    }
    assert_eq!(estimates.len() as u64, n(&p["estimatesChecked"]));
}

/// Each transaction's envelope as the file gives it: its txId and size,
/// the header's and the body's hashes, the domain separator and the
/// header's CE. The two whose 66-byte signature no decoder reads, refused
/// at step 1 with 0x0109, are skipped: there is no envelope to hash.
#[test]
fn the_envelopes_are_the_files() {
    let f = file();
    let all = f["vectors"].as_array().unwrap().iter().chain(f["craftedVectors"].as_array().unwrap());
    let (mut seen, mut unread) = (0, 0);
    for v in all.filter(|v| !is_settle(v)) {
        let (t, name) = (&v["tx"], s(&v["name"]));
        let raw = x(&t["signedTx"]);
        let Ok(tx) = SignedTx::decode(&raw) else {
            let ex = &v["expected"];
            assert_eq!((ex["refusedAtStep"].as_u64(), code_of(&ex["code"])), (Some(1), codes::FIELD_BOUND), "{name}");
            unread += 1;
            continue;
        };
        let mut ce = Vec::new();
        tx.header.encode(&mut ce);
        let ours = [
            ("txId", Json::from(hex(&tx.tx_id().unwrap()))),
            ("size", Json::from(raw.len())),
            ("headerHash", Json::from(hex(&tx.header.hash_struct()))),
            ("payloadHash", Json::from(hex(&tx.payload_hash().unwrap()))),
            ("domainSeparator", Json::from(hex(&envelope::domain_separator(&tx.network_id)))),
            ("ceHeader", Json::from(hex(&ce))),
        ];
        for (k, own) in ours {
            assert_eq!(t[k], own, "{name}: {k}");
        }
        seen += 1;
    }
    assert_eq!((seen, unread), (72 + 12 - 2, 2));
}

/// P61's key rules (3.2 [15], `keyRules`): each change to rule version 15's
/// entry values, at a rule's edge or one past it, gives exactly the faults
/// the file names.
#[test]
fn p61s_key_rules() {
    let p = p61();
    let cases = p["keyRules"].as_array().unwrap();
    assert_eq!(cases.len(), 13);
    for k in cases {
        let mut r = Rules::ai_channels_preview(network(&p));
        for (key, value) in k["change"].as_object().unwrap() {
            let v: u128 = s(value).parse().unwrap();
            let ms = || u64::try_from(v).unwrap();
            match key.as_str() {
                "CH_MIN_DEPOSIT" => r.ch_min_deposit = v,
                "CH_MAX_DEPOSIT" => r.ch_max_deposit = v,
                "CH_MIN_LIFETIME" => r.ch_min_lifetime = ms(),
                "CH_MAX_LIFETIME" => r.ch_max_lifetime = ms(),
                "CH_GRACE" => r.ch_grace = ms(),
                other => panic!("{other}: no key of the channels"),
            }
        }
        let want: Vec<String> = k["faults"].as_array().unwrap().iter().map(|x| s(x).to_string()).collect();
        assert_eq!(r.faults(), want, "{}", k["change"]);
    }
}

/// What a transaction comes to, as P61's file names it: the stage that
/// ends it ("step 1" to "step 9", or "handler"), its code and detail, and
/// for one that runs its figures.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    stage: &'static str,
    code: u16,
    detail: u32,
    ran: Option<Ran>,
}

/// An executed transaction's opWork, ruUsed and fee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ran {
    op_work: u64,
    ru_used: u64,
    reserve: u128,
    charge: u128,
    refund: u128,
}

/// Step 5's checks: the header's rules, then the signature list's.
fn step_5(tx: &SignedTx, r: &Rules) -> Result<(), Reject> {
    envelope::check_header(tx, r)?;
    envelope::check_signature_list(tx, r)
}

/// The step of 1 to 6 whose check refuses `raw` with `got`, which
/// `envelope::admit` returned: step 1 for bytes that don't decode under
/// `r`, step 5 for the header's or the signature list's rules, steps 2 to
/// 4 by their codes, and step 6, the body's rules, for the rest.
fn stateless_step(raw: &[u8], r: &Rules, got: Reject) -> u64 {
    match SignedTx::decode_admitted(raw, r) {
        Err(_) => 1,
        Ok(tx) if step_5(&tx, r) == Err(got) => 5,
        Ok(_) => match got.code {
            codes::OVERSIZE => 2,
            codes::WRONG_NETWORK => 3,
            codes::RULE_VERSION_NOT_ACCEPTED => 4,
            _ => 6,
        },
    }
}

/// `raw` on `st` at `block` under `r`, through the steps `replay` runs:
/// steps 1 to 6, each refusal placed by its own check (`stateless_step`);
/// step 8; step 7 and step 9's signer part; step 9's other checks and the
/// handler, at the file's floors.
fn outcome(st: &State, r: &Rules, raw: &[u8], block: Block) -> Result<Outcome, String> {
    let refused = |stage: &'static str, got: Reject| Outcome { stage, code: got.code, detail: got.detail, ran: None };
    let a = match envelope::admit(raw, r) {
        Ok(a) => a,
        Err(got) => {
            const STAGES: [&str; 6] = ["step 1", "step 2", "step 3", "step 4", "step 5", "step 6"];
            return Ok(refused(STAGES[stateless_step(raw, r, got) as usize - 1], got));
        }
    };
    let policy = if has_policy(st, &a.tx.header.key_id)? { WalletPolicy::Present } else { WalletPolicy::Absent };
    if let Err(got) = envelope::verify_signature_with(&a, None, policy, &Native) {
        return Ok(refused("step 8", got));
    }
    let (a, signers) = match tx::admit_signed_at(st, raw, r, &block, &Native) {
        Ok(ok) => ok,
        Err(Fail::Rule(got)) if STEP_9_SIGNER.contains(&got.code) => return Ok(refused("step 9", got)),
        Err(Fail::Rule(got)) => return Ok(refused("step 7", got)),
        Err(Fail::Stop(e)) => return Err(format!("stopped: {e:?}")),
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
    match tx::execute_charged(st, &env, &a, &signers.cosigners, &step).map_err(|e| format!("stopped: {e:?}"))? {
        TxOutcome::Inadmissible(got) => Ok(refused("step 9", got)),
        TxOutcome::Executed(ex) => {
            let c = ex.fee.ok_or("no fee step ran")?;
            let ran = Ran {
                op_work: ex.op_work,
                ru_used: ex.ru_used,
                reserve: c.charge + c.refund,
                charge: c.charge,
                refund: c.refund,
            };
            Ok(Outcome { stage: "handler", code: ex.code, detail: ex.detail, ran: Some(ran) })
        }
    }
}

/// The keys of 6529 AI's file's signers, which it publishes
/// (vectors_channels.py's `EDGE_KEYS`): payer A's private key 1, payer B's
/// 3 and provider 1's keccak256("cow").
fn published_keys() -> [Wallet; 3] {
    let (mut one, mut three) = (ZERO32, ZERO32);
    (one[31], three[31]) = (1, 3);
    [one, three, keccak256(b"cow")].map(Wallet::from_secret)
}

/// The published key whose keyId is `key_id`.
fn signer_of(key_id: &B32) -> Wallet {
    let key = published_keys().into_iter().find(|w| w.key_id() == *key_id);
    key.unwrap_or_else(|| panic!("{}: no published key", hex(key_id)))
}

/// `raw` changed by `change`, entry 0 signed again by its key at the new
/// txId.
fn resign(raw: &[u8], change: impl FnOnce(&mut SignedTx)) -> Vec<u8> {
    let mut tx = SignedTx::decode(raw).unwrap();
    change(&mut tx);
    let id = tx.tx_id().unwrap();
    tx.signatures[0] = signer_of(&tx.header.key_id).entry(&id);
    tx.encode().unwrap()
}

/// An outcome against a P61 edge's: its stage, code and detail, and for
/// one that gives them its opWork, ruUsed and fee.
fn held_to(o: &Outcome, e: &Json) -> Result<(), String> {
    let want = (s(&e["stage"]), code_of(&e["code"]), n(&e["detail"]));
    if (o.stage, o.code, u64::from(o.detail)) != want {
        return Err(format!("{} {:#06x} {}, P61's {want:?}", o.stage, o.code, o.detail));
    }
    if e["opWork"].is_null() {
        return Ok(());
    }
    let fee = &e["fee"];
    let theirs = Ran {
        op_work: n(&e["opWork"]),
        ru_used: n(&e["ruUsed"]),
        reserve: u128::from(n(&fee["reserve"])),
        charge: u128::from(n(&fee["charge"])),
        refund: u128::from(n(&fee["refund"])),
    };
    match o.ran {
        Some(ours) if ours == theirs => Ok(()),
        ours => Err(format!("ran {ours:?}, P61's {theirs:?}")),
    }
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

/// M0 and M1 both, as vectors_passkeys.py's `nodes_of` lays out ALL of the
/// two: the members first, then ALL over them.
fn both() -> Vec<PolicyNode> {
    vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])]
}

/// M1 of P61's wallets with a policy: the key keccak256("P61 paid channels
/// backup key"), which the reference takes modulo the curve's order; it is
/// below the order, so the two are one key.
fn backup() -> Wallet {
    Wallet::from_secret(keccak256(b"P61 paid channels backup key"))
}

/// P61's wallets with a policy in the file's order (vectors_channels.py's
/// `policy_edges`): the start of the case's name, whether W's own key
/// meets MONEY alone and EVERYDAY alone, and whether W is locked.
const POLICY_EDGES: [(&str, bool, bool, bool); 10] = [
    ("CHANNEL_OPEN, MONEY", false, true, false),
    ("CHANNEL_OPEN, MONEY", true, true, false),
    ("CHANNEL_CLAIM, EVERYDAY", false, false, false),
    ("CHANNEL_CLAIM, EVERYDAY", false, true, false),
    ("CHANNEL_CLAIM, EVERYDAY", false, true, true),
    ("CHANNEL_CLOSE_COOP sent by the provider", false, true, false),
    ("CHANNEL_CLOSE_COOP sent by the provider", false, true, true),
    ("CHANNEL_CLOSE_COOP sent by the payer", false, true, false),
    ("CHANNEL_CLOSE_COOP sent by the payer", true, true, false),
    ("CHANNEL_CLAIM, EVERYDAY", false, true, false),
];

/// W's AccountPolicy as vectors_channels.py's `edge_policy` writes it: two
/// keyType 1 members, W's own key M0 and the backup key M1; MONEY M0 alone
/// or M0 and M1, POLICY both, RECOVERY M1, EVERYDAY M0 alone or both, STOP
/// M1; a daily limit of 100 and a recovery delay of 7 days; and when
/// `locked` a lock by M1, confirmed, since a minute before `now`, lapsing a
/// day after. W gets 10 more of the currency, as there, so a counted fee
/// leaves everydayReserve in it.
fn with_policy(
    st: &mut State,
    f: &Json,
    w: &B32,
    (money, everyday, locked): (bool, bool, bool),
    now: u64,
) -> Result<(), String> {
    let member = |id: B32| PolicyMember { kind: MEMBER_WALLET, id };
    let members = vec![member(*w), member(backup().key_id())];
    let rules = vec![
        (class::MONEY, if money { vec![m(0)] } else { both() }),
        (class::POLICY, both()),
        (class::RECOVERY, vec![m(1)]),
        (class::EVERYDAY, if everyday { vec![m(0)] } else { both() }),
        (class::STOP, vec![m(1)]),
    ];
    let mut rec = WalletRecord::first(wr::WalletPolicy::from_rules(members, rules, 100 * ONE, 7));
    if locked {
        rec.locks.lock = Some(wr::Lock {
            locker: backup().address(),
            confirmed: true,
            since_ms: now - 60_000,
            lapse_at_ms: now + DAY,
        });
    }
    let a = word_address(w).ok_or("a keyId that is no address word")?;
    let held = balance_of(st, f, w);
    let mut o = chain_state::Overlay::new(&*st);
    chain_exec::wallet::put(&mut o, &a, &rec, false).map_err(|e| format!("{e:?}"))?;
    typed::put(&mut o, &balance_key(f, w), &Balance { amount: held + 10 * ONE }).unwrap();
    let d = o.into_diff();
    st.apply(&d).unwrap();
    Ok(())
}

/// Step 9's bound for a wallet with a policy, as `tx` composes it: the
/// operation's own (`work::admission_bound`), W's AccountPolicy at its
/// most, and its class's reads at the read price (a CHANNEL_CLOSE_COOP's
/// Channel).
fn policy_bound(st: &State, r: &Rules, raw: &[u8], now: u64) -> Result<u64, String> {
    let a = envelope::admit(raw, r).map_err(|g| format!("steps 1 to 6 refuse it: {g}"))?;
    let own = work::admission_bound(&a.op, &a.tx.signatures, r, false).ok_or("no work bound")?;
    let w = word_address(&a.tx.header.key_id).ok_or("a keyId that is no address word")?;
    let reads = chain_exec::wallet::class_reads(st, r, &a.op, &w, now).map_err(|e| format!("{e:?}"))?;
    Ok(own + wr::WALLET_POLICY_READ_MAX + reads * r.prices().read())
}

/// A wallet with a policy (P61's `policy_edges`): W's record written as the
/// case has it, then the edge's outcome and step 9's bound; and for one
/// that runs, the bound's own edge, re-signed: one RU below it step 9
/// refuses it 0x1009, and at it the transaction runs.
fn policy_edge(
    base: &State,
    f: &Json,
    r: &Rules,
    block: Block,
    e: &Json,
    policy: (bool, bool, bool),
) -> Result<(), String> {
    let raw = x(&e["signedTx"]);
    let tx = SignedTx::decode(&raw).map_err(|g| format!("{g}"))?;
    let mut st = base.copy_full();
    with_policy(&mut st, f, &tx.header.key_id, policy, block.time_ms)?;
    let o = outcome(&st, r, &raw, block)?;
    held_to(&o, e)?;
    let bound = policy_bound(&st, r, &raw, block.time_ms)?;
    if bound != n(&e["step9Bound"]) {
        return Err(format!("step 9's bound {bound}, P61's {}", e["step9Bound"]));
    }
    if o.ran.is_none() {
        return Ok(());
    }
    let at = |max_work: u64| resign(&raw, |t| t.header.max_work = max_work);
    let below = outcome(&st, r, &at(bound - 1), block)?;
    if (below.stage, below.code) != ("step 9", codes::WORK_EXHAUSTED) {
        return Err(format!("one RU below the bound: {below:?}"));
    }
    let exact = outcome(&st, r, &at(bound), block)?;
    match exact.stage {
        "handler" => Ok(()),
        _ => Err(format!("at the bound: {exact:?}")),
    }
}

/// The FEE_SPONSOR_SET pair: step 6 for the body vectors_channels.py's
/// `edges` builds, an allowance for payer B whose ops list the edge's
/// operation, set by the address 0x...01 with notBefore a day in; P61's
/// `step6` its refusal, null for none.
fn sponsor_edge(r: &Rules, e: &Json) -> Result<(), String> {
    let op = code_of(&Json::from(s(&e["name"]).trim_start_matches("FEE_SPONSOR_SET listing ")));
    let payer_b = published_keys()[1].key_id();
    let body = FeeSponsorSet {
        beneficiaries: vec![Member { kind: member::ADDRESS, value: payer_b }],
        ops: vec![op],
        per_action_cap: ONE / 10,
        per_beneficiary_cap: 0,
        total_cap: ONE,
        per_beneficiary_day_cap: 0,
        per_beneficiary_day_fail_cap: 0,
        flags: 0,
        expires_at: 2 * DAY,
    };
    let mut sponsor_word = ZERO32;
    sponsor_word[31] = 1;
    let h = TxHeader { key_id: sponsor_word, not_before: DAY, ..TxHeader::default() };
    let got = sponsor::check_set(&body, &h, r).err();
    let want = match &e["step6"] {
        Json::Null => None,
        w => Some(Reject { code: code_of(&w["code"]), detail: u32::try_from(n(&w["detail"])).unwrap() }),
    };
    match got == want {
        true => Ok(()),
        false => Err(format!("step 6 gives {got:?}, P61's {want:?}")),
    }
}

/// P61's 20 edges, each on the sequence's state before its first claim at
/// that claim's block (vectors_channels.py's `EDGE_WORLD`): from its signed
/// bytes, or for the FEE_SPONSOR_SET pair its body.
#[test]
fn p61s_edges() {
    let (f, p) = (file(), p61());
    let seq = f["vectors"].as_array().unwrap();
    let first_claim = seq.iter().position(|v| op_type(v) == Some(ac::OPS[1])).unwrap();
    let base = sequence_to(&f, &p, first_claim);
    let v = &seq[first_claim];
    let (r, block) = (rules(&f, v), block_of(v));
    let edges = p["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 20);
    let mut policies = POLICY_EDGES.iter();
    let mut failed = Vec::new();
    for e in edges {
        let name = s(&e["name"]);
        let got = if name.starts_with("FEE_SPONSOR_SET") {
            sponsor_edge(&r, e)
        } else if let Some(case) = name.strip_prefix("a wallet with a policy: ") {
            let (start, money, everyday, locked) = *policies.next().expect("ten wallets with a policy");
            assert!(case.starts_with(start), "{name}: {start}");
            policy_edge(&base, &f, &r, block, e, (money, everyday, locked))
        } else {
            outcome(&base, &r, &x(&e["signedTx"]), block).and_then(|o| held_to(&o, e))
        };
        if let Err(why) = got {
            failed.push(format!("{name}: {why}"));
        }
    }
    assert!(policies.next().is_none(), "ten wallets with a policy");
    assert!(failed.is_empty(), "{} of 20 edges differ:\n{}", failed.len(), failed.join("\n"));
}
