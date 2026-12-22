//! 6529 AI's part A vectors for the model list (docs/chain-transactions-a.md
//! at draft A, the model list under 1.29's wallet policies), replayed
//! through the pipeline: chain-tx's `vectors/ai/chain-transactions-a-vectors.json`
//! (6529-ai draft A, the fixture manifest). The model list's are MODEL_REGISTER's
//! and MODEL_WITHDRAW's, 108: the 46 of the sequence, each on the state the
//! ones before it leave, which after the last holds the file's
//! `finalState` of the list's records; then the 62 crafted, each from its
//! own state. chain-tx's tests/ai_models_vectors.rs checks their bytes,
//! steps 1 to 6 one stage at a time, and step 8's signatures.
//!
//! **The rule set** is `Rules::ai_models_preview_at` on the vectors'
//! network at the rule version in force, the file's open-network row, 15,
//! unless the vector names another (`ruleVersionInForce`): the AI row's
//! definition over row 9, with its wallet policies, passkeys and
//! co-signers, and the list's `open` over it. Under a rule version before
//! the list's row, 12, it is the AI row's definition alone
//! (`Rules::ai_preview_at`), whose step 1 refuses the list's operations.
//!
//! **The steps.** Each vector is held to the step, code and detail it
//! names, each step where it runs: steps 1 to 6 from the bytes alone
//! (`envelope::admit`), which pass any other; step 8 from the signatures
//! alone (`envelope::verify_signature_with`, as the wallet's AccountPolicy
//! says: one P-256 key signs once, co-signers ascend and differ from entry
//! 0, and with no policy entry 0 is the wallet), which pass any later one;
//! step 7 and step 9's signer part (`STEP_9_SIGNER`: a signer no member or
//! a helper, a class's rule unmet, a safety lane, a tip without MONEY, a
//! lock, and a co-signer on a wallet with no policy) from
//! `tx::admit_signed_at`; and step 9's other checks (the nonce by
//! namespace, fee coverage, 1.29's daily fee allowance and reserve, the
//! work bound) and the handler from `tx::execute_charged`, with section
//! 6's fee and the allowance counted where admission says the signers make
//! it count, as a block counts it.
//!
//! **The figures.** For one that reaches step 9, `step9Bound` and
//! `leastMaxWork` against `work::admission_bound` and
//! `work::ai_models::least_max_work`, each with step 9's policy read at its
//! most, 48,240, where the wallet has a policy; for an executed one,
//! `opWork` (the policy read at 12 RU a byte and each co-signer's 7,400
//! within it), `sigWork` (90,000 or 135,000 an entry), `newStateBytes`
//! (the envelope's and the handler's), `envelopeStateBytes` (from state:
//! 146 for a namespace's first Nonce record, 90 for a Receivable, none
//! where they stand), `ruUsed`, the fee's base, tip room, tip, charge,
//! reserve and refund, the payer's balance before and after, and
//! `FeeSpend[W]` before and after where the charge counts; for one that
//! reaches step 8, each `preState` record against our state; and
//! `postState.changes` byte for byte, with no write outside them but the
//! envelope's, the fee's and FeeSpend's.
//!
//! **The currency.** The file runs before the switch: its signers'
//! balances and fees are in $fake6529, the list's currency, at the fee
//! floors it uses (rule version 5's, 1.6e12 a byte and 1.6e10 an RU).
//! Nothing of the list reads an asset: no body names one, and no record
//! holds money. FEE_POOL's sum is the chain's and isn't compared.
//!
//! **The other vectors.** The sequence's other transactions are the payment
//! channels' and the AI row's providers', which the list's rule set doesn't
//! run. Each one executed before the last model vector is stood in for by
//! what it does to a signer the list's vectors share: its envelope's writes
//! and its fee, when its payer's balance falls by the fee alone.
//!
//! **Crafted.** Each runs from the state after the sequence with its own
//! records in place (`crafted_state`): its `preState`, its wallet's
//! AccountPolicy (`walletPolicy`, none for a wallet with no policy), its
//! FeeSpend (`feeSpendRecord`), the records it names and doesn't read
//! (`craftedNotRead`), and its signer's nonce at the header's lane and its
//! payer's balance (`craftedContext`, or `stepNine` for one step 9
//! refuses).
//!
//! **Departures** from part A are a table keyed by vector name
//! (`DEPARTURES`), each row held to what its vector is
//! (`the_departures_are_whats_held`): the proved-class row's three, run
//! under its stand-in, 16, with AUDIT_REF_MAX 1, each with an AuditRef.
//! Rule version 12 takes no AuditRef, as no row of P61 does yet, so each
//! fails step 6, 0x0109 naming field 16, and writes nothing. The file's
//! other stand-ins, rule versions 12 and 15 and minTxRuleVersion 8, are the
//! rule sets this harness runs them under, and depart from nothing.

use std::collections::BTreeMap;

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Balance, FeeSpend, Nonce};
use chain_exec::{tx, Block, EntryOrdinal, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, family, family_of, HolderKind};
use chain_state::state::{Diff, StateScan, StateView};
use chain_state::State;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, WalletPolicy};
use chain_tx::hash::{hex, unhex, word_address, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::rules::Rules;
use chain_tx::schema::Reader;
use chain_tx::sig::Native;
use chain_tx::work;
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/../chain-tx/vectors/ai/chain-transactions-a-vectors.json", env!("CARGO_MANIFEST_DIR"));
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

fn is_model(v: &Json) -> bool {
    matches!(v["opType"].as_str(), Some("0x1001" | "0x1002"))
}

/// The fee floors the file's fees are at (rule version 5's, which the
/// switch keeps): 1.6e12 a byte, 1.6e10 an RU.
const BASE_FEES: [(u8, u128); 2] = [(1, 1_600_000_000_000), (2, 16_000_000_000)];

/// The rule set a vector runs under, at the rule version in force: the
/// open-network row's stand-in, 15, unless the vector names another. From
/// the model list's row on it is the list's, with the vector's
/// AuditRef taken; before it, the AI row's without the list.
fn rules(f: &Json, v: &Json) -> Rules {
    let version = v["ruleVersionInForce"]["inForce"].as_u64().or(f["ruleVersion"]["openNetworkRow"].as_u64()).unwrap();
    let (nid, version) = (x(&f["networkId"]).try_into().unwrap(), u32::try_from(version).unwrap());
    if u64::from(version) < f["ruleVersion"]["modelListRow"].as_u64().unwrap() {
        let r = Rules::ai_preview_at(nid, version);
        assert!(chain_tx::ai_models::OPS.iter().all(|c| !r.runs(*c, 1)));
        return r;
    }
    let r = Rules::ai_models_preview_at(nid, version);
    assert!(chain_tx::ai_models::OPS.iter().all(|c| r.runs(*c, 1)));
    r
}

/// Whether a vector is one of the proved-class row's, run with
/// AUDIT_REF_MAX 1 (`parameters`, which names nothing else) and an
/// AuditRef in its body.
fn proved_class(v: &Json) -> bool {
    let Some(p) = v["parameters"].as_object() else { return false };
    assert!(p.keys().all(|k| k == "AUDIT_REF_MAX"), "{}", s(&v["name"]));
    let proved = v["parameters"]["AUDIT_REF_MAX"].as_u64() == Some(1);
    assert!(!proved || v["body"]["auditRef"].as_array().is_some_and(|a| a.len() == 1), "{}", s(&v["name"]));
    proved
}

/// Whether a state key is one of the list's records: ModelEntry, and kind
/// 13's NumberCounter, NumberToId and IdToNumber.
fn listed(k: &[u8]) -> bool {
    match family_of(k) {
        Some(family::MODEL_ENTRY) => true,
        Some(family::NUMBER_COUNTER | family::NUMBER_TO_ID | family::ID_TO_NUMBER) => {
            k.get(2) == Some(&chain_tx::numbers::KIND_MODEL)
        }
        _ => false,
    }
}

/// Our state's listed records.
fn ours(st: &State) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    let kind = chain_tx::numbers::KIND_MODEL;
    for prefix in [
        family::MODEL_ENTRY.to_be_bytes().to_vec(),
        [&family::NUMBER_COUNTER.to_be_bytes()[..], &[kind]].concat(),
        [&family::NUMBER_TO_ID.to_be_bytes()[..], &[kind]].concat(),
        [&family::ID_TO_NUMBER.to_be_bytes()[..], &[kind]].concat(),
    ] {
        out.extend(st.range(&prefix, None, usize::MAX).unwrap());
    }
    out
}

/// A record's bytes as the file writes them, `null` for none.
fn bytes(j: &Json) -> Option<Vec<u8>> {
    if j.is_null() {
        None
    } else {
        Some(x(j))
    }
}

/// A wallet's $fake6529 Balance key: the list's currency before the switch.
fn balance_key(w: &B32) -> Vec<u8> {
    keys::balance(HolderKind::Address, w, &chain_tx::ids::asset_fake6529())
}

fn balance_of(st: &State, w: &B32) -> u128 {
    typed::get::<Balance, _>(st, &balance_key(w)).unwrap().amount
}

/// A fresh state with the file's `initialState`: each signer's balance in
/// $fake6529, the file's currency, under the state key the file gives.
fn genesis(f: &Json) -> State {
    let mut st = State::new();
    let mut d = Diff::new();
    assert_eq!(s(&f["assetId"]["currency"]), hex(&chain_tx::ids::asset_fake6529()), "the file's currency");
    for r in f["initialState"].as_array().unwrap() {
        assert_eq!(s(&r["family"]), "0x0901 Balance");
        assert_eq!(s(&r["key"]["assetId"]), s(&f["assetId"]["$fake6529"]), "the file's balances are $fake6529");
        let holder: B32 = x(&r["key"]["holder"]).try_into().unwrap();
        assert_eq!(x(&r["stateKey"]), balance_key(&holder));
        d.insert(balance_key(&holder), Some(x(&r["valueBytes"])));
    }
    st.apply(&d).unwrap();
    st
}

/// Why a vector departs from part A (`DEPARTURES`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    /// An AuditRef, run under the proved-class row's stand-in, 16, with
    /// AUDIT_REF_MAX 1: rule version 12 takes none, so step 6 refuses it,
    /// 0x0109 naming field 16, whatever part D's row would do with it.
    AuditRef,
}

/// Part A's vectors this harness holds to something else, by name, each
/// with its reason; `the_departures_are_whats_held` holds each row to what
/// its vector is.
const DEPARTURES: [(&str, Why); 3] = [
    ("MODEL_REGISTER accepted: an entry with an AuditRef, in the proved-class row", Why::AuditRef),
    ("MODEL_REGISTER refused: an AuditRef's commitScheme 2", Why::AuditRef),
    ("MODEL_REGISTER refused: an AuditRef naming a proof kind with no ACTIVE record", Why::AuditRef),
];

fn departure(v: &Json) -> Option<Why> {
    DEPARTURES.iter().find(|(n, _)| *n == s(&v["name"])).map(|(_, why)| *why)
}

/// The refusal a vector is held to at steps 1 to 9, with its step: its
/// own, or its departure's.
fn want_refusal(v: &Json) -> Option<(u64, Reject)> {
    if departure(v) == Some(Why::AuditRef) {
        return Some((6, Reject::field(codes::FIELD_BOUND, 16, 0)));
    }
    let e = &v["expected"];
    let step = e["refusedAtStep"].as_u64()?;
    Some((step, Reject { code: code_of(&e["code"]), detail: n(&e["detail"]) as u32 }))
}

fn code_of(v: &Json) -> u16 {
    u16::from_str_radix(s(v).trim_start_matches("0x"), 16).unwrap()
}

/// The codes of step 9's signer part, which `tx::admit_signed_at` runs
/// after steps 7 and 8 (1.29): a signer no member or a helper where one
/// can't sign, a class's rule unmet or a safety lane (header field 6), a
/// tip without MONEY, the wallet locked, and a co-signer on a wallet with
/// no policy. 0x010F is step 8's too; step 8's own check tells them apart.
const STEP_9_SIGNER: [u16; 5] = [
    codes::KEY_NOT_BOUND,
    codes::SIGNER_THRESHOLD,
    codes::TIP_NEEDS_MONEY,
    codes::WALLET_LOCKED,
    codes::SIGNATURE_LIST,
];

/// Whether wallet `w` (an address word) has an AccountPolicy.
fn has_policy(st: &State, w: &B32) -> Result<bool, String> {
    let a = word_address(w).ok_or("a keyId that is no address word")?;
    Ok(chain_exec::wallet::record_bytes(st, &a).map_err(|e| format!("{e:?}"))?.is_some())
}

/// Step 9's bound and the least maxWork that can't run out, each with the
/// policy read at its most where the wallet has a policy.
fn bounds(st: &State, a: &envelope::Admitted, r: &Rules) -> Result<(u64, u64), String> {
    let read = if has_policy(st, &a.tx.header.key_id)? { chain_tx::wallet_rules::WALLET_POLICY_READ_MAX } else { 0 };
    let bound = work::admission_bound(&a.op, &a.tx.signatures, r, false).ok_or("no work bound")? + read;
    let least = work::ai_models::least_max_work(&a.op, &a.tx.signatures, r).ok_or("no least maxWork")? + read;
    Ok((bound, least))
}

/// Step 9's figures against the vector's, where it gives them: `work`'s,
/// or `stepNine`'s bound for one step 9 refuses.
fn check_bounds(st: &State, a: &envelope::Admitted, r: &Rules, v: &Json) -> Result<(), String> {
    let (bound, least) = bounds(st, a, r)?;
    let w = &v["work"];
    let want = [("step9Bound", w["step9Bound"].as_u64().or(v["stepNine"]["step9Bound"].as_u64()), bound)];
    for (name, want, ours) in want.into_iter().chain([("leastMaxWork", w["leastMaxWork"].as_u64(), least)]) {
        if want.is_some_and(|w| w != ours) {
            return Err(format!("{name} {ours}, the vector's {}", want.unwrap()));
        }
    }
    Ok(())
}

fn header(v: &Json) -> TxHeader {
    TxHeader::decode(&mut Reader::new(&x(&v["tx"]["ceHeader"]))).unwrap()
}

/// What a vector the list's rule set doesn't run does to the signers the
/// list's vectors share, when it executed: its envelope's nonce and
/// Receivable, and its fee from the payer's balance, which the file shows
/// falling by the fee alone.
fn stand_in(st: &mut State, v: &Json) {
    if v["opType"].is_null() || v["expected"]["refusedAtStep"].as_u64().is_some() {
        return;
    }
    let h = header(v);
    let mut o = chain_state::Overlay::new(&*st);
    tx::envelope_writes(&mut o, &h, &[], &h.key_id, &[]).unwrap();
    let mut d = o.into_diff();
    let fee = &v["fee"];
    if let Some(charge) = fee["charge"].as_str() {
        let charge: u128 = charge.parse().unwrap();
        if let (Some(b), Some(a)) = (fee["payerBalanceBefore"].as_str(), fee["payerBalanceAfter"].as_str()) {
            let (b, a): (u128, u128) = (b.parse().unwrap(), a.parse().unwrap());
            assert_eq!(b - charge, a, "{}: the payer's balance falls by more than its fee", s(&v["name"]));
        }
        let k = balance_key(&h.key_id);
        let left = balance_of(st, &h.key_id) - charge;
        let mut o = chain_state::Overlay::new(&*st);
        typed::put(&mut o, &k, &Balance { amount: left }).unwrap();
        d.extend(o.into_diff());
    }
    st.apply(&d).unwrap();
}

/// Runs vector `v` on `st` with the transaction's bytes `raw`, and applies
/// what it wrote; an error names the first difference from `v`.
fn replay(st: &mut State, r: &Rules, v: &Json, raw: &[u8]) -> Result<(), String> {
    let e = &v["expected"];
    let block = Block { height: n(&v["block"]["height"]), time_ms: n(&v["block"]["timeMs"]) };
    let want = want_refusal(v);
    let step_of = |want: Option<(u64, Reject)>| want.map(|(step, _)| step);
    // A transaction that reaches step 8 lists the records its handler and
    // its envelope read, present or absent.
    if want.is_none_or(|(step, _)| step >= 8) {
        for p in v["preState"].as_array().unwrap() {
            if st.get(&x(&p["stateKey"])).unwrap() != bytes(&p["valueBytes"]) {
                return Err(format!("preState's {} differs from the state", s(&p["stateKey"])));
            }
        }
    }
    // A departure's refusal writes nothing, whatever part A's row writes.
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
    // Steps 1 to 6, from the bytes alone.
    let stateless = match envelope::admit(raw, r) {
        Err(got) if step_of(want).is_some_and(|s| s <= 6) => return nothing(got),
        Err(got) => return Err(format!("refused at steps 1 to 6 with {got}, the vector expects {want:?}")),
        Ok(_) if step_of(want).is_some_and(|s| s <= 6) => {
            return Err(format!("steps 1 to 6 pass it, the vector expects {want:?}"))
        }
        Ok(a) => a,
    };
    // Step 8, from the signatures alone, as the wallet's AccountPolicy
    // says (step 7, the window, comes before it).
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
    // Step 7, and step 9's signer part, from admission.
    let signer_part =
        |w: Option<(u64, Reject)>| w.is_some_and(|(step, r)| step == 9 && STEP_9_SIGNER.contains(&r.code));
    let (a, signers) = match tx::admit_signed_at(&*st, raw, r, &block, &Native) {
        Ok(ok) => ok,
        Err(Fail::Rule(got)) if step_of(want) == Some(7) => return nothing(got),
        Err(Fail::Rule(got)) if signer_part(want) => {
            check_bounds(st, &stateless, r, v)?;
            return nothing(got);
        }
        Err(Fail::Rule(got)) => return Err(format!("refused in admission with {got}, the vector expects {want:?}")),
        Err(Fail::Stop(e)) => return Err(format!("stopped: {e:?}")),
    };
    if step_of(want).is_some_and(|s| s <= 8) || signer_part(want) {
        return Err(format!("admitted, the vector expects {want:?}"));
    }
    check_bounds(st, &a, r, v)?;
    let fee = &v["fee"];
    let payer = a.tx.header.key_id;
    let spend_before = chain_exec::fees::spent_today(&*st, &payer, block.time_ms).map_err(|e| format!("{e:?}"))?;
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
    if balance_of(st, &payer) != amount(&fee["payerBalanceBefore"]) {
        return Err(format!("the payer held {}, the vector's {}", balance_of(st, &payer), fee["payerBalanceBefore"]));
    }
    let w = &v["work"];
    let sig_work = work::signatures_work(&a.tx.signatures).ok_or("no sigWork")?;
    let got = [
        ("code", u64::from(ex.code), u64::from(code_of(&e["code"]))),
        ("detail", u64::from(ex.detail), n(&e["detail"])),
        ("opWork", ex.op_work, n(&w["opWork"])),
        ("sigWork", sig_work, n(&w["sigWork"])),
        ("newStateBytes", ex.envelope_bytes + ex.handler_bytes, n(&w["newStateBytes"])),
        ("envelopeStateBytes", ex.envelope_bytes, n(&w["envelopeStateBytes"])),
        ("ruUsed", ex.ru_used, n(&w["ruUsed"])),
    ];
    for (name, value, want) in got {
        if value != want {
            return Err(format!("{name} {value}, the vector's {want}"));
        }
    }
    // The fee, section 6's, in $fake6529 at the file's floors.
    let charge = ex.fee.ok_or("no fee step ran")?;
    let fee_terms = [
        ("base", charge.base, amount(&fee["base"])),
        ("tipRoom", charge.tip_room, amount(&fee["tipRoom"])),
        ("tip", charge.tip, amount(&fee["tip"])),
        ("charge", charge.charge, amount(&fee["charge"])),
        ("reserve", charge.charge + charge.refund, amount(&fee["reserve"])),
        ("refund", charge.refund, amount(&fee["refund"])),
    ];
    for (name, value, want) in fee_terms {
        if value != want {
            return Err(format!("the fee's {name} {value}, the vector's {want}"));
        }
    }
    // Its writes outside the list's records: the envelope's (the namespace's
    // Nonce, and the Receivables of the wallet and of each entry's key),
    // the fee's (balances and fee shares, and for a tip the awards' records
    // it enrols the proposer key's bucket in, families 0x0910 to 0x091F)
    // and FeeSpend's.
    let h = &a.tx.header;
    let wallet = word_address(&h.key_id).ok_or("a keyId that is no address word")?;
    let mut envelope = vec![keys::nonce(&h.principal, &h.key_id, h.nonce_lane), keys::receivable(&wallet)];
    for e in v["entrySigners"].as_array().into_iter().flatten() {
        envelope.push(keys::receivable(&x(&e["keyAddress"]).try_into().map_err(|_| "a key address")?));
    }
    let tip_awards = |f: u16| charge.tip > 0 && (family::SETTLE_CURSOR..=family::OFF_ROSTER_WALK).contains(&f);
    let fee_write = |k: &[u8]| match family_of(k) {
        Some(family::BALANCE | family::FEE_SHARE | family::FEE_SHARES | family::FEE_SPEND) => true,
        Some(f) => tip_awards(f),
        None => false,
    };
    if let Some(k) = ex.diff.keys().find(|k| !listed(k) && !envelope.contains(*k) && !fee_write(k)) {
        return Err(format!("a write outside the list's records, the envelope's and the fee's: {}", hex(k)));
    }
    // Its writes in the list's records, byte for byte, each against the
    // record before it.
    let wrote: BTreeMap<Vec<u8>, Option<Vec<u8>>> =
        ex.diff.iter().filter(|(k, _)| listed(k)).map(|(k, v)| (k.clone(), v.clone())).collect();
    let mut want_writes = BTreeMap::new();
    for c in &changes {
        let k = x(&c["stateKey"]);
        if st.get(&k).unwrap() != bytes(&c["beforeBytes"]) {
            return Err(format!("the record before {} differs", s(&c["stateKey"])));
        }
        want_writes.insert(k, bytes(&c["afterBytes"]));
    }
    if !wrote.keys().eq(want_writes.keys()) {
        let show = |m: &BTreeMap<Vec<u8>, Option<Vec<u8>>>| m.keys().map(Vec::as_slice).map(hex).collect::<Vec<_>>();
        return Err(format!("writes {:?}, the vector's {:?}", show(&wrote), show(&want_writes)));
    }
    if let Some((k, _)) = wrote.iter().find(|(k, v)| want_writes.get(*k) != Some(*v)) {
        return Err(format!("the write of {} differs from the vector's afterBytes", hex(k)));
    }
    st.apply(&ex.diff).unwrap();
    if balance_of(st, &payer) != amount(&fee["payerBalanceAfter"]) {
        return Err(format!(
            "the payer holds {} after, the vector's {}",
            balance_of(st, &payer),
            fee["payerBalanceAfter"]
        ));
    }
    // FeeSpend[W], where the charge counts; untouched otherwise.
    let spend_after = chain_exec::fees::spent_today(&*st, &payer, block.time_ms).map_err(|e| format!("{e:?}"))?;
    let spend = &fee["feeSpend"];
    let want_spend = match spend.is_null() {
        true => (spend_before, spend_before),
        false => (amount(&spend["spentBefore"]), amount(&spend["spentAfter"])),
    };
    if (spend_before, spend_after) != want_spend {
        return Err(format!("FeeSpend {spend_before} then {spend_after}, the vector's {want_spend:?}"));
    }
    if !spend.is_null() && n(&spend["day"]) != block.time_ms / 86_400_000 {
        return Err(format!("FeeSpend's day {}, the block's {}", spend["day"], block.time_ms / 86_400_000));
    }
    Ok(())
}

/// The sequence up to its last model vector on a fresh state: each model
/// vector replayed, each other executed one stood in for. Returns the state
/// after it and how many it replayed.
fn the_sequence(f: &Json) -> (State, usize) {
    let mut st = genesis(f);
    let seq = f["vectors"].as_array().unwrap();
    let last = seq.iter().rposition(is_model).unwrap();
    let mut replayed = 0;
    for (i, v) in seq[..=last].iter().enumerate() {
        if !is_model(v) {
            stand_in(&mut st, v);
            continue;
        }
        let raw = x(&v["tx"]["signedTx"]);
        replay(&mut st, &rules(f, v), v, &raw).unwrap_or_else(|e| panic!("vector {i}, {}: {e}", s(&v["name"])));
        replayed += 1;
    }
    (st, replayed)
}

/// A file's records of the list's families, as a state's.
fn records(list: &Json) -> BTreeMap<Vec<u8>, Vec<u8>> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|r| (x(&r["stateKey"]), x(&r["valueBytes"])))
        .filter(|(k, _)| listed(k))
        .collect()
}

#[test]
fn the_46_in_sequence_end_at_the_final_state() {
    let f = file();
    let (st, replayed) = the_sequence(&f);
    assert_eq!(replayed, 46);
    // The list's records at the file's end, byte for byte: no later vector
    // writes one. Five entries, numbered 1 to 5 in the order they were
    // first listed; one WITHDRAWN and listed again, which kept its number.
    assert_eq!(ours(&st), records(&f["finalState"]));
    let entries = ours(&st).keys().filter(|k| family_of(k) == Some(family::MODEL_ENTRY)).count();
    let counter = chain_exec::numbers::next(&st, chain_exec::numbers::kind::MODEL, &ZERO32).unwrap();
    assert_eq!((entries, counter), (5, 6));
}

/// Crafted vector `v`'s state: the state after the sequence with its own
/// records in place, its `preState`, its wallet's AccountPolicy
/// (`walletPolicy`, absent for a wallet with no policy), its FeeSpend
/// (`feeSpendRecord`) and the records it names and doesn't read
/// (`craftedNotRead`); its signer's nonce at the header's lane where
/// `preState` doesn't list that namespace's record, and its payer's
/// balance (`craftedContext`, or `stepNine` for one step 9 refuses).
fn crafted_state(after: &State, v: &Json) -> State {
    let mut st = after.copy_full();
    let mut d: Diff =
        v["preState"].as_array().unwrap().iter().map(|p| (x(&p["stateKey"]), bytes(&p["valueBytes"]))).collect();
    let policy = &v["walletPolicy"];
    if !policy.is_null() {
        d.insert(x(&policy["stateKey"]), bytes(&policy["valueBytes"]));
    }
    let ctx = &v["craftedContext"];
    for r in ctx["craftedNotRead"].as_array().into_iter().flatten() {
        d.insert(x(&r["stateKey"]), bytes(&r["valueBytes"]));
    }
    st.apply(&d).unwrap();
    let h = header(v);
    let mut o = chain_state::Overlay::new(&st);
    let nonce_key = keys::nonce(&ZERO32, &h.key_id, h.nonce_lane);
    let nonce = ctx["signerNonce"].as_u64().or(v["stepNine"]["nonceExpected"].as_u64());
    // A namespace's first transaction has no record, not one of 0.
    if let Some(next) = nonce.filter(|next| *next > 0 && !d.contains_key(&nonce_key)) {
        typed::put(&mut o, &nonce_key, &Nonce { next }).unwrap();
    }
    let balance = v["fee"]["payerBalanceBefore"].as_str().or(v["stepNine"]["payerBalance"].as_str());
    if let Some(b) = balance {
        typed::put(&mut o, &balance_key(&h.key_id), &Balance { amount: b.parse().unwrap() }).unwrap();
    }
    let spend = &v["feeSpendRecord"];
    if !spend.is_null() {
        let rec = FeeSpend { day: n(&spend["day"]) as u32, spent: amount(&spend["spent"]) };
        typed::put(&mut o, &keys::fee_spend(&h.key_id), &rec).unwrap();
    }
    let d = o.into_diff();
    st.apply(&d).unwrap();
    if let Some(first) = ctx["envelopeFirstUse"].as_bool() {
        let receivable = st.get(&keys::receivable(&word_address(&h.key_id).unwrap())).unwrap().is_some();
        let lane_first = st.get(&nonce_key).unwrap().is_none();
        assert_eq!(!receivable || lane_first, first, "{}: envelopeFirstUse", s(&v["name"]));
    }
    st
}

/// The 62 crafted, each from its own state (`crafted_state`): every one
/// replayed by name, the proved-class row's three held to step 6
/// (`DEPARTURES`).
#[test]
fn the_crafted_ones() {
    let f = file();
    let (after, _) = the_sequence(&f);
    let crafted: Vec<&Json> = f["craftedVectors"].as_array().unwrap().iter().filter(|v| is_model(v)).collect();
    assert_eq!(crafted.len(), 62);
    let mut failed = Vec::new();
    for v in &crafted {
        let name = s(&v["name"]);
        let mut st = crafted_state(&after, v);
        if let Err(e) = replay(&mut st, &rules(&f, v), v, &x(&v["tx"]["signedTx"])) {
            failed.push(format!("{name}: {e}"));
        }
    }
    assert!(failed.is_empty(), "{} of 62 crafted differ:\n{}", failed.len(), failed.join("\n"));
}

/// The 52 since draft B by name, each replayed as `the_crafted_ones` does
/// and named here so a renamed or dropped one is seen: crafted 305 to 347
/// and 381 to 389, which between them hold step 5, 8 and 9's order, both
/// signature works, the policy read and the co-signers' reads, the bound's
/// 48,240, the envelope from state by nonce namespace, FeeSpend on a
/// failed handler's counted charge, and the three rules 0x010F names.
#[test]
fn the_52_since_f33d700_by_name() {
    let f = file();
    let crafted = f["craftedVectors"].as_array().unwrap();
    let new: Vec<&Json> = crafted[305..=347].iter().chain(&crafted[381..=389]).collect();
    assert_eq!(new.len(), 52);
    assert!(new.iter().all(|v| is_model(v)));
    let names: Vec<&str> = new.iter().map(|v| s(&v["name"])).collect();
    for want in [
        "MODEL_REGISTER refused: P alone sends a REGISTERED entry's own body",
        "MODEL_REGISTER refused: P, B and Q, who meet MONEY but not by the minimal-set rule",
        "MODEL_REGISTER accepted: P alone at its lock's lapseAtMs",
        "MODEL_REGISTER refused: P alone at nonceLane 8",
        "MODEL_REGISTER accepted: P and B at nonceLane 8, the lane's first transaction",
        "MODEL_REGISTER accepted: P alone for wallet X under the fixture, its first nonceLane 0 transaction",
        "MODEL_REGISTER refused: P with P's own point as a keyType 5 co-signer",
        "MODEL_REGISTER refused: Q with Q as a co-signer",
        "MODEL_REGISTER refused: P with Q and B, co-signers out of order",
    ] {
        assert!(names.contains(&want), "{want}");
    }
    let (after, _) = the_sequence(&f);
    let mut failed = Vec::new();
    for v in &new {
        let mut st = crafted_state(&after, v);
        if let Err(e) = replay(&mut st, &rules(&f, v), v, &x(&v["tx"]["signedTx"])) {
            failed.push(format!("{}: {e}", s(&v["name"])));
        }
    }
    assert!(failed.is_empty(), "{} of 52 differ:\n{}", failed.len(), failed.join("\n"));
    // The particular figures the file's fixture pins, read off the vectors.
    let by = |name: &str| *new.iter().find(|v| s(&v["name"]) == name).unwrap();
    let w = |name: &str, field: &str| n(&by(name)["work"][field]);
    let p_alone = "MODEL_REGISTER accepted: the passkey P alone, which meets EVERYDAY, on a wallet whose policy leaves its own key out";
    assert_eq!(
        (w(p_alone, "sigWork"), w(p_alone, "policyRead"), w(p_alone, "policyReadInBound")),
        (135_000, 3_588, 48_240)
    );
    let lane_8 = "MODEL_REGISTER accepted: P and B at nonceLane 8, the lane's first transaction";
    assert_eq!((w(lane_8, "cosignerReads"), w(lane_8, "envelopeStateBytes")), (7_400, 146));
    let x_first = "MODEL_REGISTER accepted: P alone for wallet X under the fixture, its first nonceLane 0 transaction";
    assert_eq!(w(x_first, "envelopeStateBytes"), 146);
    let failed_handler = by("MODEL_REGISTER refused: P alone sends a REGISTERED entry's own body");
    assert_eq!(s(&failed_handler["expected"]["code"]), "0x1003");
    assert_ne!(failed_handler["fee"]["feeSpend"]["spentAfter"], failed_handler["fee"]["feeSpend"]["spentBefore"]);
    for (name, item) in [
        ("MODEL_REGISTER refused: P with P's own point as a keyType 5 co-signer", 2),
        ("MODEL_REGISTER refused: Q with Q as a co-signer", 2),
        ("MODEL_REGISTER refused: P with Q and B, co-signers out of order", 3),
    ] {
        let e = &by(name)["expected"];
        let want = Reject::signatures(codes::SIGNATURE_LIST, item);
        assert_eq!(
            (e["refusedAtStep"].as_u64(), code_of(&e["code"]), n(&e["detail"]) as u32),
            (Some(8), want.code, want.detail)
        );
    }
    let tips: Vec<&Json> =
        new.iter().copied().filter(|v| code_of(&v["expected"]["code"]) == codes::TIP_NEEDS_MONEY).collect();
    assert!(tips.iter().any(|v| n(&v["expected"]["detail"]) == 17_760_256));
}

/// Each departure's row is what its vector is: the proved-class row's
/// three, each under rule version 16 with AUDIT_REF_MAX 1 and an AuditRef,
/// and every such vector is in the table.
#[test]
fn the_departures_are_whats_held() {
    let f = file();
    let all: Vec<&Json> = f["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .chain(f["craftedVectors"].as_array().unwrap())
        .filter(|v| is_model(v))
        .collect();
    for (name, why) in DEPARTURES {
        let v = all.iter().find(|v| s(&v["name"]) == name).unwrap_or_else(|| panic!("{name}: no such vector"));
        match why {
            Why::AuditRef => assert!(proved_class(v), "{name}"),
        }
    }
    let proved = all.iter().filter(|v| proved_class(v)).count();
    assert_eq!(proved, DEPARTURES.len());
}

/// The first accepted model vector, the list's first entry, and the state
/// the vectors before it leave.
fn the_first_entry(f: &Json) -> (State, Json) {
    let seq = f["vectors"].as_array().unwrap();
    let at = seq.iter().position(|v| is_model(v) && v["expected"]["code"] == "0x0000").unwrap();
    let mut st = genesis(f);
    for v in &seq[..at] {
        if is_model(v) {
            replay(&mut st, &rules(f, v), v, &x(&v["tx"]["signedTx"])).unwrap();
        } else {
            stand_in(&mut st, v);
        }
    }
    (st, seq[at].clone())
}

/// The comparison fails a vector whose body has one bit flipped: a byte of
/// `filesRoot`, so step 6 still passes, the txId moves, and step 8 finds
/// the signature recovers another wallet (0x0201, entry 1).
#[test]
fn a_flipped_body_bit_fails() {
    let f = file();
    let (st, v) = the_first_entry(&f);
    let r = rules(&f, &v);
    let raw = x(&v["tx"]["signedTx"]);
    let root = x(&v["body"]["filesRoot"]);
    let at = raw.windows(root.len()).position(|w| w == root.as_slice()).unwrap();
    let mut flipped = raw.clone();
    flipped[at + 31] ^= 1;
    let bad = Reject::signatures(chain_tx::codes::BAD_SIGNATURE, 1);
    let want = format!("refused at step 8 with {bad}, the vector expects None");
    assert_eq!(replay(&mut st.copy_full(), &r, &v, &flipped), Err(want));
    replay(&mut st.copy_full(), &r, &v, &raw).unwrap();
}

/// The comparison fails a vector that expects one RU more than it uses,
/// and one whose fee expects one base unit more.
#[test]
fn one_more_expected_ru_or_base_unit_fails() {
    let f = file();
    let (st, mut v) = the_first_entry(&f);
    let r = rules(&f, &v);
    let raw = x(&v["tx"]["signedTx"]);
    let ru = n(&v["work"]["ruUsed"]);
    v["work"]["ruUsed"] = Json::from(ru + 1);
    assert_eq!(replay(&mut st.copy_full(), &r, &v, &raw), Err(format!("ruUsed {ru}, the vector's {}", ru + 1)));
    v["work"]["ruUsed"] = Json::from(ru);
    let base = amount(&v["fee"]["base"]);
    v["fee"]["base"] = Json::from((base + 1).to_string());
    assert_eq!(
        replay(&mut st.copy_full(), &r, &v, &raw),
        Err(format!("the fee's base {base}, the vector's {}", base + 1))
    );
    v["fee"]["base"] = Json::from(base.to_string());
    replay(&mut st.copy_full(), &r, &v, &raw).unwrap();
}

/// The comparison fails a vector whose expected afterBytes differ from the
/// write in one byte: the ModelEntry record's last byte.
#[test]
fn one_changed_after_byte_fails() {
    let f = file();
    let (st, mut v) = the_first_entry(&f);
    let r = rules(&f, &v);
    let c = &mut v["postState"]["changes"][0];
    assert_eq!(s(&c["family"]), "0x1201 ModelEntry");
    let mut after = x(&c["afterBytes"]);
    let key = s(&c["stateKey"]).to_string();
    *after.last_mut().unwrap() ^= 1;
    c["afterBytes"] = Json::from(hex(&after));
    let raw = x(&v["tx"]["signedTx"]);
    let want = format!("the write of {key} differs from the vector's afterBytes");
    assert_eq!(replay(&mut st.copy_full(), &r, &v, &raw), Err(want));
}

/// ModelEntry's layout as the file's `families` gives it: the key, and the
/// value's twenty fields in order, each of the same type, with the CE
/// maxima the file leaves out (Cids 64 bytes, one AuditRef).
#[test]
fn the_files_model_entry_is_ours() {
    let f = file();
    let fam = &f["families"]["0x1201 ModelEntry"];
    assert_eq!(fam["schemaVersion"].as_u64(), Some(1));
    let d = chain_state::records::family(family::MODEL_ENTRY).unwrap();
    // `bytes<=64` and `list<AuditRef><=1` as the file writes them.
    let ours = |fields: &chain_tx::schema::Fields| -> Vec<String> {
        fields
            .iter()
            .map(|(name, t)| {
                let t = chain_state::records::type_name(t);
                format!("{} {name}", t.split("<=").next().unwrap())
            })
            .collect()
    };
    let theirs = |j: &Json| -> Vec<String> { j.as_array().unwrap().iter().map(|t| s(t).to_string()).collect() };
    assert_eq!(ours(d.key_fields()), theirs(&fam["key"]));
    assert_eq!(ours(d.value_fields()), theirs(&fam["value"]));
}
