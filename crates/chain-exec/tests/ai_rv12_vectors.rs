//! 6529 AI's vectors for the AI row through rule version 12 (6529 AI's
//! docs/chain-transactions.md, "Rule version 12: the first cut
//! under wallet policies"), replayed through the pipeline: chain-tx's
//! `vectors/ai/chain-transactions-vectors-rv12.json` (6529-ai draft A,
//! the fixture manifest). All 188 by name: the 117 in sequence, each on the
//! state the ones before it leave, which after the last is the file's
//! `finalState`; then the 71 crafted, each from its own `preState`. The
//! first cut's tests/ai_vectors.rs keeps draft B's 143 for rule version 10.
//!
//! **The rule set** is the rule version in force at a vector's block: its
//! block's `ruleVersion`, else its header's. Rule version 10 is the AI
//! row over row 9 (`Rules::ai_preview_at`), and rule version 11 the same
//! with rule version 11's fee sponsors (`Rules::ai_sponsors_preview_at`,
//! 1.34): the three take one keyType-1 signature, and the signed form
//! fails while `account` has a wallet policy, the read made without
//! charge. Rule version 12 is the model list's rule set over rule version
//! 11's, with rule version 12's change to the row
//! (`Rules::ai_models_preview_at`, `ai::open_wallet_signers`): the three
//! take 1.32's co-signers and 1.29's passkeys at entry 0, and the signed
//! form's policy read costs 3,700, and nothing when the poster is
//! `account`.
//!
//! **The state.** Every admitted vector lists the records it reads beyond
//! the three families: the envelope's Nonce and the signer's Receivable,
//! and under a wallet policy the AccountPolicy records step 8 and the
//! handler read, a null value where one is absent. In the sequence ours
//! must equal them; a crafted vector's are seeded from them, as its
//! listed records of the three families and kind 11's numbers replace
//! ours, and its RandaoMix record is loaded as the chain holds it
//! (`load_randao`).
//!
//! **The comparison** (`replay`) is the first cut's: steps 1 to 6 alone
//! (`envelope::admit`) give a refusal the vector puts there and pass any
//! other; then through `tx::admit_signed_at` (steps 1 to 8, ending in step
//! 9's signer resolution, so a step-9 refusal of a signer, 0x0205, 0x0212
//! or 0x010F, comes from it) and `tx::execute_signed` (step 9 and the
//! handler), the step, code and detail; `leastMaxWork`, for every vector
//! that reaches step 9, against `work::admission_bound` with step 9's
//! policy read at its most, 48,240, where the signing wallet has a policy
//! (1.29); for an executed one `opWork`, `sigWork`,
//! `newStateBytes`, `envelopeStateBytes` and `ruUsed`; and
//! `postState.changes` byte for byte, with no write outside them but the
//! envelope's, the Nonce and the Receivables of entry 0's wallet and its
//! co-signers. No fee step runs here.

use std::collections::{BTreeMap, BTreeSet};

#[path = "common/ai_keys.rs"]
mod ai_keys;

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Balance, Nonce};
use chain_exec::{tx, Block, ClockEntry, EntryOrdinal, Env, EpochClock, Fail, Params, TxOutcome};
use chain_state::keys::{self, family, family_of, HolderKind};
use chain_state::state::{Diff, StateScan, StateView};
use chain_state::State;
use chain_tx::ai;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, Admitted, SignedTx};
use chain_tx::hash::{address_word, hex, unhex, word_address, B32, ZERO32};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::work;
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/../chain-tx/vectors/ai/chain-transactions-vectors-rv12.json", env!("CARGO_MANIFEST_DIR"));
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

/// The rule version in force at a vector's block: its block's, else its
/// header's, else the file's.
fn rule_version(f: &Json, v: &Json) -> u32 {
    let header = SignedTx::decode(&x(&v["tx"]["signedTx"])).ok().map(|t| u64::from(t.header.rule_version));
    let rv = v["block"]["ruleVersion"].as_u64().or(header).unwrap_or_else(|| n(&f["ruleVersion"]));
    u32::try_from(rv).unwrap()
}

/// The rule set at `version`: rule versions 10 and 11 the AI row over row
/// 9; 12 with the model list and rule version 12's change to the row.
fn rules_at(f: &Json, version: u32) -> Rules {
    let nid: B32 = x(&f["networkId"]).try_into().unwrap();
    let r = match version {
        10 => Rules::ai_preview_at(nid, version),
        11 => Rules::ai_sponsors_preview_at(nid, version),
        12 => Rules::ai_models_preview_at(nid, version),
        other => panic!("no rule set for rule version {other}"),
    };
    assert!(ai::OPS.iter().all(|c| r.runs(*c, 1)));
    assert!(ai::signed_grant_reads_policy(&r));
    assert_eq!(ai::signed_grant_prices_policy_read(&r), version == 12);
    r
}

/// Whether a state key is one of the three families or kind 11's numbers.
fn listed(k: &[u8]) -> bool {
    match family_of(k) {
        Some(family::PROVIDER | family::SERVING_KEY | family::SERVING_KEY_OWNER) => true,
        Some(family::NUMBER_COUNTER | family::NUMBER_TO_ID | family::ID_TO_NUMBER) => {
            k.get(2) == Some(&chain_tx::numbers::KIND_PROVIDER)
        }
        _ => false,
    }
}

/// Whether a state key is one a vector lists beside them: the envelope's
/// Nonce and Receivable, and a wallet's AccountPolicy.
fn beside(k: &[u8]) -> bool {
    matches!(family_of(k), Some(family::NONCE | family::RECEIVABLE | family::ACCOUNT_POLICY))
}

/// Our state's listed records.
fn ours(st: &State) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    for prefix in [
        family::PROVIDER.to_be_bytes().to_vec(),
        family::SERVING_KEY.to_be_bytes().to_vec(),
        family::SERVING_KEY_OWNER.to_be_bytes().to_vec(),
        [&family::NUMBER_COUNTER.to_be_bytes()[..], &[chain_tx::numbers::KIND_PROVIDER]].concat(),
        [&family::NUMBER_TO_ID.to_be_bytes()[..], &[chain_tx::numbers::KIND_PROVIDER]].concat(),
        [&family::ID_TO_NUMBER.to_be_bytes()[..], &[chain_tx::numbers::KIND_PROVIDER]].concat(),
    ] {
        out.extend(st.range(&prefix, None, usize::MAX).unwrap());
    }
    out
}

/// The RandaoMix record a signed grant's vector lists, with its value,
/// `None` where the chain no longer holds it.
type Randao = Option<(Vec<u8>, Option<Vec<u8>>)>;

/// A vector's `preState`: the three families' records and kind 11's
/// numbers; the Nonce, Receivable and AccountPolicy records beside them,
/// `None` for one absent; and apart its RandaoMix record.
struct Pre {
    listed: BTreeMap<Vec<u8>, Vec<u8>>,
    beside: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    randao: Randao,
}

fn pre_state(v: &Json) -> Pre {
    let mut pre = Pre { listed: BTreeMap::new(), beside: BTreeMap::new(), randao: None };
    for r in v["preState"].as_array().unwrap() {
        let k = x(&r["stateKey"]);
        let value = (!r["valueBytes"].is_null()).then(|| x(&r["valueBytes"]));
        if family_of(&k) == Some(family::RANDAO_MIX) {
            assert!(pre.randao.is_none(), "{}: one RandaoMix record", s(&v["name"]));
            pre.randao = Some((k, value));
        } else if beside(&k) {
            pre.beside.insert(k, value);
        } else {
            assert!(listed(&k), "{}: a record of no listed family, {}", s(&v["name"]), hex(&k));
            pre.listed.insert(k, value.expect("a listed record has a value"));
        }
    }
    pre
}

/// The vector's epoch clock: the file's from `genesisMs`, or the entries
/// its `randao.slotClock` gives.
fn clock(f: &Json, v: &Json) -> EpochClock {
    let entry = |e: &Json| ClockEntry {
        activation_ms: n(&e["activationTimeMs"]),
        first_slot: 0,
        first_epoch: n(&e["firstEpoch"]),
        slot_ms: n(&e["slotMs"]),
        slots_per_epoch: n(&e["slotsPerEpoch"]),
    };
    let entries = match v["randao"]["slotClock"].as_array() {
        Some(list) => with_first_slots(v, list.iter().map(entry).collect()),
        None => {
            let c = &f["slotClock"];
            let first = ClockEntry {
                activation_ms: n(&c["genesisMs"]),
                first_slot: 0,
                first_epoch: 0,
                slot_ms: n(&c["slotMs"]),
                slots_per_epoch: n(&c["slotsPerEpoch"]),
            };
            vec![first]
        }
    };
    EpochClock::new(entries).unwrap_or_else(|| panic!("{}: a slot clock 3.4 accepts", s(&v["name"])))
}

/// 3.4's rule 4: each later entry's first slot from the one before it,
/// `activationSlot_(i-1) + (activationTimeMs_i - activationTimeMs_(i-1)) /
/// slotMs_(i-1)`, which vector `v`'s list leaves out. A list whose times
/// don't ascend, with a slot of 0 ms or past u64 stops the test, naming
/// the vector.
fn with_first_slots(v: &Json, entries: Vec<ClockEntry>) -> Vec<ClockEntry> {
    let mut out: Vec<ClockEntry> = Vec::with_capacity(entries.len());
    for e in entries {
        let first_slot = match out.last() {
            None => 0,
            Some(p) => e
                .activation_ms
                .checked_sub(p.activation_ms)
                .and_then(|dt| dt.checked_div(p.slot_ms))
                .and_then(|slots| p.first_slot.checked_add(slots))
                .unwrap_or_else(|| panic!("{}: a slot clock whose entries give first slots", s(&v["name"]))),
        };
        out.push(ClockEntry { first_slot, ..e });
    }
    out
}

/// The vector's chain under `r`: its keep and its clock.
fn chain_of(f: &Json, v: &Json, r: &Rules) -> Result<Params, String> {
    let keep = v["randao"]["randaoKeepMs"].as_u64().unwrap_or_else(|| n(&f["randaoMix"]["keepMs"]));
    let rules = Rules { randao_keep_ms: keep, ..r.clone() };
    if !rules.faults().is_empty() {
        return Err(format!("the vector's rule set: {:?}", rules.faults()));
    }
    Ok(Params { epochs: clock(f, v), ..Params::new(rules) })
}

/// A signed grant's RANDAO state, as the chain's 4.5 left it at the block
/// before the vector's, against the vector's `randao` and the record it
/// lists for the anchor; the record loaded into `st` as the chain holds
/// it.
fn load_randao(st: &mut State, f: &Json, v: &Json, p: &Params, randao: Randao) -> Result<(), String> {
    let Some((k, value)) = randao else { return Ok(()) };
    let r = &v["randao"];
    let (last, oldest, parent) = (n(&r["lastEpoch"]), n(&r["oldestEpoch"]), n(&r["parentTimeMs"]));
    if p.epochs.epoch_at(parent) != last {
        return Err(format!("lastEpoch {last}, the block before's epoch {}", p.epochs.epoch_at(parent)));
    }
    let genesis = &f["slotClock"]["genesisMs"];
    let activation = r["slotClock"][0]["activationTimeMs"].as_u64().unwrap_or_else(|| n(genesis));
    let emin = chain_state::randao::emin(parent, p.randao_keep_ms, activation, |t| p.epochs.epoch_at(t));
    if oldest != emin {
        return Err(format!("oldestEpoch {oldest}, 4.5's Emin {emin}"));
    }
    let anchor = n(&v["body"]["anchorEpoch"]);
    if k != keys::randao_mix(anchor) {
        return Err(format!("the RandaoMix record listed isn't RandaoMix[{anchor}]"));
    }
    if value.is_some() != (oldest..=last).contains(&anchor) {
        return Err(format!("RandaoMix[{anchor}] held: {}, kept from {oldest} to {last}", value.is_some()));
    }
    st.apply(&[(k, value)].into_iter().collect()).unwrap();
    Ok(())
}

/// A fresh state with each of the vectors' accounts funded in $fake6529.
fn genesis(f: &Json) -> State {
    let mut st = State::new();
    for a in f["accounts"].as_object().unwrap().values() {
        let w = address_word(&x(&a["address"]).try_into().unwrap());
        let k = keys::balance(HolderKind::Address, &w, &chain_tx::ids::asset_fake6529());
        typed::put(&mut st, &k, &Balance { amount: 1_000_000 * 10u128.pow(18) }).unwrap();
    }
    st
}

/// The refusal a vector expects at steps 1 to 9, with its step.
fn want_refusal(v: &Json) -> Option<(u64, Reject)> {
    let e = &v["expected"];
    let step = e["refusedAtStep"].as_u64()?;
    let code = u16::from_str_radix(s(&e["code"]).trim_start_matches("0x"), 16).unwrap();
    Some((step, Reject { code, detail: n(&e["detail"]) as u32 }))
}

/// The refusals of step 9's signer resolution, which `admit_signed_at`
/// runs last: a signer no member or a helper where one can't sign
/// (0x0205), the policy's rule unmet (0x0212), and a co-signer on a wallet
/// with no policy (0x010F).
const SIGNER_CODES: [u16; 3] = [codes::KEY_NOT_BOUND, codes::SIGNER_THRESHOLD, codes::SIGNATURE_LIST];

/// Step 9's bound: admission's, and the signing wallet's policy read at
/// its most where it has a policy (1.29, as `tx` counts it).
fn least_max_work(st: &State, a: &Admitted, r: &Rules) -> Result<u64, String> {
    let mut least = work::admission_bound(&a.op, &a.tx.signatures, r, false).ok_or("no work bound")?;
    let wallet = word_address(&a.tx.header.key_id).ok_or("a keyId that is no address word")?;
    if chain_exec::wallet::record_bytes(st, &wallet).map_err(|e| format!("{e:?}"))?.is_some() {
        least += chain_tx::wallet_rules::WALLET_POLICY_READ_MAX;
    }
    Ok(least)
}

/// `least` against vector expectation `e`'s `leastMaxWork`.
fn check_least(least: u64, e: &Json) -> Result<(), String> {
    match least == n(&e["leastMaxWork"]) {
        true => Ok(()),
        false => Err(format!("leastMaxWork {least}, the vector's {}", e["leastMaxWork"])),
    }
}

/// Runs vector `v` of file `f` on `st` under the rule version in force at
/// its block, and applies what it wrote; an error names the first
/// difference from `v`.
fn replay(st: &mut State, f: &Json, v: &Json) -> Result<(), String> {
    let raw = x(&v["tx"]["signedTx"]);
    let e = &v["expected"];
    let block = Block { height: n(&v["block"]["height"]), time_ms: n(&v["block"]["timeMs"]) };
    let want = want_refusal(v);
    let params = chain_of(f, v, &rules_at(f, rule_version(f, v)))?;
    let r = &params.rules;
    if let Some(epoch) = v["block"]["epoch"].as_u64() {
        if params.epochs.epoch_at(block.time_ms) != epoch {
            return Err(format!("the block's epoch {epoch}, the clock's {}", params.epochs.epoch_at(block.time_ms)));
        }
    }
    // A transaction that reaches step 8 lists the records before it, the
    // ones beside them, and a signed grant the RandaoMix record its
    // handler can read.
    let pre = pre_state(v);
    if want.is_none_or(|(step, _)| step >= 8) {
        if pre.listed != ours(st) {
            return Err("preState differs from the state".into());
        }
        for (k, value) in &pre.beside {
            if st.get(k).unwrap() != *value {
                return Err(format!("preState's {} differs from the state", hex(k)));
            }
        }
    }
    load_randao(st, f, v, &params, pre.randao)?;
    let changes = v["postState"]["changes"].as_array().unwrap();
    // Steps 1 to 6 judge the bytes alone (`envelope::admit`): a refusal the
    // vector puts there must come from them, and one it puts later must
    // pass them, so a step-9 refusal of a signer can't be step 5's of the
    // same code and detail.
    let stateless = envelope::admit(&raw, r);
    match (&stateless, want) {
        (Err(got), Some((step, w))) if step <= 6 && *got == w => {}
        (Ok(_), Some((step, _))) if step >= 7 => {}
        (Ok(_), None) => {}
        (Err(got), _) => return Err(format!("refused at steps 1 to 6 with {got}, the vector expects {want:?}")),
        (Ok(_), _) => return Err(format!("steps 1 to 6 pass it, the vector expects {want:?}")),
    }
    let (a, signers) = match tx::admit_signed_at(&*st, &raw, r, &block, &Native) {
        Ok(ok) => ok,
        Err(Fail::Rule(got)) => {
            return match (want, &stateless) {
                // Step 9's signer refusals come from admission, which runs
                // the signer resolution last; their vectors carry step 9's
                // bound, which the bytes and the state give.
                (Some((9, w)), Ok(a)) if SIGNER_CODES.contains(&w.code) && w == got && changes.is_empty() => {
                    check_least(least_max_work(st, a, r)?, e)
                }
                (Some((step, w)), _) if step <= 8 && w == got && changes.is_empty() => Ok(()),
                _ => Err(format!("refused at steps 1 to 8 with {got}, the vector expects {want:?}")),
            };
        }
        Err(Fail::Stop(e)) => return Err(format!("stopped: {e:?}")),
    };
    if let Some((step, _)) = want.filter(|(step, _)| *step <= 8) {
        return Err(format!("admitted, the vector expects a refusal at step {step}"));
    }
    check_least(least_max_work(st, &a, r)?, e)?;
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    let out = tx::execute_signed(&*st, &env, &a, &signers.cosigners).map_err(|e| format!("stopped: {e:?}"))?;
    let ex = match out {
        TxOutcome::Inadmissible(got) => {
            return match want {
                Some((9, w)) if w == got && changes.is_empty() => Ok(()),
                _ => Err(format!("inadmissible at step 9 with {got}, the vector expects {want:?}")),
            };
        }
        TxOutcome::Executed(ex) => ex,
    };
    if want.is_some() {
        return Err(format!("executed, the vector expects {want:?}"));
    }
    let sig_work = work::signatures_work(&a.tx.signatures).ok_or("no sigWork")?;
    let got = [
        ("code", u64::from(ex.code)),
        ("detail", u64::from(ex.detail)),
        ("opWork", ex.op_work),
        ("sigWork", sig_work),
        ("newStateBytes", ex.envelope_bytes + ex.handler_bytes),
        ("envelopeStateBytes", ex.envelope_bytes),
        ("ruUsed", ex.ru_used),
    ];
    for (name, value) in got {
        let w = match name {
            "code" => u64::from(u16::from_str_radix(s(&e["code"]).trim_start_matches("0x"), 16).unwrap()),
            _ => n(&e[name]),
        };
        if value != w {
            return Err(format!("{name} {value}, the vector's {w}"));
        }
    }
    // Its writes outside the listed records: the envelope's alone, the
    // signer's Nonce and the Receivables of entry 0's wallet and its
    // co-signers (no fee step runs here).
    let h = &a.tx.header;
    let wallet = word_address(&h.key_id).ok_or("a keyId that is no address word")?;
    let mut envelope: BTreeSet<Vec<u8>> = signers.cosigners.iter().map(keys::receivable).collect();
    envelope.extend([keys::nonce(&h.principal, &h.key_id, h.nonce_lane), keys::receivable(&wallet)]);
    if let Some(k) = ex.diff.keys().find(|k| !listed(k) && !envelope.contains(*k)) {
        return Err(format!("a write outside the provider records and the envelope's: {}", hex(k)));
    }
    // Its writes in the listed records, byte for byte, each against the
    // record before it.
    let wrote: BTreeMap<Vec<u8>, Option<Vec<u8>>> =
        ex.diff.iter().filter(|(k, _)| listed(k)).map(|(k, v)| (k.clone(), v.clone())).collect();
    let mut want_writes = BTreeMap::new();
    for c in changes {
        let k = x(&c["stateKey"]);
        let bytes = |j: &Json| if j.is_null() { None } else { Some(x(j)) };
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
    if ex.code == 0 && a.op.code() == chain_tx::ops::code::SERVING_GRANT {
        ai_keys::check(&*st)?;
    }
    Ok(())
}

/// A file's list of records, as a state's: its `stateKey` and `valueBytes`.
fn records(list: &Json) -> BTreeMap<Vec<u8>, Vec<u8>> {
    list.as_array().unwrap().iter().map(|r| (x(&r["stateKey"]), x(&r["valueBytes"]))).collect()
}

/// The 117 in sequence, then the 71 crafted, each on the state after the
/// sequence with what its `preState` lists in place of ours: every one of
/// the 188, by name, as the file has it. Crafted 60 is a wallet's first
/// lane-0 transaction whose key was proved before, as a NEW_SIGNER: its
/// Receivable is there, so the envelope writes the Nonce alone, 146 bytes.
/// The signed form's policy test: crafted 26 and 37, by the key a wallet's
/// policy leaves out, at rule versions 10 and 11, and 61 to 68, a wallet
/// with a policy or none posting its own signed grant or another wallet
/// posting it, at rule versions 10 and 12, fail 0x1004 naming field 1 for a
/// wallet with a policy and land for one with none; 69 and 70, a wallet
/// with a policy sending the own form by its sole member at rule versions
/// 10 and 11, land. A crafted vector is named with its index too.
#[test]
fn the_188_by_name() {
    let f = file();
    let (seq, crafted) = (f["vectors"].as_array().unwrap(), f["craftedVectors"].as_array().unwrap());
    assert_eq!((seq.len(), crafted.len()), (117, 71));
    let names: BTreeSet<&str> = seq.iter().chain(crafted).map(|v| s(&v["name"])).collect();
    assert_eq!(names.len(), 188, "every name once");
    let mut failed: Vec<String> = Vec::new();
    let mut st = genesis(&f);
    for v in seq {
        assert_eq!(rule_version(&f, v), 10, "{}", s(&v["name"]));
        if let Err(e) = replay(&mut st, &f, v) {
            panic!("{}: {e}", s(&v["name"]));
        }
    }
    // The final state, byte for byte: three providers, numbered 1 to 3.
    assert_eq!(ours(&st), records(&f["finalState"]));
    let counter = chain_exec::numbers::next(&st, chain_exec::numbers::kind::PROVIDER, &ZERO32).unwrap();
    assert_eq!(counter, 4);
    ai_keys::check(&st).unwrap();
    let mut versions: BTreeMap<u32, usize> = BTreeMap::new();
    for (i, v) in crafted.iter().enumerate() {
        let name = format!("crafted {i}, {}", s(&v["name"]));
        *versions.entry(rule_version(&f, v)).or_insert(0) += 1;
        let mut c = st.copy_full();
        let pre = pre_state(v);
        let mut diff: Diff = ours(&c).into_keys().map(|k| (k, None)).collect();
        diff.extend(pre.listed.into_iter().map(|(k, val)| (k, Some(val))));
        diff.extend(pre.beside);
        // A vector that lists no Nonce runs at its header's nonce.
        if let Ok(t) = SignedTx::decode(&x(&v["tx"]["signedTx"])) {
            let h = t.header;
            let k = keys::nonce(&ZERO32, &h.key_id, h.nonce_lane);
            if !diff.contains_key(&k) && h.nonce > 0 {
                let mut o = chain_state::Overlay::new(&c);
                typed::put(&mut o, &k, &Nonce { next: h.nonce }).unwrap();
                diff.extend(o.into_diff());
            }
        }
        c.apply(&diff).unwrap();
        if let Err(e) = replay(&mut c, &f, v) {
            failed.push(format!("{name}: {e}"));
        }
    }
    assert!(failed.is_empty(), "{} of 71 crafted differ:\n{}", failed.len(), failed.join("\n"));
    assert_eq!(versions, BTreeMap::from([(10, 32), (11, 4), (12, 35)]));
    let last = &crafted[60];
    assert!(s(&last["name"]).contains("its key proved before as a NEW_SIGNER"), "{}", s(&last["name"]));
    assert_eq!(n(&last["expected"]["envelopeStateBytes"]), 146, "the Nonce alone: the key's Receivable is there");
}
