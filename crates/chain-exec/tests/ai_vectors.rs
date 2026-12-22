//! 6529 AI's vectors for the AI row (P61 1.17, as 6529 AI's
//! docs/chain-transactions.md revises it), replayed through the
//! pipeline: chain-tx's `vectors/ai/chain-transactions-vectors.json`
//! (6529-ai draft A, the fixture manifest). The 117 of PROVIDER_REGISTER,
//! PROVIDER_UPDATE, PROVIDER_EXIT and SERVING_GRANT in sequence, each on
//! the state the ones before it leave, which after the last is the file's
//! `finalState`; then the 26 crafted ones, each from its own `preState`.
//! chain-tx's tests/ai_vectors.rs checks their bytes and steps 1 to 6 one
//! stage at a time.
//!
//! Each runs through `tx::admit_signed_at` (steps 1 to 8) and
//! `tx::execute_signed` (step 9 and the handler) under
//! `Rules::ai_preview_at` on the vectors' network at the rule version the
//! file names, 10: row 9's definition with `ai::open` over it, the rule
//! set rule version 10 is composed from, so row 9's passkeys, co-signers
//! and rules on any wallet are on beside the row. At
//! the vector's block, for each: the step, code and detail; for one that
//! reaches step 9, `leastMaxWork` against `work::admission_bound`; for an
//! executed one, `opWork`, `sigWork`, `newStateBytes`, `envelopeStateBytes`
//! and `ruUsed`; for one that reaches step 8, `preState` against our
//! state's records of the three families and kind 11's numbers; and
//! `postState.changes` byte for byte, with no write outside them but the
//! envelope's.
//!
//! A signed grant's anchor runs on the vector's chain: its epochs on the
//! file's slot clock from `genesisMs` (`Params::epochs`), or on the two
//! entries its `randao.slotClock` gives, its `randaoKeepMs` the file's 7
//! days or its own, and the one RandaoMix record its `preState` lists last
//! loaded as the chain holds it (key 0x0C11 and the epoch, value 0x0C11,
//! schema 1 and the mix), or taken away where it is null. Each such
//! vector's block epoch is the clock's, and its `randao` is the chain's
//! 4.5 at the block before: `lastEpoch` that block's epoch, `oldestEpoch`
//! its `Emin` under the keep, and the record held exactly when the anchor
//! lies between them. The vectors leave out the envelope's Nonce and Receivable
//! and the fee's Balance writes, which the pipeline adds; no fee step runs
//! here, so the signers' funds only stand for the vectors' funded devnet.
//! After each accepted grant the serving keys' three properties hold
//! (`common/ai_keys.rs`).
//!
//! The comparison is one function (`replay`), and three live checks show it
//! fails a vector it should, each with its own words: a flipped bit of a
//! body (step 8), one RU more in the expected `ruUsed`, and one byte changed
//! in an expected `afterBytes`.

use std::collections::BTreeMap;

#[path = "common/ai_keys.rs"]
mod ai_keys;

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Balance, Nonce};
use chain_exec::{tx, Block, ClockEntry, EntryOrdinal, Env, EpochClock, Fail, Params, TxOutcome};
use chain_state::keys::{self, family, family_of, HolderKind};
use chain_state::state::{Diff, StateScan, StateView};
use chain_state::State;
use chain_tx::ai;
use chain_tx::codes::Reject;
use chain_tx::hash::{address_word, hex, unhex, word_address, ZERO32};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::work;
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/../chain-tx/vectors/ai/chain-transactions-vectors.json", env!("CARGO_MANIFEST_DIR"));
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

fn rules(f: &Json) -> Rules {
    let version = u32::try_from(n(&f["ruleVersion"])).unwrap();
    let r = Rules::ai_preview_at(x(&f["networkId"]).try_into().unwrap(), version);
    assert!(ai::OPS.iter().all(|c| r.runs(*c, 1)));
    r
}

/// Whether a state key is one the vectors list: the three families and
/// kind 11's NumberCounter, NumberToId and IdToNumber.
fn listed(k: &[u8]) -> bool {
    match family_of(k) {
        Some(family::PROVIDER | family::SERVING_KEY | family::SERVING_KEY_OWNER) => true,
        Some(family::NUMBER_COUNTER | family::NUMBER_TO_ID | family::ID_TO_NUMBER) => {
            k.get(2) == Some(&chain_tx::numbers::KIND_PROVIDER)
        }
        _ => false,
    }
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

/// A vector's `preState`, as records: those of the three families and
/// kind 11's numbers, and apart its RandaoMix record.
fn pre_state(v: &Json) -> (BTreeMap<Vec<u8>, Vec<u8>>, Randao) {
    let mut listed_records = BTreeMap::new();
    let mut randao = None;
    for r in v["preState"].as_array().unwrap() {
        let k = x(&r["stateKey"]);
        if family_of(&k) == Some(family::RANDAO_MIX) {
            assert!(randao.is_none(), "{}: one RandaoMix record", s(&v["name"]));
            randao = Some((k, (!r["valueBytes"].is_null()).then(|| x(&r["valueBytes"]))));
        } else {
            listed_records.insert(k, x(&r["valueBytes"]));
        }
    }
    (listed_records, randao)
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

/// Runs vector `v` of file `f` on `st` with the transaction's bytes `raw`,
/// and applies what it wrote; an error names the first difference from
/// `v`.
fn replay(st: &mut State, f: &Json, r: &Rules, v: &Json, raw: &[u8]) -> Result<(), String> {
    let e = &v["expected"];
    let block = Block { height: n(&v["block"]["height"]), time_ms: n(&v["block"]["timeMs"]) };
    let want = want_refusal(v);
    let params = chain_of(f, v, r)?;
    let r = &params.rules;
    if let Some(epoch) = v["block"]["epoch"].as_u64() {
        if params.epochs.epoch_at(block.time_ms) != epoch {
            return Err(format!("the block's epoch {epoch}, the clock's {}", params.epochs.epoch_at(block.time_ms)));
        }
    }
    // A transaction that reaches step 8 lists the records before it, and a
    // signed grant the RandaoMix record its handler can read.
    let (pre, randao) = pre_state(v);
    if want.is_none_or(|(step, _)| step >= 8) && pre != ours(st) {
        return Err("preState differs from the state".into());
    }
    load_randao(st, f, v, &params, randao)?;
    let changes = v["postState"]["changes"].as_array().unwrap();
    let (a, signers) = match tx::admit_signed_at(&*st, raw, r, &block, &Native) {
        Ok(ok) => ok,
        Err(Fail::Rule(got)) => {
            return match want {
                Some((step, w)) if step <= 8 && w == got && changes.is_empty() => Ok(()),
                _ => Err(format!("refused at steps 1 to 8 with {got}, the vector expects {want:?}")),
            };
        }
        Err(Fail::Stop(e)) => return Err(format!("stopped: {e:?}")),
    };
    if let Some((step, _)) = want.filter(|(step, _)| *step <= 8) {
        return Err(format!("admitted, the vector expects a refusal at step {step}"));
    }
    let least = work::admission_bound(&a.op, &a.tx.signatures, r, false).ok_or("no work bound")?;
    if least != n(&e["leastMaxWork"]) {
        return Err(format!("leastMaxWork {least}, the vector's {}", e["leastMaxWork"]));
    }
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
    // signer's Nonce and its Receivable (no fee step runs here).
    let h = &a.tx.header;
    let signer = chain_tx::hash::word_address(&h.key_id).ok_or("a keyId that is no address word")?;
    let envelope = [keys::nonce(&h.principal, &h.key_id, h.nonce_lane), keys::receivable(&signer)];
    if let Some(k) = ex.diff.keys().find(|k| !listed(k) && !envelope.contains(*k)) {
        return Err(format!("a write outside the provider records and the envelope's: {}", hex(k)));
    }
    // Its writes in the listed records, byte for byte, each against the
    // record before it.
    let wrote: BTreeMap<&Vec<u8>, &Option<Vec<u8>>> = ex.diff.iter().filter(|(k, _)| listed(k)).collect();
    let mut want_writes = BTreeMap::new();
    for c in changes {
        let k = x(&c["stateKey"]);
        let bytes = |j: &Json| if j.is_null() { None } else { Some(x(j)) };
        if st.get(&k).unwrap() != bytes(&c["beforeBytes"]) {
            return Err(format!("the record before {} differs", s(&c["stateKey"])));
        }
        want_writes.insert(k, bytes(&c["afterBytes"]));
    }
    let wrote: BTreeMap<Vec<u8>, Option<Vec<u8>>> = wrote.into_iter().map(|(k, v)| (k.clone(), v.clone())).collect();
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

/// The 117 in sequence on a fresh state: the state after the last.
fn the_sequence(f: &Json, r: &Rules) -> State {
    let mut st = genesis(f);
    for (i, v) in f["vectors"].as_array().unwrap().iter().enumerate() {
        let raw = x(&v["tx"]["signedTx"]);
        replay(&mut st, f, r, v, &raw).unwrap_or_else(|e| panic!("vector {i}, {}: {e}", s(&v["name"])));
    }
    st
}

/// A file's list of records, as a state's: its `stateKey` and `valueBytes`.
fn records(list: &Json) -> BTreeMap<Vec<u8>, Vec<u8>> {
    list.as_array().unwrap().iter().map(|r| (x(&r["stateKey"]), x(&r["valueBytes"]))).collect()
}

#[test]
fn the_117_in_sequence_end_at_the_final_state() {
    let f = file();
    let r = rules(&f);
    let seq = f["vectors"].as_array().unwrap();
    assert_eq!(seq.len(), 117);
    let st = the_sequence(&f, &r);
    // The final state, byte for byte: every record of the three families
    // and kind 11's numbers. Three providers, numbered 1 to 3 in the order
    // they registered.
    assert_eq!(ours(&st), records(&f["finalState"]));
    let providers = ours(&st).keys().filter(|k| family_of(k) == Some(family::PROVIDER)).count();
    let counter = chain_exec::numbers::next(&st, chain_exec::numbers::kind::PROVIDER, &ZERO32).unwrap();
    assert_eq!((providers, counter), (3, 4));
    ai_keys::check(&st).unwrap();
}

/// The crafted 26, each on the state after the sequence with the listed
/// records its `preState` gives, in place of ours, and the signer's nonce
/// at its header's: the vectors leave the Nonce out, and every crafted
/// signer signed in the sequence, so its Receivable is there.
#[test]
fn the_crafted_26() {
    let f = file();
    let r = rules(&f);
    let after = the_sequence(&f, &r);
    let crafted = f["craftedVectors"].as_array().unwrap();
    assert_eq!(crafted.len(), 26);
    for (i, v) in crafted.iter().enumerate() {
        let mut st = after.copy_full();
        let mut diff: Diff = ours(&st).into_keys().map(|k| (k, None)).collect();
        diff.extend(pre_state(v).0.into_iter().map(|(k, val)| (k, Some(val))));
        st.apply(&diff).unwrap();
        let raw = x(&v["tx"]["signedTx"]);
        let h = chain_tx::envelope::SignedTx::decode(&raw).map(|t| t.header);
        if let Ok(h) = h {
            typed::put(&mut st, &keys::nonce(&ZERO32, &h.key_id, h.nonce_lane), &Nonce { next: h.nonce }).unwrap();
            assert!(st.get(&keys::receivable(&word_address(&h.key_id).unwrap())).unwrap().is_some());
        }
        replay(&mut st, &f, &r, v, &raw).unwrap_or_else(|e| panic!("crafted {i}, {}: {e}", s(&v["name"])));
    }
}

/// The first accepted vector, the chain's first provider, and the state
/// the vectors before it leave.
fn the_first_provider(f: &Json, r: &Rules) -> (State, Json) {
    let seq = f["vectors"].as_array().unwrap();
    let at = seq.iter().position(|v| v["expected"]["code"] == "0x0000").unwrap();
    let mut st = genesis(f);
    for v in &seq[..at] {
        replay(&mut st, f, r, v, &x(&v["tx"]["signedTx"])).unwrap();
    }
    (st, seq[at].clone())
}

/// The comparison fails a vector whose body has one bit flipped: a byte of
/// `docHash`, so step 6 still passes, the txId moves, and step 8 finds the
/// signature recovers another wallet (0x0201, entry 1).
#[test]
fn a_flipped_body_bit_fails() {
    let f = file();
    let r = rules(&f);
    let (st, v) = the_first_provider(&f, &r);
    let raw = x(&v["tx"]["signedTx"]);
    let hash = x(&v["body"]["docHash"]);
    // Its last copy: the CID before it holds the same digest.
    let at = raw.windows(hash.len()).rposition(|w| w == hash.as_slice()).unwrap();
    let mut flipped = raw.clone();
    flipped[at + 31] ^= 1;
    let bad = Reject::signatures(chain_tx::codes::BAD_SIGNATURE, 1);
    let want = format!("refused at steps 1 to 8 with {bad}, the vector expects None");
    assert_eq!(replay(&mut st.copy_full(), &f, &r, &v, &flipped), Err(want));
    replay(&mut st.copy_full(), &f, &r, &v, &raw).unwrap();
}

/// The comparison fails a vector that expects one RU more than it uses.
#[test]
fn one_more_expected_ru_fails() {
    let f = file();
    let r = rules(&f);
    let (st, mut v) = the_first_provider(&f, &r);
    let ru = n(&v["expected"]["ruUsed"]);
    v["expected"]["ruUsed"] = Json::from(ru + 1);
    let raw = x(&v["tx"]["signedTx"]);
    assert_eq!(replay(&mut st.copy_full(), &f, &r, &v, &raw), Err(format!("ruUsed {ru}, the vector's {}", ru + 1)));
    v["expected"]["ruUsed"] = Json::from(ru);
    replay(&mut st.copy_full(), &f, &r, &v, &raw).unwrap();
}

/// The comparison fails a vector whose expected afterBytes differ from the
/// write in one byte: the Provider record's last byte.
#[test]
fn one_changed_after_byte_fails() {
    let f = file();
    let r = rules(&f);
    let (st, mut v) = the_first_provider(&f, &r);
    let c = &mut v["postState"]["changes"][0];
    assert_eq!(s(&c["family"]), "Provider");
    let mut after = x(&c["afterBytes"]);
    let key = s(&c["stateKey"]).to_string();
    *after.last_mut().unwrap() ^= 1;
    c["afterBytes"] = Json::from(hex(&after));
    let raw = x(&v["tx"]["signedTx"]);
    let want = format!("the write of {key} differs from the vector's afterBytes");
    assert_eq!(replay(&mut st.copy_full(), &f, &r, &v, &raw), Err(want));
}

/// The same rule set without `ai::open`, row 9's, refuses every
/// transaction of the three at step 1 with 0x0107, before it reads a body
/// or a header's rule version, and PROVIDER_EXIT with 0x0106, as 1.17 says
/// of the rule versions before the row.
#[test]
fn without_the_row_step_1_refuses_them() {
    let f = file();
    let r = Rules::row9_preview(x(&f["networkId"]).try_into().unwrap());
    let st = genesis(&f);
    let crafted = f["craftedVectors"].as_array().unwrap();
    for v in f["vectors"].as_array().unwrap().iter().chain(crafted) {
        let block = Block { height: n(&v["block"]["height"]), time_ms: n(&v["block"]["timeMs"]) };
        let got = tx::admit_signed_at(&st, &x(&v["tx"]["signedTx"]), &r, &block, &Native).err();
        let code = if s(&v["opType"]) == "0x1007" { 0x0106 } else { 0x0107 };
        assert_eq!(got, Some(Fail::Rule(Reject::new(code))), "{}", s(&v["name"]));
    }
}
