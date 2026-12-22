//! P61 5.7's one order of step 9 under rule version 6 (`rv6.step9Order` in
//! chain-tx's `vectors/spec/rv6-vectors.json`, at the release): the identity
//! import's gate first (1.14, 0x210D IMPORT_RUNNING), then signer
//! resolution (0x0205), the nonce (0x0301), an award claim's items
//! (0x1007), fee coverage (0x0305) and the work bound (0x1009). Ten signed
//! transactions over two worlds, one with the import under way and one
//! after it. Each case lists every part of step 9 that fails on its own;
//! the first is its result.
//!
//! Each runs through steps 1 to 8 (`tx::admit_signed_at`) and step 9
//! (`tx::execute_charged`, the fee step at the case's base fees) under
//! rule version 6's rule set as a schedule puts it in force, row 6's entry
//! with importFileHash the module's file, on full state and on a witness of
//! what it read; without each record it read it stops
//! (`common::leave_one_out`). The transaction's id, principal, operation,
//! signer (its keyId, a wallet's address word), joiner, nonce, maxWork and
//! maxFee, the next nonce its namespace expects and step 9's work bound
//! are the case's. Fee coverage's terms (`worst`, `reserve`, the payer's
//! balance) are compared where step 9 reaches fee coverage, cases 4, 5 and
//! 9; the other seven stop before it, so the vector's fee figures for them
//! are the reference's alone.

mod common;

use std::collections::BTreeMap;

use chain_exec::fees::{BlockFees, Fee, FeeRules, FeeStep};
use chain_exec::tdh::HeldLists;
use chain_exec::{nonce, tx, Block, Env, ExecError, Fail, Params, TxOutcome};
use chain_state::state::{StateView, StateWrite};
use chain_state::{Recorder, State};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, unhex, unhex32, B32};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use serde_json::Value as Json;

fn rv6() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/rv6-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap();
    all["rv6"].clone()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn u(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// A code as the vector writes it, `0x210D`.
fn code(v: &Json) -> u16 {
    u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// Rule version 6's rule set as a schedule puts it in force on `network`
/// (the reference's worlds' `schedule(file_hash)`): entry 0 and each row's
/// entry after it a day apart, row 6's with importFileHash `file_hash`, so
/// it keeps the values rule versions 2 to 5 set, rule version 5's fee
/// floors among them, and the rules in force at `time_ms` under that
/// schedule, which must be row 6's. The same build as spec_rv6_work's.
fn rule_version_6(network: B32, file_hash: B32, time_ms: u64) -> Rules {
    use chain_tx::rules::DAY_MS;
    use chain_tx::schedule::{rule_entry, rule_entry_with_import, Entry, Schedule};
    let v1 = Rules::v1(network);
    let n0 = v1.issuance_start_day;
    let mut es = vec![Entry::new(1, v1.params(), 0, u64::from(n0) * DAY_MS)];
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
    let i = sched.entries().iter().rposition(|e| e.activation_time_ms <= time_ms).unwrap();
    assert_eq!(i, 5, "row 6's entry is the one in force at the block's time");
    let r = sched.rules(i).unwrap().clone();
    assert_eq!(r.version, 6);
    r
}

/// The fee resources of `rules`, as the fee step reads them (6.2).
fn fee_rules_of(rules: &Rules) -> FeeRules {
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

/// The fee terms step 9 found, and its verdict: the refusal's code and
/// detail, or `None` when it admits the transaction.
type Verdict = (Option<Fee>, Option<(u16, u32)>);

/// Steps 1 to 9 on `view` under `rules`, at the block's base fees `base`.
fn step_9(
    view: &dyn StateView,
    raw: &[u8],
    rules: &Rules,
    time_ms: u64,
    base: &[(u8, u128)],
) -> Result<Verdict, ExecError> {
    let block = Block { height: 2, time_ms };
    let (a, signers) = match tx::admit_signed_at(view, raw, rules, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return Ok((None, Some((r.code, r.detail)))),
        Err(Fail::Stop(e)) => return Err(e),
    };
    let params = Params::new(rules.clone());
    let env = Env { block, params: &params, tdh: &HeldLists::new(), entry_ordinal: &chain_exec::EntryOrdinal::new() };
    let fee_rules = fee_rules_of(rules);
    let fees =
        BlockFees { fee_rules: &fee_rules, base_fees: base.to_vec(), ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let fee = FeeStep::new(&fees, signers.fee_allowance, rules);
    let verdict = match tx::execute_charged(view, &env, &a, &signers.cosigners, &fee)? {
        TxOutcome::Inadmissible(r) => Some((r.code, r.detail)),
        TxOutcome::Executed(_) => None,
    };
    Ok((fee.terms(), verdict))
}

#[test]
fn step_9_runs_in_5_7s_one_order_under_rule_version_6() {
    let all = rv6();
    let s9 = &all["step9Order"];
    let file_hash = b32(&all["file"]["keccak256"]);
    let time = u(&s9["blockTimeMs"]);
    let mut worlds = BTreeMap::new();
    for (name, w) in s9["worlds"].as_object().unwrap() {
        let mut s = State::new();
        for r in w["initialRecords"].as_array().unwrap() {
            s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
        }
        assert_eq!(s.roots().0, b32(&w["appStateRoot"]), "the {name} world's records");
        worlds.insert(name.clone(), s);
    }
    assert_eq!(worlds.keys().collect::<Vec<_>>(), ["after", "during"]);
    let cases = s9["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    let (mut admitted, mut covered) = (0, Vec::new());
    for c in cases {
        let at = format!("case {} ({})", c["n"], c["name"].as_str().unwrap());
        let s = worlds[c["world"].as_str().unwrap()].copy_full();
        let raw = bytes(&c["signedTx"]);
        assert_eq!(Some(raw.len() as u64), c["txBytes"].as_u64(), "{at}: len");
        let rules = rule_version_6(SignedTx::decode(&raw).unwrap().network_id, file_hash, time);

        // Steps 1 to 7 alone: the transaction is the case's.
        let a = chain_tx::admit(&raw, &rules).unwrap();
        let h = &a.tx.header;
        assert_eq!(a.tx.tx_id().unwrap(), b32(&c["txId"]), "{at}");
        assert_eq!(h.principal, b32(&c["principal"]), "{at}: principal");
        assert_eq!(format!("0x{:04X}", a.op.code()), c["opType"].as_str().unwrap(), "{at}: operation");
        assert_eq!((h.nonce, h.max_work), (u(&c["nonce"]), u(&c["maxWork"])), "{at}: nonce and maxWork");
        assert_eq!(h.max_fee, common::int(&c["maxFee"]), "{at}: maxFee");
        let signer: [u8; 20] = bytes(&c["signer"]).try_into().unwrap();
        assert_eq!((h.key_type, h.key_id), (1, address_word(&signer)), "{at}: the signer");
        let joiners = a.tx.signatures.iter().filter(|s| s.role == chain_tx::header::ROLE_JOINER).count();
        assert_eq!(joiners, usize::from(!c["joiner"].is_null()), "{at}: the joiner's signature");
        if let chain_tx::ops::Op::IdentityJoin(j) = &a.op {
            assert_eq!(j.wallet.to_vec(), bytes(&c["joiner"]), "{at}: the joiner");
        }
        // The nonce its namespace expects, and step 9's work bound.
        let (account, key_id, lane) = nonce::namespace(&s, &a).unwrap();
        assert_eq!(nonce::expected(&s, &account, &key_id, lane).unwrap(), u(&c["nextNonce"]), "{at}: next nonce");
        let policy = tx::policy_read_bytes(&s, &h.principal).unwrap().is_some();
        let bound = chain_tx::work::admission_bound(&a.op, &a.tx.signatures, &rules, policy).unwrap();
        assert_eq!(bound, u(&c["workBound"]), "{at}: the work bound");

        // The vector's first fault.
        let faults = c["faults"].as_array().unwrap();
        let want = faults.first().map(|f| (code(&f["code"]), u(&f["detail"]) as u32));
        assert_eq!((code(&c["code"]), u(&c["detail"]) as u32), want.unwrap_or((0, 0)), "{at}");
        let base: Vec<(u8, u128)> =
            c["baseFees"].as_array().unwrap().iter().enumerate().map(|(i, f)| (i as u8 + 1, common::int(f))).collect();

        // Full state, then a witness of what it read; without a record it
        // read, it stops.
        let rec = Recorder::new(&s);
        let (terms, got) = step_9(&rec, &raw, &rules, time, &base).unwrap();
        assert_eq!(got, want, "{at}");
        admitted += usize::from(got.is_none());
        // Fee coverage's terms, where step 9 reached it.
        if let Some(f) = terms {
            covered.push(u(&c["n"]));
            assert_eq!(f.worst(), common::int(&c["worst"]), "{at}: worst");
            assert_eq!(f.reserve(), common::int(&c["reserve"]), "{at}: reserve");
            assert_eq!(f.payer_balance(), common::int(&c["payerBalance"]), "{at}: the payer's balance");
        }
        let read = rec.keys();
        assert_eq!(step_9(&s.witness(&read), &raw, &rules, time, &base).unwrap(), (terms, got), "{at}: witness");
        common::leave_one_out(&s, &read, &read, &(terms, got), &at, |w| step_9(w, &raw, &rules, time, &base).ok());
    }
    eprintln!("rv6.step9Order: 10 cases, {admitted} admitted, cases {covered:?} reaching fee coverage");
    assert_eq!(admitted, 1, "case 5, maxWork at the bound");
    assert_eq!(covered, [4, 5, 9], "the cases that reach fee coverage");
}
