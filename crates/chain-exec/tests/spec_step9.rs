//! CHAIN-SPEC 5.7's one order of step 9 (`vectors.json` "5".step9Order,
//! draft A): 37 signed transactions over one set of starting records, each
//! with its own changes, most breaking two or more parts of step 9. Each
//! runs through steps 1 to 8 (`tx::admit_signed_at`, which runs the
//! identity checks and signer resolution before chain-tx's tip rule) and
//! step 9 (`tx::execute_charged`, section 6's fee step at the case's base
//! fees), on full state and on a witness of what it read, and without each
//! record it read it stops the block (`common::leave_one_out`).
//!
//! The code and detail are the vector's first fault, in 5.7's order, and
//! the fee terms (`worst`, `reserve`, whether a fee is due, the payer's
//! balance) are the case's. PAYOUT_SET's late settle (0x020A) reads the
//! settle's progress from SettleCursor's `finishedDay` (1.11, 7.5): a case
//! that gives `settled` has it there.

mod common;

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::handlers::payout;
use chain_exec::tdh::HeldLists;
use chain_exec::{tx, Block, Env, ExecError, Fail, Params, TxOutcome};
use chain_state::state::{StateView, StateWrite};
use chain_state::{Recorder, State};
use chain_tx::envelope::admit;
use chain_tx::hash::{unhex, unhex32, B32, ZERO32};
use chain_tx::header::ROLE_COSIGNER;
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn code(v: &Json) -> u16 {
    u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// The activation day of the vectors' schedule (SC.ACTIVATION_DAY_V2).
const ACT: u32 = 20_769;

/// The fee terms step 9 found, and its verdict: the refusal's code and
/// detail, or `None` when it admits the transaction.
type Verdict = (Option<chain_exec::fees::Fee>, Option<(u16, u32)>);

/// Steps 1 to 9 on `view`, at the block's base fees `base`.
fn step_9(
    view: &dyn StateView,
    raw: &[u8],
    network: B32,
    time_ms: u64,
    base: &[(u8, u128)],
) -> Result<Verdict, ExecError> {
    let rules = Rules::with_later_ops(network);
    let block = Block { height: 2, time_ms };
    let (a, signers) = match tx::admit_signed_at(view, raw, &rules, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return Ok((None, Some((r.code, r.detail)))),
        Err(Fail::Stop(e)) => return Err(e),
    };
    let params = Params::with_later_ops_at(network, ACT);
    let env = Env { block, params: &params, tdh: &HeldLists::new(), entry_ordinal: &chain_exec::EntryOrdinal::new() };
    let fee_rules = FeeRules::v1();
    let fees =
        BlockFees { fee_rules: &fee_rules, base_fees: base.to_vec(), ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let fee = FeeStep::new(&fees, signers.fee_allowance, &rules);
    let verdict = match tx::execute_charged(view, &env, &a, &signers.cosigners, &fee)? {
        TxOutcome::Inadmissible(r) => Some((r.code, r.detail)),
        TxOutcome::Executed(_) => None,
    };
    Ok((fee.terms(), verdict))
}

#[test]
fn step_9_runs_in_5_7s_one_order() {
    let v = vectors();
    let s9 = &v["5"]["step9Order"];
    let network = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let time = s9["blockTimeMs"].as_u64().unwrap();
    let day = s9["cycleDay"].as_u64().unwrap() as u32;
    assert_eq!(u64::from(day), time / 86_400_000);
    let mut base = State::new();
    for r in s9["initialRecords"].as_array().unwrap() {
        base.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    assert_eq!(base.roots().0, b32(&s9["initialAppStateRoot"]));
    let principal = |name: &str| match name {
        "zero" => ZERO32,
        n => b32(&s9["principals"][n]),
    };
    let cases = s9["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 37, "5.9 gives the count");
    let mut late = 0;
    for c in cases {
        let at = format!("case {} ({})", c["n"], c["name"].as_str().unwrap());
        let mut s = base.copy_full();
        for r in c["records"].as_array().unwrap() {
            let k = bytes(&r["stateKey"]);
            match r["valueBytes"].as_str() {
                Some(_) => s.set(&k, bytes(&r["valueBytes"])).unwrap(),
                None => s.delete(&k).unwrap(),
            }
        }
        assert_eq!(s.roots().0, b32(&c["appStateRoot"]), "{at}: its records");
        let raw = bytes(&c["signedTx"]);
        assert_eq!(Some(raw.len() as u64), c["txBytes"].as_u64(), "{at}: len");
        // Steps 1 to 7 alone: the transaction is the case's, and its work
        // bound the vector's.
        let a = admit(&raw, &Rules::with_later_ops(network)).unwrap();
        assert_eq!(a.tx.tx_id().unwrap(), b32(&c["txId"]), "{at}");
        assert_eq!(a.tx.header.principal, principal(c["principal"].as_str().unwrap()), "{at}");
        let sigs = 1 + a.tx.signatures.iter().filter(|x| x.role == ROLE_COSIGNER).count();
        let params = Params::new(chain_tx::rules::Rules::with_later_ops(network));
        let bound = common::work_bound(&s, &a.tx.header.principal, &a.op, sigs, &params);
        assert_eq!(Some(bound), c["workBound"].as_u64(), "{at}: the work bound");
        let base_fees: Vec<(u8, u128)> =
            c["baseFees"].as_array().unwrap().iter().enumerate().map(|(i, f)| (i as u8 + 1, common::int(f))).collect();

        // The vector's first fault, past the late settle.
        let faults = c["faults"].as_array().unwrap();
        let want = faults.first().map(|f| (code(&f["code"]), f["detail"].as_u64().unwrap() as u32));
        assert_eq!((code(&c["code"]), c["detail"].as_u64().unwrap() as u32), want.unwrap_or((0, 0)), "{at}");
        // The settle's progress where the case gives it, as SettleCursor
        // holds it (1.11).
        if let Some(settled) = c["settled"].as_u64() {
            let cur = chain_exec::typed::SettleCursorRecord { finished_day: settled as u32, ..Default::default() };
            chain_exec::typed::put(&mut s, &chain_state::keys::settle_cursor(), &cur).unwrap();
            let p = a.tx.header.principal;
            let r = payout::lag_check(&s, &p, &ZERO32, day, Some(settled as u32));
            assert_eq!(r.is_err(), want.is_some_and(|w| w.0 == 0x020A), "{at}: the late settle");
            late += 1;
        }

        // Full state, then a witness of what it read; without a record
        // it read, it stops.
        let rec = Recorder::new(&s);
        let (terms, got) = step_9(&rec, &raw, network, time, &base_fees).unwrap();
        assert_eq!(got, want, "{at}");
        // Fee coverage's terms, where step 9 reached it.
        if let Some(f) = terms {
            assert_eq!(Some(f.worst()), Some(common::int(&c["worst"])), "{at}: worst");
            assert_eq!(Some(f.reserve()), Some(common::int(&c["reserve"])), "{at}: reserve");
            assert_eq!(Some(f.due()), c["feeDue"].as_bool(), "{at}: whether a fee is due");
            assert_eq!(f.payer_balance(), common::int(&c["payerBalance"]), "{at}: the payer's balance");
        }
        let read = rec.keys();
        assert_eq!(step_9(&s.witness(&read), &raw, network, time, &base_fees).unwrap(), (terms, got), "{at}: witness");
        common::leave_one_out(&s, &read, &read, &(terms, got), &at, |w| {
            step_9(w, &raw, network, time, &base_fees).ok()
        });
    }
    eprintln!("step9Order: 37 cases, code and detail; {late} with the settle's progress");
    assert_eq!(late, 1, "the late settle's case");
}

#[test]
fn the_late_settle_rule_reads_the_route_due_next() {
    // 1.11: while `next` is due, a settle still reading `current` must
    // have finished: `settled` at least nextFromDay - 1.
    use chain_exec::typed::{self, PayoutRoute};
    use chain_state::keys;
    let (p, k) = ([0x5a; 32], ZERO32);
    let mut s = State::new();
    assert_eq!(payout::lag_check(&s, &p, &k, 100, Some(0)), Ok(false), "no route");
    let route = PayoutRoute { current: vec![], next: vec![], next_from_day: 98 };
    typed::put(&mut s, &keys::payout_route(&p, &k), &route).unwrap();
    let lag = Err(Fail::Rule(chain_tx::codes::Reject::new(0x020A)));
    // Due from day 98: on day 99 and later.
    assert_eq!(payout::lag_check(&s, &p, &k, 98, Some(0)), Ok(false));
    assert_eq!(payout::lag_check(&s, &p, &k, 99, Some(96)), lag);
    assert_eq!(payout::lag_check(&s, &p, &k, 99, Some(97)), Ok(true));
    assert_eq!(payout::lag_check(&s, &p, &k, 99, None), Ok(true));
    let none = PayoutRoute { next_from_day: 0, ..route };
    typed::put(&mut s, &keys::payout_route(&p, &k), &none).unwrap();
    assert_eq!(payout::lag_check(&s, &p, &k, 99, Some(0)), Ok(false), "no next");
}
