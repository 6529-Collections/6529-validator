//! Rule version 10's identity extras against P61's reference vectors,
//! `vectors/spec/vectors-rv9-identity.json` (the network, at the commit
//! the fixture manifest names): its five logs (`handleRelease`, `identityExit`,
//! `delegationManagers`, `delegationTerm`, `delegationRenounce`), the
//! import gate (`rv9Gate`), step 9's order (`rv9Step9` on
//! `rv9Step9World`) and the manager test's protected holders
//! (`rv9Protection`). chain-tx's tests/rv9_vectors.rs takes the stateless
//! parts.
//!
//! Each log starts from its world's records at its root. A transaction
//! step's signed bytes go through admission (`tx::admit_at`: steps 1 to 8,
//! and step 9's identity checks and signer resolution) and `tx::execute`
//! (the rest of step 9, the envelope and the handler) under the family's
//! rule set (the pTDH row's values with `open` over the table's last row)
//! on the log's network. A step refused at admission or at step 9 gives the step's code
//! and detail and changes nothing; one that runs gives its code, detail,
//! opWork, state bytes and ruUsed, and every record execution writes is the
//! log's, value for value. The log's other records are the fee step's (the
//! payers' and the pool's balances and FeeShares), which this replay does
//! not run, so they are applied from the log, and the state's root and size
//! must then be the log's after every step. A step the log refuses for its
//! fee (0x0305 at step 9) is the fee step's too: it changes nothing, and
//! this replay checks only that. A setup's records are the log's; the
//! queue's run is `items::run_queue` a day after the last transaction.
//!
//! The reference has no pTDH row (P65 is not on its base), so its rule
//! version 9 runs IDENTITY_EXIT and IDENTITY_JOIN without the receiving
//! mask's upkeep, and signs them at its bound without it. The crate's rule
//! version 9 holds the row: an exit's or a join's `maxWork` is raised by
//! the row's admission extra (P65 12, one read and 900 for an unbinding,
//! two reads and 900 for a binding) before step 9, and one that runs reads
//! the identity's or the wallet's PtdhHolder, absent in these worlds, one
//! absent read more in its opWork and ruUsed than the log's.

use std::collections::BTreeMap;

use chain_exec::delegations::query;
use chain_exec::items;
use chain_exec::tdh::HeldLists;
use chain_exec::{tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, family, family_of};
use chain_state::state::StateWrite;
use chain_state::State;
use chain_tx::codes;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{unhex, unhex32, B32, ZERO32};
use chain_tx::ops::{code as op, Op};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::work::ptdh::{BINDING_READS, MASK_WRITE_COMPUTE, UNBINDING_READS};
use serde_json::Value as Json;

const DAY_MS: u64 = 86_400_000;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-rv9-identity.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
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

/// A code as the vectors write it, `0x2122`.
fn code(v: &Json) -> u16 {
    u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// The family's rule set on `network` as the reference runs the five
/// (`identity_extras::reference_rules`): pTDH over row 7 with `open`, no
/// handle limits, no identity policies, at the pTDH row's number. The
/// vectors' headers, signed at their own 9, are an earlier rule version's,
/// which the rule set in force runs.
fn rules(network: B32) -> Rules {
    let r = chain_tx::identity_extras::reference_rules(network);
    assert!(r.identity_extras && r.ptdh() && !r.handle_limits() && !r.identity_policies(), "the vectors' rule set");
    r
}

/// Writes records as the log lists them: a value, or null to delete.
fn put_records(s: &mut State, records: &Json) {
    for r in records.as_array().unwrap() {
        let k = bytes(&r["stateKey"]);
        match r["valueBytes"].as_str() {
            Some(_) => s.set(&k, bytes(&r["valueBytes"])).unwrap(),
            None => s.delete(&k).unwrap(),
        }
    }
}

/// The number of records state holds, both trees.
fn size(s: &State) -> u64 {
    let (a, r) = s.len();
    a + r
}

/// A log's world: its records, at its root. No PtdhHolder record is in
/// it, so the pTDH row's upkeep reads each holder absent.
fn world(v: &Json) -> State {
    let mut s = State::new();
    put_records(&mut s, &v["initialRecords"]);
    assert_eq!(s.roots().0, b32(&v["initialAppStateRoot"]), "the initial records' root");
    s
}

/// The families a transaction's fee step writes, which this replay takes
/// from the log: Balance (the payer, FEE_POOL and the refund) and FeeShares.
fn fee_family(k: &[u8]) -> bool {
    matches!(family_of(k), Some(family::BALANCE | family::FEE_SHARES))
}

/// A step's `changed` records by key: a value, or `None` for a deletion.
fn changed(e: &Json) -> BTreeMap<Vec<u8>, Option<Vec<u8>>> {
    e["changed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (bytes(&c["stateKey"]), c["valueBytes"].as_str().map(|h| unhex(h).unwrap())))
        .collect()
}

/// What the pTDH row adds to step 9's bound for `o` (P65 12), and the reads
/// its upkeep makes in these worlds, one absent PtdhHolder, when it runs:
/// for IDENTITY_EXIT's unbinding and IDENTITY_JOIN's binding; nothing for
/// any other operation.
fn ptdh_row(o: &Op, r: &Rules) -> (u64, u64) {
    let read = r.prices().read();
    match o {
        Op::IdentityExit(_) => (UNBINDING_READS * read + MASK_WRITE_COMPUTE, r.prices().absent()),
        Op::IdentityJoin(_) => (BINDING_READS * read + MASK_WRITE_COMPUTE, r.prices().absent()),
        _ => (0, 0),
    }
}

/// How a log's step ended.
#[derive(Debug, PartialEq, Eq)]
enum Ran {
    Admission,
    Step9,
    Fee,
    Handler,
}

/// One transaction step of a log over `s`: admission and execution checked
/// against the step, then its records applied.
fn transaction(s: &mut State, e: &Json) -> Ran {
    let name = e["step"].as_str().unwrap();
    let raw = bytes(&e["signedTx"]);
    assert_eq!(raw.len() as u64, u(&e["txBytes"]), "{name}");
    let r = rules(SignedTx::decode(&raw).unwrap().network_id);
    let block = Block { height: u(&e["height"]), time_ms: u(&e["atMs"]) };
    let (want_code, want_detail) = (code(&e["code"]), u(&e["detail"]) as u32);
    let stage = e["stage"].as_str().unwrap();
    let mut a = match tx::admit_at(&*s, &raw, &r, &block, &Native) {
        Ok(a) => a,
        Err(Fail::Rule(x)) => {
            assert_eq!((x.code, x.detail), (want_code, want_detail), "{name}: refused at admission with {x}");
            assert_eq!(e["changed"].as_array().map(Vec::len), Some(0), "{name}");
            return match stage {
                "steps 1 to 8" => Ran::Admission,
                "step 9" => {
                    let first = &e["step9Faults"][0];
                    assert_eq!((code(&first["code"]), u(&first["detail"]) as u32), (x.code, x.detail), "{name}");
                    Ran::Step9
                }
                other => panic!("{name}: refused at admission, the log's stage {other}"),
            };
        }
        Err(Fail::Stop(x)) => panic!("{name}: {x}"),
    };
    assert_eq!(a.tx_id, b32(&e["txId"]), "{name}");
    if stage == "step 9" && want_code == codes::FEE_UNCOVERED {
        // The fee step's own refusal, which this replay does not run: free.
        assert_eq!(e["changed"].as_array().map(Vec::len), Some(0), "{name}");
        return Ran::Fee;
    }
    let (extra, reads) = ptdh_row(&a.op, &r);
    a.tx.header.max_work += extra;
    let params = Params::new(r);
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    let x = match tx::execute(&*s, &env, &a).unwrap() {
        TxOutcome::Executed(x) => x,
        TxOutcome::Inadmissible(x) => {
            assert_eq!(stage, "step 9", "{name}: inadmissible at step 9 with {x}");
            assert_eq!((x.code, x.detail), (want_code, want_detail), "{name}");
            let first = &e["step9Faults"][0];
            assert_eq!((code(&first["code"]), u(&first["detail"]) as u32), (x.code, x.detail), "{name}: first");
            assert_eq!(e["changed"].as_array().map(Vec::len), Some(0), "{name}");
            return Ran::Step9;
        }
    };
    assert_eq!(stage, "handler", "{name}: it ran");
    assert_eq!(e["step9Faults"].as_array().map(Vec::len), Some(0), "{name}");
    assert_eq!((x.code, x.detail), (want_code, want_detail), "{name}");
    let upkeep = if x.code == codes::OK { reads } else { 0 };
    assert_eq!(x.op_work, u(&e["opWork"]) + upkeep, "{name}: opWork");
    assert_eq!(x.envelope_bytes, u(&e["envelopeStateBytes"]), "{name}: the envelope's bytes");
    assert_eq!(x.handler_bytes, u(&e["stateBytes"]), "{name}: the handler's bytes");
    assert_eq!(x.ru_used, u(&e["ruUsed"]) + upkeep, "{name}: ruUsed");
    // Every record execution writes is the log's; the log's others are the
    // fee step's.
    let logged = changed(e);
    for (k, val) in &x.diff {
        assert_eq!(logged.get(k), Some(val), "{name}: record {}", chain_tx::hash::hex(k));
    }
    for k in logged.keys().filter(|k| !x.diff.contains_key(*k)) {
        assert!(fee_family(k), "{name}: the log changes {} and execution doesn't", chain_tx::hash::hex(k));
    }
    put_records(s, &e["changed"]);
    Ran::Handler
}

/// The queue's run a day after `after_ms`: `items::run_queue`, whose writes
/// must be the step's, value for value.
fn queue_run(s: &mut State, e: &Json, after_ms: u64, network: B32) {
    let name = e["step"].as_str().unwrap();
    let params = Params::new(rules(network));
    let tdh = HeldLists::new();
    let block = Block { height: 1, time_ms: after_ms + DAY_MS };
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    let mut o = chain_state::Overlay::new(&*s);
    let run = items::run_queue(&mut o, &env, 1_024, u64::MAX).unwrap();
    // Each item the log ran, by its bucket and place.
    let want: Vec<(u64, u64)> = e["result"].as_array().unwrap().iter().map(|x| (u(&x[0]), u(&x[1]))).collect();
    assert_eq!(run.ran, want, "{name}: the items run");
    let diff = o.into_diff();
    // The run's writes are the log's; besides them it may delete a bucket
    // record that is not there, which changes nothing.
    let logged = changed(e);
    for k in logged.keys() {
        assert_eq!(diff.get(k), logged.get(k), "{name}: record {}", chain_tx::hash::hex(k));
    }
    for (k, val) in diff.iter().filter(|(k, _)| !logged.contains_key(*k)) {
        assert!(val.is_none() && !chain_state::records::exists(&*s, k).unwrap(), "{name}: {}", chain_tx::hash::hex(k));
    }
    put_records(s, &e["changed"]);
}

/// A log replayed whole: each step, then the root and the size; the counts
/// of steps that ran, stopped at admission, at step 9 and at the fee.
fn replay(v: &Json) -> BTreeMap<String, u32> {
    replay_with(v, |_, _| {})
}

/// `replay`, with `fix` applied to the world first.
fn replay_with(v: &Json, fix: impl FnOnce(&mut State, &Json)) -> BTreeMap<String, u32> {
    let mut s = world(v);
    fix(&mut s, v);
    let mut counts = BTreeMap::new();
    let (mut last_ms, mut network) = (0, [0; 32]);
    let steps = v["steps"].as_array().unwrap();
    for (i, e) in steps.iter().enumerate() {
        let name = e["step"].as_str().unwrap();
        let kind = match e["kind"].as_str().unwrap() {
            "setup" => {
                put_records(&mut s, &e["setRecords"]);
                "setup".to_string()
            }
            "transaction" => {
                last_ms = u(&e["atMs"]);
                network = SignedTx::decode(&bytes(&e["signedTx"])).unwrap().network_id;
                format!("{:?}", transaction(&mut s, e))
            }
            "call" => {
                // The reference runs the queue at its own clock, which the
                // next transaction keeps: after a cooldown (handleRelease),
                // not a day after the last transaction. With no transaction
                // after it, a day after the last one.
                let next_ms = steps[i + 1..].iter().find(|x| x["kind"] == "transaction").map(|x| u(&x["atMs"]));
                let after_ms = next_ms.map_or(last_ms, |t| t - DAY_MS);
                queue_run(&mut s, e, after_ms, network);
                "call".to_string()
            }
            other => panic!("{name}: a step of kind {other}"),
        };
        *counts.entry(kind).or_insert(0) += 1;
        assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "{name}: the root");
        assert_eq!(size(&s), u(&e["n"]), "{name}: the records");
        assert_eq!(query::check_indexes(&s).map(|_| ()), Ok(()), "{name}: the three families agree");
    }
    assert_eq!(s.roots().0, b32(&v["finalAppStateRoot"]));
    assert_eq!(size(&s), u(&v["finalN"]));
    counts
}

fn counts(pairs: &[(&str, u32)]) -> BTreeMap<String, u32> {
    pairs.iter().map(|(k, n)| (k.to_string(), *n)).collect()
}

#[test]
fn the_handle_release_log() {
    // The log's initialRecords hold its second setup's two records already
    // (ann's and ben's leftovers), while its first setup's size, 95, and
    // root are the world's without them: a fault of the reference's
    // snapshot. The replay starts from the
    // records less those two.
    let v = vectors()["handleRelease"].clone();
    let got = replay_with(&v, |s, v| {
        for r in v["steps"][1]["setRecords"].as_array().unwrap() {
            s.delete(&bytes(&r["stateKey"])).unwrap();
        }
    });
    // 24 handler steps (the old log's 8): since E7 the take-back during the
    // cooldown, a claim of the taken-back name (0x2103) and a stranger's
    // refused claim during the cooldown, in place of a re-claim after it;
    // then a rename, a stranger refused during its cooldown and the
    // renamed identity's take-back of its old name; E14's two refusals of
    // the name that take-back gave up; and E15's nine, the release loop
    // and a thief's rename and release, with a second queue run.
    assert_eq!(got, counts(&[("setup", 2), ("Handler", 24), ("Step9", 2), ("call", 2)]));
}

#[test]
fn the_identity_exit_log() {
    let got = replay(&vectors()["identityExit"]);
    assert_eq!(got, counts(&[("setup", 1), ("Handler", 7), ("Fee", 1)]));
}

#[test]
fn the_delegation_managers_log() {
    let got = replay(&vectors()["delegationManagers"]);
    // 25 handler steps and 4 setups since A4 (the old log's 18 and 3): the
    // appointment's term (imported 998s with no end or past 366 days count
    // for nothing), a written record's term within the appointment's, and
    // the holder's one cancel.
    assert_eq!(got, counts(&[("setup", 4), ("Handler", 25), ("Step9", 1)]));
}

/// A2's term on DELEGATION_SET from rule version 10, and the primary
/// address record (use case 997) with its AddressBinding read as made: one
/// setup, then eight transactions, each run by its handler.
#[test]
fn the_delegation_term_log() {
    let got = replay(&vectors()["delegationTerm"]);
    assert_eq!(got, counts(&[("setup", 1), ("Handler", 8)]));
}

/// The fee rules of rule set `r` (3.2's `feeResource` keys), as 6.2 reads
/// them (the node's `read::fee_rules_of`).
fn fee_rules_of(r: &Rules) -> chain_exec::fees::FeeRules {
    use chain_econ::fees::FeeResource;
    let resources = r
        .fee_resources
        .iter()
        .map(|(id, x)| {
            let res = FeeResource {
                kind: x.kind,
                section_id: x.section_id,
                target_per_slot: x.target_per_slot,
                max_per_block: x.max_per_block,
                min_base_fee: x.min_base_fee,
                change_denominator: x.change_denominator,
            };
            (*id, res)
        })
        .collect();
    chain_exec::fees::FeeRules::new(resources).unwrap()
}

/// `rv9Step9`: step 9's order for the five after the import, each case's
/// signed bytes on `rv9Step9World` at its block through `tx::admit_at`
/// and `tx::execute_charged`, which runs section 6's fee step
/// (`fees::cover`: `maxFee` below `worst`, 0x0305 naming header field 13;
/// the payer below `reserve`, 0x0305 detail 0) at the block's base fees
/// (`fees::base_fees_of`): the first fault the case lists, or, with none,
/// a run.
#[test]
fn the_step_9_order() {
    let v = vectors();
    let w = &v["rv9Step9World"];
    let mut s = State::new();
    put_records(&mut s, &w["records"]);
    assert_eq!(s.roots().0, b32(&w["appStateRoot"]), "the world's root");
    assert_eq!(size(&s), u(&w["n"]));
    let block = Block { height: u(&w["height"]), time_ms: u(&w["timeMs"]) };
    let cases = v["rv9Step9"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let raw = bytes(&c["signedTx"]);
        let tx = SignedTx::decode(&raw).unwrap();
        assert_eq!(tx.tx_id().unwrap(), b32(&c["txId"]), "{name}");
        let r = rules(tx.network_id);
        let got = match tx::admit_at(&s, &raw, &r, &block, &Native) {
            Err(Fail::Rule(x)) => Err(x),
            Err(Fail::Stop(x)) => panic!("{name}: {x}"),
            Ok(a) => {
                let fee_rules = fee_rules_of(&r);
                let base_fees = chain_exec::fees::base_fees_of(&s, &fee_rules).unwrap();
                let fees = chain_exec::fees::BlockFees {
                    fee_rules: &fee_rules,
                    base_fees,
                    ru_so_far: 0,
                    proposer: ([0xb0; 32], [0xb1; 32]),
                };
                let step = chain_exec::fees::FeeStep::new(&fees, false, &r);
                let params = Params::new(r.clone());
                let tdh = HeldLists::new();
                let ord = chain_exec::EntryOrdinal::new();
                let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &ord };
                match tx::execute_charged(&s, &env, &a, &[], &step).unwrap() {
                    TxOutcome::Inadmissible(x) => Err(x),
                    TxOutcome::Executed(e) => Ok(e.code),
                }
            }
        };
        match c["step9Faults"].as_array().unwrap().first() {
            Some(f) => {
                let want = (code(&f["code"]), u(&f["detail"]) as u32);
                assert_eq!(got.map_err(|x| (x.code, x.detail)), Err(want), "{name}");
            }
            None => assert_eq!(got, Ok(codes::OK), "{name}: step 9 passes and the handler runs"),
        }
    }
}

#[test]
fn the_delegation_renounce_log() {
    let got = replay(&vectors()["delegationRenounce"]);
    assert_eq!(got, counts(&[("setup", 1), ("Handler", 8)]));
}

/// `rv9Gate`: while the identity import runs, each of the five fails
/// 0x210D at step 9, with principal zero too, and a principal-zero
/// transfer is not held back. The world is the handle-release log's, its
/// IdentityImport put back one record short of done.
#[test]
fn the_gate() {
    let v = vectors();
    let mut s = world(&v["handleRelease"]);
    let k = keys::identity_import();
    let mut im: chain_exec::typed::IdentityImport = chain_exec::typed::get(&s, &k).unwrap();
    assert!(im.next == im.count && im.count > 0, "the log's import has completed");
    im.next = im.count - 1;
    im.done_height = 0;
    chain_exec::typed::put(&mut s, &k, &im).unwrap();
    let cases = v["rv9Gate"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let raw = bytes(&c["signedTx"]);
        let tx = SignedTx::decode(&raw).unwrap();
        let r = rules(tx.network_id);
        assert_eq!(tx.header.principal, b32(&c["principal"]));
        let got = chain_exec::import::gate(&s, &r, &tx.header.principal, tx.op_type);
        match c["step9Faults"].as_array().unwrap().first() {
            Some(f) => {
                assert_eq!((code(&f["code"]), u(&f["detail"])), (codes::IMPORT_RUNNING, 0));
                assert_eq!(got, Err(Fail::Rule(codes::Reject::new(codes::IMPORT_RUNNING))), "0x{:04X}", tx.op_type);
                // Through steps 1 to 8, then refused by step 9's first
                // check, which `tx::admit_at` runs.
                let block = Block { height: 9, time_ms: tx.header.not_before };
                let first = match tx::admit_at(&s, &raw, &r, &block, &Native) {
                    Err(Fail::Rule(x)) => x,
                    Err(Fail::Stop(x)) => panic!("{x}"),
                    Ok(a) => {
                        let params = Params::new(r);
                        let tdh = HeldLists::new();
                        let ord = chain_exec::EntryOrdinal::new();
                        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &ord };
                        match tx::execute(&s, &env, &a).unwrap() {
                            TxOutcome::Inadmissible(x) => x,
                            other => panic!("0x{:04X} ran: {other:?}", tx.op_type),
                        }
                    }
                };
                assert_eq!(first, codes::Reject::new(codes::IMPORT_RUNNING), "0x{:04X}", tx.op_type);
            }
            None => {
                assert_eq!((tx.op_type, tx.header.principal), (op::BALANCE_TRANSFER, ZERO32));
                assert_eq!(got, Ok(()), "a principal-zero transfer reads no gate");
            }
        }
    }
}

/// `rv9Protection`: the manager test (`handlers::identity_extras::
/// manager_until`) on the bare state each case lists, its answer and the
/// families it reads, in order, each key once.
#[test]
fn the_protected_holders() {
    use chain_exec::delegations::{self, DelegationKey};
    use chain_exec::handlers::identity_extras::manager_until;
    use chain_exec::typed::{self, AccountPolicy, AddressBinding, Delegation, Principal};
    use chain_state::state::{Entries, StateError, StateView};
    use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
    use std::cell::RefCell;

    /// A view that keeps every key read.
    struct Reads<'a> {
        s: &'a State,
        keys: RefCell<Vec<Vec<u8>>>,
    }
    impl StateView for Reads<'_> {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
            self.keys.borrow_mut().push(key.to_vec());
            self.s.get(key)
        }
        fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
            self.s.range_counted(prefix, count)
        }
    }

    let v = vectors();
    let cases = v["rv9Protection"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let policy = Policy::from_rules(
        vec![PolicyMember { kind: 1, id: [0x77; 32] }],
        vec![(1, vec![PolicyNode::new(1, vec![], vec![0])]), (2, vec![PolicyNode::new(1, vec![], vec![0])])],
    );
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let m: [u8; 20] = bytes(&c["manager"]).try_into().unwrap();
        let scope = u8::try_from(u(&c["scope"])).unwrap();
        let holder = b32(&c["holder"]);
        let collection: [u8; 20] = bytes(&c["collection"]).try_into().unwrap();
        let mut s = State::new();
        let k =
            DelegationKey { scope, holder, collection, delegate: m, use_case: 998, all_tokens: 1, token_id: ZERO32 };
        let expiry = u(&c["appointmentExpiry"]);
        let d = Delegation { expiry, source: Delegation::SET, set_height: 1, ..Delegation::default() };
        delegations::put(&mut s, &k, &d).unwrap();
        if scope == 1 {
            let pr = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Principal::default() };
            typed::put(&mut s, &keys::principal(&holder), &pr).unwrap();
        }
        for a in c["policies"].as_array().unwrap() {
            let rec = AccountPolicy { policy: policy.clone(), pending: None, seq: 0 };
            typed::put(&mut s, &keys::account_policy(&b32(a)), &rec).unwrap();
        }
        if !c["binding"].is_null() {
            let w: [u8; 20] = bytes(&c["binding"]["address"]).try_into().unwrap();
            let b = AddressBinding { principal_id: b32(&c["binding"]["principalId"]), via: 1, ..Default::default() };
            typed::put(&mut s, &keys::address_binding(&w), &b).unwrap();
        }
        let view = Reads { s: &s, keys: RefCell::new(Vec::new()) };
        let got = manager_until(&view, &m, scope, &holder, &collection, u(&c["timeMs"])).unwrap();
        assert_eq!(got.is_some(), c["isManager"].as_bool().unwrap(), "{name}");
        assert_eq!(got.is_some().then_some(expiry), got, "{name}: the appointment's expiry");
        let mut read: Vec<&str> = Vec::new();
        let mut last: Option<Vec<u8>> = None;
        for key in view.keys.borrow().iter() {
            if last.as_ref() == Some(key) {
                continue;
            }
            last = Some(key.clone());
            read.push(match family_of(key) {
                Some(family::DELEGATION) => "Delegation",
                Some(family::PRINCIPAL) => "Principal",
                Some(family::ACCOUNT_POLICY) => "AccountPolicy",
                Some(family::ADDRESS_BINDING) => "AddressBinding",
                other => panic!("{name}: a read of family {other:?}"),
            });
        }
        let want: Vec<&str> = c["reads"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).collect();
        assert_eq!(read, want, "{name}: the reads");
    }
}

/// `rv10PtdhMask`: the pTDH row's mask upkeep (P65 sections 3 and 12) on
/// the four handlers that bind or unbind a wallet, IDENTITY_CREATE,
/// IDENTITY_JOIN, IDENTITY_REMOVE and IDENTITY_EXIT, each run by its real
/// handler on the state its case describes: a lending wallet (PtdhHolder
/// ADDRESS with inKeys 1), or one with no PtdhHolder, for a binding; the
/// identity's receivingMask, or no PtdhHolder, for an unbinding. Under the
/// vectors' rule set with the pTDH row (the
/// identity extras over P65's rule set, `rules`) and under the same rule
/// set without the row (rule version 7's, with the identity extras): the
/// mask after, the reads `ptdh::mask` makes and what they cost, the
/// handler's opWork with and without the row, and admission's opWork and
/// bound with and without it, whose difference is the row's extra.
#[test]
fn the_ptdh_mask_upkeep() {
    use chain_exec::handlers::{self, Cx};
    use chain_exec::meter::Meter;
    use chain_exec::ptdh::mask;
    use chain_exec::signer::Signer;
    use chain_exec::typed::{self, Principal, PtdhHolder};
    use chain_state::keys::ptdh_holder;
    use chain_state::state::StateView;
    use chain_state::Overlay;
    use chain_tx::hash::address_word;
    use chain_tx::header::{SigEntry, TxHeader};
    use chain_tx::identity_extras::IdentityExit;
    use chain_tx::ops::{IdentityCreate, IdentityJoin, IdentityRemove};
    use chain_tx::versions::Definition;
    use chain_tx::work;

    /// PtdhHolder's kinds (P65 section 3).
    const PRINCIPAL: u8 = 1;
    const ADDRESS: u8 = 2;
    /// The reference's IDENTITY_CREATE txId for this set.
    const TX_ID: B32 = [0x7c; 32];

    let v = vectors();
    let cases = v["rv10PtdhMask"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let with = rules([0; 32]);
    assert!(with.ptdh() && with.identity_extras);
    let without = {
        let mut r = Rules::row7_preview([0; 32]);
        let mut d = Definition::of(&r);
        chain_tx::identity_extras::open(&mut d);
        r.define(&d);
        r
    };
    assert!(!without.ptdh() && without.identity_extras);
    // The identity's other wallets, one of them its anchor.
    let other = |i: u8| [0xa0 + i; 20];
    let lend = |s: &mut State, w: &[u8; 20]| {
        let h = PtdhHolder { in_keys: 1, ..PtdhHolder::default() };
        typed::put(s, &ptdh_holder(ADDRESS, &address_word(w)), &h).unwrap();
    };
    let identity = |s: &mut State, p: &B32, wallets: &[[u8; 20]], anchor: [u8; 20]| {
        let pr = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor, ..Principal::default() };
        typed::put(s, &keys::principal(p), &pr).unwrap();
        for w in wallets {
            chain_exec::membership::bind(s, p, w, chain_exec::membership::VIA_JOINED, 0, 1, false).unwrap();
        }
    };
    let mask_of = |s: &State, p: &B32| {
        let k = ptdh_holder(PRINCIPAL, p);
        (chain_exec::typed::get::<PtdhHolder, _>(s, &k).unwrap().receiving_mask, s.get(&k).unwrap().is_some())
    };
    let block = Block { height: 9, time_ms: 1_795_143_600_000 };
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let op_type = code(&c["opType"]);
        let p = b32(&c["principal"]);
        let w: [u8; 20] = bytes(&c["wallet"]).try_into().unwrap();
        let before = u16::try_from(u(&c["maskBefore"])).unwrap();
        let held_before = c["holderBefore"].as_bool().unwrap();
        let listed = c["ptdhReads"].as_array().unwrap();
        // A binding wallet lends when its own PtdhHolder, read first, is
        // there.
        let lends = listed[0]["present"].as_bool().unwrap() && u(&listed[0]["holderKind"]) == u64::from(ADDRESS);
        let mut s = State::new();
        let (op, principal, signer, index) = match op_type {
            op::IDENTITY_CREATE => {
                assert_eq!(chain_tx::ids::object_id(&TX_ID, 0, 0x0101), p, "{name}: the new identity");
                if lends {
                    lend(&mut s, &w);
                }
                let o = IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: Vec::new() };
                (Op::IdentityCreate(o), ZERO32, Signer::PreIdentity { address: w }, 0)
            }
            op::IDENTITY_JOIN => {
                let index = u8::try_from(u(&c["index"])).unwrap();
                let ws: Vec<[u8; 20]> = (0..index).map(other).collect();
                identity(&mut s, &p, &ws, ws[0]);
                if lends {
                    lend(&mut s, &w);
                }
                (Op::IdentityJoin(IdentityJoin { wallet: w }), p, Signer::Wallet { address: ws[0] }, index)
            }
            op::IDENTITY_REMOVE | op::IDENTITY_EXIT => {
                // w at the bit its mask sets, or at 0 with no mask, beside
                // the anchor.
                let index = if before == 0 { 0 } else { u8::try_from(before.trailing_zeros()).unwrap() };
                let ws: Vec<[u8; 20]> = (0..=index.max(1)).map(|i| if i == index { w } else { other(i) }).collect();
                let anchor = *ws.iter().find(|x| **x != w).unwrap();
                identity(&mut s, &p, &ws, anchor);
                if held_before {
                    let h = PtdhHolder { receiving_mask: before, ..PtdhHolder::default() };
                    typed::put(&mut s, &ptdh_holder(PRINCIPAL, &p), &h).unwrap();
                }
                if op_type == op::IDENTITY_REMOVE {
                    (Op::IdentityRemove(IdentityRemove { wallet: w }), p, Signer::Wallet { address: w }, index)
                } else {
                    (Op::IdentityExit(IdentityExit { from: p }), ZERO32, Signer::PreIdentity { address: w }, index)
                }
            }
            other => panic!("{name}: opType 0x{other:04X}"),
        };
        assert_eq!(mask_of(&s, &p), (before, held_before), "{name}: the mask before");
        let key_of = match &signer {
            Signer::PreIdentity { address } | Signer::Wallet { address } => *address,
            _ => unreachable!(),
        };
        let header = TxHeader { principal, key_type: 1, key_id: address_word(&key_of), ..TxHeader::default() };
        let run = |r: &Rules| {
            let params = Params::new(r.clone());
            let m = Meter::unlimited();
            let tdh = HeldLists::new();
            let ord = chain_exec::EntryOrdinal::new();
            let cx = Cx {
                header: &header,
                tx_id: &TX_ID,
                signer: &signer,
                block: &block,
                params: &params,
                tdh: &tdh,
                rosters: &chain_exec::consensus::NoRosters,
                meter: &m,
                fee: None,
                entry_ordinal: &ord,
                cosigners: &[],
                signer_key: None,
                signed: &[],
            };
            let mut o = Overlay::new(&s);
            assert_eq!(handlers::run(&mut o, &cx, &op), Ok(()), "{name}");
            let mut after = s.fork();
            after.apply(&o.into_diff()).unwrap();
            (work::base_op_work_in(op_type, r).unwrap() + m.op_work(), after)
        };
        // The handler's opWork with the row and without it, and the mask.
        let (with_work, after) = run(&with);
        let (without_work, plain) = run(&without);
        assert_eq!(with_work, u(&c["opWork"]), "{name}: opWork with the row");
        assert_eq!(without_work, u(&c["opWorkWithoutRow"]), "{name}: opWork without it");
        assert_eq!(with_work - without_work, u(&c["readRu"]) + u(&c["computeRu"]), "{name}: the upkeep's price");
        let after_mask = (u16::try_from(u(&c["maskAfter"])).unwrap(), c["holderAfter"].as_bool().unwrap());
        assert_eq!(mask_of(&after, &p), after_mask, "{name}: the mask after");
        assert_eq!(mask_of(&plain, &p), (before, held_before), "{name}: no row, no upkeep");
        // The reads the upkeep makes, on the state before the handler.
        let mut o = Overlay::new(&s);
        let reads = match op_type {
            op::IDENTITY_CREATE | op::IDENTITY_JOIN => mask::bound(&mut o, &p, &w, index).unwrap(),
            _ => mask::unbound(&mut o, &p, index, index.max(1)).unwrap(),
        };
        let present = listed.iter().filter(|r| r["present"].as_bool().unwrap()).count() as u64;
        assert_eq!((reads.present, reads.absent), (present, listed.len() as u64 - present), "{name}: the reads");
        assert_eq!(reads.ru(with.prices()), u(&c["readRu"]) + u(&c["computeRu"]), "{name}: readRu and computeRu");
        assert_eq!(reads.mask_written, u(&c["computeRu"]) > 0, "{name}: the mask written");
        let kinds: Vec<(u8, B32)> =
            listed.iter().map(|r| (u8::try_from(u(&r["holderKind"])).unwrap(), b32(&r["holder"]))).collect();
        let expected: Vec<(u8, B32)> = match op_type {
            op::IDENTITY_CREATE | op::IDENTITY_JOIN if lends => vec![(ADDRESS, address_word(&w)), (PRINCIPAL, p)],
            op::IDENTITY_CREATE | op::IDENTITY_JOIN => vec![(ADDRESS, address_word(&w))],
            _ => vec![(PRINCIPAL, p)],
        };
        assert_eq!(kinds, expected, "{name}: the records read, in order");
        // Admission: the row's extra, the same in step 9's bound.
        let extra = u(&c["ptdhAdmission"]);
        let (a_with, a_without) =
            (work::admission_op_work(&op, &with).unwrap(), work::admission_op_work(&op, &without).unwrap());
        assert_eq!(a_without, u(&c["admissionOpWorkWithoutRow"]), "{name}: admission without the row");
        assert_eq!(a_with, u(&c["admissionOpWork"]), "{name}: admission with the row");
        assert_eq!(a_with - a_without, extra, "{name}: the row's admission extra");
        let sig = [SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
        let (b_with, b_without) = (
            work::admission_bound(&op, &sig, &with, false).unwrap(),
            work::admission_bound(&op, &sig, &without, false).unwrap(),
        );
        assert_eq!(b_with - b_without, extra, "{name}: the row's part of step 9's bound");
    }
}
