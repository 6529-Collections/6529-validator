//! CHAIN-SPEC 1.9's `policyOps` log (`vectors.json` "1".policyOps): the
//! records SHARED_CREATE, POLICY_SET, RECOVERY_START and POLICY_CANCEL
//! kinds 1 and 2 write, for identity P (no policy at first) and shared
//! account S, as chain-tx pins the spec's vectors.
//!
//! Each step runs step 9's signer check (`policy::check_signers`), then the
//! handler in an overlay whose writes stay only on success, under 5.4's
//! meter as the log counts it: 3,000 RU per signer and no envelope state.
//! A step whose handler ran shows its opWork, its new state bytes (0 after
//! a failure) and `ruUsed`. Each step is one block, with its `timeMs` and
//! `height`, and the log ends with five NONCE_SKIPs through the
//! handler. After every
//! step the app root and record count are the vector's, and so are the
//! stored record's `seq` and pending kind: a due change stays in the
//! record until a successful write moves it in, a failed POLICY_SET
//! included.

mod common;

use chain_exec::handlers::{self, Cx};
use chain_exec::meter::{Meter, Metered};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AccountPolicy, Principal};
use chain_exec::{nonce, work, Block, ExecError, Fail, Params, Signer};
use chain_state::keys;
use chain_state::state::{Diff, StateView, StateWrite};
use chain_state::{records, Overlay, Recorder, State};
use chain_tx::codes::Reject;
use chain_tx::hash::{address_word, unhex, unhex32, B32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{BalanceTransfer, NonceSkip, Op, PayoutSet, PolicyCancel};
use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
use chain_tx::testing::Wallet;
use serde_json::{json, Value as Json};

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn wallet(x: char) -> [u8; 20] {
    Wallet::from_seed(format!("P61 multisig wallet {x}").as_bytes()).address()
}

/// A policy as the vector prints one.
fn policy_of(p: &Json) -> Policy {
    Policy {
        version: p["version"].as_u64().unwrap() as u8,
        members: p["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| PolicyMember { kind: m["kind"].as_u64().unwrap() as u8, id: b32(&m["id"]) })
            .collect(),
        nodes: p["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| PolicyNode {
                class: n["class"].as_u64().unwrap() as u8,
                op: n["op"].as_u64().unwrap() as u8,
                inputs: n["inputs"].as_array().unwrap().iter().map(|i| i.as_u64().unwrap() as u8).collect(),
                arg: bytes(&n["arg"]),
            })
            .collect(),
    }
}

/// `p` with its third member replaced by wallet `x`, and without the
/// classes in `drop`.
fn third_is(p: &Policy, x: char, drop: &[u8]) -> Policy {
    let mut q = p.clone();
    q.members[2] = PolicyMember { kind: 1, id: address_word(&wallet(x)) };
    for c in drop {
        q.set_rule(*c, vec![]);
    }
    q
}

/// What one step runs: step 9 alone, or step 9 and then the handler.
enum Run {
    Step9,
    Handler(Op),
}

struct Replay {
    s: State,
    log: Vec<Json>,
    at: usize,
    shared_tx: B32,
    /// The records the steps read, each left out of a witness once.
    reads: usize,
}

/// What a step did: step 9's refusal, the handler's, or its writes (none
/// for a step-9 step that passed).
#[derive(Debug, PartialEq)]
enum Done {
    Step9(Reject),
    Handler(Reject),
    Wrote(Diff),
}

fn signers_of(e: &Json) -> Vec<[u8; 20]> {
    e["signers"].as_str().unwrap().chars().map(wallet).collect()
}

impl Replay {
    /// Step 9 and, for a handler step, the handler, on `v` under `meter`.
    /// An error that stops the block is the outer `Err`.
    fn exec(&self, v: &dyn StateView, e: &Json, run: &Run, meter: &Meter) -> Result<Done, ExecError> {
        let p = b32(&e["principal"]);
        let now = e["timeMs"].as_u64().unwrap();
        let op_type = e["opType"].as_u64().unwrap() as u16;
        let signers = signers_of(e);
        let pr = typed::get::<Principal, _>(v, &keys::principal(&p))?;
        match common::signer_check(v, &p, op_type, &signers, now) {
            Err(chain_exec::Fail::Rule(r)) => return Ok(Done::Step9(r)),
            Err(chain_exec::Fail::Stop(err)) => return Err(err),
            Ok(()) => {}
        }
        let Run::Handler(op) = run else {
            return Ok(Done::Wrote(Diff::new()));
        };
        assert_eq!(op.code(), op_type, "{}", e["step"]);
        // Step 9's policy read of p's AccountPolicy, the first opWork on the
        // meter (5.4).
        let policy = chain_exec::tx::policy_read_bytes(v, &p)?.map_or(0, chain_exec::work::policy_read);
        meter.add(policy).map_err(|_| ExecError::Invariant("the policy read past maxWork"))?;
        let h = TxHeader { principal: p, key_type: 1, key_id: address_word(&signers[0]), ..TxHeader::default() };
        let signer = if pr.kind == Principal::SHARED {
            Signer::Member { address: signers[0] }
        } else {
            Signer::Wallet { address: signers[0] }
        };
        let block = Block { height: e["height"].as_u64().unwrap(), time_ms: now };
        let params = Params::with_later_ops();
        let tdh = HeldLists::new();
        let cx = Cx {
            header: &h,
            tx_id: &self.shared_tx,
            signer: &signer,
            block: &block,
            params: &params,
            tdh: &tdh,
            rosters: &chain_exec::consensus::NoRosters,
            meter,
            fee: None,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut o = Overlay::new(v);
        let ran = meter
            .add(work::base_op_work_in(op_type, &chain_tx::rules::Rules::with_later_ops([0; 32])).unwrap())
            .and_then(|()| handlers::run(&mut Metered::new(&mut o, v, meter), &cx, op));
        match ran {
            Ok(()) => Ok(Done::Wrote(o.into_diff())),
            Err(Fail::Rule(r)) => Ok(Done::Handler(r)),
            Err(Fail::Stop(err)) => Err(err),
        }
    }

    /// The step on a witness of what it read and wrote does the same; and
    /// without one record it read, it stops the block, never does
    /// something else (`common::leave_one_out`). Returns how many records
    /// it read.
    fn leave_one_out(&self, step: &str, e: &Json, run: &Run, done: &Done) -> usize {
        let meter = || Meter::new(u64::MAX, 0, 50);
        let rec = Recorder::new(&self.s);
        assert_eq!(&self.exec(&rec, e, run, &meter()).unwrap(), done, "{step}");
        let read = rec.keys();
        let mut touched = read.clone();
        if let Done::Wrote(d) = done {
            touched.extend(d.keys().cloned());
        }
        assert_eq!(&self.exec(&self.s.witness(&touched), e, run, &meter()).unwrap(), done, "{step}: its witness");
        common::leave_one_out(&self.s, &read, &touched, done, step, |wit| self.exec(wit, e, run, &meter()).ok());
        read.len()
    }

    fn step(&mut self, name: &str, run: Run) {
        let e = self.log[self.at].clone();
        self.at += 1;
        let step = e["step"].as_str().unwrap();
        assert!(step.starts_with(name), "step {}: {step:?}, not {name:?}", self.at);
        let p = b32(&e["principal"]);
        let signers = signers_of(&e).len() as u64;
        let meter = Meter::new(u64::MAX, 90_000 * signers, 50);
        let done = self.exec(&self.s, &e, &run, &meter).unwrap_or_else(|err| panic!("{step}: the block stops: {err}"));
        self.reads += self.leave_one_out(step, &e, &run, &done);
        match (&run, &done) {
            (Run::Step9, _) => assert!(e.get("opWork").is_none(), "{step}: no handler, no meter"),
            (Run::Handler(_), Done::Step9(_)) => {}
            (Run::Handler(_), _) => {
                let passed = matches!(done, Done::Wrote(_));
                let (op_work, bytes) = (meter.op_work(), if passed { meter.state_bytes() } else { 0 });
                assert_eq!(e["opWork"].as_u64(), Some(op_work), "{step}: opWork");
                assert_eq!(e["stateBytes"].as_u64(), Some(bytes), "{step}: state bytes");
                let sig = 90_000 * signers;
                assert_eq!(e["ruUsed"].as_u64(), Some(op_work + sig + 50 * bytes), "{step}: ruUsed");
            }
        }
        match &done {
            Done::Step9(r) => {
                assert_eq!(json!({"refused": format!("0x{:04X}", r.code), "at": "step 9"}), e["result"], "{step}")
            }
            Done::Handler(r) => {
                assert_eq!(json!({"refused": format!("0x{:04X}", r.code), "detail": r.detail}), e["result"], "{step}")
            }
            Done::Wrote(d) => {
                self.s.apply(d).unwrap();
                // A NONCE_SKIP shows the namespace it moved; any other
                // step that passes, a line of text.
                let r = &e["result"];
                if let Some(ns) = r.get("namespace") {
                    let (key, lane) = (b32(&ns["keyId"]), ns["lane"].as_u64().unwrap() as u32);
                    let next = nonce::expected(&self.s, &b32(&ns["principalId"]), &key, lane).unwrap();
                    assert_eq!(Some(next), r["nextAfter"].as_u64(), "{step}");
                } else {
                    assert!(r.is_string(), "{step}: passes, as the vector has it: {r}");
                }
            }
        }
        let k = keys::account_policy(&p);
        let (seq, kind) = if records::exists(&self.s, &k).unwrap() {
            let rec = typed::get::<AccountPolicy, _>(&self.s, &k).unwrap();
            (json!(rec.seq), json!(rec.pending.map_or(0, |pp| pp.kind)))
        } else {
            (Json::Null, Json::Null)
        };
        assert_eq!((seq, kind), (e["seq"].clone(), e["pendingKind"].clone()), "{step}: the stored record");
        assert_eq!(self.s.roots().0, b32(&e["appStateRoot"]), "{step}");
        assert_eq!(self.s.len().0, e["n"].as_u64().unwrap(), "{step}");
    }
}

#[test]
fn the_policy_ops_log() {
    let v = vectors();
    let po = &v["1"]["policyOps"];
    let pols = &po["policies"];
    let (first, with_after, shared, weak, recovery, all_three) = (
        policy_of(&pols["first"]),
        policy_of(&pols["withAfter"]),
        policy_of(&pols["shared"]),
        policy_of(&pols["weak"]),
        policy_of(&pols["recovery"]),
        policy_of(&pols["allThree"]),
    );
    let (weak2, recovery_bc) = (policy_of(&pols["weak2"]), policy_of(&pols["recoveryBC"]));
    for (i, x) in ['A', 'B', 'C'].into_iter().enumerate() {
        assert_eq!(first.members[i].id, address_word(&wallet(x)), "{x}");
    }
    let log = po["log"].as_array().unwrap();
    assert_eq!(log.len(), 49, "the initial records and 48 steps");
    let mut s = State::new();
    for r in log[0]["initialRecords"].as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    assert_eq!(s.len().0, log[1]["n"].as_u64().unwrap());
    let (pid, sid) = (b32(&po["identity"]), b32(&po["account"]));
    let shared_tx = b32(&po["sharedCreateTxId"]);
    assert_eq!(chain_tx::ids::object_id(&shared_tx, 0, chain_tx::ids::kind::PRINCIPAL), sid);
    let mut r = Replay { s, log: log[1..].to_vec(), at: 0, shared_tx, reads: 0 };

    let set = |p: &Policy| Run::Handler(Op::PolicySet(p.clone()));
    let recover = |p: &Policy| Run::Handler(Op::RecoveryStart(p.clone()));
    let cancel = |kind: u8| Run::Handler(Op::PolicyCancel(PolicyCancel { kind, proposal_id: [0; 32] }));
    r.step("P, no policy: RECOVERY_START by A", Run::Step9);
    r.step("P, no policy: POLICY_CANCEL kind 1", cancel(1));
    // first's MONEY and POLICY over A, B and D, with no RECOVERY rule.
    r.step("P: a first policy naming D", set(&third_is(&first, 'D', &[3])));
    r.step("P: a first policy with an AFTER node", set(&with_after));
    // draft B: the members come first, so D's 0x220E before the AFTER
    // node's 0x2210.
    r.step("P: a first policy naming D, not bound to P, with an AFTER node", set(&third_is(&with_after, 'D', &[])));
    r.step("P: its first policy", set(&first));
    r.step("P: A alone can no longer change it", Run::Step9);
    r.step("SHARED_CREATE naming D", Run::Handler(Op::SharedCreate(third_is(&shared, 'D', &[3]))));
    r.step("SHARED_CREATE by A", Run::Handler(Op::SharedCreate(shared.clone())));
    let payout = PayoutSet { validator_key_id: [0; 32], recipients: vec![] };
    r.step("S: PAYOUT_SET by A and B", Run::Handler(Op::PayoutSet(payout)));
    r.step("S: POLICY_SET to MONEY 1 of 3 weakens", set(&weak));
    r.step("S: a second weakening POLICY_SET, POLICY 1 of 3 too, replaces", set(&weak2));
    r.step("S: POLICY_CANCEL kind 2 with only a WEAKENING pending", cancel(2));
    // draft B: a WEAKENING not yet due refuses a RECOVERY_START (0x2211).
    r.step("S: RECOVERY_START by A, B and C to A and B while the WEAKENING", recover(&recovery));
    r.step("S: POLICY_CANCEL kind 1 by A and B deletes the WEAKENING", cancel(1));
    r.step("S: RECOVERY_START by A, B and C", recover(&recovery));
    // shared over A, B and E.
    let with_e = third_is(&shared, 'E', &[]);
    r.step("S: a weakening POLICY_SET naming E, unproven, while the RECOVERY", set(&with_e));
    r.step("S: a weakening POLICY_SET while the RECOVERY is pending", set(&weak));
    r.step("S: a second RECOVERY_START, to B and C, replaces", recover(&recovery_bc));
    r.step("S: POLICY_SET to all three everywhere strengthens", set(&all_three));
    r.step("S: POLICY_CANCEL kind 1 with no WEAKENING pending", cancel(1));
    r.step("S: POLICY_CANCEL kind 2 deletes the RECOVERY", cancel(2));
    r.step("S: POLICY_SET back to the 2-of-3 policy weakens", set(&shared));
    let transfer = BalanceTransfer {
        asset_id: chain_tx::ids::asset_fake6529(),
        amount: 1,
        recipient_kind: 2,
        recipient: address_word(&wallet('D')),
        memo: [0; 32],
    };
    r.step("S: a millisecond before it is due", Run::Handler(Op::BalanceTransfer(transfer.clone())));
    r.step("S: once due, a transfer by A and B passes step 9", Run::Step9);
    r.step("S: RECOVERY_START naming E", recover(&with_e));
    r.step("S: a POLICY_SET naming E fails 0x2206 and writes nothing", set(&with_e));
    r.step("S: POLICY_CANCEL kind 1 once due", cancel(1));
    // all three's MONEY rule over shared's POLICY and RECOVERY rules.
    let mut money_all = shared.clone();
    money_all.set_rule(1, all_three.rule(1).unwrap().nodes.to_vec());
    r.step("S: POLICY_SET of MONEY all three strengthens", set(&money_all));
    r.step("S: POLICY_SET of MONEY 2 of 3 weakens", set(&shared));
    r.step("S: POLICY_SET of POLICY all three strengthens: at once, seq 4, and the pending", set(&all_three));
    r.step("S: RECOVERY_START by A, B and C to A and B: pending 30 days", recover(&recovery));
    r.step("S: a millisecond before the recovery is due", Run::Handler(Op::BalanceTransfer(transfer.clone())));
    r.step("S: once due, the recovered policy is in force", Run::Step9);
    r.step("S: and a transfer by A and B passes step 9", Run::Step9);
    r.step("S: POLICY_SET by A and B of the recovered policy itself", set(&recovery));
    // An identity's recovery: P's RECOVERY rule is 2 of 3. A weakening
    // change waits first: POLICY 2 of 3 in place of all three.
    let (p_after, p_rec) = (policy_of(&pols["identityRecoveryWithAfter"]), policy_of(&pols["identityRecovery"]));
    let mut p_weak = first.clone();
    p_weak.set_rule(2, first.rule(1).unwrap().nodes.to_vec());
    r.step("P: POLICY_SET by A, B and C of POLICY 2 of 3 weakens", set(&p_weak));
    r.step("P: RECOVERY_START by A and B with an AFTER node while the WEAKENING", recover(&p_after));
    r.step("P: RECOVERY_START by A and B to A and B a millisecond before the WEAKENING", recover(&p_rec));
    r.step("P: the same at the WEAKENING's appliesAtMs", recover(&p_rec));
    r.step("P: a millisecond before the recovery is due, a transfer by A and C passes", Run::Step9);
    r.step("P: once due, the recovered policy is in force: a transfer by A and C fails", Run::Step9);
    r.step("P: the recovery completes", set(&p_rec));
    // Last, four NONCE_SKIPs by A and B under the POLICY rule (1.7, 1.9):
    // a shared account's names keyId zero, its one namespace a lane, and
    // nothing else; an identity's never names zero.
    let skip = |key_id: B32| Run::Handler(Op::NonceSkip(NonceSkip { key_id, lane: 0, new_next: 5 }));
    let a_key = address_word(&wallet('A'));
    r.step("S: NONCE_SKIP by A and B of keyId zero", skip([0; 32]));
    r.step("S: NONCE_SKIP naming A's keyId", skip(a_key));
    r.step("P: NONCE_SKIP by A and B naming keyId zero", skip([0; 32]));
    r.step("P: NONCE_SKIP by A and B of A's keyId", skip(a_key));
    r.step("P: NONCE_SKIP by A, entry 0, and B of B's keyId", skip(address_word(&wallet('B'))));
    assert_eq!(r.at, r.log.len());
    eprintln!("the policy ops log: {} records read, each left out of two witnesses", r.reads);
    let rec = typed::get::<AccountPolicy, _>(&r.s, &keys::account_policy(&pid)).unwrap();
    assert_eq!((rec.seq, rec.policy, rec.pending), (3, p_rec, None));
    let rec = typed::get::<AccountPolicy, _>(&r.s, &keys::account_policy(&sid)).unwrap();
    assert_eq!((rec.seq, rec.policy, rec.pending), (6, recovery, None));
    assert!(records::exists(&r.s, &keys::account_policy(&pid)).unwrap());
}
