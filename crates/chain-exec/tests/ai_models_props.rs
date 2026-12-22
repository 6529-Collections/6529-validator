//! Random runs of the model list's two operations (6529 AI's part A, its
//! docs/chain-transactions-a.md) under
//! `Rules::ai_models_preview`: MODEL_REGISTER and MODEL_WITHDRAW by three
//! wallets, over a small pool of bodies so that the same entry is listed,
//! withdrawn and listed again, by its registrant and by others; entries that
//! come from another, listed, withdrawn or never listed; bodies step 6
//! refuses; withdrawals of entries that don't exist; and time passing. Each
//! transaction runs with section 6's fee step, on full state through a
//! recorder and again on the witness of what it touched. Properties, after
//! every step:
//!
//! - both runs give the same result and writes, and the same roots once
//!   applied, whatever mix of successes, handler failures and step-6
//!   refusals the run holds;
//! - an entry, once written, stays, under the key its body gives
//!   (`ai_models::model_id`), and its sixteen body fields never change;
//! - an entry's status is REGISTERED or WITHDRAWN; it is REGISTERED exactly
//!   after a MODEL_REGISTER of its body went through last, its registrant
//!   that transaction's signer, its `registeredAt` that block's time and its
//!   `withdrawnAt` 0; WITHDRAWN after its registrant withdrew it, at that
//!   block's time;
//! - NumberCounter's `next - 1` for kind 13 is the count of entries, each
//!   entry's number is for good, and NumberToId and IdToNumber agree;
//! - a failed handler writes nothing in the list's records;
//! - `ruUsed` is at most the least `maxWork` that can't run out
//!   (`work::ai_models::least_max_work`);
//! - balances change by fees alone: the payer's falls by its charge, no
//!   other wallet's moves, and the sum of every balance stays.
//!
//! Each transaction is signed by its wallet and admitted as a block admits
//! it (`tx::admit_signed_at`), and its fee step counts the daily fee
//! allowance where admission's signers say it counts
//! (`Signers::fee_allowance`), as a block's does; the three wallets have no
//! policy, so none counts here.

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Balance, ModelEntry};
use chain_exec::{nonce, numbers, tx, Block, EntryOrdinal, Env, ExecError, Fail, Params, TxOutcome};
use chain_state::keys::{self, family, family_of, HolderKind};
use chain_state::state::{Diff, StateScan, StateView};
use chain_state::{Recorder, State};
use chain_tx::ai_models::{self as am, license_class, relation, status, ModelRegister, ModelWithdraw};
use chain_tx::codes::Reject;
use chain_tx::envelope::{self, Admitted, SignedTx, Signers};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::work;
use proptest::prelude::*;

const T0: u64 = 1_800_000_000_000;
const NETWORK: B32 = [0x6b; 32];
const FUNDS: u128 = 1_000_000 * 10u128.pow(18);
const WALLETS: u8 = 3;
/// The pool's entries with no base, and the ones that come from them.
const ROOTS: u8 = 3;
const POOL: u8 = 2 * ROOTS;

fn wallet(i: u8) -> [u8; 20] {
    Wallet::from_seed(&[0xa1, i]).address()
}

fn rules() -> Rules {
    Rules::ai_models_preview(NETWORK)
}

/// Pool body `i`: a root, a text model told apart by its files' root, for
/// `i` below ROOTS; else a quantized entry of root `i - ROOTS`.
fn body(i: u8) -> ModelRegister {
    let manifest = [&[0x01, 0x55, 0x12, 0x20][..], &[0x0d; 32]].concat();
    let root = ModelRegister {
        kind: am::kind::MODEL,
        inputs: 1,
        outputs: 1,
        files_cid: [&[0x01, 0x70, 0x12, 0x20][..], &[i; 32]].concat(),
        cid_profile: 2,
        files_root: [i + 1; 32],
        total_bytes: 1_000 + u64::from(i),
        license_id: 1,
        license_class: license_class::PERMISSIVE,
        conditions: 1,
        engines: 1,
        manifest_cid: manifest,
        manifest_sha256: [0x0d; 32],
        base_model_id: ZERO32,
        relation: relation::NONE,
        audit_ref: vec![],
    };
    if i < ROOTS {
        return root;
    }
    let base = am::model_id(&body(i - ROOTS)).unwrap();
    ModelRegister { base_model_id: base, relation: relation::QUANTIZED, ..root }
}

fn id(i: u8) -> B32 {
    am::model_id(&body(i)).unwrap()
}

#[derive(Clone, Debug)]
enum Step {
    /// Pool body `which` listed by `who`; with `broken`, a body step 6
    /// refuses (kind 3).
    Register {
        who: u8,
        which: u8,
        broken: bool,
    },
    /// Pool entry `which` withdrawn by `who`; `which` past the pool, an ID no
    /// entry has.
    Withdraw {
        who: u8,
        which: u8,
    },
    Later {
        minutes: u64,
    },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        5 => (0..WALLETS, 0..POOL, prop::bool::weighted(0.08)).prop_map(|(who, which, broken)| Step::Register { who, which, broken }),
        4 => (0..WALLETS, 0..POOL + 1).prop_map(|(who, which)| Step::Withdraw { who, which }),
        1 => (1u64..120).prop_map(|minutes| Step::Later { minutes }),
    ]
}

struct World {
    state: State,
    time: u64,
    height: u64,
}

/// Whether a state key is one of the list's records: ModelEntry and kind
/// 13's numbers.
fn listed(k: &[u8]) -> bool {
    match family_of(k) {
        Some(family::MODEL_ENTRY) => true,
        Some(family::NUMBER_COUNTER | family::NUMBER_TO_ID | family::ID_TO_NUMBER) => {
            k.get(2) == Some(&chain_tx::numbers::KIND_MODEL)
        }
        _ => false,
    }
}

impl World {
    fn new() -> World {
        let mut s = State::new();
        for i in 0..WALLETS {
            let k = keys::balance(HolderKind::Address, &address_word(&wallet(i)), &chain_tx::ids::asset_fake6529());
            typed::put(&mut s, &k, &Balance { amount: FUNDS }).unwrap();
        }
        World { state: s, time: T0, height: 1 }
    }

    fn entries(&self) -> BTreeMap<B32, ModelEntry> {
        self.state
            .range(&family::MODEL_ENTRY.to_be_bytes(), None, usize::MAX)
            .unwrap()
            .into_iter()
            .map(|(k, _)| (k[2..].try_into().unwrap(), typed::get::<ModelEntry, _>(&self.state, &k).unwrap()))
            .collect()
    }

    /// `op` signed by wallet `who` at its lane 0's next nonce, admitted at
    /// `block` as a block admits it (`tx::admit_signed_at`): the transaction
    /// and its signers, or the refusal with the transaction's bytes.
    fn admitted(&self, op: Op, who: u8, r: &Rules, block: &Block) -> Result<(Admitted, Signers), (Reject, Vec<u8>)> {
        let key = Wallet::from_seed(&[0xa1, who]);
        let key_id = address_word(&key.address());
        let h = TxHeader {
            rule_version: 9,
            principal: ZERO32,
            key_type: 1,
            key_id,
            nonce: nonce::expected(&self.state, &ZERO32, &key_id, 0).unwrap(),
            not_before: self.time,
            expires_at: self.time + 1,
            fee_mode: 3,
            max_fee: 10u128.pow(21),
            max_work: 1_500_000,
            ..TxHeader::default()
        };
        let body = op.to_value();
        let mut tx =
            SignedTx { network_id: NETWORK, header: h, op_type: op.code(), op_version: 1, body, signatures: vec![] };
        tx.signatures = vec![key.entry(&tx.tx_id().unwrap())];
        let bytes = tx.encode().unwrap();
        match tx::admit_signed_at(&self.state, &bytes, r, block, &Native) {
            Ok(ok) => Ok(ok),
            Err(Fail::Rule(rej)) => Err((rej, bytes)),
            Err(Fail::Stop(e)) => panic!("stopped: {e:?}"),
        }
    }

    fn balances(&self) -> BTreeMap<Vec<u8>, u128> {
        let prefix = family::BALANCE.to_be_bytes();
        self.state
            .range(&prefix, None, usize::MAX)
            .unwrap()
            .into_iter()
            .map(|(k, _)| {
                let b = typed::get::<Balance, _>(&self.state, &k).unwrap();
                (k, b.amount)
            })
            .collect()
    }
}

/// Runs `f` on full state through a recorder and on the witness of what it
/// touched; both must agree. Returns the result and the writes.
fn on_both<T: PartialEq + core::fmt::Debug>(
    full: &State,
    f: impl Fn(&dyn StateView) -> Result<(T, Diff), ExecError>,
) -> Result<(T, Diff), TestCaseError> {
    let rec = Recorder::new(full);
    let (out, diff) = f(&rec).map_err(|e| TestCaseError::fail(e.to_string()))?;
    let mut touched: BTreeSet<Vec<u8>> = rec.keys();
    touched.extend(diff.keys().cloned());
    let (app, reg) = full.roots();
    let mut w = State::decode_witness(&full.witness(&touched).encode_witness(), &app, &reg).unwrap();
    let (out2, diff2) = f(&w).map_err(|e| TestCaseError::fail(format!("on the witness: {e}")))?;
    prop_assert_eq!(&out2, &out);
    prop_assert_eq!(&diff2, &diff);
    let mut after = full.copy_full();
    after.apply(&diff).unwrap();
    w.apply(&diff).unwrap();
    prop_assert_eq!(w.roots(), after.roots());
    Ok((out, diff))
}

/// The numbers kind 13 holds agree with the entries, and each entry keeps
/// the number it had.
fn numbers_agree(st: &State, kept: &mut BTreeMap<B32, u64>) -> Result<(), TestCaseError> {
    let kind = numbers::kind::MODEL;
    let next = numbers::next(st, kind, &ZERO32).unwrap();
    let ids: Vec<B32> = st
        .range(&family::MODEL_ENTRY.to_be_bytes(), None, usize::MAX)
        .unwrap()
        .into_iter()
        .map(|(k, _)| k[2..].try_into().unwrap())
        .collect();
    prop_assert_eq!(next - 1, ids.len() as u64, "NumberCounter's next - 1 is the entry count");
    for n in 1..next {
        let id = numbers::id_of(st, kind, &ZERO32, n).unwrap();
        prop_assert!(ids.contains(&id), "number {} names an entry", n);
        prop_assert_eq!(numbers::number_of(st, kind, &ZERO32, &id).unwrap(), Some(n));
        prop_assert_eq!(*kept.entry(id).or_insert(n), n, "an entry's number is for good");
    }
    Ok(())
}

/// What became of each step: `ok`, `failed 0x....`, `inadmissible
/// 0x....`, `-` for a body step 6 refuses, `later`.
fn run(steps: &[Step]) -> Result<Vec<String>, TestCaseError> {
    let mut w = World::new();
    let r = rules();
    let params = Params::new(r.clone());
    let fee_rules = FeeRules::v1();
    let mut outcomes = Vec::new();
    let mut numbers_kept = BTreeMap::new();
    // What each entry should be, from the transactions that went through:
    // its registrant, status and times.
    let mut model: BTreeMap<B32, (B32, u8, u64, u64)> = BTreeMap::new();
    for s in steps {
        let (op, who) = match s {
            Step::Later { minutes } => {
                w.time += minutes * 60_000;
                outcomes.push("later".to_string());
                continue;
            }
            Step::Register { who, which, broken } => {
                let mut b = body(*which);
                if *broken {
                    b.kind = 3;
                }
                (Op::ModelRegister(Box::new(b)), *who)
            }
            Step::Withdraw { who, which } => {
                let model_id = if *which < POOL { id(*which) } else { [0x99; 32] };
                (Op::ModelWithdraw(ModelWithdraw { model_id }), *who)
            }
        };
        let block = Block { height: w.height, time_ms: w.time };
        // Step 6, chain-tx's: a refused body never reaches a block, and it
        // is the only refusal admission gives here.
        let (a, signers) = match w.admitted(op, who, &r, &block) {
            Ok(ok) => ok,
            Err((rej, bytes)) => {
                prop_assert_eq!(envelope::admit(&bytes, &r).err(), Some(rej), "admission refuses only at steps 1 to 6");
                outcomes.push("-".into());
                continue;
            }
        };
        w.height += 1;
        let before_entries = w.entries();
        let before_balances = w.balances();
        let (outcome, diff) = on_both(&w.state, |v| {
            let fees = BlockFees {
                fee_rules: &fee_rules,
                base_fees: vec![(1, 1_000_000_000), (2, 1_000_000_000)],
                ru_so_far: 0,
                proposer: ([0xb0; 32], [0xb1; 32]),
            };
            let step = FeeStep::new(&fees, signers.fee_allowance, &r);
            let tdh = HeldLists::new();
            let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
            let out = tx::execute_charged(v, &env, &a, &signers.cosigners, &step)?;
            let diff = match &out {
                TxOutcome::Executed(e) => e.diff.clone(),
                TxOutcome::Inadmissible(_) => Diff::new(),
            };
            Ok((out, diff))
        })?;
        let least = work::ai_models::least_max_work(&a.op, &a.tx.signatures, &r).unwrap();
        let payer = keys::balance(HolderKind::Address, &a.tx.header.key_id, &chain_tx::ids::asset_fake6529());
        let (charge, went) = match &outcome {
            TxOutcome::Executed(e) => {
                prop_assert!(e.ru_used <= least, "ruUsed {} over the least maxWork {}", e.ru_used, least);
                if e.code != 0 {
                    let wrote: Vec<&Vec<u8>> = diff.keys().filter(|k| listed(k)).collect();
                    prop_assert!(wrote.is_empty(), "a failed handler wrote {:?}", wrote);
                }
                outcomes.push(if e.code == 0 { "ok".into() } else { format!("failed 0x{:04X}", e.code) });
                (e.fee.expect("the fee step ran").charge, e.code == 0)
            }
            TxOutcome::Inadmissible(rej) => {
                outcomes.push(format!("inadmissible 0x{:04X}", rej.code));
                (0, false)
            }
        };
        w.state.apply(&diff).unwrap();
        if went {
            let signer = a.tx.header.key_id;
            match &a.op {
                Op::ModelRegister(o) => {
                    model.insert(am::model_id(o).unwrap(), (signer, status::REGISTERED, block.time_ms, 0));
                }
                Op::ModelWithdraw(o) => {
                    let e = model.get_mut(&o.model_id).expect("a withdrawn entry was listed");
                    (e.1, e.3) = (status::WITHDRAWN, block.time_ms);
                }
                _ => unreachable!(),
            }
        }
        // Every entry stays under its body's ID with its body's fields, and
        // is what the transactions that went through made it.
        let after = w.entries();
        prop_assert!(before_entries.keys().all(|k| after.contains_key(k)), "an entry was deleted");
        prop_assert_eq!(after.len(), model.len(), "the entries are the listed ones");
        for (k, e) in &after {
            prop_assert_eq!(am::model_id(&e.body()), Some(*k), "an entry's fields are its ID's body");
            let (registrant, st, at, gone) = model[k];
            prop_assert_eq!((e.registrant, e.status, e.registered_at, e.withdrawn_at), (registrant, st, at, gone));
        }
        numbers_agree(&w.state, &mut numbers_kept)?;
        // Balances: the payer's falls by its charge, the sum stays, no
        // other wallet's moves.
        let now = w.balances();
        prop_assert_eq!(before_balances.values().sum::<u128>(), now.values().sum::<u128>(), "the sum of balances");
        prop_assert_eq!(before_balances[&payer] - charge, now[&payer], "the payer pays its charge");
        for i in 0..WALLETS {
            let k = keys::balance(HolderKind::Address, &address_word(&wallet(i)), &chain_tx::ids::asset_fake6529());
            if k != payer {
                prop_assert_eq!(before_balances.get(&k), now.get(&k), "wallet {} moved", i);
            }
        }
    }
    Ok(outcomes)
}

/// 96 random runs, and a tally of what became of their steps across them:
/// each handler code, a success, a step-6 refusal and time passing occur,
/// so no property holds for want of a case. The runs draw from proptest's
/// fixed-seed generator, so the tally is the same on every machine and run.
#[test]
fn a_run_keeps_the_lists_rules_and_runs_the_same_on_a_witness() {
    use proptest::test_runner::{TestRng, TestRunner};
    let tally = std::cell::RefCell::new(BTreeMap::<String, usize>::new());
    let config = ProptestConfig { source_file: Some(file!()), ..ProptestConfig::with_cases(96) };
    let rng = TestRng::deterministic_rng(config.rng_algorithm);
    let mut runner = TestRunner::new_with_rng(config, rng);
    runner
        .run(&prop::collection::vec(step(), 1..28), |steps| {
            for o in run(&steps)? {
                *tally.borrow_mut().entry(o).or_default() += 1;
            }
            Ok(())
        })
        .unwrap();
    let tally = tally.into_inner();
    let classes = ["ok", "failed 0x1002", "failed 0x1003", "failed 0x1004", "failed 0x100F", "-", "later"];
    for class in classes {
        assert!(tally.get(class).is_some_and(|n| *n > 0), "{class} never occurred: {tally:?}");
    }
}

/// One run through every check of both handlers, so the random runs' paths
/// are known to work.
#[test]
fn a_scripted_run_through_every_check() {
    let reg = |who, which| Step::Register { who, which, broken: false };
    let wd = |who, which| Step::Withdraw { who, which };
    let steps = [
        // An entry from a base no one listed; the base; the base again, by
        // another wallet.
        reg(0, ROOTS),
        reg(0, 0),
        reg(2, 0),
        // A withdrawal of nothing; by another wallet; by its registrant;
        // again.
        wd(0, POOL),
        wd(1, 0),
        wd(0, 0),
        wd(0, 0),
        // An entry from the WITHDRAWN base; the base listed again by another
        // wallet; the entry now; a body step 6 refuses.
        reg(2, ROOTS),
        reg(1, 0),
        Step::Later { minutes: 30 },
        reg(2, ROOTS),
        Step::Register { who: 0, which: 2, broken: true },
    ];
    let got = run(&steps).unwrap();
    let want = [
        "failed 0x1002",
        "ok",
        "failed 0x1003",
        "failed 0x1002",
        "failed 0x1004",
        "ok",
        "failed 0x100F",
        "failed 0x100F",
        "ok",
        "later",
        "ok",
        "-",
    ];
    assert_eq!(got, want);
}

/// A WITHDRAWN entry listed again by another wallet: that wallet is its
/// registrant now, so only it can withdraw it, and its number stays.
#[test]
fn a_withdrawn_entry_listed_again_changes_hands() {
    let reg = |who, which| Step::Register { who, which, broken: false };
    let wd = |who, which| Step::Withdraw { who, which };
    let got = run(&[reg(0, 0), wd(0, 0), reg(1, 0), wd(0, 0), wd(1, 0), reg(2, 0), reg(0, 1)]).unwrap();
    assert_eq!(got, ["ok", "ok", "ok", "failed 0x1004", "ok", "ok", "ok"]);
}
