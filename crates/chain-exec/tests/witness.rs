//! Execution on a witness: each step runs once on full state through a
//! `chain_state::Recorder`, then again on `State::witness` of the keys it
//! read and wrote, sent through the witness's wire form and checked
//! against the roots. Both runs must give the same writes, and the same
//! roots once applied.
//!
//! The steps, signed for real with chain-tx's test keys: a wallet's
//! CAPABILITY_GRANT enrolls an Ed25519 session key; the session key's
//! PROFILE_REPLACE, whose signature step 8 checks against the key the
//! grant stored; and, past the grant's end, the block's run of the expiry
//! queue, whose GRANT_END deletes the grant and the key.

mod common;

use std::collections::BTreeSet;

use chain_exec::daily::{self, ApplyContext, TdhDailyApply};
use chain_exec::tdh::{HeldLists, TdhLeaf};
use chain_exec::typed::{self, AddressBinding, Principal};
use chain_exec::{items, system, tx, Block, Env, ExecError, Fail, Params, TxOutcome};
use chain_state::records::AccessError;
use chain_state::state::{Diff, StateView};
use chain_state::{keys, records, Overlay, Recorder, State};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::B32;
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ops::{
    budget, code, BudgetLimit, CapabilityGrant, IdentityCreate, Op, ProfileReplace, RatingSet, ACCEPT_NONE, GRANTEE_KEY,
};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::{SessionKey as TestKey, Wallet};

const NETWORK: B32 = [0x65; 32];
const P: B32 = [0xa1; 32];
const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;

fn wallet() -> Wallet {
    Wallet::from_seed(b"chain-exec witness wallet")
}

fn device() -> TestKey {
    TestKey::from_seed(b"chain-exec witness device")
}

/// Principal P with the wallet bound, among other principals, so the
/// trees have depth.
fn genesis() -> State {
    let mut s = State::new();
    for i in 0..40u8 {
        let p = Principal { kind: 1, status: 1, handle: format!("holder_{i}"), ..Principal::default() };
        typed::put(&mut s, &keys::principal(&[i; 32]), &p).unwrap();
    }
    let p = Principal { kind: 1, status: 1, handle: "alice_1".into(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &p).unwrap();
    let b = AddressBinding { principal_id: P, via: AddressBinding::ANCHOR, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&wallet().address()), &b).unwrap();
    s
}

fn header(key_type: u8, key_id: B32, auth_ref: B32, nonce: u64, at: u64) -> TxHeader {
    TxHeader {
        rule_version: 1,
        principal: P,
        key_type,
        key_id,
        auth_ref,
        nonce_lane: 0,
        nonce,
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_work: 1_000_000,
        ..TxHeader::default()
    }
}

/// The signed bytes of `op` under `h`, signed by `sign`.
fn signed(h: TxHeader, op: &Op, sign: impl Fn(&B32) -> SigEntry) -> Vec<u8> {
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![sign(&id)];
    tx.encode().unwrap()
}

fn grant_tx() -> Vec<u8> {
    let op = Op::CapabilityGrant(CapabilityGrant {
        grantee_kind: GRANTEE_KEY,
        grantee: device().key_id(),
        grantee_key_type: 2,
        grantee_public_key: device().public_key().to_vec(),
        ops: vec![code::PROFILE_REPLACE],
        flags: 0,
        scopes: vec![],
        budgets: vec![BudgetLimit {
            kind: budget::FEE,
            asset_id: chain_tx::ids::asset_fake6529(),
            limit: 10u128.pow(18),
        }],
        not_before: 0,
        expires_at: T0 + 30 * DAY,
        accept_mode: ACCEPT_NONE,
    });
    signed(header(1, wallet().key_id(), [0; 32], 0, T0), &op, |id| wallet().entry(id))
}

fn profile_tx(grant_id: &B32) -> Vec<u8> {
    let mut cid = vec![0x01, 0x55, 0x12, 0x20];
    cid.extend_from_slice(&[0x33; 32]);
    let op = Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: cid });
    signed(header(2, device().key_id(), *grant_id, 0, T0 + 1_000), &op, |id| device().entry(id))
}

/// One transaction: steps 1-10 against `view`. A rule failure is a bug in
/// the test; an error that stops the block is returned.
fn run_tx<V: StateView + ?Sized>(view: &V, bytes: &[u8], at: u64) -> Result<Diff, ExecError> {
    let block = Block { height: 2, time_ms: at };
    let a = match tx::admit_at(view, bytes, &Rules::with_later_ops(NETWORK), &block, &Native) {
        Ok(a) => a,
        Err(Fail::Stop(e)) => return Err(e),
        Err(Fail::Rule(r)) => panic!("refused: {r}"),
    };
    match tx::execute(
        view,
        &Env {
            block,
            params: &Params::with_later_ops(),
            tdh: &HeldLists::new(),
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        },
        &a,
    )? {
        TxOutcome::Executed(e) => {
            assert_eq!(e.code, 0, "the transaction succeeds");
            Ok(e.diff)
        }
        other => panic!("{other:?}"),
    }
}

/// Runs `step` on full state through a recorder, then on the witness of
/// what it touched; checks both give the same writes and roots, and that
/// without a record it read the step stops (`common::leave_one_out`).
/// Returns the state after, and how many of the keys the step read the
/// witness of what it touched can't leave out.
fn on_both(full: &State, step: impl Fn(&dyn StateView) -> Result<Diff, ExecError>) -> (State, usize) {
    let rec = Recorder::new(full);
    let diff = step(&rec).unwrap();
    let mut touched: BTreeSet<Vec<u8>> = rec.keys();
    touched.extend(diff.keys().cloned());
    let (app, reg) = full.roots();
    let wire = full.witness(&touched).encode_witness();
    let mut w = State::decode_witness(&wire, &app, &reg).unwrap();
    assert!(w.is_witness());
    assert_eq!(step(&w), Ok(diff.clone()), "the witness gives the same writes");
    let mut after = full.copy_full();
    after.apply(&diff).unwrap();
    w.apply(&diff).unwrap();
    assert_eq!(w.roots(), after.roots(), "and the same roots");
    // Without a key it read, the witness can't run the step: an error
    // that stops the block, never a different result.
    let gaps = common::leave_one_out(full, &rec.keys(), &touched, &diff, "the step", |wit| match step(wit) {
        Err(ExecError::State(AccessError::State(e))) => {
            assert!(e.stops_block(), "{e}");
            None
        }
        Ok(d) => Some(d),
        Err(e) => panic!("{e}"),
    });
    (after, gaps)
}

#[test]
fn a_grant_its_keys_profile_and_its_end_run_on_a_witness() {
    let s0 = genesis();

    // The wallet enrolls the session key.
    let (s1, gaps) = on_both(&s0, |v| run_tx(v, &grant_tx(), T0));
    assert!(gaps > 0, "the wallet's binding, read only, is needed");
    let grant_id = {
        let block = Block { height: 2, time_ms: T0 };
        let a = tx::admit_at(&s0, &grant_tx(), &Rules::with_later_ops(NETWORK), &block, &Native).unwrap();
        chain_tx::ids::object_id(&a.tx_id, 0, chain_tx::ids::kind::CAPABILITY)
    };
    let k = typed::get::<typed::SessionKey, _>(&s1, &keys::session_key(&P, &device().key_id())).unwrap();
    assert_eq!((k.grant_id, k.public_key.as_slice()), (grant_id, &device().public_key()[..]));

    // The session key replaces the profile; step 8 reads its key.
    let (s2, gaps) = on_both(&s1, |v| run_tx(v, &profile_tx(&grant_id), T0 + 1_000));
    assert!(gaps > 0, "the grant, read only, is needed");
    let k = typed::get::<typed::SessionKey, _>(&s2, &keys::session_key(&P, &device().key_id())).unwrap();
    assert_eq!(k.lanes_used, 1, "lane 0 marked");

    // A day after the grant's end, the queue's run deletes it and its key.
    let after_end = T0 + 32 * DAY;
    let (s3, _) = on_both(&s2, |v| {
        let mut o = Overlay::new(v);
        let env = chain_exec::Env {
            block: chain_exec::Block { height: 1, time_ms: after_end },
            params: &chain_exec::Params::with_later_ops(),
            tdh: &chain_exec::tdh::HeldLists::new(),
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let run = items::run_queue(&mut o, &env, 1_024, 250_000)?;
        assert_eq!(run.ran.len(), 1);
        Ok(o.into_diff())
    });
    assert!(!records::exists(&s3, &keys::capability(&grant_id)).unwrap());
    assert!(!records::exists(&s3, &keys::session_key(&P, &device().key_id())).unwrap());
    let p = typed::get::<Principal, _>(&s3, &keys::principal(&P)).unwrap();
    assert_eq!((p.session_keys, p.grants), (0, 0));
}

/// A transaction at time `at` on the day lists `tdh`: steps 1-10, which
/// must succeed.
fn run_tx_on(view: &dyn StateView, tdh: &HeldLists, bytes: &[u8], at: u64) -> Result<Diff, ExecError> {
    let block = Block { height: 3, time_ms: at };
    let a = match tx::admit_at(view, bytes, &Rules::with_later_ops(NETWORK), &block, &Native) {
        Ok(a) => a,
        Err(Fail::Stop(e)) => return Err(e),
        Err(Fail::Rule(r)) => panic!("refused: {r}"),
    };
    let params = Params { activation_day: (T0 / DAY) as u32, ..Params::with_later_ops() };
    match tx::execute(view, &Env { block, params: &params, tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() }, &a)?
    {
        TxOutcome::Executed(e) => {
            assert_eq!(e.code, 0, "the transaction succeeds: 0x{:04X}", e.code);
            Ok(e.diff)
        }
        other => panic!("{other:?}"),
    }
}

/// TDH_DAILY_APPLY of `day` on `view`: its writes.
fn apply_day(view: &dyn StateView, day: &TdhDailyApply, cx: &ApplyContext<'_>) -> Result<Diff, ExecError> {
    let mut o = Overlay::new(view);
    match daily::apply(&mut o, &day.system_item(), cx) {
        Ok(_) => Ok(o.into_diff()),
        Err(Fail::Stop(e)) => Err(e),
        Err(Fail::Rule(r)) => panic!("the day is refused: {r:?}"),
    }
}

#[test]
fn an_identity_its_rating_and_the_days_system_work_run_on_a_witness() {
    let day1 = (T0 / DAY) as u32;
    let apply_params = Params {
        activation_day: day1,
        ..Params::new(chain_tx::rules::Rules {
            network_id: NETWORK,
            tdh_apply_from_ms: 7_200_000,
            ..chain_tx::rules::Rules::with_later_ops([0; 32])
        })
    };
    let apply_cx = |n: u32| ApplyContext { params: &apply_params, time_ms: u64::from(n) * DAY + 7_200_000 };
    let mut held = HeldLists::new();
    let s0 = genesis();
    // A fresh wallet: genesis binds `wallet()` to P, so use another.
    let creator = Wallet::from_seed(b"chain-exec witness creator");
    let leaf =
        TdhLeaf { wallet: creator.address(), cid: [0xc1; 32], identity_tdh: 1_000, wallet_tdh: 1_000, wallet_count: 1 };
    let (wallet_root, changes_root) = held.insert(day1, vec![leaf], vec![]).unwrap();
    let d1 = TdhDailyApply { cycle_day: day1, wallet_root, wallet_count: 1, changes_root, ..Default::default() };
    // TDH_DAILY_APPLY on a witness too: it reads Meta, the day before's
    // record and the two days back it deletes.
    let (s0, _) = on_both(&s0, |v| apply_day(v, &d1, &apply_cx(day1)));
    let t1 = apply_cx(day1).time_ms;

    // IDENTITY_CREATE by the fresh wallet, on day 1's lists.
    let create =
        Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: "rater_1".into(), profile_doc_cid: vec![] });
    let h0 = TxHeader { principal: [0; 32], ..header(1, creator.key_id(), [0; 32], 0, t1) };
    let bytes = signed(h0, &create, |id| creator.entry(id));
    let (s1, _) = on_both(&s0, |v| run_tx_on(v, &held, &bytes, t1));
    let a =
        tx::admit_at(&s0, &bytes, &Rules::with_later_ops(NETWORK), &Block { height: 3, time_ms: t1 }, &Native).unwrap();
    let rater = chain_tx::ids::object_id(&a.tx_id, 0, chain_tx::ids::kind::PRINCIPAL);
    assert_eq!(typed::get::<Principal, _>(&s1, &keys::principal(&rater)).unwrap().handle, "rater_1");

    // RATING_SET of P, 600 REP in a new category, within the cap of 1,000.
    let rate = Op::RatingSet(RatingSet {
        matter: 1,
        target_kind: 1,
        target: P,
        category: chain_tx::ids::category_id("Art"),
        category_name: "Art".into(),
        value: 600,
        prior_version: 0,
    });
    let h1 = TxHeader { principal: rater, ..header(1, creator.key_id(), [0; 32], 0, t1) };
    let bytes = signed(h1, &rate, |id| creator.entry(id));
    let (s2, gaps) = on_both(&s1, |v| run_tx_on(v, &held, &bytes, t1));
    assert!(gaps > 0, "the target and the day's records, read only, are needed");

    // Day 2: the wallet's TDH falls to 250 and the wallet is listed as
    // changed. The next blocks' system work runs the binding step, a pass
    // for day 1 and then one for day 2, and the scan, which waits for the
    // second and reduces the rating to 250.
    let d2 = day_lists_for(&mut held, day1 + 1, &creator, 250);
    let (mut s, _) = on_both(&s2, |v| apply_day(v, &d2, &apply_cx(day1 + 1)));
    let params = Params { activation_day: day1, ..Params::with_later_ops() };
    let mut runs = Vec::new();
    for height in 4..6 {
        let env_at = Block { height, time_ms: apply_cx(day1 + 1).time_ms };
        let last = std::cell::RefCell::new(None);
        let (next, _) = on_both(&s, |v| {
            let mut o = Overlay::new(v);
            let sched = params.lone_schedule();
            let cx = chain_exec::consensus::Cx8::bare(&sched, sched.slot_at_ms(env_at.time_ms).unwrap());
            *last.borrow_mut() = Some(system::run(
                &mut o,
                &Env { block: env_at, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() },
                &cx,
            )?);
            Ok(o.into_diff())
        });
        runs.push(last.take().expect("a run"));
        s = next;
    }
    // Day 1's pass has no change to walk: it starts and ends at no cost,
    // and the scan waits for day 2's.
    assert!(runs[0].bindings == 0 && runs[0].scan == 0, "{runs:?}");
    assert!(runs.last().is_some_and(|r| r.bindings > 0 && r.scan > 0), "{runs:?}");
    let k = keys::rating(&rater, 1, 1, &P, &chain_tx::ids::category_id("Art"));
    assert_eq!(typed::get::<typed::Rating, _>(&s, &k).unwrap().value, 250);
}

/// Day `n`'s lists: `w` alone, holding `tdh`, listed as changed.
fn day_lists_for(held: &mut HeldLists, n: u32, w: &Wallet, tdh: u64) -> TdhDailyApply {
    let leaf = TdhLeaf { wallet: w.address(), cid: [0xc1; 32], identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 };
    let (wallet_root, changes_root) = held.insert(n, vec![leaf], vec![w.address()]).unwrap();
    TdhDailyApply { cycle_day: n, wallet_root, wallet_count: 1, changes_root, changes_count: 1, ..Default::default() }
}
