//! Blocks on chain-state's block overlay against blocks on a full copy of
//! the state. Each random block runs its transactions, and sometimes the
//! expiry queue, through one `BlockOverlay` over the base state, which is
//! never copied; the same writes applied one by one to a copy of the base
//! are the reference. Properties:
//!
//! - the overlay's prepared roots are the copy's, and once committed the
//!   base is the copy: records, key index and trees;
//! - a block that fails partway is dropped and leaves the base as it was.
//!   Inside a block, a handler that fails (a rule) and one that runs out of
//!   work (0x1009) lose only their own writes, as on the copy; a block
//!   that runs on a witness missing a record it reads stops, with the
//!   witness and the base unchanged; a block whose roots a node refuses is
//!   prepared and dropped;
//! - on a witness of what the block touches, the overlay gives the same
//!   writes and roots.
//!
//! Signatures are left out (step 8 is chain-tx's): each transaction is
//! built as admitted, as in `random_blocks.rs`.

use std::cell::Cell;
use std::collections::BTreeSet;

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, Principal};
use chain_exec::{items, nonce, tx, Block, Env, ExecError, Params, TxOutcome};
use chain_state::records::AccessError;
use chain_state::state::{Diff, StateView};
use chain_state::{keys, BlockOverlay, Overlay, Recorder, State};
use chain_tx::envelope::{Admitted, SignedTx};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ops::{
    budget, code, BudgetLimit, CapabilityGrant, HandleClaim, NonceSkip, Op, ProfileReplace, ACCEPT_NONE, GRANTEE_KEY,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};

const P: B32 = [0xa1; 32];
const ADDR: [u8; 20] = [0xa1; 20];
const T0: u64 = 1_800_000_000_000;
const HOUR: u64 = 3_600_000;
const HANDLES: [&str; 4] = ["alice_1", "alice_2", "bob_3", "carol_4"];

#[derive(Clone, Debug)]
enum Body {
    Profile { version: u32, doc: u8 },
    Claim { handle: usize, current: usize },
    Skip { lane: u32, ahead: u64 },
    Grant { key: u8, days: u64 },
}

/// A transaction: its body, its lane, and `tight`, the RU above step 9's
/// least `maxWork`, or `None` for plenty.
#[derive(Clone, Debug)]
struct Tx {
    body: Body,
    lane: u32,
    tight: Option<u64>,
}

/// A block: the hours since the last, whether the queue runs first, its
/// transactions, and what becomes of it: committed, its roots refused, or
/// run on a witness that lacks a record it reads.
#[derive(Clone, Debug)]
struct BlockPlan {
    hours: u64,
    queue: bool,
    txs: Vec<Tx>,
    fate: Fate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Commit,
    Refused,
    WitnessGap,
}

fn body() -> impl Strategy<Value = Body> {
    prop_oneof![
        (0u32..3, 0u8..3).prop_map(|(version, doc)| Body::Profile { version, doc }),
        (0usize..4, 0usize..5).prop_map(|(handle, current)| Body::Claim { handle, current }),
        (0u32..3, prop_oneof![Just(0u64), 1u64..5]).prop_map(|(lane, ahead)| Body::Skip { lane, ahead }),
        (1u8..4, 1u64..40).prop_map(|(key, days)| Body::Grant { key, days }),
    ]
}

fn plan() -> impl Strategy<Value = Vec<BlockPlan>> {
    let tx = (body(), 0u32..3, prop_oneof![3 => Just(None), 2 => (0u64..2_500).prop_map(Some)])
        .prop_map(|(body, lane, tight)| Tx { body, lane, tight });
    let fate = prop_oneof![6 => Just(Fate::Commit), 1 => Just(Fate::Refused), 2 => Just(Fate::WitnessGap)];
    let block = (0u64..200, any::<bool>(), proptest::collection::vec(tx, 1..7), fate)
        .prop_map(|(hours, queue, txs, fate)| BlockPlan { hours, queue, txs, fate });
    proptest::collection::vec(block, 1..7)
}

fn cid(b: u8) -> Vec<u8> {
    [&[0x01, 0x55, 0x12, 0x20][..], &[b; 32]].concat()
}

fn world() -> State {
    let mut s = State::new();
    for i in 0..20u8 {
        let p = Principal { kind: 1, status: 1, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&[i; 32]), &p).unwrap();
    }
    let p = Principal { kind: 1, status: 1, handle: "alice_1".into(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &p).unwrap();
    let b = AddressBinding { principal_id: P, via: AddressBinding::ANCHOR, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&ADDR), &b).unwrap();
    s
}

/// The operation, or `None` for a body step 6 would refuse. Reads through
/// `view` as the block does, so a witness gap stops it.
fn op(view: &dyn StateView, b: &Body, time: u64) -> Result<Option<Op>, ExecError> {
    Ok(Some(match *b {
        Body::Profile { version, doc } => {
            let doc_cid = if doc == 0 { vec![] } else { cid(doc) };
            if doc_cid.is_empty() && version == 0 {
                return Ok(None);
            }
            Op::ProfileReplace(ProfileReplace { expected_version: version, doc_cid })
        }
        Body::Claim { handle, current } => {
            let current = HANDLES.get(current).copied().unwrap_or("");
            if HANDLES[handle] == current {
                return Ok(None);
            }
            Op::HandleClaim(HandleClaim { handle: HANDLES[handle].into(), expected_current: current.into() })
        }
        Body::Skip { lane, ahead } => {
            let next = nonce::expected(view, &P, &address_word(&ADDR), lane)?;
            Op::NonceSkip(NonceSkip { key_id: address_word(&ADDR), lane, new_next: next.saturating_add(ahead) })
        }
        Body::Grant { key, days } => Op::CapabilityGrant(CapabilityGrant {
            grantee_kind: GRANTEE_KEY,
            grantee: [0x50 + key; 32],
            grantee_key_type: 2,
            grantee_public_key: vec![key; 32],
            ops: vec![code::PROFILE_REPLACE],
            flags: 0,
            scopes: vec![],
            budgets: vec![BudgetLimit { kind: budget::FEE, asset_id: [1; 32], limit: 1 }],
            not_before: 0,
            expires_at: time + days * 24 * HOUR,
            accept_mode: ACCEPT_NONE,
        }),
    }))
}

/// The wallet's transaction at its namespace's next nonce, as the block
/// so far reads it.
fn admitted(view: &dyn StateView, op: Op, t: &Tx, time: u64, seq: u8) -> Result<Admitted, ExecError> {
    let id = address_word(&ADDR);
    let sig = SigEntry { role: 0, key_type: 1, sig: vec![], proof: vec![] };
    let least =
        chain_exec::work::admission_bound(&op, std::slice::from_ref(&sig), &Params::with_later_ops(), false).unwrap();
    let h = TxHeader {
        rule_version: 1,
        principal: P,
        key_type: 1,
        key_id: id,
        auth_ref: ZERO32,
        nonce_lane: t.lane,
        nonce: nonce::expected(view, &P, &id, t.lane)?,
        not_before: time,
        expires_at: time + 1,
        fee_mode: 3,
        max_work: t.tight.map_or(1_000_000, |x| least + x),
        ..TxHeader::default()
    };
    let body = op.to_value();
    let tx =
        SignedTx { network_id: [0; 32], header: h, op_type: op.code(), op_version: 1, body, signatures: vec![sig] };
    Ok(Admitted { tx, op, tx_id: [seq; 32], size: 0 })
}

/// What a block did.
#[derive(Default)]
struct Ran {
    /// Each executed transaction's writes, and the queue's, in order.
    diffs: Vec<Diff>,
    codes: Vec<u16>,
}

/// The block on `view`: the queue when it runs, then each transaction
/// through one overlay over `view`. Returns the overlay's writes and what
/// ran, or the error that stopped the block.
fn run_block(view: &dyn StateView, b: &BlockPlan, time: u64, seq: &mut u8) -> Result<(Diff, Ran), ExecError> {
    let params = Params::with_later_ops();
    let held = HeldLists::new();
    let env = Env {
        block: Block { height: 1 + u64::from(*seq), time_ms: time },
        params: &params,
        tdh: &held,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
    };
    let mut o = Overlay::new(view);
    let mut ran = Ran::default();
    if b.queue {
        let mut q = Overlay::new(&o);
        items::run_queue(&mut q, &env, 1_024, 250_000)?;
        let d = q.into_diff();
        o.absorb(d.clone());
        ran.diffs.push(d);
    }
    for t in &b.txs {
        let Some(op) = op(&o, &t.body, time)? else { continue };
        *seq = seq.wrapping_add(1);
        let a = admitted(&o, op, t, time, *seq)?;
        match tx::execute(&o, &env, &a)? {
            TxOutcome::Executed(e) => {
                ran.codes.push(e.code);
                o.absorb(e.diff.clone());
                ran.diffs.push(e.diff);
            }
            TxOutcome::Inadmissible(r) => ran.codes.push(r.code | 0x8000),
        }
    }
    Ok((o.into_diff(), ran))
}

/// The counts the runs must reach, so each case is exercised.
#[derive(Default)]
struct Seen {
    committed: Cell<u32>,
    refused: Cell<u32>,
    gaps: Cell<u32>,
    handler_failed: Cell<u32>,
    out_of_work: Cell<u32>,
    on_witness: Cell<u32>,
}

fn bump(c: &Cell<u32>) {
    c.set(c.get() + 1);
}

fn one_run(plans: &[BlockPlan], seen: &Seen) -> Result<(), TestCaseError> {
    let mut base = world();
    let (mut time, mut seq) = (T0, 0u8);
    for b in plans {
        time += b.hours * HOUR;
        let before = base.copy_full();
        // Recorded on full state: every key the block reads.
        let rec = Recorder::new(&base);
        let mut s = seq;
        let (diff, ran) = run_block(&rec, b, time, &mut s).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let read = rec.keys();
        for c in &ran.codes {
            match *c {
                0 => {}
                0x1009 => bump(&seen.out_of_work),
                c if c & 0x8000 == 0 => bump(&seen.handler_failed),
                _ => {}
            }
        }
        // The reference: the same writes, one by one, on a copy.
        let mut copy = base.copy_full();
        for d in &ran.diffs {
            copy.apply(d).unwrap();
        }
        match b.fate {
            Fate::WitnessGap => {
                // A witness of the block's keys but P's Principal record,
                // which step 9 reads for every transaction of P: the block
                // stops, and nothing changes. (A key read only after a
                // handler has run out of work is not needed, so not any key
                // read will do.)
                let missing = keys::principal(&P);
                if !read.contains(&missing) || diff.contains_key(&missing) {
                    continue;
                }
                let mut keys: BTreeSet<Vec<u8>> = read.clone();
                keys.extend(diff.keys().cloned());
                keys.remove(&missing);
                let (app, reg) = base.roots();
                let wit = State::decode_witness(&base.witness(&keys).encode_witness(), &app, &reg).unwrap();
                let wit_before = wit.copy_full();
                let mut s = seq;
                match run_block(&wit, b, time, &mut s) {
                    Err(ExecError::State(AccessError::State(e))) => prop_assert!(e.stops_block(), "{:?}", e),
                    other => prop_assert!(
                        false,
                        "a block over a witness without a record it reads: {:?}",
                        other.map(|r| r.1.codes)
                    ),
                }
                prop_assert_eq!(&wit, &wit_before);
                prop_assert_eq!(&base, &before);
                bump(&seen.gaps);
            }
            Fate::Refused => {
                let p = BlockOverlay::new(&base);
                let mut o = p;
                o.absorb(diff.clone());
                let prepared = o.prepare().unwrap();
                prop_assert_eq!(prepared.roots(), copy.roots());
                drop(prepared);
                prop_assert_eq!(&base, &before);
                bump(&seen.refused);
            }
            Fate::Commit => {
                // The block again, now through one block overlay over the
                // base itself: the same writes.
                let mut s = seq;
                let (again, _) = run_block(&base, b, time, &mut s).map_err(|e| TestCaseError::fail(e.to_string()))?;
                prop_assert_eq!(&again, &diff);
                // On a witness of everything the block touches: the same
                // writes and roots.
                let mut keys: BTreeSet<Vec<u8>> = read.clone();
                keys.extend(diff.keys().cloned());
                let (app, reg) = base.roots();
                let mut wit = State::decode_witness(&base.witness(&keys).encode_witness(), &app, &reg).unwrap();
                let mut s2 = seq;
                let (on_wit, _) = run_block(&wit, b, time, &mut s2)
                    .map_err(|e| TestCaseError::fail(format!("on the witness: {e}")))?;
                prop_assert_eq!(&on_wit, &diff);
                let mut wo = BlockOverlay::new(&wit);
                wo.absorb(on_wit);
                let wp = wo.prepare().unwrap();
                prop_assert_eq!(wp.roots(), copy.roots());
                wit.commit(wp).unwrap();
                prop_assert_eq!(wit.roots(), copy.roots());
                bump(&seen.on_witness);
                // Commit on the base.
                let mut o = BlockOverlay::new(&base);
                o.absorb(diff);
                let p = o.prepare().unwrap();
                prop_assert_eq!(p.roots(), copy.roots());
                base.commit(p).unwrap();
                prop_assert_eq!(&base, &copy);
                prop_assert_eq!(base.entries().unwrap(), copy.entries().unwrap());
                seq = s;
                bump(&seen.committed);
            }
        }
    }
    Ok(())
}

#[test]
fn blocks_on_the_overlay_are_blocks_on_a_copy() {
    let seen = Seen::default();
    let mut runner = TestRunner::new(Config { cases: 96, ..Config::default() });
    runner.run(&plan(), |plans| one_run(&plans, &seen)).unwrap();
    let counts = [
        ("committed", seen.committed.get()),
        ("refused", seen.refused.get()),
        ("stopped on a witness gap", seen.gaps.get()),
        ("handler failures", seen.handler_failed.get()),
        ("0x1009 in the handler", seen.out_of_work.get()),
        ("on a witness", seen.on_witness.get()),
    ];
    eprintln!("{counts:?}");
    for (what, n) in counts {
        assert!(n > 0, "no block {what}");
    }
}
