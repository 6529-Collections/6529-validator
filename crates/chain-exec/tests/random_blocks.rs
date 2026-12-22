//! Random runs of the five operations and the expiry queue, signed by the
//! principal's wallet or by one of its session keys: two Ed25519 keys, a
//! secp256k1 key at an address of its own, and a secp256k1 key at the
//! wallet's own address, which CAPABILITY_GRANT refuses (0x2101, the spec
//! lane's ruling of 2026-11-08), so it never signs. Each step
//! runs on full state through a recorder and again on the witness of what
//! it touched. Properties:
//!
//! - both runs give the same result and writes, and the same roots once
//!   applied, whatever mix of successes, handler failures and refusals the
//!   run holds;
//! - no namespace's next nonce ever falls, across use, skips, revocation,
//!   NAMESPACE_CLEANUP, GRANT_END and enrolling a key again, so no used
//!   nonce opens again;
//! - the principal's counts match the grants and keys they count.
//!
//! Signatures are left out (step 8 is chain-tx's): each transaction is
//! built as admitted.

use std::collections::BTreeSet;

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, Principal, SessionKey};
use chain_exec::{items, nonce, tx, Block, Env, ExecError, Params, TxOutcome};
use chain_state::state::{Diff, StateView};
use chain_state::{keys, records, Overlay, Recorder, State};
use chain_tx::envelope::{Admitted, SignedTx};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ids::{self, kind};
use chain_tx::ops::{
    budget, code, BudgetLimit, CapabilityGrant, CapabilityRevoke, HandleClaim, NonceSkip, Op, ProfileReplace,
    ACCEPT_NONE, GRANTEE_KEY,
};
use proptest::prelude::*;

const P: B32 = [0xa1; 32];
const ADDR: [u8; 20] = [0xa1; 20];
const T0: u64 = 1_800_000_000_000;
const HOUR: u64 = 3_600_000;
const HANDLES: [&str; 4] = ["alice_1", "alice_2", "bob_3", "carol_4"];

/// Key 0 is the wallet; 1 and 2 Ed25519 session keys; 3 a secp256k1
/// session key at its own address; 4 a secp256k1 session key at the
/// wallet's address.
const KEYS: u8 = 5;

fn key_id(k: u8) -> B32 {
    match k {
        0 | 4 => address_word(&ADDR),
        3 => address_word(&[0x5c; 20]),
        _ => [0x50 + k; 32],
    }
}

fn key_type(k: u8) -> u8 {
    if matches!(k, 1 | 2) {
        2
    } else {
        1
    }
}

/// A transaction's body, before its signer is chosen.
#[derive(Clone, Debug)]
enum Body {
    Profile { version: u32, doc: u8 },
    Claim { handle: usize, current: usize },
    Skip { key: u8, lane: u32, ahead: u64 },
    Grant { key: u8, days: u64 },
    Revoke { grant: usize, version: u32 },
}

/// One step of a run.
#[derive(Clone, Debug)]
enum Step {
    /// A transaction signed by key `signer` on lane `lane`.
    Tx { body: Body, signer: u8, lane: u32 },
    /// Time moves on by this many hours and the queue runs.
    Later { hours: u64 },
}

fn body() -> impl Strategy<Value = Body> {
    prop_oneof![
        (0u32..3, 0u8..3).prop_map(|(version, doc)| Body::Profile { version, doc }),
        (0usize..4, 0usize..5).prop_map(|(handle, current)| Body::Claim { handle, current }),
        (0..KEYS, 0u32..4, prop_oneof![Just(0u64), 1u64..5, Just(1 << 20), Just((1 << 20) + 1)])
            .prop_map(|(key, lane, ahead)| Body::Skip { key, lane, ahead }),
        (1..KEYS, 1u64..40).prop_map(|(key, days)| Body::Grant { key, days }),
        (0usize..6, 1u32..3).prop_map(|(grant, version)| Body::Revoke { grant, version }),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => (body(), prop_oneof![2 => Just(0u8), 3 => 1..KEYS], 0u32..3)
            .prop_map(|(body, signer, lane)| Step::Tx { body, signer, lane }),
        1 => (1u64..1_000).prop_map(|hours| Step::Later { hours }),
    ]
}

fn cid(b: u8) -> Vec<u8> {
    [&[0x01, 0x55, 0x12, 0x20][..], &[b; 32]].concat()
}

struct World {
    state: State,
    time: u64,
    /// The grant id of each CAPABILITY_GRANT that succeeded, in order.
    grants: Vec<B32>,
    seq: u8,
}

impl World {
    fn new() -> World {
        let mut s = State::new();
        for i in 0..20u8 {
            let p = Principal { kind: 1, status: 1, ..Principal::default() };
            typed::put(&mut s, &keys::principal(&[i; 32]), &p).unwrap();
        }
        let p = Principal { kind: 1, status: 1, handle: "alice_1".into(), ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &p).unwrap();
        let b = AddressBinding { principal_id: P, via: AddressBinding::ANCHOR, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&ADDR), &b).unwrap();
        World { state: s, time: T0, grants: vec![], seq: 0 }
    }

    /// Every namespace of P the run can touch, with its next nonce.
    fn nexts(&self) -> Vec<((u8, u32), u64)> {
        let mut out = Vec::new();
        for k in 0..KEYS {
            for lane in 0..16 {
                out.push(((k, lane), nonce::expected(&self.state, &P, &key_id(k), lane).unwrap()));
            }
        }
        out
    }

    /// The header key `signer` signs with, at its namespace's next nonce. A
    /// session key names the grant its record holds, or none it has.
    fn header(&self, signer: u8, lane: u32) -> TxHeader {
        let id = key_id(signer);
        let auth_ref = match signer {
            0 => ZERO32,
            _ => {
                let sk = keys::session_key(&P, &id);
                if records::exists(&self.state, &sk).unwrap() {
                    typed::get::<SessionKey, _>(&self.state, &sk).unwrap().grant_id
                } else {
                    [0x99; 32]
                }
            }
        };
        TxHeader {
            rule_version: 1,
            principal: P,
            key_type: key_type(signer),
            key_id: id,
            auth_ref,
            nonce_lane: lane,
            nonce: nonce::expected(&self.state, &P, &id, lane).unwrap(),
            not_before: self.time,
            expires_at: self.time + 1,
            fee_mode: 3,
            max_work: 1_000_000,
            ..TxHeader::default()
        }
    }

    fn admitted(&mut self, op: Op, signer: u8, lane: u32) -> Admitted {
        let h = self.header(signer, lane);
        self.seq = self.seq.wrapping_add(1);
        let sig = SigEntry { role: 0, key_type: h.key_type, sig: vec![], proof: vec![] };
        let body = op.to_value();
        let tx =
            SignedTx { network_id: [0; 32], header: h, op_type: op.code(), op_version: 1, body, signatures: vec![sig] };
        Admitted { tx, op, tx_id: [self.seq; 32], size: 0 }
    }

    /// The operation, or `None` for a body a schema rule refuses at step 6.
    fn op(&self, b: &Body) -> Option<Op> {
        Some(match *b {
            Body::Profile { version, doc } => {
                let doc_cid = if doc == 0 { vec![] } else { cid(doc) };
                if doc_cid.is_empty() && version == 0 {
                    return None;
                }
                Op::ProfileReplace(ProfileReplace { expected_version: version, doc_cid })
            }
            Body::Claim { handle, current } => {
                let current = HANDLES.get(current).copied().unwrap_or("");
                if HANDLES[handle] == current {
                    return None;
                }
                Op::HandleClaim(HandleClaim { handle: HANDLES[handle].into(), expected_current: current.into() })
            }
            Body::Skip { key, lane, ahead } => {
                let next = nonce::expected(&self.state, &P, &key_id(key), lane).unwrap();
                Op::NonceSkip(NonceSkip { key_id: key_id(key), lane, new_next: next.saturating_add(ahead) })
            }
            Body::Grant { key, days } => Op::CapabilityGrant(CapabilityGrant {
                grantee_kind: GRANTEE_KEY,
                grantee: key_id(key),
                grantee_key_type: key_type(key),
                grantee_public_key: if key_type(key) == 2 { vec![key; 32] } else { vec![] },
                ops: vec![code::PROFILE_REPLACE],
                flags: 0,
                scopes: vec![],
                budgets: vec![BudgetLimit { kind: budget::FEE, asset_id: [1; 32], limit: 1 }],
                not_before: 0,
                expires_at: self.time + days * 24 * HOUR,
                accept_mode: ACCEPT_NONE,
            }),
            Body::Revoke { grant, version } => Op::CapabilityRevoke(CapabilityRevoke {
                grant_id: self.grants.get(grant).copied().unwrap_or([0x99; 32]),
                expected_version: version,
                p2p_seq_cutoff: 0,
            }),
        })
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

/// What became of each step: `ok`, `failed 0x....` or `inadmissible
/// 0x....` for a transaction, `queue n` for a run of the queue that ran n
/// items, `-` for a body step 6 refuses.
fn run(steps: &[Step]) -> Result<Vec<String>, TestCaseError> {
    let mut w = World::new();
    let params = Params::with_later_ops();
    let mut outcomes = Vec::new();
    let mut before = w.nexts();
    for s in steps {
        match s {
            Step::Later { hours } => {
                w.time += hours * HOUR;
                let now = w.time;
                let (ran, diff) = on_both(&w.state, |v| {
                    let mut o = Overlay::new(v);
                    let run = items::run_queue(
                        &mut o,
                        &chain_exec::Env {
                            block: chain_exec::Block { height: 1, time_ms: now },
                            params: &chain_exec::Params::with_later_ops(),
                            tdh: &chain_exec::tdh::HeldLists::new(),
                            entry_ordinal: &chain_exec::EntryOrdinal::new(),
                        },
                        1_024,
                        250_000,
                    )?;
                    Ok((run, o.into_diff()))
                })?;
                w.state.apply(&diff).unwrap();
                outcomes.push(format!("queue {}", ran.ran.len()));
            }
            Step::Tx { body, signer, lane } => {
                let Some(op) = w.op(body) else {
                    outcomes.push("-".into());
                    continue;
                };
                let a = w.admitted(op, *signer, *lane);
                // Step 6's rule that holds a session key's NONCE_SKIP to its
                // own namespaces (0x020E), chain-tx's: 1.4's checks at step 9
                // then need no listing for it. The harness's other
                // bodies are built for steps 9 and 10 alone.
                let skip = matches!(a.op, Op::NonceSkip(_));
                if let Some(r) = skip.then(|| a.op.check(&a.tx.header, &params.rules).err()).flatten() {
                    outcomes.push(format!("inadmissible 0x{:04X}", r.code));
                    continue;
                }
                let block = Block { height: 1 + w.seq as u64, time_ms: w.time };
                let (outcome, diff) = on_both(&w.state, |v| {
                    let out = tx::execute(
                        v,
                        &Env {
                            block,
                            params: &params,
                            tdh: &HeldLists::new(),
                            entry_ordinal: &chain_exec::EntryOrdinal::new(),
                        },
                        &a,
                    )?;
                    let diff = match &out {
                        TxOutcome::Executed(e) => e.diff.clone(),
                        TxOutcome::Inadmissible(_) => Diff::new(),
                    };
                    Ok((out, diff))
                })?;
                outcomes.push(match &outcome {
                    TxOutcome::Executed(e) if e.code == 0 => "ok".to_string(),
                    TxOutcome::Executed(e) => format!("failed 0x{:04X}", e.code),
                    TxOutcome::Inadmissible(r) => format!("inadmissible 0x{:04X}", r.code),
                });
                if let (TxOutcome::Executed(e), Op::CapabilityGrant(_)) = (&outcome, &a.op) {
                    if e.code == 0 {
                        w.grants.push(ids::object_id(&a.tx_id, 0, kind::CAPABILITY));
                    }
                }
                w.state.apply(&diff).unwrap();
            }
        }
        let after = w.nexts();
        for ((ns, was), (_, now)) in before.iter().zip(&after) {
            prop_assert!(now >= was, "namespace {:?}: next fell from {} to {} at {:?}", ns, was, now, s);
        }
        before = after;
    }
    // The counts on the principal match the records they count.
    let p = typed::get::<Principal, _>(&w.state, &keys::principal(&P)).unwrap();
    let live = w.grants.iter().filter(|g| {
        let c = typed::get::<typed::Capability, _>(&w.state, &keys::capability(g)).unwrap();
        c.status == typed::Capability::ACTIVE
    });
    prop_assert_eq!(usize::from(p.grants), live.count());
    let active = (1..KEYS).filter(|&k| {
        let sk = typed::get::<SessionKey, _>(&w.state, &keys::session_key(&P, &key_id(k))).unwrap();
        sk.status == SessionKey::ACTIVE
    });
    prop_assert_eq!(usize::from(p.session_keys), active.count());
    Ok(outcomes)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn a_run_executes_the_same_on_a_witness_and_no_nonce_reopens(steps in prop::collection::vec(step(), 1..20)) {
        run(&steps)?;
    }
}

/// One run through every kind of signer, revocation, cleanup and enrolling
/// again, so the random runs' paths are known to work.
#[test]
fn a_scripted_run_through_every_signer() {
    let tx = |body, signer, lane| Step::Tx { body, signer, lane };
    let steps = [
        tx(Body::Grant { key: 1, days: 10 }, 0, 0),
        tx(Body::Grant { key: 3, days: 10 }, 0, 0),
        tx(Body::Grant { key: 4, days: 10 }, 0, 0),
        tx(Body::Profile { version: 0, doc: 1 }, 1, 1),
        tx(Body::Profile { version: 1, doc: 2 }, 3, 0),
        tx(Body::Skip { key: 1, lane: 2, ahead: 5 }, 1, 0),
        tx(Body::Skip { key: 3, lane: 0, ahead: 3 }, 3, 1),
        tx(Body::Skip { key: 0, lane: 0, ahead: 1 }, 1, 0),
        tx(Body::Claim { handle: 2, current: 0 }, 3, 0),
        tx(Body::Revoke { grant: 0, version: 1 }, 1, 0),
        tx(Body::Revoke { grant: 1, version: 1 }, 0, 1),
        tx(Body::Profile { version: 2, doc: 1 }, 1, 1),
        Step::Later { hours: 25 },
        tx(Body::Profile { version: 2, doc: 1 }, 0, 0),
        tx(Body::Grant { key: 1, days: 10 }, 0, 2),
        tx(Body::Profile { version: 3, doc: 2 }, 1, 1),
        Step::Later { hours: 24 * 11 },
        tx(Body::Profile { version: 4, doc: 1 }, 3, 0),
    ];
    let got = run(&steps).unwrap();
    let want = [
        "ok",
        "ok",
        // A secp256k1 key at the wallet's own address is refused.
        "failed 0x2101",
        "ok",
        "ok",
        "ok",
        "ok",
        // A session key skips only its own namespaces: step 6.
        "inadmissible 0x020E",
        // HANDLE_CLAIM is not in its grant.
        "inadmissible 0x0208",
        // The key gives up its own grant; the wallet revokes key 3's.
        "ok",
        "ok",
        // The revoked key signs no more.
        "inadmissible 0x0206",
        // Both NAMESPACE_CLEANUP items run.
        "queue 2",
        "ok",
        // Key 1 again, under a new grant.
        "ok",
        "ok",
        // All three grants have ended: their GRANT_END items run.
        "queue 3",
        "inadmissible 0x0206",
    ];
    assert_eq!(got, want);
}
