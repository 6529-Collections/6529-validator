//! Random runs of money between accounts: BALANCE_TRANSFER to principals
//! and to addresses bound, proven and never seen; PENDING_CLAIM by
//! addresses that never signed; PAYOUT_SET; and time passing, with the
//! expiry queue's PENDING_EXPIRE. Small pending bounds (3 per sender, 2
//! per address) so the runs reach them. Each step runs on full state
//! through a recorder and again on the witness of what it touched.
//! Properties, after every step:
//!
//! - both runs give the same result and writes, and the same roots once
//!   applied;
//! - the sum of every balance never changes;
//! - each open pending credit holds at least `minPendingAmount`, has its
//!   PENDING_EXPIRE queued, and is counted once on each side, and the
//!   counts hold nothing else;
//! - once the queue has run past a credit's expiry bucket, the credit is
//!   gone.
//!
//! Signatures are left out (step 8 is chain-tx's): each transaction is
//! built as admitted.
//!
//! The same runs under held transfers (P61 "Held transfers from addresses:
//! rule version 11"), opened by `held_transfers::opened` over rule version
//! 7's rule set: a transfer to an address comes from an address account
//! (principal zero) and may be held, its sender that address's word; a
//! transfer "to a principal" in the step becomes the identity's own
//! transfer to that address, which lands at once; no route is set. There,
//! besides the properties above, no principal's balance ever rises: an
//! expiry never puts money back into an identity.

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::money;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, Pending, PendingCount, Principal};
use chain_exec::{items, nonce, tx, Block, Env, ExecError, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::queue::{self, BUCKET_MS};
use chain_state::state::{Diff, StateScan, StateView};
use chain_state::{records, Overlay, Recorder, State};
use chain_tx::envelope::{Admitted, SignedTx};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ids;
use chain_tx::ops::{
    BalanceTransfer, Op, PayoutRecipient, PayoutSet, PendingClaim, RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL,
};
use proptest::prelude::*;

const ONE: u128 = 1_000_000_000_000_000_000;
const T0: u64 = 1_800_000_000_000;
const HOUR: u64 = 3_600_000;

/// Principals: 0 and 1 hold money and sign, 2 is ACTIVE, 3 CLOSED, 4 absent.
fn principal(i: u8) -> B32 {
    [0xa0 + i; 32]
}

fn wallet(i: u8) -> [u8; 20] {
    [0xa0 + i; 20]
}

/// Addresses: 0 and 1 the signers' wallets, 2 proven and unbound, 3 to 5
/// never seen until they claim.
fn address(i: u8) -> [u8; 20] {
    match i {
        0 | 1 => wallet(i),
        _ => [0xc0 + i; 20],
    }
}

const AMOUNTS: [u128; 5] = [1, ONE - 1, ONE, 3 * ONE, 500 * ONE];

#[derive(Clone, Debug)]
enum Step {
    /// From signer `from`, to principal `to` (kind 1) or address `to`.
    Transfer {
        from: u8,
        to_address: bool,
        to: u8,
        amount: usize,
    },
    /// Address `by` claims the known credits picked by `pick`.
    Claim {
        by: u8,
        pick: u8,
    },
    /// Signer `by` sets a route: none, an address, or principal 2 and an
    /// address; under its own bucket or a key it doesn't own.
    Route {
        by: u8,
        which: u8,
        key: bool,
    },
    Later {
        hours: u64,
    },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        5 => (0u8..2, any::<bool>(), 0u8..6, 0usize..AMOUNTS.len())
            .prop_map(|(from, to_address, to, amount)| Step::Transfer { from, to_address, to, amount }),
        2 => (2u8..6, any::<u8>()).prop_map(|(by, pick)| Step::Claim { by, pick }),
        1 => (0u8..2, 0u8..3, any::<bool>()).prop_map(|(by, which, key)| Step::Route { by, which, key }),
        2 => prop_oneof![1u64..48, 24u64 * 29..24 * 32].prop_map(|hours| Step::Later { hours }),
    ]
}

struct World {
    state: State,
    time: u64,
    params: Params,
    /// Under held transfers (the module's doc).
    held: bool,
    /// Each principal's balance at the start, which held transfers never
    /// raise.
    start: Vec<u128>,
    /// Every pending credit made, by id.
    made: Vec<B32>,
    seq: u8,
    total: u128,
}

impl World {
    fn new(held: bool) -> World {
        let mut s = State::new();
        for i in 0..4u8 {
            let status = if i == 3 { 4 } else { 1 };
            typed::put(&mut s, &keys::principal(&principal(i)), &Principal { kind: 1, status, ..Principal::default() })
                .unwrap();
            let b = AddressBinding { principal_id: principal(i), via: AddressBinding::ANCHOR, ..Default::default() };
            typed::put(&mut s, &keys::address_binding(&wallet(i)), &b).unwrap();
        }
        records::write(&mut s, &keys::receivable(&address(2)), vec![]).unwrap();
        money::credit(&mut s, HolderKind::Principal, &principal(0), &chain_tx::ids::asset_fake6529(), 100 * ONE)
            .unwrap();
        money::credit(&mut s, HolderKind::Principal, &principal(1), &chain_tx::ids::asset_fake6529(), 50 * ONE)
            .unwrap();
        let rules = match held {
            false => chain_tx::rules::Rules::with_later_ops([0; 32]),
            true => {
                // Both imports done, so an identity's transaction passes the
                // gates; each wallet's address account funded.
                let done = typed::IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 };
                typed::put(&mut s, &keys::identity_import(), &done).unwrap();
                let waves = typed::WavesImport { file_hash: [2; 32], count: 1, next: 1, start_ms: 0, done_height: 1 };
                typed::put(&mut s, &keys::waves_import(), &waves).unwrap();
                for (i, x) in [(0u8, 40 * ONE), (1, 20 * ONE)] {
                    money::credit_unbound(&mut s, &wallet(i), &chain_tx::ids::asset_fake6529(), x, 1).unwrap();
                }
                chain_tx::held_transfers::opened(chain_tx::rules::Rules::row7_preview([0; 32]), 11)
            }
        };
        let params =
            Params::new(chain_tx::rules::Rules { max_pending_per_sender: 3, max_pending_per_recipient: 2, ..rules });
        let start = (0..4u8)
            .map(|i| {
                money::balance(&s, HolderKind::Principal, &principal(i), &chain_tx::ids::asset_fake6529()).unwrap()
            })
            .collect();
        let total = if held { 210 * ONE } else { 150 * ONE };
        World { state: s, time: T0, params, held, start, made: vec![], seq: 0, total }
    }

    fn admitted(&mut self, principal: B32, signer: [u8; 20], op: Op) -> Admitted {
        let key_id = address_word(&signer);
        let h = TxHeader {
            // Under held transfers, signed at its row: one signed before
            // it whose credit would be held is 0x290E at step 9.
            rule_version: if self.held { self.params.held_from_rule_version } else { 1 },
            principal,
            key_type: 1,
            key_id,
            nonce: nonce::expected(&self.state, &principal, &key_id, 0).unwrap(),
            not_before: self.time,
            expires_at: self.time + 1,
            fee_mode: 3,
            max_work: 1_000_000,
            ..TxHeader::default()
        };
        self.seq = self.seq.wrapping_add(1);
        let sig = SigEntry { role: 0, key_type: 1, sig: vec![], proof: vec![] };
        let tx = SignedTx {
            network_id: [0; 32],
            header: h,
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![sig],
        };
        Admitted { tx, op, tx_id: [self.seq; 32], size: 0 }
    }

    fn tx(&mut self, s: &Step) -> Option<Admitted> {
        Some(match *s {
            Step::Transfer { from, to_address, to, amount } if self.held => {
                // To an address always: from the address account, or from
                // the identity for a step "to a principal".
                let op = Op::BalanceTransfer(BalanceTransfer {
                    asset_id: ids::asset_fake6529(),
                    amount: AMOUNTS[amount],
                    recipient_kind: RECIPIENT_ADDRESS,
                    recipient: address_word(&address(to)),
                    memo: ZERO32,
                });
                let p = if to_address { ZERO32 } else { principal(from) };
                self.admitted(p, wallet(from), op)
            }
            Step::Transfer { from, to_address, to, amount } => {
                let recipient = if to_address { address_word(&address(to)) } else { principal(to) };
                let kind = if to_address { RECIPIENT_ADDRESS } else { RECIPIENT_PRINCIPAL };
                let op = Op::BalanceTransfer(BalanceTransfer {
                    asset_id: ids::asset_fake6529(),
                    amount: AMOUNTS[amount],
                    recipient_kind: kind,
                    recipient,
                    memo: ZERO32,
                });
                self.admitted(principal(from), wallet(from), op)
            }
            Step::Claim { by, pick } => {
                // Up to three of the credits ever made, open or not, and
                // anyone's: step 9 refuses what this address can't claim.
                if self.made.is_empty() {
                    return None;
                }
                let n = self.made.len();
                let mut ids: Vec<B32> =
                    (0..1 + usize::from(pick % 3)).map(|j| self.made[(usize::from(pick) / 3 + j * 7) % n]).collect();
                ids.sort();
                ids.dedup();
                let op = Op::PendingClaim(PendingClaim { pending_ids: ids });
                self.admitted(ZERO32, address(by), op)
            }
            Step::Route { .. } if self.held => return None,
            Step::Route { by, which, key } => {
                let to_addr = PayoutRecipient { kind: RECIPIENT_ADDRESS, id: address_word(&address(3)), bps: 10_000 };
                let recipients = match which {
                    0 => vec![],
                    1 => vec![to_addr],
                    _ => vec![
                        PayoutRecipient { kind: RECIPIENT_PRINCIPAL, id: principal(2), bps: 4_000 },
                        PayoutRecipient { bps: 6_000, ..to_addr },
                    ],
                };
                let validator_key_id = if key { [0x4b; 32] } else { ZERO32 };
                self.admitted(principal(by), wallet(by), Op::PayoutSet(PayoutSet { validator_key_id, recipients }))
            }
            Step::Later { .. } => return None,
        })
    }
}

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

fn family(s: &State, id: u16) -> Vec<(Vec<u8>, Vec<u8>)> {
    s.range(&id.to_be_bytes(), None, usize::MAX).unwrap()
}

/// The properties every state of a run keeps.
fn check(w: &World, queue_ran_to: Option<u64>) -> Result<(), TestCaseError> {
    let s = &w.state;
    let mut sum: u128 = 0;
    for (k, _) in family(s, keys::family::BALANCE) {
        sum += typed::get::<typed::Balance, _>(s, &k).unwrap().amount;
    }
    prop_assert_eq!(sum, w.total, "the sum of balances");
    let queued: BTreeSet<B32> = family(s, keys::family::QUEUE_ITEM)
        .iter()
        .map(|(k, _)| {
            let (b, q) =
                (u64::from_be_bytes(k[3..11].try_into().unwrap()), u64::from_be_bytes(k[11..19].try_into().unwrap()));
            queue::item(s, k[2], b, q).unwrap()
        })
        .filter(|it| it.kind == items::PENDING_EXPIRE)
        .map(|it| it.object_ref)
        .collect();
    let mut sides: BTreeMap<(u8, B32), u32> = BTreeMap::new();
    for (k, _) in family(s, keys::family::PENDING) {
        let id: B32 = k[2..34].try_into().unwrap();
        let p = typed::get::<Pending, _>(s, &k).unwrap();
        prop_assert!(
            money::balance(s, HolderKind::Pending, &id, &chain_tx::ids::asset_fake6529()).unwrap()
                >= w.params.min_pending_amount
        );
        prop_assert!(queued.contains(&id), "an open credit with no PENDING_EXPIRE");
        if let Some(now) = queue_ran_to {
            prop_assert!((p.expires_ms / BUCKET_MS + 1) * BUCKET_MS > now, "a credit past its bucket is still open");
        }
        *sides.entry((PendingCount::SENDER, p.sender)).or_default() += 1;
        *sides.entry((PendingCount::RECIPIENT, address_word(&p.recipient))).or_default() += 1;
    }
    for (k, _) in family(s, keys::family::PENDING_COUNT) {
        let party: B32 = k[3..35].try_into().unwrap();
        let c = typed::get::<PendingCount, _>(s, &k).unwrap();
        prop_assert_eq!(c.open, sides.remove(&(k[2], party)).unwrap_or(0), "the open count");
    }
    prop_assert!(sides.is_empty(), "open credits with no count: {:?}", sides);
    if w.held {
        for (i, was) in w.start.iter().enumerate() {
            let now = money::balance(s, HolderKind::Principal, &principal(i as u8), &chain_tx::ids::asset_fake6529())
                .unwrap();
            prop_assert!(now <= *was, "money entered identity {i}");
        }
        for (k, _) in family(s, keys::family::PENDING) {
            let p = typed::get::<Pending, _>(s, &k).unwrap();
            prop_assert!(p.sender[..12] == [0u8; 12], "a held credit's sender is an address word");
        }
    }
    Ok(())
}

fn run(steps: &[Step]) -> Result<Vec<String>, TestCaseError> {
    run_as(steps, false)
}

fn run_as(steps: &[Step], held: bool) -> Result<Vec<String>, TestCaseError> {
    let mut w = World::new(held);
    let mut outcomes = Vec::new();
    for st in steps {
        let mut ran_to = None;
        match st {
            Step::Later { hours } => {
                w.time += hours * HOUR;
                let now = w.time;
                let params = w.params.clone();
                let (ran, diff) = on_both(&w.state, |v| {
                    let mut o = Overlay::new(v);
                    let r = items::run_queue(
                        &mut o,
                        &chain_exec::Env {
                            block: chain_exec::Block { height: 1, time_ms: now },
                            params: &params,
                            tdh: &chain_exec::tdh::HeldLists::new(),
                            entry_ordinal: &chain_exec::EntryOrdinal::new(),
                        },
                        1_024,
                        u64::MAX,
                    )?;
                    Ok((r, o.into_diff()))
                })?;
                w.state.apply(&diff).unwrap();
                outcomes.push(format!("queue {}", ran.ran.len()));
                ran_to = Some(now);
            }
            _ => {
                let Some(a) = w.tx(st) else {
                    outcomes.push("-".into());
                    continue;
                };
                // Step 6, which chain-tx runs before this crate.
                if a.op.check(&a.tx.header, &w.params.rules).is_err() {
                    outcomes.push("-".into());
                    continue;
                }
                let block = Block { height: 1 + u64::from(w.seq), time_ms: w.time };
                let params = w.params.clone();
                let (out, diff) = on_both(&w.state, |v| {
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
                w.state.apply(&diff).unwrap();
                for (k, v) in &diff {
                    if keys::family_of(k) == Some(keys::family::PENDING) && v.is_some() {
                        w.made.push(k[2..34].try_into().unwrap());
                    }
                }
                outcomes.push(match &out {
                    TxOutcome::Executed(e) if e.code == 0 => "ok".to_string(),
                    TxOutcome::Executed(e) => format!("failed 0x{:04X}", e.code),
                    TxOutcome::Inadmissible(r) => format!("inadmissible 0x{:04X}", r.code),
                });
            }
        }
        check(&w, ran_to)?;
    }
    Ok(outcomes)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn money_is_kept_and_runs_the_same_on_a_witness(steps in prop::collection::vec(step(), 1..24)) {
        run(&steps)?;
    }

    #[test]
    fn held_money_is_kept_never_enters_an_identity_and_runs_the_same_on_a_witness(
        steps in prop::collection::vec(step(), 1..24)
    ) {
        run_as(&steps, true)?;
    }
}

/// One run through each path, so the random runs' paths are known to work.
#[test]
fn a_scripted_run_through_each_path() {
    let t = |from, to_address, to, amount| Step::Transfer { from, to_address, to, amount };
    let steps = [
        t(0, false, 1, 3),
        t(0, false, 3, 0),
        t(0, false, 4, 0),
        t(0, false, 0, 0),
        t(0, true, 0, 0),
        t(0, true, 1, 0),
        t(0, true, 2, 0),
        t(0, true, 3, 1),
        t(0, true, 3, 2),
        t(0, true, 3, 3),
        t(0, true, 3, 2),
        t(0, true, 4, 2),
        t(0, true, 5, 2),
        t(1, true, 5, 2),
        t(1, true, 5, 4),
        Step::Claim { by: 4, pick: 1 },
        Step::Claim { by: 3, pick: 0 },
        Step::Route { by: 0, which: 2, key: false },
        Step::Route { by: 0, which: 1, key: true },
        Step::Later { hours: 24 * 31 },
        Step::Claim { by: 3, pick: 3 },
    ];
    let got = run(&steps).unwrap();
    let want = [
        "ok",
        // A CLOSED principal, and one that doesn't exist.
        "failed 0x100F",
        "failed 0x100F",
        // Itself, and its own wallet.
        "failed 0x2901",
        "failed 0x2901",
        // Another's wallet; a proven address.
        "ok",
        "ok",
        // Below minPendingAmount, then two that pend: address 3's bound of 2.
        "failed 0x2906",
        "ok",
        "ok",
        "failed 0x2902",
        // The sender's third, then its bound of 3.
        "ok",
        "failed 0x2902",
        // Another sender, and past its balance.
        "ok",
        "failed 0x1007",
        // Address 4 claims address 3's credit: refused at step 9. Address
        // 3 claims its first.
        "inadmissible 0x2903",
        "ok",
        "ok",
        // A key that isn't the account's.
        "failed 0x2905",
        // The four items run; the three credits still open go back.
        "queue 4",
        "inadmissible 0x2903",
    ];
    assert_eq!(got, want);
}
