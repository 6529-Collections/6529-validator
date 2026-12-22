//! Rule version 12's validator seat (chain-tx's `validator_seat::open` over
//! the identity control row), from signed bytes to state: VALIDATOR_SEAT_SET
//! through admission, step 9 and its handler, and the seat's deletion when
//! its wallet leaves or the identity's policy goes, under
//! `Rules::seat_preview`.
//!
//! - An identity with a policy names a bound wallet's account, by its
//!   POLICY rule (2 of 3 here); one wallet alone is refused at step 9.
//! - With no policy, no seat: 0x2213, so a wallet stolen before a policy
//!   can't name a seat that would bind the owner once one comes in.
//! - The account must be a wallet bound to the identity (0x2111); a request
//!   that changes nothing is 0x100C.
//! - IDENTITY_REMOVE of the named wallet deletes the seat; a removal of
//!   another wallet keeps it; a removal that deletes the policy (1.9's
//!   unbinding rule) deletes the seat too. Its read is charged.
//! - The control rule's due removal deletes a seat that names its wallet.
//! - The rows before run no VALIDATOR_SEAT_SET.

use chain_exec::control;
use chain_exec::membership;
use chain_exec::policy;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AccountPolicy, ControlChange, IdentityImport, Meta, Principal, ValidatorSeat};
use chain_exec::{items, tx, validator_seat, Block, Env, Fail, Params, TxOutcome};
use chain_state::queue;
use chain_state::{keys, records, State};
use chain_tx::codes;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{IdentityRemove, Op};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::validator_seat::ValidatorSeatSet;

const NETWORK: B32 = [0x7c; 32];
const X: B32 = [0xa6; 32];
/// The block time, day 20,833.
const T0: u64 = 1_800_000_000_000;
/// The control rule began on day 20,830.
const F: u32 = 20_830;
/// The TDH day applied at T0.
const N: u32 = 20_832;
const ONE: u128 = 1_000_000_000_000_000_000;
/// The block's height, which a seat records.
const HEIGHT: u64 = 9;

fn wallet(name: &str) -> Wallet {
    Wallet::from_seed(format!("rv12 validator seat {name}").as_bytes())
}
fn a() -> Wallet {
    wallet("A")
}
fn b() -> Wallet {
    wallet("B")
}
fn c() -> Wallet {
    wallet("C")
}
fn stranger() -> Wallet {
    wallet("stranger")
}

fn rules() -> Rules {
    Rules::seat_preview(NETWORK, u64::from(F) * DAY_MS)
}

/// X with `ws` bound by the import, senior from the start; TDH day N applied.
fn imported(ws: &[Wallet]) -> State {
    let r = rules();
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let pr = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        anchor: ws[0].address(),
        ..Principal::default()
    };
    typed::put(&mut s, &keys::principal(&X), &pr).unwrap();
    for w in ws {
        membership::bind(&mut s, &X, &w.address(), membership::VIA_IMPORTED, 0, 1, r.ptdh()).unwrap();
    }
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: N }).unwrap();
    s
}

fn member(w: &Wallet) -> PolicyMember {
    PolicyMember { kind: 1, id: w.key_id() }
}

/// k of `ws` for MONEY and POLICY.
fn k_of(k: u8, ws: &[Wallet]) -> Policy {
    let n = ws.len() as u8;
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, (0..n).collect(), vec![k]));
        nodes
    };
    Policy::from_rules(ws.iter().map(member).collect(), vec![(1, rule()), (2, rule())])
}

/// X with A, B and C and the policy `pol` in force.
fn with_policy(pol: Policy) -> State {
    let mut s = imported(&[a(), b(), c()]);
    policy::put(&mut s, &X, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    s
}

/// X with A, B and C under 2 of 3.
fn two_of_three() -> State {
    with_policy(k_of(2, &[a(), b(), c()]))
}

/// `op` for X signed by `by`, then the co-signers ascending, at `by`'s next
/// nonce in `s`.
fn signed(s: &State, op: &Op, by: &Wallet, cosigners: &[Wallet]) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal: X,
        key_type: 1,
        key_id: by.key_id(),
        nonce: chain_exec::nonce::expected(s, &X, &by.key_id(), 0).unwrap(),
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 3_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NETWORK,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let mut co: Vec<&Wallet> = cosigners.iter().collect();
    co.sort_by_key(|w| w.address());
    let mut sigs = vec![by.entry(&id)];
    sigs.extend(co.iter().map(|w| w.cosigner_entry(&id)));
    tx.signatures = sigs;
    tx.encode().unwrap()
}

fn outcome_under(s: &State, r: &Rules, bytes: &[u8]) -> TxOutcome {
    let blk = Block { height: HEIGHT, time_ms: T0 + 1_000 };
    let (adm, signers) = match tx::admit_signed_at(s, bytes, r, &blk, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return TxOutcome::Inadmissible(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block: blk, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    tx::execute_signed(s, &env, &adm, &signers.cosigners).unwrap()
}

/// A transaction step 9 admits: its code, detail and work, and the state
/// after.
fn run(s: &State, bytes: &[u8]) -> (u16, u32, State) {
    match outcome_under(s, &rules(), bytes) {
        TxOutcome::Executed(e) => {
            let mut after = s.fork();
            after.apply(&e.diff).unwrap();
            (e.code, e.detail, after)
        }
        TxOutcome::Inadmissible(r) => panic!("inadmissible at step 9: {r}"),
    }
}

fn ok(s: &State, bytes: &[u8]) -> State {
    let (code, detail, after) = run(s, bytes);
    assert_eq!((code, detail), (0, 0), "0x{code:04X}");
    holds(&after);
    after
}

fn set(w: &Wallet) -> Op {
    Op::ValidatorSeatSet(ValidatorSeatSet { account: address_word(&w.address()) })
}

fn clear() -> Op {
    Op::ValidatorSeatSet(ValidatorSeatSet { account: ZERO32 })
}

fn remove(w: &Wallet) -> Op {
    Op::IdentityRemove(IdentityRemove { wallet: w.address() })
}

fn seat(s: &State) -> Option<ValidatorSeat> {
    validator_seat::of(s, &X).unwrap()
}

fn named(w: &Wallet) -> Option<ValidatorSeat> {
    Some(ValidatorSeat { account: address_word(&w.address()), set_height: HEIGHT })
}

fn bound(s: &State, w: &Wallet) -> bool {
    policy::bound_to(s, &w.address()).unwrap() == Some(X)
}

/// The seat's invariant: named only under a policy, for a wallet bound to
/// the identity.
fn holds(s: &State) {
    if let Some(v) = seat(s) {
        assert!(policy::record(s, &X).unwrap().is_some(), "a seat with no policy");
        let w = chain_tx::hash::word_address(&v.account).expect("an address word");
        assert_eq!(policy::bound_to(s, &w).unwrap(), Some(X), "a seat naming a wallet not bound");
    }
}

fn field(f: u32) -> u32 {
    f << 16
}

#[test]
fn an_identity_with_a_policy_names_its_seat_by_its_policy_rule() {
    let s = two_of_three();
    // A and B, 2 of 3: C's account holds the seat.
    let named_c = ok(&s, &signed(&s, &set(&c()), &a(), &[b()]));
    assert_eq!(seat(&named_c), named(&c()));
    // Its handler state, the record new, is what admission bounds it at.
    match outcome_under(&s, &rules(), &signed(&s, &set(&c()), &a(), &[b()])) {
        TxOutcome::Executed(e) => assert_eq!(e.handler_bytes, chain_tx::work::SEAT_STATE_BYTES),
        TxOutcome::Inadmissible(r) => panic!("inadmissible at step 9: {r}"),
    }
    // A alone: the POLICY rule refuses it at step 9, free.
    match outcome_under(&s, &rules(), &signed(&s, &set(&a()), &a(), &[])) {
        TxOutcome::Inadmissible(r) => assert_eq!(r.code, codes::SIGNER_THRESHOLD),
        TxOutcome::Executed(e) => panic!("executed: 0x{:04X}", e.code),
    }
    // B and C move it to A, then clear it.
    let moved = ok(&named_c, &signed(&named_c, &set(&a()), &b(), &[c()]));
    assert_eq!(seat(&moved), named(&a()));
    let cleared = ok(&moved, &signed(&moved, &clear(), &a(), &[c()]));
    assert_eq!(seat(&cleared), None);
    assert!(!records::exists(&cleared, &keys::validator_seat(&X)).unwrap());
}

#[test]
fn no_policy_no_seat() {
    // Under the control rule with no policy one wallet signs a POLICY
    // operation; the handler refuses a seat (0x2213, field 0), charged.
    let s = imported(&[a(), b(), c()]);
    let (code, detail, after) = run(&s, &signed(&s, &set(&a()), &a(), &[]));
    assert_eq!((code, detail), (codes::SEAT_NEEDS_POLICY, 0));
    assert_eq!(seat(&after), None);
    // A first policy that waits writes no AccountPolicy: still none. Its
    // members show they can receive (1.9).
    let mut s = s;
    for w in [a(), b(), c()] {
        records::write(&mut s, &keys::receivable(&w.address()), vec![]).unwrap();
    }
    let waits = ok(&s, &signed(&s, &Op::PolicySet(k_of(2, &[a(), b(), c()])), &c(), &[]));
    assert_eq!(control::pending_changes(&waits, &X).unwrap().len(), 1);
    let (code, _, _) = run(&waits, &signed(&waits, &set(&a()), &a(), &[]));
    assert_eq!(code, codes::SEAT_NEEDS_POLICY);
}

#[test]
fn the_account_must_be_a_wallet_of_the_identity_and_change_something() {
    let s = two_of_three();
    let (code, detail, _) = run(&s, &signed(&s, &set(&stranger()), &a(), &[b()]));
    assert_eq!((code, detail), (codes::NOT_IN_IDENTITY, field(1)));
    // Nothing named: a clear changes nothing.
    let (code, detail, _) = run(&s, &signed(&s, &clear(), &a(), &[b()]));
    assert_eq!((code, detail), (codes::NO_CHANGE, field(1)));
    // The same account again changes nothing either.
    let named_a = ok(&s, &signed(&s, &set(&a()), &a(), &[b()]));
    let (code, detail, _) = run(&named_a, &signed(&named_a, &set(&a()), &b(), &[c()]));
    assert_eq!((code, detail), (codes::NO_CHANGE, field(1)));
}

#[test]
fn removing_the_named_wallet_deletes_the_seat_and_another_keeps_it() {
    let base = two_of_three();
    let s = ok(&base, &signed(&base, &set(&c()), &a(), &[b()]));
    // A and C remove B, another wallet: the seat stays, the policy now ALL
    // over A and C.
    let other = ok(&s, &signed(&s, &remove(&b()), &a(), &[c()]));
    assert!(!bound(&other, &b()));
    assert_eq!(seat(&other), named(&c()));
    // A and B remove C, the named wallet: the seat goes.
    let gone = ok(&s, &signed(&s, &remove(&c()), &a(), &[b()]));
    assert!(!bound(&gone, &c()));
    assert_eq!(seat(&gone), None);
}

#[test]
fn the_seat_goes_with_the_policy() {
    // A policy of A alone, while X holds B and C too. A names B's account;
    // then A leaves, the policy's last member, and 1.9's unbinding rule
    // deletes AccountPolicy[X]: the seat goes with it, though B stays.
    let s = with_policy(k_of(1, &[a()]));
    let named_b = ok(&s, &signed(&s, &set(&b()), &a(), &[]));
    assert_eq!(seat(&named_b), named(&b()));
    let left = ok(&named_b, &signed(&named_b, &remove(&a()), &a(), &[]));
    assert!(!bound(&left, &a()) && bound(&left, &b()));
    assert!(policy::record(&left, &X).unwrap().is_none(), "the policy went with its last member");
    assert_eq!(seat(&left), None);
}

#[test]
fn a_due_removal_deletes_a_seat_that_names_its_wallet() {
    // The control rule's removal waits with no policy in force, so no seat
    // can be named then; this puts one there to run the due path's cleanup.
    let s = imported(&[a(), b(), c()]);
    let waits = ok(&s, &signed(&s, &remove(&a()), &c(), &[]));
    let (_, ch): (B32, ControlChange) = control::pending_changes(&waits, &X).unwrap()[0].clone();
    let mut odd = waits.fork();
    typed::put(
        &mut odd,
        &keys::validator_seat(&X),
        &ValidatorSeat { account: address_word(&a().address()), set_height: 1 },
    )
    .unwrap();
    let r = rules();
    let params = Params::new(r);
    let tdh = HeldLists::new();
    let end = (ch.due_ms / queue::BUCKET_MS + 1) * queue::BUCKET_MS;
    let env = Env {
        block: Block { height: 99, time_ms: end },
        params: &params,
        tdh: &tdh,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
    };
    let mut o = chain_state::Overlay::new(&odd);
    let ran = items::run_queue(&mut o, &env, 1_024, 10_000_000).unwrap();
    assert_eq!(ran.ran.len(), 1);
    let mut after = odd.fork();
    after.apply(&o.into_diff()).unwrap();
    assert!(!bound(&after, &a()));
    assert_eq!(seat(&after), None);
}

#[test]
fn the_rows_before_run_no_validator_seat_set() {
    let s = two_of_three();
    let before = Rules::control_preview(NETWORK, u64::from(F) * DAY_MS);
    match outcome_under(&s, &before, &signed(&s, &set(&a()), &a(), &[b()])) {
        TxOutcome::Inadmissible(r) => assert_ne!(r.code, 0),
        TxOutcome::Executed(e) => panic!("executed: 0x{:04X}", e.code),
    }
}
