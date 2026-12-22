//! The identity control rule (chain-tx's `control::open` over the shared
//! accounts row), from signed bytes to state: admission (steps 1 to 8), step
//! 9, the handlers and the CONTROL_DUE item, under `Rules::control_preview`.
//!
//! The threat cases:
//! - 3 wallets, 1 stolen: the 2 honest wallets remove the thief at once; the
//!   thief's removal of an honest wallet and its join of its own wallet wait,
//!   and an honest wallet cancels them;
//! - 2 wallets, 1 stolen: each one's removal of the other waits and the
//!   other cancels it, a stand-off;
//! - a thief that joined 5 wallets before the rule: they are probationary,
//!   never sign a control change, and an honest senior wallet removes each at
//!   once, alone;
//! - a wallet leaves at once, alone, whatever its standing;
//! - a pending join lapses when its wallet joined another identity first,
//!   and applies when still valid;
//! - 2 pending changes per proposing wallet.
//!
//! And: a majority's join (`via` 9, senior after seniorDays), a first policy
//! at once and waiting, the due item's validity checks, the cancel's
//! refusals, and the rows before the rule (rule version 9's behaviour).

use chain_exec::control::{self, Clock, Standing, Wallets, CONTROL_DUE, VIA_MAJORITY};
use chain_exec::membership;
use chain_exec::policy;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{
    self, AccountPolicy, AddressBinding, ControlChange, ControlPending, IdentityImport, Meta, Principal,
};
use chain_exec::{items, tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::queue;
use chain_state::{keys, records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{SignedTx, CHANGE_FIRST_POLICY, CHANGE_JOIN, CHANGE_REMOVE};
use chain_tx::hash::B32;
use chain_tx::header::{SigEntry, TxHeader, ROLE_JOINER};
use chain_tx::ops::{IdentityJoin, IdentityRemove, Op, PolicyCancel, CANCEL_CONTROL};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;

const NETWORK: B32 = [0x7b; 32];
const X: B32 = [0xa8; 32];
const Y: B32 = [0xa7; 32];
/// The test's block time, day 20,833 (T0 is 2027-01-15).
const T0: u64 = 1_800_000_000_000;
/// F: the control rule began on day 20,830, three days before.
const F: u32 = 20_830;
/// The TDH day applied at T0.
const N: u32 = 20_832;
const ONE: u128 = 1_000_000_000_000_000_000;

fn wallet(name: &str) -> Wallet {
    Wallet::from_seed(format!("rv11 control wallet {name}").as_bytes())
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
fn j() -> Wallet {
    wallet("J")
}
/// The thief's own wallets.
fn t(i: u8) -> Wallet {
    wallet(&format!("T{i}"))
}

fn rules() -> Rules {
    Rules::control_preview(NETWORK, u64::from(F) * DAY_MS)
}

/// X with `ws` bound in order, each with its `via` and `boundCycle`; the
/// import completed; TDH day `n` applied.
fn world_with(ws: &[(Wallet, u8, u32)], n: u32) -> State {
    let r = rules();
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: ws[0].0.address(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&X), &pr).unwrap();
    for (w, via, cycle) in ws {
        membership::bind(&mut s, &X, &w.address(), *via, *cycle, 1, r.ptdh()).unwrap();
    }
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: n }).unwrap();
    s
}

/// X with `ws` bound by the import: senior from the start.
fn imported(ws: &[Wallet]) -> State {
    let list: Vec<(Wallet, u8, u32)> = ws.iter().map(|w| (w.clone(), membership::VIA_IMPORTED, 0)).collect();
    world_with(&list, N)
}

/// `op` for X, signed by `by`, then IDENTITY_JOIN's joiner, then the
/// co-signers ascending.
fn signed(op: &Op, by: &Wallet, joiner: Option<&Wallet>, cosigners: &[Wallet], nonce: u64) -> Vec<u8> {
    signed_for(&X, op, by, joiner, cosigners, nonce)
}

/// `signed` for principal `p`.
fn signed_for(p: &B32, op: &Op, by: &Wallet, joiner: Option<&Wallet>, cosigners: &[Wallet], nonce: u64) -> Vec<u8> {
    signed_from(p, op, by, joiner, cosigners, nonce, T0)
}

/// `signed_for`, valid from `t` for a minute.
fn signed_from(
    p: &B32,
    op: &Op,
    by: &Wallet,
    joiner: Option<&Wallet>,
    cosigners: &[Wallet],
    nonce: u64,
    t: u64,
) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal: *p,
        key_type: 1,
        key_id: by.key_id(),
        nonce,
        not_before: t,
        expires_at: t + 60_000,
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
    if let Some(jw) = joiner {
        sigs.push(SigEntry { role: ROLE_JOINER, ..jw.entry(&id) });
    }
    sigs.extend(co.iter().map(|w| w.cosigner_entry(&id)));
    tx.signatures = sigs;
    tx.encode().unwrap()
}

fn block() -> Block {
    Block { height: 9, time_ms: T0 + 1_000 }
}

fn outcome(s: &State, r: &Rules, bytes: &[u8]) -> TxOutcome {
    outcome_in(s, r, bytes, block())
}

/// `outcome` in block `blk`.
fn outcome_in(s: &State, r: &Rules, bytes: &[u8], blk: Block) -> TxOutcome {
    let (a, signers) = match tx::admit_signed_at(s, bytes, r, &blk, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return TxOutcome::Inadmissible(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block: blk, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    tx::execute_signed(s, &env, &a, &signers.cosigners).unwrap()
}

/// A transaction step 9 admits: its code and detail, and the state after.
fn run(s: &State, bytes: &[u8]) -> (u16, u32, State) {
    run_in(s, bytes, block())
}

/// `run` in block `blk`.
fn run_in(s: &State, bytes: &[u8], blk: Block) -> (u16, u32, State) {
    match outcome_in(s, &rules(), bytes, blk) {
        TxOutcome::Executed(e) => {
            let mut after = s.fork();
            after.apply(&e.diff).unwrap();
            (e.code, e.detail, after)
        }
        TxOutcome::Inadmissible(r) => panic!("inadmissible at step 9: {r}"),
    }
}

/// `run` that must succeed.
fn ok(s: &State, bytes: &[u8]) -> State {
    let (code, detail, after) = run(s, bytes);
    assert_eq!((code, detail), (0, 0), "0x{code:04X}");
    after
}

fn bound(s: &State, w: &Wallet) -> bool {
    policy::bound_to(s, &w.address()).unwrap() == Some(X)
}

fn remove(w: &Wallet) -> Op {
    Op::IdentityRemove(IdentityRemove { wallet: w.address() })
}

fn join(w: &Wallet) -> Op {
    Op::IdentityJoin(IdentityJoin { wallet: w.address() })
}

fn cancel(id: B32) -> Op {
    Op::PolicyCancel(PolicyCancel { kind: CANCEL_CONTROL, proposal_id: id })
}

/// X's pending changes, oldest first.
fn pending(s: &State) -> Vec<(B32, ControlChange)> {
    control::pending_changes(s, &X).unwrap()
}

/// The one pending change's id.
fn only(s: &State) -> B32 {
    let p = pending(s);
    assert_eq!(p.len(), 1, "{p:?}");
    p[0].0
}

/// The end of the bucket of `due_ms`: the first block time that runs a
/// change due then.
fn bucket_end(due_ms: u64) -> u64 {
    (due_ms / queue::BUCKET_MS + 1) * queue::BUCKET_MS
}

/// The records the queue changes at `bucket_end(due_ms)`.
fn due_diff(s: &State, due_ms: u64) -> chain_state::state::Diff {
    let r = rules();
    let params = Params::new(r);
    let tdh = HeldLists::new();
    let env = Env {
        block: Block { height: 99, time_ms: bucket_end(due_ms) },
        params: &params,
        tdh: &tdh,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
    };
    let mut o = chain_state::Overlay::new(s);
    let ran = items::run_queue(&mut o, &env, 1_024, 10_000_000).unwrap();
    assert!(!ran.ran.is_empty(), "the due bucket ran");
    o.into_diff()
}

/// Runs the queue at the end of the bucket of `due_ms`, the first block
/// that runs a change due then.
fn run_due(s: &State, due_ms: u64) -> State {
    let mut after = s.fork();
    after.apply(&due_diff(s, due_ms)).unwrap();
    after
}

fn due_of(s: &State) -> u64 {
    pending(s)[0].1.due_ms
}

fn not_senior(item: u32) -> u32 {
    (0x200 << 16) | item
}

#[test]
fn three_wallets_one_stolen() {
    let s = imported(&[a(), b(), c()]);
    // A and B remove C, the thief, at once.
    let after = ok(&s, &signed(&remove(&c()), &a(), None, &[b()], 0));
    assert!(!bound(&after, &c()) && bound(&after, &a()) && bound(&after, &b()));
    assert!(pending(&after).is_empty());
    assert_eq!(membership::left(&after, &c().address()).unwrap().map(|l| l.from), Some(X));
    // C alone removing A: it waits.
    let waits = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    assert!(bound(&waits, &a()));
    let p = pending(&waits);
    assert_eq!(p.len(), 1);
    let (id, ch) = &p[0];
    assert_eq!((ch.kind, ch.proposer, ch.wallet), (CHANGE_REMOVE, c().address(), a().address()));
    assert_eq!(ch.due_ms, T0 + 1_000 + 7 * DAY_MS);
    assert_eq!(*id, chain_tx::ids::object_id(&id_of(&signed(&remove(&a()), &c(), None, &[], 0)), 0, 0x0110));
    // Its CONTROL_DUE item is queued at its due time.
    let it = queue::item(&waits, queue::EXPIRY, ch.due_ms / queue::BUCKET_MS, 0).unwrap();
    assert_eq!((it.kind, it.due_time, it.object_ref), (CONTROL_DUE, ch.due_ms, *id));
    // B cancels it with one signature; the due item then does nothing.
    let cancelled = ok(&waits, &signed(&cancel(*id), &b(), None, &[], 0));
    assert!(pending(&cancelled).is_empty());
    assert!(!records::exists(&cancelled, &keys::control_pending(&X)).unwrap());
    let later = run_due(&cancelled, ch.due_ms);
    assert!(bound(&later, &a()));
    // Uncancelled, it would have applied: A out when due.
    let applied = run_due(&waits, ch.due_ms);
    assert!(!bound(&applied, &a()) && pending(&applied).is_empty());
    // C adding a wallet of its own waits too, and A cancels it.
    let joined = ok(&s, &signed(&join(&t(1)), &c(), Some(&t(1)), &[], 0));
    assert!(!bound(&joined, &t(1)));
    let id = only(&joined);
    assert_eq!(pending(&joined)[0].1.kind, CHANGE_JOIN);
    let back = ok(&joined, &signed(&cancel(id), &a(), None, &[], 0));
    assert!(pending(&back).is_empty());
}

fn id_of(bytes: &[u8]) -> B32 {
    SignedTx::decode(bytes).unwrap().tx_id().unwrap()
}

#[test]
fn two_wallets_one_stolen_is_a_stand_off() {
    let s = imported(&[a(), b()]);
    // A's removal of B waits (1 of 2 is no majority), and B cancels it.
    let w1 = ok(&s, &signed(&remove(&b()), &a(), None, &[], 0));
    assert!(bound(&w1, &b()));
    let back = ok(&w1, &signed(&cancel(only(&w1)), &b(), None, &[], 0));
    assert!(pending(&back).is_empty() && bound(&back, &b()));
    // B's removal of A waits, and A cancels it.
    let w2 = ok(&s, &signed(&remove(&a()), &b(), None, &[], 0));
    let back = ok(&w2, &signed(&cancel(only(&w2)), &a(), None, &[], 0));
    assert!(pending(&back).is_empty() && bound(&back, &a()));
}

#[test]
fn a_thief_that_joined_five_wallets_before_the_rule() {
    // C, the thief, joined T1 to T5 one by one before the rule began.
    let mut ws: Vec<(Wallet, u8, u32)> =
        [a(), b(), c()].into_iter().map(|w| (w, membership::VIA_IMPORTED, 0)).collect();
    ws.extend((1..=5).map(|i| (t(i), membership::VIA_JOINED, F - 3)));
    let s = world_with(&ws, N);
    let clock = Clock::read(&s, &rules(), T0).unwrap();
    let all = Wallets::read(&s, &X, &clock).unwrap();
    assert_eq!(all.seniors(), 3, "A, B and C");
    for i in 1..=5 {
        assert_eq!(all.standing(&t(i).address()), Some(Standing::Probation));
    }
    // They never sign a control change: T1 as entry 0, or as a co-signer.
    let (code, detail, _) = run(&s, &signed(&remove(&a()), &t(1), None, &[], 0));
    assert_eq!((code, detail), (codes::NOT_SENIOR, not_senior(1)));
    let co: Vec<Wallet> = (1..=5).map(t).collect();
    let (code, _, _) = run(&s, &signed(&remove(&a()), &c(), None, &co, 0));
    assert_eq!(code, codes::NOT_SENIOR);
    // Nor cancel one.
    let waits = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let (code, detail, _) = run(&waits, &signed(&cancel(only(&waits)), &t(2), None, &[], 0));
    assert_eq!((code, detail), (codes::NOT_SENIOR, not_senior(1)));
    // A alone removes each at once.
    let mut now = s.fork();
    for i in 1..=5 {
        now = ok(&now, &signed(&remove(&t(i)), &a(), None, &[], u64::from(i) - 1));
        assert!(!bound(&now, &t(i)));
    }
    assert!(pending(&now).is_empty());
    assert_eq!(typed::get::<Principal, _>(&now, &keys::principal(&X)).unwrap().wallets, 3);
    // Then A and B remove C at once.
    let clean = ok(&now, &signed(&remove(&c()), &a(), None, &[b()], 5));
    assert!(!bound(&clean, &c()));
    // Once the probation is over (TDH day F + 7), the joined wallets are
    // senior: A alone no longer removes T1 at once.
    let late = world_with(&ws, F + 7);
    let clock = Clock::read(&late, &rules(), T0).unwrap();
    assert_eq!(Wallets::read(&late, &X, &clock).unwrap().seniors(), 8);
    let w = ok(&late, &signed(&remove(&t(1)), &a(), None, &[], 0));
    assert!(bound(&w, &t(1)) && pending(&w).len() == 1);
}

#[test]
fn a_wallet_leaves_at_once_alone_whatever_its_standing() {
    let ws = vec![(a(), membership::VIA_IMPORTED, 0), (t(1), membership::VIA_JOINED, N)];
    let s = world_with(&ws, N);
    for w in [a(), t(1)] {
        let after = ok(&s, &signed(&remove(&w), &w, None, &[], 0));
        assert!(!bound(&after, &w) && pending(&after).is_empty());
    }
    // With a co-signer, leaving is refused at step 9 (0x010F).
    match outcome(&s, &rules(), &signed(&remove(&a()), &a(), None, &[t(1)], 0)) {
        TxOutcome::Inadmissible(r) => assert_eq!(r, Reject::signatures(codes::SIGNATURE_LIST, 2)),
        TxOutcome::Executed(e) => panic!("executed 0x{:04X}", e.code),
    }
}

#[test]
fn a_pending_join_lapses_when_its_wallet_joined_elsewhere() {
    let s = imported(&[a(), b()]);
    let waits = ok(&s, &signed(&join(&j()), &a(), Some(&j()), &[], 0));
    let due = due_of(&waits);
    // When due and still valid: J joins, one wallet's join, `via` 8.
    let applied = run_due(&waits, due);
    assert!(bound(&applied, &j()));
    let jb = chain_exec::bindings::binding_of(&applied, &j().address()).unwrap().unwrap();
    assert_eq!(jb.via, membership::VIA_JOINED);
    assert!(pending(&applied).is_empty());
    assert!(!records::exists(&applied, &keys::control_change(&only(&waits))).unwrap());
    // J joined Y first: the change lapses, J stays Y's.
    let mut elsewhere = waits.fork();
    let py = Principal { kind: 1, status: 1, anchor: j().address(), ..Principal::default() };
    typed::put(&mut elsewhere, &keys::principal(&Y), &py).unwrap();
    membership::bind(&mut elsewhere, &Y, &j().address(), membership::VIA_JOINED, N, 2, rules().ptdh()).unwrap();
    let lapsed = run_due(&elsewhere, due);
    assert_eq!(policy::bound_to(&lapsed, &j().address()).unwrap(), Some(Y));
    assert!(pending(&lapsed).is_empty());
    // X full by then: it lapses too.
    let mut full = waits.fork();
    let pr = typed::get::<Principal, _>(&full, &keys::principal(&X)).unwrap();
    typed::put(&mut full, &keys::principal(&X), &Principal { wallets: 16, ..pr }).unwrap();
    let lapsed = run_due(&full, due);
    assert!(!bound(&lapsed, &j()) && pending(&lapsed).is_empty());
}

#[test]
fn a_pending_removal_lapses_when_its_wallet_left() {
    let s = imported(&[a(), b(), c()]);
    let waits = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let due = due_of(&waits);
    // A left on its own meanwhile: nothing more happens to it.
    let left = ok(&waits, &signed(&remove(&a()), &a(), None, &[], 0));
    let lapsed = run_due(&left, due);
    assert!(pending(&lapsed).is_empty());
    let l = membership::left(&lapsed, &a().address()).unwrap().unwrap();
    assert_eq!(l.left_ms, T0 + 1_000, "the leave's, not the due item's");
    // A policy came into force meanwhile: the change lapses, A stays.
    let mut with = waits.fork();
    let pol = k_of(2, &[a(), b(), c()]);
    policy::put(&mut with, &X, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    let lapsed = run_due(&with, due);
    assert!(bound(&lapsed, &a()) && pending(&lapsed).is_empty());
}

#[test]
fn two_pending_changes_per_proposing_wallet() {
    let s = imported(&[a(), b(), c()]);
    let one = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let two = ok(&one, &signed(&remove(&b()), &c(), None, &[], 1));
    assert_eq!(pending(&two).len(), 2);
    let (code, detail, _) = run(&two, &signed(&join(&t(1)), &c(), Some(&t(1)), &[], 2));
    assert_eq!((code, detail), (codes::CHANGE_LIMIT, 0));
    // Another wallet still proposes; and once one of C's is cancelled, C
    // proposes again.
    let other = ok(&two, &signed(&join(&j()), &a(), Some(&j()), &[], 0));
    assert_eq!(pending(&other).len(), 3);
    let first = pending(&two)[0].0;
    let freed = ok(&two, &signed(&cancel(first), &a(), None, &[], 0));
    let again = ok(&freed, &signed(&join(&t(1)), &c(), Some(&t(1)), &[], 2));
    let list: ControlPending = typed::get(&again, &keys::control_pending(&X)).unwrap();
    assert_eq!(list.by(&c().address()), 2);
    // A proposer removed: its changes stay listed until their bucket runs,
    // and then lapse, B staying and T1 joining no one.
    let out = ok(&again, &signed(&remove(&c()), &a(), None, &[b()], 1));
    assert!(!bound(&out, &c()));
    assert_eq!(pending(&out).len(), 2);
    let due = pending(&out).iter().map(|(_, c)| c.due_ms).max().unwrap();
    let lapsed = run_due(&out, due);
    assert!(bound(&lapsed, &b()) && policy::bound_to(&lapsed, &t(1).address()).unwrap().is_none());
    assert!(pending(&lapsed).is_empty());
    // A proposer that left on its own: the same.
    let left = ok(&two, &signed(&remove(&c()), &c(), None, &[], 2));
    let lapsed = run_due(&left, due);
    assert!(bound(&lapsed, &a()) && bound(&lapsed, &b()) && pending(&lapsed).is_empty());
}

#[test]
fn an_identity_holds_at_most_32_pending_changes() {
    // 32 changes listed, none C's: C's first is refused by the cap.
    let mut s = imported(&[a(), b(), c()]);
    let list = ControlPending {
        changes: (0..32u8).map(|i| [i + 1; 32]).collect(),
        proposers: (0..32u8).map(|i| [0x80 + i; 20]).collect(),
        lapsed: vec![],
    };
    typed::put(&mut s, &keys::control_pending(&X), &list).unwrap();
    let (code, detail, _) = run(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    assert_eq!((code, detail), (codes::CHANGE_LIMIT, 0));
    // 31: it waits, the 32nd.
    let mut s = imported(&[a(), b(), c()]);
    let list = ControlPending {
        changes: list.changes[..31].to_vec(),
        proposers: list.proposers[..31].to_vec(),
        lapsed: vec![],
    };
    typed::put(&mut s, &keys::control_pending(&X), &list).unwrap();
    let after = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let got: ControlPending = typed::get(&after, &keys::control_pending(&X)).unwrap();
    assert_eq!((got.changes.len(), got.by(&c().address())), (32, 1));
}

#[test]
fn two_conflicting_changes_due_in_one_bucket() {
    // A and B each propose the other's removal, and neither cancels: both
    // come due in one bucket and run in the order they were made. A's
    // removes B; B's then lapses, its proposer gone and A the last wallet.
    let s = imported(&[a(), b()]);
    let one = ok(&s, &signed(&remove(&b()), &a(), None, &[], 0));
    let both = ok(&one, &signed(&remove(&a()), &b(), None, &[], 0));
    let ps = pending(&both);
    assert_eq!(ps.len(), 2);
    assert_eq!(ps[0].1.due_ms / queue::BUCKET_MS, ps[1].1.due_ms / queue::BUCKET_MS, "one bucket");
    let after = run_due(&both, ps[1].1.due_ms);
    assert!(bound(&after, &a()) && !bound(&after, &b()));
    assert!(pending(&after).is_empty());
    assert_eq!(typed::get::<Principal, _>(&after, &keys::principal(&X)).unwrap().wallets, 1);
    // Two joins into an identity one wallet short of full: the first
    // applies, the second lapses.
    let mut fifteen = vec![a(), b(), c()];
    fifteen.extend((0..12).map(|i| wallet(&format!("F{i}"))));
    let near = imported(&fifteen);
    assert_eq!(typed::get::<Principal, _>(&near, &keys::principal(&X)).unwrap().wallets, 15);
    let j1 = ok(&near, &signed(&join(&j()), &a(), Some(&j()), &[], 0));
    let j2 = ok(&j1, &signed(&join(&t(1)), &a(), Some(&t(1)), &[], 1));
    let due = pending(&j2)[1].1.due_ms;
    let after = run_due(&j2, due);
    assert!(bound(&after, &j()) && policy::bound_to(&after, &t(1).address()).unwrap().is_none());
    assert!(pending(&after).is_empty());
}

#[test]
fn standings_count_tdh_days_through_a_stall() {
    // TDH days stop applying for several UTC days: a wallet a majority
    // joined at TDH day N stays junior, and a wallet one wallet joined
    // stays probationary, however long the stall. When the missed days
    // apply in a burst, the standings follow N: the junior wallet is senior
    // as soon as N reaches N + seniorDays, which a fast catch-up can bring
    // a day after the join. The 7-day wait of a pending change is the
    // block's clock, not N, and comes due whatever N does.
    let r = rules();
    let majority = AddressBinding { principal_id: X, via: VIA_MAJORITY, bound_cycle: N, ..AddressBinding::default() };
    let one =
        AddressBinding { principal_id: X, via: membership::VIA_JOINED, bound_cycle: N, ..AddressBinding::default() };
    // Five UTC days of stall: N still N.
    for d in 0..5u64 {
        let c = Clock::at(N, &r, T0 + d * DAY_MS);
        assert_eq!((c.standing(&majority), c.standing(&one)), (Standing::Junior, Standing::Probation));
    }
    // The catch-up: N + 2 within the next day.
    let caught = Clock::at(N + 2, &r, T0 + 6 * DAY_MS);
    assert_eq!(caught.standing(&majority), Standing::Senior);
    assert_eq!(caught.standing(&one), Standing::Probation);
    assert_eq!(Clock::at(N + 7, &r, T0 + 6 * DAY_MS).standing(&one), Standing::Senior);
    // A change made in the stall comes due by the block's time.
    let mut s = imported(&[a(), b(), c()]);
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: N }).unwrap();
    let waits = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let due = due_of(&waits);
    assert_eq!(due, T0 + 1_000 + MEMBER_CHANGE_DELAY);
    let applied = run_due(&waits, due);
    assert!(!bound(&applied, &a()), "N never moved");
}

const MEMBER_CHANGE_DELAY: u64 = 7 * DAY_MS;

#[test]
fn a_majoritys_join_is_senior_after_senior_days() {
    let s = imported(&[a(), b(), c()]);
    let after = ok(&s, &signed(&join(&j()), &a(), Some(&j()), &[b()], 0));
    assert!(bound(&after, &j()) && pending(&after).is_empty());
    let jb = chain_exec::bindings::binding_of(&after, &j().address()).unwrap().unwrap();
    assert_eq!((jb.via, jb.bound_cycle), (VIA_MAJORITY, N));
    let at = |n: u32| Clock::at(n, &rules(), T0).standing(&jb);
    assert_eq!((at(N), at(N + 1), at(N + 2)), (Standing::Junior, Standing::Junior, Standing::Senior));
    // A junior wallet is no probationary one: one senior wallet's removal of
    // it waits.
    let w = ok(&after, &signed(&remove(&j()), &c(), None, &[], 0));
    assert!(bound(&w, &j()) && pending(&w).len() == 1);
    // Nor does it sign a control change yet.
    let (code, detail, _) = run(&after, &signed(&remove(&c()), &a(), None, &[b(), j()], 1));
    assert_eq!(code, codes::NOT_SENIOR);
    let mut co = [b().address(), j().address()];
    co.sort_unstable();
    let item = co.iter().position(|x| *x == j().address()).unwrap() as u32 + 2;
    assert_eq!(detail, not_senior(item));
    // A join's co-signer items follow its joiner: 3 + j.
    let (code, detail, _) = run(&after, &signed(&join(&t(1)), &a(), Some(&t(1)), &[j()], 1));
    assert_eq!((code, detail), (codes::NOT_SENIOR, not_senior(3)));
}

fn member(w: &Wallet) -> PolicyMember {
    PolicyMember { kind: 1, id: w.key_id() }
}

fn k_of(k: u8, ws: &[Wallet]) -> Policy {
    let n = ws.len() as u8;
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, (0..n).collect(), vec![k]));
        nodes
    };
    Policy::from_rules(ws.iter().map(member).collect(), vec![(1, rule()), (2, rule())])
}

#[test]
fn a_first_policy_at_once_or_after_its_wait() {
    let mut s = imported(&[a(), b(), c()]);
    for w in [a(), b(), c()] {
        records::write(&mut s, &keys::receivable(&w.address()), vec![]).unwrap();
    }
    let pol = k_of(2, &[a(), b(), c()]);
    let set = Op::PolicySet(pol.clone());
    // Two of three: in force at once.
    let at_once = ok(&s, &signed(&set, &a(), None, &[b()], 0));
    let rec = policy::record(&at_once, &X).unwrap().unwrap();
    assert_eq!((rec.policy, rec.seq), (pol.clone(), 0));
    // One of three: it waits, holding the policy.
    let waits = ok(&s, &signed(&set, &c(), None, &[], 0));
    assert!(policy::record(&waits, &X).unwrap().is_none());
    let (_, ch) = &pending(&waits)[0];
    assert_eq!((ch.kind, ch.policy.as_ref()), (CHANGE_FIRST_POLICY, Some(&pol)));
    // When due, every member still bound: in force.
    let applied = run_due(&waits, ch.due_ms);
    assert_eq!(policy::record(&applied, &X).unwrap().map(|r| r.policy), Some(pol.clone()));
    // A member gone by then: it lapses.
    let gone = ok(&waits, &signed(&remove(&b()), &b(), None, &[], 0));
    let lapsed = run_due(&gone, ch.due_ms);
    assert!(policy::record(&lapsed, &X).unwrap().is_none() && pending(&lapsed).is_empty());
    // With a policy in force a pending change can still be cancelled, by
    // the POLICY rule.
    let mut both = waits.fork();
    policy::put(&mut both, &X, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    let id = only(&both);
    let back = ok(&both, &signed(&cancel(id), &a(), None, &[b()], 0));
    assert!(pending(&back).is_empty());
}

#[test]
fn a_cancels_refusals() {
    let s = imported(&[a(), b(), c()]);
    let waits = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    // No such change: 0x1002 naming field 2.
    let (code, detail, _) = run(&waits, &signed(&cancel([9; 32]), &a(), None, &[], 0));
    assert_eq!((code, detail), (codes::NOT_FOUND, 2 << 16));
    // Another identity's change: the same.
    let mut other = waits.fork();
    let id = only(&waits);
    let k = keys::control_change(&id);
    let ch: ControlChange = typed::get(&other, &k).unwrap();
    typed::put(&mut other, &k, &ControlChange { principal_id: Y, ..ch }).unwrap();
    let (code, detail, _) = run(&other, &signed(&cancel(id), &a(), None, &[], 0));
    assert_eq!((code, detail), (codes::NOT_FOUND, 2 << 16));
    // Twice: the second finds nothing.
    let once = ok(&waits, &signed(&cancel(id), &a(), None, &[], 0));
    let (code, _, _) = run(&once, &signed(&cancel(id), &b(), None, &[], 0));
    assert_eq!(code, codes::NOT_FOUND);
}

/// Pending lists out of step, a proposer missing for a change, are state no
/// write makes. A cancel refuses them, 0x1002 naming field 2, and leaves
/// them as they were; the change's CONTROL_DUE item stops the block on
/// them.
#[test]
fn pending_lists_out_of_step_refuse_a_cancel_and_stop_the_due_item() {
    let s = imported(&[a(), b(), c()]);
    let waits = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let id = only(&waits);
    let due_ms = due_of(&waits);
    let mut odd = waits.fork();
    let k = keys::control_pending(&X);
    let list: ControlPending = typed::get(&odd, &k).unwrap();
    assert_eq!((list.changes.len(), list.proposers.len()), (1, 1));
    typed::put(&mut odd, &k, &ControlPending { proposers: vec![], ..list }).unwrap();
    let (code, detail, after) = run(&odd, &signed(&cancel(id), &a(), None, &[], 0));
    assert_eq!((code, detail), (codes::NOT_FOUND, 2 << 16));
    assert!(records::exists(&after, &keys::control_change(&id)).unwrap());
    let r = rules();
    let params = Params::new(r);
    let tdh = HeldLists::new();
    let env = Env {
        block: Block { height: 99, time_ms: bucket_end(due_ms) },
        params: &params,
        tdh: &tdh,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
    };
    let mut o = chain_state::Overlay::new(&odd);
    assert!(matches!(items::run_queue(&mut o, &env, 1_024, 10_000_000), Err(chain_exec::ExecError::Invariant(_))));
}

#[test]
fn the_rows_before_keep_rule_version_9() {
    let r = Rules::multisig_preview(NETWORK);
    assert!(!r.control_rule());
    let s = imported(&[a(), b(), c()]);
    // Removing another wallet: 0x2112; a co-signer: 0x010F.
    let bytes = signed(&remove(&b()), &a(), None, &[], 0);
    match outcome(&s, &r, &bytes) {
        TxOutcome::Executed(e) => assert_eq!((e.code, e.detail), (codes::REMOVE_NOT_SELF, 1 << 16)),
        TxOutcome::Inadmissible(r) => panic!("{r}"),
    }
    match outcome(&s, &r, &signed(&remove(&b()), &a(), None, &[c()], 0)) {
        TxOutcome::Inadmissible(r) => assert_eq!(r, Reject::signatures(codes::SIGNATURE_LIST, 2)),
        TxOutcome::Executed(e) => panic!("executed 0x{:04X}", e.code),
    }
    // A join by one wallet binds at once, `via` 8.
    match outcome(&s, &r, &signed(&join(&j()), &a(), Some(&j()), &[], 0)) {
        TxOutcome::Executed(e) => {
            assert_eq!(e.code, 0);
            let mut after = s.fork();
            after.apply(&e.diff).unwrap();
            let jb: AddressBinding = typed::get(&after, &keys::address_binding(&j().address())).unwrap();
            assert_eq!(jb.via, membership::VIA_JOINED);
        }
        TxOutcome::Inadmissible(r) => panic!("{r}"),
    }
}

#[test]
fn the_handlers_charge_the_standing_and_the_wait() {
    let r = rules();
    let p = r.prices();
    let work = |s: &State, bytes: &[u8]| match outcome(s, &r, bytes) {
        TxOutcome::Executed(e) => (e.code, e.op_work),
        TxOutcome::Inadmissible(r) => panic!("{r}"),
    };
    let s = imported(&[a(), b(), c()]);
    // A leaving reads no standing; the removal of another wallet at once
    // reads Meta and 3 wallets' BoundAt and binding, and ControlPending
    // (absent) for p's lapsed changes.
    let (code, leave) = work(&s, &signed(&remove(&c()), &c(), None, &[], 0));
    assert_eq!(code, 0);
    let (code, majority) = work(&s, &signed(&remove(&c()), &a(), None, &[b()], 0));
    assert_eq!(code, 0);
    let cosigner = p.cosigner();
    assert_eq!(majority - leave, cosigner + 7 * p.read() + p.absent());
    // Waiting adds ControlPending (absent), the new ControlChange (absent)
    // and the queue's two reads; the removal's effects don't run.
    let (code, waits) = work(&s, &signed(&remove(&c()), &a(), None, &[], 0));
    assert_eq!(code, 0);
    assert!(waits > leave);
    let admission = chain_tx::work::admission_op_work(&remove(&c()), &r).unwrap();
    assert!(waits <= admission && majority <= admission + cosigner);
    // The wait prepays its CONTROL_DUE item: a change made and cancelled
    // has paid for the item it leaves in the queue.
    let due_item = chain_tx::work::control_due_work(p);
    assert_eq!(due_item, 376_600);
    assert!(waits - leave >= 7 * p.read() + 2 * p.absent() + 2 * p.read() + due_item - 2 * p.read(), "{waits} {leave}");
    // The state a waiting change writes, the identity's first, within what
    // admission counts: a ControlChange, a new ControlPending and the
    // queue's three records.
    let bytes = |s: &State, b: &[u8]| match outcome(s, &r, b) {
        TxOutcome::Executed(e) => (e.code, e.handler_bytes),
        TxOutcome::Inadmissible(r) => panic!("{r}"),
    };
    let (code, first) = bytes(&s, &signed(&remove(&c()), &a(), None, &[], 0));
    assert_eq!(code, 0);
    // With no co-signer: the bound counts 15, 20 bytes each.
    assert_eq!(first + 15 * 20, chain_tx::work::CONTROL_CHANGE_STATE_BYTES, "the first change in an empty queue");
    // A first policy's change holds its policy too.
    let mut s2 = s.fork();
    for w in [a(), b(), c()] {
        records::write(&mut s2, &keys::receivable(&w.address()), vec![]).unwrap();
    }
    let pol = k_of(2, &[a(), b(), c()]);
    let own = chain_tx::work::control_policy_bytes(&pol);
    let (code, with) = bytes(&s2, &signed(&Op::PolicySet(pol), &a(), None, &[], 0));
    assert_eq!(code, 0);
    assert!(with <= chain_tx::work::CONTROL_CHANGE_STATE_BYTES + own, "{with}");
}

/// From rule version 8 (the handle limits) IDENTITY_CREATE writes the
/// anchor's `boundCycle` as the TDH day, as a join does; the control rule
/// takes the anchor as senior at once all the same, so a new identity's
/// creator joins a wallet at once (1 of 1) and sets a first policy.
#[test]
fn a_new_identitys_creator_is_senior_at_once() {
    let r = rules();
    assert!(r.handle_limits() && r.control_rule(), "the rule set holds row 8 and the control rule");
    let s = imported(&[a()]);
    let creator = wallet("creator");
    let create = Op::IdentityCreate(chain_tx::ops::IdentityCreate {
        legacy_id: [0; 16],
        handle: String::new(),
        profile_doc_cid: vec![],
    });
    let next = |s: &State, p: &B32| chain_exec::nonce::expected(s, p, &creator.key_id(), 0).unwrap();
    let bytes = signed_for(&[0; 32], &create, &creator, None, &[], next(&s, &[0; 32]));
    let made = ok(&s, &bytes);
    let p = chain_tx::ids::object_id(&id_of(&bytes), 0, 0x0101);
    let b = chain_exec::bindings::binding_of(&made, &creator.address()).unwrap().unwrap();
    assert_eq!((b.principal_id, b.via, b.bound_cycle), (p, AddressBinding::ANCHOR, N), "rule version 8's boundCycle");
    let clock = Clock::read(&made, &r, T0).unwrap();
    assert_eq!(clock.standing(&b), Standing::Senior);
    // Its creator joins J at once, `via` 9.
    let joined = ok(&made, &signed_for(&p, &join(&j()), &creator, Some(&j()), &[], next(&made, &p)));
    let jb = chain_exec::bindings::binding_of(&joined, &j().address()).unwrap().unwrap();
    assert_eq!((jb.principal_id, jb.via), (p, VIA_MAJORITY));
    assert!(control::pending_changes(&joined, &p).unwrap().is_empty());
}

/// POLICY_CANCEL of kind 4 charges its base opWork and, as made, the
/// change, p's AccountPolicy (absent here), Meta, the signer's binding and
/// ControlPending: within what admission counts.
#[test]
fn a_cancels_charges() {
    let r = rules();
    let p = r.prices();
    let s = imported(&[a(), b(), c()]);
    let waits = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let cancel_op = cancel(only(&waits));
    let bytes = signed(&cancel_op, &b(), None, &[], 0);
    match outcome(&waits, &r, &bytes) {
        TxOutcome::Executed(e) => {
            assert_eq!(e.code, 0);
            assert_eq!(e.op_work, 43_800 + p.read() + p.absent() + 2 * p.read() + p.read());
            assert!(e.op_work <= chain_tx::work::admission_op_work(&cancel_op, &r).unwrap());
            // Its ruUsed, the most for one wallet of an identity with no
            // policy: 61,000 opWork, one signature's 90,000, and B's first
            // Nonce and Receivable, 236 bytes at 50 RU. 293 bytes long, at
            // rule version 5's floors (1.6e12 a byte, 1.6e10 an RU) its fee
            // is 3.0736e15, 0.0031 of the currency (the spec's Cancel part).
            assert_eq!((bytes.len(), e.ru_used, e.envelope_bytes, e.handler_bytes), (293, 162_800, 236, 0));
            assert_eq!(293 * 1_600_000_000_000u128 + 162_800 * 16_000_000_000, 3_073_600_000_000_000);
        }
        TxOutcome::Inadmissible(x) => panic!("{x}"),
    }
}

/// A cancel stays open past `dueMs` until the item runs: in the last
/// millisecond of the change's bucket, B still cancels it, and the item
/// then does nothing.
#[test]
fn a_cancel_after_due_ms_before_its_bucket_runs() {
    let s = imported(&[a(), b(), c()]);
    let waits = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let (id, due) = (only(&waits), due_of(&waits));
    let t = bucket_end(due) - 1;
    assert!(t > due);
    let (code, _, cancelled) =
        run_in(&waits, &signed_from(&X, &cancel(id), &b(), None, &[], 0, t), Block { height: 98, time_ms: t });
    assert_eq!(code, 0);
    assert!(pending(&cancelled).is_empty());
    let later = run_due(&cancelled, due);
    assert!(bound(&later, &a()) && pending(&later).is_empty());
}

/// A block's system work, the queue included, runs before its
/// transactions (5.1): in the block that runs the item the change has
/// applied, and a cancel of it there finds nothing.
#[test]
fn a_cancel_in_the_block_that_runs_the_item() {
    let s = imported(&[a(), b(), c()]);
    let waits = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let (id, due) = (only(&waits), due_of(&waits));
    let at = bucket_end(due);
    let applied = run_due(&waits, due);
    assert!(!bound(&applied, &a()));
    let (code, detail, _) =
        run_in(&applied, &signed_from(&X, &cancel(id), &b(), None, &[], 0, at), Block { height: 99, time_ms: at });
    assert_eq!((code, detail), (codes::NOT_FOUND, 2 << 16));
}

/// No record ties a change to the binding its proposer had: C proposes A's
/// removal, leaves, and is joined back by A and B (2 of 2, at once) before
/// the change is due; the change is still valid and applies. Left out, it
/// lapses.
#[test]
fn a_proposer_bound_again_before_the_due_time_revives_its_change() {
    let s = imported(&[a(), b(), c()]);
    let waits = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let due = due_of(&waits);
    let left = ok(&waits, &signed(&remove(&c()), &c(), None, &[], 1));
    assert!(!bound(&left, &c()) && pending(&left).len() == 1);
    let back = ok(&left, &signed(&join(&c()), &a(), Some(&c()), &[b()], 0));
    let cb = chain_exec::bindings::binding_of(&back, &c().address()).unwrap().unwrap();
    assert_eq!((cb.principal_id, cb.via), (X, VIA_MAJORITY));
    let applied = run_due(&back, due);
    assert!(!bound(&applied, &a()) && bound(&applied, &c()));
    let lapsed = run_due(&left, due);
    assert!(bound(&lapsed, &a()) && pending(&lapsed).is_empty());
}

/// The most records a CONTROL_DUE item changes of its own, 12: the
/// removal of the anchor at BoundAt 0 of 16 wallets, the last moving into
/// its place with its pTDH bit. Its QueueItem, ControlChange and
/// ControlPending, and the removal's nine: two AddressBindings (the
/// removed wallet's, and the moved one's index), PrincipalAddress, two
/// BoundAt entries, Principal (its count and anchor), LeftAt, the
/// membership log and p's PtdhHolder. The queue's walk changes Queue and
/// the QueueBucket of each bucket it walks besides (4.4), per run, not per
/// item: here 8 buckets, since no block ran the queue for 7 days.
#[test]
fn a_due_item_changes_at_most_12_records_of_its_own() {
    let mut ws = vec![a(), b(), c()];
    ws.extend((1..=13).map(t));
    let mut s = imported(&ws);
    let pk = keys::ptdh_holder(chain_tx::ptdh_ops::grantee::PRINCIPAL, &X);
    typed::put(&mut s, &pk, &typed::PtdhHolder { receiving_mask: 0x8001, ..typed::PtdhHolder::default() }).unwrap();
    let waits = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let due = due_of(&waits);
    let diff = due_diff(&waits, due);
    let after = run_due(&waits, due);
    assert!(!bound(&after, &a()) && pending(&after).is_empty());
    assert_eq!(typed::get::<typed::PtdhHolder, _>(&after, &pk).unwrap().receiving_mask, 0x0001, "the bit moved");
    let walk = [keys::family::QUEUE, keys::family::QUEUE_BUCKET];
    let family = |k: &[u8]| u16::from_be_bytes([k[0], k[1]]);
    let own: Vec<u16> = diff.keys().map(|k| family(k)).filter(|f| !walk.contains(f)).collect();
    assert_eq!(own.len(), 12, "{own:04x?}");
    assert!(own.contains(&keys::family::QUEUE_ITEM) && own.contains(&keys::family::PTDH_HOLDER));
}

/// From rule version 10 IDENTITY_MERGE's start writes each wallet it moves
/// into p with `via` 5 MERGED and `boundCycle` the merge's TDH day: such a
/// wallet is junior for seniorDays. It neither signs a control change nor
/// counts in S, and one senior wallet's removal of it waits.
#[test]
fn a_merged_in_wallet_is_junior_for_senior_days() {
    let imp = membership::VIA_IMPORTED;
    let m = t(1);
    let s = world_with(&[(a(), imp, 0), (b(), imp, 0), (c(), imp, 0), (m.clone(), AddressBinding::MERGED, N)], N);
    let mb = chain_exec::bindings::binding_of(&s, &m.address()).unwrap().unwrap();
    let at = |n: u32| Clock::at(n, &rules(), T0).standing(&mb);
    assert_eq!((at(N), at(N + 1), at(N + 2)), (Standing::Junior, Standing::Junior, Standing::Senior));
    let clock = Clock::read(&s, &rules(), T0).unwrap();
    assert_eq!(Wallets::read(&s, &X, &clock).unwrap().seniors(), 3, "A, B and C");
    // A and B, 2 of 3 senior wallets, remove C at once: M doesn't count.
    let out = ok(&s, &signed(&remove(&c()), &a(), None, &[b()], 0));
    assert!(!bound(&out, &c()));
    // M doesn't sign one.
    let (code, detail, _) = run(&s, &signed(&remove(&c()), &m, None, &[], 0));
    assert_eq!((code, detail), (codes::NOT_SENIOR, not_senior(1)));
    // One senior wallet's removal of it waits.
    let w = ok(&s, &signed(&remove(&m), &c(), None, &[], 0));
    assert!(bound(&w, &m) && pending(&w).len() == 1);
}

/// The most records a due join changes of its own, 13, the most of any
/// CONTROL_DUE item: J, new to p's scope, left another identity past its
/// rejoin wait and has received pTDH. Its QueueItem, ControlChange and
/// ControlPending, and the binding's ten: AddressBinding, PrincipalAddress,
/// BoundAt, Principal, J's BOUND_ADDRESS number (NumberToId, IdToNumber and
/// NumberCounter, `numbers::assign`), p's PtdhHolder taking J's bit, LeftAt
/// deleted, and the membership log.
#[test]
fn a_due_join_changes_at_most_13_records_of_its_own() {
    let mut s = imported(&[a(), b(), c()]);
    let jw = chain_tx::hash::address_word(&j().address());
    let h = typed::PtdhHolder { in_u: 7, in_keys: 1, ..typed::PtdhHolder::default() };
    typed::put(&mut s, &keys::ptdh_holder(chain_tx::ptdh_ops::grantee::ADDRESS, &jw), &h).unwrap();
    let left = typed::LeftAt { left_ms: T0 - 2 * DAY_MS, from: Y };
    typed::put(&mut s, &keys::left_at(&j().address()), &left).unwrap();
    let waits = ok(&s, &signed(&join(&j()), &c(), Some(&j()), &[], 0));
    let due = due_of(&waits);
    let diff = due_diff(&waits, due);
    let after = run_due(&waits, due);
    assert!(bound(&after, &j()) && pending(&after).is_empty());
    assert!(!records::exists(&after, &keys::left_at(&j().address())).unwrap(), "LeftAt deleted");
    let walk = [keys::family::QUEUE, keys::family::QUEUE_BUCKET];
    let family = |k: &[u8]| u16::from_be_bytes([k[0], k[1]]);
    let own: Vec<u16> = diff.keys().map(|k| family(k)).filter(|f| !walk.contains(f)).collect();
    assert_eq!(own.len(), 13, "{own:04x?}");
    assert!(own.contains(&keys::family::PTDH_HOLDER) && own.contains(&keys::family::LEFT_AT));
}
