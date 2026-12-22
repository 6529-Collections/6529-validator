//! The identity control rule over the table's row 9 (shared accounts,
//! passkeys and rule version 9's wallet rules), as the first chain stacks
//! them (`Rules::control_row9_preview`).
//! A change that waits re-reads, when it comes due, the wallet rules of
//! every wallet it acts through, and lapses, kept with its reason, when
//! they now forbid it:
//! - a join whose wallet took a wallet policy while it waited (the must-fail
//!   vector: the join lapses, the wallet stays unbound, the record stays
//!   with reason "wallet rule not met");
//! - a change whose proposer took a wallet policy its lone signature does
//!   not meet; one that its signature still meets applies;
//! - a first policy one of whose identity's wallets took a wallet policy;
//! - a removal whose wallet took one applies all the same: a wallet's own
//!   rules never govern its removal.
//!
//! And: a co-signer whose wallet rule the signers don't meet fails 0x0212
//! at once; a lapsed change is kept until the identity's next control
//! change (at once, waiting, or a cancel), which deletes it; a cancel of a
//! lapsed change finds nothing.

use chain_exec::control::{self, lapse};
use chain_exec::membership;
use chain_exec::policy;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, ControlChange, ControlPending, IdentityImport, Meta, Principal};
use chain_exec::wallet::{self, WalletRecord};
use chain_exec::{items, tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::queue;
use chain_state::{keys, records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_JOINER};
use chain_tx::ops::{IdentityJoin, IdentityRemove, Op, PolicyCancel, CANCEL_CONTROL};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::wallet_rules::WalletPolicy;

const NETWORK: B32 = [0x7c; 32];
const X: B32 = [0xa6; 32];
/// The test's block time, day 20,833.
const T0: u64 = 1_800_000_000_000;
/// The control rule began on day 20,830.
const F: u32 = 20_830;
/// The TDH day applied at T0.
const N: u32 = 20_832;
const ONE: u128 = 1_000_000_000_000_000_000;

fn rules() -> Rules {
    Rules::control_row9_preview(NETWORK, u64::from(F) * DAY_MS)
}

fn wallet_of(name: &str) -> Wallet {
    Wallet::from_seed(format!("rv11 control wallets {name}").as_bytes())
}
fn a() -> Wallet {
    wallet_of("A")
}
fn b() -> Wallet {
    wallet_of("B")
}
fn c() -> Wallet {
    wallet_of("C")
}
fn j() -> Wallet {
    wallet_of("J")
}
/// A key of a wallet's own policy, bound to no identity.
fn k() -> Wallet {
    wallet_of("K")
}

/// X with `ws` bound by the import, senior from the start, each with its
/// Receivable (an address proven, as a first policy's members must be);
/// TDH day N.
fn world(ws: &[Wallet]) -> State {
    let r = rules();
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: ws[0].address(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&X), &pr).unwrap();
    for w in ws {
        membership::bind(&mut s, &X, &w.address(), membership::VIA_IMPORTED, 0, 1, r.ptdh()).unwrap();
        records::write(&mut s, &keys::receivable(&w.address()), vec![]).unwrap();
    }
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: N }).unwrap();
    s
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

/// `w` takes a wallet policy of its own (rule version 9's POLICY_SET at
/// opVersion 2 by `w`'s key, written as its handler writes it) over `w`
/// and K: both to sign (`both`), or either.
fn take_wallet_policy(s: &mut State, w: &Wallet, both: bool) {
    set_wallet_policy(s, w, &[w.clone(), k()], both);
}

/// `w`'s wallet policy over `keys`: all of them to sign (`all`), or any.
fn set_wallet_policy(s: &mut State, w: &Wallet, keys: &[Wallet], all: bool) {
    let members = keys.iter().map(|x| PolicyMember { kind: MEMBER_WALLET, id: address_word(&x.address()) }).collect();
    let n = keys.len() as u8;
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..n).map(m).collect();
        if n > 1 {
            nodes.push(PolicyNode::new(if all { node::ALL } else { node::ANY }, (0..n).collect(), vec![]));
        }
        nodes
    };
    let policy = WalletPolicy::from_rules(members, vec![(class::MONEY, rule()), (class::POLICY, rule())], ONE, 7);
    wallet::put(s, &w.address(), &WalletRecord::first(policy), false).unwrap();
}

fn signed(op: &Op, by: &Wallet, joiner: Option<&Wallet>, cosigners: &[Wallet], nonce: u64) -> Vec<u8> {
    signed_as(op, by, by, joiner, cosigners, nonce)
}

/// `signed` for wallet `w`, its entry 0 signed by `key`: a key of `w`'s
/// wallet policy, which need not be `w`.
fn signed_as(op: &Op, w: &Wallet, key: &Wallet, joiner: Option<&Wallet>, cosigners: &[Wallet], nonce: u64) -> Vec<u8> {
    signed_from(op, w, key, joiner, cosigners, nonce, T0)
}

/// `signed_as`, valid from `t` for a minute.
fn signed_from(
    op: &Op,
    w: &Wallet,
    key: &Wallet,
    joiner: Option<&Wallet>,
    cosigners: &[Wallet],
    nonce: u64,
    t: u64,
) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal: X,
        key_type: 1,
        key_id: w.key_id(),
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
    let mut sigs = vec![key.entry(&id)];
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

/// Steps 1 to 10 of `bytes` at T0: its code and detail and the state after,
/// or the refusal of a transaction step 9 doesn't admit.
fn run(s: &State, bytes: &[u8]) -> Result<(u16, u32, State), Reject> {
    run_in(s, bytes, block())
}

/// `run` in block `blk`.
fn run_in(s: &State, bytes: &[u8], blk: Block) -> Result<(u16, u32, State), Reject> {
    let r = rules();
    let (adm, signers) = match tx::admit_signed_at(s, bytes, &r, &blk, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(e)) => return Err(e),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let params = Params::new(r);
    let tdh = HeldLists::new();
    let env = Env { block: blk, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_signed(s, &env, &adm, &signers.cosigners).unwrap() {
        TxOutcome::Executed(e) => {
            let mut after = s.fork();
            after.apply(&e.diff).unwrap();
            Ok((e.code, e.detail, after))
        }
        TxOutcome::Inadmissible(e) => Err(e),
    }
}

fn ok(s: &State, bytes: &[u8]) -> State {
    let (code, detail, after) = run(s, bytes).unwrap_or_else(|e| panic!("inadmissible: {e}"));
    assert_eq!((code, detail), (0, 0), "0x{code:04X}");
    after
}

fn bucket_end(due_ms: u64) -> u64 {
    (due_ms / queue::BUCKET_MS + 1) * queue::BUCKET_MS
}

/// The queue run at the end of `due_ms`'s bucket.
fn run_due(s: &State, due_ms: u64) -> State {
    let params = Params::new(rules());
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
    let mut after = s.fork();
    after.apply(&o.into_diff()).unwrap();
    after
}

fn bound(s: &State, w: &Wallet) -> bool {
    policy::bound_to(s, &w.address()).unwrap() == Some(X)
}

fn pending(s: &State) -> Vec<(B32, ControlChange)> {
    control::pending_changes(s, &X).unwrap()
}

fn lapsed(s: &State) -> Vec<(B32, ControlChange)> {
    control::lapsed_changes(s, &X).unwrap()
}

fn only(s: &State) -> (B32, u64) {
    let p = pending(s);
    assert_eq!(p.len(), 1, "{p:?}");
    (p[0].0, p[0].1.due_ms)
}

fn join(w: &Wallet) -> Op {
    Op::IdentityJoin(IdentityJoin { wallet: w.address() })
}

fn remove(w: &Wallet) -> Op {
    Op::IdentityRemove(IdentityRemove { wallet: w.address() })
}

fn cancel(id: B32) -> Op {
    Op::PolicyCancel(PolicyCancel { kind: CANCEL_CONTROL, proposal_id: id })
}

/// The lapsed change `id`: its record, LAPSED with `reason` at the end of
/// its bucket, the only one in X's lapsed list, nothing pending.
fn assert_lapsed(s: &State, id: &B32, due_ms: u64, reason: u8) {
    assert!(pending(s).is_empty());
    let l = lapsed(s);
    assert_eq!(l.len(), 1, "{l:?}");
    let (lid, rec) = &l[0];
    assert_eq!(lid, id);
    assert_eq!((rec.status, rec.reason, rec.lapsed_ms), (ControlChange::LAPSED, reason, bucket_end(due_ms)));
    assert_eq!(lapse::word(rec.reason), lapse::word(reason));
}

#[test]
fn the_rule_set_runs_both() {
    let r = rules();
    assert!(r.control_rule() && r.wallet_policies() && r.identity_policies());
}

/// The must-fail vector: C alone proposes J's join (it waits); J then takes
/// a wallet policy of its own; when the change comes due it lapses with
/// reason "wallet rule not met", J stays unbound, and the change's record
/// stays, LAPSED. Without the policy the same join applies.
#[test]
fn a_pending_join_lapses_when_its_wallet_takes_a_wallet_policy() {
    let s = world(&[a(), b(), c()]);
    let waits = ok(&s, &signed(&join(&j()), &c(), Some(&j()), &[], 0));
    let (id, due) = only(&waits);
    assert_eq!(pending(&waits)[0].1.status, ControlChange::PENDING);
    let mut forbidden = waits.fork();
    take_wallet_policy(&mut forbidden, &j(), true);
    let after = run_due(&forbidden, due);
    assert!(!bound(&after, &j()));
    assert_lapsed(&after, &id, due, lapse::WALLET_RULE);
    assert_eq!(lapse::word(lapse::WALLET_RULE), "wallet rule not met");
    assert!(records::exists(&after, &keys::control_change(&id)).unwrap(), "the record stays");
    // Untouched, it applies.
    let applied = run_due(&waits, due);
    assert!(bound(&applied, &j()) && pending(&applied).is_empty() && lapsed(&applied).is_empty());
}

/// C proposes A's removal alone (it waits), then takes a wallet policy: one
/// that needs K too lapses the change (C's lone signature no longer meets
/// C's rule); one that C's own key meets lets it apply.
#[test]
fn a_proposers_wallet_policy_is_judged_again_when_its_change_comes_due() {
    let s = world(&[a(), b(), c()]);
    let waits = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let (id, due) = only(&waits);
    let mut needs_k = waits.fork();
    take_wallet_policy(&mut needs_k, &c(), true);
    let after = run_due(&needs_k, due);
    assert!(bound(&after, &a()));
    assert_lapsed(&after, &id, due, lapse::WALLET_RULE);
    let mut either = waits.fork();
    take_wallet_policy(&mut either, &c(), false);
    let after = run_due(&either, due);
    assert!(!bound(&after, &a()) && lapsed(&after).is_empty());
}

/// C proposes X's first policy alone (it waits); B then takes a wallet
/// policy: an identity one of whose wallets has its own can't take one, so
/// the change lapses and X has no policy.
#[test]
fn a_pending_first_policy_lapses_when_a_wallet_of_p_takes_a_wallet_policy() {
    let s = world(&[a(), b(), c()]);
    let members =
        [a(), b(), c()].iter().map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(&w.address()) }).collect();
    let all = vec![m(0), m(1), m(2), PolicyNode::new(node::ALL, vec![0, 1, 2], vec![])];
    let first = Policy::from_rules(members, vec![(class::MONEY, all.clone()), (class::POLICY, all)]);
    let waits = ok(&s, &signed(&Op::PolicySet(first), &c(), None, &[], 0));
    let (id, due) = only(&waits);
    let mut forbidden = waits.fork();
    take_wallet_policy(&mut forbidden, &b(), true);
    let after = run_due(&forbidden, due);
    assert!(!records::exists(&after, &keys::account_policy(&X)).unwrap());
    assert_lapsed(&after, &id, due, lapse::WALLET_RULE);
    let applied = run_due(&waits, due);
    assert!(records::exists(&applied, &keys::account_policy(&X)).unwrap());
}

/// A wallet's own rules never govern its removal: A alone proposes the
/// removal of C, a thief that then takes a wallet policy needing K; when
/// due, C is removed all the same.
#[test]
fn a_removed_wallets_own_policy_does_not_block_its_removal() {
    let s = world(&[a(), b(), c()]);
    let waits = ok(&s, &signed(&remove(&c()), &a(), None, &[], 0));
    let (_, due) = only(&waits);
    let mut thief = waits.fork();
    take_wallet_policy(&mut thief, &c(), true);
    let after = run_due(&thief, due);
    assert!(!bound(&after, &c()) && lapsed(&after).is_empty());
}

/// A co-signer with a wallet policy that the transaction's signers don't
/// meet fails 0x0212 naming its entry at once (its rule for POLICY, over
/// the signing keys); with a policy its own key meets, it counts.
#[test]
fn a_cosigners_wallet_rule_is_judged_at_once() {
    let s = world(&[a(), b(), c()]);
    let mut needs_k = s.fork();
    take_wallet_policy(&mut needs_k, &b(), true);
    let (code, detail, _) = run(&needs_k, &signed(&remove(&c()), &a(), None, &[b()], 0)).unwrap();
    assert_eq!((code, detail), (codes::SIGNER_THRESHOLD, (0x200 << 16) | 2), "B, item 2");
    let mut either = s.fork();
    take_wallet_policy(&mut either, &b(), false);
    let after = ok(&either, &signed(&remove(&c()), &a(), None, &[b()], 0));
    assert!(!bound(&after, &c()), "2 of 3, at once");
}

/// A lapsed change stays until X's next control change, which deletes it:
/// one at once (A and B's join of J), one that waits, or a cancel of
/// another. A cancel of the lapsed change itself finds nothing.
#[test]
fn a_lapsed_change_is_kept_until_the_next_control_change() {
    let s = world(&[a(), b(), c()]);
    let waits = ok(&s, &signed(&join(&j()), &c(), Some(&j()), &[], 0));
    let (id, due) = only(&waits);
    let mut forbidden = waits.fork();
    take_wallet_policy(&mut forbidden, &j(), true);
    let lapsed_state = run_due(&forbidden, due);
    assert_lapsed(&lapsed_state, &id, due, lapse::WALLET_RULE);
    // A cancel of it: nothing pending to cancel.
    let (code, detail, _) = run(&lapsed_state, &signed(&cancel(id), &a(), None, &[], 0)).unwrap();
    assert_eq!((code, detail), (codes::NOT_FOUND, 2 << 16));
    let gone = |st: &State| lapsed(st).is_empty() && !records::exists(st, &keys::control_change(&id)).unwrap();
    // A change at once (A and B remove C, 2 of 3) deletes it.
    let at_once = ok(&lapsed_state, &signed(&remove(&c()), &a(), None, &[b()], 0));
    assert!(gone(&at_once) && !bound(&at_once, &c()));
    // So does one that waits (A alone removes B).
    let waiting = ok(&lapsed_state, &signed(&remove(&b()), &a(), None, &[], 0));
    assert!(gone(&waiting) && pending(&waiting).len() == 1);
    // And a cancel of another pending change.
    let two = ok(&lapsed_state, &signed(&remove(&b()), &c(), None, &[], 1));
    let other = pending(&two)[0].0;
    let cancelled = ok(&two, &signed(&cancel(other), &a(), None, &[], 0));
    assert!(gone(&cancelled) && pending(&cancelled).is_empty());
    assert!(!records::exists(&cancelled, &keys::control_pending(&X)).unwrap(), "nothing left: the record goes");
    let _: ControlPending = typed::get(&lapsed_state, &keys::control_pending(&X)).unwrap();
}

/// The due step judges the proposer's wallet rule over the keys that
/// signed: entry 0's proved key, not the wallet. C's wallet policy names
/// two keys, P1 and P2, and not C; P1 signs C's removal of A (it waits);
/// when due, P1 still meets C's rule, so the change applies.
#[test]
fn a_wallet_policy_without_its_wallet_judges_the_key_that_signed() {
    let (p1, p2) = (wallet_of("P1"), wallet_of("P2"));
    let mut s = world(&[a(), b(), c()]);
    set_wallet_policy(&mut s, &c(), &[p1.clone(), p2], false);
    let waits = ok(&s, &signed_as(&remove(&a()), &c(), &p1, None, &[], 0));
    let (_, due) = only(&waits);
    let rec = &pending(&waits)[0].1;
    assert_eq!((rec.proposer, rec.signer_key, rec.path), (c().address(), p1.address(), ControlChange::PATH_WALLET));
    let after = run_due(&waits, due);
    assert!(!bound(&after, &a()) && lapsed(&after).is_empty(), "P1 still meets C's rule");
}

/// A stolen key: C's policy is ANY(C, K); K, stolen, signs C's removal of A
/// (it waits); the owner tightens C's policy to C alone; when due, K no
/// longer meets C's rule, and the change lapses, A staying.
#[test]
fn a_stolen_keys_change_lapses_when_the_wallet_tightens_its_policy() {
    let mut s = world(&[a(), b(), c()]);
    set_wallet_policy(&mut s, &c(), &[c(), k()], false);
    let waits = ok(&s, &signed_as(&remove(&a()), &c(), &k(), None, &[], 0));
    let (id, due) = only(&waits);
    assert_eq!(pending(&waits)[0].1.signer_key, k().address());
    let mut tightened = waits.fork();
    set_wallet_policy(&mut tightened, &c(), &[c()], false);
    let after = run_due(&tightened, due);
    assert!(bound(&after, &a()));
    assert_lapsed(&after, &id, due, lapse::WALLET_RULE);
    // Untightened, K's change applies.
    let applied = run_due(&waits, due);
    assert!(!bound(&applied, &a()));
}

/// A first policy that comes into force when due ends the control rule for
/// X: X's lapsed changes go with it. B's join of J lapses (J took a wallet
/// policy) in the same bucket, before C's first policy applies.
#[test]
fn a_first_policy_in_force_clears_the_lapsed_changes() {
    let s = world(&[a(), b(), c()]);
    let joins = ok(&s, &signed(&join(&j()), &b(), Some(&j()), &[], 0));
    let members =
        [a(), b(), c()].iter().map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(&w.address()) }).collect();
    let all = vec![m(0), m(1), m(2), PolicyNode::new(node::ALL, vec![0, 1, 2], vec![])];
    let first = Policy::from_rules(members, vec![(class::MONEY, all.clone()), (class::POLICY, all)]);
    let both = ok(&joins, &signed(&Op::PolicySet(first), &c(), None, &[], 0));
    assert_eq!(pending(&both).len(), 2);
    let join_id = pending(&both)[0].0;
    let due = pending(&both)[0].1.due_ms;
    let mut forbidden = both.fork();
    take_wallet_policy(&mut forbidden, &j(), true);
    let after = run_due(&forbidden, due);
    assert!(records::exists(&after, &keys::account_policy(&X)).unwrap(), "the first policy applied");
    assert!(!bound(&after, &j()));
    assert!(lapsed(&after).is_empty() && pending(&after).is_empty());
    assert!(!records::exists(&after, &keys::control_change(&join_id)).unwrap(), "the lapsed join went with it");
    assert!(!records::exists(&after, &keys::control_pending(&X)).unwrap());
}

/// L2: on the wallet-policy path a co-signer signs as a key of the
/// proposer's policy, and its own wallet's rules don't apply. C's policy
/// needs C and B; C and B sign C's removal of A (C is X's one signer: it
/// waits); B, also X's wallet, then takes a stricter policy of its own;
/// when due, C's rule over C and B is met, and the change applies.
#[test]
fn a_wallet_paths_cosigner_is_judged_by_the_proposers_policy_alone() {
    let mut s = world(&[a(), b(), c()]);
    set_wallet_policy(&mut s, &c(), &[c(), b()], true);
    let waits = ok(&s, &signed_as(&remove(&a()), &c(), &c(), None, &[b()], 0));
    let (_, due) = only(&waits);
    let rec = &pending(&waits)[0].1;
    assert_eq!((rec.path, rec.cosigners.clone()), (ControlChange::PATH_WALLET, vec![b().address()]));
    let mut stricter = waits.fork();
    take_wallet_policy(&mut stricter, &b(), true);
    let after = run_due(&stricter, due);
    assert!(!bound(&after, &a()) && lapsed(&after).is_empty(), "B's own rules don't apply");
}

/// A change that comes due after X's first policy is in force lapses with
/// reason 2 and stays; a POLICY_CANCEL of kind 4 under the policy clears
/// it. C alone proposes A's removal, and two days later B's (each waits);
/// A and B then set X's first policy at once (2 of 3); A's removal comes
/// due and lapses, kept; A, by the policy's POLICY rule, cancels B's
/// removal, and the lapsed change goes with it.
#[test]
fn a_cancel_under_the_policy_clears_the_lapsed_changes() {
    let s = world(&[a(), b(), c()]);
    let one = ok(&s, &signed(&remove(&a()), &c(), None, &[], 0));
    let (first_id, first_due) = only(&one);
    let t1 = T0 + 2 * DAY_MS;
    let at = |t: u64| Block { height: 50, time_ms: t };
    let ok_at = |st: &State, bytes: &[u8], t: u64| {
        let (code, detail, after) = run_in(st, bytes, at(t)).unwrap_or_else(|e| panic!("inadmissible: {e}"));
        assert_eq!((code, detail), (0, 0), "0x{code:04X}");
        after
    };
    let two = ok_at(&one, &signed_from(&remove(&b()), &c(), &c(), None, &[], 1, t1), t1);
    let second = pending(&two).iter().find(|(id, _)| *id != first_id).unwrap().0;
    let members =
        [a(), b(), c()].iter().map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(&w.address()) }).collect();
    let all = vec![m(0), m(1), m(2), PolicyNode::new(node::ALL, vec![0, 1, 2], vec![])];
    let any = vec![m(0), m(1), m(2), PolicyNode::new(node::ANY, vec![0, 1, 2], vec![])];
    let first = Policy::from_rules(members, vec![(class::MONEY, all), (class::POLICY, any)]);
    let policy = ok_at(&two, &signed_from(&Op::PolicySet(first), &a(), &a(), None, &[b()], 0, t1), t1);
    assert!(records::exists(&policy, &keys::account_policy(&X)).unwrap());
    assert_eq!(pending(&policy).len(), 2, "both still wait");
    let after_due = run_due(&policy, first_due);
    let l = lapsed(&after_due);
    assert_eq!(l.len(), 1);
    assert_eq!((l[0].0, l[0].1.reason), (first_id, lapse::POLICY));
    assert!(bound(&after_due, &a()));
    let t2 = bucket_end(first_due) + 1_000;
    let cancelled = ok_at(&after_due, &signed_from(&cancel(second), &a(), &a(), None, &[], 1, t2), t2);
    assert!(lapsed(&cancelled).is_empty() && pending(&cancelled).is_empty());
    assert!(!records::exists(&cancelled, &keys::control_change(&first_id)).unwrap());
}

// ---------------------------------------------------------------- kind 4 with principal zero

/// `op` signed by `w`'s own key for its address account (principal zero)
/// at T0, its fee limit 10 of the currency.
fn at_zero(op: &Op, w: &Wallet) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal: [0; 32],
        key_type: 1,
        key_id: w.key_id(),
        nonce: 0,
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
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

/// A POLICY_CANCEL of kind 4 that a wallet signs for its own address
/// account (principal zero), naming no identity and so no control change
/// (P61 1.40, "The definition", and 5.5's step 6 table, the network
/// draft A). Step 6 refuses it, 0x010D naming field 1, free, as the pool
/// and a block's admission both run it: signed by a wallet with no rules of
/// its own, and by the key of a wallet whose STOP rule that key meets
/// alone, the two ways a cancel at principal zero reaches the wallet
/// handler. A caller that admits it another way meets the handler's guard,
/// the same refusal, never a stop. The kind 4 for identity X, the control
/// rule's cancel, runs as before.
#[test]
fn a_kind_4_cancel_at_principal_zero_is_refused_never_a_stop() {
    let r = rules();
    assert!(r.control_rule() && r.wallet_policies());
    let mut s = world(&[a(), b(), c()]);
    for w in [a(), b()] {
        let (kind, holder) = (chain_state::keys::HolderKind::Address, address_word(&w.address()));
        chain_exec::money::credit(&mut s, kind, &holder, &r.currency_asset, 100 * ONE).unwrap();
    }
    take_wallet_policy(&mut s, &b(), false);
    let refused = Reject::field(codes::FIELD_RULE, 1, 0);
    let op = cancel([0x4c; 32]);
    let mut wrong = Vec::new();
    // The two ways to the wallet handler: a wallet with no rules
    // (`wallet::no_policy`), and one whose key meets its STOP rule, here
    // its POLICY rule, as it has no STOP rule of its own
    // (`WalletPolicy::stop_class`; POLICY_CANCEL is STOP in 1.29's table).
    for (who, w) in [("a wallet with no rules", a()), ("a wallet whose own key meets its STOP rule", b())] {
        let bytes = at_zero(&op, &w);
        let got = tx::admit_signed_at(&s, &bytes, &r, &block(), &Native).map(|_| ());
        if got != Err(Fail::Rule(refused)) {
            wrong.push(format!("{who}, step 6: {got:?}"));
        }
        // Admitted another way, past step 6: the wallet handler refuses it.
        let tx = SignedTx::decode(&bytes).unwrap();
        let tx_id = tx.tx_id().unwrap();
        let adm = chain_tx::envelope::Admitted { op: op.clone(), tx_id, size: bytes.len(), tx };
        let params = Params::new(r.clone());
        let tdh = HeldLists::new();
        let env = Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_signed(&s, &env, &adm, &[]) {
            Ok(TxOutcome::Executed(e)) if (e.code, e.detail) == (codes::FIELD_RULE, 1 << 16) => {}
            Ok(TxOutcome::Executed(e)) => wrong.push(format!("{who}, the handler: 0x{:04x} {}", e.code, e.detail)),
            Ok(TxOutcome::Inadmissible(e)) => wrong.push(format!("{who}, refused at step 9: {e}")),
            Err(e) => wrong.push(format!("{who}, the handler: a stop: {e}")),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // The control rule's own cancel, for identity X: as before, a change
    // that isn't there fails 0x1002 naming field 2.
    let (code, detail, _) = run(&s, &signed(&op, &a(), None, &[], 0)).unwrap();
    assert_eq!((code, detail), (codes::NOT_FOUND, 2 << 16));
}

/// `rules()` with the strict reading of a record over it (chain-tx's
/// `wallet_record`).
fn strict_rules() -> Rules {
    let mut r = rules();
    let mut d = chain_tx::versions::Definition::of(&r);
    chain_tx::wallet_record::open(&mut d);
    r.define(&d);
    assert!(r.wallet_record_strict && r.control_rule());
    r
}

/// Steps 1 to 10 of `bytes` under `r` with section 6's fee step, at rule
/// version 1's base fees: the executed result, or why not.
fn charged_in(s: &State, r: &Rules, bytes: &[u8]) -> Result<chain_exec::Executed, String> {
    use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
    let (adm, signers) = match tx::admit_signed_at(s, bytes, r, &block(), &Native) {
        Ok(x) => x,
        Err(Fail::Rule(e)) => return Err(format!("refused: {e}")),
        Err(Fail::Stop(e)) => return Err(format!("stopped: {e}")),
    };
    let fee_rules = FeeRules::v1();
    let base_fees = vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, r);
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_charged(s, &env, &adm, &signers.cosigners, &step) {
        Ok(TxOutcome::Executed(e)) => Ok(e),
        Ok(TxOutcome::Inadmissible(e)) => Err(format!("refused at step 9: {e}")),
        Err(e) => Err(format!("stopped: {e}")),
    }
}

/// A co-signer whose wallet record can't be read (an identity's
/// schemaVersion 1 record at its key): the control rule's check of its
/// wallet rule meters the record's bytes, then under the strict reading
/// fails the change, 0x1002, no field, its fee charged, and the next
/// transaction runs; under the rows before it the block stops, as shipped.
#[test]
fn a_cosigners_wallet_record_that_cant_be_read() {
    use chain_state::state::StateWrite;
    let mut s0 = world(&[a(), b(), c()]);
    let cur = rules().currency_asset;
    chain_exec::money::credit(&mut s0, chain_state::keys::HolderKind::Principal, &X, &cur, 1_000 * ONE).unwrap();
    let member = PolicyMember { kind: MEMBER_WALLET, id: address_word(&b().address()) };
    let policy = Policy::from_rules(vec![member], vec![(class::POLICY, vec![m(0)])]);
    let identity_record = typed::AccountPolicy { policy, pending: None, seq: 0 };
    let fields = typed::Record::to_fields(&identity_record);
    let value = records::encode_value(keys::family::ACCOUNT_POLICY, fields).unwrap();
    let bytes = signed(&remove(&c()), &a(), None, &[b()], 0);
    for (r, strict) in [(strict_rules(), true), (rules(), false)] {
        let mut s = s0.fork();
        s.set(&wallet::key(&b().address()), value.clone()).unwrap();
        let got = charged_in(&s, &r, &bytes);
        if !strict {
            assert!(got.as_ref().is_err_and(|m| m.starts_with("stopped")), "as shipped: {got:?}");
            continue;
        }
        let e = got.unwrap_or_else(|m| panic!("strict: {m}"));
        assert_eq!((e.code, e.detail), (codes::NOT_FOUND, 0), "strict");
        assert!(e.fee.as_ref().expect("charged").charge > 0, "its fee charged");
        let mut after = s.fork();
        after.apply(&e.diff).unwrap();
        // The next transaction runs: A alone proposes C's removal, which
        // waits, as with no co-signer it always does.
        let next = charged_in(&after, &r, &signed(&remove(&c()), &a(), None, &[], 1));
        assert_eq!(next.map(|e| (e.code, e.detail)), Ok((0, 0)), "the next transaction runs");
    }
}

/// `w` takes a wallet policy of its own over `w` and K: MONEY and POLICY
/// both of them, STOP K alone, so K's key alone meets STOP and nothing
/// else.
fn take_stop_policy(s: &mut State, w: &Wallet) {
    let ws = [w.clone(), k()];
    let members = ws.iter().map(|x| PolicyMember { kind: MEMBER_WALLET, id: address_word(&x.address()) }).collect();
    let both = || vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
    let classes = vec![(class::MONEY, both()), (class::POLICY, both()), (class::STOP, vec![m(1)])];
    let policy = WalletPolicy::from_rules(members, classes, ONE, 7);
    wallet::put(s, &w.address(), &WalletRecord::first(policy), false).unwrap();
}

/// Steps 1 to 6 alone (`envelope::admit`), then step 9 on with section 6's
/// fee step under `r`: what a caller that admits another way gets.
fn charged_elsewhere(s: &State, r: &Rules, bytes: &[u8]) -> Result<chain_exec::Executed, String> {
    use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
    let adm = chain_tx::envelope::admit(bytes, r).map_err(|e| format!("steps 1 to 6: {e}"))?;
    let fee_rules = FeeRules::v1();
    let base_fees = vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, false, r);
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_charged(s, &env, &adm, &[], &step) {
        Ok(TxOutcome::Executed(e)) => Ok(e),
        Ok(TxOutcome::Inadmissible(e)) => Err(format!("refused: {e}")),
        Err(e) => Err(format!("stopped: {e}")),
    }
}

/// `s` after a step's outcome: an executed transaction's writes applied,
/// a refused one's none.
fn state_after(s: &State, got: &Result<chain_exec::Executed, String>) -> State {
    let mut out = s.fork();
    if let Ok(e) = got {
        out.apply(&e.diff).unwrap();
    }
    out
}

/// B's balance and X's: what a cancel for X through B's rules may spend.
fn b_and_x(s: &State) -> (u128, u128) {
    let cur = rules().currency_asset;
    let at = |kind, holder: &B32| chain_exec::money::balance(s, kind, holder, &cur).unwrap();
    let addr = chain_state::keys::HolderKind::Address;
    (at(addr, &address_word(&b().address())), at(chain_state::keys::HolderKind::Principal, &X))
}

/// X with no policy and its one pending change, A alone proposing C's
/// removal; B, funded, under `take_stop_policy`, so K alone meets its STOP
/// rule. X holds nothing, so B pays X's fees. The change's id.
fn stop_key_world() -> (State, B32) {
    let mut s = world(&[a(), b(), c()]);
    let cur = rules().currency_asset;
    let holder = address_word(&b().address());
    chain_exec::money::credit(&mut s, chain_state::keys::HolderKind::Address, &holder, &cur, 100 * ONE).unwrap();
    take_stop_policy(&mut s, &b());
    let s = ok(&s, &signed(&remove(&c()), &a(), None, &[], 0));
    let (id, _) = only(&s);
    (s, id)
}

/// A POLICY_CANCEL of kind 4 for X that K signs through B's rules, K's key
/// meeting B's STOP rule alone, X with no policy. Under the strict reading
/// (P61 1.29) step 9 takes it only when its handler
/// would cancel a change: with no ControlChange under its id, with X's
/// change made another identity's, and with X's change no longer PENDING,
/// it is refused at admission and for a caller that admits another way with
/// the handler's own refusal, 0x1002 naming field 2, free: B's balance and
/// X's as they were. Without the flag, as shipped, the handler refuses
/// each, its fee taken from B.
#[test]
fn a_control_cancel_by_a_stop_key_with_no_change_to_cancel_is_refused_free() {
    let (s0, id) = stop_key_world();
    let key = keys::control_change(&id);
    let changed = |f: &dyn Fn(&mut ControlChange)| {
        let mut s = s0.fork();
        let mut change = typed::get::<ControlChange, _>(&s, &key).unwrap();
        f(&mut change);
        typed::put(&mut s, &key, &change).unwrap();
        s
    };
    let cases = [
        ("no change under its id", s0.fork(), [0x4d; 32]),
        ("X's change made another identity's", changed(&|c: &mut ControlChange| c.principal_id = [0x77; 32]), id),
        ("X's change lapsed", changed(&|c: &mut ControlChange| c.status = ControlChange::LAPSED), id),
    ];
    let refused = format!("refused: {}", Reject::field(codes::NOT_FOUND, 2, 0));
    for (name, s, change) in cases {
        let bytes = signed_as(&cancel(change), &b(), &k(), None, &[], 0);
        let before = b_and_x(&s);
        for got in [charged_in(&s, &strict_rules(), &bytes), charged_elsewhere(&s, &strict_rules(), &bytes)] {
            assert_eq!(b_and_x(&state_after(&s, &got)), before, "{name}: B's balance and X's as they were");
            assert_eq!(got.map(|e| e.code), Err(refused.clone()), "{name}");
        }
        let shipped = charged_in(&s, &rules(), &bytes).unwrap_or_else(|m| panic!("{name}, as shipped: {m}"));
        assert_eq!((shipped.code, shipped.detail), (codes::NOT_FOUND, 2 << 16), "{name}, as shipped");
        let mut after = s.fork();
        after.apply(&shipped.diff).unwrap();
        assert!(b_and_x(&after).0 < before.0, "{name}, as shipped: B paid the fee");
    }
}

/// The same cancel naming X's pending change, B Senior (bound by the
/// import): admitted under the strict reading, as without it, and the
/// change cancelled; on the STOP path it is free, so B's fee allowance
/// counts nothing (no FeeSpend written).
#[test]
fn a_control_cancel_by_a_stop_key_of_a_pending_change_cancels_it_uncounted() {
    let (s, id) = stop_key_world();
    let bytes = signed_as(&cancel(id), &b(), &k(), None, &[], 0);
    let spend = keys::fee_spend(&address_word(&b().address()));
    for (r, name) in [(strict_rules(), "strict"), (rules(), "as shipped")] {
        let e = charged_in(&s, &r, &bytes).unwrap_or_else(|m| panic!("{name}: {m}"));
        assert_eq!((e.code, e.detail), (0, 0), "{name}");
        let mut after = s.fork();
        after.apply(&e.diff).unwrap();
        assert!(pending(&after).is_empty(), "{name}: the change cancelled");
        assert!(!records::exists(&after, &spend).unwrap(), "{name}: uncounted");
    }
}

/// The same cancel by K through J's rules, J bound to X today by a join,
/// so on probation, not Senior, K's key meeting J's STOP rule alone, naming
/// X's pending change, X with no policy. Its handler would refuse it,
/// 0x2116 naming the signatures at 1, since a cancel for an identity with
/// no policy needs a Senior wallet; under the strict reading step 9 does,
/// with that refusal, at admission and for a caller that admits another
/// way, free: J's balance and X's as they were. Without the flag, as
/// shipped, the handler refuses it, its fee taken from J.
#[test]
fn a_control_cancel_by_a_stop_key_of_a_wallet_not_yet_senior_is_refused_free() {
    let mut s = world(&[a(), b(), c()]);
    membership::bind(&mut s, &X, &j().address(), membership::VIA_JOINED, N, 1, rules().ptdh()).unwrap();
    let cur = rules().currency_asset;
    let holder = address_word(&j().address());
    chain_exec::money::credit(&mut s, chain_state::keys::HolderKind::Address, &holder, &cur, 100 * ONE).unwrap();
    take_stop_policy(&mut s, &j());
    let s = ok(&s, &signed(&remove(&c()), &a(), None, &[], 0));
    let (id, _) = only(&s);
    let at = |s: &State| {
        let j_holds = chain_exec::money::balance(s, chain_state::keys::HolderKind::Address, &holder, &cur).unwrap();
        (j_holds, chain_exec::money::balance(s, chain_state::keys::HolderKind::Principal, &X, &cur).unwrap())
    };
    let bytes = signed_as(&cancel(id), &j(), &k(), None, &[], 0);
    let refused = format!("refused: {}", Reject::signatures(codes::NOT_SENIOR, 1));
    let before = at(&s);
    for got in [charged_in(&s, &strict_rules(), &bytes), charged_elsewhere(&s, &strict_rules(), &bytes)] {
        assert_eq!(at(&state_after(&s, &got)), before, "J's balance and X's as they were");
        assert_eq!(got.map(|e| e.code), Err(refused.clone()));
    }
    let shipped = charged_in(&s, &rules(), &bytes).unwrap_or_else(|m| panic!("as shipped: {m}"));
    assert_eq!((shipped.code, shipped.detail), (codes::NOT_SENIOR, Reject::signatures(codes::NOT_SENIOR, 1).detail));
    let mut after = s.fork();
    after.apply(&shipped.diff).unwrap();
    assert!(at(&after).0 < before.0, "as shipped: J paid the fee");
    assert_eq!(only(&after).0, id, "the change still pending");
}
