//! Identity policies under native membership (P61 1.9 with the shared
//! accounts row's definition, `chain_tx::multisig::open`), from signed
//! bytes to state: admission (steps 1 to 8), step 9 and the handlers, under
//! `Rules::multisig_preview`, and the same bytes under the pTDH row's rule
//! set, which has no `open`.
//!
//! - An identity's first POLICY_SET needs every wallet bound to it.
//! - The stolen-wallet case: identity X of wallets A, B and C under "any
//!   2 of A, B, C"; C is stolen. A and B remove C at once and the policy
//!   becomes ALL over A and B; C alone can neither remove A nor add a
//!   wallet; A and B add one.
//! - A wallet leaving itself: while a rule in force or pending names it,
//!   only as a POLICY operation (the rule version 9 section), so one
//!   stolen member cannot rewrite the policy or drop a waiting recovery
//!   by leaving; a wallet no rule names still leaves alone. The policy
//!   then follows 1.9's unbinding rule.
//! - Without `open`: IDENTITY_JOIN with co-signers fails step 5 (0x010F,
//!   item 3) and removing another wallet fails 0x2112, as before.

use chain_exec::membership;
use chain_exec::policy;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AccountPolicy, IdentityImport, LeftAt, PendingPolicy, Principal};
use chain_exec::{tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::keys::HolderKind;
use chain_state::{keys, records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::B32;
use chain_tx::header::{SigEntry, TxHeader, ROLE_JOINER};
use chain_tx::ops::{IdentityJoin, IdentityRemove, Op, PolicyCancel, ProfileReplace, CANCEL_WEAKENING};
use chain_tx::rules::Rules;
use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;

const NETWORK: B32 = [0x79; 32];
const X: B32 = [0xa9; 32];
const T0: u64 = 1_800_000_000_000;

fn wallet(name: &str) -> Wallet {
    Wallet::from_seed(format!("rv9 identity policies wallet {name}").as_bytes())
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
/// A wallet joining X.
fn j() -> Wallet {
    wallet("J")
}

fn multisig() -> Rules {
    Rules::multisig_preview(NETWORK)
}

/// X with A, B and C bound natively and the import completed. No policy.
fn world(rules: &Rules) -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: a().address(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&X), &pr).unwrap();
    for w in [a(), b(), c()] {
        membership::bind(&mut s, &X, &w.address(), membership::VIA_JOINED, 0, 1, rules.ptdh()).unwrap();
    }
    s
}

fn member(w: &Wallet) -> PolicyMember {
    PolicyMember { kind: 1, id: w.key_id() }
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(1, vec![], vec![i])
}

/// "Any k of" `ws`, for MONEY and POLICY.
fn k_of(k: u8, ws: &[Wallet]) -> Policy {
    let n = ws.len() as u8;
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..n).map(m).collect();
        nodes.push(PolicyNode::new(4, (0..n).collect(), vec![k]));
        nodes
    };
    Policy::from_rules(ws.iter().map(member).collect(), vec![(1, rule()), (2, rule())])
}

/// ALL over `ws`, for MONEY and POLICY: 1.9's rewrite after an unbinding.
fn all_of(ws: &[Wallet]) -> Policy {
    let n = ws.len() as u8;
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..n).map(m).collect();
        if n > 1 {
            nodes.push(PolicyNode::new(2, (0..n).collect(), vec![]));
        }
        nodes
    };
    Policy::from_rules(ws.iter().map(member).collect(), vec![(1, rule()), (2, rule())])
}

/// `op` for X, signed by `by` as entry 0, then IDENTITY_JOIN's joiner when
/// `joiner` is given, then `cosigners` in ascending address order, as step
/// 8 asks. Each signer's own nonce namespace, nonce `nonce`.
fn signed(op: &Op, by: &Wallet, joiner: Option<&Wallet>, cosigners: &[Wallet], nonce: u64) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal: X,
        key_type: 1,
        key_id: by.key_id(),
        nonce,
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
    if let Some(jw) = joiner {
        sigs.push(SigEntry { role: ROLE_JOINER, ..jw.entry(&id) });
    }
    sigs.extend(co.iter().map(|w| w.cosigner_entry(&id)));
    tx.signatures = sigs;
    tx.encode().unwrap()
}

/// Steps 1 to 10 under `rules`.
fn outcome(s: &State, rules: &Rules, bytes: &[u8]) -> TxOutcome {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let (a, signers) = match tx::admit_signed_at(s, bytes, rules, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return TxOutcome::Inadmissible(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let params = Params::new(rules.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    tx::execute_signed(s, &env, &a, &signers.cosigners).unwrap()
}

/// A transaction step 9 admits: its code and detail, and the state after.
fn run(s: &State, rules: &Rules, bytes: &[u8]) -> (u16, u32, State) {
    match outcome(s, rules, bytes) {
        TxOutcome::Executed(e) => {
            let mut after = s.fork();
            after.apply(&e.diff).unwrap();
            (e.code, e.detail, after)
        }
        TxOutcome::Inadmissible(r) => panic!("inadmissible at step 9: {r}"),
    }
}

fn refused(s: &State, rules: &Rules, bytes: &[u8]) -> Reject {
    match outcome(s, rules, bytes) {
        TxOutcome::Inadmissible(r) => r,
        TxOutcome::Executed(e) => panic!("executed: 0x{:04X}", e.code),
    }
}

fn record(s: &State) -> Option<AccountPolicy> {
    policy::record(s, &X).unwrap()
}

fn bound(s: &State, w: &Wallet) -> bool {
    policy::bound_to(s, &w.address()).unwrap() == Some(X)
}

fn threshold() -> Reject {
    Reject::signatures(codes::SIGNER_THRESHOLD, 0)
}

/// X under "any 2 of A, B, C", set by all three.
fn two_of_three() -> State {
    let r = multisig();
    let s = world(&r);
    let set = Op::PolicySet(k_of(2, &[a(), b(), c()]));
    let (code, _, s) = run(&s, &r, &signed(&set, &a(), None, &[b(), c()], 0));
    assert_eq!(code, 0);
    s
}

#[test]
fn the_first_policy_needs_every_wallet() {
    let r = multisig();
    let s = world(&r);
    let set = Op::PolicySet(k_of(2, &[a(), b(), c()]));
    // One wallet, or two of three: 0x0212, the signature list.
    assert_eq!(refused(&s, &r, &signed(&set, &a(), None, &[], 0)), threshold());
    assert_eq!(refused(&s, &r, &signed(&set, &a(), None, &[b()], 0)), threshold());
    // A wallet that is not X's names its entry: 0x0205.
    let d = wallet("D");
    let mut co = vec![b(), d.clone()];
    co.sort_by_key(|w| w.address());
    let at = co.iter().position(|w| w.address() == d.address()).unwrap() as u32 + 2;
    assert_eq!(refused(&s, &r, &signed(&set, &a(), None, &co, 0)), Reject::signatures(codes::KEY_NOT_BOUND, at));
    // All three: in force at once, seq 0.
    let (code, _, after) = run(&s, &r, &signed(&set, &a(), None, &[b(), c()], 0));
    assert_eq!(code, 0);
    let rec = record(&after).unwrap();
    assert_eq!((rec.policy, rec.pending, rec.seq), (k_of(2, &[a(), b(), c()]), None, 0));
    // A one-wallet identity sets its first policy alone.
    let mut one = world(&r);
    for w in [b(), c()] {
        membership::unbind(&mut one, &X, &w.address(), &r).unwrap();
    }
    let solo = Op::PolicySet(k_of(1, &[a()]));
    assert_eq!(run(&one, &r, &signed(&solo, &a(), None, &[], 0)).0, 0);
}

#[test]
fn a_stolen_wallet_is_removed_by_the_other_two() {
    let r = multisig();
    let s = two_of_three();
    // C alone removing A: 0x0212 at step 9.
    let remove_a = Op::IdentityRemove(IdentityRemove { wallet: a().address() });
    assert_eq!(refused(&s, &r, &signed(&remove_a, &c(), None, &[], 0)), threshold());
    // C alone adding a wallet of its own: 0x0212.
    let join = Op::IdentityJoin(IdentityJoin { wallet: j().address() });
    assert_eq!(refused(&s, &r, &signed(&join, &c(), Some(&j()), &[], 0)), threshold());
    // C with a wallet that is not X's: 0x0205 naming that co-signer.
    let thief = wallet("thief");
    let r2 = refused(&s, &r, &signed(&remove_a, &c(), None, &[thief], 0));
    assert_eq!(r2.code, codes::KEY_NOT_BOUND);
    // A and B remove C at once: C unbound, its wait started, and the policy
    // ALL over A and B, seq 1.
    let remove_c = Op::IdentityRemove(IdentityRemove { wallet: c().address() });
    let (code, detail, after) = run(&s, &r, &signed(&remove_c, &a(), None, &[b()], 1));
    assert_eq!((code, detail), (0, 0));
    assert!(!bound(&after, &c()) && bound(&after, &a()) && bound(&after, &b()));
    assert_eq!(membership::left(&after, &c().address()).unwrap(), Some(LeftAt { left_ms: T0 + 1_000, from: X }));
    let rec = record(&after).unwrap();
    assert_eq!((rec.policy, rec.pending, rec.seq), (all_of(&[a(), b()]), None, 1));
    assert_eq!(typed::get::<Principal, _>(&after, &keys::principal(&X)).unwrap().wallets, 2);
    // C can no longer sign for X at all.
    let profile = Op::ProfileReplace(ProfileReplace {
        expected_version: 0,
        doc_cid: [vec![0x01, 0x55, 0x12, 0x20], vec![7; 32]].concat(),
    });
    assert_eq!(refused(&after, &r, &signed(&profile, &c(), None, &[], 0)).code, codes::KEY_NOT_BOUND);
    // The POLICY rule is now A and B: A alone cancels nothing.
    let cancel = Op::PolicyCancel(PolicyCancel { kind: CANCEL_WEAKENING, proposal_id: [0; 32] });
    assert_eq!(refused(&after, &r, &signed(&cancel, &a(), None, &[], 2)), threshold());
    // A and B add a wallet: J bound, as a non-member, the policy unchanged.
    let (code, _, joined) = run(&after, &r, &signed(&join, &a(), Some(&j()), &[b()], 2));
    assert_eq!(code, 0);
    assert!(bound(&joined, &j()));
    assert_eq!(record(&joined).unwrap().policy, all_of(&[a(), b()]));
}

#[test]
fn a_member_leaves_itself_only_under_the_policy_rule() {
    let r = multisig();
    let s = two_of_three();
    let leave = Op::IdentityRemove(IdentityRemove { wallet: a().address() });
    // The policy names A, so A's removal of itself is a POLICY operation:
    // A alone fails 0x0212.
    assert_eq!(refused(&s, &r, &signed(&leave, &a(), None, &[], 1)), threshold());
    // A with B meets "any 2 of A, B, C": A unbound, the policy ALL over B
    // and C, seq 1.
    let (code, _, after) = run(&s, &r, &signed(&leave, &a(), None, &[b()], 1));
    assert_eq!(code, 0);
    assert!(!bound(&after, &a()));
    let rec = record(&after).unwrap();
    assert_eq!((rec.policy, rec.seq), (all_of(&[b(), c()]), 1));
    // The anchor moved to the lowest remaining address.
    let anchor = typed::get::<Principal, _>(&after, &keys::principal(&X)).unwrap().anchor;
    assert_eq!(anchor, b().address().min(c().address()));
    // Under ALL over B and C, B leaves only with C: then the policy is ALL
    // over C alone, seq 2, and C, its one member, signs alone.
    let leave_b = Op::IdentityRemove(IdentityRemove { wallet: b().address() });
    assert_eq!(refused(&after, &r, &signed(&leave_b, &b(), None, &[], 0)), threshold());
    let (code, _, after) = run(&after, &r, &signed(&leave_b, &b(), None, &[c()], 0));
    assert_eq!(code, 0);
    assert_eq!(record(&after).map(|x| (x.policy, x.seq)), Some((all_of(&[c()]), 2)));
}

/// A recovery a stolen wallet cannot drop by leaving: X of A to E under
/// MONEY and POLICY "both of A and B" and RECOVERY "2 of C, D, E", with a
/// recovery waiting. E, stolen,
/// leaving alone would rewrite every rule to ALL over the rest (1.9's
/// unbinding rule) and drop the recovery, locking X once another key is
/// lost; a rule names E, so its removal is a POLICY operation. J, which no
/// rule names, still leaves alone, and the policy and the recovery stay.
#[test]
fn a_named_wallet_cannot_leave_alone_and_drop_a_recovery() {
    let r = multisig();
    let mut s = world(&r);
    let (d, e, jw) = (wallet("D"), wallet("E"), j());
    for w in [&d, &e, &jw] {
        membership::bind(&mut s, &X, &w.address(), membership::VIA_JOINED, 0, 1, r.ptdh()).unwrap();
    }
    let ab = || vec![m(0), m(1), PolicyNode::new(2, vec![0, 1], vec![])];
    let cde = vec![m(2), m(3), m(4), PolicyNode::new(4, vec![0, 1, 2], vec![2])];
    let members = vec![member(&a()), member(&b()), member(&c()), member(&d), member(&e)];
    let pol = Policy::from_rules(members, vec![(1, ab()), (2, ab()), (3, cde)]);
    let to_cd = Policy::from_rules(vec![member(&c()), member(&d)], vec![(1, ab()), (2, ab())]);
    let waiting = PendingPolicy { kind: PendingPolicy::RECOVERY, policy: to_cd, applies_at_ms: T0 + 7 * 86_400_000 };
    let held = AccountPolicy { policy: pol, pending: Some(waiting), seq: 0 };
    policy::put(&mut s, &X, &held).unwrap();
    let leave = |w: &Wallet| Op::IdentityRemove(IdentityRemove { wallet: w.address() });
    // E alone: 0x0212, and the recovery stays as it was.
    assert_eq!(refused(&s, &r, &signed(&leave(&e), &e, None, &[], 0)), threshold());
    assert_eq!(record(&s).as_ref(), Some(&held));
    // E with C and D, the RECOVERY rule's signers, is no POLICY quorum.
    assert_eq!(refused(&s, &r, &signed(&leave(&e), &e, None, &[c(), wallet("D")], 0)), threshold());
    // A and B remove E: the POLICY rule consents.
    let (code, _, after) = run(&s, &r, &signed(&leave(&e), &a(), None, &[b()], 0));
    assert_eq!(code, 0);
    assert!(!bound(&after, &e));
    // J leaves alone; the policy, the recovery and seq are unchanged.
    let (code, _, after) = run(&s, &r, &signed(&leave(&jw), &jw, None, &[], 0));
    assert_eq!(code, 0);
    assert!(!bound(&after, &jw));
    assert_eq!(record(&after), Some(held.clone()));
    // A recovery that would name J: J, named by the pending change alone,
    // is no member of the policy in force and cannot be entry 0 of its own
    // removal (0x0205, item 1); A and B remove it.
    let mut named = s.fork();
    let to_cj = Policy::from_rules(vec![member(&c()), member(&jw)], vec![(1, ab()), (2, ab())]);
    let waiting = PendingPolicy { kind: PendingPolicy::RECOVERY, policy: to_cj, applies_at_ms: T0 + 7 * 86_400_000 };
    policy::put(&mut named, &X, &AccountPolicy { pending: Some(waiting), ..held }).unwrap();
    let refusal = refused(&named, &r, &signed(&leave(&jw), &jw, None, &[], 0));
    assert_eq!(refusal, Reject::signatures(codes::KEY_NOT_BOUND, 1));
    let (code, _, after) = run(&named, &r, &signed(&leave(&jw), &a(), None, &[b()], 0));
    assert_eq!(code, 0);
    assert!(!bound(&after, &jw));
}

#[test]
fn removing_another_wallet_with_no_policy_is_0x2112() {
    let r = multisig();
    let s = world(&r);
    let remove_b = Op::IdentityRemove(IdentityRemove { wallet: b().address() });
    let (code, detail, after) = run(&s, &r, &signed(&remove_b, &a(), None, &[], 0));
    assert_eq!((code, detail), (codes::REMOVE_NOT_SELF, 1 << 16));
    assert!(bound(&after, &b()));
    // Co-signers on it with no policy: 0x010F at step 9, the first co-signer.
    assert_eq!(
        refused(&s, &r, &signed(&remove_b, &a(), None, &[c()], 0)),
        Reject::signatures(codes::SIGNATURE_LIST, 2)
    );
    // A join by one wallet, with no policy, as before.
    let join = Op::IdentityJoin(IdentityJoin { wallet: j().address() });
    assert_eq!(run(&s, &r, &signed(&join, &a(), Some(&j()), &[], 0)).0, 0);
    // With co-signers and no policy: 0x010F naming the first co-signer,
    // item 3 after the joiner.
    assert_eq!(
        refused(&s, &r, &signed(&join, &a(), Some(&j()), &[b()], 0)),
        Reject::signatures(codes::SIGNATURE_LIST, 3)
    );
}

#[test]
fn without_open_a_join_takes_no_cosigner_and_removal_is_self_only() {
    let r = Rules::ptdh_preview(NETWORK);
    assert!(!r.identity_policies());
    let s = world(&r);
    let join = Op::IdentityJoin(IdentityJoin { wallet: j().address() });
    // Step 5: a third entry is item 3, max_cosigners 0.
    assert_eq!(
        refused(&s, &r, &signed(&join, &a(), Some(&j()), &[b()], 0)),
        Reject::signatures(codes::SIGNATURE_LIST, 3)
    );
    let remove_b = Op::IdentityRemove(IdentityRemove { wallet: b().address() });
    let (code, detail, _) = run(&s, &r, &signed(&remove_b, &a(), None, &[], 0));
    assert_eq!((code, detail), (codes::REMOVE_NOT_SELF, 1 << 16));
    // A first POLICY_SET is no operation of the row: 0x0107 at step 1.
    let set = Op::PolicySet(k_of(2, &[a(), b(), c()]));
    assert_eq!(refused(&s, &r, &signed(&set, &a(), None, &[b(), c()], 0)), Reject::new(codes::UNKNOWN_VERSION));
}

#[test]
fn the_remove_charges_its_policy_reads() {
    // Under identity policies the handler reads X's AccountPolicy (12 RU a
    // byte) and, when the policy in force names the wallet, the other
    // members' bindings at the read price. A self-removal with no policy
    // pays an absent read. Under the policy C, which it names, leaves only
    // with the POLICY rule: A co-signs, whose reads opWork adds.
    let r = multisig();
    let p = r.prices();
    let op_work = |s: &State, bytes: &[u8]| match outcome(s, &r, bytes) {
        TxOutcome::Executed(e) => (e.code, e.op_work),
        TxOutcome::Inadmissible(r) => panic!("{r}"),
    };
    let leave_c = Op::IdentityRemove(IdentityRemove { wallet: c().address() });
    let none = world(&r);
    let (code, without) = op_work(&none, &signed(&leave_c, &c(), None, &[], 0));
    assert_eq!(code, 0);
    let s = two_of_three();
    let bytes = tx::policy_read_bytes(&s, &X).unwrap().unwrap();
    let (code, with) = op_work(&s, &signed(&leave_c, &c(), None, &[a()], 0));
    assert_eq!(code, 0);
    // Step 9's read of the record and the handler's, less the absent read,
    // A's and B's bindings, and the co-signer's reads.
    let policy = chain_tx::work::policy_read(bytes);
    assert_eq!(with - without, 2 * policy - p.absent() + 2 * p.read() + p.cosigner());
    // Admission covers the handler's worst: the record at its CE maximum,
    // 15 bindings, and the rewrite's growth.
    let sig = [SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
    let bound = |rules: &Rules| chain_tx::work::admission_bound(&leave_c, &sig, rules, true).unwrap();
    let ptdh = Rules::ptdh_preview(NETWORK);
    let growth = chain_tx::work::POLICY_REWRITE_GROWTH_BYTES * u64::from(r.state_ru_per_byte);
    assert_eq!(bound(&r) - bound(&ptdh), chain_tx::work::unbinding_policy_most(p) + growth);
    assert!(records::exists(&s, &keys::account_policy(&X)).unwrap());
}

/// The devnet case's AccountPolicy bytes (tools/devnet/multisig_devnet.py,
/// `account_policy_value`, its Python CE encoder) are state's own: a 2-of-3
/// policy with no pending change, the same with a WEAKENING to "any one"
/// pending, and 1.9's ALL over two members at `seq` 1.
#[test]
fn the_devnet_cases_policy_bytes_are_states() {
    use chain_exec::typed::PendingPolicy;
    let (a, b, c) = ([0x11u8; 20], [0x22u8; 20], [0x33u8; 20]);
    let members = |ws: &[[u8; 20]]| -> Vec<PolicyMember> {
        ws.iter().map(|w| PolicyMember { kind: 1, id: chain_tx::hash::address_word(w) }).collect()
    };
    let k_of = |k: u8, n: u8| -> Vec<PolicyNode> {
        let mut nodes: Vec<PolicyNode> = (0..n).map(m).collect();
        nodes.push(PolicyNode::new(4, (0..n).collect(), vec![k]));
        nodes
    };
    let all_of = |n: u8| -> Vec<PolicyNode> {
        let mut nodes: Vec<PolicyNode> = (0..n).map(m).collect();
        nodes.push(PolicyNode::new(2, (0..n).collect(), vec![]));
        nodes
    };
    let two = Policy::from_rules(members(&[a, b, c]), vec![(1, k_of(2, 3)), (2, k_of(2, 3))]);
    let one = Policy::from_rules(members(&[a, b, c]), vec![(1, k_of(1, 3)), (2, k_of(2, 3))]);
    let pair = Policy::from_rules(members(&[a, b]), vec![(1, all_of(2)), (2, all_of(2))]);
    let pending = PendingPolicy { kind: PendingPolicy::WEAKENING, policy: one, applies_at_ms: 1_800_000_172_800_000 };
    let x: B32 = [0xa9; 32];
    let want = [
        (AccountPolicy { policy: two.clone(), pending: None, seq: 0 }, "0x0109000101000000030100000000000000000000000011111111111111111111111111111111111111110100000000000000000000000022222222222222222222222222222222222222220100000000000000000000000033333333333333333333333333333333333333330000000801010000000000000001000101000000000000000101010100000000000000010201040000000300010200000001020201000000000000000100020100000000000000010102010000000000000001020204000000030001020000000102000000000000000000"),
        (AccountPolicy { policy: two, pending: Some(pending), seq: 1 }, "0x01090001010000000301000000000000000000000000111111111111111111111111111111111111111101000000000000000000000000222222222222222222222222222222222222222201000000000000000000000000333333333333333333333333333333333333333300000008010100000000000000010001010000000000000001010101000000000000000102010400000003000102000000010202010000000000000001000201000000000000000101020100000000000000010202040000000300010200000001020101010000000301000000000000000000000000111111111111111111111111111111111111111101000000000000000000000000222222222222222222222222222222222222222201000000000000000000000000333333333333333333333333333333333333333300000008010100000000000000010001010000000000000001010101000000000000000102010400000003000102000000010102010000000000000001000201000000000000000101020100000000000000010202040000000300010200000001020006651732e538000000000000000001"),
        (AccountPolicy { policy: pair, pending: None, seq: 1 }, "0x010900010100000002010000000000000000000000001111111111111111111111111111111111111111010000000000000000000000002222222222222222222222222222222222222222000000060101000000000000000100010100000000000000010101020000000200010000000002010000000000000001000201000000000000000101020200000002000100000000000000000000000001"),
    ];
    for (i, (rec, hex)) in want.iter().enumerate() {
        let mut s = State::new();
        policy::put(&mut s, &x, rec).unwrap();
        let k = keys::account_policy(&x);
        assert_eq!(chain_tx::hash::hex(&k), format!("0x0109{}", "a9".repeat(32)), "the key");
        let v = chain_state::state::StateView::get(&s, &k).unwrap().unwrap();
        assert_eq!(chain_tx::hash::hex(&v), *hex, "case {i}");
    }
}

/// Steps 1 to 10 with section 6's fee step (chain-exec `fees`), at rule
/// version 1's base fees: the outcome and the wallet fee coverage chose.
fn charged(s: &State, rules: &Rules, bytes: &[u8]) -> (Result<chain_exec::Executed, Reject>, Option<[u8; 20]>) {
    use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let (a, signers) = match tx::admit_signed_at(s, bytes, rules, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return (Err(r), None),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let fee_rules = FeeRules::v1();
    let base = vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees: base, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, rules);
    let params = Params::new(rules.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    let out = match tx::execute_charged(s, &env, &a, &signers.cosigners, &step).unwrap() {
        TxOutcome::Executed(e) => Ok(e),
        TxOutcome::Inadmissible(r) => Err(r),
    };
    (out, step.wallet())
}

const ONE: u128 = 1_000_000_000_000_000_000;

fn credit(s: &mut State, kind: HolderKind, holder: &B32, amount: u128) {
    chain_exec::money::credit(s, kind, holder, &chain_tx::ids::asset_fake6529(), amount).unwrap();
}

fn debit(s: &mut State, kind: HolderKind, holder: &B32, amount: u128) {
    chain_exec::money::debit(s, kind, holder, &chain_tx::ids::asset_fake6529(), amount).unwrap();
}

fn holding(s: &State, kind: HolderKind, holder: &B32) -> u128 {
    chain_exec::money::balance(s, kind, holder, &chain_tx::ids::asset_fake6529()).unwrap()
}

/// The daily fee allowance under rule version 7's payer (P61 1.9 with the
/// shared accounts row): a stolen wallet's ungoverned operation counts
/// against X's allowance only when X's own balance pays its fee. When X's
/// leftover is short the wallet pays from its address, its own money, so
/// FeeSpend is neither checked nor written. With X paying and the day's
/// allowance spent, the same operation fails 0x0214.
#[test]
fn the_allowance_counts_only_what_the_account_pays() {
    let r = multisig();
    let mut s = two_of_three();
    credit(&mut s, HolderKind::Address, &c().key_id(), 50 * ONE);
    let profile = |v: u32| {
        Op::ProfileReplace(ProfileReplace {
            expected_version: v,
            doc_cid: [vec![0x01, 0x55, 0x12, 0x20], vec![v as u8 + 1; 32]].concat(),
        })
    };
    let fee_spend = |s: &State| chain_state::state::StateView::get(s, &keys::fee_spend(&X)).unwrap();
    // X's leftover is 0: C pays from its own address; nothing counted.
    let (out, wallet) = charged(&s, &r, &signed(&profile(0), &c(), None, &[], 0));
    let e = out.expect("admitted");
    assert_eq!((e.code, wallet), (0, Some(c().address())));
    s.apply(&e.diff).unwrap();
    assert_eq!(fee_spend(&s), None, "a wallet's own money is not X's allowance");
    let paid = e.fee.expect("charged").charge;
    assert_eq!(holding(&s, HolderKind::Address, &c().key_id()), 50 * ONE - paid);
    // X can pay: the charge counts.
    credit(&mut s, HolderKind::Principal, &X, 100 * ONE);
    let (out, wallet) = charged(&s, &r, &signed(&profile(1), &c(), None, &[], 1));
    let e = out.expect("admitted");
    assert_eq!((e.code, wallet), (0, None));
    s.apply(&e.diff).unwrap();
    assert!(fee_spend(&s).is_some(), "X's own balance paid: counted");
    // The day's allowance spent: with X paying, the next one fails 0x0214 ...
    let spent = chain_exec::typed::FeeSpend { day: ((T0 + 1_000) / 86_400_000) as u32, spent: 10 * ONE };
    typed::put(&mut s, &keys::fee_spend(&X), &spent).unwrap();
    let (out, _) = charged(&s, &r, &signed(&profile(2), &c(), None, &[], 2));
    assert_eq!(out.map(|e| e.code), Err(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
    // ... and with X's leftover short, C pays and is admitted.
    let x_all = holding(&s, HolderKind::Principal, &X);
    debit(&mut s, HolderKind::Principal, &X, x_all);
    let (out, wallet) = charged(&s, &r, &signed(&profile(2), &c(), None, &[], 2));
    let e = out.expect("admitted");
    assert_eq!((e.code, wallet), (0, Some(c().address())));
}

/// A shared account's fee (P61 1.9 with the shared accounts row): from its
/// own balance while it covers the reservation, else from entry 0's
/// wallet's address.
#[test]
fn a_shared_accounts_fee_from_itself_else_entry_0() {
    const S: B32 = [0x5c; 32];
    let r = multisig();
    let mut s = world(&r);
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
    let pol = k_of(2, &[a(), b(), c()]);
    policy::put(&mut s, &S, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    for w in [a(), b()] {
        records::write(&mut s, &keys::receivable(&w.address()), vec![]).unwrap();
    }
    credit(&mut s, HolderKind::Address, &a().key_id(), 5 * ONE);
    let to = |amount: u128| {
        Op::BalanceTransfer(chain_tx::ops::BalanceTransfer {
            asset_id: chain_tx::ids::asset_fake6529(),
            amount,
            recipient_kind: chain_tx::ops::RECIPIENT_ADDRESS,
            recipient: wallet("D").key_id(),
            memo: [0; 32],
        })
    };
    let for_s = |op: &Op, nonce: u64| {
        let header = TxHeader {
            rule_version: 1,
            principal: S,
            key_type: 1,
            key_id: a().key_id(),
            nonce,
            not_before: T0,
            expires_at: T0 + 60_000,
            fee_mode: 3,
            max_fee: 10 * ONE,
            max_work: 1_000_000,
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
        let (x, y) = (a(), b());
        tx.signatures = vec![x.entry(&id), y.cosigner_entry(&id)];
        tx.encode().unwrap()
    };
    // S rich: S pays the charge and the amount; A's address pays nothing.
    credit(&mut s, HolderKind::Principal, &S, 50 * ONE);
    let (out, wallet) = charged(&s, &r, &for_s(&to(ONE), 0));
    let e = out.expect("admitted");
    assert_eq!((e.code, wallet), (0, None));
    let charge = e.fee.expect("charged").charge;
    s.apply(&e.diff).unwrap();
    assert_eq!(holding(&s, HolderKind::Principal, &S), 49 * ONE - charge);
    assert_eq!(holding(&s, HolderKind::Address, &a().key_id()), 5 * ONE);
    // S short of the reservation: A, entry 0, pays from its address.
    let all = holding(&s, HolderKind::Principal, &S);
    debit(&mut s, HolderKind::Principal, &S, all - 1);
    let (out, wallet) = charged(&s, &r, &for_s(&to(1), 1));
    let e = out.expect("admitted");
    assert_eq!((e.code, wallet), (0, Some(a().address())));
    let charge = e.fee.expect("charged").charge;
    s.apply(&e.diff).unwrap();
    assert_eq!(holding(&s, HolderKind::Principal, &S), 0, "S sent its last unit");
    assert_eq!(holding(&s, HolderKind::Address, &a().key_id()), 5 * ONE - charge);
    assert_eq!(chain_state::state::StateView::get(&s, &keys::fee_spend(&S)).unwrap(), None);
}
