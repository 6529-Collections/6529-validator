//! The identity merges through steps 1 to 10 (P61, "Identity merges: rule
//! version 10"), from the section's signed examples (chain-tx's vendored
//! `vectors-merges.json`): each example's header and
//! body as the vector gives them, under rule version 7's rule set with
//! `merges::open` over its definition, the stand-in for the row that will
//! carry them, so each is signed again at the header's `ruleVersion` 7 by
//! the vectors' own wallets (chain-tx's tests/merges_admission.rs checks
//! the bytes signed at rule version 10). The vectors' network, the identity
//! import completed; p holds the wallets A and B, q C, D and E, and a
//! stranger F signs IDENTITY_MERGE_STEP with principal zero.
//!
//! Signed by every wallet of both sides, the merge executes: every entry
//! proven, q's wallets p's, q MERGING, its eight units run; then the
//! step, at its least `maxWork` for four units, runs four. Signed by A, B
//! and q's two lowest wallets, it passes steps 5 and 8 and step 9 refuses
//! it, 0x2115 naming the list: a side with no identity policy signs with
//! every wallet.

use chain_exec::membership;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{
    self, AccountPolicy, AddressBinding, Balance, Handle, IdentityImport, MergeWorkKeyed, Principal,
};
use chain_exec::{tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::{records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, unhex, B32};
use chain_tx::header::{SigEntry, ROLE_COSIGNER, ROLE_MERGE_SOURCE, ROLE_SIGNER};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::WalletPolicy;
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../chain-tx/vectors/spec/vectors-merges.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn b32(j: &Json) -> B32 {
    unhex(j.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn wallet(letter: &str) -> Wallet {
    Wallet::from_seed(format!("P61 merge wallet {letter}").as_bytes())
}

/// Rule version 7's rule set with the merges opened.
fn rules() -> Rules {
    let mut r = Rules::row7_preview(NETWORK_ID_VALIDATOR_2);
    let mut d = Definition::of(&r);
    chain_tx::merges::open(&mut d);
    r.define(&d);
    r.max_merged_aliases = 8;
    r
}

/// Inside both examples' window: 01:00:01 UTC on Fri 4 Dec 2026.
const BLOCK: Block = Block { height: 40, time_ms: 1_796_346_001_000 };
const RICH: u128 = 1_000_000_000_000_000_000_000;

fn identity(s: &mut State, id: &B32, ws: &[[u8; 20]], handle: &str) {
    let pr = Principal { kind: 1, status: 1, anchor: ws[0], handle: handle.into(), ..Principal::default() };
    typed::put(s, &keys::principal(id), &pr).unwrap();
    for w in ws {
        membership::bind(s, id, w, AddressBinding::ANCHOR, 2, 1, false).unwrap();
    }
    let h = Handle { principal_id: *id, status: Handle::CLAIMED, since: 1, reserved_until: 0 };
    typed::put(s, &keys::handle(handle), &h).unwrap();
}

/// p (A, B), q (C, D, E), A's address account rich, the import done.
fn genesis(v: &Json) -> (State, B32, B32) {
    let m = &v["identityMerge"];
    let (p, q) = (b32(&m["p"]), b32(&m["q"]));
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    identity(&mut s, &p, &[wallet("A").address(), wallet("B").address()], "pee");
    identity(&mut s, &q, &[wallet("C").address(), wallet("D").address(), wallet("E").address()], "queue");
    let k = keys::balance(HolderKind::Address, &address_word(&wallet("A").address()), &rules().currency_asset);
    typed::put(&mut s, &k, &Balance { amount: RICH }).unwrap();
    (s, p, q)
}

/// Steps 1 to 10 at BLOCK: the code and detail and, when it executed, its
/// writes.
fn run(s: &State, bytes: &[u8]) -> (u16, u32, Option<chain_state::state::Diff>) {
    run_in(s, &rules(), bytes)
}

/// `run` under rule set `r`.
fn run_in(s: &State, r: &Rules, bytes: &[u8]) -> (u16, u32, Option<chain_state::state::Diff>) {
    let (code, detail, diff, _) = run_metered(s, r, bytes);
    (code, detail, diff)
}

/// `run_in`, and the work the transaction metered, its `ruUsed` (0 when
/// it is inadmissible).
fn run_metered(s: &State, r: &Rules, bytes: &[u8]) -> (u16, u32, Option<chain_state::state::Diff>, u64) {
    let r = r.clone();
    let (a, signers) = match tx::admit_signed_at(s, bytes, &r, &BLOCK, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(rj)) => return (rj.code, rj.detail, None, 0),
        Err(Fail::Stop(e)) => panic!("stopped at admission: {e}"),
    };
    let params = Params::new(r);
    let tdh = HeldLists::new();
    let env = Env { block: BLOCK, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_signed(s, &env, &a, &signers.cosigners).unwrap() {
        TxOutcome::Inadmissible(rj) => (rj.code, rj.detail, None, 0),
        TxOutcome::Executed(e) => (e.code, e.detail, Some(e.diff), e.ru_used),
    }
}

/// The vector `name`'s transaction at the header's `ruleVersion` 7, its
/// list each (role, wallet) signing the new txId.
fn signed_as(v: &Json, name: &str, list: &[(u8, &Wallet)]) -> Vec<u8> {
    let raw = unhex(v[name]["signedTx"].as_str().unwrap()).unwrap();
    let mut tx = SignedTx::decode(&raw).unwrap();
    assert_eq!(tx.header.rule_version, 10);
    tx.header.rule_version = 7;
    let id = tx.tx_id().unwrap();
    tx.signatures = list.iter().map(|(role, w)| SigEntry { role: *role, ..w.entry(&id) }).collect();
    tx.encode().unwrap()
}

/// The merge's list: entry 0 A, B, then `q`'s wallets.
fn resigned(v: &Json, list: &[(u8, &Wallet)]) -> Vec<u8> {
    signed_as(v, "identityMerge", list)
}

/// The merge vector's header (p, A's keyId, its window) for operation `op`
/// under rule set `r`, signed by `key` alone: a wallet with a policy signs
/// through a member's key.
fn signed_op(v: &Json, r: &Rules, op: &chain_tx::ops::Op, key: &Wallet) -> Vec<u8> {
    signed_op_at(v, r, op, key, 0)
}

/// `signed_op` at nonce `nonce`.
fn signed_op_at(v: &Json, r: &Rules, op: &chain_tx::ops::Op, key: &Wallet, nonce: u64) -> Vec<u8> {
    let raw = unhex(v["identityMerge"]["signedTx"].as_str().unwrap()).unwrap();
    let base = SignedTx::decode(&raw).unwrap();
    let mut tx = SignedTx { op_type: op.code(), op_version: 1, body: op.to_value(), signatures: vec![], ..base };
    tx.header.rule_version = r.version;
    tx.header.nonce = nonce;
    tx.header.max_work = 3_000_000;
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![SigEntry { role: ROLE_SIGNER, ..key.entry(&id) }];
    tx.encode().unwrap()
}

/// The vector's step (principal zero, F's keyId) under rule set `r`,
/// signed by `key`.
fn step_in(v: &Json, r: &Rules, key: &Wallet) -> Vec<u8> {
    let raw = unhex(v["identityMergeStep"]["signedTx"].as_str().unwrap()).unwrap();
    let mut tx = SignedTx::decode(&raw).unwrap();
    tx.header.rule_version = r.version;
    tx.header.max_work = 3_000_000;
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![SigEntry { role: ROLE_SIGNER, ..key.entry(&id) }];
    tx.encode().unwrap()
}

/// The vector's step, signed by F at rule version 7.
fn step_tx(v: &Json) -> Vec<u8> {
    signed_as(v, "identityMergeStep", &[(ROLE_SIGNER, &wallet("F"))])
}

/// Rule version 9's wallet rules with the merges opened over them: the
/// rule set the line's rv9 tests use (`multisig_preview` with
/// `passkeys::open` and `wallet_rules::open`), at its own rule version.
fn wallet_rules() -> Rules {
    let mut r = Rules::multisig_preview(NETWORK_ID_VALIDATOR_2);
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    chain_tx::wallet_rules::open(&mut d);
    chain_tx::merges::open(&mut d);
    r.define(&d);
    r.max_merged_aliases = 8;
    r
}

/// The merge's vector under rule set `r`: its rule version, a `maxWork`
/// with room for P65's row and the wallet rules' reads, the list each
/// (role, wallet) signing the new txId. Entry 0's keyId stays A's.
fn resigned_in(v: &Json, r: &Rules, list: &[(u8, &Wallet)]) -> Vec<u8> {
    resigned_tip(v, r, list, 0)
}

/// `resigned_in` with a tip of `tip` a RU.
fn resigned_tip(v: &Json, r: &Rules, list: &[(u8, &Wallet)], tip: u128) -> Vec<u8> {
    resigned_work(v, r, list, tip, 3_000_000)
}

/// `resigned_tip` with `maxWork` `max_work`.
fn resigned_work(v: &Json, r: &Rules, list: &[(u8, &Wallet)], tip: u128, max_work: u64) -> Vec<u8> {
    let raw = unhex(v["identityMerge"]["signedTx"].as_str().unwrap()).unwrap();
    let mut tx = SignedTx::decode(&raw).unwrap();
    tx.header.rule_version = r.version;
    tx.header.max_work = max_work;
    tx.header.tip_per_ru = tip;
    let id = tx.tx_id().unwrap();
    tx.signatures = list.iter().map(|(role, w)| SigEntry { role: *role, ..w.entry(&id) }).collect();
    tx.encode().unwrap()
}

/// W's own rule: `members` its keys (WALLET), and a POLICY rule of `nodes`.
fn wallet_rule(s: &mut State, w: &[u8; 20], members: &[[u8; 20]], nodes: Vec<PolicyNode>) {
    let kinds: Vec<([u8; 20], u8)> = members.iter().map(|a| (*a, MEMBER_WALLET)).collect();
    wallet_rules_of(s, w, &kinds, vec![(class::POLICY, nodes)]);
}

/// W's own rule: `members` its keys and their kinds (WALLET or HELPER),
/// and its rules by class.
fn wallet_rules_of(s: &mut State, w: &[u8; 20], members: &[([u8; 20], u8)], rules: Vec<(u8, Vec<PolicyNode>)>) {
    let member = |(a, kind): &([u8; 20], u8)| PolicyMember { kind: *kind, id: address_word(a) };
    let policy = WalletPolicy::from_rules(members.iter().map(member).collect(), rules, 0, 7);
    chain_exec::wallet::put(s, w, &chain_exec::wallet::WalletRecord::first(policy), false).unwrap();
}

fn any2() -> Vec<PolicyNode> {
    vec![m(0), m(1), PolicyNode::new(node::ANY, vec![0, 1], vec![])]
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

/// q's wallets ascending by address.
fn qs() -> Vec<Wallet> {
    let mut q = vec![wallet("C"), wallet("D"), wallet("E")];
    q.sort_by_key(|w| w.address());
    q
}

#[test]
fn the_vectors_wallets_are_these_seeds() {
    let v = vectors();
    let m = &v["identityMerge"];
    let hex = |w: &Wallet| chain_tx::hash::hex(&w.address());
    assert_eq!(m["signers"][0]["address"], hex(&wallet("A")));
    assert_eq!(m["signers"][1]["address"], hex(&wallet("B")));
    let q: Vec<String> = qs().iter().map(hex).collect();
    assert_eq!(m["walletsOfQ"], serde_json::json!(q));
    assert_eq!(v["identityMergeStep"]["signers"][0]["address"], hex(&wallet("F")));
}

/// Two of q's three wallets are not all of them. Step 9, inadmissible and
/// free: nothing written, no nonce used.
#[test]
fn two_of_three_is_refused_0x2115() {
    let v = vectors();
    let (s, _, _) = genesis(&v);
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let list = [(ROLE_SIGNER, &a), (ROLE_COSIGNER, &b), (ROLE_MERGE_SOURCE, &qw[0]), (ROLE_MERGE_SOURCE, &qw[1])];
    let (code, detail, diff) = run(&s, &resigned(&v, &list));
    assert_eq!((code, detail), (codes::MERGE_NOT_ALL_SIGNED, 0x200 << 16));
    assert!(diff.is_none());
    assert!(codes::is_inadmissible(code));
}

#[test]
fn every_wallet_of_both_sides_merges() {
    let v = vectors();
    let (mut s, p, q) = genesis(&v);
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let mut list = vec![(ROLE_SIGNER, &a), (ROLE_COSIGNER, &b)];
    list.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
    // The vector's list: these five wallets' entries.
    let raw = unhex(v["identityMerge"]["signedTx"].as_str().unwrap()).unwrap();
    let roles: Vec<u8> = SignedTx::decode(&raw).unwrap().signatures.iter().map(|e| e.role).collect();
    assert_eq!(roles, list.iter().map(|(r, _)| *r).collect::<Vec<u8>>());
    let merge = resigned(&v, &list);
    let (code, detail, diff) = run(&s, &merge);
    assert_eq!((code, detail), (0, 0));
    s.apply(&diff.unwrap()).unwrap();
    // Every entry proven, its Receivable written.
    for w in [&a, &b].into_iter().chain(qw.iter()) {
        assert!(records::exists(&s, &keys::receivable(&w.address())).unwrap());
    }
    // q's wallets p's; q MERGING, its handle p's (keepHandle 1).
    assert_eq!(chain_exec::bindings::bound_wallets(&s, &p).unwrap().len(), 5);
    let qq = typed::get::<Principal, _>(&s, &keys::principal(&q)).unwrap();
    assert_eq!((qq.status, qq.wallets, qq.merged_into), (Principal::MERGING, 0, p));
    assert_eq!(typed::get::<Principal, _>(&s, &keys::principal(&p)).unwrap().handle, "queue");
    // maxUnits 8: eight units ran. U = 0 + 0 + 1 + 72.
    let w = typed::get::<MergeWorkKeyed, _>(&s, &keys::merge_work_of(&p)).unwrap();
    let tx_id = SignedTx::decode(&merge).unwrap().tx_id().unwrap();
    assert_eq!((w.units_paid, w.reserve_payer, w.merge_id), (73 - 8, a.address(), chain_tx::merges::merge_id(&tx_id)));
    // The same transaction again: q's wallets are p's now, so its first
    // role-5 entry is no wallet of q, 0x0205 at item 3, signer resolution
    // coming before the nonce; a second merge of q is never admitted.
    let (code, detail, _) = run(&s, &merge);
    assert_eq!((code, detail), (codes::KEY_NOT_BOUND, Reject::signatures(0, 3).detail));
    // The vector's IDENTITY_MERGE_STEP, principal zero at its least maxWork
    // for four units: it runs all four, F's balance none of the reserve's.
    assert_eq!(v["identityMergeStep"]["header"]["maxWork"].as_u64(), Some(402_950));
    let (code, detail, diff) = run(&s, &step_tx(&v));
    assert_eq!((code, detail), (0, 0));
    s.apply(&diff.unwrap()).unwrap();
    let after = typed::get::<MergeWorkKeyed, _>(&s, &keys::merge_work_of(&p)).unwrap();
    assert_eq!(after.units_paid, 73 - 12);
    let f = address_word(&wallet("F").address());
    let cur = rules().currency_asset;
    assert_eq!(chain_exec::money::balance(&s, HolderKind::Address, &f, &cur).unwrap(), 0);
    assert!(records::exists(&s, &keys::receivable(&wallet("F").address())).unwrap());
}

/// Co-signing through a wallet's own rules (P61, rule version 17) leaves a
/// merge as 1.32 has it, its work bound included: with p holding an
/// identity policy over A and B, B signing as role 2, the least `maxWork`
/// step 9 admits is the same with the section open as without it.
#[test]
fn a_merges_least_max_work_is_the_same_with_co_signing_open() {
    let v = vectors();
    let (mut s, p, _) = genesis(&v);
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let both = vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
    let members = [&a, &b].map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(&w.address()) }).to_vec();
    let policy = Policy::from_rules(members, vec![(class::MONEY, both.clone()), (class::POLICY, both)]);
    chain_exec::policy::put(&mut s, &p, &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
    let mut list = vec![(ROLE_SIGNER, &a), (ROLE_COSIGNER, &b)];
    list.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
    let before = wallet_rules();
    let after = chain_tx::cosign::opened(before.clone(), before.version);
    let bound = Reject::header(codes::WORK_EXHAUSTED, 14).detail;
    // Below the least maxWork 0x1009, inadmissible; at it and above it the
    // merge executes.
    let least = |r: &Rules| {
        let (mut lo, mut hi) = (1u64, 3_000_000u64);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match run_in(&s, r, &resigned_work(&v, r, &list, 0, mid)) {
                (_, _, Some(_)) => hi = mid,
                (code, detail, None) => {
                    assert_eq!((code, detail), (codes::WORK_EXHAUSTED, bound), "maxWork {mid}");
                    lo = mid + 1;
                }
            }
        }
        lo
    };
    let l = least(&before);
    assert!(l < 3_000_000, "the merge executes below 3,000,000");
    assert_eq!(least(&after), l);
}

/// Signer resolution, in list order: entry 0 and each role-2 entry bound to
/// p, each role-5 entry bound to `from`, else 0x0205 naming the entry; then
/// each side's wallets all signed, p's first.
#[test]
fn signer_resolution_in_list_order() {
    let v = vectors();
    let (s, _, _) = genesis(&v);
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let stranger = Wallet::from_seed(b"P61 merge wallet nobody");
    let at = |i: u32| (codes::KEY_NOT_BOUND, Reject::signatures(0, i).detail);
    let code_of = |list: &[(u8, &Wallet)]| {
        let (c, d, _) = run(&s, &resigned(&v, list));
        (c, d)
    };
    // A wallet of q as role 2; a wallet of p as role 5; a stranger.
    let (q0, q1, q2) = (&qw[0], &qw[1], &qw[2]);
    let mut by_q = vec![(ROLE_SIGNER, &a), (ROLE_COSIGNER, q0), (ROLE_MERGE_SOURCE, q1)];
    by_q.push((ROLE_MERGE_SOURCE, q2));
    assert_eq!(code_of(&by_q), at(2));
    let mut list = vec![(ROLE_SIGNER, &a)];
    let mut fives: Vec<&Wallet> = vec![&b, q0, q1, q2];
    fives.sort_by_key(|w| w.address());
    list.extend(fives.iter().map(|w| (ROLE_MERGE_SOURCE, *w)));
    let bad = 2 + fives.iter().position(|w| w.address() == b.address()).unwrap() as u32;
    assert_eq!(code_of(&list), at(bad));
    let mut list = vec![(ROLE_SIGNER, &stranger), (ROLE_COSIGNER, &b)];
    list.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
    // A stranger as entry 0 signs for another key than the header names:
    // step 8 refuses it first (0x0201).
    assert_eq!(code_of(&list).0, codes::BAD_SIGNATURE);
    // p's side short: entry 0 alone of p's two, q's all three.
    let mut list = vec![(ROLE_SIGNER, &a)];
    list.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
    assert_eq!(code_of(&list), (codes::MERGE_NOT_ALL_SIGNED, 0x200 << 16));
}

/// The import gate refuses IDENTITY_MERGE_STEP with principal zero too
/// while the identity import runs (0x210D, detail 0).
#[test]
fn the_import_gate_holds_a_step_with_principal_zero() {
    let v = vectors();
    let (mut s, _, _) = genesis(&v);
    let running = IdentityImport { file_hash: [1; 32], count: 3, next: 2, start_ms: 0, done_height: 0 };
    typed::put(&mut s, &keys::identity_import(), &running).unwrap();
    let raw = step_tx(&v);
    assert_eq!(run(&s, &raw), (codes::IMPORT_RUNNING, 0, None));
    // Once it has completed, the step reaches its handler: no merge into p,
    // 0x1002 naming `into`.
    typed::put(&mut s, &keys::identity_import(), &IdentityImport { next: 3, done_height: 2, ..running }).unwrap();
    let (code, detail, diff) = run(&s, &raw);
    assert_eq!((code, detail), (codes::NOT_FOUND, 1 << 16));
    assert!(diff.is_some(), "a handler failure uses its nonce");
}

/// Wallet rules in a merge (P61, rule version 10, under rule version 9's
/// wallet rules, B5): each entry's wallet meets its own rule with that
/// entry's one key, class POLICY, at step 9 after the bindings. A wallet of
/// q whose rule its own key meets alone (C: C or X) merges; one whose rule
/// needs two of its three keys (D) is refused 0x2212 POLICY_ON_MEMBER at its
/// entry, inadmissible and free.
#[test]
fn a_wallet_rule_one_key_meets_merges_and_two_of_three_is_refused() {
    let v = vectors();
    let r = wallet_rules();
    assert!(r.wallet_policies() && r.ptdh());
    assert_eq!(r.currency_asset, rules().currency_asset, "A's balance is in the rule set's currency");
    let (mut s, _, _) = genesis(&v);
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let x = Wallet::from_seed(b"P61 merge wallet rule key X").address();
    let y = Wallet::from_seed(b"P61 merge wallet rule key Y").address();
    let mut list = vec![(ROLE_SIGNER, &a), (ROLE_COSIGNER, &b)];
    list.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
    let c = wallet("C").address();
    wallet_rule(&mut s, &c, &[c, x], vec![m(0), m(1), PolicyNode::new(node::ANY, vec![0, 1], vec![])]);
    let (mut two, _, _) = genesis(&v);
    let (code, detail, diff) = run_in(&s, &r, &resigned_in(&v, &r, &list));
    assert_eq!((code, detail), (0, 0), "C's own key meets C's rule");
    assert!(diff.is_some());
    let d = wallet("D").address();
    wallet_rule(
        &mut two,
        &d,
        &[d, x, y],
        vec![m(0), m(1), m(2), PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![2])],
    );
    let item = 3 + qw.iter().position(|w| w.address() == d).unwrap() as u32;
    let (code, detail, diff) = run_in(&two, &r, &resigned_in(&v, &r, &list));
    assert_eq!((code, detail), (codes::POLICY_ON_MEMBER, Reject::signatures(0, item).detail));
    assert!(diff.is_none() && codes::is_inadmissible_for(chain_tx::ops::code::IDENTITY_MERGE, code));
    assert!(!codes::is_inadmissible(code), "the handlers' code elsewhere");
}

/// Entry 0's wallet A under its own rule: step 8 proves the key that signs
/// entry 0 (`WalletPolicy::Present`), and step 9 judges it alone as A's
/// signer (`wallet::judge`). A's rule is K alone: K signing entry 0 merges;
/// A's own key, no member, is refused 0x0205 at item 1.
#[test]
fn entry_0_under_its_wallets_rule_signs_through_present() {
    let v = vectors();
    let r = wallet_rules();
    let (mut s, p, _) = genesis(&v);
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let k = Wallet::from_seed(b"P61 merge wallet rule key K");
    wallet_rule(&mut s, &a.address(), &[k.address()], vec![m(0)]);
    let tail: Vec<(u8, &Wallet)> =
        std::iter::once((ROLE_COSIGNER, &b)).chain(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w))).collect();
    let by = |e0: &Wallet| {
        let list: Vec<(u8, &Wallet)> = std::iter::once((ROLE_SIGNER, e0)).chain(tail.iter().copied()).collect();
        resigned_in(&v, &r, &list)
    };
    let (code, detail, _) = run_in(&s, &r, &by(&a));
    assert_eq!((code, detail), (codes::KEY_NOT_BOUND, Reject::signatures(0, 1).detail), "A's key is no member");
    let (code, detail, diff) = run_in(&s, &r, &by(&k));
    assert_eq!((code, detail), (0, 0), "K meets A's rule");
    s.apply(&diff.unwrap()).unwrap();
    assert_eq!(chain_exec::bindings::bound_wallets(&s, &p).unwrap().len(), 5);
}

/// `wallet_rules` with rule version 17's section open (`holds::open`).
fn holds_rules() -> Rules {
    let mut r = wallet_rules();
    let mut d = Definition::of(&r);
    chain_tx::holds::open(&mut d);
    r.define(&d);
    assert!(r.payments_held() && !wallet_rules().payments_held());
    r
}

/// The merge's vector under rule set `r` at `max_work`: entry 0 by `e0`,
/// keyId A's still, then B and q's wallets.
fn merge_by(v: &Json, r: &Rules, e0: &Wallet, max_work: u64) -> Vec<u8> {
    let raw = unhex(v["identityMerge"]["signedTx"].as_str().unwrap()).unwrap();
    let mut tx = SignedTx::decode(&raw).unwrap();
    tx.header.rule_version = r.version;
    tx.header.max_work = max_work;
    let id = tx.tx_id().unwrap();
    let mut list = vec![SigEntry { role: ROLE_SIGNER, ..e0.entry(&id) }];
    list.push(SigEntry { role: ROLE_COSIGNER, ..wallet("B").entry(&id) });
    list.extend(qs().iter().map(|w| SigEntry { role: ROLE_MERGE_SOURCE, ..w.entry(&id) }));
    tx.signatures = list;
    tx.encode().unwrap()
}

/// What `tx_at(maxWork)` costs at BLOCK under `r`: the least `maxWork`
/// step 9 admits (5.4's bound, found by bisection over 1 to 3,000,000),
/// and the ruUsed and opWork of its run at 3,000,000, which must succeed.
/// Nothing is written.
fn costs(s: &State, r: &Rules, tx_at: &dyn Fn(u64) -> Vec<u8>) -> (u64, u64, u64) {
    let run = |max_work: u64| -> Option<chain_exec::Executed> {
        let (a, signers) = tx::admit_signed_at(s, &tx_at(max_work), r, &BLOCK, &Native).ok()?;
        let params = Params::new(r.clone());
        let tdh = HeldLists::new();
        let env = Env { block: BLOCK, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_signed(s, &env, &a, &signers.cosigners).unwrap() {
            TxOutcome::Executed(e) => Some(e),
            TxOutcome::Inadmissible(_) => None,
        }
    };
    let e = run(3_000_000).expect("admitted at 3,000,000");
    assert_eq!((e.code, e.detail), (0, 0), "it runs");
    let (mut lo, mut hi) = (1u64, 3_000_000u64);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match run(mid) {
            Some(_) => hi = mid,
            None => lo = mid + 1,
        }
    }
    (lo, e.ru_used, e.op_work)
}

/// The merge's world with A's own rule: POLICY any of A's own key and K.
fn member_key_world(v: &Json) -> (State, Wallet, Wallet) {
    let (mut s, _, _) = genesis(v);
    let (a, k) = (wallet("A"), Wallet::from_seed(b"P61 merge wallet rule key K"));
    wallet_rule(&mut s, &a.address(), &[a.address(), k.address()], any2());
    (s, a, k)
}

/// A merge's entry 0 under A's own rule, as costed by `costs` under rule
/// set `r`, signed by A's own key and by K, a member key of A's.
fn merge_costs(r: &Rules) -> ((u64, u64, u64), (u64, u64, u64)) {
    let v = vectors();
    let (s, a, k) = member_key_world(&v);
    let own = costs(&s, r, &|w| merge_by(&v, r, &a, w));
    let member = costs(&s, r, &|w| merge_by(&v, r, &k, w));
    (own, member)
}

/// From rule version 17 the envelope's Receivable check of entry 0's key,
/// when the key is not W's own, costs 3,700 (P61 5.4 [16]; 1.29
/// "Receivables"), and a merge builds no wallet step to count it: a merge
/// whose entry 0 is K, a member key of A, is admitted, runs, and costs
/// 3,700 more than the same merge signed by A's own key, in its least
/// `maxWork`, its ruUsed and its opWork alike.
#[test]
fn a_merge_signed_by_a_member_key_pays_its_entry_0_check_from_rule_version_17() {
    let (own, member) = merge_costs(&holds_rules());
    let more = (member.0 - own.0, member.1 - own.1, member.2 - own.2);
    assert_eq!(more, (3_700, 3_700, 3_700), "A's own key {own:?}, K {member:?}");
}

/// Below rule version 17 the check is unpriced: the same two merges cost
/// the same, as this branch's base measured them.
#[test]
fn a_merge_signed_by_a_member_key_costs_as_before_below_rule_version_17() {
    let (own, member) = merge_costs(&wallet_rules());
    assert_eq!(member, own, "A's own key and K");
    assert_eq!(member, MERGE_BELOW_17, "as measured before");
}

/// A merge's least `maxWork`, ruUsed and opWork under `wallet_rules`, entry 0
/// by K or A's own key, as this branch's base gives them.
const MERGE_BELOW_17: (u64, u64, u64) = (1_562_340, 850_098, 242_048);

/// The merge vector's header under rule set `r` with entry 0 of key type
/// `kt0`, keyId A's still, its list `entries` over the new txId.
fn listed_in(v: &Json, r: &Rules, kt0: u8, entries: &dyn Fn(&B32) -> Vec<SigEntry>) -> Vec<u8> {
    let raw = unhex(v["identityMerge"]["signedTx"].as_str().unwrap()).unwrap();
    let mut tx = SignedTx::decode(&raw).unwrap();
    tx.header.rule_version = r.version;
    tx.header.max_work = 3_000_000;
    tx.header.key_type = kt0;
    let id = tx.tx_id().unwrap();
    tx.signatures = entries(&id);
    tx.encode().unwrap()
}

/// p and q of the merge vector with wallets `p_ws` and `q_ws`, A's address
/// account rich, the import done, and A's own rule: `k` alone meets its
/// POLICY rule.
fn one_key_world(v: &Json, p_ws: &[[u8; 20]], q_ws: &[[u8; 20]], k: &[u8; 20]) -> State {
    let mv = &v["identityMerge"];
    let (p, q) = (b32(&mv["p"]), b32(&mv["q"]));
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    identity(&mut s, &p, p_ws, "pee");
    identity(&mut s, &q, q_ws, "queue");
    let a = wallet("A").address();
    let bal = keys::balance(HolderKind::Address, &address_word(&a), &rules().currency_asset);
    typed::put(&mut s, &bal, &Balance { amount: RICH }).unwrap();
    wallet_rule(&mut s, &a, &[*k], vec![m(0)]);
    s
}

/// One key signs a merge once (rule version 11, `merge_key_once`): A holds
/// its own rule, K alone meeting POLICY, and K, a secp256k1 key, is also a
/// bound wallet of p (signing role 2) or of q (role 5). Entry 0 by K for A
/// and a later entry by K: rule version 10's step 8 takes it, and step 9
/// counts A and K as two wallets of their side; with the flag, step 8
/// refuses the later entry 0x010F at its item, item 2 in both layouts. The
/// same layout with a P-256 key is refused 0x010F at item 2 under either
/// (1.29's one key, `OneKeyOnce`); a merge whose entries are distinct keys
/// runs under the flag.
#[test]
fn one_key_signs_a_merge_once_from_rule_version_11() {
    let v = vectors();
    let (rv10, rv11) = (wallet_rules(), wallet_rules().with_merge_key_once());
    assert!(!rv10.merge_key_once() && rv11.merge_key_once());
    let (a, b) = (wallet("A").address(), wallet("B"));
    let k = Wallet::from_seed(b"P61 merge wallet rule key K");
    let ka = k.address();
    let q_ws: Vec<[u8; 20]> = qs().iter().map(|w| w.address()).collect();
    let outcome = |s: &State, r: &Rules, t: &[u8]| {
        let (code, detail, _) = run_in(s, r, t);
        (code, detail)
    };
    let twice = Reject::signatures(codes::SIGNATURE_LIST, 2);
    // K at role 2: p = {A, K}, q = {C, D, E}.
    let s = one_key_world(&v, &[a, ka], &q_ws, &ka);
    let by_k_twice = |r: &Rules| {
        listed_in(&v, r, 1, &|id| {
            let mut l = vec![k.entry(id), SigEntry { role: ROLE_COSIGNER, ..k.entry(id) }];
            l.extend(qs().iter().map(|w| SigEntry { role: ROLE_MERGE_SOURCE, ..w.entry(id) }));
            l
        })
    };
    assert_eq!(outcome(&s, &rv10, &by_k_twice(&rv10)), (0, 0), "rule version 10: K at role 2 merges");
    assert_eq!(outcome(&s, &rv11, &by_k_twice(&rv11)), (twice.code, twice.detail), "K at role 2");
    // K at role 5: p = {A}, q = {K}.
    let s = one_key_world(&v, &[a], &[ka], &ka);
    let by_k_for_q =
        |r: &Rules| listed_in(&v, r, 1, &|id| vec![k.entry(id), SigEntry { role: ROLE_MERGE_SOURCE, ..k.entry(id) }]);
    assert_eq!(outcome(&s, &rv10, &by_k_for_q(&rv10)), (0, 0), "rule version 10: K at role 5 merges");
    assert_eq!(outcome(&s, &rv11, &by_k_for_q(&rv11)), (twice.code, twice.detail), "K at role 5");
    // A P-256 key the same way: refused under either rule set.
    let pk = chain_tx::testing::P256Wallet::from_seed(b"P61 merge wallet rule P-256 key");
    let s = one_key_world(&v, &[a, pk.address()], &q_ws, &pk.address());
    let by_pk_twice = |r: &Rules| {
        listed_in(&v, r, chain_tx::passkeys::KEY_TYPE_P256, &|id| {
            let mut l = vec![pk.entry(id), SigEntry { role: ROLE_COSIGNER, ..pk.entry(id) }];
            l.extend(qs().iter().map(|w| SigEntry { role: ROLE_MERGE_SOURCE, ..w.entry(id) }));
            l
        })
    };
    for r in [&rv10, &rv11] {
        assert_eq!(outcome(&s, r, &by_pk_twice(r)), (twice.code, twice.detail), "a P-256 key twice");
    }
    // Distinct keys under the flag: K for A, B, q's wallets.
    let s = one_key_world(&v, &[a, b.address()], &q_ws, &ka);
    let distinct = listed_in(&v, &rv11, 1, &|id| {
        let mut l = vec![k.entry(id), SigEntry { role: ROLE_COSIGNER, ..b.entry(id) }];
        l.extend(qs().iter().map(|w| SigEntry { role: ROLE_MERGE_SOURCE, ..w.entry(id) }));
        l
    });
    assert_eq!(outcome(&s, &rv11, &distinct), (0, 0), "distinct keys merge");
}

/// Entry 0's wallet A under a rule whose POLICY class a HELPER meets alone
/// (any of K and the recovery contact's key H): the helper's key signing
/// entry 0 is refused 0x0205 at item 1, as step 9 refuses a HELPER outside
/// the four operations that touch the rules (`wallet::judge`); K's merges.
#[test]
fn a_helper_key_never_signs_entry_0() {
    let v = vectors();
    let r = wallet_rules();
    let (mut s, _, _) = genesis(&v);
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let k = Wallet::from_seed(b"P61 merge wallet rule key K");
    let helper = Wallet::from_seed(b"P61 merge wallet rule helper H");
    let members = [(k.address(), MEMBER_WALLET), (helper.address(), MEMBER_HELPER)];
    wallet_rules_of(&mut s, &a.address(), &members, vec![(class::POLICY, any2())]);
    let mut list = vec![(ROLE_SIGNER, &helper), (ROLE_COSIGNER, &b)];
    list.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
    let (code, detail, diff) = run_in(&s, &r, &resigned_in(&v, &r, &list));
    assert_eq!((code, detail), (codes::KEY_NOT_BOUND, Reject::signatures(0, 1).detail), "a HELPER at entry 0");
    assert!(diff.is_none());
    list[0] = (ROLE_SIGNER, &k);
    assert_eq!(run_in(&s, &r, &resigned_in(&v, &r, &list)).0, 0, "K, a WALLET member, meets it");
}

/// A tip on a merge whose entry 0 signs for A under A's own rule: a tip
/// needs signers that meet A's MONEY rule (1.29's tip rule, `wallet::judge`).
/// A's POLICY rule is any of K and M, its MONEY rule M alone: K with a tip
/// is refused 0x0213 naming header field 15, so no key short of MONEY pays
/// A's balance away as a tip; M with a tip merges, and K without one.
#[test]
fn a_tip_needs_the_wallets_money_rule() {
    let v = vectors();
    let r = wallet_rules();
    let (mut s, _, _) = genesis(&v);
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let k = Wallet::from_seed(b"P61 merge wallet rule key K");
    let money = Wallet::from_seed(b"P61 merge wallet rule key M");
    let members = [(k.address(), MEMBER_WALLET), (money.address(), MEMBER_WALLET)];
    wallet_rules_of(&mut s, &a.address(), &members, vec![(class::MONEY, vec![m(1)]), (class::POLICY, any2())]);
    let by = |e0: &Wallet, tip: u128| {
        let mut list = vec![(ROLE_SIGNER, e0), (ROLE_COSIGNER, &b)];
        list.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
        resigned_tip(&v, &r, &list, tip)
    };
    let (code, detail, diff) = run_in(&s, &r, &by(&k, 1));
    assert_eq!((code, detail), (codes::TIP_NEEDS_MONEY, Reject::header(0, 15).detail), "K meets POLICY, not MONEY");
    assert!(diff.is_none());
    assert_eq!(run_in(&s, &r, &by(&money, 1)).0, 0, "M meets MONEY: its tip passes");
    assert_eq!(run_in(&s, &r, &by(&k, 0)).0, 0, "K without a tip");
}

/// A later entry's wallet whose own key is a HELPER of its rule (C: any of
/// C, a HELPER, and X) is refused 0x0205 at its entry: a wallet's HELPER
/// key never signs a merge for it, even where it alone meets the POLICY
/// rule.
#[test]
fn a_helper_key_never_signs_a_later_entry() {
    let v = vectors();
    let r = wallet_rules();
    let (mut s, _, _) = genesis(&v);
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let c = wallet("C").address();
    let x = Wallet::from_seed(b"P61 merge wallet rule key X").address();
    wallet_rules_of(&mut s, &c, &[(c, MEMBER_HELPER), (x, MEMBER_WALLET)], vec![(class::POLICY, any2())]);
    let mut list = vec![(ROLE_SIGNER, &a), (ROLE_COSIGNER, &b)];
    list.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
    let item = 3 + qw.iter().position(|w| w.address() == c).unwrap() as u32;
    let (code, detail, diff) = run_in(&s, &r, &resigned_in(&v, &r, &list));
    assert_eq!((code, detail), (codes::KEY_NOT_BOUND, Reject::signatures(0, item).detail));
    assert!(diff.is_none());
}

/// The identity family's wallet classes (1.29's class table, P61 rule
/// version 10): for a wallet with a policy, a profile statement and a
/// merge's step are EVERYDAY, so a key that meets the EVERYDAY rule alone
/// signs them; IDENTITY_MERGE stays POLICY. Each wallet's rule here:
/// EVERYDAY K alone, POLICY K and X together.
#[test]
fn a_statement_and_a_step_are_everyday_a_merge_is_policy() {
    let v = vectors();
    let r = {
        let mut r = wallet_rules();
        let mut d = Definition::of(&r);
        chain_tx::statements::open(&mut d);
        r.define(&d);
        r
    };
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let k = Wallet::from_seed(b"P61 merge wallet rule key K");
    let x = Wallet::from_seed(b"P61 merge wallet rule key X");
    let everyday_k = |s: &mut State, w: &[u8; 20]| {
        let members = [(k.address(), MEMBER_WALLET), (x.address(), MEMBER_WALLET)];
        let policy = vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
        wallet_rules_of(s, w, &members, vec![(class::POLICY, policy), (class::EVERYDAY, vec![m(0)])]);
    };
    let mut list = vec![(ROLE_SIGNER, &k), (ROLE_COSIGNER, &b)];
    list.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
    // A detail of p's, signed by K for A: EVERYDAY, admitted and run.
    let (mut s, _, _) = genesis(&v);
    everyday_k(&mut s, &a.address());
    let set = chain_tx::ops::Op::ProfileStatementSet(chain_tx::statements::ProfileStatementSet {
        slot: 1,
        expected_version: 0,
        statement_type: 1,
        content_hash: [0xc7; 32],
    });
    let (code, detail, diff) = run_in(&s, &r, &signed_op(&v, &r, &set, &k));
    assert_eq!((code, detail), (0, 0), "a detail by the EVERYDAY key");
    assert!(diff.is_some());
    // A merge by the same key: POLICY, which K alone doesn't meet.
    let (code, detail, diff) = run_in(&s, &r, &resigned_in(&v, &r, &list));
    assert_eq!((code, detail), (codes::POLICY_ON_MEMBER, Reject::signatures(0, 1).detail), "a merge needs POLICY");
    assert!(diff.is_none());
    // A merge under way (every wallet signing, no rule on A), then its step
    // by a stranger F whose rule's EVERYDAY key K signs: EVERYDAY, admitted
    // and run.
    let (mut s, _, _) = genesis(&v);
    let mut all = vec![(ROLE_SIGNER, &a), (ROLE_COSIGNER, &b)];
    all.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
    let (code, _, diff) = run_in(&s, &r, &resigned_in(&v, &r, &all));
    assert_eq!(code, 0);
    s.apply(&diff.unwrap()).unwrap();
    let f = wallet("F").address();
    everyday_k(&mut s, &f);
    let kf = keys::balance(HolderKind::Address, &address_word(&f), &r.currency_asset);
    typed::put(&mut s, &kf, &Balance { amount: RICH }).unwrap();
    let (code, detail, diff) = run_in(&s, &r, &step_in(&v, &r, &k));
    assert_eq!((code, detail), (0, 0), "a merge's step by the EVERYDAY key");
    assert!(diff.is_some());
}

/// The statements under wallet rules (the statements judge's three cases):
/// the merge vector's genesis, the statements opened over the wallet rules'
/// rule set, and A under a rule whose EVERYDAY class K meets alone (POLICY
/// K and X together). Returns the state, the rule set, p and K.
fn everyday_statements(v: &Json) -> (State, Rules, B32, Wallet) {
    let r = {
        let mut r = wallet_rules();
        let mut d = Definition::of(&r);
        chain_tx::statements::open(&mut d);
        r.define(&d);
        r
    };
    let (mut s, p, _) = genesis(v);
    let k = Wallet::from_seed(b"P61 merge wallet rule key K");
    let x = Wallet::from_seed(b"P61 merge wallet rule key X");
    let members = [(k.address(), MEMBER_WALLET), (x.address(), MEMBER_WALLET)];
    let policy = vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
    wallet_rules_of(
        &mut s,
        &wallet("A").address(),
        &members,
        vec![(class::POLICY, policy), (class::EVERYDAY, vec![m(0)])],
    );
    (s, r, p, k)
}

fn statement_set(slot: u8, expected_version: u32, statement_type: u16) -> chain_tx::ops::Op {
    let content_hash = [0xc7; 32];
    chain_tx::ops::Op::ProfileStatementSet(chain_tx::statements::ProfileStatementSet {
        slot,
        expected_version,
        statement_type,
        content_hash,
    })
}

fn statement_at(s: &State, p: &B32, slot: u8) -> typed::Statement {
    let id = chain_tx::statements::statement_id(p, slot);
    typed::get::<typed::Statement, _>(s, &keys::statement(p, &id)).unwrap()
}

/// A claim-type statement (type 0x8001, the wallet-only class) is POLICY
/// for a wallet with a policy (`wallet_rules::wallet_op`, fail-closed):
/// the key that meets A's EVERYDAY rule alone is refused it, as step 9
/// refuses any POLICY-class operation its signers don't meet, 0x0212
/// SIGNER_THRESHOLD naming the signature list, inadmissible and free. A
/// plain type by the same key passes.
#[test]
fn an_everyday_key_sets_no_claim_type_statement() {
    let v = vectors();
    let (mut s, r, p, k) = everyday_statements(&v);
    let (code, detail, diff) = run_in(&s, &r, &signed_op(&v, &r, &statement_set(1, 0, 0x8001), &k));
    assert_eq!((code, detail), (codes::SIGNER_THRESHOLD, Reject::signatures(0, 0).detail));
    assert!(diff.is_none());
    let (code, detail, diff) = run_in(&s, &r, &signed_op(&v, &r, &statement_set(1, 0, 1), &k));
    assert_eq!((code, detail), (0, 0), "a plain type by the EVERYDAY key");
    s.apply(&diff.unwrap()).unwrap();
    assert_eq!(statement_at(&s, &p, 1).statement_type, 1);
}

/// A claim-type statement set by a key that meets A's POLICY rule alone (M:
/// POLICY M, EVERYDAY K): admitted and run, its record `setBy` 1, a
/// wallet's.
#[test]
fn a_policy_key_sets_a_claim_type_statement() {
    let v = vectors();
    let (mut s, r, p, k) = everyday_statements(&v);
    let policy_key = Wallet::from_seed(b"P61 merge wallet rule key M");
    let members = [(k.address(), MEMBER_WALLET), (policy_key.address(), MEMBER_WALLET)];
    wallet_rules_of(
        &mut s,
        &wallet("A").address(),
        &members,
        vec![(class::POLICY, vec![m(1)]), (class::EVERYDAY, vec![m(0)])],
    );
    let (code, detail, diff) = run_in(&s, &r, &signed_op(&v, &r, &statement_set(1, 0, 0x8001), &policy_key));
    assert_eq!((code, detail), (0, 0));
    s.apply(&diff.unwrap()).unwrap();
    let st = statement_at(&s, &p, 1);
    assert_eq!((st.statement_type, st.version, st.set_by), (0x8001, 1, typed::Statement::BY_WALLET));
}

/// While A's lock is live, a statement SET by A's EVERYDAY key is refused
/// 0x0216 WALLET_LOCKED, inadmissible and free: the lock stops EVERYDAY.
#[test]
fn a_locked_wallets_everyday_key_sets_no_statement() {
    let v = vectors();
    let (mut s, r, _, k) = everyday_statements(&v);
    let a = wallet("A").address();
    let mut rec = chain_exec::wallet::record(&s, &a).unwrap().expect("A's rule");
    let since_ms = BLOCK.time_ms - 1_000;
    let lapse_at_ms = since_ms + chain_tx::wallet_rules::LOCK_LAPSE_MS;
    rec.locks.lock =
        Some(chain_tx::wallet_rules::Lock { locker: k.address(), confirmed: false, since_ms, lapse_at_ms });
    chain_exec::wallet::put(&mut s, &a, &rec, false).unwrap();
    assert!(chain_exec::wallet::record(&s, &a).unwrap().unwrap().locked(BLOCK.time_ms));
    let (code, detail, diff) = run_in(&s, &r, &signed_op(&v, &r, &statement_set(1, 0, 1), &k));
    assert_eq!((code, detail), (codes::WALLET_LOCKED, 0));
    assert!(diff.is_none());
}

/// A PROFILE_STATEMENT_REMOVE by A's EVERYDAY key, of a statement it set:
/// admitted and run, the slot empty again.
#[test]
fn an_everyday_key_removes_a_statement() {
    let v = vectors();
    let (mut s, r, p, k) = everyday_statements(&v);
    let (code, _, diff) = run_in(&s, &r, &signed_op(&v, &r, &statement_set(1, 0, 1), &k));
    assert_eq!(code, 0);
    s.apply(&diff.unwrap()).unwrap();
    assert_eq!(statement_at(&s, &p, 1).version, 1);
    let remove = chain_tx::ops::Op::ProfileStatementRemove(chain_tx::statements::ProfileStatementRemove {
        slot: 1,
        expected_version: 1,
    });
    let (code, detail, diff) = run_in(&s, &r, &signed_op_at(&v, &r, &remove, &k, 1));
    assert_eq!((code, detail), (0, 0));
    s.apply(&diff.unwrap()).unwrap();
    assert_eq!(statement_at(&s, &p, 1).version, 0, "the slot reads empty");
}

// ---------------------------------------------------------------- the strict reading of a record (rule version 12)

/// `wallet_rules()` with the strict reading of a record over it (chain-tx's
/// `wallet_record`).
fn strict_rules() -> Rules {
    let mut r = wallet_rules();
    let mut d = Definition::of(&r);
    chain_tx::wallet_record::open(&mut d);
    r.define(&d);
    assert!(r.wallet_record_strict && r.identity_policies());
    r
}

/// Steps 1 to 10 at BLOCK under `r`: the code and detail of a transaction
/// executed or refused, or the stop's words.
fn outcome_in(s: &State, r: &Rules, bytes: &[u8]) -> Result<(u16, u32), String> {
    let (a, signers) = match tx::admit_signed_at(s, bytes, r, &BLOCK, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(rj)) => return Ok((rj.code, rj.detail)),
        Err(Fail::Stop(e)) => return Err(e.to_string()),
    };
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block: BLOCK, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_signed(s, &env, &a, &signers.cosigners) {
        Ok(TxOutcome::Inadmissible(rj)) => Ok((rj.code, rj.detail)),
        Ok(TxOutcome::Executed(e)) => Ok((e.code, e.detail)),
        Err(e) => Err(e.to_string()),
    }
}

/// A wallet's schemaVersion 2 record of C alone (POLICY C), as its handler
/// writes it, and one padded with STOP nodes of 64 argument bytes, which no
/// merge reads, past `most` bytes.
fn wallet_record_values(most: u64) -> (Vec<u8>, Vec<u8>) {
    use chain_exec::wallet::{self, WalletRecord};
    let c = wallet("C").address();
    let value = |pad: usize| {
        let mut stop = vec![m(0)];
        stop.extend((0..pad).map(|_| PolicyNode::new(node::MEMBER, vec![], vec![0; 64])));
        let member = PolicyMember { kind: MEMBER_WALLET, id: address_word(&c) };
        let rules = vec![(class::POLICY, vec![m(0)]), (class::STOP, stop)];
        let policy = WalletPolicy::from_rules(vec![member], rules, 0, 7);
        let fields = WalletRecord::first(policy).to_fields();
        records::encode_value_in(keys::family::ACCOUNT_POLICY, wallet::SCHEMA_VERSION, fields).unwrap()
    };
    let past = (0..96).map(value).find(|v| v.len() as u64 > most).expect("a padding past the most");
    (value(0), past)
}

/// An IDENTITY_MERGE whose later entry C has a wallet record that can't be
/// read: an identity's schemaVersion 1 record at C's key, or C's own padded
/// past 4,020 bytes. Under the strict reading step 9's signer check
/// (`signer::merge_signers`) refuses the merge, free, 0x0219 or 0x1009, at
/// admission; under the rows before it the first stops the block, as
/// shipped, and the long one reads, C's own key meeting its rule.
#[test]
fn a_merge_whose_later_entrys_wallet_record_cant_be_read() {
    use chain_state::state::StateWrite;
    let v = vectors();
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let mut list = vec![(ROLE_SIGNER, &a), (ROLE_COSIGNER, &b)];
    list.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
    let c = wallet("C").address();
    let identity_record = chain_exec::typed::AccountPolicy {
        policy: chain_tx::shared::Policy::from_rules(
            vec![PolicyMember { kind: MEMBER_WALLET, id: address_word(&c) }],
            vec![(class::POLICY, vec![m(0)])],
        ),
        pending: None,
        seq: 0,
    };
    let version_1 =
        records::encode_value(keys::family::ACCOUNT_POLICY, typed::Record::to_fields(&identity_record)).unwrap();
    let (_, too_long) = wallet_record_values(chain_tx::wallet_rules::WALLET_POLICY_VALUE_MAX_BYTES);
    let cases = [
        ("schemaVersion 1", version_1, chain_tx::wallet_record::unreadable(), false),
        ("too long", too_long, chain_tx::wallet_record::oversized(), true),
    ];
    for (name, value, refusal, reads_as_shipped) in cases {
        let (mut s, _, _) = genesis(&v);
        s.set(&chain_exec::wallet::key(&c), value).unwrap();
        let strict = strict_rules();
        let got = outcome_in(&s, &strict, &resigned_in(&v, &strict, &list));
        assert_eq!(got, Ok((refusal.code, refusal.detail)), "{name}, strict");
        let shipped = wallet_rules();
        let got = outcome_in(&s, &shipped, &resigned_in(&v, &shipped, &list));
        if reads_as_shipped {
            assert_eq!(got, Ok((0, 0)), "{name}, as shipped: C's own key meets its rule");
        } else {
            assert!(got.is_err(), "{name}, as shipped: the block stops: {got:?}");
        }
    }
}

/// An IDENTITY_MERGE whose side q's AccountPolicy can't be read (a wallet's
/// schemaVersion 2 record at q's key): under the strict reading step 9's
/// read of each side's identity policy (`signer::merge_policy_side`)
/// refuses the merge, free, 0x0219, at admission; under the rows before it
/// the block stops, as shipped.
#[test]
fn a_merge_whose_sides_record_cant_be_read() {
    use chain_state::state::StateWrite;
    let v = vectors();
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let mut list = vec![(ROLE_SIGNER, &a), (ROLE_COSIGNER, &b)];
    list.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
    let (wallets_record, _) = wallet_record_values(chain_tx::wallet_rules::WALLET_POLICY_VALUE_MAX_BYTES);
    let (mut s, _, q) = genesis(&v);
    s.set(&keys::account_policy(&q), wallets_record).unwrap();
    let strict = strict_rules();
    let unreadable = chain_tx::wallet_record::unreadable();
    let got = outcome_in(&s, &strict, &resigned_in(&v, &strict, &list));
    assert_eq!(got, Ok((unreadable.code, unreadable.detail)), "strict");
    let shipped = wallet_rules();
    let got = outcome_in(&s, &shipped, &resigned_in(&v, &shipped, &list));
    assert!(got.is_err(), "as shipped: the block stops: {got:?}");
}

/// Messaging devices under the native merges (P61 "Messaging devices and
/// records", rule version 18, proposed; the draft rules lines 26322-26329 at
/// the reference): IDENTITY_MERGE_STEP from signed bytes, principal
/// zero, signed by the stranger F, its one unit run through
/// `merges::run_units` with the rule set's devices. q merges into p at
/// step 3 with one grant, to a key holding a device record, and the
/// merge's reserve has no record, so no unit moves money (P61, "The
/// reserve", point 5). Under the merges with `mls_devices::open` the unit
/// revokes the grant and the key and deletes the key's MlsDevice; under
/// the merges alone the grant and the key are revoked and the record
/// stays. Either way `unitsPaid` falls by one and step 3 moves to the
/// next grant. With the devices the revoking unit is priced one present
/// read more, 3,000 plus 19,400 in place of 1.32's 15,700 (lines 26319 and
/// 26325-26327, the read at 3,700 RU), and the
/// transaction's `ruUsed` is exactly that read more.
#[test]
fn a_step_ends_qs_device_record_under_devices() {
    use chain_exec::typed::{Capability, MlsDevice, SessionKey};
    use chain_tx::merges::IdentityMergeStep;
    use chain_tx::ops::Op;
    let v = vectors();
    let (mut s, p, q) = genesis(&v);
    let (key, gid) = ([0x5a; 32], [0x6a; 32]);
    let qq = typed::get::<Principal, _>(&s, &keys::principal(&q)).unwrap();
    let merging = Principal { status: Principal::MERGING, merged_into: p, grants: 1, session_keys: 1, ..qq };
    typed::put(&mut s, &keys::principal(&q), &merging).unwrap();
    let g = Capability {
        version: 1,
        grantor: q,
        grantee_kind: chain_tx::ops::GRANTEE_KEY,
        grantee: key,
        expires_at: u64::MAX,
        status: Capability::ACTIVE,
        ..Capability::default()
    };
    typed::put(&mut s, &keys::capability(&gid), &g).unwrap();
    chain_exec::numbers::assign(&mut s, chain_exec::numbers::kind::GRANT, &q, &gid, 1).unwrap();
    let k = SessionKey { key_type: 2, grant_id: gid, status: SessionKey::ACTIVE, ..SessionKey::default() };
    typed::put(&mut s, &keys::session_key(&q, &key), &k).unwrap();
    let device = MlsDevice { version: 1, status: 1, ..MlsDevice::default() };
    typed::put(&mut s, &keys::mls_device(&q, &key), &device).unwrap();
    let mw = MergeWorkKeyed {
        from: q,
        into: p,
        stage: 3,
        next: 1,
        merge_id: [0x5f; 32],
        unit_fee: 1,
        units_paid: 10,
        reserve_payer: wallet("A").address(),
        reserve_asset: rules().currency_asset,
        ..MergeWorkKeyed::default()
    };
    typed::put(&mut s, &keys::merge_work_of(&p), &mw).unwrap();
    let with = {
        let mut r = rules();
        let mut d = Definition::of(&r);
        chain_tx::mls_devices::open(&mut d);
        r.define(&d);
        r
    };
    assert!(with.devices() && !rules().devices());
    // The vector's step (principal zero, F's keyId and window) with one
    // unit, signed by F under rule set `r`.
    let one_unit = |r: &Rules| {
        let raw = unhex(v["identityMergeStep"]["signedTx"].as_str().unwrap()).unwrap();
        let base = SignedTx::decode(&raw).unwrap();
        let op = Op::IdentityMergeStep(IdentityMergeStep { into: p, max_units: 1 });
        let mut tx = SignedTx { op_type: op.code(), op_version: 1, body: op.to_value(), signatures: vec![], ..base };
        tx.header.rule_version = r.version;
        tx.header.max_work = 3_000_000;
        let id = tx.tx_id().unwrap();
        tx.signatures = vec![SigEntry { role: ROLE_SIGNER, ..wallet("F").entry(&id) }];
        tx.encode().unwrap()
    };
    let mut used = Vec::new();
    for (r, kept) in [(&with, false), (&rules(), true)] {
        let (code, detail, diff, ru) = run_metered(&s, r, &one_unit(r));
        assert_eq!((code, detail), (0, 0), "devices {}", r.devices());
        used.push(ru);
        let mut after = s.fork();
        after.apply(&diff.unwrap()).unwrap();
        assert_eq!(records::exists(&after, &keys::mls_device(&q, &key)).unwrap(), kept, "devices {}", r.devices());
        let key_status = typed::get::<SessionKey, _>(&after, &keys::session_key(&q, &key)).unwrap().status;
        let grant_status = typed::get::<Capability, _>(&after, &keys::capability(&gid)).unwrap().status;
        assert_eq!((key_status, grant_status), (SessionKey::REVOKED, Capability::REVOKED));
        let w = typed::get::<MergeWorkKeyed, _>(&after, &keys::merge_work_of(&p)).unwrap();
        assert_eq!((w.stage, w.next, w.units_paid), (3, 2, 9));
    }
    // The device record's read is the one difference in the work: a
    // deletion adds no state bytes, and the transaction is the same.
    assert_eq!(used[0] - used[1], rules().prices().read(), "ruUsed {used:?}");
}
