//! Rule version 13's Ethereum input under a wallet's rules (rule version
//! 9's version 2 policies, kept): 0x0D01 EXTERNAL_CHECKPOINT_SUBMIT and
//! 0x0D02 EXTERNAL_INPUT_SUBMIT through admission's real steps 1 to 9
//! (`tx::admit_signed_at`, step 9 by `wallet::admit`). Both are POLICY
//! (`wallet_rules::CLASSES`, P61 1.20), so a policy wallet's POLICY rule
//! judges them: no single key bypasses a wallet's rules for the input. And
//! 1.20's `walletClass` vectors through step 9's judge; and an identity with
//! a policy (1.30), whose POLICY rule judges them too
//! (`Admitted::policy_class`).
//!
//! W is an Ethereum key's address whose first POLICY_SET names three owner
//! keys A, B and C (keyType 1), not W's own key: every rule at least two of
//! the three, EVERYDAY A alone.

use chain_exec::typed::{self, AccountPolicy, Principal};
use chain_exec::wallet::WalletRecord;
use chain_exec::{membership, money, tx, Block, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::State;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{Admitted, SignedTx};
use chain_tx::eth_ops::{ExternalCheckpointSubmit, ExternalInputSubmit};
use chain_tx::hash::{address_word, unhex, unhex32, word_address, B32, ZERO32};
use chain_tx::header::{TxHeader, ROLE_COSIGNER};
use chain_tx::ops::Op;
use chain_tx::rules::{EthStart, Rules};
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{self as wr, WalletPolicy, ROLE_NEW_SIGNER};
use serde_json::Value;

const NET: B32 = [0x7a; 32];
const T0: u64 = 1_800_000_000_000;
const ONE: u128 = 1_000_000_000_000_000_000;
/// The identity W acts for in the principal cases.
const X: B32 = [0xa9; 32];

fn a() -> Wallet {
    Wallet::from_seed(b"rv13 policy wallet: owner a")
}
fn b() -> Wallet {
    Wallet::from_seed(b"rv13 policy wallet: owner b")
}
fn c() -> Wallet {
    Wallet::from_seed(b"rv13 policy wallet: owner c")
}
/// W's own key, left out of its policy.
fn e() -> Wallet {
    Wallet::from_seed(b"rv13 policy wallet: the wallet's own key")
}

/// Rule version 9's wallet rules with the Ethereum input open over them.
fn rules() -> Rules {
    let mut r = Rules::multisig_preview(NET);
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    wr::open(&mut d);
    chain_tx::eth_input::open(&mut d);
    r.define(&d);
    chain_tx::eth_input::set_entry_values(&mut r, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 });
    r
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

/// Two of A, B and C: nodes 0 to 2 the members, node 3 AT_LEAST 2.
fn two_of_three() -> Vec<PolicyNode> {
    vec![m(0), m(1), m(2), PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![2])]
}

/// A 2-of-3 version 2 policy: every rule two of A, B and C, EVERYDAY A.
fn policy() -> WalletPolicy {
    let member = |k: &Wallet| PolicyMember { kind: MEMBER_WALLET, id: address_word(&k.address()) };
    WalletPolicy::from_rules(
        vec![member(&a()), member(&b()), member(&c())],
        vec![
            (class::MONEY, two_of_three()),
            (class::POLICY, two_of_three()),
            (class::RECOVERY, two_of_three()),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, two_of_three()),
        ],
        100 * ONE,
        7,
    )
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../chain-tx/vectors/spec/vectors-eth.json")).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

/// A number the vectors give as a JSON number or a decimal string.
fn num(v: &Value) -> u64 {
    v.as_u64().or_else(|| v.as_str()?.parse().ok()).unwrap()
}

/// 0x0D02: the first account case's body of rule version 13's vectors.
fn input() -> Op {
    let v = vectors();
    let x = &v["verifier"]["account"]["cases"][0]["body"];
    let n = |k: &str| num(&x[k]);
    Op::ExternalInputSubmit(ExternalInputSubmit {
        trie: n("trie") as u8,
        number: n("number"),
        account: bytes(&x["account"]).try_into().unwrap(),
        key: unhex32(x["key"].as_str().unwrap()).unwrap(),
        skip: n("skip") as u8,
        nodes: x["nodes"].as_array().unwrap().iter().map(bytes).collect(),
        log_pos: n("logPos") as u16,
        line: n("line") as u16,
        last: n("last") as u8,
    })
}

/// 0x0D01: the first checkpoint case's body (a CHILD step).
fn checkpoint() -> Op {
    let v = vectors();
    let x = &v["checkpoint"][0]["body"];
    Op::ExternalCheckpointSubmit(ExternalCheckpointSubmit {
        header: bytes(&x["header"]),
        via: num(&x["via"]) as u8,
        child: bytes(&x["child"]),
        anchor: num(&x["anchor"]),
    })
}

/// W's chain: the state and W's next nonce by principal.
struct World {
    s: State,
    rules: Rules,
    w: [u8; 20],
    nonce: std::collections::BTreeMap<B32, u64>,
}

impl World {
    /// W funded, its first policy set by its own key with A, B and C
    /// proving themselves: in force at once.
    fn protected() -> World {
        let rules = rules();
        let mut s = State::new();
        let done = typed::IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        let w = e().address();
        money::credit(&mut s, HolderKind::Address, &address_word(&w), &rules.currency_asset, 1_000 * ONE).unwrap();
        let mut world = World { s, rules, w, nonce: Default::default() };
        let first = Op::PolicySet2(policy());
        let bytes = world.bytes(&first, &e(), &[], &[a(), b(), c()], ZERO32);
        world.run(&bytes);
        let rec = chain_exec::wallet::record(&world.s, &world.w).unwrap();
        assert_eq!(rec, Some(WalletRecord::first(policy())), "the 2-of-3 policy in force");
        world
    }

    /// W also bound to identity X, as one of its wallets.
    fn for_identity(mut self) -> World {
        let pr = Principal { kind: 1, status: 1, anchor: self.w, ..Principal::default() };
        typed::put(&mut self.s, &keys::principal(&X), &pr).unwrap();
        membership::bind(&mut self.s, &X, &self.w, membership::VIA_JOINED, 0, 1, self.rules.ptdh()).unwrap();
        self
    }

    /// `op` for W (or for `principal`), entry 0 `by`, co-signers `cos` and
    /// NEW_SIGNER entries `news`.
    fn bytes(&self, op: &Op, by: &Wallet, cos: &[Wallet], news: &[Wallet], principal: B32) -> Vec<u8> {
        let header = TxHeader {
            rule_version: 1,
            principal,
            key_type: 1,
            key_id: address_word(&self.w),
            nonce: self.nonce.get(&principal).copied().unwrap_or(0),
            not_before: T0 - 1_000,
            expires_at: T0 + 60_000,
            fee_mode: 3,
            max_fee: 10 * ONE,
            max_work: 3_000_000,
            ..TxHeader::default()
        };
        let mut tx = SignedTx {
            network_id: NET,
            header,
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        let mut cos = cos.to_vec();
        cos.sort_by_key(Wallet::address);
        let mut news = news.to_vec();
        news.sort_by_key(Wallet::address);
        tx.signatures = std::iter::once(by.entry(&id))
            .chain(cos.iter().map(|k| chain_tx::header::SigEntry { role: ROLE_COSIGNER, ..k.entry(&id) }))
            .chain(news.iter().map(|k| chain_tx::header::SigEntry { role: ROLE_NEW_SIGNER, ..k.entry(&id) }))
            .collect();
        tx.encode().unwrap()
    }

    fn admit(&self, bytes: &[u8]) -> Result<(), Reject> {
        let block = Block { height: 9, time_ms: T0 };
        match tx::admit_signed_at(&self.s, bytes, &self.rules, &block, &Native) {
            Ok(_) => Ok(()),
            Err(Fail::Rule(r)) => Err(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        }
    }

    /// Admitted and run to success, its writes applied.
    fn run(&mut self, bytes: &[u8]) {
        let block = Block { height: 9, time_ms: T0 };
        let (a, signers) = tx::admit_signed_at(&self.s, bytes, &self.rules, &block, &Native).unwrap();
        let params = Params::new(self.rules.clone());
        let tdh = chain_exec::tdh::HeldLists::new();
        let env =
            chain_exec::Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_signed(&self.s, &env, &a, &signers.cosigners).unwrap() {
            TxOutcome::Executed(x) => {
                assert_eq!((x.code, x.detail), (0, 0), "the first policy runs");
                self.s.apply(&x.diff).unwrap();
                *self.nonce.entry(a.tx.header.principal).or_insert(0) += 1;
            }
            TxOutcome::Inadmissible(r) => panic!("{r}"),
        }
    }
}

fn threshold() -> Reject {
    Reject::signatures(codes::SIGNER_THRESHOLD, 0)
}

fn not_bound() -> Reject {
    Reject::signatures(codes::KEY_NOT_BOUND, 1)
}

/// The three cases for one operation, for W itself (principal zero) or for
/// identity X.
fn the_wallets_rules_hold(op: &Op, w: &World, principal: B32) {
    let name = format!("op 0x{:04x}, principal {}", op.code(), if principal == ZERO32 { "zero" } else { "X" });
    // (1) One owner key alone: POLICY (each one's CLASSES row) wants two.
    assert_eq!(w.admit(&w.bytes(op, &a(), &[], &[], principal)), Err(threshold()), "{name}: A alone");
    assert_eq!(w.admit(&w.bytes(op, &c(), &[], &[], principal)), Err(threshold()), "{name}: C alone");
    // (2) Two owner keys meet POLICY: admitted (steps 1 to 9).
    assert_eq!(w.admit(&w.bytes(op, &a(), &[b()], &[], principal)), Ok(()), "{name}: A and B");
    assert_eq!(w.admit(&w.bytes(op, &c(), &[a()], &[], principal)), Ok(()), "{name}: C and A");
    // (3) W's own key, no member: 0x0205, entry 0; with an owner as
    // co-signer too.
    assert_eq!(w.admit(&w.bytes(op, &e(), &[], &[], principal)), Err(not_bound()), "{name}: W's own key");
    let got = w.admit(&w.bytes(op, &e(), &[a()], &[], principal));
    assert_eq!(got.map_err(|r| r.code), Err(codes::KEY_NOT_BOUND), "{name}: W's own key with A");
}

#[test]
fn input_submit_a_2_of_3_wallets_single_key_is_refused_its_two_owner_keys_admitted() {
    let w = World::protected();
    the_wallets_rules_hold(&input(), &w, ZERO32);
}

#[test]
fn checkpoint_submit_a_2_of_3_wallets_single_key_is_refused_its_two_owner_keys_admitted() {
    let w = World::protected();
    the_wallets_rules_hold(&checkpoint(), &w, ZERO32);
}

/// P61 1.20's `walletClass` vectors (vectors-eth.json): a wallet with the
/// default rules and owner keys P and B of keyType 1, and a helper R,
/// sends each operation, judged by step 9 in 1.29's order. P and B pass; P
/// alone or B alone is 0x0212 naming the signature list; R in any set is
/// 0x0205 naming its entry, before any rule is read. `withoutClass`: with
/// no class the operation is refused outright, P and B too, 0x0212 naming
/// nothing, which `class_or_refused` gives for an operation no row names.
#[test]
fn the_wallet_class_vectors() {
    let v = vectors();
    let x = &v["walletClass"];
    assert_eq!(x["class"], "POLICY");
    let pol = {
        let b = bytes(&x["policy"]);
        let mut rd = Reader::new(&b);
        let value = registry().decode(&Ty::Struct("Policy2"), &mut rd).unwrap();
        assert_eq!(rd.position(), b.len(), "the whole policy read");
        WalletPolicy::from_value(&value).unwrap()
    };
    let r = rules();
    let who = |n: &Value| word_address(&unhex32(x["members"][n.as_str().unwrap()].as_str().unwrap()).unwrap()).unwrap();
    let detail = |d: &Value| u32::from_str_radix(d.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let st = wr::WalletState {
        policy: &pol,
        pending: None,
        locked: false,
        bucket_left: pol.daily_limit,
        spendable: u128::MAX,
        solo_ok: true,
        escrow: wr::EscrowRead::NotRead,
        named_pending: None,
        control_waits: false,
        control_senior: false,
    };
    // `op` from `signers`, entry 0 first, through step 9's judge.
    let judged = |op: Op, signers: &[[u8; 20]]| {
        let header = TxHeader {
            rule_version: 13,
            key_type: 1,
            key_id: address_word(&signers[0]),
            expires_at: T0 + 60_000,
            ..TxHeader::default()
        };
        let tx = SignedTx {
            network_id: NET,
            header,
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let a = Admitted { tx, op, tx_id: [9; 32], size: 0 };
        wr::judge(&st, &a, signers, T0, &r).map(|_| ()).map_err(|e| (e.code, e.detail))
    };
    let signers = |c: &Value| -> Vec<[u8; 20]> { c["signers"].as_array().unwrap().iter().map(who).collect() };
    let want = |c: &Value| (num(&c["code"]) as u16, detail(&c["detail"]));
    let cases = x["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 12);
    for (i, c) in cases.iter().enumerate() {
        let op = match c["op"].as_str().unwrap() {
            "0x0D01" => checkpoint(),
            "0x0D02" => input(),
            o => panic!("case {i}: {o}"),
        };
        assert_eq!(wr::wallet_op(&op, T0, &r.currency_asset), Some(wr::WalletOp::Policy), "case {i}");
        let got = judged(op, &signers(c));
        match want(c) {
            (0, _) => assert_eq!(got, Ok(()), "case {i}: {c}"),
            w => assert_eq!(got, Err(w), "case {i}: {c}"),
        }
    }
    // withoutClass: the same signers on an operation with no class, as
    // 0x0D01 and 0x0D02 were before 1.20 named theirs, through the same
    // judge; IDENTITY_KEEP, which no wallet rule version runs, stands in.
    // P and B meet POLICY, yet are refused at the class, after the signer
    // checks, with no fallback.
    assert_eq!(wr::wallet_op(&Op::IdentityKeep, T0, &r.currency_asset), None);
    let without = x["withoutClass"].as_array().unwrap();
    assert_eq!(without.len(), 2);
    for c in without {
        assert_eq!(judged(Op::IdentityKeep, &signers(c)), Err(want(c)), "{c}");
        assert_eq!(wr::class_or_refused(None), Err(Reject { code: want(c).0, detail: want(c).1 }), "{c}");
    }
}

/// Y's wallets, none with a policy of its own, under Y's policy.
fn g() -> Wallet {
    Wallet::from_seed(b"rv13 identity policy: wallet g")
}
fn h() -> Wallet {
    Wallet::from_seed(b"rv13 identity policy: wallet h")
}
fn k() -> Wallet {
    Wallet::from_seed(b"rv13 identity policy: wallet k")
}
/// Bound to Y but outside its policy.
fn d() -> Wallet {
    Wallet::from_seed(b"rv13 identity policy: wallet d")
}

/// The identity whose policy holds.
const Y: B32 = [0xb7; 32];

/// `op` for identity Y, entry 0 `by` and co-signers `cos`.
fn for_y(op: &Op, by: &Wallet, cos: &[Wallet]) -> Vec<u8> {
    for_principal(Y, op, by, cos)
}

/// `op` for `principal`, entry 0 `by` and co-signers `cos` in ascending
/// address order, as step 8 asks.
fn for_principal(principal: B32, op: &Op, by: &Wallet, cos: &[Wallet]) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal,
        key_type: 1,
        key_id: address_word(&by.address()),
        nonce: 0,
        not_before: T0 - 1_000,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 3_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NET,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let mut cos = cos.to_vec();
    cos.sort_by_key(Wallet::address);
    tx.signatures = std::iter::once(by.entry(&id))
        .chain(cos.iter().map(|w| chain_tx::header::SigEntry { role: ROLE_COSIGNER, ..w.entry(&id) }))
        .collect();
    tx.encode().unwrap()
}

/// An identity with a policy (P61 1.30): 0x0D01 and 0x0D02 are POLICY there
/// too (`Admitted::policy_class`), so its POLICY rule judges them. Y's
/// wallets G, H and K under "any 2 of G, H, K" for MONEY and POLICY, and D
/// bound to Y outside it: one bound wallet alone is refused 0x0212 naming
/// the signature list, where an operation with no class would be its one
/// wallet's; two members are admitted (steps 1 to 9); a member with D is
/// refused 0x0205 naming D's entry.
#[test]
fn for_an_identity_with_a_policy_its_policy_rule_holds() {
    let rules = rules();
    assert!(rules.identity_policies());
    let mut s = State::new();
    let done = typed::IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: g().address(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&Y), &pr).unwrap();
    for w in [g(), h(), k(), d()] {
        membership::bind(&mut s, &Y, &w.address(), membership::VIA_JOINED, 0, 1, rules.ptdh()).unwrap();
        money::credit(&mut s, HolderKind::Address, &address_word(&w.address()), &rules.currency_asset, 100 * ONE)
            .unwrap();
    }
    let member = |w: &Wallet| PolicyMember { kind: MEMBER_WALLET, id: address_word(&w.address()) };
    let pol = Policy::from_rules(
        vec![member(&g()), member(&h()), member(&k())],
        vec![(class::MONEY, two_of_three()), (class::POLICY, two_of_three())],
    );
    chain_exec::policy::put(&mut s, &Y, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    let admit = |bytes: &[u8]| -> Result<(), Reject> {
        let block = Block { height: 9, time_ms: T0 };
        match tx::admit_signed_at(&s, bytes, &rules, &block, &Native) {
            Ok(_) => Ok(()),
            Err(Fail::Rule(r)) => Err(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        }
    };
    for op in [input(), checkpoint()] {
        let name = format!("op 0x{:04x}", op.code());
        assert_eq!(admit(&for_y(&op, &g(), &[])), Err(threshold()), "{name}: G alone");
        assert_eq!(admit(&for_y(&op, &k(), &[])), Err(threshold()), "{name}: K alone");
        assert_eq!(admit(&for_y(&op, &g(), &[h()])), Ok(()), "{name}: G and H");
        assert_eq!(admit(&for_y(&op, &k(), &[g()])), Ok(()), "{name}: K and G");
        // D is bound to Y but no member of its policy: 0x0205 naming its
        // entry, the co-signer's, before the rule is read.
        assert_eq!(
            admit(&for_y(&op, &g(), &[d()])),
            Err(Reject { code: codes::KEY_NOT_BOUND, detail: 0x0200_0002 }),
            "{name}: G and D"
        );
    }
}

/// A spec test key (the network's vectors_passkeys.key): SHA-256 of "P61
/// passkey test key " and `label`, as a number, mod n - 1, plus 1. Every
/// SHA-256 below n - 1, all but a 2^-128 chance, is that number plus 1;
/// the test refuses any other.
fn spec_wallet(label: &str) -> Wallet {
    use sha2::{Digest, Sha256};
    const N_MINUS_1: B32 = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae,
        0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x40,
    ];
    let h: B32 = Sha256::digest(format!("P61 passkey test key {label}").as_bytes()).into();
    assert!(h < N_MINUS_1, "{label}: a hash past n - 1");
    let mut k = h;
    for b in k.iter_mut().rev() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
    Wallet::from_secret(k)
}

/// P61 1.20's `identityClass` vectors (vectors-eth.json, the network
/// draft A): an identity p whose policy (1.30) is MONEY all of A, B and C,
/// POLICY and RECOVERY any two, and D bound to p outside it. Each case is
/// signed by the spec's own keys and run through admission, steps 1 to 9,
/// at rule version 13: `cases` (0x0D01 and 0x0D02 POLICY: two members
/// pass, one alone or all three in an order that isn't the minimal set
/// 0x0212, D in any set 0x0205 naming its entry), `moneyContrast` (a
/// currency BALANCE_TRANSFER, MONEY: A and B 0x0212, all three pass) and
/// `noPolicy` (no policy in force: one bound wallet signs, a co-signer
/// 0x010F). `withoutClass` reads the reference's class table at rule
/// version 12; here step 1 refuses both operations under a rule set without
/// the Ethereum input, as at rule version 12 (0x0107), so no table is read.
#[test]
fn the_identity_class_vectors() {
    let v = vectors();
    let x = &v["identityClass"];
    assert_eq!(x["class"], "POLICY");
    let p = unhex32(x["principal"].as_str().unwrap()).unwrap();
    // The spec's keys, each found by the address the vector gives it.
    let keys: Vec<Wallet> =
        ["A", "B", "C", "D"].iter().map(|n| spec_wallet(&format!("eth identity class {n}"))).collect();
    let named = |n: &str| -> Wallet {
        let a = x["members"].get(n).or_else(|| x["boundNotMember"].get(n)).and_then(Value::as_str).unwrap();
        let a: [u8; 20] = bytes(&Value::from(a)).try_into().unwrap();
        keys.iter().find(|k| k.address() == a).unwrap_or_else(|| panic!("{n}: no spec key has {a:?}")).clone()
    };
    let ws: Vec<(&str, Wallet)> = ["A", "B", "C", "D"].iter().map(|n| (*n, named(n))).collect();
    let wallet = |n: &str| ws.iter().find(|(m, _)| *m == n).unwrap().1.clone();
    let pol = {
        let b = bytes(&x["policy"]);
        let mut rd = Reader::new(&b);
        let value = registry().decode(&Ty::Struct("Policy"), &mut rd).unwrap();
        assert_eq!(rd.position(), b.len(), "the whole policy read");
        Policy::from_value(&value).unwrap()
    };
    let rules = rules();
    let world = |with_policy: bool| -> State {
        let mut s = State::new();
        let done = typed::IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        let pr = Principal { kind: 1, status: 1, anchor: wallet("A").address(), ..Principal::default() };
        typed::put(&mut s, &keys::principal(&p), &pr).unwrap();
        for (_, w) in &ws {
            membership::bind(&mut s, &p, &w.address(), membership::VIA_JOINED, 0, 1, rules.ptdh()).unwrap();
            money::credit(&mut s, HolderKind::Address, &address_word(&w.address()), &rules.currency_asset, 100 * ONE)
                .unwrap();
        }
        if with_policy {
            chain_exec::policy::put(&mut s, &p, &AccountPolicy { policy: pol.clone(), pending: None, seq: 0 }).unwrap();
        }
        s
    };
    let op_of = |c: &Value| match c["op"].as_str().unwrap() {
        "0x0D01" => checkpoint(),
        "0x0D02" => input(),
        "0x0901" => Op::BalanceTransfer(chain_tx::ops::BalanceTransfer {
            asset_id: rules.currency_asset,
            amount: 1,
            recipient_kind: chain_tx::ops::RECIPIENT_ADDRESS,
            recipient: address_word(&[0x99; 20]),
            memo: ZERO32,
        }),
        o => panic!("{o}"),
    };
    let detail = |d: &Value| u32::from_str_radix(d.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let admit = |s: &State, r: &Rules, c: &Value| -> Result<(), (u16, u32)> {
        let signers: Vec<Wallet> =
            c["signers"].as_array().unwrap().iter().map(|n| wallet(n.as_str().unwrap())).collect();
        let bytes = for_principal(p, &op_of(c), &signers[0], &signers[1..]);
        let block = Block { height: 9, time_ms: T0 };
        match tx::admit_signed_at(s, &bytes, r, &block, &Native) {
            Ok(_) => Ok(()),
            Err(Fail::Rule(e)) => Err((e.code, e.detail)),
            Err(Fail::Stop(e)) => panic!("{e}"),
        }
    };
    let replay = |group: &str, s: &State, want_rows: usize| {
        let rows = x[group].as_array().unwrap();
        assert_eq!(rows.len(), want_rows, "{group}");
        for (i, c) in rows.iter().enumerate() {
            assert_eq!(c["ruleVersion"], 13, "{group} {i}");
            let want = (num(&c["code"]) as u16, detail(&c["detail"]));
            match want {
                (0, _) => assert_eq!(admit(s, &rules, c), Ok(()), "{group} {i}: {c}"),
                w => assert_eq!(admit(s, &rules, c), Err(w), "{group} {i}: {c}"),
            }
        }
    };
    let (policy, none) = (world(true), world(false));
    replay("cases", &policy, 18);
    replay("moneyContrast", &policy, 2);
    replay("noPolicy", &none, 6);
    // withoutClass: step 1 refuses both operations under a rule set without
    // the Ethereum input, as at rule version 12, before any class is read.
    let without_eth_input = {
        let mut r = Rules::multisig_preview(NET);
        let mut d = Definition::of(&r);
        chain_tx::passkeys::open(&mut d);
        wr::open(&mut d);
        r.define(&d);
        r
    };
    let without = x["withoutClass"].as_array().unwrap();
    assert_eq!(without.len(), 2);
    for c in without {
        assert_eq!(c["ruleVersion"], 12);
        assert_eq!(admit(&none, &without_eth_input, c).map_err(|e| e.0), Err(codes::UNKNOWN_VERSION), "{c}");
    }
}

#[test]
fn for_an_identity_the_wallets_rules_still_hold() {
    let w = World::protected().for_identity();
    the_wallets_rules_hold(&input(), &w, X);
    the_wallets_rules_hold(&checkpoint(), &w, X);
}
