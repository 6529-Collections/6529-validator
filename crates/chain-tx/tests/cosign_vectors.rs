//! P61's co-signing vectors (`vectors-cosign.json`, made by the reference's
//! `vectors_cosign.py` from `cosign.py`;
//! the fixture manifest pins the copy), replayed against chain-tx's `cosign`:
//!
//! - `message`, `entries`: WalletCosign's type hash, the domain separator,
//!   the struct hash and m; three role-8 entries, one of each key type,
//!   verified over m with their key addresses and sizes;
//! - `step5`, `step8`: each refusal's code and detail, from lists of the
//!   reference's shapes (step 8's signed by this crate's test signers: the
//!   vectors give no signatures for them);
//! - `friction`: the "needs two members" test and its evaluations;
//! - `signers`, `identity`, `coSpend`, `memberRefusals`,
//!   `identityWithoutPolicy`: step 9's check, each case's principal,
//!   wallets and signers built as the reference builds them, and its
//!   outcome: admitted or the code and detail, how each member counted,
//!   the CoSpend writes, the evaluations, the wallets read and the fee
//!   allowance; describe's `locked` and `fits`; `revokes`: an identity's
//!   revoke by 1.29's revoke path off the path and on it, a shared
//!   account's refused, an operation with no class failing closed;
//! - `prices`: the bounds, this section's terms (`cosign::bound_terms`)
//!   beside the terms of the rows it is written over, each named;
//! - `rv17TxWorkFloor`: 3.2's [17] floor at its edges;
//! - `numbers`, `entry`: the role, the family, the key and its entry.

use std::collections::BTreeMap;

use chain_tx::codes::Reject;
use chain_tx::cosign::{self, How, Member, MemberRules, Principal, Signed, WClass};
use chain_tx::envelope;
use chain_tx::hash::{address_word, keccak256, unhex, unhex32, B32};
use chain_tx::header::SigEntry;
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::{P256Wallet, Passkey, Wallet};
use chain_tx::wallet_rules::{Bucket, WalletPolicy};
use chain_tx::work::sig_work;
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-cosign.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn b(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap_or_else(|| panic!("not hex: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap_or_else(|| panic!("not 32 bytes: {j}"))
}

fn a20(j: &Json) -> [u8; 20] {
    b(j).try_into().unwrap_or_else(|_| panic!("not 20 bytes: {j}"))
}

fn n(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a number: {j}"))
}

fn code_detail(r: &Reject) -> (String, String) {
    (format!("0x{:04X}", r.code), format!("0x{:08X}", r.detail))
}

fn vec_code(j: &Json) -> (String, String) {
    (s(&j["code"]).to_string(), s(&j["detail"]).to_string())
}

/// The cases of a list, by name.
fn by_name(list: &Json) -> BTreeMap<String, Json> {
    list.as_array().unwrap().iter().map(|c| (s(&c["name"]).to_string(), c.clone())).collect()
}

const X: u128 = 1_000_000_000_000_000_000;
const DAY: u64 = 86_400_000;
const T0: u64 = 1_797_033_600_000;

#[test]
fn numbers_and_the_entry() {
    let v = file();
    assert_eq!(n(&v["numbers"]["signatureRole"]["number"]), u64::from(cosign::ROLE));
    assert_eq!(n(&v["numbers"]["family"]["number"]), u64::from(cosign::FAMILY_CO_SPEND));
    assert_eq!(n(&v["numbers"]["scheduleKey"]["number"]), u64::from(chain_tx::params::WALLET_COSIGN_FROM_RULE_VERSION));
    assert_eq!(n(&v["entry"]["walletCosignFromRuleVersion"]), u64::from(cosign::FROM_RULE_VERSION));
    assert_eq!(cosign::entry_params_at(cosign::FROM_RULE_VERSION), vec![(0x0694, 17u32.to_be_bytes().to_vec())]);
}

#[test]
fn the_message() {
    let v = file();
    let m = &v["message"];
    assert_eq!(s(&m["encodeType"]), cosign::ENCODE_TYPE);
    assert_eq!(b32(&m["typeHash"]), cosign::TYPE_HASH);
    assert_eq!(cosign::type_hash(), cosign::TYPE_HASH);
    let net = b32(&m["networkId"]);
    assert_eq!(envelope::domain_separator(&net), b32(&m["domainSeparator"]));
    let (tx, w, other) = (b32(&m["txId"]), a20(&m["wallet"]), a20(&m["otherWallet"]));
    assert_eq!(cosign::struct_hash(&tx, &w), b32(&m["structHash"]));
    assert_eq!(cosign::message(&tx, &w, &net), b32(&m["m"]));
    assert_eq!(cosign::message(&tx, &other, &net), b32(&m["mOther"]));
    assert_eq!(keccak256(cosign::ENCODE_TYPE.as_bytes()), cosign::TYPE_HASH);
}

#[test]
fn the_entries() {
    let v = file();
    let m = &v["message"];
    let (net, tx, w) = (b32(&m["networkId"]), b32(&m["txId"]), a20(&m["wallet"]));
    let rows = v["entries"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for (row, kt) in rows.iter().zip([1u8, 5, 6]) {
        assert_eq!(n(&row["role"]), 8);
        assert_eq!(n(&row["keyType"]), u64::from(kt));
        let e = SigEntry { role: cosign::ROLE, key_type: kt, sig: b(&row["sig"]), proof: b(&row["proof"]) };
        let (wallet, key, q) =
            cosign::verify_entry(&Native, &tx, &net, &e, 2).unwrap_or_else(|_| panic!("{}", s(&row["name"])));
        assert_eq!((wallet, key), (w, a20(&row["keyAddress"])), "{}", s(&row["name"]));
        assert_eq!(q.is_some(), kt != 1);
        assert_eq!((1 + 1 + 4 + e.sig.len() + 4 + e.proof.len()) as u64, n(&row["bytes"]));
        // Over another wallet's message, or as a role-2 entry's over the
        // txId, the same bytes prove nothing for this key.
        let moved = SigEntry { proof: cosign::proof(&a20(&m["otherWallet"]), &e.proof[20..]), ..e.clone() };
        match cosign::verify_entry(&Native, &tx, &net, &moved, 2) {
            Ok((_, k, _)) => assert!(kt == 1 && k != key, "keyType 1 recovers another address"),
            Err(r) => assert_eq!(r, Reject::signatures(chain_tx::codes::BAD_SIGNATURE, 2)),
        }
    }
}

#[test]
fn step_5() {
    // The reference's shapes, each through step 5's list rules
    // (`envelope::check_signature_list`): entry 0 (keyType 6), a co-signer
    // (keyType 5), role 8 of keyType 5 and of keyType 1, none with a valid
    // signature, which step 5 doesn't read.
    use chain_tx::envelope::{check_signature_list, SignedTx};
    use chain_tx::header::TxHeader;
    use chain_tx::ops::code;
    let v = file();
    let net = [0x6a; 32];
    let open = cosign::opened(Rules::row9_preview(net), 9);
    let closed = Rules::row9_preview(net);
    let e0 = SigEntry { role: 0, key_type: 6, sig: vec![0; 64], proof: vec![1] };
    let co = SigEntry { role: 2, key_type: 5, sig: vec![0; 64], proof: vec![2; 33] };
    let r8 = SigEntry { role: 8, key_type: 5, sig: vec![0; 64], proof: vec![3; 53] };
    let r8k1 = SigEntry { role: 8, key_type: 1, sig: vec![0; 65], proof: vec![4; 20] };
    let h = TxHeader { principal: [0x53; 32], key_type: 6, key_id: address_word(&[7; 20]), ..TxHeader::default() };
    let tx = |h: &TxHeader, op_type: u16, sigs: Vec<SigEntry>| SignedTx {
        network_id: net,
        header: h.clone(),
        op_type,
        op_version: 1,
        body: chain_tx::schema::Value::Struct(vec![]),
        signatures: sigs,
    };
    let bt = code::BALANCE_TRANSFER;
    assert_eq!(
        check_signature_list(&tx(&h, bt, vec![e0.clone(), co.clone(), r8.clone(), r8k1.clone()]), &open),
        Ok(())
    );
    let with = |e: &SigEntry| vec![e0.clone(), e.clone()];
    let got: BTreeMap<&str, Result<(), Reject>> = [
        ("proof19", check_signature_list(&tx(&h, bt, with(&SigEntry { proof: vec![3; 19], ..r8.clone() })), &open)),
        (
            "keyType1Proof21",
            check_signature_list(&tx(&h, bt, with(&SigEntry { proof: vec![4; 21], ..r8k1.clone() })), &open),
        ),
        ("coSignerAfterRole8", check_signature_list(&tx(&h, bt, vec![e0.clone(), r8.clone(), co.clone()]), &open)),
        (
            "principalZero",
            check_signature_list(&tx(&TxHeader { principal: [0; 32], ..h.clone() }, bt, with(&r8)), &open),
        ),
        (
            "behindSessionKey",
            check_signature_list(&tx(&TxHeader { auth_ref: [9; 32], ..h.clone() }, bt, with(&r8)), &open),
        ),
        ("onIdentityKeep", check_signature_list(&tx(&h, code::IDENTITY_KEEP, with(&r8)), &open)),
        ("beforeTheRow", check_signature_list(&tx(&h, bt, with(&r8)), &closed)),
        ("keyType2", check_signature_list(&tx(&h, bt, with(&SigEntry { key_type: 2, ..r8.clone() })), &open)),
        ("keyType5Sig65", check_signature_list(&tx(&h, bt, with(&SigEntry { sig: vec![0; 65], ..r8.clone() })), &open)),
        ("onIdentityMerge", check_signature_list(&tx(&h, code::IDENTITY_MERGE, with(&r8)), &open)),
        // 1.17's operations that take one wallet key alone take no role 8,
        // as they take no co-signer.
        ("onOneWalletKeyOperation", check_signature_list(&tx(&h, code::PROVIDER_REGISTER, with(&r8)), &open)),
    ]
    .into_iter()
    .collect();
    let cases = by_name(&v["step5"]["refusals"]);
    assert_eq!(cases.len(), got.len());
    for (name, case) in &cases {
        let r = got.get(name.as_str()).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(code_detail(r.as_ref().unwrap_err()), vec_code(case), "{name}");
    }
}

#[test]
fn step_8() {
    // Each refusal's code and detail from a list of the reference's shape,
    // signed by this crate's test signers. Under row 9's rule set with the
    // section opened, through `verify_signature_under` (tests/cosign.rs holds
    // the same at rule version 10).
    use chain_tx::envelope::{admit, verify_signature_under, Recovered, SignedTx, WalletPolicy};
    use chain_tx::hash::ZERO32;
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
    let v = file();
    let net = [0x6a; 32];
    let r = cosign::opened(Rules::row9_preview(net), 9);
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: chain_tx::ids::asset_fake6529(),
        amount: X,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[0xa7; 20]),
        memo: ZERO32,
    });
    let run = |kt: u8, key_id: B32, entries: &dyn Fn(&B32) -> Vec<SigEntry>| -> Result<Recovered, Reject> {
        let header = TxHeader {
            rule_version: 9,
            principal: [0x53; 32],
            key_type: kt,
            key_id,
            expires_at: 3_600_000,
            fee_mode: 3,
            max_fee: X,
            max_work: 1_000_000,
            ..TxHeader::default()
        };
        let mut t = SignedTx {
            network_id: net,
            header,
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![],
        };
        t.signatures = entries(&t.tx_id().unwrap());
        let a = admit(&t.encode().unwrap(), &r)?;
        verify_signature_under(&a, None, WalletPolicy::Absent, &r, &Native)
    };
    let (wa, wb) = ([0xa1u8; 20], [0xb2u8; 20]);
    let e0 = Wallet::from_seed(b"rv17 vectors entry 0");
    let p = Passkey::new(b"rv17 vectors A phone", "example.com");
    let bk = P256Wallet::from_seed(b"rv17 vectors A backup");
    let pb = Passkey::new(b"rv17 vectors B phone", "example.com");
    let bb = P256Wallet::from_seed(b"rv17 vectors B backup");
    let sign = |k: usize, id: &B32, w: &[u8; 20]| match k {
        0 => p.wallet_cosigner_entry(id, w, &net),
        1 => bk.wallet_cosigner_entry(id, w, &net),
        2 => pb.wallet_cosigner_entry(id, w, &net),
        _ => bb.wallet_cosigner_entry(id, w, &net),
    };
    let addr = |k: usize| [p.address(), bk.address(), pb.address(), bb.address()][k];
    let mut groups = [(wa, 0usize), (wa, 1), (wb, 2), (wb, 3)];
    groups.sort_by_key(|(w, k)| (*w, addr(*k)));
    let good = run(1, e0.key_id(), &|id| {
        std::iter::once(e0.entry(id)).chain(groups.iter().map(|(w, k)| sign(*k, id, w))).collect()
    })
    .expect("four role-8 entries of two wallets in order");
    let want: Vec<([u8; 20], [u8; 20])> = groups.iter().map(|(w, k)| (*w, addr(*k))).collect();
    assert_eq!(good.wallet_cosigners(), want.as_slice());
    assert_eq!(n(&v["step8"]["passes"]), 5);
    let other = keccak256(b"another transaction");
    let k1 = Wallet::from_seed(b"rv17 vectors A keyType 1");
    let mut got: BTreeMap<&str, Reject> = BTreeMap::new();
    let mut put = |name, r: Result<Recovered, Reject>| {
        got.insert(name, r.expect_err(name));
    };
    put(
        "notAscending",
        run(1, e0.key_id(), &|id| {
            std::iter::once(e0.entry(id)).chain(groups.iter().rev().map(|(w, k)| sign(*k, id, w))).collect()
        }),
    );
    put("entry0KeyAgain", run(6, p.key_id(), &|id| vec![p.entry(id), sign(0, id, &wa)]));
    put("coSignerKeyAgain", run(1, e0.key_id(), &|id| vec![e0.entry(id), bb.cosigner_entry(id), sign(3, id, &wb)]));
    let q6 = Passkey { key: bk.clone(), ..Passkey::new(b"unused", "example.com") };
    put(
        "oneQTwoKeyTypes",
        run(1, e0.key_id(), &|id| {
            let mut es =
                vec![(bk.address(), sign(1, id, &wa)), (q6.address(), q6.wallet_cosigner_entry(id, &wa, &net))];
            es.sort_by_key(|(a, _)| *a);
            std::iter::once(e0.entry(id)).chain(es.into_iter().map(|(_, e)| e)).collect()
        }),
    );
    put(
        "passkeyBatch",
        run(1, e0.key_id(), &|id| {
            let mut batch = vec![*id, other];
            batch.sort();
            vec![e0.entry(id), p.wallet_cosigner_entry_in(id, &wa, &net, &batch)]
        }),
    );
    put(
        "keyType5SignedTxId",
        run(1, e0.key_id(), &|id| {
            let e = bk.entry(id);
            vec![e0.entry(id), SigEntry { role: cosign::ROLE, proof: cosign::proof(&wa, &e.proof), ..e }]
        }),
    );
    put(
        "movedToAnotherWallet",
        run(1, e0.key_id(), &|id| {
            let mut e = sign(1, id, &wa);
            e.proof[..20].copy_from_slice(&wb);
            vec![e0.entry(id), e]
        }),
    );
    let moved1 = run(1, e0.key_id(), &|id| {
        let mut e = k1.wallet_cosigner_entry(id, &wa, &net);
        e.proof.copy_from_slice(&wb);
        vec![e0.entry(id), e]
    })
    .expect("keyType 1 recovers some address");
    assert_ne!(moved1.wallet_cosigners()[0].1, k1.address(), "another address");
    for (name, case) in by_name(&v["step8"]["cases"]) {
        if name == "keyType1MovedRecoversAnotherAddress" {
            assert_ne!(case["key"], case["recovered"]);
            continue;
        }
        let r = got.get(name.as_str()).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(code_detail(r), vec_code(&case), "{name}");
    }
}

// ------------------------------------------------------------ the rules

/// A rule of MEMBER, ALL, ANY and AT_LEAST nodes, as the reference's
/// `nodes_of` writes them.
#[derive(Clone)]
enum Spec {
    M(u8),
    All(Vec<Spec>),
    Any(Vec<Spec>),
    K(u8, Vec<Spec>),
}
use Spec::{All, Any, K, M};

fn nodes(s: &Spec) -> Vec<PolicyNode> {
    fn put(s: &Spec, out: &mut Vec<PolicyNode>) -> u8 {
        let (op, kids, arg) = match s {
            M(i) => (node::MEMBER, vec![], vec![*i]),
            All(k) => (node::ALL, k.clone(), vec![]),
            Any(k) => (node::ANY, k.clone(), vec![]),
            K(n, k) => (node::AT_LEAST, k.clone(), vec![*n]),
        };
        let inputs: Vec<u8> = kids.iter().map(|k| put(k, out)).collect();
        out.push(PolicyNode::new(op, inputs, arg));
        (out.len() - 1) as u8
    }
    let mut out = Vec::new();
    put(s, &mut out);
    out
}

#[test]
fn friction() {
    let v = file();
    let rules: BTreeMap<&str, Vec<PolicyNode>> = [
        ("ALL[A,B]", nodes(&All(vec![M(0), M(1)]))),
        ("AT_LEAST(2,A,B,C)", nodes(&K(2, vec![M(0), M(1), M(2)]))),
        ("ANY[ALL[A,B],ALL[C,D]]", nodes(&Any(vec![All(vec![M(0), M(1)]), All(vec![M(2), M(3)])]))),
        ("ANY[A,B]", nodes(&Any(vec![M(0), M(1)]))),
        ("ANY[ALL[A,B],C]", nodes(&Any(vec![All(vec![M(0), M(1)]), M(2)]))),
        ("MEMBER A", nodes(&M(0))),
        ("ANY[ALL[A,B],TDH_SHARE]", {
            let mut n = nodes(&All(vec![M(0), M(1)]));
            n.push(PolicyNode::new(node::TDH_SHARE, vec![], vec![0; 12]));
            n.push(PolicyNode::new(node::ANY, vec![2, 3], vec![]));
            n
        }),
    ]
    .into_iter()
    .collect();
    for c in v["friction"].as_array().unwrap() {
        let nodes = &rules[s(&c["rule"])];
        let (two, made) = cosign::needs_two(nodes, 4);
        assert_eq!(two, c["alwaysTwo"].as_bool().unwrap(), "{}", s(&c["rule"]));
        assert_eq!(u64::from(made), n(&c["evaluations"]), "{}", s(&c["rule"]));
    }
}

// ------------------------------------------------------------ the people

/// A passkey wallet born from its phone's key P, with the backup B and
/// the contact R (a helper), under the default rules: EVERYDAY P, MONEY
/// ALL [P, B], POLICY ANY [ALL [P, B], ALL [P, R]], RECOVERY ANY [B, R] (or
/// `recovery`), STOP ANY [B, ALL [P, R]]. The wallet's address is P's.
#[derive(Clone)]
struct Ruled {
    p: [u8; 20],
    b: [u8; 20],
    r: [u8; 20],
    policy: WalletPolicy,
}

fn member(a: [u8; 20], kind: u8) -> PolicyMember {
    PolicyMember { kind, id: address_word(&a) }
}

/// A member wallet with rules as `cosign::Principal` lists it.
fn with_rules((policy, locked, co_spend): (&WalletPolicy, bool, Bucket)) -> Member<'_> {
    Member::Rules(MemberRules { policy, locked, co_spend, class: None })
}

fn ruled(tag: u8, limit: u128, recovery: Option<Spec>) -> Ruled {
    let (p, b, r) = ([tag; 20], [tag | 1; 20], [tag | 2; 20]);
    let policy = WalletPolicy::from_rules(
        vec![member(p, MEMBER_WALLET), member(b, MEMBER_WALLET), member(r, MEMBER_HELPER)],
        vec![
            (class::MONEY, nodes(&All(vec![M(0), M(1)]))),
            (class::POLICY, nodes(&Any(vec![All(vec![M(0), M(1)]), All(vec![M(0), M(2)])]))),
            (class::RECOVERY, nodes(&recovery.unwrap_or(Any(vec![M(1), M(2)])))),
            (class::EVERYDAY, nodes(&M(0))),
            (class::STOP, nodes(&Any(vec![M(1), All(vec![M(0), M(2)])]))),
        ],
        limit,
        7,
    );
    Ruled { p, b, r, policy }
}

struct World {
    a: Ruled,
    b: Ruled,
    d: Ruled,
    c: [u8; 20],
    outsider: Ruled,
    old: [u8; 20],
}

fn world() -> World {
    World {
        a: ruled(0x10, 100 * X, None),
        b: ruled(0x20, 100 * X, None),
        d: ruled(0x40, 50 * X, None),
        c: [0x30; 20],
        outsider: ruled(0x50, 100 * X, None),
        old: [0x18; 20],
    }
}

/// S's (or p's) policy over A, B, C and D, indexes 0 to 3: MONEY `money`,
/// POLICY `policy` or ALL [A, B], RECOVERY `recovery` if given.
fn principal_policy(w: &World, money: &Spec, policy: Option<&Spec>, recovery: Option<&Spec>) -> Policy {
    let mut rules =
        vec![(class::MONEY, nodes(money)), (class::POLICY, nodes(policy.unwrap_or(&All(vec![M(0), M(1)]))))];
    if let Some(r) = recovery {
        rules.push((class::RECOVERY, nodes(r)));
    }
    let ids = [w.a.p, w.b.p, w.c, w.d.p];
    Policy::from_rules(ids.iter().map(|x| member(*x, MEMBER_WALLET)).collect(), rules)
}

/// One case: P's policy and pending change, each member's rules (A, B, C
/// plain, D), the signers, the classes and the time.
struct Case<'w> {
    shared: bool,
    policy: Policy,
    pending: Option<Policy>,
    wallets: [Option<(&'w WalletPolicy, bool, Bucket)>; 4],
    key_id: [u8; 20],
    entry0: [u8; 20],
    role2: Vec<[u8; 20]>,
    role8: Vec<([u8; 20], [u8; 20])>,
    rv: u32,
    tip: bool,
    p_class: u8,
    wclass: Option<WClass>,
    t: u64,
}

fn wallets<'w>(
    w: &'w World,
    locked: &[char],
    spent: &[(char, Bucket)],
) -> [Option<(&'w WalletPolicy, bool, Bucket)>; 4] {
    let spent_of = |c: char| spent.iter().find(|(x, _)| *x == c).map_or(Bucket::default(), |(_, b)| *b);
    [
        Some((&w.a.policy, locked.contains(&'A'), spent_of('A'))),
        Some((&w.b.policy, locked.contains(&'B'), spent_of('B'))),
        None,
        Some((&w.d.policy, locked.contains(&'D'), spent_of('D'))),
    ]
}

/// What `cosign::describe` says of each member wallet with rules whose keys
/// signed: its index in P's policy, its lock, and whether its CoSpend fits.
type Described = Vec<(usize, bool, Option<bool>)>;

impl Case<'_> {
    fn run(&self) -> (Result<cosign::Verdict, Reject>, Described) {
        let members: Vec<Member<'_>> = self.wallets.iter().map(|x| x.map_or(Member::Plain, with_rules)).collect();
        let p =
            Principal { shared: self.shared, policy: &self.policy, pending: self.pending.as_ref(), members: &members };
        let t = Signed {
            key_id: self.key_id,
            entry0: self.entry0,
            role2: &self.role2,
            role8: &self.role8,
            first: 1,
            rule_version: self.rv,
            tip: self.tip,
        };
        let v = cosign::check(&p, &t, self.p_class, self.wclass, 17, self.t);
        let d = cosign::describe(&p, &t, self.wclass, 17, self.t).unwrap_or_default();
        (v, d)
    }
}

/// The vectors' name of the wallet at `addr`: A, B and D by their phone
/// keys' addresses, C by its own.
fn name_by_address(w: &World, addr: &[u8; 20]) -> &'static str {
    [(w.a.p, "A"), (w.b.p, "B"), (w.c, "C"), (w.d.p, "D")]
        .into_iter()
        .find(|(x, _)| x == addr)
        .map(|(_, n)| n)
        .unwrap_or_else(|| panic!("{addr:?} is none of A to D"))
}

/// The vectors' name of member `j` of `policy`, by its address: a
/// policy's members need not be in A to D's order.
fn name_of(w: &World, policy: &Policy, j: usize) -> &'static str {
    let addr = chain_tx::hash::word_address(&policy.members[j].id).expect("an address member");
    name_by_address(w, &addr)
}

fn how_word(h: How) -> &'static str {
    match h {
        How::Own => "own",
        How::Money => "MONEY",
        How::Everyday => "EVERYDAY",
        How::Policy => "POLICY",
        How::Recovery => "RECOVERY",
        How::Stop => "STOP",
        How::Revoke => "REVOKE",
    }
}

/// The case's outcome against the vector's.
fn compare(w: &World, policy: &Policy, name: &str, got: &Result<cosign::Verdict, Reject>, want: &Json) {
    let admitted = want["admitted"].as_bool().unwrap();
    match got {
        Err(r) => {
            assert!(!admitted, "{name}: refused {r:?}");
            assert_eq!(code_detail(r), vec_code(want), "{name}");
        }
        Ok(v) => {
            assert!(admitted, "{name}: admitted");
            let how: BTreeMap<String, String> =
                v.how.iter().map(|(j, h)| (name_of(w, policy, *j).to_string(), how_word(*h).to_string())).collect();
            let want_how: BTreeMap<String, String> =
                want["how"].as_object().unwrap().iter().map(|(k, x)| (k.clone(), s(x).to_string())).collect();
            assert_eq!(how, want_how, "{name}: how");
            let writes: BTreeMap<String, (String, u64)> = v
                .co_spend
                .iter()
                .map(|(a, b)| (name_by_address(w, a).to_string(), (b.used.to_string(), b.at_ms)))
                .collect();
            let want_writes: BTreeMap<String, (String, u64)> = want["coSpendWrites"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, x)| (k.clone(), (s(&x[0]).to_string(), n(&x[1]))))
                .collect();
            assert_eq!(writes, want_writes, "{name}: CoSpend");
            assert_eq!(u64::from(v.evaluations), n(&want["evaluations"]), "{name}: evaluations");
            assert_eq!(v.named.len() as u64, n(&want["walletReads"]), "{name}: wallet reads");
            assert_eq!(v.co_spend.len() as u64, n(&want["coSpendReads"]), "{name}: CoSpend reads");
            assert_eq!(v.fee_allowance, want["feeAllowance"].as_bool().unwrap(), "{name}: fee allowance");
        }
    }
}

/// A case of S's POLICY class, which W's table classes POLICY.
fn policy_op(c: Case<'_>) -> Case<'_> {
    Case { p_class: class::POLICY, wclass: Some(WClass::Policy), ..c }
}

fn pay(c: u128) -> (u8, Option<WClass>) {
    (class::MONEY, Some(WClass::Payment(c)))
}

#[test]
fn signers() {
    let v = file();
    let w = world();
    let cases = by_name(&v["signers"]);
    let (a, b, c, d) = (&w.a, &w.b, w.c, &w.d);
    let all_ac = All(vec![M(0), M(2)]);
    let all_ab = All(vec![M(0), M(1)]);
    let c100 = 60 * X;
    let base = |money: &Spec| Case {
        shared: true,
        policy: principal_policy(&w, money, None, None),
        pending: None,
        wallets: wallets(&w, &[], &[]),
        key_id: a.p,
        entry0: a.p,
        role2: vec![],
        role8: vec![],
        rv: 17,
        tip: false,
        p_class: pay(c100).0,
        wclass: pay(c100).1,
        t: T0,
    };
    let sorted = |mut x: Vec<([u8; 20], [u8; 20])>| {
        x.sort();
        x
    };
    let rec_principal = principal_policy(&w, &all_ab, None, Some(&all_ab));
    let strict = ruled(0x10, 100 * X, Some(All(vec![M(1), M(2)])));
    let plain2 = Policy::from_rules(
        vec![member(c, MEMBER_WALLET), member(a.p, MEMBER_WALLET)],
        vec![(class::MONEY, nodes(&All(vec![M(0), M(1)]))), (class::POLICY, nodes(&M(0)))],
    );
    let all: Vec<(&str, Case<'_>)> = vec![
        ("phoneWithPlainCoSigner", Case { role2: vec![c], ..base(&all_ac) }),
        ("plainEntry0PhoneRole8", Case { key_id: c, entry0: c, role8: vec![(a.p, a.p)], ..base(&all_ac) }),
        ("twoPhonesAllAB", Case { role8: vec![(b.p, b.p)], ..base(&all_ab) }),
        ("phoneUnderAnyACRefused", Case { role2: vec![c], ..base(&Any(vec![M(0), M(2)])) }),
        ("moneyAloneUnderAnyAC", Case { role2: vec![a.b], ..base(&Any(vec![M(0), M(2)])) }),
        (
            "phonesUnderAnyAllABCRefused",
            Case { role8: vec![(b.p, b.p)], ..base(&Any(vec![All(vec![M(0), M(1)]), M(2)])) },
        ),
        ("phonesUnderAtLeast2", Case { role8: vec![(b.p, b.p)], ..base(&K(2, vec![M(0), M(1), M(2)])) }),
        (
            "phoneWithPendingEasingRefused",
            Case {
                role2: vec![c],
                pending: Some(principal_policy(&w, &Any(vec![M(0), M(2)]), None, None)),
                ..base(&all_ac)
            },
        ),
        (
            "moneyWithPendingEasing",
            Case {
                role2: vec![a.b, c],
                pending: Some(principal_policy(&w, &Any(vec![M(0), M(2)]), None, None)),
                ..base(&all_ac)
            },
        ),
        ("lockedPhoneRefused", Case { role2: vec![c], wallets: wallets(&w, &['A'], &[]), ..base(&all_ac) }),
        ("lockedWalletMoney", Case { role2: vec![a.b, c], wallets: wallets(&w, &['A'], &[]), ..base(&all_ac) }),
        ("phoneTippedRefused", Case { role2: vec![c], tip: true, ..base(&all_ac) }),
        ("moneyTipped", Case { role2: vec![a.b, c], tip: true, ..base(&all_ac) }),
        (
            "anotherAssetByPhoneRefused",
            Case { role2: vec![c], p_class: class::MONEY, wclass: Some(WClass::Money), ..base(&all_ac) },
        ),
        ("role8NamesAPlainMember", Case { role2: vec![a.b], role8: vec![(c, c)], ..base(&all_ac) }),
        ("role8NamesEntry0Wallet", Case { role8: vec![(a.p, a.b)], ..base(&all_ac) }),
        (
            "role8NamesANonMember",
            Case { role2: vec![a.b, c], role8: vec![(w.outsider.p, w.outsider.p)], ..base(&all_ac) },
        ),
        ("role8HelperKey", policy_op(Case { role2: vec![a.b], role8: vec![(b.p, b.r)], ..base(&all_ab) })),
        (
            "entry0HelperKey",
            Case {
                entry0: a.r,
                role8: vec![(b.p, b.b)],
                p_class: class::RECOVERY,
                wclass: Some(WClass::Recovery),
                ..base(&all_ab)
            },
        ),
        (
            "role8KeyNotInSettledPolicy",
            policy_op(Case { role2: vec![a.b], role8: vec![(b.p, w.old)], ..base(&all_ab) }),
        ),
        ("keyIdNamesNoMember", Case { key_id: a.b, entry0: a.b, role8: vec![(b.p, b.p)], ..base(&all_ab) }),
        ("oldShapeRefused", Case { key_id: c, entry0: c, role2: vec![a.p], ..base(&all_ac) }),
        ("plainMemberAsRole2BesideW", Case { role2: vec![a.b, c], ..base(&all_ac) }),
        (
            "policySet",
            policy_op(Case { role2: vec![a.b], role8: sorted(vec![(b.p, b.p), (b.p, b.b)]), ..base(&all_ab) }),
        ),
        ("policySetPhonesRefused", policy_op(Case { role8: vec![(b.p, b.p)], ..base(&all_ab) })),
        (
            "recoveryStartBackups",
            Case {
                policy: rec_principal.clone(),
                entry0: a.b,
                role8: vec![(b.p, b.b)],
                p_class: class::RECOVERY,
                wclass: Some(WClass::Recovery),
                ..base(&all_ab)
            },
        ),
        (
            "recoveryNeedsAHelperRefused",
            Case {
                policy: rec_principal.clone(),
                wallets: [
                    Some((&strict.policy, false, Bucket::default())),
                    Some((&b.policy, false, Bucket::default())),
                    None,
                    Some((&d.policy, false, Bucket::default())),
                ],
                entry0: a.b,
                role8: vec![(b.p, b.b)],
                p_class: class::RECOVERY,
                wclass: Some(WClass::Recovery),
                ..base(&all_ab)
            },
        ),
        (
            "policyCancelByBackups",
            Case {
                entry0: a.b,
                role8: vec![(b.p, b.b)],
                p_class: class::POLICY,
                wclass: Some(WClass::Stop),
                ..base(&all_ab)
            },
        ),
        ("signedFor16WalletWithRules", Case { role2: vec![a.b, c], rv: 16, ..base(&all_ac) }),
        (
            "signedFor16Role8",
            Case { key_id: c, entry0: c, role8: sorted(vec![(a.p, a.p), (a.p, a.b)]), rv: 16, ..base(&all_ac) },
        ),
        (
            "signedFor16PlainMembersOnly",
            Case {
                policy: plain2.clone(),
                wallets: [None, None, None, None],
                key_id: c,
                entry0: c,
                role2: vec![a.p],
                rv: 16,
                ..base(&all_ac)
            },
        ),
        ("feeAllowanceNotCounted", Case { role8: vec![(b.p, b.p)], ..base(&all_ab) }),
    ];
    assert_eq!(all.len(), cases.len(), "every vector replayed");
    for (name, case) in &all {
        let want = cases.get(*name).unwrap_or_else(|| panic!("{name} in the vectors"));
        compare(&w, &case.policy, name, &case.run().0, want);
    }
    let _ = d;
}

#[test]
fn identity() {
    let v = file();
    let w = world();
    let cases = by_name(&v["identity"]);
    let (a, d) = (&w.a, &w.d);
    let all_ad = All(vec![M(0), M(3)]);
    let base = |p_class: u8, wclass: Option<WClass>| Case {
        shared: false,
        policy: principal_policy(&w, &all_ad, Some(&all_ad), None),
        pending: None,
        wallets: wallets(&w, &[], &[]),
        key_id: a.p,
        entry0: a.p,
        role2: vec![],
        role8: vec![(d.p, d.p)],
        rv: 17,
        tip: false,
        p_class,
        wclass,
        t: T0,
    };
    let mut both = vec![(d.p, d.p), (d.p, d.b)];
    both.sort();
    let all: Vec<(&str, Case<'_>)> = vec![
        (
            "twoWalletsWithRulesMeetPolicy",
            Case { role2: vec![a.b], role8: both.clone(), ..base(class::POLICY, Some(WClass::Policy)) },
        ),
        ("leftoverByTwoPhones", base(class::MONEY, Some(WClass::Payment(10 * X)))),
        ("coSignedProfileEditByTwoPhones", base(class::MONEY, Some(WClass::Everyday))),
        // A debit of p's currency that is no BALANCE_TRANSFER, such as a
        // RECEIPT_ACCEPT with a fee: W's table classes it EVERYDAY, and
        // `cosign::w_class` reads it as MONEY (`debits_currency`).
        ("receiptFeeByTwoPhonesRefused", base(class::MONEY, Some(WClass::Money))),
        (
            "receiptFeeByMoney",
            Case { role2: vec![a.b], role8: both.clone(), ..base(class::MONEY, Some(WClass::Money)) },
        ),
    ];
    for (name, case) in &all {
        compare(&w, &case.policy, name, &case.run().0, &cases[*name]);
    }
    // Off the path: an ungoverned operation that A alone signs with its own
    // keys keeps 1.29's rule; a plain member beside it puts it on.
    let off = &cases["ungoverned by A alone with its own keys"];
    assert_eq!(off["onPath"].as_bool(), Some(false));
    let case = base(class::MONEY, Some(WClass::Everyday));
    let members: Vec<Member<'_>> = case.wallets.iter().map(|x| x.map_or(Member::Plain, with_rules)).collect();
    let p = Principal { shared: false, policy: &case.policy, pending: None, members: &members };
    assert!(!cosign::on_path(&p, false, Some(&a.policy), &[a.b], false));
    assert!(cosign::on_path(&p, false, Some(&a.policy), &[w.c], false));
    assert!(cosign::on_path(&p, false, Some(&a.policy), &[], true));
    assert!(cosign::on_path(&p, true, Some(&a.policy), &[], false));
    assert_eq!(all.len() + 1, cases.len());
}

#[test]
fn co_spend() {
    let v = file();
    let w = world();
    let (a, d) = (&w.a, &w.d);
    let c = &v["coSpend"];
    assert_eq!(s(&c["limits"]["A"]), (100 * X).to_string());
    assert_eq!(s(&c["limits"]["D"]), (50 * X).to_string());
    assert_eq!(n(&c["recordBytes"]), cosign::CO_SPEND_BYTES);
    let mut spent: Vec<(char, Bucket)> = Vec::new();
    for step in c["steps"].as_array().unwrap() {
        let name = s(&step["name"]);
        let count: u128 = s(&step["count"]).parse().unwrap();
        let case = Case {
            shared: true,
            policy: principal_policy(&w, &All(vec![M(0), M(3)]), None, None),
            pending: None,
            wallets: wallets(&w, &[], &spent),
            key_id: a.p,
            entry0: a.p,
            role2: vec![],
            role8: vec![(d.p, d.p)],
            rv: 17,
            tip: false,
            p_class: class::MONEY,
            wclass: Some(WClass::Payment(count)),
            t: n(&step["t"]),
        };
        let got = case.run().0;
        compare(&w, &case.policy, name, &got, step);
        // The first step's writes are what every later step reads.
        if name == "fiftyFitsBoth" {
            let v = got.unwrap();
            spent = vec![('A', v.co_spend[0].1), ('D', v.co_spend[1].1)];
        }
    }
    assert_eq!(s(&c["householdMostAtOnce"]), (50 * X).to_string());
    assert_eq!(s(&c["householdMostIn24h"]), (100 * X).to_string());
    // A's own edge: 60 used, 40 more fits, one unit over doesn't.
    let at = Bucket { used: 60 * X, at_ms: T0 };
    assert_eq!(cosign::co_spend(100 * X, at, T0, 40 * X), Some(Bucket { used: 100 * X, at_ms: T0 }));
    assert_eq!(cosign::co_spend(100 * X, at, T0, 40 * X + 1), None);
    assert!(cosign::co_spend(50 * X, Bucket { used: 50 * X, at_ms: T0 }, T0 + DAY, 50 * X).is_some());
}

#[test]
fn member_refusals() {
    let v = file();
    let w = world();
    let (a, b, d) = (&w.a, &w.b, &w.d);
    let cases = by_name(&v["memberRefusals"]);
    let base = |money: Spec, wallets_| Case {
        shared: true,
        policy: principal_policy(&w, &money, None, None),
        pending: None,
        wallets: wallets_,
        key_id: a.p,
        entry0: a.p,
        role2: vec![],
        role8: vec![],
        rv: 17,
        tip: false,
        p_class: class::MONEY,
        wclass: Some(WClass::Payment(10 * X)),
        t: T0,
    };
    let full = Bucket { used: 50 * X, at_ms: T0 };
    let all = [
        ("lockedMember", Case { role8: vec![(b.p, b.p)], ..base(All(vec![M(0), M(1)]), wallets(&w, &['A'], &[])) }),
        (
            "coSpendFull",
            Case { role8: vec![(d.p, d.p)], ..base(All(vec![M(0), M(3)]), wallets(&w, &[], &[('D', full)])) },
        ),
    ];
    for (name, case) in &all {
        let want = &cases[*name];
        let (got, desc) = case.run();
        compare(&w, &case.policy, name, &got, want);
        let desc: BTreeMap<String, (bool, Option<bool>)> =
            desc.iter().map(|(j, l, f)| (name_of(&w, &case.policy, *j).to_string(), (*l, *f))).collect();
        let want_desc: BTreeMap<String, (bool, Option<bool>)> = want["describe"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, x)| (k.clone(), (x["locked"].as_bool().unwrap(), x["fits"].as_bool())))
            .collect();
        assert_eq!(desc, want_desc, "{name}: describe");
    }
}

#[test]
fn revokes() {
    // An identity's revoke through a member wallet: 1.29's revoke path, off
    // the path and on it, locked or not; both wallets' MONEY; a shared
    // account's revoke refused before the check; an operation with no
    // class failing closed.
    let v = file();
    let w = world();
    let cases = by_name(&v["revokes"]);
    let (a, d) = (&w.a, &w.d);
    let all_ac = All(vec![M(0), M(2)]);
    let all_ad = All(vec![M(0), M(3)]);
    let base = |money: &Spec, shared: bool| Case {
        shared,
        policy: principal_policy(&w, money, Some(money), None),
        pending: None,
        wallets: wallets(&w, &[], &[]),
        key_id: a.p,
        entry0: a.b,
        role2: vec![w.c],
        role8: vec![],
        rv: 17,
        tip: false,
        p_class: class::MONEY,
        wclass: Some(WClass::Revoke),
        t: T0,
    };
    let mut both = vec![(d.p, d.p), (d.p, d.b)];
    both.sort();
    let all: Vec<(&str, Case<'_>)> = vec![
        ("onThePathBesideAPlainMember", base(&all_ac, false)),
        ("onThePathBesideAPlainMemberWhileLocked", Case { wallets: wallets(&w, &['A'], &[]), ..base(&all_ac, false) }),
        ("onThePathWithARole8Wallet", Case { role2: vec![], role8: vec![(d.p, d.b)], ..base(&all_ad, false) }),
        (
            "onThePathBothWalletsMoney",
            Case { entry0: a.p, role2: vec![a.b], role8: both.clone(), ..base(&all_ad, false) },
        ),
        ("sharedAccountSignsNoRevoke", base(&all_ac, true)),
        ("noClassFailsClosed", Case { wclass: None, ..base(&all_ac, false) }),
    ];
    for (name, case) in &all {
        compare(&w, &case.policy, name, &case.run().0, &cases[*name]);
    }
    // Off the path: A's recovery code alone, its own key, on an operation
    // no identity rule governs, keeps 1.29's rule.
    let off = &cases["offThePathByOneKey"];
    assert_eq!(off["onPath"].as_bool(), Some(false));
    let case = base(&all_ac, false);
    let members: Vec<Member<'_>> = case.wallets.iter().map(|x| x.map_or(Member::Plain, with_rules)).collect();
    let p = Principal { shared: false, policy: &case.policy, pending: None, members: &members };
    assert!(!cosign::on_path(&p, false, Some(&a.policy), &[], false));
    assert_eq!(all.len() + 1, cases.len(), "every case replayed");
}

#[test]
fn identity_without_policy() {
    let v = file();
    let c = &v["identityWithoutPolicy"];
    // tx(a, A's phone, [A's backup], role8=[(D, D's phone)]).
    let e = |role: u8| SigEntry { role, key_type: 5, sig: vec![0; 64], proof: vec![0; 53] };
    let list = [e(0), e(2), e(8)];
    let got = cosign::without_policy_in(&list, false).unwrap_err();
    assert_eq!(code_detail(&got), vec_code(&c["role8Refused"]));
    assert_eq!(cosign::without_policy_in(&list, true), Ok(()), "{}", s(&c["controlChange"]));
    assert_eq!(cosign::without_policy_in(&list[..2], false), Ok(()), "{}", s(&c["ownKeysAsRole2"]));
}

// ------------------------------------------------------------ the prices

/// What the rows this section is written over add to a bound, each named,
/// at the read price 3,700: the operation's admission opWork at its most
/// (`admission`), P's record at its CE maximum (48,264), the keyId's
/// wallet's record at its most (48,240, the wallet rules' read), and
/// entry 0's Receivable check when it is a key of a wallet with rules
/// (3,700, "Delayed large payments: rule version 17"), the role-2
/// co-signers' 7,400 (the shared accounts section), every entry's
/// `sigWork`, a transfer's entry-0 EverydaySpend (3,700, the wallet rules')
/// and the state: the envelope's 236 bytes, a policy record's 4,120 or a
/// transfer's 564.
fn rows_before(op: &str, kts: &[u8], role2: usize, s: u64) -> u64 {
    let members = 16u64;
    let admission = match op {
        "POLICY_SET" => 32_700 + 7_400 * members + 3 * 14 * (1 << members),
        "RECOVERY_START" => 32_700 + 7_400 * members,
        "BALANCE_TRANSFER" => 55_300,
        _ => panic!("{op}"),
    };
    let sig: u64 = kts.iter().map(|k| sig_work(*k).unwrap()).sum();
    let state = 236 + if op == "BALANCE_TRANSFER" { 564 } else { 4_120 };
    let transfer = if op == "BALANCE_TRANSFER" { 3_700 } else { 0 };
    admission + 48_264 + 48_240 + 3_700 + 7_400 * role2 as u64 + sig + transfer + state * s
}

/// A shared account of 16 members, each a wallet with rules; entry 0 a key
/// of member 0, `role2` more keys of it, and the role-8 entries spread over
/// the other members: this section's terms for it (`cosign::bound_terms`).
fn section_terms(wallets: usize, role2: usize, role8: usize, wclass: Option<WClass>, s: u64) -> u64 {
    let w = ruled(0x10, 100 * X, None);
    let ids: Vec<[u8; 20]> = (0..16u8).map(|i| [0x80 + i; 20]).collect();
    let policy = Policy::from_rules(
        ids.iter().map(|x| member(*x, MEMBER_WALLET)).collect(),
        vec![(class::MONEY, nodes(&All(vec![M(0), M(1)]))), (class::POLICY, nodes(&All(vec![M(0), M(1)])))],
    );
    let one = Member::Rules(MemberRules { policy: &w.policy, locked: false, co_spend: Bucket::default(), class: None });
    let members = [one; 16];
    let p = Principal { shared: true, policy: &policy, pending: None, members: &members };
    let role2_keys: Vec<[u8; 20]> = (0..role2).map(|i| [0x60 + i as u8; 20]).collect();
    let others = wallets - 1;
    let role8_keys: Vec<([u8; 20], [u8; 20])> =
        (0..role8).map(|i| (ids[1 + i % others.max(1)], [0x20 + i as u8; 20])).collect();
    let t = Signed {
        key_id: ids[0],
        entry0: [0x11; 20],
        role2: &role2_keys,
        role8: &role8_keys,
        first: 1,
        rule_version: 17,
        tip: false,
    };
    let r = Rules::row9_preview([0x6a; 32]);
    cosign::bound_terms(&p, &t, wclass, true, false, r.prices(), s)
}

#[test]
fn prices() {
    let v = file();
    let pr = &v["prices"];
    let x = |k: &str| n(&pr[k]);
    assert_eq!(x("coSpendBytes"), cosign::CO_SPEND_BYTES);
    let subset = Rules::row9_preview([0x6a; 32]).prices().subset();
    assert_eq!(x("testMost"), cosign::EVALUATIONS_MOST * subset);
    assert_eq!(x("everydayTest"), 448);
    // 16 wallets with rules, one key each: entry 0 and 15 role-8 entries.
    let one_key = |op: &str, passkeys: usize, s: u64| {
        let kts: Vec<u8> = (0..16).map(|i| if i < passkeys { 5 } else { 1 }).collect();
        let wclass = if op == "BALANCE_TRANSFER" { Some(WClass::Payment(X)) } else { Some(WClass::Policy) };
        rows_before(op, &kts, 0, s) + section_terms(16, 0, 15, wclass, s)
    };
    assert_eq!(one_key("POLICY_SET", 0, 50), x("policySet16KeyType1"));
    assert_eq!(one_key("POLICY_SET", 12, 50), x("policySet12Passkeys"));
    assert_eq!(one_key("POLICY_SET", 12, 51), x("policySet12PasskeysAt51"));
    assert_eq!(one_key("POLICY_SET", 13, 50), x("policySet13Passkeys"));
    assert_eq!(one_key("POLICY_SET", 16, 50), x("policySet16Passkeys"));
    assert_eq!(one_key("BALANCE_TRANSFER", 16, 50), x("payment16PhonesAt50"));
    assert_eq!(one_key("BALANCE_TRANSFER", 16, 51), x("payment16PhonesAt51"));
    // RECOVERY_START has no subset charge and no test.
    let rs = rows_before("RECOVERY_START", &[5; 16], 0, 50) + section_terms(16, 0, 15, Some(WClass::Recovery), 50);
    assert_eq!(rs, x("recoveryStart16Passkeys"));
    // 16 entries of keyType 5 or 6 through 12 or 13 wallets: entry 0's
    // wallet signs with entry 0 and the role-2 keys it needs.
    let full = |wallets: usize| {
        let per0 = 16 / wallets + usize::from(16 % wallets > 0);
        let role2 = per0 - 1;
        rows_before("POLICY_SET", &[5; 16], role2, 50)
            + section_terms(wallets, role2, 16 - per0, Some(WClass::Policy), 50)
    };
    assert_eq!(full(12), x("twelveWallets16Passkeys"));
    assert_eq!(full(13), x("thirteenWallets16Passkeys"));
    assert_eq!(full(8), x("eightTwoKeyWallets"));
}

#[test]
fn the_floor() {
    let v = file();
    let f = &v["rv17TxWorkFloor"];
    assert_eq!(n(&f["flat"]), cosign::FLOOR_FLAT);
    assert_eq!(n(&f["base"]), cosign::FLOOR_BASE);
    assert_eq!(n(&f["perStateRuPerByte"]), cosign::FLOOR_PER_BYTE);
    assert_eq!(n(&f["stateRuPerByteMost"]), u64::from(cosign::STATE_RU_PER_BYTE_MOST));
    let base = Rules { version: 17, ..Rules::v1([0x6a; 32]) };
    // From rule version 17 the row registers the key beside the flag;
    // before it neither.
    let none = |_: u16| false;
    let row = |k: u16| k == chain_tx::params::WALLET_COSIGN_FROM_RULE_VERSION;
    for c in f["cases"].as_array().unwrap() {
        let rv = n(&c["ruleVersion"]) as u32;
        let start = if rv >= 17 { cosign::opened(base.clone(), 17) } else { Rules { version: rv, ..base.clone() } };
        let r = Rules { max_tx_work: n(&c["maxTxWork"]), state_ru_per_byte: n(&c["stateRuPerByte"]) as u32, ..start };
        let has: &dyn Fn(u16) -> bool = if rv >= 17 { &row } else { &none };
        let faults: Vec<&str> = cosign::key_faults(&r, has)
            .into_iter()
            .map(|x| match x {
                cosign::FLOOR_FAULT => "maxTxWork",
                cosign::STATE_RU_FAULT => "stateRuPerByte",
                other => other,
            })
            .collect();
        let want: Vec<&str> = c["faults"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(faults, want, "{}", s(&c["name"]));
        if rv >= 17 {
            assert_eq!(cosign::floor(r.state_ru_per_byte), n(&c["floor"]), "{}", s(&c["name"]));
        } else {
            assert_eq!(r.row11_min_max_tx_work(), n(&c["floor"]), "{}", s(&c["name"]));
        }
    }
}
