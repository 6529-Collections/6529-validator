//! The model list's signers under rule version 12 (P61, 6529 AI's part
//! A), from signed bytes to state: admission (steps 1 to 8), step 9 and
//! the handlers, under `Rules::ai_models_preview`, the AI row's over row 9
//! with the list over it, whose passkey key types, co-signers and rules on
//! any wallet are on.
//!
//! - The two take 1.29's wallet signers, as the AI row's three don't in
//!   rule version 10: entry 0 of key type 1, 5 or 6, and co-signers.
//! - Both are EVERYDAY in 1.29's class table: a default policy's phone
//!   alone signs them.
//! - The registrant is the wallet, the header's `keyId`, never the address
//!   of the member key that signed entry 0; MODEL_WITHDRAW compares the
//!   same.
//! - A wallet's first transaction proves its own key, whatever its key
//!   type: the envelope writes its Nonce and its Receivable, 236 bytes.
//! - A wallet with a policy pays 1.29's policy read: step 9's bound is
//!   48,240 more.
//! - The refusals only the spec's own vectors carried (vectors-models.json):
//!   a co-signer on a wallet with no
//!   policy (step 9), a grant that lists either operation, fee modes 0
//!   and 4 (step 5); and a wallet IDENTITY_JOIN bound to an identity,
//!   which lists as its own address account.
//! - One key signs once (step 8): a P-256 key's keyType 5 and keyType 6
//!   addresses may both be members of a policy, but a transaction that
//!   carries the key twice fails 0x010F naming the later entry.

use std::collections::BTreeMap;

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, IdentityImport, ModelEntry, Principal};
use chain_exec::{membership, money, tx, Block, EntryOrdinal, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::{records, State};
use chain_tx::ai_models::{self as am, kind, license_class, ModelRegister, ModelWithdraw};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, SignedTx};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_JOINER};
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::{P256Wallet, Passkey, SessionKey, Wallet};
use chain_tx::wallet_rules::{WalletPolicy, ROLE_NEW_SIGNER, WALLET_POLICY_READ_MAX};

const NET: B32 = [0x7c; 32];
const T0: u64 = 1_800_000_000_000;
const ONE: u128 = 1_000_000_000_000_000_000;

/// A key of any wallet key type.
#[derive(Clone)]
enum Key {
    Eth(Wallet),
    Raw(P256Wallet),
    Pass(Passkey),
}

impl Key {
    fn address(&self) -> [u8; 20] {
        match self {
            Key::Eth(k) => k.address(),
            Key::Raw(k) => k.address(),
            Key::Pass(k) => k.address(),
        }
    }

    fn key_type(&self) -> u8 {
        match self {
            Key::Eth(_) => 1,
            Key::Raw(_) => 5,
            Key::Pass(_) => 6,
        }
    }

    fn entry(&self, id: &B32, role: u8) -> SigEntry {
        let e = match self {
            Key::Eth(k) => k.entry(id),
            Key::Raw(k) => k.entry(id),
            Key::Pass(k) => k.entry(id),
        };
        SigEntry { role, ..e }
    }
}

/// E, an Ethereum key; F, another wallet's; P, a phone's passkey (keyType
/// 6); B, a recovery code (keyType 5); R, a recovery contact.
fn e() -> Key {
    Key::Eth(Wallet::from_seed(b"model signers: e"))
}
fn f() -> Key {
    Key::Eth(Wallet::from_seed(b"model signers: f"))
}
fn p() -> Key {
    Key::Pass(Passkey::new(b"model signers: the phone", "6529.io"))
}
fn b() -> Key {
    Key::Raw(P256Wallet::from_seed(b"model signers: the recovery code"))
}
fn r() -> Key {
    Key::Eth(Wallet::from_seed(b"model signers: the contact"))
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}
fn any(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ANY, inputs.to_vec(), vec![])
}
fn all(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ALL, inputs.to_vec(), vec![])
}
fn member(k: &Key, kind: u8) -> PolicyMember {
    PolicyMember { kind, id: address_word(&k.address()) }
}

/// A passkey-born wallet's policy where E, an Ethereum key that is not the
/// wallet's, meets EVERYDAY, MONEY and POLICY alone; P and R recover it.
fn e_signs() -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![member(&e(), MEMBER_WALLET), member(&p(), MEMBER_WALLET), member(&r(), MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0)]),
            (class::POLICY, vec![m(0)]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0)]),
        ],
        100 * ONE,
        7,
    )
}

/// The default personal wallet: EVERYDAY the phone P; MONEY and POLICY P
/// with the recovery code B; RECOVERY B or the contact R. With `pair`,
/// EVERYDAY too needs P and B.
fn default_policy(pair: bool) -> WalletPolicy {
    let everyday = if pair { vec![m(0), m(1), all(&[0, 1])] } else { vec![m(0)] };
    WalletPolicy::from_rules(
        vec![member(&p(), MEMBER_WALLET), member(&b(), MEMBER_WALLET), member(&r(), MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), all(&[0, 1])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, everyday),
        ],
        100 * ONE,
        7,
    )
}

/// A text model llama.cpp runs, under Apache-2.0, `n` telling bodies apart.
fn model(n: u8) -> ModelRegister {
    let digest = [0xc0 | n; 32];
    ModelRegister {
        kind: kind::MODEL,
        inputs: 1,
        outputs: 1,
        files_cid: [&[0x01, 0x55, 0x12, 0x20][..], &[n; 32]].concat(),
        cid_profile: 1,
        files_root: [0x6f; 32],
        total_bytes: 1 << 32,
        license_id: 1,
        license_class: license_class::PERMISSIVE,
        conditions: 1,
        engines: 1,
        manifest_cid: [&[0x01, 0x55, 0x12, 0x20][..], &digest].concat(),
        manifest_sha256: digest,
        base_model_id: ZERO32,
        relation: 0,
        audit_ref: vec![],
    }
}

fn register(n: u8) -> Op {
    Op::ModelRegister(Box::new(model(n)))
}

fn withdraw(n: u8) -> Op {
    Op::ModelWithdraw(ModelWithdraw { model_id: am::model_id(&model(n)).unwrap() })
}

/// A transaction to build: the operation, the wallet it acts for (keyId),
/// entry 0, a joiner, its co-signers and NEW_SIGNER entries, its maxWork,
/// principal and fee mode.
#[derive(Clone)]
struct Send {
    op: Op,
    wallet: [u8; 20],
    by: Key,
    joiner: Option<Key>,
    cos: Vec<Key>,
    news: Vec<Key>,
    max_work: u64,
    principal: B32,
    fee_mode: u8,
}

fn send(op: Op, wallet: &Key, by: &Key) -> Send {
    Send {
        op,
        wallet: wallet.address(),
        by: by.clone(),
        joiner: None,
        cos: vec![],
        news: vec![],
        max_work: 3_000_000,
        principal: ZERO32,
        fee_mode: 3,
    }
}

impl Send {
    fn joiner(mut self, k: &Key) -> Send {
        self.joiner = Some(k.clone());
        self
    }
    fn principal(mut self, p: B32) -> Send {
        self.principal = p;
        self
    }
    fn fee_mode(mut self, m: u8) -> Send {
        self.fee_mode = m;
        self
    }
    fn new_signer(mut self, k: &Key) -> Send {
        self.news.push(k.clone());
        self
    }
    fn co(mut self, k: &Key) -> Send {
        self.cos.push(k.clone());
        self
    }
    fn max_work(mut self, w: u64) -> Send {
        self.max_work = w;
        self
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Out {
    /// Executed: the handler's code and detail, and the envelope's new
    /// state bytes.
    Ran(u16, u32, u64),
    Refused(Reject),
}

/// A chain under the model list's rule set: the state, each wallet's
/// nonce on lane 0.
struct Chain {
    s: State,
    rules: Rules,
    nonces: BTreeMap<[u8; 20], u64>,
}

impl Chain {
    /// The identity import done, and each of `funded` holding 1,000.
    fn new(funded: &[Key]) -> Chain {
        let rules = Rules::ai_models_preview(NET);
        let mut s = State::new();
        let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        for k in funded {
            let w = address_word(&k.address());
            money::credit(&mut s, HolderKind::Address, &w, &rules.currency_asset, 1_000 * ONE).unwrap();
        }
        Chain { s, rules, nonces: BTreeMap::new() }
    }

    fn bytes(&self, x: &Send, t: u64) -> Vec<u8> {
        let header = TxHeader {
            rule_version: 1,
            principal: x.principal,
            key_type: x.by.key_type(),
            key_id: address_word(&x.wallet),
            nonce: self.nonces.get(&x.wallet).copied().unwrap_or(0),
            not_before: t - 1_000,
            expires_at: t + 60_000,
            fee_mode: x.fee_mode,
            max_fee: 10 * ONE,
            max_work: x.max_work,
            ..TxHeader::default()
        };
        let mut tx = SignedTx {
            network_id: NET,
            header,
            op_type: x.op.code(),
            op_version: x.op.version(),
            body: x.op.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        let (mut cos, mut news) = (x.cos.clone(), x.news.clone());
        cos.sort_by_key(Key::address);
        news.sort_by_key(Key::address);
        tx.signatures = std::iter::once(x.by.entry(&id, 0))
            .chain(x.joiner.iter().map(|k| k.entry(&id, ROLE_JOINER)))
            .chain(cos.iter().map(|k| k.entry(&id, ROLE_COSIGNER)))
            .chain(news.iter().map(|k| k.entry(&id, ROLE_NEW_SIGNER)))
            .collect();
        tx.encode().unwrap()
    }

    /// Steps 1 to 10 at block time `t`; an executed one's writes applied
    /// and its nonce used.
    fn go(&mut self, x: &Send, t: u64) -> Out {
        let bytes = self.bytes(x, t);
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&self.s, &bytes, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return Out::Refused(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        };
        let params = Params::new(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
        match tx::execute_signed(&self.s, &env, &a, &signers.cosigners).unwrap() {
            TxOutcome::Executed(e) => {
                self.s.apply(&e.diff).unwrap();
                *self.nonces.entry(x.wallet).or_insert(0) += 1;
                Out::Ran(e.code, e.detail, e.envelope_bytes)
            }
            TxOutcome::Inadmissible(r) => Out::Refused(r),
        }
    }

    /// One that must run and succeed: the envelope's new state bytes.
    fn ok(&mut self, x: &Send, t: u64) -> u64 {
        match self.go(x, t) {
            Out::Ran(0, 0, bytes) => bytes,
            other => panic!("not a success: {other:?}"),
        }
    }

    fn entry(&self, n: u8) -> ModelEntry {
        typed::get::<ModelEntry, _>(&self.s, &keys::model_entry(&am::model_id(&model(n)).unwrap())).unwrap()
    }

    fn proven(&self, k: &Key) -> bool {
        records::exists(&self.s, &keys::receivable(&k.address())).unwrap()
    }
}

/// A wallet of key type 5 or 6, a recovery code's or a passkey's, lists a
/// model as its first transaction: the envelope writes its Nonce and its
/// key's Receivable, 236 bytes, as for an Ethereum key (6529 AI's two
/// passkey first-transaction vectors); its next writes none.
#[test]
fn a_passkey_or_codes_first_listing_proves_its_key() {
    for k in [p(), b(), e()] {
        let mut c = Chain::new(std::slice::from_ref(&k));
        assert!(!c.proven(&k));
        assert_eq!(c.ok(&send(register(1), &k, &k), T0), 236, "keyType {}", k.key_type());
        assert!(c.proven(&k), "keyType {}", k.key_type());
        assert_eq!(c.ok(&send(withdraw(1), &k, &k), T0 + 1), 0, "keyType {}", k.key_type());
    }
}

/// A passkey-born wallet W whose policy E meets alone: E, a member key
/// whose address isn't W, lists and withdraws W's entry. The registrant is
/// W, the header's keyId. Another wallet, and E acting as its own wallet,
/// can't withdraw it (0x1004, field 1): F's first transaction, its Nonce
/// and Receivable written; E's own wallet's first, its Nonce alone, E
/// proven as a member already.
#[test]
fn the_registrant_is_the_wallet_not_the_signing_key() {
    let mut c = Chain::new(&[p(), e(), f()]);
    c.ok(&send(Op::PolicySet2(e_signs()), &p(), &p()).new_signer(&e()).new_signer(&r()), T0);
    assert_ne!(e().address(), p().address());
    c.ok(&send(register(2), &p(), &e()), T0 + 1);
    assert_eq!(c.entry(2).registrant, address_word(&p().address()));
    let not_registrant = |bytes| Out::Ran(codes::NOT_AUTHORIZED_FOR_OBJECT, 1 << 16, bytes);
    assert_eq!(c.go(&send(withdraw(2), &f(), &f()), T0 + 2), not_registrant(236));
    assert_eq!(c.go(&send(withdraw(2), &e(), &e()), T0 + 2), not_registrant(146));
    c.ok(&send(withdraw(2), &p(), &e()), T0 + 3);
    assert_eq!(c.entry(2).status, am::status::WITHDRAWN);
}

/// Under a default policy, listing and withdrawing are EVERYDAY: the phone
/// alone signs both, where a POLICY operation needs the recovery code
/// beside it (0x0212). Where EVERYDAY needs both, the phone alone fails
/// 0x0212 and the recovery code co-signs: 1.29's co-signers reach the
/// list.
#[test]
fn the_phone_alone_lists_a_model() {
    let threshold = || Out::Refused(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    let mut c = Chain::new(&[p()]);
    c.ok(&send(Op::PolicySet2(default_policy(false)), &p(), &p()).new_signer(&b()).new_signer(&r()), T0);
    c.ok(&send(register(3), &p(), &p()), T0 + 1);
    c.ok(&send(withdraw(3), &p(), &p()), T0 + 2);
    assert_eq!(c.go(&send(Op::PolicySet2(default_policy(false)), &p(), &p()), T0 + 3), threshold());
    let mut c = Chain::new(&[p()]);
    c.ok(&send(Op::PolicySet2(default_policy(true)), &p(), &p()).new_signer(&b()).new_signer(&r()), T0);
    assert_eq!(c.go(&send(register(4), &p(), &p()), T0 + 1), threshold());
    c.ok(&send(register(4), &p(), &p()).co(&b()), T0 + 1);
    assert_eq!(c.entry(4).registrant, address_word(&p().address()));
}

/// Step 9's bound for MODEL_REGISTER signed by an Ethereum key: 135,400
/// RU for a wallet with no policy, and 48,240 more, 183,640, for one with
/// a policy, its policy read at its most. A maxWork below fails 0x1009
/// naming header field 14.
#[test]
fn a_policy_wallet_pays_its_policy_read() {
    assert_eq!(WALLET_POLICY_READ_MAX, 48_240);
    let short = || Out::Refused(Reject::header(codes::WORK_EXHAUSTED, 14));
    // No policy: E's own wallet.
    let mut c = Chain::new(&[e()]);
    assert_eq!(c.go(&send(register(5), &e(), &e()).max_work(135_399), T0), short());
    assert!(!matches!(c.go(&send(register(5), &e(), &e()).max_work(135_400), T0), Out::Refused(_)));
    // A policy: W, whose member E signs.
    let mut c = Chain::new(&[p()]);
    c.ok(&send(Op::PolicySet2(e_signs()), &p(), &p()).new_signer(&e()).new_signer(&r()), T0);
    let at = |w: u64| send(register(6), &p(), &e()).max_work(w);
    assert_eq!(c.go(&at(183_639), T0 + 1), short());
    assert!(!matches!(c.go(&at(183_640), T0 + 1), Out::Refused(_)));
}

/// The refusals only the spec's own vectors carried, for both operations.
/// A co-signer on a wallet with no policy passes step 5, which can't see
/// a policy, and fails step 9: 0x010F naming entry 2. Fee mode 0 fails
/// step 5, 0x0309 naming header field 11, and mode 4 too, 0x010A. A
/// CAPABILITY_GRANT that lists either fails step 5, 0x010D naming field 5
/// and the item: MODEL_REGISTER alone at item 1, MODEL_WITHDRAW after
/// PROFILE_REPLACE at item 2.
#[test]
fn the_spec_vectors_own_refusals() {
    let mut c = Chain::new(&[e(), f()]);
    c.ok(&send(register(7), &e(), &e()), T0);
    for op in [register(8), withdraw(7)] {
        let co = send(op.clone(), &e(), &e()).co(&f());
        assert!(envelope::admit(&c.bytes(&co, T0 + 1), &c.rules).is_ok(), "0x{:04X}: step 5 takes it", op.code());
        assert_eq!(
            c.go(&co, T0 + 1),
            Out::Refused(Reject::signatures(codes::SIGNATURE_LIST, 2)),
            "0x{:04X}",
            op.code()
        );
        for (mode, code) in [(0, codes::FEE_MODE_NOT_ALLOWED), (4, codes::BAD_ENUM)] {
            let x = send(op.clone(), &e(), &e()).fee_mode(mode);
            assert_eq!(
                c.go(&x, T0 + 1),
                Out::Refused(Reject::header(code, 11)),
                "0x{:04X}, fee mode {mode}",
                op.code()
            );
        }
    }
    // Nothing above ran: the entry is as listed, and E's next works.
    assert_eq!(c.entry(7).status, am::status::REGISTERED);
    c.ok(&send(withdraw(7), &e(), &e()), T0 + 2);
    let k = SessionKey::from_seed(b"model signers: a session key");
    let grant = |ops: Vec<u16>| {
        Op::CapabilityGrant(chain_tx::ops::CapabilityGrant {
            grantee_kind: chain_tx::ops::GRANTEE_KEY,
            grantee: k.key_id(),
            grantee_key_type: 2,
            grantee_public_key: k.public_key().to_vec(),
            ops,
            flags: 0,
            scopes: vec![],
            budgets: vec![],
            not_before: 0,
            expires_at: T0 + 86_400_000,
            accept_mode: chain_tx::ops::ACCEPT_NONE,
        })
    };
    let listed = [
        (vec![chain_tx::ops::code::MODEL_REGISTER], 1),
        (vec![chain_tx::ops::code::PROFILE_REPLACE, chain_tx::ops::code::MODEL_WITHDRAW], 2),
    ];
    for (ops, item) in listed {
        let x = send(grant(ops), &f(), &f()).principal([0xa9; 32]);
        let got = envelope::admit(&c.bytes(&x, T0 + 3), &c.rules).err();
        assert_eq!(got, Some(Reject::field(codes::FIELD_RULE, 5, item)), "item {item}");
    }
}

/// A wallet G that IDENTITY_JOIN binds to identity X lists and withdraws
/// as its own address account: principal zero, the registrant G's
/// address word, as for a wallet bound to no identity; with X as
/// principal it fails step 5, 0x020C naming header field 2.
#[test]
fn a_joined_wallet_lists_as_its_address_account() {
    const X: B32 = [0xa9; 32];
    let (a, g) = (f(), e());
    let mut c = Chain::new(&[a.clone(), g.clone()]);
    let pr = Principal { kind: 1, status: 1, anchor: a.address(), ..Principal::default() };
    typed::put(&mut c.s, &keys::principal(&X), &pr).unwrap();
    membership::bind(&mut c.s, &X, &a.address(), membership::VIA_JOINED, 0, 1, c.rules.ptdh()).unwrap();
    records::write(&mut c.s, &keys::receivable(&a.address()), vec![]).unwrap();
    let join = Op::IdentityJoin(chain_tx::ops::IdentityJoin { wallet: g.address() });
    c.ok(&send(join, &a, &a).principal(X).joiner(&g), T0);
    assert_eq!(chain_exec::policy::bound_to(&c.s, &g.address()).unwrap(), Some(X));
    let as_x = send(register(9), &g, &g).principal(X);
    assert_eq!(c.go(&as_x, T0 + 1), Out::Refused(Reject::header(codes::PRE_IDENTITY_OP, 2)));
    c.ok(&send(register(9), &g, &g), T0 + 1);
    assert_eq!(c.entry(9).registrant, address_word(&g.address()));
    c.ok(&send(withdraw(9), &g, &g), T0 + 2);
    assert_eq!(c.entry(9).status, am::status::WITHDRAWN);
}

/// One key signs once (1.29, step 8): a P-256 key Q is two wallet
/// addresses, its keyType 5 one and its keyType 6 one, and a policy may
/// list both, but a transaction may not carry Q twice. W, Q's passkey
/// wallet, lists both under a policy whose EVERYDAY needs the pair: the
/// passkey as entry 0 with Q's keyType 5 address co-signing fails step 8,
/// 0x010F naming entry 2, before step 9 could find the pair meets the rule.
/// Alone, the passkey reaches step 9 and fails the rule, 0x0212.
#[test]
fn one_key_signs_once() {
    let seed: &[u8] = b"model signers: one key";
    let (q6, q5) = (Key::Pass(Passkey::new(seed, "6529.io")), Key::Raw(P256Wallet::from_seed(seed)));
    assert_ne!(q6.address(), q5.address(), "one key, two addresses");
    let mut c = Chain::new(&[q6.clone(), q5.clone()]);
    // Each address proves itself by its own first transaction.
    c.ok(&send(register(11), &q6, &q6), T0);
    c.ok(&send(register(12), &q5, &q5), T0);
    let both = WalletPolicy::from_rules(
        vec![member(&q6, MEMBER_WALLET), member(&q5, MEMBER_WALLET), member(&r(), MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), all(&[0, 1])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0), m(1), all(&[0, 1])]),
        ],
        100 * ONE,
        7,
    );
    c.ok(&send(Op::PolicySet2(both), &q6, &q6).new_signer(&r()), T0 + 1);
    let twice = send(register(13), &q6, &q6).co(&q5);
    assert_eq!(c.go(&twice, T0 + 2), Out::Refused(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    let alone = send(register(13), &q6, &q6);
    assert_eq!(c.go(&alone, T0 + 2), Out::Refused(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
}
