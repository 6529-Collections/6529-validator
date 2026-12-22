//! The AI row's signers under row 9, the rule set rule version 10 is
//! composed from (P61 1.17 with 1.29 beside it), from signed bytes to
//! state: admission (steps 1 to 8), step 9 and the handlers, under
//! `Rules::ai_preview`, whose passkey key types, co-signers and rules on
//! any wallet are on.
//!
//! 1.17 holds PROVIDER_REGISTER, PROVIDER_UPDATE and SERVING_GRANT to one
//! keyType-1 signature whatever the wallet's policy: key types 3 to 6 fail
//! 0x0204 naming header field 3, and a second entry 0x010F naming item 2,
//! both at step 5 (`ai::one_wallet_key`). A wallet with a policy signs them
//! with a member's keyType-1 key that meets its POLICY rule alone, POLICY
//! being 1.29's class for the three (wallet_rules' CLASSES); the provider is the
//! wallet, the header's `keyId`, never the member key's address. A later
//! row lifts the rule by adding the three to `wallet_signer_ops`.
//!
//! SERVING_GRANT's signed form reads `account`'s wallet policy at check 4
//! under row 9's wallet policies, rule version 12's test, which rule
//! versions 10 and 11 run too: for an account that holds one it fails
//! 0x1004 naming field 1, so a key the policy dropped can't keep setting
//! its serving keys. At rule versions 10-11 the read is made without charge
//! and step 9's bound is 1.17's; from rule version 12, opened to 1.29's
//! wallet signers, it costs 3,700 RU, and nothing when the poster is the
//! account. The own form, and PROVIDER_REGISTER and PROVIDER_UPDATE, don't
//! move.

use std::collections::BTreeMap;

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, IdentityImport, Provider, RandaoMix};
use chain_exec::{money, tx, Block, EntryOrdinal, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::{records, State};
use chain_tx::ai_ops::{
    self as ao, pause, ProviderRegister, ProviderUpdate, ServingGrant, ServingGrantOwn, ServingGrantPost, HOUR_MS,
};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, SignedTx};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER};
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::{P256Wallet, Passkey, SessionKey, Wallet};
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{WalletPolicy, ROLE_NEW_SIGNER};

const NET: B32 = [0x7b; 32];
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

/// E and F, Ethereum keys; G, an Ethereum key no policy names.
fn e() -> Key {
    Key::Eth(Wallet::from_seed(b"ai signers: e"))
}
fn f() -> Key {
    Key::Eth(Wallet::from_seed(b"ai signers: f"))
}
fn g() -> Key {
    Key::Eth(Wallet::from_seed(b"ai signers: g"))
}
/// P, a phone's passkey (keyType 6); B, a recovery code (keyType 5); R, a
/// recovery contact (keyType 1).
fn p() -> Key {
    Key::Pass(Passkey::new(b"ai signers: the phone", "6529.io"))
}
fn b() -> Key {
    Key::Raw(P256Wallet::from_seed(b"ai signers: the recovery code"))
}
fn r() -> Key {
    Key::Eth(Wallet::from_seed(b"ai signers: the contact"))
}
/// Z, an account that posts another's signed grant.
fn z() -> Key {
    Key::Eth(Wallet::from_seed(b"ai signers: a poster"))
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

/// A passkey-born wallet's policy whose POLICY rule E alone meets: E and
/// P wallet members, R a HELPER; MONEY and POLICY E; RECOVERY P or R.
fn e_alone() -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![member(&e(), MEMBER_WALLET), member(&p(), MEMBER_WALLET), member(&r(), MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0)]),
            (class::POLICY, vec![m(0)]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
        ],
        100 * ONE,
        7,
    )
}

/// Two of E, F and B for every class.
fn two_of_three() -> WalletPolicy {
    let rule = || vec![m(0), m(1), m(2), PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![2])];
    WalletPolicy::from_rules(
        vec![member(&e(), MEMBER_WALLET), member(&f(), MEMBER_WALLET), member(&b(), MEMBER_WALLET)],
        vec![(class::MONEY, rule()), (class::POLICY, rule()), (class::RECOVERY, rule())],
        100 * ONE,
        7,
    )
}

/// The policy that leaves E out: P, B and R; POLICY P with B or R.
fn without_e() -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![member(&p(), MEMBER_WALLET), member(&b(), MEMBER_WALLET), member(&r(), MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
        ],
        100 * ONE,
        7,
    )
}

/// The row's rule set with the three opened to 1.29's wallet signers, as
/// a later row would by adding them to `wallet_signer_ops`.
fn lifted() -> Rules {
    let mut r = Rules::ai_preview(NET);
    let mut d = Definition::of(&r);
    d.wallet_signer_ops.extend(chain_tx::ai::OPS);
    r.define(&d);
    r
}

fn onion() -> Vec<u8> {
    [&[0xbd, 0x03][..], &[7; 32], &[0, 0, 3, 0x11, 0xb1]].concat()
}

fn register() -> Op {
    Op::ProviderRegister(ProviderRegister {
        offers: 2,
        classes: 0,
        doc_cid: vec![],
        doc_hash: [0; 32],
        contact: vec![onion()],
    })
}

fn update(expected_version: u32, p: u8) -> Op {
    Op::ProviderUpdate(ProviderUpdate {
        expected_version,
        offers: 2,
        classes: 0,
        doc_cid: vec![],
        doc_hash: [0; 32],
        pause: p,
        contact: vec![onion()],
    })
}

/// A signed grant's body: its shape is all step 5 reads.
fn any_grant() -> Op {
    Op::ServingGrant(ServingGrant::Post(ServingGrantPost {
        account: [0x42; 20],
        auth_version: 1,
        post_before: T0 + HOUR_MS,
        signature: vec![0; 65],
        ..Default::default()
    }))
}

/// A transaction to build: the operation, the wallet it acts for (keyId),
/// entry 0, its co-signers and NEW_SIGNER entries.
#[derive(Clone)]
struct Send {
    op: Op,
    wallet: [u8; 20],
    by: Key,
    cos: Vec<Key>,
    news: Vec<Key>,
}

fn send(op: Op, wallet: &Key, by: &Key) -> Send {
    Send { op, wallet: wallet.address(), by: by.clone(), cos: vec![], news: vec![] }
}

impl Send {
    fn co(mut self, k: &Key) -> Send {
        self.cos.push(k.clone());
        self
    }
    fn new_signer(mut self, k: &Key) -> Send {
        self.news.push(k.clone());
        self
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Out {
    /// Executed: the handler's code and detail.
    Ran(u16, u32),
    Refused(Reject),
}

/// A chain under `rules`: the state, each wallet's nonce on lane 0.
struct Chain {
    s: State,
    rules: Rules,
    nonces: BTreeMap<[u8; 20], u64>,
    /// The last executed transaction's handler opWork.
    op_work: u64,
    /// The header's maxWork.
    max_work: u64,
}

impl Chain {
    /// The identity import done, and each of `funded` holding 1,000.
    fn new(rules: Rules, funded: &[Key]) -> Chain {
        let mut s = State::new();
        let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        for k in funded {
            let w = address_word(&k.address());
            money::credit(&mut s, HolderKind::Address, &w, &rules.currency_asset, 1_000 * ONE).unwrap();
        }
        Chain { s, rules, nonces: BTreeMap::new(), op_work: 0, max_work: 3_000_000 }
    }

    fn bytes(&self, x: &Send, t: u64) -> Vec<u8> {
        let header = TxHeader {
            rule_version: 1,
            principal: ZERO32,
            key_type: x.by.key_type(),
            key_id: address_word(&x.wallet),
            nonce: self.nonces.get(&x.wallet).copied().unwrap_or(0),
            not_before: t - 1_000,
            expires_at: t + 60_000,
            fee_mode: 3,
            max_fee: 10 * ONE,
            max_work: self.max_work,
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
            .chain(cos.iter().map(|k| k.entry(&id, ROLE_COSIGNER)))
            .chain(news.iter().map(|k| k.entry(&id, ROLE_NEW_SIGNER)))
            .collect();
        tx.encode().unwrap()
    }

    /// Steps 1 to 6 alone, with no state (`envelope::admit`): a refusal of
    /// the header or the signature list here is step 5's.
    fn stateless(&self, x: &Send, t: u64) -> Option<Reject> {
        envelope::admit(&self.bytes(x, t), &self.rules).err()
    }

    /// Steps 1 to 10 at block time `t` on the rule set's own clock from
    /// time 0 (`Params::lone`); an executed one's writes applied and its
    /// nonce used.
    fn go(&mut self, x: &Send, t: u64) -> Out {
        let bytes = self.bytes(x, t);
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&self.s, &bytes, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return Out::Refused(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        };
        let params = Params::lone(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
        match tx::execute_signed(&self.s, &env, &a, &signers.cosigners).unwrap() {
            TxOutcome::Executed(e) => {
                self.s.apply(&e.diff).unwrap();
                *self.nonces.entry(x.wallet).or_insert(0) += 1;
                self.op_work = e.op_work;
                Out::Ran(e.code, e.detail)
            }
            TxOutcome::Inadmissible(r) => Out::Refused(r),
        }
    }

    /// Steps 1 to 9 at block time `t`, nothing applied: the refusal, if
    /// any.
    fn admits(&self, x: &Send, t: u64) -> Result<(), Reject> {
        let bytes = self.bytes(x, t);
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&self.s, &bytes, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return Err(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        };
        let params = Params::lone(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
        match tx::execute_signed(&self.s, &env, &a, &signers.cosigners).unwrap() {
            TxOutcome::Executed(_) => Ok(()),
            TxOutcome::Inadmissible(r) => Err(r),
        }
    }

    /// The least header maxWork step 9 admits `x` at (5.4's bound), found
    /// by trying, and the refusal one below it; nothing applied.
    fn least_max_work(&mut self, x: &Send, t: u64) -> (u64, Option<Reject>) {
        let keep = self.max_work;
        let (mut lo, mut hi) = (0, keep);
        while lo < hi {
            self.max_work = lo + (hi - lo) / 2;
            if self.admits(x, t).is_ok() {
                hi = self.max_work;
            } else {
                lo = self.max_work + 1;
            }
        }
        self.max_work = lo.saturating_sub(1);
        let below = self.admits(x, t).err();
        self.max_work = keep;
        (lo, below)
    }

    fn ok(&mut self, x: &Send, t: u64) {
        assert_eq!(self.go(x, t), Out::Ran(0, 0));
    }

    fn refused(&mut self, x: &Send, t: u64) -> Reject {
        match self.go(x, t) {
            Out::Refused(r) => r,
            other => panic!("not refused: {other:?}"),
        }
    }

    fn provider(&self, w: &Key) -> Option<Provider> {
        let k = keys::provider(&address_word(&w.address()));
        records::exists(&self.s, &k).unwrap().then(|| typed::get::<Provider, _>(&self.s, &k).unwrap())
    }
}

fn key_type() -> Reject {
    Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)
}
fn second_entry() -> Reject {
    Reject::signatures(codes::SIGNATURE_LIST, 2)
}
fn no_member() -> Reject {
    Reject::signatures(codes::KEY_NOT_BOUND, 1)
}
fn threshold() -> Reject {
    Reject::signatures(codes::SIGNER_THRESHOLD, 0)
}

/// keyType 5 and 6, which row 9 lists, on each of the three: 0x0204
/// naming header field 3, at step 5. Opened by a later row, a passkey
/// wallet registers.
#[test]
fn passkey_key_types_fail_at_step_5() {
    let c = Chain::new(Rules::ai_preview(NET), &[b(), p()]);
    let t = T0 + 10;
    for k in [b(), p()] {
        for op in [register(), update(1, pause::PAUSE), any_grant()] {
            let x = send(op.clone(), &k, &k);
            assert_eq!(c.stateless(&x, t), Some(key_type()), "keyType {} on 0x{:04X}", k.key_type(), op.code());
        }
    }
    let mut c = Chain::new(Rules::ai_preview(NET), &[p()]);
    assert_eq!(c.refused(&send(register(), &p(), &p()), t), key_type());
    let mut open = Chain::new(lifted(), &[p()]);
    open.ok(&send(register(), &p(), &p()), t);
    assert!(open.provider(&p()).is_some());
}

/// A well-formed co-signer, role 2 and keyType 1, on each of the three:
/// 0x010F naming item 2 at step 5, with or without a policy on the
/// wallet. Opened by a later row, a wallet with no policy meets 1.3's
/// refusal at step 9 instead, and one with a policy is judged by it.
#[test]
fn a_co_signer_fails_item_2_at_step_5() {
    let t = T0 + 10;
    // No policy.
    let mut c = Chain::new(Rules::ai_preview(NET), &[e()]);
    for op in [register(), update(1, pause::PAUSE), any_grant()] {
        let x = send(op.clone(), &e(), &e()).co(&f());
        assert_eq!(c.stateless(&x, t), Some(second_entry()), "0x{:04X}", op.code());
    }
    assert_eq!(c.refused(&send(register(), &e(), &e()).co(&f()), t), second_entry());
    // A policy whose every class two of E, F and B meet.
    c.ok(&send(Op::PolicySet2(two_of_three()), &e(), &e()).new_signer(&f()).new_signer(&b()), t);
    let both = send(register(), &e(), &e()).co(&f());
    assert_eq!(c.stateless(&both, t + 1), Some(second_entry()));
    assert_eq!(c.refused(&both, t + 1), second_entry());
    assert!(c.provider(&e()).is_none());
    // Opened: with no policy the list passes step 5 and step 9 refuses it,
    // as any operation's; with the policy, E and F meet POLICY.
    let mut open = Chain::new(lifted(), &[e()]);
    let x = send(register(), &e(), &e()).co(&f());
    assert!(open.stateless(&x, t).is_none());
    assert_eq!(open.refused(&x, t), second_entry());
    open.ok(&send(Op::PolicySet2(two_of_three()), &e(), &e()).new_signer(&f()).new_signer(&b()), t);
    open.ok(&x, t + 1);
    assert!(open.provider(&e()).is_some());
}

/// A passkey-born wallet W whose policy E alone meets for POLICY, the class
/// 1.29 gives the three from rule version 10: E, a member key whose
/// address isn't W, registers and pauses W's provider, which is W's, the
/// header's keyId, never E's. R, a HELPER, and G, no member, fail 0x0205;
/// P, a member of keyType 6, fails 0x0204 first.
#[test]
fn a_policy_wallet_signs_with_one_member_key() {
    let mut c = Chain::new(Rules::ai_preview(NET), &[p()]);
    let t = T0 + 10;
    c.ok(&send(Op::PolicySet2(e_alone()), &p(), &p()).new_signer(&e()).new_signer(&r()), t);
    assert_ne!(e().address(), p().address());
    c.ok(&send(register(), &p(), &e()), t + 1);
    assert!(c.provider(&p()).is_some_and(|x| x.version == 1));
    assert!(c.provider(&e()).is_none(), "the provider is the wallet, not the key");
    c.ok(&send(update(1, pause::PAUSE), &p(), &e()), t + 2);
    assert_eq!(c.provider(&p()).unwrap().version, 2);
    assert_eq!(c.refused(&send(update(2, pause::RESUME), &p(), &r()), t + 3), no_member());
    assert_eq!(c.refused(&send(update(2, pause::RESUME), &p(), &g()), t + 3), no_member());
    assert_eq!(c.refused(&send(update(2, pause::RESUME), &p(), &p()), t + 3), key_type());
}

/// A wallet whose POLICY rule needs two of E, F and B: E alone fails
/// 0x0212, and a second signer 0x010F at step 5. In rule version 10 such a
/// wallet runs no provider (1.17).
#[test]
fn a_two_of_three_wallet_runs_no_provider() {
    let mut c = Chain::new(Rules::ai_preview(NET), &[e()]);
    let t = T0 + 10;
    c.ok(&send(Op::PolicySet2(two_of_three()), &e(), &e()).new_signer(&f()).new_signer(&b()), t);
    assert_eq!(c.refused(&send(register(), &e(), &e()), t + 1), threshold());
    assert_eq!(c.refused(&send(register(), &e(), &f()), t + 1), threshold());
    assert_eq!(c.refused(&send(register(), &e(), &e()).co(&f()), t + 1), second_entry());
    assert!(c.provider(&e()).is_none());
}

/// A signed grant of one new key for `account` at its first auth version,
/// signed by `signer`, anchored at the epoch before block time `t`'s, whose
/// mix it puts in state.
fn signed_grant(c: &mut Chain, account: &Key, signer: &Key, t: u64) -> Op {
    let now = Params::lone(c.rules.clone()).epochs.epoch_at(t);
    let mix = [0x3d; 32];
    typed::put(&mut c.s, &keys::randao_mix(now - 1), &RandaoMix { mix }).unwrap();
    let key = SessionKey::from_seed(b"ai signers: a serving key");
    let pk = key.public_key();
    let mut grant = ServingGrantPost {
        account: account.address(),
        auth_version: 1,
        keys: vec![pk],
        key_proofs: vec![key.sign(&ao::pop_digest(&NET, &pk, &account.address())).to_vec()],
        key_count: 1,
        post_before: t + HOUR_MS,
        anchor_epoch: now - 1,
        anchor_mix: mix,
        signature: vec![],
    };
    let Key::Eth(w) = signer else { panic!("a signed grant's signer is a keyType-1 key") };
    grant.signature = w.sign(&ao::grant_digest(&NET, &grant).unwrap()).to_vec();
    Op::ServingGrant(ServingGrant::Post(grant))
}

/// The own form of one new key for `account` at its first auth version.
fn own_grant(account: &Key, t: u64) -> Op {
    let key = SessionKey::from_seed(b"ai signers: an own key");
    let pk = key.public_key();
    let post_before = t + HOUR_MS;
    Op::ServingGrant(ServingGrant::Own(ServingGrantOwn {
        account: account.address(),
        auth_version: 1,
        keys: vec![pk],
        key_proofs: vec![key.sign(&ao::pop_digest(&NET, &pk, &account.address())).to_vec()],
        key_count: 1,
        post_before,
        post_before_seconds: ao::secs(post_before),
    }))
}

/// The policy's refusal of a signed grant: 0x1004 naming field 1.
fn policy_refusal() -> Out {
    Out::Ran(codes::NOT_AUTHORIZED_FOR_OBJECT, 1 << 16)
}

/// The gap rule version 10's text left, closed: after E's wallet
/// takes a policy that leaves E out, E can no longer sign the wallet's own
/// transactions (0x0205), and a grant E signs for it, posted by another
/// wallet, fails check 4's first test, 0x1004 naming field 1: the account
/// holds a wallet policy. Its serving keys stay as they were.
#[test]
fn a_signed_grant_by_a_key_the_policy_dropped_is_refused() {
    let mut c = Chain::new(Rules::ai_preview(NET), &[e(), z()]);
    let t = T0 + 10;
    c.ok(&send(register(), &e(), &e()), t);
    c.ok(&send(Op::PolicySet2(without_e()), &e(), &e()).new_signer(&p()).new_signer(&b()).new_signer(&r()), t + 1);
    assert_eq!(c.refused(&send(update(1, pause::PAUSE), &e(), &e()), t + 2), no_member());
    let grant = signed_grant(&mut c, &e(), &e(), t + 3);
    assert_eq!(c.go(&send(grant, &z(), &z()), t + 3), policy_refusal());
    let rec = c.provider(&e()).unwrap();
    assert_eq!((rec.grant_version, rec.keys), (0, vec![]));
}

/// An account with no wallet record lands its signed grant as before: the
/// read finds none and costs nothing, by its own hand or another wallet's,
/// so both give one opWork. Its absolute figures are rule version 10's
/// vectors' (`ai_vectors`) and the row's work pins (`ai_props`); step 9's
/// bound, 1.17's, is chain-tx's `a_grants_admission`; and the eight cases
/// across rule versions 10 and 12 are
/// `the_eight_cases_of_the_signed_forms_policy_test`.
#[test]
fn an_account_with_no_policy_lands_its_signed_grant_as_before() {
    let t = T0 + 10;
    let mut op_work = Vec::new();
    for poster in [e(), z()] {
        let mut c = Chain::new(Rules::ai_preview(NET), &[e(), z()]);
        c.ok(&send(register(), &e(), &e()), t);
        let grant = signed_grant(&mut c, &e(), &e(), t + 1);
        c.ok(&send(grant, &poster, &poster), t + 1);
        let rec = c.provider(&e()).unwrap();
        assert_eq!((rec.grant_version, rec.keys), (1, vec![0]));
        op_work.push(c.op_work);
    }
    assert_eq!(op_work[0], op_work[1]);
}

/// The one way to sign (rule version 18, whatever the gate): a signed
/// grant's signature is the account's key's, so for an account that signs
/// by approval it fails check 4's signature test, 0x3043 naming field 9,
/// posted by another wallet, and the provider's keys stay as they were.
/// Below rule version 18 no mark is read and the same grant lands.
#[test]
fn a_signed_grant_for_an_approval_signer_is_refused_where_the_approvals_run() {
    let t = T0 + 10;
    let preview = Rules::ai_preview(NET);
    for (version, lands) in [(chain_tx::approvals::RULE_VERSION, false), (preview.version, true)] {
        let mut c = Chain::new(Rules { version, eth_approvals: true, ..preview.clone() }, &[e(), z()]);
        c.ok(&send(register(), &e(), &e()), t);
        records::remove(&mut c.s, &keys::receivable(&e().address())).unwrap();
        chain_exec::approvals::prove_signer(&mut c.s, &e().address()).unwrap();
        let grant = signed_grant(&mut c, &e(), &e(), t + 1);
        let got = c.go(&send(grant, &z(), &z()), t + 1);
        let rec = c.provider(&e()).unwrap();
        if lands {
            assert_eq!((got, rec.grant_version), (Out::Ran(0, 0), 1), "rule version {version}");
        } else {
            assert_eq!(got, Out::Ran(codes::BAD_PATH_OR_SIG, 9 << 16));
            assert_eq!((rec.grant_version, rec.keys), (0, vec![]));
        }
    }
}

/// The own form doesn't move: W's member key E, which meets POLICY alone,
/// lands W's own grant, as it registers and updates W's provider
/// (`a_policy_wallet_signs_with_one_member_key`).
#[test]
fn a_policy_wallets_member_key_lands_the_own_form() {
    let mut c = Chain::new(Rules::ai_preview(NET), &[p()]);
    let t = T0 + 10;
    c.ok(&send(Op::PolicySet2(e_alone()), &p(), &p()).new_signer(&e()).new_signer(&r()), t);
    c.ok(&send(register(), &p(), &e()), t + 1);
    c.ok(&send(own_grant(&p(), t + 2), &p(), &e()), t + 2);
    let rec = c.provider(&p()).unwrap();
    assert_eq!((rec.grant_version, rec.keys), (1, vec![0]));
}

/// Opened to 1.29's wallet signers (`lifted`, as rule version 12 has it),
/// the signed form's rule is rule version 12's: refused for an account
/// with a policy, the read priced (`the_eight_cases_of_the_signed_forms_policy_test`),
/// and the own form by a member key lands.
#[test]
fn opened_the_signed_forms_rule_is_rule_version_12s() {
    let t = T0 + 10;
    let mut c = Chain::new(lifted(), &[p(), z()]);
    c.ok(&send(Op::PolicySet2(e_alone()), &p(), &p()).new_signer(&e()).new_signer(&r()), t);
    c.ok(&send(register(), &p(), &e()), t + 1);
    let grant = signed_grant(&mut c, &p(), &e(), t + 2);
    assert_eq!(c.go(&send(grant, &z(), &z()), t + 2), policy_refusal());
    c.ok(&send(own_grant(&p(), t + 3), &p(), &e()), t + 3);
    assert_eq!(c.provider(&p()).unwrap().grant_version, 1);
}

/// The eight cases of the signed form's policy test that 6529 AI's rule
/// version 12 vectors hold: `account` with a wallet policy or none, the
/// grant posted by `account` itself or another wallet, under the row as
/// rule version 10 runs it and opened as rule version 12 opens it. With a
/// policy it fails 0x1004 naming field 1 and the provider's record stays;
/// with none it lands. Its opWork: from `account` with a policy, the
/// refused grant's base and step 8's read of the wallet's own policy
/// (`work::policy_read`, 12 RU a byte of its record); from another wallet,
/// the base alone. The 3,700 is rule version 12's alone, and only from
/// another wallet: across the two rule versions, each self-posted figure is
/// the same, and each figure from another wallet rises by exactly 3,700.
/// Its least maxWork (5.4's bound, found by trying; one below it, 0x1009
/// naming maxWork) is one figure for the four cases at a rule version, and
/// 48,240 more for the wallet with a policy posting itself: step 8's read
/// at its most (`WALLET_POLICY_READ_MAX`). At rule version 12 each is
/// 3,700 more, the self-posted one too, since the 3,700 is in the signed
/// form's admission opWork. The figures are printed for `--nocapture`.
#[test]
fn the_eight_cases_of_the_signed_forms_policy_test() {
    let t = T0 + 10;
    // (opWork, least maxWork, outcome, the policy record's bytes) for
    // `account` W (with e_alone's policy) or E (none), posted by the account
    // or by Z.
    let case = |name: &str, rules: Rules, policy: bool, own: bool| -> (u64, u64, Out, u64) {
        let mut c = Chain::new(rules, &[p(), e(), z()]);
        let account = if policy { p() } else { e() };
        if policy {
            c.ok(&send(Op::PolicySet2(e_alone()), &p(), &p()).new_signer(&e()).new_signer(&r()), t);
        }
        c.ok(&send(register(), &account, &e()), t + 1);
        let bytes = chain_exec::wallet::record_bytes(&c.s, &account.address()).unwrap().unwrap_or(0) as u64;
        let grant = signed_grant(&mut c, &account, &e(), t + 2);
        let x = if own { send(grant, &account, &e()) } else { send(grant, &z(), &z()) };
        let before = c.provider(&account).unwrap();
        let (least, below) = c.least_max_work(&x, t + 2);
        let who = format!("{}+{}", if policy { "policy" } else { "none" }, if own { "self" } else { "other" });
        println!("{name} {who}: least maxWork {least}");
        assert_eq!(below, Some(Reject::header(codes::WORK_EXHAUSTED, 14)), "{name} {who}: one below the least");
        let out = c.go(&x, t + 2);
        if policy {
            assert_eq!(c.provider(&account).unwrap(), before, "a refusal leaves the provider's record");
        }
        (c.op_work, least, out, bytes)
    };
    let read = chain_tx::work::ai::GRANT_POLICY_READ;
    let read_at_most = chain_tx::wallet_rules::WALLET_POLICY_READ_MAX;
    // [policy+self, policy+other, none+self, none+other] at 10, then at 12.
    let (mut figures, mut leasts) = (Vec::new(), Vec::new());
    for (twelve, rules) in [(false, Rules::ai_preview(NET)), (true, lifted())] {
        let name = if twelve { "rule version 12" } else { "rule version 10" };
        let (policy_own, least_po, out_po, bytes) = case(name, rules.clone(), true, true);
        let (policy_other, least_pt, out_pt, _) = case(name, rules.clone(), true, false);
        let (none_own, least_no, out_no, _) = case(name, rules.clone(), false, true);
        let (none_other, least_nt, out_nt, _) = case(name, rules, false, false);
        println!(
            "{name}: policy+self {policy_own}, policy+other {policy_other}, none+self {none_own}, none+other \
             {none_other}; the policy's record {bytes} bytes"
        );
        assert_eq!((out_po, out_pt), (policy_refusal(), policy_refusal()), "{name}");
        assert_eq!((out_no, out_nt), (Out::Ran(0, 0), Out::Ran(0, 0)), "{name}");
        let base = policy_other - if twelve { read } else { 0 };
        let own_read = chain_tx::work::policy_read(bytes as usize);
        assert_eq!(policy_own, base + own_read, "{name}: step 8's read of the wallet's own policy");
        assert_eq!(none_other, none_own + if twelve { read } else { 0 }, "{name}");
        assert_eq!([least_po - read_at_most, least_no, least_nt], [least_pt; 3], "{name}: the least maxWork");
        figures.push([policy_own, policy_other, none_own, none_other]);
        leasts.push([least_po, least_pt, least_no, least_nt]);
    }
    let ([po10, pt10, no10, nt10], [po12, pt12, no12, nt12]) = (figures[0], figures[1]);
    assert_eq!(nt10, no10, "rule version 10 charges no read");
    assert_eq!((po12, no12), (po10, no10), "self-posted, the same at 10 and 12");
    assert_eq!((pt12 - pt10, nt12 - nt10), (read, read), "from another wallet, 3,700 more at 12 alone");
    assert_eq!(leasts[1], leasts[0].map(|l| l + read), "each least maxWork 3,700 more at 12");
}

/// At rule versions 10-11 the own form is the one route a wallet with a
/// policy has to post its grant. W, whose policy (`e_alone`) has E and W's
/// own key P as wallet members and R as a helper, and whose POLICY rule E
/// meets alone, sends the own form signed by E at rule version 10, and it
/// lands. Its opWork is the own form's with no policy plus step 8's read of
/// W's policy (12 RU a byte of its record), and its least maxWork the own
/// form's plus that read at its most (48,240). Both are printed for
/// `--nocapture`.
#[test]
fn a_policy_wallets_own_form_at_rule_version_10_pays_its_policy_read() {
    let t = T0 + 10;
    // (opWork, least maxWork, the policy record's bytes) for the own form
    // of `account`'s grant signed by E: W with e_alone's policy, or E with
    // none.
    let case = |policy: bool| -> (u64, u64, u64) {
        let mut c = Chain::new(Rules::ai_preview(NET), &[p(), e()]);
        let account = if policy { p() } else { e() };
        if policy {
            c.ok(&send(Op::PolicySet2(e_alone()), &p(), &p()).new_signer(&e()).new_signer(&r()), t);
        }
        c.ok(&send(register(), &account, &e()), t + 1);
        let bytes = chain_exec::wallet::record_bytes(&c.s, &account.address()).unwrap().unwrap_or(0) as u64;
        let x = send(own_grant(&account, t + 2), &account, &e());
        let (least, _) = c.least_max_work(&x, t + 2);
        c.ok(&x, t + 2);
        assert_eq!(c.provider(&account).unwrap().grant_version, 1);
        (c.op_work, least, bytes)
    };
    let (op_work, least, bytes) = case(true);
    let (base_op_work, base_least, _) = case(false);
    println!(
        "rule version 10, the own form: a policy wallet's opWork {op_work}, least maxWork {least}; with no policy \
         {base_op_work} and {base_least}; the policy's record {bytes} bytes"
    );
    assert_eq!(op_work, base_op_work + chain_tx::work::policy_read(bytes as usize), "step 8's read of W's policy");
    assert_eq!(least, base_least + chain_tx::wallet_rules::WALLET_POLICY_READ_MAX, "that read's bound at its most");
}
