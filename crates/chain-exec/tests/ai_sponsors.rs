//! 6529 AI's operations under rule version 11's fee sponsors (P61 1.34),
//! from signed bytes to state, through steps 1 to 10 with section 6's fee
//! step: ordinary operations to a sponsor, whose allowance may list them
//! and whose approval may pay for them, with no rule of their own.
//!
//! - **Rule version 11** (`Rules::ai_sponsors_preview`): PROVIDER_REGISTER,
//!   PROVIDER_UPDATE and SERVING_GRANT, each paid by an allowance, fee
//!   mode 1, whose ADDRESS beneficiary is the signing wallet, and by a
//!   sponsor's approval, fee mode 2, beside the one keyType-1 key 1.17
//!   holds them to. A co-signer after the sponsor's entry fails 0x010F at
//!   item 3, and a passkey's entry 0 0x0204 naming header field 3, as in
//!   fee mode 3.
//! - **Rule version 12** (`Rules::ai_models_preview`, with
//!   `ai::open_wallet_signers`): a passkey wallet with a policy signs with
//!   entry 0 of keyType 6, the sponsor's entry 1 and its co-signer from
//!   entry 2, each signer's item counted past the sponsor's entry.
//! - **Who an allowance pays for**: the operations run at principal zero
//!   always, so an allowance pays for them only through an ADDRESS
//!   beneficiary, the wallet that signs entry 0. An identity (PRINCIPAL)
//!   beneficiary never matches, a wallet bound to that identity included;
//!   a signed grant's beneficiary is its poster, not `account`.
//! - **What an allowance lists**: what its rule set runs. MODEL_REGISTER
//!   under rule version 11's fails 0x010D at step 6; under rule version
//!   12's an allowance lists it and pays for it.
//! - **The worst case**: SERVING_GRANT's signed form at its CE maxima,
//!   signed by a passkey wallet with fifteen passkey co-signers, its policy
//!   read and a fee mode 2 sponsor, fits rule version 11's maxTxWork floor.

use chain_exec::fees::{BlockFees, FeeRules, FeeStep, Payer, Sponsor, TxTerms};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, BoundAt, IdentityImport, Principal, Provider, RandaoMix, SponsorUse};
use chain_exec::{money, nonce, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::StateScan;
use chain_state::{records, State};
use chain_tx::ai_models::{kind, license_class, ModelRegister, ModelWithdraw};
use chain_tx::ai_ops::{
    self as ao, pause, ProviderRegister, ProviderUpdate, ServingGrant, ServingGrantOwn, ServingGrantPost, HOUR_MS,
};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, SignedTx};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_SPONSOR};
use chain_tx::ops::{code, Op};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::sponsor::{flags, member, FeeSponsorSet};
use chain_tx::testing::{P256Wallet, Passkey, SessionKey, Wallet};
use chain_tx::wallet_rules::{WalletPolicy, ROLE_NEW_SIGNER, WALLET_POLICY_READ_MAX};
use chain_tx::wave_ops::Member;

const NET: B32 = [0x7e; 32];
const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;
const ONE: u128 = 1_000_000_000_000_000_000;
/// An allowance's balance.
const CAP: u128 = 100 * ONE;
const BASE: [(u8, u128); 2] = [(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
/// P, an identity: `bind` gives it E.
const P: B32 = [0x7a; 32];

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

    fn word(&self) -> B32 {
        address_word(&self.address())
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

/// E and F, Ethereum keys; G, one no policy names; Z, a poster.
fn e() -> Key {
    Key::Eth(Wallet::from_seed(b"ai sponsors: e"))
}
fn f() -> Key {
    Key::Eth(Wallet::from_seed(b"ai sponsors: f"))
}
fn g() -> Key {
    Key::Eth(Wallet::from_seed(b"ai sponsors: g"))
}
fn z() -> Key {
    Key::Eth(Wallet::from_seed(b"ai sponsors: a poster"))
}
/// P, a phone's passkey (keyType 6); B, a recovery code (keyType 5); R, a
/// recovery contact.
fn p() -> Key {
    Key::Pass(Passkey::new(b"ai sponsors: the phone", "6529.io"))
}
fn b() -> Key {
    Key::Raw(P256Wallet::from_seed(b"ai sponsors: the recovery code"))
}
fn r() -> Key {
    Key::Eth(Wallet::from_seed(b"ai sponsors: the contact"))
}
/// S, the sponsor's wallet.
fn sponsor() -> Wallet {
    Wallet::from_seed(b"ai sponsors: the sponsor")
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
fn policy_member(k: &Key, kind: u8) -> PolicyMember {
    PolicyMember { kind, id: k.word() }
}

/// A passkey wallet's policy: P, B and R; POLICY P with B or R.
fn phone_and_code() -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![
            policy_member(&p(), MEMBER_WALLET),
            policy_member(&b(), MEMBER_WALLET),
            policy_member(&r(), MEMBER_HELPER),
        ],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
        ],
        100 * ONE,
        7,
    )
}

/// The default personal wallet: EVERYDAY the phone P alone; MONEY and
/// POLICY P with the recovery code B; RECOVERY B or the contact R.
fn phone_default() -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![
            policy_member(&p(), MEMBER_WALLET),
            policy_member(&b(), MEMBER_WALLET),
            policy_member(&r(), MEMBER_HELPER),
        ],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), all(&[0, 1])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0)]),
        ],
        100 * ONE,
        7,
    )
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

/// The own form of one new key for `account` at its first auth version.
fn own_grant(account: &Key, t: u64) -> Op {
    let key = SessionKey::from_seed(b"ai sponsors: an own key");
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

/// A text model under Apache-2.0.
fn model() -> Op {
    model_n(1)
}

/// A text model under Apache-2.0, `n` telling bodies apart.
fn model_n(n: u8) -> Op {
    let digest = [0xc0 | n; 32];
    Op::ModelRegister(Box::new(ModelRegister {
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
    }))
}

/// Fee mode 2's entry 1 as a test builds it.
#[derive(Clone)]
enum Entry1 {
    /// The approval, signed by this wallet.
    By(Wallet),
    /// None: the list goes on to the co-signers.
    Missing,
    /// The sponsor's approval as a keyType-5 entry.
    KeyType5,
    /// The sponsor's approval with its `s` replaced by n - s.
    HighS,
}

/// A transaction to build: the operation, the wallet it acts for (keyId),
/// entry 0, its fee mode, sponsorRef and mode 2's entry 1, its co-signers
/// and NEW_SIGNER entries, its principal, maxFee, maxWork and tip.
#[derive(Clone)]
struct Send {
    op: Op,
    wallet: [u8; 20],
    by: Key,
    fee_mode: u8,
    sponsor_ref: B32,
    entry1: Option<Entry1>,
    cos: Vec<Key>,
    news: Vec<Key>,
    principal: B32,
    max_fee: u128,
    max_work: u64,
    tip: u128,
}

fn send(op: Op, wallet: &Key, by: &Key) -> Send {
    Send {
        op,
        wallet: wallet.address(),
        by: by.clone(),
        fee_mode: 3,
        sponsor_ref: ZERO32,
        entry1: None,
        cos: vec![],
        news: vec![],
        principal: ZERO32,
        max_fee: 10 * ONE,
        max_work: 1_000_000,
        tip: 0,
    }
}

impl Send {
    /// Fee mode 1, allowance `id`.
    fn allowance(self, id: B32) -> Send {
        Send { fee_mode: 1, sponsor_ref: id, ..self }
    }
    /// Fee mode 2, the sponsor's approval as entry 1.
    fn approved(self) -> Send {
        self.approved_by(sponsor())
    }
    /// Fee mode 2, `w` the sponsor.
    fn approved_by(self, w: Wallet) -> Send {
        Send { fee_mode: 2, sponsor_ref: w.key_id(), entry1: Some(Entry1::By(w)), ..self }
    }
    /// Fee mode 2, the sponsor named, entry 1 as `e`.
    fn entry1(self, e: Entry1) -> Send {
        Send { fee_mode: 2, sponsor_ref: sponsor().key_id(), entry1: Some(e), ..self }
    }
    fn co(mut self, k: &Key) -> Send {
        self.cos.push(k.clone());
        self
    }
    fn new_signer(mut self, k: &Key) -> Send {
        self.news.push(k.clone());
        self
    }
}

/// A transaction's run: the sponsor fee coverage chose, and the outcome or
/// the refusal before execution.
struct Ran {
    sponsor: Option<Sponsor>,
    out: Result<TxOutcome, Reject>,
}

/// A chain under `rules`: the identity import done.
struct Chain {
    s: State,
    rules: Rules,
}

impl Chain {
    /// The identity import done; the sponsor and each of `funded` holding
    /// 1,000.
    fn new(rules: Rules, funded: &[Key]) -> Chain {
        let mut s = State::new();
        let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        let words = funded.iter().map(Key::word).chain([sponsor().key_id()]);
        for w in words {
            money::credit(&mut s, HolderKind::Address, &w, &rules.currency_asset, 1_000 * ONE).unwrap();
        }
        Chain { s, rules }
    }

    fn bytes(&self, x: &Send, t: u64) -> Vec<u8> {
        let header = TxHeader {
            rule_version: 1,
            principal: x.principal,
            key_type: x.by.key_type(),
            key_id: address_word(&x.wallet),
            nonce: nonce::expected(&self.s, &x.principal, &address_word(&x.wallet), 0).unwrap(),
            not_before: t - 1_000,
            expires_at: t + 60_000,
            fee_mode: x.fee_mode,
            sponsor_ref: x.sponsor_ref,
            max_fee: x.max_fee,
            max_work: x.max_work,
            tip_per_ru: x.tip,
            ..TxHeader::default()
        };
        let max_fee = header.max_fee;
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
        let digest = chain_tx::sponsor::approval_digest(&NET, &id, max_fee);
        let entry = |key_type, sig: Vec<u8>| SigEntry { role: ROLE_SPONSOR, key_type, sig, proof: vec![] };
        let approval = match &x.entry1 {
            None | Some(Entry1::Missing) => None,
            Some(Entry1::By(w)) => Some(entry(1, w.sign(&digest).to_vec())),
            Some(Entry1::KeyType5) => Some(entry(5, sponsor().sign(&digest).to_vec())),
            Some(Entry1::HighS) => Some(entry(1, high_s(sponsor().sign(&digest)))),
        };
        tx.signatures = std::iter::once(x.by.entry(&id, 0))
            .chain(approval)
            .chain(cos.iter().map(|k| k.entry(&id, ROLE_COSIGNER)))
            .chain(news.iter().map(|k| k.entry(&id, ROLE_NEW_SIGNER)))
            .collect();
        tx.encode().unwrap()
    }

    /// Steps 1 to 6 alone, with no state (`envelope::admit`).
    fn stateless(&self, x: &Send, t: u64) -> Option<Reject> {
        envelope::admit(&self.bytes(x, t), &self.rules).err()
    }

    /// Steps 1 to 10 at block time `t` with section 6's fee step, nothing
    /// applied.
    fn run(&self, x: &Send, t: u64) -> Ran {
        let raw = self.bytes(x, t);
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&self.s, &raw, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return Ran { sponsor: None, out: Err(r) },
            Err(Fail::Stop(e)) => panic!("{e}"),
        };
        let fee_rules = FeeRules::v1();
        let fees = BlockFees {
            fee_rules: &fee_rules,
            base_fees: BASE.to_vec(),
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let step = FeeStep::new(&fees, signers.fee_allowance, &self.rules);
        let params = Params::lone(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
        let out = tx::execute_charged(&self.s, &env, &a, &signers.cosigners, &step).unwrap();
        Ran { sponsor: step.sponsor(), out: Ok(out) }
    }

    /// `run`, its writes applied: the executed transaction and the sponsor
    /// that paid.
    fn ok(&mut self, x: &Send, t: u64) -> (Executed, Option<Sponsor>) {
        let ran = self.run(x, t);
        match ran.out {
            Ok(TxOutcome::Executed(e)) => {
                assert_eq!((e.code, e.detail), (codes::OK, 0), "0x{:04X}", x.op.code());
                self.s.apply(&e.diff).unwrap();
                (e, ran.sponsor)
            }
            other => panic!("0x{:04X} not executed: {other:?}", x.op.code()),
        }
    }

    fn refused(&self, x: &Send, t: u64) -> Reject {
        match self.run(x, t).out {
            Ok(TxOutcome::Inadmissible(r)) | Err(r) => r,
            Ok(TxOutcome::Executed(e)) => panic!("0x{:04X} executed: 0x{:04X}", x.op.code(), e.code),
        }
    }

    /// `run`, its writes applied whatever the handler's code.
    fn apply(&mut self, x: &Send, t: u64) -> Executed {
        match self.run(x, t).out {
            Ok(TxOutcome::Executed(e)) => {
                self.s.apply(&e.diff).unwrap();
                e
            }
            other => panic!("0x{:04X} not executed: {other:?}", x.op.code()),
        }
    }

    /// The least header maxWork step 9 admits `x` at, by trying; below it
    /// 0x1009 naming header field 14. Nothing applied.
    fn least(&self, x: &Send, t: u64) -> u64 {
        let (mut lo, mut hi) = (1u64, x.max_work);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.run(&Send { max_work: mid, ..x.clone() }, t).out {
                Ok(TxOutcome::Executed(_)) => hi = mid,
                Ok(TxOutcome::Inadmissible(r)) | Err(r) => {
                    assert_eq!(r, Reject::header(codes::WORK_EXHAUSTED, 14), "maxWork {mid}");
                    lo = mid + 1;
                }
            }
        }
        lo
    }

    fn allowances(&self) -> Vec<B32> {
        let rows = self.s.range(&keys::family::SPONSOR_ALLOWANCE.to_be_bytes(), None, usize::MAX).unwrap();
        rows.iter().map(|(k, _)| k[2..34].try_into().unwrap()).collect()
    }

    /// The sponsor sets `body` (fee mode 3); the new allowance's id.
    fn set(&mut self, body: FeeSponsorSet, t: u64) -> B32 {
        let before = self.allowances();
        let s = Key::Eth(sponsor());
        self.ok(&send(Op::FeeSponsorSet(Box::new(body)), &s, &s), t);
        let new: Vec<B32> = self.allowances().into_iter().filter(|id| !before.contains(id)).collect();
        assert_eq!(new.len(), 1, "one new allowance");
        new[0]
    }

    /// 6.3's worst charge of `x` at block time `t`, its size the signed
    /// bytes', at the fee floors the chain's fee step uses here.
    fn worst(&self, x: &Send, t: u64) -> u128 {
        let len = self.bytes(x, t).len() as u64;
        let terms = TxTerms::new(len, x.max_work, x.max_fee, x.tip);
        FeeRules::v1().fee(&BASE, terms, Payer::AddressAccount, u128::MAX, None).unwrap().worst()
    }

    /// `k`'s address holding exactly `amount` of the currency.
    fn set_balance(&mut self, k: &Key, amount: u128) {
        let cur = self.rules.currency_asset;
        let had = self.address(k);
        if had > 0 {
            money::debit(&mut self.s, HolderKind::Address, &k.word(), &cur, had).unwrap();
        }
        if amount > 0 {
            money::credit(&mut self.s, HolderKind::Address, &k.word(), &cur, amount).unwrap();
        }
        assert_eq!(self.address(k), amount);
    }

    fn address(&self, k: &Key) -> u128 {
        money::balance(&self.s, HolderKind::Address, &k.word(), &self.rules.currency_asset).unwrap()
    }

    fn held(&self, id: &B32) -> u128 {
        money::balance(&self.s, HolderKind::Escrow, id, &self.rules.currency_asset).unwrap()
    }

    fn provider(&self, w: &Key) -> Option<Provider> {
        let k = keys::provider(&w.word());
        records::exists(&self.s, &k).unwrap().then(|| typed::get::<Provider, _>(&self.s, &k).unwrap())
    }

    /// E bound to identity P, its anchor.
    fn bind(&mut self) {
        let pr = Principal { kind: 1, status: 1, anchor: e().address(), wallets: 1, ..Principal::default() };
        typed::put(&mut self.s, &keys::principal(&P), &pr).unwrap();
        let bd = AddressBinding { principal_id: P, via: 7, index: 0, ..Default::default() };
        typed::put(&mut self.s, &keys::address_binding(&e().address()), &bd).unwrap();
        typed::put(&mut self.s, &keys::bound_at(&P, 0), &BoundAt { address: e().address() }).unwrap();
    }

    /// A signed grant of one new key for `account` at its first auth
    /// version, signed by `account`'s keyType-1 key, anchored at the epoch
    /// before block time `t`'s, whose mix it puts in state.
    fn signed_grant(&mut self, account: &Key, t: u64) -> Op {
        let now = Params::lone(self.rules.clone()).epochs.epoch_at(t);
        let mix = [0x3d; 32];
        typed::put(&mut self.s, &keys::randao_mix(now - 1), &RandaoMix { mix }).unwrap();
        let key = SessionKey::from_seed(b"ai sponsors: a serving key");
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
        let Key::Eth(w) = account else { panic!("a signed grant's signer is a keyType-1 key") };
        grant.signature = w.sign(&ao::grant_digest(&NET, &grant).unwrap()).to_vec();
        Op::ServingGrant(ServingGrant::Post(grant))
    }
}

/// A secp256k1 signature `r || s || v` with `s` replaced by n - s: the
/// same signature's other form, which canonical encoding refuses.
fn high_s(sig: [u8; 65]) -> Vec<u8> {
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae,
        0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
    ];
    let mut out = sig.to_vec();
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(N[i]) - i16::from(sig[32 + i]) - borrow;
        borrow = i16::from(d < 0);
        out[32 + i] = (d + 256 * borrow) as u8;
    }
    out[64] ^= 1;
    out
}

/// An allowance for `beneficiaries` and `ops`, paying failures, `CAP`;
/// both sets ascending, as FEE_SPONSOR_SET's CE takes them.
fn allowance(mut beneficiaries: Vec<Member>, mut ops: Vec<u16>) -> FeeSponsorSet {
    beneficiaries.sort_by_key(|m| (m.kind, m.value));
    ops.sort_unstable();
    FeeSponsorSet {
        beneficiaries,
        ops,
        per_action_cap: 10 * ONE,
        per_beneficiary_cap: 0,
        total_cap: CAP,
        per_beneficiary_day_cap: 0,
        per_beneficiary_day_fail_cap: 10 * ONE,
        flags: flags::COVERS_FAILURES,
        expires_at: T0 + 30 * DAY,
    }
}

fn wallet(k: &Key) -> Member {
    Member { kind: member::ADDRESS, value: k.word() }
}

fn ai_ops() -> Vec<u16> {
    chain_tx::ai::OPS.to_vec()
}

fn not_eligible() -> Reject {
    Reject::header(codes::SPONSOR_NOT_ELIGIBLE, 12)
}

fn charge(e: &Executed) -> u128 {
    e.fee.as_ref().expect("a fee").charge
}

/// Rule version 11: an allowance whose ADDRESS beneficiary is E, listing the
/// three, pays for each of them, E's own key signing alone. E holds
/// nothing, before and after; the allowance's balance pays every fee and
/// its SponsorUse counts them.
#[test]
fn each_of_the_three_at_rule_version_11_is_paid_by_an_allowance() {
    let mut c = Chain::new(Rules::ai_sponsors_preview(NET), &[]);
    let id = c.set(allowance(vec![wallet(&e())], ai_ops()), T0);
    let t = T0 + 10;
    let mut paid = 0;
    for (i, op) in [register(), update(1, pause::PAUSE), own_grant(&e(), t + 2)].into_iter().enumerate() {
        let (x, sp) = c.ok(&send(op, &e(), &e()).allowance(id), t + i as u64);
        assert!(matches!(sp, Some(Sponsor::Allowance { slot: 0, pays_failure: true, .. })), "{i}");
        paid += charge(&x);
    }
    let rec = c.provider(&e()).unwrap();
    assert_eq!((rec.version, rec.grant_version, rec.keys), (2, 1, vec![0]));
    assert_eq!(c.address(&e()), 0, "E pays nothing");
    assert_eq!(c.held(&id), CAP - paid);
    let u = typed::get::<SponsorUse, _>(&c.s, &keys::sponsor_use(&id, 0)).unwrap();
    assert_eq!(u.spent, paid);
}

/// Rule version 11, fee mode 2: E's one keyType-1 key and the sponsor's
/// approval as entry 1, for each of the three. The sponsor's address pays;
/// E holds nothing.
#[test]
fn mode_2_at_rule_version_11_is_one_key_and_the_sponsors_entry() {
    let mut c = Chain::new(Rules::ai_sponsors_preview(NET), &[]);
    let s = Key::Eth(sponsor());
    let before = c.address(&s);
    let t = T0 + 10;
    let mut paid = 0;
    for (i, op) in [register(), update(1, pause::PAUSE), own_grant(&e(), t + 2)].into_iter().enumerate() {
        let (x, sp) = c.ok(&send(op, &e(), &e()).approved(), t + i as u64);
        assert_eq!(sp, Some(Sponsor::Address(sponsor().address())), "{i}");
        paid += charge(&x);
    }
    assert_eq!(c.provider(&e()).map(|p| (p.version, p.grant_version)), Some((2, 1)));
    assert_eq!((c.address(&e()), c.address(&s)), (0, before - paid));
}

/// Rule version 11 keeps 1.17's one keyType-1 key under a sponsor: a
/// co-signer after the sponsor's entry fails 0x010F at item 3 (item 2 in
/// fee mode 1, where no sponsor's entry stands), and a passkey's entry 0
/// 0x0204 naming header field 3, in either mode, at step 5.
#[test]
fn rule_version_11_keeps_one_key_under_a_sponsor() {
    let mut c = Chain::new(Rules::ai_sponsors_preview(NET), &[]);
    let id = c.set(allowance(vec![wallet(&e()), wallet(&p())], ai_ops()), T0);
    let t = T0 + 10;
    for op in [register(), update(1, pause::PAUSE), own_grant(&e(), t)] {
        let c2 = send(op.clone(), &e(), &e()).approved().co(&f());
        assert_eq!(c.stateless(&c2, t), Some(Reject::signatures(codes::SIGNATURE_LIST, 3)), "0x{:04X}", op.code());
        assert_eq!(c.refused(&c2, t), Reject::signatures(codes::SIGNATURE_LIST, 3));
        let c1 = send(op.clone(), &e(), &e()).allowance(id).co(&f());
        assert_eq!(c.refused(&c1, t), Reject::signatures(codes::SIGNATURE_LIST, 2), "0x{:04X}", op.code());
    }
    for k in [p(), b()] {
        for x in [send(register(), &k, &k).approved(), send(register(), &k, &k).allowance(id)] {
            assert_eq!(c.stateless(&x, t), Some(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)));
            assert_eq!(c.refused(&x, t), Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
        }
    }
    assert!(c.provider(&e()).is_none() && c.provider(&p()).is_none());
}

/// Rule version 12: a passkey wallet whose POLICY rule needs P with B or R
/// signs with entry 0 of keyType 6, the sponsor's entry 1 and B, keyType
/// 5, from entry 2. Without B it fails 0x0212; a key no member holds after
/// the sponsor's entry fails 0x0205 naming item 3, its place in the list.
/// In fee mode 1 the co-signer is entry 1, item 2.
#[test]
fn rule_version_12_a_passkey_wallet_signs_with_a_sponsor_and_a_co_signer() {
    let mut c = Chain::new(Rules::ai_models_preview(NET), &[p()]);
    let t = T0 + 10;
    c.ok(&send(Op::PolicySet2(phone_and_code()), &p(), &p()).new_signer(&b()).new_signer(&r()), t);
    let mine = c.address(&p());
    assert_eq!(
        c.refused(&send(register(), &p(), &p()).approved(), t + 1),
        Reject::signatures(codes::SIGNER_THRESHOLD, 0)
    );
    assert_eq!(
        c.refused(&send(register(), &p(), &p()).approved().co(&g()), t + 1),
        Reject::signatures(codes::KEY_NOT_BOUND, 3)
    );
    let (_, sp) = c.ok(&send(register(), &p(), &p()).approved().co(&b()), t + 1);
    assert_eq!(sp, Some(Sponsor::Address(sponsor().address())));
    assert_eq!(c.provider(&p()).map(|x| x.version), Some(1));
    let id = c.set(allowance(vec![wallet(&p())], ai_ops()), t + 2);
    assert_eq!(
        c.refused(&send(update(1, pause::PAUSE), &p(), &p()).allowance(id).co(&g()), t + 3),
        Reject::signatures(codes::KEY_NOT_BOUND, 2)
    );
    let (_, sp) = c.ok(&send(update(1, pause::PAUSE), &p(), &p()).allowance(id).co(&b()), t + 3);
    assert!(matches!(sp, Some(Sponsor::Allowance { .. })));
    assert_eq!(c.provider(&p()).map(|x| x.version), Some(2));
    assert_eq!(c.address(&p()), mine, "the wallet pays nothing");
}

/// An allowance whose beneficiary is identity P never pays for the three:
/// they run at principal zero always, so E, bound to P, matches no
/// PRINCIPAL beneficiary (0x0308 naming sponsorRef), and a header naming P
/// is refused before any sponsor is read (0x020C naming header field 2).
/// E as an ADDRESS beneficiary is paid for, bound or not.
#[test]
fn an_identity_beneficiary_never_pays_for_them() {
    let mut c = Chain::new(Rules::ai_sponsors_preview(NET), &[]);
    c.bind();
    let id = c.set(allowance(vec![Member { kind: member::PRINCIPAL, value: P }], ai_ops()), T0);
    let t = T0 + 10;
    assert_eq!(c.refused(&send(register(), &e(), &e()).allowance(id), t), not_eligible());
    let as_p = Send { principal: P, ..send(register(), &e(), &e()).allowance(id) };
    assert_eq!(c.refused(&as_p, t), Reject::header(codes::PRE_IDENTITY_OP, 2));
    let mine = c.set(allowance(vec![wallet(&e())], ai_ops()), t);
    c.ok(&send(register(), &e(), &e()).allowance(mine), t + 1);
    assert!(c.provider(&e()).is_some());
}

/// A signed grant's beneficiary is its poster, entry 0's wallet: an
/// allowance for E, `account`, doesn't pay for Z posting E's grant, and
/// one for Z does.
#[test]
fn a_signed_grants_beneficiary_is_its_poster() {
    let mut c = Chain::new(Rules::ai_sponsors_preview(NET), &[e()]);
    let t = T0 + 10;
    c.ok(&send(register(), &e(), &e()), t);
    let for_e = c.set(allowance(vec![wallet(&e())], ai_ops()), t);
    let grant = c.signed_grant(&e(), t + 1);
    assert_eq!(c.refused(&send(grant.clone(), &z(), &z()).allowance(for_e), t + 1), not_eligible());
    let for_z = c.set(allowance(vec![wallet(&z())], ai_ops()), t + 1);
    c.ok(&send(grant, &z(), &z()).allowance(for_z), t + 1);
    assert_eq!(c.address(&z()), 0, "Z pays nothing");
    assert_eq!(c.provider(&e()).map(|x| x.grant_version), Some(1));
}

/// An allowance lists what its rule set runs (1.34, step 6): MODEL_REGISTER
/// under rule version 11's fails 0x010D naming the ops field's item 1, the
/// set ascending; under
/// rule version 12's the allowance lists it and pays for a listing.
#[test]
fn an_allowance_lists_what_its_rule_set_runs() {
    let eleven = Chain::new(Rules::ai_sponsors_preview(NET), &[]);
    let s = Key::Eth(sponsor());
    let body = allowance(vec![wallet(&e())], vec![code::MODEL_REGISTER, code::PROVIDER_REGISTER]);
    let set = send(Op::FeeSponsorSet(Box::new(body.clone())), &s, &s);
    assert_eq!(eleven.refused(&set, T0), Reject::field(codes::FIELD_RULE, 2, 1));
    let mut twelve = Chain::new(Rules::ai_models_preview(NET), &[]);
    let id = twelve.set(body, T0);
    let (x, _) = twelve.ok(&send(model(), &e(), &e()).allowance(id), T0 + 10);
    assert_eq!((twelve.address(&e()), twelve.held(&id)), (0, CAP - charge(&x)));
}

/// B and C, fee mode 2's entry 1, for each of the three at rule version
/// 11: missing or of keyType 5, 0x010F naming item 2 at step 5; signed by a
/// wallet that isn't sponsorRef's, 0x0201 at item 2, and the sponsor's
/// approval in its high-s form 0x0202 at item 2, both at step 8.
#[test]
fn a_wrong_sponsors_entry_is_refused_at_item_2() {
    let c = Chain::new(Rules::ai_sponsors_preview(NET), &[]);
    let t = T0 + 10;
    let list2 = Reject::signatures(codes::SIGNATURE_LIST, 2);
    for op in [register(), update(1, pause::PAUSE), own_grant(&e(), t)] {
        let x = |e1| send(op.clone(), &e(), &e()).entry1(e1);
        assert_eq!(c.stateless(&x(Entry1::Missing), t), Some(list2), "0x{:04X}", op.code());
        assert_eq!(c.stateless(&x(Entry1::KeyType5), t), Some(list2), "0x{:04X}", op.code());
        let other = Entry1::By(Wallet::from_seed(b"ai sponsors: not the sponsor"));
        assert_eq!(c.refused(&x(other), t), Reject::signatures(codes::BAD_SIGNATURE, 2));
        assert_eq!(c.refused(&x(Entry1::HighS), t), Reject::signatures(codes::NONCANONICAL_SIGNATURE, 2));
    }
    assert!(c.provider(&e()).is_none());
}

/// D, step 9's sponsor part for PROVIDER_REGISTER at rule version 11, one
/// refusal for each code: no such allowance, or one at its expiresAt,
/// 0x0306; an operation it doesn't list, 0x0308; a tip it doesn't allow,
/// 0x0213 naming field 15; maxFee below the worst charge, 0x0305 naming
/// field 13; a reserve above perActionCap, 0x0307; an allowance that doesn't
/// pay failures and a second payer, E, short of the reserve, 0x0305 with
/// detail 0; and a fee mode 2 sponsor whose address holds nothing, 0x0305
/// naming field 12. Each names sponsorRef, field 12, unless said.
#[test]
fn step_9_refuses_what_the_sponsor_does_not_cover() {
    let mut c = Chain::new(Rules::ai_sponsors_preview(NET), &[]);
    let id = c.set(allowance(vec![wallet(&e())], vec![code::PROVIDER_REGISTER]), T0);
    let capped = c.set(FeeSponsorSet { per_action_cap: 1, ..allowance(vec![wallet(&e())], ai_ops()) }, T0);
    let no_fail =
        FeeSponsorSet { flags: 0, per_beneficiary_day_fail_cap: 0, ..allowance(vec![wallet(&e())], ai_ops()) };
    let no_fail = c.set(no_fail, T0);
    let t = T0 + 10;
    let f12 = |code| Reject::header(code, 12);
    let reg = || send(register(), &e(), &e());
    assert_eq!(c.refused(&reg().allowance([0x99; 32]), t), f12(codes::SPONSOR_INVALID));
    assert_eq!(c.refused(&reg().allowance(id), T0 + 30 * DAY), f12(codes::SPONSOR_INVALID));
    let unlisted = send(update(1, pause::PAUSE), &e(), &e()).allowance(id);
    assert_eq!(c.refused(&unlisted, t), f12(codes::SPONSOR_NOT_ELIGIBLE));
    assert_eq!(c.refused(&Send { tip: 1, ..reg().allowance(id) }, t), Reject::header(codes::TIP_NEEDS_MONEY, 15));
    assert_eq!(c.refused(&Send { max_fee: 1, ..reg().allowance(id) }, t), Reject::header(codes::FEE_UNCOVERED, 13));
    assert_eq!(c.refused(&reg().allowance(capped), t), f12(codes::SPONSOR_CAP));
    assert_eq!(c.refused(&reg().allowance(no_fail), t), Reject::new(codes::FEE_UNCOVERED));
    let poor = Wallet::from_seed(b"ai sponsors: a sponsor with nothing");
    assert_eq!(c.refused(&reg().approved_by(poor), t), f12(codes::FEE_UNCOVERED));
    assert!(c.provider(&e()).is_none());
}

/// D's strikes: a failure the allowance pays for is a strike, E paying
/// nothing; at sponsorFailStrikes, 3, the slot takes no more today, 0x0308
/// naming sponsorRef.
#[test]
fn three_paid_failures_end_the_days_sponsoring() {
    let mut c = Chain::new(Rules::ai_sponsors_preview(NET), &[]);
    let id = c.set(allowance(vec![wallet(&e())], ai_ops()), T0);
    let t = T0 + 10;
    c.ok(&send(register(), &e(), &e()).allowance(id), t);
    for strike in 1..=3u8 {
        let x = c.apply(&send(update(9, pause::PAUSE), &e(), &e()).allowance(id), t + u64::from(strike));
        assert_ne!(x.code, codes::OK, "a stale version fails in the handler");
        let u = typed::get::<SponsorUse, _>(&c.s, &keys::sponsor_use(&id, 0)).unwrap();
        assert_eq!(u.day_failures, strike);
    }
    assert_eq!(c.address(&e()), 0);
    let fourth = send(update(1, pause::PAUSE), &e(), &e()).allowance(id);
    assert_eq!(c.refused(&fourth, t + 4), Reject::header(codes::SPONSOR_NOT_ELIGIBLE, 12));
}

/// E: step 9's least maxWork grows by the sponsor's part: 11,100 of
/// sponsorWork and 156 bytes of SponsorUse in fee mode 1; 7,400, the
/// sponsor's Receivable's 90 bytes and its approval's 90,000 of sigWork in
/// fee mode 2, and from rule version 12 the read of the sponsor's
/// AccountPolicy at its most, 3,700 (P61 1.34); at stateRuPerByte 50. For
/// PROVIDER_REGISTER under rule version 11's rule set and the model list's
/// MODEL_REGISTER under rule version 12's.
#[test]
fn the_sponsors_part_of_the_bound() {
    let sets = [(Rules::ai_sponsors_preview(NET), register(), 0), (Rules::ai_models_preview(NET), model(), 3_700)];
    for (rules, op, policy_read) in sets {
        let mut c = Chain::new(rules, &[e()]);
        let id = c.set(allowance(vec![wallet(&e())], vec![op.code()]), T0);
        let t = T0 + 10;
        let l3 = c.least(&send(op.clone(), &e(), &e()), t);
        let l1 = c.least(&send(op.clone(), &e(), &e()).allowance(id), t);
        let l2 = c.least(&send(op.clone(), &e(), &e()).approved(), t);
        let want = (11_100 + 156 * 50, 7_400 + policy_read + 90_000 + 90 * 50);
        assert_eq!((l1 - l3, l2 - l3), want, "0x{:04X}", op.code());
    }
}

/// The worst transaction of the three under rule version 12, with rule
/// version 11's sponsors: SERVING_GRANT's signed form at its CE maxima (60
/// keys, 24 proofs, so 24 retired), posted by a passkey wallet with a
/// policy and its passkey co-signers. 1.1's sixteen entries hold fifteen
/// co-signers in fee modes 1 and 3 and fourteen beside a fee mode 2
/// sponsor's entry; a fifteenth there makes seventeen, refused at decoding,
/// 0x010F naming the list. Step 9's bound, as chain-exec's `tx` composes it:
/// chain-tx's `admission_bound` (principal zero: no identity policy read),
/// the sponsor's part (`fees::sponsor::bound`) and the wallet policy's read
/// at its most, the operation POLICY with no class read. At stateRuPerByte
/// 50: 3,968,640 RU in fee mode 1, the worst; 3,912,940 in fee mode 2;
/// 3,949,740 in fee mode 3. Each under rule version 11's maxTxWork floor,
/// 5,960,000 (3.2 [11]).
#[test]
fn the_worst_ai_transaction_fits_rule_version_11s_floor() {
    let r = Rules::ai_models_preview(NET);
    assert_eq!((r.max_cosigners, r.state_ru_per_byte), (15, 50));
    let max_keys = ao::MAX_GRANT_KEYS;
    let max_proofs = chain_tx::schema::MAX_GRANT_PROOFS as usize;
    let grant = Op::ServingGrant(ServingGrant::Post(ServingGrantPost {
        account: [0x42; 20],
        auth_version: 1,
        keys: (0..max_keys).map(|i| [i as u8 + 1; 32]).collect(),
        key_proofs: vec![vec![0; 64]; max_proofs],
        key_count: max_keys as u8,
        post_before: T0 + HOUR_MS,
        signature: vec![0; 65],
        ..Default::default()
    }));
    let passkey = |role| SigEntry { role, key_type: 6, sig: vec![0; 64], proof: vec![] };
    let approval = SigEntry { role: ROLE_SPONSOR, key_type: 1, sig: vec![0; 65], proof: vec![] };
    let list = |mode: u8, cos: usize| -> Vec<SigEntry> {
        std::iter::once(passkey(0))
            .chain((mode == 2).then(|| approval.clone()))
            .chain((0..cos).map(|_| passkey(ROLE_COSIGNER)))
            .collect()
    };
    let bound = |mode: u8, cos: usize| {
        chain_tx::work::admission_bound(&grant, &list(mode, cos), &r, false).unwrap()
            + chain_exec::fees::sponsor::bound(mode, &r)
            + WALLET_POLICY_READ_MAX
    };
    // opWork 1,270,700; the co-signers' reads 7,400 each; sigWork 135,000
    // a keyType-6 entry and the approval's 90,000; state (236 + 290 x 24) x
    // 50, 359,800; the policy read 48,240; the sponsor's part 18,900 in
    // mode 1 and 15,600 in mode 2, with the sponsor's AccountPolicy
    // read, 3,700.
    let worst = [(1, 15, 3_968_640), (2, 14, 3_912_940), (3, 15, 3_949_740)];
    for (mode, cos, want) in worst {
        assert!(list(mode, cos).len() <= 16);
        assert_eq!(bound(mode, cos), want, "fee mode {mode}");
        assert!(want <= 5_960_000 && want <= r.max_tx_work, "{want} over {}", r.max_tx_work);
    }
    // A fifteenth co-signer beside the sponsor's entry: seventeen entries.
    let header = TxHeader {
        rule_version: 1,
        key_type: 6,
        key_id: p().word(),
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 2,
        sponsor_ref: sponsor().key_id(),
        max_fee: 10 * ONE,
        max_work: 5_000_000,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: NET,
        header,
        op_type: grant.code(),
        op_version: grant.version(),
        body: grant.to_value(),
        signatures: list(2, 15),
    };
    assert_eq!(envelope::admit(&tx.encode().unwrap(), &r).err(), Some(Reject::signatures(codes::SIGNATURE_LIST, 0)));
}

/// The second payer's everydayReserve (1.34's coverage, 1.29 B4): in fee
/// mode 1 with an allowance that doesn't pay failures, the signing wallet W
/// pays a failure, so a charge W's daily fee allowance counts must leave
/// everydayReserve in W's own Balance[ADDRESS] after the worst charge,
/// never in the allowance's. The phone P alone lists a model for W under
/// rule version 12's rule set, EVERYDAY, so the charge counts: W holding
/// worst + everydayReserve - 1 fails 0x0217 naming header field 13, free;
/// holding worst + everydayReserve it lands, the allowance paying and W's
/// balance unchanged. With an allowance that pays failures W is charged
/// nothing whatever the outcome, and no reserve is asked of it: W holding
/// nothing lands.
#[test]
fn the_second_payers_everyday_reserve_reads_the_wallets_own_balance() {
    let mut c = Chain::new(Rules::ai_models_preview(NET), &[p()]);
    c.ok(&send(Op::PolicySet2(phone_default()), &p(), &p()).new_signer(&b()).new_signer(&r()), T0);
    let lists = vec![code::MODEL_REGISTER];
    let no_fail =
        FeeSponsorSet { flags: 0, per_beneficiary_day_fail_cap: 0, ..allowance(vec![wallet(&p())], lists.clone()) };
    let no_fail = c.set(no_fail, T0);
    let pays = c.set(allowance(vec![wallet(&p())], lists), T0);
    let t = T0 + 10;
    let x = send(model_n(1), &p(), &p()).allowance(no_fail);
    let (worst, reserve) = (c.worst(&x, t), c.rules.everyday_reserve);
    assert!(reserve > 0 && worst > 0);
    c.set_balance(&p(), worst + reserve - 1);
    assert_eq!(c.refused(&x, t), Reject::header(codes::OVER_DAILY_LIMIT, 13));
    assert_eq!(c.address(&p()), worst + reserve - 1, "refused free");
    c.set_balance(&p(), worst + reserve);
    let held = c.held(&no_fail);
    let (ex, sp) = c.ok(&x, t);
    assert!(matches!(sp, Some(Sponsor::Allowance { pays_failure: false, second: Some(_), .. })));
    assert_eq!(c.address(&p()), worst + reserve, "the allowance pays a success");
    assert_eq!(c.held(&no_fail), held - charge(&ex));
    c.set_balance(&p(), 0);
    let (_, sp) = c.ok(&send(model_n(2), &p(), &p()).allowance(pays), t + 1);
    assert!(matches!(sp, Some(Sponsor::Allowance { pays_failure: true, second: None, .. })));
    assert_eq!(c.address(&p()), 0);
}

/// 3.2's wallet-fit rows for the model list (P61 3.2, the network
/// draft A, in vectors-wallet-fits.json in
/// draft B): at
/// principal zero, 16 entries (a passkey wallet's entry 0 and fifteen
/// passkey co-signers, its policy read at its most) and a fee mode 1
/// sponsor, each operation's plain bound with no handler state: opWork
/// 33,600 for MODEL_REGISTER and 22,500 for MODEL_WITHDRAW, the envelope's
/// part 2,331,040 and the sponsor's 18,900, so 2,383,540 and 2,372,440 RU,
/// under maxTxWork and rule version 11's floor.
#[test]
fn the_model_lists_wallet_fit_rows() {
    let r = Rules::ai_models_preview(NET);
    let passkey = |role| SigEntry { role, key_type: 6, sig: vec![0; 64], proof: vec![] };
    let sigs: Vec<SigEntry> =
        std::iter::once(passkey(0)).chain((0..r.max_cosigners).map(|_| passkey(ROLE_COSIGNER))).collect();
    assert_eq!(sigs.len(), 16);
    let fit = |op: &Op| {
        chain_tx::work::admission_bound(op, &sigs, &r, false).unwrap()
            + WALLET_POLICY_READ_MAX
            + chain_exec::fees::sponsor::bound(1, &r)
    };
    let withdraw = Op::ModelWithdraw(ModelWithdraw::default());
    for (op, op_work, total) in [(model(), 33_600, 2_383_540), (withdraw, 22_500, 2_372_440)] {
        let c = op.code();
        assert_eq!(chain_tx::work::ai_models::op_work(c), Some(op_work), "0x{c:04X}: opWork");
        assert_eq!(fit(&op) - op_work - 18_900, 2_331_040, "0x{c:04X}: the envelope's part");
        assert_eq!(fit(&op), total, "0x{c:04X}");
        assert!(total <= r.max_tx_work && total <= 5_960_000, "0x{c:04X}: {total}");
    }
}
