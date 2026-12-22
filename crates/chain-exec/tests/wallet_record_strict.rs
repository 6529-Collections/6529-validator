//! A wallet's own rules record that can't be read (chain-tx's
//! `wallet_record`), from signed bytes to state, on the wallet rules' rule
//! set (`passkeys::open`, `wallet_rules::open`) with the strict reading
//! opened and without it.
//!
//! Wallet W pays from its address account with its own key, W the one
//! member of its policy. Four values sit at `AccountPolicy[ADDRESS W]` in
//! turn: a schemaVersion 2 record longer than 4,020 bytes that decodes, a
//! schemaVersion 1 record (an identity's form), a schemaVersion 2 record
//! cut short, and one whose `seq` is 2^64 - 1. Under the strict reading
//! each refuses W's payment at step 8 and again at step 9 for a caller
//! that admits another way: inadmissible, so free, state untouched, W's
//! nonce unused. The block goes on: the next block runs another wallet's
//! payment and refuses W's again. Without it, rule versions 9 to 11 run as
//! they shipped: the long record is charged 12 RU a byte, the next two
//! stop the block, and the last runs.
//!
//! The mirror case: identity X's AccountPolicy holding a wallet's
//! schemaVersion 2 record, which step 9's signer resolution refuses the
//! same way, 0x0219; and X's own schemaVersion 1 record, 4,050 bytes,
//! which decodes but is longer than any account's record, refused 0x1009;
//! and the same three kinds of record behind a session key's transaction
//! for X.

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AccountPolicy, IdentityImport, PendingPolicy, Principal};
use chain_exec::wallet::{self, WalletPending, WalletRecord};
use chain_exec::{membership, money, tx, Block, Env, ExecError, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::records::{self, AccessError};
use chain_state::state::StateWrite;
use chain_state::State;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, SignedTx};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{
    BalanceTransfer, Op, PolicyCancel, CANCEL_PROPOSAL, CANCEL_RECOVERY, CANCEL_WEAKENING, RECIPIENT_ADDRESS,
};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::versions::Definition;
use chain_tx::wallet_record;
use chain_tx::wallet_rules::{self as wr, WalletPolicy};

const NET: B32 = [0x7a; 32];
const T0: u64 = 1_800_000_000_000;
const SLOT: u64 = 30_000;
const DAY: u64 = 86_400_000;
const ONE: u128 = 1_000_000_000_000_000_000;
const TO: [u8; 20] = [0x99; 20];

fn w_key() -> Wallet {
    Wallet::from_seed(b"wallet record: the wallet")
}

/// Another wallet, with no rules: its payment is the next block's.
fn v_key() -> Wallet {
    Wallet::from_seed(b"wallet record: another wallet")
}

/// The wallet rules' rule set, with the strict reading when `strict`.
fn rules(strict: bool) -> Rules {
    let mut r = Rules::multisig_preview(NET);
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    wr::open(&mut d);
    if strict {
        wallet_record::open(&mut d);
    }
    r.define(&d);
    assert_eq!(r.wallet_record_strict, strict);
    r
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

/// W alone, for every class it pays or changes rules by, with `pad` more
/// STOP nodes of 64 argument bytes each, which no payment reads.
fn policy(pad: usize) -> WalletPolicy {
    let w = PolicyMember { kind: MEMBER_WALLET, id: address_word(&w_key().address()) };
    let mut stop = vec![m(0)];
    stop.extend((0..pad).map(|_| PolicyNode::new(node::MEMBER, vec![], vec![0; 64])));
    WalletPolicy::from_rules(
        vec![w],
        vec![
            (class::MONEY, vec![m(0)]),
            (class::POLICY, vec![m(0)]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, stop),
        ],
        100 * ONE,
        7,
    )
}

/// A schemaVersion 2 value of `rec`, encoded as is (no cut of its lists).
fn v2(rec: &WalletRecord) -> Vec<u8> {
    records::encode_value_in(keys::family::ACCOUNT_POLICY, wallet::SCHEMA_VERSION, rec.to_fields()).unwrap()
}

/// The values the tests plant at W's record, each with the strict
/// reading's refusal.
struct Case {
    name: &'static str,
    value: Vec<u8>,
    refusal: Reject,
}

/// A schemaVersion 2 record that decodes and is longer than any `put`
/// writes: W's policy padded until its value passes 4,020 bytes.
fn oversized() -> Vec<u8> {
    for pad in 0..96 {
        let v = v2(&WalletRecord::first(policy(pad)));
        if v.len() as u64 > wallet_record::WALLET_POLICY_VALUE_MAX_BYTES {
            assert!(v.len() <= records::MAX_VALUE, "a value the state takes: {} bytes", v.len());
            return v;
        }
    }
    panic!("no padding passes 4,020 bytes");
}

/// W's policy as an identity's record: schemaVersion 1.
fn version_1() -> Vec<u8> {
    let rec = AccountPolicy { policy: policy(0).policy, pending: None, seq: 0 };
    records::encode_value(keys::family::ACCOUNT_POLICY, typed::Record::to_fields(&rec)).unwrap()
}

fn cases() -> Vec<Case> {
    let whole = v2(&WalletRecord::first(policy(0)));
    let last = WalletRecord { seq: u64::MAX, ..WalletRecord::first(policy(0)) };
    vec![
        Case { name: "longer than 4,020 bytes", value: oversized(), refusal: wallet_record::oversized() },
        Case { name: "schemaVersion 1", value: version_1(), refusal: wallet_record::unreadable() },
        Case { name: "cut short", value: whole[..whole.len() - 9].to_vec(), refusal: wallet_record::unreadable() },
        Case { name: "seq 2^64 - 1", value: v2(&last), refusal: wallet_record::unreadable() },
    ]
}

/// `op` signed by wallet key `by` at block time `t`, for `principal`,
/// with `key_id` the wallet whose transaction it is (W's own word for a
/// member's signature on W's behalf).
fn signed(by: &Wallet, key_id: B32, principal: B32, op: &Op, nonce: u64, t: u64) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal,
        key_type: 1,
        key_id,
        nonce,
        not_before: t - 1_000,
        expires_at: t + 60_000,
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
    tx.signatures = vec![by.entry(&id)];
    tx.encode().unwrap()
}

/// What a block made of one transaction.
#[derive(Debug, PartialEq, Eq)]
enum Out {
    /// Executed: its code and `ruUsed`.
    Ran(u16, u64),
    /// Inadmissible: free, nothing written.
    Refused(Reject),
    /// The block stopped.
    Stopped(ExecError),
}

/// W's and V's chain: both funded with 1,000 of the currency, the identity
/// import done.
struct World {
    s: State,
    rules: Rules,
}

impl World {
    fn new(strict: bool) -> World {
        World::with(rules(strict))
    }

    /// `new`'s chain under rule set `rules`.
    fn with(rules: Rules) -> World {
        let mut s = State::new();
        let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        for k in [w_key(), v_key()] {
            money::credit(&mut s, HolderKind::Address, &address_word(&k.address()), &rules.currency_asset, 1_000 * ONE)
                .unwrap();
        }
        World { s, rules }
    }

    /// `value` at W's record.
    fn plant(&mut self, value: &[u8]) {
        self.s.set(&wallet::key(&w_key().address()), value.to_vec()).unwrap();
    }

    /// `by`'s payment of 1 to TO from its address account, its nonce
    /// `nonce`, signed for block time `t`.
    fn pay(&self, by: &Wallet, nonce: u64, t: u64) -> Vec<u8> {
        self.pay_as(by, ZERO32, nonce, t)
    }

    /// `pay` for `principal`, which `by` signs for.
    fn pay_as(&self, by: &Wallet, principal: B32, nonce: u64, t: u64) -> Vec<u8> {
        let op = Op::BalanceTransfer(BalanceTransfer {
            asset_id: self.rules.currency_asset,
            amount: ONE,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&TO),
            memo: ZERO32,
        });
        signed(by, address_word(&by.address()), principal, &op, nonce, t)
    }

    /// Steps 1 to 10 in block `height` at time `t`, through the fee step,
    /// as a block runs them: admission, then `execute_charged`. An executed
    /// one's writes are applied.
    fn block(&mut self, bytes: &[u8], height: u64, t: u64) -> Out {
        let block = Block { height, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&self.s, bytes, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return Out::Refused(r),
            Err(Fail::Stop(e)) => return Out::Stopped(e),
        };
        self.step_9(&a, signers.fee_allowance, &signers.cosigners, block)
    }

    /// Step 9 on, for a caller that admits another way: steps 1 to 6
    /// alone (`envelope::admit`), then `execute_charged`.
    fn admitted_elsewhere(&mut self, bytes: &[u8], height: u64, t: u64) -> Out {
        let a = envelope::admit(bytes, &self.rules).expect("steps 1 to 6");
        self.step_9(&a, false, &[], Block { height, time_ms: t })
    }

    fn step_9(&mut self, a: &envelope::Admitted, allowance: bool, cosigners: &[[u8; 20]], block: Block) -> Out {
        let fee_rules = FeeRules::v1();
        let fees = BlockFees {
            fee_rules: &fee_rules,
            base_fees: vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)],
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let step = FeeStep::new(&fees, allowance, &self.rules);
        let params = Params::new(self.rules.clone());
        let tdh = HeldLists::new();
        let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        match tx::execute_charged(&self.s, &env, a, cosigners, &step) {
            Ok(TxOutcome::Executed(e)) => {
                self.s.apply(&e.diff).unwrap();
                Out::Ran(e.code, e.ru_used)
            }
            Ok(TxOutcome::Inadmissible(r)) => Out::Refused(r),
            Err(e) => Out::Stopped(e),
        }
    }

    fn balance(&self, k: &Wallet) -> u128 {
        money::balance(&self.s, HolderKind::Address, &address_word(&k.address()), &self.rules.currency_asset).unwrap()
    }

    /// Whether `k`'s nonce namespace (principal zero, its key, lane 0) has
    /// been used.
    fn nonce_used(&self, k: &Wallet) -> bool {
        records::exists(&self.s, &keys::nonce(&ZERO32, &address_word(&k.address()), 0)).unwrap()
    }
}

#[test]
fn under_the_strict_reading_each_unreadable_record_refuses_its_wallet_free_and_the_next_block_runs() {
    for c in cases() {
        let mut w = World::new(true);
        w.plant(&c.value);
        let roots = w.s.roots();
        let (w_before, v_before) = (w.balance(&w_key()), w.balance(&v_key()));
        let mine = w.pay(&w_key(), 0, T0);
        // Step 8 refuses it, and step 9 for a caller that admits another
        // way: no work metered, nothing written.
        assert_eq!(w.block(&mine, 9, T0), Out::Refused(c.refusal), "{}", c.name);
        assert_eq!(w.admitted_elsewhere(&mine, 9, T0), Out::Refused(c.refusal), "{}", c.name);
        assert_eq!(w.s.roots(), roots, "{}: no state change", c.name);
        assert!(!w.nonce_used(&w_key()), "{}: W's nonce untouched", c.name);
        assert_eq!(w.balance(&w_key()), w_before, "{}: free", c.name);
        // The next block: another wallet's payment runs, and W's is
        // refused again, as free.
        let next = T0 + SLOT;
        let theirs = w.block(&w.pay(&v_key(), 0, next), 10, next);
        assert!(matches!(theirs, Out::Ran(codes::OK, _)), "{}: {theirs:?}", c.name);
        assert!(w.nonce_used(&v_key()) && w.balance(&v_key()) < v_before - ONE, "{}: V paid 1 and its fee", c.name);
        let roots = w.s.roots();
        assert_eq!(w.block(&w.pay(&w_key(), 0, next), 10, next), Out::Refused(c.refusal), "{}", c.name);
        assert_eq!((w.s.roots(), w.balance(&w_key())), (roots, w_before), "{}", c.name);
    }
}

#[test]
fn the_refusals_are_step_8s_codes_and_free() {
    let [long, v1, cut, last]: [Case; 4] = cases().try_into().ok().unwrap();
    assert_eq!(long.refusal, Reject::header(codes::WORK_EXHAUSTED, 14), "the bound's own refusal");
    for c in [&v1, &cut, &last] {
        assert_eq!(c.refusal, Reject::new(codes::WALLET_POLICY_UNREADABLE), "{}", c.name);
        assert_eq!(wallet::refusal(&c.value), Some(c.refusal), "{}", c.name);
    }
    assert_eq!(wallet::refusal(&long.value), Some(long.refusal));
    assert_eq!(wallet::refusal(&v2(&WalletRecord::first(policy(0)))), None, "a record put writes reads");
    assert!(codes::is_inadmissible(codes::WALLET_POLICY_UNREADABLE));
}

#[test]
fn rule_versions_9_to_11_read_the_record_as_they_shipped() {
    let [long, v1, cut, last]: [Case; 4] = cases().try_into().ok().unwrap();
    // The long record decodes: W's payment runs, its read charged 12 RU a
    // byte, past the bound's 48,240.
    let mut plain = World::new(false);
    let small = v2(&WalletRecord::first(policy(0)));
    plain.plant(&small);
    let Out::Ran(codes::OK, ru_small) = plain.block(&plain.pay(&w_key(), 0, T0), 9, T0) else { panic!("plain") };
    let mut w = World::new(false);
    w.plant(&long.value);
    let Out::Ran(codes::OK, ru_long) = w.block(&w.pay(&w_key(), 0, T0), 9, T0) else { panic!("long") };
    assert!(long.value.len() as u64 * 12 > wr::WALLET_POLICY_READ_MAX);
    assert_eq!(ru_long - ru_small, 12 * (long.value.len() - small.len()) as u64);
    // The next two stop the block, at step 8 and at step 9: no result can
    // be given.
    for c in [v1, cut] {
        let mut w = World::new(false);
        w.plant(&c.value);
        let mine = w.pay(&w_key(), 0, T0);
        for out in [w.block(&mine, 9, T0), w.admitted_elsewhere(&mine, 9, T0)] {
            assert!(matches!(out, Out::Stopped(ExecError::State(AccessError::Record(_)))), "{}: {out:?}", c.name);
        }
    }
    // A record whose seq can't move on runs while nothing is due.
    let mut w = World::new(false);
    w.plant(&last.value);
    assert!(matches!(w.block(&w.pay(&w_key(), 0, T0), 9, T0), Out::Ran(codes::OK, _)));
}

/// W's EverydaySpend, which step 9 reads for an EVERYDAY payment: one that
/// doesn't decode refuses W's payment under the strict reading, 0x0219,
/// free, and stops the block without it.
#[test]
fn a_bucket_that_does_not_decode() {
    let garbage = vec![0x01, 0x31, 0x00, 0x01, 0xff, 0xff];
    for strict in [true, false] {
        let mut w = World::new(strict);
        w.plant(&v2(&WalletRecord::first(policy(0))));
        w.s.set(&keys::everyday_spend(&address_word(&w_key().address())), garbage.clone()).unwrap();
        let roots = w.s.roots();
        let out = w.block(&w.pay(&w_key(), 0, T0), 9, T0);
        if strict {
            assert_eq!(out, Out::Refused(wallet_record::unreadable()));
            assert_eq!(w.s.roots(), roots);
            assert!(!w.nonce_used(&w_key()));
        } else {
            assert!(matches!(out, Out::Stopped(ExecError::State(AccessError::Record(_)))), "{out:?}");
        }
    }
}

/// The mirror case: identity X's AccountPolicy key holds a value that
/// can't be an identity's record, here a wallet's schemaVersion 2 record.
/// Under the strict reading step 9's signer resolution refuses X's
/// transaction, 0x0219, at step 8 and again at step 9, free, and the next
/// block runs; without it the block stops.
#[test]
fn an_identitys_record_that_cant_be_read() {
    const X: B32 = [0xa9; 32];
    for strict in [true, false] {
        let mut w = World::new(strict);
        let v = v_key().address();
        let pr = Principal { kind: 1, status: 1, anchor: v, ..Principal::default() };
        typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
        membership::bind(&mut w.s, &X, &v, membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
        let theirs_rules = v2(&WalletRecord::first(policy(0)));
        assert_eq!(chain_exec::policy::refusal(&theirs_rules), Some(wallet_record::unreadable()));
        w.s.set(&keys::account_policy(&X), theirs_rules).unwrap();
        let roots = w.s.roots();
        let theirs = w.pay_as(&v_key(), X, 0, T0);
        let outs = [w.block(&theirs, 9, T0), w.admitted_elsewhere(&theirs, 9, T0)];
        if strict {
            for out in outs {
                assert_eq!(out, Out::Refused(wallet_record::unreadable()));
            }
            assert_eq!(w.s.roots(), roots, "no state change");
            assert!(!records::exists(&w.s, &keys::nonce(&X, &address_word(&v), 0)).unwrap(), "X's nonce untouched");
            // The next block: another wallet's payment runs.
            let next = T0 + SLOT;
            let mine = w.block(&w.pay(&w_key(), 0, next), 10, next);
            assert!(matches!(mine, Out::Ran(codes::OK, _)), "{mine:?}");
        } else {
            for out in outs {
                assert!(matches!(out, Out::Stopped(ExecError::State(AccessError::Record(_)))), "{out:?}");
            }
        }
    }
}

/// X's rules naming V alone for MONEY and POLICY, as an identity's record
/// (schemaVersion 1), its POLICY nodes padded so the value is `len` bytes.
fn account_record(len: usize) -> Vec<u8> {
    let v = PolicyMember { kind: MEMBER_WALLET, id: address_word(&v_key().address()) };
    let enc = |args: &[usize]| {
        let mut pad = vec![m(0)];
        pad.extend(args.iter().map(|&n| PolicyNode::new(node::MEMBER, vec![], vec![0; n])));
        let policy = Policy::from_rules(vec![v.clone()], vec![(class::MONEY, vec![m(0)]), (class::POLICY, pad)]);
        let rec = AccountPolicy { policy, pending: None, seq: 0 };
        records::encode_value(keys::family::ACCOUNT_POLICY, typed::Record::to_fields(&rec)).unwrap()
    };
    let mut args: Vec<usize> = vec![];
    loop {
        let now = enc(&args).len();
        if now == len {
            return enc(&args);
        }
        assert!(now < len, "past {len} bytes: {now}");
        let mut one = args.clone();
        one.push(0);
        let empty = enc(&one).len() - now;
        let gap = len - now;
        if gap >= empty + 64 {
            args.push(64);
        } else if gap >= empty {
            args.push(gap - empty);
        } else {
            *args.last_mut().expect("a node to shorten") -= empty - gap;
        }
    }
}

/// X's own record, schemaVersion 1, 4,050 bytes: it decodes, but no
/// account's record is longer than 4,022. Under the strict reading X's
/// payment is refused 0x1009 naming header field 14 at step 8 and at step
/// 9, before the read is metered, free; the next block runs. Without it the
/// payment runs and its read is charged 12 RU a byte, past the bound.
#[test]
fn an_identitys_record_longer_than_an_accounts_can_be() {
    const X: B32 = [0xa9; 32];
    let long = account_record(4_050);
    let short = account_record(4_000);
    assert_eq!(long.len(), 4_050);
    assert_eq!(chain_exec::policy::refusal(&long), Some(wallet_record::oversized()));
    assert_eq!(chain_exec::policy::refusal(&short), None);
    let world = |strict: bool, record: &[u8]| {
        let mut w = World::new(strict);
        let v = v_key().address();
        let pr = Principal { kind: 1, status: 1, anchor: v, ..Principal::default() };
        typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
        membership::bind(&mut w.s, &X, &v, membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
        money::credit(&mut w.s, HolderKind::Principal, &X, &w.rules.currency_asset, 1_000 * ONE).unwrap();
        w.s.set(&keys::account_policy(&X), record.to_vec()).unwrap();
        assert!(chain_exec::policy::record(&w.s, &X).unwrap().is_some(), "it decodes");
        w
    };
    // The strict reading.
    let mut w = world(true, &long);
    let roots = w.s.roots();
    let theirs = w.pay_as(&v_key(), X, 0, T0);
    assert_eq!(w.block(&theirs, 9, T0), Out::Refused(wallet_record::oversized()));
    assert_eq!(w.admitted_elsewhere(&theirs, 9, T0), Out::Refused(wallet_record::oversized()));
    assert_eq!(w.s.roots(), roots, "no state change");
    let next = T0 + SLOT;
    let mine = w.block(&w.pay(&w_key(), 0, next), 10, next);
    assert!(matches!(mine, Out::Ran(codes::OK, _)), "{mine:?}");
    // A record within the bound runs under it.
    let mut ok = world(true, &short);
    let ran = ok.block(&ok.pay_as(&v_key(), X, 0, T0), 9, T0);
    assert!(matches!(ran, Out::Ran(codes::OK, _)), "{ran:?}");
    // Without it: both run, the long one charged 12 RU a byte more.
    let ru = |record: &[u8]| {
        let mut w = world(false, record);
        match w.block(&w.pay_as(&v_key(), X, 0, T0), 9, T0) {
            Out::Ran(codes::OK, ru) => ru,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(ru(&long) - ru(&short), 12 * 50);
}

/// X's session key, granted PROFILE_REPLACE until a day after `t`, its
/// fee falling to X's anchor wallet V: the key and its grant's id.
fn session_key(w: &mut World, x: &B32, t: u64) -> (chain_tx::testing::SessionKey, B32) {
    use chain_exec::typed::{Capability, GrantBudget, SessionKey};
    let key = chain_tx::testing::SessionKey::from_seed(b"wallet record: a session key");
    let grant: B32 = [0x6a; 32];
    let sk = SessionKey {
        key_type: 2,
        public_key: key.public_key().to_vec(),
        grant_id: grant,
        status: SessionKey::ACTIVE,
        ..SessionKey::default()
    };
    typed::put(&mut w.s, &keys::session_key(x, &key.key_id()), &sk).unwrap();
    let cap = Capability {
        version: 1,
        grantor: *x,
        grantee_kind: chain_tx::ops::GRANTEE_KEY,
        grantee: key.key_id(),
        ops: vec![chain_tx::ops::code::PROFILE_REPLACE],
        budgets: vec![GrantBudget {
            kind: chain_tx::ops::budget::FEE,
            asset_id: w.rules.currency_asset,
            limit: 100 * ONE,
            spent: 0,
        }],
        not_before: 0,
        expires_at: t + 86_400_000,
        accept_mode: 1,
        status: Capability::ACTIVE,
        ..Capability::default()
    };
    typed::put(&mut w.s, &keys::capability(&grant), &cap).unwrap();
    (key, grant)
}

/// X's PROFILE_REPLACE, signed at `t` by session key `key` under `grant`.
fn key_signed(x: &B32, key: &chain_tx::testing::SessionKey, grant: B32, t: u64) -> Vec<u8> {
    let op = Op::ProfileReplace(chain_tx::ops::ProfileReplace {
        expected_version: 0,
        doc_cid: [vec![0x01, 0x55, 0x12, 0x20], vec![3; 32]].concat(),
    });
    let header = TxHeader {
        rule_version: 1,
        principal: *x,
        key_type: 2,
        key_id: key.key_id(),
        auth_ref: grant,
        nonce: 0,
        not_before: t - 1_000,
        expires_at: t + 60_000,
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
    tx.signatures = vec![key.entry(&id)];
    tx.encode().unwrap()
}

/// A session key's transaction for X, whose AccountPolicy key holds a value
/// that can't be X's record: one too long (4,050 bytes, schemaVersion 1,
/// decoding), a wallet's schemaVersion 2 record, and X's own record cut
/// short. Under the strict reading admission refuses it, and so does step
/// 9 for a caller that admits another way, with the same code: 0x1009 for
/// the long one, 0x0219 for the others; free, with no state change, and
/// the next block runs. Without it the long one runs, charged by the byte,
/// and the others stop the block at admission.
#[test]
fn a_session_keys_transaction_for_an_identity_whose_record_cant_be_read() {
    const X: B32 = [0xa9; 32];
    let short = account_record(4_000);
    let cases = [
        ("longer than 4,022 bytes", account_record(4_050), wallet_record::oversized()),
        ("a wallet's schemaVersion 2 record", v2(&WalletRecord::first(policy(0))), wallet_record::unreadable()),
        ("cut short", short[..short.len() - 9].to_vec(), wallet_record::unreadable()),
    ];
    for strict in [true, false] {
        for (name, value, refusal) in &cases {
            let mut w = World::new(strict);
            let v = v_key().address();
            let pr = Principal { kind: 1, status: 1, anchor: v, ..Principal::default() };
            typed::put(&mut w.s, &keys::principal(&X), &pr).unwrap();
            membership::bind(&mut w.s, &X, &v, membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
            let (key, grant) = session_key(&mut w, &X, T0);
            w.s.set(&keys::account_policy(&X), value.clone()).unwrap();
            assert_eq!(chain_exec::policy::refusal(value), Some(*refusal), "{name}");
            let roots = w.s.roots();
            let theirs = key_signed(&X, &key, grant, T0);
            let outs = [w.block(&theirs, 9, T0), w.admitted_elsewhere(&theirs, 9, T0)];
            if strict {
                for out in outs {
                    assert_eq!(out, Out::Refused(*refusal), "{name}");
                }
                assert_eq!(w.s.roots(), roots, "{name}: no state change");
                assert!(!records::exists(&w.s, &keys::nonce(&X, &key.key_id(), 0)).unwrap(), "{name}: nonce untouched");
                let next = T0 + SLOT;
                let mine = w.block(&w.pay(&w_key(), 0, next), 10, next);
                assert!(matches!(mine, Out::Ran(codes::OK, _)), "{name}: {mine:?}");
            } else if *refusal == wallet_record::oversized() {
                // The long one decodes: the key's edit runs.
                assert!(matches!(outs[0], Out::Ran(codes::OK, _)), "{name}: {:?}", outs[0]);
            } else {
                // Admission reads X's record and stops the block. Step 9 on
                // its own reads no policy for a session key, so a caller
                // that admits another way runs the edit: what the strict
                // check at step 9's start closes.
                let [admitted, elsewhere] = outs;
                let stopped = matches!(admitted, Out::Stopped(ExecError::State(AccessError::Record(_))));
                assert!(stopped, "{name}: {admitted:?}");
                assert!(matches!(elsewhere, Out::Ran(codes::OK, _)), "{name}: {elsewhere:?}");
            }
        }
    }
}

/// B, W's member whose key alone meets W's STOP rule.
fn b_key() -> Wallet {
    Wallet::from_seed(b"wallet record: the stop key")
}

/// W and B: MONEY and POLICY ALL [W, B], EVERYDAY W, and STOP B alone; or,
/// with `solo`, STOP ALL [W, B] and B the `soloStop` member.
fn stop_policy(solo: bool) -> WalletPolicy {
    let member = |k: &Wallet| PolicyMember { kind: MEMBER_WALLET, id: address_word(&k.address()) };
    let both = || vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
    let stop = if solo { both() } else { vec![m(1)] };
    let classes =
        vec![(class::MONEY, both()), (class::POLICY, both()), (class::EVERYDAY, vec![m(0)]), (class::STOP, stop)];
    let p = WalletPolicy::from_rules(vec![member(&w_key()), member(&b_key())], classes, 100 * ONE, 7);
    if solo {
        p.with_solo_stop(1)
    } else {
        p
    }
}

/// W's record under `stop_policy(solo)`, with a change of `kind` that
/// applies at `at` waiting, if any.
fn with_pending(solo: bool, pending: Option<(u8, u64)>) -> WalletRecord {
    let pol = stop_policy(solo);
    let pending = pending.map(|(kind, applies_at_ms)| WalletPending { kind, policy: pol.clone(), applies_at_ms });
    WalletRecord { pending, ..WalletRecord::first(pol) }
}

/// W's own POLICY_CANCEL of `kind`, signed by B alone at `t`; kind 3 names
/// a proposal.
fn cancel(kind: u8, t: u64) -> Vec<u8> {
    let proposal_id = if kind == CANCEL_PROPOSAL { [0x3c; 32] } else { ZERO32 };
    let op = Op::PolicyCancel(PolicyCancel { kind, proposal_id });
    signed(&b_key(), address_word(&w_key().address()), ZERO32, &op, 0, t)
}

/// W's own POLICY_CANCEL by B, whose key alone meets STOP, that its
/// handler would refuse: kind 1 or 2 with no change of that kind waiting
/// (nothing waits, a WEAKENING that has come due, moved in as the handler
/// reads it, or a change of the other kind), and kind 3, which finds no
/// proposal of a wallet's. Under the strict reading step 9 refuses it with
/// the handler's own refusal, 0x1002 naming field 1, or field 2 for kind 3,
/// at admission and for a caller that admits another way: free, nothing
/// written. Without it, as shipped, STOP admits it uncounted and the
/// handler refuses it, charged.
#[test]
fn a_wallets_cancel_with_nothing_of_its_kind_waiting() {
    let t = T0;
    let field = |f: u32| Out::Refused(Reject::field(codes::NOT_FOUND, f, 0));
    let cases = [
        ("a weakening's, nothing waiting", CANCEL_WEAKENING, None, 1),
        ("a recovery's, nothing waiting", CANCEL_RECOVERY, None, 1),
        ("a weakening's, the weakening come due", CANCEL_WEAKENING, Some((PendingPolicy::WEAKENING, t - 1)), 1),
        ("a recovery's, a weakening waiting", CANCEL_RECOVERY, Some((PendingPolicy::WEAKENING, t + DAY)), 1),
        ("a weakening's, a recovery waiting", CANCEL_WEAKENING, Some((PendingPolicy::RECOVERY, t + DAY)), 1),
        ("a recovery's, the recovery come due at t", CANCEL_RECOVERY, Some((PendingPolicy::RECOVERY, t)), 1),
        ("a proposal's, a recovery waiting", CANCEL_PROPOSAL, Some((PendingPolicy::RECOVERY, t + DAY)), 2),
    ];
    for (name, kind, pending, f) in cases {
        let refused = field(f);
        for strict in [true, false] {
            let mut w = World::new(strict);
            wallet::put(&mut w.s, &w_key().address(), &with_pending(false, pending), false).unwrap();
            let before = (w.s.roots(), w.balance(&w_key()));
            let bytes = cancel(kind, t);
            if strict {
                assert_eq!(w.block(&bytes, 9, t), refused, "{name}");
                assert_eq!(w.admitted_elsewhere(&bytes, 9, t), refused, "{name}");
                assert_eq!((w.s.roots(), w.balance(&w_key())), before, "{name}: no fee, nothing written");
            } else {
                let out = w.block(&bytes, 9, t);
                assert!(matches!(out, Out::Ran(codes::NOT_FOUND, _)), "{name}: {out:?}");
                assert!(w.balance(&w_key()) < before.1, "{name}: the fee taken");
            }
        }
    }
}

/// A cancel whose change waits still passes as STOP, and the handler
/// cancels it, under either reading: one due a day after the block, and
/// one due a millisecond after it.
#[test]
fn a_wallets_cancel_of_a_waiting_change_still_cancels_it() {
    let cases = [
        (CANCEL_WEAKENING, PendingPolicy::WEAKENING, T0 + DAY),
        (CANCEL_RECOVERY, PendingPolicy::RECOVERY, T0 + DAY),
        (CANCEL_WEAKENING, PendingPolicy::WEAKENING, T0 + 1),
    ];
    for (kind, waiting, at) in cases {
        for strict in [true, false] {
            let mut w = World::new(strict);
            wallet::put(&mut w.s, &w_key().address(), &with_pending(false, Some((waiting, at))), false).unwrap();
            let out = w.block(&cancel(kind, T0), 9, T0);
            assert!(matches!(out, Out::Ran(codes::OK, _)), "kind {kind}, strict {strict}: {out:?}");
            assert_eq!(wallet::record(&w.s, &w_key().address()).unwrap().unwrap().pending, None);
        }
    }
}

/// The `soloStop` member alone (STOP needs W and B together): with nothing
/// waiting no rule admits its cancel, 0x0212 at step 9, under either
/// reading, and `lastSoloStopMs` stays 0; with a RECOVERY waiting it stops
/// it and `lastSoloStopMs` is the block's time.
#[test]
fn the_solo_stop_member_alone() {
    let solo = |strict: bool, pending: Option<(u8, u64)>| {
        let mut w = World::new(strict);
        wallet::put(&mut w.s, &w_key().address(), &with_pending(true, pending), false).unwrap();
        w
    };
    for strict in [true, false] {
        let mut w = solo(strict, None);
        let roots = w.s.roots();
        let out = w.block(&cancel(CANCEL_RECOVERY, T0), 9, T0);
        assert_eq!(out, Out::Refused(Reject::signatures(codes::SIGNER_THRESHOLD, 0)), "strict {strict}");
        assert_eq!(w.s.roots(), roots);
        assert_eq!(wallet::record(&w.s, &w_key().address()).unwrap().unwrap().last_solo_stop_ms, 0);
        let mut w = solo(strict, Some((PendingPolicy::RECOVERY, T0 + DAY)));
        let out = w.block(&cancel(CANCEL_RECOVERY, T0), 9, T0);
        assert!(matches!(out, Out::Ran(codes::OK, _)), "strict {strict}: {out:?}");
        let rec = wallet::record(&w.s, &w_key().address()).unwrap().unwrap();
        assert_eq!((rec.pending, rec.last_solo_stop_ms), (None, T0));
    }
}

/// W bound to identity `x`, which has no policy.
fn identity_without_policy(w: &mut World, x: &B32) {
    let anchor = w_key().address();
    let pr = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor, ..Principal::default() };
    typed::put(&mut w.s, &keys::principal(x), &pr).unwrap();
    membership::bind(&mut w.s, x, &anchor, membership::VIA_JOINED, 0, 1, w.rules.ptdh()).unwrap();
}

/// Shared account `x`, funded, whose rules name W alone for MONEY, POLICY
/// and RECOVERY, with a change of `kind` waiting until `at`, if any.
fn shared_naming_w(w: &mut World, x: &B32, pending: Option<(u8, u64)>) {
    let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut w.s, &keys::principal(x), &pr).unwrap();
    let member = PolicyMember { kind: MEMBER_WALLET, id: address_word(&w_key().address()) };
    let classes = vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)]), (class::RECOVERY, vec![m(0)])];
    let policy = Policy::from_rules(vec![member], classes);
    let pending = pending.map(|(kind, applies_at_ms)| PendingPolicy { kind, policy: policy.clone(), applies_at_ms });
    chain_exec::policy::put(&mut w.s, x, &AccountPolicy { policy, pending, seq: 0 }).unwrap();
    money::credit(&mut w.s, HolderKind::Principal, x, &w.rules.currency_asset, 1_000 * ONE).unwrap();
}

/// A POLICY_CANCEL of `kind` for `principal`, signed by B alone for W.
fn cancel_for(kind: u8, principal: B32, t: u64) -> Vec<u8> {
    let proposal_id = if kind == CANCEL_PROPOSAL { [0x3c; 32] } else { ZERO32 };
    let op = Op::PolicyCancel(PolicyCancel { kind, proposal_id });
    signed(&b_key(), address_word(&w_key().address()), principal, &op, 0, t)
}

/// The money W and `x` hold together.
fn held(w: &World, x: &B32) -> u128 {
    let at_x = money::balance(&w.s, HolderKind::Principal, x, &w.rules.currency_asset).unwrap();
    w.balance(&w_key()) + at_x
}

/// W signing a POLICY_CANCEL for a principal, B alone meeting W's STOP: the
/// cancel rule reads the record of the account the cancel names. Identity
/// p has no policy, so its kinds 1 and 2 are refused, 0x1002 field 1, free;
/// shared account S, whose POLICY rule W meets alone, has its waiting
/// change cancelled and, with nothing of the kind waiting, is refused
/// free. Without the flag, as shipped, each refusal is the handler's,
/// charged.
///
/// The S cases run on a rule set without rule version 10's shared accounts
/// by wallets, where W's own rules judge S's transaction; no shipped
/// version runs that at rule version 12, where S goes through
/// `signer::check_shared`: what 12 ships for S is
/// `a_shared_accounts_cancel_signed_by_a_stop_key_is_admitted_and_charged_to_it`.
/// They stay as the one whole-transaction cover of a principal's matching
/// waiting change, since an identity with a policy refuses W first, 0x0205.
#[test]
fn a_cancel_for_a_principal_reads_the_principals_record() {
    const P: B32 = [0xa9; 32];
    const S: B32 = [0x5e; 32];
    let t = T0;
    let refused = Out::Refused(Reject::field(codes::NOT_FOUND, 1, 0));
    // (name, principal, S's waiting change, kind)
    let cases = [
        ("p, no policy, kind 1", P, None, CANCEL_WEAKENING),
        ("p, no policy, kind 2", P, None, CANCEL_RECOVERY),
        ("S, nothing waiting, kind 1", S, None, CANCEL_WEAKENING),
        ("S, nothing waiting, kind 2", S, None, CANCEL_RECOVERY),
        ("S, a weakening waiting, kind 2", S, Some((PendingPolicy::WEAKENING, t + DAY)), CANCEL_RECOVERY),
    ];
    for (name, x, pending, kind) in cases {
        for strict in [true, false] {
            let mut w = World::new(strict);
            wallet::put(&mut w.s, &w_key().address(), &with_pending(false, None), false).unwrap();
            if x == P {
                identity_without_policy(&mut w, &P);
            } else {
                shared_naming_w(&mut w, &S, pending);
            }
            let before = (w.s.roots(), held(&w, &x));
            let bytes = cancel_for(kind, x, t);
            if strict {
                assert_eq!(w.block(&bytes, 9, t), refused, "{name}");
                assert_eq!(w.admitted_elsewhere(&bytes, 9, t), refused, "{name}");
                assert_eq!((w.s.roots(), held(&w, &x)), before, "{name}: free, nothing written");
            } else {
                let out = w.block(&bytes, 9, t);
                assert!(matches!(out, Out::Ran(codes::NOT_FOUND, _)), "{name}: {out:?}");
                assert!(held(&w, &x) < before.1, "{name}: charged");
            }
        }
    }
    // S with a change of the cancel's kind waiting: admitted, S's POLICY
    // rule met by W, and the change cancelled, under either reading.
    for (kind, waiting) in [(CANCEL_WEAKENING, PendingPolicy::WEAKENING), (CANCEL_RECOVERY, PendingPolicy::RECOVERY)] {
        for strict in [true, false] {
            let mut w = World::new(strict);
            wallet::put(&mut w.s, &w_key().address(), &with_pending(false, None), false).unwrap();
            shared_naming_w(&mut w, &S, Some((waiting, t + DAY)));
            let out = w.block(&cancel_for(kind, S, t), 9, t);
            assert!(matches!(out, Out::Ran(codes::OK, _)), "kind {kind}, strict {strict}: {out:?}");
            assert_eq!(chain_exec::policy::record(&w.s, &S).unwrap().map(|r| r.pending), Some(None));
        }
    }
}

/// Kind 3 for a principal: admitted under either reading, since an account
/// may hold proposals, and refused by its handler, 0x1002 field 2. Under
/// the strict reading W's verdict counts it, so for identity p, whose fee W
/// pays, it lands in W's own fee allowance; without it, it doesn't. For
/// shared account S the handler's refusal is the same; its S part runs, as
/// `a_cancel_for_a_principal_reads_the_principals_record`'s does, on a
/// rule set without shared accounts by wallets, which no shipped version
/// runs at rule version 12 (what 12 ships for S:
/// `a_shared_accounts_cancel_signed_by_a_stop_key_is_admitted_and_charged_to_it`).
#[test]
fn a_kind_3_cancel_for_a_principal_is_counted() {
    const P: B32 = [0xa9; 32];
    const S: B32 = [0x5e; 32];
    let w_spend = keys::fee_spend(&address_word(&w_key().address()));
    for strict in [true, false] {
        let mut w = World::new(strict);
        wallet::put(&mut w.s, &w_key().address(), &with_pending(false, None), false).unwrap();
        identity_without_policy(&mut w, &P);
        let out = w.block(&cancel_for(CANCEL_PROPOSAL, P, T0), 9, T0);
        assert!(matches!(out, Out::Ran(codes::NOT_FOUND, _)), "p, strict {strict}: {out:?}");
        assert_eq!(records::exists(&w.s, &w_spend).unwrap(), strict, "W's allowance counts it, strict {strict}");
        let mut w = World::new(strict);
        wallet::put(&mut w.s, &w_key().address(), &with_pending(false, None), false).unwrap();
        shared_naming_w(&mut w, &S, None);
        let out = w.block(&cancel_for(CANCEL_PROPOSAL, S, T0), 9, T0);
        assert!(matches!(out, Out::Ran(codes::NOT_FOUND, _)), "S, strict {strict}: {out:?}");
    }
}

/// The soloStop member alone for identity p, while W's own RECOVERY waits:
/// under the strict reading the soloStop path is W's own cancel's alone, so
/// no rule admits it, 0x0212, free; without it the shipped arm read W's
/// record, passed it, and p's handler refused it, charged. W's own record
/// stays as it was either way.
#[test]
fn the_solo_stop_member_for_a_principal() {
    const P: B32 = [0xa9; 32];
    for strict in [true, false] {
        let mut w = World::new(strict);
        let waiting = with_pending(true, Some((PendingPolicy::RECOVERY, T0 + DAY)));
        wallet::put(&mut w.s, &w_key().address(), &waiting, false).unwrap();
        identity_without_policy(&mut w, &P);
        let before = (w.s.roots(), held(&w, &P));
        let out = w.block(&cancel_for(CANCEL_RECOVERY, P, T0), 9, T0);
        if strict {
            assert_eq!(out, Out::Refused(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
            assert_eq!((w.s.roots(), held(&w, &P)), before);
        } else {
            assert!(matches!(out, Out::Ran(codes::NOT_FOUND, _)), "{out:?}");
            assert!(held(&w, &P) < before.1, "charged");
        }
        let rec = wallet::record(&w.s, &w_key().address()).unwrap();
        assert_eq!(rec.map(|r| (r.pending.map(|c| c.kind), r.last_solo_stop_ms)), Some((Some(2), 0)));
    }
}

/// A merge's side (rule version 10's identity merges, step 9's signer
/// check) read as step 9 reads it: under the strict reading a side whose
/// record can't be read refuses the merge, free: 0x0219 for a wallet's
/// schemaVersion 2 record at its key, 0x1009 for one past an account's
/// most, 4,022 bytes; under the rows before it the read stops, as shipped;
/// with no identity policies no record is read.
#[test]
fn a_merges_side_whose_record_cant_be_read() {
    let side: B32 = [0x51; 32];
    let past_an_accounts = (0..96)
        .map(|pad| v2(&WalletRecord::first(policy(pad))))
        .find(|v| v.len() as u64 > chain_tx::work::POLICY_VALUE_MAX_BYTES)
        .expect("a padding past 4,022 bytes");
    let cases = [
        (v2(&WalletRecord::first(policy(0))), wallet_record::unreadable()),
        (past_an_accounts, wallet_record::oversized()),
    ];
    for (value, want) in cases {
        let mut s = State::new();
        s.set(&keys::account_policy(&side), value.clone()).unwrap();
        let n = value.len();
        let strict = chain_exec::signer::merge_policy_side(&s, &side, T0, true, true);
        assert_eq!(strict, Err(Fail::Rule(want)), "{n} bytes, strict");
        let shipped = chain_exec::signer::merge_policy_side(&s, &side, T0, true, false);
        assert!(matches!(shipped, Err(Fail::Stop(_))), "{n} bytes, as shipped: {shipped:?}");
        let none = chain_exec::signer::merge_policy_side(&s, &side, T0, false, true);
        assert_eq!(none, Ok(None), "{n} bytes, no identity policies");
    }
}

// ---------------------------------------------------------------- rule version 10's shared accounts by wallets

/// Rule version 10's shared accounts by wallets (`proposals::open` over the
/// table's row 9), with the strict reading when `strict`: the rule set a
/// shared principal meets at rule version 12, where its transaction goes
/// through `signer::check_shared` and never through W's own judge.
fn rv10_rules(strict: bool) -> Rules {
    let mut r = Rules::row9_preview(NET);
    let mut d = Definition::of(&r);
    chain_tx::proposals::open(&mut d);
    if strict {
        wallet_record::open(&mut d);
    }
    r.define(&d);
    assert!(r.shared_signers_by_wallet_rules());
    assert_eq!(r.wallet_record_strict, strict);
    r
}

/// B, whose key meets only W's STOP, signing shared account S's
/// POLICY_CANCEL for W, S's rules naming W alone. At rule version 12 the
/// cancel rule applies to a wallet's own cancels and to an identity's, not
/// to a shared account's (rule version 13 takes it): S's transaction goes
/// through `signer::check_shared`, as at rule version 10. Kinds 1 and 2
/// with nothing of their kind waiting, and kind 3, are admitted and fail in
/// S's handler, 0x1002, charged to S; a cancel of a change of its kind
/// waiting cancels it; whether W's fee allowance counts any of them is as
/// at rule version 10.
#[test]
fn a_shared_accounts_cancel_signed_by_a_stop_key_is_admitted_and_charged_to_it() {
    const S: B32 = [0x5e; 32];
    let t = T0;
    let w_spend = keys::fee_spend(&address_word(&w_key().address()));
    let s_held = |w: &World| money::balance(&w.s, HolderKind::Principal, &S, &w.rules.currency_asset).unwrap();
    let cases = [
        ("nothing waiting, kind 1", None, CANCEL_WEAKENING, codes::NOT_FOUND),
        ("nothing waiting, kind 2", None, CANCEL_RECOVERY, codes::NOT_FOUND),
        ("a weakening waiting, kind 2", Some((PendingPolicy::WEAKENING, t + DAY)), CANCEL_RECOVERY, codes::NOT_FOUND),
        ("kind 3", None, CANCEL_PROPOSAL, codes::NOT_FOUND),
        ("a weakening waiting, kind 1", Some((PendingPolicy::WEAKENING, t + DAY)), CANCEL_WEAKENING, codes::OK),
        ("a recovery waiting, kind 2", Some((PendingPolicy::RECOVERY, t + DAY)), CANCEL_RECOVERY, codes::OK),
    ];
    for (name, pending, kind, code) in cases {
        let mut seen = Vec::new();
        for strict in [false, true] {
            let mut w = World::with(rv10_rules(strict));
            wallet::put(&mut w.s, &w_key().address(), &with_pending(false, None), false).unwrap();
            shared_naming_w(&mut w, &S, pending);
            let before = s_held(&w);
            let out = w.block(&cancel_for(kind, S, t), 9, t);
            assert!(matches!(out, Out::Ran(c, _) if c == code), "{name}, strict {strict}: {out:?}");
            assert!(s_held(&w) < before, "{name}, strict {strict}: charged to S");
            let counted = records::exists(&w.s, &w_spend).unwrap();
            seen.push((format!("{out:?}"), counted));
        }
        assert_eq!(seen[0], seen[1], "{name}: rule version 12 as rule version 10");
    }
}

/// A wallet's first POLICY_SET while the identity it is bound to holds a
/// record that can't be read (a wallet's schemaVersion 2 record at the
/// identity's key): its handler's read of the identity's policy
/// (`wallet::named_by_identity_policy`) fails it under the strict reading,
/// 0x1002, no field, charged, and the next block goes on; under the rows
/// before it the block stops, as shipped.
#[test]
fn a_wallets_first_policy_set_when_its_identitys_record_cant_be_read() {
    const P: B32 = [0xa9; 32];
    for strict in [true, false] {
        let mut w = World::new(strict);
        identity_without_policy(&mut w, &P);
        w.s.set(&keys::account_policy(&P), v2(&WalletRecord::first(policy(0)))).unwrap();
        let first = Op::PolicySet2(policy(0));
        let bytes = signed(&w_key(), address_word(&w_key().address()), ZERO32, &first, 0, T0);
        let before = w.balance(&w_key());
        let out = w.block(&bytes, 9, T0);
        if strict {
            assert!(matches!(out, Out::Ran(codes::NOT_FOUND, _)), "strict: {out:?}");
            assert!(w.balance(&w_key()) < before, "charged");
            assert!(wallet::record(&w.s, &w_key().address()).unwrap().is_none(), "no rules written");
            assert!(matches!(w.block(&w.pay(&v_key(), 0, T0 + SLOT), 10, T0 + SLOT), Out::Ran(codes::OK, _)));
        } else {
            assert!(matches!(out, Out::Stopped(_)), "as shipped: {out:?}");
        }
    }
}

/// Step 9's members' read of a shared account by wallets (`signer::
/// member_wallets_read`, run before step 9's gates) refusing a real
/// transaction: S's payment by W, admitted while S's other member V had no
/// record, reaches execution after V's record became one that can't be read
/// (a caller that admits another way). Under the strict reading it is
/// refused there, 0x0219, free; under the rows before it the members' read
/// meters the bytes and step 9's signer check stops the block on V's
/// record, as shipped.
#[test]
fn a_shared_accounts_payment_whose_members_record_cant_be_read_is_refused_at_step_9() {
    const S: B32 = [0x5e; 32];
    for strict in [true, false] {
        let mut w = World::with(rv10_rules(strict));
        let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut w.s, &keys::principal(&S), &pr).unwrap();
        let member = |k: &Wallet| PolicyMember { kind: MEMBER_WALLET, id: address_word(&k.address()) };
        let classes = vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)])];
        let policy = Policy::from_rules(vec![member(&w_key()), member(&v_key())], classes);
        chain_exec::policy::put(&mut w.s, &S, &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
        money::credit(&mut w.s, HolderKind::Principal, &S, &w.rules.currency_asset, 1_000 * ONE).unwrap();
        let bytes = w.pay_as(&w_key(), S, 0, T0);
        let block = Block { height: 9, time_ms: T0 };
        let (a, signers) = tx::admit_signed_at(&w.s, &bytes, &w.rules, &block, &Native).expect("admitted");
        w.s.set(&wallet::key(&v_key().address()), version_1()).unwrap();
        let out = w.step_9(&a, signers.fee_allowance, &signers.cosigners, block);
        if strict {
            assert_eq!(out, Out::Refused(wallet_record::unreadable()), "strict");
        } else {
            assert!(matches!(out, Out::Stopped(_)), "as shipped: {out:?}");
        }
    }
}
